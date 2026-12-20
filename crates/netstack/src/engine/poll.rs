use std::io::{self, IoSlice};

use crate::attach::Gather;
use crate::stream::ConnId;
use crate::tcp::{Egress, Output};
use crate::wire::L4Checksum;

use super::{RESET_BURST, TcpStack};

/// Per-turn signed Shreedhar-Varghese Deficit Round-Robin quantum (`64 KiB` = `65,536 B >
/// GSO_FRAME_CAP = 59,072 B`): guarantees `-(F_max - 1) + Q >= 6,465 > 0` so every continuously
/// backlogged flow enters every round with strictly positive deficit and emits at least one frame,
/// bounding cumulative multi-round byte skew across heterogeneous MSS/GSO flows to `<= F_max - 1`
/// (Lean 4 `drr_signed_heterogeneous_mss_skew_bound`).
const FAIR_QUANTUM_BYTES: usize = 64 * 1024;

/// Per-turn signed Deficit Round-Robin egress wrapper used when multiple connections share egress.
/// Overservice drives `deficit` negative and is paid back on the next round; real underlying
/// egress exhaustion preserves remaining `deficit` and `turn_credited` across `poll()` boundaries.
struct FairEgress<'a> {
    inner: &'a mut dyn Egress,
    deficit: i32,
    quantum_hit: bool,
}

impl<'a> FairEgress<'a> {
    fn new(inner: &'a mut dyn Egress, deficit: i32) -> Self {
        Self {
            inner,
            deficit,
            quantum_hit: false,
        }
    }

    fn charge(&mut self, written: usize) {
        let cost = i32::try_from(written.max(1)).unwrap_or(i32::MAX);
        self.deficit = self.deficit.saturating_sub(cost);
    }
}

impl Egress for FairEgress<'_> {
    fn send(&mut self, build: &mut dyn FnMut(&mut [u8]) -> Option<usize>) -> bool {
        if self.quantum_hit || self.deficit <= 0 {
            self.quantum_hit = true;
            return false;
        }
        let mut written = 0usize;
        let mut wrapped = |buf: &mut [u8]| {
            let out = build(buf);
            if let Some(n) = out {
                written = n;
            }
            out
        };
        if self.inner.send(&mut wrapped) {
            self.charge(written);
            true
        } else {
            false
        }
    }

    fn checksum(&self) -> L4Checksum {
        self.inner.checksum()
    }

    fn gso_checksum(&self) -> L4Checksum {
        self.inner.gso_checksum()
    }

    fn segment_limit(&self) -> usize {
        self.inner.segment_limit()
    }

    fn max_segments(&self) -> usize {
        self.inner.max_segments()
    }

    fn send_segmented(
        &mut self,
        segment: u16,
        build: &mut dyn FnMut(&mut [u8]) -> Option<usize>,
    ) -> bool {
        if self.quantum_hit || self.deficit <= 0 {
            self.quantum_hit = true;
            return false;
        }
        let mut written = 0usize;
        let mut wrapped = |buf: &mut [u8]| {
            let out = build(buf);
            if let Some(n) = out {
                written = n;
            }
            out
        };
        if self.inner.send_segmented(segment, &mut wrapped) {
            self.charge(written);
            true
        } else {
            false
        }
    }

    fn send_in_place(&mut self, segment: u16, head: &[u8], payload: &[IoSlice<'_>]) -> bool {
        if self.quantum_hit || self.deficit <= 0 {
            self.quantum_hit = true;
            return false;
        }
        if self.inner.send_in_place(segment, head, payload) {
            let total = head
                .len()
                .saturating_add(payload.iter().map(|slice| slice.len()).sum::<usize>());
            self.charge(total);
            true
        } else {
            false
        }
    }
}

impl TcpStack {
    /// Runs application notifications and due timers and sends what is pending. Returns
    /// when to call again at the latest, in the stack's clock.
    pub fn poll(&mut self, egress: &mut dyn Egress) -> Option<u64> {
        self.resets_left = RESET_BURST;
        self.flush_inline(egress);
        let now = self.now();
        self.run_dirty(now, egress);
        self.run_timers(now, egress);
        self.run_output(now, egress);
        self.wakes.wake();
        self.timers.first().map(|&(at, _, _)| at)
    }

    fn run_dirty(&mut self, now: u64, egress: &mut dyn Egress) {
        let mut dirty = std::mem::take(&mut self.dirty);
        self.notifier.take(&mut dirty);
        for id in dirty.drain(..) {
            let Some(mut conn) = self.take(id) else {
                continue;
            };
            conn.shared.clear_queued();
            {
                let mut state = conn.shared.lock();
                if let Some(socket) = state.attach.take() {
                    match socket.activate(self.socket_owner.as_deref()) {
                        Ok(socket) => {
                            state.passthrough = Some(socket.socket());
                            conn.socket = Some(Box::new(socket));
                        }
                        Err(error) => {
                            conn.tcb.abort(&mut state, &mut self.wakes, error.kind());
                        }
                    }
                }
                if conn
                    .socket
                    .as_ref()
                    .is_some_and(|socket| socket.cancelled())
                {
                    let kind = io::ErrorKind::ConnectionAborted;
                    conn.tcb.abort(&mut state, &mut self.wakes, kind);
                    state.passthrough = None;
                    if let Some(socket) = conn.socket.take() {
                        socket.finish(Err(kind));
                    }
                }
                let aborted = conn.tcb.on_app_dropped(now, &mut state, &mut self.wakes);
                if !aborted {
                    conn.tcb.on_window_update(&mut state);
                }
            }
            self.settle(id, conn, egress);
        }
        self.dirty = dirty;
    }

    fn run_timers(&mut self, now: u64, egress: &mut dyn Egress) {
        while let Some(&(at, index, generation)) = self.timers.first() {
            if at > now {
                break;
            }
            self.timers.pop_first();
            let id = ConnId { index, generation };
            let Some(mut conn) = self.take(id) else {
                continue;
            };
            if conn.sched_at != Some(at) {
                self.put_back(id, conn);
                continue;
            }
            conn.sched_at = None;
            if conn.tcb.next_deadline().is_some_and(|due| due <= now) {
                conn.tcb
                    .on_timer(now, &mut conn.shared.lock(), egress, &mut self.wakes);
            }
            self.settle(id, conn, egress);
        }
    }

    fn run_output(&mut self, now: u64, egress: &mut dyn Egress) {
        // Connections waiting for room send first, in the order they began to wait, and the one
        // that used the room up goes behind them. Served after those that became ready since, a
        // waiting connection would send nothing for as long as a busy one keeps taking the room.
        // One that found no room at all keeps its place.
        //
        // When more than one connection is ready, serve them with persistent signed DRR
        // (`FAIR_QUANTUM_BYTES = 64 KiB`) so overservice and unused credit are accounted exactly
        // across turns and blocked polls (Lean 4 `drr_signed_heterogeneous_mss_skew_bound`).
        let mut order = std::mem::take(&mut self.touched);
        let mut waiting = self.blocked.len();
        order.splice(0..0, self.blocked.drain(..));
        let mut next_round = std::mem::take(&mut self.next_round);
        let mut out_of_room = false;
        let mut spent = None;
        loop {
            if order.is_empty() {
                if out_of_room || next_round.is_empty() {
                    break;
                }
                std::mem::swap(&mut order, &mut next_round);
                waiting = order.len();
            }
            let use_quantum = order.len() + next_round.len() > 1;
            for (position, id) in order.drain(..).enumerate() {
                let Some(mut conn) = self.take(id) else {
                    continue;
                };
                if position >= waiting && (!conn.touched || conn.deferred) {
                    self.put_back(id, conn);
                    continue;
                }
                conn.touched = false;
                conn.deferred = false;
                if out_of_room {
                    self.blocked.push(id);
                } else {
                    let (sent, quantum_hit, deficit) = {
                        let mut state = conn.shared.lock();
                        let (sent, quantum_hit, deficit) = if use_quantum {
                            if !conn.turn_credited {
                                conn.deficit =
                                    conn.deficit.saturating_add(FAIR_QUANTUM_BYTES as i32);
                                conn.turn_credited = true;
                            }
                            let mut fair = FairEgress::new(egress, conn.deficit);
                            let sent = conn.tcb.output(now, &mut state, &mut fair);
                            (sent, fair.quantum_hit, fair.deficit)
                        } else {
                            conn.deficit = 0;
                            conn.turn_credited = false;
                            (conn.tcb.output(now, &mut state, egress), false, 0)
                        };
                        if state.send_room() > 0 {
                            self.wakes.add(state.wake_writer());
                            if conn.socket.as_ref().is_some_and(|socket| socket.limited()) {
                                conn.shared.notify();
                            }
                        }
                        (sent, quantum_hit, deficit)
                    };
                    match sent {
                        Output::Done => {
                            conn.deficit = 0;
                            conn.turn_credited = false;
                        }
                        Output::Blocked | Output::Spent if quantum_hit => {
                            conn.deficit = deficit;
                            conn.turn_credited = false;
                            conn.deferred = true;
                            next_round.push(id);
                        }
                        Output::Blocked => {
                            conn.deficit = deficit;
                            out_of_room = true;
                            self.blocked.push(id);
                        }
                        Output::Spent => {
                            conn.deficit = deficit;
                            out_of_room = true;
                            spent = Some(id);
                        }
                    }
                }
                if conn.tcb.is_closed() && !conn.draining() {
                    self.remove(id, conn);
                    continue;
                }
                if let Some(due) = conn.tcb.next_deadline()
                    && conn.sched_at.is_none_or(|at| due < at)
                {
                    conn.sched_at = Some(due);
                    self.timers.insert((due, id.index, id.generation));
                }
                self.put_back(id, conn);
            }
            if out_of_room {
                break;
            }
        }
        self.blocked.extend(spent);
        self.touched = order;
        self.next_round = next_round;
    }

    /// Writes what `gather` holds to its connection's socket.
    pub fn flush(&mut self, gather: &mut Gather<'_>) {
        let Some(owner) = gather.take_owner() else {
            return;
        };
        if gather.is_empty() {
            return;
        }
        let now = self.batch_now.unwrap_or_else(|| self.now());
        let (notify, touched) = {
            let mut state = owner.lock();
            let (queued, written) = gather.write(&mut state, &self.pool);
            let mut ack_due = false;
            if written > 0
                && let Some(conn) = self
                    .slots
                    .get_mut(owner.id.index as usize)
                    .filter(|slot| slot.generation == owner.id.generation)
                    .and_then(|slot| slot.conn.as_mut())
            {
                ack_due = conn.tcb.on_accepted_receive(now, &mut state);
            }
            (queued || state.window_update_due(), ack_due)
        };
        if touched {
            self.touch(owner.id);
        }
        if notify {
            owner.notify();
        }
    }

    pub fn has_blocked(&self) -> bool {
        !self.blocked.is_empty() || !self.next_round.is_empty()
    }

    /// Closes every connection and resets its peer unless it is in TIME_WAIT; their streams
    /// fail with `ConnectionReset`.
    pub fn shutdown(&mut self, egress: &mut dyn Egress) {
        self.claim_pending_inline_for_shutdown();
        self.inline.disable();
        let kind = io::ErrorKind::ConnectionReset;
        for index in 0..self.slots.len() {
            let Some(mut conn) = self.slots.get_mut(index).and_then(|slot| slot.conn.take()) else {
                continue;
            };
            let mut state = conn.shared.lock();
            let unclaimed = state.attach.take();
            if let Some(socket) = conn.socket.as_deref() {
                socket.close(&mut state, Err(kind));
            } else if let Some(socket) = unclaimed.as_deref() {
                socket.close(&mut state, Err(kind));
            }
            state.passthrough = None;
            if conn.tcb.is_time_wait() {
                for waker in state.fail(kind) {
                    self.wakes.add(waker);
                }
            } else {
                conn.tcb.abort(&mut state, &mut self.wakes, kind);
            }
            drop(state);
            if let Some((local, remote, reset)) = conn.tcb.take_reset() {
                self.send_reset(egress, local, remote, reset);
            }
        }
        self.by_addr.clear();
        self.timers.clear();
        self.touched.clear();
        self.blocked.clear();
        self.next_round.clear();
        self.accepted.clear();
        self.live = 0;
        self.evict_cursor = 0;
        if self.receiving != 0 {
            self.receiving = 0;
            self.receive_epoch = self.receive_epoch.wrapping_add(1);
        }
        self.wakes.wake();
        self.pool.trim();
    }
}
