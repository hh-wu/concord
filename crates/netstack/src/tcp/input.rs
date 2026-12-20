use std::io;

use crate::attach::Gather;
use crate::buffer::ChunkPool;
use crate::seq::Seq;
use crate::stream::SharedState;
use crate::wire::{FLAG_ACK, FLAG_FIN, FLAG_RST, FLAG_SYN, TcpSegment};

use super::{AckOutcome, KEEPALIVE_IDLE, ORPHAN_TIMEOUT, RecvPayload, Reset, State, Tcb, Wakes};

impl Tcb {
    #[allow(
        clippy::too_many_arguments,
        reason = "input's arguments plus receive payload fact"
    )]
    /// True when `seg` completed the handshake.
    pub fn input<'a>(
        &mut self,
        seg: &TcpSegment<'a>,
        payload: RecvPayload<'a>,
        now: u64,
        state: &mut SharedState,
        pool: &ChunkPool,
        wakes: &mut Wakes,
        gather: &mut Gather<'a>,
    ) -> bool {
        match self.state {
            State::Closed => return false,
            State::SynSent => return self.input_syn_sent(seg, now, state, wakes),
            // sing-tun `inputTombstone` (`stack_go_tcp_input.go:331-343`).
            State::TimeWait => {
                if seg.has(FLAG_RST) {
                    self.close(state, wakes, None);
                } else if seg.has(FLAG_FIN) {
                    self.ack_now = true;
                }
                return false;
            }
            State::SynReceived if seg.is_syn() => {
                if Seq(seg.seq) + 1 == self.rcv_nxt {
                    self.syn_pending = true;
                }
                return false;
            }
            _ => {}
        }
        if !seg.has(FLAG_RST) && !seg.has(FLAG_SYN) {
            self.record_duplicate(Seq(seg.seq), payload.total_len() as u32);
        }
        if !seg.has(FLAG_RST) && self.stale_timestamp(seg) {
            self.ack_now = true;
            return false;
        }
        if !self.acceptable(seg, payload) {
            if !seg.has(FLAG_RST) {
                self.ack_now = true;
            }
            return false;
        }
        self.last_recv = now;
        if seg.has(FLAG_RST) {
            if Seq(seg.seq) == self.rcv_nxt {
                let kind = if self.state == State::SynReceived {
                    io::ErrorKind::ConnectionRefused
                } else {
                    io::ErrorKind::ConnectionReset
                };
                self.close(state, wakes, Some(kind));
            } else {
                self.ack_now = true;
            }
            return false;
        }
        if self.ts_ok
            && let Some((value, _)) = seg.options.timestamp
            && Seq(seg.seq).le(self.ack_sent)
        {
            self.ts_recent = value;
        }
        if seg.has(FLAG_SYN) {
            self.ack_now = true;
            return false;
        }
        if !seg.has(FLAG_ACK) {
            return false;
        }
        let mut established = false;
        if self.state == State::SynReceived {
            // `lt` first: half the sequence space off counts as behind.
            if Seq(seg.ack).lt(self.iss + 1) {
                self.abort(state, wakes, io::ErrorKind::ConnectionReset);
                return false;
            }
            if Seq(seg.ack) != self.iss + 1 {
                self.ack_now = true;
                return false;
            }
            self.snd_una = self.iss + 1;
            self.snd_nxt = self.snd_nxt.max(self.snd_una);
            self.state = State::Established;
            self.syn_pending = false;
            self.on_established(now, state);
            established = true;
        }
        let outcome = self.process_ack(seg, payload, now, state, pool, wakes);
        if outcome == AckOutcome::DropSegment || self.state == State::Closed {
            return established;
        }
        self.process_data(seg, payload, now, state, pool, wakes, gather);
        established
    }

    pub(super) fn on_established(&mut self, now: u64, state: &mut SharedState) {
        state.established = true;
        state.send_cap = self.config.send_buffer_max;
        self.rto_at = None;
        self.backoff = 0;
        self.retries = 0;
        self.drs_time = now;
        self.last_recv = now;
        self.keepalive_at = Some(now + KEEPALIVE_IDLE);
        self.refresh_window_update_at(state);
    }

    fn input_syn_sent(
        &mut self,
        seg: &TcpSegment<'_>,
        now: u64,
        state: &mut SharedState,
        wakes: &mut Wakes,
    ) -> bool {
        if seg.has(FLAG_ACK) && (Seq(seg.ack).le(self.iss) || Seq(seg.ack).gt(self.snd_nxt)) {
            if !seg.has(FLAG_RST) {
                self.reset = Some(Reset::reply(seg));
            }
            return false;
        }
        if seg.has(FLAG_RST) {
            if seg.has(FLAG_ACK) {
                self.close(state, wakes, Some(io::ErrorKind::ConnectionRefused));
            }
            return false;
        }
        if !seg.has(FLAG_SYN) || !seg.has(FLAG_ACK) {
            return false;
        }
        self.negotiate(&seg.options);
        self.initialize_receive_window(Seq(seg.seq) + 1);
        self.snd_una = self.iss + 1;
        self.snd_wnd = u32::from(seg.window);
        self.snd_wl1 = Seq(seg.seq);
        self.syn_pending = false;
        self.state = State::Established;
        if !self.rtt.sampled && self.backoff == 0 {
            self.rtt.sample(now.saturating_sub(self.last_send), now);
        }
        self.on_established(now, state);
        self.ack_now = true;
        wakes.add(state.wake_writer());
        true
    }

    fn acceptable(&self, seg: &TcpSegment<'_>, payload: RecvPayload<'_>) -> bool {
        let seq = Seq(seg.seq);
        let len = payload.seq_len(seg);
        if len == 0 {
            // The right edge too, as sing-tun takes it: a peer that filled the window sends its
            // ACKs there, at its SND.NXT.
            return seq.ge(self.rcv_nxt) && seq.le(self.right_edge());
        }
        let edge = self.right_edge();
        edge != self.rcv_nxt && self.rcv_nxt.lt(seq + len) && seq.lt(edge)
    }

    /// Reacts to the application dropping its handle: unread data turns the close into a
    /// reset, and otherwise the connection gets a deadline to finish closing.
    pub fn on_app_dropped(&mut self, now: u64, state: &mut SharedState, wakes: &mut Wakes) -> bool {
        if !state.dropped {
            return false;
        }
        let unread = !state.recv.is_empty() || !self.ooo.is_empty();
        if unread || matches!(self.state, State::SynSent | State::SynReceived) {
            self.abort(state, wakes, io::ErrorKind::ConnectionAborted);
            return true;
        }
        if self.state != State::TimeWait && self.close_at.is_none() {
            self.close_at = Some(now + ORPHAN_TIMEOUT);
        }
        false
    }
}
