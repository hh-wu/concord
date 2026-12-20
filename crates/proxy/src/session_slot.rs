use std::io;
use std::ops::Deref;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use concord_common::{DialCx, Tasks, shared};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::util::lock;

/// Counts the resets of a node's shared connections, so that a dial can tell whether one ran
/// while it was under way: what it made then went out on the network the reset left.
#[derive(Default)]
pub(crate) struct Resets(u64);

/// The resets a dial started after.
#[derive(Clone, Copy)]
pub(crate) struct Ticket(u64);

impl Resets {
    pub(crate) fn ticket(&self) -> Ticket {
        Ticket(self.0)
    }

    pub(crate) fn bump(&mut self) {
        self.0 = self.0.wrapping_add(1);
    }

    pub(crate) fn none_since(&self, ticket: Ticket) -> bool {
        self.0 == ticket.0
    }
}

/// What a dial that a reset overtook fails with, as sing-quic fails the callers waiting on a
/// handshake its reset discards.
pub(crate) fn overtaken() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "the network changed while connecting",
    )
}

type Outcome<T> = Option<Result<(Arc<T>, u64), Arc<io::Error>>>;

fn dropped() -> io::Error {
    io::Error::other("the shared dial was dropped")
}

trait LeaseTarget: Send + Sync {
    fn add_lease(&self, generation: u64);
    fn release_lease(&self, generation: u64);
}

impl<T: Send + Sync + 'static> LeaseTarget for Weak<SessionSlot<T>> {
    fn add_lease(&self, generation: u64) {
        if let Some(slot) = self.upgrade() {
            slot.add_lease(generation);
        }
    }

    fn release_lease(&self, generation: u64) {
        if let Some(slot) = self.upgrade() {
            slot.release_lease(generation);
        }
    }
}

/// RAII active-lease guard for a specific [`SessionSlot`] generation.
///
/// Cloning increments the generation's active lease count; dropping decrements it and, on the
/// `1 -> 0` transition, stamps the idle start time and wakes the idle reaper.
pub(crate) struct LeaseGuard {
    target: Arc<dyn LeaseTarget>,
    generation: u64,
}

impl Clone for LeaseGuard {
    fn clone(&self) -> Self {
        self.target.add_lease(self.generation);
        LeaseGuard {
            target: self.target.clone(),
            generation: self.generation,
        }
    }
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        self.target.release_lease(self.generation);
    }
}

/// A connection acquired from a [`SessionSlot`], holding an optional active-lease guard.
pub(crate) struct Lease<T> {
    conn: Arc<T>,
    guard: Option<LeaseGuard>,
}

impl<T> Lease<T> {
    pub(crate) fn untracked(conn: Arc<T>) -> Self {
        Lease { conn, guard: None }
    }

    pub(crate) fn conn(&self) -> &Arc<T> {
        &self.conn
    }

    pub(crate) fn into_conn(self) -> Arc<T> {
        self.conn
    }

    pub(crate) fn into_parts(self) -> (Arc<T>, Option<LeaseGuard>) {
        (self.conn, self.guard)
    }
}

impl<T> Clone for Lease<T> {
    fn clone(&self) -> Self {
        Lease {
            conn: self.conn.clone(),
            guard: self.guard.clone(),
        }
    }
}

impl<T> Deref for Lease<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.conn
    }
}

type ArmReaper = Box<dyn Fn(u64, Arc<Notify>) -> JoinHandle<()> + Send + Sync>;

struct IdleReaper {
    target: Arc<dyn LeaseTarget>,
    arm: ArmReaper,
}

enum ReapAction<T> {
    Exit,
    WaitActive,
    SleepUntil(Instant),
    Reaped(Arc<T>),
}

/// A dial `offer_detached` started, for the task that runs it to `settle`.
pub(crate) struct Dial<T> {
    ticket: Ticket,
    done: watch::Sender<Outcome<T>>,
    mine: watch::Receiver<Outcome<T>>,
}

/// A node's one shared connection.
pub(crate) struct SessionSlot<T> {
    held: Mutex<Held<T>>,
    dialing: tokio::sync::Mutex<()>,
    reaper: Option<IdleReaper>,
}

struct Held<T> {
    resets: Resets,
    generation: u64,
    conn: Option<Arc<T>>,
    active_leases: usize,
    idle_since: Option<Instant>,
    idle_notify: Option<Arc<Notify>>,
    reaper: Option<JoinHandle<()>>,
    detached: Option<watch::Receiver<Outcome<T>>>,
}

impl<T> Drop for SessionSlot<T> {
    fn drop(&mut self) {
        if let Some(reaper) = lock(&self.held).reaper.take() {
            reaper.abort();
        }
    }
}

impl<T> Default for SessionSlot<T> {
    fn default() -> Self {
        SessionSlot {
            held: Mutex::new(Held {
                resets: Resets::default(),
                generation: 0,
                conn: None,
                active_leases: 0,
                idle_since: None,
                idle_notify: None,
                reaper: None,
                detached: None,
            }),
            dialing: tokio::sync::Mutex::default(),
            reaper: None,
        }
    }
}

impl<T: Send + Sync + 'static> SessionSlot<T> {
    /// Creates a slot whose adopted connections are reaped automatically once they have 0 active
    /// leases continuously for `idle_timeout` (Lean 4 `idle_reaping_overnight_dominance`).
    ///
    /// The idle reaper is armed atomically inside every successful slot adoption (`keep`,
    /// `adopt`, `offer`, `offer_leased`, and detached `settle`), including detached handshakes
    /// whose requesting caller timed out before completion.
    pub(crate) fn with_idle_reaper<F>(idle_timeout: Duration, tasks: Tasks, close: F) -> Arc<Self>
    where
        F: Fn(Arc<T>) + Send + Sync + 'static,
    {
        let close = Arc::new(close);
        Arc::new_cyclic(|me| {
            let target: Arc<dyn LeaseTarget> = Arc::new(me.clone());
            let weak_slot = me.clone();
            let arm: ArmReaper = Box::new(move |generation, notify| {
                let weak_slot = weak_slot.clone();
                let close = close.clone();
                tasks.spawn(async move {
                    loop {
                        let action = {
                            let Some(slot) = weak_slot.upgrade() else {
                                return;
                            };
                            slot.reap_step(generation, idle_timeout, Instant::now())
                        };
                        match action {
                            ReapAction::Exit => return,
                            ReapAction::WaitActive => notify.notified().await,
                            ReapAction::SleepUntil(deadline) => {
                                tokio::select! {
                                    () = tokio::time::sleep_until(deadline) => {}
                                    () = notify.notified() => {}
                                }
                            }
                            ReapAction::Reaped(conn) => {
                                close(conn);
                                return;
                            }
                        }
                    }
                })
            });
            SessionSlot {
                held: Mutex::new(Held {
                    resets: Resets::default(),
                    generation: 0,
                    conn: None,
                    active_leases: 0,
                    idle_since: None,
                    idle_notify: None,
                    reaper: None,
                    detached: None,
                }),
                dialing: tokio::sync::Mutex::default(),
                reaper: Some(IdleReaper { target, arm }),
            }
        })
    }
}

impl<T> SessionSlot<T> {
    fn install_locked(
        &self,
        held: &mut Held<T>,
        conn: Arc<T>,
        initial_leases: usize,
    ) -> Option<LeaseGuard> {
        if let Some(reaper) = held.reaper.take() {
            reaper.abort();
        }
        held.generation = held.generation.wrapping_add(1);
        let generation = held.generation;
        held.conn = Some(conn);
        held.active_leases = initial_leases;
        let Some(reaper) = &self.reaper else {
            held.idle_notify = None;
            held.idle_since = None;
            return None;
        };
        let notify = Arc::new(Notify::new());
        held.idle_notify = Some(notify.clone());
        held.idle_since = (initial_leases == 0).then(Instant::now);
        held.reaper = Some((reaper.arm)(generation, notify));
        (initial_leases > 0).then(|| LeaseGuard {
            target: reaper.target.clone(),
            generation,
        })
    }

    fn acquire_locked(&self, held: &mut Held<T>) -> Option<(LeaseGuard, Option<Arc<Notify>>)> {
        let reaper = self.reaper.as_ref()?;
        let was_idle = held.active_leases == 0;
        held.active_leases = held.active_leases.saturating_add(1);
        held.idle_since = None;
        let notify = was_idle.then(|| held.idle_notify.clone()).flatten();
        Some((
            LeaseGuard {
                target: reaper.target.clone(),
                generation: held.generation,
            },
            notify,
        ))
    }

    fn add_lease(&self, generation: u64) {
        let mut held = lock(&self.held);
        if held.generation == generation && held.conn.is_some() {
            held.active_leases = held.active_leases.saturating_add(1);
            held.idle_since = None;
        }
    }

    fn release_lease(&self, generation: u64) {
        let notify = {
            let mut held = lock(&self.held);
            if held.generation != generation || held.conn.is_none() {
                return;
            }
            held.active_leases = held.active_leases.saturating_sub(1);
            if held.active_leases == 0 {
                held.idle_since = Some(Instant::now());
                held.idle_notify.clone()
            } else {
                None
            }
        };
        if let Some(notify) = notify {
            notify.notify_one();
        }
    }

    fn lease_settled(&self, conn: Arc<T>, generation: u64) -> Lease<T> {
        if self.reaper.is_none() {
            return Lease::untracked(conn);
        }
        let (guard, notify) = {
            let mut held = lock(&self.held);
            if held.generation == generation
                && held
                    .conn
                    .as_ref()
                    .is_some_and(|kept| Arc::ptr_eq(kept, &conn))
            {
                match self.acquire_locked(&mut held) {
                    Some((guard, notify)) => (Some(guard), notify),
                    None => (None, None),
                }
            } else {
                (None, None)
            }
        };
        if let Some(notify) = notify {
            notify.notify_one();
        }
        Lease { conn, guard }
    }

    fn get_leased(&self, usable: impl Fn(&T) -> bool) -> (Option<Lease<T>>, Ticket) {
        let (result, notify) = {
            let mut held = lock(&self.held);
            let ticket = held.resets.ticket();
            let conn = held.conn.as_ref().filter(|conn| usable(conn)).cloned();
            match conn {
                Some(conn) => {
                    let (guard, notify) = match self.acquire_locked(&mut held) {
                        Some((guard, notify)) => (Some(guard), notify),
                        None => (None, None),
                    };
                    ((Some(Lease { conn, guard }), ticket), notify)
                }
                None => ((None, ticket), None),
            }
        };
        if let Some(notify) = notify {
            notify.notify_one();
        }
        result
    }

    fn adopt_leased(
        &self,
        ticket: Ticket,
        conn: Arc<T>,
        discard: impl FnOnce(Arc<T>),
    ) -> io::Result<Lease<T>> {
        let guard = {
            let mut held = lock(&self.held);
            if !held.resets.none_since(ticket) {
                drop(held);
                discard(conn);
                return Err(overtaken());
            }
            self.install_locked(&mut held, conn.clone(), 1)
        };
        Ok(Lease { conn, guard })
    }

    fn reap_step(&self, generation: u64, idle_timeout: Duration, now: Instant) -> ReapAction<T> {
        let mut held = lock(&self.held);
        if held.generation != generation || held.conn.is_none() {
            return ReapAction::Exit;
        }
        if held.active_leases > 0 {
            return ReapAction::WaitActive;
        }
        let since = *held.idle_since.get_or_insert(now);
        let elapsed = now.duration_since(since);
        if elapsed >= idle_timeout {
            held.generation = held.generation.wrapping_add(1);
            held.active_leases = 0;
            held.idle_since = None;
            held.idle_notify = None;
            held.reaper = None;
            return match held.conn.take() {
                Some(conn) => ReapAction::Reaped(conn),
                None => ReapAction::Exit,
            };
        }
        match since.checked_add(idle_timeout) {
            Some(deadline) => ReapAction::SleepUntil(deadline),
            None => ReapAction::WaitActive,
        }
    }

    /// The held connection if `usable` says it still is, and the ticket a dial for a new one
    /// starts with.
    pub(crate) fn get(&self, usable: impl Fn(&T) -> bool) -> (Option<Arc<T>>, Ticket) {
        let held = lock(&self.held);
        let conn = held.conn.as_ref().filter(|conn| usable(conn)).cloned();
        (conn, held.resets.ticket())
    }

    /// Holds `conn` unless a reset ran since `ticket`. On false the caller tears `conn` down.
    #[cfg(test)]
    pub(crate) fn keep(&self, ticket: Ticket, conn: &Arc<T>) -> bool {
        let mut held = lock(&self.held);
        if !held.resets.none_since(ticket) {
            return false;
        }
        let _ = self.install_locked(&mut held, conn.clone(), 0);
        true
    }

    /// The held connection if `usable` says it still is, or the one `establish` makes. One dial
    /// runs at a time, so the callers that wait for it take what it made.
    /// A barred dial bypasses the shared slot so it never reuses or seeds pooled carriers.
    pub(crate) async fn offer<F>(
        &self,
        cx: &DialCx<'_>,
        usable: impl Fn(&T) -> bool,
        establish: F,
        discard: impl FnOnce(Arc<T>),
    ) -> io::Result<Arc<T>>
    where
        F: AsyncFnOnce(&DialCx<'_>) -> io::Result<Arc<T>>,
    {
        self.offer_leased(cx, usable, establish, discard)
            .await
            .map(Lease::into_conn)
    }

    /// Like [`offer`](Self::offer), returning an active [`Lease`] that holds off idle reaping
    /// until dropped.
    pub(crate) async fn offer_leased<F>(
        &self,
        cx: &DialCx<'_>,
        usable: impl Fn(&T) -> bool,
        establish: F,
        discard: impl FnOnce(Arc<T>),
    ) -> io::Result<Lease<T>>
    where
        F: AsyncFnOnce(&DialCx<'_>) -> io::Result<Arc<T>>,
    {
        if cx.barred().is_some() {
            return establish(cx).await.map(Lease::untracked);
        }
        if let (Some(lease), _) = self.get_leased(&usable) {
            return Ok(lease);
        }
        let _turn = self.dialing.lock().await;
        let (held, ticket) = self.get_leased(&usable);
        if let Some(lease) = held {
            return Ok(lease);
        }
        let conn = establish(cx).await?;
        self.adopt_leased(ticket, conn, discard)
    }

    /// Like `offer`, but `start` spawns the dial with the [`Dial`] it then settles, so a caller that
    /// stops waiting after `wait` leaves it running for the next, as sing-quic's offer does. A reset
    /// detaches it: later callers start their own and the waiting ones get its failure.
    #[cfg(test)]
    pub(crate) async fn offer_detached(
        &self,
        usable: impl Fn(&T) -> bool,
        wait: Option<Duration>,
        start: impl FnOnce(Dial<T>),
    ) -> io::Result<Arc<T>> {
        self.offer_detached_leased(usable, wait, start)
            .await
            .map(Lease::into_conn)
    }

    /// Like `offer_detached`, returning an active [`Lease`] that holds off idle reaping until
    /// dropped.
    pub(crate) async fn offer_detached_leased(
        &self,
        usable: impl Fn(&T) -> bool,
        wait: Option<Duration>,
        start: impl FnOnce(Dial<T>),
    ) -> io::Result<Lease<T>> {
        let (mut outcome, dial) = {
            let mut held = lock(&self.held);
            if let Some(conn) = held.conn.as_ref().filter(|conn| usable(conn)).cloned() {
                let (guard, notify) = match self.acquire_locked(&mut held) {
                    Some((guard, notify)) => (Some(guard), notify),
                    None => (None, None),
                };
                drop(held);
                if let Some(notify) = notify {
                    notify.notify_one();
                }
                return Ok(Lease { conn, guard });
            }
            match &held.detached {
                Some(running) => (running.clone(), None),
                None => {
                    let (done, mine) = watch::channel(None);
                    held.detached = Some(mine.clone());
                    let ticket = held.resets.ticket();
                    let dial = Dial {
                        ticket,
                        done,
                        mine: mine.clone(),
                    };
                    (mine, Some(dial))
                }
            }
        };
        if let Some(dial) = dial {
            start(dial);
        }
        let settled = outcome.wait_for(Option::is_some);
        let settled = match wait {
            Some(left) => tokio::time::timeout(left, settled)
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?,
            None => settled.await,
        };
        match settled.map_err(|_| dropped())?.clone() {
            Some(Ok((conn, generation))) => Ok(self.lease_settled(conn, generation)),
            Some(Err(err)) => Err(shared(&err)),
            None => Err(dropped()),
        }
    }

    /// Keeps what `dial` made as `offer` would (including arming any configured idle reaper) and
    /// hands the outcome to its callers.
    pub(crate) fn settle(
        &self,
        dial: Dial<T>,
        made: io::Result<Arc<T>>,
        discard: impl FnOnce(Arc<T>),
    ) {
        let (outcome, rejected) = {
            let mut held = lock(&self.held);
            let (outcome, rejected) = match made {
                Ok(conn) => {
                    if held.resets.none_since(dial.ticket) {
                        let _ = self.install_locked(&mut held, conn.clone(), 0);
                        (Ok((conn, held.generation)), None)
                    } else {
                        (Err(Arc::new(overtaken())), Some(conn))
                    }
                }
                Err(err) => (Err(Arc::new(err)), None),
            };
            if held
                .detached
                .as_ref()
                .is_some_and(|running| running.same_channel(&dial.mine))
            {
                held.detached = None;
            }
            (outcome, rejected)
        };
        if let Some(conn) = rejected {
            discard(conn);
        }
        let _ = dial.done.send(Some(outcome));
    }

    #[cfg(test)]
    pub(crate) fn dialing_detached(&self) -> bool {
        lock(&self.held).detached.is_some()
    }

    #[cfg(test)]
    pub(crate) fn has_reaper(&self) -> bool {
        lock(&self.held).reaper.is_some()
    }

    #[cfg(test)]
    pub(crate) fn active_leases(&self) -> usize {
        lock(&self.held).active_leases
    }

    pub(crate) fn reset(&self) -> Option<Arc<T>> {
        let mut held = lock(&self.held);
        held.resets.bump();
        held.generation = held.generation.wrapping_add(1);
        held.active_leases = 0;
        held.idle_since = None;
        held.idle_notify = None;
        held.detached = None;
        if let Some(reaper) = held.reaper.take() {
            reaper.abort();
        }
        held.conn.take()
    }

    pub(crate) fn forget(&self, conn: &Arc<T>) {
        let mut held = lock(&self.held);
        if held
            .conn
            .as_ref()
            .is_some_and(|kept| Arc::ptr_eq(kept, conn))
        {
            held.generation = held.generation.wrapping_add(1);
            held.active_leases = 0;
            held.idle_since = None;
            held.idle_notify = None;
            if let Some(reaper) = held.reaper.take() {
                reaper.abort();
            }
            held.conn = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use concord_common::CoreError;

    #[test]
    fn a_connection_dialled_before_a_reset_is_not_kept() {
        let slot = SessionSlot::default();
        let (_, before) = slot.get(|_: &u8| true);
        assert!(slot.reset().is_none());
        assert!(!slot.keep(before, &Arc::new(1)));
        assert!(slot.get(|_| true).0.is_none());
        let (_, after) = slot.get(|_| true);
        assert!(slot.keep(after, &Arc::new(2)));
        assert_eq!(slot.get(|_| true).0.as_deref(), Some(&2));
        assert!(slot.get(|value| *value != 2).0.is_none());
    }

    #[test]
    fn forgetting_takes_out_only_the_connection_named() {
        let slot = SessionSlot::default();
        let (first, second) = (Arc::new(1u8), Arc::new(1u8));
        assert!(slot.keep(slot.get(|_| true).1, &first));
        slot.forget(&second);
        assert!(slot.get(|_| true).0.is_some());
        slot.forget(&first);
        assert!(slot.get(|_| true).0.is_none());
    }

    #[tokio::test]
    async fn callers_that_wait_take_what_the_one_dial_made() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, concord_common::Initiator::Other, None);
        let slot = SessionSlot::default();
        let dials = AtomicUsize::new(0);
        let (first, second) = tokio::join!(
            slot.offer(
                &cx,
                |_| true,
                async |_| {
                    dials.fetch_add(1, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                    Ok(Arc::new(7u8))
                },
                |_| {},
            ),
            slot.offer(
                &cx,
                |_| true,
                async |_| {
                    dials.fetch_add(1, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                    Ok(Arc::new(7u8))
                },
                |_| {},
            ),
        );
        assert!(Arc::ptr_eq(&first.unwrap(), &second.unwrap()));
        assert_eq!(dials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_dial_a_reset_overtook_is_discarded() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, concord_common::Initiator::Other, None);
        let slot = SessionSlot::default();
        let discarded = AtomicBool::new(false);
        let discard = |_| discarded.store(true, Ordering::SeqCst);
        let err = slot
            .offer(
                &cx,
                |_| true,
                async |_| {
                    slot.reset();
                    Ok(Arc::new(1u8))
                },
                discard,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(discarded.load(Ordering::SeqCst));
        assert!(slot.get(|_| true).0.is_none());
    }

    #[tokio::test]
    async fn a_detached_dial_outlives_the_caller_that_gave_up_and_serves_the_next() {
        let slot = Arc::new(SessionSlot::default());
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let runner = slot.clone();
        let start = move |dial: Dial<u8>| {
            tokio::spawn(async move {
                let _ = released.await;
                runner.settle(dial, Ok(Arc::new(3)), |_| {});
            });
        };
        let gave_up = slot
            .offer_detached(|_| true, Some(std::time::Duration::from_millis(10)), start)
            .await;
        assert_eq!(
            gave_up.err().map(|err| err.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        assert!(slot.dialing_detached());
        let waiting = slot.offer_detached(|_| true, None, |_| panic!("a second dial started"));
        let _ = release.send(());
        assert_eq!(*waiting.await.unwrap(), 3);
        assert!(!slot.dialing_detached());
        assert_eq!(slot.get(|_| true).0.as_deref(), Some(&3));
    }

    #[tokio::test]
    async fn a_reset_detaches_a_running_dial_and_fails_its_callers() {
        let slot = Arc::new(SessionSlot::default());
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let runner = slot.clone();
        let start = move |dial: Dial<u8>| {
            tokio::spawn(async move {
                let _ = released.await;
                runner.settle(dial, Ok(Arc::new(4)), |_| {});
            });
        };
        let waiting = tokio::spawn({
            let slot = slot.clone();
            async move { slot.offer_detached(|_| true, None, start).await }
        });
        while !slot.dialing_detached() {
            tokio::task::yield_now().await;
        }
        slot.reset();
        assert!(!slot.dialing_detached());
        let _ = release.send(());
        let err = waiting.await.unwrap().err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(slot.get(|_| true).0.is_none());
    }

    #[tokio::test]
    async fn a_barred_caller_bypasses_and_never_seeds_the_shared_slot() {
        use concord_common::mesh::TAILSCALE;
        let env = crate::testing::test_env();
        let open = DialCx::new(&env, concord_common::Initiator::Other, None);
        let barred = DialCx::new(&env, concord_common::Initiator::Other, None).barring(TAILSCALE);
        let slot = SessionSlot::default();
        let fresh = slot
            .offer(&barred, |_| true, async |_| Ok(Arc::new(7u8)), |_| {})
            .await
            .unwrap();
        assert_eq!(*fresh, 7);
        assert!(
            slot.get(|_| true).0.is_none(),
            "barred dial must not seed the pool"
        );

        let warm = slot
            .offer(&open, |_| true, async |_| Ok(Arc::new(9u8)), |_| {})
            .await
            .unwrap();
        assert_eq!(*warm, 9);
        let bypass = slot
            .offer(&barred, |_| true, async |_| Ok(Arc::new(11u8)), |_| {})
            .await
            .unwrap();
        assert_eq!(*bypass, 11, "barred dial must bypass warmed pooled carrier");
        assert_eq!(
            slot.get(|_| true).0.as_deref(),
            Some(&9),
            "warmed carrier stays intact"
        );

        let detached = Arc::new(SessionSlot::<u8>::default());
        let runner = detached.clone();
        let err = detached
            .offer_detached(
                |_| true,
                None,
                move |dial| {
                    runner.settle(
                        dial,
                        Err(CoreError::BarredNode(TAILSCALE.into()).into()),
                        |_| {},
                    );
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            CoreError::of(&err),
            Some(CoreError::BarredNode(_))
        ));
    }

    async fn settle_timers() {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn detached_settle_after_caller_timeout_arms_reaper_and_reaps_at_idle_timeout() {
        let closed = Arc::new(Mutex::new(Vec::<u8>::new()));
        let recorded = closed.clone();
        let timeout = Duration::from_secs(60);
        let slot = SessionSlot::with_idle_reaper(
            timeout,
            crate::testing::test_tasks(),
            move |conn: Arc<u8>| {
                lock(&recorded).push(*conn);
            },
        );
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let runner = slot.clone();
        let start = move |dial: Dial<u8>| {
            tokio::spawn(async move {
                let _ = released.await;
                runner.settle(dial, Ok(Arc::new(7)), |_| {});
            });
        };

        let gave_up = slot
            .offer_detached_leased(|_| true, Some(Duration::from_millis(10)), start)
            .await;
        assert_eq!(
            gave_up.err().map(|err| err.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        assert!(slot.dialing_detached());
        assert!(slot.get(|_| true).0.is_none());

        // Detached handshake completes AFTER the requesting caller timed out.
        let _ = release.send(());
        settle_timers().await;
        assert!(!slot.dialing_detached());
        assert_eq!(slot.get(|_| true).0.as_deref(), Some(&7));
        assert!(slot.has_reaper());
        assert_eq!(slot.active_leases(), 0);
        assert!(lock(&closed).is_empty());

        // Not reaped before full 60s idle window elapses.
        tokio::time::advance(Duration::from_secs(59)).await;
        settle_timers().await;
        assert_eq!(slot.get(|_| true).0.as_deref(), Some(&7));
        assert!(lock(&closed).is_empty());

        tokio::time::advance(Duration::from_millis(999)).await;
        settle_timers().await;
        assert_eq!(slot.get(|_| true).0.as_deref(), Some(&7));
        assert!(lock(&closed).is_empty());

        // Reaped strictly at 60s after detached settlement.
        tokio::time::advance(Duration::from_millis(1)).await;
        settle_timers().await;
        assert!(slot.get(|_| true).0.is_none());
        assert!(!slot.has_reaper());
        assert_eq!(*lock(&closed), vec![7]);
    }

    #[tokio::test(start_paused = true)]
    async fn active_stream_spanning_nearly_full_idle_timeout_reaps_60s_after_release() {
        let closed = Arc::new(Mutex::new(Vec::<u8>::new()));
        let recorded = closed.clone();
        let timeout = Duration::from_secs(60);
        let slot = SessionSlot::with_idle_reaper(
            timeout,
            crate::testing::test_tasks(),
            move |conn: Arc<u8>| {
                lock(&recorded).push(*conn);
            },
        );
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, concord_common::Initiator::Other, None);

        // Connection installed at t = 0s with 0 active leases.
        let (_, ticket) = slot.get(|_| true);
        assert!(slot.keep(ticket, &Arc::new(42)));
        settle_timers().await;

        // Stream A acquired at t = 1s and cloned (e.g. split read/write halves).
        tokio::time::advance(Duration::from_secs(1)).await;
        let lease_a = slot
            .offer_leased(
                &cx,
                |_| true,
                async |_| panic!("should reuse cached conn"),
                |_| {},
            )
            .await
            .unwrap();
        let lease_b = lease_a.clone();
        assert_eq!(slot.active_leases(), 2);

        // First half drops at t = 30s -> still active (`active_leases == 1`), idle clock not started.
        tokio::time::advance(Duration::from_secs(29)).await;
        drop(lease_a);
        settle_timers().await;
        assert_eq!(slot.active_leases(), 1);
        assert!(lock(&closed).is_empty());

        // Second half drops at t = 59s -> `1 -> 0` transition starts idle clock at t = 59s.
        tokio::time::advance(Duration::from_secs(29)).await;
        drop(lease_b);
        settle_timers().await;
        assert_eq!(slot.active_leases(), 0);

        // At t = 61s (2s after release): MUST NOT be reaped!
        tokio::time::advance(Duration::from_secs(2)).await;
        settle_timers().await;
        assert_eq!(slot.get(|_| true).0.as_deref(), Some(&42));
        assert!(lock(&closed).is_empty());

        // At t = 118.999s (59.999s after release): STILL NOT reaped!
        tokio::time::advance(Duration::from_secs(57) + Duration::from_millis(999)).await;
        settle_timers().await;
        assert_eq!(slot.get(|_| true).0.as_deref(), Some(&42));
        assert!(lock(&closed).is_empty());

        // At t = 119s (strictly 60s after release at t = 59s, zero polling drift): REAPED!
        tokio::time::advance(Duration::from_millis(1)).await;
        settle_timers().await;
        assert!(slot.get(|_| true).0.is_none());
        assert_eq!(*lock(&closed), vec![42]);
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_deadline_arbitrates_acquisition_and_reaping_atomically() {
        let closed = Arc::new(Mutex::new(Vec::<u8>::new()));
        let recorded = closed.clone();
        let timeout = Duration::from_secs(60);
        let slot = SessionSlot::with_idle_reaper(
            timeout,
            crate::testing::test_tasks(),
            move |conn: Arc<u8>| {
                lock(&recorded).push(*conn);
            },
        );

        // Case A: Acquisition wins the lock right at the expiry deadline `t0 + 60s`.
        let (_, ticket) = slot.get(|_| true);
        assert!(slot.keep(ticket, &Arc::new(10)));
        let (gen_a, start_a) = {
            let held = lock(&slot.held);
            (held.generation, held.idle_since.unwrap())
        };
        let (lease_a, _) = slot.get_leased(|_| true);
        let lease_a = lease_a.unwrap();
        assert_eq!(slot.active_leases(), 1);
        assert!(matches!(
            slot.reap_step(gen_a, timeout, start_a + timeout),
            ReapAction::WaitActive
        ));
        assert_eq!(slot.get(|_| true).0.as_deref(), Some(&10));
        assert!(lock(&closed).is_empty());

        // Advance well past original 60s deadline while lease_a stays held -> never reaped.
        tokio::time::advance(Duration::from_secs(65)).await;
        settle_timers().await;
        assert_eq!(slot.get(|_| true).0.as_deref(), Some(&10));
        assert!(lock(&closed).is_empty());

        // Dropping lease_a at t = 65s reaps strictly at t = 125s.
        drop(lease_a);
        settle_timers().await;
        tokio::time::advance(Duration::from_secs(59)).await;
        settle_timers().await;
        assert_eq!(slot.get(|_| true).0.as_deref(), Some(&10));
        tokio::time::advance(Duration::from_secs(1)).await;
        settle_timers().await;
        assert!(slot.get(|_| true).0.is_none());
        assert_eq!(*lock(&closed), vec![10]);

        // Case B: Reaper wins the lock right at the expiry deadline `t1 + 60s`.
        let (_, ticket) = slot.get(|_| true);
        let conn_b = Arc::new(11);
        assert!(slot.keep(ticket, &conn_b));
        let (gen_b, start_b) = {
            let held = lock(&slot.held);
            (held.generation, held.idle_since.unwrap())
        };
        match slot.reap_step(gen_b, timeout, start_b + timeout) {
            ReapAction::Reaped(reaped) => assert_eq!(*reaped, 11),
            _ => panic!("expected idle connection to be reaped at exact deadline"),
        }
        assert!(slot.get_leased(|_| true).0.is_none());
        // A late detached-caller lease for the reaped generation must not corrupt active_leases.
        let late = slot.lease_settled(conn_b, gen_b);
        assert_eq!(slot.active_leases(), 0);
        drop(late);
        assert_eq!(slot.active_leases(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn slot_replacement_and_reset_retire_old_reaper_without_affecting_new_generation() {
        let closed = Arc::new(Mutex::new(Vec::<u8>::new()));
        let recorded = closed.clone();
        let timeout = Duration::from_secs(60);
        let slot = SessionSlot::with_idle_reaper(
            timeout,
            crate::testing::test_tasks(),
            move |conn: Arc<u8>| {
                lock(&recorded).push(*conn);
            },
        );
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, concord_common::Initiator::Other, None);

        // Gen 1 adopted at t = 0s, released at t = 0s (would reap at t = 60s).
        let lease1 = slot
            .offer_leased(&cx, |_| true, async |_| Ok(Arc::new(1)), |_| {})
            .await
            .unwrap();
        drop(lease1);
        settle_timers().await;

        // At t = 40s, replace Gen 1 with Gen 2 (via offer_leased with unusable predicate).
        tokio::time::advance(Duration::from_secs(40)).await;
        let lease2 = slot
            .offer_leased(&cx, |v| *v != 1, async |_| Ok(Arc::new(2)), |_| {})
            .await
            .unwrap();
        let stale_gen2 = lease2.clone();
        drop(lease2);
        settle_timers().await;

        // At t = 65s (past Gen 1's 60s deadline): Gen 2 is untouched and old reaper exited.
        tokio::time::advance(Duration::from_secs(25)).await;
        settle_timers().await;
        assert_eq!(slot.get(|_| true).0.as_deref(), Some(&2));
        assert!(lock(&closed).is_empty());

        // At t = 70s, replace Gen 2 with Gen 3 via `keep` while `stale_gen2` is still held.
        tokio::time::advance(Duration::from_secs(5)).await;
        let (_, ticket) = slot.get(|_| true);
        assert!(slot.keep(ticket, &Arc::new(3)));
        settle_timers().await;

        // Dropping `stale_gen2` at t = 80s must not touch Gen 3's lease count or idle clock.
        tokio::time::advance(Duration::from_secs(10)).await;
        drop(stale_gen2);
        settle_timers().await;
        assert_eq!(slot.active_leases(), 0);

        // Gen 3 reaps strictly at t = 70s + 60s = 130s (NOT delayed to t = 80s + 60s = 140s).
        tokio::time::advance(Duration::from_secs(49)).await;
        settle_timers().await;
        assert_eq!(slot.get(|_| true).0.as_deref(), Some(&3));
        tokio::time::advance(Duration::from_secs(1)).await;
        settle_timers().await;
        assert!(slot.get(|_| true).0.is_none());
        assert_eq!(*lock(&closed), vec![3]);

        // Reset cancels Gen 4's reaper and never affects Gen 5.
        let lease4 = slot
            .offer_leased(&cx, |_| true, async |_| Ok(Arc::new(4)), |_| {})
            .await
            .unwrap();
        drop(lease4);
        settle_timers().await;
        tokio::time::advance(Duration::from_secs(30)).await;
        assert_eq!(slot.reset().as_deref(), Some(&4));
        assert!(!slot.has_reaper());

        let lease5 = slot
            .offer_leased(&cx, |_| true, async |_| Ok(Arc::new(5)), |_| {})
            .await
            .unwrap();
        drop(lease5);
        settle_timers().await;

        // Past Gen 4's original 60s deadline (35s later) -> Gen 5 still alive.
        tokio::time::advance(Duration::from_secs(35)).await;
        settle_timers().await;
        assert_eq!(slot.get(|_| true).0.as_deref(), Some(&5));
        assert_eq!(*lock(&closed), vec![3]);

        // At 60s after Gen 5's release (25s later) -> Gen 5 reaped.
        tokio::time::advance(Duration::from_secs(25)).await;
        settle_timers().await;
        assert!(slot.get(|_| true).0.is_none());
        assert_eq!(*lock(&closed), vec![3, 5]);
    }
}
