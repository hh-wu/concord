mod dispatch;
mod rx;
#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test setup and assertions")]
mod shutdown_tests;
mod tx;

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use concord_common::Tasks;
use concord_netstack::frag::Reassembler;
use concord_netstack::wire::L4Checksum;
use concord_netstack::{
    MIN_FLOW_CAPACITY, POOL_LIMIT, POOL_LIMIT_MIN, StackConfig, TcpConfig, TcpStack,
};
use concord_platform::SparseBuf;
use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::time::Sleep;
use tokio_util::sync::CancellationToken;

use super::own_wake::OwnWake;
use super::pool::{Slot, TxPool};
use super::queues::Queues;
use super::replies::ReplySources;
use super::reply_packet::most_reply_slots;
use super::stats::report;
use super::udp::{TABLE_LIMIT, UdpTable};
use super::{DnsConfig, FlowSink, StackOptions};
use crate::device::{Device, MAX_BATCH};
use tx::{BlockedFrame, DeviceEgress, PoolEgress};

const RX_BATCH: usize = 64;
const RX_BATCH_START: usize = 8;
/// Bytes a round reads before the stack answers them, as sing-tun ends a read burst: an
/// upload's ACKs go out while the sender still has window, not after the device runs dry.
const ROUND_READ_BYTES: usize = 1 << 20;
const SWEEP_INTERVAL: u64 = 30_000_000;
const RX_BUFFER: usize = 65_536 + 10;
const MAX_FRAME: usize = 65_535;

fn tx_pool_slots(mtu: usize) -> usize {
    MAX_BATCH.max(most_reply_slots(mtu))
}

fn udp_table_limit(queue: &QueueRole) -> usize {
    match queue {
        QueueRole::Single => TABLE_LIMIT,
        QueueRole::Multi { index, queues } => {
            let count = queues.len().max(1);
            (TABLE_LIMIT / count + usize::from(*index < TABLE_LIMIT % count)).max(1)
        }
    }
}

enum QueueRole {
    Single,
    Multi { index: usize, queues: Arc<Queues> },
}

pub(super) struct Prepared<D> {
    dev: D,
    ready: Option<tokio::sync::oneshot::Sender<()>>,
}

pub(super) fn prepare<D: Device>(dev: D) -> io::Result<Vec<Prepared<D>>> {
    dev.into_queues()
        .into_iter()
        .map(|dev| {
            let dev = dev.prepare()?;
            Ok(Prepared { dev, ready: None })
        })
        .collect()
}

impl<D> Prepared<D> {
    pub fn ready(&mut self) -> tokio::sync::oneshot::Receiver<()> {
        let (sent, received) = tokio::sync::oneshot::channel();
        self.ready = Some(sent);
        received
    }
}

pub(super) async fn run<D: Device>(
    options: StackOptions,
    dev: D,
    sink: Arc<dyn FlowSink>,
    stop: CancellationToken,
) -> io::Result<()> {
    run_prepared(options, prepare(dev)?, sink, stop).await
}

pub(super) async fn run_prepared<D: Device>(
    options: StackOptions,
    devs: Vec<Prepared<D>>,
    sink: Arc<dyn FlowSink>,
    stop: CancellationToken,
) -> io::Result<()> {
    let count = devs.len();
    if count <= 1 {
        let Some(dev) = devs.into_iter().next() else {
            return Ok(());
        };
        return run_queue(options, dev, sink, stop, QueueRole::Single).await;
    }
    let queues = Arc::new(Queues::new(count));
    let stop = stop.child_token();
    let _cancel = stop.clone().drop_guard();
    let mut running = FuturesUnordered::new();
    for (index, dev) in devs.into_iter().enumerate() {
        let options = StackOptions {
            max_tcp_flows: (options.max_tcp_flows / count)
                .max(MIN_FLOW_CAPACITY.min(options.max_tcp_flows)),
            ..options.clone()
        };
        running.push(options.tasks.clone().spawn_returning(run_queue(
            options,
            dev,
            Arc::clone(&sink),
            stop.clone(),
            QueueRole::Multi {
                index,
                queues: Arc::clone(&queues),
            },
        )));
    }
    let mut result = Ok(());
    while let Some(joined) = running.next().await {
        if let Err(err) = joined
            .map_err(io::Error::other)
            .and_then(|done| done.unwrap_or(Ok(())))
            && result.is_ok()
        {
            result = Err(err);
            stop.cancel();
        }
    }
    result
}

async fn run_queue<D: Device>(
    options: StackOptions,
    prepared: Prepared<D>,
    sink: Arc<dyn FlowSink>,
    stop: CancellationToken,
    queue: QueueRole,
) -> io::Result<()> {
    let Prepared { dev, ready } = prepared;
    let stop = stop.child_token();
    let cancelled = stop.clone();
    let work = move || async move {
        let driver = Driver::new(options, dev, sink, queue);
        drive(driver, stop, ready).await
    };
    let _cancel = cancelled.drop_guard();
    work().await
}

async fn drive<D: Device>(
    mut driver: Driver<D>,
    stop: CancellationToken,
    mut ready: Option<tokio::sync::oneshot::Sender<()>>,
) -> io::Result<()> {
    let mut cancelled = Box::pin(stop.cancelled_owned());
    let (own, waker) = OwnWake::new();
    loop {
        let error = poll_fn(|task| {
            if cancelled.as_mut().poll(task).is_ready() {
                return Poll::Ready(Ok(None));
            }
            let cx = &mut Context::from_waker(&waker);
            if let Poll::Ready(Err(error)) =
                own.before_pass(task.waker(), || driver.dev.poll_io(cx))
            {
                return Poll::Ready(Err(poller_error(error)));
            }
            if let Poll::Ready(error) = driver.poll_run(cx) {
                return Poll::Ready(Ok(Some(error)));
            }
            // Cooperative Pending already schedules another poll; it is not an empty I/O set.
            let busy = !driver.drained || !tokio::task::coop::has_budget_remaining();
            match driver.dev.set_busy(busy) {
                Ok(true) => {
                    driver.replies.requeue();
                    cx.waker().wake_by_ref();
                }
                Err(error) => return Poll::Ready(Err(poller_error(error))),
                Ok(false) => {}
            }
            if !busy && let Poll::Ready(outcome) = driver.dev.poll_park(cx) {
                if let Err(error) = outcome {
                    return Poll::Ready(Err(poller_error(error)));
                }
                cx.waker().wake_by_ref();
            }
            if let Some(ready) = ready.take() {
                let _ = ready.send(());
            }
            Poll::Pending
        })
        .await?;
        let Some(error) = error else { return Ok(()) };
        if !recoverable_read(&error) {
            return Err(io::Error::new(
                error.kind(),
                format!("tun device read failed: {error}"),
            ));
        }
        // An admitted owner can stop a retrying stack. A start still waiting for readiness cannot.
        if let Some(ready) = ready.take() {
            let _ = ready.send(());
        }
        let delay = driver.read_retry;
        tracing::debug!(%error, ?delay, "retrying tun read");
        tokio::select! {
            biased;
            _ = &mut cancelled => return Ok(()),
            _ = tokio::time::sleep(delay) => {}
        }
        driver.read_retry = (delay * 2).min(READ_RETRY_MAX);
    }
}

fn poller_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("tun poller failed: {error}"))
}

const READ_RETRY_INITIAL: Duration = Duration::from_millis(5);
const READ_RETRY_MAX: Duration = Duration::from_secs(1);

fn recoverable_read(error: &io::Error) -> bool {
    use io::ErrorKind::{Interrupted, OutOfMemory, WouldBlock};
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ENOBUFS) {
        return true;
    }
    #[cfg(windows)]
    if error.raw_os_error() == Some(windows_sys::Win32::Networking::WinSock::WSAENOBUFS) {
        return true;
    }
    matches!(error.kind(), Interrupted | OutOfMemory | WouldBlock)
}

struct Driver<D: Device> {
    dev: D,
    tcp: TcpStack,
    pool: Arc<TxPool>,
    sink: Arc<dyn FlowSink>,
    handlers: Tasks,
    dns: Option<Arc<DnsConfig>>,
    udp: UdpTable,
    replies: ReplySources,
    fragments: Reassembler,
    reassembled: Vec<u8>,
    inflight: VecDeque<Slot>,
    blocked_frame: Option<BlockedFrame>,
    /// Room for one batch of reads: a batch's TCP payload goes to attached sockets straight
    /// from here when the batch ends.
    rx_buf: SparseBuf,
    rx_stride: usize,
    rx_extended: bool,
    rx_receive_epoch: u64,
    read_retry: Duration,
    /// `recvmsg_x` walks every slot it is handed, so the batch follows what the device delivers.
    rx_batch: usize,
    options: StackOptions,
    sleep: Option<Pin<Box<Sleep>>>,
    next_sweep: Option<u64>,
    idle_trimmed: bool,
    queue: QueueRole,
    tcp_reported: usize,
    udp_reported: usize,
    drained: bool,
}

impl<D: Device> Drop for Driver<D> {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl<D: Device> Driver<D> {
    fn new(options: StackOptions, dev: D, sink: Arc<dyn FlowSink>, queue: QueueRole) -> Self {
        let mtu = options.mtu.clamp(576, 65_535);
        let device_batch = D::BATCH.clamp(1, MAX_BATCH);
        let rx_stride = if device_batch == 1 { RX_BUFFER } else { mtu };
        let (checksum, segment_limit) = if dev.checksum_offload() {
            (L4Checksum::Pseudo, dev.segment_limit())
        } else {
            (L4Checksum::Full, 0)
        };
        let slots = tx_pool_slots(mtu);
        let stats = Arc::clone(&options.stats);
        let pool = TxPool::new(slots, mtu, Arc::clone(&stats));
        let pool = Arc::new(pool.with_offload(checksum, segment_limit));
        let udp_timeout = i64::try_from(options.udp_timeout.as_micros()).unwrap_or(i64::MAX);
        let pool_limit = match &queue {
            QueueRole::Single => POOL_LIMIT,
            QueueRole::Multi { queues, .. } => (POOL_LIMIT / queues.len()).max(POOL_LIMIT_MIN),
        };
        let mut tcp = TcpStack::new(StackConfig {
            tcp: TcpConfig {
                mtu,
                congestion: options.congestion,
                ..TcpConfig::default()
            },
            max_connections: options.max_tcp_flows,
            pool_limit,
            ..StackConfig::default()
        })
        .with_socket_owner(dev.socket_owner());
        if let QueueRole::Multi { index, queues } = &queue {
            tcp.set_flow_owner(queues.flow_owner(*index));
        }
        let mut replies = ReplySources::new(Arc::clone(&pool), mtu, Arc::clone(&stats));
        replies.watch_with(dev.socket_watcher());
        let udp_limit = udp_table_limit(&queue);
        Driver {
            dev,
            tcp,
            udp: UdpTable::new(udp_timeout, Arc::clone(&pool), replies.queue(), mtu)
                .with_limit(udp_limit),
            replies,
            pool,
            sink,
            handlers: options.tasks.clone(),
            dns: options.dns.clone(),
            fragments: Reassembler::default(),
            reassembled: Vec::new(),
            inflight: VecDeque::with_capacity(device_batch),
            blocked_frame: None,
            rx_buf: SparseBuf::zeroed(rx_stride * RX_BATCH),
            rx_stride,
            rx_extended: false,
            rx_receive_epoch: 0,
            read_retry: READ_RETRY_INITIAL,
            rx_batch: device_batch.min(RX_BATCH_START),
            options: StackOptions { mtu, ..options },
            sleep: None,
            next_sweep: None,
            idle_trimmed: true,
            queue,
            tcp_reported: 0,
            udp_reported: 0,
            drained: true,
        }
    }

    fn poll_run(&mut self, cx: &mut Context<'_>) -> Poll<io::Error> {
        self.pool.register_driver(cx.waker());
        self.tcp.register_waker(cx.waker());
        if let QueueRole::Multi { index, queues } = &self.queue {
            queues.register(*index, cx.waker());
        }
        let mut busy = true;
        let mut first = true;
        let mut deadline = None;
        let mut replies_left = false;
        let mut read_error = None;
        // A pass ends when Tokio's cooperative budget does: every device read and write draws on
        // it, as Tokio's own I/O does, and `drive` schedules the next pass while it is spent.
        while busy && tokio::task::coop::has_budget_remaining() {
            self.udp.set_now(self.tcp.now());
            let sink = Arc::clone(&self.sink);
            let mut drained = Ok(false);
            sink.udp_round(&mut || {
                drained = self.drain_rx(cx).map(|read| self.drain_handoffs() | read);
            });
            // Once a poll, after the first TUN reads, as sing-tun dispatches socket events once a
            // run loop (`stack_go_engine.go:283-298`).
            if std::mem::take(&mut first) {
                replies_left = self.replies.drain();
            }
            let mut egress = PoolEgress::new(&self.pool, &self.dev, self.tx_empty());
            deadline = self.tcp.poll(&mut egress);
            self.announce();
            busy = self.flush(cx);
            match drained {
                Ok(read) => busy |= read,
                Err(err) => {
                    read_error = Some(err);
                    break;
                }
            }
            busy |= self.blocked_frame.is_none()
                && self.tcp.has_blocked()
                && self.pool.free_count() > 0;
        }
        let now = self.tcp.now();
        self.fragments.expire(now);
        if self.next_sweep.is_some_and(|at| now >= at) {
            let now_i = i64::try_from(now).unwrap_or(i64::MAX);
            self.udp.sweep(now_i);
            report(
                &self.pool.stats.udp_sessions,
                &mut self.udp_reported,
                self.udp.len(),
            );
            if let QueueRole::Multi { index, queues } = &self.queue {
                queues.retain(*index, |(local, remote)| self.tcp.owns(*local, *remote));
            }
            self.next_sweep = None;
        }
        // When empty, trim this driver's own `ChunkPool` free-list once and disarm the 30s sweep
        // timer so an idle TUN stack incurs 0 periodic CPU wakeups (global proxy pools are trimmed
        // separately on memory pressure via `Engine::set_pressure`).
        let idle = self.tcp.is_empty() && self.udp.len() == 0 && self.fragments.is_empty();
        if idle {
            self.next_sweep = None;
            if !self.idle_trimmed {
                if let QueueRole::Multi { index, queues } = &self.queue {
                    queues.retain(*index, |(local, remote)| self.tcp.owns(*local, *remote));
                }
                self.tcp.trim_pool();
                self.idle_trimmed = true;
            }
        } else {
            self.idle_trimmed = false;
            if self.next_sweep.is_none() {
                self.next_sweep = Some(now + SWEEP_INTERVAL);
            }
        }
        report(
            &self.pool.stats.tcp_active,
            &mut self.tcp_reported,
            self.tcp.len(),
        );
        self.retire_rx();
        if let Some(error) = read_error {
            return Poll::Ready(error);
        }
        // Nothing else wakes a source `drain` found no room for once the writes above free it.
        busy |= replies_left || self.replies.servable();
        self.drained = !busy;
        if busy {
            cx.waker().wake_by_ref();
        } else {
            self.arm_timer(cx, deadline);
        }
        Poll::Pending
    }

    fn arm_timer(&mut self, cx: &mut Context<'_>, deadline: Option<u64>) {
        let next = [
            deadline,
            self.fragments.next_deadline(),
            self.blocked_frame.as_ref().map(|frame| frame.deadline),
            self.next_sweep,
        ]
        .into_iter()
        .flatten()
        .min();
        let Some(next) = next else {
            self.sleep = None;
            return;
        };
        let instant = self.tcp.instant_at(next);
        let sleep = match &mut self.sleep {
            Some(sleep) => {
                sleep.as_mut().reset(instant);
                sleep
            }
            None => self
                .sleep
                .insert(Box::pin(tokio::time::sleep_until(instant))),
        };
        if sleep.as_mut().poll(cx).is_ready() {
            cx.waker().wake_by_ref();
        }
    }

    /// The pool closes first, so the flush sends only what is already queued however fast
    /// other writers fill it. Runs outside the coop budget: `Drop` may come from a task that
    /// has spent it, and the device refuses a write charged to a spent budget.
    fn shutdown(&mut self) {
        self.pool.close();
        {
            let stop = std::pin::pin!(tokio::task::coop::unconstrained(poll_fn(|cx| {
                self.flush(cx);
                let checksum = self.pool.checksum;
                let mut egress = DeviceEgress::new(&self.dev, checksum, self.options.mtu);
                self.tcp.shutdown(&mut egress);
                Poll::Ready(())
            })));
            let _ = stop.poll(&mut Context::from_waker(Waker::noop()));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test setup and assertions")]
mod owner_tests {
    use std::sync::atomic::{AtomicU8, Ordering};

    use super::*;
    use tokio::io::AsyncReadExt;

    struct Silent;
    impl Device for Silent {
        fn poll_recv(&self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn poll_send(&self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
    }
    struct Idle;
    impl FlowSink for Idle {
        fn tcp(&self, _: concord_common::FlowKey, _: concord_common::BoxStream) {}
        fn udp(&self, _: concord_common::FlowKey, _: &[u8], _: &Arc<dyn concord_common::UdpReply>) {
        }
    }

    #[test]
    fn only_temporary_device_read_errors_can_retry() {
        use io::ErrorKind::*;
        for kind in [Interrupted, OutOfMemory, WouldBlock] {
            assert!(recoverable_read(&kind.into()));
        }
        #[cfg(unix)]
        assert!(recoverable_read(&io::Error::from_raw_os_error(
            libc::ENOBUFS
        )));
        for kind in [BrokenPipe, UnexpectedEof, PermissionDenied, Other] {
            assert!(!recoverable_read(&kind.into()));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn idle_tun_driver_disarms_timer_and_trims_pool_when_empty() {
        let mut driver = Driver::new(
            StackOptions::new(Tasks::current(Default::default(), Default::default())),
            Silent,
            Arc::new(Idle),
            QueueRole::Single,
        );
        driver.tcp.seed_cached_chunk();
        assert!(driver.tcp.cached_chunks() > 0);
        driver.idle_trimmed = false;
        driver.next_sweep = Some(SWEEP_INTERVAL);

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(driver.poll_run(&mut cx).is_pending());
        assert!(
            driver.sleep.is_none(),
            "idle TUN driver must disarm Tokio sleep timer completely"
        );
        assert!(driver.next_sweep.is_none());
        assert!(driver.idle_trimmed);
        assert_eq!(
            driver.tcp.cached_chunks(),
            0,
            "idle TUN driver must trim ChunkPool back to 0 cached chunks"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn read_backoff_doubles_caps_and_resets_after_recovery() {
        use futures_util::poll;
        use tokio::time::advance;

        struct Reads(Arc<AtomicU8>);

        impl Device for Reads {
            fn poll_recv(&self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
                match self.0.fetch_add(1, Ordering::SeqCst) {
                    0 | 11 | 14 => Poll::Pending,
                    13 | 16 => Poll::Ready(Ok(1)),
                    1..=10 | 12 | 15 | 17 => Poll::Ready(Err(io::ErrorKind::OutOfMemory.into())),
                    _ => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                }
            }
            fn poll_send(&self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
        }
        let reads = Arc::new(AtomicU8::new(0));
        let driver = Driver::new(
            StackOptions::new(Tasks::current(Default::default(), Default::default())),
            Reads(reads.clone()),
            Arc::new(Idle),
            QueueRole::Single,
        );
        let mut task = std::pin::pin!(drive(driver, CancellationToken::new(), None));
        assert!(poll!(&mut task).is_pending());
        assert!(poll!(&mut task).is_pending());
        for ms in [5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000] {
            let before = reads.load(Ordering::SeqCst);
            advance(Duration::from_millis(ms - 1)).await;
            assert!(poll!(&mut task).is_pending());
            assert_eq!(reads.load(Ordering::SeqCst), before);
            advance(Duration::from_millis(1)).await;
            assert!(poll!(&mut task).is_pending());
            assert_eq!(reads.load(Ordering::SeqCst), before + 1);
        }
        assert!(poll!(&mut task).is_pending());
        // Read 11 was Pending. With no data the next error still waits a full second.
        assert_eq!(reads.load(Ordering::SeqCst), 13);
        advance(Duration::from_millis(999)).await;
        assert!(poll!(&mut task).is_pending());
        assert_eq!(reads.load(Ordering::SeqCst), 13);
        advance(Duration::from_millis(1)).await;
        // Success and another error can occur in consecutive bursts or in the same one.
        assert!(poll!(&mut task).is_pending());
        assert_eq!(reads.load(Ordering::SeqCst), 16);
        advance(Duration::from_millis(5)).await;
        assert!(poll!(&mut task).is_pending());
        assert_eq!(reads.load(Ordering::SeqCst), 18);
        advance(Duration::from_millis(5)).await;
        let Poll::Ready(Err(error)) = poll!(&mut task) else {
            panic!("retry delay did not reset")
        };
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[derive(Clone, Default)]
    struct Starved(Arc<std::sync::Mutex<Vec<Vec<u8>>>>);

    impl Device for Starved {
        fn poll_recv(&self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::ErrorKind::OutOfMemory.into()))
        }

        fn poll_send(&self, _: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
            concord_common::sync::lock(&self.0).push(packet.to_vec());
            Poll::Ready(Ok(packet.len()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn persistent_temporary_errors_leave_the_owner_free_to_stop() {
        let device = Starved::default();
        let driver = Driver::new(
            StackOptions::new(Tasks::current(Default::default(), Default::default())),
            device.clone(),
            Arc::new(Idle),
            QueueRole::Single,
        );
        let mut reply = driver.pool.take_free().unwrap();
        reply.len = 1;
        driver.pool.push_filled(reply);
        let stop = CancellationToken::new();
        let (ready, mut started) = tokio::sync::oneshot::channel();
        let mut task = std::pin::pin!(drive(driver, stop.clone(), Some(ready)));
        assert!(futures_util::poll!(&mut task).is_pending());
        assert_eq!(started.try_recv(), Ok(()));
        assert_eq!(concord_common::sync::lock(&device.0).len(), 1);
        stop.cancel();
        assert!(matches!(
            futures_util::poll!(&mut task),
            Poll::Ready(Ok(()))
        ));
    }

    #[tokio::test]
    async fn a_read_error_still_dispatches_a_registered_reply_source() {
        use concord_common::{Address, Replies, ReplyOut, ReplySource};
        use concord_netstack::wire::{Parsed, parse_packet, parse_udp};

        struct Answer;
        impl ReplySource for Answer {
            fn poll_replies(&self, _: &mut Context<'_>, out: &mut dyn ReplyOut) -> Poll<Replies> {
                out.put(b"answer", &Address::Socket("192.0.2.1:53".parse().unwrap()))
                    .unwrap();
                Poll::Ready(Replies::Ended)
            }
        }

        let mut driver = Driver::new(
            StackOptions::new(Tasks::current(Default::default(), Default::default())),
            Starved::default(),
            Arc::new(Idle),
            QueueRole::Single,
        );
        driver
            .replies
            .queue()
            .upgrade()
            .unwrap()
            .adopt("10.0.0.2:5000".parse().unwrap(), Arc::new(Answer));
        assert!(
            driver
                .poll_run(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        );
        let frames = concord_common::sync::lock(&driver.dev.0);
        assert_eq!(frames.len(), 1);
        let Ok(Parsed::Packet(ip)) = parse_packet(&frames[0]) else {
            panic!("invalid reply packet")
        };
        let udp = parse_udp(&ip).unwrap();
        assert_eq!((udp.src_port, udp.dst_port), (53, 5000));
        assert_eq!(udp.payload, b"answer");
    }

    #[tokio::test(start_paused = true)]
    async fn persistent_read_errors_still_expire_fragments_sessions_and_queue_owners() {
        let queues = Arc::new(Queues::new(2));
        let local = "10.0.0.1:5000".parse().unwrap();
        let key = (local, "192.0.2.1:443".parse().unwrap());
        for role in [
            QueueRole::Single,
            QueueRole::Multi {
                index: 0,
                queues: queues.clone(),
            },
        ] {
            let mut options =
                StackOptions::new(Tasks::current(Default::default(), Default::default()));
            options.udp_timeout = Duration::from_secs(1);
            if matches!(role, QueueRole::Multi { .. }) {
                assert_eq!(queues.claim(key, 0).owner, 0);
            }
            let mut driver = Driver::new(options, Starved::default(), Arc::new(Idle), role);
            driver.udp.reply_for(local);
            assert!(
                !driver
                    .fragments
                    .push(&fragment(1), driver.tcp.now(), &mut Vec::new())
            );
            let mut cx = Context::from_waker(Waker::noop());
            assert!(driver.poll_run(&mut cx).is_ready());
            assert_eq!(driver.fragments.len(), 1);
            assert_eq!(driver.udp.len(), 1);
            let expiry = driver.fragments.next_deadline().unwrap();
            tokio::time::advance(Duration::from_micros(expiry)).await;
            assert!(driver.poll_run(&mut cx).is_ready());
            assert!(driver.fragments.is_empty());
            assert_eq!(driver.udp.len(), 1);
            if matches!(driver.queue, QueueRole::Multi { .. }) {
                assert_eq!(queues.owner(&key), Some(0));
            }
            tokio::time::advance(Duration::from_micros(SWEEP_INTERVAL - expiry)).await;
            assert!(driver.poll_run(&mut cx).is_ready());
            assert_eq!(driver.udp.len(), 0);
            assert_eq!(queues.owner(&key), None);
        }
    }

    #[tokio::test]
    async fn a_source_left_without_slots_is_polled_once_the_writes_free_them() {
        struct Writes(bool);
        impl Device for Writes {
            fn poll_recv(&self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
            fn poll_send(&self, _: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
                if self.0 {
                    Poll::Ready(Ok(packet.len()))
                } else {
                    Poll::Pending
                }
            }
        }
        #[derive(Default)]
        struct Count(std::sync::atomic::AtomicUsize);
        impl concord_common::ReplySource for Count {
            fn poll_replies(
                &self,
                _: &mut Context<'_>,
                _: &mut dyn concord_common::ReplyOut,
            ) -> Poll<concord_common::Replies> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Poll::Pending
            }
        }
        impl std::task::Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        for writable in [true, false] {
            let mut driver = Driver::new(
                StackOptions::new(concord_common::Tasks::current(
                    Default::default(),
                    Default::default(),
                )),
                Writes(writable),
                Arc::new(Idle),
                QueueRole::Single,
            );
            let mut queued = Vec::new();
            driver.pool.take_up_to(&mut queued, usize::MAX);
            for mut slot in queued {
                slot.len = 1;
                driver.pool.push_filled(slot);
            }
            let source = Arc::new(Count::default());
            let queue = driver.replies.queue().upgrade().unwrap();
            queue.adopt("10.0.0.2:5000".parse().unwrap(), source.clone());
            let woken = Arc::new(Count::default());
            let waker = std::task::Waker::from(woken.clone());
            let mut cx = Context::from_waker(&waker);

            assert!(driver.poll_run(&mut cx).is_pending());

            assert_eq!(source.0.load(Ordering::Relaxed), 0);
            assert_eq!(
                woken.0.load(Ordering::Relaxed) > 0,
                writable,
                "the driver runs again only once a slot is free"
            );
            if writable {
                assert!(driver.poll_run(&mut cx).is_pending());
                assert_eq!(source.0.load(Ordering::Relaxed), 1);
            }
        }
    }

    #[tokio::test]
    async fn zero_progress_preserves_the_full_unattempted_suffix() {
        struct Partial(std::sync::Mutex<Vec<u8>>, std::sync::atomic::AtomicBool);

        impl Device for Partial {
            const BATCH: usize = 3;

            fn poll_recv(&self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
                Poll::Pending
            }

            fn poll_send(&self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
                unreachable!()
            }

            fn poll_send_batch(
                &self,
                _: &mut Context<'_>,
                packets: &[&[u8]],
                _: &mut usize,
            ) -> Poll<usize> {
                let id = packets[0][0];
                concord_common::sync::lock(&self.0).push(id);
                Poll::Ready(usize::from(id != 2 || self.1.load(Ordering::Relaxed)))
            }
        }

        let mut driver = Driver::new(
            StackOptions::new(concord_common::Tasks::current(
                Default::default(),
                Default::default(),
            )),
            Partial(Default::default(), Default::default()),
            Arc::new(Idle),
            QueueRole::Single,
        );
        let free = driver.pool.free_count();
        for id in 1..=3 {
            let mut slot = driver.pool.take_free().unwrap();
            slot.buf[0] = id;
            slot.len = 1;
            driver.pool.push_filled(slot);
        }
        let mut cx = Context::from_waker(std::task::Waker::noop());
        driver.flush(&mut cx);
        assert_eq!(*concord_common::sync::lock(&driver.dev.0), [1, 2]);
        assert_eq!(driver.pool.free_count(), free - 2);
        assert_eq!(driver.pool.stats.snapshot().tx_errors, 0);
        driver.dev.1.store(true, Ordering::Relaxed);
        driver.flush(&mut cx);
        assert_eq!(*concord_common::sync::lock(&driver.dev.0), [1, 2, 2, 3]);
        assert_eq!(driver.pool.free_count(), free);
        assert_eq!(driver.pool.stats.snapshot().tx_errors, 0);
    }

    fn queue_tcp<D: Device>(driver: &Driver<D>, payload: &[u8], segment: u16) {
        use concord_netstack::wire::{FLAG_ACK, TcpHeader, emit_tcp};
        let mut slot = driver.pool.take_free().unwrap();
        let header = TcpHeader {
            src: "10.0.0.1:80".parse().unwrap(),
            dst: "10.0.0.2:5000".parse().unwrap(),
            seq: 1000,
            ack: 1000,
            flags: FLAG_ACK,
            window: 4096,
        };
        slot.len = emit_tcp(
            &mut slot.buf,
            &header,
            &Default::default(),
            payload.len(),
            L4Checksum::Full,
            |out| {
                out.copy_from_slice(payload);
                Some(())
            },
        )
        .unwrap();
        slot.segment = segment;
        driver.pool.push_filled(slot);
    }

    #[derive(Default)]
    struct WriteGate {
        writable: std::sync::atomic::AtomicBool,
        sent: std::sync::Mutex<Vec<u8>>,
        attempts: AtomicU8,
    }

    impl Device for WriteGate {
        const TCP_WRITE_RETRY: bool = true;

        fn poll_recv(&self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_try_send_tcp(
            &self,
            cx: &mut Context<'_>,
            packet: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.attempts.fetch_add(1, Ordering::Relaxed);
            match self.poll_send(cx, packet) {
                Poll::Pending => Poll::Ready(Err(io::ErrorKind::WouldBlock.into())),
                result => result,
            }
        }

        fn poll_send(&self, _: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
            if !self.writable.load(Ordering::Relaxed) {
                return Poll::Pending;
            }
            self.record(packet)
        }

        fn poll_send_segmented(
            &self,
            _: &mut Context<'_>,
            packet: &[u8],
            _: u16,
        ) -> Poll<io::Result<usize>> {
            self.record(packet)
        }
    }

    impl WriteGate {
        fn record(&self, packet: &[u8]) -> Poll<io::Result<usize>> {
            use concord_netstack::wire::{Parsed, parse_packet, parse_tcp};

            let Ok(Parsed::Packet(view)) = parse_packet(packet) else {
                panic!("invalid TCP frame")
            };
            let payload = parse_tcp(view.l4).unwrap().payload;
            if let Some(id) = payload.first() {
                concord_common::sync::lock(&self.sent).push(*id);
            }
            Poll::Ready(Ok(packet.len()))
        }
    }

    fn write_gate() -> Driver<WriteGate> {
        Driver::new(
            StackOptions::new(concord_common::Tasks::current(
                Default::default(),
                Default::default(),
            )),
            WriteGate::default(),
            Arc::new(Idle),
            QueueRole::Single,
        )
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_plain_tcp_frame_releases_its_slot_and_expires() {
        let mut driver = write_gate();
        let free = driver.pool.free_count();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        queue_tcp(&driver, &[1], 0);
        driver.flush(&mut cx);
        assert_eq!(driver.dev.attempts.load(Ordering::Relaxed), 1);
        assert_eq!(driver.pool.free_count(), free);
        assert!(driver.blocked_frame.is_some());

        tokio::time::advance(Duration::from_micros(3749)).await;
        driver.flush(&mut cx);
        assert_eq!(driver.pool.stats.snapshot().tx_errors, 0);
        tokio::time::advance(Duration::from_micros(1)).await;
        driver.flush(&mut cx);
        assert!(driver.blocked_frame.is_none());
        assert_eq!(driver.pool.stats.snapshot().tx_errors, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn queued_gso_stays_behind_the_refused_plain_tcp_frame() {
        let mut driver = write_gate();
        let free = driver.pool.free_count();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        queue_tcp(&driver, &[1], 0);
        queue_tcp(&driver, &[2, 2], 1);
        driver.flush(&mut cx);
        assert_eq!(driver.pool.free_count(), free - 1);
        assert!(concord_common::sync::lock(&driver.dev.sent).is_empty());
        assert!(!driver.tx_empty());

        driver.dev.writable.store(true, Ordering::Relaxed);
        driver.flush(&mut cx);
        assert_eq!(driver.pool.free_count(), free);
        assert_eq!(*concord_common::sync::lock(&driver.dev.sent), [1, 2]);
        assert_eq!(driver.pool.stats.snapshot().tx_errors, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dns_answer_finishes_when_the_transmit_pool_is_full() {
        struct Answer;

        #[async_trait::async_trait]
        impl crate::DnsHijack for Answer {
            async fn answer(&self, _: &[u8]) -> Option<Vec<u8>> {
                Some(vec![42; 12])
            }
        }

        let tracker = tokio_util::task::TaskTracker::new();
        let options = StackOptions {
            dns: Some(Arc::new(DnsConfig {
                matcher: crate::DnsMatcher::parse(["any:53"]).unwrap(),
                handler: Arc::new(Answer),
            })),
            ..StackOptions::new(Tasks::current(tracker.clone(), CancellationToken::new()))
        };
        let mut driver = Driver::new(options, Silent, Arc::new(Idle), QueueRole::Single);
        let mut occupied = Vec::new();
        driver.pool.take_up_to(&mut occupied, usize::MAX);
        let mut packet = [0; 128];
        let len = concord_netstack::wire::build_udp(
            &mut packet,
            "10.0.0.2:5000".parse().unwrap(),
            "10.0.0.1:53".parse().unwrap(),
            &[0; 12],
            L4Checksum::Full,
        )
        .unwrap();

        tracker.close();
        driver.handle_packet(&packet[..len], &mut concord_netstack::Gather::default());
        tokio::time::timeout(Duration::from_millis(100), tracker.wait())
            .await
            .expect("DNS reply waited for a transmit slot");
        driver.pool.give_back(&mut occupied, 0);
        assert!(driver.pool.pop_filled().is_none());
        driver.handle_packet(&packet[..len], &mut concord_netstack::Gather::default());
        tracker.wait().await;
        assert!(driver.pool.pop_filled().is_some());
    }

    #[tokio::test]
    async fn a_tcp_segment_from_the_device_is_taken_without_verifying_its_checksum() {
        use concord_netstack::wire::{FLAG_SYN, TcpHeader, emit_tcp, tcp_checksum_ok};

        let mut driver = Driver::new(
            StackOptions::new(Tasks::current(Default::default(), Default::default())),
            Silent,
            Arc::new(Idle),
            QueueRole::Single,
        );
        let header = TcpHeader {
            src: "10.0.0.2:5000".parse().unwrap(),
            dst: "192.0.2.1:443".parse().unwrap(),
            seq: 1000,
            ack: 0,
            flags: FLAG_SYN,
            window: 4096,
        };
        let mut packet = [0; 128];
        let len = emit_tcp(
            &mut packet,
            &header,
            &Default::default(),
            0,
            L4Checksum::Full,
            |_| Some(()),
        )
        .unwrap();
        packet[20 + 16] ^= 1;
        assert!(!tcp_checksum_ok(
            header.src.ip(),
            header.dst.ip(),
            &packet[20..len]
        ));

        driver.handle_packet(&packet[..len], &mut concord_netstack::Gather::default());
        assert_eq!(driver.tcp.len(), 1);
    }

    #[tokio::test]
    async fn a_hijacked_query_evicts_no_session_from_a_full_table() {
        struct Never;

        #[async_trait::async_trait]
        impl crate::DnsHijack for Never {
            async fn answer(&self, _: &[u8]) -> Option<Vec<u8>> {
                None
            }
        }

        let options = StackOptions {
            dns: Some(Arc::new(DnsConfig {
                matcher: crate::DnsMatcher::parse(["any:53"]).unwrap(),
                handler: Arc::new(Never),
            })),
            ..StackOptions::new(Tasks::current(Default::default(), Default::default()))
        };
        let mut driver = Driver::new(options, Silent, Arc::new(Idle), QueueRole::Single);
        driver.udp = UdpTable::new(
            1_000_000,
            Arc::clone(&driver.pool),
            Default::default(),
            1500,
        )
        .with_limit(1);
        let session = "10.0.0.2:5000".parse().unwrap();
        let held = Arc::clone(driver.udp.reply_for(session));
        let mut packet = [0; 128];
        let len = concord_netstack::wire::build_udp(
            &mut packet,
            "10.0.0.2:5001".parse().unwrap(),
            "10.0.0.1:53".parse().unwrap(),
            &[0; 12],
            L4Checksum::Full,
        )
        .unwrap();
        driver.handle_packet(&packet[..len], &mut concord_netstack::Gather::default());
        assert!(Arc::ptr_eq(&held, driver.udp.reply_for(session)));
    }

    #[tokio::test]
    async fn a_directed_broadcast_fragment_does_not_enter_reassembly() {
        use concord_netstack::wire::{emit_ip, finish, sum_bytes};

        let dst = "198.18.0.1".parse().unwrap();
        let mut options = StackOptions::new(concord_common::Tasks::current(
            Default::default(),
            Default::default(),
        ));
        options.broadcast = Some(dst);
        let mut driver = Driver::new(options, Silent, Arc::new(Idle), QueueRole::Single);
        let mut frame = [0; 28];
        emit_ip(&mut frame, "10.0.0.1".parse().unwrap(), dst, 17, 8).unwrap();
        frame[6] = 0x20;
        frame[10..12].fill(0);
        let checksum = finish(sum_bytes(0, &frame[..20]));
        frame[10..12].copy_from_slice(&checksum.to_be_bytes());
        driver.handle_packet(&frame, &mut concord_netstack::Gather::default());
        assert!(driver.fragments.is_empty());
        assert_eq!(driver.pool.stats.snapshot().rx_dropped, 1);
    }

    fn fragment(id: u32) -> concord_netstack::wire::FragmentView<'static> {
        concord_netstack::wire::FragmentView {
            src: "10.0.0.1".parse().unwrap(),
            dst: "10.0.0.2".parse().unwrap(),
            id,
            proto: 17,
            offset: 0,
            more: true,
            header: &[0; 20],
            payload: &[0; 8],
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fragment_entries_expire_while_the_device_is_idle() {
        let mut driver = Driver::new(
            StackOptions::new(concord_common::Tasks::current(
                Default::default(),
                Default::default(),
            )),
            Silent,
            Arc::new(Idle),
            QueueRole::Single,
        );
        let mut out = Vec::new();
        assert!(
            !driver
                .fragments
                .push(&fragment(1), driver.tcp.now(), &mut out)
        );
        tokio::time::advance(Duration::from_millis(1500)).await;
        assert!(
            !driver
                .fragments
                .push(&fragment(2), driver.tcp.now(), &mut out)
        );

        for remaining in [1, 0] {
            tokio::select! {
                biased;
                () = tokio::time::sleep(Duration::from_secs(2)) => {
                    panic!("the driver did not wake at the next fragment expiry");
                }
                () = std::future::poll_fn(|cx| {
                    assert!(driver.poll_run(cx).is_pending());
                    if driver.fragments.len() == remaining {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                }) => {}
            }
        }
    }

    #[tokio::test]
    async fn unused_receive_lifetimes_release_extended_rx_but_keep_single_frame_storage() {
        let mut driver = Driver::new(
            StackOptions::new(concord_common::Tasks::current(
                Default::default(),
                Default::default(),
            )),
            Starved::default(),
            Arc::new(Idle),
            QueueRole::Single,
        );
        let mut previous = driver.rx_buf.as_ptr();
        for extended in [false, true, false, true] {
            let stream = driver
                .tcp
                .connect(
                    "10.0.0.1:1234".parse().unwrap(),
                    "10.0.0.2:80".parse().unwrap(),
                    concord_netstack::Congestion::Cubic,
                )
                .unwrap();
            let written = if extended { driver.rx_stride * 2 } else { 64 };
            driver.rx_buf[..written].fill(0x7b);
            driver.rx_extended = extended;
            driver.retire_rx();
            assert_eq!(
                driver.rx_buf.as_ptr(),
                previous,
                "an active receiver keeps storage"
            );
            assert_eq!(driver.rx_buf[0], 0x7b);
            driver
                .tcp
                .shutdown(&mut DeviceEgress::new(&driver.dev, L4Checksum::Full, 1500));
            assert!(
                driver
                    .poll_run(&mut Context::from_waker(Waker::noop()))
                    .is_ready()
            );
            if extended {
                assert_ne!(driver.rx_buf.as_ptr(), previous);
                assert!(driver.rx_buf[..written].iter().all(|byte| *byte == 0));
            } else {
                assert_eq!(
                    driver.rx_buf.as_ptr(),
                    previous,
                    "small traffic does not remap on close"
                );
            }
            previous = driver.rx_buf.as_ptr();
            drop(stream);
        }
    }

    #[tokio::test]
    async fn cooperative_pending_keeps_the_owner_runnable_but_idle_io_can_park() {
        struct PendingDevice {
            exhaust: bool,
            stop: CancellationToken,
            observed: Arc<AtomicU8>,
        }
        impl Device for PendingDevice {
            fn poll_recv(&self, cx: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
                if self.exhaust {
                    while tokio::task::coop::has_budget_remaining() {
                        match tokio::task::coop::poll_proceed(cx) {
                            Poll::Ready(budget) => budget.made_progress(),
                            Poll::Pending => break,
                        }
                    }
                    let Poll::Pending = tokio::task::coop::poll_proceed(cx) else {
                        return Poll::Ready(Err(io::Error::other("budget did not exhaust")));
                    };
                }
                Poll::Pending
            }

            fn poll_send(&self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Pending
            }

            fn set_busy(&self, busy: bool) -> io::Result<bool> {
                self.observed
                    .store(if busy { 2 } else { 1 }, Ordering::Release);
                self.stop.cancel();
                Ok(false)
            }
        }
        for exhaust in [false, true] {
            let observed = Arc::new(AtomicU8::new(0));
            let stop = CancellationToken::new();
            let device = PendingDevice {
                exhaust,
                stop: stop.clone(),
                observed: Arc::clone(&observed),
            };
            let task = tokio::spawn(async move {
                let driver = Driver::new(
                    StackOptions::new(concord_common::Tasks::current(
                        Default::default(),
                        Default::default(),
                    )),
                    device,
                    Arc::new(Idle),
                    QueueRole::Single,
                );
                drive(driver, stop, None).await
            });
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(
                observed.load(Ordering::Acquire),
                if exhaust { 2 } else { 1 }
            );
        }
    }

    #[tokio::test]
    async fn a_full_transmit_pool_does_not_stop_reading_the_device() {
        struct Queued(std::sync::atomic::AtomicUsize);
        impl Device for Queued {
            fn poll_recv(&self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
                match self
                    .0
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                        left.checked_sub(1)
                    }) {
                    Ok(_) => Poll::Ready(Ok(1)),
                    Err(_) => Poll::Pending,
                }
            }
            fn poll_send(&self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
        }
        let device = Queued(std::sync::atomic::AtomicUsize::new(5));
        let mut driver = Driver::new(
            StackOptions::new(concord_common::Tasks::current(
                Default::default(),
                Default::default(),
            )),
            device,
            Arc::new(Idle),
            QueueRole::Single,
        );
        let mut held = Vec::new();
        driver.pool.take_up_to(&mut held, usize::MAX);
        assert_eq!(driver.pool.free_count(), 0);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(driver.drain_rx(&mut cx).unwrap());
        assert_eq!(
            driver.dev.0.load(Ordering::Relaxed),
            0,
            "the peer's ACKs are read while every transmit slot is taken"
        );
        driver.pool.give_back(&mut held, 0);
    }

    #[tokio::test]
    async fn reading_without_transmit_room_is_bounded_and_returns() {
        struct Flood(std::sync::atomic::AtomicUsize);
        impl Device for Flood {
            fn poll_recv(&self, cx: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
                std::task::ready!(tokio::task::coop::poll_proceed(cx)).made_progress();
                self.0.fetch_add(1, Ordering::Relaxed);
                Poll::Ready(Ok(1))
            }
            fn poll_send(&self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
        }
        let device = Flood(std::sync::atomic::AtomicUsize::new(0));
        let mut driver = Driver::new(
            StackOptions::new(concord_common::Tasks::current(
                Default::default(),
                Default::default(),
            )),
            device,
            Arc::new(Idle),
            QueueRole::Single,
        );
        let mut held = Vec::new();
        driver.pool.take_up_to(&mut held, usize::MAX);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(driver.poll_run(&mut cx).is_pending());
        assert!(driver.dev.0.load(Ordering::Relaxed) > 0);
        assert!(!tokio::task::coop::has_budget_remaining());
        driver.pool.give_back(&mut held, 0);
    }

    #[tokio::test]
    async fn queued_writes_leave_the_cooperative_budget_room_for_reads() {
        #[derive(Default)]
        struct Busy {
            reads: std::sync::atomic::AtomicUsize,
            writes: std::sync::atomic::AtomicUsize,
        }
        impl Device for Busy {
            fn poll_recv(&self, cx: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
                let budget = std::task::ready!(tokio::task::coop::poll_proceed(cx));
                budget.made_progress();
                self.reads.fetch_add(1, Ordering::Relaxed);
                Poll::Ready(Ok(1))
            }
            fn poll_send(&self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
                let budget = std::task::ready!(tokio::task::coop::poll_proceed(cx));
                budget.made_progress();
                self.writes.fetch_add(1, Ordering::Relaxed);
                Poll::Ready(Ok(packet.len()))
            }
        }
        let mut driver = Driver::new(
            StackOptions::new(concord_common::Tasks::current(
                Default::default(),
                Default::default(),
            )),
            Busy::default(),
            Arc::new(Idle),
            QueueRole::Single,
        );
        let mut queued = Vec::new();
        driver.pool.take_up_to(&mut queued, usize::MAX);
        for mut slot in queued {
            slot.len = 20;
            driver.pool.push_filled(slot);
        }
        std::future::poll_fn(|cx| {
            let _ = driver.poll_run(cx);
            Poll::Ready(())
        })
        .await;
        let reads = driver.dev.reads.load(Ordering::Relaxed);
        let writes = driver.dev.writes.load(Ordering::Relaxed);
        assert!(
            reads >= RX_BATCH && writes > 0,
            "{reads} reads and {writes} writes in one pass"
        );
    }

    #[tokio::test]
    async fn a_round_answers_its_reads_after_a_mebibyte() {
        struct Upload(std::sync::atomic::AtomicUsize);
        impl Device for Upload {
            fn poll_recv(&self, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_send(&self, _: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(packet.len()))
            }
        }
        let device = Upload(std::sync::atomic::AtomicUsize::new(0));
        let mut driver = Driver::new(
            StackOptions::new(concord_common::Tasks::current(
                Default::default(),
                Default::default(),
            )),
            device,
            Arc::new(Idle),
            QueueRole::Single,
        );
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(driver.drain_rx(&mut cx).unwrap());
        let reads = driver.dev.0.load(Ordering::Relaxed);
        assert!(
            reads < RX_BATCH && reads * driver.rx_stride >= ROUND_READ_BYTES,
            "{reads} reads of {} bytes in one round",
            driver.rx_stride
        );
    }

    #[tokio::test]
    async fn dropping_the_driver_closes_outstanding_connections() {
        let mut driver = Driver::new(
            StackOptions::new(concord_common::Tasks::current(
                Default::default(),
                Default::default(),
            )),
            Silent,
            Arc::new(Idle),
            QueueRole::Single,
        );
        let mut stream = driver
            .tcp
            .connect(
                "10.0.0.1:1234".parse().unwrap(),
                "10.0.0.2:80".parse().unwrap(),
                concord_netstack::Congestion::Cubic,
            )
            .unwrap();
        drop(driver);
        let error = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    #[test]
    fn tx_pool_slots_follow_batch_and_fragment_bounds() {
        assert_eq!(tx_pool_slots(1500), MAX_BATCH);
        assert_eq!(tx_pool_slots(9000), MAX_BATCH);
        assert_eq!(tx_pool_slots(576), 125);
        let queues = Arc::new(Queues::new(6));
        let sum: usize = (0..6)
            .map(|index| {
                udp_table_limit(&QueueRole::Multi {
                    index,
                    queues: Arc::clone(&queues),
                })
            })
            .sum();
        assert_eq!(sum, TABLE_LIMIT);
        assert_eq!(udp_table_limit(&QueueRole::Single), TABLE_LIMIT);
    }

    fn syn_packet(src: std::net::SocketAddr, dst: std::net::SocketAddr) -> Vec<u8> {
        use concord_netstack::wire::{FLAG_SYN, TcpHeader, emit_tcp};

        let header = TcpHeader {
            src,
            dst,
            seq: 1000,
            ack: 0,
            flags: FLAG_SYN,
            window: 4096,
        };
        let mut packet = vec![0; 128];
        let len = emit_tcp(
            &mut packet,
            &header,
            &Default::default(),
            0,
            L4Checksum::Full,
            |_| Some(()),
        )
        .unwrap();
        packet.truncate(len);
        packet
    }

    struct VerdictSink(crate::stack::Verdict);
    impl FlowSink for VerdictSink {
        fn judge(&self, _: &concord_common::FlowKey, _: &[u8]) -> crate::stack::Verdict {
            self.0
        }
        fn tcp(&self, _: concord_common::FlowKey, _: concord_common::BoxStream) {}
        fn udp(&self, _: concord_common::FlowKey, _: &[u8], _: &Arc<dyn concord_common::UdpReply>) {
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failed_handoff_to_full_inbox_rolls_back_new_reservation_and_keeps_existing_owner() {
        let queues = Arc::new(Queues::new(2));
        let mut driver0 = Driver::new(
            StackOptions::new(Tasks::current(Default::default(), Default::default())),
            Silent,
            Arc::new(Idle),
            QueueRole::Multi {
                index: 0,
                queues: Arc::clone(&queues),
            },
        );
        let mut driver1 = Driver::new(
            StackOptions::new(Tasks::current(Default::default(), Default::default())),
            Silent,
            Arc::new(Idle),
            QueueRole::Multi {
                index: 1,
                queues: Arc::clone(&queues),
            },
        );
        assert!(driver1.tcp.is_empty());
        assert!(driver1.idle_trimmed);
        assert!(driver1.next_sweep.is_none());

        // Open one flow on queue 0 so the next new SYN rotates to continuously empty queue 1.
        let seed0_remote = "10.0.0.2:5000".parse().unwrap();
        let seed0_local = "192.0.2.1:443".parse().unwrap();
        let seed0_syn = syn_packet(seed0_remote, seed0_local);
        driver0.handle_packet(&seed0_syn, &mut concord_netstack::Gather::default());
        assert_eq!(driver0.tcp.len(), 1);
        assert_eq!(queues.owner(&(seed0_local, seed0_remote)), Some(0));
        assert_eq!(queues.owner_count(), 1);

        // Fill target queue 1's inbox so handoffs from queue 0 fail.
        for _ in 0..crate::stack::queues::INBOX_LIMIT {
            assert!(queues.forward(1, b"filler"));
        }
        assert!(!queues.forward(1, b"overflow"));

        // A brand-new SYN targeting full queue 1 must roll back its reservation immediately.
        let failed_remote = "10.0.0.2:5001".parse().unwrap();
        let failed_local = "192.0.2.1:443".parse().unwrap();
        let failed_syn = syn_packet(failed_remote, failed_local);
        driver0.handle_packet(&failed_syn, &mut concord_netstack::Gather::default());
        assert_eq!(driver0.pool.stats.rx_handoff.load(Ordering::Relaxed), 1);
        assert_eq!(queues.owner(&(failed_local, failed_remote)), None);
        assert_eq!(queues.owner_count(), 1);

        // Advance cursor back to queue 1 by opening a second flow on queue 0, clear filler,
        // forward one SYN so queue 1 owns an existing reservation, then refill queue 1's inbox.
        let _ = queues.take(1);
        let seed1_remote = "10.0.0.2:5002".parse().unwrap();
        let seed1_local = "192.0.2.1:443".parse().unwrap();
        let seed1_syn = syn_packet(seed1_remote, seed1_local);
        driver0.handle_packet(&seed1_syn, &mut concord_netstack::Gather::default());
        assert_eq!(queues.owner(&(seed1_local, seed1_remote)), Some(0));

        let existing_remote = "10.0.0.2:5003".parse().unwrap();
        let existing_local = "192.0.2.1:443".parse().unwrap();
        let existing_key = (existing_local, existing_remote);
        let existing_syn = syn_packet(existing_remote, existing_local);
        driver0.handle_packet(&existing_syn, &mut concord_netstack::Gather::default());
        assert_eq!(queues.owner(&existing_key), Some(1));
        assert_eq!(queues.owner_count(), 3);
        for _ in 1..crate::stack::queues::INBOX_LIMIT {
            assert!(queues.forward(1, b"filler"));
        }
        assert!(!queues.forward(1, b"overflow"));

        // A duplicate SYN for an existing reservation hitting a full inbox must NOT evict it.
        driver0.handle_packet(&existing_syn, &mut concord_netstack::Gather::default());
        assert_eq!(driver0.pool.stats.rx_handoff.load(Ordering::Relaxed), 2);
        assert_eq!(queues.owner(&existing_key), Some(1));
        assert_eq!(queues.owner_count(), 3);

        // A duplicate SYN for an adopted owner hitting a full inbox must also preserve it.
        let existing_lease = queues
            .flow_owner(1)
            .acquire(existing_local, existing_remote)
            .unwrap();
        driver0.handle_packet(&existing_syn, &mut concord_netstack::Gather::default());
        assert_eq!(driver0.pool.stats.rx_handoff.load(Ordering::Relaxed), 3);
        assert_eq!(queues.owner(&existing_key), Some(1));
        assert_eq!(queues.owner_count(), 3);

        // Continuously empty queue 1 stays idle/zero-wakeup and drops leave zero orphaned owners.
        assert!(driver1.tcp.is_empty());
        assert!(driver1.idle_trimmed);
        assert!(driver1.sleep.is_none());
        drop(existing_lease);
        drop(driver0);
        assert_eq!(queues.owner_count(), 0);
        // Drain inbox so driver1 can poll cleanly and remain zero-wakeup empty.
        let _ = queues.take(1);
        assert!(
            driver1
                .poll_run(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(driver1.tcp.is_empty());
        assert!(driver1.idle_trimmed);
        assert!(driver1.next_sweep.is_none());
        assert!(driver1.sleep.is_none());
        assert_eq!(queues.owner_count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn forwarded_syn_rejected_by_continuously_empty_target_leaves_no_orphaned_owner() {
        for verdict in [crate::stack::Verdict::Reject, crate::stack::Verdict::Drop] {
            let queues = Arc::new(Queues::new(2));
            let mut driver0 = Driver::new(
                StackOptions::new(Tasks::current(Default::default(), Default::default())),
                Silent,
                Arc::new(Idle),
                QueueRole::Multi {
                    index: 0,
                    queues: Arc::clone(&queues),
                },
            );
            let mut driver1 = Driver::new(
                StackOptions::new(Tasks::current(Default::default(), Default::default())),
                Silent,
                Arc::new(VerdictSink(verdict)),
                QueueRole::Multi {
                    index: 1,
                    queues: Arc::clone(&queues),
                },
            );

            // Seed flow on queue 0 so the next SYN is forwarded to continuously empty queue 1.
            let seed_remote = "10.0.0.2:5000".parse().unwrap();
            let seed_local = "192.0.2.1:443".parse().unwrap();
            let seed_syn = syn_packet(seed_remote, seed_local);
            driver0.handle_packet(&seed_syn, &mut concord_netstack::Gather::default());
            assert_eq!(driver0.tcp.len(), 1);
            assert_eq!(queues.owner(&(seed_local, seed_remote)), Some(0));

            let rejected_remote = "10.0.0.2:5001".parse().unwrap();
            let rejected_local = "192.0.2.1:443".parse().unwrap();
            let rejected_key = (rejected_local, rejected_remote);
            let rejected_syn = syn_packet(rejected_remote, rejected_local);
            driver0.handle_packet(&rejected_syn, &mut concord_netstack::Gather::default());
            assert_eq!(driver0.pool.stats.rx_handoff.load(Ordering::Relaxed), 0);
            assert_eq!(queues.owner(&rejected_key), Some(1));
            assert_eq!(queues.owner_count(), 2);

            // Target queue 1 wakes, drains the handoff, rejects/drops it, and stays continuously empty.
            let mut cx = Context::from_waker(Waker::noop());
            assert!(driver1.poll_run(&mut cx).is_pending());
            assert!(driver1.tcp.is_empty());
            assert!(driver1.idle_trimmed);
            assert!(driver1.next_sweep.is_none());
            assert!(driver1.sleep.is_none());
            assert_eq!(queues.owner(&rejected_key), None);
            assert_eq!(queues.owner_count(), 1);

            drop(driver0);
            assert_eq!(queues.owner_count(), 0);
        }
    }
}
