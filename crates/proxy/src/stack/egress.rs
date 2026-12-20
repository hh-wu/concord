use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use concord_common::pressure::under_memory_pressure;
use concord_netstack::Egress;
use concord_netstack::wire::L4Checksum;
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, MtuWatcher};
use tokio::sync::{Notify, mpsc};

use crate::util::lock;

/// The MTU tsnet gives its TUN device (`tstun.DefaultTUNMTU`), the one path that takes GSO frames.
pub const TAILSCALE_MTU: usize = 1280;
pub const OUTBOUND_QUEUE: usize = 1024;
/// Universal per-frame GSO segment ceiling: guarantees `<= 48` segments for every MSS/header
/// combination (including IPv6 + TS + 3 SACK `room = 1180` and reduced MSS `536`), so two full
/// frames (`2 * 48 = 96 <= 97`) fit in `wireguard-go`'s 128 KiB `batchingSlabSize` and stay below
/// the 49-segment IPv4 USO/GSO 65,507 B cap.
pub const GSO_MAX_SEGMENTS: usize = 48;
pub(super) const MAX_TX_BACKLOG: usize = 256;
/// Optimal per-frame GSO payload cap (`48 * 1228`):
/// - At Tailscale MTU 1280 (all IPv4/IPv6/TS/SACK/reduced-MSS variants): paired with
///   `GSO_MAX_SEGMENTS = 48`, keeps every frame at `<= 48` segs (`<= 49` IPv4 USO/GSO cap)
///   and `2 * 48 = 96 <= 97` slab slots (`wireguard-go` `batchingSlabSize = 131,070` B).
/// - At larger MTUs (e.g. 1408/1420) with path-derived unreduced effective MSS and no SACK
///   options (`payload_room >= 1310` B): `floor(58,944 / payload_room) <= 44` segs
///   (`2 * 44 = 88 <= 88` slab slots); with SACK (`MTU 1408` IPv6+TS+3 SACK -> `45` segs) or
///   reduced MSS (e.g. `536` B), `GSO_MAX_SEGMENTS = 48` enforces the universal `<= 48` ceiling.
pub(super) const GSO_SEGMENT_LIMIT: usize = 58_944;
/// Backing buffer capacity for full-sized GSO frames (`GSO_SEGMENT_LIMIT` + IPv6/TCP max header).
const GSO_FRAME_CAP: usize = GSO_SEGMENT_LIMIT + 128;
/// Backing buffer capacity for medium micro-GSO frames (2–6 segments under backpressure).
const SMALL_GSO_CAP: usize = 8 * 1024;
/// Backing buffer capacity for plain packets and tiny micro-GSO frames (`<= 2 KiB`).
const PLAIN_BUF_CAP: usize = 2 * 1024;
pub(super) const PLAIN_POOL_LIMIT: usize = 256;
pub(super) const SMALL_GSO_POOL_LIMIT: usize = 128;
/// Free-list retention cap for recycled large GSO buffers: covers the peak MTU-1280 three-stage
/// pipeline (`Inner.tx` <= 6 + channel <= 21 + one drained consumer batch <= 21 = 48 frames,
/// <= 2.70 MiB retained when idle, cleared to 0 retained backing bytes on memory pressure).
pub(super) const GSO_POOL_LIMIT: usize = 48;

/// Lazy, size-tiered packet buffer pools shared between `TxState` (producer) and `StackRecv`
/// (consumer). Allocates zero memory when idle; recycled buffers eliminate per-packet heap
/// allocations and zero-fill tax while enforcing strict per-tier capacity ceilings.
#[derive(Default)]
pub(super) struct PacketPools {
    plain: Vec<Packet>,
    small_gso: Vec<Packet>,
    large_gso: Vec<Packet>,
}

static PACKET_POOLS: Mutex<Vec<Weak<Mutex<PacketPools>>>> = Mutex::new(Vec::new());

/// Releases cached plain and GSO packet buffers held by all live proxy stacks back to the
/// allocator (zero retained backing bytes across all three free-lists after return).
pub fn trim_pools() {
    let live: Vec<Arc<Mutex<PacketPools>>> = {
        let mut pools = lock(&PACKET_POOLS);
        let mut active = Vec::with_capacity(pools.len());
        pools.retain(|weak| match weak.upgrade() {
            Some(pool) => {
                active.push(pool);
                true
            }
            None => false,
        });
        active
    };
    for pool in live {
        lock(&pool).clear();
    }
}

#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub struct PacketPoolHandle(Arc<Mutex<PacketPools>>);

#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
impl PacketPoolHandle {
    pub fn seed_cached(&self) {
        let mut pools = lock(&self.0);
        for cap in [PLAIN_BUF_CAP, SMALL_GSO_CAP, GSO_FRAME_CAP] {
            let mut pkt = Packet::default();
            pkt.buf_mut().reserve(cap);
            pools.put(pkt);
        }
    }

    pub fn retained_bytes(&self) -> usize {
        lock(&self.0).retained_bytes()
    }
}

#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn registered_packet_pool() -> PacketPoolHandle {
    PacketPoolHandle(PacketPools::new_shared())
}

impl PacketPools {
    pub(super) fn new_shared() -> Arc<Mutex<Self>> {
        let pool = Arc::new(Mutex::new(Self::default()));
        let mut pools = lock(&PACKET_POOLS);
        pools.retain(|weak| weak.strong_count() > 0);
        pools.push(Arc::downgrade(&pool));
        pool
    }

    pub(super) fn clear(&mut self) {
        self.plain.clear();
        self.plain.shrink_to_fit();
        self.small_gso.clear();
        self.small_gso.shrink_to_fit();
        self.large_gso.clear();
        self.large_gso.shrink_to_fit();
    }

    #[cfg(any(test, feature = "testing"))]
    pub(super) fn retained_bytes(&mut self) -> usize {
        self.plain
            .iter_mut()
            .chain(self.small_gso.iter_mut())
            .chain(self.large_gso.iter_mut())
            .map(|pkt| pkt.buf_mut().capacity())
            .sum()
    }
    fn take_plain(&mut self, min_cap: usize) -> Packet {
        let cap = min_cap.max(PLAIN_BUF_CAP);
        if let Some(mut packet) = self.plain.pop() {
            let buf = packet.buf_mut();
            buf.clear();
            if buf.capacity() < cap {
                buf.reserve(cap);
            }
            return packet;
        }
        let mut packet = Packet::default();
        packet.buf_mut().reserve(cap);
        packet
    }

    fn take_gso(&mut self, needed: usize) -> Packet {
        if needed <= PLAIN_BUF_CAP {
            return self.take_plain(PLAIN_BUF_CAP);
        }
        if needed <= SMALL_GSO_CAP {
            if let Some(mut packet) = self.small_gso.pop() {
                packet.buf_mut().clear();
                return packet;
            }
            let mut packet = Packet::default();
            packet.buf_mut().reserve(SMALL_GSO_CAP);
            return packet;
        }
        let cap = needed.max(GSO_FRAME_CAP);
        if let Some(mut packet) = self.large_gso.pop() {
            let buf = packet.buf_mut();
            buf.clear();
            if buf.capacity() < cap {
                buf.reserve(cap);
            }
            return packet;
        }
        let mut packet = Packet::default();
        packet.buf_mut().reserve(cap);
        packet
    }

    /// Recycles `packet` into its matching size tier. Always called while holding the pool mutex,
    /// so the `under_memory_pressure()` gate is serialized with `trim_pools()`'s `clear()`.
    /// Any buffer exceeding `GSO_FRAME_CAP` is dropped rather than retained.
    pub(super) fn put(&mut self, mut packet: Packet) {
        if under_memory_pressure() {
            return;
        }
        let cap = packet.buf_mut().capacity();
        if cap == 0 {
            return;
        }
        packet.buf_mut().clear();
        if cap <= PLAIN_BUF_CAP {
            if self.plain.len() < PLAIN_POOL_LIMIT {
                self.plain.push(packet);
            }
        } else if cap <= SMALL_GSO_CAP {
            if self.small_gso.len() < SMALL_GSO_POOL_LIMIT {
                self.small_gso.push(packet);
            }
        } else if cap <= GSO_FRAME_CAP && self.large_gso.len() < GSO_POOL_LIMIT {
            self.large_gso.push(packet);
        }
    }
}

pub struct Outbound {
    pub packet: Packet,
    pub gso_size: u16,
    units: u16,
}

impl Outbound {
    /// Queue units held by this frame: `1` in non-GSO mode, or `ceil(buf_capacity / mtu)` for
    /// EVERY frame (plain and GSO alike) in GSO-accounted mode (2 for `<= 2 KiB`, 7 for `<= 8 KiB`,
    /// 47 for full 59,072 B at MTU 1280), enforcing `capacity(p) <= units(p) * mtu` universally.
    pub(super) fn units(&self) -> usize {
        usize::from(self.units)
    }

    #[cfg(test)]
    pub(super) fn for_test(packet: Packet, gso_size: u16, units: u16) -> Self {
        Self {
            packet,
            gso_size,
            units,
        }
    }
}

/// Outbound queue, buffer pools, and capacity accounting shared across `Inner`'s send paths.
pub(super) struct TxState {
    pub(super) queue: VecDeque<Outbound>,
    pub(super) units: usize,
    pub(super) pools: Arc<Mutex<PacketPools>>,
    pub(super) mtu: usize,
    pub(super) gso: bool,
}

impl TxState {
    pub(super) fn new(pools: Arc<Mutex<PacketPools>>, mtu: usize, gso: bool) -> Self {
        Self {
            queue: VecDeque::new(),
            units: 0,
            pools,
            mtu,
            gso,
        }
    }

    pub(super) fn out(&mut self) -> Out<'_> {
        Out {
            queue: &mut self.queue,
            queued_units: &mut self.units,
            pools: &self.pools,
            mtu: self.mtu,
            gso: self.gso,
        }
    }

    pub(super) fn has_room(&self) -> bool {
        self.queue.is_empty() || self.units < MAX_TX_BACKLOG
    }

    pub(super) fn pop(&mut self) -> Option<Outbound> {
        let item = self.queue.pop_front()?;
        self.units = self.units.saturating_sub(item.units());
        Some(item)
    }

    pub(super) fn push_front(&mut self, item: Outbound) {
        self.units += item.units();
        self.queue.push_front(item);
    }
}

/// Builds the stack's packets into buffers from tiered lazy pools, at most one MTU each unless GSO
/// is enabled for this tunnel.
pub(super) struct Out<'a> {
    queue: &'a mut VecDeque<Outbound>,
    queued_units: &'a mut usize,
    pools: &'a Mutex<PacketPools>,
    mtu: usize,
    gso: bool,
}

impl Out<'_> {
    fn frame_units(&self, cap: usize) -> u16 {
        u16::try_from(cap.div_ceil(self.mtu.max(1)).max(1)).unwrap_or(u16::MAX)
    }

    fn enqueue(&mut self, mut packet: Packet, segment: u16) {
        let units = if self.gso {
            self.frame_units(packet.buf_mut().capacity())
        } else {
            1
        };
        let outbound = Outbound {
            packet,
            gso_size: segment,
            units,
        };
        *self.queued_units += outbound.units();
        self.queue.push_back(outbound);
    }
}

impl Egress for Out<'_> {
    fn gso_checksum(&self) -> L4Checksum {
        if self.gso {
            L4Checksum::Pseudo
        } else {
            L4Checksum::Full
        }
    }

    fn segment_limit(&self) -> usize {
        if self.gso { GSO_SEGMENT_LIMIT } else { 0 }
    }

    fn max_segments(&self) -> usize {
        if self.gso {
            GSO_MAX_SEGMENTS
        } else {
            usize::MAX
        }
    }

    fn send(&mut self, build: &mut dyn FnMut(&mut [u8]) -> Option<usize>) -> bool {
        self.send_segmented(0, build)
    }

    fn send_in_place(&mut self, segment: u16, head: &[u8], payload: &[IoSlice<'_>]) -> bool {
        if !self.gso || segment == 0 {
            return false;
        }
        if !self.queue.is_empty() && *self.queued_units >= MAX_TX_BACKLOG {
            return false;
        }
        let payload_len: usize = payload.iter().map(|s| s.len()).sum();
        let total = head.len() + payload_len;
        let mut packet = lock(self.pools).take_gso(total);
        {
            let buf = packet.buf_mut();
            // Zero-fill-free safe assembly: len = 0, reserve exact capacity if needed,
            // and write strictly `head` + `payload` bytes.
            buf.clear();
            buf.reserve(total);
            buf.extend_from_slice(head);
            for slice in payload {
                buf.extend_from_slice(slice);
            }
        }
        self.enqueue(packet, segment);
        true
    }

    fn send_segmented(
        &mut self,
        segment: u16,
        build: &mut dyn FnMut(&mut [u8]) -> Option<usize>,
    ) -> bool {
        if !self.queue.is_empty() && *self.queued_units >= MAX_TX_BACKLOG {
            return false;
        }
        let (room, mut packet) = if segment > 0 {
            let room = GSO_FRAME_CAP.min(usize::from(u16::MAX));
            let mut packet = lock(self.pools).take_gso(room);
            packet.buf_mut().resize(room, 0);
            (room, packet)
        } else {
            let mut packet = lock(self.pools).take_plain(self.mtu);
            packet.buf_mut().resize(self.mtu, 0);
            (self.mtu, packet)
        };
        if let Some(len) = packet.get_mut(..room).and_then(build) {
            packet.truncate(len);
            self.enqueue(packet, segment);
        } else {
            lock(self.pools).put(packet);
        }
        true
    }
}

pub struct StackRecv {
    pub(super) rx: mpsc::Receiver<Outbound>,
    pub(super) pools: Arc<Mutex<PacketPools>>,
    pub(super) channel_units: Arc<AtomicUsize>,
    pub(super) tx_space: Arc<Notify>,
    pub(super) gso: bool,
    pub(super) mtu: MtuWatcher,
}

impl StackRecv {
    fn release_units(&self, units: usize) {
        if self.gso && units > 0 {
            self.channel_units.fetch_sub(units, Ordering::AcqRel);
            self.tx_space.notify_one();
        }
    }

    /// Waits for the stack's next packet and takes up to `max` in all into `out`, for a
    /// carrier that seals and sends a batch at a time.
    pub(crate) async fn recv_many(&mut self, out: &mut Vec<Packet>, max: usize) -> io::Result<()> {
        if max == 0 {
            return Ok(());
        }
        let Some(first) = self.rx.recv().await else {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        };
        let mut freed = first.units();
        out.push(first.packet);
        while out.len() < max {
            match self.rx.try_recv() {
                Ok(more) => {
                    freed += more.units();
                    out.push(more.packet);
                }
                Err(_) => break,
            }
        }
        self.release_units(freed);
        Ok(())
    }

    /// Like `recv_many`, preserving each frame's TCP GSO segment size for carriers that split it.
    pub async fn recv_many_gso(&mut self, out: &mut Vec<Outbound>, max: usize) -> io::Result<()> {
        let before = out.len();
        if self.rx.recv_many(out, max).await == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        if self.gso {
            let freed: usize = out
                .get(before..)
                .unwrap_or_default()
                .iter()
                .map(Outbound::units)
                .sum();
            self.release_units(freed);
        }
        Ok(())
    }

    /// Returns sent plain and GSO buffers to the lazy tiered pools so steady-state sends avoid
    /// heap allocations and zero-fill overhead.
    pub fn recycle_gso(&self, batch: &mut Vec<Outbound>) {
        if batch.is_empty() {
            return;
        }
        let mut pools = lock(&self.pools);
        for item in batch.drain(..) {
            pools.put(item.packet);
        }
    }
}

impl IpRecv for StackRecv {
    async fn recv<'a>(
        &'a mut self,
        _pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        loop {
            let Some(outbound) = self.rx.recv().await else {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            };
            self.release_units(outbound.units());
            if let Ok(ip) = outbound.packet.try_into_ip() {
                return Ok(std::iter::once(ip));
            }
        }
    }

    fn mtu(&self) -> MtuWatcher {
        self.mtu.clone()
    }
}
