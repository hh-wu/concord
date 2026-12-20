use std::net::{IpAddr, Ipv6Addr};

/// The one's-complement sum of `data` added to `sum`, not yet folded.
///
/// Accumulates 4 independent `u32` lanes into `u64` accumulators over 256 MiB blocks
/// (`<= 2^26 * (2^32 - 1) < 2^58 < 2^64`, zero intra-block carry chains or overflow),
/// folds each block to `u16` via [`fold`], and converts native-endian lanes to big-endian once
/// via `u16::swap_bytes` on little-endian targets (Lean 4 `four_lane_exact_fold16_eq`).
pub fn sum_bytes(mut sum: u64, data: &[u8]) -> u64 {
    const BLOCK_BYTES: usize = 256 * 1024 * 1024;
    for block in data.chunks(BLOCK_BYTES) {
        let mut s0 = 0u64;
        let mut s1 = 0u64;
        let mut s2 = 0u64;
        let mut s3 = 0u64;
        let (chunks16, rem16) = block.as_chunks::<16>();
        for c in chunks16 {
            s0 += u64::from(u32::from_ne_bytes([c[0], c[1], c[2], c[3]]));
            s1 += u64::from(u32::from_ne_bytes([c[4], c[5], c[6], c[7]]));
            s2 += u64::from(u32::from_ne_bytes([c[8], c[9], c[10], c[11]]));
            s3 += u64::from(u32::from_ne_bytes([c[12], c[13], c[14], c[15]]));
        }
        let (chunks4, rem4) = rem16.as_chunks::<4>();
        for c in chunks4 {
            s0 += u64::from(u32::from_ne_bytes(*c));
        }
        let mut acc = (s0 + s1) + (s2 + s3);
        let (chunks2, rem2) = rem4.as_chunks::<2>();
        for c in chunks2 {
            acc += u64::from(u16::from_ne_bytes(*c));
        }
        if let Some(&odd) = rem2.first() {
            // Even-indexed trailing byte sits in the low byte on LE (becomes high byte after swap)
            // and directly in the high byte on BE.
            acc += u64::from(u16::from_ne_bytes([odd, 0]));
        }
        let folded = fold(acc);
        let be = if cfg!(target_endian = "little") {
            u64::from(folded.swap_bytes())
        } else {
            u64::from(folded)
        };
        let (added, carry) = sum.overflowing_add(be);
        sum = added + u64::from(carry);
    }
    sum
}

pub fn fold(mut sum: u64) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

pub fn finish(sum: u64) -> u16 {
    !fold(sum)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum L4Checksum {
    #[default]
    Full,
    /// Only the pseudo-header sum, which a device with checksum offload completes.
    Pseudo,
}

pub(super) fn l4_checksum(mode: L4Checksum, pseudo: u64, l4: &[u8]) -> u16 {
    match mode {
        L4Checksum::Full => finish(sum_bytes(pseudo, l4)),
        L4Checksum::Pseudo => fold(pseudo),
    }
}

pub fn pseudo_header(src: IpAddr, dst: IpAddr, proto: u8, len: usize) -> u64 {
    let mut sum = 0;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            sum = sum_bytes(sum, &s.octets());
            sum = sum_bytes(sum, &d.octets());
        }
        (s, d) => {
            sum = sum_bytes(sum, &v6(s).octets());
            sum = sum_bytes(sum, &v6(d).octets());
        }
    }
    sum + u64::from(proto) + len as u64
}

fn v6(addr: IpAddr) -> Ipv6Addr {
    match addr {
        IpAddr::V6(addr) => addr,
        IpAddr::V4(addr) => addr.to_ipv6_mapped(),
    }
}
