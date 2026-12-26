// SPDX-License-Identifier: GPL-2.0-only
//! Constant-time SipHash-2-4 PRF (Aumasson & Bernstein, INDOCRYPT 2012),
//! keyed port projections (defeating unkeyed collision attacks), and canonical
//! IPv4 (`/24`, `/20`) & IPv6 (`/64`, `/48`) prefix utilities (Gasser et al., IMC 2018).
//! Zero `unsafe` code, zero unchecked indexing, zero heap allocations.

use std::net::IpAddr;

/// 128-bit secret key for SipHash-2-4.
#[derive(Clone, Copy, Debug)]
pub struct SipKey {
    pub k0: u64,
    pub k1: u64,
}

impl SipKey {
    /// Create a key from two 64-bit words.
    #[must_use]
    pub const fn new(k0: u64, k1: u64) -> Self {
        Self { k0, k1 }
    }

    /// Derive a domain-separated subkey using fixed odd mixing constants.
    #[must_use]
    pub const fn derive(self, domain: u64) -> Self {
        Self {
            k0: self.k0 ^ domain,
            k1: self.k1 ^ domain.rotate_left(17),
        }
    }
}

#[inline]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13) ^ *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16) ^ *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21) ^ *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17) ^ *v2;
    *v2 = v2.rotate_left(32);
}

/// Exact SipHash-2-4 keyed 64-bit pseudorandom function over arbitrary bytes.
#[must_use]
pub fn siphash24(key: SipKey, data: &[u8]) -> u64 {
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ key.k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ key.k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ key.k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ key.k1;

    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(chunk);
        let m = u64::from_le_bytes(buf);
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let rem = chunks.remainder();
    let mut b = ((data.len() & 0xff) as u64) << 56;
    for (idx, &byte) in rem.iter().enumerate() {
        b |= u64::from(byte) << (idx * 8);
    }

    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xff;
    for _ in 0..4 {
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

/// Constant-time 32-bit equality comparison (avoids secret-dependent branches).
#[inline]
#[must_use]
pub fn ct_eq_u32(a: u32, b: u32) -> bool {
    let diff = a ^ b;
    let collapsed = diff | diff.wrapping_neg();
    (collapsed >> 31) == 0
}

/// Returns `true` if `ip` is an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`).
#[inline]
#[must_use]
pub fn is_ipv4_mapped_v6(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
}

/// Canonicalize IPv4-mapped IPv6 addresses to IPv4 for defense-in-depth identity consistency.
#[inline]
#[must_use]
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Canonical fixed-width prefix representation: `/24` or `/20` for IPv4, `/64` or `/48` for IPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PrefixKey {
    pub family: u8,
    pub bytes: [u8; 8],
}

impl PrefixKey {
    /// Extract canonical fine prefix: `/24` (IPv4) or `/64` (IPv6).
    #[must_use]
    pub fn of(ip: IpAddr) -> Self {
        match canonical_ip(ip) {
            IpAddr::V4(v4) => {
                let [o0, o1, o2, _] = v4.octets();
                Self {
                    family: 4,
                    bytes: [o0, o1, o2, 0, 0, 0, 0, 0],
                }
            }
            IpAddr::V6(v6) => {
                let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = v6.octets();
                Self {
                    family: 6,
                    bytes: [b0, b1, b2, b3, b4, b5, b6, b7],
                }
            }
        }
    }

    /// Extract coarse aggregate prefix: `/20` (IPv4) or `/48` (IPv6) to catch
    /// coordinated sweeps split across adjacent `/24`s or IPv6 `/56`->`/64` subnets.
    #[must_use]
    pub fn coarse_of(ip: IpAddr) -> Self {
        match canonical_ip(ip) {
            IpAddr::V4(v4) => {
                let [o0, o1, o2, _] = v4.octets();
                Self {
                    family: 14,
                    bytes: [o0, o1, o2 & 0xf0, 0, 0, 0, 0, 0],
                }
            }
            IpAddr::V6(v6) => {
                let [b0, b1, b2, b3, b4, b5, ..] = v6.octets();
                Self {
                    family: 16,
                    bytes: [b0, b1, b2, b3, b4, b5, 0, 0],
                }
            }
        }
    }

    /// Encode prefix key as a compact 9-byte slice for keyed hashing.
    #[must_use]
    pub const fn as_bytes(&self) -> [u8; 9] {
        let [b0, b1, b2, b3, b4, b5, b6, b7] = self.bytes;
        [self.family, b0, b1, b2, b3, b4, b5, b6, b7]
    }
}

/// Encode an IP address into a fixed 17-byte canonical wire buffer.
#[must_use]
pub fn ip_bytes(ip: IpAddr) -> [u8; 17] {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let [o0, o1, o2, o3] = v4.octets();
            [4, o0, o1, o2, o3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        }
        IpAddr::V6(v6) => {
            let [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15] =
                v6.octets();
            [
                6, b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,
            ]
        }
    }
}

/// Returns `true` for RFC 1918 private, link-local, ULA, or multicast LAN peers.
#[must_use]
pub fn is_lan_private(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            let [s0, ..] = v6.segments();
            (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80 || v6.is_multicast()
        }
    }
}

/// Per-boot keyed 64-bit port-to-bit projection (0..63), preventing precomputed
/// unkeyed hash-collision port-scan evasion (`RC-01`).
#[inline]
#[must_use]
pub fn keyed_port_bit(port_key: SipKey, port: u16) -> u64 {
    let h = siphash24(port_key, &port.to_le_bytes());
    1u64 << (h & 63)
}

/// Per-boot keyed 16-bit non-zero port fingerprint for the Pre-SLRU shadow sketch.
#[inline]
#[must_use]
pub fn keyed_port_fingerprint(port_key: SipKey, port: u16) -> u16 {
    let fp = (siphash24(port_key, &port.to_le_bytes()) >> 16) as u16;
    if fp == 0 {
        1
    } else {
        fp
    }
}
