// SPDX-License-Identifier: GPL-2.0-only
//! Private HearthWall samples. Never log packet prefixes, addresses or
//! process identities. A sample describes an observed packet, not a verdict.
use super::field;
use std::{fmt, net::IpAddr};

/// The header is versioned independently from the V1/V2 desktop ABI.
pub const WALL_HEADER: usize = 128;
pub const WALL_CAPTURE: usize = 4096;
/// Fixed header + bounded payload capture for unsolicited kernel XDP ingress events.
pub const XDP_HEADER: usize = 72;
pub const XDP_CAPTURE: usize = 128;
pub const XDP_RECORD: usize = XDP_HEADER + XDP_CAPTURE;

pub const XDP_OUTBOUND_MATCH: u16 = 1 << 0;
pub const XDP_CONFLICT: u16 = 1 << 1;
pub const XDP_RH0: u16 = 1 << 2;
pub const XDP_EXT_OVERFLOW: u16 = 1 << 3;
pub const XDP_MAPPED_V6: u16 = 1 << 4;
pub const XDP_TINY_FRAG: u16 = 1 << 5;
pub const XDP_TCP_OPT_ANOM: u16 = 1 << 6;
pub const XDP_MIRAGE_TX: u16 = 1 << 7;
pub const XDP_MIRAGE_ZWP_TX: u16 = 1 << 8;
pub const XDP_MIRAGE_VERIFIED: u16 = 1 << 9;
pub const XDP_OPEN_PORT: u16 = 1 << 10;
pub const XDP_FLAG_MASK: u16 = (1 << 11) - 1;

// The lower six bits retain the V2 Event vocabulary. Additional bits are
// observations, never proof of abuse or permission to take action alone.
// "Attempt" bits are observed at LSM entry, before the final syscall result.
pub const WALL_TRACED: u32 = 1 << 6;
pub const WALL_DELETED_IMAGE: u32 = 1 << 7;
pub const WALL_USER_IMAGE: u32 = 1 << 8;
pub const WALL_CREDENTIALS: u32 = 1 << 9;
pub const WALL_IO_WORKER: u32 = 1 << 10;
/// Attempt to open a raw, encapsulation or system networking socket.
pub const WALL_RAW_SOCKET: u32 = 1 << 11;
/// Socket descriptor receipt attempt.
pub const WALL_FD_RECEIVED: u32 = 1 << 12;
/// Anonymous executable mapping attempt (including legitimate JIT use).
pub const WALL_ANON_EXEC: u32 = 1 << 13;
/// Attempted non-exec promotion to effective UID 0.
pub const WALL_PRIVILEGE: u32 = 1 << 14;
pub const WALL_TAINT_MASK: u32 = (1 << 15) - 1;

/// Match the socket cookie *and* the sender and remote endpoint. In
/// particular, one unconnected UDP socket can serve unrelated destinations.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct WallTarget {
    pub cookie: u64,
    pub uid: u32,
    pub start: u64,
    pub remote: IpAddr,
    pub port: u16,
    pub protocol: u8,
}

impl fmt::Debug for WallTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WallTarget").finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct WallSample {
    /// CLOCK_MONOTONIC nanoseconds, like Event::ts.
    pub ts: u64,
    /// Sender's thread group leader start_boottime in nanoseconds.
    pub start: u64,
    pub cgroup: u64,
    pub cookie: u64,
    pub lineage: u64,
    pub ino: u64,
    pub dev: u32,
    pub generation: u32,
    pub uid: u32,
    pub pid: u32,
    pub taint_flags: u32,
    pub zone_id: u32,
    pub remote: IpAddr,
    pub local: IpAddr,
    pub port: u16,
    pub local_port: u16,
    pub protocol: u8,
    pub ingress: bool,
    pub tcp_flags: u8,
    pub seq: u32,
    /// Original transport payload size. A prefix may be absent or truncated.
    pub payload_len: u32,
    pub payload: Vec<u8>,
}

impl fmt::Debug for WallSample {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WallSample").finish_non_exhaustive()
    }
}

impl WallSample {
    pub fn target(&self) -> WallTarget {
        WallTarget {
            cookie: self.cookie,
            uid: self.uid,
            start: self.start,
            remote: self.remote,
            port: self.port,
            protocol: self.protocol,
        }
    }

    /// The callback must also check membership in the active enrollment.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        let (header, payload) = bytes
            .split_at_checked(WALL_HEADER)
            .ok_or("short wall sample")?;
        let byte = |i| header.get(i).copied().ok_or("short wall header");
        let short = |i| field(header, i).map(u16::from_le_bytes);
        let word = |i| field(header, i).map(u32::from_le_bytes);
        let long = |i| field(header, i).map(u64::from_le_bytes);
        let family = byte(111)?;
        let address = |i| {
            let octets: [u8; 16] = field(header, i)?;
            match family {
                2 if octets.get(4..) == Some(&[0; 12]) => {
                    let [a, b, c, d, ..] = octets;
                    Ok(IpAddr::from([a, b, c, d]))
                }
                10 => Ok(IpAddr::from(octets)),
                _ => Err("invalid wall address"),
            }
        };
        let capture = usize::from(short(120)?);
        let payload_len = word(116)?;
        if short(122)? != 1
            || word(124)? != 0
            || capture != payload.len()
            || capture > WALL_CAPTURE
            || capture > payload_len as usize
            || payload_len > 1 << 20
        {
            return Err("invalid wall length or version");
        }
        let sample = Self {
            ts: long(0)?,
            start: long(8)?,
            cgroup: long(16)?,
            cookie: long(24)?,
            lineage: long(32)?,
            ino: long(40)?,
            dev: word(48)?,
            generation: word(52)?,
            uid: word(56)?,
            pid: word(60)?,
            taint_flags: word(64)?,
            zone_id: word(68)?,
            remote: address(72)?,
            local: address(88)?,
            port: short(104)?,
            local_port: short(106)?,
            protocol: byte(108)?,
            ingress: match byte(109)? {
                0 => false,
                1 => true,
                _ => return Err("invalid wall direction"),
            },
            tcp_flags: byte(110)?,
            seq: word(112)?,
            payload_len,
            payload: payload.to_vec(),
        };
        if sample.ts == 0
            || sample.start == 0
            || sample.cookie == 0
            || !(1000..65534).contains(&sample.uid)
            || !(1..=i32::MAX as u32).contains(&sample.pid)
            || sample.taint_flags & !WALL_TAINT_MASK != 0
            || !matches!(sample.protocol, 6 | 17)
            || (sample.protocol == 17 && (sample.seq != 0 || sample.tcp_flags != 0))
            || sample.port == 0
            || sample.local_port == 0
            || sample.remote.is_unspecified()
            || sample.local.is_unspecified()
            || sample.remote.to_canonical() != sample.remote
            || sample.local.to_canonical() != sample.local
        {
            return Err("invalid wall identity or transport");
        }
        Ok(sample)
    }
}

/// Unsolicited Ethernet/XDP ingress event emitted by `wall_xdp` before socket assignment.
/// Never log peer addresses or raw payload bytes outside the private analysis path.
#[derive(Clone, PartialEq, Eq)]
pub struct XdpSample {
    /// `CLOCK_MONOTONIC` nanoseconds (`bpf_ktime_get_ns()`).
    pub ts: u64,
    pub remote: IpAddr,
    pub local: IpAddr,
    pub ifindex: u32,
    pub tcp_seq: u32,
    pub tcp_ack: u32,
    pub payload_len: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub wire_len: u16,
    pub xdp_flags: u16,
    pub protocol: u8,
    pub tcp_flags: u8,
    pub ipv6_ext_headers: u8,
    pub payload: Vec<u8>,
}

impl fmt::Debug for XdpSample {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XdpSample").finish_non_exhaustive()
    }
}

impl XdpSample {
    /// Decode a fixed 200-byte `hw_xdp_event` ringbuffer record from `wall_xdp`.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != XDP_RECORD {
            return Err("invalid xdp record length");
        }
        let (header, payload_buf) = bytes
            .split_at_checked(XDP_HEADER)
            .ok_or("short xdp header")?;
        let byte = |i| header.get(i).copied().ok_or("short xdp header");
        let short = |i| field(header, i).map(u16::from_le_bytes);
        let word = |i| field(header, i).map(u32::from_le_bytes);
        let long = |i| field(header, i).map(u64::from_le_bytes);

        let protocol = byte(68)?;
        let family = byte(69)?;
        let captured = usize::from(short(62)?);
        let xdp_flags = short(64)?;
        let version = short(66)?;
        if version != 1 || captured > XDP_CAPTURE || (xdp_flags & !XDP_FLAG_MASK) != 0 {
            return Err("invalid xdp version or flags");
        }
        let address = |i| {
            let octets: [u8; 16] = field(header, i)?;
            match family {
                2 if octets.get(4..) == Some(&[0; 12]) => {
                    let [a, b, c, d, ..] = octets;
                    Ok(IpAddr::from([a, b, c, d]))
                }
                10 => Ok(IpAddr::from(octets)),
                _ => Err("invalid xdp address"),
            }
        };
        let remote = address(8)?;
        let local = address(24)?;
        let payload = payload_buf
            .get(..captured)
            .ok_or("invalid xdp capture")?
            .to_vec();
        let sample = Self {
            ts: long(0)?,
            remote,
            local,
            ifindex: word(40)?,
            tcp_seq: word(44)?,
            tcp_ack: word(48)?,
            payload_len: word(52)?,
            src_port: short(56)?,
            dst_port: short(58)?,
            wire_len: short(60)?,
            xdp_flags,
            protocol,
            tcp_flags: byte(70)?,
            ipv6_ext_headers: byte(71)?,
            payload,
        };
        if sample.ts == 0
            || !matches!(sample.protocol, 0 | 1 | 6 | 17 | 43 | 44 | 51 | 58 | 60)
            || sample.payload_len > (1 << 20)
            || ((sample.xdp_flags & XDP_MAPPED_V6) == 0
                && (sample.remote.to_canonical() != sample.remote
                    || sample.local.to_canonical() != sample.local))
        {
            return Err("invalid xdp sample fields");
        }
        Ok(sample)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn packet(payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0; WALL_HEADER];
        for i in [0, 8, 16, 24, 32, 40, 48, 52, 60] {
            b[i] = i as u8 + 1;
        }
        b[56..60].copy_from_slice(&1000u32.to_le_bytes());
        b[72..76].copy_from_slice(&[203, 0, 113, 9]);
        b[88..92].copy_from_slice(&[10, 0, 0, 10]);
        b[104..106].copy_from_slice(&443u16.to_le_bytes());
        b[106..108].copy_from_slice(&38400u16.to_le_bytes());
        b[108] = 6;
        b[109] = 1;
        b[110] = 0x18;
        b[111] = 2;
        b[112..116].copy_from_slice(&u32::MAX.to_le_bytes());
        b[116..120].copy_from_slice(&4096u32.to_le_bytes());
        b[120..122].copy_from_slice(&(payload.len() as u16).to_le_bytes());
        b[122] = 1;
        b.extend(payload);
        b
    }

    #[test]
    fn decodes_endpoint_identity_and_redacts_debug() {
        let b = packet(b"PRIVATE");
        let p = WallSample::decode(&b).unwrap();
        assert_eq!(
            (p.ts, p.start, p.cgroup, p.cookie, p.lineage, p.ino),
            (1, 9, 17, 25, 33, 41)
        );
        assert_eq!((p.dev, p.generation, p.uid, p.pid), (49, 53, 1000, 61));
        assert_eq!(p.remote.to_string(), "203.0.113.9");
        assert_eq!(p.local.to_string(), "10.0.0.10");
        assert_eq!(
            (p.port, p.local_port, p.protocol, p.tcp_flags, p.seq),
            (443, 38400, 6, 24, u32::MAX)
        );
        assert!(p.ingress);
        assert_eq!(p.payload_len, 4096);
        assert_eq!(p.payload, b"PRIVATE");
        assert_eq!(
            format!("{p:?} {:?} ", p.target()),
            "WallSample { .. } WallTarget { .. } "
        );
        assert_eq!(
            p.target(),
            WallTarget {
                cookie: 25,
                uid: 1000,
                start: 9,
                remote: p.remote,
                port: 443,
                protocol: 6
            }
        );
    }

    #[test]
    fn wall_taints_do_not_expand_desktop_abi() {
        let mut b = packet(&[]);
        let extended = WALL_TRACED
            | WALL_DELETED_IMAGE
            | WALL_USER_IMAGE
            | WALL_CREDENTIALS
            | WALL_IO_WORKER
            | WALL_RAW_SOCKET
            | WALL_FD_RECEIVED
            | WALL_ANON_EXEC
            | WALL_PRIVILEGE;
        assert_eq!(extended | 63, WALL_TAINT_MASK);
        b[64..68].copy_from_slice(&WALL_TAINT_MASK.to_le_bytes());
        assert_eq!(WallSample::decode(&b).unwrap().taint_flags, WALL_TAINT_MASK);

        let mut event = [0u8; crate::V2_SIZE];
        event[0] = 1;
        event[8] = 1;
        event[48] = 4;
        event[68..72].copy_from_slice(&1000u32.to_le_bytes());
        assert!(crate::Event::decode(&event).is_ok());
        event[96..100].copy_from_slice(&WALL_TRACED.to_le_bytes());
        assert!(crate::Event::decode(&event).is_err());
    }

    #[test]
    fn rejects_trailing_or_unscoped_records() {
        let b = packet(&[1, 2, 3]);
        for n in 0..b.len() {
            assert!(WallSample::decode(&b[..n]).is_err());
        }
        for (i, value) in [
            (0, 0),
            (8, 0),
            (24, 0),
            (56, 0),
            (60, 0),
            (63, 128),
            (65, 128),
            (76, 1),
            (101, 1),
            (108, 17),
            (108, 1),
            (109, 2),
            (111, 1),
            (117, 0),
            (119, 1),
            (120, 1),
            (122, 2),
            (124, 1),
            (127, 1),
        ] {
            let mut malformed = b.clone();
            malformed[i] = value;
            assert!(WallSample::decode(&malformed).is_err(), "index {i}");
        }
        assert!(WallSample::decode(&packet(&[0; WALL_CAPTURE])).is_ok());
        assert!(WallSample::decode(&packet(&[0; WALL_CAPTURE + 1])).is_err());
    }

    #[test]
    fn accepts_v6_datagrams_without_capture_but_rejects_mapped_v4() {
        let mut b = packet(&[]);
        b[108] = 17;
        b[110] = 0;
        b[111] = 10;
        b[112..120].fill(0);
        b[72..88].copy_from_slice(
            &"2001:db8::9"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        let p = WallSample::decode(&b).unwrap();
        assert_eq!(p.remote.to_string(), "2001:db8::9");
        assert!(p.payload.is_empty());
        b[72..88].copy_from_slice(&std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets());
        assert!(WallSample::decode(&b).is_err());
    }

    #[test]
    fn decodes_xdp_sample_and_redacts_debug() {
        let mut raw = vec![0u8; XDP_RECORD];
        raw[0..8].copy_from_slice(&123_456_789u64.to_le_bytes());
        raw[8..12].copy_from_slice(&[198, 51, 100, 77]);
        raw[24..28].copy_from_slice(&[10, 200, 0, 10]);
        raw[40..44].copy_from_slice(&2u32.to_le_bytes());
        raw[44..48].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        raw[48..52].copy_from_slice(&0x5566_7788u32.to_le_bytes());
        raw[52..56].copy_from_slice(&11u32.to_le_bytes());
        raw[56..58].copy_from_slice(&51_234u16.to_le_bytes());
        raw[58..60].copy_from_slice(&22u16.to_le_bytes());
        raw[60..62].copy_from_slice(&65u16.to_le_bytes());
        raw[62..64].copy_from_slice(&11u16.to_le_bytes());
        raw[64..66].copy_from_slice(&XDP_MIRAGE_VERIFIED.to_le_bytes());
        raw[66..68].copy_from_slice(&1u16.to_le_bytes());
        raw[68] = 6;
        raw[69] = 2;
        raw[70] = 0x18;
        raw[72..83].copy_from_slice(b"CANARY_DATA");

        let ev = XdpSample::decode(&raw).unwrap();
        assert_eq!(ev.ts, 123_456_789);
        assert_eq!(ev.remote.to_string(), "198.51.100.77");
        assert_eq!(ev.local.to_string(), "10.200.0.10");
        assert_eq!((ev.src_port, ev.dst_port, ev.wire_len), (51_234, 22, 65));
        assert_eq!((ev.tcp_seq, ev.tcp_ack, ev.tcp_flags), (0x1122_3344, 0x5566_7788, 0x18));
        assert_eq!(ev.payload, b"CANARY_DATA");
        let dbg = format!("{ev:?}");
        assert_eq!(dbg, "XdpSample { .. }");
        assert!(!dbg.contains("198.51.100.77") && !dbg.contains("CANARY_DATA"));

        // Reject wrong length, unknown flags, or bad version.
        assert!(XdpSample::decode(&raw[..XDP_RECORD - 1]).is_err());
        let mut bad_flag = raw.clone();
        bad_flag[64..66].copy_from_slice(&0x8000u16.to_le_bytes());
        assert!(XdpSample::decode(&bad_flag).is_err());

        // Accept IPv4-mapped IPv6 ONLY when XDP_MAPPED_V6 anomaly flag is set.
        let mut mapped = vec![0u8; XDP_RECORD];
        mapped[0..8].copy_from_slice(&99u64.to_le_bytes());
        mapped[8..24].copy_from_slice(&std::net::Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().octets());
        mapped[24..40].copy_from_slice(&std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        mapped[66..68].copy_from_slice(&1u16.to_le_bytes());
        mapped[68] = 6;
        mapped[69] = 10;
        assert!(XdpSample::decode(&mapped).is_err());
        mapped[64..66].copy_from_slice(&XDP_MAPPED_V6.to_le_bytes());
        assert!(XdpSample::decode(&mapped).is_ok());
    }

    #[test]
    fn decodes_ipv6_ext_header_protocols_and_rejects_unknown() {
        let make = |protocol: u8, flags: u16| {
            let mut raw = vec![0u8; XDP_RECORD];
            raw[0..8].copy_from_slice(&123u64.to_le_bytes());
            raw[8..24].copy_from_slice(
                &std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets(),
            );
            raw[24..40].copy_from_slice(
                &std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets(),
            );
            raw[64..66].copy_from_slice(&flags.to_le_bytes());
            raw[66..68].copy_from_slice(&1u16.to_le_bytes());
            raw[68] = protocol;
            raw[69] = 10;
            raw[71] = 1;
            raw
        };

        let rh0 = XdpSample::decode(&make(43, XDP_RH0)).unwrap();
        assert_eq!((rh0.protocol, rh0.xdp_flags), (43, XDP_RH0));
        let tiny = XdpSample::decode(&make(44, XDP_TINY_FRAG)).unwrap();
        assert_eq!((tiny.protocol, tiny.xdp_flags), (44, XDP_TINY_FRAG));
        let overflow = XdpSample::decode(&make(60, XDP_EXT_OVERFLOW)).unwrap();
        assert_eq!((overflow.protocol, overflow.xdp_flags), (60, XDP_EXT_OVERFLOW));
        assert!(XdpSample::decode(&make(0, XDP_EXT_OVERFLOW)).is_ok());
        assert!(XdpSample::decode(&make(51, XDP_EXT_OVERFLOW)).is_ok());

        for bad in [99u8, 255u8] {
            assert!(XdpSample::decode(&make(bad, 0)).is_err(), "protocol {bad}");
        }
    }
}
