// SPDX-License-Identifier: GPL-2.0-only
//! Private HearthWall samples. Never log packet prefixes, addresses or
//! process identities. A sample describes an observed packet, not a verdict.
use super::field;
use std::{fmt, net::IpAddr};

/// The header is versioned independently from the V1/V2 desktop ABI.
pub const WALL_HEADER: usize = 128;
pub const WALL_CAPTURE: usize = 4096;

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
            || !(1000..60000).contains(&sample.uid)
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
}
