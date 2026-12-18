// SPDX-License-Identifier: GPL-2.0-only
//! Decode already normalized ring records or dev3 replay frames. All fields are
//! untrusted, including comm. Never serialize the raw record to the desktop.
#![forbid(unsafe_code)]

pub const V1_SIZE: usize = 88;
pub const V2_SIZE: usize = 128;
pub const SECOND: u64 = 1_000_000_000;
pub const AGENT: u32 = 1;
pub const DOWNLOAD: u32 = 2;
pub const MEMFD: u32 = 4;
pub const INTERPRETER: u32 = 8;
pub const WATCH: u32 = 16;
pub const QUARANTINED: u32 = 32;

macro_rules! wire_enum {
    ($name:ident: $($value:ident),+) => {
        #[repr(u32)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($value),+ }
        impl TryFrom<u32> for $name {
            type Error = &'static str;
            fn try_from(value: u32) -> Result<Self, Self::Error> {
                [$(Self::$value),+].get(value as usize).copied().ok_or("unknown sensor tag")
            }
        }
    }
}

wire_enum!(Kind: Fork,Exec,Exit,Open,Write,Connect,Sendmsg,Memfd,Execveat,Rwx,
           Mprotect,AnonExec,Ptrace,VmWritev,IoUring,Userns,Module,Rename,Unlink,
           Truncate,Loss,Heartbeat);
wire_enum!(Class: Other,Credential,Document,Persistence,Download,Tcp,Udp,Dns,
           LocalDns,MemfdExec,UserExec,Interpreter,SensitivePersistence);
wire_enum!(Reason: None,File,SelfDefense,Quarantine,Feed,Zone,Uncategorized,Shadow,RogueBpf,PacketDenied,PacketShadow);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub ts: u64,
    pub start: u64,
    pub pstart: u64,
    pub cgroup: u64,
    pub ino: u64,
    pub count: u64,
    pub pid: u32,
    pub ppid: u32,
    pub dev: u32,
    pub kind: Kind,
    pub class: Class,
    pub uid: u32,
    comm: [u8; 16],
    pub generation: u32,
    pub zone_id: u32,
    pub taint_flags: u32,
    reserved: u32,
    ip: [u8; 16],
    pub port: u16,
    pub family: u8,
    pub protocol: u8,
    pub reason: Reason,
}
const _: () = assert!(std::mem::size_of::<Event>() == V2_SIZE);
const _: () = assert!(std::mem::offset_of!(Event, generation) == V1_SIZE);

fn field<const N: usize>(buf: &[u8], i: usize) -> Result<[u8; N], &'static str> {
    buf.get(i..)
        .and_then(|tail| tail.first_chunk())
        .copied()
        .ok_or("short sensor field")
}

impl Event {
    /// Instrument the denial queue before decoding. A tag alone never
    /// authorizes publication or makes a malformed frame acceptable.
    pub fn denial_tag(bytes: &[u8]) -> bool {
        bytes.get(124..).is_some_and(|reason| {
            reason == (Reason::Uncategorized as u32).to_le_bytes()
                || reason == (Reason::PacketDenied as u32).to_le_bytes()
        })
    }

    pub fn preview_tag(bytes: &[u8]) -> bool {
        bytes.get(124..).is_some_and(|reason| {
            reason == (Reason::Shadow as u32).to_le_bytes()
                || reason == (Reason::PacketShadow as u32).to_le_bytes()
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        Self::decode_frame(bytes, false)
    }

    /// Only live kernel program-load notices can originate outside enrollment.
    /// Never pass these records to the desktop user's graph or learning state.
    pub fn program_load(bytes: &[u8]) -> Result<Option<Self>, &'static str> {
        if bytes.get(124..) != Some(&(Reason::RogueBpf as u32).to_le_bytes()[..]) {
            return Ok(None);
        }
        Self::decode_frame(bytes, true).map(Some)
    }

    fn decode_frame(bytes: &[u8], system: bool) -> Result<Self, &'static str> {
        if !matches!(bytes.len(), V1_SIZE | V2_SIZE) {
            return Err("bad sensor frame length");
        }
        // Fixed sizes above make the reads total. No alignment or native-endian
        // assumptions and no casting attacker-controlled bits into Rust enums.
        let mut buf = [0; V2_SIZE];
        buf[..bytes.len()].copy_from_slice(bytes);
        let word = |i: usize| field(&buf, i).map(u32::from_le_bytes);
        let long = |i: usize| field(&buf, i).map(u64::from_le_bytes);
        let e = Self {
            ts: long(0)?,
            start: long(8)?,
            pstart: long(16)?,
            cgroup: long(24)?,
            ino: long(32)?,
            count: long(40)?,
            pid: word(48)?,
            ppid: word(52)?,
            dev: word(56)?,
            kind: word(60)?.try_into()?,
            class: word(64)?.try_into()?,
            uid: word(68)?,
            comm: field(&buf, 72)?,
            generation: word(88)?,
            zone_id: word(92)?,
            taint_flags: word(96)?,
            reserved: word(100)?,
            ip: field(&buf, 104)?,
            port: u16::from_le_bytes([buf[120], buf[121]]),
            family: buf[122],
            protocol: buf[123],
            reason: word(124)?.try_into()?,
        };
        if !system && !(1000..=59999).contains(&e.uid) {
            return Err("bad sensor uid");
        }
        if (system || e.reason == Reason::RogueBpf)
            && (e.kind != Kind::Module
                || e.reason != Reason::RogueBpf
                || e.class != Class::Other
                || e.family != 0
                || e.protocol != 0
                || e.ino != 0
                || e.dev != 0)
        {
            return Err("invalid program-load notice");
        }
        // A packet supplement is valid only for an already observed named
        // UDP send. It cannot masquerade as a process or file operation.
        if matches!(e.reason, Reason::PacketDenied | Reason::PacketShadow)
            && (e.kind != Kind::Sendmsg
                || e.protocol != 17
                || matches!(e.port, 0 | 67 | 547)
                || e.class != if e.port == 53 { Class::Dns } else { Class::Udp }
                || e.ino != 0
                || e.dev != 0
                || e.generation != 0
                || e.destination().is_none_or(|ip| {
                    ip.is_unspecified() || ip.is_loopback() || ip != ip.to_canonical()
                }))
        {
            return Err("invalid UDP packet decision");
        }
        use Kind::*;
        if matches!(e.kind, Loss | Heartbeat) {
            let zero = e.kind == Heartbeat;
            if (e.ts == 0) != zero
                || (e.count == 0) != zero
                || buf[8..40]
                    .iter()
                    .chain(&buf[48..60])
                    .chain(&buf[64..68])
                    .chain(&buf[72..])
                    .any(|&b| b != 0)
            {
                return Err("bad control frame");
            }
            return Ok(e);
        }
        let Some(n) = e.comm.iter().position(|b| *b == 0) else {
            return Err("bad task label");
        };
        if e.comm[n..].iter().any(|&b| b != 0)
            || !e.comm[..n]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"+_.-".contains(b))
            || e.pid == 0
            || e.pid > i32::MAX as u32
            || e.ppid > i32::MAX as u32
            || e.ts == 0
            || e.start == 0
            || e.count != 0
            || e.reserved != 0
            || e.taint_flags & !63 != 0
            || !matches!(e.family, 0 | 2 | 10)
            || !matches!(e.protocol, 0 | 6 | 17)
            || (e.family == 0 && (e.ip != [0; 16] || e.port != 0))
            || (e.family == 2 && e.ip[4..].iter().any(|&n| n != 0))
        {
            return Err("bad process frame");
        }
        use Class::*;
        let file = matches!(
            e.class,
            Other | Credential | Document | Persistence | Download
        );
        let ok = match e.kind {
            Exec => file || matches!(e.class, UserExec | MemfdExec | Interpreter),
            Open => file,
            Write | Rename | Unlink | Truncate => file || e.class == SensitivePersistence,
            Connect | Sendmsg => matches!(e.class, Tcp | Udp | Dns | LocalDns),
            _ => e.class == Other,
        };
        if !ok && e.reason == Reason::None {
            return Err("bad sensor class");
        }
        Ok(e)
    }

    pub fn name(&self) -> &str {
        std::str::from_utf8(&self.comm)
            .unwrap_or_default()
            .trim_end_matches('\0')
    }

    /// Local enrichment only. Address bytes do not enter the scorer or cards.
    pub fn destination(&self) -> Option<std::net::IpAddr> {
        match self.family {
            2 => Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                self.ip[0], self.ip[1], self.ip[2], self.ip[3],
            ))),
            10 => Some(self.ip.into()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_program_audit_is_separate_from_replay() {
        let mut buf = [0; V2_SIZE];
        buf[0] = 1;
        buf[8] = 1;
        buf[48] = 5;
        buf[60] = Kind::Module as u8;
        buf[124] = Reason::RogueBpf as u8;
        assert!(Event::decode(&buf).is_err());
        assert!(matches!(Event::program_load(&buf), Ok(Some(e)) if e.uid == 0 && e.pid == 5));
        buf[60] = Kind::Connect as u8;
        assert!(Event::program_load(&buf).is_err());
        buf[68..72].copy_from_slice(&1000u32.to_le_bytes());
        assert!(Event::decode(&buf).is_err());
        buf[68..72].fill(0);
        buf[124] = 0;
        assert!(matches!(Event::program_load(&buf), Ok(None)));
        assert!(Event::decode(&buf).is_err());
    }

    #[test]
    fn reject_truncation_unknown_tags_and_hidden_payloads() {
        let mut b = [0; 128];
        b[0] = 1;
        b[8] = 1;
        b[48] = 1;
        b[68..72].copy_from_slice(&1000u32.to_le_bytes());
        for n in 0..129 {
            assert_eq!(Event::decode(&b[..n]).is_ok(), n == 88 || n == 128);
        }
        for n in [40, 60, 64, 71, 73, 87, 99, 100, 111, 120, 122, 123, 124] {
            b[n] = 255;
            assert!(Event::decode(&b).is_err());
            b[n] = 0;
        }
        b[60] = Kind::Loss as u8;
        b[40] = 1;
        assert!(Event::decode(&b).is_err());
        b[8] = 0;
        b[48] = 0;
        assert!(Event::decode(&b).is_ok());
    }
}

#[test]
fn udp_packet_decisions_are_strictly_scoped() {
    for tag in [Reason::PacketDenied, Reason::PacketShadow] {
        for (port, class) in [(53u16, Class::Dns), (8500, Class::Udp)] {
            let mut frame = [0; V2_SIZE];
            frame[0] = 1;
            frame[8] = 1;
            frame[48] = 5;
            frame[60] = Kind::Sendmsg as u8;
            frame[64] = class as u8;
            frame[68..72].copy_from_slice(&1000u32.to_le_bytes());
            frame[104..108].copy_from_slice(&[198, 51, 100, 2]);
            frame[120..122].copy_from_slice(&port.to_le_bytes());
            frame[122] = 2;
            frame[123] = 17;
            frame[124] = tag as u8;
            assert!(matches!(Event::decode(&frame), Ok(e) if e.reason==tag));
            for (index, bad) in [
                (32, 1),
                (56, 1),
                (60, Kind::Connect as u8),
                (64, Class::Tcp as u8),
                (88, 1),
                (104, 127),
                (122, 0),
                (123, 6),
                (124, 11),
            ] {
                let mut malformed = frame;
                malformed[index] = bad;
                assert!(Event::decode(&malformed).is_err());
            }
            for bad in [0u16, 67, 547, if port == 53 { 8500 } else { 53 }] {
                let mut malformed = frame;
                malformed[120..122].copy_from_slice(&bad.to_le_bytes());
                assert!(Event::decode(&malformed).is_err());
            }
            frame[122] = 10;
            frame[104..120].copy_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
            assert!(Event::decode(&frame).is_err());
            frame[104..120].copy_from_slice(
                &std::net::Ipv4Addr::new(192, 0, 2, 1)
                    .to_ipv6_mapped()
                    .octets(),
            );
            assert!(Event::decode(&frame).is_err());
            frame[104..120].copy_from_slice(
                &std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets(),
            );
            assert!(matches!(Event::decode(&frame), Ok(e) if e.reason==tag));
        }
    }
}
