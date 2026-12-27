// SPDX-License-Identifier: GPL-2.0-only
//! The live feature embeds one CO-RE object. Nothing loads on import.
#[cfg(feature = "live")]
mod anchors;
#[cfg(any(test, feature = "live"))]
mod labels;
#[cfg(feature = "live")]
mod live;
#[cfg(any(test, feature = "live"))]
mod outgoing;
#[cfg(feature = "live")]
pub use live::*;

/// Zone BPF flag permitting Landlock-pinned `AF_UNIX` sockets (e.g. Wayland/LSP) in `dev` zones.
pub const ZONE_FLAG_ALLOW_UNIX: u32 = 1;
/// Zone BPF flag permitting loopback (`127.0.0.1` / `::1`) TCP/UDP binds in `dev` zones.
pub const ZONE_FLAG_ALLOW_LOOPBACK_BIND: u32 = 2;
/// Mask of all recognized `zone_flags` bits.
pub const ZONE_FLAGS_MASK: u32 = ZONE_FLAG_ALLOW_UNIX | ZONE_FLAG_ALLOW_LOOPBACK_BIND;

pub fn safemode(cmdline: &str) -> bool {
    cmdline
        .split_ascii_whitespace()
        .any(|v| matches!(v, "hearth.safemode=1" | "avfw.safemode=1"))
}

#[cfg(any(test, feature = "live"))]
mod wire {
    use std::{
        io::{Error, ErrorKind, Result},
        net::IpAddr,
    };
    pub fn bad(msg: &str) -> Error {
        Error::new(ErrorKind::InvalidInput, msg)
    }
    pub fn enroll(uids: &[u32]) -> Result<()> {
        if uids.is_empty()
            || uids.len() > 64
            || uids
                .iter()
                .enumerate()
                .any(|(i, v)| !(1000..65534).contains(v) || uids[..i].contains(v))
        {
            return Err(bad("expected 1–64 distinct desktop accounts"));
        }
        Ok(())
    }
    pub fn append_prefix(keys: &mut Vec<u8>, ip: IpAddr, bits: u8) -> Result<()> {
        let len = u32::from(bits).to_ne_bytes();
        match ip {
            IpAddr::V4(a)
                if (8..=32).contains(&bits)
                    && u32::from(a).trailing_zeros() >= 32 - u32::from(bits) =>
            {
                keys.extend(len);
                keys.extend(a.octets())
            }
            IpAddr::V6(a)
                if (16..=128).contains(&bits)
                    && u128::from(a).trailing_zeros() >= 128 - u32::from(bits) =>
            {
                keys.extend(len);
                keys.extend(a.octets())
            }
            _ => return Err(bad("invalid or too broad LPM prefix")),
        }
        Ok(())
    }

    pub fn dns_key(zone: u32, ip: IpAddr) -> Result<[u8; 24]> {
        let mut key = [0; 24];
        if zone == 0 {
            return Err(bad("host zone cannot accept agent grants"));
        }
        key[..4].copy_from_slice(&zone.to_ne_bytes());
        match ip {
            IpAddr::V4(a) => {
                let [x, y, z, _] = a.octets();
                if a.is_private()
                    || a.is_loopback()
                    || a.is_link_local()
                    || a.is_documentation()
                    || x == 0
                    || x >= 224
                    || (x == 100 && (64..128).contains(&y))
                    || (x == 198 && matches!(y, 18 | 19))
                    || (x == 192 && ((y == 0 && z == 0) || (y == 88 && z == 99)))
                {
                    return Err(bad("non-public zone target"));
                }
                key[4] = 2;
                key[8..12].copy_from_slice(&a.octets());
            }
            IpAddr::V6(a) => {
                let s = a.segments();
                if !(0x2000..0x4000).contains(&s[0])
                    || s[0] == 0x2002
                    || (s[0] == 0x2001 && (s[1] <= 0x1ff || s[1] == 0xdb8))
                    || (s[0] == 0x3fff && s[1] < 0x1000)
                {
                    return Err(bad("non-public zone target"));
                }
                key[4] = 10;
                key[8..].copy_from_slice(&a.octets());
            }
        }
        Ok(key)
    }
    pub fn sanitize(frame: &mut [u8; 128]) {
        let mut end = false;
        frame[87] = 0;
        for c in &mut frame[72..88] {
            end |= *c == 0;
            if end {
                *c = 0;
            } else if !(c.is_ascii_alphanumeric() || b"+_.-".contains(c)) {
                *c = b'_';
            }
        }
        frame[40..48].fill(0); // report loss from per-UID counters
    }
}

#[cfg(test)]
mod tests {
    use super::{safemode, wire::*};
    #[test]
    fn no_ambiguous_arming() {
        assert!(safemode("quiet hearth.safemode=1 root=foo"));
        assert!(safemode("avfw.safemode=1\n"));
        assert!(!safemode("nohearth.safemode=1 hearth.safemode=11"));
        for ids in [
            vec![],
            vec![0],
            vec![65534],
            vec![1000, 1000],
            (1000..1065).collect(),
        ] {
            assert!(enroll(&ids).is_err());
        }
        assert!(enroll(&[1000, 59999, 60100, 65533]).is_ok());
    }
    #[test]
    fn private_frame() {
        let mut f = [0xff; 128];
        f[72..77].copy_from_slice(b"a/!\0x");
        sanitize(&mut f);
        assert_eq!(&f[72..77], b"a__\0\0");
        assert_eq!(&f[40..48], &[0; 8]);
        assert_eq!(f[88], 255);
    }
    #[test]
    fn checked_lpm() {
        let mut keys = Vec::new();
        append_prefix(&mut keys, "203.0.113.0".parse().unwrap(), 24).unwrap();
        assert_eq!(keys, [24, 0, 0, 0, 203, 0, 113, 0]);
        for (ip, bits) in [("203.0.113.1", 24), ("::", 0), ("::", 255)] {
            assert!(append_prefix(&mut keys, ip.parse().unwrap(), bits).is_err());
        }
        assert_eq!(keys.len(), 8);
        append_prefix(&mut keys, "2001:db8::".parse().unwrap(), 32).unwrap();
        assert_eq!(keys.len(), 28);
        assert_eq!(&keys[8..16], [32, 0, 0, 0, 32, 1, 13, 184]);
    }
    #[test]
    fn no_implicit_local_zone_grants() {
        for ip in [
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "fd00:ec2::254",
            "100.64.0.1",
            "192.168.0.1",
            "::ffff:169.254.169.254",
            "2002:7f00:1::",
            "64:ff9b::7f00:1",
            "224.1.1.1",
            "fe80::1",
        ] {
            assert!(dns_key(8, ip.parse().unwrap()).is_err(), "{ip}");
        }
        assert!(dns_key(0, "8.8.8.8".parse().unwrap()).is_err());
        assert_ne!(
            dns_key(1, "8.8.8.8".parse().unwrap()).unwrap(),
            dns_key(2, "8.8.8.8".parse().unwrap()).unwrap()
        );
    }

    #[test]
    fn dev3_vocabulary() {
        let source = include_str!("../../../../confinement/sensor/sensor.c");
        let labels = include_str!("../../../../confinement/sensor/policy.h")
            .split("enum label {")
            .nth(1)
            .unwrap()
            .split("};")
            .next()
            .unwrap()
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>();
        for &(name, label) in crate::labels::LABELS {
            assert!(
                source.contains(&format!("{{{{\"{name}\"}}, {}}}", labels[label as usize])),
                "{name}"
            );
        }
        assert!(crate::labels::LABELS.len() <= 128);
        assert!(crate::labels::NAMES.len() <= 128);
    }
}
