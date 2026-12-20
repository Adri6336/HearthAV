// SPDX-License-Identifier: GPL-2.0-only
//! HearthWall binds reviewed ARP/NDP entries to interface indices. An
//! observed MAC address can never become trusted through this read path.
#![forbid(unsafe_code)]

use crate::socket::{attr, field, request};
use std::{collections::BTreeMap, net::IpAddr};

pub const MAX_PINS: usize = 1024;
pub type Pin = (u32, IpAddr, [u8; 6]);

#[derive(Default)]
pub struct Roster(BTreeMap<(String, IpAddr), [u8; 6]>);

#[derive(Default, PartialEq, Eq, Debug)]
pub struct Comparison {
    pub matches: usize,
    pub conflicts: usize,
    pub unresolved: usize,
}

fn mac(raw: &str) -> Result<[u8; 6], &'static str> {
    let mut out = [0; 6];
    let mut fields = raw.split(':');
    for slot in &mut out {
        let word = fields.next().ok_or("short MAC address")?;
        if word.len() != 2 || !word.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid MAC");
        }
        *slot = u8::from_str_radix(word, 16).map_err(|_| "invalid MAC")?;
    }
    let [first, ..] = out;
    if fields.next().is_some() || first & 1 != 0 || out == [0; 6] {
        return Err("expected unicast MAC");
    }
    Ok(out)
}

impl Roster {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut result = Self::default();
        for line in raw.lines() {
            let mut words = line.split(' ');
            let name = words.next().ok_or("missing interface")?;
            if name.is_empty()
                || name.len() >= libc::IFNAMSIZ
                || name.starts_with('.')
                || name == "lo"
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                return Err("invalid neighbor interface");
            }
            let address: IpAddr = words
                .next()
                .ok_or("missing address")?
                .parse()
                .map_err(|_| "invalid IP")?;
            if address.is_loopback()
                || address.is_unspecified()
                || address.is_multicast()
                || address != address.to_canonical()
                || matches!(address, IpAddr::V4(v4) if v4.is_broadcast())
            {
                return Err("expected unicast IP");
            }
            let fixed = mac(words.next().ok_or("missing MAC")?)?;
            if words.next().is_some()
                || result.0.len() >= MAX_PINS
                || result.0.insert((name.to_owned(), address), fixed).is_some()
            {
                return Err("extra, duplicate or excess neighbor entry");
            }
        }
        if result.0.is_empty() {
            return Err("empty neighbor roster");
        }
        Ok(result)
    }

    /// Resolve all reviewed names together. Never migrate policy to an
    /// arbitrary interface whose numeric index happened to be reused.
    pub fn resolve(&self) -> Result<Vec<Pin>, String> {
        let mut names = BTreeMap::new();
        for (name, _) in self.0.keys() {
            names.insert(name.as_bytes(), 0_u32);
        }
        if !names.is_empty() {
            request(
                libc::NETLINK_ROUTE,
                libc::RTM_GETLINK,
                &[0; 16],
                Some(libc::RTM_NEWLINK),
                |body| {
                    let attrs = body.get(16..).ok_or("short link record")?;
                    let name = attr(attrs, libc::IFLA_IFNAME)?
                        .and_then(|v| v.strip_suffix(&[0]))
                        .ok_or("missing interface name")?;
                    if let Some(entry) = names.get_mut(name) {
                        let id = i32::from_ne_bytes(field(body, 4)?);
                        if id <= 0 || *entry != 0 {
                            return Err("ambiguous interface identity".into());
                        }
                        *entry = id as u32;
                    }
                    Ok(())
                },
            )?;
        }
        self.0
            .iter()
            .map(|((name, ip), mac)| {
                names
                    .get(name.as_bytes())
                    .copied()
                    .filter(|index| *index != 0)
                    .map(|index| (index, *ip, *mac))
                    .ok_or_else(|| "neighbor interface unavailable".into())
            })
            .collect()
    }
}

fn observe(
    body: &[u8],
    observed: &mut BTreeMap<(u32, IpAddr), Option<[u8; 6]>>,
) -> Result<(), String> {
    let [family] = field(body, 0)?;
    let index = i32::from_ne_bytes(field(body, 4)?);
    let state = u16::from_ne_bytes(field(body, 8)?);
    let attrs = body.get(12..).ok_or("short neighbor record")?;
    if index <= 0
        || !matches!(family as i32, libc::AF_INET | libc::AF_INET6)
        || state
            & (libc::NUD_REACHABLE
                | libc::NUD_STALE
                | libc::NUD_DELAY
                | libc::NUD_PROBE
                | libc::NUD_PERMANENT)
            == 0
    {
        return Ok(());
    }
    let Some(peer) = attr(attrs, libc::NDA_DST)? else {
        return Ok(());
    };
    let ip = match (family as i32, peer) {
        (libc::AF_INET, [a, b, c, d]) => IpAddr::from([*a, *b, *c, *d]),
        (libc::AF_INET6, value) if value.len() == 16 => IpAddr::from(field::<16>(value, 0)?),
        _ => return Err("invalid neighbor address family".into()),
    };
    if let Some(entry) = observed.get_mut(&(index as u32, ip)) {
        if let Some(link) = attr(attrs, libc::NDA_LLADDR)? {
            let address = link.try_into().map_err(|_| "invalid neighbor MAC")?;
            if entry.replace(address).is_some() {
                return Err("ambiguous neighbor".into());
            }
        }
    }
    Ok(())
}

/// Report only aggregate agreement to the control client. Missing ARP/NDP
/// state is normal for an idle host and cannot confirm a reviewed binding.
pub fn compare(pins: &[Pin]) -> Result<Comparison, String> {
    let mut observed = BTreeMap::new();
    if pins.len() > MAX_PINS {
        return Err("neighbor roster too large".into());
    }
    for &(index, ip, _) in pins {
        observed.insert((index, ip), None);
    }
    if !pins.is_empty() {
        request(
            libc::NETLINK_ROUTE,
            libc::RTM_GETNEIGH,
            &[0; 12],
            Some(libc::RTM_NEWNEIGH),
            |body| observe(body, &mut observed),
        )?;
    }
    let mut count = Comparison::default();
    for &(index, ip, mac) in pins {
        match observed.get(&(index, ip)).copied().flatten() {
            Some(found) if found == mac => count.matches += 1,
            Some(_) => count.conflicts += 1,
            None => count.unresolved += 1,
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_is_explicit_bounded_and_dual_stack() {
        let row = "eth0 192.0.2.1 02:00:00:00:00:01";
        assert!(Roster::parse(&format!("{row}\neth0 fe80::1 02:00:00:00:00:01\n")).is_ok());
        assert!(Roster::parse(&format!("{row}\n{row}")).is_err());
        for bad in [
            "",
            "eth0 ::1 00:00:00:00:00:00",
            "eth0 0.0.0.0 02:44:00:00:00:11",
            "eth0 ::ffff:192.0.2.1 02:00:00:00:00:01",
            "eth0 fe80::1 03:00:00:00:00:01",
            "lo 192.0.2.1 02:00:00:00:00:01",
            "eth0 192.0.2.1 02:00:00:00:00:01 trailing",
            "eth0 192.0.2.1 02:00:00:00:00:1",
            "eth0 192.0.2.1 02:00:00:00:00:+1",
        ] {
            assert!(Roster::parse(bad).is_err());
        }
        let large: String = (0..=MAX_PINS)
            .map(|i| format!("eth{i} 192.0.2.1 02:00:00:00:00:01\n"))
            .collect();
        assert!(Roster::parse(&large).is_err());
    }

    #[test]
    fn observations_never_expand_the_roster() -> Result<(), String> {
        let key = (7, IpAddr::from([192, 0, 2, 3]));
        let mut known = BTreeMap::from([(key, None)]);
        let mut msg = vec![
            2, 0, 0, 0, 7, 0, 0, 0, 2, 0, 0, 1, 8, 0, 1, 0, 192, 0, 2, 3, 10, 0, 2, 0, 2, 3, 4, 5,
            6, 7, 0, 0,
        ];
        observe(&msg, &mut known)?;
        assert_eq!(known.get(&key), Some(&Some([2, 3, 4, 5, 6, 7])));
        assert!(observe(&msg, &mut known).is_err());
        known.clear();
        observe(&msg, &mut known)?;
        assert!(known.is_empty());
        msg.pop();
        assert!(observe(&msg, &mut known).is_err());
        assert_eq!(compare(&[])?, Comparison::default());
        Ok(())
    }
}
