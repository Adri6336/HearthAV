// SPDX-License-Identifier: GPL-2.0-only
//! Projection for new outbound TCP/UDP requests. Established traffic, replies
//! and protocols without ports remain with conntrack and nftables.
use hearth_policy::{Action, Direction, Policy, Protocol};
use std::net::IpAddr;

// Layout matches outgoing_key in hearth_maps.h. The first 32 bits of trie
// data are family, protocol and big-endian port (zero means any port).
pub(crate) type Key = [u8; 24];
fn key(family: u8, protocol: u8, port: u16, net: IpAddr, bits: u8) -> Key {
    let mut bytes = [0; 24];
    bytes[..4].copy_from_slice(&(32 + u32::from(bits)).to_ne_bytes());
    bytes[4] = family;
    bytes[5] = protocol;
    bytes[6..8].copy_from_slice(&port.to_be_bytes());
    match net {
        IpAddr::V4(a) => bytes[8..12].copy_from_slice(&a.octets()),
        IpAddr::V6(a) => bytes[8..].copy_from_slice(&a.octets()),
    }
    bytes
}

pub(crate) fn project(policy: &Policy) -> Vec<(Key, u32)> {
    let mut entries = Vec::new();
    if !policy.profile().restricts_output() {
        return entries;
    }
    // The mode lives in the same frozen trie as its rules. Family zero
    // cannot be a network key. The ruleset is bounded to 512 source rules.
    let mut mode = [0; 24];
    mode[..4].copy_from_slice(&32u32.to_ne_bytes());
    entries.push((
        mode,
        match policy.profile() {
            hearth_policy::Profile::Shadow => 1,
            hearth_policy::Profile::Strict => 2,
            _ => 3,
        },
    ));
    let mut prior = Vec::new();
    for (index, rule) in policy.rules().iter().enumerate() {
        if rule.direction != Direction::Out {
            continue;
        }
        let proto = match rule.protocol {
            Protocol::Tcp => 6,
            Protocol::Udp => 17,
        };
        let port = rule.port.unwrap_or(0);
        // Two trie lookups (exact and wildcard port) compete on order.
        // Within each, omit a subnet if an earlier rule already covers it.
        // Longest remaining match is then the earliest matching rule.
        if prior.iter().any(|earlier: &&hearth_policy::Rule| {
            earlier.protocol == rule.protocol
                && earlier.port == rule.port
                && earlier.cidr.is_none_or(|cover| {
                    rule.cidr
                        .is_some_and(|c| cover.prefix() <= c.prefix() && cover.contains(c.addr()))
                })
        }) {
            continue;
        }
        prior.push(rule);
        let value = ((index as u32 + 1) << 1) | u32::from(rule.action == Action::Allow);
        if let Some(c) = rule.cidr {
            let family = if c.addr().is_ipv4() { 2 } else { 10 };
            entries.push((key(family, proto, port, c.addr(), c.prefix()), value));
        } else {
            entries.push((key(2, proto, port, [0; 4].into(), 0), value));
            entries.push((key(10, proto, port, [0; 16].into(), 0), value));
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use hearth_policy::Flow;

    fn lookup(entries: &[(Key, u32)], address: Key) -> Option<u32> {
        entries
            .iter()
            .filter_map(|(prefix, value)| {
                let bits = u32::from_ne_bytes(prefix[..4].try_into().ok()?) as usize;
                (0..bits)
                    .all(|i| (prefix[4 + i / 8] ^ address[4 + i / 8]) & (128 >> (i % 8)) == 0)
                    .then_some((bits, *value))
            })
            .max()
            .map(|(_, v)| v)
    }

    #[test]
    fn first_match_across_prefixes_and_ports() -> Result<(), Box<dyn std::error::Error>> {
        let text = r#"
[[rules]]
direction="out"
protocol="tcp"
action="deny"
cidr="203.0.113.128/25"
[[rules]]
direction="out"
protocol="tcp"
action="allow"
port=443
[[rules]]
direction="out"
protocol="tcp"
action="deny"
port=443
cidr="203.0.113.1"
[[rules]]
direction="out"
protocol="udp"
action="allow"
cidr="2001:db8:1::/48"
[[rules]]
direction="out"
protocol="udp"
action="deny"
cidr="2001:db8::/32"
[[rules]]
direction="out"
protocol="udp"
action="allow"
port=53"#;
        for (profile, mode) in [
            ("balanced", None),
            ("shadow", Some(1)),
            ("strict", Some(2)),
            ("lockdown", Some(3)),
        ] {
            let policy = Policy::parse(&format!("profile='{profile}'\n{text}"))?;
            let entries = project(&policy);
            assert_eq!(lookup(&entries, [0; 24]), mode);
            if mode.is_none() {
                continue;
            }
            for addr in [
                "203.0.113.1",
                "203.0.113.130",
                "8.8.8.8",
                "2001:db8::1",
                "2001:db8:1::1",
                "2606:4700::1",
            ] {
                let peer: IpAddr = addr.parse()?;
                let family = if peer.is_ipv4() { 2 } else { 10 };
                for (protocol, number) in [(Protocol::Tcp, 6), (Protocol::Udp, 17)] {
                    for port in [53, 80, 443] {
                        let verdict = [port, 0]
                            .into_iter()
                            .filter_map(|p| lookup(&entries, key(family, number, p, peer, 0)))
                            .min();
                        let expected = policy.explicit(Flow {
                            direction: Direction::Out,
                            protocol,
                            port,
                            peer,
                        });
                        assert_eq!(
                            verdict.map(|v| v & 1 == 1),
                            expected.map(|a| a == Action::Allow)
                        );
                    }
                }
            }
        }
        Ok(())
    }
}
