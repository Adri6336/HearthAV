// SPDX-License-Identifier: GPL-2.0-only
//! Local draft editing only. Never read keys, resolve names, inspect the
//! live network, declare a trusted endpoint or open the control socket.
use hearth_policy::{Action, Cidr, Direction, Flow, Policy, Protocol, Rule};
use std::net::{IpAddr, Ipv4Addr};

pub(super) fn draft(input: &str) -> super::Result<String> {
    let (source, service, peer, port): (String, String, IpAddr, u16) =
        serde_json::from_str(input).map_err(|_| "invalid VPN draft")?;
    if source.len() > 60000
        || port == 0
        || peer.to_canonical() != peer
        || peer.is_unspecified()
        || peer.is_loopback()
        || peer.is_multicast()
        || peer == IpAddr::V4(Ipv4Addr::BROADCAST)
    {
        return Err("use a unicast address and a nonzero port".into());
    }
    let protocols: &[Protocol] = match service.as_str() {
        "wireguard" | "openvpn-udp" => &[Protocol::Udp],
        "openvpn-tcp" => &[Protocol::Tcp],
        "dns" if port == 53 => &[Protocol::Udp, Protocol::Tcp],
        _ => return Err("unsupported service".into()),
    };
    let p = Policy::parse(&source)?;
    if p != p.settings()? || p.outbound().iter().any(|prefix| prefix.contains(peer)) {
        return Err("expected manual settings without a conflicting threat block".into());
    }
    let mut rules = p.rules().to_vec();
    for &protocol in protocols {
        let flow = Flow {
            direction: Direction::Out,
            protocol,
            peer,
            port,
        };
        let response = Flow {
            direction: Direction::In,
            port: 0, // Detect all-port reply denials. The local port is unknown.
            ..flow
        };
        if p.explicit(response) == Some(Action::Deny) {
            return Err("an existing rule blocks replies".into());
        }
        match p.explicit(flow) {
            Some(Action::Deny) => return Err("an existing rule blocks the service".into()),
            Some(Action::Allow) => continue,
            None => rules.push(Rule {
                direction: Direction::Out,
                action: Action::Allow,
                protocol,
                port: Some(port),
                cidr: Some(Cidr::host(peer)),
            }),
        }
    }
    let rendered = p.with_rules(rules)?.render();
    if rendered.len() > 60000 {
        return Err("editor limit exceeded".into());
    }
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_client_only_and_idempotent() -> super::super::Result<()> {
        for (kind, address, port, protocol) in [
            ("wireguard", "2001:db8::4", 51820, Protocol::Udp),
            ("openvpn-udp", "198.51.100.2", 1194, Protocol::Udp),
            ("openvpn-tcp", "10.0.0.7", 443, Protocol::Tcp),
        ] {
            let add = |src: &str| draft(&json!([src, kind, address, port]).to_string());
            let doc = add("profile='strict'\n[[rules]]\ndirection='in'\naction='deny'\nprotocol='udp'\nport=42")?;
            assert_eq!(add(&doc)?, doc);
            let p = Policy::parse(&doc)?;
            assert!(p.endpoints().is_empty() && p.protected().is_empty());
            assert_eq!(p.rules().len(), 2);
            let f = Flow {
                direction: Direction::Out,
                peer: address.parse()?,
                port,
                protocol,
            };
            assert_eq!(p.explicit(f), Some(Action::Allow));
            for other in [
                Flow {
                    port: port + 1,
                    ..f
                },
                Flow {
                    direction: Direction::In,
                    ..f
                },
                Flow {
                    peer: "198.51.100.5".parse()?,
                    ..f
                },
            ] {
                assert_eq!(p.explicit(other), None);
            }
        }
        Ok(())
    }

    #[test]
    fn dns_is_atomic_and_never_weakens_a_deny() -> super::super::Result<()> {
        let dns = |s: &str| draft(&json!([s, "dns", "2001:db8::8", 53]).to_string());
        let doc = dns("profile='strict'")?;
        let p = Policy::parse(&doc)?;
        assert_eq!(p.rules().len(), 2);
        assert_eq!(dns(&doc)?, doc);
        for direction in ["in", "out"] {
            let s = format!("profile='strict'\n[[rules]]\naction='deny'\ndirection='{direction}'\nprotocol='tcp'\ncidr='2001:db8::/32'");
            assert!(dns(&s).is_err());
        }
        assert!(dns("profile='strict'\nc2=['2001:db8::8']").is_err());
        Ok(())
    }

    #[test]
    fn invalid_addresses_ports_and_services_cannot_make_rules() {
        for ip in [
            "0.0.0.0",
            "localhost",
            "::1",
            "::ffff:10.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "10.0.0.0/8",
            "fe80::1%eth0",
        ] {
            assert!(draft(&json!(["profile='strict'", "wireguard", ip, 123]).to_string()).is_err());
        }
        for (name, port) in [
            ("dns", 443),
            ("wireguard", 0),
            ("openvpn-udp", 65536),
            ("udp", 1),
        ] {
            assert!(
                draft(&json!(["profile='strict'", name, "10.0.0.1", port]).to_string()).is_err()
            );
        }
    }
}
