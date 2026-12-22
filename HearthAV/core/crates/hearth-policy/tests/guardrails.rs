#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
use hearth_policy::*;
use std::net::IpAddr;
type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn canonical_and_bounded() -> TestResult {
    for record in [
        "0.0.0.0/0",
        "10.0.0.0/8",
        "0.0.0.0/7",
        "::/0",
        "::/15",
        "::ffff:127.0.0.1",
        "",
        " \n#empty\n",
        "127.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "192.168.0.0/16",
        "fd00:ec2::254",
        "8.8.8.8/24",
        "2001:db8::/129",
        "1.2.3.4; drop",
        "invalid",
        "x\0x",
    ] {
        assert!(
            sanitize_feed(record, &[], &[]).is_err(),
            "accepted {record}"
        );
    }
    for host in ["0.0.0.0", "255.255.255.255", "::", "fffe:1234::1"] {
        let address = host.parse::<IpAddr>()?;
        let all = if address.is_ipv4() {
            "0.0.0.0/0".parse::<Cidr>()?
        } else {
            "::/0".parse::<Cidr>()?
        };
        assert!(all.contains(address));
        let rest = carve(&[all], &[Cidr::host(address)])?;
        assert!(rest.iter().all(|c| !c.contains(address)));
        assert_eq!(rest.len(), if address.is_ipv4() { 32 } else { 128 });
    }
    Ok(())
}

#[test]
fn carve_exact_for_disjoint_nested_duplicate_and_overlapping_exemptions() -> TestResult {
    let holes = [
        "203.0.113.12/30".parse::<Cidr>()?,
        "203.0.113.14".parse::<Cidr>()?,
        "203.0.113.128/26".parse::<Cidr>()?,
        "203.0.113.0".parse::<Cidr>()?,
        "2001:db8::7".parse::<Cidr>()?,
        "203.0.113.14".parse::<Cidr>()?,
    ];
    let input = "203.0.113.0/24\n203.0.113.64/26\n2001:db8::/120\n";
    let got = sanitize_feed(input, &[], &holes)?;
    for n in 0..=255 {
        for host in [format!("203.0.113.{n}"), format!("2001:db8::{n:x}")] {
            let address = host.parse::<IpAddr>()?;
            let want = !holes.iter().any(|c| c.contains(address));
            assert_eq!(
                got.iter().filter(|c| c.contains(address)).count(),
                want as usize
            );
        }
    }
    assert_eq!(decode_feed(&encode_feed(&got))?, got);
    Ok(())
}

#[test]
fn churn_limit_and_hostile_binary() -> TestResult {
    let rows = (0..10)
        .map(|n| format!("198.51.100.{n}").parse::<Cidr>())
        .collect::<Result<Vec<_>, _>>()?;
    assert!(validate_change(&rows, rows.get(..7).ok_or("short sample")?).is_ok());
    assert!(validate_change(&rows, rows.get(..6).ok_or("short sample")?).is_err());
    assert!(validate_change(&rows, &["198.51.100.99".parse::<Cidr>()?; 10]).is_err());
    let raw = encode_feed(&rows);
    for n in 0..raw.len() {
        if n < 22 || n % 18 != 4 {
            assert!(decode_feed(raw.get(..n).ok_or("short record")?).is_err());
        }
    }
    for n in 0..=255 {
        let mut malformed = raw.clone();
        *malformed.get_mut(5).ok_or("short record")? = n;
        let result = decode_feed(&malformed);
        if n != 32 {
            assert!(result.is_err());
        }
    }
    for invalid in [
        vec!["127.0.0.1".parse::<Cidr>()?],
        vec!["10.0.0.0/8".parse::<Cidr>()?],
        vec!["1.1.1.1".parse::<Cidr>()?, "1.1.1.1".parse::<Cidr>()?],
        vec!["0.0.0.0/0".parse::<Cidr>()?],
    ] {
        assert!(decode_feed(&encode_feed(&invalid)).is_err());
    }
    Ok(())
}

#[test]
fn strict_fields_no_text_injection() {
    for text in [
        "",
        "profile='x'",
        "profile='public'\nprofile='strict'",
        "profile='balanced'\nprotected=['0.0.0.0/0']",
        "profile='balanced'\nunknown='value'",
        "profile='balanced'\nprotected=['::1; flush ruleset']",
        "profile='server'\n[[rules]]\naction='allow'\nprotocol='tcp'\ndirection='in'\nport=0",
    ] {
        assert!(Policy::parse(text).is_err());
    }
}

#[test]
fn first_match_and_map_projection_respect_service_allow() -> TestResult {
    let source = r#"profile = "strict"
protected = ["203.0.113.9"]
c2 = ["203.0.113.0/24"]
inbound = ["198.51.100.12"]
[[rules]]
direction = "out"
action = "allow"
protocol = "tcp"
port = 443
cidr = "203.0.113.4"
[[rules]]
direction = "out"
action = "deny"
protocol = "tcp"
port = 443"#;
    let p = Policy::parse(source)?;
    assert_eq!(p, Policy::parse(&p.render())?);
    let flow = Flow {
        direction: Direction::Out,
        protocol: Protocol::Tcp,
        port: 443,
        peer: "203.0.113.4".parse()?,
    };
    assert_eq!(p.decide(flow, false, false), Action::Allow);
    assert_eq!(p.decide(flow, true, false), Action::Deny);
    assert_eq!(p.decide(flow, false, true), Action::Deny);
    assert!(p.preflight(&[flow]).is_ok());
    assert!(p.preflight(&[Flow { port: 22, ..flow }]).is_err());
    let blocked = p.bpf_outbound()?;
    // Port-specific CIDR outbound allow (port = 443) must NOT carve the IP out of
    // the IP-only eBPF C2 map (otherwise non-443 ports/UDP bypass C2 blocking).
    // Only protected peers (203.0.113.9) and portless CIDR allows are carved.
    for n in 0..=255 {
        let address = format!("203.0.113.{n}").parse()?;
        assert_eq!(blocked.iter().any(|c| c.contains(address)), n != 9);
    }
    // RV-B-04: Single-protocol portless CIDR allow (TCP only) MUST NOT carve the IP
    // out of the protocol-agnostic IP-only eBPF C2 map (otherwise UDP bypasses C2).
    let tcp_only = Policy::parse(
        r#"profile = "strict"
protected = ["203.0.113.9"]
c2 = ["203.0.113.0/24"]
[[rules]]
direction = "out"
action = "allow"
protocol = "tcp"
cidr = "203.0.113.4""#,
    )?;
    let blocked_tcp_only = tcp_only.bpf_outbound()?;
    for n in 0..=255 {
        let address = format!("203.0.113.{n}").parse()?;
        assert_eq!(blocked_tcp_only.iter().any(|c| c.contains(address)), n != 9);
    }
    // Only when BOTH TCP and UDP portless CIDR allows cover the target is it carved.
    let both_protos = Policy::parse(
        r#"profile = "strict"
protected = ["203.0.113.9"]
c2 = ["203.0.113.0/24"]
[[rules]]
direction = "out"
action = "allow"
protocol = "tcp"
cidr = "203.0.113.4"
[[rules]]
direction = "out"
action = "allow"
protocol = "udp"
cidr = "203.0.113.4""#,
    )?;
    let blocked_both = both_protos.bpf_outbound()?;
    for n in 0..=255 {
        let address = format!("203.0.113.{n}").parse()?;
        assert_eq!(
            blocked_both.iter().any(|c| c.contains(address)),
            n != 4 && n != 9
        );
    }
    let shadow = Policy::parse(&source.replace("strict", "shadow"))?;
    assert!(shadow.bpf_outbound()?.is_empty());
    assert!(shadow.preflight(&[Flow { port: 22, ..flow }]).is_ok());
    assert_eq!(shadow.decide(flow, false, true), Action::Deny);
    let balanced = Policy::default().with_feeds(&["203.0.113.4".parse::<Cidr>()?], &[])?;
    assert_eq!(balanced.decide(flow, false, false), Action::Allow);
    assert_eq!(
        balanced.decide(
            Flow {
                direction: Direction::In,
                ..flow
            },
            false,
            false
        ),
        Action::Deny
    );
    Ok(())
}

#[test]
fn canonical_revisions_match_mutations_and_reserved_ranges() -> TestResult {
    let initial = Policy::default();
    assert_eq!(Policy::parse(&initial.render())?, initial);
    let network = "203.0.113.0/24".parse()?;
    let with_feed = initial.with_feeds(&[], &[network])?;
    let carved = with_feed.protecting(&["203.0.113.40".parse()?])?;
    assert_ne!(carved.render(), with_feed.render());
    for revision in [with_feed, carved] {
        assert_eq!(Policy::parse(&revision.render())?, revision);
        assert_eq!(toml::to_string(&revision)?, revision.render());
    }
    let reserved_text = reserved()
        .into_iter()
        .map(|prefix| prefix.to_string())
        .collect::<Vec<_>>();
    assert_eq!(
        reserved_text,
        [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "::/128",
            "::1/128",
            "::ffff:0.0.0.0/96",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8"
        ]
    );
    Ok(())
}

#[test]
fn independent_signed_tiers_and_manual_changes() -> TestResult {
    let manual = Policy::parse("profile='server'\ninbound=['203.0.113.20']\nc2=['2001:db8::17']\n[[rules]]\ndirection='in'\naction='allow'\nprotocol='tcp'\nport=22")?;
    let outbound: Cidr = "2001:db8::/64".parse()?;
    let inbound: Cidr = "203.0.113.0/24".parse()?;
    let live = manual
        .with_feed(true, &[outbound], 200)?
        .with_feed(false, &[inbound], 500)?;
    assert_eq!(live.settings()?, manual);
    assert_eq!(live.inbound(), &[inbound]);
    assert_eq!(live.outbound(), &[outbound]);
    assert_eq!(live.feed_expiry(true), Some(200));
    assert_eq!(live.feed_expiry(false), Some(500));
    assert_eq!(Policy::parse(&live.render())?, live);
    assert!(live.with_feed(false, &[inbound], 400).is_err());
    assert!(live.with_feed(false, &[outbound], 600).is_err());
    assert!(live.with_feed(false, &[], 600).is_err());
    assert!(manual.with_settings(&live).is_err());
    let profile = live.with_profile(Profile::Public)?;
    assert_eq!(profile.feed(true), &[outbound]);
    assert_eq!(profile.profile(), Profile::Public);
    let settings = Policy::parse("profile='balanced'\nprotected=['203.0.113.40']")?;
    let edited = live.with_settings(&settings)?;
    assert_eq!(edited.settings()?, settings);
    assert_eq!(edited.feed(false), &[inbound]);
    let peer = "203.0.113.40".parse()?;
    assert!(!edited.inbound().iter().any(|c| c.contains(peer)));
    assert_eq!(edited.with_settings(&manual)?, live);
    let partial = live.without_feed(true)?;
    assert_eq!(partial.outbound(), manual.outbound());
    assert_eq!(partial.inbound(), &[inbound]);
    let carved = live.protecting(&["203.0.113.40".parse()?])?;
    assert_eq!(carved.without_feed(false)?.inbound(), manual.inbound());
    assert_eq!(partial.without_feed(false)?, manual);
    Ok(())
}

#[test]
fn cidrless_outbound_allow_never_overrides_c2_or_empties_bpf_map() -> TestResult {
    let source = r#"profile = "strict"
c2 = ["203.0.113.0/24"]
[[rules]]
direction = "out"
action = "allow"
protocol = "tcp"
port = 443
[[rules]]
direction = "out"
action = "allow"
protocol = "tcp"
port = 443
cidr = "203.0.113.7""#;
    let p = Policy::parse(source)?;
    let blocked = p.bpf_outbound()?;
    assert!(
        !blocked.is_empty(),
        "CIDR-less outbound allow must not empty bpf_outbound"
    );
    let c2_ip: std::net::IpAddr = "203.0.113.5".parse()?;
    let allowed_ip: std::net::IpAddr = "203.0.113.7".parse()?;
    assert!(blocked.iter().any(|c| c.contains(c2_ip)));
    // Port-specific (port=443) CIDR outbound allow must NOT carve 203.0.113.7 from IP-only BPF map.
    assert!(blocked.iter().any(|c| c.contains(allowed_ip)));

    let c2_flow = Flow {
        direction: Direction::Out,
        protocol: Protocol::Tcp,
        port: 443,
        peer: "203.0.113.5".parse()?,
    };
    let scoped_flow = Flow {
        peer: "203.0.113.7".parse()?,
        ..c2_flow
    };
    let clean_flow = Flow {
        peer: "198.51.100.5".parse()?,
        ..c2_flow
    };
    assert_eq!(p.decide(c2_flow, false, false), Action::Deny);
    assert_eq!(p.decide(scoped_flow, false, false), Action::Allow);
    assert_eq!(p.decide(clean_flow, false, false), Action::Allow);
    Ok(())
}

#[test]
fn declared_management_endpoints_are_unicast_and_do_not_open_ports() -> TestResult {
    let source =
        "profile='public'\n[[endpoints]]\nkind='ssh'\ndirection='in'\npeer='fd00::a'\nport=2222";
    let policy = Policy::parse(source)?;
    let endpoint = policy.endpoints().first().ok_or("missing endpoint")?;
    assert_eq!(policy.decide(endpoint.flow(), false, false), Action::Deny);
    assert_eq!(Policy::parse(&policy.render())?, policy);
    for peer in [
        "::ffff:192.0.2.12",
        "::",
        "ff02::1",
        "0.0.0.0",
        "10.0.0.0/8",
        "255.255.255.255",
    ] {
        assert!(Policy::parse(&source.replace("fd00::a", peer)).is_err());
    }
    assert!(Policy::parse(&source.replace("2222", "0")).is_err());
    assert!(Policy::parse(&format!("{source}\nreply_port=0")).is_err());
    Ok(())
}

#[test]
fn editing_validates_rules_and_returns_only_manual_settings() -> TestResult {
    let source = Policy::parse("profile='public'\nc2=['203.0.113.9']\nprotected=['2001:db8::1']")?
        .with_feed(true, &["203.0.113.18".parse()?], 200)?;
    let allow = Rule {
        action: Action::Allow,
        direction: Direction::Out,
        protocol: Protocol::Udp,
        port: Some(53),
        cidr: None,
    };
    let mut deny = allow.clone();
    deny.action = Action::Deny;
    let manual = source.with_rules(vec![allow.clone(), deny.clone()])?;
    assert_eq!(manual.profile(), Profile::Public);
    assert_eq!(manual.protected(), source.protected());
    assert!(manual.feed(true).is_empty());
    assert_eq!(manual.rules(), &[allow.clone(), deny.clone()]);
    assert_eq!(source.with_settings(&manual)?.feed(true), source.feed(true));
    assert!(source.with_rules(vec![allow.clone(); 512]).is_ok());
    assert!(source.with_rules(vec![allow; 513]).is_err());
    deny.port = None;
    assert!(source.with_rules(vec![deny.clone()]).is_err());
    deny.port = Some(0);
    assert!(source.with_rules(vec![deny]).is_err());
    Ok(())
}

#[test]
fn equal_expiry_requires_identical_indicators_in_the_same_tier() -> TestResult {
    let ten = (1..=10)
        .map(|n| format!("203.0.113.{n}").parse::<Cidr>())
        .collect::<Result<Vec<_>, _>>()?;
    let mut changed = ten.clone();
    *changed.last_mut().ok_or("empty test list")? = "203.0.113.11".parse()?;
    validate_change(&ten, &changed)?;
    for tier in [true, false] {
        let old = Policy::default().with_feed(tier, &ten, 500)?;
        let old = Policy::parse(&old.render())?;
        assert_eq!(old.with_feed(tier, &ten, 500)?, old);
        assert!(old.with_feed(tier, &changed, 500).is_err());
        assert!(old.with_feed(tier, &changed, 499).is_err());
        assert_eq!(old.with_feed(tier, &changed, 501)?.feed(tier), changed);
        assert_eq!(old.with_feed(!tier, &changed, 500)?.feed(!tier), changed);
    }
    Ok(())
}

#[test]
fn v2_038_prefix0_rejected_inbound_feeds_enforced_and_first_match_preserved() -> TestResult {
    // 1. Prefix-0 CIDRs (0.0.0.0/0, ::/0) are rejected in all rules.
    for cidr in ["0.0.0.0/0", "::/0"] {
        for dir in ["in", "out"] {
            let text = format!(
                "profile='strict'\n[[rules]]\ndirection='{dir}'\naction='allow'\nprotocol='tcp'\nport=443\ncidr='{cidr}'"
            );
            assert!(
                Policy::parse(&text).is_err(),
                "prefix-0 rule {dir} {cidr} must be rejected"
            );
        }
    }

    // 2. CIDR-less inbound port allow evaluates AFTER @c2_* and @inbound* feeds;
    //    CIDR-scoped inbound allow (prefix > 0) may override feeds.
    let inbound_policy = Policy::parse(
        r#"profile = "server"
inbound = ["198.51.100.0/24"]
c2 = ["203.0.113.10"]
[[rules]]
direction = "in"
action = "allow"
protocol = "tcp"
port = 22
[[rules]]
direction = "in"
action = "allow"
protocol = "tcp"
port = 22
cidr = "198.51.100.7""#,
    )?;
    assert_eq!(
        inbound_policy.decide(
            Flow {
                direction: Direction::In,
                protocol: Protocol::Tcp,
                port: 22,
                peer: "198.51.100.5".parse()?,
            },
            false,
            false
        ),
        Action::Deny
    );
    assert_eq!(
        inbound_policy.decide(
            Flow {
                direction: Direction::In,
                protocol: Protocol::Tcp,
                port: 22,
                peer: "203.0.113.10".parse()?,
            },
            false,
            false
        ),
        Action::Deny
    );
    assert_eq!(
        inbound_policy.decide(
            Flow {
                direction: Direction::In,
                protocol: Protocol::Tcp,
                port: 22,
                peer: "198.51.100.7".parse()?,
            },
            false,
            false
        ),
        Action::Allow
    );
    assert_eq!(
        inbound_policy.decide(
            Flow {
                direction: Direction::In,
                protocol: Protocol::Tcp,
                port: 22,
                peer: "192.0.2.50".parse()?,
            },
            false,
            false
        ),
        Action::Allow
    );

    // 3. Strict first-match precedence: an earlier wildcard deny NEVER gets overridden
    //    by a later CIDR-scoped allow, in either direction.
    let precedence = Policy::parse(
        r#"profile = "strict"
c2 = ["203.0.113.0/24"]
[[rules]]
direction = "out"
action = "deny"
protocol = "tcp"
port = 443
[[rules]]
direction = "out"
action = "allow"
protocol = "tcp"
port = 443
cidr = "203.0.113.7"
[[rules]]
direction = "in"
action = "deny"
protocol = "tcp"
port = 22
[[rules]]
direction = "in"
action = "allow"
protocol = "tcp"
port = 22
cidr = "198.51.100.7""#,
    )?;
    assert_eq!(
        precedence.decide(
            Flow {
                direction: Direction::Out,
                protocol: Protocol::Tcp,
                port: 443,
                peer: "203.0.113.7".parse()?,
            },
            false,
            false
        ),
        Action::Deny
    );
    assert_eq!(
        precedence.decide(
            Flow {
                direction: Direction::In,
                protocol: Protocol::Tcp,
                port: 22,
                peer: "198.51.100.7".parse()?,
            },
            false,
            false
        ),
        Action::Deny
    );
    Ok(())
}

#[test]
fn rv_b_04_rejects_split_world_allow_cidrs_and_single_proto_bpf_carve() -> TestResult {
    // Overly broad Allow CIDRs (IPv4 < /8, IPv6 < /16) must be rejected so
    // split-world pairs (0.0.0.0/1 + 128.0.0.0/1 or ::/1 + 8000::/1) cannot
    // override threat feeds or wipe bpf_outbound().
    for bad in [
        "0.0.0.0/1",
        "128.0.0.0/1",
        "0.0.0.0/7",
        "::/1",
        "8000::/1",
        "::/15",
    ] {
        for dir in ["in", "out"] {
            let text = format!(
                "profile='strict'\n[[rules]]\ndirection='{dir}'\naction='allow'\nprotocol='tcp'\ncidr='{bad}'"
            );
            assert!(
                Policy::parse(&text).is_err(),
                "broad allow {dir} {bad} must be rejected"
            );
        }
    }
    // Minimum valid prefixes (/8 IPv4, /16 IPv6) are still accepted.
    for ok in ["10.0.0.0/8", "2001:db8::/32", "2001::/16"] {
        let text = format!(
            "profile='strict'\n[[rules]]\ndirection='out'\naction='allow'\nprotocol='tcp'\nport=443\ncidr='{ok}'"
        );
        assert!(Policy::parse(&text).is_ok(), "valid allow {ok} rejected");
    }
    // Single-protocol (UDP-only) allow must not carve C2; earlier port-specific
    // deny blocks carving even when TCP+UDP portless allows follow.
    let udp_only = Policy::parse(
        r#"profile = "strict"
c2 = ["198.51.100.5/32"]
[[rules]]
direction = "out"
action = "allow"
protocol = "udp"
cidr = "198.51.100.0/24""#,
    )?;
    assert_eq!(udp_only.bpf_outbound()?.len(), 1);

    let denied_then_allowed = Policy::parse(
        r#"profile = "strict"
c2 = ["198.51.100.5/32", "198.51.100.6/32"]
[[rules]]
direction = "out"
action = "deny"
protocol = "tcp"
port = 443
cidr = "198.51.100.5/32"
[[rules]]
direction = "out"
action = "allow"
protocol = "tcp"
cidr = "198.51.100.0/24"
[[rules]]
direction = "out"
action = "allow"
protocol = "udp"
cidr = "198.51.100.0/24""#,
    )?;
    let bpf = denied_then_allowed.bpf_outbound()?;
    let ip5: IpAddr = "198.51.100.5".parse()?;
    let ip6: IpAddr = "198.51.100.6".parse()?;
    assert!(bpf.iter().any(|c| c.contains(ip5)));
    assert!(!bpf.iter().any(|c| c.contains(ip6)));
    Ok(())
}
