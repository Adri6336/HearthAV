// SPDX-License-Identifier: GPL-2.0-only
use super::*;

fn fresh_reply(
    q: &[u8],
    addresses: &[(IpAddr, u32)],
    grant: impl FnMut(IpAddr, Duration) -> Result<()>,
) -> Result<Vec<u8>> {
    reply(q, addresses, Duration::ZERO, Duration::ZERO, grant)
}

#[test]
fn no_positive_reply_on_rejected_grant() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let q = A;
    let ip = "93.184.216.34".parse()?;
    assert!(fresh_reply(q, &[(ip, 40)], |_, _| Err(bad())).is_err());
    assert!(fresh_reply(q, &[("8.8.8.8".parse()?, 40)], |_, _| Ok(())).is_err());
    let mut seen = Duration::ZERO;
    assert_eq!(
        fresh_reply(q, &[(ip, 30)], |_, deadline| {
            seen = deadline;
            Ok(())
        })?
        .get(7),
        Some(&1)
    );
    assert_eq!(seen, Duration::from_secs(60));
    for i in 0..q.len() {
        assert!(question(q.get(..i).ok_or_else(bad)?).is_err())
    }
    assert!(!valid("api.localhost"));
    assert!(!valid("dns.google"));
    Ok(())
}

const A: &[u8] = b"\x01\x02\x01\x00\x00\x01\0\0\0\0\0\0\x03api\x07example\x03org\0\0\x01\0\x01";
const AAAA: &[u8] = b"\x01\x02\x01\x00\x00\x01\0\0\0\0\0\0\x03api\x07example\x03org\0\0\x1c\0\x01";
const ORIGINAL: &[u8] = &[0xc0, 12];

fn response(query: &[u8]) -> Vec<u8> {
    let mut p = query.to_vec();
    let [_, _, flags, status, ..] = p.as_mut_slice() else {
        panic!("short test question")
    };
    *flags = 0x81;
    *status = 0x80;
    p
}

fn pointer(offset: usize) -> [u8; 2] {
    (0xc000 | (offset as u16)).to_be_bytes()
}

fn record(p: &mut Vec<u8>, owner: &[u8], kind: u16, ttl: u32, data: &[u8]) -> [u8; 2] {
    let Some(count) = p.get_mut(7) else {
        panic!("short test header")
    };
    *count += 1;
    p.extend(owner);
    p.extend(kind.to_be_bytes());
    p.extend([0, 1]);
    p.extend(ttl.to_be_bytes());
    p.extend((data.len() as u16).to_be_bytes());
    let ptr = pointer(p.len());
    p.extend(data);
    ptr
}

#[test]
fn mixed_rrsets_refused_before_any_grant() -> std::result::Result<(), Box<dyn std::error::Error>> {
    for text in [
        "0.1.2.3",
        "127.255.0.1",
        "10.0.0.1",
        "172.31.255.255",
        "192.168.0.1",
        "169.254.169.254",
        "100.100.100.200",
        "168.63.129.16",
        "192.0.0.9",
        "192.0.2.1",
        "192.88.99.1",
        "198.19.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "255.255.255.255",
        "1.1.1.1",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:93.184.216.34",
        "::ffff:8.8.8.8",
        "64:ff9b::1",
        "2001::1",
        "2001:db8::1",
        "2002:a00:1::",
        "3fff:fff::1",
        "fc00::1",
        "fd00:ec2::254",
        "fe80::1",
        "ff02::1",
        "2606:4700:4700::1111",
    ] {
        let ip: IpAddr = text.parse()?;
        let (q, good) = if ip.is_ipv4() {
            (A, "93.184.216.34")
        } else {
            (AAAA, "2606:2800:220:1:248:1893:25c8:1946")
        };
        let good: IpAddr = good.parse()?;
        assert!(allowed_address(good));
        let mut grants = 0;
        assert!(
            fresh_reply(q, &[(good, 55), (ip, 55)], |_, _| {
                grants += 1;
                Ok(())
            })
            .is_err(),
            "{text}"
        );
        assert_eq!(grants, 0, "{text}");
    }
    Ok(())
}

#[test]
fn compressed_chain_flattens_to_authorized_owner_with_shortest_ttl(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut p = response(A);
    let cdn = record(&mut p, ORIGINAL, 5, 61, b"\x03CDN\xc0\x10");
    let edge = record(&mut p, &cdn, 5, 18, b"\x04edge\xc0\x10");
    record(&mut p, &edge, 1, 200, &[192, 31, 196, 1]);
    record(
        &mut p,
        b"\x04EDGE\x07example\x03org\0",
        1,
        42,
        &[192, 31, 196, 2],
    );
    let answers = wire::upstream(A, &p)?;
    let ips = [
        IpAddr::from([192, 31, 196, 1]),
        IpAddr::from([192, 31, 196, 2]),
    ];
    assert_eq!(answers, ips.map(|ip| (ip, 18)));
    let mut grants = Vec::new();
    let out = fresh_reply(A, &answers, |ip, deadline| {
        grants.push((ip, deadline));
        Ok(())
    })?;
    assert_eq!(grants, ips.map(|ip| (ip, Duration::from_secs(48))));
    assert_eq!(wire::upstream(A, &out)?, answers);
    assert_eq!(out.len(), A.len() + 2 * 16);
    for n in 0..p.len() {
        assert!(
            wire::upstream(A, p.get(..n).ok_or_else(bad)?).is_err(),
            "truncation at {n}"
        );
    }
    Ok(())
}

#[test]
fn ipv6_alias_and_direct_guest_answers() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut p = response(AAAA);
    let addr = "2606:2800:220:1:248:1893:25c8:1946".parse::<std::net::Ipv6Addr>()?;
    let edge = record(&mut p, ORIGINAL, 5, 8000, b"\x04edge\x03cdn\x03org\0");
    record(&mut p, &edge, 28, 5000, &addr.octets());
    let answers = wire::upstream(AAAA, &p)?;
    assert_eq!(answers, [(IpAddr::V6(addr), MAX_TTL)]);
    assert!(fresh_reply(AAAA, &answers, |_, _| Ok(())).is_ok());
    for n in 1..=16 {
        let mut p = response(A);
        record(&mut p, ORIGINAL, 1, 5, &[192, 31, 196, n]);
        let answers = wire::upstream(A, &p)?;
        assert_eq!(fresh_reply(A, &answers, |_, _| Ok(()))?, p);
    }
    Ok(())
}

#[test]
fn no_alias_loops_unrelated_owners_or_bad_compression() {
    let mut p = response(A);
    let alias = record(&mut p, ORIGINAL, 5, 120, b"\x03cdn\xc0\x10");
    assert!(wire::upstream(A, &p).is_err()); // CNAME only
    for owner in [
        ORIGINAL,
        b"\x05other\xc0\x10",
        &[0xc0, 13],
        &[0xc0, 0],
        &[0xc0, 255],
        &pointer(p.len()),
    ] {
        let mut invalid = p.clone();
        record(&mut invalid, owner, 1, 120, &[192, 31, 196, 1]);
        assert!(wire::upstream(A, &invalid).is_err());
    }
    let mut cyclic = p.clone();
    record(&mut cyclic, &alias, 5, 50, ORIGINAL);
    record(&mut cyclic, ORIGINAL, 1, 42, &[192, 31, 196, 1]);
    assert!(wire::upstream(A, &cyclic).is_err());
    for target in [
        ORIGINAL,
        b"\x03dns\x06google\0",
        b"\x03svc\x05local\0",
        b"\x03a.b\xc0\x10",
        b"\xc0\x0d",
        b"\x03cdn\xc0\x10\0",
    ] {
        let mut invalid = response(A);
        let owner = record(&mut invalid, ORIGINAL, 5, 80, target);
        record(&mut invalid, &owner, 1, 42, &[192, 31, 196, 1]);
        assert!(wire::upstream(A, &invalid).is_err());
    }
}

#[test]
fn limits_apply_independently_to_alias_depth_and_address_count() {
    for (aliases, ips, valid) in [(8, 8, true), (9, 1, false), (1, 9, false)] {
        let mut p = response(A);
        let mut owner = pointer(12);
        for n in 0..aliases {
            owner = record(&mut p, &owner, 5, 5, &[1, b'a' + n, 0xc0, 16]);
        }
        for n in 0..ips {
            record(&mut p, &owner, 1, 10, &[192, 31, 196, n]);
        }
        assert_eq!(wire::upstream(A, &p).is_ok(), valid);
    }
}

#[test]
fn reject_trailing_records_invalid_flags_ttls_and_lengths(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut p = response(A);
    record(&mut p, ORIGINAL, 1, 5, &[192, 31, 196, 1]);
    for (offset, value) in [
        (0, 55),
        (2, 0x83),
        (3, 0x83),
        (5, 2),
        (7, 17),
        (9, 1),
        (11, 1),
        (13, b'b'),
        (A.len() + 3, 28),
        (A.len() + 5, 3),
        (A.len() + 6, 128),
        (A.len() + 9, 0),
        (A.len() + 11, 5),
    ] {
        let mut invalid = p.clone();
        *invalid.get_mut(offset).ok_or_else(bad)? = value;
        assert!(wire::upstream(A, &invalid).is_err(), "{offset}");
    }
    p.push(0);
    assert!(wire::upstream(A, &p).is_err());
    p.resize(513, 0);
    assert!(wire::upstream(A, &p).is_err());
    Ok(())
}

#[test]
fn queued_answers_age_before_any_grant() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let (tx, rx) = mpsc::channel();
    let ip = IpAddr::from([192, 31, 196, 1]);
    let other = IpAddr::from([192, 31, 196, 2]);
    // Simulate a long suspend, expiry at the exact TTL, an invalid clock
    // observation and a delayed but still usable address, all in one poll.
    for (start_ms, ttl) in [(100, 2), (110_875, 5), (116_000, 5), (111_125, 10)] {
        let mut p = response(A);
        let edge = record(&mut p, ORIGINAL, 5, ttl, b"\x04edge\xc0\x10");
        record(&mut p, &edge, 1, 60, &[192, 31, 196, 1]);
        record(&mut p, &edge, 1, 30, &[192, 31, 196, 2]);
        tx.send(Response {
            packet: A.to_vec(),
            dest: Dest::Udp("127.0.0.1:5555".parse()?),
            answers: Ok(AnswerSet {
                started: Duration::from_millis(start_ms),
                addresses: wire::upstream(A, &p)?,
            }),
        })?;
    }
    let mut grants = Vec::new();
    let mut replies = Vec::new();
    let stats = drain(
        &rx,
        || Ok(Duration::from_millis(115_875)),
        |addr, deadline| {
            grants.push((addr, deadline));
            Ok(())
        },
        |_, out| {
            replies.push(out.to_vec());
            Ok(())
        },
    )?;
    assert_eq!(stats.processed, 4);
    assert_eq!(stats.denied, 3);
    assert_eq!(stats.send_failures, 0);
    assert_eq!(
        grants,
        [
            (ip, Duration::from_millis(151_125)),
            (other, Duration::from_millis(151_125))
        ]
    );
    assert_eq!(replies.len(), 4);
    let fresh = replies.pop().ok_or_else(bad)?;
    assert!(replies.iter().all(|r| r.get(3) == Some(&0x85)));
    assert_eq!(wire::upstream(A, &fresh)?, [(ip, 6), (other, 6)]);
    Ok(())
}

#[test]
fn batch_limit_and_independent_send_error_accounting(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let (tx, rx) = mpsc::channel();
    for i in 0..=BATCH {
        tx.send(Response {
            packet: if i == BATCH { vec![] } else { A.to_vec() },
            dest: Dest::Udp("127.0.0.1:5555".parse()?),
            answers: if i == 0 {
                Err(bad())
            } else {
                Ok(AnswerSet {
                    started: Duration::ZERO,
                    addresses: vec![(IpAddr::from([192, 31, 196, 1]), 5)],
                })
            },
        })?;
    }
    let mut grants = 0;
    let mut sends = 0;
    let stats = drain(
        &rx,
        || Ok(Duration::ZERO),
        |_, _| {
            grants += 1;
            Ok(())
        },
        |_, out| {
            assert_eq!(
                out.get(3).ok_or_else(bad)? & 15,
                if sends == 0 { 5 } else { 0 }
            );
            sends += 1;
            if sends <= 2 {
                Err(io::ErrorKind::BrokenPipe.into())
            } else {
                Ok(())
            }
        },
    )?;
    assert_eq!(
        stats,
        PollStats {
            processed: 8,
            denied: 1,
            send_failures: 2
        }
    );
    assert_eq!((grants, sends), (7, 8));
    let drain_empty = || {
        drain(
            &rx,
            || Ok(Duration::ZERO),
            |_, _| unreachable!(),
            |_, _| unreachable!(),
        )
    };
    assert_eq!(
        drain_empty()?,
        PollStats {
            processed: 1,
            denied: 1,
            send_failures: 0
        }
    );
    assert_eq!(drain_empty()?, PollStats::default());
    drop(tx);
    assert!(drain_empty().is_err());
    Ok(())
}

#[test]
fn alias_mixed_addresses_trigger_one_refusal_and_no_grants(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut p = response(A);
    let edge = record(&mut p, ORIGINAL, 5, 90, b"\x04edge\xc0\x10");
    record(&mut p, &edge, 1, 80, &[192, 31, 196, 1]);
    record(&mut p, &edge, 1, 10, &[169, 254, 169, 254]);
    let answers = wire::upstream(A, &p)?;
    assert_eq!(answers.len(), 2);
    assert!(answers.iter().all(|(_, ttl)| *ttl == 10));
    let (tx, rx) = mpsc::channel();
    tx.send(Response {
        packet: A.to_vec(),
        dest: Dest::Udp("127.0.0.1:5555".parse()?),
        answers: Ok(AnswerSet {
            started: Duration::ZERO,
            addresses: answers,
        }),
    })?;
    let mut replies = Vec::new();
    let stats = drain(
        &rx,
        || Ok(Duration::ZERO),
        |_, _| panic!("invalid RRset granted"),
        |_, packet| {
            replies.push(packet.to_vec());
            Ok(())
        },
    )?;
    assert_eq!(replies, [[1, 2, 0x81, 0x85, 0, 0, 0, 0, 0, 0, 0, 0]]);
    assert_eq!(
        stats,
        PollStats {
            processed: 1,
            denied: 1,
            send_failures: 0
        }
    );
    Ok(())
}

#[test]
fn mutated_packets_stay_within_parser_bounds() -> std::result::Result<(), Box<dyn std::error::Error>>
{
    let mut p = response(A);
    let edge = record(&mut p, ORIGINAL, 5, 90, b"\x04edge\xc0\x10");
    record(&mut p, &edge, 1, 80, &[192, 31, 196, 1]);
    for seed in [A, p.as_slice()] {
        for offset in 0..seed.len() {
            for value in [0, 1, 12, 63, 64, 127, 128, 191, 192, 255] {
                let mut mutation = seed.to_vec();
                *mutation.get_mut(offset).ok_or_else(bad)? = value;
                let _ = question(&mutation);
                if let Ok(answers) = wire::upstream(A, &mutation) {
                    assert!(answers.len() <= MAX_ADDRESSES);
                    assert!(answers.iter().all(|(_, ttl)| (1..=MAX_TTL).contains(ttl)));
                    let _ = fresh_reply(A, &answers, |ip, _| {
                        assert!(allowed_address(ip));
                        Ok(())
                    });
                }
            }
        }
    }
    Ok(())
}

#[test]
fn approved_questions_are_exact_reconstructions() -> Result<()> {
    let allow = templates(&["api.example.org"]);
    let expected = A.get(12..).ok_or_else(bad)?;
    assert_eq!(approved(A, &allow)?, expected);
    assert!(approved(AAAA, &allow).is_ok());
    for n in 0..A.len() {
        assert!(approved(A.get(..n).ok_or_else(bad)?, &allow).is_err());
    }
    let mut packet = A.to_vec();
    *packet.get_mut(13).ok_or_else(bad)? = b'A';
    *packet.get_mut(2).ok_or_else(bad)? = 0;
    assert_eq!(approved(&packet, &allow)?, expected);
    packet.push(0);
    assert!(approved(&packet, &allow).is_err());
    for (offset, replacement) in [
        (2, 0x81),
        (3, 1),
        (11, 1),
        (12, 0xc0),
        (13, b'z'),
        (A.len() - 1, 2),
    ] {
        let mut changed = A.to_vec();
        *changed.get_mut(offset).ok_or_else(bad)? = replacement;
        assert!(approved(&changed, &allow).is_err());
    }
    Ok(())
}

#[test]
fn worker_results_are_untrusted() -> Result<()> {
    let mut bytes = vec![1, 0, 0, 0, 5, 192, 31, 196, 1];
    assert_eq!(
        checked_records(1, &bytes)?,
        [(IpAddr::from([192, 31, 196, 1]), 5)]
    );
    assert!(checked_records(28, &bytes).is_err());
    assert!(checked_records(1, &[]).is_err());
    assert!(checked_records(1, &[28]).is_err());
    assert!(checked_records(1, &[1, 0]).is_err());
    assert!(checked_records(1, &[1, 0, 0, 0, 0, 192, 31, 196, 1]).is_err());
    assert!(checked_records(1, &[1, 0, 0, 14, 17, 192, 31, 196, 1]).is_err());
    bytes.extend([0, 0, 0, 5, 127, 0, 0, 1]);
    assert!(checked_records(1, &bytes).is_err());
    bytes.truncate(9);
    bytes.extend([0, 0, 0, 6, 192, 31, 196, 2]);
    assert!(checked_records(1, &bytes).is_err());
    bytes.resize(MAX_RESPONSE + 1, 0);
    assert!(checked_records(1, &bytes).is_err());
    Ok(())
}

#[test]
fn blocks_expanded_doh_dot_domains_and_public_resolver_ips(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    for blocked in [
        "dns.nextdns.io",
        "deadbeef.dns.nextdns.io",
        "dns.mullvad.net",
        "adblock.dns.mullvad.net",
        "doh.mullvad.net",
        "doh.cleanbrowsing.org",
        "freedns.controld.com",
        "dns.controld.com",
        "mozilla.cloudflare-dns.com",
        "security.cloudflare-dns.com",
        "one.one.one.one",
        "dns.adguard-dns.com",
        "dns.google.com",
        "mask.icloud.com",
        "mask-h2.icloud.com",
        "doh.dns.apple.com",
        "use-application-dns.net",
    ] {
        assert!(!valid(blocked), "expected {blocked} to be blocked");
    }
    assert!(valid("api.example.org"));

    for literal in PUBLIC_DNS {
        let ip: IpAddr = literal.parse()?;
        assert!(!allowed_address(ip), "expected {literal} to be denied");
    }
    for extra in [
        "1.1.1.2",
        "1.0.0.2",
        "1.1.1.3",
        "1.0.0.3",
        "9.9.9.10",
        "9.9.9.11",
        "45.90.28.0",
        "45.90.28.42",
        "45.90.30.0",
        "45.90.30.99",
        "2a07:a8c0::dead:beef",
        "2a07:a8c1::1",
        "194.242.2.2",
        "194.242.2.3",
        "94.140.14.14",
        "94.140.15.15",
        "2a10:50c0::ad1:ff",
        "2a10:50c0::ad2:ff",
    ] {
        let ip: IpAddr = extra.parse()?;
        assert!(!allowed_address(ip), "expected {extra} to be denied");
        let q = if ip.is_ipv4() { A } else { AAAA };
        let mut grants = 0;
        assert!(fresh_reply(q, &[(ip, 30)], |_, _| {
            grants += 1;
            Ok(())
        })
        .is_err());
        assert_eq!(grants, 0);
    }
    Ok(())
}

#[test]
fn tcp_flood_cannot_starve_udp_resolution() -> std::result::Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    let worker: Resolver = Arc::new(|_, _| Ok(vec![1, 0, 0, 0, 30, 93, 184, 216, 34]));
    let stub = Stub::open(
        1,
        &["api.example.org"],
        || Ok(Duration::from_secs(10)),
        worker,
    )?;
    let port = stub.port()?;
    let addr: SocketAddr = format!("127.0.0.54:{port}").parse()?;

    let stop = Arc::new(AtomicBool::new(false));
    let flood_stop = Arc::clone(&stop);
    let flood = std::thread::spawn(move || {
        while !flood_stop.load(Ordering::Relaxed) {
            if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(50)) {
                // Immediately send truncated garbage and close so tcp.accept() stays continuously hot.
                let _ = stream.write_all(&[0, 2]);
            }
        }
    });

    // Give the TCP flood a head start.
    std::thread::sleep(Duration::from_millis(30));

    let client = UdpSocket::bind("127.0.0.1:0")?;
    client.set_read_timeout(Some(Duration::from_millis(20)))?;
    let mut granted = 0u32;
    let mut answers = 0u32;
    let start = Instant::now();
    for seq in 0u8..4 {
        let mut query = A.to_vec();
        if let Some(id) = query.get_mut(1) {
            *id = seq;
        }
        client.send_to(&query, addr)?;
        let mut received = false;
        while start.elapsed() < Duration::from_secs(3) {
            let _ = stub.poll(|ip, _| {
                assert_eq!(ip, IpAddr::from([93, 184, 216, 34]));
                granted += 1;
                Ok(())
            })?;
            let mut reply_buf = [0u8; MAX_PACKET];
            if let Ok((n, _)) = client.recv_from(&mut reply_buf) {
                let pkt = reply_buf.get(..n).ok_or_else(bad)?;
                if pkt.get(1) == Some(&seq) && pkt.get(7) == Some(&1) {
                    received = true;
                    answers += 1;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(received, "UDP query {seq} starved by TCP flood");
    }

    stop.store(true, Ordering::Relaxed);
    let _ = flood.join();
    assert_eq!(answers, 4);
    assert!(granted >= 4);
    Ok(())
}

#[test]
fn resolv_conf_parser_skips_self_and_selects_non_resolved_upstream() -> std::result::Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        parse_resolv_conf("# comment\nnameserver 127.0.0.54\nnameserver 0.0.0.0\nnameserver 10.0.0.53\n"),
        Some("10.0.0.53:53".parse()?)
    );
    assert_eq!(
        parse_resolv_conf("; semicolon\nnameserver 2001:db8::53\n"),
        Some("[2001:db8::53]:53".parse()?)
    );
    assert_eq!(parse_resolv_conf("nameserver 127.0.0.54\n"), None);
    assert_eq!(
        parse_resolv_conf_all("nameserver 2001:db8::53\nnameserver 10.0.0.53\nnameserver 10.0.0.53\n"),
        vec!["[2001:db8::53]:53".parse()?, "10.0.0.53:53".parse()?]
    );
    Ok(())
}

#[test]
fn ipv6_disabled_allows_ipv4_only_but_eaddrinuse_never_downgrades() -> Result<()> {
    // EAFNOSUPPORT (97) -> IPv4-only allowed
    let (v4, v6): (&str, Option<()>) = bind_sockets(
        || Ok(("v4-ok", 41234)),
        |_| Err(io::Error::from_raw_os_error(97)),
    )?;
    assert_eq!(v4, "v4-ok");
    assert!(v6.is_none());

    // EADDRNOTAVAIL (99 / AddrNotAvailable) -> IPv4-only allowed
    let (v4, v6): (&str, Option<()>) = bind_sockets(
        || Ok(("v4-ok", 41235)),
        |_| Err(io::Error::from(io::ErrorKind::AddrNotAvailable)),
    )?;
    assert_eq!(v4, "v4-ok");
    assert!(v6.is_none());

    // EADDRINUSE on [::1]:port must NEVER downgrade to IPv4-only; it must retry
    // and fail closed if no dual-stack port is free.
    let mut attempts = 0usize;
    let err = bind_sockets::<_, (), _, _>(
        || {
            attempts += 1;
            Ok(("v4-ok", 42000 + attempts as u16))
        },
        |_| Err(io::Error::from(io::ErrorKind::AddrInUse)),
    );
    assert!(err.is_err());
    assert_eq!(attempts, 16);

    // Transient EADDRINUSE succeeds dual-stack on the next port.
    let mut tries = 0usize;
    let (v4, v6) = bind_sockets(
        || {
            tries += 1;
            Ok((tries, 43000 + tries as u16))
        },
        |port| {
            if port < 43003 {
                Err(io::Error::from(io::ErrorKind::AddrInUse))
            } else {
                Ok(port)
            }
        },
    )?;
    assert_eq!(v4, 3);
    assert_eq!(v6, Some(43003));
    Ok(())
}

#[test]
fn stub_wait_fd_signals_when_reply_is_queued() -> std::result::Result<(), Box<dyn std::error::Error>>
{
    let worker: Resolver = Arc::new(|_, _| Ok(vec![1, 0, 0, 0, 30, 93, 184, 216, 34]));
    let stub = Stub::open(
        7,
        &["api.example.org"],
        || Ok(Duration::from_secs(10)),
        worker,
    )?;
    let port = stub.port()?;
    let addr: SocketAddr = format!("127.0.0.54:{port}").parse()?;
    let client = UdpSocket::bind("127.0.0.1:0")?;
    client.set_read_timeout(Some(Duration::from_secs(2)))?;
    client.send_to(A, addr)?;

    // Wait for notify_rx (exposed via wait_fd) to receive the wakeup byte
    // emitted by the listener thread when a DNS response is queued.
    let start = std::time::Instant::now();
    let mut woke = false;
    let mut buf = [0u8; 8];
    while start.elapsed() < Duration::from_secs(2) {
        if stub.notify_rx.recv(&mut buf).is_ok() {
            woke = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(woke, "expected Stub::wait_fd() to signal queued response");
    assert!(stub.wait_fd().as_fd().try_clone_to_owned().is_ok());

    let mut granted = Vec::new();
    let stats = stub.poll(|ip, _| {
        granted.push(ip);
        Ok(())
    })?;
    assert_eq!(stats.processed, 1);
    assert_eq!(granted, vec![IpAddr::from([93, 184, 216, 34])]);
    // Notification pipe is drained after poll().
    assert!(stub.notify_rx.recv(&mut buf).is_err());
    Ok(())
}
