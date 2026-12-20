// SPDX-License-Identifier: GPL-2.0-only
#![allow(clippy::indexing_slicing, clippy::unwrap_used)]
use super::*;
use crate::{
    tests::{event, sample},
    Engine, Level, Mode,
};
use hearth_abi::{Class, Kind};
use std::net::Ipv4Addr;

fn web() -> WallSample {
    WallSample {
        port: 443,
        remote: Ipv4Addr::new(192, 0, 2, 10).into(),
        seq: u32::MAX - 10,
        tcp_flags: 0x18,
        ..sample()
    }
}

fn packet(s: &mut WallSample, data: &[u8]) {
    s.payload_len = data.len() as u32;
    s.payload = data.to_vec();
}

fn send(wall: &mut Engine, s: &mut WallSample, bytes: &[u8], chunk: usize) {
    for piece in bytes.chunks(chunk) {
        packet(s, piece);
        wall.sample(s);
        s.ts += 1000;
        if s.protocol == 6 {
            s.seq = s.seq.wrapping_add(s.payload_len);
        }
    }
}

fn vector(bytes: &[u8]) -> Vec<u8> {
    let mut data = (bytes.len() as u16).to_be_bytes().to_vec();
    data.extend(bytes);
    data
}

fn hello(name: &str) -> Vec<u8> {
    hello_with_cipher(name, 1)
}

fn hello_with_cipher(name: &str, suite: u8) -> Vec<u8> {
    let mut sni = vec![0];
    sni.extend(vector(name.as_bytes()));
    let mut ext = vec![0, 0];
    ext.extend(vector(&vector(&sni)));
    let mut body = vec![3, 3];
    body.extend([0; 32]);
    body.push(0);
    body.extend(vector(&[0x13, suite]));
    body.extend([1, 0]);
    body.extend(vector(&ext));
    let mut msg = vec![1, 0];
    msg.extend(vector(&body));
    let mut record = vec![22, 3, 1];
    record.extend(vector(&msg));
    record
}

fn query(domain: &str, kind: u16) -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    bytes.extend(name(domain));
    bytes.extend(kind.to_be_bytes());
    bytes.extend([0, 1]);
    bytes
}

fn name(domain: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for part in domain.split('.') {
        bytes.push(part.len() as u8);
        bytes.extend(part.as_bytes());
    }
    bytes.push(0);
    bytes
}

fn rr(owner: &[u8], kind: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut header = owner.to_vec();
    header.extend(kind.to_be_bytes());
    header.extend([0, 1]);
    header.extend(ttl.to_be_bytes());
    header.extend(vector(data));
    header
}

fn answer(query: &[u8]) -> Vec<u8> {
    let mut reply = query.to_vec();
    reply[2] = 0x81;
    reply[3] = 0x80;
    reply[7] = 2;
    let alias = name("cname.example");
    reply.extend(rr(&[0xc0, 12], 5, 5, &alias));
    reply.extend(rr(&alias, 1, 300, &[192, 0, 2, 14]));
    reply
}

fn datagram() -> WallSample {
    WallSample {
        remote: Ipv4Addr::new(192, 0, 2, 53).into(),
        protocol: 17,
        tcp_flags: 0,
        seq: 0,
        port: 53,
        cookie: 33,
        ..sample()
    }
}

#[test]
fn client_hello_tcp_wrap_and_retransmit() {
    let mut wall = Engine::default();
    let bytes = hello("outer.example");
    let mut s = web();
    packet(&mut s, &bytes[..8]);
    wall.sample(&s);
    wall.sample(&s);
    s.seq = s.seq.wrapping_add(8);
    send(&mut wall, &mut s, &bytes[8..], 1);
    assert_eq!(wall.stats().tls, 1);
    assert_eq!(wall.stats().gaps, 0);
    assert!(wall.pop().is_none());
    send(&mut wall, &mut s, &bytes, 100);
    assert_eq!(wall.stats().tls, 1);
}

#[test]
fn gaps_truncation_and_direction_are_not_joined() {
    let mut wall = Engine::default();
    let bytes = hello("internal.example");
    for n in 0..6 {
        let mut s = web();
        s.cookie += n * 2;
        packet(&mut s, &bytes[..8]);
        if n == 2 {
            s.payload_len += 1
        }
        wall.sample(&s);
        s.seq = s.seq.wrapping_add(s.payload_len);
        match n {
            0 => s.seq = s.seq.wrapping_add(1),
            1 => s.seq = s.seq.wrapping_sub(1),
            2 => (),
            3 => s.ingress = true,
            4 => s.cookie += 1,
            _ => s.ts += 31 * SECOND,
        }
        send(&mut wall, &mut s, &bytes[8..], 128);
    }
    assert_eq!(wall.stats().tls, 0);
    assert_eq!(wall.stats().gaps, 3);
    assert!(wall.pop().is_none());
}

pub(super) fn ssh_wire(client: u8, server: u8) -> Vec<u8> {
    let mut wire = b"SSH-2.0-private-build\r\n".to_vec();
    let mut packet = vec![11, 20];
    packet.extend([0u8; 16]);
    for name in [
        b'a', b'b', client, server, b'e', b'f', b'g', b'h', b'i', b'j',
    ] {
        packet.extend([0, 0, 0, 1, name])
    }
    packet.extend([0; 16]);
    wire.extend((packet.len() as u32).to_be_bytes());
    wire.extend(packet);
    wire
}

#[test]
fn ordered_ssh_banner_and_kex_are_metadata_only() {
    let wire = ssh_wire(b'c', b'd');
    for seen_ssh in [false, true] {
        let mut wall = Engine::new(Mode::Autonomous);
        let e = event(Kind::Exec, Class::Other);
        if seen_ssh {
            wall.exec_provenance(&e, "/usr/bin/ssh");
        }
        wall.event(&e);
        let mut s = web();
        send(&mut wall, &mut s, &wire, 1);
        assert_eq!(wall.stats().ssh, 1);
        assert_eq!(wall.stats().ssh_kex, 1);
        if !seen_ssh {
            let d = wall.pop().unwrap();
            assert_eq!(d.level, Level::Observe);
            assert_eq!(d.rule, "wall.ssh_on_web");
            assert_eq!(d.factors, ["wall.ssh_on_web"]);
        }
        assert!(wall.pop().is_none());
    }
}

#[test]
fn dns_requires_original_query_and_valid_cname_ttl() {
    let domain = "client.example";
    let q = query(domain, 1);
    let bytes = answer(&q);
    let mut wall = Engine::new(Mode::Strict);
    let mut dns = datagram();
    for n in 0..7 {
        let mut s = web();
        s.cookie += n;
        dns.ingress = false;
        dns.ts = 2 * SECOND;
        if n != 0 {
            send(&mut wall, &mut dns, &q, 1000)
        }
        dns.ingress = true;
        let mut reply = bytes.clone();
        match n {
            0 => (),
            1 => reply[0] += 1,
            2 => reply[7] = 0, // extraneous data
            3 => s.uid += 1,
            4 => s.remote = Ipv4Addr::new(192, 0, 2, 14).into(),
            5 => s.ts += 5 * SECOND, // min TTL in chain
            _ => (),
        }
        send(&mut wall, &mut dns, &reply, 1000);
        send(&mut wall, &mut s, &hello(domain), 5);
        if n < 6 {
            assert!(wall.pop().is_none(), "case {n}")
        }
    }
    let d = wall.pop().unwrap();
    assert_eq!(d.factors, ["wall.dns_name_mismatch"]);
    assert_eq!(d.level, Level::Observe);
    assert!(d.target.is_none());
    assert_eq!(wall.stats().unmatched_dns, 2);
    assert_eq!(wall.stats().malformed, 1);
}

#[test]
fn dns_tcp_prefix_and_https_hints() {
    let q = query("client.example", 65);
    let mut answer = q.clone();
    answer[2] = 0x81;
    answer[3] = 0x80;
    answer[7] = 1;
    answer.extend(rr(
        &[0xc0, 12],
        65,
        60,
        &[0, 1, 0, 0, 4, 0, 4, 192, 0, 2, 34],
    ));
    let mut s = web();
    let mut wall = Engine::default();
    s.port = 53;
    send(&mut wall, &mut s, &vector(&q), 1);
    s.ingress = true;
    send(&mut wall, &mut s, &vector(&answer), 1);
    assert_eq!(wall.stats().dns, 2);
    let mut client = web();
    client.ts = s.ts;
    send(&mut wall, &mut client, &hello("client.example"), 4);
    assert_eq!(wall.pop().unwrap().rule, "wall.dns_name_mismatch");
}

#[test]
fn dns_rejects_unrelated_records_and_pointer_loops() {
    let q = query("client.example", 1);
    let mut wall = Engine::default();
    let mut dns = datagram();
    for n in 0..5 {
        dns.ingress = false;
        send(&mut wall, &mut dns, &q, 1000);
        let mut reply = q.clone();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[7] = 1;
        match n {
            0 => {
                reply[7] = 0;
                reply[11] = 1;
                reply.extend(rr(&[0xc0, 12], 1, 60, &[192, 0, 2, 45]));
            }
            1 => reply.extend(rr(&name("example.invalid"), 1, 60, &[192, 0, 2, 46])),
            2 => reply.extend(rr(&[0xc0, q.len() as u8], 1, 60, &[192, 0, 2, 47])),
            3 => reply.extend(rr(&[0xc0, 12], 5, 60, &[0xc0, 0xff])),
            _ => reply.extend(rr(&[0xc0, 12], 5, 60, &[0xc0, 12])),
        }
        dns.ingress = true;
        send(&mut wall, &mut dns, &reply, 1000);
        let mut s = web();
        s.cookie += n;
        send(&mut wall, &mut s, &hello("client.example"), 100);
        assert!(wall.pop().is_none(), "case {n}");
    }
    assert_eq!(wall.stats().malformed, 2);
}

#[test]
fn dns_signals_need_diverse_repeated_samples() {
    for nxdomain in [false, true] {
        let mut s = datagram();
        let mut wall = Engine::default();
        for i in 0..12 {
            let name = if nxdomain {
                format!("abcdefghijklmnoprstu-{i}.test")
            } else {
                format!("abcdefghijklmnoprstu-{i}.example.test")
            };
            let mut q = query(&name, 1);
            s.ingress = false;
            send(&mut wall, &mut s, &q, 1000);
            if nxdomain {
                q[2] = 0x81;
                q[3] = 0x83;
                s.ingress = true;
                send(&mut wall, &mut s, &q, 1000);
            }
            if i < 11 {
                assert!(wall.pop().is_none())
            }
        }
        assert_eq!(
            wall.pop().unwrap().rule,
            if nxdomain {
                "wall.dns_name_burst"
            } else {
                "wall.dns_tunnel"
            }
        );
    }
}

#[test]
fn quic_public_initial_headers_are_bounded_and_opaque() {
    let mut wall = Engine::default();
    for (first, version) in [(0xc0, 1u32), (0xd0, 0x6b33_43cf)] {
        let mut initial_bytes = vec![first];
        initial_bytes.extend(version.to_be_bytes());
        initial_bytes.push(8);
        initial_bytes.extend([0; 8]);
        initial_bytes.extend([0, 0, 0x44, 0x9e]);
        initial_bytes.resize(1200, 0);
        let mut s = datagram();
        s.port = 443;
        send(&mut wall, &mut s, &initial_bytes, 1200);
        assert!(initial(&initial_bytes).is_some());
        for i in [0, 1, 4, 5, 14, 15, 16] {
            let mut bad = initial_bytes.clone();
            bad[i] = 0xff;
            if i != 0 {
                assert!(initial(&bad).is_none());
            }
        }
        for n in 0..1200 {
            assert!(initial(&initial_bytes[..n]).is_none());
        }
    }
    assert!(wall.pop().is_none());
    assert_eq!(wall.stats().quic, 2);
}

#[test]
fn malformed_peer_data_never_selects_a_response() {
    let mut wall = Engine::new(Mode::Strict);
    wall.event(&event(Kind::Exec, Class::Other));
    let mut x = 19876u32;
    for i in 0..5000 {
        let mut s = if i % 2 == 0 { web() } else { datagram() };
        s.cookie += i;
        let len = (x >> 8) as usize % hearth_abi::WALL_CAPTURE + 1;
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            bytes.push((x >> 16) as u8);
        }
        if let Some(first) = bytes.first_mut() {
            *first = if i % 4 == 0 { 22 } else { b'S' };
        }
        packet(&mut s, &bytes);
        wall.sample(&s);
        while let Some(d) = wall.pop() {
            assert!(d.level <= Level::Observe);
            assert!(d.target.is_none());
        }
    }
}

#[test]
fn tls_hints_are_one_shot_time_and_image_scoped_without_actions() {
    use crate::Hints;
    for case in 0..5 {
        let mut wall = Engine::new(Mode::Strict);
        let mut exec = event(Kind::Exec, Class::Other);
        if case == 4 {
            wall.exec_provenance(&exec, "/usr/bin/ssh");
        }
        wall.event(&exec);
        let mut s = sample();
        s.port = 22;
        s.tcp_flags = 0x18;
        send(&mut wall, &mut s, &hello("example.test"), 127);
        let mut e = event(Kind::Sendmsg, Class::Tcp);
        e.port = s.port;
        e.ts = s.ts;
        if case == 1 {
            e.ts += 11 * SECOND;
        } else if case == 2 {
            exec.ts = e.ts;
            wall.event(&exec); // same inode, new exec
        } else if case == 3 {
            wall.telemetry_lost();
        }
        for i in 0..7 {
            let mut bad = e;
            match i {
                0 => bad.port += 1,
                1 => bad.protocol = 17,
                2 => bad.pid += 1,
                3 => bad.start += 1,
                4 => bad.cgroup += 1,
                5 => bad.uid += 1,
                _ => bad.zone_id += 1,
            }
            wall.event(&bad);
            assert_eq!(wall.hints(&bad), Hints::default());
        }
        wall.event(&e);
        assert_eq!(
            wall.hints(&e),
            Hints {
                tls_mismatch: case == 0,
                network_burst: false
            }
        );
        assert_eq!(wall.hints(&e), Hints::default());
        while let Some(d) = wall.pop() {
            assert_eq!(d.level, Level::Observe);
            assert!(d.target.is_none());
        }
    }
}

#[test]
fn stalled_prefixes_release_on_idle_fin_and_peer_reset() {
    let mut wall = Engine::default();
    let hello = hello("example.test");
    for n in 0..3 {
        let mut s = web();
        s.cookie += n;
        s.ts += n * 45 * SECOND;
        let id = (Flow::new(wall.identity.sample(&s), &s), false);
        send(&mut wall, &mut s, &hello[..12], 12);
        assert!(wall.protocol.tcp.get(&id).is_some());
        match n {
            0 => wall.expire(s.ts + 31 * SECOND),
            1 => {
                packet(&mut s, &[]);
                s.tcp_flags = 1;
                wall.sample(&s);
            }
            _ => {
                packet(&mut s, &[]);
                s.ingress = true;
                s.tcp_flags = 4;
                wall.sample(&s);
            }
        }
        assert!(wall.protocol.tcp.get(&id).is_none());
    }
    assert_eq!(wall.stats().tls, 0);
}

#[test]
fn server_hello_counts_only_well_framed_negotiation() {
    let mut wall = Engine::new(Mode::Strict);
    for case in 0..7 {
        let mut body = vec![3, 3];
        body.extend([0; 32]);
        body.extend([0, 0x13, 1, 0]);
        let mut extensions = vec![0, 43, 0, 2, 3, 4];
        match case {
            0 => (),
            1 => body[34] = 33,
            2 => body[37] = 1,
            3 => extensions.extend([0, 43, 0, 2, 3, 4]),
            4 => extensions[3] = 3,
            5 => extensions.extend([0, 16, 0, 5, 0, 3, 4, b'h', b'2']),
            _ => body[35..37].copy_from_slice(&[10, 10]),
        }
        body.extend(vector(&extensions));
        let mut handshake = vec![2, 0];
        handshake.extend(vector(&body));
        let mut record = vec![22, 3, 3];
        record.extend(vector(&handshake));
        let mut s = web();
        s.ingress = true;
        s.cookie += case;
        send(&mut wall, &mut s, &record, 3);
    }
    assert_eq!(wall.stats().tls_server, 1);
    assert_eq!(wall.stats().malformed, 6);
    assert!(wall.pop().is_none());
}

#[test]
fn dns_unmatched_replies_do_not_consume_a_valid_pending_question() {
    let mut wall = Engine::default();
    let mut dns = datagram();
    let q = query("client.example", 1);
    send(&mut wall, &mut dns, &q, 1000);
    dns.ingress = true;
    let other = query("other.example", 1);
    send(&mut wall, &mut dns, &answer(&other), 1000);
    let mut bad = q.clone();
    bad[2] = 0x81;
    bad[3] = 0x80;
    bad[7] = 1;
    // Byte zero of the question type isn't an actual root label.
    bad.extend(rr(&[0xc0, (q.len() - 4) as u8], 1, 5, &[192, 0, 2, 4]));
    send(&mut wall, &mut dns, &bad, 1000);
    send(&mut wall, &mut dns, &answer(&q), 1000);
    send(&mut wall, &mut dns, &answer(&q), 1000); // replay
    assert_eq!(wall.stats().unmatched_dns, 2);
    assert_eq!(wall.stats().malformed, 1);
    let mut client = web();
    client.ts = dns.ts;
    send(&mut wall, &mut client, &hello("client.example"), 1000);
    assert_eq!(wall.pop().unwrap().rule, "wall.dns_name_mismatch");
}

#[test]
fn dns_service_hints_do_not_displace_addresses_or_cross_an_exec() {
    let mut wall = Engine::new(Mode::Autonomous);
    let mut exec = event(Kind::Exec, Class::Other);
    wall.event(&exec);
    let mut dns = datagram();
    let q = query("client.example", 1);
    send(&mut wall, &mut dns, &q, 1000);
    dns.ingress = true;
    send(&mut wall, &mut dns, &answer(&q), 1000);
    let mut q = query("client.example", 65);
    dns.ingress = false;
    send(&mut wall, &mut dns, &q, 1000);
    dns.ingress = true;
    q[2] = 0x81;
    q[3] = 0x80;
    q[7] = 1;
    q.extend(rr(
        &[0xc0, 12],
        65,
        60,
        &[0, 1, 0, 0, 4, 0, 4, 192, 0, 2, 34],
    ));
    send(&mut wall, &mut dns, &q, 1000);
    for host in [14, 34, 10] {
        let mut client = web();
        client.ts = dns.ts + SECOND;
        client.remote = Ipv4Addr::new(192, 0, 2, host).into();
        if host == 10 {
            exec.ts = client.ts;
            wall.event(&exec);
        }
        send(&mut wall, &mut client, &hello("client.example"), 1000);
        assert!(wall.pop().is_none());
    }
}

#[test]
fn half_handshakes_do_not_span_exec_even_on_the_same_inode() {
    let bytes = hello("client.example");
    let mut wall = Engine::default();
    let mut exec = event(Kind::Exec, Class::Other);
    wall.event(&exec);
    let mut client = web();
    send(&mut wall, &mut client, &bytes[..7], 7);
    exec.ts = client.ts;
    wall.event(&exec);
    send(&mut wall, &mut client, &bytes[7..], 1000);
    assert_eq!(wall.stats().tls, 0);
}

pub(super) fn server_wire(cipher: u16, extensions: &[u8]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([0; 33]);
    body.extend(cipher.to_be_bytes());
    body.push(0);
    body.extend(vector(extensions));
    let mut handshake = vec![2, 0];
    handshake.extend(vector(&body));
    let mut bytes = vec![22, 3, 3];
    bytes.extend(vector(&handshake));
    bytes
}

#[test]
fn profile_changes_are_directional_private_and_have_no_policy_effect() {
    let mut wall = Engine::new(Mode::Strict);
    wall.event(&event(Kind::Exec, Class::Other));
    for i in 0..4 {
        let mut s = web();
        s.cookie += i;
        s.ts += i * SECOND;
        let name = if i == 0 { "client.test" } else { "other.test" };
        let client_cipher = if i < 2 { 1 } else { 2 };
        let server_cipher = if i < 3 { 0x1301 } else { 0x1302 };
        send(
            &mut wall,
            &mut s,
            &hello_with_cipher(name, client_cipher),
            9,
        );
        s.ingress = true;
        send(
            &mut wall,
            &mut s,
            &server_wire(server_cipher, &[0, 43, 0, 2, 3, 4]),
            15,
        );
        assert_eq!(wall.stats().tls_profile_changes, i.saturating_sub(1));
        s.port = 22;
        s.ingress = false;
        let client = if i < 2 { b'c' } else { b'z' };
        let server = if i < 3 { b'd' } else { b'y' };
        let wire = ssh_wire(client, server);
        send(&mut wall, &mut s, &wire, 15);
        s.ingress = true;
        send(&mut wall, &mut s, &wire, 19);
        assert_eq!(wall.stats().ssh_profile_changes, i.saturating_sub(1));
        assert!(wall.pop().is_none());
    }
}

#[test]
fn profile_changes_require_an_attributed_exec_new_socket_and_recent_matching_peer() {
    let mut wall = Engine::new(Mode::Autonomous);
    let mut exec = event(Kind::Exec, Class::Other);
    for n in 0..8 {
        let mut s = web();
        s.ts += n * SECOND;
        if n >= 5 {
            s.ts += 601 * SECOND
        }
        s.cookie += n;
        match n {
            0 => (),
            1 => wall.event(&exec),
            2 => {
                s.cookie -= 1;
                s.tcp_flags = 4;
                wall.sample(&s);
                s.tcp_flags = 0x18;
            }
            3 => s.remote = Ipv4Addr::new(192, 0, 2, 11).into(),
            4 => s.taint_flags = hearth_abi::WALL_FD_RECEIVED,
            5 => (),
            6 => {
                exec.ts = s.ts;
                wall.event(&exec);
            }
            _ => (),
        }
        send(
            &mut wall,
            &mut s,
            &hello_with_cipher("client.test", if matches!(n, 1 | 6) { 2 } else { 1 }),
            1000,
        );
        assert_eq!(
            wall.stats().tls_profile_changes,
            u64::from(n == 7),
            "case {n}"
        );
    }
    assert!(wall.pop().is_none());
}
