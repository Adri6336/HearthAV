// SPDX-License-Identifier: GPL-2.0-only
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use super::*;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

const TEST_KEY: SipKey = SipKey::new(0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908);

fn host_v4() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 200, 0, 10))
}

fn host_v6() -> IpAddr {
    IpAddr::V6("2001:db8:10::10".parse::<Ipv6Addr>().unwrap())
}

fn make_sentinel(power: PowerProfile) -> InboundSentinel {
    let mut s = InboundSentinel::new(InboundMode::Adaptive, power, TEST_KEY);
    s.set_open_ports([443, 2222], [51820]);
    s.set_protected_infrastructure([
        IpAddr::V4(Ipv4Addr::new(10, 200, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 123)),
        IpAddr::V6("2001:db8:10::1".parse::<Ipv6Addr>().unwrap()),
    ]);
    s
}

fn syn_pkt(ts_ns: u64, src: IpAddr, dst: IpAddr, sport: u16, dport: u16) -> InboundPacket<'static> {
    InboundPacket {
        ts_ns,
        src_ip: src,
        dst_ip: dst,
        src_port: sport,
        dst_port: dport,
        protocol: 6,
        tcp_flags: SYN,
        tcp_ack: 0,
        payload_len: 0,
        wire_len: 60,
        established: false,
        outbound_tuple_match: false,
        is_loopback: false,
        is_container_bridge: false,
        ipv6_ext_headers: 0,
        ipv6_rh0: false,
        ipv4_mapped_v6: false,
        tiny_fragment: false,
        tcp_options_anom: false,
        neighbor_conflict: false,
        ja4_scanner: false,
        payload_preview: b"",
    }
}

#[test]
fn siphash24_matches_reference_test_vector() {
    // Official Aumasson & Bernstein (2012) SipHash-2-4 test vector for 15-byte message 0x00..0x0e
    let key = SipKey::new(0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908);
    let msg: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    assert_eq!(siphash24(key, &msg), 0xa129_ca61_49be_45e5);
}

#[test]
fn fixed_inbound_storage_stays_under_512_kib() {
    let s = make_sentinel(PowerProfile::Battery);
    let bytes = s.fixed_storage_bytes();
    assert!(
        bytes <= 512 * 1024,
        "HearthWall v2 inbound fixed storage {bytes} bytes exceeded 512 KiB L2 budget"
    );
}

#[test]
fn detects_ultra_slow_apt_scan_over_hours() {
    let mut s = make_sentinel(PowerProfile::Battery);
    let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let ports = [22u16, 445, 2375, 3389, 5432, 5900, 6379, 6443];
    let mut ts = 1_000 * SECOND;
    let mut caught = false;
    for (i, &port) in ports.iter().enumerate() {
        ts += if i < 5 { 360 * SECOND } else { 1_800 * SECOND };
        let v = s.inspect(&syn_pkt(ts, attacker, host_v4(), 52_000 + i as u16, port));
        if v.level >= Level::Throttle && v.rule == "wall.slow_apt_recon" {
            caught = true;
        }
    }
    assert!(caught, "Ultra-slow 6-30 min APT scan must be detected");
}

#[test]
fn detects_distributed_ipv4_24_and_ipv6_64_sweeps_while_ignoring_cgnat_open_443() {
    let mut s = make_sentinel(PowerProfile::Battery);
    let ports = [
        22u16, 23, 80, 445, 2375, 3306, 3389, 5432, 5555, 5900, 6379, 6443,
    ];
    let mut v4_hit = false;
    let mut v6_hit = false;
    for (i, &port) in ports.iter().enumerate() {
        let ts = (1_000 + (i as u64) * 20) * SECOND;
        let ip4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10 + i as u8));
        let v4 = s.inspect(&syn_pkt(ts, ip4, host_v4(), 45_000 + i as u16, port));
        if v4.rule == "wall.distributed_prefix_sweep" {
            v4_hit = true;
        }
        let ip6 = IpAddr::V6(format!("2001:db8:bad:1::{:x}", 0x1001 + i).parse().unwrap());
        let v6 = s.inspect(&syn_pkt(ts + 5 * SECOND, ip6, host_v6(), 46_000 + i as u16, port));
        if v6.rule == "wall.distributed_prefix_sweep" {
            v6_hit = true;
        }
    }
    assert!(v4_hit, "Distributed /24 IPv4 sweep (1 probe/IP) must be caught");
    assert!(v6_hit, "Distributed /64 IPv6 sweep (1 probe/IP) must be caught");

    // Benign twin B08: 24 users behind one /24 CGNAT hitting OPEN port 443 -> 0 FPs!
    for i in 0..24u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 100 + i));
        let v = s.inspect(&syn_pkt((5_000 + u64::from(i)) * SECOND, ip, host_v4(), 47_000 + u16::from(i), 443));
        assert_eq!(v.action, InboundAction::Pass, "CGNAT open-port user must never FP");
    }
}

#[test]
fn stateless_mirage_cookie_verifies_real_attacker_and_blocks_forged_self_dos() {
    let mut s = make_sentinel(PowerProfile::AcPower);
    let attacker = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 250));
    let mut mirage_reply = None;
    let mut trigger_pkt = None;
    for (i, &port) in [23u16, 445, 2375, 3389, 5900].iter().enumerate() {
        let p = syn_pkt((20_000 + i as u64) * SECOND, attacker, host_v4(), 58_000 + i as u16, port);
        let v = s.inspect(&p);
        if v.action == InboundAction::MirageSynAck {
            mirage_reply = v.mirage;
            trigger_pkt = Some(p);
            break;
        }
    }
    let reply = mirage_reply.expect("Mirage SYN-ACK must fire");
    let trig = trigger_pkt.unwrap();
    assert!(reply.wire_len <= trig.wire_len, "Anti-amplification invariant violated");

    // Forged ACK with wrong sequence MUST fail
    let mut bad = trig;
    bad.ts_ns += 20_000_000;
    bad.tcp_flags = ACK;
    bad.tcp_ack = reply.isn.wrapping_add(999);
    assert!(!s.inspect(&bad).mirage_verified);

    // Cross-IP replay MUST fail
    let mut xip = trig;
    xip.ts_ns += 30_000_000;
    xip.src_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 251));
    xip.tcp_flags = ACK;
    xip.tcp_ack = reply.isn.wrapping_add(1);
    assert!(!s.inspect(&xip).mirage_verified);

    // Expired epoch (+180s > 120s) replay MUST fail
    let mut expired = trig;
    expired.ts_ns += 180 * SECOND;
    expired.tcp_flags = ACK;
    expired.tcp_ack = reply.isn.wrapping_add(1);
    assert!(!s.inspect(&expired).mirage_verified);

    // Real attacker completing handshake + exploit payload -> L3 verified capture!
    let mut good = trig;
    good.ts_ns += 40_000_000;
    good.tcp_flags = PSH | ACK;
    good.tcp_ack = reply.isn.wrapping_add(1);
    good.payload_len = 40;
    good.wire_len = 94;
    good.payload_preview = b"POST /v1.41/containers/create HTTP/1.1\r\n";
    let vg = s.inspect(&good);
    assert!(vg.mirage_verified);
    assert_eq!(vg.rule, "wall.mirage_exploit_capture");
    assert_eq!(vg.action, InboundAction::TarpitZwp);
    assert!(s.is_quarantined(attacker));

    // Forged-source reflection-ban Self-DoS against gateway, DNS, and external CDN -> NEVER quarantined!
    for victim in [
        IpAddr::V4(Ipv4Addr::new(10, 200, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88)),
    ] {
        for p in 0..30u16 {
            s.inspect(&syn_pkt((30_000 + u64::from(p)) * SECOND, victim, host_v4(), 40_000 + p, 1000 + p));
        }
        assert!(!s.is_quarantined(victim), "Unverified spoofed victim must never be quarantined");
    }
}

#[test]
fn mtd_persona_entropy_exceeds_two_bits_and_stays_coherent_within_epoch() {
    let mut s = make_sentinel(PowerProfile::AcPower);
    let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 220));
    let mut counts: BTreeMap<u8, usize> = BTreeMap::new();
    for ep in 0..24u64 {
        let ep_ts = (100 + ep * 60) * SECOND;
        let mut seen_id = None;
        for (k, &port) in [22u16, 445, 2375, 3389, 5900].iter().enumerate() {
            let p = syn_pkt(ep_ts + (k as u64) * 400_000_000, peer, host_v4(), 31_000 + (ep as u16) * 10 + k as u16, port);
            let v = s.inspect(&p);
            if let Some(m) = v.mirage {
                if let Some(prev) = seen_id {
                    assert_eq!(prev, m.persona.id, "Persona must stay coherent within a 60s epoch");
                }
                seen_id = Some(m.persona.id);
            }
        }
        if let Some(pid) = seen_id {
            *counts.entry(pid).or_insert(0) += 1;
        }
    }
    let total: usize = counts.values().sum();
    let entropy: f64 = counts
        .values()
        .map(|&c| {
            let p = c as f64 / total as f64;
            -p * p.log2()
        })
        .sum();
    assert!(entropy >= 2.0, "Expected >= 2.0 bits MTD entropy, got {entropy:.3}");
}

#[test]
fn shadow_sketch_defeats_10k_spoof_eviction_flood_and_credit_washing() {
    let mut s = make_sentinel(PowerProfile::Battery);
    let slow_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
    let slow_ports = [22u16, 445, 2375, 3389, 5900, 6443];
    let mut ts = 100_000 * SECOND;
    let mut slow_caught = false;

    for (idx, &sp) in slow_ports.iter().enumerate() {
        for k in 0..1_500u32 {
            let o3 = ((idx as u32 * 1_500 + k) / 250) % 255;
            let o4 = ((idx as u32 * 1_500 + k) % 250) + 1;
            let flood_ip = IpAddr::V4(Ipv4Addr::new(198, 51, o3 as u8, o4 as u8));
            s.inspect(&syn_pkt(ts + u64::from(k) * 100_000, flood_ip, host_v4(), 30_000 + (k % 1000) as u16, 9000 + (k % 50) as u16));
        }
        ts += 120 * SECOND;
        let v = s.inspect(&syn_pkt(ts, slow_ip, host_v4(), 60_000 + idx as u16, sp));
        if v.level >= Level::Throttle {
            slow_caught = true;
        }
    }
    assert!(slow_caught, "10k spoof flood must not evict slow scanner");

    // Credit-washing defense: 100 benign HTTPS flows followed by slow lateral probing
    let apt = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200));
    for i in 0..100u16 {
        let t = ts + (u64::from(i) + 1) * 2 * SECOND;
        s.inspect(&syn_pkt(t, apt, host_v4(), 50_000 + i, 443));
        let mut data = syn_pkt(t + 50_000_000, apt, host_v4(), 50_000 + i, 443);
        data.tcp_flags = PSH | ACK;
        data.payload_len = 512;
        data.established = true;
        s.inspect(&data);
    }
    let mut cw_caught = false;
    for (j, &port) in [22u16, 445, 2375, 3389, 5900, 6443].iter().enumerate() {
        let v = s.inspect(&syn_pkt(ts + (300 + j as u64 * 180) * SECOND, apt, host_v4(), 55_000 + j as u16, port));
        if v.level >= Level::Throttle {
            cw_caught = true;
        }
    }
    assert!(cw_caught, "Benign credit-washing must not shield closed-port lateral recon");
}

#[test]
fn tier_c_service_guard_and_privacy_canary_and_benign_twins() {
    let mut s = make_sentinel(PowerProfile::Battery);
    let ts = 200_000 * SECOND;

    // 1-byte split SSH banner smuggling on HTTPS 443 (T11)
    let smuggler = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 211));
    s.inspect(&syn_pkt(ts, smuggler, host_v4(), 56_001, 443));
    let mut split_caught = false;
    for (i, chunk) in [b"S".as_slice(), b"S", b"H", b"-2.0-OpenSSH"].iter().enumerate() {
        let mut p = syn_pkt(ts + (i as u64 + 1) * 10_000_000, smuggler, host_v4(), 56_001, 443);
        p.tcp_flags = PSH | ACK;
        p.payload_len = chunk.len() as u32;
        p.payload_preview = chunk;
        let v = s.inspect(&p);
        if v.rule == "wall.protocol_confusion_split" {
            split_caught = true;
        }
    }
    assert!(split_caught);

    // Privacy canary inside CVE probe -> zero secret leak in static verdict rule
    let mut cve = syn_pkt(ts + 5 * SECOND, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 91)), host_v4(), 55_555, 443);
    cve.tcp_flags = PSH | ACK;
    cve.payload_preview = b"GET /.env?secret=HEARTH_NET_CANARY_TOKEN_7c3e9a HTTP/1.1\r\n\r\n";
    cve.payload_len = cve.payload_preview.len() as u32;
    let vc = s.inspect(&cve);
    assert_eq!(vc.rule, "wall.service_cve_probe");
    assert!(!vc.rule.contains("HEARTH_NET_CANARY_TOKEN"));

    // Benign twin B09: 3 retries on 1 restarting closed port -> 0 FP!
    let retrier = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
    for i in 0..3u64 {
        let v = s.inspect(&syn_pkt(ts + (20 + i * 30) * SECOND, retrier, host_v4(), 59_000 + i as u16, 8443));
        assert_eq!(v.action, InboundAction::Pass);
    }

    // Shadow mode reversibility -> clears quarantine & never blocks
    s.set_mode(InboundMode::Shadow);
    for i in 0..10u16 {
        let v = s.inspect(&syn_pkt(ts + (200 + u64::from(i)) * SECOND, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 92)), host_v4(), 40_000 + i, 20 + i * 100));
        assert!(matches!(v.action, InboundAction::Pass | InboundAction::Observe));
    }
}
