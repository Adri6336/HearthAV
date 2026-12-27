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

#[test]
fn h9_regression_keyed_port_collision_maimon_and_24h_slow_apt() {
    let mut s = make_sentinel(PowerProfile::Battery);
    let base = 10_000 * SECOND;

    // RC-01: Precomputed unkeyed-mod-64 colliding ports MUST be caught via SipHash keyed bitmap + exact ring
    let coll_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 111));
    let mut coll_hits = 0usize;
    for (i, &port) in [22u16, 111, 200, 255, 344, 433, 445, 1521].iter().enumerate() {
        let v = s.inspect(&syn_pkt(base + (i as u64) * 50_000_000, coll_ip, host_v4(), 51_000 + i as u16, port));
        if v.level >= Level::Throttle {
            coll_hits += 1;
        }
    }
    assert!(coll_hits >= 5, "Keyed port bitmap must defeat unkeyed collision attacks");

    // RC-02: Maimon FIN|ACK vertical scan caught after 1-packet benign grace
    let maimon_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 112));
    let mut maimon_hits = 0usize;
    for (i, &port) in [21u16, 22, 23, 80, 445, 2375, 3389, 5900].iter().enumerate() {
        let mut p = syn_pkt(base + (10 + i as u64 * 2) * SECOND, maimon_ip, host_v4(), 52_000 + i as u16, port);
        p.tcp_flags = FIN | ACK;
        let v = s.inspect(&p);
        if v.level >= Level::Throttle {
            maimon_hits += 1;
        }
    }
    assert!(maimon_hits >= 5, "Maimon FIN|ACK scan must be caught after benign grace");

    // RC-08: 12h+1s paced ultra-slow APT scan caught via 24h TAU_SLOW_S + 7-day soft reset
    let slow_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 118));
    let mut slow_hits = 0usize;
    for (i, &port) in [22u16, 445, 2375, 3389, 5432, 5900, 6379, 6443].iter().enumerate() {
        let v = s.inspect(&syn_pkt(base + (i as u64) * (12 * 3_600 + 1) * SECOND, slow_ip, host_v4(), 53_000 + i as u16, port));
        if v.level >= Level::Throttle {
            slow_hits += 1;
        }
    }
    assert!(slow_hits >= 4, "12h+1s paced APT scan must not reset e-TRW");
}

#[test]
fn h9_regression_established_tier_c_urlenc_keepalive_and_benign_twins() {
    let mut s = make_sentinel(PowerProfile::Battery);
    s.set_open_ports([22, 80, 443, 2222, 8080, 8443], [51820]);
    let base = 20_000 * SECOND;

    // RC-03 & RC-04: established=true keep-alive >128B preamble + URL-encoded & matrix CVE paths
    let att = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 114));
    s.inspect(&syn_pkt(base, att, host_v4(), 54_001, 443));
    let mut pre = syn_pkt(base + 10_000_000, att, host_v4(), 54_001, 443);
    pre.tcp_flags = PSH | ACK;
    pre.established = true;
    pre.payload_preview = b"GET /index.html HTTP/1.1\r\nHost: a.example\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36\r\nConnection: keep-alive\r\n\r\n";
    pre.payload_len = pre.payload_preview.len() as u32;
    assert_eq!(s.inspect(&pre).action, InboundAction::Pass);

    for (idx, payload) in [
        b"GET /.env HTTP/1.1\r\nHost: a.example\r\n\r\n".as_slice(),
        b"GET /%2eenv HTTP/1.1\r\nHost: a.example\r\n\r\n".as_slice(),
        b"GET /%252e%252e/%252e%252e/etc/%70asswd HTTP/1.1\r\nHost: a.example\r\n\r\n".as_slice(),
        b"GET /..;/etc/passwd HTTP/1.1\r\nHost: a.example\r\n\r\n".as_slice(),
        b"POST /v1.45/containers/create HTTP/1.1\r\nHost: a.example\r\n\r\n".as_slice(),
    ]
    .iter()
    .enumerate()
    {
        let mut p = syn_pkt(base + (idx as u64 + 1) * SECOND, att, host_v4(), 54_001, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = payload;
        p.payload_len = payload.len() as u32;
        assert_eq!(s.inspect(&p).rule, "wall.service_cve_probe", "CVE payload #{idx} missed");
    }

    // RC-05: Benign doc URLs with CVE substrings and single-write SSH-on-443 MUST never FP!
    let benign = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 201));
    for (idx, payload) in [
        b"GET /articles/.env-best-practices HTTP/1.1\r\nHost: d.example\r\n\r\n".as_slice(),
        b"GET /blog/wp-login.php-hardening HTTP/1.1\r\nHost: d.example\r\n\r\n".as_slice(),
        b"GET /linux/etc/passwd-file-format HTTP/1.1\r\nHost: d.example\r\n\r\n".as_slice(),
    ]
    .iter()
    .enumerate()
    {
        let mut p = syn_pkt(base + (20 + idx as u64) * SECOND, benign, host_v4(), 60_000 + idx as u16, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = payload;
        p.payload_len = payload.len() as u32;
        assert_eq!(s.inspect(&p).action, InboundAction::Pass, "Benign doc URL #{idx} FP");
    }
    let mut ssh443 = syn_pkt(base + 30 * SECOND, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 204)), host_v4(), 60_100, 443);
    ssh443.tcp_flags = PSH | ACK;
    ssh443.established = true;
    ssh443.payload_preview = b"SSH-2.0-OpenSSH_9.6p1\r\n";
    ssh443.payload_len = ssh443.payload_preview.len() as u32;
    assert_eq!(s.inspect(&ssh443).action, InboundAction::Pass, "Legit single-write SSH-on-443 must pass");
}

#[test]
fn h9_regression_quarantine_epoch_replay_radio_cap_and_v6_anti_amp() {
    let mut s = make_sentinel(PowerProfile::AcPower);
    let base = 30_000 * SECOND;

    // RC-06: Direct ::ffff: mapped IPv6 dropped even when ipv4_mapped_v6 flag is false
    let mapped = IpAddr::V6("::ffff:192.0.2.50".parse::<Ipv6Addr>().unwrap());
    let vm = s.inspect(&syn_pkt(base, mapped, host_v6(), 41_000, 443));
    assert_eq!(vm.action, InboundAction::Drop);
    assert_eq!(vm.rule, "wall.normalization_evasion_drop");

    // RC-09 & RC-10: Verified quarantine actively drops subsequent open-port traffic + 32m replay fails
    let att = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 120));
    let mut mr = None;
    let mut trig = None;
    for (i, &p) in [22u16, 445, 2375].iter().enumerate() {
        let pkt = syn_pkt(base + (i as u64) * SECOND, att, host_v4(), 58_000 + i as u16, p);
        let v = s.inspect(&pkt);
        if v.action == InboundAction::MirageSynAck {
            mr = v.mirage;
            trig = Some(pkt);
            break;
        }
    }
    let rep = mr.expect("mirage reply");
    let t = trig.expect("trig");

    // 32-minute wraparound replay (+1920s) MUST fail
    let mut replay32 = t;
    replay32.ts_ns += 1_920 * SECOND;
    replay32.tcp_flags = ACK;
    replay32.tcp_ack = rep.isn.wrapping_add(1);
    assert!(!s.inspect(&replay32).mirage_verified);

    // Valid exploit enters enforced quarantine and drops subsequent open 443
    let mut good = t;
    good.ts_ns += 50_000_000;
    good.tcp_flags = PSH | ACK;
    good.tcp_ack = rep.isn.wrapping_add(1);
    good.payload_preview = b"POST /v1.41/containers/create HTTP/1.1\r\n";
    good.payload_len = good.payload_preview.len() as u32;
    good.wire_len = 94;
    assert!(s.inspect(&good).mirage_verified);
    assert!(s.is_quarantined(att));
    let after = s.inspect(&syn_pkt(base + 10 * SECOND, att, host_v4(), 58_200, 443));
    assert_eq!(after.action, InboundAction::Drop);
    assert_eq!(after.rule, "wall.quarantined_peer_drop");

    // RC-11: Rotating-IP Battery fresh radio wakeups strictly capped + u64::MAX never deadlocks
    let mut sb = make_sentinel(PowerProfile::Battery);
    let mut wakes = 0usize;
    let mut last_tx = 0u64;
    for i in 0..120u64 {
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x7000 + i as u16, 0, 0, 0, 0, 1));
        for (j, &p) in [22u16, 445, 2375].iter().enumerate() {
            let mut pkt = syn_pkt(base + i * 250_000_000 + (j as u64) * 1_000_000, ip, host_v6(), 42_000 + j as u16, p);
            pkt.wire_len = 74;
            if sb.inspect(&pkt).mirage.is_some() {
                if last_tx == 0 || pkt.ts_ns.saturating_sub(last_tx) > 200_000_000 {
                    wakes += 1;
                }
                last_tx = pkt.ts_ns;
            }
        }
    }
    assert!(wakes <= 6, "Global Battery radio wake cap violated: {wakes} wakes in 30s");

    // RC-12: Truncated 54B IPv6 SYN MUST NOT emit a Mirage reply
    let v6_trunc = IpAddr::V6("2001:db8:beef::1".parse::<Ipv6Addr>().unwrap());
    for (i, &p) in [22u16, 445, 2375].iter().enumerate() {
        let mut pkt = syn_pkt(base + (50 + i as u64) * SECOND, v6_trunc, host_v6(), 48_000 + i as u16, p);
        pkt.wire_len = 54;
        assert!(s.inspect(&pkt).mirage.is_none(), "54B IPv6 SYN must never trigger Mirage");
    }
}

#[test]
fn h10_regression_radio_chaining_dist_maimon_pipelining_and_benign_twins() {
    let base = 80_000 * SECOND;

    // RC-15: 180ms rotating-IP Battery tail-chaining DoS bounded to <= 8 TX & <= 13 J/hr!
    let mut sb = make_sentinel(PowerProfile::Battery);
    let mut tx_cnt = 0u64;
    for i in 0..330u64 {
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x7100 + i as u16, 0, 0, 0, 0, 1));
        let t = base + i * 180_000_000;
        for (j, &p) in [22u16, 445, 2375].iter().enumerate() {
            let mut pkt = syn_pkt(t + (j as u64) * 500_000, ip, host_v6(), 41_000 + j as u16, p);
            pkt.wire_len = 74;
            if sb.inspect(&pkt).mirage.is_some() {
                tx_cnt += 1;
            }
        }
    }
    assert!(tx_cnt <= 8, "RC-15 Battery tail-chaining cap violated: {tx_cnt} TX in 60s");

    // RC-16: Distributed /24 IPv4 Maimon (FIN|ACK) sweep caught by PrefixSketch
    let mut sm = make_sentinel(PowerProfile::Battery);
    let mut maimon_dist_hits = 0usize;
    for (i, &p) in [
        21u16, 22, 23, 25, 80, 110, 139, 445, 1433, 2375, 3306, 3389, 5432, 5900,
    ]
    .iter()
    .enumerate()
    {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 40 + i as u8));
        let mut pkt = syn_pkt(base + (i as u64) * 5 * SECOND, ip, host_v4(), 42_000 + i as u16, p);
        pkt.tcp_flags = FIN | ACK;
        if sm.inspect(&pkt).rule == "wall.distributed_prefix_sweep" {
            maimon_dist_hits += 1;
        }
    }
    assert!(maimon_dist_hits >= 3, "Distributed Maimon /24 sweep must be detected (got {maimon_dist_hits})");

    // RC-17 & RC-18: HTTP/1.1 pipelining, leading CRLF, 128-slash merge, 257B Slowloris & RFC 4253 SSH preamble
    let mut sc = make_sentinel(PowerProfile::Battery);
    sc.set_open_ports([80, 443, 2222], [51820]);
    let att = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 151));
    let slash128 = format!("GET {}/.env HTTP/1.1\r\nHost: x.example\r\n\r\n", "/".repeat(128));
    for (i, body) in [
        b"GET / HTTP/1.1\r\nHost: x\r\n\r\nGET /.env HTTP/1.1\r\nHost: x\r\n\r\n".as_slice(),
        b"\r\nGET /.env HTTP/1.1\r\nHost: x\r\n\r\n".as_slice(),
        slash128.as_bytes(),
    ]
    .iter()
    .enumerate()
    {
        let mut p = syn_pkt(base + (10 + i as u64) * SECOND, att, host_v4(), 44_000 + i as u16, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = body;
        p.payload_len = body.len() as u32;
        assert_eq!(sc.inspect(&p).rule, "wall.service_cve_probe", "CVE #{i} missed");
    }

    // RC-19: IPv6 60B (<74B L2 Eth+IPv6+TCP) refuses Mirage
    let mut s_v6 = make_sentinel(PowerProfile::AcPower);
    let ip6 = IpAddr::V6("2001:db8:a505::1".parse::<Ipv6Addr>().unwrap());
    for (i, &p) in [22u16, 445, 2375].iter().enumerate() {
        let mut pkt = syn_pkt(base + (i as u64) * SECOND, ip6, host_v6(), 47_000 + i as u16, p);
        pkt.wire_len = 60;
        assert!(s_v6.inspect(&pkt).mirage.is_none(), "60B IPv6 SYN must not emit Mirage");
    }

    // RC-22: Multi-packet real ssh -p 443 (banner + KEXINIT) -> 0 FPs!
    let ssh_peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 231));
    assert_eq!(sc.inspect(&syn_pkt(base + 50 * SECOND, ssh_peer, host_v4(), 60_001, 443)).action, InboundAction::Pass);
    let mut b1 = syn_pkt(base + 50 * SECOND + 10_000_000, ssh_peer, host_v4(), 60_001, 443);
    b1.tcp_flags = PSH | ACK;
    b1.established = true;
    b1.payload_preview = b"SSH-2.0-OpenSSH_9.6p1\r\n";
    b1.payload_len = b1.payload_preview.len() as u32;
    assert_eq!(sc.inspect(&b1).action, InboundAction::Pass);
    let mut b2 = syn_pkt(base + 50 * SECOND + 30_000_000, ssh_peer, host_v4(), 60_001, 443);
    b2.tcp_flags = PSH | ACK;
    b2.established = true;
    b2.payload_preview = &[0x00, 0x00, 0x04, 0x14, 0x0a, 0x14, 0xde, 0xad];
    b2.payload_len = 1048;
    assert_eq!(sc.inspect(&b2).action, InboundAction::Pass, "Real SSH_MSG_KEXINIT on 443 must pass");

    // RC-23: Browser 8 parallel 210B keep-alive requests with 128B preview -> 0 FPs!
    let browser = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 232));
    for i in 0..8u16 {
        let req = format!("GET /static/app-{i}.js HTTP/1.1\r\nHost: a.example\r\nUser-Agent: Firefox/128.0 Mozilla/5.0 X11 Linux x86_64 Gecko/20100101\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n");
        let bytes = req.as_bytes();
        let mut p = syn_pkt(base + 60 * SECOND + u64::from(i) * 10_000_000, browser, host_v4(), 61_000 + i, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = &bytes[..128.min(bytes.len())];
        p.payload_len = bytes.len() as u32;
        assert_eq!(sc.inspect(&p).action, InboundAction::Pass, "Browser conn #{i} FP");
    }

    // RC-24: Deep technical docs URLs -> 0 FPs!
    let doc_user = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 233));
    for (i, u) in [
        b"GET /docs/docker/containers/create/guide HTTP/1.1\r\nHost: d\r\n\r\n".as_slice(),
        b"GET /wiki/phpmyadmin/installation HTTP/1.1\r\nHost: d\r\n\r\n".as_slice(),
    ]
    .iter()
    .enumerate()
    {
        let mut p = syn_pkt(base + (70 + i as u64) * SECOND, doc_user, host_v4(), 62_000 + i as u16, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = u;
        p.payload_len = u.len() as u32;
        assert_eq!(sc.inspect(&p).action, InboundAction::Pass, "Docs URL #{i} FP");
    }

    // RC-25: RFC 3986 dot-segment normalization catches /./v1.45/containers/create, /%2e/containers/create, /etc/./passwd
    for (i, u) in [
        b"POST /./v1.45/containers/create HTTP/1.1\r\nHost: d\r\n\r\n".as_slice(),
        b"POST /%2e/containers/create HTTP/1.1\r\nHost: d\r\n\r\n".as_slice(),
        b"POST /v1.45/./containers/create HTTP/1.1\r\nHost: d\r\n\r\n".as_slice(),
        b"GET /etc/./passwd HTTP/1.1\r\nHost: d\r\n\r\n".as_slice(),
    ]
    .iter()
    .enumerate()
    {
        let mut p = syn_pkt(base + (80 + i as u64) * SECOND, att, host_v4(), 62_200 + i as u16, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = u;
        p.payload_len = u.len() as u32;
        assert_eq!(sc.inspect(&p).rule, "wall.service_cve_probe", "Dot-segment CVE #{i} missed");
    }

    // RC-26: Single-IP Maimon FIN|ACK scan under Probation LRU eviction flood caught via ShadowSketch
    let mut s_ev = make_sentinel(PowerProfile::Battery);
    let maimon_att = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 177));
    let mut ev_hits = 0usize;
    let mut ts_ev = base + 100 * SECOND;
    for (idx, &port) in [23u16, 445, 2375, 3389, 5432, 5900, 6379, 6443].iter().enumerate() {
        let mut mp = syn_pkt(ts_ev, maimon_att, host_v4(), 45_000 + idx as u16, port);
        mp.tcp_flags = FIN | ACK;
        if s_ev.inspect(&mp).level >= Level::Throttle {
            ev_hits += 1;
        }
        // Evict probation LRU with 1,200 spoofed SYN IPs between probes
        for k in 0..1_200u32 {
            let f_ip = IpAddr::V4(Ipv4Addr::new(
                203,
                0,
                ((idx as u32 * 1_200 + k) / 250) as u8,
                ((idx as u32 * 1_200 + k) % 250) as u8 + 1,
            ));
            s_ev.inspect(&syn_pkt(ts_ev + u64::from(k) * 10_000, f_ip, host_v4(), 31_000, 9999));
        }
        ts_ev += 15 * SECOND;
    }
    assert!(ev_hits >= 5, "Maimon FIN|ACK under eviction flood must be caught (got {ev_hits}/8)");

    // RC-27: 8 parallel POST /api/manifests with complete headers + YAML body chunk -> 0 FPs!
    let k8s_client = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 238));
    for i in 0..8u16 {
        let t = base + 300 * SECOND + u64::from(i) * 50_000_000;
        let sp = 63_000 + i;
        assert_eq!(sc.inspect(&syn_pkt(t, k8s_client, host_v4(), sp, 443)).action, InboundAction::Pass);
        let mut h = syn_pkt(t + 5_000_000, k8s_client, host_v4(), sp, 443);
        h.tcp_flags = PSH | ACK;
        h.established = true;
        h.payload_preview = b"POST /api/manifests HTTP/1.1\r\nHost: k8s.example\r\nContent-Length: 31\r\n\r\n";
        h.payload_len = h.payload_preview.len() as u32;
        assert_eq!(sc.inspect(&h).action, InboundAction::Pass);
        let mut body = syn_pkt(t + 10_000_000, k8s_client, host_v4(), sp, 443);
        body.tcp_flags = PSH | ACK;
        body.established = true;
        body.payload_preview = b"apiVersion: v1\nkind: ConfigMap\n";
        body.payload_len = body.payload_preview.len() as u32;
        assert_eq!(sc.inspect(&body).action, InboundAction::Pass, "POST YAML body #{i} FP");
    }
}

#[test]
fn hearthd_bridge_power_detection_and_wall_sample_ingress() {
    use hearth_abi::WallSample;

    // 1. Live sysfs power detection (desktop, peripheral mouse ignore, battery, USB-C PD)
    let dir = std::env::temp_dir().join(format!("hearth-wall-pwr-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    assert_eq!(detect_linux_power_profile_at(&dir), PowerProfile::AcPower);

    let hid = dir.join("hidpp_battery_0");
    std::fs::create_dir(&hid).unwrap();
    std::fs::write(hid.join("type"), "Battery\n").unwrap();
    std::fs::write(hid.join("scope"), "Device\n").unwrap();
    assert_eq!(detect_linux_power_profile_at(&dir), PowerProfile::AcPower);

    let bat = dir.join("BAT0");
    std::fs::create_dir(&bat).unwrap();
    std::fs::write(bat.join("type"), "Battery\n").unwrap();
    std::fs::write(bat.join("status"), "Discharging\n").unwrap();
    assert_eq!(detect_linux_power_profile_at(&dir), PowerProfile::Battery);

    let pd = dir.join("ucsi-source-psy-0");
    std::fs::create_dir(&pd).unwrap();
    std::fs::write(pd.join("type"), "USB_PD\n").unwrap();
    std::fs::write(pd.join("online"), "1\n").unwrap();
    assert_eq!(detect_linux_power_profile_at(&dir), PowerProfile::AcPower);
    let _ = std::fs::remove_dir_all(&dir);

    // 2. Live Linux /proc/net listening-port discovery (ignores ESTABLISHED/ephemeral ports!)
    let pnet = std::env::temp_dir().join(format!("hearth-wall-pnet-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&pnet);
    std::fs::create_dir_all(&pnet).unwrap();
    std::fs::write(
        pnet.join("tcp"),
        concat!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n",
            "   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n",
            "   1: 0AC8000A:C350 C000025B:01BB 01 00000000:00000000 00:00000000 00000000  1000\n",
        ),
    )
    .unwrap();
    std::fs::write(
        pnet.join("tcp6"),
        concat!(
            "  sl  local_address                         remote_address                        st\n",
            "   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A\n",
        ),
    )
    .unwrap();
    std::fs::write(
        pnet.join("udp"),
        concat!(
            "  sl  local_address rem_address   st\n",
            "   0: 00000000:CA6C 00000000:0000 07\n",
            "   1: 0AC8000A:9C40 C6336435:0035 01\n",
        ),
    )
    .unwrap();
    let (tcp_open, udp_open) = discover_linux_open_ports_at(&pnet);
    assert!(tcp_open.contains(&443) && tcp_open.contains(&22));
    assert!(!tcp_open.contains(&50_000), "ESTABLISHED ephemeral port must NOT be open");
    assert!(udp_open.contains(&51_820) && !udp_open.contains(&40_000));
    let _ = std::fs::remove_dir_all(&pnet);

    // 3. Live WallSample ingress adapter does NOT mark closed ports open; only real open ports enter Tier-C
    let mut sentinel =
        InboundSentinel::new(InboundMode::Adaptive, PowerProfile::Battery, boot_sip_key(42));
    sentinel.set_open_ports(tcp_open, udp_open);
    let sample = WallSample {
        ts: 10 * SECOND,
        start: 3,
        cgroup: 4,
        cookie: 77,
        lineage: 99,
        ino: 5,
        dev: 7,
        generation: 0,
        uid: 1000,
        pid: 88,
        taint_flags: 0,
        zone_id: 0,
        remote: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 91)),
        local: IpAddr::V4(Ipv4Addr::new(10, 200, 0, 10)),
        port: 55_555,
        local_port: 443,
        protocol: 6,
        ingress: true,
        tcp_flags: PSH | ACK,
        seq: 1,
        payload_len: 55,
        payload: b"GET /.env?token=HEARTH_NET_CANARY HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
    };
    let dec = inspect_wall_sample(&mut sentinel, &sample).expect("CVE WallSample must trigger");
    assert_eq!(dec.rule, "wall.service_cve_probe");
    assert_eq!(dec.level, Level::Sever);
    assert!(!dec.rule.contains("HEARTH_NET_CANARY"));
    assert_eq!(sentinel.stats().service_guard_drops, 1);

    // 4. Unsolicited XdpSample adapter detects closed-port slow scans, Mirage SYN-ACK, and Mirage ACK->quarantine
    let mut xdp_s = InboundSentinel::new(InboundMode::Adaptive, PowerProfile::Battery, TEST_KEY);
    xdp_s.set_open_ports([443], []);
    let scanner = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88));
    let mut mirage_reply = None;
    for (idx, port) in [23u16, 445, 2375, 3389].iter().enumerate() {
        let ev = hearth_abi::XdpSample {
            ts: (1_000 + (idx as u64) * 600) * SECOND,
            remote: scanner,
            local: host_v4(),
            ifindex: 2,
            tcp_seq: 1000 + idx as u32,
            tcp_ack: 0,
            payload_len: 0,
            src_port: 51_000 + idx as u16,
            dst_port: *port,
            wire_len: 60,
            xdp_flags: 0,
            protocol: 6,
            tcp_flags: SYN,
            ipv6_ext_headers: 0,
            payload: Vec::new(),
        };
        let v = inspect_xdp_sample(&mut xdp_s, &ev);
        assert!(!xdp_s.is_open_port(6, *port), "closed probed port must stay closed");
        if v.action == InboundAction::MirageSynAck {
            mirage_reply = v.mirage;
        }
    }
    let reply = mirage_reply.expect("closed-port slow XDP scan must arm Mirage SYN-ACK");
    assert!(xdp_s.stats().slow_apt_detections >= 1);

    // Cross-language SipHash-2-4 parity fixture against C wall_xdp.bpf.c (epoch = 1200s / 60s = 20)
    let c_v4_isn = xdp_s.mirage.compute_isn(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
        host_v4(),
        51_234,
        2375,
        20,
        0,
    );
    let c_v6_isn = xdp_s.mirage.compute_isn(
        IpAddr::V6("2001:db8::77".parse::<Ipv6Addr>().unwrap()),
        host_v6(),
        52_000,
        6379,
        20,
        0,
    );
    assert_eq!(c_v4_isn, 0xa0ee_02ea, "Rust <-> C wall_xdp.bpf.c IPv4 SipHash-2-4 ISN parity");
    assert_eq!(c_v6_isn, 0xa064_2b1d, "Rust <-> C wall_xdp.bpf.c IPv6 SipHash-2-4 ISN parity");

    // Kernel XDP_TX receipt does not double-trigger or re-arm.
    let tx_receipt = hearth_abi::XdpSample {
        ts: 2_801 * SECOND,
        remote: scanner,
        local: host_v4(),
        ifindex: 2,
        tcp_seq: 1003,
        tcp_ack: 0,
        payload_len: 0,
        src_port: 51_003,
        dst_port: 3389,
        wire_len: 54,
        xdp_flags: hearth_abi::XDP_MIRAGE_TX,
        protocol: 6,
        tcp_flags: SYN,
        ipv6_ext_headers: 0,
        payload: Vec::new(),
    };
    assert_eq!(inspect_xdp_sample(&mut xdp_s, &tx_receipt).action, InboundAction::Pass);

    // Real non-spoofed attacker completes Mirage handshake with ACK + exploit payload -> verified + 24h quarantine!
    let ack_ev = hearth_abi::XdpSample {
        ts: 2_802 * SECOND,
        remote: scanner,
        local: host_v4(),
        ifindex: 2,
        tcp_seq: 1004,
        tcp_ack: reply.isn.wrapping_add(1),
        payload_len: 16,
        src_port: 51_003,
        dst_port: 3389,
        wire_len: 70,
        xdp_flags: hearth_abi::XDP_MIRAGE_VERIFIED,
        protocol: 6,
        tcp_flags: PSH | ACK,
        ipv6_ext_headers: 0,
        payload: b"EXPLOIT_PAYLOAD!".to_vec(),
    };
    let verified = inspect_xdp_sample(&mut xdp_s, &ack_ev);
    assert!(verified.mirage_verified);
    assert_eq!(verified.rule, "wall.mirage_exploit_capture");
    assert!(xdp_s.is_quarantined(scanner));
    assert_eq!(verified.quarantine_ttl(), Some(MIRAGE_QUARANTINE_TTL));
}

#[test]
fn service_guard_rules_match_every_finding_and_quarantine_ttl() {
    use super::service_guard::ServiceFinding;
    assert_eq!(SERVICE_GUARD_RULES.len(), ServiceFinding::ALL.len());
    for finding in ServiceFinding::ALL {
        let rule = finding.rule();
        assert!(
            SERVICE_GUARD_RULES.contains(&rule),
            "missing ServiceFinding rule {rule} from SERVICE_GUARD_RULES"
        );
        assert!(is_service_guard_rule(rule));
        let drop_verdict = InboundVerdict {
            action: InboundAction::Drop,
            level: Level::Sever,
            rule,
            score: finding.score(),
            mirage: None,
            mirage_verified: false,
            fastpath_bypassed: false,
            userspace_notified: true,
            tarpit_delay_factor: 1,
        };
        assert!(drop_verdict.is_service_guard());
        assert_eq!(
            drop_verdict.quarantine_ttl(),
            Some(SERVICE_GUARD_QUARANTINE_TTL),
            "ServiceFinding rule {rule} must request 600s kernel XDP quarantine"
        );

        let shadow_verdict = InboundVerdict {
            action: InboundAction::Observe,
            level: Level::Observe,
            ..drop_verdict
        };
        assert_eq!(shadow_verdict.quarantine_ttl(), None);
    }
    assert!(!is_service_guard_rule("wall.service_slowloris_dos"));
    assert!(!is_service_guard_rule("wall.service_preauth_flood"));
    assert!(!is_service_guard_rule("wall.service_proto_confusion"));
}

#[test]
fn rc02_mirage_synack_uses_persona_init_window() {
    let eng = super::mirage::MirageEngine::new(
        super::siphash::SipKey::new(0x1111_2222_3333_4444, 0x5555_6666_7777_8888),
        PowerProfile::AcPower,
    );
    let dst = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    for p in 0..16u8 {
        let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10 + p));
        let reply = eng
            .build_synack(src, dst, 40000 + u16::from(p), 443, 74, 120 * SECOND)
            .unwrap();
        assert_eq!(reply.window, reply.persona.init_window);
        assert_ne!(reply.window, 16);
    }
}
