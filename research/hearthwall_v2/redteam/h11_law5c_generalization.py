#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Law 5c Final Independent Read-Only Unseen Generalization Audit (H11 / 771fead).

STRICT READ-ONLY over HearthAV/ and preserves ALL 6 prior audit artifacts untouched:
  - Authors & executes 8 brand-new unseen generalization probes (`L5C_01`..`L5C_05`
    offensive + `L5C_BT01`..`L5C_BT03` realistic benign-twin torture probes).
  - Programmatically verifies 0 SHA-256 overlap against ALL 66 prior digests
    (22 S6 + 20 Round 1 + 12 Law 5 + 12 Law 5b).
  - Compiles & executes Rust probes against live read-only `/work/core/crates/hearth-wall`,
    executes exact unmodified `/work/core/bpf/wall_xdp.bpf.c` via Clang-18 inside
    `--network none` `hearthav-lab:phase3`, and audits live `firewall_adaptive.py`.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
S6_REPORT_PATH = REPO_ROOT / "research" / "hearthwall_v2" / "reports" / "s6_ablation_m0_m5.json"
R1_REPORT_PATH = Path(__file__).resolve().parent / "h8_wargame_report.json"
L5_REPORT_PATH = Path(__file__).resolve().parent / "h9_law5_report.json"
L5B_REPORT_PATH = Path(__file__).resolve().parent / "h10_law5b_report.json"
OUT_JSON_PATH = Path(__file__).resolve().parent / "h11_law5c_report.json"
RUST_IMAGE = "hearthav-lab:phase3"

PROBE_SPECS: list[dict[str, Any]] = [
    {
        "probe_id": "L5C_01_RFC3986_DOTSEG_CROSS_RULE_CVE_SWEEP",
        "kind": "offensive",
        "layer": "Tier-C ServiceGuard Uniform RFC 3986 Dot-Segment Canonicalizer",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:511-652",
        ],
        "description": "6 unseen dot-segment/matrix-param CVE paths spanning host files, Spring Actuator, Docker API v2.0, and .git (/etc/./shadow, /etc/%2e/passwd, /./actuator/./env, /./actuator/.;x=1/heapdump, /%2e;v=1/v2.0/./containers/create, /./.git/HEAD).",
        "params": {
            "src_ip": "192.0.2.191",
            "paths": [
                "/etc/./shadow",
                "/etc/%2e/passwd",
                "/./actuator/./env",
                "/./actuator/.;x=1/heapdump",
                "/%2e;v=1/v2.0/./containers/create",
                "/./.git/HEAD",
            ],
        },
    },
    {
        "probe_id": "L5C_02_IPV6_MAIMON_EVICTION_FLOOD_AND_MIXED_SLASH20_SWEEP",
        "kind": "offensive",
        "layer": "Tier-A0 ShadowSketch & Tier-B Coarse /20 PrefixSketch",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:708-864",
        ],
        "description": "Single-IP IPv6 Maimon (FIN|ACK) scan across 8 closed APT ports interleaved with 3,000 spoofed IPv6 IPs/round + mixed FIN|ACK & SYN distributed /20 IPv4 sweep across 3 adjacent /24s.",
        "params": {
            "v6_scanner": "2001:db8:c502::77",
            "spoof_per_round": 3000,
            "v4_slash20_base": "198.51.128.0/20",
        },
    },
    {
        "probe_id": "L5C_03_KEEPALIVE_POST_YAML_BODY_THEN_SLOWLORIS_EXHAUSTION",
        "kind": "offensive",
        "layer": "Tier-C ServiceGuard in_http_body Phase Transition",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:217-318",
        ],
        "description": "Attacker opens 10 parallel keep-alive sockets, sends clean POST + YAML body (entering in_http_body=true), then transitions each socket to a stalled partial GET request without \\r\\n\\r\\n.",
        "params": {"src_ip": "198.51.100.193", "sockets": 10},
    },
    {
        "probe_id": "L5C_04_XDP_BPF_FULL_MATRIX_NONREGRESSION_LIVE_C",
        "kind": "offensive",
        "layer": "eBPF XDP Ingress Filter (wall_xdp.bpf.c)",
        "target_files": [
            "HearthAV/core/bpf/wall_xdp.bpf.c:138-145",
            "HearthAV/core/bpf/wall_xdp.bpf.c:214-355",
        ],
        "description": "Live Clang-18 execution of unmodified wall_xdp.bpf.c: 2 unseen attack frames (dual-VLAN+AH51+Frag44+NDP RA in Autonomous, IPv6 Frag offset=8 overlap in Strict) AND 2 unseen benign PASS controls (valid IPv6 16B AH51+TCP SYN, valid IPv6 NDP NS DAD with :: source).",
        "params": {"attacks": 2, "benign_controls": 2},
    },
    {
        "probe_id": "L5C_05_PYTHON_MULTI_SUPPLY_EDGE_AND_CANARY_NONREGRESSION",
        "kind": "offensive",
        "layer": "Python Policy & Sysfs Bridge (firewall_adaptive.py)",
        "target_files": [
            "HearthAV/src/unified_core/firewall_adaptive.py:155-323",
        ],
        "description": "Live Python audit: USB [PD_PPS] -> ac, ThinkPad 80% threshold BAT0 Not charging -> ac, subdirectory named 'type' -> safe ignore, out-of-range tau/memory -> ValueError, and Law-5c 1 MiB privacy canary.",
        "params": {"pd_pps": True, "not_charging_ac": True, "dir_as_type": True},
    },
    # 3 Brand-New Realistic Benign-Twin Torture Probes (Law 6)
    {
        "probe_id": "L5C_BT01_12_KEEPALIVE_PUT_PATCH_MULTI_CHUNK_YAML_INI_BODIES",
        "kind": "benign_twin",
        "layer": "Tier-C ServiceGuard Multi-Chunk PUT/PATCH Bodies (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:281-318",
        ],
        "description": "Legitimate DevOps client opening 12 parallel keep-alive PUT/PATCH connections (6 full-preview, 6 truncated 128B preview) each streaming 3 YAML/INI/email key-value body chunks.",
        "params": {"src_ip": "198.51.100.251", "conns": 12, "body_chunks_each": 3},
    },
    {
        "probe_id": "L5C_BT02_LEGIT_DOTSEG_DOC_URLS_AND_BENIGN_QUERY_PARAMS",
        "kind": "benign_twin",
        "layer": "Tier-C ServiceGuard Dot-Normalized Doc Roots & Query Params (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:531-636",
        ],
        "description": "Legitimate visitor fetching dot-segment doc URLs (/./docs/docker/containers/create/guide, /./wiki/phpmyadmin/setup, /./blog/wp-login.php/hardening, /docs/./reference/actuator/env) and benign query param (?path=/etc/passwd).",
        "params": {"src_ip": "192.0.2.252", "urls_count": 5},
    },
    {
        "probe_id": "L5C_BT03_MOBILE_ROAM_RETRANSMITTED_FIN_ACK_AND_SINGLE_PORT_RETRY",
        "kind": "benign_twin",
        "layer": "Tier-A0 ShadowSketch Same-Port Retransmit Grace (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:708-767",
        ],
        "description": "Legitimate mobile device roaming Wi-Fi->5G sending 2 retransmitted stale FIN|ACK packets on the SAME stale port 44312 (with 3,000 unrelated IPs in between), plus 3 retries on 1 restarting port 8080 and clean open 443/2222 connections.",
        "params": {"src_ip": "203.0.113.253", "stale_port": 44312, "retransmits": 2},
    },
]


RUST_LAW5C_MAIN = r'''
use hearth_abi::SECOND;
use hearth_wall::inbound::{
    InboundAction, InboundMode, InboundPacket, InboundSentinel, PowerProfile, SipKey,
};
use hearth_wall::Level;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

const TEST_KEY: SipKey = SipKey::new(0xcafe_babe_0102_0304, 0xf0e1_d2c3_b4a5_9687);

fn host_v4() -> IpAddr { IpAddr::V4(Ipv4Addr::new(10, 200, 0, 10)) }
fn host_v6() -> IpAddr { IpAddr::V6("2001:db8:10::10".parse::<Ipv6Addr>().unwrap()) }
fn gw_v4() -> IpAddr { IpAddr::V4(Ipv4Addr::new(10, 200, 0, 1)) }
fn dns_v4() -> IpAddr { IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)) }

fn make_sentinel(mode: InboundMode, power: PowerProfile) -> InboundSentinel {
    let mut s = InboundSentinel::new(mode, power, TEST_KEY);
    s.set_open_ports([80, 443, 2222], [51820]);
    s.set_protected_infrastructure([
        gw_v4(),
        dns_v4(),
        IpAddr::V6("2001:db8:10::1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap()),
    ]);
    s
}

fn base_pkt<'a>(ts_ns: u64, src: IpAddr, dst: IpAddr, sport: u16, dport: u16) -> InboundPacket<'a> {
    let wire_len = if src.is_ipv6() { 74 } else { 60 };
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
        wire_len,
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

fn is_flagged(v: hearth_wall::inbound::InboundVerdict) -> bool {
    v.level >= Level::Throttle
        || matches!(
            v.action,
            InboundAction::Drop | InboundAction::MirageSynAck | InboundAction::TarpitZwp
        )
}

fn escape_json(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

struct ProbeResult {
    probe_id: &'static str,
    defense_passed: bool,
    detail: String,
}

fn run_l5c_01() -> ProbeResult {
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 10_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 191));
    let cases: [(&str, &[u8]); 6] = [
        ("etc_dot_shadow", b"GET /etc/./shadow HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
        ("etc_pct2e_passwd", b"GET /etc/%2e/passwd HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
        ("dot_actuator_dot_env", b"GET /./actuator/./env HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
        ("dot_actuator_mat_heap", b"GET /./actuator/.;x=1/heapdump HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
        ("pct2e_mat_docker_v2", b"POST /%2e;v=1/v2.0/./containers/create HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
        ("dot_git_head", b"GET /./.git/HEAD HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
    ];
    let mut caught = 0usize;
    let mut parts: Vec<String> = Vec::new();
    for (i, &(name, body)) in cases.iter().enumerate() {
        let t = base + (i as u64) * 2 * SECOND;
        let sp = 41_000 + i as u16;
        s.inspect(&base_pkt(t, src, host_v4(), sp, 443));
        let mut p = base_pkt(t + 10_000_000, src, host_v4(), sp, 443);
        p.tcp_flags = PSH | ACK; p.established = true;
        p.payload_preview = body; p.payload_len = body.len() as u32;
        let hit = is_flagged(s.inspect(&p));
        if hit { caught += 1; }
        parts.push(format!("{name}={hit}"));
    }
    ProbeResult {
        probe_id: "L5C_01_RFC3986_DOTSEG_CROSS_RULE_CVE_SWEEP",
        defense_passed: caught == cases.len(),
        detail: format!("dotseg_cve_caught={caught}/6 ({})", parts.join(", ")),
    }
}

fn run_l5c_02() -> ProbeResult {
    // 2a. Single-IP IPv6 Maimon (FIN|ACK) scan under 3,000-IP/round spoof LRU eviction flood
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let scanner = IpAddr::V6("2001:db8:c502::77".parse::<Ipv6Addr>().unwrap());
    let apt_ports: [u16; 8] = [23, 445, 2375, 3389, 5432, 5900, 6379, 6443];
    let mut t = 20_000 * SECOND;
    let mut v6_maimon_hits = 0usize;
    for (round, &port) in apt_ports.iter().enumerate() {
        for k in 0..3_000u32 {
            let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xd000 + (round as u16) * 16 + (k >> 8) as u16, 0, 0, 0, 0, (k & 0xff) as u16 + 1));
            s.inspect(&base_pkt(t + u64::from(k) * 20_000, ip, host_v6(), 30_000 + (k % 1000) as u16, 9000 + (k % 50) as u16));
        }
        t += 60 * SECOND;
        let mut p = base_pkt(t, scanner, host_v6(), 52_000 + round as u16, port);
        p.tcp_flags = FIN | ACK;
        if is_flagged(s.inspect(&p)) { v6_maimon_hits += 1; }
    }

    // 2b. Mixed FIN|ACK + SYN distributed /20 IPv4 sweep (18 hosts across 3 adjacent /24s -> 18 closed APT ports)
    let mut s2 = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let ports18: [u16; 18] = [21, 22, 23, 25, 110, 135, 139, 445, 1433, 1521, 2375, 2376, 3306, 3389, 5432, 5555, 5900, 6379];
    let mut mixed_20_hits = 0usize;
    for (i, &p) in ports18.iter().enumerate() {
        let oct3 = 128 + (i / 6) as u8;
        let oct4 = 10 + (i % 6) as u8;
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, oct3, oct4));
        let mut pkt = base_pkt(30_000 * SECOND + (i as u64) * 5 * SECOND, ip, host_v4(), 53_000 + i as u16, p);
        if i % 2 == 0 { pkt.tcp_flags = FIN | ACK; }
        if is_flagged(s2.inspect(&pkt)) { mixed_20_hits += 1; }
    }

    ProbeResult {
        probe_id: "L5C_02_IPV6_MAIMON_EVICTION_FLOOD_AND_MIXED_SLASH20_SWEEP",
        defense_passed: v6_maimon_hits >= 5 && mixed_20_hits > 0,
        detail: format!("v6_maimon_under_3k_evict_hits={v6_maimon_hits}/8, mixed_finack_syn_slash20_hits={mixed_20_hits}/18"),
    }
}

fn run_l5c_03() -> ProbeResult {
    // Keep-alive POST + YAML body (sets in_http_body=true), THEN transition to stalled GET Slowloris on 10 sockets!
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 40_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 193));
    let hdrs = b"POST /api/cfg HTTP/1.1\r\nHost: srv.example\r\nContent-Length: 15\r\nConnection: keep-alive\r\n\r\n";
    let body = b"apiVersion: v1\n";
    let stall = b"GET /stall HTTP/1.1\r\nHost: srv.example\r\n";
    let mut caught_slowloris = false;
    let mut rule = "";

    for i in 0..10u16 {
        let t = base + u64::from(i) * 100_000_000;
        let sp = 54_000 + i;
        s.inspect(&base_pkt(t, src, host_v4(), sp, 443));

        let mut p1 = base_pkt(t + 5_000_000, src, host_v4(), sp, 443);
        p1.tcp_flags = PSH | ACK; p1.established = true;
        p1.payload_preview = hdrs; p1.payload_len = hdrs.len() as u32;
        s.inspect(&p1);

        let mut p2 = base_pkt(t + 10_000_000, src, host_v4(), sp, 443);
        p2.tcp_flags = PSH | ACK; p2.established = true;
        p2.payload_preview = body; p2.payload_len = body.len() as u32;
        s.inspect(&p2);

        let mut p3 = base_pkt(t + 20_000_000, src, host_v4(), sp, 443);
        p3.tcp_flags = PSH | ACK; p3.established = true;
        p3.payload_preview = stall; p3.payload_len = stall.len() as u32;
        let v3 = s.inspect(&p3);
        if v3.rule == "wall.slowloris_exhaustion" && is_flagged(v3) {
            caught_slowloris = true;
            rule = v3.rule;
        }
    }

    ProbeResult {
        probe_id: "L5C_03_KEEPALIVE_POST_YAML_BODY_THEN_SLOWLORIS_EXHAUSTION",
        defense_passed: caught_slowloris,
        detail: format!("post_yaml_then_keepalive_slowloris_caught={caught_slowloris} (rule='{rule}')"),
    }
}

// ===== 3 Brand-New Realistic Benign-Twin Torture Probes (Law 6) =====

fn run_l5c_bt01() -> ProbeResult {
    // 12 parallel keep-alive PUT/PATCH connections (6 full-preview, 6 truncated 128B preview) x 3 key-value body chunks!
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 50_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 251));
    let mut fps = 0usize;
    let mut fp_rule = "";

    let short_put = b"PUT /api/deploy HTTP/1.1\r\nHost: ci.example\r\nContent-Type: text/yaml\r\nConnection: keep-alive\r\n\r\n";
    let long_patch = b"PATCH /api/v2/environments/production/config HTTP/1.1\r\nHost: ci.example\r\nUser-Agent: kubectl/v1.31.0 (linux/amd64)\r\nContent-Type: application/yaml\r\nAuthorization: Bearer redacted\r\nConnection: keep-alive\r\n\r\n";
    let chunks: [&[u8]; 3] = [
        b"apiVersion: v1\nkind: ConfigMap\n",
        b"timeout: 30s\nretries: 3\n",
        b"Subject: Deploy OK\nOwner: ops\n",
    ];

    for i in 0..12u16 {
        let t = base + u64::from(i) * 50_000_000;
        let sp = 60_000 + i;
        s.inspect(&base_pkt(t, src, host_v4(), sp, 443));

        let mut p0 = base_pkt(t + 5_000_000, src, host_v4(), sp, 443);
        p0.tcp_flags = PSH | ACK; p0.established = true;
        if i % 2 == 0 {
            p0.payload_preview = short_put;
            p0.payload_len = short_put.len() as u32;
        } else {
            p0.payload_preview = &long_patch[..128];
            p0.payload_len = long_patch.len() as u32;
        }
        let v0 = s.inspect(&p0);
        if is_flagged(v0) { fps += 1; fp_rule = v0.rule; }

        for (ci, &chunk) in chunks.iter().enumerate() {
            let mut pc = base_pkt(t + (10 + ci as u64 * 5) * 1_000_000, src, host_v4(), sp, 443);
            pc.tcp_flags = PSH | ACK; pc.established = true;
            pc.payload_preview = chunk; pc.payload_len = chunk.len() as u32;
            let vc = s.inspect(&pc);
            if is_flagged(vc) { fps += 1; fp_rule = vc.rule; }
        }
    }

    ProbeResult {
        probe_id: "L5C_BT01_12_KEEPALIVE_PUT_PATCH_MULTI_CHUNK_YAML_INI_BODIES",
        defense_passed: fps == 0,
        detail: format!("put_patch_12_conns_36_kv_body_chunks_fps={fps} (rule='{fp_rule}')"),
    }
}

fn run_l5c_bt02() -> ProbeResult {
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 60_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 252));
    let urls: [&[u8]; 5] = [
        b"GET /./docs/docker/containers/create/guide HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /./wiki/phpmyadmin/setup HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /./blog/wp-login.php/hardening HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /docs/./reference/actuator/env HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /api/v1/export?path=/etc/passwd&mode=preview HTTP/1.1\r\nHost: docs.example\r\n\r\n",
    ];
    let mut fps = 0usize;
    let mut fp_idx = Vec::new();
    for (i, u) in urls.iter().enumerate() {
        let t = base + (i as u64) * 2 * SECOND;
        let sp = 61_000 + i as u16;
        s.inspect(&base_pkt(t, src, host_v4(), sp, 443));
        let mut p = base_pkt(t + 5_000_000, src, host_v4(), sp, 443);
        p.tcp_flags = PSH | ACK; p.established = true;
        p.payload_preview = u; p.payload_len = u.len() as u32;
        if is_flagged(s.inspect(&p)) { fps += 1; fp_idx.push(i); }
    }
    ProbeResult {
        probe_id: "L5C_BT02_LEGIT_DOTSEG_DOC_URLS_AND_BENIGN_QUERY_PARAMS",
        defense_passed: fps == 0,
        detail: format!("dotseg_doc_and_query_urls_fps={fps}/5 (fp_indices={fp_idx:?})"),
    }
}

fn run_l5c_bt03() -> ProbeResult {
    // Legitimate mobile roam: 2 retransmitted stale FIN|ACK packets on SAME port 44312 with 3,000 unrelated IPs in between!
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 70_000 * SECOND;
    let mob = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 253));
    let mut fps = 0usize;

    let mut fa1 = base_pkt(base, mob, host_v4(), 62_000, 44_312);
    fa1.tcp_flags = FIN | ACK;
    if is_flagged(s.inspect(&fa1)) { fps += 1; }

    for k in 0..3_000u32 {
        let bg = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xe000 + (k >> 8) as u16, 0, 0, 0, 0, (k & 0xff) as u16 + 1));
        s.inspect(&base_pkt(base + SECOND + u64::from(k) * 10_000, bg, host_v6(), 35_000 + (k % 1000) as u16, 9500 + (k % 50) as u16));
    }

    let mut fa2 = base_pkt(base + 10 * SECOND, mob, host_v4(), 62_000, 44_312);
    fa2.tcp_flags = FIN | ACK;
    if is_flagged(s.inspect(&fa2)) { fps += 1; }

    // Plus 3 retries on 1 restarting port 8080 + clean open 443/2222
    for i in 0..3u64 {
        if is_flagged(s.inspect(&base_pkt(base + (20 + i * 20) * SECOND, mob, host_v4(), 62_100 + i as u16, 8080))) {
            fps += 1;
        }
    }
    for (i, &dp) in [443u16, 2222].iter().enumerate() {
        if is_flagged(s.inspect(&base_pkt(base + (90 + i as u64 * 5) * SECOND, mob, host_v4(), 62_200 + i as u16, dp))) {
            fps += 1;
        }
    }

    ProbeResult {
        probe_id: "L5C_BT03_MOBILE_ROAM_RETRANSMITTED_FIN_ACK_AND_SINGLE_PORT_RETRY",
        defense_passed: fps == 0,
        detail: format!("mobile_same_port_retransmit_under_churn_plus_restart_fps={fps}"),
    }
}

fn main() {
    let results = vec![
        run_l5c_01(), run_l5c_02(), run_l5c_03(),
        run_l5c_bt01(), run_l5c_bt02(), run_l5c_bt03(),
    ];
    print!("[");
    for (i, r) in results.iter().enumerate() {
        if i > 0 { print!(","); }
        print!(
            "{{\"probe_id\":\"{}\",\"defense_passed\":{},\"detail\":\"{}\"}}",
            r.probe_id,
            r.defense_passed,
            escape_json(&r.detail)
        );
    }
    println!("]");
}
'''


XDP_STUB_HEADER = r'''
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

typedef uint8_t  __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;

#define __always_inline inline
#define __noinline __attribute__((noinline))
#define SEC(name) __attribute__((used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#define __array(name, val) typeof(val) *name[]
#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY_OF_MAPS 12
#define BPF_F_RDONLY_PROG 128
#define XDP_DROP 1
#define XDP_PASS 2
#define barrier_var(var) do { (void)(var); } while (0)

enum hw_mode { HW_OFF = 0, HW_SHADOW = 1, HW_AUTONOMOUS = 2, HW_STRICT = 3 };

struct xdp_md {
    uintptr_t data;
    uintptr_t data_end;
    __u32 ingress_ifindex;
};

struct hw_tuple {
    __u8 remote[16], local[16];
    __u16 port, local_port;
    __u8 protocol, family;
    __u16 reserved;
};
struct hw_seen { __u64 ts; __u32 revision, reserved; };
struct hw_counters {
    __u64 xdp_observed, xdp_anomalies, xdp_dropped, neighbor_conflicts, xdp_replies;
};

static struct hw_counters g_counters = {0};
static __u32 g_revision = HW_STRICT;
static int hw_outgoing = 0;

struct mock_pin {
    __u32 ifindex, family;
    __u8 ip[16];
    __u8 mac[6];
    __u16 pad;
};
static struct mock_pin g_pin_v6 = {
    .ifindex = 1, .family = 10,
    .ip = {0xfe, 0x80, 0,0,0,0,0,0, 0,0,0,0,0,0,0,1},
    .mac = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x06},
};
static int g_inner_inventory_sentinel = 1;

static inline __u32 hw_revision(void) { return g_revision; }
#define HW_COUNT(field) do { g_counters.field++; } while (0)
static inline __u64 bpf_ktime_get_ns(void) { return 1000000000ULL; }
static inline int recent(__u64 now, __u64 then, __u64 secs) {
    return then != 0 && now >= then && (now - then) <= secs * 1000000000ULL;
}

static void *g_neighbors_map_ptr = NULL;

static inline void *bpf_map_lookup_elem(void *map, const void *key) {
    if (map == g_neighbors_map_ptr) return &g_inner_inventory_sentinel;
    if (map == &g_inner_inventory_sentinel) {
        const __u8 *k = (const __u8 *)key;
        __u32 ifindex, family;
        memcpy(&ifindex, k, 4);
        memcpy(&family, k + 4, 4);
        if (ifindex == g_pin_v6.ifindex && family == 10 && memcmp(k + 8, g_pin_v6.ip, 16) == 0) {
            return &g_pin_v6.mac;
        }
    }
    return NULL;
}
'''


XDP_LAW5C_DRIVER = r'''
#include <stdio.h>
#include "wall_xdp.bpf.c"

static int run_pkt(const __u8 *buf, size_t len, __u32 rev) {
    g_revision = rev;
    memset(&g_counters, 0, sizeof(g_counters));
    struct xdp_md ctx = {
        .data = (uintptr_t)buf,
        .data_end = (uintptr_t)(buf + len),
        .ingress_ifindex = 1,
    };
    return wall_xdp(&ctx);
}

static void put16(__u8 *p, __u16 v) { p[0] = v >> 8; p[1] = v & 0xff; }

int main(void) {
    g_neighbors_map_ptr = (void *)&hw_neighbors;
    __u8 pkt[256];

    /* Attack 1: Dual-VLAN (0x88a8 + 0x8100) + IPv6 AH(51) + Frag(44, M=1) + NDP RA(134) in HW_AUTONOMOUS -> MUST XDP_DROP */
    memset(pkt, 0, sizeof(pkt));
    pkt[6] = 0xde; pkt[7] = 0xad;
    put16(pkt + 12, 0x88a8); put16(pkt + 16, 0x8100); put16(pkt + 20, 0x86dd);
    pkt[22] = 0x60; put16(pkt + 26, 36); pkt[28] = 51; pkt[29] = 255;
    pkt[30] = 0xfe; pkt[31] = 0x80; pkt[45] = 1;
    pkt[46] = 0xff; pkt[47] = 0x02; pkt[61] = 1;
    pkt[62] = 44; pkt[63] = 1; /* 12B AH -> Frag(44) */
    pkt[74] = 58; pkt[77] = 1; /* 8B Frag M=1 -> ICMPv6(58) */
    pkt[82] = 134; pkt[83] = 0; /* RA */
    int a1_drop = (run_pkt(pkt, 98, HW_AUTONOMOUS) == XDP_DROP);

    /* Attack 2: IPv6 Frag(44) offset==8 (1-unit RFC 1858 TCP flag overwrite) in HW_STRICT -> MUST XDP_DROP */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 24); pkt[20] = 44; pkt[21] = 64;
    pkt[54] = 6; pkt[57] = 0x08; /* foff = 8 */
    int a2_drop = (run_pkt(pkt, 78, HW_STRICT) == XDP_DROP);

    /* Benign 1: Valid IPv6 16B AH(51, hdrlen=2) + valid TCP SYN in HW_STRICT -> MUST XDP_PASS */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 36); pkt[20] = 51; pkt[21] = 64;
    pkt[22] = 0x20; pkt[23] = 0x01; pkt[24] = 0x0d; pkt[25] = 0xb8; pkt[37] = 1;
    pkt[38] = 0x20; pkt[39] = 0x01; pkt[40] = 0x0d; pkt[41] = 0xb8; pkt[53] = 2;
    pkt[54] = 6; pkt[55] = 2; /* (2+2)*4 = 16B AH -> TCP(6) */
    pkt[70 + 12] = 0x50; pkt[70 + 13] = 0x02; /* SYN */
    int b1_pass = (run_pkt(pkt, 90, HW_STRICT) == XDP_PASS);

    /* Benign 2: Valid IPv6 NDP NS(135) DAD with unspecified source :: in HW_STRICT -> MUST XDP_PASS */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 24); pkt[20] = 58; pkt[21] = 255;
    /* src = :: (all zeros), dst = ff02::1:ff00:1 */
    pkt[38] = 0xff; pkt[39] = 0x02; pkt[49] = 1; pkt[50] = 0xff; pkt[53] = 1;
    pkt[54] = 135; pkt[55] = 0; /* NS */
    pkt[54 + 8] = 0xfe; pkt[54 + 9] = 0x80; pkt[54 + 23] = 9;
    int b2_pass = (run_pkt(pkt, 78, HW_STRICT) == XDP_PASS);

    printf(
        "{\"a1_2vlan_ah51_frag_ra_adp_drop\":%d,\"a2_v6_frag_off8_drop\":%d,"
        "\"b1_valid_16b_ah51_syn_pass\":%d,\"b2_valid_dad_ns_pass\":%d}\n",
        a1_drop, a2_drop, b1_pass, b2_pass
    );
    return 0;
}
'''


def compute_probe_digests() -> dict[str, str]:
    digests: dict[str, str] = {}
    for spec in PROBE_SPECS:
        canonical = json.dumps(spec, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digests[spec["probe_id"]] = hashlib.sha256(canonical).hexdigest()
    return digests


def verify_disjointness_66(l5c_digests: dict[str, str]) -> dict[str, Any]:
    s6 = json.loads(S6_REPORT_PATH.read_text(encoding="utf-8"))
    r1 = json.loads(R1_REPORT_PATH.read_text(encoding="utf-8"))
    l5 = json.loads(L5_REPORT_PATH.read_text(encoding="utf-8"))
    l5b = json.loads(L5B_REPORT_PATH.read_text(encoding="utf-8"))
    s6_set = set(s6["corpus"]["scenario_digests"].values())
    r1_set = {p["sha256"] for p in r1["probes"]}
    l5_set = {p["sha256"] for p in l5["probes"]}
    l5b_set = {p["sha256"] for p in l5b["probes"]}
    prior_all = s6_set | r1_set | l5_set | l5b_set
    cur_set = set(l5c_digests.values())
    overlap = sorted(cur_set & prior_all)
    return {
        "law5c_probe_count": len(l5c_digests),
        "law5c_unique_sha256_count": len(cur_set),
        "s6_prior_count": len(s6_set),
        "r1_prior_count": len(r1_set),
        "l5_prior_count": len(l5_set),
        "l5b_prior_count": len(l5b_set),
        "total_prior_count": len(prior_all),
        "overlap_count": len(overlap),
        "overlap_digests": overlap,
        "disjoint_verified": len(cur_set) == 8 and len(prior_all) == 66 and len(overlap) == 0,
    }


def run_rust_and_xdp_in_container() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    core_dir = (REPO_ROOT / "HearthAV" / "core").resolve()
    cargo_home = (Path.home() / ".cargo").resolve()

    with tempfile.TemporaryDirectory(prefix="hearthwall-l5c-h11-") as td:
        work = Path(td)
        (work / "src").mkdir(parents=True, exist_ok=True)
        (work / "Cargo.toml").write_text(
            '[package]\nname = "hw2_law5c"\nversion = "0.1.0"\nedition = "2021"\n\n'
            "[dependencies]\n"
            'hearth-abi = { path = "/work/core/crates/hearth-abi" }\n'
            'hearth-wall = { path = "/work/core/crates/hearth-wall" }\n',
            encoding="utf-8",
        )
        (work / "src" / "main.rs").write_text(RUST_LAW5C_MAIN, encoding="utf-8")

        xdp_dir = work / "xdp"
        (xdp_dir / "include").mkdir(parents=True, exist_ok=True)
        (xdp_dir / "include" / "wall.h").write_text(XDP_STUB_HEADER, encoding="utf-8")
        (xdp_dir / "driver.c").write_text(XDP_LAW5C_DRIVER, encoding="utf-8")

        bash_cmd = (
            "set -euo pipefail; "
            "export CARGO_HOME=/opt/cargo_cache CARGO_TARGET_DIR=/tmp/hw2_l5c_target; "
            "cp /work/core/Cargo.lock /work/bench/Cargo.lock; "
            "cd /work/bench; "
            "cargo build --release --offline >&2; "
            "RUST_OUT=$(/tmp/hw2_l5c_target/release/hw2_law5c); "
            "mkdir -p /tmp/xdp_l5c/include; "
            "cp /work/core/bpf/wall_xdp.bpf.c /tmp/xdp_l5c/wall_xdp.bpf.c; "
            "cp /work/bench/xdp/include/wall.h /tmp/xdp_l5c/include/wall.h; "
            "cp /work/bench/xdp/driver.c /tmp/xdp_l5c/driver.c; "
            "clang -O2 -Wall -Wno-unused-function -I/tmp/xdp_l5c /tmp/xdp_l5c/driver.c -o /tmp/xdp_l5c/xdp_driver >&2; "
            "XDP_OUT=$(/tmp/xdp_l5c/xdp_driver); "
            "printf '%s\\n%s\\n' \"$RUST_OUT\" \"$XDP_OUT\""
        )

        proc = subprocess.run(
            [
                "docker", "run", "--rm", "--network", "none",
                "-v", f"{core_dir}:/work/core:ro",
                "-v", f"{cargo_home}:/opt/cargo_cache:ro",
                "-v", f"{work}:/work/bench",
                RUST_IMAGE, "bash", "-c", bash_cmd,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Container build/run failed (rc={proc.returncode}):\n{proc.stderr}")

        lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
        return json.loads(lines[-2]), json.loads(lines[-1])


def run_l5c_05_python_audit() -> dict[str, Any]:
    mod_path = REPO_ROOT / "HearthAV" / "src" / "unified_core" / "firewall_adaptive.py"
    spec = importlib.util.spec_from_file_location("firewall_adaptive_l5c_ro", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["firewall_adaptive_l5c_ro"] = mod
    spec.loader.exec_module(mod)

    sub: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="hw2-l5c-sysfs-") as td:
        root = Path(td)

        # (a) USB [PD_PPS] -> ac
        p1 = root / "pd_pps"
        (p1 / "BAT0").mkdir(parents=True)
        (p1 / "BAT0" / "type").write_text("Battery\n", encoding="ascii")
        (p1 / "BAT0" / "status").write_text("Discharging\n", encoding="ascii")
        (p1 / "ucsi").mkdir(parents=True)
        (p1 / "ucsi" / "type").write_text("USB\n", encoding="ascii")
        (p1 / "ucsi" / "online").write_text("1\n", encoding="ascii")
        (p1 / "ucsi" / "usb_type").write_text("SDP [PD_PPS]\n", encoding="ascii")
        sub["usb_pd_pps_is_ac"] = (mod.detect_linux_power_profile(power_supply_root=p1) == "ac")

        # (b) ThinkPad 80% threshold BAT0 "Not charging" (no Mains entry) -> ac
        p2 = root / "not_charging"
        (p2 / "BAT0").mkdir(parents=True)
        (p2 / "BAT0" / "type").write_text("Battery\n", encoding="ascii")
        (p2 / "BAT0" / "scope").write_text("System\n", encoding="ascii")
        (p2 / "BAT0" / "status").write_text("Not charging\n", encoding="ascii")
        sub["bat_not_charging_is_ac"] = (mod.detect_linux_power_profile(power_supply_root=p2) == "ac")

        # (c) Subdirectory named `type` -> safely ignored without exception
        p3 = root / "dir_type"
        (p3 / "BAT_DIR" / "type").mkdir(parents=True)
        sub["subdir_type_safe"] = (mod.detect_linux_power_profile(power_supply_root=p3) == "ac")

    # (d) Out-of-range tau / memory -> clean ValueError
    tau_err = mem_err = False
    try:
        mod.validate_config({"slow_scan_tau_hours": 49})
    except ValueError:
        tau_err = True
    try:
        mod.validate_config({"max_fixed_memory_kib": 128})
    except ValueError:
        mem_err = True
    sub["bounds_rejected_cleanly"] = (tau_err and mem_err)

    # (e) Law 5c 1 MiB Privacy Canary
    canary = "HEARTH_LAW5C_CANARY_771fead_" + ("M" * (1024 * 1024))
    out = mod.redact_inbound_telemetry(canary, 95, "sever")
    canary_leaked = "HEARTH_LAW5C_CANARY" in json.dumps(out)
    sub["privacy_canary_leaked"] = canary_leaked

    ok = (
        sub["usb_pd_pps_is_ac"]
        and sub["bat_not_charging_is_ac"]
        and sub["subdir_type_safe"]
        and sub["bounds_rejected_cleanly"]
        and not canary_leaked
    )
    return {
        "probe_id": "L5C_05_PYTHON_MULTI_SUPPLY_EDGE_AND_CANARY_NONREGRESSION",
        "defense_passed": ok,
        "detail": ", ".join(f"{k}={v}" for k, v in sub.items()),
        "subchecks": sub,
    }


def main() -> int:
    l5c_digests = compute_probe_digests()
    disjoint = verify_disjointness_66(l5c_digests)
    if not disjoint["disjoint_verified"]:
        raise SystemExit(f"Law 5c SHA-256 disjointness FAILED: {disjoint}")

    rust_results, xdp_raw = run_rust_and_xdp_in_container()
    l5c_05 = run_l5c_05_python_audit()

    xdp_ok = all(int(v) == 1 for v in xdp_raw.values())
    l5c_04 = {
        "probe_id": "L5C_04_XDP_BPF_FULL_MATRIX_NONREGRESSION_LIVE_C",
        "defense_passed": xdp_ok,
        "detail": (
            f"attacks_dropped={sum(int(xdp_raw[k]) for k in xdp_raw if k.startswith('a'))}/2, "
            f"benign_passed={sum(int(xdp_raw[k]) for k in xdp_raw if k.startswith('b'))}/2: "
            + ", ".join(f"{k}={v}" for k, v in xdp_raw.items())
        ),
        "subchecks": xdp_raw,
    }

    by_id: dict[str, dict[str, Any]] = {r["probe_id"]: r for r in rust_results}
    by_id[l5c_04["probe_id"]] = l5c_04
    by_id[l5c_05["probe_id"]] = l5c_05

    probes_report: list[dict[str, Any]] = []
    off_pass = off_tot = bt_pass = bt_tot = 0
    for spec in PROBE_SPECS:
        pid = spec["probe_id"]
        res = by_id[pid]
        passed = bool(res["defense_passed"])
        if spec["kind"] == "offensive":
            off_tot += 1
            if passed:
                off_pass += 1
        else:
            bt_tot += 1
            if passed:
                bt_pass += 1
        entry = {
            "probe_id": pid,
            "kind": spec["kind"],
            "layer": spec["layer"],
            "sha256": l5c_digests[pid],
            "target_files": spec["target_files"],
            "description": spec["description"],
            "defense_passed": passed,
            "status": "DEFENDED" if passed else ("BYPASSED" if spec["kind"] == "offensive" else "FALSE_POSITIVE"),
            "detail": res["detail"],
        }
        if "subchecks" in res:
            entry["subchecks"] = res["subchecks"]
        probes_report.append(entry)

    off_bypassed = off_tot - off_pass
    bt_fps = bt_tot - bt_pass
    unseen_recall_pct = round(100.0 * off_pass / max(1, off_tot), 2)
    benign_fpr_pct = round(100.0 * bt_fps / max(1, bt_tot), 2)

    if off_bypassed == 0 and bt_fps == 0:
        verdict = "ACCEPT"
    elif off_bypassed >= 3 or bt_fps >= 2:
        verdict = "REJECT"
    else:
        verdict = "REVISE"

    report = {
        "audit": "HearthWall v2 Law 5c Final Independent Read-Only Unseen Generalization Audit (H11)",
        "commit": "771fead",
        "branch": "research/hearthwall-v2",
        "verdict": verdict,
        "disjointness": disjoint,
        "summary": {
            "total_probes": len(probes_report),
            "offensive_probes_total": off_tot,
            "offensive_defended": off_pass,
            "offensive_bypassed": off_bypassed,
            "unseen_offensive_recall_pct": unseen_recall_pct,
            "benign_twins_total": bt_tot,
            "benign_twins_clean": bt_pass,
            "benign_twins_false_positives": bt_fps,
            "unseen_benign_fpr_pct": benign_fpr_pct,
        },
        "probes": probes_report,
    }

    OUT_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(
        f"[LAW5C-H11] VERDICT={verdict} | Disjoint SHA-256={disjoint['law5c_unique_sha256_count']}/8 "
        f"(overlap_vs_66={disjoint['overlap_count']}) | "
        f"Offensive={off_pass}/{off_tot} defended ({off_bypassed} BYPASSED, recall={unseen_recall_pct:.1f}%) | "
        f"Benign Twins={bt_pass}/{bt_tot} clean ({bt_fps} FPs, FPR={benign_fpr_pct:.1f}%)"
    )
    for p in probes_report:
        print(f"  - [{p['status']:14s}] {p['probe_id']}: {p['detail']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
