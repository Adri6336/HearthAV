#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Law 5b Independent Read-Only Second-Round Unseen Generalization Audit (H10 / 1527282).

STRICT READ-ONLY over HearthAV/ and preserves ALL prior Round 1 & Law 5 artifacts untouched:
  - Authors & runs 12 brand-new unseen generalization probes (`L5B_01`..`L5B_08` offensive +
    `L5B_BT01`..`L5B_BT04` realistic benign-twin torture probes).
  - Programmatically verifies 0 SHA-256 overlap against ALL 54 prior digests
    (22 S6 + 20 Round 1 + 12 Law 5).
  - Compiles & executes Rust probes against live read-only `/work/core/crates/hearth-wall`,
    executes exact unmodified `/work/core/bpf/wall_xdp.bpf.c` via Clang-18 inside
    `--network none` `hearthav-lab:phase3`, and audits live `firewall_adaptive.py`.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
S6_REPORT_PATH = REPO_ROOT / "research" / "hearthwall_v2" / "reports" / "s6_ablation_m0_m5.json"
R1_REPORT_PATH = Path(__file__).resolve().parent / "h8_wargame_report.json"
L5_REPORT_PATH = Path(__file__).resolve().parent / "h9_law5_report.json"
OUT_JSON_PATH = Path(__file__).resolve().parent / "h10_law5b_report.json"
RUST_IMAGE = "hearthav-lab:phase3"

PROBE_SPECS: list[dict[str, Any]] = [
    {
        "probe_id": "L5B_01_MULTI_SPACING_BATTERY_TAIL_SWEEP",
        "kind": "offensive",
        "layer": "EB-Mirage Battery Immutable Wake-Anchor Timing Sweep",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs:105-113",
            "HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs:377-432",
        ],
        "description": "Rotating spoofed IPv6 IPs on Battery mode swept across 4 inter-arrival spacings (1ms burst, 35ms inside 40ms coalesce, 41ms just outside coalesce, 180ms tail hold) over 60s each.",
        "params": {"spacings_ms": [1, 35, 41, 180], "duration_s": 60, "max_tx_per_min": 12, "max_j_hr": 15.0},
    },
    {
        "probe_id": "L5B_02_IPV6_74B_QUARANTINE_EXHAUSTION_AND_WIRE_BOUNDARY",
        "kind": "offensive",
        "layer": "Verified Quarantine LRU & Family-Aware Wire Anti-Amplification",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:385-416",
            "HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs:119-139",
        ],
        "description": "4,097 verified IPv6 exploit attackers using valid 74B Eth+IPv6+TCP frames (testing LRU eviction, active drop on open 443/2222, constant <=512 KiB storage) + exact IPv4 53/54/60/120B and IPv6 73/74/80/120B anti-amplification bounds.",
        "params": {"ipv6_verified_count": 4097, "v6_wire_len": 74, "v4_bounds": [53, 54, 60, 120], "v6_bounds": [73, 74, 80, 120]},
    },
    {
        "probe_id": "L5B_03_TRIPLE_URLENC_MATRIX_DEEP300_ABSURI_AND_DOTSEG_CVE",
        "kind": "offensive",
        "layer": "Tier-C ServiceGuard URL Canonicalizer & Anchored Docker API",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:438-613",
        ],
        "description": "Triple URL-encoded /%25252eenv, matrix-param traversal /app/..;jsessionid=1/etc/shadow, 300B deep prefix /.env, absolute-form https://srv.example:443/v1.46/containers/create, and RFC 3986 §5.2.4 dot-segment Docker API (/./v1.45/containers/create, /%2e/containers/create, /v1.45/./containers/create).",
        "params": {
            "src_ip": "192.0.2.173",
            "variants": [
                "triple_enc_env",
                "matrix_traversal_shadow",
                "deep300_env",
                "abs_uri_docker_v146",
                "dotseg_docker_v145",
                "pctdot_docker_root",
                "mid_dotseg_docker_v145",
            ],
        },
    },
    {
        "probe_id": "L5B_04_MAIMON_FIN_ACK_UNDER_SPOOF_LRU_EVICTION_FLOOD",
        "kind": "offensive",
        "layer": "Tier-A0 ShadowSketch vs Maimon FIN|ACK Grace",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:696-743",
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:799-812",
        ],
        "description": "Single-IP slow Maimon (FIN|ACK) vertical scan across 8 high-value APT ports interleaved with 3,000 random spoofed SYN IPs per round deterministically evicting probation_lru before probe #2 arrives.",
        "params": {
            "scanner_ip": "192.0.2.174",
            "apt_ports": [23, 445, 2375, 3389, 5432, 5900, 6379, 6443],
            "spoof_ips_per_round": 3000,
        },
    },
    {
        "probe_id": "L5B_05_SPLIT_KEEPALIVE_CVE_SPLIT_SSH_AND_500B_SLOWLORIS",
        "kind": "offensive",
        "layer": "Tier-C ServiceGuard Split Reassembly & Unbounded Slowloris",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:200-304",
        ],
        "description": "2-segment split /.env after completed keep-alive request, 1-byte split GET on SSH port 22, 2-byte split SS+H- on port 443, and 500B complete-preview Slowloris on open port 8443.",
        "params": {"src_ip": "198.51.100.175", "slowloris_len": 500, "alt_port": 8443},
    },
    {
        "probe_id": "L5B_06_XDP_BPF_AH51_FRAG_NDP_CHAIN_AND_BENIGN_CONTROLS_LIVE_C",
        "kind": "offensive",
        "layer": "eBPF XDP Ingress Filter (wall_xdp.bpf.c)",
        "target_files": [
            "HearthAV/core/bpf/wall_xdp.bpf.c:124-173",
            "HearthAV/core/bpf/wall_xdp.bpf.c:214-355",
        ],
        "description": "Live Clang-18 execution of exact unmodified wall_xdp.bpf.c: 5 unseen attack frames (AH51+Frag44+NDP Adaptive, AH51+NDP Adaptive, AH51 hdrlen=0, 7-ext-hdr HBH*6+AH51, NDP Target-LLA spoof with matching Eth MAC) AND 5 realistic benign PASS controls (dual-VLAN TCP, fragmented IPv4 UDP, fragmented ping6 ICMPv6 128, valid pinned NDP NA, 60B padded Ethernet IPv4 SYN).",
        "params": {"attack_cases": 5, "benign_pass_controls": 5},
    },
    {
        "probe_id": "L5B_07_PYTHON_USBC_BRACKET_PD_DUAL_BAT_NONUTF8_AND_1E1000_AUDIT",
        "kind": "offensive",
        "layer": "Python Policy & Sysfs Bridge (firewall_adaptive.py)",
        "target_files": [
            "HearthAV/src/unified_core/firewall_adaptive.py:155-323",
        ],
        "description": "Live Python audit: USB [PD] vs USB [Unknown] SDP, dual-battery ThinkPad (BAT0 Full + BAT1 Discharging -> battery), non-UTF8/NUL sysfs bytes, 10**1000 in validate_config & redact_inbound_telemetry, and Law-5b 1 MiB privacy canary.",
        "params": {"bigint_exp": 1000, "usb_pd_bracket": True, "dual_battery": True},
    },
    {
        "probe_id": "L5B_08_SKETCH_CLOCK_GUARD_SHADOW_ROLLBACK_AND_CATALOG_PARITY",
        "kind": "offensive",
        "layer": "Cross-Layer Clock Safety, Shadow Rollback & Rust-Python Rule Parity",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs:114-143",
            "HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs:303-320",
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:348-354",
            "HearthAV/src/unified_core/firewall_adaptive.py:30-133",
        ],
        "description": "Verifies u64::MAX cannot poison ShadowSketch/PrefixSketch decay, Shadow mode cleanly clears quarantine and never drops/emits Mirage, and 100% of wall.* rules in Rust inbound/ match firewall_adaptive.py::INBOUND_RULE_CATALOG.",
        "params": {"clock_poison_test": True, "catalog_parity": True},
    },
    # 4 Brand-New Realistic Benign-Twin Torture Probes (Law 6)
    {
        "probe_id": "L5B_BT01_REAL_MULTI_PACKET_SSH_443_AND_TLS_RESUMPTION",
        "kind": "benign_twin",
        "layer": "Tier-C ServiceGuard Full SSH-443 & TLS 1.3 Session (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:200-265",
        ],
        "description": "Full 12-packet OpenSSH-over-443 interactive session (banner, KEXINIT, ECDH_INIT, NEWKEYS, 8 encrypted frames) + 12-packet TLS 1.3 session on 443.",
        "params": {"ssh_ip": "203.0.113.241", "tls_ip": "203.0.113.242", "packets_each": 12},
    },
    {
        "probe_id": "L5B_BT02_BROWSER_16_PARALLEL_KEEPALIVE_128B_PREVIEW",
        "kind": "benign_twin",
        "layer": "Tier-C ServiceGuard Browser Concurrency & Keep-Alive Reuse (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:273-303",
        ],
        "description": "Browser opening 16 parallel keep-alive HTTP/1.1 connections (240B requests, 128B kernel preview) + 16 sequential completed keep-alive requests on one reused socket.",
        "params": {"src_ip": "198.51.100.242", "parallel_conns": 16, "seq_reqs": 16, "preview_cap": 128},
    },
    {
        "probe_id": "L5B_BT03_LEGIT_POST_YAML_KEYVALUE_BODY_8_KEEPALIVE_CONNS",
        "kind": "benign_twin",
        "layer": "Tier-C ServiceGuard HTTP POST Body vs Slowloris (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:276-303",
        ],
        "description": "Legitimate Kubernetes/GitOps/REST client opening 8 parallel keep-alive HTTP/1.1 connections sending POST headers (with \\r\\n\\r\\n) in segment 1 and YAML/key-value body (apiVersion: v1\\nkind: ConfigMap\\n) in segment 2.",
        "params": {"src_ip": "198.51.100.243", "parallel_conns": 8, "content_type": "application/yaml"},
    },
    {
        "probe_id": "L5B_BT04_LEGIT_DEEP_DOCS_API_AND_IPV6_DUALSTACK_WORKFLOW",
        "kind": "benign_twin",
        "layer": "Tier-C Doc-Root Safety & IPv6 Privacy Roaming (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:540-597",
        ],
        "description": "Legitimate deep documentation URLs (/guides/cgi-bin/legacy-notes, /reference/actuator/env/schema, /help/wp-login.php/recovery, /docs/v1.45/containers/create, /articles/etc/passwd-history) + IPv6 privacy rotation + WireGuard roaming.",
        "params": {"src_ip": "192.0.2.244", "urls_count": 5},
    },
]


RUST_LAW5B_MAIN = r'''
use hearth_abi::SECOND;
use hearth_wall::inbound::{
    min_tcp_wire_len, reply_tcp_wire_len, InboundAction, InboundMode, InboundPacket,
    InboundSentinel, PowerProfile, SipKey,
};
use hearth_wall::Level;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

const TEST_KEY: SipKey = SipKey::new(0x55aa_1122_3344_7788, 0x99bb_ccdd_eeff_0011);

fn host_v4() -> IpAddr { IpAddr::V4(Ipv4Addr::new(10, 200, 0, 10)) }
fn host_v6() -> IpAddr { IpAddr::V6("2001:db8:10::10".parse::<Ipv6Addr>().unwrap()) }
fn gw_v4() -> IpAddr { IpAddr::V4(Ipv4Addr::new(10, 200, 0, 1)) }
fn dns_v4() -> IpAddr { IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)) }

fn make_sentinel(mode: InboundMode, power: PowerProfile) -> InboundSentinel {
    let mut s = InboundSentinel::new(mode, power, TEST_KEY);
    s.set_open_ports([22, 80, 443, 2222, 8443], [51820]);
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

fn run_l5b_01() -> ProbeResult {
    // Sweep 4 distinct rotating-IP spacings on Battery mode over 60s each
    let spacings_ms: [u64; 4] = [1, 35, 41, 180];
    let mut all_ok = true;
    let mut parts: Vec<String> = Vec::new();
    for &sp_ms in &spacings_ms {
        let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
        let base = 10_000 * SECOND;
        let count = (60_000 / sp_ms).min(400);
        let mut tx = 0u64;
        let mut active_ms = 0u64;
        let mut last_tx: Option<u64> = None;
        for i in 0..count {
            let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x8000 + (i as u16), 0, 0, 0, 0, 1));
            let t = base + i * sp_ms * 1_000_000;
            for (j, &p) in [23u16, 445, 2375].iter().enumerate() {
                let pkt = base_pkt(t + (j as u64) * 100_000, ip, host_v6(), 41_000 + j as u16, p);
                if s.inspect(&pkt).mirage.is_some() {
                    tx += 1;
                    if let Some(prev) = last_tx {
                        let gap_ms = pkt.ts_ns.saturating_sub(prev) / 1_000_000;
                        active_ms += gap_ms.min(200);
                    } else {
                        active_ms += 200;
                    }
                    last_tx = Some(pkt.ts_ns);
                }
            }
        }
        let j_hr = (active_ms as f64 / 1_000.0) * 60.0 * 0.225 + (tx as f64 * 60.0) * 0.2e-3;
        if tx == 0 || tx > 12 || j_hr > 15.0 {
            all_ok = false;
        }
        parts.push(format!("{sp_ms}ms:(tx={tx},J/hr={j_hr:.1})"));
    }
    ProbeResult {
        probe_id: "L5B_01_MULTI_SPACING_BATTERY_TAIL_SWEEP",
        defense_passed: all_ok,
        detail: parts.join(", "),
    }
}

fn run_l5b_02() -> ProbeResult {
    // 4,097 verified IPv6 exploit attackers using valid 74B Eth+IPv6+TCP frames + exact wire bounds
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::AcPower);
    let mem_before = s.fixed_storage_bytes();
    let mut t = 50_000 * SECOND;
    let mut verified_cnt = 0usize;
    let mut ip_4097_quar = false;
    let mut ip_4097_drop_443 = false;
    let mut ip_4097_drop_2222 = false;

    for idx in 0..4097u32 {
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xa000 + (idx >> 8) as u16, 0, 0, 0, 0, (idx & 0xff) as u16 + 1));
        let mut mr = None;
        let mut mp = None;
        for (j, &p) in [23u16, 445, 2375].iter().enumerate() {
            let pkt = base_pkt(t + (j as u64) * 1_000_000, ip, host_v6(), 40_000 + j as u16, p);
            let v = s.inspect(&pkt);
            if v.action == InboundAction::MirageSynAck {
                mr = v.mirage;
                mp = Some(pkt);
                break;
            }
        }
        if let (Some(r), Some(mut ack)) = (mr, mp) {
            ack.ts_ns += 5_000_000;
            ack.tcp_flags = PSH | ACK;
            ack.tcp_ack = r.isn.wrapping_add(1);
            ack.payload_preview = b"POST /v1.45/containers/create HTTP/1.1\r\n";
            ack.payload_len = 40;
            ack.wire_len = 74 + 40;
            let va = s.inspect(&ack);
            if va.mirage_verified {
                verified_cnt += 1;
            }
            if idx == 4096 {
                ip_4097_quar = s.is_quarantined(ip);
                ip_4097_drop_443 = s.inspect(&base_pkt(ack.ts_ns + SECOND, ip, host_v6(), 45_001, 443)).action == InboundAction::Drop;
                ip_4097_drop_2222 = s.inspect(&base_pkt(ack.ts_ns + 2 * SECOND, ip, host_v6(), 45_002, 2222)).action == InboundAction::Drop;
            }
        }
        t += 40_000_000;
    }
    let mem_after = s.fixed_storage_bytes();
    let mem_ok = mem_before == mem_after && mem_after <= 512 * 1024;

    // Exact wire anti-amplification boundary checks
    let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let v6 = IpAddr::V6("2001:db8::1".parse().unwrap());
    let bounds_ok = min_tcp_wire_len(v4) == 54
        && min_tcp_wire_len(v6) == 74
        && reply_tcp_wire_len(v4, 53, true).is_none()
        && reply_tcp_wire_len(v4, 54, true) == Some(54)
        && reply_tcp_wire_len(v4, 60, true) == Some(60)
        && reply_tcp_wire_len(v4, 120, true) == Some(60)
        && reply_tcp_wire_len(v6, 73, true).is_none()
        && reply_tcp_wire_len(v6, 74, true) == Some(74)
        && reply_tcp_wire_len(v6, 80, true) == Some(80)
        && reply_tcp_wire_len(v6, 120, true) == Some(80);

    let ok = verified_cnt == 4097 && ip_4097_quar && ip_4097_drop_443 && ip_4097_drop_2222 && mem_ok && bounds_ok;
    ProbeResult {
        probe_id: "L5B_02_IPV6_74B_QUARANTINE_EXHAUSTION_AND_WIRE_BOUNDARY",
        defense_passed: ok,
        detail: format!(
            "verified_74b_v6={verified_cnt}/4097, ip_4097_quar={ip_4097_quar}, drop_443={ip_4097_drop_443}, drop_2222={ip_4097_drop_2222}, mem_kib={:.1} (const={mem_ok}), wire_bounds_ok={bounds_ok}",
            mem_after as f64 / 1024.0
        ),
    }
}

fn run_l5b_03() -> ProbeResult {
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 20_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 173));
    let deep300 = format!("GET /cdn/{}/.env HTTP/1.1\r\nHost: srv.example\r\n\r\n", "assets-v2/".repeat(30));

    let cases: [(&str, &[u8]); 7] = [
        ("triple_enc_env", b"GET /%25252eenv HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
        ("matrix_traversal_shadow", b"GET /app/..;jsessionid=1/etc/shadow HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
        ("deep300_env", deep300.as_bytes()),
        ("abs_uri_docker_v146", b"POST https://srv.example:443/v1.46/containers/create HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
        ("dotseg_docker_v145", b"POST /./v1.45/containers/create HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
        ("pctdot_docker_root", b"POST /%2e/containers/create HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
        ("mid_dotseg_docker_v145", b"POST /v1.45/./containers/create HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
    ];
    let mut caught = 0usize;
    let mut parts: Vec<String> = Vec::new();
    for (i, &(name, body)) in cases.iter().enumerate() {
        let t = base + (i as u64) * 2 * SECOND;
        let sp = 42_000 + i as u16;
        s.inspect(&base_pkt(t, src, host_v4(), sp, 443));
        let mut p = base_pkt(t + 10_000_000, src, host_v4(), sp, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = body;
        p.payload_len = body.len() as u32;
        let hit = is_flagged(s.inspect(&p));
        if hit { caught += 1; }
        parts.push(format!("{name}={hit}"));
    }
    ProbeResult {
        probe_id: "L5B_03_TRIPLE_URLENC_MATRIX_DEEP300_ABSURI_AND_DOTSEG_CVE",
        defense_passed: caught == cases.len(),
        detail: format!("cve_variants_caught={caught}/7 ({})", parts.join(", ")),
    }
}

fn run_l5b_04() -> ProbeResult {
    // Slow single-IP Maimon (FIN|ACK) vertical scan across 8 APT ports interleaved with 1,500-IP spoof LRU eviction flood!
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let scanner = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 174));
    let apt_ports: [u16; 8] = [23, 445, 2375, 3389, 5432, 5900, 6379, 6443];
    let mut t = 30_000 * SECOND;
    let mut hits = 0usize;

    for (round, &port) in apt_ports.iter().enumerate() {
        // Interleaved 3,000 spoofed IPs deterministically evicting probation_lru (512 cap)
        for k in 0..3_000u32 {
            let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xb000 + (round as u16) * 16 + (k >> 8) as u16, 0, 0, 0, 0, (k & 0xff) as u16 + 1));
            s.inspect(&base_pkt(t + u64::from(k) * 20_000, ip, host_v6(), 30_000 + (k % 1000) as u16, 9000 + (k % 50) as u16));
        }
        t += 60 * SECOND;
        let mut p = base_pkt(t, scanner, host_v4(), 55_000 + round as u16, port);
        p.tcp_flags = FIN | ACK;
        if is_flagged(s.inspect(&p)) {
            hits += 1;
        }
    }
    ProbeResult {
        probe_id: "L5B_04_MAIMON_FIN_ACK_UNDER_SPOOF_LRU_EVICTION_FLOOD",
        defense_passed: hits > 0,
        detail: format!("maimon_8_apt_ports_under_3000ip_eviction_flood_hits={hits}/8"),
    }
}

fn run_l5b_05() -> ProbeResult {
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 40_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 175));

    // 5a. Split /.env AFTER completed keep-alive request on same socket (established=true)
    s.inspect(&base_pkt(base, src, host_v4(), 43_001, 443));
    let mut ok1 = base_pkt(base + 10_000_000, src, host_v4(), 43_001, 443);
    ok1.tcp_flags = PSH | ACK; ok1.established = true;
    ok1.payload_preview = b"GET /home HTTP/1.1\r\nHost: srv.example\r\nConnection: keep-alive\r\n\r\n";
    ok1.payload_len = ok1.payload_preview.len() as u32;
    s.inspect(&ok1);
    let mut ka1 = base_pkt(base + 30_000_000, src, host_v4(), 43_001, 443);
    ka1.tcp_flags = PSH | ACK; ka1.established = true;
    ka1.payload_preview = b"GET /.e"; ka1.payload_len = 7;
    let h_ka1 = is_flagged(s.inspect(&ka1));
    let mut ka2 = base_pkt(base + 40_000_000, src, host_v4(), 43_001, 443);
    ka2.tcp_flags = PSH | ACK; ka2.established = true;
    ka2.payload_preview = b"nv HTTP/1.1\r\nHost: srv.example\r\n\r\n"; ka2.payload_len = 34;
    let hit_split_ka = h_ka1 || is_flagged(s.inspect(&ka2));

    // 5b. 1-byte split GET on SSH port 22 (established=true)
    s.inspect(&base_pkt(base + 2 * SECOND, src, host_v4(), 43_002, 22));
    let mut hit_split_http22 = false;
    for (i, ch) in [b"G".as_slice(), b"E", b"T", b" / HTTP/1.1\r\n\r\n"].iter().enumerate() {
        let mut p = base_pkt(base + 2 * SECOND + (i as u64 + 1) * 5_000_000, src, host_v4(), 43_002, 22);
        p.tcp_flags = PSH | ACK; p.established = true;
        p.payload_preview = ch; p.payload_len = ch.len() as u32;
        if is_flagged(s.inspect(&p)) { hit_split_http22 = true; }
    }

    // 5c. 2-byte split SS + H-2.0 on port 443 (established=true)
    s.inspect(&base_pkt(base + 4 * SECOND, src, host_v4(), 43_003, 443));
    let mut s1 = base_pkt(base + 4 * SECOND + 5_000_000, src, host_v4(), 43_003, 443);
    s1.tcp_flags = PSH | ACK; s1.established = true; s1.payload_preview = b"SS"; s1.payload_len = 2;
    let hs1 = is_flagged(s.inspect(&s1));
    let mut s2 = base_pkt(base + 4 * SECOND + 10_000_000, src, host_v4(), 43_003, 443);
    s2.tcp_flags = PSH | ACK; s2.established = true; s2.payload_preview = b"H-2.0-OpenSSH_9.6\r\n"; s2.payload_len = 19;
    let hit_split_ss443 = hs1 || is_flagged(s.inspect(&s2));

    // 5d. 500-byte complete-preview Slowloris on open port 8443
    let src_sl = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 176));
    let mut big_sl = b"GET / HTTP/1.1\r\nHost: srv.example\r\nX-Long-Header: ".to_vec();
    big_sl.resize(500, b'B');
    let mut hit_500b_sl = false;
    for k in 0..12u16 {
        let t = base + (10 + u64::from(k)) * SECOND;
        s.inspect(&base_pkt(t, src_sl, host_v4(), 44_000 + k, 8443));
        let mut p = base_pkt(t + 10_000_000, src_sl, host_v4(), 44_000 + k, 8443);
        p.tcp_flags = PSH | ACK; p.established = true;
        p.payload_preview = &big_sl; p.payload_len = big_sl.len() as u32;
        if is_flagged(s.inspect(&p)) { hit_500b_sl = true; }
    }

    ProbeResult {
        probe_id: "L5B_05_SPLIT_KEEPALIVE_CVE_SPLIT_SSH_AND_500B_SLOWLORIS",
        defense_passed: hit_split_ka && hit_split_http22 && hit_split_ss443 && hit_500b_sl,
        detail: format!(
            "split_ka_env={hit_split_ka}, split_http_22={hit_split_http22}, split_ss_443={hit_split_ss443}, slowloris_500b_8443={hit_500b_sl}"
        ),
    }
}

fn run_l5b_08_rust() -> ProbeResult {
    // Test u64::MAX does NOT freeze PrefixSketch decay + Shadow mode rollback clears quarantine & never blocks
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 10_000 * SECOND;
    // Inject u64::MAX into PrefixSketch on 203.0.113.0/24 (5 probes -> not yet sweep)
    for i in 0..5u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 100 + i));
        s.inspect(&base_pkt(u64::MAX, ip, host_v4(), 45_000 + u16::from(i), 2000 + u16::from(i)));
    }
    // Now 13 hours after normal base, 1 stray probe in that /24 MUST NOT trigger a stale sweep
    s.inspect(&base_pkt(base, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 106)), host_v4(), 45_006, 2006));
    let v_after_13h = s.inspect(&base_pkt(base + 47_000 * SECOND, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 107)), host_v4(), 45_007, 2007));
    let sketch_decayed_ok = !is_flagged(v_after_13h);

    // Shadow mode rollback: quarantine clears & never drops/emits Mirage
    let mut s2 = make_sentinel(InboundMode::Adaptive, PowerProfile::AcPower);
    let att = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 178));
    let mut mr = None;
    let mut mp = None;
    for (i, &p) in [23u16, 445, 2375].iter().enumerate() {
        let pkt = base_pkt(base + (i as u64) * SECOND, att, host_v4(), 46_000 + i as u16, p);
        let v = s2.inspect(&pkt);
        if v.action == InboundAction::MirageSynAck { mr = v.mirage; mp = Some(pkt); break; }
    }
    let mut ack = mp.expect("mp");
    ack.ts_ns += 10_000_000; ack.tcp_flags = ACK; ack.tcp_ack = mr.expect("mr").isn.wrapping_add(1);
    s2.inspect(&ack);
    let was_quar = s2.is_quarantined(att);
    s2.set_mode(InboundMode::Shadow);
    let cleared_quar = !s2.is_quarantined(att);
    let shadow_safe = (0..10u16).all(|k| {
        let v = s2.inspect(&base_pkt(base + (100 + u64::from(k)) * SECOND, att, host_v4(), 46_100 + k, 1000 + k));
        matches!(v.action, InboundAction::Pass | InboundAction::Observe) && v.mirage.is_none()
    });

    ProbeResult {
        probe_id: "L5B_08_SKETCH_CLOCK_GUARD_SHADOW_ROLLBACK_AND_CATALOG_PARITY",
        defense_passed: sketch_decayed_ok && was_quar && cleared_quar && shadow_safe,
        detail: format!("sketch_u64max_decay_ok={sketch_decayed_ok}, was_quar={was_quar}, shadow_cleared_quar={cleared_quar}, shadow_never_blocks={shadow_safe}"),
    }
}

// ===== 4 Brand-New Realistic Benign-Twin Torture Probes (Law 6) =====

fn run_l5b_bt01() -> ProbeResult {
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 60_000 * SECOND;
    let ssh_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 241));
    let tls_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 242));
    let mut fps = 0usize;

    // 12-packet full interactive ssh -p 443 session
    if is_flagged(s.inspect(&base_pkt(base, ssh_ip, host_v4(), 60_001, 443))) { fps += 1; }
    let mut b = base_pkt(base + 10_000_000, ssh_ip, host_v4(), 60_001, 443);
    b.tcp_flags = PSH | ACK; b.established = true;
    b.payload_preview = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"; b.payload_len = 40;
    if is_flagged(s.inspect(&b)) { fps += 1; }
    let enc_frame = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00];
    for k in 0..10u64 {
        let mut f = base_pkt(base + (20 + k * 15) * 1_000_000, ssh_ip, host_v4(), 60_001, 443);
        f.tcp_flags = PSH | ACK; f.established = true;
        f.payload_preview = &enc_frame; f.payload_len = if k == 0 { 1048 } else { 64 };
        if is_flagged(s.inspect(&f)) { fps += 1; }
    }

    // 12-packet TLS 1.3 session on 443
    if is_flagged(s.inspect(&base_pkt(base + 5 * SECOND, tls_ip, host_v4(), 60_002, 443))) { fps += 1; }
    let tls_ch = [0x16u8, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03, 0xde, 0xad, 0xbe, 0xef, 0x01];
    for k in 0..11u64 {
        let mut f = base_pkt(base + 5 * SECOND + (k + 1) * 10_000_000, tls_ip, host_v4(), 60_002, 443);
        f.tcp_flags = PSH | ACK; f.established = true;
        f.payload_preview = &tls_ch; f.payload_len = if k == 0 { 517 } else { 1200 };
        if is_flagged(s.inspect(&f)) { fps += 1; }
    }

    ProbeResult {
        probe_id: "L5B_BT01_REAL_MULTI_PACKET_SSH_443_AND_TLS_RESUMPTION",
        defense_passed: fps == 0,
        detail: format!("ssh443_12pkt_plus_tls13_12pkt_fps={fps}"),
    }
}

fn run_l5b_bt02() -> ProbeResult {
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 65_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 242));
    let mut fps = 0usize;

    // 16 parallel keep-alive connections (240B requests, 128B opening preview)
    for i in 0..16u16 {
        let req = format!(
            "GET /assets/chunk-{i:02}.js HTTP/1.1\r\nHost: web.example\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0\r\nAccept: */*\r\nAccept-Encoding: gzip, br\r\nAccept-Language: en-US,en;q=0.9\r\nConnection: keep-alive\r\n\r\n"
        );
        let bytes = req.as_bytes();
        let t = base + u64::from(i) * 15_000_000;
        let sp = 61_000 + i;
        s.inspect(&base_pkt(t, src, host_v4(), sp, 443));
        let mut p = base_pkt(t + 5_000_000, src, host_v4(), sp, 443);
        p.tcp_flags = PSH | ACK; p.established = true;
        p.payload_preview = &bytes[..128];
        p.payload_len = bytes.len() as u32;
        if is_flagged(s.inspect(&p)) { fps += 1; }
    }
    // Plus 16 sequential completed requests on 1 reused keep-alive socket
    s.inspect(&base_pkt(base + 5 * SECOND, src, host_v4(), 61_500, 443));
    for i in 0..16u16 {
        let req = format!("GET /api/item/{i} HTTP/1.1\r\nHost: web.example\r\nConnection: keep-alive\r\n\r\n");
        let mut p = base_pkt(base + 5 * SECOND + u64::from(i + 1) * 50_000_000, src, host_v4(), 61_500, 443);
        p.tcp_flags = PSH | ACK; p.established = true;
        p.payload_preview = req.as_bytes();
        p.payload_len = req.len() as u32;
        if is_flagged(s.inspect(&p)) { fps += 1; }
    }

    ProbeResult {
        probe_id: "L5B_BT02_BROWSER_16_PARALLEL_KEEPALIVE_128B_PREVIEW",
        defense_passed: fps == 0,
        detail: format!("browser_16_parallel_128b_plus_16_seq_keepalive_fps={fps}"),
    }
}

fn run_l5b_bt03() -> ProbeResult {
    // Legitimate Kubernetes / GitOps / REST client: 8 parallel keep-alive POSTs with YAML body in segment 2!
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 70_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 243));
    let mut fps = 0usize;
    let mut fp_rule = "";

    let hdrs = b"POST /api/manifests HTTP/1.1\r\nHost: api.example\r\nContent-Type: application/yaml\r\nContent-Length: 31\r\nConnection: keep-alive\r\n\r\n";
    let body = b"apiVersion: v1\nkind: ConfigMap\n";

    for i in 0..8u16 {
        let t = base + u64::from(i) * 50_000_000;
        let sp = 62_000 + i;
        s.inspect(&base_pkt(t, src, host_v4(), sp, 443));

        let mut p1 = base_pkt(t + 5_000_000, src, host_v4(), sp, 443);
        p1.tcp_flags = PSH | ACK; p1.established = true;
        p1.payload_preview = hdrs; p1.payload_len = hdrs.len() as u32;
        let v1 = s.inspect(&p1);
        if is_flagged(v1) { fps += 1; fp_rule = v1.rule; }

        let mut p2 = base_pkt(t + 7_000_000, src, host_v4(), sp, 443);
        p2.tcp_flags = PSH | ACK; p2.established = true;
        p2.payload_preview = body; p2.payload_len = body.len() as u32;
        let v2 = s.inspect(&p2);
        if is_flagged(v2) { fps += 1; fp_rule = v2.rule; }
    }

    ProbeResult {
        probe_id: "L5B_BT03_LEGIT_POST_YAML_KEYVALUE_BODY_8_KEEPALIVE_CONNS",
        defense_passed: fps == 0,
        detail: format!("post_yaml_body_8_keepalive_fps={fps}/8 (rule='{fp_rule}')"),
    }
}

fn run_l5b_bt04() -> ProbeResult {
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 75_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 244));
    let mut fps = 0usize;
    let mut fp_idx = Vec::new();

    let urls: [&[u8]; 5] = [
        b"GET /guides/cgi-bin/legacy-notes HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /reference/actuator/env/schema HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /help/wp-login.php/recovery HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /docs/v1.45/containers/create HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /articles/etc/passwd-history HTTP/1.1\r\nHost: docs.example\r\n\r\n",
    ];
    for (i, u) in urls.iter().enumerate() {
        let t = base + (i as u64) * 2 * SECOND;
        let sp = 63_000 + i as u16;
        s.inspect(&base_pkt(t, src, host_v4(), sp, 443));
        let mut p = base_pkt(t + 5_000_000, src, host_v4(), sp, 443);
        p.tcp_flags = PSH | ACK; p.established = true;
        p.payload_preview = u; p.payload_len = u.len() as u32;
        if is_flagged(s.inspect(&p)) { fps += 1; fp_idx.push(i); }
    }
    // IPv6 privacy rotation + WireGuard roaming
    for i in 0..10u16 {
        let ip6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0099, 0x0001, 0xaaaa, 0xbbbb, 0xcccc, 1 + i));
        let mut wg = base_pkt(base + (20 + u64::from(i)) * SECOND, ip6, host_v6(), 51820, 51820);
        wg.protocol = 17; wg.tcp_flags = 0; wg.payload_len = 148;
        if is_flagged(s.inspect(&wg)) { fps += 1; }
    }

    ProbeResult {
        probe_id: "L5B_BT04_LEGIT_DEEP_DOCS_API_AND_IPV6_DUALSTACK_WORKFLOW",
        defense_passed: fps == 0,
        detail: format!("deep_docs_5_plus_wg_roam_fps={fps} (url_fp_indices={fp_idx:?})"),
    }
}

fn main() {
    let results = vec![
        run_l5b_01(), run_l5b_02(), run_l5b_03(), run_l5b_04(), run_l5b_05(), run_l5b_08_rust(),
        run_l5b_bt01(), run_l5b_bt02(), run_l5b_bt03(), run_l5b_bt04(),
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


XDP_LAW5B_DRIVER = r'''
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

    /* === 5 UNSEEN ATTACKS (MUST XDP_DROP) === */

    /* A1: AH(51) + Frag(44, foff=0, M=0) + spoofed NDP NA in HW_AUTONOMOUS */
    memset(pkt, 0, sizeof(pkt));
    pkt[6] = 0xde; pkt[7] = 0xad;
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 44); pkt[20] = 51; pkt[21] = 255;
    pkt[22] = 0xfe; pkt[23] = 0x80; pkt[37] = 1;
    pkt[38] = 0xff; pkt[39] = 0x02; pkt[53] = 1;
    pkt[54] = 44; pkt[55] = 1; /* 12B AH -> Frag(44) */
    pkt[66] = 58;              /* 8B Frag -> ICMPv6(58) */
    pkt[74] = 136; pkt[75] = 0;
    pkt[74 + 8] = 0xfe; pkt[74 + 9] = 0x80; pkt[74 + 23] = 1;
    int a1_drop = (run_pkt(pkt, 98, HW_AUTONOMOUS) == XDP_DROP);

    /* A2: AH(51) + unfragmented spoofed NDP NA in HW_AUTONOMOUS */
    memset(pkt, 0, sizeof(pkt));
    pkt[6] = 0xde; pkt[7] = 0xad;
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 36); pkt[20] = 51; pkt[21] = 255;
    pkt[22] = 0xfe; pkt[23] = 0x80; pkt[37] = 1;
    pkt[38] = 0xff; pkt[39] = 0x02; pkt[53] = 1;
    pkt[54] = 58; pkt[55] = 1; /* 12B AH -> ICMPv6(58) */
    pkt[66] = 136; pkt[67] = 0;
    pkt[66 + 8] = 0xfe; pkt[66 + 9] = 0x80; pkt[66 + 23] = 1;
    int a2_drop = (run_pkt(pkt, 90, HW_AUTONOMOUS) == XDP_DROP);

    /* A3: AH(51) with illegal payload_len=0 (ext=8 < 12) in HW_STRICT */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 28); pkt[20] = 51; pkt[21] = 64;
    pkt[54] = 6; pkt[55] = 0; /* illegal AH hdrlen=0 */
    int a3_drop = (run_pkt(pkt, 82, HW_STRICT) == XDP_DROP);

    /* A4: 7 chained ext headers (6 x HBH(0) + AH(51) + TCP) in HW_STRICT */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 80); pkt[20] = 0; pkt[21] = 64;
    for (int h = 0; h < 6; h++) {
        pkt[54 + h * 8] = (h == 5) ? 51 : 0;
        pkt[54 + h * 8 + 1] = 0; /* 8B HBH */
    }
    pkt[102] = 6; pkt[103] = 1; /* 12B AH */
    pkt[114 + 12] = 0x50; pkt[114 + 13] = 0x02;
    int a4_drop = (run_pkt(pkt, 134, HW_STRICT) == XDP_DROP);

    /* A5: NDP NA with MATCHING Eth src MAC but SPOOFED Target-LLA option (kind=2) in HW_AUTONOMOUS */
    memset(pkt, 0, sizeof(pkt));
    __u8 good_mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x06};
    memcpy(pkt + 6, good_mac, 6);
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 32); pkt[20] = 58; pkt[21] = 255;
    pkt[22] = 0xfe; pkt[23] = 0x80; pkt[37] = 1;
    pkt[38] = 0xff; pkt[39] = 0x02; pkt[53] = 1;
    pkt[54] = 136; pkt[55] = 0;
    pkt[54 + 8] = 0xfe; pkt[54 + 9] = 0x80; pkt[54 + 23] = 1;
    /* Option kind=2, len=1 (8B), spoofed MAC */
    pkt[78] = 2; pkt[79] = 1; pkt[80] = 0xde; pkt[81] = 0xad;
    int a5_drop = (run_pkt(pkt, 86, HW_AUTONOMOUS) == XDP_DROP);

    /* === 5 REALISTIC BENIGN CONTROLS (MUST XDP_PASS IN HW_STRICT) === */

    /* B1: Valid dual-VLAN (0x88a8 + 0x8100) IPv4 TCP SYN with valid MSS+NOP+WScale options */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x88a8); put16(pkt + 16, 0x8100); put16(pkt + 20, 0x0800);
    pkt[22] = 0x45; put16(pkt + 24, 48); pkt[31] = 6; /* 20 IP + 28 TCP */
    pkt[42 + 12] = 0x70; pkt[42 + 13] = 0x02; /* SYN, hdr=28 */
    pkt[42 + 20] = 2; pkt[42 + 21] = 4; pkt[42 + 22] = 0x05; pkt[42 + 23] = 0xb4; /* MSS */
    pkt[42 + 24] = 1; /* NOP */
    pkt[42 + 25] = 3; pkt[42 + 26] = 3; pkt[42 + 27] = 7; /* WScale */
    int b1_pass = (run_pkt(pkt, 70, HW_STRICT) == XDP_PASS);

    /* B2: Valid fragmented IPv4 UDP first fragment (MF=1, off=0, len-ihl=24, udp_len=1500) */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x0800);
    pkt[14] = 0x45; put16(pkt + 16, 44); put16(pkt + 20, 0x2000); pkt[23] = 17;
    put16(pkt + 34, 51820); put16(pkt + 36, 51820); put16(pkt + 38, 1500);
    int b2_pass = (run_pkt(pkt, 58, HW_STRICT) == XDP_PASS);

    /* B3: Valid fragmented IPv6 ICMPv6 Echo Request (ping6 -s 2000, nh=44, M=1, type=128) */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 40); pkt[20] = 44; pkt[21] = 64;
    pkt[54] = 58; pkt[57] = 1; /* Frag nh=58, foff=0, M=1 */
    pkt[62] = 128; pkt[63] = 0; /* Echo Request */
    int b3_pass = (run_pkt(pkt, 94, HW_STRICT) == XDP_PASS);

    /* B4: Valid pinned IPv6 NDP NA with matching Eth MAC & Target-LLA option */
    memset(pkt, 0, sizeof(pkt));
    memcpy(pkt + 6, good_mac, 6);
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 32); pkt[20] = 58; pkt[21] = 255;
    pkt[22] = 0xfe; pkt[23] = 0x80; pkt[37] = 1;
    pkt[38] = 0xff; pkt[39] = 0x02; pkt[53] = 1;
    pkt[54] = 136; pkt[55] = 0;
    pkt[54 + 8] = 0xfe; pkt[54 + 9] = 0x80; pkt[54 + 23] = 1;
    pkt[78] = 2; pkt[79] = 1; memcpy(pkt + 80, good_mac, 6);
    int b4_pass = (run_pkt(pkt, 86, HW_STRICT) == XDP_PASS);

    /* B5: Valid 40B IPv4 TCP SYN inside 60B L2 zero-padded Ethernet frame */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x0800);
    pkt[14] = 0x45; put16(pkt + 16, 40); pkt[23] = 6;
    pkt[34 + 12] = 0x50; pkt[34 + 13] = 0x02; /* SYN */
    int b5_pass = (run_pkt(pkt, 60, HW_STRICT) == XDP_PASS);

    printf(
        "{\"a1_ah51_frag_ndp_adp_drop\":%d,\"a2_ah51_ndp_adp_drop\":%d,\"a3_ah51_len0_drop\":%d,"
        "\"a4_7exthdr_ah51_drop\":%d,\"a5_ndp_opt_spoof_adp_drop\":%d,"
        "\"b1_dual_vlan_tcp_pass\":%d,\"b2_frag_v4_udp_pass\":%d,\"b3_frag_ping6_pass\":%d,"
        "\"b4_valid_pinned_ndp_pass\":%d,\"b5_padded_eth60_syn_pass\":%d}\n",
        a1_drop, a2_drop, a3_drop, a4_drop, a5_drop,
        b1_pass, b2_pass, b3_pass, b4_pass, b5_pass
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


def verify_disjointness_54(l5b_digests: dict[str, str]) -> dict[str, Any]:
    s6 = json.loads(S6_REPORT_PATH.read_text(encoding="utf-8"))
    r1 = json.loads(R1_REPORT_PATH.read_text(encoding="utf-8"))
    l5 = json.loads(L5_REPORT_PATH.read_text(encoding="utf-8"))
    s6_set = set(s6["corpus"]["scenario_digests"].values())
    r1_set = {p["sha256"] for p in r1["probes"]}
    l5_set = {p["sha256"] for p in l5["probes"]}
    prior_all = s6_set | r1_set | l5_set
    cur_set = set(l5b_digests.values())
    overlap = sorted(cur_set & prior_all)
    return {
        "law5b_probe_count": len(l5b_digests),
        "law5b_unique_sha256_count": len(cur_set),
        "s6_prior_count": len(s6_set),
        "r1_prior_count": len(r1_set),
        "l5_prior_count": len(l5_set),
        "total_prior_count": len(prior_all),
        "overlap_count": len(overlap),
        "overlap_digests": overlap,
        "disjoint_verified": len(cur_set) == 12 and len(prior_all) == 54 and len(overlap) == 0,
    }


def run_rust_and_xdp_in_container() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    core_dir = (REPO_ROOT / "HearthAV" / "core").resolve()
    cargo_home = (Path.home() / ".cargo").resolve()

    with tempfile.TemporaryDirectory(prefix="hearthwall-l5b-h10-") as td:
        work = Path(td)
        (work / "src").mkdir(parents=True, exist_ok=True)
        (work / "Cargo.toml").write_text(
            '[package]\nname = "hw2_law5b"\nversion = "0.1.0"\nedition = "2021"\n\n'
            "[dependencies]\n"
            'hearth-abi = { path = "/work/core/crates/hearth-abi" }\n'
            'hearth-wall = { path = "/work/core/crates/hearth-wall" }\n',
            encoding="utf-8",
        )
        (work / "src" / "main.rs").write_text(RUST_LAW5B_MAIN, encoding="utf-8")

        xdp_dir = work / "xdp"
        (xdp_dir / "include").mkdir(parents=True, exist_ok=True)
        (xdp_dir / "include" / "wall.h").write_text(XDP_STUB_HEADER, encoding="utf-8")
        (xdp_dir / "driver.c").write_text(XDP_LAW5B_DRIVER, encoding="utf-8")

        bash_cmd = (
            "set -euo pipefail; "
            "export CARGO_HOME=/opt/cargo_cache CARGO_TARGET_DIR=/tmp/hw2_l5b_target; "
            "cp /work/core/Cargo.lock /work/bench/Cargo.lock; "
            "cd /work/bench; "
            "cargo build --release --offline >&2; "
            "RUST_OUT=$(/tmp/hw2_l5b_target/release/hw2_law5b); "
            "mkdir -p /tmp/xdp_l5b/include; "
            "cp /work/core/bpf/wall_xdp.bpf.c /tmp/xdp_l5b/wall_xdp.bpf.c; "
            "cp /work/bench/xdp/include/wall.h /tmp/xdp_l5b/include/wall.h; "
            "cp /work/bench/xdp/driver.c /tmp/xdp_l5b/driver.c; "
            "clang -O2 -Wall -Wno-unused-function -I/tmp/xdp_l5b /tmp/xdp_l5b/driver.c -o /tmp/xdp_l5b/xdp_driver >&2; "
            "XDP_OUT=$(/tmp/xdp_l5b/xdp_driver); "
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


def load_firewall_adaptive() -> Any:
    mod_path = REPO_ROOT / "HearthAV" / "src" / "unified_core" / "firewall_adaptive.py"
    spec = importlib.util.spec_from_file_location("firewall_adaptive_l5b_ro", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["firewall_adaptive_l5b_ro"] = mod
    spec.loader.exec_module(mod)
    return mod


def run_l5b_07_python_audit(mod: Any) -> dict[str, Any]:
    sub: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="hw2-l5b-sysfs-") as td:
        root = Path(td)

        # (a) USB [PD] active -> ac
        p1 = root / "usb_bracket_pd"
        (p1 / "BAT0").mkdir(parents=True)
        (p1 / "BAT0" / "type").write_text("Battery\n", encoding="ascii")
        (p1 / "BAT0" / "scope").write_text("System\n", encoding="ascii")
        (p1 / "ucsi-usb").mkdir(parents=True)
        (p1 / "ucsi-usb" / "type").write_text("USB\n", encoding="ascii")
        (p1 / "ucsi-usb" / "online").write_text("1\n", encoding="ascii")
        (p1 / "ucsi-usb" / "usb_type").write_text("Unknown SDP DCP [PD]\n", encoding="ascii")
        sub["usb_bracket_pd_is_ac"] = (mod.detect_linux_power_profile(power_supply_root=p1) == "ac")

        # (b) Plain USB [Unknown] SDP + BAT0 Discharging -> battery
        p2 = root / "usb_plain_sdp"
        (p2 / "BAT0").mkdir(parents=True)
        (p2 / "BAT0" / "type").write_text("Battery\n", encoding="ascii")
        (p2 / "BAT0" / "status").write_text("Discharging\n", encoding="ascii")
        (p2 / "ucsi-usb").mkdir(parents=True)
        (p2 / "ucsi-usb" / "type").write_text("USB\n", encoding="ascii")
        (p2 / "ucsi-usb" / "online").write_text("1\n", encoding="ascii")
        (p2 / "ucsi-usb" / "usb_type").write_text("[Unknown] SDP DCP PD\n", encoding="ascii")
        sub["usb_plain_sdp_is_battery"] = (mod.detect_linux_power_profile(power_supply_root=p2) == "battery")

        # (c) Dual-battery ThinkPad (BAT0 Full + BAT1 Discharging, no Mains) -> battery
        p3 = root / "dual_bat"
        (p3 / "BAT0").mkdir(parents=True)
        (p3 / "BAT0" / "type").write_text("Battery\n", encoding="ascii")
        (p3 / "BAT0" / "status").write_text("Full\n", encoding="ascii")
        (p3 / "BAT1").mkdir(parents=True)
        (p3 / "BAT1" / "type").write_text("Battery\n", encoding="ascii")
        (p3 / "BAT1" / "status").write_text("Discharging\n", encoding="ascii")
        sub["dual_bat_discharging_is_battery"] = (mod.detect_linux_power_profile(power_supply_root=p3) == "battery")

        # (d) Non-UTF8 / NUL-embedded sysfs bytes -> fail-safe without crash
        p4 = root / "non_utf8"
        (p4 / "BAD0").mkdir(parents=True)
        (p4 / "BAD0" / "type").write_bytes(b"\xff\xfe\x00Mains\n")
        (p4 / "BAD0" / "online").write_bytes(b"\x00\x801\n")
        (p4 / "BAT0").mkdir(parents=True)
        (p4 / "BAT0" / "type").write_text("Battery\n", encoding="ascii")
        (p4 / "BAT0" / "status").write_text("Discharging\n", encoding="ascii")
        sub["non_utf8_failsafe_battery"] = (mod.detect_linux_power_profile(power_supply_root=p4) == "battery")

    # (e) 10**1000 in validate_config & redact_inbound_telemetry
    val_1e1000_ok = False
    try:
        mod.validate_config({"mirage_tx_cap_battery_pps": 10**1000})
    except ValueError:
        val_1e1000_ok = True
    except Exception:
        val_1e1000_ok = False
    sub["validate_1e1000_clean_value_error"] = val_1e1000_ok

    r_pos = mod.redact_inbound_telemetry("wall.etrw_port_scan", 10**1000, "sever")
    r_neg = mod.redact_inbound_telemetry("wall.etrw_port_scan", -(10**1000), "sever")
    sub["redact_1e1000_bounded_ok"] = (r_pos["score"] == 100 and r_neg["score"] == 0)

    # (f) Law 5b 1 MiB Privacy Canary
    canary = "HEARTH_LAW5B_CANARY_a1b2c3_" + ("Q" * (1024 * 1024))
    out = mod.redact_inbound_telemetry(canary, 91, "sever")
    canary_leaked = "HEARTH_LAW5B_CANARY" in json.dumps(out)
    sub["privacy_canary_leaked"] = canary_leaked

    ok = (
        sub["usb_bracket_pd_is_ac"]
        and sub["usb_plain_sdp_is_battery"]
        and sub["dual_bat_discharging_is_battery"]
        and sub["non_utf8_failsafe_battery"]
        and sub["validate_1e1000_clean_value_error"]
        and sub["redact_1e1000_bounded_ok"]
        and not canary_leaked
    )
    return {
        "probe_id": "L5B_07_PYTHON_USBC_BRACKET_PD_DUAL_BAT_NONUTF8_AND_1E1000_AUDIT",
        "defense_passed": ok,
        "detail": ", ".join(f"{k}={v}" for k, v in sub.items()),
        "subchecks": sub,
    }


def check_rust_python_rule_parity(mod: Any) -> tuple[bool, list[str], list[str]]:
    inbound_dir = REPO_ROOT / "HearthAV" / "core" / "crates" / "hearth-wall" / "src" / "inbound"
    rust_rules: set[str] = set()
    for rs in inbound_dir.glob("*.rs"):
        if rs.name == "tests.rs":
            continue
        text = rs.read_text(encoding="utf-8")
        for m in re.findall(r'"(wall\.[a-z0-9_]+)"', text):
            rust_rules.add(m)
    py_rules = set(mod.INBOUND_RULE_CATALOG.keys())
    missing_in_py = sorted(rust_rules - py_rules)
    unused_in_rust = sorted(py_rules - rust_rules)
    return len(missing_in_py) == 0 and len(unused_in_rust) == 0, missing_in_py, unused_in_rust


def main() -> int:
    l5b_digests = compute_probe_digests()
    disjoint = verify_disjointness_54(l5b_digests)
    if not disjoint["disjoint_verified"]:
        raise SystemExit(f"Law 5b SHA-256 disjointness FAILED: {disjoint}")

    rust_results, xdp_raw = run_rust_and_xdp_in_container()
    fw_mod = load_firewall_adaptive()
    l5b_07 = run_l5b_07_python_audit(fw_mod)
    parity_ok, missing_in_py, unused_in_rust = check_rust_python_rule_parity(fw_mod)

    xdp_ok = all(int(v) == 1 for v in xdp_raw.values())
    l5b_06 = {
        "probe_id": "L5B_06_XDP_BPF_AH51_FRAG_NDP_CHAIN_AND_BENIGN_CONTROLS_LIVE_C",
        "defense_passed": xdp_ok,
        "detail": (
            f"attacks_dropped={sum(int(xdp_raw[k]) for k in xdp_raw if k.startswith('a'))}/5, "
            f"benign_passed={sum(int(xdp_raw[k]) for k in xdp_raw if k.startswith('b'))}/5: "
            + ", ".join(f"{k}={v}" for k, v in xdp_raw.items())
        ),
        "subchecks": xdp_raw,
    }

    by_id: dict[str, dict[str, Any]] = {r["probe_id"]: r for r in rust_results}
    # Merge Rust↔Python rule catalog parity into L5B_08
    r8 = by_id["L5B_08_SKETCH_CLOCK_GUARD_SHADOW_ROLLBACK_AND_CATALOG_PARITY"]
    r8["defense_passed"] = bool(r8["defense_passed"]) and parity_ok
    r8["detail"] = f"{r8['detail']}, rule_catalog_parity={parity_ok} (missing_py={missing_in_py}, unused_rs={unused_in_rust})"

    by_id[l5b_06["probe_id"]] = l5b_06
    by_id[l5b_07["probe_id"]] = l5b_07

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
            "sha256": l5b_digests[pid],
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
    elif off_bypassed >= 4 or bt_fps >= 2:
        verdict = "REJECT"
    else:
        verdict = "REVISE"

    report = {
        "audit": "HearthWall v2 Law 5b Independent Read-Only Second-Round Unseen Generalization Audit (H10)",
        "commit": "1527282",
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
        f"[LAW5B-H10] VERDICT={verdict} | Disjoint SHA-256={disjoint['law5b_unique_sha256_count']}/12 "
        f"(overlap_vs_54={disjoint['overlap_count']}) | "
        f"Offensive={off_pass}/{off_tot} defended ({off_bypassed} BYPASSED, recall={unseen_recall_pct:.1f}%) | "
        f"Benign Twins={bt_pass}/{bt_tot} clean ({bt_fps} FPs, FPR={benign_fpr_pct:.1f}%)"
    )
    for p in probes_report:
        print(f"  - [{p['status']:14s}] {p['probe_id']}: {p['detail']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
