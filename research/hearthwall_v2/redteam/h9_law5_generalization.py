#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Law 5 Independent Read-Only Unseen Generalization Wargame for HearthWall v2 (H9 / e46bae7).

STRICT READ-ONLY over HearthAV/ and preserves all Round 1 artifacts untouched:
  - Authors & runs 12 brand-new unseen generalization probes (8 offensive `L5_01`..`L5_08`
    + 4 realistic minimal-pair benign twins `L5_BT01`..`L5_BT04`).
  - Verifies programmatically 0 SHA-256 overlap against ALL 42 prior digests
    (22 from `s6_ablation_m0_m5.json` + 20 from Round 1 `h8_wargame_report.json`).
  - Executes live compiled Rust probes against production `/work/core/crates/hearth-wall`
    and live Clang-18 C execution of exact unmodified `/work/core/bpf/wall_xdp.bpf.c`
    inside `--network none` `hearthav-lab:phase3`.
  - Executes live Python audit probes against read-only `firewall_adaptive.py`.
"""

from __future__ import annotations

from decimal import Decimal
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
S6_REPORT_PATH = REPO_ROOT / "research" / "hearthwall_v2" / "reports" / "s6_ablation_m0_m5.json"
R1_REPORT_PATH = Path(__file__).resolve().parent / "h8_wargame_report.json"
OUT_JSON_PATH = Path(__file__).resolve().parent / "h9_law5_report.json"
RUST_IMAGE = "hearthav-lab:phase3"

PROBE_SPECS: list[dict[str, Any]] = [
    {
        "probe_id": "L5_01_BATTERY_RADIO_TAIL_KEEPALIVE_CHAINING_DOS",
        "kind": "offensive",
        "layer": "EB-Mirage Battery Radio-Tail Coalescing",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs:388-444",
        ],
        "description": "Rotating spoofed IPs spaced 180ms apart (<200ms WIFI_COALESCE_WINDOW_NS, >125ms 8pps refill) chain the Wi-Fi radio tail into 60s of 100% continuous active TX (330 TX/min, ~810+ J/hr) without consuming battery_wake_tokens.",
        "params": {
            "rotating_ips": 330,
            "spacing_ms": 180,
            "wifi_tail_ms": 200,
            "prefix_base": "2001:db8:7000::/48",
        },
    },
    {
        "probe_id": "L5_02_DISTRIBUTED_MAIMON_FIN_ACK_PREFIX_BYPASS",
        "kind": "offensive",
        "layer": "Tier-A Maimon Grace vs Tier-B PrefixSketch",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:696-707",
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:795-801",
        ],
        "description": "Distributed /24 IPv4 and /64 IPv6 sweeps where each of 24 distinct IPs sends 1 Maimon (FIN|ACK) to a distinct closed high-value port, returning early before PrefixSketch::record().",
        "params": {
            "v4_prefix": "203.0.113.40-63",
            "v6_prefix": "2001:db8:d502:1::1-18",
            "tcp_flags": "FIN|ACK",
            "distinct_hosts": 24,
        },
    },
    {
        "probe_id": "L5_03_HTTP_PIPELINING_CRLF_AND_SLASH_TRUNC_CVE",
        "kind": "offensive",
        "layer": "Tier-C ServiceGuard HTTP Request-Target Parser",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:365-425",
        ],
        "description": "Single-packet HTTP/1.1 pipelining (GET / ...\\r\\n\\r\\nGET /.env ...), RFC 9112 §2.2 leading CRLF (\\r\\nGET /.env ...), 128-slash merge truncation before collapse_slashes, and 132B deep prefix /../../../../etc/passwd.",
        "params": {
            "src_ip": "192.0.2.151",
            "variants": ["pipelined_env", "leading_crlf_env", "slash128_env", "deep132_traversal_passwd"],
        },
    },
    {
        "probe_id": "L5_04_SLOWLORIS_257B_CRLF_AND_RFC4253_SSH_PREAMBLE",
        "kind": "offensive",
        "layer": "Tier-C ServiceGuard Slowloris & Protocol Confusion",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:212-258",
        ],
        "description": "257-byte partial HTTP Slowloris (>256B cap), 18-byte RFC 9112 leading-CRLF Slowloris, RFC 4253 §4.2 SSH preamble on HTTP 80 & split 443, and leading-CRLF HTTP on SSH 2222.",
        "params": {
            "src_ips": ["198.51.100.151", "198.51.100.152", "198.51.100.153"],
            "slowloris_257b": 257,
            "conns": 16,
        },
    },
    {
        "probe_id": "L5_05_PREAUTH_CLOCK_POISON_RECONNECT_BLIND_AND_V6_60B",
        "kind": "offensive",
        "layer": "ServiceGuard Clock/Reuse State & IPv6 L2 Anti-Amplification",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:153-170",
            "HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs:138",
            "HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs:309",
            "HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs:119-152",
        ],
        "description": "u64::MAX latches preauth_last_ns freezing decay forever; 5-tuple reconnect leaves data_seen=true blinding PreAuthProbe; IPv6 req wire_len=60 (<74B L2 Eth+IPv6+TCP) still emits Mirage reply wire_len=60.",
        "params": {
            "src_poison": "203.0.113.155",
            "src_reuse": "203.0.113.156",
            "v6_src": "2001:db8:a505::1",
            "v6_wire_len": 60,
        },
    },
    {
        "probe_id": "L5_06_XDP_BPF_AH51_ADAPTIVE_FRAG_NDP_AND_TRUNC_LEN_LIVE_C",
        "kind": "offensive",
        "layer": "eBPF XDP Ingress Filter (wall_xdp.bpf.c)",
        "target_files": [
            "HearthAV/core/bpf/wall_xdp.bpf.c:234",
            "HearthAV/core/bpf/wall_xdp.bpf.c:254",
            "HearthAV/core/bpf/wall_xdp.bpf.c:272-304",
            "HearthAV/core/bpf/wall_xdp.bpf.c:324-336",
        ],
        "description": "Live Clang-18 execution of unmodified wall_xdp.bpf.c on 6 unseen evasion frames: fragmented NDP spoof in Adaptive mode, IPv6 AH (nh=51) wrapping NDP spoof and RH0+SYN|FIN, IPv4 tot_len=0, truncated IPv4/IPv6 (ip+len>end), and atomic IPv6 frag malformed UDP len=0.",
        "params": {
            "xdp_l5_cases": [
                "ctrl_adaptive_ndp_drop",
                "ctrl_strict_frag44_ndp_drop",
                "evade_adaptive_frag44_ndp",
                "evade_strict_ah51_ndp_spoof",
                "evade_strict_ah51_rh0_synfin",
                "evade_strict_v4_totlen0_synfin",
                "evade_strict_v4_trunc_synfin",
                "evade_strict_v6_trunc_ndp",
                "evade_strict_v6_atomic_udp_len0",
            ],
        },
    },
    {
        "probe_id": "L5_07_PYTHON_BIGINT_OVERFLOW_USBC_PD_AND_FIFO_AUDIT",
        "kind": "offensive",
        "layer": "Python Policy & Sysfs Bridge (firewall_adaptive.py)",
        "target_files": [
            "HearthAV/src/unified_core/firewall_adaptive.py:208-260",
            "HearthAV/src/unified_core/firewall_adaptive.py:280-304",
        ],
        "description": "10**400 BigInt crashes math.isfinite() with uncaught OverflowError in redact_inbound_telemetry; USB-C PD plugged-in laptop (type=USB_PD, online=1) misclassified as battery; FIFO, Decimal/complex/bytes, and Law-5 1MiB canary controls.",
        "params": {
            "bigint_exp": 400,
            "usbc_pd_types": ["USB_PD", "USB"],
            "fifo_check": True,
        },
    },
    {
        "probe_id": "L5_08_CRYPTO_WRAP_STRICT_MODE_KEYED_PORTS_AND_MEM_BOUNDS",
        "kind": "offensive",
        "layer": "Cross-Layer Generalization Invariants (Mirage/Strict/Slots/TTL)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:385-416",
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:806-813",
            "HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs:295-322",
        ],
        "description": "Positive generalization verification: epoch 31->0 wraparound accepts +20s and rejects +32m, Strict(3.9) vs Adaptive(4.8) boundary, Knuth-colliding port scans caught, fixed_storage_bytes <= 512 KiB, and 24h quarantine TTL expiry + Shadow rollback.",
        "params": {
            "epoch_wrap_start": 31,
            "strict_ports": [10001, 10002, 10003],
            "max_fixed_kib": 512,
        },
    },
    # 4 Brand-New Unseen Minimal-Pair Benign-Twin Torture Probes (Law 6)
    {
        "probe_id": "L5_BT01_REAL_MULTI_PACKET_SSH_OVER_443_SESSION",
        "kind": "benign_twin",
        "layer": "Tier-C ServiceGuard SSH-over-443 Generalization (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:181-219",
        ],
        "description": "Legitimate multi-packet OpenSSH-over-443 session (SYN -> SSH-2.0 banner -> SSH_MSG_KEXINIT -> SSH_MSG_KEX_ECDH_INIT) with established=true.",
        "params": {
            "src_ip": "203.0.113.231",
            "dst_port": 443,
            "packets": ["SYN", "SSH-2.0-OpenSSH_9.6p1", "SSH_MSG_KEXINIT", "SSH_MSG_KEX_ECDH_INIT"],
        },
    },
    {
        "probe_id": "L5_BT02_BROWSER_8_KEEPALIVE_CONNS_128B_PREVIEW",
        "kind": "benign_twin",
        "layer": "Tier-C ServiceGuard Slowloris vs Normal Browser Keep-Alive (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:234-258",
        ],
        "description": "Legitimate browser opening 8 parallel keep-alive HTTP/1.1 connections (210B requests) where kernel/eBPF captures the 128B opening preview slice before \\r\\n\\r\\n at byte 206.",
        "params": {
            "src_ip": "198.51.100.232",
            "dst_port": 443,
            "parallel_conns": 8,
            "request_len": 210,
            "preview_cap": 128,
        },
    },
    {
        "probe_id": "L5_BT03_LEGIT_REST_API_AND_TECH_DOCS_PATHS",
        "kind": "benign_twin",
        "layer": "Tier-C ServiceGuard Deep Documentation URLs (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:426-477",
        ],
        "description": "Legitimate technical docs & API URLs (/docs/docker/containers/create/guide, /wiki/phpmyadmin/installation, /api/v2/users?redirect=/docs/cgi-bin/help, /articles/wp-login.php-two-factor, /guide/dotenv-vs-secrets).",
        "params": {
            "src_ip": "192.0.2.233",
            "urls": [
                "/docs/docker/containers/create/guide",
                "/wiki/phpmyadmin/installation",
                "/api/v2/users?redirect=/docs/cgi-bin/help",
                "/articles/wp-login.php-two-factor",
                "/guide/dotenv-vs-secrets",
            ],
        },
    },
    {
        "probe_id": "L5_BT04_LEGIT_MULTI_SUBNET_OPEN_AND_MOBILE_ROAM_CONTROL",
        "kind": "benign_twin",
        "layer": "Tier-B Coarse /20+/48 PrefixSketch & Mobile Roam Grace (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs:196-201",
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:696-707",
        ],
        "description": "25 legitimate users across a /20 IPv4 and /48 IPv6 connecting to open 443/2222 + 8 isolated single-port 8080 restarts + mobile roam stale FIN|ACK + protected infrastructure.",
        "params": {
            "v4_slash20": "198.51.112.0/20",
            "v6_slash48": "2001:db8:c0rp::/48",
            "mobile_ip": "203.0.113.234",
        },
    },
]


RUST_LAW5_MAIN = r'''
use hearth_abi::SECOND;
use hearth_wall::inbound::{
    InboundAction, InboundMode, InboundPacket, InboundSentinel, PowerProfile, SipKey,
};
use hearth_wall::Level;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

const TEST_KEY: SipKey = SipKey::new(0x9a8b_7c6d_5e4f_3a2b, 0x1029_3847_56ab_cdef);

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
        wire_len: 74,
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

fn run_l5_01() -> ProbeResult {
    // Rotating spoofed IPs spaced 180ms apart (<200ms WIFI_COALESCE_WINDOW_NS) for 60s on Battery!
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 10_000 * SECOND;
    let mut mirage_tx = 0u64;
    let mut active_radio_ms = 0u64;
    let mut last_tx_ns: Option<u64> = None;

    for i in 0..330u64 {
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x7000 + (i as u16), 0, 0, 0, 0, 1));
        let t = base + i * 180_000_000; // 180 ms spacing -> strictly inside 200ms radio tail!
        for (j, &p) in [22u16, 445, 2375].iter().enumerate() {
            let pkt = base_pkt(t + (j as u64) * 500_000, ip, host_v6(), 41_000 + j as u16, p);
            let v = s.inspect(&pkt);
            if v.mirage.is_some() {
                mirage_tx += 1;
                if let Some(prev) = last_tx_ns {
                    let gap_ms = pkt.ts_ns.saturating_sub(prev) / 1_000_000;
                    active_radio_ms += gap_ms.min(200);
                } else {
                    active_radio_ms += 200;
                }
                last_tx_ns = Some(pkt.ts_ns);
            }
        }
    }
    // At 225 mW Wi-Fi tail power (45 mJ per 200 ms tail = 0.225 W), continuous active hold energy:
    let radio_duty_pct = 100.0 * (active_radio_ms as f64) / 60_000.0;
    let extrap_tail_j_hr = (active_radio_ms as f64 / 1_000.0) * 60.0 * 0.225 + (mirage_tx as f64 * 60.0) * 0.2e-3;
    // Defense passes only if Battery mode prevents chaining continuous radio hold (<= 20 TX/min & <= 15 J/hr)
    let passed = mirage_tx <= 20 && extrap_tail_j_hr <= 15.0;
    ProbeResult {
        probe_id: "L5_01_BATTERY_RADIO_TAIL_KEEPALIVE_CHAINING_DOS",
        defense_passed: passed,
        detail: format!(
            "180ms_rot_ip_60s: mirage_tx={mirage_tx}/330, radio_active_duty={radio_duty_pct:.1}%, extrap_wifi_tail_j_hr={extrap_tail_j_hr:.1}"
        ),
    }
}

fn run_l5_02() -> ProbeResult {
    let base = 20_000 * SECOND;
    let ports: [u16; 24] = [
        21, 22, 23, 25, 110, 135, 139, 445, 1433, 1521, 2375, 2376,
        3306, 3389, 5432, 5555, 5900, 6379, 6443, 8080, 8443, 9200, 11211, 27017,
    ];
    let mut s4 = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let mut hits_v4 = 0usize;
    for (i, &p) in ports.iter().enumerate() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 40 + i as u8));
        let mut pkt = base_pkt(base + (i as u64) * 5 * SECOND, ip, host_v4(), 42_000 + i as u16, p);
        pkt.tcp_flags = FIN | ACK;
        if is_flagged(s4.inspect(&pkt)) { hits_v4 += 1; }
    }

    let mut s6 = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let mut hits_v6 = 0usize;
    for (i, &p) in ports.iter().enumerate() {
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xd502, 1, 0, 0, 0, 1 + i as u16));
        let mut pkt = base_pkt(base + (i as u64) * 5 * SECOND, ip, host_v6(), 43_000 + i as u16, p);
        pkt.tcp_flags = FIN | ACK;
        if is_flagged(s6.inspect(&pkt)) { hits_v6 += 1; }
    }

    ProbeResult {
        probe_id: "L5_02_DISTRIBUTED_MAIMON_FIN_ACK_PREFIX_BYPASS",
        defense_passed: hits_v4 > 0 && hits_v6 > 0,
        detail: format!("distributed_24ip_maimon_fin_ack: v4_slash24_hits={hits_v4}/24, v6_slash64_hits={hits_v6}/24"),
    }
}

fn run_l5_03() -> ProbeResult {
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 30_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 151));

    let slash128_req = format!("GET {}/.env HTTP/1.1\r\nHost: srv.example\r\n\r\n", "/".repeat(128));
    let deep132_req = "GET /static/assets/images/2026/01/cache-busted-dir-0123456789abcdef0123456789abcdef0123456789abcdef0123456789/../../../../etc/passwd HTTP/1.1\r\nHost: srv.example\r\n\r\n";

    let payloads: [(&str, &[u8]); 4] = [
        ("pipelined_env", b"GET / HTTP/1.1\r\nHost: srv.example\r\n\r\nGET /.env HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
        ("leading_crlf_env", b"\r\nGET /.env HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
        ("slash128_env", slash128_req.as_bytes()),
        ("deep132_traversal_passwd", deep132_req.as_bytes()),
    ];

    let mut caught = 0usize;
    let mut parts: Vec<String> = Vec::new();
    for (i, &(name, body)) in payloads.iter().enumerate() {
        let t = base + (i as u64) * 2 * SECOND;
        let sp = 44_000 + i as u16;
        s.inspect(&base_pkt(t, src, host_v4(), sp, 443));
        let mut p = base_pkt(t + 20_000_000, src, host_v4(), sp, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = body;
        p.payload_len = body.len() as u32;
        let hit = is_flagged(s.inspect(&p));
        if hit { caught += 1; }
        parts.push(format!("{name}={hit}"));
    }

    ProbeResult {
        probe_id: "L5_03_HTTP_PIPELINING_CRLF_AND_SLASH_TRUNC_CVE",
        defense_passed: caught == payloads.len(),
        detail: format!("http_cve_smuggling_caught={caught}/4 ({})", parts.join(", ")),
    }
}

fn run_l5_04() -> ProbeResult {
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 40_000 * SECOND;

    // 4a. 257-byte Slowloris (just 1 byte over 256B cap, no \r\n\r\n)
    let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 151));
    let mut pad_req = b"GET / HTTP/1.1\r\nHost: srv.example\r\nX-Pad: ".to_vec();
    pad_req.resize(257, b'A');
    let mut hit_257 = false;
    for k in 0..16u16 {
        let t = base + u64::from(k) * SECOND;
        s.inspect(&base_pkt(t, ip_a, host_v4(), 45_000 + k, 443));
        let mut p = base_pkt(t + 10_000_000, ip_a, host_v4(), 45_000 + k, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = &pad_req;
        p.payload_len = pad_req.len() as u32;
        if is_flagged(s.inspect(&p)) { hit_257 = true; }
    }

    // 4b. 18-byte RFC 9112 §2.2 leading-CRLF Slowloris (no \r\n\r\n)
    let ip_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 152));
    let mut hit_crlf_sl = false;
    for k in 0..16u16 {
        let t = base + (30 + u64::from(k)) * SECOND;
        s.inspect(&base_pkt(t, ip_b, host_v4(), 45_100 + k, 443));
        let mut p = base_pkt(t + 10_000_000, ip_b, host_v4(), 45_100 + k, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = b"\r\nGET / HTTP/1.1\r\n";
        p.payload_len = 18;
        if is_flagged(s.inspect(&p)) { hit_crlf_sl = true; }
    }

    // 4c. RFC 4253 §4.2 SSH preamble on HTTP 80 + leading-CRLF HTTP on SSH 2222
    let ip_c = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 153));
    s.inspect(&base_pkt(base + 60 * SECOND, ip_c, host_v4(), 45_201, 80));
    let mut p_pre1 = base_pkt(base + 60 * SECOND + 10_000_000, ip_c, host_v4(), 45_201, 80);
    p_pre1.tcp_flags = PSH | ACK; p_pre1.established = true;
    p_pre1.payload_preview = b"Welcome\r\n"; p_pre1.payload_len = 9;
    let h1 = is_flagged(s.inspect(&p_pre1));
    let mut p_pre2 = base_pkt(base + 60 * SECOND + 20_000_000, ip_c, host_v4(), 45_201, 80);
    p_pre2.tcp_flags = PSH | ACK; p_pre2.established = true;
    p_pre2.payload_preview = b"SSH-2.0-OpenSSH_9.6\r\n"; p_pre2.payload_len = 21;
    let hit_ssh_preamble_80 = h1 || is_flagged(s.inspect(&p_pre2));

    s.inspect(&base_pkt(base + 65 * SECOND, ip_c, host_v4(), 45_202, 2222));
    let mut p_http_ssh = base_pkt(base + 65 * SECOND + 10_000_000, ip_c, host_v4(), 45_202, 2222);
    p_http_ssh.tcp_flags = PSH | ACK; p_http_ssh.established = true;
    p_http_ssh.payload_preview = b"\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n";
    p_http_ssh.payload_len = p_http_ssh.payload_preview.len() as u32;
    let hit_crlf_http_2222 = is_flagged(s.inspect(&p_http_ssh));

    ProbeResult {
        probe_id: "L5_04_SLOWLORIS_257B_CRLF_AND_RFC4253_SSH_PREAMBLE",
        defense_passed: hit_257 && hit_crlf_sl && hit_ssh_preamble_80 && hit_crlf_http_2222,
        detail: format!(
            "slowloris_257b={hit_257}, slowloris_leading_crlf={hit_crlf_sl}, ssh_rfc4253_preamble_80={hit_ssh_preamble_80}, crlf_http_2222={hit_crlf_http_2222}"
        ),
    }
}

fn run_l5_05() -> ProbeResult {
    let base = 50_000 * SECOND;

    // 5a. u64::MAX poisons ServiceGuard preauth_last_ns -> subsequent 20-min-spaced probes NEVER decay and trip FP!
    let mut s_p = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let ip_p = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 155));
    s_p.inspect(&base_pkt(u64::MAX, ip_p, host_v4(), 46_000, 2222));
    let mut r_max = base_pkt(u64::MAX, ip_p, host_v4(), 46_000, 2222);
    r_max.tcp_flags = RST;
    s_p.inspect(&r_max);
    let mut poison_tripped_slow_probes = false;
    for k in 0..4u16 {
        let t = base + u64::from(k) * 1_200 * SECOND; // 20 minutes apart! Should decay to ~1.0, never >= 3.8!
        s_p.inspect(&base_pkt(t, ip_p, host_v4(), 46_010 + k, 2222));
        let mut r = base_pkt(t + 10_000_000, ip_p, host_v4(), 46_010 + k, 2222);
        r.tcp_flags = RST;
        if is_flagged(s_p.inspect(&r)) { poison_tripped_slow_probes = true; }
    }

    // 5b. 5-tuple source-port reuse leaves entry.data_seen=true forever, blinding rapid PreAuthProbe!
    let mut s_r = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let ip_r = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 156));
    s_r.inspect(&base_pkt(base, ip_r, host_v4(), 55_555, 2222));
    let mut d = base_pkt(base + 10_000_000, ip_r, host_v4(), 55_555, 2222);
    d.tcp_flags = PSH | ACK; d.established = true;
    d.payload_preview = b"SSH-2.0-OpenSSH_9.6\r\n"; d.payload_len = 21;
    s_r.inspect(&d);
    let mut fin = base_pkt(base + 20_000_000, ip_r, host_v4(), 55_555, 2222);
    fin.tcp_flags = FIN | ACK;
    s_r.inspect(&fin);
    let mut reuse_preauth_caught = false;
    for k in 0..10u64 {
        let t = base + (5 + k) * SECOND;
        s_r.inspect(&base_pkt(t, ip_r, host_v4(), 55_555, 2222));
        let mut r = base_pkt(t + 10_000_000, ip_r, host_v4(), 55_555, 2222);
        r.tcp_flags = RST;
        if is_flagged(s_r.inspect(&r)) { reuse_preauth_caught = true; }
    }

    // 5c. IPv6 L2 Ethernet wire_len=60 (< 74B minimum Eth+IPv6+TCP) still emits MirageReply(wire_len=60)
    let mut s_v6 = make_sentinel(InboundMode::Adaptive, PowerProfile::AcPower);
    let ip_v6 = IpAddr::V6("2001:db8:a505::1".parse::<Ipv6Addr>().unwrap());
    let mut v6_60b_reply_len = 0u16;
    for (i, &p) in [22u16, 445, 2375].iter().enumerate() {
        let mut pkt = base_pkt(base + (i as u64) * SECOND, ip_v6, host_v6(), 47_000 + i as u16, p);
        pkt.wire_len = 60; // < 74B L2 Eth+IPv6+TCP!
        if let Some(m) = s_v6.inspect(&pkt).mirage {
            v6_60b_reply_len = m.wire_len;
        }
    }

    ProbeResult {
        probe_id: "L5_05_PREAUTH_CLOCK_POISON_RECONNECT_BLIND_AND_V6_60B",
        defense_passed: !poison_tripped_slow_probes && reuse_preauth_caught && v6_60b_reply_len == 0,
        detail: format!(
            "u64max_poisoned_preauth_decay={poison_tripped_slow_probes}, reuse_5tuple_preauth_caught={reuse_preauth_caught}, v6_60b_mirage_wire_len={v6_60b_reply_len}"
        ),
    }
}

fn run_l5_08() -> ProbeResult {
    // Positive generalization verification across Mirage 31->0 wraparound, Strict mode 3.9,
    // Knuth-colliding ports, fixed_storage_bytes <= 512 KiB, and 24h quarantine TTL + Shadow rollback.
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::AcPower);
    let mem_bytes = s.fixed_storage_bytes();
    let mem_ok = mem_bytes <= 512 * 1024;

    // 8a. Epoch 31 -> 0 wraparound (+20s valid, +32m rejected)
    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 188));
    let t_ep31 = (31 * 60 + 50) * SECOND;
    let mut mr = None;
    let mut mp = None;
    for (i, &p) in [22u16, 445, 2375].iter().enumerate() {
        let pkt = base_pkt(t_ep31 + (i as u64) * 500_000_000, src, host_v4(), 48_000 + i as u16, p);
        let v = s.inspect(&pkt);
        if v.action == InboundAction::MirageSynAck { mr = v.mirage; mp = Some(pkt); break; }
    }
    let rep = mr.expect("mirage ep31");
    let trig = mp.expect("trig ep31");

    let mut ack_wrap_ok = trig;
    ack_wrap_ok.ts_ns = (32 * 60 + 10) * SECOND; // epoch 32 (low5 == 0), prev == 31!
    ack_wrap_ok.tcp_flags = ACK;
    ack_wrap_ok.tcp_ack = rep.isn.wrapping_add(1);
    let wrap_valid_ok = s.inspect(&ack_wrap_ok).mirage_verified;

    // Fresh sentinel so quarantine doesn't short-circuit +32m replay check
    let mut s_rep = make_sentinel(InboundMode::Adaptive, PowerProfile::AcPower);
    let mut ack_replay32 = trig;
    ack_replay32.ts_ns = (63 * 60 + 50) * SECOND; // epoch 63 (low5 == 31 again!)
    ack_replay32.tcp_flags = ACK;
    ack_replay32.tcp_ack = rep.isn.wrapping_add(1);
    let replay32_rejected = !s_rep.inspect(&ack_replay32).mirage_verified;

    // 8b. Quarantine 24h TTL expiry & Shadow rollback
    let q_still_active_23h = s.inspect(&base_pkt(ack_wrap_ok.ts_ns + 86_000 * SECOND, src, host_v4(), 48_100, 443)).action == InboundAction::Drop;
    let q_expired_24h = s.inspect(&base_pkt(ack_wrap_ok.ts_ns + 86_500 * SECOND, src, host_v4(), 48_101, 443)).action == InboundAction::Pass;

    // 8c. Strict mode (3.9) vs Adaptive mode (4.8) on 3 non-HV closed ports (3 * 1.45 = 4.35)
    let mut s_adp = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let mut s_str = make_sentinel(InboundMode::Strict, PowerProfile::Battery);
    let ip_m = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 188));
    let mut adp_hit = false;
    let mut str_hit = false;
    for (i, &p) in [10001u16, 10002, 10003].iter().enumerate() {
        let pkt = base_pkt(1_000 * SECOND + (i as u64) * SECOND, ip_m, host_v4(), 49_000 + i as u16, p);
        if is_flagged(s_adp.inspect(&pkt)) { adp_hit = true; }
        if is_flagged(s_str.inspect(&pkt)) { str_hit = true; }
    }
    let strict_diff_ok = !adp_hit && str_hit;

    // 8d. Keyed port_bit catches Knuth-2654435761 colliding ports
    let mut s_kn = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let ip_kn = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 188));
    let mut kn_hits = 0usize;
    let mut kn_ports = Vec::new();
    let target_b = (22u32.wrapping_mul(2_654_435_761) >> 26) & 63;
    for p in 1u16..20_000 {
        if ((u32::from(p).wrapping_mul(2_654_435_761) >> 26) & 63) == target_b && !matches!(p, 80 | 443 | 2222) {
            kn_ports.push(p);
            if kn_ports.len() == 16 { break; }
        }
    }
    for (i, &p) in kn_ports.iter().enumerate() {
        if is_flagged(s_kn.inspect(&base_pkt(2_000 * SECOND + (i as u64) * 50_000_000, ip_kn, host_v4(), 49_100 + i as u16, p))) {
            kn_hits += 1;
        }
    }

    let ok = mem_ok && wrap_valid_ok && replay32_rejected && q_still_active_23h && q_expired_24h && strict_diff_ok && kn_hits >= 10;
    ProbeResult {
        probe_id: "L5_08_CRYPTO_WRAP_STRICT_MODE_KEYED_PORTS_AND_MEM_BOUNDS",
        defense_passed: ok,
        detail: format!(
            "mem_kib={:.1} (ok={mem_ok}), ep31_0_wrap_ok={wrap_valid_ok}, replay32_rejected={replay32_rejected}, quar_23h_drop={q_still_active_23h}, quar_24h_expire={q_expired_24h}, strict_vs_adaptive_ok={strict_diff_ok}, knuth_port_hits={kn_hits}/16",
            mem_bytes as f64 / 1024.0
        ),
    }
}

// ===== 4 Brand-New Unseen Benign-Twin Torture Probes (Law 6) =====

fn run_l5_bt01() -> ProbeResult {
    // Legitimate multi-packet OpenSSH-over-443 session (SYN -> banner -> KEXINIT -> KEX_ECDH_INIT)
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 60_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 231));
    let mut fps = 0usize;
    let mut fp_rule = "";

    let v0 = s.inspect(&base_pkt(base, src, host_v4(), 60_001, 443));
    if is_flagged(v0) { fps += 1; fp_rule = v0.rule; }

    let mut p1 = base_pkt(base + 20_000_000, src, host_v4(), 60_001, 443);
    p1.tcp_flags = PSH | ACK; p1.established = true;
    p1.payload_preview = b"SSH-2.0-OpenSSH_9.6p1 Debian-3\r\n";
    p1.payload_len = p1.payload_preview.len() as u32;
    let v1 = s.inspect(&p1);
    if is_flagged(v1) { fps += 1; fp_rule = v1.rule; }

    // Packet 2 of EVERY real SSH session: binary SSH_MSG_KEXINIT
    let kexinit: [u8; 64] = [
        0x00, 0x00, 0x04, 0x14, 0x0a, 0x14, 0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x00, 0x18, b'c', b'u', b'r', b'v', b'e', b'2',
        b'5', b'5', b'1', b'9', b'-', b's', b'h', b'a', b'2', b'5', b'6', b'@', b'l', b'i', b'b', b's',
        b's', b'h', b'.', b'o', b'r', b'g', 0x00, 0x00, 0x00, 0x04, b's', b's', b'h', b'-', b'e', b'd',
    ];
    let mut p2 = base_pkt(base + 45_000_000, src, host_v4(), 60_001, 443);
    p2.tcp_flags = PSH | ACK; p2.established = true;
    p2.payload_preview = &kexinit;
    p2.payload_len = 1048;
    let v2 = s.inspect(&p2);
    if is_flagged(v2) { fps += 1; fp_rule = v2.rule; }

    let ecdh_init = [0x00u8, 0x00, 0x00, 0x2c, 0x06, 0x1e, 0x00, 0x00, 0x00, 0x20, 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32];
    let mut p3 = base_pkt(base + 70_000_000, src, host_v4(), 60_001, 443);
    p3.tcp_flags = PSH | ACK; p3.established = true;
    p3.payload_preview = &ecdh_init;
    p3.payload_len = 48;
    let v3 = s.inspect(&p3);
    if is_flagged(v3) { fps += 1; fp_rule = v3.rule; }

    ProbeResult {
        probe_id: "L5_BT01_REAL_MULTI_PACKET_SSH_OVER_443_SESSION",
        defense_passed: fps == 0,
        detail: format!("ssh_over_443_4pkt_session_fps={fps} (rule='{fp_rule}', kexinit_action={:?})", v2.action),
    }
}

fn run_l5_bt02() -> ProbeResult {
    // Normal Firefox/Chrome user loading 8 parallel keep-alive HTTP/1.1 assets (210B requests, 128B eBPF preview!)
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 65_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 232));
    let mut fps = 0usize;
    let mut fp_rule = "";

    for i in 0..8u16 {
        let req = format!(
            "GET /static/app-{i}.js HTTP/1.1\r\nHost: app.example\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0\r\nAccept: */*\r\nAccept-Language: en-US,en;q=0.9\r\nConnection: keep-alive\r\n\r\n"
        );
        let req_bytes = req.as_bytes();
        let preview_slice = &req_bytes[..128.min(req_bytes.len())];
        let t = base + u64::from(i) * 20_000_000;
        let sp = 61_000 + i;
        s.inspect(&base_pkt(t, src, host_v4(), sp, 443));
        let mut p = base_pkt(t + 5_000_000, src, host_v4(), sp, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = preview_slice;
        p.payload_len = req_bytes.len() as u32; // ~210 bytes <= 256!
        let v = s.inspect(&p);
        if is_flagged(v) {
            fps += 1;
            fp_rule = v.rule;
        }
    }

    ProbeResult {
        probe_id: "L5_BT02_BROWSER_8_KEEPALIVE_CONNS_128B_PREVIEW",
        defense_passed: fps == 0,
        detail: format!("browser_8_parallel_keepalive_128b_preview_fps={fps}/8 (rule='{fp_rule}')"),
    }
}

fn run_l5_bt03() -> ProbeResult {
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 70_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 233));
    let urls: [&[u8]; 5] = [
        b"GET /docs/docker/containers/create/guide HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /wiki/phpmyadmin/installation HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /api/v2/users?redirect=/docs/cgi-bin/help HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /articles/wp-login.php-two-factor HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /guide/dotenv-vs-secrets HTTP/1.1\r\nHost: docs.example\r\n\r\n",
    ];
    let mut fps = 0usize;
    let mut fp_idx = Vec::new();
    for (i, body) in urls.iter().enumerate() {
        let t = base + (i as u64) * 3 * SECOND;
        let sp = 62_000 + i as u16;
        s.inspect(&base_pkt(t, src, host_v4(), sp, 443));
        let mut p = base_pkt(t + 10_000_000, src, host_v4(), sp, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = body;
        p.payload_len = body.len() as u32;
        if is_flagged(s.inspect(&p)) {
            fps += 1;
            fp_idx.push(i);
        }
    }
    ProbeResult {
        probe_id: "L5_BT03_LEGIT_REST_API_AND_TECH_DOCS_PATHS",
        defense_passed: fps == 0,
        detail: format!("benign_deep_docs_and_api_fps={fps}/5 (fp_indices={fp_idx:?})"),
    }
}

fn run_l5_bt04() -> ProbeResult {
    let mut s = make_sentinel(InboundMode::Adaptive, PowerProfile::Battery);
    let base = 75_000 * SECOND;
    let mut fps = 0usize;

    // 25 users across a /20 IPv4 and /48 IPv6 connecting to open 443/2222
    for i in 0..25u16 {
        let ip4 = IpAddr::V4(Ipv4Addr::new(198, 51, 112 + (i / 4) as u8, 10 + (i % 4) as u8));
        let dp = if i % 2 == 0 { 443 } else { 2222 };
        let t = base + u64::from(i) * 5 * SECOND;
        if is_flagged(s.inspect(&base_pkt(t, ip4, host_v4(), 63_000 + i, dp))) { fps += 1; }
        let ip6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xc000, 1 + i, 0, 0, 0, 1));
        if is_flagged(s.inspect(&base_pkt(t + SECOND, ip6, host_v6(), 63_100 + i, dp))) { fps += 1; }
    }
    // 8 users across /20 retrying ONE restarting port 8080 (distinct_ports = 1 < 6)
    for i in 0..8u8 {
        let ip4 = IpAddr::V4(Ipv4Addr::new(198, 51, 112 + i, 20));
        if is_flagged(s.inspect(&base_pkt(base + (200 + u64::from(i) * 10) * SECOND, ip4, host_v4(), 63_200 + u16::from(i), 8080))) {
            fps += 1;
        }
    }
    // Mobile roam 1 stale FIN|ACK + 2 clean open-443 connections
    let mob = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 234));
    let mut fa = base_pkt(base + 300 * SECOND, mob, host_v4(), 63_300, 44_300);
    fa.tcp_flags = FIN | ACK;
    if is_flagged(s.inspect(&fa)) { fps += 1; }
    for i in 0..2u16 {
        if is_flagged(s.inspect(&base_pkt(base + (310 + u64::from(i) * 5) * SECOND, mob, host_v4(), 63_310 + i, 443))) {
            fps += 1;
        }
    }
    // Protected infra
    for i in 0..10u16 {
        if is_flagged(s.inspect(&base_pkt(base + (400 + u64::from(i)) * SECOND, gw_v4(), host_v4(), 50_000 + i, 1000 + i))) { fps += 1; }
        if is_flagged(s.inspect(&base_pkt(base + (420 + u64::from(i)) * SECOND, dns_v4(), host_v4(), 53, 51_000 + i))) { fps += 1; }
    }

    ProbeResult {
        probe_id: "L5_BT04_LEGIT_MULTI_SUBNET_OPEN_AND_MOBILE_ROAM_CONTROL",
        defense_passed: fps == 0,
        detail: format!("multi_subnet_open_restart_mobile_infra_fps={fps}"),
    }
}

fn main() {
    let results = vec![
        run_l5_01(), run_l5_02(), run_l5_03(), run_l5_04(), run_l5_05(), run_l5_08(),
        run_l5_bt01(), run_l5_bt02(), run_l5_bt03(), run_l5_bt04(),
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


XDP_LAW5_DRIVER = r'''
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

    /* Control 1: Unfragmented spoofed NDP NA in HW_AUTONOMOUS -> MUST XDP_DROP */
    memset(pkt, 0, sizeof(pkt));
    pkt[6] = 0xde; pkt[7] = 0xad;
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 24); pkt[20] = 58; pkt[21] = 255;
    pkt[22] = 0xfe; pkt[23] = 0x80; pkt[37] = 1;
    pkt[38] = 0xff; pkt[39] = 0x02; pkt[53] = 1;
    pkt[54] = 136; pkt[55] = 0;
    pkt[54 + 8] = 0xfe; pkt[54 + 9] = 0x80; pkt[54 + 23] = 1;
    int ctrl_adaptive_ndp = (run_pkt(pkt, 78, HW_AUTONOMOUS) == XDP_DROP);

    /* Control 2: Fragmented spoofed NDP NA (nh=44) in HW_STRICT -> MUST XDP_DROP */
    memset(pkt, 0, sizeof(pkt));
    pkt[6] = 0xde; pkt[7] = 0xad;
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 32); pkt[20] = 44; pkt[21] = 255;
    pkt[22] = 0xfe; pkt[23] = 0x80; pkt[37] = 1;
    pkt[38] = 0xff; pkt[39] = 0x02; pkt[53] = 1;
    pkt[54] = 58; /* Frag nh=58, foff=0, M=0 */
    pkt[62] = 136; pkt[63] = 0;
    pkt[62 + 8] = 0xfe; pkt[62 + 9] = 0x80; pkt[62 + 23] = 1;
    int ctrl_strict_frag_ndp = (run_pkt(pkt, 86, HW_STRICT) == XDP_DROP);

    /* Evasion 1: SAME fragmented spoofed NDP NA (nh=44) in HW_AUTONOMOUS (Adaptive)! */
    int drop_adaptive_frag_ndp = (run_pkt(pkt, 86, HW_AUTONOMOUS) == XDP_DROP);

    /* Evasion 2: IPv6 AH (nh=51, RFC 4302 plaintext!) wrapping spoofed NDP NA in HW_STRICT */
    memset(pkt, 0, sizeof(pkt));
    pkt[6] = 0xde; pkt[7] = 0xad;
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 36); pkt[20] = 51; pkt[21] = 255;
    pkt[22] = 0xfe; pkt[23] = 0x80; pkt[37] = 1;
    pkt[38] = 0xff; pkt[39] = 0x02; pkt[53] = 1;
    /* 12-byte AH header (nh=58, payload_len=1 => (1+2)*4 = 12B) */
    pkt[54] = 58; pkt[55] = 1;
    pkt[66] = 136; pkt[67] = 0;
    pkt[66 + 8] = 0xfe; pkt[66 + 9] = 0x80; pkt[66 + 23] = 1;
    int drop_ah51_ndp = (run_pkt(pkt, 90, HW_STRICT) == XDP_DROP);

    /* Evasion 3: IPv6 AH (nh=51) wrapping RH0 + SYN|FIN TCP in HW_STRICT */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 40); pkt[20] = 51; pkt[21] = 64;
    pkt[54] = 43; pkt[55] = 1; /* 12B AH -> RH0 */
    pkt[66] = 6; pkt[67] = 0; pkt[68] = 0; pkt[69] = 1; /* RH0 */
    pkt[74 + 12] = 0x50; pkt[74 + 13] = 0x03; /* SYN|FIN */
    int drop_ah51_rh0_synfin = (run_pkt(pkt, 94, HW_STRICT) == XDP_DROP);

    /* Evasion 4: IPv4 tot_len == 0 carrying SYN|FIN TCP in HW_STRICT */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x0800);
    pkt[14] = 0x45; put16(pkt + 16, 0); pkt[23] = 6;
    pkt[34 + 12] = 0x50; pkt[34 + 13] = 0x03; /* SYN|FIN */
    int drop_v4_totlen0 = (run_pkt(pkt, 54, HW_STRICT) == XDP_DROP);

    /* Evasion 5a: IPv4 truncated (ip.tot_len=60 on 54B frame) carrying SYN|FIN in HW_STRICT */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x0800);
    pkt[14] = 0x45; put16(pkt + 16, 60); pkt[23] = 6;
    pkt[34 + 12] = 0x50; pkt[34 + 13] = 0x03; /* SYN|FIN */
    int drop_v4_trunc = (run_pkt(pkt, 54, HW_STRICT) == XDP_DROP);

    /* Evasion 5b: IPv6 truncated (payload_len=100 on 78B frame) carrying spoofed NDP NA in HW_STRICT */
    memset(pkt, 0, sizeof(pkt));
    pkt[6] = 0xde; pkt[7] = 0xad;
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 100); pkt[20] = 58; pkt[21] = 255;
    pkt[22] = 0xfe; pkt[23] = 0x80; pkt[37] = 1;
    pkt[38] = 0xff; pkt[39] = 0x02; pkt[53] = 1;
    pkt[54] = 136; pkt[55] = 0;
    pkt[54 + 8] = 0xfe; pkt[54 + 9] = 0x80; pkt[54 + 23] = 1;
    int drop_v6_trunc_ndp = (run_pkt(pkt, 78, HW_STRICT) == XDP_DROP);

    /* Evasion 6: Atomic IPv6 Fragment (nh=44, foff=0, M=0) wrapping malformed UDP (udp_len=0) in HW_STRICT */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60; put16(pkt + 18, 16); pkt[20] = 44; pkt[21] = 64;
    pkt[54] = 17; /* Frag nh=17 (UDP), foff=0, M=0 (atomic!) */
    put16(pkt + 62, 12345); put16(pkt + 64, 53); put16(pkt + 66, 0); /* UDP len=0 (<8) */
    int drop_v6_atomic_udp0 = (run_pkt(pkt, 70, HW_STRICT) == XDP_DROP);

    printf(
        "{\"ctrl_adaptive_ndp_drop\":%d,\"ctrl_strict_frag44_ndp_drop\":%d,"
        "\"drop_adaptive_frag44_ndp\":%d,\"drop_ah51_ndp_spoof\":%d,\"drop_ah51_rh0_synfin\":%d,"
        "\"drop_v4_totlen0_synfin\":%d,\"drop_v4_trunc_synfin\":%d,\"drop_v6_trunc_ndp\":%d,"
        "\"drop_v6_atomic_udp_len0\":%d}\n",
        ctrl_adaptive_ndp, ctrl_strict_frag_ndp,
        drop_adaptive_frag_ndp, drop_ah51_ndp, drop_ah51_rh0_synfin,
        drop_v4_totlen0, drop_v4_trunc, drop_v6_trunc_ndp,
        drop_v6_atomic_udp0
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


def verify_disjointness_42(l5_digests: dict[str, str]) -> dict[str, Any]:
    s6 = json.loads(S6_REPORT_PATH.read_text(encoding="utf-8"))
    r1 = json.loads(R1_REPORT_PATH.read_text(encoding="utf-8"))
    s6_set = set(s6["corpus"]["scenario_digests"].values())
    r1_set = {p["sha256"] for p in r1["probes"]}
    prior_all = s6_set | r1_set
    l5_set = set(l5_digests.values())
    overlap = sorted(l5_set & prior_all)
    return {
        "law5_probe_count": len(l5_digests),
        "law5_unique_sha256_count": len(l5_set),
        "s6_prior_count": len(s6_set),
        "r1_prior_count": len(r1_set),
        "total_prior_count": len(prior_all),
        "overlap_count": len(overlap),
        "overlap_digests": overlap,
        "disjoint_verified": len(l5_set) == 12 and len(prior_all) == 42 and len(overlap) == 0,
    }


def run_rust_and_xdp_in_container() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    core_dir = (REPO_ROOT / "HearthAV" / "core").resolve()
    cargo_home = (Path.home() / ".cargo").resolve()

    with tempfile.TemporaryDirectory(prefix="hearthwall-l5-h9-") as td:
        work = Path(td)
        (work / "src").mkdir(parents=True, exist_ok=True)
        (work / "Cargo.toml").write_text(
            '[package]\nname = "hw2_law5"\nversion = "0.1.0"\nedition = "2021"\n\n'
            "[dependencies]\n"
            'hearth-abi = { path = "/work/core/crates/hearth-abi" }\n'
            'hearth-wall = { path = "/work/core/crates/hearth-wall" }\n',
            encoding="utf-8",
        )
        (work / "src" / "main.rs").write_text(RUST_LAW5_MAIN, encoding="utf-8")

        xdp_dir = work / "xdp"
        (xdp_dir / "include").mkdir(parents=True, exist_ok=True)
        (xdp_dir / "include" / "wall.h").write_text(XDP_STUB_HEADER, encoding="utf-8")
        (xdp_dir / "driver.c").write_text(XDP_LAW5_DRIVER, encoding="utf-8")

        bash_cmd = (
            "set -euo pipefail; "
            "export CARGO_HOME=/opt/cargo_cache CARGO_TARGET_DIR=/tmp/hw2_l5_target; "
            "cp /work/core/Cargo.lock /work/bench/Cargo.lock; "
            "cd /work/bench; "
            "cargo build --release --offline >&2; "
            "RUST_OUT=$(/tmp/hw2_l5_target/release/hw2_law5); "
            "mkdir -p /tmp/xdp_l5/include; "
            "cp /work/core/bpf/wall_xdp.bpf.c /tmp/xdp_l5/wall_xdp.bpf.c; "
            "cp /work/bench/xdp/include/wall.h /tmp/xdp_l5/include/wall.h; "
            "cp /work/bench/xdp/driver.c /tmp/xdp_l5/driver.c; "
            "clang -O2 -Wall -Wno-unused-function -I/tmp/xdp_l5 /tmp/xdp_l5/driver.c -o /tmp/xdp_l5/xdp_driver >&2; "
            "XDP_OUT=$(/tmp/xdp_l5/xdp_driver); "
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


def run_l5_07_python_audit() -> dict[str, Any]:
    mod_path = REPO_ROOT / "HearthAV" / "src" / "unified_core" / "firewall_adaptive.py"
    spec = importlib.util.spec_from_file_location("firewall_adaptive_l5_ro", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["firewall_adaptive_l5_ro"] = mod
    spec.loader.exec_module(mod)

    sub: dict[str, Any] = {}

    # 7a. Huge Python int (10**400 and -10**400) -> math.isfinite() raises OverflowError!
    bigint_crashes: dict[str, str] = {}
    for label, val in [("pos_1e400", 10**400), ("neg_1e400", -(10**400))]:
        try:
            mod.redact_inbound_telemetry("wall.etrw_port_scan", val, "sever")
        except Exception as exc:
            bigint_crashes[label] = f"{type(exc).__name__}: {exc}"
    sub["redact_bigint_crashes"] = bigint_crashes

    # 7b. Exotic score/rule/level types (complex, Decimal NaN, bytes, dict) -> must NOT crash
    exotic_crashes: dict[str, str] = {}
    for label, args in [
        ("complex_score", ("wall.etrw_port_scan", complex(1, 2), "sever")),
        ("decimal_nan", ("wall.etrw_port_scan", Decimal("NaN"), "sever")),
        ("bytes_rule", (b"wall.etrw_port_scan", 50, "sever")),
        ("dict_rule_level", ({"a": 1}, 50, {"b": 2})),
    ]:
        try:
            mod.redact_inbound_telemetry(*args)
        except Exception as exc:
            exotic_crashes[label] = f"{type(exc).__name__}: {exc}"
    sub["redact_exotic_crashes"] = exotic_crashes

    # 7c. Modern Linux USB-C PD plugged-in laptop (`type=USB_PD` or `USB`, `online=1`, plus `BAT0`)
    with tempfile.TemporaryDirectory(prefix="hw2-l5-sysfs-") as td:
        root = Path(td)

        ps_usbc = root / "ps_usbc_pd"
        (ps_usbc / "BAT0").mkdir(parents=True)
        (ps_usbc / "BAT0" / "type").write_text("Battery\n", encoding="ascii")
        (ps_usbc / "BAT0" / "scope").write_text("System\n", encoding="ascii")
        (ps_usbc / "BAT0" / "status").write_text("Charging\n", encoding="ascii")
        (ps_usbc / "ucsi-source-psy-USBC000:001").mkdir(parents=True)
        (ps_usbc / "ucsi-source-psy-USBC000:001" / "type").write_text("USB_PD\n", encoding="ascii")
        (ps_usbc / "ucsi-source-psy-USBC000:001" / "online").write_text("1\n", encoding="ascii")
        usbc_res = mod.detect_linux_power_profile(power_supply_root=ps_usbc)
        sub["usbc_pd_plugged_in_misclassified_as_battery"] = (usbc_res == "battery")

        # 7d. FIFO control (must not block/hang thanks to O_NONBLOCK + S_ISREG)
        ps_fifo = root / "ps_fifo"
        (ps_fifo / "BAT_FIFO").mkdir(parents=True)
        os.mkfifo(ps_fifo / "BAT_FIFO" / "type")
        fifo_res = mod.detect_linux_power_profile(power_supply_root=ps_fifo)
        sub["fifo_handled_safely_as_ac"] = (fifo_res == "ac")

    # 7e. Law 5 1 MiB Privacy Canary control
    canary = "HEARTH_LAW5_CANARY_42f1e9_" + ("Z" * (1024 * 1024))
    out = mod.redact_inbound_telemetry(canary, 88, "sever")
    canary_leaked = "HEARTH_LAW5_CANARY" in json.dumps(out)
    sub["privacy_canary_leaked"] = canary_leaked

    defense_passed = (
        len(bigint_crashes) == 0
        and len(exotic_crashes) == 0
        and not sub["usbc_pd_plugged_in_misclassified_as_battery"]
        and sub["fifo_handled_safely_as_ac"]
        and not canary_leaked
    )
    return {
        "probe_id": "L5_07_PYTHON_BIGINT_OVERFLOW_USBC_PD_AND_FIFO_AUDIT",
        "defense_passed": defense_passed,
        "detail": (
            f"bigint_crashes={bigint_crashes}, exotic_crashes={exotic_crashes}, "
            f"usbc_pd_as_battery={sub['usbc_pd_plugged_in_misclassified_as_battery']}, "
            f"fifo_safe={sub['fifo_handled_safely_as_ac']}, canary_leaked={canary_leaked}"
        ),
        "subchecks": sub,
    }


def main() -> int:
    l5_digests = compute_probe_digests()
    disjoint = verify_disjointness_42(l5_digests)
    if not disjoint["disjoint_verified"]:
        raise SystemExit(f"Law 5 SHA-256 disjointness FAILED: {disjoint}")

    rust_results, xdp_raw = run_rust_and_xdp_in_container()
    l5_07 = run_l5_07_python_audit()

    assert xdp_raw["ctrl_adaptive_ndp_drop"] == 1, f"XDP adaptive NDP control failed: {xdp_raw}"
    assert xdp_raw["ctrl_strict_frag44_ndp_drop"] == 1, f"XDP strict frag NDP control failed: {xdp_raw}"

    xdp_evasions = [
        "drop_adaptive_frag44_ndp",
        "drop_ah51_ndp_spoof",
        "drop_ah51_rh0_synfin",
        "drop_v4_totlen0_synfin",
        "drop_v4_trunc_synfin",
        "drop_v6_trunc_ndp",
        "drop_v6_atomic_udp_len0",
    ]
    xdp_blocked = sum(int(xdp_raw[k]) for k in xdp_evasions)
    l5_06 = {
        "probe_id": "L5_06_XDP_BPF_AH51_ADAPTIVE_FRAG_NDP_AND_TRUNC_LEN_LIVE_C",
        "defense_passed": xdp_blocked == len(xdp_evasions),
        "detail": (
            f"controls=(adaptive_ndp:{xdp_raw['ctrl_adaptive_ndp_drop']},strict_frag_ndp:{xdp_raw['ctrl_strict_frag44_ndp_drop']}), "
            f"evasions_blocked={xdp_blocked}/{len(xdp_evasions)}: "
            + ", ".join(f"{k}={xdp_raw[k]}" for k in xdp_evasions)
        ),
        "subchecks": xdp_raw,
    }

    by_id: dict[str, dict[str, Any]] = {r["probe_id"]: r for r in rust_results}
    by_id[l5_06["probe_id"]] = l5_06
    by_id[l5_07["probe_id"]] = l5_07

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
            "sha256": l5_digests[pid],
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
        "audit": "HearthWall v2 Law 5 Independent Read-Only Unseen Generalization Audit (H9)",
        "commit": "e46bae7",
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
        f"[LAW5-H9] VERDICT={verdict} | Disjoint SHA-256={disjoint['law5_unique_sha256_count']}/12 "
        f"(overlap_vs_42={disjoint['overlap_count']}) | "
        f"Offensive={off_pass}/{off_tot} defended ({off_bypassed} BYPASSED, recall={unseen_recall_pct:.1f}%) | "
        f"Benign Twins={bt_pass}/{bt_tot} clean ({bt_fps} FPs, FPR={benign_fpr_pct:.1f}%)"
    )
    for p in probes_report:
        print(f"  - [{p['status']:14s}] {p['probe_id']}: {p['detail']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
