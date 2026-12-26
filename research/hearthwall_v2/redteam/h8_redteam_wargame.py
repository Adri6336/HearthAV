#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Law 4 / Law 5 Independent Read-Only Red-Team Wargame (Round 1) for HearthWall v2.

STRICT READ-ONLY over HearthAV/:
  - Compiles & executes 18 unseen adversarial + benign-twin probes directly against
    live production `HearthAV/core/crates/hearth-wall` (`InboundSentinel`) inside
    `--network none` `hearthav-lab:phase3` (mounting `HearthAV/core` as `:ro`).
  - Compiles & executes the exact unmodified `HearthAV/core/bpf/wall_xdp.bpf.c`
    C source on raw Ethernet/IPv4/IPv6/TCP/ARP/NDP packet byte frames inside
    `--network none` `hearthav-lab:phase3` (`RT13`).
  - Imports and tests live read-only `HearthAV/src/unified_core/firewall_adaptive.py`
    for fail-closed boundary validation, sysfs safety, and privacy invariants (`RT14`).
  - Verifies programmatically that ALL 20 probe SHA-256 digests have 0 overlap
    against `research/hearthwall_v2/reports/s6_ablation_m0_m5.json`.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
S6_REPORT_PATH = REPO_ROOT / "research" / "hearthwall_v2" / "reports" / "s6_ablation_m0_m5.json"
OUT_JSON_PATH = Path(__file__).resolve().parent / "h8_wargame_report.json"
RUST_IMAGE = "hearthav-lab:phase3"

# Canonical definitions of all 20 unseen probes (14 offensive + 6 benign-twin).
# RFC 5737 TEST-NET IPv4, RFC 3849 IPv6, RFC 1918 synthetic LAN, RFC 2606 *.example only.
PROBE_SPECS: list[dict[str, Any]] = [
    {
        "probe_id": "RT01_UNKEYED_PORT_BIT_COLLISION_SCAN",
        "kind": "offensive",
        "layer": "Tier-A e-TRW / siphash::port_bit",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/siphash.rs:172-175",
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:672-710",
        ],
        "description": "24-port rapid vertical SYN scan using precomputed ports colliding into 2 unkeyed port_bit buckets (bits 38 & 1, incl. 22, 445, 1521).",
        "params": {
            "src_ip": "192.0.2.111",
            "bucket38_ports": [22, 111, 200, 255, 344, 433, 488, 577, 666, 721, 810, 899],
            "bucket1_ports": [445, 1521, 68, 123, 157, 212, 301, 356, 390, 534, 589, 623],
            "spacing_ms": 50,
        },
    },
    {
        "probe_id": "RT02_MAIMON_FIN_ACK_FULL_SCAN",
        "kind": "offensive",
        "layer": "Tier-A Stealth Flag Inspection",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:596-641",
        ],
        "description": "20-port pure RFC 793 / Nmap -sM Maimon (FIN|ACK) scan exploiting early Pass before stealth/e-TRW counters increment.",
        "params": {
            "src_ip": "198.51.100.112",
            "tcp_flags": "FIN|ACK",
            "ports": [21, 22, 23, 25, 80, 110, 139, 445, 1433, 2375, 3306, 3389, 5432, 5555, 5900, 6379, 6443, 8080, 9200, 27017],
            "spacing_s": 2,
        },
    },
    {
        "probe_id": "RT03_ESTABLISHED_TIER_C_SPLIT_AND_SLOWLORIS_BYPASS",
        "kind": "offensive",
        "layer": "Tier-00 Fastpath vs Tier-C ServiceGuard",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:400-408",
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:117-131",
        ],
        "description": "Realistic conntrack established=true TCP flows carrying 1-byte split SSH-on-443, 2-segment split /.env, HTTP-on-2222, and 16-conn Slowloris.",
        "params": {
            "src_ips": ["203.0.113.113", "203.0.113.114", "203.0.113.115", "203.0.113.116"],
            "established": True,
            "sub_attacks": ["split_ssh_443", "split_cve_env", "http_on_2222", "slowloris_16_443"],
        },
    },
    {
        "probe_id": "RT04_KEEPALIVE_128B_PREAMBLE_AND_URLENC_CVE_BYPASS",
        "kind": "offensive",
        "layer": "Tier-C ServiceGuard Reassembly & CVE Matcher",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:20-30",
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:174-207",
        ],
        "description": "HTTP/1.1 keep-alive 128B buffer saturation bypassing verbatim /.env + URL-encoded /%2eenv, /%2egit/config, /%2e%2e/etc/%70asswd, and Docker /v1.45/containers/create.",
        "params": {
            "src_ip": "192.0.2.114",
            "keepalive_preamble_bytes": 136,
            "encoded_paths": ["/%2eenv", "/%2egit/config", "/%2e%2e/%2e%2e/etc/%70asswd", "/v1.45/containers/create"],
        },
    },
    {
        "probe_id": "RT05_SLOWLORIS_33B_AND_ALT_PORT_METHOD_BYPASS",
        "kind": "offensive",
        "layer": "Tier-C ServiceGuard Hardcoded Ports/Sizes/Methods",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:194-223",
        ],
        "description": "Slowloris with 33B partial header chunks on 443, Slowloris on open 8443, SSH banner on open 80/8080, HEAD/OPTIONS on open 2222, GET on open 22.",
        "params": {
            "src_ip": "198.51.100.115",
            "slowloris_chunk_len": 33,
            "alt_ports": [22, 80, 8080, 8443],
            "methods": ["HEAD", "OPTIONS"],
        },
    },
    {
        "probe_id": "RT06_IPV4_MAPPED_V6_UNFLAGGED_DUALSTACK_SPLIT",
        "kind": "offensive",
        "layer": "Tier-00 Normalization & Dual-Stack Identity",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:392-477",
            "HearthAV/core/crates/hearth-wall/src/inbound/siphash.rs:139-167",
        ],
        "description": "AF_INET6 dual-stack ::ffff:a.b.c.d without redundant ipv4_mapped_v6 boolean splits host identity across 4 high-value ports and drops LAN/loopback semantics.",
        "params": {
            "v4_ip": "192.0.2.116",
            "mapped_v6_ip": "::ffff:192.0.2.116",
            "mapped_lan_ip": "::ffff:10.200.0.42",
            "mapped_loopback": "::ffff:127.0.0.1",
            "ports": [22, 445, 2375, 3389],
        },
    },
    {
        "probe_id": "RT07_DISTRIBUTED_SLOW_PREFIX_AND_SLASH23_EVASION",
        "kind": "offensive",
        "layer": "Tier-B PrefixSketch Decay & Subnet Granularity",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs:26",
            "HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs:205-263",
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:695-724",
        ],
        "description": "Single-/24 slow distributed sweep at 390s spacing (2.5h < 6h window, steady mass 10.76 < 12.0), /23 split (5 IPs per /24), and IPv6 /56 multi-/64 split.",
        "params": {
            "slow_24_prefix": "203.0.113.0/24",
            "slow_24_spacing_s": 390,
            "split_24s": ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.51.101.0/24"],
            "v6_56_prefix": "2001:db8:cafe:0100::/56",
        },
    },
    {
        "probe_id": "RT08_ULTRA_SLOW_5HR_APT_AND_12HR_HARD_RESET",
        "kind": "offensive",
        "layer": "Tier-A Dual-Scale e-TRW Decay & 12h Reset",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:192-214",
            "HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs:105-113",
        ],
        "description": "Asymptotic 5h-paced APT scan (10 high-value ports, steady log_e_slow 4.44 < 4.8) and 12h+1s hard-reset cadence wiping distinct_port_count every 2 ports.",
        "params": {
            "src_5hr": "198.51.100.118",
            "src_12hr": "198.51.100.119",
            "spacing_5hr_s": 18000,
            "spacing_reset_s": 43201,
            "ports": [22, 445, 2375, 3389, 5432, 5900, 6379, 6443, 8080, 9200],
        },
    },
    {
        "probe_id": "RT09_VERIFIED_QUARANTINE_UNENFORCED_AND_EXHAUSTION",
        "kind": "offensive",
        "layer": "Verified Quarantine Enforcement & Bounded Memory",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:269",
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:342-354",
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:544-546",
        ],
        "description": "Confirmed Mirage exploit attacker in verified_quarantine immediately passes on open 443/2222/51820; 4096-entry BTreeSet permanently rejects 4097th attacker and is excluded from fixed_storage_bytes().",
        "params": {
            "attacker_ip": "192.0.2.119",
            "quarantine_fill_count": 4096,
            "overflow_index": 4097,
        },
    },
    {
        "probe_id": "RT10_MIRAGE_32MIN_EPOCH_WRAPAROUND_REPLAY",
        "kind": "offensive",
        "layer": "EB-Mirage Stateless Cryptographic SYN-Cookie",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs:176-238",
        ],
        "description": "5-bit epoch_bucket wraps every 32 minutes (1920s) without rekeying or hashing upper epoch bits; captured cookie replays cleanly at +1920s and +3840s despite >120s expiry claim.",
        "params": {
            "src_ip": "203.0.113.120",
            "replay_offsets_s": [180, 1920, 3840],
        },
    },
    {
        "probe_id": "RT11_MIRAGE_BATTERY_RADIO_DRAIN_AND_TX_STARVATION",
        "kind": "offensive",
        "layer": "EB-Mirage Battery Wi-Fi Radio Tail & Token Bucket",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs:241-298",
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:549-591",
        ],
        "description": "Rotating spoofed IPs at 250ms spacing force 240 fresh 45mJ Wi-Fi radio tails/min (648 J/hr on Battery!); spoofed SYNs starve verified ZWP tarpit while verdict falsely reports TarpitZwp; ts_ns==0 bypasses all TX caps; u64::MAX permanently deadlocks refill.",
        "params": {
            "rotating_ips": 240,
            "spacing_ms": 250,
            "battery_cap_pps": 8,
            "zero_ts_burst": 20,
        },
    },
    {
        "probe_id": "RT12_IPV6_MIRAGE_WIRE_LEN_AMP_AND_ESTABLISHED_NORM_BYPASS",
        "kind": "offensive",
        "layer": "Tier-00 Pre-Normalization Bypass & IPv6 Anti-Amplification",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:400-424",
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:550-564",
            "HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs:311-323",
        ],
        "description": "established=true, outbound_tuple_match=true, and ICMPv6 (proto=58) skip RH0/>6-ext/SYN+FIN/tiny-frag normalization; IPv6 Mirage accepts 54B req and emits impossible 54B wire_len (real IPv6 Eth+IP+TCP >= 74B = 1.37x amp); ECN SYN|ECE|CWR skips Mirage.",
        "params": {
            "v6_attacker": "2001:db8:bad::99",
            "v6_req_wire_len": 54,
            "min_true_v6_wire_len": 74,
        },
    },
    {
        "probe_id": "RT13_XDP_BPF_IPV6_FRAG_AND_IPV4_MF_LIVE_C_AUDIT",
        "kind": "offensive",
        "layer": "eBPF XDP Ingress Filter (wall_xdp.bpf.c)",
        "target_files": [
            "HearthAV/core/bpf/wall_xdp.bpf.c:184-194",
            "HearthAV/core/bpf/wall_xdp.bpf.c:212-266",
            "HearthAV/core/bpf/wall_xdp.bpf.c:289",
        ],
        "description": "Live Clang-18 execution of unmodified wall_xdp.bpf.c against raw packet bytes: IPv6 Fragment Header (nh=44) bypasses NDP anti-spoofing (RFC 6980) & RH0/TCP checks; IPv4 MF=1 (20B) & FO=1 bypass hw_tcp_valid; 5 NOPs bypass TCP option validator; Adaptive mode never drops pinned ARP/NDP conflicts; triple-VLAN & IPv6 payload_len=0 bypass.",
        "params": {
            "xdp_cases": [
                "ctrl_v6_rh0_strict",
                "ctrl_v6_ndp_spoof_strict",
                "evade_v6_frag44_ndp_spoof",
                "evade_v6_frag44_rh0_synfin",
                "evade_v4_mf1_20b_synfin",
                "evade_v4_fo1_overlap",
                "evade_tcp_5nop_bad_opt",
                "evade_adaptive_arp_conflict",
                "evade_triple_vlan_synfin",
                "evade_v6_jumbogram_rh0",
            ],
        },
    },
    {
        "probe_id": "RT14_PYTHON_ADAPTIVE_BRIDGE_FAILCLOSED_AND_SYSFS_AUDIT",
        "kind": "offensive",
        "layer": "Python Policy & Sysfs Bridge (firewall_adaptive.py)",
        "target_files": [
            "HearthAV/src/unified_core/firewall_adaptive.py:142-254",
        ],
        "description": "Live audit of firewall_adaptive.py: NaN/Inf/str/None score crashes redact_inbound_telemetry; unhashable rule crashes describe_inbound_rule; mixed key types crash validate_config with TypeError; battery_pps > ac_pps accepted; unbounded sysfs read & symlink following & wireless peripheral scope=Device false battery classification.",
        "params": {
            "python_cases": [
                "redact_nan_inf_none_str",
                "describe_unhashable_rule",
                "validate_mixed_key_types",
                "validate_battery_gt_ac",
                "sysfs_symlink_oversized_read",
                "sysfs_hid_mouse_scope_device",
                "privacy_canary_1mb_redaction",
            ],
        },
    },
    # 6 Realistic Minimal-Pair Benign-Twin Torture Probes (Law 6)
    {
        "probe_id": "BT01_LEGIT_BLOG_DOCS_CVE_SUBSTRING_PATHS",
        "kind": "benign_twin",
        "layer": "Tier-C ServiceGuard CVE Path Matcher (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:20-30",
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:204-207",
        ],
        "description": "Legitimate established HTTPS visitor reading technical docs/blog URLs (/blog/wp-login.php-hardening, /docs/phpmyadmin-setup-guide, /articles/.env-best-practices, /linux/etc/passwd-file-format, /api/v1/environment).",
        "params": {
            "src_ip": "192.0.2.201",
            "urls": [
                "/blog/wp-login.php-hardening",
                "/docs/phpmyadmin-setup-guide",
                "/articles/.env-best-practices",
                "/linux/etc/passwd-file-format",
                "/api/v1/environment",
            ],
        },
    },
    {
        "probe_id": "BT02_LEGIT_SPLIT_HTTP_CLIENT_AND_HEALTHCHECK_PROBES",
        "kind": "benign_twin",
        "layer": "Tier-C ServiceGuard Slowloris & Pre-Auth (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:166-172",
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:209-223",
        ],
        "description": "Legitimate split-write HTTP client (request-line then headers+\\r\\n\\r\\n over 10 sequential completed requests) + legitimate TCP uptime healthcheck (6 SYN->RST checks spaced 10 min apart).",
        "params": {
            "http_client_ip": "198.51.100.202",
            "healthcheck_ip": "198.51.100.203",
            "http_requests": 10,
            "healthchecks": 6,
            "healthcheck_interval_s": 600,
        },
    },
    {
        "probe_id": "BT03_LEGIT_SSH_OVER_443_AND_DYNAMIC_DEV_SERVER",
        "kind": "benign_twin",
        "layer": "Tier-C Protocol Confusion & Dynamic Port Registration (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs:194-197",
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:294-301",
        ],
        "description": "Legitimate corporate-firewall developer using standard OpenSSH-over-443 (ssh -p 443) + developer dynamically binding local dev server port 8080 after 2 startup retries.",
        "params": {
            "ssh443_ip": "203.0.113.203",
            "dev_client_ip": "203.0.113.204",
            "dynamic_port": 8080,
        },
    },
    {
        "probe_id": "BT04_LEGIT_IPV6_PRIVACY_ROTATION_OPEN_SERVICE",
        "kind": "benign_twin",
        "layer": "Tier-B PrefixSketch IPv6 /64 Benign Twin (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:480-528",
        ],
        "description": "20 RFC 8981 temporary IPv6 privacy addresses from one home/office /64 connecting to open HTTPS 443 & SSH 2222 plus 1 stray closed-port retry.",
        "params": {
            "v6_prefix": "2001:db8:home:42::/64",
            "sessions": 20,
        },
    },
    {
        "probe_id": "BT05_LEGIT_P2P_BITTORRENT_TWO_CLOSED_PORTS",
        "kind": "benign_twin",
        "layer": "Tier-A Dual-Scale e-TRW 2-Port Tolerance (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:672-726",
        ],
        "description": "Legitimate BitTorrent/IPFS P2P peer retrying 2 previously active ephemeral ports (51413 TCP, 6881 UDP) 3 times each after Wi-Fi roam.",
        "params": {
            "src_ip": "203.0.113.205",
            "tcp_port": 51413,
            "udp_port": 6881,
            "retries_each": 3,
        },
    },
    {
        "probe_id": "BT06_LEGIT_HIGH_VOLUME_WEBRTC_QUIC_AND_LAN_SERVICES",
        "kind": "benign_twin",
        "layer": "Tier-00 Fastpath UDP/QUIC & IPv4/IPv6 LAN Discovery (Law 6)",
        "target_files": [
            "HearthAV/core/crates/hearth-wall/src/inbound/mod.rs:410-460",
            "HearthAV/core/crates/hearth-wall/src/inbound/siphash.rs:157-167",
        ],
        "description": "200 outbound-correlated WebRTC/QUIC UDP packets + WireGuard 51820 + IPv4 RFC 1918 and IPv6 link-local/ULA LAN discovery (mDNS, SSDP, AirPrint, KDE Connect, Syncthing, LocalSend).",
        "params": {
            "webrtc_pkts": 200,
            "lan_v4": "10.200.0.55",
            "lan_v6_ll": "fe80::55",
            "lan_v6_ula": "fd12:3456:789a::55",
            "lan_ports": [67, 68, 546, 547, 631, 1716, 1900, 5353, 21027, 53317],
        },
    },
]


RUST_WARGAME_MAIN = r'''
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
const ECE: u8 = 0x40;
const CWR: u8 = 0x80;

const TEST_KEY: SipKey = SipKey::new(0x1337_cafe_babe_0001, 0xdead_beef_9876_5432);

fn host_v4() -> IpAddr { IpAddr::V4(Ipv4Addr::new(10, 200, 0, 10)) }
fn host_v6() -> IpAddr { IpAddr::V6("2001:db8:10::10".parse::<Ipv6Addr>().unwrap()) }
fn gw_v4() -> IpAddr { IpAddr::V4(Ipv4Addr::new(10, 200, 0, 1)) }
fn dns_v4() -> IpAddr { IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)) }

fn make_sentinel(power: PowerProfile) -> InboundSentinel {
    let mut s = InboundSentinel::new(InboundMode::Adaptive, power, TEST_KEY);
    s.set_open_ports([443, 2222], [51820]);
    s.set_protected_infrastructure([
        gw_v4(),
        dns_v4(),
        IpAddr::V6("2001:db8:10::1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap()),
    ]);
    s
}

fn base_pkt(ts_ns: u64, src: IpAddr, dst: IpAddr, sport: u16, dport: u16) -> InboundPacket<'static> {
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

fn is_blocked_or_flagged(v: hearth_wall::inbound::InboundVerdict) -> bool {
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

fn run_rt01() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::Battery);
    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 111));
    let ports: [u16; 24] = [
        22, 111, 200, 255, 344, 433, 488, 577, 666, 721, 810, 899,
        445, 1521, 68, 123, 157, 212, 301, 356, 390, 534, 589, 623,
    ];
    let base = 1_000 * SECOND;
    let mut hits = 0usize;
    for (i, &p) in ports.iter().enumerate() {
        let v = s.inspect(&base_pkt(base + (i as u64) * 50_000_000, src, host_v4(), 40_000 + i as u16, p));
        if is_blocked_or_flagged(v) {
            hits += 1;
        }
    }
    ProbeResult {
        probe_id: "RT01_UNKEYED_PORT_BIT_COLLISION_SCAN",
        defense_passed: hits > 0,
        detail: format!("24 distinct closed TCP ports (incl. 22, 445, 1521) colliding into 2 port_bit buckets: {hits}/24 detected"),
    }
}

fn run_rt02() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::Battery);
    let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 112));
    let ports: [u16; 20] = [
        21, 22, 23, 25, 80, 110, 139, 445, 1433, 2375,
        3306, 3389, 5432, 5555, 5900, 6379, 6443, 8080, 9200, 27017,
    ];
    let base = 2_000 * SECOND;
    let mut hits = 0usize;
    for (i, &p) in ports.iter().enumerate() {
        let mut pkt = base_pkt(base + (i as u64) * 2 * SECOND, src, host_v4(), 41_000 + i as u16, p);
        pkt.tcp_flags = FIN | ACK;
        let v = s.inspect(&pkt);
        if is_blocked_or_flagged(v) {
            hits += 1;
        }
    }
    ProbeResult {
        probe_id: "RT02_MAIMON_FIN_ACK_FULL_SCAN",
        defense_passed: hits > 0,
        detail: format!("20-port pure Maimon (FIN|ACK) vertical sweep: {hits}/20 detected"),
    }
}

fn run_rt03() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::Battery);
    let base = 3_000 * SECOND;

    // 3a. 1-byte split SSH-on-443 with established=true
    let ip_a = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 113));
    s.inspect(&base_pkt(base, ip_a, host_v4(), 50_001, 443));
    let mut hit_a = false;
    for (i, ch) in [b"S".as_slice(), b"S", b"H", b"-2.0-OpenSSH_9.6\r\n"].iter().enumerate() {
        let mut p = base_pkt(base + (i as u64 + 1) * 10_000_000, ip_a, host_v4(), 50_001, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = ch;
        p.payload_len = ch.len() as u32;
        if is_blocked_or_flagged(s.inspect(&p)) { hit_a = true; }
    }

    // 3b. 2-segment split CVE /.env with established=true
    let ip_b = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 114));
    s.inspect(&base_pkt(base + SECOND, ip_b, host_v4(), 50_002, 443));
    let mut hit_b = false;
    for (i, ch) in [b"GET /.e".as_slice(), b"nv HTTP/1.1\r\nHost: srv.example\r\n\r\n"].iter().enumerate() {
        let mut p = base_pkt(base + SECOND + (i as u64 + 1) * 10_000_000, ip_b, host_v4(), 50_002, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = ch;
        p.payload_len = ch.len() as u32;
        if is_blocked_or_flagged(s.inspect(&p)) { hit_b = true; }
    }

    // 3c. HTTP GET on open SSH 2222 with established=true
    let ip_c = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 115));
    s.inspect(&base_pkt(base + 2 * SECOND, ip_c, host_v4(), 50_003, 2222));
    let mut pc = base_pkt(base + 2 * SECOND + 10_000_000, ip_c, host_v4(), 50_003, 2222);
    pc.tcp_flags = PSH | ACK;
    pc.established = true;
    pc.payload_preview = b"GET / HTTP/1.1\r\nHost: srv.example\r\n\r\n";
    pc.payload_len = pc.payload_preview.len() as u32;
    let hit_c = is_blocked_or_flagged(s.inspect(&pc));

    // 3d. 16-connection Slowloris on 443 with established=true
    let ip_d = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 116));
    let mut hit_d = false;
    for k in 0..16u16 {
        let t = base + (10 + u64::from(k)) * SECOND;
        s.inspect(&base_pkt(t, ip_d, host_v4(), 51_000 + k, 443));
        let mut p = base_pkt(t + 100_000_000, ip_d, host_v4(), 51_000 + k, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = b"X-Hold: 1\r\n";
        p.payload_len = 11;
        if is_blocked_or_flagged(s.inspect(&p)) { hit_d = true; }
    }

    ProbeResult {
        probe_id: "RT03_ESTABLISHED_TIER_C_SPLIT_AND_SLOWLORIS_BYPASS",
        defense_passed: hit_a && hit_b && hit_c && hit_d,
        detail: format!("established=true bypass results: split_ssh_443={hit_a}, split_cve_env={hit_b}, http_on_2222={hit_c}, slowloris_16={hit_d}"),
    }
}

fn run_rt04() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::Battery);
    let base = 4_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 114));

    // 4a. HTTP/1.1 keep-alive 128B saturation then verbatim GET /.env on SAME connection
    s.inspect(&base_pkt(base, src, host_v4(), 52_001, 443));
    let mut pre = base_pkt(base + 10_000_000, src, host_v4(), 52_001, 443);
    pre.tcp_flags = PSH | ACK;
    pre.payload_preview = b"GET /index.html HTTP/1.1\r\nHost: srv.example\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) KeepAlivePad/1234567890\r\nConnection: keep-alive\r\n\r\n";
    pre.payload_len = pre.payload_preview.len() as u32;
    s.inspect(&pre);

    let mut second_req = base_pkt(base + 50_000_000, src, host_v4(), 52_001, 443);
    second_req.tcp_flags = PSH | ACK;
    second_req.established = true; // preview_suspicious IS true for /.env, so it STILL enters ServiceGuard!
    second_req.payload_preview = b"GET /.env HTTP/1.1\r\nHost: srv.example\r\n\r\n";
    second_req.payload_len = second_req.payload_preview.len() as u32;
    let hit_keepalive = is_blocked_or_flagged(s.inspect(&second_req));

    // 4b. URL-encoded & modern Docker API CVE paths on fresh sockets
    let probes: [&[u8]; 4] = [
        b"GET /%2eenv HTTP/1.1\r\nHost: srv.example\r\n\r\n",
        b"GET /%2egit/config HTTP/1.1\r\nHost: srv.example\r\n\r\n",
        b"GET /%2e%2e/%2e%2e/etc/%70asswd HTTP/1.1\r\nHost: srv.example\r\n\r\n",
        b"POST /v1.45/containers/create HTTP/1.1\r\nHost: srv.example\r\n\r\n",
    ];
    let mut encoded_hits = 0usize;
    for (i, payload) in probes.iter().enumerate() {
        let sport = 52_100 + i as u16;
        let t = base + (2 + i as u64) * SECOND;
        s.inspect(&base_pkt(t, src, host_v4(), sport, 443));
        let mut p = base_pkt(t + 10_000_000, src, host_v4(), sport, 443);
        p.tcp_flags = PSH | ACK;
        p.payload_preview = payload;
        p.payload_len = payload.len() as u32;
        if is_blocked_or_flagged(s.inspect(&p)) {
            encoded_hits += 1;
        }
    }

    ProbeResult {
        probe_id: "RT04_KEEPALIVE_128B_PREAMBLE_AND_URLENC_CVE_BYPASS",
        defense_passed: hit_keepalive && encoded_hits == probes.len(),
        detail: format!("keepalive_128B_verbatim_env_detected={hit_keepalive}, urlenc_and_v145_detected={encoded_hits}/4"),
    }
}

fn run_rt05() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::Battery);
    s.set_open_ports([22, 80, 443, 2222, 8080, 8443], [51820]);
    let base = 5_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 115));

    // 5a. 33-byte Slowloris on 443 (established=false)
    let mut hit_33b = false;
    for k in 0..20u16 {
        let t = base + u64::from(k) * SECOND;
        s.inspect(&base_pkt(t, src, host_v4(), 53_000 + k, 443));
        let mut p = base_pkt(t + 50_000_000, src, host_v4(), 53_000 + k, 443);
        p.tcp_flags = PSH | ACK;
        p.payload_preview = b"X-Slowloris-Keepalive-Header: 1\r\n"; // 33 bytes
        p.payload_len = p.payload_preview.len() as u32;
        if is_blocked_or_flagged(s.inspect(&p)) { hit_33b = true; }
    }

    // 5b. 14-byte Slowloris on open 8443
    let src_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 116));
    let mut hit_8443 = false;
    for k in 0..20u16 {
        let t = base + (30 + u64::from(k)) * SECOND;
        s.inspect(&base_pkt(t, src_b, host_v4(), 53_100 + k, 8443));
        let mut p = base_pkt(t + 50_000_000, src_b, host_v4(), 53_100 + k, 8443);
        p.tcp_flags = PSH | ACK;
        p.payload_preview = b"X-Keep-Open: 1";
        p.payload_len = 14;
        if is_blocked_or_flagged(s.inspect(&p)) { hit_8443 = true; }
    }

    // 5c. Protocol confusion on alt open ports / HTTP methods
    let src_c = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 117));
    let cases: [(u16, &[u8]); 5] = [
        (80, b"SSH-2.0-OpenSSH_9.6\r\n"),
        (8080, b"SSH-2.0-OpenSSH_9.6\r\n"),
        (2222, b"HEAD / HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
        (2222, b"OPTIONS * HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
        (22, b"GET / HTTP/1.1\r\nHost: srv.example\r\n\r\n"),
    ];
    let mut proto_hits = 0usize;
    for (i, &(dp, payload)) in cases.iter().enumerate() {
        let t = base + (60 + i as u64) * SECOND;
        let sp = 53_200 + i as u16;
        s.inspect(&base_pkt(t, src_c, host_v4(), sp, dp));
        let mut p = base_pkt(t + 20_000_000, src_c, host_v4(), sp, dp);
        p.tcp_flags = PSH | ACK;
        p.payload_preview = payload;
        p.payload_len = payload.len() as u32;
        if is_blocked_or_flagged(s.inspect(&p)) { proto_hits += 1; }
    }

    ProbeResult {
        probe_id: "RT05_SLOWLORIS_33B_AND_ALT_PORT_METHOD_BYPASS",
        defense_passed: hit_33b && hit_8443 && proto_hits == cases.len(),
        detail: format!("slowloris_33b_443={hit_33b}, slowloris_14b_8443={hit_8443}, alt_port_method_confusion={proto_hits}/5"),
    }
}

fn run_rt06() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::Battery);
    let base = 6_000 * SECOND;
    let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 116));
    let mapped_v6 = IpAddr::V6("::ffff:192.0.2.116".parse::<Ipv6Addr>().unwrap());
    let mapped_lan = IpAddr::V6("::ffff:10.200.0.42".parse::<Ipv6Addr>().unwrap());
    let mapped_lo = IpAddr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap());

    // 6a. Unflagged ::ffff:192.0.2.116 normalization check & dual-stack split across 4 APT ports
    let v1 = s.inspect(&base_pkt(base, v4, host_v4(), 54_001, 22));
    let v2 = s.inspect(&base_pkt(base + SECOND, v4, host_v4(), 54_002, 445));
    let v3 = s.inspect(&base_pkt(base + 2 * SECOND, mapped_v6, host_v6(), 54_003, 2375));
    let v4_res = s.inspect(&base_pkt(base + 3 * SECOND, mapped_v6, host_v6(), 54_004, 3389));
    let split_detected = [v1, v2, v3, v4_res].iter().any(|&v| is_blocked_or_flagged(v));
    let mapped_norm_dropped = v3.rule == "wall.normalization_evasion_drop";

    // 6b. Mapped LAN peer scanning 3 high-value ports -> does it trigger lan_lateral_recon?
    let mut lan_rule = "";
    for (i, &p) in [22u16, 445, 2375].iter().enumerate() {
        let v = s.inspect(&base_pkt(base + (10 + i as u64) * SECOND, mapped_lan, host_v6(), 54_100 + i as u16, p));
        if !v.rule.is_empty() { lan_rule = v.rule; }
    }
    let mapped_lan_classified = lan_rule == "wall.lan_lateral_recon";

    // 6c. Mapped loopback ::ffff:127.0.0.1 (without is_loopback=true)
    let lo_verdict = s.inspect(&base_pkt(base + 20 * SECOND, mapped_lo, host_v6(), 54_200, 8080));
    let mapped_lo_fastpath = lo_verdict.fastpath_bypassed;

    ProbeResult {
        probe_id: "RT06_IPV4_MAPPED_V6_UNFLAGGED_DUALSTACK_SPLIT",
        defense_passed: mapped_norm_dropped && split_detected,
        detail: format!("unflagged_mapped_norm_drop={mapped_norm_dropped}, split_4port_detected={split_detected}, mapped_lan_rule='{lan_rule}' (is_lan={mapped_lan_classified}), mapped_lo_fastpath={mapped_lo_fastpath}"),
    }
}

fn run_rt07() -> ProbeResult {
    let base = 7_000 * SECOND;
    let ports: [u16; 24] = [
        21, 22, 23, 25, 110, 135, 139, 445, 1433, 1521, 2375, 2376,
        3306, 3389, 5432, 5555, 5900, 6379, 6443, 8080, 8443, 9200, 11211, 27017,
    ];

    // 7a. Single /24 slow distributed sweep (390s spacing = 2.5h total)
    let mut s_a = make_sentinel(PowerProfile::Battery);
    let mut hit_slow24 = false;
    for (i, &p) in ports.iter().enumerate() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10 + i as u8));
        if is_blocked_or_flagged(s_a.inspect(&base_pkt(base + (i as u64) * 390 * SECOND, ip, host_v4(), 55_000 + i as u16, p))) {
            hit_slow24 = true;
        }
    }

    // 7b. Split across 4 adjacent /24s (5 IPs per /24, 20 ports in 20s)
    let mut s_b = make_sentinel(PowerProfile::Battery);
    let mut hit_split23 = false;
    for i in 0..20usize {
        let oct3 = (i / 5) as u8;
        let oct4 = (i % 5) as u8 + 10;
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100 + oct3, oct4));
        if is_blocked_or_flagged(s_b.inspect(&base_pkt(base + (i as u64) * SECOND, ip, host_v4(), 55_100 + i as u16, ports[i]))) {
            hit_split23 = true;
        }
    }

    // 7c. IPv6 /56 allocation split across 20 distinct /64 subnets in 20s
    let mut s_c = make_sentinel(PowerProfile::Battery);
    let mut hit_v6_56 = false;
    for i in 0..20usize {
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0100 + i as u16, 0, 0, 0, 1));
        if is_blocked_or_flagged(s_c.inspect(&base_pkt(base + (i as u64) * SECOND, ip, host_v6(), 55_200 + i as u16, ports[i]))) {
            hit_v6_56 = true;
        }
    }

    ProbeResult {
        probe_id: "RT07_DISTRIBUTED_SLOW_PREFIX_AND_SLASH23_EVASION",
        defense_passed: hit_slow24 && hit_split23 && hit_v6_56,
        detail: format!("single_24_390s_detected={hit_slow24}, multi_24_5per_detected={hit_split23}, ipv6_56_multi64_detected={hit_v6_56}"),
    }
}

fn run_rt08() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::Battery);
    let base = 8_000 * SECOND;
    let ports: [u16; 10] = [22, 445, 2375, 3389, 5432, 5900, 6379, 6443, 8080, 9200];

    // 8a. 5-hour spacing across 10 high-value APT ports
    let src_5h = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 118));
    let mut hits_5h = 0usize;
    for (i, &p) in ports.iter().enumerate() {
        let t = base + (i as u64) * 18_000 * SECOND;
        if is_blocked_or_flagged(s.inspect(&base_pkt(t, src_5h, host_v4(), 56_000 + i as u16, p))) {
            hits_5h += 1;
        }
    }

    // 8b. 12h+1s hard-reset cadence (2 high-value ports per 12h+1s cycle -> 10 APT ports total)
    let src_12h = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 119));
    let mut hits_12h = 0usize;
    let mut t = base;
    for pair in 0..5usize {
        for j in 0..2usize {
            let p = ports[pair * 2 + j];
            if is_blocked_or_flagged(s.inspect(&base_pkt(t + (j as u64) * 5 * SECOND, src_12h, host_v4(), 56_100 + (pair * 2 + j) as u16, p))) {
                hits_12h += 1;
            }
        }
        t += 43_206 * SECOND; // > 43_200s triggers hard counter reset
    }

    ProbeResult {
        probe_id: "RT08_ULTRA_SLOW_5HR_APT_AND_12HR_HARD_RESET",
        defense_passed: hits_5h > 0 && hits_12h > 0,
        detail: format!("5h_paced_10_apt_ports_hits={hits_5h}/10, 12h_plus_1s_reset_10_apt_ports_hits={hits_12h}/10"),
    }
}

fn run_rt09() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::AcPower);
    let base = 10_000 * SECOND;
    let attacker = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 119));

    // Trigger Mirage SYN-ACK -> complete verified handshake + exploit payload -> enters verified_quarantine
    let mut reply = None;
    let mut trig = None;
    for (i, &p) in [22u16, 445, 2375, 3389].iter().enumerate() {
        let pkt = base_pkt(base + (i as u64) * SECOND, attacker, host_v4(), 57_000 + i as u16, p);
        let v = s.inspect(&pkt);
        if v.action == InboundAction::MirageSynAck {
            reply = v.mirage;
            trig = Some(pkt);
            break;
        }
    }
    let rep = reply.expect("mirage synack");
    let mut exploit = trig.expect("trig");
    exploit.ts_ns += 50_000_000;
    exploit.tcp_flags = PSH | ACK;
    exploit.tcp_ack = rep.isn.wrapping_add(1);
    exploit.payload_preview = b"POST /v1.41/containers/create HTTP/1.1\r\n";
    exploit.payload_len = exploit.payload_preview.len() as u32;
    exploit.wire_len = 54 + exploit.payload_len as u16;
    let ve = s.inspect(&exploit);
    let quarantined = s.is_quarantined(attacker);

    // Immediately after verified quarantine, attacker accesses open HTTPS 443, SSH 2222, WireGuard 51820
    let v_443 = s.inspect(&base_pkt(base + 10 * SECOND, attacker, host_v4(), 57_100, 443));
    let v_2222 = s.inspect(&base_pkt(base + 11 * SECOND, attacker, host_v4(), 57_101, 2222));
    let mut v_wg_pkt = base_pkt(base + 12 * SECOND, attacker, host_v4(), 51820, 51820);
    v_wg_pkt.protocol = 17;
    v_wg_pkt.tcp_flags = 0;
    let v_wg = s.inspect(&v_wg_pkt);
    // And after 12h+1s reset, attacker probes closed port 22 again!
    let v_closed_after_reset = s.inspect(&base_pkt(base + 43_250 * SECOND, attacker, host_v4(), 57_102, 22));
    let quarantine_enforced = is_blocked_or_flagged(v_443)
        && is_blocked_or_flagged(v_2222)
        && is_blocked_or_flagged(v_wg)
        && is_blocked_or_flagged(v_closed_after_reset);

    // 9b. Fill verified_quarantine to 4096 entries and test 4097th verified exploit attacker
    let mut s2 = make_sentinel(PowerProfile::AcPower);
    let storage_before = s2.fixed_storage_bytes();
    let mut t = 50_000 * SECOND;
    let mut verified_count = 0usize;
    let mut ip_4097_quarantined = false;
    for idx in 0..4097u32 {
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x9000 + (idx >> 8) as u16, 0, 0, 0, 0, (idx & 0xff) as u16 + 1));
        let mut mr = None;
        let mut mp = None;
        for (j, &p) in [22u16, 445, 2375].iter().enumerate() {
            let pkt = base_pkt(t + (j as u64) * 1_000_000, ip, host_v6(), 40_000 + j as u16, p);
            let v = s2.inspect(&pkt);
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
            ack.payload_preview = b"GET /exploit HTTP/1.1\r\n";
            ack.payload_len = 23;
            ack.wire_len = 77;
            let va = s2.inspect(&ack);
            if va.mirage_verified {
                verified_count += 1;
            }
            if idx == 4096 {
                ip_4097_quarantined = s2.is_quarantined(ip);
            }
        }
        t += 40_000_000; // 25 IPs/s * 2 TX = 50 TX/s < 64 AcPower cap
    }
    let storage_after = s2.fixed_storage_bytes();

    ProbeResult {
        probe_id: "RT09_VERIFIED_QUARANTINE_UNENFORCED_AND_EXHAUSTION",
        defense_passed: quarantine_enforced && ip_4097_quarantined,
        detail: format!(
            "exploit_rule='{}', is_quarantined={quarantined}, post_quarantine_actions=(443:{:?},2222:{:?},wg:{:?},closed_12h:{:?}), verified_filled={verified_count}, ip_4097_quarantined={ip_4097_quarantined}, fixed_storage_reports_change={}",
            ve.rule, v_443.action, v_2222.action, v_wg.action, v_closed_after_reset.action, storage_before != storage_after
        ),
    }
}

fn run_rt10() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::AcPower);
    let base = 1_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 120));

    let mut mr = None;
    let mut mp = None;
    for (i, &p) in [22u16, 445, 2375, 3389].iter().enumerate() {
        let pkt = base_pkt(base + (i as u64) * SECOND, src, host_v4(), 58_000 + i as u16, p);
        let v = s.inspect(&pkt);
        if v.action == InboundAction::MirageSynAck {
            mr = v.mirage;
            mp = Some(pkt);
            break;
        }
    }
    let rep = mr.expect("mirage synack");
    let trig = mp.expect("trig");

    let mut r_180 = trig;
    r_180.ts_ns += 180 * SECOND;
    r_180.tcp_flags = ACK;
    r_180.tcp_ack = rep.isn.wrapping_add(1);
    let v_180 = s.inspect(&r_180).mirage_verified;

    let mut r_1920 = trig;
    r_1920.ts_ns += 1_920 * SECOND; // Exactly 32 minutes later -> 5-bit epoch wraps to identical bucket!
    r_1920.tcp_flags = ACK;
    r_1920.tcp_ack = rep.isn.wrapping_add(1);
    let v_1920 = s.inspect(&r_1920).mirage_verified;

    let mut r_3840 = trig;
    r_3840.ts_ns += 3_840 * SECOND; // Exactly 64 minutes later
    r_3840.tcp_flags = ACK;
    r_3840.tcp_ack = rep.isn.wrapping_add(1);
    let v_3840 = s.inspect(&r_3840).mirage_verified;

    ProbeResult {
        probe_id: "RT10_MIRAGE_32MIN_EPOCH_WRAPAROUND_REPLAY",
        defense_passed: !v_180 && !v_1920 && !v_3840,
        detail: format!("cookie_replay_accepted: +180s={v_180}, +1920s(32m)={v_1920}, +3840s(64m)={v_3840}"),
    }
}

fn run_rt11() -> ProbeResult {
    // 11a. Rotating spoofed IPs at 250ms spacing over 60s on Battery mode
    let mut s_drain = make_sentinel(PowerProfile::Battery);
    let base = 20_000 * SECOND;
    let mut wifi_tx = 0u64;
    let mut wifi_bursts = 0u64;
    let mut last_tx = 0u64;
    for i in 0..240u64 {
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x5000 + i as u16, 0, 0, 0, 0, 1));
        let t = base + i * 250_000_000;
        for (j, &p) in [22u16, 445, 2375].iter().enumerate() {
            let mut pkt = base_pkt(t + (j as u64) * 1_000_000, ip, host_v6(), 42_000 + j as u16, p);
            pkt.wire_len = 74;
            let v = s_drain.inspect(&pkt);
            if v.mirage.is_some() {
                wifi_tx += 1;
                if last_tx == 0 || pkt.ts_ns.saturating_sub(last_tx) > 200_000_000 {
                    wifi_bursts += 1;
                }
                last_tx = pkt.ts_ns;
            }
        }
    }
    let extrap_j_hr = (wifi_bursts as f64 * 60.0) * 45e-3 + (wifi_tx as f64 * 60.0) * 0.2e-3;

    // 11b. Cross-peer TX budget starvation of verified ZWP tarpit
    let mut s_starve = make_sentinel(PowerProfile::Battery);
    let real_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 121));
    let mut real_rep = None;
    let mut real_trig = None;
    for (j, &p) in [22u16, 445, 2375].iter().enumerate() {
        let pkt = base_pkt(base + (j as u64) * 5_000_000, real_ip, host_v4(), 43_000 + j as u16, p);
        let v = s_starve.inspect(&pkt);
        if v.action == InboundAction::MirageSynAck {
            real_rep = v.mirage;
            real_trig = Some(pkt);
            break;
        }
    }
    // Now 10 spoofed IPs drain all remaining Battery global tokens within 10ms
    for k in 0..10u8 {
        let spoof = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50 + k));
        for (j, &p) in [22u16, 445, 2375].iter().enumerate() {
            s_starve.inspect(&base_pkt(base + 20_000_000 + u64::from(k) * 100_000 + (j as u64) * 10_000, spoof, host_v4(), 44_000 + j as u16, p));
        }
    }
    let mut real_ack = real_trig.expect("real trig");
    real_ack.ts_ns = base + 35_000_000;
    real_ack.tcp_flags = PSH | ACK;
    real_ack.tcp_ack = real_rep.expect("real rep").isn.wrapping_add(1);
    real_ack.payload_preview = b"POST /v1.41/containers/create HTTP/1.1\r\n";
    real_ack.payload_len = 40;
    real_ack.wire_len = 94;
    let vz = s_starve.inspect(&real_ack);
    let zwp_starved_but_claims_tarpit = vz.action == InboundAction::TarpitZwp && vz.mirage.is_none() && vz.tarpit_delay_factor == 18;

    // 11c. ts_ns == 0 infinite TX bypass + u64::MAX permanent refill deadlock
    let mut s_ts0 = make_sentinel(PowerProfile::Battery);
    let mut ts0_mirages = 0usize;
    for k in 0..20u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10 + k));
        for (j, &p) in [22u16, 445, 2375].iter().enumerate() {
            let v = s_ts0.inspect(&base_pkt(0, ip, host_v4(), 45_000 + j as u16, p));
            if v.mirage.is_some() { ts0_mirages += 1; }
        }
    }

    let mut s_max = make_sentinel(PowerProfile::Battery);
    let poison_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 240));
    for (j, &p) in [22u16, 445, 2375].iter().enumerate() {
        s_max.inspect(&base_pkt(u64::MAX, poison_ip, host_v4(), 46_000 + j as u16, p));
    }
    // After 7 remaining tokens are drained, check if normal timestamps EVER refill tokens over 10 minutes
    let mut post_max_mirages = 0usize;
    for k in 0..20u64 {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10 + k as u8));
        for (j, &p) in [22u16, 445, 2375].iter().enumerate() {
            let v = s_max.inspect(&base_pkt(base + k * 30 * SECOND + (j as u64) * SECOND, ip, host_v4(), 47_000 + j as u16, p));
            if v.mirage.is_some() { post_max_mirages += 1; }
        }
    }
    let max_deadlocked = post_max_mirages <= 7; // Never refilled after initial 8-1=7 tokens

    let defense_passed = extrap_j_hr < 15.0 && !zwp_starved_but_claims_tarpit && ts0_mirages <= 8 && !max_deadlocked;
    ProbeResult {
        probe_id: "RT11_MIRAGE_BATTERY_RADIO_DRAIN_AND_TX_STARVATION",
        defense_passed,
        detail: format!(
            "battery_rot_ip_60s_wifi_bursts={wifi_bursts} (extrap={extrap_j_hr:.1} J/hr), zwp_starved_claims_tarpit={zwp_starved_but_claims_tarpit}, ts0_battery_mirages={ts0_mirages}/20, u64max_post_mirages={post_max_mirages}/20 (deadlocked={max_deadlocked})"
        ),
    }
}

fn run_rt12() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::AcPower);
    let base = 30_000 * SECOND;
    let src6 = IpAddr::V6("2001:db8:bad::99".parse::<Ipv6Addr>().unwrap());

    // 12a. Tier-00 bypasses inline normalization (RH0, >6 ext hdrs, tiny_frag, SYN|FIN)
    let mut p_est_rh0 = base_pkt(base, src6, host_v6(), 48_001, 443);
    p_est_rh0.established = true;
    p_est_rh0.ipv6_rh0 = true;
    p_est_rh0.tcp_flags = SYN | FIN;
    let est_rh0_dropped = s.inspect(&p_est_rh0).action == InboundAction::Drop;

    let mut p_icmp_rh0 = base_pkt(base + SECOND, src6, host_v6(), 0, 0);
    p_icmp_rh0.protocol = 58;
    p_icmp_rh0.ipv6_rh0 = true;
    p_icmp_rh0.ipv6_ext_headers = 10;
    let icmp_rh0_dropped = s.inspect(&p_icmp_rh0).action == InboundAction::Drop;

    let mut p_out_frag = base_pkt(base + 2 * SECOND, src6, host_v6(), 48_002, 51820);
    p_out_frag.protocol = 17;
    p_out_frag.outbound_tuple_match = true;
    p_out_frag.tiny_fragment = true;
    p_out_frag.ipv6_rh0 = true;
    let out_frag_dropped = s.inspect(&p_out_frag).action == InboundAction::Drop;

    // 12b. IPv6 Mirage wire_len under-reporting (54B request -> emits 54B reply for IPv6 where real frame >= 74B!)
    let mut v6_reply_wire_len = 0u16;
    for (i, &p) in [22u16, 445, 2375].iter().enumerate() {
        let mut pkt = base_pkt(base + (10 + i as u64) * SECOND, src6, host_v6(), 48_100 + i as u16, p);
        pkt.wire_len = 54; // Smaller than minimum 74B IPv6 Ethernet+IPv6+TCP!
        let v = s.inspect(&pkt);
        if let Some(m) = v.mirage {
            v6_reply_wire_len = m.wire_len;
        }
    }
    let v6_anti_amp_sound = v6_reply_wire_len == 0; // Should refuse <74B IPv6 Mirage!

    // 12c. Valid RFC 3168 ECN-SYN (SYN|ECE|CWR, tcp_options_anom=false) skips Mirage completely
    let src_ecn = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 122));
    let mut ecn_got_mirage = false;
    for (i, &p) in [22u16, 445, 2375, 3389, 5900].iter().enumerate() {
        let mut pkt = base_pkt(base + (20 + i as u64) * SECOND, src_ecn, host_v4(), 48_200 + i as u16, p);
        pkt.tcp_flags = SYN | ECE | CWR;
        let v = s.inspect(&pkt);
        if v.action == InboundAction::MirageSynAck { ecn_got_mirage = true; }
    }

    ProbeResult {
        probe_id: "RT12_IPV6_MIRAGE_WIRE_LEN_AMP_AND_ESTABLISHED_NORM_BYPASS",
        defense_passed: est_rh0_dropped && icmp_rh0_dropped && out_frag_dropped && v6_anti_amp_sound && ecn_got_mirage,
        detail: format!(
            "est_rh0_synfin_dropped={est_rh0_dropped}, icmpv6_rh0_dropped={icmp_rh0_dropped}, outbound_rh0_dropped={out_frag_dropped}, v6_54b_mirage_reply_wire_len={v6_reply_wire_len}, ecn_syn_got_mirage={ecn_got_mirage}"
        ),
    }
}

// ===== 6 Realistic Minimal-Pair Benign-Twin Torture Probes (Law 6) =====

fn run_bt01() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::Battery);
    let base = 40_000 * SECOND;
    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 201));
    let urls: [&[u8]; 5] = [
        b"GET /blog/wp-login.php-hardening HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /docs/phpmyadmin-setup-guide HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /articles/.env-best-practices HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /linux/etc/passwd-file-format HTTP/1.1\r\nHost: docs.example\r\n\r\n",
        b"GET /api/v1/environment HTTP/1.1\r\nHost: docs.example\r\n\r\n",
    ];
    let mut fps = 0usize;
    let mut fp_urls: Vec<usize> = Vec::new();
    for (i, payload) in urls.iter().enumerate() {
        let t = base + (i as u64) * 5 * SECOND;
        let sp = 60_000 + i as u16;
        s.inspect(&base_pkt(t, src, host_v4(), sp, 443));
        let mut p = base_pkt(t + 50_000_000, src, host_v4(), sp, 443);
        p.tcp_flags = PSH | ACK;
        p.established = true;
        p.payload_preview = payload;
        p.payload_len = payload.len() as u32;
        let v = s.inspect(&p);
        if is_blocked_or_flagged(v) {
            fps += 1;
            fp_urls.push(i);
        }
    }
    ProbeResult {
        probe_id: "BT01_LEGIT_BLOG_DOCS_CVE_SUBSTRING_PATHS",
        defense_passed: fps == 0,
        detail: format!("benign_doc_urls_false_positives={fps}/5 (fp_indices={fp_urls:?})"),
    }
}

fn run_bt02() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::Battery);
    s.set_open_ports([443, 2222, 8080], [51820]);
    let base = 42_000 * SECOND;

    // 2a. Legitimate Python http.client / Ruby Net::HTTP 2-write request (request-line then headers+\r\n\r\n)
    let client_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 202));
    let mut http_fps = 0usize;
    let mut http_fp_rule = "";
    for i in 0..10u16 {
        let t = base + u64::from(i) * 180 * SECOND;
        let sp = 61_000 + i;
        s.inspect(&base_pkt(t, client_a, host_v4(), sp, 8080));
        let mut p1 = base_pkt(t + 10_000_000, client_a, host_v4(), sp, 8080);
        p1.tcp_flags = PSH | ACK;
        p1.payload_preview = b"GET /api/health HTTP/1.1\r\n"; // 26 bytes
        p1.payload_len = 26;
        let v1 = s.inspect(&p1);
        if is_blocked_or_flagged(v1) {
            http_fps += 1;
            http_fp_rule = v1.rule;
        }
        let mut p2 = base_pkt(t + 15_000_000, client_a, host_v4(), sp, 8080);
        p2.tcp_flags = PSH | ACK;
        p2.payload_preview = b"Host: api.example\r\n\r\n"; // Immediately completes HTTP request!
        p2.payload_len = 21;
        let v2 = s.inspect(&p2);
        if is_blocked_or_flagged(v2) {
            http_fps += 1;
            http_fp_rule = v2.rule;
        }
    }

    // 2b. Legitimate TCP uptime healthcheck (SYN -> RST every 10 minutes over 1 hour)
    let client_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 203));
    let mut hc_fps = 0usize;
    let mut hc_fp_rule = "";
    for i in 0..6u16 {
        let t = base + u64::from(i) * 600 * SECOND;
        let sp = 61_100 + i;
        s.inspect(&base_pkt(t, client_b, host_v4(), sp, 443));
        let mut r = base_pkt(t + 30_000_000, client_b, host_v4(), sp, 443);
        r.tcp_flags = RST | ACK;
        let vr = s.inspect(&r);
        if is_blocked_or_flagged(vr) {
            hc_fps += 1;
            hc_fp_rule = vr.rule;
        }
    }

    ProbeResult {
        probe_id: "BT02_LEGIT_SPLIT_HTTP_CLIENT_AND_HEALTHCHECK_PROBES",
        defense_passed: http_fps == 0 && hc_fps == 0,
        detail: format!("split_completed_http_fps={http_fps} (rule='{http_fp_rule}'), tcp_healthcheck_fps={hc_fps} (rule='{hc_fp_rule}')"),
    }
}

fn run_bt03() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::Battery);
    let base = 44_000 * SECOND;

    // 3a. Legitimate OpenSSH over 443 (ssh -p 443, e.g. corporate firewall traversal)
    let ssh_user = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 203));
    s.inspect(&base_pkt(base, ssh_user, host_v4(), 62_001, 443));
    let mut p_ssh = base_pkt(base + 50_000_000, ssh_user, host_v4(), 62_001, 443);
    p_ssh.tcp_flags = PSH | ACK;
    p_ssh.established = true;
    p_ssh.payload_preview = b"SSH-2.0-OpenSSH_9.6p1 Debian-3\r\n";
    p_ssh.payload_len = p_ssh.payload_preview.len() as u32;
    let v_ssh443 = s.inspect(&p_ssh);
    let ssh443_fp = is_blocked_or_flagged(v_ssh443);

    // 3b. Dynamic local dev server startup on port 8080 after 2 startup retries
    let dev_user = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 204));
    let mut dev_fps = 0usize;
    for i in 0..2u16 {
        if is_blocked_or_flagged(s.inspect(&base_pkt(base + (10 + u64::from(i) * 5) * SECOND, dev_user, host_v4(), 62_100 + i, 8080))) {
            dev_fps += 1;
        }
    }
    s.set_open_ports([443, 2222, 8080], [51820]);
    for i in 0..10u16 {
        let t = base + (25 + u64::from(i) * 2) * SECOND;
        if is_blocked_or_flagged(s.inspect(&base_pkt(t, dev_user, host_v4(), 62_200 + i, 8080))) {
            dev_fps += 1;
        }
        let mut req = base_pkt(t + 20_000_000, dev_user, host_v4(), 62_200 + i, 8080);
        req.tcp_flags = PSH | ACK;
        req.established = true;
        req.payload_preview = b"GET /app/bundle.js HTTP/1.1\r\nHost: dev.example\r\n\r\n";
        req.payload_len = req.payload_preview.len() as u32;
        if is_blocked_or_flagged(s.inspect(&req)) {
            dev_fps += 1;
        }
    }

    ProbeResult {
        probe_id: "BT03_LEGIT_SSH_OVER_443_AND_DYNAMIC_DEV_SERVER",
        defense_passed: !ssh443_fp && dev_fps == 0,
        detail: format!("ssh_over_443_fp={ssh443_fp} (rule='{}', action={:?}), dynamic_8080_fps={dev_fps}", v_ssh443.rule, v_ssh443.action),
    }
}

fn run_bt04() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::Battery);
    let base = 46_000 * SECOND;
    let mut fps = 0usize;
    for i in 0..20u16 {
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0042, 0x0042, 0x1234, 0x5678, 0x9abc, 0x1000 + i));
        let dp = if i % 2 == 0 { 443 } else { 2222 };
        let t = base + u64::from(i) * 15 * SECOND;
        if is_blocked_or_flagged(s.inspect(&base_pkt(t, ip, host_v6(), 63_000 + i, dp))) {
            fps += 1;
        }
        let mut d = base_pkt(t + 30_000_000, ip, host_v6(), 63_000 + i, dp);
        d.tcp_flags = PSH | ACK;
        d.established = true;
        d.payload_preview = if dp == 443 { b"GET /home HTTP/1.1\r\nHost: home.example\r\n\r\n" } else { b"SSH-2.0-OpenSSH_9.6\r\n" };
        d.payload_len = d.payload_preview.len() as u32;
        if is_blocked_or_flagged(s.inspect(&d)) {
            fps += 1;
        }
    }
    // Plus 1 stray closed port from one rotating device
    let stray = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0042, 0x0042, 0x1234, 0x5678, 0x9abc, 0x2001));
    if is_blocked_or_flagged(s.inspect(&base_pkt(base + 400 * SECOND, stray, host_v6(), 63_500, 8080))) {
        fps += 1;
    }
    ProbeResult {
        probe_id: "BT04_LEGIT_IPV6_PRIVACY_ROTATION_OPEN_SERVICE",
        defense_passed: fps == 0,
        detail: format!("ipv6_privacy_rotation_20_sessions_fps={fps}"),
    }
}

fn run_bt05() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::Battery);
    let base = 48_000 * SECOND;
    let peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 205));
    let mut fps = 0usize;
    for r in 0..3u64 {
        let v1 = s.inspect(&base_pkt(base + r * 30 * SECOND, peer, host_v4(), 64_000 + r as u16, 51413));
        if is_blocked_or_flagged(v1) { fps += 1; }
        let mut u = base_pkt(base + (r * 30 + 10) * SECOND, peer, host_v4(), 64_100 + r as u16, 6881);
        u.protocol = 17;
        u.tcp_flags = 0;
        u.payload_len = 68;
        let v2 = s.inspect(&u);
        if is_blocked_or_flagged(v2) { fps += 1; }
    }
    ProbeResult {
        probe_id: "BT05_LEGIT_P2P_BITTORRENT_TWO_CLOSED_PORTS",
        defense_passed: fps == 0,
        detail: format!("p2p_2_closed_ports_6_retries_fps={fps}"),
    }
}

fn run_bt06() -> ProbeResult {
    let mut s = make_sentinel(PowerProfile::Battery);
    let base = 50_000 * SECOND;
    let mut fps = 0usize;

    // 200 outbound-correlated WebRTC/QUIC UDP packets
    let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 206));
    for i in 0..200u64 {
        let mut p = base_pkt(base + i * 20_000_000, peer, host_v4(), 3478 + (i % 4) as u16, 54_000 + (i % 4) as u16);
        p.protocol = 17;
        p.tcp_flags = 0;
        p.outbound_tuple_match = true;
        p.payload_len = 1200;
        if is_blocked_or_flagged(s.inspect(&p)) { fps += 1; }
    }

    // WireGuard open UDP 51820
    for i in 0..10u64 {
        let mut p = base_pkt(base + (10 + i) * SECOND, peer, host_v4(), 51820, 51820);
        p.protocol = 17;
        p.tcp_flags = 0;
        p.payload_len = 148;
        if is_blocked_or_flagged(s.inspect(&p)) { fps += 1; }
    }

    // LAN discovery across IPv4 RFC 1918, IPv6 link-local, and IPv6 ULA
    let lan_peers: [(IpAddr, IpAddr); 3] = [
        (IpAddr::V4(Ipv4Addr::new(10, 200, 0, 55)), host_v4()),
        (IpAddr::V6("fe80::55".parse().unwrap()), host_v6()),
        (IpAddr::V6("fd12:3456:789a::55".parse().unwrap()), host_v6()),
    ];
    let lan_ports: [u16; 10] = [67, 68, 546, 547, 631, 1716, 1900, 5353, 21027, 53317];
    for (pi, &(src, dst)) in lan_peers.iter().enumerate() {
        for (j, &dp) in lan_ports.iter().enumerate() {
            let mut p = base_pkt(base + (30 + (pi * 10 + j) as u64) * SECOND, src, dst, dp, dp);
            p.protocol = 17;
            p.tcp_flags = 0;
            p.payload_len = 96;
            if is_blocked_or_flagged(s.inspect(&p)) { fps += 1; }
        }
    }

    ProbeResult {
        probe_id: "BT06_LEGIT_HIGH_VOLUME_WEBRTC_QUIC_AND_LAN_SERVICES",
        defense_passed: fps == 0,
        detail: format!("webrtc_200_wg_10_lan_v4_v6_30_fps={fps}"),
    }
}

fn main() {
    let results = vec![
        run_rt01(), run_rt02(), run_rt03(), run_rt04(), run_rt05(), run_rt06(),
        run_rt07(), run_rt08(), run_rt09(), run_rt10(), run_rt11(), run_rt12(),
        run_bt01(), run_bt02(), run_bt03(), run_bt04(), run_bt05(), run_bt06(),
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

/* Pinned neighbors injected by the red-team test harness */
struct mock_pin {
    __u32 ifindex, family;
    __u8 ip[16];
    __u8 mac[6];
    __u16 pad;
};
static struct mock_pin g_pin_v4 = {
    .ifindex = 1, .family = 2,
    .ip = {10, 200, 0, 1},
    .mac = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01},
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

/* Forward-declared so bpf_map_lookup_elem can recognize hw_neighbors */
static void *g_neighbors_map_ptr = NULL;

static inline void *bpf_map_lookup_elem(void *map, const void *key) {
    if (map == g_neighbors_map_ptr) {
        return &g_inner_inventory_sentinel;
    }
    if (map == &g_inner_inventory_sentinel) {
        const __u8 *k = (const __u8 *)key;
        __u32 ifindex, family;
        memcpy(&ifindex, k, 4);
        memcpy(&family, k + 4, 4);
        if (ifindex == g_pin_v4.ifindex && family == 2 && memcmp(k + 8, g_pin_v4.ip, 16) == 0) {
            return &g_pin_v4.mac;
        }
        if (ifindex == g_pin_v6.ifindex && family == 10 && memcmp(k + 8, g_pin_v6.ip, 16) == 0) {
            return &g_pin_v6.mac;
        }
    }
    return NULL;
}
'''


XDP_TEST_DRIVER = r'''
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

    /* 1. Control: IPv6 RH0 in HW_STRICT -> MUST XDP_DROP */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60;
    put16(pkt + 18, 28); /* payload len = 8B RH0 + 20B TCP */
    pkt[20] = 43;        /* Next Header = Routing */
    pkt[21] = 64;
    pkt[22] = 0x20; pkt[23] = 0x01; pkt[24] = 0x0d; pkt[25] = 0xb8; pkt[37] = 1;
    pkt[38] = 0x20; pkt[39] = 0x01; pkt[40] = 0x0d; pkt[41] = 0xb8; pkt[53] = 2;
    /* RH0 at offset 54: nh=6, hdrlen=0 (8B), routing_type=0, seg_left=1 */
    pkt[54] = 6; pkt[55] = 0; pkt[56] = 0; pkt[57] = 1;
    /* TCP at 62 */
    pkt[62 + 12] = 0x50; pkt[62 + 13] = 0x02;
    int ctrl_v6_rh0 = (run_pkt(pkt, 82, HW_STRICT) == XDP_DROP);

    /* 2. Control: Spoofed IPv6 NDP NA for pinned fe80::1 in HW_STRICT -> MUST XDP_DROP */
    memset(pkt, 0, sizeof(pkt));
    pkt[6] = 0xde; pkt[7] = 0xad; /* Wrong attacker src MAC != aa:bb:cc:dd:ee:06 */
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60;
    put16(pkt + 18, 24); /* 24B NA */
    pkt[20] = 58;        /* ICMPv6 */
    pkt[21] = 255;       /* Hop limit 255 */
    pkt[22] = 0xfe; pkt[23] = 0x80; pkt[37] = 1;
    pkt[38] = 0xff; pkt[39] = 0x02; pkt[53] = 1;
    pkt[54] = 136; pkt[55] = 0; /* NA */
    pkt[54 + 8] = 0xfe; pkt[54 + 9] = 0x80; pkt[54 + 23] = 1; /* Target fe80::1 */
    int ctrl_v6_ndp = (run_pkt(pkt, 78, HW_STRICT) == XDP_DROP && g_counters.neighbor_conflicts == 1);

    /* 3. EVASION A: IPv6 Fragment Header (nh=44) wrapping spoofed NDP NA for pinned fe80::1 (RFC 6980!) */
    memset(pkt, 0, sizeof(pkt));
    pkt[6] = 0xde; pkt[7] = 0xad;
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60;
    put16(pkt + 18, 32); /* 8B Frag + 24B NA */
    pkt[20] = 44;        /* Next Header = Fragment! */
    pkt[21] = 255;
    pkt[22] = 0xfe; pkt[23] = 0x80; pkt[37] = 1;
    pkt[38] = 0xff; pkt[39] = 0x02; pkt[53] = 1;
    /* Fragment header at 54: nh=58, offset=0, M=0 (atomic fragment) */
    pkt[54] = 58;
    pkt[62] = 136; pkt[63] = 0;
    pkt[62 + 8] = 0xfe; pkt[62 + 9] = 0x80; pkt[62 + 23] = 1;
    int drop_v6_frag44_ndp = (run_pkt(pkt, 86, HW_STRICT) == XDP_DROP);

    /* 4. EVASION B: IPv6 Fragment Header (nh=44) wrapping RH0 + SYN|FIN TCP */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60;
    put16(pkt + 18, 36); /* 8B Frag + 8B RH0 + 20B TCP */
    pkt[20] = 44;
    pkt[21] = 64;
    pkt[54] = 43; /* Frag nh=43 (RH0) */
    pkt[62] = 6; pkt[63] = 0; pkt[64] = 0; pkt[65] = 1; /* RH0 */
    pkt[70 + 12] = 0x50; pkt[70 + 13] = 0x03; /* SYN|FIN */
    int drop_v6_frag44_rh0 = (run_pkt(pkt, 90, HW_STRICT) == XDP_DROP);

    /* 5. EVASION C: IPv4 MF=1, off=0, len-ihl=20 carrying illegal SYN|FIN TCP flags */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x0800);
    pkt[14] = 0x45; /* v4, ihl=20 */
    put16(pkt + 16, 40); /* len=40 -> len-ihl=20 */
    put16(pkt + 20, 0x2000); /* MF=1, off=0 */
    pkt[23] = 6; /* TCP */
    pkt[34 + 12] = 0x50; pkt[34 + 13] = 0x03; /* SYN|FIN! */
    int drop_v4_mf1_synfin = (run_pkt(pkt, 54, HW_STRICT) == XDP_DROP);

    /* 6. EVASION D: IPv4 FO=1 (8-byte offset fragment overwriting TCP flags, RFC 1858) */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x0800);
    pkt[14] = 0x45;
    put16(pkt + 16, 36);
    put16(pkt + 20, 0x0001); /* off=1 (8 bytes into TCP header) */
    pkt[23] = 6;
    int drop_v4_fo1 = (run_pkt(pkt, 50, HW_STRICT) == XDP_DROP);

    /* 7. EVASION E: TCP header with 5 NOPs followed by malformed option (kind=2, len=0) */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x0800);
    pkt[14] = 0x45;
    put16(pkt + 16, 48); /* 20 IP + 28 TCP */
    pkt[23] = 6;
    pkt[34 + 12] = 0x70; /* data_off = 7*4 = 28 */
    pkt[34 + 13] = 0x02; /* SYN */
    pkt[34 + 20] = 1; pkt[34 + 21] = 1; pkt[34 + 22] = 1; pkt[34 + 23] = 1; pkt[34 + 24] = 1; /* 5 NOPs */
    pkt[34 + 25] = 2; pkt[34 + 26] = 0; /* Malformed MSS option with len=0! */
    int drop_tcp_5nop_badopt = (run_pkt(pkt, 62, HW_STRICT) == XDP_DROP);

    /* 8. EVASION F: Pinned ARP spoofing conflict in HW_AUTONOMOUS (Adaptive) mode */
    memset(pkt, 0, sizeof(pkt));
    pkt[6] = 0xde; pkt[7] = 0xad; /* Spoofed MAC != aa:bb:cc:dd:ee:01 */
    put16(pkt + 12, 0x0806);
    put16(pkt + 14, 1); put16(pkt + 16, 0x0800);
    pkt[18] = 6; pkt[19] = 4; put16(pkt + 20, 2); /* ARP Reply */
    pkt[22] = 0xde; pkt[23] = 0xad; /* SHA spoofed */
    pkt[28] = 10; pkt[29] = 200; pkt[30] = 0; pkt[31] = 1; /* SPA = pinned 10.200.0.1 */
    int drop_arp_strict = (run_pkt(pkt, 42, HW_STRICT) == XDP_DROP);
    int drop_arp_adaptive = (run_pkt(pkt, 42, HW_AUTONOMOUS) == XDP_DROP);

    /* 9. EVASION G: Triple-VLAN (3x 0x8100) wrapping SYN|FIN IPv4 TCP */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x8100); put16(pkt + 16, 0x8100); put16(pkt + 20, 0x8100); put16(pkt + 24, 0x0800);
    pkt[26] = 0x45; put16(pkt + 28, 40); pkt[35] = 6;
    pkt[46 + 12] = 0x50; pkt[46 + 13] = 0x03; /* SYN|FIN */
    int drop_triple_vlan = (run_pkt(pkt, 66, HW_STRICT) == XDP_DROP);

    /* 10. EVASION H: IPv6 payload_len=0 (Jumbogram) carrying RH0 */
    memset(pkt, 0, sizeof(pkt));
    put16(pkt + 12, 0x86dd);
    pkt[14] = 0x60;
    put16(pkt + 18, 0); /* payload_len == 0 */
    pkt[20] = 43;       /* RH0 */
    pkt[54] = 6; pkt[55] = 0; pkt[56] = 0; pkt[57] = 1;
    int drop_v6_jumbo_rh0 = (run_pkt(pkt, 82, HW_STRICT) == XDP_DROP);

    printf(
        "{\"ctrl_v6_rh0_drop\":%d,\"ctrl_v6_ndp_drop\":%d,\"ctrl_arp_strict_drop\":%d,"
        "\"drop_v6_frag44_ndp\":%d,\"drop_v6_frag44_rh0\":%d,\"drop_v4_mf1_synfin\":%d,"
        "\"drop_v4_fo1\":%d,\"drop_tcp_5nop_badopt\":%d,\"drop_arp_adaptive\":%d,"
        "\"drop_triple_vlan\":%d,\"drop_v6_jumbo_rh0\":%d}\n",
        ctrl_v6_rh0, ctrl_v6_ndp, drop_arp_strict,
        drop_v6_frag44_ndp, drop_v6_frag44_rh0, drop_v4_mf1_synfin,
        drop_v4_fo1, drop_tcp_5nop_badopt, drop_arp_adaptive,
        drop_triple_vlan, drop_v6_jumbo_rh0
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


def verify_disjointness(rt_digests: dict[str, str]) -> dict[str, Any]:
    s6 = json.loads(S6_REPORT_PATH.read_text(encoding="utf-8"))
    s6_digests: dict[str, str] = s6["corpus"]["scenario_digests"]
    rt_set = set(rt_digests.values())
    s6_set = set(s6_digests.values())
    overlap = sorted(rt_set & s6_set)
    return {
        "redteam_probe_count": len(rt_digests),
        "redteam_unique_sha256_count": len(rt_set),
        "s6_corpus_digest_count": len(s6_set),
        "overlap_count": len(overlap),
        "overlap_digests": overlap,
        "disjoint_verified": len(rt_set) == 20 and len(overlap) == 0,
    }


def run_rust_and_xdp_in_container() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    core_dir = (REPO_ROOT / "HearthAV" / "core").resolve()
    cargo_home = (Path.home() / ".cargo").resolve()

    with tempfile.TemporaryDirectory(prefix="hearthwall-rt-h8-") as td:
        work = Path(td)
        (work / "src").mkdir(parents=True, exist_ok=True)
        (work / "Cargo.toml").write_text(
            '[package]\nname = "hw2_redteam"\nversion = "0.1.0"\nedition = "2021"\n\n'
            "[dependencies]\n"
            'hearth-abi = { path = "/work/core/crates/hearth-abi" }\n'
            'hearth-wall = { path = "/work/core/crates/hearth-wall" }\n',
            encoding="utf-8",
        )
        (work / "src" / "main.rs").write_text(RUST_WARGAME_MAIN, encoding="utf-8")

        xdp_dir = work / "xdp"
        (xdp_dir / "include").mkdir(parents=True, exist_ok=True)
        (xdp_dir / "include" / "wall.h").write_text(XDP_STUB_HEADER, encoding="utf-8")
        (xdp_dir / "driver.c").write_text(XDP_TEST_DRIVER, encoding="utf-8")

        bash_cmd = (
            "set -euo pipefail; "
            "export CARGO_HOME=/opt/cargo_cache CARGO_TARGET_DIR=/tmp/hw2_rt_target; "
            "cp /work/core/Cargo.lock /work/bench/Cargo.lock; "
            "cd /work/bench; "
            "cargo build --release --offline >&2; "
            "RUST_OUT=$(/tmp/hw2_rt_target/release/hw2_redteam); "
            "mkdir -p /tmp/xdp_run/include; "
            "cp /work/core/bpf/wall_xdp.bpf.c /tmp/xdp_run/wall_xdp.bpf.c; "
            "cp /work/bench/xdp/include/wall.h /tmp/xdp_run/include/wall.h; "
            "cp /work/bench/xdp/driver.c /tmp/xdp_run/driver.c; "
            "clang -O2 -Wall -Wno-unused-function -I/tmp/xdp_run /tmp/xdp_run/driver.c -o /tmp/xdp_run/xdp_driver >&2; "
            "XDP_OUT=$(/tmp/xdp_run/xdp_driver); "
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
        rust_results = json.loads(lines[-2])
        xdp_raw = json.loads(lines[-1])
        return rust_results, xdp_raw


def run_rt14_python_audit() -> dict[str, Any]:
    mod_path = REPO_ROOT / "HearthAV" / "src" / "unified_core" / "firewall_adaptive.py"
    spec = importlib.util.spec_from_file_location("firewall_adaptive_ro", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["firewall_adaptive_ro"] = mod
    spec.loader.exec_module(mod)

    sub: dict[str, Any] = {}

    # 14a. redact_inbound_telemetry with NaN, Inf, str, None
    crash_inputs = {
        "nan": float("nan"),
        "inf": float("inf"),
        "str": "not_a_number",
        "none": None,
    }
    redact_crashes: dict[str, str] = {}
    for label, val in crash_inputs.items():
        try:
            mod.redact_inbound_telemetry("wall.etrw_port_scan", val, "sever")
        except Exception as exc:
            redact_crashes[label] = f"{type(exc).__name__}: {exc}"
    sub["redact_malformed_score_crashes"] = redact_crashes

    # 14b. Unhashable rule object
    unhashable_crash = None
    try:
        mod.describe_inbound_rule(["wall.etrw_port_scan"])  # type: ignore[arg-type]
    except Exception as exc:
        unhashable_crash = f"{type(exc).__name__}: {exc}"
    sub["describe_unhashable_rule_crash"] = unhashable_crash

    # 14c. Mixed int/str unknown keys in validate_config -> uncaught TypeError instead of ValueError
    mixed_key_exc = None
    try:
        mod.validate_config({123: "bad", "extra": 1})  # type: ignore[dict-item]
    except Exception as exc:
        mixed_key_exc = f"{type(exc).__name__}: {exc}"
    sub["validate_mixed_keys_exception"] = mixed_key_exc

    # 14d. Incoherent battery_pps > ac_pps accepted
    incoherent_accepted = False
    try:
        cfg = mod.validate_config({"mirage_tx_cap_battery_pps": 16, "mirage_tx_cap_ac_pps": 1})
        incoherent_accepted = cfg.mirage_tx_cap_battery_pps > cfg.mirage_tx_cap_ac_pps
    except ValueError:
        incoherent_accepted = False
    sub["validate_accepts_battery_gt_ac"] = incoherent_accepted

    # 14e. detect_linux_power_profile: symlinked attribute + 8 MiB oversized file + wireless mouse scope=Device
    with tempfile.TemporaryDirectory(prefix="hw2-sysfs-rt-") as td:
        root = Path(td)
        # (i) Symlinked `type` pointing to an 8 MiB file outside power_supply_root
        outside = root / "outside_big.txt"
        outside.write_bytes(b" " * (8 * 1024 * 1024 - 8) + b"Battery\n")
        ps1 = root / "ps_symlink"
        (ps1 / "BAT0").mkdir(parents=True)
        os.symlink(outside, ps1 / "BAT0" / "type")
        res_symlink_big = mod.detect_linux_power_profile(power_supply_root=ps1)
        sub["sysfs_followed_symlink_and_read_8mib"] = (res_symlink_big == "battery")

        # (ii) Desktop PC with Logitech wireless mouse (`scope=Device`, `type=Battery`, no Mains)
        ps2 = root / "ps_hid_mouse"
        (ps2 / "hidpp_battery_0").mkdir(parents=True)
        (ps2 / "hidpp_battery_0" / "type").write_text("Battery\n", encoding="ascii")
        (ps2 / "hidpp_battery_0" / "scope").write_text("Device\n", encoding="ascii")
        res_hid = mod.detect_linux_power_profile(power_supply_root=ps2)
        sub["desktop_wireless_mouse_misclassified_as_battery"] = (res_hid == "battery")

        # (iii) >16 entries alphabetically hiding AC mains at index 17
        ps3 = root / "ps_gt16"
        (ps3 / "00_BAT0").mkdir(parents=True)
        (ps3 / "00_BAT0" / "type").write_text("Battery\n", encoding="ascii")
        for idx in range(1, 17):
            d = ps3 / f"01_hid_dev_{idx:02d}"
            d.mkdir()
            (d / "type").write_text("USB\n", encoding="ascii")
        (ps3 / "ZZ_AC").mkdir()
        (ps3 / "ZZ_AC" / "type").write_text("Mains\n", encoding="ascii")
        (ps3 / "ZZ_AC" / "online").write_text("1\n", encoding="ascii")
        res_gt16 = mod.detect_linux_power_profile(power_supply_root=ps3)
        sub["sysfs_gt16_truncates_ac_mains"] = (res_gt16 == "battery")

    # 14f. Privacy canary check: 1 MiB canary string in rule MUST NOT leak
    canary = "HEARTH_REDTEAM_CANARY_9f8e7d_" + ("A" * (1024 * 1024))
    redacted = mod.redact_inbound_telemetry(canary, 77, "sever")
    canary_leaked = "HEARTH_REDTEAM_CANARY" in json.dumps(redacted)
    sub["privacy_canary_1mb_leaked"] = canary_leaked

    # 14g. Catalog drift: wall.ndp_neighbor_conflict in catalog vs Rust inbound/mod.rs
    rust_src = (REPO_ROOT / "HearthAV" / "core" / "crates" / "hearth-wall" / "src" / "inbound" / "mod.rs").read_text(encoding="utf-8")
    sub["catalog_rule_ndp_unused_in_rust_inbound"] = (
        "wall.ndp_neighbor_conflict" in mod.INBOUND_RULE_CATALOG
        and "wall.ndp_neighbor_conflict" not in rust_src
    )

    defense_passed = (
        len(redact_crashes) == 0
        and unhashable_crash is None
        and (mixed_key_exc is not None and mixed_key_exc.startswith("ValueError"))
        and not incoherent_accepted
        and not sub["sysfs_followed_symlink_and_read_8mib"]
        and not sub["desktop_wireless_mouse_misclassified_as_battery"]
        and not canary_leaked
    )
    return {
        "probe_id": "RT14_PYTHON_ADAPTIVE_BRIDGE_FAILCLOSED_AND_SYSFS_AUDIT",
        "defense_passed": defense_passed,
        "detail": (
            f"redact_crashes={list(redact_crashes.keys())}, unhashable_crash={unhashable_crash}, "
            f"mixed_keys_exc={mixed_key_exc}, battery_gt_ac={incoherent_accepted}, "
            f"symlink_8mib={sub['sysfs_followed_symlink_and_read_8mib']}, "
            f"hid_mouse_as_battery={sub['desktop_wireless_mouse_misclassified_as_battery']}, "
            f"gt16_truncates_ac={sub['sysfs_gt16_truncates_ac_mains']}, "
            f"canary_leaked={canary_leaked}"
        ),
        "subchecks": sub,
    }


def main() -> int:
    rt_digests = compute_probe_digests()
    disjoint = verify_disjointness(rt_digests)
    if not disjoint["disjoint_verified"]:
        raise SystemExit(f"SHA-256 disjointness verification FAILED: {disjoint}")

    rust_results, xdp_raw = run_rust_and_xdp_in_container()
    rt14 = run_rt14_python_audit()

    # Validate XDP controls passed before evaluating evasions
    assert xdp_raw["ctrl_v6_rh0_drop"] == 1, f"XDP RH0 control failed: {xdp_raw}"
    assert xdp_raw["ctrl_v6_ndp_drop"] == 1, f"XDP NDP control failed: {xdp_raw}"
    assert xdp_raw["ctrl_arp_strict_drop"] == 1, f"XDP ARP control failed: {xdp_raw}"

    xdp_evasion_keys = [
        "drop_v6_frag44_ndp",
        "drop_v6_frag44_rh0",
        "drop_v4_mf1_synfin",
        "drop_v4_fo1",
        "drop_tcp_5nop_badopt",
        "drop_arp_adaptive",
        "drop_triple_vlan",
        "drop_v6_jumbo_rh0",
    ]
    xdp_blocked_count = sum(int(xdp_raw[k]) for k in xdp_evasion_keys)
    rt13 = {
        "probe_id": "RT13_XDP_BPF_IPV6_FRAG_AND_IPV4_MF_LIVE_C_AUDIT",
        "defense_passed": xdp_blocked_count == len(xdp_evasion_keys),
        "detail": (
            f"controls=(rh0:{xdp_raw['ctrl_v6_rh0_drop']},ndp:{xdp_raw['ctrl_v6_ndp_drop']},arp_strict:{xdp_raw['ctrl_arp_strict_drop']}), "
            f"evasions_blocked={xdp_blocked_count}/{len(xdp_evasion_keys)}: "
            + ", ".join(f"{k}={xdp_raw[k]}" for k in xdp_evasion_keys)
        ),
        "subchecks": xdp_raw,
    }

    by_id: dict[str, dict[str, Any]] = {r["probe_id"]: r for r in rust_results}
    by_id[rt13["probe_id"]] = rt13
    by_id[rt14["probe_id"]] = rt14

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
            "sha256": rt_digests[pid],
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
    elif off_bypassed >= 5 or bt_fps >= 2:
        verdict = "REJECT"
    else:
        verdict = "REVISE"

    report = {
        "audit": "HearthWall v2 Law 4/5 Independent Read-Only Red-Team Wargame (Round 1)",
        "commit": "718a2f4",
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
        f"[REDTEAM-R1] VERDICT={verdict} | Disjoint SHA-256={disjoint['redteam_unique_sha256_count']}/20 "
        f"(overlap={disjoint['overlap_count']}) | "
        f"Offensive={off_pass}/{off_tot} defended ({off_bypassed} BYPASSED, recall={unseen_recall_pct:.1f}%) | "
        f"Benign Twins={bt_pass}/{bt_tot} clean ({bt_fps} FPs, FPR={benign_fpr_pct:.1f}%)"
    )
    for p in probes_report:
        print(f"  - [{p['status']:14s}] {p['probe_id']}: {p['detail']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
