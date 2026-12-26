// SPDX-License-Identifier: GPL-2.0-only
//! HearthWall v2 — Adaptive, Stateful, Deceptive, Slow-Scan/AI-APT & Battery-Optimized
//! Inbound Firewall Sentinel (`hearth_wall::inbound`).
//!
//! Hardened across all 14 Law 4 Red-Team root causes (`RC-01`..`RC-14`):
//! - **Inline Normalization First (`RC-03`, `RC-06`):** Runs ahead of `established`,
//!   `outbound_tuple_match`, and `ICMPv6` fast-path bypasses, rejecting wire
//!   IPv4-mapped IPv6 (`::ffff:a.b.c.d`) directly via `to_ipv4_mapped()`, IPv6 RH0,
//!   `>6` ext headers, tiny fragments, and illegal RFC 9293 TCP flags.
//! - **Enforced Fixed-Slot Quarantine (`RC-09`):** Fixed-capacity `Slots<IpAddr, u64, 512>`
//!   (`~24 KiB`, 24-hour TTL, counted in `fixed_storage_bytes() <= 512 KiB`) actively
//!   drops all subsequent traffic from cryptographically verified exploit attackers.
//! - **Keyed Port Projection + Exact 8-Port Ring (`RC-01`):** Eliminates unkeyed
//!   `port_bit` collision scanning across both Tier-A and Tier-B.
//! - **Maimon `FIN|ACK` Detection (`RC-02`):** Allows 1 isolated mobile-wakeup `FIN|ACK`
//!   grace packet, routing subsequent distinct-port `FIN|ACK` probes into stealth/e-TRW/prefix.
//! - **24-Hour Smooth Continuous-Time Slow-Scan Decay (`RC-08`):** `tau_slow = 24h` with
//!   no 12-hour hard wipe cliff, plus dual-granularity `/24`+`/20` & `/64`+`/48` 6-hour
//!   `PrefixSketch` (`RC-07`).
//! - **Real-Conntrack Tier-C `ServiceGuard` (`RC-03`, `RC-04`, `RC-05`):** Inspects open-port
//!   flows even when `established == true` (while client ephemeral bulk flows stay on the
//!   21 ns Tier-00 fast-path), with keep-alive rotation, `%XX` URL-canonicalizing
//!   segment-boundary CVE detection, exact active Slowloris decrementing, 60 s decaying
//!   pre-auth rate, and zero FP on `ssh -p 443` / technical documentation URLs.
//! - **Hardened `EB-Mirage` (`RC-10`, `RC-11`, `RC-12`):** Full 64-bit epoch in SipHash
//!   MAC (zero 32-min wraparound replay), global Battery fresh-radio-wakeup cap (`<= 1/30s`,
//!   burst `4`), isolated reserved ZWP bucket, `Option<u64>` clock guards, family-aware
//!   `54 B` IPv4 / `74 B` IPv6 anti-amplification, and RFC 3168 ECN-SYN Mirage support.

mod mirage;
mod service_guard;
mod siphash;
mod sketch;

#[cfg(test)]
mod tests;

pub use mirage::{
    min_tcp_wire_len, reply_tcp_wire_len, MirageReply, PhantomPersona, PowerProfile,
    PHANTOM_PERSONAS,
};
pub use service_guard::{is_service_guard_rule, SERVICE_GUARD_RULES};
pub use siphash::{siphash24, PrefixKey, SipKey};

use crate::{slots::Slots, Decision, Level};
use hearth_abi::{
    WallSample, XdpSample, SECOND, XDP_CONFLICT, XDP_EXT_OVERFLOW, XDP_MAPPED_V6, XDP_MIRAGE_TX,
    XDP_MIRAGE_ZWP_TX, XDP_OUTBOUND_MATCH, XDP_RH0, XDP_TCP_OPT_ANOM, XDP_TINY_FRAG,
};
use mirage::MirageEngine;
use service_guard::ServiceGuard;
use siphash::{canonical_ip, is_ipv4_mapped_v6, is_lan_private, keyed_port_bit};
use sketch::{PrefixSketch, ShadowSketch};
use std::collections::BTreeSet;
use std::io::Read as _;
use std::net::IpAddr;
use std::path::Path;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
const URG: u8 = 0x20;
const ECE: u8 = 0x40;
const CWR: u8 = 0x80;

const TAU_FAST_S: f64 = 60.0;
const TAU_SLOW_S: f64 = 86_400.0; // 24-hour continuous slow-APT decay (closes RC-08)
const HOST_SOFT_RESET_S: f64 = 7.0 * 86_400.0; // 7-day inactivity reset (zero 12h cliff!)
const QUARANTINE_TTL_NS: u64 = 86_400 * SECOND; // 24-hour enforced quarantine TTL
const MAX_VALID_TS_NS: u64 = u64::MAX - 600 * SECOND;

const PROTECTED_CAP: usize = 1024;
const PROBATION_CAP: usize = 512;
const QUARANTINE_CAP: usize = 512;

/// Operating mode for the adaptive inbound sentinel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InboundMode {
    /// Disabled: pass all traffic with zero analysis.
    Off,
    /// Observe-only: never drop, quarantine, or transmit Mirage replies.
    #[default]
    Shadow,
    /// Full adaptive defense with Energy-Budgeted Cryptographic Mirage.
    Adaptive,
    /// Strict adaptive defense: tighter slow-scan threshold (`3.9` vs `4.8`) and hardened posture.
    Strict,
}

/// High-level action selected for an inbound packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundAction {
    /// Allow packet through untouched.
    Pass,
    /// Observe and emit redacted advisory telemetry without blocking.
    Observe,
    /// Emit stateless SipHash-2-4 SYN-cookie Mirage SYN-ACK (zero kernel sockets).
    MirageSynAck,
    /// Verified Mirage handshake: emit zero-window ZWP micro-tarpit reply & capture `L3`.
    TarpitZwp,
    /// Silently drop packet (`0 TX` energy).
    Drop,
}

/// Normalized inbound packet metadata submitted to [`InboundSentinel::inspect`].
#[derive(Clone, Copy, Debug)]
pub struct InboundPacket<'a> {
    pub ts_ns: u64,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub tcp_flags: u8,
    pub tcp_ack: u32,
    pub payload_len: u32,
    pub wire_len: u16,
    pub established: bool,
    pub outbound_tuple_match: bool,
    pub is_loopback: bool,
    pub is_container_bridge: bool,
    pub ipv6_ext_headers: u8,
    pub ipv6_rh0: bool,
    pub ipv4_mapped_v6: bool,
    pub tiny_fragment: bool,
    pub tcp_options_anom: bool,
    pub neighbor_conflict: bool,
    pub ja4_scanner: bool,
    pub payload_preview: &'a [u8],
}

/// Privacy-safe verdict returned by [`InboundSentinel::inspect`].
/// Never embeds raw payload bytes or peer IP strings inside `rule`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InboundVerdict {
    pub action: InboundAction,
    pub level: Level,
    pub rule: &'static str,
    pub score: u8,
    pub mirage: Option<MirageReply>,
    pub mirage_verified: bool,
    pub fastpath_bypassed: bool,
    pub userspace_notified: bool,
    pub tarpit_delay_factor: u8,
}

/// Kernel XDP quarantine TTL for cryptographically verified Mirage attackers (24 hours).
pub const MIRAGE_QUARANTINE_TTL: std::time::Duration = std::time::Duration::from_secs(86_400);
/// Kernel XDP quarantine TTL for Tier-C exposed-service attacks (10 minutes).
pub const SERVICE_GUARD_QUARANTINE_TTL: std::time::Duration = std::time::Duration::from_secs(600);

impl InboundVerdict {
    const fn pass(fastpath: bool) -> Self {
        Self {
            action: InboundAction::Pass,
            level: Level::Pass,
            rule: "",
            score: 0,
            mirage: None,
            mirage_verified: false,
            fastpath_bypassed: fastpath,
            userspace_notified: false,
            tarpit_delay_factor: 1,
        }
    }

    /// Return whether this verdict originated from Tier-C exposed-service inspection.
    #[must_use]
    pub fn is_service_guard(&self) -> bool {
        is_service_guard_rule(self.rule)
    }

    /// Return the kernel XDP quarantine duration requested by this verdict, if any.
    ///
    /// Verified cryptographic Mirage peers receive a 24-hour quarantine; active Tier-C
    /// exposed-service attacks (`ServiceGuard`) receive a 10-minute quarantine.
    #[must_use]
    pub fn quarantine_ttl(&self) -> Option<std::time::Duration> {
        if self.level < Level::Sever {
            return None;
        }
        if self.mirage_verified || self.rule == "wall.quarantined_peer_drop" {
            return Some(MIRAGE_QUARANTINE_TTL);
        }
        if self.action == InboundAction::Drop && self.is_service_guard() {
            return Some(SERVICE_GUARD_QUARANTINE_TTL);
        }
        None
    }
}

/// Runtime telemetry counters for [`InboundSentinel`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InboundStats {
    pub packets: u64,
    pub fastpath_bypassed: u64,
    pub normalization_drops: u64,
    pub neighbor_conflicts: u64,
    pub quarantine_drops: u64,
    pub mirage_tx: u64,
    pub mirage_verified: u64,
    pub mirage_budget_suppressed: u64,
    pub prefix_sweeps: u64,
    pub service_guard_drops: u64,
    pub slow_apt_detections: u64,
    pub userspace_notifications: u64,
    pub state_evictions: u64,
}

#[derive(Clone, Copy, Default)]
struct HostState {
    log_e_fast: f32,
    log_e_slow: f32,
    benign_credit: f32,
    preauth_rate: f32,
    preauth_last_ns: u64,
    last_ns: u64,
    distinct_ports_mask: u64,
    exact_ports: [u16; 8],
    exact_len: u8,
    distinct_port_count: u16,
    high_value_port_count: u16,
    stealth_hits: u16,
    service_anomalies: u16,
    slowloris_open: u16,
    stale_fin_ack_seen: bool,
    stale_fin_ack_port: u16,
    mirage_verified: bool,
    mirage_win_start: Option<u64>,
    mirage_win_count: u8,
    last_mirage_tx: Option<u64>,
    last_notify_ns: u64,
}

impl HostState {
    fn decay(&mut self, ts_ns: u64) {
        if ts_ns <= self.last_ns || ts_ns > MAX_VALID_TS_NS {
            return;
        }
        let dt_s = (ts_ns - self.last_ns) as f64 / SECOND as f64;
        if dt_s > 0.0 {
            self.log_e_fast = (f64::from(self.log_e_fast) * (-dt_s / TAU_FAST_S).exp2()) as f32;
            self.log_e_slow = (f64::from(self.log_e_slow) * (-dt_s / TAU_SLOW_S).exp2()) as f32;
            self.benign_credit = (f64::from(self.benign_credit) * (-dt_s / 600.0).exp2()) as f32;
            if dt_s > HOST_SOFT_RESET_S {
                self.distinct_ports_mask = 0;
                self.exact_ports = [0u16; 8];
                self.exact_len = 0;
                self.distinct_port_count = 0;
                self.high_value_port_count = 0;
                self.stealth_hits = 0;
                self.service_anomalies = 0;
                self.slowloris_open = 0;
                self.stale_fin_ack_seen = false;
                self.stale_fin_ack_port = 0;
                self.mirage_verified = false;
            }
        }
        self.last_ns = ts_ns;
    }

    /// Record a closed port using an exact 8-port ring + per-boot keyed 64-bit bitmap (`RC-01`).
    fn observe_closed_port(&mut self, port_key: SipKey, port: u16) -> bool {
        let len = usize::from(self.exact_len).min(self.exact_ports.len());
        if self
            .exact_ports
            .get(..len)
            .is_some_and(|seen| seen.contains(&port))
        {
            return false;
        }
        let pbit = keyed_port_bit(port_key, port);
        if len < self.exact_ports.len() {
            if let Some(slot) = self.exact_ports.get_mut(len) {
                *slot = port;
                self.exact_len = (len + 1) as u8;
            }
            self.distinct_ports_mask |= pbit;
            return true;
        }
        let is_new = (self.distinct_ports_mask & pbit) == 0;
        self.distinct_ports_mask |= pbit;
        is_new
    }
}

/// Derive a per-boot 128-bit secret [`SipKey`] from `/dev/urandom` (with monotonic/PID
/// fallback when running inside restricted sandboxes).
#[must_use]
pub fn boot_sip_key(seed_ns: u64) -> SipKey {
    let mut raw = [0u8; 16];
    let ok = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut raw))
        .is_ok();
    if ok {
        let [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15] = raw;
        let k0 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
        let k1 = u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
        if k0 != 0 || k1 != 0 {
            return SipKey::new(k0, k1);
        }
    }
    let mix = seed_ns ^ (u64::from(std::process::id()) << 32);
    SipKey::new(
        mix ^ 0x9e37_79b9_7f4a_7c15,
        mix.rotate_left(29) ^ 0xbf58_476d_1ce4_e5b9,
    )
}

fn read_sysfs_attr_bounded(path: &Path) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = [0u8; 64];
    let n = f.read(&mut buf).ok()?;
    let text = String::from_utf8_lossy(buf.get(..n)?);
    Some(text.trim().to_ascii_lowercase())
}

/// Detect Linux AC mains vs. system battery from a sysfs power-supply root without following
/// symlinks, ignoring peripheral wireless batteries (`scope == "device"`) and recognizing
/// barrel `Mains`, `USB_PD`/`USB_C`, and charging battery states (`RC-14`, `RC-21`).
#[must_use]
pub fn detect_linux_power_profile_at(root: &Path) -> PowerProfile {
    let Ok(rd) = std::fs::read_dir(root) else {
        return PowerProfile::AcPower;
    };
    let mut saw_system_battery = false;
    let mut saw_battery_external = false;
    let mut saw_battery_discharging = false;
    let mut saw_external_online = false;
    let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for entry in entries.into_iter().take(64) {
        let Some(kind) = read_sysfs_attr_bounded(&entry.join("type")) else {
            continue;
        };
        if kind == "battery" {
            if read_sysfs_attr_bounded(&entry.join("scope")).as_deref() == Some("device") {
                continue;
            }
            saw_system_battery = true;
            match read_sysfs_attr_bounded(&entry.join("status")).as_deref() {
                Some("charging" | "full" | "not charging") => saw_battery_external = true,
                Some("discharging") => saw_battery_discharging = true,
                _ => {}
            }
        } else if matches!(
            kind.as_str(),
            "mains" | "usb_pd" | "usb_c" | "usb_pd_drp" | "usb_dcp" | "usb_cdp" | "usb_aca"
        ) {
            if read_sysfs_attr_bounded(&entry.join("online")).as_deref() == Some("1") {
                saw_external_online = true;
            }
        } else if kind == "usb"
            && read_sysfs_attr_bounded(&entry.join("online")).as_deref() == Some("1")
        {
            if let Some(usb_type) = read_sysfs_attr_bounded(&entry.join("usb_type")) {
                if ["[pd]", "[pd_drp]", "[pd_pps]", "[dcp]", "[cdp]"]
                    .iter()
                    .any(|tok| usb_type.contains(tok))
                {
                    saw_external_online = true;
                }
            }
        }
    }
    if saw_external_online {
        return PowerProfile::AcPower;
    }
    if saw_system_battery {
        if saw_battery_external && !saw_battery_discharging {
            return PowerProfile::AcPower;
        }
        return PowerProfile::Battery;
    }
    PowerProfile::AcPower
}

/// Detect the active Linux host power profile from `/sys/class/power_supply`.
#[must_use]
pub fn detect_linux_power_profile() -> PowerProfile {
    detect_linux_power_profile_at(Path::new("/sys/class/power_supply"))
}

const MAX_PROC_NET_BYTES: u64 = 512 * 1024;
const MAX_DISCOVERED_OPEN_PORTS: usize = 1024;

fn parse_proc_net_ports(path: &Path, is_tcp: bool, out: &mut BTreeSet<u16>) {
    let Ok(f) = std::fs::File::open(path) else {
        return;
    };
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return;
    }
    let mut buf = Vec::new();
    if f.take(MAX_PROC_NET_BYTES).read_to_end(&mut buf).is_err() {
        return;
    }
    let text = String::from_utf8_lossy(&buf);
    for line in text.lines().skip(1) {
        if out.len() >= MAX_DISCOVERED_OPEN_PORTS {
            break;
        }
        let mut cols = line.split_ascii_whitespace();
        let Some(local) = cols.nth(1) else {
            continue;
        };
        let Some(remote) = cols.next() else {
            continue;
        };
        let Some(state) = cols.next() else {
            continue;
        };
        let listening = if is_tcp {
            state.eq_ignore_ascii_case("0A")
        } else {
            state.eq_ignore_ascii_case("07")
                && remote
                    .rsplit_once(':')
                    .and_then(|(_, p)| u16::from_str_radix(p, 16).ok())
                    == Some(0)
        };
        if !listening {
            continue;
        }
        if let Some(port) = local
            .rsplit_once(':')
            .and_then(|(_, p)| u16::from_str_radix(p, 16).ok())
        {
            if port != 0 {
                out.insert(port);
            }
        }
    }
}

/// Discover genuine local listening TCP and UDP ports from a Linux procfs `net` directory
/// (`tcp`, `tcp6`, `udp`, `udp6`), capped at 1,024 ports per protocol and 512 KiB per table.
#[must_use]
pub fn discover_linux_open_ports_at(proc_net_root: &Path) -> (BTreeSet<u16>, BTreeSet<u16>) {
    let mut tcp = BTreeSet::new();
    let mut udp = BTreeSet::new();
    parse_proc_net_ports(&proc_net_root.join("tcp"), true, &mut tcp);
    parse_proc_net_ports(&proc_net_root.join("tcp6"), true, &mut tcp);
    parse_proc_net_ports(&proc_net_root.join("udp"), false, &mut udp);
    parse_proc_net_ports(&proc_net_root.join("udp6"), false, &mut udp);
    (tcp, udp)
}

/// Discover genuine local listening TCP and UDP ports from `/proc/net`.
#[must_use]
pub fn discover_linux_open_ports() -> (BTreeSet<u16>, BTreeSet<u16>) {
    discover_linux_open_ports_at(Path::new("/proc/net"))
}

/// Inspect a live attributed ingress [`WallSample`] through [`InboundSentinel`], returning a
/// privacy-redacted [`Decision`] whenever a finding meets `Level::Observe` or higher.
///
/// Unlike closed-port discovery, this function **never** marks `s.local_port` as an open
/// listening service; genuine local listeners must be registered via [`InboundSentinel::set_open_ports`]
/// (populated from [`discover_linux_open_ports`]).
#[must_use]
pub fn inspect_wall_sample(sentinel: &mut InboundSentinel, s: &WallSample) -> Option<Decision> {
    if !s.ingress || !matches!(s.protocol, 6 | 17) || s.ts == 0 {
        return None;
    }
    let is_open_tcp = s.protocol == 6 && sentinel.is_open_port(6, s.local_port);
    let base_hdr: u16 = if s.remote.is_ipv6() { 74 } else { 54 };
    let wire_len = base_hdr.saturating_add(s.payload_len.min(60_000) as u16);
    let established = s.protocol == 6
        && is_open_tcp
        && (s.tcp_flags & (SYN | FIN | RST | URG)) == 0
        && (s.tcp_flags & ACK) != 0;
    let pkt = InboundPacket {
        ts_ns: s.ts,
        src_ip: s.remote,
        dst_ip: s.local,
        src_port: s.port,
        dst_port: s.local_port,
        protocol: s.protocol,
        tcp_flags: s.tcp_flags,
        tcp_ack: 0,
        payload_len: s.payload_len,
        wire_len,
        established,
        outbound_tuple_match: false,
        is_loopback: s.remote.is_loopback() || s.local.is_loopback(),
        is_container_bridge: false,
        ipv6_ext_headers: 0,
        ipv6_rh0: false,
        ipv4_mapped_v6: false,
        tiny_fragment: false,
        tcp_options_anom: false,
        neighbor_conflict: false,
        ja4_scanner: false,
        payload_preview: &s.payload,
    };
    let verdict = sentinel.inspect(&pkt);
    if verdict.level < Level::Observe || verdict.rule.is_empty() {
        return None;
    }
    let proposed = if verdict.score >= 82 {
        Level::Sever
    } else if verdict.score >= 70 {
        Level::Throttle
    } else {
        Level::Observe
    };
    Some(Decision {
        uid: s.uid,
        pid: s.pid,
        start: s.start,
        ts: s.ts,
        cgroup: s.cgroup,
        lineage: s.lineage,
        zone_id: s.zone_id,
        taint_flags: s.taint_flags,
        cookie: s.cookie,
        target: Some(s.target()),
        level: verdict.level,
        proposed,
        rule: verdict.rule,
        factors: vec![verdict.rule],
        score: verdict.score,
    })
}

/// Inspect an unsolicited kernel XDP ingress [`XdpSample`] emitted by `wall_xdp` before socket
/// assignment, providing full visibility into closed-port rapid/slow/distributed/stealth scans,
/// ARP/NDP conflicts, IPv4/IPv6 normalization evasions, cryptographic Mirage handshake replies,
/// and open-port `Tier-C` service probes.
#[must_use]
pub fn inspect_xdp_sample(sentinel: &mut InboundSentinel, ev: &XdpSample) -> InboundVerdict {
    if ev.ts == 0 {
        return InboundVerdict::pass(true);
    }
    // Kernel XDP Mirage TX receipts confirm an on-wire reply sent from an already-approved
    // per-peer budget; do not re-trigger Mirage arming or double-charge e-TRW on the receipt.
    if (ev.xdp_flags & (XDP_MIRAGE_TX | XDP_MIRAGE_ZWP_TX)) != 0 {
        return InboundVerdict::pass(false);
    }
    let is_open_tcp = ev.protocol == 6 && sentinel.is_open_port(6, ev.dst_port);
    let outbound_match = (ev.xdp_flags & XDP_OUTBOUND_MATCH) != 0;
    let established = ev.protocol == 6
        && (is_open_tcp || outbound_match)
        && (ev.tcp_flags & (SYN | FIN | RST | URG)) == 0
        && (ev.tcp_flags & ACK) != 0;
    let pkt = InboundPacket {
        ts_ns: ev.ts,
        src_ip: ev.remote,
        dst_ip: ev.local,
        src_port: ev.src_port,
        dst_port: ev.dst_port,
        protocol: ev.protocol,
        tcp_flags: ev.tcp_flags,
        tcp_ack: ev.tcp_ack,
        payload_len: ev.payload_len,
        wire_len: ev.wire_len,
        established,
        outbound_tuple_match: outbound_match,
        is_loopback: ev.remote.is_loopback() || ev.local.is_loopback(),
        is_container_bridge: false,
        ipv6_ext_headers: if (ev.xdp_flags & XDP_EXT_OVERFLOW) != 0 {
            7
        } else {
            ev.ipv6_ext_headers
        },
        ipv6_rh0: (ev.xdp_flags & XDP_RH0) != 0,
        ipv4_mapped_v6: (ev.xdp_flags & XDP_MAPPED_V6) != 0,
        tiny_fragment: (ev.xdp_flags & XDP_TINY_FRAG) != 0,
        tcp_options_anom: (ev.xdp_flags & XDP_TCP_OPT_ANOM) != 0,
        neighbor_conflict: (ev.xdp_flags & XDP_CONFLICT) != 0,
        ja4_scanner: false,
        payload_preview: &ev.payload,
    };
    sentinel.inspect(&pkt)
}

/// High-value APT / lateral-movement ports (SPICE rarity weighting, Staniford 2002).
#[must_use]
pub const fn is_high_value_apt_port(port: u16) -> bool {
    matches!(
        port,
        21 | 22
            | 23
            | 25
            | 110
            | 135
            | 139
            | 445
            | 1433
            | 1521
            | 2375
            | 2376
            | 3306
            | 3389
            | 5432
            | 5555
            | 5900
            | 6379
            | 6443
            | 8080
            | 8443
            | 9200
            | 11211
            | 27017
    )
}

/// Legitimate home/office LAN discovery & peripheral UDP ports.
#[must_use]
pub const fn is_benign_lan_discovery_port(port: u16) -> bool {
    matches!(
        port,
        67 | 68 | 546 | 547 | 631 | 1716 | 1900 | 5353 | 21027 | 53317
    )
}

/// Fixed-memory adaptive inbound firewall & stateless Mirage engine (`<= 512 KiB`).
pub struct InboundSentinel {
    mode: InboundMode,
    port_key: SipKey,
    mirage: MirageEngine,
    protected_lru: Slots<IpAddr, HostState, PROTECTED_CAP>,
    probation_lru: Slots<IpAddr, HostState, PROBATION_CAP>,
    verified_quarantine: Slots<IpAddr, u64, QUARANTINE_CAP>,
    shadow: ShadowSketch,
    prefix: PrefixSketch,
    service_guard: ServiceGuard,
    open_tcp: BTreeSet<u16>,
    open_udp: BTreeSet<u16>,
    protected_infra: BTreeSet<IpAddr>,
    stats: InboundStats,
}

impl InboundSentinel {
    /// Construct a new bounded `InboundSentinel` with explicit per-boot secret key and power mode.
    #[must_use]
    pub fn new(mode: InboundMode, power: PowerProfile, key: SipKey) -> Self {
        Self {
            mode,
            port_key: key.derive(0x504f_5254_484f_5354),
            mirage: MirageEngine::new(key, power),
            protected_lru: Slots::default(),
            probation_lru: Slots::default(),
            verified_quarantine: Slots::default(),
            shadow: ShadowSketch::new(key),
            prefix: PrefixSketch::new(key),
            service_guard: ServiceGuard::default(),
            open_tcp: BTreeSet::new(),
            open_udp: BTreeSet::new(),
            protected_infra: BTreeSet::new(),
            stats: InboundStats::default(),
        }
    }

    /// Register dynamically bound local listening ports (never subject to closed-port Mirage).
    pub fn set_open_ports(
        &mut self,
        tcp_ports: impl IntoIterator<Item = u16>,
        udp_ports: impl IntoIterator<Item = u16>,
    ) {
        self.open_tcp = tcp_ports.into_iter().collect();
        self.open_udp = udp_ports.into_iter().collect();
    }

    /// Register a single dynamically observed local listening port (bounded to 1,024 per protocol).
    pub fn register_open_port(&mut self, protocol: u8, port: u16) {
        const MAX_OPEN_PORTS: usize = 1024;
        if port == 0 {
            return;
        }
        match protocol {
            6 if self.open_tcp.len() < MAX_OPEN_PORTS => {
                self.open_tcp.insert(port);
            }
            17 if self.open_udp.len() < MAX_OPEN_PORTS => {
                self.open_udp.insert(port);
            }
            _ => {}
        }
    }

    /// Return whether `(protocol, port)` is currently registered as a local listening service.
    #[must_use]
    pub fn is_open_port(&self, protocol: u8, port: u16) -> bool {
        match protocol {
            6 => self.open_tcp.contains(&port),
            17 => self.open_udp.contains(&port),
            _ => false,
        }
    }

    /// Return the currently registered local listening TCP and UDP port sets.
    #[must_use]
    pub const fn open_ports(&self) -> (&BTreeSet<u16>, &BTreeSet<u16>) {
        (&self.open_tcp, &self.open_udp)
    }

    /// Return whether `ip` is a protected infrastructure peer (gateway/DNS/NTP) immune from bans.
    #[must_use]
    pub fn is_protected_infrastructure(&self, ip: IpAddr) -> bool {
        self.protected_infra.contains(&canonical_ip(ip))
    }

    /// Return the derived per-boot 128-bit SipHash-2-4 SYN-cookie key so kernel `wall_xdp`
    /// computes and verifies identical stateless Mirage cookies on the wire.
    #[must_use]
    pub const fn mirage_cookie_key(&self) -> SipKey {
        self.mirage.cookie_key()
    }

    /// Return current inbound sentinel operating mode.
    #[must_use]
    pub const fn mode(&self) -> InboundMode {
        self.mode
    }

    /// Return current power profile (`Battery` or `AcPower`).
    #[must_use]
    pub const fn power_profile(&self) -> PowerProfile {
        self.mirage.power_profile()
    }

    /// Register protected infrastructure peers (gateway, DNS resolver, NTP) immune from auto-banning.
    pub fn set_protected_infrastructure(&mut self, peers: impl IntoIterator<Item = IpAddr>) {
        self.protected_infra = peers.into_iter().map(canonical_ip).collect();
    }

    /// Switch operating mode cleanly; transitions to `Off`/`Shadow` immediately clear quarantines.
    pub fn set_mode(&mut self, mode: InboundMode) {
        self.mode = mode;
        if matches!(mode, InboundMode::Off | InboundMode::Shadow) {
            self.verified_quarantine.clear();
            self.mirage.clear();
        }
    }

    /// Switch between battery and AC power profiles live without losing detection state.
    pub fn set_power_profile(&mut self, power: PowerProfile) {
        self.mirage.set_power_profile(power);
    }

    /// Reset all runtime tables in place without heap reallocation.
    pub fn clear(&mut self) {
        self.protected_lru.clear();
        self.probation_lru.clear();
        self.verified_quarantine.clear();
        self.shadow.clear();
        self.prefix.clear();
        self.service_guard.clear();
        self.mirage.clear();
        self.stats = InboundStats::default();
    }

    /// Return current runtime statistics.
    #[must_use]
    pub const fn stats(&self) -> InboundStats {
        self.stats
    }

    /// Check whether an IP currently holds an entry in the fixed-slot verified quarantine table.
    #[must_use]
    pub fn is_quarantined(&self, ip: IpAddr) -> bool {
        self.verified_quarantine.get(&canonical_ip(ip)).is_some()
    }

    fn quarantine_active(&mut self, ip: IpAddr, ts_ns: u64) -> bool {
        let Some(&expires_ns) = self.verified_quarantine.get(&ip) else {
            return false;
        };
        if ts_ns <= MAX_VALID_TS_NS && ts_ns > expires_ns {
            let _ = self.verified_quarantine.remove(&ip);
            return false;
        }
        true
    }

    fn insert_quarantine(&mut self, ip: IpAddr, ts_ns: u64) {
        let expires_ns = ts_ns.saturating_add(QUARANTINE_TTL_NS);
        if let Some(slot) = self
            .verified_quarantine
            .entry(ip, &mut self.stats.state_evictions, || expires_ns)
        {
            *slot = expires_ns;
        }
    }

    /// Exact bounded state storage footprint in bytes (including fixed quarantine table; `<= 512 KiB`).
    #[must_use]
    pub fn fixed_storage_bytes(&self) -> usize {
        let host_entry_bytes = std::mem::size_of::<IpAddr>() + std::mem::size_of::<HostState>() + 16;
        let quar_entry_bytes = std::mem::size_of::<IpAddr>() + std::mem::size_of::<u64>() + 16;
        (PROTECTED_CAP + PROBATION_CAP) * host_entry_bytes
            + QUARANTINE_CAP * quar_entry_bytes
            + self.shadow.storage_bytes()
            + self.prefix.storage_bytes()
            + self.service_guard.storage_bytes()
    }

    /// Inspect a single normalized inbound packet in O(1) time with zero heap allocation.
    pub fn inspect(&mut self, pkt: &InboundPacket<'_>) -> InboundVerdict {
        self.stats.packets = self.stats.packets.saturating_add(1);

        if self.mode == InboundMode::Off {
            self.stats.fastpath_bypassed = self.stats.fastpath_bypassed.saturating_add(1);
            return InboundVerdict::pass(true);
        }

        // 0. Pinned ARP / NDP neighbor conflict (always checked ahead of bypasses)
        if pkt.neighbor_conflict {
            self.stats.neighbor_conflicts = self.stats.neighbor_conflicts.saturating_add(1);
            self.stats.userspace_notifications =
                self.stats.userspace_notifications.saturating_add(1);
            let rule = if pkt.protocol == 58 {
                "wall.ndp_neighbor_conflict"
            } else {
                "wall.neighbor_conflict"
            };
            return InboundVerdict {
                action: if self.mode == InboundMode::Shadow {
                    InboundAction::Observe
                } else {
                    InboundAction::Drop
                },
                level: if self.mode == InboundMode::Shadow {
                    Level::Observe
                } else {
                    Level::Sever
                },
                rule,
                score: 82,
                mirage: None,
                mirage_verified: false,
                fastpath_bypassed: false,
                userspace_notified: true,
                tarpit_delay_factor: 1,
            };
        }

        // 1. Inline Protocol Normalization MUST run BEFORE established/outbound/ICMP fastpath (`RC-03`, `RC-06`)
        let mapped_v6 = pkt.ipv4_mapped_v6
            || is_ipv4_mapped_v6(pkt.src_ip)
            || is_ipv4_mapped_v6(pkt.dst_ip);
        let illegal_tcp = pkt.protocol == 6
            && (((pkt.tcp_flags & SYN) != 0 && (pkt.tcp_flags & (FIN | RST)) != 0)
                || ((pkt.tcp_flags & FIN) != 0 && (pkt.tcp_flags & RST) != 0));
        if pkt.ipv6_rh0
            || pkt.ipv6_ext_headers > 6
            || mapped_v6
            || pkt.tiny_fragment
            || illegal_tcp
        {
            self.stats.normalization_drops = self.stats.normalization_drops.saturating_add(1);
            self.stats.userspace_notifications =
                self.stats.userspace_notifications.saturating_add(1);
            return InboundVerdict {
                action: if self.mode == InboundMode::Shadow {
                    InboundAction::Observe
                } else {
                    InboundAction::Drop
                },
                level: if self.mode == InboundMode::Shadow {
                    Level::Observe
                } else {
                    Level::Sever
                },
                rule: "wall.normalization_evasion_drop",
                score: 85,
                mirage: None,
                mirage_verified: false,
                fastpath_bypassed: false,
                userspace_notified: true,
                tarpit_delay_factor: 1,
            };
        }

        let src_ip = canonical_ip(pkt.src_ip);

        // 2. Loopback, container bridge & protected infrastructure immunity
        if pkt.is_loopback || pkt.is_container_bridge || src_ip.is_loopback() {
            self.stats.fastpath_bypassed = self.stats.fastpath_bypassed.saturating_add(1);
            return InboundVerdict::pass(true);
        }
        if self.protected_infra.contains(&src_ip) {
            self.stats.fastpath_bypassed = self.stats.fastpath_bypassed.saturating_add(1);
            return InboundVerdict::pass(true);
        }

        // 3. Enforce Cryptographically Verified Quarantine (`RC-09`)
        if self.mode != InboundMode::Shadow && self.quarantine_active(src_ip, pkt.ts_ns) {
            self.stats.quarantine_drops = self.stats.quarantine_drops.saturating_add(1);
            return InboundVerdict {
                action: InboundAction::Drop,
                level: Level::Sever,
                rule: "wall.quarantined_peer_drop",
                score: 96,
                mirage: None,
                mirage_verified: true,
                fastpath_bypassed: false,
                userspace_notified: false,
                tarpit_delay_factor: 1,
            };
        }

        let is_open_tcp = pkt.protocol == 6 && self.open_tcp.contains(&pkt.dst_port);
        let is_open_udp = pkt.protocol == 17 && self.open_udp.contains(&pkt.dst_port);

        // 4. Tier-00 Zero-Wake Fast-Path Bypass
        // Client-initiated established bulk flows (`!is_open_tcp`, e.g. video streaming & Steam)
        // bypass in ~20 ns. Open listening TCP services with payload/control bytes ALWAYS enter
        // Tier-C ServiceGuard even when `established == true` (`RC-03`).
        if pkt.established && !is_open_tcp {
            self.stats.fastpath_bypassed = self.stats.fastpath_bypassed.saturating_add(1);
            return InboundVerdict::pass(true);
        }
        if pkt.established
            && is_open_tcp
            && pkt.payload_preview.is_empty()
            && !pkt.ja4_scanner
            && (pkt.tcp_flags & (FIN | RST)) == 0
        {
            self.stats.fastpath_bypassed = self.stats.fastpath_bypassed.saturating_add(1);
            return InboundVerdict::pass(true);
        }

        if pkt.outbound_tuple_match || matches!(pkt.protocol, 1 | 58) {
            self.stats.fastpath_bypassed = self.stats.fastpath_bypassed.saturating_add(1);
            return InboundVerdict::pass(true);
        }

        // Benign LAN local-discovery grace (mDNS, SSDP, AirPrint, DHCP, KDE Connect, Syncthing, LocalSend)
        let is_lan = is_lan_private(src_ip);
        if pkt.protocol == 17 && is_benign_lan_discovery_port(pkt.dst_port) && is_lan {
            self.stats.fastpath_bypassed = self.stats.fastpath_bypassed.saturating_add(1);
            return InboundVerdict::pass(true);
        }

        // 5. Tier-A Host State lookup & SLRU promotion
        let in_protected = self.protected_lru.get(&src_ip).is_some();
        let in_probation = !in_protected && self.probation_lru.get(&src_ip).is_some();
        let mut st = if in_protected {
            self.protected_lru.get(&src_ip).copied().unwrap_or_default()
        } else if in_probation {
            self.probation_lru.remove(&src_ip).unwrap_or_default()
        } else {
            HostState {
                last_ns: pkt.ts_ns.min(MAX_VALID_TS_NS),
                ..HostState::default()
            }
        };
        st.decay(pkt.ts_ns);

        // 6. Tier-C Exposed Open-Service Guard (NEVER run closed-port Mirage on listening ports!)
        if is_open_tcp || is_open_udp {
            let mut verdict = InboundVerdict::pass(false);
            if is_open_tcp {
                if let Some(finding) = self.service_guard.inspect_tcp(
                    src_ip,
                    pkt.src_port,
                    pkt.dst_port,
                    pkt.ts_ns,
                    pkt.tcp_flags,
                    pkt.payload_len,
                    pkt.payload_preview,
                    pkt.ja4_scanner,
                    &mut st.preauth_rate,
                    &mut st.preauth_last_ns,
                    &mut st.service_anomalies,
                    &mut st.slowloris_open,
                ) {
                    st.log_e_fast += 4.5;
                    st.log_e_slow += 4.5;
                    self.stats.service_guard_drops =
                        self.stats.service_guard_drops.saturating_add(1);
                    let notified = Self::coalesce_notify(&mut st, pkt.ts_ns, &mut self.stats);
                    verdict = InboundVerdict {
                        action: if self.mode == InboundMode::Shadow {
                            InboundAction::Observe
                        } else {
                            InboundAction::Drop
                        },
                        level: if self.mode == InboundMode::Shadow {
                            Level::Observe
                        } else {
                            Level::Sever
                        },
                        rule: finding.rule(),
                        score: finding.score(),
                        mirage: None,
                        mirage_verified: false,
                        fastpath_bypassed: false,
                        userspace_notified: notified,
                        tarpit_delay_factor: 1,
                    };
                } else if pkt.established && pkt.payload_len >= 64 {
                    // Capped benign credit (max 1.2 log-units; wiped if probing >=2 closed admin ports!)
                    st.benign_credit = (st.benign_credit + 0.25).min(1.2);
                }
            }
            self.store_host(src_ip, st, in_protected || in_probation);
            return verdict;
        }

        // 7. Stateless Cryptographic Mirage Handshake Verification (ACK / Payload on Closed Port)
        if pkt.protocol == 6 && (pkt.tcp_flags & SYN) == 0 && (pkt.tcp_flags & ACK) != 0 {
            if let Some(persona) = self.mirage.verify_ack(
                src_ip,
                canonical_ip(pkt.dst_ip),
                pkt.src_port,
                pkt.dst_port,
                pkt.tcp_ack,
                pkt.ts_ns,
            ) {
                st.mirage_verified = true;
                st.log_e_fast = st.log_e_fast.max(9.0);
                st.log_e_slow = st.log_e_slow.max(9.0);
                self.stats.mirage_verified = self.stats.mirage_verified.saturating_add(1);
                if self.mode != InboundMode::Shadow {
                    self.insert_quarantine(src_ip, pkt.ts_ns);
                }
                let notified = Self::coalesce_notify(&mut st, pkt.ts_ns, &mut self.stats);
                let mut reply = None;
                if self.mode != InboundMode::Shadow {
                    if let Some(zwp_len) = reply_tcp_wire_len(src_ip, pkt.wire_len, false) {
                        if self.mirage.try_consume_tx_budget(
                            pkt.ts_ns,
                            &mut st.mirage_win_start,
                            &mut st.mirage_win_count,
                            &mut st.last_mirage_tx,
                            true,
                        ) {
                            self.stats.mirage_tx = self.stats.mirage_tx.saturating_add(1);
                            reply = Some(MirageReply {
                                isn: pkt.tcp_ack,
                                window: 0,
                                wire_len: zwp_len,
                                persona,
                            });
                        } else {
                            self.stats.mirage_budget_suppressed =
                                self.stats.mirage_budget_suppressed.saturating_add(1);
                        }
                    }
                }
                self.store_host(src_ip, st, true);
                let is_exploit = pkt.payload_len > 0;
                let (action, delay_factor) = if self.mode == InboundMode::Shadow {
                    (InboundAction::Observe, 1)
                } else if reply.is_some() {
                    (InboundAction::TarpitZwp, 18)
                } else {
                    // Honest verdict when ZWP TX is suppressed (`RC-11`)!
                    (InboundAction::Drop, 1)
                };
                return InboundVerdict {
                    action,
                    level: if self.mode == InboundMode::Shadow {
                        Level::Observe
                    } else {
                        Level::Sever
                    },
                    rule: if is_exploit {
                        "wall.mirage_exploit_capture"
                    } else {
                        "wall.mirage_handshake_verified"
                    },
                    score: if is_exploit { 96 } else { 88 },
                    mirage: reply,
                    mirage_verified: true,
                    fastpath_bypassed: false,
                    userspace_notified: notified,
                    tarpit_delay_factor: delay_factor,
                };
            }
        }

        // 8. Maimon (`FIN|ACK`) Grace & Stealth TCP Flag / OS-Stack Fingerprinting (`RC-02`, `RC-16`, `RC-26`)
        let is_high_value = is_high_value_apt_port(pkt.dst_port);
        let mut step = if is_high_value {
            1.95
        } else if pkt.protocol == 6 {
            1.45
        } else {
            1.35
        };
        if is_lan && is_high_value {
            step += 0.35;
        }

        let mut cached_shadow_prior: Option<sketch::ShadowPrior> = None;
        if pkt.protocol == 6
            && pkt.tcp_flags == (FIN | ACK)
            && !st.stale_fin_ack_seen
            && st.stealth_hits == 0
            && st.distinct_port_count == 0
        {
            // Query Tier-A0 ShadowSketch FIRST (`RC-26`) so an eviction flood cannot reset
            // per-host Maimon grace across multiple distinct closed ports!
            let sp = self
                .shadow
                .query_and_update(src_ip, pkt.dst_port, pkt.ts_ns, step);
            let p_est = self.prefix.record(
                src_ip,
                pkt.dst_port,
                pkt.ts_ns,
                if is_high_value { 1.5 } else { 1.0 },
            );
            if p_est.is_sweep() {
                self.stats.prefix_sweeps = self.stats.prefix_sweeps.saturating_add(1);
                let notified = Self::coalesce_notify(&mut st, pkt.ts_ns, &mut self.stats);
                self.store_host(src_ip, st, true);
                return InboundVerdict {
                    action: if self.mode == InboundMode::Shadow {
                        InboundAction::Observe
                    } else {
                        InboundAction::Drop
                    },
                    level: if self.mode == InboundMode::Shadow {
                        Level::Observe
                    } else {
                        Level::Sever
                    },
                    rule: "wall.distributed_prefix_sweep",
                    score: 82,
                    mirage: None,
                    mirage_verified: false,
                    fastpath_bypassed: false,
                    userspace_notified: notified,
                    tarpit_delay_factor: 1,
                };
            }
            if sp.hits == 0 || !sp.port_changed {
                // Isolated first-time stale FIN|ACK (mobile NAT timeout benign grace `B05`/`L5_BT04`)
                st.stale_fin_ack_seen = true;
                st.stale_fin_ack_port = pkt.dst_port;
                self.store_host(src_ip, st, in_protected || in_probation);
                return InboundVerdict::pass(false);
            }
            // ShadowSketch proves this peer ALREADY probed another closed port even after
            // Probation LRU eviction — promote and fall through to stealth/e-TRW detection!
            st.stale_fin_ack_seen = true;
            st.stale_fin_ack_port = 0;
            st.log_e_slow = st.log_e_slow.max(sp.mass as f32);
            st.distinct_port_count = st.distinct_port_count.max(sp.hits);
            if is_high_value {
                st.high_value_port_count = st.high_value_port_count.max(1);
            }
            cached_shadow_prior = Some(sp);
        }

        let maimon_repeat = pkt.protocol == 6
            && pkt.tcp_flags == (FIN | ACK)
            && (st.stealth_hits >= 1
                || (st.stale_fin_ack_seen && pkt.dst_port != st.stale_fin_ack_port));
        let stealth_flag = pkt.protocol == 6
            && (pkt.tcp_flags == 0
                || pkt.tcp_flags == FIN
                || (pkt.tcp_flags & (FIN | PSH | URG)) == (FIN | PSH | URG)
                || ((pkt.tcp_flags & (SYN | ECE | CWR)) == (SYN | ECE | CWR)
                    && pkt.tcp_options_anom)
                || (pkt.tcp_flags == ACK && pkt.tcp_options_anom)
                || maimon_repeat);
        if stealth_flag {
            st.stealth_hits = st.stealth_hits.saturating_add(1);
            st.log_e_fast += 3.2;
            st.log_e_slow += 3.2;
            if st.stealth_hits >= 2 {
                let notified = Self::coalesce_notify(&mut st, pkt.ts_ns, &mut self.stats);
                self.store_host(src_ip, st, true);
                return InboundVerdict {
                    action: if self.mode == InboundMode::Shadow {
                        InboundAction::Observe
                    } else {
                        InboundAction::Drop
                    },
                    level: if self.mode == InboundMode::Shadow {
                        Level::Observe
                    } else {
                        Level::Sever
                    },
                    rule: "wall.stealth_os_fingerprint_scan",
                    score: 84,
                    mirage: None,
                    mirage_verified: false,
                    fastpath_bypassed: false,
                    userspace_notified: notified,
                    tarpit_delay_factor: 1,
                };
            }
        }

        // 9. Tier-A0 Pre-SLRU Shadow Sketch + Dual-Scale 24h Anytime-Valid e-TRW (`RC-01`, `RC-08`, `RC-26`)
        let shadow_prior = match cached_shadow_prior {
            Some(sp) => sp,
            None => self
                .shadow
                .query_and_update(src_ip, pkt.dst_port, pkt.ts_ns, step),
        };
        let mut promote = in_protected || in_probation;
        if !in_protected
            && !in_probation
            && shadow_prior.mass >= 1.0
            && shadow_prior.hits >= 1
            && shadow_prior.port_changed
        {
            promote = true;
            st.log_e_slow = st.log_e_slow.max(shadow_prior.mass as f32);
            st.distinct_port_count = st.distinct_port_count.max(shadow_prior.hits);
        }

        let is_new_port = st.observe_closed_port(self.port_key, pkt.dst_port);
        if is_new_port {
            st.distinct_port_count = st.distinct_port_count.saturating_add(1);
            if is_high_value {
                st.high_value_port_count = st.high_value_port_count.saturating_add(1);
            }
            if st.high_value_port_count >= 2 {
                st.benign_credit = 0.0;
            }
            st.log_e_fast += step as f32;
            st.log_e_slow += step as f32;
        } else {
            st.log_e_fast += 0.15;
            st.log_e_slow += 0.10;
        }

        // 10. Tier-B Dual-Granularity Prefix Sketch (`/24`+`/20` IPv4 & `/64`+`/48` IPv6, 6h decay — `RC-07`)
        let prefix_est = self.prefix.record(
            src_ip,
            pkt.dst_port,
            pkt.ts_ns,
            if is_high_value { 1.5 } else { 1.0 },
        );
        let prefix_sweep = prefix_est.is_sweep();

        let eff_fast = f64::from(st.log_e_fast - st.benign_credit);
        let eff_slow = f64::from(st.log_e_slow - st.benign_credit);
        let eff_score = eff_fast.max(eff_slow);
        let threshold = if self.mode == InboundMode::Strict {
            3.9
        } else {
            4.8
        };
        let multi_port_confirmed =
            st.distinct_port_count >= 3 || (st.high_value_port_count >= 2 && st.stealth_hits >= 1);

        if prefix_sweep && !multi_port_confirmed {
            self.stats.prefix_sweeps = self.stats.prefix_sweeps.saturating_add(1);
            let notified = Self::coalesce_notify(&mut st, pkt.ts_ns, &mut self.stats);
            let verdict = self.emit_mirage_or_drop(
                pkt,
                src_ip,
                &mut st,
                "wall.distributed_prefix_sweep",
                82,
                notified,
            );
            self.store_host(src_ip, st, true);
            return verdict;
        }

        if multi_port_confirmed && eff_score >= threshold {
            let rule = if is_lan && st.high_value_port_count >= 2 {
                "wall.lan_lateral_recon"
            } else if pkt.protocol == 17 {
                "wall.udp_service_recon"
            } else if eff_slow > eff_fast + 0.8 {
                self.stats.slow_apt_detections = self.stats.slow_apt_detections.saturating_add(1);
                "wall.slow_apt_recon"
            } else {
                "wall.etrw_port_scan"
            };
            let score = (50.0 + eff_score * 5.0).round().clamp(50.0, 98.0) as u8;
            let notified = Self::coalesce_notify(&mut st, pkt.ts_ns, &mut self.stats);
            let verdict = self.emit_mirage_or_drop(pkt, src_ip, &mut st, rule, score, notified);
            self.store_host(src_ip, st, true);
            return verdict;
        }

        self.store_host(src_ip, st, promote);
        InboundVerdict::pass(false)
    }

    fn emit_mirage_or_drop(
        &mut self,
        pkt: &InboundPacket<'_>,
        src_ip: IpAddr,
        st: &mut HostState,
        rule: &'static str,
        score: u8,
        notified: bool,
    ) -> InboundVerdict {
        if self.mode == InboundMode::Shadow {
            return InboundVerdict {
                action: InboundAction::Observe,
                level: Level::Observe,
                rule,
                score,
                mirage: None,
                mirage_verified: false,
                fastpath_bypassed: false,
                userspace_notified: notified,
                tarpit_delay_factor: 1,
            };
        }
        // Accept both plain SYN and RFC 3168 ECN-SYN (`SYN|ECE|CWR`, `RC-12`)!
        let is_syn_initiate = pkt.protocol == 6 && (pkt.tcp_flags & !(ECE | CWR)) == SYN;
        if is_syn_initiate {
            let min_len = min_tcp_wire_len(src_ip);
            if pkt.wire_len >= min_len {
                if self.mirage.try_consume_tx_budget(
                    pkt.ts_ns,
                    &mut st.mirage_win_start,
                    &mut st.mirage_win_count,
                    &mut st.last_mirage_tx,
                    false,
                ) {
                    if let Some(reply) = self.mirage.build_synack(
                        src_ip,
                        canonical_ip(pkt.dst_ip),
                        pkt.src_port,
                        pkt.dst_port,
                        pkt.wire_len,
                        pkt.ts_ns,
                    ) {
                        self.stats.mirage_tx = self.stats.mirage_tx.saturating_add(1);
                        return InboundVerdict {
                            action: InboundAction::MirageSynAck,
                            level: Level::Throttle,
                            rule,
                            score,
                            mirage: Some(reply),
                            mirage_verified: false,
                            fastpath_bypassed: false,
                            userspace_notified: notified,
                            tarpit_delay_factor: 14,
                        };
                    }
                } else {
                    self.stats.mirage_budget_suppressed =
                        self.stats.mirage_budget_suppressed.saturating_add(1);
                }
            }
        }
        InboundVerdict {
            action: InboundAction::Drop,
            level: Level::Throttle,
            rule,
            score,
            mirage: None,
            mirage_verified: false,
            fastpath_bypassed: false,
            userspace_notified: notified,
            tarpit_delay_factor: 1,
        }
    }

    fn coalesce_notify(st: &mut HostState, ts_ns: u64, stats: &mut InboundStats) -> bool {
        if st.last_notify_ns == 0 || ts_ns.saturating_sub(st.last_notify_ns) >= 10 * SECOND {
            st.last_notify_ns = ts_ns;
            stats.userspace_notifications = stats.userspace_notifications.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn store_host(&mut self, ip: IpAddr, st: HostState, protected: bool) {
        if protected {
            if let Some(slot) =
                self.protected_lru
                    .entry(ip, &mut self.stats.state_evictions, || st)
            {
                *slot = st;
            }
        } else if let Some(slot) =
            self.probation_lru
                .entry(ip, &mut self.stats.state_evictions, || st)
        {
            *slot = st;
        }
    }
}
