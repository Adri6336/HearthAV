// SPDX-License-Identifier: GPL-2.0-only
//! HearthWall v2 — Adaptive, Stateful, Deceptive, Slow-Scan/AI-APT & Battery-Optimized
//! Inbound Firewall Sentinel (`hearth_wall::inbound`).
//!
//! Architecture (zero `unsafe`, zero hot-path heap allocation, zero polling timers):
//! - **Tier-00 Zero-Wake Fast-Path:** Bypasses established bulk flows, loopback,
//!   container bridges, outbound UDP hole-punch replies (WebRTC/STUN/gaming),
//!   RFC 4890 ICMP/NDP, LAN local-discovery protocols (mDNS/SSDP/AirPrint/DHCP/
//!   KDE Connect/Syncthing/LocalSend), and protected infrastructure (gateway/DNS/NTP).
//! - **Tier-00 Inline Normalization:** Rejects RFC 9293 illegal TCP flags (`SYN+FIN`,
//!   `SYN+RST`, `FIN+RST`), IPv6 Routing Header Type 0, `>6` chained extension headers,
//!   IPv4-mapped-in-IPv6, tiny fragments, and pinned ARP/NDP neighbor MAC conflicts.
//! - **Tier-A0 Pre-SLRU Shadow Sketch (`64 KiB`):** `2 x 2048` zero-eviction decaying
//!   sketch preventing massive spoofed SYN floods from flushing slow-scanner memory.
//! - **Tier-A Dual-Scale `e-TRW` SLRU (`1,024` protected + `512` probationary):**
//!   Lazy continuous-time Cohen-Strauss exponential decay (`tau_fast=60s`, `tau_slow=6h`,
//!   `0` idle wakeups/hr), anytime-valid Ville e-processes, SPICE lateral-port rarity
//!   weights, single-port restart grace, and capped anti-credit-washing benign dampening.
//! - **Tier-B Decaying Prefix Sketch (`128 KiB`):** `4 x 1024` Count-Min + cardinality
//!   sketch over `/24` IPv4 and `/64` IPv6 prefixes detecting coordinated 1-probe-per-IP
//!   distributed sweeps while ignoring open-port CGNAT traffic.
//! - **Tier-C Exposed Public-Service Guard (`~88 KiB`):** Opening `128 B` stream reassembly
//!   catching 1-byte split protocol confusion, CVE path probes, scanner JA4s, SSH pre-auth
//!   sweeps, and Slowloris stalled-header exhaustion on user-exposed services.
//! - **Energy-Budgeted Stateless Cryptographic Mirage (`EB-Mirage`):** `SipHash-2-4`
//!   SYN-cookie ISNs (`0 B` per-port state), 6 coherent rotating OS personalities
//!   (`2.585 bits` entropy), cryptographic return-routability proof (eliminating
//!   forged-source Self-DoS reflection bans), zero-window micro-tarpit (`win=16->0`),
//!   strict `<= 1.0x` anti-amplification, and Wi-Fi radio-tail TX budgeting.

mod mirage;
mod service_guard;
mod siphash;
mod sketch;

#[cfg(test)]
mod tests;

pub use mirage::{MirageReply, PhantomPersona, PowerProfile, PHANTOM_PERSONAS};
pub use siphash::{siphash24, PrefixKey, SipKey};

use crate::{slots::Slots, Level};
use hearth_abi::SECOND;
use mirage::MirageEngine;
use service_guard::ServiceGuard;
use siphash::{is_lan_private, port_bit};
use sketch::{PrefixSketch, ShadowSketch};
use std::collections::BTreeSet;
use std::net::IpAddr;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
const URG: u8 = 0x20;
const ECE: u8 = 0x40;
const CWR: u8 = 0x80;

const TAU_FAST_S: f64 = 60.0;
const TAU_SLOW_S: f64 = 21_600.0;
const PROTECTED_CAP: usize = 1024;
const PROBATION_CAP: usize = 512;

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
    /// Strict adaptive defense (equivalent to Adaptive with hardened normalization).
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
}

/// Runtime telemetry counters for [`InboundSentinel`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InboundStats {
    pub packets: u64,
    pub fastpath_bypassed: u64,
    pub normalization_drops: u64,
    pub neighbor_conflicts: u64,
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
    last_ns: u64,
    distinct_ports_mask: u64,
    distinct_port_count: u16,
    high_value_port_count: u16,
    last_port: u16,
    has_last_port: bool,
    stealth_hits: u16,
    service_anomalies: u16,
    ssh_preauth_aborts: u16,
    slowloris_open: u16,
    mirage_verified: bool,
    mirage_win_start: u64,
    mirage_win_count: u8,
    last_mirage_tx: u64,
    last_notify_ns: u64,
}

impl HostState {
    fn decay(&mut self, ts_ns: u64) {
        if ts_ns <= self.last_ns {
            return;
        }
        let dt_s = (ts_ns - self.last_ns) as f64 / SECOND as f64;
        if dt_s > 0.0 {
            self.log_e_fast = (f64::from(self.log_e_fast) * (-dt_s / TAU_FAST_S).exp2()) as f32;
            self.log_e_slow = (f64::from(self.log_e_slow) * (-dt_s / TAU_SLOW_S).exp2()) as f32;
            self.benign_credit = (f64::from(self.benign_credit) * (-dt_s / 600.0).exp2()) as f32;
            if dt_s > 43_200.0 {
                self.distinct_ports_mask = 0;
                self.distinct_port_count = 0;
                self.high_value_port_count = 0;
                self.has_last_port = false;
                self.stealth_hits = 0;
                self.service_anomalies = 0;
                self.ssh_preauth_aborts = 0;
                self.slowloris_open = 0;
                self.mirage_verified = false;
            }
        }
        self.last_ns = ts_ns;
    }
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
    mirage: MirageEngine,
    protected_lru: Slots<IpAddr, HostState, PROTECTED_CAP>,
    probation_lru: Slots<IpAddr, HostState, PROBATION_CAP>,
    shadow: ShadowSketch,
    prefix: PrefixSketch,
    service_guard: ServiceGuard,
    open_tcp: BTreeSet<u16>,
    open_udp: BTreeSet<u16>,
    protected_infra: BTreeSet<IpAddr>,
    verified_quarantine: BTreeSet<IpAddr>,
    stats: InboundStats,
}

impl InboundSentinel {
    /// Construct a new bounded `InboundSentinel` with explicit per-boot secret key and power mode.
    #[must_use]
    pub fn new(mode: InboundMode, power: PowerProfile, key: SipKey) -> Self {
        Self {
            mode,
            mirage: MirageEngine::new(key, power),
            protected_lru: Slots::default(),
            probation_lru: Slots::default(),
            shadow: ShadowSketch::new(key),
            prefix: PrefixSketch::new(key),
            service_guard: ServiceGuard::default(),
            open_tcp: BTreeSet::new(),
            open_udp: BTreeSet::new(),
            protected_infra: BTreeSet::new(),
            verified_quarantine: BTreeSet::new(),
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

    /// Register protected infrastructure peers (gateway, DNS resolver, NTP) immune from auto-banning.
    pub fn set_protected_infrastructure(&mut self, peers: impl IntoIterator<Item = IpAddr>) {
        self.protected_infra = peers.into_iter().collect();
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
        self.shadow.clear();
        self.prefix.clear();
        self.service_guard.clear();
        self.verified_quarantine.clear();
        self.mirage.clear();
        self.stats = InboundStats::default();
    }

    /// Return current runtime statistics.
    #[must_use]
    pub const fn stats(&self) -> InboundStats {
        self.stats
    }

    /// Check whether an IP has earned cryptographic-return-routability quarantine.
    #[must_use]
    pub fn is_quarantined(&self, ip: IpAddr) -> bool {
        self.verified_quarantine.contains(&ip)
    }

    /// Exact bounded state storage footprint in bytes (must remain `<= 512 KiB`).
    #[must_use]
    pub fn fixed_storage_bytes(&self) -> usize {
        let host_entry_bytes = std::mem::size_of::<IpAddr>() + std::mem::size_of::<HostState>() + 16;
        (PROTECTED_CAP + PROBATION_CAP) * host_entry_bytes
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
                rule: "wall.neighbor_conflict",
                score: 82,
                mirage: None,
                mirage_verified: false,
                fastpath_bypassed: false,
                userspace_notified: true,
                tarpit_delay_factor: 1,
            };
        }

        // 1. Tier-00 Zero-Wake Fast-Path Bypass
        if pkt.is_loopback || pkt.is_container_bridge || pkt.src_ip.is_loopback() {
            self.stats.fastpath_bypassed = self.stats.fastpath_bypassed.saturating_add(1);
            return InboundVerdict::pass(true);
        }

        let is_open_tcp = pkt.protocol == 6 && self.open_tcp.contains(&pkt.dst_port);
        let is_open_udp = pkt.protocol == 17 && self.open_udp.contains(&pkt.dst_port);

        if pkt.established {
            let needs_service_dpi = is_open_tcp
                && (!pkt.payload_preview.is_empty() || pkt.ja4_scanner)
                && ServiceGuard::preview_suspicious(pkt.payload_preview, pkt.ja4_scanner);
            if !needs_service_dpi {
                self.stats.fastpath_bypassed = self.stats.fastpath_bypassed.saturating_add(1);
                return InboundVerdict::pass(true);
            }
        }

        if pkt.outbound_tuple_match || matches!(pkt.protocol, 1 | 58) {
            self.stats.fastpath_bypassed = self.stats.fastpath_bypassed.saturating_add(1);
            return InboundVerdict::pass(true);
        }

        // 2. Inline Protocol Normalization (Handley et al. 2001; RFC 9293)
        let illegal_tcp = pkt.protocol == 6
            && (((pkt.tcp_flags & SYN) != 0 && (pkt.tcp_flags & (FIN | RST)) != 0)
                || ((pkt.tcp_flags & FIN) != 0 && (pkt.tcp_flags & RST) != 0));
        if pkt.ipv6_rh0
            || pkt.ipv6_ext_headers > 6
            || pkt.ipv4_mapped_v6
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

        // Protected infrastructure immunity (never auto-ban gateway, DNS, NTP)
        if self.protected_infra.contains(&pkt.src_ip) {
            self.stats.fastpath_bypassed = self.stats.fastpath_bypassed.saturating_add(1);
            return InboundVerdict::pass(true);
        }

        // Benign LAN local-discovery grace (mDNS, SSDP, AirPrint, DHCP, KDE Connect, Syncthing, LocalSend)
        let is_lan = is_lan_private(pkt.src_ip);
        if pkt.protocol == 17 && is_benign_lan_discovery_port(pkt.dst_port) && is_lan {
            self.stats.fastpath_bypassed = self.stats.fastpath_bypassed.saturating_add(1);
            return InboundVerdict::pass(true);
        }

        // 3. Tier-A Host State lookup & SLRU promotion
        let in_protected = self.protected_lru.get(&pkt.src_ip).is_some();
        let in_probation = !in_protected && self.probation_lru.get(&pkt.src_ip).is_some();
        let mut st = if in_protected {
            self.protected_lru
                .get(&pkt.src_ip)
                .copied()
                .unwrap_or_default()
        } else if in_probation {
            self.probation_lru.remove(&pkt.src_ip).unwrap_or_default()
        } else {
            HostState {
                last_ns: pkt.ts_ns,
                ..HostState::default()
            }
        };
        st.decay(pkt.ts_ns);

        // 4. Tier-C Exposed Open-Service Guard (NEVER run closed-port Mirage on listening ports!)
        if is_open_tcp || is_open_udp {
            let mut verdict = InboundVerdict::pass(false);
            if is_open_tcp {
                if let Some(finding) = self.service_guard.inspect_tcp(
                    pkt.src_ip,
                    pkt.src_port,
                    pkt.dst_port,
                    pkt.ts_ns,
                    pkt.tcp_flags,
                    pkt.payload_len,
                    pkt.payload_preview,
                    pkt.ja4_scanner,
                    &mut st.ssh_preauth_aborts,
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
            self.store_host(pkt.src_ip, st, in_protected || in_probation);
            return verdict;
        }

        // 5. Stateless Cryptographic Mirage Handshake Verification (ACK / Payload on Closed Port)
        if pkt.protocol == 6 && (pkt.tcp_flags & SYN) == 0 && (pkt.tcp_flags & ACK) != 0 {
            if let Some(persona) = self.mirage.verify_ack(
                pkt.src_ip,
                pkt.dst_ip,
                pkt.src_port,
                pkt.dst_port,
                pkt.tcp_ack,
                pkt.ts_ns,
            ) {
                st.mirage_verified = true;
                st.log_e_fast = st.log_e_fast.max(9.0);
                st.log_e_slow = st.log_e_slow.max(9.0);
                self.stats.mirage_verified = self.stats.mirage_verified.saturating_add(1);
                if self.mode != InboundMode::Shadow && self.verified_quarantine.len() < 4096 {
                    self.verified_quarantine.insert(pkt.src_ip);
                }
                let notified = Self::coalesce_notify(&mut st, pkt.ts_ns, &mut self.stats);
                let mut reply = None;
                if self.mode != InboundMode::Shadow
                    && pkt.wire_len >= 54
                    && self.mirage.try_consume_tx_budget(
                        pkt.ts_ns,
                        &mut st.mirage_win_start,
                        &mut st.mirage_win_count,
                        &mut st.last_mirage_tx,
                        true,
                    )
                {
                    self.stats.mirage_tx = self.stats.mirage_tx.saturating_add(1);
                    reply = Some(MirageReply {
                        isn: pkt.tcp_ack,
                        window: 0, // Zero-window ZWP micro-tarpit hold!
                        wire_len: 54,
                        persona,
                    });
                }
                self.store_host(pkt.src_ip, st, true);
                let is_exploit = pkt.payload_len > 0;
                return InboundVerdict {
                    action: if self.mode == InboundMode::Shadow {
                        InboundAction::Observe
                    } else {
                        InboundAction::TarpitZwp
                    },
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
                    tarpit_delay_factor: 18,
                };
            }
        }

        // 6. Stealth TCP Flag & Nmap OS-Stack Fingerprinting Probes
        let stealth_flag = pkt.protocol == 6
            && (pkt.tcp_flags == 0
                || pkt.tcp_flags == FIN
                || (pkt.tcp_flags & (FIN | PSH | URG)) == (FIN | PSH | URG)
                || ((pkt.tcp_flags & (SYN | ECE | CWR)) == (SYN | ECE | CWR)
                    && pkt.tcp_options_anom)
                || (pkt.tcp_flags == ACK && pkt.tcp_options_anom)
                || (pkt.tcp_flags == (FIN | ACK) && st.stealth_hits >= 1));
        if stealth_flag {
            st.stealth_hits = st.stealth_hits.saturating_add(1);
            st.log_e_fast += 3.2;
            st.log_e_slow += 3.2;
            if st.stealth_hits >= 2 {
                let notified = Self::coalesce_notify(&mut st, pkt.ts_ns, &mut self.stats);
                self.store_host(pkt.src_ip, st, true);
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

        // Isolated single stale FIN/ACK from mobile NAT timeout -> stay silent
        if pkt.protocol == 6
            && pkt.tcp_flags == (FIN | ACK)
            && st.stealth_hits == 0
            && st.distinct_port_count == 0
        {
            self.store_host(pkt.src_ip, st, in_protected || in_probation);
            return InboundVerdict::pass(false);
        }

        // 7. Tier-A0 Pre-SLRU Shadow Sketch + Dual-Scale Anytime-Valid e-TRW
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

        let shadow_prior = self
            .shadow
            .query_and_update(pkt.src_ip, pkt.dst_port, pkt.ts_ns, step);
        let mut promote = in_protected || in_probation;
        if !in_protected
            && !in_probation
            && shadow_prior.mass >= 1.0
            && shadow_prior.hits >= 1
            && shadow_prior.port_changed
        {
            // Evicted from probation by a spoof flood -> restore from zero-eviction shadow sketch!
            promote = true;
            st.log_e_slow = st.log_e_slow.max(shadow_prior.mass as f32);
            st.distinct_port_count = st.distinct_port_count.max(shadow_prior.hits);
        }

        let pbit = port_bit(pkt.dst_port);
        let is_new_port = (st.distinct_ports_mask & pbit) == 0
            && (!st.has_last_port || pkt.dst_port != st.last_port);
        st.last_port = pkt.dst_port;
        st.has_last_port = true;

        if is_new_port {
            st.distinct_ports_mask |= pbit;
            st.distinct_port_count = st.distinct_port_count.saturating_add(1);
            if is_high_value {
                st.high_value_port_count = st.high_value_port_count.saturating_add(1);
            }
            // Anti-Credit-Washing: >=2 distinct high-value closed ports wipes benign credit!
            if st.high_value_port_count >= 2 {
                st.benign_credit = 0.0;
            }
            st.log_e_fast += step as f32;
            st.log_e_slow += step as f32;
        } else {
            st.log_e_fast += 0.15;
            st.log_e_slow += 0.10;
        }

        // 8. Tier-B Decaying /24 IPv4 & /64 IPv6 Prefix Sketch
        let prefix_est = self.prefix.record(
            pkt.src_ip,
            pkt.dst_port,
            pkt.ts_ns,
            if is_high_value { 1.5 } else { 1.0 },
        );
        let prefix_sweep = prefix_est.mass >= 12.0
            && prefix_est.distinct_sources >= 6
            && prefix_est.distinct_ports >= 6;

        let eff_fast = f64::from(st.log_e_fast - st.benign_credit);
        let eff_slow = f64::from(st.log_e_slow - st.benign_credit);
        let eff_score = eff_fast.max(eff_slow);
        let multi_port_confirmed =
            st.distinct_port_count >= 3 || (st.high_value_port_count >= 2 && st.stealth_hits >= 1);

        if prefix_sweep && !multi_port_confirmed {
            self.stats.prefix_sweeps = self.stats.prefix_sweeps.saturating_add(1);
            let notified = Self::coalesce_notify(&mut st, pkt.ts_ns, &mut self.stats);
            let verdict = self.emit_mirage_or_drop(
                pkt,
                &mut st,
                "wall.distributed_prefix_sweep",
                82,
                notified,
            );
            self.store_host(pkt.src_ip, st, true);
            return verdict;
        }

        if multi_port_confirmed && eff_score >= 4.8 {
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
            let verdict = self.emit_mirage_or_drop(pkt, &mut st, rule, score, notified);
            self.store_host(pkt.src_ip, st, true);
            return verdict;
        }

        self.store_host(pkt.src_ip, st, promote);
        InboundVerdict::pass(false)
    }

    fn emit_mirage_or_drop(
        &mut self,
        pkt: &InboundPacket<'_>,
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
        if pkt.protocol == 6 && pkt.tcp_flags == SYN {
            if self.mirage.try_consume_tx_budget(
                pkt.ts_ns,
                &mut st.mirage_win_start,
                &mut st.mirage_win_count,
                &mut st.last_mirage_tx,
                false,
            ) {
                if let Some(reply) = self.mirage.build_synack(
                    pkt.src_ip,
                    pkt.dst_ip,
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
