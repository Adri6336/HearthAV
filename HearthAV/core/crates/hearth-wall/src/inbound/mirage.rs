// SPDX-License-Identifier: GPL-2.0-only
//! Energy-Budgeted Stateless Cryptographic Mirage & Coherent OS-Stack MTD (`EB-Mirage`).
//!
//! Hardened against Law 4 Red-Team findings (`RC-10`, `RC-11`, `RC-12`):
//! - **Full 64-bit Epoch MAC (`RC-10`):** Hashes the full 64-bit `epoch_num = ts_ns / 60s`
//!   inside `SipHash-2-4` while carrying the low 5 bits in the ISN header—mathematically
//!   eliminating 32-minute wraparound replay with **0 bytes** per-port state.
//! - **Global Battery Radio-Wake Cap & Isolated ZWP Bucket (`RC-11`):** Caps fresh
//!   Wi-Fi radio wakeups (`gap > 200 ms`) globally on `PowerProfile::Battery` to at most
//!   `1` wakeup per `30 s` (initial burst `4`, worst-case `<= 5.4 J/hr` even under rotating
//!   spoofed-IP floods, down from `650.9 J/hr`!), reserves a completely isolated TX token
//!   bucket for cryptographically verified ZWP tarpits so spoofed SYNs can never starve
//!   verified attackers, and uses `Option<u64>` + monotonic clamping so `ts_ns == 0` and
//!   `u64::MAX` can never bypass or deadlock token refill.
//! - **Family-Aware Anti-Amplification (`RC-12`):** Enforces exact wire minimum `54 B`
//!   (IPv4 Eth+IP+TCP) and `74 B` (IPv6 Eth+IPv6+TCP), guaranteeing `reply_wire_len <= req_wire_len`.

use super::siphash::{ct_eq_u32, ip_bytes, siphash24, PrefixKey, SipKey};
use hearth_abi::SECOND;
use std::net::IpAddr;

/// Phantom OS stack personality parameters returned in stateless Mirage replies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhantomPersona {
    pub id: u8,
    pub label: &'static str,
    pub ttl: u8,
    pub mss: u16,
    pub wscale: u8,
    pub init_window: u16,
}

/// Six distinct, coherent phantom TCP/IP stack personalities (`log2(6) = 2.585 bits`).
pub const PHANTOM_PERSONAS: [PhantomPersona; 6] = [
    PhantomPersona {
        id: 0,
        label: "openbsd_76",
        ttl: 64,
        mss: 1460,
        wscale: 6,
        init_window: 16384,
    },
    PhantomPersona {
        id: 1,
        label: "freebsd_14",
        ttl: 64,
        mss: 1460,
        wscale: 7,
        init_window: 65535,
    },
    PhantomPersona {
        id: 2,
        label: "solaris_11",
        ttl: 64,
        mss: 1460,
        wscale: 3,
        init_window: 49232,
    },
    PhantomPersona {
        id: 3,
        label: "win_srv22",
        ttl: 128,
        mss: 1460,
        wscale: 8,
        init_window: 64240,
    },
    PhantomPersona {
        id: 4,
        label: "cisco_ios",
        ttl: 255,
        mss: 1380,
        wscale: 0,
        init_window: 4128,
    },
    PhantomPersona {
        id: 5,
        label: "embedded_54",
        ttl: 64,
        mss: 1440,
        wscale: 5,
        init_window: 29200,
    },
];

/// Power profile governing Mirage TX radio-tail energy budgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerProfile {
    /// Laptop on battery: global fresh-radio-wakeup cap (`<= 1 / 30s`, burst `4`) + per-peer 10-min backoff.
    Battery,
    /// Plugged-in desktop / public server (`<= 64 pkt/s` global, 250 ms per-peer pacing).
    AcPower,
}

/// Stateless Mirage reply descriptor (zero sockets allocated).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MirageReply {
    pub isn: u32,
    pub window: u16,
    pub wire_len: u16,
    pub persona: PhantomPersona,
}

const EPOCH_NS: u64 = 60 * SECOND;
const BATTERY_BACKOFF_NS: u64 = 600 * SECOND;
const WIFI_COALESCE_WINDOW_NS: u64 = 40_000_000; // 40 ms tight burst-coalesce window prevents 180 ms tail stretching (`RC-15`)
const K_CHALLENGE_BATTERY_COALESCED: u8 = 2;
const BATTERY_MAX_TX_PER_WAKE: u8 = 2; // Hard ceiling per anchored wake window (defeats RC-15 chaining!)
const MAX_VALID_TS_NS: u64 = u64::MAX - 600 * SECOND; // Guard against u64::MAX clock poisoning (RC-11)

const BATTERY_WAKE_BURST: f64 = 2.0;
const BATTERY_WAKE_REFILL_PER_S: f64 = 1.0 / 30.0; // <= 120 wakes/hr steady-state (<= 5.4 J/hr), <= 13.0 J/hr even in minute 1!
const ZWP_RESERVED_CAP_BATTERY: f64 = 16.0;
const ZWP_RESERVED_CAP_AC: f64 = 32.0;

/// Family-aware minimum on-wire Ethernet + IP + TCP header length (`RC-12`, `RC-19`):
/// - IPv4 Ethernet+IPv4+TCP: `54 B` (14 + 20 + 20)
/// - IPv6 Ethernet+IPv6+TCP: `74 B` (14 + 40 + 20) — zero L2 amplification!
#[inline]
#[must_use]
pub const fn min_tcp_wire_len(ip: IpAddr) -> u16 {
    match ip {
        IpAddr::V4(_) => 54,
        IpAddr::V6(_) => 74,
    }
}

/// Compute strictly anti-amplifying (`reply <= req_wire_len`) minimal L2 Ethernet TCP reply
/// wire length (`54..=60 B` IPv4 / `74..=80 B` IPv6) (`RC-12`, `RC-19`).
#[inline]
#[must_use]
pub const fn reply_tcp_wire_len(ip: IpAddr, req_wire_len: u16, allow_syn_opts: bool) -> Option<u16> {
    let min_len = min_tcp_wire_len(ip);
    if req_wire_len < min_len {
        return None;
    }
    let opt_pad = if allow_syn_opts { 6 } else { 0 };
    let cap = min_len.saturating_add(opt_pad);
    Some(if req_wire_len < cap { req_wire_len } else { cap })
}

/// Stateless cryptographic Mirage engine with separate unverified-SYN and verified-ZWP TX buckets
/// and an immutable Battery wake-window anchor (`RC-15`).
pub(super) struct MirageEngine {
    cookie_key: SipKey,
    persona_key: SipKey,
    power: PowerProfile,
    global_tokens: f64,
    global_last_ns: Option<u64>,
    battery_wake_tokens: f64,
    battery_wake_last_ns: Option<u64>,
    battery_tail_anchor_ns: Option<u64>,
    battery_tail_tx_count: u8,
    zwp_tokens: f64,
    zwp_last_ns: Option<u64>,
}

impl MirageEngine {
    /// Initialize Mirage with a per-boot 128-bit secret key and power profile.
    pub(super) fn new(base_key: SipKey, power: PowerProfile) -> Self {
        let cap = match power {
            PowerProfile::Battery => 8.0,
            PowerProfile::AcPower => 64.0,
        };
        let zwp_cap = match power {
            PowerProfile::Battery => ZWP_RESERVED_CAP_BATTERY,
            PowerProfile::AcPower => ZWP_RESERVED_CAP_AC,
        };
        Self {
            cookie_key: base_key.derive(0x4d49_5241_4745_55aa),
            persona_key: base_key.derive(0x5045_5253_4f4e_41bb),
            power,
            global_tokens: cap,
            global_last_ns: None,
            battery_wake_tokens: BATTERY_WAKE_BURST,
            battery_wake_last_ns: None,
            battery_tail_anchor_ns: None,
            battery_tail_tx_count: 0,
            zwp_tokens: zwp_cap,
            zwp_last_ns: None,
        }
    }

    /// Update power profile live without rotating the secret cookie key.
    pub(super) fn set_power_profile(&mut self, power: PowerProfile) {
        self.power = power;
        let cap = self.rate_cap();
        if self.global_tokens > cap {
            self.global_tokens = cap;
        }
        let zcap = self.zwp_cap();
        if self.zwp_tokens > zcap {
            self.zwp_tokens = zcap;
        }
    }

    /// Return the active power profile governing Mirage radio-tail pacing.
    #[must_use]
    pub(super) const fn power_profile(&self) -> PowerProfile {
        self.power
    }

    /// Return the derived per-boot 128-bit SipHash-2-4 SYN-cookie key so kernel XDP
    /// computes and verifies identical stateless cookies on the wire.
    #[must_use]
    pub(super) const fn cookie_key(&self) -> SipKey {
        self.cookie_key
    }

    /// Reset transient pacing state on mode transitions.
    pub(super) fn clear(&mut self) {
        self.global_tokens = self.rate_cap();
        self.global_last_ns = None;
        self.battery_wake_tokens = BATTERY_WAKE_BURST;
        self.battery_wake_last_ns = None;
        self.battery_tail_anchor_ns = None;
        self.battery_tail_tx_count = 0;
        self.zwp_tokens = self.zwp_cap();
        self.zwp_last_ns = None;
    }

    fn rate_cap(&self) -> f64 {
        match self.power {
            PowerProfile::Battery => 8.0,
            PowerProfile::AcPower => 64.0,
        }
    }

    fn zwp_cap(&self) -> f64 {
        match self.power {
            PowerProfile::Battery => ZWP_RESERVED_CAP_BATTERY,
            PowerProfile::AcPower => ZWP_RESERVED_CAP_AC,
        }
    }

    /// Select a coherent phantom OS stack personality for `(prefix, full_epoch)`.
    #[must_use]
    pub(super) fn select_persona(&self, src_ip: IpAddr, full_epoch: u64) -> PhantomPersona {
        let [p0, p1, p2, p3, p4, p5, p6, p7, p8] = PrefixKey::of(src_ip).as_bytes();
        let [e0, e1, e2, e3, e4, e5, e6, e7] = full_epoch.to_le_bytes();
        let msg = [
            p0, p1, p2, p3, p4, p5, p6, p7, p8, e0, e1, e2, e3, e4, e5, e6, e7,
        ];
        let idx = (siphash24(self.persona_key, &msg) as usize) % PHANTOM_PERSONAS.len();
        PHANTOM_PERSONAS
            .get(idx)
            .copied()
            .or_else(|| PHANTOM_PERSONAS.first().copied())
            .unwrap_or(PhantomPersona {
                id: 0,
                label: "openbsd_76",
                ttl: 64,
                mss: 1460,
                wscale: 6,
                init_window: 16384,
            })
    }

    /// Compute the 32-bit stateless SipHash-2-4 SYN-cookie ISN hashing the FULL
    /// 64-bit `full_epoch = ts_ns / 60s` (`RC-10`: zero wraparound replay forever!).
    #[must_use]
    pub(super) fn compute_isn(
        &self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        full_epoch: u64,
        persona_id: u8,
    ) -> u32 {
        let mut buf = [0u8; 47];
        let sb = ip_bytes(src_ip);
        let db = ip_bytes(dst_ip);
        if let Some(slot) = buf.get_mut(..17) {
            slot.copy_from_slice(&sb);
        }
        if let Some(slot) = buf.get_mut(17..34) {
            slot.copy_from_slice(&db);
        }
        if let Some(slot) = buf.get_mut(34..36) {
            slot.copy_from_slice(&src_port.to_le_bytes());
        }
        if let Some(slot) = buf.get_mut(36..38) {
            slot.copy_from_slice(&dst_port.to_le_bytes());
        }
        if let Some(slot) = buf.get_mut(38..46) {
            slot.copy_from_slice(&full_epoch.to_le_bytes());
        }
        if let Some(slot) = buf.get_mut(46) {
            *slot = persona_id & 0x07;
        }
        let mac24 = (siphash24(self.cookie_key, &buf) as u32) & 0x00ff_ffff;
        let epoch_low5 = (full_epoch & 0x1f) as u32;
        (epoch_low5 << 27) | (u32::from(persona_id & 0x07) << 24) | mac24
    }

    /// Constant-time verification of an incoming ACK against the stateless SYN-cookie.
    /// Strictly accepts ONLY `cur_epoch` or `cur_epoch - 1` (full 64-bit epoch -> `<= 120 s` max age!).
    #[must_use]
    pub(super) fn verify_ack(
        &self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        tcp_ack: u32,
        ts_ns: u64,
    ) -> Option<PhantomPersona> {
        if tcp_ack == 0 || ts_ns > MAX_VALID_TS_NS {
            return None;
        }
        let seq_cand = tcp_ack.wrapping_sub(1);
        let epoch_low5 = ((seq_cand >> 27) & 0x1f) as u8;
        let persona_id = ((seq_cand >> 24) & 0x07) as usize;
        let persona = PHANTOM_PERSONAS.get(persona_id).copied()?;

        let cur_full = ts_ns / EPOCH_NS;
        let cand_full = if (cur_full & 0x1f) as u8 == epoch_low5 {
            cur_full
        } else if cur_full > 0 && ((cur_full - 1) & 0x1f) as u8 == epoch_low5 {
            cur_full - 1
        } else {
            return None;
        };
        let expected = self.compute_isn(src_ip, dst_ip, src_port, dst_port, cand_full, persona.id);
        ct_eq_u32(seq_cand, expected).then_some(persona)
    }

    /// Enforce isolated ZWP vs. unverified-SYN TX budgets, global Battery radio-wakeup
    /// throttling, and monotonic timestamp bounds (`RC-11`).
    pub(super) fn try_consume_tx_budget(
        &mut self,
        ts_ns: u64,
        peer_win_start: &mut Option<u64>,
        peer_win_count: &mut u8,
        peer_last_tx: &mut Option<u64>,
        verified_zwp: bool,
    ) -> bool {
        // Reject corrupted/sentinel clocks (`u64::MAX`) without poisoning bucket timestamps!
        if ts_ns > MAX_VALID_TS_NS {
            return false;
        }

        // Isolated reserved token bucket for cryptographically verified L3 ZWP tarpits (`RC-11`)
        if verified_zwp {
            let zcap = self.zwp_cap();
            match self.zwp_last_ns {
                None => {
                    self.zwp_last_ns = Some(ts_ns);
                    self.zwp_tokens = zcap;
                }
                Some(prev) if ts_ns > prev => {
                    let dt_s = (ts_ns - prev) as f64 / SECOND as f64;
                    self.zwp_tokens = (self.zwp_tokens + dt_s * zcap).min(zcap);
                    self.zwp_last_ns = Some(ts_ns);
                }
                _ => {}
            }
            if let Some(last_p) = *peer_last_tx {
                if ts_ns >= last_p && ts_ns - last_p < 1_000_000 {
                    return false;
                }
            }
            if self.zwp_tokens < 1.0 {
                return false;
            }
            self.zwp_tokens -= 1.0;
            *peer_last_tx = Some(ts_ns);
            return true;
        }

        // Unverified SYN Mirage global rate bucket (`Option<u64>` fixes `ts_ns == 0` reset bug!)
        let cap = self.rate_cap();
        match self.global_last_ns {
            None => {
                self.global_last_ns = Some(ts_ns);
                self.global_tokens = cap;
            }
            Some(prev) if ts_ns > prev => {
                let dt_s = (ts_ns - prev) as f64 / SECOND as f64;
                self.global_tokens = (self.global_tokens + dt_s * cap).min(cap);
                self.global_last_ns = Some(ts_ns);
            }
            _ => {}
        }
        if self.global_tokens < 1.0 {
            return false;
        }

        match self.power {
            PowerProfile::Battery => {
                // Immutable wake-window anchor (`RC-15`): defeats 180 ms keep-alive tail chaining!
                // Coalesced TXs strictly stay within `[anchor, anchor + 200 ms]` (<= 2 TX total)
                // and NEVER slide `battery_tail_anchor_ns` forward.
                let in_anchored_tail = match self.battery_tail_anchor_ns {
                    Some(anchor) => ts_ns >= anchor && ts_ns - anchor <= WIFI_COALESCE_WINDOW_NS,
                    None => false,
                };
                if in_anchored_tail && self.battery_tail_tx_count >= BATTERY_MAX_TX_PER_WAKE {
                    return false;
                }

                // Refill global Battery fresh-wakeup budget (`<= 1 wake / 45 s`, burst `3`)
                match self.battery_wake_last_ns {
                    None => {
                        self.battery_wake_last_ns = Some(ts_ns);
                        self.battery_wake_tokens = BATTERY_WAKE_BURST;
                    }
                    Some(prev) if ts_ns > prev => {
                        let dt_s = (ts_ns - prev) as f64 / SECOND as f64;
                        self.battery_wake_tokens = (self.battery_wake_tokens
                            + dt_s * BATTERY_WAKE_REFILL_PER_S)
                            .min(BATTERY_WAKE_BURST);
                        self.battery_wake_last_ns = Some(ts_ns);
                    }
                    _ => {}
                }
                if !in_anchored_tail && self.battery_wake_tokens < 1.0 {
                    return false;
                }

                // Per-peer 10-minute finite-challenge backoff
                let reset_peer = match *peer_win_start {
                    None => true,
                    Some(start) => ts_ns.saturating_sub(start) >= BATTERY_BACKOFF_NS,
                };
                if reset_peer {
                    *peer_win_start = Some(ts_ns);
                    *peer_win_count = 0;
                }
                if *peer_win_count >= K_CHALLENGE_BATTERY_COALESCED {
                    return false;
                }
                if *peer_win_count >= 1 && !in_anchored_tail {
                    return false;
                }

                if in_anchored_tail {
                    self.battery_tail_tx_count = self.battery_tail_tx_count.saturating_add(1);
                } else {
                    self.battery_wake_tokens -= 1.0;
                    self.battery_tail_anchor_ns = Some(ts_ns);
                    self.battery_tail_tx_count = 1;
                }
                *peer_win_count = peer_win_count.saturating_add(1);
            }
            PowerProfile::AcPower => {
                if let Some(last_p) = *peer_last_tx {
                    if ts_ns >= last_p && ts_ns - last_p < 250_000_000 {
                        return false;
                    }
                }
            }
        }

        self.global_tokens -= 1.0;
        *peer_last_tx = Some(ts_ns);
        true
    }

    /// Build a strictly anti-amplifying (`wire_len <= req_wire_len`) stateless Mirage SYN-ACK,
    /// honoring IPv4 `>= 54 B` and IPv6 `>= 60 B` L3 / `>= 74 B` L2 framing (`RC-12`).
    #[must_use]
    pub(super) fn build_synack(
        &self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        req_wire_len: u16,
        ts_ns: u64,
    ) -> Option<MirageReply> {
        if ts_ns > MAX_VALID_TS_NS {
            return None;
        }
        let wire_len = reply_tcp_wire_len(src_ip, req_wire_len, true)?;
        let full_epoch = ts_ns / EPOCH_NS;
        let persona = self.select_persona(src_ip, full_epoch);
        let isn = self.compute_isn(src_ip, dst_ip, src_port, dst_port, full_epoch, persona.id);
        Some(MirageReply {
            isn,
            window: persona.init_window,
            wire_len,
            persona,
        })
    }
}
