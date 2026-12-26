// SPDX-License-Identifier: GPL-2.0-only
//! Energy-Budgeted Stateless Cryptographic Mirage & Coherent OS-Stack MTD (`EB-Mirage`).
//!
//! Synthesizes:
//! - SipHash-2-4 stateless SYN-cookie ISNs (Aumasson & Bernstein 2012) consuming
//!   **0 bytes** per probed port while proving cryptographic return-routability
//!   against forged-source reflection-ban Self-DoS attacks.
//! - Six coherent epoch-rotated phantom OS stack personalities (Smart et al. 2000;
//!   Provos 2004; Cho et al. 2020) delivering `log2(6) = 2.585 bits` of fingerprint
//!   entropy across 60-second epochs while staying 100% consistent within an epoch.
//! - Radio-Coalesced Finite-Challenge TX Energy Budgeting (Balasubramanian et al.
//!   ACM IMC 2009) preventing Wi-Fi radio tail-energy battery-drain DoS attacks and
//!   enforcing strict `<= 1.0x` anti-amplification.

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
    /// Laptop on battery: strict finite-challenge backoff (`K=1` new radio tail per 10-min window, `<= 8 pkt/s` global).
    Battery,
    /// Plugged-in desktop / public server (`<= 64 pkt/s` global, 1 challenge per 60 s MTD epoch).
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
const WIFI_COALESCE_WINDOW_NS: u64 = 200_000_000; // 200 ms active radio window (Balasubramanian 2009)
const K_CHALLENGE_BATTERY_COALESCED: u8 = 2; // At most 1 radio wake + 1 coalesced packet within 200ms

/// Stateless cryptographic Mirage engine and Wi-Fi TX energy token bucket.
pub(super) struct MirageEngine {
    cookie_key: SipKey,
    persona_key: SipKey,
    power: PowerProfile,
    global_tokens: f64,
    global_last_ns: u64,
    last_tx_ns: u64,
}

impl MirageEngine {
    /// Initialize Mirage with a per-boot 128-bit secret key and power profile.
    pub(super) fn new(base_key: SipKey, power: PowerProfile) -> Self {
        let cap = match power {
            PowerProfile::Battery => 8.0,
            PowerProfile::AcPower => 64.0,
        };
        Self {
            cookie_key: base_key.derive(0x4d49_5241_4745_55aa),
            persona_key: base_key.derive(0x5045_5253_4f4e_41bb),
            power,
            global_tokens: cap,
            global_last_ns: 0,
            last_tx_ns: 0,
        }
    }

    /// Update power profile (e.g., AC unplugged -> Battery) without resetting secret key.
    pub(super) fn set_power_profile(&mut self, power: PowerProfile) {
        self.power = power;
        let cap = self.rate_cap();
        if self.global_tokens > cap {
            self.global_tokens = cap;
        }
    }

    /// Reset transient pacing state on mode transitions.
    pub(super) fn clear(&mut self) {
        self.global_tokens = self.rate_cap();
        self.global_last_ns = 0;
        self.last_tx_ns = 0;
    }

    fn rate_cap(&self) -> f64 {
        match self.power {
            PowerProfile::Battery => 8.0,
            PowerProfile::AcPower => 64.0,
        }
    }

    /// Select a coherent phantom OS stack personality for `(prefix, epoch)`.
    #[must_use]
    pub(super) fn select_persona(&self, src_ip: IpAddr, epoch_bucket: u8) -> PhantomPersona {
        let [p0, p1, p2, p3, p4, p5, p6, p7, p8] = PrefixKey::of(src_ip).as_bytes();
        let msg = [p0, p1, p2, p3, p4, p5, p6, p7, p8, epoch_bucket & 0x1f];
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

    /// Compute the 32-bit stateless SipHash-2-4 SYN-cookie ISN:
    /// `[31..27]: epoch_bucket (5b) | [26..24]: persona_id (3b) | [23..0]: SipHash MAC24`.
    #[must_use]
    pub(super) fn compute_isn(
        &self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        epoch_bucket: u8,
        persona_id: u8,
    ) -> u32 {
        let mut buf = [0u8; 40];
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
        if let Some(slot) = buf.get_mut(38) {
            *slot = epoch_bucket & 0x1f;
        }
        if let Some(slot) = buf.get_mut(39) {
            *slot = persona_id & 0x07;
        }
        let mac24 = (siphash24(self.cookie_key, &buf) as u32) & 0x00ff_ffff;
        (u32::from(epoch_bucket & 0x1f) << 27) | (u32::from(persona_id & 0x07) << 24) | mac24
    }

    /// Constant-time verification of an incoming ACK against the stateless SYN-cookie.
    /// Accepts the current or immediately preceding 60-second epoch (rejecting replays > 120 s).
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
        if tcp_ack == 0 {
            return None;
        }
        let seq_cand = tcp_ack.wrapping_sub(1);
        let epoch_b = ((seq_cand >> 27) & 0x1f) as u8;
        let persona_id = ((seq_cand >> 24) & 0x07) as usize;
        let persona = PHANTOM_PERSONAS.get(persona_id).copied()?;
        let cur_epoch = ((ts_ns / EPOCH_NS) & 0x1f) as u8;
        let prev_epoch = cur_epoch.wrapping_sub(1) & 0x1f;
        if epoch_b != cur_epoch && epoch_b != prev_epoch {
            return None;
        }
        let expected = self.compute_isn(src_ip, dst_ip, src_port, dst_port, epoch_b, persona.id);
        ct_eq_u32(seq_cand, expected).then_some(persona)
    }

    /// Enforce global + per-peer Wi-Fi radio-tail TX energy budget and finite-challenge backoff.
    pub(super) fn try_consume_tx_budget(
        &mut self,
        ts_ns: u64,
        peer_win_start: &mut u64,
        peer_win_count: &mut u8,
        peer_last_tx: &mut u64,
        verified_zwp: bool,
    ) -> bool {
        let cap = self.rate_cap();
        if self.global_last_ns == 0 {
            self.global_last_ns = ts_ns;
            self.global_tokens = cap;
        } else if ts_ns > self.global_last_ns {
            let dt_s = (ts_ns - self.global_last_ns) as f64 / SECOND as f64;
            self.global_tokens = (self.global_tokens + dt_s * cap).min(cap);
            self.global_last_ns = ts_ns;
        }
        if self.global_tokens < 1.0 {
            return false;
        }

        match self.power {
            PowerProfile::Battery if !verified_zwp => {
                // Radio-Coalesced Finite-Challenge Backoff:
                // Emit at most 1 fresh Wi-Fi radio wakeup per peer per 10 minutes
                // (plus at most 1 coalesced packet if arriving within the same 200ms radio tail).
                if *peer_win_start == 0 || ts_ns.saturating_sub(*peer_win_start) >= BATTERY_BACKOFF_NS {
                    *peer_win_start = ts_ns;
                    *peer_win_count = 0;
                }
                if *peer_win_count >= K_CHALLENGE_BATTERY_COALESCED {
                    return false;
                }
                if *peer_win_count >= 1 && ts_ns.saturating_sub(self.last_tx_ns) > WIFI_COALESCE_WINDOW_NS {
                    // Would wake a second Wi-Fi radio tail for the same unverified peer -> drop silently!
                    return false;
                }
                *peer_win_count = peer_win_count.saturating_add(1);
            }
            PowerProfile::AcPower if !verified_zwp => {
                // AC mode: allow smooth per-peer pacing (250ms) so MTD rotations stay responsive
                if *peer_last_tx > 0 && ts_ns.saturating_sub(*peer_last_tx) < 250_000_000 {
                    return false;
                }
            }
            _ => {
                // Verified L3 ZWP micro-tarpit: allow bounded hold replies
                if *peer_last_tx > 0 && ts_ns.saturating_sub(*peer_last_tx) < 20_000_000 {
                    return false;
                }
            }
        }

        self.global_tokens -= 1.0;
        *peer_last_tx = ts_ns;
        self.last_tx_ns = ts_ns;
        true
    }

    /// Build a strictly anti-amplifying (`wire_len <= req_wire_len`) stateless Mirage SYN-ACK.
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
        if req_wire_len < 54 {
            return None;
        }
        let epoch_b = ((ts_ns / EPOCH_NS) & 0x1f) as u8;
        let persona = self.select_persona(src_ip, epoch_b);
        let isn = self.compute_isn(src_ip, dst_ip, src_port, dst_port, epoch_b, persona.id);
        let wire_len = req_wire_len.min(60);
        Some(MirageReply {
            isn,
            window: 16, // Small window -> transitions to win=0 ZWP tarpit upon verified ACK
            wire_len,
            persona,
        })
    }
}
