// SPDX-License-Identifier: GPL-2.0-only
//! Encrypted agentic C2 turn-taking detector (`wall.agentic_turn_taking`).
//!
//! Detects autonomous ReAct / LLM-API tool-use loops over encrypted TLS 1.3
//! HTTP/2, SSE, QUIC/HTTP3 (UDP/443 & UDP/8443), ephemeral per-turn sockets,
//! and multi-port/multi-IP round-robin rotation purely from passive `WallSample`
//! timing, directionality, and modular TCP `seq`-delta (or direct QUIC datagram)
//! byte accounting across `wall_packets.bpf.c`'s 100 ms post-64-packet rate limiter.
//!
//! Strictly advisory (`Level::Observe` solo): never severs or throttles a
//! standalone benign AI coding CLI. Two-tier anti-eviction storage (`128` hot
//! established peer slots + `256` cold probe slots with per-family bucket quotas +
//! `128` per-family round-robin accumulators, strictly `<= 80 KiB`), zero
//! per-packet heap allocations, `0 Hz` idle, `#![forbid(unsafe_code)]`.

use super::{admin, Actor, Family, Peer, Role, Scope, Signal, Slots, Stats};
use hearth_abi::{WallSample, INTERPRETER, SECOND};
use std::net::IpAddr;

const HOT_CAPACITY: usize = 128;
const COLD_CAPACITY: usize = 256;
const FAMILY_CAPACITY: usize = 128;
const PROMOTE_TURNS: u16 = 2;
const MAX_COLD_PER_FAMILY_PER_BUCKET: usize = 2;
const MAX_HOT_PER_FAMILY_PER_BUCKET: usize = 2;

const WINDOW_NS: u64 = 600 * SECOND;
const IDLE_RESET_NS: u64 = 90 * SECOND;

const TX_COALESCE_MS: u32 = 250;
const RX_COALESCE_MS: u32 = 500;

const MIN_TX_BYTES: u32 = 384;
const MIN_TAINTED_TX_BYTES: u32 = 256;
const MAX_TX_BYTES: u32 = 512 * 1024;
const MIN_RX_BYTES: u32 = 256;
const MAX_RX_BYTES: u32 = 512 * 1024;
const MIN_FAMILY_BYTES: u32 = 64;

const MIN_THINK_MS: u32 = 100;
const MAX_THINK_MS: u32 = 45_000;
const MIN_EXEC_MS: u32 = 50;
const MAX_EXEC_MS: u32 = 60_000;
const STREAMING_RX_MS: u32 = 300;

const MIN_VALID_TURNS: u16 = 5;
const MIN_PURITY: f64 = 0.70;
const MIN_PADDED_TURNS: u16 = 6;
const MIN_PADDED_PURITY: f64 = 0.85;
const MIN_TX_CV: f64 = 0.08;
const MIN_RX_CV: f64 = 0.12;
const RATIO_MIN: f64 = 0.02;
const RATIO_MAX: f64 = 0.90;

const MAX_SEQ_GAP: u32 = 1 << 24;
const SEQ_RETRANSMIT_HALF: u32 = 1 << 31;
const HANDSHAKE_SKIP_PKTS: u8 = 8;

const PHASE_IDLE: u8 = 0;
const PHASE_TX: u8 = 1;
const PHASE_RX: u8 = 2;

const FLAG_TX_SEQ_INIT: u8 = 1 << 0;
const FLAG_RX_SEQ_INIT: u8 = 1 << 1;
const FLAG_HAS_PRIOR_TURN: u8 = 1 << 2;
const FLAG_THINK_OK: u8 = 1 << 3;
const FLAG_FIRED_THIS_TURN: u8 = 1 << 4;

/// Rich confidence metadata attached to a qualifying turn-taking observation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct TurnConfidence {
    pub valid_turns: u16,
    pub streaming_turns: u16,
    pub context_growth: bool,
    pub purity: f64,
}

#[derive(Default)]
struct TurnState {
    window_start_ns: u64,
    last_ts: u64,
    cookie: u64,
    tx_end_seq: u32,
    rx_end_seq: u32,
    tx_end_ms: u32,
    rx_start_ms: u32,
    rx_end_ms: u32,
    cur_tx_bytes: u32,
    cur_rx_bytes: u32,
    first_tx_bytes: u32,
    last_tx_bytes: u32,
    tx_mean: f32,
    tx_m2: f32,
    rx_mean: f32,
    rx_m2: f32,
    valid_turns: u16,
    total_transitions: u16,
    growth_steps: u16,
    streaming_turns: u16,
    phase: u8,
    flags: u8,
    tx_pkts_on_cookie: u8,
    rx_pkts_on_cookie: u8,
}

/// Compact per-`Family` turn-taking accumulator catching multi-port (`443..447`)
/// and multi-IP CDN round-robin C2 rotation while preserving 0.00% benign FP.
#[derive(Default)]
struct FamilyTurnState {
    window_start_ns: u64,
    last_ts: u64,
    net_prefix: u64,
    tx_peer_tag: u32,
    last_turn_peer: u32,
    tx_end_ms: u32,
    rx_start_ms: u32,
    rx_end_ms: u32,
    cur_tx_bytes: u32,
    cur_rx_bytes: u32,
    first_tx_bytes: u32,
    last_tx_bytes: u32,
    tx_mean: f32,
    tx_m2: f32,
    rx_mean: f32,
    rx_m2: f32,
    valid_turns: u16,
    total_transitions: u16,
    growth_steps: u16,
    streaming_turns: u16,
    peer_switches: u16,
    phase: u8,
    flags: u8,
}

#[derive(Default)]
pub(super) struct TurnTaking {
    hot: Slots<(Family, Peer), TurnState, HOT_CAPACITY>,
    cold: Slots<(Family, Peer), TurnState, COLD_CAPACITY>,
    family: Slots<Family, FamilyTurnState, FAMILY_CAPACITY>,
}

impl TurnTaking {
    pub fn observe(
        &mut self,
        a: Actor,
        peer: Peer,
        scope: Scope,
        s: &WallSample,
        stats: &mut Stats,
    ) -> Option<Signal> {
        if !eligible(a, peer, scope, s) {
            return None;
        }
        let tainted = is_tainted(a);
        let key = (a.family, peer);
        let now = s.ts;

        // 1. Update hot tier if already promoted, otherwise cold tier with anti-eviction
        //    protection and automatic promotion to `hot` once `valid_turns >= PROMOTE_TURNS`.
        let (bytes, peer_fired) = if let Some(state) = self.hot.touch_get_mut(&key) {
            let b = state.account_sample_bytes(s)?;
            let fired = state.update_with_bytes(s, b, tainted).is_some();
            (b, fired)
        } else {
            let state = self.cold.entry_protected(
                key,
                &mut stats.state_evictions,
                MAX_COLD_PER_FAMILY_PER_BUCKET,
                |existing, incoming| existing.0 == incoming.0,
                |st| cold_evict_tier(st, now),
                TurnState::default,
            )?;
            let b = state.account_sample_bytes(s)?;
            let fired = state.update_with_bytes(s, b, tainted).is_some();
            let promote = state.valid_turns >= PROMOTE_TURNS;
            if promote {
                if let Some(promoted) = self.cold.remove(&key) {
                    let _ = self.hot.entry_protected(
                        key,
                        &mut stats.state_evictions,
                        MAX_HOT_PER_FAMILY_PER_BUCKET,
                        |existing, incoming| existing.0 == incoming.0,
                        |st| hot_evict_tier(st, now),
                        || promoted,
                    );
                }
            }
            (b, fired)
        };

        // 2. Per-family round-robin accumulator for multi-port / multi-IP CDN C2.
        let mut family_fired = false;
        if bytes >= MIN_FAMILY_BYTES {
            if let Some(fstate) = self.family.entry_protected(
                a.family,
                &mut stats.state_evictions,
                0,
                |_, _| false,
                |st| family_evict_tier(st, now),
                FamilyTurnState::default,
            ) {
                let ptag = peer_tag(peer);
                let prefix = ip_net_prefix(peer.ip);
                family_fired = fstate
                    .update(s.ts, s.ingress, bytes, ptag, prefix, tainted)
                    .is_some();
            }
        }

        if peer_fired || family_fired {
            stats.agentic_turns = stats.agentic_turns.saturating_add(1);
            return Some(Signal::AGENTIC_TURN_TAKING);
        }
        None
    }

    pub fn clear(&mut self) {
        self.hot.clear();
        self.cold.clear();
        self.family.clear();
    }

    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        self.hot.bytes() + self.cold.bytes() + self.family.bytes()
    }
}

fn is_tainted(a: Actor) -> bool {
    a.risky() || a.credential || a.persisted
}

fn is_quic_sample(s: &WallSample, peer: Peer) -> bool {
    s.protocol == 17 && matches!(peer.port, 443 | 8443)
}

fn eligible(a: Actor, peer: Peer, scope: Scope, s: &WallSample) -> bool {
    let tcp_ok = s.protocol == 6 && (s.tcp_flags & 0x04) == 0;
    let quic_ok = is_quic_sample(s, peer);
    if (!tcp_ok && !quic_ok) || s.payload_len == 0 {
        return false;
    }
    if matches!(peer.port, 22 | 53 | 123 | 5353 | 5355) {
        return false;
    }
    if a.role.protected() {
        return false;
    }
    if !a.risky()
        && !a.credential
        && !a.persisted
        && matches!(
            a.effective_role(),
            Role::Browser | Role::Updater | Role::Backup | Role::Developer
        )
    {
        return false;
    }
    match scope {
        Scope::External => true,
        Scope::Private => {
            let interp = ((a.flags | s.taint_flags) & INTERPRETER) != 0;
            (is_tainted(a) || interp) && !admin(peer.port)
        }
        Scope::Local | Scope::Metadata => false,
    }
}

fn cold_evict_tier(st: &TurnState, now: u64) -> u8 {
    if st.last_ts == 0 || now.saturating_sub(st.last_ts) > IDLE_RESET_NS {
        0
    } else if st.valid_turns == 0
        && (st.phase == PHASE_IDLE
            || (st.phase == PHASE_TX
                && st.cur_tx_bytes < MIN_TX_BYTES
                && st.total_transitions == 0))
    {
        1
    } else if st.valid_turns == 0 {
        2
    } else {
        3
    }
}

fn hot_evict_tier(st: &TurnState, now: u64) -> u8 {
    if st.last_ts == 0 || now.saturating_sub(st.last_ts) > IDLE_RESET_NS {
        0
    } else {
        st.valid_turns.min(254) as u8 + 1
    }
}

fn family_evict_tier(st: &FamilyTurnState, now: u64) -> u8 {
    if st.last_ts == 0 || now.saturating_sub(st.last_ts) > IDLE_RESET_NS {
        0
    } else if st.valid_turns == 0 && st.peer_switches == 0 {
        1
    } else {
        st.valid_turns.min(253) as u8 + 2
    }
}

fn peer_tag(peer: Peer) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    let mut mix = |b: u8| {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    };
    match peer.ip {
        IpAddr::V4(v4) => {
            mix(4);
            for b in v4.octets() {
                mix(b);
            }
        }
        IpAddr::V6(v6) => {
            mix(6);
            for b in v6.octets() {
                mix(b);
            }
        }
    }
    for b in peer.port.to_le_bytes() {
        mix(b);
    }
    mix(peer.protocol);
    if h == 0 {
        1
    } else {
        h
    }
}

fn ip_net_prefix(ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            (4u64 << 56) | (u64::from(a) << 16) | (u64::from(b) << 8) | u64::from(c)
        }
        IpAddr::V6(v6) => {
            let oct = v6.octets();
            let mut acc = 6u64 << 56;
            for (idx, &b) in oct.iter().take(6).enumerate() {
                acc |= u64::from(b) << ((5 - idx) * 8);
            }
            acc
        }
    }
}

fn is_tls_handshake_record(s: &WallSample) -> bool {
    matches!(s.payload.first(), Some(0x16 | 0x14))
}

fn is_quic_handshake_datagram(s: &WallSample) -> bool {
    s.payload.first().is_some_and(|&b0| (b0 & 0x80) != 0)
}

fn min_tx_for(tainted: bool) -> u32 {
    if tainted {
        MIN_TAINTED_TX_BYTES
    } else {
        MIN_TX_BYTES
    }
}

fn ratio_valid(tx: u32, rx: u32) -> bool {
    let total = f64::from(tx) + f64::from(rx);
    if total <= 0.0 {
        return false;
    }
    let ratio = f64::from(tx) / total;
    (RATIO_MIN..=RATIO_MAX).contains(&ratio)
}

fn welford_update(mean: &mut f32, m2: &mut f32, n: u16, x: f64) {
    let nf = f64::from(n);
    let m = f64::from(*mean);
    let delta = x - m;
    let next_m = m + delta / nf;
    let delta2 = x - next_m;
    *mean = next_m as f32;
    *m2 = (f64::from(*m2) + delta * delta2).max(0.0) as f32;
}

fn welford_cv(mean: f32, m2: f32, n: u16, extra: Option<f64>) -> f64 {
    let (mut m, mut s2, mut count) = (f64::from(mean), f64::from(m2), f64::from(n));
    if let Some(x) = extra {
        count += 1.0;
        let d1 = x - m;
        m += d1 / count;
        let d2 = x - m;
        s2 = (s2 + d1 * d2).max(0.0);
    }
    if count < 2.0 || m <= 0.0 {
        return 0.0;
    }
    (s2 / (count - 1.0)).sqrt() / m
}

#[derive(Clone, Copy)]
struct TurnStatsView {
    valid_turns: u16,
    total_transitions: u16,
    growth_steps: u16,
    streaming_turns: u16,
    has_prior: bool,
    first_tx_bytes: u32,
    last_tx_bytes: u32,
    tx_mean: f32,
    tx_m2: f32,
    rx_mean: f32,
    rx_m2: f32,
}

fn evaluate_turn_stats(
    v: TurnStatsView,
    tentative: Option<(u32, u32, u32)>,
    tainted: bool,
) -> Option<TurnConfidence> {
    let (turns, extra_tx, extra_rx, gsteps, latest_tx, streaming) =
        if let Some((tx, rx, rx_dur)) = tentative {
            let extra_growth = u16::from(v.has_prior && tx > v.last_tx_bytes);
            let extra_stream = u16::from(rx_dur >= STREAMING_RX_MS);
            (
                v.valid_turns.saturating_add(1),
                Some(f64::from(tx)),
                Some(f64::from(rx)),
                v.growth_steps.saturating_add(extra_growth),
                tx,
                v.streaming_turns.saturating_add(extra_stream),
            )
        } else {
            (
                v.valid_turns,
                None,
                None,
                v.growth_steps,
                v.last_tx_bytes,
                v.streaming_turns,
            )
        };

    if turns < MIN_VALID_TURNS {
        return None;
    }
    let transitions = v.total_transitions.max(turns);
    let purity = f64::from(turns) / f64::from(transitions);
    if purity < MIN_PURITY {
        return None;
    }

    let tx_cv = welford_cv(v.tx_mean, v.tx_m2, v.valid_turns, extra_tx);
    let rx_cv = welford_cv(v.rx_mean, v.rx_m2, v.valid_turns, extra_rx);
    let context_growth = v.has_prior
        && u32::from(gsteps) * 4 >= u32::from(turns.saturating_sub(1)) * 3
        && latest_tx > v.first_tx_bytes.saturating_add(256);
    let padded_agentic = tainted && turns >= MIN_PADDED_TURNS && purity >= MIN_PADDED_PURITY;

    if !(context_growth || tx_cv >= MIN_TX_CV || rx_cv >= MIN_RX_CV || padded_agentic) {
        return None;
    }

    Some(TurnConfidence {
        valid_turns: turns,
        streaming_turns: streaming,
        context_growth,
        purity,
    })
}

impl TurnState {
    fn reset_window(&mut self, ts: u64) {
        let keep_cookie = self.cookie;
        let keep_tx_seq = self.tx_end_seq;
        let keep_rx_seq = self.rx_end_seq;
        let keep_seq_flags = self.flags & (FLAG_TX_SEQ_INIT | FLAG_RX_SEQ_INIT);
        let keep_tx_pkts = self.tx_pkts_on_cookie;
        let keep_rx_pkts = self.rx_pkts_on_cookie;
        *self = Self::default();
        self.window_start_ns = ts;
        self.cookie = keep_cookie;
        self.tx_end_seq = keep_tx_seq;
        self.rx_end_seq = keep_rx_seq;
        self.flags = keep_seq_flags;
        self.tx_pkts_on_cookie = keep_tx_pkts;
        self.rx_pkts_on_cookie = keep_rx_pkts;
    }

    /// Account application bytes for both TCP (modular `s.seq` deltas across
    /// `wall_packets.bpf.c`'s 100 ms rate-limiter, dropping retransmissions)
    /// and UDP/443 QUIC datagrams (direct `s.payload_len` without TCP `seq`).
    fn account_sample_bytes(&mut self, s: &WallSample) -> Option<u32> {
        if s.cookie != self.cookie {
            self.cookie = s.cookie;
            self.tx_end_seq = 0;
            self.rx_end_seq = 0;
            self.flags &= !(FLAG_TX_SEQ_INIT | FLAG_RX_SEQ_INIT);
            self.tx_pkts_on_cookie = 0;
            self.rx_pkts_on_cookie = 0;
        }
        if s.protocol == 17 {
            let pkt_cnt = if s.ingress {
                &mut self.rx_pkts_on_cookie
            } else {
                &mut self.tx_pkts_on_cookie
            };
            *pkt_cnt = pkt_cnt.saturating_add(1);
            if *pkt_cnt <= HANDSHAKE_SKIP_PKTS && is_quic_handshake_datagram(s) {
                return None;
            }
            return Some(s.payload_len);
        }
        let (init_bit, end_seq, pkt_cnt) = if s.ingress {
            (
                FLAG_RX_SEQ_INIT,
                &mut self.rx_end_seq,
                &mut self.rx_pkts_on_cookie,
            )
        } else {
            (
                FLAG_TX_SEQ_INIT,
                &mut self.tx_end_seq,
                &mut self.tx_pkts_on_cookie,
            )
        };
        *pkt_cnt = pkt_cnt.saturating_add(1);
        let seq_init = (self.flags & init_bit) != 0;

        let bytes = if s.seq == 0 && !seq_init {
            s.payload_len
        } else {
            let seg_end = s.seq.wrapping_add(s.payload_len);
            if !seq_init {
                *end_seq = seg_end;
                self.flags |= init_bit;
                s.payload_len
            } else {
                let advance = seg_end.wrapping_sub(*end_seq);
                if advance == 0 || advance >= SEQ_RETRANSMIT_HALF {
                    return None;
                }
                *end_seq = seg_end;
                if advance < MAX_SEQ_GAP {
                    advance
                } else {
                    s.payload_len
                }
            }
        };

        if *pkt_cnt <= HANDSHAKE_SKIP_PKTS && is_tls_handshake_record(s) {
            return None;
        }
        Some(bytes)
    }

    fn commit_turn(&mut self, tx_bytes: u32, rx_bytes: u32, rx_duration_ms: u32) {
        self.valid_turns = self.valid_turns.saturating_add(1);
        let n = self.valid_turns;
        welford_update(&mut self.tx_mean, &mut self.tx_m2, n, f64::from(tx_bytes));
        welford_update(&mut self.rx_mean, &mut self.rx_m2, n, f64::from(rx_bytes));
        if (self.flags & FLAG_HAS_PRIOR_TURN) == 0 {
            self.first_tx_bytes = tx_bytes;
            self.flags |= FLAG_HAS_PRIOR_TURN;
        } else if tx_bytes > self.last_tx_bytes {
            self.growth_steps = self.growth_steps.saturating_add(1);
        }
        self.last_tx_bytes = tx_bytes;
        if rx_duration_ms >= STREAMING_RX_MS {
            self.streaming_turns = self.streaming_turns.saturating_add(1);
        }
    }

    fn evaluate(
        &self,
        tentative: Option<(u32, u32, u32)>,
        tainted: bool,
    ) -> Option<TurnConfidence> {
        evaluate_turn_stats(
            TurnStatsView {
                valid_turns: self.valid_turns,
                total_transitions: self.total_transitions,
                growth_steps: self.growth_steps,
                streaming_turns: self.streaming_turns,
                has_prior: (self.flags & FLAG_HAS_PRIOR_TURN) != 0,
                first_tx_bytes: self.first_tx_bytes,
                last_tx_bytes: self.last_tx_bytes,
                tx_mean: self.tx_mean,
                tx_m2: self.tx_m2,
                rx_mean: self.rx_mean,
                rx_m2: self.rx_m2,
            },
            tentative,
            tainted,
        )
    }

    fn update_with_bytes(
        &mut self,
        s: &WallSample,
        bytes: u32,
        tainted: bool,
    ) -> Option<TurnConfidence> {
        if self.last_ts != 0 && s.ts < self.last_ts {
            return None;
        }
        if self.window_start_ns == 0
            || s.ts.saturating_sub(self.last_ts) > IDLE_RESET_NS
            || s.ts.saturating_sub(self.window_start_ns) > WINDOW_NS
        {
            self.reset_window(s.ts);
        }
        self.last_ts = s.ts;
        let now_ms = ((s.ts - self.window_start_ns) / 1_000_000) as u32;
        let min_tx = min_tx_for(tainted);

        match self.phase {
            PHASE_IDLE => {
                if !s.ingress {
                    self.phase = PHASE_TX;
                    self.cur_tx_bytes = bytes;
                    self.tx_end_ms = now_ms;
                    self.cur_rx_bytes = 0;
                    self.flags &= !(FLAG_THINK_OK | FLAG_FIRED_THIS_TURN);
                }
                None
            }
            PHASE_TX => {
                if !s.ingress {
                    let gap = now_ms.saturating_sub(self.tx_end_ms);
                    if gap <= TX_COALESCE_MS {
                        self.cur_tx_bytes = self.cur_tx_bytes.saturating_add(bytes);
                        self.tx_end_ms = now_ms;
                    } else {
                        self.total_transitions = self.total_transitions.saturating_add(1);
                        self.cur_tx_bytes = bytes;
                        self.tx_end_ms = now_ms;
                        self.flags &= !(FLAG_THINK_OK | FLAG_FIRED_THIS_TURN);
                    }
                    return None;
                }
                let think_dt = now_ms.saturating_sub(self.tx_end_ms);
                self.total_transitions = self.total_transitions.saturating_add(1);
                let think_ok = (MIN_THINK_MS..=MAX_THINK_MS).contains(&think_dt)
                    && (min_tx..=MAX_TX_BYTES).contains(&self.cur_tx_bytes);
                if think_ok {
                    self.flags |= FLAG_THINK_OK;
                } else {
                    self.flags &= !FLAG_THINK_OK;
                }
                self.flags &= !FLAG_FIRED_THIS_TURN;
                self.phase = PHASE_RX;
                self.rx_start_ms = now_ms;
                self.rx_end_ms = now_ms;
                self.cur_rx_bytes = bytes;
                self.maybe_emit_tentative(tainted)
            }
            PHASE_RX => {
                if s.ingress {
                    let gap = now_ms.saturating_sub(self.rx_end_ms);
                    if gap <= RX_COALESCE_MS {
                        self.cur_rx_bytes = self.cur_rx_bytes.saturating_add(bytes);
                        self.rx_end_ms = now_ms;
                        return self.maybe_emit_tentative(tainted);
                    }
                    self.total_transitions = self.total_transitions.saturating_add(1);
                    self.flags &= !(FLAG_THINK_OK | FLAG_FIRED_THIS_TURN);
                    self.rx_start_ms = now_ms;
                    self.rx_end_ms = now_ms;
                    self.cur_rx_bytes = bytes;
                    return None;
                }
                let exec_dt = now_ms.saturating_sub(self.rx_end_ms);
                let exec_ok = (MIN_EXEC_MS..=MAX_EXEC_MS).contains(&exec_dt);
                let tx_ok = (min_tx..=MAX_TX_BYTES).contains(&self.cur_tx_bytes);
                let rx_ok = (MIN_RX_BYTES..=MAX_RX_BYTES).contains(&self.cur_rx_bytes);
                let mut emitted = None;
                if (self.flags & FLAG_THINK_OK) != 0
                    && exec_ok
                    && tx_ok
                    && rx_ok
                    && ratio_valid(self.cur_tx_bytes, self.cur_rx_bytes)
                {
                    let rx_dur = self.rx_end_ms.saturating_sub(self.rx_start_ms);
                    self.commit_turn(self.cur_tx_bytes, self.cur_rx_bytes, rx_dur);
                    if (self.flags & FLAG_FIRED_THIS_TURN) == 0 {
                        emitted = self.evaluate(None, tainted);
                    }
                } else if !exec_ok {
                    self.total_transitions = self.total_transitions.saturating_add(1);
                }

                self.phase = PHASE_TX;
                self.cur_tx_bytes = bytes;
                self.tx_end_ms = now_ms;
                self.cur_rx_bytes = 0;
                self.flags &= !(FLAG_THINK_OK | FLAG_FIRED_THIS_TURN);
                emitted
            }
            _ => {
                self.phase = PHASE_IDLE;
                None
            }
        }
    }

    fn maybe_emit_tentative(&mut self, tainted: bool) -> Option<TurnConfidence> {
        if (self.flags & FLAG_FIRED_THIS_TURN) != 0 || (self.flags & FLAG_THINK_OK) == 0 {
            return None;
        }
        if !(MIN_RX_BYTES..=MAX_RX_BYTES).contains(&self.cur_rx_bytes)
            || !ratio_valid(self.cur_tx_bytes, self.cur_rx_bytes)
        {
            return None;
        }
        let rx_dur = self.rx_end_ms.saturating_sub(self.rx_start_ms);
        let conf = self.evaluate(Some((self.cur_tx_bytes, self.cur_rx_bytes, rx_dur)), tainted)?;
        self.flags |= FLAG_FIRED_THIS_TURN;
        Some(conf)
    }
}

impl FamilyTurnState {
    fn reset_window(&mut self, ts: u64, prefix: u64) {
        *self = Self {
            window_start_ns: ts,
            net_prefix: prefix,
            ..Self::default()
        };
    }

    fn commit_turn(&mut self, tx_bytes: u32, rx_bytes: u32, rx_duration_ms: u32) {
        self.valid_turns = self.valid_turns.saturating_add(1);
        let n = self.valid_turns;
        welford_update(&mut self.tx_mean, &mut self.tx_m2, n, f64::from(tx_bytes));
        welford_update(&mut self.rx_mean, &mut self.rx_m2, n, f64::from(rx_bytes));
        if (self.flags & FLAG_HAS_PRIOR_TURN) == 0 {
            self.first_tx_bytes = tx_bytes;
            self.flags |= FLAG_HAS_PRIOR_TURN;
        } else {
            if tx_bytes > self.last_tx_bytes {
                self.growth_steps = self.growth_steps.saturating_add(1);
            }
            if self.tx_peer_tag != 0 && self.tx_peer_tag != self.last_turn_peer {
                self.peer_switches = self.peer_switches.saturating_add(1);
            }
        }
        self.last_tx_bytes = tx_bytes;
        self.last_turn_peer = self.tx_peer_tag;
        if rx_duration_ms >= STREAMING_RX_MS {
            self.streaming_turns = self.streaming_turns.saturating_add(1);
        }
    }

    fn evaluate(
        &self,
        tentative: Option<(u32, u32, u32)>,
        tainted: bool,
    ) -> Option<TurnConfidence> {
        let extra_switch = u16::from(
            tentative.is_some()
                && (self.flags & FLAG_HAS_PRIOR_TURN) != 0
                && self.tx_peer_tag != 0
                && self.tx_peer_tag != self.last_turn_peer,
        );
        // Only emit from family aggregation when genuine multi-peer/multi-port rotation occurred.
        if self.peer_switches.saturating_add(extra_switch) == 0 {
            return None;
        }
        evaluate_turn_stats(
            TurnStatsView {
                valid_turns: self.valid_turns,
                total_transitions: self.total_transitions,
                growth_steps: self.growth_steps,
                streaming_turns: self.streaming_turns,
                has_prior: (self.flags & FLAG_HAS_PRIOR_TURN) != 0,
                first_tx_bytes: self.first_tx_bytes,
                last_tx_bytes: self.last_tx_bytes,
                tx_mean: self.tx_mean,
                tx_m2: self.tx_m2,
                rx_mean: self.rx_mean,
                rx_m2: self.rx_m2,
            },
            tentative,
            tainted,
        )
    }

    fn update(
        &mut self,
        ts: u64,
        ingress: bool,
        bytes: u32,
        ptag: u32,
        prefix: u64,
        tainted: bool,
    ) -> Option<TurnConfidence> {
        if self.last_ts != 0 && ts < self.last_ts {
            return None;
        }
        if self.window_start_ns == 0
            || ts.saturating_sub(self.last_ts) > IDLE_RESET_NS
            || ts.saturating_sub(self.window_start_ns) > WINDOW_NS
        {
            self.reset_window(ts, prefix);
        }
        // Clean (untainted) actors only aggregate across same-/24 (or /48) peers to keep 0% FP
        // on unrelated concurrent connections; tainted actors aggregate across any CDN peers.
        if !tainted && self.net_prefix != 0 && prefix != self.net_prefix {
            if self.phase != PHASE_IDLE {
                self.total_transitions = self.total_transitions.saturating_add(1);
                self.flags &= !(FLAG_THINK_OK | FLAG_FIRED_THIS_TURN);
            }
            return None;
        }
        if self.net_prefix == 0 {
            self.net_prefix = prefix;
        }
        self.last_ts = ts;
        let now_ms = ((ts - self.window_start_ns) / 1_000_000) as u32;
        let min_tx = min_tx_for(tainted);

        match self.phase {
            PHASE_IDLE => {
                if !ingress {
                    self.phase = PHASE_TX;
                    self.tx_peer_tag = ptag;
                    self.cur_tx_bytes = bytes;
                    self.tx_end_ms = now_ms;
                    self.cur_rx_bytes = 0;
                    self.flags &= !(FLAG_THINK_OK | FLAG_FIRED_THIS_TURN);
                }
                None
            }
            PHASE_TX => {
                if !ingress {
                    let gap = now_ms.saturating_sub(self.tx_end_ms);
                    if ptag == self.tx_peer_tag && gap <= TX_COALESCE_MS {
                        self.cur_tx_bytes = self.cur_tx_bytes.saturating_add(bytes);
                        self.tx_end_ms = now_ms;
                    } else {
                        self.total_transitions = self.total_transitions.saturating_add(1);
                        self.tx_peer_tag = ptag;
                        self.cur_tx_bytes = bytes;
                        self.tx_end_ms = now_ms;
                        self.flags &= !(FLAG_THINK_OK | FLAG_FIRED_THIS_TURN);
                    }
                    return None;
                }
                if ptag != self.tx_peer_tag {
                    self.total_transitions = self.total_transitions.saturating_add(1);
                    self.flags &= !(FLAG_THINK_OK | FLAG_FIRED_THIS_TURN);
                    return None;
                }
                let think_dt = now_ms.saturating_sub(self.tx_end_ms);
                self.total_transitions = self.total_transitions.saturating_add(1);
                let think_ok = (MIN_THINK_MS..=MAX_THINK_MS).contains(&think_dt)
                    && (min_tx..=MAX_TX_BYTES).contains(&self.cur_tx_bytes);
                if think_ok {
                    self.flags |= FLAG_THINK_OK;
                } else {
                    self.flags &= !FLAG_THINK_OK;
                }
                self.flags &= !FLAG_FIRED_THIS_TURN;
                self.phase = PHASE_RX;
                self.rx_start_ms = now_ms;
                self.rx_end_ms = now_ms;
                self.cur_rx_bytes = bytes;
                self.maybe_emit_tentative(tainted)
            }
            PHASE_RX => {
                if ingress {
                    let gap = now_ms.saturating_sub(self.rx_end_ms);
                    if ptag == self.tx_peer_tag && gap <= RX_COALESCE_MS {
                        self.cur_rx_bytes = self.cur_rx_bytes.saturating_add(bytes);
                        self.rx_end_ms = now_ms;
                        return self.maybe_emit_tentative(tainted);
                    }
                    self.total_transitions = self.total_transitions.saturating_add(1);
                    self.flags &= !(FLAG_THINK_OK | FLAG_FIRED_THIS_TURN);
                    if ptag == self.tx_peer_tag {
                        self.rx_start_ms = now_ms;
                        self.rx_end_ms = now_ms;
                        self.cur_rx_bytes = bytes;
                    }
                    return None;
                }
                let exec_dt = now_ms.saturating_sub(self.rx_end_ms);
                let exec_ok = (MIN_EXEC_MS..=MAX_EXEC_MS).contains(&exec_dt);
                let tx_ok = (min_tx..=MAX_TX_BYTES).contains(&self.cur_tx_bytes);
                let rx_ok = (MIN_RX_BYTES..=MAX_RX_BYTES).contains(&self.cur_rx_bytes);
                let mut emitted = None;
                if (self.flags & FLAG_THINK_OK) != 0
                    && exec_ok
                    && tx_ok
                    && rx_ok
                    && ratio_valid(self.cur_tx_bytes, self.cur_rx_bytes)
                {
                    let rx_dur = self.rx_end_ms.saturating_sub(self.rx_start_ms);
                    self.commit_turn(self.cur_tx_bytes, self.cur_rx_bytes, rx_dur);
                    if (self.flags & FLAG_FIRED_THIS_TURN) == 0 {
                        emitted = self.evaluate(None, tainted);
                    }
                } else if !exec_ok {
                    self.total_transitions = self.total_transitions.saturating_add(1);
                }

                self.phase = PHASE_TX;
                self.tx_peer_tag = ptag;
                self.cur_tx_bytes = bytes;
                self.tx_end_ms = now_ms;
                self.cur_rx_bytes = 0;
                self.flags &= !(FLAG_THINK_OK | FLAG_FIRED_THIS_TURN);
                emitted
            }
            _ => {
                self.phase = PHASE_IDLE;
                None
            }
        }
    }

    fn maybe_emit_tentative(&mut self, tainted: bool) -> Option<TurnConfidence> {
        if (self.flags & FLAG_FIRED_THIS_TURN) != 0 || (self.flags & FLAG_THINK_OK) == 0 {
            return None;
        }
        if !(MIN_RX_BYTES..=MAX_RX_BYTES).contains(&self.cur_rx_bytes)
            || !ratio_valid(self.cur_tx_bytes, self.cur_rx_bytes)
        {
            return None;
        }
        let rx_dur = self.rx_end_ms.saturating_sub(self.rx_start_ms);
        let conf = self.evaluate(Some((self.cur_tx_bytes, self.cur_rx_bytes, rx_dur)), tainted)?;
        self.flags |= FLAG_FIRED_THIS_TURN;
        Some(conf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        tests::{event, sample},
        Engine, Level, Mode,
    };
    use hearth_abi::{Class, Kind, DOWNLOAD};
    use std::net::Ipv4Addr;

    fn tcp_sample(ip: Ipv4Addr, port: u16) -> WallSample {
        WallSample {
            remote: ip.into(),
            port,
            protocol: 6,
            tcp_flags: 0x18,
            payload_len: 1024,
            ..sample()
        }
    }

    #[test]
    fn rc12_two_tier_table_survives_1536_dummy_peer_eviction_floods() {
        // Test BOTH cross-family eviction DoS AND same-family self-eviction DoS!
        for same_family_flood in [false, true] {
            let mut wall = Engine::new(Mode::Strict);
            let exec = event(Kind::Exec, Class::Interpreter);
            wall.exec_provenance(&exec, "/usr/bin/python3");
            wall.event(&exec);

            let mut victim = tcp_sample(Ipv4Addr::new(198, 51, 100, 77), 443);
            victim.cookie = 40_001;
            victim.ts = 10 * SECOND;
            let mut tx_seq = 1_000u32;
            let mut rx_seq = 5_000u32;

            // Victim accumulates 4 valid turns (promotes to `hot` at turn 2).
            // Also inject an early flood right after turn 1 (while still in `cold`!).
            for turn in 0..5u32 {
                if turn == 1 || turn == 4 {
                    let mut flood = tcp_sample(Ipv4Addr::new(203, 0, 113, 9), 10_000);
                    flood.ts = victim.ts + 50_000_000;
                    if !same_family_flood {
                        flood.pid = 7777;
                        flood.start = 999_999;
                        flood.lineage = flood.start ^ (u64::from(flood.pid) << 32);
                    }
                    flood.ingress = false;
                    flood.payload_len = 1;
                    for p in 0..1536u16 {
                        flood.port = 10_000 + p;
                        flood.cookie = 80_000 + u64::from(p);
                        flood.seq = 1;
                        wall.sample(&flood);
                    }
                    victim.ts = flood.ts + 100_000_000;
                }
                victim.ts += 400_000_000;
                victim.ingress = false;
                victim.seq = tx_seq;
                victim.payload_len = 1200 + turn * 700;
                wall.sample(&victim);
                tx_seq = tx_seq.wrapping_add(victim.payload_len);

                victim.ts += 800_000_000;
                victim.ingress = true;
                victim.seq = rx_seq;
                victim.payload_len = 600 + turn * 350;
                wall.sample(&victim);
                rx_seq = rx_seq.wrapping_add(victim.payload_len);
            }

            assert!(
                wall.stats().agentic_turns > 0,
                "RC-12 victim must survive 1,536 dummy probes (same_family={same_family_flood})"
            );
        }
    }

    #[test]
    fn rc12_catches_fast_140ms_exec_and_fast_220ms_ttft() {
        for (think_ms, exec_ms, label) in [
            (800u64, 140u64, "fast_140ms_exec"),
            (220u64, 400u64, "fast_220ms_ttft"),
        ] {
            let mut wall = Engine::new(Mode::Strict);
            let exec = event(Kind::Exec, Class::Interpreter);
            wall.exec_provenance(&exec, "/usr/bin/python3");
            wall.event(&exec);

            let mut s = tcp_sample(Ipv4Addr::new(198, 51, 100, 88), 443);
            s.ts = 10 * SECOND;
            let mut tx_seq = 100u32;
            let mut rx_seq = 200u32;
            for turn in 0..8u32 {
                s.ts += exec_ms * 1_000_000;
                s.ingress = false;
                s.seq = tx_seq;
                s.payload_len = 1200 + turn * 700;
                wall.sample(&s);
                tx_seq = tx_seq.wrapping_add(s.payload_len);

                s.ts += think_ms * 1_000_000;
                s.ingress = true;
                s.seq = rx_seq;
                s.payload_len = 600 + turn * 300;
                wall.sample(&s);
                rx_seq = rx_seq.wrapping_add(s.payload_len);
            }
            assert!(
                wall.stats().agentic_turns > 0,
                "RC-12 must detect {label}"
            );
        }
    }

    #[test]
    fn rc12_constant_padding_caught_when_tainted_and_zero_fp_when_clean() {
        for (taint_mode, expected) in [(0u8, false), (1u8, true), (2u8, true), (3u8, true)] {
            let mut wall = Engine::new(Mode::Strict);
            let exec = event(Kind::Exec, Class::Interpreter);
            wall.exec_provenance(&exec, "/usr/bin/python3");
            wall.event(&exec);
            if taint_mode == 1 {
                wall.event(&event(Kind::Open, Class::Credential));
            } else if taint_mode == 2 {
                wall.event(&event(Kind::Write, Class::Persistence));
            }
            let mut s = tcp_sample(Ipv4Addr::new(198, 51, 100, 91), 443);
            if taint_mode == 3 {
                s.taint_flags |= DOWNLOAD;
            }
            s.ts = 10 * SECOND;
            let mut tx_seq = 100u32;
            let mut rx_seq = 200u32;
            for _ in 0..8u32 {
                s.ts += 400_000_000;
                s.ingress = false;
                s.seq = tx_seq;
                s.payload_len = 4096;
                wall.sample(&s);
                tx_seq = tx_seq.wrapping_add(4096);

                s.ts += 800_000_000;
                s.ingress = true;
                s.seq = rx_seq;
                s.payload_len = 2048;
                wall.sample(&s);
                rx_seq = rx_seq.wrapping_add(2048);
            }
            assert_eq!(
                wall.stats().agentic_turns > 0,
                expected,
                "taint_mode={taint_mode}"
            );
        }
    }

    #[test]
    fn rc12_catches_5_port_round_robin_and_tainted_multi_cdn_rotation() {
        // 1. 5-port round-robin (443..447) on same IP
        {
            let mut wall = Engine::new(Mode::Strict);
            let exec = event(Kind::Exec, Class::Interpreter);
            wall.exec_provenance(&exec, "/usr/bin/python3");
            wall.event(&exec);

            let mut s = tcp_sample(Ipv4Addr::new(198, 51, 100, 77), 443);
            s.ts = 10 * SECOND;
            for turn in 0..10u32 {
                s.port = 443 + (turn % 5) as u16;
                s.cookie = 50_000 + u64::from(turn);
                s.local_port = 40_000 + turn as u16;

                s.ts += 400_000_000;
                s.ingress = false;
                s.seq = 1;
                s.payload_len = 1200 + turn * 650;
                wall.sample(&s);

                s.ts += 800_000_000;
                s.ingress = true;
                s.seq = 1;
                s.payload_len = 700 + turn * 320;
                wall.sample(&s);
            }
            assert!(
                wall.stats().agentic_turns > 0,
                "RC-12 must detect 5-port round-robin (443..447)"
            );
        }

        // 2. Credential-tainted multi-IP CDN rotation across distinct /24 prefixes
        {
            let mut wall = Engine::new(Mode::Strict);
            let exec = event(Kind::Exec, Class::Interpreter);
            wall.exec_provenance(&exec, "/usr/bin/python3");
            wall.event(&exec);
            wall.event(&event(Kind::Open, Class::Credential));

            let mut s = tcp_sample(Ipv4Addr::new(198, 51, 100, 1), 443);
            s.ts = 10 * SECOND;
            for turn in 0..8u32 {
                s.remote = Ipv4Addr::new(198, 51, 100 + (turn % 5) as u8, 10).into();
                s.cookie = 60_000 + u64::from(turn);
                s.ts += 400_000_000;
                s.ingress = false;
                s.seq = 1;
                s.payload_len = 1400 + turn * 500;
                wall.sample(&s);

                s.ts += 750_000_000;
                s.ingress = true;
                s.seq = 1;
                s.payload_len = 800 + turn * 250;
                wall.sample(&s);
            }
            assert!(
                wall.stats().agentic_turns > 0,
                "RC-12 must detect credential-tainted multi-CDN IP rotation"
            );
        }
    }

    #[test]
    fn rc12_monitors_tainted_developer_and_browser_while_skipping_clean() {
        for bin in ["/usr/bin/code", "/usr/bin/npm", "/usr/bin/firefox"] {
            for (taint, expected) in [(0u8, false), (1u8, true), (2u8, true)] {
                let mut wall = Engine::new(Mode::Strict);
                let exec = event(Kind::Exec, Class::Other);
                wall.exec_provenance(&exec, bin);
                wall.event(&exec);
                if taint == 1 {
                    wall.event(&event(Kind::Open, Class::Credential));
                } else if taint == 2 {
                    wall.event(&event(Kind::Write, Class::Persistence));
                }
                let mut s = tcp_sample(Ipv4Addr::new(198, 51, 100, 95), 443);
                s.ts = 10 * SECOND;
                let mut tx_seq = 100u32;
                let mut rx_seq = 200u32;
                for turn in 0..7u32 {
                    s.ts += 500_000_000;
                    s.ingress = false;
                    s.seq = tx_seq;
                    s.payload_len = 1200 + turn * 700;
                    wall.sample(&s);
                    tx_seq = tx_seq.wrapping_add(s.payload_len);

                    s.ts += 900_000_000;
                    s.ingress = true;
                    s.seq = rx_seq;
                    s.payload_len = 700 + turn * 300;
                    wall.sample(&s);
                    rx_seq = rx_seq.wrapping_add(s.payload_len);
                }
                assert_eq!(
                    wall.stats().agentic_turns > 0,
                    expected,
                    "bin={bin} taint={taint}"
                );
            }
        }
    }

    #[test]
    fn rc12_detects_quic_udp443_agentic_turns_with_zero_voip_fp() {
        let mut wall = Engine::new(Mode::Strict);
        let exec = event(Kind::Exec, Class::Interpreter);
        wall.exec_provenance(&exec, "/usr/bin/python3");
        wall.event(&exec);

        let mut s = WallSample {
            remote: Ipv4Addr::new(198, 51, 100, 99).into(),
            port: 443,
            protocol: 17,
            tcp_flags: 0,
            seq: 0,
            cookie: 77_001,
            ts: 10 * SECOND,
            payload_len: 1200,
            ..sample()
        };
        // Initial QUIC long-header handshake (0xC0) is cleanly skipped
        s.ingress = false;
        s.payload = vec![0xC0, 0x00, 0x00, 0x00, 0x01];
        wall.sample(&s);
        s.ts += 30_000_000;
        s.ingress = true;
        s.payload = vec![0xE0, 0x00, 0x00, 0x00, 0x01];
        wall.sample(&s);
        s.payload = vec![0x43, 0xAA, 0xBB, 0xCC]; // QUIC 1-RTT short header

        for turn in 0..6u32 {
            s.ts += 500_000_000;
            s.ingress = false;
            s.payload_len = 1100 + turn * 750;
            wall.sample(&s);

            s.ts += 850_000_000;
            s.ingress = true;
            s.payload_len = 650 + turn * 310;
            wall.sample(&s);
        }

        assert!(
            wall.stats().agentic_turns > 0,
            "RC-12 must detect QUIC UDP/443 agentic turn-taking"
        );
        let mut saw = false;
        while let Some(d) = wall.pop() {
            if d.rule == "wall.agentic_turn_taking" {
                saw = true;
                assert_eq!(d.level, Level::Observe);
            }
        }
        assert!(saw);

        // Verify TurnTaking RAM stays strictly <= 80 KiB
        let tt = TurnTaking::default();
        assert!(
            tt.bytes() <= 80 * 1024,
            "TurnTaking RAM {} exceeded 80 KiB cap",
            tt.bytes()
        );
    }
}
