// SPDX-License-Identifier: GPL-2.0-only
//! Encrypted agentic C2 turn-taking detector (`wall.agentic_turn_taking`).
//!
//! Detects autonomous ReAct / LLM-API tool-use loops over encrypted TLS 1.3
//! HTTP/2, SSE, or ephemeral per-turn sockets purely from passive `WallSample`
//! timing, directionality, and modular TCP `seq`-delta byte accounting across
//! `wall_packets.bpf.c`'s 100 ms post-64-packet rate limiter.
//!
//! Strictly advisory (`Level::Observe` solo): never severs or throttles a
//! standalone benign AI coding CLI. Fixed-capacity (`512` slots, `<= 80 KiB`),
//! zero per-packet heap allocations, `0 Hz` idle, `#![forbid(unsafe_code)]`.

use super::{Actor, Family, Peer, Role, Scope, Signal, Slots, Stats, admin};
use hearth_abi::{WallSample, INTERPRETER, SECOND};

const CAPACITY: usize = 512;
const WINDOW_NS: u64 = 600 * SECOND;
const IDLE_RESET_NS: u64 = 90 * SECOND;

const TX_COALESCE_MS: u32 = 250;
const RX_COALESCE_MS: u32 = 500;

const MIN_TX_BYTES: u32 = 384;
const MAX_TX_BYTES: u32 = 512 * 1024;
const MIN_RX_BYTES: u32 = 256;
const MAX_RX_BYTES: u32 = 512 * 1024;

const MIN_THINK_MS: u32 = 250;
const MAX_THINK_MS: u32 = 45_000;
const MIN_EXEC_MS: u32 = 150;
const MAX_EXEC_MS: u32 = 60_000;
const STREAMING_RX_MS: u32 = 300;

const MIN_VALID_TURNS: u16 = 5;
const MIN_PURITY: f64 = 0.70;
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

#[derive(Default)]
pub(super) struct TurnTaking {
    states: Slots<(Family, Peer), TurnState, CAPACITY>,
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
        let state = self
            .states
            .entry((a.family, peer), &mut stats.state_evictions, TurnState::default)?;
        if let Some(_conf) = state.update(s) {
            stats.agentic_turns = stats.agentic_turns.saturating_add(1);
            return Some(Signal::AGENTIC_TURN_TAKING);
        }
        None
    }

    pub fn clear(&mut self) {
        self.states.clear();
    }

    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        self.states.bytes()
    }
}

fn eligible(a: Actor, peer: Peer, scope: Scope, s: &WallSample) -> bool {
    if s.protocol != 6 || s.payload_len == 0 || (s.tcp_flags & 0x04) != 0 {
        return false;
    }
    if matches!(peer.port, 22 | 53 | 123 | 5353 | 5355) {
        return false;
    }
    if a.role.protected() {
        return false;
    }
    if !a.risky()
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
            (a.risky() || interp) && !admin(peer.port)
        }
        Scope::Local | Scope::Metadata => false,
    }
}

fn is_tls_handshake_record(s: &WallSample) -> bool {
    matches!(s.payload.first(), Some(0x16 | 0x14))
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

    /// Account TCP bytes using modular `s.seq` deltas across `wall_packets.bpf.c`'s
    /// 100 ms rate-limiter while dropping retransmissions (`prev_end_seq >= seg_end`).
    fn account_tcp_bytes(&mut self, s: &WallSample) -> Option<u32> {
        if s.cookie != self.cookie {
            self.cookie = s.cookie;
            self.tx_end_seq = 0;
            self.rx_end_seq = 0;
            self.flags &= !(FLAG_TX_SEQ_INIT | FLAG_RX_SEQ_INIT);
            self.tx_pkts_on_cookie = 0;
            self.rx_pkts_on_cookie = 0;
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
                    // Retransmission or stale out-of-order TCP segment: ignore.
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

        // Exclude initial TLS handshake / ChangeCipherSpec bursts on new cookies
        // after updating seq state so post-handshake application data stays exact.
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

    fn evaluate(&self, tentative: Option<(u32, u32, u32)>) -> Option<TurnConfidence> {
        let (turns, extra_tx, extra_rx, growth_steps, latest_tx, streaming) =
            if let Some((tx, rx, rx_dur)) = tentative {
                let extra_growth = u16::from(
                    (self.flags & FLAG_HAS_PRIOR_TURN) != 0 && tx > self.last_tx_bytes,
                );
                let extra_stream = u16::from(rx_dur >= STREAMING_RX_MS);
                (
                    self.valid_turns.saturating_add(1),
                    Some(f64::from(tx)),
                    Some(f64::from(rx)),
                    self.growth_steps.saturating_add(extra_growth),
                    tx,
                    self.streaming_turns.saturating_add(extra_stream),
                )
            } else {
                (
                    self.valid_turns,
                    None,
                    None,
                    self.growth_steps,
                    self.last_tx_bytes,
                    self.streaming_turns,
                )
            };

        if turns < MIN_VALID_TURNS {
            return None;
        }
        let transitions = self.total_transitions.max(turns);
        let purity = f64::from(turns) / f64::from(transitions);
        if purity < MIN_PURITY {
            return None;
        }

        let tx_cv = welford_cv(self.tx_mean, self.tx_m2, self.valid_turns, extra_tx);
        let rx_cv = welford_cv(self.rx_mean, self.rx_m2, self.valid_turns, extra_rx);
        let context_growth = (self.flags & FLAG_HAS_PRIOR_TURN) != 0
            && u32::from(growth_steps) * 4 >= u32::from(turns.saturating_sub(1)) * 3
            && latest_tx > self.first_tx_bytes.saturating_add(256);

        if !(context_growth || tx_cv >= MIN_TX_CV || rx_cv >= MIN_RX_CV) {
            return None;
        }

        Some(TurnConfidence {
            valid_turns: turns,
            streaming_turns: streaming,
            context_growth,
            purity,
        })
    }

    fn update(&mut self, s: &WallSample) -> Option<TurnConfidence> {
        if self.last_ts != 0 && s.ts < self.last_ts {
            return None;
        }
        let bytes = self.account_tcp_bytes(s)?;
        if self.window_start_ns == 0
            || s.ts.saturating_sub(self.last_ts) > IDLE_RESET_NS
            || s.ts.saturating_sub(self.window_start_ns) > WINDOW_NS
        {
            self.reset_window(s.ts);
        }
        self.last_ts = s.ts;
        let now_ms = ((s.ts - self.window_start_ns) / 1_000_000) as u32;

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
                        // Separate TX burst with no intervening RX response.
                        self.total_transitions = self.total_transitions.saturating_add(1);
                        self.cur_tx_bytes = bytes;
                        self.tx_end_ms = now_ms;
                        self.flags &= !(FLAG_THINK_OK | FLAG_FIRED_THIS_TURN);
                    }
                    return None;
                }
                // Transition TX -> RX (inference TTFT phase).
                let think_dt = now_ms.saturating_sub(self.tx_end_ms);
                self.total_transitions = self.total_transitions.saturating_add(1);
                let think_ok = (MIN_THINK_MS..=MAX_THINK_MS).contains(&think_dt)
                    && (MIN_TX_BYTES..=MAX_TX_BYTES).contains(&self.cur_tx_bytes);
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
                self.maybe_emit_tentative()
            }
            PHASE_RX => {
                if s.ingress {
                    let gap = now_ms.saturating_sub(self.rx_end_ms);
                    if gap <= RX_COALESCE_MS {
                        self.cur_rx_bytes = self.cur_rx_bytes.saturating_add(bytes);
                        self.rx_end_ms = now_ms;
                        return self.maybe_emit_tentative();
                    }
                    // Unidirectional delayed RX chunk without intervening TX.
                    self.total_transitions = self.total_transitions.saturating_add(1);
                    self.flags &= !(FLAG_THINK_OK | FLAG_FIRED_THIS_TURN);
                    self.rx_start_ms = now_ms;
                    self.rx_end_ms = now_ms;
                    self.cur_rx_bytes = bytes;
                    return None;
                }
                // Transition RX -> TX (local tool-execution phase).
                let exec_dt = now_ms.saturating_sub(self.rx_end_ms);
                let exec_ok = (MIN_EXEC_MS..=MAX_EXEC_MS).contains(&exec_dt);
                let tx_ok = (MIN_TX_BYTES..=MAX_TX_BYTES).contains(&self.cur_tx_bytes);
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
                        emitted = self.evaluate(None);
                    }
                } else if !exec_ok {
                    // Overlapping TX during RX (< 150 ms) breaks half-duplex discipline.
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

    fn maybe_emit_tentative(&mut self) -> Option<TurnConfidence> {
        if (self.flags & FLAG_FIRED_THIS_TURN) != 0 || (self.flags & FLAG_THINK_OK) == 0 {
            return None;
        }
        if !(MIN_RX_BYTES..=MAX_RX_BYTES).contains(&self.cur_rx_bytes)
            || !ratio_valid(self.cur_tx_bytes, self.cur_rx_bytes)
        {
            return None;
        }
        let rx_dur = self.rx_end_ms.saturating_sub(self.rx_start_ms);
        let conf = self.evaluate(Some((self.cur_tx_bytes, self.cur_rx_bytes, rx_dur)))?;
        self.flags |= FLAG_FIRED_THIS_TURN;
        Some(conf)
    }
}
