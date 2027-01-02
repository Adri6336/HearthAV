// SPDX-License-Identifier: GPL-2.0-only
//! `CTEG-2` Multi-Process AI-APT Swarm Correlation (`SessionCluster`).
//!
//! Tracks bounded high-salience tactic projections across sibling/child PIDs
//! sharing a keyed `(uid, cgroup_id, session_root_hash)` `session_key` inside
//! `64` hot + `64` cold fixed slots (`16` contribution slots per cluster, zero
//! unbounded `Vec` allocations).
//!
//! Anti-noise invariants (`DESIGN_CONTRACT.md` §3):
//! 1. Only high-salience tactics (`Credential | Persistence | DefenseEvasion |
//!    ExfilC2 | Impact`) with `e_eff >= 2.2` project into a cluster. Routine
//!    `Execution`/`Recon` from benign 12-child `cargo`/`pytest`/`git` swarms is
//!    completely ignored (`0.00%` FP).
//! 2. `cause_key > 0` is deduplicated globally across the entire cluster.
//! 3. Per-PID cumulative log-e contribution is strictly capped at
//!    `MAX_CLUSTER_CONTRIB_PER_PID = 2.0`.
//! 4. Cluster escalation fires only when `cluster_planes >= 2`,
//!    `cluster_distinct_salient_tactics >= 2`, `cluster_distinct_pids >= 2`, and
//!    `cluster_log_e >= mode_r3` (in `Adaptive`/`Strict`).

use super::efuse::{
    convex_mixture_log_e_from_log_p, is_forward_tactic_pair, Plane, Tactic, BETA_FWD, BETA_REV,
    PER_PLANE_LOG_CAP, PLANE_COUNT, R3_LOG_THRESH, TAU_SLOW_SECS,
};
use std::collections::BTreeMap;

/// Hot priority-protected `SessionCluster` tier capacity.
pub const MAX_CLUSTER_HOT: usize = 64;
/// Cold LRU `SessionCluster` tier capacity.
pub const MAX_CLUSTER_COLD: usize = 64;
/// Total `SessionCluster` capacity (`64` hot + `64` cold).
pub const MAX_CLUSTERS: usize = MAX_CLUSTER_HOT + MAX_CLUSTER_COLD;
/// Fixed per-cluster contribution ring capacity (zero unbounded `Vec`).
pub const CLUSTER_CONTRIB_SLOTS: usize = 16;
/// Maximum cumulative log-e contributed by any single PID into a cluster.
pub const MAX_CLUSTER_CONTRIB_PER_PID: f64 = 2.0;
/// Active rolling horizon (`24 h`) for multi-PID slow-drip swarm correlation.
pub const CLUSTER_TTL_NS: u64 = 86_400_000_000_000;
/// Minimum effective e-value required to project into a `SessionCluster`.
pub const CLUSTER_MIN_E_EFF: f64 = 2.2;

/// True iff `tactic` is eligible for `SessionCluster` swarm correlation.
pub const fn is_cluster_high_salience(tactic: Tactic) -> bool {
    matches!(
        tactic,
        Tactic::Credential
            | Tactic::Persistence
            | Tactic::DefenseEvasion
            | Tactic::ExfilC2
            | Tactic::Impact
    )
}

/// Fixed-size contribution record inside a `SessionCluster` (`32 B`, exact `f64`).
#[derive(Clone, Copy, Debug, Default)]
pub struct ClusterContrib {
    /// Non-zero root-cause deduplication key (`0` = empty slot).
    pub cause_key: u64,
    /// Exact event timestamp (`ns`).
    pub ts_ns: u64,
    /// Decayed/capped log-e contribution recorded at `ts_ns`.
    pub log_e: f64,
    /// Contributing child PID.
    pub pid: u32,
    /// Originating plane index (`0..PLANE_COUNT`).
    pub plane: u8,
    /// Originating tactic index (`0..10`).
    pub tactic: u8,
    /// Reserved alignment padding.
    pub reserved: u16,
}

impl ClusterContrib {
    /// Analytically decayed log-e contribution at `now_ns` (`0 Hz` idle).
    pub fn effective_log_e(&self, now_ns: u64) -> f64 {
        if self.pid == 0 || self.ts_ns == 0 || !self.log_e.is_finite() || self.log_e <= 0.0 {
            return 0.0;
        }
        let val = if now_ns <= self.ts_ns {
            self.log_e.min(MAX_CLUSTER_CONTRIB_PER_PID)
        } else {
            let dt_s = now_ns.saturating_sub(self.ts_ns) as f64 * 1e-9;
            if dt_s > (CLUSTER_TTL_NS as f64 * 1e-9) {
                return 0.0;
            }
            let decayed = 1.0
                + (self.log_e.min(MAX_CLUSTER_CONTRIB_PER_PID).exp() - 1.0).max(0.0)
                    * (-dt_s / TAU_SLOW_SECS).exp();
            if decayed > 1.0 { decayed.ln() } else { 0.0 }
        };
        if val <= 0.05 { 0.0 } else { val.min(MAX_CLUSTER_CONTRIB_PER_PID) }
    }
}

/// Evaluated summary of a `SessionCluster` at `now_ns`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ClusterSummary {
    /// Active distinct orthogonal plane bitmask (`0..255`).
    pub planes_mask: u8,
    /// Active distinct orthogonal plane count.
    pub plane_count: u8,
    /// Active distinct high-salience tactic bitmask.
    pub tactics_mask: u16,
    /// Active distinct high-salience tactic count.
    pub tactic_count: u8,
    /// Active distinct contributing PID count.
    pub distinct_pids: u8,
    /// Aggregated cluster log-e respecting per-PID cap and cause dedup.
    pub cluster_log_e: f64,
}

/// Bounded multi-process session swarm ledger (zero heap allocation).
#[derive(Clone, Copy, Debug)]
pub struct SessionCluster {
    /// Keyed `(uid, cgroup_id, session_root_hash)` identifier.
    pub session_key: u64,
    /// Last activity timestamp (`ns`).
    pub last_seen_ns: u64,
    /// Kernel start timestamp (`ns`) of the most recent active suspect child.
    pub last_suspect_start_ns: u64,
    /// Lineage key of the most recent active suspect child.
    pub last_suspect_lineage: u64,
    /// PID of the most recent active suspect child.
    pub last_suspect_pid: u32,
    /// Ring insertion cursor.
    pub cursor: u8,
    /// True if promoted into the flood-protected hot cluster tier.
    pub latched: bool,
    /// Reserved alignment padding.
    pub reserved: u16,
    /// Fixed `16`-slot contribution ledger.
    pub contribs: [ClusterContrib; CLUSTER_CONTRIB_SLOTS],
}

impl Default for SessionCluster {
    fn default() -> Self {
        Self {
            session_key: 0,
            last_seen_ns: 0,
            last_suspect_start_ns: 0,
            last_suspect_lineage: 0,
            last_suspect_pid: 0,
            cursor: 0,
            latched: false,
            reserved: 0,
            contribs: [ClusterContrib::default(); CLUSTER_CONTRIB_SLOTS],
        }
    }
}

impl SessionCluster {
    /// Construct a fresh cluster keyed by `session_key`.
    pub fn new(session_key: u64, ts_ns: u64) -> Self {
        Self {
            session_key,
            last_seen_ns: ts_ns,
            ..Self::default()
        }
    }

    fn other_pid_used(&self, skip_idx: usize, pid: u32, ts_ns: u64) -> f64 {
        self.contribs.iter().enumerate()
            .filter(|&(i, s)| i != skip_idx && s.pid == pid)
            .map(|(_, s)| s.effective_log_e(ts_ns)).sum()
    }

    fn touch_meta(&mut self, pid: u32, start_ns: u64, lineage_id: u64, ts_ns: u64) {
        self.last_seen_ns = self.last_seen_ns.max(ts_ns);
        self.last_suspect_pid = pid;
        self.last_suspect_start_ns = start_ns;
        self.last_suspect_lineage = lineage_id;
    }

    /// Record a high-salience observation into this cluster (no-op if routine/weak).
    /// Returns `true` if a live contribution slot was inserted or strictly strengthened.
    #[allow(clippy::too_many_arguments)]
    pub fn record(&mut self, plane: Plane, tactic: Tactic, e_eff: f64, pid: u32, start_ns: u64, lineage_id: u64, cause_key: u64, ts_ns: u64) -> bool {
        if !is_cluster_high_salience(tactic) || !e_eff.is_finite() || e_eff < CLUSTER_MIN_E_EFF || pid <= 1 {
            return false;
        }
        let log_e_raw = e_eff.ln().clamp(0.0, MAX_CLUSTER_CONTRIB_PER_PID);
        // Global cause_key dedup; require strictly stronger clamped log_e (closes RT2_06 TTL refresh).
        if cause_key > 0 {
            if let Some(m_idx) = self.contribs.iter().position(|s| s.cause_key == cause_key && s.effective_log_e(ts_ns) > 0.0) {
                let capped = log_e_raw.min((MAX_CLUSTER_CONTRIB_PER_PID - self.other_pid_used(m_idx, pid, ts_ns)).max(0.0));
                let updated = self.contribs.get_mut(m_idx).is_some_and(|slot| {
                    if capped <= slot.log_e { return false; }
                    *slot = ClusterContrib { cause_key, ts_ns, log_e: capped, pid, plane: plane as u8, tactic: tactic as u8, reserved: 0 };
                    true
                });
                if updated { self.touch_meta(pid, start_ns, lineage_id, ts_ns); }
                return updated;
            }
        }
        let pid_used = self.other_pid_used(usize::MAX, pid, ts_ns);
        let avail = (MAX_CLUSTER_CONTRIB_PER_PID - pid_used).max(0.0);
        if avail <= 0.02 {
            if let Some(m_idx) = self.contribs.iter().position(|s| s.pid == pid && s.plane == plane as u8 && s.tactic == tactic as u8) {
                let capped = log_e_raw.min((MAX_CLUSTER_CONTRIB_PER_PID - self.other_pid_used(m_idx, pid, ts_ns)).max(0.0));
                let updated = self.contribs.get_mut(m_idx).is_some_and(|slot| {
                    if capped <= slot.log_e { return false; }
                    *slot = ClusterContrib { cause_key, ts_ns, log_e: capped, pid, plane: plane as u8, tactic: tactic as u8, reserved: 0 };
                    true
                });
                if updated { self.touch_meta(pid, start_ns, lineage_id, ts_ns); }
                return updated;
            }
            return false;
        }
        let add_log_e = log_e_raw.min(avail);
        let idx = if let Some(empty) = self.contribs.iter().position(|s| s.pid == 0 || s.effective_log_e(ts_ns) <= 0.0) {
            empty
        } else {
            let (mut v_idx, mut v_e, mut v_ts) = (0usize, f64::INFINITY, u64::MAX);
            for (i, slot) in self.contribs.iter().enumerate() {
                let eff = slot.effective_log_e(ts_ns);
                if eff < v_e || ((eff - v_e).abs() <= 1e-12 && slot.ts_ns < v_ts) {
                    (v_idx, v_e, v_ts) = (i, eff, slot.ts_ns);
                }
            }
            if add_log_e <= v_e { return false; }
            v_idx
        };
        if let Some(slot) = self.contribs.get_mut(idx) {
            *slot = ClusterContrib { cause_key, ts_ns, log_e: add_log_e, pid, plane: plane as u8, tactic: tactic as u8, reserved: 0 };
            self.cursor = (self.cursor.wrapping_add(1)) % (CLUSTER_CONTRIB_SLOTS as u8);
            self.touch_meta(pid, start_ns, lineage_id, ts_ns);
            return true;
        }
        false
    }

    /// Evaluate cluster summary at `now_ns` with deterministic sort, per-PID cap, and D1 tactic martingale.
    pub fn evaluate(&self, now_ns: u64) -> ClusterSummary {
        let mut live: [(usize, f64); CLUSTER_CONTRIB_SLOTS] = [(0, 0.0); CLUSTER_CONTRIB_SLOTS];
        let mut n_live = 0usize;
        for (i, slot) in self.contribs.iter().enumerate() {
            let eff = slot.effective_log_e(now_ns);
            if eff > 0.05
                && slot.pid > 1
                && Plane::from_u8(slot.plane).is_some()
                && Tactic::from_u8(slot.tactic).is_some_and(is_cluster_high_salience)
            {
                if let Some(dst) = live.get_mut(n_live) { *dst = (i, eff); n_live += 1; }
            }
        }
        if let Some(sl) = live.get_mut(..n_live) {
            sl.sort_unstable_by(|&(ia, ea), &(ib, eb)| {
                let sa = self.contribs.get(ia);
                let sb = self.contribs.get(ib);
                eb.total_cmp(&ea)
                    .then_with(|| sb.map_or(0, |s| s.ts_ns).cmp(&sa.map_or(0, |s| s.ts_ns)))
                    .then_with(|| sa.map_or(u8::MAX, |s| s.plane).cmp(&sb.map_or(u8::MAX, |s| s.plane)))
                    .then_with(|| sa.map_or(u8::MAX, |s| s.tactic).cmp(&sb.map_or(u8::MAX, |s| s.tactic)))
                    .then_with(|| sa.map_or(u64::MAX, |s| s.cause_key).cmp(&sb.map_or(u64::MAX, |s| s.cause_key)))
            });
        }
        let (mut planes_mask, mut tactics_mask) = (0u8, 0u16);
        let (mut pids_seen, mut pid_sums, mut pid_count) = ([0u32; CLUSTER_CONTRIB_SLOTS], [0.0_f64; CLUSTER_CONTRIB_SLOTS], 0usize);
        let mut tac_e = [[0.0_f64; 10]; PLANE_COUNT];
        let mut tac_ts = [[u64::MAX; 10]; PLANE_COUNT];
        for &(s_idx, eff) in live.iter().take(n_live) {
            let (Some(slot), Some(pl)) = (self.contribs.get(s_idx), self.contribs.get(s_idx).and_then(|s| Plane::from_u8(s.plane))) else { continue; };
            let mut rem = MAX_CLUSTER_CONTRIB_PER_PID;
            let mut found = false;
            for i in 0..pid_count {
                if pids_seen.get(i).copied() == Some(slot.pid) {
                    let used = pid_sums.get(i).copied().unwrap_or(0.0);
                    rem = (MAX_CLUSTER_CONTRIB_PER_PID - used).max(0.0);
                    if let Some(ps) = pid_sums.get_mut(i) { *ps = (used + eff).min(MAX_CLUSTER_CONTRIB_PER_PID); }
                    found = true;
                    break;
                }
            }
            if !found && pid_count < CLUSTER_CONTRIB_SLOTS {
                if let (Some(pd), Some(sd)) = (pids_seen.get_mut(pid_count), pid_sums.get_mut(pid_count)) {
                    *pd = slot.pid; *sd = eff.min(MAX_CLUSTER_CONTRIB_PER_PID);
                }
                pid_count += 1;
            }
            let contrib = eff.min(rem);
            if contrib <= 0.05 { continue; }
            let Some(tac) = Tactic::from_u8(slot.tactic).filter(|&t| is_cluster_high_salience(t)) else { continue; };
            planes_mask |= pl.bit();
            tactics_mask |= tac.bit();
            if let (Some(re), Some(rt)) = (tac_e.get_mut(pl.idx()).and_then(|r| r.get_mut(slot.tactic as usize)), tac_ts.get_mut(pl.idx()).and_then(|r| r.get_mut(slot.tactic as usize))) {
                *re = (*re).max(contrib);
                *rt = (*rt).min(slot.ts_ns);
            }
        }
        let (mut plane_log_e, cap_e) = ([0.0_f64; PLANE_COUNT], PER_PLANE_LOG_CAP.exp());
        for p in 0..PLANE_COUNT {
            if (planes_mask & (1u8 << p)) == 0 { continue; }
            let (mut ord, mut m) = ([(0u64, 0u8, 0.0_f64); 10], 0usize);
            for t in 0..10usize {
                let c = tac_e.get(p).and_then(|r| r.get(t)).copied().unwrap_or(0.0);
                let ts = tac_ts.get(p).and_then(|r| r.get(t)).copied().unwrap_or(u64::MAX);
                if c > 0.0 { if let Some(dst) = ord.get_mut(m) { *dst = (ts, t as u8, c.exp()); m += 1; } }
            }
            if let Some(sl) = ord.get_mut(..m) { sl.sort_unstable_by_key(|&(ts, t, _)| (ts, t)); }
            if let Some(&(first_ts, mut prev_t, first_e)) = ord.first().filter(|_| m > 0) {
                let (mut run, mut prev_ts) = (first_e.min(cap_e), first_ts);
                for &(ts, cur_t, ev) in ord.iter().take(m).skip(1) {
                    if ts.saturating_sub(prev_ts) <= CLUSTER_TTL_NS {
                        let beta = match (Tactic::from_u8(prev_t), Tactic::from_u8(cur_t)) {
                            (Some(a), Some(b)) if is_forward_tactic_pair(a, b) => BETA_FWD,
                            _ => BETA_REV,
                        };
                        run = (run * (1.0 + beta * (ev - 1.0))).max(ev).min(cap_e);
                    } else {
                        run = run.max(ev).min(cap_e);
                    }
                    prev_t = cur_t;
                    prev_ts = prev_ts.max(ts);
                }
                if let Some(pm) = plane_log_e.get_mut(p) { *pm = run.ln().min(PER_PLANE_LOG_CAP); }
            }
        }
        let cluster_log_e = if planes_mask == 0 { 0.0 } else { convex_mixture_log_e_from_log_p(&plane_log_e) };
        ClusterSummary { planes_mask, plane_count: planes_mask.count_ones() as u8, tactics_mask, tactic_count: tactics_mask.count_ones() as u8, distinct_pids: pid_count as u8, cluster_log_e }
    }

    /// True iff this cluster should escalate the active non-`E_sys` suspect child to `R3`.
    pub fn should_escalate(&self, now_ns: u64, mode_r3: f64) -> Option<ClusterSummary> {
        let s = self.evaluate(now_ns);
        if s.plane_count >= 2
            && s.tactic_count >= 2
            && s.distinct_pids >= 2
            && s.cluster_log_e >= mode_r3
        {
            Some(s)
        } else {
            None
        }
    }
}

/// Two-tier bounded `SessionCluster` registry (`64` hot + `64` cold).
#[derive(Clone, Debug, Default)]
pub struct SessionClusterTable {
    hot: BTreeMap<u64, SessionCluster>,
    cold: BTreeMap<u64, SessionCluster>,
}

impl SessionClusterTable {
    /// Construct an empty cluster registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Clear all clusters (e.g., on mode switch to `Off`).
    pub fn clear(&mut self) {
        self.hot.clear();
        self.cold.clear();
    }

    /// Number of hot + cold cluster entries currently stored.
    pub fn len(&self) -> usize {
        self.hot.len().saturating_add(self.cold.len())
    }

    /// True iff no clusters are stored.
    pub fn is_empty(&self) -> bool {
        self.hot.is_empty() && self.cold.is_empty()
    }

    /// Fixed worst-case RAM ceiling in bytes.
    pub const fn fixed_memory_bytes() -> usize {
        MAX_CLUSTERS * (core::mem::size_of::<SessionCluster>() + 32)
    }

    /// Iterate over all active/hot clusters first, then cold clusters (for checkpointing).
    pub fn iter_prioritized(&self) -> impl Iterator<Item = &SessionCluster> {
        self.hot.values().chain(self.cold.values())
    }

    /// True iff `session_key` holds live `Credential`/`Persistence` evidence (`> 0.50`) from a sibling PID.
    pub fn has_sibling_tactic(&self, session_key: u64, exclude_pid: u32, now_ns: u64) -> bool {
        session_key != 0 && self.hot.get(&session_key).or_else(|| self.cold.get(&session_key)).is_some_and(|c| {
            c.contribs.iter().any(|s| s.pid > 1 && s.pid != exclude_pid && matches!(Tactic::from_u8(s.tactic), Some(Tactic::Credential | Tactic::Persistence)) && s.effective_log_e(now_ns) > 0.50)
        })
    }

    /// Record a high-salience observation and evaluate whether the cluster escalates.
    #[allow(clippy::too_many_arguments)]
    pub fn record_and_evaluate(
        &mut self,
        session_key: u64,
        plane: Plane,
        tactic: Tactic,
        e_eff: f64,
        pid: u32,
        start_ns: u64,
        lineage_id: u64,
        cause_key: u64,
        ts_ns: u64,
        mode_r3: f64,
    ) -> Option<ClusterSummary> {
        if session_key == 0
            || !is_cluster_high_salience(tactic)
            || !e_eff.is_finite()
            || e_eff < CLUSTER_MIN_E_EFF
            || pid <= 1
        {
            return None;
        }
        let mut cluster = self
            .hot
            .remove(&session_key)
            .or_else(|| self.cold.remove(&session_key))
            .unwrap_or_else(|| SessionCluster::new(session_key, ts_ns));

        // Reset stale cluster after TTL expires cleanly.
        if cluster.last_seen_ns > 0 && ts_ns.saturating_sub(cluster.last_seen_ns) > CLUSTER_TTL_NS {
            cluster = SessionCluster::new(session_key, ts_ns);
        }
        let _ = cluster.record(
            plane, tactic, e_eff, pid, start_ns, lineage_id, cause_key, ts_ns,
        );
        let summary = cluster.evaluate(ts_ns);
        // Align hot-tier promotion identically with Python (`RC-03`): >=2 planes, >=2 tactics, >=2 PIDs.
        let promote = summary.plane_count >= 2
            && summary.tactic_count >= 2
            && summary.distinct_pids >= 2;
        cluster.latched = cluster.latched || promote;
        let escalated = if promote && summary.cluster_log_e >= mode_r3 {
            Some(summary)
        } else {
            None
        };
        self.store_with_thresh(cluster, ts_ns, mode_r3);
        escalated
    }

    fn cluster_rank(c: &SessionCluster, now_ns: u64, mode_r3: f64, key: u64) -> (bool, bool, u64, u64, u64) {
        let expired = now_ns.saturating_sub(c.last_seen_ns) > CLUSTER_TTL_NS;
        let s = c.evaluate(now_ns);
        let is_escalated = !expired
            && s.plane_count >= 2
            && s.tactic_count >= 2
            && s.distinct_pids >= 2
            && s.cluster_log_e >= mode_r3;
        let log_e_q = (s.cluster_log_e.clamp(0.0, 60.0) * 1_000_000.0) as u64;
        // Lowest rank evicted first: expired first, non-escalated second, lowest log_e third, oldest ts fourth.
        (!expired, is_escalated, log_e_q, c.last_seen_ns, key)
    }

    /// Insert or restore a `SessionCluster` respecting hot/cold capacity bounds and priority protection (`RC-03`).
    pub fn store(&mut self, cluster: SessionCluster, now_ns: u64) {
        self.store_with_thresh(cluster, now_ns, R3_LOG_THRESH);
    }

    /// Insert or restore a `SessionCluster` using explicit `mode_r3` escalation protection threshold.
    pub fn store_with_thresh(&mut self, cluster: SessionCluster, now_ns: u64, mode_r3: f64) {
        let key = cluster.session_key;
        if key == 0 {
            return;
        }
        if cluster.latched {
            if !self.hot.contains_key(&key) && self.hot.len() >= MAX_CLUSTER_HOT {
                let cand_rank = Self::cluster_rank(&cluster, now_ns, mode_r3, key);
                let victim = self
                    .hot
                    .iter()
                    .map(|(&k, c)| (Self::cluster_rank(c, now_ns, mode_r3, k), k))
                    .min_by_key(|&(rank, _)| rank);
                if let Some((v_rank, vk)) = victim {
                    if cand_rank >= v_rank {
                        self.hot.remove(&vk);
                    } else {
                        // Do not evict a higher-priority hot cluster; keep candidate in cold tier.
                        self.insert_cold(key, cluster, now_ns);
                        return;
                    }
                }
            }
            self.cold.remove(&key);
            self.hot.insert(key, cluster);
        } else if !self.hot.contains_key(&key) {
            self.insert_cold(key, cluster, now_ns);
        }
    }

    fn insert_cold(&mut self, key: u64, cluster: SessionCluster, now_ns: u64) {
        if !self.cold.contains_key(&key) && self.cold.len() >= MAX_CLUSTER_COLD {
            let victim = self
                .cold
                .iter()
                .min_by_key(|(&k, c)| {
                    let expired = now_ns.saturating_sub(c.last_seen_ns) > CLUSTER_TTL_NS;
                    (!expired, c.last_seen_ns, k)
                })
                .map(|(&k, _)| k);
            if let Some(vk) = victim {
                self.cold.remove(&vk);
            }
        }
        self.cold.insert(key, cluster);
    }
}
