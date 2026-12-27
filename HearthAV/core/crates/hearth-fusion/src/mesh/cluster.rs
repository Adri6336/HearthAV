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
    convex_mixture_log_e_from_log_p, Plane, Tactic, PER_PLANE_LOG_CAP, PLANE_COUNT, R3_LOG_THRESH,
    TAU_SLOW_SECS,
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
        if self.pid == 0 || !self.log_e.is_finite() || self.log_e <= 0.0 {
            return 0.0;
        }
        if self.ts_ns == 0 || now_ns <= self.ts_ns {
            return self.log_e.min(MAX_CLUSTER_CONTRIB_PER_PID);
        }
        let dt_s = now_ns.saturating_sub(self.ts_ns) as f64 * 1e-9;
        if dt_s > (CLUSTER_TTL_NS as f64 * 1e-9) {
            return 0.0;
        }
        let ev = self.log_e.min(MAX_CLUSTER_CONTRIB_PER_PID).exp();
        let decayed = 1.0 + (ev - 1.0).max(0.0) * (-dt_s / TAU_SLOW_SECS).exp();
        let val = if decayed > 1.0 { decayed.ln() } else { 0.0 };
        if val <= 0.05 {
            0.0
        } else {
            val.min(MAX_CLUSTER_CONTRIB_PER_PID)
        }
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

    /// Record a high-salience observation into this cluster (no-op if routine/weak).
    ///
    /// Returns `true` if a live contribution slot was inserted or strengthened.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        plane: Plane,
        tactic: Tactic,
        e_eff: f64,
        pid: u32,
        start_ns: u64,
        lineage_id: u64,
        cause_key: u64,
        ts_ns: u64,
    ) -> bool {
        if !is_cluster_high_salience(tactic)
            || !e_eff.is_finite()
            || e_eff < CLUSTER_MIN_E_EFF
            || pid <= 1
        {
            return false;
        }
        let log_e_raw = e_eff.ln().clamp(0.0, MAX_CLUSTER_CONTRIB_PER_PID);
        self.last_seen_ns = self.last_seen_ns.max(ts_ns);
        self.last_suspect_pid = pid;
        self.last_suspect_start_ns = start_ns;
        self.last_suspect_lineage = lineage_id;

        // Global cause_key dedup across the entire cluster (same alert across 3 children counts once).
        // Require strictly stronger raw log_e to prevent equal-value TTL-refresh hijacks (`RC-02`/`RT2_06`).
        if cause_key > 0 {
            for slot in &mut self.contribs {
                if slot.cause_key == cause_key && slot.effective_log_e(ts_ns) > 0.0 {
                    if log_e_raw > slot.log_e {
                        slot.log_e = log_e_raw;
                        slot.ts_ns = ts_ns;
                        slot.pid = pid;
                        slot.plane = plane as u8;
                        slot.tactic = tactic as u8;
                        return true;
                    }
                    return false;
                }
            }
        }

        // Enforce per-PID contribution cap (<= MAX_CLUSTER_CONTRIB_PER_PID = 2.0 log-e).
        let mut pid_used = 0.0_f64;
        for slot in &self.contribs {
            if slot.pid == pid {
                pid_used += slot.effective_log_e(ts_ns);
            }
        }
        let avail = (MAX_CLUSTER_CONTRIB_PER_PID - pid_used).max(0.0);
        if avail <= 0.02 {
            // Check if replacing an identical (pid, plane, tactic) slot improves it.
            for slot in &mut self.contribs {
                if slot.pid == pid
                    && slot.plane == plane as u8
                    && slot.tactic == tactic as u8
                    && log_e_raw > slot.effective_log_e(ts_ns)
                {
                    slot.log_e = log_e_raw.min(MAX_CLUSTER_CONTRIB_PER_PID);
                    slot.ts_ns = ts_ns;
                    slot.cause_key = cause_key;
                    return true;
                }
            }
            return false;
        }
        let add_log_e = log_e_raw.min(avail);

        // Select an empty/expired slot first, else lowest effective_log_e slot (oldest tie-break).
        let mut target_idx: Option<usize> = None;
        for (idx, slot) in self.contribs.iter().enumerate() {
            if slot.pid == 0 || slot.effective_log_e(ts_ns) <= 0.0 {
                target_idx = Some(idx);
                break;
            }
        }
        let idx = if let Some(empty) = target_idx {
            empty
        } else {
            let mut victim_idx = 0usize;
            let mut victim_e = f64::INFINITY;
            let mut victim_ts = u64::MAX;
            for (i, slot) in self.contribs.iter().enumerate() {
                let eff = slot.effective_log_e(ts_ns);
                if eff < victim_e || ((eff - victim_e).abs() <= 1e-12 && slot.ts_ns < victim_ts) {
                    victim_idx = i;
                    victim_e = eff;
                    victim_ts = slot.ts_ns;
                }
            }
            if add_log_e <= victim_e {
                return false;
            }
            victim_idx
        };

        if let Some(slot) = self.contribs.get_mut(idx) {
            *slot = ClusterContrib {
                cause_key,
                ts_ns,
                log_e: add_log_e,
                pid,
                plane: plane as u8,
                tactic: tactic as u8,
                reserved: 0,
            };
            self.cursor = (self.cursor.wrapping_add(1)) % (CLUSTER_CONTRIB_SLOTS as u8);
            true
        } else {
            false
        }
    }

    /// Evaluate cluster summary at `now_ns` enforcing per-PID cap, dedup, and Ville-valid convex mixture (`RC-04`).
    pub fn evaluate(&self, now_ns: u64) -> ClusterSummary {
        let mut planes_mask = 0u8;
        let mut tactics_mask = 0u16;
        let mut plane_max_log_e = [0.0_f64; PLANE_COUNT];
        let mut pids_seen = [0u32; CLUSTER_CONTRIB_SLOTS];
        let mut pid_sums = [0.0_f64; CLUSTER_CONTRIB_SLOTS];
        let mut pid_count = 0usize;

        for slot in &self.contribs {
            let eff = slot.effective_log_e(now_ns);
            if eff <= 0.05 || slot.pid <= 1 {
                continue;
            }
            let Some(pl) = Plane::from_u8(slot.plane) else {
                continue;
            };
            let mut found = false;
            let mut pid_cap_rem = MAX_CLUSTER_CONTRIB_PER_PID;
            for i in 0..pid_count {
                if pids_seen.get(i).copied() == Some(slot.pid) {
                    let used = pid_sums.get(i).copied().unwrap_or(0.0);
                    pid_cap_rem = (MAX_CLUSTER_CONTRIB_PER_PID - used).max(0.0);
                    if let Some(ps) = pid_sums.get_mut(i) {
                        *ps = (used + eff).min(MAX_CLUSTER_CONTRIB_PER_PID);
                    }
                    found = true;
                    break;
                }
            }
            if !found && pid_count < CLUSTER_CONTRIB_SLOTS {
                if let (Some(p_dst), Some(s_dst)) =
                    (pids_seen.get_mut(pid_count), pid_sums.get_mut(pid_count))
                {
                    *p_dst = slot.pid;
                    *s_dst = eff.min(MAX_CLUSTER_CONTRIB_PER_PID);
                }
                pid_count += 1;
            }
            let contrib = eff.min(pid_cap_rem);
            if contrib <= 0.05 {
                continue;
            }
            planes_mask |= pl.bit();
            if slot.tactic < 10 {
                tactics_mask |= 1u16 << u16::from(slot.tactic);
            }
            if let Some(pm) = plane_max_log_e.get_mut(pl.idx()) {
                *pm = (*pm).max(contrib.min(PER_PLANE_LOG_CAP));
            }
        }

        let cluster_log_e = if planes_mask == 0 {
            0.0
        } else {
            convex_mixture_log_e_from_log_p(&plane_max_log_e)
        };
        ClusterSummary {
            planes_mask,
            plane_count: planes_mask.count_ones() as u8,
            tactics_mask,
            tactic_count: tactics_mask.count_ones() as u8,
            distinct_pids: pid_count as u8,
            cluster_log_e,
        }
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
