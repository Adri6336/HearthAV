//! Non-floodable severity-prioritized finding queue (`V-08` / `I-04` / `BYP5-04` closure).
//!
//! Each of the 5 severity tiers owns an independent reserved slot pool so even
//! 1,000 `HIGH_RISK` decoys or 10,000 `GAP_INCOMPLETE` archive items can NEVER
//! evict or starve a `CRITICAL_COMPROMISE` finding. When drained via
//! [`PrioritizedFindingQueue::all_findings`], `CRITICAL_COMPROMISE` findings
//! always land contiguously at top slot `0..k`.

use crate::sanitize::{sanitize_json_map, sanitize_str};
use crate::types::{Finding, QueueStats, SeverityTier, Verdict};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Configurable per-tier reserved slot capacities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierCaps {
    pub critical_compromise: usize,
    pub high_risk: usize,
    pub medium_suspicious: usize,
    pub low_review: usize,
    pub gap_incomplete: usize,
}

impl Default for TierCaps {
    fn default() -> Self {
        Self {
            critical_compromise: 256,
            high_risk: 256,
            medium_suspicious: 128,
            low_review: 128,
            gap_incomplete: 128,
        }
    }
}

impl TierCaps {
    /// Partition a total combined findings+gaps report budget (`total_cap`, e.g., `256`)
    /// with guaranteed reserved slots for `CRITICAL_COMPROMISE` and `HIGH_RISK`.
    #[must_use]
    pub fn for_total_cap(total_cap: usize) -> Self {
        if total_cap >= 256 {
            let crit = 64;
            let high = 64;
            let med = 48;
            let low = 40;
            let gap = total_cap.saturating_sub(crit + high + med + low).max(1);
            Self {
                critical_compromise: crit,
                high_risk: high,
                medium_suspicious: med,
                low_review: low,
                gap_incomplete: gap,
            }
        } else {
            // Proportional reservation prioritizing CRITICAL > HIGH > MEDIUM > LOW > GAP
            let crit = (total_cap / 3).max(1).min(total_cap);
            let rem1 = total_cap.saturating_sub(crit);
            let high = (rem1 / 2).min(rem1);
            let rem2 = rem1.saturating_sub(high);
            let med = (rem2 / 3).min(rem2);
            let rem3 = rem2.saturating_sub(med);
            let low = (rem3 / 2).min(rem3);
            let gap = rem3.saturating_sub(low);
            Self {
                critical_compromise: crit,
                high_risk: high,
                medium_suspicious: med,
                low_review: low,
                gap_incomplete: gap,
            }
        }
    }

    /// Return the slot capacity reserved for a given severity tier.
    #[must_use]
    pub const fn cap_for(self, tier: SeverityTier) -> usize {
        match tier {
            SeverityTier::CriticalCompromise => self.critical_compromise,
            SeverityTier::HighRisk => self.high_risk,
            SeverityTier::MediumSuspicious => self.medium_suspicious,
            SeverityTier::LowReview => self.low_review,
            SeverityTier::GapIncomplete => self.gap_incomplete,
        }
    }
}

/// Non-floodable, bounded-memory severity-partitioned finding queue.
#[derive(Debug, Clone)]
pub struct PrioritizedFindingQueue {
    tier_caps: TierCaps,
    buckets: BTreeMap<SeverityTier, Vec<Finding>>,
    dedup: HashSet<String>,
    total_received: BTreeMap<SeverityTier, usize>,
    dropped: BTreeMap<SeverityTier, usize>,
    indicators: BTreeSet<String>,
}

impl Default for PrioritizedFindingQueue {
    fn default() -> Self {
        Self::new(TierCaps::default())
    }
}

impl PrioritizedFindingQueue {
    /// Construct a new empty queue with the given per-tier caps.
    #[must_use]
    pub fn new(tier_caps: TierCaps) -> Self {
        let mut buckets = BTreeMap::new();
        let mut total_received = BTreeMap::new();
        let mut dropped = BTreeMap::new();
        for tier in SeverityTier::ALL {
            buckets.insert(tier, Vec::new());
            total_received.insert(tier, 0);
            dropped.insert(tier, 0);
        }
        Self {
            tier_caps,
            buckets,
            dedup: HashSet::new(),
            total_received,
            dropped,
            indicators: BTreeSet::new(),
        }
    }

    /// Construct a queue partitioned to fit within `total_cap` combined findings + gaps.
    #[must_use]
    pub fn with_total_cap(total_cap: usize) -> Self {
        Self::new(TierCaps::for_total_cap(total_cap))
    }

    /// Add a structured finding to its dedicated severity tier bucket.
    ///
    /// Returns `true` if stored, `false` if deduplicated or if that specific tier is full.
    #[allow(clippy::too_many_arguments)]
    pub fn add(
        &mut self,
        code: &str,
        severity: SeverityTier,
        category: &str,
        path: &str,
        summary: impl Into<String>,
        evidence: Map<String, Value>,
        aliases: &[&str],
        dedup_key: Option<&str>,
    ) -> bool {
        let clean_code = sanitize_str(code);
        let clean_path = sanitize_str(path);
        let clean_summary = sanitize_str(&summary.into());
        let dkey = dedup_key.map_or_else(
            || {
                format!(
                    "{}:{}:{}:{}",
                    severity.as_str(),
                    clean_code,
                    clean_path,
                    clean_summary
                )
            },
            str::to_string,
        );

        if self.dedup.contains(&dkey) {
            return false;
        }

        if let Some(cnt) = self.total_received.get_mut(&severity) {
            *cnt = cnt.saturating_add(1);
        }
        self.indicators.insert(clean_code.clone());
        let mut alias_list = Vec::with_capacity(aliases.len());
        for &a in aliases {
            let clean_a = sanitize_str(a);
            self.indicators.insert(clean_a.clone());
            alias_list.push(clean_a);
        }
        if severity == SeverityTier::GapIncomplete {
            self.indicators.insert("INCOMPLETE_GAP".to_string());
        }

        let cap = self.tier_caps.cap_for(severity);
        let current_len = self.buckets.get(&severity).map_or(0, Vec::len);
        if current_len >= cap {
            if let Some(drop_cnt) = self.dropped.get_mut(&severity) {
                *drop_cnt = drop_cnt.saturating_add(1);
            }
            return false;
        }

        self.dedup.insert(dkey);
        if let Some(bucket) = self.buckets.get_mut(&severity) {
            bucket.push(Finding {
                code: clean_code,
                aliases: alias_list,
                severity,
                category: sanitize_str(category),
                path: clean_path,
                summary: clean_summary,
                evidence: sanitize_json_map(evidence),
            });
            true
        } else {
            false
        }
    }

    /// Add a pre-built [`Finding`] into the queue.
    pub fn add_finding(&mut self, finding: Finding) -> bool {
        let alias_refs: Vec<&str> = finding.aliases.iter().map(String::as_str).collect();
        self.add(
            &finding.code,
            finding.severity,
            &finding.category,
            &finding.path,
            finding.summary,
            finding.evidence,
            &alias_refs,
            None,
        )
    }

    /// Convenience helper for adding a `GAP_INCOMPLETE` coverage gap.
    pub fn add_gap(
        &mut self,
        code: &str,
        path: &str,
        summary: impl Into<String>,
        evidence: Map<String, Value>,
        dedup_key: Option<&str>,
    ) -> bool {
        self.add(
            code,
            SeverityTier::GapIncomplete,
            "coverage_gap",
            path,
            summary,
            evidence,
            &[],
            dedup_key,
        )
    }

    /// Retrieve all stored findings in a single tier, deterministically sorted.
    #[must_use]
    pub fn get_tier(&self, tier: SeverityTier) -> Vec<Finding> {
        let mut items = self.buckets.get(&tier).cloned().unwrap_or_default();
        items.sort_by(|a, b| {
            a.code
                .cmp(&b.code)
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.summary.cmp(&b.summary))
        });
        items
    }

    /// Retrieve all findings ordered strictly by severity (`CRITICAL_COMPROMISE` starting at slot `0`).
    #[must_use]
    pub fn all_findings(&self, include_gaps: bool) -> Vec<Finding> {
        let mut out = Vec::new();
        for tier in SeverityTier::ALL {
            if tier == SeverityTier::GapIncomplete && !include_gaps {
                continue;
            }
            out.extend(self.get_tier(tier));
        }
        out
    }

    /// Retrieve all stored coverage gaps (`GAP_INCOMPLETE`).
    #[must_use]
    pub fn all_gaps(&self) -> Vec<Finding> {
        self.get_tier(SeverityTier::GapIncomplete)
    }

    /// Total received findings count for a given severity tier (including dropped).
    #[must_use]
    pub fn received_count(&self, tier: SeverityTier) -> usize {
        self.total_received.get(&tier).copied().unwrap_or(0)
    }

    /// Dropped findings count for a given severity tier.
    #[must_use]
    pub fn dropped_count(&self, tier: SeverityTier) -> usize {
        self.dropped.get(&tier).copied().unwrap_or(0)
    }

    /// Stored findings count for a given severity tier.
    #[must_use]
    pub fn stored_count(&self, tier: SeverityTier) -> usize {
        self.buckets.get(&tier).map_or(0, Vec::len)
    }

    /// Sorted unique indicator codes and aliases observed across all received items.
    #[must_use]
    pub fn indicators(&self) -> Vec<String> {
        self.indicators.iter().cloned().collect()
    }

    /// Compute the fail-closed [`Verdict`] from received tier counts.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        if self.received_count(SeverityTier::CriticalCompromise) > 0 {
            Verdict::CriticalCompromise
        } else if self.received_count(SeverityTier::HighRisk) > 0 {
            Verdict::HighRisk
        } else if self.received_count(SeverityTier::MediumSuspicious) > 0
            || self.received_count(SeverityTier::LowReview) > 0
        {
            Verdict::Suspicious
        } else if self.received_count(SeverityTier::GapIncomplete) > 0 {
            Verdict::IncompleteGap
        } else {
            Verdict::Clean
        }
    }

    /// Return structured queue telemetry for audit reports.
    #[must_use]
    pub fn summary_stats(&self) -> QueueStats {
        let mut tier_caps = BTreeMap::new();
        let mut stored_by_tier = BTreeMap::new();
        let mut total_received_by_tier = BTreeMap::new();
        let mut dropped_by_tier = BTreeMap::new();
        for tier in SeverityTier::ALL {
            let key = tier.as_str().to_string();
            tier_caps.insert(key.clone(), self.tier_caps.cap_for(tier));
            stored_by_tier.insert(key.clone(), self.stored_count(tier));
            total_received_by_tier.insert(key.clone(), self.received_count(tier));
            dropped_by_tier.insert(key, self.dropped_count(tier));
        }
        QueueStats {
            tier_caps,
            stored_by_tier,
            total_received_by_tier,
            dropped_by_tier,
        }
    }
}
