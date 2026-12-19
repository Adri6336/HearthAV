// SPDX-License-Identifier: GPL-2.0-only
//! All observations are categorical. No paths, IPs, process names or stable
//! machine identifiers in the model, checkpoint, or attribution vocabulary.
use hearth_abi::SECOND;
use std::collections::{HashMap, VecDeque};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FactorizedEvent {
    pub actor_role: u16,
    pub parent_role: u16,
    pub action_verb: u8,
    pub target_class: u16,
    pub net_class: u8,
    pub hour_bucket: u8,
    pub idle_regime: u8,
    pub is_agent_zone: bool,
    pub log_dt_bucket: u8,
    /// Snapshot at observation time, never reconstructed from a shuffled
    /// batch. Zero is BOS. Verbs use a one-based encoding in this pair.
    pub previous: [u8; 2],
}

#[derive(Clone, Copy, Debug, Default)]
pub struct AttributionFactor {
    pub feature: &'static str,
    pub surprisal_nats: f32,
}
#[derive(Clone, Copy, Debug, Default)]
pub struct SurpriseOutput {
    pub raw_surprise: f32,
    pub top_factors: [AttributionFactor; 3],
    pub regime_id: u8,
}

pub trait SurpriseScorer: Send + Sync {
    fn score_event(&mut self, event: &FactorizedEvent, lineage_key: u64) -> SurpriseOutput;
    fn commit_clean_batch(&mut self, batch: &[(FactorizedEvent, u8)]);
    fn export_checkpoint(&self) -> Result<Vec<u8>, &'static str>;
    fn drift_against_frozen(
        &self,
        frozen: &[u8],
        batch: &[FactorizedEvent],
    ) -> Result<f32, &'static str>;
}

const LIMIT: usize = 3072; // independent, bounded model per enrolled account
const TABLES: usize = 8;
const TOTAL: u32 = u32::MAX;
const MIN_REGIME_SAMPLES: usize = 64;
const ANCHOR_WARMUP: u64 = 192;
const MAX_BATCH_PAIR_DELTA: u32 = 4;
const MAX_RARE_PAIR_COUNT: u32 = 4;
const MAX_ANCHOR_DRIFT_NATS: f32 = 3.0;

impl FactorizedEvent {
    fn regime(&self) -> u8 {
        match (self.actor_role, self.idle_regime) {
            (_, 1) => 3,
            (1, _) => 1,
            (4, _) => 4,
            (6, _) => 2,
            _ => 0,
        }
    }
    // 8-bit table tag, 40-bit condition. Training and evaluation always
    // share the exact same contexts, including transition lags and cadence.
    fn pairs(&self) -> [(u64, u32); TABLES] {
        let actor = u64::from(self.actor_role);
        let parent = u64::from(self.parent_role);
        let action = u64::from(self.action_verb);
        let target = u32::from(self.target_class);
        let history = u64::from(u16::from_le_bytes(self.previous));
        [
            (0, target),
            ((1 << 40) | action, target),
            ((2 << 40) | (actor << 8) | action, target),
            ((3 << 40) | (parent << 24) | (actor << 8) | action, target),
            (
                (4 << 40) | (history << 8) | u64::from(self.regime()),
                ((action as u32) << 16) | target,
            ),
            (
                (5 << 40) | (actor << 8) | action,
                (u32::from(self.hour_bucket) << 8) | u32::from(self.idle_regime),
            ),
            (
                (6 << 40) | (actor << 1) | u64::from(self.is_agent_zone),
                u32::from(self.net_class),
            ),
            (
                (7 << 40) | (actor << 8) | action,
                u32::from(self.log_dt_bucket.min(63)),
            ),
        ]
    }
}

#[derive(Default)]
pub struct HierarchicalMarkovScorer {
    counts: HashMap<(u64, u32), u32>,
    // Per-model, volatile, categorical only. No identity or lineage keys.
    predictions: [Option<(FactorizedEvent, SurpriseOutput)>; 32],
    // Frozen baseline snapshot captured once mature, guarding against poisoning drift.
    baseline_anchor: Option<HashMap<(u64, u32), u32>>,
    total_committed: u64,
}

impl HierarchicalMarkovScorer {
    fn probability_in(
        counts: &HashMap<(u64, u32), u32>,
        (ctx, outcome): (u64, u32),
        prior: f32,
        delta: Option<(u64, u32, u32)>,
    ) -> f32 {
        let mut out_count = counts.get(&(ctx, outcome)).copied().unwrap_or(0);
        let mut tot_count = counts.get(&(ctx, TOTAL)).copied().unwrap_or(0);
        if let Some((d_ctx, d_out, d_w)) = delta {
            if d_ctx == ctx {
                tot_count = tot_count.saturating_add(d_w);
                if d_out == outcome {
                    out_count = out_count.saturating_add(d_w);
                }
            }
        }
        (out_count as f32 + 8.0 * prior) / (tot_count as f32 + 8.0)
    }
    fn predict_counts(
        counts: &HashMap<(u64, u32), u32>,
        e: &FactorizedEvent,
        delta: Option<(u64, u32, u32)>,
    ) -> SurpriseOutput {
        let [p0, p1, p2, p3, p4, p5, p6, p7] = e.pairs();
        // Half of the target prior reserved for ordinary, unclassified
        // activity. The other half is uniform over the remaining v1 classes.
        let mut target = if e.target_class == 0 { 0.5 } else { 0.5 / 12. };
        for pair in [p0, p1, p2, p3] {
            target = Self::probability_in(counts, pair, target, delta);
        }
        let factors = [
            ("target", target),
            (
                "transition",
                Self::probability_in(counts, p4, 1. / (20. * 13.), delta),
            ),
            (
                "activity_time",
                Self::probability_in(counts, p5, 1. / (9. * 3.), delta),
            ),
            (
                "network",
                Self::probability_in(
                    counts,
                    p6,
                    if e.net_class == 0 { 0.75 } else { 0.25 / 8. },
                    delta,
                ),
            ),
            (
                "cadence",
                Self::probability_in(counts, p7, 1. / 64., delta),
            ),
        ];
        let mut terms = factors.map(|(feature, p)| AttributionFactor {
            feature,
            surprisal_nats: -p.ln(),
        });
        let raw_surprise = terms.iter().map(|t| t.surprisal_nats).sum();
        terms.sort_by(|a, b| b.surprisal_nats.total_cmp(&a.surprisal_nats));
        let [t0, t1, t2, ..] = terms;
        SurpriseOutput {
            raw_surprise,
            top_factors: [t0, t1, t2],
            regime_id: e.regime(),
        }
    }
    fn predict(&self, e: &FactorizedEvent) -> SurpriseOutput {
        Self::predict_counts(&self.counts, e, None)
    }
    /// Space-Saving heavy-hitter tail eviction: drop the lowest-count non-anchor
    /// tail entries (~25% of table) while preserving established baseline mass
    /// and exact per-context totals. Prevents `prune_half()` catastrophic forgetting.
    fn prune_tail(&mut self) {
        let anchor = self.baseline_anchor.as_ref();
        let mut entries: Vec<(bool, u32, u64, u32)> = self
            .counts
            .iter()
            .filter_map(|(&(ctx, outcome), &count)| {
                if outcome == TOTAL {
                    return None;
                }
                let in_anchor = anchor
                    .is_some_and(|a| a.get(&(ctx, outcome)).copied().unwrap_or(0) > 0);
                Some((in_anchor, count, ctx, outcome))
            })
            .collect();
        if entries.is_empty() {
            self.counts.clear();
            return;
        }
        entries.sort_unstable();
        let drop_count = (entries.len() / 4).max(1);
        let mut next = HashMap::new();
        let mut sums = HashMap::<u64, u32>::new();
        for &(_, count, ctx, outcome) in entries.iter().skip(drop_count) {
            next.insert((ctx, outcome), count);
            let total = sums.entry(ctx).or_default();
            *total = total.saturating_add(count);
        }
        for (ctx, total) in sums {
            if total > 0 {
                next.insert((ctx, TOTAL), total);
            }
        }
        self.counts = next;
    }
    fn has_cadence(&self) -> bool {
        self.counts.keys().any(|&(context, _)| context >> 40 == 7)
    }

    // A frozen reference cannot contain more observations than its signed watermark.
    pub(crate) fn consistent_at(
        &self,
        committed: u64,
        current: &Self,
        current_committed: u64,
        legacy: bool,
    ) -> bool {
        // A small first anchor can predate pruning of a much larger live model.
        // Original seven-table models never pruned any counts.
        let tables = if legacy && !current.has_cadence() {
            7
        } else {
            TABLES
        };
        let may_have_pruned =
            tables == TABLES && current_committed >= (LIMIT / (TABLES * 2)) as u64;
        let mut totals = [0u64; TABLES];
        for (&(context, outcome), &count) in &self.counts {
            if !may_have_pruned
                && current
                    .counts
                    .get(&(context, outcome))
                    .is_none_or(|&latest| latest < count)
            {
                return false;
            }
            if u64::from(count) > committed {
                return false;
            }
            if outcome == TOTAL {
                let Some(total) = totals.get_mut((context >> 40) as usize) else {
                    return false;
                };
                *total += u64::from(count);
            }
        }
        // Every committed checkpoint has at least one observation per table.
        totals.iter().enumerate().all(|(i, &total)| {
            if i < tables {
                (1..=committed).contains(&total)
            } else {
                total == 0
            }
        })
    }

    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let data = bytes.strip_prefix(b"HMM2").ok_or("bad model version")?;
        if data.len() > 16 * LIMIT || !data.len().is_multiple_of(16) {
            return Err("bad model length");
        }
        let mut result = Self::default();
        let mut sums = HashMap::<u64, u64>::new();
        for unit in data.chunks_exact(16) {
            let (key, rest) = unit.split_first_chunk().ok_or("bad model context")?;
            let (value, weight) = rest.split_first_chunk().ok_or("bad model outcome")?;
            let context = u64::from_le_bytes(*key);
            let outcome = u32::from_le_bytes(*value);
            let count = u32::from_le_bytes(weight.try_into().map_err(|_| "bad model total")?);
            if context >> 40 >= TABLES as u64
                || count == 0
                || result.counts.insert((context, outcome), count).is_some()
            {
                return Err("bad model count");
            }
            if outcome != TOTAL {
                *sums.entry(context).or_default() += u64::from(count)
            }
        }
        for &(ctx, _) in result.counts.keys() {
            if sums.get(&ctx).copied() != result.counts.get(&(ctx, TOTAL)).copied().map(u64::from) {
                return Err("bad model total");
            }
        }
        let table0_total: u64 = sums
            .iter()
            .filter_map(|(&ctx, &sum)| (ctx >> 40 == 0).then_some(sum))
            .sum();
        result.total_committed = table0_total;
        if table0_total >= ANCHOR_WARMUP {
            result.baseline_anchor = Some(result.counts.clone());
        }
        Ok(result)
    }
}

impl SurpriseScorer for HierarchicalMarkovScorer {
    fn score_event(&mut self, e: &FactorizedEvent, _lineage_key: u64) -> SurpriseOutput {
        // The slot is only a hint. All input fields must match, and every
        // commit invalidates all slots. Custom scorers still see every event.
        let [prev0, prev1] = e.previous;
        let slot = (usize::from(e.action_verb) * 7
            + usize::from(e.target_class)
            + usize::from(prev0) * 3
            + usize::from(prev1)
            + usize::from(e.log_dt_bucket) * 5)
            % self.predictions.len();
        if let Some((key, prediction)) = self.predictions.get(slot).copied().flatten() {
            if key == *e {
                return prediction;
            }
        }
        let prediction = self.predict(e);
        if let Some(cell) = self.predictions.get_mut(slot) {
            *cell = Some((*e, prediction));
        }
        prediction
    }
    fn commit_clean_batch(&mut self, batch: &[(FactorizedEvent, u8)]) {
        self.predictions.fill(None);
        let mut batch_pair_added = HashMap::<(u64, u32), u32>::new();
        for &(event, raw_weight) in batch {
            if raw_weight == 0 {
                continue;
            }
            let anchored = self.baseline_anchor.is_some();
            let base_weight = if anchored {
                u32::from(raw_weight).min(MAX_BATCH_PAIR_DELTA)
            } else {
                u32::from(raw_weight)
            };
            let anchor_surprise = self
                .baseline_anchor
                .as_ref()
                .map(|anchor| Self::predict_counts(anchor, &event, None).raw_surprise);
            for (ctx, value) in event.pairs() {
                let mut w = base_weight;
                if let Some(anchor) = &self.baseline_anchor {
                    let already = batch_pair_added.get(&(ctx, value)).copied().unwrap_or(0);
                    let batch_room = MAX_BATCH_PAIR_DELTA.saturating_sub(already);
                    w = w.min(batch_room);
                    if w == 0 {
                        continue;
                    }
                    let in_anchor = anchor.get(&(ctx, value)).copied().unwrap_or(0) > 0;
                    if !in_anchor {
                        let current_val = self.counts.get(&(ctx, value)).copied().unwrap_or(0);
                        let rare_room = MAX_RARE_PAIR_COUNT.saturating_sub(current_val);
                        w = w.min(rare_room);
                        if w == 0 {
                            continue;
                        }
                        if let Some(a_surp) = anchor_surprise {
                            let current_s =
                                Self::predict_counts(&self.counts, &event, None).raw_surprise;
                            if a_surp - current_s >= MAX_ANCHOR_DRIFT_NATS {
                                continue;
                            }
                            let mut allowed_w = 0u32;
                            for try_w in (1..=w).rev() {
                                let total = self.counts.get(&(ctx, TOTAL)).copied().unwrap_or(0);
                                if total.checked_add(try_w).is_none() {
                                    continue;
                                }
                                let projected_s = Self::predict_counts(
                                    &self.counts,
                                    &event,
                                    Some((ctx, value, try_w)),
                                )
                                .raw_surprise;
                                if a_surp - projected_s <= MAX_ANCHOR_DRIFT_NATS {
                                    allowed_w = try_w;
                                    break;
                                }
                            }
                            if allowed_w == 0 {
                                continue;
                            }
                            w = allowed_w;
                        }
                    }
                }
                let mut guard = 0u8;
                while self.counts.len() + 2 > LIMIT
                    && !self.counts.contains_key(&(ctx, value))
                    && !self.counts.is_empty()
                    && guard < 8
                {
                    self.prune_tail();
                    guard += 1;
                }
                if self.counts.len() + 2 > LIMIT && !self.counts.contains_key(&(ctx, value)) {
                    continue;
                }
                let total = self.counts.get(&(ctx, TOTAL)).copied().unwrap_or(0);
                if let Some(next) = total.checked_add(w) {
                    self.counts.insert((ctx, TOTAL), next);
                    *self.counts.entry((ctx, value)).or_default() += w;
                    if anchored {
                        *batch_pair_added.entry((ctx, value)).or_default() += w;
                    }
                }
            }
            self.total_committed = self.total_committed.saturating_add(u64::from(raw_weight));
            if self.baseline_anchor.is_none() && self.total_committed >= ANCHOR_WARMUP {
                self.baseline_anchor = Some(self.counts.clone());
            }
        }
    }
    fn export_checkpoint(&self) -> Result<Vec<u8>, &'static str> {
        let mut out = b"HMM2".to_vec();
        let mut counts: Vec<_> = self.counts.iter().collect();
        counts.sort_unstable_by_key(|&(k, _)| *k);
        for (&(context, outcome), count) in counts {
            out.extend(context.to_le_bytes());
            out.extend(outcome.to_le_bytes());
            out.extend(count.to_le_bytes());
        }
        Ok(out)
    }
    fn drift_against_frozen(
        &self,
        frozen: &[u8],
        batch: &[FactorizedEvent],
    ) -> Result<f32, &'static str> {
        if batch.is_empty() {
            return Err("no clean observations");
        }
        let reference = Self::parse(frozen)?;
        Ok(batch
            .iter()
            .map(|e| reference.predict(e).raw_surprise - self.predict(e).raw_surprise)
            .sum::<f32>()
            / batch.len() as f32)
    }
}

#[derive(Default)]
pub struct Calibrator {
    windows: [VecDeque<(f32, u8)>; 5],
    // Only the exact regime and raw score determine the weighted rank.
    ranks: [Option<(u8, u32, f32)>; 16],
}

impl Calibrator {
    pub(crate) fn windows(&self) -> &[VecDeque<(f32, u8)>; 5] {
        &self.windows
    }
    pub(crate) fn restore(&mut self, windows: [VecDeque<(f32, u8)>; 5]) {
        self.windows = windows;
        self.ranks.fill(None);
    }
    fn effective_window(&self, regime_id: u8) -> Option<&VecDeque<(f32, u8)>> {
        let window = self.windows.get(usize::from(regime_id))?;
        if regime_id != 0 && window.len() < MIN_REGIME_SAMPLES {
            if let Some(global) = self
                .windows
                .first()
                .filter(|w| w.len() >= MIN_REGIME_SAMPLES)
            {
                return Some(global);
            }
        }
        Some(window)
    }

    pub(crate) fn rank(&mut self, output: &SurpriseOutput) -> f32 {
        let raw = output.raw_surprise.to_bits();
        let regime = output.regime_id;
        let slot = ((raw ^ (raw >> 12)) as usize) % self.ranks.len();
        if let Some((r, score, p)) = self.ranks.get(slot).copied().flatten() {
            if r == regime && raw == score {
                return p;
            }
        }
        let p = self.p_value(output);
        if let Some(cell) = self.ranks.get_mut(slot) {
            *cell = Some((regime, raw, p));
        }
        p
    }

    pub fn observe(&mut self, output: &SurpriseOutput, weight: u8) {
        if !output.raw_surprise.is_finite() || weight == 0 {
            return;
        }
        if let Some(window) = self.windows.get_mut(usize::from(output.regime_id)) {
            if window.len() == 256 {
                window.pop_front();
            }
            window.push_back((output.raw_surprise, weight));
            self.ranks.fill(None);
        }
    }
    pub fn p_value(&self, output: &SurpriseOutput) -> f32 {
        if !output.raw_surprise.is_finite() {
            return 1.;
        }
        let Some(window) = self.effective_window(output.regime_id) else {
            return 1.;
        };
        let mut weighted = 1u32;
        let mut total = 1u32;
        for &(s, w) in window {
            if s >= output.raw_surprise {
                weighted += u32::from(w)
            }
            total += u32::from(w)
        }
        weighted as f32 / total as f32
    }
}

const DELAY: u64 = 24 * 3600 * SECOND;
struct Sample {
    ts: u64,
    event: FactorizedEvent,
    unsafe_lineage: Arc<AtomicBool>,
    package_change: bool,
}
pub(crate) struct Learner {
    pub model: Box<dyn SurpriseScorer>,
    pub calibrator: Calibrator,
    pending: VecDeque<Sample>,
    pub(crate) committed: u64,
    // Only mature clean observations, excluding package adaptation. Never persisted.
    pub(crate) recent: VecDeque<(u64, FactorizedEvent)>,
}
impl Learner {
    pub fn new(model: Box<dyn SurpriseScorer>) -> Self {
        Self {
            model,
            calibrator: Calibrator::default(),
            pending: VecDeque::new(),
            committed: 0,
            recent: VecDeque::new(),
        }
    }

    pub fn observe(
        &mut self,
        ts: u64,
        event: FactorizedEvent,
        unsafe_lineage: &Arc<AtomicBool>,
        package_change: bool,
    ) {
        // Bound RAM by sampling at most once per minute per UID. Shared flag
        // revokes *all* pending samples of an implicated lineage in O(1).
        // A long idle period cannot force the poll loop to drain a
        // full day of samples in a single callback.
        let mut budget = 4;
        while budget > 0
            && self
                .pending
                .front()
                .is_some_and(|s| ts.saturating_sub(s.ts) >= DELAY)
        {
            budget -= 1;
            let Some(sample) = self.pending.pop_front() else {
                break;
            };
            if !sample.unsafe_lineage.load(Ordering::Relaxed) && ts - sample.ts <= 3 * DELAY {
                // Re-evaluate against the current baseline before adding to
                // the reference distribution. Never learn calibration tails.
                let prediction = self.model.score_event(&sample.event, 0);
                if self.calibrator.p_value(&prediction) >= 0.01 {
                    self.calibrator.observe(&prediction, 1);
                    self.model.commit_clean_batch(&[(sample.event, 1)]);
                    self.committed = self.committed.saturating_add(1);
                    if !sample.package_change {
                        if self.recent.len() >= 64 {
                            self.recent.pop_front();
                        }
                        self.recent.push_back((self.committed, sample.event));
                    }
                }
            }
        }
        if self.pending.len() < 1440
            && !unsafe_lineage.load(Ordering::Relaxed)
            && self
                .pending
                .back()
                .is_none_or(|s| ts.saturating_sub(s.ts) >= 60 * SECOND)
        {
            self.pending.push_back(Sample {
                ts,
                event,
                unsafe_lineage: unsafe_lineage.clone(),
                package_change,
            });
        }
    }
    pub fn lost(&mut self) {
        self.pending.clear()
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    fn same_prediction(actual: SurpriseOutput, expected: SurpriseOutput) {
        assert_eq!(actual.regime_id, expected.regime_id);
        assert_eq!(
            actual.raw_surprise.to_bits(),
            expected.raw_surprise.to_bits()
        );
        for (a, b) in actual.top_factors.iter().zip(expected.top_factors) {
            assert_eq!(a.feature, b.feature);
            assert_eq!(a.surprisal_nats.to_bits(), b.surprisal_nats.to_bits());
        }
    }

    #[test]
    fn prediction_reuse_matches_direct_scoring_across_collisions_and_learning() {
        let mut scorer = HierarchicalMarkovScorer::default();
        let mut events = Vec::new();
        // Deliberately collide in the hint table while changing inputs that
        // affect probability and regime. All comparisons are bit-for-bit.
        for i in 0..64u8 {
            events.push(FactorizedEvent {
                actor_role: (i % 8).into(),
                parent_role: (i / 8).into(),
                action_verb: 3,
                target_class: 1,
                net_class: i % 9,
                hour_bucket: i % 8,
                idle_regime: i % 3,
                is_agent_zone: i % 2 == 0,
                log_dt_bucket: i,
                previous: [1, 3],
            });
        }
        for (i, event) in events.iter().enumerate() {
            for current in &events {
                let expected = scorer.predict(current);
                same_prediction(scorer.score_event(current, 1), expected);
                same_prediction(scorer.score_event(current, 42), expected);
            }
            let bytes = scorer.export_checkpoint().unwrap();
            same_prediction(scorer.score_event(event, 0), scorer.predict(event));
            assert_eq!(bytes, scorer.export_checkpoint().unwrap());
            scorer.commit_clean_batch(&[(*event, 1 + (i % 8) as u8)]);
            same_prediction(scorer.score_event(event, 0), scorer.predict(event));
        }
        let bytes = scorer.export_checkpoint().unwrap();
        let mut restored = HierarchicalMarkovScorer::parse(&bytes).unwrap();
        for event in events {
            same_prediction(restored.score_event(&event, 13), scorer.predict(&event));
        }
    }

    #[test]
    fn rank_reuse_matches_weighted_scan_after_eviction_and_restore() {
        let mut calibration = Calibrator::default();
        for i in 0..1600u32 {
            let prediction = SurpriseOutput {
                regime_id: (i % 5) as u8,
                raw_surprise: (i % 11) as f32,
                ..Default::default()
            };
            let expected = calibration.p_value(&prediction);
            assert_eq!(calibration.rank(&prediction).to_bits(), expected.to_bits());
            assert_eq!(calibration.rank(&prediction).to_bits(), expected.to_bits());
            calibration.observe(&prediction, 1 + (i % 255) as u8);
            for raw in [
                prediction.raw_surprise,
                0.,
                -0.,
                3.5,
                12.,
                f32::NAN,
                f32::INFINITY,
            ] {
                let p = SurpriseOutput {
                    raw_surprise: raw,
                    ..prediction
                };
                assert_eq!(
                    calibration.rank(&p).to_bits(),
                    calibration.p_value(&p).to_bits()
                );
            }
        }
        let probe = SurpriseOutput {
            raw_surprise: 42.,
            ..Default::default()
        };
        assert!(calibration.rank(&probe) < 0.01);
        calibration.restore(Default::default());
        assert_eq!(calibration.rank(&probe), 1.);
    }

    #[test]
    fn factors_backoff_and_frozen_drift() {
        let mut model = HierarchicalMarkovScorer::default();
        let before = model.export_checkpoint().unwrap();
        let e = FactorizedEvent::default();
        let x = model.predict(&e);
        assert!((x.raw_surprise - (2f32 * 260. * 27. * 64. / 0.75).ln()).abs() < 1e-5);
        assert_eq!(x.top_factors[0].feature, "transition");
        assert_eq!(x.top_factors[0].surprisal_nats, 260f32.ln());
        assert_eq!(x.top_factors[1].feature, "cadence");
        model.commit_clean_batch(&[(e, 20)]);
        let changed = FactorizedEvent {
            previous: [1, 3],
            ..e
        };
        assert!(model.predict(&changed).raw_surprise > model.predict(&e).raw_surprise);
        assert!(model.drift_against_frozen(&before, &[e]).unwrap() > 0.);
        let mut saved = model.export_checkpoint().unwrap();
        assert_eq!(model.drift_against_frozen(&saved, &[e]).unwrap(), 0.);
        saved.pop();
        assert!(model.drift_against_frozen(&saved, &[e]).is_err());
    }

    #[test]
    fn calibration_is_weighted_conservative_and_partitioned() {
        let mut c = Calibrator::default();
        let mut o = SurpriseOutput::default();
        for _ in 0..60 {
            c.observe(&o, 2)
        }
        assert_eq!(c.p_value(&o), 1.);
        o.raw_surprise = 1.;
        assert_eq!(c.p_value(&o), 1. / 121.);
        o.regime_id = 1;
        assert_eq!(c.p_value(&o), 1.);
    }
    #[test]
    fn empirical_calibration_on_exchangeable_fixture() {
        let mut calibrator = Calibrator::default();
        let mut state = 0x51f15e5du32;
        let mut rare = 0;
        for _ in 0..100_000 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let output = SurpriseOutput {
                raw_surprise: state as f32 / (u32::MAX as f32),
                ..Default::default()
            };
            if calibrator.p_value(&output) < 0.01 {
                rare += 1
            }
            calibrator.observe(&output, 1);
        }
        eprintln!("synthetic calibration: {rare}/100000 below .01");
        assert!((650..=1000).contains(&rare));
    }
    #[test]
    fn delayed_learning_excludes_later_taint_and_loss() {
        let mut learner = Learner::new(Box::<HierarchicalMarkovScorer>::default());
        let clean = Arc::new(AtomicBool::new(false));
        let flag = Arc::new(AtomicBool::new(false));
        let initial = learner.model.export_checkpoint().unwrap();
        learner.observe(1, FactorizedEvent::default(), &flag, false);
        flag.store(true, Ordering::Relaxed);
        learner.observe(DELAY + 1, FactorizedEvent::default(), &clean, false);
        learner.lost();
        learner.observe(DELAY * 2 + 1, FactorizedEvent::default(), &clean, false);
        assert_eq!(learner.model.export_checkpoint().unwrap(), initial);
        learner.observe(DELAY * 3 + 1, FactorizedEvent::default(), &clean, false);
        assert_ne!(learner.model.export_checkpoint().unwrap(), initial);
    }

    #[test]
    fn two_weeks_of_increasing_tainted_traffic_never_reach_the_model() {
        let mut learner = Learner::new(Box::<HierarchicalMarkovScorer>::default());
        let mut reference = HierarchicalMarkovScorer::default();
        let normal = FactorizedEvent::default();
        let suspect = FactorizedEvent {
            actor_role: 2,
            action_verb: 3,
            target_class: 1,
            ..normal
        };
        let mut eligible = 0;
        for minute in 0..14 * 1440u64 {
            let day = minute / 1440;
            let flagged = minute % 1440 < 2 * (day + 1);
            let lineage = Arc::new(AtomicBool::new(false));
            learner.observe(
                1 + minute * 60 * SECOND,
                if flagged { suspect } else { normal },
                &lineage,
                false,
            );
            // Mark after the provisional observation has entered quarantine.
            // Day 14 remains pending because of the minimum 24-hour delay.
            if flagged {
                lineage.store(true, Ordering::Relaxed);
            } else if day < 13 {
                eligible += 1;
                reference.commit_clean_batch(&[(normal, 1)]);
            }
        }
        assert_eq!(learner.committed, eligible);
        assert_eq!(
            learner.model.export_checkpoint().unwrap(),
            reference.export_checkpoint().unwrap()
        );
    }

    #[test]
    fn cadence_bucket_affects_surprise_for_ai_speed_bursts() {
        let mut model = HierarchicalMarkovScorer::default();
        let human = FactorizedEvent {
            actor_role: 2,
            action_verb: 3,
            log_dt_bucket: 32, // ~4 seconds
            ..Default::default()
        };
        model.commit_clean_batch(&[(human, 64)]);
        let ai_fast = FactorizedEvent {
            log_dt_bucket: 16, // ~65 microseconds
            ..human
        };
        let s_human = model.predict(&human);
        let s_fast = model.predict(&ai_fast);
        assert!(s_fast.raw_surprise > s_human.raw_surprise + 1.5);
        assert!(s_fast.top_factors.iter().any(|f| f.feature == "cadence"));
    }

    #[test]
    fn table_pruning_prevents_permanent_freeze_at_limit() {
        let mut model = HierarchicalMarkovScorer::default();
        let baseline = FactorizedEvent {
            actor_role: 5,
            action_verb: 3,
            target_class: 2,
            log_dt_bucket: 30,
            ..Default::default()
        };
        model.commit_clean_batch(&[(baseline, 200)]);
        // Flood with unique synthetic events to force capacity pressure.
        for i in 0..800u16 {
            let synthetic = FactorizedEvent {
                actor_role: i % 16,
                parent_role: (i / 16) % 16,
                action_verb: (i % 18) as u8,
                target_class: i % 12,
                net_class: (i % 9) as u8,
                hour_bucket: (i % 8) as u8,
                idle_regime: (i % 3) as u8,
                log_dt_bucket: (i % 64) as u8,
                previous: [(i % 20) as u8, ((i / 20) % 20) as u8],
                ..Default::default()
            };
            model.commit_clean_batch(&[(synthetic, 1)]);
        }
        assert!(model.counts.len() <= LIMIT);
        // After pruning, a legitimate new event can still be learned!
        let new_legit = FactorizedEvent {
            actor_role: 3,
            parent_role: 5,
            action_verb: 4,
            target_class: 2,
            log_dt_bucket: 28,
            ..Default::default()
        };
        let before = model.predict(&new_legit).raw_surprise;
        model.commit_clean_batch(&[(new_legit, 40)]);
        let after = model.predict(&new_legit).raw_surprise;
        assert!(after < before - 1.0, "model froze: {before} -> {after}");
        // Checkpoint serialization & parsing invariant stays 100% valid after pruning.
        let bytes = model.export_checkpoint().unwrap();
        let parsed = HierarchicalMarkovScorer::parse(&bytes).unwrap();
        assert_eq!(parsed.export_checkpoint().unwrap(), bytes);
    }

    #[test]
    fn cold_regime_falls_back_to_global_window_against_regime_hopping() {
        let mut cal = Calibrator::default();
        let normal = SurpriseOutput {
            regime_id: 0,
            raw_surprise: 1.0,
            ..Default::default()
        };
        // Warm global regime 0 past MIN_REGIME_SAMPLES (64).
        for _ in 0..120 {
            cal.observe(&normal, 1);
        }
        // Attacker hops to cold regime 1 (0 samples) with high surprise.
        let hopped = SurpriseOutput {
            regime_id: 1,
            raw_surprise: 15.0,
            ..Default::default()
        };
        assert!(cal.p_value(&hopped) < 0.01);
        assert!(cal.rank(&hopped) < 0.01);
        // Once regime 1 legitimately warms up (>= 64 samples) with higher baseline,
        // it uses its own window.
        let regime1_normal = SurpriseOutput {
            regime_id: 1,
            raw_surprise: 20.0,
            ..Default::default()
        };
        for _ in 0..MIN_REGIME_SAMPLES {
            cal.observe(&regime1_normal, 1);
        }
        assert!(cal.p_value(&hopped) > 0.5);
    }
}
