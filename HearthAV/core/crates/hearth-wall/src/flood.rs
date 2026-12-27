// SPDX-License-Identifier: GPL-2.0-only
//! Space-Saving 32-slot L1-resident telemetry flood attributor (Metwally et al., ICDT '05).
//!
//! Tracks sliding-window (2 s) event volume across up to 32 `(uid, lineage)` slots with
//! zero heap allocations and zero `unsafe`, attributing ring/rate saturation to the
//! dominant flooding lineage rather than triggering a host-wide shadow wipe.
use hearth_abi::SECOND;

const SLOTS: usize = 32;
const UID_SLOTS: usize = 8;
const WINDOW_NS: u64 = 2 * SECOND;
const BACKPRESSURE_TTL_NS: u64 = 60 * SECOND;
const MIN_FLOOD_COUNT: u32 = 16;
const MIN_SHARE_PERCENT: u64 = 35;
const MULTI_LINEAGE_MIN_SHARE_PERCENT: u64 = 15;
const MULTI_LINEAGE_COLLECTIVE_PERCENT: u64 = 50;
const MIN_UID_STORM_COUNT: u32 = 48;

#[derive(Clone, Copy, Default)]
struct Slot {
    uid: u32,
    count: u32,
    lineage: u64,
    first_ts: u64,
    last_ts: u64,
}

#[derive(Clone, Copy, Default)]
struct Backpressure {
    uid: u32,
    lineage: u64,
    until_ns: u64,
}

#[derive(Clone, Copy, Default)]
struct UidBackpressure {
    uid: u32,
    until_ns: u64,
}

#[derive(Clone, Copy, Default)]
struct UidBurst {
    uid: u32,
    count: u32,
    last_ts: u64,
}

/// Outcome of attributing a telemetry saturation / ring loss event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LossAttribution {
    /// Single dominant flooding `(uid, lineage)` (`>= 35%` share).
    Single(u32, u64),
    /// Coordinated multi-lineage flood (`>= 50%` collective share across heavy hitters `>= 15%` each).
    Multi(u32, u64),
    /// Diffuse rotating fork-storm scoped to one UID (never blinds other UIDs or host-wide `loss`).
    UidStorm(u32),
    /// Low-volume or genuinely unattributed loss.
    Unattributed,
}

/// Fixed-capacity L1-resident (`<= 2 KiB`) heavy-hitter flood attributor and backpressure latch.
pub(crate) struct FloodAttributor {
    slots: [Slot; SLOTS],
    backpressure: [Backpressure; SLOTS],
    uid_backpressure: [UidBackpressure; UID_SLOTS],
    uid_bursts: [UidBurst; UID_SLOTS],
}

impl Default for FloodAttributor {
    fn default() -> Self {
        Self {
            slots: [Slot::default(); SLOTS],
            backpressure: [Backpressure::default(); SLOTS],
            uid_backpressure: [UidBackpressure::default(); UID_SLOTS],
            uid_bursts: [UidBurst::default(); UID_SLOTS],
        }
    }
}

impl FloodAttributor {
    fn observe_uid(&mut self, uid: u32, now_ns: u64) {
        let mut free_idx: Option<usize> = None;
        let mut min_idx: usize = 0;
        let mut min_count: u32 = u32::MAX;
        for (idx, b) in self.uid_bursts.iter_mut().enumerate() {
            if b.count != 0 && now_ns.saturating_sub(b.last_ts) > WINDOW_NS {
                *b = UidBurst::default();
            }
            if b.count != 0 && b.uid == uid {
                b.count = b.count.saturating_add(1);
                b.last_ts = now_ns;
                return;
            }
            if b.count == 0 {
                if free_idx.is_none() {
                    free_idx = Some(idx);
                }
            } else if b.count < min_count {
                min_count = b.count;
                min_idx = idx;
            }
        }
        let target = free_idx.unwrap_or(min_idx);
        if let Some(slot) = self.uid_bursts.get_mut(target) {
            *slot = UidBurst {
                uid,
                count: 1,
                last_ts: now_ns,
            };
        }
    }

    /// Record one telemetry or packet event for `(uid, lineage)` inside the 2 s sliding window.
    pub(crate) fn observe(&mut self, uid: u32, lineage: u64, now_ns: u64) {
        if lineage == 0 || now_ns == 0 {
            return;
        }
        self.observe_uid(uid, now_ns);
        let mut free_idx: Option<usize> = None;
        let mut min_idx: usize = 0;
        let mut min_count: u32 = u32::MAX;
        let mut min_ts: u64 = u64::MAX;

        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.count != 0 && now_ns.saturating_sub(slot.last_ts) > WINDOW_NS {
                *slot = Slot::default();
            }
            if slot.count != 0 && slot.uid == uid && slot.lineage == lineage {
                if now_ns.saturating_sub(slot.first_ts) > WINDOW_NS {
                    slot.count = (slot.count / 2).max(1);
                    slot.first_ts = now_ns;
                }
                slot.count = slot.count.saturating_add(1);
                slot.last_ts = now_ns;
                return;
            }
            if slot.count == 0 {
                if free_idx.is_none() {
                    free_idx = Some(idx);
                }
            } else if slot.count < min_count || (slot.count == min_count && slot.last_ts < min_ts) {
                min_count = slot.count;
                min_ts = slot.last_ts;
                min_idx = idx;
            }
        }

        let target = free_idx.unwrap_or(min_idx);
        let new_count = if free_idx.is_some() {
            1
        } else {
            min_count.saturating_add(1)
        };
        if let Some(slot) = self.slots.get_mut(target) {
            *slot = Slot {
                uid,
                count: new_count,
                lineage,
                first_ts: now_ns,
                last_ts: now_ns,
            };
        }
    }

    /// Immediately latch backpressure onto a confirmed flooding `(uid, lineage)`.
    pub(crate) fn record_saturation(&mut self, uid: u32, lineage: u64, now_ns: u64) {
        if lineage == 0 {
            return;
        }
        let until = now_ns.saturating_add(BACKPRESSURE_TTL_NS);
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx: usize = 0;
        let mut oldest_until: u64 = u64::MAX;

        for (idx, entry) in self.backpressure.iter_mut().enumerate() {
            if entry.lineage != 0 && now_ns > entry.until_ns {
                *entry = Backpressure::default();
            }
            if entry.uid == uid && entry.lineage == lineage {
                entry.until_ns = entry.until_ns.max(until);
                return;
            }
            if entry.lineage == 0 {
                if free_idx.is_none() {
                    free_idx = Some(idx);
                }
            } else if entry.until_ns < oldest_until {
                oldest_until = entry.until_ns;
                oldest_idx = idx;
            }
        }

        let target = free_idx.unwrap_or(oldest_idx);
        if let Some(entry) = self.backpressure.get_mut(target) {
            *entry = Backpressure {
                uid,
                lineage,
                until_ns: until,
            };
        }
    }

    /// Latch UID-scoped flood backpressure for a rotating multi-lineage fork storm
    /// without setting host-wide `loss` or impacting other UIDs.
    pub(crate) fn record_uid_saturation(&mut self, uid: u32, now_ns: u64) {
        if uid == 0 {
            return;
        }
        let until = now_ns.saturating_add(BACKPRESSURE_TTL_NS);
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx: usize = 0;
        let mut oldest_until: u64 = u64::MAX;
        for (idx, entry) in self.uid_backpressure.iter_mut().enumerate() {
            if entry.until_ns != 0 && now_ns > entry.until_ns {
                *entry = UidBackpressure::default();
            }
            if entry.until_ns != 0 && entry.uid == uid {
                entry.until_ns = entry.until_ns.max(until);
                return;
            }
            if entry.until_ns == 0 {
                if free_idx.is_none() {
                    free_idx = Some(idx);
                }
            } else if entry.until_ns < oldest_until {
                oldest_until = entry.until_ns;
                oldest_idx = idx;
            }
        }
        let target = free_idx.unwrap_or(oldest_idx);
        if let Some(entry) = self.uid_backpressure.get_mut(target) {
            *entry = UidBackpressure {
                uid,
                until_ns: until,
            };
        }
    }

    /// Attribute a telemetry loss event to single heavy hitter, coordinated multi-lineage
    /// flooders (`>= 50%` collective share across `>= 15%` contributors), or a UID-scoped
    /// rotating fork-storm (`>= 48` events in window) before falling back to `Unattributed`.
    pub(crate) fn attribute_loss_detailed(
        &mut self,
        uid_filter: Option<u32>,
        now_ns: u64,
    ) -> LossAttribution {
        let mut total: u64 = 0;
        let mut best: Option<Slot> = None;

        for slot in &mut self.slots {
            if slot.count != 0 && now_ns != 0 && now_ns.saturating_sub(slot.last_ts) > WINDOW_NS {
                *slot = Slot::default();
            }
            if slot.count == 0 {
                continue;
            }
            if uid_filter.is_some_and(|u| slot.uid != u) {
                continue;
            }
            total = total.saturating_add(u64::from(slot.count));
            if best.is_none_or(|b| {
                slot.count > b.count || (slot.count == b.count && slot.last_ts > b.last_ts)
            }) {
                best = Some(*slot);
            }
        }

        if let Some(winner) = best {
            let latch_ts = if now_ns != 0 { now_ns } else { winner.last_ts };
            if winner.count >= MIN_FLOOD_COUNT
                && total > 0
                && u64::from(winner.count).saturating_mul(100)
                    >= total.saturating_mul(MIN_SHARE_PERCENT)
            {
                self.record_saturation(winner.uid, winner.lineage, latch_ts);
                return LossAttribution::Single(winner.uid, winner.lineage);
            }

            // Coordinated multi-lineage split flood (e.g., 3 equal flooders at 33.3% each):
            // latch backpressure on ALL contributing heavy lineages (>= 15% share, >= 16 events)
            // when they collectively represent >= 50% of the UID window.
            let mut heavy_sum: u64 = 0;
            let mut heavy_list = [(0u32, 0u64); SLOTS];
            let mut heavy_len: usize = 0;
            if total > 0 {
                for slot in &self.slots {
                    if slot.count < MIN_FLOOD_COUNT {
                        continue;
                    }
                    if uid_filter.is_some_and(|u| slot.uid != u) {
                        continue;
                    }
                    if u64::from(slot.count).saturating_mul(100)
                        >= total.saturating_mul(MULTI_LINEAGE_MIN_SHARE_PERCENT)
                    {
                        heavy_sum = heavy_sum.saturating_add(u64::from(slot.count));
                        if let Some(dst) = heavy_list.get_mut(heavy_len) {
                            *dst = (slot.uid, slot.lineage);
                            heavy_len += 1;
                        }
                    }
                }
            }
            if heavy_len > 0
                && heavy_sum.saturating_mul(100)
                    >= total.saturating_mul(MULTI_LINEAGE_COLLECTIVE_PERCENT)
            {
                for &(u, lin) in heavy_list.get(..heavy_len).unwrap_or(&[]) {
                    self.record_saturation(u, lin, latch_ts);
                }
                return LossAttribution::Multi(winner.uid, winner.lineage);
            }
        }

        // Diffuse rotating fork-storm (> 32 ephemeral lineages under one UID):
        // attribute to UID-scoped backpressure instead of blinding the entire host.
        let mut storm_uid: Option<(u32, u32, u64)> = None;
        for b in &mut self.uid_bursts {
            if b.count != 0 && now_ns != 0 && now_ns.saturating_sub(b.last_ts) > WINDOW_NS {
                *b = UidBurst::default();
            }
            if b.count < MIN_UID_STORM_COUNT {
                continue;
            }
            if uid_filter.is_some_and(|u| b.uid != u) {
                continue;
            }
            if storm_uid.is_none_or(|(_, c, _)| b.count > c) {
                storm_uid = Some((b.uid, b.count, b.last_ts));
            }
        }
        if let Some((u, _, last_ts)) = storm_uid {
            let latch_ts = if now_ns != 0 { now_ns } else { last_ts };
            self.record_uid_saturation(u, latch_ts);
            return LossAttribution::UidStorm(u);
        }
        if let (Some(u), Some(winner)) = (uid_filter, best) {
            if total >= u64::from(MIN_UID_STORM_COUNT) {
                let latch_ts = if now_ns != 0 { now_ns } else { winner.last_ts };
                self.record_uid_saturation(u, latch_ts);
                return LossAttribution::UidStorm(u);
            }
        }

        LossAttribution::Unattributed
    }

    /// Attribute a telemetry loss event to the dominant flooding `(uid, lineage)` if its
    /// sliding-window share is `>= 35%` and count is `>= 16`.
    #[cfg(test)]
    pub(crate) fn attribute_loss(&mut self, now_ns: u64) -> Option<(u32, u64)> {
        match self.attribute_loss_detailed(None, now_ns) {
            LossAttribution::Single(u, l) | LossAttribution::Multi(u, l) => Some((u, l)),
            LossAttribution::UidStorm(u) => Some((u, 0)),
            LossAttribution::Unattributed => None,
        }
    }

    /// Return `true` only while `(uid, lineage)` itself has a lineage-attributed backpressure latch.
    pub(crate) fn is_lineage_throttled(&self, uid: u32, lineage: u64, now_ns: u64) -> bool {
        lineage != 0
            && self
                .backpressure
                .iter()
                .any(|e| e.lineage == lineage && e.uid == uid && now_ns <= e.until_ns)
    }

    /// Return `true` while `uid` has an active rotating-fork-storm UID latch.
    pub(crate) fn is_uid_throttled(&self, uid: u32, now_ns: u64) -> bool {
        self.uid_backpressure
            .iter()
            .any(|e| e.until_ns != 0 && e.uid == uid && now_ns <= e.until_ns)
    }

    /// Return `true` while `(uid, lineage)` or its UID fork-storm latch has active backpressure.
    pub(crate) fn is_throttled(&self, uid: u32, lineage: u64, now_ns: u64) -> bool {
        self.is_lineage_throttled(uid, lineage, now_ns) || self.is_uid_throttled(uid, now_ns)
    }

    /// Evict expired sliding-window slots and expired backpressure entries.
    pub(crate) fn clear_expired(&mut self, now_ns: u64) {
        for slot in &mut self.slots {
            if slot.count != 0 && now_ns.saturating_sub(slot.last_ts) > WINDOW_NS {
                *slot = Slot::default();
            }
        }
        for entry in &mut self.backpressure {
            if entry.lineage != 0 && now_ns > entry.until_ns {
                *entry = Backpressure::default();
            }
        }
        for entry in &mut self.uid_backpressure {
            if entry.until_ns != 0 && now_ns > entry.until_ns {
                *entry = UidBackpressure::default();
            }
        }
        for b in &mut self.uid_bursts {
            if b.count != 0 && now_ns.saturating_sub(b.last_ts) > WINDOW_NS {
                *b = UidBurst::default();
            }
        }
    }

    /// Clear all slots and backpressure latches in place.
    pub(crate) fn clear(&mut self) {
        self.slots = [Slot::default(); SLOTS];
        self.backpressure = [Backpressure::default(); SLOTS];
        self.uid_backpressure = [UidBackpressure::default(); UID_SLOTS];
        self.uid_bursts = [UidBurst::default(); UID_SLOTS];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_saving_attributes_dominant_flooder_and_preserves_benign_peers() {
        assert!(std::mem::size_of::<FloodAttributor>() <= 2048);
        let mut attr = FloodAttributor::default();
        let t0 = 10 * SECOND;
        // 40 benign lineages with 1 event each, plus 1 flooder with 50 events.
        for i in 0..40u64 {
            attr.observe(1000, 100 + i, t0 + i * 1_000_000);
        }
        for i in 0..50u64 {
            attr.observe(1000, 9999, t0 + 50_000_000 + i * 1_000_000);
        }
        let hit = attr.attribute_loss(t0 + 200_000_000);
        assert_eq!(hit, Some((1000, 9999)));
        assert!(attr.is_throttled(1000, 9999, t0 + 200_000_000));
        assert!(!attr.is_throttled(1000, 100, t0 + 200_000_000));

        // Expires cleanly after BACKPRESSURE_TTL_NS.
        attr.clear_expired(t0 + 200_000_000 + BACKPRESSURE_TTL_NS + 1);
        assert!(!attr.is_throttled(1000, 9999, t0 + 200_000_000 + BACKPRESSURE_TTL_NS + 1));
    }

    #[test]
    fn below_threshold_activity_does_not_falsely_attribute() {
        let mut attr = FloodAttributor::default();
        let t0 = 5 * SECOND;
        for i in 0..10u64 {
            attr.observe(1000, 777, t0 + i * 1_000_000);
        }
        assert_eq!(attr.attribute_loss(t0 + 100_000_000), None);
        assert!(!attr.is_throttled(1000, 777, t0 + 100_000_000));
    }
}
