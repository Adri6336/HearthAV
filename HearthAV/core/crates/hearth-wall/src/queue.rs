// SPDX-License-Identifier: GPL-2.0-only
//! Separate queues preserve action capacity during a flood of advisories.
//! Within a full queue, evict from the heaviest tenant at the lowest rank.
use crate::{identity::Task, slots::Slots, Decision, Level, Stats};
use hearth_abi::{WallTarget, SECOND};
use std::collections::{BTreeMap, VecDeque};

const PER_LEVEL: usize = 64;

#[derive(PartialEq, Eq, Hash)]
struct Duplicate {
    task: Task,
    cgroup: u64,
    rule: &'static str,
    proposed: Level,
    level: Level,
    target: Option<WallTarget>,
}

#[derive(Default)]
pub(super) struct Queue {
    freeze: VecDeque<Decision>,
    sever: VecDeque<Decision>,
    throttle: VecDeque<Decision>,
    observe: VecDeque<Decision>,
    cooldown: Slots<Duplicate, u64, 4096>,
}

fn tenant(d: &Decision) -> (u32, u64) {
    (d.uid, d.cgroup)
}

/// Sort shadow reviews by the proposal. Actual actions are always served
/// before reviews. The proposal alone never takes a reserved action slot.
fn rank(d: &Decision) -> Level {
    if d.level == Level::Observe {
        d.proposed
    } else {
        d.level
    }
}

fn make_room(lane: &mut VecDeque<Decision>, next: &Decision, stats: &mut Stats) -> bool {
    if lane.len() < PER_LEVEL {
        return true;
    }
    let Some(lowest) = lane.back().map(rank) else {
        return false;
    };
    if rank(next) < lowest {
        return false;
    }
    let mut counts = BTreeMap::new();
    for d in lane.iter().rev().take_while(|d| rank(d) == lowest) {
        *counts.entry(tenant(d)).or_insert(0usize) += 1;
    }
    let most = counts.values().copied().max().unwrap_or_default();
    let own = counts.get(&tenant(next)) == Some(&most);
    let victim = lane.iter().position(|d| {
        rank(d) == lowest
            && counts.get(&tenant(d)) == Some(&most)
            && (!own || tenant(d) == tenant(next))
    });
    let Some(index) = victim else { return false };
    lane.remove(index);
    stats.evicted = stats.evicted.saturating_add(1);
    true
}

impl Queue {
    /// One pending response per exact target. Promoting a flow must neither
    /// be hidden by a prior cooldown nor leave an older downgrade behind.
    fn coalesce(&mut self, next: &Decision, stats: &mut Stats) -> bool {
        let Some(target) = next.target else {
            return true;
        };
        if next.level == Level::Freeze && self.freeze.iter().any(|d| tenant(d) == tenant(next)) {
            return false;
        }
        for lane in [&mut self.freeze, &mut self.sever, &mut self.throttle] {
            if let Some(index) = lane.iter().position(|d| d.target == Some(target)) {
                if lane
                    .get(index)
                    .is_some_and(|d| d.level > next.level || d.ts > next.ts)
                {
                    return false;
                }
                lane.remove(index);
                stats.suppressed = stats.suppressed.saturating_add(1);
                break;
            }
        }
        true
    }

    pub fn push(&mut self, next: Decision, stats: &mut Stats) {
        if next.level == Level::Pass {
            return;
        }
        let duplicate = Duplicate {
            task: Task {
                uid: next.uid,
                pid: next.pid,
                start: next.start,
            },
            cgroup: next.cgroup,
            rule: next.rule,
            proposed: next.proposed,
            level: next.level,
            target: next.target,
        };
        // Repeat recommendations must be able to renew a short-lived action.
        let hold = if next.level == Level::Observe {
            60 * SECOND
        } else {
            SECOND
        };
        if self
            .cooldown
            .get(&duplicate)
            .is_some_and(|ts| next.ts <= ts.saturating_add(hold))
            || !self.coalesce(&next, stats)
        {
            stats.suppressed = stats.suppressed.saturating_add(1);
            return;
        }
        let lane = match next.level {
            Level::Freeze => &mut self.freeze,
            Level::Sever => &mut self.sever,
            Level::Throttle => &mut self.throttle,
            Level::Observe => &mut self.observe,
            Level::Pass => return,
        };
        if !make_room(lane, &next, stats) {
            stats.suppressed = stats.suppressed.saturating_add(1);
            return;
        }
        if let Some(ts) = self
            .cooldown
            .entry(duplicate, &mut stats.state_evictions, || 0)
        {
            *ts = next.ts;
        }
        if next.level == Level::Observe && lane.back().is_some_and(|d| rank(d) < rank(&next)) {
            let index = lane
                .iter()
                .position(|d| rank(d) < rank(&next))
                .unwrap_or(lane.len());
            lane.insert(index, next);
        } else {
            lane.push_back(next);
        }
    }

    pub fn pop(&mut self) -> Option<Decision> {
        self.freeze
            .pop_front()
            .or_else(|| self.sever.pop_front())
            .or_else(|| self.throttle.pop_front())
            .or_else(|| self.observe.pop_front())
    }

    pub fn clear(&mut self) {
        self.freeze.clear();
        self.sever.clear();
        self.throttle.clear();
        self.observe.clear();
        self.cooldown.clear();
    }

    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        self.cooldown.bytes()
            + PER_LEVEL * 4 * (std::mem::size_of::<Decision>() + 16 * std::mem::size_of::<&str>())
    }
}
