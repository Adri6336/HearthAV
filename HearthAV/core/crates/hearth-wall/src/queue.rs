// SPDX-License-Identifier: GPL-2.0-only
//! Separate queues preserve action capacity during a flood of advisories.
//! Within a full queue, replace an entry belonging to the heaviest cgroup.
use crate::{identity::Task, recent, slots::Slots, Decision, Level, Stats};
use hearth_abi::{WallTarget, SECOND};
use std::collections::{BTreeMap, VecDeque};

const PER_LEVEL: usize = 64;

#[derive(PartialEq, Eq, Hash)]
struct Duplicate {
    task: Task,
    rule: &'static str,
    proposed: Level,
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

impl Queue {
    pub fn push(&mut self, next: Decision, stats: &mut Stats) {
        let lane = match next.level {
            Level::Freeze => &mut self.freeze,
            Level::Sever => &mut self.sever,
            Level::Throttle => &mut self.throttle,
            Level::Observe => &mut self.observe,
            Level::Pass => return,
        };
        let duplicate = Duplicate {
            task: Task {
                uid: next.uid,
                pid: next.pid,
                start: next.start,
            },
            rule: next.rule,
            proposed: next.proposed,
            target: next.target,
        };
        let now = next.ts;
        let last = self
            .cooldown
            .entry(duplicate, &mut stats.state_evictions, || 0);
        // Repeat recommendations must be able to renew a short-lived action.
        let hold = if next.level == Level::Observe {
            60 * SECOND
        } else {
            SECOND
        };
        if last.as_ref().is_some_and(|ts| recent(now, **ts, hold)) {
            stats.suppressed = stats.suppressed.saturating_add(1);
            return;
        }
        if next.level == Level::Freeze && lane.iter().any(|d| tenant(d) == tenant(&next)) {
            stats.suppressed = stats.suppressed.saturating_add(1);
            return;
        }
        if lane.len() == PER_LEVEL {
            let mut counts = BTreeMap::new();
            for d in lane.iter() {
                *counts.entry(tenant(d)).or_insert(0usize) += 1;
            }
            let most = counts.values().copied().max().unwrap_or_default();
            let incoming = counts.get(&tenant(&next)).copied().unwrap_or_default();
            if incoming == most && counts.len() > 1 {
                // Preserve other groups' rows even when all counts tie.
                if let Some(index) = lane.iter().position(|d| tenant(d) == tenant(&next)) {
                    lane.remove(index);
                }
            } else if let Some(index) = lane
                .iter()
                .position(|d| counts.get(&tenant(d)) == Some(&most))
            {
                lane.remove(index);
            }
            if lane.len() == PER_LEVEL {
                lane.pop_front();
            }
            stats.evicted = stats.evicted.saturating_add(1);
        }
        if let Some(ts) = last {
            *ts = now;
        }
        lane.push_back(next);
    }

    pub fn pop(&mut self) -> Option<Decision> {
        self.freeze
            .pop_front()
            .or_else(|| self.sever.pop_front())
            .or_else(|| self.throttle.pop_front())
            .or_else(|| self.observe.pop_front())
    }

    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        self.cooldown.bytes()
            + PER_LEVEL * 4 * (std::mem::size_of::<Decision>() + 16 * std::mem::size_of::<&str>())
    }
}
