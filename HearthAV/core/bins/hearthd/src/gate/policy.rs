// SPDX-License-Identifier: GPL-2.0-only
//! HearthGate decisions are local to one service generation. A denial
//! rejects this execution only. Nothing moves or unlinks the original file.
#![forbid(unsafe_code)]
use super::{Mode, Review};
use hearth_ipc::gate::Evidence;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

const SECOND: u64 = 1_000_000_000;
const DAY: u64 = 86400 * SECOND;
pub(super) const MAX_RECENT: usize = 64;
const MAX_RECENT_PER_UID: usize = 16;

#[derive(Debug, PartialEq, Eq, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Rule {
    Probe,
    Dual,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Recent {
    pub id: u64,
    pub uid: u32,
    pub pid: u32,
    pub rule: Rule,
    pub tier: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Key {
    uid: u32,
    dev: u32,
    ino: u64,
    content: [u8; 32],
    rule: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Decision {
    pub tier: u8,
    pub deny: bool,
    pub demoted: bool,
}

impl Decision {
    fn allow(tier: u8) -> Self {
        Self {
            tier,
            deny: false,
            demoted: false,
        }
    }

    fn demote() -> Self {
        Self {
            tier: 2,
            deny: false,
            demoted: true,
        }
    }
}

#[derive(Default, Clone)]
pub(super) struct Policy {
    pending: VecDeque<(Recent, Key, u64)>,
    exceptions: VecDeque<(u64, Key)>,
    suspended: VecDeque<(u64, u32, [u8; 32])>,
    last_id: u64,
}

impl Policy {
    fn prune(&mut self, at: u64) {
        self.pending
            .retain(|(_, _, seen)| at.saturating_sub(*seen) < DAY);
        self.exceptions
            .retain(|(ts, _)| at.saturating_sub(*ts) < DAY);
        self.suspended
            .retain(|(ts, ..)| at.saturating_sub(*ts) < 7 * DAY);
    }

    pub(super) fn recent(&mut self, at: u64) -> Vec<Recent> {
        self.prune(at);
        self.pending.iter().map(|(row, _, _)| *row).collect()
    }

    /// Only the authenticated administrator can reverse a previously
    /// reported heuristic denial. Two separate mistakes on the same rule
    /// suspend that heuristic for this UID for up to seven days.
    pub(super) fn reverse(&mut self, id: u64, at: u64) -> bool {
        self.prune(at);
        let Some(index) = self.pending.iter().position(|(row, _, _)| row.id == id) else {
            return false;
        };
        let Some((_, key, _)) = self.pending.remove(index) else {
            return false;
        };
        if self
            .exceptions
            .iter()
            .any(|(_, k)| k.uid == key.uid && k.rule == key.rule)
        {
            if self.suspended.len() == 256 {
                self.suspended.pop_front();
            }
            self.suspended.push_back((at, key.uid, key.rule));
        }
        if self.exceptions.len() == 256 {
            self.exceptions.pop_front();
        }
        self.exceptions.push_back((at, key));
        true
    }

    fn allocate_id(&mut self, ts_ns: u64) -> u64 {
        let mut id = ts_ns.max(1);
        if id <= self.last_id {
            id = self.last_id.saturating_add(1);
        }
        while self.pending.iter().any(|(row, _, _)| row.id == id) {
            id = id.saturating_add(1);
        }
        self.last_id = id;
        id
    }

    fn record_recent(&mut self, uid: u32, pid: u32, ts_ns: u64, dual: bool, tier: u8, key: Key) {
        // Bound pending per-UID as an LRU so one noisy UID cannot crowd out other
        // UIDs' reversal entries and capacity limits NEVER fail-open enforcement.
        if self
            .pending
            .iter()
            .filter(|(row, _, _)| row.uid == uid)
            .count()
            >= MAX_RECENT_PER_UID
        {
            if let Some(pos) = self.pending.iter().position(|(row, _, _)| row.uid == uid) {
                self.pending.remove(pos);
            }
        }
        while self.pending.len() >= MAX_RECENT {
            self.pending.pop_front();
        }
        let id = self.allocate_id(ts_ns);
        self.pending.push_back((
            Recent {
                id,
                uid,
                pid,
                rule: if dual { Rule::Dual } else { Rule::Probe },
                tier,
            },
            key,
            ts_ns,
        ));
    }

    pub(super) fn decide(
        &mut self,
        event: Review,
        mode: Mode,
        healthy: bool,
        evidence: Evidence,
    ) -> Decision {
        let (content, rule, dual) = match evidence {
            Evidence::Clear | Evidence::Cached => return Decision::allow(0),
            Evidence::Low | Evidence::Incomplete => return Decision::allow(1),
            Evidence::Review => return Decision::allow(2),
            // Inert deterministic control. Never affected by a heuristic
            // exception, scanner burst cap or telemetry demotion.
            Evidence::TestSignature => {
                return Decision {
                    tier: 4,
                    deny: mode == Mode::Enforce,
                    demoted: false,
                }
            }
            Evidence::High {
                rule,
                content,
                dual,
            } => (content, rule, dual),
        };
        let tier = if dual { 4 } else { 3 };
        if mode == Mode::Shadow {
            return Decision::allow(tier);
        }
        let Review {
            uid,
            pid,
            dev,
            ino,
            ts_ns,
        } = event;
        self.prune(ts_ns);
        let key = Key {
            uid,
            dev,
            ino,
            content,
            rule,
        };
        if !healthy
            || self.exceptions.iter().any(|(_, k)| *k == key)
            || self
                .suspended
                .iter()
                .any(|(_, u, r)| *u == uid && *r == rule)
        {
            return Decision::demote();
        }
        let deny = Decision {
            tier,
            deny: true,
            demoted: false,
        };
        if let Some(pos) = self.pending.iter().position(|(_, k, _)| *k == key) {
            if let Some((mut row, k, _)) = self.pending.remove(pos) {
                row.pid = pid;
                self.pending.push_back((row, k, ts_ns));
            }
            return deny;
        }
        // In Mode::Enforce, never fail-open on Evidence::High after a burst of
        // distinct detections; keep denying and maintain per-UID bounded LRU history.
        self.record_recent(uid, pid, ts_ns, dual, tier, key);
        deny
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(ino: u64) -> Review {
        Review {
            uid: 1200,
            pid: 42,
            dev: 5,
            ino,
            ts_ns: ino,
        }
    }

    fn high(n: u8) -> Evidence {
        Evidence::High {
            rule: [0; 32],
            content: [n; 32],
            dual: n % 2 == 1,
        }
    }

    #[test]
    fn tiers_do_not_grant_enforcement_without_explicit_policy() {
        let mut policy = Policy::default();
        for (tier, evidence) in [
            (0, Evidence::Clear),
            (0, Evidence::Cached),
            (1, Evidence::Low),
            (1, Evidence::Incomplete),
            (2, Evidence::Review),
            (3, high(0)),
            (4, high(1)),
            (4, Evidence::TestSignature),
        ] {
            assert_eq!(
                policy.decide(sample(1), Mode::Shadow, true, evidence),
                Decision::allow(tier)
            );
        }
        assert!(policy.recent(1).is_empty());
        assert!(
            policy
                .decide(sample(1), Mode::Enforce, false, high(0))
                .demoted
        );
        assert!(
            policy
                .decide(sample(2), Mode::Enforce, false, Evidence::TestSignature)
                .deny
        );
        assert!(policy.recent(2).is_empty());
    }

    #[test]
    fn reversal_is_specific_and_two_strikes_demote_one_uid_and_rule() {
        let mut policy = Policy::default();
        assert!(policy.decide(sample(1), Mode::Enforce, true, high(1)).deny);
        assert!(!policy.reverse(2, 1));
        assert!(policy.reverse(1, 2));
        assert!(!policy.reverse(1, 2));
        let changed = Review {
            ts_ns: 3,
            ..sample(1)
        };
        assert!(policy.decide(changed, Mode::Enforce, true, high(1)).demoted);
        assert!(policy.decide(changed, Mode::Enforce, true, high(2)).deny);
        assert!(policy.reverse(3, 4));
        assert!(
            policy
                .decide(sample(5), Mode::Enforce, true, high(3))
                .demoted
        );
        assert!(
            policy
                .decide(
                    Review {
                        uid: 1201,
                        ..sample(6)
                    },
                    Mode::Enforce,
                    true,
                    high(3)
                )
                .deny
        );
        let other = Evidence::High {
            rule: [1; 32],
            content: [1; 32],
            dual: false,
        };
        assert!(policy.decide(sample(7), Mode::Enforce, true, other).deny);
        assert!(
            policy
                .decide(sample(8), Mode::Enforce, true, Evidence::TestSignature)
                .deny
        );
        assert!(
            policy
                .decide(sample(7 * DAY + 4), Mode::Enforce, true, high(3))
                .deny
        );
    }

    #[test]
    fn high_evidence_never_fails_open_under_burst_and_pending_is_per_uid_lru() {
        let mut policy = Policy::default();
        // One noisy UID dropping 100 distinct malicious files must ALWAYS be denied
        // (never fail-open after 5 detections or when pending reaches MAX_RECENT).
        for n in 1..=100u64 {
            let d = policy.decide(sample(n), Mode::Enforce, true, high((n % 250) as u8));
            assert!(d.deny, "file {n} must still be denied");
            assert!(!d.demoted, "file {n} must not be demoted");
        }
        let recent = policy.recent(100);
        assert_eq!(recent.len(), MAX_RECENT_PER_UID);
        assert_eq!(recent.first().map(|r| r.id), Some(85));
        assert_eq!(recent.last().map(|r| r.id), Some(100));

        // Another UID retains its own reversal entries without being evicted by UID 1200.
        let mut other_uid = sample(101);
        other_uid.uid = 1201;
        assert!(policy.decide(other_uid, Mode::Enforce, true, high(1)).deny);
        for n in 102..=150u64 {
            assert!(policy.decide(sample(n), Mode::Enforce, true, high(1)).deny);
        }
        assert!(policy.recent(150).iter().any(|r| r.uid == 1201));

        // Across many UIDs, total pending never exceeds MAX_RECENT and still denies.
        for u in 0..80u32 {
            let ev = Review {
                uid: 1300 + u,
                ts_ns: 200 + u64::from(u),
                ..sample(200 + u64::from(u))
            };
            assert!(policy.decide(ev, Mode::Enforce, true, high(0)).deny);
        }
        assert_eq!(policy.recent(300).len(), MAX_RECENT);
        assert!(policy.recent(300 + DAY + 1).is_empty());
    }
}
