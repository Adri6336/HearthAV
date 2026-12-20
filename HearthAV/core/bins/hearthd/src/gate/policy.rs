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
const BURST: u64 = 300 * SECOND;
pub(super) const MAX_RECENT: usize = 64;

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
    pending: VecDeque<(Recent, Key)>,
    exceptions: VecDeque<(u64, Key)>,
    suspended: VecDeque<(u64, u32, [u8; 32])>,
    burst: VecDeque<(u64, u32)>,
}

impl Policy {
    fn prune(&mut self, at: u64) {
        self.pending
            .retain(|(row, _)| at.saturating_sub(row.id) < DAY);
        self.exceptions
            .retain(|(ts, _)| at.saturating_sub(*ts) < DAY);
        self.suspended
            .retain(|(ts, ..)| at.saturating_sub(*ts) < 7 * DAY);
        self.burst.retain(|(ts, _)| at.saturating_sub(*ts) < BURST);
    }

    pub(super) fn recent(&mut self, at: u64) -> Vec<Recent> {
        self.prune(at);
        self.pending.iter().map(|(row, _)| *row).collect()
    }

    /// Only the authenticated administrator can reverse a previously
    /// reported heuristic denial. Two separate mistakes on the same rule
    /// suspend that heuristic for this UID for up to seven days.
    pub(super) fn reverse(&mut self, id: u64, at: u64) -> bool {
        self.prune(at);
        let Some(index) = self.pending.iter().position(|(row, _)| row.id == id) else {
            return false;
        };
        let Some((_, key)) = self.pending.remove(index) else {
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
        if let Some((row, _)) = self.pending.iter_mut().find(|(_, k)| *k == key) {
            // Repeated launches of one file neither consume the burst
            // budget nor turn a denial into a bypass after five retries.
            row.pid = pid;
            return deny;
        }
        if self.pending.len() >= MAX_RECENT
            || self.burst.len() >= 32
            || self.burst.iter().filter(|(_, u)| *u == uid).count() >= 5
            || ts_ns == 0
            || self.pending.iter().any(|(row, _)| row.id == ts_ns)
        {
            return Decision::demote();
        }
        self.burst.push_back((ts_ns, uid));
        self.pending.push_back((
            Recent {
                id: ts_ns,
                uid,
                pid,
                rule: if dual { Rule::Dual } else { Rule::Probe },
                tier,
            },
            key,
        ));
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
    fn host_burst_and_recent_capacity_demote_only_new_heuristics() {
        let mut policy = Policy::default();
        let event = |n: u32, at: u64| Review {
            uid: 1100 + n % 32,
            ts_ns: at,
            ..sample(u64::from(n))
        };
        for n in 1..=32 {
            assert!(
                policy
                    .decide(event(n, u64::from(n)), Mode::Enforce, true, high(0))
                    .deny
            );
        }
        assert!(
            policy
                .decide(event(33, 33), Mode::Enforce, true, high(0))
                .demoted
        );
        for n in 33..=64 {
            assert!(
                policy
                    .decide(event(n, BURST + u64::from(n)), Mode::Enforce, true, high(1))
                    .deny
            );
        }
        let now = 2 * BURST + 65;
        assert_eq!(policy.recent(now).len(), MAX_RECENT);
        assert!(
            policy
                .decide(event(65, now), Mode::Enforce, true, high(1))
                .demoted
        );
        assert!(
            policy
                .decide(event(1, now + 1), Mode::Enforce, true, high(0))
                .deny
        );
        assert!(
            policy
                .decide(
                    event(66, now + 2),
                    Mode::Enforce,
                    true,
                    Evidence::TestSignature
                )
                .deny
        );
        assert!(policy.reverse(1, now + 3));
        assert!(
            policy
                .decide(event(65, now + 4), Mode::Enforce, true, high(1))
                .deny
        );
    }

    #[test]
    fn burst_is_bounded_by_distinct_files_and_expires() {
        let mut policy = Policy::default();
        for n in 1..=5 {
            assert!(policy.decide(sample(n), Mode::Enforce, true, high(0)).deny);
        }
        for _ in 0..10 {
            assert!(policy.decide(sample(1), Mode::Enforce, true, high(0)).deny);
        }
        assert!(
            policy
                .decide(sample(6), Mode::Enforce, true, high(0))
                .demoted
        );
        assert!(
            policy
                .decide(sample(BURST + 1), Mode::Enforce, true, high(0))
                .deny
        );
        assert!(policy.recent(BURST + DAY + 1).is_empty());
    }
}
