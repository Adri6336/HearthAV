// SPDX-License-Identifier: GPL-2.0-only
//! Two-hour evidence from exact flows, process families and supervised jobs.
//! Prior facts may increase the review priority only. A related observation
//! can never authorize an action on a different socket or healthy sibling.
use crate::{
    identity::{Actor, Family, Subject},
    policy::{Evidence, Signal},
    recent,
    slots::Slots,
    Flow, Hints, Stats,
};
use hearth_abi::{Event, WallSample, AGENT, SECOND};
use std::net::IpAddr;

const HINT_WINDOW: u64 = 10 * SECOND;
type Destination = (Subject, IpAddr, u16, u8);

const WINDOW: u64 = 2 * 3600 * SECOND;

#[derive(Default)]
pub(super) struct History {
    hints: Slots<Destination, (u64, Hints), 1024>,
    flows: Slots<Flow, Record, 2048>,
    families: Slots<Family, Record, 2048>,
    jobs: Slots<(u32, u64, u32), Record, 2048>,
}

#[derive(Clone, Copy)]
struct Mark {
    ts: u64,
    signal: Signal,
}

#[derive(Default)]
struct Record {
    protocol: Option<Mark>,
    behavior: Option<Mark>,
    endpoint: Option<Mark>,
}

pub(super) struct Related {
    pub reason: &'static str,
    pub signal: Signal,
}

impl Record {
    fn add(&mut self, now: u64, fresh: Evidence) {
        for (slot, new) in [
            (&mut self.protocol, fresh.protocol),
            (&mut self.behavior, fresh.behavior),
            (&mut self.endpoint, fresh.endpoint),
        ] {
            if let Some(signal) = new.filter(|s| s.weight >= 25) {
                if slot.is_none_or(|prior| prior.ts < now) {
                    *slot = Some(Mark { ts: now, signal });
                }
            }
        }
    }

    fn prior(&self, now: u64, fresh: Evidence) -> Option<Signal> {
        [
            (self.behavior, fresh.behavior),
            (self.protocol, fresh.protocol),
            (self.endpoint, fresh.endpoint),
        ]
        .into_iter()
        .filter_map(|(mark, current)| {
            mark.filter(|m| current.is_none() && recent(now, m.ts, WINDOW))
        })
        .max_by_key(|m| m.ts)
        .map(|m| m.signal)
    }
}

impl History {
    pub fn take_hint(&mut self, subject: Subject, e: &Event) -> Option<Hints> {
        let key = (subject, e.destination()?.to_canonical(), e.port, e.protocol);
        let (ts, pending) = self.hints.get_mut(&key)?;
        recent(e.ts, *ts, HINT_WINDOW).then(|| std::mem::take(pending))
    }

    fn publish(&mut self, a: Actor, s: &WallSample, hints: Hints, stats: &mut Stats) {
        if !a.attributed || s.ingress || hints == Hints::default() {
            return;
        }
        let key = (Subject::for_sample(a, s), s.remote, s.port, s.protocol);
        if let Some((ts, pending)) =
            self.hints
                .entry(key, &mut stats.state_evictions, Default::default)
        {
            // A busy flow cannot repeatedly add the same weak context.
            if s.ts >= *ts && !recent(s.ts, *ts, HINT_WINDOW) {
                *ts = s.ts;
                *pending = hints;
            }
        }
    }

    pub fn correlate(
        &mut self,
        a: Actor,
        ts: u64,
        packet: Option<&WallSample>,
        fresh: Evidence,
        stats: &mut Stats,
    ) -> Option<Related> {
        // No side effects on a normal packet. A previously suspicious family
        // cannot manufacture a new alert in the absence of a current signal.
        if (fresh.protocol.is_none() && fresh.behavior.is_none() && fresh.endpoint.is_none())
            || a.role.protected()
            || a.family.cgroup == 0
            || a.family.lineage == 0
        {
            return None;
        }
        if let Some(s) = packet {
            self.publish(a, s, fresh.hints(), stats);
        }
        let flow = packet.map(|s| Flow::new(a, s));
        let job = packet
            .filter(|s| s.zone_id != 0 && s.taint_flags & AGENT != 0 && s.cgroup > 1)
            .map(|s| (s.uid, s.cgroup, s.zone_id));
        let prior = [
            (flow.and_then(|id| self.flows.get(&id)), "wall.related_flow"),
            (self.families.get(&a.family), "wall.related_lineage"),
            (job.and_then(|id| self.jobs.get(&id)), "wall.related_job"),
        ]
        .into_iter()
        .find_map(|(row, reason)| {
            Some(Related {
                reason,
                signal: row?.prior(ts, fresh)?,
            })
        });

        // Carry only original observations. Replaying a prior mark must
        // never reset its TTL or propagate it into a new flow.
        if let Some(id) = flow {
            self.flows
                .entry(id, &mut stats.state_evictions, Record::default)?
                .add(ts, fresh);
        }
        self.families
            .entry(a.family, &mut stats.state_evictions, Record::default)?
            .add(ts, fresh);
        if let Some(id) = job {
            self.jobs
                .entry(id, &mut stats.state_evictions, Record::default)?
                .add(ts, fresh);
        }
        prior
    }

    pub fn clear(&mut self) {
        self.flows.clear();
        self.families.clear();
        self.jobs.clear();
        self.hints.clear();
    }

    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        self.flows.bytes() + self.families.bytes() + self.jobs.bytes() + self.hints.bytes()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{identity::Identity, tests::sample, Level, Mode};

    const PROTOCOL: Signal = Signal::new("wall.ssh_on_web", 36);
    const ENDPOINT: Signal = Signal::new("wall.cloud_metadata", 48);

    fn record(history: &mut History, s: &WallSample, fresh: Evidence) -> Option<Related> {
        history.correlate(
            Identity::default().sample(s),
            s.ts,
            Some(s),
            fresh,
            &mut Stats::default(),
        )
    }

    #[test]
    fn related_marks_require_an_independent_current_observation_and_expire() {
        let mut h = History::default();
        let mut s = sample();
        let protocol = Evidence {
            protocol: Some(PROTOCOL),
            ..Evidence::default()
        };
        let endpoint = Evidence {
            endpoint: Some(ENDPOINT),
            ..Evidence::default()
        };
        assert!(record(&mut h, &s, protocol).is_none());
        assert!(record(&mut h, &s, Evidence::default()).is_none());
        s.ts -= 1;
        assert!(record(&mut h, &s, endpoint).is_none());
        s.ts += 2;
        let prior = record(&mut h, &s, endpoint).unwrap();
        assert_eq!(prior.reason, "wall.related_flow");
        let actor = Identity::default().sample(&s);
        let d = endpoint
            .decide(Mode::Strict, actor, s.ts, Some(&s), Some(prior))
            .unwrap();
        assert_eq!(d.proposed, Level::Sever);
        assert_eq!(d.level, Level::Observe);
        assert!(d.target.is_none());
        assert_eq!(
            d.factors,
            [
                "wall.cloud_metadata",
                "wall.related_flow",
                "wall.ssh_on_web"
            ]
        );
        s.ts += WINDOW;
        assert!(record(&mut h, &s, endpoint).is_none());
    }

    #[test]
    fn related_job_needs_a_supervised_tenant() {
        let mut h = History::default();
        let mut s = sample();
        s.zone_id = 7;
        s.taint_flags = AGENT;
        let fresh = Evidence {
            endpoint: Some(ENDPOINT),
            ..Evidence::default()
        };
        let p = Evidence {
            protocol: Some(PROTOCOL),
            ..Evidence::default()
        };
        assert!(record(&mut h, &s, p).is_none());
        s.ts += SECOND;
        s.cookie += 1;
        assert_eq!(
            record(&mut h, &s, fresh).unwrap().reason,
            "wall.related_lineage"
        );
        s.lineage += 1;
        assert_eq!(
            record(&mut h, &s, fresh).unwrap().reason,
            "wall.related_job"
        );
        for i in 0..4 {
            let mut other = s.clone();
            match i {
                0 => other.zone_id += 1,
                1 => other.cgroup += 1,
                2 => other.uid += 1,
                _ => other.taint_flags = 0,
            }
            assert!(record(&mut h, &other, fresh).is_none());
        }
    }
}
