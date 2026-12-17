// SPDX-License-Identifier: GPL-2.0-only
//! Bounded process and artifact graph. Every join is tenant scoped, and a
//! cached artifact is evidence only. A task name can never reduce risk.
use crate::rules::{Rule, RULE_COUNT};
use hearth_abi::{Class, Event, Kind, SECOND};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::hash::Hash;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

const PROCESS_LIMIT: usize = 16384;
const ARTIFACT_LIMIT: usize = 16384;
const PROCESS_IDLE: u64 = 300 * SECOND;
const ORIGIN_WINDOW: u64 = 900 * SECOND;
const DOCUMENT_COUNT: usize = 5;
pub const CREDENTIAL_WINDOW: u64 = 30 * SECOND;
const COOLDOWN: u64 = 60 * SECOND;
const HALF_LIFE: u64 = 6 * 3600 * SECOND;

#[derive(Default)]
struct Lru<K, V> {
    rows: HashMap<K, (u64, V)>,
    queue: BTreeSet<(u64, K)>,
    order: u64,
}
impl<K: Hash + Ord + Copy, V> Lru<K, V> {
    fn remove(&mut self, key: K) -> Option<V> {
        let (ticket, v) = self.rows.remove(&key)?;
        self.queue.remove(&(ticket, key));
        Some(v)
    }
    fn insert(&mut self, key: K, v: V, limit: usize) -> Option<V> {
        self.remove(key);
        let evicted = if self.rows.len() >= limit {
            let (_, old) = self.queue.pop_first().unwrap();
            self.rows.remove(&old).map(|r| r.1)
        } else {
            None
        };
        self.order = self.order.wrapping_add(1);
        self.rows.insert(key, (self.order, v));
        self.queue.insert((self.order, key));
        evicted
    }
}

pub fn recent(now: u64, when: u64, window: u64) -> bool {
    when != 0 && now >= when && now - when <= window
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Potential {
    since: u64,
    value: f32,
}
impl Potential {
    pub fn value(&self, ts: u64, persistent: bool) -> f32 {
        if ts < self.since {
            return 0.;
        }
        let half = if persistent { 4 * HALF_LIFE } else { HALF_LIFE };
        self.value * (-((ts - self.since) as f32) / (half as f32)).exp2()
    }
    pub fn add(&mut self, ts: u64, amount: f32) {
        if ts >= self.since {
            *self = Self {
                since: ts,
                value: self.value(ts, false) + amount,
            }
        }
    }
    pub fn inherit(&mut self, ts: u64, source: f32) {
        if ts >= self.since && self.value(ts, false) < 0.7 * source {
            *self = Self {
                since: ts,
                value: 0.7 * source,
            }
        }
    }
}

#[derive(Default, Clone)]
struct Exposure {
    ts: u64,
    // A helper inherits this observation, not future reads by its parent.
    cooldowns: Arc<Mutex<[u64; RULE_COUNT]>>,
}

#[derive(Debug, Copy, Clone, Default, Eq, PartialEq, Hash, PartialOrd, Ord)]
struct FileId {
    uid: u32,
    dev: u32,
    ino: u64,
    generation: u32,
}

fn file(e: &Event) -> FileId {
    FileId {
        uid: e.uid,
        dev: e.dev,
        ino: e.ino,
        generation: e.generation,
    }
}

#[derive(Default, Clone, Copy)]
pub struct Artifact {
    ts: u64,
    from_source: bool,
    potential: Potential,
    persistent: bool,
}

#[derive(Default)]
pub struct Lineage {
    pub id: u64,
    pub origin: u64,
    exposure: Option<Exposure>,
    documents: VecDeque<(FileId, u64)>,
    cooldowns: Arc<Mutex<[u64; RULE_COUNT]>>,
    pub unsafe_lineage: Arc<AtomicBool>,
    pub last_rule: [u64; RULE_COUNT],
    pub last_major: u64,
    pub last_quiet: u64,
    pub potential: Potential,
    pub previous: [u8; 2],
    pub last_event: u64,
}

impl Lineage {
    pub fn expose(&mut self, ts: u64) {
        if self.exposure.as_ref().is_none_or(|obs| obs.ts < ts) {
            self.exposure = Some(Exposure {
                ts,
                cooldowns: self.cooldowns.clone(),
            });
        }
    }
    pub fn exposed(&self, ts: u64) -> bool {
        self.exposure
            .as_ref()
            .is_some_and(|obs| recent(ts, obs.ts, CREDENTIAL_WINDOW))
    }
    pub fn burst(&mut self, e: &Event) -> bool {
        if e.ino == 0 || self.documents.back().is_some_and(|(_, ts)| e.ts < *ts) {
            return false;
        }
        let id = file(e);
        self.documents.retain(|(item, _)| *item != id);
        self.documents.push_back((id, e.ts));
        if self.documents.len() > DOCUMENT_COUNT {
            self.documents.pop_front();
        }
        self.documents.len() == DOCUMENT_COUNT && recent(e.ts, self.documents[0].1, 2 * SECOND)
    }
    pub fn report(&mut self, rule: Rule, ts: u64) -> bool {
        let index = rule as usize;
        self.last_rule[index] = self.last_rule[index].max(ts);
        let shared = if matches!(rule, Rule::CredentialEgress | Rule::CredentialDns) {
            self.exposure
                .as_ref()
                .map(|obs| &obs.cooldowns)
                .unwrap_or(&self.cooldowns)
        } else {
            &self.cooldowns
        };
        let mut reports = shared.lock().unwrap();
        if reports[index] != 0 && ts.saturating_sub(reports[index]) < COOLDOWN {
            return false;
        }
        reports[index] = ts;
        true
    }
    pub fn exclude(&self) {
        self.unsafe_lineage.store(true, Ordering::Relaxed)
    }
}

#[derive(Clone, Copy, Default)]
pub struct Activity {
    pub interpreter: u64,
    pub download: u64,
    pub input: u64,
    pub runtime_risk: u64,
    pub signals: [u64; 20],
}

#[derive(Default)]
pub struct Process {
    pub external: crate::declarative::Tracker,
    seen: u64,
    pub lineage: Arc<Mutex<Lineage>>,
    pub activity: Activity,
    pub actor_role: u16,
    pub identified: bool,
    pub known_birth: bool,
    pub parent_role: u16,
    pub ephemeral: bool,
    pub package: Option<crate::packages::Image>,
}

#[derive(Default)]
pub struct Graph {
    processes: Lru<(u32, u32, u64, u32), Process>,
    artifacts: Lru<FileId, Artifact>,
    serial: u64,
}

impl Graph {
    pub fn is_cold(&self) -> bool {
        self.serial == 0
    }
    fn discard(proc: Process) {
        // Under pressure, pending training from this lineage must be dropped.
        proc.lineage.lock().unwrap().exclude();
    }

    pub fn exit(&mut self, e: &Event) {
        self.processes.remove((e.uid, e.pid, e.start, e.zone_id));
    }

    pub fn begin(&mut self, e: &Event) -> Process {
        let mut dormant = Potential::default();
        if let Some(mut p) = self.processes.remove((e.uid, e.pid, e.start, e.zone_id)) {
            if e.ts.saturating_sub(p.seen) <= PROCESS_IDLE {
                p.seen = p.seen.max(e.ts);
                return p;
            }
            dormant = p.lineage.lock().unwrap().potential;
            Self::discard(p);
        }
        self.serial = self.serial.wrapping_add(1);
        let mut child = Process {
            seen: e.ts,
            known_birth: e.kind == Kind::Fork,
            ..Process::default()
        };
        let mut family = Lineage {
            id: self.serial,
            potential: dormant,
            ..Lineage::default()
        };
        let mut inherited = false;
        if let Some((_, parent)) = self
            .processes
            .rows
            .get(&(e.uid, e.ppid, e.pstart, e.zone_id))
        {
            if recent(e.ts, parent.seen, PROCESS_IDLE) {
                child.parent_role = parent.actor_role;
                let source = parent.lineage.lock().unwrap();
                if source.origin != 0 && source.origin <= e.ts {
                    child.lineage = parent.lineage.clone();
                    child.activity.download = parent.activity.download;
                    inherited = true;
                } else {
                    if source.exposed(e.ts) {
                        family.exposure = source.exposure.clone()
                    }
                    family
                        .potential
                        .inherit(e.ts, source.potential.value(e.ts, false));
                    if source.unsafe_lineage.load(Ordering::Relaxed) {
                        family.exclude()
                    }
                }
                if e.kind == Kind::Fork {
                    child.activity.interpreter = parent.activity.interpreter;
                    child.activity.input = parent.activity.input;
                    child.activity.signals = parent.activity.signals;
                    child.actor_role = parent.actor_role;
                    child.identified = parent.identified;
                    child.ephemeral = parent.ephemeral;
                    child.package = parent.package;
                }
            }
        }
        if !inherited {
            child.lineage = Arc::new(Mutex::new(family))
        }
        child
    }
    pub fn lookup(&mut self, e: &Event, family: &mut Lineage) -> bool {
        if !matches!(e.kind, Kind::Exec | Kind::Open) || e.ino == 0 {
            return false;
        }
        let key = file(e);
        if let Some(item) = self.artifacts.remove(key) {
            if e.ts.saturating_sub(item.ts) > ORIGIN_WINDOW && !item.persistent {
                return false;
            }
            self.artifacts.insert(key, item, ARTIFACT_LIMIT);
            if e.kind == Kind::Exec {
                family
                    .potential
                    .inherit(e.ts, item.potential.value(e.ts, item.persistent))
            }
            return item.from_source && recent(e.ts, item.ts, ORIGIN_WINDOW);
        }
        false
    }
    pub fn finish(&mut self, e: &Event, process: Process, from_source: bool) {
        if e.reason == hearth_abi::Reason::None
            && e.ino != 0
            && matches!(e.kind, Kind::Write | Kind::Rename)
            && !matches!(e.class, Class::Credential | Class::SensitivePersistence)
        {
            let key = file(e);
            let potential = process.lineage.lock().unwrap().potential;
            if (from_source || potential.value(e.ts, false) > 0.)
                && self
                    .artifacts
                    .rows
                    .get(&key)
                    .is_none_or(|(_, old)| old.ts <= e.ts)
            {
                self.artifacts.insert(
                    key,
                    Artifact {
                        ts: e.ts,
                        from_source,
                        potential,
                        persistent: e.class == Class::Persistence,
                    },
                    ARTIFACT_LIMIT,
                );
            }
        }
        if let Some(old) =
            self.processes
                .insert((e.uid, e.pid, e.start, e.zone_id), process, PROCESS_LIMIT)
        {
            Self::discard(old)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_decay_and_damping() {
        let mut parent = Potential::default();
        parent.add(1, 10.);
        assert_eq!(parent.value(1 + HALF_LIFE, false), 5.);
        assert_eq!(parent.value(1 + 4 * HALF_LIFE, true), 5.);
        let mut child = Potential::default();
        child.inherit(1 + HALF_LIFE, parent.value(1 + HALF_LIFE, false));
        assert_eq!(child.value(1 + HALF_LIFE, false), 3.5);
        assert_eq!(child.value(1, false), 0.);
    }
    #[test]
    fn eviction_keeps_order_bounded() {
        let mut m = Lru::default();
        for i in 0..1000 {
            m.insert(i % 7, i, 3);
            m.insert(i % 7, i, 3);
        }
        assert_eq!(m.queue.len(), 3);
        assert_eq!(m.rows.len(), 3);
    }
}
