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
// One full reader batch can separate a packet verdict from its process exit.
const EXIT_LIMIT: usize = 1024;
const ARTIFACT_LIMIT: usize = 16384;
const EVICT_SCAN_WINDOW: usize = 64;
const PROCESS_IDLE: u64 = 300 * SECOND;
const ORIGIN_WINDOW: u64 = 900 * SECOND;
const CRED_ARTIFACT_TTL: u64 = 900 * SECOND;
const DOCUMENT_COUNT: usize = 20;
const SLOW_DOCUMENT_COUNT: usize = 80;
const SLOW_DOCUMENT_WINDOW: u64 = 120 * SECOND;
pub const CREDENTIAL_WINDOW: u64 = 30 * SECOND;
pub const INTERPRETER_CREDENTIAL_WINDOW: u64 = 180 * SECOND;
pub const TAINTED_CREDENTIAL_WINDOW: u64 = 600 * SECOND;
pub const LONG_FUSION_WINDOW: u64 = 30 * 60 * SECOND;
const AI_CADENCE_WINDOW: u64 = 2 * SECOND;
const AI_STEP_MAX_DT: u64 = 250_000_000;
const COOLDOWN: u64 = 60 * SECOND;
const HALF_LIFE: u64 = 6 * 3600 * SECOND;

#[derive(Default)]
struct Lru<K, V> {
    // Count this head against the limit. Consecutive records for one
    // process or file need no hash table or ordered-tree updates.
    head: Option<(K, V)>,
    rows: HashMap<K, (u64, V)>,
    queue: BTreeSet<(u64, K)>,
    order: u64,
}
impl<K: Hash + Ord + Copy, V> Lru<K, V> {
    fn peek(&self, key: K) -> Option<&V> {
        match &self.head {
            Some((id, value)) if *id == key => Some(value),
            _ => self.rows.get(&key).map(|(_, value)| value),
        }
    }
    fn remove(&mut self, key: K) -> Option<V> {
        if self.head.as_ref().is_some_and(|(id, _)| *id == key) {
            return self.head.take().map(|(_, value)| value);
        }
        let (ticket, v) = self.rows.remove(&key)?;
        self.queue.remove(&(ticket, key));
        Some(v)
    }
    fn insert(&mut self, key: K, v: V, limit: usize) -> Option<V> {
        self.insert_with_risk(key, v, limit, |_| 0)
    }
    fn insert_with_risk<F>(&mut self, key: K, v: V, limit: usize, risk: F) -> Option<V>
    where
        F: Fn(&V) -> u8,
    {
        self.remove(key);
        self.insert_new_with_risk(key, v, limit, risk)
    }
    /// Bounded risk-weighted LRU eviction: scan up to `EVICT_SCAN_WINDOW`
    /// oldest entries and evict the oldest clean/unexposed (tier 0) entry first,
    /// falling back to the lowest-risk entry within the scan window.
    fn insert_new_with_risk<F>(&mut self, key: K, v: V, limit: usize, risk: F) -> Option<V>
    where
        F: Fn(&V) -> u8,
    {
        debug_assert!(self.peek(key).is_none());
        // The displaced head becomes newest in the ordered remainder.
        let (key, v) = self.head.replace((key, v))?;
        if limit == 1 {
            return Some(v);
        }
        let evicted = if self.rows.len() + 1 >= limit {
            let mut candidate: Option<(u8, u64, K)> = None;
            for &(ticket, old_key) in self.queue.iter().take(EVICT_SCAN_WINDOW) {
                let tier = self.rows.get(&old_key).map_or(0, |(_, val)| risk(val));
                if tier == 0 {
                    candidate = Some((0, ticket, old_key));
                    break;
                }
                if candidate.is_none_or(|(best_tier, _, _)| tier < best_tier) {
                    candidate = Some((tier, ticket, old_key));
                }
            }
            if let Some((_, ticket, old_key)) = candidate {
                self.queue.remove(&(ticket, old_key));
                self.rows.remove(&old_key).map(|r| r.1)
            } else {
                None
            }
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
        if self.value == 0. || ts < self.since {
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
    window: u64,
    // A helper inherits this observation, not future reads by its parent.
    cooldowns: Arc<Mutex<[u64; RULE_COUNT]>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BurstKind {
    None,
    Fast,
    Slow,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct AiCadence {
    window_start: u64,
    last_sensitive_ts: u64,
    phases: u8,
    rapid_steps: u16,
}

impl AiCadence {
    pub fn observe(&mut self, ts: u64, phase: u8, corroborated: bool) -> bool {
        if self.window_start == 0
            || ts < self.window_start
            || ts.saturating_sub(self.window_start) > AI_CADENCE_WINDOW
        {
            self.window_start = ts;
            self.last_sensitive_ts = ts;
            self.phases = 1u8.checked_shl(u32::from(phase)).unwrap_or(0);
            self.rapid_steps = 0;
            return false;
        }
        let bit = 1u8.checked_shl(u32::from(phase)).unwrap_or(0);
        if self.last_sensitive_ts != 0
            && ts >= self.last_sensitive_ts
            && ts - self.last_sensitive_ts <= AI_STEP_MAX_DT
        {
            self.rapid_steps = self.rapid_steps.saturating_add(1);
        }
        self.phases |= bit;
        self.last_sensitive_ts = self.last_sensitive_ts.max(ts);
        let distinct = self.phases.count_ones();
        (distinct >= 4 && self.rapid_steps >= 3)
            || (corroborated && distinct >= 3 && self.rapid_steps >= 2)
    }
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
    cred_tainted: bool,
    source_lineage: u64,
}

impl Artifact {
    fn risk_tier(&self, now: u64) -> u8 {
        if self.persistent || (self.cred_tainted && recent(now, self.ts, CRED_ARTIFACT_TTL)) {
            2
        } else if self.potential.value(now, self.persistent) > 0. {
            1
        } else {
            0
        }
    }
}

#[derive(Default)]
pub struct Lineage {
    pub id: u64,
    pub origin: u64,
    exposure: Option<Exposure>,
    pub cred_laundered: bool,
    documents: VecDeque<(FileId, u64)>,
    pub slow_burn_ts: u64,
    pub ai_cadence: AiCadence,
    pub ai_speed_ts: u64,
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
    pub fn expose(&mut self, ts: u64, window: u64) {
        if self
            .exposure
            .as_ref()
            .is_none_or(|obs| obs.ts < ts || (obs.ts == ts && obs.window < window))
        {
            self.exposure = Some(Exposure {
                ts,
                window,
                cooldowns: self.cooldowns.clone(),
            });
        }
    }
    pub fn exposed(&self, ts: u64) -> bool {
        self.exposure
            .as_ref()
            .is_some_and(|obs| recent(ts, obs.ts, obs.window))
    }
    pub fn has_recent_killchain_rule(&self, ts: u64) -> bool {
        crate::rules::RULES.iter().any(|&r| {
            r.weight() >= 1.5
                && recent(
                    ts,
                    self.last_rule.get(r as usize).copied().unwrap_or(0),
                    LONG_FUSION_WINDOW,
                )
        })
    }
    pub fn burst(&mut self, e: &Event) -> BurstKind {
        if e.ino == 0 || self.documents.back().is_some_and(|(_, ts)| e.ts < *ts) {
            return BurstKind::None;
        }
        let id = file(e);
        self.documents.retain(|(item, _)| *item != id);
        self.documents.push_back((id, e.ts));
        if self.documents.len() > SLOW_DOCUMENT_COUNT {
            self.documents.pop_front();
        }
        if self.documents.len() == SLOW_DOCUMENT_COUNT
            && self
                .documents
                .front()
                .is_some_and(|(_, ts)| recent(e.ts, *ts, SLOW_DOCUMENT_WINDOW))
        {
            self.slow_burn_ts = self.slow_burn_ts.max(e.ts);
            return BurstKind::Slow;
        }
        if let Some(start_idx) = self.documents.len().checked_sub(DOCUMENT_COUNT) {
            if self
                .documents
                .get(start_idx)
                .is_some_and(|(_, ts)| recent(e.ts, *ts, 2 * SECOND))
            {
                return BurstKind::Fast;
            }
        }
        BurstKind::None
    }
    pub fn report(&mut self, rule: Rule, ts: u64) -> bool {
        let index = rule as usize;
        if let Some(slot) = self.last_rule.get_mut(index) {
            *slot = (*slot).max(ts);
        }
        let shared = if matches!(rule, Rule::CredentialEgress | Rule::CredentialDns) {
            self.exposure
                .as_ref()
                .map(|obs| &obs.cooldowns)
                .unwrap_or(&self.cooldowns)
        } else {
            &self.cooldowns
        };
        let mut reports = shared.lock().unwrap_or_else(|err| err.into_inner());
        let Some(slot) = reports.get_mut(index) else {
            return false;
        };
        if *slot != 0 && ts.saturating_sub(*slot) < COOLDOWN {
            return false;
        }
        *slot = ts;
        true
    }
    pub fn exclude(&self) {
        self.unsafe_lineage.store(true, Ordering::Relaxed)
    }
}

#[derive(Clone, Copy, Default)]
pub struct Activity {
    pub interpreter: u64,
    pub tiered_cred: bool,
    pub download: u64,
    pub input: u64,
    pub runtime_risk: u64,
    pub memfd_exec: u64,
    pub signals: [u64; Kind::COUNT],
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

impl Process {
    fn risk_tier(&self, now: u64) -> u8 {
        let l = self.lineage.lock().unwrap_or_else(|err| err.into_inner());
        if l.exposed(now)
            || self.activity.runtime_risk != 0
            || l.has_recent_killchain_rule(now)
        {
            2
        } else if l.origin != 0
            || self.activity.download != 0
            || self.ephemeral
            || l.potential.value(now, false) > 0.
        {
            1
        } else {
            0
        }
    }
}

type ProcessKey = (u32, u32, u64, u32);
fn key(e: &Event) -> ProcessKey {
    (e.uid, e.pid, e.start, e.zone_id)
}

#[derive(Default)]
pub struct Graph {
    processes: Lru<ProcessKey, Process>,
    exited: Lru<ProcessKey, (u64, Arc<Mutex<Lineage>>)>,
    artifacts: Lru<FileId, Artifact>,
    serial: u64,
}

impl Graph {
    pub fn is_cold(&self) -> bool {
        self.serial == 0
    }
    fn discard(proc: Process) {
        // Under pressure, pending training from this lineage must be dropped.
        proc.lineage
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .exclude();
    }

    pub fn exit(&mut self, e: &Event) {
        if let Some(process) = self.processes.remove(key(e)) {
            self.exited
                .insert(key(e), (e.ts, process.lineage), EXIT_LIMIT);
        }
    }

    /// The normal lane can deliver EXIT before an already submitted packet
    /// supplement. Keep a bounded link to its cooldown and learning exclusion.
    /// Only older verdicts for that exact UID, PID, start and zone qualify.
    pub fn packet_lineage(&mut self, e: &Event) -> Arc<Mutex<Lineage>> {
        if let Some((end, family)) = self.exited.peek(key(e)) {
            if recent(*end, e.ts, COOLDOWN) {
                return family.clone();
            }
        }
        let process = self.begin(e);
        let family = process.lineage.clone();
        self.finish(e, process, false);
        family
    }

    pub fn begin(&mut self, e: &Event) -> Process {
        let mut dormant = Potential::default();
        if let Some(mut p) = self.processes.remove(key(e)) {
            let (still_exposed, has_killchain) = {
                let l = p.lineage.lock().unwrap_or_else(|err| err.into_inner());
                (l.exposed(e.ts), l.has_recent_killchain_rule(e.ts))
            };
            if e.ts.saturating_sub(p.seen) <= PROCESS_IDLE || still_exposed || has_killchain {
                p.seen = p.seen.max(e.ts);
                return p;
            }
            dormant = p
                .lineage
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .potential;
            Self::discard(p);
        }
        self.serial = self.serial.wrapping_add(1);
        let mut child = Process {
            seen: e.ts,
            known_birth: e.kind == Kind::Fork,
            ..Process::default()
        };
        if let Some(parent) = self
            .processes
            .peek((e.uid, e.ppid, e.pstart, e.zone_id))
            .filter(|p| {
                recent(e.ts, p.seen, PROCESS_IDLE) || {
                    let l = p.lineage.lock().unwrap_or_else(|err| err.into_inner());
                    l.exposed(e.ts) || l.has_recent_killchain_rule(e.ts)
                }
            })
        {
            child.parent_role = parent.actor_role;
            if e.kind == Kind::Fork {
                child.external = parent.external.clone();
                child.activity.interpreter = parent.activity.interpreter;
                child.activity.tiered_cred = parent.activity.tiered_cred;
                child.activity.input = parent.activity.input;
                child.activity.runtime_risk = parent.activity.runtime_risk;
                child.activity.memfd_exec = parent.activity.memfd_exec;
                child.activity.signals = parent.activity.signals;
                // Do not inherit Memfd signal across Fork: Wayland/GTK/PipeWire/Electron
                // processes routinely create memfds for SHM/keymaps and then fork helpers.
                if let Some(slot) = child.activity.signals.get_mut(Kind::Memfd as usize) {
                    *slot = 0;
                }
                child.actor_role = parent.actor_role;
                child.identified = parent.identified;
                child.ephemeral = parent.ephemeral;
                child.package = parent.package;
            }
            let source = parent.lineage.lock().unwrap_or_else(|err| err.into_inner());
            if source.origin != 0 && source.origin <= e.ts {
                child.lineage = parent.lineage.clone();
                child.activity.download = parent.activity.download;
                return child;
            }
            let mut family = child.lineage.lock().unwrap_or_else(|err| err.into_inner());
            if source.exposed(e.ts) {
                family.exposure = source.exposure.clone()
            }
            dormant.inherit(e.ts, source.potential.value(e.ts, false));
            if source.unsafe_lineage.load(Ordering::Relaxed) {
                family.exclude()
            }
        }
        {
            // Process::default already allocated a private lineage. Initialize
            // it once instead of allocating and discarding another family.
            let mut family = child.lineage.lock().unwrap_or_else(|err| err.into_inner());
            family.id = self.serial;
            family.potential = dormant;
        }
        child
    }
    pub fn lookup(&mut self, e: &Event, family: &mut Lineage) -> bool {
        if !matches!(e.kind, Kind::Exec | Kind::Open) || e.ino == 0 {
            return false;
        }
        let key = file(e);
        if let Some(item) = self.artifacts.remove(key) {
            let cred_fresh = item.cred_tainted && recent(e.ts, item.ts, CRED_ARTIFACT_TTL);
            if e.ts.saturating_sub(item.ts) > ORIGIN_WINDOW && !item.persistent && !cred_fresh {
                return false;
            }
            let ts = e.ts;
            self.artifacts
                .insert_new_with_risk(key, item, ARTIFACT_LIMIT, |a| a.risk_tier(ts));
            if e.kind == Kind::Exec {
                family
                    .potential
                    .inherit(e.ts, item.potential.value(e.ts, item.persistent))
            }
            if cred_fresh {
                family.expose(e.ts, INTERPRETER_CREDENTIAL_WINDOW);
                if item.source_lineage != 0 && item.source_lineage != family.id {
                    family.cred_laundered = true;
                }
                family.exclude();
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
            let (potential, cred_exposed, lineage_id) = {
                let l = process.lineage.lock().unwrap_or_else(|err| err.into_inner());
                (l.potential, l.exposed(e.ts), l.id)
            };
            if (from_source || potential.value(e.ts, false) > 0. || cred_exposed)
                && self.artifacts.peek(key).is_none_or(|old| old.ts <= e.ts)
            {
                let ts = e.ts;
                self.artifacts.insert_with_risk(
                    key,
                    Artifact {
                        ts,
                        from_source,
                        potential,
                        persistent: e.class == Class::Persistence,
                        cred_tainted: cred_exposed,
                        source_lineage: lineage_id,
                    },
                    ARTIFACT_LIMIT,
                    |a| a.risk_tier(ts),
                );
            }
        }
        let ts = e.ts;
        if let Some(old) = self
            .processes
            .insert_new_with_risk(key(e), process, PROCESS_LIMIT, |p| p.risk_tier(ts))
        {
            Self::discard(old)
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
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
    fn resident_head_preserves_exact_lru_order_and_capacity() {
        for limit in [1, 2, 3, 32] {
            let mut lru = Lru::default();
            let mut reference = VecDeque::new();
            let mut random = 12345u32;
            for tick in 0..5000 {
                random ^= random << 13;
                random ^= random >> 17;
                random ^= random << 5;
                let key = random % 64;
                let position = reference.iter().position(|&(k, _)| k == key);
                let old = position.and_then(|i| reference.remove(i));
                if tick % 5 == 0 {
                    assert_eq!(lru.remove(key), old.map(|(_, v)| v));
                } else {
                    let evicted = if reference.len() == limit {
                        reference.pop_front().map(|(_, v)| v)
                    } else {
                        None
                    };
                    reference.push_back((key, tick));
                    assert_eq!(lru.insert(key, tick, limit), evicted);
                    // Repeating the head must not evict or duplicate a row.
                    assert_eq!(lru.insert(key, tick, limit), None);
                }
                let actual = lru
                    .queue
                    .iter()
                    .map(|&(ticket, k)| {
                        assert_eq!(lru.rows[&k].0, ticket);
                        (k, lru.rows[&k].1)
                    })
                    .chain(lru.head)
                    .collect::<VecDeque<_>>();
                assert_eq!(actual, reference);
                assert_eq!(lru.queue.len(), lru.rows.len());
                assert!(lru.rows.len() + usize::from(lru.head.is_some()) <= limit);
                for &(k, v) in &reference {
                    assert_eq!(lru.peek(k), Some(&v));
                }
            }
        }
    }
}
