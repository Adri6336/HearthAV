// SPDX-License-Identifier: GPL-2.0-only
//! In-memory HearthWall analysis of normalized kernel events. No socket or
//! filesystem access. A decision is a recommendation, never evidence that a
//! kernel action succeeded. Live callers must check enrollment and freshness.
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod behavior;
mod flood;
mod history;
mod identity;
pub mod inbound;
mod policy;
mod protocol;
mod queue;
mod scope;
mod slots;

use flood::{FloodAttributor, LossAttribution};
use hearth_abi::{
    is_user_uid, Event, Kind, WallSample, WallTarget, INTERPRETER, SECOND, WALL_CAPTURE,
    WALL_RAW_SOCKET, WALL_TAINT_MASK,
};
use identity::{Actor, Identity, Subject};
use policy::Evidence;
use queue::Queue;
use scope::{Role, Scope};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Shadow,
    Autonomous,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Level {
    Pass = 0,
    Observe = 1,
    Throttle = 2,
    Sever = 3,
    Freeze = 4,
}

/// Never serialize this whole object. Only the static rule and factor labels,
/// bounded score and levels are intended for presentation. No peer input is
/// interpolated into labels. The optional target is private to the actuator.
#[derive(Clone)]
pub struct Decision {
    pub uid: u32,
    pub pid: u32,
    pub start: u64,
    pub ts: u64,
    pub cgroup: u64,
    pub lineage: u64,
    pub zone_id: u32,
    pub taint_flags: u32,
    pub cookie: u64,
    pub target: Option<WallTarget>,
    pub level: Level,
    pub proposed: Level,
    pub rule: &'static str,
    pub factors: Vec<&'static str>,
    pub score: u8,
}

/// Weak evidence for the next matching desktop send. The original sensor
/// event has no socket cookie, so a hint cannot authorize any response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hints {
    pub tls_mismatch: bool,
    pub network_burst: bool,
}

/// Counters for the analysis generation. Response counts reflect policy
/// selections, including coalesced records. Count kernel results separately.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub events: u64,
    pub samples: u64,
    pub observed: u64,
    pub throttled: u64,
    pub severed: u64,
    pub frozen: u64,
    pub suppressed: u64,
    pub evicted: u64,
    pub state_evictions: u64,
    pub invalid: u64,
    pub gaps: u64,
    pub malformed: u64,
    pub tls: u64,
    pub tls_server: u64,
    /// Different client JA4 or server JA4S for a repeated attributed peer.
    pub tls_profile_changes: u64,
    /// Different directional KEXINIT profile for a repeated attributed peer.
    pub ssh_profile_changes: u64,
    pub unmatched_dns: u64,
    pub ssh_kex: u64,
    pub dns: u64,
    pub ssh: u64,
    pub quic: u64,
    pub beacons: u64,
    pub fanout: u64,
    pub interactive: u64,
    pub asymmetric: u64,
    pub agentic_turns: u64,
}

impl Stats {
    fn record(&mut self, level: Level) {
        let count = match level {
            Level::Pass => return,
            Level::Observe => &mut self.observed,
            Level::Throttle => &mut self.throttled,
            Level::Sever => &mut self.severed,
            Level::Freeze => &mut self.frozen,
        };
        *count = count.saturating_add(1);
    }
}

fn recent(now: u64, then: u64, window: u64) -> bool {
    then != 0 && now >= then && now - then <= window
}

/// In-memory joins include both endpoints, socket, process, image and tenant.
/// Do not use a destination or a cookie alone as a session identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Flow {
    target: WallTarget,
    local: std::net::IpAddr,
    local_port: u16,
    subject: Subject,
    lineage: u64,
}

impl Flow {
    fn new(a: Actor, s: &WallSample) -> Self {
        Self {
            target: s.target(),
            local: s.local,
            local_port: s.local_port,
            subject: Subject::for_sample(a, s),
            lineage: a.family.lineage,
        }
    }
}

const MESH_CUE_TABLE_CAP: usize = 64;
const MESH_CUE_PER_UID_CAP: usize = 16;
const MESH_CUE_TTL_NS: u64 = 120 * SECOND;
const MESH_CUE_MAX_TTL_NS: u64 = 600 * SECOND;
pub const WATCH_IOC_TTL_NS: u64 = 300 * SECOND;
const UNATTRIBUTED_LOSS_TTL_NS: u64 = 120 * SECOND;

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    if h == 0 {
        1
    } else {
        h
    }
}

/// Deterministic watch-IOC key for a canonical IP address (matching all ports on that peer).
#[must_use]
pub fn watch_ioc_ip_key(ip: std::net::IpAddr) -> u64 {
    let mut buf = [0u8; 17];
    match scope::canonical(ip) {
        std::net::IpAddr::V4(v4) => {
            if let Some(b) = buf.get_mut(0) {
                *b = 4;
            }
            if let Some(dst) = buf.get_mut(1..5) {
                dst.copy_from_slice(&v4.octets());
            }
            fnv1a64(buf.get(..5).unwrap_or(&[]))
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(b) = buf.get_mut(0) {
                *b = 6;
            }
            if let Some(dst) = buf.get_mut(1..17) {
                dst.copy_from_slice(&v6.octets());
            }
            fnv1a64(&buf)
        }
    }
}

/// Deterministic watch-IOC key for a canonical `(ip, port)` endpoint.
#[must_use]
pub fn watch_ioc_key(ip: std::net::IpAddr, port: u16) -> u64 {
    let mut buf = [0u8; 19];
    match scope::canonical(ip) {
        std::net::IpAddr::V4(v4) => {
            if let Some(b) = buf.get_mut(0) {
                *b = 4;
            }
            if let Some(dst) = buf.get_mut(1..5) {
                dst.copy_from_slice(&v4.octets());
            }
            if let Some(dst) = buf.get_mut(5..7) {
                dst.copy_from_slice(&port.to_le_bytes());
            }
            fnv1a64(buf.get(..7).unwrap_or(&[]))
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(b) = buf.get_mut(0) {
                *b = 6;
            }
            if let Some(dst) = buf.get_mut(1..17) {
                dst.copy_from_slice(&v6.octets());
            }
            if let Some(dst) = buf.get_mut(17..19) {
                dst.copy_from_slice(&port.to_le_bytes());
            }
            fnv1a64(&buf)
        }
    }
}

/// Deterministic watch-IOC key for a domain or opaque indicator string.
#[must_use]
pub fn watch_ioc_str_key(ioc: &str) -> u64 {
    let trimmed = ioc.trim();
    if trimmed.is_empty() {
        return 0;
    }
    let lower = trimmed.to_ascii_lowercase();
    fnv1a64(lower.as_bytes())
}

#[derive(Clone, Copy, Default)]
struct CueEntry {
    uid: u32,
    pid: u32,
    lineage: u64,
    until_ns: u64,
}

#[derive(Clone, Copy, Default)]
struct IocEntry {
    uid: u32,
    peer_hash: u64,
    until_ns: u64,
}

fn cue_matches(e: &CueEntry, uid: u32, pid: u32, lineage: u64) -> bool {
    e.uid == uid && if e.lineage != 0 && lineage != 0 { e.lineage == lineage }
        else { (lineage != 0 && e.lineage == lineage) || (pid != 0 && e.pid == pid) }
}

fn upsert_cue_with_ttl(
    table: &mut [CueEntry; MESH_CUE_TABLE_CAP],
    uid: u32,
    pid: u32,
    lineage: u64,
    now_ns: u64,
    ttl_ns: u64,
    protect_active: bool,
) {
    if pid == 0 && lineage == 0 {
        return;
    }
    let clamped_ttl = ttl_ns.clamp(SECOND, MESH_CUE_MAX_TTL_NS);
    let until_ns = now_ns.saturating_add(clamped_ttl);
    let mut free_idx: Option<usize> = None;
    let mut oldest_uid_idx: Option<usize> = None;
    let mut oldest_uid_until: u64 = u64::MAX;
    let mut uid_active: usize = 0;

    for (idx, entry) in table.iter_mut().enumerate() {
        if entry.until_ns != 0 && now_ns > entry.until_ns {
            *entry = CueEntry::default();
        }
        if entry.until_ns != 0 && cue_matches(entry, uid, pid, lineage) {
            entry.pid = if pid != 0 { pid } else { entry.pid };
            entry.lineage = if lineage != 0 { lineage } else { entry.lineage };
            entry.until_ns = entry.until_ns.max(until_ns);
            return;
        }
        if entry.until_ns == 0 {
            if free_idx.is_none() {
                free_idx = Some(idx);
            }
        } else if entry.uid == uid {
            uid_active += 1;
            if entry.until_ns < oldest_uid_until {
                oldest_uid_until = entry.until_ns;
                oldest_uid_idx = Some(idx);
            }
        }
    }

    // Never evict an unexpired `WallEgressHold` (or exceed the per-UID quota):
    // a decoy flood from one UID cannot displace an active containment hold.
    if protect_active {
        if uid_active >= MESH_CUE_PER_UID_CAP {
            return;
        }
        let Some(target) = free_idx else {
            return;
        };
        if let Some(slot) = table.get_mut(target) {
            *slot = CueEntry {
                uid,
                pid,
                lineage,
                until_ns,
            };
        }
        return;
    }

    let target = if uid_active >= MESH_CUE_PER_UID_CAP {
        oldest_uid_idx
    } else {
        free_idx.or(oldest_uid_idx)
    };
    if let Some(slot) = target.and_then(|i| table.get_mut(i)) {
        *slot = CueEntry {
            uid,
            pid,
            lineage,
            until_ns,
        };
    }
}

fn has_cue(table: &[CueEntry; MESH_CUE_TABLE_CAP], uid: u32, pid: u32, lineage: u64, now_ns: u64) -> bool {
    table.iter().any(|e| e.until_ns != 0 && now_ns <= e.until_ns && cue_matches(e, uid, pid, lineage))
}

fn expire_cues(table: &mut [CueEntry; MESH_CUE_TABLE_CAP], now_ns: u64) {
    for entry in table.iter_mut() {
        if entry.until_ns != 0 && now_ns > entry.until_ns {
            *entry = CueEntry::default();
        }
    }
}

pub struct Engine {
    mode: Mode,
    loss: bool,
    last_ts: u64,
    unattributed_loss_until: u64,
    behavior: behavior::Behavior,
    history: history::History,
    identity: Identity,
    protocol: protocol::Inspector,
    queue: Queue,
    flood: FloodAttributor,
    scrutiny_lineages: [CueEntry; MESH_CUE_TABLE_CAP],
    hold_lineages: [CueEntry; MESH_CUE_TABLE_CAP],
    watch_iocs: [IocEntry; MESH_CUE_TABLE_CAP],
    stats: Stats,
}

impl Default for Engine {
    fn default() -> Self {
        Self {
            mode: Mode::default(),
            loss: false,
            last_ts: 0,
            unattributed_loss_until: 0,
            behavior: behavior::Behavior::default(),
            history: history::History::default(),
            identity: Identity::default(),
            protocol: protocol::Inspector::default(),
            queue: Queue::default(),
            flood: FloodAttributor::default(),
            scrutiny_lineages: [CueEntry::default(); MESH_CUE_TABLE_CAP],
            hold_lineages: [CueEntry::default(); MESH_CUE_TABLE_CAP],
            watch_iocs: [IocEntry::default(); MESH_CUE_TABLE_CAP],
            stats: Stats::default(),
        }
    }
}

impl Engine {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// A mode transition cannot release actions queued under earlier policy,
    /// nor promote observations made while in shadow mode.
    pub fn set_mode(&mut self, mode: Mode) {
        if mode != self.mode {
            self.reset(mode, false);
        } else if self.loss {
            self.loss = false;
            self.unattributed_loss_until = 0;
        }
    }

    /// Record an attributed flood on `(uid, lineage)` without wiping benign tables
    /// or downgrading `self.mode` to `Mode::Shadow`. When `lineage == 0`, uses the
    /// Space-Saving `FloodAttributor` to identify single heavy hitters, coordinated
    /// multi-lineage floods, or UID-scoped fork storms without blinding the whole host.
    pub fn telemetry_flood_attributed(&mut self, uid: u32, lineage: u64, now_ns: u64) {
        let ts = if now_ns != 0 { now_ns } else { self.last_ts };
        if lineage != 0 {
            self.flood.record_saturation(uid, lineage, ts);
            return;
        }
        let uid_filter = (uid != 0).then_some(uid);
        if matches!(
            self.flood.attribute_loss_detailed(uid_filter, ts),
            LossAttribution::Unattributed
        ) {
            self.telemetry_unattributed_loss(ts);
        }
    }

    /// Handle an unattributed host-wide drop without wiping benign
    /// `identity`/`behavior`/`history`/`protocol` state and without downgrading
    /// `self.mode` to `Mode::Shadow`. Pauses uncorroborated enforcement until
    /// `telemetry_recovered` or window expiry; repeated losses do not discard
    /// freshly emitted advisory notices.
    pub fn telemetry_unattributed_loss(&mut self, now_ns: u64) {
        let ts = if now_ns != 0 { now_ns } else { self.last_ts };
        if !self.loss {
            self.loss = true;
            self.queue.clear();
        }
        self.unattributed_loss_until = ts.saturating_add(UNATTRIBUTED_LOSS_TTL_NS);
    }

    /// Non-wiping telemetry-loss notification (compatibility entry point).
    pub fn telemetry_lost(&mut self) {
        self.telemetry_unattributed_loss(self.last_ts);
    }

    /// Clear expired backpressure and unattributed-loss latches without wiping
    /// benign tables when `mode` matches the current mode.
    pub fn telemetry_recovered(&mut self, mode: Mode) {
        self.loss = false;
        self.unattributed_loss_until = 0;
        self.flood.clear_expired(self.last_ts);
        if mode != self.mode {
            self.reset(mode, false);
        }
    }

    /// Immediately latch flood backpressure on `(uid, lineage)` upon kernel saturation notice.
    pub fn record_saturation(&mut self, uid: u32, lineage: u64, now_ns: u64) {
        self.flood.record_saturation(uid, lineage, now_ns);
    }

    /// Elevate outbound scrutiny on `(uid, pid, lineage)` from a HearthMesh cue.
    pub fn apply_mesh_scrutiny(&mut self, uid: u32, pid: u32, lineage: u64, now_ns: u64) {
        self.apply_mesh_scrutiny_ttl(uid, pid, lineage, now_ns, MESH_CUE_TTL_NS);
    }

    /// Elevate outbound scrutiny with an explicit bounded TTL (`1..=600 s`).
    pub fn apply_mesh_scrutiny_ttl(
        &mut self,
        uid: u32,
        pid: u32,
        lineage: u64,
        now_ns: u64,
        ttl_ns: u64,
    ) {
        upsert_cue_with_ttl(
            &mut self.scrutiny_lineages,
            uid,
            pid,
            lineage,
            now_ns,
            ttl_ns,
            false,
        );
    }

    /// Authorize outbound egress hold on `(uid, pid, lineage)` from a corroborated HearthMesh cue.
    pub fn apply_mesh_egress_hold(&mut self, uid: u32, pid: u32, lineage: u64, now_ns: u64) {
        self.apply_mesh_egress_hold_ttl(uid, pid, lineage, now_ns, MESH_CUE_TTL_NS);
    }

    /// Authorize outbound egress hold with an explicit bounded TTL (`1..=600 s`),
    /// protecting active unexpired holds against decoy FIFO eviction.
    pub fn apply_mesh_egress_hold_ttl(
        &mut self,
        uid: u32,
        pid: u32,
        lineage: u64,
        now_ns: u64,
        ttl_ns: u64,
    ) {
        upsert_cue_with_ttl(
            &mut self.hold_lineages,
            uid,
            pid,
            lineage,
            now_ns,
            ttl_ns,
            true,
        );
    }

    /// Register a temporary watch-only peer/IOC hash from HearthMesh (`CueKind::WallWatchIoc`).
    pub fn apply_mesh_watch_ioc(&mut self, peer_hash: u64, now_ns: u64) {
        self.apply_mesh_watch_ioc_ttl(peer_hash, now_ns, WATCH_IOC_TTL_NS);
    }

    /// Register a temporary watch-only peer/IOC hash with an explicit bounded TTL (`1..=600 s`),
    /// refusing eviction of unexpired IOCs when the 64-slot table is saturated.
    pub fn apply_mesh_watch_ioc_ttl(&mut self, peer_hash: u64, now_ns: u64, ttl_ns: u64) {
        self.apply_mesh_watch_ioc_for_uid(0, peer_hash, now_ns, ttl_ns);
    }

    /// Register a per-UID (`uid != 0`) or host-global (`uid == 0`) watch-only IOC hash.
    /// Enforces `MESH_CUE_PER_UID_CAP` for non-zero UIDs and refuses eviction of unexpired entries.
    pub fn apply_mesh_watch_ioc_for_uid(&mut self, uid: u32, peer_hash: u64, now_ns: u64, ttl_ns: u64) {
        if peer_hash == 0 {
            return;
        }
        let clamped_ttl = ttl_ns.clamp(SECOND, MESH_CUE_MAX_TTL_NS);
        let until_ns = now_ns.saturating_add(clamped_ttl);
        let mut free_idx: Option<usize> = None;
        let mut uid_used = 0usize;
        for (idx, entry) in self.watch_iocs.iter_mut().enumerate() {
            if entry.peer_hash != 0 && now_ns > entry.until_ns {
                *entry = IocEntry::default();
            }
            if entry.peer_hash == peer_hash && entry.uid == uid {
                entry.until_ns = entry.until_ns.max(until_ns);
                return;
            }
            if uid != 0 && entry.peer_hash != 0 && entry.uid == uid {
                uid_used = uid_used.saturating_add(1);
            }
            if entry.peer_hash == 0 && free_idx.is_none() {
                free_idx = Some(idx);
            }
        }
        if uid != 0 && uid_used >= MESH_CUE_PER_UID_CAP {
            return;
        }
        if let Some(slot) = free_idx.and_then(|i| self.watch_iocs.get_mut(i)) {
            *slot = IocEntry {
                uid,
                peer_hash,
                until_ns,
            };
        }
    }

    /// Return `true` while `peer_hash` is active in the bounded watch-only IOC table.
    pub fn has_watch_ioc(&self, peer_hash: u64, now_ns: u64) -> bool {
        peer_hash != 0
            && self
                .watch_iocs
                .iter()
                .any(|e| e.peer_hash == peer_hash && now_ns <= e.until_ns)
    }

    /// Return `true` while `(uid, lineage)` has an active flood backpressure latch.
    pub fn flood_throttled(&self, uid: u32, lineage: u64, now_ns: u64) -> bool {
        self.flood.is_throttled(uid, lineage, now_ns)
    }

    // Release live prefixes and cooldowns in place. Never allocate a
    // second generation of the fixed tables during a policy transition.
    fn reset(&mut self, mode: Mode, loss: bool) {
        self.mode = mode;
        self.loss = loss;
        self.unattributed_loss_until = 0;
        self.queue.clear();
        self.identity.clear();
        self.behavior.clear();
        self.history.clear();
        self.protocol.clear();
        self.flood.clear();
        self.scrutiny_lineages = [CueEntry::default(); MESH_CUE_TABLE_CAP];
        self.hold_lineages = [CueEntry::default(); MESH_CUE_TABLE_CAP];
        self.watch_iocs = [IocEntry::default(); MESH_CUE_TABLE_CAP];
    }

    /// Use only after a trusted package inventory match, immediately before
    /// passing this exact exec to event(). Replay does not supply this input.
    pub fn exec_provenance(&mut self, e: &Event, path: &str) {
        self.identity.verify(e, path);
    }

    pub fn event(&mut self, e: &Event) {
        if !is_user_uid(e.uid) || e.ts == 0 {
            self.stats.invalid = self.stats.invalid.saturating_add(1);
            return;
        }
        self.last_ts = self.last_ts.max(e.ts);
        self.stats.events = self.stats.events.saturating_add(1);
        if e.kind == Kind::Loss {
            self.telemetry_flood_attributed(e.uid, 0, e.ts);
            return;
        }
        let maybe_actor = self.identity.event(e, &mut self.stats);
        let obs_lineage = maybe_actor
            .map(|a| a.family.lineage)
            .unwrap_or_else(|| self.identity.lineage_of(e));
        self.flood.observe(e.uid, obs_lineage, e.ts);
        let Some(mut a) = maybe_actor else {
            return;
        };
        a.mesh_egress_scrutiny = has_cue(
            &self.scrutiny_lineages,
            a.task.uid,
            a.task.pid,
            a.family.lineage,
            e.ts,
        );
        a.mesh_egress_hold = has_cue(
            &self.hold_lineages,
            a.task.uid,
            a.task.pid,
            a.family.lineage,
            e.ts,
        );
        let lineage_flood = self
            .flood
            .is_lineage_throttled(a.task.uid, a.family.lineage, e.ts);
        let uid_storm = !lineage_flood && self.flood.is_uid_throttled(a.task.uid, e.ts);
        let storm_suspect = a.risky()
            || ((a.flags & INTERPRETER) != 0)
            || a.credential
            || a.persisted
            || a.effective_role() == Role::Unknown;
        a.flood_backpressure = lineage_flood || (uid_storm && storm_suspect);
        let covert_proto = e.protocol == 0;
        let covert_af = matches!(e.family, 17 | 40 | 44) && covert_proto;
        if covert_proto {
            a.flags |= WALL_RAW_SOCKET;
        }
        let (scope, opt_ip) = if covert_af {
            (Scope::External, None)
        } else {
            let Some(ip) = e.destination() else { return };
            let scope = Scope::of(ip);
            if scope == Scope::Local {
                return;
            }
            if !covert_proto && (e.port == 0 || !matches!(e.protocol, 6 | 17)) {
                return;
            }
            let ip_key = watch_ioc_ip_key(ip);
            let ep_key = watch_ioc_key(ip, e.port);
            if self.watch_iocs.iter().any(|entry| {
                entry.peer_hash != 0
                    && (entry.uid == 0 || entry.uid == a.task.uid)
                    && e.ts <= entry.until_ns
                    && (entry.peer_hash == ip_key || entry.peer_hash == ep_key)
            }) {
                a.watch_ioc = true;
                a.mesh_egress_scrutiny = true;
            }
            (scope, Some(ip))
        };
        let mut facts = Evidence::new(a, scope, e.port, e.protocol);
        if e.kind == Kind::Connect && !covert_proto {
            if let Some(ip) = opt_ip {
                if let Some(sig) = self
                    .behavior
                    .connect(a, e.ts, ip, e.port, e.protocol, &mut self.stats)
                {
                    facts.behavior = Some(sig);
                }
            }
        }
        let prior = self
            .history
            .correlate(a, e.ts, None, facts, &mut self.stats);
        if let Some(d) = facts.decide_with_loss(self.mode, a, e.ts, None, prior, self.loss) {
            self.stats.record(d.level);
            self.queue.push(d, &mut self.stats);
        }
    }

    /// Release stalled prefixes while idle. Pass CLOCK_MONOTONIC nanoseconds.
    /// Active packet traffic also performs this maintenance.
    pub fn expire(&mut self, now: u64) {
        self.last_ts = self.last_ts.max(now);
        self.protocol.expire(now);
        self.flood.clear_expired(now);
        expire_cues(&mut self.scrutiny_lineages, now);
        expire_cues(&mut self.hold_lineages, now);
        for entry in &mut self.watch_iocs {
            if entry.peer_hash != 0 && now > entry.until_ns {
                *entry = IocEntry::default();
            }
        }
        if self.loss && self.unattributed_loss_until != 0 && now > self.unattributed_loss_until {
            self.loss = false;
            self.unattributed_loss_until = 0;
        }
    }

    pub fn sample(&mut self, s: &WallSample) {
        if !valid(s) {
            self.stats.invalid = self.stats.invalid.saturating_add(1);
            return;
        }
        self.stats.samples = self.stats.samples.saturating_add(1);
        self.expire(s.ts);
        let scope = Scope::of(s.remote);
        if scope == Scope::Local {
            return;
        }
        let mut a = self.identity.sample(s);
        self.flood.observe(s.uid, a.family.lineage, s.ts);
        a.mesh_egress_scrutiny = has_cue(
            &self.scrutiny_lineages,
            a.task.uid,
            a.task.pid,
            a.family.lineage,
            s.ts,
        );
        a.mesh_egress_hold = has_cue(
            &self.hold_lineages,
            a.task.uid,
            a.task.pid,
            a.family.lineage,
            s.ts,
        );
        let lineage_flood = self
            .flood
            .is_lineage_throttled(a.task.uid, a.family.lineage, s.ts);
        let uid_storm = !lineage_flood && self.flood.is_uid_throttled(a.task.uid, s.ts);
        let storm_suspect = a.risky()
            || ((a.flags | s.taint_flags) & INTERPRETER) != 0
            || a.credential
            || a.persisted
            || a.effective_role() == Role::Unknown;
        a.flood_backpressure = lineage_flood || (uid_storm && storm_suspect);
        let ip_key = watch_ioc_ip_key(s.remote);
        let ep_key = watch_ioc_key(s.remote, s.port);
        if self.watch_iocs.iter().any(|entry| {
            entry.peer_hash != 0
                && (entry.uid == 0 || entry.uid == a.task.uid)
                && s.ts <= entry.until_ns
                && (entry.peer_hash == ip_key || entry.peer_hash == ep_key)
        }) {
            a.watch_ioc = true;
            a.mesh_egress_scrutiny = true;
        }
        let mut facts = Evidence::new(a, scope, s.port, s.protocol);
        facts.protocol = self.protocol.observe(a, s, &mut self.stats);
        if let Some(sig) = self.behavior.observe(a, s, &mut self.stats) {
            facts.behavior = Some(sig);
        }
        let prior = self
            .history
            .correlate(a, s.ts, Some(s), facts, &mut self.stats);
        if let Some(d) = facts.decide_with_loss(self.mode, a, s.ts, Some(s), prior, self.loss) {
            self.stats.record(d.level);
            self.queue.push(d, &mut self.stats);
        }
    }

    /// Call immediately after event(). Consume at most once per ten seconds
    /// for an exact task, exec, cgroup, zone, remote endpoint and transport.
    pub fn hints(&mut self, e: &Event) -> Hints {
        if self.loss {
            return Hints::default();
        }
        self.identity
            .subject(e)
            .and_then(|subject| self.history.take_hint(subject, e))
            .unwrap_or_default()
    }

    pub fn pop(&mut self) -> Option<Decision> {
        self.queue.pop()
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }
}

/// Also guard direct callers constructing samples without wire decoding.
fn valid(s: &WallSample) -> bool {
    s.ts != 0
        && s.start != 0
        && s.cookie != 0
        && is_user_uid(s.uid)
        && (1..=i32::MAX as u32).contains(&s.pid)
        && s.taint_flags & !WALL_TAINT_MASK == 0
        && matches!(s.protocol, 6 | 17)
        && (s.protocol == 6 || (s.seq == 0 && s.tcp_flags == 0))
        && s.port != 0
        && s.local_port != 0
        && !s.remote.is_unspecified()
        && !s.local.is_unspecified()
        && s.remote.is_ipv4() == s.local.is_ipv4()
        && s.remote.to_canonical() == s.remote
        && s.local.to_canonical() == s.local
        && s.payload_len <= (1 << 20)
        && s.payload.len() <= s.payload_len as usize
        && s.payload.len() <= WALL_CAPTURE
}

#[cfg(test)]
mod tests;
