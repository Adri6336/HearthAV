// SPDX-License-Identifier: GPL-2.0-only
//! In-memory HearthWall analysis of normalized kernel events. No socket or
//! filesystem access. A decision is a recommendation, never evidence that a
//! kernel action succeeded. Live callers must check enrollment and freshness.
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod behavior;
mod history;
mod identity;
pub mod inbound;
mod policy;
mod protocol;
mod queue;
mod scope;
mod slots;

use hearth_abi::{Event, Kind, WallSample, WallTarget, WALL_CAPTURE, WALL_TAINT_MASK};
use identity::{Actor, Identity, Subject};
use policy::Evidence;
use queue::Queue;
use scope::Scope;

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

#[derive(Default)]
pub struct Engine {
    mode: Mode,
    loss: bool,
    behavior: behavior::Behavior,
    history: history::History,
    identity: Identity,
    protocol: protocol::Inspector,
    queue: Queue,
    stats: Stats,
}

impl Engine {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

    /// A mode transition cannot release actions queued under earlier policy,
    /// nor promote observations made while in shadow mode.
    pub fn set_mode(&mut self, mode: Mode) {
        if mode != self.mode {
            self.reset(mode, false);
        }
    }

    /// Downgrade immediately, invalidate old evidence and discard pending
    /// actions. Repeated losses do not force repeated large allocations.
    /// Recovery requires either a clean telemetry window (`telemetry_recovered`)
    /// or an explicit mode transition (`set_mode`).
    pub fn telemetry_lost(&mut self) {
        if !self.loss {
            self.reset(Mode::Shadow, true);
        }
    }

    /// Clear the telemetry-loss latch after a clean window so a subsequent
    /// `set_mode` restores the configured enforcement policy cleanly.
    pub fn telemetry_recovered(&mut self, mode: Mode) {
        if self.loss {
            self.reset(mode, false);
        }
    }

    // Release live prefixes and cooldowns in place. Never allocate a
    // second generation of the fixed tables during a policy transition.
    fn reset(&mut self, mode: Mode, loss: bool) {
        self.mode = mode;
        self.loss = loss;
        self.queue.clear();
        self.identity.clear();
        self.behavior.clear();
        self.history.clear();
        self.protocol.clear();
    }

    /// Use only after a trusted package inventory match, immediately before
    /// passing this exact exec to event(). Replay does not supply this input.
    pub fn exec_provenance(&mut self, e: &Event, path: &str) {
        self.identity.verify(e, path);
    }

    pub fn event(&mut self, e: &Event) {
        if !(1000..60000).contains(&e.uid) || e.ts == 0 {
            self.stats.invalid = self.stats.invalid.saturating_add(1);
            return;
        }
        self.stats.events = self.stats.events.saturating_add(1);
        if e.kind == Kind::Loss {
            // Invalidate attribution before considering any further actions.
            self.telemetry_lost();
            return;
        }
        let Some(a) = self.identity.event(e, &mut self.stats) else {
            return;
        };
        let Some(ip) = e.destination() else { return };
        let scope = Scope::of(ip);
        if scope == Scope::Local || e.port == 0 || !matches!(e.protocol, 6 | 17) {
            return;
        }
        let mut facts = Evidence::new(a, scope, e.port, e.protocol);
        if e.kind == Kind::Connect {
            facts.behavior =
                self.behavior
                    .connect(a, e.ts, ip, e.port, e.protocol, &mut self.stats);
        }
        let prior = self
            .history
            .correlate(a, e.ts, None, facts, &mut self.stats);
        if let Some(d) = facts.decide(self.mode, a, e.ts, None, prior) {
            self.stats.record(d.level);
            self.queue.push(d, &mut self.stats);
        }
    }

    /// Release stalled prefixes while idle. Pass CLOCK_MONOTONIC nanoseconds.
    /// Active packet traffic also performs this maintenance.
    pub fn expire(&mut self, now: u64) {
        self.protocol.expire(now);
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
        let a = self.identity.sample(s);
        let mut facts = Evidence::new(a, scope, s.port, s.protocol);
        facts.protocol = self.protocol.observe(a, s, &mut self.stats);
        facts.behavior = self.behavior.observe(a, s, &mut self.stats);
        let prior = self
            .history
            .correlate(a, s.ts, Some(s), facts, &mut self.stats);
        if let Some(d) = facts.decide(self.mode, a, s.ts, Some(s), prior) {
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
        && (1000..60000).contains(&s.uid)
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
