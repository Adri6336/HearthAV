// SPDX-License-Identifier: GPL-2.0-only
//! Passive, tenant-scoped traffic behavior. Observations may be sampled or
//! coalesced. Counters never claim completeness or a byte-accurate audit.
mod beacon;
mod turn_taking;
use crate::{
    identity::{Actor, Family},
    policy::Signal,
    recent,
    scope::{admin, canonical, Role, Scope},
    slots::Slots,
    Flow, Stats,
};
use hearth_abi::{WallSample, INTERPRETER, SECOND};
use std::{
    hash::{BuildHasher, RandomState},
    net::IpAddr,
};

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct Peer {
    ip: IpAddr,
    port: u16,
    protocol: u8,
}

impl Peer {
    fn new(ip: IpAddr, port: u16, protocol: u8) -> Self {
        Self {
            ip: canonical(ip),
            port,
            protocol,
        }
    }
}

#[derive(Default)]
pub(super) struct Behavior {
    hash: RandomState,
    timing: beacon::Timing,
    turn_taking: turn_taking::TurnTaking,
    transfers: Slots<Flow, Transfer, 1024>,
    interactive: Slots<Flow, Conversation, 4096>,
    neighbors: Slots<Family, Fanout, 1024>,
}

impl Behavior {
    pub fn connect(
        &mut self,
        a: Actor,
        ts: u64,
        ip: IpAddr,
        port: u16,
        protocol: u8,
        stats: &mut Stats,
    ) -> Option<Signal> {
        let peer = Peer::new(ip, port, protocol);
        match Scope::of(ip) {
            Scope::Private => self.fanout(a, ts, peer, stats),
            Scope::External => self.timing.record(a, peer, ts, None, stats),
            _ => None,
        }
    }

    pub fn observe(&mut self, a: Actor, s: &WallSample, stats: &mut Stats) -> Option<Signal> {
        let peer = Peer::new(s.remote, s.port, s.protocol);
        let scope = Scope::of(peer.ip);
        if scope == Scope::Private {
            let mut signal = None;
            if !s.ingress && (s.protocol == 17 || s.tcp_flags & 2 != 0) {
                if let Some(fan) = self.fanout(a, s.ts, peer, stats) {
                    fan.offer(&mut signal);
                }
            }
            if s.payload_len > 0 {
                if let Some(turns) = self.turn_taking.observe(a, peer, scope, s, stats) {
                    turns.offer(&mut signal);
                }
            }
            return signal;
        }
        if s.payload_len == 0 {
            return None;
        }
        let mut signal = None;
        if !s.ingress {
            signal = self
                .timing
                .record(a, peer, s.ts, Some(s.payload_len), stats);
        }
        if let Some(turns) = self.turn_taking.observe(a, peer, scope, s, stats) {
            turns.offer(&mut signal);
        }
        let volume = self.transfers.entry(
            Flow::new(a, s),
            &mut stats.state_evictions,
            Transfer::default,
        )?;
        if let Some(alert) = volume.update(a, s) {
            stats.asymmetric = stats.asymmetric.saturating_add(1);
            alert.offer(&mut signal);
        }
        if s.protocol == 6
            && s.tcp_flags & 0x0d == 0x08
            && (a.risky() || a.flags & INTERPRETER != 0)
            && !matches!(
                a.effective_role(),
                Role::Browser | Role::Ssh | Role::Vpn | Role::Backup | Role::Management
            )
        {
            let state = self.interactive.entry(
                Flow::new(a, s),
                &mut stats.state_evictions,
                Conversation::default,
            )?;
            if state.add(s) {
                stats.interactive = stats.interactive.saturating_add(1);
                Signal::INTERACTIVE_CADENCE.offer(&mut signal);
            }
        }
        signal
    }

    fn fanout(&mut self, a: Actor, ts: u64, peer: Peer, stats: &mut Stats) -> Option<Signal> {
        if !a.risky()
            && (matches!(peer.port, 53 | 67 | 68 | 123 | 547 | 631 | 5353 | 5355)
                || matches!(
                    a.effective_role(),
                    Role::Vpn | Role::LanService | Role::Developer | Role::Ssh
                ))
        {
            return None;
        }
        let state = self
            .neighbors
            .entry(a.family, &mut stats.state_evictions, Fanout::default)?;
        let host = self.hash.hash_one(peer.ip) as u32;
        if state.record(ts, host, peer.port) {
            stats.fanout = stats.fanout.saturating_add(1);
            return Some(Signal::PRIVATE_NETWORK_FANOUT);
        }
        None
    }

    pub fn clear(&mut self) {
        self.timing.clear();
        self.turn_taking.clear();
        self.transfers.clear();
        self.interactive.clear();
        self.neighbors.clear();
    }

    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        self.transfers.bytes()
            + self.timing.bytes()
            + self.turn_taking.bytes()
            + self.interactive.bytes()
            + self.neighbors.bytes()
    }
}

#[derive(Default, Clone, Copy)]
struct Window {
    up: f64,
    down: f64,
}

#[derive(Default)]
struct Transfer {
    windows: [Window; 3],
    last: u64,
    observed: u64,
}

impl Transfer {
    fn update(&mut self, a: Actor, s: &WallSample) -> Option<Signal> {
        if s.ts < self.last {
            return None;
        }
        if !recent(s.ts, self.last, 6 * 3600 * SECOND) {
            *self = Self::default()
        }
        let dt = (s.ts - self.last) as f64 / SECOND as f64;
        self.last = s.ts;
        self.observed = self.observed.saturating_add(1);
        let interp = (a.flags | s.taint_flags) & INTERPRETER != 0;
        let exempt = matches!(
            a.effective_role(),
            Role::Backup
                | Role::Browser
                | Role::Vpn
                | Role::Ssh
                | Role::Cloud
                | Role::Management
        ) || (a.effective_role() == Role::Developer && !interp && !a.credential);
        let sensitivity = if (a.risky() || interp || a.watch_ioc || (!exempt && a.credential))
            && (a.credential || a.persisted)
        {
            1.0
        } else if a.risky() || a.watch_ioc {
            4.0
        } else {
            32.0
        };
        let mut alert = None;
        for (window, (half_life, ki_b)) in
            self.windows
                .iter_mut()
                .zip([(60., 256.), (900., 512.), (21600., 1024.)])
        {
            let factor = (-dt / half_life).exp2();
            window.up *= factor;
            window.down *= factor;
            if s.ingress {
                window.down += f64::from(s.payload_len);
            } else {
                window.up += f64::from(s.payload_len);
            }
            if s.ingress || exempt || self.observed < 8 {
                continue;
            }
            let ratio = (window.up - window.down) / (window.up + window.down + 1.0);
            let threshold = ki_b * 1024.0 * sensitivity;
            if (ratio >= 0.8 && window.up >= threshold)
                || (ratio >= 0.55 && window.up >= 4.0 * threshold)
            {
                alert = Some(if half_life > 60.0 {
                    Signal::SUSTAINED_EGRESS
                } else {
                    Signal::ASYMMETRIC_EGRESS
                });
            }
        }
        alert
    }
}

#[derive(Default)]
struct Conversation {
    last: u64,
    incoming: bool,
    length: u32,
    run: u16,
    flips: u16,
    slow: u16,
    fast: u16,
}

impl Conversation {
    fn add(&mut self, s: &WallSample) -> bool {
        if s.ts <= self.last {
            return false;
        }
        if !recent(s.ts, self.last, 30 * SECOND) || self.flips >= 128 {
            *self = Self::default();
        }
        if self.last == 0 || self.incoming == s.ingress {
            self.run = self.run.saturating_add(1);
        } else {
            self.flips += 1;
            let elapsed = s.ts - self.last;
            let small =
                self.length.min(s.payload_len) <= 256 && self.length.max(s.payload_len) <= 4096;
            if self.run <= 3 && small {
                if elapsed >= SECOND / 10 {
                    self.slow += 1
                } else if elapsed >= SECOND / 1000 {
                    self.fast += 1
                }
            }
            self.run = 1;
        }
        self.incoming = s.ingress;
        self.length = s.payload_len;
        self.last = s.ts;
        self.flips >= 8
            && self.slow >= 3
            && self.fast >= 3
            && (self.slow + self.fast) * 4 >= self.flips * 3
    }
}

#[derive(Clone, Copy, Default)]
struct Endpoint {
    ts: u64,
    host: u32,
    port: u16,
}

#[derive(Default)]
struct Fanout([Endpoint; 32]);

impl Fanout {
    fn record(&mut self, ts: u64, host: u32, port: u16) -> bool {
        if let Some(prior) = self.0.iter_mut().find(|p| p.host == host && p.port == port) {
            prior.ts = prior.ts.max(ts);
            return false;
        }
        if let Some(slot) = self.0.iter_mut().min_by_key(|p| p.ts) {
            *slot = Endpoint { ts, host, port };
        }
        let mut fast = 0;
        let mut slow = 0;
        let mut hosts = [0; 32];
        let mut distinct_admin = 0;
        for p in self.0.iter().filter(|p| recent(ts, p.ts, 900 * SECOND)) {
            slow += 1;
            if recent(ts, p.ts, 60 * SECOND) {
                fast += 1
            }
            if admin(p.port)
                && !hosts
                    .get(..distinct_admin)
                    .is_some_and(|seen| seen.contains(&p.host))
            {
                if let Some(new) = hosts.get_mut(distinct_admin) {
                    *new = p.host;
                    distinct_admin += 1;
                }
            }
        }
        distinct_admin >= 6 || fast >= 16 || slow >= 28
    }
}

#[cfg(test)]
mod tests;
