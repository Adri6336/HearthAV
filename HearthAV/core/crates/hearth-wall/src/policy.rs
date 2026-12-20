// SPDX-License-Identifier: GPL-2.0-only
//! Fixed, non-learning policy. Scores order reviews. Neither a high score nor
//! peer-controlled content is permission to act on a socket.
use crate::{
    identity::Actor,
    scope::{admin, control, Role, Scope},
    Decision, Level, Mode,
};
use hearth_abi::{WallSample, AGENT, DOWNLOAD, MEMFD, QUARANTINED};

/// Keep one strongest signal per class. Correlated evidence (e.g. two names
/// for the same process taint) cannot count as independent corroboration.
#[derive(Clone, Copy, Default)]
pub(super) struct Evidence {
    pub identity: Option<Signal>,
    pub sensitive: Option<Signal>,
    pub endpoint: Option<Signal>,
    pub protocol: Option<Signal>,
    pub behavior: Option<Signal>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Signal {
    label: &'static str,
    weight: u8,
}

impl Signal {
    pub const fn new(label: &'static str, weight: u8) -> Self {
        Self { label, weight }
    }

    pub fn offer(self, current: &mut Option<Signal>) {
        if current.is_none_or(|old| old.weight < self.weight) {
            *current = Some(self);
        }
    }
}

const MEMFD_EGRESS: Signal = Signal::new("wall.memfd_egress", 41);
const DOWNLOADED: Signal = Signal::new("wall.download_egress", 12);
const INJECTION: Signal = Signal::new("wall.memory_activity", 15);
const PERSISTENCE: Signal = Signal::new("wall.persistence_egress", 26);
const CREDENTIAL: Signal = Signal::new("wall.credential_egress", 25);
const METADATA: Signal = Signal::new("wall.cloud_metadata", 48);
const CONTROL: Signal = Signal::new("wall.control_plane", 34);
const ADMIN: Signal = Signal::new("wall.admin_service", 25);
const OFFLINE: Signal = Signal::new("wall.offline_egress", 35);
const UNEXPECTED: Signal = Signal::new("wall.unexpected_service", 19);
const TUNNEL: Signal = Signal::new("wall.encapsulation", 24);
const ISOLATED: Signal = Signal::new("wall.isolated_egress", 60);

impl Evidence {
    pub fn new(a: Actor, scope: Scope, port: u16, proto: u8) -> Self {
        let role = a.effective_role();
        let mut result = Self::default();
        if a.flags & MEMFD != 0 {
            MEMFD_EGRESS.offer(&mut result.identity);
        }
        if a.injection {
            INJECTION.offer(&mut result.identity);
        }
        if a.flags & DOWNLOAD != 0 {
            DOWNLOADED.offer(&mut result.identity);
        }
        if a.persisted {
            PERSISTENCE.offer(&mut result.sensitive);
        }
        if a.credential {
            CREDENTIAL.offer(&mut result.sensitive);
        }
        let private = scope == Scope::Private;
        result.endpoint = if a.flags & QUARANTINED != 0 {
            Some(ISOLATED)
        } else if scope == Scope::Metadata && role != Role::Cloud {
            Some(METADATA)
        } else if matches!(role, Role::Offline | Role::Loopback)
            || (role == Role::LanService && scope == Scope::External)
        {
            Some(OFFLINE)
        } else if private
            && control(port)
            && !matches!(role, Role::Developer | Role::Vpn | Role::Management)
        {
            Some(CONTROL)
        } else if private
            && admin(port)
            && (a.risky() || matches!(role, Role::Browser | Role::Updater))
        {
            Some(ADMIN)
        } else if proto == 17 && matches!(port, 4789 | 6080 | 6081) && role != Role::Vpn {
            Some(TUNNEL)
        } else if match role {
            Role::Updater => !matches!((proto, port), (6, 53 | 80 | 443) | (17, 53 | 123)),
            Role::Browser => proto == 6 && !matches!(port, 53 | 80 | 443 | 8080 | 8443),
            Role::Unknown if a.risky() => !matches!(port, 53 | 80 | 443),
            _ => false,
        } {
            Some(UNEXPECTED)
        } else {
            None
        };
        result
    }

    pub fn decide(
        self,
        mode: Mode,
        actor: Actor,
        ts: u64,
        packet: Option<&WallSample>,
    ) -> Option<Decision> {
        // Ordinary credential, persistence and process activity is common. It
        // must not produce a network alert without independent context.
        if self.endpoint.is_none()
            && self.protocol.is_none()
            && self.behavior.is_none()
            && self.identity != Some(MEMFD_EGRESS)
            && (self.sensitive.is_none() || self.identity.is_none())
        {
            return None;
        }
        let signals = [
            self.endpoint,
            self.protocol,
            self.behavior,
            self.identity,
            self.sensitive,
        ];
        let strongest = signals.iter().flatten().max_by_key(|s| s.weight)?;
        let count = signals.iter().flatten().count();
        let score = signals
            .iter()
            .flatten()
            .fold(0u8, |sum, s| sum.saturating_add(s.weight))
            .min(100);
        let target = packet
            .filter(|s| !s.ingress && s.cookie != 0 && s.cgroup != 0)
            .map(|s| s.target());
        // L4 is only a recommendation for an already supervised job. The
        // daemon independently checks that the exact zone is still isolated.
        let supervised = actor.zone != 0 && actor.flags & AGENT != 0;
        let proposed = if supervised && !actor.role.protected() && count >= 3 && score >= 95 {
            Level::Freeze
        } else if count >= 2 && score >= 70 {
            Level::Sever
        } else if score >= 45 {
            Level::Throttle
        } else {
            Level::Observe
        };
        let ceiling = self.enforcement_ceiling(mode, actor, packet);
        let level = proposed.min(ceiling);
        Some(Decision {
            uid: actor.task.uid,
            pid: actor.task.pid,
            start: actor.task.start,
            ts,
            cgroup: actor.family.cgroup,
            lineage: actor.family.lineage,
            zone_id: actor.zone,
            cookie: packet.map_or(0, |s| s.cookie),
            rule: strongest.label,
            factors: signals.into_iter().flatten().map(|s| s.label).collect(),
            target: if level > Level::Observe { target } else { None },
            score,
            proposed,
            level,
        })
    }

    fn enforcement_ceiling(self, mode: Mode, actor: Actor, packet: Option<&WallSample>) -> Level {
        let Some(s) = packet else {
            return Level::Observe;
        };
        if mode == Mode::Shadow
            || !actor.attributed
            || actor.role.protected()
            || s.ingress
            || s.cookie == 0
            || s.cgroup == 0
            || s.pid <= 1
            || !(1000..60000).contains(&s.uid)
            || (s.protocol == 6 && s.tcp_flags & 0x05 != 0)
        {
            return Level::Observe;
        }

        // Every elevated level has a separate, current local corroborator.
        // A statistical pattern, parser error, remote reply, name or package
        // classification by itself can never authorize a response.
        let memfd = s.taint_flags & MEMFD != 0;
        let sensitive = self.sensitive.is_some();
        let topology = matches!(self.endpoint, Some(METADATA | CONTROL | ISOLATED));
        if memfd && topology {
            if mode == Mode::Strict && sensitive && s.zone_id != 0 && s.taint_flags & AGENT != 0 {
                return Level::Freeze;
            }
            return Level::Sever;
        }
        if memfd && sensitive && self.protocol.is_some() && self.behavior.is_some() {
            return Level::Sever;
        }
        if memfd && sensitive && (self.protocol.is_some() || self.behavior.is_some())
            || (mode == Mode::Strict && topology && sensitive && s.taint_flags & DOWNLOAD != 0)
        {
            return Level::Throttle;
        }
        Level::Observe
    }
}
