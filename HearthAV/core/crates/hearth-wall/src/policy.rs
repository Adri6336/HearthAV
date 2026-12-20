// SPDX-License-Identifier: GPL-2.0-only
//! Fixed, non-learning policy. Scores order reviews. Neither a high score nor
//! peer-controlled content is permission to act on a socket.
use crate::{
    history::Related,
    identity::Actor,
    scope::{admin, control, Role, Scope},
    Decision, Hints, Level, Mode,
};
use hearth_abi::{
    WallSample, AGENT, DOWNLOAD, MEMFD, QUARANTINED, WALL_ANON_EXEC, WALL_CREDENTIALS,
    WALL_DELETED_IMAGE, WALL_FD_RECEIVED, WALL_IO_WORKER, WALL_PRIVILEGE, WALL_RAW_SOCKET,
    WALL_TRACED, WALL_USER_IMAGE,
};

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
    pub weight: u8,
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

const PRIVILEGE: Signal = Signal::new("wall.privilege_attempt", 33);
const TRACED: Signal = Signal::new("wall.traced_process", 24);
const DIRECT_BEHAVIOR: [&str; 3] = [
    "wall.asymmetric_egress",
    "wall.sustained_egress",
    "wall.interactive_cadence",
];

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

// Fisher's integral-degree combination, used as a *ranking function*.
// Inputs are fixed local evidence weights in decibels, not calibrated
// probabilities. Evaluate in log space. At most one weight per class and
// one earlier observation from a different class can enter this score.
fn rank(signals: impl Iterator<Item = Signal>) -> (u8, usize) {
    let (sum, n) = signals.fold((0.0, 0usize), |(sum, n), s| {
        (sum + f64::from(s.weight), n + 1)
    });
    if n < 2 {
        return (sum.min(100.0) as u8, n);
    }
    let x = sum * std::f64::consts::LN_10 / 10.0;
    let (mut term, mut series) = (1.0, 1.0);
    for k in 1..n {
        term *= x / k as f64;
        series += term;
    }
    (
        (sum - 10.0 * series.log10()).round().clamp(0.0, 100.0) as u8,
        n,
    )
}

fn propose(score: u8, count: usize, supervised: bool) -> Level {
    if supervised && count >= 3 && score >= 80 {
        Level::Freeze
    } else if count >= 2 && score >= 60 {
        Level::Sever
    } else if score >= 45 {
        Level::Throttle
    } else {
        Level::Observe
    }
}

impl Evidence {
    pub fn new(a: Actor, scope: Scope, port: u16, proto: u8) -> Self {
        let role = a.effective_role();
        let mut result = Self::default();
        // Additional private signal bits describe observations, often
        // attempts. Only privilege and tracing observations by an untrusted
        // subject merit review by themselves. Common JIT, upgrade, worker
        // and descriptor activity is useful as context on a separate alert.
        for (bit, signal) in [
            (WALL_PRIVILEGE, PRIVILEGE),
            (WALL_TRACED, TRACED),
            (
                WALL_CREDENTIALS,
                Signal::new("wall.effective_uid_change", 23),
            ),
            (WALL_RAW_SOCKET, Signal::new("wall.raw_socket_attempt", 21)),
            (WALL_DELETED_IMAGE, Signal::new("wall.deleted_image", 18)),
            (WALL_ANON_EXEC, Signal::new("wall.anonymous_mapping", 10)),
            (WALL_USER_IMAGE, Signal::new("wall.user_owned_image", 9)),
            (WALL_FD_RECEIVED, Signal::new("wall.descriptor_receipt", 8)),
            (WALL_IO_WORKER, Signal::new("wall.io_worker", 7)),
        ] {
            if a.flags & bit != 0 {
                signal.offer(&mut result.identity);
            }
        }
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

    /// Only direct, current observations can enrich the desktop graph.
    /// Exclude aggregate lineage behavior and historical correlations.
    pub fn hints(self) -> Hints {
        Hints {
            tls_mismatch: matches!(
                self.protocol.map(|s| s.label),
                Some("wall.tls_on_ssh" | "wall.tls_stack_mismatch" | "wall.dns_name_mismatch")
            ),
            network_burst: self
                .behavior
                .is_some_and(|s| DIRECT_BEHAVIOR.contains(&s.label))
                || self.protocol.is_some_and(|s| s.label == "wall.dns_tunnel"),
        }
    }

    pub fn decide(
        self,
        mode: Mode,
        actor: Actor,
        ts: u64,
        packet: Option<&WallSample>,
        related: Option<Related>,
    ) -> Option<Decision> {
        // Ordinary credential, persistence and process activity is common. It
        // must not produce a network alert without independent context.
        if self.endpoint.is_none()
            && self.protocol.is_none()
            && self.behavior.is_none()
            && self.identity != Some(MEMFD_EGRESS)
            && !(actor.role == Role::Unknown && matches!(self.identity, Some(PRIVILEGE | TRACED)))
            && (self.sensitive.is_none() || !actor.risky())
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
        let mut factors: Vec<_> = signals.iter().flatten().map(|s| s.label).collect();
        let (mut score, count) = rank(signals.iter().flatten().copied());
        let supervised = actor.zone != 0 && actor.flags & AGENT != 0 && !actor.role.protected();
        // Check the current facts and the trusted actuator scope first.
        // Historical correlation can prioritize a review, never a response.
        let mut proposed = propose(score, count, supervised);
        let level = proposed.min(self.enforcement_ceiling(mode, actor, packet));
        if let Some(prior) = related {
            let (combined, n) = rank(signals.iter().flatten().copied().chain([prior.signal]));
            score = score.max(combined);
            proposed = proposed.max(propose(score, n, supervised));
            factors.extend([prior.reason, prior.signal.label]);
        }
        let target = packet.map(|s| s.target());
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
            factors,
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
        let sensitive = actor.direct_sensitive && self.sensitive.is_some();
        let behavior = self
            .behavior
            .is_some_and(|s| DIRECT_BEHAVIOR.contains(&s.label));
        let protocol = self.protocol.is_some_and(|s| {
            matches!(
                s.label,
                "wall.ssh_on_web"
                    | "wall.ssh_stack_mismatch"
                    | "wall.tls_on_ssh"
                    | "wall.dns_tunnel"
            )
        });
        let topology = matches!(self.endpoint, Some(METADATA | CONTROL | ISOLATED));
        if memfd && topology {
            if mode == Mode::Strict && sensitive && s.zone_id != 0 && s.taint_flags & AGENT != 0 {
                return Level::Freeze;
            }
            return Level::Sever;
        }
        if memfd && sensitive && protocol && behavior {
            return Level::Sever;
        }
        if memfd && sensitive && (protocol || behavior)
            || (mode == Mode::Strict && topology && sensitive && s.taint_flags & DOWNLOAD != 0)
        {
            return Level::Throttle;
        }
        Level::Observe
    }
}
