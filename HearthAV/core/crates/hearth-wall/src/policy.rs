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
    WallSample, AGENT, DOWNLOAD, INTERPRETER, MEMFD, QUARANTINED, WALL_ANON_EXEC,
    WALL_CREDENTIALS, WALL_DELETED_IMAGE, WALL_FD_RECEIVED, WALL_IO_WORKER, WALL_PRIVILEGE,
    WALL_RAW_SOCKET, WALL_TRACED, WALL_USER_IMAGE,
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
    pub external: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Signal {
    label: &'static str,
    pub weight: u8,
}

impl Signal {
    // Keep each weight and static label in one place. Authority checks
    // compare these constants, never an untrusted string or a raw score.
    pub const ASYMMETRIC_EGRESS: Self = Signal::new("wall.asymmetric_egress", 34);
    pub const AGENTIC_TURN_TAKING: Self = Signal::new("wall.agentic_turn_taking", 36);
    pub const DNS_NAME_BURST: Self = Signal::new("wall.dns_name_burst", 29);
    pub const DNS_NAME_MISMATCH: Self = Signal::new("wall.dns_name_mismatch", 23);
    pub const DNS_TUNNEL: Self = Signal::new("wall.dns_tunnel", 38);
    pub const ENCRYPTED_RESOLVER: Self = Signal::new("wall.encrypted_resolver", 22);
    pub const INTERACTIVE_CADENCE: Self = Signal::new("wall.interactive_cadence", 39);
    pub const MULTI_DESTINATION_CADENCE: Self = Signal::new("wall.multi_destination_cadence", 35);
    pub const OUTER_HELLO: Self = Signal::new("wall.outer_hello", 12);
    pub const PERIODIC_EGRESS: Self = Signal::new("wall.periodic_egress", 33);
    pub const PRIVATE_NETWORK_FANOUT: Self = Signal::new("wall.private_network_fanout", 37);
    pub const SSH_ON_WEB: Self = Signal::new("wall.ssh_on_web", 36);
    pub const SSH_STACK_MISMATCH: Self = Signal::new("wall.ssh_stack_mismatch", 34);
    pub const SUSTAINED_EGRESS: Self = Signal::new("wall.sustained_egress", 36);
    pub const TLS_ON_SSH: Self = Signal::new("wall.tls_on_ssh", 26);
    pub const TLS_STACK_MISMATCH: Self = Signal::new("wall.tls_stack_mismatch", 29);
    pub const MESH_EGRESS_SCRUTINY: Self = Signal::new("wall.mesh_egress_scrutiny", 24);
    pub const MESH_EGRESS_HOLD: Self = Signal::new("wall.mesh_egress_hold", 44);
    pub const WATCH_IOC: Self = Signal::new("wall.watch_ioc", 32);
    pub const COVERT_PROTOCOL: Self = Signal::new("wall.covert_protocol", 31);
    pub const FLOOD_BACKPRESSURE: Self = Signal::new("wall.flood_backpressure", 42);

    fn direct_behavior(self) -> bool {
        matches!(
            self,
            Self::ASYMMETRIC_EGRESS | Self::SUSTAINED_EGRESS | Self::INTERACTIVE_CADENCE
        )
    }

    fn direct_protocol(self) -> bool {
        matches!(
            self,
            Self::SSH_ON_WEB | Self::SSH_STACK_MISMATCH | Self::TLS_ON_SSH | Self::DNS_TUNNEL
        )
    }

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

fn is_clean_role(role: Role, actor: Actor, taints: u32) -> bool {
    let interp = (taints & INTERPRETER) != 0;
    matches!(role, Role::Developer | Role::Media)
        && !interp
        && !actor.credential
        && !actor.persisted
        && !actor.lineage_credential
}

impl Evidence {
    pub fn new(a: Actor, scope: Scope, port: u16, proto: u8) -> Self {
        let role = a.effective_role();
        let mut result = Self {
            external: scope == Scope::External,
            ..Self::default()
        };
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
        if a.mesh_egress_hold && !a.role.protected() {
            Signal::MESH_EGRESS_HOLD.offer(&mut result.identity);
        } else if a.mesh_egress_scrutiny && !a.role.protected() {
            Signal::MESH_EGRESS_SCRUTINY.offer(&mut result.identity);
        }
        let flood_exempt = a.role.protected()
            || matches!(role, Role::Browser | Role::Vpn | Role::Updater)
            || is_clean_role(role, a, a.flags);
        if a.flood_backpressure && scope == Scope::External && !flood_exempt {
            Signal::FLOOD_BACKPRESSURE.offer(&mut result.behavior);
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
            && !(role == Role::Developer && is_clean_role(role, a, a.flags))
            && !matches!(role, Role::Vpn | Role::Management)
        {
            Some(CONTROL)
        } else if private
            && admin(port)
            && (a.risky() || matches!(role, Role::Browser | Role::Updater))
        {
            Some(ADMIN)
        } else if proto == 0 && !a.role.protected() {
            Some(Signal::COVERT_PROTOCOL)
        } else if a.watch_ioc && !a.role.protected() {
            Some(Signal::WATCH_IOC)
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
                self.protocol,
                Some(Signal::TLS_ON_SSH | Signal::TLS_STACK_MISMATCH | Signal::DNS_NAME_MISMATCH)
            ),
            network_burst: self.behavior.is_some_and(Signal::direct_behavior)
                || self.protocol == Some(Signal::DNS_TUNNEL),
        }
    }

    fn sever_authority(self, actor: Actor, packet: Option<&WallSample>) -> (bool, bool, bool) {
        if actor.role.protected() {
            return (false, false, false);
        }
        let s_flags = packet.map_or(0, |s| s.taint_flags);
        let taints = s_flags | actor.flags;
        let sensitive =
            (actor.direct_sensitive || actor.lineage_credential) && self.sensitive.is_some();
        let behavior = self.behavior.is_some_and(Signal::direct_behavior);
        let protocol = self.protocol.is_some_and(Signal::direct_protocol);
        let topology = matches!(self.endpoint, Some(METADATA | CONTROL | ISOLATED));
        let benign_role = matches!(
            actor.effective_role(),
            Role::Browser | Role::Vpn | Role::Updater
        ) || is_clean_role(actor.effective_role(), actor, taints);
        let hard_risk = DOWNLOAD
            | WALL_DELETED_IMAGE
            | WALL_USER_IMAGE
            | WALL_TRACED
            | WALL_RAW_SOCKET
            | WALL_PRIVILEGE;
        let all_risk = hard_risk | INTERPRETER | WALL_ANON_EXEC;
        let elevated_risk = (taints & all_risk) != 0
            || actor.mesh_egress_scrutiny
            || actor.watch_ioc
            || (sensitive && actor.credential && actor.effective_role() == Role::Package);
        let watch_or_covert = matches!(
            self.endpoint,
            Some(Signal::WATCH_IOC | Signal::COVERT_PROTOCOL)
        );
        let corroborated_exfil = sensitive
            && (protocol || behavior || topology || watch_or_covert)
            && elevated_risk
            && (!benign_role
                || (taints & hard_risk) != 0
                || actor.mesh_egress_scrutiny
                || actor.watch_ioc
                || protocol
                || topology
                || watch_or_covert);
        let mesh_hold = actor.mesh_egress_hold;
        let flood_sever = actor.flood_backpressure && self.external && !benign_role;
        (corroborated_exfil, mesh_hold, flood_sever)
    }

    #[cfg(test)]
    pub fn decide(
        self,
        mode: Mode,
        actor: Actor,
        ts: u64,
        packet: Option<&WallSample>,
        related: Option<Related>,
    ) -> Option<Decision> {
        self.decide_with_loss(mode, actor, ts, packet, related, false)
    }

    pub fn decide_with_loss(
        self,
        mode: Mode,
        actor: Actor,
        ts: u64,
        packet: Option<&WallSample>,
        related: Option<Related>,
        unattributed_loss: bool,
    ) -> Option<Decision> {
        let (corroborated_exfil, mesh_hold, flood_sever) = self.sever_authority(actor, packet);
        // Ordinary credential, persistence and process activity is common. It
        // must not produce a network alert without independent context.
        if !mesh_hold
            && !flood_sever
            && self.endpoint.is_none()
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
        let supervised = actor.family.cgroup > 1
            && actor.zone != 0
            && actor.flags & AGENT != 0
            && !actor.role.protected();
        // Check the current facts and the trusted actuator scope first.
        // Historical correlation can prioritize a review, never a response.
        let mut proposed = propose(score, count, supervised);
        if corroborated_exfil || mesh_hold || flood_sever {
            score = score.max(60);
            proposed = proposed.max(Level::Sever);
        }
        let level = proposed.min(self.enforcement_ceiling(mode, actor, packet, unattributed_loss));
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
            taint_flags: actor.flags | packet.map_or(0, |s| s.taint_flags),
            cookie: packet.map_or(0, |s| s.cookie),
            rule: strongest.label,
            factors,
            target: if level > Level::Observe { target } else { None },
            score,
            proposed,
            level,
        })
    }

    fn enforcement_ceiling(
        self,
        mode: Mode,
        actor: Actor,
        packet: Option<&WallSample>,
        unattributed_loss: bool,
    ) -> Level {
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
            || !hearth_abi::is_user_uid(s.uid)
            || (s.protocol == 6
                && (s.tcp_flags & 0x04 != 0 || (s.tcp_flags & 0x01 != 0 && s.payload_len == 0)))
        {
            return Level::Observe;
        }

        // Cloud infrastructure may also offer ordinary DNS and time
        // services. A sensitive address by itself cannot identify a metadata
        // transaction. The private control-plane roster covers TCP only.
        if (self.endpoint == Some(METADATA)
            && (s.protocol != 6 || !matches!(s.port, 80 | 443 | 8080)))
            || (self.endpoint == Some(CONTROL) && s.protocol != 6)
        {
            return Level::Observe;
        }

        let (corroborated_exfil, mesh_hold, flood_sever) = self.sever_authority(actor, packet);
        if unattributed_loss && !mesh_hold && !flood_sever {
            return Level::Observe;
        }

        // Every elevated level has a separate, current local corroborator.
        // A statistical pattern, parser error, remote reply, name or package
        // classification by itself can never authorize a response.
        let memfd = s.taint_flags & MEMFD != 0;
        let direct_sensitive = actor.direct_sensitive && self.sensitive.is_some();
        let sensitive =
            (actor.direct_sensitive || actor.lineage_credential) && self.sensitive.is_some();
        let behavior = self.behavior.is_some_and(Signal::direct_behavior);
        let protocol = self.protocol.is_some_and(Signal::direct_protocol);
        let topology = matches!(self.endpoint, Some(METADATA | CONTROL | ISOLATED));
        if memfd && topology {
            if mode == Mode::Strict
                && direct_sensitive
                && s.cgroup > 1
                && s.zone_id != 0
                && s.taint_flags & AGENT != 0
            {
                return Level::Freeze;
            }
            return Level::Sever;
        }
        if (memfd && sensitive && protocol && behavior)
            || corroborated_exfil
            || mesh_hold
            || flood_sever
        {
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

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use hearth_abi::SECOND;
    use std::net::Ipv4Addr;

    fn mk_actor(role: Role) -> Actor {
        Actor::test_actor(role)
    }

    fn mk_packet(tcp_flags: u8, payload_len: u32, taint_flags: u32) -> WallSample {
        WallSample {
            ts: 2 * SECOND,
            start: 100,
            cgroup: 4,
            cookie: 77,
            lineage: 100 ^ (42u64 << 32),
            ino: 5,
            dev: 7,
            generation: 0,
            uid: 1000,
            pid: 42,
            taint_flags,
            zone_id: 0,
            remote: Ipv4Addr::new(198, 51, 100, 10).into(),
            local: Ipv4Addr::new(10, 0, 0, 5).into(),
            port: 443,
            local_port: 50001,
            protocol: 6,
            seq: 1,
            ingress: false,
            tcp_flags,
            payload_len,
            payload: Vec::new(),
        }
    }

    #[test]
    fn data_carrying_fin_and_fin_psh_are_not_downgraded_while_empty_fin_and_rst_are() {
        let mut actor = mk_actor(Role::Package);
        actor.credential = true;
        actor.direct_sensitive = true;

        for (tcp_flags, payload_len, expected) in [
            (0x09, 512, Level::Sever), // FIN+PSH with payload
            (0x19, 512, Level::Sever), // FIN+PSH+ACK with payload
            (0x11, 512, Level::Sever), // FIN+ACK with payload
            (0x01, 0, Level::Observe), // empty FIN teardown
            (0x11, 0, Level::Observe), // empty FIN+ACK teardown
            (0x04, 512, Level::Observe), // RST
            (0x04, 0, Level::Observe),   // empty RST
        ] {
            let pkt = mk_packet(tcp_flags, payload_len, DOWNLOAD);
            let mut ev = Evidence::new(actor, Scope::External, 443, 6);
            ev.behavior = Some(Signal::ASYMMETRIC_EGRESS);
            let d = ev
                .decide(Mode::Autonomous, actor, pkt.ts, Some(&pkt), None)
                .unwrap();
            assert_eq!(
                d.level, expected,
                "tcp_flags=0x{tcp_flags:02x} payload_len={payload_len}"
            );
        }
    }

    #[test]
    fn lineage_credential_authorizes_corroborated_exfil_after_execve() {
        // Verified /usr/bin/curl (Role::Package) with lineage_credential (direct_sensitive = false).
        let mut actor = mk_actor(Role::Package);
        actor.credential = true;
        actor.direct_sensitive = false;
        actor.lineage_credential = true;
        let pkt = mk_packet(0x18, 1024, 0);
        let mut ev = Evidence::new(actor, Scope::External, 443, 6);
        ev.behavior = Some(Signal::ASYMMETRIC_EGRESS);
        let d = ev
            .decide(Mode::Autonomous, actor, pkt.ts, Some(&pkt), None)
            .unwrap();
        assert_eq!(d.level, Level::Sever);
        assert!(d.target.is_some());
    }

    #[test]
    fn media_untainted_exempt_and_tainted_developer_and_media_lose_exemption() {
        // 1. Untainted Role::Media (steam/obs/discord) with JIT or flood backpressure stays clean.
        let mut media_clean = mk_actor(Role::Media);
        media_clean.flags = WALL_ANON_EXEC;
        media_clean.flood_backpressure = true;
        let pkt = mk_packet(0x18, 1400, WALL_ANON_EXEC);
        let ev_media = Evidence::new(media_clean, Scope::External, 27015, 17);
        assert!(ev_media.behavior.is_none());
        assert!(ev_media
            .decide(Mode::Autonomous, media_clean, pkt.ts, Some(&pkt), None)
            .is_none());

        // 2. Tainted Role::Media loses exemption and is severed on corroborated exfil.
        let mut media_tainted = mk_actor(Role::Media);
        media_tainted.credential = true;
        media_tainted.direct_sensitive = true;
        media_tainted.flags = WALL_ANON_EXEC;
        let mut ev_mt = Evidence::new(media_tainted, Scope::External, 443, 6);
        ev_mt.behavior = Some(Signal::ASYMMETRIC_EGRESS);
        let d_mt = ev_mt
            .decide(Mode::Autonomous, media_tainted, pkt.ts, Some(&pkt), None)
            .unwrap();
        assert_eq!(d_mt.level, Level::Sever);

        // 3. Untainted Role::Developer retains control-plane, flood, and benign-role exemptions.
        let mut dev_clean = mk_actor(Role::Developer);
        dev_clean.flood_backpressure = true;
        let ev_dev_ctrl = Evidence::new(dev_clean, Scope::Private, 6443, 6);
        assert!(ev_dev_ctrl.endpoint.is_none());
        let ev_dev_ext = Evidence::new(dev_clean, Scope::External, 443, 6);
        assert!(ev_dev_ext.behavior.is_none());
        assert!(ev_dev_ext
            .decide(Mode::Autonomous, dev_clean, pkt.ts, Some(&pkt), None)
            .is_none());

        // 4. Tainted Role::Developer (credential or persisted) loses all three exemptions.
        for (cred, lineage_cred, persisted) in [
            (true, false, false),
            (true, true, false),
            (false, false, true),
        ] {
            let mut dev = mk_actor(Role::Developer);
            dev.credential = cred;
            dev.direct_sensitive = cred || persisted;
            dev.lineage_credential = lineage_cred;
            dev.persisted = persisted;
            dev.flood_backpressure = true;
            dev.flags = WALL_ANON_EXEC;

            let ev_ctrl = Evidence::new(dev, Scope::Private, 6443, 6);
            assert!(ev_ctrl.endpoint == Some(CONTROL));
            let d_ctrl = ev_ctrl
                .decide(Mode::Autonomous, dev, pkt.ts, Some(&pkt), None)
                .unwrap();
            assert_eq!(d_ctrl.level, Level::Sever);

            let ev_ext = Evidence::new(dev, Scope::External, 443, 6);
            assert!(ev_ext.behavior == Some(Signal::FLOOD_BACKPRESSURE));
            let d_ext = ev_ext
                .decide(Mode::Autonomous, dev, pkt.ts, Some(&pkt), None)
                .unwrap();
            assert_eq!(d_ext.level, Level::Sever);
        }
    }
}
