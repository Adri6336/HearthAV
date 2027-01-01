// SPDX-License-Identifier: GPL-2.0-only
//! The single owner of network decisions is hearthd. Replay and desktop
//! listeners have no kernel authority. Installing a response requires the
//! current policy generation, recent evidence and a live socket-map match.
#![forbid(unsafe_code)]
use super::*;
use hearth_abi::{Event, Kind, WallSample, XdpSample, SECOND};
use hearth_bpf::{WallAction, WallMode, WallStats};
use hearth_netlink::neighbors::{self, Roster};
use hearth_wall::inbound::{
    boot_sip_key, detect_linux_power_profile, discover_linux_open_ports, inspect_wall_sample,
    inspect_xdp_sample, InboundAction, InboundMode, InboundSentinel, InboundVerdict, PowerProfile,
};
use hearth_wall::{Decision, Engine, Hints, Level, Mode};

#[path = "wall/correlation.rs"]
mod correlation;
#[path = "wall/responses.rs"]
mod responses;
use correlation::Correlation;
use responses::Responses;

fn name(mode: WallMode) -> &'static str {
    match mode {
        WallMode::Off => "off",
        WallMode::Shadow => "shadow",
        WallMode::Autonomous => "autonomous",
        WallMode::Strict => "strict",
    }
}

fn parse_mode(s: &str) -> Result<WallMode> {
    match s {
        "off" => Ok(WallMode::Off),
        "shadow" => Ok(WallMode::Shadow),
        "autonomous" => Ok(WallMode::Autonomous),
        "strict" => Ok(WallMode::Strict),
        _ => Err("invalid HearthWall mode".into()),
    }
}

fn serial(s: &str) -> Result<u64> {
    let value = s.parse::<u64>()?;
    if value == 0 || value.to_string() != s {
        return Err("expected a positive numeric identifier".into());
    }
    Ok(value)
}

#[derive(Default)]
struct Account {
    reviews: u64,
    throttled: u64,
    blocked: u64,
    isolated: u64,
    last_notice: u64,
}

const WALL_RECOVERY_WINDOW: Duration = Duration::from_secs(120);
const POWER_REFRESH_WINDOW: Duration = Duration::from_secs(60);

fn inbound_mode_for(mode: WallMode) -> InboundMode {
    match mode {
        WallMode::Off => InboundMode::Off,
        WallMode::Shadow => InboundMode::Shadow,
        WallMode::Autonomous => InboundMode::Adaptive,
        WallMode::Strict => InboundMode::Strict,
    }
}

fn inbound_mode_name(mode: InboundMode) -> &'static str {
    match mode {
        InboundMode::Off => "off",
        InboundMode::Shadow => "shadow",
        InboundMode::Adaptive => "adaptive",
        InboundMode::Strict => "strict",
    }
}

fn power_profile_name(power: PowerProfile) -> &'static str {
    match power {
        PowerProfile::Battery => "battery",
        PowerProfile::AcPower => "ac",
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
struct DropCounters {
    wall_dropped: u64,
    wall_rejected: u64,
    ring_drops: u64,
    host_ring_drops: u64,
    uid_ring_drops: BTreeMap<u32, u64>,
    udp_loss: bool,
}

impl DropCounters {
    fn capture(plane: &Plane) -> Option<Self> {
        let stats = plane.wall_stats().ok()?;
        let delivery = plane.delivery().ok()?;
        // Capture per-UID counters after delivery() so every increment already
        // published to DROP_SEQUENCE is visible in its owning UID/host counter.
        let (uid_ring_drops, host_ring_drops) = plane.uid_drops().ok()?;
        Some(Self {
            wall_dropped: stats.dropped,
            wall_rejected: stats.rejected,
            ring_drops: delivery.drops,
            host_ring_drops,
            uid_ring_drops,
            udp_loss: delivery.udp_loss_recorded(),
        })
    }

    fn unattributed_ring_drops(&self) -> u64 {
        let accounted = self
            .uid_ring_drops
            .values()
            .copied()
            .fold(self.host_ring_drops, u64::saturating_add);
        self.ring_drops.saturating_sub(accounted)
    }

    fn host_regressed_from(&self, baseline: &Self) -> bool {
        self.wall_dropped > baseline.wall_dropped
            || self.wall_rejected > baseline.wall_rejected
            || self.host_ring_drops > baseline.host_ring_drops
            || self.unattributed_ring_drops() > baseline.unattributed_ring_drops()
            || (self.udp_loss && !baseline.udp_loss)
    }

    fn regressed_uids_from(&self, baseline: &Self) -> Vec<u32> {
        self.uid_ring_drops
            .iter()
            .filter_map(|(&uid, &count)| {
                let prev = baseline.uid_ring_drops.get(&uid).copied().unwrap_or(0);
                (count > prev).then_some(uid)
            })
            .collect()
    }
}

#[derive(Default)]
pub(super) struct Wall {
    requested: WallMode,
    effective: WallMode,
    loaded: bool,
    fault: Option<&'static str>,
    warned: bool,
    engine: Option<Engine>,
    inbound: Option<InboundSentinel>,
    inbound_power_checked: Option<Instant>,
    last_xdp_notice: u64,
    accounts: BTreeMap<u32, Account>,
    correlation: Correlation,
    responses: Responses,
    proc_lineages: BTreeMap<(u32, u32, u64), u64>,
    roster: Roster,
    roster_digest: String,
    pins: Vec<neighbors::Pin>,
    missing_interface: bool,
    refreshed: Option<Instant>,
    last_drops: Option<DropCounters>,
    last_drop_at: Option<Instant>,
    uid_degraded_until: BTreeMap<u32, Instant>,
    since: u64,
    declined: u64,
    released: u64,
    installed: u64,
}

fn settings() -> Result<(WallMode, String)> {
    let mode = parse_mode(config("wall")?.as_deref().unwrap_or("off"))?;
    let raw = config_limit("wall-neighbors", 96 * 1024)?.unwrap_or_default();
    if mode == WallMode::Off && !raw.is_empty() {
        return Err("neighbor pins require HearthWall".into());
    }
    Ok((mode, raw))
}

#[cfg(test)]
fn complete_samples(stats: WallStats) -> bool {
    // Malformed network input is peer-controlled. Only a failed capture or
    // an invalid private record breaks the trusted telemetry channel.
    stats.dropped == 0 && stats.rejected == 0
}

fn recent(ts: u64, current: u64) -> bool {
    ts > 0 && current.checked_sub(ts).is_some_and(|age| age <= 2 * SECOND)
}

#[derive(Clone, Copy, Default)]
struct Coverage {
    confirmed: Option<Profile>,
    pending: bool,
    retained: bool,
    managed: bool,
    degraded: bool,
}

impl Wall {
    pub(super) fn load() -> Self {
        let mut wall = Self::default();
        match settings() {
            Ok((mode, text)) => {
                wall.requested = mode;
                wall.roster_digest = digest(&text);
                if text.is_empty() {
                    return wall;
                }
                match Roster::parse(&text) {
                    Ok(pins) => wall.roster = pins,
                    Err(_) => wall.fault = Some("neighbors"),
                }
            }
            Err(_) => wall.fault = Some("configuration"),
        }
        wall
    }

    pub(super) fn attach(&mut self, ids: &[u32], guarded: bool, firewall: bool) -> Result<Plane> {
        if self.requested != WallMode::Off {
            match Plane::load_wall(ids, guarded, firewall, WallMode::Shadow) {
                Ok(mut plane) => {
                    self.refresh(&mut plane);
                    self.loaded = true;
                    self.effective = WallMode::Shadow;
                    self.engine = Some(Engine::new(Mode::Shadow));
                    let power = detect_linux_power_profile();
                    let mut sentinel =
                        InboundSentinel::new(InboundMode::Shadow, power, boot_sip_key(now()));
                    sentinel.set_protected_infrastructure(self.pins.iter().map(|p| p.1));
                    self.inbound = Some(sentinel);
                    self.inbound_power_checked = Some(Instant::now());
                    self.sync_inbound_kernel(&mut plane);
                    return Ok(plane);
                }
                Err(error) => {
                    eprintln!(
                        "HearthWall hooks unavailable, retaining baseline protection ({error})"
                    );
                    self.fault = Some("hooks");
                }
            }
        }
        Ok(if firewall {
            Plane::load_firewall(ids, guarded)?
        } else if guarded {
            Plane::load_guarded(ids)?
        } else {
            Plane::load(ids, true)?
        })
    }

    fn sync_inbound_kernel(&mut self, plane: &mut Plane) {
        let Some(inbound) = self.inbound.as_mut() else {
            return;
        };
        let (tcp, udp) = discover_linux_open_ports();
        inbound.set_open_ports(tcp, udp);
        let (open_tcp, open_udp) = inbound.open_ports();
        let _ = plane.wall_sync_open_ports(open_tcp, open_udp);
        let key = inbound.mirage_cookie_key();
        let _ = plane.wall_sync_mirage_key(key.k0, key.k1);
    }

    fn refresh(&mut self, plane: &mut Plane) {
        self.refreshed = Some(Instant::now());
        let refreshed = plane.refresh_wall_interfaces().is_ok();
        self.missing_interface = false;
        let pins = match self.roster.resolve() {
            Ok(pins) => pins,
            Err(_) => {
                self.missing_interface = true;
                Vec::new()
            }
        };
        // An old XDP owner or a renamed interface can be transient during
        // handover. Keep the socket path in shadow until all pins are bound.
        self.missing_interface |= !pins.is_empty()
            && (!refreshed || pins.iter().any(|p| !plane.wall_interface_covered(p.0)));
        if self.pins != pins {
            if plane.replace_wall_neighbors(&pins).is_ok() {
                self.pins = pins;
                if let Some(inbound) = self.inbound.as_mut() {
                    inbound.set_protected_infrastructure(self.pins.iter().map(|p| p.1));
                }
            } else {
                self.fault.get_or_insert("neighbors");
            }
        }
        self.sync_inbound_kernel(plane);
    }

    fn problem(&self) -> Option<&'static str> {
        self.fault
            .or((self.missing_interface && self.requested != WallMode::Off).then_some("neighbors"))
    }

    fn selected(&self, state: Coverage) -> WallMode {
        if !self.loaded || self.requested == WallMode::Off {
            return WallMode::Off;
        }
        if self.problem().is_some()
            || state.pending
            || state.degraded
            || state.confirmed.is_none_or(Profile::log_only)
        {
            return WallMode::Shadow;
        }
        match self.requested {
            WallMode::Strict
                if !state.managed
                    || !state.retained
                    || !matches!(state.confirmed, Some(Profile::Lockdown | Profile::Strict)) =>
            {
                WallMode::Shadow
            }
            other => other,
        }
    }

    fn sync(&mut self, plane: Option<&mut Plane>, state: Coverage) -> Result<()> {
        if self.requested != WallMode::Off && !self.loaded {
            self.fault.get_or_insert("hooks");
        }
        if state.degraded && self.effective != WallMode::Off {
            self.lost();
        }
        let next = self.selected(state);
        if next == self.effective {
            return Ok(());
        }
        let plane = plane.ok_or("missing kernel network provider")?;
        plane.configure_wall(next)?;
        self.since = now();
        self.effective = next;
        self.responses = Responses::default();
        self.correlation = Correlation::default();
        if next == WallMode::Off {
            self.proc_lineages.clear();
            self.engine = None;
            self.inbound = None;
            self.inbound_power_checked = None;
            self.refreshed = None;
        } else {
            let mode = match next {
                WallMode::Strict => Mode::Strict,
                WallMode::Autonomous => Mode::Autonomous,
                _ => Mode::Shadow,
            };
            self.engine
                .get_or_insert_with(|| Engine::new(mode))
                .set_mode(mode);
            let in_mode = inbound_mode_for(next);
            let pins = &self.pins;
            let sentinel = self.inbound.get_or_insert_with(|| {
                let mut s = InboundSentinel::new(
                    in_mode,
                    detect_linux_power_profile(),
                    boot_sip_key(now()),
                );
                s.set_protected_infrastructure(pins.iter().map(|p| p.1));
                s
            });
            sentinel.set_mode(in_mode);
            self.inbound_power_checked = Some(Instant::now());
            self.sync_inbound_kernel(plane);
        }
        Ok(())
    }

    /// Resolve the HearthWall kernel lineage (`start ^ (pid << 32)` or inherited root)
    /// for `(uid, pid, start)` so reverse `Mesh -> Wall` cues match both the process and
    /// its forked children (`RC-02`).
    pub(super) fn kernel_lineage_for(&self, uid: u32, pid: u32, start: u64) -> u64 {
        if pid > 0 && start > 0 {
            if let Some(&lin) = self.proc_lineages.get(&(uid, pid, start)) {
                return lin;
            }
            return start ^ (u64::from(pid) << 32);
        }
        0
    }

    /// Rewrite `WallEgressScrutiny` / `WallEgressHold` cues emitted from a `hearth-fusion`
    /// `Card` so they carry the HearthWall kernel root lineage instead of `Graph::serial`.
    pub(super) fn remap_fusion_cues_for_wall(
        &self,
        uid: u32,
        pid: u32,
        start: u64,
        card_lineage: u64,
        verdict: &mut hearth_fusion::mesh::MeshVerdict,
    ) -> u64 {
        let wall_lineage = self.kernel_lineage_for(uid, pid, start);
        if wall_lineage == 0 {
            return card_lineage;
        }
        for cue in &mut verdict.cues {
            if matches!(
                cue.kind,
                hearth_fusion::mesh::CueKind::WallEgressScrutiny
                    | hearth_fusion::mesh::CueKind::WallEgressHold
            ) && (cue.target_lineage == 0 || cue.target_lineage == card_lineage)
            {
                cue.target_lineage = wall_lineage;
            }
        }
        wall_lineage
    }

    /// Verify that `lineage` is kernel-tracked under `(uid, pid)` (and matching
    /// `start` when non-zero), rejecting cross-UID or unattributed lineage IDs (H1).
    pub(super) fn lineage_belongs_to_uid(
        &self,
        uid: u32,
        pid: u32,
        start: u64,
        lineage: u64,
    ) -> bool {
        if lineage == 0 {
            return true;
        }
        self.proc_lineages
            .iter()
            .any(|(&(u, p, s), &lin)| {
                u == uid && p == pid && (start == 0 || s == start) && lin == lineage
            })
    }

    fn track_event_lineage(&mut self, e: &Event) {
        if e.reason != hearth_abi::Reason::None || e.pid == 0 || e.start == 0 {
            return;
        }
        let key = (e.uid, e.pid, e.start);
        if e.kind == Kind::Exit {
            self.proc_lineages.remove(&key);
            return;
        }
        if self.proc_lineages.contains_key(&key) {
            return;
        }
        let lin = if matches!(e.kind, Kind::Fork | Kind::Exec) && e.ppid > 0 && e.pstart > 0 {
            self.proc_lineages
                .get(&(e.uid, e.ppid, e.pstart))
                .copied()
                .unwrap_or_else(|| e.start ^ (u64::from(e.pid) << 32))
        } else {
            e.start ^ (u64::from(e.pid) << 32)
        };
        if self.proc_lineages.len() >= 4096 {
            self.proc_lineages.pop_first();
        }
        self.proc_lineages.insert(key, lin);
    }

    pub(super) fn apply_mesh_scrutiny(&mut self, uid: u32, pid: u32, lineage: u64, now_ns: u64) {
        if let Some(engine) = &mut self.engine {
            engine.apply_mesh_scrutiny(uid, pid, lineage, now_ns);
        }
    }

    pub(super) fn apply_mesh_egress_hold(
        &mut self,
        uid: u32,
        pid: u32,
        lineage: u64,
        now_ns: u64,
    ) {
        if let Some(engine) = &mut self.engine {
            engine.apply_mesh_egress_hold(uid, pid, lineage, now_ns);
        }
    }

    pub(super) fn apply_mesh_watch_ioc(&mut self, peer_hash: u64, now_ns: u64) {
        self.apply_mesh_watch_ioc_for_uid(0, peer_hash, now_ns);
    }

    pub(super) fn apply_mesh_watch_ioc_for_uid(&mut self, uid: u32, peer_hash: u64, now_ns: u64) {
        if let Some(engine) = &mut self.engine {
            engine.apply_mesh_watch_ioc_for_uid(uid, peer_hash, now_ns, hearth_wall::WATCH_IOC_TTL_NS);
        }
    }

    /// Map a `hearth_wall::Decision` to a calibrated orthogonal `HearthMesh`
    /// `(Plane, Tactic, e_value)` signal ready for `service.rs` closed-loop fusion.
    ///
    /// Anti-echo invariant: `wall.mesh_egress_hold` / `wall.mesh_egress_scrutiny`
    /// return `None` so Mesh cues never loop back into Mesh as fresh evidence.
    pub(super) fn mesh_signal_for_decision(
        d: &Decision,
    ) -> Option<(hearth_fusion::mesh::Plane, hearth_fusion::mesh::Tactic, f64)> {
        use hearth_fusion::mesh::{Plane, Tactic};
        if matches!(d.rule, "wall.mesh_egress_hold" | "wall.mesh_egress_scrutiny") {
            return None;
        }
        if d.rule == "wall.mesh_watch_ioc" {
            return None;
        }
        if d.rule.starts_with("wall.inbound.") {
            return Some((Plane::Network, Tactic::InitialAccess, 5.2));
        }
        if d.rule == "wall.agentic_turn_taking"
            || d.factors.contains(&"wall.agentic_turn_taking")
        {
            let e_val = if d.factors.len() > 1 || d.score >= 50 {
                4.2
            } else {
                4.0
            };
            return Some((Plane::Network, Tactic::ExfilC2, e_val));
        }
        match d.rule {
            "wall.blocked" | "wall.isolated" => Some((Plane::Network, Tactic::ExfilC2, 5.2)),
            "wall.asymmetric_egress" | "wall.sustained_egress" | "wall.dns_tunnel" => {
                Some((Plane::Network, Tactic::ExfilC2, 4.5))
            }
            "wall.interactive_cadence"
            | "wall.periodic_egress"
            | "wall.multi_destination_cadence" => Some((Plane::Network, Tactic::ExfilC2, 3.6)),
            "wall.private_network_fanout" | "wall.admin_service" | "wall.control_plane" => {
                Some((Plane::Network, Tactic::Lateral, 4.0))
            }
            "wall.cloud_metadata" => Some((Plane::Network, Tactic::Credential, 4.8)),
            "wall.ssh_on_web"
            | "wall.tls_on_ssh"
            | "wall.tls_stack_mismatch"
            | "wall.ssh_stack_mismatch"
            | "wall.covert_protocol" => Some((Plane::Network, Tactic::DefenseEvasion, 3.8)),
            _ => None,
        }
    }

    /// Construct a zero-PII `MeshObservation` from a `hearth_wall::Decision` for
    /// `MeshEngine::ingest`, preserving the exact mapped `(Plane, Tactic)` and
    /// `d.cookie`-salted `cause_key` (`RC-02`).
    pub(super) fn mesh_observation_for_decision(
        d: &Decision,
    ) -> Option<hearth_fusion::mesh::MeshObservation> {
        let (plane, tactic, e_value) = Self::mesh_signal_for_decision(d)?;
        let salt = if d.cookie != 0 {
            d.cookie
        } else {
            d.ts / SECOND
        };
        let cause_key = salt ^ ((d.pid as u64) << 32) ^ 0x5741_4c4c;
        let edge_kind = if d.rule.starts_with("wall.inbound.") {
            hearth_fusion::mesh::EdgeKind::InboundSrv
        } else {
            hearth_fusion::mesh::EdgeKind::None
        };
        Some(hearth_fusion::mesh::MeshObservation {
            ts_ns: d.ts,
            plane,
            tactic,
            e_value,
            pid: d.pid,
            start_ns: d.start,
            lineage_id: d.lineage,
            cause_key,
            edge_kind,
            independent_physical: true,
            ..Default::default()
        })
    }

    /// Parse and apply a compact (`<= 512 B`) authenticated desktop `wall-cues`
    /// JSON frame (`wall_egress_scrutiny` | `wall_egress_hold` | `wall_watch_ioc`)
    /// straight into `HearthWall::Engine` (RC-06 bidirectional Python -> hearthd).
    pub(super) fn apply_mesh_cue(&mut self, uid: u32, payload: &[u8], now_ns: u64) -> bool {
        #[derive(serde::Deserialize)]
        struct WallCueFrame {
            kind: String,
            #[serde(default)]
            pid: u32,
            #[serde(default)]
            lineage: u64,
            #[serde(default)]
            ioc: String,
            #[serde(default)]
            peer_hash: u64,
            #[serde(default)]
            ttl_s: u64,
        }

        if payload.is_empty() || payload.len() > 512 || !hearth_abi::is_user_uid(uid) {
            return false;
        }
        let Ok(frame) = serde_json::from_slice::<WallCueFrame>(payload) else {
            return false;
        };
        let Some(engine) = &mut self.engine else {
            return false;
        };
        let kind = frame.kind.strip_prefix("cue.").unwrap_or(&frame.kind);
        let ttl_ns = |default_s: u64| {
            let secs = if frame.ttl_s == 0 {
                default_s
            } else {
                frame.ttl_s.clamp(1, 600)
            };
            secs.saturating_mul(SECOND)
        };
        match kind {
            "wall_egress_scrutiny" => {
                if (frame.pid == 0 && frame.lineage == 0) || frame.pid > i32::MAX as u32 {
                    return false;
                }
                engine.apply_mesh_scrutiny_ttl(
                    uid,
                    frame.pid,
                    frame.lineage,
                    now_ns,
                    ttl_ns(120),
                );
                true
            }
            "wall_egress_hold" => {
                if (frame.pid == 0 && frame.lineage == 0) || frame.pid > i32::MAX as u32 {
                    return false;
                }
                engine.apply_mesh_egress_hold_ttl(
                    uid,
                    frame.pid,
                    frame.lineage,
                    now_ns,
                    ttl_ns(120),
                );
                true
            }
            "wall_watch_ioc" => {
                let ttl = ttl_ns(300);
                let ioc = frame.ioc.trim();
                if ioc.len() > 256 || !ioc.bytes().all(|b| b.is_ascii_graphic()) {
                    return false;
                }
                let mut applied = false;
                if !ioc.is_empty() {
                    if let Ok(sa) = ioc.parse::<std::net::SocketAddr>() {
                        engine.apply_mesh_watch_ioc_for_uid(
                            uid,
                            hearth_wall::watch_ioc_key(sa.ip(), sa.port()),
                            now_ns,
                            ttl,
                        );
                        engine.apply_mesh_watch_ioc_for_uid(
                            uid,
                            hearth_wall::watch_ioc_ip_key(sa.ip()),
                            now_ns,
                            ttl,
                        );
                        applied = true;
                    } else if let Ok(ip) = ioc.parse::<std::net::IpAddr>() {
                        engine.apply_mesh_watch_ioc_for_uid(
                            uid,
                            hearth_wall::watch_ioc_ip_key(ip),
                            now_ns,
                            ttl,
                        );
                        applied = true;
                    } else if let Some(hex) =
                        ioc.strip_prefix("0x").or_else(|| ioc.strip_prefix("0X"))
                    {
                        if let Ok(val) = u64::from_str_radix(hex, 16) {
                            if val != 0 {
                                engine.apply_mesh_watch_ioc_for_uid(uid, val, now_ns, ttl);
                                applied = true;
                            }
                        }
                    } else if let Ok(val) = ioc.parse::<u64>() {
                        if val != 0 {
                            engine.apply_mesh_watch_ioc_for_uid(uid, val, now_ns, ttl);
                            applied = true;
                        }
                    }
                    if !applied {
                        let key = hearth_wall::watch_ioc_str_key(ioc);
                        if key != 0 {
                            engine.apply_mesh_watch_ioc_for_uid(uid, key, now_ns, ttl);
                            applied = true;
                        }
                    }
                }
                if frame.peer_hash != 0 {
                    engine.apply_mesh_watch_ioc_for_uid(uid, frame.peer_hash, now_ns, ttl);
                    applied = true;
                }
                applied
            }
            _ => false,
        }
    }

    pub(super) fn telemetry_flood_attributed(&mut self, uid: u32, lineage: u64, now_ns: u64) {
        if let Some(engine) = &mut self.engine {
            engine.telemetry_flood_attributed(uid, lineage, now_ns);
        }
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(super) fn record_saturation(&mut self, uid: u32, lineage: u64, now_ns: u64) {
        if let Some(engine) = &mut self.engine {
            engine.record_saturation(uid, lineage, now_ns);
        }
    }

    #[cfg(test)]
    pub(super) fn for_mesh_test() -> Self {
        Self {
            requested: WallMode::Autonomous,
            effective: WallMode::Autonomous,
            loaded: true,
            engine: Some(Engine::new(Mode::Autonomous)),
            ..Default::default()
        }
    }

    #[cfg(test)]
    pub(super) fn has_mesh_watch_ioc(&self, peer_hash: u64, now_ns: u64) -> bool {
        self.engine
            .as_ref()
            .is_some_and(|e| e.has_watch_ioc(peer_hash, now_ns))
    }

    fn lost(&mut self) {
        self.lost_at(Instant::now());
    }

    fn lost_at(&mut self, at: Instant) {
        if self.effective != WallMode::Off {
            if self.fault.is_none() {
                self.fault = Some("telemetry");
                self.correlation = Correlation::default();
                // Quiet Shield 1C: NEVER wipe engine state to Mode::Shadow and NEVER
                // downgrade inbound XDP Mirage to InboundMode::Shadow on telemetry drops;
                // preserve established benign baselines and inbound protection.
                if let Some(engine) = &mut self.engine {
                    engine.telemetry_unattributed_loss(now());
                }
            }
            if self.fault == Some("telemetry") {
                self.last_drop_at = Some(at);
            }
        }
    }

    fn degrade_uid_at(&mut self, uid: u32, at: Instant) {
        if self.effective != WallMode::Off {
            self.uid_degraded_until
                .insert(uid, at + WALL_RECOVERY_WINDOW);
        }
    }

    fn uid_degraded_at(&self, uid: u32, at: Instant) -> bool {
        self.uid_degraded_until
            .get(&uid)
            .is_some_and(|&until| until > at)
    }

    fn uid_degraded(&self, uid: u32) -> bool {
        self.uid_degraded_at(uid, Instant::now())
    }

    // Never let self-induced per-UID telemetry drops downgrade Autonomous/Strict
    // enforcement for high-confidence MEMFD/AGENT/DOWNLOAD, Mesh EgressHold, or
    // attributed flood-backpressure actors; only suppress uncorroborated heuristics
    // on degraded UIDs (RV-B-11 / QS-1C).
    fn uid_enforcement_suppressed_at(&self, d: &Decision, at: Instant) -> bool {
        const TAINTED: u32 = hearth_abi::MEMFD | hearth_abi::AGENT | hearth_abi::DOWNLOAD;
        let mesh_or_flood = matches!(d.rule, "wall.mesh_egress_hold" | "wall.flood_backpressure");
        self.uid_degraded_at(d.uid, at)
            && d.zone_id == 0
            && (d.taint_flags & TAINTED) == 0
            && !mesh_or_flood
    }

    fn uid_enforcement_suppressed(&self, d: &Decision) -> bool {
        self.uid_enforcement_suppressed_at(d, Instant::now())
    }

    fn check_counters(&mut self, current: Option<DropCounters>, now_at: Instant) -> bool {
        self.uid_degraded_until.retain(|_, until| *until > now_at);
        let Some(current) = current else {
            self.lost_at(now_at);
            return false;
        };
        let baseline = self.last_drops.clone().unwrap_or_default();
        // Per-UID telemetry ring-buffer drops attribute backpressure to the
        // flooding lineage without wiping engine state or downgrading HearthWall
        // or inbound XDP Mirage host-wide (V2-042 / QS-1C).
        let ts = now();
        for uid in current.regressed_uids_from(&baseline) {
            self.degrade_uid_at(uid, now_at);
            if let Some(engine) = &mut self.engine {
                engine.telemetry_flood_attributed(uid, 0, ts);
            }
        }
        if current.host_regressed_from(&baseline) {
            self.last_drops = Some(current);
            self.lost_at(now_at);
            return false;
        }
        self.last_drops = Some(current);
        if self.fault == Some("telemetry") {
            let clean = self
                .last_drop_at
                .is_some_and(|at| now_at.saturating_duration_since(at) >= WALL_RECOVERY_WINDOW);
            if !clean {
                return false;
            }
            self.fault = None;
            self.warned = false;
            self.last_drop_at = None;
            if let Some(engine) = &mut self.engine {
                let mode = engine.mode();
                engine.telemetry_recovered(mode);
            }
        }
        true
    }

    fn telemetry_ok(&mut self, plane: &Plane) -> bool {
        self.check_counters(DropCounters::capture(plane), Instant::now())
    }

    fn telemetry_intact_ro(&self, plane: &Plane) -> bool {
        let Some(current) = DropCounters::capture(plane) else {
            return false;
        };
        let baseline = self.last_drops.as_ref().cloned().unwrap_or_default();
        !current.host_regressed_from(&baseline)
            && self
                .last_drop_at
                .is_none_or(|at| at.elapsed() >= WALL_RECOVERY_WINDOW)
    }

    fn configured(&self) -> bool {
        self.requested != WallMode::Off || self.fault.is_some()
    }

    // An interface can change its name without detaching its XDP link.
    // Validate both parts of the binding again before admitting new work.
    fn pins_current(&self, plane: &Plane) -> bool {
        self.roster.resolve().is_ok_and(|pins| pins == self.pins)
            && self.pins.iter().all(|p| plane.wall_interface_covered(p.0))
    }

    pub(super) fn ready(&self, trial: bool, plane: Option<&Plane>) -> bool {
        self.problem().is_none()
            && (self.requested == WallMode::Off
                || plane.is_some_and(|p| self.telemetry_intact_ro(p) && self.pins_current(p)))
            && settings().is_ok_and(|(mode, text)| {
                mode == self.requested
                    && digest(&text) == self.roster_digest
                    && (self.effective == mode
                        || trial && mode == WallMode::Strict && self.effective == WallMode::Shadow)
            })
    }

    pub(super) fn status_for(&self, uid: u32) -> Value {
        let default = Account::default();
        let a = self.accounts.get(&uid).unwrap_or(&default);
        json!({
            "mode":name(self.effective), "configured":self.configured(),
            "active":self.engine.is_some(), "healthy":self.problem().is_none() && !self.uid_degraded(uid),
            "reviews":a.reviews, "throttled":a.throttled, "blocked":a.blocked, "isolated":a.isolated,
        })
    }

    fn summary(&self, k: WallStats, after: u64) -> Result<String> {
        let s = self.engine.as_ref().map(Engine::stats).unwrap_or_default();
        let (rows, more) = self.responses.page(zones::boot_time()?, after);
        let analysis = json!({
            "events":s.events, "samples":s.samples, "observed":s.observed,
            "throttled":s.throttled, "severed":s.severed, "frozen":s.frozen,
            "suppressed":s.suppressed, "evicted":s.evicted, "state_evictions":s.state_evictions,
            "invalid":s.invalid, "gaps":s.gaps, "malformed":s.malformed, "tls":s.tls,
            "tls_profile_changes":s.tls_profile_changes, "ssh_profile_changes":s.ssh_profile_changes,
            "tls_server":s.tls_server, "ssh":s.ssh, "ssh_kex":s.ssh_kex, "quic":s.quic,
            "dns":s.dns, "unmatched_dns":s.unmatched_dns, "beacons":s.beacons,
            "fanout":s.fanout, "interactive":s.interactive, "asymmetric":s.asymmetric
        });
        let kernel = json!({
            "sampled":k.sampled, "dropped":k.dropped, "denied":k.denied, "throttled":k.throttled,
            "malformed":k.malformed, "rejected":k.rejected, "unattributed":k.unattributed, "shared":k.shared,
            "established":k.established, "retransmits":k.retransmits, "refused_family":k.refused_family,
            "xdp_available":k.xdp_available, "xdp_generic":k.xdp_generic,
            "xdp_interfaces":k.xdp_interfaces, "xdp_skipped":k.xdp_skipped,
            "xdp_observed":k.xdp_observed, "xdp_anomalies":k.xdp_anomalies,
            "xdp_dropped":k.xdp_dropped, "neighbor_conflicts":k.neighbor_conflicts, "xdp_replies":k.xdp_replies,
            "active":k.active
        });
        let inbound = if let Some(s) = self.inbound.as_ref() {
            let st = s.stats();
            json!({
                "active": true,
                "mode": inbound_mode_name(s.mode()),
                "power": power_profile_name(s.power_profile()),
                "packets": st.packets,
                "fastpath_bypassed": st.fastpath_bypassed,
                "slow_apt_detections": st.slow_apt_detections,
                "prefix_sweeps": st.prefix_sweeps,
                "mirage_tx": st.mirage_tx,
                "mirage_verified": st.mirage_verified,
                "mirage_budget_suppressed": st.mirage_budget_suppressed,
                "normalization_drops": st.normalization_drops,
                "neighbor_conflicts": st.neighbor_conflicts,
                "quarantine_drops": st.quarantine_drops,
                "service_guard_drops": st.service_guard_drops,
                "fixed_memory_bytes": s.fixed_storage_bytes()
            })
        } else {
            json!({"active": false, "mode": "off"})
        };
        Ok(json!({
            "configured":self.configured(), "active":self.engine.is_some(), "healthy":self.problem().is_none(),
            "fault":self.problem().unwrap_or("none"), "mode":name(self.effective), "requested":name(self.requested),
            "analysis":analysis, "inbound":inbound, "kernel":kernel, "installed":self.installed, "released":self.released,
            "declined":self.declined, "restrictions":rows, "more":more,
        }).to_string())
    }

    fn crossview(&self) -> String {
        let c = &self.correlation;
        json!({"matched":c.matched,"unmatched":c.unmatched,"waiting":c.pending(),
              "evicted":c.evicted,"gate_reviews":c.joined})
        .to_string()
    }

    fn neighbors(&self, plane: Option<&Plane>) -> Result<String> {
        let pins = self.roster.resolve()?;
        let check = neighbors::compare(&pins)?;
        let covered = if pins == self.pins {
            pins.iter()
                .filter(|p| plane.is_some_and(|net| net.wall_interface_covered(p.0)))
                .count()
        } else {
            0
        };
        Ok(
            json!({"pins":pins.len(),"covered":covered,"matches":check.matches,
            "conflicts":check.conflicts,"unresolved":check.unresolved})
            .to_string(),
        )
    }

    pub(super) fn frame(
        &mut self,
        frame: &[u8; 128],
        clients: &BTreeMap<u32, Desktop>,
        pipeline: &mut Pipeline,
    ) -> (Hints, Option<Option<hearth_fusion::packages::Image>>) {
        if self.engine.is_none() {
            return (Hints::default(), None);
        }
        let Ok(e) = Event::parse(frame) else {
            self.lost();
            return (Hints::default(), None);
        };
        if e.kind == Kind::Heartbeat || !clients.contains_key(&e.uid) {
            return (Hints::default(), None);
        }
        if e.kind == Kind::Loss {
            self.degrade_uid_at(e.uid, Instant::now());
            if let Some(engine) = &mut self.engine {
                let ts = if e.ts > 0 { e.ts } else { now() };
                engine.telemetry_flood_attributed(e.uid, 0, ts);
            }
            return (Hints::default(), None);
        }
        if e.ts < self.since {
            return (Hints::default(), None);
        }
        self.track_event_lineage(&e);
        if let Some(engine) = &mut self.engine {
            self.correlation.event(&e);
            let resolved_package =
                if e.kind == Kind::Exec && e.reason == hearth_abi::Reason::None {
                    if let Some((image, path)) = pipeline.resolve_package(e.ts, e.dev, e.ino) {
                        engine.exec_provenance(&e, path);
                        Some(Some(image))
                    } else {
                        Some(None)
                    }
                } else {
                    None
                };
            engine.event(&e);
            return (engine.hints(&e), resolved_package);
        }
        (Hints::default(), None)
    }
}

// Hints describe existing fusion records. In particular, a shadow-mode DPI
// observation must never make a desktop or supervised-job action eligible.
pub(super) fn evidence(c: &Card, hints: Hints) -> Value {
    let mut body = record(c);
    if hints != Hints::default() {
        if let Some(fields) = body.as_object_mut() {
            fields.insert(
                "wall".into(),
                json!({"tls_mismatch":hints.tls_mismatch,"network_burst":hints.network_burst}),
            );
        }
    }
    body
}

/// Effective applied level when a strict-freeze recheck fails *after*
/// `wall_restrict` has already installed `WallAction::Deny` (L1).
/// Never downgrade the reported level below `Level::Sever`.
fn freeze_recheck_fallback_level(level: Level) -> Level {
    level.min(Level::Sever)
}

impl Host {
    pub(super) fn sync_wall(&mut self) -> Result<()> {
        let state = Coverage {
            confirmed: self.policy().map(Policy::profile),
            pending: self.pending.is_some()
                || self.firewall.as_ref().is_some_and(Firewall::pending),
            retained: self.retained,
            managed: self.managed.is_some(),
            degraded: self.degraded,
        };
        self.wall.sync(self.plane.as_mut(), state)?;
        if self.wall.problem().is_some() && !self.wall.warned {
            self.wall.warned = true;
            self.notice("coverage.wall")?;
        }
        Ok(())
    }

    pub(super) fn wall_admin(&mut self, request: &str) -> Result<String> {
        if request == "wall-status" || request.starts_with("wall-status ") {
            let after = request
                .strip_prefix("wall-status ")
                .map(serial)
                .transpose()?
                .unwrap_or(0);
            let kernel = self
                .plane
                .as_ref()
                .map(Plane::wall_stats)
                .transpose()?
                .unwrap_or_default();
            return self.wall.summary(kernel, after);
        }
        if request == "wall-crossview" {
            return Ok(self.wall.crossview());
        }
        if request == "wall-neighbors" {
            return self.wall.neighbors(self.plane.as_ref());
        }
        if let Some(value) = request.strip_prefix("wall-rollout ") {
            let mode = parse_mode(value)?;
            if mode == WallMode::Strict || self.managed.is_some() {
                return Err("strict requires a reviewed managed generation".into());
            }
            if mode != WallMode::Off && !self.wall.loaded {
                return Err("configure HearthWall and restart hearthd to load the hooks".into());
            }
            if mode == WallMode::Autonomous
                && (self.pending.is_some()
                    || self.degraded
                    || self.wall.problem().is_some()
                    || self.policy().is_none_or(|p| p.profile().log_only()))
            {
                return Err("requires healthy coverage and confirmed firewall policy".into());
            }
            let previous = self.wall.requested;
            let rearming = self.wall.effective == WallMode::Off && mode != WallMode::Off;
            if rearming {
                // Do not enable an old index from a previous runtime rollout.
                // Arm observation before resolving current interface identities.
                let plane = self.plane.as_mut().ok_or("missing kernel provider")?;
                plane.configure_wall(WallMode::Shadow)?;
                self.wall.refresh(plane);
            }
            self.wall.requested = mode;
            if let Err(err) = self.sync_wall() {
                self.wall.requested = previous;
                if rearming {
                    self.plane
                        .as_mut()
                        .ok_or("missing kernel provider")?
                        .configure_wall(WallMode::Off)?;
                }
                return Err(err);
            }
            self.record_ledger("wall.rollout", json!({"mode":value}));
            return Ok(name(self.wall.effective).to_owned());
        }
        if let Some(value) = request.strip_prefix("wall-unsever ") {
            let id = serial(value)?;
            self.plane
                .as_mut()
                .ok_or("missing kernel provider")?
                .wall_release(id)?;
            self.wall.responses.released(id);
            self.wall.released = self.wall.released.saturating_add(1);
            self.record_ledger("wall.released", json!({"cookie":id}));
            return Ok("released".into());
        }
        Err("invalid HearthWall request".into())
    }

    pub(super) fn checkpoint_wall(&mut self) -> Result<()> {
        if self.wall.engine.is_some() {
            if self
                .wall
                .refreshed
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(10))
                || self
                    .plane
                    .as_ref()
                    .is_some_and(|p| !self.wall.pins_current(p))
            {
                if let Some(plane) = self.plane.as_mut() {
                    self.wall.refresh(plane);
                }
            }
            let ts = now();
            if let Some(engine) = self.wall.engine.as_mut() {
                engine.expire(ts);
            }
            if self
                .wall
                .inbound_power_checked
                .is_none_or(|t| t.elapsed() >= POWER_REFRESH_WINDOW)
            {
                if let Some(inbound) = self.wall.inbound.as_mut() {
                    inbound.set_power_profile(detect_linux_power_profile());
                }
                self.wall.inbound_power_checked = Some(Instant::now());
            }
            self.wall.correlation.checkpoint(ts);
            self.wall.responses.expire(zones::boot_time()?);
            if let Some(plane) = self.plane.as_ref() {
                self.wall.telemetry_ok(plane);
            } else {
                self.wall.lost();
            }
            self.sync_wall()?;
        }
        Ok(())
    }

    pub(super) fn wall_samples(&mut self) -> Result<Vec<WallSample>> {
        if self.wall.engine.is_none() {
            return Ok(Vec::new());
        }
        let Some(p) = self.plane.as_mut() else {
            return Ok(Vec::new());
        };
        match p.drain_wall() {
            Ok(samples) => Ok(samples),
            Err(_) => {
                self.wall.lost();
                self.sync_wall()?;
                Ok(Vec::new())
            }
        }
    }

    pub(super) fn wall_xdp_samples(&mut self) -> Result<Vec<XdpSample>> {
        if self.wall.inbound.is_none() {
            return Ok(Vec::new());
        }
        let Some(p) = self.plane.as_mut() else {
            return Ok(Vec::new());
        };
        Ok(p.drain_xdp().unwrap_or_default())
    }

    pub(super) fn wall_reviews(
        &mut self,
        reviews: Vec<gate::Review>,
        limiter: &mut LedgerLimiter,
    ) -> bool {
        let mut dirty = false;
        if self.wall.engine.is_some() {
            for event in reviews {
                if self.wall.correlation.review(
                    event.uid,
                    event.pid,
                    event.dev,
                    event.ino,
                    event.ts_ns,
                ) {
                    dirty |= self.gate_warning(event.uid, event.pid, limiter);
                }
            }
        }
        dirty
    }

    fn gate_warning(&mut self, uid: u32, pid: u32, limiter: &mut LedgerLimiter) -> bool {
        if let Some(client) = self.clients.get_mut(&uid) {
            client.push("wall.gate_review", pid);
        }
        self.record_ledger_limited(
            limiter,
            uid,
            "wall.gate_review",
            json!({"uid":uid,"pid":pid}),
        )
    }

    fn respond(&mut self, d: &Decision) -> Result<Level> {
        if d.level <= Level::Observe
            || self.wall.problem().is_some()
            || self.wall.uid_enforcement_suppressed(d)
            || self.degraded
            || self.syncing
            || self.pending.is_some()
            || !self.clients.contains_key(&d.uid)
        {
            return Ok(Level::Observe);
        }
        let boot = zones::boot_time()?;
        let Some(plan) = self
            .wall
            .responses
            .plan(d, self.wall.effective, now(), boot)
        else {
            return Ok(Level::Observe);
        };
        let p = self.plane.as_mut().ok_or("missing kernel provider")?;
        // A loss can occur after the regular checkpoint, including while we
        // were waiting for the service queue. Downgrade until a clean window passes.
        if !self.wall.telemetry_ok(p) {
            self.sync_wall()?;
            return Ok(Level::Observe);
        }
        if self.wall.uid_enforcement_suppressed(d) {
            return Ok(Level::Observe);
        }
        if !self.wall.pins_current(p) {
            self.wall.missing_interface = true;
            self.sync_wall()?;
            return Ok(Level::Observe);
        }
        if !recent(d.ts, now()) {
            return Ok(Level::Observe);
        }
        if p.wall_restrict(plan.target, plan.action, plan.ttl).is_err() {
            self.wall.declined = self.wall.declined.saturating_add(1);
            return Ok(Level::Observe);
        }
        self.wall.responses.installed(d, plan, boot);
        self.wall.installed = self.wall.installed.saturating_add(1);
        if d.level == Level::Freeze && self.wall.effective == WallMode::Strict {
            if let Some(z) = self.zones.get_mut(&d.zone_id) {
                if z.verify_wall(p, d).is_ok() {
                    // The first task check can load an optional kernel iterator.
                    // Recheck loss and age before escalating to a whole job.
                    if !self.wall.telemetry_ok(p) {
                        self.sync_wall()?;
                        return Ok(freeze_recheck_fallback_level(d.level));
                    }
                    if self.wall.uid_enforcement_suppressed(d) {
                        return Ok(freeze_recheck_fallback_level(d.level));
                    }
                    if !recent(d.ts, now()) {
                        return Ok(Level::Sever);
                    }
                    if z.isolate(p).is_ok() {
                        return Ok(Level::Freeze);
                    }
                    self.notice("coverage.isolation")?;
                }
            }
        }
        Ok(d.level.min(Level::Sever))
    }

    fn publish_wall(
        &mut self,
        d: Decision,
        limiter: &mut LedgerLimiter,
        mesh: &mut hearth_fusion::mesh::MeshEngine,
        pipeline: &mut hearth_fusion::Pipeline,
    ) -> Result<bool> {
        if !self.clients.contains_key(&d.uid) {
            return Ok(false);
        }
        let applied = self.respond(&d)?;
        let acc = self.wall.accounts.entry(d.uid).or_default();
        let (rule, counter) = match applied {
            Level::Pass => return Ok(false),
            Level::Observe => ("wall.review", &mut acc.reviews),
            Level::Throttle => ("wall.throttled", &mut acc.throttled),
            Level::Sever => ("wall.blocked", &mut acc.blocked),
            Level::Freeze => ("wall.isolated", &mut acc.isolated),
        };
        *counter = counter.saturating_add(1);
        if applied > Level::Observe
            || acc.last_notice == 0
            || d.ts.saturating_sub(acc.last_notice) >= SECOND
        {
            if let Some(client) = self.clients.get_mut(&d.uid) {
                client.push(rule, d.pid);
            }
            acc.last_notice = d.ts;
        }
        let record = json!({"uid":d.uid,"pid":d.pid,"start":d.start,"ts":d.ts,
                "zone":d.zone_id,"rule":d.rule,"score":d.score,"factors":d.factors,
                "proposed":d.proposed as u8,"selected":d.level as u8,"applied":applied as u8});
        let mut dirty = if applied > Level::Observe {
            self.record_ledger(rule, record)
        } else {
            self.record_ledger_limited(limiter, d.uid, rule, record)
        };
        if let Some(obs) = Wall::mesh_observation_for_decision(&d) {
            let mesh_verdict = mesh.ingest(&obs);
            let cue_ts = if d.ts > 0 { d.ts } else { now() };
            self.dispatch_mesh_cues(pipeline, Some(d.uid), d.lineage, &mesh_verdict, cue_ts);
            if mesh_verdict.response_level >= 3 {
                mesh_orch::apply_mesh_cut_the_fuse(
                    mesh.mode(),
                    self.degraded,
                    Some(d.uid),
                    d.pid,
                    d.lineage,
                    &mesh_verdict,
                    cue_ts,
                    &mut self.wall,
                    self.plane.as_mut(),
                    &mut self.mesh_quarantines,
                );
            }
            if (mesh_verdict.response_level >= 3
                || mesh_verdict.rule_id == "mesh.esys_advisory_only")
                && self.clients.contains_key(&d.uid)
            {
                dirty |= self.record_ledger_limited(
                    limiter,
                    d.uid,
                    mesh_verdict.rule_id,
                    json!({
                        "uid": d.uid,
                        "pid": d.pid,
                        "lineage": d.lineage,
                        "wall_rule": d.rule,
                        "level": mesh_verdict.response_level,
                        "planes_mask": mesh_verdict.active_planes_mask,
                        "tactics": mesh_verdict.tactic_count
                    }),
                );
                if let Some(client) = self.clients.get_mut(&d.uid) {
                    client.push(mesh_verdict.rule_id, d.pid);
                }
            }
        }
        if self.wall.correlation.warning(d.uid, d.pid, d.start, d.ts) {
            dirty |= self.gate_warning(d.uid, d.pid, limiter);
        }
        Ok(dirty)
    }

    pub(super) fn run_wall(
        &mut self,
        samples: Vec<WallSample>,
        limiter: &mut LedgerLimiter,
        mesh: &mut hearth_fusion::mesh::MeshEngine,
        pipeline: &mut hearth_fusion::Pipeline,
    ) -> Result<bool> {
        if self.wall.engine.is_none() {
            return Ok(false);
        }
        if self.degraded || self.wall.problem().is_some() {
            self.sync_wall()?;
        }
        let mut inbound_decisions: Vec<Decision> = Vec::new();
        if let Some(engine) = &mut self.wall.engine {
            for s in samples {
                if s.ts >= self.wall.since && self.clients.contains_key(&s.uid) {
                    self.wall.correlation.packet(&s);
                    engine.sample(&s);
                    if s.ingress {
                        if let Some(inbound) = self.wall.inbound.as_mut() {
                            if let Some(d) = inspect_wall_sample(inbound, &s) {
                                inbound_decisions.push(d);
                            }
                        }
                    }
                }
            }
        }
        let mut dirty = false;
        while let Some(d) = self.wall.engine.as_mut().and_then(Engine::pop) {
            dirty |= self.publish_wall(d, limiter, mesh, pipeline)?;
        }
        for d in inbound_decisions {
            dirty |= self.publish_wall(d, limiter, mesh, pipeline)?;
        }
        Ok(dirty)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum XdpEnforcement {
    ObserveOnly,
    InlineDrop,
    MirageArmed,
    Quarantined,
    UpdateFailed,
}

impl XdpEnforcement {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ObserveOnly => "observe_only",
            Self::InlineDrop => "inline_drop",
            Self::MirageArmed => "mirage_armed",
            Self::Quarantined => "quarantined",
            Self::UpdateFailed => "update_failed",
        }
    }

    const fn applied_level(self) -> Level {
        match self {
            Self::ObserveOnly | Self::UpdateFailed => Level::Observe,
            Self::MirageArmed => Level::Throttle,
            Self::InlineDrop | Self::Quarantined => Level::Sever,
        }
    }

    const fn notice(self) -> &'static str {
        match self.applied_level() {
            Level::Sever | Level::Freeze => "wall.blocked",
            Level::Throttle => "wall.throttled",
            Level::Observe | Level::Pass => "wall.review",
        }
    }
}

/// Apply any kernel XDP policy action implied by `verdict` and report the exact
/// enforcement outcome, distinguishing inline drops, confirmed map updates, and
/// failed kernel policy requests so notifications never over-report blocks.
#[allow(clippy::too_many_arguments)]
fn apply_xdp_policy(
    effective: WallMode,
    enforce: bool,
    remote: std::net::IpAddr,
    verdict: &InboundVerdict,
    power: PowerProfile,
    protected: bool,
    arm_mirage: impl FnOnce(std::net::IpAddr, u8, u8, u16, u8, u8, Duration) -> io::Result<()>,
    quarantine: impl FnOnce(std::net::IpAddr, Duration) -> io::Result<()>,
) -> XdpEnforcement {
    if !enforce {
        return XdpEnforcement::ObserveOnly;
    }
    if matches!(
        verdict.rule,
        "wall.neighbor_conflict" | "wall.ndp_neighbor_conflict"
    ) {
        return XdpEnforcement::InlineDrop;
    }
    if verdict.rule == "wall.normalization_evasion_drop" {
        // Host-wide malformed packet drops are gated to managed Strict mode in wall_xdp.bpf.c.
        return if effective == WallMode::Strict {
            XdpEnforcement::InlineDrop
        } else {
            XdpEnforcement::ObserveOnly
        };
    }
    if remote.is_loopback() || protected {
        return XdpEnforcement::ObserveOnly;
    }
    if verdict.action == InboundAction::MirageSynAck {
        let Some(reply) = verdict.mirage else {
            return XdpEnforcement::ObserveOnly;
        };
        let (synack_max, zwp_max) = match power {
            PowerProfile::Battery => (1, 2),
            PowerProfile::AcPower => (2, 4),
        };
        return match arm_mirage(
            remote,
            reply.persona.id,
            reply.persona.ttl,
            reply.window,
            synack_max,
            zwp_max,
            Duration::from_secs(120),
        ) {
            Ok(()) => XdpEnforcement::MirageArmed,
            Err(_) => XdpEnforcement::UpdateFailed,
        };
    }
    if let Some(ttl) = verdict.quarantine_ttl() {
        return match quarantine(remote, ttl) {
            Ok(()) => XdpEnforcement::Quarantined,
            Err(_) => XdpEnforcement::UpdateFailed,
        };
    }
    XdpEnforcement::ObserveOnly
}

impl Host {
    pub(super) fn run_wall_xdp(
        &mut self,
        samples: Vec<XdpSample>,
        limiter: &mut LedgerLimiter,
        mesh: &mut hearth_fusion::mesh::MeshEngine,
    ) -> Result<bool> {
        if samples.is_empty() || self.wall.inbound.is_none() {
            return Ok(false);
        }
        if self.degraded || self.wall.problem().is_some() {
            self.sync_wall()?;
        }
        let enforce = matches!(self.wall.effective, WallMode::Autonomous | WallMode::Strict)
            && !self.degraded
            && !self.syncing
            && self.pending.is_none()
            && self.wall.problem().is_none();
        let mut dirty = false;
        for ev in samples {
            if ev.ts < self.wall.since {
                continue;
            }
            let (verdict, power, protected) = {
                let Some(inbound) = self.wall.inbound.as_mut() else {
                    break;
                };
                let v = inspect_xdp_sample(inbound, &ev);
                (
                    v,
                    inbound.power_profile(),
                    inbound.is_protected_infrastructure(ev.remote),
                )
            };
            let plane_cell = std::cell::RefCell::new(self.plane.as_mut());
            let enforcement = apply_xdp_policy(
                self.wall.effective,
                enforce,
                ev.remote,
                &verdict,
                power,
                protected,
                |ip, persona_id, ttl, win, syn_max, zwp_max, dur| {
                    match plane_cell.borrow_mut().as_deref_mut() {
                        Some(plane) => plane.wall_xdp_arm_mirage(
                            ip, persona_id, ttl, win, syn_max, zwp_max, dur,
                        ),
                        None => Err(io::Error::other("missing kernel provider")),
                    }
                },
                |ip, ttl| match plane_cell.borrow_mut().as_deref_mut() {
                    Some(plane) => plane.wall_xdp_quarantine(ip, ttl),
                    None => Err(io::Error::other("missing kernel provider")),
                },
            );
            match enforcement {
                XdpEnforcement::MirageArmed | XdpEnforcement::Quarantined => {
                    self.wall.installed = self.wall.installed.saturating_add(1);
                }
                XdpEnforcement::UpdateFailed => {
                    self.wall.declined = self.wall.declined.saturating_add(1);
                }
                XdpEnforcement::ObserveOnly | XdpEnforcement::InlineDrop => {}
            }
            if verdict.level < Level::Observe || verdict.rule.is_empty() {
                continue;
            }
            let applied = enforcement.applied_level();
            let notice = enforcement.notice();
            if verdict.level >= Level::Observe {
                let peer_hash = mesh_orch::keyed_peer_hash(ev.remote);
                let xdp_e = (f64::from(verdict.score) / 10.0).clamp(3.0, 5.4);
                let cause_key = (ev.ts / SECOND) ^ peer_hash.rotate_left(7);
                let _ = mesh.ingest_xdp_verdict(peer_hash, ev.ts, xdp_e, cause_key);
            }
            let record = json!({
                "uid": 0,
                "pid": 0,
                "ts": ev.ts,
                "rule": verdict.rule,
                "score": verdict.score,
                "selected": verdict.level as u8,
                "applied": applied as u8,
                "enforced": applied > Level::Observe,
                "xdp_policy": enforcement.as_str(),
                "mirage_verified": verdict.mirage_verified,
                "xdp": true
            });
            dirty |= self.record_ledger_limited(limiter, 0, notice, record);
            if verdict.userspace_notified
                && (self.wall.last_xdp_notice == 0
                    || ev.ts.saturating_sub(self.wall.last_xdp_notice) >= 5 * SECOND)
            {
                for client in self.clients.values_mut() {
                    client.push(notice, 0);
                }
                self.wall.last_xdp_notice = ev.ts;
            }
        }
        Ok(dirty)
    }
}

#[cfg(test)]
#[path = "wall/tests.rs"]
mod tests;

#[cfg(test)]
mod turn_taking_mesh_bridge_tests {
    use super::*;
    use hearth_abi::{Class, Kind, WallSample};
    use hearth_fusion::mesh::{MeshEngine, MeshMode, MeshObservation, MeshPower, Plane, Tactic};

    fn make_decision(rule: &'static str, score: u8, factors: Vec<&'static str>) -> Decision {
        Decision {
            uid: 1000,
            pid: 4242,
            start: 12345,
            ts: 50 * SECOND,
            cgroup: 9,
            lineage: 0xABCD_1234,
            zone_id: 0,
            taint_flags: 0,
            cookie: 8888,
            target: None,
            level: Level::Observe,
            proposed: Level::Observe,
            rule,
            factors,
            score,
        }
    }

    #[test]
    fn wall_turn_taking_mesh_signal_is_solo_r1_and_corroborated_r3() {
        let d = make_decision(
            "wall.agentic_turn_taking",
            36,
            vec!["wall.agentic_turn_taking"],
        );
        let Some((plane, tactic, e_val)) = Wall::mesh_signal_for_decision(&d) else {
            panic!("expected mesh signal for wall.agentic_turn_taking");
        };
        assert_eq!(plane, Plane::Network);
        assert_eq!(tactic, Tactic::ExfilC2);
        assert!((3.8..=4.2).contains(&e_val), "unexpected e_val={e_val}");

        // Anti-echo: Mesh cue decisions must never feed back into Mesh.
        let hold = make_decision("wall.mesh_egress_hold", 60, vec!["wall.mesh_egress_hold"]);
        assert!(Wall::mesh_signal_for_decision(&hold).is_none());
        let scrut = make_decision(
            "wall.mesh_egress_scrutiny",
            24,
            vec!["wall.mesh_egress_scrutiny"],
        );
        assert!(Wall::mesh_signal_for_decision(&scrut).is_none());

        // Solo turn-taking in MeshEngine stays advisory (R1, zero containment).
        let mut mesh = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
        let Some(obs) = Wall::mesh_observation_for_decision(&d) else {
            panic!("expected MeshObservation");
        };
        let v_solo = mesh.ingest(&obs);
        assert!(
            v_solo.response_level <= 1,
            "solo agentic turn-taking must stay <= R1, got R{}",
            v_solo.response_level
        );

        // Corroborated with an independent host plane (Kernel credential read + execution) -> R3!
        let host_obs = MeshObservation {
            ts_ns: d.ts + 2 * SECOND,
            plane: Plane::Kernel,
            tactic: Tactic::Credential,
            e_value: 10.0,
            pid: d.pid,
            start_ns: d.start,
            lineage_id: d.lineage,
            cause_key: 0xDEAD_BEEF,
            independent_physical: true,
            ..Default::default()
        };
        let v_corr = mesh.ingest(&host_obs);
        assert!(
            v_corr.response_level >= 3,
            "corroborated turn-taking + host plane must reach >= R3, got R{}",
            v_corr.response_level
        );
    }

    struct FrameSpec {
        ts: u64,
        start: u64,
        pstart: u64,
        ino: u64,
        pid: u32,
        ppid: u32,
        kind: Kind,
        class: Class,
        uid: u32,
        remote_v4: Option<([u8; 4], u16, u8)>,
    }

    fn encode_event_frame(sp: FrameSpec) -> [u8; 128] {
        let mut f = [0u8; 128];
        let put_u64 = |buf: &mut [u8; 128], off: usize, v: u64| {
            if let Some(d) = buf.get_mut(off..off + 8) {
                d.copy_from_slice(&v.to_le_bytes());
            }
        };
        let put_u32 = |buf: &mut [u8; 128], off: usize, v: u32| {
            if let Some(d) = buf.get_mut(off..off + 4) {
                d.copy_from_slice(&v.to_le_bytes());
            }
        };
        put_u64(&mut f, 0, sp.ts);
        put_u64(&mut f, 8, sp.start);
        put_u64(&mut f, 16, sp.pstart);
        put_u64(&mut f, 24, 99); // cgroup
        put_u64(&mut f, 32, sp.ino);
        put_u64(&mut f, 40, 0); // count (must be 0 for process frames)
        put_u32(&mut f, 48, sp.pid);
        put_u32(&mut f, 52, sp.ppid);
        put_u32(&mut f, 56, 1); // dev
        put_u32(&mut f, 60, sp.kind as u32);
        put_u32(&mut f, 64, sp.class as u32);
        put_u32(&mut f, 68, sp.uid);
        if let Some(d) = f.get_mut(72..79) {
            d.copy_from_slice(b"python3");
        }
        put_u32(&mut f, 88, 1); // generation
        put_u32(&mut f, 96, hearth_abi::INTERPRETER); // taint_flags
        if let Some((ip, port, proto)) = sp.remote_v4 {
            if let Some(d) = f.get_mut(104..108) {
                d.copy_from_slice(&ip);
            }
            if let Some(d) = f.get_mut(120..122) {
                d.copy_from_slice(&port.to_le_bytes());
            }
            if let Some(b) = f.get_mut(122) {
                *b = 2; // AF_INET
            }
            if let Some(b) = f.get_mut(123) {
                *b = proto;
            }
        }
        f
    }

    #[test]
    fn rc02_e2e_pipeline_card_and_wall_decision_fuse_and_propagate_cues() {
        use hearth_fusion::mesh::{CueCommand, CueKind, MeshVerdict};
        use std::net::Ipv4Addr;

        let uid = 1000u32;
        let pid = 51_234u32;
        let start = 88_000_000_000u64;
        let t0 = 100 * SECOND;

        // 1. Feed real events through real `hearth_fusion::Pipeline` -> produces Card with Graph::serial lineage
        let mut pipeline = hearth_fusion::Pipeline::default();
        let f_exec = encode_event_frame(FrameSpec {
            ts: t0,
            start,
            pstart: 1,
            ino: 700,
            pid,
            ppid: 1,
            kind: Kind::Exec,
            class: Class::UserExec,
            uid,
            remote_v4: None,
        });
        let f_cred = encode_event_frame(FrameSpec {
            ts: t0 + SECOND,
            start,
            pstart: 1,
            ino: 701,
            pid,
            ppid: 1,
            kind: Kind::Open,
            class: Class::Credential,
            uid,
            remote_v4: None,
        });
        let f_conn = encode_event_frame(FrameSpec {
            ts: t0 + 2 * SECOND,
            start,
            pstart: 1,
            ino: 0,
            pid,
            ppid: 1,
            kind: Kind::Connect,
            class: Class::Tcp,
            uid,
            remote_v4: Some(([198, 51, 100, 77], 443, 6)),
        });
        assert!(pipeline.feed(&f_exec).is_ok());
        assert!(pipeline.feed(&f_cred).is_ok());
        let cards = pipeline.feed(&f_conn).unwrap_or_default();
        let Some(cred_card) = cards
            .iter()
            .find(|c| c.rule == "sensor.credential_egress")
            .cloned()
        else {
            panic!("expected real Pipeline sensor.credential_egress card");
        };

        // 2. Feed real Event + WallSample turns for exact same `(pid, start)` into real `hearth_wall::Engine`
        let mut wall_engine = Engine::new(Mode::Autonomous);
        if let Ok(e_exec) = Event::parse(&f_exec) {
            wall_engine.exec_provenance(&e_exec, "/usr/bin/python3");
            wall_engine.event(&e_exec);
        }
        let mut s = WallSample {
            ts: t0 + 3 * SECOND,
            start,
            cgroup: 99,
            cookie: 90_001,
            ino: 700,
            dev: 1,
            generation: 1,
            uid,
            pid,
            zone_id: 0,
            taint_flags: hearth_abi::INTERPRETER,
            lineage: start ^ (u64::from(pid) << 32),
            local: Ipv4Addr::new(10, 0, 0, 2).into(),
            remote: Ipv4Addr::new(198, 51, 100, 77).into(),
            local_port: 45_000,
            port: 443,
            protocol: 6,
            tcp_flags: 0x18,
            ingress: false,
            seq: 1000,
            payload_len: 1200,
            payload: Vec::new(),
        };
        let mut tx_seq = 1000u32;
        let mut rx_seq = 5000u32;
        for turn in 0..6u32 {
            s.ts += 600_000_000;
            s.ingress = false;
            s.seq = tx_seq;
            s.payload_len = 1200 + turn * 800;
            wall_engine.sample(&s);
            tx_seq = tx_seq.wrapping_add(s.payload_len);

            s.ts += 900_000_000;
            s.ingress = true;
            s.seq = rx_seq;
            s.payload_len = 700 + turn * 300;
            wall_engine.sample(&s);
            rx_seq = rx_seq.wrapping_add(s.payload_len);
        }
        let mut wall_dec: Option<Decision> = None;
        while let Some(d) = wall_engine.pop() {
            if d.rule == "wall.agentic_turn_taking" {
                wall_dec = Some(d);
            }
        }
        let Some(d) = wall_dec else {
            panic!("expected real Wall wall.agentic_turn_taking decision");
        };

        // Confirm genuine split-brain lineage IDs: Graph::serial (1) vs start^(pid<<32)!
        assert_ne!(cred_card.lineage, d.lineage);
        assert_eq!(cred_card.pid, d.pid);
        assert_eq!(cred_card.start, d.start);

        // 3. Feed BOTH into MeshEngine -> MUST fuse to >= R3!
        let mut mesh = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
        let v_host = mesh.ingest_fusion_card_with_path(&cred_card, None);
        assert!(v_host.response_level <= 2);
        let Some(wall_obs) = Wall::mesh_observation_for_decision(&d) else {
            panic!("expected MeshObservation for real Wall decision");
        };
        assert_eq!(wall_obs.tactic, Tactic::ExfilC2);
        let v_fused = mesh.ingest(&wall_obs);
        assert!(
            v_fused.response_level >= 3,
            "RC-02 e2e Pipeline Card + Wall Decision must fuse to >= R3, got R{}",
            v_fused.response_level
        );

        // 4. Verify Wall::mesh_observation_for_decision preserves exact tactics (no tactic erasure!)
        let meta_obs = Wall::mesh_observation_for_decision(&make_decision(
            "wall.cloud_metadata",
            48,
            vec!["wall.cloud_metadata"],
        ));
        assert_eq!(meta_obs.map(|o| o.tactic), Some(Tactic::Credential));
        let fan_obs = Wall::mesh_observation_for_decision(&make_decision(
            "wall.private_network_fanout",
            37,
            vec!["wall.private_network_fanout"],
        ));
        assert_eq!(fan_obs.map(|o| o.tactic), Some(Tactic::Lateral));
        let ssh_obs = Wall::mesh_observation_for_decision(&make_decision(
            "wall.ssh_on_web",
            36,
            vec!["wall.ssh_on_web"],
        ));
        assert_eq!(ssh_obs.map(|o| o.tactic), Some(Tactic::DefenseEvasion));

        // 5. Verify reverse Mesh -> Wall cue propagation matches BOTH parent PID and forked child!
        let mut wall = Wall::for_mesh_test();
        let child_pid = 51_235u32;
        let child_start = 89_000_000_000u64;
        if let Ok(e_p) = Event::parse(&f_exec) {
            wall.track_event_lineage(&e_p);
            if let Some(eng) = &mut wall.engine {
                eng.exec_provenance(&e_p, "/usr/bin/python3");
                eng.event(&e_p);
            }
        }
        let f_fork = encode_event_frame(FrameSpec {
            ts: t0 + 4 * SECOND,
            start: child_start,
            pstart: start,
            ino: 700,
            pid: child_pid,
            ppid: pid,
            kind: Kind::Fork,
            class: Class::Other,
            uid,
            remote_v4: None,
        });
        if let Ok(e_c) = Event::parse(&f_fork) {
            wall.track_event_lineage(&e_c);
            if let Some(eng) = &mut wall.engine {
                eng.event(&e_c);
            }
        }
        let mut cue_verdict = MeshVerdict {
            cues: vec![CueCommand {
                kind: CueKind::WallEgressHold,
                target_pid: pid,
                target_lineage: cred_card.lineage, // Graph::serial (1)!
                target_artifact: 0,
                target_peer: 0,
                ts_ns: t0 + 5 * SECOND,
                origin_plane: Plane::Immune,
                cue_seq: 1,
                coalesced: false,
            }],
            ..Default::default()
        };
        let wall_lin = wall.remap_fusion_cues_for_wall(
            uid,
            pid,
            start,
            cred_card.lineage,
            &mut cue_verdict,
        );
        let expected_kernel_lin = start ^ (u64::from(pid) << 32);
        assert_eq!(wall_lin, expected_kernel_lin);
        assert_eq!(
            cue_verdict.cues.first().map(|c| c.target_lineage),
            Some(expected_kernel_lin)
        );
        wall.apply_mesh_egress_hold(uid, pid, wall_lin, t0 + 5 * SECOND);

        // Child process connecting outbound now inherits parent's kernel lineage and triggers hold!
        let mut child_sample = s.clone();
        child_sample.pid = child_pid;
        child_sample.start = child_start;
        child_sample.lineage = expected_kernel_lin;
        child_sample.ts = t0 + 6 * SECOND;
        child_sample.ingress = false;
        child_sample.payload_len = 512;
        if let Some(eng) = &mut wall.engine {
            eng.sample(&child_sample);
            let mut saw_hold = false;
            while let Some(cd) = eng.pop() {
                if cd.pid == child_pid && cd.factors.contains(&"wall.mesh_egress_hold") {
                    saw_hold = true;
                }
            }
            assert!(
                saw_hold,
                "reverse Mesh->Wall egress hold cue must match forked child via kernel lineage"
            );
        }
    }

    #[test]
    fn l1_freeze_recheck_failure_reports_sever_not_observe() {
        assert_eq!(freeze_recheck_fallback_level(Level::Freeze), Level::Sever);
        assert_eq!(freeze_recheck_fallback_level(Level::Sever), Level::Sever);
        assert_eq!(freeze_recheck_fallback_level(Level::Throttle), Level::Throttle);
    }

    #[test]
    fn h1_lineage_belongs_to_uid_rejects_cross_uid_and_untracked() {
        let mut wall = Wall::for_mesh_test();
        let f_exec = encode_event_frame(FrameSpec {
            ts: 100 * SECOND,
            start: 50_000_000_000,
            pstart: 0,
            ino: 123,
            pid: 4242,
            ppid: 1,
            kind: Kind::Exec,
            class: Class::Other,
            uid: 1000,
            remote_v4: None,
        });
        let Ok(e) = Event::parse(&f_exec) else {
            panic!("failed to parse synthetic exec frame");
        };
        wall.track_event_lineage(&e);
        let lin = 50_000_000_000u64 ^ (4242u64 << 32);
        assert!(wall.lineage_belongs_to_uid(1000, 4242, 50_000_000_000, lin));
        assert!(wall.lineage_belongs_to_uid(1000, 4242, 0, lin));
        assert!(!wall.lineage_belongs_to_uid(1001, 4242, 50_000_000_000, lin));
        assert!(!wall.lineage_belongs_to_uid(1000, 9999, 0, lin));
        assert!(!wall.lineage_belongs_to_uid(1000, 4242, 0, 0xDEAD_BEEF));
    }
}
