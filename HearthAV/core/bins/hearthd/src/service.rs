// SPDX-License-Identifier: GPL-2.0-only
//! One writer owns all live state. Desktop peers cannot issue control commands.
use super::*;
#[path = "analysis.rs"]
mod analysis;
#[path = "applications.rs"]
mod applications;
#[path = "delivery.rs"]
mod delivery;
#[path = "managed.rs"]
mod managed;
#[path = "readiness.rs"]
mod readiness;
#[path = "zones.rs"]
mod zones;
use applications::Applications;
use hearth_bpf::Plane;
use hearth_ipc::{self as ipc, Listener, ROOT, STATE};
use hearth_ledger::Ledger;
use hearth_netlink::Firewall;
use hearth_policy::{Policy, Profile};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    os::{fd::OwnedFd, unix::fs::MetadataExt},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zones::Zone;

fn transition_deadline(start: u64, end: u64, t: u64) -> Result<u64> {
    if t < start || end.saturating_sub(t) < 2 || end.saturating_sub(start) > 120 {
        return Err("expired transition".into());
    }
    Ok(end.checked_mul(1_000_000_000).ok_or("invalid deadline")?)
}

fn missing_tasks(
    tasks: Vec<u32>,
    visible: bool,
    exists: impl Fn(u32) -> io::Result<bool>,
) -> Option<BTreeSet<u32>> {
    if !visible {
        return None;
    }
    let mut missing = BTreeSet::new();
    for pid in tasks {
        if !exists(pid).ok()? {
            missing.insert(pid);
        }
    }
    Some(missing)
}

/// Only consecutive comparable samples can indicate a persistent discrepancy.
fn repeated_missing(previous: &mut BTreeSet<u32>, sample: Option<BTreeSet<u32>>) -> Option<usize> {
    let count = sample
        .as_ref()
        .map(|ids| ids.intersection(previous).count());
    *previous = sample.unwrap_or_default();
    count
}

fn digest(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}
fn now() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // CLOCK_MONOTONIC is also the Python desktop's freshness reference.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}
fn config(name: &str) -> Result<Option<String>> {
    config_limit(name, 4096)
}
fn config_limit(name: &str, limit: u64) -> Result<Option<String>> {
    let path = Path::new("/etc/hearthd").join(name);
    Ok(root_text(&path, limit, false)?.map(|s| s.trim().to_owned()))
}
fn root_text(path: &Path, limit: u64, fresh: bool) -> Result<Option<String>> {
    use std::os::unix::fs::OpenOptionsExt;
    let m = match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        r => r?,
    };
    ipc::check_dir(path.parent().ok_or("missing parent")?, 0)?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.len() > limit {
        return Err("untrusted configuration".into());
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let pinned = file.metadata()?;
    if pinned.ino() != m.ino()
        || pinned.dev() != m.dev()
        || pinned.nlink() != 1
        || !pinned.is_file()
        || pinned.uid() != 0
        || pinned.mode() & 0o022 != 0
    {
        return Err("untrusted configuration".into());
    }
    let mut content = String::new();
    if Read::by_ref(&mut file)
        .take(limit + 1)
        .read_to_string(&mut content)? as u64
        > limit
    {
        return Err("oversize configuration".into());
    }
    if fresh
        && (pinned.mode() & 0o7777 != 0o644
            || pinned.modified()?.elapsed()? > Duration::from_secs(30))
    {
        return Err("watchdog approval missing or expired".into());
    }
    Ok(Some(content))
}
fn enroll(raw: &str) -> Result<Vec<u32>> {
    let mut uids = Vec::new();
    for token in raw.split_whitespace() {
        let uid = token.parse::<u32>()?;
        if !(1000..60000).contains(&uid)
            || uid.to_string() != token
            || uids.contains(&uid)
            || uids.len() >= 64
        {
            return Err("invalid enrollment".into());
        }
        uids.push(uid);
    }
    if uids.is_empty() {
        return Err("empty enrollment".into());
    }
    Ok(uids)
}
struct Desktop {
    reports: delivery::Reports,
    listener: Listener,
    extended: Listener,
    apps: Listener,
    serial: u64,
    shadow_count: u64,
    latest: Option<Value>,
    rows: VecDeque<(u64, String, u32, u64)>,
}
impl Desktop {
    fn push(&mut self, rule: &str, pid: u32) {
        if matches!(rule, "fw.shadow" | "fusion.suspicion") {
            return;
        }
        if self.rows.len() >= 32 {
            if let Some((serial, rule, ..)) = self.rows.pop_front() {
                self.reports.evict(serial, &rule);
            }
        }
        self.serial += 1;
        self.reports.publish(rule);
        self.rows
            .push_back((self.serial, rule.to_owned(), pid, now()));
    }
}
struct Host {
    delivery: delivery::Queue,
    managed: Option<String>,
    degraded: bool,
    plane: Option<Plane>,
    file_policies: BTreeSet<u32>,
    apps: Applications,
    zones: BTreeMap<u32, Zone>,
    firewall: Option<Firewall>,
    ledger: Ledger,
    clients: BTreeMap<u32, Desktop>,
    pending: Option<String>,
    syncing: bool,
    staged: Option<Vec<u8>>,
    shadow_until: Option<Instant>,
    gen: u64,
    retained: bool,
    apps_warned: bool,
    coverage: &'static str,
}
impl Host {
    fn notice(&mut self, rule: &str) -> Result<()> {
        if matches!(
            rule,
            "coverage.invalid_frame"
                | "coverage.udp_reporting"
                | "coverage.journal"
                | "coverage.rules"
                | "coverage.cross_view"
                | "coverage.learning"
                | "fw.tamper"
        ) {
            self.degraded = true;
        }
        self.ledger.add(rule, json!({}))?;
        for d in self.clients.values_mut() {
            d.push(rule, 0)
        }
        Ok(())
    }
    fn revision(&self) -> String {
        self.source()
            .map(|p| digest(&p.render()))
            .unwrap_or_else(|| digest("off"))
    }
    fn edit(&mut self, doc: &str) -> Result<String> {
        let current = self.source().cloned().unwrap_or_default();
        self.apply(current.with_settings(&Policy::parse(doc)?)?)
    }
    fn policy(&self) -> Option<&Policy> {
        self.firewall.as_ref().and_then(Firewall::current)
    }
    fn source(&self) -> Option<&Policy> {
        self.firewall.as_ref().and_then(Firewall::source)
    }
    fn sync_plane(&mut self) -> Result<()> {
        self.syncing = true;
        let policy = self.policy().cloned().unwrap_or_default();
        if let Some(plane) = self.plane.as_mut() {
            plane.replace_policy(&policy)?;
        }
        self.apps
            .refresh(self.plane.as_mut(), self.firewall.as_ref(), true)?;
        self.syncing = false;
        Ok(())
    }
    fn apply(&mut self, candidate: Policy) -> Result<String> {
        if self.pending.is_some() {
            return Err("a change is already pending".into());
        }
        if self.firewall.is_none() {
            return Err("firewall control is disabled".into());
        }
        if self.policy().is_some_and(|p| p.profile().log_only()) {
            return Err("end the preview first".into());
        }
        if candidate.profile().log_only() && self.coverage != "lsm" {
            return Err("preview requires LSM monitoring".into());
        }
        hearth_netlink::check_capacity(&candidate)?;
        let source = candidate.render();
        let settings = candidate.settings()?.render();
        if settings.len() > 96 * 1024 {
            return Err("policy exceeds local revision limit".into());
        }
        let id = format!(
            "{:x}",
            Sha256::new()
                .chain_update(now().to_le_bytes())
                .chain_update(source.as_bytes())
                .finalize()
        );
        self.ledger
            .add("fw.revision", json!({"id":id,"settings":settings,"digest":digest(&source),"inbound":candidate.inbound().len(),"outbound":candidate.outbound().len()}))?;
        self.firewall
            .as_mut()
            .ok_or("firewall control is disabled")?
            .apply(&candidate)?;
        if candidate.profile().log_only() {
            for client in self.clients.values_mut() {
                client.shadow_count = 0;
            }
        }
        self.pending = Some(id.clone());
        if let Err(e) = self.sync_plane() {
            self.rollback()?;
            return Err(e);
        }
        Ok(format!("pending {id}"))
    }
    fn rollback(&mut self) -> Result<()> {
        self.firewall.as_mut().ok_or("no firewall")?.rollback()?;
        self.pending = None;
        self.shadow_until = None;
        self.sync_plane()?;
        self.notice("fw.rollback")
    }
    fn admin(&mut self, data: &[u8]) -> Result<String> {
        let raw = std::str::from_utf8(data)?;
        if raw == "delivery" {
            return self.delivery_summary();
        }
        if let Some(roster) = raw.strip_prefix("managed-trial ") {
            self.managed_trial(roster)?;
            return Ok("ready".into());
        }
        if let Some(request) = raw.strip_prefix("managed-ready ") {
            self.managed_ready(request)?;
            return Ok("ready".into());
        }
        if self.managed.is_some() && !managed::allowed(raw) {
            return Err("managed policy requires a reviewed generation change".into());
        }
        if let Some(args) = raw.strip_prefix("zone-ready ") {
            self.check_admission()?;
            if !self.retained || self.coverage != "lsm" || self.syncing {
                return Err("requires retained kernel protection".into());
            }
            let (zone, inode) = args.split_once(' ').ok_or("expected zone and inode")?;
            let id = zone.parse::<u32>()?;
            let cg = inode.parse::<u64>()?;
            if id.to_string() != zone || cg.to_string() != inode {
                return Err("invalid zone or inode".into());
            }
            self.zones
                .get(&id)
                .ok_or("unknown zone")?
                .ready_for(self.plane.as_ref().ok_or("no kernel coverage")?, cg)?;
            return Ok("ready".into());
        }
        if let Some(args) = raw.strip_prefix("job-bind ") {
            self.check_admission()?;
            if !self.retained || self.coverage != "lsm" || self.syncing {
                return Err("requires retained kernel protection".into());
            }
            let fields = args.split(' ').collect::<Vec<_>>();
            let [uid, inode, pid] = fields.as_slice() else {
                return Err("invalid admission".into());
            };
            let uid: u32 = uid.parse()?;
            let (&id, zone) = self
                .zones
                .iter_mut()
                .find(|(_, z)| z.service_for(uid))
                .ok_or("unknown service")?;
            zone.bind(
                self.plane.as_mut().ok_or("no kernel coverage")?,
                inode.parse()?,
                pid.parse()?,
            )?;
            self.ledger
                .add("agent.bound", json!({"uid":uid,"zone":id}))?;
            return Ok("bound".into());
        }
        if raw == "settings" {
            if self.pending.is_some() || self.firewall.is_none() {
                return Err("settings unavailable".into());
            }
            let current = self.source().cloned().unwrap_or_default();
            let text = current.settings()?.render();
            if text.len() > 60000 {
                return Err("settings exceed editor limit".into());
            }
            return Ok(format!("{}\n{text}", self.revision()));
        }
        if let Some(command) = raw.strip_prefix("app ") {
            if self.pending.is_some() {
                return Err("wait for confirmation".into());
            }
            let (action, token) = command.split_once(' ').ok_or("missing app decision")?;
            return self.apps.decide(
                action,
                token,
                self.plane.as_mut().ok_or("requires kernel monitoring")?,
                self.firewall.as_ref(),
                &mut self.ledger,
            );
        }
        if let Some(update) = raw.strip_prefix("edit ") {
            let (expected, doc) = update.split_once('\n').ok_or("invalid draft")?;
            if expected != self.revision() {
                return Err("settings changed".into());
            }
            return self.edit(doc);
        }
        if let Some(doc) = raw.strip_prefix("apply\n") {
            return self.edit(doc);
        }
        if let Some(profile) = raw.strip_prefix("profile ") {
            let requested = match profile {
                "balanced" => Profile::Balanced,
                "public" => Profile::Public,
                "server" => Profile::Server,
                "strict" => Profile::Strict,
                "lockdown" => Profile::Lockdown,
                "shadow" => Profile::Shadow,
                _ => return Err("invalid profile".into()),
            };
            return self.apply(
                self.source()
                    .cloned()
                    .unwrap_or_default()
                    .with_profile(requested)?,
            );
        }
        if raw == "end-preview"
            && self.pending.is_none()
            && self.policy().is_some_and(|p| p.profile().log_only())
        {
            self.rollback()?;
            return Ok("restored".into());
        }
        if let Some(id) = raw.strip_prefix("release ") {
            let zone = id.parse::<u32>()?;
            let group = self.zones.get_mut(&zone).ok_or("unknown zone")?;
            let paused = group.paused();
            let uid = group.release(self.plane.as_mut().ok_or("no kernel coverage")?)?;
            if paused && !self.zones.values().any(|z| z.uid() == uid && z.paused()) {
                self.ledger
                    .add("coverage.zone_ready", json!({"uid":uid,"zone":zone}))?;
                if let Some(client) = self.clients.get_mut(&uid) {
                    client.push("coverage.zone_ready", 0);
                }
            }
            self.ledger
                .add("agent.released", json!({"uid":uid,"zone":zone}))?;
            return Ok("released".into());
        }
        if raw == "transition" {
            if config("kernel")?.as_deref() != Some("guarded") {
                return Ok("guard inactive".into());
            }
            let hearth_trust::Transition {
                before,
                after,
                start,
                end,
            } = hearth_trust::published()?;
            self.ledger.add(
                "protect.transition",
                json!({"before":before,"after":after,"end":end}),
            )?;
            self.plane
                .as_mut()
                .ok_or("no kernel provider")?
                .transition_until(transition_deadline(start, end, hearth_trust::seconds()?)?)?;
            return Ok("transition".into());
        }
        if let Some(peer) = raw.strip_prefix("terminate ") {
            let addr = peer.parse::<std::net::IpAddr>()?;
            let fw = self.firewall.as_ref().ok_or("firewall inactive")?;
            if self.pending.is_some() || self.plane.is_none() {
                return Err("requires confirmed policy and kernel coverage".into());
            }
            let count = fw.terminate_blocked(addr)?;
            self.ledger.add("fw.terminated", json!({"count":count}))?;
            return Ok(format!("closed {count}"));
        }
        if raw == "use-feed" {
            let config = config("feed")?.ok_or("missing feed configuration")?;
            let mirror = hearth_feed::Mirror::parse(&config)?;
            let (feed, expires) = mirror.snapshot(
                self.staged.as_deref().ok_or("no staged feed")?,
                SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            )?;
            let old = self.source().cloned().unwrap_or_default();
            let candidate = old.with_feed(mirror.kind == "c2", &feed, expires)?;
            return self.apply(candidate);
        }
        let (verb, id) = raw.split_once(' ').ok_or("invalid request")?;
        if self.pending.as_deref() != Some(id) {
            return Err("revision expired".into());
        }
        match verb {
            "confirm" => {
                let fw = self.firewall.as_mut().ok_or("firewall control disabled")?;
                if let Err(error) = fw.confirm() {
                    if !fw.pending() {
                        self.pending = None;
                        self.sync_plane()?;
                    }
                    return Err(error.into());
                }
                self.pending = None;
                self.shadow_until = self
                    .policy()
                    .is_some_and(|p| p.profile() == Profile::Shadow)
                    .then(|| Instant::now() + Duration::from_secs(86400));
                self.apps
                    .refresh(self.plane.as_mut(), self.firewall.as_ref(), true)?;
                self.ledger.add("fw.confirmed", json!({"id":id}))?;
                Ok("confirmed".into())
            }
            "rollback" => {
                self.rollback()?;
                Ok("restored".into())
            }
            _ => Err("invalid request".into()),
        }
    }
    fn tick(&mut self) -> Result<()> {
        if let Some(event) = self
            .firewall
            .as_mut()
            .map(Firewall::poll)
            .transpose()?
            .flatten()
        {
            if !self.firewall.as_ref().is_some_and(Firewall::pending) {
                self.pending = None
            }
            let finished = event == "fw.rollback" && self.shadow_until.take().is_some();
            // A rejected network change leaves both enforcement planes
            // untouched. Do not renew grants just to deliver a warning.
            if event != "fw.network_review" {
                self.sync_plane()?;
            }
            self.notice(if finished {
                "fw.shadow_complete"
            } else {
                event
            })?;
        }

        self.apps
            .refresh(self.plane.as_mut(), self.firewall.as_ref(), false)?;
        if self.apps.unavailable && !self.apps_warned {
            self.notice("coverage.apps")?;
        }
        self.apps_warned = self.apps.unavailable;
        Ok(())
    }
    fn serve_control(&mut self, ready: &readiness::Ready, control: &mut Listener) -> Result<bool> {
        if !ready.control {
            return Ok(false);
        }
        if let Some(client) = control.request(|| Some(0))? {
            let reply = match ipc::receive(&client, false) {
                Ok((buf, _)) => self.admin(&buf).unwrap_or_else(|e| format!("refused {e}")),
                _ => "refused incomplete request".into(),
            };
            let _ = ipc::send(&client, reply.as_bytes(), None);
            if self.syncing {
                return Err("incomplete map update".into());
            }
            return Ok(true);
        }
        Ok(false)
    }
    fn serve_desktops(&mut self, ready: &readiness::Ready) -> Result<()> {
        let policy = self.firewall.as_ref().and_then(Firewall::current);
        for ((&uid, d), (apps, legacy, extended)) in self.clients.iter_mut().zip(ready.clients()) {
            if apps {
                if let Some(peer) = d.apps.accept(uid)? {
                    let _ = ipc::send(&peer, &self.apps.status(uid, policy)?, None);
                }
            }
            // Older clients reject unexpected fields. Both endpoints check
            // the same peer credentials before disclosing per-account state.
            for (ready, listener, v2) in
                [(legacy, &d.listener, false), (extended, &d.extended, true)]
            {
                if !ready {
                    continue;
                }
                let Some(peer) = listener.accept(uid)? else {
                    continue;
                };
                let profile = policy
                    .map(|p| format!("{:?}", p.profile()).to_ascii_lowercase())
                    .unwrap_or_else(|| "off".to_owned());
                let mut packet = json!([
                    self.gen,
                    self.coverage,
                    profile,
                    self.pending.is_some(),
                    self.plane.as_ref().is_some_and(|p| p.missing_home(uid)),
                    self.firewall.is_some(),
                    d.rows,
                    d.shadow_count,
                    d.latest,
                    self.zones.values().any(|z| z.paused() && z.uid() == uid)
                ]);
                if v2 {
                    packet
                        .as_array_mut()
                        .ok_or("invalid status packet")?
                        .push(Value::Bool(self.file_policies.contains(&uid)));
                }
                let sent = ipc::send(&peer, &serde_json::to_vec(&packet)?, None).is_ok();
                d.reports.snapshot(sent, d.serial);
            }
        }
        Ok(())
    }
    fn stage_feed(&mut self, req: &[u8], fd: OwnedFd) -> Result<()> {
        if req != b"snapshot" || self.pending.is_some() {
            return Err("feed staging unavailable".into());
        }
        let config = config("feed")?.ok_or("feed not configured")?;
        let mirror = hearth_feed::Mirror::parse(&config)?;
        let kind = mirror.kind;
        let bytes = ipc::read_sealed(fd, 16 * 1024 * 1024)?;
        let (ranges, expires) = mirror.snapshot(
            &bytes,
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        )?;
        // Publication accepts larger offline snapshots than the live
        // transaction budget. Never replace the last staged snapshot on failure.
        if ranges.len() > hearth_netlink::MAX_LIVE_ELEMENTS {
            return Err("feed exceeds live firewall capacity".into());
        }
        let current = self.source().cloned().unwrap_or_default();
        hearth_netlink::check_capacity(&current.with_feed(kind == "c2", &ranges, expires)?)?;
        self.ledger
            .add("fw.feed_staged", json!({"tier":kind,"count":ranges.len()}))?;
        self.staged = Some(bytes);
        Ok(())
    }
}
pub(super) fn run() -> Result<()> {
    let mut handover = hearth_bpf::Handover::receive()?;
    let uid = ipc::account("hearthd")?;
    if unsafe { libc::geteuid() } != uid || unsafe { libc::getuid() } != uid {
        return Err("use the packaged service account".into());
    }
    let runtime = Path::new(ROOT);
    let state = Path::new(STATE);
    ipc::check_dir(runtime, uid)?;
    ipc::check_dir(state, uid)?;
    let ids = enroll(&config("enroll")?.ok_or("enrollment is required")?)?;
    let mut clients = BTreeMap::new();
    for &id in &ids {
        for role in ["sensor", "protect"] {
            if Path::new(&format!("/run/hearthav-{role}-{id}")).exists() {
                return Err("legacy loader is active".into());
            }
        }
        clients.insert(
            id,
            Desktop {
                reports: delivery::Reports::default(),
                listener: Listener::desktop(id)?,
                extended: Listener::bind(&runtime.join(format!("uid-{id}/alerts-v2")), 0o622)?,
                apps: Listener::bind(&runtime.join(format!("uid-{id}/apps")), 0o622)?,
                serial: 0,
                shadow_count: 0,
                latest: None,
                rows: VecDeque::new(),
            },
        );
    }
    let safe = fs::read_to_string("/proc/cmdline")?
        .split_whitespace()
        .any(|p| matches!(p, "hearth.safemode=1" | "avfw.safemode=1"));
    let mode = config("kernel")?.unwrap_or("lsm".into());
    let controlled = config("firewall")?.as_deref() == Some("enabled");
    let managed = managed::marker()?;
    if managed.is_some() && !safe {
        managed::requirements(
            &mode,
            controlled,
            std::env::var_os("HEARTH_LINK_STORE").is_some_and(|s| s == "1"),
        )?;
    }
    if controlled && !safe && matches!(mode.as_str(), "lsm" | "guarded") {
        // The optional reporting hook checks module BTF while loading.
        // A failed inventory must not disable enforcement. Firewall::open
        // independently verifies ownership and restores the confirmed policy.
        let _ = hearth_netlink::probe_firewall();
    }
    let mut ledger = Ledger::open(&state.join("activity.sqlite"))?;
    let (mut plane, coverage) = if safe {
        (None, "safe")
    } else {
        match mode.as_str() {
            "lsm" | "guarded" if controlled => {
                (Some(Plane::load_firewall(&ids, mode == "guarded")?), "lsm")
            }
            "lsm" => (Some(Plane::load(&ids, true)?), "lsm"),
            "guarded" => (Some(Plane::load_guarded(&ids)?), "lsm"),
            "cgroup" => (Some(Plane::load(&ids, false)?), "cgroup"),
            "firewall" => (None, "firewall"),
            _ => return Err("invalid kernel mode".into()),
        }
    };
    if let Some(p) = plane.as_mut() {
        let images = config("readers")?;
        if managed.is_some() && images.is_none() {
            return Err("missing managed interpreter roster".into());
        }
        if images
            .as_ref()
            .is_some_and(|s| s.is_empty() || mode != "guarded")
        {
            return Err("interpreter enrollment requires guarded mode and a roster".into());
        }
        let readers: Vec<_> = images
            .iter()
            .flat_map(|s| s.lines().map(Path::new))
            .collect();
        for &id in &ids {
            if let Some(text) = config(&format!("grants-{id}"))? {
                let mut grants = Vec::new();
                for row in text.lines() {
                    let (scope, path) = row.split_once(' ').ok_or("invalid file grant")?;
                    use hearth_bpf::Scope::*;
                    let selected = match scope {
                        "ssh" => Ssh,
                        "gnupg" => Gnupg,
                        "cloud" => Cloud,
                        "browser" => Browser,
                        "documents" => Documents,
                        "developer" => Developer,
                        "startup" => Startup,
                        _ => return Err("unknown file grant scope".into()),
                    };
                    grants.push((Path::new(path), selected));
                }
                if grants.is_empty() {
                    return Err("empty file grants".into());
                }
                p.protect_with_readers(id, &grants, &readers)?;
            }
        }
    }
    let file_policies = if coverage == "lsm" {
        plane
            .as_ref()
            .ok_or("no kernel monitoring")?
            .seal_file_policies()?
    } else {
        BTreeSet::new()
    };
    if managed.is_some() && !safe {
        managed::check_accounts(ids.iter().copied(), &file_policies)?;
    }
    if managed.is_some() && safe {
        hearth_netlink::recover_managed(state, true)?;
    } else if controlled && safe {
        hearth_netlink::safe_mode(state)?;
    }
    let firewall = if managed.is_some() && !safe {
        Some(Firewall::open_managed(state)?)
    } else if controlled && !safe {
        Some(Firewall::open(state)?)
    } else {
        None
    };
    if !safe && plane.is_none() && firewall.is_none() {
        return Err("no active provider".into());
    }
    ledger.add(
        "coverage.start",
        json!({"mode":coverage,"file_policy_uids":file_policies}),
    )?;
    ledger.publish(runtime)?;
    let retained_scopes = handover.take_external();
    let zones = if !safe {
        let text = config("zones")?.unwrap_or_default();
        if !text.is_empty() {
            if coverage != "lsm" {
                return Err("external zones require BPF LSM".into());
            }
            Zone::enroll(
                &text,
                plane.as_mut().ok_or("zones need kernel monitoring")?,
                &ids,
                retained_scopes,
            )?
        } else {
            for (_, _, pin) in retained_scopes {
                if hearth_contain::Scope::previous(pin)?.is_some() {
                    return Err("drain occupied external scopes before removing zones".into());
                }
            }
            BTreeMap::new()
        }
    } else {
        BTreeMap::new()
    };
    let apps = if coverage == "lsm" {
        Applications::open(
            config("apps")?.as_deref().unwrap_or(""),
            &ids,
            &zones,
            state,
            plane.as_mut().ok_or("no kernel monitoring")?,
            managed.is_some(),
        )?
    } else {
        Applications::default()
    };
    let mut host = Host {
        delivery: delivery::Queue::default(),
        managed,
        degraded: false,
        file_policies,
        apps,
        zones,
        syncing: false,
        plane,
        firewall,
        clients,
        ledger,
        pending: None,
        gen: now(),
        retained: false,
        apps_warned: false,
        coverage,
        staged: None,
        shadow_until: None,
    };
    host.sync_plane()?;
    if host.managed.is_some() && !safe {
        host.firewall
            .as_ref()
            .ok_or("missing firewall")?
            .verify_managed()?;
    }
    if host.coverage == "lsm"
        && host.firewall.is_some()
        && !host.plane.as_ref().is_some_and(Plane::udp_reporting)
    {
        host.notice("coverage.udp_reporting")?;
    }
    for (&id, z) in &host.zones {
        if z.paused() {
            eprintln!(
                "External zone {id} paused. Drain and verify the empty scope before release."
            );
            host.ledger
                .add("coverage.zone_paused", json!({"uid":z.uid(),"zone":id}))?;
            if let Some(client) = host.clients.get_mut(&z.uid()) {
                client.push("coverage.zone_paused", 0);
            }
        }
    }
    let mut control = Listener::bind(&runtime.join("control"), 0o600)?;
    let mut feed = Listener::bind(&runtime.join("feed"), 0o622)?;
    let mut pipeline = Pipeline::default();
    let _ = pipeline.load_packages(Path::new("/etc/hearthd/package.index"));
    let mut analysis = analysis::Analysis::load(&mut pipeline, &ids, state, &mut host)?;
    let mut checkpoint = Instant::now();
    let mut verify = Instant::now();
    let mut watch = Instant::now();
    let notify = if let Some(path) = std::env::var_os("NOTIFY_SOCKET") {
        use std::os::{
            linux::net::SocketAddrExt,
            unix::{
                ffi::OsStrExt,
                net::{SocketAddr, UnixDatagram},
            },
        };
        let sock = UnixDatagram::unbound()?;
        if let Some(name) = path.as_bytes().strip_prefix(b"@") {
            sock.connect_addr(&SocketAddr::from_abstract_name(name)?)?;
        } else {
            sock.connect(path)?;
        }
        sock.set_nonblocking(true)?;
        if let Some(plane) = host.plane.as_ref() {
            for zone in host.zones.values() {
                zone.verify(plane)?;
            }
        }
        let retained = handover.commit(host.plane.as_ref(), &sock)?;
        if host.managed.is_some() && !safe && !retained {
            return Err("managed operation requires retained kernel links".into());
        }
        host.retained = retained;
        host.ledger
            .add("coverage.handover", json!({"retained":retained}))?;
        if host.zones.values().any(Zone::paused) {
            sock.send(b"READY=1\nSTATUS=Protection running. External job paused pending administrator review")?;
        } else {
            sock.send(b"READY=1\nSTATUS=Unified monitor initialized")?;
        }
        Some(sock)
    } else {
        None
    };
    let heartbeat = |watch: &mut Instant| {
        if watch.elapsed() >= Duration::from_secs(2) {
            if let Some(sock) = &notify {
                let _ = sock.send(b"WATCHDOG=1");
            }
            *watch = Instant::now();
        }
    };
    let mut last_missing = BTreeSet::new();
    let mut last_host_audit: Option<Instant> = None;
    let mut dirty = false;
    let mut idle = Instant::now();
    let mut invalid = false;
    let mut zone_warning = host.zones.values().any(Zone::paused);
    let mut ready = readiness::Ready::default();
    ready.poll(&host, &control, &feed, Duration::ZERO)?;
    let mut active = false;
    loop {
        if active {
            // A command could have arrived during the last frame batch.
            ready.poll(&host, &control, &feed, Duration::ZERO)?;
        }
        host.tick()?;
        host.serve_desktops(&ready)?;
        let unavailable = host.zones.values().any(Zone::paused);
        if zone_warning && !unavailable {
            if let Some(sock) = &notify {
                let _ = sock.send(b"STATUS=Unified monitor initialized");
            }
        }
        zone_warning = unavailable;
        heartbeat(&mut watch);
        dirty |= host.serve_control(&ready, &mut control)?;
        if ready.feed {
            // A dynamic worker must still be running when lookup and peer authentication occur.
            if let Some(client) = feed.request(|| ipc::account("hearth-feedd").ok())? {
                let accepted = match ipc::receive(&client, true) {
                    Ok((buf, Some(fd))) => host.stage_feed(&buf, fd).is_ok(),
                    _ => false,
                };
                let _ = ipc::send(client, if accepted { b"staged" } else { b"rejected" }, None);
            }
        }
        dirty |= analysis.tick(&mut pipeline, &mut host)?;
        if checkpoint.elapsed() >= Duration::from_secs(2) {
            if dirty || idle.elapsed() >= Duration::from_secs(10) {
                host.ledger.publish(runtime)?;
                dirty = false;
                idle = Instant::now()
            }
            invalid = false;
            checkpoint = Instant::now();
        }
        if verify.elapsed() >= Duration::from_secs(300) && host.pending.is_none() {
            host.ledger.verify()?;
            if let Some(p) = &host.plane {
                // A restricted procfs can report ENOENT for every other
                // account. An unavailable kernel inventory is also a gap.
                let (programs, hidden) = match p.inventory() {
                    Ok((tasks, programs)) => {
                        let visible =
                            fs::metadata("/proc/1").is_ok_and(|m| m.is_dir() && m.uid() != uid);
                        let hidden = missing_tasks(tasks, visible, |id| {
                            Path::new(&format!("/proc/{id}")).try_exists()
                        });
                        (Some(programs.len()), hidden)
                    }
                    Err(_) => (None, None),
                };
                let repeat = repeated_missing(&mut last_missing, hidden);
                let uring = fs::read_to_string("/proc/sys/kernel/io_uring_disabled")
                    .ok()
                    .and_then(|s| s.trim().parse::<u8>().ok());
                host.ledger.add(
                    "coverage.inventory",
                    json!({
                        "programs":programs, "task_discrepancies":repeat, "io_uring_disabled":uring
                    }),
                )?;
                if repeat.is_some_and(|count| count > 0) {
                    host.notice("coverage.cross_view")?
                }
                dirty = true;
            }
            verify = Instant::now()
        }
        if let Some(p) = host.plane.as_mut() {
            for zone in host.zones.values() {
                let (denied, delivery_failed) = match zone.poll(p) {
                    Ok(stats) => (stats.denied > 0, stats.send_failures > 0),
                    Err(_) => (false, true),
                };
                if let Some(client) = host.clients.get_mut(&zone.uid()) {
                    if denied {
                        client.push("agent.dns_denied", 0);
                    }
                    if delivery_failed {
                        client.push("coverage.dns_reply", 0);
                    }
                }
            }
        }
        let background = analysis
            .until_poll()
            .min(Duration::from_secs(2).saturating_sub(watch.elapsed()))
            .min(Duration::from_secs(2).saturating_sub(checkpoint.elapsed()));
        let background = if host.pending.is_none() {
            background.min(Duration::from_secs(300).saturating_sub(verify.elapsed()))
        } else {
            background
        };
        let timeout = readiness::timeout(
            background,
            active
                || host.apps.managed()
                || !host.zones.is_empty()
                || control.pending()
                || feed.pending(),
        );
        ready.poll(&host, &control, &feed, timeout)?;
        let Some(p) = host.plane.as_mut() else {
            continue;
        };
        let frames = p.drain_service()?;
        active = !frames.is_empty();
        if !active {
            continue;
        }
        let hour = (SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() / 10800 % 8) as u8;
        for (index, frame) in frames.into_iter().enumerate() {
            if index != 0 && index % 32 == 0 {
                host.tick()?;
                ready.poll(&host, &control, &feed, Duration::ZERO)?;
                host.serve_desktops(&ready)?;
                // A burst can include synchronous ledger writes. Do not
                // postpone root requests or health checks for a whole batch.
                heartbeat(&mut watch);
                dirty |= host.serve_control(&ready, &mut control)?;
            }
            if let Ok(Some(event)) = hearth_abi::Event::program_load(&frame) {
                if !host.clients.contains_key(&event.uid) {
                    // Host-level requests stay outside every user's model.
                    // Keep attribution in the private ledger only.
                    host.ledger.add(
                        "protect.rogue_bpf",
                        json!({
                            "uid":event.uid, "pid":event.pid, "start":event.start, "ts":event.ts
                        }),
                    )?;
                    dirty = true;
                    if last_host_audit.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                        for client in host.clients.values_mut() {
                            client.push("protect.rogue_bpf", 0);
                        }
                        last_host_audit = Some(Instant::now());
                    }
                    continue;
                }
            }
            if host.degraded {
                pipeline.suspend_learning();
            }
            let context = hearth_fusion::Context {
                hour_bucket: Some(hour),
                ..Default::default()
            };
            let result = pipeline.feed_with_context(&frame, context);
            host.delivery.observe(&frame, result.as_deref().ok());
            let Ok(cards) = result else {
                if !invalid {
                    host.notice("coverage.invalid_frame")?;
                    dirty = true;
                    invalid = true
                }
                continue;
            };
            for c in cards {
                if c.rule == "sensor.telemetry_loss" {
                    host.degraded = true;
                }
                if let Some(plane) = host.plane.as_mut() {
                    if let Some(rule) = host.apps.contain(&c, plane) {
                        host.ledger.add(rule, record(&c))?;
                        if let Some(client) = host.clients.get_mut(&c.uid) {
                            client.push(rule, c.pid);
                        }
                        dirty = true;
                    }
                }
                let Some(client) = host.clients.get_mut(&c.uid) else {
                    continue;
                };
                host.ledger.add(c.rule, record(&c))?;
                dirty = true;
                if c.rule == "fw.shadow" {
                    client.shadow_count = client.shadow_count.saturating_add(1);
                } else if c.major && !c.grouped {
                    client.latest = Some(json!([client.serial + 1, c.factors]));
                }
                if !c.grouped {
                    client.push(c.rule, c.pid);
                }
                if let (Some(zone), Some(p)) = (host.zones.get_mut(&c.zone_id), host.plane.as_mut())
                {
                    if zone.matches(&c) {
                        let rule = if zone.isolate(p).is_ok() {
                            "agent.isolated"
                        } else {
                            "coverage.isolation"
                        };
                        host.ledger.add(rule, record(&c))?;
                        client.push(rule, c.pid);
                    }
                }
            }
        }
    }
}

#[test]
fn reject_invalid_or_duplicate_enrollment() {
    for s in ["", "0", "1000 1000", "1000 60000", "-1", "0999"] {
        assert!(enroll(s).is_err())
    }
    assert!(matches!(enroll("1000\n59999"), Ok(v) if v == [1000, 59999]));
}

#[test]
fn last_second_never_requests_rearm_as_a_transition() -> Result<()> {
    assert_eq!(transition_deadline(100, 220, 218)?, 220_000_000_000);
    assert_eq!(transition_deadline(100, 220, 101)?, 220_000_000_000);
    assert!(transition_deadline(u64::MAX - 100, u64::MAX, u64::MAX - 5).is_err());
    for now in [99, 219, 220, u64::MAX] {
        assert!(transition_deadline(100, 220, now).is_err());
    }
    assert!(transition_deadline(100, 221, 100).is_err());
    assert!(transition_deadline(200, 100, 201).is_err());
    Ok(())
}

#[test]
fn interrupted_inventory_cannot_confirm_an_old_discrepancy() {
    let mut previous = BTreeSet::from([42]);
    assert_eq!(repeated_missing(&mut previous, None), None);
    assert_eq!(
        repeated_missing(&mut previous, Some(BTreeSet::from([42]))),
        Some(0)
    );
    assert_eq!(
        repeated_missing(&mut previous, Some(BTreeSet::from([42]))),
        Some(1)
    );
}

#[test]
fn restricted_procfs_has_no_comparable_sample() {
    assert_eq!(missing_tasks(vec![42], false, |_| Ok(false)), None);
    assert_eq!(
        missing_tasks(vec![42], true, |_| Err(
            io::ErrorKind::PermissionDenied.into()
        )),
        None
    );
    assert_eq!(
        missing_tasks(vec![1, 42], true, |pid| Ok(pid == 1)),
        Some(BTreeSet::from([42]))
    );
}
