// SPDX-License-Identifier: GPL-2.0-only
//! The optional HearthGate companion owns fanotify permission waits. The
//! main process never acquires CAP_SYS_ADMIN and never waits on a scan.
use super::*;
use serde::{Deserialize, Serialize};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};

#[path = "gate/policy.rs"]
mod policy;
#[path = "gate/scope.rs"]
mod scope;
#[path = "gate/watch.rs"]
mod watch;

const SOCKET: &str = "gate";
const SERVICE: &str = "hearth-gate";
const PERIOD: Duration = Duration::from_secs(1);
const STALE: Duration = Duration::from_secs(5);
const GATE_RECOVERY_WINDOW: Duration = Duration::from_secs(120);

/// An absent or exactly zero-length root-owned file disables the gate.
/// Preserve all other bytes, including any trailing whitespace in paths.
fn policy_text() -> Result<Option<String>> {
    Ok(root_text(Path::new("/etc/hearthd/gate"), 4096, false)?.filter(|raw| !raw.is_empty()))
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Mode {
    Shadow,
    Enforce,
}

struct UserScope {
    mode: Mode,
    paths: BTreeSet<String>,
}

#[derive(Default)]
struct Config {
    scopes: BTreeMap<u32, UserScope>,
    digest: String,
}

impl Config {
    fn parse(raw: &str, enrolled: &[u32]) -> Result<Self> {
        let mut scopes = BTreeMap::new();
        let mut all = BTreeSet::new();
        for line in raw.lines() {
            let (uid_field, rest) = line.split_once(' ').ok_or("expected gate account")?;
            let uid: u32 = uid_field.parse()?;
            if uid_field != uid.to_string()
                || !hearth_abi::is_user_uid(uid)
                || !enrolled.contains(&uid)
            {
                return Err("gate requires an explicitly enrolled desktop account".into());
            }
            let (mode, dir) = rest.split_once(' ').ok_or("expected gate mode")?;
            let mode = match mode {
                "shadow" => Mode::Shadow,
                "enforce" => Mode::Enforce,
                _ => return Err("expected shadow or enforce".into()),
            };
            let parts = dir
                .strip_prefix("/home/")
                .or_else(|| dir.strip_prefix("/var/home/"))
                .ok_or("expected in-home scope")?;
            if !(2..=13).contains(&parts.split('/').count())
                || parts
                    .split('/')
                    .any(|s| matches!(s, "" | "." | "..") || s.len() > 255)
                || dir.trim() != dir
                || dir.chars().any(char::is_control)
                || !all.insert(dir)
                || all.len() > 64
            {
                return Err("invalid or duplicate gate scope".into());
            }
            let scope = scopes.entry(uid).or_insert_with(|| UserScope {
                mode,
                paths: BTreeSet::new(),
            });
            if scope.mode != mode {
                return Err("use one gate mode per account".into());
            }
            scope.paths.insert(dir.to_owned());
        }
        if scopes.is_empty() {
            return Err("gate has no configured scopes".into());
        }
        Ok(Self {
            scopes,
            digest: digest(raw),
        })
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Review {
    pub(super) uid: u32,
    pub(super) pid: u32,
    pub(super) dev: u32,
    pub(super) ino: u64,
    pub(super) ts_ns: u64,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Counters {
    checked: u64,
    denied: u64,
    reviews: u64,
    incomplete: u64,
    timeouts: u64,
    hits: u64,
    fast: u64,
    excluded: u64,
    demoted: u64,
    overflows: u64,
}

impl Counters {
    fn valid(self) -> bool {
        self.denied <= self.checked
            && self.reviews <= self.checked - self.denied
            && self.hits <= self.checked - self.denied - self.reviews
            && self.fast <= self.checked
            && self.demoted <= self.reviews
            && self.timeouts <= self.incomplete
    }

    fn healthy(self) -> bool {
        self.incomplete == 0 && self.overflows == 0
    }
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    warm: bool,
    telemetry: bool,
    counters: BTreeMap<u32, Counters>,
    #[serde(default)]
    degraded_uids: BTreeSet<u32>,
    recent: Vec<policy::Recent>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Message {
    Status(Snapshot),
    Finding {
        event: Review,
        tier: u8,
        denied: bool,
    },
}

#[derive(Serialize, Deserialize)]
enum Command {
    Pulse(bool),
    Reverse(u64),
}

struct Link {
    fd: OwnedFd,
    authenticated: bool,
    seen: Instant,
    sent: Option<(Instant, bool)>,
}

impl Link {
    /// Health changes must not wait for the next watchdog heartbeat.
    fn pulse(&mut self, healthy: bool) -> Result<()> {
        if self.authenticated
            && self
                .sent
                .is_none_or(|(at, old)| old != healthy || at.elapsed() >= PERIOD)
        {
            ipc::send(
                &self.fd,
                &serde_json::to_vec(&Command::Pulse(healthy))?,
                None,
            )?;
            self.sent = Some((Instant::now(), healthy));
        }
        Ok(())
    }
}

/// Reviews share the daemon advisory budget. Keep denials separately
/// bounded so a stream of advisories cannot suppress their audit records.
#[derive(Default)]
struct Audit {
    denials: Option<LedgerLimiter>,
    flushed: Option<Instant>,
}

impl Audit {
    fn budget<'a>(
        &'a mut self,
        reviews: &'a mut LedgerLimiter,
        denied: bool,
    ) -> &'a mut LedgerLimiter {
        if denied {
            self.denials.get_or_insert_with(LedgerLimiter::new)
        } else {
            reviews
        }
    }

    fn flush(&mut self, at: Instant, record: impl FnMut(Option<u32>, u64)) {
        if let Some(denials) = &mut self.denials {
            if self
                .flushed
                .is_none_or(|last| at.saturating_duration_since(last) >= PERIOD * 2)
            {
                denials.flush(record);
                self.flushed = Some(at);
            }
        }
    }
}

/// Sequence packets are sent only after checking SO_PEERCRED. Neither
/// direction accepts file descriptors, names, paths or worker digests.
#[derive(Default)]
pub(super) struct Gate {
    configured: bool,
    config: Config,
    listener: Option<Listener>,
    expected_uid: u32,
    peer: Option<Link>,
    stats: Snapshot,
    last_fault_counters: BTreeMap<u32, (u64, u64)>,
    unhealthy_until: BTreeMap<u32, Instant>,
    warned: BTreeSet<u32>,
    started: Option<Instant>,
    audit: Audit,
}

impl Gate {
    pub(super) fn load(ids: &[u32], safe: bool) -> Self {
        let mut gate = Self::default();
        let raw = match policy_text() {
            Ok(None) => return gate,
            other => other,
        };
        gate.configured = true;
        gate.started = Some(Instant::now());
        let result = (|| -> Result<()> {
            gate.config = Config::parse(&raw?.ok_or("missing gate configuration")?, ids)?;
            if !safe {
                gate.expected_uid = ipc::account(SERVICE)?;
                if ids.contains(&gate.expected_uid) || gate.expected_uid == ipc::account("hearthd")?
                {
                    return Err("separate gate identity required".into());
                }
                gate.listener = Some(Listener::feed(
                    &Path::new(ROOT).join(SOCKET),
                    Some(gate.expected_uid),
                )?);
            }
            Ok(())
        })();
        if let Err(err) = result {
            // Optional setup must not disable existing in-kernel controls.
            eprintln!("HearthGate unavailable: {err}");
        }
        gate
    }

    pub(super) fn wait_fd(&self) -> Option<BorrowedFd<'_>> {
        self.peer
            .as_ref()
            .map(|peer| peer.fd.as_fd())
            .or_else(|| self.listener.as_ref().map(Listener::wait_fd))
    }

    fn active(&self) -> bool {
        self.stats.warm
            && self
                .peer
                .as_ref()
                .is_some_and(|p| p.authenticated && p.seen.elapsed() < STALE)
    }

    fn counters_healthy(&self, uid: u32) -> bool {
        let Some(m) = self.stats.counters.get(&uid) else {
            return false;
        };
        if !self.last_fault_counters.contains_key(&uid) {
            return m.healthy();
        }
        self.unhealthy_until
            .get(&uid)
            .is_none_or(|&until| Instant::now() >= until)
    }

    fn healthy(&self, uid: u32) -> bool {
        self.active()
            && !self.stats.degraded_uids.contains(&uid)
            && self.counters_healthy(uid)
            && self.config.scopes.get(&uid).is_some_and(|s| {
                s.mode == Mode::Shadow
                    || (self.stats.telemetry
                        && self
                            .peer
                            .as_ref()
                            .is_some_and(|p| matches!(p.sent, Some((_, true)))))
            })
    }

    /// Managed readiness also checks the current root-owned policy. A
    /// stale generation may not authorize new managed work.
    pub(super) fn ready(&self) -> bool {
        match policy_text() {
            Ok(None) => !self.configured,
            Ok(Some(raw)) => {
                self.active()
                    && self.config.digest == digest(&raw)
                    && self.config.scopes.keys().all(|&uid| self.healthy(uid))
            }
            Err(_) => false,
        }
    }

    pub(super) fn status_for(&self, uid: u32) -> Value {
        let scope = self.config.scopes.get(&uid);
        let configured = scope.is_some() || (self.configured && self.config.scopes.is_empty());
        let active = scope.is_some() && self.active();
        let mode = match scope.map(|s| s.mode) {
            None => "off",
            Some(Mode::Shadow) => "shadow",
            Some(Mode::Enforce) => "enforce",
        };
        let m = self.stats.counters.get(&uid).copied().unwrap_or_default();
        json!({
            "configured":configured, "active":active, "healthy":self.healthy(uid),
            "mode":mode, "scopes":scope.map_or(0,|s|s.paths.len()),
            "checked":m.checked, "denied":m.denied, "reviews":m.reviews,
            "incomplete":m.incomplete, "timeouts":m.timeouts,
        })
    }

    pub(super) fn status(&self) -> Result<String> {
        let mut entries = Vec::new();
        for &uid in self.config.scopes.keys() {
            let mut value = self.status_for(uid);
            let m = self.stats.counters.get(&uid).copied().unwrap_or_default();
            let row = value.as_object_mut().ok_or("invalid gate status")?;
            row.insert("uid".into(), json!(uid));
            row.insert("hits".into(), json!(m.hits));
            row.insert("fast".into(), json!(m.fast));
            row.insert("excluded".into(), json!(m.excluded));
            row.insert("demoted".into(), json!(m.demoted));
            row.insert("overflows".into(), json!(m.overflows));
            entries.push(value);
        }
        let active = self.active();
        let recent = if active {
            self.stats.recent.as_slice()
        } else {
            &[]
        };
        Ok(json!({
            "configured":self.configured, "active":active,
            "healthy":active && self.config.scopes.keys().all(|&uid| self.healthy(uid)),
            "accounts":entries, "recent":recent,
        })
        .to_string())
    }

    pub(super) fn reverse(&mut self, review_id: &str) -> Result<String> {
        let id: u64 = review_id.parse()?;
        if !self.active()
            || review_id != id.to_string()
            || id == 0
            || !self.stats.recent.iter().any(|row| row.id == id)
        {
            return Err("no such live heuristic denial".into());
        }
        let link = self.peer.as_ref().ok_or("gate unavailable")?;
        ipc::send(&link.fd, &serde_json::to_vec(&Command::Reverse(id))?, None)?;
        self.stats.recent.retain(|row| row.id != id);
        Ok("queued".to_owned())
    }

    fn disconnect(&mut self) {
        self.peer = None;
        self.stats.warm = false;
        self.stats.degraded_uids.clear();
        self.last_fault_counters.clear();
        self.unhealthy_until.clear();
    }

    fn signal(&mut self, healthy: bool) {
        if let Some(peer) = self.peer.as_mut() {
            if peer.seen.elapsed() >= STALE || peer.pulse(healthy).is_err() {
                // A companion that cannot receive loss information must
                // release its permission groups and reconnect.
                self.disconnect();
            }
        }
    }

    fn receive(&mut self, healthy: bool, out: &mut Vec<(Review, u8, bool)>) -> Result<()> {
        if self.peer.is_none() {
            let Some(listener) = &self.listener else {
                return Ok(());
            };
            let Some(fd) = listener.accept(self.expected_uid)? else {
                return Ok(());
            };
            self.peer = Some(Link {
                fd,
                authenticated: false,
                seen: Instant::now(),
                sent: None,
            });
        }
        let peer = self.peer.as_mut().ok_or("lost gate peer")?;
        if peer.seen.elapsed() >= STALE {
            return Err("stale gate connection".into());
        }
        peer.pulse(healthy)?;
        for _ in 0..16 {
            let mut p = libc::pollfd {
                fd: peer.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one live pollfd, no blocking on a companion.
            if unsafe { libc::poll(&mut p, 1, 0) } <= 0 {
                break;
            }
            let (bytes, _) = ipc::receive(&peer.fd, false)?;
            if !peer.authenticated {
                if bytes != self.config.digest.as_bytes() {
                    return Err("gate generation mismatch".into());
                }
                peer.authenticated = true;
                peer.pulse(healthy)?;
                continue;
            }
            match serde_json::from_slice::<Message>(&bytes)? {
                Message::Status(stats) => {
                    let mut ids = BTreeSet::new();
                    if !stats.counters.keys().eq(self.config.scopes.keys())
                        || !stats
                            .degraded_uids
                            .iter()
                            .all(|uid| self.config.scopes.contains_key(uid))
                        || stats.counters.values().any(|row| !row.valid())
                        || stats.recent.len() > policy::MAX_RECENT
                        || stats.recent.iter().any(|r| {
                            !stats.warm
                                || !self
                                    .config
                                    .scopes
                                    .get(&r.uid)
                                    .is_some_and(|s| s.mode == Mode::Enforce)
                                || !matches!(
                                    (r.rule, r.tier),
                                    (policy::Rule::Probe, 3) | (policy::Rule::Dual, 4)
                                )
                                || r.id == 0
                                || r.pid <= 1
                                || !ids.insert(r.id)
                        })
                    {
                        return Err("invalid gate status".into());
                    }
                    let now_at = Instant::now();
                    for (&uid, m) in &stats.counters {
                        let cur = (m.incomplete, m.overflows);
                        let prev = self
                            .last_fault_counters
                            .get(&uid)
                            .copied()
                            .unwrap_or((0, 0));
                        if cur.0 > prev.0 || cur.1 > prev.1 {
                            self.unhealthy_until
                                .insert(uid, now_at + GATE_RECOVERY_WINDOW);
                        }
                        self.last_fault_counters.insert(uid, cur);
                    }
                    self.stats = stats;
                    peer.seen = now_at;
                }
                Message::Finding {
                    event,
                    tier,
                    denied,
                } => {
                    let scope = self
                        .config
                        .scopes
                        .get(&event.uid)
                        .ok_or("unconfigured gate uid")?;
                    if event.pid <= 1
                        || event.ino == 0
                        || event.ts_ns == 0
                        || !(2..=4).contains(&tier)
                        || (denied && (scope.mode != Mode::Enforce || tier < 3))
                    {
                        return Err("invalid gate finding".into());
                    }
                    out.push((event, tier, denied));
                }
            }
        }
        Ok(())
    }
}

impl Host {
    pub(super) fn signal_gate_health(&mut self) {
        self.gate.signal(!self.degraded);
    }

    pub(super) fn drain_gate(&mut self, limiter: &mut LedgerLimiter) -> (bool, Vec<Review>) {
        let mut notices = Vec::new();
        if self.gate.receive(!self.degraded, &mut notices).is_err() {
            self.gate.disconnect();
        }
        let mut dirty = false;
        let mut reviews = Vec::new();
        let mut audit = std::mem::take(&mut self.gate.audit);
        for (event, tier, denied) in notices {
            let rule = if denied { "gate.denied" } else { "gate.review" };
            if !denied {
                reviews.push(event);
            }
            if let Some(client) = self.clients.get_mut(&event.uid) {
                client.push(rule, event.pid);
            }
            dirty |= self.record_ledger_limited(
                audit.budget(limiter, denied),
                event.uid,
                rule,
                json!({
                    "uid": event.uid, "pid":event.pid, "tier":tier,
                }),
            );
        }
        if audit.denials.is_some() {
            audit.flush(Instant::now(), |uid, suppressed| {
                dirty |= self.record_ledger(
                    "coverage.rate_limited",
                    json!({"uid":uid,"suppressed":suppressed}),
                );
            });
        }
        self.gate.audit = audit;
        self.signal_gate_health();
        if self.gate.configured && self.coverage != "safe" {
            let active = self.gate.active();
            let warn = self
                .gate
                .started
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(30));
            let mut gaps = Vec::new();
            for (&uid, client) in &mut self.clients {
                if !self.gate.config.scopes.is_empty()
                    && !self.gate.config.scopes.contains_key(&uid)
                {
                    continue;
                }
                let gap = !self.gate.healthy(uid);
                if !gap {
                    self.gate.warned.remove(&uid);
                    self.gate.started = None;
                } else if (warn || active || self.gate.listener.is_none())
                    && self.gate.warned.insert(uid)
                {
                    client.push("coverage.gate", 0);
                    gaps.push(uid);
                }
            }
            for uid in gaps {
                dirty |= self.record_ledger("coverage.gate", json!({"uid":uid}));
            }
        }
        (dirty, reviews)
    }
}

pub(super) fn run() -> Result<()> {
    let uid = ipc::account(SERVICE)?;
    // SAFETY: Linux UID queries have no preconditions.
    if unsafe { libc::getuid() != uid || libc::geteuid() != uid } || uid == ipc::account("hearthd")?
    {
        return Err("use the separate gate service account".into());
    }
    if hearth_bpf::safemode(&fs::read_to_string("/proc/cmdline")?) {
        return Ok(());
    }
    let ids = enroll(&config("enroll")?.ok_or("missing enrollment")?)?;
    if ids.contains(&uid) {
        return Err("gate service account cannot be enrolled".into());
    }
    let cfg = Config::parse(&policy_text()?.ok_or("no gate scopes")?, &ids)?;
    let parent = ipc::connect(&Path::new(ROOT).join(SOCKET), ipc::account("hearthd")?)
        .map_err(|e| format!("HearthGate peer: {e}"))?;
    ipc::send(&parent, cfg.digest.as_bytes(), None)
        .map_err(|e| format!("HearthGate greeting: {e}"))?;
    let (reply, _) =
        ipc::receive(&parent, false).map_err(|e| format!("HearthGate generation reply: {e}"))?;
    let Command::Pulse(healthy) = serde_json::from_slice(&reply)? else {
        return Err("expected gate generation approval".into());
    };
    watch::run(parent, cfg, healthy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_are_explicit_canonical_and_bounded() -> Result<()> {
        let valid = "1000 shadow /home/alex/Téléchargements\n1000 shadow /var/home/alex/Incoming files\n1200 enforce /home/sam/.local/bin";
        let cfg = Config::parse(valid, &[1000, 1200])?;
        assert_eq!(cfg.scopes.len(), 2);
        assert_eq!(cfg.scopes.get(&1000).ok_or("uid")?.paths.len(), 2);
        for raw in [
            "",
            "0 enforce /home/root/Downloads",
            "0001000 enforce /home/alex/Downloads",
            "1200 enforce /home/sam/Files",
            "1000 allow /home/alex/Files",
            "1000 enforce /home/alex",
            "1000 enforce /var/home/alex",
            "1000 enforce /usr/bin",
            "1000 enforce /home/alex/../sam/Files",
            "1000 enforce /home/./Files",
            "1000 enforce /home/alex//Files",
            "1000 enforce /home/alex/Files/",
            "1000 enforce /home/alex/\u{0}Files",
            "1000 enforce /home/alex/Files\n1000 shadow /home/alex/Bin",
            "1000 enforce /home/alex/Files\n1000 enforce /home/alex/Files",
        ] {
            assert!(
                Config::parse(raw, &[1000]).is_err(),
                "unexpected scope {raw:?}"
            );
        }
        for count in [64, 65] {
            let scopes = (0..count)
                .map(|n| format!("1000 shadow /home/alex/{n}\n"))
                .collect::<String>();
            assert_eq!(Config::parse(&scopes, &[1000]).is_ok(), count == 64);
        }
        Ok(())
    }

    #[test]
    fn status_is_per_account_and_never_exposes_paths_or_stale_enforcement() -> Result<()> {
        let mut gate = Gate {
            configured: true,
            config: Config::parse(
                "1000 enforce /home/alex/Private\n1200 shadow /home/sam/Incoming",
                &[1000, 1200],
            )?,
            ..Default::default()
        };
        let (fd, other) = ipc::gate::channel()?;
        gate.peer = Some(Link {
            fd,
            authenticated: false,
            sent: None,
            seen: Instant::now(),
        });
        let mut results = Vec::new();
        ipc::send(&other, gate.config.digest.as_bytes(), None)?;
        gate.receive(true, &mut results)?;
        let (approval, _) = ipc::receive(&other, false)?;
        assert!(matches!(
            serde_json::from_slice(&approval)?,
            Command::Pulse(true)
        ));
        assert!(!gate.active());
        let snapshot = Snapshot {
            warm: true,
            telemetry: true,
            counters: BTreeMap::from([
                (
                    1000,
                    Counters {
                        checked: 4,
                        denied: 2,
                        ..Default::default()
                    },
                ),
                (
                    1200,
                    Counters {
                        incomplete: 1,
                        ..Default::default()
                    },
                ),
            ]),
            degraded_uids: BTreeSet::new(),
            recent: vec![policy::Recent {
                id: 9,
                uid: 1000,
                pid: 7,
                rule: policy::Rule::Probe,
                tier: 3,
            }],
        };
        ipc::send(
            &other,
            &serde_json::to_vec(&Message::Status(snapshot))?,
            None,
        )?;
        gate.receive(true, &mut results)?;
        assert!(gate.active());
        assert!(!gate.status()?.contains("Private"));
        let alex = gate.status_for(1000);
        let sam = gate.status_for(1200);
        assert_eq!(
            alex,
            json!({
                "configured":true, "active":true, "healthy":true, "mode":"enforce",
                "scopes":1, "checked":4, "denied":2, "reviews":0,
                "incomplete":0, "timeouts":0,
            })
        );
        assert_eq!(sam.get("denied"), Some(&json!(0)));
        assert_eq!(sam.get("healthy"), Some(&json!(false)));
        let off = json!({
            "configured":false, "active":false, "healthy":false, "mode":"off",
            "scopes":0, "checked":0, "denied":0, "reviews":0,
            "incomplete":0, "timeouts":0,
        });
        assert_eq!(gate.status_for(2000), off);
        assert_eq!(Gate::default().status_for(2000), off);
        assert!(gate.reverse("09").is_err());
        assert!(gate.reverse("10").is_err());
        assert_eq!(gate.reverse("9")?, "queued");
        assert!(gate.reverse("9").is_err());
        let (cmd, _) = ipc::receive(&other, false)?;
        assert!(matches!(serde_json::from_slice(&cmd)?, Command::Reverse(9)));
        gate.peer.as_mut().ok_or("gate peer")?.seen = Instant::now() - STALE;
        assert!(!gate.active());
        assert_eq!(gate.status_for(1000).get("healthy"), Some(&json!(false)));
        assert!(gate.receive(true, &mut results).is_err());
        Ok(())
    }

    #[test]
    fn health_changes_reach_the_companion_before_the_next_heartbeat() -> Result<()> {
        let (fd, other) = ipc::gate::channel()?;
        watch::nonblocking(&other)?;
        let mut gate = Gate {
            configured: true,
            config: Config::parse("1000 enforce /home/alex/Downloads", &[1000])?,
            peer: Some(Link {
                fd,
                authenticated: true,
                sent: Some((Instant::now(), true)),
                seen: Instant::now(),
            }),
            stats: Snapshot {
                warm: true,
                telemetry: true,
                counters: BTreeMap::from([(1000, Counters::default())]),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(gate.healthy(1000));
        gate.signal(false);
        let (bytes, _) = ipc::receive(&other, false)?;
        assert!(matches!(
            serde_json::from_slice(&bytes)?,
            Command::Pulse(false)
        ));
        assert!(gate.active() && !gate.healthy(1000));
        // A status already queued by the watcher cannot override a
        // newly signalled loss, or trigger duplicate heartbeat traffic.
        ipc::send(
            &other,
            &serde_json::to_vec(&Message::Status(gate.stats.clone()))?,
            None,
        )?;
        gate.receive(false, &mut Vec::new())?;
        assert!(!gate.healthy(1000));
        assert!(
            matches!(ipc::receive(&other, false), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        );
        gate.signal(true);
        let (bytes, _) = ipc::receive(&other, false)?;
        assert!(matches!(
            serde_json::from_slice(&bytes)?,
            Command::Pulse(true)
        ));
        drop(other);
        gate.signal(false);
        assert!(!gate.active());
        assert!(gate.peer.is_none());
        Ok(())
    }

    #[test]
    fn advisory_saturation_cannot_consume_the_bounded_denial_audit() {
        let at = Instant::now();
        let mut reviews = LedgerLimiter::new();
        let mut audit = Audit::default();
        for _ in 0..LedgerLimiter::BURST {
            assert!(audit.budget(&mut reviews, false).allow(1000, at).0);
        }
        assert!(!audit.budget(&mut reviews, false).allow(1000, at).0);
        for _ in 0..LedgerLimiter::BURST {
            assert!(audit.budget(&mut reviews, true).allow(1000, at).0);
        }
        assert!(!audit.budget(&mut reviews, true).allow(1000, at).0);
        assert!(audit.budget(&mut reviews, true).allow(1200, at).0);
        let mut summary = Vec::new();
        audit.flush(at, |uid, n| summary.push((uid, n)));
        assert_eq!(summary, [(Some(1000), 1)]);
        assert!(!audit.budget(&mut reviews, true).allow(1000, at).0);
        audit.flush(at + PERIOD, |uid, n| summary.push((uid, n)));
        assert_eq!(summary.len(), 1);
        audit.flush(at + PERIOD * 2, |uid, n| summary.push((uid, n)));
        assert_eq!(summary.len(), 2);
        reviews.flush(|uid, n| summary.push((uid, n)));
        assert_eq!(summary, [(Some(1000), 1); 3]);
    }

    #[test]
    fn reject_wrong_generation_unknown_uids_and_shadow_denials() -> Result<()> {
        let mut gate = Gate {
            configured: true,
            config: Config::parse("1000 shadow /home/alex/Downloads", &[1000])?,
            ..Default::default()
        };
        let (fd, other) = ipc::gate::channel()?;
        gate.peer = Some(Link {
            fd,
            authenticated: false,
            sent: None,
            seen: Instant::now(),
        });
        let mut results = Vec::new();
        ipc::send(&other, b"wrong configuration", None)?;
        assert!(gate.receive(true, &mut results).is_err());
        gate.peer.as_mut().ok_or("gate peer")?.authenticated = true;
        for (uid, tier, denied) in [(1200, 4, false), (1000, 3, true), (1000, 5, false)] {
            let event = Review {
                uid,
                pid: 7,
                dev: 8,
                ino: 9,
                ts_ns: 10,
            };
            let packet = Message::Finding {
                event,
                tier,
                denied,
            };
            ipc::send(&other, &serde_json::to_vec(&packet)?, None)?;
            assert!(gate.receive(true, &mut results).is_err());
        }
        let invalid = json!({"Finding":{
            "tier":2, "denied":false,
            "event":{"uid":1000,"pid":2,"ino":1,"dev":1,"ts_ns":1,"path":"private"}
        }});
        ipc::send(&other, &serde_json::to_vec(&invalid)?, None)?;
        assert!(gate.receive(true, &mut results).is_err());
        for counters in [
            Counters {
                checked: u64::MAX,
                denied: u64::MAX,
                reviews: 1,
                ..Default::default()
            },
            Counters {
                checked: 1,
                fast: 2,
                ..Default::default()
            },
            Counters {
                checked: 1,
                reviews: 1,
                hits: 1,
                ..Default::default()
            },
            Counters {
                timeouts: 1,
                ..Default::default()
            },
        ] {
            let invalid = Message::Status(Snapshot {
                counters: BTreeMap::from([(1000, counters)]),
                ..Default::default()
            });
            ipc::send(&other, &serde_json::to_vec(&invalid)?, None)?;
            assert!(gate.receive(true, &mut results).is_err());
        }
        assert!(results.is_empty());
        Ok(())
    }

    #[test]
    fn gate_health_recovers_after_clean_window_following_transient_timeout() -> Result<()> {
        let (fd, other) = ipc::gate::channel()?;
        let mut gate = Gate {
            configured: true,
            config: Config::parse("1000 shadow /home/alex/Downloads", &[1000])?,
            peer: Some(Link {
                fd,
                authenticated: true,
                sent: Some((Instant::now(), true)),
                seen: Instant::now(),
            }),
            ..Default::default()
        };
        let snapshot = Snapshot {
            warm: true,
            telemetry: true,
            counters: BTreeMap::from([(
                1000,
                Counters {
                    incomplete: 1,
                    timeouts: 1,
                    ..Default::default()
                },
            )]),
            degraded_uids: BTreeSet::new(),
            recent: Vec::new(),
        };
        ipc::send(
            &other,
            &serde_json::to_vec(&Message::Status(snapshot.clone()))?,
            None,
        )?;
        gate.receive(true, &mut Vec::new())?;
        assert!(!gate.healthy(1000));
        // Once the clean recovery window expires with no new incomplete/overflows,
        // health recovers cleanly without restarting hearth-gate.
        gate.unhealthy_until.insert(1000, Instant::now());
        ipc::send(
            &other,
            &serde_json::to_vec(&Message::Status(snapshot))?,
            None,
        )?;
        gate.receive(true, &mut Vec::new())?;
        assert!(gate.healthy(1000));
        Ok(())
    }

    #[test]
    fn rv_b_08_permanently_degraded_uid_never_self_heals_after_recovery_window() -> Result<()> {
        let (fd, other) = ipc::gate::channel()?;
        let mut gate = Gate {
            configured: true,
            config: Config::parse(
                "1000 enforce /home/alex/Downloads\n1200 enforce /home/sam/Downloads",
                &[1000, 1200],
            )?,
            peer: Some(Link {
                fd,
                authenticated: true,
                sent: Some((Instant::now(), true)),
                seen: Instant::now(),
            }),
            ..Default::default()
        };
        let snapshot = Snapshot {
            warm: true,
            telemetry: true,
            counters: BTreeMap::from([
                (
                    1000,
                    Counters {
                        overflows: 1,
                        ..Default::default()
                    },
                ),
                (1200, Counters::default()),
            ]),
            degraded_uids: BTreeSet::from([1000]),
            recent: Vec::new(),
        };
        ipc::send(
            &other,
            &serde_json::to_vec(&Message::Status(snapshot.clone()))?,
            None,
        )?;
        gate.receive(true, &mut Vec::new())?;
        assert!(!gate.healthy(1000));
        assert!(gate.healthy(1200));

        // Even after the 120s recovery window expires and no further overflows occur
        // (because group.fd is permanently closed), uid 1000 MUST remain unhealthy.
        gate.unhealthy_until.insert(1000, Instant::now());
        ipc::send(
            &other,
            &serde_json::to_vec(&Message::Status(snapshot))?,
            None,
        )?;
        gate.receive(true, &mut Vec::new())?;
        assert!(!gate.healthy(1000));
        assert_eq!(gate.status_for(1000).get("healthy"), Some(&json!(false)));
        assert!(gate.healthy(1200));
        assert_eq!(gate.status_for(1200).get("healthy"), Some(&json!(true)));

        // Unknown degraded_uids in Snapshot must be rejected.
        let bad = Snapshot {
            warm: true,
            telemetry: true,
            counters: BTreeMap::from([(1000, Counters::default()), (1200, Counters::default())]),
            degraded_uids: BTreeSet::from([9999]),
            recent: Vec::new(),
        };
        ipc::send(&other, &serde_json::to_vec(&Message::Status(bad))?, None)?;
        assert!(gate.receive(true, &mut Vec::new()).is_err());
        Ok(())
    }
}
