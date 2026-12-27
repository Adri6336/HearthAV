// SPDX-License-Identifier: GPL-2.0-only
//! Independent optional providers. A bad checkpoint must not disable live
//! protection, replace the disputed file, or affect a different account.
use super::*;
use hearth_fusion::{
    checkpoint::{Maintenance, Restore, Snapshot, Store},
    journal::{Journal, SSH_UNATTRIBUTED},
};
use std::os::unix::fs::OpenOptionsExt;
use std::{
    sync::Arc,
    thread::{self, JoinHandle},
};
use zeroize::Zeroizing;

struct WriteTask {
    uid: u32,
    started: Instant,
    warned: bool,
    task: JoinHandle<io::Result<Maintenance>>,
}

fn submit(store: &Arc<Store>, pipeline: &Pipeline, uid: u32) -> io::Result<Option<WriteTask>> {
    let Some(snapshot) = Snapshot::capture(pipeline, uid)? else {
        return Ok(None);
    };
    let store = Arc::clone(store);
    let now = time()?;
    let task = thread::Builder::new()
        .name("learning-save".into())
        .spawn(move || store.maintain(snapshot, now))?;
    Ok(Some(WriteTask {
        uid,
        started: Instant::now(),
        warned: false,
        task,
    }))
}

#[derive(Default)]
struct LossReport {
    pending: u64,
    last: Option<Instant>,
}

impl LossReport {
    // Only an aggregate count reaches the ledger. Flush a final partial
    // interval on disconnect without a second desktop interruption.
    fn collect(&mut self, count: u64, now: Instant, closed: bool) -> Option<(u64, bool)> {
        self.pending = self.pending.saturating_add(count);
        let due = self
            .last
            .is_none_or(|last| now.saturating_duration_since(last) >= Duration::from_secs(60));
        if self.pending == 0 || (!due && !closed) {
            return None;
        }
        self.last = Some(now);
        Some((std::mem::take(&mut self.pending), due))
    }
}

fn learning_failure(err: &io::Error) -> &'static str {
    if err.kind() == io::ErrorKind::InvalidData {
        "coverage.learning_integrity"
    } else {
        "coverage.learning"
    }
}

pub(super) struct Analysis {
    audit_loss: LossReport,
    journal_loss: LossReport,
    journal: Option<Journal>,
    store: Option<Arc<Store>>,
    writer: Option<WriteTask>,
    schedule: VecDeque<(Instant, u32)>,
    poll: Instant,
}
fn time() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(io::Error::other)
}
fn learning(state: &Path, trust: &str) -> Result<Store> {
    let dir = std::env::var_os("CREDENTIALS_DIRECTORY").ok_or("missing systemd credential")?;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(Path::new(&dir).join("learning.key"))?;
    let m = file.metadata()?;
    if !m.is_file()
        || m.uid() != state.metadata()?.uid()
        || m.mode() & 0o077 != 0
        || m.len() != 32
        || m.nlink() != 1
    {
        return Err("unsafe learning key".into());
    }
    let mut key = Zeroizing::new([0u8; 32]);
    file.take(32).read_exact(key.as_mut())?;
    Ok(Store::open(state, key.as_ref(), trust)?)
}
fn report(host: &mut Host, uid: u32, rule: &str) {
    if matches!(rule, "coverage.learning" | "coverage.learning_integrity") {
        host.mark_degraded();
    }
    if let Some(client) = host.clients.get_mut(&uid) {
        // Deliver first. A ledger failure degrades coverage independently
        // and must not abort this account's remaining journal batch.
        client.push(rule, 0);
        host.record_ledger(rule, json!({"uid":uid}));
    }
}
impl Analysis {
    pub(super) fn load(
        pipeline: &mut Pipeline,
        ids: &[u32],
        state: &Path,
        host: &mut Host,
    ) -> Result<Self> {
        let mut schedule = VecDeque::new();
        match config_limit("detection.json", 65536) {
            Ok(None) => (),
            Ok(Some(text)) if pipeline.load_rules(&text).is_ok() => {
                host.ledger.add("detection.loaded", json!({}))?
            }
            _ => host.notice("coverage.rules")?,
        }
        let mut journal = None;
        match config("journal") {
            Ok(None) => (),
            Ok(Some(s)) if s == "metadata" => match Journal::start(ids) {
                Ok(reader) => journal = Some(reader),
                Err(_) => host.notice("coverage.journal")?,
            },
            _ => host.notice("coverage.journal")?,
        }
        let mut store = None;
        match config("learning.pub") {
            Ok(None) => (),
            Ok(Some(trust)) => match learning(state, &trust) {
                Ok(s) => store = Some(s),
                Err(_) => host.notice("coverage.learning")?,
            },
            Err(_) => host.notice("coverage.learning")?,
        }
        if let Some(store) = store.as_ref() {
            for (n, &uid) in ids.iter().enumerate() {
                match time().and_then(|at| store.restore_or_archive(pipeline, uid, at)) {
                    Ok(Restore::Missing | Restore::Restored) => (),
                    Ok(Restore::Expired) => report(host, uid, "coverage.learning_expired"),
                    Err(err) => {
                        report(host, uid, learning_failure(&err));
                        continue;
                    }
                }
                schedule.push_back((Instant::now() + Duration::from_secs(3600 + n as u64), uid));
            }
        }
        Ok(Self {
            store: store.map(Arc::new),
            audit_loss: LossReport::default(),
            journal_loss: LossReport::default(),
            writer: None,
            journal,
            schedule,
            poll: Instant::now(),
        })
    }
    pub(super) fn until_poll(&self) -> Duration {
        Duration::from_millis(250).saturating_sub(self.poll.elapsed())
    }
    pub(super) fn tick(&mut self, pipeline: &mut Pipeline, host: &mut Host) -> Result<bool> {
        if !self.until_poll().is_zero() {
            return Ok(false);
        }
        self.poll = Instant::now();
        let mut dirty = false;
        if let Some(plane) = host.plane.as_mut() {
            if let Some((dropped, _)) =
                self.audit_loss
                    .collect(plane.take_audit_losses(), self.poll, false)
            {
                host.mark_degraded();
                host.record_ledger("coverage.audit_loss", json!({"dropped": dropped}));
                for client in host.clients.values_mut() {
                    client.push("coverage.audit_loss", 0);
                }
                dirty = true;
            }
        }
        if let Some(j) = self.journal.as_mut() {
            let events = j.poll();
            let lost = j.take_lost();
            if lost != 0 {
                host.mark_degraded();
            }
            if let Some((dropped, notify)) =
                self.journal_loss.collect(lost, self.poll, events.is_err())
            {
                host.record_ledger("coverage.journal_loss", json!({"dropped": dropped}));
                if notify {
                    for client in host.clients.values_mut() {
                        client.push("coverage.journal_loss", 0);
                    }
                }
                dirty = true;
            }
            match events {
                Ok(events) => {
                    for (uid, rule) in events {
                        if (uid, rule) == (0, SSH_UNATTRIBUTED) {
                            host.notice(SSH_UNATTRIBUTED)?;
                        } else {
                            report(host, uid, rule);
                        }
                        dirty = true;
                    }
                }
                Err(_) => {
                    self.journal = None;
                    host.notice("coverage.journal")?;
                    dirty = true;
                }
            }
        }
        // Only the detached, bounded snapshot crosses the thread boundary.
        // Never wait for a disk sync while monitoring kernel events.
        if self
            .writer
            .as_ref()
            .is_some_and(|job| job.task.is_finished())
        {
            if let Some(job) = self.writer.take() {
                match job.task.join() {
                    Ok(Ok(outcome)) => {
                        match outcome {
                            Maintenance::Complete { drift: true } => {
                                report(host, job.uid, "fusion.slow_drift");
                                dirty = true;
                            }
                            Maintenance::Complete { drift: false } => (),
                            Maintenance::Expired => {
                                pipeline.restart_learning(job.uid);
                                report(host, job.uid, "coverage.learning_expired");
                                dirty = true;
                            }
                        }
                        self.schedule
                            .push_back((Instant::now() + Duration::from_secs(3600), job.uid));
                    }
                    failure => {
                        let rule = match failure {
                            Ok(Err(err)) => learning_failure(&err),
                            _ => "coverage.learning",
                        };
                        report(host, job.uid, rule);
                        dirty = true;
                    }
                }
            }
        } else if let Some(job) = &mut self.writer {
            if !job.warned && job.started.elapsed() > Duration::from_secs(30) {
                host.notice("coverage.learning")?;
                dirty = true;
                job.warned = true;
            }
        }
        if self.writer.is_none()
            && host.pending.is_none()
            && self
                .schedule
                .front()
                .is_some_and(|(at, _)| Instant::now() >= *at)
        {
            if let (Some((_, uid)), Some(store)) = (self.schedule.pop_front(), self.store.as_ref())
            {
                match submit(store, pipeline, uid) {
                    Ok(Some(job)) => self.writer = Some(job),
                    Ok(None) => self
                        .schedule
                        .push_back((Instant::now() + Duration::from_secs(3600), uid)),
                    Err(_) => {
                        report(host, uid, "coverage.learning");
                        dirty = true;
                    }
                }
            }
        }
        Ok(dirty)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_rejection_does_not_interrupt_account_alerts() -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!("hearthd-{}-{}", std::process::id(), now()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let listener = |name: &str| -> io::Result<Listener> {
            let path = dir.join(name);
            let socket = Listener::bind(&path, 0o600)?;
            fs::remove_file(path)?;
            Ok(socket)
        };
        let client = Desktop {
            reports: delivery::Reports::default(),
            listener: listener("alerts")?,
            extended: listener("extended")?,
            v3: listener("v3")?,
            wall_cues: listener("wall-cues")?,
            notices: defenses::Notices::default(),
            apps: listener("apps")?,
            serial: 0,
            shadow_count: 0,
            latest: None,
            rows: VecDeque::new(),
            urgent_push: false,
        };
        fs::remove_dir(dir)?;
        let mut host = Host {
            wall: wall::Wall::default(),
            gate: gate::Gate::default(),
            clients: BTreeMap::from([(1000, client)]),
            ledger: Ledger::open(Path::new(":memory:"))?,
            delivery: delivery::Queue::default(),
            managed: None,
            degraded: false,
            degraded_at: None,
            ledger_degraded: false,
            file_policies: BTreeSet::new(),
            apps: Applications::default(),
            zones: BTreeMap::new(),
            syncing: false,
            plane: None,
            firewall: None,
            pending: None,
            gen: now(),
            retained: false,
            apps_warned: false,
            coverage: "test",
            staged: None,
            shadow_until: None,
            protected_siblings: BTreeMap::new(),
            mesh_quarantines: mesh_orch::MeshQuarantines::default(),
        };
        // A dash causes deterministic Ledger::add rejection without filling a disk.
        report(&mut host, 1000, "test.write-failed");
        report(&mut host, 1001, "test.other");
        report(&mut host, 1000, "test.next");
        assert!(host.degraded && host.ledger_degraded);
        let rows = &host.clients.get(&1000).ok_or("missing desktop")?.rows;
        let rules: Vec<_> = rows.iter().map(|row| row.1.as_str()).collect();
        assert_eq!(rules, ["test.write-failed", "coverage.ledger", "test.next"]);
        host.ledger.verify()?;
        Ok(())
    }

    #[test]
    fn loss_counter_groups_without_losing_the_last_partial_interval() {
        let mut loss = LossReport::default();
        let now = Instant::now();
        assert_eq!(loss.collect(0, now, false), None);
        assert_eq!(loss.collect(1, now, false), Some((1, true)));
        assert_eq!(loss.collect(2, now, false), None);
        assert_eq!(loss.collect(4, now + Duration::from_secs(59), false), None);
        assert_eq!(
            loss.collect(0, now + Duration::from_secs(60), false),
            Some((6, true))
        );
        assert_eq!(
            loss.collect(u64::MAX, now + Duration::from_secs(61), false),
            None
        );
        assert_eq!(
            loss.collect(1, now + Duration::from_secs(62), true),
            Some((u64::MAX, false))
        );
    }

    #[test]
    fn checkpoint_verification_and_io_failures_are_distinguishable() {
        assert_eq!(
            learning_failure(&io::ErrorKind::InvalidData.into()),
            "coverage.learning_integrity"
        );
        assert_eq!(
            learning_failure(&io::ErrorKind::PermissionDenied.into()),
            "coverage.learning"
        );
        assert_eq!(
            learning_failure(&io::ErrorKind::AlreadyExists.into()),
            "coverage.learning"
        );
    }
}
