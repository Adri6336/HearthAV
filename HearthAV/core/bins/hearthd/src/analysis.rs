// SPDX-License-Identifier: GPL-2.0-only
//! Independent optional providers. A bad checkpoint must not disable live
//! protection, replace the disputed file, or affect a different account.
use super::*;
use hearth_fusion::{
    checkpoint::{Snapshot, Store},
    journal::Journal,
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
    task: JoinHandle<io::Result<bool>>,
}

fn submit(store: &Arc<Store>, pipeline: &Pipeline, uid: u32) -> io::Result<Option<WriteTask>> {
    let Some(snapshot) = Snapshot::capture(pipeline, uid)? else {
        return Ok(None);
    };
    let store = Arc::clone(store);
    let now = time()?;
    let task = thread::Builder::new()
        .name("learning-save".into())
        .spawn(move || store.persist(snapshot, now))?;
    Ok(Some(WriteTask {
        uid,
        started: Instant::now(),
        warned: false,
        task,
    }))
}

pub(super) struct Analysis {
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
fn report(host: &mut Host, uid: u32, rule: &str) -> Result<()> {
    if let Some(client) = host.clients.get_mut(&uid) {
        host.ledger.add(rule, json!({"uid":uid}))?;
        client.push(rule, 0);
    }
    Ok(())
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
                if time()
                    .and_then(|at| store.restore(pipeline, uid, at))
                    .is_ok()
                {
                    schedule
                        .push_back((Instant::now() + Duration::from_secs(3600 + n as u64), uid));
                } else {
                    report(host, uid, "coverage.learning")?;
                }
            }
        }
        Ok(Self {
            store: store.map(Arc::new),
            writer: None,
            journal,
            schedule,
            poll: Instant::now(),
        })
    }
    pub(super) fn tick(&mut self, pipeline: &Pipeline, host: &mut Host) -> Result<bool> {
        if self.poll.elapsed() < Duration::from_millis(250) {
            return Ok(false);
        }
        self.poll = Instant::now();
        let mut dirty = false;
        if let Some(j) = self.journal.as_mut() {
            match j.poll() {
                Ok(events) => {
                    for (uid, rule) in events {
                        report(host, uid, rule)?;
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
                    Ok(Ok(drift)) => {
                        if drift {
                            report(host, job.uid, "fusion.slow_drift")?;
                            dirty = true;
                        }
                        self.schedule
                            .push_back((Instant::now() + Duration::from_secs(3600), job.uid));
                    }
                    _ => {
                        report(host, job.uid, "coverage.learning")?;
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
                        report(host, uid, "coverage.learning")?;
                        dirty = true;
                    }
                }
            }
        }
        Ok(dirty)
    }
}
