#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
//! Linux firewall controller. Only an explicitly enabled daemon opens this.
//! Preview compilation never opens a socket, reads live peers or changes a host.
mod apps;
pub use apps::AppGrant;
mod compile;
mod diag;
mod runtime;
mod socket;
pub mod tls;
pub use compile::preview;
pub use diag::prepare;

use hearth_policy::Policy;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::IpAddr,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const CANDIDATE: &str = "fw-candidate.toml";
const REFRESH: &str = "fw-refresh.toml";
const LAST_GOOD: &str = "fw-confirmed.toml";
const CONFIRM: Duration = Duration::from_secs(30);
const SHADOW: Duration = Duration::from_secs(24 * 3600);

/// Request the existing table inventory without changing policy. On an
/// opted-in host this lets the kernel resolve the nftables subsystem before
/// the loader checks for the optional UDP observation hook.
pub fn probe_firewall() -> Result<(), String> {
    runtime::existing().map(|_| ())
}

// CLOCK_BOOTTIME includes suspend. Moving the wall clock or closing a
// laptop must never extend a preview or a lockout confirmation window.
fn uptime() -> Result<Duration, String> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime initializes the pointed-to timespec on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0
        || ts.tv_sec < 0
        || !(0..1_000_000_000).contains(&ts.tv_nsec)
    {
        return Err("Unable to check firewall deadline".into());
    }
    Ok(Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
}

fn now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| "Invalid system time".into())
}

fn expired(policy: &Policy, at: u64) -> bool {
    [false, true]
        .into_iter()
        .any(|c2| policy.feed_expiry(c2).is_some_and(|t| t <= at))
}

fn prune(policy: &Policy, at: u64) -> Result<Policy, String> {
    let mut next = policy.clone();
    for c2 in [false, true] {
        if next.feed_expiry(c2).is_some_and(|t| t <= at) {
            next = next.without_feed(c2)?;
        }
    }
    Ok(next)
}

struct Store {
    path: PathBuf,
    directory: File,
    _lock: File,
}
fn io(e: std::io::Error) -> String {
    e.to_string()
}

impl Store {
    fn open(dir: &Path) -> Result<Self, String> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)
            .map_err(io)?;
        let m = directory.metadata().map_err(io)?;
        // SAFETY: geteuid has no arguments and is always available on Linux.
        if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o027 != 0 {
            return Err("Unsafe firewall state directory".into());
        }
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join("fw.lock"))
            .map_err(io)?;
        // SAFETY: descriptor lives for the lifetime of Store.
        if !lock.metadata().map_err(io)?.is_file()
            || unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
        {
            return Err("Another firewall controller is already active".into());
        }
        Ok(Self {
            path: dir.to_path_buf(),
            directory,
            _lock: lock,
        })
    }
    fn read(&self) -> Result<Option<Policy>, String> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.path.join(LAST_GOOD))
        {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
            Ok(file) => file,
        };
        let m = file.metadata().map_err(io)?;
        if !m.is_file()
            || m.nlink() != 1
            || m.mode() & 0o077 != 0
            || m.uid() != self.directory.metadata().map_err(io)?.uid()
        {
            return Err("Invalid firewall checkpoint permissions".into());
        }
        let mut data = String::new();
        file.take(32 * 1024 * 1024 + 1)
            .read_to_string(&mut data)
            .map_err(io)?;
        Ok(Some(Policy::parse(&data)?))
    }
    fn stage(&self, candidate: &Policy) -> Result<(), String> {
        self.write(candidate, CANDIDATE)
    }
    fn write(&self, candidate: &Policy, name: &str) -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.path.join(name))
            .map_err(io)?;
        file.write_all(candidate.render().as_bytes()).map_err(io)?;
        file.sync_all().map_err(io)?;
        self.directory.sync_all().map_err(io)
    }
    // Write the cleaned checkpoint independently of any pending confirmation.
    // A crash leaves either the old timestamped file or the complete new file.
    fn refresh(&self, policy: &Policy) -> Result<(), String> {
        match fs::remove_file(self.path.join(REFRESH)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(e)),
        }
        self.write(policy, REFRESH)?;
        fs::rename(self.path.join(REFRESH), self.path.join(LAST_GOOD)).map_err(io)?;
        self.directory.sync_all().map_err(io)
    }
    fn clear(&self) -> Result<(), String> {
        match fs::remove_file(self.path.join(CANDIDATE)) {
            Ok(()) => self.directory.sync_all().map_err(io),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io(e)),
        }
    }
    fn promote(&self) -> Result<(), String> {
        fs::rename(self.path.join(CANDIDATE), self.path.join(LAST_GOOD)).map_err(io)
    }
    fn restore(&self) -> Result<Option<Revision>, String> {
        let interrupted = self.path.join(CANDIDATE).try_exists().map_err(io)?;
        let source = match self.read() {
            Ok(value) => value,
            Err(error) if interrupted => {
                // A damaged checkpoint cannot safely authorize a pending lockout.
                runtime::install(None)?;
                self.clear()?;
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        if source.is_none() && !interrupted {
            return Ok(None);
        }
        let checkpoint = match source
            .map(|policy| {
                let at = now()?;
                if expired(&policy, at) {
                    let next = prune(&policy, at)?;
                    self.refresh(&next)?;
                    Revision::prepare(next)
                } else {
                    Revision::prepare(policy)
                }
            })
            .transpose()
        {
            Ok(policy) => policy,
            Err(error) => {
                // No previously confirmed policy is safe for this network.
                // Do not strand an unconfirmed lockdown awaiting a daemon.
                runtime::install(None)?;
                self.clear()?;
                return Err(error);
            }
        };
        runtime::restore(checkpoint.as_ref())?;
        self.clear()?;
        Ok(checkpoint)
    }
}

// Keeping the submitted and effective versions separate prevents a previous
// network's DHCP, gateway, VPN and SSH peers becoming permanent exemptions.
struct Revision {
    source: Policy,
    effective: Policy,
    rate_exempt: Vec<IpAddr>,
}
impl Revision {
    fn pruned(&self, at: u64) -> Result<Self, String> {
        Ok(Self {
            source: prune(&self.source, at)?,
            effective: prune(&self.effective, at)?,
            rate_exempt: self.rate_exempt.clone(),
        })
    }
    fn prepare(source: Policy) -> Result<Self, String> {
        Self::prepare_change(source, None)
    }
    fn prepare_change(source: Policy, previous: Option<&Policy>) -> Result<Self, String> {
        let (effective, rate_exempt) = diag::prepare_with_rates(&source, previous)?;
        Ok(Self {
            source,
            effective,
            rate_exempt,
        })
    }
}

enum State {
    Stable,
    Pending(Revision, Duration),
    Shadow(Revision, Duration),
}

pub struct Firewall {
    store: Store,
    watcher: runtime::Watcher,
    confirmed: Option<Revision>,
    state: State,
    reverted: bool,
}

impl Firewall {
    pub fn open(path: &Path) -> Result<Self, String> {
        let store = Store::open(path)?;
        let watcher = runtime::Watcher::open()?;
        let confirmed = store.restore()?;
        Ok(Self {
            store,
            watcher,
            confirmed,
            state: State::Stable,
            reverted: false,
        })
    }
    fn revision(&self) -> Option<&Revision> {
        match &self.state {
            State::Stable => self.confirmed.as_ref(),
            State::Pending(revision, _) | State::Shadow(revision, _) => Some(revision),
        }
    }
    pub fn current(&self) -> Option<&Policy> {
        self.revision().map(|r| &r.effective)
    }
    pub fn source(&self) -> Option<&Policy> {
        self.revision().map(|r| &r.source)
    }
    pub fn pending(&self) -> bool {
        matches!(self.state, State::Pending(..))
    }
    pub fn apply(&mut self, policy: &Policy) -> Result<(), String> {
        match self.state {
            State::Shadow(..) => {
                return Err("End the current preview before changing your firewall".into())
            }
            State::Pending(..) => {
                return Err("Confirm or roll back the current change first".into())
            }
            State::Stable => {}
        }
        if expired(policy, now()?) {
            return Err("The proposed feed has expired".into());
        }
        let candidate = Revision::prepare_change(policy.clone(), self.source())?;
        // Crash before the atomic rename always restores the previous revision.
        let deadline = uptime()? + CONFIRM;
        self.store.stage(&candidate.source)?;
        if let Err(err) = runtime::install(Some(&candidate)) {
            self.store.clear()?;
            return Err(err);
        }
        self.state = State::Pending(candidate, deadline);
        Ok(())
    }
    pub fn confirm(&mut self) -> Result<(), String> {
        let State::Pending(candidate, by) = &self.state else {
            return Err("No unconfirmed change".into());
        };
        if uptime()? >= *by || expired(&candidate.source, now()?) {
            self.rollback()?;
            self.reverted = true;
            return Err("Confirmation expired".into());
        }
        if candidate.source.profile().log_only() {
            let deadline = uptime()? + SHADOW;
            if let State::Pending(next, _) = std::mem::replace(&mut self.state, State::Stable) {
                self.state = State::Shadow(next, deadline);
            }
            return Ok(());
        }
        self.store.promote()?;
        if let State::Pending(next, _) = std::mem::replace(&mut self.state, State::Stable) {
            self.confirmed = Some(next);
        }
        self.store.directory.sync_all().map_err(io)
    }
    pub fn rollback(&mut self) -> Result<(), String> {
        self.revert(false)
    }

    fn revert(&mut self, tampered: bool) -> Result<(), String> {
        if matches!(self.state, State::Stable) {
            return Err("No pending change".into());
        }
        let at = now()?;
        if let Some(revision) = self.confirmed.as_ref().filter(|r| expired(&r.source, at)) {
            let next = revision.pruned(at)?;
            self.store.refresh(&next.source)?;
            self.confirmed = Some(next);
        }
        if tampered {
            runtime::rebuild(self.confirmed.as_ref())?;
        } else {
            runtime::restore(self.confirmed.as_ref())?;
        }
        self.store.clear()?;
        self.state = State::Stable;
        Ok(())
    }
    /// Call from a bounded event loop. Compare the monotonic deadline before
    /// handling any potentially busy stream of table modifications.
    pub fn poll(&mut self) -> Result<Option<&'static str>, String> {
        if std::mem::take(&mut self.reverted) {
            return Ok(Some("fw.rollback"));
        }
        if let State::Pending(_, by) | State::Shadow(_, by) = &self.state {
            if uptime()? >= *by {
                self.rollback()?;
                return Ok(Some("fw.rollback"));
            }
        }
        let at = now()?;
        if let Some(revision) = self.revision().filter(|r| expired(&r.source, at)) {
            // A pending revision ID refers to a specific document. Never
            // silently confirm a different subset of the reviewed indicators.
            if self.pending() {
                self.rollback()?;
                return Ok(Some("fw.rollback"));
            }
            let next = revision.pruned(at)?;
            if matches!(self.state, State::Stable) {
                self.store.refresh(&next.source)?;
            }
            runtime::install(Some(&next))?;
            if let State::Shadow(current, _) = &mut self.state {
                *current = next;
            } else {
                self.confirmed = Some(next);
            }
            return Ok(Some("fw.feed_expired"));
        }
        if self.watcher.changed()? && self.current().is_some() {
            if self.pending() {
                self.revert(true)?;
            } else {
                runtime::rebuild(self.revision())?;
            }
            return Ok(Some("fw.tamper"));
        }
        Ok(None)
    }
    /// Only after the caller has updated the BPF deny maps and policy epoch.
    pub fn terminate_blocked(&self, peer: IpAddr) -> Result<usize, String> {
        if !matches!(self.state, State::Stable) {
            return Err("Unconfirmed firewall policy".into());
        }
        diag::terminate(self.current().ok_or("No confirmed policy")?, peer)
    }
}

/// Only for explicit boot recovery. Keep the last confirmed policy intact.
/// A durable pending marker ensures the next normal boot also clears recovery
/// rules on machines which do not yet have a confirmed policy.
pub fn safe_mode(path: &Path) -> Result<(), String> {
    let store = Store::open(path)?;
    runtime::existing()?; // reject an unowned table before writing a marker
    if !store.path.join(CANDIDATE).try_exists().map_err(io)? {
        store.stage(&Policy::default())?;
    }
    runtime::recovery()
}

pub fn recover(path: &Path) -> Result<(), String> {
    Store::open(path)?.restore().map(|_| ())
}

#[cfg(test)]
mod tests;
