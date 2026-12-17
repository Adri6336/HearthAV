#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
//! Linux firewall controller. Only an explicitly enabled daemon opens this.
//! Preview compilation never opens a socket, reads live peers or changes a host.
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
    time::{Duration, Instant},
};

const CANDIDATE: &str = "fw-candidate.toml";
const LAST_GOOD: &str = "fw-confirmed.toml";
const CONFIRM: Duration = Duration::from_secs(30);
const SHADOW: Duration = Duration::from_secs(24 * 3600);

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
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.path.join(CANDIDATE))
            .map_err(io)?;
        file.write_all(candidate.render().as_bytes()).map_err(io)?;
        file.sync_all().map_err(io)?;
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
        let checkpoint = match source.map(Revision::prepare).transpose() {
            Ok(policy) => policy,
            Err(error) => {
                // No previously confirmed policy is safe for this network.
                // Do not strand an unconfirmed lockdown awaiting a daemon.
                runtime::install(None)?;
                self.clear()?;
                return Err(error);
            }
        };
        runtime::install(checkpoint.as_ref())?;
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
    fn prepare(source: Policy) -> Result<Self, String> {
        let (effective, rate_exempt) = diag::prepare_with_rates(&source)?;
        Ok(Self {
            source,
            effective,
            rate_exempt,
        })
    }
}

enum State {
    Stable,
    Pending(Revision, Instant),
    Shadow(Revision, Instant),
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
        let candidate = Revision::prepare(policy.clone())?;
        // Crash before the atomic rename always restores the previous revision.
        self.store.stage(&candidate.source)?;
        if let Err(err) = runtime::install(Some(&candidate)) {
            self.store.clear()?;
            return Err(err);
        }
        self.state = State::Pending(candidate, Instant::now() + CONFIRM);
        Ok(())
    }
    pub fn confirm(&mut self) -> Result<(), String> {
        let State::Pending(candidate, by) = &self.state else {
            return Err("No unconfirmed change".into());
        };
        if Instant::now() >= *by {
            self.rollback()?;
            self.reverted = true;
            return Err("Confirmation expired".into());
        }
        if candidate.source.profile().log_only() {
            if let State::Pending(next, _) = std::mem::replace(&mut self.state, State::Stable) {
                self.state = State::Shadow(next, Instant::now() + SHADOW);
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
        if matches!(self.state, State::Stable) {
            return Err("No pending change".into());
        }
        runtime::install(self.confirmed.as_ref())?;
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
            if Instant::now() >= *by {
                self.rollback()?;
                return Ok(Some("fw.rollback"));
            }
        }
        if self.watcher.changed()? && self.current().is_some() {
            if self.pending() {
                self.rollback()?;
            } else {
                runtime::install(self.revision())?;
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

pub fn recover(path: &Path) -> Result<(), String> {
    Store::open(path)?.restore().map(|_| ())
}

#[cfg(test)]
mod tests;
