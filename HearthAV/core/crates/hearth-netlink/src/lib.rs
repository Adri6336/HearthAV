#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
//! Linux firewall controller. Only an explicitly enabled daemon opens this.
//! Preview compilation never opens a socket, reads live peers or changes a host.
mod apps;
pub use apps::AppGrant;
mod compile;
mod diag;
pub mod neighbors;
mod network;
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

/// Aggregate nftables threat-element budget. Offline formats and feed
/// publishers have a separate, larger validation limit.
pub const MAX_LIVE_ELEMENTS: usize = 16_384;
const CAPACITY: &str =
    "Threat lists exceed the live firewall capacity. Use a smaller reviewed list.";

/// Exact host sets cost one element per address. A set containing CIDR
/// ranges requires two interval boundaries per entry. Check each family
/// and tier, including the uncarved signed data retained on disk.
pub fn check_capacity(policy: &Policy) -> Result<(), String> {
    let weight = |list: &[hearth_policy::Cidr]| -> usize {
        [false, true]
            .into_iter()
            .map(|v6| {
                let mut entries = list.iter().filter(|c| c.addr().is_ipv6() == v6);
                let count = entries.clone().count();
                if entries.all(|c| c.prefix() == if v6 { 128 } else { 32 }) {
                    count
                } else {
                    2 * count
                }
            })
            .sum()
    };
    // An overlapping feed can hide a larger manual list. Either signed
    // tier can expire independently. Budget each tier's worst projection.
    let tier = |c2: bool, active: &[hearth_policy::Cidr]| {
        let current = weight(active);
        if policy.feed(c2).is_empty() {
            current
        } else {
            current
                .max(weight(policy.manual_indicators(c2)))
                .max(weight(policy.feed(c2)))
        }
    };
    if tier(false, policy.inbound()) + tier(true, policy.outbound()) > MAX_LIVE_ELEMENTS {
        return Err(CAPACITY.into());
    }
    Ok(())
}

const CANDIDATE: &str = "fw-candidate.toml";
const REFRESH: &str = "fw-refresh.toml";
const LAST_GOOD: &str = "fw-confirmed.toml";
const CONFIRM: Duration = Duration::from_secs(30);
const SHADOW: Duration = Duration::from_secs(24 * 3600);

/// Request the existing table inventory without changing policy. On an
/// opted-in host this lets the kernel resolve the nftables subsystem before
/// the loader checks for the optional UDP observation hook.
pub fn probe_firewall() -> Result<(), String> {
    owned_firewall_handle().map(|_| ())
}

/// Read the kernel's inet avfw table handle only after verifying its exact
/// ownership marker. A same-name foreign table is an error, even during
/// removal after the service has stopped.
pub fn owned_firewall_handle() -> Result<Option<u64>, String> {
    runtime::existing()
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
        // The canonical live budget fits comfortably within four MiB,
        // including both feed and manual origins and all custom rules.
        // Do not allocate the old offline format's worst-case parser size.
        if m.size() > 4 * 1024 * 1024 {
            return Err(CAPACITY.into());
        }
        let mut data = String::new();
        file.take(4 * 1024 * 1024 + 1)
            .read_to_string(&mut data)
            .map_err(io)?;
        if data.len() > 4 * 1024 * 1024 {
            return Err(CAPACITY.into());
        }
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
    fn restore(&self, managed: bool) -> Result<Option<Revision>, String> {
        let interrupted = self.path.join(CANDIDATE).try_exists().map_err(io)?;
        let source = match self.read() {
            Ok(value) => value,
            Err(error) if error == CAPACITY => return Err(error),
            Err(error) if interrupted && !managed => {
                // A damaged checkpoint cannot safely authorize a pending lockout.
                runtime::install(None)?;
                self.clear()?;
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        // Never replace an active table with a weaker or missing checkpoint
        // in managed mode. Preserve the pending marker for console repair.
        if managed {
            managed_policy(source.as_ref())?;
        } else if source.is_none() && !interrupted {
            return Ok(None);
        }
        // An oversized legacy checkpoint is valid data. Preserve the
        // table and pending marker for explicit recovery, even when this
        // process cannot safely load the checkpoint into a new transaction.
        if let Some(policy) = &source {
            check_capacity(policy)?;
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
            Err(error) if managed || error == CAPACITY => return Err(error),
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

fn managed_policy(policy: Option<&Policy>) -> Result<(), String> {
    use hearth_policy::{Action, Direction, Profile};
    let policy = policy.ok_or("Managed operation needs a confirmed firewall checkpoint")?;
    if !matches!(policy.profile(), Profile::Strict | Profile::Lockdown) {
        return Err("Managed operation requires confirmed Strict or Lockdown".into());
    }
    for rule in policy.rules().iter().filter(|r| r.action == Action::Allow) {
        if rule.port.is_none()
            || (rule.direction == Direction::In && rule.cidr.is_none_or(|c| c.prefix() == 0))
        {
            return Err(
                "Managed service allowances need a port and inbound peers need an explicit network"
                    .into(),
            );
        }
    }
    Ok(())
}

// Keeping the submitted and effective versions separate prevents a previous
// network's DHCP, gateway, VPN and SSH peers becoming permanent exemptions.
struct Revision {
    source: Policy,
    effective: Policy,
    rate_exempt: Vec<IpAddr>,
    inputs: network::Inputs,
}
impl Revision {
    fn pruned(&self, at: u64) -> Result<Self, String> {
        Ok(Self {
            source: prune(&self.source, at)?,
            effective: prune(&self.effective, at)?,
            rate_exempt: self.rate_exempt.clone(),
            inputs: self.inputs.clone(),
        })
    }
    fn prepare(source: Policy) -> Result<Self, String> {
        Self::prepare_change(source, None)
    }
    fn prepare_change(source: Policy, previous: Option<&Policy>) -> Result<Self, String> {
        check_capacity(&source)?;
        let (effective, rate_exempt, inputs) = diag::prepare_with_rates(&source, previous)?;
        check_capacity(&effective)?;
        Ok(Self {
            source,
            effective,
            rate_exempt,
            inputs,
        })
    }

    // Reconnecting an approved tunnel can add a split-DNS upstream.
    // Keep the confirmation window if it still passes preflight and no
    // exemption or kernel rule would change.
    fn compatible(&self, net: &network::Network) -> bool {
        net == &self.inputs.network
            || (net.check(&self.effective).is_ok()
                && self.inputs.projection(net) == self.inputs.projection(&self.inputs.network))
    }
    // Reproject only a genuinely different peer set. Reordering DNS or
    // replaying an unrelated route must never reserialize a large feed.
    fn on_network(&mut self, net: network::Network, install: bool) -> Result<bool, String> {
        let before = self.inputs.projection(&self.inputs.network);
        let after = self.inputs.projection(&net);
        if before == after {
            self.inputs.network = net;
            return Ok(false);
        }
        let (protected, rate_exempt) = after;
        let effective = self.source.protecting(&protected)?;
        check_capacity(&effective)?;
        let mut inputs = self.inputs.clone();
        inputs.network = net;
        let next = Self {
            source: self.source.clone(),
            effective,
            rate_exempt,
            inputs,
        };
        if install {
            runtime::install(Some(&next))?;
        }
        *self = next;
        Ok(true)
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
    network: network::Watch,
    review: bool,
    confirmed: Option<Revision>,
    state: State,
    reverted: Option<&'static str>,
    snapshot: Option<runtime::ExpectedState>,
    app_genid: std::cell::Cell<Option<u32>>,
}

impl Firewall {
    /// Poll for table mutations alongside the kernel event lanes. The
    /// caller must still call poll() on each wake, including timeouts.
    pub fn wait_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.watcher.wait_fd()
    }

    /// Preserve the short service cadence for suspend-aware deadlines,
    /// wall-clock feed expiry, queued notices and incomplete transactions.
    /// Route/DNS inspection is coalesced separately from table mutation.
    pub fn wait_limit(&self, idle: Duration, fast: Duration) -> Duration {
        let short = !matches!(self.state, State::Stable)
            || self.review
            || self.reverted.is_some()
            || self.watcher.partial()
            || self
                .source()
                .is_some_and(|p| p.feed_expiry(false).is_some() || p.feed_expiry(true).is_some());
        let limit = if short { idle.min(fast) } else { idle };
        if self.current().is_some() {
            limit.min(self.network.until_check())
        } else {
            limit
        }
    }

    pub fn open(path: &Path) -> Result<Self, String> {
        Self::start(path, false)
    }

    /// The first Strict or Lockdown policy must be trialled and confirmed
    /// separately before requesting managed activation.
    pub fn open_managed(path: &Path) -> Result<Self, String> {
        Self::start(path, true)
    }

    fn start(path: &Path, managed: bool) -> Result<Self, String> {
        let store = Store::open(path)?;
        let mut watcher = runtime::Watcher::open()?;
        let network = network::Watch::open();
        let confirmed = store.restore(managed)?;
        let snapshot = confirmed
            .as_ref()
            .and_then(|c| runtime::capture_state(c.effective.profile()));
        watcher.note_owned_genid(snapshot.as_ref().and_then(|s| s.genid));
        // DNS can have changed since confirmation. Keep the user's last
        // rules enforced and surface the conflict even across a restart.
        let review = confirmed
            .as_ref()
            .is_some_and(|c| c.inputs.network.check(&c.effective).is_err());
        Ok(Self {
            store,
            watcher,
            network,
            review,
            confirmed,
            state: State::Stable,
            reverted: None,
            snapshot,
            app_genid: std::cell::Cell::new(None),
        })
    }
    fn refresh_snapshot(&mut self, profile: Option<hearth_policy::Profile>) {
        self.snapshot = profile.and_then(runtime::capture_state);
        self.watcher
            .note_owned_genid(self.snapshot.as_ref().and_then(|s| s.genid));
        self.app_genid.set(None);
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
    /// Check the current generation, the persisted checkpoint and the live
    /// base-chain hooks. This is not a substitute for packet probes.
    pub fn verify_managed(&self) -> Result<(), String> {
        if !matches!(self.state, State::Stable)
            || self.review
            || self.network.needs_review()
            || self.reverted.is_some()
            || self.watcher.partial()
        {
            return Err("Firewall is changing or requires network review".into());
        }
        let revision = self.confirmed.as_ref().ok_or("No confirmed firewall")?;
        managed_policy(Some(&revision.source))?;
        if self.store.read()?.as_ref() != Some(&revision.source)
            || self.store.path.join(CANDIDATE).try_exists().map_err(io)?
            || expired(&revision.source, now()?)
        {
            return Err("Confirmed firewall checkpoint changed or expired".into());
        }
        runtime::verify_managed(revision.effective.profile())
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
        candidate.inputs.network.check(&candidate.effective)?;
        // Crash before the atomic rename always restores the previous revision.
        let deadline = uptime()? + CONFIRM;
        self.store.stage(&candidate.source)?;
        if let Err(err) = runtime::install(Some(&candidate)) {
            self.store.clear()?;
            return Err(err);
        }
        let profile = candidate.effective.profile();
        self.state = State::Pending(candidate, deadline);
        self.refresh_snapshot(Some(profile));
        Ok(())
    }
    pub fn confirm(&mut self) -> Result<(), String> {
        let State::Pending(candidate, by) = &self.state else {
            return Err("No unconfirmed change".into());
        };
        if uptime()? >= *by || expired(&candidate.source, now()?) {
            self.rollback()?;
            self.reverted = Some("fw.rollback");
            return Err("Confirmation expired".into());
        }
        if !network::Network::read().is_ok_and(|net| candidate.compatible(&net)) {
            self.rollback()?;
            self.reverted = Some("fw.network_rollback");
            return Err(
                "Network changed. Check DNS and VPN settings before applying again.".into(),
            );
        }
        // Route discovery can take time under churn. Do not extend a
        // deadline or confirm a snapshot that expired during the check.
        if uptime()? >= *by || expired(&candidate.source, now()?) {
            self.rollback()?;
            self.reverted = Some("fw.rollback");
            return Err("Confirmation expired".into());
        }
        self.review = false;
        self.network.review(false);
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
        if let Some(old) = self.confirmed.as_mut() {
            // Rollback always restores the original rules. If topology
            // discovery fails, the last valid projection is still available.
            self.review = network::Network::read()
                .and_then(|net| old.on_network(net, false))
                .is_err()
                || old.inputs.network.check(&old.effective).is_err();
        }
        if tampered {
            runtime::rebuild(self.confirmed.as_ref())?;
        } else {
            runtime::restore(self.confirmed.as_ref())?;
        }
        let profile = self.confirmed.as_ref().map(|r| r.effective.profile());
        self.refresh_snapshot(profile);
        self.store.clear()?;
        self.state = State::Stable;
        Ok(())
    }
    /// Call from a bounded event loop. Compare the monotonic deadline before
    /// handling any potentially busy stream of table modifications.
    pub fn poll(&mut self) -> Result<Option<&'static str>, String> {
        if let Some(event) = self.reverted.take() {
            return Ok(Some(event));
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
            let profile = next.effective.profile();
            if let State::Shadow(current, _) = &mut self.state {
                *current = next;
            } else {
                self.confirmed = Some(next);
            }
            self.refresh_snapshot(Some(profile));
            return Ok(Some("fw.feed_expired"));
        }
        // Drain pending netlink notifications and ENOBUFS tamper verification BEFORE
        // advancing last_clean_genid for an app_grants() batch so our own update can
        // never mask an attacker's genid jump across an ENOBUFS window (RV-B-14).
        if self.watcher.changed(self.snapshot.as_ref())? && self.current().is_some() {
            if self.pending() {
                self.revert(true)?;
            } else {
                runtime::rebuild(self.revision())?;
                let profile = self.current().map(|p| p.profile());
                self.refresh_snapshot(profile);
            }
            return Ok(Some("fw.tamper"));
        }
        if let Some(genid) = self.app_genid.take() {
            self.watcher.note_owned_genid(Some(genid));
        }
        if std::mem::take(&mut self.review) {
            return Ok(self.network.review(true));
        }
        if self.revision().is_some() && self.network.changed() {
            let net = match network::Network::read() {
                Ok(net) => net,
                Err(_) if self.pending() => {
                    self.rollback()?;
                    return Ok(Some("fw.network_rollback"));
                }
                Err(_) => return Ok(self.network.review(true)),
            };
            let revision = match &mut self.state {
                State::Pending(candidate, _) => {
                    if !candidate.compatible(&net) {
                        self.rollback()?;
                        return Ok(Some("fw.network_rollback"));
                    }
                    candidate.inputs.network = net;
                    return Ok(None);
                }
                State::Stable => self
                    .confirmed
                    .as_mut()
                    .ok_or("No confirmed network policy")?,
                State::Shadow(preview, _) => preview,
            };
            let applied = if revision.inputs.network == net {
                Ok(false)
            } else {
                revision.on_network(net, true)
            };
            let review =
                applied.is_err() || revision.inputs.network.check(&revision.effective).is_err();
            if applied == Ok(true) {
                let profile = self.current().map(|p| p.profile());
                self.refresh_snapshot(profile);
                // Sync BPF and app permissions first. Surface a DNS conflict
                // on the next poll if both events happened together.
                self.review = review;
                if !review {
                    self.network.review(false);
                }
                return Ok(Some("fw.network_refresh"));
            }
            return Ok(self.network.review(review));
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
    Store::open(path)?.restore(false).map(|_| ())
}

/// An interrupted enrollment or damaged marker cannot opt the machine back
/// into the ordinary recovery rules. Even a dangling boot dependency counts.
pub fn managed_boot_enabled() -> std::io::Result<bool> {
    for name in [
        "/etc/systemd/system/multi-user.target.wants/hearth-managed.service",
        "/etc/systemd/system/systemd-user-sessions.service.requires/hearth-managed.service",
        "/etc/systemd/system/hearthd.service.requires/hearth-managed-early.service",
    ] {
        match fs::symlink_metadata(name) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

/// Explicit safe boot on a managed host grants no implicit remote entry
/// or outbound access. Keep the checkpoint for the next normal boot.
pub fn recover_managed(path: &Path, safe: bool) -> Result<(), String> {
    let store = Store::open(path)?;
    if safe {
        runtime::local_recovery()
    } else {
        store.restore(true).map(|_| ())
    }
}

#[cfg(test)]
mod tests;
