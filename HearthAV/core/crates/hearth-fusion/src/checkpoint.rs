// SPDX-License-Identifier: GPL-2.0-only
//! Optional signed per-account learning state. The trust pin and signing
//! credential are provisioned independently of the writable state directory.
//! Only committed categorical counts and calibration scores cross a reboot.
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use crate::{
    scorer::{FactorizedEvent, HierarchicalMarkovScorer, Learner, SurpriseScorer},
    Pipeline, MAX_USERS,
};
use ed25519_dalek::{Signature, Signer, SigningKey};
use nix::fcntl::{renameat2, RenameFlags};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Mutex,
};

const DOMAIN: &[u8] = b"HearthAV learning checkpoint v1\0";
const MAX_BYTES: u64 = 512 * 1024;
const DAY: u64 = 86400;
const MAX_AGE: u64 = 7 * DAY;
const ARCHIVE_SLOTS: usize = 4;
const HORIZONS: [u64; 3] = [7 * DAY, 30 * DAY, 90 * DAY];

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "untrusted or stale learning checkpoint",
    )
}

fn signing_key(seed: &[u8]) -> io::Result<SigningKey> {
    let seed: &[u8; 32] = seed.try_into().map_err(|_| invalid())?;
    if seed.iter().all(|&v| v == 0) {
        return Err(invalid());
    }
    Ok(SigningKey::from_bytes(seed))
}

pub fn public_key(seed: &[u8]) -> io::Result<String> {
    Ok(hex::encode(signing_key(seed)?.verifying_key().to_bytes()))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    model: String,
    born: u64,
    compared: u64,
    through: u64,
    previous: f32,
    streak: u8,
}

impl Anchor {
    fn freeze(now: u64, model: &str, through: u64) -> Self {
        Self {
            born: now,
            compared: now,
            model: model.into(),
            through,
            previous: 0.,
            streak: 0,
        }
    }

    fn evaluate(&mut self, learner: &Learner, now: u64) -> io::Result<bool> {
        if now.saturating_sub(self.compared) < DAY {
            return Ok(false);
        }
        let batch: Vec<_> = learner
            .recent
            .iter()
            .filter(|(seq, _)| *seq > self.through)
            .map(|(_, event)| *event)
            .collect();
        if batch.len() < 32 {
            return Ok(false);
        }
        let frozen = hex::decode(&self.model).map_err(|_| invalid())?;
        let difference = learner
            .model
            .drift_against_frozen(&frozen, &batch)
            .map_err(|_| invalid())?;
        if !difference.is_finite() {
            return Err(invalid());
        }
        self.compared = now;
        self.through = learner.committed;
        self.streak = if difference >= 0.5 && difference >= self.previous + 0.1 {
            self.streak.saturating_add(1)
        } else {
            0
        };
        self.previous = difference;
        // Emit once per increasing run. This is a review signal only.
        Ok(self.streak == 3)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    uid: u32,
    saved: u64,
    committed: u64,
    model: String,
    windows: [VecDeque<(f32, u8)>; 5],
    anchors: [Anchor; 3],
}

// HMM1 used seven tables on released builds and eight during development.
// Accept it only for signed validation and archival, never for scoring.
const LEGACY_MODEL: &str = "484d4d31"; // hex("HMM1")

fn model(text: &str, legacy: bool) -> io::Result<HierarchicalMarkovScorer> {
    let mut bytes = hex::decode(text).map_err(|_| invalid())?;
    if bytes.len() <= 4 || text.starts_with(LEGACY_MODEL) != legacy || hex::encode(&bytes) != text {
        return Err(invalid());
    }
    if legacy {
        bytes
            .first_chunk_mut::<4>()
            .ok_or_else(invalid)?
            .copy_from_slice(b"HMM2");
    }
    let parsed = HierarchicalMarkovScorer::parse(&bytes).map_err(|_| invalid())?;
    if parsed.export_checkpoint().map_err(|_| invalid())? != bytes {
        return Err(invalid());
    }
    Ok(parsed)
}

impl State {
    fn needs_archive(&self, now: u64) -> bool {
        self.model.starts_with(LEGACY_MODEL) || now.saturating_sub(self.saved) > MAX_AGE
    }

    // Check every trust and consistency property before considering expiry.
    fn check(&self, uid: u32, floor: u64, now: u64) -> io::Result<()> {
        if self.uid != uid
            || self.saved < floor
            || self.saved > now
            || self.committed == 0
            || self.windows.iter().all(VecDeque::is_empty)
            || self.windows.iter().map(|w| w.len() as u64).sum::<u64>() > self.committed
            || self.windows.iter().any(|window| {
                window.len() > 256
                    || window
                        .iter()
                        .any(|(score, weight)| !(0.0..=512.0).contains(score) || *weight != 1)
            })
        {
            return Err(invalid());
        }
        let legacy = self.model.starts_with(LEGACY_MODEL);
        let current = model(&self.model, legacy)?;
        if !current.consistent_at(self.committed, &current, self.committed, legacy) {
            return Err(invalid());
        }
        for (anchor, horizon) in self.anchors.iter().zip(HORIZONS) {
            if anchor.born == 0
                || anchor.born > anchor.compared
                || anchor.compared > self.saved
                || self.saved.saturating_sub(anchor.born) >= horizon
                || !(1..=self.committed).contains(&anchor.through)
                || !(-512.0..=512.0).contains(&anchor.previous)
                || u64::from(anchor.streak) > anchor.compared.saturating_sub(anchor.born) / DAY
                || (anchor.streak > 0 && anchor.previous < 0.5)
                || (anchor.born == anchor.compared && anchor.previous != 0.)
                || (anchor.born == anchor.compared
                    && anchor.through == self.committed
                    && anchor.model != self.model)
            {
                return Err(invalid());
            }
            if !model(&anchor.model, legacy)?.consistent_at(
                anchor.through,
                &current,
                self.committed,
                legacy,
            ) {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

/// A bounded, detached snapshot for the I/O worker. Pending observations,
/// process and artifact identities, signing key and paths never enter it.
pub struct Snapshot {
    uid: u32,
    committed: u64,
    model: Vec<u8>,
    windows: [VecDeque<(f32, u8)>; 5],
    recent: VecDeque<(u64, FactorizedEvent)>,
}

impl Snapshot {
    pub fn capture(pipeline: &Pipeline, uid: u32) -> io::Result<Option<Self>> {
        let Some(learner) = pipeline.learners.get(&uid) else {
            return Ok(None);
        };
        if learner.committed == 0 {
            return Ok(None);
        }
        let model = learner.model.export_checkpoint().map_err(|_| invalid())?;
        Ok(Some(Self {
            uid,
            committed: learner.committed,
            model,
            windows: learner.calibrator.windows().clone(),
            recent: learner.recent.clone(),
        }))
    }
}

/// Expired includes verified legacy state retired after a scorer upgrade.
#[derive(Debug, PartialEq, Eq)]
pub enum Restore {
    Missing,
    Restored,
    Expired,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Maintenance {
    Complete {
        drift: bool,
    },
    /// The writer discarded its snapshot. Reset this account before capture.
    Expired,
}

impl Pipeline {
    /// Clear committed state and pending samples after a verified rollover.
    /// Graphs, existing lineage exclusions and unrelated users stay intact.
    pub fn restart_learning(&mut self, uid: u32) {
        if let Some(learner) = self.learners.get_mut(&uid) {
            *learner = Learner::new((self.factory)());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seen {
    EmptySince(u64),
    Signed([u8; 64]),
}

struct Verified {
    state: State,
    meta: fs::Metadata,
}

impl Verified {
    // Ensure the pinned, private, single-link file is still the one read.
    fn check_path(&self, path: &Path) -> io::Result<()> {
        let m = fs::symlink_metadata(path)?;
        if m.dev() != self.meta.dev()
            || m.ino() != self.meta.ino()
            || m.ctime() != self.meta.ctime()
            || m.ctime_nsec() != self.meta.ctime_nsec()
            || m.len() != self.meta.len()
            || m.nlink() != 1
        {
            return Err(invalid());
        }
        Ok(())
    }
}

/// One Store per daemon. A trusted Unix clock and an administrator-controlled
/// freshness floor are needed across restarts. The in-process high-water mark
/// also detects deletions and replay while the daemon is running.
pub struct Store {
    dir: PathBuf,
    owner: u32,
    directory: (u64, u64),
    key: SigningKey,
    floor: u64,
    seen: Mutex<HashMap<u32, Seen>>,
}

impl Store {
    /// The caller checks the ownership and modes of the trust file and seed.
    /// Trust consists of a hex Ed25519 public key and minimum Unix timestamp.
    pub fn open(dir: &Path, seed: &[u8], trust: &str) -> io::Result<Self> {
        let key = signing_key(seed)?;
        let mut fields = trust.split_ascii_whitespace();
        let expected = fields.next().ok_or_else(invalid)?;
        let floor: u64 = fields
            .next()
            .ok_or_else(invalid)?
            .parse()
            .map_err(|_| invalid())?;
        if fields.next().is_some()
            || floor == 0
            || expected != hex::encode(key.verifying_key().to_bytes())
        {
            return Err(invalid());
        }
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir()
            || meta.mode() & 0o077 != 0
            || !dir.is_absolute()
            || meta.uid() != nix::unistd::geteuid().as_raw()
        {
            return Err(invalid());
        }
        Ok(Self {
            dir: dir.into(),
            owner: meta.uid(),
            directory: (meta.dev(), meta.ino()),
            key,
            floor,
            seen: Mutex::default(),
        })
    }

    fn path(&self, uid: u32) -> PathBuf {
        self.dir.join(format!("learning-{uid}.signed"))
    }

    fn private_dir(&self) -> io::Result<File> {
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(&self.dir)?;
        let meta = dir.metadata()?;
        if self.directory != (meta.dev(), meta.ino())
            || meta.uid() != self.owner
            || meta.mode() & 0o077 != 0
        {
            return Err(invalid());
        }
        Ok(dir)
    }

    fn read(
        &self,
        uid: u32,
        now: u64,
        seen: &mut HashMap<u32, Seen>,
    ) -> io::Result<Option<Verified>> {
        if !(1000..=59999).contains(&uid)
            || now < self.floor
            || (seen.len() >= MAX_USERS && !seen.contains_key(&uid))
        {
            return Err(invalid());
        }
        self.private_dir()?;
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.path(uid))
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Once an account has a checkpoint, deletion is suspicious.
                match seen.entry(uid).or_insert(Seen::EmptySince(now)) {
                    Seen::EmptySince(since) if now >= *since => return Ok(None),
                    _ => return Err(invalid()),
                }
            }
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(invalid()),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.uid() != self.owner
            || meta.mode() & 0o077 != 0
            || meta.len() > MAX_BYTES
        {
            return Err(invalid());
        }
        let mut data = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut data)?;
        if data.len() as u64 != meta.len() {
            return Err(invalid());
        }
        let (sig, signed) = data.split_first_chunk::<64>().ok_or_else(invalid)?;
        self.key
            .verifying_key()
            .verify_strict(signed, &Signature::from_bytes(sig))
            .map_err(|_| invalid())?;
        let state: State = serde_json::from_slice(signed.strip_prefix(DOMAIN).ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        state.check(uid, self.floor, now)?;
        let verified = Verified { state, meta };
        verified.check_path(&self.path(uid))?;
        // A replacement with identical time and commit count is still a
        // substitution. Bind the entire signed payload while running.
        let stamp = Seen::Signed(*sig);
        if seen.get(&uid).is_some_and(|&old| stamp != old) {
            return Err(invalid());
        }
        seen.insert(uid, stamp);
        Ok(Some(verified))
    }

    fn archive(
        &self,
        verified: &Verified,
        now: u64,
        seen: &mut HashMap<u32, Seen>,
    ) -> io::Result<()> {
        let uid = verified.state.uid;
        let dir = self.private_dir()?;
        let name = format!("learning-{uid}.signed");
        for slot in 0..ARCHIVE_SLOTS {
            let archive = format!("learning-{uid}.expired-{slot}.signed");
            verified.check_path(&self.path(uid))?;
            // One atomic move within the pinned directory. Never unlink,
            // follow or overwrite an existing slot, even on a racing create.
            match renameat2(
                &dir,
                name.as_str(),
                &dir,
                archive.as_str(),
                RenameFlags::RENAME_NOREPLACE,
            ) {
                Ok(()) => {
                    dir.sync_all()?;
                    let m = fs::symlink_metadata(self.dir.join(archive))?;
                    if (m.dev(), m.ino()) != (verified.meta.dev(), verified.meta.ino()) {
                        return Err(invalid());
                    }
                    seen.insert(uid, Seen::EmptySince(now));
                    return Ok(());
                }
                Err(nix::errno::Errno::EEXIST) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "learning archive full",
        ))
    }

    /// Startup only. Never replace a live account or import process/lineage
    /// state from a previous boot. Missing files return Ok(false).
    pub fn restore(&self, pipeline: &mut Pipeline, uid: u32, now: u64) -> io::Result<bool> {
        Ok(self.load(pipeline, uid, now, false)? == Restore::Restored)
    }

    /// Service startup. Archive only independently verified old or incompatible history.
    pub fn restore_or_archive(
        &self,
        pipeline: &mut Pipeline,
        uid: u32,
        now: u64,
    ) -> io::Result<Restore> {
        self.load(pipeline, uid, now, true)
    }

    fn load(
        &self,
        pipeline: &mut Pipeline,
        uid: u32,
        now: u64,
        recover: bool,
    ) -> io::Result<Restore> {
        if pipeline.learners.len() >= MAX_USERS || pipeline.learners.contains_key(&uid) {
            return Err(invalid());
        }
        let mut seen = self.seen.lock().map_err(|_| invalid())?;
        let Some(verified) = self.read(uid, now, &mut seen)? else {
            return Ok(Restore::Missing);
        };
        if verified.state.needs_archive(now) {
            if !recover {
                return Err(invalid());
            }
            self.archive(&verified, now, &mut seen)?;
            return Ok(Restore::Expired);
        }
        let state = verified.state;
        let mut learner = Learner::new(Box::new(model(&state.model, false)?));
        learner.committed = state.committed;
        learner.calibrator.restore(state.windows);
        pipeline.learners.insert(uid, learner);
        Ok(Restore::Restored)
    }

    /// Persist only after fresh clean commitments. An idle account cannot keep
    /// old state alive by re-signing it. A true return means sustained drift.
    pub fn save(&self, pipeline: &Pipeline, uid: u32, now: u64) -> io::Result<bool> {
        match Snapshot::capture(pipeline, uid)? {
            Some(state) => self.persist(state, now),
            None => Ok(false),
        }
    }

    /// Verify the prior file, evaluate drift and synchronize the replacement.
    /// Suitable for a single background writer. Use the snapshot capture time.
    pub fn persist(&self, snapshot: Snapshot, now: u64) -> io::Result<bool> {
        match self.write(snapshot, now, false)? {
            Maintenance::Complete { drift } => Ok(drift),
            Maintenance::Expired => Err(invalid()),
        }
    }

    /// Service worker. Never re-sign expired in-memory history, even when
    /// clean observations matured during a long period of inactivity.
    pub fn maintain(&self, snapshot: Snapshot, now: u64) -> io::Result<Maintenance> {
        self.write(snapshot, now, true)
    }

    fn write(&self, snapshot: Snapshot, now: u64, recover: bool) -> io::Result<Maintenance> {
        let Snapshot {
            uid,
            committed,
            model: bytes,
            windows,
            recent,
        } = snapshot;
        let mut learner = Learner::new(Box::new(
            HierarchicalMarkovScorer::parse(&bytes).map_err(|_| invalid())?,
        ));
        learner.committed = committed;
        learner.recent = recent;
        let mut seen = self.seen.lock().map_err(|_| invalid())?;
        let previous = self.read(uid, now, &mut seen)?;
        let encoded = hex::encode(bytes);
        let mut anchors = if let Some(verified) = &previous {
            let old = &verified.state;
            if old.needs_archive(now) {
                if !recover {
                    return Err(invalid());
                }
                self.archive(verified, now, &mut seen)?;
                return Ok(Maintenance::Expired);
            }
            if old.committed > learner.committed {
                return Err(invalid());
            }
            if old.committed == learner.committed {
                return Ok(Maintenance::Complete { drift: false });
            }
            old.anchors.clone()
        } else {
            HORIZONS.map(|_| Anchor::freeze(now, &encoded, learner.committed))
        };
        let mut warning = false;
        for (anchor, horizon) in anchors.iter_mut().zip(HORIZONS) {
            warning |= anchor.evaluate(&learner, now)?;
            if now.saturating_sub(anchor.born) >= horizon {
                *anchor = Anchor::freeze(now, &encoded, learner.committed);
            }
        }
        let state = State {
            uid,
            saved: now,
            committed: learner.committed,
            model: encoded,
            windows,
            anchors,
        };
        state.check(uid, self.floor, now)?;
        let mut signed = DOMAIN.to_vec();
        serde_json::to_writer(&mut signed, &state).map_err(|_| invalid())?;
        if signed.len() as u64 > MAX_BYTES - 64 {
            return Err(invalid());
        }
        let dir = self.private_dir()?;
        let mut file = tempfile::NamedTempFile::new_in(&self.dir)?;
        let signature = self.key.sign(&signed).to_bytes();
        file.write_all(&signature)?;
        file.write_all(&signed)?;
        file.as_file().sync_all()?;
        self.private_dir()?;
        if let Some(verified) = previous {
            verified.check_path(&self.path(uid))?;
            file.persist(self.path(uid)).map_err(|e| e.error)?;
        } else {
            file.persist_noclobber(self.path(uid))
                .map_err(|e| e.error)?;
        }
        seen.insert(uid, Seen::Signed(signature));
        dir.sync_all()?;
        Ok(Maintenance::Complete { drift: warning })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests;
