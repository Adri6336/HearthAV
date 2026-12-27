// SPDX-License-Identifier: GPL-2.0-only
//! Explicitly enabled, metadata-only journal advisories. The system journal
//! reader is a dedicated socket-activated service. No messages or historical replay.
//! Personal alerts require an enrolled kernel login UID or user manager.
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use nix::sys::socket::{self, AddressFamily, SockFlag, SockType, UnixAddr};
use serde::{
    de::{IgnoredAny, MapAccess, Visitor},
    Deserialize, Deserializer,
};
use std::{
    collections::{BTreeSet, HashMap},
    fs,
    io::{self, Read},
    net::Shutdown,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    time::{Duration, Instant},
};

const UNIT_STARTED: &str = "39f53479d3a045ac8e11786248231fbf";
#[cfg(test)]
const FIELDS: &str = "--output-fields=_TRANSPORT,_UID,_AUDIT_LOGINUID,_AUDIT_TYPE,AUDIT_FIELD_RES,AUDIT_FIELD_COMM,PRIORITY,MESSAGE_ID,_COMM,_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT,USER_UNIT";
type Notice = (u32, &'static str);

/// Host-wide notice, never attributed to a user. Zero is outside enrollment.
pub const SSH_UNATTRIBUTED: &str = "journal.ssh_unattributed";
const LINE_LIMIT: usize = 4096;

// journalctl emits ordinary strings, nulls, byte arrays and arrays of
// repeated values. Never pick a value from ambiguous metadata. A field
// outside the selected predicate cannot invalidate a useful record.
#[derive(Default)]
enum Field {
    #[default]
    Missing,
    Text(String),
    Unsupported,
}

impl Field {
    fn text(&self) -> Result<&str, ()> {
        match self {
            Self::Text(s) if !s.is_empty() && !s.contains('\0') => Ok(s),
            _ => Err(()),
        }
    }

    fn uid(&self) -> Result<u32, ()> {
        let text = self.text()?;
        let uid = text.parse::<u32>().map_err(|_| ())?;
        (uid.to_string() == text).then_some(uid).ok_or(())
    }
}

#[derive(Default)]
struct Entry {
    transport: Field,
    uid: Field,
    login: Field,
    audit_type: Field,
    result: Field,
    actor: Field,
    priority: Field,
    message_id: Field,
    comm: Field,
    manager: Field,
    scope: Field,
    unit: Field,
}

impl<'de> Deserialize<'de> for Entry {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = Entry;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a journal metadata object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Entry, A::Error> {
                let mut entry = Entry::default();
                while let Some(name) = map.next_key::<String>()? {
                    let field = match name.as_str() {
                        "_TRANSPORT" => &mut entry.transport,
                        "_UID" => &mut entry.uid,
                        "_AUDIT_LOGINUID" => &mut entry.login,
                        "_AUDIT_TYPE" => &mut entry.audit_type,
                        "AUDIT_FIELD_RES" => &mut entry.result,
                        "AUDIT_FIELD_COMM" => &mut entry.actor,
                        "PRIORITY" => &mut entry.priority,
                        "MESSAGE_ID" => &mut entry.message_id,
                        "_COMM" => &mut entry.comm,
                        "_SYSTEMD_UNIT" => &mut entry.manager,
                        "_SYSTEMD_USER_UNIT" => &mut entry.scope,
                        "USER_UNIT" => &mut entry.unit,
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                            continue;
                        }
                    };
                    *field = match map.next_value::<serde_json::Value>()? {
                        serde_json::Value::String(s) if matches!(field, Field::Missing) => {
                            Field::Text(s)
                        }
                        _ => Field::Unsupported,
                    };
                }
                Ok(entry)
            }
        }
        d.deserialize_map(Fields)
    }
}

#[derive(Default)]
struct Stream {
    enrolled: BTreeSet<u32>,
    last: HashMap<Notice, Instant>,
    pending: Vec<u8>,
    overflow: bool,
    lost: u64,
    disconnected: bool,
}

impl Stream {
    fn new(uids: &[u32]) -> io::Result<Self> {
        if uids.is_empty()
            || uids.len() > crate::MAX_USERS
            || !uids.iter().all(|uid| hearth_abi::is_user_uid(*uid))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            enrolled: uids.iter().copied().collect(),
            ..Self::default()
        })
    }

    fn emit(&mut self, notice: Notice, now: Instant, out: &mut Vec<Notice>) {
        if (self.enrolled.contains(&notice.0) || notice == (0, SSH_UNATTRIBUTED))
            && self
                .last
                .get(&notice)
                .is_none_or(|t| now.saturating_duration_since(*t) >= Duration::from_secs(60))
        {
            self.last.insert(notice, now);
            out.push(notice);
        }
    }

    fn classify(&mut self, row: Entry, now: Instant, out: &mut Vec<Notice>) -> Result<(), ()> {
        let Ok(transport) = row.transport.text() else {
            return Ok(());
        };
        match transport {
            "audit" if row.uid.uid().ok() == Some(0) => {
                let Ok(audit_type) = row.audit_type.text() else {
                    return Ok(());
                };
                let id = match audit_type {
                    "1100" if row.result.text().ok() == Some("failed") => "journal.auth_failed",
                    "1105" if row.result.text().ok() == Some("success") => {
                        match row.actor.text().ok() {
                            Some("sshd" | "sshd-session") => "journal.ssh_session",
                            Some("sudo" | "pkexec") => "journal.privileged_session",
                            _ => return Ok(()),
                        }
                    }
                    _ => return Ok(()),
                };
                let Ok(uid) = row.login.uid() else {
                    return Ok(());
                };
                if uid == u32::MAX && id == "journal.auth_failed" {
                    if matches!(row.actor.text().ok(), Some("sshd" | "sshd-session")) {
                        self.emit((0, SSH_UNATTRIBUTED), now, out);
                    }
                } else {
                    self.emit((uid, id), now, out);
                }
            }
            "journal"
                if row.message_id.text().ok() == Some(UNIT_STARTED)
                    && row.comm.text().ok() == Some("systemd")
                    && row.scope.text().ok() == Some("init.scope")
                    && row.unit.text().ok().is_some_and(|u| u.ends_with(".timer")) =>
            {
                let Ok(uid) = row.uid.uid() else {
                    return Ok(());
                };
                let expected = format!("user@{uid}.service");
                if row.manager.text().ok() == Some(expected.as_str()) {
                    self.emit((uid, "journal.timer_started"), now, out);
                }
            }
            "kernel" if matches!(row.priority.text().ok(), Some("0" | "1" | "2")) => {
                for uid in self.enrolled.clone() {
                    self.emit((uid, "journal.kernel_critical"), now, out);
                }
            }
            _ => (),
        }
        Ok(())
    }

    fn push(&mut self, bytes: &[u8], now: Instant, out: &mut Vec<Notice>) {
        for &b in bytes {
            if b == b'\n' {
                if !self.overflow
                    && serde_json::from_slice(&self.pending)
                        .map_err(|_| ())
                        .and_then(|row| self.classify(row, now, out))
                        .is_err()
                {
                    self.lost = self.lost.saturating_add(1);
                }
                self.pending.clear();
                self.overflow = false;
            } else if !self.overflow {
                if self.pending.len() < LINE_LIMIT {
                    self.pending.push(b);
                } else {
                    self.lost = self.lost.saturating_add(1);
                    self.pending.clear();
                    self.overflow = true;
                }
            }
        }
    }

    fn finish(&mut self) {
        if !self.pending.is_empty() {
            self.lost = self.lost.saturating_add(1);
            self.pending.clear();
        }
        self.disconnected = true;
    }
}

/// Deterministic synthetic validation. This cannot inject live notices into
/// the daemon and never opens an OS reader or accepts a command or file path.
#[cfg(feature = "synthetic-validation")]
pub fn replay_metadata(uids: &[u32], bytes: &[u8]) -> io::Result<Vec<Notice>> {
    replay_with_loss(uids, bytes).map(|(out, _)| out)
}

/// Replay a complete synthetic batch and count unclassifiable records.
#[cfg(feature = "synthetic-validation")]
pub fn replay_with_loss(uids: &[u32], bytes: &[u8]) -> io::Result<(Vec<Notice>, u64)> {
    if bytes.len() > 16 * 1024 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut stream = Stream::new(uids)?;
    let mut out = Vec::new();
    stream.push(bytes, Instant::now(), &mut out);
    stream.finish();
    Ok((out, stream.lost))
}

pub struct Journal {
    reader: UnixStream,
    stream: Stream,
}

impl Journal {
    /// Caller must check administrative opt-in. Never spawn a child with the
    /// daemon's UID, group memberships, environment, capabilities or open FDs.
    pub fn start(uids: &[u32]) -> io::Result<Self> {
        let stream = Stream::new(uids)?;
        let path = "/run/hearth-journal.sock";
        let root = fs::symlink_metadata("/run")?;
        let node = fs::symlink_metadata(path)?;
        if !root.is_dir()
            || root.uid() != 0
            || root.mode() & 0o022 != 0
            || !node.file_type().is_socket()
            || node.uid() != 0
            || node.nlink() != 1
            || node.gid() != nix::unistd::getegid().as_raw()
            || node.mode() & 0o777 != 0o660
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let fd = socket::socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
            None,
        )?;
        socket::connect(fd.as_raw_fd(), &UnixAddr::new(path)?)?;
        let peer = socket::getsockopt(&fd, socket::sockopt::PeerCredentials)?;
        let current = fs::symlink_metadata(path)?;
        // SO_PEERCRED on the client side authenticates the process that
        // called listen(2), the system manager, before the reader is started.
        if peer.uid() != 0
            || peer.pid() != 1
            || (node.dev(), node.ino()) != (current.dev(), current.ino())
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let reader = UnixStream::from(fd);
        reader.shutdown(Shutdown::Write)?;
        Ok(Self { reader, stream })
    }

    /// Drain aggregate losses, including a truncated row on reader failure.
    pub fn take_lost(&mut self) -> u64 {
        std::mem::take(&mut self.stream.lost)
    }

    /// Bound work per tick even when the journal is continuously busy.
    /// Only SSH_UNATTRIBUTED carries the host sentinel UID zero.
    pub fn poll(&mut self) -> io::Result<Vec<Notice>> {
        self.stream.poll(&mut self.reader)
    }
}

impl Stream {
    fn poll(&mut self, reader: &mut impl Read) -> io::Result<Vec<Notice>> {
        let mut out = Vec::new();
        let now = Instant::now();
        if self.disconnected {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let mut buf = [0u8; LINE_LIMIT];
        for _ in 0..4 {
            match reader.read(&mut buf) {
                Ok(0) => {
                    self.finish();
                    if out.is_empty() {
                        return Err(io::ErrorKind::BrokenPipe.into());
                    }
                    break;
                }
                Ok(n) => {
                    if let Some(data) = buf.get(..n) {
                        self.push(data, now, &mut out);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.finish();
                    if out.is_empty() {
                        return Err(e);
                    }
                    break;
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests;
