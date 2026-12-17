// SPDX-License-Identifier: GPL-2.0-only
//! Explicitly enabled, metadata-only journal advisories. The system journal
//! reader is a dedicated socket-activated service. No messages or historical replay.
//! Correlation requires an enrolled kernel login UID or user manager.
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use nix::sys::socket::{self, AddressFamily, SockFlag, SockType, UnixAddr};
use serde::Deserialize;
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

#[derive(Default, Deserialize)]
#[serde(default)]
struct Entry<'a> {
    #[serde(rename = "_TRANSPORT")]
    transport: &'a str,
    #[serde(rename = "_UID")]
    uid: &'a str,
    #[serde(rename = "_AUDIT_LOGINUID")]
    login: &'a str,
    #[serde(rename = "_AUDIT_TYPE")]
    audit_type: &'a str,
    #[serde(rename = "AUDIT_FIELD_RES")]
    result: &'a str,
    #[serde(rename = "AUDIT_FIELD_COMM")]
    actor: &'a str,
    #[serde(rename = "PRIORITY")]
    priority: &'a str,
    #[serde(rename = "MESSAGE_ID")]
    message_id: &'a str,
    #[serde(rename = "_COMM")]
    comm: &'a str,
    #[serde(rename = "_SYSTEMD_UNIT")]
    manager: &'a str,
    #[serde(rename = "_SYSTEMD_USER_UNIT")]
    scope: &'a str,
    #[serde(rename = "USER_UNIT")]
    unit: &'a str,
}

#[derive(Default)]
struct Stream {
    enrolled: BTreeSet<u32>,
    last: HashMap<Notice, Instant>,
    pending: Vec<u8>,
    overflow: bool,
}

impl Stream {
    fn new(uids: &[u32]) -> io::Result<Self> {
        if uids.is_empty()
            || uids.len() > crate::MAX_USERS
            || !uids.iter().all(|uid| (1000..=59999).contains(uid))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            enrolled: uids.iter().copied().collect(),
            ..Self::default()
        })
    }

    fn emit(&mut self, notice: Notice, now: Instant, out: &mut Vec<Notice>) {
        if self.enrolled.contains(&notice.0)
            && self
                .last
                .get(&notice)
                .is_none_or(|t| now.saturating_duration_since(*t) >= Duration::from_secs(60))
        {
            self.last.insert(notice, now);
            out.push(notice);
        }
    }

    fn classify(&mut self, row: Entry<'_>, now: Instant, out: &mut Vec<Notice>) {
        match row.transport {
            "audit" if row.uid == "0" => {
                let Ok(uid) = row.login.parse() else { return };
                let id = match (row.audit_type, row.result, row.actor) {
                    ("1100", "failed", _) => "journal.auth_failed", // USER_AUTH
                    ("1105", "success", "sshd" | "sshd-session") => "journal.ssh_session",
                    ("1105", "success", "sudo" | "pkexec") => "journal.privileged_session",
                    _ => return,
                };
                self.emit((uid, id), now, out);
            }
            "journal"
                if row.message_id == UNIT_STARTED
                    && row.comm == "systemd"
                    && row.scope == "init.scope"
                    && row.unit.ends_with(".timer") =>
            {
                let Ok(uid) = row.uid.parse() else { return };
                if row.manager == format!("user@{uid}.service") {
                    self.emit((uid, "journal.timer_started"), now, out);
                }
            }
            "kernel" if matches!(row.priority, "0" | "1" | "2") => {
                for uid in self.enrolled.clone() {
                    self.emit((uid, "journal.kernel_critical"), now, out);
                }
            }
            _ => (),
        }
    }

    fn push(&mut self, bytes: &[u8], now: Instant, out: &mut Vec<Notice>) {
        for &b in bytes {
            if b == b'\n' {
                let line = std::mem::take(&mut self.pending);
                if !self.overflow {
                    if let Ok(row) = serde_json::from_slice(&line) {
                        self.classify(row, now, out);
                    }
                }
                self.overflow = false;
            } else if self.pending.len() < 4096 {
                self.pending.push(b);
            } else {
                self.overflow = true;
            }
        }
    }
}

/// Deterministic synthetic validation. This cannot inject live notices into
/// the daemon and never opens an OS reader or accepts a command or file path.
#[cfg(feature = "synthetic-validation")]
pub fn replay_metadata(uids: &[u32], bytes: &[u8]) -> io::Result<Vec<Notice>> {
    if bytes.len() > 16 * 1024 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut stream = Stream::new(uids)?;
    let mut out = Vec::new();
    stream.push(bytes, Instant::now(), &mut out);
    Ok(out)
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

    /// Bound work per tick even when the journal is continuously busy.
    pub fn poll(&mut self) -> io::Result<Vec<Notice>> {
        self.stream.poll(&mut self.reader)
    }
}

impl Stream {
    fn poll(&mut self, reader: &mut impl Read) -> io::Result<Vec<Notice>> {
        let mut out = Vec::new();
        let now = Instant::now();
        let mut buf = [0u8; 4096];
        for _ in 0..4 {
            match reader.read(&mut buf) {
                Ok(0) if !out.is_empty() => break,
                Ok(0) => return Err(io::ErrorKind::BrokenPipe.into()),
                Ok(n) => {
                    if let Some(data) = buf.get(..n) {
                        self.push(data, now, &mut out);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests;
