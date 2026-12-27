// SPDX-License-Identifier: GPL-2.0-only
//! The v3 endpoint has its own per-account queue. Clients which only know
//! earlier versions still get their original contiguous timeline.
use super::*;

const LIMIT: usize = 256;

fn review(rule: &str) -> bool {
    matches!(rule, "gate.review" | "wall.review" | "wall.gate_review")
}

pub(super) fn separate(rule: &str) -> bool {
    rule.starts_with("gate.")
        || rule.starts_with("wall.")
        || matches!(rule, "coverage.gate" | "coverage.wall")
}

fn is_verified_python_launcher(exe_path: &str) -> bool {
    exe_path == "/usr/bin/python3"
        || exe_path.strip_prefix("/usr/bin/python3.").is_some_and(|v| {
            !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        })
}

fn is_anchored_hearthav_entrypoint(script: &str) -> bool {
    if matches!(
        script,
        "/usr/lib/hearthav/hearthav"
            | "/usr/lib/hearthav/monitor.py"
            | "/usr/lib/hearthav/desktop.py"
    ) {
        return true;
    }
    let Some(rest) = script.strip_prefix("/home/") else {
        return false;
    };
    let Some((user, tail)) = rest.split_once('/') else {
        return false;
    };
    if user.is_empty()
        || user == "."
        || user == ".."
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return false;
    }
    matches!(
        tail,
        ".local/share/hearthav-desktop/hearthav"
            | ".local/share/hearthav-desktop/monitor.py"
            | ".local/share/hearthav-desktop/desktop.py"
    )
}

/// Pure peer-executable + argv verification for `alerts`, `alerts-v2`, and
/// `alerts-v3` Unix SEQPACKET peers (QS-1A-Rust). Rejects arbitrary same-UID
/// shells, `socat`, `/tmp/*`, `~/Downloads/*`, `memfd:*`, and inline Python
/// `-c`/`-m` invocations.
pub(super) fn is_verified_alerts_exe(exe_path: &str, cmdline: &[u8], uid: u32) -> bool {
    if uid == 0 {
        return true;
    }
    if exe_path.is_empty()
        || exe_path.contains('\0')
        || exe_path.contains("..")
        || exe_path.ends_with(" (deleted)")
        || exe_path.starts_with("/memfd:")
        || exe_path.starts_with("memfd:")
    {
        return false;
    }
    if exe_path == "/usr/bin/hearth-ctl" {
        return true;
    }
    if let Some(name) = exe_path.strip_prefix("/usr/lib/hearthav-core/") {
        return !name.is_empty() && !name.contains('/') && !name.starts_with('.');
    }
    if !is_verified_python_launcher(exe_path) {
        return false;
    }
    let mut args = cmdline.split(|&b| b == 0).filter(|s| !s.is_empty());
    if args.next().is_none() {
        return false;
    }
    for raw in args {
        let Ok(arg) = std::str::from_utf8(raw) else {
            return false;
        };
        if let Some(flags) = arg.strip_prefix('-') {
            if flags.is_empty() || flags.starts_with('-') {
                return false;
            }
            if !flags.bytes().all(|b| {
                matches!(
                    b,
                    b'B' | b'E' | b'I' | b'O' | b'P' | b'R' | b'S' | b'b' | b'd' | b'q' | b's'
                        | b'u' | b'v'
                )
            }) {
                return false;
            }
            continue;
        }
        return is_anchored_hearthav_entrypoint(arg);
    }
    false
}

/// Live `SO_PEERCRED` peer verifier for desktop alert sockets (`alerts`,
/// `alerts-v2`, `alerts-v3`). Confirms canonical `/proc/<pid>/exe` inode
/// ownership and anchored HearthAV entrypoint argv.
pub(super) fn is_verified_alerts_peer(pid: u32, uid: u32) -> bool {
    use std::os::unix::fs::OpenOptionsExt;
    if uid == 0 {
        return true;
    }
    if pid <= 1 {
        return false;
    }
    let Ok(exe_link) = fs::read_link(format!("/proc/{pid}/exe")) else {
        return false;
    };
    let Some(exe_str) = exe_link.to_str() else {
        return false;
    };
    let mut cmdline = Vec::new();
    if let Ok(file) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(format!("/proc/{pid}/cmdline"))
    {
        if file.take(4096).read_to_end(&mut cmdline).is_err() {
            return false;
        }
    } else {
        return false;
    }
    if !is_verified_alerts_exe(exe_str, &cmdline, uid) {
        return false;
    }
    let Ok(proc_exe) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(format!("/proc/{pid}/exe"))
    else {
        return false;
    };
    let (Ok(proc_st), Ok(host_st)) = (proc_exe.metadata(), fs::metadata(exe_str)) else {
        return false;
    };
    host_st.uid() == 0
        && (host_st.mode() & 0o022) == 0
        && host_st.is_file()
        && proc_st.dev() == host_st.dev()
        && proc_st.ino() == host_st.ino()
}

type Row = (u64, String, u32, u64);

#[derive(Default)]
pub(super) struct Notices {
    serial: u64,
    acknowledged: u64,
    delivered: u64,
    missed: u64,
    rows: VecDeque<Row>,
}

impl Notices {
    pub(super) fn push(&mut self, rule: &str, pid: u32, ts: u64) {
        if self.rows.len() >= LIMIT {
            // An old reader may still need a previously delivered notice.
            // Retain acknowledged rows until their capacity is needed.
            if self.rows.front().is_some_and(|r| r.0 <= self.acknowledged) {
                self.rows.pop_front();
            } else {
                self.missed = self.missed.saturating_add(1);
                if let Some(index) = self.rows.iter().position(|r| review(&r.1)) {
                    self.rows.remove(index);
                } else if review(rule) {
                    return;
                } else {
                    self.rows.pop_front();
                }
            }
        }
        self.serial = self.serial.saturating_add(1);
        self.rows.push_back((self.serial, rule.to_owned(), pid, ts));
    }

    // Read-only status queries use (0, 0). The monitor acknowledges the last
    // processed serial on its next poll. Neither a pending send nor a stale
    // generation can mark an unseen row as read.
    fn cursor(&mut self, generation: u64, body: &[u8]) -> Option<u64> {
        let (first, last) = body.split_at_checked(8)?;
        let epoch = u64::from_le_bytes(first.try_into().ok()?);
        let seen = u64::from_le_bytes(last.try_into().ok()?);
        if epoch != generation {
            return Some(0);
        }
        if seen > self.delivered {
            return None;
        }
        self.acknowledged = self.acknowledged.max(seen);
        Some(seen)
    }

    fn summary(&self, cursor: u64) -> Value {
        let rows = self
            .rows
            .iter()
            .filter(|r| r.0 > cursor)
            .collect::<Vec<_>>();
        json!({"missed":self.missed, "rows":rows})
    }

    pub(super) fn serve(
        &mut self,
        peer: OwnedFd,
        generation: u64,
        mut status: Value,
        wall: Value,
        gate: Value,
    ) -> Result<bool> {
        let Ok((packet, _)) = ipc::receive(&peer, false) else {
            return Ok(false);
        };
        let Some(cursor) = self.cursor(generation, &packet) else {
            return Ok(false);
        };
        status
            .as_array_mut()
            .ok_or("invalid defense status")?
            .push(json!({"wall":wall, "gate":gate, "notices":self.summary(cursor)}));
        let bytes = serde_json::to_vec(&status)?;
        let sent = bytes.len() <= 32768 && ipc::send(&peer, &bytes, None).is_ok();
        if sent {
            self.delivered = self.serial;
        }
        Ok(sent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(epoch: u64, through: u64) -> Vec<u8> {
        [epoch.to_le_bytes(), through.to_le_bytes()].concat()
    }

    #[test]
    fn never_mark_future_or_unsent_rows_seen() {
        let mut notices = Notices::default();
        notices.push("gate.denied", 1, 2);
        for body in [vec![], query(1, 1), vec![0; 17]] {
            assert_eq!(notices.cursor(1, &body), None);
        }
        notices.delivered = 1;
        assert_eq!(notices.cursor(1, &query(0, 1)), Some(0));
        assert_eq!(notices.acknowledged, 0);
        assert_eq!(notices.cursor(1, &query(1, 1)), Some(1));
        assert_eq!(notices.acknowledged, 1);
        assert_eq!(notices.cursor(1, &query(1, 0)), Some(0));
        assert_eq!(notices.acknowledged, 1);
        assert_eq!(notices.rows.len(), 1);
    }

    #[test]
    fn reviews_cannot_displace_unread_blocks() {
        let mut notices = Notices::default();
        for _ in 0..LIMIT {
            notices.push("wall.blocked", 1, 2);
        }
        notices.push("gate.review", 1, 2);
        assert_eq!(notices.missed, 1);
        assert!(notices.rows.iter().all(|r| r.1 == "wall.blocked"));
        notices.delivered = LIMIT as u64;
        notices.cursor(1, &query(1, 1));
        notices.push("wall.review", 2, 3);
        assert_eq!(notices.missed, 1);
        notices.push("gate.denied", 3, 4);
        assert_eq!(notices.missed, 2);
        assert_eq!(notices.rows.len(), LIMIT);
        assert_eq!(notices.rows.front().map(|r| r.0), Some(2));
        assert_eq!(notices.rows.back().map(|r| &*r.1), Some("gate.denied"));
        assert_eq!(
            notices.summary(LIMIT as u64),
            json!({"missed":2, "rows":[[258,"gate.denied",3,4]]})
        );
    }

    #[test]
    fn a_correlated_review_cannot_replace_unread_denials() {
        let mut notices = Notices::default();
        for _ in 0..LIMIT {
            notices.push("gate.denied", 1, 2);
        }
        notices.push("wall.gate_review", 1, 3);
        assert_eq!(notices.missed, 1);
        assert!(notices.rows.iter().all(|r| r.1 == "gate.denied"));
    }

    #[test]
    fn a_full_private_queue_stays_within_the_packet_budget() -> Result<()> {
        let mut notices = Notices {
            serial: u64::MAX - 300,
            ..Default::default()
        };
        for _ in 0..LIMIT {
            notices.push("wall.throttled", i32::MAX as u32, u64::MAX);
        }
        let packet = serde_json::to_vec(&notices.summary(0))?;
        assert!(packet.len() < 24576);
        assert!(separate("coverage.gate") && separate("wall.throttled"));
        assert!(!separate("fw.uncategorized") && !separate("coverage.ledger"));
        Ok(())
    }

    #[test]
    fn alerts_peer_verification_allows_only_verified_hearthav_clients() {
        assert!(is_verified_alerts_exe("/bin/sh", b"sh\0", 0));
        assert!(is_verified_alerts_exe(
            "/usr/bin/hearth-ctl",
            b"hearth-ctl\0status\0",
            1000
        ));
        assert!(is_verified_alerts_exe(
            "/usr/lib/hearthav-core/hearth-desk",
            b"hearth-desk\0",
            1000
        ));
        assert!(is_verified_alerts_exe(
            "/usr/bin/python3",
            b"/usr/bin/python3\0/usr/lib/hearthav/hearthav\0monitor\0",
            1000
        ));
        assert!(is_verified_alerts_exe(
            "/usr/bin/python3.12",
            b"python3\0-I\0-u\0/usr/lib/hearthav/monitor.py\0",
            1000
        ));
        assert!(is_verified_alerts_exe(
            "/usr/bin/python3.13",
            b"python3\0/usr/lib/hearthav/desktop.py\0",
            1000
        ));
        assert!(is_verified_alerts_exe(
            "/usr/bin/python3.12",
            b"python3\0/home/alice/.local/share/hearthav-desktop/hearthav\0",
            1000
        ));
        for (exe, cmd) in [
            ("/bin/sh", b"/bin/sh\0-c\0id\0".as_slice()),
            ("/bin/bash", b"/bin/bash\0".as_slice()),
            (
                "/usr/bin/socat",
                b"socat\0-\0UNIX-CONNECT:/run/hearthd/uid-1000/alerts-v3\0",
            ),
            ("/tmp/fake-monitor", b"/tmp/fake-monitor\0"),
            ("/home/alice/Downloads/probe", b"probe\0"),
            (
                "/memfd:stage (deleted)",
                b"python3\0/usr/lib/hearthav/monitor.py\0",
            ),
            ("memfd:evil", b"python3\0/usr/lib/hearthav/monitor.py\0"),
            (
                "/usr/bin/python3 (deleted)",
                b"python3\0/usr/lib/hearthav/monitor.py\0",
            ),
            ("/usr/bin/python3", b"python3\0-c\0import socket\0"),
            ("/usr/bin/python3.12", b"python3\0-Ic\0import socket\0"),
            ("/usr/bin/python3.12", b"python3\0-m\0http.server\0"),
            ("/usr/bin/python3", b"python3\0/tmp/evil.py\0"),
            (
                "/usr/bin/python3",
                b"python3\0/home/alice/Downloads/monitor.py\0",
            ),
            ("/usr/bin/python3", b"python3\0/home/../etc/passwd\0"),
            (
                "/usr/bin/python3",
                b"python3\0--\0/usr/lib/hearthav/monitor.py\0",
            ),
            ("/usr/bin/python3", b"python3\0"),
            ("/usr/lib/hearthav-core/sub/evil", b"evil\0"),
        ] {
            assert!(!is_verified_alerts_exe(exe, cmd, 1000), "must reject {exe}");
        }
    }
}
