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
    matches!(
        script,
        "/usr/lib/hearthav/hearthav"
            | "/usr/lib/hearthav/monitor.py"
            | "/usr/lib/hearthav/desktop.py"
    )
}

fn parse_strict_cmdline(cmdline: &[u8]) -> Option<Vec<&[u8]>> {
    if cmdline.is_empty() || cmdline.first() == Some(&0) {
        return None;
    }
    let trimmed = cmdline.strip_suffix(b"\0").unwrap_or(cmdline);
    if trimmed.is_empty() {
        return None;
    }
    let mut tokens = Vec::new();
    for raw in trimmed.split(|&b| b == 0) {
        if raw.is_empty() {
            return None;
        }
        tokens.push(raw);
    }
    Some(tokens)
}

fn extract_python_entrypoint(cmdline: &[u8]) -> Option<&str> {
    let tokens = parse_strict_cmdline(cmdline)?;
    let args = tokens.get(1..)?;
    let mut isolated = false;
    for &raw in args {
        let arg = std::str::from_utf8(raw).ok()?;
        if let Some(flags) = arg.strip_prefix('-') {
            if flags.is_empty() || flags.starts_with('-') {
                return None;
            }
            if !flags.bytes().all(|b| {
                matches!(
                    b,
                    b'B' | b'E' | b'I' | b'O' | b'P' | b'R' | b'S' | b'b' | b'd' | b'q' | b's'
                        | b'u' | b'v'
                )
            }) {
                return None;
            }
            if flags.bytes().any(|b| b == b'I') {
                isolated = true;
            }
            continue;
        }
        if !isolated {
            return None;
        }
        return Some(arg);
    }
    None
}

fn env_has_forbidden_vars(raw: &[u8]) -> bool {
    for entry in raw.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Some(eq) = entry.iter().position(|&b| b == b'=') else {
            return true;
        };
        let Some(key) = entry.get(..eq) else {
            return true;
        };
        if key.starts_with(b"PYTHON")
            || key.starts_with(b"LD_")
            || matches!(
                key,
                b"GCONV_PATH" | b"GLIBC_TUNABLES" | b"HOSTALIASES" | b"GETCONF_DIR"
            )
        {
            return true;
        }
    }
    false
}

fn is_hearthav_cgroup(raw: &str) -> bool {
    for line in raw.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(hier), Some(ctrls), Some(cg_path)) =
            (parts.next(), parts.next(), parts.next().map(str::trim))
        else {
            continue;
        };
        if !((hier == "0" && ctrls.is_empty()) || ctrls.split(',').any(|c| c == "name=systemd")) {
            continue;
        }
        let Some(rel) = cg_path.strip_prefix("/system.slice/").map(|s| s.trim_end_matches('/'))
        else {
            continue;
        };
        if rel.is_empty() || rel.contains("//") {
            continue;
        }
        let (slice_dir, seg) = match rel.split_once('/') {
            None => (None, rel),
            Some((dir, rest)) if !rest.contains('/') => (Some(dir), rest),
            Some(_) => continue,
        };
        if slice_dir.is_none()
            && matches!(
                seg,
                "hearthav-offline.service" | "hearthav-guard.service" | "hearth-managed.service"
                    | "hearth-managed-early.service" | "hearthav-exec-gate.service"
                    | "hearth-gate.service" | "hearth-recovery.service" | "hearth-feedd.service"
            )
        {
            return true;
        }
        for prefix in [
            "hearthav-monitor@", "hearthav-verify@", "hearthav-job@", "hearthav-input@",
            "hearthav-lsm@", "hearthav-protect@", "hearthav-sensor@", "hearthav-shield@",
        ] {
            if let Some(rest) = seg.strip_prefix(prefix).and_then(|s| s.strip_suffix(".service")) {
                let slice_ok = slice_dir.is_none_or(|d| {
                    let stem = prefix.trim_start_matches("hearthav-").trim_end_matches('@');
                    d == format!("system-hearthav\\x2d{stem}.slice")
                });
                if slice_ok
                    && !rest.is_empty()
                    && rest.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'\\' | b'-')
                    })
                {
                    return true;
                }
            }
        }
    }
    false
}

fn passwd_home_for_uid_in(passwd: &str, uid: u32) -> Option<String> {
    let target = uid.to_string();
    for line in passwd.lines() {
        let mut fields = line.split(':');
        let (Some(_name), Some(_pw), Some(uid_str), Some(_gid), Some(_gecos), Some(home)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        if uid_str == target {
            let trimmed = home.trim_end_matches('/');
            if trimmed.starts_with('/') && !trimmed.contains('\0') && !trimmed.contains("..") {
                return Some(trimmed.to_owned());
            }
            return None;
        }
    }
    None
}

fn is_verified_desktop_user_entrypoint_under(home: &str, script: &str, uid: u32) -> bool {
    let base = format!("{home}/.local/share/hearthav-desktop");
    let Some(leaf) = script
        .strip_prefix(&base)
        .and_then(|s| s.strip_prefix('/'))
    else {
        return false;
    };
    if !matches!(leaf, "hearthav" | "monitor.py" | "desktop.py") {
        return false;
    }
    // Verify every intermediate directory component under `home` is a real
    // non-symlink directory owned by `uid` (RC-12).
    let mut cur = std::path::PathBuf::from(home);
    let Ok(home_meta) = fs::symlink_metadata(&cur) else {
        return false;
    };
    if home_meta.file_type().is_symlink() || !home_meta.is_dir() || home_meta.uid() != uid {
        return false;
    }
    for comp in [".local", "share", "hearthav-desktop"] {
        cur.push(comp);
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != uid {
            return false;
        }
    }
    let marker = cur.join(".desktop-install");
    fs::symlink_metadata(&marker)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file() && m.uid() == uid)
}

fn is_verified_desktop_user_entrypoint(script: &str, uid: u32) -> bool {
    if Path::new("/usr/lib/hearthav/hearthav").exists() {
        return false;
    }
    let Ok(passwd) = fs::read_to_string("/etc/passwd") else {
        return false;
    };
    let Some(home) = passwd_home_for_uid_in(&passwd, uid) else {
        return false;
    };
    is_verified_desktop_user_entrypoint_under(&home, script, uid)
}

fn is_valid_exe_path(exe_path: &str) -> bool {
    !(exe_path.is_empty()
        || exe_path.contains('\0')
        || exe_path.contains("..")
        || exe_path.ends_with(" (deleted)")
        || exe_path.starts_with("/memfd:")
        || exe_path.starts_with("memfd:"))
}

fn is_verified_native_exe(exe_path: &str) -> bool {
    if exe_path == "/usr/bin/hearth-ctl" {
        return true;
    }
    if let Some(name) = exe_path.strip_prefix("/usr/lib/hearthav-core/") {
        return !name.is_empty() && !name.contains('/') && !name.starts_with('.');
    }
    false
}

/// Pure peer-executable + argv verification for `alerts`, `alerts-v2`,
/// `alerts-v3`, and `apps` Unix SEQPACKET peers (QS-1A-Rust / RC-01).
/// Rejects arbitrary same-UID shells, `socat`, `/tmp/*`, user-writable desktop
/// scripts without live marker/cgroup checks, non-isolated Python invocations
/// (missing `-I`), NUL-padded `argv` rewrites, `memfd:*`, and inline `-c`/`-m`.
pub(super) fn is_verified_alerts_exe(exe_path: &str, cmdline: &[u8], uid: u32) -> bool {
    if uid == 0 {
        return true;
    }
    if !is_valid_exe_path(exe_path) {
        return false;
    }
    if is_verified_native_exe(exe_path) {
        return true;
    }
    if !is_verified_python_launcher(exe_path) {
        return false;
    }
    extract_python_entrypoint(cmdline).is_some_and(is_anchored_hearthav_entrypoint)
}

/// Stricter peer-executable + argv verification for `wall-cues` (H1).
/// Unlike `alerts`/`apps`, native binaries such as `/usr/bin/hearth-ctl` and
/// `/usr/lib/hearthav-core/*` are NOT accepted — only root or a verified
/// HearthAV Python monitor/desktop process running with `-I`.
pub(super) fn is_verified_wall_cues_exe(exe_path: &str, cmdline: &[u8], uid: u32) -> bool {
    if uid == 0 {
        return true;
    }
    if !is_valid_exe_path(exe_path) || !is_verified_python_launcher(exe_path) {
        return false;
    }
    extract_python_entrypoint(cmdline).is_some_and(is_anchored_hearthav_entrypoint)
}

fn read_proc_bounded(path: &str, limit: u64) -> Option<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let mut buf = Vec::new();
    // Read one byte beyond `limit` and fail closed on oversized procfs buffers
    // so an attacker cannot pad >64 KiB env vars before LD_PRELOAD/PYTHON* (RC-12).
    file.take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > limit {
        return None;
    }
    Some(buf)
}

fn status_is_traced(raw: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(raw) else {
        return true;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            return rest.trim() != "0";
        }
    }
    true
}

const DESKTOP_NATIVE_LIBS: [&str; 4] = [
    "libhi_core.so",
    "libhs_lex_core.so",
    "libhs_confinement.so",
    "libhs_atlas.so",
];

fn linux_makedev(major: u32, minor: u32) -> u64 {
    ((u64::from(major) & 0xffff_f000) << 32)
        | ((u64::from(major) & 0x0000_0fff) << 8)
        | ((u64::from(minor) & 0xffff_ff00) << 12)
        | (u64::from(minor) & 0x0000_00ff)
}

fn is_allowed_desktop_native_lib(
    path: &str,
    desktop_dir: &str,
    uid: u32,
    map_dev: u64,
    map_inode: u64,
    check_fs: bool,
) -> bool {
    let Some(leaf) = path
        .strip_prefix(desktop_dir)
        .and_then(|s| s.strip_prefix('/'))
    else {
        return false;
    };
    if !DESKTOP_NATIVE_LIBS.contains(&leaf) {
        return false;
    }
    if !check_fs {
        return true;
    }
    if map_inode == 0 {
        return false;
    }
    fs::symlink_metadata(path).is_ok_and(|m| {
        !m.file_type().is_symlink()
            && m.is_file()
            && m.uid() == uid
            && (m.mode() & 0o022) == 0
            && m.nlink() == 1
            && m.ino() == map_inode
            && m.dev() == map_dev
    })
}

fn split_maps_fields(line: &str) -> Option<(&str, u64, u64, Option<&str>)> {
    let rest = line.trim_start();
    let end0 = rest.find(char::is_whitespace)?;
    let rest = rest.get(end0..)?.trim_start();
    let end1 = rest.find(char::is_whitespace)?;
    let perms = rest.get(..end1)?;
    let rest = rest.get(end1..)?.trim_start();
    let end2 = rest.find(char::is_whitespace)?;
    let rest = rest.get(end2..)?.trim_start();
    let end3 = rest.find(char::is_whitespace)?;
    let dev_str = rest.get(..end3)?;
    let (maj_hex, min_hex) = dev_str.split_once(':')?;
    let major = u32::from_str_radix(maj_hex, 16).ok()?;
    let minor = u32::from_str_radix(min_hex, 16).ok()?;
    let map_dev = linux_makedev(major, minor);
    let rest = rest.get(end3..)?.trim_start();
    let (inode_str, path_rest) = match rest.find(char::is_whitespace) {
        Some(end4) => (rest.get(..end4)?, rest.get(end4..)?.trim_start()),
        None => {
            if rest.is_empty() {
                return None;
            }
            (rest, "")
        }
    };
    let inode = inode_str.parse::<u64>().ok()?;
    let path = (!path_rest.is_empty()).then_some(path_rest);
    Some((perms, map_dev, inode, path))
}

fn same_user_namespace(pid: u32) -> bool {
    let (Ok(peer_ns), Ok(self_ns)) = (
        fs::read_link(format!("/proc/{pid}/ns/user")),
        fs::read_link("/proc/self/ns/user"),
    ) else {
        return false;
    };
    peer_ns == self_ns
}

fn maps_has_untrusted_exec_for(
    raw: &[u8],
    desktop_dir: Option<(&str, u32, bool)>,
) -> bool {
    let Ok(text) = std::str::from_utf8(raw) else {
        return true;
    };
    if text.trim().is_empty() {
        return true;
    }
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let Some((perms, map_dev, map_inode, maybe_path)) = split_maps_fields(line) else {
            return true;
        };
        if perms.as_bytes().get(2) != Some(&b'x') {
            continue;
        }
        let Some(path) = maybe_path else {
            return true;
        };
        if path.starts_with('[') && path.ends_with(']') && !path.contains(char::is_whitespace) {
            continue;
        }
        if path.contains(" (deleted)")
            || path.starts_with("memfd:")
            || path.starts_with("/memfd:")
            || path.contains("..")
            || path.contains('\0')
        {
            return true;
        }
        let trusted_prefix = path.starts_with("/usr/bin/")
            || path.starts_with("/usr/sbin/")
            || path.starts_with("/usr/lib/")
            || path.starts_with("/usr/lib64/")
            || path.starts_with("/lib/")
            || path.starts_with("/lib64/")
            || path.starts_with("/bin/")
            || path.starts_with("/sbin/");
        if trusted_prefix {
            continue;
        }
        if let Some((dir, uid, check_fs)) = desktop_dir {
            if is_allowed_desktop_native_lib(path, dir, uid, map_dev, map_inode, check_fs) {
                continue;
            }
        }
        return true;
    }
    false
}

#[cfg(test)]
fn maps_has_untrusted_exec(raw: &[u8]) -> bool {
    maps_has_untrusted_exec_for(raw, None)
}

fn verified_desktop_user_dir(script: &str, uid: u32) -> Option<String> {
    if !is_verified_desktop_user_entrypoint(script, uid) {
        return None;
    }
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    let home = passwd_home_for_uid_in(&passwd, uid)?;
    Some(format!("{home}/.local/share/hearthav-desktop"))
}

/// Live `SO_PEERCRED` peer verifier for desktop sockets (`alerts`,
/// `alerts-v2`, `alerts-v3`, `apps`). Confirms canonical `/proc/<pid>/exe`
/// inode ownership, fail-closed `/proc/<pid>/environ` (no `PYTHON*`/`LD_*`
/// and `<= 64 KiB`), `TracerPid == 0`, trusted executable `/proc/<pid>/maps`,
/// and strict `-I` NUL-gap-free `cmdline` with a verified HearthAV entrypoint.
/// Desktop GUI (`hearthav gui`) and CLI (`hearthav status`) run in user
/// desktop/terminal scopes rather than `hearthav-desktop.service`, so systemd
/// unit cgroup membership is enforced only on mutable `wall-cues` ingress.
pub(super) fn is_verified_alerts_peer(pid: u32, uid: u32) -> bool {
    verify_peer_impl(pid, uid, true)
}

/// Stricter live `SO_PEERCRED` peer verifier for `wall-cues` (H1).
/// Rejects `/usr/bin/hearth-ctl` and `/usr/lib/hearthav-core/*` native peers;
/// accepts only root or verified HearthAV Python monitor processes.
pub(super) fn is_verified_wall_cues_peer(pid: u32, uid: u32) -> bool {
    verify_peer_impl(pid, uid, false)
}

/// Check that `/proc/<pid>/status` reports real/effective/saved/fs UID all equal to `expected`.
pub(super) fn status_belongs_to_uid(raw: &[u8], expected: u32) -> bool {
    let Ok(text) = std::str::from_utf8(raw) else {
        return false;
    };
    let expected_str = expected.to_string();
    let Some(uid_line) = text.lines().find_map(|l| l.strip_prefix("Uid:")) else {
        return false;
    };
    let mut count = 0usize;
    for field in uid_line.split_ascii_whitespace() {
        if field != expected_str {
            return false;
        }
        count += 1;
    }
    count == 4
}

/// Open `/proc/<pid>/exe` via `O_PATH` and verify its `(dev, ino)` matches
/// the canonical root-owned non-group/world-writable regular file at `exe_str`.
pub(super) fn proc_exe_matches_root_binary(pid: u32, exe_str: &str) -> bool {
    use std::os::unix::fs::OpenOptionsExt;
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

fn verify_peer_impl(pid: u32, uid: u32, allow_native: bool) -> bool {
    if uid == 0 {
        return true;
    }
    if pid <= 1 {
        return false;
    }
    // Reject peers executing inside an unprivileged child user namespace
    // (defeats CLONE_NEWUSER|CLONE_NEWNS bind-mount spoofing of /usr/lib/* and
    // desktop native libraries; RC-26).
    if !same_user_namespace(pid) {
        return false;
    }
    let Ok(exe_link) = fs::read_link(format!("/proc/{pid}/exe")) else {
        return false;
    };
    let Some(exe_str) = exe_link.to_str() else {
        return false;
    };
    if !is_valid_exe_path(exe_str) {
        return false;
    }
    let Some(cmdline) = read_proc_bounded(&format!("/proc/{pid}/cmdline"), 4096) else {
        return false;
    };
    let Some(environ) = read_proc_bounded(&format!("/proc/{pid}/environ"), 65536) else {
        return false;
    };
    if env_has_forbidden_vars(&environ) {
        return false;
    }
    let Some(status) = read_proc_bounded(&format!("/proc/{pid}/status"), 16384) else {
        return false;
    };
    if status_is_traced(&status) || !status_belongs_to_uid(&status, uid) {
        return false;
    }
    let Some(maps) = read_proc_bounded(&format!("/proc/{pid}/maps"), 524_288) else {
        return false;
    };
    let Some(status_after) = read_proc_bounded(&format!("/proc/{pid}/status"), 16384) else {
        return false;
    };
    if status_is_traced(&status_after) || !status_belongs_to_uid(&status_after, uid) {
        return false;
    }
    if !proc_exe_matches_root_binary(pid, exe_str) {
        return false;
    }
    if is_verified_native_exe(exe_str) {
        return allow_native
            && !maps_has_untrusted_exec_for(&maps, None)
            && is_verified_alerts_exe(exe_str, &cmdline, uid);
    }
    if !is_verified_python_launcher(exe_str) {
        return false;
    }
    if !allow_native {
        let Some(cg_bytes) = read_proc_bounded(&format!("/proc/{pid}/cgroup"), 4096) else {
            return false;
        };
        let Ok(cg_text) = std::str::from_utf8(&cg_bytes) else {
            return false;
        };
        if !is_hearthav_cgroup(cg_text) {
            return false;
        }
    }
    let exe_ok = if allow_native {
        is_verified_alerts_exe(exe_str, &cmdline, uid)
    } else {
        is_verified_wall_cues_exe(exe_str, &cmdline, uid)
    };
    if exe_ok {
        return !maps_has_untrusted_exec_for(&maps, None);
    }
    let Some(script) = extract_python_entrypoint(&cmdline) else {
        return false;
    };
    let Some(desktop_dir) = verified_desktop_user_dir(script, uid) else {
        return false;
    };
    !maps_has_untrusted_exec_for(&maps, Some((&desktop_dir, uid, true)))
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

const MAX_ALERTS_V3_BYTES: usize = 32768;

fn encode_bounded_status(
    status: &mut Value,
    wall: &Value,
    gate: &Value,
    base_missed: u64,
    notice_rows: &mut Vec<&Row>,
) -> Result<(Vec<u8>, u64)> {
    let mut dropped_notices = 0u64;
    let build = |status: &mut Value, rows: &[&Row], missed: u64| -> Result<Vec<u8>> {
        if let Some(arr) = status.as_array_mut() {
            if let Some(last) = arr.last_mut() {
                *last = json!({
                    "wall": wall,
                    "gate": gate,
                    "notices": {"missed": missed, "rows": rows}
                });
            }
        }
        Ok(serde_json::to_vec(status)?)
    };
    let mut bytes = build(status, notice_rows, base_missed)?;
    while bytes.len() > MAX_ALERTS_V3_BYTES && !notice_rows.is_empty() {
        let excess = bytes.len() - MAX_ALERTS_V3_BYTES;
        let drop_n = (excess / 64).clamp(1, notice_rows.len());
        notice_rows.drain(..drop_n);
        dropped_notices = dropped_notices.saturating_add(drop_n as u64);
        bytes = build(
            status,
            notice_rows,
            base_missed.saturating_add(dropped_notices),
        )?;
    }
    while bytes.len() > MAX_ALERTS_V3_BYTES {
        let drained = if let Some(rows) = status
            .as_array_mut()
            .and_then(|arr| arr.get_mut(6))
            .and_then(Value::as_array_mut)
        {
            if rows.is_empty() {
                false
            } else {
                let excess = bytes.len() - MAX_ALERTS_V3_BYTES;
                let drop_n = (excess / 256).clamp(1, rows.len());
                rows.drain(..drop_n);
                true
            }
        } else {
            false
        };
        if !drained {
            break;
        }
        bytes = build(
            status,
            notice_rows,
            base_missed.saturating_add(dropped_notices),
        )?;
    }
    Ok((bytes, dropped_notices))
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

    #[cfg(test)]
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
            .push(json!({"wall": wall, "gate": gate, "notices": {"missed": self.missed, "rows": []}}));
        let mut notice_rows: Vec<&Row> = self.rows.iter().filter(|r| r.0 > cursor).collect();
        let (bytes, dropped_notices) =
            encode_bounded_status(&mut status, &wall, &gate, self.missed, &mut notice_rows)?;
        let sent = bytes.len() <= MAX_ALERTS_V3_BYTES && ipc::send(&peer, &bytes, None).is_ok();
        if sent {
            self.delivered = self.serial;
            self.missed = self.missed.saturating_add(dropped_notices);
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
            b"/usr/bin/python3\0-I\0/usr/lib/hearthav/hearthav\0monitor\0",
            1000
        ));
        assert!(is_verified_alerts_exe(
            "/usr/bin/python3.12",
            b"python3\0-I\0-u\0/usr/lib/hearthav/monitor.py\0",
            1000
        ));
        assert!(is_verified_alerts_exe(
            "/usr/bin/python3.13",
            b"python3\0-IBu\0/usr/lib/hearthav/desktop.py\0",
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
                b"python3\0-I\0/usr/lib/hearthav/monitor.py\0",
            ),
            ("memfd:evil", b"python3\0-I\0/usr/lib/hearthav/monitor.py\0"),
            (
                "/usr/bin/python3 (deleted)",
                b"python3\0-I\0/usr/lib/hearthav/monitor.py\0",
            ),
            (
                "/usr/bin/python3",
                b"/usr/bin/python3\0/usr/lib/hearthav/hearthav\0",
            ),
            (
                "/usr/bin/python3.12",
                b"python3\0-I\0/home/alice/.local/share/hearthav-desktop/hearthav\0",
            ),
            (
                "/usr/bin/python3",
                b"/usr/bin/python3\0-I\0/usr/lib/hearthav/monitor.py\0\0\0\0",
            ),
            (
                "/usr/bin/python3",
                b"/usr/bin/python3\0\0-I\0/usr/lib/hearthav/monitor.py\0",
            ),
            ("/usr/bin/python3", b"python3\0-c\0import socket\0"),
            ("/usr/bin/python3.12", b"python3\0-Ic\0import socket\0"),
            ("/usr/bin/python3.12", b"python3\0-m\0http.server\0"),
            ("/usr/bin/python3", b"python3\0-I\0/tmp/evil.py\0"),
            (
                "/usr/bin/python3",
                b"python3\0-I\0/home/alice/Downloads/monitor.py\0",
            ),
            ("/usr/bin/python3", b"python3\0-I\0/home/../etc/passwd\0"),
            (
                "/usr/bin/python3",
                b"python3\0-I\0--\0/usr/lib/hearthav/monitor.py\0",
            ),
            ("/usr/bin/python3", b"python3\0-I\0"),
            ("/usr/lib/hearthav-core/sub/evil", b"evil\0"),
        ] {
            assert!(!is_verified_alerts_exe(exe, cmd, 1000), "must reject {exe}");
        }
        assert!(env_has_forbidden_vars(b"HOME=/home/a\0PYTHONPATH=/tmp/x\0"));
        assert!(env_has_forbidden_vars(b"LD_PRELOAD=/tmp/lib.so\0"));
        assert!(env_has_forbidden_vars(b"CORRUPT_NO_EQUALS\0"));
        assert!(!env_has_forbidden_vars(b"HOME=/home/a\0PATH=/usr/bin:/bin\0"));
        assert!(is_hearthav_cgroup(
            "0::/system.slice/system-hearthav\\x2dmonitor.slice/hearthav-monitor@alice.service\n"
        ));
        assert!(!is_hearthav_cgroup(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/hearthav-desktop.service\n"
        ));
        assert!(!is_hearthav_cgroup(
            "0::/user.slice/user-1000.slice/session-2.scope\n"
        ));
        assert_eq!(
            passwd_home_for_uid_in("alice:x:1000:1000:Alice:/home/alice:/bin/bash\n", 1000),
            Some("/home/alice".to_owned())
        );
        let desktop_dir = "/home/alice/.local/share/hearthav-desktop";
        let maps_hi = b"7f00-7f01 r-xp 0 0:1 1 /home/alice/.local/share/hearthav-desktop/libhi_core.so\n7f02-7f03 r-xp 0 0:1 2 /usr/lib/libc.so.6\n7f04-7f05 r-xp 0 0:1 0 [vdso]\n";
        assert!(maps_has_untrusted_exec(maps_hi));
        assert!(!maps_has_untrusted_exec_for(
            maps_hi,
            Some((desktop_dir, 1000, false))
        ));
        let maps_evil = b"7f00-7f01 r-xp 0 0:1 1 /home/alice/.local/share/hearthav-desktop/evil.so\n";
        assert!(maps_has_untrusted_exec_for(
            maps_evil,
            Some((desktop_dir, 1000, false))
        ));
        let maps_space = b"7f00-7f01 r-xp 0 0:1 11 /home/alice/.local/share/hearthav-desktop/libhi_core.so evil.so\n";
        assert!(maps_has_untrusted_exec_for(
            maps_space,
            Some((desktop_dir, 1000, false))
        ));
        assert_eq!(linux_makedev(0xfc, 0x01), 64513);
        assert!(same_user_namespace(std::process::id()));
        // RC-27: fail closed on empty or malformed /proc/<pid>/maps lines.
        assert!(maps_has_untrusted_exec_for(b"", None));
        assert!(maps_has_untrusted_exec_for(
            b"7f00-7f01 r-xp 00002000 zz:01 12345 /tmp/evil.so\n",
            None
        ));
        assert!(maps_has_untrusted_exec_for(
            b"7f00-7f01 r-xp 00002000 00 12345 /tmp/evil.so\n",
            None
        ));
        assert!(maps_has_untrusted_exec_for(
            b"7f00-7f01 r-xp 00002000 fc:01 badino /tmp/evil.so\n",
            None
        ));
    }

    #[test]
    fn h1_wall_cues_rejects_hearth_ctl_and_native_helpers() {
        assert!(is_verified_wall_cues_exe("/bin/sh", b"sh\0", 0));
        assert!(is_verified_wall_cues_exe(
            "/usr/bin/python3",
            b"/usr/bin/python3\0-I\0/usr/lib/hearthav/hearthav\0monitor\0",
            1000
        ));
        assert!(is_verified_wall_cues_exe(
            "/usr/bin/python3.12",
            b"python3\0-I\0-u\0/usr/lib/hearthav/monitor.py\0",
            1000
        ));
        // Native binaries allowed on alerts/apps MUST be rejected on wall-cues!
        assert!(!is_verified_wall_cues_exe(
            "/usr/bin/hearth-ctl",
            b"hearth-ctl\0status\0",
            1000
        ));
        assert!(!is_verified_wall_cues_exe(
            "/usr/lib/hearthav-core/hearth-desk",
            b"hearth-desk\0",
            1000
        ));
        assert!(!is_verified_wall_cues_exe(
            "/usr/bin/python3",
            b"python3\0/usr/lib/hearthav/monitor.py\0",
            1000
        ));
    }

    #[test]
    fn m_core3_serve_trims_oversized_rows_and_notices_within_32k() -> Result<()> {
        let mut notices = Notices::default();
        for _ in 0..LIMIT {
            notices.push("wall.throttled", i32::MAX as u32, u64::MAX);
        }
        // Build 256 max-size d.rows matching service.rs status layout (index 6).
        let big_rows: Vec<Value> = (0..256u64)
            .map(|i| {
                json!([
                    i,
                    "x".repeat(96),
                    "y".repeat(32),
                    "z".repeat(32),
                    i,
                    1234567890u64
                ])
            })
            .collect();
        let status = json!([1u64, "full", "strict", false, false, true, big_rows, 0u64, Value::Null, false, true]);
        let (server, client) = ipc::gate::channel()?;
        ipc::send(&client, &query(1, 0), None)?;
        let served = notices.serve(server, 1, status, json!({}), json!({}))?;
        assert!(served, "serve() must trim and deliver within 32768 bytes");
        assert_eq!(notices.delivered, notices.serial);
        let (received, _) = ipc::receive(&client, false)?;
        assert!(
            received.len() <= MAX_ALERTS_V3_BYTES,
            "packet exceeded 32768 bytes: {}",
            received.len()
        );
        let parsed: Value = serde_json::from_slice(&received)?;
        assert!(parsed.is_array());
        Ok(())
    }
}
