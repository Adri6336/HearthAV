// SPDX-License-Identifier: GPL-2.0-only
//! Unified core unlock flow supporting hardware FIDO2 (`sk-ssh-ed25519@openssh.com`
//! `SSHSIG`) assertions, legacy `hearth-upgrade-v1` transition signatures, and
//! non-cached local-console Polkit (`org.hearthav.authority.unlock`) fallback.
//!
//! Designed for zero-conflict integration into `hearth-ctl/src/main.rs`:
//! ```ignore
//! mod unlock;
//! // ["unlock", "--reason", reason] => unlock::run(reason, None),
//! // ["unlock", "--reason", reason, "--signed", src] => unlock::run(reason, Some(src)),
//! ```
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use hearth_ipc::{self as ipc, ROOT};
use hearth_trust::{
    boot_id, boottime_ns, check, format_fido2_unlock_record, format_polkit_unlock_record,
    key_file_present, load_enrolled_sk_key, seconds, unlock_target_digest,
    verify_and_commit_fido2_assertion, Reason, AUTHORITY_KEY, AUTHORITY_STATE, RECORD, UPGRADE_KEY,
};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
};

const POLKIT_UNLOCK_ACTION: &str = "org.hearthav.authority.unlock";
const PKCHECK_BIN: &str = "/usr/bin/pkcheck";
const MAX_SIGNED_INPUT: usize = 8192;

fn effective_uid() -> crate::Result<u32> {
    let status = fs::read_to_string("/proc/self/status")?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut fields = rest.split_whitespace();
            let _real = fields.next();
            if let Some(eff) = fields.next() {
                return Ok(eff.parse::<u32>()?);
            }
        }
    }
    Err("unable to determine effective UID".into())
}

fn proc_start_ticks(pid: u32) -> crate::Result<u64> {
    let raw = fs::read(format!("/proc/{pid}/stat"))?;
    let rparen = raw
        .iter()
        .rposition(|&b| b == b')')
        .ok_or("malformed /proc/pid/stat")?;
    let tail = std::str::from_utf8(raw.get(rparen + 2..).ok_or("truncated /proc/pid/stat")?)?;
    let field = tail
        .split_whitespace()
        .nth(19)
        .ok_or("missing starttime in /proc/pid/stat")?;
    Ok(field.parse::<u64>()?)
}

fn local_session_verified(uid: u32) -> bool {
    if uid == 0 || uid == u32::MAX { return false; }
    let Ok(raw_sid) = fs::read_to_string("/proc/self/sessionid") else { return false };
    let sid = raw_sid.trim();
    if sid.is_empty() || sid == "4294967295" || !sid.bytes().all(|b| b.is_ascii_digit()) { return false; }
    if std::env::var("XDG_SESSION_ID").ok().is_some_and(|v| !v.trim().is_empty() && v.trim() != sid) { return false; }
    let path = Path::new("/run/systemd/sessions").join(sid);
    let Ok(file) = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path) else { return false };
    let Ok(meta) = file.metadata() else { return false };
    if !meta.is_file() || meta.uid() != 0 || meta.len() > 16_384 { return false; }
    let mut raw = String::new();
    if file.take(16_385).read_to_string(&mut raw).is_err() || raw.len() > 16_384 { return false; }
    let (mut has_uid, mut active, mut remote, mut user_class) = (false, false, true, false);
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("UID=") { has_uid = v.trim().parse::<u32>().ok() == Some(uid); }
        else if let Some(v) = line.strip_prefix("ACTIVE=") { active |= matches!(v.trim(), "1" | "yes"); }
        else if let Some(v) = line.strip_prefix("STATE=") { active |= v.trim() == "active"; }
        else if let Some(v) = line.strip_prefix("REMOTE=") { remote = !matches!(v.trim(), "0" | "no"); }
        else if let Some(v) = line.strip_prefix("CLASS=") { user_class = v.trim() == "user"; }
    }
    has_uid && active && !remote && user_class
}

fn verify_local_console_polkit(uid: u32) -> crate::Result<()> {
    if uid == 0 || uid == u32::MAX {
        return Err("non-root interactive console user required for Polkit unlock fallback".into());
    }
    for remote_var in ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"] {
        if std::env::var_os(remote_var).is_some() {
            return Err("Polkit unlock fallback is disabled for remote SSH sessions".into());
        }
    }
    if !local_session_verified(uid) {
        return Err("active local non-remote systemd session required for Polkit fallback".into());
    }
    let pk_meta = fs::symlink_metadata(PKCHECK_BIN)?;
    if !pk_meta.is_file() || pk_meta.uid() != 0 || (pk_meta.mode() & 0o022) != 0 {
        return Err("untrusted pkcheck binary".into());
    }
    let pid = std::process::id();
    let ticks = proc_start_ticks(pid)?;
    let status = Command::new(PKCHECK_BIN)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .current_dir("/")
        .args([
            "--action-id",
            POLKIT_UNLOCK_ACTION,
            "--process",
            &format!("{pid},{ticks},{uid}"),
            "--allow-user-interaction",
        ])
        .stdin(Stdio::null())
        .status()?;
    if !status.success() {
        return Err("administrator Polkit confirmation was denied".into());
    }
    Ok(())
}

fn read_signed_payload(source: &str) -> crate::Result<String> {
    let mut buf = String::new();
    if source == "-" {
        io::stdin()
            .take((MAX_SIGNED_INPUT + 1) as u64)
            .read_to_string(&mut buf)?;
    } else {
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(source)?;
        file.take((MAX_SIGNED_INPUT + 1) as u64)
            .read_to_string(&mut buf)?;
    }
    if buf.len() > MAX_SIGNED_INPUT {
        return Err("oversized unlock approval payload".into());
    }
    Ok(buf)
}

fn split_fido2_bundle(raw: &str) -> crate::Result<(&str, &str)> {
    let trimmed = raw.trim();
    let (challenge, sig) = trimmed
        .split_once('\n')
        .ok_or("expected challenge line followed by SSHSIG armor")?;
    Ok((challenge.trim(), sig.trim()))
}

fn target_digest_for_reason(reason: Reason) -> String {
    unlock_target_digest(reason)
}

fn publish_record(record_body: &str, reason: Reason) -> crate::Result<()> {
    ipc::check_dir(Path::new("/run"), 0)?;
    let tmp = format!("{RECORD}.{}", std::process::id());
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(record_body.as_bytes())?;
    file.set_permissions(fs::Permissions::from_mode(0o644))?;
    file.sync_all()?;
    fs::rename(&tmp, RECORD)?;

    if Path::new("/run/hearthd/control").try_exists()? {
        let sock = ipc::connect(&Path::new(ROOT).join("control"), ipc::account("hearthd")?)?;
        let cmd = match reason {
            Reason::Upgrade | Reason::Maintenance | Reason::Policy => "transition",
        };
        ipc::send(&sock, cmd.as_bytes(), None)?;
        let (buf, _) = ipc::receive(&sock, false)?;
        let text = std::str::from_utf8(&buf)?;
        if text.len() > 512 || text.chars().any(char::is_control) {
            let _ = fs::remove_file(RECORD);
            return Err("invalid service reply".into());
        }
        if text.starts_with("refused ") {
            let _ = fs::remove_file(RECORD);
            return Err(format!(
                "Signed record published, but the daemon refused the unlock window: {text}"
            )
            .into());
        }
    }
    Ok(())
}

fn ensure_polkit_fallback_allowed(authority_key: &Path, upgrade_key: &Path) -> crate::Result<()> {
    if key_file_present(authority_key) {
        return Err(
            "FIDO2 hardware key is enrolled; Polkit unlock fallback is disabled".into(),
        );
    }
    if key_file_present(upgrade_key) {
        return Err(
            "offline upgrade key is enrolled; Polkit unlock fallback is disabled".into(),
        );
    }
    Ok(())
}

/// Execute `hearth-ctl unlock --reason upgrade|maintenance|policy [--signed -|<path>]`.
pub(crate) fn run(reason_raw: &str, signed_source: Option<&str>) -> crate::Result<()> {
    if effective_uid()? != 0 {
        return Err("administrator authorization required".into());
    }
    let reason = Reason::parse(reason_raw)?;
    let enrolled_key = load_enrolled_sk_key(AUTHORITY_KEY)?;

    if let Some(sk_pub) = enrolled_key {
        // Enrolled FIDO2 key present: NEVER downgrade to Polkit!
        let src = signed_source.ok_or(
            "FIDO2 hardware key is enrolled; provide a signed SSHSIG challenge via --signed -",
        )?;
        let raw = read_signed_payload(src)?;
        let (challenge, sshsig) = split_fido2_bundle(&raw)?;
        let bid = boot_id()?;
        let now_ns = boottime_ns()?;
        let state_path = Path::new(AUTHORITY_STATE);
        let expected_target = target_digest_for_reason(reason);
        // When hearthd is running, let hearthd's published() perform the authoritative
        // flock-serialized commit so it does not reject its own just-committed counter;
        // when hearthd is stopped, commit directly under flock here.
        let daemon_live = Path::new("/run/hearthd/control").try_exists()?;
        let verified = verify_and_commit_fido2_assertion(
            state_path,
            challenge,
            sshsig,
            &sk_pub,
            &bid,
            "unlock",
            reason,
            &expected_target,
            now_ns,
            !daemon_live,
        )?;
        let start = now_ns / 1_000_000_000;
        let end = verified.challenge.exp_boot_ns / 1_000_000_000;
        let record = format_fido2_unlock_record(
            &bid,
            reason,
            verified.counter,
            start,
            end,
            challenge,
            sshsig,
        )?;
        publish_record(&record, reason)?;
        println!(
            "Hardware FIDO2 {} unlock recorded (counter {}).",
            reason.as_str(),
            verified.counter
        );
        return Ok(());
    }

    // No FIDO2 key enrolled: support legacy `hearth-upgrade-v1` or local-console Polkit fallback.
    if let Some(src) = signed_source {
        let raw = read_signed_payload(src)?;
        if reason == Reason::Upgrade && raw.starts_with("hearth-upgrade-v1 ") {
            if raw.len() > 512 {
                return Err("oversized approval".into());
            }
            check(&raw)?;
            publish_record(&raw, reason)?;
            println!("Signed transition recorded for the remaining approval window.");
            return Ok(());
        }
        return Err("signed FIDO2 unlock requires an enrolled key at /etc/hearthd/authority.sk.pub".into());
    }

    // Reject Polkit fallback whenever an offline upgrade key or FIDO2 authority key is enrolled.
    ensure_polkit_fallback_allowed(Path::new(AUTHORITY_KEY), Path::new(UPGRADE_KEY))?;

    // Interactive local-console Polkit fallback (allow_any=no, allow_inactive=no, auth_admin).
    let login_uid = fs::read_to_string("/proc/self/loginuid")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&u| u != 0 && u != u32::MAX);
    let caller_uid = login_uid
        .or_else(|| {
            std::env::var("SUDO_UID")
                .ok()
                .and_then(|v| v.parse::<u32>().ok())
                .filter(|&u| u != 0 && u != u32::MAX)
        })
        .or_else(|| {
            std::env::var("PKEXEC_UID")
                .ok()
                .and_then(|v| v.parse::<u32>().ok())
                .filter(|&u| u != 0 && u != u32::MAX)
        })
        .ok_or("non-root interactive login UID required for Polkit fallback")?;
    verify_local_console_polkit(caller_uid)?;
    let start = seconds()?;
    let end = start.checked_add(120).ok_or("invalid clock")?;
    let record = format_polkit_unlock_record(&boot_id()?, reason, start, end)?;
    publish_record(&record, reason)?;
    println!(
        "Local-console Polkit {} unlock recorded for the 120-second window.",
        reason.as_str()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_bundle_and_reason_digest_are_canonical() -> crate::Result<()> {
        let bundle = "hearth-authority-v1|b|unlock|policy|d|n|1\n-----BEGIN SSH SIGNATURE-----\nAA==\n-----END SSH SIGNATURE-----\n";
        let (ch, sig) = split_fido2_bundle(bundle)?;
        assert!(ch.starts_with("hearth-authority-v1|"));
        assert!(sig.starts_with("-----BEGIN SSH SIGNATURE-----"));
        assert!(split_fido2_bundle("single-line-only").is_err());

        let d1 = target_digest_for_reason(Reason::Upgrade);
        let d2 = target_digest_for_reason(Reason::Maintenance);
        let d3 = target_digest_for_reason(Reason::Policy);
        assert_eq!(d1.len(), 64);
        assert_ne!(d1, d2);
        assert_ne!(d2, d3);
        Ok(())
    }

    #[test]
    fn unlock_record_wire_format_is_accepted_by_hearth_trust() -> crate::Result<()> {
        let bid = "boot-ctl-e2e-1";
        let start = 1_000u64;
        let end = 1_120u64;
        let pk_rec = format_polkit_unlock_record(bid, Reason::Upgrade, start, end)?;
        let st = std::env::temp_dir().join(format!("hearth-ctl-unlock-test-{}", std::process::id()));
        let tr = hearth_trust::verify_published_str(
            &pk_rec,
            None,
            None,
            None,
            &st,
            bid,
            start + 10,
            (start + 10) * 1_000_000_000,
            false,
            true,
        )?;
        assert_eq!(tr.start, start);
        assert_eq!(tr.end, end);
        assert_eq!(tr.after, "unlock:upgrade");
        Ok(())
    }

    #[test]
    fn polkit_fallback_blocked_when_upgrade_or_authority_key_exists() -> crate::Result<()> {
        let base = std::env::temp_dir().join(format!(
            "hearth-ctl-c2-keys-{}",
            std::process::id()
        ));
        let auth = base.join("authority.sk.pub");
        let upg = base.join("upgrade.pub");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base)?;

        assert!(ensure_polkit_fallback_allowed(&auth, &upg).is_ok());

        fs::write(&upg, b"deadbeef\n")?;
        assert!(ensure_polkit_fallback_allowed(&auth, &upg).is_err());

        fs::remove_file(&upg)?;
        fs::write(&auth, b"sk-ssh-ed25519@openssh.com AAAA\n")?;
        assert!(ensure_polkit_fallback_allowed(&auth, &upg).is_err());

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
