// SPDX-License-Identifier: GPL-2.0-only
//! Boot-bound, domain-separated upgrade and FIDO2 physical-touch authority verification.
//!
//! The signing key stays with the administrator or inside a hardware FIDO2 token
//! (`sk-ssh-ed25519@openssh.com`). The daemon only needs the public key.
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub const RECORD: &str = "/run/hearthav-core-transition";
pub const AUTHORITY_KEY: &str = "/etc/hearthd/authority.sk.pub";
/// Persistent root-owned monotonic counter and consumed-nonce state (survives reboot).
pub const AUTHORITY_STATE: &str = "/var/lib/hearthd/authority-state";
pub const AUTHORITY_PREFIX: &str = "hearth-authority-v1";
pub const UNLOCK_AUTHORITY_HEADER: &str = "hearth-authority-unlock-v1";
pub const UNLOCK_POLKIT_HEADER: &str = "hearth-polkit-unlock-v1";
pub const SSHSIG_NAMESPACE: &str = "hearthav-authority-v1";
pub const SK_ED25519_TYPE: &str = "sk-ssh-ed25519@openssh.com";
pub const FIDO_FLAG_UP: u8 = 0x01;
pub const FIDO_FLAG_UV: u8 = 0x04;
pub const MAX_AUTHORITY_TTL_NS: u64 = 120 * 1_000_000_000;
pub const UPGRADE_KEY: &str = "/etc/hearthd/upgrade.pub";
const KEY: &str = UPGRADE_KEY;
const MAX_STATE_NONCES: usize = 256;
const MAX_UNLOCK_RECORD_BYTES: u64 = 8192;

/// Returns `true` when an authority or upgrade key entry exists at `path`.
/// Fails closed (returns `true`) on non-`NotFound` metadata errors.
pub fn key_file_present(path: &Path) -> bool {
    !matches!(
        path.symlink_metadata(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

fn check_trusted_parents(path: &str) -> Result<()> {
    let mut dir = Path::new(path).parent();
    while let Some(p) = dir {
        let meta = p.symlink_metadata()?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err("unsafe parent directory".into());
        }
        dir = p.parent();
    }
    Ok(())
}

fn trusted(path: &str, limit: u64) -> Result<Vec<u8>> {
    check_trusted_parents(path)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != 0
        || meta.mode() & 0o7777 != 0o644
        || meta.len() > limit
    {
        return Err("unsafe upgrade metadata".into());
    }
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 != meta.len() {
        return Err("unstable upgrade metadata".into());
    }
    Ok(data)
}

fn trusted_record(path: &str, limit: u64) -> Result<(Vec<u8>, u32)> {
    check_trusted_parents(path)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    let mode = meta.mode() & 0o7777;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != 0
        || !matches!(mode, 0o600 | 0o640 | 0o644)
        || meta.len() > limit
    {
        return Err("unsafe transition record metadata".into());
    }
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 != meta.len() {
        return Err("unstable transition record".into());
    }
    Ok((data, mode))
}

fn current() -> Result<String> {
    Ok(format!(
        "{:x}",
        Sha256::digest(trusted("/usr/share/doc/hearthav-core/SHA256SUMS", 65536)?)
    ))
}

pub fn boot_id() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_ascii_lowercase())
}

fn parse_proc_uptime(text: &str) -> Result<(u64, u64)> {
    let first = text
        .split_whitespace()
        .next()
        .ok_or("malformed /proc/uptime")?;
    let (sec_str, frac_str) = first.split_once('.').unwrap_or((first, "0"));
    let secs = sec_str.parse::<u64>()?;
    let frac_ns = match frac_str.len() {
        0 => 0,
        1 => frac_str.parse::<u64>()?.saturating_mul(100_000_000),
        2 => frac_str.parse::<u64>()?.saturating_mul(10_000_000),
        _ => {
            let prefix = frac_str.get(..9).unwrap_or(frac_str);
            let mut val = prefix.parse::<u64>()?;
            for _ in prefix.len()..9 {
                val = val.saturating_mul(10);
            }
            val
        }
    };
    Ok((secs, frac_ns))
}

/// Suspend-aware monotonic boot time in whole seconds (from Linux `/proc/uptime`,
/// which reads `ktime_get_boottime_ts64` without unsafe syscalls).
pub fn seconds() -> Result<u64> {
    let text = fs::read_to_string("/proc/uptime")?;
    Ok(parse_proc_uptime(&text)?.0)
}

/// Suspend-aware monotonic boot time in nanoseconds.
pub fn boottime_ns() -> Result<u64> {
    let text = fs::read_to_string("/proc/uptime")?;
    let (secs, frac_ns) = parse_proc_uptime(&text)?;
    secs.checked_mul(1_000_000_000)
        .and_then(|ns| ns.checked_add(frac_ns))
        .ok_or_else(|| "boottime overflow".into())
}

pub fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'a'..=b'f' | b'0'..=b'9'))
}

pub fn request(next: &str) -> Result<String> {
    let before = current()?;
    if (!is_digest(next) && next != "absent") || before == next {
        return Err("expected a different, exact next manifest digest or absent".into());
    }
    let start = seconds()?;
    let end = start.checked_add(120).ok_or("invalid clock")?;
    Ok(format!(
        "hearth-upgrade-v1 {} {before} {next} {start} {end}\n",
        boot_id()?
    ))
}

pub struct Transition {
    pub before: String,
    pub after: String,
    pub start: u64,
    pub end: u64,
}

fn verify(raw: &str, key: &str, current: &str, boot: &str, now: u64) -> Result<Transition> {
    let (body, sig) = raw
        .strip_suffix('\n')
        .and_then(|text| text.split_once('\n'))
        .ok_or("expected signed upgrade request")?;
    let fields = body.split(' ').collect::<Vec<_>>();
    let (machine, before, after, start, end) = match fields.as_slice() {
        ["hearth-upgrade-v1", machine, before, after, start, end] => {
            (*machine, *before, *after, *start, *end)
        }
        _ => return Err("invalid signed approval".into()),
    };
    if machine != boot
        || before != current
        || (!is_digest(after) && after != "absent")
        || after == before
        || sig.len() != 128
        || sig.bytes().any(|b| b.is_ascii_uppercase())
        || !is_digest(key)
    {
        return Err("wrong boot or manifest".into());
    }
    let start = start.parse::<u64>()?;
    let end = end.parse::<u64>()?;
    if start > now
        || end.saturating_sub(now) < 2
        || end.saturating_sub(start) > 120
        || format!("hearth-upgrade-v1 {boot} {current} {after} {start} {end}") != body
    {
        return Err("upgrade authorization expired or malformed".into());
    }
    let mut bytes = [0; 32];
    hex::decode_to_slice(key, &mut bytes)?;
    let vk = VerifyingKey::from_bytes(&bytes)?;
    if vk.is_weak() {
        return Err("weak upgrade key".into());
    }
    vk.verify_strict(
        format!("{body}\n").as_bytes(),
        &Signature::from_slice(&hex::decode(sig)?)?,
    )?;
    Ok(Transition {
        before: current.into(),
        after: after.to_string(),
        start,
        end,
    })
}

/// Canonical SHA-256 target digest bound inside FIDO2 unlock challenges.
pub fn unlock_target_digest(reason: Reason) -> String {
    format!(
        "{:x}",
        Sha256::digest(format!("hearth-unlock-v1|{}", reason.as_str()).as_bytes())
    )
}

/// Format a self-contained signed `hearth-authority-unlock-v1` transition record
/// embedding the original `hearth-authority-v1` challenge and `SSHSIG` armor so
/// `hearthd` can cryptographically re-verify it inside `published()`.
pub fn format_fido2_unlock_record(
    boot: &str,
    reason: Reason,
    counter: u32,
    start: u64,
    end: u64,
    challenge: &str,
    sshsig_armored: &str,
) -> Result<String> {
    if !valid_token(boot, 64) || end.saturating_sub(start) > 120 {
        return Err("invalid FIDO2 unlock transition window".into());
    }
    let ch = challenge.trim();
    let sig = sshsig_armored.trim();
    if ch.contains('\n') || ch.is_empty() || sig.is_empty() {
        return Err("invalid FIDO2 unlock payload".into());
    }
    Ok(format!(
        "{UNLOCK_AUTHORITY_HEADER} {boot} {} {counter} {start} {end}\n{ch}\n{sig}\n",
        reason.as_str()
    ))
}

/// Format a root-brokered `hearth-polkit-unlock-v1` transition record (valid
/// only on hosts with no enrolled FIDO2 authority key).
pub fn format_polkit_unlock_record(
    boot: &str,
    reason: Reason,
    start: u64,
    end: u64,
) -> Result<String> {
    if !valid_token(boot, 64) || end.saturating_sub(start) > 120 {
        return Err("invalid Polkit unlock transition window".into());
    }
    Ok(format!(
        "{UNLOCK_POLKIT_HEADER} {boot} {} {start} {end}\n",
        reason.as_str()
    ))
}

/// Pure, testable verifier for all supported `/run/hearthav-core-transition` record
/// formats (`hearth-upgrade-v1`, signed `hearth-authority-unlock-v1`, and
/// root-verified `hearth-polkit-unlock-v1`).
#[allow(clippy::too_many_arguments)]
pub fn verify_published_str(
    raw: &str,
    upgrade_key: Option<&str>,
    current_digest: Option<&str>,
    enrolled_sk: Option<&SkPublicKey>,
    state_path: &Path,
    boot: &str,
    now_secs: u64,
    now_boot_ns: u64,
    commit_fido2: bool,
    polkit_root_verified: bool,
) -> Result<Transition> {
    if raw.len() as u64 > MAX_UNLOCK_RECORD_BYTES {
        return Err("oversized transition record".into());
    }
    if raw.starts_with("hearth-upgrade-v1 ") {
        if raw.len() > 512 {
            return Err("oversized upgrade approval".into());
        }
        let key = upgrade_key.ok_or("missing upgrade verifying key")?;
        let current = current_digest.ok_or("missing current manifest digest")?;
        return verify(raw, key, current, boot, now_secs);
    }
    if raw.starts_with("hearth-authority-unlock-v1 ") {
        let sk = enrolled_sk.ok_or("no enrolled FIDO2 authority key")?;
        let trimmed = raw
            .strip_suffix('\n')
            .ok_or("malformed FIDO2 unlock record")?;
        let (header, rest) = trimmed
            .split_once('\n')
            .ok_or("missing challenge in FIDO2 unlock record")?;
        let (challenge, sshsig) = rest
            .split_once('\n')
            .ok_or("missing SSHSIG in FIDO2 unlock record")?;
        let fields = header.split(' ').collect::<Vec<_>>();
        let (machine, reason_raw, ctr_raw, start_raw, end_raw) = match fields.as_slice() {
            [UNLOCK_AUTHORITY_HEADER, m, r, c, s, e] => (*m, *r, *c, *s, *e),
            _ => return Err("invalid FIDO2 unlock header".into()),
        };
        if machine != boot {
            return Err("FIDO2 unlock boot_id mismatch".into());
        }
        let reason = Reason::parse(reason_raw)?;
        let hdr_counter = ctr_raw.parse::<u32>()?;
        let start = start_raw.parse::<u64>()?;
        let end = end_raw.parse::<u64>()?;
        if start > now_secs
            || end.saturating_sub(now_secs) < 2
            || end.saturating_sub(start) > 120
            || format!(
                "{UNLOCK_AUTHORITY_HEADER} {boot} {} {hdr_counter} {start} {end}",
                reason.as_str()
            ) != header
        {
            return Err("FIDO2 unlock window expired or malformed".into());
        }
        let expected_target = unlock_target_digest(reason);
        let verified = verify_and_commit_fido2_assertion(
            state_path,
            challenge.trim(),
            sshsig.trim(),
            sk,
            boot,
            "unlock",
            reason,
            &expected_target,
            now_boot_ns,
            commit_fido2,
        )?;
        if verified.counter != hdr_counter
            || verified.challenge.exp_boot_ns / 1_000_000_000 != end
        {
            return Err("FIDO2 unlock header does not match signed assertion".into());
        }
        return Ok(Transition {
            before: format!("authority-fido2:{}", reason.as_str()),
            after: format!("unlock:{}:counter:{}", reason.as_str(), verified.counter),
            start,
            end,
        });
    }
    if raw.starts_with("hearth-polkit-unlock-v1 ") {
        if enrolled_sk.is_some() {
            return Err("Polkit unlock rejected while FIDO2 authority key is enrolled".into());
        }
        if upgrade_key.is_some() {
            return Err("Polkit unlock rejected while offline upgrade key is enrolled".into());
        }
        if !polkit_root_verified {
            return Err("Polkit unlock requires root-owned transition record".into());
        }
        if raw.len() > 512 {
            return Err("oversized Polkit unlock record".into());
        }
        let body = raw
            .strip_suffix('\n')
            .ok_or("malformed Polkit unlock record")?;
        if body.contains('\n') {
            return Err("unexpected extra lines in Polkit unlock record".into());
        }
        let fields = body.split(' ').collect::<Vec<_>>();
        let (machine, reason_raw, start_raw, end_raw) = match fields.as_slice() {
            [UNLOCK_POLKIT_HEADER, m, r, s, e] => (*m, *r, *s, *e),
            _ => return Err("invalid Polkit unlock header".into()),
        };
        if machine != boot {
            return Err("Polkit unlock boot_id mismatch".into());
        }
        let reason = Reason::parse(reason_raw)?;
        let start = start_raw.parse::<u64>()?;
        let end = end_raw.parse::<u64>()?;
        if start > now_secs
            || end.saturating_sub(now_secs) < 2
            || end.saturating_sub(start) > 120
            || format!(
                "{UNLOCK_POLKIT_HEADER} {boot} {} {start} {end}",
                reason.as_str()
            ) != body
        {
            return Err("Polkit unlock window expired or malformed".into());
        }
        return Ok(Transition {
            before: format!("authority-polkit:{}", reason.as_str()),
            after: format!("unlock:{}", reason.as_str()),
            start,
            end,
        });
    }
    Err("invalid signed approval".into())
}

pub fn check(raw: &str) -> Result<Transition> {
    let key = String::from_utf8(trusted(KEY, 65)?)?;
    verify(
        raw,
        key.trim_end_matches('\n'),
        &current()?,
        &boot_id()?,
        seconds()?,
    )
}

pub fn published() -> Result<Transition> {
    let (bytes, mode) = trusted_record(RECORD, MAX_UNLOCK_RECORD_BYTES)?;
    let raw = std::str::from_utf8(&bytes)?;
    let bid = boot_id()?;
    let now_ns = boottime_ns()?;
    let now_secs = now_ns / 1_000_000_000;
    let res = if raw.starts_with("hearth-upgrade-v1 ") {
        if bytes.len() > 512 {
            Err("oversized upgrade approval".into())
        } else {
            check(raw)
        }
    } else if raw.starts_with("hearth-authority-unlock-v1 ") {
        let sk = load_enrolled_sk_key(AUTHORITY_KEY)?
            .ok_or("no enrolled FIDO2 authority key")?;
        verify_published_str(
            raw,
            None,
            None,
            Some(&sk),
            Path::new(AUTHORITY_STATE),
            &bid,
            now_secs,
            now_ns,
            true,
            false,
        )
    } else if raw.starts_with("hearth-polkit-unlock-v1 ") {
        if key_file_present(Path::new(AUTHORITY_KEY)) {
            Err("Polkit unlock rejected while FIDO2 authority key is enrolled".into())
        } else if key_file_present(Path::new(UPGRADE_KEY)) {
            Err("Polkit unlock rejected while offline upgrade key is enrolled".into())
        } else {
            let root_mode_ok = matches!(mode, 0o600 | 0o640 | 0o644);
            verify_published_str(
                raw,
                None,
                None,
                None,
                Path::new(AUTHORITY_STATE),
                &bid,
                now_secs,
                now_ns,
                false,
                root_mode_ok,
            )
        }
    } else {
        Err("invalid signed approval".into())
    };
    if res.is_err() {
        let _ = fs::remove_file(RECORD);
    }
    res
}

// ---------------------------------------------------------------------------
// Pure-Rust OpenSSH `sk-ssh-ed25519@openssh.com` SSHSIG & FIDO2 Unlock Gate
// ---------------------------------------------------------------------------

/// Authorized unlock reason for `hearth-ctl unlock --reason <reason>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Upgrade,
    Maintenance,
    Policy,
}

impl Reason {
    /// Parse canonical lowercase reason string.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "upgrade" => Ok(Self::Upgrade),
            "maintenance" => Ok(Self::Maintenance),
            "policy" => Ok(Self::Policy),
            _ => Err("expected unlock reason upgrade, maintenance, or policy".into()),
        }
    }

    /// Canonical wire/CLI identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upgrade => "upgrade",
            Self::Maintenance => "maintenance",
            Self::Policy => "policy",
        }
    }
}

/// Parsed OpenSSH `sk-ssh-ed25519@openssh.com` hardware public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkPublicKey {
    pub key_bytes: [u8; 32],
    pub application: String,
    pub verify_required: bool,
}

/// Parsed OpenSSH `SSHSIG` v1 signature with FIDO2 flags and monotonic counter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshSig {
    pub pubkey: SkPublicKey,
    pub namespace: String,
    pub hash_alg: String,
    pub signature: [u8; 64],
    pub flags: u8,
    pub counter: u32,
}

/// Canonical domain-separated `hearth-authority-v1` challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityChallenge {
    pub boot_id: String,
    pub domain: String,
    pub action: String,
    pub target_digest: String,
    pub nonce: String,
    pub exp_boot_ns: u64,
}

/// Result of a verified physical-touch FIDO2 assertion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAssertion {
    pub reason: Reason,
    pub challenge: AuthorityChallenge,
    pub counter: u32,
    pub flags: u8,
}

/// Persistent monotonic counter and single-use nonce state for FIDO2 unlock verification.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CounterState {
    pub boot_id: String,
    pub last_counter: u32,
    pub consumed_nonces: Vec<(String, u64)>,
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strict RFC 4648 base64 decoder (rejects non-canonical padding bits and bad length).
pub fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".into());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let mut chunks = bytes.chunks_exact(4).peekable();
    while let Some(chunk) = chunks.next() {
        let is_last = chunks.peek().is_none();
        let [c0, c1, c2, c3] = chunk else {
            return Err("invalid base64 block".into());
        };
        let v0 = b64_val(*c0).ok_or("invalid base64 char")?;
        let v1 = b64_val(*c1).ok_or("invalid base64 char")?;
        if *c2 == b'=' {
            if !is_last || *c3 != b'=' || (v1 & 0x0f) != 0 {
                return Err("invalid base64 padding".into());
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if *c3 == b'=' {
            if !is_last {
                return Err("invalid base64 padding".into());
            }
            let v2 = b64_val(*c2).ok_or("invalid base64 char")?;
            if (v2 & 0x03) != 0 {
                return Err("non-canonical base64 padding".into());
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = b64_val(*c2).ok_or("invalid base64 char")?;
            let v3 = b64_val(*c3).ok_or("invalid base64 char")?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    Ok(out)
}

fn read_u32_be(buf: &[u8], off: &mut usize) -> Result<u32> {
    let end = off.checked_add(4).ok_or("offset overflow")?;
    let slice = buf.get(*off..end).ok_or("truncated u32")?;
    let arr: [u8; 4] = slice.try_into()?;
    *off = end;
    Ok(u32::from_be_bytes(arr))
}

fn read_ssh_str<'a>(buf: &'a [u8], off: &mut usize) -> Result<&'a [u8]> {
    let len = read_u32_be(buf, off)? as usize;
    let end = off.checked_add(len).ok_or("string length overflow")?;
    let slice = buf.get(*off..end).ok_or("truncated ssh string")?;
    *off = end;
    Ok(slice)
}

fn push_ssh_str(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len: u32 = data.len().try_into()?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn parse_sk_pubkey_blob(blob: &[u8], verify_required: bool) -> Result<SkPublicKey> {
    if !(48..=1024).contains(&blob.len()) {
        return Err("invalid sk public key blob length".into());
    }
    let mut off = 0;
    let key_type = read_ssh_str(blob, &mut off)?;
    if key_type != SK_ED25519_TYPE.as_bytes() {
        return Err("expected sk-ssh-ed25519@openssh.com key type".into());
    }
    let raw_key = read_ssh_str(blob, &mut off)?;
    let key_bytes: [u8; 32] = raw_key
        .try_into()
        .map_err(|_| "invalid Ed25519 public key length")?;
    let vk = VerifyingKey::from_bytes(&key_bytes)?;
    if vk.is_weak() {
        return Err("weak Ed25519-SK public key".into());
    }
    let app_raw = read_ssh_str(blob, &mut off)?;
    if off != blob.len() {
        return Err("trailing bytes in sk public key blob".into());
    }
    let app = std::str::from_utf8(app_raw)?;
    if app.is_empty() || app.len() > 255 || !app.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Err("invalid FIDO2 application string".into());
    }
    Ok(SkPublicKey {
        key_bytes,
        application: app.to_owned(),
        verify_required,
    })
}

/// Parse an OpenSSH `.pub` line (`[verify-required] sk-ssh-ed25519@openssh.com <b64> [comment]`).
pub fn parse_sk_pubkey(line: &str, verify_required: bool) -> Result<SkPublicKey> {
    if line.len() > 2048 {
        return Err("oversized sk public key line".into());
    }
    let trimmed = line.trim();
    let mut parts = trimmed.split_whitespace();
    let first = parts.next().ok_or("empty sk public key")?;
    let (key_type, req_uv) = match first {
        "verify-required" => (parts.next().ok_or("missing key type")?, true),
        "no-verify-required" => (parts.next().ok_or("missing key type")?, false),
        _ => (first, verify_required),
    };
    if key_type != SK_ED25519_TYPE {
        return Err("expected sk-ssh-ed25519@openssh.com public key".into());
    }
    let b64 = parts.next().ok_or("missing base64 public key")?;
    let blob = decode_base64(b64)?;
    parse_sk_pubkey_blob(&blob, req_uv)
}

/// Parse an ASCII-armored OpenSSH `SSHSIG` v1 blob for `sk-ssh-ed25519@openssh.com`.
pub fn parse_sshsig(armored: &str) -> Result<SshSig> {
    if armored.is_empty() || armored.len() > 8192 {
        return Err("invalid or oversized SSHSIG".into());
    }
    let lines: Vec<&str> = armored
        .trim()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let Some((&first, rest)) = lines.split_first() else {
        return Err("empty SSHSIG".into());
    };
    let Some((&last, body_lines)) = rest.split_last() else {
        return Err("truncated SSHSIG".into());
    };
    if first != "-----BEGIN SSH SIGNATURE-----"
        || last != "-----END SSH SIGNATURE-----"
        || body_lines.is_empty()
    {
        return Err("invalid SSHSIG armor delimiters".into());
    }
    let b64: String = body_lines.concat();
    let raw = decode_base64(&b64)?;
    if raw.get(..6) != Some(b"SSHSIG".as_slice()) {
        return Err("missing SSHSIG magic".into());
    }
    let mut off = 6usize;
    let version = read_u32_be(&raw, &mut off)?;
    if version != 1 {
        return Err("unsupported SSHSIG version".into());
    }
    let pub_blob = read_ssh_str(&raw, &mut off)?;
    let ns_raw = read_ssh_str(&raw, &mut off)?;
    let reserved = read_ssh_str(&raw, &mut off)?;
    let hash_alg_raw = read_ssh_str(&raw, &mut off)?;
    let sig_blob = read_ssh_str(&raw, &mut off)?;
    if off != raw.len() {
        return Err("trailing bytes in SSHSIG".into());
    }
    if !reserved.is_empty() {
        return Err("non-empty SSHSIG reserved field".into());
    }
    let namespace = std::str::from_utf8(ns_raw)?.to_owned();
    let hash_alg = std::str::from_utf8(hash_alg_raw)?.to_owned();
    if namespace.is_empty() || namespace.len() > 128 || !namespace.is_ascii() {
        return Err("invalid SSHSIG namespace".into());
    }
    if hash_alg != "sha512" {
        return Err("unsupported SSHSIG hash algorithm".into());
    }
    let pubkey = parse_sk_pubkey_blob(pub_blob, false)?;

    let mut soff = 0usize;
    let sig_type = read_ssh_str(sig_blob, &mut soff)?;
    if sig_type != SK_ED25519_TYPE.as_bytes() {
        return Err("unsupported SSHSIG signature algorithm".into());
    }
    let raw_sig = read_ssh_str(sig_blob, &mut soff)?;
    let signature: [u8; 64] = raw_sig
        .try_into()
        .map_err(|_| "invalid Ed25519 signature length")?;
    let flags = *sig_blob.get(soff).ok_or("missing FIDO2 flags byte")?;
    soff += 1;
    let counter = read_u32_be(sig_blob, &mut soff)?;
    if soff != sig_blob.len() {
        return Err("trailing bytes in FIDO2 signature blob".into());
    }
    Ok(SshSig {
        pubkey,
        namespace,
        hash_alg,
        signature,
        flags,
        counter,
    })
}

fn valid_token(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Format a canonical `hearth-authority-v1` challenge string matching Python `authority_gate.py`.
pub fn format_authority_challenge(
    boot_id: &str,
    domain: &str,
    action: &str,
    target_digest: &str,
    nonce: &str,
    exp_boot_ns: u64,
) -> Result<String> {
    if !valid_token(boot_id, 64)
        || !valid_token(domain, 32)
        || !valid_token(action, 64)
        || !is_digest(target_digest)
        || !(16..=128).contains(&nonce.len())
        || !valid_token(nonce, 128)
    {
        return Err("invalid authority challenge fields".into());
    }
    Ok(format!(
        "{AUTHORITY_PREFIX}|{boot_id}|{domain}|{action}|{target_digest}|{nonce}|{exp_boot_ns}"
    ))
}

/// Strictly parse and round-trip verify a canonical `hearth-authority-v1` challenge.
pub fn parse_authority_challenge(raw: &str) -> Result<AuthorityChallenge> {
    if !(32..=512).contains(&raw.len()) || !raw.is_ascii() {
        return Err("invalid authority challenge length".into());
    }
    let parts: Vec<&str> = raw.split('|').collect();
    let [prefix, boot_id, domain, action, target_digest, nonce, exp_raw] = parts.as_slice() else {
        return Err("malformed authority challenge".into());
    };
    if *prefix != AUTHORITY_PREFIX {
        return Err("unexpected authority challenge prefix".into());
    }
    let exp_boot_ns = exp_raw.parse::<u64>()?;
    let expected =
        format_authority_challenge(boot_id, domain, action, target_digest, nonce, exp_boot_ns)?;
    if expected != raw {
        return Err("non-canonical authority challenge".into());
    }
    Ok(AuthorityChallenge {
        boot_id: (*boot_id).to_owned(),
        domain: (*domain).to_owned(),
        action: (*action).to_owned(),
        target_digest: (*target_digest).to_owned(),
        nonce: (*nonce).to_owned(),
        exp_boot_ns,
    })
}

/// Verify a hardware FIDO2 `sk-ssh-ed25519@openssh.com` `SSHSIG` assertion end-to-end.
///
/// Enforces exact `boot_id`, `domain`, `Reason`, `target_digest`, `CLOCK_BOOTTIME` window
/// (`<= 120 s`), single-use nonce, strict `UP` (`0x01`) physical touch, optional `UV` (`0x04`),
/// strictly increasing hardware counter (`counter > min_counter_exclusive`), and strict
/// RFC 8032 Ed25519 signature verification over the OpenSSH `PROTOCOL.sshsig` + `PROTOCOL.u2f`
/// authenticator payload.
#[allow(clippy::too_many_arguments)]
pub fn verify_fido2_assertion(
    challenge_raw: &str,
    sshsig_armored: &str,
    enrolled: &SkPublicKey,
    expected_boot_id: &str,
    expected_domain: &str,
    expected_reason: Reason,
    expected_target_digest: &str,
    now_boot_ns: u64,
    min_counter_exclusive: u32,
    is_nonce_used: impl FnOnce(&str) -> bool,
) -> Result<VerifiedAssertion> {
    let ch = parse_authority_challenge(challenge_raw)?;
    if ch.boot_id != expected_boot_id {
        return Err("authority challenge boot_id mismatch".into());
    }
    if ch.domain != expected_domain || ch.action != expected_reason.as_str() {
        return Err("authority challenge domain or reason mismatch".into());
    }
    if ch.target_digest != expected_target_digest {
        return Err("authority challenge target digest mismatch".into());
    }
    if ch.exp_boot_ns <= now_boot_ns
        || ch.exp_boot_ns.saturating_sub(now_boot_ns) > MAX_AUTHORITY_TTL_NS
    {
        return Err("authority challenge expired or exceeds 120s TTL".into());
    }
    if is_nonce_used(&ch.nonce) {
        return Err("authority challenge nonce already consumed".into());
    }

    let sig = parse_sshsig(sshsig_armored)?;
    if sig.namespace != SSHSIG_NAMESPACE || sig.hash_alg != "sha512" {
        return Err("SSHSIG namespace or hash mismatch".into());
    }
    if sig.pubkey.key_bytes != enrolled.key_bytes || sig.pubkey.application != enrolled.application {
        return Err("SSHSIG key does not match enrolled FIDO2 authority key".into());
    }
    if (sig.flags & FIDO_FLAG_UP) == 0 {
        return Err("FIDO2 User Presence (physical touch) flag missing".into());
    }
    if enrolled.verify_required && (sig.flags & FIDO_FLAG_UV) == 0 {
        return Err("FIDO2 User Verification flag required by enrollment".into());
    }
    if sig.counter <= min_counter_exclusive {
        return Err("FIDO2 signature counter rollback or replay rejected".into());
    }

    let mut signed_data = Vec::with_capacity(128);
    signed_data.extend_from_slice(b"SSHSIG");
    push_ssh_str(&mut signed_data, SSHSIG_NAMESPACE.as_bytes())?;
    push_ssh_str(&mut signed_data, b"")?;
    push_ssh_str(&mut signed_data, b"sha512")?;
    push_ssh_str(&mut signed_data, &Sha512::digest(challenge_raw.as_bytes()))?;

    let mut auth_msg = Vec::with_capacity(69);
    auth_msg.extend_from_slice(&Sha256::digest(enrolled.application.as_bytes()));
    auth_msg.push(sig.flags);
    auth_msg.extend_from_slice(&sig.counter.to_be_bytes());
    auth_msg.extend_from_slice(&Sha256::digest(&signed_data));

    let vk = VerifyingKey::from_bytes(&enrolled.key_bytes)?;
    if vk.is_weak() {
        return Err("weak FIDO2 authority key".into());
    }
    vk.verify_strict(&auth_msg, &Signature::from_bytes(&sig.signature))?;

    Ok(VerifiedAssertion {
        reason: expected_reason,
        challenge: ch,
        counter: sig.counter,
        flags: sig.flags,
    })
}

/// Load enrolled FIDO2 authority key from `/etc/hearthd/authority.sk.pub` (or `None` if absent).
pub fn load_enrolled_sk_key(path: &str) -> Result<Option<SkPublicKey>> {
    match Path::new(path).symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    let raw = String::from_utf8(trusted(path, 2048)?)?;
    Ok(Some(parse_sk_pubkey(&raw, true)?))
}

fn lock_path_for(state_path: &Path) -> std::path::PathBuf {
    let mut os = state_path.as_os_str().to_os_string();
    os.push(".lock");
    std::path::PathBuf::from(os)
}

fn align_owner_to_parent(path: &Path) {
    // When running as root while hearthd is stopped, preserve non-root directory ownership
    // (e.g. `hearthd:hearthd` on `/var/lib/hearthd`) so User=hearthd never hits EACCES (RC-18).
    let Some(parent) = path.parent() else {
        return;
    };
    let Ok(pmeta) = fs::metadata(parent) else {
        return;
    };
    let (puid, pgid) = (pmeta.uid(), pmeta.gid());
    if puid != 0 {
        let _ = std::os::unix::fs::chown(path, Some(puid), Some(pgid));
    }
}

/// Acquire an exclusive advisory `flock` (`File::lock`, zero unsafe) guarding
/// `load_counter_state -> verify_fido2_assertion -> commit_counter_state`.
pub fn lock_counter_state(state_path: &Path) -> Result<fs::File> {
    if let Some(parent) = state_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let lock_path = lock_path_for(state_path);
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&lock_path)?;
    let meta = lock_file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err("unsafe authority counter lock file".into());
    }
    lock_file.set_permissions(fs::Permissions::from_mode(0o600))?;
    align_owner_to_parent(&lock_path);
    // Exclusive advisory flock(LOCK_EX) via Rust std File::lock() (zero unsafe).
    lock_file.lock()?;
    Ok(lock_file)
}

/// Atomically serialize `load_counter_state -> verify_fido2_assertion -> commit_counter_state`
/// under an exclusive `flock` when `commit == true`, or perform a pure read-only pre-check
/// without touching `.lock` when `commit == false` (preventing root/`User=hearthd` `EACCES`, RC-18).
#[allow(clippy::too_many_arguments)]
pub fn verify_and_commit_fido2_assertion(
    state_path: &Path,
    challenge_raw: &str,
    sshsig_armored: &str,
    enrolled: &SkPublicKey,
    expected_boot_id: &str,
    expected_domain: &str,
    expected_reason: Reason,
    expected_target_digest: &str,
    now_boot_ns: u64,
    commit: bool,
) -> Result<VerifiedAssertion> {
    let lock = if commit {
        Some(lock_counter_state(state_path)?)
    } else {
        None
    };
    let mut state = load_counter_state(state_path, expected_boot_id, now_boot_ns)?;
    let verified = verify_fido2_assertion(
        challenge_raw,
        sshsig_armored,
        enrolled,
        expected_boot_id,
        expected_domain,
        expected_reason,
        expected_target_digest,
        now_boot_ns,
        state.last_counter,
        |nonce| state.consumed_nonces.iter().any(|(n, _)| n == nonce),
    )?;
    if commit {
        commit_counter_state(
            state_path,
            &mut state,
            verified.counter,
            &verified.challenge.nonce,
            verified.challenge.exp_boot_ns,
            now_boot_ns,
        )?;
        align_owner_to_parent(state_path);
    }
    if let Some(lock_file) = lock {
        let _ = lock_file.unlock();
    }
    Ok(verified)
}

/// Load monotonic counter and consumed nonce state from disk (returning default if absent).
pub fn load_counter_state(path: &Path, current_boot_id: &str, now_boot_ns: u64) -> Result<CounterState> {
    let raw = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => {
            let meta = file.metadata()?;
            if !meta.is_file() || meta.nlink() != 1 || meta.len() > 65536 {
                return Err("unsafe authority counter state file".into());
            }
            let mut text = String::new();
            file.take(65537).read_to_string(&mut text)?;
            text
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(CounterState {
                boot_id: current_boot_id.to_owned(),
                last_counter: 0,
                consumed_nonces: Vec::new(),
            });
        }
        Err(e) => return Err(e.into()),
    };

    let mut lines = raw.lines();
    let header = lines.next().ok_or("empty counter state")?;
    let parts: Vec<&str> = header.split(' ').collect();
    let ["v1", bid, ctr_str] = parts.as_slice() else {
        return Err("corrupt authority counter state".into());
    };
    let last_counter = ctr_str.parse::<u32>()?;
    let mut consumed = Vec::new();
    if *bid == current_boot_id {
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let Some((nonce, exp_s)) = line.split_once(' ') else {
                return Err("corrupt nonce row in authority state".into());
            };
            let exp_ns = exp_s.parse::<u64>()?;
            if exp_ns > now_boot_ns && valid_token(nonce, 128) {
                consumed.push((nonce.to_owned(), exp_ns));
            }
        }
    }
    Ok(CounterState {
        boot_id: current_boot_id.to_owned(),
        last_counter,
        consumed_nonces: consumed,
    })
}

/// Atomically persist updated monotonic counter and consumed nonces with `sync_all`.
pub fn commit_counter_state(
    path: &Path,
    state: &mut CounterState,
    new_counter: u32,
    nonce: &str,
    exp_boot_ns: u64,
    now_boot_ns: u64,
) -> Result<()> {
    if new_counter <= state.last_counter {
        return Err("refusing non-monotonic counter commit".into());
    }
    state.last_counter = new_counter;
    state.consumed_nonces.retain(|(_, exp)| *exp > now_boot_ns);
    if state.consumed_nonces.len() >= MAX_STATE_NONCES {
        let drop_n = state.consumed_nonces.len() - MAX_STATE_NONCES + 1;
        state.consumed_nonces.drain(..drop_n);
    }
    state.consumed_nonces.push((nonce.to_owned(), exp_boot_ns));

    let mut body = format!("v1 {} {}\n", state.boot_id, state.last_counter);
    for (n, exp) in &state.consumed_nonces {
        body.push_str(n);
        body.push(' ');
        body.push_str(&exp.to_string());
        body.push('\n');
    }
    let mut tmp = path.with_extension(format!("tmp.{}.{}", std::process::id(), new_counter));
    let mut file = match fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&tmp)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            tmp = path.with_extension(format!(
                "tmp.{}.{}.{}",
                std::process::id(),
                new_counter,
                now_boot_ns
            ));
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .mode(0o600)
                .open(&tmp)?
        }
        Err(e) => return Err(e.into()),
    };
    file.write_all(body.as_bytes())?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn test_nonce() -> Result<String> {
        let mut buf = [0u8; 16];
        let mut f = fs::File::open("/dev/urandom")?;
        std::io::Read::read_exact(&mut f, &mut buf)?;
        Ok(hex::encode(buf))
    }

    fn test_signing_key() -> Result<SigningKey> {
        let mut seed = [0u8; 32];
        let mut f = fs::File::open("/dev/urandom")?;
        std::io::Read::read_exact(&mut f, &mut seed)?;
        Ok(SigningKey::from_bytes(&seed))
    }

    fn encode_b64(data: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b0 = *chunk.first().unwrap_or(&0);
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
            let idx = |shift: u32| -> char {
                let i = ((n >> shift) & 0x3f) as usize;
                char::from(*TABLE.get(i).unwrap_or(&b'A'))
            };
            out.push(idx(18));
            out.push(idx(12));
            out.push(if chunk.len() > 1 { idx(6) } else { '=' });
            out.push(if chunk.len() > 2 { idx(0) } else { '=' });
        }
        out
    }

    fn make_sk_sshsig(
        sk: &SigningKey,
        app: &str,
        namespace: &str,
        challenge: &str,
        flags: u8,
        counter: u32,
    ) -> Result<(String, String)> {
        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(b"SSHSIG");
        push_ssh_str(&mut signed_data, namespace.as_bytes())?;
        push_ssh_str(&mut signed_data, b"")?;
        push_ssh_str(&mut signed_data, b"sha512")?;
        push_ssh_str(&mut signed_data, &Sha512::digest(challenge.as_bytes()))?;

        let mut auth_msg = Vec::new();
        auth_msg.extend_from_slice(&Sha256::digest(app.as_bytes()));
        auth_msg.push(flags);
        auth_msg.extend_from_slice(&counter.to_be_bytes());
        auth_msg.extend_from_slice(&Sha256::digest(&signed_data));
        let raw_sig = sk.sign(&auth_msg).to_bytes();

        let mut pub_blob = Vec::new();
        push_ssh_str(&mut pub_blob, SK_ED25519_TYPE.as_bytes())?;
        push_ssh_str(&mut pub_blob, &sk.verifying_key().to_bytes())?;
        push_ssh_str(&mut pub_blob, app.as_bytes())?;

        let mut sig_blob = Vec::new();
        push_ssh_str(&mut sig_blob, SK_ED25519_TYPE.as_bytes())?;
        push_ssh_str(&mut sig_blob, &raw_sig)?;
        sig_blob.push(flags);
        sig_blob.extend_from_slice(&counter.to_be_bytes());

        let mut sshsig = Vec::new();
        sshsig.extend_from_slice(b"SSHSIG");
        sshsig.extend_from_slice(&1u32.to_be_bytes());
        push_ssh_str(&mut sshsig, &pub_blob)?;
        push_ssh_str(&mut sshsig, namespace.as_bytes())?;
        push_ssh_str(&mut sshsig, b"")?;
        push_ssh_str(&mut sshsig, b"sha512")?;
        push_ssh_str(&mut sshsig, &sig_blob)?;

        let pub_line = format!("{SK_ED25519_TYPE} {} test@hearthav\n", encode_b64(&pub_blob));
        let armor = format!(
            "-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n",
            encode_b64(&sshsig)
        );
        Ok((pub_line, armor))
    }

    #[test]
    fn exact_approvals_expire_and_cannot_cross_boot_or_target() -> Result<()> {
        let sk = test_signing_key()?;
        let key = hex::encode(sk.verifying_key().to_bytes());
        let current = "1".repeat(64);
        let next = "2".repeat(64);
        let body = format!("hearth-upgrade-v1 boot {current} {next} 100 220\n");
        let record = format!(
            "{body}{}\n",
            hex::encode(sk.sign(body.as_bytes()).to_bytes())
        );
        assert_eq!(verify(&record, &key, &current, "boot", 218)?.after, next);
        let removal = body.replace(&next, "absent");
        let signed_removal = format!(
            "{removal}{}\n",
            hex::encode(sk.sign(removal.as_bytes()).to_bytes())
        );
        assert_eq!(
            verify(&signed_removal, &key, &current, "boot", 117)?.after,
            "absent"
        );
        assert!(verify(
            &record.replace(&next, "absent"),
            &key,
            &current,
            "boot",
            117
        )
        .is_err());
        let upper = format!(
            "{body}{}\n",
            hex::encode_upper(sk.sign(body.as_bytes()).to_bytes())
        );
        assert!(verify(&upper, &key, &current, "boot", 110).is_err());
        assert!(verify(&record, &key.to_uppercase(), &current, "boot", 110).is_err());
        for t in [99, 219, 220, u64::MAX] {
            assert!(verify(&record, &key, &current, "boot", t).is_err());
        }
        assert!(verify(&record, &key, &current, "other", 110).is_err());
        assert!(verify(&record, &key, &next, "boot", 110).is_err());
        assert!(verify(
            &record.replace(&next, &"3".repeat(64)),
            &key,
            &current,
            "boot",
            110
        )
        .is_err());
        assert!(verify(&record, &"00".repeat(32), &current, "boot", 110).is_err());
        for (n, _) in record.char_indices() {
            assert!(verify(record.get(..n).ok_or("short")?, &key, &current, "boot", 110).is_err())
        }
        Ok(())
    }

    #[test]
    fn fido2_sshsig_enforces_up_uv_monotonic_counter_nonce_and_window() -> Result<()> {
        let sk = test_signing_key()?;
        let nonce1 = test_nonce()?;
        let mut nonce2 = test_nonce()?;
        while nonce2 == nonce1 {
            nonce2 = test_nonce()?;
        }
        let digest = "a".repeat(64);
        let now_ns = 100 * 1_000_000_000u64;
        let exp_ns = now_ns + 60 * 1_000_000_000;
        let challenge = format_authority_challenge(
            "boot-uuid-1",
            "unlock",
            "maintenance",
            &digest,
            &nonce1,
            exp_ns,
        )?;
        let (pub_line, sig) = make_sk_sshsig(
            &sk,
            "ssh:hearthav",
            SSHSIG_NAMESPACE,
            &challenge,
            FIDO_FLAG_UP | FIDO_FLAG_UV,
            10,
        )?;
        let enrolled = parse_sk_pubkey(&pub_line, true)?;

        // Valid assertion passes.
        let ok = verify_fido2_assertion(
            &challenge,
            &sig,
            &enrolled,
            "boot-uuid-1",
            "unlock",
            Reason::Maintenance,
            &digest,
            now_ns,
            9,
            |_| false,
        )?;
        assert_eq!(ok.counter, 10);
        assert_eq!(ok.reason, Reason::Maintenance);

        // Missing UP (flags=0x00 or UV-only 0x04) fails closed!
        let (_, no_up_sig) = make_sk_sshsig(&sk, "ssh:hearthav", SSHSIG_NAMESPACE, &challenge, FIDO_FLAG_UV, 11)?;
        assert!(verify_fido2_assertion(
            &challenge, &no_up_sig, &enrolled, "boot-uuid-1", "unlock", Reason::Maintenance, &digest, now_ns, 10, |_| false
        ).is_err());

        // Missing UV when verify_required=true fails closed, passes when verify_required=false.
        let (_, up_only_sig) = make_sk_sshsig(&sk, "ssh:hearthav", SSHSIG_NAMESPACE, &challenge, FIDO_FLAG_UP, 12)?;
        assert!(verify_fido2_assertion(
            &challenge, &up_only_sig, &enrolled, "boot-uuid-1", "unlock", Reason::Maintenance, &digest, now_ns, 10, |_| false
        ).is_err());
        let enrolled_no_uv = parse_sk_pubkey(&pub_line, false)?;
        assert!(verify_fido2_assertion(
            &challenge, &up_only_sig, &enrolled_no_uv, "boot-uuid-1", "unlock", Reason::Maintenance, &digest, now_ns, 10, |_| false
        ).is_ok());

        // Counter rollback and equal replay fail closed!
        for min_ctr in [10u32, 11u32] {
            assert!(verify_fido2_assertion(
                &challenge, &sig, &enrolled, "boot-uuid-1", "unlock", Reason::Maintenance, &digest, now_ns, min_ctr, |_| false
            ).is_err());
        }

        // Single-use nonce replay fails closed!
        assert!(verify_fido2_assertion(
            &challenge, &sig, &enrolled, "boot-uuid-1", "unlock", Reason::Maintenance, &digest, now_ns, 9, |_| true
        ).is_err());

        // Wrong boot_id, wrong reason, wrong target_digest, expired, or TTL > 120s fail closed!
        assert!(verify_fido2_assertion(
            &challenge, &sig, &enrolled, "boot-uuid-2", "unlock", Reason::Maintenance, &digest, now_ns, 9, |_| false
        ).is_err());
        assert!(verify_fido2_assertion(
            &challenge, &sig, &enrolled, "boot-uuid-1", "unlock", Reason::Policy, &digest, now_ns, 9, |_| false
        ).is_err());
        assert!(verify_fido2_assertion(
            &challenge, &sig, &enrolled, "boot-uuid-1", "unlock", Reason::Maintenance, &"b".repeat(64), now_ns, 9, |_| false
        ).is_err());
        assert!(verify_fido2_assertion(
            &challenge, &sig, &enrolled, "boot-uuid-1", "unlock", Reason::Maintenance, &digest, exp_ns, 9, |_| false
        ).is_err());
        let too_long = format_authority_challenge(
            "boot-uuid-1", "unlock", "maintenance", &digest, &nonce1, now_ns + 121 * 1_000_000_000
        )?;
        let (_, long_sig) = make_sk_sshsig(&sk, "ssh:hearthav", SSHSIG_NAMESPACE, &too_long, FIDO_FLAG_UP | FIDO_FLAG_UV, 15)?;
        assert!(verify_fido2_assertion(
            &too_long, &long_sig, &enrolled, "boot-uuid-1", "unlock", Reason::Maintenance, &digest, now_ns, 9, |_| false
        ).is_err());

        // Atomic counter state persistence & rollback prevention.
        let path = std::env::temp_dir().join(format!("hearth-trust-state-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let mut st = load_counter_state(&path, "boot-uuid-1", now_ns)?;
        assert_eq!(st.last_counter, 0);
        commit_counter_state(&path, &mut st, 10, &nonce1, exp_ns, now_ns)?;
        assert!(commit_counter_state(&path, &mut st, 10, &nonce2, exp_ns, now_ns).is_err());
        let reloaded = load_counter_state(&path, "boot-uuid-1", now_ns)?;
        assert_eq!(reloaded.last_counter, 10);
        assert!(reloaded.consumed_nonces.iter().any(|(n, _)| n == &nonce1));
        let _ = fs::remove_file(&path);
        Ok(())
    }

    #[test]
    fn base64_and_proc_uptime_validation() -> Result<()> {
        assert_eq!(decode_base64("SGVsbG8=")?, b"Hello");
        assert_eq!(decode_base64("YQ==")?, b"a");
        assert_eq!(decode_base64("YWI=")?, b"ab");
        for bad in ["", "A", "A===", "SGVsbG9=", "SGVsbG8!", "YQ==YQ=="] {
            assert!(decode_base64(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_proc_uptime("12345.67 99999.00\n")?, (12345, 670_000_000));
        assert!(seconds()? > 0);
        assert!(boottime_ns()? > 0);
        Ok(())
    }

    #[test]
    fn published_accepts_signed_fido2_unlock_polkit_unlock_and_serializes_flock() -> Result<()> {
        let sk = test_signing_key()?;
        let nonce1 = test_nonce()?;
        let mut nonce2 = test_nonce()?;
        while nonce2 == nonce1 {
            nonce2 = test_nonce()?;
        }
        let bid = "boot-rc07-uuid";
        let now_secs = 500u64;
        let now_ns = now_secs * 1_000_000_000;
        let end_secs = now_secs + 60;
        let exp_ns = end_secs * 1_000_000_000;
        let digest = unlock_target_digest(Reason::Maintenance);
        let challenge = format_authority_challenge(
            bid,
            "unlock",
            "maintenance",
            &digest,
            &nonce1,
            exp_ns,
        )?;
        let (pub_line, sig) = make_sk_sshsig(
            &sk,
            "ssh:hearthav",
            SSHSIG_NAMESPACE,
            &challenge,
            FIDO_FLAG_UP | FIDO_FLAG_UV,
            7,
        )?;
        let enrolled = parse_sk_pubkey(&pub_line, true)?;
        let record = format_fido2_unlock_record(
            bid,
            Reason::Maintenance,
            7,
            now_secs,
            end_secs,
            &challenge,
            &sig,
        )?;

        let state_path = std::env::temp_dir().join(format!(
            "hearth-trust-rc07-state-{}",
            std::process::id()
        ));
        let _ = fs::remove_file(&state_path);
        let _ = fs::remove_file(lock_path_for(&state_path));

        // 1. Valid signed FIDO2 unlock record accepted by hearth-trust & advances counter to 7.
        let tr = verify_published_str(
            &record,
            None,
            None,
            Some(&enrolled),
            &state_path,
            bid,
            now_secs,
            now_ns,
            true,
            false,
        )?;
        assert_eq!(tr.start, now_secs);
        assert_eq!(tr.end, end_secs);
        assert!(tr.after.contains("counter:7"));

        // 2. Replaying the exact same signed record fails closed (counter <= 7 & nonce consumed)!
        assert!(verify_published_str(
            &record,
            None,
            None,
            Some(&enrolled),
            &state_path,
            bid,
            now_secs,
            now_ns,
            true,
            false,
        )
        .is_err());

        // 3. Concurrent flock serialization race test: 4 threads racing on counter=8 -> exactly 1 wins!
        let ch2 = format_authority_challenge(
            bid,
            "unlock",
            "maintenance",
            &digest,
            &nonce2,
            exp_ns,
        )?;
        let (_, sig2) = make_sk_sshsig(
            &sk,
            "ssh:hearthav",
            SSHSIG_NAMESPACE,
            &ch2,
            FIDO_FLAG_UP | FIDO_FLAG_UV,
            8,
        )?;
        let rec2 = format_fido2_unlock_record(
            bid,
            Reason::Maintenance,
            8,
            now_secs,
            end_secs,
            &ch2,
            &sig2,
        )?;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let b = barrier.clone();
            let rec_c = rec2.clone();
            let en_c = enrolled.clone();
            let st_c = state_path.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                verify_published_str(
                    &rec_c,
                    None,
                    None,
                    Some(&en_c),
                    &st_c,
                    bid,
                    now_secs,
                    now_ns,
                    true,
                    false,
                )
                .is_ok()
            }));
        }
        let wins = handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .filter(|&ok| ok)
            .count();
        assert_eq!(wins, 1, "flock must allow exactly 1 concurrent FIDO2 commit");

        // 4. Polkit unlock accepted ONLY when unenrolled + root-verified, NEVER when FIDO2 is enrolled!
        let pk_rec = format_polkit_unlock_record(bid, Reason::Policy, now_secs, end_secs)?;
        assert!(verify_published_str(
            &pk_rec,
            None,
            None,
            Some(&enrolled),
            &state_path,
            bid,
            now_secs,
            now_ns,
            false,
            true,
        )
        .is_err());
        assert!(verify_published_str(
            &pk_rec,
            None,
            None,
            None,
            &state_path,
            bid,
            now_secs,
            now_ns,
            false,
            false,
        )
        .is_err());
        let pk_tr = verify_published_str(
            &pk_rec,
            None,
            None,
            None,
            &state_path,
            bid,
            now_secs,
            now_ns,
            false,
            true,
        )?;
        assert_eq!(pk_tr.after, "unlock:policy");

        let _ = fs::remove_file(&state_path);
        let _ = fs::remove_file(lock_path_for(&state_path));
        Ok(())
    }

    #[test]
    fn rc18_readonly_precheck_never_creates_lock_file() -> Result<()> {
        let sk_priv = test_signing_key()?;
        let nonce = test_nonce()?;
        let bid = "66666666-6666-4666-8666-666666666666";
        let now_ns = 120_000_000_000u64;
        let target = hex::encode(Sha256::digest(b"unlock:maintenance"));
        let challenge = format_authority_challenge(
            bid,
            "unlock",
            "maintenance",
            &target,
            &nonce,
            now_ns + 60_000_000_000,
        )?;
        let (pub_line, sshsig) = make_sk_sshsig(
            &sk_priv,
            "ssh:hearthav-rc18",
            SSHSIG_NAMESPACE,
            &challenge,
            0x05,
            7,
        )?;
        let sk_pub = parse_sk_pubkey(&pub_line, true)?;
        let state_path = std::env::temp_dir().join(format!(
            "hearth-rc18-state-{}.txt",
            std::process::id()
        ));
        let lock_path = lock_path_for(&state_path);
        let _ = fs::remove_file(&state_path);
        let _ = fs::remove_file(&lock_path);

        // commit=false MUST NOT create `.lock` or state file (prevents root/User=hearthd EACCES)
        let v = verify_and_commit_fido2_assertion(
            &state_path,
            &challenge,
            &sshsig,
            &sk_pub,
            bid,
            "unlock",
            Reason::Maintenance,
            &target,
            now_ns,
            false,
        )?;
        assert_eq!(v.counter, 7);
        assert!(!lock_path.exists(), "commit=false must never create .lock");
        assert!(!state_path.exists(), "commit=false must never create state file");
        Ok(())
    }

    #[test]
    fn polkit_unlock_rejected_when_upgrade_key_is_enrolled() -> Result<()> {
        let bid = "boot-upgrade-key-polkit-1";
        let now_secs = 2_000u64;
        let end_secs = now_secs + 120;
        let now_ns = now_secs * 1_000_000_000;
        let pk_rec = format_polkit_unlock_record(bid, Reason::Upgrade, now_secs, end_secs)?;
        let st = std::env::temp_dir().join(format!(
            "hearth-trust-c2-state-{}",
            std::process::id()
        ));
        let upgrade_pub = hex::encode(test_signing_key()?.verifying_key().to_bytes());
        let err = verify_published_str(
            &pk_rec,
            Some(upgrade_pub.as_str()),
            None,
            None,
            &st,
            bid,
            now_secs + 5,
            now_ns + 5_000_000_000,
            false,
            true,
        )
        .err()
        .ok_or("Polkit unlock must fail when offline upgrade key is enrolled")?;
        assert!(
            err.to_string().contains("upgrade key"),
            "unexpected error: {err}"
        );
        // Existing unenrolled root-verified path still works.
        let ok = verify_published_str(
            &pk_rec,
            None,
            None,
            None,
            &st,
            bid,
            now_secs + 5,
            now_ns + 5_000_000_000,
            false,
            true,
        )?;
        assert_eq!(ok.after, "unlock:upgrade");

        let tmp_key = std::env::temp_dir().join(format!(
            "hearth-trust-c2-upgrade-pub-{}",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp_key);
        assert!(!key_file_present(&tmp_key));
        fs::write(&tmp_key, b"dummy\n")?;
        assert!(key_file_present(&tmp_key));
        let _ = fs::remove_file(&tmp_key);
        Ok(())
    }
}
