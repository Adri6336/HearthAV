// SPDX-License-Identifier: GPL-2.0-only
//! Boot-bound, domain-separated upgrade approval. The signing key stays
//! with the administrator. The daemon only needs the public key.
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub const RECORD: &str = "/run/hearthav-core-transition";
const KEY: &str = "/etc/hearthd/upgrade.pub";
fn trusted(path: &str, limit: u64) -> Result<Vec<u8>> {
    let mut dir = Path::new(path).parent();
    while let Some(p) = dir {
        let meta = p.symlink_metadata()?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err("unsafe parent directory".into());
        }
        dir = p.parent();
    }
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
fn current() -> Result<String> {
    Ok(format!(
        "{:x}",
        Sha256::digest(trusted("/usr/share/doc/hearthav-core/SHA256SUMS", 65536)?)
    ))
}
fn boot() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}
pub fn seconds() -> Result<u64> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes one valid timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut now) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(now.tv_sec.try_into()?)
}
pub fn is_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| matches!(b,b'a'..=b'f'|b'0'..=b'9'))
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
        boot()?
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
    let ["hearth-upgrade-v1", machine, before, after, start, end] = fields.as_slice() else {
        return Err("invalid signed approval".into());
    };
    if *machine != boot
        || *before != current
        || (!is_digest(after) && *after != "absent")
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
pub fn check(raw: &str) -> Result<Transition> {
    let key = String::from_utf8(trusted(KEY, 65)?)?;
    verify(
        raw,
        key.trim_end_matches('\n'),
        &current()?,
        &boot()?,
        seconds()?,
    )
}
pub fn published() -> Result<Transition> {
    check(std::str::from_utf8(&trusted(RECORD, 512)?)?)
}
#[test]
fn exact_approvals_expire_and_cannot_cross_boot_or_target() -> Result<()> {
    use ed25519_dalek::{Signer, SigningKey};
    let sk = SigningKey::from_bytes(&[8; 32]);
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
