// SPDX-License-Identifier: GPL-2.0-only
//! Early-boot firewall recovery helper (`CAP_NET_ADMIN`, `#![forbid(unsafe_code)]`).
//!
//! Reads root-owned `/etc/hearthd/firewall` with `O_NOFOLLOW`, honors kernel `hearth.safemode=1`
//! overrides, and restores the last confirmed nftables ruleset before ordinary network traffic starts.
#![forbid(unsafe_code)]
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc64",
        target_arch = "powerpc"
    )
))]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc64",
        target_arch = "powerpc"
    )
)))]
compile_error!("Unsupported target architecture for O_NOFOLLOW");

#[cfg(target_os = "linux")]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(not(target_os = "linux"))]
const O_NONBLOCK: i32 = 0;

const MAX_CONFIG_BYTES: u64 = 4096;
const MAX_CMDLINE_BYTES: u64 = 65536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryAction {
    NoOp,
    Recover,
    SafeMode,
    RecoverManaged { safe: bool },
}

fn parse_safemode_cmdline(cmdline: &str) -> bool {
    cmdline
        .split_ascii_whitespace()
        .any(|token| matches!(token, "avfw.safemode=1" | "hearth.safemode=1"))
}

fn read_cmdline(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)?;
    let mut raw = Vec::new();
    file.take(MAX_CMDLINE_BYTES + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_CMDLINE_BYTES {
        return Err("kernel cmdline exceeds safety bound".into());
    }
    Ok(String::from_utf8(raw)?)
}

/// Pin the firewall configuration file with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`
/// and validate ownership, permissions, type, and size via `fstat` on the same
/// open file descriptor before reading (H-03).
fn read_firewall_config(
    path: &Path,
    required_uid: u32,
) -> Result<Option<bool>, Box<dyn std::error::Error>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let config = file.metadata()?;
    if config.uid() != required_uid
        || config.mode() & 0o022 != 0
        || !config.is_file()
        || config.len() > MAX_CONFIG_BYTES
    {
        return Err("unsafe recovery configuration".into());
    }
    let mut raw = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_CONFIG_BYTES {
        return Err("unsafe recovery configuration".into());
    }
    Ok(Some(std::str::from_utf8(&raw)?.trim() == "enabled"))
}

fn decide_recovery(
    etc_dir: &Path,
    safe: bool,
    local_only: bool,
    managed_boot_enabled: impl FnOnce() -> std::io::Result<bool>,
    required_uid: u32,
) -> Result<RecoveryAction, Box<dyn std::error::Error>> {
    match std::fs::symlink_metadata(etc_dir) {
        Ok(dir) => {
            if dir.uid() != required_uid || dir.mode() & 0o022 != 0 || !dir.is_dir() {
                return Err("unsafe recovery directory".into());
            }
            match std::fs::symlink_metadata(etc_dir.join("managed")) {
                // Even a malformed marker must never authorize permissive recovery.
                Ok(_) => {
                    return Ok(RecoveryAction::RecoverManaged {
                        safe: safe || local_only,
                    })
                }
                Err(e) if e.kind() == ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            // Even if /etc/hearthd was deleted offline, managed enrollment links
            // must force failsafe recovery (H-01/H-02).
            if managed_boot_enabled()? {
                return Ok(RecoveryAction::RecoverManaged { safe: true });
            }
            if local_only {
                return Err("local-only boot requires managed enrollment".into());
            }
            return Ok(RecoveryAction::NoOp);
        }
        Err(e) => return Err(e.into()),
    }
    if managed_boot_enabled()? {
        // The watchdog cannot admit users until the marker is repaired.
        return Ok(RecoveryAction::RecoverManaged { safe: true });
    }
    if local_only {
        return Err("local-only boot requires managed enrollment".into());
    }
    match read_firewall_config(&etc_dir.join("firewall"), required_uid)? {
        Some(true) if safe => Ok(RecoveryAction::SafeMode),
        Some(true) => Ok(RecoveryAction::Recover),
        Some(false) | None => Ok(RecoveryAction::NoOp),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let local_only = match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => false,
        [arg] if arg == "--local-only" => true,
        _ => return Err("expected no argument or --local-only".into()),
    };
    let safe = parse_safemode_cmdline(&read_cmdline(Path::new("/proc/cmdline"))?);
    let state = Path::new("/var/lib/hearthd");
    match decide_recovery(
        Path::new("/etc/hearthd"),
        safe,
        local_only,
        hearth_netlink::managed_boot_enabled,
        0,
    )? {
        RecoveryAction::NoOp => Ok(()),
        RecoveryAction::Recover => Ok(hearth_netlink::recover(state)?),
        RecoveryAction::SafeMode => Ok(hearth_netlink::safe_mode(state)?),
        RecoveryAction::RecoverManaged { safe } => {
            Ok(hearth_netlink::recover_managed(state, safe)?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "hearth-recovery-test-{}-{}-{}",
                std::process::id(),
                label,
                n
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp test dir");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
                .expect("chmod temp test dir");
            Self { path }
        }

        fn uid(&self) -> u32 {
            fs::symlink_metadata(&self.path)
                .expect("stat temp test dir")
                .uid()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn managed_mode_activates_when_firewall_file_is_missing() {
        let dir = TempDir::new("managed-missing-fw");
        let uid = dir.uid();
        let marker = dir.path.join("managed");
        fs::write(&marker, b"enrolled\n").expect("write managed marker");
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o644)).expect("chmod marker");

        // /etc/hearthd/firewall intentionally absent (deleted offline).
        let action = decide_recovery(&dir.path, false, false, || Ok(false), uid)
            .expect("managed mode must activate without firewall file");
        assert_eq!(action, RecoveryAction::RecoverManaged { safe: false });

        let local_action = decide_recovery(&dir.path, false, true, || Ok(false), uid)
            .expect("managed local-only must activate without firewall file");
        assert_eq!(local_action, RecoveryAction::RecoverManaged { safe: true });
    }

    #[test]
    fn managed_boot_links_force_failsafe_when_config_dir_or_firewall_deleted() {
        let dir = TempDir::new("managed-boot-missing-dir");
        let uid = dir.uid();
        let missing = dir.path.join("nonexistent-etc-hearthd");

        // Even when /etc/hearthd and /etc/hearthd/firewall are deleted offline,
        // systemd managed enrollment links force failsafe managed recovery.
        let action = decide_recovery(&missing, false, false, || Ok(true), uid)
            .expect("managed boot link must force failsafe recovery");
        assert_eq!(action, RecoveryAction::RecoverManaged { safe: true });

        // Unmanaged host with missing /etc/hearthd/firewall cleanly no-ops.
        let unmanaged = decide_recovery(&dir.path, false, false, || Ok(false), uid)
            .expect("unmanaged host without firewall file should no-op");
        assert_eq!(unmanaged, RecoveryAction::NoOp);
    }

    #[test]
    fn symlinked_firewall_config_is_refused() {
        let dir = TempDir::new("symlink-fw");
        let uid = dir.uid();
        let target = dir.path.join("real-target");
        fs::write(&target, b"enabled\n").expect("write target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod target");
        let fw = dir.path.join("firewall");
        symlink(&target, &fw).expect("create symlink");

        let err = decide_recovery(&dir.path, false, false, || Ok(false), uid)
            .expect_err("symlinked firewall config must be refused via O_NOFOLLOW");
        assert!(!err.to_string().is_empty());
    }

    #[test]
    fn world_writable_and_group_writable_firewall_config_refused() {
        let dir = TempDir::new("writable-fw");
        let uid = dir.uid();
        let fw = dir.path.join("firewall");
        fs::write(&fw, b"enabled\n").expect("write firewall");

        for mode in [0o666, 0o664, 0o646] {
            fs::set_permissions(&fw, fs::Permissions::from_mode(mode)).expect("chmod firewall");
            let err = decide_recovery(&dir.path, false, false, || Ok(false), uid)
                .expect_err("group/world-writable firewall config must be refused");
            assert!(
                err.to_string().contains("unsafe recovery configuration"),
                "unexpected error for mode {:o}: {}",
                mode,
                err
            );
        }

        // Valid 0o644 config succeeds and activates normal / safe recovery.
        fs::set_permissions(&fw, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert_eq!(
            decide_recovery(&dir.path, false, false, || Ok(false), uid).expect("valid config"),
            RecoveryAction::Recover
        );
        assert_eq!(
            decide_recovery(&dir.path, true, false, || Ok(false), uid).expect("safe config"),
            RecoveryAction::SafeMode
        );
    }

    #[test]
    fn wrong_owner_and_oversized_firewall_config_refused() {
        let dir = TempDir::new("owner-size-fw");
        let uid = dir.uid();
        let fw = dir.path.join("firewall");
        fs::write(&fw, b"enabled\n").expect("write firewall");
        fs::set_permissions(&fw, fs::Permissions::from_mode(0o644)).expect("chmod firewall");

        // Owner mismatch refused on fstat of pinned fd.
        let other_uid = uid.wrapping_add(1);
        assert!(read_firewall_config(&fw, other_uid).is_err());

        // Oversized (> 4096 bytes) firewall config refused.
        fs::write(&fw, vec![b'a'; (MAX_CONFIG_BYTES + 1) as usize]).expect("write oversize");
        assert!(read_firewall_config(&fw, uid).is_err());
    }

    #[test]
    fn safemode_cmdline_parsing() {
        assert!(parse_safemode_cmdline("quiet splash hearth.safemode=1"));
        assert!(parse_safemode_cmdline("avfw.safemode=1"));
        assert!(!parse_safemode_cmdline("quiet splash nothearth.safemode=1"));
    }
}
