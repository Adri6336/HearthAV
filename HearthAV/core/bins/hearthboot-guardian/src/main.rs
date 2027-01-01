// SPDX-License-Identifier: GPL-2.0-only
//! CLI entrypoint for `hearthboot-guardian`.
//!
//! Usage:
//!   hearthboot-guardian --disk IMAGE [--tpm-ctx FILE] [--live-snap FILE]
//!       [--prev-baseline FILE] [--live-verify-key-hex HEX | --live-verify-key-file FILE]
//!       [--expected-release VER] [--require-live-snap] [--hearth-recovery-service FILE]
//!       [--hearth-recovery-main-rs FILE] [--export-v-off FILE]
//!       [--json-out FILE] [--compact]
//!
//! Exit codes:
//!   0 -> CLEAN (0 findings, 0 gaps)
//!   1 -> Findings detected (CRITICAL_COMPROMISE | HIGH_RISK | SUSPICIOUS; incomplete/gaps still reported!)
//!   2 -> INCOMPLETE_GAP with no compromise findings, or fatal operational error

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use hearthboot_guardian::stage5::render_canonical_rfc8259_json;
use hearthboot_guardian::{run_guardian_scan, GuardianConfig};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const MAX_VERIFY_KEY_FILE_BYTES: u64 = 4096;

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const O_NOFOLLOW_NONBLOCK: i32 = 0x100000 | 0x800;
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW_NONBLOCK: i32 = 0x20000 | 0x800;

fn write_nofollow(path: &Path, content: &str) -> std::io::Result<()> {
    let mut f = OpenOptions::new().write(true).create(true).truncate(true).custom_flags(O_NOFOLLOW_NONBLOCK).open(path)?;
    f.write_all(content.as_bytes())
}

fn read_verify_key_file(path: &Path) -> Result<Vec<u8>, String> {
    let mut opts = OpenOptions::new();
    opts.read(true).custom_flags(O_NOFOLLOW_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| format!("failed to open --live-verify-key-file '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat --live-verify-key-file '{}': {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "--live-verify-key-file '{}' must be a regular file",
            path.display()
        ));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(format!(
            "--live-verify-key-file '{}' must not be group/world accessible (got mode {:04o})",
            path.display(),
            meta.mode() & 0o777
        ));
    }
    if meta.len() == 0 || meta.len() > MAX_VERIFY_KEY_FILE_BYTES {
        return Err(format!(
            "--live-verify-key-file '{}' size must be 1..={MAX_VERIFY_KEY_FILE_BYTES} bytes",
            path.display()
        ));
    }
    let mut raw = String::new();
    file.take(MAX_VERIFY_KEY_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("failed to read --live-verify-key-file '{}': {e}", path.display()))?;
    if (raw.len() as u64) > MAX_VERIFY_KEY_FILE_BYTES {
        return Err(format!(
            "--live-verify-key-file '{}' exceeds {MAX_VERIFY_KEY_FILE_BYTES} bytes",
            path.display()
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--live-verify-key-file is empty".to_string());
    }
    hex::decode(trimmed).map_err(|e| format!("invalid hex in --live-verify-key-file: {e}"))
}

struct CliArgs {
    config: GuardianConfig,
    json_out: Option<PathBuf>,
    export_v_off_path: Option<PathBuf>,
    compact: bool,
}

fn print_usage() {
    let _ = writeln!(
        std::io::stderr(),
        "Usage: hearthboot-guardian --disk IMAGE [--tpm-ctx FILE | --tpm-device PATH [--tpm-policy FILE] [--tpm-latch]] \
         [--live-snap FILE] [--prev-baseline FILE] [--live-verify-key-hex HEX | --live-verify-key-file FILE] \
         [--expected-release VER] [--require-live-snap] [--efivars-dir PATH] \
         [--apt-anchor-dir PATH --apt-keyring FILE] [--hearth-recovery-service FILE] \
         [--hearth-recovery-main-rs FILE] [--export-v-off FILE] [--json-out FILE] [--compact]"
    );
}

fn parse_args() -> Result<Option<CliArgs>, String> {
    let args: Vec<String> = std::env::args().collect();
    let mut disk_path: Option<PathBuf> = None;
    let mut tpm_ctx_path: Option<PathBuf> = None;
    let mut tpm_device_path: Option<PathBuf> = None;
    let mut tpm_policy_path: Option<PathBuf> = None;
    let mut tpm_latch_pcr11 = false;
    let mut live_snap_path: Option<PathBuf> = None;
    let mut prev_baseline_path: Option<PathBuf> = None;
    let mut live_verify_key: Option<Vec<u8>> = None;
    let mut expected_release: Option<String> = None;
    let mut require_live_snapshot = false;
    let mut hearth_recovery_service_path: Option<PathBuf> = None;
    let mut hearth_recovery_main_rs_path: Option<PathBuf> = None;
    let mut efivars_dir: Option<PathBuf> = None;
    let mut apt_anchor_dir: Option<PathBuf> = None;
    let mut apt_keyring_path: Option<PathBuf> = None;
    let mut export_v_off_path: Option<PathBuf> = None;
    let mut json_out: Option<PathBuf> = None;
    let mut compact = false;

    let mut i = 1usize;
    while i < args.len() {
        let Some(flag) = args.get(i).map(String::as_str) else {
            break;
        };
        let next_val = |idx: &mut usize, name: &str| -> Result<String, String> {
            *idx = idx.saturating_add(1);
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {name}"))
        };

        match flag {
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "-V" | "--version" => {
                let _ = writeln!(
                    std::io::stdout(),
                    "hearthboot-guardian {}",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(None);
            }
            "--disk" => {
                disk_path = Some(PathBuf::from(next_val(&mut i, "--disk")?));
            }
            "--tpm-ctx" => {
                tpm_ctx_path = Some(PathBuf::from(next_val(&mut i, "--tpm-ctx")?));
            }
            "--tpm-device" => {
                tpm_device_path = Some(PathBuf::from(next_val(&mut i, "--tpm-device")?));
            }
            "--tpm-policy" => {
                tpm_policy_path = Some(PathBuf::from(next_val(&mut i, "--tpm-policy")?));
            }
            "--tpm-latch" => {
                tpm_latch_pcr11 = true;
            }
            "--live-snap" => {
                live_snap_path = Some(PathBuf::from(next_val(&mut i, "--live-snap")?));
            }
            "--prev-baseline" => {
                prev_baseline_path = Some(PathBuf::from(next_val(&mut i, "--prev-baseline")?));
            }
            "--live-verify-key-hex" => {
                if live_verify_key.is_some() {
                    return Err(
                        "--live-verify-key-hex and --live-verify-key-file are mutually exclusive"
                            .to_string(),
                    );
                }
                let raw_hex = next_val(&mut i, "--live-verify-key-hex")?;
                let bytes = hex::decode(raw_hex.trim())
                    .map_err(|e| format!("invalid --live-verify-key-hex: {e}"))?;
                live_verify_key = Some(bytes);
            }
            "--live-verify-key-file" => {
                if live_verify_key.is_some() {
                    return Err(
                        "--live-verify-key-hex and --live-verify-key-file are mutually exclusive"
                            .to_string(),
                    );
                }
                let key_path = PathBuf::from(next_val(&mut i, "--live-verify-key-file")?);
                let bytes = read_verify_key_file(&key_path)?;
                live_verify_key = Some(bytes);
            }
            "--expected-release" => {
                expected_release = Some(next_val(&mut i, "--expected-release")?);
            }
            "--require-live-snap" => {
                require_live_snapshot = true;
            }
            "--hearth-recovery-service" => {
                hearth_recovery_service_path = Some(PathBuf::from(next_val(
                    &mut i,
                    "--hearth-recovery-service",
                )?));
            }
            "--hearth-recovery-main-rs" => {
                hearth_recovery_main_rs_path = Some(PathBuf::from(next_val(
                    &mut i,
                    "--hearth-recovery-main-rs",
                )?));
            }
            "--efivars-dir" => {
                efivars_dir = Some(PathBuf::from(next_val(&mut i, "--efivars-dir")?));
            }
            "--apt-anchor-dir" => {
                apt_anchor_dir = Some(PathBuf::from(next_val(&mut i, "--apt-anchor-dir")?));
            }
            "--apt-keyring" => {
                apt_keyring_path = Some(PathBuf::from(next_val(&mut i, "--apt-keyring")?));
            }
            "--export-v-off" => {
                export_v_off_path = Some(PathBuf::from(next_val(&mut i, "--export-v-off")?));
            }
            "--json-out" => {
                json_out = Some(PathBuf::from(next_val(&mut i, "--json-out")?));
            }
            "--compact" => {
                compact = true;
            }
            other => {
                return Err(format!("unrecognized argument: {other}"));
            }
        }
        i = i.saturating_add(1);
    }

    let Some(disk_path) = disk_path else {
        return Err("missing required argument: --disk IMAGE".to_string());
    };

    if tpm_ctx_path.is_some()
        && (tpm_device_path.is_some() || tpm_policy_path.is_some() || tpm_latch_pcr11)
    {
        return Err(
            "--tpm-ctx is mutually exclusive with --tpm-device, --tpm-policy, and --tpm-latch"
                .to_string(),
        );
    }
    if tpm_device_path.is_none() && (tpm_policy_path.is_some() || tpm_latch_pcr11) {
        return Err("--tpm-policy and --tpm-latch require --tpm-device PATH".to_string());
    }

    Ok(Some(CliArgs {
        config: GuardianConfig {
            disk_path,
            tpm_ctx_path,
            tpm_device_path,
            tpm_policy_path,
            tpm_latch_pcr11,
            live_snap_path,
            prev_baseline_path,
            live_verify_key,
            expected_release,
            require_live_snapshot,
            hearth_recovery_service_path,
            hearth_recovery_main_rs_path,
            efivars_dir,
            apt_anchor_dir,
            apt_keyring_path,
            export_v_off: export_v_off_path.is_some(),
        },
        json_out,
        export_v_off_path,
        compact,
    }))
}

fn main() -> ExitCode {
    let parsed = match parse_args() {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            let _ = writeln!(std::io::stderr(), "error: {msg}");
            print_usage();
            return ExitCode::from(2);
        }
    };

    let output = run_guardian_scan(&parsed.config);

    if let (Some(voff_path), Some(voff)) = (&parsed.export_v_off_path, &output.v_off_export) {
        match render_canonical_rfc8259_json(voff, parsed.compact) {
            Ok(rendered) => {
                if let Err(err) = write_nofollow(voff_path, &format!("{rendered}\n")) {
                    let _ = writeln!(
                        std::io::stderr(),
                        "error writing --export-v-off '{}': {err}",
                        voff_path.display()
                    );
                    return ExitCode::from(2);
                }
            }
            Err(err) => {
                let _ = writeln!(std::io::stderr(), "error serializing V_off JSON: {err}");
                return ExitCode::from(2);
            }
        }
    }

    let rendered = match render_canonical_rfc8259_json(&output.report, parsed.compact) {
        Ok(s) => s,
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "error serializing report JSON: {err}");
            return ExitCode::from(2);
        }
    };

    if let Some(out_path) = &parsed.json_out {
        if let Err(err) = write_nofollow(out_path, &format!("{rendered}\n")) {
            let _ = writeln!(
                std::io::stderr(),
                "error writing --json-out '{}': {err}",
                out_path.display()
            );
            return ExitCode::from(2);
        }
    } else if let Err(err) = writeln!(std::io::stdout(), "{rendered}") {
        let _ = writeln!(std::io::stderr(), "error writing stdout: {err}");
        return ExitCode::from(2);
    }

    let code_u8 = u8::try_from(output.report.exit_code).unwrap_or(2);
    ExitCode::from(code_u8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_read_verify_key_file_enforces_mode_bounds_and_hex() {
        let base = std::env::temp_dir().join(format!("hearth_keyfile_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        assert!(std::fs::create_dir_all(&base).is_ok());

        let key_bytes = [0x42u8; 32];
        let hex_key = hex::encode(key_bytes);

        let good = base.join("good.key");
        assert!(std::fs::write(&good, format!("{hex_key}\n")).is_ok());
        assert!(std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o600)).is_ok());
        assert_eq!(read_verify_key_file(&good), Ok(key_bytes.to_vec()));

        // Group/world-readable key file must be rejected.
        let perm_bad = base.join("open.key");
        assert!(std::fs::write(&perm_bad, &hex_key).is_ok());
        assert!(std::fs::set_permissions(&perm_bad, std::fs::Permissions::from_mode(0o644)).is_ok());
        assert!(read_verify_key_file(&perm_bad).is_err());

        // Symlink must be rejected (O_NOFOLLOW).
        let link = base.join("link.key");
        assert!(std::os::unix::fs::symlink(&good, &link).is_ok());
        assert!(read_verify_key_file(&link).is_err());

        // Invalid hex must be rejected.
        let bad_hex = base.join("badhex.key");
        assert!(std::fs::write(&bad_hex, "not-valid-hex").is_ok());
        assert!(std::fs::set_permissions(&bad_hex, std::fs::Permissions::from_mode(0o600)).is_ok());
        assert!(read_verify_key_file(&bad_hex).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }
}
