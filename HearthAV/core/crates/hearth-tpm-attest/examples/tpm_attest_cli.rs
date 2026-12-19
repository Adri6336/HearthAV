// SPDX-License-Identifier: GPL-2.0-only
//! CLI driver for `hearth-tpm-attest`:
//! - `tpm_attest_cli [--scenario] <h1_scenario_or_tpm_ctx.json>`
//! - `tpm_attest_cli --verify-uki <uki_manifest.json>`
//! - `tpm_attest_cli --audit-recovery <hearth-recovery.service> <main.rs>`

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use hearth_tpm_attest::{
    audit_hearth_recovery_sources, evaluate_h1_json, verify_uki_manifest, UkiManifestInput,
};
use std::env;
use std::fs;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         tpm_attest_cli [--scenario] <scenario.json>\n  \
         tpm_attest_cli --verify-uki <uki_manifest.json>\n  \
         tpm_attest_cli --audit-recovery <hearth-recovery.service> <main.rs>"
    );
}

fn run() -> Result<ExitCode, String> {
    let mut args = env::args().skip(1);
    let Some(first) = args.next() else {
        print_usage();
        return Ok(ExitCode::from(2));
    };

    match first.as_str() {
        "--verify-uki" => {
            let Some(path) = args.next() else {
                print_usage();
                return Ok(ExitCode::from(2));
            };
            let raw = fs::read_to_string(&path).map_err(|e| format!("failed to read {path}: {e}"))?;
            let manifest: UkiManifestInput =
                serde_json::from_str(&raw).map_err(|e| format!("invalid UKI manifest JSON: {e}"))?;
            let report = verify_uki_manifest(&manifest);
            let out = serde_json::to_string_pretty(&report)
                .map_err(|e| format!("JSON serialize failed: {e}"))?;
            println!("{out}");
            Ok(if report.compliant {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        "--audit-recovery" => {
            let Some(svc_path) = args.next() else {
                print_usage();
                return Ok(ExitCode::from(2));
            };
            let Some(rs_path) = args.next() else {
                print_usage();
                return Ok(ExitCode::from(2));
            };
            let svc_text =
                fs::read_to_string(&svc_path).map_err(|e| format!("failed to read {svc_path}: {e}"))?;
            let rs_text =
                fs::read_to_string(&rs_path).map_err(|e| format!("failed to read {rs_path}: {e}"))?;
            let report = audit_hearth_recovery_sources(
                Some(&svc_path),
                Some(&rs_path),
                Some(&svc_text),
                Some(&rs_text),
            );
            let out = serde_json::to_string_pretty(&report)
                .map_err(|e| format!("JSON serialize failed: {e}"))?;
            println!("{out}");
            Ok(if report.audit_pass {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        "--scenario" => {
            let Some(path) = args.next() else {
                print_usage();
                return Ok(ExitCode::from(2));
            };
            run_scenario(&path)
        }
        "-h" | "--help" => {
            print_usage();
            Ok(ExitCode::SUCCESS)
        }
        path => run_scenario(path),
    }
}

fn run_scenario(path: &str) -> Result<ExitCode, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read {path}: {e}"))?;
    let report = evaluate_h1_json(&raw)?;
    let out = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("JSON serialize failed: {e}"))?;
    println!("{out}");
    Ok(if report.exit_code == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}
