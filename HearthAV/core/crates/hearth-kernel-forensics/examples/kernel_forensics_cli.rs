//! CLI runner for `hearth-kernel-forensics` (100% read-only, zero host writes, RFC 8259 JSON).

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use hearth_kernel_forensics::{analyze_artifact_auto, sanitize_str, ENGINE_NAME, SCHEMA_VERSION};
use serde_json::json;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "Usage: kernel_forensics_cli <target> [--mode auto|initramfs|lkm|ebpf|carve|dir] [--rootfs DIR] [--expected-release VER] [--pretty]"
    );
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let mut target: Option<String> = None;
    let mut mode = "auto".to_string();
    let mut rootfs: Option<PathBuf> = None;
    let mut expected_release: Option<String> = None;
    let mut pretty = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--mode" => {
                if let Some(m) = args.next() {
                    mode = m;
                } else {
                    print_usage();
                    return ExitCode::from(2);
                }
            }
            "--rootfs" => {
                if let Some(d) = args.next() {
                    rootfs = Some(PathBuf::from(d));
                } else {
                    print_usage();
                    return ExitCode::from(2);
                }
            }
            "--expected-release" => {
                if let Some(v) = args.next() {
                    expected_release = Some(v);
                } else {
                    print_usage();
                    return ExitCode::from(2);
                }
            }
            "--pretty" => {
                pretty = true;
            }
            "-h" | "--help" => {
                print_usage();
                return ExitCode::from(0);
            }
            other if !other.starts_with('-') && target.is_none() => {
                target = Some(other.to_string());
            }
            other => {
                eprintln!("Unknown argument: {other}");
                print_usage();
                return ExitCode::from(2);
            }
        }
    }

    let Some(target_str) = target else {
        print_usage();
        return ExitCode::from(2);
    };

    let target_path = PathBuf::from(&target_str);
    if !target_path.exists() {
        let err_json = json!({
            "schema_version": SCHEMA_VERSION,
            "engine": ENGINE_NAME,
            "target": sanitize_str(&target_str),
            "artifact_type": mode,
            "verdict": "INCOMPLETE_GAP",
            "exit_code": 2,
            "gaps_present": true,
            "indicators": ["INCOMPLETE_GAP", "IO_OPEN_ERROR"],
            "findings": [],
            "gaps": [{
                "code": "IO_OPEN_ERROR",
                "aliases": [],
                "summary": format!("Target path does not exist: {}", sanitize_str(&target_str)),
                "evidence": {},
            }],
            "metadata": {},
            "stats": {},
        });
        println!("{err_json}");
        return ExitCode::from(2);
    }

    let report = analyze_artifact_auto(
        &target_path,
        &mode,
        rootfs.as_deref(),
        expected_release.as_deref(),
    );
    let rendered = if pretty {
        serde_json::to_string_pretty(&report)
    } else {
        serde_json::to_string(&report)
    };
    match rendered {
        Ok(s) => println!("{s}"),
        Err(e) => {
            eprintln!("JSON serialization error: {e}");
            return ExitCode::from(2);
        }
    }

    let code = u8::try_from(report.exit_code).unwrap_or(2);
    ExitCode::from(code)
}
