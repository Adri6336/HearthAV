//! `rawfs_cli` — Zero-Mount, Read-Only Raw-Disk Forensic Scanner CLI.
//!
//! Usage:
//!   rawfs_cli <image_path> [--json-out FILE]
//!
//! Exit codes:
//!   0 = CLEAN (no findings, no gaps)
//!   1 = FINDINGS detected (`gaps_present` indicates if gaps also occurred)
//!   2 = INCOMPLETE_GAP (malformed/truncated/cyclic/dirty structure or I/O error)

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use hearth_rawfs::scan_image;
use hearth_rawfs::types::sanitize_str;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::ExitCode;

fn emit_json(val: &Value, json_out: Option<&PathBuf>) -> Result<(), std::io::Error> {
    let payload = serde_json::to_string_pretty(val).map_err(std::io::Error::other)?;
    if let Some(out_path) = json_out {
        std::fs::write(out_path, format!("{payload}\n"))?;
    } else {
        println!("{payload}");
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let mut image_path: Option<PathBuf> = None;
    let mut json_out: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        if arg == "--json-out" {
            if let Some(val) = args.next() {
                json_out = Some(PathBuf::from(val));
            } else {
                eprintln!("error: --json-out requires a file path argument");
                return ExitCode::from(2);
            }
        } else if arg == "--help" || arg == "-h" {
            println!("Usage: rawfs_cli <image_path> [--json-out FILE]");
            return ExitCode::SUCCESS;
        } else if image_path.is_none() {
            image_path = Some(PathBuf::from(arg));
        } else {
            eprintln!("error: unexpected extra argument");
            return ExitCode::from(2);
        }
    }

    let Some(img) = image_path else {
        eprintln!("Usage: rawfs_cli <image_path> [--json-out FILE]");
        return ExitCode::from(2);
    };

    match scan_image(&img) {
        Ok(report) => {
            let exit_u8 = u8::try_from(report.exit_code).unwrap_or(2);
            match serde_json::to_value(&report) {
                Ok(val) => {
                    if let Err(e) = emit_json(&val, json_out.as_ref()) {
                        eprintln!("error writing JSON report: {e}");
                        return ExitCode::from(2);
                    }
                    ExitCode::from(exit_u8)
                }
                Err(e) => {
                    eprintln!("error serializing JSON report: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Err(err) => {
            let err_report = json!({
                "schema_version": "1.0.0",
                "engine": "hearth-rawfs",
                "verdict": "INCOMPLETE_GAP",
                "exit_code": 2,
                "gaps_present": true,
                "incomplete": true,
                "indicators": ["INCOMPLETE_GAP", "IO_OPEN_ERROR"],
                "findings": [],
                "gaps": [{
                    "code": "IO_OPEN_ERROR",
                    "aliases": [],
                    "summary": sanitize_str(&err.to_string()),
                    "evidence": {}
                }]
            });
            let _ = emit_json(&err_report, json_out.as_ref());
            ExitCode::from(2)
        }
    }
}
