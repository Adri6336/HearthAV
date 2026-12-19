//! CLI entry point for `hearth-probe-rs`.
//!
//! Modes:
//!   - `--scan <path>`   : Scan a single file and emit one JSON verdict line on stdout.
//!   - `--batch-stdin`   : Read one file path per line from stdin, emit one JSON verdict line
//!                         per file on stdout (zero per-file process spawn overhead).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::env;
use std::io::{self, BufRead, BufWriter, Write};
use std::path::Path;
use std::process::ExitCode;

use hearth_probe_rs::{scan_file, warmup};

fn print_usage() {
    let _ = writeln!(
        io::stderr(),
        "Usage:\n  hearth-probe-rs --scan <path>\n  hearth-probe-rs --batch-stdin"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }

    match args[0].as_str() {
        "--scan" => {
            let Some(target) = args.get(1) else {
                print_usage();
                return ExitCode::from(2);
            };
            let verdict = scan_file(Path::new(target));
            let stdout = io::stdout();
            let mut out = BufWriter::new(stdout.lock());
            match serde_json::to_writer(&mut out, &verdict) {
                Ok(()) => {
                    let _ = out.write_all(b"\n");
                    let _ = out.flush();
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    let _ = writeln!(io::stderr(), "serialization error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "--batch-stdin" => {
            warmup();
            let stdin = io::stdin();
            let stdout = io::stdout();
            let mut out = BufWriter::new(stdout.lock());
            for line_res in stdin.lock().lines() {
                let Ok(raw_line) = line_res else {
                    break;
                };
                let trimmed = raw_line.trim_end_matches(&['\r', '\n'][..]);
                if trimmed.is_empty() {
                    continue;
                }
                let verdict = scan_file(Path::new(trimmed));
                if serde_json::to_writer(&mut out, &verdict).is_ok() {
                    let _ = out.write_all(b"\n");
                    let _ = out.flush();
                }
            }
            ExitCode::SUCCESS
        }
        "--help" | "-h" => {
            print_usage();
            ExitCode::SUCCESS
        }
        _ => {
            // Allow positional path as shorthand for `--scan <path>`
            let verdict = scan_file(Path::new(&args[0]));
            let stdout = io::stdout();
            let mut out = BufWriter::new(stdout.lock());
            if serde_json::to_writer(&mut out, &verdict).is_ok() {
                let _ = out.write_all(b"\n");
                let _ = out.flush();
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
    }
}
