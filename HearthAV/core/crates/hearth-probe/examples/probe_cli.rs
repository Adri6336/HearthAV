// SPDX-License-Identifier: GPL-2.0-only
//! Fast zero-unsafe CLI evaluator wrapper for `hearth-probe`.
//!
//! Accepts file paths via positional arguments, stdin, or `--manifest-jsonl <path|->`,
//! invokes `ProbeEngine::scan_bytes` (both filename-hinted and content-only `""` by
//! default), and emits strict RFC 8259 JSONL verdicts to stdout.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::process;
use std::time::Instant;

use hearth_probe::{ProbeEngine, ProbeVerdict};

const DEFAULT_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanMode {
    Both,
    HintedOnly,
    ContentOnly,
}

#[derive(Debug, Clone)]
struct TargetEntry {
    path: String,
    hint: String,
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(serde::Deserialize)]
struct ManifestItem {
    path: String,
    hint: Option<String>,
}

const MAX_LINE: u64 = 1024 * 1024;

fn parse_manifest_line(raw: &str) -> Result<Option<TargetEntry>, serde_json::Error> {
    // Preserve whitespace in plain filenames. JSON permits surrounding spaces.
    let line = raw.strip_suffix('\n').unwrap_or(raw);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.trim().is_empty() {
        return Ok(None);
    }
    if line.trim_start().starts_with('{') {
        let ManifestItem { path, hint } = serde_json::from_str(line)?;
        Ok(Some(TargetEntry {
            hint: hint.unwrap_or_else(|| path.clone()),
            path,
        }))
    } else {
        Ok(Some(TargetEntry {
            path: line.to_owned(),
            hint: line.to_owned(),
        }))
    }
}

fn read_manifest(
    mut reader: impl BufRead,
    mut emit: impl FnMut(&TargetEntry) -> io::Result<()>,
) -> io::Result<bool> {
    let mut valid = true;
    let mut number = 0usize;
    let mut bytes = Vec::new();
    loop {
        bytes.clear();
        let count = reader
            .by_ref()
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut bytes)?;
        if count == 0 {
            return Ok(valid);
        }
        number += 1;
        if count as u64 > MAX_LINE {
            if !bytes.ends_with(b"\n") {
                reader.skip_until(b'\n')?;
            }
            eprintln!("input line {number} exceeds the {MAX_LINE}-byte limit");
            valid = false;
            continue;
        }
        let parsed = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|line| parse_manifest_line(line).ok());
        match parsed {
            Some(Some(entry)) => emit(&entry)?,
            Some(None) => (),
            None => {
                eprintln!("invalid UTF-8 or manifest record on input line {number}");
                valid = false;
            }
        }
    }
}

fn read_capped_bytes(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let meta_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let cap = meta_len.min(max_bytes) as usize;
    let mut buf = Vec::with_capacity(cap.min(4 * 1024 * 1024));
    let mut limited = file.take(max_bytes);
    limited.read_to_end(&mut buf)?;
    Ok(buf)
}

fn format_verdict_fields(v: &ProbeVerdict, elapsed_ms: f64) -> String {
    let mut gaps_json = String::from("[");
    for (idx, g) in v.coverage_gaps.iter().enumerate() {
        if idx > 0 {
            gaps_json.push(',');
        }
        gaps_json.push_str(&json_escape(g));
    }
    gaps_json.push(']');
    format!(
        "\"detected\":{},\"tier\":{},\"score\":{:.4},\"top_signal\":{},\"incomplete\":{},\"coverage_gaps\":{},\"elapsed_ms\":{:.3}",
        v.detected,
        v.tier,
        f64::from(v.score),
        json_escape(&v.top_signal),
        v.incomplete,
        gaps_json,
        elapsed_ms
    )
}

fn emit_result<W: Write>(
    writer: &mut W,
    engine: &ProbeEngine,
    entry: &TargetEntry,
    mode: ScanMode,
    max_bytes: u64,
) -> io::Result<()> {
    let path_obj = Path::new(&entry.path);
    match read_capped_bytes(path_obj, max_bytes) {
        Ok(bytes) => {
            let size_bytes = bytes.len();
            match mode {
                ScanMode::HintedOnly => {
                    let t0 = Instant::now();
                    let v = engine.scan_bytes(&entry.hint, &bytes);
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    writeln!(
                        writer,
                        "{{\"path\":{},\"hint_name\":{},\"size_bytes\":{},{}}}",
                        json_escape(&entry.path),
                        json_escape(&entry.hint),
                        size_bytes,
                        format_verdict_fields(&v, ms)
                    )
                }
                ScanMode::ContentOnly => {
                    let t0 = Instant::now();
                    let v = engine.scan_bytes("", &bytes);
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    writeln!(
                        writer,
                        "{{\"path\":{},\"hint_name\":\"\",\"size_bytes\":{},{}}}",
                        json_escape(&entry.path),
                        size_bytes,
                        format_verdict_fields(&v, ms)
                    )
                }
                ScanMode::Both => {
                    let t0 = Instant::now();
                    let v_hinted = engine.scan_bytes(&entry.hint, &bytes);
                    let ms_hinted = t0.elapsed().as_secs_f64() * 1000.0;

                    let t1 = Instant::now();
                    let v_content = engine.scan_bytes("", &bytes);
                    let ms_content = t1.elapsed().as_secs_f64() * 1000.0;

                    writeln!(
                        writer,
                        "{{\"path\":{},\"hint_name\":{},\"size_bytes\":{},{},\"content_only\":{{{}}}}}",
                        json_escape(&entry.path),
                        json_escape(&entry.hint),
                        size_bytes,
                        format_verdict_fields(&v_hinted, ms_hinted),
                        format_verdict_fields(&v_content, ms_content)
                    )
                }
            }
        }
        Err(err) => {
            writeln!(
                writer,
                "{{\"path\":{},\"hint_name\":{},\"detected\":false,\"tier\":0,\"score\":0.0,\"top_signal\":\"\",\"incomplete\":true,\"coverage_gaps\":[\"io_error\"],\"elapsed_ms\":0.0,\"error\":{}}}",
                json_escape(&entry.path),
                json_escape(&entry.hint),
                json_escape(&err.to_string())
            )
        }
    }
}

fn print_usage() {
    eprintln!(
        "Usage: probe_cli [--mode both|hinted|content-only] [--content-only] [--hinted-only] \
         [--manifest-jsonl <PATH|->] [--max-bytes <N>] [--stdin] [FILE ...]"
    );
}

fn main() {
    let mut args = env::args_os().skip(1).map(|arg| {
        arg.into_string().unwrap_or_else(|_| {
            eprintln!("arguments must be valid UTF-8");
            process::exit(2);
        })
    });
    let mut mode = ScanMode::Both;
    let mut manifest_path: Option<String> = None;
    let mut read_stdin = false;
    let mut max_bytes = DEFAULT_MAX_FILE_BYTES;
    let mut positional: Vec<String> = Vec::new();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return;
            }
            "--content-only" => {
                mode = ScanMode::ContentOnly;
            }
            "--hinted-only" => {
                mode = ScanMode::HintedOnly;
            }
            "--both" => {
                mode = ScanMode::Both;
            }
            "--mode" => {
                let Some(val) = args.next() else {
                    eprintln!("error: --mode requires an argument");
                    process::exit(2);
                };
                mode = match val.as_str() {
                    "both" => ScanMode::Both,
                    "hinted" => ScanMode::HintedOnly,
                    "content-only" => ScanMode::ContentOnly,
                    other => {
                        eprintln!("error: invalid --mode '{other}'");
                        process::exit(2);
                    }
                };
            }
            "--manifest-jsonl" => {
                let Some(val) = args.next() else {
                    eprintln!("error: --manifest-jsonl requires a path or '-'");
                    process::exit(2);
                };
                manifest_path = Some(val);
            }
            "--max-bytes" => {
                let Some(val) = args.next() else {
                    eprintln!("error: --max-bytes requires a byte count");
                    process::exit(2);
                };
                match val.parse::<u64>() {
                    Ok(n) if n > 0 => max_bytes = n,
                    _ => {
                        eprintln!("error: invalid --max-bytes '{val}'");
                        process::exit(2);
                    }
                }
            }
            "--" => {
                positional.extend(args);
                break;
            }
            "--stdin" => {
                read_stdin = true;
            }
            other => {
                positional.push(other.to_string());
            }
        }
    }

    if manifest_path.is_none() && positional.is_empty() {
        read_stdin = true;
    }

    let engine = ProbeEngine::new();
    let stdout = io::stdout();
    let mut writer = BufWriter::new(stdout.lock());

    for path in positional {
        let entry = TargetEntry {
            hint: path.clone(),
            path,
        };
        if let Err(err) = emit_result(&mut writer, &engine, &entry, mode, max_bytes) {
            eprintln!("io error writing output: {err}");
            process::exit(1);
        }
    }

    let emit = |entry: &TargetEntry| emit_result(&mut writer, &engine, entry, mode, max_bytes);
    let manifest = match manifest_path.as_deref() {
        Some("-") => read_manifest(io::stdin().lock(), emit),
        Some(name) => File::open(name).and_then(|f| read_manifest(BufReader::new(f), emit)),
        None if read_stdin => read_manifest(io::stdin().lock(), emit),
        None => Ok(true),
    };
    if let Err(err) = writer.flush() {
        eprintln!("io error flushing stdout: {err}");
        process::exit(1);
    }
    match manifest {
        Ok(true) => {}
        Ok(false) => process::exit(2),
        Err(err) => {
            eprintln!("manifest input or output failed: {err}");
            process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_records_do_not_discard_later_requests() -> io::Result<()> {
        let mut input = vec![b'x'; MAX_LINE as usize + 1];
        input.extend_from_slice(b"\n{\"path\":false}\n\xff\n notes \n");
        let mut names = Vec::new();
        let valid = read_manifest(input.as_slice(), |entry| {
            names.push(entry.path.clone());
            Ok(())
        })?;
        assert!(!valid);
        assert_eq!(names, [" notes "]);
        Ok(())
    }
}
