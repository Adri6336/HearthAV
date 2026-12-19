// SPDX-License-Identifier: GPL-2.0-only
//! Fast zero-unsafe CLI evaluator wrapper for `hearth-probe`.
//!
//! Accepts file paths via positional arguments, stdin, or `--manifest-jsonl <path|->`,
//! invokes `ProbeEngine::scan_bytes` (both filename-hinted and content-only `""` by
//! default), and emits strict RFC 8259 JSONL verdicts to stdout.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use std::env;
use std::fs::{self, File};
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

/// Extract a top-level JSON string field value (minimal zero-dep parser for manifest JSONL).
fn extract_json_string_field(line: &str, key: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;

    while let Some(rel) = line.get(search_from..)?.find(&needle) {
        let mut idx = search_from + rel + needle.len();
        // Skip whitespace
        while let Some(&b) = bytes.get(idx) {
            if b.is_ascii_whitespace() {
                idx += 1;
            } else {
                break;
            }
        }
        if bytes.get(idx) != Some(&b':') {
            search_from = idx;
            continue;
        }
        idx += 1;
        while let Some(&b) = bytes.get(idx) {
            if b.is_ascii_whitespace() {
                idx += 1;
            } else {
                break;
            }
        }
        if bytes.get(idx) != Some(&b'"') {
            return None;
        }
        idx += 1;
        let rest = line.get(idx..)?;
        let mut chars = rest.chars();
        let mut val = String::new();
        while let Some(c) = chars.next() {
            match c {
                '"' => return Some(val),
                '\\' => {
                    let esc = chars.next()?;
                    match esc {
                        '"' => val.push('"'),
                        '\\' => val.push('\\'),
                        '/' => val.push('/'),
                        'b' => val.push('\u{08}'),
                        'f' => val.push('\u{0C}'),
                        'n' => val.push('\n'),
                        'r' => val.push('\r'),
                        't' => val.push('\t'),
                        'u' => {
                            let mut hex = String::with_capacity(4);
                            for _ in 0..4 {
                                hex.push(chars.next()?);
                            }
                            if let Ok(code) = u32::from_str_radix(&hex, 16) {
                                if let Some(decoded) = char::from_u32(code) {
                                    val.push(decoded);
                                }
                            }
                        }
                        other => val.push(other),
                    }
                }
                other => val.push(other),
            }
        }
        return None;
    }
    None
}

fn parse_manifest_line(raw_line: &str) -> Option<TargetEntry> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        let path = extract_json_string_field(trimmed, "path")?;
        let hint = extract_json_string_field(trimmed, "hint").unwrap_or_else(|| path.clone());
        Some(TargetEntry { path, hint })
    } else {
        Some(TargetEntry {
            path: trimmed.to_string(),
            hint: trimmed.to_string(),
        })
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
    let mut args = env::args().skip(1);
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

    if let Some(mpath) = manifest_path {
        if mpath == "-" {
            let stdin = io::stdin();
            for line_res in stdin.lock().lines() {
                let Ok(line) = line_res else {
                    break;
                };
                if let Some(entry) = parse_manifest_line(&line) {
                    if let Err(err) = emit_result(&mut writer, &engine, &entry, mode, max_bytes) {
                        eprintln!("io error writing output: {err}");
                        process::exit(1);
                    }
                }
            }
        } else {
            match fs::File::open(&mpath) {
                Ok(file) => {
                    let reader = BufReader::new(file);
                    for line_res in reader.lines() {
                        let Ok(line) = line_res else {
                            break;
                        };
                        if let Some(entry) = parse_manifest_line(&line) {
                            if let Err(err) =
                                emit_result(&mut writer, &engine, &entry, mode, max_bytes)
                            {
                                eprintln!("io error writing output: {err}");
                                process::exit(1);
                            }
                        }
                    }
                }
                Err(err) => {
                    eprintln!("error: failed to open manifest '{mpath}': {err}");
                    process::exit(2);
                }
            }
        }
    } else if read_stdin {
        let stdin = io::stdin();
        for line_res in stdin.lock().lines() {
            let Ok(line) = line_res else {
                break;
            };
            if let Some(entry) = parse_manifest_line(&line) {
                if let Err(err) = emit_result(&mut writer, &engine, &entry, mode, max_bytes) {
                    eprintln!("io error writing output: {err}");
                    process::exit(1);
                }
            }
        }
    }

    if let Err(err) = writer.flush() {
        eprintln!("io error flushing stdout: {err}");
        process::exit(1);
    }
}
