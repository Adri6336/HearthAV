// SPDX-License-Identifier: GPL-2.0-only
//! Fast zero-unsafe CLI evaluator wrapper for `hearth-probe`.
//!
//! Accepts file paths via positional arguments, stdin, or `--manifest-jsonl <path|->`,
//! invokes `ProbeEngine::scan_bytes` (both filename-hinted and content-only `""` by
//! default), and emits strict RFC 8259 JSONL verdicts to stdout.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use std::env;
use std::fs::{File, Metadata};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process;
use std::time::Instant;

use hearth_probe::ProbeEngine;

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

fn open_regular(path: &Path) -> io::Result<File> {
    // Pin the terminal object without opening a device or waiting for a pipe.
    let pin = File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)?;
    if !pin.metadata()?.is_file() {
        return Err(io::Error::other("expected a regular file"));
    }
    File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))
}

struct Sample {
    file: File,
    before: Metadata,
    bytes: Vec<u8>,
}

impl Sample {
    fn read(path: &Path, max_bytes: u64) -> io::Result<Self> {
        let file = open_regular(path)?;
        let before = file.metadata()?;
        let initial = before.len().min(max_bytes).min(4 * 1024 * 1024);
        let mut bytes = Vec::with_capacity(initial as usize);
        (&file).take(max_bytes).read_to_end(&mut bytes)?;
        Ok(Self {
            file,
            before,
            bytes,
        })
    }

    fn changed(&self, path: &Path, max_bytes: u64) -> bool {
        let stamp = |m: &Metadata| {
            (
                m.dev(),
                m.ino(),
                m.len(),
                m.ctime(),
                m.ctime_nsec(),
                m.mtime(),
                m.mtime_nsec(),
            )
        };
        let initial = stamp(&self.before);
        self.bytes.len() as u64 != self.before.len().min(max_bytes)
            || !self.file.metadata().is_ok_and(|m| stamp(&m) == initial)
            || !path.symlink_metadata().is_ok_and(|m| stamp(&m) == initial)
    }
}

#[derive(serde::Serialize, Clone, Default)]
struct Fields {
    detected: bool,
    tier: u8,
    score: f64,
    top_signal: String,
    signal_codes: Vec<String>,
    incomplete: bool,
    coverage_gaps: Vec<String>,
    elapsed_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl Fields {
    fn scan(engine: &ProbeEngine, hint: &str, sample: &Sample) -> Self {
        let start = Instant::now();
        let v = engine.scan_bytes_detailed(hint, &sample.bytes);
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        let top_signal = v.verdict.top_signal;
        let signal_codes = v.signals.into_iter().map(|s| s.code).collect();
        Self {
            detected: v.verdict.detected,
            tier: v.verdict.tier,
            score: (f64::from(v.verdict.score) * 10000.0).round() / 10000.0,
            top_signal,
            signal_codes,
            incomplete: v.verdict.incomplete,
            coverage_gaps: v.verdict.coverage_gaps,
            elapsed_ms: (ms * 1000.0).round() / 1000.0,
            error: None,
        }
    }
}

#[derive(serde::Serialize)]
struct Row<'a> {
    path: &'a str,
    hint_name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_bytes: Option<u64>,
    bytes_scanned: usize,
    #[serde(flatten)]
    primary: Fields,
    #[serde(skip_serializing_if = "Option::is_none")]
    content_only: Option<Fields>,
}

fn emit_result<W: Write>(
    writer: &mut W,
    engine: &ProbeEngine,
    entry: &TargetEntry,
    mode: ScanMode,
    max_bytes: u64,
) -> io::Result<()> {
    let path = Path::new(&entry.path);
    let hint_name = if mode == ScanMode::ContentOnly {
        ""
    } else {
        &entry.hint
    };
    let both = mode == ScanMode::Both;
    let row = match Sample::read(path, max_bytes) {
        Ok(sample) => {
            let mut primary = Fields::scan(engine, hint_name, &sample);
            let mut content_only = both.then(|| Fields::scan(engine, "", &sample));
            let changed = sample.changed(path, max_bytes);
            for fields in std::iter::once(&mut primary).chain(content_only.iter_mut()) {
                if sample.before.len() > max_bytes {
                    fields.coverage_gaps.push("io:max_bytes".to_string());
                }
                if changed {
                    fields.coverage_gaps.push("io:changed".to_string());
                }
                fields.incomplete |= !fields.coverage_gaps.is_empty();
            }
            Row {
                path: &entry.path,
                hint_name,
                size_bytes: Some(sample.before.len()),
                bytes_scanned: sample.bytes.len(),
                primary,
                content_only,
            }
        }
        Err(err) => {
            let primary = Fields {
                incomplete: true,
                coverage_gaps: vec!["io_error".to_string()],
                error: Some(err.to_string()),
                ..Fields::default()
            };
            Row {
                path: &entry.path,
                hint_name,
                size_bytes: None,
                bytes_scanned: 0,
                content_only: both.then(|| primary.clone()),
                primary,
            }
        }
    };
    serde_json::to_writer(&mut *writer, &row)?;
    writeln!(writer)
}

fn print_usage() {
    eprintln!(
        "Usage: probe_cli [--mode both|hinted|content-only] [--content-only] [--hinted-only] \
         [--manifest-jsonl <PATH|->] [--max-bytes <N>] [--stdin] [--] [FILE ...]\n\
         Read regular files only. Default scan cap 64 MiB. Manifest lines up to 1 MiB.\n\
         Check incomplete and coverage_gaps in every result. Invalid input records exit 2."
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
        Some(name) => {
            open_regular(Path::new(name)).and_then(|f| read_manifest(BufReader::new(f), emit))
        }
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
    fn pinned_input_requires_the_original_path_and_size() -> io::Result<()> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let path = root.join("Cargo.toml");
        let mut sample = Sample::read(&path, 8)?;
        assert!(!sample.changed(&path, 8));
        assert!(sample.changed(&root.join("src/lib.rs"), 8));
        sample.bytes.pop();
        assert!(sample.changed(&path, 8));
        Ok(())
    }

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
