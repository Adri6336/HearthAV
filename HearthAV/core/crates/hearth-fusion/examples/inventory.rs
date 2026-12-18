// SPDX-License-Identifier: GPL-2.0-only
//! Offline helper. Run as a trusted account without capabilities.
//! The daemon never executes this program or its package tools.
#![forbid(unsafe_code)]
use hearth_fusion::packages::{inventory_row, MAX_ENTRIES, MAX_INDEX_BYTES};
use std::{
    collections::BTreeSet,
    io::{self, BufRead, BufReader, Read, Write},
    process::{Command, Stdio},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manager = std::env::args()
        .nth(1)
        .ok_or("specify dpkg, rpm or pacman")?;
    let (tool, args): (&str, &[&str]) = match manager.as_str() {
        "dpkg" => (
            "/usr/bin/dpkg-query",
            &["--search", "/usr/bin/*", "/usr/sbin/*"],
        ),
        "rpm" => ("/usr/bin/rpm", &["-qal"]),
        "pacman" => ("/usr/bin/pacman", &["-Qql"]),
        _ => return Err("unsupported inventory".into()),
    };
    let mut cmd = Command::new(tool)
        .args(args)
        .env_clear()
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut rows = BTreeSet::new();
    let mut source = BufReader::new(cmd.stdout.take().ok_or("package query unavailable")?);
    let mut line = String::new();
    loop {
        line.clear();
        if (&mut source).take(8193).read_line(&mut line)? == 0 {
            break;
        }
        if line.len() > 8192 {
            let _ = cmd.kill();
            let _ = cmd.wait();
            return Err("inventory limit exceeded".into());
        }
        let path = if manager == "dpkg" {
            let Some((_, path)) = line.trim_end_matches('\n').split_once(": ") else {
                continue;
            };
            path
        } else {
            line.trim_end_matches('\n')
        };
        if let Some(row) = inventory_row(path) {
            rows.insert(row);
            if rows.len() > MAX_ENTRIES {
                let _ = cmd.kill();
                let _ = cmd.wait();
                return Err("inventory limit exceeded".into());
            }
        }
    }
    if !cmd.wait()?.success() || rows.is_empty() {
        return Err("package inventory unavailable".into());
    }
    let bytes = format!("ownership-v1 {manager}\n").len()
        + rows.iter().map(|row| row.len() + 1).sum::<usize>();
    if bytes as u64 > MAX_INDEX_BYTES {
        return Err("inventory exceeds the detector limit".into());
    }
    let mut output = io::BufWriter::new(io::stdout().lock());
    writeln!(&mut output, "ownership-v1 {manager}")?;
    for row in rows {
        writeln!(&mut output, "{row}")?
    }
    output.flush()?;
    Ok(())
}
