// SPDX-License-Identifier: GPL-2.0-only
//! Offline helper. Run as a trusted account without capabilities.
//! The daemon never executes this program or its package tools.
#![forbid(unsafe_code)]
use hearth_fusion::packages::inventory_row;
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
    let mut source = BufReader::new(cmd.stdout.take().unwrap());
    let mut line = String::new();
    loop {
        line.clear();
        if (&mut source).take(8193).read_line(&mut line)? == 0 {
            break;
        }
        if line.len() > 8192 || rows.len() > 16384 {
            let _ = cmd.kill();
            let _ = cmd.wait();
            return Err("inventory limit exceeded".into());
        }
        let path = if manager == "dpkg" {
            let Some((_, path)) = line.trim_end().split_once(": ") else {
                continue;
            };
            path
        } else {
            line.trim_end()
        };
        if let Some(row) = inventory_row(path) {
            rows.insert(row);
        }
    }
    if !cmd.wait()?.success() || rows.is_empty() {
        return Err("package inventory unavailable".into());
    }
    let mut output = io::BufWriter::new(io::stdout().lock());
    writeln!(&mut output, "ownership-v1 {manager}")?;
    for row in rows {
        writeln!(&mut output, "{row}")?
    }
    output.flush()?;
    Ok(())
}
