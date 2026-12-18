// SPDX-License-Identifier: GPL-2.0-only
//! Guest-only consumer of the actual systemd socket. The fixture holds no
//! private information, identity, application processes or real credentials.
use hearth_fusion::journal::Journal;
use std::{fs, os::unix::fs::MetadataExt, path::Path, time::Duration};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if !fs::read_to_string("/proc/cmdline")?
        .split_whitespace()
        .any(|arg| arg == "hearth_vm_fixture")
        || nix::unistd::geteuid().as_raw() != 980
    {
        return Err("isolated fixture only".into());
    }
    let credentials = std::env::var_os("CREDENTIALS_DIRECTORY").ok_or("missing test credential")?;
    let path = Path::new(&credentials).join("learning.key");
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_file()
        || meta.uid() != 980
        || meta.mode() & 0o077 != 0
        || meta.len() != 32
        || meta.nlink() != 1
    {
        return Err(format!(
            "invalid test credential uid={} mode={:o} nlink={}",
            meta.uid(),
            meta.mode(),
            meta.nlink()
        )
        .into());
    }
    let seed = fs::read(path)?;
    let pin = format!("{} 1", hearth_fusion::checkpoint::public_key(&seed)?);
    let _store =
        hearth_fusion::checkpoint::Store::open(Path::new("/var/lib/hearthd"), &seed, &pin)?;
    let mut journal = Journal::start(&[1000])?;
    fs::write("/run/hearthd/probe-ready", b"ready")?;
    for _ in 0..800 {
        if journal.poll()?.contains(&(1000, "journal.kernel_critical")) {
            fs::write("/run/hearthd/notice", b"ok")?;
            std::thread::sleep(Duration::from_secs(20));
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err("no kernel notice".into())
}
