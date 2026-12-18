// SPDX-License-Identifier: GPL-2.0-only
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let local_only = match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => false,
        [arg] if arg == "--local-only" => true,
        _ => return Err("expected no argument or --local-only".into()),
    };
    let safe = std::fs::read_to_string("/proc/cmdline")?
        .split_ascii_whitespace()
        .any(|token| matches!(token, "avfw.safemode=1" | "hearth.safemode=1"));
    use std::os::unix::fs::MetadataExt;
    let dir = std::fs::symlink_metadata("/etc/hearthd")?;
    if dir.uid() != 0 || dir.mode() & 0o022 != 0 || !dir.is_dir() {
        return Err("unsafe recovery directory".into());
    }
    let state = std::path::Path::new("/var/lib/hearthd");
    match std::fs::symlink_metadata("/etc/hearthd/managed") {
        // Even a malformed marker must never authorize permissive recovery.
        Ok(_) => return Ok(hearth_netlink::recover_managed(state, safe || local_only)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    if hearth_netlink::managed_boot_enabled()? {
        // The watchdog cannot admit users until the marker is repaired.
        return Ok(hearth_netlink::recover_managed(state, true)?);
    }
    if local_only {
        return Err("local-only boot requires managed enrollment".into());
    }
    let config = std::fs::symlink_metadata("/etc/hearthd/firewall")?;
    if config.uid() != 0 || config.mode() & 0o022 != 0 || !config.is_file() || config.len() > 4096 {
        return Err("unsafe recovery configuration".into());
    }
    if std::fs::read_to_string("/etc/hearthd/firewall")?.trim() == "enabled" {
        if safe {
            hearth_netlink::safe_mode(state)?
        } else {
            hearth_netlink::recover(state)?
        }
    }
    Ok(())
}
