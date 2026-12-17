// SPDX-License-Identifier: GPL-2.0-only
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let safe = std::fs::read_to_string("/proc/cmdline")?
        .split_ascii_whitespace()
        .any(|token| matches!(token, "avfw.safemode=1" | "hearth.safemode=1"));
    use std::os::unix::fs::MetadataExt;
    for (path, dir) in [("/etc/hearthd", true), ("/etc/hearthd/firewall", false)] {
        let m = std::fs::symlink_metadata(path)?;
        if m.uid() != 0
            || m.mode() & 0o022 != 0
            || if dir {
                !m.is_dir()
            } else {
                !m.is_file() || m.len() > 4096
            }
        {
            return Err("unsafe recovery configuration".into());
        }
    }
    if std::fs::read_to_string("/etc/hearthd/firewall")?.trim() == "enabled" {
        let state = std::path::Path::new("/var/lib/hearthd");
        if safe {
            hearth_netlink::safe_mode(state)?
        } else {
            hearth_netlink::recover(state)?
        }
    }
    Ok(())
}
