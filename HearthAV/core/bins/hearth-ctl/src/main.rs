// SPDX-License-Identifier: GPL-2.0-only
use hearth_ipc::{self as ipc, ROOT};
use hearth_policy::Policy;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn policy(file: &str) -> Result<Policy> {
    let input: Box<dyn Read> = if file == "-" {
        Box::new(io::stdin())
    } else {
        Box::new(fs::File::open(file)?)
    };
    let mut buf = String::new();
    input.take(ipc::LIMIT as u64).read_to_string(&mut buf)?;
    if buf.len() > ipc::LIMIT - 16 {
        return Err("policy exceeds 64 KiB".into());
    }
    Ok(Policy::parse(&buf)?)
}
fn admin(data: &str) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("administrator authorization required".into());
    }
    let sock = ipc::connect(&Path::new(ROOT).join("control"), ipc::account("hearthd")?)?;
    ipc::send(&sock, data.as_bytes(), None)?;
    let (buf, _) = ipc::receive(&sock, false)?;
    let text = std::str::from_utf8(&buf)?;
    if text.len() > 512 || text.chars().any(char::is_control) {
        return Err("invalid service reply".into());
    }
    if text.starts_with("refused ") {
        return Err(text.to_owned().into());
    }
    println!("{text}");
    Ok(())
}
fn status() -> Result<()> {
    let uid = unsafe { libc::getuid() };
    let sock = ipc::connect(
        &Path::new(ROOT).join(format!("uid-{uid}/alerts")),
        ipc::account("hearthd")?,
    )?;
    let (buf, _) = ipc::receive(&sock, false)?;
    let data = serde_json::from_slice::<serde_json::Value>(&buf)?;
    let mode = match data[1].as_str() {
        Some("lsm") => "Kernel monitoring",
        Some("cgroup") => "Limited monitoring (no file policy)",
        Some("firewall") => "Firewall only",
        Some("safe") => "Safe mode",
        _ => return Err("unknown coverage".into()),
    };
    println!(
        "{mode}. Firewall profile {}. Pending confirmation {}. Home coverage incomplete {}.",
        data[2], data[3], data[4]
    );
    Ok(())
}
fn unlock(next: &str) -> Result<()> {
    if unsafe { libc::geteuid() } != 0
        || next.len() != 64
        || !next.bytes().all(|b| matches!(b,b'a'..=b'f'|b'0'..=b'9'))
    {
        return Err("root and an exact next manifest SHA-256 are required".into());
    }
    let before = Sha256::digest(fs::read("/usr/share/doc/hearthav-core/SHA256SUMS")?);
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let tmp = "/run/hearthav-core-transition.new";
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(tmp)?;
    writeln!(file, "{before:x} {next} {} {}", ts.tv_sec, ts.tv_sec + 120)?;
    file.set_permissions(fs::Permissions::from_mode(0o644))?;
    file.sync_all()?;
    fs::rename(tmp, "/run/hearthav-core-transition")?;
    if Path::new("/run/hearthd/control").try_exists()? {
        admin("transition")?;
    }
    println!("Authorized this exact package transition for 120 seconds.");
    Ok(())
}
fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    match args.as_slice(){
        ["status"]=>status(),
        ["diff",path]=>{let p=policy(path)?;println!("{}\n{}",p.summary(),hearth_netlink::preview(&p));Ok(())}
        ["apply",path,"--confirm","30s"]=>admin(&format!("apply\n{}",policy(path)?.render())),
        ["profile",profile,"--confirm","30s"] if matches!(*profile,"balanced"|"public"|"server"|"lockdown"|"strict"|"shadow")=>admin(&format!("profile {profile}")),
        ["use-feed","--confirm","30s"]=>admin("use-feed"),
        [action @ ("confirm"|"rollback"),id] if id.len()==64&&id.bytes().all(|b|b.is_ascii_hexdigit())=>admin(&format!("{action} {id}")),
        ["release",id]=>admin(&format!("release {}",id.parse::<u32>()?)),
        ["terminate",peer]=>admin(&format!("terminate {}",peer.parse::<std::net::IpAddr>()?)),
        ["end-preview"]=>admin("end-preview"),
        ["unlock","--reason","upgrade","--ttl","120s","--next",next]=>unlock(next),
        ["run","--zone","offline",project,"--",command,rest @ ..]=>{
            use std::os::unix::process::CommandExt;
            if unsafe{libc::geteuid()}==0{return Err("start jobs as an ordinary user".into())}
            Err(std::process::Command::new("/usr/bin/hearth-sandbox").args([project,&"--",command]).args(rest).exec().into())
        }
        _=>Err("use status, diff FILE, apply FILE --confirm 30s, profile NAME --confirm 30s, confirm ID, rollback ID, end-preview, use-feed --confirm 30s, unlock --reason upgrade --ttl 120s --next SHA256 or run --zone offline PROJECT -- PROGRAM [ARGS]".into())
    }
}
