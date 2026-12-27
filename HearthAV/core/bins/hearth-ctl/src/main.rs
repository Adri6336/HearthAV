// SPDX-License-Identifier: GPL-2.0-only
//! Administrator and session client for `hearthd` over `SO_PEERCRED`-verified Unix SEQPACKET sockets.
//!
//! Mediates root-only policy edits, HearthWall/HearthGate controls, firewall handle queries,
//! per-account alert streams, and isolated `hearth-online@` job binding.
mod defenses;
mod delivery;
mod vpn;
use hearth_ipc::{self as ipc, ROOT};
use hearth_policy::Policy;
use hearth_trust::{is_digest, RECORD};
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
// The installer uses this read-only query after the service has stopped.
// Older nft JSON output omits table comments even with handle listing.
fn firewall_handle() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("administrator authorization required".into());
    }
    match hearth_netlink::owned_firewall_handle()? {
        None => println!("absent"),
        Some(0) => return Err("invalid table handle".into()),
        Some(handle) => println!("{handle}"),
    }
    Ok(())
}

fn admin(data: &str) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("administrator authorization required".into());
    }
    let sock = ipc::connect(&Path::new(ROOT).join("control"), ipc::account("hearthd")?)?;
    ipc::send(&sock, data.as_bytes(), None)?;
    let (buf, _) = ipc::receive(&sock, false)?;
    let text = std::str::from_utf8(&buf)?;
    if (data.starts_with("wall-") || data.starts_with("gate-")) && !text.starts_with("refused ") {
        println!("{}", defenses::validated(data, text)?);
        return Ok(());
    }
    if data == "delivery" && !text.starts_with("refused ") {
        println!("{}", delivery::validated(text)?);
        return Ok(());
    }
    if data == "settings" && !text.starts_with("refused ") {
        let (id, doc) = text.split_once('\n').ok_or("invalid settings")?;
        if !is_digest(id) || doc.len() > 60000 || Policy::parse(doc)?.settings()?.render() != doc {
            return Err("untrusted policy document".into());
        }
        print!("{text}");
        return Ok(());
    }
    if text.len() > 512 || text.chars().any(char::is_control) {
        return Err("invalid service reply".into());
    }
    if text.starts_with("refused ") {
        return Err(text.to_owned().into());
    }
    // A supervisor must never admit a job on an unknown or truncated reply.
    if (data.starts_with("zone-ready ")
        || data.starts_with("managed-ready ")
        || data.starts_with("managed-trial "))
        && text != "ready"
    {
        return Err("readiness was not confirmed".into());
    }
    println!("{text}");
    Ok(())
}
fn managed_query(digest: &str, uids: &[&str]) -> Result<String> {
    if !is_digest(digest) {
        return Err("expected a managed SHA256".into());
    }
    Ok(format!("managed-ready {digest} {}", roster(uids)?))
}
fn roster(uids: &[&str]) -> Result<String> {
    if !(1..=64).contains(&uids.len()) {
        return Err("expected 1 to 64 enrolled users".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    for &value in uids {
        let uid: u32 = value.parse()?;
        if !(1000..65534).contains(&uid) || value != uid.to_string() || !seen.insert(uid) {
            return Err("invalid managed roster".into());
        }
    }
    Ok(uids.join(" "))
}
fn zone_query(id: &str, inode: &str) -> Result<String> {
    let zone = id.parse::<u32>()?;
    let leaf = inode.parse::<u64>()?;
    if zone == 0 || leaf <= 1 || id != zone.to_string() || inode != leaf.to_string() {
        return Err("expected a zone number and the dedicated cgroup inode".into());
    }
    Ok(format!("zone-ready {zone} {leaf}"))
}
fn status(require_enforcement: bool) -> Result<()> {
    let uid = unsafe { libc::getuid() };
    let folder = Path::new(ROOT).join(format!("uid-{uid}"));
    let owner = ipc::account("hearthd")?;
    let (message, enforced) = match ipc::connect(&folder.join("alerts-v3"), owner) {
        Ok(sock) => {
            ipc::send(&sock, &[0u8; 16], None)?;
            let (buf, _) = ipc::receive(&sock, false)?;
            defenses::desktop(&buf)?
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let (sock, v2) = match ipc::connect(&folder.join("alerts-v2"), owner) {
                Ok(sock) => (sock, true),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    (ipc::connect(&folder.join("alerts"), owner)?, false)
                }
                Err(e) => return Err(e.into()),
            };
            let (buf, _) = ipc::receive(&sock, false)?;
            status_summary(&buf, v2)?
        }
        Err(e) => return Err(e.into()),
    };
    println!("{message}");
    if require_enforcement && !enforced {
        return Err(
            "Kernel file rules and a confirmed blocking firewall are both required.".into(),
        );
    }
    Ok(())
}
fn status_summary(buf: &[u8], v2: bool) -> Result<(String, bool)> {
    if buf.len() > 4096 {
        return Err("oversized status".into());
    }
    let data = serde_json::from_slice::<Vec<serde_json::Value>>(buf)?;
    if !matches!((v2, data.len()), (false, 7 | 9 | 10) | (true, 11)) {
        return Err("unknown status format".into());
    }
    let mode = match data[1].as_str() {
        Some("lsm") => "Kernel monitoring",
        Some("cgroup") => "Limited monitoring (no file policy)",
        Some("firewall") => "Firewall only",
        Some("safe") => "Safe mode",
        _ => return Err("unknown coverage".into()),
    };
    let profile = match data[2].as_str() {
        Some(p @ ("off" | "strict" | "balanced" | "shadow" | "public" | "lockdown" | "server")) => {
            p
        }
        _ => return Err("unknown firewall profile".into()),
    };
    let pending = data[3].as_bool().ok_or("invalid pending status")?;
    let partial = data[4].as_bool().ok_or("invalid coverage")?;
    let control = data[5].as_bool().ok_or("invalid firewall status")?;
    let files = data
        .get(10)
        .map(|v| v.as_bool().ok_or("invalid file policy"))
        .transpose()?;
    if files == Some(true) && (data[1] != "lsm" || partial) {
        return Err("inconsistent file policy".into());
    }
    let file_status = match files {
        Some(true) => "Kernel file rules are active for this account.",
        Some(false) => "Kernel file rules are off for this account.",
        None => "Kernel file rules are unconfirmed.",
    };
    let mut message = format!("{mode}. {file_status} Firewall profile {profile}.");
    if profile == "shadow" {
        message.push_str(" Preview does not block connections.");
    }
    if pending {
        message.push_str(" Waiting for confirmation.");
    }
    if partial {
        message.push_str(" Home folder monitoring is incomplete.");
    }
    if let Some(paused) = data.get(9) {
        if paused.as_bool().ok_or("invalid external task status")? {
            message.push_str(
                " An online task is on hold. Ask an administrator to check its isolation.",
            );
        }
    }
    let enforced =
        files == Some(true) && control && !pending && !matches!(profile, "off" | "shadow");
    Ok((message, enforced))
}
fn apps() -> Result<()> {
    let uid = unsafe { libc::getuid() };
    let sock = ipc::connect(
        &Path::new(ROOT).join(format!("uid-{uid}/apps")),
        ipc::account("hearthd")?,
    )?;
    let (buf, _) = ipc::receive(&sock, false)?;
    let entries = serde_json::from_slice::<
        Vec<(String, String, u16, bool, bool, bool, bool, bool, bool)>,
    >(&buf)?;
    if entries.len() > 32
        || entries.iter().any(|(token, name, port, ..)| {
            !is_digest(token)
                || *port == 0
                || name.is_empty()
                || name.len() > 32
                || !name
                    .bytes()
                    .all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == b'-')
        })
    {
        return Err("invalid app list".into());
    }
    println!("{}", serde_json::to_string(&entries)?);
    Ok(())
}
fn unlock() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("administrator authorization required".into());
    }
    let mut record = String::new();
    io::stdin().take(513).read_to_string(&mut record)?;
    if record.len() > 512 {
        return Err("oversized approval".into());
    }
    hearth_trust::check(&record)?;
    ipc::check_dir(Path::new("/run"), 0)?;
    let tmp = format!("{RECORD}.{}", std::process::id());
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(record.as_bytes())?;
    file.set_permissions(fs::Permissions::from_mode(0o644))?;
    file.sync_all()?;
    fs::rename(tmp, RECORD)?;
    if Path::new("/run/hearthd/control").try_exists()? {
        if let Err(error) = admin("transition") {
            return Err(format!("Signed record published, but the daemon did not confirm the window. Check protection before continuing. {error}").into());
        }
    }
    println!("Signed transition recorded for the remaining approval window.");
    Ok(())
}
fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    match args.as_slice(){
        ["job-bind",uid]=>{hearth_contain::job::bind(uid)?;Ok(())}
        ["job-run",uid]=>{hearth_contain::job::run(uid)?;Ok(())}
        ["prepare-feed",source,consent,expires]=>{
            use std::io::IsTerminal;
            if io::stdout().is_terminal(){return Err("redirect the binary signing payload to a file".into())}
            let mut text=String::new();
            io::stdin().take(hearth_policy::MAX_FEED_BYTES as u64+1).read_to_string(&mut text)?;
            let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
            io::stdout().write_all(&hearth_feed::prepare(source, consent, expires.parse()?, now, &text)?)?;
            Ok(())
        }
        ["firewall-handle"]=>firewall_handle(),
        ["status"]=>status(false),
        ["status","--require-enforcement"]=>status(true),
        ["managed-ready",digest,uids @ ..]=>admin(&managed_query(digest,uids)?),
        ["managed-trial",uids @ ..]=>admin(&format!("managed-trial {}",roster(uids)?)),
        [name @ ("wall-status"|"wall-crossview"|"wall-neighbors"|"gate-status")]=>admin(name),
        [name @ ("wall-unsever"|"wall-status"|"gate-reverse"),id] if defenses::number(id)=>admin(&format!("{name} {id}")),
        ["wall-rollout",mode @ ("off"|"shadow"|"autonomous")]=>admin(&format!("wall-rollout {mode}")),
        ["delivery"]=>admin("delivery"),
        ["settings"]=>admin("settings"),
        ["edit",id,"--confirm","30s"] if is_digest(id)=>{
            let doc=policy("-")?.render();
            if doc.len()>60000{return Err("editor limit exceeded".into())}
            admin(&format!("edit {id}\n{doc}"))
        }
        ["rules"]=>{let p=policy("-")?;println!("{}",serde_json::to_string(p.rules())?);Ok(())}
        ["vpn-draft"]=>{
            let mut buf = String::new();
            io::stdin().take(256*1024+1).read_to_string(&mut buf)?;
            if buf.len()>256*1024{return Err("oversized draft".into())}
            print!("{}", vpn::draft(&buf)?);
            Ok(())
        }
        ["render-rules"]=>{
            let mut buf=String::new();
            io::stdin().take(256*1024+1).read_to_string(&mut buf)?;
            if buf.len()>256*1024{return Err("oversized draft".into())}
            let (doc,rules):(String,Vec<hearth_policy::Rule>)=serde_json::from_str(&buf)?;
            let policy=Policy::parse(&doc)?.with_rules(rules)?;
            print!("{}",policy.render());
            Ok(())
        }
        ["apps"]=>apps(),
        ["app",action,token] if matches!(*action,"once"|"always"|"block"|"pause"|"resume")&&is_digest(token)=>admin(&format!("app {action} {token}")) ,
        ["diff",path]=>{let p=policy(path)?;println!("{}\n{}",p.summary(),hearth_netlink::preview(&p));Ok(())}
        ["apply",path,"--confirm","30s"]=>admin(&format!("apply\n{}",policy(path)?.render())),
        ["profile",profile,"--confirm","30s"] if matches!(*profile,"balanced"|"public"|"server"|"lockdown"|"strict"|"shadow")=>admin(&format!("profile {profile}")),
        ["use-feed","--confirm","30s"]=>admin("use-feed"),
        [action @ ("confirm"|"rollback"),id] if id.len()==64&&id.bytes().all(|b|b.is_ascii_hexdigit())=>admin(&format!("{action} {id}")),
        ["zone-ready",id,inode]=>admin(&zone_query(id,inode)?),
        ["release",id]=>admin(&format!("release {}",id.parse::<u32>()?)),
        ["terminate",peer]=>admin(&format!("terminate {}",peer.parse::<std::net::IpAddr>()?)),
        ["end-preview"]=>admin("end-preview"),
        ["transition-request","--next",next]=>{print!("{}",hearth_trust::request(next)?);Ok(())}
        ["unlock","--reason","upgrade","--signed","-"]=>unlock(),
        ["run","--zone","offline",project,"--",command,rest @ ..]=>{
            use std::os::unix::process::CommandExt;
            if unsafe{libc::geteuid()}==0{return Err("start jobs as an ordinary user".into())}
            Err(std::process::Command::new("/usr/bin/hearth-sandbox").args([project,&"--",command]).args(rest).exec().into())
        }
        ["run","--zone",kind @ ("dev"|"agent"),rest @ ..]=>{
            let zone_kind=if *kind=="dev"{hearth_contain::zone_run::ZoneKind::Dev}else{hearth_contain::zone_run::ZoneKind::Agent};
            let spec=hearth_contain::zone_run::parse_run_args(zone_kind,rest)?;
            hearth_contain::zone_run::exec_zone(&spec)?;
            Ok(())
        }
        _=>Err("use status [--require-enforcement], firewall-handle, wall-status [AFTER_COOKIE], wall-crossview, wall-neighbors, wall-rollout off|shadow|autonomous, wall-unsever COOKIE, gate-status, gate-reverse ID, managed-ready SHA256 UID [UID ...], managed-trial UID [UID ...], delivery, zone-ready ZONE INODE, release ZONE, prepare-feed SOURCE CONSENT EXPIRY, diff FILE, apply FILE --confirm 30s, profile NAME --confirm 30s, confirm ID, rollback ID, end-preview, use-feed --confirm 30s, settings, edit REVISION --confirm 30s, apps, app ACTION TOKEN, transition-request --next SHA256|absent, unlock --reason upgrade --signed - or run --zone offline|dev|agent PROJECT [OPTIONS] -- PROGRAM [ARGS]".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_requires_a_digest_and_distinct_canonical_uids() -> Result<()> {
        let digest = "1".repeat(64);
        assert_eq!(
            managed_query(&digest, &["60513", "65533", "1000"])?,
            format!("managed-ready {digest} 60513 65533 1000")
        );
        for bad in ["0", "+1000", "65534", "1000", "1001 1002"] {
            assert!(managed_query(&digest, &["1000", bad]).is_err());
        }
        assert!(managed_query(&digest, &[]).is_err());
        assert!(managed_query("wrong", &["1000"]).is_err());
        Ok(())
    }

    #[test]
    fn readiness_requires_an_exact_zone_and_inode() -> Result<()> {
        assert_eq!(zone_query("25", "902")?, "zone-ready 25 902");
        for (id, inode) in [
            ("0", "4"),
            ("1", "1"),
            ("+1", "222"),
            ("4", "9 7"),
            ("4294967296", "99"),
            ("3", "18446744073709551616"),
        ] {
            assert!(zone_query(id, inode).is_err());
        }
        Ok(())
    }

    #[test]
    fn status_reports_a_hold_without_implying_admission() -> Result<()> {
        let old = br#"[1,"lsm","balanced",false,false,true,[]]"#;
        let paused = br#"[1,"lsm","strict",false,false,true,[],0,null,true]"#;
        let invalid = br#"[1,"lsm","strict",false,false,true,[],0,null,1]"#;
        assert!(status_summary(old, false)?.0.contains("unconfirmed"));
        assert!(status_summary(paused, false)?.0.contains("on hold"));
        assert!(status_summary(invalid, false).is_err());
        assert!(!status_summary(paused, false)?.1);
        assert!(status_summary(paused, true).is_err());
        Ok(())
    }

    #[test]
    fn enforcement_requires_verified_files_and_committed_firewall() -> Result<()> {
        let active = serde_json::json!([
            1,
            "lsm",
            "balanced",
            false,
            false,
            true,
            [],
            0,
            null,
            false,
            true
        ]);
        let bytes = serde_json::to_vec(&active)?;
        assert!(status_summary(&bytes, true)?.1);
        assert!(status_summary(&bytes, false).is_err());
        for (field, value) in [
            (2, "off".into()),
            (2, "shadow".into()),
            (3, true.into()),
            (5, false.into()),
            (10, false.into()),
        ] {
            let mut packet = active.clone();
            packet[field] = value;
            assert!(!status_summary(&serde_json::to_vec(&packet)?, true)?.1);
        }
        for (field, value) in [(1, "cgroup".into()), (4, true.into()), (10, 1.into())] {
            let mut packet = active.clone();
            packet[field] = value;
            assert!(status_summary(&serde_json::to_vec(&packet)?, true).is_err());
        }
        Ok(())
    }
}
