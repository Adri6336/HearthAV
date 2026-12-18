// SPDX-License-Identifier: GPL-2.0-only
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
fn admin(data: &str) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("administrator authorization required".into());
    }
    let sock = ipc::connect(&Path::new(ROOT).join("control"), ipc::account("hearthd")?)?;
    ipc::send(&sock, data.as_bytes(), None)?;
    let (buf, _) = ipc::receive(&sock, false)?;
    let text = std::str::from_utf8(&buf)?;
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
    if data.starts_with("zone-ready ") && text != "ready" {
        return Err("zone readiness was not confirmed".into());
    }
    println!("{text}");
    Ok(())
}
fn zone_query(id: &str, inode: &str) -> Result<String> {
    let zone = id.parse::<u32>()?;
    let leaf = inode.parse::<u64>()?;
    if zone == 0 || leaf <= 1 || id != zone.to_string() || inode != leaf.to_string() {
        return Err("expected a zone number and the dedicated cgroup inode".into());
    }
    Ok(format!("zone-ready {zone} {leaf}"))
}
fn status() -> Result<()> {
    let uid = unsafe { libc::getuid() };
    let sock = ipc::connect(
        &Path::new(ROOT).join(format!("uid-{uid}/alerts")),
        ipc::account("hearthd")?,
    )?;
    let (buf, _) = ipc::receive(&sock, false)?;
    println!("{}", status_summary(&buf)?);
    Ok(())
}
fn status_summary(buf: &[u8]) -> Result<String> {
    let data = serde_json::from_slice::<Vec<serde_json::Value>>(buf)?;
    if !matches!(data.len(), 7 | 9 | 10) {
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
    let mut message = format!("{mode}. Firewall profile {profile}.");
    if data[3].as_bool().ok_or("invalid pending status")? {
        message.push_str(" Waiting for confirmation.");
    }
    if data[4].as_bool().ok_or("invalid coverage")? {
        message.push_str(" Home folder monitoring is incomplete.");
    }
    if let Some(paused) = data.get(9) {
        if paused.as_bool().ok_or("invalid external task status")? {
            message.push_str(
                " An online task is on hold. Ask an administrator to check its isolation.",
            );
        }
    }
    Ok(message)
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
        ["status"]=>status(),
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
        _=>Err("use status, zone-ready ZONE INODE, release ZONE, prepare-feed SOURCE CONSENT EXPIRY, diff FILE, apply FILE --confirm 30s, profile NAME --confirm 30s, confirm ID, rollback ID, end-preview, use-feed --confirm 30s, settings, edit REVISION --confirm 30s, apps, app ACTION TOKEN, transition-request --next SHA256|absent, unlock --reason upgrade --signed - or run --zone offline PROJECT -- PROGRAM [ARGS]".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(!status_summary(old)?.contains("ready"));
        assert!(status_summary(paused)?.contains("on hold"));
        assert!(status_summary(invalid).is_err());
        Ok(())
    }
}
