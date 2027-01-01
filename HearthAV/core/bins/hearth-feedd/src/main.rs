// SPDX-License-Identifier: GPL-2.0-only
//! Fetch one administrator-selected, signed CIDR snapshot. No implicit trust roots
//! or bundled datasets. The daemon stages, never activates, a received snapshot.
use hearth_feed::Mirror;
use hearth_ipc as ipc;
use hearth_policy::MAX_FEED_BYTES;
use std::{
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
// The installed binary always selects WebPKI. Only the isolated unit-test
// executable can supply the generated fixture root.
fn work(roots: ureq::tls::RootCerts) -> Result<()> {
    let file = Path::new("/etc/hearthd/feed");
    ipc::check_dir(Path::new("/etc/hearthd"), 0)?;
    let fh = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(file)?;
    let m = fh.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.nlink() != 1 || m.len() > 2048 {
        return Err("unsafe feed configuration".into());
    }
    let mut conf = String::new();
    fh.take(2049).read_to_string(&mut conf)?;
    if conf.len() > 2048 {
        return Err("unsafe feed configuration".into());
    }
    let mirror = Mirror::parse(&conf)?;
    let owner = ipc::account("hearthd")?;
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(ureq::tls::TlsConfig::builder().root_certs(roots).build())
        .proxy(None)
        .https_only(true)
        .max_redirects(0)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into();
    ipc::confine(true)?;
    let mut response = agent.get(mirror.url).call()?;
    if !response.status().is_success() {
        return Err("mirror did not return a snapshot".into());
    }
    let data = response
        .body_mut()
        .with_config()
        .limit(MAX_FEED_BYTES as u64)
        .read_to_vec()?;
    mirror.verify(
        &data,
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?;
    let file = ipc::sealed(&data)?;
    let sock = ipc::connect(&Path::new(ipc::ROOT).join("feed"), owner)?;
    ipc::send(&sock, b"snapshot", Some(&file))?;
    if ipc::receive(sock, false)?.0 != b"staged" {
        return Err("rejected by service".into());
    }
    Ok(())
}
fn main() {
    if work(ureq::tls::RootCerts::WebPki).is_err() {
        eprintln!("Feed unavailable or rejected. Existing policy unchanged.");
        std::process::exit(1)
    }
}

#[cfg(test)]
mod guest;
