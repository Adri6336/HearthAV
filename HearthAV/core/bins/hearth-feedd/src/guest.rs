// SPDX-License-Identifier: GPL-2.0-only
//! Guest-only workers. Run using tests/guest.py. A process that installs
//! seccomp and Landlock must never share the ordinary Cargo test harness.
use super::*;
use std::time::{Duration, Instant};
use ureq::tls::{Certificate, RootCerts};

fn isolated(expected: u32) -> Result<()> {
    if !fs::read_to_string("/proc/cmdline")?
        .split_ascii_whitespace()
        .any(|s| s == "hearth_feed_guest")
    {
        return Err("Requires the disposable feed guest".into());
    }
    // SAFETY: geteuid has no preconditions.
    assert_eq!(unsafe { libc::geteuid() }, expected);
    assert!(fs::read_to_string("/proc/self/status")?.contains("CapEff:\t0000000000000000"));
    Ok(())
}

#[test]
#[ignore = "Confined fetcher in the no-NIC HTTPS mirror test"]
fn sender() -> Result<()> {
    isolated(981)?;
    let case = std::env::var("FIXTURE")?;
    let ca = fs::read("/ca.der")?;
    let roots = if case == "untrusted" {
        RootCerts::WebPki
    } else {
        RootCerts::new_with_certs(&[Certificate::from_der(&ca).to_owned()])
    };
    let result = work(roots);
    // The readable administrator configuration becomes inaccessible under
    // Landlock, and seccomp rejects an unrelated harmless syscall.
    let denied = fs::read("/etc/hearthd/feed")
        .err()
        .ok_or("no filesystem confinement")?;
    assert_eq!(denied.raw_os_error(), Some(libc::EACCES));
    // SAFETY: getppid has no arguments and produces no changes.
    assert_eq!(unsafe { libc::syscall(libc::SYS_getppid) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    if case == "valid" {
        result?;
    } else {
        let message = result
            .err()
            .ok_or("unexpected staging")?
            .to_string()
            .to_lowercase();
        let expected = match case.as_str() {
            "untrusted" | "wrong-name" => "certificate",
            "redirect" => "mirror did not return a snapshot",
            "tamper" => "signature",
            "expired" => "invalid feed lifetime",
            "source" => "wrong feed source",
            "unsigned" => "invalid feed length",
            "private" => "protected",
            "prefix4" | "prefix6" => "host-only feed contains a prefix",
            _ => return Err("unknown fixture".into()),
        };
        assert!(
            message.contains(expected),
            "expected {expected}, got {message}"
        );
    }
    println!("Confined HTTPS worker passed {case}");
    Ok(())
}

#[test]
#[ignore = "Credential-checked receiver in the no-NIC HTTPS mirror test"]
fn receiver() -> Result<()> {
    isolated(980)?;
    let uid = ipc::account("hearth-feedd")?;
    let mut listener = ipc::Listener::feed(&Path::new(ipc::ROOT).join("feed"), Some(uid))?;
    let start = Instant::now();
    let sock = loop {
        if let Some(fd) = listener.request(|| Some(uid))? {
            break fd;
        }
        if start.elapsed() > Duration::from_secs(15) {
            return Err("missing sealed message".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(ipc::peer(&sock)?, 981);
    let (message, file) = ipc::receive(&sock, true)?;
    assert_eq!(message, b"snapshot");
    let data = ipc::read_sealed(file.ok_or("missing memfd")?, MAX_FEED_BYTES as u64)?;
    let config = fs::read_to_string("/etc/hearthd/feed")?;
    let mirror = Mirror::parse(&config)?;
    assert_eq!(mirror.kind, "c2");
    let (ranges, _) = mirror.snapshot(
        &data,
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?;
    assert_eq!(
        ranges,
        vec!["203.0.113.9/32".parse()?, "2001:db8:113::a/128".parse()?]
    );
    ipc::send(sock, b"staged", None)?;
    println!(
        "Independent verification of sender UID, sealed memfd, signature, IPv4 and IPv6 passed"
    );
    Ok(())
}
