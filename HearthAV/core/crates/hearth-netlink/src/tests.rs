use super::*;
use hearth_policy::Profile;

type TestResult = Result<(), Box<dyn std::error::Error>>;
#[test]
fn scope_and_shadow() -> TestResult {
    let rules = preview(&Policy::default());
    assert!(rules.starts_with("create table inet avfw"));
    assert_eq!(rules.matches("table inet ").count(), 2);
    for forbidden in [
        "flush",
        "iptables",
        "docker",
        "tailscale",
        "firewalld",
        "queue",
    ] {
        assert!(!rules.contains(forbidden));
    }
    let shadow = preview(&Policy::parse("profile = 'shadow'")?);
    assert!(!shadow.contains("drop\n") && !shadow.contains("policy drop"));
    assert!(shadow.contains("counter return"));
    Ok(())
}

#[test]
#[ignore = "Requires the isolated no-NIC VM created by guest.py"]
fn firewall_guest() -> TestResult {
    use std::net::TcpListener;
    use std::process::{Command, Stdio};
    assert!(fs::read_to_string("/proc/cmdline")?
        .split_whitespace()
        .any(|x| x == "hearth_firewall_guest"));
    let dir = Path::new("/state");
    runtime::fixture("add table inet vm_sidecar\nadd chain inet vm_sidecar other\n")?;
    // Never adopt a conflicting table merely because its name matches.
    runtime::fixture("add table inet avfw\nadd chain inet avfw foreign_chain\n")?;
    let mut conflict = Firewall::open(dir)?;
    assert!(conflict
        .apply(&Policy::default())
        .err()
        .ok_or("foreign table was adopted")?
        .contains("unrelated"));
    runtime::fixture("list chain inet avfw foreign_chain\n")?;
    drop(conflict);
    runtime::fixture("delete table inet avfw\n")?;
    let mut fw = Firewall::open(dir)?;
    assert!(Firewall::open(dir).is_err());
    let balanced = Policy::default();
    let lockdown = Policy::parse("profile = 'lockdown'")?;
    assert!(fw.apply(&lockdown).is_err()); // Would block DNS.
    let server = TcpListener::bind("198.51.100.1:22")?;
    let mut client = Command::new("/bin/ip")
        .args([
            "netns",
            "exec",
            "remote",
            "/bin/busybox",
            "nc",
            "198.51.100.1",
            "22",
        ])
        .stdin(Stdio::piped())
        .spawn()?;
    let (session, _) = server.accept()?;
    assert!(fw.apply(&balanced).is_err()); // Would prevent SSH reconnect.
    let server_policy = Policy::parse(
        "profile='server'\n[[rules]]\naction='allow'\ndirection='in'\nprotocol='tcp'\nport=22",
    )?;
    let unsafe_replies = Policy::parse(&format!(
        "{}\n[[rules]]\naction='deny'\ndirection='out'\nprotocol='tcp'\ncidr='198.51.100.2'",
        server_policy.render()
    ))?;
    assert!(fw.apply(&unsafe_replies).is_err());
    fw.apply(&server_policy)?;
    assert_eq!(fw.poll()?, None);
    fw.confirm()?;
    assert!(fw.source().ok_or("missing source")?.protected().is_empty());
    assert!(!fw
        .current()
        .ok_or("missing effective policy")?
        .protected()
        .is_empty());
    drop(session);
    let _ = client.kill();
    client.wait()?;
    println!("DNS and SSH preflight passed");
    fw.apply(&balanced)?;
    fw.rollback()?;
    assert_eq!(
        fw.current().ok_or("missing effective policy")?.profile(),
        Profile::Server
    );
    fw.apply(&balanced)?;
    if let State::Pending(_, deadline) = &mut fw.state {
        *deadline = Instant::now();
    }
    assert!(fw.confirm().is_err());
    assert_eq!(fw.poll()?, Some("fw.rollback"));
    assert_eq!(
        fw.current().ok_or("missing effective policy")?.profile(),
        Profile::Server
    );
    fw.apply(&balanced)?;
    drop(fw);
    let mut fw = Firewall::open(dir)?;
    assert_eq!(
        fw.current().ok_or("missing effective policy")?.profile(),
        Profile::Server
    );
    println!("Rollback and crash recovery passed");
    // A message from another process should trigger a repair. Direct invocation
    // of fixture in this process tests that own notifications are ignored.
    assert_eq!(fw.poll()?, None);
    let status = Command::new(std::env::current_exe()?)
        .args(["--ignored", "--exact", "tests::tamper_guest"])
        .status()?;
    assert!(status.success());
    assert_eq!(fw.poll()?, Some("fw.tamper"));
    assert_eq!(fw.poll()?, None);
    runtime::fixture("list chain inet avfw host_input\n")?;
    runtime::fixture("list chain inet vm_sidecar other\n")?;
    println!("Tamper repair and coexistence passed");

    let service_exception=Policy::parse("profile='balanced'\nc2=['203.0.113.9']\n[[rules]]\naction='allow'\ndirection='out'\nprotocol='tcp'\nport=7007\ncidr='203.0.113.9'")?;
    fw.apply(&service_exception)?;
    fw.confirm()?;
    assert!(fw.terminate_blocked("203.0.113.9".parse()?).is_err());
    let mut listener = Command::new("/bin/ip")
        .args([
            "netns",
            "exec",
            "remote",
            "/bin/busybox",
            "nc",
            "-l",
            "-p",
            "7007",
        ])
        .stdin(Stdio::piped())
        .spawn()?;
    let addr = "203.0.113.9:7007".parse::<std::net::SocketAddr>()?;
    let start = Instant::now();
    let tcp = loop {
        match std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            Ok(stream) => break stream,
            Err(_) if start.elapsed() < Duration::from_secs(2) => {
                std::thread::sleep(Duration::from_millis(40))
            }
            Err(e) => panic!("guest peer did not start {e}"),
        }
    };
    fw.apply(&balanced)?;
    fw.confirm()?;
    println!("Explicit outbound service exception and reply passed");
    let udp = std::net::UdpSocket::bind("0.0.0.0:0")?;
    udp.connect(addr)?;
    udp.send(b"a")?;
    let loose = std::net::UdpSocket::bind("0.0.0.0:0")?;
    loose.send_to(b"a", addr)?;
    let blocked = Policy::parse("profile='balanced'\nc2=['203.0.113.9']")?;
    fw.apply(&blocked)?;
    fw.confirm()?;
    assert!(fw.terminate_blocked("198.51.100.2".parse()?).is_err());
    assert_eq!(diag::purge_requests(addr.ip())?.len(), 3);
    assert_eq!(fw.terminate_blocked(addr.ip())?, 2);
    assert!(diag::purge_requests(addr.ip())?.is_empty());
    assert!(tcp.take_error()?.is_some());
    assert!(udp.peer_addr().is_err() || udp.take_error()?.is_some());
    assert!(loose.send_to(b"b", addr).is_err());
    let _ = listener.kill();
    listener.wait()?;
    println!("Cookie-scoped TCP/UDP termination and connectionless datagram denial passed");

    let shadow = Policy::parse("profile='shadow'")?;
    fw.apply(&shadow)?;
    fw.confirm()?;
    assert!(matches!(fw.state, State::Shadow(..)));
    assert!(loose.send_to(b"b", addr).is_ok());
    fw.rollback()?;
    assert!(loose.send_to(b"b", addr).is_err());
    println!("Shadow and manual restore passed");
    // One connection to each fixture port in the guest-only namespace. The
    // source shares a protected, directly connected RFC1918 subnet with us.
    let public=Policy::parse("profile='public'\nprotected=['10.111.120.0/24']\n[[rules]]\naction='allow'\ndirection='in'\nprotocol='tcp'\nport=22")?;
    fw.apply(&public)?;
    fw.confirm()?;
    let local = TcpListener::bind("10.111.120.1:22")?;
    let peer: IpAddr = "10.111.120.2".parse()?;
    let exemptions = &fw.revision().ok_or("missing policy")?.rate_exempt;
    assert!(!exemptions.contains(&peer));
    assert!(exemptions.contains(&"198.51.100.2".parse()?)); // gateway
    assert!(exemptions.contains(&"203.0.113.53".parse()?)); // resolver
    let probe = |case: &str| -> TestResult {
        let result = Command::new("/bin/ip")
            .args([
                "netns",
                "exec",
                "remote",
                "/verify",
                "--ignored",
                "--exact",
                "tests::lan_peer_guest",
            ])
            .env("HEARTH_LAN_CASE", case)
            .output()?;
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert!(
            result.status.success() && stdout.contains("1 passed"),
            "{stdout}"
        );
        Ok(())
    };
    probe("open")?;
    let (socket, from) = local.accept()?;
    assert_eq!(from.ip(), peer);
    drop(socket);
    runtime::fixture("get element inet avfw ssh4 { 10.111.120.2 }\n")?;
    probe("closed")?;
    runtime::fixture("get element inet avfw seen4 { 10.111.120.2 . 7523 }\n")?;
    // Simulate a kernel ban without generating a scan or password attempts.
    runtime::fixture("add element inet avfw ban4 { 10.111.120.2 timeout 15m }\n")?;
    probe("banned")?;
    println!("Public LAN SSH meter, closed-port tracking and ban passed");
    Ok(())
}

#[test]
#[ignore = "Only run by firewall_guest in a disposable QEMU guest"]
fn tamper_guest() -> TestResult {
    runtime::fixture("delete table inet avfw\n")?;
    Ok(())
}

#[test]
#[ignore = "Runs under an unprivileged UID with CAP_NET_ADMIN in guest.py"]
fn narrow_guest() -> TestResult {
    assert!(fs::read_to_string("/proc/cmdline")?
        .split_whitespace()
        .any(|x| x == "hearth_firewall_guest"));
    let status = fs::read_to_string("/proc/self/status")?;
    assert!(status.contains("CapEff:\t0000000000001000"));
    assert!(status.contains("Uid:\t980\t980\t"));
    let mut firewall = Firewall::open(Path::new("/narrow"))?;
    firewall.apply(&Policy::default())?;
    let now = Instant::now();
    assert!(firewall.pending());
    assert_eq!(firewall.poll()?, None);
    std::thread::sleep(CONFIRM);
    assert_eq!(firewall.poll()?, Some("fw.rollback"));
    assert!(now.elapsed() >= Duration::from_secs(30));
    assert!(firewall.current().is_none());
    println!("30-second rollback with CAP_NET_ADMIN only passed");
    Ok(())
}

#[test]
fn rejects_unsafe_checkpoint_permissions_and_competing_writers() -> TestResult {
    use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
    let root = std::env::temp_dir().join(format!("hearth-fw-state-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    let store = Store::open(&root)?;
    assert!(Store::open(&root).is_err());
    assert!(store.read()?.is_none());
    let old = Policy::default();
    store.stage(&old)?;
    store.promote()?;
    store.stage(&Policy::parse("profile='strict'")?)?;
    assert_eq!(store.read()?.ok_or("missing checkpoint")?, old);
    store.clear()?;
    let last = root.join(LAST_GOOD);
    fs::set_permissions(&last, fs::Permissions::from_mode(0o644))?;
    assert!(store.read().is_err());
    fs::remove_file(&last)?;
    symlink("fw.lock", &last)?;
    assert!(store.read().is_err());
    drop(store);
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755))?;
    assert!(Store::open(&root).is_err());
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
#[ignore = "One fixed LAN fixture connection in the isolated guest only"]
fn lan_peer_guest() -> TestResult {
    assert!(fs::read_to_string("/proc/cmdline")?
        .split_whitespace()
        .any(|x| x == "hearth_firewall_guest"));
    let case = std::env::var("HEARTH_LAN_CASE")?;
    let address = match case.as_str() {
        "closed" => "10.111.120.1:7523",
        "open" | "banned" => "10.111.120.1:22",
        _ => return Err("invalid guest fixture".into()),
    };
    let result = std::net::TcpStream::connect_timeout(&address.parse()?, Duration::from_secs(1));
    if case == "open" {
        drop(result?);
    } else {
        assert!(matches!(result,Err(e) if e.kind()==std::io::ErrorKind::TimedOut));
    }
    Ok(())
}

#[test]
fn local_rate_checks_precede_every_feed_or_service_exemption() -> TestResult {
    let policy=Policy::parse("profile='public'\nprotected=['10.0.0.0/8','fc00::/7','203.0.113.0/24']\n[[rules]]\naction='allow'\ndirection='in'\nprotocol='tcp'\nport=22")?;
    let output = compile::render(&policy, &["10.0.0.1".parse()?, "fd00::1".parse()?]);
    let (_, early) = output
        .split_once("chain early_threat_drop")
        .ok_or("missing early filter")?;
    let (before, after) = early
        .split_once("jump rate_guard")
        .ok_or("missing rate guard")?;
    assert!(!before.contains("@protected"));
    assert!(after.contains("ip saddr @protected4 return"));
    assert!(after.contains("ip6 saddr @protected6 return"));
    assert!(after.contains("tcp dport 22 return"));
    let guard = output
        .split_once("chain rate_guard")
        .and_then(|(_, tail)| tail.split_once("chain early_threat_drop"))
        .ok_or("missing rate chain")?
        .0;
    assert!(!guard.contains("@protected"));
    for (n, host) in [(4, "10.0.0.1/32"), (6, "fd00::1/128")] {
        let set = output
            .lines()
            .find(|l| l.contains(&format!("set rate_exempt{n} ")))
            .ok_or("missing rate set")?;
        assert!(set.ends_with(&format!("{{ {host} }}; }}")));
        assert!(guard.contains(&format!("@rate_exempt{n} return")));
        assert!(guard.contains(&format!("update @ssh{n}")));
        assert!(guard.contains(&format!("@ban{n} drop")));
        assert!(output.contains(&format!("saddr != @rate_exempt{n}")));
    }
    assert_eq!(guard.matches("limit rate over 6/minute").count(), 2);
    assert!(!output.contains("saddr != @protected"));
    Ok(())
}
