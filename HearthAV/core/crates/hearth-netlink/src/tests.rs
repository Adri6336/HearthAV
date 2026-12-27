use super::*;
#[path = "vpn_guest.rs"]
mod vpn;
use hearth_policy::Profile;
use std::time::Instant;

type TestResult = Result<(), Box<dyn std::error::Error>>;
#[test]
fn managed_firewall_rejects_weak_checkpoints_and_broad_allowances() -> TestResult {
    assert!(managed_policy(None).is_err());
    for profile in ["balanced", "server", "public", "shadow"] {
        assert!(managed_policy(Some(&Policy::parse(&format!("profile='{profile}'"))?)).is_err());
    }
    for profile in ["strict", "lockdown"] {
        let source = format!("profile='{profile}'\n[[rules]]\naction='allow'\nprotocol='tcp'\n");
        for rule in [
            "direction='in'\nport=22",
            "direction='out'\ncidr='203.0.113.8'",
        ] {
            assert!(managed_policy(Some(&Policy::parse(&format!("{source}{rule}"))?)).is_err());
        }
        // Prefix-0 CIDRs are rejected directly by Policy::parse across all profiles (V2-038).
        for bad_cidr in ["0.0.0.0/0", "::/0"] {
            assert!(Policy::parse(&format!(
                "{source}direction='in'\nport=22\ncidr='{bad_cidr}'"
            ))
            .is_err());
        }
        for rule in [
            "direction='out'\nport=53",
            "direction='in'\nport=443\ncidr='203.0.113.8'",
        ] {
            managed_policy(Some(&Policy::parse(&format!("{source}{rule}"))?))?;
        }
    }
    let recovery = compile::local_recovery();
    assert!(!recovery.contains("policy accept") && !recovery.contains("dport"));
    assert_eq!(recovery.matches("policy drop").count(), 3);
    assert_eq!(recovery.matches("accept").count(), 2);
    Ok(())
}

#[test]
fn capacity_tracks_each_family_and_tier_even_when_manual_entries_are_hidden() -> TestResult {
    use hearth_policy::Cidr;
    use std::net::Ipv4Addr;
    let mut hosts: Vec<_> = (0..MAX_LIVE_ELEMENTS)
        .map(|n| Cidr::host(Ipv4Addr::from(0x0b00_0000u32 + n as u32 * 2).into()))
        .collect();
    let manual = Policy::default().with_feeds(&[], &hosts)?;
    check_capacity(&manual)?;
    let hidden = manual.with_feed(true, &["11.0.0.0/16".parse()?], 1234)?;
    assert_eq!(hidden.outbound().len(), 1);
    check_capacity(&hidden)?;
    let overflow = hidden.with_feed(false, &["2001:db8:1::1".parse()?], 1234)?;
    assert_eq!(check_capacity(&overflow).err().as_deref(), Some(CAPACITY));
    hosts.truncate(MAX_LIVE_ELEMENTS / 2);
    hosts.push("11.1.0.0/30".parse()?);
    let mixed = Policy::default().with_feeds(&[], &hosts)?;
    assert_eq!(check_capacity(&mixed).err().as_deref(), Some(CAPACITY));
    *hosts.last_mut().ok_or("missing sample")? = "2001:db8:2::/64".parse()?;
    check_capacity(&Policy::default().with_feeds(&[], &hosts)?)?;
    Ok(())
}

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
    runtime::fixture("add table inet vm_sidecar\nadd chain inet vm_sidecar other { type filter hook output priority 0; policy accept; }\nadd rule inet vm_sidecar other udp dport 7452 counter drop\n")?;
    // Synthetic Tailscale-style hooks only. No control plane or credentials.
    runtime::fixture("add table ip ts_fixture\nadd chain ip ts_fixture ts-input { type filter hook input priority 0; policy accept; }\nadd rule ip ts_fixture ts-input iifname \"tailscale0\" counter accept\nadd chain ip ts_fixture ts-forward { type filter hook forward priority 0; policy accept; }\nadd rule ip ts_fixture ts-forward oifname \"tailscale0\" counter accept\n")?;
    coexistence_guest()?;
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
    assert!(safe_mode(dir).is_err());
    assert!(!dir.join(CANDIDATE).try_exists()?);
    runtime::fixture("delete table inet avfw\n")?;
    let mut fw = Firewall::open(dir)?;
    let idle = Duration::from_millis(250);
    let fast = Duration::from_millis(20);
    // A fresh controller has no network refresh deadline yet. Treating
    // its initial timestamp as overdue would keep the daemon spinning.
    assert_eq!(fw.wait_limit(idle, fast), idle);
    assert!(Firewall::open(dir).is_err());
    let local_only = prepare(&Policy::parse(
        "profile='balanced'\nc2=['192.0.2.111','2001:db8:111::77']",
    )?)?;
    assert!(local_only.bpf_outbound()?.is_empty());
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
    assert!(fw.wait_limit(idle, fast) <= fast);
    fw.confirm()?;
    assert_eq!(fw.wait_limit(idle, fast), idle);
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
        *deadline = Duration::ZERO;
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
    std::thread::sleep(Duration::from_millis(300));
    let status = Command::new(std::env::current_exe()?)
        .args(["--ignored", "--exact", "tests::tamper_guest"])
        .status()?;
    assert!(status.success());
    use std::os::fd::AsRawFd;
    let mut watcher = libc::pollfd {
        fd: fw.wait_fd().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: the single writable pollfd borrows the live controller socket.
    assert_eq!(unsafe { libc::poll(&mut watcher, 1, 1000) }, 1);
    assert_ne!(watcher.revents & libc::POLLIN, 0);
    assert_eq!(fw.poll()?, Some("fw.tamper"));
    println!("Idle firewall wake and pending deadline passed");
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
    assert!(fw.wait_limit(idle, fast) <= fast);
    assert!(loose.send_to(b"b", addr).is_ok());
    fw.rollback()?;
    assert!(loose.send_to(b"b", addr).is_err());
    fw.apply(&shadow)?;
    fw.confirm()?;
    if let State::Shadow(_, deadline) = &mut fw.state {
        assert!(deadline.saturating_sub(uptime()?) > Duration::from_secs(86390));
        *deadline = Duration::ZERO;
    }
    assert_eq!(fw.poll()?, Some("fw.rollback"));
    assert!(loose.send_to(b"b", addr).is_err());
    fw.apply(&shadow)?;
    fw.confirm()?;
    assert!(loose.send_to(b"b", addr).is_ok());
    drop(fw);
    let mut fw = Firewall::open(dir)?;
    assert_eq!(fw.source(), Some(&blocked));
    assert!(loose.send_to(b"b", addr).is_err());
    println!("Shadow manual restore, deadline and interrupted preview passed");
    ipv6_guest(&mut fw)?;
    if Path::new("/fixture-pki").is_dir() {
        fw = openvpn_guest(fw, dir)?;
    }
    let mut fw = vpn_guest(fw, dir)?;
    app_guest(&mut fw)?;
    // One connection to each fixture port in the guest-only namespace. The
    // source shares a protected, directly connected RFC1918 subnet with us.
    let public=Policy::parse("profile='public'\nprotected=['10.111.120.0/24']\n[[rules]]\naction='allow'\ndirection='in'\nprotocol='tcp'\nport=22")?;
    fw.apply(&public)?;
    fw.confirm()?;
    rate_guest(&fw)?;
    let table = runtime::existing()?.ok_or("table missing")?;
    let shadow = public.with_profile(Profile::Shadow)?;
    fw.apply(&shadow)?;
    fw.confirm()?;
    retained_bans(table)?;
    fw.rollback()?;
    retained_bans(table)?;
    fw.apply(&public.with_profile(Profile::Server)?)?;
    fw.confirm()?;
    retained_bans(table)?;
    drop(fw);
    let fw = Firewall::open(dir)?;
    retained_bans(table)?;
    let denied = remote("banned").output()?;
    assert!(
        denied.status.success() && String::from_utf8_lossy(&denied.stdout).contains("1 passed")
    );
    feed_guest(fw, dir, table)?;
    coexistence_guest()?;
    println!("Foreign active hook and synthetic overlay chains and policy route passed");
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
    drop(firewall);
    safe_mode(Path::new("/narrow"))?;
    runtime::fixture("list chain inet avfw recovery_input\n")?;
    recover(Path::new("/narrow"))?;
    assert!(runtime::existing()?.is_none());
    println!("30-second rollback and clean first-boot recovery with CAP_NET_ADMIN only passed");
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
    assert!(store.restore(true).is_err());
    let old = Policy::default();
    store.stage(&old)?;
    store.promote()?;
    store.stage(&Policy::parse("profile='strict'")?)?;
    // Never promote a trial or erase evidence when the confirmed policy
    // does not satisfy the managed requirements.
    assert!(store.restore(true).is_err());
    assert!(root.join(CANDIDATE).try_exists()?);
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
    if matches!(case.as_str(), "split-dns" | "openvpn-dns") {
        return vpn::answer(case == "openvpn-dns");
    }
    use std::net::{TcpListener, TcpStream};
    // The port-22 endpoint is a bare socket in the VM, never sshd. Both
    // test addresses and both service ports are constants, not probe inputs.
    for (open, closed) in [
        ("10.111.120.1:22", "10.111.120.1:7523"),
        ("[fd42:111:120::1]:22", "[fd42:111:120::1]:7523"),
    ] {
        let address = open.parse()?;
        let attempt = |addr| TcpStream::connect_timeout(&addr, Duration::from_millis(240));
        match case.as_str() {
            "closed" => assert!(
                matches!(attempt(closed.parse()?), Err(e) if e.kind()==std::io::ErrorKind::TimedOut)
            ),
            "open" => drop(attempt(address)?),
            "burst" => {
                for _ in 0..12 {
                    drop(attempt(address)?);
                }
                assert!(
                    matches!(attempt(address), Err(e) if e.kind()==std::io::ErrorKind::TimedOut)
                );
            }
            "banned" => assert!(
                matches!(attempt(address), Err(e) if e.kind()==std::io::ErrorKind::TimedOut)
            ),
            "app-allow" | "app-deny" => {
                let stream = attempt("[2001:db8:113::9]:7007".parse()?);
                if case == "app-allow" {
                    drop(stream?);
                } else {
                    let error = stream.err().ok_or("unexpected app access")?;
                    assert!(
                        matches!(
                            error.kind(),
                            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::TimedOut
                        ),
                        "{error}"
                    );
                }
                break;
            }
            "serve-v6" => {
                let (mut stream, _) = TcpListener::bind("[2001:db8:113::9]:7007")?.accept()?;
                stream.set_read_timeout(Some(Duration::from_secs(8)))?;
                let _ = stream.read(&mut [0]);
                break;
            }
            _ => return Err("invalid guest fixture".into()),
        }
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

fn vpn_guest(mut fw: Firewall, dir: &Path) -> Result<Firewall, Box<dyn std::error::Error>> {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    let policy = Policy::parse(
        r#"profile = "public"
c2 = ["2001:db8:113::42"]
[[endpoints]]
kind = "wireguard"
direction = "out"
peer = "2001:db8:113::42"
port = 54321
reply_port = 54320
[[endpoints]]
kind = "ssh"
direction = "in"
peer = "fd42:111:45::2"
port = 23022
[[rules]]
action = "allow"
direction = "in"
protocol = "tcp"
cidr = "fd42:111:45::2"
port = 23022
[[rules]]
action = "allow"
direction = "in"
protocol = "udp"
cidr = "2001:db8:113::42"
port = 54320
"#,
    )?;
    fw.apply(&policy)?;
    fw.confirm()?;
    assert_eq!(fw.source().ok_or("missing policy")?.outbound().len(), 1);
    assert!(fw
        .current()
        .ok_or("missing policy")?
        .bpf_outbound()?
        .is_empty());
    assert!(fw.terminate_blocked("2001:db8:113::42".parse()?).is_err());
    let ping = |allowed: bool| -> TestResult {
        for (program, target) in [("ping", "10.123.45.2"), ("ping6", "fd42:111:45::2")] {
            let status = Command::new("/bin/busybox")
                .args([program, "-c", "1", "-W", "3", target])
                .stdout(Stdio::null())
                .status()?;
            assert_eq!(
                status.success(),
                allowed,
                "unexpected echo policy on {target}"
            );
        }
        let peer = Command::new("/bin/wg")
            .args(["show", "tunnel0", "endpoints"])
            .output()?;
        assert!(
            peer.status.success()
                && String::from_utf8_lossy(&peer.stdout).contains("[2001:db8:113::42]:54321")
        );
        Ok(())
    };
    ping(true)?;
    println!("Public tunnel echo over IPv4 and IPv6 passed");
    let ssh = || {
        Command::new("/bin/ip")
            .args([
                "netns",
                "exec",
                "remote",
                "/bin/ssh",
                "-F",
                "/dev/null",
                "-i",
                "/run/client",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "UserKnownHostsFile=/run/known",
                "-o",
                "ConnectTimeout=4",
                "-o",
                "ServerAliveInterval=2",
                "-o",
                "ServerAliveCountMax=2",
                "-p",
                "23022",
                "tester@fd42:111:45::1",
                "echo ready; read token; echo \"$token\"",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
    };
    let open = || -> Result<_, Box<dyn std::error::Error>> {
        let mut session = ssh()?;
        let mut reader = BufReader::new(session.stdout.take().ok_or("no ssh pipe")?);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        assert_eq!(line.trim(), "ready");
        Ok((session, reader))
    };
    let (mut session, mut reader) = open()?;
    assert!(fw.apply(&Policy::default()).is_err()); // even if the declared custom SSH endpoint is omitted
    let deny_ssh = policy
        .render()
        .replacen("action = \"allow\"", "action = \"deny\"", 1);
    assert!(fw.apply(&Policy::parse(&deny_ssh)?).is_err());
    let deny_egress = format!(
        "{}\n[[rules]]\naction='deny'\nprotocol='udp'\ndirection='out'\nport=54321",
        policy.render()
    );
    assert!(fw.apply(&Policy::parse(&deny_egress)?).is_err());
    let deny_ingress = policy.render().replace(
        "action = \"allow\"\nprotocol = \"udp\"",
        "action = \"deny\"\nprotocol = \"udp\"",
    );
    assert!(fw.apply(&Policy::parse(&deny_ingress)?).is_err());
    let dns = "[[rules]]\naction='allow'\nprotocol='udp'\ndirection='out'\nport=53\n[[rules]]\naction='allow'\nprotocol='tcp'\ndirection='out'\nport=53";
    let strict = policy.with_profile(Profile::Strict)?;
    let no_tunnel = Policy::parse(&format!("{}\n{dns}", strict.render()))?;
    assert!(fw.apply(&no_tunnel).is_err());
    let strict = Policy::parse(&format!("{}\n[[rules]]\naction='allow'\nprotocol='udp'\ndirection='out'\nport=54321\ncidr='2001:db8:113::42'",no_tunnel.render()))?;
    fw.apply(&strict)?;
    fw.confirm()?;
    drop(fw);
    let fw = Firewall::open(dir)?;
    let exempt = &fw.revision().ok_or("missing policy")?.rate_exempt;
    assert!(exempt.contains(&"fd42:111:45::2".parse()?));
    assert!(!exempt.contains(&"2001:db8:113::42".parse()?));
    // Strict denies new echoes. Exercise fresh TCP and UDP transfers over
    // both tunnel families on the explicitly allowed private DNS service.
    ping(false)?;
    vpn::questions()?;
    println!("Strict tunnel echo denied and dual-stack DNS passed");
    session
        .stdin
        .take()
        .ok_or("no ssh input")?
        .write_all(b"alive\n")?;
    let mut line = String::new();
    reader.read_line(&mut line)?;
    assert_eq!(line.trim(), "alive");
    assert!(session.wait()?.success());
    let (mut session, mut reader) = open()?;
    session
        .stdin
        .take()
        .ok_or("no ssh input")?
        .write_all(b"again\n")?;
    line.clear();
    reader.read_line(&mut line)?;
    assert_eq!(line.trim(), "again");
    assert!(session.wait()?.success());
    println!("WireGuard IPv4 and IPv6 over IPv6, authenticated OpenSSH reconnect and custom-port preflight passed");
    vpn::exercise(fw, dir, &strict)
}

fn remote(case: &str) -> std::process::Command {
    let mut command = std::process::Command::new("/bin/ip");
    command
        .args([
            "netns",
            "exec",
            "remote",
            "/verify",
            "--ignored",
            "--exact",
            "tests::lan_peer_guest",
        ])
        .env("HEARTH_LAN_CASE", case);
    command
}

fn rate_guest(fw: &Firewall) -> TestResult {
    use std::net::TcpListener;
    let local4 = TcpListener::bind("10.111.120.1:22")?;
    let local6 = TcpListener::bind("[fd42:111:120::1]:22")?;
    let revision = fw.revision().ok_or("missing revision")?;
    let fixtures = [(4, "10.111.120.2", local4), (6, "fd42:111:120::2", local6)];
    let exemptions = &revision.rate_exempt;
    for host in ["198.51.100.2", "203.0.113.53", "2001:db8:51::2"] {
        assert!(exemptions.contains(&host.parse()?));
    }
    let run = |case: &str| -> TestResult {
        let result = remote(case).output()?;
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert!(
            result.status.success() && stdout.contains("1 passed"),
            "{stdout}"
        );
        Ok(())
    };
    run("open")?;
    run("closed")?;
    for (n, host, socket) in &fixtures {
        assert!(!exemptions.contains(&host.parse()?));
        let (_, from) = socket.accept()?;
        assert_eq!(from.ip(), host.parse::<IpAddr>()?);
        runtime::fixture(&format!("get element inet avfw ssh{n} {{ {host} }}\nget element inet avfw seen{n} {{ {host} . 7523 }}\n"))?;
    }
    // Only shorten the first two timeout windows. Do not edit or populate
    // dynamic elements. The actual Public meter and all jumps stay intact.
    let full = compile::render(&revision.effective, &revision.rate_exempt);
    assert_eq!(full.matches("timeout 15m;").count(), 2);
    assert_eq!(full.matches("timeout 2h;").count(), 2);
    let short = full
        .replace("timeout 15m;", "timeout 2s;")
        .replace("timeout 2h;", "timeout 2s;");
    let handle = runtime::existing()?.ok_or("missing table")?;
    runtime::fixture(&format!("delete table inet handle {handle}\n{short}"))?;
    run("burst")?;
    for stage in ["ban", "repeat", "serial"] {
        if stage != "ban" {
            std::thread::sleep(Duration::from_millis(2180));
            run("banned")?;
        }
        for (n, host, _) in &fixtures {
            runtime::fixture(&format!("get element inet avfw {stage}{n} {{ {host} }}\n"))?;
        }
    }
    run("banned")?;
    println!("Dual-stack Public LAN meters, closed-port tracking and automatic ban, repeat, serial passed");
    Ok(())
}

fn coexistence_guest() -> TestResult {
    runtime::fixture("list chain inet vm_sidecar other\n")?;
    runtime::fixture("list chain ip ts_fixture ts-input\n")?;
    runtime::fixture("list chain ip ts_fixture ts-forward\n")?;
    let route6 = std::process::Command::new("/bin/ip")
        .args(["-6", "route", "get", "fd7a:115c:a1e0::2"])
        .output()?;
    assert!(
        route6.status.success()
            && String::from_utf8_lossy(&route6.stdout).contains("dev tailscale0")
    );
    assert!(std::process::Command::new("/bin/busybox")
        .args(["ping6", "-c", "1", "-W", "2", "fd7a:115c:a1e0::2"])
        .output()?
        .status
        .success());
    let route = std::process::Command::new("/bin/ip")
        .args(["route", "get", "100.90.0.2"])
        .output()?;
    let output = String::from_utf8_lossy(&route.stdout);
    assert!(
        route.status.success() && output.contains("dev tailscale0") && output.contains("table 52"),
        "{output}"
    );
    let ping = std::process::Command::new("/bin/busybox")
        .args(["ping", "-c", "1", "-W", "2", "100.90.0.2"])
        .output()?;
    assert!(ping.status.success());
    for (local, host) in [
        ("0.0.0.0:0", "198.51.100.2:7452"),
        ("[::]:0", "[2001:db8:51::2]:7452"),
    ] {
        let socket = std::net::UdpSocket::bind(local)?;
        assert!(socket.send_to(b"a", host).is_err());
    }
    Ok(())
}

fn ipv6_guest(fw: &mut Firewall) -> TestResult {
    use std::net::{SocketAddr, TcpStream, UdpSocket};
    use std::process::Stdio;
    let addr: SocketAddr = "[2001:db8:113::9]:7007".parse()?;
    let exception = Policy::parse("profile='balanced'\nc2=['2001:db8:113::9']\n[[rules]]\naction='allow'\ndirection='out'\nprotocol='tcp'\ncidr='2001:db8:113::9'\nport=7007")?;
    fw.apply(&exception)?;
    fw.confirm()?;
    assert!(fw.terminate_blocked(addr.ip()).is_err());
    let mut server = remote("serve-v6").stdout(Stdio::null()).spawn()?;
    let start = Instant::now();
    let tcp = loop {
        match TcpStream::connect_timeout(&addr, Duration::from_millis(220)) {
            Ok(stream) => break stream,
            Err(_) if start.elapsed() < Duration::from_secs(2) => {
                std::thread::sleep(Duration::from_millis(40))
            }
            Err(error) => return Err(error.into()),
        }
    };
    let loose = UdpSocket::bind("[::]:0")?;
    assert!(loose.send_to(b"test", addr).is_err());
    fw.apply(&Policy::default())?;
    fw.confirm()?;
    let udp = UdpSocket::bind("[::]:0")?;
    udp.connect(addr)?;
    udp.send(b"test")?;
    loose.send_to(b"test", addr)?;
    fw.apply(&Policy::parse(
        "profile='balanced'\nc2=['2001:db8:113::9']",
    )?)?;
    fw.confirm()?;
    assert_eq!(diag::purge_requests(addr.ip())?.len(), 3);
    assert_eq!(fw.terminate_blocked(addr.ip())?, 2);
    assert!(diag::purge_requests(addr.ip())?.is_empty());
    assert!(tcp.take_error()?.is_some());
    assert!(udp.peer_addr().is_err() || udp.take_error()?.is_some());
    assert!(loose.send_to(b"test", addr).is_err());
    let _ = server.kill();
    server.wait()?;
    println!("IPv6 service exceptions, cookie-scoped TCP and connected UDP termination, unconnected UDP denial passed");
    Ok(())
}

fn feed_guest(mut fw: Firewall, dir: &Path, table: u64) -> TestResult {
    use std::net::UdpSocket;
    let local = UdpSocket::bind("0.0.0.0:0")?;
    let peer = "203.0.113.9:7007";
    let manual = Policy::parse("profile='balanced'\nc2=['2001:db8:113::9']\n[[rules]]\naction='deny'\nprotocol='tcp'\ndirection='in'\nport=23022")?;
    let snapshot = |at| -> Result<Policy, Box<dyn std::error::Error>> {
        Ok(manual.with_feed(true, &["203.0.113.9".parse()?], at)?)
    };
    let elapsed = |deadline| -> TestResult {
        while now()? < deadline {
            std::thread::sleep(Duration::from_millis(30));
        }
        Ok(())
    };
    assert!(fw.apply(&snapshot(now()?)?).is_err());
    let until = now()? + 3;
    fw.apply(&snapshot(until)?)?;
    fw.confirm()?;
    assert!(local.send_to(b"test", peer).is_err());
    elapsed(until)?;
    assert_eq!(fw.poll()?, Some("fw.feed_expired"));
    assert_eq!(fw.source(), Some(&manual));
    assert_eq!(fw.store.read()?, Some(manual.clone()));
    assert!(local.send_to(b"test", peer).is_ok());
    let until = now()? + 3;
    fw.apply(&snapshot(until)?)?;
    elapsed(until)?;
    assert!(fw.confirm().is_err());
    assert_eq!(fw.poll()?, Some("fw.rollback"));
    assert_eq!(fw.source(), Some(&manual));
    let until = now()? + 3;
    fw.apply(&snapshot(until)?)?;
    fw.confirm()?;
    drop(fw);
    elapsed(until)?;
    let fw = Firewall::open(dir)?;
    assert_eq!(fw.source(), Some(&manual));
    assert_eq!(fw.store.read()?, Some(manual.clone()));
    assert!(local.send_to(b"test", peer).is_ok());
    retained_bans(table)?;
    println!("Automatic ban state and repeat history survived preview, rollback, profile change, feed expiry and restart");
    println!(
        "Live feed exclusion, pending expiry rejection, expiry event and restart cleanup passed"
    );
    drop(fw);
    safe_mode(dir)?;
    runtime::fixture("list chain inet avfw recovery_input\n")?;
    runtime::fixture("list chain inet avfw recovery_output\n")?;
    let _one = std::net::TcpListener::bind("10.111.120.1:22")?;
    let _two = std::net::TcpListener::bind("[fd42:111:120::1]:22")?;
    for case in ["open", "closed"] {
        let result = remote(case).output()?;
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert!(
            result.status.success() && stdout.contains("1 passed"),
            "{stdout}"
        );
    }
    let fw = Firewall::open(dir)?;
    assert_eq!(fw.source(), Some(&manual));
    assert_eq!(fw.store.read()?, Some(manual));
    runtime::fixture("list chain inet avfw host_input\n")?;
    println!("Minimal recovery policy, dual-stack SSH and checkpoint restoration passed");
    Ok(())
}

fn retained_bans(handle: u64) -> TestResult {
    assert_eq!(runtime::existing()?, Some(handle));
    for (n, host) in [(4, "10.111.120.2"), (6, "fd42:111:120::2")] {
        for stage in ["serial", "prior", "history"] {
            runtime::fixture(&format!("get element inet avfw {stage}{n} {{ {host} }}\n"))?;
        }
    }
    Ok(())
}

fn app_guest(fw: &mut Firewall) -> TestResult {
    // An isolated child joins the fixture scope before dropping privilege.
    // This explicitly tests the packet-side gate without relying on BPF.
    let check = |inside: bool, uid: &str, case: &str| -> TestResult {
        let mut process = std::process::Command::new("/bin/sh");
        let program = if inside {
            "echo $$ >/sys/fs/cgroup/hearth.slice/hearth-agent.slice/hearth-agent-test.scope/cgroup.procs; exec \"$@\""
        } else {
            "exec \"$@\""
        };
        let output = process
            .args([
                "-ec",
                program,
                "fixture",
                "/bin/setpriv",
                "--reuid",
                uid,
                "--regid",
                uid,
                "--clear-groups",
                "--nnp",
                "--bounding-set=-all",
                "/verify",
                "--ignored",
                "--exact",
                "tests::lan_peer_guest",
            ])
            .env("HEARTH_LAN_CASE", case)
            .output()?;
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    };
    let mut grant = AppGrant {
        name: "test".into(),
        uid: 1000,
        peer: "2001:db8:113::9".parse()?,
        port: 7007,
        seconds: 60,
    };
    let policy = fw.source().ok_or("missing policy")?.clone();
    check(true, "1000", "app-deny")?;
    fw.app_grants(std::slice::from_ref(&grant))?;
    assert_eq!(runtime::app_sets()?, 1);
    fw.app_grants(&[grant.clone(), grant.clone()])?;
    assert_eq!(runtime::app_sets()?, 3);
    fw.app_grants(std::slice::from_ref(&grant))?;
    assert_eq!(runtime::app_sets()?, 1);
    check(false, "1000", "app-deny")?;
    check(true, "1001", "app-deny")?;
    let mut server = remote("serve-v6")
        .stdout(std::process::Stdio::null())
        .spawn()?;
    std::thread::sleep(Duration::from_millis(400));
    check(true, "1000", "app-allow")?;
    assert!(server.wait()?.success());
    fw.apply(&policy)?;
    assert_eq!(runtime::app_sets()?, 0);
    assert!(fw.app_grants(std::slice::from_ref(&grant)).is_err());
    fw.confirm()?;
    check(true, "1000", "app-deny")?;
    grant.seconds = 1;
    fw.app_grants(std::slice::from_ref(&grant))?;
    std::thread::sleep(Duration::from_millis(1100));
    check(true, "1000", "app-deny")?;
    fw.app_grants(&[])?;
    assert_eq!(runtime::app_sets()?, 0);
    grant.seconds = 60;
    let explicit=Policy::parse(&format!("{}\n[[rules]]\naction='deny'\nprotocol='tcp'\ndirection='out'\nport=7007\ncidr='2001:db8:113::9'",policy.render()))?;
    let blocked = policy.with_feed(true, &["2001:db8:113::9".parse()?], now()? + 120)?;
    for policy in [explicit, blocked] {
        fw.apply(&policy)?;
        fw.confirm()?;
        fw.app_grants(std::slice::from_ref(&grant))?;
        check(true, "1000", "app-deny")?;
    }
    fw.apply(&Policy::default())?;
    assert_eq!(runtime::app_sets()?, 0);
    // An upgrade can start from a legacy orphan even outside Strict.
    runtime::fixture("add set inet avfw app_uid31 { type uid; flags timeout; size 1; }\n")?;
    assert_eq!(runtime::app_sets()?, 1 << 31);
    fw.rollback()?;
    assert_eq!(runtime::app_sets()?, 0);
    println!("Strict app grant set cleanup on shrink, revoke, profile switch and rollback passed");
    println!("Strict app grant exact UID and cgroup, revocation, timeout, explicit deny and C2 precedence passed");
    Ok(())
}

#[test]
fn refresh_has_fixed_scope_and_keeps_timed_sets() -> TestResult {
    let mut names = [
        "early_threat_drop",
        "host_input",
        "host_output",
        "host_forward",
        "rate_guard",
        "escalate4",
        "escalate6",
        "hearth_standard_v2",
    ]
    .map(str::to_owned)
    .to_vec();
    let layout = compile::Layout::recognized(&names).ok_or("unknown layout")?;
    names.push("unexpected".into());
    assert!(compile::Layout::recognized(&names).is_none());
    let strict = Policy::parse("profile='strict'")?;
    let change = compile::refresh(&strict, &[], &layout, 1);
    assert!(change.contains("delete set inet avfw app_uid0"));
    assert!(
        !change.contains("flush table")
            && !change.contains("delete table")
            && !change.contains("flush ruleset")
    );
    for family in [4, 6] {
        for set in [
            "ssh", "burst", "seen", "serial", "ban", "history", "prior", "repeat",
        ] {
            assert!(!change.contains(&format!("set inet avfw {set}{family}")));
        }
    }
    let (_, after_c2) = change
        .split_once("ip6 daddr @c2_6 counter drop\n    ct state established,related accept")
        .ok_or("missing output threat check")?;
    let (_, after_app) = after_c2
        .split_once("jump app_services")
        .ok_or("missing app gate")?;
    assert!(after_app.starts_with("\n    counter drop"));
    Ok(())
}

// This is the fixture-only OpenVPN point-to-point TLS mode. Neither end
// connects to a provider or uses any installed client configurations.
fn openvpn_guest(mut fw: Firewall, dir: &Path) -> Result<Firewall, Box<dyn std::error::Error>> {
    use std::process::{Child, Command, Stdio};
    #[derive(Clone, Copy)]
    enum Transport {
        Udp,
        Tcp { client_port: &'static str },
    }
    fn launch(
        server: bool,
        round: u8,
        transport: Transport,
    ) -> Result<Child, Box<dyn std::error::Error>> {
        let (proto, server_port, client_port) = match transport {
            Transport::Udp => ("udp4", "34441", "34440"),
            Transport::Tcp { client_port } => (
                if server { "tcp4-server" } else { "tcp4-client" },
                "34443",
                client_port,
            ),
        };
        let (role, other, local, remote, port, other_port, tun, peer) = if server {
            (
                "server",
                "client",
                "203.0.113.42",
                "198.51.100.1",
                server_port,
                client_port,
                "10.214.0.2",
                "10.214.0.1",
            )
        } else {
            (
                "client",
                "server",
                "198.51.100.1",
                "203.0.113.42",
                client_port,
                server_port,
                "10.214.0.1",
                "10.214.0.2",
            )
        };
        let mut cmd = if server {
            let mut c = Command::new("/bin/ip");
            c.args([
                "netns",
                "exec",
                "remote",
                "/bin/openvpn",
                "--tls-server",
                "--dh",
                "none",
            ]);
            c
        } else {
            let mut c = Command::new("/bin/openvpn");
            c.arg("--tls-client");
            if matches!(transport, Transport::Tcp { .. }) {
                c.args(["--connect-retry", "1", "1"]);
            }
            c
        };
        let child = cmd
            .args([
                "--dev",
                "tun42",
                "--proto",
                proto,
                "--local",
                local,
                "--remote",
                remote,
                "--lport",
                port,
                "--rport",
                other_port,
                "--ifconfig",
                tun,
                peer,
                "--tls-version-min",
                "1.2",
                "--remote-cert-tls",
                other,
                "--verify-x509-name",
                &format!("guest-{other}"),
                "name",
                "--ca",
                "/fixture-pki/ca.crt",
                "--cert",
                &format!("/fixture-pki/{role}.crt"),
                "--key",
                &format!("/fixture-pki/{role}.key"),
                "--auth",
                "SHA256",
                "--cipher",
                "AES-256-GCM",
                "--data-ciphers",
                "AES-256-GCM",
                "--verb",
                "3",
                "--log",
                &format!("/run/{role}-{round}.log"),
            ])
            .stdin(Stdio::null())
            .spawn()?;
        Ok(child)
    }
    fn open(round: u8, transport: Transport) -> Result<[Child; 2], Box<dyn std::error::Error>> {
        let mut children = [
            launch(true, round, transport)?,
            launch(false, round, transport)?,
        ];
        let start = Instant::now();
        loop {
            let mut ready = 0;
            for (role, child) in ["server", "client"].into_iter().zip(children.iter_mut()) {
                let log =
                    fs::read_to_string(format!("/run/{role}-{round}.log")).unwrap_or_default();
                if child.try_wait()?.is_some() || start.elapsed() > Duration::from_secs(30) {
                    return Err(format!("OpenVPN {role} handshake failed: {log}").into());
                }
                if log.contains("VERIFY OK: depth=0")
                    && log.contains("Control Channel: TLSv1.")
                    && log.contains("Initialization Sequence Completed")
                    && (matches!(transport, Transport::Udp)
                        || log.contains("TCP connection established"))
                {
                    ready += 1;
                }
            }
            if ready == 2 {
                return Ok(children);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    fn close(children: [Child; 2]) -> TestResult {
        for mut c in children {
            c.kill()?;
            c.wait()?;
        }
        Ok(())
    }
    let ping = || -> TestResult {
        let reply = Command::new("/bin/busybox")
            .args(["ping", "-I", "tun42", "-c", "1", "-W", "4", "10.214.0.2"])
            .output()?;
        assert!(
            reply.status.success(),
            "OpenVPN data path: {} {}",
            String::from_utf8_lossy(&reply.stdout),
            String::from_utf8_lossy(&reply.stderr)
        );
        Ok(())
    };
    let base = Policy::parse(
        r#"profile="public"
c2=["203.0.113.42"]
[[endpoints]]
kind="openvpn-udp"
peer="203.0.113.42"
direction="out"
port=34441
reply_port=34440
[[rules]]
action="allow"
direction="in"
protocol="udp"
port=34440
cidr="203.0.113.42"
[[rules]]
action="allow"
direction="out"
protocol="tcp"
port=53
[[rules]]
action="allow"
direction="out"
protocol="udp"
port=53
"#,
    )?;
    fw.apply(&base)?;
    fw.confirm()?;
    let children = open(1, Transport::Udp)?;
    ping()?;
    let strict = base.with_profile(Profile::Strict)?;
    assert!(fw.apply(&strict).is_err());
    let rule="[[rules]]\naction='allow'\ndirection='out'\nprotocol='udp'\nport=34441\ncidr='203.0.113.42'";
    fw.apply(&Policy::parse(&format!("{}\n{rule}", strict.render()))?)?;
    fw.confirm()?;
    vpn::openvpn_questions()?;
    drop(fw);
    let fw = Firewall::open(dir)?;
    assert!(fw
        .current()
        .ok_or("missing policy")?
        .bpf_outbound()?
        .is_empty());
    assert!(fw.terminate_blocked("203.0.113.42".parse()?).is_err());
    vpn::openvpn_questions()?;
    close(children)?;
    let children = open(2, Transport::Udp)?;
    vpn::openvpn_questions()?;
    close(children)?;
    println!("OpenVPN mutual TLS, custom UDP endpoint, Strict preflight, restart and fresh tunnel passed");
    println!("HEARTH-OPENVPN-UDP-PASS");

    // Desktop-style outbound client rule only. No endpoints, protected
    // addresses, inbound grants or exemptions inherited from the UDP case.
    let mut fw = fw;
    let dns = Policy::parse(
        r#"profile="strict"
[[rules]]
action="allow"
direction="out"
protocol="tcp"
cidr="203.0.113.53"
port=53
[[rules]]
action="allow"
direction="out"
protocol="udp"
cidr="203.0.113.53"
port=53
[[rules]]
action="allow"
direction="out"
protocol="tcp"
cidr="10.214.0.2"
port=53
[[rules]]
action="allow"
direction="out"
protocol="udp"
cidr="10.214.0.2"
port=53
"#,
    )?;
    fw.apply(&dns)?;
    fw.confirm()?;
    let service = "203.0.113.42:34443".parse()?;
    // A silently dropped TCP SYN may time out. A refused connection
    // would mean that the unapproved packet reached the peer.
    let denied = std::net::TcpStream::connect_timeout(&service, Duration::from_secs(1))
        .err()
        .ok_or("Strict unexpectedly permitted the TCP endpoint")?;
    assert!(
        matches!(
            denied.kind(),
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::TimedOut
        ),
        "{denied}"
    );
    let tcp = Policy::parse(&format!(
        "{}\n[[rules]]\naction='allow'\ndirection='out'\nprotocol='tcp'\nport=34443\ncidr='203.0.113.42'",
        dns.render()
    ))?;
    fw.apply(&tcp)?;
    fw.confirm()?;
    assert!(tcp.endpoints().is_empty() && tcp.protected().is_empty());
    assert!(!fw
        .current()
        .ok_or("missing TCP policy")?
        .protected()
        .iter()
        .any(|c| c.contains(service.ip())));
    let udp = std::net::UdpSocket::bind("0.0.0.0:0")?;
    assert_eq!(
        udp.send_to(b"", service)
            .err()
            .and_then(|e| e.raw_os_error()),
        Some(libc::EPERM)
    );
    let children = open(
        3,
        Transport::Tcp {
            client_port: "34442",
        },
    )?;
    vpn::openvpn_questions()?;
    drop(fw);
    let fw = Firewall::open(dir)?;
    assert_eq!(fw.source(), Some(&tcp));
    vpn::openvpn_questions()?;
    close(children)?;
    // A different client source port forces a new TCP tuple and TLS
    // handshake, independent of any established flow from the first run.
    let children = open(
        4,
        Transport::Tcp {
            client_port: "34444",
        },
    )?;
    vpn::openvpn_questions()?;
    close(children)?;
    println!("OpenVPN mutual TLS, exact outbound TCP rule only, UDP denial, restart and fresh TCP tunnel passed");
    println!("HEARTH-OPENVPN-TCP-PASS");
    println!("HEARTH-OPENVPN-PASS");
    Ok(fw)
}

#[test]
#[ignore = "Runs in the dedicated --large-feed no-NIC guest only"]
fn large_feed_guest() -> TestResult {
    use hearth_policy::{Cidr, MAX_PREFIXES};
    use std::{
        net::{Ipv4Addr, UdpSocket},
        sync::atomic::{AtomicBool, Ordering},
    };

    assert!(fs::read_to_string("/proc/cmdline")?
        .split_whitespace()
        .any(|x| x == "hearth_firewall_guest"));
    let mut fw = Firewall::open(Path::new("/state"))?;
    let peer = "203.0.113.9:7452";
    let source = UdpSocket::bind("0.0.0.0:0")?;
    assert!(source.send_to(b"", peer).is_ok());
    let blocked = || -> TestResult {
        assert_eq!(
            source
                .send_to(b"", peer)
                .err()
                .and_then(|e| e.raw_os_error()),
            Some(libc::EPERM)
        );
        Ok(())
    };
    // Nonadjacent /32 hosts keep the kernel interval set at maximum
    // cardinality. Only the fixed private veth fixture receives test traffic.
    let mut hosts: Vec<Cidr> = (0..MAX_PREFIXES - 1)
        .map(|n| Cidr::host(Ipv4Addr::from(0x0b00_0000u32 + n as u32 * 2).into()))
        .collect();
    hosts.push("203.0.113.9".parse()?);
    let start = Instant::now();
    let expiry = now()? + 7200;
    let oversized = Policy::default().with_feed(true, &hosts, expiry)?;
    assert_eq!(oversized.outbound().len(), MAX_PREFIXES);
    let empty = runtime::existing()?;
    assert_eq!(fw.apply(&oversized).err().as_deref(), Some(CAPACITY));
    assert_eq!(runtime::existing()?, empty);
    assert!(!fw.pending());
    println!(
        "Publisher ceiling {MAX_PREFIXES} prepared and safely refused before installation in {:?}",
        start.elapsed()
    );
    hosts.truncate(MAX_LIVE_ELEMENTS - 1);
    hosts.push("203.0.113.9".parse()?);
    let first = Policy::default().with_feed(true, &hosts, expiry)?;
    println!("Testing live admission at {MAX_LIVE_ELEMENTS} hosts");
    let apply = |fw: &mut Firewall, p: &Policy, label: &str| -> TestResult {
        let at = Instant::now();
        let result = fw.apply(p);
        println!(
            "{label} apply {:?}, success={}",
            at.elapsed(),
            result.is_ok()
        );
        result?;
        fw.confirm()?;
        for _ in 0..64 {
            assert_eq!(fw.poll()?, None);
        }
        println!(
            "{label} confirmed and watcher drained in {:?}",
            at.elapsed()
        );
        assert_eq!(
            fw.current().ok_or("missing policy")?.outbound().len(),
            MAX_LIVE_ELEMENTS
        );
        Ok(())
    };
    apply(&mut fw, &first, "Install")?;
    blocked()?;
    let at = Instant::now();
    *hosts.first_mut().ok_or("missing host")? = "11.8.0.9".parse()?;
    let next = first.with_feed(true, &hosts, expiry + 1)?;
    println!("Valid rotation prepared in {:?}", at.elapsed());
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| -> TestResult {
        let monitor = scope.spawn(|| {
            let mut samples = 0;
            while !stop.load(Ordering::Relaxed) {
                assert_eq!(
                    source
                        .send_to(b"", peer)
                        .err()
                        .and_then(|e| e.raw_os_error()),
                    Some(libc::EPERM)
                );
                samples += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            samples
        });
        let installed = apply(&mut fw, &next, "Rotation");
        stop.store(true, Ordering::Relaxed);
        let samples = monitor.join().map_err(|_| "continuity check failed")?;
        println!("Continuous guest denial samples during rotation {samples}");
        assert!(samples > 0);
        installed
    })?;
    blocked()?;
    assert!(fw
        .apply(&Policy::default().with_feed(true, &hosts, 1)?)
        .is_err());
    assert!(next
        .with_feed(true, hosts.get(..1).ok_or("cannot sample")?, expiry + 2)
        .is_err());
    assert_eq!(fw.source(), Some(&next));
    blocked()?;
    let mut ranges: Vec<Cidr> = (0..MAX_LIVE_ELEMENTS / 2 - 1)
        .map(|n| format!("{}/31", Ipv4Addr::from(0x0b00_0000u32 + n as u32 * 4)).parse())
        .collect::<Result<_, String>>()?;
    ranges.push("203.0.113.8/31".parse()?);
    let intervals = Policy::default().with_feeds(&[], &ranges)?;
    let t = Instant::now();
    fw.apply(&intervals)?;
    blocked()?;
    assert_eq!(fw.poll()?, None);
    println!(
        "{} nonadjacent intervals applied in {:?}",
        ranges.len(),
        t.elapsed()
    );
    let t = Instant::now();
    fw.rollback()?;
    blocked()?;
    for _ in 0..64 {
        assert_eq!(fw.poll()?, None);
    }
    println!("Host rollback and watcher drain in {:?}", t.elapsed());
    let id = runtime::existing()?;
    assert_eq!(fw.apply(&oversized).err().as_deref(), Some(CAPACITY));
    assert_eq!(fw.source(), Some(&next));
    blocked()?;
    fw.store.refresh(&oversized)?;
    fw.store.stage(&Policy::default())?;
    drop(fw);
    assert_eq!(
        Firewall::open(Path::new("/state")).err().as_deref(),
        Some(CAPACITY)
    );
    assert_eq!(
        recover(Path::new("/state")).err().as_deref(),
        Some(CAPACITY)
    );
    assert!(Path::new("/state").join(CANDIDATE).exists());
    assert_eq!(runtime::existing()?, id);
    blocked()?;
    println!("Bounded install, rotation, invalid update rejection, oversized legacy recovery and denial passed");
    Ok(())
}

#[test]
fn sock_diag_parses_idiag_uid_at_uapi_offset() -> TestResult {
    use hearth_policy::Protocol;
    let mut raw = [0u8; 72];
    if let Some(b) = raw.get_mut(0) {
        *b = libc::AF_INET as u8;
    }
    if let Some(s) = raw.get_mut(4..6) {
        s.copy_from_slice(&44321u16.to_be_bytes());
    }
    if let Some(d) = raw.get_mut(6..8) {
        d.copy_from_slice(&51820u16.to_be_bytes());
    }
    if let Some(ip) = raw.get_mut(24..28) {
        ip.copy_from_slice(&[203, 0, 113, 42]);
    }
    if let Some(uid) = raw.get_mut(64..68) {
        uid.copy_from_slice(&1000u32.to_ne_bytes());
    }
    let parsed = diag::parse_connection(libc::AF_INET as u8, Protocol::Udp, &raw)?
        .ok_or("missing parsed connection")?;
    assert_eq!(parsed.uid, 1000);
    assert_eq!(parsed.sport, 44321);
    assert_eq!(parsed.dport, 51820);
    assert_eq!(parsed.remote, "203.0.113.42".parse::<IpAddr>()?);
    assert!(diag::parse_connection(
        libc::AF_INET as u8,
        Protocol::Udp,
        raw.get(..71).ok_or("slice")?
    )
    .is_err());
    Ok(())
}

#[test]
fn unprivileged_sockets_never_carve_c2_exempt_rates_or_dos_firewall() -> TestResult {
    use hearth_policy::{Cidr, Protocol};
    use std::net::Ipv4Addr;

    let conn =
        |proto: Protocol, sport: u16, dport: u16, remote: IpAddr, uid: u32| diag::Connection {
            family: if remote.is_ipv4() {
                libc::AF_INET as u8
            } else {
                libc::AF_INET6 as u8
            },
            proto,
            sport,
            dport,
            remote,
            uid,
            id: [0; 48],
        };

    let c2_v4: IpAddr = "203.0.113.42".parse()?;
    let c2_v6: IpAddr = "2001:db8:113::42".parse()?;
    let policy = Policy::parse("profile='strict'\nc2=['203.0.113.42','2001:db8:113::42']")?;

    // Unprivileged connected UDP sockets to C2 on port 53/51820 and unprivileged
    // TCP:22 outbound/inbound must NOT carve out C2, exempt rates, or block Strict.
    let mut collector = diag::Collector::new(&policy, None)?;
    for c in [
        conn(Protocol::Udp, 45001, 53, c2_v4, 1000),
        conn(Protocol::Udp, 45002, 51820, c2_v4, 1000),
        conn(Protocol::Udp, 51820, 45003, c2_v6, 1000),
        conn(Protocol::Tcp, 45004, 22, c2_v4, 1000),
        conn(Protocol::Tcp, 22, 45005, c2_v4, 1000),
        conn(Protocol::Tcp, 45006, 22, c2_v4, 0), // root outbound TCP:22 is not inbound mgmt
    ] {
        collector.visit(c)?;
    }
    let (protected, rate_exempt, flows) = collector.finish();
    assert!(protected.is_empty());
    assert!(rate_exempt.is_empty());
    assert!(flows.is_empty());
    let effective = policy.protecting(&protected)?;
    assert!(effective.outbound().contains(&Cidr::host(c2_v4)));
    assert!(effective.outbound().contains(&Cidr::host(c2_v6)));
    effective.preflight(&flows)?;

    // >4,096 unprivileged connected UDP sockets must NOT trigger a firewall freeze DoS.
    let mut dos_collector = diag::Collector::new(&policy, None)?;
    for i in 0..5000u32 {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0b00_0001u32 + i));
        dos_collector.visit(conn(Protocol::Udp, 40000, 53, ip, 1000))?;
        dos_collector.visit(conn(Protocol::Udp, 40001, 51820, ip, 1001))?;
    }
    let (protected, rate_exempt, flows) = dos_collector.finish();
    assert!(protected.is_empty());
    assert!(rate_exempt.is_empty());
    assert!(flows.is_empty());

    // Root inbound SSH and system DNS/VPN sockets ARE protected; only root inbound SSH
    // (or declared SSH endpoint) is rate-exempt.
    let ssh_peer: IpAddr = "198.51.100.10".parse()?;
    let dns_peer: IpAddr = "198.51.100.53".parse()?;
    let mut sys_collector = diag::Collector::new(&policy, None)?;
    sys_collector.visit(conn(Protocol::Tcp, 22, 54321, ssh_peer, 0))?;
    sys_collector.visit(conn(Protocol::Udp, 54322, 53, dns_peer, 101))?;
    let (protected, rate_exempt, flows) = sys_collector.finish();
    assert!(protected.contains(&Cidr::host(ssh_peer)));
    assert!(protected.contains(&Cidr::host(dns_peer)));
    assert_eq!(rate_exempt, [ssh_peer]);
    assert_eq!(flows.len(), 2);

    // Explicitly declared endpoints are protected and deduplicated even under socket floods.
    let declared = Policy::parse(
        "profile='balanced'\n[[endpoints]]\nkind='wireguard'\ndirection='out'\npeer='203.0.113.77'\nport=51820",
    )?;
    let wg_peer: IpAddr = "203.0.113.77".parse()?;
    let mut dup_collector = diag::Collector::new(&declared, None)?;
    for i in 0..5000u16 {
        dup_collector.visit(conn(Protocol::Udp, 20000 + i, 51820, wg_peer, 1000))?;
    }
    let (protected, _, flows) = dup_collector.finish();
    assert_eq!(protected, [Cidr::host(wg_peer)]);
    assert_eq!(flows.len(), 1);

    // Genuine cap on >4,096 distinct system-protected connections remains enforced.
    let mut cap_collector = diag::Collector::new(&policy, None)?;
    let mut overflowed = false;
    for i in 0..4100u32 {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0b00_0001u32 + i));
        if cap_collector
            .visit(conn(Protocol::Udp, 40000, 53, ip, 101))
            .is_err()
        {
            overflowed = true;
            break;
        }
    }
    assert!(overflowed);
    Ok(())
}

#[test]
fn strict_and_lockdown_harden_icmp_dhcp_forward_and_reply_deny() -> TestResult {
    for profile in ["strict", "lockdown"] {
        let policy = Policy::parse(&format!(
            "profile='{profile}'\n[[rules]]\naction='deny'\ndirection='out'\nprotocol='tcp'\ncidr='10.1.2.3'\nport=4444"
        ))?;
        let rules = preview(&policy);
        assert!(!rules.contains("meta l4proto 58 accept"));
        assert!(!rules.contains("ip protocol 1 accept"));
        assert!(!rules.contains("echo-request"));
        assert!(!rules.contains("echo-reply"));
        assert!(rules.contains(
            "icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept"
        ));
        assert!(rules.contains(
            "icmp type { destination-unreachable, time-exceeded, parameter-problem } accept"
        ));
        assert!(rules.contains("ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept"));
        assert!(rules.contains("ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept"));
        for renewal in [
            "meta nfproto ipv4 meta skuid 0-999 udp sport 68 udp dport 67 accept",
            "meta nfproto ipv6 meta skuid 0-999 udp sport 546 udp dport 547 accept",
        ] {
            let output = rules
                .split_once("chain host_output")
                .ok_or("missing output")?
                .1;
            let prefix = output
                .split_once(renewal)
                .ok_or("missing system renewal")?
                .0;
            assert!(prefix.contains("ip daddr @c2_4") && prefix.contains("ip6 daddr @c2_6"));
            assert!(prefix.contains("tcp dport 4444"));
        }
        assert!(rules.contains("ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept"));
        assert!(!rules.contains("\n    udp sport 68 udp dport 67 accept"));
        assert!(!rules.contains("\n    udp sport 546 udp dport 547 accept"));
        assert!(!rules.contains("\n    udp sport 547 udp dport 546 accept"));
        let (_, forward) = rules
            .split_once("chain host_forward")
            .ok_or("missing host_forward")?;
        assert!(forward.contains("type filter hook forward priority 10; policy drop;"));
        let (_, early) = rules
            .split_once("chain early_threat_drop")
            .ok_or("missing early_threat_drop")?;
        let (before_protected, _) = early
            .split_once("ip saddr @protected4 return")
            .ok_or("missing protected4 return")?;
        assert!(before_protected.contains(
            "ct direction reply ct state established ip saddr 10.1.2.3/32 tcp sport 4444 counter drop"
        ));
    }

    let balanced = preview(&Policy::default());
    assert!(!balanced.contains("meta l4proto 58 accept"));
    assert!(!balanced.contains("ip protocol 1 accept"));
    assert!(
        balanced.contains("icmpv6 type { echo-request, echo-reply } limit rate 10/second accept")
    );
    assert!(balanced.contains("icmp type { echo-request, echo-reply } limit rate 10/second accept"));
    let (_, forward) = balanced
        .split_once("chain host_forward")
        .ok_or("missing host_forward")?;
    assert!(forward.contains("type filter hook forward priority 10; policy accept;"));
    Ok(())
}

#[test]
fn netfilter_watcher_handles_enobufs_without_crashing() -> TestResult {
    let mut changes = runtime::Changes::default();
    let enobufs = std::io::Error::from_raw_os_error(libc::ENOBUFS);
    assert!(changes.on_receive_error(&enobufs)?);
    // ENOBUFS sets overflow (triggering live state re-query) rather than
    // immediately declaring tamper.
    assert!(!changes.take_changed());
    assert!(changes.take_overflow());
    assert!(!changes.take_overflow());

    let eintr = std::io::Error::from_raw_os_error(libc::EINTR);
    assert!(changes.on_receive_error(&eintr)?);
    assert!(!changes.take_changed());
    assert!(!changes.take_overflow());

    let eagain = std::io::Error::from_raw_os_error(libc::EAGAIN);
    assert!(!changes.on_receive_error(&eagain)?);
    assert!(!changes.take_changed());
    assert!(!changes.take_overflow());

    let ebadf = std::io::Error::from_raw_os_error(libc::EBADF);
    assert!(changes.on_receive_error(&ebadf).is_err());
    Ok(())
}

#[test]
fn c2_sets_precede_cidrless_outbound_allow() -> TestResult {
    let policy = Policy::parse(
        r#"profile = "strict"
c2 = ["203.0.113.0/24"]
[[rules]]
direction = "out"
action = "allow"
protocol = "tcp"
port = 443
[[rules]]
direction = "out"
action = "allow"
protocol = "tcp"
port = 443
cidr = "203.0.113.7""#,
    )?;
    let rules = preview(&policy);
    let (_, output) = rules
        .split_once("chain host_output")
        .ok_or("missing host_output")?;
    let scoped = output
        .find("ip daddr 203.0.113.7/32 tcp dport 443 counter accept")
        .ok_or("missing scoped allow")?;
    let c2_v4 = output
        .find("ip daddr @c2_4 counter drop")
        .ok_or("missing c2_4 drop")?;
    let c2_v6 = output
        .find("ip6 daddr @c2_6 counter drop")
        .ok_or("missing c2_6 drop")?;
    let cidrless = output
        .find("\n    tcp dport 443 counter accept")
        .ok_or("missing cidrless allow")?;
    assert!(scoped < c2_v4, "scoped outbound allow must precede @c2_4");
    assert!(c2_v4 < cidrless && c2_v6 < cidrless, "@c2 sets must precede CIDR-less outbound allow");
    Ok(())
}

#[test]
fn v2_038_inbound_feeds_precede_cidrless_allow_and_first_match_deny_beats_later_cidr_allow() -> TestResult {
    // Case 1: Inbound @c2_* and @inbound* precede CIDR-less inbound port allow,
    // while CIDR-scoped inbound allow (prefix > 0) precedes threat feeds.
    let inbound_policy = Policy::parse(
        r#"profile = "server"
inbound = ["198.51.100.0/24"]
c2 = ["203.0.113.10"]
[[rules]]
direction = "in"
action = "allow"
protocol = "tcp"
port = 22
[[rules]]
direction = "in"
action = "allow"
protocol = "tcp"
port = 22
cidr = "198.51.100.7""#,
    )?;
    let rules = preview(&inbound_policy);
    let early = rules
        .split_once("chain early_threat_drop")
        .and_then(|(_, tail)| tail.split_once("chain host_input"))
        .ok_or("missing early_threat_drop")?
        .0;
    let scoped = early
        .find("ip saddr 198.51.100.7/32 tcp dport 22 return")
        .ok_or("missing scoped inbound allow")?;
    let c2_v4 = early
        .find("ip saddr @c2_4 counter drop")
        .ok_or("missing early c2_4 drop")?;
    let inbound_v4 = early
        .find("ip saddr @inbound4 counter drop")
        .ok_or("missing early inbound4 drop")?;
    let inbound_v6 = early
        .find("ip6 saddr @inbound6 counter drop")
        .ok_or("missing early inbound6 drop")?;
    let cidrless = early
        .find("\n    tcp dport 22 return")
        .ok_or("missing cidrless inbound return")?;
    assert!(scoped < c2_v4, "CIDR-scoped inbound allow must precede @c2_4");
    assert!(
        c2_v4 < cidrless && inbound_v4 < cidrless && inbound_v6 < cidrless,
        "@c2_*/@inbound* must precede CIDR-less inbound port allow"
    );

    // Case 2: Strict first-match precedence: earlier wildcard deny MUST precede
    // later CIDR-scoped allow in BOTH host_output and early_threat_drop.
    let precedence = Policy::parse(
        r#"profile = "strict"
c2 = ["203.0.113.0/24"]
[[rules]]
direction = "out"
action = "deny"
protocol = "tcp"
port = 443
[[rules]]
direction = "out"
action = "allow"
protocol = "tcp"
port = 443
cidr = "203.0.113.7"
[[rules]]
direction = "in"
action = "deny"
protocol = "tcp"
port = 22
[[rules]]
direction = "in"
action = "allow"
protocol = "tcp"
port = 22
cidr = "198.51.100.7""#,
    )?;
    let rendered = preview(&precedence);
    let output = rendered
        .split_once("chain host_output")
        .ok_or("missing host_output")?
        .1;
    let out_deny = output
        .find("\n    tcp dport 443 counter drop")
        .ok_or("missing wildcard outbound deny")?;
    let out_allow = output
        .find("ip daddr 203.0.113.7/32 tcp dport 443 counter accept")
        .ok_or("missing scoped outbound allow")?;
    assert!(
        out_deny < out_allow,
        "earlier wildcard outbound deny must precede later CIDR-scoped allow"
    );
    let early = rendered
        .split_once("chain early_threat_drop")
        .and_then(|(_, tail)| tail.split_once("chain host_input"))
        .ok_or("missing early_threat_drop")?
        .0;
    let in_deny = early
        .find("\n    tcp dport 22 counter drop")
        .ok_or("missing wildcard inbound deny")?;
    let in_allow = early
        .find("ip saddr 198.51.100.7/32 tcp dport 22 return")
        .ok_or("missing scoped inbound allow")?;
    assert!(
        in_deny < in_allow,
        "earlier wildcard inbound deny must precede later CIDR-scoped allow"
    );
    Ok(())
}

#[test]
fn v2_043_enobufs_verification_catches_flushed_chains_emptied_sets_and_injected_rules() -> TestResult {
    use std::collections::BTreeMap;

    let mut base_rules = BTreeMap::new();
    base_rules.insert("early_threat_drop".to_string(), vec![10, 11, 12]);
    base_rules.insert("host_input".to_string(), vec![20, 21]);
    base_rules.insert("host_output".to_string(), vec![30, 31, 32]);
    let expected = runtime::ExpectedState {
        profile: Profile::Strict,
        table_handle: Some(42),
        genid: Some(100),
        chain_rules: base_rules.clone(),
    };

    // Untampered state passes.
    assert!(runtime::state_intact(
        &expected,
        Some(100),
        Some(42),
        Some(100),
        true,
        true,
        &base_rules,
    ));

    // 1. Flushed chain (`nft flush chain inet avfw host_output`): caught!
    let mut flushed_chain = base_rules.clone();
    flushed_chain.remove("host_output");
    assert!(!runtime::state_intact(
        &expected,
        Some(100),
        Some(42),
        Some(100),
        true,
        true,
        &flushed_chain,
    ));

    // 2. Injected `accept` rule (`nft insert rule inet avfw host_input accept`): caught!
    let mut injected = base_rules.clone();
    injected
        .get_mut("host_input")
        .ok_or("missing host_input")?
        .push(99);
    assert!(!runtime::state_intact(
        &expected,
        Some(100),
        Some(42),
        Some(100),
        true,
        true,
        &injected,
    ));

    // 3. Replaced rule (same count, different handle): caught!
    let mut replaced = base_rules.clone();
    replaced.insert("host_input".to_string(), vec![20, 77]);
    assert!(!runtime::state_intact(
        &expected,
        Some(100),
        Some(42),
        Some(100),
        true,
        true,
        &replaced,
    ));

    // 4. Emptied set (`nft flush set inet avfw c2_4`): same chains/sets/rules,
    //    but genid advanced during ENOBUFS window -> caught!
    assert!(!runtime::state_intact(
        &expected,
        Some(100),
        Some(42),
        Some(101),
        true,
        true,
        &base_rules,
    ));

    // 5. Missing expected genid fails closed.
    assert!(!runtime::state_intact(
        &expected,
        None,
        Some(42),
        Some(100),
        true,
        true,
        &base_rules,
    ));

    // 6. Changes::event tracks NFT_MSG_NEWGEN genid for own and unrelated batches,
    //    and flags external avfw batches without losing last_clean_genid on ENOBUFS.
    let make_newgen = |genid: u32, pid: u32| -> Vec<u8> {
        let mut body = vec![0u8; 4]; // nfgenmsg
        // NFTA_GEN_ID (type 1, len 8)
        body.extend(8u16.to_ne_bytes());
        body.extend(1u16.to_ne_bytes());
        body.extend(genid.to_be_bytes());
        // NFTA_GEN_PROC_PID (type 2, len 8)
        body.extend(8u16.to_ne_bytes());
        body.extend(2u16.to_ne_bytes());
        body.extend(pid.to_be_bytes());
        body
    };
    let make_avfw_event = || -> Vec<u8> {
        let mut body = vec![1u8, 0, 0, 0]; // NFPROTO_INET
        // NFTA_TABLE_NAME = "avfw\0" (len = 4 + 5 = 9, padded to 12)
        body.extend(9u16.to_ne_bytes());
        body.extend(1u16.to_ne_bytes());
        body.extend_from_slice(b"avfw\0\0\0\0");
        body
    };
    let mut changes = runtime::Changes::default();
    // SAFETY: gettid has no arguments.
    let tid = unsafe { libc::gettid() } as u32;
    changes.event((10 << 8) + 6, &make_avfw_event())?;
    changes.event((10 << 8) + 15, &make_newgen(55, tid))?;
    assert!(!changes.take_changed());
    assert_eq!(changes.last_clean_genid(), Some(55));

    // Unrelated external transaction (no avfw event) advances clean genid without false tamper.
    changes.event((10 << 8) + 15, &make_newgen(56, tid.wrapping_add(1)))?;
    assert!(!changes.take_changed());
    assert_eq!(changes.last_clean_genid(), Some(56));

    // ENOBUFS preserves last_clean_genid so overflow verification detects any genid jump.
    let enobufs = std::io::Error::from_raw_os_error(libc::ENOBUFS);
    assert!(changes.on_receive_error(&enobufs)?);
    assert_eq!(changes.last_clean_genid(), Some(56));
    assert!(changes.take_overflow());

    // External avfw modification sets changed = true.
    changes.event((10 << 8) + 6, &make_avfw_event())?;
    changes.event((10 << 8) + 15, &make_newgen(57, tid.wrapping_add(1)))?;
    assert!(changes.take_changed());
    Ok(())
}

#[test]
fn rv_b_06_three_rule_shadowed_deny_never_splits_decide_and_nft() -> TestResult {
    use hearth_policy::{Action, Direction, Flow, Protocol};

    // Exact 3-rule split-brain regression:
    //   1: allow out tcp 443
    //   2: deny out tcp 443 198.51.100.0/24
    //   3: allow out tcp 443 198.51.100.5/32
    //   c2 = ["198.51.100.5/32"]
    let policy = Policy::parse(
        r#"profile = "strict"
c2 = ["198.51.100.5/32"]
[[rules]]
direction = "out"
action = "allow"
protocol = "tcp"
port = 443
[[rules]]
direction = "out"
action = "deny"
protocol = "tcp"
port = 443
cidr = "198.51.100.0/24"
[[rules]]
direction = "out"
action = "allow"
protocol = "tcp"
port = 443
cidr = "198.51.100.5/32""#,
    )?;
    // Policy::decide() denies 198.51.100.5:443 (in C2) and allows non-C2 198.51.100.9:443.
    assert_eq!(
        policy.decide(
            Flow {
                direction: Direction::Out,
                protocol: Protocol::Tcp,
                port: 443,
                peer: "198.51.100.5".parse()?,
            },
            false,
            false
        ),
        Action::Deny
    );
    assert_eq!(
        policy.decide(
            Flow {
                direction: Direction::Out,
                protocol: Protocol::Tcp,
                port: 443,
                peer: "198.51.100.9".parse()?,
            },
            false,
            false
        ),
        Action::Allow
    );
    let rendered = preview(&policy);
    let output = rendered
        .split_once("chain host_output")
        .and_then(|(_, tail)| tail.split_once("chain host_forward"))
        .ok_or("missing host_output")?
        .0;
    let (pre_c2, post_c2) = output
        .split_once("ip daddr @c2_4 counter drop")
        .ok_or("missing @c2_4 drop")?;
    // Rule 3 (198.51.100.5/32) is covered by Rule 2 (198.51.100.0/24) and MUST NOT
    // be emitted ahead of @c2_4, so nftables drops 198.51.100.5:443 via @c2_4!
    assert!(
        !pre_c2.contains("198.51.100.5"),
        "covered CIDR allow must not precede @c2_4:\n{pre_c2}"
    );
    // Non-C2 198.51.100.9:443 is NOT prematurely dropped before @c2_4 and reaches Rule 1!
    assert!(
        !pre_c2.contains("198.51.100.0/24"),
        "shadowed deny must not break non-C2 traffic ahead of Rule 1:\n{pre_c2}"
    );
    assert!(post_c2.contains("tcp dport 443 counter accept"));

    // Partial overlap: deny /25 before allow /24 carves out /25, emitting only .128/25 pre-feed.
    let partial = Policy::parse(
        r#"profile = "strict"
c2 = ["198.51.100.0/24"]
[[rules]]
direction = "out"
action = "allow"
protocol = "tcp"
port = 443
[[rules]]
direction = "out"
action = "deny"
protocol = "tcp"
port = 443
cidr = "198.51.100.0/25"
[[rules]]
direction = "out"
action = "allow"
protocol = "tcp"
port = 443
cidr = "198.51.100.0/24""#,
    )?;
    assert_eq!(
        partial.decide(
            Flow {
                direction: Direction::Out,
                protocol: Protocol::Tcp,
                port: 443,
                peer: "198.51.100.5".parse()?,
            },
            false,
            false
        ),
        Action::Deny
    );
    assert_eq!(
        partial.decide(
            Flow {
                direction: Direction::Out,
                protocol: Protocol::Tcp,
                port: 443,
                peer: "198.51.100.200".parse()?,
            },
            false,
            false
        ),
        Action::Allow
    );
    let p_rendered = preview(&partial);
    let p_out = p_rendered
        .split_once("chain host_output")
        .and_then(|(_, tail)| tail.split_once("chain host_forward"))
        .ok_or("missing host_output")?
        .0;
    let (p_pre, _) = p_out
        .split_once("ip daddr @c2_4 counter drop")
        .ok_or("missing @c2_4")?;
    assert!(!p_pre.contains("198.51.100.0/24"));
    assert!(p_pre.contains("ip daddr 198.51.100.128/25 tcp dport 443 counter accept"));
    Ok(())
}

#[test]
fn rv_b_14_own_newgen_after_enobufs_never_masks_tamper() -> TestResult {
    let make_newgen = |genid: u32, pid: u32| -> Vec<u8> {
        let mut body = vec![0u8; 4];
        body.extend(8u16.to_ne_bytes());
        body.extend(1u16.to_ne_bytes());
        body.extend(genid.to_be_bytes());
        body.extend(8u16.to_ne_bytes());
        body.extend(2u16.to_ne_bytes());
        body.extend(pid.to_be_bytes());
        body
    };
    let mut changes = runtime::Changes::default();
    // SAFETY: gettid has no arguments.
    let tid = unsafe { libc::gettid() } as u32;
    changes.event((10 << 8) + 15, &make_newgen(100, tid))?;
    assert_eq!(changes.last_clean_genid(), Some(100));

    // ENOBUFS drops an external tamper (genid 100 -> 101).
    let enobufs = std::io::Error::from_raw_os_error(libc::ENOBUFS);
    assert!(changes.on_receive_error(&enobufs)?);
    // An own batch (e.g. app_grants, genid 101 -> 102) arriving before overflow is drained
    // MUST NOT advance last_clean_genid past 100!
    changes.event((10 << 8) + 15, &make_newgen(102, tid))?;
    assert_eq!(changes.last_clean_genid(), Some(100));
    changes.note_owned_genid(Some(102));
    assert_eq!(changes.last_clean_genid(), Some(100));
    assert!(changes.take_overflow());
    // After overflow is consumed and verified clean, note_owned_genid works again.
    changes.note_owned_genid(Some(102));
    assert_eq!(changes.last_clean_genid(), Some(102));
    Ok(())
}

#[test]
fn m_core5_cidrless_outbound_allow_reply_never_bypasses_threat_feeds() -> TestResult {
    let policy = Policy::parse(
        r#"profile = "strict"
c2 = ["203.0.113.0/24", "2001:db8:c2::/48"]
[[rules]]
direction = "out"
action = "deny"
protocol = "tcp"
port = 4444
cidr = "10.1.2.3"
[[rules]]
direction = "out"
action = "allow"
protocol = "tcp"
port = 443"#,
    )?;
    let rules = preview(&policy);
    let early = rules
        .split_once("chain early_threat_drop")
        .and_then(|(_, tail)| tail.split_once("chain host_input"))
        .ok_or("missing early_threat_drop")?
        .0;
    let deny_reply = early
        .find("ct direction reply ct state established ip saddr 10.1.2.3/32 tcp sport 4444 counter drop")
        .ok_or("missing outbound deny reply before @protected")?;
    let protected4 = early
        .find("ip saddr @protected4 return")
        .ok_or("missing @protected4")?;
    let c2_4 = early
        .find("ip saddr @c2_4 counter drop")
        .ok_or("missing @c2_4")?;
    let c2_6 = early
        .find("ip6 saddr @c2_6 counter drop")
        .ok_or("missing @c2_6")?;
    let inbound4 = early
        .find("ip saddr @inbound4 counter drop")
        .ok_or("missing @inbound4")?;
    let inbound6 = early
        .find("ip6 saddr @inbound6 counter drop")
        .ok_or("missing @inbound6")?;
    let allow_reply = early
        .find("ct direction reply ct state established tcp sport 443 return")
        .ok_or("missing post-feed outbound allow reply")?;

    assert!(deny_reply < protected4, "outbound deny reply must precede @protected4");
    assert!(
        c2_4 < allow_reply && c2_6 < allow_reply && inbound4 < allow_reply && inbound6 < allow_reply,
        "CIDR-less outbound allow reply must evaluate AFTER @c2_*/@inbound* feeds"
    );
    Ok(())
}
