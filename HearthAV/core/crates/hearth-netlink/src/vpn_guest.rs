// SPDX-License-Identifier: GPL-2.0-only
//! Private tunnel tests used only by tests::firewall_guest and its fixed
//! remote namespace helper. All keys and network devices live in the VM.
use super::*;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

const CLIENTS: [&str; 2] = ["10.123.45.2:53", "[fd42:111:45::2]:53"];
const OPENVPN: [&str; 1] = ["10.214.0.2:53"];
const QUERY: &[u8] =
    b"\x09\x6a\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07private\x04test\x00\x00\x01\x00\x01";
const WAIT: Duration = Duration::from_secs(4);

// Fixed private.test question and empty, successful DNS reply. Verify
// exact source addresses and TCP framing over both tunnel families.
pub(super) fn answer(openvpn: bool) -> TestResult {
    let mut servers = Vec::new();
    let endpoints: &[&str] = if openvpn { &OPENVPN } else { &CLIENTS };
    for &endpoint in endpoints {
        let udp = UdpSocket::bind(endpoint)?;
        let tcp = TcpListener::bind(endpoint)?;
        udp.set_read_timeout(Some(WAIT))?;
        tcp.set_nonblocking(true)?;
        servers.push((udp, tcp));
    }
    fs::write("/run/split-listeners", "ready")?;
    for (udp, tcp) in servers {
        let mut response = QUERY.to_vec();
        *response.get_mut(2).ok_or("query")? = 0x81;
        let mut question = [0; 128];
        let (received, source) = udp.recv_from(&mut question)?;
        assert_eq!(question.get(..received), Some(QUERY));
        udp.send_to(&response, source)?;
        let start = Instant::now();
        let mut stream = loop {
            match tcp.accept() {
                Ok((s, client)) => {
                    assert_eq!(client.ip(), source.ip());
                    break s;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && start.elapsed() < WAIT => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => return Err(e.into()),
            }
        };
        stream.set_read_timeout(Some(WAIT))?;
        let mut length = [0u8; 2];
        stream.read_exact(&mut length)?;
        assert_eq!(u16::from_be_bytes(length) as usize, QUERY.len());
        let mut packet = vec![0; QUERY.len()];
        stream.read_exact(&mut packet)?;
        assert_eq!(packet, QUERY);
        stream.write_all(&length)?;
        stream.write_all(&response)?;
    }
    Ok(())
}

pub(super) fn questions() -> TestResult {
    exchange("split-dns", &CLIENTS)
}

pub(super) fn openvpn_questions() -> TestResult {
    exchange("openvpn-dns", &OPENVPN)
}

fn exchange(case: &str, endpoints: &[&str]) -> TestResult {
    let mut server = remote(case).stdout(Stdio::null()).spawn()?;
    let start = Instant::now();
    while !Path::new("/run/split-listeners").exists() {
        assert!(
            start.elapsed() < WAIT && server.try_wait()?.is_none(),
            "guest split DNS listener"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    fs::remove_file("/run/split-listeners")?;
    for name in endpoints {
        let endpoint = name.parse::<SocketAddr>()?;
        let udp = UdpSocket::bind(if endpoint.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })?;
        udp.set_read_timeout(Some(WAIT))?;
        udp.send_to(QUERY, endpoint)?;
        let mut answer = [0u8; 128];
        let (n, source) = udp.recv_from(&mut answer)?;
        assert_eq!(source, endpoint);
        assert_eq!(n, QUERY.len());
        assert_eq!(answer.get(..4), Some(&[9u8, 0x6a, 0x81, 0][..]));
        let mut tcp = TcpStream::connect_timeout(&endpoint, WAIT)?;
        tcp.set_read_timeout(Some(WAIT))?;
        tcp.write_all(&(QUERY.len() as u16).to_be_bytes())?;
        tcp.write_all(QUERY)?;
        let mut response = vec![0; n + 2];
        tcp.read_exact(&mut response)?;
        assert_eq!(response.get(2..), answer.get(..n));
    }
    assert!(server.wait()?.success());
    Ok(())
}

fn ip(args: &[&str]) -> TestResult {
    assert!(
        Command::new("/bin/ip").args(args).status()?.success(),
        "private route setup"
    );
    Ok(())
}

fn next_event(fw: &mut Firewall, expected: &'static str) -> TestResult {
    let start = Instant::now();
    loop {
        if let Some(event) = fw.poll()? {
            assert_eq!(event, expected);
            if expected != "fw.network_rollback" {
                assert_eq!(fw.poll()?, None);
            }
            return Ok(());
        }
        assert!(
            start.elapsed() < Duration::from_secs(6),
            "missing {expected}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn transport(expected: &str) -> TestResult {
    let output = Command::new("/bin/wg")
        .args(["show", "tunnel0", "endpoints"])
        .output()?;
    assert!(
        output.status.success()
            && String::from_utf8(output.stdout)?.split_whitespace().nth(1) == Some(expected)
    );
    Ok(())
}

fn change_remote() -> TestResult {
    // The authenticated remote peer changes both address family and port.
    // Read only the fixture public key of the local tunnel.
    let output = Command::new("/bin/wg")
        .args(["show", "tunnel0", "public-key"])
        .output()?;
    assert!(output.status.success());
    let key = String::from_utf8(output.stdout)?;
    ip(&[
        "netns",
        "exec",
        "remote",
        "/bin/wg",
        "set",
        "tunnel1",
        "listen-port",
        "54322",
        "peer",
        key.trim(),
        "endpoint",
        "198.51.100.1:54320",
    ])
}

fn peer_ping() -> Result<bool, Box<dyn std::error::Error>> {
    Ok(Command::new("/bin/ip")
        .args([
            "netns",
            "exec",
            "remote",
            "/bin/busybox",
            "ping",
            "-c",
            "1",
            "-W",
            "2",
            "10.123.45.1",
        ])
        .stdout(Stdio::null())
        .status()?
        .success())
}

pub(super) fn exercise(
    mut fw: Firewall,
    dir: &Path,
    strict: &Policy,
) -> Result<Firewall, Box<dyn std::error::Error>> {
    use hearth_policy::Cidr;
    // Authorize only the original system DNS server. The new upstream
    // addresses must never cause a policy addition by themselves.
    let mut rules = strict.rules().to_vec();
    for r in rules.iter_mut().filter(|r| r.port == Some(53)) {
        r.cidr = Some("203.0.113.53".parse()?);
    }
    let base =
        strict
            .with_rules(rules)?
            .with_feed(true, &["203.0.113.66".parse()?], now()? + 900)?;
    fw.apply(&base)?;
    fw.confirm()?;
    let split = Path::new("/run/NetworkManager/no-stub-resolv.conf");
    fs::create_dir_all("/run/NetworkManager")?;
    let fixture = "nameserver 10.123.45.2\nnameserver fd42:111:45::2\n";
    fw.apply(&base)?;
    fs::write(split, format!("{fixture}nameserver 203.0.113.66\n"))?;
    assert!(fw.confirm().is_err());
    next_event(&mut fw, "fw.network_rollback")?;
    next_event(&mut fw, "fw.network_review")?;
    assert_eq!(fw.source(), Some(&base));
    assert!(fw.apply(&base).is_err());
    let projection = fw.current().ok_or("no live projection")?;
    let blocked: Cidr = "203.0.113.66".parse()?;
    assert!(projection.outbound().contains(&blocked) && !projection.protected().contains(&blocked));
    assert!(!fw
        .revision()
        .ok_or("policy")?
        .rate_exempt
        .contains(&blocked.addr()));
    drop(fw);
    let mut fw = Firewall::open(dir)?;
    next_event(&mut fw, "fw.network_review")?;
    assert_eq!(fw.source(), Some(&base));
    // The periodic watcher must also revert without a Confirm request.
    fs::remove_file(split)?;
    fw.apply(&base)?;
    fs::write(split, fixture)?;
    next_event(&mut fw, "fw.network_rollback")?;
    assert!(!fw.pending());
    assert_eq!(fw.source(), Some(&base));
    assert_eq!(fw.poll()?, None); // the conflict was already reported
    fs::write(split, fixture)?;
    fs::set_permissions(split, fs::Permissions::from_mode(0o666))?;
    assert!(fw.apply(strict).is_err());
    fs::set_permissions(split, fs::Permissions::from_mode(0o644))?;
    let mut policy = base.render();
    for endpoint in CLIENTS {
        let peer = endpoint.parse::<SocketAddr>()?.ip();
        for protocol in ["udp", "tcp"] {
            policy.push_str(&format!("\n[[rules]]\ndirection='out'\naction='allow'\nprotocol='{protocol}'\nport=53\ncidr='{peer}'\n"));
        }
    }
    let conflict = Policy::parse(&format!(
        "{policy}\n[[rules]]\ndirection='in'\naction='deny'\nprotocol='udp'\ncidr='fd42:111:45::2'"
    ))?;
    assert!(fw.apply(&conflict).is_err());
    let split_policy = Policy::parse(&policy)?;
    // A VPN reconnecting during the confirmation window should succeed
    // if the reviewed rules already cover the new split DNS addresses.
    fs::remove_file(split)?;
    fw.apply(&split_policy)?;
    fs::write(split, fixture)?;
    fw.confirm()?;
    questions()?;
    println!("Dual-stack tunnel UDP and TCP DNS, split preflight, blocked replies, writable input rejection and restart passed");

    ip(&[
        "netns",
        "exec",
        "remote",
        "/bin/ip",
        "-6",
        "addr",
        "add",
        "2001:db8:51::3/64",
        "dev",
        "remote0",
        "nodad",
    ])?;
    ip(&[
        "-6",
        "route",
        "add",
        "2001:db8:113::42/128",
        "via",
        "2001:db8:51::3",
    ])?;
    next_event(&mut fw, "fw.network_refresh")?;
    let gateway = "2001:db8:51::3".parse()?;
    assert!(fw
        .revision()
        .ok_or("policy")?
        .rate_exempt
        .contains(&gateway));
    questions()?;
    ip(&[
        "-6",
        "route",
        "del",
        "2001:db8:113::42/128",
        "via",
        "2001:db8:51::3",
    ])?;
    next_event(&mut fw, "fw.network_refresh")?;
    assert!(!fw
        .revision()
        .ok_or("policy")?
        .rate_exempt
        .contains(&gateway));
    assert_eq!(fw.source(), Some(&split_policy));
    println!("Real WireGuard transport gateway change and stale gateway withdrawal passed");

    // No automatic trust of a new source, even with the correct WG key.
    change_remote()?;
    assert!(!peer_ping()?);
    transport("[2001:db8:113::42]:54321")?;
    policy.push_str(
        r#"
[[endpoints]]
kind='wireguard'
direction='out'
peer='198.51.100.2'
port=54322
reply_port=54320
[[rules]]
direction='in'
action='allow'
protocol='udp'
cidr='198.51.100.2'
port=54320
[[rules]]
direction='out'
action='allow'
protocol='udp'
cidr='198.51.100.2'
port=54322
"#,
    );
    let roaming = Policy::parse(&policy)?;
    let earlier_deny=Policy::parse(&policy.replacen("[[rules]]","[[rules]]\naction='deny'\ndirection='out'\nprotocol='udp'\ncidr='198.51.100.2'\nport=54322\n[[rules]]",1))?;
    assert!(fw.apply(&earlier_deny).is_err());
    fw.apply(&roaming)?;
    fw.confirm()?;
    // The authenticated packet may update the transport endpoint. Strict
    // must still reject the inner echo, even after approval. The following
    // dual-stack DNS exchanges prove traffic flows over the new transport.
    assert!(!peer_ping()?);
    transport("198.51.100.2:54322")?;
    questions()?;
    drop(fw);
    let mut fw = Firewall::open(dir)?;
    assert_eq!(fw.source(), Some(&roaming));
    questions()?;
    transport("198.51.100.2:54322")?;
    fs::remove_file(split)?;
    // Drop this test's feed snapshot before the independent grant suite.
    fw.apply(&roaming.without_feed(true)?)?;
    fw.confirm()?;
    println!("Authenticated WireGuard IPv6 to IPv4 roaming with a port change, explicit approval, prior deny, DNS and restart passed");
    Ok(fw)
}
