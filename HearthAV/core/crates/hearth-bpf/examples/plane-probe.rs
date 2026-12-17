// SPDX-License-Identifier: GPL-2.0-only
//! For bpf/tests/guest.py only. The fixture has no network adapter.
use hearth_bpf::Plane;
use std::{
    env, fs, io,
    io::Write,
    net::{TcpListener, TcpStream, UdpSocket},
    os::unix::{
        fs::MetadataExt,
        net::{UnixDatagram, UnixListener, UnixStream},
    },
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant},
};
const IP: &str = "203.0.113.9";
fn path(s: &str) -> String {
    format!("/run/{s}")
}
fn signal(s: &str) {
    fs::create_dir(path(s)).unwrap();
}
fn wait(s: &str) {
    let start = Instant::now();
    while !Path::new(&path(s)).exists() {
        assert!(start.elapsed() < Duration::from_secs(20), "timeout {s}");
        thread::sleep(Duration::from_millis(20));
    }
}
fn expect<T: std::fmt::Debug>(r: io::Result<T>, deny: bool) {
    if deny {
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    } else {
        r.unwrap();
    }
}
fn actor(lsm: bool) {
    let listener = TcpListener::bind((IP, 0)).unwrap();
    let remote = listener.local_addr().unwrap();
    let _sink = UdpSocket::bind(remote).unwrap();
    let connected = UdpSocket::bind((IP, 0)).unwrap();
    connected.connect(remote).unwrap();
    let other = UdpSocket::bind((IP, 0)).unwrap();
    let send = |deny: bool| {
        expect(TcpStream::connect(remote), deny);
        expect(other.send_to(&[], remote), deny);
        expect(connected.send(&[]), deny && lsm);
    };
    fs::read("/home/alex/doc-view/fixture").unwrap();
    fs::read("/home/alex/download-view/fixture").unwrap();
    fs::read("/srv/hearthav/1000/Downloads/fixture").unwrap();
    // Fill more than two userspace telemetry batches before any denial.
    for _ in 0..2100 {
        fs::File::open("/home/alex/.ssh/fixture").unwrap();
    }
    assert!(Command::new("/bin/true").status().unwrap().success());
    send(false);
    signal("baseline");
    wait("blocked");
    send(true);
    signal("checked");
    wait("released");
    send(false);
    signal("clear");
    wait("isolated");
    send(true);
    signal("confirmed");
    wait("restored");
    send(false);
    if lsm {
        let live_tcp = TcpStream::connect(remote).unwrap();
        let _listener = UnixListener::bind("/run/resolver").unwrap();
        let mut prior = UnixStream::connect("/run/resolver").unwrap();
        let _datagrams = UnixDatagram::bind("/run/datagrams").unwrap();
        let ipc = UnixDatagram::unbound().unwrap();
        ipc.send_to(&[], "/run/datagrams").unwrap();
        signal("zone-ready");
        wait("zone-set");
        expect(UnixStream::connect("/run/resolver"), true);
        expect(prior.write_all(&[0]), true);
        expect(ipc.send_to(&[], "/run/datagrams"), true);
        println!("verified zone denial of local resolver, existing stream and datagram sends");
        send(true);
        // Both transparent UDP and TCP redirects must be answered by the
        // local stub while callers still see the original resolver address.
        let resolver = "203.0.113.200:53".parse::<std::net::SocketAddr>().unwrap();
        other
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut buf = [0; 1];
        other.send_to(&[1], resolver).unwrap();
        let (n, peer) = other.recv_from(&mut buf).unwrap();
        assert_eq!((n, peer, buf), (1, resolver, [2]));
        let stream = TcpStream::connect(resolver).unwrap();
        assert_eq!(stream.peer_addr().unwrap(), resolver);
        expect(other.send_to(&[], ("127.0.0.54", 1234)), true);
        expect(other.send_to(&[], ("169.254.169.254", 443)), true);
        expect(fs::read("/home/alex/.ssh/fixture"), true);
        assert!(Command::new("/bin/true").status().unwrap().success());
        signal("sweep");
        wait("closed");
        assert!(live_tcp.peer_addr().is_err() || live_tcp.take_error().unwrap().is_some());
    }
    signal("done");
}
fn loader(lsm: bool) {
    let mut p = if lsm {
        Plane::load_guarded(&[1000, 1001]).unwrap()
    } else {
        Plane::load(&[1000, 1001], false).unwrap()
    };
    if lsm {
        let (tasks, programs) = p.inventory().unwrap();
        assert!(tasks.contains(&std::process::id()));
        assert!(!programs.is_empty());
        assert_eq!(p.terminate_blocked_flows().unwrap(), (0, 0));
    }
    if lsm {
        // A same-service-account child probes only its immediate parent.
        let check = |expected: &str| {
            assert!(Command::new("/bin/plane-probe")
                .arg("guard-test")
                .arg(expected)
                .status()
                .unwrap()
                .success())
        };
        check("deny");
        assert!(p.transition(Duration::ZERO).is_err());
        assert!(p.transition(Duration::from_secs(121)).is_err());
        p.transition(Duration::from_secs(1)).unwrap();
        check("allow");
        thread::sleep(Duration::from_millis(1100));
        check("deny");
        println!("verified arm, transition and automatic rearm");
    }
    assert_eq!(p.missing_homes(), vec![1001]);
    let id = fs::metadata("/sys/fs/cgroup/fixture").unwrap().ino();
    p.replace_blocklist(&[]).unwrap();
    if lsm {
        p.replace_policy(&hearth_policy::Policy::parse("profile='shadow'").unwrap())
            .unwrap();
    }
    signal("ready");
    wait("baseline");
    p.replace_blocklist(&[]).unwrap();
    p.replace_blocklist(&[
        (IP.parse().unwrap(), 32),
        ("2001:db8::".parse().unwrap(), 32),
    ])
    .unwrap();
    assert!(p
        .replace_blocklist(&[("0.0.0.0".parse().unwrap(), 0)])
        .is_err());
    signal("blocked");
    wait("checked");
    p.replace_blocklist(&[]).unwrap();
    signal("released");
    wait("clear");
    p.quarantine(id, true).unwrap();
    signal("isolated");
    wait("confirmed");
    p.quarantine(id, false).unwrap();
    signal("restored");
    if lsm {
        wait("zone-ready");
        p.protect_files(1000, &[]).unwrap();
        let tcp = TcpListener::bind("127.0.0.54:5353").unwrap();
        let udp = UdpSocket::bind(tcp.local_addr().unwrap()).unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        p.zone_stub(33, 5353).unwrap();
        assert!(p.zone_stub(34, 5353).is_err());
        p.bind_zone(id, 33).unwrap();
        signal("zone-set");
        let mut buf = [0; 1];
        let (n, peer) = udp.recv_from(&mut buf).unwrap();
        assert_eq!((n, buf), (1, [1]));
        udp.send_to(&[2], peer).unwrap();
        wait("sweep");
        p.quarantine(id, true).unwrap();
        assert_eq!(p.terminate_blocked_flows().unwrap(), (0, 0));
        assert!(p.terminate_quarantined(id + 1).is_err());
        let (tcp, udp) = p.terminate_quarantined(id).unwrap();
        println!("terminated {tcp} TCP, {udp} connected UDP");
        assert!(tcp > 0 && udp > 0);
        p.quarantine(id, false).unwrap();
        signal("closed");
    } else {
        assert!(p.bind_zone(id, 33).is_err());
    }
    wait("done");
    let mut frames = p.poll(Duration::from_secs(1)).unwrap();
    if lsm {
        assert!(frames
            .iter()
            .any(|f| f[124] == 8 && f[60] == 16 && f[68..72] == [0; 4]));
        assert!(frames.iter().any(|f| f[124] == 5));
        assert!(frames.first().is_some_and(|f| f[124] != 0 && f[124] != 7));
        println!("verified root audit and priority delivery under telemetry backlog");
    }
    for _ in 0..5 {
        let batch = p.poll(Duration::ZERO).unwrap();
        if batch.is_empty() {
            break;
        }
        frames.extend(batch);
    }
    assert!(frames
        .iter()
        .all(|f| f[68..72] == 1000u32.to_ne_bytes() || f[124] == 8));
    assert!(frames.iter().filter(|f| f[60] == 3 && f[64] == 1).count() >= 2100);
    for (path, class) in [
        ("/home/alex/doc-view/fixture", 2),
        ("/home/alex/download-view/fixture", 4),
        ("/srv/hearthav/1000/Downloads/fixture", 4),
    ] {
        let ino = fs::metadata(path).unwrap().ino().to_ne_bytes();
        assert!(
            frames
                .iter()
                .any(|f| f[32..40] == ino && f[60] == 3 && f[64] == class),
            "missing anchor for {path}"
        );
    }
    assert!(frames.iter().any(|f| f[60] == 3 && f[64] == 1));
    assert!(frames.iter().any(|f| f[60] == 1));
    assert!(frames
        .iter()
        .any(|f| f[60] == 5 && f[104..108] == [203, 0, 113, 9]));
    if lsm {
        for reason in [1, 3, 4, 5, 7] {
            assert!(frames.iter().any(|f| f[124] == reason), "reason {reason}");
        }
        assert!(frames
            .iter()
            .any(|f| f[60] == 1 && f[92] == 33 && f[96] & 1 == 1));
    }
    println!(
        "verified {} frames, policy swap, quarantine and release, lsm={lsm}",
        frames.len()
    );
}
fn main() {
    assert!(fs::read_to_string("/proc/cmdline")
        .unwrap()
        .split_whitespace()
        .any(|s| s == "hearth_vm_fixture"));
    assert!(!Path::new("/sys/class/net/eth0").exists());
    if env::args().nth(1).as_deref() == Some("guard-test") {
        // SAFETY: no pointer arguments. SIGCONT is harmless on a running parent.
        let parent = unsafe { libc::getppid() };
        assert!(parent > 1 && unsafe { libc::getuid() } == 980);
        assert_eq!(unsafe { libc::kill(parent, 0) }, 0);
        let ret = unsafe { libc::kill(parent, libc::SIGCONT) };
        assert_eq!(ret == 0, env::args().nth(2).as_deref() == Some("allow"));
        return;
    }
    let lsm = !env::args().any(|v| v == "fallback");
    // SAFETY: getuid takes no pointers.
    match unsafe { libc::getuid() } {
        1000 => actor(lsm),
        980 => loader(lsm),
        _ => panic!("guest fixture only"),
    }
}
