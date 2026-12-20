// SPDX-License-Identifier: GPL-2.0-only
//! For bpf/tests/guest.py only. The fixture has no network adapter.
use hearth_abi::{Class, Event, Kind, Reason};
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
// The fixture never reads or executes a mapping. Compare the permission
// transition itself with the promised LSM decision.
fn mapping(path: Option<&str>, write: bool, denied: bool) {
    use std::os::fd::AsRawFd;
    let file = path.map(|s| fs::File::open(s).unwrap());
    let (fd, flags) = file
        .as_ref()
        .map_or((-1, libc::MAP_ANONYMOUS), |f| (f.as_raw_fd(), 0));
    let prot = libc::PROT_READ | libc::PROT_EXEC | if write { libc::PROT_WRITE } else { 0 };
    // SAFETY: only change permissions on a successful private one-page
    // mapping. Never dereference it, including zero-length fixture files.
    unsafe {
        let page = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ,
            libc::MAP_PRIVATE | flags,
            fd,
            0,
        );
        assert_ne!(page, libc::MAP_FAILED);
        let rc = libc::mprotect(page, 4096, prot);
        let err = io::Error::last_os_error();
        assert_eq!(libc::munmap(page, 4096), 0);
        if denied {
            assert!(
                rc == -1 && err.raw_os_error() == Some(libc::EPERM),
                "{path:?} rc={rc} {err}"
            );
        } else {
            assert_eq!(rc, 0, "{path:?} {err}");
        }
    }
}

fn mapping_policy() {
    use libbpf_rs::btf::{
        types::{Func, Struct},
        Btf,
    };
    let btf = Btf::from_vmlinux().unwrap();
    let trusted = btf.type_by_name::<Func>("bpf_path_d_path").is_some()
        && btf
            .type_by_name::<Struct>("vm_area_struct__safe_trusted_or_null")
            .is_some_and(|s| s.iter().any(|m| m.name.is_some_and(|n| n == "vm_file")));
    let safe = "/home/alex/Documents/fixture";
    mapping(Some(safe), false, false);
    mapping(Some("/home/alex/Downloads/fixture"), false, true);
    // This is the very same permitted file, through a separate bind mount.
    // A kernel without path trust must refuse an incomplete ancestor walk.
    mapping(Some("/home/alex/doc-view/fixture"), false, !trusted);
    mapping(Some(safe), true, true);
    mapping(None, false, true);
    let owned = "/home/alex/user-owned";
    fs::write(owned, b"fixture").unwrap();
    mapping(Some(owned), false, true);
    println!("HEARTH_MPROTECT_PASS trusted_path={trusted}");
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
    if Path::new("/feed-scale").exists() {
        let v6 = UdpSocket::bind("[::1]:0").unwrap();
        expect(v6.connect("[2001:db8::9]:4455"), true);
        expect(v6.connect("[::1]:4455"), false);
        println!("HEARTH_FEED_MAPS_PASS");
    }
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
        wait("mapping-policy");
        mapping_policy();
        signal("mapping-checked");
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
// Only the fixture account can produce desktop frames. Check the separate
// system stream against the daemon's private-audit contract, including tags.
fn frame_role(frame: &[u8; 128]) -> Result<&'static str, &'static str> {
    if Event::program_load(frame)?.is_some() {
        return Ok("program-load");
    }
    if let Ok(event) = Event::parse(frame) {
        return match event.uid {
            1000 => Ok("desktop"),
            _ => Err("unexpected desktop account"),
        };
    }
    let event = Event::parse_privileged(frame)?;
    if event.reason != Reason::None {
        return Err("unexpected system audit reason");
    }
    match (event.kind, event.class) {
        (Kind::Exec, Class::MemfdExec | Class::UserExec) => Ok("system-exec"),
        (Kind::Memfd, Class::Other) => Ok("system-memfd"),
        (Kind::Ptrace, Class::Other) => Ok("system-ptrace"),
        (Kind::VmWritev, Class::Other) => Ok("system-vm-write"),
        (Kind::IoUring, Class::Other) => Ok("system-io-uring"),
        (Kind::Module, Class::Other) => Ok("system-module"),
        _ => Err("unexpected system audit kind or class"),
    }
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
    if Path::new("/feed-scale").exists() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let mut hosts = Vec::with_capacity(250_001);
        for i in 1..=124_999 {
            hosts.push((IpAddr::V4(Ipv4Addr::from(0xc6120000_u32 + i * 2)), 32));
            hosts.push((
                IpAddr::V6(Ipv6Addr::from(
                    (0x20010db800010000_u128 << 64) | (u128::from(i) * 2),
                )),
                128,
            ));
        }
        hosts.push((IP.parse().unwrap(), 32));
        hosts.push(("2001:db8::9".parse().unwrap(), 128));
        for generation in 0..3 {
            hosts.rotate_left(1);
            let at = Instant::now();
            p.replace_blocklist(&hosts).unwrap();
            println!("FEED_MAP_{generation}_MS={}", at.elapsed().as_millis());
        }
        hosts.push(("2001:db8::a".parse().unwrap(), 128));
        assert!(p.replace_blocklist(&hosts).is_err());
        p.replace_blocklist(&[]).unwrap();
    }
    if lsm {
        p.replace_policy(&hearth_policy::Policy::parse("profile='shadow'").unwrap())
            .unwrap();
    }
    signal("ready");
    wait("baseline");
    p.replace_blocklist(&[]).unwrap();
    let mut blocks = vec![
        (IP.parse().unwrap(), 32),
        ("2001:db8::".parse().unwrap(), 32),
    ];
    if Path::new("/feed-scale").exists() {
        for i in 1..=249_998 {
            blocks.push((std::net::Ipv4Addr::from(0xc6120000_u32 + i * 2).into(), 32));
        }
        blocks.rotate_left(2);
    }
    p.replace_blocklist(&blocks).unwrap();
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
        p.protect_files(
            1000,
            &[(Path::new("/bin/plane-probe"), hearth_bpf::Scope::Developer)],
        )
        .unwrap();
        signal("mapping-policy");
        wait("mapping-checked");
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
    let mut roles = std::collections::BTreeMap::new();
    for frame in &frames {
        let role = frame_role(frame).unwrap_or_else(|err| {
            panic!(
                "{err}, kind={} class={} reason={}",
                frame[60], frame[64], frame[124]
            )
        });
        *roles.entry(role).or_insert(0usize) += 1;
    }
    println!("verified frame counts {roles:?}");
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(uid: u32, kind: Kind, class: Class) -> [u8; 128] {
        let mut frame = [0u8; 128];
        frame[0] = 1;
        frame[8] = 1;
        frame[48] = 42;
        frame[60] = kind as u8;
        frame[64] = class as u8;
        frame[68..72].copy_from_slice(&uid.to_le_bytes());
        frame[72..79].copy_from_slice(b"fixture");
        frame
    }

    #[test]
    fn enforce_captured_account_and_audit_classes() {
        let desktop = sample(1000, Kind::Exec, Class::Other);
        assert_eq!(frame_role(&desktop), Ok("desktop"));
        assert!(frame_role(&sample(1001, Kind::Exec, Class::Other)).is_err());
        for uid in [0, 999] {
            assert!(frame_role(&sample(uid, Kind::Exec, Class::Other)).is_err());
            assert!(frame_role(&sample(uid, Kind::Open, Class::Document)).is_err());
            assert!(frame_role(&sample(uid, Kind::Memfd, Class::Document)).is_err());
            let private = sample(uid, Kind::Memfd, Class::Other);
            assert_eq!(frame_role(&private), Ok("system-memfd"));
            assert!(Event::parse(&private).is_err());
            let mut invalid = private;
            invalid[96] = 0x80;
            assert!(frame_role(&invalid).is_err());
        }
        let mut program = sample(0, Kind::Module, Class::Other);
        program[124] = Reason::RogueBpf as u8;
        assert_eq!(frame_role(&program), Ok("program-load"));
        program[60] = Kind::Exec as u8;
        assert!(frame_role(&program).is_err());
    }
}
