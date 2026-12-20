// SPDX-License-Identifier: GPL-2.0-only
//! Run with bpf/tests/guest.py --probe. All traffic stays inside the guest
//! on a documentation address assigned to its loopback interface.
use hearth_abi::{WallSample, WallTarget};
use hearth_bpf::{Plane, WallAction, WallMode};
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    os::unix::fs::MetadataExt,
    path::Path,
    thread,
    time::{Duration, Instant},
};

const ADDRESS: &str = "203.0.113.9";
const TCP: u16 = 24443;
const UDP: u16 = 24453;
const OTHER: u16 = UDP + 1;

fn signal(tag: &str) {
    fs::create_dir(format!("/run/{tag}")).unwrap();
}

fn wait(tag: &str) {
    let start = Instant::now();
    while !Path::new(&format!("/run/{tag}")).exists() {
        assert!(
            start.elapsed() < Duration::from_secs(25),
            "timeout on {tag}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn actor() {
    let listener = TcpListener::bind((ADDRESS, TCP)).unwrap();
    let mut stream = TcpStream::connect((ADDRESS, TCP)).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    stream.set_nodelay(true).unwrap();
    let mut sibling = TcpStream::connect((ADDRESS, TCP)).unwrap();
    let (_sibling_peer, _) = listener.accept().unwrap();
    let datagrams = UdpSocket::bind((ADDRESS, 0)).unwrap();
    let _sink = UdpSocket::bind((ADDRESS, UDP)).unwrap();
    let _other_sink = UdpSocket::bind((ADDRESS, OTHER)).unwrap();
    let send = |port| datagrams.send_to(b"private message", (ADDRESS, port));
    fs::write(
        "/run/client",
        stream.local_addr().unwrap().port().to_string(),
    )
    .unwrap();
    stream.write_all(&[0x16]).unwrap();
    stream.write_all(&[3, 3, 0, 4, 1, 0, 0, 0]).unwrap();
    let mut prefix = [0; 9];
    server.read_exact(&mut prefix).unwrap();
    server.write_all(&[0x16, 3, 3, 0, 4, 2, 0, 0, 0]).unwrap();
    stream.read_exact(&mut prefix).unwrap();
    sibling.write_all(b"private message").unwrap();
    send(UDP).unwrap();
    signal("shadow-traffic");
    wait("enforce");
    stream.write_all(&[1]).unwrap();
    send(UDP).unwrap();
    send(OTHER).unwrap();
    signal("active-traffic");
    wait("denied");
    assert_eq!(
        stream.write_all(&[1]).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(send(UDP).unwrap_err().kind(), ErrorKind::PermissionDenied);
    sibling.write_all(b"healthy").unwrap();
    send(OTHER).unwrap();
    signal("healthy");
    wait("released");
    stream.write_all(&[2]).unwrap();
    send(UDP).unwrap();
    for _ in 0..12 {
        let _ = datagrams.send_to(&[0; 32000], (ADDRESS, UDP));
    }
    signal("policed");
    wait("expired");
    send(UDP).unwrap();
    signal("done");
}

fn drain(plane: &mut Plane) -> Vec<WallSample> {
    let mut out = Vec::new();
    for _ in 0..16 {
        let batch = plane.drain_wall().unwrap();
        if batch.is_empty() {
            return out;
        }
        out.extend(batch);
    }
    panic!("guest generated too many wall records");
}

fn loader() {
    let mut p = Plane::load_wall(&[1000], true, false, WallMode::Shadow).unwrap();
    assert!(p.wall_fd().is_some());
    signal("ready");
    wait("shadow-traffic");
    let local: u16 = fs::read_to_string("/run/client").unwrap().parse().unwrap();
    let samples = drain(&mut p);
    println!(
        "shadow samples {} stats {:?}",
        samples.len(),
        p.wall_stats().unwrap()
    );
    assert!(samples
        .iter()
        .all(|s| s.uid == 1000 && s.ino > 0 && s.dev > 0 && s.pid > 1));
    let tcp = |s: &&WallSample| s.port == TCP && s.protocol == 6 && s.local_port == local;
    let client: Vec<u8> = samples
        .iter()
        .filter(tcp)
        .filter(|s| !s.ingress)
        .flat_map(|s| s.payload.iter().copied())
        .collect();
    assert_eq!(client, [0x16, 3, 3, 0, 4, 1, 0, 0, 0]);
    assert!(samples
        .iter()
        .filter(tcp)
        .any(|s| s.ingress && s.payload == [0x16, 3, 3, 0, 4, 2, 0, 0, 0]));
    assert!(samples
        .iter()
        .all(|s| s.local_port == local || s.payload.is_empty()));
    let shadow = samples.iter().find(tcp).unwrap().target();
    let ttl = Duration::from_secs(10);
    assert!(p.wall_restrict(shadow, WallAction::Deny, ttl).is_err());
    p.configure_wall(WallMode::Autonomous).unwrap();
    assert!(p.wall_restrict(shadow, WallAction::Deny, ttl).is_err());
    signal("enforce");
    wait("active-traffic");
    let active = drain(&mut p);
    let primary = active.iter().find(tcp).unwrap().target();
    assert_eq!(primary, shadow);
    let udp = active.iter().find(|s| s.port == UDP).unwrap().target();
    assert_eq!(udp.protocol, 17);
    let other = active.iter().find(|s| s.port == OTHER).unwrap().target();
    assert_eq!(udp.cookie, other.cookie);
    for wrong in [
        WallTarget {
            uid: 1001,
            ..primary
        },
        WallTarget {
            start: primary.start + 1,
            ..primary
        },
        WallTarget {
            cookie: 0,
            ..primary
        },
        WallTarget {
            port: UDP,
            ..primary
        },
    ] {
        assert!(p.wall_restrict(wrong, WallAction::Deny, ttl).is_err());
    }
    p.wall_restrict(primary, WallAction::Deny, ttl).unwrap();
    p.wall_restrict(udp, WallAction::Deny, ttl).unwrap();
    assert!(p.wall_restrict(other, WallAction::Deny, ttl).is_err());
    assert_eq!(p.wall_stats().unwrap().active, 2);
    signal("denied");
    wait("healthy");
    assert!(p.wall_stats().unwrap().denied >= 2);
    p.wall_release(primary.cookie).unwrap();
    assert!(p.wall_release(primary.cookie).is_err());
    p.wall_restrict(udp, WallAction::Throttle, ttl).unwrap();
    signal("released");
    wait("policed");
    assert!(p.wall_stats().unwrap().throttled > 0);
    p.wall_restrict(udp, WallAction::Deny, Duration::from_millis(20))
        .unwrap();
    thread::sleep(Duration::from_millis(100));
    assert_eq!(p.wall_stats().unwrap().active, 0);
    signal("expired");
    wait("done");
    p.configure_wall(WallMode::Off).unwrap();
    assert!(p.wall_fd().is_none());
    assert!(p.drain_wall().unwrap().is_empty());
    let stats = p.wall_stats().unwrap();
    assert_eq!((stats.malformed, stats.dropped), (0, 0));
    assert!(stats.established >= 2);
    assert_eq!(
        fs::metadata("/bin/plane-probe").unwrap().ino(),
        samples.first().unwrap().ino
    );
    println!("HEARTH_WALL_PASS {stats:?}");
}

fn main() {
    assert!(fs::read_to_string("/proc/cmdline")
        .unwrap()
        .split_whitespace()
        .any(|word| word == "hearth_vm_fixture"));
    assert!(!Path::new("/sys/class/net/eth0").exists());
    // SAFETY: getuid has no arguments.
    match unsafe { libc::getuid() } {
        980 => loader(),
        1000 => actor(),
        _ => panic!("guest fixture only"),
    }
}
