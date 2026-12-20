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
    xdp_checks();
    let mut p = Plane::load_wall(&[1000], true, false, WallMode::Shadow).unwrap();
    assert!(p.wall_fd().is_some());
    p.refresh_wall_interfaces().unwrap();
    let ethernet = Path::new("/wall-ethernet").exists();
    assert_eq!(
        p.wall_stats().unwrap().xdp_interfaces,
        usize::from(ethernet)
    );
    if ethernet {
        assert_eq!(p.wall_stats().unwrap().xdp_skipped, 0);
        println!("HEARTH_WALL_ETHERNET_PASS");
    }
    let pin = (2, ADDRESS.parse().unwrap(), [2, 0, 0, 0, 0, 1]);
    p.replace_wall_neighbors(&[pin]).unwrap();
    assert!(p.replace_wall_neighbors(&[pin, pin]).is_err());
    p.replace_wall_neighbors(&[]).unwrap();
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
    assert_eq!(
        p.wall_restrict(udp, WallAction::Throttle, ttl)
            .unwrap_err()
            .kind(),
        ErrorKind::AlreadyExists
    );
    p.wall_release(udp.cookie).unwrap();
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
    assert_eq!(
        Path::new("/sys/class/net/eth0").exists(),
        Path::new("/wall-ethernet").exists()
    );
    // SAFETY: getuid has no arguments.
    match unsafe { libc::getuid() } {
        980 => loader(),
        1000 => actor(),
        _ => panic!("guest fixture only"),
    }
}

// BPF_PROG_TEST_RUN exercises the ingress program on inert byte arrays in
// the guest. The runner has no network adapter. Its default ifindex is lo.
fn xdp_checks() {
    use libbpf_rs::{MapCore, MapFlags, ObjectBuilder, ProgramInput};
    let mut object = ObjectBuilder::default()
        .open_memory(include_bytes!(concat!(env!("OUT_DIR"), "/plane.o")))
        .unwrap();
    for mut prog in object.progs_mut() {
        let attach = prog.name() == "wall_xdp";
        prog.set_autoload(attach);
    }
    let obj = object.load().unwrap();
    let prog = obj.progs_mut().find(|p| p.name() == "wall_xdp").unwrap();
    let map = |name: &str| obj.maps().find(|m| m.name() == name).unwrap();
    let set = |mode: WallMode| {
        map("hw_config")
            .update(&[0; 4], &(mode as u32).to_ne_bytes(), MapFlags::ANY)
            .unwrap()
    };
    let run = |b: &[u8]| {
        prog.test_run(ProgramInput {
            data_in: Some(b),
            ..Default::default()
        })
        .unwrap()
        .return_value
    };
    const PASS: u32 = 2;
    const DROP: u32 = 1;
    let mut tcp = [0u8; 60];
    tcp[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    tcp[14] = 0x45;
    tcp[17] = 40;
    tcp[23] = 6;
    tcp[46] = 0x50;
    tcp[47] = 3;
    for mode in [WallMode::Off, WallMode::Shadow, WallMode::Autonomous] {
        set(mode);
        assert_eq!(run(&tcp), PASS);
    }
    set(WallMode::Strict);
    assert_eq!(run(&tcp), DROP);
    tcp[47] = 2;
    assert_eq!(run(&tcp), PASS);
    tcp[17] = 44;
    tcp[46] = 0x60;
    tcp[54..58].copy_from_slice(&[2, 4, 0x05, 0xb4]);
    assert_eq!(run(&tcp), PASS);
    tcp[55] = 8;
    assert_eq!(run(&tcp), DROP);

    let key = |family: u8, ip: &[u8]| {
        let mut b = [0; 24];
        b[0] = 1;
        b[4] = family;
        b[8..8 + ip.len()].copy_from_slice(ip);
        b
    };
    let mac = [2, 3, 4, 5, 6, 7];
    let val = [2, 3, 4, 5, 6, 7, 0, 0];
    let mut arp = [0u8; 60];
    arp[6..12].copy_from_slice(&mac);
    arp[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 2]);
    arp[22..28].copy_from_slice(&mac);
    arp[28..32].copy_from_slice(&[192, 0, 2, 1]);
    map("hw_empty")
        .update(&key(2, &arp[28..32]), &val, MapFlags::ANY)
        .unwrap();
    assert_eq!(run(&arp), PASS);
    arp[24] ^= 1;
    assert_eq!(run(&arp), DROP);
    arp[31] = 2;
    assert_eq!(run(&arp), PASS);
    let mut v6 = [0u8; 86];
    v6[6..12].copy_from_slice(&mac);
    v6[12..15].copy_from_slice(&[0x86, 0xdd, 0x60]);
    v6[19..22].copy_from_slice(&[32, 58, 255]);
    v6[54] = 136;
    v6[62..64].copy_from_slice(&[0xfe, 0x80]);
    v6[77] = 1;
    v6[78..80].copy_from_slice(&[2, 1]);
    v6[80..86].copy_from_slice(&mac);
    map("hw_empty")
        .update(&key(10, &v6[62..78]), &val, MapFlags::ANY)
        .unwrap();
    assert_eq!(run(&v6), PASS);
    v6[85] ^= 1;
    assert_eq!(run(&v6), DROP);
    set(WallMode::Shadow);
    assert_eq!(run(&v6), PASS);
    set(WallMode::Strict);
    v6[20] = 43;
    v6[54..58].copy_from_slice(&[59, 0, 0, 1]);
    assert_eq!(run(&v6), DROP);
    let stats = map("hw_counters")
        .lookup(&[0; 4], MapFlags::ANY)
        .unwrap()
        .unwrap();
    assert_eq!(&stats[104..112], &3u64.to_ne_bytes());
    assert_eq!(&stats[64..72], &5u64.to_ne_bytes());
    println!("HEARTH_WALL_XDP_PASS");
}
