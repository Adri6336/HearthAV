// SPDX-License-Identifier: GPL-2.0-only
//! Run with bpf/tests/guest.py --probe. All traffic stays inside the guest
//! on a documentation address assigned to its loopback interface.
use hearth_abi::{
    Event, Kind, WallSample, WallTarget, MEMFD, QUARANTINED, WALL_ANON_EXEC, WALL_CAPTURE,
    WALL_FD_RECEIVED, WALL_RAW_SOCKET,
};
use hearth_bpf::{Plane, WallAction, WallMode};
use hearth_wall::{Engine, Level, Mode};
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
        unix::{fs::MetadataExt, net::UnixDatagram},
    },
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const TCP: u16 = 24443;
const UDP: u16 = 24453;
const OTHER: u16 = UDP + 1;
const LARGE: u16 = TCP + 1;
const RESPONSE: u16 = TCP + 2;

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

fn networking_socket() -> Result<OwnedFd, std::io::Error> {
    // SAFETY: create a disposable guest socket, no message is sent.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_NETFILTER,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the socket call returned a new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn attribution_checks(sock: &UdpSocket) {
    use nix::sys::socket::{self, ControlMessage, ControlMessageOwned, MsgFlags};
    use std::io::{IoSlice, IoSliceMut};

    // SAFETY: disposable anonymous, never writable or executed. Release
    // the mapping immediately and verify the resulting observation.
    unsafe {
        let ptr = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
            -1,
            0,
        );
        assert_ne!(ptr, libc::MAP_FAILED);
        assert_eq!(libc::munmap(ptr, 4096), 0);
    }
    assert!(!networking_socket().is_err_and(|e| e.kind() == ErrorKind::PermissionDenied));
    let (tx, rx) = UnixDatagram::pair().unwrap();
    socket::sendmsg::<()>(
        tx.as_raw_fd(),
        &[IoSlice::new(b"f")],
        &[ControlMessage::ScmRights(&[sock.as_raw_fd()])],
        MsgFlags::empty(),
        None,
    )
    .unwrap();
    let mut data = [0; 1];
    let mut io = [IoSliceMut::new(&mut data)];
    let mut cmsg = nix::cmsg_space!([i32; 1]);
    let packet = socket::recvmsg::<()>(
        rx.as_raw_fd(),
        &mut io,
        Some(&mut cmsg),
        MsgFlags::MSG_CMSG_CLOEXEC,
    )
    .unwrap();
    let Some(ControlMessageOwned::ScmRights(fds)) = packet.cmsgs().unwrap().next() else {
        panic!("missing guest socket")
    };
    assert_eq!(fds.len(), 1);
    for fd in fds {
        // SAFETY: SCM_RIGHTS returned a new descriptor to this process.
        drop(unsafe { OwnedFd::from_raw_fd(fd) });
    }
}

fn actor(address: &str) {
    if std::env::args().nth(1).as_deref() == Some("shared") {
        TcpStream::from(std::io::stdin().as_fd().try_clone_to_owned().unwrap())
            .write_all(b"shared")
            .unwrap();
        return;
    }
    // Only local, one-byte exchanges. Do this before descriptor receipt
    // and anonymous mapping checks, which deliberately limit attribution.
    {
        wait("response-ready");
        let local = TcpListener::bind((address, RESPONSE)).unwrap();
        let mut writer = TcpStream::connect((address, RESPONSE)).unwrap();
        let (mut reader, _) = local.accept().unwrap();
        writer.write_all(b"a").unwrap();
        let mut byte = [0];
        reader.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"a");
        signal("response-sample");
        wait("response-block");
        assert_eq!(
            writer.write_all(b"b").unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        signal("response-refused");
        wait("response-release");
        writer.write_all(b"c").unwrap();
        reader.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"c");
    }
    signal("response-end");
    wait("shadow-checks");
    let listener = TcpListener::bind((address, TCP)).unwrap();
    let mut stream = TcpStream::connect((address, TCP)).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    stream.set_nodelay(true).unwrap();
    let mut sibling = TcpStream::connect((address, TCP)).unwrap();
    let (_sibling_peer, _) = listener.accept().unwrap();
    let datagrams = UdpSocket::bind((address, 0)).unwrap();
    let _sink = UdpSocket::bind((address, UDP)).unwrap();
    let _other_sink = UdpSocket::bind((address, OTHER)).unwrap();
    attribution_checks(&datagrams);
    let send = |port| datagrams.send_to(b"private message", (address, port));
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
    sibling.write_all(b"Sensitive private message").unwrap();
    // A complete handshake-sized prefix can span several packets. Bytes
    // beyond the direction budget must stay in the network stack.
    let large_listener = TcpListener::bind((address, LARGE)).unwrap();
    let mut large = TcpStream::connect((address, LARGE)).unwrap();
    let (mut receiver, _) = large_listener.accept().unwrap();
    let mut bytes = [0; WALL_CAPTURE + 256];
    bytes[..5].copy_from_slice(&[22, 3, 3, 0x10, 0xff]);
    large.write_all(&bytes).unwrap();
    receiver.read_exact(&mut bytes).unwrap();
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
    assert!(Command::new("/bin/plane-probe")
        .arg("shared")
        .stdin(Stdio::from(OwnedFd::from(sibling.try_clone().unwrap())))
        .status()
        .unwrap()
        .success());
    sibling.write_all(b"healthy").unwrap();
    send(OTHER).unwrap();
    signal("healthy");
    wait("released");
    stream.write_all(&[2]).unwrap();
    send(UDP).unwrap();
    for _ in 0..12 {
        let _ = datagrams.send_to(&[0; 32000], (address, UDP));
    }
    signal("policed");
    wait("expired");
    send(UDP).unwrap();
    signal("responded");
    wait("off");
    send(UDP).unwrap();
    signal("inactive");
    wait("strict");
    assert_eq!(
        networking_socket().unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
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

// Live event, process identity, socket and destination. Only two risk
// signals are synthetic, added to a local copy in this test binary.
// No untrusted image, fileless program or real quarantine is needed.
fn response(plane: &mut Plane) {
    plane.configure_wall(WallMode::Autonomous).unwrap();
    signal("response-ready");
    wait("response-sample");
    let packets = drain(plane);
    let mut sample = packets
        .into_iter()
        .find(|s| !s.ingress && s.port == RESPONSE && s.payload_len == 1)
        .expect("missing local client sample");
    let exec = plane
        .drain()
        .unwrap()
        .iter()
        // The harness deliberately emits a system-account BPF audit before
        // spawning the user client. Keep those frames out of desktop analysis.
        .filter(|v| {
            Event::program_load(*v).unwrap().is_none() && Event::parse_privileged(*v).is_err()
        })
        .map(|v| Event::parse(v).unwrap())
        .find(|e| {
            e.kind == Kind::Exec
                && e.uid == sample.uid
                && e.pid == sample.pid
                && e.start == sample.start
                && e.cgroup == sample.cgroup
                && e.ino == sample.ino
                && e.dev == sample.dev
                && e.generation == sample.generation
        })
        .expect("packet identity disagrees with live exec");
    let mut clean = Engine::new(Mode::Autonomous);
    clean.event(&exec);
    clean.sample(&sample);
    assert!(clean
        .pop()
        .is_none_or(|d| d.level <= Level::Observe && d.target.is_none()));
    drop(clean);
    sample.taint_flags |= MEMFD | QUARANTINED;
    for mode in [Mode::Shadow, Mode::Autonomous] {
        let mut engine = Engine::new(mode);
        engine.event(&exec);
        engine.sample(&sample);
        let d = engine
            .pop()
            .expect("missing decision for isolated test flow");
        assert_eq!(d.proposed, Level::Sever);
        if mode == Mode::Shadow {
            assert_eq!(d.level, Level::Observe);
            assert!(d.target.is_none());
        } else {
            assert_eq!(d.level, Level::Sever);
            assert_eq!(d.target, Some(sample.target()));
            let target = d.target.unwrap();
            plane
                .wall_restrict(target, WallAction::Deny, Duration::from_secs(10))
                .unwrap();
            signal("response-block");
            wait("response-refused");
            plane.wall_release(target.cookie).unwrap();
            signal("response-release");
        }
    }
    wait("response-end");
    assert_eq!(plane.wall_stats().unwrap().active, 0);
    let _ = drain(plane);
    plane.configure_wall(WallMode::Shadow).unwrap();
    println!("HEARTH_WALL_RESPONSE_PASS");
    signal("shadow-checks");
}

fn loader(address: &str) {
    let index = fs::read_to_string("/sys/class/net/eth0/ifindex")
        .ok()
        .map(|s| s.trim().parse::<i32>().unwrap());
    let previous = xdp_checks(index);
    let mut p = Plane::load_wall(&[1000, 1001], true, false, WallMode::Shadow).unwrap();
    assert!(p.wall_fd().is_some());
    assert!(!p.wall_interface_covered(0));
    assert!(!p.wall_interface_covered(1));
    if let Some(index) = index {
        let busy = p.wall_stats().unwrap();
        assert_eq!((busy.xdp_interfaces, busy.xdp_skipped), (0, 1));
        assert_ne!(xdp_mode(index), 0);
        assert!(!p.wall_interface_covered(index as u32));
    }
    drop(previous);
    p.refresh_wall_interfaces().unwrap();
    let ethernet = Path::new("/wall-ethernet").exists();
    assert_eq!(
        p.wall_stats().unwrap().xdp_interfaces,
        usize::from(ethernet)
    );
    assert!(p.wall_stats().unwrap().xdp_available);
    if ethernet {
        assert_eq!(p.wall_stats().unwrap().xdp_skipped, 0);
        assert!(p.wall_interface_covered(index.unwrap() as u32));
        let mode = u32::from(xdp_mode(index.unwrap()));
        assert_eq!(
            mode,
            if p.wall_stats().unwrap().xdp_generic == 1 {
                libbpf_sys::XDP_ATTACHED_SKB
            } else {
                libbpf_sys::XDP_ATTACHED_DRV
            }
        );
        println!("XDP attachment mode {mode}");
        println!("HEARTH_WALL_ETHERNET_PASS");
    }
    let pin = (2, address.parse().unwrap(), [2, 0, 0, 0, 0, 1]);
    p.replace_wall_neighbors(&[pin]).unwrap();
    assert!(p.replace_wall_neighbors(&[pin, pin]).is_err());
    p.replace_wall_neighbors(&[]).unwrap();
    signal("ready");
    response(&mut p);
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
    assert!(samples
        .iter()
        .all(|s| s.remote == pin.1 && s.local == pin.1));
    let tags = WALL_FD_RECEIVED | WALL_ANON_EXEC | WALL_RAW_SOCKET;
    assert!(
        samples
            .iter()
            .all(|s| s.taint_flags & tags == tags && s.lineage != 0 && s.zone_id == 0),
        "missing guest provenance, received {:?}",
        samples.iter().map(|s| s.taint_flags).collect::<Vec<_>>()
    );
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
        .all(|s| s.local_port == local || s.port == LARGE || s.payload.is_empty()));
    assert_eq!(
        samples
            .iter()
            .filter(|s| s.port == LARGE)
            .map(|s| s.payload.len())
            .sum::<usize>(),
        WALL_CAPTURE
    );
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
    assert_eq!(p.wall_stats().unwrap().shared, 1);
    assert!(drain(&mut p).iter().all(|s| s.port != TCP));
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
    wait("responded");
    p.wall_restrict(udp, WallAction::Deny, ttl).unwrap();
    p.configure_wall(WallMode::Off).unwrap();
    assert_eq!(p.wall_stats().unwrap().active, 0);
    if let Some(index) = index {
        assert_eq!(xdp_mode(index), 0);
        assert!(!p.wall_interface_covered(index as u32));
    }
    signal("off");
    wait("inactive");
    assert!(p.wall_fd().is_none());
    assert!(p.drain_wall().unwrap().is_empty());
    let cgroup = fs::metadata("/sys/fs/cgroup/fixture").unwrap().ino();
    p.zone_stub(33, 5353).unwrap();
    p.bind_zone(cgroup, 33).unwrap();
    let actor = samples.iter().find(tcp).unwrap();
    let (uid, pid, start) = (actor.uid, actor.pid, actor.start);
    assert_eq!(cgroup, actor.cgroup);
    assert!(p.verify_wall_actor(uid, pid, start, cgroup, 33).is_err());
    p.configure_wall(WallMode::Strict).unwrap();
    p.verify_wall_actor(uid, pid, start, cgroup, 33).unwrap();
    assert!(p.verify_wall_actor(1001, pid, start, cgroup, 33).is_err());
    assert!(p
        .verify_wall_actor(uid, pid, start + 1, cgroup, 33)
        .is_err());
    assert!(p.verify_wall_actor(uid, pid, start, cgroup, 34).is_err());
    // A matching map entry alone cannot establish membership. This
    // synthetic ID cannot name the actual fixture cgroup.
    p.bind_zone(u64::MAX, 33).unwrap();
    assert!(p.verify_wall_actor(uid, pid, start, u64::MAX, 33).is_err());
    p.quarantine(cgroup, true).unwrap();
    assert!(p.verify_wall_actor(uid, pid, start, cgroup, 33).is_err());
    p.quarantine(cgroup, false).unwrap();
    p.verify_wall_actor(uid, pid, start, cgroup, 33).unwrap();
    signal("strict");
    wait("done");
    let since = Instant::now();
    while Path::new(&format!("/proc/{pid}")).exists() {
        assert!(since.elapsed() < Duration::from_secs(5));
        thread::sleep(Duration::from_millis(10));
    }
    assert!(p.verify_wall_actor(uid, pid, start, cgroup, 33).is_err());
    println!("HEARTH_WALL_ACTOR_PASS");
    let stats = p.wall_stats().unwrap();
    assert_eq!(stats.refused_family, 1);
    assert_eq!(stats.xdp_interfaces, usize::from(ethernet));
    if let Some(index) = index {
        assert!(p.wall_interface_covered(index as u32));
    }
    drop(p);
    if let Some(index) = index {
        assert_eq!(xdp_mode(index), 0);
    }
    assert_eq!((stats.malformed, stats.dropped, stats.rejected), (0, 0, 0));
    assert!(stats.established >= 2);
    assert_eq!(
        fs::metadata("/bin/plane-probe").unwrap().ino(),
        samples.first().unwrap().ino
    );
    if pin.1.is_ipv6() {
        println!("HEARTH_WALL_IPV6_PASS");
    }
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
    let address = if Path::new("/wall-ipv6").exists() {
        "2001:db8::9"
    } else {
        "203.0.113.9"
    };
    // SAFETY: getuid has no arguments.
    match unsafe { libc::getuid() } {
        980 => loader(address),
        1000 => actor(address),
        _ => panic!("guest fixture only"),
    }
}

fn xdp_mode(index: i32) -> u8 {
    let mut opts = libbpf_sys::bpf_xdp_query_opts {
        sz: std::mem::size_of::<libbpf_sys::bpf_xdp_query_opts>() as _,
        ..Default::default()
    };
    // SAFETY: valid interface index and exact initialized options size.
    assert_eq!(unsafe { libbpf_sys::bpf_xdp_query(index, 0, &mut opts) }, 0);
    opts.attach_mode
}

// BPF_PROG_TEST_RUN exercises the ingress program on inert byte arrays in
// the guest. No network backend is present. Its default ifindex is lo.
fn xdp_checks(index: Option<i32>) -> Option<libbpf_rs::Link> {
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
    let per_cpu = map("hw_counters")
        .lookup_percpu(&[0; 4], MapFlags::ANY)
        .unwrap()
        .unwrap();
    let sum_slot = |off: usize| -> u64 {
        per_cpu
            .iter()
            .map(|cpu| u64::from_ne_bytes(cpu[off..off + 8].try_into().unwrap()))
            .sum()
    };
    assert_eq!(sum_slot(104), 3);
    assert_eq!(sum_slot(64), 5);
    set(WallMode::Shadow);
    println!("HEARTH_WALL_XDP_PASS");
    index.map(|i| prog.attach_xdp(i).unwrap())
}
