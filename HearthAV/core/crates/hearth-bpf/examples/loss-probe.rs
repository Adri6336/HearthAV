// SPDX-License-Identifier: GPL-2.0-only
//! Run only via bpf/tests/guest.py --probe in the disconnected fixture.
use hearth_bpf::Plane;
use std::{
    fs,
    path::Path,
    thread,
    time::{Duration, Instant},
};

const OPEN_COUNT: u64 = 65_536;

fn wait(path: &str) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while !Path::new(path).exists() {
        assert!(Instant::now() < deadline, "timeout waiting for {path}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn main() {
    assert!(fs::read_to_string("/proc/cmdline")
        .unwrap()
        .split_whitespace()
        .any(|s| s == "hearth_vm_fixture"));
    assert!(!Path::new("/sys/class/net/eth0").exists());
    // SAFETY: getuid has no pointer arguments.
    let uid = unsafe { libc::getuid() };
    let lsm = !std::env::args().any(|v| v == "fallback");
    if uid == 1000 {
        fs::create_dir("/run/actor").unwrap();
        wait("/run/begin");
        // An 8 MiB telemetry ring cannot contain this burst of 128-byte
        // records plus ring headers. No daemon or enforcement is stopped.
        for _ in 0..OPEN_COUNT {
            fs::File::open("/home/alex/.ssh/fixture").unwrap();
        }
        fs::create_dir("/run/full").unwrap();
        // Keep our own exit out of the measurement.
        wait("/run/checked");
        if lsm {
            wait("/run/priority-test");
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            for _ in 0..16_384 {
                let failed = socket.connect("203.0.113.9:3333").unwrap_err();
                assert_eq!(failed.kind(), std::io::ErrorKind::PermissionDenied);
            }
            fs::create_dir("/run/priority-full").unwrap();
            wait("/run/priority-checked");
        }
        return;
    }
    assert_eq!(uid, 980);
    let mut plane = Plane::load(&[1000, 1001], lsm).unwrap();
    if lsm {
        fs::create_dir("/run/loss-test").unwrap();
    }
    fs::create_dir("/run/ready").unwrap();
    wait("/run/actor");
    // Exclude initial exec, load-audit and test setup events.
    while !plane.poll(Duration::ZERO).unwrap().is_empty() {}
    fs::create_dir("/run/begin").unwrap();
    wait("/run/full");
    let (mut delivered, mut lost, mut reports) = (0_u64, 0_u64, 0_u32);
    loop {
        let frames = plane.poll(Duration::ZERO).unwrap();
        if frames.is_empty() {
            break;
        }
        for frame in frames {
            assert_eq!(frame[68..72], 1000_u32.to_ne_bytes());
            match frame[60] {
                3 => {
                    assert_eq!(frame[64], 1);
                    delivered += 1;
                }
                20 => {
                    lost += u64::from_ne_bytes(frame[40..48].try_into().unwrap());
                    reports += 1;
                }
                _ => panic!("unrelated workload in guest"),
            }
        }
    }
    assert_eq!(reports, 1);
    assert!(lost > 0 && delivered > 0);
    assert_eq!(delivered + lost, OPEN_COUNT);
    assert!(plane.poll(Duration::ZERO).unwrap().is_empty());
    println!("HEARTH_LOSS_PASS delivered={delivered} lost={lost} reports={reports}");
    fs::create_dir("/run/checked").unwrap();
    if lsm {
        assert_eq!(plane.take_audit_losses(), 0);
        plane
            .replace_blocklist(&[("203.0.113.9".parse().unwrap(), 32)])
            .unwrap();
        fs::create_dir("/run/priority-test").unwrap();
        wait("/run/audit-sent");
        // The 2 MiB priority ring is full. The independent root load
        // attempt must have exactly one unattributed gap, separate from
        // the enrolled actor's denial losses.
        let mut frames = plane.poll(Duration::ZERO).unwrap();
        assert_eq!(frames[0][60], 20);
        assert_eq!(plane.take_audit_losses(), 1);
        loop {
            let batch = plane.poll(Duration::ZERO).unwrap();
            if batch.is_empty() {
                break;
            }
            frames.extend(batch);
        }
        assert!(frames.iter().all(|f| f[68..72] == 1000u32.to_ne_bytes()));
        let missing = u64::from_ne_bytes(frames[0][40..48].try_into().unwrap());
        let denied = frames.iter().filter(|f| f[124] == 4).count();
        assert!(denied > 0 && missing > 0);
        assert_eq!(denied as u64 + missing, 16_384);
        assert_eq!(plane.take_audit_losses(), 0);
        println!("HEARTH_AUDIT_LOSS_PASS denials={denied} lost={missing} host=1");
        fs::create_dir("/run/priority-checked").unwrap();
    }
}
