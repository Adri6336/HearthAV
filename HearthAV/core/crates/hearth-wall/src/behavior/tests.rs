// SPDX-License-Identifier: GPL-2.0-only
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;
use crate::{
    tests::{event, sample},
    Engine, Level, Mode,
};
use hearth_abi::{Class, Event, Kind, DOWNLOAD, MEMFD};
use std::net::Ipv4Addr;

fn peer() -> WallSample {
    WallSample {
        remote: Ipv4Addr::new(192, 0, 2, 1).into(),
        port: 443,
        protocol: 6,
        tcp_flags: 0x18,
        payload_len: 64,
        ..sample()
    }
}

#[test]
fn periodic_and_rotating_callbacks_remain_advisory() {
    for rotating in [false, true] {
        let mut wall = Engine::new(Mode::Strict);
        let mut s = peer();
        for i in 0..32 {
            if rotating {
                s.remote = Ipv4Addr::new(192, 0, 2, 1 + i).into();
                s.cookie += 1;
            }
            s.ts += 60 * SECOND;
            wall.sample(&s);
        }
        assert!(wall.stats().beacons > 0);
        let d = wall.pop().unwrap();
        assert_eq!(
            d.rule,
            if rotating {
                "wall.multi_destination_cadence"
            } else {
                "wall.periodic_egress"
            }
        );
        assert_eq!(d.level, Level::Observe);
        assert!(d.target.is_none());
    }
}

#[test]
fn jitter_wraparound_outliers_and_backwards_time() {
    let mut wall = Engine::default();
    let mut s = peer();
    s.taint_flags = DOWNLOAD;
    let mut x = 19876u32;
    for i in 0..128 {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        s.ts += if i % 22 == 20 {
            1440 * SECOND
        } else {
            u64::from(120 + (x >> 16) % 120) * SECOND
        };
        wall.sample(&s);
        let mut old = s.clone();
        old.ts -= 60 * SECOND;
        wall.sample(&old);
    }
    assert!(wall.stats().beacons > 10);
}

#[test]
fn irregular_bursts_and_verified_periodic_services_stay_quiet() {
    for path in [
        Some("/usr/bin/firefox"),
        Some("/usr/bin/ssh"),
        Some("/usr/bin/apt"),
        None,
    ] {
        let mut wall = Engine::default();
        let e = event(Kind::Exec, Class::Other);
        if let Some(name) = path {
            wall.exec_provenance(&e, name)
        }
        wall.event(&e);
        let mut s = peer();
        for i in 0..180 {
            s.ts += if path.is_some() {
                10 * SECOND
            } else if i % 41 == 5 {
                67 * SECOND
            } else {
                2_000_000
            };
            wall.sample(&s);
        }
        assert_eq!(wall.stats().beacons, 0);
        assert!(wall.pop().is_none());
    }
}

#[test]
fn event_only_periodicity_does_not_double_count_samples() {
    let mut wire = [0; 128];
    wire[8] = 3;
    wire[24] = 4;
    wire[48] = 6;
    wire[60] = Kind::Connect as u8;
    wire[64] = Class::Tcp as u8;
    wire[68..72].copy_from_slice(&1000u32.to_le_bytes());
    wire[104..108].copy_from_slice(&[192, 0, 2, 1]);
    wire[120..122].copy_from_slice(&443u16.to_le_bytes());
    wire[122] = 2;
    wire[123] = 6;
    let mut wall = Engine::default();
    let mut s = peer();
    for i in 0..20 {
        wire[..8].copy_from_slice(&s.ts.to_le_bytes());
        wall.event(&Event::parse(&wire).unwrap());
        if i < 10 {
            wall.sample(&s)
        }
        if i < 15 {
            assert!(wall.pop().is_none())
        }
        s.ts += 60 * SECOND;
    }
    assert_eq!(wall.pop().unwrap().rule, "wall.periodic_egress");
}

#[test]
fn interactive_pattern_needs_direction_timing_and_subject_corroboration() {
    for case in 0..5 {
        let mut wall = Engine::new(Mode::Autonomous);
        let mut s = peer();
        if case != 1 {
            s.taint_flags = DOWNLOAD
        }
        if case == 2 {
            s.protocol = 17;
            s.tcp_flags = 0
        }
        for i in 0..12 {
            s.ingress = case != 3 && i % 2 == 0;
            s.ts += if s.ingress || case == 4 {
                SECOND
            } else {
                10_000_000
            };
            wall.sample(&s);
        }
        if case == 0 {
            let d = wall.pop().unwrap();
            assert_eq!(d.rule, "wall.interactive_cadence");
            assert_eq!(d.level, Level::Observe);
        }
        assert!(wall.pop().is_none());
    }
}

#[test]
fn private_fanout_joins_only_one_tenant_and_time_window() {
    let mut wall = Engine::new(Mode::Strict);
    let mut s = peer();
    s.tcp_flags = 2;
    s.port = 22;
    for i in 0..10 {
        s.remote = Ipv4Addr::new(10, 0, 1, i + 1).into();
        s.uid = 1000 + u32::from(i % 2);
        s.ts += 60 * SECOND;
        wall.sample(&s);
    }
    assert!(wall.pop().is_none());
    s.remote = Ipv4Addr::new(10, 0, 2, 55).into();
    wall.sample(&s);
    assert_eq!(wall.pop().unwrap().rule, "wall.private_network_fanout");
    s.ts += 901 * SECOND;
    s.remote = Ipv4Addr::new(10, 0, 2, 56).into();
    wall.sample(&s);
    assert!(wall.pop().is_none());
}

#[test]
fn asymmetric_egress_requires_multiple_samples_and_excludes_backups() {
    for backup in [false, true] {
        let mut wall = Engine::new(Mode::Strict);
        let mut s = peer();
        let mut exec = event(Kind::Exec, Class::Other);
        if backup {
            wall.exec_provenance(&exec, "/usr/bin/restic");
        } else {
            exec.class = Class::MemfdExec;
            s.taint_flags = MEMFD
        }
        wall.event(&exec);
        wall.event(&event(Kind::Open, Class::Credential));
        for _ in 0..12 {
            s.ts += SECOND / 4;
            s.payload_len = 40 * 1024;
            wall.sample(&s);
        }
        if backup {
            assert_eq!(wall.stats().asymmetric, 0);
            assert!(wall.pop().is_none());
        } else {
            let d = wall.pop().unwrap();
            assert_eq!(d.level, Level::Throttle);
            assert!(d.factors.contains(&"wall.asymmetric_egress"));
            assert_eq!(d.target, Some(s.target()));
        }
    }
}

#[test]
fn slow_egress_and_balanced_transfers() {
    for balanced in [false, true] {
        let mut wall = Engine::default();
        let mut s = peer();
        s.taint_flags = DOWNLOAD;
        for i in 0..240 {
            s.ts += (50 + (i * 59) % 300) * SECOND;
            s.payload_len = 64 * 1024;
            if balanced {
                s.ingress = true;
                wall.sample(&s);
                s.ingress = false;
            }
            wall.sample(&s);
        }
        assert_eq!(wall.stats().asymmetric > 0, !balanced);
    }
}

#[test]
fn repeated_loss_disarms_until_explicit_rearm() {
    let mut wall = Engine::new(Mode::Strict);
    let mut s = sample();
    s.taint_flags = MEMFD;
    let exec = event(Kind::Exec, Class::MemfdExec);
    wall.event(&exec);
    wall.sample(&s);
    wall.telemetry_lost();
    assert!(wall.pop().is_none());
    wall.event(&exec);
    wall.sample(&s);
    wall.telemetry_lost();
    assert_eq!(wall.pop().unwrap().level, Level::Observe);
    wall.set_mode(Mode::Autonomous);
    wall.event(&exec);
    wall.sample(&s);
    assert_eq!(wall.pop().unwrap().level, Level::Sever);
}

#[test]
fn burst_hint_requires_samples_on_one_socket_and_a_confirmed_image() {
    let mut wall = Engine::new(Mode::Strict);
    let mut s = sample();
    let exec = event(Kind::Exec, Class::Other);
    wall.event(&exec);
    s.tcp_flags = 0x18;
    s.payload_len = 1024 * 1024;
    for n in 0..10 {
        s.ts += SECOND / 4;
        s.cookie += 1;
        s.pid = 6 + n % 2;
        wall.sample(&s);
    }
    assert_eq!(wall.stats().asymmetric, 0);
    for pid in [7, 6] {
        let mut e = event(Kind::Sendmsg, Class::Tcp);
        e.pid = pid;
        s.pid = pid;
        for _ in 0..12 {
            s.ts += SECOND / 4;
            wall.sample(&s);
        }
        e.ts = s.ts + 1;
        wall.event(&e);
        assert_eq!(wall.hints(&e).network_burst, pid == 6);
        assert!(!wall.hints(&e).network_burst);
    }
    assert!(wall.stats().asymmetric > 0);
    while let Some(d) = wall.pop() {
        assert_eq!(d.level, Level::Observe);
    }
}
