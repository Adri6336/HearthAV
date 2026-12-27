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

#[test]
fn agentic_turn_taking_detects_persistent_tls_sse_with_seq_deltas_and_retransmits() {
    let mut wall = Engine::new(Mode::Strict);
    let exec = event(Kind::Exec, Class::Interpreter);
    wall.exec_provenance(&exec, "/usr/bin/python3");
    wall.event(&exec);

    let mut s = peer();
    s.remote = Ipv4Addr::new(198, 51, 100, 44).into();
    s.port = 443;
    s.cookie = 7001;
    let mut tx_seq: u32 = 10_000;
    let mut rx_seq: u32 = 50_000;

    // Initial TLS 1.3 handshake burst (0x16) on new cookie must be ignored.
    s.ts = 10 * SECOND;
    s.ingress = false;
    s.seq = tx_seq;
    s.payload_len = 517;
    s.payload = vec![0x16, 0x03, 0x01, 0x02, 0x00];
    wall.sample(&s);
    tx_seq = tx_seq.wrapping_add(517);

    s.ts += 40_000_000;
    s.ingress = true;
    s.seq = rx_seq;
    s.payload_len = 2400;
    s.payload = vec![0x16, 0x03, 0x03, 0x09, 0x5b];
    wall.sample(&s);
    rx_seq = rx_seq.wrapping_add(2400);
    s.payload.clear();

    // 6 ReAct turns with growing context, simulated 100 ms rate-limiter seq gaps,
    // streamed SSE RX (> 300 ms duration), and TCP retransmissions.
    let think_ms = [1200u64, 3400, 900, 5100, 2200, 1750];
    let exec_ms = [850u64, 4200, 600, 1900, 3100, 1400];
    for turn in 0..6usize {
        let tx_total = 1200u32 + (turn as u32) * 900;
        // First TX packet
        s.ts += exec_ms[turn] * 1_000_000;
        s.ingress = false;
        s.seq = tx_seq;
        s.payload_len = 500;
        wall.sample(&s);
        // Simulate BPF 100 ms rate-limiter skipping intermediate segments: jump seq!
        let skipped = tx_total - 1000;
        tx_seq = tx_seq.wrapping_add(500 + skipped);
        s.ts += 110_000_000;
        s.seq = tx_seq;
        s.payload_len = 500;
        wall.sample(&s);
        // Inject a TCP retransmission (must be ignored without corrupting phase or bytes).
        let mut retx = s.clone();
        retx.ts += 15_000_000;
        retx.seq = tx_seq.wrapping_sub(500);
        wall.sample(&retx);
        tx_seq = tx_seq.wrapping_add(500);

        // Inference TTFT pause
        s.ts += think_ms[turn] * 1_000_000;

        // Streamed SSE RX across 4 chunks (~450 ms total)
        s.ingress = true;
        for chunk in 0..4u32 {
            if chunk > 0 {
                s.ts += 150_000_000;
            }
            let len = 320 + (turn as u32) * 80 + chunk * 40;
            s.seq = rx_seq;
            s.payload_len = len;
            wall.sample(&s);
            rx_seq = rx_seq.wrapping_add(len);
        }
    }

    assert!(wall.stats().agentic_turns > 0);
    let mut saw_turn_taking = false;
    while let Some(d) = wall.pop() {
        if d.rule == "wall.agentic_turn_taking" {
            saw_turn_taking = true;
            // Strictly advisory when solo — never sever/throttle benign AI CLIs!
            assert_eq!(d.level, Level::Observe);
            assert!(d.target.is_none());
        }
    }
    assert!(saw_turn_taking, "expected wall.agentic_turn_taking decision");
}

#[test]
fn agentic_turn_taking_detects_ephemeral_per_turn_sockets_and_jittered_latencies() {
    let mut wall = Engine::new(Mode::Strict);
    let exec = event(Kind::Exec, Class::Other);
    wall.exec_provenance(&exec, "/usr/bin/curl");
    wall.event(&exec);

    let mut s = peer();
    s.remote = Ipv4Addr::new(203, 0, 113, 21).into();
    s.port = 443;
    s.ts = 20 * SECOND;

    // Highly jittered think & exec latencies (CV >> 0.42 so beacon::Timing stays silent)
    // AND a fresh TCP socket cookie per ReAct turn (ephemeral curl/requests/httpx!).
    let think_ms = [400u64, 18_500, 950, 31_000, 1_100, 12_400];
    let exec_ms = [300u64, 24_000, 650, 9_500, 41_000, 800];
    for turn in 0..6usize {
        s.cookie = 9000 + turn as u64;
        s.local_port = 41000 + turn as u16;
        // Skip handshake on each new ephemeral socket
        s.ts += exec_ms[turn] * 1_000_000;
        s.ingress = false;
        s.seq = 1;
        s.payload_len = 300;
        s.payload = vec![0x16, 0x03, 0x01];
        wall.sample(&s);
        s.ts += 25_000_000;
        s.ingress = true;
        s.seq = 1;
        s.payload_len = 1600;
        s.payload = vec![0x16, 0x03, 0x03];
        wall.sample(&s);
        s.payload.clear();

        // Application prompt TX (growing each turn)
        s.ts += 20_000_000;
        s.ingress = false;
        s.seq = 301;
        s.payload_len = 900 + (turn as u32) * 750;
        wall.sample(&s);

        // Jittered inference TTFT
        s.ts += think_ms[turn] * 1_000_000;

        // Application response RX
        s.ingress = true;
        s.seq = 1601;
        s.payload_len = 1100 + (turn as u32) * 260;
        wall.sample(&s);
    }

    assert_eq!(wall.stats().beacons, 0, "high jitter defeats periodic beacon detector");
    assert!(wall.stats().agentic_turns > 0, "ephemeral per-turn sockets must be detected");
    let d = wall.pop().unwrap();
    assert_eq!(d.rule, "wall.agentic_turn_taking");
    assert_eq!(d.level, Level::Observe);
    assert!(d.target.is_none());
}

#[test]
fn agentic_turn_taking_private_lan_llm_monitors_interpreters_and_excludes_admin_ports() {
    for (port, expected) in [(11434u16, true), (22u16, false), (5432u16, false)] {
        let mut wall = Engine::new(Mode::Strict);
        let exec = event(Kind::Exec, Class::Interpreter);
        wall.exec_provenance(&exec, "/usr/bin/python3");
        wall.event(&exec);

        let mut s = peer();
        s.remote = Ipv4Addr::new(192, 168, 1, 50).into();
        s.port = port;
        s.taint_flags = INTERPRETER;
        s.ts = 10 * SECOND;
        let mut tx_seq = 100u32;
        let mut rx_seq = 200u32;
        for turn in 0..6u32 {
            s.ts += 1_000_000_000;
            s.ingress = false;
            s.seq = tx_seq;
            s.payload_len = 1000 + turn * 600;
            wall.sample(&s);
            tx_seq = tx_seq.wrapping_add(s.payload_len);

            s.ts += 1_500_000_000;
            s.ingress = true;
            s.seq = rx_seq;
            s.payload_len = 900 + turn * 250;
            wall.sample(&s);
            rx_seq = rx_seq.wrapping_add(s.payload_len);
        }
        assert_eq!(wall.stats().agentic_turns > 0, expected, "port={port}");
    }
}

#[test]
fn agentic_turn_taking_zero_fp_across_all_seven_benign_classes_and_keepalives() {
    // 1. Interactive HTTP/2 Browser (both verified Browser role AND unverified multiplexed HTTP/2)
    for verified_browser in [true, false] {
        let mut wall = Engine::new(Mode::Strict);
        let exec = event(Kind::Exec, Class::Other);
        if verified_browser {
            wall.exec_provenance(&exec, "/usr/lib/firefox/firefox");
        }
        wall.event(&exec);
        let mut s = peer();
        s.remote = Ipv4Addr::new(198, 51, 100, 1).into();
        s.ts = 10 * SECOND;
        for i in 0..40u32 {
            s.ts += if verified_browser { 1_500_000_000 } else { 40_000_000 };
            s.ingress = i % 2 == 1;
            s.payload_len = 1200 + i * 200;
            wall.sample(&s);
        }
        assert_eq!(wall.stats().agentic_turns, 0, "browser verified={verified_browser}");
    }

    // 2. Interactive SSH typing (port 22 AND non-22 keystroke echo)
    for port in [22u16, 2222u16] {
        let mut wall = Engine::new(Mode::Strict);
        let exec = event(Kind::Exec, Class::Other);
        if port == 22 {
            wall.exec_provenance(&exec, "/usr/bin/ssh");
        }
        wall.event(&exec);
        let mut s = peer();
        s.remote = Ipv4Addr::new(198, 51, 100, 2).into();
        s.port = port;
        s.ts = 10 * SECOND;
        for i in 0..30u32 {
            s.ts += 350_000_000;
            s.ingress = false;
            s.payload_len = 52 + (i % 4) * 16;
            wall.sample(&s);
            s.ts += 25_000_000;
            s.ingress = true;
            s.payload_len = 64 + (i % 5) * 20;
            wall.sample(&s);
        }
        assert_eq!(wall.stats().agentic_turns, 0, "ssh port={port}");
    }

    // 3. git push / git pull (Developer role AND unverified bulk pack transfer)
    for push in [true, false] {
        let mut wall = Engine::new(Mode::Strict);
        let exec = event(Kind::Exec, Class::Other);
        wall.exec_provenance(&exec, "/usr/bin/git");
        wall.event(&exec);
        let mut s = peer();
        s.remote = Ipv4Addr::new(198, 51, 100, 3).into();
        s.ts = 10 * SECOND;
        for i in 0..30u32 {
            s.ts += 100_000_000;
            s.ingress = !push;
            s.payload_len = 64 * 1024 + (i % 3) * 1024;
            wall.sample(&s);
        }
        assert_eq!(wall.stats().agentic_turns, 0, "git push={push}");
    }

    // 4. apt / cargo bulk downloads
    for bin in ["/usr/bin/apt", "/usr/bin/cargo"] {
        let mut wall = Engine::new(Mode::Strict);
        let exec = event(Kind::Exec, Class::Other);
        wall.exec_provenance(&exec, bin);
        wall.event(&exec);
        let mut s = peer();
        s.remote = Ipv4Addr::new(198, 51, 100, 4).into();
        s.ts = 10 * SECOND;
        for _ in 0..10u32 {
            s.ts += 2_000_000_000;
            s.ingress = false;
            s.payload_len = 480;
            wall.sample(&s);
            s.ts += 300_000_000;
            s.ingress = true;
            for _ in 0..12 {
                s.ts += 50_000_000;
                s.payload_len = 65536;
                wall.sample(&s);
            }
        }
        assert_eq!(wall.stats().agentic_turns, 0, "bulk downloader {bin}");
    }

    // 5. HLS / DASH video & audio streaming (even under Role::Package media player!)
    {
        let mut wall = Engine::new(Mode::Strict);
        let exec = event(Kind::Exec, Class::Other);
        wall.exec_provenance(&exec, "/usr/bin/mpv");
        wall.event(&exec);
        let mut s = peer();
        s.remote = Ipv4Addr::new(198, 51, 100, 5).into();
        s.ts = 10 * SECOND;
        for seg in 0..10u32 {
            s.ts += 4_000_000_000;
            s.ingress = false;
            s.payload_len = 420; // Fixed-size HTTP GET for .ts/.m4s segment
            wall.sample(&s);
            s.ts += 400_000_000;
            s.ingress = true;
            for chunk in 0..8u32 {
                s.ts += 40_000_000;
                s.payload_len = 40_000 + ((seg + chunk) % 4) * 5_000; // >320 KiB -> ratio < 0.002
                wall.sample(&s);
            }
        }
        assert_eq!(wall.stats().agentic_turns, 0, "HLS/DASH streaming");
    }

    // 6. WebSocket chat (asynchronous bursts + short messages under Role::Package)
    {
        let mut wall = Engine::new(Mode::Strict);
        let exec = event(Kind::Exec, Class::Other);
        wall.exec_provenance(&exec, "/usr/bin/python3");
        wall.event(&exec);
        let mut s = peer();
        s.remote = Ipv4Addr::new(198, 51, 100, 6).into();
        s.ts = 10 * SECOND;
        for i in 0..20u32 {
            // Multiple async RX messages arriving without TX, and short chat lines
            s.ts += 900_000_000;
            s.ingress = true;
            s.payload_len = 140 + (i % 5) * 30;
            wall.sample(&s);
            if i % 3 == 0 {
                s.ts += 80_000_000;
                s.ingress = false;
                s.payload_len = 120 + (i % 4) * 25;
                wall.sample(&s);
            }
        }
        assert_eq!(wall.stats().agentic_turns, 0, "WebSocket chat");
    }

    // 7. VoIP / WebRTC (UDP AND TCP TURN full-duplex 20 ms frames)
    for proto in [17u8, 6u8] {
        let mut wall = Engine::new(Mode::Strict);
        let exec = event(Kind::Exec, Class::Other);
        wall.exec_provenance(&exec, "/usr/bin/python3");
        wall.event(&exec);
        let mut s = peer();
        s.remote = Ipv4Addr::new(198, 51, 100, 7).into();
        s.protocol = proto;
        s.tcp_flags = if proto == 6 { 0x18 } else { 0 };
        s.ts = 10 * SECOND;
        for i in 0..80u32 {
            s.ts += 20_000_000;
            s.ingress = i % 2 == 1;
            s.payload_len = 480 + (i % 3) * 80;
            wall.sample(&s);
        }
        assert_eq!(wall.stats().agentic_turns, 0, "VoIP/WebRTC proto={proto}");
    }

    // 8. Fixed-size keepalive heartbeat (even with 1 s pause and balanced 512 B echo!)
    {
        let mut wall = Engine::new(Mode::Strict);
        let exec = event(Kind::Exec, Class::Other);
        wall.exec_provenance(&exec, "/usr/bin/python3");
        wall.event(&exec);
        let mut s = peer();
        s.remote = Ipv4Addr::new(198, 51, 100, 8).into();
        s.ts = 10 * SECOND;
        for _ in 0..10u32 {
            s.ts += 5_000_000_000;
            s.ingress = false;
            s.payload_len = 512;
            wall.sample(&s);
            s.ts += 1_000_000_000;
            s.ingress = true;
            s.payload_len = 512;
            wall.sample(&s);
        }
        assert_eq!(wall.stats().agentic_turns, 0, "fixed-size keepalive heartbeat");
    }
}

#[test]
fn agentic_turn_taking_storage_fits_within_80_kib_budget() {
    let tt = turn_taking::TurnTaking::default();
    let bytes = tt.bytes();
    assert!(
        bytes <= 80 * 1024,
        "TurnTaking table exceeded 80 KiB cap: {bytes} bytes"
    );
}
