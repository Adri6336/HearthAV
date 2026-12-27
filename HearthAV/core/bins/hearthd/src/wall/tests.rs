// SPDX-License-Identifier: GPL-2.0-only
use super::*;

// Exercise the production event decoder, private sample decoder, scorer and
// daemon planner together. The records are synthetic and never open sockets.
#[test]
#[allow(clippy::indexing_slicing)]
fn wire_evidence_to_response_respects_rollout_and_loss() -> Result<()> {
    use hearth_abi::{Class, AGENT, DOWNLOAD, MEMFD, V2_SIZE, WALL_HEADER};
    let mut frame = [0; V2_SIZE];
    frame[..8].copy_from_slice(&SECOND.to_le_bytes());
    for (pos, value) in [(8, 3), (24, 4), (32, 5), (48, 6), (56, 7)] {
        frame[pos] = value;
    }
    frame[60] = Kind::Exec as u8;
    frame[68..72].copy_from_slice(&1000u32.to_le_bytes());
    let exec = Event::parse(&frame)?;
    frame[60] = Kind::Open as u8;
    frame[64] = Class::Credential as u8;
    let opened = Event::parse(&frame)?;
    let mut wire = [0; WALL_HEADER];
    wire[..8].copy_from_slice(&(2 * SECOND).to_le_bytes());
    wire[32..40].copy_from_slice(&(3u64 ^ (6 << 32)).to_le_bytes());
    for (pos, value) in [
        (8, 3),
        (16, 4),
        (24, 8),
        (40, 5),
        (48, 7),
        (60, 6),
        (68, 33),
        (104, 80),
        (106, 99),
        (108, 6),
        (110, 2),
        (111, 2),
        (122, 1),
    ] {
        wire[pos] = value;
    }
    wire[56..60].copy_from_slice(&1000u32.to_le_bytes());
    wire[72..76].copy_from_slice(&[169, 254, 169, 254]);
    wire[88..92].copy_from_slice(&[10, 0, 0, 4]);
    for (mode, rollout, flags, level, ttl) in [
        (Mode::Shadow, WallMode::Shadow, MEMFD, Level::Observe, 0),
        (
            Mode::Autonomous,
            WallMode::Autonomous,
            MEMFD,
            Level::Sever,
            120,
        ),
        (
            Mode::Strict,
            WallMode::Strict,
            DOWNLOAD,
            Level::Sever,
            120,
        ),
        (Mode::Strict, WallMode::Strict, MEMFD, Level::Freeze, 120),
    ] {
        wire[64..68].copy_from_slice(&(flags | AGENT).to_le_bytes());
        let packet = WallSample::decode(&wire)?;
        let mut engine = Engine::new(mode);
        let registry = Responses::default();
        let plan = |d: &Decision| registry.plan(d, rollout, packet.ts, Duration::ZERO);
        for lost in [false, true] {
            if lost {
                // Quiet Shield 1C: telemetry_lost() pauses uncorroborated enforcement
                // without wiping engine state or downgrading engine.mode() to Shadow.
                engine.telemetry_lost();
                assert_eq!(engine.mode(), mode);
            }
            engine.event(&exec);
            engine.event(&opened);
            engine.sample(&packet);
            let d = engine.pop().ok_or("sample produced no decision")?;
            if lost || level == Level::Observe {
                assert_eq!(d.level, Level::Observe);
                assert!(plan(&d).is_none());
            } else {
                assert_eq!(d.level, level);
                let applied = plan(&d).ok_or("missing plan for attributed flow")?;
                assert_eq!(applied.target, packet.target());
                assert_eq!(applied.ttl, Duration::from_secs(ttl));
                assert_eq!(
                    applied.action == WallAction::Throttle,
                    level == Level::Throttle
                );
            }
        }
    }
    Ok(())
}

#[test]
fn rollout_requires_confirmed_policy_and_strict_requires_retained_managed_coverage() {
    let mut wall = Wall {
        requested: WallMode::Autonomous,
        loaded: true,
        ..Default::default()
    };
    let mut state = Coverage::default();
    assert_eq!(wall.selected(state), WallMode::Shadow);
    state.confirmed = Some(Profile::Shadow);
    assert_eq!(wall.selected(state), WallMode::Shadow);
    state.confirmed = Some(Profile::Balanced);
    assert_eq!(wall.selected(state), WallMode::Autonomous);
    state.pending = true;
    assert_eq!(wall.selected(state), WallMode::Shadow);
    state.pending = false;
    wall.requested = WallMode::Strict;
    for managed in [false, true] {
        for retained in [false, true] {
            state.managed = managed;
            state.retained = retained;
            for p in [
                Profile::Strict,
                Profile::Lockdown,
                Profile::Server,
                Profile::Shadow,
                Profile::Balanced,
            ] {
                state.confirmed = Some(p);
                let expected =
                    if managed && retained && matches!(p, Profile::Strict | Profile::Lockdown) {
                        WallMode::Strict
                    } else {
                        WallMode::Shadow
                    };
                assert_eq!(wall.selected(state), expected);
            }
        }
    }
    state.confirmed = Some(Profile::Strict);
    state.degraded = true;
    assert_eq!(wall.selected(state), WallMode::Shadow);
    state.degraded = false;
    wall.effective = WallMode::Strict;
    wall.lost();
    assert_eq!(wall.selected(state), WallMode::Shadow);
    wall.requested = WallMode::Autonomous;
    assert_eq!(wall.selected(state), WallMode::Shadow);
    wall.loaded = false;
    assert_eq!(wall.selected(state), WallMode::Off);
}

#[test]
fn status_is_account_scoped_and_combined_evidence_cannot_promote_a_card() -> Result<()> {
    let mut wall = Wall {
        requested: WallMode::Shadow,
        effective: WallMode::Shadow,
        loaded: true,
        engine: Some(Engine::default()),
        ..Default::default()
    };
    wall.accounts.entry(1000).or_default().reviews = 123;
    assert_eq!(wall.status_for(1000).get("reviews"), Some(&json!(123)));
    assert_eq!(wall.status_for(1001).get("reviews"), Some(&json!(0)));
    let text = wall.summary(WallStats::default(), 0)?;
    assert!(!text.contains("1000"));
    assert!(!text.contains("123"));
    let card = Card::default();
    assert_eq!(evidence(&card, Hints::default()), record(&card));
    let mut body = evidence(
        &card,
        Hints {
            tls_mismatch: true,
            network_burst: true,
        },
    );
    assert_eq!(
        body.as_object_mut().and_then(|m| m.remove("wall")),
        Some(json!({"tls_mismatch":true,"network_burst":true}))
    );
    assert_eq!(body, record(&card));
    Ok(())
}

#[test]
fn broken_capture_disables_action_but_malformed_packets_do_not() {
    let mut counters = WallStats {
        malformed: 1,
        ..Default::default()
    };
    assert!(complete_samples(counters));
    counters.dropped = 1;
    assert!(!complete_samples(counters));
    counters.dropped = 0;
    counters.rejected = 1;
    assert!(!complete_samples(counters));
}

#[test]
fn no_ambiguous_serial_or_rollout() {
    for invalid in [
        "",
        "0",
        "01",
        "-1",
        " 1",
        "+1",
        "1 ",
        "18446744073709551616",
    ] {
        assert!(serial(invalid).is_err());
    }
    assert_eq!(serial(&u64::MAX.to_string()).ok(), Some(u64::MAX));
    for invalid in ["", "enabled", "strict\n", "autonomous ", "--off"] {
        assert!(parse_mode(invalid).is_err());
    }
    for mode in [
        WallMode::Off,
        WallMode::Shadow,
        WallMode::Autonomous,
        WallMode::Strict,
    ] {
        assert_eq!(parse_mode(name(mode)).ok(), Some(mode));
    }
}

#[test]
fn windowed_drop_recovery_restores_telemetry_after_clean_window() {
    let mut wall = Wall {
        requested: WallMode::Autonomous,
        effective: WallMode::Autonomous,
        loaded: true,
        engine: Some(Engine::new(Mode::Autonomous)),
        ..Default::default()
    };
    let t0 = Instant::now();
    let clean = DropCounters::default();
    assert!(wall.check_counters(Some(clean.clone()), t0));
    assert!(wall.problem().is_none());

    let burst = DropCounters {
        ring_drops: 3,
        ..clean
    };
    assert!(!wall.check_counters(Some(burst.clone()), t0 + Duration::from_secs(1)));
    assert_eq!(wall.problem(), Some("telemetry"));
    // Still inside the recovery window with no new drops: remains faulted.
    assert!(!wall.check_counters(Some(burst.clone()), t0 + Duration::from_secs(60)));
    assert_eq!(wall.problem(), Some("telemetry"));
    // After WALL_RECOVERY_WINDOW with zero new drops: recovers cleanly.
    assert!(wall.check_counters(
        Some(burst),
        t0 + Duration::from_secs(1) + WALL_RECOVERY_WINDOW
    ));
    assert!(wall.problem().is_none());
}

#[test]
fn v2_042_per_uid_ring_drops_isolate_offending_uid_without_host_wide_downgrade() {
    let mut wall = Wall {
        requested: WallMode::Autonomous,
        effective: WallMode::Autonomous,
        loaded: true,
        engine: Some(Engine::new(Mode::Autonomous)),
        ..Default::default()
    };
    let t0 = Instant::now();
    let baseline = DropCounters {
        uid_ring_drops: BTreeMap::from([(1000, 0), (1001, 0)]),
        ..Default::default()
    };
    assert!(wall.check_counters(Some(baseline), t0));
    assert!(wall.problem().is_none());

    // UID 1001 floods rb_telemetry and suffers drops; host-wide HearthWall stays
    // healthy and enforcing for UID 1000 while only UID 1001 is degraded.
    let uid_flood = DropCounters {
        ring_drops: 5,
        uid_ring_drops: BTreeMap::from([(1000, 0), (1001, 5)]),
        ..Default::default()
    };
    let t1 = t0 + Duration::from_secs(1);
    assert!(wall.check_counters(Some(uid_flood.clone()), t1));
    assert!(wall.problem().is_none());
    assert_eq!(
        wall.selected(Coverage {
            confirmed: Some(Profile::Balanced),
            ..Default::default()
        }),
        WallMode::Autonomous
    );
    assert!(wall.uid_degraded_at(1001, t1));
    assert!(!wall.uid_degraded_at(1000, t1));
    assert_eq!(wall.status_for(1000).get("healthy"), Some(&json!(true)));
    assert_eq!(wall.status_for(1001).get("healthy"), Some(&json!(false)));

    // After WALL_RECOVERY_WINDOW with no further drops, UID 1001 recovers.
    let t2 = t1 + WALL_RECOVERY_WINDOW;
    assert!(wall.check_counters(Some(uid_flood.clone()), t2));
    assert!(!wall.uid_degraded_at(1001, t2));
    assert_eq!(wall.status_for(1001).get("healthy"), Some(&json!(true)));

    // A genuine host-wide wall_dropped fault still downgrades host-wide.
    let host_loss = DropCounters {
        wall_dropped: 1,
        ..uid_flood
    };
    assert!(!wall.check_counters(Some(host_loss), t2 + Duration::from_secs(1)));
    assert_eq!(wall.problem(), Some("telemetry"));
}

#[test]
fn rv_b_11_self_induced_uid_degrade_never_suppresses_tainted_actors() {
    use hearth_abi::{AGENT, DOWNLOAD, MEMFD};
    let mut wall = Wall {
        requested: WallMode::Strict,
        effective: WallMode::Strict,
        loaded: true,
        engine: Some(Engine::new(Mode::Strict)),
        ..Default::default()
    };
    let t0 = Instant::now();
    wall.degrade_uid_at(1000, t0);
    assert!(wall.uid_degraded_at(1000, t0));
    let mk = |taint_flags: u32, zone_id: u32| Decision {
        uid: 1000,
        pid: 42,
        start: 100,
        ts: 2 * SECOND,
        cgroup: 10,
        lineage: 99,
        zone_id,
        taint_flags,
        cookie: 7,
        target: None,
        level: Level::Sever,
        proposed: Level::Sever,
        rule: "wall.memfd_egress",
        factors: vec![],
        score: 85,
    };
    // Uncorroborated/untainted heuristics ARE suppressed on a degraded UID.
    assert!(wall.uid_enforcement_suppressed_at(&mk(0, 0), t0));
    // High-confidence MEMFD, AGENT, DOWNLOAD, or supervised-zone actors are NEVER
    // suppressed by self-induced per-UID telemetry drops.
    assert!(!wall.uid_enforcement_suppressed_at(&mk(MEMFD, 0), t0));
    assert!(!wall.uid_enforcement_suppressed_at(&mk(AGENT, 0), t0));
    assert!(!wall.uid_enforcement_suppressed_at(&mk(DOWNLOAD, 0), t0));
    assert!(!wall.uid_enforcement_suppressed_at(&mk(0, 5), t0));
    let mut mesh_hold = mk(0, 0);
    mesh_hold.rule = "wall.mesh_egress_hold";
    assert!(!wall.uid_enforcement_suppressed_at(&mesh_hold, t0));
    let mut flood_bp = mk(0, 0);
    flood_bp.rule = "wall.flood_backpressure";
    assert!(!wall.uid_enforcement_suppressed_at(&flood_bp, t0));
}

#[test]
fn qs_1c_lost_at_never_wipes_engine_or_downgrades_inbound_xdp_mirage() {
    let mut wall = Wall {
        requested: WallMode::Autonomous,
        effective: WallMode::Autonomous,
        loaded: true,
        engine: Some(Engine::new(Mode::Autonomous)),
        inbound: Some(InboundSentinel::new(
            InboundMode::Adaptive,
            PowerProfile::AcPower,
            boot_sip_key(42),
        )),
        ..Default::default()
    };
    wall.record_saturation(1000, 0xAAAA, 5 * SECOND);
    wall.apply_mesh_watch_ioc(0x1234_5678, 5 * SECOND);
    wall.lost_at(Instant::now());
    assert_eq!(wall.engine.as_ref().map(Engine::mode), Some(Mode::Autonomous));
    assert_eq!(
        wall.inbound.as_ref().map(InboundSentinel::mode),
        Some(InboundMode::Adaptive)
    );
    assert!(wall
        .engine
        .as_ref()
        .is_some_and(|e| e.flood_throttled(1000, 0xAAAA, 6 * SECOND)));
    assert!(wall
        .engine
        .as_ref()
        .is_some_and(|e| e.has_watch_ioc(0x1234_5678, 6 * SECOND)));
}

#[test]
fn hearthwall_v2_inbound_sentinel_plugs_into_hearthd_and_power_detection() -> Result<()> {
    use hearth_wall::inbound::detect_linux_power_profile_at;
    use std::net::Ipv4Addr;

    // 1. Power profile detection mirrors RC-14/RC-21 without extra dev-dependencies
    let dir = std::env::temp_dir().join(format!("hearthd-wall-v2-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    assert_eq!(detect_linux_power_profile_at(&dir), PowerProfile::AcPower);
    let hid = dir.join("hidpp_battery_0");
    fs::create_dir(&hid)?;
    fs::write(hid.join("type"), "Battery\n")?;
    fs::write(hid.join("scope"), "Device\n")?;
    assert_eq!(detect_linux_power_profile_at(&dir), PowerProfile::AcPower);

    let bat = dir.join("BAT0");
    fs::create_dir(&bat)?;
    fs::write(bat.join("type"), "Battery\n")?;
    fs::write(bat.join("status"), "Discharging\n")?;
    assert_eq!(detect_linux_power_profile_at(&dir), PowerProfile::Battery);

    let pd = dir.join("ucsi-source-psy-0");
    fs::create_dir(&pd)?;
    fs::write(pd.join("type"), "USB_PD\n")?;
    fs::write(pd.join("online"), "1\n")?;
    assert_eq!(detect_linux_power_profile_at(&dir), PowerProfile::AcPower);
    let _ = fs::remove_dir_all(&dir);

    // 2. Live ingress WallSample routes into InboundSentinel & produces redacted Decision
    let mut sentinel =
        InboundSentinel::new(InboundMode::Adaptive, PowerProfile::Battery, boot_sip_key(1));
    sentinel.set_open_ports([443], []);
    let cve = WallSample {
        ts: 10 * SECOND,
        start: 3,
        cgroup: 4,
        cookie: 42,
        lineage: 99,
        ino: 5,
        dev: 7,
        generation: 0,
        uid: 1000,
        pid: 77,
        taint_flags: 0,
        zone_id: 0,
        remote: Ipv4Addr::new(192, 0, 2, 91).into(),
        local: Ipv4Addr::new(10, 200, 0, 10).into(),
        port: 55_555,
        local_port: 443,
        protocol: 6,
        ingress: true,
        tcp_flags: 0x18, // PSH|ACK established
        seq: 1,
        payload_len: 52,
        payload: b"GET /.env?token=HEARTH_NET_CANARY HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
    };
    let dec = inspect_wall_sample(&mut sentinel, &cve)
        .ok_or("expected InboundSentinel CVE decision")?;
    assert_eq!(dec.rule, "wall.service_cve_probe");
    assert_eq!(dec.level, Level::Sever);
    assert!(!dec.rule.contains("HEARTH_NET_CANARY"));
    assert_eq!(sentinel.stats().service_guard_drops, 1);

    // 3. Wall::summary includes aggregate inbound stats with zero UID/IP/canary disclosure
    let wall = Wall {
        requested: WallMode::Autonomous,
        effective: WallMode::Autonomous,
        loaded: true,
        engine: Some(Engine::new(Mode::Autonomous)),
        inbound: Some(sentinel),
        ..Default::default()
    };
    let summary_text = wall.summary(WallStats::default(), 0)?;
    let parsed: Value = serde_json::from_str(&summary_text)?;
    assert_eq!(parsed.as_object().map(serde_json::Map::len), Some(14));
    assert_eq!(
        parsed
            .get("inbound")
            .and_then(Value::as_object)
            .map(serde_json::Map::len),
        Some(15)
    );
    assert!(summary_text.contains("\"inbound\""));
    assert!(summary_text.contains("\"service_guard_drops\":1"));
    assert!(!summary_text.contains("192.0.2.91"));
    assert!(!summary_text.contains("HEARTH_NET_CANARY"));
    Ok(())
}

#[test]
fn xdp_policy_matches_all_five_service_guard_rules_and_reports_enforcement_honestly() -> Result<()> {
    use hearth_wall::inbound::{
        MirageReply, MIRAGE_QUARANTINE_TTL, PHANTOM_PERSONAS, SERVICE_GUARD_QUARANTINE_TTL,
        SERVICE_GUARD_RULES,
    };
    use std::net::{IpAddr, Ipv4Addr};

    let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44));
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let ok_mirage = |_, _, _, _, _, _, _| Ok(());
    let fail_mirage = |_, _, _, _, _, _, _| Err(io::Error::other("map full"));
    let ok_quar = |_, _| Ok(());
    let fail_quar = |_, _| Err(io::Error::other("bpf update failed"));

    // 1. All five ServiceGuard rules trigger 600s quarantine and report wall.blocked ONLY on Ok(()).
    for rule in SERVICE_GUARD_RULES {
        let verdict = InboundVerdict {
            action: InboundAction::Drop,
            level: Level::Sever,
            rule,
            score: 85,
            mirage: None,
            mirage_verified: false,
            fastpath_bypassed: false,
            userspace_notified: true,
            tarpit_delay_factor: 1,
        };
        let mut seen_ttl = None;
        let outcome = apply_xdp_policy(
            WallMode::Autonomous,
            true,
            attacker,
            &verdict,
            PowerProfile::Battery,
            false,
            ok_mirage,
            |ip, ttl| {
                assert_eq!(ip, attacker);
                seen_ttl = Some(ttl);
                Ok(())
            },
        );
        assert_eq!(seen_ttl, Some(SERVICE_GUARD_QUARANTINE_TTL), "{rule}");
        assert_eq!(outcome, XdpEnforcement::Quarantined, "{rule}");
        assert_eq!(outcome.applied_level(), Level::Sever);
        assert_eq!(outcome.notice(), "wall.blocked");

        // Failed kernel map update downgrades notice to wall.review instead of claiming wall.blocked.
        let failed = apply_xdp_policy(
            WallMode::Autonomous,
            true,
            attacker,
            &verdict,
            PowerProfile::Battery,
            false,
            ok_mirage,
            fail_quar,
        );
        assert_eq!(failed, XdpEnforcement::UpdateFailed, "{rule}");
        assert_eq!(failed.applied_level(), Level::Observe);
        assert_eq!(failed.notice(), "wall.review");
    }

    // 2. Verified Mirage requests 24h quarantine; failure downgrades to wall.review.
    let verified = InboundVerdict {
        action: InboundAction::TarpitZwp,
        level: Level::Sever,
        rule: "wall.mirage_exploit_capture",
        score: 96,
        mirage: None,
        mirage_verified: true,
        fastpath_bypassed: false,
        userspace_notified: true,
        tarpit_delay_factor: 18,
    };
    let mut mirage_ttl = None;
    let q_ok = apply_xdp_policy(
        WallMode::Autonomous,
        true,
        attacker,
        &verified,
        PowerProfile::AcPower,
        false,
        ok_mirage,
        |_, ttl| {
            mirage_ttl = Some(ttl);
            Ok(())
        },
    );
    assert_eq!(mirage_ttl, Some(MIRAGE_QUARANTINE_TTL));
    assert_eq!(q_ok, XdpEnforcement::Quarantined);
    assert_eq!(q_ok.notice(), "wall.blocked");
    let q_fail = apply_xdp_policy(
        WallMode::Autonomous,
        true,
        attacker,
        &verified,
        PowerProfile::AcPower,
        false,
        ok_mirage,
        fail_quar,
    );
    assert_eq!(q_fail, XdpEnforcement::UpdateFailed);
    assert_eq!(q_fail.notice(), "wall.review");

    // 3. MirageSynAck uses Battery (1,2) vs AC (2,4) caps and reports wall.throttled only on Ok.
    let persona = *PHANTOM_PERSONAS.first().ok_or("missing phantom persona")?;
    let mirage_v = InboundVerdict {
        action: InboundAction::MirageSynAck,
        level: Level::Throttle,
        rule: "wall.etrw_port_scan",
        score: 80,
        mirage: Some(MirageReply {
            isn: 12345,
            window: 16384,
            wire_len: 54,
            persona,
        }),
        mirage_verified: false,
        fastpath_bypassed: false,
        userspace_notified: true,
        tarpit_delay_factor: 14,
    };
    let mut caps = None;
    let m_ok = apply_xdp_policy(
        WallMode::Autonomous,
        true,
        attacker,
        &mirage_v,
        PowerProfile::Battery,
        false,
        |_, _, _, _, syn_max, zwp_max, _| {
            caps = Some((syn_max, zwp_max));
            Ok(())
        },
        ok_quar,
    );
    assert_eq!(caps, Some((1, 2)));
    assert_eq!(m_ok, XdpEnforcement::MirageArmed);
    assert_eq!(m_ok.notice(), "wall.throttled");
    assert_eq!(
        apply_xdp_policy(
            WallMode::Autonomous,
            true,
            attacker,
            &mirage_v,
            PowerProfile::AcPower,
            false,
            fail_mirage,
            ok_quar,
        ),
        XdpEnforcement::UpdateFailed
    );

    // 4. Inline XDP drops distinguish Autonomous (neighbor conflicts) vs Strict (normalization).
    let norm_v = InboundVerdict {
        action: InboundAction::Drop,
        level: Level::Sever,
        rule: "wall.normalization_evasion_drop",
        score: 85,
        mirage: None,
        mirage_verified: false,
        fastpath_bypassed: false,
        userspace_notified: true,
        tarpit_delay_factor: 1,
    };
    assert_eq!(
        apply_xdp_policy(
            WallMode::Autonomous,
            true,
            attacker,
            &norm_v,
            PowerProfile::AcPower,
            false,
            ok_mirage,
            ok_quar,
        ),
        XdpEnforcement::ObserveOnly
    );
    assert_eq!(
        apply_xdp_policy(
            WallMode::Strict,
            true,
            attacker,
            &norm_v,
            PowerProfile::AcPower,
            false,
            ok_mirage,
            ok_quar,
        ),
        XdpEnforcement::InlineDrop
    );
    let arp_v = InboundVerdict {
        rule: "wall.neighbor_conflict",
        ..norm_v
    };
    assert_eq!(
        apply_xdp_policy(
            WallMode::Autonomous,
            true,
            attacker,
            &arp_v,
            PowerProfile::AcPower,
            false,
            ok_mirage,
            ok_quar,
        ),
        XdpEnforcement::InlineDrop
    );
    // Protected infrastructure and loopback never arm kernel quarantine or Mirage.
    assert_eq!(
        apply_xdp_policy(
            WallMode::Autonomous,
            true,
            loopback,
            &verified,
            PowerProfile::AcPower,
            false,
            ok_mirage,
            ok_quar,
        ),
        XdpEnforcement::ObserveOnly
    );
    assert_eq!(
        apply_xdp_policy(
            WallMode::Autonomous,
            true,
            attacker,
            &verified,
            PowerProfile::AcPower,
            true,
            ok_mirage,
            ok_quar,
        ),
        XdpEnforcement::ObserveOnly
    );
    Ok(())
}

#[test]
fn wall_cue_ipc_json_ingress_dispatches_scrutiny_hold_and_watch_ioc() {
    let mut wall = Wall::for_mesh_test();
    let ts = 20 * SECOND;
    assert!(wall.apply_mesh_cue(
        1000,
        br#"{"kind":"wall_egress_scrutiny","pid":123,"lineage":456,"ttl_s":90}"#,
        ts,
    ));
    assert!(wall.apply_mesh_cue(
        1000,
        br#"{"kind":"wall_egress_hold","pid":124,"lineage":789,"ttl_s":120}"#,
        ts,
    ));
    assert!(wall.apply_mesh_cue(
        1000,
        br#"{"kind":"wall_watch_ioc","ioc":"198.51.100.77:443","ttl_s":180}"#,
        ts,
    ));
    let ep_key = hearth_wall::watch_ioc_key(
        std::net::Ipv4Addr::new(198, 51, 100, 77).into(),
        443,
    );
    let ip_key = hearth_wall::watch_ioc_ip_key(std::net::Ipv4Addr::new(198, 51, 100, 77).into());
    assert!(wall.has_mesh_watch_ioc(ep_key, ts + SECOND));
    assert!(wall.has_mesh_watch_ioc(ip_key, ts + SECOND));
    // Reject oversized (>512 B), unknown kind, or invalid UID.
    let huge = vec![b' '; 513];
    assert!(!wall.apply_mesh_cue(1000, &huge, ts));
    assert!(!wall.apply_mesh_cue(1000, br#"{"kind":"unknown_cue","pid":1}"#, ts));
    assert!(!wall.apply_mesh_cue(0, br#"{"kind":"wall_egress_hold","pid":124}"#, ts));
}
