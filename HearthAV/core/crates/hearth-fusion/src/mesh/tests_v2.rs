// SPDX-License-Identifier: GPL-2.0-only
//! Comprehensive unit & adversarial verification suite for HearthMesh v2 (`OP-eFuse v2`,
//! `CTEG-2 SessionCluster`, `EVSI-Cue v2`, confused-deputy revocation, and HMAC checkpoint).

use super::*;
use hearth_abi::SECOND;

const MS: u64 = 1_000_000;

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[test]
fn v2_rfc4231_hmac_sha256_and_checkpoint_fail_closed() {
    // Official RFC 4231 Test Case 2 (key = "Jefe", data = "what do ya want for nothing?")
    let mac2 = checkpoint::hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        to_hex(&mac2),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    // Official SHA-256("abc")
    let h_abc = checkpoint::sha256(b"abc");
    assert_eq!(
        to_hex(&h_abc),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // Round-trip cross-reboot continuity of latched evidence, inode_bridge, and SessionCluster.
    let key = b"hearthmesh-v2-test-key-material-32b";
    let t0 = 5_000 * SECOND;
    let mut src = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    src.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Static,
        tactic: Tactic::Execution,
        e_value: 4.9,
        pid: 4100,
        start_ns: 41,
        lineage_id: 41_000,
        artifact_ino: 0xABCD_1234,
        edge_kind: EdgeKind::FileWrite,
        cause_key: 88_001,
        session_key: 0x5555,
        ..Default::default()
    });
    src.ingest(&MeshObservation {
        ts_ns: t0 + SECOND,
        plane: Plane::Kernel,
        tactic: Tactic::Credential,
        e_value: 5.0,
        pid: 4100,
        start_ns: 41,
        lineage_id: 41_000,
        cause_key: 88_002,
        session_key: 0x5555,
        ..Default::default()
    });
    let blob = match src.export_checkpoint(key, 0, t0 + 10 * SECOND) {
        Ok(b) => b,
        Err(e) => panic!("export failed: {e}"),
    };
    assert!(blob.len() <= CHECKPOINT_MAX_BYTES);
    assert!(blob.starts_with(&CHECKPOINT_MAGIC));

    let mut dst = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    if let Err(e) = dst.import_checkpoint(&blob, key, t0 + 20 * SECOND) {
        panic!("import failed: {e}");
    }
    // Subsequent orthogonal plane escalates cleanly to >= R3 after restore.
    let post = dst.ingest(&MeshObservation {
        ts_ns: t0 + 25 * SECOND,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 4.8,
        pid: 4100,
        start_ns: 41,
        lineage_id: 41_000,
        cause_key: 88_003,
        ..Default::default()
    });
    assert!(post.response_level >= 3);

    // Fail-closed checks: bad key, short key (<16B), bit-flip tamper, bad magic, bad version, truncation, oversize.
    let mut fresh = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    assert!(fresh
        .import_checkpoint(&blob, b"wrong-key-material-at-least-16b", t0 + 20 * SECOND)
        .is_err());
    assert!(fresh.import_checkpoint(&blob, b"x", t0 + 20 * SECOND).is_err());
    assert!(src.export_checkpoint(b"short-15-bytes!", 0, t0).is_err());
    assert!(fresh.import_checkpoint(&blob, b"", t0 + 20 * SECOND).is_err());
    assert!(fresh.import_checkpoint(&blob[..blob.len() - 1], key, t0 + 20 * SECOND).is_err());

    let mut tampered = blob.clone();
    if let Some(b) = tampered.get_mut(checkpoint::CHECKPOINT_HEADER_LEN) {
        *b ^= 0x01;
    }
    assert!(fresh.import_checkpoint(&tampered, key, t0 + 20 * SECOND).is_err());

    let mut bad_magic = blob.clone();
    if let Some(b) = bad_magic.get_mut(0) {
        *b = b'X';
    }
    assert!(fresh.import_checkpoint(&bad_magic, key, t0 + 20 * SECOND).is_err());

    let mut bad_ver = blob.clone();
    if let Some(dst_v) = bad_ver.get_mut(8..12) {
        dst_v.copy_from_slice(&1u32.to_le_bytes());
    }
    assert!(fresh.import_checkpoint(&bad_ver, key, t0 + 20 * SECOND).is_err());

    let huge = vec![0u8; CHECKPOINT_MAX_BYTES + 1];
    assert!(fresh.import_checkpoint(&huge, key, t0 + 20 * SECOND).is_err());
}

#[test]
fn v2_session_cluster_swarm_and_build_storm_zero_fp() {
    let t0 = 2_000 * SECOND;

    // 1. 12-child benign cargo/pytest build storm emitting Execution/Recon -> 0.00% FP!
    let mut build_eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    for i in 0..12u32 {
        let v = build_eng.ingest(&MeshObservation {
            ts_ns: t0 + u64::from(i) * 50 * MS,
            plane: if i % 2 == 0 { Plane::Kernel } else { Plane::Static },
            tactic: if i % 3 == 0 { Tactic::Recon } else { Tactic::Execution },
            e_value: 2.8,
            pid: 5000 + i,
            start_ns: 500 + u64::from(i),
            lineage_id: 50_000 + u64::from(i),
            cause_key: 60_000 + u64::from(i),
            session_key: 0xB01D,
            ..Default::default()
        });
        assert!(v.response_level < 3, "build child {i} falsely escalated to R{}", v.response_level);
    }

    // 2. Single noisy child capped at MAX_CLUSTER_CONTRIB_PER_PID (2.0 log-e) -> cannot trigger swarm!
    let mut single_eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    for (i, (pl, tac)) in [
        (Plane::Kernel, Tactic::Credential),
        (Plane::Memory, Tactic::DefenseEvasion),
        (Plane::Network, Tactic::ExfilC2),
    ]
    .into_iter()
    .enumerate()
    {
        let mut cl = SessionCluster::new(0xC001, t0);
        let _ = cl.record(pl, tac, 8.0, 7777, 77, 777, 1 + i as u64, t0);
        let s = cl.evaluate(t0);
        assert!(s.cluster_log_e <= MAX_CLUSTER_CONTRIB_PER_PID + 1e-9);
        assert!(cl.should_escalate(t0, R3_LOG_THRESH).is_none());
    }
    let _ = single_eng.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Kernel,
        tactic: Tactic::Credential,
        e_value: 4.5,
        pid: 7777,
        start_ns: 77,
        lineage_id: 777,
        cause_key: 99,
        session_key: 0xC001,
        ..Default::default()
    });

    // 3. Multi-PID AI-APT swarm (3 distinct child PIDs, >= 2 planes, >= 2 salient tactics) -> R3!
    let mut swarm = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let _ = swarm.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Kernel,
        tactic: Tactic::Credential,
        e_value: 4.0,
        pid: 8001,
        start_ns: 81,
        lineage_id: 80_001,
        cause_key: 800_001,
        session_key: 0xA1A9_0001,
        ..Default::default()
    });
    let _ = swarm.ingest(&MeshObservation {
        ts_ns: t0 + SECOND,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 4.0,
        pid: 8002,
        start_ns: 82,
        lineage_id: 80_002,
        cause_key: 800_002,
        session_key: 0xA1A9_0001,
        ..Default::default()
    });
    let s3 = swarm.ingest(&MeshObservation {
        ts_ns: t0 + 2 * SECOND,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 4.0,
        pid: 8003,
        start_ns: 83,
        lineage_id: 80_003,
        cause_key: 800_003,
        session_key: 0xA1A9_0001,
        ..Default::default()
    });
    assert_eq!(s3.response_level, 3);
    assert_eq!(s3.rule_id, "mesh.r3_cluster_swarm");

    // 4. E_sys child NEVER escalated above R2 even in an active swarm cluster.
    let esys_v = swarm.ingest(&MeshObservation {
        ts_ns: t0 + 3 * SECOND,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 4.0,
        pid: 1,
        start_ns: 1,
        lineage_id: 1,
        benign_role: BenignRole::Esys,
        cause_key: 800_004,
        session_key: 0xA1A9_0001,
        ..Default::default()
    });
    assert!(esys_v.response_level <= 2);

    // 5. Global cause_key dedup prevents 3 children observing the same cause from inflating swarm score.
    let mut cl_dup = SessionCluster::new(0xD009, t0);
    let _ = cl_dup.record(Plane::Kernel, Tactic::Credential, 4.5, 9001, 91, 9001, 777_777, t0);
    let _ = cl_dup.record(Plane::Network, Tactic::ExfilC2, 4.5, 9002, 92, 9002, 777_777, t0 + MS);
    let s_dup = cl_dup.evaluate(t0 + MS);
    assert_eq!(s_dup.distinct_pids, 1);
    assert!(cl_dup.should_escalate(t0 + MS, R3_LOG_THRESH).is_none());
}

#[test]
fn v2_convex_mixture_precedence_and_anchor_calibrator() {
    let w_sum = W_NULL + W_AVG + 6.0 * W_PAIR + W_PROD;
    assert!((w_sum - 1.0).abs() < 1e-12);

    let t0 = 3_000 * SECOND;
    // Forward kill-chain (Execution -> Credential) grows strictly more than reverse (Credential -> Execution).
    let mut fwd = EntityState::new(1, t0);
    fwd.merge_plane_evidence(Plane::Kernel, 3.0, t0, 1, Tactic::Execution);
    fwd.merge_plane_evidence(Plane::Kernel, 3.5, t0 + SECOND, 2, Tactic::Credential);
    let (e_fwd, _) = fwd.plane_effective_e(Plane::Kernel, t0 + 2 * SECOND);

    let mut rev = EntityState::new(2, t0);
    rev.merge_plane_evidence(Plane::Kernel, 3.0, t0, 1, Tactic::Credential);
    rev.merge_plane_evidence(Plane::Kernel, 3.5, t0 + SECOND, 2, Tactic::Execution);
    let (e_rev, _) = rev.plane_effective_e(Plane::Kernel, t0 + 2 * SECOND);
    assert!(e_fwd > e_rev, "forward betting {e_fwd} must exceed reverse {e_rev}");

    // Anchor-bounded calibrator clamped strictly to [0.85, 1.15] and frozen during learning_frozen.
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    for i in 0..100u64 {
        eng.record_benign_feedback(3, t0 + i * SECOND);
        eng.record_confirmed_tp(4, t0 + i * SECOND);
    }
    assert!((eng.rule_multiplier(3) - CALIBRATOR_MIN_MULT).abs() < 1e-12);
    assert!((eng.rule_multiplier(4) - CALIBRATOR_MAX_MULT).abs() < 1e-12);

    eng.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Kernel,
        tactic: Tactic::DefenseEvasion,
        telemetry_loss: true,
        ..Default::default()
    });
    assert!(eng.learning_frozen());
    let before = eng.rule_multiplier(7);
    eng.record_benign_feedback(7, t0 + SECOND);
    eng.record_confirmed_tp(7, t0 + SECOND);
    assert!((eng.rule_multiplier(7) - before).abs() < 1e-12);
}

#[test]
fn v2_evsi_gap12_closed_and_lambda_monotonicity() {
    let ac = PowerTelemetry::for_power(MeshPower::AcPower);
    let bat_hi = PowerTelemetry { soc_frac: 0.90, ..PowerTelemetry::for_power(MeshPower::Battery) };
    let bat_lo = PowerTelemetry { soc_frac: 0.20, ..PowerTelemetry::for_power(MeshPower::Battery) };
    let bat_hot = PowerTelemetry { cpu_temp_c: 88.0, nvme_temp_c: 72.0, ..bat_hi };
    let bat_piggy = PowerTelemetry { c0_piggyback: true, ..bat_hi };

    assert!(lambda_eff(ac, false) < lambda_eff(bat_hi, false));
    assert!(lambda_eff(bat_hi, false) < lambda_eff(bat_lo, false));
    assert!(lambda_eff(bat_hi, false) < lambda_eff(bat_hot, false));
    assert!((lambda_eff(bat_piggy, false) / lambda_eff(bat_hi, false) - 0.20).abs() < 1e-9);

    // Gap 12 closure: grey-zone file on Adaptive Battery FIRES DeepProbe!
    let bat_default = PowerTelemetry::for_power(MeshPower::Battery);
    let v_grey = compute_evsi(
        CueKind::DeepProbe,
        1.10,
        0,
        3.0,
        0.75,
        0.80,
        0.0,
        Tactic::Execution,
        Plane::Static,
        bat_default,
        false,
    );
    assert!(v_grey > 0.0, "Gap 12 grey-zone Battery DeepProbe must fire (voi={v_grey})");

    // Low-u benign file on AC SKIPPED!
    let v_benign_ac = compute_evsi(
        CueKind::DeepProbe,
        0.18,
        0,
        1.2,
        0.05,
        0.05,
        0.0,
        Tactic::Execution,
        Plane::Static,
        ac,
        false,
    );
    assert!(v_benign_ac <= 0.0, "low-u benign AC DeepProbe must skip (voi={v_benign_ac})");

    // Already-decided R3+ entity redundant cue SKIPPED on Battery!
    let v_redundant = compute_evsi(
        CueKind::MemInspect,
        4.2,
        Plane::Memory.bit() | Plane::Network.bit(),
        4.5,
        0.2,
        0.5,
        0.0,
        Tactic::Execution,
        Plane::Kernel,
        bat_default,
        false,
    );
    assert!(v_redundant <= 0.0, "redundant cue on decided R3+ entity must skip (voi={v_redundant})");
}

#[test]
fn v2_confused_deputy_spawn_taint_xdp_and_deep_feedback() {
    let t0 = 4_000 * SECOND;
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);

    // 1. Confused-deputy Ide with out_of_envelope immediately revokes discount and forces >= R2 + cues.
    eng.register_exec_role(9001, 90, "/usr/bin/code");
    let v_ide = eng.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Kernel,
        tactic: Tactic::Credential,
        e_value: 3.2,
        pid: 9001,
        start_ns: 90,
        lineage_id: 90_001,
        out_of_envelope: true,
        cause_key: 900_001,
        ..Default::default()
    });
    assert!(v_ide.response_level >= 2);
    assert!(v_ide.cues.iter().any(|c| matches!(c.kind, CueKind::WallEgressScrutiny)));

    // 2. Taint-conditioned Spawn hop attenuation (0.90 tainted vs 0.78 clean).
    let mut e_taint = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e_taint.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Static,
        tactic: Tactic::Execution,
        e_value: 6.0,
        pid: 1001,
        start_ns: 10,
        lineage_id: 10_001,
        cause_key: 10_001,
        ..Default::default()
    });
    let _ = e_taint.ingest(&MeshObservation {
        ts_ns: t0 + SECOND,
        plane: Plane::Kernel,
        tactic: Tactic::Execution,
        e_value: 2.0,
        pid: 1002,
        start_ns: 11,
        lineage_id: 10_002,
        edge_kind: EdgeKind::Spawn,
        target_lineage: 10_001,
        taint_flags: TAINT_MEMFD,
        cause_key: 10_002,
        ..Default::default()
    });
    let child_t = e_taint.latch.get(&10_002).or_else(|| e_taint.cold.get(&10_002));
    let parent_e = 1.0 + (6.0 - 1.0) * (-1.0_f64 / efuse::TAU_SLOW_SECS).exp();
    let expected_tainted = 1.0 + (parent_e - 1.0) * HOP_ATTENUATION_TAINTED;
    assert!(child_t.is_some_and(|e| (e.plane_effective_e(Plane::Static, t0 + SECOND).0 - expected_tainted).abs() < 1e-9));

    // 3. XDP InboundSrv bridge + DeepProbe closed-loop feedback + card context wrapper.
    let _ = eng.ingest_xdp_verdict(0xF00D_1234, t0 + 10 * SECOND, 4.8, 700_001);
    let dp_v = eng.ingest_deep_probe_feedback(9002, 91, 90_002, 4242, t0 + 11 * SECOND, 4.4, 0.2, 0);
    assert!(dp_v.log_e_total > 0.0);
    let card = crate::Card {
        pid: 9003,
        start: 92,
        ts: t0 + 12 * SECOND,
        lineage: 90_003,
        rule: "sensor.credential_egress",
        score: 5.0,
        ..crate::Card::default()
    };
    let cv = eng.ingest_fusion_card_with_context(&card, None, 777, 0, 0x7777, TAINT_IO_URING, false);
    assert!(cv.response_level >= 1);
}

#[test]
fn v2_round1_blue_hardening_rc01_through_rc14() {
    let t0 = 6_000 * SECOND;

    // RC-01: out_of_envelope=true at e=1.0 MUST NOT hit Tier-0 fast-path skip.
    let mut e01 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let v01 = e01.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Kernel,
        tactic: Tactic::Execution,
        e_value: 1.0,
        pid: 6001,
        start_ns: 6001,
        lineage_id: 6001,
        benign_role: BenignRole::Ide,
        out_of_envelope: true,
        cause_key: 600101,
        ..Default::default()
    });
    assert!(!v01.skipped_fastpath);
    assert_eq!(v01.response_level, 2);
    assert!(v01.cues.iter().any(|c| matches!(c.kind, CueKind::WallEgressScrutiny)));

    // RC-02: E_sys and pid=1 NEVER project into SessionCluster to launder sibling alerts.
    let mut e02 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e02.register_exec_role(1050, 1050, "/usr/bin/gnome-shell");
    let _ = e02.ingest(&MeshObservation {
        ts_ns: t0, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 5.0,
        pid: 1050, start_ns: 1050, lineage_id: 1050, cause_key: 600201, session_key: 0xE002,
        ..Default::default()
    });
    let v02_esys = e02.ingest(&MeshObservation {
        ts_ns: t0 + SECOND, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 5.0,
        pid: 6002, start_ns: 6002, lineage_id: 6002, cause_key: 600202, session_key: 0xE002,
        ..Default::default()
    });
    assert!(v02_esys.response_level < 3);

    let mut e02b = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let _ = e02b.ingest(&MeshObservation {
        ts_ns: t0, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 5.0,
        pid: 1, start_ns: 1, lineage_id: 1, cause_key: 600211, session_key: 0xE003,
        ..Default::default()
    });
    let v02_pid1 = e02b.ingest(&MeshObservation {
        ts_ns: t0 + SECOND, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 5.0,
        pid: 6003, start_ns: 6003, lineage_id: 6003, cause_key: 600212, session_key: 0xE003,
        ..Default::default()
    });
    assert!(v02_pid1.response_level < 3);

    // RC-03: Escalated cluster survives 70 weak dummy 2-PID/2-plane/2-tactic sessions.
    let mut e03 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let _ = e03.ingest(&MeshObservation {
        ts_ns: t0, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 4.5,
        pid: 6031, start_ns: 6031, lineage_id: 6031, cause_key: 603101, session_key: 0xA102,
        ..Default::default()
    });
    let _ = e03.ingest(&MeshObservation {
        ts_ns: t0 + SECOND, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 4.5,
        pid: 6032, start_ns: 6032, lineage_id: 6032, cause_key: 603201, session_key: 0xA102,
        ..Default::default()
    });
    for d in 0..70u64 {
        let sk = 0xF000 + d;
        let _ = e03.ingest(&MeshObservation {
            ts_ns: t0 + 2 * SECOND + d * 100 * MS, plane: Plane::Kernel, tactic: Tactic::Credential,
            e_value: 2.5, pid: 12000 + (d as u32) * 2, start_ns: 12000 + d * 2,
            lineage_id: 12000 + d * 2, cause_key: 820000 + d * 2, session_key: sk,
            ..Default::default()
        });
        let _ = e03.ingest(&MeshObservation {
            ts_ns: t0 + 2 * SECOND + d * 100 * MS + 50 * MS, plane: Plane::Static, tactic: Tactic::Persistence,
            e_value: 2.5, pid: 12001 + (d as u32) * 2, start_ns: 12001 + d * 2,
            lineage_id: 12001 + d * 2, cause_key: 820001 + d * 2, session_key: sk,
            ..Default::default()
        });
    }
    let v03 = e03.ingest(&MeshObservation {
        ts_ns: t0 + 20 * SECOND, plane: Plane::Static, tactic: Tactic::Persistence, e_value: 3.0,
        pid: 6033, start_ns: 6033, lineage_id: 6033, cause_key: 603301, session_key: 0xA102,
        ..Default::default()
    });
    assert_eq!(v03.response_level, 3);
    assert_eq!(v03.rule_id, "mesh.r3_cluster_swarm");

    // RC-04: 2-PID (4.0, 4.0) convex mixture stays below R3 (2.544 < 2.65).
    let mut e04 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let _ = e04.ingest(&MeshObservation {
        ts_ns: t0, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 4.0,
        pid: 6041, start_ns: 6041, lineage_id: 6041, cause_key: 604101, session_key: 0xA217,
        ..Default::default()
    });
    let v04 = e04.ingest(&MeshObservation {
        ts_ns: t0 + 2 * SECOND, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 4.0,
        pid: 6042, start_ns: 6042, lineage_id: 6042, cause_key: 604201, session_key: 0xA217,
        ..Default::default()
    });
    assert_eq!(v04.response_level, 1);

    // RC-05: Shadow mode NEVER emits confused-deputy WallEgressScrutiny cue.
    let mut e05 = MeshEngine::new(MeshMode::Shadow, MeshPower::Battery);
    let v05 = e05.ingest(&MeshObservation {
        ts_ns: t0, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 3.2,
        pid: 6051, start_ns: 6051, lineage_id: 6051, benign_role: BenignRole::Ide,
        out_of_envelope: true, cause_key: 605101,
        ..Default::default()
    });
    assert!(v05.response_level <= 2);
    assert!(!v05.cues.iter().any(|c| matches!(c.kind, CueKind::WallEgressScrutiny)));

    // RC-07: Within-plane betting groups by tactic, monotonic max(step, ev), no A->B->A double-bet.
    let mut ent11 = EntityState::new(11, t0);
    ent11.merge_plane_evidence(Plane::Kernel, 2.0, t0, 1, Tactic::Recon);
    ent11.merge_plane_evidence(Plane::Kernel, 5.0, t0 + 10 * SECOND, 2, Tactic::Impact);
    ent11.merge_plane_evidence(Plane::Kernel, 2.0, t0 + 20 * SECOND, 3, Tactic::Credential);
    let (e11, _) = ent11.plane_effective_e(Plane::Kernel, t0 + 20 * SECOND);
    let exp11 = (1.0 + 4.0 * (-10.0_f64 / efuse::TAU_SLOW_SECS).exp()) * (1.0 + BETA_REV * 1.0);
    assert!((e11 - exp11).abs() < 1e-9, "expected {exp11}, got {e11}");

    let mut ent12 = EntityState::new(12, t0);
    ent12.merge_plane_evidence(Plane::Kernel, 3.0, t0, 1, Tactic::Credential);
    ent12.merge_plane_evidence(Plane::Kernel, 3.0, t0 + 10 * SECOND, 2, Tactic::ExfilC2);
    ent12.merge_plane_evidence(Plane::Kernel, 3.0, t0 + 20 * SECOND, 3, Tactic::Credential);
    let (e12, _) = ent12.plane_effective_e(Plane::Kernel, t0 + 20 * SECOND);
    let c_dec = 1.0 + 2.0 * (-20.0_f64 / efuse::TAU_SLOW_SECS).exp();
    let x_dec = 1.0 + 2.0 * (-10.0_f64 / efuse::TAU_SLOW_SECS).exp();
    let exp12 = c_dec * (1.0 + BETA_FWD * (x_dec - 1.0));
    assert!((e12 - exp12).abs() < 1e-3, "expected ~{exp12} (no A->B->A double-bet), got {e12}");

    // RC-09: Non-pid=1 esys_protected survives checkpoint export/import.
    let key = b"hearthmesh-v2-rc09-test-key-32bb";
    let mut src = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    src.register_exec_role(1050, 1050, "/usr/bin/gnome-shell");
    let _ = src.ingest(&MeshObservation {
        ts_ns: t0, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 4.5,
        pid: 1050, start_ns: 1050, lineage_id: 1050, cause_key: 60901,
        ..Default::default()
    });
    let blob = src.export_checkpoint(key, 0, t0 + 2 * SECOND).expect("export ok");
    let mut dst = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    dst.import_checkpoint(&blob, key, t0 + 5 * SECOND).expect("import ok");
    let post = dst.ingest(&MeshObservation {
        ts_ns: t0 + 6 * SECOND, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 5.5,
        pid: 1050, start_ns: 1050, lineage_id: 1050, cause_key: 60902,
        ..Default::default()
    });
    assert!(post.response_level <= 2);
    assert_eq!(post.rule_id, "mesh.esys_advisory_only");

    // RC-11: Out-of-range sensor wraparound temperatures fall back to safe defaults.
    let normal = lambda_eff(PowerTelemetry::for_power(MeshPower::Battery), false);
    let bogus = lambda_eff(
        PowerTelemetry { cpu_temp_c: 65261.85, nvme_temp_c: 250.0, ..PowerTelemetry::for_power(MeshPower::Battery) },
        false,
    );
    assert!((bogus - normal).abs() < 1e-12);

    // RC-12: NaN log_e returns -1.0 sentinel and MI factors match contract.
    let v_nan = compute_evsi(
        CueKind::DeepProbe, f64::NAN, 0, 2.0, 0.5, 0.5, 0.0,
        Tactic::Execution, Plane::Static, PowerTelemetry::for_power(MeshPower::Battery), false,
    );
    assert!((v_nan - (-1.0)).abs() < 1e-12);
    assert!((voi::cue_mi_factor(CueKind::ImmunePreShadow, Tactic::DefenseEvasion, Plane::Kernel) - 1.45).abs() < 1e-12);
    assert!((voi::cue_mi_factor(CueKind::MemInspect, Tactic::Execution, Plane::Immune) - 1.10).abs() < 1e-12);

    // RC-14: TAINT_IO_URING at ultra-low e < 1.5 without out_of_envelope does not force R2.
    let mut e14 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let v14 = e14.ingest(&MeshObservation {
        ts_ns: t0, plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 1.3,
        pid: 6141, start_ns: 6141, lineage_id: 6141, benign_role: BenignRole::Container,
        taint_flags: TAINT_IO_URING, cause_key: 614101,
        ..Default::default()
    });
    assert!(v14.response_level < 2);
}

#[test]
fn v2_round2_blue_hardening_rc2_01_through_rc2_07() {
    let t0 = 7_000 * SECOND;
    let key = b"0123456789abcdef";

    // RC2-01 & RC2-02 & RC2-06: Craft signed binary checkpoints and verify fail-closed rejection.
    let build_ckpt = |saved_bt: u64, cl_count: u16, pid: u32, log_e: f64| -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0u16.to_le_bytes()); // entities
        payload.extend_from_slice(&0u16.to_le_bytes()); // inodes
        payload.extend_from_slice(&cl_count.to_le_bytes());
        for i in 0..cl_count {
            let sk = 0xAA00u64 + u64::from(i);
            payload.extend_from_slice(&sk.to_le_bytes());
            payload.extend_from_slice(&t0.to_le_bytes());
            payload.push(1); // latched
            payload.push(1); // 1 contrib
            payload.extend_from_slice(&(900_000u64 + u64::from(i)).to_le_bytes());
            payload.extend_from_slice(&pid.to_le_bytes());
            payload.push(Plane::Kernel as u8);
            payload.push(Tactic::Credential as u8);
            payload.extend_from_slice(&log_e.to_le_bytes());
            payload.extend_from_slice(&t0.to_le_bytes());
        }
        let mut buf = Vec::new();
        buf.extend_from_slice(&CHECKPOINT_MAGIC);
        buf.extend_from_slice(&CHECKPOINT_VERSION.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&saved_bt.to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&payload);
        let mac = checkpoint::hmac_sha256(key, &buf);
        buf.extend_from_slice(&mac);
        buf
    };
    let mut e_chk = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    assert!(e_chk.import_checkpoint(&build_ckpt(t0, 1, 1, 1.9), key, t0 + 5 * SECOND).is_err());
    assert!(e_chk.import_checkpoint(&build_ckpt(t0, 1, 7001, 100.0), key, t0 + 5 * SECOND).is_err());
    assert!(e_chk
        .import_checkpoint(&build_ckpt(t0 + 10_000 * SECOND, 1, 7001, 1.5), key, t0 + 5 * SECOND)
        .is_err());
    assert!(e_chk.import_checkpoint(&build_ckpt(t0, 129, 7001, 1.5), key, t0 + 5 * SECOND).is_err());

    // RC2-03: Double checkpoint round-trip preserves CauseSlot.primary_tactic & exact log_e/tactics!
    let mut src = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let _ = src.ingest(&MeshObservation {
        ts_ns: t0, plane: Plane::Kernel, tactic: Tactic::InitialAccess, e_value: 2.0,
        pid: 7002, start_ns: 7002, lineage_id: 7002, cause_key: 700201, ..Default::default()
    });
    let _ = src.ingest(&MeshObservation {
        ts_ns: t0 + 10 * SECOND, plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 2.5,
        pid: 7002, start_ns: 7002, lineage_id: 7002, cause_key: 700202, ..Default::default()
    });
    let b1 = src.export_checkpoint(key, 0, t0 + 15 * SECOND).expect("export1");
    let mut mid = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    mid.import_checkpoint(&b1, key, t0 + 20 * SECOND).expect("import1");
    let b2 = mid.export_checkpoint(key, 0, t0 + 25 * SECOND).expect("export2");
    let mut dst = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    dst.import_checkpoint(&b2, key, t0 + 30 * SECOND).expect("import2");
    let post = dst.ingest(&MeshObservation {
        ts_ns: t0 + 31 * SECOND, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 2.5,
        pid: 7002, start_ns: 7002, lineage_id: 7002, cause_key: 700203, ..Default::default()
    });
    assert_eq!(post.response_level, 1);
    assert_eq!(post.tactic_count, 2);
    assert!(post.log_e_total >= 1.32 && post.log_e_total <= 1.34);

    // RC2-04: e_eff < 1.75 drops primary_tactic (no boost on DefenseEvasion at e=1.5).
    let mut e04 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let _ = e04.ingest(&MeshObservation {
        ts_ns: t0, plane: Plane::Kernel, tactic: Tactic::Recon, e_value: 1.0,
        pid: 7004, start_ns: 7004, lineage_id: 7004, cause_key: 700401, ..Default::default()
    });
    let _ = e04.ingest(&MeshObservation {
        ts_ns: t0 + 10 * SECOND, plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 4.0,
        pid: 7004, start_ns: 7004, lineage_id: 7004, cause_key: 700402, ..Default::default()
    });
    let v04 = e04.ingest(&MeshObservation {
        ts_ns: t0 + 20 * SECOND, plane: Plane::Kernel, tactic: Tactic::DefenseEvasion, e_value: 1.5,
        pid: 7004, start_ns: 7004, lineage_id: 7004, cause_key: 700403, ..Default::default()
    });
    assert!((v04.log_e_total - 1.2795).abs() < 1e-3, "expected ~1.2795, got {}", v04.log_e_total);
}

#[test]
fn c1_1_ville_convex_mixture_and_out_of_envelope_parity() {
    // 1. Sub-unit / zero (-inf) / NaN / +inf handling matches Python convex_mixture_log_e.
    let all_zero = efuse::convex_mixture_log_e_from_log_p(&[f64::NEG_INFINITY; efuse::PLANE_COUNT]);
    assert!((all_zero - W_NULL.ln()).abs() < 1e-12);

    let half_lp = [0.5_f64.ln(); efuse::PLANE_COUNT];
    let half_mix = efuse::convex_mixture_log_e_from_log_p(&half_lp);
    let expected_half = (0.02 + 0.04 * 0.5 + 0.24 * 0.25 + 0.70 * 0.5_f64.powi(8)).ln();
    assert!((half_mix - expected_half).abs() < 1e-12);
    assert!(half_mix < 0.0);

    let mut corrupt = [0.0_f64; efuse::PLANE_COUNT];
    corrupt[0] = f64::NAN;
    corrupt[1] = f64::INFINITY;
    assert!((efuse::convex_mixture_log_e_from_log_p(&corrupt) - 0.0).abs() < 1e-12);

    // 2. out_of_envelope=true with BenignRole::None triggers confused_deputy >= R2 + cues.
    let t0 = 9_000 * SECOND;
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let v_none = eng.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Static,
        tactic: Tactic::Persistence,
        e_value: 3.8,
        pid: 8101,
        start_ns: 10,
        lineage_id: 8101,
        benign_role: BenignRole::None,
        out_of_envelope: true,
        cause_key: 810101,
        ..Default::default()
    });
    assert!(v_none.response_level >= 2);
    assert!(v_none.cues.iter().any(|c| matches!(c.kind, CueKind::WallEgressScrutiny)));

    // 3. E_sys remains immune to out_of_envelope escalation.
    let v_esys = eng.ingest(&MeshObservation {
        ts_ns: t0 + SECOND,
        plane: Plane::Kernel,
        tactic: Tactic::Execution,
        e_value: 1.0,
        pid: 1,
        start_ns: 1,
        lineage_id: 1,
        benign_role: BenignRole::Esys,
        out_of_envelope: true,
        cause_key: 810102,
        ..Default::default()
    });
    assert_eq!(v_esys.response_level, 0);
    assert!(v_esys.cues.is_empty());
}

#[test]
fn wave3_parity_1a_to_1h_and_defenses_d1_to_d4() {
    let (t0, mk) = (10_000 * SECOND, |cause_key, ts_ns, log_e, pid, pl: Plane, tac: Tactic| ClusterContrib { cause_key, ts_ns, log_e, pid, plane: pl as u8, tactic: tac as u8, reserved: 0 });
    // 1A/1B: 0.0301 residual dropped & deterministic slot-expiry ordering.
    let mut cl_res = SessionCluster::new(0x3101, t0);
    for (i, (pl, tac, le)) in [(Plane::Kernel, Tactic::Credential, 0.70), (Plane::Network, Tactic::ExfilC2, 0.65), (Plane::Static, Tactic::Persistence, 0.6199), (Plane::Memory, Tactic::DefenseEvasion, 0.50)].into_iter().enumerate() {
        cl_res.contribs[i] = mk(9100 + i as u64, t0 + i as u64 * SECOND, le, 5001, pl, tac);
    }
    let s_res = cl_res.evaluate(t0 + 4 * SECOND);
    assert_eq!((s_res.plane_count, s_res.tactic_count), (3, 3), "0.0301 residual dropped");
    let (mut cl_a, mut cl_b) = (SessionCluster::new(0x3102, t0), SessionCluster::new(0x3102, t0));
    let items = [mk(11, t0 + SECOND, 1.1, 5002, Plane::Kernel, Tactic::Credential), mk(12, t0 + 2 * SECOND, 1.3, 5002, Plane::Network, Tactic::ExfilC2), mk(13, t0 + 3 * SECOND, 1.2, 5003, Plane::Static, Tactic::Persistence)];
    (cl_a.contribs[0], cl_a.contribs[2], cl_a.contribs[5]) = (items[0], items[1], items[2]);
    (cl_b.contribs[15], cl_b.contribs[7], cl_b.contribs[1]) = (items[2], items[0], items[1]);
    let (sa, sb) = (cl_a.evaluate(t0 + 4 * SECOND), cl_b.evaluate(t0 + 4 * SECOND));
    assert_eq!((sa.planes_mask, sa.tactics_mask, sa.distinct_pids), (sb.planes_mask, sb.tactics_mask, sb.distinct_pids));
    assert!((sa.cluster_log_e - sb.cluster_log_e).abs() < 1e-12);
    // 1A/1C: cause_key cross-PID guard, RT2_06 dedup, ts==0 & <=0.05 floor.
    let mut cl_cap = SessionCluster::new(0x3103, t0);
    assert!(cl_cap.record(Plane::Kernel, Tactic::Credential, 1.0_f64.exp(), 5010, 10, 10, 777, t0));
    assert!(cl_cap.record(Plane::Network, Tactic::ExfilC2, 1.8_f64.exp(), 5011, 11, 11, 778, t0 + SECOND));
    assert!(!cl_cap.record(Plane::Kernel, Tactic::Credential, 1.8_f64.exp(), 5011, 11, 11, 777, t0 + 2 * SECOND));
    assert!(!cl_cap.record(Plane::Kernel, Tactic::Credential, 1.0_f64.exp(), 5010, 10, 10, 777, t0 + 50 * SECOND));
    assert_eq!((cl_cap.contribs[0].pid, cl_cap.last_seen_ns), (5010, t0 + SECOND));
    assert_eq!((ClusterContrib { pid: 5, ts_ns: 0, log_e: 1.5, ..Default::default() }).effective_log_e(t0), 0.0);
    assert_eq!((ClusterContrib { pid: 5, ts_ns: t0, log_e: 0.04, ..Default::default() }).effective_log_e(t0), 0.0);
    // 1E: Empty-tactic spacer preserves BETA_FWD.
    let mut ent_sp = EntityState::new(3105, t0);
    ent_sp.merge_plane_with_tmask_and_primary(Plane::Kernel, 4.0, t0, 1, Tactic::Credential.bit(), Tactic::Credential as u8);
    ent_sp.merge_plane_with_tmask_and_primary(Plane::Kernel, 1.5, t0 + SECOND, 2, 0, 0xFF);
    ent_sp.merge_plane_with_tmask_and_primary(Plane::Kernel, 4.0, t0 + 2 * SECOND, 3, Tactic::ExfilC2.bit(), Tactic::ExfilC2 as u8);
    assert!(ent_sp.plane_effective_e(Plane::Kernel, t0 + 2 * SECOND).0 > 7.5);
    // 1F: AcPower -> Battery clamps soc_frac = 0.80.
    let mut gov = VoiGovernor::new(MeshPower::AcPower);
    assert!((gov.power_telemetry().soc_frac - 1.0).abs() < 1e-12);
    gov.set_power(MeshPower::Battery);
    assert!((gov.power_telemetry().soc_frac - 0.80).abs() < 1e-12);
    // 1G: Deception 72h slow decay & unregister_exec_role fallback after pid_index eviction.
    let (mut ent_d, t_24h) = (EntityState::new(3106, t0), t0 + 86_400 * SECOND);
    ent_d.merge_plane_evidence(Plane::Deception, 10.0, t0, 0, Tactic::Credential);
    ent_d.merge_plane_evidence(Plane::Deception, 1.1, t_24h, 0, Tactic::Credential);
    assert!((ent_d.plane_effective_e(Plane::Deception, t_24h).0 - (1.0 + 9.0 * (-86_400.0_f64 / efuse::TAU_DECEPTION_SLOW_SECS).exp())).abs() < 1e-9);
    let mut e_unreg = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e_unreg.register_exec_role(3111, 311, "/usr/bin/gnome-shell");
    let _ = e_unreg.ingest(&MeshObservation { ts_ns: t0, plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 1.5, pid: 3111, start_ns: 311, lineage_id: 31_111, cause_key: 31_111, ..Default::default() });
    e_unreg.pid_index_cold.clear(); e_unreg.pid_index_latch.clear(); e_unreg.unregister_exec_role(3111, 311);
    assert!(e_unreg.cold.get(&31_111).is_some_and(|e| !e.esys_protected));
    // 1H: Trailing calibrator checkpoint round-trip + stray 0x00 rejection (no .expect).
    let (key, mut src_c, mut dst_c) = (b"wave3-cal-ckpt-key-32-bytes-0001", MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery), MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery));
    src_c.record_confirmed_tp(3, t0); src_c.record_benign_feedback(7, t0);
    let Ok(blob_c) = src_c.export_checkpoint(key, 0, t0 + SECOND) else { panic!("cal export") };
    assert!(dst_c.import_checkpoint(&blob_c, key, t0 + 2 * SECOND).is_ok());
    assert!((dst_c.rule_multiplier(3) - src_c.rule_multiplier(3)).abs() < 1e-12 && (dst_c.rule_multiplier(7) - src_c.rule_multiplier(7)).abs() < 1e-12);
    let mut env = Vec::from(CHECKPOINT_MAGIC);
    env.extend_from_slice(&CHECKPOINT_VERSION.to_le_bytes()); env.extend_from_slice(&0u64.to_le_bytes());
    env.extend_from_slice(&t0.to_le_bytes()); env.extend_from_slice(&7u32.to_le_bytes()); env.extend_from_slice(&[0u8; 7]);
    let mac = checkpoint::hmac_sha256(key, &env); env.extend_from_slice(&mac);
    assert!(dst_c.import_checkpoint(&env, key, t0 + SECOND).is_err());
    // D1: 3-PID Sybil fork-split -> R3.
    let mut sybil = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    for (i, (pl, tac)) in [(Plane::Kernel, Tactic::Credential), (Plane::Kernel, Tactic::Persistence), (Plane::Network, Tactic::ExfilC2)].into_iter().enumerate() {
        let v = sybil.ingest(&MeshObservation { ts_ns: t0 + i as u64 * SECOND, plane: pl, tactic: tac, e_value: 4.0, pid: 4101 + i as u32, start_ns: 1 + i as u64, lineage_id: 41_001 + i as u64, session_key: 0x57B1, cause_key: 41_001 + i as u64, ..Default::default() });
        if i == 2 { assert_eq!(v.response_level, 3); assert!(v.log_e_total >= 2.65); }
    }
    // D2: 2-child hijacked Build split -> R3 (Strict & Adaptive w/ ai_cadence).
    let c_cred = crate::Card { pid: 4201, start: 1, ts: t0, lineage: 42_001, rule: "sensor.credential_egress", ..Default::default() };
    let c_fw = crate::Card { pid: 4202, start: 2, ts: t0 + SECOND, lineage: 42_002, rule: "fw.uncategorized", ..Default::default() };
    let (mut d2_s, mut d2_a) = (MeshEngine::new(MeshMode::Strict, MeshPower::Battery), MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery));
    let _ = d2_s.ingest_fusion_card_with_context(&c_cred, Some("/usr/bin/cargo"), 0, 0, 0xD201, 0, true);
    assert_eq!(d2_s.ingest_fusion_card_with_context(&c_fw, Some("/usr/bin/cargo"), 0, 0, 0xD201, 0, false).response_level, 3);
    assert!(d2_s.latch.get(&42_002).is_some_and(|e| e.discount_revoked));
    let _ = d2_a.ingest_fusion_card_with_context(&crate::Card { factors: [("fusion.ai_cadence", 1.0), ("", 0.0), ("", 0.0)], ..c_cred }, Some("/usr/bin/cargo"), 0, 0, 0xD202, 0, true);
    assert_eq!(d2_a.ingest_fusion_card_with_context(&c_fw, Some("/usr/bin/cargo"), 0, 0, 0xD202, 0, false).response_level, 3);
    // D3: Graph::serial parent -> (ppid, pstart) Spawn bridge; D4: ai_cadence ignores Execution; 64-child make -j16 <= R1.
    let (mut sp, ppid, pstart) = (MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery), 4300u32, 999_123u64);
    let _ = sp.ingest(&MeshObservation { ts_ns: t0, plane: Plane::Static, tactic: Tactic::Execution, e_value: 5.5, pid: ppid, start_ns: pstart, lineage_id: 42, cause_key: 430001, ..Default::default() });
    let _ = sp.ingest(&MeshObservation { ts_ns: t0 + SECOND, plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 1.5, pid: 4301, start_ns: 999_456, lineage_id: 43, edge_kind: EdgeKind::Spawn, target_lineage: pstart ^ (u64::from(ppid) << 32), cause_key: 430101, ..Default::default() });
    assert!(sp.latch.get(&43).or_else(|| sp.cold.get(&43)).is_some_and(|c| c.plane_effective_e(Plane::Static, t0 + SECOND).0 > 4.0));
    let mut d4 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let v_exec = d4.ingest_fusion_card_with_context(&crate::Card { pid: 4401, start: 1, ts: t0, lineage: 44_001, rule: "fusion.sigma", factors: [("fusion.ai_cadence", 1.0), ("", 0.0), ("", 0.0)], ..Default::default() }, None, 0, 0, 0, 0, false);
    assert!((v_exec.log_e_total.exp() - 4.4).abs() < 0.8 && d4.latch.get(&44_001).is_some_and(|e| (e.plane_effective_e(Plane::Kernel, t0).0 - 4.4).abs() < 1e-9));
    let mut make_eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    for i in 0..64u32 {
        assert!(make_eng.ingest(&MeshObservation { ts_ns: t0 + u64::from(i) * 10 * MS, plane: if i % 2 == 0 { Plane::Kernel } else { Plane::Static }, tactic: if i % 3 == 0 { Tactic::Recon } else { Tactic::Execution }, e_value: 2.5, pid: 14000 + i, start_ns: 1400 + u64::from(i), lineage_id: 140_000 + u64::from(i), session_key: 0x1616, cause_key: 140_000 + u64::from(i), benign_role: BenignRole::Build, ..Default::default() }).response_level <= 1);
    }
}
