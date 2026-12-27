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

    // Fail-closed checks: bad key, bit-flip tamper, bad magic, bad version, truncation, oversize.
    let mut fresh = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    assert!(fresh.import_checkpoint(&blob, b"wrong-key", t0 + 20 * SECOND).is_err());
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
