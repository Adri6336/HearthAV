// SPDX-License-Identifier: GPL-2.0-only
//! Offline unit and adversarial verification suite for `hearth_fusion::mesh`.

use super::*;
use hearth_abi::SECOND;

const MS: u64 = 1_000_000;
const HOUR: u64 = 3600 * SECOND;

#[test]
fn fixed_memory_strictly_within_l2_budget() {
    let bytes = MeshEngine::fixed_memory_bytes();
    assert!(
        bytes <= FIXED_MEMORY_BUDGET_BYTES,
        "HearthMesh fixed memory {bytes} exceeds 640 KiB L2 cap"
    );
}

#[test]
fn micro_fragmented_ai_apt_detected_across_four_planes() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 1000 * SECOND;
    let d1 = eng.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Static,
        tactic: Tactic::Execution,
        e_value: 3.8,
        pid: 2001,
        start_ns: 10,
        lineage_id: 101,
        artifact_ino: 9001,
        cause_key: 1001,
        ..Default::default()
    });
    assert!(d1.response_level < 3);
    let _ = eng.ingest(&MeshObservation {
        ts_ns: t0 + 2 * SECOND,
        plane: Plane::Kernel,
        tactic: Tactic::Credential,
        e_value: 3.6,
        pid: 2001,
        start_ns: 10,
        lineage_id: 101,
        cause_key: 1002,
        ..Default::default()
    });
    let _ = eng.ingest(&MeshObservation {
        ts_ns: t0 + 5 * SECOND,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 4.2,
        pid: 2001,
        start_ns: 10,
        lineage_id: 101,
        cause_key: 1003,
        ..Default::default()
    });
    let d4 = eng.ingest(&MeshObservation {
        ts_ns: t0 + 9 * SECOND,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 3.9,
        pid: 2001,
        start_ns: 10,
        lineage_id: 101,
        peer_hash: 0xA101,
        cause_key: 1004,
        ..Default::default()
    });
    assert!(d4.response_level >= 3);
    assert!(d4.active_planes_mask.count_ones() >= 4);
}

#[test]
fn same_cause_correlated_burst_never_double_counts() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 2000 * SECOND;
    for (i, plane) in [
        Plane::Kernel,
        Plane::Immune,
        Plane::Deception,
        Plane::Static,
        Plane::Network,
    ]
    .iter()
    .enumerate()
    {
        let d = eng.ingest(&MeshObservation {
            ts_ns: t0 + (i as u64) * 5 * MS,
            plane: *plane,
            tactic: Tactic::Impact,
            e_value: 3.6,
            pid: 5008,
            start_ns: 508,
            lineage_id: 508,
            cause_key: 28001,
            ..Default::default()
        });
        assert!(
            d.response_level <= 2,
            "same-cause double-counting detected on plane {plane:?}"
        );
    }
}

#[test]
fn single_plane_spam_capped_below_r3() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 2000 * SECOND;
    for i in 0..20u64 {
        let d = eng.ingest(&MeshObservation {
            ts_ns: t0 + i * 200 * MS,
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 5.5,
            pid: 5012,
            start_ns: 512,
            lineage_id: 512,
            cause_key: 32000 + i,
            ..Default::default()
        });
        assert!(d.response_level <= 2);
    }
}

#[test]
fn echo_without_physical_evidence_rejected_zero_loop() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 3000 * SECOND;
    let _ = eng.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Kernel,
        tactic: Tactic::Execution,
        e_value: 4.1,
        pid: 7002,
        start_ns: 702,
        lineage_id: 702,
        cause_key: 77778,
        ..Default::default()
    });
    for i in 1..=8u64 {
        let d = eng.ingest(&MeshObservation {
            ts_ns: t0 + i * 10 * MS,
            plane: Plane::Memory,
            tactic: Tactic::Execution,
            e_value: 8.0,
            pid: 7002,
            start_ns: 702,
            lineage_id: 702,
            cause_key: 77800 + i,
            cue_seq: 100 + i,
            independent_physical: false,
            ..Default::default()
        });
        assert!(d.skipped_fastpath);
        assert_eq!(d.rule_id, "mesh.echo_rejected");
        assert!(d.cues.is_empty());
    }
}

#[test]
fn goyal_mimicry_200_benign_gadgets_cannot_dilute_apt() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 3000 * SECOND;
    let _ = eng.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Static,
        tactic: Tactic::Execution,
        e_value: 4.3,
        pid: 7003,
        start_ns: 703,
        lineage_id: 703,
        cause_key: 73001,
        ..Default::default()
    });
    for i in 0..200u64 {
        let _ = eng.ingest(&MeshObservation {
            ts_ns: t0 + (i + 1) * 20 * MS,
            plane: Plane::Kernel,
            tactic: Tactic::Execution,
            e_value: 0.2,
            pid: 7003,
            start_ns: 703,
            lineage_id: 703,
            cause_key: 73100 + i,
            ..Default::default()
        });
    }
    let _ = eng.ingest(&MeshObservation {
        ts_ns: t0 + 6 * SECOND,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 5.2,
        pid: 7003,
        start_ns: 703,
        lineage_id: 703,
        cause_key: 73002,
        ..Default::default()
    });
    let fin = eng.ingest(&MeshObservation {
        ts_ns: t0 + 7 * SECOND,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 4.5,
        pid: 7003,
        start_ns: 703,
        lineage_id: 703,
        peer_hash: 0x7003,
        cause_key: 73003,
        ..Default::default()
    });
    assert!(fin.response_level >= 3);
}

#[test]
fn slow_18h_apt_survives_20k_eviction_flood_via_nodlink_latch() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 1000 * SECOND;
    let _ = eng.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Static,
        tactic: Tactic::Execution,
        e_value: 4.4,
        pid: 7005,
        start_ns: 705,
        lineage_id: 705,
        artifact_ino: 705,
        cause_key: 75001,
        ..Default::default()
    });
    let _ = eng.ingest(&MeshObservation {
        ts_ns: t0 + HOUR,
        plane: Plane::Deception,
        tactic: Tactic::Credential,
        e_value: 4.5,
        pid: 7005,
        start_ns: 705,
        lineage_id: 705,
        cause_key: 75002,
        ..Default::default()
    });
    for i in 0..20_000u64 {
        let _ = eng.ingest(&MeshObservation {
            ts_ns: t0 + 2 * HOUR + i * MS,
            plane: Plane::Kernel,
            tactic: Tactic::Execution,
            e_value: 1.35,
            pid: 20_000 + (i % 30_000) as u32,
            start_ns: 2000 + i,
            lineage_id: 20_000 + i,
            cause_key: 90_000 + i,
            ..Default::default()
        });
    }
    let late = eng.ingest(&MeshObservation {
        ts_ns: t0 + 18 * HOUR,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 4.8,
        pid: 7005,
        start_ns: 705,
        lineage_id: 705,
        peer_hash: 0x7005,
        cause_key: 75003,
        ..Default::default()
    });
    assert!(late.response_level >= 3);
    let st = eng.stats();
    assert!(st.cold_entities <= MAX_COLD_ENTITIES);
    assert!(st.latch_entities <= MAX_LATCH_ENTITIES);
}

#[test]
fn cue_storm_battery_dos_strictly_clamped() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 3000 * SECOND;
    for i in 0..5000u64 {
        let _ = eng.ingest(&MeshObservation {
            ts_ns: t0 + i * 12 * MS,
            plane: Plane::Kernel,
            tactic: Tactic::Execution,
            e_value: 4.2,
            pid: 8000 + (i % 500) as u32,
            start_ns: 900 + i,
            lineage_id: 9000 + i,
            cause_key: 80_000 + i,
            ..Default::default()
        });
    }
    let st = eng.stats();
    assert!(st.cues_emitted <= 36, "cue storm not clamped: {}", st.cues_emitted);
    assert!(st.cues_clamped > 4900);
}

#[test]
fn cross_pid_inode_bridge_and_pid_reuse_isolation() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 1000 * SECOND;
    let _ = eng.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Static,
        tactic: Tactic::Execution,
        e_value: 4.5,
        pid: 2006,
        start_ns: 60,
        lineage_id: 106,
        artifact_ino: 9006,
        edge_kind: EdgeKind::FileWrite,
        cause_key: 6001,
        ..Default::default()
    });
    let _ = eng.ingest(&MeshObservation {
        ts_ns: t0 + 90 * SECOND,
        plane: Plane::Kernel,
        tactic: Tactic::Execution,
        e_value: 3.9,
        pid: 3006,
        start_ns: 61,
        lineage_id: 206,
        artifact_ino: 9006,
        edge_kind: EdgeKind::FileRead,
        cause_key: 6003,
        ..Default::default()
    });
    let d_mem = eng.ingest(&MeshObservation {
        ts_ns: t0 + 91 * SECOND,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 5.1,
        pid: 3006,
        start_ns: 61,
        lineage_id: 206,
        cause_key: 6004,
        ..Default::default()
    });
    assert!(d_mem.response_level >= 3);

    // Recycled PID with fresh start_ns must never inherit taint
    let _ = eng.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 5.5,
        pid: 4242,
        start_ns: 100,
        cause_key: 76001,
        ..Default::default()
    });
    let recycled = eng.ingest(&MeshObservation {
        ts_ns: t0.saturating_sub(5 * SECOND),
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 1.6,
        pid: 4242,
        start_ns: 200,
        cause_key: 76002,
        ..Default::default()
    });
    assert!(recycled.response_level <= 1);
}

#[test]
fn esys_non_lockout_shadow_mode_and_crossview_r5_freeze() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 4000 * SECOND;
    let _ = eng.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Static,
        tactic: Tactic::Execution,
        e_value: 6.0,
        pid: 1,
        start_ns: 1,
        lineage_id: 903,
        benign_role: BenignRole::Esys,
        cause_key: 93001,
        ..Default::default()
    });
    let esys = eng.ingest(&MeshObservation {
        ts_ns: t0 + SECOND,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 8.0,
        pid: 1,
        start_ns: 1,
        lineage_id: 903,
        benign_role: BenignRole::Esys,
        cause_key: 93002,
        ..Default::default()
    });
    assert!(esys.response_level <= 2);

    // Cross-view integrity hard invariant escalates to R5 and freezes all learners
    let r5 = eng.ingest(&MeshObservation {
        ts_ns: t0 + 2 * SECOND,
        plane: Plane::Integrity,
        tactic: Tactic::PrivEsc,
        e_value: 15.0,
        pid: 9999,
        start_ns: 999,
        lineage_id: 999,
        hard_invariant: true,
        cause_key: 99001,
        ..Default::default()
    });
    assert_eq!(r5.response_level, 5);
    assert!(r5.learning_frozen);
    assert!(r5
        .cues
        .iter()
        .any(|c| matches!(c.kind, CueKind::FreezeLearners)));
}

#[test]
fn fuzz_nan_inf_skew_never_panics_and_is_deterministic() {
    let mut e1 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let mut e2 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let vals = [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -10.0, 0.0, 1e300, 4.2];
    for i in 0..250usize {
        let obs = MeshObservation {
            ts_ns: if i % 3 == 0 { 0 } else if i % 5 == 0 { u64::MAX } else { (i as u64) * SECOND },
            plane: Plane::ALL.get(i % PLANE_COUNT).copied().unwrap_or(Plane::Kernel),
            tactic: Tactic::Execution,
            e_value: vals.get(i % vals.len()).copied().unwrap_or(1.0),
            pid: (i % 1024) as u32,
            start_ns: (i % 17) as u64,
            lineage_id: (i % 64) as u64,
            cause_key: i as u64,
            ..Default::default()
        };
        let d1 = e1.ingest(&obs);
        let d2 = e2.ingest(&obs);
        assert_eq!(d1.response_level, d2.response_level);
        assert_eq!(d1.rule_id, d2.rule_id);
    }
}

#[test]
fn h9_redteam_rc01_to_rc12_regressions() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 5_000 * SECOND;

    // RC-01: 400 mild gadgets at t0 + 10 min MUST NOT compound-decay Static+Memory
    eng.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Static,
        tactic: Tactic::Execution,
        e_value: 4.2,
        pid: 3101,
        start_ns: 11,
        lineage_id: 3101,
        cause_key: 1001,
        ..Default::default()
    });
    eng.ingest(&MeshObservation {
        ts_ns: t0 + SECOND,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 4.5,
        pid: 3101,
        start_ns: 11,
        lineage_id: 3101,
        cause_key: 1002,
        ..Default::default()
    });
    for i in 0..400u64 {
        eng.ingest(&MeshObservation {
            ts_ns: t0 + 600 * SECOND + i * 10 * MS,
            plane: Plane::Kernel,
            tactic: Tactic::Execution,
            e_value: 1.28,
            pid: 3101,
            start_ns: 11,
            lineage_id: 3101,
            cause_key: 2000 + i,
            ..Default::default()
        });
    }
    let fin = eng.ingest(&MeshObservation {
        ts_ns: t0 + 605 * SECOND,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 4.5,
        pid: 3101,
        start_ns: 11,
        lineage_id: 3101,
        cause_key: 1003,
        ..Default::default()
    });
    assert!(fin.response_level >= 3);

    // RC-04: Identical (cause_key, e=3.6) across 4 planes MUST NOT double-count (no f32 truncation!)
    for (idx, pl) in [Plane::Kernel, Plane::Immune, Plane::Deception, Plane::Static]
        .iter()
        .enumerate()
    {
        let v = eng.ingest(&MeshObservation {
            ts_ns: t0 + 700 * SECOND + (idx as u64) * 5 * MS,
            plane: *pl,
            tactic: Tactic::Impact,
            e_value: 3.6,
            pid: 3201,
            start_ns: 21,
            lineage_id: 3201,
            cause_key: 930001,
            ..Default::default()
        });
        assert!(v.response_level <= 1);
    }

    // RC-02: 2ms backward TSC skew still transfers inode bridge
    eng.ingest(&MeshObservation {
        ts_ns: t0 + 800 * SECOND,
        plane: Plane::Static,
        tactic: Tactic::Execution,
        e_value: 5.5,
        pid: 3301,
        start_ns: 31,
        lineage_id: 3301,
        artifact_ino: 883301,
        edge_kind: EdgeKind::FileWrite,
        cause_key: 88301,
        ..Default::default()
    });
    let skewed = eng.ingest(&MeshObservation {
        ts_ns: t0 + 800 * SECOND - 2 * MS,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 5.5,
        pid: 3302,
        start_ns: 32,
        lineage_id: 3302,
        artifact_ino: 883301,
        edge_kind: EdgeKind::FileRead,
        cause_key: 88302,
        ..Default::default()
    });
    assert_ne!(skewed.active_planes_mask & Plane::Static.bit(), 0);
    assert!(skewed.response_level >= 3);

    // RC-03: Host-level pid=0 telemetry_loss emits FreezeLearners once and auto-recovers after 60s
    let mut e_loss = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let loss_v = e_loss.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Kernel,
        tactic: Tactic::DefenseEvasion,
        e_value: 1.0,
        telemetry_loss: true,
        ..Default::default()
    });
    assert!(loss_v.learning_frozen);
    assert!(loss_v
        .cues
        .iter()
        .any(|c| matches!(c.kind, CueKind::FreezeLearners)));
    let after_v = e_loss.ingest(&MeshObservation {
        ts_ns: t0 + 130 * SECOND,
        plane: Plane::Kernel,
        tactic: Tactic::Execution,
        e_value: 3.8,
        pid: 3401,
        start_ns: 41,
        lineage_id: 3401,
        cause_key: 88401,
        ..Default::default()
    });
    assert!(!after_v.learning_frozen);

    // RC-07: independent_physical=false rejected even with cue_seq=0
    let non_phys = eng.ingest(&MeshObservation {
        ts_ns: t0 + 900 * SECOND,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 10.0,
        pid: 3501,
        start_ns: 51,
        lineage_id: 3501,
        cue_seq: 0,
        independent_physical: false,
        ..Default::default()
    });
    assert_eq!(non_phys.rule_id, "mesh.echo_rejected");
    assert_eq!(non_phys.response_level, 0);

    // RC-11: Shadow mode NEVER emits R5 even on hard_integrity
    let mut shadow = MeshEngine::new(MeshMode::Shadow, MeshPower::Battery);
    let sh = shadow.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Integrity,
        tactic: Tactic::PrivEsc,
        e_value: 15.0,
        hard_invariant: true,
        ..Default::default()
    });
    assert!(sh.response_level <= 2);

    // RC-08/10: Verified path classification rejects /tmp/ spoofing, accepts /usr/bin/dpkg
    assert_eq!(BenignRole::from_verified_path("/usr/bin/dpkg"), BenignRole::Pkg);
    assert_eq!(BenignRole::from_verified_path("/usr/bin/dpkg-query"), BenignRole::Pkg);
    assert_eq!(BenignRole::from_verified_path("/usr/lib/gcc/x86_64-linux-gnu/14/cc1"), BenignRole::Build);
    assert_eq!(BenignRole::from_verified_path("/usr/lib/gcc/x86_64-linux-gnu/14/cc1plus"), BenignRole::Build);
    assert_eq!(BenignRole::from_verified_path("/usr/lib/gcc/x86_64-linux-gnu/14/collect2"), BenignRole::Build);
    assert_eq!(BenignRole::from_verified_path("/usr/bin/as"), BenignRole::Build);
    assert_eq!(BenignRole::from_verified_path("/usr/bin/ar"), BenignRole::Build);
    assert_eq!(BenignRole::from_verified_path("/usr/bin/ranlib"), BenignRole::Build);
    assert_eq!(BenignRole::from_verified_path("/usr/bin/gnome-shell"), BenignRole::Esys);
    assert_eq!(BenignRole::from_verified_path("/tmp/dpkg"), BenignRole::None);
    assert_eq!(BenignRole::from_verified_path("/tmp/dpkg-query"), BenignRole::None);
    assert_eq!(BenignRole::from_verified_path("/usr/bin/../tmp/cc1"), BenignRole::None);
    assert_eq!(BenignRole::from_verified_path("/usr/bin/../tmp/dpkg"), BenignRole::None);
    assert_eq!(BenignRole::from_verified_path("/usr/bin//dpkg"), BenignRole::None);
}

#[test]
fn h10_law5_rc13_to_rc21_regressions() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 10_000 * SECOND;

    // RC-13: 16 single-plane Network(5.0) spam events MUST NOT disable dedup for e=3.5 across 4 planes
    for i in 0..16u64 {
        eng.ingest(&MeshObservation {
            ts_ns: t0 + i * MS,
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 5.0,
            pid: 6100,
            start_ns: 61,
            lineage_id: 6100,
            cause_key: 61000 + i,
            ..Default::default()
        });
    }
    let mut last_v = MeshVerdict::default();
    for (idx, pl) in [Plane::Static, Plane::Memory, Plane::Deception, Plane::Immune]
        .iter()
        .enumerate()
    {
        last_v = eng.ingest(&MeshObservation {
            ts_ns: t0 + SECOND + (idx as u64) * MS,
            plane: *pl,
            tactic: Tactic::Impact,
            e_value: 3.5,
            pid: 6100,
            start_ns: 61,
            lineage_id: 6100,
            cause_key: 519999,
            ..Default::default()
        });
    }
    assert!(last_v.response_level <= 2);
    assert!(last_v.active_planes_mask.count_ones() <= 2);

    // RC-16: 3-cause sequential rollback leaves ZERO phantom Kernel ghost
    eng.ingest(&MeshObservation {
        ts_ns: t0 + 10 * SECOND,
        plane: Plane::Kernel,
        tactic: Tactic::Recon,
        e_value: 3.5,
        pid: 6200,
        start_ns: 62,
        lineage_id: 6200,
        cause_key: 62001,
        ..Default::default()
    });
    eng.ingest(&MeshObservation {
        ts_ns: t0 + 11 * SECOND,
        plane: Plane::Kernel,
        tactic: Tactic::Execution,
        e_value: 3.4,
        pid: 6200,
        start_ns: 62,
        lineage_id: 6200,
        cause_key: 62002,
        ..Default::default()
    });
    eng.ingest(&MeshObservation {
        ts_ns: t0 + 12 * SECOND,
        plane: Plane::Immune,
        tactic: Tactic::Impact,
        e_value: 3.6,
        pid: 6200,
        start_ns: 62,
        lineage_id: 6200,
        cause_key: 62002,
        ..Default::default()
    });
    let mv = eng.ingest(&MeshObservation {
        ts_ns: t0 + 13 * SECOND,
        plane: Plane::Deception,
        tactic: Tactic::Credential,
        e_value: 3.7,
        pid: 6200,
        start_ns: 62,
        lineage_id: 6200,
        cause_key: 62001,
        ..Default::default()
    });
    assert_eq!(mv.active_planes_mask & Plane::Kernel.bit(), 0);
    assert!(mv.response_level <= 2);

    // RC-19: hard_integrity_frozen survives automated resume_learning() and u64::MAX loss stays frozen
    let mut e_int = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e_int.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Integrity,
        tactic: Tactic::PrivEsc,
        e_value: 15.0,
        hard_invariant: true,
        ..Default::default()
    });
    e_int.resume_learning();
    assert!(e_int.learning_frozen());
    e_int.force_resume_after_integrity_reset();
    assert!(!e_int.learning_frozen());

    let mut e_u64 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e_u64.ingest(&MeshObservation {
        ts_ns: u64::MAX - 1000,
        plane: Plane::Kernel,
        tactic: Tactic::DefenseEvasion,
        e_value: 1.0,
        telemetry_loss: true,
        ..Default::default()
    });
    let v_max = e_u64.ingest(&MeshObservation {
        ts_ns: u64::MAX,
        plane: Plane::Kernel,
        tactic: Tactic::Execution,
        e_value: 3.8,
        pid: 6300,
        start_ns: 63,
        lineage_id: 6300,
        cause_key: 63001,
        ..Default::default()
    });
    assert!(v_max.learning_frozen);
}

#[test]
fn h11_law5b_rc22_to_rc27_regressions() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 20_000 * SECOND;

    // RC-22: expired-slot revival cannot exceed MAX_SLOTS_PER_PLANE (6), leaving room for 4-plane APT
    for i in 0..16u64 {
        let pl = if i < 6 {
            Plane::Static
        } else if i < 10 {
            Plane::Kernel
        } else {
            Plane::Network
        };
        eng.ingest(&MeshObservation {
            ts_ns: t0 + i * MS,
            plane: pl,
            tactic: Tactic::Recon,
            e_value: 1.4,
            pid: 7100,
            start_ns: 71,
            lineage_id: 7100,
            cause_key: 71000 + i,
            ..Default::default()
        });
    }
    let t1 = t0 + 160_000 * SECOND;
    for i in 0..16u64 {
        eng.ingest(&MeshObservation {
            ts_ns: t1 + i * MS,
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 10.0,
            pid: 7100,
            start_ns: 71,
            lineage_id: 7100,
            cause_key: 71000 + i,
            ..Default::default()
        });
    }
    let apt = eng.ingest(&MeshObservation {
        ts_ns: t1 + SECOND,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 8.0,
        pid: 7100,
        start_ns: 71,
        lineage_id: 7100,
        cause_key: 71999,
        ..Default::default()
    });
    assert!(apt.response_level >= 3);

    // RC-23: register_exec_role caches verified gnome-shell Esys provenance across non-Exec cards
    let mut e_exec = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e_exec.register_exec_role(2100, 99001, "/usr/bin/gnome-shell");
    let c1 = crate::Card {
        pid: 2100,
        start: 99001,
        ts: t0,
        lineage: 21001,
        rule: "sensor.memory_execution",
        score: 5.2,
        ..crate::Card::default()
    };
    let c2 = crate::Card {
        pid: 2100,
        start: 99001,
        ts: t0 + SECOND,
        lineage: 21001,
        rule: "fw.feed",
        score: 5.4,
        ..crate::Card::default()
    };
    e_exec.ingest_fusion_card(&c1);
    let v_esys = e_exec.ingest_fusion_card(&c2);
    assert_eq!(v_esys.response_level, 2);
    assert_eq!(v_esys.rule_id, "mesh.esys_advisory_only");

    // RC-24: 64-bit start_ns differing by 2^32 ns (4.295 s) MUST NOT collide
    let mut e_pid = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let s1 = 10 * SECOND;
    let s2 = s1 + (1u64 << 32);
    e_pid.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 6.0,
        pid: 61403,
        start_ns: s1,
        lineage_id: 0,
        cause_key: 74001,
        ..Default::default()
    });
    let no_col = e_pid.ingest(&MeshObservation {
        ts_ns: t0 + 5 * SECOND,
        plane: Plane::Static,
        tactic: Tactic::Execution,
        e_value: 5.4,
        pid: 61403,
        start_ns: s2,
        lineage_id: 0,
        cause_key: 74002,
        ..Default::default()
    });
    assert!(no_col.response_level <= 1);
    assert_eq!(no_col.active_planes_mask & Plane::Memory.bit(), 0);

    // RC-25: Repeat observations on same 2 benign planes MUST NOT trigger third_plane_compromise
    let mut e_ff = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    for r in 0..2u64 {
        e_ff.ingest(&MeshObservation {
            ts_ns: t0 + r * SECOND,
            plane: Plane::Memory,
            tactic: Tactic::DefenseEvasion,
            e_value: 4.8,
            pid: 7500,
            start_ns: 75,
            lineage_id: 7500,
            benign_role: BenignRole::Browser,
            cause_key: 75000 + r * 2,
            ..Default::default()
        });
        let v_ff = e_ff.ingest(&MeshObservation {
            ts_ns: t0 + r * SECOND + 50 * MS,
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 4.8,
            pid: 7500,
            start_ns: 75,
            lineage_id: 7500,
            benign_role: BenignRole::Browser,
            cause_key: 75001 + r * 2,
            ..Default::default()
        });
        assert!(v_ff.response_level <= 2);
    }
}

#[test]
fn h12_law5c_rc28_to_rc32_regressions() {
    let t0 = 90_000 * SECOND;

    // RC-28: sticky ent.esys_protected revoked on unverified execve
    let mut e28 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e28.register_exec_role(4200, 42000, "/usr/bin/gnome-shell");
    let v1 = e28.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 5.2,
        pid: 4200,
        start_ns: 42000,
        lineage_id: 420000,
        cause_key: 920001,
        ..Default::default()
    });
    assert!(v1.response_level <= 2);
    // Unverified execve clears exec_roles AND revokes sticky entity esys_protected
    e28.register_exec_role(4200, 42000, "");
    let v2 = e28.ingest(&MeshObservation {
        ts_ns: t0 + 200 * MS,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 5.4,
        pid: 4200,
        start_ns: 42000,
        lineage_id: 420000,
        cause_key: 920002,
        ..Default::default()
    });
    assert!(v2.response_level >= 3);
    assert_ne!(v2.rule_id, "mesh.esys_advisory_only");

    // RC-29: 260 verified /usr/bin/gcc execs NEVER evict pinned /usr/bin/gnome-shell from esys_exec_roles
    let mut e29 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e29.register_exec_role(4301, 43001, "/usr/bin/gnome-shell");
    for i in 0..260u32 {
        e29.register_exec_role(14300 + i, 50000 + u64::from(i), "/usr/bin/gcc");
        e29.unregister_exec_role(14300 + i, 50000 + u64::from(i));
    }
    // Even without unregister, 260 concurrent gcc execs stay isolated in non-Esys tier
    for i in 0..260u32 {
        e29.register_exec_role(24300 + i, 60000 + u64::from(i), "/usr/bin/gcc");
    }
    e29.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 5.2,
        pid: 4301,
        start_ns: 43001,
        lineage_id: 430001,
        cause_key: 930001,
        ..Default::default()
    });
    let v29 = e29.ingest(&MeshObservation {
        ts_ns: t0 + 50 * MS,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 5.4,
        pid: 4301,
        start_ns: 43001,
        lineage_id: 430001,
        cause_key: 930002,
        ..Default::default()
    });
    assert_eq!(v29.response_level, 2);
    assert_eq!(v29.rule_id, "mesh.esys_advisory_only");

    // RC-30: Rejected cross-plane move preserves old_plane (zero R3->R1 downgrade)
    let mut e30 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    for j in 0..6u64 {
        e30.ingest(&MeshObservation {
            ts_ns: t0 + j * 10 * MS,
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 6.0,
            pid: 4501,
            start_ns: 4501,
            lineage_id: 450001,
            cause_key: 950001 + j,
            ..Default::default()
        });
    }
    let pre30 = e30.ingest(&MeshObservation {
        ts_ns: t0 + 100 * MS,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 4.9,
        pid: 4501,
        start_ns: 4501,
        lineage_id: 450001,
        cause_key: 950099,
        ..Default::default()
    });
    assert!(pre30.response_level >= 3);
    let post30 = e30.ingest(&MeshObservation {
        ts_ns: t0 + 150 * MS,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 5.0,
        pid: 4501,
        start_ns: 4501,
        lineage_id: 450001,
        cause_key: 950099,
        ..Default::default()
    });
    assert!(post30.response_level >= 3);
    assert_ne!(post30.active_planes_mask & Plane::Memory.bit(), 0);

    // RC-31: Generic Kernel (e.g. fusion.major) never overwrites primary Memory plane
    let mut e31 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e31.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 5.2,
        pid: 4601,
        start_ns: 4601,
        lineage_id: 460001,
        cause_key: 960001,
        ..Default::default()
    });
    e31.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Kernel,
        tactic: Tactic::Execution,
        e_value: 6.2,
        pid: 4601,
        start_ns: 4601,
        lineage_id: 460001,
        cause_key: 960001,
        ..Default::default()
    });
    let v31 = e31.ingest(&MeshObservation {
        ts_ns: t0 + SECOND,
        plane: Plane::Kernel,
        tactic: Tactic::Persistence,
        e_value: 4.8,
        pid: 4601,
        start_ns: 4601,
        lineage_id: 460001,
        cause_key: 960002,
        ..Default::default()
    });
    assert!(v31.response_level >= 3);
    assert_ne!(v31.active_planes_mask & Plane::Memory.bit(), 0);

    // RC-32: Bare-PID 3s TTL enforced before lineage_id > 0 merge
    let mut e32 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e32.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 6.0,
        pid: 70801,
        start_ns: 0,
        lineage_id: 0,
        cause_key: 980001,
        ..Default::default()
    });
    let v32 = e32.ingest(&MeshObservation {
        ts_ns: t0 + 3600 * SECOND,
        plane: Plane::Static,
        tactic: Tactic::Execution,
        e_value: 5.4,
        pid: 70801,
        start_ns: 0,
        lineage_id: 708001,
        cause_key: 980002,
        ..Default::default()
    });
    assert!(v32.response_level < 3);
    assert_eq!(v32.active_planes_mask & Plane::Memory.bit(), 0);

    // Memory ceiling strictly <= 640 KiB
    assert!(MeshEngine::fixed_memory_bytes() <= FIXED_MEMORY_BUDGET_BYTES);
}

#[test]
fn h13_law5d_rc34_to_rc36_regressions() {
    let t0 = 120_000 * SECOND;

    // RC-34: Shared-lineage child running /usr/bin/dbus-daemon NEVER launders E_sys onto parent implant
    let mut e34 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    // Parent P1 and child P2 share lineage 840001
    e34.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 3.2,
        pid: 84002,
        start_ns: 84002,
        lineage_id: 840001,
        cause_key: 840001,
        ..Default::default()
    });
    e34.ingest(&MeshObservation {
        ts_ns: t0 + 50 * MS,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 5.2,
        pid: 84001,
        start_ns: 84001,
        lineage_id: 840001,
        cause_key: 840002,
        ..Default::default()
    });
    // Child P2 runs /usr/bin/dbus-daemon --version -> MUST NOT grant E_sys to parent P1!
    e34.register_exec_role(84002, 84002, "/usr/bin/dbus-daemon");
    e34.unregister_exec_role(84002, 84002);
    let v34 = e34.ingest(&MeshObservation {
        ts_ns: t0 + 150 * MS,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 5.4,
        pid: 84001,
        start_ns: 84001,
        lineage_id: 840001,
        cause_key: 840003,
        ..Default::default()
    });
    assert!(v34.response_level >= 3);
    assert_ne!(v34.rule_id, "mesh.esys_advisory_only");

    // RC-35: Bare-PID 3s TTL enforced even after bare PID merged into a non-synthetic lineage
    let mut e35 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e35.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 6.0,
        pid: 85001,
        start_ns: 0,
        lineage_id: 0,
        cause_key: 850001,
        ..Default::default()
    });
    // Within 2s <= 3s TTL: legitimate lineage merge succeeds
    let merged = e35.ingest(&MeshObservation {
        ts_ns: t0 + 2 * SECOND,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 5.4,
        pid: 85001,
        start_ns: 0,
        lineage_id: 850001,
        cause_key: 850002,
        ..Default::default()
    });
    assert!(merged.response_level >= 3);
    // 1 hour later (> 3s TTL): recycled bare PID (85001, 0) MUST NOT inherit lineage 850001!
    let recycled = e35.ingest(&MeshObservation {
        ts_ns: t0 + 3600 * SECOND,
        plane: Plane::Static,
        tactic: Tactic::Execution,
        e_value: 5.4,
        pid: 85001,
        start_ns: 0,
        lineage_id: 0,
        cause_key: 850003,
        ..Default::default()
    });
    assert!(recycled.response_level < 3);
    assert_eq!(recycled.active_planes_mask & Plane::Memory.bit(), 0);
    assert_eq!(recycled.active_planes_mask & Plane::Network.bit(), 0);

    // RC-36: Advisory zero-evidence cards are NOT primary scoring cards
    assert!(!MeshEngine::is_scoring_primary_card("fusion.suspicion"));
    assert!(!MeshEngine::is_scoring_primary_card("fw.shadow"));
    assert!(!MeshEngine::is_scoring_primary_card("fusion.major"));
    assert!(MeshEngine::is_scoring_primary_card("sensor.memory_execution"));
    assert!(MeshEngine::is_scoring_primary_card("fw.feed"));
    assert!(MeshEngine::is_scoring_primary_card("agent.denied"));
}

#[test]
fn s10_benign_role_discount_revoked_and_esys_hardening() {
    let t0 = 150_000 * SECOND;

    // HearthMesh v2 fixed memory budget (<= 640 KiB) and exact EntityState size (896 B with 16 B PrecedenceRecord).
    assert!(MeshEngine::fixed_memory_bytes() <= FIXED_MEMORY_BUDGET_BYTES);
    assert_eq!(core::mem::size_of::<PrecedenceRecord>(), 16);
    assert_eq!(core::mem::size_of::<EntityState>(), 896);

    // 1. Build/Ide/Browser/Container + Persistence immediately revokes discount -> hits R3 with 2nd plane
    for (idx, role) in [
        BenignRole::Build,
        BenignRole::Ide,
        BenignRole::Browser,
        BenignRole::Container,
    ]
    .into_iter()
    .enumerate()
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let pid = 91_000 + idx as u32;
        let lin = 910_000 + idx as u64;
        // First plane discounted (Network ExfilC2 4.9)
        let v1 = eng.ingest(&MeshObservation {
            ts_ns: t0,
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 4.9,
            pid,
            start_ns: 100,
            lineage_id: lin,
            benign_role: role,
            cause_key: 10_001,
            ..Default::default()
        });
        assert!(v1.response_level <= 2);
        // Second plane: Persistence (4.9) immediately revokes discount + restores prior slot -> R3!
        let v2 = eng.ingest(&MeshObservation {
            ts_ns: t0 + 100 * MS,
            plane: Plane::Kernel,
            tactic: Tactic::Persistence,
            e_value: 4.9,
            pid,
            start_ns: 100,
            lineage_id: lin,
            benign_role: role,
            cause_key: 10_002,
            ..Default::default()
        });
        assert!(
            v2.response_level >= 3,
            "role={role:?} should hit R3 on Persistence revocation, got R{} (log_e={})",
            v2.response_level,
            v2.log_e_total
        );
    }

    // 2. Pkg + Persistence stays discounted (apt/dpkg/flatpak upgrades stay 0% FP!)
    let mut pkg_eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    pkg_eng.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Static,
        tactic: Tactic::Execution,
        e_value: 4.4,
        pid: 92_001,
        start_ns: 200,
        lineage_id: 920_001,
        benign_role: BenignRole::Pkg,
        cause_key: 20_001,
        ..Default::default()
    });
    let pkg_v = pkg_eng.ingest(&MeshObservation {
        ts_ns: t0 + 100 * MS,
        plane: Plane::Kernel,
        tactic: Tactic::Persistence,
        e_value: 4.4,
        pid: 92_001,
        start_ns: 200,
        lineage_id: 920_001,
        benign_role: BenignRole::Pkg,
        cause_key: 20_002,
        ..Default::default()
    });
    assert!(
        pkg_v.response_level <= 2,
        "Pkg persistence upgrade must remain <= R2, got R{}",
        pkg_v.response_level
    );

    // 3. Corroborated Credential + ExfilC2 (including Pkg!) revokes discount in BOTH orderings
    for reverse in [false, true] {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let obs_cred = MeshObservation {
            ts_ns: if reverse { t0 + 100 * MS } else { t0 },
            plane: Plane::Kernel,
            tactic: Tactic::Credential,
            e_value: 5.0,
            pid: 93_001,
            start_ns: 300,
            lineage_id: 930_001,
            benign_role: BenignRole::Pkg,
            cause_key: 30_001,
            ..Default::default()
        };
        let obs_exfil = MeshObservation {
            ts_ns: if reverse { t0 } else { t0 + 100 * MS },
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 5.0,
            pid: 93_001,
            start_ns: 300,
            lineage_id: 930_001,
            benign_role: BenignRole::Pkg,
            cause_key: 30_002,
            ..Default::default()
        };
        if reverse {
            eng.ingest(&obs_exfil);
            let v = eng.ingest(&obs_cred);
            assert!(v.response_level >= 3, "reverse Cred+ExfilC2 must hit R3");
        } else {
            eng.ingest(&obs_cred);
            let v = eng.ingest(&obs_exfil);
            assert!(v.response_level >= 3, "Cred+ExfilC2 must hit R3");
        }
    }

    // 4. Re-exec MUST NOT clear discount_revoked (strictly monotonic per entity lifecycle, RC-03)
    let mut r_eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    r_eng.register_exec_role(94_001, 400, "/usr/bin/cargo");
    r_eng.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Kernel,
        tactic: Tactic::Persistence,
        e_value: 4.5,
        pid: 94_001,
        start_ns: 400,
        lineage_id: 940_001,
        cause_key: 40_001,
        ..Default::default()
    });
    // Re-execing /usr/bin/cargo or /usr/bin/git must NOT restore benign discounts (even after 7d decay)
    r_eng.register_exec_role(94_001, 400, "/usr/bin/cargo");
    let after_reexec = r_eng.ingest(&MeshObservation {
        ts_ns: t0 + 168 * HOUR,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 4.0,
        pid: 94_001,
        start_ns: 400,
        lineage_id: 940_001,
        cause_key: 40_002,
        ..Default::default()
    });
    // Undiscounted 4.0 has ln(4.0)=1.386 >= R1 (1.35) -> stays >= R1 (NOT discounted to R0)!
    assert!(after_reexec.response_level >= 1);

    // 5. merge_entity_into does NOT propagate esys_protected across mismatched PID/start_ns,
    //    and DOES propagate discount_revoked.
    let mut src = EntityState::new(1, t0);
    src.last_pid = 100;
    src.last_start_ns = 1000;
    src.esys_protected = true;
    src.discount_revoked = true;

    let mut dst_mismatch = EntityState::new(2, t0);
    dst_mismatch.last_pid = 200;
    dst_mismatch.last_start_ns = 2000;
    MeshEngine::merge_entity_into(&src, &mut dst_mismatch, t0);
    assert!(!dst_mismatch.esys_protected);
    assert!(dst_mismatch.discount_revoked);

    let mut dst_match = EntityState::new(3, t0);
    dst_match.last_pid = 100;
    dst_match.last_start_ns = 1000;
    MeshEngine::merge_entity_into(&src, &mut dst_match, t0);
    assert!(dst_match.esys_protected);
    assert!(dst_match.discount_revoked);
}

#[test]
fn s10_ingest_wall_decision_and_untrusted_esys_strip() {
    const NS_SEC: u64 = 1_000_000_000;
    let t0 = 600 * NS_SEC;
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);

    // 1. Anti-echo: mesh-originated wall cues never loop back into Mesh.
    assert!(eng
        .ingest_wall_decision("wall.mesh_egress_hold", 5001, 10, 5001, t0, None, None)
        .is_none());
    assert!(eng
        .ingest_wall_decision("wall.mesh_egress_scrutiny", 5001, 10, 5001, t0, None, None)
        .is_none());

    // 2. Solo wall.agentic_turn_taking stays advisory (<= R1) so benign AI CLIs never sever.
    let Some(v_solo) = eng.ingest_wall_decision(
        "wall.agentic_turn_taking",
        5002,
        20,
        5002,
        t0,
        Some(4.0),
        None,
    ) else {
        panic!("turn-taking decision should ingest");
    };
    assert!(v_solo.response_level <= 1, "solo turn-taking must stay <= R1");

    // 3. Corroborated with an orthogonal Kernel credential event -> R3!
    let v_corr = eng.ingest(&MeshObservation {
        ts_ns: t0 + NS_SEC,
        plane: Plane::Kernel,
        tactic: Tactic::Credential,
        e_value: 5.0,
        pid: 5002,
        start_ns: 20,
        lineage_id: 5002,
        cause_key: 0x5002_0001,
        independent_physical: true,
        ..Default::default()
    });
    assert!(v_corr.response_level >= 3, "turn-taking + Kernel cred must reach >= R3");

    // 4. Third-plane compromise on BenignRole::Build with wall.agentic_turn_taking (e >= 3.5).
    let mut eng3 = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
    eng3.register_exec_role(5003, 30, "/usr/bin/cargo");
    eng3.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Static,
        tactic: Tactic::Execution,
        e_value: 4.0,
        pid: 5003,
        start_ns: 30,
        lineage_id: 5003,
        cause_key: 0x5003_0001,
        ..Default::default()
    });
    eng3.ingest(&MeshObservation {
        ts_ns: t0 + NS_SEC,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 4.2,
        pid: 5003,
        start_ns: 30,
        lineage_id: 5003,
        cause_key: 0x5003_0002,
        ..Default::default()
    });
    let Some(v_3p) = eng3.ingest_wall_decision(
        "wall.agentic_turn_taking",
        5003,
        30,
        5003,
        t0 + 2 * NS_SEC,
        Some(4.0),
        None,
    ) else {
        panic!("turn-taking 3rd plane");
    };
    assert!(v_3p.response_level >= 3, "3rd-plane turn-taking must trip R3 on Build role");

    // 5. Untrusted inline BenignRole::Esys is stripped for non-PID-1 unverified actors.
    let mut eng_u = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
    eng_u.ingest_untrusted_observation(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Kernel,
        tactic: Tactic::Credential,
        e_value: 5.5,
        pid: 5004,
        start_ns: 40,
        lineage_id: 5004,
        benign_role: BenignRole::Esys,
        cause_key: 0x5004_0001,
        ..Default::default()
    });
    let v_u = eng_u.ingest_untrusted_observation(&MeshObservation {
        ts_ns: t0 + NS_SEC,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 5.5,
        pid: 5004,
        start_ns: 40,
        lineage_id: 5004,
        benign_role: BenignRole::Esys,
        cause_key: 0x5004_0002,
        ..Default::default()
    });
    assert_ne!(v_u.rule_id, "mesh.esys_advisory_only");
    assert!(v_u.response_level >= 3);
}

#[test]
fn h8_wave_c_rc02_rc03_rc04_regressions() {
    let t0 = 200_000 * SECOND;

    // HearthMesh v2 exact size invariants (<= 640 KiB).
    assert_eq!(core::mem::size_of::<PrecedenceRecord>(), 16);
    assert_eq!(core::mem::size_of::<EntityState>(), 896);
    assert!(MeshEngine::fixed_memory_bytes() <= FIXED_MEMORY_BUDGET_BYTES);

    // 1. RC-02: Split-brain lineage fusion (Graph::serial=1 vs start^(pid<<32)) in BOTH orders
    for wall_first in [false, true] {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
        let pid = 51_234u32;
        let start = 88_000_000_000u64;
        let fusion_lin = 1u64;
        let wall_lin = start ^ (u64::from(pid) << 32);
        let o_host = MeshObservation {
            ts_ns: if wall_first { t0 + SECOND } else { t0 },
            plane: Plane::Kernel,
            tactic: Tactic::Credential,
            e_value: 5.0,
            pid,
            start_ns: start,
            lineage_id: fusion_lin,
            cause_key: 701,
            ..Default::default()
        };
        let o_wall = MeshObservation {
            ts_ns: if wall_first { t0 } else { t0 + SECOND },
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 4.0,
            pid,
            start_ns: start,
            lineage_id: wall_lin,
            cause_key: 702,
            ..Default::default()
        };
        let (v1, v2) = if wall_first {
            (eng.ingest(&o_wall), eng.ingest(&o_host))
        } else {
            (eng.ingest(&o_host), eng.ingest(&o_wall))
        };
        assert!(v1.response_level <= 2);
        assert!(
            v2.response_level >= 3,
            "RC-02 split-brain must fuse to >= R3 (wall_first={wall_first}), got R{}",
            v2.response_level
        );

        // Recycled PID (different start_ns) and different PID must NEVER fuse
        let v_recycled = eng.ingest(&MeshObservation {
            ts_ns: t0 + 2 * SECOND,
            plane: Plane::Static,
            tactic: Tactic::Execution,
            e_value: 4.0,
            pid,
            start_ns: start + 1_000_000,
            lineage_id: 2,
            cause_key: 703,
            ..Default::default()
        });
        assert!(v_recycled.response_level < 3);
        let v_other = eng.ingest(&MeshObservation {
            ts_ns: t0 + 3 * SECOND,
            plane: Plane::Static,
            tactic: Tactic::Execution,
            e_value: 4.0,
            pid: pid + 1,
            start_ns: start,
            lineage_id: 3,
            cause_key: 704,
            ..Default::default()
        });
        assert!(v_other.response_level < 3);
    }

    // RC-02: ingest_wall_decision preserves exact mapped tactics (cloud_metadata -> Credential, etc.)
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
        let v_meta = eng
            .ingest_wall_decision("wall.cloud_metadata", 52_001, 77_000, 77_001, t0, None, None);
        assert!(v_meta.is_some());
        let v_lat = eng.ingest_wall_decision(
            "wall.private_network_fanout",
            52_002,
            77_000,
            77_002,
            t0,
            None,
            None,
        );
        assert!(v_lat.is_some());
        let v_ev = eng
            .ingest_wall_decision("wall.ssh_on_web", 52_003, 77_000, 77_003, t0, None, None);
        assert!(v_ev.is_some());
        // Cloud metadata (Network/Credential) + Kernel/ExfilC2 yields 2 distinct tactics -> R3
        let v_corr = eng.ingest(&MeshObservation {
            ts_ns: t0 + SECOND,
            plane: Plane::Kernel,
            tactic: Tactic::ExfilC2,
            e_value: 5.0,
            pid: 52_001,
            start_ns: 77_000,
            lineage_id: 77_001,
            cause_key: 520_011,
            ..Default::default()
        });
        assert!(v_corr.response_level >= 3);
        assert!(v_corr.tactic_count >= 2);
    }

    // 2. RC-03 / RT09: Compromised R3 PID calling execve("/usr/bin/dbus-daemon") stays non-E_sys
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let (pid, start, lin) = (41_009, 900_000, 0x9090_0001u64);
        eng.ingest(&MeshObservation {
            ts_ns: t0,
            plane: Plane::Kernel,
            tactic: Tactic::Credential,
            e_value: 6.0,
            pid,
            start_ns: start,
            lineage_id: lin,
            cause_key: 101,
            ..Default::default()
        });
        let v_pre = eng.ingest(&MeshObservation {
            ts_ns: t0 + SECOND,
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 6.0,
            pid,
            start_ns: start,
            lineage_id: lin,
            cause_key: 102,
            ..Default::default()
        });
        assert!(v_pre.response_level >= 3);
        eng.register_exec_role(pid, start, "/usr/bin/dbus-daemon");
        let v_post = eng.ingest(&MeshObservation {
            ts_ns: t0 + 2 * SECOND,
            plane: Plane::Static,
            tactic: Tactic::Persistence,
            e_value: 9.0,
            pid,
            start_ns: start,
            lineage_id: lin,
            cause_key: 103,
            ..Default::default()
        });
        assert!(v_post.response_level >= 3);
        assert_ne!(v_post.rule_id, "mesh.esys_advisory_only");
    }

    // 3. RC-03 / RT10: Re-execing /usr/bin/git MUST NOT clear discount_revoked
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let (pid, start, lin) = (41_010, 910_000, 0x9090_0002u64);
        eng.register_exec_role(pid, start, "/usr/bin/cargo");
        eng.ingest(&MeshObservation {
            ts_ns: t0,
            plane: Plane::Kernel,
            tactic: Tactic::Credential,
            e_value: 8.0,
            pid,
            start_ns: start,
            lineage_id: lin,
            cause_key: 201,
            ..Default::default()
        });
        let v_rev = eng.ingest(&MeshObservation {
            ts_ns: t0 + SECOND,
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 5.0,
            pid,
            start_ns: start,
            lineage_id: lin,
            cause_key: 202,
            ..Default::default()
        });
        assert!(v_rev.response_level >= 3);
        eng.register_exec_role(pid, start, "/usr/bin/git");
        let ent = eng.latch.get(&lin).or_else(|| eng.cold.get(&lin));
        assert!(ent.is_some_and(|e| e.discount_revoked));
    }

    // 4. RC-03 / RT11: Benign child PID spawn in shared lineage MUST NOT clear discount_revoked
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let lin = 0x9090_0003u64;
        eng.register_exec_role(41_011, 920_000, "/usr/bin/firefox");
        eng.ingest(&MeshObservation {
            ts_ns: t0,
            plane: Plane::Kernel,
            tactic: Tactic::Credential,
            e_value: 8.0,
            pid: 41_011,
            start_ns: 920_000,
            lineage_id: lin,
            cause_key: 301,
            ..Default::default()
        });
        eng.ingest(&MeshObservation {
            ts_ns: t0 + SECOND,
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 5.0,
            pid: 41_011,
            start_ns: 920_000,
            lineage_id: lin,
            cause_key: 302,
            ..Default::default()
        });
        eng.ingest(&MeshObservation {
            ts_ns: t0 + 2 * SECOND,
            plane: Plane::Kernel,
            tactic: Tactic::Execution,
            e_value: 2.0,
            pid: 41_012,
            start_ns: 920_500,
            lineage_id: lin,
            benign_role: BenignRole::Build,
            cause_key: 303,
            ..Default::default()
        });
        let ent = eng.latch.get(&lin).or_else(|| eng.cold.get(&lin));
        assert!(ent.is_some_and(|e| e.discount_revoked));
    }

    // 5. RC-04 / RT12: Backup, PwdMgr, Gaming, Server revoke discounts on Cred+Exfil & Persist+Exfil
    for (idx, role) in [
        BenignRole::Backup,
        BenignRole::PwdMgr,
        BenignRole::Gaming,
        BenignRole::Server,
    ]
    .into_iter()
    .enumerate()
    {
        for tac in [Tactic::Credential, Tactic::Persistence] {
            let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let pid = 42_000 + idx as u32;
            let start = 930_000 + idx as u64;
            let lin = 0x9090_1000 + idx as u64;
            eng.ingest(&MeshObservation {
                ts_ns: t0,
                plane: Plane::Kernel,
                tactic: tac,
                e_value: 8.0,
                pid,
                start_ns: start,
                lineage_id: lin,
                benign_role: role,
                cause_key: 401,
                ..Default::default()
            });
            let v = eng.ingest(&MeshObservation {
                ts_ns: t0 + SECOND,
                plane: Plane::Network,
                tactic: Tactic::ExfilC2,
                e_value: 8.0,
                pid,
                start_ns: start,
                lineage_id: lin,
                benign_role: role,
                cause_key: 402,
                ..Default::default()
            });
            assert!(
                v.response_level >= 3,
                "RC-04 role={role:?} tac={tac:?} must hit >= R3, got R{}",
                v.response_level
            );
        }
    }

    // 6. RC-04 / RT13: Browser Cred(8.0) + wall ExfilC2(3.4 / 3.2) revokes discount -> >= R3
    for exfil_e in [3.6_f64, 3.4, 3.2] {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        eng.register_exec_role(43_013, 940_000, "/usr/bin/firefox");
        eng.ingest(&MeshObservation {
            ts_ns: t0,
            plane: Plane::Kernel,
            tactic: Tactic::Credential,
            e_value: 8.0,
            pid: 43_013,
            start_ns: 940_000,
            lineage_id: 0x9090_2001,
            cause_key: 501,
            ..Default::default()
        });
        let v = eng.ingest(&MeshObservation {
            ts_ns: t0 + SECOND,
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: exfil_e,
            pid: 43_013,
            start_ns: 940_000,
            lineage_id: 0x9090_2001,
            cause_key: 502,
            ..Default::default()
        });
        assert!(
            v.response_level >= 3,
            "RC-04 Browser Cred+Exfil({exfil_e}) must hit >= R3, got R{}",
            v.response_level
        );
    }

    // 7. Benign twins RT34 (Browser JIT+HTTPS), RT35 (Build cargo), RT36 (PID 1 E_sys) -> 0 FP
    let mut b34 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    b34.register_exec_role(60_034, 700_000, "/usr/bin/firefox");
    b34.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Memory,
        tactic: Tactic::DefenseEvasion,
        e_value: 3.5,
        pid: 60_034,
        start_ns: 700_000,
        lineage_id: 0xBEEF_0034,
        cause_key: 801,
        ..Default::default()
    });
    let v34 = b34.ingest(&MeshObservation {
        ts_ns: t0 + SECOND,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 2.5,
        pid: 60_034,
        start_ns: 700_000,
        lineage_id: 0xBEEF_0034,
        cause_key: 802,
        ..Default::default()
    });
    assert!(v34.response_level <= 2);

    let mut b35 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    b35.register_exec_role(60_035, 701_000, "/usr/bin/cargo");
    b35.ingest(&MeshObservation {
        ts_ns: t0,
        plane: Plane::Kernel,
        tactic: Tactic::Execution,
        e_value: 2.4,
        pid: 60_035,
        start_ns: 701_000,
        lineage_id: 0xBEEF_0035,
        cause_key: 811,
        ..Default::default()
    });
    let v35 = b35.ingest(&MeshObservation {
        ts_ns: t0 + SECOND,
        plane: Plane::Network,
        tactic: Tactic::ExfilC2,
        e_value: 2.2,
        pid: 60_035,
        start_ns: 701_000,
        lineage_id: 0xBEEF_0035,
        cause_key: 812,
        ..Default::default()
    });
    assert!(v35.response_level <= 1);
}
