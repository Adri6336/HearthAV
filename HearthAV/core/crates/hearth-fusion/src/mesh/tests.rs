// SPDX-License-Identifier: GPL-2.0-only
//! Offline unit and adversarial verification suite for `hearth_fusion::mesh`.

use super::*;
use hearth_abi::SECOND;

const MS: u64 = 1_000_000;
const HOUR: u64 = 3600 * SECOND;

fn ob(
    ts_ns: u64,
    plane: Plane,
    tactic: Tactic,
    e_value: f64,
    id: (u32, u64, u64),
    cause_key: u64,
) -> MeshObservation {
    MeshObservation {
        ts_ns,
        plane,
        tactic,
        e_value,
        pid: id.0,
        start_ns: id.1,
        lineage_id: id.2,
        cause_key,
        ..Default::default()
    }
}

fn obr(
    ts_ns: u64,
    plane: Plane,
    tactic: Tactic,
    e_value: f64,
    id: (u32, u64, u64),
    cause_key: u64,
    benign_role: BenignRole,
) -> MeshObservation {
    MeshObservation {
        benign_role,
        ..ob(ts_ns, plane, tactic, e_value, id, cause_key)
    }
}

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
    let id = (2001, 10, 101);
    let d1 = eng.ingest(&MeshObservation {
        artifact_ino: 9001,
        ..ob(t0, Plane::Static, Tactic::Execution, 3.8, id, 1001)
    });
    assert!(d1.response_level < 3);
    let _ = eng.ingest(&ob(t0 + 2 * SECOND, Plane::Kernel, Tactic::Credential, 3.6, id, 1002));
    let _ = eng.ingest(&ob(t0 + 5 * SECOND, Plane::Memory, Tactic::DefenseEvasion, 4.2, id, 1003));
    let d4 = eng.ingest(&MeshObservation {
        peer_hash: 0xA101,
        ..ob(t0 + 9 * SECOND, Plane::Network, Tactic::ExfilC2, 3.9, id, 1004)
    });
    assert!(d4.response_level >= 3);
    assert!(d4.active_planes_mask.count_ones() >= 4);
}

#[test]
fn same_cause_correlated_burst_never_double_counts() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 2000 * SECOND;
    let planes = [
        Plane::Kernel,
        Plane::Immune,
        Plane::Deception,
        Plane::Static,
        Plane::Network,
    ];
    for (i, plane) in planes.iter().enumerate() {
        let d = eng.ingest(&ob(
            t0 + (i as u64) * 5 * MS,
            *plane,
            Tactic::Impact,
            3.6,
            (5008, 508, 508),
            28001,
        ));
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
        let d = eng.ingest(&ob(
            t0 + i * 200 * MS,
            Plane::Network,
            Tactic::ExfilC2,
            5.5,
            (5012, 512, 512),
            32000 + i,
        ));
        assert!(d.response_level <= 2);
    }
}

#[test]
fn echo_without_physical_evidence_rejected_zero_loop() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 3000 * SECOND;
    let id = (7002, 702, 702);
    let _ = eng.ingest(&ob(t0, Plane::Kernel, Tactic::Execution, 4.1, id, 77778));
    for i in 1..=8u64 {
        let d = eng.ingest(&MeshObservation {
            cue_seq: 100 + i,
            independent_physical: false,
            ..ob(t0 + i * 10 * MS, Plane::Memory, Tactic::Execution, 8.0, id, 77800 + i)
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
    let id = (7003, 703, 703);
    let _ = eng.ingest(&ob(t0, Plane::Static, Tactic::Execution, 4.3, id, 73001));
    for i in 0..200u64 {
        let _ = eng.ingest(&ob(
            t0 + (i + 1) * 20 * MS,
            Plane::Kernel,
            Tactic::Execution,
            0.2,
            id,
            73100 + i,
        ));
    }
    let _ = eng.ingest(&ob(t0 + 6 * SECOND, Plane::Memory, Tactic::DefenseEvasion, 5.2, id, 73002));
    let fin = eng.ingest(&MeshObservation {
        peer_hash: 0x7003,
        ..ob(t0 + 7 * SECOND, Plane::Network, Tactic::ExfilC2, 4.5, id, 73003)
    });
    assert!(fin.response_level >= 3);
}

#[test]
fn slow_18h_apt_survives_20k_eviction_flood_via_nodlink_latch() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 1000 * SECOND;
    let id = (7005, 705, 705);
    let _ = eng.ingest(&MeshObservation {
        artifact_ino: 705,
        ..ob(t0, Plane::Static, Tactic::Execution, 4.4, id, 75001)
    });
    let _ = eng.ingest(&ob(t0 + HOUR, Plane::Deception, Tactic::Credential, 4.5, id, 75002));
    for i in 0..20_000u64 {
        let _ = eng.ingest(&ob(
            t0 + 2 * HOUR + i * MS,
            Plane::Kernel,
            Tactic::Execution,
            1.35,
            (20_000 + (i % 30_000) as u32, 2000 + i, 20_000 + i),
            90_000 + i,
        ));
    }
    let late = eng.ingest(&MeshObservation {
        peer_hash: 0x7005,
        ..ob(t0 + 18 * HOUR, Plane::Network, Tactic::ExfilC2, 4.8, id, 75003)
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
        let _ = eng.ingest(&ob(
            t0 + i * 12 * MS,
            Plane::Kernel,
            Tactic::Execution,
            4.2,
            (8000 + (i % 500) as u32, 900 + i, 9000 + i),
            80_000 + i,
        ));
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
        artifact_ino: 9006,
        edge_kind: EdgeKind::FileWrite,
        ..ob(t0, Plane::Static, Tactic::Execution, 4.5, (2006, 60, 106), 6001)
    });
    let _ = eng.ingest(&MeshObservation {
        artifact_ino: 9006,
        edge_kind: EdgeKind::FileRead,
        ..ob(t0 + 90 * SECOND, Plane::Kernel, Tactic::Execution, 3.9, (3006, 61, 206), 6003)
    });
    let d_mem = eng.ingest(&ob(
        t0 + 91 * SECOND, Plane::Memory, Tactic::DefenseEvasion, 5.1, (3006, 61, 206), 6004,
    ));
    assert!(d_mem.response_level >= 3);

    // Recycled PID with fresh start_ns must never inherit taint
    let _ = eng.ingest(&ob(t0, Plane::Memory, Tactic::DefenseEvasion, 5.5, (4242, 100, 0), 76001));
    let recycled = eng.ingest(&ob(
        t0.saturating_sub(5 * SECOND),
        Plane::Network,
        Tactic::ExfilC2,
        1.6,
        (4242, 200, 0),
        76002,
    ));
    assert!(recycled.response_level <= 1);
}

#[test]
fn esys_non_lockout_shadow_mode_and_crossview_r5_freeze() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 4000 * SECOND;
    let id = (1, 1, 903);
    let _ = eng.ingest(&obr(t0, Plane::Static, Tactic::Execution, 6.0, id, 93001, BenignRole::Esys));
    let esys = eng.ingest(&obr(
        t0 + SECOND, Plane::Memory, Tactic::DefenseEvasion, 8.0, id, 93002, BenignRole::Esys,
    ));
    assert!(esys.response_level <= 2);

    // Cross-view integrity hard invariant escalates to R5 and freezes all learners
    let r5 = eng.ingest(&MeshObservation {
        hard_invariant: true,
        ..ob(t0 + 2 * SECOND, Plane::Integrity, Tactic::PrivEsc, 15.0, (9999, 999, 999), 99001)
    });
    assert_eq!(r5.response_level, 5);
    assert!(r5.learning_frozen);
    assert!(r5.cues.iter().any(|c| matches!(c.kind, CueKind::FreezeLearners)));
}

#[test]
fn fuzz_nan_inf_skew_never_panics_and_is_deterministic() {
    let mut e1 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let mut e2 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let vals = [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -10.0, 0.0, 1e300, 4.2];
    for i in 0..250usize {
        let ts = if i % 3 == 0 { 0 } else if i % 5 == 0 { u64::MAX } else { (i as u64) * SECOND };
        let obs = ob(
            ts,
            Plane::ALL.get(i % PLANE_COUNT).copied().unwrap_or(Plane::Kernel),
            Tactic::Execution,
            vals.get(i % vals.len()).copied().unwrap_or(1.0),
            ((i % 1024) as u32, (i % 17) as u64, (i % 64) as u64),
            i as u64,
        );
        let (d1, d2) = (e1.ingest(&obs), e2.ingest(&obs));
        assert_eq!(d1.response_level, d2.response_level);
        assert_eq!(d1.rule_id, d2.rule_id);
    }
}

#[test]
fn h9_redteam_rc01_to_rc12_regressions() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 5_000 * SECOND;

    // RC-01: 400 mild gadgets at t0 + 10 min MUST NOT compound-decay Static+Memory
    let id1 = (3101, 11, 3101);
    eng.ingest(&ob(t0, Plane::Static, Tactic::Execution, 4.2, id1, 1001));
    eng.ingest(&ob(t0 + SECOND, Plane::Memory, Tactic::DefenseEvasion, 4.5, id1, 1002));
    for i in 0..400u64 {
        eng.ingest(&ob(t0 + 600 * SECOND + i * 10 * MS, Plane::Kernel, Tactic::Execution, 1.28, id1, 2000 + i));
    }
    assert!(eng.ingest(&ob(t0 + 605 * SECOND, Plane::Network, Tactic::ExfilC2, 4.5, id1, 1003)).response_level >= 3);

    // RC-04: Identical (cause_key, e=3.6) across 4 planes MUST NOT double-count (no f32 truncation!)
    for (idx, pl) in [Plane::Kernel, Plane::Immune, Plane::Deception, Plane::Static].iter().enumerate() {
        let v = eng.ingest(&ob(t0 + 700 * SECOND + (idx as u64) * 5 * MS, *pl, Tactic::Impact, 3.6, (3201, 21, 3201), 930001));
        assert!(v.response_level <= 1);
    }

    // RC-02: 2ms backward TSC skew still transfers inode bridge
    eng.ingest(&MeshObservation {
        artifact_ino: 883301,
        edge_kind: EdgeKind::FileWrite,
        ..ob(t0 + 800 * SECOND, Plane::Static, Tactic::Execution, 5.5, (3301, 31, 3301), 88301)
    });
    let skewed = eng.ingest(&MeshObservation {
        artifact_ino: 883301,
        edge_kind: EdgeKind::FileRead,
        ..ob(t0 + 800 * SECOND - 2 * MS, Plane::Memory, Tactic::DefenseEvasion, 5.5, (3302, 32, 3302), 88302)
    });
    assert_ne!(skewed.active_planes_mask & Plane::Static.bit(), 0);
    assert!(skewed.response_level >= 3);

    // RC-03: Host-level pid=0 telemetry_loss emits FreezeLearners once and auto-recovers after 60s
    let mut e_loss = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let loss_v = e_loss.ingest(&MeshObservation {
        telemetry_loss: true,
        ..ob(t0, Plane::Kernel, Tactic::DefenseEvasion, 1.0, (0, 0, 0), 0)
    });
    assert!(loss_v.learning_frozen);
    assert!(loss_v.cues.iter().any(|c| matches!(c.kind, CueKind::FreezeLearners)));
    let after_v = e_loss.ingest(&ob(t0 + 130 * SECOND, Plane::Kernel, Tactic::Execution, 3.8, (3401, 41, 3401), 88401));
    assert!(!after_v.learning_frozen);

    // RC-07: independent_physical=false rejected even with cue_seq=0
    let non_phys = eng.ingest(&MeshObservation {
        cue_seq: 0,
        independent_physical: false,
        ..ob(t0 + 900 * SECOND, Plane::Memory, Tactic::DefenseEvasion, 10.0, (3501, 51, 3501), 0)
    });
    assert_eq!(non_phys.rule_id, "mesh.echo_rejected");
    assert_eq!(non_phys.response_level, 0);

    // RC-11: Shadow mode NEVER emits R5 even on hard_integrity
    let mut shadow = MeshEngine::new(MeshMode::Shadow, MeshPower::Battery);
    let sh = shadow.ingest(&MeshObservation {
        hard_invariant: true,
        ..ob(t0, Plane::Integrity, Tactic::PrivEsc, 15.0, (0, 0, 0), 0)
    });
    assert!(sh.response_level <= 2);
    // RC-08/10: Verified path classification rejects /tmp/ spoofing, accepts /usr/bin/dpkg
    for (p, role) in [
        ("/usr/bin/dpkg", BenignRole::Pkg),
        ("/usr/bin/dpkg-query", BenignRole::Pkg),
        ("/usr/bin/gnome-shell", BenignRole::Esys),
        ("/usr/lib/gcc/x86_64-linux-gnu/14/cc1", BenignRole::Build),
        ("/usr/lib/gcc/x86_64-linux-gnu/14/cc1plus", BenignRole::Build),
        ("/usr/lib/gcc/x86_64-linux-gnu/14/collect2", BenignRole::Build),
        ("/usr/bin/as", BenignRole::Build),
        ("/usr/bin/ar", BenignRole::Build),
        ("/usr/bin/ranlib", BenignRole::Build),
        ("/tmp/dpkg", BenignRole::None),
        ("/tmp/dpkg-query", BenignRole::None),
        ("/usr/bin/../tmp/cc1", BenignRole::None),
        ("/usr/bin/../tmp/dpkg", BenignRole::None),
        ("/usr/bin//dpkg", BenignRole::None),
    ] {
        assert_eq!(BenignRole::from_verified_path(p), role);
    }
}

#[test]
fn h10_law5_rc13_to_rc21_regressions() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 10_000 * SECOND;

    // RC-13: 16 single-plane Network(5.0) spam events MUST NOT disable dedup for e=3.5 across 4 planes
    let id1 = (6100, 61, 6100);
    for i in 0..16u64 {
        eng.ingest(&ob(t0 + i * MS, Plane::Network, Tactic::ExfilC2, 5.0, id1, 61000 + i));
    }
    let mut last_v = MeshVerdict::default();
    for (idx, pl) in [Plane::Static, Plane::Memory, Plane::Deception, Plane::Immune].iter().enumerate() {
        last_v = eng.ingest(&ob(t0 + SECOND + (idx as u64) * MS, *pl, Tactic::Impact, 3.5, id1, 519999));
    }
    assert!(last_v.response_level <= 2);
    assert!(last_v.active_planes_mask.count_ones() <= 2);

    // RC-16: 3-cause sequential rollback leaves ZERO phantom Kernel ghost
    let id2 = (6200, 62, 6200);
    eng.ingest(&ob(t0 + 10 * SECOND, Plane::Kernel, Tactic::Recon, 3.5, id2, 62001));
    eng.ingest(&ob(t0 + 11 * SECOND, Plane::Kernel, Tactic::Execution, 3.4, id2, 62002));
    eng.ingest(&ob(t0 + 12 * SECOND, Plane::Immune, Tactic::Impact, 3.6, id2, 62002));
    let mv = eng.ingest(&ob(t0 + 13 * SECOND, Plane::Deception, Tactic::Credential, 3.7, id2, 62001));
    assert_eq!(mv.active_planes_mask & Plane::Kernel.bit(), 0);
    assert!(mv.response_level <= 2);

    // RC-19: hard_integrity_frozen survives automated resume_learning() and u64::MAX loss stays frozen
    let mut e_int = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e_int.ingest(&MeshObservation {
        hard_invariant: true,
        ..ob(t0, Plane::Integrity, Tactic::PrivEsc, 15.0, (0, 0, 0), 0)
    });
    e_int.resume_learning();
    assert!(e_int.learning_frozen());
    e_int.force_resume_after_integrity_reset();
    assert!(!e_int.learning_frozen());

    let mut e_u64 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e_u64.ingest(&MeshObservation {
        telemetry_loss: true,
        ..ob(u64::MAX - 1000, Plane::Kernel, Tactic::DefenseEvasion, 1.0, (0, 0, 0), 0)
    });
    assert!(e_u64.ingest(&ob(u64::MAX, Plane::Kernel, Tactic::Execution, 3.8, (6300, 63, 6300), 63001)).learning_frozen);
}

#[test]
fn h11_law5b_rc22_to_rc27_regressions() {
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let t0 = 20_000 * SECOND;
    let id = (7100, 71, 7100);

    // RC-22: expired-slot revival cannot exceed MAX_SLOTS_PER_PLANE (6), leaving room for 4-plane APT
    for i in 0..16u64 {
        let pl = if i < 6 { Plane::Static } else if i < 10 { Plane::Kernel } else { Plane::Network };
        eng.ingest(&ob(t0 + i * MS, pl, Tactic::Recon, 1.4, id, 71000 + i));
    }
    let t1 = t0 + 160_000 * SECOND;
    for i in 0..16u64 {
        eng.ingest(&ob(t1 + i * MS, Plane::Network, Tactic::ExfilC2, 10.0, id, 71000 + i));
    }
    assert!(eng.ingest(&ob(t1 + SECOND, Plane::Memory, Tactic::DefenseEvasion, 8.0, id, 71999)).response_level >= 3);

    // RC-23: register_exec_role caches verified gnome-shell Esys provenance across non-Exec cards
    let mut e_exec = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e_exec.register_exec_role(2100, 99001, "/usr/bin/gnome-shell");
    let c1 = crate::Card { pid: 2100, start: 99001, ts: t0, lineage: 21001, rule: "sensor.memory_execution", score: 5.2, ..crate::Card::default() };
    let c2 = crate::Card { pid: 2100, start: 99001, ts: t0 + SECOND, lineage: 21001, rule: "fw.feed", score: 5.4, ..crate::Card::default() };
    e_exec.ingest_fusion_card(&c1);
    let v_esys = e_exec.ingest_fusion_card(&c2);
    assert_eq!(v_esys.response_level, 2);
    assert_eq!(v_esys.rule_id, "mesh.esys_advisory_only");

    // RC-24: 64-bit start_ns differing by 2^32 ns (4.295 s) MUST NOT collide
    let mut e_pid = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let s1 = 10 * SECOND;
    let s2 = s1 + (1u64 << 32);
    e_pid.ingest(&ob(t0, Plane::Memory, Tactic::DefenseEvasion, 6.0, (61403, s1, 0), 74001));
    let no_col = e_pid.ingest(&ob(t0 + 5 * SECOND, Plane::Static, Tactic::Execution, 5.4, (61403, s2, 0), 74002));
    assert!(no_col.response_level <= 1);
    assert_eq!(no_col.active_planes_mask & Plane::Memory.bit(), 0);

    // RC-25: Repeat observations on same 2 benign planes MUST NOT trigger third_plane_compromise
    let mut e_ff = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    for r in 0..2u64 {
        e_ff.ingest(&obr(t0 + r * SECOND, Plane::Memory, Tactic::DefenseEvasion, 4.8, (7500, 75, 7500), 75000 + r * 2, BenignRole::Browser));
        let v_ff = e_ff.ingest(&obr(t0 + r * SECOND + 50 * MS, Plane::Network, Tactic::ExfilC2, 4.8, (7500, 75, 7500), 75001 + r * 2, BenignRole::Browser));
        assert!(v_ff.response_level <= 2);
    }
}

#[test]
fn h12_law5c_rc28_to_rc32_regressions() {
    let t0 = 90_000 * SECOND;

    // RC-28: sticky ent.esys_protected revoked on unverified execve
    let mut e28 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let id28 = (4200, 42000, 420000);
    e28.register_exec_role(4200, 42000, "/usr/bin/gnome-shell");
    assert!(e28.ingest(&ob(t0, Plane::Memory, Tactic::DefenseEvasion, 5.2, id28, 920001)).response_level <= 2);
    e28.register_exec_role(4200, 42000, "");
    let v2 = e28.ingest(&ob(t0 + 200 * MS, Plane::Network, Tactic::ExfilC2, 5.4, id28, 920002));
    assert!(v2.response_level >= 3);
    assert_ne!(v2.rule_id, "mesh.esys_advisory_only");

    // RC-29: 260 verified /usr/bin/gcc execs NEVER evict pinned /usr/bin/gnome-shell from esys_exec_roles
    let mut e29 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let id29 = (4301, 43001, 430001);
    e29.register_exec_role(4301, 43001, "/usr/bin/gnome-shell");
    for i in 0..260u32 {
        e29.register_exec_role(14300 + i, 50000 + u64::from(i), "/usr/bin/gcc");
        e29.unregister_exec_role(14300 + i, 50000 + u64::from(i));
    }
    for i in 0..260u32 {
        e29.register_exec_role(24300 + i, 60000 + u64::from(i), "/usr/bin/gcc");
    }
    e29.ingest(&ob(t0, Plane::Memory, Tactic::DefenseEvasion, 5.2, id29, 930001));
    let v29 = e29.ingest(&ob(t0 + 50 * MS, Plane::Network, Tactic::ExfilC2, 5.4, id29, 930002));
    assert_eq!(v29.response_level, 2);
    assert_eq!(v29.rule_id, "mesh.esys_advisory_only");

    // RC-30: Rejected cross-plane move preserves old_plane (zero R3->R1 downgrade)
    let mut e30 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let id30 = (4501, 4501, 450001);
    for j in 0..6u64 {
        e30.ingest(&ob(t0 + j * 10 * MS, Plane::Network, Tactic::ExfilC2, 6.0, id30, 950001 + j));
    }
    assert!(e30.ingest(&ob(t0 + 100 * MS, Plane::Memory, Tactic::DefenseEvasion, 4.9, id30, 950099)).response_level >= 3);
    let post30 = e30.ingest(&ob(t0 + 150 * MS, Plane::Network, Tactic::ExfilC2, 5.0, id30, 950099));
    assert!(post30.response_level >= 3);
    assert_ne!(post30.active_planes_mask & Plane::Memory.bit(), 0);

    // RC-31: Generic Kernel (e.g. fusion.major) never overwrites primary Memory plane
    let mut e31 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let id31 = (4601, 4601, 460001);
    e31.ingest(&ob(t0, Plane::Memory, Tactic::DefenseEvasion, 5.2, id31, 960001));
    e31.ingest(&ob(t0, Plane::Kernel, Tactic::Execution, 6.2, id31, 960001));
    let v31 = e31.ingest(&ob(t0 + SECOND, Plane::Kernel, Tactic::Persistence, 4.8, id31, 960002));
    assert!(v31.response_level >= 3);
    assert_ne!(v31.active_planes_mask & Plane::Memory.bit(), 0);

    // RC-32: Bare-PID 3s TTL enforced before lineage_id > 0 merge
    let mut e32 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e32.ingest(&ob(t0, Plane::Memory, Tactic::DefenseEvasion, 6.0, (70801, 0, 0), 980001));
    let v32 = e32.ingest(&ob(t0 + 3600 * SECOND, Plane::Static, Tactic::Execution, 5.4, (70801, 0, 708001), 980002));
    assert!(v32.response_level < 3);
    assert_eq!(v32.active_planes_mask & Plane::Memory.bit(), 0);
    assert!(MeshEngine::fixed_memory_bytes() <= FIXED_MEMORY_BUDGET_BYTES);
}

#[test]
fn h13_law5d_rc34_to_rc36_regressions() {
    let t0 = 120_000 * SECOND;

    // RC-34: Shared-lineage child running /usr/bin/dbus-daemon NEVER launders E_sys onto parent implant
    let mut e34 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e34.ingest(&ob(t0, Plane::Network, Tactic::ExfilC2, 3.2, (84002, 84002, 840001), 840001));
    e34.ingest(&ob(t0 + 50 * MS, Plane::Memory, Tactic::DefenseEvasion, 5.2, (84001, 84001, 840001), 840002));
    e34.register_exec_role(84002, 84002, "/usr/bin/dbus-daemon");
    e34.unregister_exec_role(84002, 84002);
    let v34 = e34.ingest(&ob(t0 + 150 * MS, Plane::Network, Tactic::ExfilC2, 5.4, (84001, 84001, 840001), 840003));
    assert!(v34.response_level >= 3);
    assert_ne!(v34.rule_id, "mesh.esys_advisory_only");

    // RC-35: Bare-PID 3s TTL enforced even after bare PID merged into a non-synthetic lineage
    let mut e35 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    e35.ingest(&ob(t0, Plane::Memory, Tactic::DefenseEvasion, 6.0, (85001, 0, 0), 850001));
    assert!(e35.ingest(&ob(t0 + 2 * SECOND, Plane::Network, Tactic::ExfilC2, 5.4, (85001, 0, 850001), 850002)).response_level >= 3);
    let recycled = e35.ingest(&ob(t0 + 3600 * SECOND, Plane::Static, Tactic::Execution, 5.4, (85001, 0, 0), 850003));
    assert!(recycled.response_level < 3);
    assert_eq!(recycled.active_planes_mask & Plane::Memory.bit(), 0);
    assert_eq!(recycled.active_planes_mask & Plane::Network.bit(), 0);

    // RC-36: Advisory zero-evidence cards are NOT primary scoring cards
    for (rule, expect) in [
        ("fusion.suspicion", false),
        ("fw.shadow", false),
        ("fusion.major", false),
        ("sensor.memory_execution", true),
        ("fw.feed", true),
        ("agent.denied", true),
    ] {
        assert_eq!(MeshEngine::is_scoring_primary_card(rule), expect);
    }
}

#[test]
fn s10_benign_role_discount_revoked_and_esys_hardening() {
    let t0 = 150_000 * SECOND;
    assert!(MeshEngine::fixed_memory_bytes() <= FIXED_MEMORY_BUDGET_BYTES);
    assert_eq!(core::mem::size_of::<PrecedenceRecord>(), 16);
    assert_eq!(core::mem::size_of::<EntityState>(), 896);

    // 1. Build/Ide/Browser/Container + Persistence immediately revokes discount -> hits R3 with 2nd plane
    for (idx, role) in [BenignRole::Build, BenignRole::Ide, BenignRole::Browser, BenignRole::Container].into_iter().enumerate() {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let id = (91_000 + idx as u32, 100, 910_000 + idx as u64);
        assert!(eng.ingest(&obr(t0, Plane::Network, Tactic::ExfilC2, 4.9, id, 10_001, role)).response_level <= 2);
        let v2 = eng.ingest(&obr(t0 + 100 * MS, Plane::Kernel, Tactic::Persistence, 4.9, id, 10_002, role));
        assert!(v2.response_level >= 3, "role={role:?} should hit R3 on Persistence revocation, got R{} (log_e={})", v2.response_level, v2.log_e_total);
    }

    // 2. Pkg + Persistence stays discounted (apt/dpkg/flatpak upgrades stay 0% FP!)
    let mut pkg_eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    let pid_pkg = (92_001, 200, 920_001);
    pkg_eng.ingest(&obr(t0, Plane::Static, Tactic::Execution, 4.4, pid_pkg, 20_001, BenignRole::Pkg));
    let pkg_v = pkg_eng.ingest(&obr(t0 + 100 * MS, Plane::Kernel, Tactic::Persistence, 4.4, pid_pkg, 20_002, BenignRole::Pkg));
    assert!(pkg_v.response_level <= 2, "Pkg persistence upgrade must remain <= R2, got R{}", pkg_v.response_level);

    // 3. Corroborated Credential + ExfilC2 (including Pkg!) revokes discount in BOTH orderings
    for reverse in [false, true] {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let id = (93_001, 300, 930_001);
        let obs_cred = obr(if reverse { t0 + 100 * MS } else { t0 }, Plane::Kernel, Tactic::Credential, 5.0, id, 30_001, BenignRole::Pkg);
        let obs_exfil = obr(if reverse { t0 } else { t0 + 100 * MS }, Plane::Network, Tactic::ExfilC2, 5.0, id, 30_002, BenignRole::Pkg);
        let v = if reverse { eng.ingest(&obs_exfil); eng.ingest(&obs_cred) } else { eng.ingest(&obs_cred); eng.ingest(&obs_exfil) };
        assert!(v.response_level >= 3, "Cred+ExfilC2 (reverse={reverse}) must hit R3");
    }

    // 4. Re-exec MUST NOT clear discount_revoked (strictly monotonic per entity lifecycle, RC-03)
    let mut r_eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    r_eng.register_exec_role(94_001, 400, "/usr/bin/cargo");
    r_eng.ingest(&ob(t0, Plane::Kernel, Tactic::Persistence, 4.5, (94_001, 400, 940_001), 40_001));
    r_eng.register_exec_role(94_001, 400, "/usr/bin/cargo");
    assert!(r_eng.ingest(&ob(t0 + 168 * HOUR, Plane::Network, Tactic::ExfilC2, 4.0, (94_001, 400, 940_001), 40_002)).response_level >= 1);

    // 5. merge_entity_into does NOT propagate esys_protected across mismatched PID/start_ns,
    //    and DOES propagate discount_revoked.
    let mut src = EntityState::new(1, t0);
    (src.last_pid, src.last_start_ns, src.esys_protected, src.discount_revoked) = (100, 1000, true, true);
    let mut dst_mismatch = EntityState::new(2, t0);
    (dst_mismatch.last_pid, dst_mismatch.last_start_ns) = (200, 2000);
    MeshEngine::merge_entity_into(&src, &mut dst_mismatch, t0);
    assert!(!dst_mismatch.esys_protected && dst_mismatch.discount_revoked);
    let mut dst_match = EntityState::new(3, t0);
    (dst_match.last_pid, dst_match.last_start_ns) = (100, 1000);
    MeshEngine::merge_entity_into(&src, &mut dst_match, t0);
    assert!(dst_match.esys_protected && dst_match.discount_revoked);
}

#[test]
fn s10_ingest_wall_decision_and_untrusted_esys_strip() {
    const NS_SEC: u64 = 1_000_000_000;
    let t0 = 600 * NS_SEC;
    let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);

    // 1. Anti-echo: mesh-originated wall cues never loop back into Mesh.
    for rule in ["wall.mesh_egress_hold", "wall.mesh_egress_scrutiny"] {
        assert!(eng.ingest_wall_decision(rule, 5001, 10, 5001, t0, None, None).is_none());
    }
    // 2. Solo wall.agentic_turn_taking stays advisory (<= R1) so benign AI CLIs never sever.
    let Some(v_solo) = eng.ingest_wall_decision("wall.agentic_turn_taking", 5002, 20, 5002, t0, Some(4.0), None) else {
        panic!("turn-taking decision should ingest");
    };
    assert!(v_solo.response_level <= 1, "solo turn-taking must stay <= R1");

    // 3. Corroborated with an orthogonal Kernel credential event -> R3!
    let v_corr = eng.ingest(&MeshObservation {
        independent_physical: true,
        ..ob(t0 + NS_SEC, Plane::Kernel, Tactic::Credential, 5.0, (5002, 20, 5002), 0x5002_0001)
    });
    assert!(v_corr.response_level >= 3, "turn-taking + Kernel cred must reach >= R3");

    // 4. Third-plane compromise on BenignRole::Build with wall.agentic_turn_taking (e >= 3.5).
    let mut eng3 = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
    let id3 = (5003, 30, 5003);
    eng3.register_exec_role(5003, 30, "/usr/bin/cargo");
    eng3.ingest(&ob(t0, Plane::Static, Tactic::Execution, 4.0, id3, 0x5003_0001));
    eng3.ingest(&ob(t0 + NS_SEC, Plane::Memory, Tactic::DefenseEvasion, 4.2, id3, 0x5003_0002));
    let Some(v_3p) = eng3.ingest_wall_decision("wall.agentic_turn_taking", 5003, 30, 5003, t0 + 2 * NS_SEC, Some(4.0), None) else {
        panic!("turn-taking 3rd plane");
    };
    assert!(v_3p.response_level >= 3, "3rd-plane turn-taking must trip R3 on Build role");

    // 5. Untrusted inline BenignRole::Esys is stripped for non-PID-1 unverified actors.
    let mut eng_u = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
    let id_u = (5004, 40, 5004);
    eng_u.ingest_untrusted_observation(&obr(t0, Plane::Kernel, Tactic::Credential, 5.5, id_u, 0x5004_0001, BenignRole::Esys));
    let v_u = eng_u.ingest_untrusted_observation(&obr(t0 + NS_SEC, Plane::Network, Tactic::ExfilC2, 5.5, id_u, 0x5004_0002, BenignRole::Esys));
    assert_ne!(v_u.rule_id, "mesh.esys_advisory_only");
    assert!(v_u.response_level >= 3);
}

#[test]
fn h8_wave_c_rc02_rc03_rc04_regressions() {
    let t0 = 200_000 * SECOND;
    assert_eq!(core::mem::size_of::<PrecedenceRecord>(), 16);
    assert_eq!(core::mem::size_of::<EntityState>(), 896);
    assert!(MeshEngine::fixed_memory_bytes() <= FIXED_MEMORY_BUDGET_BYTES);

    // 1. RC-02: Split-brain lineage fusion (Graph::serial=1 vs start^(pid<<32)) in BOTH orders
    for wall_first in [false, true] {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
        let (pid, start, fusion_lin) = (51_234u32, 88_000_000_000u64, 1u64);
        let wall_lin = start ^ (u64::from(pid) << 32);
        let o_host = ob(if wall_first { t0 + SECOND } else { t0 }, Plane::Kernel, Tactic::Credential, 5.0, (pid, start, fusion_lin), 701);
        let o_wall = ob(if wall_first { t0 } else { t0 + SECOND }, Plane::Network, Tactic::ExfilC2, 4.0, (pid, start, wall_lin), 702);
        let (v1, v2) = if wall_first { (eng.ingest(&o_wall), eng.ingest(&o_host)) } else { (eng.ingest(&o_host), eng.ingest(&o_wall)) };
        assert!(v1.response_level <= 2);
        assert!(v2.response_level >= 3, "RC-02 split-brain must fuse to >= R3 (wall_first={wall_first}), got R{}", v2.response_level);
        // Recycled PID (different start_ns) and different PID must NEVER fuse
        assert!(eng.ingest(&ob(t0 + 2 * SECOND, Plane::Static, Tactic::Execution, 4.0, (pid, start + 1_000_000, 2), 703)).response_level < 3);
        assert!(eng.ingest(&ob(t0 + 3 * SECOND, Plane::Static, Tactic::Execution, 4.0, (pid + 1, start, 3), 704)).response_level < 3);
    }

    // RC-02: ingest_wall_decision preserves exact mapped tactics (cloud_metadata -> Credential, etc.)
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
        for (rule, pid, lin) in [
            ("wall.cloud_metadata", 52_001, 77_001),
            ("wall.private_network_fanout", 52_002, 77_002),
            ("wall.ssh_on_web", 52_003, 77_003),
        ] {
            assert!(eng.ingest_wall_decision(rule, pid, 77_000, lin, t0, None, None).is_some());
        }
        let v_corr = eng.ingest(&ob(t0 + SECOND, Plane::Kernel, Tactic::ExfilC2, 5.0, (52_001, 77_000, 77_001), 520_011));
        assert!(v_corr.response_level >= 3 && v_corr.tactic_count >= 2);
    }

    // 2. RC-03 / RT09: Compromised R3 PID calling execve("/usr/bin/dbus-daemon") stays non-E_sys
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let id = (41_009, 900_000, 0x9090_0001u64);
        eng.ingest(&ob(t0, Plane::Kernel, Tactic::Credential, 6.0, id, 101));
        assert!(eng.ingest(&ob(t0 + SECOND, Plane::Network, Tactic::ExfilC2, 6.0, id, 102)).response_level >= 3);
        eng.register_exec_role(id.0, id.1, "/usr/bin/dbus-daemon");
        let v_post = eng.ingest(&ob(t0 + 2 * SECOND, Plane::Static, Tactic::Persistence, 9.0, id, 103));
        assert!(v_post.response_level >= 3 && v_post.rule_id != "mesh.esys_advisory_only");
    }

    // 3. RC-03 / RT10: Re-execing /usr/bin/git MUST NOT clear discount_revoked
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let id = (41_010, 910_000, 0x9090_0002u64);
        eng.register_exec_role(id.0, id.1, "/usr/bin/cargo");
        eng.ingest(&ob(t0, Plane::Kernel, Tactic::Credential, 8.0, id, 201));
        assert!(eng.ingest(&ob(t0 + SECOND, Plane::Network, Tactic::ExfilC2, 5.0, id, 202)).response_level >= 3);
        eng.register_exec_role(id.0, id.1, "/usr/bin/git");
        assert!(eng.latch.get(&id.2).or_else(|| eng.cold.get(&id.2)).is_some_and(|e| e.discount_revoked));
    }

    // 4. RC-03 / RT11: Benign child PID spawn in shared lineage MUST NOT clear discount_revoked
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let lin = 0x9090_0003u64;
        eng.register_exec_role(41_011, 920_000, "/usr/bin/firefox");
        eng.ingest(&ob(t0, Plane::Kernel, Tactic::Credential, 8.0, (41_011, 920_000, lin), 301));
        eng.ingest(&ob(t0 + SECOND, Plane::Network, Tactic::ExfilC2, 5.0, (41_011, 920_000, lin), 302));
        eng.ingest(&obr(t0 + 2 * SECOND, Plane::Kernel, Tactic::Execution, 2.0, (41_012, 920_500, lin), 303, BenignRole::Build));
        assert!(eng.latch.get(&lin).or_else(|| eng.cold.get(&lin)).is_some_and(|e| e.discount_revoked));
    }

    // 5. RC-04 / RT12: Backup, PwdMgr, Gaming, Server revoke discounts on Cred+Exfil & Persist+Exfil
    for (idx, role) in [BenignRole::Backup, BenignRole::PwdMgr, BenignRole::Gaming, BenignRole::Server].into_iter().enumerate() {
        for tac in [Tactic::Credential, Tactic::Persistence] {
            let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let id = (42_000 + idx as u32, 930_000 + idx as u64, 0x9090_1000 + idx as u64);
            eng.ingest(&obr(t0, Plane::Kernel, tac, 8.0, id, 401, role));
            let v = eng.ingest(&obr(t0 + SECOND, Plane::Network, Tactic::ExfilC2, 8.0, id, 402, role));
            assert!(v.response_level >= 3, "RC-04 role={role:?} tac={tac:?} must hit >= R3, got R{}", v.response_level);
        }
    }

    // 6. RC-04 / RT13: Browser Cred(8.0) + wall ExfilC2(3.4 / 3.2) revokes discount -> >= R3
    for exfil_e in [3.6_f64, 3.4, 3.2] {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let id = (43_013, 940_000, 0x9090_2001);
        eng.register_exec_role(id.0, id.1, "/usr/bin/firefox");
        eng.ingest(&ob(t0, Plane::Kernel, Tactic::Credential, 8.0, id, 501));
        let v = eng.ingest(&ob(t0 + SECOND, Plane::Network, Tactic::ExfilC2, exfil_e, id, 502));
        assert!(v.response_level >= 3, "RC-04 Browser Cred+Exfil({exfil_e}) must hit >= R3, got R{}", v.response_level);
    }

    // 7. Benign twins RT34 (Browser JIT+HTTPS), RT35 (Build cargo), RT36 (PID 1 E_sys) -> 0 FP
    let mut b34 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    b34.register_exec_role(60_034, 700_000, "/usr/bin/firefox");
    b34.ingest(&ob(t0, Plane::Memory, Tactic::DefenseEvasion, 3.5, (60_034, 700_000, 0xBEEF_0034), 801));
    assert!(b34.ingest(&ob(t0 + SECOND, Plane::Network, Tactic::ExfilC2, 2.5, (60_034, 700_000, 0xBEEF_0034), 802)).response_level <= 2);

    let mut b35 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
    b35.register_exec_role(60_035, 701_000, "/usr/bin/cargo");
    b35.ingest(&ob(t0, Plane::Kernel, Tactic::Execution, 2.4, (60_035, 701_000, 0xBEEF_0035), 811));
    assert!(b35.ingest(&ob(t0 + SECOND, Plane::Network, Tactic::ExfilC2, 2.2, (60_035, 701_000, 0xBEEF_0035), 812)).response_level <= 1);
}
