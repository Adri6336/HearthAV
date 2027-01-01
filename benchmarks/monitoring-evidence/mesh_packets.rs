// SPDX-License-Identifier: GPL-2.0-only
//! Loaded only into a temporary copy of hearthd by mesh_packets.py.
use super::*;
use hearth_fusion::mesh::{CueKind, EdgeKind, MeshPower, MAX_COLD_ENTITIES};

fn mixed_observations(token: MeshObservation, power: MeshPower, tracked: u32) {
    let mut mixed = MeshEngine::new(MeshMode::Adaptive, power);
    let mut control = MeshEngine::new(MeshMode::Adaptive, power);
    let first = |i: u32| MeshObservation {
        ts_ns: token.ts_ns,
        pid: 6512 + i,
        start_ns: token.ts_ns - 200,
        lineage_id: 127 + u64::from(i),
        plane: Plane::Kernel,
        tactic: Tactic::Execution,
        e_value: 2.0,
        ..MeshObservation::default()
    };
    // Mix clients arriving before and after the shared limit is reached.
    for i in 0..tracked {
        let expected = control.ingest(&first(i));
        assert_ne!(expected.active_planes_mask & Plane::Kernel.bit(), 0);
        assert_eq!(expected.response_level, 0);
        assert_eq!(mixed.ingest(&first(i)).active_planes_mask, expected.active_planes_mask);
        for j in 0..32 {
            let id = 1 + u64::from(32 * i + j);
            let mut obs = token;
            obs.cause_key = 1000 + id;
            if obs.plane == Plane::Static {
                obs.artifact_ino = id;
            } else {
                obs.peer_hash = id;
            }
            assert!(mixed.ingest_untrusted_observation(&obs).cues.is_empty());
            assert!(mixed.stats().cold_entities <= MAX_COLD_ENTITIES);
        }
    }
    assert_eq!(control.stats().cold_entities, tracked as usize);
    assert_eq!(mixed.stats().cold_entities, MAX_COLD_ENTITIES);
    assert_eq!(mixed.stats().latch_entities, 0);
    for i in 0..tracked {
        let follow_up = MeshObservation {
            ts_ns: token.ts_ns + 1,
            plane: Plane::Network,
            cause_key: 4,
            ..first(i)
        };
        let expected = control.ingest(&follow_up);
        let actual = mixed.ingest(&follow_up);
        assert_ne!(expected.active_planes_mask & Plane::Kernel.bit(), 0);
        assert_eq!(actual.active_planes_mask, expected.active_planes_mask);
        assert_eq!(actual.response_level, expected.response_level);
        assert_eq!(actual.log_e_total, expected.log_e_total);
    }
}

#[test]
fn desktop_packets() {
    let frames: [(&[u8], Plane, Tactic, f64); 3] = [
        (include_bytes!("desktop0.json"), Plane::Static, Tactic::Execution, 2.8),
        (include_bytes!("desktop1.json"), Plane::Static, Tactic::DefenseEvasion, 4.8),
        (include_bytes!("desktop2.json"), Plane::Intent, Tactic::InitialAccess, 5.0),
    ];
    let ts = 120_000_000_000;
    for (data, plane, tactic, score) in frames {
        let obs = parse_mesh_obs(data, ts).expect("real Python frame");
        assert_eq!((obs.plane, obs.tactic, obs.e_value), (plane, tactic, score));
        assert_eq!((obs.pid, obs.start_ns, obs.lineage_id), (0, 0, 0));
        assert_eq!((obs.ts_ns, obs.session_key, obs.taint_flags, obs.cue_seq), (ts, 0, 0, 0));
        assert!(!obs.verified_trap && !obs.hard_invariant && !obs.out_of_envelope);
        assert!(obs.independent_physical && obs.cause_key != 0);
        assert_eq!(obs.peer_hash != 0, plane == Plane::Intent);
        assert_eq!(obs.artifact_ino != 0, plane == Plane::Static);
        assert!(verify_obs_owner_with(&obs, 1000, |_, _| false, |_, _, _, _| false));
        if plane == Plane::Static {
            assert_eq!((obs.epistemic_u, obs.dissonance), (0.9, 0.6));
        }
        for power in [MeshPower::AcPower, MeshPower::Battery] {
            mixed_observations(obs, power, 16);
            mixed_observations(obs, power, MAX_COLD_ENTITIES as u32);
        }
        for mode in [MeshMode::Adaptive, MeshMode::Strict] {
            for power in [MeshPower::AcPower, MeshPower::Battery] {
                let mut engine = MeshEngine::new(mode, power);
                for _ in 0..16 {
                    let verdict = engine.ingest_untrusted_observation(&obs);
                    assert!(!verdict.skipped_fastpath && !verdict.learning_frozen);
                    assert!(verdict.cues.is_empty() && verdict.response_level < 3);
                }
                assert_eq!((engine.stats().cues_emitted, engine.stats().cues_clamped), (0, 0));
                assert_eq!(engine.stats().latch_entities, 0);
                assert_eq!(engine.stats().cold_entities, 1);
            }
        }
        if tactic == Tactic::Execution {
            // A numeric match to a daemon inode is not a shared file identity.
            let reader = MeshObservation {
                ts_ns: ts + 1,
                pid: 6512,
                start_ns: ts - 200,
                lineage_id: 127,
                plane: Plane::Kernel,
                tactic: Tactic::Execution,
                e_value: 3.0,
                edge_kind: EdgeKind::FileRead,
                artifact_ino: obs.artifact_ino,
                ..MeshObservation::default()
            };
            for trusted in [false, true] {
                let mut engine = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
                if trusted {
                    engine.ingest(&obs);
                } else {
                    engine.ingest_untrusted_observation(&obs);
                }
                let result = engine.ingest(&reader);
                assert_eq!(result.active_planes_mask & Plane::Static.bit() != 0, trusted);
            }
            let mut positive = MeshEngine::new(MeshMode::Strict, MeshPower::AcPower);
            let mut targeted = obs;
            targeted.pid = 4321;
            targeted.start_ns = ts - 100;
            assert!(!verify_obs_owner_with(&targeted, 1000, |_, _| false, |_, _, _, _| false));
            assert!(verify_obs_owner_with(&targeted, 1000, |_, _| true, |_, _, _, _| false));
            let verdict = positive.ingest_untrusted_observation(&targeted);
            assert!(verdict.cues.iter().any(|c| c.kind == CueKind::DeepProbe && c.target_pid == 4321));
        }
    }
    let legacy = br#"{"kind":"mesh.obs","plane":"static","tactic":"execution","e":2.8,"ino":3}"#;
    assert!(parse_mesh_obs(legacy, ts).is_none());
    let mut too_long = frames[0].0.to_vec();
    too_long.resize(513, b' ');
    assert!(parse_mesh_obs(&too_long, ts).is_none());

    // All PID-less untrusted planes must stay isolated, never touch latch/cold,
    // never freeze learning, and never corrupt trusted XDP peer entities.
    let mut isolated = MeshEngine::new(MeshMode::Strict, MeshPower::AcPower);
    let xdp_verdict = isolated.ingest_xdp_verdict(99, ts, 5.0, 1);
    assert_eq!(xdp_verdict.active_planes_mask & Plane::Network.bit(), Plane::Network.bit());
    let base_latch = isolated.stats().latch_entities;
    for (plane, tactic, verified_trap, hard_invariant) in [
        (Plane::Deception, Tactic::Impact, true, true),
        (Plane::Immune, Tactic::Execution, false, false),
        (Plane::Network, Tactic::ExfilC2, false, false),
        (Plane::Integrity, Tactic::DefenseEvasion, false, true),
    ] {
        let obs = MeshObservation {
            ts_ns: ts + 1,
            plane,
            tactic,
            e_value: 50.0,
            peer_hash: 99,
            artifact_ino: 77,
            verified_trap,
            hard_invariant,
            telemetry_loss: true,
            ..MeshObservation::default()
        };
        let v = isolated.ingest_untrusted_observation(&obs);
        assert!(v.cues.is_empty(), "PID-less {:?} leaked a cue", plane);
        assert!(!v.learning_frozen, "untrusted {:?} froze learning", plane);
        assert_eq!(isolated.stats().latch_entities, base_latch);
    }
    let after_xdp = isolated.ingest_xdp_verdict(99, ts + 2, 2.0, 2);
    assert_eq!(after_xdp.active_planes_mask, Plane::Network.bit());
    let spoof_session = br#"{"type_tag":"mesh-obs","plane":2,"tactic":5,"e_value":4.0,"pid":42,"session_key":99999}"#;
    assert_eq!(parse_mesh_obs(spoof_session, ts).unwrap().session_key, 0);
}
