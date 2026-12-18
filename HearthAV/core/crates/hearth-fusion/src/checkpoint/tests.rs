// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use crate::scorer::FactorizedEvent;
use std::{
    os::unix::fs::{symlink, PermissionsExt},
    sync::{atomic::AtomicBool, Arc},
};

const UID: u32 = 1000;
const NOW: u64 = 1_800_000_000;
const KEY: [u8; 32] = [19; 32];

fn trust() -> String {
    format!("{} {}", public_key(&KEY).unwrap(), NOW - 10)
}

fn fixture() -> (tempfile::TempDir, Store, Pipeline) {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = Store::open(dir.path(), &KEY, &trust()).unwrap();
    let mut pipeline = Pipeline::default();
    let mut learner = Learner::new(Box::<HierarchicalMarkovScorer>::default());
    let clean = Arc::new(AtomicBool::new(false));
    let first = FactorizedEvent::default();
    learner.observe(1, first, &clean, false);
    learner.observe(1 + DAY * hearth_abi::SECOND, first, &clean, false);
    assert_eq!(learner.committed, 1);
    pipeline.learners.insert(UID, learner);
    (dir, store, pipeline)
}

#[test]
fn pin_floor_and_private_directory_required() {
    let (dir, _store, _pipeline) = fixture();
    for seed in [&KEY[..31], &[0; 32][..], &[5; 32][..]] {
        assert!(Store::open(dir.path(), seed, &trust()).is_err());
    }
    for text in ["", "a 0", "0", "1 {}", &format!("{} extra", trust())] {
        assert!(Store::open(dir.path(), &KEY, text).is_err());
    }
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Store::open(dir.path(), &KEY, &trust()).is_err());
}

#[test]
fn restore_counts_and_calibration_without_cross_boot_observations() {
    let (dir, store, pipeline) = fixture();
    let mut empty = Pipeline::default();
    assert!(!store.restore(&mut empty, UID, NOW).unwrap());
    assert!(!store.save(&empty, UID, NOW).unwrap());
    assert!(!store.path(UID).exists());
    assert!(!store.save(&pipeline, UID, NOW).unwrap());
    let saved = fs::read(store.path(UID)).unwrap();
    assert_eq!(fs::metadata(store.path(UID)).unwrap().mode() & 0o777, 0o600);
    let restart = Store::open(dir.path(), &KEY, &trust()).unwrap();
    assert!(restart.restore(&mut empty, UID, NOW + 1).unwrap());
    let source = &pipeline.learners[&UID];
    let target = &empty.learners[&UID];
    assert_eq!(
        source.model.export_checkpoint().unwrap(),
        target.model.export_checkpoint().unwrap()
    );
    assert_eq!(source.calibrator.windows(), target.calibrator.windows());
    assert_eq!(source.committed, target.committed);
    assert!(target.recent.is_empty());
    assert!(!restart.save(&empty, UID, NOW + 2).unwrap());
    assert_eq!(fs::read(store.path(UID)).unwrap(), saved);
    assert!(restart.restore(&mut empty, UID, NOW + 1).is_err());
}

#[test]
fn corruption_substitution_and_replay_never_replace_state() {
    let (dir, store, mut pipeline) = fixture();
    store.save(&pipeline, UID, NOW).unwrap();
    let path = store.path(UID);
    let data = fs::read(&path).unwrap();
    let rejected = |uid, now| {
        let mut p = Pipeline::default();
        assert!(store.restore(&mut p, uid, now).is_err());
        assert!(p.learners.is_empty());
    };
    rejected(UID, NOW - 1);
    rejected(UID, NOW + MAX_AGE + 1);
    let newer = Store::open(
        dir.path(),
        &KEY,
        &format!("{} {}", public_key(&KEY).unwrap(), NOW + 1),
    )
    .unwrap();
    assert!(newer
        .restore(&mut Pipeline::default(), UID, NOW + 2)
        .is_err());
    fs::copy(&path, store.path(UID + 1)).unwrap();
    rejected(UID + 1, NOW);
    for offset in [0, 64, data.len() - 1] {
        let mut forged = data.clone();
        forged[offset] ^= 1;
        fs::write(&path, &forged).unwrap();
        rejected(UID, NOW);
        assert!(store.save(&pipeline, UID, NOW + 1).is_err());
        assert_eq!(fs::read(&path).unwrap(), forged);
    }
    for n in [0, 63, 64, data.len() - 1] {
        fs::write(&path, &data[..n]).unwrap();
        rejected(UID, NOW);
    }
    fs::write(&path, &data).unwrap();
    let user = pipeline.learners.get_mut(&UID).unwrap();
    user.observe(
        1 + 2 * DAY * hearth_abi::SECOND,
        FactorizedEvent::default(),
        &Arc::new(AtomicBool::new(false)),
        false,
    );
    store.save(&pipeline, UID, NOW + 60).unwrap();
    fs::write(&path, &data).unwrap();
    rejected(UID, NOW + 60);
    fs::remove_file(&path).unwrap();
    rejected(UID, NOW + 60);
    symlink(store.path(UID + 1), path).unwrap();
    rejected(UID, NOW + 60);
}

#[test]
fn frozen_reference_rotates_and_warns_only_on_repeated_rising_drift() {
    let (_dir, store, mut pipeline) = fixture();
    store.save(&pipeline, UID, NOW).unwrap();
    let event = FactorizedEvent {
        actor_role: 1,
        action_verb: 3,
        target_class: 1,
        ..Default::default()
    };
    // At least 32 new observations on distinct days. Compare real before/after
    // likelihoods to the signed frozen state, not supplied drift values.
    for day in 1..=3 {
        let user = pipeline.learners.get_mut(&UID).unwrap();
        for _ in 0..(if day < 3 { 32 } else { 64 }) {
            user.model.commit_clean_batch(&[(event, 1)]);
            user.committed += 1;
            if user.recent.len() == 64 {
                user.recent.pop_front();
            }
            user.recent.push_back((user.committed, event));
        }
        let now = NOW + DAY * day;
        let result = store.save(&pipeline, UID, now).unwrap();
        assert_eq!(result, day == 3);
        assert!(!store.save(&pipeline, UID, now).unwrap());
    }
    for day in 4..=90 {
        let user = pipeline.learners.get_mut(&UID).unwrap();
        user.committed += 1;
        user.model.commit_clean_batch(&[(event, 1)]);
        assert!(!store.save(&pipeline, UID, NOW + day * DAY).unwrap());
    }
    let latest = store
        .read(UID, NOW + 90 * DAY, &mut HashMap::new())
        .unwrap()
        .unwrap();
    assert_eq!(
        latest.state.anchors.map(|a| a.born),
        [NOW + 84 * DAY, NOW + 90 * DAY, NOW + 90 * DAY]
    );
}

#[test]
fn grace_skips_drift_sampling_and_unapproved_observations_stay_volatile() {
    let mut user = Learner::new(Box::<HierarchicalMarkovScorer>::default());
    let clean = Arc::new(AtomicBool::new(false));
    user.observe(1, FactorizedEvent::default(), &clean, true);
    user.observe(
        1 + DAY * hearth_abi::SECOND,
        FactorizedEvent::default(),
        &clean,
        false,
    );
    assert_eq!(user.committed, 1);
    assert!(user.recent.is_empty());
}

#[test]
fn boundary_restore_and_expiry_archive_without_overwriting_evidence() {
    let (dir, store, pipeline) = fixture();
    store.save(&pipeline, UID, NOW).unwrap();
    let active = store.path(UID);
    let old = fs::read(&active).unwrap();
    let expired = NOW + MAX_AGE + 1;
    let mut cold = Pipeline::default();
    assert_eq!(
        store
            .restore_or_archive(&mut Pipeline::default(), UID, expired - 1)
            .unwrap(),
        Restore::Restored
    );
    assert!(store.restore(&mut cold, UID, expired).is_err());
    assert!(store.save(&pipeline, UID, expired).is_err());
    assert_eq!(fs::read(&active).unwrap(), old);
    let slot = |i| {
        dir.path()
            .join(format!("learning-{UID}.expired-{i}.signed"))
    };
    fs::write(slot(0), b"retained").unwrap();
    symlink(&active, slot(1)).unwrap();
    let restart = Store::open(dir.path(), &KEY, &trust()).unwrap();
    assert_eq!(
        restart.restore_or_archive(&mut cold, UID, expired).unwrap(),
        Restore::Expired
    );
    assert!(cold.learners.is_empty());
    assert!(!active.exists());
    assert_eq!(fs::read(slot(0)).unwrap(), b"retained");
    assert!(slot(1).is_symlink());
    assert_eq!(fs::read(slot(2)).unwrap(), old);
    assert_eq!(fs::metadata(slot(2)).unwrap().mode() & 0o777, 0o600);
    assert_eq!(
        restart
            .restore_or_archive(&mut cold, UID, expired + 1)
            .unwrap(),
        Restore::Missing
    );
    restart.save(&cold, UID, expired + 2).unwrap();
    assert!(!active.exists());

    // A replacement that reappears before the first clean save is suspect.
    fs::copy(slot(2), &active).unwrap();
    assert!(restart.save(&pipeline, UID, expired + DAY).is_err());
    assert!(restart
        .restore_or_archive(&mut cold, UID, expired + DAY)
        .is_err());
    assert_eq!(fs::read(&active).unwrap(), old);
    assert!(!slot(3).exists());
}

#[test]
fn idle_expiry_cold_resets_only_one_user_and_resumes_after_clean_learning() {
    let (dir, store, mut pipeline) = fixture();
    let expired = NOW + 10 * DAY;
    store.save(&pipeline, UID, NOW).unwrap();
    let old = fs::read(store.path(UID)).unwrap();
    let other = UID + 1;
    let mut unrelated = Learner::new(Box::<HierarchicalMarkovScorer>::default());
    unrelated.committed = 7;
    pipeline.learners.insert(other, unrelated);
    let snapshot = Snapshot::capture(&pipeline, UID).unwrap().unwrap();
    assert_eq!(
        store.maintain(snapshot, expired).unwrap(),
        Maintenance::Expired
    );
    pipeline.restart_learning(UID);
    assert_eq!(pipeline.learners[&other].committed, 7);
    assert!(Snapshot::capture(&pipeline, UID).unwrap().is_none());
    let learner = pipeline.learners.get_mut(&UID).unwrap();
    let clean = Arc::new(AtomicBool::new(false));
    let event = FactorizedEvent {
        actor_role: 5,
        ..Default::default()
    };
    learner.observe(1, event, &clean, false);
    assert_eq!(learner.committed, 0);
    learner.observe(1 + DAY * hearth_abi::SECOND, event, &clean, false);
    assert_eq!(learner.committed, 1);
    let snapshot = Snapshot::capture(&pipeline, UID).unwrap().unwrap();
    assert_eq!(
        store.maintain(snapshot, expired + DAY).unwrap(),
        Maintenance::Complete { drift: false }
    );
    let verified = store
        .read(UID, expired + DAY, &mut HashMap::new())
        .unwrap()
        .unwrap();
    assert_eq!(verified.state.saved, expired + DAY);
    assert_eq!(verified.state.committed, 1);
    assert!(verified
        .state
        .anchors
        .iter()
        .all(|anchor| anchor.born == expired + DAY));
    assert_eq!(
        fs::read(dir.path().join("learning-1000.expired-0.signed")).unwrap(),
        old
    );
    let restart = Store::open(dir.path(), &KEY, &trust()).unwrap();
    assert_eq!(
        restart
            .restore_or_archive(&mut Pipeline::default(), UID, expired + DAY)
            .unwrap(),
        Restore::Restored
    );
}

#[test]
fn archive_capacity_and_private_directory_changes_pause_writes() {
    let (dir, store, pipeline) = fixture();
    let now = NOW + MAX_AGE + 1;
    store.save(&pipeline, UID, NOW).unwrap();
    let old = fs::read(store.path(UID)).unwrap();
    let mut cold = Pipeline::default();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(store.restore_or_archive(&mut cold, UID, now).is_err());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    for i in 0..ARCHIVE_SLOTS {
        fs::write(
            dir.path()
                .join(format!("learning-{UID}.expired-{i}.signed")),
            b"reserved",
        )
        .unwrap();
    }
    let error = store.restore_or_archive(&mut cold, UID, now).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(store.path(UID)).unwrap(), old);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), ARCHIVE_SLOTS + 1);
    assert!(cold.learners.is_empty());
}

#[test]
fn old_corruption_credential_change_and_changed_floor_are_never_expiry() {
    let (dir, store, pipeline) = fixture();
    store.save(&pipeline, UID, NOW).unwrap();
    let path = store.path(UID);
    let old = fs::read(&path).unwrap();
    let expired = NOW + MAX_AGE + 1;
    let verify = |uid: u32, seed: &[u8], floor: u64, now: u64| {
        let pin = format!("{} {floor}", public_key(seed).unwrap());
        let restart = Store::open(dir.path(), seed, &pin).unwrap();
        let before = fs::read(restart.path(uid)).unwrap();
        let mut cold = Pipeline::default();
        assert_eq!(
            restart
                .restore_or_archive(&mut cold, uid, now)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(cold.learners.is_empty());
        assert_eq!(fs::read(restart.path(uid)).unwrap(), before);
        assert!(!dir
            .path()
            .join(format!("learning-{uid}.expired-0.signed"))
            .exists());
    };
    verify(UID, &[33; 32], NOW - 1, expired);
    verify(UID, &KEY, NOW + 1, expired);
    verify(UID, &KEY, NOW - 2, NOW - 1);
    fs::copy(&path, store.path(UID + 1)).unwrap();
    verify(UID + 1, &KEY, NOW - 1, expired);
    let mut corrupt = old;
    corrupt[0] ^= 1;
    fs::write(&path, corrupt).unwrap();
    verify(UID, &KEY, NOW - 1, expired);
    let snapshot = Snapshot::capture(&pipeline, UID).unwrap().unwrap();
    assert_eq!(
        store.maintain(snapshot, expired).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn verified_seven_table_history_is_archived_before_learning_again() {
    let (dir, store, pipeline) = fixture();
    store.save(&pipeline, UID, NOW).unwrap();
    let path = store.path(UID);
    let data = fs::read(&path).unwrap();
    let mut state: State = serde_json::from_slice(&data[64 + DOMAIN.len()..]).unwrap();
    let current = hex::decode(&state.model).unwrap();
    assert!(current.starts_with(b"HMM2"));
    let mut legacy = b"HMM1".to_vec();
    for entry in current[4..].chunks_exact(16) {
        if entry[5] < 7 {
            legacy.extend_from_slice(entry);
        }
    }
    state.model = hex::encode(legacy);
    for anchor in &mut state.anchors {
        anchor.model.clone_from(&state.model);
    }
    let mut signed = DOMAIN.to_vec();
    serde_json::to_writer(&mut signed, &state).unwrap();
    let mut evidence = store.key.sign(&signed).to_bytes().to_vec();
    evidence.extend(signed);
    fs::write(&path, &evidence).unwrap();
    let restart = Store::open(dir.path(), &KEY, &trust()).unwrap();
    let mut cold = Pipeline::default();
    assert_eq!(
        restart.restore_or_archive(&mut cold, UID, NOW + 1).unwrap(),
        Restore::Expired
    );
    assert!(cold.learners.is_empty());
    assert_eq!(
        fs::read(dir.path().join("learning-1000.expired-0.signed")).unwrap(),
        evidence
    );
    restart.save(&pipeline, UID, NOW + 2).unwrap();
    assert!(restart.restore(&mut cold, UID, NOW + 3).unwrap());
}

#[test]
fn pruning_after_a_small_first_anchor_does_not_invalidate_it() {
    let (dir, store, mut pipeline) = fixture();
    store.save(&pipeline, UID, NOW).unwrap();
    let learner = pipeline.learners.get_mut(&UID).unwrap();
    for role in 1..=640 {
        learner.model.commit_clean_batch(&[(
            FactorizedEvent {
                actor_role: role,
                parent_role: role,
                ..FactorizedEvent::default()
            },
            1,
        )]);
        learner.committed += 1;
    }
    store.save(&pipeline, UID, NOW + 1).unwrap();
    let restart = Store::open(dir.path(), &KEY, &trust()).unwrap();
    assert!(restart
        .restore(&mut Pipeline::default(), UID, NOW + 2)
        .unwrap());
}

#[test]
fn signed_but_inconsistent_expired_drift_anchors_are_preserved_for_review() {
    let (dir, store, pipeline) = fixture();
    store.save(&pipeline, UID, NOW).unwrap();
    let file = store.path(UID);
    let old = fs::read(&file).unwrap();
    let signed = |state: &State| {
        let mut encoded = DOMAIN.to_vec();
        serde_json::to_writer(&mut encoded, state).unwrap();
        let mut bytes = store.key.sign(&encoded).to_bytes().to_vec();
        bytes.extend_from_slice(&encoded);
        bytes
    };
    for case in 0..8 {
        let mut state: State = serde_json::from_slice(&old[64 + DOMAIN.len()..]).unwrap();
        let anchor = &mut state.anchors[1];
        match case {
            0 => anchor.model = "00".into(),
            1 => anchor.model = "invalid".into(),
            2 => anchor.through = 0,
            3 => anchor.through += 1,
            4 => anchor.compared += 1,
            5 => anchor.streak = 1,
            6 => anchor.previous = -1.,
            _ => {
                let mut other = HierarchicalMarkovScorer::default();
                other.commit_clean_batch(&[(
                    FactorizedEvent {
                        actor_role: 7,
                        ..Default::default()
                    },
                    1,
                )]);
                anchor.model = hex::encode(other.export_checkpoint().unwrap());
                state.committed += 1;
            }
        }
        let evidence = signed(&state);
        fs::write(&file, &evidence).unwrap();
        let fresh = Store::open(dir.path(), &KEY, &trust()).unwrap();
        let mut cold = Pipeline::default();
        let result = fresh.restore_or_archive(&mut cold, UID, NOW + 10 * DAY);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(cold.learners.is_empty());
        assert_eq!(fs::read(&file).unwrap(), evidence);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
