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
    assert_eq!(source.calibrator.windows, target.calibrator.windows);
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
        latest.anchors.map(|a| a.born),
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
