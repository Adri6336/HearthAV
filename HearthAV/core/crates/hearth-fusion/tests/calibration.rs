// SPDX-License-Identifier: GPL-2.0-only
//! Separate training/calibration/evaluation examples for the statistical
//! scorer. This fixed synthetic distribution is not a workstation trace.
use hearth_abi::{Class, Kind};
use hearth_fusion::scorer::{
    Calibrator, FactorizedEvent, HierarchicalMarkovScorer, SurpriseScorer,
};

fn draw(seed: &mut u32) -> FactorizedEvent {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 17;
    *seed ^= *seed << 5;
    let (kind, class, previous) = match *seed % 8 {
        0 => (Kind::Fork, Class::Other, [0, 0]),
        1 => (Kind::Exec, Class::Other, [1, 0]),
        2 => (Kind::Open, Class::Other, [2, 1]),
        3 => (Kind::Open, Class::Document, [4, 2]),
        4 => (Kind::Write, Class::Other, [4, 4]),
        5 => (Kind::Rename, Class::Other, [5, 4]),
        6 => (Kind::Open, Class::Other, [18, 5]),
        _ => (Kind::Open, Class::Other, [4, 18]),
    };
    FactorizedEvent {
        actor_role: 3,
        parent_role: if (*seed >> 6).is_multiple_of(7) { 5 } else { 3 },
        action_verb: kind as u8,
        target_class: class as u16,
        previous,
        hour_bucket: ((*seed >> 16) % 8) as u8,
        ..Default::default()
    }
}

#[test]
fn held_out_build_categories_under_a_stationary_distribution() {
    let mut seed = 0x513275BB;
    let mut model = HierarchicalMarkovScorer::default();
    let mut calibration = Calibrator::default();
    for _ in 0..8192 {
        model.commit_clean_batch(&[(draw(&mut seed), 1)]);
    }
    let mut low = 0;
    for i in 0..100_256 {
        let prediction = model.score_event(&draw(&mut seed), 0);
        let p = calibration.p_value(&prediction);
        assert!((0.0..=1.0).contains(&p));
        if i >= 256 && p < 0.01 {
            low += 1;
        }
        calibration.observe(&prediction, 1);
    }
    eprintln!("synthetic build calibration: {low}/100000 below .01");
    assert!(low < 1000);
}
