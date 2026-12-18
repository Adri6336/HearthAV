// SPDX-License-Identifier: GPL-2.0-only
//! Reuse the actual Rust scorer. Train and calibrate independently on the
//! same benign split used by train.py. Node labels are evaluation-only.
#![forbid(unsafe_code)]
use hearth_fusion::scorer::{
    Calibrator, FactorizedEvent, HierarchicalMarkovScorer, SurpriseOutput, SurpriseScorer,
};
use std::{
    error::Error,
    io::{self, BufRead, Read},
};
type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn event(f: &[&str]) -> Result<FactorizedEvent> {
    let mut values = [0u8; 11];
    for ((v, s), n) in values
        .iter_mut()
        .zip(f)
        .zip([8, 8, 20, 13, 9, 9, 3, 2, 64, 21, 21])
    {
        *v = s.parse()?;
        if *v >= n {
            return Err("invalid feature".into());
        }
    }
    let [actor, parent, verb, target, net, hour, idle, zone, dt, first, second] = values;
    Ok(FactorizedEvent {
        actor_role: actor.into(),
        parent_role: parent.into(),
        action_verb: verb,
        target_class: target.into(),
        net_class: net,
        hour_bucket: hour,
        idle_regime: idle,
        is_agent_zone: zone != 0,
        log_dt_bucket: dt,
        previous: [first, second],
    })
}

fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() != Some("--consent") {
        return Err("explicit --consent required".into());
    }
    let mut input = io::stdin().lock();
    let mut line = String::new();
    let mut model = HierarchicalMarkovScorer::default();
    let mut calibration = [Calibrator::default(), Calibrator::default()];
    let mut regime_counts = [0u32; 5];
    let mut cases = Vec::<[u128; 4]>::new();
    let mut train = 0;
    let mut count = 0;
    loop {
        line.clear();
        if (&mut input).take(256).read_line(&mut line)? == 0 {
            break;
        }
        count += 1;
        if count > 500000 || line.len() >= 256 {
            return Err("input limit".into());
        }
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if fields.len() < 12 {
            return Err("short row".into());
        }
        let e = event(&fields[1..12])?;
        if fields[0] == "T" && fields.len() == 12 && regime_counts == [0; 5] {
            model.commit_clean_batch(&[(e, 1)]);
            train += 1;
            continue;
        }
        let v1 = model.score_event(&e, 0);
        let regime = usize::from(v1.regime_id);
        let predictions = [
            v1,
            SurpriseOutput {
                raw_surprise: fields.last().unwrap().parse::<f32>()?,
                ..v1
            },
        ];
        if predictions
            .iter()
            .any(|p| !p.raw_surprise.is_finite() || p.raw_surprise < 0.)
        {
            return Err("invalid score".into());
        }
        if fields[0] == "C" && fields.len() == 13 && train > 0 && cases.is_empty() {
            for (window, score) in calibration.iter_mut().zip(predictions) {
                window.observe(&score, 1)
            }
            regime_counts[regime] += 1;
            continue;
        }
        if fields[0] != "E" || fields.len() != 16 || regime_counts[regime] < 100 {
            return Err(
                "invalid split or fewer than 100 calibration observations for this regime".into(),
            );
        }
        let index = fields[12].parse::<usize>()?;
        let node = fields[13].parse::<u32>()?;
        let truth = fields[14].parse::<u8>()?;
        let bit = 1u128.checked_shl(node).ok_or("node outside case")?;
        if index == cases.len() {
            cases.push([0; 4])
        }
        if cases.len().checked_sub(1) != Some(index) || truth > 1 || cases[index][0] & bit != 0 {
            return Err("invalid case order, label or duplicate node".into());
        }
        let row = &mut cases[index];
        row[0] |= bit;
        if truth == 1 {
            row[1] |= bit
        }
        for i in 0..2 {
            if calibration[i].p_value(&predictions[i]) < 0.01 {
                row[2 + i] |= bit
            }
        }
    }
    if cases.is_empty() || cases.iter().any(|c| c[1] == 0) {
        return Err("missing positive cases".into());
    }
    for [_, truth, a, b] in cases {
        println!("case {truth:x} {a:x} {b:x}")
    }
    Ok(())
}
