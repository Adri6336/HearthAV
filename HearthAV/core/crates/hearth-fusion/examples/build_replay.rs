// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, paced synthetic build events. No host telemetry or paths.
use hearth_abi::{Class, Kind, SECOND, V2_SIZE};
use hearth_fusion::Pipeline;
use std::time::{Duration, Instant};

const BURSTS: u32 = 300;
const PER_BURST: u32 = 200;

fn event(i: u32) -> [u8; V2_SIZE] {
    let job = i / 8;
    let tick = SECOND / 10_000;
    let mut b = [0; V2_SIZE];
    let task = match job % 4 {
        0 => "rustc",
        1 => "cc1",
        2 => "cargo",
        _ => "gcc",
    };
    let kind = match i % 8 {
        0 => Kind::Fork,
        1 => Kind::Exec,
        5 => Kind::Write,
        6 => Kind::Rename,
        7 => Kind::Exit,
        _ => Kind::Open,
    };
    b[..8].copy_from_slice(&(1 + tick * u64::from(i)).to_le_bytes());
    b[8..16].copy_from_slice(&(1 + tick * u64::from(job * 8)).to_le_bytes());
    b[32..40].copy_from_slice(&(1 + u64::from(job)).to_le_bytes());
    b[48..52].copy_from_slice(&(job + 2000).to_le_bytes());
    b[60] = kind as u8;
    if kind == Kind::Open && i % 8 == 4 {
        b[64] = Class::Document as u8;
    }
    b[68..72].copy_from_slice(&1000u32.to_le_bytes());
    b[72..72 + task.len()].copy_from_slice(task.as_bytes());
    b
}

fn main() -> Result<(), &'static str> {
    let mut pipeline = Pipeline::default();
    pipeline.load_rules(include_str!("rules.json"))?;
    let mut major = 0;
    let mut advisory = 0;
    let mut latency = Vec::with_capacity((BURSTS * PER_BURST) as usize);
    let mut late = 0;
    let start = Instant::now();
    for burst in 0..BURSTS {
        for offset in 0..PER_BURST {
            let frame = event(burst * PER_BURST + offset);
            let before = Instant::now();
            let cards = pipeline.feed(&frame)?;
            latency.push(before.elapsed().as_nanos());
            for card in cards {
                if card.major {
                    major += 1;
                } else {
                    advisory += 1;
                }
            }
        }
        let deadline = start + Duration::from_millis(20 * u64::from(burst + 1));
        if let Some(left) = deadline.checked_duration_since(Instant::now()) {
            std::thread::sleep(left);
        } else {
            late += 1;
        }
    }
    latency.sort_unstable();
    let percentile = |p| latency[latency.len() * p / 100];
    println!(
        "synthetic events={} major={} advisory={} late_bursts={}/{} p50_ns={} p95_ns={} p99_ns={}",
        latency.len(),
        major,
        advisory,
        late,
        BURSTS,
        percentile(50usize),
        percentile(95usize),
        percentile(99usize)
    );
    if major > 0 {
        return Err("unexpected major alarm in synthetic build");
    }
    Ok(())
}
