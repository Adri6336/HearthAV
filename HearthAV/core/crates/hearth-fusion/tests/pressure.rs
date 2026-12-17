// SPDX-License-Identifier: GPL-2.0-only
//! Run separately in release mode to measure the detector process without
//! the Python reference harness, the kernel loader or any live telemetry.
use hearth_abi::{Class, Kind, SECOND, V2_SIZE};
use hearth_fusion::Pipeline;

fn record(ts: u64, id: u32, kind: Kind) -> [u8; V2_SIZE] {
    let mut b = [0; V2_SIZE];
    b[..8].copy_from_slice(&ts.to_le_bytes());
    b[8..16].copy_from_slice(&ts.to_le_bytes());
    b[32..40].copy_from_slice(&(id as u64).to_le_bytes());
    b[48..52].copy_from_slice(&(id + 1).to_le_bytes());
    b[60] = kind as u8;
    if kind == Kind::Write {
        b[64] = Class::Download as u8
    }
    b[68..72].copy_from_slice(&(1000 + id % 64).to_le_bytes());
    b
}

#[test]
fn maximum_accounts_and_lru_pressure() {
    let mut p = Pipeline::default();
    let mut count = 0;
    let start = std::time::Instant::now();
    // Exercise delayed learning for every account. Then exceed both
    // retention limits with simultaneous process and artifact identities.
    for id in 0..=64 * 1800 {
        let ts = (1 + id as u64 / 64) * 61 * SECOND;
        for k in [Kind::Fork, Kind::Exit] {
            assert!(p.feed(&record(ts, id, k)).unwrap().is_empty());
            count += 1;
        }
    }
    for id in 1..=32768 {
        let ts = 1802 * 61 * SECOND + u64::from(id);
        for k in [Kind::Fork, Kind::Write] {
            assert!(p.feed(&record(ts, id, k)).unwrap().iter().all(|c| !c.major));
            count += 1;
        }
    }
    let mut extra = record(1803 * 61 * SECOND, 1, Kind::Exec);
    extra[68..72].copy_from_slice(&1064u32.to_le_bytes());
    assert!(p.feed(&extra).is_err());
    eprintln!(
        "{count} synthetic events, 64 accounts, {:?}",
        start.elapsed()
    );
}
