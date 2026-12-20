// SPDX-License-Identifier: GPL-2.0-only
//! Bounded callback analysis. A periodic service is not necessarily hostile.
//! Treat timing as a review hint, never an authorization to block a flow.
use super::{Actor, Family, Peer, Role, Signal, Slots, Stats, SECOND};
use std::{
    f64::consts::TAU,
    hash::{BuildHasher, RandomState},
};

const N: usize = 64;
const MIN_SAMPLES: usize = 12;
const BURST: u64 = SECOND / 2;
const LONG_GAP: u64 = 6 * 3600 * SECOND;

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Point {
    ts: u64,
    size: u32,
    destination: u32,
}

#[repr(transparent)]
struct BeaconRing([Point; N]);

const _: () = assert!(std::mem::size_of::<BeaconRing>() == 1024);

impl Default for BeaconRing {
    fn default() -> Self {
        Self([Point::default(); N])
    }
}

#[derive(Default)]
struct Series {
    ring: BeaconRing,
    cursor: usize,
    used: usize,
    last: u64,
    likelihood: f64,
    log_power: f64,
}

#[derive(Default)]
pub(super) struct Timing {
    hash: RandomState,
    pairs: Slots<(Family, Peer, bool), Series, 4096>,
    aggregate: Slots<(Family, bool), Series, 1024>,
}

impl Timing {
    pub fn record(
        &mut self,
        a: Actor,
        peer: Peer,
        ts: u64,
        size: Option<u32>,
        stats: &mut Stats,
    ) -> Option<Signal> {
        // Keep attempts (sensor input) and effective payload (packet input)
        // separate. Seeing both is not twice the evidence.
        if matches!(
            a.effective_role(),
            Role::Browser
                | Role::Backup
                | Role::Dns
                | Role::Cloud
                | Role::Management
                | Role::Ssh
                | Role::Vpn
                | Role::Updater
        ) || (!a.risky() && matches!(peer.port, 53 | 123 | 5353 | 5355))
        {
            return None;
        }
        let packet = size.is_some();
        let point = Point {
            ts,
            size: size.unwrap_or(0),
            destination: self.hash.hash_one(peer) as u32,
        };
        let pair = self
            .pairs
            .entry(
                (a.family, peer, packet),
                &mut stats.state_evictions,
                Series::default,
            )?
            .record(point, false, a.risky());
        let aggregate = self
            .aggregate
            .entry(
                (a.family, packet),
                &mut stats.state_evictions,
                Series::default,
            )?
            .record(point, true, a.risky());
        if !pair && !aggregate {
            return None;
        }
        stats.beacons = stats.beacons.saturating_add(1);
        if aggregate && !pair {
            Some(Signal::new("wall.multi_destination_cadence", 35))
        } else {
            Some(Signal::new("wall.periodic_egress", 33))
        }
    }

    pub fn clear(&mut self) {
        self.pairs.clear();
        self.aggregate.clear();
    }

    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        self.pairs.bytes() + self.aggregate.bytes()
    }
}

impl Series {
    fn record(&mut self, point: Point, aggregate: bool, risky: bool) -> bool {
        if point.ts <= self.last {
            return false;
        }
        let dt = point.ts - self.last;
        if self.last != 0 && dt < BURST {
            // Use the *last* activity in a burst. Sampling every 500ms
            // instead would manufacture periodicity from a bulk transfer.
            self.last = point.ts;
            return false;
        }
        if dt > LONG_GAP {
            *self = Self::default()
        }
        self.last = point.ts;
        let Some(slot) = self.ring.0.get_mut(self.cursor) else {
            return false;
        };
        *slot = point;
        self.cursor = (self.cursor + 1) % N;
        self.used = (self.used + 1).min(N);
        if self.used < MIN_SAMPLES || !self.cursor.is_multiple_of(4) {
            return false;
        }
        if aggregate
            && self
                .ring
                .0
                .iter()
                .take(self.used)
                .all(|p| p.destination == point.destination)
        {
            return false;
        }

        let mut times = [0f64; N];
        let mut sizes = [0f64; N];
        let mut deltas = [0f64; N - 1];
        let ordered = self
            .ring
            .0
            .iter()
            .cycle()
            .skip(if self.used == N { self.cursor } else { 0 })
            .take(self.used);
        let mut base = None;
        for ((time, size), p) in times.iter_mut().zip(sizes.iter_mut()).zip(ordered) {
            *time = p.ts.saturating_sub(*base.get_or_insert(p.ts)) as f64 / SECOND as f64;
            *size = f64::from(p.size);
        }
        let times = times.get(..self.used).unwrap_or_default();
        for (d, pair) in deltas.iter_mut().zip(times.windows(2)) {
            if let [a, b] = pair {
                *d = b - a
            }
        }
        let Some(intervals) = deltas.get_mut(..self.used - 1) else {
            return false;
        };
        let size_cv = cv(sizes.get(..self.used).unwrap_or_default());
        let regular_sizes = point.size == 0 || size_cv <= 0.35;
        let repeated = lag_two(intervals);
        intervals.sort_unstable_by(f64::total_cmp);
        let n = intervals.len();
        let Some((&q1, &q3, &median)) = intervals
            .get(n / 4)
            .zip(intervals.get(n * 3 / 4))
            .zip(intervals.get(n / 2))
            .map(|((a, b), c)| (a, b, c))
        else {
            return false;
        };
        let trim = n / 10;
        let trimmed = intervals.get(trim..n - trim).unwrap_or_default();
        let variation = cv(intervals).min(1.12 * cv(trimmed));
        let quartile = (q3 - q1) / (q3 + q1).max(0.001);
        let tight = variation < 0.15 && quartile < 0.12;
        let plausible = variation < 0.42 && quartile < 0.35;
        let harmonic = !tight && plausible && peak_ratio(times, median) >= 2.8;
        let periodic = (1.0..=7200.0).contains(&median)
            && (tight || (plausible && (harmonic || repeated || (regular_sizes && risky))));

        // Reflecting, decayed sequential evidence and a bounded power
        // accumulator. These are fixed reference weights, not field p-values.
        let (step, reference): (f64, f64) = if periodic && (regular_sizes || risky) {
            if tight {
                (5.0, 0.002)
            } else {
                (3.0, 0.018)
            }
        } else if periodic {
            (1.4, 0.08)
        } else {
            (-4.0, 0.85)
        };
        self.likelihood = (0.92 * self.likelihood + step).clamp(0.0, 50.0);
        self.log_power = (self.log_power + 0.8f64.ln() - 0.2 * reference.ln()).clamp(0.0, 20.0);
        periodic && (self.likelihood >= 8.0 || self.log_power >= 25f64.ln())
    }
}

fn cv(values: &[f64]) -> f64 {
    if values.len() < 2 {
        return f64::INFINITY;
    }
    let mean = values.iter().sum::<f64>() / values.len() as f64;
    if mean <= 0.0 {
        return f64::INFINITY;
    }
    let sum = values.iter().map(|x| (x - mean).powi(2)).sum::<f64>();
    (sum / (values.len() - 1) as f64).sqrt() / mean
}

fn lag_two(intervals: &[f64]) -> bool {
    let mean = intervals.iter().sum::<f64>() / intervals.len().max(1) as f64;
    let variance = intervals.iter().map(|d| (d - mean).powi(2)).sum::<f64>();
    if variance < 1e-9 {
        return false;
    }
    let covariance = intervals
        .iter()
        .zip(intervals.iter().skip(2))
        .map(|(a, b)| (a - mean) * (b - mean))
        .sum::<f64>();
    covariance / variance > 0.6
}

/// Peak-to-mean power of a small fixed bank around the median cadence. Only
/// evaluated on ambiguous series, and at most once per four observations.
fn peak_ratio(times: &[f64], median: f64) -> f64 {
    if median < 1.0 {
        return 0.0;
    }
    let mut total = 0.0;
    let mut peak: f64 = 0.0;
    for ratio in [0.5, 0.625, 0.75, 0.875, 1.0, 1.125, 1.25, 1.5, 2.0] {
        let frequency = TAU * ratio / median;
        let (mut x, mut y) = (0.0, 0.0);
        for &t in times {
            let (sin, cos) = (t * frequency).sin_cos();
            x += sin;
            y += cos;
        }
        let power = x * x + y * y;
        peak = peak.max(power);
        total += power;
    }
    peak * 9.0 / total.max(0.001)
}
