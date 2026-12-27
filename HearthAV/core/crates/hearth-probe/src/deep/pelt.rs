// SPDX-License-Identifier: GPL-2.0-only
//! Exact `O(n)` L2 SSE PELT changepoint segmenter (`K = 0` pruning) and Haar
//! structural entropy wavelet energy estimator.

/// One contiguous segment emitted by [`pelt_l2_segment`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PeltSegment {
    /// Inclusive start index in the input sequence.
    pub start: usize,
    /// Exclusive end index in the input sequence.
    pub end: usize,
    /// Arithmetic mean of the segment values.
    pub mean: f64,
    /// Sum of squared errors around `mean`.
    pub sse: f64,
}

/// Segment `values` using exact L2 SSE PELT (`K = 0` pruning constant).
///
/// Uses prefix sums (`S1`, `S2`) so each segment cost is evaluated in `O(1)`.
/// Non-finite samples are treated as `0.0`.
#[must_use]
pub fn pelt_l2_segment(values: &[f64], penalty: f64, min_len: usize) -> Vec<PeltSegment> {
    let n = values.len();
    if n == 0 {
        return Vec::new();
    }
    let min_seg = min_len.max(1);
    let pen = if penalty.is_finite() && penalty > 0.0 {
        penalty
    } else {
        1.0
    };
    if n < min_seg.saturating_mul(2) {
        let mut s1 = 0.0_f64;
        let mut s2 = 0.0_f64;
        for &raw in values {
            let v = if raw.is_finite() { raw } else { 0.0 };
            s1 += v;
            s2 += v * v;
        }
        let mean = s1 / (n as f64);
        let sse = (s2 - s1 * s1 / (n as f64)).max(0.0);
        return vec![PeltSegment {
            start: 0,
            end: n,
            mean,
            sse,
        }];
    }

    let mut s1: Vec<f64> = Vec::with_capacity(n + 1);
    let mut s2: Vec<f64> = Vec::with_capacity(n + 1);
    s1.push(0.0);
    s2.push(0.0);
    let mut acc1 = 0.0_f64;
    let mut acc2 = 0.0_f64;
    for &raw in values {
        let v = if raw.is_finite() { raw } else { 0.0 };
        acc1 += v;
        acc2 += v * v;
        s1.push(acc1);
        s2.push(acc2);
    }

    let seg_sse = |l: usize, r: usize| -> f64 {
        let len = r.saturating_sub(l);
        if len == 0 {
            return 0.0;
        }
        let sum1 = s1.get(r).copied().unwrap_or(0.0) - s1.get(l).copied().unwrap_or(0.0);
        let sum2 = s2.get(r).copied().unwrap_or(0.0) - s2.get(l).copied().unwrap_or(0.0);
        (sum2 - sum1 * sum1 / (len as f64)).max(0.0)
    };

    let mut best_cost: Vec<f64> = vec![f64::INFINITY; n + 1];
    let mut prev_cp: Vec<usize> = vec![0; n + 1];
    if let Some(c0) = best_cost.get_mut(0) {
        *c0 = -pen;
    }
    let mut candidates: Vec<usize> = vec![0];

    for t in min_seg..=n {
        let mut t_best = f64::INFINITY;
        let mut t_prev = 0usize;
        for &tau in &candidates {
            if t.saturating_sub(tau) < min_seg {
                continue;
            }
            let base = best_cost.get(tau).copied().unwrap_or(f64::INFINITY);
            let cost = base + seg_sse(tau, t) + pen;
            if cost < t_best {
                t_best = cost;
                t_prev = tau;
            }
        }
        if let Some(ct) = best_cost.get_mut(t) {
            *ct = t_best;
        }
        if let Some(pt) = prev_cp.get_mut(t) {
            *pt = t_prev;
        }

        // Exact PELT pruning with K = 0: discard tau if F(tau) + C(tau, t) > F(t).
        let mut next_candidates: Vec<usize> = Vec::with_capacity(candidates.len() + 1);
        for &tau in &candidates {
            if t.saturating_sub(tau) < min_seg {
                next_candidates.push(tau);
                continue;
            }
            let base = best_cost.get(tau).copied().unwrap_or(f64::INFINITY);
            if base + seg_sse(tau, t) <= t_best + 1e-12 {
                next_candidates.push(tau);
            }
        }
        if t.saturating_add(min_seg) <= n {
            next_candidates.push(t.saturating_sub(min_seg.saturating_sub(1)));
        }
        // Keep candidates unique and sorted without extra allocation overhead.
        next_candidates.sort_unstable();
        next_candidates.dedup();
        candidates = next_candidates;
    }

    // Backtrack changepoints into contiguous segments.
    let mut bounds: Vec<usize> = Vec::new();
    let mut cur = n;
    while cur > 0 {
        bounds.push(cur);
        let p = prev_cp.get(cur).copied().unwrap_or(0);
        if p >= cur {
            break;
        }
        cur = p;
    }
    bounds.push(0);
    bounds.reverse();

    let mut segments = Vec::with_capacity(bounds.len().saturating_sub(1));
    let mut idx = 0usize;
    while idx.saturating_add(1) < bounds.len() {
        let start = bounds.get(idx).copied().unwrap_or(0);
        let end = bounds.get(idx.saturating_add(1)).copied().unwrap_or(start);
        if end > start {
            let sum1 = s1.get(end).copied().unwrap_or(0.0) - s1.get(start).copied().unwrap_or(0.0);
            let mean = sum1 / (end.saturating_sub(start) as f64);
            let sse = seg_sse(start, end);
            segments.push(PeltSegment {
                start,
                end,
                mean,
                sse,
            });
        }
        idx = idx.saturating_add(1);
    }
    segments
}

/// Compute multi-scale Haar wavelet detail energy across a sequence of chunk entropies.
///
/// High detail energy indicates abrupt structural transitions (e.g., encrypted payload
/// appended to a cleartext header) while flat uniform buffers yield near-zero energy.
#[must_use]
pub fn haar_entropy_wavelet_energy(values: &[f64]) -> f64 {
    if values.len() < 2 {
        return 0.0;
    }
    let mut cur: Vec<f64> = values
        .iter()
        .map(|&v| if v.is_finite() { v } else { 0.0 })
        .collect();
    let mut total_energy = 0.0_f64;
    let mut detail_count = 0usize;
    let inv_sqrt2 = core::f64::consts::FRAC_1_SQRT_2;

    while cur.len() >= 2 {
        let pairs = cur.len() / 2;
        let mut next: Vec<f64> = Vec::with_capacity(pairs);
        for pair_idx in 0..pairs {
            let a = cur.get(pair_idx * 2).copied().unwrap_or(0.0);
            let b = cur.get(pair_idx * 2 + 1).copied().unwrap_or(0.0);
            let avg = (a + b) * inv_sqrt2;
            let diff = (a - b) * inv_sqrt2;
            total_energy += diff * diff;
            detail_count = detail_count.saturating_add(1);
            next.push(avg);
        }
        cur = next;
    }
    if detail_count == 0 {
        0.0
    } else {
        total_energy / (detail_count as f64)
    }
}
