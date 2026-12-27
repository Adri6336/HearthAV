// SPDX-License-Identifier: GPL-2.0-only
//! Subjective Logic `(b, d, u, a)` opinion fusion, dissonance, monotone
//! `risk_score_100`, and anytime-valid `e_deep` capped at `2.15`.

/// Maximum anytime-valid e-value contribution from `HearthProbe Deep v1`
/// (matches `PER_PLANE_LOG_CAP = 2.15` in `hearth-fusion::mesh::efuse`).
pub const E_DEEP_CAP: f64 = 2.15;

/// Subjective Logic binomial opinion constrained to `b + d + u = 1.0`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SubjectiveOpinion {
    /// Belief mass supporting maliciousness (`0.0..=1.0`).
    pub b: f64,
    /// Disbelief mass supporting benignness (`0.0..=1.0`).
    pub d: f64,
    /// Epistemic uncertainty mass (`0.0..=1.0`).
    pub u: f64,
    /// Base rate prior (`0.0..=1.0`).
    pub a: f64,
}

impl SubjectiveOpinion {
    /// Projected probability `P = b + a * u`.
    #[must_use]
    pub fn projected_probability(self) -> f64 {
        (self.b + self.a * self.u).clamp(0.0, 1.0)
    }
}

/// Consolidated Subjective Logic output for `HearthProbe Deep v1`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SubjectiveVerdict {
    /// Normalized opinion tuple `(b, d, u, a)`.
    pub opinion: SubjectiveOpinion,
    /// Monotone calibrated risk score in `0.0..=100.0`.
    pub risk_score_100: f64,
    /// Conflict/dissonance score across independent analysis channels (`0.0..=1.0`).
    pub dissonance: f64,
    /// Anytime-valid e-value contribution strictly capped at [`E_DEEP_CAP`].
    pub e_deep: f64,
}

/// Compute pairwise dissonance across independent positive evidence channels (`0.0..=1.0`).
#[must_use]
pub fn compute_channel_dissonance(channels: &[f64]) -> f64 {
    let active: Vec<f64> = channels
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|v| v.clamp(0.0, 1.0))
        .collect();
    if active.len() < 2 {
        return 0.0;
    }
    let mut sum_diff = 0.0_f64;
    let mut pairs = 0u64;
    let mut i = 0usize;
    while i < active.len() {
        let a = active.get(i).copied().unwrap_or(0.0);
        let mut j = i.saturating_add(1);
        while j < active.len() {
            let b = active.get(j).copied().unwrap_or(0.0);
            sum_diff += (a - b).abs();
            pairs = pairs.saturating_add(1);
            j = j.saturating_add(1);
        }
        i = i.saturating_add(1);
    }
    if pairs == 0 {
        0.0
    } else {
        (sum_diff / (pairs as f64)).clamp(0.0, 1.0)
    }
}

/// Combine non-negative malicious/benign evidence with file coverage ratio into
/// a calibrated [`SubjectiveVerdict`].
///
/// Guarantees:
/// - `b + d + u == 1.0` (up to floating-point rounding)
/// - `risk_score_100` is monotone non-decreasing in `malicious_evidence`
/// - `e_deep <= E_DEEP_CAP` (`2.15`)
#[must_use]
pub fn combine_subjective_verdict(
    malicious_evidence: f64,
    benign_evidence: f64,
    coverage_ratio: f64,
    base_rate: f64,
    channels: &[f64],
) -> SubjectiveVerdict {
    let mal = if malicious_evidence.is_finite() {
        malicious_evidence.max(0.0)
    } else {
        0.0
    };
    let ben = if benign_evidence.is_finite() {
        benign_evidence.max(0.0)
    } else {
        0.0
    };
    let cov = if coverage_ratio.is_finite() {
        coverage_ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let a = if base_rate.is_finite() {
        base_rate.clamp(0.0, 1.0)
    } else {
        0.25
    };

    // Scale belief/disbelief via coverage-weighted subjective evidence mapping (W = 1.0).
    let w_mal = mal * (0.35 + 0.65 * cov);
    let w_ben = ben * (0.35 + 0.65 * cov);
    let denom = 1.0 + w_mal + w_ben;
    let b = (w_mal / denom).clamp(0.0, 1.0);
    let d = (w_ben / denom).clamp(0.0, 1.0);
    let u = (1.0 - b - d).clamp(0.0, 1.0);

    let opinion = SubjectiveOpinion { b, d, u, a };
    // Monotone risk score in mal: anchored to belief + mild base-rate uncertainty.
    let raw_risk = 100.0 * (b + 0.15 * a * u * (1.0 - d)).clamp(0.0, 1.0);
    let dissonance = compute_channel_dissonance(channels);
    // Anytime-valid e_deep capped strictly at E_DEEP_CAP (2.15).
    let e_deep = (1.0 + (E_DEEP_CAP - 1.0) * b.clamp(0.0, 1.0)).clamp(1.0, E_DEEP_CAP);

    SubjectiveVerdict {
        opinion,
        risk_score_100: raw_risk,
        dissonance,
        e_deep,
    }
}
