// SPDX-License-Identifier: GPL-2.0-only
//! **HearthProbe Deep v1** — Zero-unsafe, bounded, streaming structural,
//! information-theoretic, ML-artifact, and Subjective-Logic deep file analyzer.
//!
//! Designed to execute strictly on VoI cue (`cue.deep_probe`) or explicit user
//! request with `0.0 J/hr` idle cost, zero dynamic execution, and full
//! zero-panic / zero-indexing safety matching `hearth-probe`.

pub mod infotheory;
pub mod ml_artifacts;
pub(crate) mod ml_dispatch;
pub(crate) mod ml_gguf;
pub mod ml_keras_onnx;
pub mod ml_onnx;
pub(crate) mod ml_pickle_head;
pub mod ml_safetensors;
pub mod pelt;
pub mod stream;
pub mod subjective;

#[cfg(test)]
mod tests;

pub use infotheory::{
    bigram_mutual_info_mm, detect_entropy_camouflaged_loader, friedman_ioc_xor_probe,
    renyi_spectrum, substream_packing_metrics, InfoTheoryReport, RenyiSpectrum, SubstreamMetrics,
    XorProbeResult,
};
pub use ml_artifacts::{
    scan_gguf_header, scan_pickle_opcodes, scan_pickle_opcodes_mode, scan_safetensors_header,
    GgufScanResult, MlArtifactFinding, PickleScanResult, SafetensorsScanResult,
};
pub use ml_keras_onnx::{scan_keras_zip, scan_onnx_bytes};
pub use pelt::{haar_entropy_wavelet_energy, pelt_l2_segment, PeltSegment};
pub use stream::{
    hypergeometric_hit_prob, plan_sparse_chunks, ChunkWindow, DEFAULT_CHUNK_BYTES,
    DEFAULT_OVERLAP_BYTES,
};
pub use subjective::{
    combine_subjective_verdict, SubjectiveOpinion, SubjectiveVerdict, E_DEEP_CAP,
};

/// Power profile governing streaming inspection budgets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DeepPowerProfile {
    /// Battery-conscious streaming budget (`<= 120 ms` soft target).
    #[default]
    Battery,
    /// AC-power budget allowing wider multi-window coverage (`<= 450 ms`).
    AcPower,
}

/// Hard resource budget for a single `HearthProbe Deep v1` invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeepProbeBudget {
    /// Soft wall-clock budget in milliseconds.
    pub budget_ms: u32,
    /// Maximum logical bytes sampled per file (`<= 64 MiB`).
    pub max_bytes: u64,
    /// Maximum number of streaming chunks processed.
    pub max_chunks: usize,
    /// Sliding chunk size in bytes.
    pub chunk_bytes: usize,
    /// Overlap carried across adjacent chunk boundaries.
    pub overlap_bytes: usize,
}

/// Return the calibrated default [`DeepProbeBudget`] for `power`.
#[must_use]
pub const fn deep_probe_budget(power: DeepPowerProfile, override_ms: Option<u32>) -> DeepProbeBudget {
    let default_ms = match power {
        DeepPowerProfile::Battery => 120,
        DeepPowerProfile::AcPower => 450,
    };
    let budget_ms = match override_ms {
        Some(ms) if ms > 0 => {
            if ms > 5_000 {
                5_000
            } else {
                ms
            }
        }
        _ => default_ms,
    };
    let max_bytes = match power {
        DeepPowerProfile::Battery => 16 * 1024 * 1024,
        DeepPowerProfile::AcPower => 64 * 1024 * 1024,
    };
    let max_chunks = match power {
        DeepPowerProfile::Battery => 64,
        DeepPowerProfile::AcPower => 256,
    };
    DeepProbeBudget {
        budget_ms,
        max_bytes,
        max_chunks,
        chunk_bytes: DEFAULT_CHUNK_BYTES,
        overlap_bytes: DEFAULT_OVERLAP_BYTES,
    }
}

/// Consolidated verdict returned by [`analyze_deep_bytes`].
#[derive(Clone, Debug, PartialEq)]
pub struct DeepProbeVerdict {
    /// Monotone calibrated risk score in `0.0..=100.0`.
    pub risk_score_100: f64,
    /// Subjective Logic belief/disbelief/uncertainty opinion.
    pub opinion: SubjectiveOpinion,
    /// Pairwise dissonance among structural, info-theoretic, and ML evidence channels.
    pub dissonance: f64,
    /// Anytime-valid e-value contribution capped strictly at [`E_DEEP_CAP`] (`2.15`).
    pub e_deep: f64,
    /// Fraction of logical file bytes examined (`0.0..=1.0`).
    pub coverage_ratio: f64,
    /// True when structural evidence warrants opt-in MicroVM detonation (never automatic).
    pub microvm_recommended: bool,
    /// True when high entropy was observed without corroborating structural/codec anomalies.
    pub opaque_region: bool,
    /// Information-theoretic analysis summary.
    pub info: InfoTheoryReport,
    /// PELT structural changepoint segments over chunk Shannon entropy.
    pub segments: Vec<PeltSegment>,
    /// Haar wavelet energy of the chunk entropy sequence.
    pub haar_energy: f64,
    /// ML artifact scan findings (zero-execution static checks).
    pub ml_findings: Vec<MlArtifactFinding>,
}

/// Run the full zero-I/O `HearthProbe Deep v1` pipeline on an in-memory buffer.
#[must_use]
pub fn analyze_deep_bytes(data: &[u8], hint_name: &str, budget: DeepProbeBudget) -> DeepProbeVerdict {
    let take_len = data.len().min(budget.max_bytes as usize);
    let view = data.get(..take_len).unwrap_or(&[]);
    let coverage_ratio = if data.is_empty() {
        1.0
    } else {
        (view.len() as f64 / data.len() as f64).clamp(0.0, 1.0)
    };

    // Split into bounded chunks for PELT + Haar entropy segmentation.
    let window_sz = 4096usize;
    let mut entropies: Vec<f64> = Vec::new();
    let mut offset = 0usize;
    let mut chunks_seen = 0usize;
    while offset < view.len() && chunks_seen < budget.max_chunks {
        let end = offset.saturating_add(window_sz).min(view.len());
        if let Some(ch) = view.get(offset..end) {
            if !ch.is_empty() {
                let spec = renyi_spectrum(ch);
                entropies.push(spec.h1);
            }
        }
        offset = end;
        chunks_seen = chunks_seen.saturating_add(1);
    }

    let segments = pelt_l2_segment(&entropies, 1.25, 2);
    let haar_energy = haar_entropy_wavelet_energy(&entropies);
    let info = infotheory::analyze_info_theory(view);

    // Bounded zero-exec ML artifact checks.
    let mut ml_findings: Vec<MlArtifactFinding> = Vec::new();
    let lower_hint = hint_name.to_ascii_lowercase();
    let is_ml_container = lower_hint.ends_with(".pt")
        || lower_hint.ends_with(".pth")
        || lower_hint.ends_with(".ckpt")
        || lower_hint.ends_with(".bin");
    if view.starts_with(b"PK\x03\x04") {
        if let Some(pkl) = ml_artifacts::scan_pytorch_zip_pickle_inner(view, is_ml_container) {
            ml_findings.extend(pkl.findings);
        }
        let ext = lower_hint.rsplit('.').next().unwrap_or("");
        ml_findings.extend(ml_keras_onnx::scan_keras_zip(view, ext));
    } else {
        let is_bin_pkl = view.len() >= 2 && view.first() == Some(&0x80) && view.get(1).is_some_and(|&v| v <= 5);
        let known_pickle = lower_hint.ends_with(".pkl")
            || lower_hint.ends_with(".pickle")
            || lower_hint.ends_with(".ckp")
            || ((lower_hint.ends_with(".pt") || lower_hint.ends_with(".ckpt")) && is_bin_pkl);
        if known_pickle || ml_artifacts::is_pickle_stream_head(view) {
            let pkl = scan_pickle_opcodes_mode(view, 50_000, known_pickle);
            ml_findings.extend(pkl.findings);
        }
    }
    let ext_no_dot = lower_hint.rsplit('.').next().unwrap_or("");
    ml_findings.extend(ml_keras_onnx::scan_onnx_bytes(view, ext_no_dot));
    if view.len() >= 4096 && infotheory::detect_entropy_camouflaged_loader(view) {
        ml_findings.push(MlArtifactFinding {
            code: "obf.entropy_camouflaged_loader",
            severity: 7.8,
            detail: "Buffer combines entropy-camouflaged statistical distribution with dynamic loader/exec sink.".to_string(),
        });
    }
    let is_safetensors = lower_hint.ends_with(".safetensors")
        || (view.len() >= 24
            && view.get(8) == Some(&b'{')
            && ml_artifacts::read_le_u64(view, 0).is_some_and(|l| (16..=100 * 1024 * 1024).contains(&l))
            && view.get(8..view.len().min(4096)).is_some_and(|h| {
                memchr::memmem::find(h, b"\"data_offsets\"").is_some()
                    || memchr::memmem::find(h, b"\"__metadata__\"").is_some()
            }));
    if is_safetensors {
        let st = scan_safetensors_header(view, 8 * 1024 * 1024, Some(data.len() as u64));
        if st.parsed_header || lower_hint.ends_with(".safetensors") {
            ml_findings.extend(st.findings);
        }
    }
    let known_gguf = lower_hint.ends_with(".gguf");
    if known_gguf || ml_gguf::is_gguf_header(view, false) {
        let gg = ml_gguf::scan_gguf_header_mode(view, known_gguf);
        ml_findings.extend(gg.findings);
    }

    // Build Subjective Logic channels from structural, info-theoretic, and ML signals.
    let struct_hit = segments.len() >= 3 && haar_energy >= 0.8;
    let struct_evidence = if struct_hit {
        (0.25 + 0.10 * (segments.len().saturating_sub(2) as f64)).min(0.65)
    } else {
        0.0
    };
    let xor_hit = info.xor_probe.as_ref().is_some_and(|x| x.accepted);
    let info_evidence = if xor_hit {
        0.70
    } else if info.substream.packed_candidate {
        0.45
    } else {
        0.0
    };
    let ml_evidence = ml_findings
        .iter()
        .map(|f| f.severity / 10.0)
        .fold(0.0_f64, f64::max)
        .clamp(0.0, 0.95);
    let benign_evidence = if ml_evidence == 0.0 && info_evidence == 0.0 && !struct_hit {
        (0.60 * coverage_ratio).clamp(0.0, 0.65)
    } else {
        0.0
    };

    let subj = combine_subjective_verdict(
        struct_evidence + info_evidence + ml_evidence,
        benign_evidence,
        coverage_ratio,
        0.25,
        &[struct_evidence, info_evidence, ml_evidence],
    );
    let microvm_recommended = subj.risk_score_100 >= 70.0 || ml_evidence >= 0.80 || xor_hit;

    DeepProbeVerdict {
        risk_score_100: subj.risk_score_100,
        opinion: subj.opinion,
        dissonance: subj.dissonance,
        e_deep: subj.e_deep,
        coverage_ratio,
        microvm_recommended,
        opaque_region: info.opaque_label,
        info,
        segments,
        haar_energy,
        ml_findings,
    }
}
