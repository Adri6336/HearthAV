// SPDX-License-Identifier: GPL-2.0-only
//! Unit tests for `hearth-probe::deep` using strictly synthetic benign vectors.

#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use super::*;

#[test]
fn sparse_chunk_planner_preserves_overlap_and_skips_holes() {
    let extents = [(0, 20_000), (100_000, 108_000)];
    let chunks = stream::plan_sparse_chunks(&extents, 8_192, 1_024, 16);
    assert!(chunks.len() >= 4);
    assert_eq!(chunks[0].start, 0);
    assert_eq!(chunks[0].end, 8_192);
    assert!(!chunks[0].carries_overlap);
    assert!(chunks[1].carries_overlap);
    assert_eq!(chunks[1].start, 7_168);
    assert!(chunks.iter().any(|c| c.start >= 100_000));
    assert!(!chunks.iter().any(|c| c.start >= 20_000 && c.end <= 100_000));
}

#[test]
fn hypergeometric_hit_probability_bounds() {
    assert_eq!(stream::hypergeometric_hit_prob(100, 0, 10), 0.0);
    assert_eq!(stream::hypergeometric_hit_prob(100, 5, 0), 0.0);
    assert_eq!(stream::hypergeometric_hit_prob(10, 5, 6), 1.0);
    let p = stream::hypergeometric_hit_prob(100, 5, 20);
    assert!(p > 0.6 && p < 0.8);
}

#[test]
fn pelt_segments_step_function_and_haar_energy_distinguishes_flat() {
    let flat = vec![3.0; 24];
    let flat_segs = pelt::pelt_l2_segment(&flat, 2.0, 2);
    assert_eq!(flat_segs.len(), 1);
    assert_eq!(pelt::haar_entropy_wavelet_energy(&flat), 0.0);

    let mut step = vec![2.0; 12];
    step.extend(vec![7.5; 12]);
    let segs = pelt::pelt_l2_segment(&step, 2.0, 2);
    assert_eq!(segs.len(), 2);
    assert!(pelt::haar_entropy_wavelet_energy(&step) > 0.5);
}

#[test]
fn renyi_and_bigram_mi_on_synthetic_text() {
    let text = b"HearthAV checks local files calmly and transparently. ".repeat(40);
    let spec = infotheory::renyi_spectrum(&text);
    assert!(spec.h0 >= spec.h1);
    assert!(spec.h1 >= spec.h2);
    assert!(spec.h2 >= spec.h_inf);
    assert!(infotheory::bigram_mutual_info_mm(&text) > 0.0);
}

#[test]
fn friedman_ioc_detects_synthetic_repeating_key_xor_english() {
    let plain = b"The quick brown fox jumps over the lazy dog and explains static file analysis clearly. ".repeat(16);
    let key = b"Key1";
    let encoded: Vec<u8> = plain
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i % key.len()])
        .collect();
    let res = infotheory::friedman_ioc_xor_probe(&encoded).expect("xor candidate expected");
    assert!(res.accepted);
    assert!(res.printability >= 0.92);
    assert_eq!(res.key_len % 4, 0);
}

#[test]
fn ml_artifact_scanners_handle_benign_and_malformed_synthetic_inputs() {
    // Benign pickle: PROTO 4, empty dict, STOP
    let benign_pkl = b"\x80\x04}.";
    assert!(ml_artifacts::scan_pickle_opcodes(benign_pkl, 64).findings.is_empty());

    // Synthetic pickle with GLOBAL + REDUCE opcodes (never executed)
    let risky_pkl = b"\x80\x04cos\nsystem\n(S'echo ok'\ntR.";
    let pkl_res = ml_artifacts::scan_pickle_opcodes(risky_pkl, 64);
    assert!(pkl_res.findings.iter().any(|f| f.code == "ml.pickle.callable_exec"));

    // Safetensors overlapping tensor ranges
    let hdr = br#"{"a":{"data_offsets":[0,8]},"b":{"data_offsets":[4,12]}}"#;
    let mut st_buf = (hdr.len() as u64).to_le_bytes().to_vec();
    st_buf.extend_from_slice(hdr);
    st_buf.extend_from_slice(&[0u8; 16]);
    let st_res = ml_artifacts::scan_safetensors_header(&st_buf, 1024, None);
    assert!(st_res.parsed_header);
    assert!(st_res.findings.iter().any(|f| f.code == "ml.safetensors.span_overlap"));

    // GGUF v3 header with synthetic SSTI token string
    let mut gguf = b"GGUF".to_vec();
    gguf.extend_from_slice(&3u32.to_le_bytes());
    gguf.extend_from_slice(&1u64.to_le_bytes());
    gguf.extend_from_slice(&1u64.to_le_bytes());
    gguf.extend_from_slice(b"__subclasses__");
    let gg_res = ml_artifacts::scan_gguf_header(&gguf);
    assert_eq!(gg_res.version, Some(3));
    assert!(gg_res.findings.iter().any(|f| f.code == "ml.gguf.jinja2_ssti"));
}

#[test]
fn subjective_logic_is_monotone_and_caps_e_deep() {
    let low = subjective::combine_subjective_verdict(0.1, 0.5, 1.0, 0.25, &[0.1]);
    let high = subjective::combine_subjective_verdict(2.0, 0.0, 1.0, 0.25, &[0.8, 0.2]);
    assert!((low.opinion.b + low.opinion.d + low.opinion.u - 1.0).abs() < 1e-9);
    assert!((high.opinion.b + high.opinion.d + high.opinion.u - 1.0).abs() < 1e-9);
    assert!(high.risk_score_100 >= low.risk_score_100);
    assert!(high.e_deep <= subjective::E_DEEP_CAP);
    assert!(high.dissonance > 0.5);
}

#[test]
fn end_to_end_deep_bytes_analysis_stays_bounded_and_clean_on_text() {
    let doc = b"Plain documentation explaining how Linux desktop sandboxes operate.\n".repeat(120);
    let budget = deep_probe_budget(DeepPowerProfile::Battery, Some(100));
    let verdict = analyze_deep_bytes(&doc, "README.txt", budget);
    assert!(!verdict.microvm_recommended);
    assert!(!verdict.opaque_region);
    assert!(verdict.e_deep <= subjective::E_DEEP_CAP);
    assert!(verdict.coverage_ratio > 0.99);
    assert!(infotheory::friedman_ioc_xor_probe(&doc).is_none());
}
