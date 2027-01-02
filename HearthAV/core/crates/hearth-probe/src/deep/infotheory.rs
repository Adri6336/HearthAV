// SPDX-License-Identifier: GPL-2.0-only
//! Information-theoretic packing, obfuscation, and Aghakhani-safe opaque-region checks.
//!
//! Includes Rényi entropy spectrum (`H0`, `H1`, `H2`, `Hinf`), Miller-Madow bigram
//! mutual information, even/odd/non-zero sub-stream comparisons, and dual-gated
//! Friedman Index-of-Coincidence repeating-key XOR detection (key length `2..=64`).

/// Rényi entropy spectrum in bits per byte (`0.0..=8.0`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RenyiSpectrum {
    /// Hartley entropy `H_0 = log2(|support|)`.
    pub h0: f64,
    /// Shannon entropy `H_1`.
    pub h1: f64,
    /// Collision entropy `H_2 = -log2(sum p_i^2)`.
    pub h2: f64,
    /// Min-entropy `H_inf = -log2(max p_i)`.
    pub h_inf: f64,
}

/// Even/odd/non-zero sub-stream packing comparison metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SubstreamMetrics {
    /// Shannon entropy of even-indexed bytes.
    pub even_h1: f64,
    /// Shannon entropy of odd-indexed bytes.
    pub odd_h1: f64,
    /// Shannon entropy of non-zero bytes only (immune to zero-byte padding dilution).
    pub nonzero_h1: f64,
    /// Fraction of bytes equal to `0x00`.
    pub zero_ratio: f64,
    /// True when sub-streams show suspicious high-entropy core hidden behind padding.
    pub packed_candidate: bool,
}

/// Result of dual-gated Friedman Index-of-Coincidence repeating-key XOR analysis.
#[derive(Clone, Debug, PartialEq)]
pub struct XorProbeResult {
    /// Candidate repeating key length (`2..=64`).
    pub key_len: usize,
    /// Mean column Index of Coincidence across the repeating key period.
    pub mean_ioc: f64,
    /// ASCII printability ratio of the recovered plaintext hypothesis (`0.0..=1.0`).
    pub printability: f64,
    /// True when a known executable/archive magic header matched after XOR recovery.
    pub magic_hit: bool,
    /// True when the dual gate accepted the XOR hypothesis (`>= 0.92` printable or magic).
    pub accepted: bool,
}

/// Combined information-theoretic report for a sampled byte buffer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct InfoTheoryReport {
    /// Rényi spectrum over the raw sample.
    pub renyi: RenyiSpectrum,
    /// Miller-Madow bias-corrected bigram mutual information (bits).
    pub bigram_mi_mm: f64,
    /// Even/odd/non-zero sub-stream packing indicators.
    pub substream: SubstreamMetrics,
    /// Optional repeating-key XOR detection result.
    pub xor_probe: Option<XorProbeResult>,
    /// Aghakhani-safe label: true for high-entropy data without structural proof.
    pub opaque_label: bool,
}

/// Compute `(H0, H1, H2, Hinf)` Rényi entropy spectrum over `data`.
#[must_use]
pub fn renyi_spectrum(data: &[u8]) -> RenyiSpectrum {
    if data.is_empty() {
        return RenyiSpectrum::default();
    }
    let mut counts = [0u64; 256];
    for &b in data {
        if let Some(slot) = counts.get_mut(b as usize) {
            *slot = slot.saturating_add(1);
        }
    }
    let n = data.len() as f64;
    let mut support = 0u64;
    let mut h1 = 0.0_f64;
    let mut sum_p2 = 0.0_f64;
    let mut max_p = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            support = support.saturating_add(1);
            let p = (c as f64) / n;
            h1 -= p * p.log2();
            sum_p2 += p * p;
            if p > max_p {
                max_p = p;
            }
        }
    }
    let h0 = if support > 0 {
        (support as f64).log2()
    } else {
        0.0
    };
    let h2 = if sum_p2 > 0.0 { -sum_p2.log2() } else { 0.0 };
    let h_inf = if max_p > 0.0 { -max_p.log2() } else { 0.0 };
    RenyiSpectrum {
        h0: h0.clamp(0.0, 8.0),
        h1: h1.clamp(0.0, 8.0),
        h2: h2.clamp(0.0, 8.0),
        h_inf: h_inf.clamp(0.0, 8.0),
    }
}

/// Compute Miller-Madow bias-corrected adjacent bigram mutual information (bits).
///
/// Uses a bounded `64 KiB` prefix and coarse 64-bin alphabet (`byte >> 2`) so
/// memory stays strictly fixed at `16 KiB` with zero heap overflow risk.
#[must_use]
pub fn bigram_mutual_info_mm(data: &[u8]) -> f64 {
    let take = data.len().min(65_536);
    if take < 4 {
        return 0.0;
    }
    let view = data.get(..take).unwrap_or(&[]);
    let pairs = take.saturating_sub(1);
    let mut joint = [0u32; 64 * 64];
    let mut marg_x = [0u32; 64];
    let mut marg_y = [0u32; 64];

    let mut idx = 0usize;
    while idx < pairs {
        let a = (view.get(idx).copied().unwrap_or(0) >> 2) as usize;
        let b = (view.get(idx.saturating_add(1)).copied().unwrap_or(0) >> 2) as usize;
        if let Some(j) = joint.get_mut(a * 64 + b) {
            *j = j.saturating_add(1);
        }
        if let Some(x) = marg_x.get_mut(a) {
            *x = x.saturating_add(1);
        }
        if let Some(y) = marg_y.get_mut(b) {
            *y = y.saturating_add(1);
        }
        idx = idx.saturating_add(1);
    }

    let n = pairs as f64;
    let mut mi = 0.0_f64;
    let mut nz_joint = 0u64;
    let mut nz_x = 0u64;
    let mut nz_y = 0u64;
    for &c in &marg_x {
        if c > 0 {
            nz_x = nz_x.saturating_add(1);
        }
    }
    for &c in &marg_y {
        if c > 0 {
            nz_y = nz_y.saturating_add(1);
        }
    }
    for a in 0..64usize {
        let cx = marg_x.get(a).copied().unwrap_or(0);
        if cx == 0 {
            continue;
        }
        let px = (cx as f64) / n;
        for b in 0..64usize {
            let cxy = joint.get(a * 64 + b).copied().unwrap_or(0);
            if cxy == 0 {
                continue;
            }
            nz_joint = nz_joint.saturating_add(1);
            let cy = marg_y.get(b).copied().unwrap_or(0);
            let py = (cy as f64) / n;
            let pxy = (cxy as f64) / n;
            mi += pxy * (pxy / (px * py)).log2();
        }
    }
    // Miller-Madow bias adjustment: -(k_xy - k_x - k_y + 1) / (2 * n * ln 2).
    let dof = (nz_joint as f64) - (nz_x as f64) - (nz_y as f64) + 1.0;
    let bias = dof / (2.0 * n * core::f64::consts::LN_2);
    (mi - bias).max(0.0)
}

/// Analyze even, odd, and non-zero byte sub-streams to catch zero-padded packed cores.
#[must_use]
pub fn substream_packing_metrics(data: &[u8]) -> SubstreamMetrics {
    if data.is_empty() {
        return SubstreamMetrics::default();
    }
    let take = data.len().min(262_144);
    let view = data.get(..take).unwrap_or(&[]);
    let mut even: Vec<u8> = Vec::with_capacity(view.len() / 2 + 1);
    let mut odd: Vec<u8> = Vec::with_capacity(view.len() / 2 + 1);
    let mut nonzero: Vec<u8> = Vec::with_capacity(view.len());
    let mut zero_count = 0usize;

    for (idx, &b) in view.iter().enumerate() {
        if idx % 2 == 0 {
            even.push(b);
        } else {
            odd.push(b);
        }
        if b == 0 {
            zero_count = zero_count.saturating_add(1);
        } else {
            nonzero.push(b);
        }
    }
    let even_h1 = renyi_spectrum(&even).h1;
    let odd_h1 = renyi_spectrum(&odd).h1;
    let nonzero_h1 = renyi_spectrum(&nonzero).h1;
    let zero_ratio = (zero_count as f64) / (view.len() as f64);
    let overall_h1 = renyi_spectrum(view).h1;
    let packed_candidate = (zero_ratio >= 0.25 && nonzero_h1 >= 7.20 && overall_h1 < 6.80)
        || ((even_h1 - odd_h1).abs() >= 1.80 && even_h1.max(odd_h1) >= 7.0);
    SubstreamMetrics {
        even_h1,
        odd_h1,
        nonzero_h1,
        zero_ratio,
        packed_candidate,
    }
}

fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r')
}

fn has_recovered_magic(buf: &[u8]) -> bool {
    buf.get(..4) == Some(b"\x7fELF")
        || buf.get(..4) == Some(b"PK\x03\x04")
        || buf.get(..2) == Some(b"MZ")
        || buf.get(..2) == Some(b"#!")
        || buf.get(..4) == Some(b"%PDF")
}

/// Score a candidate plaintext byte using coarse English / source-code frequency weights.
fn xor_byte_weight(b: u8) -> f64 {
    match b {
        b' ' => 12.0,
        b'e' | b'E' => 10.0,
        b't' | b'T' | b'a' | b'A' | b'o' | b'O' | b'i' | b'I' | b'n' | b'N' | b's' | b'S' => 7.0,
        b'r' | b'R' | b'h' | b'H' | b'l' | b'L' | b'd' | b'D' | b'u' | b'U' | b'c' | b'C' => 4.5,
        b'a'..=b'z' | b'A'..=b'Z' => 2.5,
        b'0'..=b'9' => 1.5,
        b'\n' | b'\r' | b'\t' | b'.' | b',' | b':' | b';' | b'-' | b'_' | b'/' | b'=' | b'(' | b')' => 1.0,
        0x20..=0x7E => 0.25,
        0x00 => -20.0,
        _ => -10.0,
    }
}

fn recover_xor_key_for_len(view: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = vec![0u8; key_len];
    for (col, kslot) in key.iter_mut().enumerate() {
        let mut counts = [0u32; 256];
        let mut pos = col;
        while pos < view.len() {
            let b = view.get(pos).copied().unwrap_or(0);
            if let Some(slot) = counts.get_mut(b as usize) {
                *slot = slot.saturating_add(1);
            }
            pos = pos.saturating_add(key_len);
        }
        let mut best_k = 0u8;
        let mut best_score = f64::NEG_INFINITY;
        for cand in 0..=255u8 {
            let mut score = 0.0_f64;
            for (bv, &cnt) in counts.iter().enumerate() {
                if cnt > 0 {
                    score += (cnt as f64) * xor_byte_weight((bv as u8) ^ cand);
                }
            }
            if score > best_score {
                best_score = score;
                best_k = cand;
            }
        }
        *kslot = best_k;
    }
    key
}

/// Dual-gated Friedman Index-of-Coincidence repeating-key XOR detector (`key_len` in `2..=64`).
///
/// Requires both an elevated Friedman IoC peak AND either `>= 0.92` ASCII printability
/// (materially exceeding raw input printability) or a known magic header after per-column
/// English/code frequency key recovery.
#[must_use]
pub fn friedman_ioc_xor_probe(data: &[u8]) -> Option<XorProbeResult> {
    let take = data.len().min(32_768);
    if take < 128 {
        return None;
    }
    let view = data.get(..take).unwrap_or(&[]);
    let check_len = take.min(2048);
    let raw_printable = view
        .get(..check_len)
        .unwrap_or(&[])
        .iter()
        .filter(|&&b| is_printable_ascii(b))
        .count();
    let raw_printability = (raw_printable as f64) / (check_len as f64);
    // Already-readable ASCII text is not repeating-key XOR ciphertext.
    if raw_printability >= 0.90 {
        return None;
    }

    let mut iocs: Vec<(usize, f64)> = Vec::new();
    let mut best_len = 0usize;
    let mut best_ioc = 0.0_f64;

    for key_len in 2..=64usize {
        if take < key_len.saturating_mul(3) {
            break;
        }
        let mut ioc_sum = 0.0_f64;
        for col in 0..key_len {
            let mut counts = [0u32; 256];
            let mut col_n = 0u32;
            let mut pos = col;
            while pos < take {
                let b = view.get(pos).copied().unwrap_or(0);
                if let Some(slot) = counts.get_mut(b as usize) {
                    *slot = slot.saturating_add(1);
                }
                col_n = col_n.saturating_add(1);
                pos = pos.saturating_add(key_len);
            }
            if col_n < 2 {
                continue;
            }
            let mut numer = 0u64;
            for &c in &counts {
                let cu = u64::from(c);
                numer = numer.saturating_add(cu.saturating_mul(cu.saturating_sub(1)));
            }
            let nu = u64::from(col_n);
            let denom = nu.saturating_mul(nu.saturating_sub(1));
            if denom > 0 {
                ioc_sum += (numer as f64) / (denom as f64);
            }
        }
        let mean_ioc = ioc_sum / (key_len as f64);
        iocs.push((key_len, mean_ioc));
        if mean_ioc > best_ioc {
            best_ioc = mean_ioc;
            best_len = key_len;
        }
    }

    // Gate 1: Require IoC well above uniform random (1/256 ≈ 0.0039).
    if best_len < 2 || best_ioc < 0.045 {
        return None;
    }

    // Build candidate key lengths strictly from periods meeting the IoC gate,
    // ordered ascending so the smallest fundamental key period wins over harmonics.
    let mut candidates: Vec<usize> = iocs
        .iter()
        .filter(|(_, ioc)| *ioc >= 0.045)
        .map(|(kl, _)| *kl)
        .collect();
    candidates.sort_unstable();
    candidates.dedup();

    let mut best_rejected: Option<XorProbeResult> = None;
    for kl in candidates.into_iter().take(24) {
        if kl < 2 || take < kl.saturating_mul(3) {
            continue;
        }
        let key = recover_xor_key_for_len(view, kl);
        if key.iter().all(|&k| k == 0) {
            continue;
        }
        let mut decoded: Vec<u8> = Vec::with_capacity(check_len);
        let mut printable = 0usize;
        for idx in 0..check_len {
            let b = view.get(idx).copied().unwrap_or(0);
            let kb = key.get(idx % kl).copied().unwrap_or(0);
            let out = b ^ kb;
            if is_printable_ascii(out) {
                printable = printable.saturating_add(1);
            }
            decoded.push(out);
        }
        let printability = (printable as f64) / (check_len as f64);
        let magic_hit = has_recovered_magic(&decoded);
        let accepted =
            (printability >= 0.92 && (printability - raw_printability) >= 0.20) || magic_hit;
        let mean_ioc = iocs
            .iter()
            .find(|(k, _)| *k == kl)
            .map_or(best_ioc, |(_, v)| *v);
        let res = XorProbeResult {
            key_len: kl,
            mean_ioc,
            printability,
            magic_hit,
            accepted,
        };
        if accepted {
            return Some(res);
        }
        if best_rejected
            .as_ref()
            .is_none_or(|prev| res.printability > prev.printability)
        {
            best_rejected = Some(res);
        }
    }
    best_rejected
}

/// Run the full bounded information-theoretic suite on `data`.
#[must_use]
pub fn analyze_info_theory(data: &[u8]) -> InfoTheoryReport {
    let renyi = renyi_spectrum(data);
    let bigram_mi_mm = bigram_mutual_info_mm(data);
    let substream = substream_packing_metrics(data);
    let xor_probe = friedman_ioc_xor_probe(data);
    let xor_accepted = xor_probe.as_ref().is_some_and(|x| x.accepted);
    // Aghakhani-safe: high entropy alone is labeled opaque, never malicious.
    let opaque_label = renyi.h1 >= 7.20 && !xor_accepted && !substream.packed_candidate;
    InfoTheoryReport {
        renyi,
        bigram_mi_mm,
        substream,
        xor_probe,
        opaque_label,
    }
}

fn has_word_token(data: &[u8], token: &[u8]) -> bool {
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut pos = 0usize;
    while let Some(rel) = data.get(pos..).and_then(|s| memchr::memmem::find(s, token)) {
        let start = pos.saturating_add(rel);
        let end = start.saturating_add(token.len());
        let prev_ok = start == 0 || !data.get(start - 1).copied().is_some_and(is_word);
        let next_ok = !data.get(end).copied().is_some_and(is_word);
        if prev_ok && next_ok {
            return true;
        }
        pos = start.saturating_add(1);
    }
    false
}

fn has_camo_loader_sink(data: &[u8]) -> bool {
    const LITERALS: &[&[u8]] = &[b"ctypes", b"memfd_create", b"mprotect", b"dlopen", b"Function("];
    LITERALS.iter().any(|n| memchr::memmem::find(data, n).is_some())
        || has_word_token(data, b"exec")
        || has_word_token(data, b"eval")
}

/// Dual-gated adversarial entropy-camouflaged loader detector (`>= 4096` B + exec/loader sink).
#[must_use]
pub fn detect_entropy_camouflaged_loader(data: &[u8]) -> bool {
    if data.len() < 4096 {
        return false;
    }
    let view = data.get(..data.len().min(262_144)).unwrap_or(data);
    if !has_camo_loader_sink(view) {
        return false;
    }
    let spec = renyi_spectrum(view);
    let printable = view.iter().filter(|&&b| is_printable_ascii(b)).count() as f64 / view.len() as f64;
    if printable >= 0.92
        && (4.2..=5.6).contains(&spec.h1)
        && spec.h1 > 0.0
        && (spec.h2 / spec.h1) >= 0.94
        && bigram_mutual_info_mm(view) < 0.035
    {
        return true;
    }
    let sub = substream_packing_metrics(view);
    let nz_count = view.iter().filter(|&&b| b != 0).count();
    sub.zero_ratio >= 0.30 && spec.h1 <= 5.8 && nz_count >= 256 && sub.nonzero_h1 >= 7.45
}
