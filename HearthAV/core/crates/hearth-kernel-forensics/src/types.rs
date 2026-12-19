//! Core forensic types, strict safety budgets, RFC 8259 sanitization, and report collector.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

pub const SCHEMA_VERSION: &str = "1.0.0";
pub const ENGINE_NAME: &str = "hearth-kernel-forensics";

// Strict resource & bomb-protection budgets
pub const MAX_TOTAL_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_LKM_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_RAW_ARTIFACT_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_CARVE_DECOMP_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_RATIO: f64 = 32.0;
pub const RATIO_CHECK_MIN_OUT: usize = 2 * 1024 * 1024;
pub const RATIO_CHECK_MIN_IN: usize = 4096;
pub const MAX_MEMBERS: usize = 50_000;
pub const MAX_SEGMENTS: usize = 16;
pub const MAX_CPIO_NAME_BYTES: usize = 8192;
pub const MAX_MEMBER_BUFFER_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_TEXT_INSPECT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_ELF_SECTIONS: usize = 16_384;
pub const MAX_ELF_SYMBOLS: usize = 200_000;
pub const MAX_ASN1_DEPTH: usize = 32;
pub const MAX_ASN1_NODES: usize = 4096;
pub const MAX_DIR_DEPTH: usize = 64;
pub const MAX_DIR_FILES: usize = 100_000;
pub const DECOMP_CHUNK_SIZE: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Clean,
    Suspicious,
    HighRisk,
    CriticalCompromise,
    IncompleteGap,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub code: String,
    pub aliases: Vec<String>,
    pub severity: Severity,
    pub category: String,
    pub summary: String,
    pub evidence: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Gap {
    pub code: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub evidence: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForensicReport {
    pub schema_version: String,
    pub engine: String,
    pub target: String,
    pub artifact_type: String,
    pub verdict: Verdict,
    pub exit_code: i32,
    pub gaps_present: bool,
    pub elapsed_seconds: f64,
    pub indicators: Vec<String>,
    pub findings: Vec<Finding>,
    pub gaps: Vec<Gap>,
    pub metadata: BTreeMap<String, Value>,
    pub stats: BTreeMap<String, Value>,
}

/// Sanitization metadata for untrusted filename / path bytes.
#[derive(Debug, Clone)]
pub struct SanitizedName {
    pub text: String,
    pub invalid_utf8: bool,
    pub control_escaped: bool,
    pub bidi_detected: bool,
    pub bidi_codepoints: Vec<String>,
    pub raw_hex: Option<String>,
}

#[inline]
fn is_bidi_override(cp: u32) -> bool {
    matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069)
}

/// Sanitize untrusted filename / path bytes into strict RFC 8259 safe UTF-8 text:
///   - Invalid UTF-8 bytes become `\xHH`
///   - C0 (0x00..=0x1F) and DEL (0x7F) become `\xHH`
///   - C1 (0x80..=0x9F) and Bidi overrides become `\uHHHH`
///   - Valid international UTF-8 is preserved cleanly.
pub fn sanitize_bytes_name(raw: &[u8]) -> SanitizedName {
    let mut invalid_utf8 = false;
    let mut control_escaped = false;
    let mut bidi_detected = false;
    let mut bidi_set: BTreeSet<String> = BTreeSet::new();
    let mut out = String::with_capacity(raw.len());

    let mut i = 0usize;
    let n = raw.len();
    while i < n {
        let Some(&b) = raw.get(i) else {
            break;
        };
        if b < 0x80 {
            if b < 0x20 || b == 0x7F {
                out.push_str(&format!("\\x{b:02x}"));
                control_escaped = true;
            } else {
                out.push(char::from(b));
            }
            i += 1;
        } else {
            let seq_len = if (b & 0xE0) == 0xC0 {
                2usize
            } else if (b & 0xF0) == 0xE0 {
                3usize
            } else if (b & 0xF8) == 0xF0 {
                4usize
            } else {
                0usize
            };

            let mut decoded = false;
            if seq_len > 0 {
                if let Some(chunk) = raw.get(i..i.saturating_add(seq_len)) {
                    if let Ok(s) = std::str::from_utf8(chunk) {
                        let mut chars = s.chars();
                        if let (Some(ch), None) = (chars.next(), chars.next()) {
                            let cp = ch as u32;
                            if (0x80..=0x9F).contains(&cp) {
                                out.push_str(&format!("\\u{cp:04x}"));
                                control_escaped = true;
                            } else if is_bidi_override(cp) {
                                out.push_str(&format!("\\u{cp:04x}"));
                                bidi_detected = true;
                                bidi_set.insert(format!("U+{cp:04X}"));
                            } else {
                                out.push(ch);
                            }
                            i += seq_len;
                            decoded = true;
                        }
                    }
                }
            }

            if !decoded {
                out.push_str(&format!("\\x{b:02x}"));
                invalid_utf8 = true;
                i += 1;
            }
        }
    }

    let raw_hex = if invalid_utf8 || control_escaped || bidi_detected {
        Some(hex::encode(raw))
    } else {
        None
    };

    SanitizedName {
        text: out,
        invalid_utf8,
        control_escaped,
        bidi_detected,
        bidi_codepoints: bidi_set.into_iter().collect(),
        raw_hex,
    }
}

pub fn sanitize_str(s: &str) -> String {
    sanitize_bytes_name(s.as_bytes()).text
}

pub fn sanitize_text_preview(data: &[u8], max_len: usize) -> String {
    let take = data.len().min(max_len);
    let snippet = data.get(..take).unwrap_or(&[]);
    let mut out = String::with_capacity(snippet.len());
    for &b in snippet {
        if (0x20..=0x7E).contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}

pub fn sanitize_json_value(v: Value) -> Value {
    match v {
        Value::Null | Value::Bool(_) => v,
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Value::from(0.0);
                }
            }
            Value::Number(n)
        }
        Value::String(s) => Value::String(sanitize_str(&s)),
        Value::Array(arr) => Value::Array(arr.into_iter().map(sanitize_json_value).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, val) in map {
                out.insert(sanitize_str(&k), sanitize_json_value(val));
            }
            Value::Object(out)
        }
    }
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        if let Some(slot) = counts.get_mut(b as usize) {
            *slot += 1;
        }
    }
    let inv_n = 1.0 / (data.len() as f64);
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) * inv_n;
            h -= p * p.log2();
        }
    }
    let clamped = h.clamp(0.0, 8.0);
    (clamped * 10_000.0).round() / 10_000.0
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn round4(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 10_000.0).round() / 10_000.0
}

pub fn round2(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 100.0).round() / 100.0
}

/// Unified forensic report collector enforcing deduplication, RFC 8259 hygiene,
/// and fail-closed tri-state exit codes.
pub struct ReportBuilder {
    pub target: String,
    artifact_type: String,
    pub findings: Vec<Finding>,
    pub gaps: Vec<Gap>,
    pub indicators: BTreeSet<String>,
    pub metadata: BTreeMap<String, Value>,
    pub stats: BTreeMap<String, Value>,
    dedup: BTreeSet<String>,
    max_severity: Option<Severity>,
    started: Instant,
}

impl ReportBuilder {
    pub fn new(target: &str, artifact_type: &str) -> Self {
        Self {
            target: sanitize_str(target),
            artifact_type: artifact_type.to_string(),
            findings: Vec::new(),
            gaps: Vec::new(),
            indicators: BTreeSet::new(),
            metadata: BTreeMap::new(),
            stats: BTreeMap::new(),
            dedup: BTreeSet::new(),
            max_severity: None,
            started: Instant::now(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_finding(
        &mut self,
        code: &str,
        severity: Severity,
        category: &str,
        summary: String,
        evidence: Value,
        aliases: &[&str],
        dedup_key: Option<&str>,
    ) {
        if let Some(dk) = dedup_key {
            if !self.dedup.insert(dk.to_string()) {
                return;
            }
        }
        self.max_severity = Some(match self.max_severity {
            Some(prev) if prev >= severity => prev,
            _ => severity,
        });
        let alias_vec: Vec<String> = aliases.iter().map(|s| (*s).to_string()).collect();
        self.indicators.insert(code.to_string());
        for a in &alias_vec {
            self.indicators.insert(a.clone());
        }
        self.findings.push(Finding {
            code: code.to_string(),
            aliases: alias_vec,
            severity,
            category: category.to_string(),
            summary,
            evidence,
        });
    }

    pub fn add_gap(
        &mut self,
        code: &str,
        summary: String,
        evidence: Value,
        aliases: &[&str],
        dedup_key: Option<&str>,
    ) {
        if let Some(dk) = dedup_key {
            if !self.dedup.insert(dk.to_string()) {
                return;
            }
        }
        let alias_vec: Vec<String> = aliases.iter().map(|s| (*s).to_string()).collect();
        self.indicators.insert("INCOMPLETE_GAP".to_string());
        self.indicators.insert(code.to_string());
        for a in &alias_vec {
            self.indicators.insert(a.clone());
        }
        self.gaps.push(Gap {
            code: code.to_string(),
            aliases: alias_vec,
            summary,
            evidence,
        });
    }

    pub fn check_name_hygiene(&mut self, raw_name: &[u8], location: &str) -> String {
        let info = sanitize_bytes_name(raw_name);
        if info.bidi_detected {
            let dk = format!("bidi:{location}:{}", info.raw_hex.as_deref().unwrap_or(""));
            self.add_finding(
                "FILENAME_BIDI_OVERRIDE_DETECTED",
                Severity::High,
                "hygiene",
                format!("Unicode Bidi override character detected in name at {location}"),
                serde_json::json!({
                    "location": location,
                    "sanitized_name": info.text,
                    "bidi_codepoints": info.bidi_codepoints,
                    "raw_hex": info.raw_hex.unwrap_or_default(),
                }),
                &[],
                Some(&dk),
            );
        }
        info.text
    }

    pub fn merge_subreport(
        &mut self,
        sub: &ForensicReport,
        source_label: &str,
        extra_evidence: Option<&serde_json::Map<String, Value>>,
    ) {
        for f in &sub.findings {
            let mut ev = match f.evidence.clone() {
                Value::Object(m) => m,
                other => {
                    let mut m = serde_json::Map::new();
                    m.insert("value".to_string(), other);
                    m
                }
            };
            ev.insert(
                "source_artifact".to_string(),
                Value::String(source_label.to_string()),
            );
            if let Some(extra) = extra_evidence {
                for (k, v) in extra {
                    ev.insert(k.clone(), v.clone());
                }
            }
            let alias_refs: Vec<&str> = f.aliases.iter().map(String::as_str).collect();
            self.add_finding(
                &f.code,
                f.severity,
                &f.category,
                f.summary.clone(),
                Value::Object(ev),
                &alias_refs,
                None,
            );
        }

        for g in &sub.gaps {
            let mut ev = match g.evidence.clone() {
                Value::Object(m) => m,
                other => {
                    let mut m = serde_json::Map::new();
                    m.insert("value".to_string(), other);
                    m
                }
            };
            ev.insert(
                "source_artifact".to_string(),
                Value::String(source_label.to_string()),
            );
            if let Some(extra) = extra_evidence {
                for (k, v) in extra {
                    ev.insert(k.clone(), v.clone());
                }
            }
            let alias_refs: Vec<&str> = g.aliases.iter().map(String::as_str).collect();
            self.add_gap(&g.code, g.summary.clone(), Value::Object(ev), &alias_refs, None);
        }

        if !sub.findings.is_empty() || !sub.gaps.is_empty() {
            for ind in &sub.indicators {
                self.indicators.insert(ind.clone());
            }
        }
    }

    pub fn build(self) -> ForensicReport {
        let elapsed = round4(self.started.elapsed().as_secs_f64());
        let gaps_present = !self.gaps.is_empty();
        let (verdict, exit_code) = if !self.findings.is_empty() {
            let v = match self.max_severity {
                Some(Severity::Critical) => Verdict::CriticalCompromise,
                Some(Severity::High) => Verdict::HighRisk,
                _ => Verdict::Suspicious,
            };
            (v, 1)
        } else if gaps_present {
            (Verdict::IncompleteGap, 2)
        } else {
            (Verdict::Clean, 0)
        };

        let findings = self
            .findings
            .into_iter()
            .map(|f| Finding {
                code: sanitize_str(&f.code),
                aliases: f.aliases.into_iter().map(|a| sanitize_str(&a)).collect(),
                severity: f.severity,
                category: sanitize_str(&f.category),
                summary: sanitize_str(&f.summary),
                evidence: sanitize_json_value(f.evidence),
            })
            .collect();

        let gaps = self
            .gaps
            .into_iter()
            .map(|g| Gap {
                code: sanitize_str(&g.code),
                aliases: g.aliases.into_iter().map(|a| sanitize_str(&a)).collect(),
                summary: sanitize_str(&g.summary),
                evidence: sanitize_json_value(g.evidence),
            })
            .collect();

        let metadata = self
            .metadata
            .into_iter()
            .map(|(k, v)| (sanitize_str(&k), sanitize_json_value(v)))
            .collect();

        let stats = self
            .stats
            .into_iter()
            .map(|(k, v)| (sanitize_str(&k), sanitize_json_value(v)))
            .collect();

        let indicators = self
            .indicators
            .into_iter()
            .map(|s| sanitize_str(&s))
            .collect();

        ForensicReport {
            schema_version: SCHEMA_VERSION.to_string(),
            engine: ENGINE_NAME.to_string(),
            target: sanitize_str(&self.target),
            artifact_type: sanitize_str(&self.artifact_type),
            verdict,
            exit_code,
            gaps_present,
            elapsed_seconds: elapsed,
            indicators,
            findings,
            gaps,
            metadata,
            stats,
        }
    }
}
