// SPDX-License-Identifier: GPL-2.0-only
//! Internal data structures for `hearth-probe`.

use std::collections::BTreeMap;

/// A single detection signal emitted by Stage 0, 1, 2, 3, or 4B.
#[derive(Debug, Clone)]
pub struct Signal {
    pub code: String,
    pub severity: f64,
    #[allow(dead_code)]
    pub mitre: String,
    pub detail: String,
    pub stage: String,
}

impl Signal {
    pub fn new(
        code: impl Into<String>,
        severity: f64,
        mitre: impl Into<String>,
        detail: impl Into<String>,
        stage: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            severity,
            mitre: mitre.into(),
            detail: detail.into(),
            stage: stage.into(),
        }
    }
}

/// Output of Stage 0: container inspection, polyglot detection, and multi-offset carving.
#[derive(Debug, Default)]
pub struct Stage0Result {
    pub signals: Vec<(String, f64, String)>,
    pub extracted_views: Vec<(String, Vec<u8>)>,
    pub limits: Vec<String>,
    pub cred_families: Vec<String>,
}

/// Output of Stage 1: gapless anchor windowing, deobfuscation, and XOR cryptanalysis.
#[derive(Debug, Default)]
pub struct Stage1Result {
    pub views: Vec<(String, Vec<u8>)>,
    pub obfuscation_signals: Vec<(String, f64, String)>,
    pub reentry_views: Vec<(String, Vec<u8>)>,
    pub coverage_gaps: Vec<String>,
}

/// Output of Stage 2: language-agnostic Abstract Capability Graph (ACG).
#[derive(Debug, Default)]
pub struct Stage2Result {
    #[allow(dead_code)]
    pub capabilities: BTreeMap<String, Vec<String>>,
    pub signals: Vec<(String, f64, String, String)>,
    #[allow(dead_code)]
    pub language_hint: String,
}

/// Output of Stage 3: binary, ELF/eBPF, syscall slicing, entropy, and bytecode analysis.
#[derive(Debug, Default)]
pub struct Stage3Result {
    #[allow(dead_code)]
    pub format: String,
    pub signals: Vec<(String, f64, String, String)>,
    pub recovered_views: Vec<(String, Vec<u8>)>,
    #[allow(dead_code)]
    pub syscalls: Vec<u32>,
    pub coverage_gaps: Vec<String>,
}
