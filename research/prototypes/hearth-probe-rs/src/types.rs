//! Shared data structures and types for `hearth-probe-rs`.

use serde::Serialize;
use std::collections::BTreeMap;

/// A single detection signal emitted by Stage 0, 1, 2, or 3.
#[derive(Debug, Clone, Serialize)]
pub struct Signal {
    pub code: String,
    pub severity: f64,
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
}

/// Output of Stage 1: gapless anchor windowing, deobfuscation, and XOR cryptanalysis.
#[derive(Debug, Default)]
pub struct Stage1Result {
    pub views: Vec<(String, Vec<u8>)>,
    pub obfuscation_signals: Vec<(String, f64, String)>,
}

/// Output of Stage 2: language-agnostic Abstract Capability Graph (ACG).
#[derive(Debug, Default)]
pub struct Stage2Result {
    pub capabilities: BTreeMap<String, Vec<String>>,
    pub signals: Vec<(String, f64, String, String)>,
    pub language_hint: String,
}

/// Output of Stage 3: binary, ELF/eBPF, syscall slicing, entropy, and bytecode analysis.
#[derive(Debug, Default)]
pub struct Stage3Result {
    pub format: String,
    pub signals: Vec<(String, f64, String, String)>,
    pub recovered_views: Vec<(String, Vec<u8>)>,
    pub syscalls: Vec<u32>,
}

/// Final calibrated Stage 4 verdict serialized as JSON by the CLI.
#[derive(Debug, Clone, Serialize)]
pub struct ScanVerdict {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub verdict: String,
    pub tier: String,
    pub score: f64,
    pub detected: bool,
    pub signals: Vec<Signal>,
    pub limits: Vec<String>,
    pub elapsed_ms: f64,
}
