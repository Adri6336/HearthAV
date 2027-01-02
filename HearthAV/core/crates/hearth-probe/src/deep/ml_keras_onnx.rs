// SPDX-License-Identifier: GPL-2.0-only
//! Strict offset-0 Pickle stream-head grammar validator plus bounded zero-execution
//! Keras v3 (`.keras` `Lambda` bytecode) and ONNX (`external_data` path traversal) auditors.

use super::ml_artifacts::{decode_zip_member, find_valid_zip_eocd, read_le_u32, MlArtifactFinding};
pub(crate) use super::ml_pickle_head::is_pickle_stream_head;
pub use super::ml_onnx::{scan_onnx_bytes, scan_onnx_bytes_with_gaps};

const MAX_KERAS_CONFIG_BYTES: usize = 2 * 1024 * 1024;
const MAX_KERAS_META_BYTES: usize = 64 * 1024;
const MAX_JSON_NODES: usize = 16_384;
const MAX_JSON_DEPTH: usize = 32;

const SAFE_KERAS_CLASSES: &[&str] = &[
    "Sequential", "Functional", "Model", "Input", "InputLayer",
    "Dense", "EinsumDense", "Activation", "Dropout", "AlphaDropout", "GaussianDropout",
    "GaussianNoise", "SpatialDropout1D", "SpatialDropout2D", "SpatialDropout3D",
    "Flatten", "Reshape", "Permute", "RepeatVector", "Masking", "Embedding",
    "Conv1D", "Conv2D", "Conv3D", "Conv1DTranspose", "Conv2DTranspose", "Conv3DTranspose",
    "SeparableConv1D", "SeparableConv2D", "DepthwiseConv1D", "DepthwiseConv2D",
    "LocallyConnected1D", "LocallyConnected2D",
    "MaxPooling1D", "MaxPooling2D", "MaxPooling3D", "MaxPool1D", "MaxPool2D", "MaxPool3D",
    "AveragePooling1D", "AveragePooling2D", "AveragePooling3D", "AvgPool1D", "AvgPool2D", "AvgPool3D",
    "GlobalMaxPooling1D", "GlobalMaxPooling2D", "GlobalMaxPooling3D",
    "GlobalAveragePooling1D", "GlobalAveragePooling2D", "GlobalAveragePooling3D",
    "UpSampling1D", "UpSampling2D", "UpSampling3D",
    "ZeroPadding1D", "ZeroPadding2D", "ZeroPadding3D",
    "Cropping1D", "Cropping2D", "Cropping3D",
    "BatchNormalization", "LayerNormalization", "GroupNormalization", "UnitNormalization", "SpectralNormalization",
    "LSTM", "GRU", "SimpleRNN", "Bidirectional", "TimeDistributed", "StackedRNNCells", "RNN",
    "ConvLSTM1D", "ConvLSTM2D", "ConvLSTM3D",
    "Attention", "MultiHeadAttention", "AdditiveAttention",
    "Concatenate", "Add", "Subtract", "Multiply", "Average", "Maximum", "Minimum", "Dot",
    "ReLU", "LeakyReLU", "PReLU", "ELU", "ThresholdedReLU", "Softmax", "Identity",
    "Rescaling", "Normalization", "TextVectorization", "CategoryEncoding", "StringLookup",
    "IntegerLookup", "Discretization", "Hashing", "CenterCrop", "Resizing",
    "RandomFlip", "RandomRotation", "RandomZoom", "RandomContrast", "RandomBrightness", "RandomTranslation",
    "DTypePolicy", "MixedPrecisionPolicy", "FloatDTypePolicy",
    "Zeros", "Ones", "Constant", "RandomNormal", "RandomUniform", "TruncatedNormal",
    "VarianceScaling", "GlorotUniform", "GlorotNormal", "HeUniform", "HeNormal",
    "LecunUniform", "LecunNormal", "Orthogonal", "IdentityInitializer",
    "L1", "L2", "L1L2", "OrthogonalRegularizer",
    "MaxNorm", "MinMaxNorm", "NonNeg", "UnitNorm",
    "Adam", "AdamW", "SGD", "RMSprop", "Adagrad", "Adadelta", "Adamax", "Nadam", "Ftrl", "Lion", "Lamb",
    "ExponentialDecay", "PiecewiseConstantDecay", "PolynomialDecay", "InverseTimeDecay",
    "CosineDecay", "CosineDecayRestarts",
    "MeanSquaredError", "MeanAbsoluteError", "MeanAbsolutePercentageError", "Huber",
    "BinaryCrossentropy", "CategoricalCrossentropy", "SparseCategoricalCrossentropy",
    "KLDivergence", "CosineSimilarity", "Hinge", "SquaredHinge", "CategoricalHinge",
    "Accuracy", "BinaryAccuracy", "CategoricalAccuracy", "SparseCategoricalAccuracy",
    "TopKCategoricalAccuracy", "AUC", "Precision", "Recall", "Mean", "Sum",
];

const DANGEROUS_KERAS_MODULES: &[&str] = &[
    "builtins", "__builtin__", "posix", "nt", "os", "subprocess", "ctypes", "importlib", "sys", "socket", "urllib", "http",
    "shutil", "pickle", "marshal", "codecs", "operator", "pty", "tempfile", "pathlib", "runpy", "code", "types",
];

fn read_le_u16(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from(data.get(off).copied()?) | (u16::from(data.get(off + 1).copied()?) << 8))
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'), b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52), b'+' => Some(62), b'/' => Some(63), _ => None,
    }
}

fn decode_b64_prefix_4(tok: &[u8]) -> Option<[u8; 4]> {
    if tok.len() < 8 {
        return None;
    }
    let mut out = [0u8; 4];
    let mut n = 0usize;
    let mut i = 0usize;
    while i + 4 <= tok.len() && n < 4 {
        let c0 = b64_val(tok.get(i).copied()?)?;
        let c1 = b64_val(tok.get(i + 1).copied()?)?;
        let c2_b = tok.get(i + 2).copied()?;
        let c3_b = tok.get(i + 3).copied()?;
        let c2 = if c2_b == b'=' { 0 } else { b64_val(c2_b)? };
        let c3 = if c3_b == b'=' { 0 } else { b64_val(c3_b)? };
        if let Some(slot) = out.get_mut(n) {
            *slot = (c0 << 2) | (c1 >> 4);
            n += 1;
        }
        if c2_b != b'=' && n < 4 {
            if let Some(slot) = out.get_mut(n) {
                *slot = (c1 << 4) | (c2 >> 2);
                n += 1;
            }
        }
        if c3_b != b'=' && n < 4 {
            if let Some(slot) = out.get_mut(n) {
                *slot = (c2 << 6) | c3;
                n += 1;
            }
        }
        i += 4;
    }
    (n == 4).then_some(out)
}

fn keras_has_marshal_b64(text: &[u8]) -> bool {
    let mut i = 0usize;
    let mut seen = 0usize;
    while i < text.len() && seen < 64 {
        let is_b64 = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=');
        while i < text.len() && !text.get(i).copied().is_some_and(is_b64) {
            i += 1;
        }
        let start = i;
        while i < text.len() && text.get(i).copied().is_some_and(is_b64) {
            i += 1;
        }
        let tok = text.get(start..i).unwrap_or(&[]);
        if tok.len() >= 8 && tok.len() <= 87_384 {
            seen += 1;
            if let Some(head) = decode_b64_prefix_4(tok) {
                if head[0] == 0xE3 && head[1] <= 0x10 {
                    return true;
                }
            }
        }
    }
    false
}

fn json_key_has_str_value(text: &[u8], key: &[u8], values: &[&[u8]]) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = text.get(pos..).and_then(|s| memchr::memmem::find(s, key)) {
        let mut cur = pos.saturating_add(rel).saturating_add(key.len());
        while text.get(cur).is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) {
            cur += 1;
        }
        if text.get(cur) == Some(&b':') {
            cur += 1;
            while text.get(cur).is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) {
                cur += 1;
            }
            if text.get(cur) == Some(&b'"') {
                let vstart = cur + 1;
                if let Some(vend_rel) = text.get(vstart..vstart.saturating_add(64).min(text.len())).and_then(|s| s.iter().position(|&b| b == b'"')) {
                    let val = text.get(vstart..vstart + vend_rel).unwrap_or(&[]);
                    if values.contains(&val) {
                        return true;
                    }
                }
            }
        }
        pos = pos.saturating_add(rel).saturating_add(key.len());
    }
    false
}

fn has_word_needle(text: &[u8], needle: &[u8]) -> bool {
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut pos = 0usize;
    while let Some(rel) = text.get(pos..).and_then(|s| memchr::memmem::find(s, needle)) {
        let start = pos.saturating_add(rel);
        let end = start.saturating_add(needle.len());
        let prev_ok = start == 0 || !text.get(start - 1).copied().is_some_and(is_word);
        let next_ok = !text.get(end).copied().is_some_and(is_word);
        if prev_ok && next_ok {
            return true;
        }
        pos = start.saturating_add(1);
    }
    false
}

fn extract_keras_json_pair(data: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>, bool) {
    let Some(pk0) = data.get(..data.len().min(65_536)).and_then(|s| memchr::memmem::find(s, b"PK\x03\x04")) else {
        return (None, None, false);
    };
    let Some((eocd, total, cd_sz, cd_off)) = find_valid_zip_eocd(data) else {
        return (None, None, false);
    };
    let delta = eocd.saturating_sub(cd_off.saturating_add(cd_sz));
    let mut pos = cd_off.saturating_add(delta);
    let cd_end = cd_off.saturating_add(cd_sz).saturating_add(delta).min(eocd);
    let (mut count, mut cfg, mut meta, mut cfg_oversized) = (0usize, None, None, false);
    while pos.saturating_add(46) <= cd_end && count < total.min(1024) && data.get(pos..pos + 4) == Some(b"PK\x01\x02") {
        count += 1;
        let flags = read_le_u16(data, pos + 8).unwrap_or(0);
        let method = read_le_u16(data, pos + 10).unwrap_or(0);
        let comp_sz = read_le_u32(data, pos + 20).unwrap_or(0) as usize;
        let uncomp_sz = read_le_u32(data, pos + 24).unwrap_or(0) as usize;
        let name_len = read_le_u16(data, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_le_u16(data, pos + 30).unwrap_or(0) as usize;
        let cmt_len = read_le_u16(data, pos + 32).unwrap_or(0) as usize;
        let lfh_raw = read_le_u32(data, pos + 42).unwrap_or(0) as usize;
        let name = std::str::from_utf8(data.get(pos + 46..pos.saturating_add(46 + name_len).min(cd_end)).unwrap_or(&[])).unwrap_or("").to_ascii_lowercase();
        let next_cd = pos.saturating_add(46 + name_len + extra_len + cmt_len);
        if next_cd <= pos {
            break;
        }
        pos = next_cd;
        if (flags & 0x1) != 0 {
            continue;
        }
        let is_cfg = name == "config.json" || name.ends_with("/config.json");
        let is_meta = name == "metadata.json" || name.ends_with("/metadata.json");
        if !(is_cfg || is_meta) {
            continue;
        }
        let cap = if is_cfg { MAX_KERAS_CONFIG_BYTES } else { MAX_KERAS_META_BYTES };
        if uncomp_sz > cap || (comp_sz > 0 && uncomp_sz > 65_536 && uncomp_sz / comp_sz > 200) {
            if is_cfg {
                cfg_oversized = true;
            }
            continue;
        }
        let lfh_off = if delta > 0 {
            lfh_raw.saturating_add(delta)
        } else if data.get(lfh_raw..lfh_raw.saturating_add(4)) == Some(b"PK\x03\x04") {
            lfh_raw
        } else {
            lfh_raw.saturating_add(pk0)
        };
        if data.get(lfh_off..lfh_off.saturating_add(4)) != Some(b"PK\x03\x04") {
            continue;
        }
        let b_start = lfh_off.saturating_add(30 + usize::from(read_le_u16(data, lfh_off + 26).unwrap_or(0)) + usize::from(read_le_u16(data, lfh_off + 28).unwrap_or(0)));
        let raw = data.get(b_start..b_start.saturating_add(comp_sz).min(data.len())).unwrap_or(&[]);
        if let Some(blob) = decode_zip_member(raw, method, cap.saturating_add(1)) {
            if is_cfg && blob.len() > MAX_KERAS_CONFIG_BYTES {
                cfg_oversized = true;
            } else if is_cfg && cfg.is_none() {
                cfg = Some(blob);
            } else if is_meta && meta.is_none() {
                meta = Some(blob);
            }
        }
    }
    (cfg, meta, cfg_oversized)
}

#[derive(Default)]
struct KerasJsonScan {
    dangerous_mod: bool,
    unknown_mod: bool,
    has_lambda: bool,
    unknown_class: bool,
    lambda_exec: bool,
    invalid: bool,
    nodes: usize,
}

fn json_skip_ws(b: &[u8], pos: &mut usize) {
    while b.get(*pos).is_some_and(|c| matches!(c, b' ' | b'\t' | b'\r' | b'\n')) {
        *pos = pos.saturating_add(1);
    }
}

fn json_parse_string(b: &[u8], pos: &mut usize) -> Option<String> {
    if b.get(*pos) != Some(&b'"') {
        return None;
    }
    *pos = pos.saturating_add(1);
    let mut out = String::new();
    while let Some(&ch) = b.get(*pos) {
        *pos = pos.saturating_add(1);
        if ch == b'"' {
            return Some(out);
        }
        if ch == b'\\' {
            let esc = b.get(*pos).copied()?;
            *pos = pos.saturating_add(1);
            let mapped = match esc {
                b'"' => '"',
                b'\\' => '\\',
                b'/' => '/',
                b'b' => '\u{0008}',
                b'f' => '\u{000C}',
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                b'u' => {
                    let hex = std::str::from_utf8(b.get(*pos..pos.saturating_add(4))?).ok()?;
                    *pos = pos.saturating_add(4);
                    let cp = u32::from_str_radix(hex, 16).ok()?;
                    char::from_u32(cp).unwrap_or('\u{FFFD}')
                }
                _ => return None,
            };
            if out.len() < 4096 {
                out.push(mapped);
            }
        } else if ch < 0x20 {
            return None;
        } else if ch.is_ascii() {
            if out.len() < 4096 {
                out.push(ch as char);
            }
        } else {
            let rest = std::str::from_utf8(b.get((*pos - 1)..b.len().min(*pos + 3))?).ok().unwrap_or("");
            if let Some(c) = rest.chars().next() {
                if out.len() < 4096 {
                    out.push(c);
                }
                *pos = pos.saturating_add(c.len_utf8().saturating_sub(1));
            }
        }
    }
    None
}

fn check_keras_kv(key: &str, val: &str, st: &mut KerasJsonScan) {
    if key == "module" {
        let root = val.split('.').next().unwrap_or(val);
        if DANGEROUS_KERAS_MODULES.contains(&root) {
            st.dangerous_mod = true;
        } else if val.ends_with(".Lambda") || val.ends_with(".lambda") {
            st.has_lambda = true;
        } else if !val.starts_with("keras.")
            && !val.starts_with("keras_core.")
            && !val.starts_with("tensorflow.keras.")
            && !val.starts_with("tf_keras.")
            && val != "keras"
        {
            st.unknown_mod = true;
        }
    } else if key == "class_name" {
        if val == "Lambda" {
            st.has_lambda = true;
        } else if !SAFE_KERAS_CLASSES.contains(&val) {
            st.unknown_class = true;
        }
    }
}

fn json_walk_keras(b: &[u8], pos: &mut usize, depth: usize, st: &mut KerasJsonScan) -> bool {
    if depth > MAX_JSON_DEPTH || st.nodes >= MAX_JSON_NODES {
        st.invalid = true;
        return false;
    }
    st.nodes += 1;
    json_skip_ws(b, pos);
    let Some(&ch) = b.get(*pos) else {
        st.invalid = true;
        return false;
    };
    match ch {
        b'{' => {
            *pos += 1;
            json_skip_ws(b, pos);
            if b.get(*pos) == Some(&b'}') {
                *pos += 1;
                return true;
            }
            loop {
                json_skip_ws(b, pos);
                let Some(key) = json_parse_string(b, pos) else {
                    st.invalid = true;
                    return false;
                };
                json_skip_ws(b, pos);
                if b.get(*pos) != Some(&b':') {
                    st.invalid = true;
                    return false;
                }
                *pos += 1;
                json_skip_ws(b, pos);
                if b.get(*pos) == Some(&b'"') {
                    let Some(val) = json_parse_string(b, pos) else {
                        st.invalid = true;
                        return false;
                    };
                    check_keras_kv(&key, &val, st);
                    if !st.lambda_exec && (key == "function" || key == "code") {
                        let vb = val.as_bytes();
                        if has_word_needle(vb, b"exec")
                            || has_word_needle(vb, b"eval")
                            || has_word_needle(vb, b"subprocess")
                            || memchr::memmem::find(vb, b"os.system").is_some()
                            || keras_has_marshal_b64(vb)
                        {
                            st.lambda_exec = true;
                        }
                    }
                } else if !json_walk_keras(b, pos, depth + 1, st) {
                    return false;
                }
                json_skip_ws(b, pos);
                match b.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b'}') => {
                        *pos += 1;
                        return true;
                    }
                    _ => {
                        st.invalid = true;
                        return false;
                    }
                }
            }
        }
        b'[' => {
            *pos += 1;
            json_skip_ws(b, pos);
            if b.get(*pos) == Some(&b']') {
                *pos += 1;
                return true;
            }
            loop {
                if !json_walk_keras(b, pos, depth + 1, st) {
                    return false;
                }
                json_skip_ws(b, pos);
                match b.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b']') => {
                        *pos += 1;
                        return true;
                    }
                    _ => {
                        st.invalid = true;
                        return false;
                    }
                }
            }
        }
        b'"' => json_parse_string(b, pos).is_some(),
        b't' if b.get(*pos..pos.saturating_add(4)) == Some(b"true") => { *pos += 4; true }
        b'f' if b.get(*pos..pos.saturating_add(5)) == Some(b"false") => { *pos += 5; true }
        b'n' if b.get(*pos..pos.saturating_add(4)) == Some(b"null") => { *pos += 4; true }
        b'-' | b'0'..=b'9' => {
            while b.get(*pos).is_some_and(|c| c.is_ascii_digit() || matches!(c, b'-' | b'+' | b'.' | b'e' | b'E')) {
                *pos += 1;
            }
            true
        }
        _ => {
            st.invalid = true;
            false
        }
    }
}

/// Inspect Keras v3 ZIP (`config.json`) enforcing strict layer allowlist and returning explicit coverage gaps.
#[must_use]
pub fn scan_keras_zip_with_gaps(data: &[u8], ext: &str) -> (Vec<MlArtifactFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut gaps = Vec::new();
    if !data.starts_with(b"PK\x03\x04") {
        return (findings, gaps);
    }
    let (cfg_opt, meta, cfg_oversized) = extract_keras_json_pair(data);
    let is_keras = ext.eq_ignore_ascii_case("keras")
        || meta.as_deref().is_some_and(|m| memchr::memmem::find(m, b"\"keras_version\"").is_some());
    if !is_keras {
        return (findings, gaps);
    }
    if cfg_oversized {
        gaps.push("ml.keras.config_size_exceeded".to_string());
    }
    let Some(cfg) = cfg_opt else {
        return (findings, gaps);
    };
    let mut st = KerasJsonScan::default();
    let mut pos = 0usize;
    let _ = json_walk_keras(&cfg, &mut pos, 0, &mut st);
    let dangerous_lambda = (st.has_lambda || json_key_has_str_value(&cfg, b"\"class_name\"", &[b"Lambda"]))
        && (st.lambda_exec
            || has_word_needle(&cfg, b"exec")
            || has_word_needle(&cfg, b"eval")
            || has_word_needle(&cfg, b"subprocess")
            || memchr::memmem::find(&cfg, b"os.system").is_some()
            || keras_has_marshal_b64(&cfg));
    if st.dangerous_mod || dangerous_lambda {
        findings.push(MlArtifactFinding {
            code: "ml.keras.lambda_code_exec",
            severity: 8.8,
            detail: "Keras v3 model config embeds Lambda bytecode/code execution or dangerous Python module reference.".to_string(),
        });
    } else if st.has_lambda || st.unknown_class || st.unknown_mod {
        findings.push(MlArtifactFinding {
            code: "ml.keras.unsafe_custom_layer",
            severity: if st.has_lambda { 7.5 } else { 7.2 },
            detail: "Keras v3 model config declares Lambda or non-allowlisted custom layer/module.".to_string(),
        });
    }
    if st.invalid && findings.is_empty() {
        gaps.push("ml.keras.invalid_config_json".to_string());
    }
    (findings, gaps)
}

/// Inspect Keras v3 ZIP (`config.json`) for `Lambda` bytecode, custom layers, or dangerous module hooks.
#[must_use]
pub fn scan_keras_zip(data: &[u8], ext: &str) -> Vec<MlArtifactFinding> {
    scan_keras_zip_with_gaps(data, ext).0
}

