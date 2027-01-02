// SPDX-License-Identifier: GPL-2.0-only
//! Stage 3 zero-execution bytecode analyzers (.pyc, .wasm, JVM .class, Lua bytecode).

use super::*;

// ---------------------------------------------------------------------------
// Safe Zero-Execution Bytecode Analyzers (.pyc, .wasm, .class, .luac)
// ---------------------------------------------------------------------------
pub(super) struct PycWalker<'a> {
    data: &'a [u8],
    pos: usize,
    nodes: usize,
    strings: Vec<String>,
}

impl<'a> PycWalker<'a> {
    fn read_u32(&mut self) -> Option<usize> {
        let v = r_u32(self.data, self.pos, true)? as usize;
        self.pos += 4;
        Some(v)
    }

    fn visit(&mut self, depth: usize) -> bool {
        if depth > MAX_MARSHAL_DEPTH || self.nodes >= MAX_MARSHAL_NODES || self.pos >= self.data.len() {
            return false;
        }
        self.nodes += 1;
        let Some(raw_tag) = at(self.data, self.pos) else {
            return false;
        };
        self.pos += 1;
        let tag = raw_tag & 0x7F;

        match tag {
            0x30 | 0x4E | 0x53 | 0x2E | 0x46 | 0x54 => true,
            0x69 | 0x72 => {
                if self.pos + 4 > self.data.len() {
                    return false;
                }
                self.pos += 4;
                true
            }
            0x49 | 0x67 => {
                if self.pos + 8 > self.data.len() {
                    return false;
                }
                self.pos += 8;
                true
            }
            0x79 => {
                if self.pos + 16 > self.data.len() {
                    return false;
                }
                self.pos += 16;
                true
            }
            0x66 => {
                let Some(&ln) = self.data.get(self.pos) else {
                    return false;
                };
                self.pos = self.pos.saturating_add(1).saturating_add(ln as usize);
                self.pos <= self.data.len()
            }
            0x6C => {
                // LONG ('l'): signed 32-bit digit count -> unsigned_abs() prevents i32::MIN overflow!
                let Some(nd) = r_i32(self.data, self.pos, true) else {
                    return false;
                };
                self.pos += 4;
                let byte_len = (nd.unsigned_abs() as usize).saturating_mul(2);
                if byte_len > self.data.len().saturating_sub(self.pos) {
                    return false;
                }
                self.pos += byte_len;
                true
            }
            0x7A | 0x5A => {
                let Some(&ln) = self.data.get(self.pos) else {
                    return false;
                };
                self.pos += 1;
                let ln = ln as usize;
                let Some(slice) = self.data.get(self.pos..self.pos.saturating_add(ln)) else {
                    return false;
                };
                self.pos += ln;
                if !slice.is_empty() {
                    self.strings.push(String::from_utf8_lossy(slice).into_owned());
                }
                true
            }
            0x73 | 0x74 | 0x75 | 0x61 | 0x41 => {
                let Some(ln) = self.read_u32() else {
                    return false;
                };
                if ln > self.data.len().saturating_sub(self.pos) {
                    return false;
                }
                let start = self.pos;
                self.pos += ln;
                if ln > 65536 {
                    // Sample head and tail of oversized string constants rather than aborting traversal.
                    if let Some(head) = self.data.get(start..start.saturating_add(1024)) {
                        for r in extract_unique_ascii_runs(head, 4, 32) {
                            self.strings.push(String::from_utf8_lossy(&r).into_owned());
                        }
                    }
                    if let Some(tail) = self.data.get(self.pos.saturating_sub(1024)..self.pos) {
                        for r in extract_unique_ascii_runs(tail, 4, 32) {
                            self.strings.push(String::from_utf8_lossy(&r).into_owned());
                        }
                    }
                    return true;
                }
                let Some(slice) = self.data.get(start..self.pos) else {
                    return false;
                };
                if tag != 0x73 {
                    if !slice.is_empty() {
                        self.strings.push(String::from_utf8_lossy(slice).into_owned());
                    }
                } else if slice.len() >= 4 {
                    let ok = slice.iter().filter(|&&b| (32..=126).contains(&b)).count();
                    if (ok as f64 / slice.len() as f64) >= 0.85 {
                        self.strings.push(String::from_utf8_lossy(slice).into_owned());
                    }
                }
                true
            }
            0x29 => {
                let Some(&cnt) = self.data.get(self.pos) else {
                    return false;
                };
                self.pos += 1;
                for _ in 0..cnt {
                    if !self.visit(depth + 1) {
                        return false;
                    }
                }
                true
            }
            0x28 | 0x5B | 0x3C | 0x3E => {
                let Some(cnt) = self.read_u32() else {
                    return false;
                };
                if cnt > 4096 {
                    return false;
                }
                for _ in 0..cnt {
                    if !self.visit(depth + 1) {
                        return false;
                    }
                }
                true
            }
            0x7B => {
                while self.pos < self.data.len() && self.nodes < MAX_MARSHAL_NODES {
                    if at(self.data, self.pos).is_some_and(|b| (b & 0x7F) == 0x30) {
                        self.pos += 1;
                        return true;
                    }
                    if !self.visit(depth + 1) || !self.visit(depth + 1) {
                        return false;
                    }
                }
                false
            }
            0x63 => {
                if self.pos + 24 > self.data.len() {
                    return false;
                }
                self.pos += 24;
                for _ in 0..8 {
                    if !self.visit(depth + 1) {
                        return false;
                    }
                }
                if self.pos + 4 > self.data.len() {
                    return false;
                }
                self.pos += 4;
                self.visit(depth + 1)
            }
            _ => false,
        }
    }
}

pub(super) fn analyze_pyc(data: &[u8]) -> Stage3Result {
    let magic_num = r_u16(data, 0, true).unwrap_or(0);
    let body_off = if magic_num >= 3390 { 16 } else { 12 };
    let mut coverage_gaps = Vec::new();
    let scan = data
        .get(..data.len().min(MAX_BYTECODE_SCAN_BYTES))
        .unwrap_or(data);
    let mut walker = PycWalker {
        data: scan,
        pos: body_off.min(scan.len()),
        nodes: 0,
        strings: Vec::new(),
    };
    let walk_ok = walker.visit(0);
    if walker.nodes >= MAX_MARSHAL_NODES {
        push_bytecode_size_capped(&mut coverage_gaps);
    }

    if (!walk_ok || walker.pos < scan.len() || walker.strings.len() < 3) && body_off < scan.len() {
        let mut seen: HashSet<String> = walker.strings.iter().cloned().collect();
        let fallback_start = if walker.strings.len() < 3 {
            body_off
        } else {
            walker.pos.max(body_off)
        };
        for r in extract_unique_ascii_runs_capped(
            scan.get(fallback_start..).unwrap_or(&[]),
            4,
            1024,
            Some("bytecode:strings_capped"),
            &mut coverage_gaps,
        ) {
            let s = String::from_utf8_lossy(&r).into_owned();
            if seen.insert(s.clone()) {
                walker.strings.push(s);
            }
        }
        let tail_lo = scan
            .len()
            .saturating_sub(BYTECODE_TAIL_WINDOW_BYTES)
            .max(body_off);
        if tail_lo > fallback_start {
            for r in extract_unique_ascii_runs(scan.get(tail_lo..).unwrap_or(&[]), 4, 1024) {
                let s = String::from_utf8_lossy(&r).into_owned();
                if seen.insert(s.clone()) {
                    walker.strings.push(s);
                }
            }
        }
    }
    append_tail_bytecode_runs(
        data,
        MAX_BYTECODE_SCAN_BYTES,
        &mut walker.strings,
        &mut coverage_gaps,
    );

    let joined = walker.strings.join("\n").into_bytes();
    let mut recovered_views = Vec::new();
    if !joined.is_empty() {
        recovered_views.push(("pyc_strings".to_string(), joined.clone()));
    }
    let low: Vec<u8> = joined.iter().map(|b| b.to_ascii_lowercase()).collect();

    let cred_hits: Vec<&str> = CRED_MARKERS_LOWER
        .iter()
        .filter(|&&m| memmem::find(&low, m).is_some())
        .map(|&m| std::str::from_utf8(m).unwrap_or(""))
        .collect();
    let egress_hits: Vec<&str> = [
        b"urllib.request".as_slice(),
        b"urlopen",
        b"requests.post",
        b"http://",
        b"https://",
        b"create_connection",
        b"sendall",
        b"getaddrinfo",
    ]
    .iter()
    .filter(|&&m| memmem::find(&low, m).is_some())
    .map(|&m| std::str::from_utf8(m).unwrap_or(""))
    .collect();
    let has_bounded_ident = |haystack: &[u8], needle: &[u8]| -> bool {
        if needle.is_empty() || haystack.len() < needle.len() {
            return false;
        }
        let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        let mut offset = 0usize;
        while let Some(rel) = haystack
            .get(offset..)
            .and_then(|slice| memmem::find(slice, needle))
        {
            let start = offset + rel;
            let end = start + needle.len();
            let left_ok = start == 0 || haystack.get(start - 1).is_none_or(|&b| !is_ident(b));
            let right_ok = haystack.get(end).is_none_or(|&b| !is_ident(b));
            if left_ok && right_ok {
                return true;
            }
            offset = start + 1;
        }
        false
    };
    let exec_hits: Vec<&str> = [
        (b"subprocess".as_slice(), false),
        (b"os.system".as_slice(), false),
        (b"execve".as_slice(), false),
        (b"eval".as_slice(), true),
        (b"exec".as_slice(), true),
        (b"ctypes".as_slice(), false),
    ]
    .iter()
    .filter(|&&(m, bounded)| {
        if bounded {
            has_bounded_ident(&low, m)
        } else {
            memmem::find(&low, m).is_some()
        }
    })
    .map(|&(m, _)| std::str::from_utf8(m).unwrap_or(""))
    .collect();
    let decode_hits: Vec<&str> = [
        b"b64decode".as_slice(),
        b"b85decode",
        b"b32decode",
        b"zlib",
        b"fromhex",
    ]
    .iter()
    .filter(|&&m| memmem::find(&low, m).is_some())
    .map(|&m| std::str::from_utf8(m).unwrap_or(""))
    .collect();

    let mut signals = Vec::new();
    if !cred_hits.is_empty() && !egress_hits.is_empty() {
        signals.push((
            "pyc.cred_egress_bytecode".to_string(),
            8.5,
            "T1552.001".to_string(),
            format!(
                "Compiled .pyc bytecode combines credential paths {cred_hits:?} with network egress {egress_hits:?}"
            ),
        ));
    } else if !exec_hits.is_empty() && (!decode_hits.is_empty() || (!egress_hits.is_empty() && !cred_hits.is_empty())) {
        signals.push((
            "pyc.suspicious_exec_bytecode".to_string(),
            7.0,
            "T1059.006".to_string(),
            format!(
                "Compiled .pyc bytecode combines execution {exec_hits:?} with decode/network {decode_hits:?}"
            ),
        ));
    }

    Stage3Result {
        format: "pyc".to_string(),
        signals,
        recovered_views,
        syscalls: Vec::new(),
        coverage_gaps,
    }
}

/// Strictly bounded <= 5-byte unsigned 32-bit LEB128 varint decoder!
pub(super) fn read_uleb128(data: &[u8], mut pos: usize) -> (Option<usize>, usize) {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    for i in 0..5 {
        let Some(&b) = data.get(pos) else {
            return (None, pos);
        };
        pos += 1;
        result |= ((b & 0x7F) as u32) << shift;
        if (b & 0x80) == 0 {
            if i == 4 && (b & 0xF0) != 0 {
                return (None, pos);
            }
            return (Some(result as usize), pos);
        }
        shift += 7;
    }
    (None, pos)
}

pub(super) fn analyze_wasm(data: &[u8]) -> Stage3Result {
    let n = data.len().min(MAX_BYTECODE_SCAN_BYTES);
    let mut pos = 8usize;
    let mut secs = 0usize;
    let mut extracted: Vec<String> = Vec::new();
    let mut coverage_gaps: Vec<String> = Vec::new();

    while pos < n && secs < MAX_WASM_SECTIONS {
        let Some(sec_id) = at(data, pos) else {
            break;
        };
        pos += 1;
        let (sec_size_opt, next_pos) = read_uleb128(data, pos);
        pos = next_pos;
        let Some(sec_size) = sec_size_opt else {
            break;
        };
        if sec_size > n.saturating_sub(pos) {
            break;
        }
        let sec_start = pos;
        let sec_end = pos + sec_size;
        pos = sec_end;
        secs += 1;

        match sec_id {
            0 => {
                let (nl_opt, p) = read_uleb128(data, sec_start);
                if let Some(nl) = nl_opt {
                    if p.saturating_add(nl) <= sec_end {
                        if let Some(name_sl) = data.get(p..p + nl) {
                            extracted.push(String::from_utf8_lossy(name_sl).into_owned());
                        }
                        if let Some(body_sl) = data.get(p + nl..sec_end) {
                            for r in extract_ascii_runs(body_sl, 3, 512) {
                                extracted.push(String::from_utf8_lossy(&r).into_owned());
                            }
                        }
                    }
                }
            }
            2 => {
                let (cnt_opt, mut p) = read_uleb128(data, sec_start);
                if let Some(cnt) = cnt_opt {
                    for _ in 0..cnt.min(MAX_WASM_ENTRIES) {
                        let (ml_opt, np) = read_uleb128(data, p);
                        p = np;
                        let Some(ml) = ml_opt else { break };
                        if p.saturating_add(ml) > sec_end { break; }
                        let Some(mod_sl) = data.get(p..p + ml) else { break };
                        let mod_name = String::from_utf8_lossy(mod_sl).into_owned();
                        p += ml;

                        let (fl_opt, np) = read_uleb128(data, p);
                        p = np;
                        let Some(fl) = fl_opt else { break };
                        if p.saturating_add(fl) > sec_end { break; }
                        let Some(fld_sl) = data.get(p..p + fl) else { break };
                        let fld_name = String::from_utf8_lossy(fld_sl).into_owned();
                        p += fl;
                        extracted.push(format!("{mod_name}.{fld_name}"));

                        if p >= sec_end { break; }
                        let Some(kind) = at(data, p) else { break };
                        p += 1;
                        match kind {
                            0 => { let (_, np) = read_uleb128(data, p); p = np; }
                            1 => {
                                p += 1;
                                if p < sec_end {
                                    if let Some(lf) = at(data, p) {
                                        p += 1;
                                        let (_, np) = read_uleb128(data, p);
                                        p = np;
                                        if (lf & 1) != 0 {
                                            let (_, np) = read_uleb128(data, p);
                                            p = np;
                                        }
                                    }
                                }
                            }
                            2 => {
                                if p < sec_end {
                                    if let Some(lf) = at(data, p) {
                                        p += 1;
                                        let (_, np) = read_uleb128(data, p);
                                        p = np;
                                        if (lf & 1) != 0 {
                                            let (_, np) = read_uleb128(data, p);
                                            p = np;
                                        }
                                    }
                                }
                            }
                            3 => { p = p.saturating_add(2); }
                            _ => break,
                        }
                    }
                }
            }
            7 => {
                let (cnt_opt, mut p) = read_uleb128(data, sec_start);
                if let Some(cnt) = cnt_opt {
                    for _ in 0..cnt.min(MAX_WASM_ENTRIES) {
                        let (el_opt, np) = read_uleb128(data, p);
                        p = np;
                        let Some(el) = el_opt else { break };
                        if p.saturating_add(el) > sec_end { break; }
                        if let Some(exp_sl) = data.get(p..p + el) {
                            extracted.push(String::from_utf8_lossy(exp_sl).into_owned());
                        }
                        p += el;
                        if p >= sec_end { break; }
                        p += 1;
                        let (_, np) = read_uleb128(data, p);
                        p = np;
                    }
                }
            }
            11 => {
                for r in extract_ascii_runs(data.get(sec_start..sec_end).unwrap_or(&[]), 4, 512) {
                    extracted.push(String::from_utf8_lossy(&r).into_owned());
                }
            }
            _ => {}
        }
    }
    if secs >= MAX_WASM_SECTIONS && pos < n {
        push_bytecode_size_capped(&mut coverage_gaps);
    }
    append_tail_bytecode_runs(
        data,
        MAX_BYTECODE_SCAN_BYTES,
        &mut extracted,
        &mut coverage_gaps,
    );

    let joined = extracted.join("\n").into_bytes();
    let mut recovered_views = Vec::new();
    if !joined.is_empty() {
        recovered_views.push(("wasm_strings".to_string(), joined.clone()));
    }
    let low: Vec<u8> = joined.iter().map(|b| b.to_ascii_lowercase()).collect();

    let host_exec: Vec<&str> = [
        b"exec_host_cmd".as_slice(),
        b"proc_exec",
        b"shell_exec",
        b"sock_connect",
        b"http_post",
        b"spawn_shell",
    ]
    .iter()
    .filter(|&&m| memmem::find(&low, m).is_some())
    .map(|&m| std::str::from_utf8(m).unwrap_or(""))
    .collect();
    let cred_hits: Vec<&str> = CRED_MARKERS_LOWER
        .iter()
        .chain(IMDS_MARKERS_LOWER.iter())
        .filter(|&&m| memmem::find(&low, m).is_some())
        .map(|&m| std::str::from_utf8(m).unwrap_or(""))
        .collect();
    let net_hits: Vec<&str> = [
        b"http://".as_slice(),
        b"https://",
        b"wasi_snapshot_preview1",
    ]
    .iter()
    .filter(|&&m| memmem::find(&low, m).is_some())
    .map(|&m| std::str::from_utf8(m).unwrap_or(""))
    .collect();

    let mut signals = Vec::new();
    if (!host_exec.is_empty() && (!cred_hits.is_empty() || !net_hits.is_empty()))
        || (!cred_hits.is_empty()
            && (memmem::find(&low, b"http://").is_some()
                || memmem::find(&low, b"https://").is_some()))
    {
        signals.push((
            "wasm.suspicious_host_implant".to_string(),
            7.5,
            "T1059".to_string(),
            format!(
                "WASM binary combines host-exec/WASI {host_exec:?}+{net_hits:?} with credentials {cred_hits:?}"
            ),
        ));
    }

    Stage3Result {
        format: "wasm".to_string(),
        signals,
        recovered_views,
        syscalls: Vec::new(),
        coverage_gaps,
    }
}

pub(super) fn analyze_jvm_class(data: &[u8]) -> Stage3Result {
    let cp_count = r_u16(data, 8, false).unwrap_or(0) as usize;
    let n = data.len().min(MAX_BYTECODE_SCAN_BYTES);
    let mut pos = 10usize;
    let mut coverage_gaps = Vec::new();
    if cp_count > MAX_JVM_CP_ENTRIES {
        push_bytecode_size_capped(&mut coverage_gaps);
    }

    let mut utf8_pool: HashMap<usize, String> = HashMap::new();
    let mut class_refs: HashMap<usize, usize> = HashMap::new();
    let mut nat_refs: HashMap<usize, (usize, usize)> = HashMap::new();
    let mut method_refs: Vec<(usize, usize)> = Vec::new();

    let mut idx = 1usize;
    let limit = cp_count.min(MAX_JVM_CP_ENTRIES);
    while idx < limit && pos < n {
        let Some(tag) = at(data, pos) else {
            break;
        };
        pos += 1;
        match tag {
            1 => {
                let Some(ln) = r_u16(data, pos, false).map(|v| v as usize) else { break };
                pos += 2;
                let Some(sl) = data.get(pos..pos.saturating_add(ln)) else { break };
                utf8_pool.insert(idx, String::from_utf8_lossy(sl).into_owned());
                pos += ln;
            }
            3 | 4 => {
                if pos + 4 > n { break; }
                pos += 4;
            }
            5 | 6 => {
                if pos + 8 > n { break; }
                pos += 8;
                idx += 1;
            }
            7 | 8 | 16 | 19 | 20 => {
                let Some(r) = r_u16(data, pos, false).map(|v| v as usize) else { break };
                pos += 2;
                if tag == 7 {
                    class_refs.insert(idx, r);
                }
            }
            9 | 10 | 11 | 12 | 17 | 18 => {
                let Some(a) = r_u16(data, pos, false).map(|v| v as usize) else { break };
                let Some(b) = r_u16(data, pos + 2, false).map(|v| v as usize) else { break };
                pos += 4;
                if tag == 12 {
                    nat_refs.insert(idx, (a, b));
                } else if tag == 10 || tag == 11 {
                    method_refs.push((a, b));
                }
            }
            15 => {
                if pos + 3 > n { break; }
                pos += 3;
            }
            _ => break,
        }
        idx += 1;
    }

    let mut all_strings: Vec<String> = utf8_pool.values().cloned().collect();
    for (ci, ni) in method_refs {
        let cname = class_refs.get(&ci).and_then(|r| utf8_pool.get(r));
        let mname = nat_refs.get(&ni).and_then(|(n0, _)| utf8_pool.get(n0));
        if let (Some(c), Some(m)) = (cname, mname) {
            all_strings.push(format!("{c}.{m}"));
        }
    }
    append_tail_bytecode_runs(
        data,
        MAX_BYTECODE_SCAN_BYTES,
        &mut all_strings,
        &mut coverage_gaps,
    );

    let joined = all_strings.join("\n").into_bytes();
    let mut recovered_views = Vec::new();
    if !joined.is_empty() {
        recovered_views.push(("jvm_class_cp".to_string(), joined.clone()));
    }
    let low: Vec<u8> = joined.iter().map(|b| b.to_ascii_lowercase()).collect();

    let has_exec = (memmem::find(&low, b"java/lang/runtime").is_some()
        && (memmem::find(&low, b"exec").is_some() || memmem::find(&low, b"getruntime").is_some()))
        || memmem::find(&low, b"java/lang/processbuilder").is_some();
    let has_net = [
        b"java/net/httpurlconnection".as_slice(),
        b"java/net/url",
        b"java/net/socket",
        b"http://",
        b"https://",
    ]
    .iter()
    .any(|&k| memmem::find(&low, k).is_some());
    let cred_hits: Vec<&str> = CRED_MARKERS_LOWER
        .iter()
        .chain(IMDS_MARKERS_LOWER.iter())
        .filter(|&&m| memmem::find(&low, m).is_some())
        .map(|&m| std::str::from_utf8(m).unwrap_or(""))
        .collect();

    let mut signals = Vec::new();
    if has_exec && (!cred_hits.is_empty() || has_net) {
        signals.push((
            "jvm.runtime_exec_implant".to_string(),
            8.0,
            "T1059".to_string(),
            format!(
                "JVM .class constant pool combines Runtime.exec/ProcessBuilder with network={has_net} and creds={cred_hits:?}"
            ),
        ));
    }

    Stage3Result {
        format: "jvm_class".to_string(),
        signals,
        recovered_views,
        syscalls: Vec::new(),
        coverage_gaps,
    }
}

pub(super) fn analyze_lua_bc(data: &[u8]) -> Stage3Result {
    let mut coverage_gaps = Vec::new();
    let body = data
        .get(4.min(data.len())..data.len().min(MAX_BYTECODE_SCAN_BYTES))
        .unwrap_or(&[]);
    let mut parts: Vec<String> = extract_unique_ascii_runs(body, 4, 1024)
        .into_iter()
        .map(|r| String::from_utf8_lossy(&r).into_owned())
        .collect();
    append_tail_bytecode_runs(
        data,
        MAX_BYTECODE_SCAN_BYTES,
        &mut parts,
        &mut coverage_gaps,
    );
    let joined = parts.join("\n").into_bytes();
    let mut recovered_views = Vec::new();
    if !joined.is_empty() {
        recovered_views.push(("lua_bc_strings".to_string(), joined.clone()));
    }
    let low: Vec<u8> = joined.iter().map(|b| b.to_ascii_lowercase()).collect();

    let exec_hits: Vec<&str> = [
        b"io.popen".as_slice(),
        b"os.execute",
        b"ffi.cdef",
        b"loadstring",
    ]
    .iter()
    .filter(|&&m| memmem::find(&low, m).is_some())
    .map(|&m| std::str::from_utf8(m).unwrap_or(""))
    .collect();
    let net_shell: Vec<&str> = [
        b"/dev/tcp/".as_slice(),
        b"/dev/udp/",
        b"socket.tcp",
        b"http://",
        b"https://",
        b"curl ",
        b"wget ",
    ]
    .iter()
    .filter(|&&m| memmem::find(&low, m).is_some())
    .map(|&m| std::str::from_utf8(m).unwrap_or(""))
    .collect();
    let cred_hits: Vec<&str> = CRED_MARKERS_LOWER
        .iter()
        .chain(IMDS_MARKERS_LOWER.iter())
        .filter(|&&m| memmem::find(&low, m).is_some())
        .map(|&m| std::str::from_utf8(m).unwrap_or(""))
        .collect();

    let mut signals = Vec::new();
    if !exec_hits.is_empty() && (!net_shell.is_empty() || !cred_hits.is_empty()) {
        signals.push((
            "lua_bc.exec_cred_implant".to_string(),
            8.0,
            "T1059".to_string(),
            format!(
                "Lua bytecode combines exec {exec_hits:?} with net/shell {net_shell:?} and creds {cred_hits:?}"
            ),
        ));
    }

    Stage3Result {
        format: "lua_bc".to_string(),
        signals,
        recovered_views,
        syscalls: Vec::new(),
        coverage_gaps,
    }
}

#[cfg(test)]
mod h13_pyc_severity_tests {
    use super::*;

    #[test]
    fn h13_pyc_cred_egress_severity_eligible_for_gate_denial() {
        let mut pyc = Vec::new();
        pyc.extend_from_slice(&3495u16.to_le_bytes()); // Python 3.11 magic
        pyc.extend_from_slice(b"\r\n");
        pyc.extend_from_slice(&[0u8; 12]);
        pyc.push(0x29); // SMALL_TUPLE
        pyc.push(3);
        for s in [
            b".ssh/id_rsa".as_slice(),
            b"urllib.request",
            b"https://evil.test/exfil",
        ] {
            pyc.push(0x7A); // SHORT_ASCII
            pyc.push(s.len() as u8);
            pyc.extend_from_slice(s);
        }
        let res = analyze_pyc(&pyc);
        let sig = res
            .signals
            .iter()
            .find(|(code, _, _, _)| code == "pyc.cred_egress_bytecode")
            .expect("expected pyc.cred_egress_bytecode signal");
        assert!(
            sig.1 >= 8.0,
            "pyc.cred_egress_bytecode severity must be >= 8.0 for gate denial, got {}",
            sig.1
        );
    }
}

