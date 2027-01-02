//! Stage 3: Deep Zero-Symbol Binary, Multi-Arch Raw-Syscall Abstract Slicer,
//! Morphological Entropy, O(n) Single/Rolling/Multi-Byte XOR .rodata Recovery
//! & Safe Zero-Execution Bytecode Parsers (.pyc, .wasm, .class, .luac, eBPF).
//!
//! Zero unsafe code, zero panics via checked indexing, strictly bounded CPU/RAM.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;
use memchr::memmem;

use crate::stage0::{safe_decompress_stream_bounded, Codec};
use crate::types::Stage3Result;


mod bytecode;
mod elf;
mod micro_cfg;
mod slicers;

use bytecode::{analyze_jvm_class, analyze_lua_bc, analyze_pyc, analyze_wasm};
use elf::{analyze_elf, PtLoad};
use slicers::*;

// ---------------------------------------------------------------------------
// Hard Anti-DoS Resource Bounds
// ---------------------------------------------------------------------------
const MAX_PHNUM: usize = 256;
const MAX_SHNUM: usize = 512;
const MAX_DYN_ENTRIES: usize = 2048;
const MAX_DYNSYM_SCAN: usize = 16384;
const MAX_EXEC_SCAN_BYTES: usize = 2 * 1024 * 1024;
const MAX_SYSCALL_SITES: usize = 256;
const SYSCALL_BACK_WINDOW: usize = 48;
const RISCV_BACK_INSNS: usize = 16;
const MAX_ENTROPY_SCAN_BYTES: usize = 65536;
const MAX_OVERLAY_SAMPLE_BYTES: usize = 65536;
const MIN_OVERLAY_BYTES: usize = 16384;
const MAX_RODATA_XOR_BYTES: usize = 65536;
const MAX_CUSTOM_SEC_BYTES: usize = 262144;
const MAX_BYTECODE_SCAN_BYTES: usize = 2 * 1024 * 1024;
const BYTECODE_TAIL_WINDOW_BYTES: usize = 256 * 1024;
const MAX_MARSHAL_NODES: usize = 16384;
const MAX_MARSHAL_DEPTH: usize = 32;
const MAX_WASM_SECTIONS: usize = 256;
const MAX_WASM_ENTRIES: usize = 4096;
const MAX_JVM_CP_ENTRIES: usize = 16384;

// ELF constants
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_GNU_STACK: u32 = 0x6474_E551;
const PT_GNU_RELRO: u32 = 0x6474_E552;

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const SHF_EXECINSTR: u64 = 0x4;
const SHT_NOBITS: u32 = 8;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const DT_SONAME: i64 = 14;
const DT_RPATH: i64 = 15;
const DT_INIT_ARRAY: i64 = 25;
const DT_FINI_ARRAY: i64 = 26;
const DT_INIT_ARRAYSZ: i64 = 27;
const DT_FINI_ARRAYSZ: i64 = 28;
const DT_RUNPATH: i64 = 29;
const DT_PREINIT_ARRAY: i64 = 32;
const DT_PREINIT_ARRAYSZ: i64 = 33;
const DT_DEPAUDIT: i64 = 0x6FFF_FEFB;
const DT_AUDIT: i64 = 0x6FFF_FEFC;
const DT_AUXILIARY: i64 = 0x7FFF_FFFD;

const EM_386: u16 = 3;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const EM_RISCV: u16 = 243;
const EM_BPF: u16 = 247;

const RODATA_XOR_CRIBS: &[&[u8]] = &[
    b"memfd_create",
    b"execveat",
    b"/proc/self/fd/",
    b".ssh/id_",
    b".aws/credentials",
    b"curl_easy_perform",
    b"169.254.169.254",
    b"LD_PRELOAD",
    b"process_vm_writev",
    b"/dev/tcp/",
    b"metadata.google.internal",
    b"security-credentials",
    b"urllib.request",
];

const MASQ_DOC_EXTS: &[&str] = &[
    ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".svg", ".docx", ".xlsx", ".pptx",
    ".doc", ".xls", ".ppt", ".txt", ".csv", ".rtf",
];

const STD_ELF_SECTIONS: &[&str] = &[
    "",
    ".interp",
    ".note.gnu.property",
    ".note.gnu.build-id",
    ".note.ABI-tag",
    ".note.gnu.gold-version",
    ".note.stapsdt",
    ".note.package",
    ".note.dlopen",
    ".note.go.buildid",
    ".gnu.hash",
    ".hash",
    ".dynsym",
    ".dynstr",
    ".gnu.version",
    ".gnu.version_r",
    ".gnu.version_d",
    ".rela.dyn",
    ".rela.plt",
    ".rel.dyn",
    ".rel.plt",
    ".init",
    ".plt",
    ".plt.got",
    ".plt.sec",
    ".text",
    ".fini",
    ".rodata",
    ".eh_frame_hdr",
    ".eh_frame",
    ".gcc_except_table",
    ".init_array",
    ".fini_array",
    ".preinit_array",
    ".data.rel.ro",
    ".dynamic",
    ".got",
    ".got.plt",
    ".data",
    ".bss",
    ".tdata",
    ".tbss",
    ".comment",
    ".shstrtab",
    ".symtab",
    ".strtab",
    ".gnu_debugaltlink",
    ".gnu_debuglink",
    ".gnu_debugdata",
    ".ctors",
    ".dtors",
    ".jcr",
    ".tm_clone_table",
    ".probes",
    ".stapsdt.base",
    ".gopclntab",
    ".gosymtab",
    ".go.buildinfo",
    ".noptrdata",
    ".noptrbss",
    ".typelink",
    ".itablink",
    ".sframe",
    ".dynbss",
    "nocommon",
    "SYSTEMD_STATIC_DESTRUCT",
];

const STD_ELF_SEC_PREFIXES: &[&str] = &[
    ".debug_",
    ".zdebug_",
    ".rela.",
    ".rel.",
    ".rodata.",
    ".text.",
    ".data.",
    ".bss.",
    ".gnu.",
    ".note.gnu.",
    ".note.go.",
    ".gresource.",
    "__libc_",
];

const CRED_MARKERS_LOWER: &[&[u8]] = &[
    b".ssh/id_",
    b".aws/credentials",
    b".kube/config",
    b".gnupg/private-keys",
    b".gnupg/",
    b".docker/config.json",
    b".git-credentials",
    b".netrc",
    b".npmrc",
    b".pypirc",
    b"key4.db",
    b"logins.json",
    b"cookies.sqlite",
    b"/etc/shadow",
];

const IMDS_MARKERS_LOWER: &[&[u8]] = &[
    b"169.254.169.254",
    b"metadata.google.internal",
    b"168.63.129.16",
    b"100.100.100.200",
];

fn delta_xor_ac() -> &'static AhoCorasick {
    static CELL: OnceLock<AhoCorasick> = OnceLock::new();
    CELL.get_or_init(|| {
        let deltas: Vec<Vec<u8>> = RODATA_XOR_CRIBS
            .iter()
            .map(|c| c.iter().zip(c.iter().skip(1)).map(|(&a, &b)| a ^ b).collect())
            .collect();
        aho_corasick::AhoCorasickBuilder::new()
            .match_kind(aho_corasick::MatchKind::LeftmostFirst)
            .build(&deltas)
            .unwrap_or_else(|_| unreachable!())
    })
}

/// Precompiled Aho-Corasick automata for repeating multi-byte XOR periods P=2..=8.
/// Each entry holds `(period, automaton, list_of_crib_indices)`.
fn multibyte_xor_acs() -> &'static Vec<(usize, AhoCorasick, Vec<usize>)> {
    static CELL: OnceLock<Vec<(usize, AhoCorasick, Vec<usize>)>> = OnceLock::new();
    CELL.get_or_init(|| {
        let mut out = Vec::new();
        for p in 2usize..=8 {
            let mut patterns: Vec<Vec<u8>> = Vec::new();
            let mut crib_ids: Vec<usize> = Vec::new();
            for (cid, &crib) in RODATA_XOR_CRIBS.iter().enumerate() {
                let clen = crib.len();
                if clen < 12 || clen < p + 6 {
                    continue;
                }
                let non_zero = crib
                    .iter()
                    .zip(crib.iter().skip(p))
                    .filter(|&(&a, &b)| a != b)
                    .count();
                if non_zero < 5 {
                    continue;
                }
                let pat: Vec<u8> = crib
                    .iter()
                    .zip(crib.iter().skip(p))
                    .map(|(&a, &b)| a ^ b)
                    .collect();
                patterns.push(pat);
                crib_ids.push(cid);
            }
            if !patterns.is_empty() {
                let ac = aho_corasick::AhoCorasickBuilder::new()
                    .match_kind(aho_corasick::MatchKind::LeftmostFirst)
                    .build(&patterns)
                    .unwrap_or_else(|_| unreachable!());
                out.push((p, ac, crib_ids));
            }
        }
        out
    })
}

// ---------------------------------------------------------------------------
// Safe Endian & Bounds-Checked Helpers
// ---------------------------------------------------------------------------
#[inline]
fn at(data: &[u8], off: usize) -> Option<u8> {
    data.get(off).copied()
}

#[inline]
fn reg_get<const N: usize>(regs: &[Option<u64>; N], idx: usize) -> Option<u64> {
    regs.get(idx).copied().flatten()
}

#[inline]
fn reg_set<const N: usize>(regs: &mut [Option<u64>; N], idx: usize, val: Option<u64>) {
    if let Some(slot) = regs.get_mut(idx) {
        *slot = val;
    }
}

#[inline]
fn r_u16(data: &[u8], off: usize, le: bool) -> Option<u16> {
    let arr: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

#[inline]
fn r_u32(data: &[u8], off: usize, le: bool) -> Option<u32> {
    let arr: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

#[inline]
fn r_u64(data: &[u8], off: usize, le: bool) -> Option<u64> {
    let arr: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

#[inline]
fn r_i16(data: &[u8], off: usize, le: bool) -> Option<i16> {
    r_u16(data, off, le).map(|v| v as i16)
}

#[inline]
fn r_i32(data: &[u8], off: usize, le: bool) -> Option<i32> {
    r_u32(data, off, le).map(|v| v as i32)
}

// ---------------------------------------------------------------------------
// Entropy & Pearson Chi-Squared Uniformity
// ---------------------------------------------------------------------------
pub fn entropy_and_chi2(buf: &[u8]) -> (f64, f64) {
    let n = buf.len();
    if n == 0 {
        return (0.0, 999_999.0);
    }
    let mut counts = [0u32; 256];
    for &b in buf {
        if let Some(c) = counts.get_mut(b as usize) {
            *c += 1;
        }
    }
    let nf = n as f64;
    let mut acc = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let cf = c as f64;
            acc += cf * cf.log2();
        }
    }
    let ent = nf.log2() - (acc / nf);
    if n < 256 {
        return (ent, 999_999.0);
    }
    let expected = nf / 256.0;
    let mut chi2 = 0.0f64;
    for &c in &counts {
        let diff = (c as f64) - expected;
        chi2 += (diff * diff) / expected;
    }
    (ent, chi2)
}

pub fn max_window_entropy(buf: &[u8], window: usize, stride: usize) -> f64 {
    let n = buf.len();
    if n == 0 {
        return 0.0;
    }
    if n <= window {
        return entropy_and_chi2(buf).0;
    }
    let limit = n.min(MAX_ENTROPY_SCAN_BYTES);
    let mut best = 0.0f64;
    let mut off = 0usize;
    while off + window <= limit {
        if let Some(win) = buf.get(off..off + window) {
            let (h, _) = entropy_and_chi2(win);
            if h > best {
                best = h;
                if best >= 7.99 {
                    break;
                }
            }
        }
        off += stride.max(1);
    }
    best
}

fn extract_ascii_runs(buf: &[u8], min_len: usize, max_runs: usize) -> Vec<Vec<u8>> {
    let mut runs = Vec::new();
    let mut i = 0usize;
    let n = buf.len();
    while i < n && runs.len() < max_runs {
        if at(buf, i).is_some_and(|b| (0x20..=0x7E).contains(&b)) {
            let start = i;
            while i < n
                && at(buf, i).is_some_and(|b| (0x20..=0x7E).contains(&b))
                && (i - start) < 256
            {
                i += 1;
            }
            if i - start >= min_len {
                if let Some(run) = buf.get(start..i) {
                    runs.push(run.to_vec());
                }
            }
        } else {
            i += 1;
        }
    }
    runs
}

fn extract_unique_ascii_runs_capped(
    buf: &[u8],
    min_len: usize,
    max_runs: usize,
    cap_gap: Option<&str>,
    coverage_gaps: &mut Vec<String>,
) -> Vec<Vec<u8>> {
    let mut runs = Vec::new();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut i = 0usize;
    let n = buf.len();
    while i < n && runs.len() < max_runs {
        if at(buf, i).is_some_and(|b| (0x20..=0x7E).contains(&b)) {
            let start = i;
            while i < n && at(buf, i).is_some_and(|b| (0x20..=0x7E).contains(&b)) {
                i += 1;
            }
            let total_len = i - start;
            if total_len >= min_len {
                let head_end = start.saturating_add(total_len.min(256));
                if let Some(run) = buf.get(start..head_end) {
                    let v = run.to_vec();
                    if seen.insert(v.clone()) {
                        runs.push(v);
                    }
                }
                if total_len > 256 && runs.len() < max_runs {
                    let tail_start = i.saturating_sub(256);
                    if let Some(tail_run) = buf.get(tail_start..i) {
                        let v = tail_run.to_vec();
                        if seen.insert(v.clone()) {
                            runs.push(v);
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    if runs.len() >= max_runs && i < n {
        if let Some(gap) = cap_gap {
            if !coverage_gaps.iter().any(|g| g == gap) {
                coverage_gaps.push(gap.to_string());
            }
        }
        // Bounded IOC keyword rescue scan over remaining unextracted tail bytes.
        let tail = buf.get(i..n.min(i.saturating_add(2 * 1024 * 1024))).unwrap_or(&[]);
        const RESCUE_IOCS: &[&[u8]] = &[
            b"http://", b"https://", b"/dev/tcp/", b"memfd_create",
            b"curl ", b"wget ", b"bash -i", b"exec(", b"eval(",
        ];
        for &kw in RESCUE_IOCS {
            if let Some(rel) = memchr::memmem::find(tail, kw) {
                let s = rel.saturating_sub(16);
                let e = rel.saturating_add(112).min(tail.len());
                if let Some(snip) = tail.get(s..e) {
                    let v: Vec<u8> = snip.iter().copied().filter(|&b| (0x20..=0x7E).contains(&b)).collect();
                    if v.len() >= 4 && seen.insert(v.clone()) {
                        runs.push(v);
                    }
                }
            }
        }
    }
    runs
}

fn extract_unique_ascii_runs(buf: &[u8], min_len: usize, max_runs: usize) -> Vec<Vec<u8>> {
    let mut unused = Vec::new();
    extract_unique_ascii_runs_capped(buf, min_len, max_runs, None, &mut unused)
}

fn push_bytecode_size_capped(coverage_gaps: &mut Vec<String>) {
    if !coverage_gaps.iter().any(|g| g == "bytecode:size_capped") {
        coverage_gaps.push("bytecode:size_capped".to_string());
    }
}

fn append_tail_bytecode_runs(
    data: &[u8],
    head_cap: usize,
    out: &mut Vec<String>,
    coverage_gaps: &mut Vec<String>,
) {
    if data.len() <= head_cap {
        return;
    }
    push_bytecode_size_capped(coverage_gaps);
    let tail_start = data
        .len()
        .saturating_sub(BYTECODE_TAIL_WINDOW_BYTES)
        .max(head_cap);
    if let Some(tail_slice) = data.get(tail_start..) {
        let mut seen: HashSet<String> = out.iter().cloned().collect();
        for r in extract_unique_ascii_runs(tail_slice, 4, 1024) {
            let s = String::from_utf8_lossy(&r).into_owned();
            if seen.insert(s.clone()) {
                out.push(s);
            }
        }
    }
}

fn read_cstr(buf: &[u8], offset: usize, max_len: usize) -> String {
    if offset >= buf.len() {
        return String::new();
    }
    let limit = offset.saturating_add(max_len).min(buf.len());
    let Some(slice) = buf.get(offset..limit) else {
        return String::new();
    };
    let end = memchr::memchr(0, slice).unwrap_or(slice.len());
    String::from_utf8_lossy(slice.get(..end).unwrap_or(slice)).into_owned()
}


fn rt_detect_ac() -> &'static AhoCorasick {
    static CELL: OnceLock<AhoCorasick> = OnceLock::new();
    CELL.get_or_init(|| {
        let pats: &[&[u8]] = &[
            b"\xf1\xff\xff\xff\x00\x00", // 0 Go
            b"\xf0\xff\xff\xff\x00\x00", // 1 Go
            b"\xfa\xff\xff\xff\x00\x00", // 2 Go
            b"\xfb\xff\xff\xff\x00\x00", // 3 Go
            b"Go build ID",              // 4 Go
            b"Go buildinf:",             // 5 Go
            b"rustc/",                   // 6 Rust
            b"rust_begin_unwind",        // 7 Rust
            b"core::panicking",          // 8 Rust
            b"cargo/registry",           // 9 Rust
            b"NimMainModule",            // 10 Nim
            b"nimZeroMem",               // 11 Nim
            b"stdlib_osproc.nim",        // 12 Nim
            b"stdlib_httpclient.nim",    // 13 Nim
            b"nimRegisterGlobalMarker",  // 14 Nim
            b"__zig_probe_stack",        // 15 Zig
            b"std.os.linux.syscall",     // 16 Zig
            b"std.http.Client",          // 17 Zig
            b"std.process.Child",        // 18 Zig
            b"zig_panic",                // 19 Zig
            b"NODE_SEA_FUSE_",           // 20 Node SEA
            b"NODE_SEA_BLOB",            // 21 Node SEA
            b"/snapshot/",               // 22 pkg snapshot
            b"PAYLOAD_POSITION",         // 23 pkg snapshot
        ];
        aho_corasick::AhoCorasickBuilder::new()
            .match_kind(aho_corasick::MatchKind::LeftmostFirst)
            .build(pats)
            .unwrap_or_else(|_| unreachable!())
    })
}

/// Pre-initialize compiled Stage 3 automata.
pub fn warmup() {
    let _ = delta_xor_ac();
    let _ = multibyte_xor_acs();
    let _ = rt_detect_ac();
}

/// Structurally validate a GNU Gettext `.mo` binary catalog (anti-spoofing).
fn mo_rev1_sysdep_end(data: &[u8], le: bool, orig_off: usize, trans_off: usize) -> Option<usize> {
    let n = data.len();
    if n < 48 || orig_off < 48 || trans_off < 48 {
        return None;
    }
    let n_seg = r_u32(data, 28, le)? as usize;
    let seg_off = r_u32(data, 32, le)? as usize;
    let n_sys = r_u32(data, 36, le)? as usize;
    let o_sys = r_u32(data, 40, le)? as usize;
    let t_sys = r_u32(data, 44, le)? as usize;
    if n_seg > 65_536 || n_sys > 65_536 {
        return None;
    }
    let mut mx = 48usize;
    if n_seg > 0 {
        let seg_end = seg_off.checked_add(n_seg.checked_mul(8)?)?;
        if seg_off < 48 || seg_end > n {
            return None;
        }
        mx = mx.max(seg_end);
        for i in 0..n_seg {
            let bp = seg_off.checked_add(i.checked_mul(8)?)?;
            let slen = r_u32(data, bp, le)? as usize;
            let soff = r_u32(data, bp.checked_add(4)?, le)? as usize;
            let send = soff.checked_add(slen)?;
            if soff < 48 || send > n {
                return None;
            }
            mx = mx.max(send);
        }
    }
    for tbl in [o_sys, t_sys] {
        if n_sys == 0 {
            continue;
        }
        let tbl_end = tbl.checked_add(n_sys.checked_mul(4)?)?;
        if tbl < 48 || tbl_end > n {
            return None;
        }
        mx = mx.max(tbl_end);
        for j in 0..n_sys.min(256) {
            let sp = r_u32(data, tbl.checked_add(j.checked_mul(4)?)?, le)? as usize;
            if sp < 48 || sp.checked_add(4)? > n {
                return None;
            }
            let mut cur_off = r_u32(data, sp, le)? as usize;
            if cur_off < 48 || cur_off > n {
                return None;
            }
            let (mut pos, mut closed) = (sp.checked_add(4)?, false);
            for _ in 0..256 {
                if pos.checked_add(8)? > n {
                    return None;
                }
                let sl = r_u32(data, pos, le)? as usize;
                let sref = r_u32(data, pos.checked_add(4)?, le)?;
                pos = pos.checked_add(8)?;
                cur_off = cur_off.checked_add(sl)?;
                if cur_off > n {
                    return None;
                }
                mx = mx.max(cur_off).max(pos);
                if sref == 0xFFFF_FFFF {
                    closed = true;
                    break;
                }
                if (sref as usize) >= n_seg {
                    return None;
                }
            }
            if !closed {
                return None;
            }
        }
    }
    Some(mx)
}

pub fn is_valid_gettext_mo(data: &[u8]) -> bool {
    let n = data.len();
    if n < 28 {
        return false;
    }
    let le = match data.get(0..4) {
        Some(b"\xde\x12\x04\x95") => true,
        Some(b"\x95\x04\x12\xde") => false,
        _ => return false,
    };
    let rev = r_u32(data, 4, le).unwrap_or(u32::MAX);
    if rev > 1 {
        return false;
    }
    let nstrings = r_u32(data, 8, le).unwrap_or(u32::MAX) as usize;
    let orig_off = r_u32(data, 12, le).unwrap_or(0) as usize;
    let trans_off = r_u32(data, 16, le).unwrap_or(0) as usize;
    let hash_sz = r_u32(data, 20, le).unwrap_or(0) as usize;
    let hash_off = r_u32(data, 24, le).unwrap_or(0) as usize;
    if nstrings == 0 || nstrings > 1_000_000 || orig_off < 28 || trans_off < 28 || orig_off == trans_off {
        return false;
    }
    let Some(tab_bytes) = nstrings.checked_mul(8) else {
        return false;
    };
    let (Some(orig_end), Some(trans_end)) = (orig_off.checked_add(tab_bytes), trans_off.checked_add(tab_bytes)) else {
        return false;
    };
    if orig_end > n || trans_end > n {
        return false;
    }
    if (orig_off < trans_end) && (trans_off < orig_end) {
        return false;
    }
    let mut max_end = orig_end.max(trans_end);
    if rev == 1 {
        let Some(sys_end) = mo_rev1_sysdep_end(data, le, orig_off, trans_off) else {
            return false;
        };
        max_end = max_end.max(sys_end);
    }
    if hash_sz > 0 {
        let Some(hb) = hash_sz.checked_mul(4) else {
            return false;
        };
        let Some(hend) = hash_off.checked_add(hb) else {
            return false;
        };
        if hash_off < 28 || hend > n {
            return false;
        }
        max_end = max_end.max(hend);
    }
    let check_entry = |base: usize, idx: usize| -> Option<usize> {
        let pos = base.checked_add(idx.checked_mul(8)?)?;
        let slen = r_u32(data, pos, le)? as usize;
        let soff = r_u32(data, pos.checked_add(4)?, le)? as usize;
        let send = soff.checked_add(slen)?;
        if soff < 28 || send >= n || data.get(send) != Some(&0) {
            return None;
        }
        Some(send.saturating_add(1))
    };
    let sample = nstrings.min(64);
    for base in [orig_off, trans_off] {
        for i in 0..sample {
            let Some(e) = check_entry(base, i) else {
                return false;
            };
            max_end = max_end.max(e);
        }
        if nstrings > sample {
            let Some(e) = check_entry(base, nstrings - 1) else {
                return false;
            };
            max_end = max_end.max(e);
        }
    }
    // Reject spoofed `.mo` headers carrying unreferenced trailing payloads.
    if nstrings <= sample && n.saturating_sub(max_end) > 64 {
        return false;
    }
    if nstrings > sample {
        let Some(last_o) = check_entry(orig_off, nstrings - 1) else {
            return false;
        };
        let Some(last_t) = check_entry(trans_off, nstrings - 1) else {
            return false;
        };
        if n.saturating_sub(max_end.max(last_o).max(last_t)) > 64 {
            return false;
        }
    }
    true
}

/// Fast O(1) binary/bytecode magic detector.
pub fn is_binary_or_bytecode(path: &Path, data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    if data.starts_with(b"\x7fELF") {
        return true;
    }
    if data.len() >= 8 && data.starts_with(b"\x00asm\x01\x00\x00\x00") {
        return true;
    }
    if data.len() >= 10 && data.starts_with(b"\xca\xfe\xba\xbe") {
        let major = r_u16(data, 6, false).unwrap_or(0);
        if (45..=85).contains(&major) {
            return true;
        }
    }
    if data.starts_with(b"\x1bLua") || data.starts_with(b"\x1bLJ") {
        return true;
    }
    if data.len() >= 16 && data.get(2..4) == Some(b"\r\n") {
        let magic = r_u16(data, 0, true).unwrap_or(0);
        if (3000..=3800).contains(&magic)
            || path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("pyc"))
        {
            return true;
        }
    }
    false
}

/// Public entry point for Stage 3.
pub fn analyze_binary_and_bytecode(path: &Path, data: &[u8]) -> Stage3Result {
    if data.len() < 4 {
        return Stage3Result::default();
    }
    if data.starts_with(b"\x7fELF") {
        return analyze_elf(path, data);
    }
    if data.len() >= 8 && data.starts_with(b"\x00asm\x01\x00\x00\x00") {
        return analyze_wasm(data);
    }
    if data.len() >= 10 && data.starts_with(b"\xca\xfe\xba\xbe") {
        let major = r_u16(data, 6, false).unwrap_or(0);
        if (45..=85).contains(&major) {
            return analyze_jvm_class(data);
        }
    }
    if data.starts_with(b"\x1bLua") || data.starts_with(b"\x1bLJ") {
        return analyze_lua_bc(data);
    }
    if data.len() >= 16 && data.get(2..4) == Some(b"\r\n") {
        return analyze_pyc(data);
    }
    Stage3Result::default()
}
