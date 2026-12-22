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

fn extract_unique_ascii_runs(buf: &[u8], min_len: usize, max_runs: usize) -> Vec<Vec<u8>> {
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
    runs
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

// ---------------------------------------------------------------------------
// Native-Speed Multi-Arch Raw-Syscall Abstract Slicers
// 1. x86-64 `0f 05` (with SIB LEA + 2-op 0F AF IMUL + 3-op IMUL + ALU + stack)
// 2. IA32 `cd 80` (both EM_386 and cross-ABI EM_X86_64!)
// 3. AArch64 `01 00 00 d4` (`svc #0`, MOVZ/MOVK/MOVN/ADD/SUB/ORR on x8/w8)
// ---------------------------------------------------------------------------
fn modrm_extra_len(buf: &[u8], pos: usize) -> Option<usize> {
    let modrm = *buf.get(pos)?;
    let m = (modrm >> 6) & 3;
    let rm = modrm & 7;
    let mut size = 1usize;
    if m == 3 {
        return Some(size);
    }
    if rm == 4 {
        let sib = *buf.get(pos + 1)?;
        let base = sib & 7;
        size += 1;
        if m == 0 && base == 5 {
            size += 4;
        }
    } else if m == 0 && rm == 5 {
        size += 4;
    }
    if m == 1 {
        size += 1;
    } else if m == 2 {
        size += 4;
    }
    if pos.checked_add(size)? > buf.len() {
        return None;
    }
    Some(size)
}

#[inline]
fn sign_ext8(v: u8) -> u64 {
    (v as i8) as i64 as u64
}

#[inline]
fn sign_ext32(v: u32) -> u64 {
    (v as i32) as i64 as u64
}

fn is_known_compressed_or_media_magic(buf: &[u8]) -> bool {
    if buf.len() < 4 {
        return false;
    }
    // zlib (CMF=0x78 and (CMF*256+FLG)%31==0)
    if let (Some(&b0), Some(&b1)) = (buf.first(), buf.get(1)) {
        if b0 == 0x78 && ((b0 as u16) * 256 + (b1 as u16)).is_multiple_of(31) {
            return true;
        }
    }
    buf.starts_with(b"\x1f\x8b\x08")
        || buf.starts_with(b"\x89PNG")
        || buf.starts_with(b"\xfd7zXZ")
        || buf.starts_with(b"BZh")
        || buf.starts_with(b"\x28\xb5\x2f\xfd")
        || buf.starts_with(b"\xff\xd8\xff")
        || buf.starts_with(b"PK\x03\x04")
        || buf.starts_with(b"\x7fELF")
}

/// O(n) incremental 4 KiB sliding-window (stride 256 B) localized high-entropy
/// and chi-squared uniformity detector. Phase-alignment invariant (handles arbitrary
/// ELF header / padding offsets) and skips blocks starting with benign compressed/media headers.
fn localized_high_entropy_blocks(buf: &[u8], min_h: f64, max_chi2: f64) -> (usize, f64) {
    let n = buf.len().min(MAX_ENTROPY_SCAN_BYTES);
    if n < 4096 {
        return (0, 0.0);
    }
    const WIN: usize = 4096;
    const STRIDE: usize = 64;
    let mut counts = [0u32; 256];
    for &b in buf.get(..WIN).unwrap_or(&[]) {
        if let Some(c) = counts.get_mut(b as usize) {
            *c += 1;
        }
    }

    let calc_chi2 = |cnts: &[u32; 256]| -> f64 {
        let mut sum_sq: u64 = 0;
        for &c in cnts {
            let cu = c as u64;
            sum_sq += cu * cu;
        }
        // chi2 = (sum(c^2) / expected) - N, where expected = WIN / 256 = 16.0
        (sum_sq as f64) / 16.0 - (WIN as f64)
    };
    let calc_entropy = |cnts: &[u32; 256]| -> f64 {
        let nf = WIN as f64;
        let mut acc = 0.0f64;
        for &c in cnts {
            if c > 0 {
                let cf = c as f64;
                acc += cf * cf.log2();
            }
        }
        nf.log2() - (acc / nf)
    };

    let mut count = 0usize;
    let mut max_h = 0.0f64;
    let mut last_counted_end = 0usize;
    let mut off = 0usize;

    loop {
        let chi2 = calc_chi2(&counts);
        if chi2 < max_chi2 {
            if let Some(blk) = buf.get(off..off + WIN) {
                if !is_known_compressed_or_media_magic(blk) {
                    let h = calc_entropy(&counts);
                    if h > max_h {
                        max_h = h;
                    }
                    if h > min_h && off >= last_counted_end {
                        count += 1;
                        last_counted_end = off + 3840;
                    }
                }
            }
        }
        let next_off = off + STRIDE;
        if next_off + WIN > n {
            break;
        }
        for &b in buf.get(off..next_off).unwrap_or(&[]) {
            if let Some(c) = counts.get_mut(b as usize) {
                *c -= 1;
            }
        }
        for &b in buf.get(off + WIN..next_off + WIN).unwrap_or(&[]) {
            if let Some(c) = counts.get_mut(b as usize) {
                *c += 1;
            }
        }
        off = next_off;
    }
    (count, max_h)
}

fn eval_x64_slice(win: &[u8], start: usize) -> (bool, usize, Option<u64>) {
    eval_x64_slice_reg(win, start, 0)
}

fn decode_stack_slot(win: &[u8], pos: usize, rex_b: usize, rex_x: usize) -> Option<(u8, i32)> {
    let modrm = *win.get(pos)?;
    let m = (modrm >> 6) & 3;
    let rm_raw = modrm & 7;
    if m == 3 || rex_b != 0 {
        return None;
    }
    if rm_raw == 4 {
        let sib = *win.get(pos + 1)?;
        if sib != 0x24 || rex_x != 0 {
            return None;
        }
        match m {
            0 => Some((4, 0)),
            1 => Some((4, (*win.get(pos + 2)? as i8) as i32)),
            2 => Some((4, r_i32(win, pos + 2, true)?)),
            _ => None,
        }
    } else if rm_raw == 5 {
        match m {
            1 => Some((5, (*win.get(pos + 1)? as i8) as i32)),
            2 => Some((5, r_i32(win, pos + 1, true)?)),
            _ => None,
        }
    } else {
        None
    }
}

fn set_stack_slot(slots: &mut [(u8, i32, u64); 16], len: &mut usize, base: u8, disp: i32, val: u64) {
    for slot in slots.iter_mut().take(*len) {
        if slot.0 == base && slot.1 == disp {
            slot.2 = val;
            return;
        }
    }
    if *len < slots.len() {
        if let Some(slot) = slots.get_mut(*len) {
            *slot = (base, disp, val);
            *len += 1;
        }
    }
}

fn get_stack_slot(slots: &[(u8, i32, u64); 16], len: usize, base: u8, disp: i32) -> Option<u64> {
    slots
        .iter()
        .take(len)
        .find(|s| s.0 == base && s.1 == disp)
        .map(|s| s.2)
}

fn clear_stack_slot(slots: &mut [(u8, i32, u64); 16], len: &mut usize, base: u8, disp: i32) {
    let mut i = 0;
    while i < *len {
        if slots.get(i).is_some_and(|s| s.0 == base && s.1 == disp) {
            *len -= 1;
            if i < *len {
                if let Some(&last) = slots.get(*len) {
                    if let Some(dst) = slots.get_mut(i) {
                        *dst = last;
                    }
                }
            }
        } else {
            i += 1;
        }
    }
}

fn eval_x64_slice_reg(win: &[u8], start: usize, target_reg: usize) -> (bool, usize, Option<u64>) {
    let n = win.len();
    let mut pos = start;
    let mut regs: [Option<u64>; 16] = [None; 16];
    let mut stack: Vec<Option<u64>> = Vec::with_capacity(8);
    let mut stack_slots: [(u8, i32, u64); 16] = [(0, 0, 0); 16];
    let mut slot_len: usize = 0;
    let mut insns = 0usize;

    while pos < n {
        if insns > 32 {
            return (false, insns, None);
        }
        // endbr64 / endbr32
        if matches!(
            win.get(pos..pos.saturating_add(4)),
            Some(b"\xf3\x0f\x1e\xfa" | b"\xf3\x0f\x1e\xfb")
        ) {
            pos += 4;
            insns += 1;
            continue;
        }

        // Legacy prefixes
        let mut op_override = false;
        let mut pfx = 0usize;
        while pfx < 4 {
            let Some(b) = at(win, pos) else {
                break;
            };
            if !matches!(
                b,
                0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3 | 0x2E | 0x3E | 0x26 | 0x36 | 0x64 | 0x65
            ) {
                break;
            }
            if b == 0x66 {
                op_override = true;
            }
            pos += 1;
            pfx += 1;
        }
        let Some(mut cur_byte) = at(win, pos) else {
            return (false, insns, None);
        };

        // REX prefix
        let mut rex = 0u8;
        if (0x40..=0x4F).contains(&cur_byte) {
            rex = cur_byte;
            pos += 1;
            let Some(next_b) = at(win, pos) else {
                return (false, insns, None);
            };
            cur_byte = next_b;
        }
        let rex_w = (rex & 0x08) != 0;
        let rex_r = if (rex & 0x04) != 0 { 8usize } else { 0usize };
        let rex_x = if (rex & 0x02) != 0 { 8usize } else { 0usize };
        let rex_b = if (rex & 0x01) != 0 { 8usize } else { 0usize };
        let mask: u64 = if rex_w { u64::MAX } else { 0xFFFF_FFFF };

        let op = cur_byte;
        pos += 1;
        insns += 1;

        // 1. NOP / XCHG eax, reg
        if (0x90..=0x97).contains(&op) {
            let dst = ((op - 0x90) as usize) | rex_b;
            if op == 0x90 && rex_b == 0 {
                continue;
            }
            regs.swap(0, dst);
            continue;
        }

        // 2. Control-flow / clobber barriers
        if matches!(op, 0xC3 | 0xCB | 0xCC | 0xF4 | 0xCF) {
            regs = [None; 16];
            stack.clear();
            slot_len = 0;
            continue;
        }
        if op == 0xE8 {
            if pos + 4 > n {
                return (false, insns, None);
            }
            pos += 4;
            for r in [0, 1, 2, 6, 7, 8, 9, 10, 11] {
                reg_set(&mut regs, r, None);
            }
            // Invalidate negative-offset red-zone [rsp-disp] slots across CALL
            let mut si = 0;
            while si < slot_len {
                if stack_slots.get(si).is_some_and(|s| s.0 == 4 && s.1 < 0) {
                    slot_len -= 1;
                    if si < slot_len {
                        if let Some(&last) = stack_slots.get(slot_len) {
                            if let Some(dst) = stack_slots.get_mut(si) {
                                *dst = last;
                            }
                        }
                    }
                } else {
                    si += 1;
                }
            }
            continue;
        }
        if op == 0xE9 {
            if pos + 4 > n {
                return (false, insns, None);
            }
            pos += 4;
            regs = [None; 16];
            stack.clear();
            slot_len = 0;
            continue;
        }
        if op == 0xEB {
            if pos + 1 > n {
                return (false, insns, None);
            }
            pos += 1;
            regs = [None; 16];
            stack.clear();
            slot_len = 0;
            continue;
        }
        if (0x70..=0x7F).contains(&op) {
            if pos + 1 > n {
                return (false, insns, None);
            }
            pos += 1;
            continue;
        }

        // 3. PUSH / POP
        if (0x50..=0x57).contains(&op) {
            let src = ((op - 0x50) as usize) | rex_b;
            if stack.len() < 16 {
                stack.push(reg_get(&regs, src));
            }
            continue;
        }
        if (0x58..=0x5F).contains(&op) {
            let dst = ((op - 0x58) as usize) | rex_b;
            reg_set(&mut regs, dst, stack.pop().flatten());
            continue;
        }
        if op == 0x6A {
            let Some(b) = at(win, pos) else {
                return (false, insns, None);
            };
            let imm = sign_ext8(b);
            pos += 1;
            if stack.len() < 16 {
                stack.push(Some(imm));
            }
            continue;
        }
        if op == 0x68 {
            let Some(raw) = r_u32(win, pos, true) else {
                return (false, insns, None);
            };
            pos += 4;
            if stack.len() < 16 {
                stack.push(Some(sign_ext32(raw)));
            }
            continue;
        }

        // 4. MOV r8, imm8
        if (0xB0..=0xB7).contains(&op) {
            let Some(b) = at(win, pos) else {
                return (false, insns, None);
            };
            let imm = b as u64;
            pos += 1;
            let dst = ((op - 0xB0) as usize) | rex_b;
            let next_val = match reg_get(&regs, dst) {
                Some(cur) => Some((cur & !0xFF) | imm),
                None if dst == 0 && pos == n => Some(imm),
                None => None,
            };
            reg_set(&mut regs, dst, next_val);
            continue;
        }

        // 5. MOV r32/r64, imm32/imm64
        if (0xB8..=0xBF).contains(&op) {
            let dst = ((op - 0xB8) as usize) | rex_b;
            if rex_w {
                let Some(v) = r_u64(win, pos, true) else {
                    return (false, insns, None);
                };
                reg_set(&mut regs, dst, Some(v));
                pos += 8;
            } else if op_override {
                let Some(v) = r_u16(win, pos, true) else {
                    return (false, insns, None);
                };
                pos += 2;
                let next_val = Some(match reg_get(&regs, dst) {
                    Some(cur) => (cur & !0xFFFF) | (v as u64),
                    None => v as u64,
                });
                reg_set(&mut regs, dst, next_val);
            } else {
                let Some(v) = r_u32(win, pos, true) else {
                    return (false, insns, None);
                };
                reg_set(&mut regs, dst, Some(v as u64));
                pos += 4;
            }
            continue;
        }

        // 6. Accumulator immediate ALU
        if matches!(op, 0x05 | 0x0D | 0x25 | 0x2D | 0x35 | 0x3D) {
            let imm_len = if op_override && !rex_w { 2 } else { 4 };
            let raw_imm = if imm_len == 2 {
                let Some(v) = r_u16(win, pos, true) else {
                    return (false, insns, None);
                };
                v as u32
            } else {
                let Some(v) = r_u32(win, pos, true) else {
                    return (false, insns, None);
                };
                v
            };
            pos += imm_len;
            if op == 0x3D {
                continue;
            }
            let imm = if rex_w {
                sign_ext32(raw_imm) & mask
            } else {
                (raw_imm as u64) & mask
            };
            if let Some(cur) = regs[0] {
                regs[0] = Some(match op {
                    0x05 => cur.wrapping_add(imm) & mask,
                    0x0D => (cur | imm) & mask,
                    0x25 => (cur & imm) & mask,
                    0x2D => cur.wrapping_sub(imm) & mask,
                    0x35 => (cur ^ imm) & mask,
                    _ => cur,
                });
            }
            continue;
        }

        // 7. Group 1 ALU r/m, imm8 (0x83) and imm32 (0x81)
        if op == 0x81 || op == 0x83 {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let subop = (modrm >> 3) & 7;
            let rm = ((modrm & 7) as usize) | rex_b;
            let imm_len = if op == 0x83 {
                1
            } else if op_override && !rex_w {
                2
            } else {
                4
            };
            if pos + mlen + imm_len > n {
                return (false, insns, None);
            }
            let imm = if op == 0x83 {
                let Some(imm_b) = at(win, pos + mlen) else {
                    return (false, insns, None);
                };
                sign_ext8(imm_b) & mask
            } else if imm_len == 2 {
                r_u16(win, pos + mlen, true).unwrap_or(0) as u64
            } else {
                let raw_i = r_u32(win, pos + mlen, true).unwrap_or(0);
                if rex_w {
                    sign_ext32(raw_i) & mask
                } else {
                    raw_i as u64
                }
            };
            pos += mlen + imm_len;
            if m == 3 && subop != 7 {
                if rm == 4 && (subop == 0 || subop == 5) {
                    // Track `add $imm, %rsp` / `sub $imm, %rsp` adjustments on stack & stack_slots
                    let delta = (imm & 0xFFFF) as usize;
                    if subop == 0 && delta <= 64 && delta.is_multiple_of(8) {
                        for _ in 0..(delta / 8) {
                            let _ = stack.pop();
                        }
                        for slot in stack_slots.iter_mut().take(slot_len) {
                            if slot.0 == 4 {
                                slot.1 = slot.1.saturating_sub(delta as i32);
                            }
                        }
                    } else if subop == 5 && delta <= 64 && delta.is_multiple_of(8) {
                        for slot in stack_slots.iter_mut().take(slot_len) {
                            if slot.0 == 4 {
                                slot.1 = slot.1.saturating_add(delta as i32);
                            }
                        }
                    }
                }
                let next_val = reg_get(&regs, rm).and_then(|cur| match subop {
                    0 => Some(cur.wrapping_add(imm) & mask),
                    1 => Some((cur | imm) & mask),
                    4 => Some((cur & imm) & mask),
                    5 => Some(cur.wrapping_sub(imm) & mask),
                    6 => Some((cur ^ imm) & mask),
                    _ => None,
                });
                reg_set(&mut regs, rm, next_val);
            }
            continue;
        }

        // 8. MOV r/m, imm32 (0xC7 /0) and MOV r/m8, imm8 (0xC6 /0)
        if op == 0xC6 || op == 0xC7 {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let subop = (modrm >> 3) & 7;
            let rm = ((modrm & 7) as usize) | rex_b;
            let imm_len = if op == 0xC6 {
                1
            } else if op_override && !rex_w {
                2
            } else {
                4
            };
            if subop != 0 || pos + mlen + imm_len > n {
                return (false, insns, None);
            }
            if op == 0xC6 {
                let Some(imm_b) = at(win, pos + mlen) else {
                    return (false, insns, None);
                };
                let imm = imm_b as u64;
                if m == 3 {
                    let next_val = reg_get(&regs, rm).map(|cur| (cur & !0xFF) | imm);
                    reg_set(&mut regs, rm, next_val);
                } else if let Some((base, disp)) = decode_stack_slot(win, pos, rex_b, rex_x) {
                    clear_stack_slot(&mut stack_slots, &mut slot_len, base, disp);
                }
            } else {
                let raw_i = if imm_len == 2 {
                    r_u16(win, pos + mlen, true).unwrap_or(0) as u32
                } else {
                    r_u32(win, pos + mlen, true).unwrap_or(0)
                };
                let val = if rex_w {
                    sign_ext32(raw_i) & mask
                } else {
                    (raw_i as u64) & mask
                };
                if m == 3 {
                    reg_set(&mut regs, rm, Some(val));
                } else if let Some((base, disp)) = decode_stack_slot(win, pos, rex_b, rex_x) {
                    set_stack_slot(&mut stack_slots, &mut slot_len, base, disp, val);
                }
            }
            pos += mlen + imm_len;
            continue;
        }

        // 9. ALU reg/rm
        if matches!(
            op,
            0x01 | 0x03 | 0x09 | 0x0B | 0x21 | 0x23 | 0x29 | 0x2B | 0x31 | 0x33 | 0x39 | 0x3B | 0x85
        ) {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let reg = (((modrm >> 3) & 7) as usize) | rex_r;
            let rm = ((modrm & 7) as usize) | rex_b;
            pos += mlen;
            if matches!(op, 0x39 | 0x3B | 0x85) {
                continue;
            }
            let rm_is_dst = matches!(op, 0x01 | 0x09 | 0x21 | 0x29 | 0x31);
            let dst = if rm_is_dst { rm } else { reg };
            let src = if rm_is_dst { reg } else { rm };
            if m != 3 {
                if !rm_is_dst {
                    reg_set(&mut regs, dst, None);
                }
                continue;
            }
            if matches!(op, 0x31 | 0x33 | 0x29 | 0x2B) && dst == src {
                reg_set(&mut regs, dst, Some(0));
            } else if let (Some(vd), Some(vs)) = (reg_get(&regs, dst), reg_get(&regs, src)) {
                reg_set(
                    &mut regs,
                    dst,
                    Some(match op {
                        0x01 | 0x03 => vd.wrapping_add(vs) & mask,
                        0x09 | 0x0B => (vd | vs) & mask,
                        0x21 | 0x23 => (vd & vs) & mask,
                        0x29 | 0x2B => vd.wrapping_sub(vs) & mask,
                        0x31 | 0x33 => (vd ^ vs) & mask,
                        _ => vd,
                    }),
                );
            } else {
                reg_set(&mut regs, dst, None);
            }
            continue;
        }

        // 10. MOV r/m, r (0x89) and MOV r, r/m (0x8B) — with [rsp+disp]/[rbp+disp] stack-slot tracking!
        if op == 0x89 || op == 0x8B {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let reg = (((modrm >> 3) & 7) as usize) | rex_r;
            let rm = ((modrm & 7) as usize) | rex_b;
            let slot_opt = if m != 3 {
                decode_stack_slot(win, pos, rex_b, rex_x)
            } else {
                None
            };
            pos += mlen;
            if op == 0x89 {
                if m == 3 {
                    let next_val = reg_get(&regs, reg).map(|v| v & mask);
                    reg_set(&mut regs, rm, next_val);
                } else if let Some((base, disp)) = slot_opt {
                    if let Some(v) = reg_get(&regs, reg) {
                        set_stack_slot(&mut stack_slots, &mut slot_len, base, disp, v & mask);
                    } else {
                        clear_stack_slot(&mut stack_slots, &mut slot_len, base, disp);
                    }
                }
            } else if m == 3 {
                let next_val = reg_get(&regs, rm).map(|v| v & mask);
                reg_set(&mut regs, reg, next_val);
            } else if let Some((base, disp)) = slot_opt {
                let from_slot = get_stack_slot(&stack_slots, slot_len, base, disp);
                let from_push = if from_slot.is_none() && base == 4 && disp >= 0 && disp % 8 == 0 {
                    let depth = (disp / 8) as usize;
                    stack
                        .len()
                        .checked_sub(1 + depth)
                        .and_then(|idx| stack.get(idx).copied().flatten())
                } else {
                    None
                };
                let next_val = from_slot.or(from_push).map(|v| v & mask);
                reg_set(&mut regs, reg, next_val);
            } else {
                reg_set(&mut regs, reg, None);
            }
            continue;
        }

        // 10b. XCHG r/m, r (0x87) & MOVSXD r64, r/m32 (0x63)
        if op == 0x87 || op == 0x63 {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let reg = (((modrm >> 3) & 7) as usize) | rex_r;
            let rm = ((modrm & 7) as usize) | rex_b;
            pos += mlen;
            if op == 0x87 {
                if m == 3 {
                    let va = reg_get(&regs, reg).map(|v| v & mask);
                    let vb = reg_get(&regs, rm).map(|v| v & mask);
                    reg_set(&mut regs, reg, vb);
                    reg_set(&mut regs, rm, va);
                } else {
                    reg_set(&mut regs, reg, None);
                }
            } else if m == 3 {
                let next_val = reg_get(&regs, rm).map(|v| {
                    if rex_w {
                        sign_ext32(v as u32)
                    } else {
                        v & 0xFFFF_FFFF
                    }
                });
                reg_set(&mut regs, reg, next_val);
            } else {
                reg_set(&mut regs, reg, None);
            }
            continue;
        }

        // 11. LEA r, m (0x8D) — FULL SIB SUPPORT (Wave 2 #1: [base + index*scale + disp]!)
        if op == 0x8D {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let reg = (((modrm >> 3) & 7) as usize) | rex_r;
            let rm_raw = modrm & 7;
            if m == 3 {
                return (false, insns, None);
            }
            let computed: Option<u64> = if rm_raw == 4 {
                // SIB byte present!
                let Some(sib) = at(win, pos + 1) else {
                    return (false, insns, None);
                };
                let scale = 1u64 << ((sib >> 6) & 3);
                let idx_raw = (sib >> 3) & 7;
                let base_raw = sib & 7;
                let has_index = !(idx_raw == 4 && rex_x == 0);
                let idx_val = if has_index {
                    reg_get(&regs, (idx_raw as usize) | rex_x)
                } else {
                    Some(0)
                };
                let (base_val, disp): (Option<u64>, u64) = if m == 0 && base_raw == 5 {
                    let d = r_u32(win, pos + 2, true).map(sign_ext32).unwrap_or(0);
                    (Some(0), d)
                } else {
                    let bv = reg_get(&regs, (base_raw as usize) | rex_b);
                    let d = match m {
                        0 => 0,
                        1 => sign_ext8(at(win, pos + 2).unwrap_or(0)),
                        2 => r_u32(win, pos + 2, true).map(sign_ext32).unwrap_or(0),
                        _ => 0,
                    };
                    (bv, d)
                };
                match (base_val, idx_val) {
                    (Some(b), Some(idx)) => Some(
                        b.wrapping_add(idx.wrapping_mul(scale)).wrapping_add(disp) & mask,
                    ),
                    _ => None,
                }
            } else if m == 0 && rm_raw == 5 {
                None // RIP-relative
            } else {
                let base_reg = (rm_raw as usize) | rex_b;
                reg_get(&regs, base_reg).map(|bv| {
                    let d = match m {
                        0 => 0,
                        1 => sign_ext8(at(win, pos + 1).unwrap_or(0)),
                        2 => r_u32(win, pos + 1, true).map(sign_ext32).unwrap_or(0),
                        _ => 0,
                    };
                    bv.wrapping_add(d) & mask
                })
            };
            reg_set(&mut regs, reg, computed);
            pos += mlen;
            continue;
        }

        // 12. Shift / Rotate r/m: imm8 (0xC1), by 1 (0xD1), by CL (0xD3) — ROL/ROR/SHL/SHR/SAR
        if op == 0xC1 || op == 0xD1 || op == 0xD3 {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let extra_imm = if op == 0xC1 { 1usize } else { 0usize };
            if pos + mlen + extra_imm > n {
                return (false, insns, None);
            }
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let subop = (modrm >> 3) & 7;
            let rm = ((modrm & 7) as usize) | rex_b;
            let cnt_opt: Option<u32> = if op == 0xC1 {
                at(win, pos + mlen).map(|b| (b & if rex_w { 63 } else { 31 }) as u32)
            } else if op == 0xD1 {
                Some(1u32)
            } else {
                reg_get(&regs, 1).map(|cl| ((cl as u8) & if rex_w { 63 } else { 31 }) as u32)
            };
            pos += mlen + extra_imm;
            if m == 3 {
                let next_val = cnt_opt.and_then(|cnt| {
                    reg_get(&regs, rm).and_then(|v| match subop {
                        0 => Some(if rex_w {
                            v.rotate_left(cnt)
                        } else {
                            (v as u32).rotate_left(cnt) as u64
                        }),
                        1 => Some(if rex_w {
                            v.rotate_right(cnt)
                        } else {
                            (v as u32).rotate_right(cnt) as u64
                        }),
                        4 => Some(v.wrapping_shl(cnt) & mask),
                        5 => Some(if rex_w {
                            v.wrapping_shr(cnt)
                        } else {
                            (v as u32).wrapping_shr(cnt) as u64
                        }),
                        7 => Some(if rex_w {
                            ((v as i64).wrapping_shr(cnt)) as u64
                        } else {
                            ((v as u32 as i32).wrapping_shr(cnt) as u32) as u64
                        }),
                        _ => None,
                    })
                });
                reg_set(&mut regs, rm, next_val);
            }
            continue;
        }

        // 13. INC/DEC/CALL/JMP indirect (0xFF)
        if op == 0xFF {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let subop = (modrm >> 3) & 7;
            let rm = ((modrm & 7) as usize) | rex_b;
            pos += mlen;
            if m == 3 && subop == 0 {
                let next_val = reg_get(&regs, rm).map(|v| v.wrapping_add(1) & mask);
                reg_set(&mut regs, rm, next_val);
            } else if m == 3 && subop == 1 {
                let next_val = reg_get(&regs, rm).map(|v| v.wrapping_sub(1) & mask);
                reg_set(&mut regs, rm, next_val);
            } else if subop == 2 || subop == 4 {
                regs[0] = None;
            }
            continue;
        }

        // 14. Two-byte 0x0F opcodes (syscall, 2-op IMUL 0x0F 0xAF, nop, jcc, movzx/cmov)
        if op == 0x0F {
            let Some(op2) = at(win, pos) else {
                return (false, insns, None);
            };
            pos += 1;
            if op2 == 0x05 {
                if matches!(regs[0], Some(60) | Some(231)) {
                    // Non-returning exit / exit_group barrier: next function cannot inherit registers!
                    regs = [None; 16];
                    stack.clear();
                    slot_len = 0;
                } else {
                    regs[0] = None;
                    regs[1] = None;
                    regs[11] = None;
                }
                continue;
            }
            if op2 == 0x0B {
                regs = [None; 16];
                continue;
            }
            if op2 == 0x1F {
                let Some(mlen) = modrm_extra_len(win, pos) else {
                    return (false, insns, None);
                };
                pos += mlen;
                continue;
            }
            if (0x80..=0x8F).contains(&op2) {
                if pos + 4 > n {
                    return (false, insns, None);
                }
                pos += 4;
                continue;
            }
            // Wave 2 #1: 2-operand IMUL r, r/m (`0F AF /r`)!
            if op2 == 0xAF {
                let Some(mlen) = modrm_extra_len(win, pos) else {
                    return (false, insns, None);
                };
                let Some(modrm) = at(win, pos) else {
                    return (false, insns, None);
                };
                let m = (modrm >> 6) & 3;
                let reg = (((modrm >> 3) & 7) as usize) | rex_r;
                let rm = ((modrm & 7) as usize) | rex_b;
                pos += mlen;
                if m == 3 {
                    let next_val = match (reg_get(&regs, reg), reg_get(&regs, rm)) {
                        (Some(a), Some(b)) => Some(a.wrapping_mul(b) & mask),
                        _ => None,
                    };
                    reg_set(&mut regs, reg, next_val);
                } else {
                    reg_set(&mut regs, reg, None);
                }
                continue;
            }
            // BSWAP r32 / r64 (`0F C8..CF`)
            if (0xC8..=0xCF).contains(&op2) {
                let dst = ((op2 - 0xC8) as usize) | rex_b;
                let next_val = reg_get(&regs, dst).map(|v| {
                    if rex_w {
                        v.swap_bytes()
                    } else {
                        (v as u32).swap_bytes() as u64
                    }
                });
                reg_set(&mut regs, dst, next_val);
                continue;
            }
            if matches!(op2, 0xB6 | 0xB7 | 0xBE | 0xBF) {
                let Some(mlen) = modrm_extra_len(win, pos) else {
                    return (false, insns, None);
                };
                let Some(modrm) = at(win, pos) else {
                    return (false, insns, None);
                };
                let m = (modrm >> 6) & 3;
                let reg = (((modrm >> 3) & 7) as usize) | rex_r;
                let rm_raw = (modrm & 7) as usize;
                pos += mlen;
                if m == 3 {
                    let src_val = if matches!(op2, 0xB6 | 0xBE) && rex == 0 && rm_raw >= 4 {
                        reg_get(&regs, rm_raw - 4).map(|v| (v >> 8) & 0xFF)
                    } else {
                        reg_get(&regs, rm_raw | rex_b)
                    };
                    let next_val = src_val.map(|v| match op2 {
                        0xB6 => v & 0xFF,
                        0xB7 => v & 0xFFFF,
                        0xBE => sign_ext8(v as u8) & mask,
                        0xBF => ((v as u16 as i16) as i64 as u64) & mask,
                        _ => v,
                    });
                    reg_set(&mut regs, reg, next_val);
                } else {
                    reg_set(&mut regs, reg, None);
                }
                continue;
            }
            if (0x40..=0x4F).contains(&op2) {
                let Some(mlen) = modrm_extra_len(win, pos) else {
                    return (false, insns, None);
                };
                let Some(modrm) = at(win, pos) else {
                    return (false, insns, None);
                };
                let reg = (((modrm >> 3) & 7) as usize) | rex_r;
                reg_set(&mut regs, reg, None);
                pos += mlen;
                continue;
            }
            return (false, insns, None);
        }

        // 15. 3-operand IMUL (0x69 imm32 / 0x6B imm8) & misc 1-byte / 8-bit ops
        if op == 0x69 || op == 0x6B {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let imm_len = if op == 0x6B { 1 } else { 4 };
            if pos + mlen + imm_len > n {
                return (false, insns, None);
            }
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let reg = (((modrm >> 3) & 7) as usize) | rex_r;
            let rm = ((modrm & 7) as usize) | rex_b;
            let imm = if op == 0x6B {
                sign_ext8(at(win, pos + mlen).unwrap_or(0))
            } else {
                sign_ext32(r_u32(win, pos + mlen, true).unwrap_or(0))
            };
            pos += mlen + imm_len;
            let next_val = if m == 3 {
                reg_get(&regs, rm).map(|v| v.wrapping_mul(imm) & mask)
            } else {
                None
            };
            reg_set(&mut regs, reg, next_val);
            continue;
        }
        if op == 0x98 || op == 0x99 {
            if op == 0x99 {
                regs[2] = None;
            }
            continue;
        }
        if matches!(op, 0x88 | 0x8A | 0x84 | 0x38 | 0x3A | 0x30 | 0x32) {
            let Some(mlen) = modrm_extra_len(win, pos) else {
                return (false, insns, None);
            };
            let Some(modrm) = at(win, pos) else {
                return (false, insns, None);
            };
            let m = (modrm >> 6) & 3;
            let reg = (((modrm >> 3) & 7) as usize) | rex_r;
            let rm = ((modrm & 7) as usize) | rex_b;
            pos += mlen;
            if (op == 0x30 || op == 0x32) && m == 3 && reg == rm {
                let next_val = reg_get(&regs, reg).map(|v| v & !0xFF);
                reg_set(&mut regs, reg, next_val);
            } else if op == 0x8A {
                reg_set(&mut regs, reg, None);
            } else if op == 0x88 && m == 3 {
                reg_set(&mut regs, rm, None);
            }
            continue;
        }
        if op == 0xA8 || op == 0x3C {
            if pos + 1 > n {
                return (false, insns, None);
            }
            pos += 1;
            continue;
        }

        return (false, insns, None);
    }

    (pos == n, insns, reg_get(&regs, target_reg & 15))
}

fn vaddr_to_file_offset(pt_loads: &[PtLoad], data_len: usize, va: u64) -> Option<(usize, bool)> {
    for seg in pt_loads {
        let end_va = seg.vaddr.saturating_add(seg.filesz as u64);
        if va >= seg.vaddr && va < end_va {
            let off = seg.offset.saturating_add((va - seg.vaddr) as usize);
            if off < data_len {
                return Some((off, seg.is_writable));
            }
        }
    }
    None
}

/// Detect `mov eax/rax, param_reg` trampoline in the 24 bytes before `0f 05`
/// and return `(stub_start_vma, mov_vma, param_reg_idx)`.
fn detect_x64_syscall_trampoline(buf: &[u8], sc_idx: usize, base_vma: u64) -> Option<(u64, u64, usize)> {
    let win_start = sc_idx.saturating_sub(24);
    let win = buf.get(win_start..sc_idx)?;
    if win.len() < 2 {
        return None;
    }
    // Look for `89 f8` (mov eax, edi -> reg 7), `89 f0` (esi -> 6), `89 d0` (edx -> 2), `89 c8` (ecx -> 1)
    let mut found: Option<(usize, usize)> = None;
    for i in (0..win.len() - 1).rev() {
        if at(win, i) == Some(0x89) {
            let param_reg = match at(win, i + 1) {
                Some(0xF8) => Some(7usize), // edi/rdi
                Some(0xF0) => Some(6usize), // esi/rsi
                Some(0xD0) => Some(2usize), // edx/rdx
                Some(0xC8) => Some(1usize), // ecx/rcx
                _ => None,
            };
            if let Some(pr) = param_reg {
                // Include optional 0x48 REX.W prefix
                let mov_off = if i > 0 && matches!(at(win, i - 1), Some(0x48 | 0x4C)) {
                    win_start + i - 1
                } else {
                    win_start + i
                };
                found = Some((mov_off, pr));
                break;
            }
        }
    }
    let (mov_off, param_reg) = found?;
    // Scan back up to 16 bytes for `endbr64` (`f3 0f 1e fa`) or a preceding `ret` (`c3`) / `nop` boundary
    let mut stub_start = mov_off;
    let back_lo = mov_off.saturating_sub(16);
    if mov_off >= 4 && buf.get(mov_off - 4..mov_off) == Some(b"\xf3\x0f\x1e\xfa") {
        stub_start = mov_off - 4;
    } else if let Some(rel) = buf
        .get(back_lo..mov_off)
        .and_then(|s| memmem::rfind(s, b"\xf3\x0f\x1e\xfa"))
    {
        stub_start = back_lo + rel;
    } else {
        for p in (back_lo..mov_off).rev() {
            if matches!(at(buf, p), Some(0xC3 | 0xCC)) {
                stub_start = p + 1;
                break;
            }
        }
    }
    Some((
        base_vma.wrapping_add(stub_start as u64),
        base_vma.wrapping_add(mov_off as u64),
        param_reg,
    ))
}

/// Detect RIP-relative `.rodata` syscall lookup table loaded right before `0f 05`:
/// e.g. `lea rax, [rip + disp32]` (`48 8d 05 ...`) + `mov eax, [rax + idx*4]` (`8b 04 ..`) + `syscall`
fn extract_rodata_syscall_table(
    buf: &[u8],
    sc_idx: usize,
    base_vma: u64,
    data: &[u8],
    pt_loads: &[PtLoad],
    le: bool,
) -> Vec<u32> {
    let win_start = sc_idx.saturating_sub(24);
    let Some(win) = buf.get(win_start..sc_idx) else {
        return Vec::new();
    };
    if win.len() < 8 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for i in 0..win.len().saturating_sub(7) {
        let is_rex = matches!(at(win, i), Some(0x48 | 0x4C));
        if is_rex
            && at(win, i + 1) == Some(0x8D)
            && at(win, i + 2).is_some_and(|b| (b & 0xC7) == 0x05)
        {
            let Some(disp_raw) = r_u32(win, i + 3, le) else {
                continue;
            };
            let next_insn_off = win_start + i + 7;
            // Verify an indexed load into eax/rax (`8b` u32 or `0f b7` u16) follows before `0f 05`
            let tail = win.get(i + 7..).unwrap_or(&[]);
            let is_u32_load = tail.contains(&0x8B);
            let is_u16_load = tail.windows(2).any(|w| w == [0x0F, 0xB7]);
            if !is_u32_load && !is_u16_load {
                continue;
            }
            let table_vma = base_vma
                .wrapping_add(next_insn_off as u64)
                .wrapping_add(sign_ext32(disp_raw));
            let Some((file_off, is_writable)) = vaddr_to_file_offset(pt_loads, data.len(), table_vma) else {
                continue;
            };
            if is_writable {
                continue; // must be in read-only segment / .rodata
            }
            let elem_sz = if is_u16_load && !is_u32_load { 2usize } else { 4usize };
            let mut tbl_vals = Vec::new();
            for k in 0..16 {
                let off = file_off + k * elem_sz;
                let v = if elem_sz == 2 {
                    r_u16(data, off, le).map(|x| x as u32)
                } else {
                    r_u32(data, off, le)
                };
                match v {
                    Some(nr) if (1..=460).contains(&nr) => tbl_vals.push(nr),
                    _ => break,
                }
            }
            if tbl_vals.len() >= 2 {
                out.extend(tbl_vals);
                break;
            }
        }
    }
    out
}

fn slice_x64_syscalls_ext(
    exec_vma_chunks: &[(u64, &[u8])],
    data: &[u8],
    pt_loads: &[PtLoad],
    le: bool,
    back_win_len: usize,
    max_scan_bytes: usize,
) -> HashSet<u32> {
    let mut recovered = HashSet::new();
    let mut sites = 0usize;
    let mut total_bytes = 0usize;
    let mut trampolines: Vec<(u64, u64, usize)> = Vec::new();

    for &(base_vma, chunk) in exec_vma_chunks {
        if total_bytes >= max_scan_bytes || sites >= MAX_SYSCALL_SITES {
            break;
        }
        let take = chunk.len().min(max_scan_bytes - total_bytes);
        let buf = chunk.get(..take).unwrap_or(chunk);
        total_bytes += buf.len();

        let mut search = 0usize;
        while sites < MAX_SYSCALL_SITES {
            let Some(rel) = buf
                .get(search..)
                .and_then(|s| memmem::find(s, b"\x0f\x05"))
            else {
                break;
            };
            let idx = search + rel;
            search = idx + 2;
            sites += 1;

            let win_start = idx.saturating_sub(back_win_len);
            let win = buf.get(win_start..idx).unwrap_or(&[]);
            if win.is_empty() {
                continue;
            }
            let mut resolved_val: Option<u32> = None;
            for s in 0..win.len() {
                let (ok, _, rax) = eval_x64_slice_reg(win, s, 0);
                if ok {
                    if let Some(v) = rax {
                        if v <= 512 {
                            recovered.insert(v as u32);
                            resolved_val = Some(v as u32);
                            break;
                        }
                    }
                }
            }

            if (resolved_val.is_none() || resolved_val == Some(0)) && trampolines.len() < 16 {
                // Check for indirect syscall trampoline (`mov eax, edi; ...; syscall`)
                if let Some(tramp) = detect_x64_syscall_trampoline(buf, idx, base_vma) {
                    if !trampolines.contains(&tramp) {
                        trampolines.push(tramp);
                    }
                }
                // Check for RIP-relative `.rodata` syscall dispatch table
                let tbl = extract_rodata_syscall_table(buf, idx, base_vma, data, pt_loads, le);
                recovered.extend(tbl);
            }

            if sites >= 32 && has_high_risk_syscall_cluster(&recovered) {
                return recovered;
            }
        }
    }

    // Inter-procedural caller slicing for detected syscall trampolines (ZERO cost when none exist!)
    if !trampolines.is_empty() && !has_high_risk_syscall_cluster(&recovered) {
        let mut call_sites_sliced = 0usize;
        let mut scan_bytes = 0usize;
        for &(base_vma, chunk) in exec_vma_chunks {
            if scan_bytes >= 1024 * 1024 || call_sites_sliced >= 128 {
                break;
            }
            let take = chunk.len().min(1024 * 1024 - scan_bytes);
            let buf = chunk.get(..take).unwrap_or(chunk);
            scan_bytes += buf.len();

            for off in memchr::memchr_iter(0xE8, buf) {
                if off + 5 > buf.len() || call_sites_sliced >= 128 {
                    break;
                }
                let Some(rel32) = r_u32(buf, off + 1, le) else {
                    continue;
                };
                let target_vma = base_vma
                    .wrapping_add((off + 5) as u64)
                    .wrapping_add(sign_ext32(rel32));
                let matched_param = trampolines
                    .iter()
                    .find(|&&(lo, hi, _)| target_vma >= lo && target_vma <= hi)
                    .map(|&(_, _, pr)| pr);
                let Some(param_reg) = matched_param else {
                    continue;
                };
                call_sites_sliced += 1;
                let wstart = off.saturating_sub(32);
                let win = buf.get(wstart..off).unwrap_or(&[]);
                for s in 0..win.len() {
                    let (ok, _, val) = eval_x64_slice_reg(win, s, param_reg);
                    if ok {
                        if let Some(v) = val {
                            if v <= 512 {
                                recovered.insert(v as u32);
                                break;
                            }
                        }
                    }
                }
                if has_high_risk_syscall_cluster(&recovered) {
                    return recovered;
                }
            }
        }
    }

    recovered
}

fn has_high_risk_syscall_cluster(syscalls: &HashSet<u32>) -> bool {
    (syscalls.contains(&319) && syscalls.contains(&322))
        || (syscalls.contains(&101) && syscalls.contains(&311))
        || (syscalls.contains(&321) && (syscalls.contains(&175) || syscalls.contains(&313)))
        || (syscalls.contains(&41)
            && syscalls.contains(&42)
            && syscalls.contains(&33)
            && syscalls.contains(&59))
        || (syscalls.contains(&425) && syscalls.contains(&323))
        || (syscalls.contains(&272) && syscalls.contains(&308) && syscalls.contains(&165))
}

fn map_ia32_to_x64(nr: u32) -> Option<u32> {
    match nr {
        11 => Some(59),   // execve
        21 => Some(165),  // mount
        26 => Some(101),  // ptrace
        63 => Some(33),   // dup2
        102 => Some(41),  // socketcall
        125 => Some(10),  // mprotect
        128 => Some(175), // init_module
        310 => Some(272), // unshare
        346 => Some(308), // setns
        348 => Some(311), // process_vm_writev
        350 => Some(313), // finit_module
        356 => Some(319), // memfd_create
        357 => Some(321), // bpf
        358 => Some(322), // execveat
        374 => Some(323), // userfaultfd
        425 => Some(425), // io_uring_setup
        _ => None,
    }
}

fn slice_ia32_syscalls(exec_chunks: &[&[u8]], max_sites: usize, max_bytes: usize) -> HashSet<u32> {
    let mut recovered = HashSet::new();
    let mut sites = 0usize;
    let mut total_bytes = 0usize;

    for &chunk in exec_chunks {
        if total_bytes >= max_bytes || sites >= max_sites {
            break;
        }
        let take = chunk.len().min(max_bytes - total_bytes);
        let buf = chunk.get(..take).unwrap_or(chunk);
        total_bytes += buf.len();

        let mut search = 0usize;
        while sites < max_sites {
            let Some(rel) = buf
                .get(search..)
                .and_then(|s| memmem::find(s, b"\xcd\x80"))
            else {
                break;
            };
            let idx = search + rel;
            search = idx + 2;
            sites += 1;

            let win_start = idx.saturating_sub(32);
            let win = buf.get(win_start..idx).unwrap_or(&[]);
            if win.is_empty() {
                continue;
            }
            for s in 0..win.len() {
                let (ok, _, eax) = eval_x64_slice(win, s);
                if ok {
                    if let Some(v) = eax {
                        if let Some(mapped) = map_ia32_to_x64(v as u32) {
                            recovered.insert(mapped);
                            break;
                        }
                    }
                }
            }
        }
    }
    recovered
}

fn map_arm64_to_x64(nr: u32) -> Option<u32> {
    match nr {
        24 => Some(33),   // dup3
        40 => Some(165),  // mount
        97 => Some(272),  // unshare
        105 => Some(175), // init_module
        117 => Some(101), // ptrace
        198 => Some(41),  // socket
        203 => Some(42),  // connect
        221 => Some(59),  // execve
        226 => Some(10),  // mprotect
        268 => Some(308), // setns
        271 => Some(311), // process_vm_writev
        273 => Some(313), // finit_module
        279 => Some(319), // memfd_create
        280 => Some(321), // bpf
        281 => Some(322), // execveat
        282 => Some(323), // userfaultfd
        425 => Some(425), // io_uring_setup
        _ => None,
    }
}

/// Wave 2 #3: AArch64 (`EM_AARCH64 = 183`) fixed-width 32-bit `svc #0` (`0xD4000001`) slicer.
fn slice_arm64_syscalls(exec_chunks: &[&[u8]], le: bool) -> HashSet<u32> {
    let mut recovered = HashSet::new();
    let mut sites = 0usize;
    let mut total_bytes = 0usize;
    let svc_bytes: &[u8] = if le {
        b"\x01\x00\x00\xd4"
    } else {
        b"\xd4\x00\x00\x01"
    };

    for &chunk in exec_chunks {
        if total_bytes >= MAX_EXEC_SCAN_BYTES || sites >= MAX_SYSCALL_SITES {
            break;
        }
        let take = chunk.len().min(MAX_EXEC_SCAN_BYTES - total_bytes);
        let buf = chunk.get(..take).unwrap_or(chunk);
        total_bytes += buf.len();

        let mut search = 0usize;
        while sites < MAX_SYSCALL_SITES {
            let Some(rel) = buf
                .get(search..)
                .and_then(|s| memmem::find(s, svc_bytes))
            else {
                break;
            };
            let idx = search + rel;
            search = idx + 4;
            if !idx.is_multiple_of(4) {
                continue;
            }
            sites += 1;

            let win_start = idx.saturating_sub(64) & !3;
            let mut regs: [Option<u64>; 32] = [None; 32];
            regs[31] = Some(0); // XZR/WZR

            let mut off = win_start;
            while off + 4 <= idx {
                let insn = r_u32(buf, off, le).unwrap_or(0);
                off += 4;
                if insn == 0xD400_0001 {
                    // Prior svc #0 clears x0 & x8
                    regs[0] = None;
                    regs[8] = None;
                    continue;
                }
                let rd = (insn & 0x1F) as usize;
                let sf = (insn >> 31) & 1;
                let mask = if sf == 1 { u64::MAX } else { 0xFFFF_FFFF };

                // MOVZ: (insn & 0x7F80_0000) == 0x5280_0000
                if (insn & 0x7F80_0000) == 0x5280_0000 {
                    let imm16 = ((insn >> 5) & 0xFFFF) as u64;
                    let hw = (insn >> 21) & 3;
                    if rd < 31 {
                        reg_set(&mut regs, rd, Some((imm16 << (hw * 16)) & mask));
                    }
                }
                // MOVK: (insn & 0x7F80_0000) == 0x7280_0000
                else if (insn & 0x7F80_0000) == 0x7280_0000 {
                    let imm16 = ((insn >> 5) & 0xFFFF) as u64;
                    let hw = (insn >> 21) & 3;
                    if rd < 31 {
                        let shift = hw * 16;
                        let cur = reg_get(&regs, rd).unwrap_or(0);
                        reg_set(
                            &mut regs,
                            rd,
                            Some(((cur & !(0xFFFFu64 << shift)) | (imm16 << shift)) & mask),
                        );
                    }
                }
                // MOVN: (insn & 0x7F80_0000) == 0x1280_0000
                else if (insn & 0x7F80_0000) == 0x1280_0000 {
                    let imm16 = ((insn >> 5) & 0xFFFF) as u64;
                    let hw = (insn >> 21) & 3;
                    if rd < 31 {
                        reg_set(&mut regs, rd, Some((!(imm16 << (hw * 16))) & mask));
                    }
                }
                // ADD immediate: (insn & 0x7F00_0000) == 0x1100_0000
                else if (insn & 0x7F00_0000) == 0x1100_0000 {
                    let rn = ((insn >> 5) & 0x1F) as usize;
                    let mut imm12 = ((insn >> 10) & 0xFFF) as u64;
                    if ((insn >> 22) & 1) == 1 {
                        imm12 <<= 12;
                    }
                    if rd < 31 {
                        let next_val = reg_get(&regs, rn).map(|v| v.wrapping_add(imm12) & mask);
                        reg_set(&mut regs, rd, next_val);
                    }
                }
                // SUB immediate: (insn & 0x7F00_0000) == 0x5100_0000
                else if (insn & 0x7F00_0000) == 0x5100_0000 {
                    let rn = ((insn >> 5) & 0x1F) as usize;
                    let mut imm12 = ((insn >> 10) & 0xFFF) as u64;
                    if ((insn >> 22) & 1) == 1 {
                        imm12 <<= 12;
                    }
                    if rd < 31 {
                        let next_val = reg_get(&regs, rn).map(|v| v.wrapping_sub(imm12) & mask);
                        reg_set(&mut regs, rd, next_val);
                    }
                }
                // MOV register (ORR Rd, XZR, Rm): (insn & 0x7FE0_FFE0) == 0x2A00_03E0
                else if (insn & 0x7FE0_FFE0) == 0x2A00_03E0 {
                    let rm = ((insn >> 16) & 0x1F) as usize;
                    if rd < 31 {
                        let next_val = reg_get(&regs, rm).map(|v| v & mask);
                        reg_set(&mut regs, rd, next_val);
                    }
                }
                // ADD register: (insn & 0x7FE0_0000) == 0x0B00_0000
                else if (insn & 0x7FE0_0000) == 0x0B00_0000 {
                    let rn = ((insn >> 5) & 0x1F) as usize;
                    let rm = ((insn >> 16) & 0x1F) as usize;
                    if rd < 31 {
                        let next_val = match (reg_get(&regs, rn), reg_get(&regs, rm)) {
                            (Some(a), Some(b)) => Some(a.wrapping_add(b) & mask),
                            _ => None,
                        };
                        reg_set(&mut regs, rd, next_val);
                    }
                }
            }

            if let Some(x8) = regs[8] {
                if let Some(mapped) = map_arm64_to_x64(x8 as u32) {
                    recovered.insert(mapped);
                }
            }
        }
    }
    recovered
}

// ---------------------------------------------------------------------------
// Fast O(n) .rodata / .data XOR Recovery:
//   (1) Single-Byte Delta-XOR Aho-Corasick
//   (2) Rolling Linear XOR: b[i] ^ ((seed + step*i) & 0xFF)  (Wave 2 #4!)
//   (3) Repeating Multi-Byte XOR (2..=8 B)                   (Wave 2 #5!)
// ---------------------------------------------------------------------------
enum RodataXorRecovery {
    SingleByte {
        key: u8,
        hits: Vec<String>,
        text: Vec<u8>,
    },
    Rolling {
        seed: u8,
        step: u8,
        hits: Vec<String>,
        text: Vec<u8>,
    },
    MultiByte {
        key: Vec<u8>,
        hits: Vec<String>,
        text: Vec<u8>,
    },
}

fn recover_xor_rodata_all(rodata: &[u8]) -> Option<RodataXorRecovery> {
    let sample = rodata
        .get(..rodata.len().min(MAX_RODATA_XOR_BYTES))
        .unwrap_or(rodata);
    let n = sample.len();
    if n < 16 {
        return None;
    }

    // 1. Single-byte XOR via O(n) Delta-XOR Aho-Corasick
    let mut delta = Vec::with_capacity(n - 1);
    for (&a, &b) in sample.iter().zip(sample.iter().skip(1)) {
        delta.push(a ^ b);
    }
    let mut key_hits: HashMap<u8, Vec<String>> = HashMap::new();
    for mat in delta_xor_ac().find_iter(&delta) {
        let pos = mat.start();
        let pid = mat.pattern().as_usize();
        let Some(&crib) = RODATA_XOR_CRIBS.get(pid) else {
            continue;
        };
        if pos + crib.len() > n {
            continue;
        }
        let (Some(sp), Some(c0)) = (at(sample, pos), at(crib, 0)) else {
            continue;
        };
        let k = sp ^ c0;
        if k == 0 {
            continue;
        }
        if sample
            .get(pos..pos + crib.len())
            .is_some_and(|sl| sl.iter().zip(crib.iter()).all(|(&a, &b)| (a ^ k) == b))
        {
            let name = String::from_utf8_lossy(crib).into_owned();
            let list = key_hits.entry(k).or_default();
            if !list.contains(&name) {
                list.push(name);
            }
        }
    }
    if let Some((&best_key, hits)) = key_hits.iter().max_by_key(|(_, v)| v.len()) {
        let decoded: Vec<u8> = sample.iter().map(|&b| b ^ best_key).collect();
        let runs = extract_ascii_runs(&decoded, 4, 512);
        let text = runs.join(&b'\n');
        return Some(RodataXorRecovery::SingleByte {
            key: best_key,
            hits: hits.clone(),
            text,
        });
    }

    // 2. Rolling linear XOR: key[j] = (k0 + step * j) & 0xFF, step != 0 (Wave 2 #4!)
    // Fast-skip printable ASCII / zero runs; check canonical >=12B cribs -> < 0.15 ms on 64 KiB!
    const ROLLING_CRIBS: &[&[u8]] = &[
        b"memfd_create",
        b"/proc/self/fd/",
        b".aws/credentials",
        b"169.254.169.254",
        b"curl_easy_perform",
        b"process_vm_writev",
    ];
    let roll_n = n.min(32768);
    for &crib in ROLLING_CRIBS {
        let clen = crib.len();
        if roll_n < clen {
            continue;
        }
        let (Some(c0), Some(c1), Some(c2)) = (at(crib, 0), at(crib, 1), at(crib, 2)) else {
            continue;
        };
        let mut pos = 0usize;
        let max_pos = roll_n - clen;
        while pos <= max_pos {
            let (Some(s0), Some(s1), Some(s2)) =
                (at(sample, pos), at(sample, pos + 1), at(sample, pos + 2))
            else {
                break;
            };
            // Fast skip zero padding & printable ASCII runs (massive speedup on /usr/bin .rodata!)
            if s0 == 0 && s1 == 0 && s2 == 0 {
                pos += 3;
                continue;
            }
            if (0x20..=0x7E).contains(&s0)
                && (0x20..=0x7E).contains(&s1)
                && (0x20..=0x7E).contains(&s2)
                && (pos + 3 <= max_pos && at(sample, pos + 3).is_some_and(|b| (0x20..=0x7E).contains(&b)))
            {
                // Still check if s0^c0 has a rolling step only when not pure English text run
                let k0 = s0 ^ c0;
                let k1 = s1 ^ c1;
                let step = k1.wrapping_sub(k0);
                if step == 0 || (s2 ^ c2) != k1.wrapping_add(step) {
                    pos += 1;
                    continue;
                }
            }
            let k0 = s0 ^ c0;
            let k1 = s1 ^ c1;
            let step = k1.wrapping_sub(k0);
            if step != 0 && (s2 ^ c2) == k1.wrapping_add(step) {
                let Some(cand) = sample.get(pos..pos + clen) else {
                    break;
                };
                let mut ok = true;
                for (j, (&sb, &cb)) in cand.iter().zip(crib.iter()).enumerate().skip(3) {
                    let expected_k = k0.wrapping_add(step.wrapping_mul(j as u8));
                    if (sb ^ cb) != expected_k {
                        ok = false;
                        break;
                    }
                }
                if ok && count_distinct_bytes(cand) >= 6 {
                    let win_start = pos.saturating_sub(64);
                    let win_end = pos.saturating_add(256).min(n);
                    let mut dec = Vec::with_capacity(win_end - win_start);
                    for (off_rel, &sb) in sample.get(win_start..win_end).unwrap_or(&[]).iter().enumerate() {
                        let idx = win_start + off_rel;
                        let rel = (idx as isize - pos as isize) as i64;
                        let k = (k0 as i64 + (step as i64) * rel).rem_euclid(256) as u8;
                        dec.push(sb ^ k);
                    }
                    let runs = extract_ascii_runs(&dec, 4, 256);
                    let text = runs.join(&b'\n');
                    let mut matched = vec![String::from_utf8_lossy(crib).into_owned()];
                    for &other in RODATA_XOR_CRIBS {
                        if other != crib && memmem::find(&dec, other).is_some() {
                            matched.push(String::from_utf8_lossy(other).into_owned());
                        }
                    }
                    return Some(RodataXorRecovery::Rolling {
                        seed: k0,
                        step,
                        hits: matched,
                        text,
                    });
                }
            }
            pos += 1;
        }
    }

    // 3. Repeating multi-byte XOR (period P in 2..=8) via DFA Aho-Corasick over delta_p!
    // One tight auto-vectorized XOR pass + DFA scan per period -> 30x faster!
    let mb_n = n.min(MAX_RODATA_XOR_BYTES);
    let mb_sample = sample.get(..mb_n).unwrap_or(sample);
    let mut delta_p = Vec::with_capacity(mb_n);
    for (p, ac, crib_ids) in multibyte_xor_acs() {
        let p = *p;
        if mb_n <= p + 8 {
            continue;
        }
        delta_p.clear();
        for (&a, &b) in mb_sample.iter().zip(mb_sample.iter().skip(p)) {
            delta_p.push(a ^ b);
        }
        for mat in ac.find_iter(&delta_p) {
            let pos = mat.start();
            let Some(&crib_idx) = crib_ids.get(mat.pattern().as_usize()) else {
                continue;
            };
            let Some(&crib) = RODATA_XOR_CRIBS.get(crib_idx) else {
                continue;
            };
            let clen = crib.len();
            if pos + clen > mb_n {
                continue;
            }
            let Some(cand) = sample.get(pos..pos + clen) else {
                continue;
            };
            if count_distinct_bytes(cand) < 6 {
                continue;
            }
            let key: Vec<u8> = cand
                .iter()
                .zip(crib.iter())
                .take(p)
                .map(|(&s, &c)| s ^ c)
                .collect();
            let Some(&k0) = key.first() else {
                continue;
            };
            if key.iter().all(|&b| b == 0) || key.iter().all(|&b| b == k0) {
                continue;
            }
            let ctx_end = pos.saturating_add(clen + 24).min(n);
            let mut ctx_ok = 0usize;
            let mut ctx_tot = 0usize;
            for (rel, &sb) in sample.get(pos..ctx_end).unwrap_or(&[]).iter().enumerate() {
                let phase = rel % p;
                let ch = sb ^ key.get(phase).copied().unwrap_or(0);
                ctx_tot += 1;
                if ch == 0 || matches!(ch, 9 | 10 | 13) || (32..=126).contains(&ch) {
                    ctx_ok += 1;
                }
            }
            if ctx_tot < clen + 4 || (ctx_ok as f64 / ctx_tot as f64) < 0.85 {
                continue;
            }
            let win_start = pos.saturating_sub(64);
            let win_end = pos.saturating_add(256).min(n);
            let mut dec = Vec::with_capacity(win_end - win_start);
            for (off_rel, &sb) in sample.get(win_start..win_end).unwrap_or(&[]).iter().enumerate() {
                let idx = win_start + off_rel;
                let phase = (idx as isize - pos as isize).rem_euclid(p as isize) as usize;
                dec.push(sb ^ key.get(phase).copied().unwrap_or(0));
            }
            let runs = extract_ascii_runs(&dec, 4, 256);
            let text = runs.join(&b'\n');
            let mut matched = vec![String::from_utf8_lossy(crib).into_owned()];
            for &other in RODATA_XOR_CRIBS {
                if other != crib && memmem::find(&dec, other).is_some() {
                    matched.push(String::from_utf8_lossy(other).into_owned());
                }
            }
            return Some(RodataXorRecovery::MultiByte {
                key,
                hits: matched,
                text,
            });
        }
    }

    None
}

fn count_distinct_bytes(slice: &[u8]) -> usize {
    let mut seen = [false; 256];
    let mut cnt = 0usize;
    for &b in slice {
        if let Some(slot) = seen.get_mut(b as usize) {
            if !*slot {
                *slot = true;
                cnt += 1;
            }
        }
    }
    cnt
}

// ---------------------------------------------------------------------------
// ELF Structural Helpers (RPATH, PT_INTERP, Non-Standard Sections, eBPF)
// ---------------------------------------------------------------------------
fn is_suspicious_rpath_entry(entry: &str) -> bool {
    let p = entry.trim();
    if p.is_empty() {
        return false;
    }
    let low = p.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "." | "./" | ".." | "../" | "$origin/." | "$origin/.." | "${origin}/." | "${origin}/.."
    ) {
        return true;
    }
    if ["/tmp", "/var/tmp", "/dev/shm", "/run/shm", "./", "../"]
        .iter()
        .any(|pfx| low.starts_with(pfx))
    {
        return true;
    }
    // Check for hidden dot-directories (e.g. "/.hidden_lib"), without false-positiving
    // on standard parent-directory traversals (`$ORIGIN/../lib/...`) or standard
    // user-environment directories (`/.local/`, `/.venv/`, `/.pyenv/`, `/.conda/`,
    // `/.cargo/`, `/.rustup/`, `/.steam/`, `/.var/app/`, `/.nix-profile/`).
    let safe_dot_dirs = [
        ".local",
        ".venv",
        ".pyenv",
        ".conda",
        ".cargo",
        ".rustup",
        ".steam",
        ".nix-profile",
    ];
    let segs: Vec<&str> = low.split('/').filter(|s| !s.is_empty()).collect();
    let mut has_hidden_dir = false;
    for (idx, &seg) in segs.iter().enumerate() {
        if !seg.starts_with('.') || seg == "." || seg == ".." {
            continue;
        }
        if safe_dot_dirs.contains(&seg) {
            continue;
        }
        if seg == ".var" && segs.get(idx + 1) == Some(&"app") {
            continue;
        }
        has_hidden_dir = true;
        break;
    }
    if has_hidden_dir
        && !low.starts_with("/usr/")
        && !low.starts_with("/lib/")
        && !low.starts_with("/lib64/")
    {
        return true;
    }
    false
}

fn is_anomalous_pt_interp(interp: &str) -> bool {
    let s = interp.trim();
    if s.is_empty() {
        return false;
    }
    let safe_prefixes = [
        "/lib/",
        "/lib64/",
        "/lib32/",
        "/libx32/",
        "/usr/lib/",
        "/usr/lib64/",
        "/system/bin/linker",
        "/nix/store/",
    ];
    if safe_prefixes.iter().any(|pfx| s.starts_with(pfx)) {
        return false;
    }
    true
}

fn is_nonstandard_section(name: &str) -> bool {
    if STD_ELF_SECTIONS.contains(&name) {
        return false;
    }
    for &pfx in STD_ELF_SEC_PREFIXES {
        if name.starts_with(pfx) {
            return false;
        }
    }
    true
}

fn analyze_ebpf(
    data: &[u8],
    le: bool,
    sections: &HashMap<String, (u32, u64, usize, usize)>,
    signals: &mut Vec<(String, f64, String, String)>,
    recovered_views: &mut Vec<(String, Vec<u8>)>,
    coverage_gaps: &mut Vec<String>,
) {
    let scan_buf = data
        .get(..data.len().min(MAX_BYTECODE_SCAN_BYTES))
        .unwrap_or(data);
    let runs = extract_unique_ascii_runs(scan_buf, 3, 1024);
    let mut parts: Vec<String> = sections.keys().cloned().collect();
    for r in runs {
        parts.push(String::from_utf8_lossy(&r).into_owned());
    }
    append_tail_bytecode_runs(data, MAX_BYTECODE_SCAN_BYTES, &mut parts, coverage_gaps);
    let combined = parts.join("\n");
    let low = combined.to_ascii_lowercase();
    if !combined.is_empty() {
        recovered_views.push(("ebpf_strings".to_string(), combined.into_bytes()));
    }

    let hook_tokens = [
        "kprobe/",
        "kretprobe/",
        "fentry/",
        "fexit/",
        "tracepoint/",
        "tp/",
        "raw_tp/",
        "lsm/",
        "xdp",
    ];
    let tamper_tokens = [
        "bpf_probe_write_user",
        "bpf_override_return",
        "bpf_send_signal",
        "getdents",
        "hide_pid",
        "sys_kill",
    ];
    let matched_hooks: Vec<&str> = hook_tokens.iter().copied().filter(|&t| low.contains(t)).collect();
    let matched_tamper: Vec<&str> = tamper_tokens.iter().copied().filter(|&t| low.contains(t)).collect();

    let mut helper_hits: Vec<&str> = Vec::new();
    for &(sh_type, sh_flags, sh_off, sh_sz) in sections.values() {
        if (sh_flags & SHF_EXECINSTR) != 0 && sh_type != SHT_NOBITS && sh_sz >= 8 && sh_off < data.len() {
            let end = sh_off.saturating_add(sh_sz.min(262144)).min(data.len());
            let Some(sl) = data.get(sh_off..end) else {
                continue;
            };
            let mut off = 0usize;
            while off + 8 <= sl.len() {
                let (Some(opcode), Some(regs)) = (at(sl, off), at(sl, off + 1)) else {
                    break;
                };
                let soff = r_i16(sl, off + 2, le).unwrap_or(0);
                if opcode == 0x85 && regs == 0 && soff == 0 {
                    let imm = r_i32(sl, off + 4, le).unwrap_or(0);
                    let hname = match imm {
                        36 => Some("bpf_probe_write_user"),
                        58 => Some("bpf_override_return"),
                        109 => Some("bpf_send_signal"),
                        117 => Some("bpf_send_signal_thread"),
                        148 => Some("bpf_copy_from_user"),
                        _ => None,
                    };
                    if let Some(h) = hname {
                        if !helper_hits.contains(&h) {
                            helper_hits.push(h);
                        }
                    }
                }
                off += 8;
            }
        }
    }

    if (!matched_hooks.is_empty() && (!matched_tamper.is_empty() || !helper_hits.is_empty()))
        || helper_hits.contains(&"bpf_probe_write_user")
        || helper_hits.contains(&"bpf_override_return")
    {
        signals.push((
            "ebpf.offensive_implant".to_string(),
            9.0,
            "T1014".to_string(),
            format!(
                "eBPF offensive hook/tamper combination: hooks={matched_hooks:?}, tamper={matched_tamper:?}, helpers={helper_hits:?}"
            ),
        ));
    }
}

/// Detect canonical 256-byte RC4 KSA/PRGA permutation loop morphology in `.text`
/// (fast-gated to stripped, import-starved ELFs with a non-standard high-entropy `.rodata`/`.data` blob).
fn has_rc4_ksa_morphology(exec_chunks: &[&[u8]]) -> bool {
    let mut scan_budget = 256 * 1024usize;
    for &chunk in exec_chunks {
        if scan_budget == 0 {
            break;
        }
        let take = chunk.len().min(scan_budget);
        let buf = chunk.get(..take).unwrap_or(chunk);
        scan_budget -= take;

        let mut loop256_hits = 0usize;
        let mut search = 0usize;
        while search + 4 <= buf.len() {
            let Some(rel) = buf
                .get(search..)
                .and_then(|s| memmem::find(s, b"\x00\x01\x00\x00"))
            else {
                break;
            };
            let idx = search + rel;
            search = idx + 4;
            // Check immediate precedes a compare (`3d` cmp eax, 0x100 or `81 f8..ff` cmp reg, 0x100)
            let is_cmp_256 = (idx >= 1 && at(buf, idx - 1) == Some(0x3D))
                || (idx >= 2
                    && at(buf, idx - 2) == Some(0x81)
                    && at(buf, idx - 1).is_some_and(|b| (0xF8..=0xFF).contains(&b)));
            if !is_cmp_256 {
                continue;
            }
            // Check backward loop branch right after `00 01 00 00` (`75 rel8` jne / `72` jb / `7c` jl with rel8 >= 0x80)
            let has_back_branch = at(buf, idx + 4)
                .is_some_and(|b| matches!(b, 0x75 | 0x72 | 0x76 | 0x7C | 0x7E))
                && at(buf, idx + 5).is_some_and(|b| b >= 0x80);
            if !has_back_branch {
                continue;
            }
            loop256_hits += 1;
            let w_lo = idx.saturating_sub(96);
            let w_hi = idx.saturating_add(224).min(buf.len());
            let win = buf.get(w_lo..w_hi).unwrap_or(&[]);
            let movzx_cnt = win.windows(2).filter(|w| *w == [0x0F, 0xB6]).count();
            let byte_store_cnt = win.iter().filter(|&&b| b == 0x88).count();
            let has_byte_xor = win.iter().any(|&b| b == 0x30 || b == 0x32 || b == 0x34);
            if movzx_cnt >= 3 && byte_store_cnt >= 3 && (loop256_hits >= 2 || has_byte_xor) {
                return true;
            }
        }
    }
    false
}

/// Extract compressed script/module entries from a PyInstaller MEI CArchive ELF overlay.
fn extract_pyinstaller_mei_views(
    data: &[u8],
    elf_end: usize,
    recovered_views: &mut Vec<(String, Vec<u8>)>,
) -> bool {
    if elf_end >= data.len() || data.len() - elf_end < 88 {
        return false;
    }
    let tail_start = elf_end.max(data.len().saturating_sub(4096));
    let Some(rel) = data
        .get(tail_start..)
        .and_then(|s| memmem::rfind(s, b"MEI\x0c\x0b\x0a\x0b\x0e"))
    else {
        return false;
    };
    let cookie_pos = tail_start + rel;
    let cookie_len = if cookie_pos + 88 <= data.len() {
        88usize
    } else if cookie_pos + 24 <= data.len() {
        24usize
    } else {
        return false;
    };
    let archive_end = cookie_pos + cookie_len;
    let Some(pkg_len) = r_u32(data, cookie_pos + 8, false).map(|v| v as usize) else {
        return false;
    };
    let Some(toc_pos) = r_u32(data, cookie_pos + 12, false).map(|v| v as usize) else {
        return false;
    };
    let Some(toc_len) = r_u32(data, cookie_pos + 16, false).map(|v| v as usize) else {
        return false;
    };
    let mut extracted_any = false;
    if pkg_len >= cookie_len && pkg_len <= archive_end {
        let pkg_start = archive_end - pkg_len;
        let toc_start = pkg_start.saturating_add(toc_pos);
        let toc_end = toc_start.saturating_add(toc_len).min(cookie_pos);
        let mut pos = toc_start;
        let mut entries = 0usize;
        while pos + 18 <= toc_end && entries < 64 && recovered_views.len() < 8 {
            entries += 1;
            let Some(elen) = r_u32(data, pos, false).map(|v| v as usize) else {
                break;
            };
            if elen < 18 || pos.saturating_add(elen) > toc_end {
                break;
            }
            let dpos = r_u32(data, pos + 4, false).unwrap_or(0) as usize;
            let dlen = r_u32(data, pos + 8, false).unwrap_or(0) as usize;
            let (Some(cflag), Some(typecode)) = (at(data, pos + 16), at(data, pos + 17)) else {
                break;
            };
            let name_raw = data.get(pos + 18..pos + elen).unwrap_or(&[]);
            let nul = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
            let name = String::from_utf8_lossy(name_raw.get(..nul).unwrap_or(name_raw)).into_owned();
            pos += elen;

            let is_script_entry = matches!(typecode, b's' | b'm' | b'M' | b'z' | b'Z' | b'x')
                || name.to_ascii_lowercase().ends_with(".py");
            if !is_script_entry || dlen == 0 || dlen > 2 * 1024 * 1024 {
                continue;
            }
            let abs_start = pkg_start.saturating_add(dpos);
            let abs_end = abs_start.saturating_add(dlen);
            if abs_end > archive_end {
                continue;
            }
            let Some(raw_entry) = data.get(abs_start..abs_end) else {
                continue;
            };
            if cflag == 1 {
                let (out, _) = safe_decompress_stream_bounded(raw_entry, Codec::Zlib, 256 * 1024);
                if let Some(dec) = out {
                    recovered_views.push((format!("pyinstaller_mei:{name}"), dec));
                    extracted_any = true;
                }
            } else {
                let take = raw_entry.len().min(256 * 1024);
                recovered_views.push((
                    format!("pyinstaller_mei:{name}"),
                    raw_entry.get(..take).unwrap_or(raw_entry).to_vec(),
                ));
                extracted_any = true;
            }
        }
    }

    // Fallback: carve zlib streams directly from the MEI overlay if TOC yielded nothing
    if !extracted_any {
        let overlay = data
            .get(elf_end..cookie_pos.min(data.len()))
            .unwrap_or(&[]);
        let mut search = 0usize;
        let mut tries = 0usize;
        while search + 8 < overlay.len() && tries < 8 && recovered_views.len() < 8 {
            let Some(rel_z) = overlay
                .get(search..)
                .and_then(|s| memchr::memchr(0x78, s))
            else {
                break;
            };
            let idx = search + rel_z;
            search = idx + 1;
            if idx + 2 < overlay.len() {
                if let (Some(b0), Some(b1)) = (at(overlay, idx), at(overlay, idx + 1)) {
                    if ((b0 as u16) * 256 + (b1 as u16)).is_multiple_of(31) {
                        tries += 1;
                        if let Some(ov_tail) = overlay.get(idx..) {
                            let (out, _) =
                                safe_decompress_stream_bounded(ov_tail, Codec::Zlib, 256 * 1024);
                            if let Some(dec) = out {
                                if dec.len() >= 16 {
                                    recovered_views.push((format!("pyinstaller_mei_zlib@{idx}"), dec));
                                    extracted_any = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    extracted_any
}

// ---------------------------------------------------------------------------
// Main ELF32 / ELF64 Analyzer
// ---------------------------------------------------------------------------
struct PtLoad {
    offset: usize,
    vaddr: u64,
    filesz: usize,
    memsz: usize,
    is_exec: bool,
    is_writable: bool,
}

fn analyze_elf(path: &Path, data: &[u8]) -> Stage3Result {
    let mut signals: Vec<(String, f64, String, String)> = Vec::new();
    let mut recovered_views: Vec<(String, Vec<u8>)> = Vec::new();
    let mut coverage_gaps: Vec<String> = Vec::new();

    if data.len() < 52 {
        coverage_gaps.push("elf:malformed_header:truncated_ehdr".to_string());
        return Stage3Result {
            format: "elf".to_string(),
            coverage_gaps,
            ..Default::default()
        };
    }
    let (Some(ei_class), Some(ei_data)) = (at(data, 4), at(data, 5)) else {
        coverage_gaps.push("elf:malformed_header:truncated_ehdr".to_string());
        return Stage3Result {
            format: "elf".to_string(),
            coverage_gaps,
            ..Default::default()
        };
    };
    if (ei_class != 1 && ei_class != 2) || (ei_data != 1 && ei_data != 2) {
        coverage_gaps.push("elf:malformed_header:invalid_ident".to_string());
        return Stage3Result {
            format: "elf".to_string(),
            coverage_gaps,
            ..Default::default()
        };
    }
    let wide = ei_class == 2;
    let le = ei_data == 1;
    let hdr_size = if wide { 64 } else { 52 };
    if data.len() < hdr_size {
        coverage_gaps.push("elf:malformed_header:truncated_ehdr".to_string());
        return Stage3Result {
            format: "elf".to_string(),
            coverage_gaps,
            ..Default::default()
        };
    }

    let e_type = r_u16(data, 16, le).unwrap_or(0);
    let e_machine = r_u16(data, 18, le).unwrap_or(0);
    let (e_phoff_u64, e_shoff_u64, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = if wide {
        (
            r_u64(data, 32, le).unwrap_or(0),
            r_u64(data, 40, le).unwrap_or(0),
            r_u16(data, 54, le).unwrap_or(0) as usize,
            r_u16(data, 56, le).unwrap_or(0) as usize,
            r_u16(data, 58, le).unwrap_or(0) as usize,
            r_u16(data, 60, le).unwrap_or(0) as usize,
            r_u16(data, 62, le).unwrap_or(0) as usize,
        )
    } else {
        (
            r_u32(data, 28, le).unwrap_or(0) as u64,
            r_u32(data, 32, le).unwrap_or(0) as u64,
            r_u16(data, 42, le).unwrap_or(0) as usize,
            r_u16(data, 44, le).unwrap_or(0) as usize,
            r_u16(data, 46, le).unwrap_or(0) as usize,
            r_u16(data, 48, le).unwrap_or(0) as usize,
            r_u16(data, 50, le).unwrap_or(0) as usize,
        )
    };
    let e_phoff = usize::try_from(e_phoff_u64).unwrap_or(usize::MAX);
    let e_shoff = usize::try_from(e_shoff_u64).unwrap_or(usize::MAX);
    let exp_phent = if wide { 56 } else { 32 };
    let exp_shent = if wide { 64 } else { 40 };
    let data_len_u64 = data.len() as u64;

    if e_phnum > 0 {
        if e_phnum > MAX_PHNUM {
            coverage_gaps.push("elf:malformed_header:e_phnum_limit".to_string());
        }
        if e_phentsize < exp_phent || e_phentsize > 256 {
            coverage_gaps.push("elf:malformed_header:e_phentsize_invalid".to_string());
        } else {
            let ph_tbl_sz = (e_phnum as u64).checked_mul(e_phentsize as u64);
            let ph_oob = e_phoff_u64 == 0
                || ph_tbl_sz
                    .and_then(|sz| e_phoff_u64.checked_add(sz))
                    .is_none_or(|end| end > data_len_u64);
            if ph_oob {
                coverage_gaps.push("elf:malformed_header:phdr_oob".to_string());
            }
        }
    }
    if e_shnum > 0 {
        if e_shnum > MAX_SHNUM {
            coverage_gaps.push("elf:malformed_header:e_shnum_limit".to_string());
        }
        if e_shentsize < exp_shent || e_shentsize > 256 {
            coverage_gaps.push("elf:malformed_header:e_shentsize_invalid".to_string());
        } else {
            let sh_tbl_sz = (e_shnum as u64).checked_mul(e_shentsize as u64);
            let sh_oob = e_shoff_u64 == 0
                || sh_tbl_sz
                    .and_then(|sz| e_shoff_u64.checked_add(sz))
                    .is_none_or(|end| end > data_len_u64);
            if sh_oob {
                coverage_gaps.push("elf:malformed_header:shdr_oob".to_string());
            }
        }
        if e_shstrndx != 0 && e_shstrndx != 0xFFFF && e_shstrndx >= e_shnum {
            coverage_gaps.push("elf:malformed_header:e_shstrndx_oob".to_string());
        }
    }
    let has_parse_warnings = !coverage_gaps.is_empty();

    // 1. Program Headers
    let mut pt_loads: Vec<PtLoad> = Vec::new();
    let mut dyn_off = 0usize;
    let mut dyn_sz = 0usize;
    let mut has_interp = false;
    let mut interp_str = String::new();
    let mut has_rwx = false;
    let mut has_exec_stack = false;
    let mut has_relro = false;
    let mut max_phdr_end = hdr_size;

    if e_phnum > 0 && e_phentsize >= exp_phent && e_phentsize <= 256 && e_phoff > 0 && e_phoff < data.len() {
        let max_fit = (data.len() - e_phoff) / e_phentsize;
        let ph_count = e_phnum.min(MAX_PHNUM).min(max_fit);
        if ph_count > 0 {
            max_phdr_end = max_phdr_end.max(e_phoff.saturating_add(ph_count * e_phentsize));
        }
        for i in 0..ph_count {
            let off = e_phoff + i * e_phentsize;
            let (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz) = if wide {
                (
                    r_u32(data, off, le).unwrap_or(0),
                    r_u32(data, off + 4, le).unwrap_or(0),
                    r_u64(data, off + 8, le).unwrap_or(0) as usize,
                    r_u64(data, off + 16, le).unwrap_or(0),
                    r_u64(data, off + 32, le).unwrap_or(0) as usize,
                    r_u64(data, off + 40, le).unwrap_or(0) as usize,
                )
            } else {
                (
                    r_u32(data, off, le).unwrap_or(0),
                    r_u32(data, off + 24, le).unwrap_or(0),
                    r_u32(data, off + 4, le).unwrap_or(0) as usize,
                    r_u32(data, off + 8, le).unwrap_or(0) as u64,
                    r_u32(data, off + 16, le).unwrap_or(0) as usize,
                    r_u32(data, off + 20, le).unwrap_or(0) as usize,
                )
            };
            if p_filesz > 0 && p_offset <= data.len() && p_offset.saturating_add(p_filesz) <= data.len() {
                max_phdr_end = max_phdr_end.max(p_offset + p_filesz);
            }
            if p_type == PT_LOAD {
                let is_rwx = (p_flags & (PF_W | PF_X)) == (PF_W | PF_X);
                if is_rwx {
                    has_rwx = true;
                }
                pt_loads.push(PtLoad {
                    offset: p_offset,
                    vaddr: p_vaddr,
                    filesz: p_filesz,
                    memsz: p_memsz,
                    is_exec: (p_flags & PF_X) != 0,
                    is_writable: (p_flags & PF_W) != 0,
                });
            } else if p_type == PT_DYNAMIC {
                dyn_off = p_offset;
                dyn_sz = p_filesz;
            } else if p_type == PT_INTERP {
                has_interp = true;
                if p_offset < data.len() && p_filesz > 0 {
                    interp_str = read_cstr(data, p_offset, p_filesz.min(256));
                }
            } else if p_type == PT_GNU_STACK && (p_flags & PF_X) != 0 {
                has_exec_stack = true;
            } else if p_type == PT_GNU_RELRO {
                has_relro = true;
            }
        }
    }

    let vaddr_to_offset = |va: u64| -> Option<usize> {
        for seg in &pt_loads {
            let end_va = seg.vaddr.saturating_add(seg.filesz as u64);
            if va >= seg.vaddr && va < end_va {
                let off = seg.offset.saturating_add((va - seg.vaddr) as usize);
                if off < data.len() {
                    return Some(off);
                }
            }
        }
        None
    };

    // 2. Section Headers
    let mut sections: HashMap<String, (u32, u64, usize, usize)> = HashMap::new();
    let mut section_entsizes: HashMap<String, usize> = HashMap::new();
    let mut max_shdr_end = hdr_size;
    let mut parsed_shnum = 0usize;
    let mut shstr_slice: &[u8] = &[];

    if e_shnum > 0 && e_shentsize >= exp_shent && e_shentsize <= 256 && e_shoff > 0 && e_shoff < data.len() {
        let max_fit = (data.len() - e_shoff) / e_shentsize;
        let sh_count = e_shnum.min(MAX_SHNUM).min(max_fit);
        if sh_count > 0 {
            max_shdr_end = max_shdr_end.max(e_shoff.saturating_add(sh_count * e_shentsize));
        }
        if e_shstrndx < sh_count {
            let s_off = e_shoff + e_shstrndx * e_shentsize;
            let (str_off_u64, str_sz_u64) = if wide {
                (
                    r_u64(data, s_off + 24, le).unwrap_or(0),
                    r_u64(data, s_off + 32, le).unwrap_or(0),
                )
            } else {
                (
                    r_u32(data, s_off + 16, le).unwrap_or(0) as u64,
                    r_u32(data, s_off + 20, le).unwrap_or(0) as u64,
                )
            };
            let str_off = usize::try_from(str_off_u64).unwrap_or(usize::MAX);
            let str_sz = usize::try_from(str_sz_u64).unwrap_or(usize::MAX);
            if str_sz_u64 > 0
                && str_off_u64
                    .checked_add(str_sz_u64)
                    .is_none_or(|end| end > data_len_u64)
            {
                coverage_gaps.push("elf:malformed_header:shstrtab_oob".to_string());
            }
            if str_off < data.len() && str_sz > 0 {
                let end = str_off.saturating_add(str_sz.min(262144)).min(data.len());
                shstr_slice = data.get(str_off..end).unwrap_or(&[]);
                if !shstr_slice.is_empty() && str_sz <= 262144 && shstr_slice.last() != Some(&0) {
                    coverage_gaps.push("elf:malformed_header:shstrtab_unterminated".to_string());
                }
            }
        }
        for i in 0..sh_count {
            let soff = e_shoff + i * e_shentsize;
            let (sh_name, sh_type, sh_flags, sh_offset, sh_size, sh_entsize) = if wide {
                (
                    r_u32(data, soff, le).unwrap_or(0) as usize,
                    r_u32(data, soff + 4, le).unwrap_or(0),
                    r_u64(data, soff + 8, le).unwrap_or(0),
                    r_u64(data, soff + 24, le).unwrap_or(0) as usize,
                    r_u64(data, soff + 32, le).unwrap_or(0) as usize,
                    r_u64(data, soff + 56, le).unwrap_or(0) as usize,
                )
            } else {
                (
                    r_u32(data, soff, le).unwrap_or(0) as usize,
                    r_u32(data, soff + 4, le).unwrap_or(0),
                    r_u32(data, soff + 8, le).unwrap_or(0) as u64,
                    r_u32(data, soff + 16, le).unwrap_or(0) as usize,
                    r_u32(data, soff + 20, le).unwrap_or(0) as usize,
                    r_u32(data, soff + 36, le).unwrap_or(0) as usize,
                )
            };
            parsed_shnum += 1;
            if sh_type != SHT_NOBITS && sh_size > 0 && sh_offset <= data.len() && sh_offset.saturating_add(sh_size) <= data.len() {
                max_shdr_end = max_shdr_end.max(sh_offset + sh_size);
            }
            if !shstr_slice.is_empty() {
                let name = read_cstr(shstr_slice, sh_name, 128);
                if !name.is_empty() {
                    sections.insert(name.clone(), (sh_type, sh_flags, sh_offset, sh_size));
                    section_entsizes.insert(name, sh_entsize);
                }
            }
        }
    }

    // Handle EM_BPF immediately
    if e_machine == EM_BPF {
        analyze_ebpf(
            data,
            le,
            &sections,
            &mut signals,
            &mut recovered_views,
            &mut coverage_gaps,
        );
        return Stage3Result {
            format: "ebpf".to_string(),
            signals,
            recovered_views,
            syscalls: Vec::new(),
            coverage_gaps,
        };
    }

    let has_symtab = sections.contains_key(".symtab");
    let mut import_count = 0usize;
    let mut export_count = 0usize;
    if let Some(&(_, _, d_off, d_sz)) = sections.get(".dynsym") {
        let min_ent = if wide { 24 } else { 16 };
        let entsz = section_entsizes.get(".dynsym").copied().unwrap_or(min_ent);
        if entsz >= min_ent && d_off < data.len() {
            let n_syms = (d_sz / entsz)
                .min(MAX_DYNSYM_SCAN)
                .min((data.len() - d_off) / entsz);
            let shndx_rel = if wide { 6 } else { 14 };
            for i in 1..n_syms {
                if let Some(shndx) = r_u16(data, d_off + i * entsz + shndx_rel, le) {
                    if shndx == 0 {
                        import_count += 1;
                    } else {
                        export_count += 1;
                    }
                }
            }
        }
    }

    // 3. PT_DYNAMIC parsing (DT_NEEDED, DT_RPATH, DT_RUNPATH, DT_AUDIT, DT_AUXILIARY, INIT/FINI/PREINIT_ARRAY)
    if dyn_sz == 0 {
        if let Some(&(_, _, doff, dsz)) = sections.get(".dynamic") {
            dyn_off = doff;
            dyn_sz = dsz;
        }
    }
    let mut dt_rpaths: Vec<String> = Vec::new();
    let mut dt_audit_libs: Vec<String> = Vec::new();
    let mut dt_auxiliary_libs: Vec<String> = Vec::new();
    let mut has_soname = false;
    let mut dynstr_slice: &[u8] = &[];
    let mut init_array_entries = 0usize;
    let mut init_array_va = 0u64;
    let mut init_array_sz = 0usize;
    let mut fini_array_va = 0u64;
    let mut fini_array_sz = 0usize;
    let mut preinit_array_va = 0u64;
    let mut preinit_array_sz = 0usize;
    if let Some(&(_, _, _, ia_sz)) = sections.get(".init_array") {
        let ptr_sz = if wide { 8 } else { 4 };
        init_array_entries = ia_sz / ptr_sz;
    }

    if dyn_sz > 0 && dyn_off > 0 && dyn_off < data.len() {
        let dent = if wide { 16 } else { 8 };
        let max_ents = (dyn_sz / dent)
            .min(MAX_DYN_ENTRIES)
            .min((data.len() - dyn_off) / dent);
        let mut strtab_va = 0u64;
        let mut strtab_sz = 0usize;
        let mut rpath_offs: Vec<usize> = Vec::new();
        let mut audit_offs: Vec<usize> = Vec::new();
        let mut aux_offs: Vec<usize> = Vec::new();
        for i in 0..max_ents {
            let off = dyn_off + i * dent;
            let (tag, val) = if wide {
                (
                    r_u64(data, off, le).unwrap_or(0) as i64,
                    r_u64(data, off + 8, le).unwrap_or(0),
                )
            } else {
                (
                    r_u32(data, off, le).unwrap_or(0) as i32 as i64,
                    r_u32(data, off + 4, le).unwrap_or(0) as u64,
                )
            };
            if tag == DT_NULL {
                break;
            }
            if tag == DT_STRTAB {
                strtab_va = val;
            } else if tag == DT_STRSZ {
                strtab_sz = val as usize;
            } else if tag == DT_SONAME {
                has_soname = true;
            } else if tag == DT_RPATH || tag == DT_RUNPATH {
                rpath_offs.push(val as usize);
            } else if tag == DT_AUDIT || tag == DT_DEPAUDIT {
                audit_offs.push(val as usize);
            } else if tag == DT_AUXILIARY {
                aux_offs.push(val as usize);
            } else if tag == DT_INIT_ARRAY {
                init_array_va = val;
            } else if tag == DT_INIT_ARRAYSZ {
                let ptr_sz = if wide { 8 } else { 4 };
                init_array_sz = val as usize;
                init_array_entries = init_array_entries.max((val as usize) / ptr_sz);
            } else if tag == DT_FINI_ARRAY {
                fini_array_va = val;
            } else if tag == DT_FINI_ARRAYSZ {
                fini_array_sz = val as usize;
            } else if tag == DT_PREINIT_ARRAY {
                preinit_array_va = val;
            } else if tag == DT_PREINIT_ARRAYSZ {
                preinit_array_sz = val as usize;
            } else if tag == DT_NEEDED {
                // tracked
            }
        }
        let mut strtab_off = if strtab_va > 0 {
            vaddr_to_offset(strtab_va)
        } else {
            None
        };
        if strtab_off.is_none() {
            if let Some(&(_, _, ds_off, ds_sz)) = sections.get(".dynstr") {
                if ds_off < data.len() {
                    strtab_off = Some(ds_off);
                    if strtab_sz == 0 {
                        strtab_sz = ds_sz;
                    }
                }
            }
        }
        if let Some(so) = strtab_off {
            if so < data.len() {
                let cap = if strtab_sz > 0 { strtab_sz } else { 65536 }
                    .min(262144)
                    .min(data.len() - so);
                dynstr_slice = data.get(so..so + cap).unwrap_or(&[]);
                for ro in rpath_offs.into_iter().take(32) {
                    let s = read_cstr(dynstr_slice, ro, 512);
                    if !s.is_empty() {
                        dt_rpaths.push(s);
                    }
                }
                for ao in audit_offs.into_iter().take(16) {
                    let s = read_cstr(dynstr_slice, ao, 512);
                    if !s.is_empty() {
                        dt_audit_libs.push(s);
                    }
                }
                for xo in aux_offs.into_iter().take(16) {
                    let s = read_cstr(dynstr_slice, xo, 512);
                    if !s.is_empty() {
                        dt_auxiliary_libs.push(s);
                    }
                }
            }
        }
    }

    // Check .init_array / .fini_array / .preinit_array pointers against executable PT_LOAD bounds
    let ptr_sz = if wide { 8usize } else { 4usize };
    let mut array_ptr_outside_exec = false;
    let mut check_fn_array = |arr_off: usize, arr_sz: usize| {
        if arr_off >= data.len() || arr_sz < ptr_sz {
            return;
        }
        let cnt = (arr_sz / ptr_sz).min(32).min((data.len() - arr_off) / ptr_sz);
        for k in 0..cnt {
            let p_va = if wide {
                r_u64(data, arr_off + k * 8, le).unwrap_or(0)
            } else {
                r_u32(data, arr_off + k * 4, le).unwrap_or(0) as u64
            };
            if p_va == 0 || p_va == u64::MAX || p_va == 0xFFFF_FFFF {
                continue;
            }
            for seg in &pt_loads {
                let seg_end = seg.vaddr.saturating_add(seg.memsz.max(seg.filesz) as u64);
                if p_va >= seg.vaddr && p_va < seg_end {
                    if !seg.is_exec {
                        array_ptr_outside_exec = true;
                    }
                    break;
                }
            }
        }
    };
    for (sec_nm, dt_va, dt_sz) in [
        (".fini_array", fini_array_va, fini_array_sz),
        (".init_array", init_array_va, init_array_sz),
        (".preinit_array", preinit_array_va, preinit_array_sz),
    ] {
        if let Some(&(_, _, s_off, s_sz)) = sections.get(sec_nm) {
            check_fn_array(s_off, s_sz);
        } else if dt_va > 0 && dt_sz >= ptr_sz {
            if let Some(off) = vaddr_to_offset(dt_va) {
                check_fn_array(off, dt_sz);
            }
        }
    }

    // Wave 3: PT_GNU_STACK RWX + DT_AUDIT/DT_AUXILIARY + out-of-exec .fini/.init/.preinit_array Fusion
    let has_dt_audit = !dt_audit_libs.is_empty();
    let has_dt_aux = !dt_auxiliary_libs.is_empty();
    let has_susp_audit_path = dt_audit_libs
        .iter()
        .chain(dt_auxiliary_libs.iter())
        .any(|p| is_suspicious_rpath_entry(p));
    let dyn_anomaly_cnt = (has_dt_audit as usize)
        + (has_dt_aux as usize)
        + (array_ptr_outside_exec as usize)
        + (has_exec_stack as usize);
    if dyn_anomaly_cnt >= 2 || (has_dt_audit && has_susp_audit_path) {
        let sev = if dyn_anomaly_cnt >= 3 || has_susp_audit_path {
            9.0
        } else {
            8.5
        };
        signals.push((
            "elf.dynamic_linker_hijack_and_execstack".to_string(),
            sev,
            "T1574.006".to_string(),
            format!(
                "ELF dynamic-linker/memory anomalies (count={dyn_anomaly_cnt}): audit={dt_audit_libs:?}, aux={dt_auxiliary_libs:?}, array_ptr_non_exec={array_ptr_outside_exec}, exec_stack={has_exec_stack}"
            ),
        ));
    } else if has_exec_stack {
        let sev = if !has_symtab { 8.0 } else { 6.5 };
        signals.push((
            "elf.exec_stack_rwx".to_string(),
            sev,
            "T1027.002".to_string(),
            format!(
                "ELF requests executable stack via PT_GNU_STACK (PF_X) (stripped={})",
                !has_symtab
            ),
        ));
    }

    let mut bad_rpaths = Vec::new();
    for rp in &dt_rpaths {
        for part in rp.split(':') {
            if is_suspicious_rpath_entry(part) {
                bad_rpaths.push(part.to_string());
            }
        }
    }
    if !bad_rpaths.is_empty() {
        let has_dl = memmem::find(dynstr_slice, b"dlsym").is_some()
            || memmem::find(dynstr_slice, b"dlopen").is_some();
        let sev = if has_dl { 8.0 } else { 7.0 };
        signals.push((
            "elf.suspicious_rpath".to_string(),
            sev,
            "T1574.006".to_string(),
            format!("Suspicious ELF RPATH/RUNPATH={bad_rpaths:?} (dynamic_dl={has_dl})"),
        ));
    }

    // Wave 2 #6: Anomalous PT_INTERP (+ .init_array constructor correlation!)
    let anomalous_interp = has_interp && is_anomalous_pt_interp(&interp_str);
    if anomalous_interp {
        let writable_or_hidden = ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/home/", "./", "../"]
            .iter()
            .any(|p| interp_str.starts_with(p))
            || interp_str.contains("/.");
        let sev = if writable_or_hidden && init_array_entries >= 2 {
            8.5
        } else if writable_or_hidden {
            8.0
        } else {
            7.0
        };
        signals.push((
            "elf.anomalous_pt_interp".to_string(),
            sev,
            "T1574.006".to_string(),
            format!(
                "Anomalous ELF PT_INTERP='{interp_str}' (init_array_entries={init_array_entries})"
            ),
        ));
    }

    // 4. Extension-vs-Magic Masquerade
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default();
    if MASQ_DOC_EXTS.contains(&ext.as_str()) {
        signals.push((
            "elf.masqueraded_document_ext".to_string(),
            6.5,
            "T1036.007".to_string(),
            format!("ELF executable masquerading with document/image extension '{ext}'"),
        ));
    }

    // 5. Custom / Hidden Sections (.note.vendor, etc.) -> recovered_views
    for (sec_name, &(sh_type, _, sh_off, sh_sz)) in &sections {
        if sh_type == SHT_NOBITS || sh_sz < 16 || sh_off >= data.len() || !is_nonstandard_section(sec_name) {
            continue;
        }
        let end = sh_off.saturating_add(sh_sz.min(MAX_CUSTOM_SEC_BYTES)).min(data.len());
        let Some(sec_bytes) = data.get(sh_off..end) else {
            continue;
        };
        let raw_runs = extract_ascii_runs(sec_bytes, 8, 128);
        if !raw_runs.is_empty() {
            recovered_views.push((format!("elf_section:{sec_name}"), raw_runs.join(&b'\n')));
        }
        // Check for embedded Base64 blobs in custom sections
        if let Some(dec) = find_b64_payload_in_section(sec_bytes) {
            recovered_views.push((format!("elf_section_b64:{sec_name}"), dec.clone()));
            let low_dec: Vec<u8> = dec.iter().map(|b| b.to_ascii_lowercase()).collect();
            let ioc_toks: &[&[u8]] = &[
                b"import ", b"http://", b"https://", b".ssh/", b".aws/", b"urllib", b"curl ",
                b"/bin/sh", b"eval(", b"exec(", b"socket",
            ];
            if ioc_toks.iter().any(|&t| memmem::find(&low_dec, t).is_some()) {
                signals.push((
                    "elf.hidden_section_encoded_payload".to_string(),
                    7.5,
                    "T1027.009".to_string(),
                    format!(
                        "Base64-encoded script/IOC payload hidden in custom ELF section '{sec_name}' ({} B)",
                        dec.len()
                    ),
                ));
            }
        }
    }

    // 6. Trailing High-Entropy Overlay & PyInstaller MEI CArchive Extraction
    let elf_end = max_phdr_end.max(max_shdr_end);
    let overlay_len = data.len().saturating_sub(elf_end);
    let valid_structure = (!pt_loads.is_empty() || parsed_shnum > 0) && !has_parse_warnings;
    if valid_structure && overlay_len >= 88 {
        let _ = extract_pyinstaller_mei_views(data, elf_end, &mut recovered_views);
    }
    if valid_structure && overlay_len >= MIN_OVERLAY_BYTES {
        let ov_end = elf_end.saturating_add(MAX_OVERLAY_SAMPLE_BYTES).min(data.len());
        let ov_sample = data.get(elf_end..ov_end).unwrap_or(&[]);
        let is_benign_trailer = crate::stage0::is_verified_elf_trailer(data, elf_end);
        let (ov_h, ov_chi2) = entropy_and_chi2(ov_sample);
        if !is_benign_trailer && ov_h > 7.5 && ov_chi2 < 650.0 {
            signals.push((
                "elf.high_entropy_overlay".to_string(),
                7.5,
                "T1027".to_string(),
                format!(
                    "Trailing high-entropy ELF overlay ({overlay_len} B after elf_end={elf_end:#x}, H={ov_h:.3}, chi2={ov_chi2:.1})"
                ),
            ));
        }
    }

    // 7. Multi-Scale Morphological Entropy & Packer Detection (incl. Localized 4 KiB Dilution!)
    let mut exec_chunks: Vec<&[u8]> = Vec::new();
    let mut exec_vma_chunks: Vec<(u64, &[u8])> = Vec::new();
    let mut all_load_chunks: Vec<&[u8]> = Vec::new();
    let mut max_expansion_ratio = 1.0f64;
    let mut exec_budget = MAX_EXEC_SCAN_BYTES;

    for seg in &pt_loads {
        if seg.filesz > 0 && seg.memsz > seg.filesz {
            let r = (seg.memsz as f64) / (seg.filesz as f64);
            if r > max_expansion_ratio {
                max_expansion_ratio = r;
            }
        }
        if seg.filesz > 0 && seg.offset < data.len() {
            let end = seg.offset.saturating_add(seg.filesz).min(data.len());
            if end > seg.offset {
                if let Some(chunk) = data.get(seg.offset..end) {
                    all_load_chunks.push(
                        chunk
                            .get(..chunk.len().min(MAX_ENTROPY_SCAN_BYTES))
                            .unwrap_or(chunk),
                    );
                    if seg.is_exec && exec_budget > 0 {
                        let take = chunk.len().min(exec_budget);
                        let exec_sl = chunk.get(..take).unwrap_or(chunk);
                        exec_chunks.push(exec_sl);
                        exec_vma_chunks.push((seg.vaddr, exec_sl));
                        exec_budget -= take;
                    }
                }
            }
        }
    }
    if exec_chunks.is_empty() {
        if let Some(&(_, _, t_off, t_sz)) = sections.get(".text") {
            if t_off < data.len() && t_sz > 0 {
                let end = t_off.saturating_add(t_sz.min(MAX_EXEC_SCAN_BYTES)).min(data.len());
                if let Some(t_sl) = data.get(t_off..end) {
                    exec_chunks.push(t_sl);
                    exec_vma_chunks.push((t_off as u64, t_sl));
                }
            }
        }
    }

    let mut exec_sample = Vec::new();
    for &c in &exec_chunks {
        let rem = MAX_ENTROPY_SCAN_BYTES.saturating_sub(exec_sample.len());
        if rem == 0 {
            break;
        }
        exec_sample.extend_from_slice(c.get(..c.len().min(rem)).unwrap_or(c));
    }
    let (exec_entropy, exec_chi2) = entropy_and_chi2(&exec_sample);

    let mut max_blk_ent = 0.0f64;
    let mut high_ent_4k_blocks = 0usize;
    let run_localized_entropy =
        (e_shnum == 0 && (e_type == 2 || e_type == 3)) || has_rwx || (!has_symtab && import_count <= 8);
    if run_localized_entropy {
        for &c in &exec_chunks {
            let (cnt, mh) = localized_high_entropy_blocks(c, 7.65, 400.0);
            high_ent_4k_blocks += cnt;
            if mh > max_blk_ent {
                max_blk_ent = mh;
            }
        }
        if has_rwx && max_blk_ent == 0.0 {
            for &c in &all_load_chunks {
                let h = max_window_entropy(c, 4096, 2048);
                if h > max_blk_ent {
                    max_blk_ent = h;
                }
            }
        }
    }

    if e_shnum == 0
        && (e_type == 2 || e_type == 3)
        && exec_sample.len() >= 4096
        && exec_entropy > 7.4
        && exec_chi2 < 650.0
    {
        signals.push((
            "elf.wiped_packer_morphology".to_string(),
            8.5,
            "T1027.002".to_string(),
            format!(
                "Wiped section headers (e_shnum=0) with high-entropy executable PT_LOAD (H={exec_entropy:.3}, chi2={exec_chi2:.1})"
            ),
        ));
    } else if high_ent_4k_blocks >= 2
        && max_blk_ent > 7.65
        && (e_shnum == 0 || has_rwx || (import_count <= 8 && (max_blk_ent - exec_entropy) >= 1.0))
    {
        signals.push((
            "elf.entropy_diluted_packed".to_string(),
            8.5,
            "T1027.002".to_string(),
            format!(
                "Localized 4 KiB high-entropy packed blocks detected despite dilution (blocks={high_ent_4k_blocks}, max_4k_H={max_blk_ent:.3}, exec_H={exec_entropy:.3}, e_shnum={e_shnum}, imports={import_count})"
            ),
        ));
    }

    if has_rwx {
        if max_blk_ent > 7.3 || exec_entropy > 7.0 || max_expansion_ratio >= 4.0 {
            signals.push((
                "elf.rwx_packed_morphology".to_string(),
                9.0,
                "T1027.002".to_string(),
                format!(
                    "RWX PT_LOAD segment with packed/high-entropy morphology (max_4k_H={max_blk_ent:.3}, exec_H={exec_entropy:.3}, mem_ratio={max_expansion_ratio:.2})"
                ),
            ));
        } else {
            let sev = if !has_symtab { 7.0 } else { 5.5 };
            signals.push((
                "elf.rwx_segment_wx_violation".to_string(),
                sev,
                "T1027.002".to_string(),
                format!(
                    "ELF violates W^X with PF_W|PF_X PT_LOAD segment (stripped={}, imports={import_count})",
                    !has_symtab
                ),
            ));
        }
    }

    let head_128k = data.get(..data.len().min(131072)).unwrap_or(data);
    if memmem::find(head_128k, b"UPX!").is_some()
        || (memmem::find(head_128k, b"UPX0").is_some() && memmem::find(head_128k, b"UPX1").is_some())
    {
        signals.push((
            "elf.upx_packed".to_string(),
            5.5,
            "T1027.002".to_string(),
            "ELF binary contains UPX packer markers".to_string(),
        ));
    }

    // 8. Multi-Arch Static Raw-Syscall Instruction Slicer (x86-64 + Trampoline/Table + IA32 compat + ARM64!)
    let mut syscalls: HashSet<u32> = HashSet::new();
    let mut ia32_cross_abi = false;
    if !exec_chunks.is_empty() {
        if e_machine == EM_X86_64 && wide && le {
            let back_win = if import_count > 30 { 24 } else { SYSCALL_BACK_WINDOW };
            let x64_max_bytes = if import_count > 30 && has_interp && !has_rwx && parsed_shnum >= 10 {
                512 * 1024
            } else {
                MAX_EXEC_SCAN_BYTES
            };
            syscalls.extend(slice_x64_syscalls_ext(
                &exec_vma_chunks,
                data,
                &pt_loads,
                le,
                back_win,
                x64_max_bytes,
            ));
            // Wave 2 #2: Cross-ABI IA32 `int 0x80` inside 64-bit EM_X86_64 ELF!
            let ia32_sites = if import_count > 20 { 64 } else { MAX_SYSCALL_SITES };
            let ia32_bytes = if import_count > 20 { 256 * 1024 } else { MAX_EXEC_SCAN_BYTES };
            let compat = slice_ia32_syscalls(&exec_chunks, ia32_sites, ia32_bytes);
            if has_high_risk_syscall_cluster(&compat) {
                ia32_cross_abi = true;
            }
            syscalls.extend(compat);
        } else if e_machine == EM_386 && !wide && le {
            syscalls.extend(slice_ia32_syscalls(&exec_chunks, MAX_SYSCALL_SITES, MAX_EXEC_SCAN_BYTES));
        } else if e_machine == EM_AARCH64 && wide {
            // Wave 2 #3: AArch64 `svc #0` slicer!
            syscalls.extend(slice_arm64_syscalls(&exec_chunks, le));
        }
    }

    if syscalls.contains(&319) && syscalls.contains(&322) {
        signals.push((
            "elf.raw_syscall_fileless".to_string(),
            9.0,
            "T1620".to_string(),
            format!(
                "Inline raw syscalls memfd_create + execveat recovered without symbols (cross_abi_ia32={ia32_cross_abi})"
            ),
        ));
    }
    if syscalls.contains(&101) && syscalls.contains(&311) {
        signals.push((
            "elf.raw_syscall_injection".to_string(),
            9.0,
            "T1055".to_string(),
            "Inline raw syscalls ptrace + process_vm_writev recovered without symbols".to_string(),
        ));
    }
    if syscalls.contains(&321) && (syscalls.contains(&175) || syscalls.contains(&313)) {
        signals.push((
            "elf.raw_syscall_kernel_implant".to_string(),
            9.0,
            "T1014".to_string(),
            "Inline raw syscalls bpf + init_module/finit_module recovered".to_string(),
        ));
    }
    if syscalls.contains(&41)
        && syscalls.contains(&42)
        && (syscalls.contains(&33) || syscalls.contains(&292))
        && syscalls.contains(&59)
    {
        signals.push((
            "elf.raw_syscall_net_shell".to_string(),
            9.0,
            "T1059.004".to_string(),
            "Inline raw reverse-shell syscall cluster socket+connect+dup2+execve".to_string(),
        ));
    }
    if syscalls.contains(&425) && syscalls.contains(&323) {
        signals.push((
            "elf.raw_syscall_evasion_primitives".to_string(),
            9.0,
            "T1055".to_string(),
            "Inline raw stealth syscalls io_uring_setup + userfaultfd recovered".to_string(),
        ));
    }
    if syscalls.contains(&272) && syscalls.contains(&308) && syscalls.contains(&165) {
        signals.push((
            "elf.raw_syscall_container_escape".to_string(),
            9.0,
            "T1611".to_string(),
            "Inline raw namespace escape syscalls unshare+setns+mount".to_string(),
        ));
    }

    // 9. Fast O(n) Single-Byte, Rolling (+1/-1/step), and Multi-Byte (2..=8B) XOR .rodata/.data Recovery
    // + Wave 3 Algorithmic RC4-KSA / Crypto-Stub + Import-Starved High-Entropy .rodata Unknown-Threat Detector!
    let is_legit_shared_lib = e_type == 3
        && !anomalous_interp
        && parsed_shnum >= 10
        && (export_count >= 50 || (has_soname && parsed_shnum >= 15 && (export_count >= 15 || import_count >= 15)))
        && !has_rwx
        && bad_rpaths.is_empty();
    let is_legit_dynamic_runtime = (has_interp
        && !anomalous_interp
        && parsed_shnum >= 10
        && import_count > 20
        && !has_rwx
        && bad_rpaths.is_empty())
        || is_legit_shared_lib;

    let mut starved_unknown_hi_ent_blob = false;
    let xor_targets: &[&str] = &[".rodata", ".data"];
    let xor_cap = if is_legit_dynamic_runtime && (import_count > 30 || export_count >= 50) {
        32768
    } else {
        MAX_RODATA_XOR_BYTES
    };
    for &sec_target in xor_targets {
        if let Some(&(_, _, s_off, s_sz)) = sections.get(sec_target) {
            if s_off < data.len() && s_sz >= 16 {
                let end = s_off.saturating_add(s_sz.min(xor_cap)).min(data.len());
                let sec_slice = data.get(s_off..end).unwrap_or(&[]);
                if !has_symtab && import_count <= 12 && export_count < 50 && sec_slice.len() >= 4096 && !starved_unknown_hi_ent_blob {
                    let (blk_cnt, _) = localized_high_entropy_blocks(sec_slice, 7.70, 380.0);
                    if blk_cnt >= 1 {
                        starved_unknown_hi_ent_blob = true;
                    }
                }
                if let Some(rec) = recover_xor_rodata_all(sec_slice) {
                    match rec {
                        RodataXorRecovery::SingleByte { key, hits, text } => {
                            if !text.is_empty() {
                                recovered_views.push((
                                    format!("elf_{}_xor_0x{key:02x}", sec_target.trim_start_matches('.')),
                                    text,
                                ));
                            }
                            signals.push((
                                "elf.xor_rodata_iocs".to_string(),
                                8.0,
                                "T1027".to_string(),
                                format!("Recovered single-byte XOR (0x{key:02x}) IOC strings in {sec_target}: {hits:?}"),
                            ));
                        }
                        RodataXorRecovery::Rolling {
                            seed,
                            step,
                            hits,
                            text,
                        } => {
                            if !text.is_empty() {
                                recovered_views.push((
                                    format!("elf_{}_rolling_xor", sec_target.trim_start_matches('.')),
                                    text,
                                ));
                            }
                            signals.push((
                                "elf.xor_rodata_rolling_iocs".to_string(),
                                8.5,
                                "T1027".to_string(),
                                format!(
                                    "Recovered rolling XOR (seed=0x{seed:02x}, step={step}) IOC strings in {sec_target}: {hits:?}"
                                ),
                            ));
                        }
                        RodataXorRecovery::MultiByte { key, hits, text } => {
                            let kh: String = key.iter().map(|b| format!("{b:02x}")).collect();
                            if !text.is_empty() {
                                recovered_views.push((
                                    format!("elf_{}_multixor_0x{kh}", sec_target.trim_start_matches('.')),
                                    text,
                                ));
                            }
                            signals.push((
                                "elf.xor_rodata_multibyte_iocs".to_string(),
                                8.5,
                                "T1027".to_string(),
                                format!(
                                    "Recovered {}-byte repeating XOR (0x{kh}) IOC strings in {sec_target}: {hits:?}",
                                    key.len()
                                ),
                            ));
                        }
                    }
                    break;
                }
            }
        }
    }

    // Wave 3 #18: Zero-IOC Algorithmic RC4-KSA / 256-Byte Permutation Loop + Import-Starvation Detector
    if starved_unknown_hi_ent_blob && !exec_chunks.is_empty() && has_rc4_ksa_morphology(&exec_chunks) {
        signals.push((
            "elf.crypto_sbox_starved_unknown".to_string(),
            8.5,
            "T1027.002".to_string(),
            format!(
                "Stripped import-starved ELF (imports={import_count}) pairs 256-byte RC4 KSA/PRGA permutation loop in .text with non-standard high-entropy .rodata/.data blob"
            ),
        ));
    }

    // 10. Zero-Copy Multi-Runtime Detection (Go, Rust, Nim, Zig, Node.js SEA / pkg)
    let mut rt_slices: Vec<&[u8]> = Vec::with_capacity(4);
    for rsec in [".gopclntab", ".go.buildinfo", ".rodata", ".data"] {
        if let Some(&(_, _, s_off, s_sz)) = sections.get(rsec) {
            if s_off < data.len() && s_sz > 0 {
                let end = s_off.saturating_add(s_sz.min(512 * 1024)).min(data.len());
                if let Some(sl) = data.get(s_off..end) {
                    rt_slices.push(sl);
                }
            }
        }
    }
    if rt_slices.is_empty() {
        rt_slices.push(data.get(..data.len().min(512 * 1024)).unwrap_or(data));
    }

    let mut is_go = sections.contains_key(".gopclntab") || sections.contains_key(".go.buildinfo");
    let mut is_rust = false;
    let mut is_nim_zig = false;
    let mut is_node_sea = sections.contains_key("NODE_SEA_BLOB");
    for &sl in &rt_slices {
        for mat in rt_detect_ac().find_iter(sl) {
            let pid = mat.pattern().as_usize();
            if pid <= 5 {
                is_go = true;
            } else if pid <= 9 {
                is_rust = true;
            } else if pid <= 19 {
                is_nim_zig = true;
            } else {
                is_node_sea = true;
            }
        }
    }

    if is_node_sea {
        let mut js_runs: Vec<Vec<u8>> = Vec::new();
        for &sl in &rt_slices {
            js_runs.extend(extract_ascii_runs(sl, 8, 256));
        }
        if !js_runs.is_empty() {
            recovered_views.push(("nodejs_sea_snapshot".to_string(), js_runs.join(&b'\n')));
        }
    }

    if is_go || is_rust || is_nim_zig {
        let total_rt: usize = rt_slices.iter().map(|s| s.len()).sum();
        let mut rt_low = Vec::with_capacity(total_rt.min(512 * 1024));
        for &sl in &rt_slices {
            let rem = (512 * 1024usize).saturating_sub(rt_low.len());
            if rem == 0 {
                break;
            }
            if !rt_low.is_empty() {
                rt_low.push(0);
            }
            for &b in sl.get(..sl.len().min(rem)).unwrap_or(sl) {
                rt_low.push(b.to_ascii_lowercase());
            }
        }
        let cred_hits: Vec<&str> = CRED_MARKERS_LOWER
            .iter()
            .filter(|&&m| memmem::find(&rt_low, m).is_some())
            .map(|&m| std::str::from_utf8(m).unwrap_or(""))
            .collect();
        let imds_hits: Vec<&str> = IMDS_MARKERS_LOWER
            .iter()
            .filter(|&&m| memmem::find(&rt_low, m).is_some())
            .map(|&m| std::str::from_utf8(m).unwrap_or(""))
            .collect();

        if is_go {
            let go_exec: Vec<&str> = [b"syscall.rawsyscall".as_slice(), b"syscall.syscall6", b"os/exec"]
                .iter()
                .filter(|&&m| memmem::find(&rt_low, m).is_some())
                .map(|&m| std::str::from_utf8(m).unwrap_or(""))
                .collect();
            let go_net: Vec<&str> = [b"net/http".as_slice(), b"(*client).do", b"http.post", b"net.dial"]
                .iter()
                .filter(|&&m| memmem::find(&rt_low, m).is_some())
                .map(|&m| std::str::from_utf8(m).unwrap_or(""))
                .collect();
            let has_url = memmem::find(&rt_low, b"http://").is_some()
                || memmem::find(&rt_low, b"https://").is_some();
            // Wave 1 + Wave 2 #5: detect both exec+net+cred AND exec-less net/http + private cred + URL/multi-cred!
            let exec_less_stealer = !go_net.is_empty()
                && !cred_hits.is_empty()
                && (cred_hits.len() + imds_hits.len() >= 2 || (has_url && import_count <= 20));
            if ((!cred_hits.is_empty() || !imds_hits.is_empty())
                && (go_exec.contains(&"syscall.rawsyscall")
                    || (!go_exec.is_empty() && !go_net.is_empty())))
                || exec_less_stealer
            {
                signals.push((
                    "elf.go_implant_capabilities".to_string(),
                    7.5,
                    "T1059".to_string(),
                    format!(
                        "Go binary combines exec={go_exec:?}, net={go_net:?}, creds={cred_hits:?}, imds={imds_hits:?}"
                    ),
                ));
            }
        }

        if is_rust {
            let rs_exec: Vec<&str> = [
                b"command::spawn".as_slice(),
                b"command::new",
                b"std::process::command",
            ]
            .iter()
            .filter(|&&m| memmem::find(&rt_low, m).is_some())
            .map(|&m| std::str::from_utf8(m).unwrap_or(""))
            .collect();
            let rs_net: Vec<&str> = [
                b"ureq::".as_slice(),
                b"reqwest::",
                b"hyper::",
                b"tcpstream::connect",
            ]
            .iter()
            .filter(|&&m| memmem::find(&rt_low, m).is_some())
            .map(|&m| std::str::from_utf8(m).unwrap_or(""))
            .collect();
            if (!cred_hits.is_empty() || !imds_hits.is_empty())
                && ((!rs_exec.is_empty() && !rs_net.is_empty())
                    || (cred_hits.len() + imds_hits.len() >= 2
                        && (!rs_exec.is_empty() || !rs_net.is_empty())))
            {
                signals.push((
                    "elf.rust_implant_capabilities".to_string(),
                    7.5,
                    "T1059".to_string(),
                    format!(
                        "Rust binary combines exec={rs_exec:?}, net={rs_net:?}, creds={cred_hits:?}, imds={imds_hits:?}"
                    ),
                ));
            }
        }
        if is_nim_zig {
            let nz_exec: Vec<&str> = [
                b"execcmdex".as_slice(),
                b"startprocess",
                b"stdlib_osproc",
                b"std.os.linux.syscall",
                b"std.process.child",
            ]
            .iter()
            .filter(|&&m| memmem::find(&rt_low, m).is_some())
            .map(|&m| std::str::from_utf8(m).unwrap_or(""))
            .collect();
            let nz_net: Vec<&str> = [
                b"newhttpclient".as_slice(),
                b"postcontent",
                b"stdlib_httpclient",
                b"std.http.client",
                b"http://",
                b"https://",
            ]
            .iter()
            .filter(|&&m| memmem::find(&rt_low, m).is_some())
            .map(|&m| std::str::from_utf8(m).unwrap_or(""))
            .collect();
            if (!cred_hits.is_empty() || !imds_hits.is_empty())
                && ((!nz_exec.is_empty() && !nz_net.is_empty())
                    || (cred_hits.len() + imds_hits.len() >= 2
                        && (!nz_exec.is_empty() || !nz_net.is_empty())))
            {
                signals.push((
                    "elf.nim_zig_implant_capabilities".to_string(),
                    8.0,
                    "T1059".to_string(),
                    format!(
                        "Nim/Zig binary combines exec={nz_exec:?}, net={nz_net:?}, creds={cred_hits:?}, imds={imds_hits:?}"
                    ),
                ));
            }
        }
    }

    // 11. Calibrated In-Memory Execution & Linker Interposition Checks
    if syscalls.contains(&319)
        && syscalls.contains(&41)
        && syscalls.contains(&42)
        && !syscalls.contains(&322)
        && !has_symtab
        && !has_interp
        && !is_go
    {
        signals.push((
            "elf.raw_syscall_fileless_net".to_string(),
            8.5,
            "T1620".to_string(),
            "Stripped static ELF combines inline raw syscalls memfd_create + socket + connect".to_string(),
        ));
    }

    let has_build_id = sections.contains_key(".note.gnu.build-id");
    let has_dlsym = !dynstr_slice.is_empty()
        && (memmem::find(dynstr_slice, b"\0dlsym\0").is_some()
            || dynstr_slice.starts_with(b"dlsym\0"));
    if has_dlsym && (!is_legit_shared_lib || has_exec_stack || !has_relro) {
        let mut rodata_hook_hits: Vec<&str> = Vec::new();
        let hook_targets: &[(&[u8], &str)] = &[
            (b"getdents64\0", "getdents64"),
            (b"getdents\0", "getdents"),
            (b"readdir64\0", "readdir64"),
            (b"readdir\0", "readdir"),
            (b"openat64\0", "openat64"),
            (b"openat\0", "openat"),
            (b"pam_authenticate\0", "pam_authenticate"),
            (b"pam_sm_authenticate\0", "pam_sm_authenticate"),
        ];
        if let Some(&(_, _, ro_off, ro_sz)) = sections.get(".rodata") {
            if ro_off < data.len() && ro_sz > 0 {
                let end = ro_off.saturating_add(ro_sz.min(262144)).min(data.len());
                let ro_sl = data.get(ro_off..end).unwrap_or(&[]);
                for &(needle, label) in hook_targets {
                    if let Some(pos) = memmem::find(ro_sl, needle) {
                        if pos == 0 || ro_sl.get(pos - 1) == Some(&0) {
                            rodata_hook_hits.push(label);
                        }
                    }
                }
            }
        }
        let has_rtld_next_pattern = exec_chunks.iter().any(|c| {
            let cap = c.get(..c.len().min(65536)).unwrap_or(c);
            memmem::find(cap, b"\x48\xc7\xc7\xff\xff\xff\xff").is_some()
                || memmem::find(cap, b"\x48\x83\xcf\xff").is_some()
        }) || memmem::find(dynstr_slice, b"RTLD_NEXT").is_some();

        if rodata_hook_hits.len() >= 2
            && (has_rtld_next_pattern || has_exec_stack || !has_relro || !has_build_id)
        {
            signals.push((
                "elf.rtld_next_interposition".to_string(),
                8.5,
                "T1574.006".to_string(),
                format!(
                    "ELF shared object combines dlsym interposition with hooked targets {rodata_hook_hits:?} (rtld_next={has_rtld_next_pattern}, exec_stack={has_exec_stack}, relro={has_relro}, build_id={has_build_id})"
                ),
            ));
        }
    }

    if !is_legit_dynamic_runtime {
        let body = data.get(..data.len().min(512 * 1024)).unwrap_or(data);
        let body_low: Vec<u8> = body.iter().map(|b| b.to_ascii_lowercase()).collect();
        if memmem::find(&body_low, b"memfd_create").is_some()
            && (memmem::find(&body_low, b"execveat").is_some()
                || memmem::find(&body_low, b"fexecve").is_some()
                || memmem::find(&body_low, b"/proc/self/fd/").is_some())
        {
            signals.push((
                "elf.in_memory_exec_loader".to_string(),
                8.0,
                "T1620".to_string(),
                "Non-standard/starved ELF contains memfd_create + execveat/fexecve//proc/self/fd/ indicators"
                    .to_string(),
            ));
        }
    }

    let mut sc_vec: Vec<u32> = syscalls.into_iter().collect();
    sc_vec.sort_unstable();

    Stage3Result {
        format: "elf".to_string(),
        signals,
        recovered_views,
        syscalls: sc_vec,
        coverage_gaps,
    }
}

fn find_b64_payload_in_section(sec: &[u8]) -> Option<Vec<u8>> {
    let mut i = 0usize;
    let n = sec.len();
    let is_b64 = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=');
    while i < n {
        if at(sec, i).is_some_and(is_b64) {
            let start = i;
            while i < n && at(sec, i).is_some_and(is_b64) && (i - start) < 131072 {
                i += 1;
            }
            let cand = sec.get(start..i).unwrap_or(&[]);
            if cand.len() >= 32 && cand.len() % 4 != 1 {
                if let Some(dec) = decode_b64_strict(cand) {
                    if dec.len() >= 16 {
                        let ok = dec
                            .iter()
                            .filter(|&&b| matches!(b, 9 | 10 | 13) || (32..=126).contains(&b))
                            .count();
                        if (ok as f64 / dec.len() as f64) >= 0.85 {
                            return Some(dec);
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

fn decode_b64_strict(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf = [0u8; 4];
    let mut idx = 0usize;
    let mut pad = 0usize;
    for &b in input {
        if b == b'=' {
            pad += 1;
            if let Some(slot) = buf.get_mut(idx) {
                *slot = 0;
            }
            idx += 1;
        } else {
            if pad > 0 {
                return None;
            }
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            if let Some(slot) = buf.get_mut(idx) {
                *slot = v;
            }
            idx += 1;
        }
        if idx == 4 {
            out.push((buf[0] << 2) | (buf[1] >> 4));
            if pad < 2 {
                out.push((buf[1] << 4) | (buf[2] >> 2));
            }
            if pad < 1 {
                out.push((buf[2] << 6) | buf[3]);
            }
            idx = 0;
            pad = 0;
        }
    }
    if idx >= 2 {
        out.push((buf[0] << 2) | (buf[1] >> 4));
        if idx >= 3 {
            out.push((buf[1] << 4) | (buf[2] >> 2));
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Safe Zero-Execution Bytecode Analyzers (.pyc, .wasm, .class, .luac)
// ---------------------------------------------------------------------------
struct PycWalker<'a> {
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

fn analyze_pyc(data: &[u8]) -> Stage3Result {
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
        for r in extract_unique_ascii_runs(scan.get(fallback_start..).unwrap_or(&[]), 4, 1024) {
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
            7.5,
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
fn read_uleb128(data: &[u8], mut pos: usize) -> (Option<usize>, usize) {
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

fn analyze_wasm(data: &[u8]) -> Stage3Result {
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

fn analyze_jvm_class(data: &[u8]) -> Stage3Result {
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

fn analyze_lua_bc(data: &[u8]) -> Stage3Result {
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
