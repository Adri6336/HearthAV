//! Stage 0: Multi-Offset Magic Carving, Polyglot Detection & Safe Container Unpacker.
//!
//! Zero unsafe code, zero disk writes, zero panics on malformed inputs.
//! Enforces strict anti-DoS budgets: 8 max depth, 4 MiB global extracted cap,
//! 512 KiB per member, 100:1 compression ratio abort, 512 CD entries scanned,
//! 128 members decompressed, and 4 failed carved-GZIP probes per root.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use flate2::bufread::GzDecoder;
use flate2::read::{DeflateDecoder, ZlibDecoder};
use memchr::memmem;

use crate::codecs::{
    decode_bz2_bounded, decode_xz_bounded, decode_zip_method14_lzma, decode_zstd_bounded,
};
use crate::types::Stage0Result;

struct CarveFinders {
    ac: AhoCorasick,
}

fn finders() -> &'static CarveFinders {
    static CELL: OnceLock<CarveFinders> = OnceLock::new();
    CELL.get_or_init(|| {
        let pats: &[&[u8]] = &[
            b"\x7fELF",                 // 0: ELF
            b"\x00asm\x01\x00\x00\x00", // 1: WASM
            b"\xca\xfe\xba\xbe",        // 2: JVM .class
            b"\x1bLua",                 // 3: Lua bytecode
            b"\x1f\x8b\x08",            // 4: GZIP
            b"\xfd7zXZ\x00",            // 5: XZ
            b"!<arch>\n",               // 6: ar / .deb
            b"070701",                  // 7: cpio newc
            b"070702",                  // 8: cpio crc
            b"ustar\x00",               // 9: POSIX ustar TAR
            b"ustar ",                  // 10: GNU TAR
            b"\x28\xb5\x2f\xfd",        // 11: Zstandard frame
        ];
        let ac = AhoCorasickBuilder::new()
            .kind(Some(aho_corasick::AhoCorasickKind::DFA))
            .match_kind(MatchKind::LeftmostFirst)
            .build(pats)
            .unwrap_or_else(|_| unreachable!());
        CarveFinders { ac }
    })
}

pub fn warmup() {
    let _ = finders();
}

// ---------------------------------------------------------------------------
// Hard Anti-DoS Resource Bounds (Per Root Scan)
// ---------------------------------------------------------------------------
pub const MAX_RECURSION_DEPTH: usize = 8;
pub const MAX_TOTAL_EXTRACTED: usize = 4 * 1024 * 1024;
pub const MAX_MEMBER_BYTES: usize = 512 * 1024;
pub const MAX_COMPRESSION_RATIO: f64 = 100.0;
pub const RATIO_MIN_OUTPUT_BYTES: usize = 64 * 1024;
pub const MAX_MEMBERS_INSPECTED: usize = 512;
pub const MAX_CD_ENTRIES_SCANNED: usize = 4096;
pub const MAX_CARVED_OBJECTS: usize = 24;
pub const MAX_CARVE_SCAN_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_FAILED_GZIP_PROBES: usize = 4;
const STREAM_OUT_CHUNK: usize = 16384;

const DOC_IMAGE_EXTS: &[&str] = &[
    ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".txt", ".docx", ".xlsx", ".pptx",
    ".svg", ".rtf", ".odt", ".csv",
];

const ZIP_PREFIX_BENIGN_EXTS: &[&str] = &[".pyz", ".whl", ".egg"];

const HIGH_PRIORITY_EXTS: &[&str] = &[
    ".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".rb", ".php", ".pl", ".ps1",
    ".lua", ".awk", ".tcl", ".nix", ".class", ".jar", ".pyc", ".wasm", ".luac", ".elf", ".so",
    ".o", ".c", ".rs", ".go", ".zip", ".pyz", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".json",
    ".yaml", ".yml", ".desktop", ".service", ".md",
];

const MAKESELF_MARKERS: &[&[u8]] = &[
    b"tail",
    b"dd ",
    b"/tmp",
    b"/dev/shm",
    b"chmod",
    b"mktemp",
    b"skip=",
    b"archive",
    b"exec ",
    b"eval ",
];

struct ScanState {
    signals: Vec<(String, f64, String)>,
    extracted_views: Vec<(String, Vec<u8>)>,
    limits: Vec<String>,
    total_extracted: usize,
    members_inspected: usize,
    carved_objects: usize,
    failed_gzip_probes: usize,
    suppress_limits: bool,
    seen_signals: HashSet<(String, String)>,
    seen_limits: HashSet<String>,
    // Retained view index and shallowest depth used for nested inspection.
    seen_hashes: HashMap<u64, (usize, usize)>,
}

impl ScanState {
    fn new() -> Self {
        Self {
            signals: Vec::new(),
            extracted_views: Vec::new(),
            limits: Vec::new(),
            total_extracted: 0,
            members_inspected: 0,
            carved_objects: 0,
            failed_gzip_probes: 0,
            suppress_limits: false,
            seen_signals: HashSet::new(),
            seen_limits: HashSet::new(),
            seen_hashes: HashMap::new(),
        }
    }

    fn remaining_bytes(&self) -> usize {
        MAX_TOTAL_EXTRACTED.saturating_sub(self.total_extracted)
    }

    fn add_signal(&mut self, code: &str, severity: f64, detail: String) {
        let key = (code.to_string(), detail.clone());
        if self.seen_signals.insert(key) {
            self.signals.push((code.to_string(), severity, detail));
        }
    }

    fn add_limit(&mut self, limit: String) {
        // Speculative non-zero-offset carving must not pollute real coverage
        // gaps on coincidental magic bytes; still retain genuine ratio bombs.
        if self.suppress_limits && !limit.starts_with("archive:ratio_exceeded:") {
            return;
        }
        if self.seen_limits.insert(limit.clone()) {
            self.limits.push(limit);
        }
    }

    fn add_view(&mut self, virtual_name: String, content: &[u8]) -> bool {
        self.record_view(virtual_name, content, usize::MAX)
    }

    fn add_member(&mut self, name: String, content: &[u8], hint: &str, depth: usize) {
        if !looks_like_container(content, hint) {
            self.add_view(name, content);
            return;
        }
        let take = content.len().min(MAX_MEMBER_BYTES).min(self.remaining_bytes());
        if self.record_view(name.clone(), content, depth) {
            if let Some(bytes) = content.get(..take) {
                inspect_recursive(bytes, &name, depth, self);
            }
        }
    }

    fn record_view(&mut self, virtual_name: String, content: &[u8], depth: usize) -> bool {
        if content.is_empty() {
            return false;
        }
        let rem = self.remaining_bytes();
        if rem == 0 {
            self.add_limit(format!("budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}"));
            return false;
        }
        let take = content.len().min(MAX_MEMBER_BYTES).min(rem);
        if take < content.len() {
            self.add_limit(format!("archive:member_size_capped:{take}"));
        }
        let Some(clipped) = content.get(..take) else {
            return false;
        };
        // Even discarded duplicates have already consumed extraction work.
        self.total_extracted += clipped.len();
        let digest = fnv1a_64(clipped) ^ ((clipped.len() as u64).rotate_left(17));
        if let Some((index, best)) = self.seen_hashes.get_mut(&digest) {
            if self.extracted_views.get(*index).is_some_and(|(_, prior)| prior == clipped) {
                if depth < *best {
                    *best = depth;
                    return true;
                }
                return false;
            }
        }
        self.seen_hashes.insert(digest, (self.extracted_views.len(), depth));
        self.extracted_views.push((virtual_name, clipped.to_vec()));
        true
    }
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

// ---------------------------------------------------------------------------
// Safe Little/Big-Endian Slice Readers
// ---------------------------------------------------------------------------
#[inline]
fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[inline]
fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[inline]
fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

#[inline]
fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

// ---------------------------------------------------------------------------
// High-Precision Magic Validators
// ---------------------------------------------------------------------------
pub fn is_valid_elf_at(data: &[u8], pos: usize) -> bool {
    let Some(hdr) = data.get(pos..pos.saturating_add(52)) else {
        return false;
    };
    let [0x7f, b'E', b'L', b'F', ei_class, ei_data, ei_version, _, _, p0, p1, p2, p3, p4, p5, p6, t0, t1, ..] =
        *hdr
    else {
        return false;
    };
    if (ei_class != 1 && ei_class != 2) || (ei_data != 1 && ei_data != 2) || ei_version != 1 {
        return false;
    }
    let e_type = if ei_data == 1 {
        u16::from_le_bytes([t0, t1])
    } else {
        u16::from_be_bytes([t0, t1])
    };
    if e_type > 4 {
        return false;
    }
    // Standard and synthetic stub ELFs have zeroed EI_PAD bytes [9..16].
    if [p0, p1, p2, p3, p4, p5, p6] == [0; 7] {
        return true;
    }
    // Linux fs/binfmt_elf.c ignores e_ident[EI_PAD]. Accept non-zero EI_PAD when
    // the remaining ELF header fields satisfy kernel-loadable structural invariants.
    let hdr_size: usize = if ei_class == 1 { 52 } else { 64 };
    if !(1..=3).contains(&e_type) || data.len().saturating_sub(pos) < hdr_size {
        return false;
    }
    let read_u16 = |off: usize| -> Option<u16> {
        let b: [u8; 2] = data.get(pos.checked_add(off)?..pos.checked_add(off + 2)?)?.try_into().ok()?;
        Some(if ei_data == 1 { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) })
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let b: [u8; 4] = data.get(pos.checked_add(off)?..pos.checked_add(off + 4)?)?.try_into().ok()?;
        Some(if ei_data == 1 { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) })
    };
    let ehsize_off = if ei_class == 1 { 40 } else { 52 };
    let expected_phent: u16 = if ei_class == 1 { 32 } else { 56 };
    let Some(e_machine) = read_u16(18) else { return false };
    let Some(e_version) = read_u32(20) else { return false };
    let Some(e_ehsize) = read_u16(ehsize_off) else { return false };
    let Some(e_phentsize) = read_u16(ehsize_off + 2) else { return false };
    e_machine != 0
        && e_version == 1
        && usize::from(e_ehsize) == hdr_size
        && (e_phentsize == 0 || e_phentsize == expected_phent)
}

/// Validate a 2-byte SquashFS 4.0 metadata block header at `off` within `[off, limit)`.
/// Requires `(hdr & 0x7FFF)` in `1..=8192`, strictly in-bounds of `limit`, and a valid
/// RFC 1950 zlib header whenever `comp_id == 1` (gzip/zlib) and the block is compressed.
fn valid_squashfs_meta_block(
    buf: &[u8],
    off: u64,
    limit: u64,
    comp_id: u16,
    le: bool,
) -> Option<u64> {
    let pos = usize::try_from(off).ok()?;
    let lim = usize::try_from(limit).ok()?.min(buf.len());
    let hdr_b: [u8; 2] = buf.get(pos..pos.checked_add(2)?)?.try_into().ok()?;
    let hdr = if le {
        u16::from_le_bytes(hdr_b)
    } else {
        u16::from_be_bytes(hdr_b)
    };
    let uncompressed = (hdr & 0x8000) != 0;
    let block_len = usize::from(hdr & 0x7FFF);
    if !(1..=8192).contains(&block_len) {
        return None;
    }
    let end = pos.checked_add(2)?.checked_add(block_len)?;
    if end > lim {
        return None;
    }
    if comp_id == 1 && !uncompressed {
        if block_len < 6 {
            return None;
        }
        let cmf = *buf.get(pos + 2)?;
        let flg = *buf.get(pos + 3)?;
        let cm = cmf & 0x0F;
        let cinfo = cmf >> 4;
        let fdict = (flg & 0x20) != 0;
        let check = (u16::from(cmf) << 8) | u16::from(flg);
        if cm != 8 || cinfo > 7 || fdict || check % 31 != 0 {
            return None;
        }
    }
    Some(end as u64)
}

/// Validate a SquashFS 4.0 superblock at offset 0 of `buf` and return its declared
/// `bytes_used` when every structural invariant holds (`inodes > 0`, `bytes_used >= 4096`,
/// `bytes_used <= buf.len()`, valid compression/block_log, strict table ordering
/// `96 <= inode_tbl < dir_tbl <= id_tbl < bytes_used`, valid 2-byte metadata block
/// headers, and a valid `id_tbl` indirect pointer in `[96, id_tbl)`).
pub(crate) fn validate_squashfs_superblock(buf: &[u8]) -> Option<u64> {
    if buf.len() < 96 || (!buf.starts_with(b"hsqs") && !buf.starts_with(b"sqsh")) {
        return None;
    }
    let le = buf.starts_with(b"hsqs");
    let u16_at = |off: usize| -> Option<u16> {
        let b: [u8; 2] = buf.get(off..off.checked_add(2)?)?.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    };
    let u32_at = |off: usize| -> Option<u32> {
        let b: [u8; 4] = buf.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    let u64_at = |off: usize| -> Option<u64> {
        let b: [u8; 8] = buf.get(off..off.checked_add(8)?)?.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    };
    let inodes = u32_at(4)?;
    let block_size = u32_at(12)?;
    let comp_id = u16_at(20)?;
    let block_log = u16_at(22)?;
    let s_major = u16_at(28)?;
    let s_minor = u16_at(30)?;
    let bytes_used = u64_at(40)?;
    let id_table_start = u64_at(48)?;
    let xattr_id_table_start = u64_at(56)?;
    let inode_table_start = u64_at(64)?;
    let directory_table_start = u64_at(72)?;
    let fragment_table_start = u64_at(80)?;
    let export_table_start = u64_at(88)?;

    if inodes == 0
        || s_major != 4
        || s_minor != 0
        || !(1..=6).contains(&comp_id)
        || !(12..=20).contains(&block_log)
        || block_size != (1u32 << block_log)
        || bytes_used < 4096
        || bytes_used > buf.len() as u64
    {
        return None;
    }

    // Strict SquashFS 4.0 table ordering: 96 <= inode_tbl < dir_tbl <= id_tbl < bytes_used,
    // with room for at least one 8-byte indirect pointer at id_table_start.
    let mandatory_ok = inode_table_start >= 96
        && inode_table_start < directory_table_start
        && directory_table_start <= id_table_start
        && id_table_start.checked_add(8).is_some_and(|e| e <= bytes_used);
    // Optional tables must either be sentinel u64::MAX (absent) or strictly within [96, bytes_used).
    let opt_ok = |ptr: u64| ptr == u64::MAX || (96..bytes_used).contains(&ptr);
    if !mandatory_ok
        || !opt_ok(xattr_id_table_start)
        || !opt_ok(fragment_table_start)
        || !opt_ok(export_table_start)
    {
        return None;
    }

    // Verify 2-byte metadata block headers at inode_table_start and directory_table_start.
    valid_squashfs_meta_block(buf, inode_table_start, directory_table_start, comp_id, le)?;
    valid_squashfs_meta_block(buf, directory_table_start, bytes_used, comp_id, le)?;

    // Verify id_table_start indirect pointer lies in [96, id_table_start) and points
    // to a valid metadata block before id_table_start (RV-B-10).
    let id_off = usize::try_from(id_table_start).ok()?;
    let id_meta_ptr = u64_at(id_off)?;
    if !(96..id_table_start).contains(&id_meta_ptr) {
        return None;
    }
    valid_squashfs_meta_block(buf, id_meta_ptr, id_table_start, comp_id, le)?;

    Some(bytes_used)
}

/// Structurally verify legitimate ELF trailers (SquashFS 4.0, ET_REL module signature, PyInstaller MEI).
pub(crate) fn is_verified_elf_trailer(data: &[u8], elf_end: usize) -> bool {
    let n = data.len();
    if elf_end == 0 || elf_end >= n {
        return false;
    }
    let overlay_len = n - elf_end;
    let Some(overlay) = data.get(elf_end..) else {
        return false;
    };

    // 1. AppImage SquashFS 4.0 superblock (96 bytes at elf_end):
    // require full structural superblock + metadata validation AND <= 4096 B all-zero
    // alignment slack past bytes_used (RV-B-10).
    if let Some(bytes_used) = validate_squashfs_superblock(overlay) {
        if let Ok(used) = usize::try_from(bytes_used) {
            if (overlay_len as u64).saturating_sub(bytes_used) <= 4096
                && overlay
                    .get(used..)
                    .is_some_and(|slack| slack.iter().all(|&b| b == 0))
            {
                return true;
            }
        }
    }

    // 2. Linux kernel module signature (ET_REL only, exact EOF magic + struct module_signature + DER)
    let mod_magic = b"~Module signature appended~\n";
    if overlay_len >= 72 && data.ends_with(mod_magic) {
        if let (Some(&ei_data), Some(et_bytes)) = (data.get(5), data.get(16..18)) {
            if let Ok(et_arr) = <[u8; 2]>::try_from(et_bytes) {
                let e_type = if ei_data == 1 {
                    u16::from_le_bytes(et_arr)
                } else if ei_data == 2 {
                    u16::from_be_bytes(et_arr)
                } else {
                    0
                };
                if e_type == 1 {
                    let hdr_off = n.saturating_sub(mod_magic.len() + 12);
                    if hdr_off > elf_end {
                        if let (Some(&id_type), Some(&signer_len), Some(&key_id_len), Some(sl_bytes)) = (
                            data.get(hdr_off + 2),
                            data.get(hdr_off + 3),
                            data.get(hdr_off + 4),
                            data.get(hdr_off + 8..hdr_off + 12),
                        ) {
                            if let Ok(sl_arr) = <[u8; 4]>::try_from(sl_bytes) {
                                let sig_len = u32::from_be_bytes(sl_arr) as usize;
                                let der_ok = id_type != 2
                                    || (signer_len == 0
                                        && key_id_len == 0
                                        && data.get(elf_end) == Some(&0x30));
                                if id_type <= 2
                                    && sig_len >= 32
                                    && elf_end.saturating_add(sig_len).saturating_add(12 + mod_magic.len()) == n
                                    && der_ok
                                {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. PyInstaller CArchive MEI cookie (24 B or 88 B ending at EOF with valid TOC/pkg_len)
    is_verified_pyinstaller_mei(data, elf_end)
}

/// Structurally verify a PyInstaller CArchive MEI cookie at EOF.
pub(crate) fn is_verified_pyinstaller_mei(data: &[u8], elf_end: usize) -> bool {
    let n = data.len();
    if elf_end == 0 || elf_end >= n {
        return false;
    }
    let overlay_len = n - elf_end;
    let mei_magic = b"MEI\x0c\x0b\x0a\x0b\x0e";
    for cookie_len in [88usize, 24usize] {
        if overlay_len >= cookie_len && n >= cookie_len {
            let cookie_pos = n - cookie_len;
            if cookie_pos >= elf_end && data.get(cookie_pos..cookie_pos + 8) == Some(mei_magic.as_slice()) {
                let be32 = |off: usize| -> Option<usize> {
                    let b: [u8; 4] = data.get(cookie_pos + off..cookie_pos + off + 4)?.try_into().ok()?;
                    Some(u32::from_be_bytes(b) as usize)
                };
                if let (Some(pkg_len), Some(toc_pos), Some(toc_len), Some(pyvers)) =
                    (be32(8), be32(12), be32(16), be32(20))
                {
                    if pkg_len >= cookie_len
                        && pkg_len <= overlay_len
                        && overlay_len.saturating_sub(pkg_len) <= 4096
                        && toc_len >= 18
                        && toc_pos.saturating_add(toc_len) <= pkg_len
                        && (20..=400).contains(&pyvers)
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub fn is_valid_gzip_at(data: &[u8], pos: usize) -> bool {
    let Some(hdr) = data.get(pos..pos.saturating_add(18)) else {
        return false;
    };
    let [0x1f, 0x8b, 0x08, flg, ..] = *hdr else {
        return false;
    };
    (flg & 0xE0) == 0
}

pub fn is_valid_bz2_at(data: &[u8], pos: usize) -> bool {
    let Some(hdr) = data.get(pos..pos.saturating_add(14)) else {
        return false;
    };
    let [b'B', b'Z', b'h', lvl, h0, h1, h2, h3, h4, h5, ..] = *hdr else {
        return false;
    };
    if !(b'1'..=b'9').contains(&lvl) {
        return false;
    }
    let h6 = [h0, h1, h2, h3, h4, h5];
    &h6 == b"\x31\x41\x59\x26\x53\x59" || &h6 == b"\x17\x72\x45\x38\x50\x90"
}

pub fn is_valid_xz_at(data: &[u8], pos: usize) -> bool {
    let Some(hdr) = data.get(pos..pos.saturating_add(12)) else {
        return false;
    };
    let [0xfd, b'7', b'z', b'X', b'Z', 0x00, f0, f1, c0, c1, c2, c3] = *hdr else {
        return false;
    };
    if f0 != 0 || (f1 & 0xF0) != 0 {
        return false;
    }
    let expected = u32::from_le_bytes([c0, c1, c2, c3]);
    crc32_ieee(&[f0, f1]) == expected
}

pub fn is_valid_zstd_at(data: &[u8], pos: usize) -> bool {
    let Some(hdr) = data.get(pos..pos.saturating_add(9)) else {
        return false;
    };
    let [0x28, 0xb5, 0x2f, 0xfd, fhd, ..] = *hdr else {
        return false;
    };
    // Reserved bit (bit 3) must be 0 per RFC 8878 §3.1.1.1.1
    (fhd & 0x08) == 0
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

pub fn is_valid_wasm_at(data: &[u8], pos: usize) -> bool {
    data.get(pos..pos.saturating_add(8)) == Some(b"\x00asm\x01\x00\x00\x00".as_slice())
}

pub fn is_valid_jvm_class_at(data: &[u8], pos: usize) -> bool {
    let Some(hdr) = data.get(pos..pos.saturating_add(10)) else {
        return false;
    };
    let [0xca, 0xfe, 0xba, 0xbe, _, _, m0, m1, cp0, cp1] = *hdr else {
        return false;
    };
    let major = u16::from_be_bytes([m0, m1]);
    let cp_count = u16::from_be_bytes([cp0, cp1]);
    (45..=85).contains(&major) && cp_count >= 2
}

pub fn is_valid_lua_bytecode_at(data: &[u8], pos: usize) -> bool {
    let Some(hdr) = data.get(pos..pos.saturating_add(12)) else {
        return false;
    };
    let [0x1b, b'L', b'u', b'a', ver, fmt, ..] = *hdr else {
        return false;
    };
    (0x51..=0x54).contains(&ver) && fmt == 0
}

pub fn is_valid_tar_header(buf: &[u8]) -> bool {
    let Some(hdr) = buf.get(0..512) else {
        return false;
    };
    if hdr.iter().all(|&b| b == 0) {
        return false;
    }
    // Always verify the TAR header checksum even when offset 257 contains `ustar`
    // so text scripts embedding `ustar` at offset 257 cannot spoof a TAR header (RV-B-10).
    tar_checksum_valid(hdr)
}

fn tar_checksum_valid(header: &[u8]) -> bool {
    let (Some(start), Some(field), Some(end)) = (
        header.get(..148),
        header.get(148..156),
        header.get(156..512),
    ) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(field) else {
        return false;
    };
    let Ok(expected) = u32::from_str_radix(text.trim_matches(['\0', ' ']), 8) else {
        return false;
    };
    let sum = 8 * 32 + start.iter().chain(end).map(|&byte| u32::from(byte)).sum::<u32>();
    if sum == expected {
        return true;
    }
    // Historical TAR writers sometimes treated name bytes as signed.
    !header.is_ascii() && expected != 0 && 8 * 32
        + start.iter().chain(end).map(|&byte| i32::from(byte as i8)).sum::<i32>()
        == expected as i32
}

// ---------------------------------------------------------------------------
// Path Sanitization & 3-Family Credential Store Classifier
// ---------------------------------------------------------------------------
fn check_and_sanitize_member_name(raw_name: &str) -> (String, bool) {
    let norm = raw_name.replace('\\', "/");
    let mut is_traversal = false;
    let bytes = norm.as_bytes();
    let has_drive_prefix = matches!(bytes, [first, b':', ..] if first.is_ascii_alphabetic());
    if norm.starts_with('/') || has_drive_prefix {
        is_traversal = true;
    }
    let mut safe_parts = Vec::new();
    for p in norm.split('/') {
        if p == ".." {
            is_traversal = true;
            safe_parts.push("_dotdot_");
        } else if p.is_empty() || p == "." {
            continue;
        } else {
            safe_parts.push(p);
        }
    }
    let safe_name = if safe_parts.is_empty() {
        "unnamed".to_string()
    } else {
        safe_parts.join("/")
    };
    (safe_name, is_traversal)
}

fn classify_cred_family(raw: &str) -> Option<&'static str> {
    let norm = raw
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_ascii_lowercase();
    if norm.is_empty() || norm.ends_with('/') || norm.ends_with(".pub") {
        return None;
    }
    let parts: Vec<&str> = norm.split('/').collect();
    let last = *parts.last()?;
    let prev = parts.len().checked_sub(2).and_then(|i| parts.get(i).copied());

    if matches!(prev, Some(".ssh") | Some("ssh"))
        && matches!(
            last,
            "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | "authorized_keys" | "identity"
        )
    {
        return Some("ssh_key");
    }
    if matches!(prev, Some(".aws") | Some("aws")) && matches!(last, "credentials" | "config") {
        return Some("aws_creds");
    }
    if matches!(last, ".git-credentials" | "git-credentials") {
        return Some("git_creds");
    }
    if matches!(prev, Some(".kube") | Some("kube")) && last == "config" {
        return Some("kube_config");
    }
    if matches!(last, ".pypirc" | "pypirc") {
        return Some("pypi_rc");
    }
    if matches!(last, ".npmrc" | "npmrc") {
        return Some("npm_rc");
    }
    if matches!(prev, Some(".docker") | Some("docker")) && last == "config.json" {
        return Some("docker_cfg");
    }
    if norm.contains(".gnupg/private-keys")
        || norm.contains("gnupg/private-keys")
        || norm.ends_with(".gnupg/secring.gpg")
        || norm.ends_with("gnupg/secring.gpg")
        || norm.ends_with(".gnupg/trustdb.gpg")
    {
        return Some("gnupg_priv");
    }
    if matches!(last, "key4.db" | "logins.json") {
        return Some("firefox_creds");
    }
    if matches!(last, "login data" | "local state") {
        return Some("chromium_creds");
    }
    if last == "wallet.dat" || (prev == Some("keystore") && last.ends_with(".json")) {
        return Some("crypto_wallet");
    }
    if last == ".netrc" {
        return Some("netrc");
    }
    None
}

fn classify_cred_families<'a>(names: impl Iterator<Item = &'a str>) -> HashSet<&'static str> {
    let mut fams = HashSet::new();
    for n in names {
        if let Some(f) = classify_cred_family(n) {
            fams.insert(f);
        }
    }
    fams
}

fn member_priority(name: &str) -> u8 {
    let low = name.to_ascii_lowercase();
    let base = low.rsplit('/').next().unwrap_or(&low);
    if matches!(
        base,
        "__main__.py"
            | "makefile"
            | "setup.py"
            | "pyproject.toml"
            | "build.rs"
            | "manifest.mf"
            | "skill.md"
            | ".cursorrules"
    ) {
        return 0;
    }
    let Some(dot) = base.rfind('.') else {
        return 1;
    };
    let ext = &base[dot..];
    if matches!(
        ext,
        ".py" | ".sh" | ".class" | ".jar" | ".elf" | ".wasm" | ".pyc" | ".luac" | ".gz" | ".tar"
    ) {
        return 0;
    }
    if HIGH_PRIORITY_EXTS.contains(&ext) {
        return 1;
    }
    2
}

// ---------------------------------------------------------------------------
// Safe Bounded Streaming Decompression (100:1 Ratio Guard + Size Caps)
// ---------------------------------------------------------------------------
#[derive(Copy, Clone, Debug)]
pub enum Codec {
    Gzip,
    Zlib,
    RawDeflate,
}

pub fn safe_decompress_stream_bounded(
    comp_data: &[u8],
    codec: Codec,
    max_output: usize,
) -> (Option<Vec<u8>>, Option<String>) {
    if comp_data.is_empty() || max_output == 0 {
        return (None, None);
    }
    match codec {
        Codec::Gzip => decode_gzip_members(comp_data, max_output),
        Codec::Zlib => read_with_ratio_guard(ZlibDecoder::new(comp_data), comp_data.len(), max_output, "zlib"),
        Codec::RawDeflate => read_with_ratio_guard(
            DeflateDecoder::new(comp_data),
            comp_data.len(),
            max_output,
            "raw_deflate",
        ),
    }
}

// A gzip file can concatenate streams. Bound their count independently of
// the output cap, since a valid member can also have zero-length output.
fn decode_gzip_members(mut input: &[u8], cap: usize) -> (Option<Vec<u8>>, Option<String>) {
    let mut output = Vec::new();
    let mut limit = None;
    for index in 0..MAX_MEMBERS_INSPECTED {
        // The buffered decoder leaves the first byte of any next member
        // available for exact accounting, including embedded gzip data.
        let mut decoder = GzDecoder::new(input);
        let (part, gap) =
            read_with_ratio_guard(&mut decoder, input.len(), cap - output.len(), "gzip");
        let rest = decoder.into_inner();
        let consumed = input.len().saturating_sub(rest.len());
        if let Some(bytes) = part {
            if bytes.len() >= RATIO_MIN_OUTPUT_BYTES
                && bytes.len() as f64 / consumed.max(1) as f64 > MAX_COMPRESSION_RATIO
            {
                limit = Some("archive:ratio_exceeded:gzip".to_string());
                break;
            }
            output.extend_from_slice(&bytes);
        }
        if gap.is_some() || !rest.starts_with(b"\x1f\x8b") {
            limit = gap;
            break;
        }
        if consumed == 0 || index + 1 == MAX_MEMBERS_INSPECTED {
            limit = Some(format!("archive:max_members_inspected:{MAX_MEMBERS_INSPECTED}"));
            break;
        }
        input = rest;
    }
    ((!output.is_empty()).then_some(output), limit)
}

fn read_with_ratio_guard<R: Read>(
    mut reader: R,
    comp_len: usize,
    max_output: usize,
    codec_name: &str,
) -> (Option<Vec<u8>>, Option<String>) {
    let mut out = Vec::new();
    let mut chunk = [0u8; STREAM_OUT_CHUNK];
    let denom = comp_len.max(1) as f64;
    loop {
        let remaining = max_output.saturating_sub(out.len());
        let to_read = remaining.clamp(1, STREAM_OUT_CHUNK);
        let Some(read_buf) = chunk.get_mut(..to_read) else {
            break;
        };
        match reader.read(read_buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > max_output {
                    let keep = max_output.saturating_sub(out.len());
                    if let Some(slice) = chunk.get(..keep) {
                        out.extend_from_slice(slice);
                    }
                    if out.len() >= RATIO_MIN_OUTPUT_BYTES && (out.len() as f64 / denom) > MAX_COMPRESSION_RATIO {
                        return (None, Some(format!("archive:ratio_exceeded:{codec_name}")));
                    }
                    return (
                        Some(out),
                        Some(format!("archive:member_size_capped:{max_output}")),
                    );
                }
                if let Some(slice) = chunk.get(..n) {
                    out.extend_from_slice(slice);
                }
                if out.len() >= RATIO_MIN_OUTPUT_BYTES
                    && (out.len() as f64 / denom) > MAX_COMPRESSION_RATIO
                {
                    return (None, Some(format!("archive:ratio_exceeded:{codec_name}")));
                }
                // At the exact limit, the next iteration requests one byte.
                // This distinguishes EOF, oversized output and trailer errors.
            }
            Err(_) if codec_name == "gzip" => {
                return (
                    (!out.is_empty()).then_some(out),
                    Some("archive:decode_failed:gzip".to_string()),
                );
            }
            // Other codecs also run on speculative probes of untyped data.
            Err(_) => return (None, None),
        }
    }
    if out.is_empty() {
        (None, None)
    } else {
        (Some(out), None)
    }
}

// ---------------------------------------------------------------------------
// Tolerant ZIP & ZIP64 Parser (Central Directory + Local Header Fallback)
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
struct ZipEntry {
    name: String,
    flags: u16,
    method: u16,
    comp_size: u64,
    uncomp_size: u64,
    lfh_offset: u64,
    central_pos: Option<usize>,
    data_offset: Option<usize>,
}

/// Parse ZIP64 Extended Information Extra Field (header ID 0x0001).
fn parse_zip64_extra(
    extra: &[u8],
    uncomp: &mut u64,
    comp: &mut u64,
    lfh_off: Option<&mut u64>,
) {
    let mut pos = 0usize;
    let mut steps = 0usize;
    while pos + 4 <= extra.len() && steps < 64 {
        steps += 1;
        let hid = read_u16_le(extra, pos).unwrap_or(0);
        let hlen = read_u16_le(extra, pos + 2).unwrap_or(0) as usize;
        pos += 4;
        let Some(field) = extra.get(pos..pos.saturating_add(hlen)) else {
            break;
        };
        if hid == 0x0001 {
            let mut fpos = 0usize;
            if *uncomp == 0xFFFF_FFFF {
                if let Some(v) = read_u64_le(field, fpos) {
                    *uncomp = v;
                    fpos += 8;
                }
            }
            if *comp == 0xFFFF_FFFF {
                if let Some(v) = read_u64_le(field, fpos) {
                    *comp = v;
                    fpos += 8;
                }
            }
            if let Some(off_ref) = lfh_off {
                if *off_ref == 0xFFFF_FFFF {
                    if let Some(v) = read_u64_le(field, fpos) {
                        *off_ref = v;
                    }
                }
            }
            return;
        }
        pos += hlen;
    }
}

/// Find valid ZIP End-of-Central-Directory (`PK\x05\x06`) anywhere in the buffer
/// (fast tail search first, then arbitrary-trailer backward search up to 8 MiB!).
fn find_zip_eocd(data: &[u8]) -> Option<(usize, usize, u64, u64)> {
    let n = data.len();
    if n < 22 {
        return None;
    }
    // 1. Fast path: standard tail 66 KiB window
    let tail_start = n.saturating_sub(65557 + 1024);
    if let Some(tail) = data.get(tail_start..) {
        for rel in memmem::rfind_iter(tail, b"PK\x05\x06") {
            let pos = tail_start + rel;
            if let Some(res) = validate_eocd(data, pos) {
                return Some(res);
            }
        }
    }
    // 2. Extended polyglot path: search backward across up to 8 MiB (closes >66 KiB PDF tailpad!)
    let scan_end = n.min(MAX_CARVE_SCAN_BYTES);
    if scan_end > tail_start {
        if let Some(head) = data.get(..tail_start.min(scan_end)) {
            for rel in memmem::rfind_iter(head, b"PK\x05\x06") {
                if let Some(res) = validate_eocd(data, rel) {
                    return Some(res);
                }
            }
        }
    }
    None
}

fn validate_eocd(data: &[u8], pos: usize) -> Option<(usize, usize, u64, u64)> {
    if pos + 22 > data.len() {
        return None;
    }
    let total_entries = read_u16_le(data, pos + 10)? as usize;
    let cd_size = read_u32_le(data, pos + 12)? as u64;
    let cd_offset = read_u32_le(data, pos + 16)? as u64;
    // Check if ZIP64 EOCD locator (`PK\x06\x07`) sits 20 bytes before EOCD
    let mut final_entries = total_entries;
    let mut final_cd_size = cd_size;
    let mut final_cd_offset = cd_offset;

    if pos >= 20 && data.get(pos - 20..pos - 16) == Some(b"PK\x06\x07".as_slice()) {
        if let Some(z64_off_u64) = read_u64_le(data, pos - 12) {
            let z64_off = z64_off_u64 as usize;
            if z64_off.saturating_add(56) <= data.len() && data.get(z64_off..z64_off + 4) == Some(b"PK\x06\x06".as_slice()) {
                if let (Some(e), Some(sz), Some(co)) = (
                    read_u64_le(data, z64_off + 32),
                    read_u64_le(data, z64_off + 40),
                    read_u64_le(data, z64_off + 48),
                ) {
                    // Preserve the declared count for coverage reporting.
                    // The central directory loop separately bounds the work.
                    final_entries = usize::try_from(e).unwrap_or(usize::MAX);
                    final_cd_size = sz;
                    final_cd_offset = co;
                }
            }
        }
    }

    if final_cd_size == 0 || final_cd_size > data.len() as u64 {
        return None;
    }
    // Verify either cd_offset or (pos - cd_size) points to PK\x01\x02
    let direct_ok = (final_cd_offset as usize)
        .checked_add(4)
        .and_then(|end| data.get(final_cd_offset as usize..end))
        == Some(b"PK\x01\x02".as_slice());
    let delta_ok = (final_cd_size as usize) <= pos
        && data.get(pos - final_cd_size as usize..pos - final_cd_size as usize + 4)
            == Some(b"PK\x01\x02".as_slice());
    if direct_ok || delta_ok {
        Some((pos, final_entries, final_cd_size, final_cd_offset))
    } else {
        None
    }
}

fn parse_zip_central_directory(
    data: &[u8],
    eocd_pos: usize,
    cd_size: u64,
    cd_offset: u64,
) -> (Vec<ZipEntry>, isize) {
    let mut entries = Vec::new();
    let cd_sz = cd_size as usize;
    let cd_off = cd_offset as usize;
    let (actual_cd_pos, prefix_delta): (usize, isize) =
        if data.get(cd_off..cd_off.saturating_add(4)) == Some(b"PK\x01\x02".as_slice()) {
            (cd_off, 0)
        } else if cd_sz <= eocd_pos
            && data.get(eocd_pos - cd_sz..eocd_pos - cd_sz + 4) == Some(b"PK\x01\x02".as_slice())
        {
            let actual = eocd_pos - cd_sz;
            (actual, (actual as isize).saturating_sub(cd_off as isize))
        } else {
            return (entries, 0);
        };

    let cd_end = actual_cd_pos.saturating_add(cd_sz).min(data.len());
    let mut pos = actual_cd_pos;
    while pos + 46 <= cd_end && entries.len() < MAX_CD_ENTRIES_SCANNED {
        if data.get(pos..pos + 4) != Some(b"PK\x01\x02".as_slice()) {
            break;
        }
        let method = read_u16_le(data, pos + 10).unwrap_or(0);
        let mut comp_size = read_u32_le(data, pos + 20).unwrap_or(0) as u64;
        let mut uncomp_size = read_u32_le(data, pos + 24).unwrap_or(0) as u64;
        let name_len = read_u16_le(data, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(data, pos + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(data, pos + 32).unwrap_or(0) as usize;
        let mut lfh_offset = read_u32_le(data, pos + 42).unwrap_or(0) as u64;

        let name_start = pos + 46;
        let name_end = name_start.saturating_add(name_len);
        let extra_end = name_end.saturating_add(extra_len);
        let next_pos = extra_end.saturating_add(comment_len);
        if next_pos > cd_end {
            break;
        }
        let Some(name_bytes) = data.get(name_start..name_end) else {
            break;
        };
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        if extra_len >= 4 && extra_end <= cd_end {
            if let Some(extra_slice) = data.get(name_end..extra_end) {
                parse_zip64_extra(
                    extra_slice,
                    &mut uncomp_size,
                    &mut comp_size,
                    Some(&mut lfh_offset),
                );
            }
        }
        entries.push(ZipEntry {
            name,
            flags: read_u16_le(data, pos + 8).unwrap_or(0),
            method,
            comp_size,
            uncomp_size,
            lfh_offset,
            central_pos: Some(pos),
            data_offset: None,
        });
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }
    (entries, prefix_delta)
}

fn fallback_scan_zip_lfhs(data: &[u8], start_at: usize) -> Vec<ZipEntry> {
    let mut entries = Vec::new();
    let scan_end = data.len().min(MAX_CARVE_SCAN_BYTES);
    let mut search = start_at;
    while search < scan_end && entries.len() < MAX_CD_ENTRIES_SCANNED {
        let Some(window) = data.get(search..scan_end) else {
            break;
        };
        let Some(rel) = memmem::find(window, b"PK\x03\x04") else {
            break;
        };
        let pos = search + rel;
        search = pos + 4;
        if pos + 30 > data.len() {
            break;
        }
        let method = read_u16_le(data, pos + 8).unwrap_or(0);
        let mut comp_size = read_u32_le(data, pos + 18).unwrap_or(0) as u64;
        let mut uncomp_size = read_u32_le(data, pos + 22).unwrap_or(0) as u64;
        let name_len = read_u16_le(data, pos + 26).unwrap_or(0) as usize;
        let extra_len = read_u16_le(data, pos + 28).unwrap_or(0) as usize;
        let name_start = pos + 30;
        let name_end = name_start.saturating_add(name_len);
        let data_off = name_end.saturating_add(extra_len);
        if name_len == 0 || name_len > 512 || data_off > data.len() {
            continue;
        }
        let Some(name_bytes) = data.get(name_start..name_end) else {
            continue;
        };
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        if extra_len >= 4 {
            if let Some(extra_slice) = data.get(name_end..data_off) {
                parse_zip64_extra(extra_slice, &mut uncomp_size, &mut comp_size, None);
            }
        }
        entries.push(ZipEntry {
            name,
            flags: read_u16_le(data, pos + 6).unwrap_or(0),
            method,
            comp_size,
            uncomp_size,
            lfh_offset: pos as u64,
            central_pos: None,
            data_offset: Some(data_off),
        });
        if comp_size > 0 && (data_off as u64).saturating_add(comp_size) <= data.len() as u64 {
            search = data_off.saturating_add(comp_size as usize);
        }
    }
    entries
}

fn decompress_zip_entry(
    data: &[u8],
    entry: &ZipEntry,
    prefix_delta: isize,
    state: &mut ScanState,
) -> Option<Vec<u8>> {
    if entry.flags & 1 != 0 {
        state.add_limit("archive:encrypted:zip".to_string());
        return None;
    }
    let central_crc = entry.central_pos.and_then(|pos| read_u32_le(data, pos + 16));
    let (data_off, comp_sz, uncomp_sz) = if let Some(cd) = entry.central_pos {
        let lfh_pos_isize = (entry.lfh_offset as isize).saturating_add(prefix_delta);
        if lfh_pos_isize < 0 {
            state.add_limit("archive:zip_lfh_oob".to_string());
            return None;
        }
        let lfh_pos = lfh_pos_isize as usize;
        if lfh_pos + 30 > data.len() || data.get(lfh_pos..lfh_pos + 4) != Some(b"PK\x03\x04".as_slice()) {
            state.add_limit("archive:zip_lfh_oob".to_string());
            return None;
        }
        if read_u16_le(data, lfh_pos + 6).is_some_and(|flags| flags & 1 != 0) {
            state.add_limit("archive:encrypted:zip".to_string());
            return None;
        }
        let name_len = read_u16_le(data, lfh_pos + 26).unwrap_or(0) as usize;
        let extra_len = read_u16_le(data, lfh_pos + 28).unwrap_or(0) as usize;
        let mut lfh_comp = read_u32_le(data, lfh_pos + 18).unwrap_or(0) as u64;
        let mut lfh_uncomp = read_u32_le(data, lfh_pos + 22).unwrap_or(0) as u64;
        let d_off = lfh_pos.saturating_add(30).saturating_add(name_len).saturating_add(extra_len);
        if d_off > data.len() {
            state.add_limit("archive:zip_lfh_oob".to_string());
            return None;
        }
        if extra_len >= 4 {
            let ex_start = lfh_pos + 30 + name_len;
            if let Some(extra_slice) = data.get(ex_start..d_off) {
                parse_zip64_extra(extra_slice, &mut lfh_uncomp, &mut lfh_comp, None);
            }
        }
        // Streaming writers can defer sizes and the CRC until after the payload.
        // Always compare the flags, method and original filename bytes.
        if read_u16_le(data, lfh_pos + 6) != Some(entry.flags)
            || read_u16_le(data, lfh_pos + 8) != Some(entry.method)
            || read_u16_le(data, cd + 28).map(usize::from) != Some(name_len)
            || data.get(lfh_pos + 30..lfh_pos + 30 + name_len)
                != data.get(cd + 46..cd + 46 + name_len)
            || (entry.flags & 8 == 0
                && (lfh_comp != entry.comp_size
                    || lfh_uncomp != entry.uncomp_size
                    || read_u32_le(data, lfh_pos + 14) != central_crc))
        {
            state.add_limit("archive:zip_header_mismatch".to_string());
        }
        let c = if entry.comp_size > 0 { entry.comp_size } else { lfh_comp };
        let u = if entry.uncomp_size > 0 { entry.uncomp_size } else { lfh_uncomp };
        (d_off, c, u)
    } else {
        (entry.data_offset?, entry.comp_size, entry.uncomp_size)
    };

    let cap = MAX_MEMBER_BYTES.min(state.remaining_bytes());
    if cap == 0 {
        state.add_limit(format!("budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}"));
        return None;
    }

    let available = data.get(data_off..)?;
    let comp_slice = if comp_sz == 0 {
        // A stored empty file has no payload. Never treat subsequent records
        // as its contents, even when a data descriptor cannot be resolved.
        let descriptor = entry.central_pos.is_none() && entry.flags & 8 != 0;
        if central_crc.is_some_and(|crc| crc != 0) {
            state.add_limit("archive:zip_crc_mismatch".to_string());
        }
        if uncomp_sz != 0 || descriptor {
            state.add_limit("archive:zip_size_unknown".to_string());
        }
        if !descriptor || entry.method == 0 {
            return None;
        }
        // Retain a bounded decoder probe for a streaming ZIP whose
        // compressed size would normally come from its missing directory.
        available.get(..available.len().min(MAX_MEMBER_BYTES))?
    } else if comp_sz > available.len() as u64 {
        state.add_limit("archive:zip_member_oob".to_string());
        return None;
    } else {
        available.get(..comp_sz as usize)?
    };

    if comp_sz > 0
        && uncomp_sz >= RATIO_MIN_OUTPUT_BYTES as u64
        && (uncomp_sz as f64 / comp_sz.max(1) as f64) > MAX_COMPRESSION_RATIO
    {
        state.add_limit("archive:ratio_exceeded:zip".to_string());
        return None;
    }

    let decoded = match entry.method {
        0 => {
            let take = comp_slice.len().min(cap);
            if take < comp_slice.len() {
                state.add_limit(format!("archive:member_size_capped:{cap}"));
            }
            comp_slice.get(..take).map(|s| s.to_vec())
        }
        8 => {
            let (out, lim) = safe_decompress_stream_bounded(comp_slice, Codec::RawDeflate, cap);
            if let Some(l) = lim {
                state.add_limit(l);
            }
            out
        }
        12 => {
            let (out, lim) = decode_bz2_bounded(comp_slice, cap);
            if let Some(l) = lim {
                state.add_limit(l);
            }
            out
        }
        14 => {
            let hint = if uncomp_sz > 0 && uncomp_sz <= cap as u64 {
                Some(uncomp_sz as usize)
            } else {
                None
            };
            let (out, lim) = decode_zip_method14_lzma(comp_slice, hint, cap);
            if let Some(l) = lim {
                state.add_limit(l);
            }
            out
        }
        _ => {
            state.add_limit("archive:unsupported_method:zip".to_string());
            return None;
        }
    };
    if decoded.is_none() && uncomp_sz != 0 {
        state.add_limit("archive:decode_failed:zip".to_string());
    } else if entry.central_pos.is_some() && decoded.as_ref().is_some_and(|out| out.len() as u64 != uncomp_sz) {
        if uncomp_sz > cap as u64 {
            state.add_limit(format!("archive:member_size_capped:{cap}"));
        } else {
            state.add_limit("archive:zip_size_mismatch".to_string());
        }
    } else if let Some(expected) = central_crc {
        // Consistency check on the already-bounded view. Keep partial evidence.
        let mut crc = flate2::Crc::new();
        crc.update(decoded.as_deref().unwrap_or_default());
        if crc.sum() != expected {
            state.add_limit("archive:zip_crc_mismatch".to_string());
        }
    }
    decoded
}

fn inspect_zip_bytes(
    data: &[u8],
    vprefix: &str,
    depth: usize,
    state: &mut ScanState,
    root_path: Option<&Path>,
    outer_polyglot_flagged: bool,
) -> bool {
    if depth >= MAX_RECURSION_DEPTH {
        state.add_limit(format!("archive:max_depth_reached:{MAX_RECURSION_DEPTH}"));
        return false;
    }

    let mut eocd_info: Option<(usize, usize)> = None;
    let (entries, prefix_delta) = if let Some((eocd_pos, total_entries, cd_size, cd_offset)) = find_zip_eocd(data) {
        eocd_info = Some((eocd_pos, total_entries));
        if total_entries > MAX_CD_ENTRIES_SCANNED {
            state.add_limit(format!("archive:max_cd_entries_scanned:{MAX_CD_ENTRIES_SCANNED}"));
        }
        let (cd_entries, delta) = parse_zip_central_directory(data, eocd_pos, cd_size, cd_offset);
        if cd_entries.len() != total_entries.min(MAX_CD_ENTRIES_SCANNED) {
            state.add_limit("archive:zip_directory_incomplete".to_string());
        }
        if cd_entries.is_empty() {
            (fallback_scan_zip_lfhs(data, 0), 0)
        } else {
            (cd_entries, delta)
        }
    } else if let Some(pk) = data
        .get(..data.len().min(MAX_CARVE_SCAN_BYTES))
        .and_then(|s| memmem::find(s, b"PK\x03\x04"))
    {
        if pk == 0 {
            state.add_limit("archive:zip_directory_incomplete".to_string());
        }
        (fallback_scan_zip_lfhs(data, pk), 0)
    } else {
        return false;
    };

    if entries.is_empty() {
        return false;
    }

    // ZIP EOCD comment carving (comment_len > 0 after 22-byte EOCD header — closes BYP3-03c)
    if let Some((eocd_pos, _)) = eocd_info {
        let comment_len = read_u16_le(data, eocd_pos + 20).unwrap_or(0) as usize;
        if eocd_pos.saturating_add(22 + comment_len) > data.len() {
            state.add_limit("archive:zip_directory_incomplete".to_string());
        }
        if comment_len >= 16 {
            let c_start = eocd_pos + 22;
            let c_end = c_start.saturating_add(comment_len).min(data.len());
            if let Some(comment) = data.get(c_start..c_end).filter(|c| c.len() >= 16) {
                if is_valid_elf_at(comment, 0) {
                    state.add_signal(
                        "polyglot.zip_eocd_comment_elf",
                        8.5,
                        format!(
                            "ZIP EOCD comment embeds ELF binary ({} B at offset {c_start})",
                            comment.len()
                        ),
                    );
                    state.add_view(format!("{vprefix}!zip_eocd_comment_elf@{c_start}"), comment);
                } else {
                    let c_tag = format!("{vprefix}!zip_eocd_comment@{c_start}");
                    state.add_member(c_tag, comment, "", depth + 1);
                }
            }
        }
    }

    // Check prefixed ZIP bypass (non-zero offset ZIP with non-benign extension)
    if depth == 0 && !outer_polyglot_flagged {
        let first_pk = data
            .get(..data.len().min(65536))
            .and_then(|s| memmem::find(s, b"PK\x03\x04"))
            .unwrap_or(0);
        if first_pk > 0 {
            let ext = root_path
                .and_then(|p| p.extension())
                .and_then(|e| e.to_str())
                .map(|e| format!(".{}", e.to_ascii_lowercase()))
                .unwrap_or_default();
            let is_benign_zipapp = ZIP_PREFIX_BENIGN_EXTS.contains(&ext.as_str())
                || (data.starts_with(b"#!") && first_pk <= 256);
            if !is_benign_zipapp {
                state.add_signal(
                    "polyglot.prefixed_zip",
                    7.0,
                    format!("ZIP archive prefixed with {first_pk} leading non-ZIP bytes"),
                );
            }
        }
    }

    // Path traversal & 3-family private credential collection check across all scanned entries (up to 512)
    let mut sanitized_names = Vec::with_capacity(entries.len());
    for e in &entries {
        let (safe_name, is_trav) = check_and_sanitize_member_name(&e.name);
        if is_trav {
            state.add_limit("archive:path_traversal_rejected".to_string());
            state.add_signal(
                "archive.path_traversal",
                2.0,
                format!("Archive member contains path traversal: {}", e.name),
            );
        }
        sanitized_names.push(safe_name);
    }

    let cred_fams = classify_cred_families(
        entries.iter().filter(|e| e.uncomp_size > 0 && !e.name.ends_with('/'))
            .map(|e| e.name.as_str()),
    );
    if cred_fams.len() >= 3 {
        let mut sorted: Vec<&str> = cred_fams.into_iter().collect();
        sorted.sort_unstable();
        state.add_signal(
            "archive.private_stores_v2",
            8.5,
            format!(
                "Archive bundles {} distinct private credential store families: {}",
                sorted.len(),
                sorted.join(", ")
            ),
        );
    }

    // Prioritize interesting members for bounded decompression
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|&i| {
        let prio = entries.get(i).map_or(2, |e| member_priority(&e.name));
        (prio, i)
    });

    for idx in order {
        if state.members_inspected >= MAX_MEMBERS_INSPECTED {
            state.add_limit(format!("archive:max_members_inspected:{MAX_MEMBERS_INSPECTED}"));
            break;
        }
        if state.remaining_bytes() == 0 {
            state.add_limit(format!("budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}"));
            break;
        }
        let Some(entry) = entries.get(idx) else {
            continue;
        };
        if entry.name.ends_with('/') {
            continue;
        }
        state.members_inspected += 1;
        if let Some(content) = decompress_zip_entry(data, entry, prefix_delta, state) {
            let Some(safe_name) = sanitized_names.get(idx) else {
                continue;
            };
            let sub_vname = format!("{vprefix}!zip:{safe_name}");
            state.add_member(sub_vname, &content, safe_name, depth + 1);
        }
    }

    true
}

// ---------------------------------------------------------------------------
// POSIX / GNU TAR Unpacker
// ---------------------------------------------------------------------------
fn parse_tar_size(raw: &[u8]) -> Option<usize> {
    let (&first, rest) = raw.split_first()?;
    if first == 0x80 {
        return rest.iter().try_fold(0usize, |n, &byte| {
            n.checked_mul(256)?.checked_add(usize::from(byte))
        });
    }
    let text = std::str::from_utf8(raw).ok()?;
    usize::from_str_radix(text.trim_matches(['\0', ' ']), 8).ok()
}

// At an arbitrary offset, a short TAR marker can be ordinary prose. Keep
// damaged archives eligible when a size, version or checksum corroborates it.
// Known container boundaries continue to use the full parser directly.
fn plausible_embedded_tar(data: &[u8]) -> bool {
    let Some(header) = data.get(..512) else {
        return false;
    };
    header.get(124..136).and_then(parse_tar_size).is_some()
        || matches!(header.get(257..265), Some(b"ustar\x0000" | b"ustar  \0"))
        || tar_checksum_valid(header)
}

// Share the byte and member accounting across uncompressed archive formats.
fn inspect_plain_members(
    data: &[u8],
    vprefix: &str,
    format: &str,
    depth: usize,
    state: &mut ScanState,
    mut members: Vec<(String, usize, usize)>,
) {
    members.sort_by_key(|(name, _, _)| member_priority(name));
    for (safe_name, dstart, dend) in members {
        if state.members_inspected >= MAX_MEMBERS_INSPECTED {
            state.add_limit(format!("archive:max_members_inspected:{MAX_MEMBERS_INSPECTED}"));
            break;
        }
        let cap = MAX_MEMBER_BYTES.min(state.remaining_bytes());
        if cap == 0 {
            state.add_limit(format!("budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}"));
            break;
        }
        state.members_inspected += 1;
        if dend.saturating_sub(dstart) > cap {
            state.add_limit(format!("archive:member_size_capped:{cap}"));
        }
        let Some(slice) = data.get(dstart..dend.min(dstart.saturating_add(cap))) else {
            continue;
        };
        let sub_vname = format!("{vprefix}!{format}:{safe_name}");
        state.add_member(sub_vname, slice, &safe_name, depth + 1);
    }
}

const MAX_PAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_PAX_RECORDS: usize = 128;
const MAX_GNU_LONGNAME_BYTES: usize = 4096;

#[derive(Default)]
struct PaxMeta {
    path: Option<String>,
    linkpath: Option<String>,
    size: Option<Result<usize, ()>>,
}

impl PaxMeta {
    fn is_empty(&self) -> bool {
        self.path.is_none() && self.linkpath.is_none() && self.size.is_none()
    }
}

fn parse_pax_records(raw: &[u8], out: &mut PaxMeta) -> bool {
    let mut offset = 0usize;
    let mut records = 0usize;
    while offset < raw.len() {
        if records >= MAX_PAX_RECORDS {
            return false;
        }
        let Some(rest) = raw.get(offset..) else {
            return false;
        };
        let Some(space_rel) = rest.iter().position(|&b| b == b' ') else {
            return false;
        };
        let Some(len_bytes) = rest.get(..space_rel) else {
            return false;
        };
        let Ok(len_str) = std::str::from_utf8(len_bytes) else {
            return false;
        };
        let Ok(rec_len) = len_str.parse::<usize>() else {
            return false;
        };
        if rec_len < space_rel.saturating_add(3) || rec_len > rest.len() {
            return false;
        }
        let Some(rec) = rest.get(..rec_len) else {
            return false;
        };
        if rec.last() != Some(&b'\n') {
            return false;
        }
        let Some(kv) = rec.get(space_rel + 1..rec_len - 1) else {
            return false;
        };
        let Some(eq_rel) = kv.iter().position(|&b| b == b'=') else {
            return false;
        };
        let key = kv.get(..eq_rel).unwrap_or(&[]);
        let val = kv.get(eq_rel + 1..).unwrap_or(&[]);
        match key {
            b"path" => {
                if val.is_empty() {
                    out.path = None;
                } else {
                    out.path = Some(String::from_utf8_lossy(val).into_owned());
                }
            }
            b"linkpath" => {
                if val.is_empty() {
                    out.linkpath = None;
                } else {
                    out.linkpath = Some(String::from_utf8_lossy(val).into_owned());
                }
            }
            b"size" => {
                if val.is_empty() {
                    out.size = None;
                } else {
                    let parsed = std::str::from_utf8(val)
                        .ok()
                        .and_then(|s| s.parse::<usize>().ok());
                    out.size = Some(parsed.ok_or(()));
                }
            }
            _ => {}
        }
        records += 1;
        offset = offset.saturating_add(rec_len);
    }
    true
}

fn inspect_tar_bytes(data: &[u8], vprefix: &str, depth: usize, state: &mut ScanState) -> bool {
    if depth >= MAX_RECURSION_DEPTH {
        state.add_limit(format!("archive:max_depth_reached:{MAX_RECURSION_DEPTH}"));
        return false;
    }
    if !is_valid_tar_header(data) {
        return false;
    }

    let mut pos = 0usize;
    let n = data.len();
    let mut member_names = Vec::new();
    let mut members: Vec<(String, usize, usize)> = Vec::new();
    let mut global_pax = PaxMeta::default();
    let mut pending_pax = PaxMeta::default();
    let mut pending_longname: Option<String> = None;

    let mut headers = 0usize;
    while headers < MAX_CD_ENTRIES_SCANNED {
        let Some(hdr) = data.get(pos..pos.saturating_add(512)) else {
            break;
        };
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        if !is_valid_tar_header(hdr) {
            break;
        }
        headers += 1;
        if !tar_checksum_valid(hdr) {
            state.add_limit("archive:tar_checksum".to_string());
        }

        let typeflag = hdr.get(156).copied().unwrap_or(0);
        let hdr_size = hdr.get(124..136).and_then(parse_tar_size);
        let data_start = pos.saturating_add(512);

        // Metadata headers (POSIX PAX 'x'/'g' and GNU LongName 'L') apply to subsequent member(s).
        if matches!(typeflag, b'x' | b'g') {
            let Some(size) = hdr_size else {
                state.add_limit("archive:tar_invalid_size".to_string());
                break;
            };
            if size > n.saturating_sub(data_start) {
                state.add_limit("archive:tar_member_oob".to_string());
                break;
            }
            if size > MAX_PAX_HEADER_BYTES {
                state.add_limit("archive:tar_pax_oversized".to_string());
            } else if let Some(pax_bytes) = data.get(data_start..data_start.saturating_add(size)) {
                let target = if typeflag == b'g' {
                    &mut global_pax
                } else {
                    &mut pending_pax
                };
                if !parse_pax_records(pax_bytes, target) {
                    state.add_limit("archive:tar_pax_malformed".to_string());
                }
            }
            let padded = (size.saturating_add(511)) & !511;
            let next = data_start.saturating_add(padded);
            if next <= pos {
                break;
            }
            pos = next;
            continue;
        }

        if typeflag == b'L' {
            let Some(size) = hdr_size else {
                state.add_limit("archive:tar_invalid_size".to_string());
                break;
            };
            if size > n.saturating_sub(data_start) {
                state.add_limit("archive:tar_member_oob".to_string());
                break;
            }
            if size > MAX_GNU_LONGNAME_BYTES {
                state.add_limit("archive:tar_longname_oversized".to_string());
            }
            let take = size.min(MAX_GNU_LONGNAME_BYTES);
            if let Some(long_bytes) = data.get(data_start..data_start.saturating_add(take)) {
                let end = long_bytes
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(long_bytes.len());
                let name = String::from_utf8_lossy(long_bytes.get(..end).unwrap_or(long_bytes))
                    .into_owned();
                if !name.is_empty() {
                    pending_longname = Some(name);
                }
            }
            let padded = (size.saturating_add(511)) & !511;
            let next = data_start.saturating_add(padded);
            if next <= pos {
                break;
            }
            pos = next;
            continue;
        }

        let name_raw = hdr.get(0..100).unwrap_or(&[]);
        let name_end = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
        let base_name =
            String::from_utf8_lossy(name_raw.get(..name_end).unwrap_or(name_raw)).into_owned();
        let prefix_raw = hdr.get(345..500).unwrap_or(&[]);
        let pfx_end = prefix_raw.iter().position(|&b| b == 0).unwrap_or(0);
        let hdr_full_name = if pfx_end > 0 {
            format!(
                "{}/{}",
                String::from_utf8_lossy(prefix_raw.get(..pfx_end).unwrap_or(&[])),
                base_name
            )
        } else {
            base_name
        };

        let member_pax = std::mem::take(&mut pending_pax);
        let member_longname = pending_longname.take();

        let full_name = member_pax
            .path
            .or(member_longname)
            .or_else(|| global_pax.path.clone())
            .unwrap_or(hdr_full_name);

        let size_override = member_pax.size.or(global_pax.size);
        let size = match size_override {
            Some(Ok(sz)) => sz,
            Some(Err(())) => {
                state.add_limit("archive:tar_invalid_size".to_string());
                break;
            }
            None => {
                let Some(sz) = hdr_size else {
                    state.add_limit("archive:tar_invalid_size".to_string());
                    break;
                };
                sz
            }
        };

        let data_end = data_start.saturating_add(size).min(n);
        if size > n.saturating_sub(data_start) {
            state.add_limit("archive:tar_member_oob".to_string());
        }

        let (safe_name, is_trav) = check_and_sanitize_member_name(&full_name);
        if is_trav {
            state.add_limit("archive:path_traversal_rejected".to_string());
            state.add_signal(
                "archive.path_traversal",
                2.0,
                format!("TAR member contains path traversal: {full_name}"),
            );
        }

        if matches!(typeflag, b'1' | b'2') {
            let link_raw = hdr.get(157..257).unwrap_or(&[]);
            let link_end = link_raw.iter().position(|&b| b == 0).unwrap_or(link_raw.len());
            let hdr_link =
                String::from_utf8_lossy(link_raw.get(..link_end).unwrap_or(link_raw)).into_owned();
            let link_target = member_pax
                .linkpath
                .or_else(|| global_pax.linkpath.clone())
                .unwrap_or(hdr_link);
            if !link_target.is_empty() {
                let (_, link_trav) = check_and_sanitize_member_name(&link_target);
                if link_trav {
                    state.add_limit("archive:path_traversal_rejected".to_string());
                    state.add_signal(
                        "archive.path_traversal",
                        2.0,
                        format!("TAR link target contains path traversal: {link_target}"),
                    );
                }
            }
        }

        if matches!(typeflag, 0 | b'0') && size > 0 && data_start < data_end {
            member_names.push(full_name);
            members.push((safe_name, data_start, data_end));
        }

        let padded = (size.saturating_add(511)) & !511;
        let next = data_start.saturating_add(padded);
        if next <= pos {
            break;
        }
        pos = next;
    }

    // A complete TAR ends in two zero blocks and optional zero padding, with no dangling metadata.
    let tail = data.get(pos..).unwrap_or_default();
    if headers == MAX_CD_ENTRIES_SCANNED && is_valid_tar_header(tail) {
        state.add_limit(format!("archive:max_cd_entries_scanned:{MAX_CD_ENTRIES_SCANNED}"));
    } else if !pending_pax.is_empty()
        || pending_longname.is_some()
        || !tail.get(..1024).is_some_and(|end| end.iter().all(|&b| b == 0))
    {
        state.add_limit("archive:tar_end_unverified".to_string());
    } else if tail.get(1024..).is_some_and(|rest| rest.iter().any(|&b| b != 0)) {
        state.add_limit("archive:tar_trailing_data".to_string());
    }

    let cred_fams = classify_cred_families(member_names.iter().map(|s| s.as_str()));
    if cred_fams.len() >= 3 {
        let mut sorted: Vec<&str> = cred_fams.into_iter().collect();
        sorted.sort_unstable();
        state.add_signal(
            "archive.private_stores_v2",
            8.5,
            format!(
                "TAR archive bundles {} distinct private credential store families: {}",
                sorted.len(),
                sorted.join(", ")
            ),
        );
    }

    inspect_plain_members(data, vprefix, "tar", depth, state, members);

    true
}

// ---------------------------------------------------------------------------
// Pure-Rust Zero-Unsafe Unix `ar` / `.deb` (`!<arch>\n`) Parser
// ---------------------------------------------------------------------------
fn inspect_ar_bytes(data: &[u8], vprefix: &str, depth: usize, state: &mut ScanState) -> bool {
    if depth >= MAX_RECURSION_DEPTH {
        state.add_limit(format!("archive:max_depth_reached:{MAX_RECURSION_DEPTH}"));
        return false;
    }
    if !data.starts_with(b"!<arch>\n") {
        return false;
    }
    if data.len() == 8 {
        return true;
    }

    let mut pos = 8usize;
    let n = data.len();
    let mut parsed_any = false;
    let mut members_seen = 0usize;
    let mut raw_names: Vec<String> = Vec::new();
    let mut members: Vec<(String, usize, usize)> = Vec::new();

    while members_seen < MAX_MEMBERS_INSPECTED {
        let Some(hdr) = data.get(pos..pos.saturating_add(60)) else {
            break;
        };
        if hdr.get(58..60) != Some(b"`\n".as_slice()) {
            break;
        }
        members_seen += 1;
        let size_raw = hdr
            .get(48..58)
            .and_then(|s| std::str::from_utf8(s).ok())
            .unwrap_or("")
            .trim();
        let Ok(size) = size_raw.parse::<usize>() else {
            state.add_limit("archive:ar_invalid_size".to_string());
            break;
        };
        let data_start = pos + 60;
        // Strict anti-DoS bounds check BEFORE slicing/allocating (closes multi-GB fuzz headers in < 1 us!)
        if size > 64 * 1024 * 1024 || size > n.saturating_sub(data_start) {
            state.add_limit("archive:ar_member_oob".to_string());
            break;
        }
        let data_end = data_start + size;
        parsed_any = true;

        let raw_name_slice = hdr.get(0..16).unwrap_or(&[]);
        let name_str = String::from_utf8_lossy(raw_name_slice)
            .trim_end_matches(' ')
            .trim_end_matches('/')
            .to_string();

        // Handle BSD `#1/<len>` extended member names safely
        let (final_name, payload_start) = if let Some(rest) = name_str.strip_prefix("#1/") {
            if let Ok(ext_len) = rest.parse::<usize>() {
                if ext_len > 0 && ext_len <= 512 && data_start.saturating_add(ext_len) <= data_end {
                    if let Some(ext_raw) = data.get(data_start..data_start.saturating_add(ext_len)) {
                        let end = ext_raw.iter().position(|&b| b == 0).unwrap_or(ext_raw.len());
                        (
                            String::from_utf8_lossy(ext_raw.get(..end).unwrap_or(ext_raw))
                                .into_owned(),
                            data_start + ext_len,
                        )
                    } else {
                        (name_str, data_start)
                    }
                } else {
                    (name_str, data_start)
                }
            } else {
                (name_str, data_start)
            }
        } else {
            (name_str, data_start)
        };

        if !final_name.is_empty()
            && final_name != "/"
            && final_name != "//"
            && !final_name.starts_with("__.SYMDEF")
            && payload_start < data_end
        {
            let (safe_name, is_trav) = check_and_sanitize_member_name(&final_name);
            if is_trav {
                state.add_limit("archive:path_traversal_rejected".to_string());
                state.add_signal(
                    "archive.path_traversal",
                    2.0,
                    format!("AR member contains path traversal: {final_name}"),
                );
            }
            raw_names.push(final_name);
            members.push((safe_name, payload_start, data_end));
        }

        let aligned_end = data_end.saturating_add(size & 1);
        if aligned_end <= pos {
            break;
        }
        pos = aligned_end;
    }

    let cred_fams = classify_cred_families(raw_names.iter().map(|s| s.as_str()));
    if cred_fams.len() >= 3 {
        let mut sorted: Vec<&str> = cred_fams.into_iter().collect();
        sorted.sort_unstable();
        state.add_signal(
            "archive.private_stores_v2",
            8.5,
            format!(
                "AR archive bundles {} distinct private credential store families: {}",
                sorted.len(),
                sorted.join(", ")
            ),
        );
    }

    if members_seen == MAX_MEMBERS_INSPECTED && pos < n {
        state.add_limit(format!("archive:max_members_inspected:{MAX_MEMBERS_INSPECTED}"));
    } else if pos != n {
        state.add_limit("archive:ar_incomplete".to_string());
    }
    inspect_plain_members(data, vprefix, "ar", depth, state, members);

    parsed_any
}

// ---------------------------------------------------------------------------
// Pure-Rust Zero-Unsafe SVR4 `cpio` newc / crc (`070701` / `070702`) Parser
// ---------------------------------------------------------------------------
fn is_cpio_newc_at(data: &[u8], pos: usize) -> bool {
    let Some(magic) = data.get(pos..pos.saturating_add(6)) else {
        return false;
    };
    magic == b"070701" || magic == b"070702"
}

fn parse_hex8(slice: &[u8]) -> Option<usize> {
    if slice.len() != 8 {
        return None;
    }
    let s = std::str::from_utf8(slice).ok()?;
    usize::from_str_radix(s, 16).ok()
}

fn inspect_cpio_bytes(data: &[u8], vprefix: &str, depth: usize, state: &mut ScanState) -> bool {
    if depth >= MAX_RECURSION_DEPTH {
        state.add_limit(format!("archive:max_depth_reached:{MAX_RECURSION_DEPTH}"));
        return false;
    }
    if !is_cpio_newc_at(data, 0) {
        return false;
    }
    if data.len() < 110 {
        // The six decimal digits alone also occur in ordinary notes.
        if data.len() >= 14 && data.get(6..).is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit)) {
            state.add_limit("archive:cpio_invalid_header".to_string());
        }
        return false;
    }

    let mut pos = 0usize;
    let n = data.len();
    let mut parsed_any = false;
    let mut members_seen = 0usize;
    let mut raw_names: Vec<String> = Vec::new();
    let mut members: Vec<(String, usize, usize)> = Vec::new();

    // Allow one terminal record after the last permitted member.
    let mut terminated = false;
    while pos + 110 <= n {
        if !is_cpio_newc_at(data, pos) {
            break;
        }
        let Some(filesize) = data.get(pos + 54..pos + 62).and_then(parse_hex8) else {
            state.add_limit("archive:cpio_invalid_header".to_string());
            break;
        };
        let Some(namesize) = data.get(pos + 94..pos + 102).and_then(parse_hex8) else {
            state.add_limit("archive:cpio_invalid_header".to_string());
            break;
        };
        // Strict bounds checks BEFORE slicing/allocating (multi-GB fuzz headers bail in < 1 us!)
        if namesize == 0 || namesize > 4096 || namesize > n.saturating_sub(pos + 110) {
            state.add_limit("archive:cpio_name_oob".to_string());
            break;
        }
        let name_start = pos + 110;
        let name_end = name_start + namesize;
        let data_start = (name_end + 3) & !3;
        if data_start > n || filesize > 64 * 1024 * 1024 || filesize > n.saturating_sub(data_start) {
            state.add_limit("archive:cpio_member_oob".to_string());
            break;
        }
        let data_end = data_start + filesize;
        parsed_any = true;

        let Some(name_raw) = data.get(name_start..name_end) else {
            break;
        };
        let nul_end = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
        let full_name =
            String::from_utf8_lossy(name_raw.get(..nul_end).unwrap_or(name_raw)).into_owned();
        if full_name == "TRAILER!!!" {
            terminated = filesize == 0 && name_raw == b"TRAILER!!!\0";
            if data.get(data_end..).is_some_and(|rest| rest.iter().any(|&b| b != 0)) {
                state.add_limit("archive:cpio_trailing_data".to_string());
            }
            break;
        }
        if members_seen >= MAX_MEMBERS_INSPECTED {
            state.add_limit(format!("archive:max_members_inspected:{MAX_MEMBERS_INSPECTED}"));
            break;
        }
        members_seen += 1;

        let (safe_name, is_trav) = check_and_sanitize_member_name(&full_name);
        if is_trav {
            state.add_limit("archive:path_traversal_rejected".to_string());
            state.add_signal(
                "archive.path_traversal",
                2.0,
                format!("CPIO member contains path traversal: {full_name}"),
            );
        }
        if filesize > 0 {
            raw_names.push(full_name);
            members.push((safe_name, data_start, data_end));
        }

        let next_pos = (data_end + 3) & !3;
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }

    let cred_fams = classify_cred_families(raw_names.iter().map(|s| s.as_str()));
    if cred_fams.len() >= 3 {
        let mut sorted: Vec<&str> = cred_fams.into_iter().collect();
        sorted.sort_unstable();
        state.add_signal(
            "archive.private_stores_v2",
            8.5,
            format!(
                "CPIO archive bundles {} distinct private credential store families: {}",
                sorted.len(),
                sorted.join(", ")
            ),
        );
    }

    if !terminated {
        state.add_limit("archive:cpio_end_unverified".to_string());
    }
    inspect_plain_members(data, vprefix, "cpio", depth, state, members);

    parsed_any
}

fn inspect_decoded(data: &[u8], name: String, depth: usize, state: &mut ScanState) {
    if is_valid_tar_header(data) {
        // The TAR buffer is parsed directly, without adding a second analysis
        // view. Charge the decoded buffer as well as its retained members.
        let take = data.len().min(state.remaining_bytes());
        if take < data.len() {
            state.add_limit(format!("budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}"));
        }
        state.total_extracted += take;
        if let Some(tar) = data.get(..take) {
            inspect_tar_bytes(tar, &name, depth, state);
        }
    } else {
        state.add_member(name, data, "", depth);
    }
}

fn inspect_xz_bytes(data: &[u8], vprefix: &str, depth: usize, state: &mut ScanState) -> bool {
    if depth >= MAX_RECURSION_DEPTH {
        state.add_limit(format!("archive:max_depth_reached:{MAX_RECURSION_DEPTH}"));
        return false;
    }
    if !is_valid_xz_at(data, 0) {
        return false;
    }
    let cap = MAX_MEMBER_BYTES.min(state.remaining_bytes());
    if cap == 0 {
        state.add_limit(format!("budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}"));
        return false;
    }
    let (out, lim) = decode_xz_bounded(data, cap);
    if let Some(l) = lim {
        state.add_limit(l);
    } else if out.is_none() {
        state.add_limit("archive:decode_failed:xz".to_string());
    }
    if let Some(decompressed) = out {
        let sub_vname = format!("{vprefix}!xz");
        inspect_decoded(&decompressed, sub_vname, depth + 1, state);
        return true;
    }
    false
}

fn inspect_bz2_bytes(data: &[u8], vprefix: &str, depth: usize, state: &mut ScanState) -> bool {
    if depth >= MAX_RECURSION_DEPTH {
        state.add_limit(format!("archive:max_depth_reached:{MAX_RECURSION_DEPTH}"));
        return false;
    }
    if !is_valid_bz2_at(data, 0) {
        return false;
    }
    let cap = MAX_MEMBER_BYTES.min(state.remaining_bytes());
    if cap == 0 {
        state.add_limit(format!("budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}"));
        return false;
    }
    let (out, lim) = decode_bz2_bounded(data, cap);
    if let Some(l) = lim {
        state.add_limit(l);
    } else if out.is_none() {
        state.add_limit("archive:decode_failed:bz2".to_string());
    }
    if let Some(decompressed) = out {
        let sub_vname = format!("{vprefix}!bz2");
        inspect_decoded(&decompressed, sub_vname, depth + 1, state);
        return true;
    }
    false
}

fn inspect_zstd_bytes(data: &[u8], vprefix: &str, depth: usize, state: &mut ScanState) -> bool {
    if depth >= MAX_RECURSION_DEPTH {
        state.add_limit(format!("archive:max_depth_reached:{MAX_RECURSION_DEPTH}"));
        return false;
    }
    if !is_valid_zstd_at(data, 0) {
        return false;
    }
    let cap = MAX_MEMBER_BYTES.min(state.remaining_bytes());
    if cap == 0 {
        state.add_limit(format!("budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}"));
        return false;
    }
    let (out, lim) = decode_zstd_bounded(data, cap);
    if let Some(l) = lim {
        state.add_limit(l);
    } else if out.is_none() {
        state.add_limit("archive:decode_failed:zstd".to_string());
    }
    if let Some(decompressed) = out {
        let sub_vname = format!("{vprefix}!zstd");
        inspect_decoded(&decompressed, sub_vname, depth + 1, state);
        return true;
    }
    false
}

// Some complete headers are required before dispatching a codec. Do not
// confuse a recognizable interrupted input with an unrelated plain file.
fn interrupted_header(data: &[u8]) -> bool {
    if data.starts_with(b"PK\x05\x06") {
        // An empty ZIP consists only of the end record and its comment.
        return data.get(4..20) != Some(&[0; 16])
            || read_u16_le(data, 20).is_none_or(|n| 22 + usize::from(n) != data.len());
    }
    if data.len() < 14 && data.starts_with(b"BZh") && matches!(data.get(3), Some(b'1'..=b'9')) {
        let block = data.get(4..).unwrap_or_default();
        return [b"1AY&SY", b"\x17\x72\x45\x38\x50\x90"]
            .iter()
            .any(|magic| magic.starts_with(block) || block.starts_with(*magic));
    }
    (data.len() < 8 && (data.starts_with(b"PK\x03\x04") || data.starts_with(b"\x1f\x8b\x08")))
        || (data.starts_with(b"\xfd7zXZ\0") && !is_valid_xz_at(data, 0))
        || (data.starts_with(b"\x28\xb5\x2f\xfd") && !is_valid_zstd_at(data, 0))
        || (data.len() < 512 && matches!(data.get(257..263), Some(b"ustar\0" | b"ustar ")))
}

pub fn looks_like_container(data: &[u8], name_hint: &str) -> bool {
    if interrupted_header(data) {
        return true;
    }
    if data.len() < 8 {
        return false;
    }
    if data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"\x1f\x8b\x08")
        || is_valid_xz_at(data, 0)
        || is_valid_bz2_at(data, 0)
        || is_valid_zstd_at(data, 0)
        || data.starts_with(b"!<arch>\n")
        || is_cpio_newc_at(data, 0)
        || is_valid_tar_header(data)
    {
        return true;
    }
    let low = name_hint.to_ascii_lowercase();
    if (low.ends_with(".zip") || low.ends_with(".jar") || low.ends_with(".pyz"))
        && find_zip_eocd(data).is_some()
    {
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// PNG / JPEG / PDF / Shell Polyglot & Extension Masquerade Checks
// ---------------------------------------------------------------------------
fn compute_elf_logical_end(data: &[u8]) -> Option<usize> {
    let [0x7f, b'E', b'L', b'F', ei_class, ei_data, ..] = *data else {
        return None;
    };
    if data.len() < 52 {
        return None;
    }
    if (ei_class != 1 && ei_class != 2) || (ei_data != 1 && ei_data != 2) {
        return None;
    }
    let wide = ei_class == 2;
    let le = ei_data == 1;
    let hdr_size = if wide { 64 } else { 52 };
    if data.len() < hdr_size {
        return None;
    }
    let r16 = |off: usize| -> Option<u16> {
        let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
        Some(if le { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) })
    };
    let r32 = |off: usize| -> Option<u32> {
        let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(if le { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) })
    };
    let r64 = |off: usize| -> Option<u64> {
        let bytes: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
        Some(if le { u64::from_le_bytes(bytes) } else { u64::from_be_bytes(bytes) })
    };

    let (phoff, shoff, phent, phnum, shent, shnum) = if wide {
        (
            r64(32)? as usize,
            r64(40)? as usize,
            r16(54)? as usize,
            r16(56)? as usize,
            r16(58)? as usize,
            r16(60)? as usize,
        )
    } else {
        (
            r32(28)? as usize,
            r32(32)? as usize,
            r16(42)? as usize,
            r16(44)? as usize,
            r16(46)? as usize,
            r16(48)? as usize,
        )
    };
    let exp_phent = if wide { 56 } else { 32 };
    let exp_shent = if wide { 64 } else { 40 };
    if phnum > 256 || shnum > 512 {
        return None;
    }

    let mut max_end = hdr_size;
    if phnum > 0 && phent >= exp_phent && phent <= 256 && phoff > 0 && phoff < data.len() {
        let cnt = phnum.min((data.len() - phoff) / phent);
        max_end = max_end.max(phoff.saturating_add(cnt * phent));
        for i in 0..cnt {
            let off = phoff + i * phent;
            let (p_off, p_fsz) = if wide {
                (r64(off + 8).unwrap_or(0) as usize, r64(off + 32).unwrap_or(0) as usize)
            } else {
                (r32(off + 4).unwrap_or(0) as usize, r32(off + 16).unwrap_or(0) as usize)
            };
            if p_fsz > 0 && p_off <= data.len() && p_off.saturating_add(p_fsz) <= data.len() {
                max_end = max_end.max(p_off + p_fsz);
            }
        }
    }
    if shnum > 0 && shent >= exp_shent && shent <= 256 && shoff > 0 && shoff < data.len() {
        let cnt = shnum.min((data.len() - shoff) / shent);
        max_end = max_end.max(shoff.saturating_add(cnt * shent));
        for i in 0..cnt {
            let off = shoff + i * shent;
            let (sh_type, sh_off, sh_sz) = if wide {
                (
                    r32(off + 4).unwrap_or(0),
                    r64(off + 24).unwrap_or(0) as usize,
                    r64(off + 32).unwrap_or(0) as usize,
                )
            } else {
                (
                    r32(off + 4).unwrap_or(0),
                    r32(off + 16).unwrap_or(0) as usize,
                    r32(off + 20).unwrap_or(0) as usize,
                )
            };
            if sh_type != 8 && sh_sz > 0 && sh_off <= data.len() && sh_off.saturating_add(sh_sz) <= data.len() {
                max_end = max_end.max(sh_off + sh_sz);
            }
        }
    }
    Some(max_end)
}

fn contains_script_marker_ci(buf: &[u8]) -> bool {
    let sample = buf.get(..buf.len().min(4096)).unwrap_or(buf);
    let low: Vec<u8> = sample.iter().map(|b| b.to_ascii_lowercase()).collect();
    const MARKERS: &[&[u8]] = &[
        b"<?php",
        b"<script",
        b"#!/",
        b"passthru(",
        b"shell_exec(",
        b"system(",
        b"eval(",
        b"exec(",
        b"fetch(",
        b"function(",
        b"new function",
        b"curl ",
        b"wget ",
        b"import ",
        b"require(",
    ];
    MARKERS.iter().any(|&m| memmem::find(&low, m).is_some())
}

fn inspect_gif_polyglot(
    data: &[u8],
    vprefix: &str,
    state: &mut ScanState,
    carved_offsets: &mut HashSet<usize>,
) -> bool {
    if data.len() < 14 || (!data.starts_with(b"GIF89a") && !data.starts_with(b"GIF87a")) {
        return false;
    }
    let mut zip_handled = false;
    let Some(&packed) = data.get(10) else {
        return false;
    };
    let mut pos = 13usize;
    if (packed & 0x80) != 0 {
        let gct_size = 3usize << ((packed & 7) + 1);
        pos = pos.saturating_add(gct_size);
    }

    let mut trailer_after: Option<usize> = None;
    let mut blocks = 0usize;
    while pos < data.len() && blocks < 4096 {
        blocks += 1;
        let Some(&tag_byte) = data.get(pos) else {
            break;
        };
        match tag_byte {
            0x21 => {
                // Extension block
                let ext_start = pos;
                if pos + 2 >= data.len() {
                    break;
                }
                let Some(&label) = data.get(pos + 1) else {
                    break;
                };
                pos += 2;
                let mut comment_buf = Vec::new();
                let mut sub_blocks = 0usize;
                while pos < data.len() && sub_blocks < 1024 {
                    sub_blocks += 1;
                    let Some(&sz_byte) = data.get(pos) else {
                        break;
                    };
                    let sz = sz_byte as usize;
                    pos += 1;
                    if sz == 0 {
                        break;
                    }
                    let end = pos.saturating_add(sz).min(data.len());
                    if label == 0xFE && comment_buf.len() < MAX_MEMBER_BYTES {
                        let rem = MAX_MEMBER_BYTES - comment_buf.len();
                        if let Some(chunk) = data.get(pos..end.min(pos + rem)) {
                            comment_buf.extend_from_slice(chunk);
                        }
                    }
                    pos = end;
                }
                if label == 0xFE && comment_buf.len() >= 8 && contains_script_marker_ci(&comment_buf) {
                    carved_offsets.insert(ext_start);
                    state.add_signal(
                        "polyglot.gif_comment_script",
                        7.5,
                        format!(
                            "GIF Comment Extension (0x21 0xFE) embeds executable script payload ({} B at offset {ext_start})",
                            comment_buf.len()
                        ),
                    );
                    state.add_view(
                        format!("{vprefix}!gif_comment@{ext_start}.php"),
                        &comment_buf,
                    );
                }
            }
            0x2C => {
                // Image Descriptor
                if pos + 10 > data.len() {
                    break;
                }
                let Some(&l_packed) = data.get(pos + 9) else {
                    break;
                };
                pos += 10;
                if (l_packed & 0x80) != 0 {
                    let lct_size = 3usize << ((l_packed & 7) + 1);
                    pos = pos.saturating_add(lct_size);
                }
                if pos >= data.len() {
                    break;
                }
                pos += 1; // LZW minimum code size
                let mut sub_blocks = 0usize;
                while pos < data.len() && sub_blocks < 4096 {
                    sub_blocks += 1;
                    let Some(&sz_byte) = data.get(pos) else {
                        break;
                    };
                    let sz = sz_byte as usize;
                    pos += 1;
                    if sz == 0 {
                        break;
                    }
                    pos = pos.saturating_add(sz).min(data.len());
                }
            }
            0x3B => {
                trailer_after = Some(pos + 1);
                break;
            }
            0x00 => {
                pos += 1;
            }
            _ => break,
        }
    }

    if let Some(t_off) = trailer_after {
        if t_off + 8 <= data.len() {
            if let Some(trailing) = data.get(t_off..) {
                let trimmed_start = trailing
                    .iter()
                    .position(|&b| !b.is_ascii_whitespace() && b != 0)
                    .unwrap_or(trailing.len());
                if let Some(payload) = trailing.get(trimmed_start..).filter(|p| !p.is_empty()) {
                    let abs_off = t_off + trimmed_start;
                    if let Some(pk_rel) = memmem::find(payload, b"PK\x03\x04") {
                        carved_offsets.insert(abs_off + pk_rel);
                        state.add_signal(
                            "polyglot.gif_trailing_payload",
                            7.5,
                            format!("GIF image carries appended ZIP archive after 0x3B at offset {}", abs_off + pk_rel),
                        );
                        zip_handled = inspect_zip_bytes(payload, vprefix, 1, state, None, true);
                    } else if payload.len() >= 12 && (contains_script_marker_ci(payload) || looks_like_container(payload, "")) {
                        carved_offsets.insert(abs_off);
                        state.add_signal(
                            "polyglot.gif_trailing_payload",
                            7.5,
                            format!(
                                "GIF image carries trailing executable/container payload after 0x3B ({} B at offset {abs_off})",
                                payload.len()
                            ),
                        );
                        let tag = format!("{vprefix}!gif_trailing@{abs_off}.js");
                        state.add_view(tag.clone(), payload);
                        if looks_like_container(payload, "") {
                            inspect_recursive(payload, &tag, 1, state);
                        }
                    }
                }
            }
        }
    }

    // Fallback carve for malformed GIFs embedding `<?php` or `<script`
    if carved_offsets.is_empty() && data.len() <= MAX_CARVE_SCAN_BYTES {
        if let Some(body) = data.get(6..) {
            for &(tag, needle) in &[("php", b"<?php".as_slice()), ("script", b"<script".as_slice())] {
                if let Some(idx) = memmem::find(body, needle) {
                    let abs = 6 + idx;
                    carved_offsets.insert(abs);
                    state.add_signal(
                        "polyglot.gif_comment_script",
                        7.5,
                        format!("GIF image embeds '{tag}' tag at offset {abs}"),
                    );
                    let end = abs.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                    if let Some(view_slice) = data.get(abs..end) {
                        state.add_view(format!("{vprefix}!gif_carved@{abs}.{tag}"), view_slice);
                    }
                }
            }
        }
    }

    zip_handled
}

fn is_standard_png_chunk(ctype: &[u8]) -> bool {
    matches!(
        ctype,
        b"IHDR"
            | b"PLTE"
            | b"IDAT"
            | b"IEND"
            | b"cHRM"
            | b"gAMA"
            | b"iCCP"
            | b"sBIT"
            | b"sRGB"
            | b"bKGD"
            | b"hIST"
            | b"tRNS"
            | b"pHYs"
            | b"sPLT"
            | b"tIME"
            | b"eXIf"
            | b"acTL"
            | b"fcTL"
            | b"fdAT"
            | b"cICP"
            | b"mDCv"
            | b"cLLi"
            | b"oFFs"
            | b"pCAL"
            | b"sCAL"
            | b"vpAg"
            | b"orNT"
            | b"iDOT"
            | b"CgBI"
    )
}

/// Walk PNG ancillary (`tEXt`, `zTXt`, `iTXt`) and non-standard private chunks,
/// emitting extracted/inflated views into Stage 1/2/3 without flagging benign metadata.
fn inspect_png_ancillary_chunks(data: &[u8], vprefix: &str, state: &mut ScanState) {
    if !data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return;
    }
    let mut pos = 8usize;
    let n = data.len();
    let mut chunks_walked = 0usize;
    let mut extracted = 0usize;

    while pos + 12 <= n && chunks_walked < 4096 && extracted < 16 {
        chunks_walked += 1;
        let Some(len) = read_u32_be(data, pos).map(|v| v as usize) else {
            break;
        };
        let Some(ctype) = data.get(pos + 4..pos + 8) else {
            break;
        };
        let Some(body_end) = pos.checked_add(8).and_then(|p| p.checked_add(len)) else {
            break;
        };
        let Some(chunk_end) = body_end.checked_add(4) else {
            break;
        };
        if ctype == b"IEND" {
            break;
        }
        if chunk_end <= pos || chunk_end > n {
            break;
        }
        let body = data.get(pos + 8..body_end).unwrap_or(&[]);

        if ctype == b"tEXt" && body.len() >= 18 {
            if let Some(nul) = memchr::memchr(0, body) {
                let kw = String::from_utf8_lossy(body.get(..nul).unwrap_or(&[])).into_owned();
                if let Some(text) = body.get(nul + 1..).filter(|t| t.len() >= 16) {
                    let tag = format!("{vprefix}!png_tEXt:{kw}@{pos}");
                    if state.add_view(tag.clone(), text) {
                        extracted += 1;
                    }
                }
            }
        } else if ctype == b"zTXt" && body.len() >= 12 {
            if let Some(nul) = memchr::memchr(0, body) {
                let kw = String::from_utf8_lossy(body.get(..nul).unwrap_or(&[])).into_owned();
                let comp_method = body.get(nul + 1).copied().unwrap_or(255);
                if comp_method == 0 {
                    if let Some(comp_data) = body.get(nul + 2..).filter(|c| !c.is_empty()) {
                        let cap = MAX_MEMBER_BYTES.min(state.remaining_bytes());
                        if cap > 0 {
                            let (out, lim) =
                                safe_decompress_stream_bounded(comp_data, Codec::Zlib, cap);
                            if let Some(l) = lim {
                                state.add_limit(l);
                            }
                            if let Some(dec) = out.filter(|d| d.len() >= 16) {
                                let tag = format!("{vprefix}!png_zTXt:{kw}@{pos}");
                                if state.add_view(tag.clone(), &dec) {
                                    extracted += 1;
                                    if looks_like_container(&dec, "") {
                                        inspect_recursive(&dec, &tag, 1, state);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if ctype == b"iTXt" && body.len() >= 16 {
            if let Some(nul1) = memchr::memchr(0, body) {
                let kw = String::from_utf8_lossy(body.get(..nul1).unwrap_or(&[])).into_owned();
                let comp_flag = body.get(nul1 + 1).copied().unwrap_or(255);
                let comp_method = body.get(nul1 + 2).copied().unwrap_or(255);
                if let Some(after_flags) = body.get(nul1 + 3..) {
                    if let Some(nul2) = memchr::memchr(0, after_flags) {
                        if let Some(after_lang) = after_flags.get(nul2 + 1..) {
                            if let Some(nul3) = memchr::memchr(0, after_lang) {
                                if let Some(text_raw) = after_lang.get(nul3 + 1..).filter(|t| !t.is_empty()) {
                                    let payload_opt = if comp_flag == 1 && comp_method == 0 {
                                        let cap = MAX_MEMBER_BYTES.min(state.remaining_bytes());
                                        if cap > 0 {
                                            let (out, lim) = safe_decompress_stream_bounded(
                                                text_raw,
                                                Codec::Zlib,
                                                cap,
                                            );
                                            if let Some(l) = lim {
                                                state.add_limit(l);
                                            }
                                            out
                                        } else {
                                            None
                                        }
                                    } else if comp_flag == 0 {
                                        Some(text_raw.to_vec())
                                    } else {
                                        None
                                    };
                                    if let Some(payload) = payload_opt.filter(|p| p.len() >= 16) {
                                        let tag = format!("{vprefix}!png_iTXt:{kw}@{pos}");
                                        if state.add_view(tag.clone(), &payload) {
                                            extracted += 1;
                                            if looks_like_container(&payload, "") {
                                                inspect_recursive(&payload, &tag, 1, state);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if !is_standard_png_chunk(ctype) && body.len() >= 16 && body.len() <= MAX_MEMBER_BYTES {
            let ctype_str = String::from_utf8_lossy(ctype).into_owned();
            let tag = format!("{vprefix}!png_chunk:{ctype_str}@{pos}");
            if state.add_view(tag.clone(), body) {
                extracted += 1;
                if looks_like_container(body, "") {
                    inspect_recursive(body, &tag, 1, state);
                }
            }
        }

        pos = chunk_end;
    }
}

/// Bounded PDF `/FlateDecode` embedded object stream extractor (closes D5-06b).
fn inspect_pdf_flate_streams(data: &[u8], vprefix: &str, state: &mut ScanState) {
    if !data.starts_with(b"%PDF-") || data.len() < 32 {
        return;
    }
    let scan_end = data.len().min(MAX_CARVE_SCAN_BYTES);
    let mut search = 5usize;
    let mut inflated_cnt = 0usize;

    while search < scan_end && inflated_cnt < 64 && state.remaining_bytes() > 0 {
        let Some(window) = data.get(search..scan_end) else {
            break;
        };
        let Some(rel) = memmem::find(window, b"stream") else {
            break;
        };
        let s_pos = search + rel;
        search = s_pos + 6;

        // Avoid matching `endstream` or identifiers ending in `stream`
        if s_pos > 0 && data.get(s_pos - 1).is_some_and(|&b| b.is_ascii_alphanumeric()) {
            continue;
        }
        // Must be followed by `\r\n` or `\n` (or `\r`)
        let mut body_start = s_pos + 6;
        if data.get(body_start) == Some(&b'\r') {
            body_start += 1;
        }
        if data.get(body_start) == Some(&b'\n') {
            body_start += 1;
        } else if body_start == s_pos + 6 {
            continue;
        }

        // Inspect preceding object dictionary window (up to 512 bytes)
        let hdr_start = s_pos.saturating_sub(512);
        let hdr = data.get(hdr_start..s_pos).unwrap_or(&[]);
        let is_flate = memmem::find(hdr, b"/FlateDecode").is_some()
            || memmem::find(hdr, b"/Fl ").is_some()
            || memmem::find(hdr, b"/Fl]").is_some()
            || memmem::find(hdr, b"/Fl/").is_some();
        if !is_flate {
            continue;
        }
        // Skip raster image pixel streams for performance
        if memmem::find(hdr, b"/Subtype /Image").is_some()
            || memmem::find(hdr, b"/Subtype/Image").is_some()
        {
            continue;
        }
        let is_embedded_file = memmem::find(hdr, b"/EmbeddedFile").is_some();

        let max_stream_end = body_start.saturating_add(MAX_MEMBER_BYTES).min(scan_end);
        let Some(rem_buf) = data.get(body_start..max_stream_end) else {
            continue;
        };
        let Some(end_rel) = memmem::find(rem_buf, b"endstream") else {
            continue;
        };
        let mut raw_stream = rem_buf.get(..end_rel).unwrap_or(&[]);
        while raw_stream.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
            raw_stream = raw_stream.get(..raw_stream.len() - 1).unwrap_or(&[]);
        }
        search = body_start + end_rel + 9;
        if raw_stream.len() < 8 {
            continue;
        }

        let cap = MAX_MEMBER_BYTES.min(state.remaining_bytes());
        if cap == 0 {
            break;
        }
        inflated_cnt += 1;
        let (out, lim) = safe_decompress_stream_bounded(raw_stream, Codec::Zlib, cap);
        if let Some(l) = lim {
            state.add_limit(l);
        }
        if let Some(dec) = out.filter(|d| d.len() >= 16) {
            let tag = if is_embedded_file {
                format!("{vprefix}!pdf_embedded_flate@{body_start}")
            } else {
                format!("{vprefix}!pdf_flate@{body_start}")
            };
            state.add_view(tag.clone(), &dec);
            if looks_like_container(&dec, "") {
                inspect_recursive(&dec, &tag, 1, state);
            }
        }
    }
}

fn find_png_logical_end(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return None;
    }
    let mut pos = 8usize;
    let n = data.len();
    let mut steps = 0usize;
    while pos + 12 <= n && steps < 4096 {
        let len = read_u32_be(data, pos)? as usize;
        let ctype = data.get(pos + 4..pos + 8)?;
        let chunk_end = pos.checked_add(12)?.checked_add(len)?;
        if ctype == b"IEND" {
            return Some(chunk_end.min(n));
        }
        if chunk_end <= pos || chunk_end > n {
            break;
        }
        pos = chunk_end;
        steps += 1;
    }
    if let Some(rel) = data.get(8..).and_then(|s| memmem::find(s, b"IEND")) {
        let end = 8 + rel + 8;
        if end <= n {
            return Some(end);
        }
    }
    None
}

fn check_outer_masquerades_and_polyglots(
    path: &Path,
    data: &[u8],
    vprefix: &str,
    state: &mut ScanState,
) -> (bool, HashSet<usize>) {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default();
    let mut zip_handled = false;
    let mut carved_offsets = HashSet::new();

    // 1. Extension-vs-Magic Masquerade at offset 0
    if DOC_IMAGE_EXTS.contains(&ext.as_str()) {
        if is_valid_elf_at(data, 0) {
            state.add_signal(
                "polyglot.ext_magic_masquerade",
                7.5,
                format!("ELF executable masquerading with document/image extension '{ext}'"),
            );
        } else if data.starts_with(b"#!") && data.len() >= 8 {
            let head = data.get(..data.len().min(64)).unwrap_or(data);
            let first_line = head.split(|&b| b == b'\n').next().unwrap_or(head);
            if memmem::find(first_line, b"/bin/").is_some()
                || memmem::find(first_line, b"/usr/").is_some()
                || memmem::find(first_line, b"env ").is_some()
            {
                state.add_signal(
                    "polyglot.ext_magic_masquerade",
                    6.5,
                    format!("Executable shebang script masquerading with extension '{ext}'"),
                );
            }
        } else if is_valid_wasm_at(data, 0) {
            state.add_signal(
                "polyglot.ext_magic_masquerade",
                7.0,
                format!("WebAssembly binary masquerading with extension '{ext}'"),
            );
        } else if is_valid_jvm_class_at(data, 0) {
            state.add_signal(
                "polyglot.ext_magic_masquerade",
                7.0,
                format!("JVM class bytecode masquerading with extension '{ext}'"),
            );
        } else if is_valid_lua_bytecode_at(data, 0) {
            state.add_signal(
                "polyglot.ext_magic_masquerade",
                7.0,
                format!("Lua bytecode masquerading with extension '{ext}'"),
            );
        }
    }

    // 2. PNG Outer Carrier: Ancillary Chunk Walker + Trailing Overlay after IEND
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        inspect_png_ancillary_chunks(data, vprefix, state);
        if let Some(iend_end) = find_png_logical_end(data) {
            if let Some(overlay) = data.get(iend_end..).filter(|s| !s.is_empty()) {
                if let Some(elf_rel) = memmem::find(overlay, b"\x7fELF") {
                    if is_valid_elf_at(overlay, elf_rel) {
                        let abs_off = iend_end + elf_rel;
                        carved_offsets.insert(abs_off);
                        state.add_signal(
                            "polyglot.png_trailing_elf",
                            8.5,
                            format!("PNG image carries trailing ELF binary after IEND at offset {abs_off}"),
                        );
                        let end = abs_off.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                        if let Some(view_slice) = data.get(abs_off..end) {
                            state.add_view(format!("{vprefix}!png_overlay_elf@{abs_off}"), view_slice);
                        }
                    }
                } else if let Some(pk_rel) = memmem::find(overlay, b"PK\x03\x04") {
                    if find_zip_eocd(data).is_some() {
                        let abs_off = iend_end + pk_rel;
                        carved_offsets.insert(abs_off);
                        state.add_signal(
                            "polyglot.png_trailing_zip",
                            7.5,
                            format!("PNG image carries appended ZIP archive after IEND at offset {abs_off}"),
                        );
                        zip_handled = inspect_zip_bytes(data, vprefix, 1, state, Some(path), true);
                    }
                } else if is_valid_tar_header(overlay) {
                    // Wave 2 #8: PNG + trailing POSIX ustar TAR archive!
                    carved_offsets.insert(iend_end);
                    state.add_signal(
                        "polyglot.png_trailing_tar",
                        7.5,
                        format!("PNG image carries trailing POSIX ustar TAR archive after IEND at offset {iend_end}"),
                    );
                    inspect_tar_bytes(overlay, &format!("{vprefix}!png_overlay_tar@{iend_end}"), 1, state);
                } else if overlay.len() >= 16
                    && (overlay.starts_with(b"#!")
                        || is_valid_gzip_at(overlay, 0)
                        || is_valid_bz2_at(overlay, 0)
                        || is_valid_xz_at(overlay, 0))
                {
                    carved_offsets.insert(iend_end);
                    state.add_signal(
                        "polyglot.png_trailing_overlay",
                        6.5,
                        format!("PNG image carries executable/compressed trailing overlay at offset {iend_end}"),
                    );
                    let tag = format!("{vprefix}!png_overlay@{iend_end}");
                    state.add_view(tag.clone(), overlay);
                    if looks_like_container(overlay, "") {
                        inspect_recursive(overlay, &tag, 1, state);
                    }
                }
            }
        }
    }

    // 3. JPEG Outer Carrier + Trailing Overlay after EOI (FF D9)
    if data.starts_with(b"\xff\xd8\xff") && data.len() > 32 {
        if let Some(eoi) = memmem::rfind(data, b"\xff\xd9") {
            if eoi + 18 <= data.len() {
                if let Some(overlay) = data.get(eoi + 2..) {
                    if let Some(elf_rel) = memmem::find(overlay, b"\x7fELF") {
                        if is_valid_elf_at(overlay, elf_rel) {
                            let abs_off = eoi + 2 + elf_rel;
                            carved_offsets.insert(abs_off);
                            state.add_signal(
                                "polyglot.jpeg_trailing_elf",
                                8.5,
                                format!("JPEG image carries trailing ELF binary after EOI at offset {abs_off}"),
                            );
                            if let Some(view_slice) = data.get(abs_off..) {
                                state.add_view(format!("{vprefix}!jpeg_overlay_elf@{abs_off}"), view_slice);
                            }
                        }
                    } else if let Some(pk_rel) = memmem::find(overlay, b"PK\x03\x04") {
                        if find_zip_eocd(data).is_some() {
                            let abs_off = eoi + 2 + pk_rel;
                            carved_offsets.insert(abs_off);
                            state.add_signal(
                                "polyglot.jpeg_trailing_zip",
                                7.5,
                                format!("JPEG image carries appended ZIP archive after EOI at offset {abs_off}"),
                            );
                            zip_handled = inspect_zip_bytes(data, vprefix, 1, state, Some(path), true);
                        }
                    }
                }
            }
        }
    }

    // 4. PDF Outer Carrier: Embedded /FlateDecode Streams + Appended/Embedded ZIP or ELF
    if data.starts_with(b"%PDF-") && data.len() > 16 {
        inspect_pdf_flate_streams(data, vprefix, state);
        let eof_pos = memmem::rfind(data, b"%%EOF");
        let scan_end = data.len().min(MAX_CARVE_SCAN_BYTES);
        if let Some(pdf_body) = data.get(5..scan_end) {
            if let Some(pk_rel) = memmem::find(pdf_body, b"PK\x03\x04") {
                let pk_pos = 5 + pk_rel;
                let has_eocd = find_zip_eocd(data).is_some();
                // Validate LFH structure if EOCD was stripped or pushed far out
                let valid_lfh = pk_pos + 30 <= data.len()
                    && read_u16_le(data, pk_pos + 26).is_some_and(|nl| nl > 0 && nl < 260);
                if has_eocd || valid_lfh {
                    carved_offsets.insert(pk_pos);
                    let where_str = if eof_pos.is_some_and(|ep| pk_pos > ep) {
                        "after %%EOF"
                    } else {
                        "embedded"
                    };
                    state.add_signal(
                        "polyglot.pdf_appended_zip",
                        7.5,
                        format!("PDF document contains {where_str} ZIP archive at offset {pk_pos}"),
                    );
                    zip_handled = inspect_zip_bytes(data, vprefix, 1, state, Some(path), true);
                }
            }
            if let Some(elf_rel) = memmem::find(pdf_body, b"\x7fELF") {
                let elf_pos = 5 + elf_rel;
                if is_valid_elf_at(data, elf_pos) {
                    carved_offsets.insert(elf_pos);
                    state.add_signal(
                        "polyglot.pdf_embedded_elf",
                        8.5,
                        format!("PDF document contains embedded ELF binary at offset {elf_pos}"),
                    );
                    if let Some(view_slice) = data.get(elf_pos..) {
                        state.add_view(format!("{vprefix}!pdf_carved_elf@{elf_pos}"), view_slice);
                    }
                }
            }
        }
    }

    // 5. Shell Script (`#!`) Embedding ELF (Makeself / SFX Pattern)
    if data.starts_with(b"#!") {
        let scan_end = data.len().min(MAX_CARVE_SCAN_BYTES);
        let mut search = 2usize;
        while search < scan_end {
            let Some(window) = data.get(search..scan_end) else {
                break;
            };
            let Some(rel) = memmem::find(window, b"\x7fELF") else {
                break;
            };
            let elf_pos = search + rel;
            search = elf_pos + 4;
            if is_valid_elf_at(data, elf_pos) {
                carved_offsets.insert(elf_pos);
                let end = elf_pos.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                if let Some(view_slice) = data.get(elf_pos..end) {
                    state.add_view(format!("{vprefix}!shell_carved_elf@{elf_pos}"), view_slice);
                }
                let stub = data.get(..elf_pos.min(16384)).unwrap_or(&[]);
                let stub_low: Vec<u8> = stub.iter().map(|b| b.to_ascii_lowercase()).collect();
                let mut hits = Vec::new();
                for &m in MAKESELF_MARKERS {
                    if memmem::find(&stub_low, m).is_some() {
                        hits.push(String::from_utf8_lossy(m).into_owned());
                    }
                }
                if hits.len() >= 2
                    || memmem::find(&stub_low, b"tail").is_some()
                    || memmem::find(&stub_low, b"dd ").is_some()
                    || memmem::find(&stub_low, b"/tmp").is_some()
                {
                    state.add_signal(
                        "polyglot.shell_wrapped_elf",
                        7.5,
                        format!(
                            "Shell script embeds ELF binary at offset {elf_pos} (stub markers: {})",
                            hits.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
                        ),
                    );
                } else {
                    state.add_signal(
                        "polyglot.embedded_elf",
                        5.5,
                        format!("Shell script embeds ELF binary at offset {elf_pos}"),
                    );
                }
                break;
            }
        }
    }

    // 6. GIF87a / GIF89a Polyglot (Comment Extension 0x21 0xFE + Post-Trailer 0x3B)
    if (data.starts_with(b"GIF89a") || data.starts_with(b"GIF87a"))
        && inspect_gif_polyglot(data, vprefix, state, &mut carved_offsets)
    {
        zip_handled = true;
    }

    // 7. Triple Polyglot: ELF Trailing Overlay beyond elf_end (ZIP with 72KiB+ tailpad, TAR, GZIP, XZ, BZ2, scripts)
    // Zero cost on normal /usr/bin ELFs because elf_end == data.len()!
    if data.starts_with(b"\x7fELF") {
        if let Some(elf_end) = compute_elf_logical_end(data) {
            if let Some(overlay) = data.get(elf_end..).filter(|o| o.len() >= 16) {
                let ov_scan = overlay
                    .get(..overlay.len().min(MAX_CARVE_SCAN_BYTES))
                    .unwrap_or(overlay);
                // Skip structurally verified PyInstaller MEI CArchive overlays (handled natively by Stage 3 MEI TOC extractor)
                let is_pyinstaller = is_verified_pyinstaller_mei(data, elf_end);
                if !is_pyinstaller {
                    // Carve any non-zero trailing payload appended past a SquashFS 4.0 image
                    // (including non-zero bytes hidden inside the <= 4096 B alignment slack, RV-B-10).
                    if let Some(sq_used_u64) = validate_squashfs_superblock(overlay) {
                        if let Ok(sq_used) = usize::try_from(sq_used_u64) {
                            if let Some(slack) = overlay.get(sq_used..) {
                                if let Some(rel_nz) = slack.iter().position(|&b| b != 0) {
                                    let trail_off = sq_used.saturating_add(rel_nz);
                                    if let Some(trail) =
                                        overlay.get(trail_off..).filter(|t| !t.is_empty())
                                    {
                                        let abs_off = elf_end.saturating_add(trail_off);
                                        carved_offsets.insert(abs_off);
                                        state.add_signal(
                                            "polyglot.elf_squashfs_trailing_overlay",
                                            7.5,
                                            format!(
                                                "ELF SquashFS trailer carries {} B trailing payload past bytes_used ({sq_used}) at offset {abs_off}",
                                                trail.len()
                                            ),
                                        );
                                        let vname = format!("{vprefix}!squashfs_trailing@{abs_off}");
                                        state.add_view(vname.clone(), trail);
                                        if looks_like_container(trail, "") {
                                            inspect_recursive(trail, &vname, 1, state);
                                        }
                                    }
                                }
                            }
                        }
                    } else if (overlay.starts_with(b"hsqs") || overlay.starts_with(b"sqsh"))
                        && overlay.len() > 96
                    {
                        // Unverified / forged SquashFS superblock prefix: carve bytes after 96B header
                        // if they begin with an embedded ELF, script, or container.
                        if let Some(after_hdr) = overlay.get(96..) {
                            let abs_off = elf_end.saturating_add(96);
                            let after_head =
                                after_hdr.get(..after_hdr.len().min(4096)).unwrap_or(after_hdr);
                            if is_valid_elf_at(after_hdr, 0)
                                || after_hdr.starts_with(b"#!")
                                || memmem::find(after_head, b"<?php").is_some()
                                || memmem::find(after_head, b"<script").is_some()
                                || looks_like_container(after_hdr, "")
                            {
                                carved_offsets.insert(abs_off);
                                state.add_signal(
                                    "polyglot.elf_forged_squashfs_overlay",
                                    7.5,
                                    format!(
                                        "ELF carries forged SquashFS header hiding trailing payload at offset {abs_off}"
                                    ),
                                );
                                let vname = format!("{vprefix}!forged_squashfs@{abs_off}");
                                state.add_view(vname.clone(), after_hdr);
                                if looks_like_container(after_hdr, "") {
                                    inspect_recursive(after_hdr, &vname, 1, state);
                                }
                            }
                        }
                    }

                    let ov_head = ov_scan.get(..ov_scan.len().min(4096)).unwrap_or(ov_scan);
                    if let Some(pk_rel) = memmem::find(ov_scan, b"PK\x03\x04") {
                        let pk_pos = elf_end + pk_rel;
                        let valid_lfh = pk_pos + 30 <= data.len()
                            && read_u16_le(data, pk_pos + 26).is_some_and(|nl| nl > 0 && nl < 260);
                        if valid_lfh || find_zip_eocd(overlay).is_some() {
                            carved_offsets.insert(pk_pos);
                            state.add_signal(
                                "polyglot.elf_trailing_zip",
                                8.0,
                                format!("ELF executable carries appended ZIP archive in trailing overlay at offset {pk_pos}"),
                            );
                            zip_handled = inspect_zip_bytes(overlay, &format!("{vprefix}!elf_overlay@{elf_end}"), 1, state, Some(path), true);
                        }
                    } else if is_valid_tar_header(overlay) {
                        carved_offsets.insert(elf_end);
                        state.add_signal(
                            "polyglot.elf_trailing_tar",
                            7.5,
                            format!("ELF executable carries trailing TAR archive at offset {elf_end}"),
                        );
                        inspect_tar_bytes(overlay, &format!("{vprefix}!elf_overlay_tar@{elf_end}"), 1, state);
                    } else if is_valid_gzip_at(overlay, 0)
                        || is_valid_xz_at(overlay, 0)
                        || is_valid_bz2_at(overlay, 0)
                        || overlay.starts_with(b"!<arch>\n")
                        || is_cpio_newc_at(overlay, 0)
                    {
                        carved_offsets.insert(elf_end);
                        state.add_signal(
                            "polyglot.elf_trailing_container",
                            7.5,
                            format!("ELF executable carries trailing compressed/archive container at offset {elf_end}"),
                        );
                        inspect_recursive(overlay, &format!("{vprefix}!elf_overlay@{elf_end}"), 1, state);
                    } else if overlay.starts_with(b"#!")
                        || memmem::find(ov_head, b"<?php").is_some()
                        || memmem::find(ov_head, b"<script").is_some()
                    {
                        carved_offsets.insert(elf_end);
                        state.add_signal(
                            "polyglot.elf_trailing_script",
                            7.5,
                            format!("ELF executable carries trailing script payload at offset {elf_end}"),
                        );
                        state.add_view(format!("{vprefix}!elf_overlay_script@{elf_end}"), overlay);
                    }
                }
            }
        }
    }

    (zip_handled, carved_offsets)
}

// ---------------------------------------------------------------------------
// Single-Pass SIMD Aho-Corasick Multi-Offset Carver (Zero-Unsafe, Carve-Storm Budgeted)
// ---------------------------------------------------------------------------
fn carve_non_zero_magics(
    data: &[u8],
    vprefix: &str,
    depth: usize,
    state: &mut ScanState,
    already_carved: &mut HashSet<usize>,
    is_root_elf: bool,
) {
    let scan_len = data.len().min(MAX_CARVE_SCAN_BYTES);
    if scan_len < 16 || is_root_elf {
        return;
    }
    let Some(slice) = data.get(..scan_len) else {
        return;
    };
    let ac = &finders().ac;
    let mut skip_until = 1usize;
    let prev_suppress = state.suppress_limits;
    state.suppress_limits = true;

    for mat in ac.find_iter(slice) {
        if state.carved_objects >= MAX_CARVED_OBJECTS {
            break;
        }
        let idx = mat.start();
        if idx < skip_until || already_carved.contains(&idx) {
            continue;
        }
        match mat.pattern().as_usize() {
            0 if idx >= 4 && is_valid_elf_at(data, idx) => {
                // Embedded ELF
                already_carved.insert(idx);
                state.carved_objects += 1;
                state.add_signal(
                    "carve.embedded_elf",
                    6.5,
                    format!("Embedded ELF binary carved at non-zero offset {idx}"),
                );
                let end = idx.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                if let Some(view_slice) = data.get(idx..end) {
                    state.add_view(format!("{vprefix}!carved_elf@{idx}"), view_slice);
                }
                skip_until = idx + 52;
            }
            1 => {
                // Embedded WebAssembly
                already_carved.insert(idx);
                state.carved_objects += 1;
                state.add_signal(
                    "carve.embedded_wasm",
                    5.5,
                    format!("Embedded WASM module carved at offset {idx}"),
                );
                let end = idx.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                if let Some(view_slice) = data.get(idx..end) {
                    state.add_view(format!("{vprefix}!carved_wasm@{idx}"), view_slice);
                }
                skip_until = idx + 8;
            }
            2 if is_valid_jvm_class_at(data, idx) => {
                // Embedded JVM .class
                already_carved.insert(idx);
                state.carved_objects += 1;
                state.add_signal(
                    "carve.embedded_jvm_class",
                    5.0,
                    format!("Embedded JVM class carved at offset {idx}"),
                );
                let end = idx.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                if let Some(view_slice) = data.get(idx..end) {
                    state.add_view(format!("{vprefix}!carved_class@{idx}"), view_slice);
                }
                skip_until = idx + 10;
            }
            3 if is_valid_lua_bytecode_at(data, idx) => {
                // Embedded Lua bytecode
                already_carved.insert(idx);
                state.carved_objects += 1;
                state.add_signal(
                    "carve.embedded_luac",
                    5.0,
                    format!("Embedded Lua bytecode carved at offset {idx}"),
                );
                let end = idx.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                if let Some(view_slice) = data.get(idx..end) {
                    state.add_view(format!("{vprefix}!carved_luac@{idx}"), view_slice);
                }
                skip_until = idx + 12;
            }
            4 => {
                // Embedded GZIP (probe-budgeted + RFC 1952 XFL/OS sanity check)
                if depth + 1 >= MAX_RECURSION_DEPTH || state.failed_gzip_probes >= MAX_FAILED_GZIP_PROBES {
                    continue;
                }
                if !is_valid_gzip_at(data, idx) {
                    continue;
                }
                let (Some(&xfl), Some(&os_id)) = (data.get(idx + 8), data.get(idx + 9)) else {
                    continue;
                };
                if !matches!(xfl, 0 | 2 | 4) || (os_id > 13 && os_id != 255) {
                    continue;
                }
                let cap = MAX_MEMBER_BYTES.min(state.remaining_bytes());
                if cap == 0 {
                    continue;
                }
                let end = idx.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                let Some(gz_slice) = data.get(idx..end) else {
                    continue;
                };
                let (out, lim) = safe_decompress_stream_bounded(gz_slice, Codec::Gzip, cap);
                if let Some(l) = lim {
                    state.add_limit(l);
                }
                if let Some(decompressed) = out {
                    if decompressed.len() >= 16 {
                        already_carved.insert(idx);
                        state.carved_objects += 1;
                        let sub_vname = format!("{vprefix}!carved_gzip@{idx}");
                        state.add_member(sub_vname, &decompressed, "", depth + 1);
                        continue;
                    }
                }
                state.failed_gzip_probes += 1;
            }
            5 if depth + 1 < MAX_RECURSION_DEPTH && is_valid_xz_at(data, idx) => {
                // Embedded XZ
                let end = idx.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                if let Some(xz_slice) = data.get(idx..end) {
                    if inspect_xz_bytes(xz_slice, &format!("{vprefix}!carved_xz@{idx}"), depth + 1, state) {
                        already_carved.insert(idx);
                        state.carved_objects += 1;
                    }
                }
            }
            6 if depth + 1 < MAX_RECURSION_DEPTH => {
                // A speculative marker alone does not establish an embedded ar file.
                if data.get(idx + 66..idx + 68) != Some(b"`\n") {
                    continue;
                }
                // Embedded AR archive
                let end = idx.saturating_add(MAX_MEMBER_BYTES * 2).min(data.len());
                if let Some(ar_slice) = data.get(idx..end) {
                    if inspect_ar_bytes(ar_slice, &format!("{vprefix}!carved_ar@{idx}"), depth + 1, state) {
                        already_carved.insert(idx);
                        state.carved_objects += 1;
                    }
                }
            }
            7 | 8 if depth + 1 < MAX_RECURSION_DEPTH && idx + 110 <= data.len() => {
                // Embedded CPIO archive
                let end = idx.saturating_add(MAX_MEMBER_BYTES * 2).min(data.len());
                if let Some(cpio_slice) = data.get(idx..end) {
                    if inspect_cpio_bytes(cpio_slice, &format!("{vprefix}!carved_cpio@{idx}"), depth + 1, state) {
                        already_carved.insert(idx);
                        state.carved_objects += 1;
                        skip_until = idx + 110;
                    }
                }
            }
            9 | 10 if depth + 1 < MAX_RECURSION_DEPTH && idx >= 257 => {
                // Embedded POSIX/GNU TAR (`ustar` sits at offset 257 inside a 512-byte TAR header!)
                let tar_start = idx - 257;
                if let Some(tar_slice) = data.get(tar_start..) {
                    if !already_carved.contains(&tar_start) && plausible_embedded_tar(tar_slice) {
                        already_carved.insert(tar_start);
                        state.carved_objects += 1;
                        inspect_tar_bytes(
                            tar_slice,
                            &format!("{vprefix}!carved_tar@{tar_start}"),
                            depth + 1,
                            state,
                        );
                        skip_until = tar_start + 512;
                    }
                }
            }
            11 if depth + 1 < MAX_RECURSION_DEPTH && is_valid_zstd_at(data, idx) => {
                // Embedded Zstandard frame
                let end = idx.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                if let Some(zst_slice) = data.get(idx..end) {
                    if inspect_zstd_bytes(zst_slice, &format!("{vprefix}!carved_zstd@{idx}"), depth + 1, state) {
                        already_carved.insert(idx);
                        state.carved_objects += 1;
                    }
                }
            }
            _ => {}
        }
    }
    state.suppress_limits = prev_suppress;
}

fn inspect_recursive(data: &[u8], vprefix: &str, depth: usize, state: &mut ScanState) {
    if depth >= MAX_RECURSION_DEPTH {
        state.add_limit(format!("archive:max_depth_reached:{MAX_RECURSION_DEPTH}"));
        return;
    }
    if interrupted_header(data) {
        state.add_limit("archive:header_unverified".to_string());
        return;
    }
    if data.len() < 4 {
        return;
    }
    if data.starts_with(b"PK\x03\x04") || find_zip_eocd(data).is_some() {
        inspect_zip_bytes(data, vprefix, depth, state, None, true);
        return;
    }
    if data.starts_with(b"\x1f\x8b\x08") {
        let cap = MAX_MEMBER_BYTES.min(state.remaining_bytes());
        if cap == 0 {
            state.add_limit(format!("budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}"));
            return;
        }
        let (out, lim) = safe_decompress_stream_bounded(data, Codec::Gzip, cap);
        if let Some(l) = lim {
            state.add_limit(l);
        }
        if let Some(decompressed) = out {
            let sub_vname = format!("{vprefix}!gzip");
            inspect_decoded(&decompressed, sub_vname, depth + 1, state);
        }
        return;
    }
    if is_valid_xz_at(data, 0) {
        inspect_xz_bytes(data, vprefix, depth, state);
        return;
    }
    if is_valid_bz2_at(data, 0) {
        inspect_bz2_bytes(data, vprefix, depth, state);
        return;
    }
    if is_valid_zstd_at(data, 0) {
        inspect_zstd_bytes(data, vprefix, depth, state);
        return;
    }
    if data.starts_with(b"!<arch>\n") {
        inspect_ar_bytes(data, vprefix, depth, state);
        return;
    }
    if is_cpio_newc_at(data, 0) {
        inspect_cpio_bytes(data, vprefix, depth, state);
        return;
    }
    if is_valid_tar_header(data) {
        inspect_tar_bytes(data, vprefix, depth, state);
    }
}

/// Public entry point for Stage 0.
pub fn inspect_containers_and_carve(path: &Path, data: &[u8]) -> Stage0Result {
    let mut state = ScanState::new();
    if interrupted_header(data) {
        state.add_limit("archive:header_unverified".to_string());
    }
    if data.len() < 4 {
        return Stage0Result {
            limits: state.limits,
            ..Stage0Result::default()
        };
    }

    let root_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("root");
    let is_root_elf = data.starts_with(b"\x7fELF");

    // 1. Masquerades & Outer Polyglots (including GIF89a & ELF trailing overlays!)
    let (zip_handled, mut carved_offsets) =
        check_outer_masquerades_and_polyglots(path, data, root_name, &mut state);

    // 2. Primary Container Dispatch at offset 0 (or prefixed ZIP)
    let mut root_container_parsed = false;
    if !zip_handled && !is_root_elf {
        if data.starts_with(b"PK\x03\x04") {
            inspect_zip_bytes(data, root_name, 0, &mut state, Some(path), false);
            root_container_parsed = true;
        } else if data.starts_with(b"\x1f\x8b\x08") {
            let cap = MAX_MEMBER_BYTES.min(state.remaining_bytes());
            let (out, lim) = safe_decompress_stream_bounded(data, Codec::Gzip, cap);
            if let Some(l) = lim {
                state.add_limit(l);
            }
            if let Some(decompressed) = out {
                let sub_vname = format!("{root_name}!gzip");
                inspect_decoded(&decompressed, sub_vname, 1, &mut state);
            }
            root_container_parsed = true;
        } else if is_valid_xz_at(data, 0) {
            inspect_xz_bytes(data, root_name, 0, &mut state);
            root_container_parsed = true;
        } else if is_valid_bz2_at(data, 0) {
            inspect_bz2_bytes(data, root_name, 0, &mut state);
            root_container_parsed = true;
        } else if is_valid_zstd_at(data, 0) {
            inspect_zstd_bytes(data, root_name, 0, &mut state);
            root_container_parsed = true;
        } else if data.starts_with(b"!<arch>\n") {
            inspect_ar_bytes(data, root_name, 0, &mut state);
            root_container_parsed = true;
        } else if is_cpio_newc_at(data, 0) {
            inspect_cpio_bytes(data, root_name, 0, &mut state);
            root_container_parsed = true;
        } else if is_valid_tar_header(data) {
            inspect_tar_bytes(data, root_name, 0, &mut state);
            root_container_parsed = true;
        } else if data
            .get(..data.len().min(65536))
            .is_some_and(|s| memmem::find(s, b"PK\x03\x04").is_some())
            && find_zip_eocd(data).is_some()
        {
            inspect_zip_bytes(data, root_name, 0, &mut state, Some(path), false);
            root_container_parsed = true;
        }
    }

    // 3. Multi-offset carving (skipped for root ELF executables & clean root ar/cpio/xz/bz2)
    if !root_container_parsed || !state.limits.is_empty() {
        carve_non_zero_magics(
            data,
            root_name,
            0,
            &mut state,
            &mut carved_offsets,
            is_root_elf,
        );
    }

    // Deduplicate signals preserving order
    let mut best_sigs: HashMap<String, (f64, String)> = HashMap::new();
    for (code, sev, det) in state.signals {
        best_sigs
            .entry(code)
            .and_modify(|e| {
                if sev > e.0 {
                    *e = (sev, det.clone());
                }
            })
            .or_insert((sev, det));
    }
    let signals = best_sigs
        .into_iter()
        .map(|(c, (s, d))| (c, s, d))
        .collect();

    Stage0Result {
        signals,
        extracted_views: state.extracted_views,
        limits: state.limits,
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    #[test]
    fn empty_zip_member_does_not_absorb_the_next_record() {
        let mut state = ScanState::new();
        let mut entry = ZipEntry {
            name: "empty".into(),
            flags: 0,
            method: 0,
            comp_size: 0,
            uncomp_size: 0,
            lfh_offset: 0,
            central_pos: None,
            data_offset: Some(0),
        };
        assert!(decompress_zip_entry(b"next", &entry, 0, &mut state).is_none());
        assert!(state.limits.is_empty());
        entry.comp_size = 4;
        entry.uncomp_size = 4;
        assert!(decompress_zip_entry(b"cut", &entry, 0, &mut state).is_none());
        assert_eq!(state.limits, ["archive:zip_member_oob"]);
        entry.method = 8;
        assert!(decompress_zip_entry(b"\xff\xff\xff\xff", &entry, 0, &mut state).is_none());
        assert!(state.limits.iter().any(|s| s == "archive:decode_failed:zip"));
    }

    #[test]
    fn plain_member_budget_counts_partial_and_omitted_data() {
        let mut state = ScanState::new();
        state.total_extracted = MAX_TOTAL_EXTRACTED - 4;
        inspect_plain_members(
            b"12345!",
            "root",
            "tar",
            0,
            &mut state,
            vec![("hello.txt".into(), 0, 5), ("more.txt".into(), 5, 6)],
        );
        assert_eq!(state.remaining_bytes(), 0);
        assert_eq!(state.extracted_views, [("root!tar:hello.txt".into(), b"1234".to_vec())]);
        assert_eq!(state.limits, ["archive:member_size_capped:4", "budget:max_total_extracted:4194304"]);
    }

    #[test]
    fn duplicate_views_are_charged_once_per_read() {
        let mut state = ScanState::new();
        state.total_extracted = MAX_TOTAL_EXTRACTED - 8;
        assert!(state.add_view("first".into(), b"note"));
        assert!(!state.add_view("second".into(), b"note"));
        assert_eq!(state.remaining_bytes(), 0);
        assert_eq!(state.extracted_views.len(), 1);
        assert!(state.limits.is_empty());
        assert!(!state.add_view("last".into(), b"more"));
        assert_eq!(state.limits, ["budget:max_total_extracted:4194304"]);
    }

    #[test]
    fn revisit_nested_members_only_with_more_depth() -> std::io::Result<()> {
        use std::io::Write;
        let gzip = |data: &[u8]| -> std::io::Result<Vec<u8>> {
            let mut writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            writer.write_all(data)?;
            writer.finish()
        };
        let inner = gzip(b"note")?;
        let outer = gzip(&inner)?;
        let mut state = ScanState::new();
        for depth in [MAX_RECURSION_DEPTH - 2, 0, 1] {
            inspect_plain_members(
                &outer,
                "root",
                "tar",
                depth,
                &mut state,
                vec![("example.gz".into(), 0, outer.len())],
            );
        }
        assert!(state.extracted_views.iter().any(|(_, data)| data == b"note"));
        assert_eq!(state.extracted_views.len(), 3);
        // Each outer member was read, two visits expanded it. Only the
        // shallower second visit could reach the note in the inner gzip.
        assert_eq!(state.total_extracted, 3 * outer.len() + 2 * inner.len() + 4);
        Ok(())
    }

    #[test]
    fn gzip_checks_the_trailer_at_the_exact_limit() -> std::io::Result<()> {
        use std::io::Write;
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(b"hello")?;
        let mut encoded = gzip.finish()?;
        let decode = |data: &[u8]| safe_decompress_stream_bounded(data, Codec::Gzip, 5);
        assert_eq!(decode(&encoded), (Some(b"hello".to_vec()), None));
        encoded.pop();
        assert_eq!(
            decode(&encoded),
            (Some(b"hello".to_vec()), Some("archive:decode_failed:gzip".into()))
        );
        Ok(())
    }

    fn make_tar_header(name: &str, typeflag: u8, size: usize) -> [u8; 512] {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        let nlen = nb.len().min(100);
        if let (Some(dst), Some(src)) = (hdr.get_mut(..nlen), nb.get(..nlen)) {
            dst.copy_from_slice(src);
        }
        if let Some(dst) = hdr.get_mut(100..108) {
            dst.copy_from_slice(b"0000644\0");
        }
        if let Some(dst) = hdr.get_mut(108..116) {
            dst.copy_from_slice(b"0000000\0");
        }
        if let Some(dst) = hdr.get_mut(116..124) {
            dst.copy_from_slice(b"0000000\0");
        }
        let sz_oct = format!("{size:011o}\0");
        if let Some(dst) = hdr.get_mut(124..136) {
            dst.copy_from_slice(sz_oct.as_bytes());
        }
        if let Some(dst) = hdr.get_mut(136..148) {
            dst.copy_from_slice(b"00000000000\0");
        }
        if let Some(dst) = hdr.get_mut(148..156) {
            dst.fill(b' ');
        }
        if let Some(slot) = hdr.get_mut(156) {
            *slot = typeflag;
        }
        if let Some(dst) = hdr.get_mut(257..265) {
            dst.copy_from_slice(b"ustar\x0000");
        }
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let chk = format!("{sum:06o}\0 ");
        if let Some(dst) = hdr.get_mut(148..156) {
            dst.copy_from_slice(chk.as_bytes());
        }
        hdr
    }

    fn append_tar_record(out: &mut Vec<u8>, name: &str, typeflag: u8, payload: &[u8]) {
        out.extend_from_slice(&make_tar_header(name, typeflag, payload.len()));
        out.extend_from_slice(payload);
        let rem = payload.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
    }

    fn pax_record(key: &str, val: &str) -> Vec<u8> {
        let body = format!(" {key}={val}\n");
        let mut digits = 1usize;
        loop {
            let total = digits + body.len();
            let s = total.to_string();
            if s.len() == digits {
                return format!("{s}{body}").into_bytes();
            }
            digits = s.len();
        }
    }

    #[test]
    fn tar_pax_path_traversal_and_malformed_size_fail_closed() {
        let mut tar = Vec::new();
        let pax = pax_record("path", "../../../etc/cron.d/safe_test_marker");
        append_tar_record(&mut tar, "PaxHeader/m", b'x', &pax);
        append_tar_record(&mut tar, "benign.txt", b'0', b"payload-data");
        tar.resize(tar.len() + 1024, 0);

        let mut state = ScanState::new();
        assert!(inspect_tar_bytes(&tar, "test.tar", 0, &mut state));
        assert!(
            state.signals.iter().any(|(c, _, _)| c == "archive.path_traversal"),
            "expected archive.path_traversal, got {:?}",
            state.signals
        );
        assert!(
            state.limits.iter().any(|l| l == "archive:path_traversal_rejected"),
            "expected path_traversal_rejected limit, got {:?}",
            state.limits
        );

        let mut bad_tar = Vec::new();
        let bad_pax = pax_record("size", "not_a_number");
        append_tar_record(&mut bad_tar, "PaxHeader/bad", b'x', &bad_pax);
        append_tar_record(&mut bad_tar, "a.txt", b'0', b"abc");
        bad_tar.resize(bad_tar.len() + 1024, 0);

        let mut bad_state = ScanState::new();
        assert!(inspect_tar_bytes(&bad_tar, "bad.tar", 0, &mut bad_state));
        assert!(
            bad_state.limits.iter().any(|l| l == "archive:tar_invalid_size"),
            "expected tar_invalid_size limit, got {:?}",
            bad_state.limits
        );
    }

    #[test]
    fn tar_gnu_longname_and_pax_long_cred_bundle_detected() {
        let long_prefix = "a/".repeat(60);
        let mut tar = Vec::new();
        let gnu_name = format!("{long_prefix}.ssh/id_rsa\0");
        append_tar_record(&mut tar, "././@LongLink", b'L', gnu_name.as_bytes());
        append_tar_record(&mut tar, "truncated_0", b'0', b"ssh-key-data");

        let pax_aws = pax_record("path", &format!("{long_prefix}.aws/credentials"));
        append_tar_record(&mut tar, "PaxHeader/1", b'x', &pax_aws);
        append_tar_record(&mut tar, "truncated_1", b'0', b"aws-key-data");

        let pax_kube = pax_record("path", &format!("{long_prefix}.kube/config"));
        append_tar_record(&mut tar, "PaxHeader/2", b'x', &pax_kube);
        append_tar_record(&mut tar, "truncated_2", b'0', b"kube-cfg-data");
        tar.resize(tar.len() + 1024, 0);

        let mut state = ScanState::new();
        assert!(inspect_tar_bytes(&tar, "creds.tar", 0, &mut state));
        assert!(
            state.signals.iter().any(|(c, _, _)| c == "archive.private_stores_v2"),
            "expected private_stores_v2 from GNU L + PAX x paths, got {:?}",
            state.signals
        );
    }
}
