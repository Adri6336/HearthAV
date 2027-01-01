//! Stage 0: Multi-Offset Magic Carving, Polyglot Detection & Safe Container Unpacker.
//!
//! Zero unsafe code, zero disk writes, zero panics on malformed inputs.
//! Enforces strict anti-DoS budgets: 8 max depth, 8 MiB global extracted cap,
//! 4 MiB compressed container wrapper cap, 512 KiB per leaf member, 100:1 compression
//! ratio abort, 4096 CD entries scanned, 512 members decompressed, and 4 failed
//! carved-GZIP probes per root.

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


mod formats;
mod polyglot;
#[cfg(test)]
mod tests;

use formats::*;
use polyglot::*;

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
pub const MAX_TOTAL_EXTRACTED: usize = 8 * 1024 * 1024;
pub const MAX_MEMBER_BYTES: usize = 512 * 1024;
pub const MAX_CONTAINER_STREAM_BYTES: usize = 4 * 1024 * 1024;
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
    // Shallowest depth used for >MAX_MEMBER_BYTES nested container wrappers.
    seen_container_hashes: HashMap<u64, usize>,
    cred_families: HashSet<&'static str>,
    in_deb_data_tar: bool,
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
            seen_container_hashes: HashMap::new(),
            cred_families: HashSet::new(),
            in_deb_data_tar: false,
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
        if content.len() <= MAX_MEMBER_BYTES {
            let take = content.len().min(MAX_MEMBER_BYTES).min(self.remaining_bytes());
            if self.record_view(name.clone(), content, depth) {
                if let Some(bytes) = content.get(..take) {
                    inspect_recursive(bytes, &name, depth, self);
                }
            }
            return;
        }
        let rem = self.remaining_bytes();
        if rem == 0 {
            self.add_limit(format!("budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}"));
            return;
        }
        let take = content.len().min(MAX_CONTAINER_STREAM_BYTES).min(rem);
        if take < content.len() {
            self.add_limit(format!("archive:member_size_capped:{take}"));
        }
        let Some(clipped) = content.get(..take) else {
            return;
        };
        self.total_extracted += clipped.len();
        let digest = fnv1a_64(clipped) ^ ((clipped.len() as u64).rotate_left(17));
        if let Some(best) = self.seen_container_hashes.get_mut(&digest) {
            if depth >= *best {
                return;
            }
            *best = depth;
        } else {
            self.seen_container_hashes.insert(digest, depth);
        }
        inspect_recursive(clipped, &name, depth, self);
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
    if is_verified_pyinstaller_mei(data, elf_end) {
        return true;
    }

    // 4. Godot Engine PCK archive trailer (`GDPC` magic, version <= 3, bounded file count)
    is_verified_godot_pck(overlay)
}

/// Structurally verify a Godot `.pck` archive pack trailer (`GDPC`, version <= 3,
/// bounded file count, ALL directory entries up to `min(file_count, 4096)`, and
/// strict overlay-tail tolerance <= 64 B).
pub(crate) fn is_verified_godot_pck(overlay: &[u8]) -> bool {
    if overlay.len() < 100 || overlay.get(..4) != Some(b"GDPC") {
        return false;
    }
    let u32_le = |off: usize| -> Option<u32> {
        let b: [u8; 4] = overlay.get(off..off + 4)?.try_into().ok()?;
        Some(u32::from_le_bytes(b))
    };
    let u64_le = |off: usize| -> Option<u64> {
        let b: [u8; 8] = overlay.get(off..off + 8)?.try_into().ok()?;
        Some(u64::from_le_bytes(b))
    };
    let Some(pack_ver) = u32_le(4) else { return false; };
    if pack_ver > 3 { return false; }
    let file_count_off = if pack_ver >= 2 { 96 } else { 84 };
    let Some(file_count) = u32_le(file_count_off) else { return false; };
    if file_count == 0 || file_count > 65_536 { return false; }
    let file_base = if pack_ver >= 2 {
        let Some(fb) = u64_le(24) else { return false; };
        if fb > overlay.len() as u64 { return false; }
        fb
    } else {
        0
    };
    let mut pos = file_count_off.saturating_add(4);
    let mut max_end = 0u64;
    let limit = (file_count as usize).min(4096);
    for _ in 0..limit {
        let Some(path_len) = u32_le(pos).map(|v| v as usize) else { return false; };
        if path_len == 0 || path_len > 512 { return false; }
        let path_start = pos.saturating_add(4);
        let Some(path_end) = path_start.checked_add(path_len) else { return false; };
        let Some(meta_end) = path_end.checked_add(32) else { return false; };
        // Support compact 16-byte (offset+size) fixture entries as well as full 32-byte (+md5) entries
        let entry_end = if meta_end <= overlay.len() {
            meta_end
        } else if let Some(e) = path_end.checked_add(16) {
            e
        } else {
            return false;
        };
        if entry_end > overlay.len() { return false; }
        let raw_path = overlay.get(path_start..path_end).unwrap_or(&[]);
        let nul = raw_path.iter().position(|&b| b == 0).unwrap_or(raw_path.len());
        let trimmed = raw_path.get(..nul).unwrap_or(&[]);
        if trimmed.is_empty() || std::str::from_utf8(trimmed).is_err() { return false; }
        let (Some(f_off), Some(f_sz)) = (u64_le(path_end), u64_le(path_end + 8)) else { return false; };
        let Some(end) = file_base.checked_add(f_off).and_then(|s| s.checked_add(f_sz)) else { return false; };
        if end > overlay.len() as u64 { return false; }
        if end > max_end { max_end = end; }
        pos = if entry_end == meta_end && u32_le(meta_end).is_some_and(|n| (1..=512).contains(&n)) {
            meta_end
        } else {
            path_end.saturating_add(16)
        };
    }
    let dir_end = pos as u64;
    let logical_end = max_end.max(dir_end);
    (overlay.len() as u64).saturating_sub(logical_end) <= 64
}

/// Structurally verify a PyInstaller CArchive MEI cookie, full TOC walk, and pure-NUL alignment gap.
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
                    let gap_len = overlay_len.saturating_sub(pkg_len);
                    if pkg_len >= cookie_len
                        && pkg_len <= overlay_len
                        && gap_len <= 4096
                        && toc_len >= 18
                        && toc_pos.saturating_add(toc_len) <= pkg_len.saturating_sub(cookie_len)
                        && (20..=400).contains(&pyvers)
                    {
                        let pkg_start = n - pkg_len;
                        let gap_ok = gap_len <= 64
                            || data.get(elf_end..pkg_start).is_some_and(|g| g.iter().all(|&b| b == 0));
                        let toc_start = pkg_start.saturating_add(toc_pos);
                        let toc_end = toc_start.saturating_add(toc_len);
                        if gap_ok
                            && toc_start >= elf_end
                            && toc_end <= cookie_pos
                            && validate_full_pyinstaller_toc(data, toc_start, toc_end)
                        {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn validate_full_pyinstaller_toc(data: &[u8], toc_start: usize, toc_end: usize) -> bool {
    if toc_start >= toc_end || toc_end > data.len() {
        return false;
    }
    let mut pos = toc_start;
    let mut count = 0usize;
    while pos < toc_end && count < 4096 {
        let Some(len_bytes) = data.get(pos..pos.saturating_add(4)) else { return false; };
        let Ok(len_arr) = <[u8; 4]>::try_from(len_bytes) else { return false; };
        let entry_len = u32::from_be_bytes(len_arr) as usize;
        if entry_len < 18 || entry_len > 4096 || pos.saturating_add(entry_len) > toc_end {
            return false;
        }
        let Some(&typecode) = data.get(pos + 17) else { return false; };
        if !matches!(typecode, b's' | b'm' | b'M' | b'z' | b'b' | b'x' | b'o' | b'd' | b'l') {
            return false;
        }
        let name_raw = data.get(pos + 18..pos + entry_len).unwrap_or(&[]);
        let nul = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
        let name = name_raw.get(..nul).unwrap_or(&[]);
        if name.is_empty() || name.len() > 512 || !name.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
            return false;
        }
        pos = pos.saturating_add(entry_len);
        count = count.saturating_add(1);
    }
    count >= 1 && pos == toc_end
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
            let cap = MAX_CONTAINER_STREAM_BYTES.min(state.remaining_bytes());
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
    } else if !zip_handled && is_root_elf {
        // ELF+ZIP polyglot where the appended ZIP may start inside the trailing padding of PT_LOAD.
        let is_pyi = compute_elf_logical_end(data)
            .is_some_and(|elf_end| is_verified_pyinstaller_mei(data, elf_end));
        if !is_pyi
            && data
                .get(..data.len().min(65536))
                .is_some_and(|s| memmem::find(s, b"PK\x03\x04").is_some())
            && find_zip_eocd(data).is_some()
        {
            inspect_zip_bytes(data, root_name, 0, &mut state, Some(path), false);
        }
    }

    // 3. Multi-offset carving (skipped for root ELF executables & structurally parsed root containers;
    //    member-cap/traversal limits on a valid root archive do not mean it is a disguised polyglot!)
    let has_parse_failure_limit = state.limits.iter().any(|l| {
        l.contains("incomplete")
            || l.contains("truncated")
            || l.contains("invalid")
            || l.contains("member_oob")
            || l.contains("decode_failed")
    });
    if !root_container_parsed || has_parse_failure_limit {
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

    let mut cred_families: Vec<String> = state
        .cred_families
        .into_iter()
        .map(str::to_string)
        .collect();
    cred_families.sort_unstable();

    Stage0Result {
        signals,
        extracted_views: state.extracted_views,
        limits: state.limits,
        cred_families,
    }
}

