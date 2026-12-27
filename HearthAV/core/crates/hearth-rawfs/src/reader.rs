//! Strictly read-only `pread` (`FileExt::read_at`) disk/partition readers, safe binary
//! decoding primitives, visited bitsets, and high-throughput byte forensic scanners.

use crate::types::{hex_encode, round4, RawFsError};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Pattern flag bitmasks (matching `rawscan_fast.c`).
pub const RAWSCAN_FLAG_ELF_MAGIC: u32 = 1 << 0;
pub const RAWSCAN_FLAG_PE_MZ: u32 = 1 << 1;
pub const RAWSCAN_FLAG_NOP_SLED: u32 = 1 << 2;
pub const RAWSCAN_FLAG_SHEBANG: u32 = 1 << 3;
pub const RAWSCAN_FLAG_ASCII_TEXT: u32 = 1 << 4;
pub const RAWSCAN_FLAG_X86_BOOT_OP: u32 = 1 << 5;
pub const RAWSCAN_FLAG_HLT_SLED: u32 = 1 << 6;
pub const RAWSCAN_FLAG_HIGH_ENTROPY: u32 = 1 << 7;

/// Strictly read-only (`File::open` + `read_at`) raw image reader.
/// Guarantees zero writes to target files and overflow-checked range clamping.
pub struct RawImageReader {
    path: PathBuf,
    file: File,
    size: u64,
    bytes_read: AtomicU64,
}

fn resolve_reader_size<S: Seek>(meta_len: u64, seekable: &mut S) -> u64 {
    if meta_len != 0 {
        return meta_len;
    }
    let resolved = seekable.seek(SeekFrom::End(0)).unwrap_or(0);
    let _ = seekable.seek(SeekFrom::Start(0));
    resolved
}

impl RawImageReader {
    /// Open `path` strictly read-only (`O_RDONLY`).
    pub fn open(path: &Path) -> Result<Self, RawFsError> {
        let mut file = File::open(path)?;
        let meta_len = file.metadata()?.len();
        let size = resolve_reader_size(meta_len, &mut file);
        Ok(Self {
            path: path.to_path_buf(),
            file,
            size,
            bytes_read: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    #[must_use]
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }

    /// Positioned read (`pread`) clamped safely to image bounds.
    #[must_use]
    pub fn pread(&self, offset: u64, len: usize) -> Vec<u8> {
        if len == 0 || offset >= self.size {
            return Vec::new();
        }
        let avail = self.size.saturating_sub(offset);
        let target_u64 = (len as u64).min(avail);
        let Ok(target) = usize::try_from(target_u64) else {
            return Vec::new();
        };
        let mut buf = vec![0u8; target];
        let mut filled = 0usize;
        while filled < target {
            let Some(cur_off) = offset.checked_add(filled as u64) else {
                break;
            };
            let Some(dst) = buf.get_mut(filled..target) else {
                break;
            };
            match self.file.read_at(dst, cur_off) {
                Ok(0) => break,
                Ok(n) => {
                    filled = filled.saturating_add(n);
                    self.bytes_read.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        buf.truncate(filled);
        buf
    }
}

/// Zero-copy read-only window onto a partition inside a [`RawImageReader`].
pub struct PartitionSlice<'a> {
    reader: &'a RawImageReader,
    base_offset: u64,
    size: u64,
    name: String,
}

impl<'a> PartitionSlice<'a> {
    #[must_use]
    pub fn new(reader: &'a RawImageReader, base_offset: u64, length: u64, name: impl Into<String>) -> Self {
        let clamped_base = base_offset.min(reader.size());
        let max_len = reader.size().saturating_sub(clamped_base);
        Self {
            reader,
            base_offset: clamped_base,
            size: length.min(max_len),
            name: name.into(),
        }
    }

    #[must_use]
    pub const fn base_offset(&self) -> u64 {
        self.base_offset
    }

    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn pread(&self, offset: u64, len: usize) -> Vec<u8> {
        if len == 0 || offset >= self.size {
            return Vec::new();
        }
        let avail = self.size.saturating_sub(offset);
        let clamped_u64 = (len as u64).min(avail);
        let Ok(clamped) = usize::try_from(clamped_u64) else {
            return Vec::new();
        };
        let Some(abs_off) = self.base_offset.checked_add(offset) else {
            return Vec::new();
        };
        self.reader.pread(abs_off, clamped)
    }
}

// =============================================================================
// Overflow-Safe, Panic-Free Binary Readers
// =============================================================================

#[must_use]
pub fn read_u8(buf: &[u8], off: usize) -> Option<u8> {
    buf.get(off).copied()
}

#[must_use]
pub fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let arr: [u8; 2] = buf.get(off..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

#[must_use]
pub fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let arr: [u8; 4] = buf.get(off..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

#[must_use]
pub fn read_i32_le(buf: &[u8], off: usize) -> Option<i32> {
    let end = off.checked_add(4)?;
    let arr: [u8; 4] = buf.get(off..end)?.try_into().ok()?;
    Some(i32::from_le_bytes(arr))
}

#[must_use]
pub fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let arr: [u8; 8] = buf.get(off..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

#[must_use]
pub fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let arr: [u8; 2] = buf.get(off..end)?.try_into().ok()?;
    Some(u16::from_be_bytes(arr))
}

#[must_use]
pub fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let arr: [u8; 4] = buf.get(off..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

#[must_use]
pub fn read_i32_be(buf: &[u8], off: usize) -> Option<i32> {
    let end = off.checked_add(4)?;
    let arr: [u8; 4] = buf.get(off..end)?.try_into().ok()?;
    Some(i32::from_be_bytes(arr))
}

#[must_use]
pub fn read_u64_be(buf: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let arr: [u8; 8] = buf.get(off..end)?.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

#[must_use]
pub fn read_i64_be(buf: &[u8], off: usize) -> Option<i64> {
    let end = off.checked_add(8)?;
    let arr: [u8; 8] = buf.get(off..end)?.try_into().ok()?;
    Some(i64::from_be_bytes(arr))
}

// =============================================================================
// Cycle-Proof Visited BitSet (Hybrid Dense BitSet + Sparse HashSet Fallback)
// =============================================================================

/// Maximum dense bitset universe (16M bits = 2 MiB) before falling back to sparse `HashSet`.
const DENSE_BITSET_MAX_BITS: u64 = 16_777_216;

/// Memory-bounded cycle detection set backed by a dense `Vec<u64>` bitset for normal
/// filesystem indices and an automatic `HashSet<u64>` fallback for huge/sparse IDs.
#[derive(Debug, Clone)]
pub struct VisitedBitSet {
    bits: Vec<u64>,
    limit: u64,
    overflow: HashSet<u64>,
}

impl VisitedBitSet {
    #[must_use]
    pub fn with_capacity_bits(max_id_exclusive: u64) -> Self {
        if max_id_exclusive > 0 && max_id_exclusive <= DENSE_BITSET_MAX_BITS {
            let words_u64 = max_id_exclusive.saturating_add(63) / 64;
            let words = usize::try_from(words_u64).unwrap_or(0);
            Self {
                bits: vec![0u64; words],
                limit: max_id_exclusive,
                overflow: HashSet::new(),
            }
        } else {
            Self {
                bits: Vec::new(),
                limit: 0,
                overflow: HashSet::new(),
            }
        }
    }

    #[must_use]
    pub fn contains(&self, id: u64) -> bool {
        if id < self.limit {
            let word_idx = usize::try_from(id / 64).unwrap_or(usize::MAX);
            let mask = 1u64 << (id % 64);
            self.bits.get(word_idx).is_some_and(|w| (w & mask) != 0)
        } else {
            self.overflow.contains(&id)
        }
    }

    /// Insert `id`. Returns `true` if newly inserted, `false` if already present.
    pub fn insert(&mut self, id: u64) -> bool {
        if id < self.limit {
            let word_idx = usize::try_from(id / 64).unwrap_or(usize::MAX);
            let mask = 1u64 << (id % 64);
            if let Some(w) = self.bits.get_mut(word_idx) {
                let was_set = (*w & mask) != 0;
                *w |= mask;
                return !was_set;
            }
        }
        self.overflow.insert(id)
    }
}

// =============================================================================
// High-Throughput Pure-Rust Forensic Byte Scanners (Ported from rawscan_fast.c)
// =============================================================================

/// Compute IEEE 802.3 CRC32 using `crc32fast`.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// Update a running raw Castagnoli CRC-32C state (uninverted, polynomial `0x82F6_3B78`).
#[must_use]
pub fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// Compute Castagnoli CRC-32C (RFC 3720 / iSCSI / Btrfs / XFS, check `"123456789"` -> `0xE306_9283`).
#[must_use]
pub fn crc32c(data: &[u8]) -> u32 {
    !crc32c_update(0xFFFF_FFFF, data)
}

/// Compute Castagnoli CRC-32C over `data` treating `[field_off..field_off + field_len]` as zero bytes.
#[must_use]
pub fn crc32c_with_zeroed_field(data: &[u8], field_off: usize, field_len: usize) -> u32 {
    let start = field_off.min(data.len());
    let end = field_off.saturating_add(field_len).min(data.len());
    let mut state = 0xFFFF_FFFFu32;
    if let Some(head) = data.get(..start) {
        state = crc32c_update(state, head);
    }
    for _ in start..end {
        state = crc32c_update(state, &[0u8]);
    }
    if let Some(tail) = data.get(end..) {
        state = crc32c_update(state, tail);
    }
    !state
}

/// Compute lowercase SHA-256 hex digest.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_encode(&digest)
}

/// Word-accelerated all-zero check (zero unsafe, zero indexing).
#[must_use]
pub fn is_all_zero(data: &[u8]) -> bool {
    let chunks = data.chunks_exact(8);
    let rem = chunks.remainder();
    for chunk in chunks {
        let Ok(arr) = <[u8; 8]>::try_from(chunk) else {
            return false;
        };
        if u64::from_ne_bytes(arr) != 0 {
            return false;
        }
    }
    rem.iter().all(|&b| b == 0)
}

/// Word-accelerated count of non-zero bytes.
#[must_use]
pub fn count_nonzero(data: &[u8]) -> usize {
    let mut count = 0usize;
    let chunks = data.chunks_exact(8);
    let rem = chunks.remainder();
    for chunk in chunks {
        let Ok(arr) = <[u8; 8]>::try_from(chunk) else {
            continue;
        };
        if u64::from_ne_bytes(arr) != 0 {
            for &b in chunk {
                if b != 0 {
                    count = count.saturating_add(1);
                }
            }
        }
    }
    for &b in rem {
        if b != 0 {
            count = count.saturating_add(1);
        }
    }
    count
}

/// Compute byte histogram + Shannon entropy in `[0.0, 8.0]`.
#[must_use]
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut hist = [0u64; 256];
    for &b in data {
        if let Some(slot) = hist.get_mut(usize::from(b)) {
            *slot = slot.saturating_add(1);
        }
    }
    let inv_total = 1.0 / (data.len() as f64);
    let mut h = 0.0f64;
    for &c in &hist {
        if c > 0 {
            let p = (c as f64) * inv_total;
            h -= p * p.log2();
        }
    }
    h.clamp(0.0, 8.0)
}

/// Word-accelerated byte diff count and first differing offset between `a` and `b`.
#[must_use]
pub fn mem_diff_count(a: &[u8], b: &[u8]) -> (usize, Option<usize>) {
    let n = a.len().min(b.len());
    if n == 0 {
        return (0, None);
    }
    let sa = a.get(..n).unwrap_or_default();
    let sb = b.get(..n).unwrap_or_default();

    let mut diffs = 0usize;
    let mut first_diff: Option<usize> = None;

    let mut ca = sa.chunks_exact(8);
    let mut cb = sb.chunks_exact(8);
    let mut offset = 0usize;

    for (wa_bytes, wb_bytes) in ca.by_ref().zip(cb.by_ref()) {
        let Ok(arr_a) = <[u8; 8]>::try_from(wa_bytes) else {
            break;
        };
        let Ok(arr_b) = <[u8; 8]>::try_from(wb_bytes) else {
            break;
        };
        if u64::from_ne_bytes(arr_a) != u64::from_ne_bytes(arr_b) {
            for (k, (&ba, &bb)) in wa_bytes.iter().zip(wb_bytes.iter()).enumerate() {
                if ba != bb {
                    if first_diff.is_none() {
                        first_diff = Some(offset.saturating_add(k));
                    }
                    diffs = diffs.saturating_add(1);
                }
            }
        }
        offset = offset.saturating_add(8);
    }

    for (k, (&ba, &bb)) in ca.remainder().iter().zip(cb.remainder().iter()).enumerate() {
        if ba != bb {
            if first_diff.is_none() {
                first_diff = Some(offset.saturating_add(k));
            }
            diffs = diffs.saturating_add(1);
        }
    }

    (diffs, first_diff)
}

/// Decode `RAWSCAN_FLAG_*` bitmask into human-readable indicator tags.
#[must_use]
pub fn decode_flags_list(flags: u32) -> Vec<&'static str> {
    let mut out = Vec::new();
    if (flags & RAWSCAN_FLAG_ELF_MAGIC) != 0 {
        out.push("ELF_MAGIC");
    }
    if (flags & RAWSCAN_FLAG_PE_MZ) != 0 {
        out.push("PE_MZ");
    }
    if (flags & RAWSCAN_FLAG_NOP_SLED) != 0 {
        out.push("X86_NOP_SLED");
    }
    if (flags & RAWSCAN_FLAG_SHEBANG) != 0 {
        out.push("SHEBANG");
    }
    if (flags & RAWSCAN_FLAG_ASCII_TEXT) != 0 {
        out.push("ASCII_TEXT");
    }
    if (flags & RAWSCAN_FLAG_X86_BOOT_OP) != 0 {
        out.push("X86_BOOT_OPCODES");
    }
    if (flags & RAWSCAN_FLAG_HLT_SLED) != 0 {
        out.push("X86_HLT_SLED");
    }
    if (flags & RAWSCAN_FLAG_HIGH_ENTROPY) != 0 {
        out.push("HIGH_ENTROPY");
    }
    out
}

/// Inspect a buffer for NOP/HLT sleds, magic headers, x86 boot opcodes, and ASCII ratio.
#[must_use]
pub fn inspect_buffer_flags(data: &[u8]) -> (u32, usize) {
    let mut flags = 0u32;
    let mut nop_run = 0usize;
    let mut max_nop = 0usize;
    let mut hlt_run = 0usize;
    let mut printable = 0u64;
    let mut has_x86_op = false;

    for (i, &b) in data.iter().enumerate() {
        if b == 0x90 {
            nop_run = nop_run.saturating_add(1);
            if nop_run > max_nop {
                max_nop = nop_run;
            }
        } else {
            nop_run = 0;
        }

        if b == 0xF4 {
            hlt_run = hlt_run.saturating_add(1);
            if hlt_run >= 4 {
                flags |= RAWSCAN_FLAG_HLT_SLED;
            }
        } else {
            hlt_run = 0;
        }

        if (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t' {
            printable = printable.saturating_add(1);
        }

        if b == 0x7F && data.get(i..i.saturating_add(4)) == Some(b"\x7fELF") {
            flags |= RAWSCAN_FLAG_ELF_MAGIC;
        }
        if b == b'M' && data.get(i.saturating_add(1)) == Some(&b'Z') {
            flags |= RAWSCAN_FLAG_PE_MZ;
        }
        if b == b'#' && data.get(i.saturating_add(1)) == Some(&b'!') {
            flags |= RAWSCAN_FLAG_SHEBANG;
        }
        if b == 0xCD {
            if let Some(&next_b) = data.get(i.saturating_add(1)) {
                if matches!(next_b, 0x13 | 0x10 | 0x16 | 0x19) {
                    has_x86_op = true;
                }
            }
        }
        if b == 0xFA || b == 0xF4 {
            has_x86_op = true;
        }
    }

    if max_nop >= 8 {
        flags |= RAWSCAN_FLAG_NOP_SLED;
    }
    if has_x86_op {
        flags |= RAWSCAN_FLAG_X86_BOOT_OP;
    }
    if !data.is_empty() && printable.saturating_mul(100) / (data.len() as u64) >= 70 {
        flags |= RAWSCAN_FLAG_ASCII_TEXT;
    }

    (flags, max_nop)
}

/// Summary of MBR / VBR bootcode inspection.
#[derive(Debug, Clone, Copy)]
pub struct BootcodeInfo {
    pub flags: u32,
    pub entropy: f64,
    pub nonzero: usize,
    pub max_nop_run: usize,
}

#[must_use]
pub fn inspect_bootcode(data: &[u8]) -> BootcodeInfo {
    if data.is_empty() {
        return BootcodeInfo {
            flags: 0,
            entropy: 0.0,
            nonzero: 0,
            max_nop_run: 0,
        };
    }
    let nonzero = count_nonzero(data);
    let ent = shannon_entropy(data);
    let (mut flags, max_nop_run) = inspect_buffer_flags(data);
    if ent > 6.5 {
        flags |= RAWSCAN_FLAG_HIGH_ENTROPY;
    }
    BootcodeInfo {
        flags,
        entropy: round4(ent),
        nonzero,
        max_nop_run,
    }
}

/// A contiguous non-zero block run inside an unallocated/gap region.
#[derive(Debug, Clone, Copy)]
pub struct NonZeroRun {
    pub offset: usize,
    pub length: usize,
    pub nonzero_count: usize,
    pub entropy: f64,
    pub crc32: u32,
    pub flags: u32,
}

/// Scan `data` in `block_size`-byte chunks and emit merged contiguous non-zero runs.
#[must_use]
pub fn find_nonzero_runs(
    data: &[u8],
    block_size: usize,
    merge_gap_blocks: usize,
    max_runs: usize,
) -> (Vec<NonZeroRun>, usize) {
    if data.is_empty() {
        return (Vec::new(), 0);
    }
    let bs = if block_size == 0 { 512 } else { block_size };
    let mut runs = Vec::new();
    let mut in_run = false;
    let mut run_start = 0usize;
    let mut run_last_nz_end = 0usize;
    let mut zero_streak = 0usize;
    let mut total_nz = 0usize;

    let mut pos = 0usize;
    let emit_run = |runs: &mut Vec<NonZeroRun>, total_nz: &mut usize, start: usize, end: usize| {
        let Some(slice) = data.get(start..end) else {
            return;
        };
        let nz = count_nonzero(slice);
        *total_nz = total_nz.saturating_add(nz);
        if runs.len() < max_runs {
            let ent = shannon_entropy(slice);
            let (mut flg, _) = inspect_buffer_flags(slice);
            if ent > 7.0 {
                flg |= RAWSCAN_FLAG_HIGH_ENTROPY;
            }
            runs.push(NonZeroRun {
                offset: start,
                length: slice.len(),
                nonzero_count: nz,
                entropy: round4(ent),
                crc32: crc32(slice),
                flags: flg,
            });
        }
    };

    while pos < data.len() {
        let end = pos.saturating_add(bs).min(data.len());
        let chunk = data.get(pos..end).unwrap_or_default();
        if !is_all_zero(chunk) {
            if !in_run {
                in_run = true;
                run_start = pos;
            }
            run_last_nz_end = end;
            zero_streak = 0;
        } else if in_run {
            zero_streak = zero_streak.saturating_add(1);
            if zero_streak > merge_gap_blocks {
                emit_run(&mut runs, &mut total_nz, run_start, run_last_nz_end);
                in_run = false;
                zero_streak = 0;
            }
        }
        pos = end;
    }

    if in_run {
        emit_run(&mut runs, &mut total_nz, run_start, run_last_nz_end);
    }

    (runs, total_nz)
}

/// Fast byte-substring search using `memchr` (SIMD-accelerated).
#[must_use]
pub fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    let Some(&first) = needle.first() else {
        return true;
    };
    if needle.len() > haystack.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = memchr::memchr(first, haystack.get(start..).unwrap_or_default()) {
        let pos = start.saturating_add(rel);
        let Some(end) = pos.checked_add(needle.len()) else {
            return false;
        };
        if end > haystack.len() {
            return false;
        }
        if haystack.get(pos..end) == Some(needle) {
            return true;
        }
        start = pos.saturating_add(1);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_resolve_reader_size_falls_back_to_seek_when_metadata_len_zero() {
        let payload = vec![0xABu8; 4096];
        let mut cursor = Cursor::new(payload);
        // Simulate Linux block device where metadata().len() == 0.
        let resolved = resolve_reader_size(0, &mut cursor);
        assert_eq!(resolved, 4096);
        assert_eq!(cursor.position(), 0, "cursor must be rewound to offset 0");

        // Regular non-empty file retains metadata().len() directly.
        let mut cursor2 = Cursor::new(vec![0u8; 1024]);
        cursor2.set_position(123);
        let direct = resolve_reader_size(512, &mut cursor2);
        assert_eq!(direct, 512);
        assert_eq!(cursor2.position(), 123);
    }
}
