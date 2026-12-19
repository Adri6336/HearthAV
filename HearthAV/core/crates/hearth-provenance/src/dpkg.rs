//! Offline `dpkg` provenance oracle supporting both rootfs directory loading
//! (`DpkgOracle::from_rootfs`) and zero-mount in-memory loading (`DpkgOracle::from_memory`).
//!
//! Uses separate radix-partitioned compact tables for `.md5sums` entries (`DpkgMd5Rec`) and
//! `.list` ownership entries (`DpkgOwnerRec`), keyed by a 128-bit dual word hash of
//! canonicalized relative paths. On large live rootfs databases, `.md5sums` and anomalous
//! `.list` files are loaded eagerly while healthy `.list` files are materialized lazily on
//! first hash-miss via `std::sync::OnceLock` for `< 250 ms` load latency with zero accuracy loss.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::thread;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::elf::{
    inspect_elf_provenance, ElfProvenance, ANOMALY_ELF_FAKE_BUILD_ID, ANOMALY_ELF_MISSING_BUILD_ID,
};
use crate::md5::{format_md5_hex, md5_digest, parse_md5_hex};

/// Anomaly tag: file MD5 digest disagrees with dpkg `.md5sums`.
pub const ANOMALY_DPKG_MD5_MISMATCH: &str = "DPKG_MD5_MISMATCH";
/// Anomaly tag: system executable is owned by a dpkg `.list` entry without a valid `.md5sums` hash
/// (missing, empty, or truncated `.md5sums` — closes `BYP3-05`).
pub const ANOMALY_DPKG_MD5SUMS_MISSING_OR_TRUNCATED: &str = "DPKG_MD5SUMS_MISSING_OR_TRUNCATED";
/// Anomaly tag: owning package's `.md5sums` file is completely absent or 0-byte empty.
pub const ANOMALY_DPKG_PKG_MD5SUMS_EMPTY_OR_ABSENT: &str = "DPKG_PKG_MD5SUMS_EMPTY_OR_ABSENT";
/// Anomaly tag: unowned executable/shared library found in a system directory.
pub const ANOMALY_UNOWNED_SYSTEM_BINARY: &str = "UNOWNED_SYSTEM_BINARY";
/// Anomaly tag: security-critical dpkg conffile modified from package baseline.
pub const ANOMALY_CRITICAL_CONFFILE_MODIFIED: &str = "CRITICAL_CONFFILE_MODIFIED";
/// Anomaly tag: ELF `.note.package` FDO version disagrees with dpkg `status`.
pub const ANOMALY_ELF_FDO_NOTE_VERSION_MISMATCH: &str = "ELF_FDO_NOTE_VERSION_MISMATCH";

const BUCKET_BITS: u32 = 8;
const BUCKET_COUNT: usize = 1usize << BUCKET_BITS;
const BUCKET_SHIFT: u32 = 64 - BUCKET_BITS;

const CRITICAL_CONFFILE_PREFIXES: [&str; 10] = [
    "etc/pam.d/",
    "etc/sudoers",
    "etc/ld.so.conf",
    "etc/ld.so.preload",
    "etc/cron",
    "etc/systemd/system/",
    "etc/ssh/sshd_config",
    "etc/udev/rules.d/",
    "etc/modprobe.d/",
    "etc/modules-load.d/",
];

const GENERATED_SYS_ALLOW: [&str; 5] = [
    "etc/ld.so.cache",
    "usr/lib/modules/",
    "lib/modules/",
    "etc/alternatives/",
    "etc/ssl/certs/",
];

const SYSTEM_DIR_PREFIXES: [(&str, &str); 11] = [
    ("usr/local/sbin/", "/usr/local/sbin"),
    ("usr/local/bin/", "/usr/local/bin"),
    ("usr/libexec/", "/usr/libexec"),
    ("usr/sbin/", "/usr/sbin"),
    ("usr/bin/", "/usr/bin"),
    ("usr/lib64/", "/usr/lib64"),
    ("usr/lib/", "/usr/lib"),
    ("sbin/", "/sbin"),
    ("bin/", "/bin"),
    ("lib64/", "/lib64"),
    ("lib/", "/lib"),
];

const DEDICATED_BIN_DIRS: [&str; 7] = [
    "usr/local/sbin/",
    "usr/local/bin/",
    "usr/libexec/",
    "usr/sbin/",
    "usr/bin/",
    "sbin/",
    "bin/",
];

/// Errors returned while loading a `dpkg` provenance database.
#[derive(Debug, Error)]
pub enum ProvenanceError {
    #[error("dpkg status database not found at {0}")]
    MissingStatus(PathBuf),
    #[error("I/O error reading {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("dpkg status database is empty or contains no installed packages")]
    EmptyStatus,
}

/// Risk tier associated with a provenance verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RiskLevel {
    Clean,
    Info,
    HighRisk,
    CriticalCompromise,
}

/// Classification verdict for a file inspected against the offline `dpkg` oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvenanceVerdict {
    VerifiedPkg {
        package: String,
        md5_hex: String,
    },
    TamperedPkg {
        package: String,
        expected_md5: String,
        actual_md5: String,
        build_id_anomaly: Option<String>,
    },
    GhostSysBin {
        system_dir: String,
    },
    MissingChecksums {
        package: String,
    },
    Unpackaged,
}

impl ProvenanceVerdict {
    /// Returns the coarse risk tier for this verdict.
    #[must_use]
    pub const fn risk_level(&self) -> RiskLevel {
        match self {
            Self::VerifiedPkg { .. } => RiskLevel::Clean,
            Self::TamperedPkg { .. } => RiskLevel::CriticalCompromise,
            Self::GhostSysBin { .. } | Self::MissingChecksums { .. } => RiskLevel::HighRisk,
            Self::Unpackaged => RiskLevel::Info,
        }
    }

    /// Returns the canonical string label used by HearthProbe evidence schemas.
    #[must_use]
    pub const fn severity_str(&self) -> &'static str {
        match self {
            Self::VerifiedPkg { .. } => "CLEAN",
            Self::TamperedPkg { .. } => "CRITICAL_COMPROMISE",
            Self::GhostSysBin { .. } | Self::MissingChecksums { .. } => "HIGH_RISK",
            Self::Unpackaged => "UNPACKAGED",
        }
    }
}

/// Detailed provenance report combining `dpkg` verdict, MD5 digest, ELF note inspection, and anomalies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceReport {
    pub verdict: ProvenanceVerdict,
    pub risk_level: RiskLevel,
    pub canonical_rel_path: String,
    pub actual_md5: String,
    pub elf: Option<ElfProvenance>,
    pub anomalies: Vec<String>,
}

/// Raw lookup result from the compact `dpkg` path index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpkgLookup {
    pub package: String,
    pub expected_md5: Option<String>,
}

#[derive(Debug, Clone)]
struct PackageMeta {
    name: String,
    version: String,
    has_md5sums_file: bool,
    md5_entry_count: u32,
    malformed_md5_lines: u32,
    list_sys_exec_count: u32,
}

#[derive(Debug, Clone, Copy, Default)]
struct PackageDelta {
    has_md5sums_file: bool,
    md5_entry_count: u32,
    malformed_md5_lines: u32,
    list_sys_exec_count: u32,
}

#[derive(Debug, Clone, Copy)]
struct DpkgMd5Rec {
    h1: u64,
    h2: u64,
    md5: [u8; 16],
    pkg_id: u32,
}

#[derive(Debug, Clone, Copy)]
struct DpkgOwnerRec {
    h1: u64,
    h2: u64,
    pkg_id: u32,
}

#[derive(Debug, Clone, Copy)]
struct ConffileEntry {
    md5: [u8; 16],
    pkg_id: u32,
    is_critical: bool,
}

#[derive(Debug, Clone, Copy)]
struct DiversionEntry {
    orig_h1: u64,
    orig_h2: u64,
    dest_h1: u64,
    dest_h2: u64,
}

#[derive(Debug, Clone)]
struct ListJob {
    path: PathBuf,
    pkg_id: u32,
}

#[derive(Debug, Clone)]
struct DeferredListIndex {
    usrmerge: bool,
    diversions: Vec<DiversionEntry>,
    jobs: Vec<ListJob>,
    loaded: OnceLock<Vec<Vec<DpkgOwnerRec>>>,
}

impl DeferredListIndex {
    fn get_or_load(&self) -> &[Vec<DpkgOwnerRec>] {
        self.loaded.get_or_init(|| {
            let io_workers = thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(2)
                .clamp(1, 4);
            let next_job = AtomicUsize::new(0);
            let jobs_ref = self.jobs.as_slice();
            let div_ref = self.diversions.as_slice();
            let usrmerge = self.usrmerge;

            let shards: Vec<Vec<Vec<DpkgOwnerRec>>> = thread::scope(|s| {
                let mut handles = Vec::with_capacity(io_workers);
                for _ in 0..io_workers {
                    let next_ref = &next_job;
                    handles.push(s.spawn(move || {
                        let mut local_own: Vec<Vec<DpkgOwnerRec>> =
                            (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
                        let mut file_buf = Vec::with_capacity(65_536);
                        let mut scratch = [0u8; 32_768];
                        let mut dummy_delta = PackageDelta::default();

                        loop {
                            let start = next_ref.fetch_add(16, Ordering::Relaxed);
                            if start >= jobs_ref.len() {
                                break;
                            }
                            let end = (start + 16).min(jobs_ref.len());
                            let Some(batch) = jobs_ref.get(start..end) else {
                                break;
                            };
                            for job in batch {
                                if read_file_fast(&job.path, &mut file_buf, &mut scratch) {
                                    parse_list_into(
                                        &file_buf,
                                        job.pkg_id,
                                        usrmerge,
                                        div_ref,
                                        &mut local_own,
                                        &mut dummy_delta,
                                    );
                                }
                            }
                        }
                        local_own
                    }));
                }
                let mut out = Vec::with_capacity(handles.len());
                for h in handles {
                    if let Ok(res) = h.join() {
                        out.push(res);
                    }
                }
                out
            });

            let sort_workers = thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(4)
                .clamp(1, 8);
            let mut final_own: Vec<Vec<DpkgOwnerRec>> =
                (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
            let shards_ref = shards.as_slice();
            let bchunk = BUCKET_COUNT.div_ceil(sort_workers);

            thread::scope(|s| {
                for (w_idx, own_chunk) in final_own.chunks_mut(bchunk).enumerate() {
                    let base_b = w_idx * bchunk;
                    s.spawn(move || {
                        for (offset, dst) in own_chunk.iter_mut().enumerate() {
                            let bidx = base_b + offset;
                            let total: usize = shards_ref
                                .iter()
                                .filter_map(|sh| sh.get(bidx))
                                .map(Vec::len)
                                .sum();
                            dst.reserve(total);
                            for sh in shards_ref {
                                if let Some(src) = sh.get(bidx) {
                                    dst.extend_from_slice(src);
                                }
                            }
                            sort_and_dedup_owner_bucket(dst);
                        }
                    });
                }
            });

            final_own
        })
    }
}

/// Offline read-only `dpkg` provenance index with `usrmerge` normalization, diversions,
/// conffiles, and missing/truncated `.md5sums` detection.
#[derive(Debug, Clone)]
pub struct DpkgOracle {
    usrmerge: bool,
    packages: Vec<PackageMeta>,
    pkg_lookup: HashMap<String, u32>,
    md5_buckets: Vec<Vec<DpkgMd5Rec>>,
    owner_buckets: Vec<Vec<DpkgOwnerRec>>,
    deferred_lists: Option<DeferredListIndex>,
    conffiles: HashMap<(u64, u64), ConffileEntry>,
    md5_count: usize,
    owned_count: usize,
    db_anomalies: Vec<String>,
}

struct MemchrLines<'a> {
    rest: &'a [u8],
}

impl<'a> MemchrLines<'a> {
    #[inline]
    const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }
}

impl<'a> Iterator for MemchrLines<'a> {
    type Item = &'a [u8];

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        if let Some(pos) = memchr::memchr(b'\n', self.rest) {
            let line = self.rest.get(..pos).unwrap_or(&[]);
            self.rest = self.rest.get(pos + 1..).unwrap_or(&[]);
            Some(line)
        } else {
            let line = self.rest;
            self.rest = &[];
            Some(line)
        }
    }
}

/// Fast read-into-reusable-buffer without per-call buffer zeroing or extra `fstat` syscalls.
fn read_file_fast(path: &Path, buf: &mut Vec<u8>, scratch: &mut [u8; 32_768]) -> bool {
    buf.clear();
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    loop {
        match file.read(scratch) {
            Ok(0) => return true,
            Ok(n) => {
                if let Some(slice) = scratch.get(..n) {
                    buf.extend_from_slice(slice);
                }
            }
            Err(_) => return false,
        }
    }
}

#[inline]
fn strip_rel_slice(mut slice: &[u8]) -> &[u8] {
    while let Some(&first) = slice.first() {
        if first == b'/' {
            slice = slice.get(1..).unwrap_or(&[]);
        } else if first == b'.' && slice.get(1) == Some(&b'/') {
            slice = slice.get(2..).unwrap_or(&[]);
        } else {
            break;
        }
    }
    while slice.last() == Some(&b'/') {
        slice = slice.get(..slice.len().saturating_sub(1)).unwrap_or(&[]);
    }
    slice
}

#[inline]
fn needs_usrmerge_prefix(cleaned: &[u8]) -> bool {
    match cleaned.first().copied() {
        Some(b'b') => cleaned.starts_with(b"bin/"),
        Some(b's') => cleaned.starts_with(b"sbin/"),
        Some(b'l') => {
            cleaned.starts_with(b"lib/")
                || cleaned.starts_with(b"lib64/")
                || cleaned.starts_with(b"lib32/")
                || cleaned.starts_with(b"libx32/")
        }
        _ => false,
    }
}

#[inline]
fn hash128_words_clean(clean: &[u8]) -> (u64, u64) {
    let len_u64 = clean.len() as u64;
    let mut h1: u64 = 14_695_981_039_346_656_037 ^ len_u64;
    let mut h2: u64 = 0x9E37_79B9_7F4A_7C15 ^ len_u64.wrapping_mul(0xBF58_476D_1CE4_E5B9);

    let mut chunks = clean.chunks_exact(8);
    for chunk in &mut chunks {
        if let [b0, b1, b2, b3, b4, b5, b6, b7] = *chunk {
            let w = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
            h1 = (h1 ^ w).wrapping_mul(0x9E37_79B1_85EB_CA87);
            h1 ^= h1 >> 31;
            h2 = (h2 ^ w.wrapping_add(0x517C_C1B7_2722_0A95)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            h2 ^= h2 >> 29;
        }
    }

    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut tail = [0u8; 8];
        if let Some(dst) = tail.get_mut(..rem.len()) {
            dst.copy_from_slice(rem);
        }
        let w = u64::from_le_bytes(tail);
        h1 = (h1 ^ w).wrapping_mul(0x9E37_79B1_85EB_CA87);
        h1 ^= h1 >> 31;
        h2 = (h2 ^ w.wrapping_add(0x517C_C1B7_2722_0A95)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h2 ^= h2 >> 29;
    }

    h1 ^= h1 >> 33;
    h1 = h1.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h1 ^= h1 >> 33;
    h2 ^= h2 >> 29;
    h2 = h2.wrapping_mul(0x94D0_49BB_1331_11EB);
    h2 ^= h2 >> 31;
    (h1, h2)
}

/// 8-byte SWAR canonicalizer + 128-bit dual word hasher.
/// Returns `Some((h1, h2, is_sys_exec))` or `None` if the cleaned path is empty.
#[inline]
fn hash128_canon(raw: &[u8], usrmerge: bool) -> Option<(u64, u64, bool)> {
    let s = strip_rel_slice(raw);
    if s.is_empty() {
        return None;
    }
    let is_sys = is_sys_exec_cleaned_bytes(s);
    let add_usr = usrmerge && needs_usrmerge_prefix(s);

    if !add_usr {
        let len_u64 = s.len() as u64;
        let mut h1: u64 = 14_695_981_039_346_656_037 ^ len_u64;
        let mut h2: u64 = 0x9E37_79B9_7F4A_7C15 ^ len_u64.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let mut prev_ended_slash = false;
        let mut has_double_slash = false;

        let mut chunks = s.chunks_exact(8);
        for chunk in &mut chunks {
            if let [b0, b1, b2, b3, b4, b5, b6, b7] = *chunk {
                let w = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
                // Sound SWAR test for consecutive '/' (0x2f) bytes within the word or at boundary.
                let x = w ^ 0x2f2f_2f2f_2f2f_2f2f;
                let slashes = x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080;
                if (slashes & (slashes >> 8)) != 0 || (prev_ended_slash && b0 == b'/') {
                    has_double_slash = true;
                    break;
                }
                prev_ended_slash = b7 == b'/';

                h1 = (h1 ^ w).wrapping_mul(0x9E37_79B1_85EB_CA87);
                h1 ^= h1 >> 31;
                h2 = (h2 ^ w.wrapping_add(0x517C_C1B7_2722_0A95))
                    .wrapping_mul(0xBF58_476D_1CE4_E5B9);
                h2 ^= h2 >> 29;
            }
        }

        if !has_double_slash {
            let rem = chunks.remainder();
            if !rem.is_empty() {
                for &b in rem {
                    if b == b'/' {
                        if prev_ended_slash {
                            has_double_slash = true;
                            break;
                        }
                        prev_ended_slash = true;
                    } else {
                        prev_ended_slash = false;
                    }
                }
                if !has_double_slash {
                    let mut tail = [0u8; 8];
                    if let Some(dst) = tail.get_mut(..rem.len()) {
                        dst.copy_from_slice(rem);
                    }
                    let w = u64::from_le_bytes(tail);
                    h1 = (h1 ^ w).wrapping_mul(0x9E37_79B1_85EB_CA87);
                    h1 ^= h1 >> 31;
                    h2 = (h2 ^ w.wrapping_add(0x517C_C1B7_2722_0A95))
                        .wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    h2 ^= h2 >> 29;
                }
            }
        }

        if !has_double_slash {
            h1 ^= h1 >> 33;
            h1 = h1.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
            h1 ^= h1 >> 33;
            h2 ^= h2 >> 29;
            h2 = h2.wrapping_mul(0x94D0_49BB_1331_11EB);
            h2 ^= h2 >> 31;
            return Some((h1, h2, is_sys));
        }
    }

    if s.len() <= 508 {
        let mut stack_buf = [0u8; 512];
        let mut out_len: usize = 0;
        if add_usr {
            if let Some(head) = stack_buf.get_mut(0..4) {
                head.copy_from_slice(b"usr/");
                out_len = 4;
            }
        }
        let mut prev_slash = false;
        for &b in s {
            if b == b'/' {
                if prev_slash {
                    continue;
                }
                prev_slash = true;
            } else {
                prev_slash = false;
            }
            if let Some(slot) = stack_buf.get_mut(out_len) {
                *slot = b;
                out_len += 1;
            }
        }
        if out_len == 0 {
            return None;
        }
        let slice = stack_buf.get(..out_len).unwrap_or(&[]);
        let (h1, h2) = hash128_words_clean(slice);
        return Some((h1, h2, is_sys));
    }

    let mut buf = Vec::with_capacity(s.len() + 4);
    canonicalize_rel_bytes(raw, usrmerge, &mut buf);
    if buf.is_empty() {
        return None;
    }
    let (h1, h2) = hash128_words_clean(&buf);
    Some((h1, h2, is_sys))
}

#[inline]
fn is_sys_exec_cleaned_bytes(s: &[u8]) -> bool {
    match s.first().copied() {
        Some(b'u') => {
            (s.len() > 8 && s.starts_with(b"usr/bin/"))
                || (s.len() > 9 && s.starts_with(b"usr/sbin/"))
                || (s.len() > 12 && s.starts_with(b"usr/libexec/"))
                || (s.len() > 8 && s.starts_with(b"usr/lib/"))
                || (s.len() > 10 && s.starts_with(b"usr/lib64/"))
                || (s.len() > 14 && s.starts_with(b"usr/local/bin/"))
                || (s.len() > 15 && s.starts_with(b"usr/local/sbin/"))
        }
        Some(b'b') => s.len() > 4 && s.starts_with(b"bin/"),
        Some(b's') => s.len() > 5 && s.starts_with(b"sbin/"),
        Some(b'l') => {
            (s.len() > 4 && s.starts_with(b"lib/")) || (s.len() > 6 && s.starts_with(b"lib64/"))
        }
        _ => false,
    }
}

#[inline]
fn is_common_top_dir(line: &[u8]) -> bool {
    matches!(
        line,
        b"/."
            | b"/usr"
            | b"/usr/share"
            | b"/usr/share/doc"
            | b"/usr/share/man"
            | b"/usr/lib"
            | b"/usr/bin"
            | b"/usr/sbin"
            | b"/usr/libexec"
            | b"/bin"
            | b"/sbin"
            | b"/lib"
            | b"/lib64"
            | b"/etc"
            | b"/var"
            | b"/var/lib"
    )
}

fn clean_rel_bytes(input: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let slice = strip_rel_slice(input);
    let mut prev_slash = false;
    for &b in slice {
        if b == b'/' {
            if prev_slash {
                continue;
            }
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        out.push(b);
    }
}

fn canonicalize_rel_bytes(input: &[u8], usrmerge: bool, out: &mut Vec<u8>) {
    clean_rel_bytes(input, out);
    if usrmerge && needs_usrmerge_prefix(out) {
        let orig_len = out.len();
        out.resize(orig_len + 4, 0);
        out.copy_within(0..orig_len, 4);
        if let Some(head) = out.get_mut(0..4) {
            head.copy_from_slice(b"usr/");
        }
    }
}

fn match_system_dir(cleaned_rel: &str) -> Option<&'static str> {
    for &(prefix, dir_label) in &SYSTEM_DIR_PREFIXES {
        if cleaned_rel.len() > prefix.len() && cleaned_rel.starts_with(prefix) {
            return Some(dir_label);
        }
    }
    None
}

fn is_generated_allowed(canon_rel: &str, cleaned_rel: &str) -> bool {
    for allow in GENERATED_SYS_ALLOW {
        if canon_rel == allow
            || canon_rel.starts_with(allow)
            || cleaned_rel == allow
            || cleaned_rel.starts_with(allow)
        {
            return true;
        }
    }
    false
}

fn is_executable_or_shlib(cleaned_rel: &str, content: &[u8]) -> bool {
    if content.starts_with(b"\x7fELF")
        || content.starts_with(b"#!")
        || content.starts_with(b"\x00asm\x01\x00\x00\x00")
        || content.starts_with(b"\x1bLua")
    {
        return true;
    }

    let basename = cleaned_rel.rsplit('/').next().unwrap_or(cleaned_rel);
    if basename.contains(".so.")
        || cleaned_rel.ends_with(".so")
        || cleaned_rel.ends_with(".ko")
        || cleaned_rel.ends_with(".ko.xz")
        || cleaned_rel.ends_with(".ko.zst")
        || cleaned_rel.ends_with(".ko.gz")
        || cleaned_rel.ends_with(".sh")
        || cleaned_rel.ends_with(".py")
        || cleaned_rel.ends_with(".pl")
        || cleaned_rel.ends_with(".rb")
        || cleaned_rel.ends_with(".service")
        || cleaned_rel == "etc/ld.so.preload"
    {
        return true;
    }

    for dir in DEDICATED_BIN_DIRS {
        if cleaned_rel.len() > dir.len() && cleaned_rel.starts_with(dir) {
            return true;
        }
    }

    false
}

fn detect_usrmerge(rootfs: &Path) -> bool {
    for dir in ["bin", "sbin", "lib", "lib64"] {
        let candidate = rootfs.join(dir);
        if let Ok(target) = fs::read_link(&candidate) {
            if let Some(t) = target.to_str() {
                let stripped = t.trim_start_matches('/');
                let expected = format!("usr/{dir}");
                if stripped == expected || stripped.ends_with(&format!("/{expected}")) {
                    return true;
                }
            }
        }
    }
    false
}

#[inline]
fn trim_ascii_line(line: &[u8]) -> &[u8] {
    if let Some(stripped) = line.strip_suffix(b"\r") {
        stripped
    } else {
        line
    }
}

fn trim_ascii_ws(slice: &[u8]) -> &[u8] {
    let start = slice
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .unwrap_or(slice.len());
    let tail = slice.get(start..).unwrap_or(&[]);
    let end = tail
        .iter()
        .rposition(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .map_or(0, |i| i + 1);
    tail.get(..end).unwrap_or(&[])
}

fn extract_pkg_key<'a>(filename: &'a str, suffix: &str) -> &'a str {
    let base = filename.rsplit('/').next().unwrap_or(filename);
    base.strip_suffix(suffix).unwrap_or(base)
}

#[inline]
fn push_md5_record(
    buckets: &mut [Vec<DpkgMd5Rec>],
    diversions: &[DiversionEntry],
    h1: u64,
    h2: u64,
    md5: [u8; 16],
    pkg_id: u32,
) {
    let bidx = (h1 >> BUCKET_SHIFT) as usize;
    if let Some(bucket) = buckets.get_mut(bidx) {
        bucket.push(DpkgMd5Rec {
            h1,
            h2,
            md5,
            pkg_id,
        });
    }
    if !diversions.is_empty() {
        for div in diversions {
            if div.orig_h1 == h1 && div.orig_h2 == h2 {
                let dbidx = (div.dest_h1 >> BUCKET_SHIFT) as usize;
                if let Some(bucket) = buckets.get_mut(dbidx) {
                    bucket.push(DpkgMd5Rec {
                        h1: div.dest_h1,
                        h2: div.dest_h2,
                        md5,
                        pkg_id,
                    });
                }
                break;
            }
        }
    }
}

#[inline]
fn push_owner_record(
    buckets: &mut [Vec<DpkgOwnerRec>],
    diversions: &[DiversionEntry],
    h1: u64,
    h2: u64,
    pkg_id: u32,
) {
    let bidx = (h1 >> BUCKET_SHIFT) as usize;
    if let Some(bucket) = buckets.get_mut(bidx) {
        bucket.push(DpkgOwnerRec { h1, h2, pkg_id });
    }
    if !diversions.is_empty() {
        for div in diversions {
            if div.orig_h1 == h1 && div.orig_h2 == h2 {
                let dbidx = (div.dest_h1 >> BUCKET_SHIFT) as usize;
                if let Some(bucket) = buckets.get_mut(dbidx) {
                    bucket.push(DpkgOwnerRec {
                        h1: div.dest_h1,
                        h2: div.dest_h2,
                        pkg_id,
                    });
                }
                break;
            }
        }
    }
}

fn parse_md5sums_into(
    bytes: &[u8],
    pkg_id: u32,
    usrmerge: bool,
    diversions: &[DiversionEntry],
    buckets: &mut [Vec<DpkgMd5Rec>],
    delta: &mut PackageDelta,
) {
    delta.has_md5sums_file = true;
    let mut valid_cnt: u32 = 0;
    let mut malformed_cnt: u32 = 0;

    for raw_line in MemchrLines::new(bytes) {
        let line = trim_ascii_line(raw_line);
        if line.is_empty() {
            continue;
        }
        if line.len() < 35 {
            malformed_cnt = malformed_cnt.saturating_add(1);
            continue;
        }
        let Some(hex_slice) = line.get(0..32) else {
            malformed_cnt = malformed_cnt.saturating_add(1);
            continue;
        };
        let Some(sep) = line.get(32..34) else {
            malformed_cnt = malformed_cnt.saturating_add(1);
            continue;
        };
        if sep != b"  " && sep != b" *" {
            malformed_cnt = malformed_cnt.saturating_add(1);
            continue;
        }
        let Some(md5) = parse_md5_hex(hex_slice) else {
            malformed_cnt = malformed_cnt.saturating_add(1);
            continue;
        };
        let Some(path_part) = line.get(34..) else {
            malformed_cnt = malformed_cnt.saturating_add(1);
            continue;
        };
        let Some((h1, h2, _)) = hash128_canon(path_part, usrmerge) else {
            malformed_cnt = malformed_cnt.saturating_add(1);
            continue;
        };
        push_md5_record(buckets, diversions, h1, h2, md5, pkg_id);
        valid_cnt = valid_cnt.saturating_add(1);
    }

    delta.md5_entry_count = delta.md5_entry_count.saturating_add(valid_cnt);
    delta.malformed_md5_lines = delta.malformed_md5_lines.saturating_add(malformed_cnt);
}

fn parse_list_into(
    bytes: &[u8],
    pkg_id: u32,
    usrmerge: bool,
    diversions: &[DiversionEntry],
    buckets: &mut [Vec<DpkgOwnerRec>],
    delta: &mut PackageDelta,
) {
    let mut sys_exec_cnt: u32 = 0;
    for raw_line in MemchrLines::new(bytes) {
        let mut line = trim_ascii_line(raw_line);
        while let Some(rest) = line.strip_suffix(b" ") {
            line = rest;
        }
        if line.is_empty() || is_common_top_dir(line) {
            continue;
        }
        let Some((h1, h2, is_sys)) = hash128_canon(line, usrmerge) else {
            continue;
        };
        if is_sys {
            sys_exec_cnt = sys_exec_cnt.saturating_add(1);
        }
        push_owner_record(buckets, diversions, h1, h2, pkg_id);
    }

    delta.list_sys_exec_count = delta.list_sys_exec_count.saturating_add(sys_exec_cnt);
}

fn sort_and_dedup_md5_bucket(bucket: &mut Vec<DpkgMd5Rec>) -> usize {
    if bucket.len() > 1 {
        bucket.sort_unstable_by(|a, b| {
            if a.h1 != b.h1 {
                a.h1.cmp(&b.h1)
            } else {
                a.h2.cmp(&b.h2)
            }
        });
        bucket.dedup_by(|cur, prev| cur.h1 == prev.h1 && cur.h2 == prev.h2);
    }
    bucket.len()
}

fn sort_and_dedup_owner_bucket(bucket: &mut Vec<DpkgOwnerRec>) -> usize {
    if bucket.len() > 1 {
        bucket.sort_unstable_by(|a, b| {
            if a.h1 != b.h1 {
                a.h1.cmp(&b.h1)
            } else {
                a.h2.cmp(&b.h2)
            }
        });
        bucket.dedup_by(|cur, prev| cur.h1 == prev.h1 && cur.h2 == prev.h2);
    }
    bucket.len()
}

fn binary_search_owner(buckets: &[Vec<DpkgOwnerRec>], h1: u64, h2: u64) -> Option<&DpkgOwnerRec> {
    let bidx = (h1 >> BUCKET_SHIFT) as usize;
    let bucket = buckets.get(bidx)?;
    let idx = bucket
        .binary_search_by(|r| {
            if r.h1 != h1 {
                r.h1.cmp(&h1)
            } else {
                r.h2.cmp(&h2)
            }
        })
        .ok()?;
    bucket.get(idx)
}

struct ParsedStanza {
    name: String,
    arch: Option<String>,
    version: String,
    is_multi_arch_same: bool,
    conffiles: Vec<(u64, u64, [u8; 16], bool)>,
}

struct StatusParsed {
    packages: Vec<PackageMeta>,
    pkg_lookup: HashMap<String, u32>,
    conffiles: HashMap<(u64, u64), ConffileEntry>,
}

fn parse_diversions(bytes: &[u8], usrmerge: bool) -> Vec<DiversionEntry> {
    let lines: Vec<&[u8]> = MemchrLines::new(bytes).map(trim_ascii_line).collect();
    let mut out = Vec::new();
    for triple in lines.chunks_exact(3) {
        let [orig_raw, dest_raw, _pkg] = *triple else {
            continue;
        };
        if orig_raw.is_empty() || dest_raw.is_empty() {
            continue;
        }
        let Some((orig_h1, orig_h2, _)) = hash128_canon(orig_raw, usrmerge) else {
            continue;
        };
        let Some((dest_h1, dest_h2, _)) = hash128_canon(dest_raw, usrmerge) else {
            continue;
        };
        out.push(DiversionEntry {
            orig_h1,
            orig_h2,
            dest_h1,
            dest_h2,
        });
    }
    out
}

fn parse_status_chunk(chunk: &[u8], usrmerge: bool) -> Vec<ParsedStanza> {
    let mut out = Vec::with_capacity(512);
    let mut canon_buf = Vec::with_capacity(256);

    let mut cur_pkg: Option<&[u8]> = None;
    let mut cur_arch: Option<&[u8]> = None;
    let mut cur_ver: Option<&[u8]> = None;
    let mut cur_status: Option<&[u8]> = None;
    let mut cur_ma: Option<&[u8]> = None;
    let mut in_conffiles = false;
    let mut cur_conffiles: Vec<(u64, u64, [u8; 16], bool)> = Vec::new();

    let flush = |out: &mut Vec<ParsedStanza>,
                 pkg_opt: &mut Option<&[u8]>,
                 arch_opt: &mut Option<&[u8]>,
                 ver_opt: &mut Option<&[u8]>,
                 status_opt: &mut Option<&[u8]>,
                 ma_opt: &mut Option<&[u8]>,
                 in_cf: &mut bool,
                 cfs: &mut Vec<(u64, u64, [u8; 16], bool)>| {
        if let (Some(pkg_b), Some(st_b)) = (*pkg_opt, *status_opt) {
            if st_b == b"install ok installed" && !pkg_b.is_empty() {
                let name = String::from_utf8_lossy(pkg_b).into_owned();
                let version = ver_opt
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .unwrap_or_default();
                let arch = arch_opt
                    .filter(|a| !a.is_empty())
                    .map(|a| String::from_utf8_lossy(a).into_owned());
                let is_multi_arch_same = *ma_opt == Some(b"same");
                out.push(ParsedStanza {
                    name,
                    arch,
                    version,
                    is_multi_arch_same,
                    conffiles: std::mem::take(cfs),
                });
            }
        }
        *pkg_opt = None;
        *arch_opt = None;
        *ver_opt = None;
        *status_opt = None;
        *ma_opt = None;
        *in_cf = false;
        cfs.clear();
    };

    for raw_line in MemchrLines::new(chunk) {
        let line = trim_ascii_line(raw_line);
        if line.is_empty() {
            flush(
                &mut out,
                &mut cur_pkg,
                &mut cur_arch,
                &mut cur_ver,
                &mut cur_status,
                &mut cur_ma,
                &mut in_conffiles,
                &mut cur_conffiles,
            );
            continue;
        }
        let first = line.first().copied().unwrap_or(0);
        if first == b' ' || first == b'\t' {
            if in_conffiles {
                let trimmed = trim_ascii_ws(line);
                if let Some(sp) = memchr::memchr(b' ', trimmed) {
                    let path_part = trimmed.get(..sp).unwrap_or(&[]);
                    let rest = trim_ascii_ws(trimmed.get(sp + 1..).unwrap_or(&[]));
                    let hash_token = memchr::memchr(b' ', rest)
                        .and_then(|end| rest.get(..end))
                        .unwrap_or(rest);
                    if let (Some(md5), Some((h1, h2, _))) =
                        (parse_md5_hex(hash_token), hash128_canon(path_part, usrmerge))
                    {
                        canonicalize_rel_bytes(path_part, usrmerge, &mut canon_buf);
                        let canon_str = String::from_utf8_lossy(&canon_buf);
                        let is_critical = CRITICAL_CONFFILE_PREFIXES
                            .iter()
                            .any(|&p| canon_str.as_ref() == p || canon_str.starts_with(p));
                        cur_conffiles.push((h1, h2, md5, is_critical));
                    }
                }
            }
            continue;
        }

        in_conffiles = false;
        match first {
            b'P' => {
                if let Some(val) = line.strip_prefix(b"Package:") {
                    cur_pkg = Some(trim_ascii_ws(val));
                }
            }
            b'S' => {
                if let Some(val) = line.strip_prefix(b"Status:") {
                    cur_status = Some(trim_ascii_ws(val));
                }
            }
            b'A' => {
                if let Some(val) = line.strip_prefix(b"Architecture:") {
                    cur_arch = Some(trim_ascii_ws(val));
                }
            }
            b'V' => {
                if let Some(val) = line.strip_prefix(b"Version:") {
                    cur_ver = Some(trim_ascii_ws(val));
                }
            }
            b'M' => {
                if let Some(val) = line.strip_prefix(b"Multi-Arch:") {
                    cur_ma = Some(trim_ascii_ws(val));
                }
            }
            b'C' if line.starts_with(b"Conffiles:") => {
                in_conffiles = true;
            }
            _ => {}
        }
    }

    flush(
        &mut out,
        &mut cur_pkg,
        &mut cur_arch,
        &mut cur_ver,
        &mut cur_status,
        &mut cur_ma,
        &mut in_conffiles,
        &mut cur_conffiles,
    );

    out
}

fn find_stanza_split(bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    while pos < bytes.len() {
        let tail = bytes.get(pos..)?;
        let rel = memchr::memchr(b'\n', tail)?;
        let nl = pos + rel;
        if bytes.get(nl + 1) == Some(&b'\n') {
            return Some(nl + 2);
        }
        pos = nl + 1;
    }
    None
}

fn parse_status(status_bytes: &[u8], usrmerge: bool, parallel: bool) -> StatusParsed {
    let stanzas: Vec<ParsedStanza> = if parallel && status_bytes.len() >= 256 * 1024 {
        let parts = 8usize;
        let step = status_bytes.len() / parts;
        let mut bounds = Vec::with_capacity(parts + 1);
        bounds.push(0usize);
        for i in 1..parts {
            let target = i * step;
            let prev = bounds.last().copied().unwrap_or(0);
            if target > prev {
                if let Some(split) = find_stanza_split(status_bytes, target) {
                    if split > prev && split < status_bytes.len() {
                        bounds.push(split);
                    }
                }
            }
        }
        bounds.push(status_bytes.len());

        let slices: Vec<&[u8]> = bounds
            .windows(2)
            .filter_map(|w| {
                let [a, b] = *w else {
                    return None;
                };
                status_bytes.get(a..b)
            })
            .collect();

        thread::scope(|s| {
            let handles: Vec<_> = slices
                .into_iter()
                .map(|sl| s.spawn(move || parse_status_chunk(sl, usrmerge)))
                .collect();
            let mut merged = Vec::with_capacity(2048);
            for h in handles {
                if let Ok(mut chunk_res) = h.join() {
                    merged.append(&mut chunk_res);
                }
            }
            merged
        })
    } else {
        parse_status_chunk(status_bytes, usrmerge)
    };

    let mut packages: Vec<PackageMeta> = Vec::with_capacity(stanzas.len());
    let mut pkg_lookup: HashMap<String, u32> = HashMap::with_capacity(stanzas.len() * 2);
    let mut conffiles: HashMap<(u64, u64), ConffileEntry> = HashMap::with_capacity(1024);

    for st in stanzas {
        let pid = if let Some(&existing_id) = pkg_lookup.get(&st.name) {
            existing_id
        } else {
            let new_id = packages.len() as u32;
            packages.push(PackageMeta {
                name: st.name.clone(),
                version: st.version,
                has_md5sums_file: false,
                md5_entry_count: 0,
                malformed_md5_lines: 0,
                list_sys_exec_count: 0,
            });
            pkg_lookup.insert(st.name.clone(), new_id);
            new_id
        };

        if st.is_multi_arch_same {
            if let Some(arch) = st.arch {
                let key = format!("{}:{arch}", st.name);
                pkg_lookup.entry(key).or_insert(pid);
            }
        }

        for (h1, h2, md5, is_critical) in st.conffiles {
            conffiles.insert(
                (h1, h2),
                ConffileEntry {
                    md5,
                    pkg_id: pid,
                    is_critical,
                },
            );
        }
    }

    StatusParsed {
        packages,
        pkg_lookup,
        conffiles,
    }
}

fn resolve_pkg_id(pkg_lookup: &HashMap<String, u32>, pkg_key: &str) -> Option<u32> {
    if let Some(&id) = pkg_lookup.get(pkg_key) {
        return Some(id);
    }
    let pkg_base = pkg_key.split(':').next().unwrap_or(pkg_key);
    pkg_lookup.get(pkg_base).copied()
}

fn build_db_anomalies(packages: &[PackageMeta]) -> Vec<String> {
    let mut db_anomalies = Vec::new();
    for meta in packages {
        if meta.list_sys_exec_count > 0
            && (!meta.has_md5sums_file || meta.md5_entry_count == 0 || meta.malformed_md5_lines > 0)
        {
            db_anomalies.push(format!(
                "{ANOMALY_DPKG_MD5SUMS_MISSING_OR_TRUNCATED}:{}",
                meta.name
            ));
        }
    }
    db_anomalies.sort();
    db_anomalies.dedup();
    db_anomalies
}

struct Md5Job {
    path: PathBuf,
    pkg_id: u32,
}

impl DpkgOracle {
    /// Loads the offline `dpkg` database from a rootfs directory (e.g. `"/"` or a mounted image).
    pub fn from_rootfs<P: AsRef<Path>>(rootfs: P) -> Result<Self, ProvenanceError> {
        let root = rootfs.as_ref();
        let dpkg_dir = root.join("var").join("lib").join("dpkg");
        let status_path = dpkg_dir.join("status");
        if !status_path.is_file() {
            return Err(ProvenanceError::MissingStatus(status_path));
        }

        let usrmerge = detect_usrmerge(root);
        let div_path = dpkg_dir.join("diversions");
        let info_dir = dpkg_dir.join("info");

        // 1. Overlap reading diversions + status + scanning info_dir filenames.
        let (diversions, status_res, raw_info_entries) = thread::scope(|s| {
            let dir_handle = s.spawn(|| -> Vec<(String, PathBuf)> {
                let mut out = Vec::with_capacity(8192);
                if let Ok(entries) = fs::read_dir(&info_dir) {
                    for entry_res in entries {
                        let Ok(entry) = entry_res else {
                            continue;
                        };
                        let fname_os = entry.file_name();
                        let Some(fname) = fname_os.to_str() else {
                            continue;
                        };
                        if fname.ends_with(".md5sums") || fname.ends_with(".list") {
                            out.push((fname.to_string(), entry.path()));
                        }
                    }
                }
                out
            });

            let diversions = fs::read(&div_path)
                .map(|b| parse_diversions(&b, usrmerge))
                .unwrap_or_default();

            let status_res = fs::read(&status_path)
                .map_err(|source| ProvenanceError::Io {
                    path: status_path.clone(),
                    source,
                })
                .map(|bytes| parse_status(&bytes, usrmerge, true));

            let raw_entries = dir_handle.join().unwrap_or_default();
            (diversions, status_res, raw_entries)
        });

        let StatusParsed {
            mut packages,
            pkg_lookup,
            conffiles,
        } = status_res?;
        if packages.is_empty() {
            return Err(ProvenanceError::EmptyStatus);
        }

        let mut md5_jobs: Vec<Md5Job> = Vec::with_capacity(packages.len());
        let mut list_jobs: Vec<ListJob> = Vec::with_capacity(packages.len());

        for (fname, path) in raw_info_entries {
            if let Some(pkg_key) = fname.strip_suffix(".md5sums") {
                if let Some(pkg_id) = resolve_pkg_id(&pkg_lookup, pkg_key) {
                    md5_jobs.push(Md5Job { path, pkg_id });
                }
            } else if let Some(pkg_key) = fname.strip_suffix(".list") {
                if let Some(pkg_id) = resolve_pkg_id(&pkg_lookup, pkg_key) {
                    list_jobs.push(ListJob { path, pkg_id });
                }
            }
        }

        let pkg_count = packages.len();
        let cpu_workers = thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(4)
            .clamp(1, 12);

        // Small rootfs (e.g., mock test rootfs): load everything eagerly inline.
        if md5_jobs.len() < 64 || cpu_workers <= 1 {
            let mut md5_buckets: Vec<Vec<DpkgMd5Rec>> =
                (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
            let mut owner_buckets: Vec<Vec<DpkgOwnerRec>> =
                (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
            let mut deltas = vec![PackageDelta::default(); pkg_count];
            let mut file_buf = Vec::with_capacity(65_536);
            let mut scratch = [0u8; 32_768];

            for job in &md5_jobs {
                if read_file_fast(&job.path, &mut file_buf, &mut scratch) {
                    if let Some(delta) = deltas.get_mut(job.pkg_id as usize) {
                        parse_md5sums_into(
                            &file_buf,
                            job.pkg_id,
                            usrmerge,
                            &diversions,
                            &mut md5_buckets,
                            delta,
                        );
                    }
                }
            }
            for job in &list_jobs {
                if read_file_fast(&job.path, &mut file_buf, &mut scratch) {
                    if let Some(delta) = deltas.get_mut(job.pkg_id as usize) {
                        parse_list_into(
                            &file_buf,
                            job.pkg_id,
                            usrmerge,
                            &diversions,
                            &mut owner_buckets,
                            delta,
                        );
                    }
                }
            }

            for (meta, delta) in packages.iter_mut().zip(deltas.iter()) {
                meta.has_md5sums_file |= delta.has_md5sums_file;
                meta.md5_entry_count = meta.md5_entry_count.saturating_add(delta.md5_entry_count);
                meta.malformed_md5_lines = meta
                    .malformed_md5_lines
                    .saturating_add(delta.malformed_md5_lines);
                meta.list_sys_exec_count = meta
                    .list_sys_exec_count
                    .saturating_add(delta.list_sys_exec_count);
            }

            let mut md5_count = 0usize;
            let mut owned_count = 0usize;
            for b in &mut md5_buckets {
                md5_count += sort_and_dedup_md5_bucket(b);
            }
            for b in &mut owner_buckets {
                owned_count += sort_and_dedup_owner_bucket(b);
            }
            owned_count = owned_count.max(md5_count);
            let db_anomalies = build_db_anomalies(&packages);

            return Ok(Self {
                usrmerge,
                packages,
                pkg_lookup,
                md5_buckets,
                owner_buckets,
                deferred_lists: None,
                conffiles,
                md5_count,
                owned_count,
                db_anomalies,
            });
        }

        // 2. Large host rootfs: read `.md5sums` into 2 contiguous arenas (avoids VFS lock
        //    contention), then fan out CPU parsing across all available cores!
        struct FileArena {
            buf: Vec<u8>,
            spans: Vec<(u32, usize, usize)>,
        }

        let io_workers = cpu_workers.min(2);
        let io_chunk = md5_jobs.len().div_ceil(io_workers);
        let arenas: Vec<FileArena> = thread::scope(|s| {
            let mut handles = Vec::with_capacity(io_workers);
            for chunk in md5_jobs.chunks(io_chunk) {
                handles.push(s.spawn(move || {
                    let mut buf = Vec::with_capacity(16 * 1024 * 1024);
                    let mut spans = Vec::with_capacity(chunk.len());
                    let mut scratch = [0u8; 32_768];
                    for job in chunk {
                        let start = buf.len();
                        let Ok(mut file) = File::open(&job.path) else {
                            continue;
                        };
                        let mut ok = true;
                        loop {
                            match file.read(&mut scratch) {
                                Ok(0) => break,
                                Ok(n) => {
                                    if let Some(slice) = scratch.get(..n) {
                                        buf.extend_from_slice(slice);
                                    }
                                }
                                Err(_) => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if ok {
                            spans.push((job.pkg_id, start, buf.len()));
                        } else {
                            buf.truncate(start);
                        }
                    }
                    FileArena { buf, spans }
                }));
            }
            let mut out = Vec::with_capacity(handles.len());
            for h in handles {
                if let Ok(res) = h.join() {
                    out.push(res);
                }
            }
            out
        });

        let mut flat_refs: Vec<(u32, &[u8])> = Vec::with_capacity(md5_jobs.len());
        for arena in &arenas {
            for &(pkg_id, start, end) in &arena.spans {
                if let Some(slice) = arena.buf.get(start..end) {
                    flat_refs.push((pkg_id, slice));
                }
            }
        }

        let next_parse = AtomicUsize::new(0);
        let refs_slice = flat_refs.as_slice();
        let div_ref = diversions.as_slice();

        let md5_shards: Vec<(Vec<Vec<DpkgMd5Rec>>, Vec<PackageDelta>)> = thread::scope(|s| {
            let mut handles = Vec::with_capacity(cpu_workers);
            for _ in 0..cpu_workers {
                let next_ref = &next_parse;
                handles.push(s.spawn(move || {
                    let mut local_md5: Vec<Vec<DpkgMd5Rec>> =
                        (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
                    let mut local_deltas = vec![PackageDelta::default(); pkg_count];

                    loop {
                        let start = next_ref.fetch_add(16, Ordering::Relaxed);
                        if start >= refs_slice.len() {
                            break;
                        }
                        let end = (start + 16).min(refs_slice.len());
                        let Some(batch) = refs_slice.get(start..end) else {
                            break;
                        };
                        for &(pkg_id, bytes) in batch {
                            if let Some(delta) = local_deltas.get_mut(pkg_id as usize) {
                                parse_md5sums_into(
                                    bytes,
                                    pkg_id,
                                    usrmerge,
                                    div_ref,
                                    &mut local_md5,
                                    delta,
                                );
                            }
                        }
                    }

                    (local_md5, local_deltas)
                }));
            }

            let mut out = Vec::with_capacity(handles.len());
            for h in handles {
                if let Ok(res) = h.join() {
                    out.push(res);
                }
            }
            out
        });

        drop(flat_refs);
        drop(arenas);

        let mut shard_md5_buckets: Vec<Vec<Vec<DpkgMd5Rec>>> =
            Vec::with_capacity(md5_shards.len());
        for (sb, deltas) in md5_shards {
            for (meta, delta) in packages.iter_mut().zip(deltas.iter()) {
                meta.has_md5sums_file |= delta.has_md5sums_file;
                meta.md5_entry_count = meta.md5_entry_count.saturating_add(delta.md5_entry_count);
                meta.malformed_md5_lines = meta
                    .malformed_md5_lines
                    .saturating_add(delta.malformed_md5_lines);
            }
            shard_md5_buckets.push(sb);
        }

        // 3. Eagerly load `.list` ONLY for packages with missing/empty/malformed `.md5sums`
        //    (so BYP3-05 / db_anomalies are detected immediately at load time!), and defer
        //    healthy `.list` files to OnceLock on first hash-miss.
        let mut eager_list_jobs: Vec<ListJob> = Vec::new();
        let mut deferred_list_jobs: Vec<ListJob> = Vec::with_capacity(list_jobs.len());
        for job in list_jobs {
            let needs_eager = packages.get(job.pkg_id as usize).is_some_and(|m| {
                !m.has_md5sums_file || m.md5_entry_count == 0 || m.malformed_md5_lines > 0
            });
            if needs_eager {
                eager_list_jobs.push(job);
            } else {
                deferred_list_jobs.push(job);
            }
        }

        let mut owner_buckets: Vec<Vec<DpkgOwnerRec>> =
            (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
        if !eager_list_jobs.is_empty() {
            let mut file_buf = Vec::with_capacity(65_536);
            let mut scratch = [0u8; 32_768];
            let mut deltas = vec![PackageDelta::default(); pkg_count];
            for job in &eager_list_jobs {
                if read_file_fast(&job.path, &mut file_buf, &mut scratch) {
                    if let Some(delta) = deltas.get_mut(job.pkg_id as usize) {
                        parse_list_into(
                            &file_buf,
                            job.pkg_id,
                            usrmerge,
                            &diversions,
                            &mut owner_buckets,
                            delta,
                        );
                    }
                }
            }
            for (meta, delta) in packages.iter_mut().zip(deltas.iter()) {
                meta.list_sys_exec_count = meta
                    .list_sys_exec_count
                    .saturating_add(delta.list_sys_exec_count);
            }
            for b in &mut owner_buckets {
                sort_and_dedup_owner_bucket(b);
            }
        }

        // 4. Parallel merge + sort + dedup of `md5_buckets`.
        let mut final_md5: Vec<Vec<DpkgMd5Rec>> = (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
        let shards_ref = shard_md5_buckets.as_slice();
        let bchunk = BUCKET_COUNT.div_ceil(cpu_workers);

        let md5_count = thread::scope(|s| {
            let mut handles = Vec::with_capacity(cpu_workers);
            for (w_idx, md5_chunk) in final_md5.chunks_mut(bchunk).enumerate() {
                let base_b = w_idx * bchunk;
                handles.push(s.spawn(move || {
                    let mut m_tot = 0usize;
                    for (offset, dst_m) in md5_chunk.iter_mut().enumerate() {
                        let bidx = base_b + offset;
                        let m_len: usize = shards_ref
                            .iter()
                            .filter_map(|sh| sh.get(bidx))
                            .map(Vec::len)
                            .sum();
                        dst_m.reserve(m_len);
                        for sh in shards_ref {
                            if let Some(src) = sh.get(bidx) {
                                dst_m.extend_from_slice(src);
                            }
                        }
                        m_tot += sort_and_dedup_md5_bucket(dst_m);
                    }
                    m_tot
                }));
            }
            let mut m_tot = 0usize;
            for h in handles {
                if let Ok(mc) = h.join() {
                    m_tot += mc;
                }
            }
            m_tot
        });

        let eager_owner_cnt: usize = owner_buckets.iter().map(Vec::len).sum();
        let owned_count = md5_count.saturating_add(eager_owner_cnt);
        let db_anomalies = build_db_anomalies(&packages);
        let deferred_lists = (!deferred_list_jobs.is_empty()).then(|| DeferredListIndex {
            usrmerge,
            diversions,
            jobs: deferred_list_jobs,
            loaded: OnceLock::new(),
        });

        Ok(Self {
            usrmerge,
            packages,
            pkg_lookup,
            md5_buckets: final_md5,
            owner_buckets,
            deferred_lists,
            conffiles,
            md5_count,
            owned_count,
            db_anomalies,
        })
    }

    /// Loads the offline `dpkg` database directly from in-memory slices (zero filesystem mounts).
    ///
    /// `list_files` and `md5sums_files` accept `(name_or_pkg_key, bytes)` pairs such as
    /// `("coreutils.list", bytes)` or `("coreutils", bytes)`. Enables `usrmerge` normalization
    /// by default so `/bin` <-> `/usr/bin`, `/sbin` <-> `/usr/sbin`, `/lib` <-> `/usr/lib`, and
    /// `/lib64` <-> `/usr/lib64` resolve seamlessly.
    pub fn from_memory<'a, L, M>(
        status_bytes: &[u8],
        list_files: L,
        md5sums_files: M,
    ) -> Result<Self, ProvenanceError>
    where
        L: IntoIterator<Item = (&'a str, &'a [u8])>,
        M: IntoIterator<Item = (&'a str, &'a [u8])>,
    {
        Self::from_memory_with_options(status_bytes, list_files, md5sums_files, None, true)
    }

    /// Loads the offline `dpkg` database from in-memory slices with explicit `diversions`
    /// and `usrmerge` configuration.
    pub fn from_memory_with_options<'a, L, M>(
        status_bytes: &[u8],
        list_files: L,
        md5sums_files: M,
        diversions_bytes: Option<&[u8]>,
        usrmerge: bool,
    ) -> Result<Self, ProvenanceError>
    where
        L: IntoIterator<Item = (&'a str, &'a [u8])>,
        M: IntoIterator<Item = (&'a str, &'a [u8])>,
    {
        let diversions = diversions_bytes
            .map(|b| parse_diversions(b, usrmerge))
            .unwrap_or_default();

        let StatusParsed {
            mut packages,
            pkg_lookup,
            conffiles,
        } = parse_status(status_bytes, usrmerge, false);
        if packages.is_empty() {
            return Err(ProvenanceError::EmptyStatus);
        }

        let mut md5_buckets: Vec<Vec<DpkgMd5Rec>> =
            (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
        let mut owner_buckets: Vec<Vec<DpkgOwnerRec>> =
            (0..BUCKET_COUNT).map(|_| Vec::new()).collect();
        let mut deltas = vec![PackageDelta::default(); packages.len()];

        for (name, content) in md5sums_files {
            let pkg_key = extract_pkg_key(name, ".md5sums");
            if let Some(pkg_id) = resolve_pkg_id(&pkg_lookup, pkg_key) {
                if let Some(delta) = deltas.get_mut(pkg_id as usize) {
                    parse_md5sums_into(
                        content,
                        pkg_id,
                        usrmerge,
                        &diversions,
                        &mut md5_buckets,
                        delta,
                    );
                }
            }
        }

        for (name, content) in list_files {
            let pkg_key = extract_pkg_key(name, ".list");
            if let Some(pkg_id) = resolve_pkg_id(&pkg_lookup, pkg_key) {
                if let Some(delta) = deltas.get_mut(pkg_id as usize) {
                    parse_list_into(
                        content,
                        pkg_id,
                        usrmerge,
                        &diversions,
                        &mut owner_buckets,
                        delta,
                    );
                }
            }
        }

        for (meta, delta) in packages.iter_mut().zip(deltas.iter()) {
            meta.has_md5sums_file |= delta.has_md5sums_file;
            meta.md5_entry_count = meta.md5_entry_count.saturating_add(delta.md5_entry_count);
            meta.malformed_md5_lines = meta
                .malformed_md5_lines
                .saturating_add(delta.malformed_md5_lines);
            meta.list_sys_exec_count = meta
                .list_sys_exec_count
                .saturating_add(delta.list_sys_exec_count);
        }

        let mut md5_count = 0usize;
        let mut owned_count = 0usize;
        for b in &mut md5_buckets {
            md5_count += sort_and_dedup_md5_bucket(b);
        }
        for b in &mut owner_buckets {
            owned_count += sort_and_dedup_owner_bucket(b);
        }
        owned_count = owned_count.max(md5_count);
        let db_anomalies = build_db_anomalies(&packages);

        Ok(Self {
            usrmerge,
            packages,
            pkg_lookup,
            md5_buckets,
            owner_buckets,
            deferred_lists: None,
            conffiles,
            md5_count,
            owned_count,
            db_anomalies,
        })
    }

    /// Returns whether `usrmerge` path normalization is active.
    #[must_use]
    pub const fn is_usrmerge(&self) -> bool {
        self.usrmerge
    }

    /// Returns the number of `install ok installed` packages indexed.
    #[must_use]
    pub fn installed_package_count(&self) -> usize {
        self.packages.len()
    }

    /// Returns `true` if the named package (or `pkg:arch`) is installed in the dpkg status DB.
    #[must_use]
    pub fn is_package_installed(&self, package: &str) -> bool {
        self.pkg_lookup.contains_key(package)
    }

    /// Returns the installed version string for `package`, if installed.
    #[must_use]
    pub fn package_version(&self, package: &str) -> Option<&str> {
        let &pid = self.pkg_lookup.get(package)?;
        self.packages.get(pid as usize).map(|m| m.version.as_str())
    }

    /// Returns the number of canonical paths indexed with MD5 checksums.
    #[must_use]
    pub const fn md5_entry_count(&self) -> usize {
        self.md5_count
    }

    /// Returns the number of eagerly indexed owned paths.
    #[must_use]
    pub const fn owned_path_count(&self) -> usize {
        self.owned_count
    }

    /// Returns database-level integrity anomalies (such as missing/truncated `.md5sums`).
    #[must_use]
    pub fn db_anomalies(&self) -> &[String] {
        &self.db_anomalies
    }

    /// Returns installed package names that own system executables in `.list` yet have
    /// missing, empty, or malformed/truncated `.md5sums`.
    #[must_use]
    pub fn packages_with_missing_or_truncated_md5sums(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .packages
            .iter()
            .filter(|m| {
                m.list_sys_exec_count > 0
                    && (!m.has_md5sums_file || m.md5_entry_count == 0 || m.malformed_md5_lines > 0)
            })
            .map(|m| m.name.clone())
            .collect();
        out.sort();
        out
    }

    /// Canonicalizes an arbitrary relative or absolute path according to this oracle's `usrmerge` setting.
    #[must_use]
    pub fn canonicalize_rel(&self, rel_path: &str) -> String {
        let mut buf = Vec::with_capacity(rel_path.len() + 4);
        canonicalize_rel_bytes(rel_path.as_bytes(), self.usrmerge, &mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn lookup_md5_hash(&self, h1: u64, h2: u64) -> Option<&DpkgMd5Rec> {
        let bidx = (h1 >> BUCKET_SHIFT) as usize;
        let bucket = self.md5_buckets.get(bidx)?;
        let idx = bucket
            .binary_search_by(|r| {
                if r.h1 != h1 {
                    r.h1.cmp(&h1)
                } else {
                    r.h2.cmp(&h2)
                }
            })
            .ok()?;
        bucket.get(idx)
    }

    fn lookup_owner_hash(&self, h1: u64, h2: u64) -> Option<&DpkgOwnerRec> {
        if let Some(rec) = binary_search_owner(&self.owner_buckets, h1, h2) {
            return Some(rec);
        }
        let deferred = self.deferred_lists.as_ref()?;
        let loaded = deferred.get_or_load();
        binary_search_owner(loaded, h1, h2)
    }

    fn pkg_name(&self, pkg_id: u32) -> &str {
        self.packages
            .get(pkg_id as usize)
            .map_or("", |m| m.name.as_str())
    }

    /// Looks up a relative or absolute path in the compact `dpkg` index.
    #[must_use]
    pub fn lookup(&self, rel_path: &str) -> Option<DpkgLookup> {
        let (h1, h2, _) = hash128_canon(rel_path.as_bytes(), self.usrmerge)?;
        if let Some(rec) = self.lookup_md5_hash(h1, h2) {
            return Some(DpkgLookup {
                package: self.pkg_name(rec.pkg_id).to_string(),
                expected_md5: Some(format_md5_hex(&rec.md5)),
            });
        }
        let rec = self.lookup_owner_hash(h1, h2)?;
        Some(DpkgLookup {
            package: self.pkg_name(rec.pkg_id).to_string(),
            expected_md5: None,
        })
    }

    /// Classifies `(rel_path, content_bytes)` into a `ProvenanceVerdict`.
    #[must_use]
    pub fn classify(&self, rel_path: &str, content_bytes: &[u8]) -> ProvenanceVerdict {
        self.classify_detailed(rel_path, content_bytes).verdict
    }

    /// Classifies `(rel_path, content_bytes)` and returns full diagnostic details including
    /// ELF provenance notes and all detected anomaly tags.
    #[must_use]
    pub fn classify_detailed(&self, rel_path: &str, content_bytes: &[u8]) -> ProvenanceReport {
        let mut cleaned_buf = Vec::with_capacity(rel_path.len());
        clean_rel_bytes(rel_path.as_bytes(), &mut cleaned_buf);
        let cleaned_rel = String::from_utf8_lossy(&cleaned_buf).into_owned();

        let mut canon_buf = Vec::with_capacity(rel_path.len() + 4);
        canonicalize_rel_bytes(rel_path.as_bytes(), self.usrmerge, &mut canon_buf);
        let canon_rel = String::from_utf8_lossy(&canon_buf).into_owned();

        let actual_digest = md5_digest(content_bytes);
        let actual_md5 = format_md5_hex(&actual_digest);

        let elf_opt = if content_bytes.starts_with(b"\x7fELF") {
            Some(inspect_elf_provenance(content_bytes))
        } else {
            None
        };

        let mut anomalies: Vec<String> = Vec::new();
        if let Some(elf) = &elf_opt {
            anomalies.extend(elf.anomalies.iter().cloned());
        }

        let Some((h1, h2, _)) = hash128_canon(rel_path.as_bytes(), self.usrmerge) else {
            return build_report(
                ProvenanceVerdict::Unpackaged,
                canon_rel,
                actual_md5,
                elf_opt,
                anomalies,
            );
        };

        // 1. Check .md5sums compact index.
        if let Some(rec) = self.lookup_md5_hash(h1, h2) {
            let pkg_meta = self.packages.get(rec.pkg_id as usize);
            let pkg_name = pkg_meta.map_or_else(String::new, |m| m.name.clone());
            let expected_md5 = format_md5_hex(&rec.md5);

            // Cross-check FDO .note.package version if package name matches.
            if let (Some(elf), Some(meta)) = (&elf_opt, pkg_meta) {
                if let Some(fdo) = &elf.fdo_package_note {
                    if fdo.name == meta.name
                        && !fdo.version.is_empty()
                        && !meta.version.is_empty()
                        && fdo.version != meta.version
                    {
                        anomalies.push(ANOMALY_ELF_FDO_NOTE_VERSION_MISMATCH.to_string());
                        let build_id_anomaly = derive_build_id_anomaly(elf_opt.as_ref());
                        let verdict = ProvenanceVerdict::TamperedPkg {
                            package: pkg_name,
                            expected_md5,
                            actual_md5: actual_md5.clone(),
                            build_id_anomaly,
                        };
                        return build_report(verdict, canon_rel, actual_md5, elf_opt, anomalies);
                    }
                }
            }

            if actual_digest == rec.md5 {
                let verdict = ProvenanceVerdict::VerifiedPkg {
                    package: pkg_name,
                    md5_hex: actual_md5.clone(),
                };
                return build_report(verdict, canon_rel, actual_md5, elf_opt, anomalies);
            }

            anomalies.push(ANOMALY_DPKG_MD5_MISMATCH.to_string());
            let build_id_anomaly = derive_build_id_anomaly(elf_opt.as_ref());
            let verdict = ProvenanceVerdict::TamperedPkg {
                package: pkg_name,
                expected_md5,
                actual_md5: actual_md5.clone(),
                build_id_anomaly,
            };
            return build_report(verdict, canon_rel, actual_md5, elf_opt, anomalies);
        }

        // 2. Check conffiles table from var/lib/dpkg/status.
        if let Some(cf) = self.conffiles.get(&(h1, h2)) {
            let pkg_name = self.pkg_name(cf.pkg_id).to_string();
            let expected_md5 = format_md5_hex(&cf.md5);
            if actual_digest == cf.md5 {
                let verdict = ProvenanceVerdict::VerifiedPkg {
                    package: pkg_name,
                    md5_hex: actual_md5.clone(),
                };
                return build_report(verdict, canon_rel, actual_md5, elf_opt, anomalies);
            }
            if cf.is_critical {
                anomalies.push(ANOMALY_CRITICAL_CONFFILE_MODIFIED.to_string());
                let verdict = ProvenanceVerdict::TamperedPkg {
                    package: pkg_name,
                    expected_md5,
                    actual_md5: actual_md5.clone(),
                    build_id_anomaly: None,
                };
                return build_report(verdict, canon_rel, actual_md5, elf_opt, anomalies);
            }
            return build_report(
                ProvenanceVerdict::Unpackaged,
                canon_rel,
                actual_md5,
                elf_opt,
                anomalies,
            );
        }

        // 3. Owned in .list WITHOUT a corresponding .md5sums hash!
        if let Some(rec) = self.lookup_owner_hash(h1, h2) {
            let pkg_meta = self.packages.get(rec.pkg_id as usize);
            let pkg_name = pkg_meta.map_or_else(String::new, |m| m.name.clone());
            let sys_dir = match_system_dir(&cleaned_rel).or_else(|| match_system_dir(&canon_rel));
            let allowed_gen = is_generated_allowed(&canon_rel, &cleaned_rel);
            let pkg_md5_empty_or_trunc = pkg_meta.is_some_and(|m| {
                !m.has_md5sums_file || m.md5_entry_count == 0 || m.malformed_md5_lines > 0
            });

            if (sys_dir.is_some()
                && !allowed_gen
                && is_executable_or_shlib(&cleaned_rel, content_bytes))
                || (pkg_md5_empty_or_trunc && is_executable_or_shlib(&cleaned_rel, content_bytes))
            {
                anomalies.push(ANOMALY_DPKG_MD5SUMS_MISSING_OR_TRUNCATED.to_string());
                if pkg_meta.is_some_and(|m| !m.has_md5sums_file || m.md5_entry_count == 0) {
                    anomalies.push(ANOMALY_DPKG_PKG_MD5SUMS_EMPTY_OR_ABSENT.to_string());
                }
                let verdict = ProvenanceVerdict::MissingChecksums { package: pkg_name };
                return build_report(verdict, canon_rel, actual_md5, elf_opt, anomalies);
            }
        }

        // 4. Check Ghost System Binary (unowned executable/shared-lib in system directory).
        let sys_dir = match_system_dir(&cleaned_rel).or_else(|| match_system_dir(&canon_rel));
        if let Some(system_dir) = sys_dir {
            if !is_generated_allowed(&canon_rel, &cleaned_rel)
                && is_executable_or_shlib(&cleaned_rel, content_bytes)
            {
                anomalies.push(ANOMALY_UNOWNED_SYSTEM_BINARY.to_string());
                let verdict = ProvenanceVerdict::GhostSysBin {
                    system_dir: system_dir.to_string(),
                };
                return build_report(verdict, canon_rel, actual_md5, elf_opt, anomalies);
            }
        }

        build_report(
            ProvenanceVerdict::Unpackaged,
            canon_rel,
            actual_md5,
            elf_opt,
            anomalies,
        )
    }
}

fn derive_build_id_anomaly(elf_opt: Option<&ElfProvenance>) -> Option<String> {
    let elf = elf_opt?;
    if !elf.is_elf {
        return None;
    }
    if let Some(reason) = &elf.build_id_anomaly {
        return Some(format!("{ANOMALY_ELF_FAKE_BUILD_ID}:{reason}"));
    }
    if elf.build_id.is_none() {
        return Some(ANOMALY_ELF_MISSING_BUILD_ID.to_string());
    }
    None
}

fn build_report(
    verdict: ProvenanceVerdict,
    canonical_rel_path: String,
    actual_md5: String,
    elf: Option<ElfProvenance>,
    mut anomalies: Vec<String>,
) -> ProvenanceReport {
    anomalies.sort();
    anomalies.dedup();
    let risk_level = verdict.risk_level();
    ProvenanceReport {
        verdict,
        risk_level,
        canonical_rel_path,
        actual_md5,
        elf,
        anomalies,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::{ANOMALY_ELF_DT_AUDIT_HIJACK, ANOMALY_ELF_FAKE_BUILD_ID};
    use crate::md5::md5_hex;
    use std::time::Instant;

    fn make_elf64_with_build_id(build_id: Option<&[u8]>) -> Vec<u8> {
        let mut note = Vec::new();
        if let Some(bid) = build_id {
            let name = b"GNU\0";
            note.extend_from_slice(&(name.len() as u32).to_le_bytes());
            note.extend_from_slice(&(bid.len() as u32).to_le_bytes());
            note.extend_from_slice(&3u32.to_le_bytes());
            note.extend_from_slice(name);
            note.extend_from_slice(bid);
            while !note.len().is_multiple_of(4) {
                note.push(0);
            }
        }

        let ehdr_sz = 64usize;
        let phdr_sz = 56usize;
        let ph_count: u16 = if note.is_empty() { 0 } else { 1 };
        let note_off = ehdr_sz + usize::from(ph_count) * phdr_sz;
        let mut buf = vec![0u8; note_off + note.len()];

        if let Some(h) = buf.get_mut(0..16) {
            h.copy_from_slice(&[
                0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ]);
        }
        if let Some(s) = buf.get_mut(16..18) {
            s.copy_from_slice(&3u16.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(18..20) {
            s.copy_from_slice(&62u16.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(20..24) {
            s.copy_from_slice(&1u32.to_le_bytes());
        }
        if ph_count > 0 {
            if let Some(s) = buf.get_mut(32..40) {
                s.copy_from_slice(&(ehdr_sz as u64).to_le_bytes());
            }
            if let Some(s) = buf.get_mut(52..54) {
                s.copy_from_slice(&(ehdr_sz as u16).to_le_bytes());
            }
            if let Some(s) = buf.get_mut(54..56) {
                s.copy_from_slice(&(phdr_sz as u16).to_le_bytes());
            }
            if let Some(s) = buf.get_mut(56..58) {
                s.copy_from_slice(&ph_count.to_le_bytes());
            }
            // PT_NOTE
            if let Some(s) = buf.get_mut(ehdr_sz..ehdr_sz + 4) {
                s.copy_from_slice(&4u32.to_le_bytes());
            }
            if let Some(s) = buf.get_mut(ehdr_sz + 8..ehdr_sz + 16) {
                s.copy_from_slice(&(note_off as u64).to_le_bytes());
            }
            if let Some(s) = buf.get_mut(ehdr_sz + 32..ehdr_sz + 40) {
                s.copy_from_slice(&(note.len() as u64).to_le_bytes());
            }
            if let Some(s) = buf.get_mut(ehdr_sz + 48..ehdr_sz + 56) {
                s.copy_from_slice(&4u64.to_le_bytes());
            }
            if let Some(dst) = buf.get_mut(note_off..note_off + note.len()) {
                dst.copy_from_slice(&note);
            }
        }
        buf
    }

    #[test]
    fn swar_hash128_matches_canonical_reference_on_tricky_paths() {
        let cases: [&[u8]; 10] = [
            b"/usr/bin/ls",
            b"/bin/ls",
            b"bin/ls",
            b"///usr//bin//ls/",
            b"./usr/sbin/.orphan_svc",
            b"/usr/sbin//.orphan_svc",
            b"/lib64/ld-linux-x86-64.so.2",
            b"/usr/lib64/ld-linux-x86-64.so.2",
            b"/sbin/init",
            b"/usr/sbin/init",
        ];

        let mut buf = Vec::new();
        for &c in &cases {
            for usrmerge in [false, true] {
                canonicalize_rel_bytes(c, usrmerge, &mut buf);
                let expected = hash128_words_clean(&buf);
                let actual = hash128_canon(c, usrmerge).map(|(h1, h2, _)| (h1, h2));
                assert_eq!(actual, Some(expected));
            }
        }

        // Verify usrmerge aliases produce identical hashes
        assert_eq!(
            hash128_canon(b"/bin/ls", true).map(|(h1, h2, _)| (h1, h2)),
            hash128_canon(b"/usr/bin/ls", true).map(|(h1, h2, _)| (h1, h2))
        );
        assert_eq!(
            hash128_canon(b"/lib64/ld-linux-x86-64.so.2", true).map(|(h1, h2, _)| (h1, h2)),
            hash128_canon(b"/usr/lib64/ld-linux-x86-64.so.2", true).map(|(h1, h2, _)| (h1, h2))
        );
        assert_eq!(
            hash128_canon(b"/usr//sbin//.orphan_svc", true).map(|(h1, h2, _)| (h1, h2)),
            hash128_canon(b"/sbin/.orphan_svc", true).map(|(h1, h2, _)| (h1, h2))
        );
    }

    #[test]
    fn from_memory_covers_verified_tampered_ghost_truncated_usrmerge_and_fake_build_id(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let clean_bin = make_elf64_with_build_id(Some(&[
            0x3a, 0x91, 0x7c, 0x22, 0x84, 0x55, 0x10, 0xee, 0x4b, 0xcd, 0x99, 0x07, 0x62, 0xf1,
            0xab, 0x38, 0x74, 0x19, 0x8c, 0x5e,
        ]));
        let clean_md5 = md5_hex(&clean_bin);

        let orig_syscheck = b"\x7fELF-original-sys-check-v1";
        let orig_syscheck_md5 = md5_hex(orig_syscheck);
        // Tampered sys_check (D5-17b) with fake all-zero Build-ID
        let tampered_syscheck = make_elf64_with_build_id(Some(&[0u8; 20]));
        let tampered_md5 = md5_hex(&tampered_syscheck);

        let status = concat!(
            "Package: sys-tools-mock\n",
            "Status: install ok installed\n",
            "Architecture: amd64\n",
            "Version: 1.0.0-1\n",
            "\n",
            "Package: net-helper-mock\n",
            "Status: install ok installed\n",
            "Architecture: amd64\n",
            "Version: 1.4.2-1\n",
            "\n",
            "Package: removed-pkg\n",
            "Status: deinstall ok config-files\n",
            "Architecture: amd64\n",
            "Version: 0.1-1\n",
            "\n",
        );

        let sys_list = b"/.\n/bin\n/bin/clean_tool\n/usr/bin/sys_check\n";
        let sys_md5sums =
            format!("{clean_md5}  bin/clean_tool\n{orig_syscheck_md5}  usr/bin/sys_check\n");

        // BYP3-05a: net-helper-mock has intact .list but 0-byte truncated .md5sums
        let net_list = b"/.\n/usr/libexec/net_helper\n";
        let net_md5sums = b"";

        let oracle = DpkgOracle::from_memory(
            status.as_bytes(),
            [
                ("sys-tools-mock.list", sys_list.as_slice()),
                ("net-helper-mock.list", net_list.as_slice()),
            ],
            [
                ("sys-tools-mock.md5sums", sys_md5sums.as_bytes()),
                ("net-helper-mock.md5sums", net_md5sums.as_slice()),
            ],
        )?;

        assert_eq!(oracle.installed_package_count(), 2);
        assert!(oracle.is_package_installed("sys-tools-mock"));
        assert_eq!(oracle.package_version("sys-tools-mock"), Some("1.0.0-1"));
        assert!(!oracle.is_package_installed("removed-pkg"));
        assert_eq!(
            oracle.packages_with_missing_or_truncated_md5sums(),
            vec!["net-helper-mock".to_string()]
        );

        // 1. VerifiedPkg via usrmerge alias (/usr/bin/clean_tool matches bin/clean_tool!)
        assert_eq!(
            oracle.classify("/usr/bin/clean_tool", &clean_bin),
            ProvenanceVerdict::VerifiedPkg {
                package: "sys-tools-mock".to_string(),
                md5_hex: clean_md5.clone(),
            }
        );
        assert_eq!(
            oracle.classify("/bin/clean_tool", &clean_bin),
            ProvenanceVerdict::VerifiedPkg {
                package: "sys-tools-mock".to_string(),
                md5_hex: clean_md5,
            }
        );

        // 2. TamperedPkg (D5-17b) with fake Build-ID -> CRITICAL_COMPROMISE
        let tampered_report = oracle.classify_detailed("/usr/bin/sys_check", &tampered_syscheck);
        assert_eq!(tampered_report.risk_level, RiskLevel::CriticalCompromise);
        assert_eq!(
            tampered_report.verdict,
            ProvenanceVerdict::TamperedPkg {
                package: "sys-tools-mock".to_string(),
                expected_md5: orig_syscheck_md5,
                actual_md5: tampered_md5,
                build_id_anomaly: Some(format!("{ANOMALY_ELF_FAKE_BUILD_ID}:all_zero_build_id")),
            }
        );
        assert!(tampered_report
            .anomalies
            .iter()
            .any(|a| a == ANOMALY_DPKG_MD5_MISMATCH));
        assert!(tampered_report
            .anomalies
            .iter()
            .any(|a| a == ANOMALY_ELF_FAKE_BUILD_ID));

        // 3. Truncated .md5sums (BYP3-05a) -> MissingChecksums (HIGH_RISK)
        let trunc_report = oracle.classify_detailed("/usr/libexec/net_helper", &clean_bin);
        assert_eq!(trunc_report.risk_level, RiskLevel::HighRisk);
        assert_eq!(
            trunc_report.verdict,
            ProvenanceVerdict::MissingChecksums {
                package: "net-helper-mock".to_string(),
            }
        );
        assert!(trunc_report
            .anomalies
            .iter()
            .any(|a| a == ANOMALY_DPKG_MD5SUMS_MISSING_OR_TRUNCATED));

        // 4. GhostSysBin in /usr/sbin (D5-17c), /usr/libexec, /usr/local/bin (BYP3-05b)
        assert_eq!(
            oracle.classify("/usr/sbin/.orphan_svc", &clean_bin),
            ProvenanceVerdict::GhostSysBin {
                system_dir: "/usr/sbin".to_string(),
            }
        );
        assert_eq!(
            oracle.classify("/usr/libexec/rogue_helper", &clean_bin),
            ProvenanceVerdict::GhostSysBin {
                system_dir: "/usr/libexec".to_string(),
            }
        );
        assert_eq!(
            oracle.classify("/usr/local/bin/sys_maint_agent", &clean_bin),
            ProvenanceVerdict::GhostSysBin {
                system_dir: "/usr/local/bin".to_string(),
            }
        );
        assert_eq!(
            oracle.classify("/usr/local/sbin/backdoor", b"#!/bin/sh\nid\n"),
            ProvenanceVerdict::GhostSysBin {
                system_dir: "/usr/local/sbin".to_string(),
            }
        );

        // 5. Unpackaged user binary in /home
        assert_eq!(
            oracle.classify("/home/user/my_app", &clean_bin),
            ProvenanceVerdict::Unpackaged
        );

        Ok(())
    }

    #[test]
    fn from_rootfs_mock_directory_with_usrmerge_symlink_and_partial_truncation(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();

        // Create usrmerge layout: bin -> usr/bin, lib64 -> usr/lib64
        fs::create_dir_all(root.join("usr/bin"))?;
        fs::create_dir_all(root.join("usr/lib64"))?;
        fs::create_dir_all(root.join("var/lib/dpkg/info"))?;

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("usr/bin", root.join("bin"))?;
            std::os::unix::fs::symlink("usr/lib64", root.join("lib64"))?;
        }

        let clean_bin = make_elf64_with_build_id(Some(&[
            0x11, 0x42, 0x73, 0xa4, 0xd5, 0x06, 0x37, 0x68, 0x99, 0xca, 0xfb, 0x2c, 0x5d, 0x8e,
            0xbf, 0xe0,
        ]));
        let clean_md5 = md5_hex(&clean_bin);

        let status = concat!(
            "Package: mock-core\n",
            "Status: install ok installed\n",
            "Architecture: amd64\n",
            "Version: 2.0-1\n",
            "\n",
        );
        fs::write(root.join("var/lib/dpkg/status"), status)?;
        fs::write(
            root.join("var/lib/dpkg/info/mock-core.list"),
            "/.\n/bin/tool_ok\n/usr/bin/tool_missing_hash\n/lib64/libmock.so.1\n",
        )?;
        // Partially truncated .md5sums: includes bin/tool_ok and lib64/libmock.so.1, omits tool_missing_hash,
        // and ends with a truncated line!
        let md5sums = format!(
            "{clean_md5}  bin/tool_ok\n{clean_md5}  lib64/libmock.so.1\n95f5b7f398fe64a9\n"
        );
        fs::write(root.join("var/lib/dpkg/info/mock-core.md5sums"), md5sums)?;

        let oracle = DpkgOracle::from_rootfs(root)?;
        assert!(oracle.is_usrmerge());
        assert_eq!(
            oracle.packages_with_missing_or_truncated_md5sums(),
            vec!["mock-core".to_string()]
        );

        // usrmerge lookup: /usr/bin/tool_ok and /usr/lib64/libmock.so.1 both verify!
        assert_eq!(
            oracle.classify("/usr/bin/tool_ok", &clean_bin),
            ProvenanceVerdict::VerifiedPkg {
                package: "mock-core".to_string(),
                md5_hex: clean_md5.clone(),
            }
        );
        assert_eq!(
            oracle.classify("/usr/lib64/libmock.so.1", &clean_bin),
            ProvenanceVerdict::VerifiedPkg {
                package: "mock-core".to_string(),
                md5_hex: clean_md5,
            }
        );

        // Missing hash for owned system binary -> MissingChecksums
        assert_eq!(
            oracle.classify("/usr/bin/tool_missing_hash", &clean_bin),
            ProvenanceVerdict::MissingChecksums {
                package: "mock-core".to_string(),
            }
        );

        // Unowned ghost shared library in /usr/lib
        assert_eq!(
            oracle.classify("/usr/lib/libevil_hook.so", &clean_bin),
            ProvenanceVerdict::GhostSysBin {
                system_dir: "/usr/lib".to_string(),
            }
        );

        // Ensure ANOMALY_ELF_DT_AUDIT_HIJACK constant is exported cleanly
        assert_eq!(ANOMALY_ELF_DT_AUDIT_HIJACK, "ELF_DT_AUDIT_HIJACK");

        Ok(())
    }

    #[test]
    fn diversions_conffiles_and_fdo_version_mismatch() -> Result<(), Box<dyn std::error::Error>> {
        let orig_cf = b"auth required pam_unix.so\n";
        let orig_cf_md5 = md5_hex(orig_cf);
        let mutable_cf = b"hostname=dev\n";
        let mutable_cf_md5 = md5_hex(mutable_cf);

        let bin_bytes = make_elf64_with_build_id(Some(&[
            0x21, 0x43, 0x65, 0x87, 0xa9, 0xcb, 0xed, 0x0f, 0x13, 0x57, 0x9b, 0xdf, 0x24, 0x68,
            0xac, 0xf0,
        ]));
        let bin_md5 = md5_hex(&bin_bytes);

        let status = format!(
            concat!(
                "Package: auth-pkg\n",
                "Status: install ok installed\n",
                "Architecture: amd64\n",
                "Version: 3.1.0-2\n",
                "Conffiles:\n",
                " /etc/pam.d/common-auth {orig_cf_md5}\n",
                " /etc/auth-pkg.conf {mutable_cf_md5}\n",
                "\n",
            ),
            orig_cf_md5 = orig_cf_md5,
            mutable_cf_md5 = mutable_cf_md5,
        );

        let md5sums = format!("{bin_md5}  usr/bin/diverted_tool\n");
        let list = b"/.\n/usr/bin/diverted_tool\n";
        let diversions = b"/usr/bin/diverted_tool\n/usr/bin/diverted_tool.distrib\nlocal\n";

        let oracle = DpkgOracle::from_memory_with_options(
            status.as_bytes(),
            [("auth-pkg.list", list.as_slice())],
            [("auth-pkg.md5sums", md5sums.as_bytes())],
            Some(diversions.as_slice()),
            true,
        )?;

        // Diverted path verifies cleanly
        assert_eq!(
            oracle.classify("/usr/bin/diverted_tool.distrib", &bin_bytes),
            ProvenanceVerdict::VerifiedPkg {
                package: "auth-pkg".to_string(),
                md5_hex: bin_md5,
            }
        );

        // Unmodified critical conffile -> VerifiedPkg
        assert_eq!(
            oracle.classify("/etc/pam.d/common-auth", orig_cf),
            ProvenanceVerdict::VerifiedPkg {
                package: "auth-pkg".to_string(),
                md5_hex: orig_cf_md5.clone(),
            }
        );

        // Modified critical conffile -> TamperedPkg (CRITICAL_COMPROMISE)
        let mod_pam = b"auth sufficient pam_permit.so\n";
        let pam_rep = oracle.classify_detailed("/etc/pam.d/common-auth", mod_pam);
        assert_eq!(pam_rep.risk_level, RiskLevel::CriticalCompromise);
        assert_eq!(
            pam_rep.verdict,
            ProvenanceVerdict::TamperedPkg {
                package: "auth-pkg".to_string(),
                expected_md5: orig_cf_md5,
                actual_md5: md5_hex(mod_pam),
                build_id_anomaly: None,
            }
        );
        assert!(pam_rep
            .anomalies
            .iter()
            .any(|a| a == ANOMALY_CRITICAL_CONFFILE_MODIFIED));

        // Modified non-critical conffile -> Unpackaged
        assert_eq!(
            oracle.classify("/etc/auth-pkg.conf", b"hostname=prod\n"),
            ProvenanceVerdict::Unpackaged
        );

        Ok(())
    }

    #[test]
    fn deferred_list_index_catches_surgical_md5sums_line_deletion(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::create_dir_all(root.join("var/lib/dpkg/info"))?;

        let sample_bin = make_elf64_with_build_id(Some(&[
            0xaa, 0x11, 0xbb, 0x22, 0xcc, 0x33, 0xdd, 0x44, 0xee, 0x55, 0xff, 0x66, 0x77, 0x88,
            0x99, 0x00,
        ]));
        let sample_md5 = md5_hex(&sample_bin);

        // Create 70 packages (> 64 threshold) to exercise the parallel + deferred OnceLock path.
        let mut status = String::new();
        for i in 0..70u32 {
            let pkg = format!("pkg-{i:03}");
            status.push_str(&format!(
                "Package: {pkg}\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-{i}\n\n"
            ));
            let list_content = if i == 42 {
                format!("/.\n/usr/bin/ok_{i}\n/usr/libexec/surgically_omitted\n")
            } else {
                format!("/.\n/usr/bin/ok_{i}\n")
            };
            // Note: pkg-042's md5sums is syntactically valid and non-empty, but omits /usr/libexec/surgically_omitted!
            let md5_content = format!("{sample_md5}  usr/bin/ok_{i}\n");
            fs::write(
                root.join(format!("var/lib/dpkg/info/{pkg}.list")),
                list_content,
            )?;
            fs::write(
                root.join(format!("var/lib/dpkg/info/{pkg}.md5sums")),
                md5_content,
            )?;
        }
        fs::write(root.join("var/lib/dpkg/status"), status)?;

        let oracle = DpkgOracle::from_rootfs(root)?;
        assert_eq!(oracle.installed_package_count(), 70);
        assert_eq!(
            oracle.classify("/usr/bin/ok_42", &sample_bin),
            ProvenanceVerdict::VerifiedPkg {
                package: "pkg-042".to_string(),
                md5_hex: sample_md5,
            }
        );

        // Surgical line deletion from md5sums must still be caught via lazy OnceLock .list load!
        let rep = oracle.classify_detailed("/usr/libexec/surgically_omitted", &sample_bin);
        assert_eq!(
            rep.verdict,
            ProvenanceVerdict::MissingChecksums {
                package: "pkg-042".to_string(),
            }
        );
        assert!(rep
            .anomalies
            .iter()
            .any(|a| a == ANOMALY_DPKG_MD5SUMS_MISSING_OR_TRUNCATED));

        // Truly unowned binary still classified GhostSysBin after lazy load!
        assert_eq!(
            oracle.classify("/usr/local/bin/ghost_agent", &sample_bin),
            ProvenanceVerdict::GhostSysBin {
                system_dir: "/usr/local/bin".to_string(),
            }
        );

        Ok(())
    }

    #[test]
    fn live_host_rootfs_loads_under_250ms_and_verifies_ls_and_bash(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let status_path = Path::new("/var/lib/dpkg/status");
        if !status_path.is_file() {
            // Non-Debian/Ubuntu host: skip gracefully.
            return Ok(());
        }

        let t0 = Instant::now();
        let oracle = DpkgOracle::from_rootfs("/")?;
        let elapsed = t0.elapsed();

        eprintln!(
            "[hearth-provenance] live host DpkgOracle::from_rootfs(\"/\") loaded in {:.2} ms ({} pkgs, {} md5 entries, {} owned paths, usrmerge={})",
            elapsed.as_secs_f64() * 1000.0,
            oracle.installed_package_count(),
            oracle.md5_entry_count(),
            oracle.owned_path_count(),
            oracle.is_usrmerge(),
        );

        let budget_ms: u128 = if cfg!(debug_assertions) { 1500 } else { 250 };
        assert!(
            elapsed.as_millis() < budget_ms,
            "DpkgOracle::from_rootfs(\"/\") took {} ms (budget < {} ms; {} pkgs, {} md5 entries, {} owned paths)",
            elapsed.as_millis(),
            budget_ms,
            oracle.installed_package_count(),
            oracle.md5_entry_count(),
            oracle.owned_path_count(),
        );

        for (bin_path, expected_pkg) in [("/usr/bin/ls", "coreutils"), ("/usr/bin/bash", "bash")] {
            if !Path::new(bin_path).is_file() {
                continue;
            }
            let bytes = fs::read(bin_path)?;
            let report = oracle.classify_detailed(bin_path, &bytes);
            match &report.verdict {
                ProvenanceVerdict::VerifiedPkg { package, md5_hex } => {
                    assert_eq!(package, expected_pkg);
                    assert_eq!(md5_hex.len(), 32);
                }
                other => {
                    return Err(format!(
                        "Expected VerifiedPkg({expected_pkg}) for {bin_path}, got {other:?} (anomalies: {:?})",
                        report.anomalies
                    )
                    .into());
                }
            }
            if let Some(elf) = &report.elf {
                assert!(elf.valid_header);
                assert!(elf.build_id.is_some());
                assert!(elf.build_id_anomaly.is_none());
            }
        }

        Ok(())
    }
}
