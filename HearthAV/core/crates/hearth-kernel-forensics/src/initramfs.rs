//! Multi-segment streaming virtual-root CPIO (`070701` newc / `070702` crc) Initramfs
//! Forensic Analyzer.
//!
//! Invariants:
//!   - ZERO host disk writes (100% in-memory virtual root).
//!   - Strict decompression bomb caps (`MAX_TOTAL_BYTES = 128 MiB`, `MAX_RATIO = 32.0` once `> 2 MiB`,
//!     `MAX_MEMBERS = 50_000`, `MAX_SEGMENTS = 16`).
//!   - Exact end-of-frame offset tracking across concatenated microcode + gzip/xz/zstd/lz4/bzip2
//!     segments with NUL padding resync and trailing non-CPIO overlay detection.
//!   - Usrmerge canonicalization + `./` normalization to catch later-segment shadowing.

use crate::codecs::{
    decompress_single_blob, detect_stream_codec, parse_zstd_frame_boundary,
    stream_decompress_segment, CodecError, StreamCodec, MAGIC_CPIO_CRC, MAGIC_CPIO_NEWC,
};
use crate::ebpf::{analyze_ebpf_bytes, read_file_bounded};
use crate::elf::{is_em_bpf_header, parse_elf_structure, ELF_MAGIC, ET_REL};
use crate::lkm::analyze_lkm_bytes;
use crate::types::{
    sanitize_bytes_name, sanitize_str, sanitize_text_preview, sha256_hex, shannon_entropy,
    ForensicReport, ReportBuilder, Severity, DECOMP_CHUNK_SIZE, MAX_CPIO_NAME_BYTES,
    MAX_LKM_DECOMPRESSED_BYTES, MAX_MEMBERS, MAX_MEMBER_BUFFER_BYTES, MAX_RATIO,
    MAX_RAW_ARTIFACT_BYTES, MAX_SEGMENTS, MAX_TEXT_INSPECT_BYTES, MAX_TOTAL_BYTES,
};
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

// File mode type masks (POSIX S_IFMT)
const S_IFMT: u32 = 0o170_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;
const S_IFLNK: u32 = 0o120_000;

#[inline]
fn is_dir_mode(mode: u32) -> bool {
    (mode & S_IFMT) == S_IFDIR
}
#[inline]
fn is_reg_mode(mode: u32) -> bool {
    (mode & S_IFMT) == S_IFREG
}
#[inline]
fn is_lnk_mode(mode: u32) -> bool {
    (mode & S_IFMT) == S_IFLNK
}

const INITRAMFS_CRITICAL_PREFIXES: &[&str] = &[
    "scripts/",
    "usr/share/initramfs-tools/scripts/",
    "cryptroot/",
    "conf/",
    "bin/",
    "sbin/",
    "usr/bin/",
    "usr/sbin/",
    "etc/systemd/",
    "usr/lib/systemd/",
    "lib/systemd/",
    "etc/udev/",
    "usr/lib/udev/",
    "lib/udev/",
    "lib/modules/",
    "usr/lib/modules/",
];

const INITRAMFS_CRITICAL_EXACT: &[&str] = &[
    "init",
    "linuxrc",
    "etc/crypttab",
    "etc/fstab",
    "etc/passwd",
    "etc/shadow",
    "etc/ld.so.preload",
];

const STANDARD_INITRAMFS_HOOK_SCRIPTS: &[&str] = &[
    "ORDER",
    "all_generic_ide",
    "blacklist",
    "brltty",
    "btrfs",
    "casper",
    "console_setup",
    "cryptgnupg",
    "cryptopensc",
    "cryptroot",
    "cryptroot-unlock",
    "dmraid",
    "dropbear",
    "fixrtc",
    "framebuffer",
    "fsck",
    "functions",
    "iscsi",
    "keymap",
    "klibc",
    "live",
    "local",
    "lvm2",
    "mdadm",
    "multipath",
    "nfs",
    "ntfs_3g",
    "overlay",
    "panic",
    "plymouth",
    "resume",
    "system76",
    "thermal",
    "udev",
    "zfs",
];

const STANDARD_UDEV_RUN_BINARIES: &[&str] = &[
    "modprobe",
    "/sbin/modprobe",
    "/usr/sbin/modprobe",
    "kmod",
    "/bin/kmod",
    "/usr/bin/kmod",
    "blkid",
    "/sbin/blkid",
    "/usr/sbin/blkid",
    "lvm",
    "/sbin/lvm",
    "/usr/sbin/lvm",
    "mdadm",
    "/sbin/mdadm",
    "/usr/sbin/mdadm",
    "dmsetup",
    "/sbin/dmsetup",
    "/usr/sbin/dmsetup",
    "udevadm",
    "/bin/udevadm",
    "/usr/bin/udevadm",
    "/sbin/udevadm",
    "btrfs",
    "/sbin/btrfs",
    "/usr/sbin/btrfs",
    "vgchange",
    "/sbin/vgchange",
    "/usr/sbin/vgchange",
    "plymouth",
    "/bin/plymouth",
    "/usr/bin/plymouth",
    "ata_id",
    "scsi_id",
    "cdrom_id",
    "mtd_probe",
    "v4l_id",
    "hwdb",
    "watershed",
    "/sbin/watershed",
];

const STANDARD_SYSTEMD_INITRD_GENERATORS: &[&str] = &[
    "systemd-cryptsetup-generator",
    "systemd-debug-generator",
    "systemd-fstab-generator",
    "systemd-getty-generator",
    "systemd-gpt-auto-generator",
    "systemd-hibernate-resume-generator",
    "systemd-integritysetup-generator",
    "systemd-pcrphase-generator",
    "systemd-rc-local-generator",
    "systemd-run-generator",
    "systemd-ssh-generator",
    "systemd-system-update-generator",
    "systemd-tpm2-generator",
    "systemd-veritysetup-generator",
    "zram-generator",
    "dracut-rootfs-generator",
];

const STANDARD_CRYPTSETUP_SCRIPTS: &[&str] = &[
    "askpass",
    "decrypt_derived",
    "decrypt_gnupg",
    "decrypt_gnupg-sc",
    "decrypt_keyctl",
    "decrypt_opensc",
    "decrypt_openct",
    "decrypt_ssl",
    "passdev",
];

struct CompiledRegexes {
    net_download_exfil: Regex,
    reverse_shell: Regex,
    raw_block_write: Regex,
    rootfs_persistence_inject: Regex,
    insmod_path: Regex,
    encoded_exec: Regex,
    key_exfil_tee: Regex,
    init_direct_stage_hook: Regex,
    stage_script_path: Regex,
    crypttab_keyscript: Regex,
    cryptroot_susp: Regex,
    udev_run: Regex,
    systemd_exec_tool: Regex,
}

fn regexes() -> Option<&'static CompiledRegexes> {
    static RE: OnceLock<Option<CompiledRegexes>> = OnceLock::new();
    RE.get_or_init(|| {
        Some(CompiledRegexes {
            net_download_exfil: Regex::new(
                r"(?i)\b(curl|wget|nc|ncat|netcat|socat|tftp|scp|sftp)\b|/dev/(tcp|udp)/",
            )
            .ok()?,
            reverse_shell: Regex::new(
                r"(?i)\b(bash|sh|dash|ash)\s+-i\b|>&\s*/dev/tcp/|mkfifo\s+.*\b(nc|sh|bash)\b",
            )
            .ok()?,
            raw_block_write: Regex::new(
                r"(?i)\bdd\b[^\n]*\bof=/dev/(sd[a-z]|nvme\d|vd[a-z]|hd[a-z]|mmcblk\d)|>\s*/dev/(sd[a-z]|nvme\d|vd[a-z])",
            )
            .ok()?,
            rootfs_persistence_inject: Regex::new(
                r"(?i)(rootmnt|sysroot|newroot)[^\n]*(/etc/ld\.so\.preload|/etc/shadow|/etc/sudoers|/etc/cron|/etc/systemd/|\.ssh/authorized_keys)",
            )
            .ok()?,
            insmod_path: Regex::new(r"(?i)\binsmod\s+(/\S+)").ok()?,
            encoded_exec: Regex::new(
                r"(?i)\bbase64\s+(?:-d|-D|--decode)\b[^\n]*\|\s*(?:/?(?:usr/)?s?bin/)?(?:ba|da|a)?sh\b|\bbase64\s+(?:-d|-D|--decode)\b[^\n]*\|\s*eval\b|\beval\s+\$\(|\bprintf\b[^\n]*(?:\\x[0-9a-fA-F]{2}){4,}|\bprintf\b[^\n]*(?:\\[0-7]{3}){4,}|\bxxd\s+-r\b[^\n]*\|\s*(?:/?(?:usr/)?s?bin/)?(?:ba|da|a)?sh\b",
            )
            .ok()?,
            key_exfil_tee: Regex::new(
                r"(?i)\b(askpass|cryptsetup|passphrase)\b[^\n]*\|\s*tee\b|\btee\s+(-a\s+)?/(tmp|run|dev/shm|var)",
            )
            .ok()?,
            init_direct_stage_hook: Regex::new(
                r#"(?m)^\s*(?:\.|source|sh|exec)?\s*["']?/?(scripts/(?:init-top|init-premount|init-bottom|local-top|local-premount|local-bottom|nfs-top|nfs-premount|nfs-bottom)/([A-Za-z0-9_.\-]+))["']?"#,
            )
            .ok()?,
            stage_script_path: Regex::new(
                r"^(?:usr/share/initramfs-tools/)?scripts/(init-top|init-premount|init-bottom|local-top|local-premount|local-bottom|nfs-top|nfs-premount|nfs-bottom)/([^/]+)$",
            )
            .ok()?,
            crypttab_keyscript: Regex::new(r"(?i)\bkeyscript\s*=\s*([^\s,#]+)").ok()?,
            cryptroot_susp: Regex::new(
                r"(?i)(/tmp/|/dev/shm/|key_tap|keytap|synth_|\btee\b|\bcurl\b|\bwget\b|\bnc\b)",
            )
            .ok()?,
            udev_run: Regex::new(
                r#"(?P<kind>RUN(?:\{[^}]*\})?|IMPORT\{program\}|PROGRAM)\s*(?P<op>\+?=)\s*(?:"(?P<val>[^"]*)"|'(?P<sval>[^']*)')"#,
            )
            .ok()?,
            systemd_exec_tool: Regex::new(r"\b(bpftool|insmod)\b").ok()?,
        })
    })
    .as_ref()
}

fn find_suspicious_script_patterns(text: &str) -> Vec<(&'static str, String)> {
    let mut hits = Vec::new();
    let Some(re) = regexes() else {
        return hits;
    };
    let simple_checks: &[(&str, &Regex)] = &[
        ("net_download_exfil", &re.net_download_exfil),
        ("reverse_shell", &re.reverse_shell),
        ("raw_block_write", &re.raw_block_write),
        ("rootfs_persistence_inject", &re.rootfs_persistence_inject),
        ("encoded_exec", &re.encoded_exec),
        ("key_exfil_tee", &re.key_exfil_tee),
    ];
    for &(name, pat) in simple_checks {
        if let Some(m) = pat.find(text) {
            hits.push((name, m.as_str().to_string()));
        }
    }
    for cap in re.insmod_path.captures_iter(text) {
        if let (Some(full), Some(p)) = (cap.get(0), cap.get(1)) {
            let ps = p.as_str();
            if !ps.starts_with("/lib/modules/") && !ps.starts_with("/usr/lib/modules/") {
                hits.push(("nonstandard_insmod", full.as_str().to_string()));
                break;
            }
        }
    }
    hits
}

pub fn is_ko_extension(low_path: &str) -> bool {
    low_path.ends_with(".ko")
        || low_path.ends_with(".ko.zst")
        || low_path.ends_with(".ko.xz")
        || low_path.ends_with(".ko.gz")
        || low_path.ends_with(".ko.bz2")
        || low_path.ends_with(".ko.lz4")
}

pub fn strip_ko_extension(path: &str) -> &str {
    for ext in &[".ko.zst", ".ko.xz", ".ko.gz", ".ko.bz2", ".ko.lz4", ".ko"] {
        if let Some(stem) = path.strip_suffix(ext) {
            return stem;
        }
    }
    path
}

fn posix_normpath(path: &str) -> String {
    let is_abs = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            if let Some(&last) = parts.last() {
                if last != ".." {
                    parts.pop();
                    continue;
                }
            }
            if !is_abs {
                parts.push("..");
            }
        } else {
            parts.push(comp);
        }
    }
    let joined = parts.join("/");
    if is_abs {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

fn posix_dirname(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => path.get(..idx).unwrap_or(""),
        None => "",
    }
}

fn posix_basename(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => path.get(idx + 1..).unwrap_or(""),
        None => path,
    }
}

// ---------------------------------------------------------------------------
// Path Normalization & Virtual-Root Symlink Resolution
// ---------------------------------------------------------------------------

struct PathFlags {
    has_embedded_nul: bool,
    is_absolute: bool,
    has_dotdot: bool,
    raw_sanitized: String,
}

fn normalize_cpio_path(raw_name: &[u8]) -> (String, PathFlags) {
    let trimmed = raw_name.strip_suffix(b"\x00").unwrap_or(raw_name);
    let has_embedded_nul = memchr::memchr(0, trimmed).is_some();
    let san = sanitize_bytes_name(trimmed);

    let without_nul: Vec<u8> = trimmed.iter().copied().filter(|&b| b != 0).collect();
    let text = String::from_utf8_lossy(&without_nul);
    let is_absolute = text.starts_with('/');
    let mut has_dotdot = false;
    let mut clean_parts: Vec<&str> = Vec::new();
    for p in text.split('/') {
        if p == ".." {
            has_dotdot = true;
            clean_parts.pop();
        } else if p.is_empty() || p == "." {
            continue;
        } else {
            clean_parts.push(p);
        }
    }
    let norm_joined = clean_parts.join("/");
    let norm_safe = sanitize_bytes_name(norm_joined.as_bytes()).text;
    (
        norm_safe,
        PathFlags {
            has_embedded_nul,
            is_absolute,
            has_dotdot,
            raw_sanitized: san.text,
        },
    )
}

fn is_critical_initramfs_path(norm_path: &str) -> bool {
    INITRAMFS_CRITICAL_EXACT.contains(&norm_path)
        || INITRAMFS_CRITICAL_PREFIXES
            .iter()
            .any(|p| norm_path.starts_with(p))
}

fn is_benign_usrmerge_symlink(link_path: &str, target: &str) -> bool {
    match link_path {
        "bin" => matches!(target, "usr/bin" | "/usr/bin"),
        "sbin" => matches!(target, "usr/sbin" | "/usr/sbin"),
        "lib" => matches!(target, "usr/lib" | "/usr/lib"),
        "lib64" => matches!(target, "usr/lib64" | "/usr/lib64"),
        "lib32" => matches!(target, "usr/lib32" | "/usr/lib32"),
        "libx32" => matches!(target, "usr/libx32" | "/usr/libx32"),
        "var/run" => matches!(target, "../run" | "/run" | "run"),
        "var/lock" => matches!(target, "../run/lock" | "/run/lock" | "run/lock"),
        _ => false,
    }
}

fn symlink_escapes_virtual_root(link_path: &str, target: &str) -> bool {
    if target.starts_with('/') {
        return false;
    }
    let parent = posix_dirname(link_path);
    let mut depth: isize = parent
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .count() as isize;
    for comp in target.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            depth -= 1;
            if depth < 0 {
                return true;
            }
        } else {
            depth += 1;
        }
    }
    false
}

fn resolve_virtual_parent_symlinks(
    norm_path: &str,
    virtual_symlinks: &HashMap<String, String>,
    max_hops: usize,
) -> String {
    let mut cur = norm_path.to_string();
    for _ in 0..max_hops {
        let parts: Vec<&str> = cur.split('/').collect();
        let mut changed = false;
        for depth_i in 1..parts.len() {
            let parent_p = parts.get(..depth_i).unwrap_or(&[]).join("/");
            if let Some(sym_t) = virtual_symlinks.get(&parent_p) {
                if symlink_escapes_virtual_root(&parent_p, sym_t) {
                    break;
                }
                let target_base = if let Some(stripped) = sym_t.strip_prefix('/') {
                    stripped.to_string()
                } else {
                    let pdir = posix_dirname(&parent_p);
                    let joined = if pdir.is_empty() {
                        sym_t.clone()
                    } else {
                        format!("{pdir}/{sym_t}")
                    };
                    posix_normpath(&joined)
                        .trim_start_matches('/')
                        .to_string()
                };
                if target_base.starts_with("..") {
                    break;
                }
                let rest = parts.get(depth_i..).unwrap_or(&[]).join("/");
                let new_cur = if target_base.is_empty() || target_base == "." {
                    rest
                } else {
                    format!("{target_base}/{rest}")
                };
                if new_cur != cur {
                    cur = new_cur;
                    changed = true;
                }
                break;
            }
        }
        if !changed {
            break;
        }
    }
    cur
}

fn resolve_virtual_symlink_target(
    link_path: &str,
    virtual_symlinks: &HashMap<String, String>,
    max_hops: usize,
) -> String {
    let mut cur = link_path.to_string();
    for _ in 0..max_hops {
        cur = resolve_virtual_parent_symlinks(&cur, virtual_symlinks, 4);
        let Some(sym_t) = virtual_symlinks.get(&cur) else {
            break;
        };
        if symlink_escapes_virtual_root(&cur, sym_t) {
            break;
        }
        let nxt = if let Some(stripped) = sym_t.strip_prefix('/') {
            stripped.to_string()
        } else {
            let pdir = posix_dirname(&cur);
            let joined = if pdir.is_empty() {
                sym_t.clone()
            } else {
                format!("{pdir}/{sym_t}")
            };
            posix_normpath(&joined)
                .trim_start_matches('/')
                .to_string()
        };
        if nxt == cur || nxt.starts_with("..") {
            break;
        }
        cur = nxt;
    }
    cur
}

fn should_buffer_initramfs_member(norm_path: &str, mode: u32, filesize: usize) -> bool {
    if filesize == 0 || filesize > MAX_MEMBER_BUFFER_BYTES {
        return false;
    }
    if is_lnk_mode(mode) {
        return filesize <= 8192;
    }
    if !is_reg_mode(mode) {
        return false;
    }
    let low = norm_path.to_ascii_lowercase();
    if is_ko_extension(&low) {
        return true;
    }
    if INITRAMFS_CRITICAL_EXACT.contains(&low.as_str()) {
        return filesize <= MAX_TEXT_INSPECT_BYTES;
    }
    const TEXT_PREFIXES: &[&str] = &[
        "scripts/",
        "usr/share/initramfs-tools/scripts/",
        "cryptroot/",
        "conf/",
        "etc/udev/",
        "lib/udev/",
        "usr/lib/udev/",
        "etc/systemd/",
        "lib/systemd/",
        "usr/lib/systemd/",
        "etc/modules-load.d/",
        "lib/cryptsetup/",
        "usr/lib/cryptsetup/",
        "usr/lib/dracut/",
    ];
    if TEXT_PREFIXES.iter().any(|p| low.starts_with(p)) {
        return filesize <= MAX_TEXT_INSPECT_BYTES;
    }
    filesize <= 512 * 1024
}

// ---------------------------------------------------------------------------
// Zero-Disk-Write Streaming CPIO newc (070701) / crc (070702) State Machine
// ---------------------------------------------------------------------------

fn parse_cpio_hex8(buf: &[u8]) -> Option<u32> {
    if buf.len() != 8 {
        return None;
    }
    let mut val = 0u32;
    for &b in buf {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'a'..=b'f' => (b - b'a' + 10) as u32,
            b'A'..=b'F' => (b - b'A' + 10) as u32,
            _ => return None,
        };
        val = (val << 4) | d;
    }
    Some(val)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpioState {
    Header,
    Name,
    Data,
    DataPad,
    TrailerSkip,
    Done,
}

struct CpioHeader {
    mode: u32,
    filesize: usize,
    namesize: usize,
    name_pad: usize,
    data_pad: usize,
}

struct CpioMemberRecord {
    segment_index: usize,
    codec: &'static str,
    raw_name: Vec<u8>,
    mode: u32,
    filesize: usize,
    sha256: String,
    content: Option<Vec<u8>>,
    sniff: Vec<u8>,
}

struct StreamingCpioParser {
    segment_index: usize,
    codec: &'static str,
    max_members_remaining: usize,
    buf: Vec<u8>,
    state: CpioState,
    cur_hdr: Option<CpioHeader>,
    cur_raw_name: Vec<u8>,
    cur_hasher: Sha256,
    cur_buf: Option<Vec<u8>>,
    cur_data_rem: usize,
    cur_pad_rem: usize,
    cur_sniff: Vec<u8>,
    member_count: usize,
    trailer_seen: bool,
    bytes_consumed: usize,
    malformed_reason: Option<String>,
    trailing_nonzero_bytes: usize,
    trailing_sample: Vec<u8>,
}

impl StreamingCpioParser {
    fn new(segment_index: usize, codec: &'static str, max_members_remaining: usize) -> Self {
        Self {
            segment_index,
            codec,
            max_members_remaining,
            buf: Vec::new(),
            state: CpioState::Header,
            cur_hdr: None,
            cur_raw_name: Vec::new(),
            cur_hasher: Sha256::new(),
            cur_buf: None,
            cur_data_rem: 0,
            cur_pad_rem: 0,
            cur_sniff: Vec::new(),
            member_count: 0,
            trailer_seen: false,
            bytes_consumed: 0,
            malformed_reason: None,
            trailing_nonzero_bytes: 0,
            trailing_sample: Vec::new(),
        }
    }

    fn record_trailing(&mut self, slice: &[u8]) {
        if let Some(nz_pos) = slice.iter().position(|&b| b != 0) {
            if let Some(nz) = slice.get(nz_pos..) {
                self.trailing_nonzero_bytes = self.trailing_nonzero_bytes.saturating_add(nz.len());
                if self.trailing_sample.len() < 64 {
                    let take = (64 - self.trailing_sample.len()).min(nz.len());
                    if let Some(s) = nz.get(..take) {
                        self.trailing_sample.extend_from_slice(s);
                    }
                }
            }
        }
    }

    fn feed(&mut self, chunk: &[u8], on_member: &mut dyn FnMut(CpioMemberRecord)) {
        if chunk.is_empty() || self.malformed_reason.is_some() {
            return;
        }
        if self.state == CpioState::Done {
            self.record_trailing(chunk);
            return;
        }

        self.buf.extend_from_slice(chunk);
        let mut view_pos = 0usize;
        let buf_len = self.buf.len();

        while view_pos < buf_len && self.malformed_reason.is_none() {
            match self.state {
                CpioState::Header => {
                    if self.member_count == 0 && self.buf.get(view_pos).copied() == Some(0) {
                        let rem = self.buf.get(view_pos..buf_len).unwrap_or(&[]);
                        let skipped = rem.iter().position(|&b| b != 0).unwrap_or(rem.len());
                        view_pos += skipped;
                        self.bytes_consumed = self.bytes_consumed.saturating_add(skipped);
                    }
                    if buf_len.saturating_sub(view_pos) < 110 {
                        break;
                    }
                    let Some(hdr_raw) = self.buf.get(view_pos..view_pos + 110) else {
                        break;
                    };
                    let magic = hdr_raw.get(..6).unwrap_or(&[]);
                    if magic != MAGIC_CPIO_NEWC && magic != MAGIC_CPIO_CRC {
                        self.malformed_reason =
                            Some(format!("invalid_cpio_magic:{}", hex::encode(magic)));
                        break;
                    }
                    let mut fields = [0u32; 13];
                    let mut bad = false;
                    for (fi, slot) in fields.iter_mut().enumerate() {
                        let start = 6 + fi * 8;
                        let Some(val) = hdr_raw.get(start..start + 8).and_then(parse_cpio_hex8) else {
                            bad = true;
                            break;
                        };
                        *slot = val;
                    }
                    if bad {
                        self.malformed_reason = Some("invalid_cpio_hex_field".to_string());
                        break;
                    }
                    let mode = fields.get(1).copied().unwrap_or(0);
                    let filesize = fields.get(6).copied().unwrap_or(0) as usize;
                    let namesize = fields.get(11).copied().unwrap_or(0) as usize;
                    if namesize == 0 || namesize > MAX_CPIO_NAME_BYTES {
                        self.malformed_reason = Some(format!("invalid_cpio_namesize:{namesize}"));
                        break;
                    }
                    if filesize > MAX_TOTAL_BYTES {
                        self.malformed_reason = Some(format!("invalid_cpio_filesize:{filesize}"));
                        break;
                    }
                    let name_pad = (4 - ((110 + namesize) % 4)) % 4;
                    let data_pad = (4 - (filesize % 4)) % 4;
                    self.cur_hdr = Some(CpioHeader {
                        mode,
                        filesize,
                        namesize,
                        name_pad,
                        data_pad,
                    });
                    view_pos += 110;
                    self.bytes_consumed = self.bytes_consumed.saturating_add(110);
                    self.state = CpioState::Name;
                }
                CpioState::Name => {
                    let Some(hdr) = self.cur_hdr.as_ref() else {
                        self.malformed_reason = Some("missing_cpio_hdr".to_string());
                        break;
                    };
                    let namesize = hdr.namesize;
                    let name_pad = hdr.name_pad;
                    let filesize = hdr.filesize;
                    let data_pad = hdr.data_pad;
                    let mode = hdr.mode;
                    let need = namesize.saturating_add(name_pad);
                    if buf_len.saturating_sub(view_pos) < need {
                        break;
                    }
                    self.cur_raw_name = self
                        .buf
                        .get(view_pos..view_pos + namesize)
                        .unwrap_or(&[])
                        .to_vec();
                    view_pos += need;
                    self.bytes_consumed = self.bytes_consumed.saturating_add(need);

                    let trimmed = self
                        .cur_raw_name
                        .strip_suffix(b"\x00")
                        .unwrap_or(&self.cur_raw_name);
                    if trimmed == b"TRAILER!!!" {
                        self.trailer_seen = true;
                        let skip_tot = filesize.saturating_add(data_pad);
                        if skip_tot == 0 {
                            self.state = CpioState::Done;
                            if view_pos < buf_len {
                                let rem = self.buf.get(view_pos..buf_len).unwrap_or(&[]).to_vec();
                                self.record_trailing(&rem);
                                view_pos = buf_len;
                            }
                            break;
                        }
                        self.cur_data_rem = filesize;
                        self.cur_pad_rem = data_pad;
                        self.state = CpioState::TrailerSkip;
                        continue;
                    }

                    self.member_count += 1;
                    if self.member_count > self.max_members_remaining {
                        self.malformed_reason = Some("max_members_exceeded".to_string());
                        break;
                    }
                    let (norm_path, _) = normalize_cpio_path(&self.cur_raw_name);
                    self.cur_hasher = Sha256::new();
                    self.cur_data_rem = filesize;
                    self.cur_pad_rem = data_pad;
                    self.cur_sniff.clear();
                    self.cur_buf = if should_buffer_initramfs_member(&norm_path, mode, filesize) {
                        Some(Vec::with_capacity(filesize.min(65_536)))
                    } else {
                        None
                    };
                    self.state = CpioState::Data;
                }
                CpioState::TrailerSkip => {
                    let need = self.cur_data_rem.saturating_add(self.cur_pad_rem);
                    let avail = buf_len.saturating_sub(view_pos);
                    let take = need.min(avail);
                    view_pos += take;
                    self.bytes_consumed = self.bytes_consumed.saturating_add(take);
                    if take < need {
                        self.cur_data_rem = need.saturating_sub(take);
                        self.cur_pad_rem = 0;
                        break;
                    }
                    self.state = CpioState::Done;
                    if view_pos < buf_len {
                        let rem = self.buf.get(view_pos..buf_len).unwrap_or(&[]).to_vec();
                        self.record_trailing(&rem);
                        view_pos = buf_len;
                    }
                    break;
                }
                CpioState::Data => {
                    if self.cur_data_rem > 0 {
                        let avail = buf_len.saturating_sub(view_pos);
                        let take = self.cur_data_rem.min(avail);
                        if take > 0 {
                            if let Some(part) = self.buf.get(view_pos..view_pos + take) {
                                self.cur_hasher.update(part);
                                if self.cur_sniff.len() < 24 {
                                    let s_take = (24 - self.cur_sniff.len()).min(part.len());
                                    if let Some(sn) = part.get(..s_take) {
                                        self.cur_sniff.extend_from_slice(sn);
                                    }
                                }
                                if let Some(ref mut cb) = self.cur_buf {
                                    cb.extend_from_slice(part);
                                }
                            }
                            view_pos += take;
                            self.bytes_consumed = self.bytes_consumed.saturating_add(take);
                            self.cur_data_rem -= take;
                        }
                        if self.cur_data_rem > 0 {
                            break;
                        }
                    }
                    let (mode, filesize) = self.cur_hdr.as_ref().map(|h| (h.mode, h.filesize)).unwrap_or((0, 0));
                    let digest = hex::encode(self.cur_hasher.finalize_reset());
                    let rec = CpioMemberRecord {
                        segment_index: self.segment_index,
                        codec: self.codec,
                        raw_name: std::mem::take(&mut self.cur_raw_name),
                        mode,
                        filesize,
                        sha256: digest,
                        content: self.cur_buf.take(),
                        sniff: std::mem::take(&mut self.cur_sniff),
                    };
                    on_member(rec);
                    self.state = CpioState::DataPad;
                }
                CpioState::DataPad => {
                    if self.cur_pad_rem > 0 {
                        let avail = buf_len.saturating_sub(view_pos);
                        let take = self.cur_pad_rem.min(avail);
                        view_pos += take;
                        self.bytes_consumed = self.bytes_consumed.saturating_add(take);
                        self.cur_pad_rem -= take;
                        if self.cur_pad_rem > 0 {
                            break;
                        }
                    }
                    self.state = CpioState::Header;
                }
                CpioState::Done => break,
            }
        }

        if view_pos > 0 {
            self.buf.drain(..view_pos);
        }
    }
}

// ---------------------------------------------------------------------------
// Virtual Root Entry & Rootfs Module Map Lookup
// ---------------------------------------------------------------------------

struct VirtualEntry {
    segment_index: usize,
    codec: &'static str,
    is_dir: bool,
    is_symlink: bool,
    symlink_target: Option<String>,
    sha256: String,
    content: Option<Vec<u8>>,
    sniff: Vec<u8>,
}

/// Build an in-memory `HashMap<String, String>` (canonical relative path & basename -> decompressed SHA-256)
/// from a target rootfs directory (strictly read-only, cycle-safe, never follows symlinks).
pub fn collect_rootfs_modules(rootfs_dir: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(root_real) = rootfs_dir.canonicalize() else {
        return map;
    };
    let mut stack: Vec<(std::path::PathBuf, String, usize)> = vec![(root_real, String::new(), 0)];
    let mut visited = 0usize;

    while let Some((cur_dir, cur_rel, depth)) = stack.pop() {
        if depth > 16 || visited > 20_000 {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&cur_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if cur_rel.is_empty() {
                name.clone()
            } else {
                format!("{cur_rel}/{name}")
            };
            if ft.is_dir() {
                stack.push((entry.path(), rel, depth + 1));
            } else if ft.is_file() {
                visited += 1;
                let low = rel.to_ascii_lowercase();
                if is_ko_extension(&low) {
                    if let Ok((raw, _, _)) = read_file_bounded(&entry.path(), MAX_LKM_DECOMPRESSED_BYTES) {
                        let decomp = decompress_single_blob(&raw, MAX_LKM_DECOMPRESSED_BYTES, MAX_RATIO)
                            .map(|(v, _)| v)
                            .unwrap_or(raw);
                        let digest = sha256_hex(&decomp);
                        map.insert(rel.clone(), digest.clone());
                        // Also insert usrmerge-normalized and stem keys for fast cross-verification
                        if let Some(stripped) = rel.strip_prefix("usr/") {
                            map.entry(stripped.to_string()).or_insert_with(|| digest.clone());
                        } else if rel.starts_with("lib/") {
                            map.entry(format!("usr/{rel}")).or_insert_with(|| digest.clone());
                        }
                        let stem = strip_ko_extension(&rel).to_string();
                        map.entry(stem).or_insert_with(|| digest.clone());
                    }
                }
            }
        }
    }
    map
}

fn lookup_rootfs_module<'a>(
    rootfs_modules: &'a HashMap<String, String>,
    initrd_mod_path: &str,
) -> Option<(&'a str, &'a str)> {
    let mut candidates: Vec<String> = Vec::new();
    let trimmed = initrd_mod_path.trim_start_matches('/');
    candidates.push(trimmed.to_string());
    if let Some(rest) = trimmed.strip_prefix("usr/lib/") {
        candidates.push(format!("lib/{rest}"));
    } else if trimmed.starts_with("lib/") {
        candidates.push(format!("usr/{trimmed}"));
    }

    let mut expanded: Vec<String> = Vec::new();
    for c in &candidates {
        expanded.push(c.clone());
        let stem = strip_ko_extension(c);
        expanded.push(stem.to_string());
        for ext in &[".ko.zst", ".ko.xz", ".ko.gz", ".ko.bz2", ".ko.lz4", ".ko"] {
            expanded.push(format!("{stem}{ext}"));
        }
    }
    // Also support basename lookup if caller passed basename -> sha256
    let base = posix_basename(trimmed);
    expanded.push(base.to_string());
    expanded.push(strip_ko_extension(base).to_string());

    for cand in &expanded {
        if let Some((k, v)) = rootfs_modules.get_key_value(cand.as_str()) {
            return Some((k.as_str(), v.as_str()));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Core Multi-Segment Initramfs Analyzer
// ---------------------------------------------------------------------------

/// Multi-segment streaming virtual-root Initramfs Forensic Analyzer (100% in-memory,
/// zero host disk writes).
pub fn analyze_initramfs_bytes(
    data: &[u8],
    display_name: &str,
    rootfs_modules: Option<&HashMap<String, String>>,
    expected_release: Option<&str>,
    baseline: Option<&HashMap<String, String>>,
) -> ForensicReport {
    let mut rep = ReportBuilder::new(display_name, "initramfs");
    let buf_len = data.len();
    rep.stats.insert("raw_size_bytes".to_string(), json!(buf_len));
    rep.metadata
        .insert("sha256".to_string(), Value::String(sha256_hex(data)));

    if buf_len == 0 {
        rep.add_gap(
            "RESILIENCE_INITRAMFS_EMPTY",
            "Initramfs image is empty (0 bytes)".to_string(),
            json!({ "file_size": 0 }),
            &[],
            None,
        );
        return rep.build();
    }

    let mut virtual_root: BTreeMap<String, VirtualEntry> = BTreeMap::new();
    let mut virtual_symlinks: HashMap<String, String> = HashMap::new();
    let mut segments_meta: Vec<Value> = Vec::new();
    let mut total_decompressed = 0usize;
    let mut total_members = 0usize;

    let mut pos = 0usize;
    let mut seg_idx = 0usize;
    let mut bomb_aborted = false;

    while pos < buf_len {
        // Fast skip NUL alignment padding between segments
        if data.get(pos).copied() == Some(0) {
            let rem = data.get(pos..buf_len).unwrap_or(&[]);
            let nz_off = rem.iter().position(|&b| b != 0).unwrap_or(rem.len());
            pos += nz_off;
        }
        if pos >= buf_len {
            break;
        }

        if seg_idx >= MAX_SEGMENTS {
            rep.add_gap(
                "RESILIENCE_INITRAMFS_MAX_SEGMENTS",
                format!("Initramfs exceeded maximum segment count ({MAX_SEGMENTS})"),
                json!({ "offset": pos, "max_segments": MAX_SEGMENTS }),
                &[],
                None,
            );
            break;
        }

        let Some(codec) = detect_stream_codec(data, pos) else {
            if seg_idx > 0 {
                let trailing = data.get(pos..).unwrap_or(&[]);
                let ent_slice = trailing.get(..trailing.len().min(65_536)).unwrap_or(&[]);
                let head32 = trailing.get(..trailing.len().min(32)).unwrap_or(&[]);
                rep.add_finding(
                    "INITRAMFS_TRAILING_UNPARSED_DATA",
                    Severity::High,
                    "initramfs",
                    format!(
                        "Trailing non-CPIO overlay detected at offset {pos} ({} bytes)",
                        trailing.len()
                    ),
                    json!({
                        "offset": pos,
                        "length": trailing.len(),
                        "entropy": shannon_entropy(ent_slice),
                        "head_hex": hex::encode(head32),
                        "preview": sanitize_text_preview(trailing, 80),
                        "sha256": sha256_hex(trailing),
                    }),
                    &["INITRAMFS_TRAILING_OVERLAY"],
                    None,
                );
            } else {
                let head8 = data.get(..data.len().min(8)).unwrap_or(&[]);
                let head16 = data.get(..data.len().min(16)).unwrap_or(&[]);
                rep.add_gap(
                    "RESILIENCE_INITRAMFS_INVALID_MAGIC",
                    format!(
                        "Unrecognized initramfs magic at offset 0: {}",
                        hex::encode(head8)
                    ),
                    json!({ "offset": 0, "head_hex": hex::encode(head16) }),
                    &[],
                    None,
                );
            }
            break;
        };

        let seg_start = pos;
        if codec == StreamCodec::ZstdSkippable {
            match parse_zstd_frame_boundary(data, pos) {
                Ok((seg_end, _, _)) => {
                    let sz = seg_end.saturating_sub(seg_start);
                    rep.add_gap("INITRAMFS_ZSTD_SKIPPABLE_FRAME", format!("Zstd skippable frame ({sz} B) at offset {seg_start} skipped by kernel decompression"), json!({ "offset": seg_start, "compressed_size": sz }), &[], None);
                    segments_meta.push(json!({ "segment_index": seg_idx, "codec": codec.as_str(), "offset": seg_start, "compressed_size": sz, "decompressed_size": 0, "member_count": 0 }));
                    pos = seg_end;
                    seg_idx += 1;
                    continue;
                }
                Err(CodecError::Corrupt { reason, .. } | CodecError::Bomb { reason, .. }) => {
                    rep.add_gap(
                        "RESILIENCE_INITRAMFS_CORRUPT_STREAM",
                        format!("Corrupt zstd skippable frame at offset {pos}: {reason}"),
                        json!({ "offset": pos, "codec": codec.as_str(), "reason": reason }),
                        &[],
                        None,
                    );
                    break;
                }
            }
        }

        let mut cpio_parser = StreamingCpioParser::new(
            seg_idx,
            codec.as_str(),
            MAX_MEMBERS.saturating_sub(total_members),
        );

        let mut handle_member = |rec: CpioMemberRecord| {
            total_members += 1;
            if is_reg_mode(rec.mode) && rec.filesize > MAX_MEMBER_BUFFER_BYTES { let p = String::from_utf8_lossy(&rec.raw_name).into_owned(); rep.add_gap("RESILIENCE_INITRAMFS_MEMBER_OVERSIZE", format!("Initramfs member {p} ({} B) exceeds buffer cap", rec.filesize), json!({ "path": p, "size": rec.filesize }), &[], None); }
            process_cpio_member(rec, &mut rep, &mut virtual_root, &mut virtual_symlinks);
        };

        let (seg_end, seg_decomp_bytes) = if codec == StreamCodec::CpioRaw {
            let mut cur_p = pos;
            while cur_p < buf_len
                && cpio_parser.state != CpioState::Done
                && cpio_parser.malformed_reason.is_none()
            {
                let end_c = cur_p.saturating_add(DECOMP_CHUNK_SIZE).min(buf_len);
                let chunk = data.get(cur_p..end_c).unwrap_or(&[]);
                cpio_parser.feed(chunk, &mut handle_member);
                cur_p = end_c;
                if total_decompressed.saturating_add(cpio_parser.bytes_consumed) > MAX_TOTAL_BYTES {
                    rep.add_gap(
                        "RESILIENCE_DECOMPRESSION_BOMB",
                        format!(
                            "Uncompressed CPIO segment exceeded {MAX_TOTAL_BYTES} byte budget"
                        ),
                        json!({ "segment_index": seg_idx, "codec": codec.as_str() }),
                        &[],
                        None,
                    );
                    bomb_aborted = true;
                    break;
                }
            }
            if bomb_aborted {
                break;
            }
            let seg_decomp = cpio_parser.bytes_consumed;
            let end_off = seg_start.saturating_add(seg_decomp);
            total_decompressed = total_decompressed.saturating_add(seg_decomp);

            if let Some(reason) = cpio_parser.malformed_reason.as_ref() {
                rep.add_gap(
                    "RESILIENCE_CPIO_MALFORMED",
                    format!("Malformed CPIO segment #{seg_idx}: {reason}"),
                    json!({ "segment_index": seg_idx, "codec": codec.as_str(), "reason": reason }),
                    &[],
                    None,
                );
                break;
            }
            if !cpio_parser.trailer_seen {
                rep.add_gap(
                    "RESILIENCE_CPIO_TRUNCATED",
                    format!("Uncompressed CPIO segment #{seg_idx} ended without TRAILER!!!"),
                    json!({ "segment_index": seg_idx, "codec": codec.as_str() }),
                    &[],
                    None,
                );
                break;
            }
            (end_off, seg_decomp)
        } else {
            let decomp_res = stream_decompress_segment(
                data,
                pos,
                codec,
                total_decompressed,
                MAX_TOTAL_BYTES,
                MAX_RATIO,
                &mut |chunk| {
                    cpio_parser.feed(chunk, &mut handle_member);
                },
            );
            let (end_off, seg_decomp) = match decomp_res {
                Ok(ok) => ok,
                Err(CodecError::Bomb {
                    codec: c_name,
                    compressed_bytes,
                    decompressed_bytes,
                    ratio,
                    reason,
                }) => {
                    let aliases: &[&str] = if ratio > MAX_RATIO {
                        &["RESILIENCE_DECOMPRESSION_RATIO_EXCEEDED"]
                    } else {
                        &[]
                    };
                    rep.add_gap(
                        "RESILIENCE_DECOMPRESSION_BOMB",
                        format!(
                            "Decompression bomb aborted in initramfs segment #{seg_idx} ({c_name}): {reason}"
                        ),
                        json!({
                            "segment_index": seg_idx,
                            "codec": c_name,
                            "compressed_bytes": compressed_bytes,
                            "decompressed_bytes": decompressed_bytes,
                            "ratio": ratio,
                            "reason": reason,
                        }),
                        aliases,
                        None,
                    );
                    bomb_aborted = true;
                    break;
                }
                Err(CodecError::Corrupt {
                    codec: c_name,
                    reason,
                }) => {
                    rep.add_gap(
                        "RESILIENCE_INITRAMFS_CORRUPT_STREAM",
                        format!("Corrupt {c_name} stream at segment #{seg_idx} offset {pos}: {reason}"),
                        json!({
                            "segment_index": seg_idx,
                            "codec": c_name,
                            "offset": pos,
                            "reason": reason,
                        }),
                        &[],
                        None,
                    );
                    break;
                }
            };

            total_decompressed = total_decompressed.saturating_add(seg_decomp);

            if let Some(reason) = cpio_parser.malformed_reason.as_ref() {
                rep.add_gap(
                    "RESILIENCE_CPIO_MALFORMED",
                    format!("Malformed CPIO inside {} segment #{seg_idx}: {reason}", codec.as_str()),
                    json!({ "segment_index": seg_idx, "codec": codec.as_str(), "reason": reason }),
                    &[],
                    None,
                );
                break;
            }

            if !cpio_parser.trailer_seen {
                rep.add_gap("RESILIENCE_CPIO_MISSING_TRAILER", format!("Missing TRAILER!!! in {} segment #{seg_idx}", codec.as_str()), json!({ "segment_index": seg_idx, "codec": codec.as_str() }), &[], None);
            }
            if cpio_parser.trailing_nonzero_bytes > 0 {
                let sample = &cpio_parser.trailing_sample;
                let h32 = sample.get(..sample.len().min(32)).unwrap_or(&[]);
                rep.add_finding(
                    "INITRAMFS_TRAILING_UNPARSED_DATA",
                    Severity::High,
                    "initramfs",
                    format!(
                        "Non-CPIO trailing data ({} bytes) inside {} segment #{seg_idx} after TRAILER!!!",
                        cpio_parser.trailing_nonzero_bytes,
                        codec.as_str()
                    ),
                    json!({
                        "segment_index": seg_idx,
                        "codec": codec.as_str(),
                        "trailing_bytes": cpio_parser.trailing_nonzero_bytes,
                        "head_hex": hex::encode(h32),
                        "preview": sanitize_text_preview(sample, 80),
                    }),
                    &["INITRAMFS_TRAILING_OVERLAY"],
                    None,
                );
            }
            (end_off, seg_decomp)
        };

        segments_meta.push(json!({
            "segment_index": seg_idx,
            "codec": codec.as_str(),
            "offset": seg_start,
            "compressed_size": seg_end.saturating_sub(seg_start),
            "decompressed_size": seg_decomp_bytes,
            "member_count": cpio_parser.member_count,
            "trailer_seen": cpio_parser.trailer_seen,
        }));

        if seg_end <= pos {
            rep.add_gap(
                "RESILIENCE_INITRAMFS_NO_PROGRESS",
                format!("Parser made zero forward progress at offset {pos}"),
                json!({ "offset": pos, "codec": codec.as_str() }),
                &[],
                None,
            );
            break;
        }
        pos = seg_end;
        seg_idx += 1;
    }

    if !bomb_aborted {
        audit_virtual_root(
            &mut rep,
            &virtual_root,
            &virtual_symlinks,
            rootfs_modules,
            expected_release,
            baseline,
        );
    }

    rep.stats
        .insert("segment_count".to_string(), json!(segments_meta.len()));
    rep.metadata
        .insert("segments".to_string(), Value::Array(segments_meta));
    rep.stats
        .insert("total_members_parsed".to_string(), json!(total_members));
    rep.stats.insert(
        "effective_virtual_root_entries".to_string(),
        json!(virtual_root.len()),
    );
    rep.stats.insert(
        "total_decompressed_bytes".to_string(),
        json!(total_decompressed),
    );
    rep.build()
}

fn process_cpio_member(
    rec: CpioMemberRecord,
    rep: &mut ReportBuilder,
    virtual_root: &mut BTreeMap<String, VirtualEntry>,
    virtual_symlinks: &mut HashMap<String, String>,
) {
    let seg_idx = rec.segment_index;
    let codec = rec.codec;
    let is_dir = is_dir_mode(rec.mode);
    let is_symlink = is_lnk_mode(rec.mode);

    let (norm_path, pflags) = normalize_cpio_path(&rec.raw_name);
    let trimmed_raw = rec.raw_name.strip_suffix(b"\x00").unwrap_or(&rec.raw_name);
    rep.check_name_hygiene(trimmed_raw, &format!("initramfs:seg{seg_idx}"));

    // 1. Path traversal / absolute path / embedded NUL check (D2-07)
    if pflags.has_dotdot || pflags.is_absolute || pflags.has_embedded_nul {
        let mut reasons: Vec<&str> = Vec::new();
        if pflags.has_dotdot {
            reasons.push("dotdot_component");
        }
        if pflags.is_absolute {
            reasons.push("leading_slash_absolute");
        }
        if pflags.has_embedded_nul {
            reasons.push("embedded_nul_byte");
        }
        rep.add_finding(
            "INITRAMFS_CPIO_PATH_TRAVERSAL",
            Severity::High,
            "initramfs",
            format!(
                "Unsafe CPIO member path ({}): {}",
                reasons.join(", "),
                pflags.raw_sanitized
            ),
            json!({
                "segment_index": seg_idx,
                "codec": codec,
                "raw_path": pflags.raw_sanitized,
                "reasons": reasons,
            }),
            &["INITRAMFS_PATH_TRAVERSAL_ENTRY"],
            None,
        );
    }

    if norm_path.is_empty() {
        return;
    }

    // 2. Check virtual-root parent symlinks for symlink escape
    let parts: Vec<&str> = norm_path.split('/').collect();
    for depth_i in 1..parts.len() {
        let parent_p = parts.get(..depth_i).unwrap_or(&[]).join("/");
        if let Some(sym_t) = virtual_symlinks.get(&parent_p) {
            if !is_benign_usrmerge_symlink(&parent_p, sym_t) {
                let unsafe_parent = symlink_escapes_virtual_root(&parent_p, sym_t)
                    || sym_t.starts_with("/etc")
                    || sym_t.starts_with("/tmp")
                    || sym_t.starts_with("/var")
                    || sym_t.starts_with("/root")
                    || sym_t.starts_with("/proc")
                    || sym_t.starts_with("/sys")
                    || sym_t.starts_with("/dev");
                if unsafe_parent {
                    rep.add_finding(
                        "INITRAMFS_SYMLINK_ESCAPE",
                        Severity::Critical,
                        "initramfs",
                        format!(
                            "CPIO member '{norm_path}' traverses virtual-root symlink '{parent_p}' -> '{sym_t}'"
                        ),
                        json!({
                            "segment_index": seg_idx,
                            "member_path": norm_path,
                            "symlink_parent": parent_p,
                            "symlink_target": sym_t,
                        }),
                        &[
                            "INITRAMFS_CPIO_PATH_TRAVERSAL",
                            "INITRAMFS_PATH_TRAVERSAL_ENTRY",
                        ],
                        None,
                    );
                }
            }
        }
    }

    // 3. Record symlink & audit symlink target escape
    let mut symlink_target: Option<String> = None;
    if is_symlink {
        if let Some(ref content_bytes) = rec.content {
            let st = sanitize_bytes_name(content_bytes).text;
            virtual_symlinks.insert(norm_path.clone(), st.clone());
            let escapes_root = symlink_escapes_virtual_root(&norm_path, &st);
            let sensitive_redir = matches!(
                norm_path.as_str(),
                "etc/shadow" | "etc/passwd" | "etc/crypttab" | "init" | "sbin/init" | "etc/ld.so.preload"
            ) && (st.starts_with("/tmp/")
                || st.starts_with("/var/tmp/")
                || st.starts_with("/dev/shm/")
                || st.starts_with("/proc/")
                || escapes_root);
            if escapes_root || sensitive_redir {
                rep.add_finding(
                    "INITRAMFS_SYMLINK_ESCAPE",
                    Severity::High,
                    "initramfs",
                    format!("Suspicious/escaping symlink in CPIO: '{norm_path}' -> '{st}'"),
                    json!({
                        "segment_index": seg_idx,
                        "codec": codec,
                        "path": norm_path,
                        "target": st,
                        "escapes_virtual_root": escapes_root,
                    }),
                    &["INITRAMFS_PATH_TRAVERSAL_ENTRY"],
                    None,
                );
            }
            symlink_target = Some(st);
        }
    }

    // 4. Multi-segment overwriting / shadowing detection (D2-01 + BYP4-01 usrmerge canonicalization)
    let canon_path = resolve_virtual_parent_symlinks(&norm_path, virtual_symlinks, 8);
    let effective_key = if virtual_root.contains_key(&canon_path) || canon_path != norm_path {
        canon_path
    } else {
        norm_path.clone()
    };

    let prev_opt = virtual_root.get(&effective_key).or_else(|| {
        if effective_key != norm_path {
            virtual_root.get(&norm_path)
        } else {
            None
        }
    });

    let mut init_canon_targets: HashSet<String> = [
        "init",
        "linuxrc",
        "bin/init",
        "sbin/init",
        "usr/bin/init",
        "usr/sbin/init",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    if virtual_symlinks.contains_key("init") {
        init_canon_targets.insert(resolve_virtual_symlink_target("init", virtual_symlinks, 8));
    }

    if let Some(prev) = prev_opt {
        if prev.segment_index < seg_idx && !(is_dir && prev.is_dir) {
            let is_crit =
                is_critical_initramfs_path(&effective_key) || is_critical_initramfs_path(&norm_path);
            let is_init_hit = init_canon_targets.contains(&effective_key)
                || init_canon_targets.contains(&norm_path);
            let mut aliases = vec!["INITRAMFS_MULTI_SEGMENT_SHADOWING"];
            if is_init_hit {
                aliases.push("INITRAMFS_INIT_MODIFIED");
            }
            let sev = if is_init_hit
                || effective_key == "etc/crypttab"
                || effective_key == "cryptroot/crypttab"
                || effective_key.starts_with("lib/modules/")
                || effective_key.starts_with("usr/lib/modules/")
            {
                Severity::Critical
            } else if is_crit {
                Severity::High
            } else {
                Severity::Medium
            };
            rep.add_finding(
                "INITRAMFS_SEGMENT_SHADOWING",
                sev,
                "initramfs",
                format!(
                    "Later initramfs segment (seg={seg_idx}, codec={codec}) overwrites '{effective_key}' (via '{}') from seg={} ({})",
                    pflags.raw_sanitized, prev.segment_index, prev.codec
                ),
                json!({
                    "path": effective_key,
                    "raw_path": pflags.raw_sanitized,
                    "normalized_path": norm_path,
                    "original_segment": prev.segment_index,
                    "original_codec": prev.codec,
                    "original_sha256": prev.sha256,
                    "shadow_segment": seg_idx,
                    "shadow_codec": codec,
                    "shadow_sha256": rec.sha256,
                }),
                &aliases,
                None,
            );
        }
    }

    virtual_root.insert(
        effective_key,
        VirtualEntry {
            segment_index: seg_idx,
            codec,
            is_dir,
            is_symlink,
            symlink_target,
            sha256: rec.sha256,
            content: rec.content,
            sniff: rec.sniff,
        },
    );
}

fn audit_virtual_root(
    rep: &mut ReportBuilder,
    virtual_root: &BTreeMap<String, VirtualEntry>,
    virtual_symlinks: &HashMap<String, String>,
    rootfs_modules: Option<&HashMap<String, String>>,
    expected_release: Option<&str>,
    baseline: Option<&HashMap<String, String>>,
) {
    let mut init_targets: HashSet<String> = [
        "init",
        "linuxrc",
        "bin/init",
        "sbin/init",
        "usr/bin/init",
        "usr/sbin/init",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    if virtual_symlinks.contains_key("init") {
        init_targets.insert(
            resolve_virtual_symlink_target("init", virtual_symlinks, 8).to_ascii_lowercase(),
        );
    }

    // Optional baseline diff
    if let Some(base_map) = baseline {
        for (b_path, expected_hash) in base_map {
            let norm_b = b_path.trim_start_matches('/');
            if let Some(ent) = virtual_root.get(norm_b) {
                if ent.sha256 != *expected_hash {
                    let aliases: &[&str] = if norm_b == "init" || norm_b == "sbin/init" {
                        &["INITRAMFS_INIT_MODIFIED"]
                    } else {
                        &["INITRAMFS_SCRIPT_MODIFIED"]
                    };
                    let sev = if matches!(norm_b, "init" | "etc/crypttab" | "cryptroot/crypttab") {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    rep.add_finding(
                        "INITRAMFS_BASELINE_MISMATCH",
                        sev,
                        "initramfs",
                        format!("Initramfs member '{norm_b}' SHA-256 differs from baseline"),
                        json!({
                            "path": norm_b,
                            "expected_sha256": expected_hash,
                            "actual_sha256": ent.sha256,
                            "segment_index": ent.segment_index,
                        }),
                        aliases,
                        None,
                    );
                }
            }
        }
    }

    let Some(re) = regexes() else {
        return;
    };

    for (norm_path, ent) in virtual_root {
        let low = norm_path.to_ascii_lowercase();

        // Check systemd .wants symlinks separately
        if ent.is_symlink {
            if low.starts_with("etc/systemd/system/")
                && low.contains(".wants/")
                && low.ends_with(".service")
            {
                let target = ent.symlink_target.as_deref().unwrap_or("");
                rep.add_finding(
                    "INITRAMFS_SYSTEMD_HOOK",
                    Severity::High,
                    "initramfs",
                    format!(
                        "Custom systemd-initrd .wants symlink in /etc: '{norm_path}' -> '{target}'"
                    ),
                    json!({
                        "path": norm_path,
                        "target": target,
                        "segment_index": ent.segment_index,
                    }),
                    &["INITRAMFS_SYSTEMD_UNIT_ADDED"],
                    None,
                );
            }
            continue;
        }
        if ent.is_dir {
            continue;
        }

        // (A) Crypttab & LUKS keyscript auditing (D2-03)
        if matches!(
            low.as_str(),
            "etc/crypttab" | "cryptroot/crypttab" | "conf/conf.d/cryptroot"
        ) || low.starts_with("cryptroot/")
        {
            if let Some(ref content) = ent.content {
                let text = String::from_utf8_lossy(content);
                for (idx, line) in text.lines().enumerate() {
                    let lineno = idx + 1;
                    let stripped = line.trim();
                    if stripped.is_empty() || stripped.starts_with('#') {
                        continue;
                    }
                    if let Some(cap) = re.crypttab_keyscript.captures(stripped) {
                        if let Some(ks_m) = cap.get(1) {
                            let ks_val = ks_m.as_str();
                            rep.add_finding(
                                "INITRAMFS_CRYPTTAB_KEYSCRIPT",
                                Severity::High,
                                "initramfs",
                                format!(
                                    "Unauthorized keyscript='{ks_val}' configured in '{norm_path}' line {lineno}"
                                ),
                                json!({
                                    "path": norm_path,
                                    "line_number": lineno,
                                    "keyscript": ks_val,
                                    "segment_index": ent.segment_index,
                                }),
                                &["INITRAMFS_CRYPTTAB_TAMPERED", "INITRAMFS_KEYSCRIPT_INJECTED"],
                                None,
                            );
                        }
                    }
                    for (pat_name, _) in find_suspicious_script_patterns(stripped) {
                        rep.add_finding(
                            "INITRAMFS_SUSPICIOUS_HOOK",
                            Severity::High,
                            "initramfs",
                            format!(
                                "Suspicious pattern ({pat_name}) in LUKS config '{norm_path}' line {lineno}"
                            ),
                            json!({
                                "path": norm_path,
                                "pattern": pat_name,
                                "line_number": lineno,
                                "preview": sanitize_text_preview(stripped.as_bytes(), 100),
                            }),
                            &["INITRAMFS_CRYPTTAB_TAMPERED"],
                            None,
                        );
                    }
                }
            }
        }

        // (B) /init & scripts/* early-boot hook auditing (D2-01, D2-02, D2-03, BYP4-04)
        let is_init_or_script = init_targets.contains(&low)
            || low.starts_with("scripts/")
            || low.starts_with("usr/share/initramfs-tools/scripts/")
            || low.starts_with("conf/")
            || low.starts_with("lib/cryptsetup/scripts/")
            || low.starts_with("usr/lib/cryptsetup/scripts/");
        if is_init_or_script {
            if let Some(ref content) = ent.content {
                let text = String::from_utf8_lossy(content);
                if init_targets.contains(&low) {
                    for cap in re.init_direct_stage_hook.captures_iter(&text) {
                        if let (Some(hp), Some(hb)) = (cap.get(1), cap.get(2)) {
                            let hook_path = hp.as_str();
                            let hook_base = hb.as_str();
                            if !STANDARD_INITRAMFS_HOOK_SCRIPTS.contains(&hook_base) {
                                let mut aliases =
                                    vec!["INITRAMFS_INIT_MODIFIED", "INITRAMFS_UNAUTHORIZED_HOOK"];
                                if hook_path.contains("premount") {
                                    aliases.push("INITRAMFS_PREMOUNT_HOOK_ADDED");
                                }
                                rep.add_finding(
                                    "INITRAMFS_SUSPICIOUS_HOOK",
                                    Severity::High,
                                    "initramfs",
                                    format!("/init directly invokes non-standard stage hook '{hook_path}'"),
                                    json!({
                                        "path": norm_path,
                                        "invoked_hook": hook_path,
                                        "segment_index": ent.segment_index,
                                        "sha256": ent.sha256,
                                    }),
                                    &aliases,
                                    None,
                                );
                            }
                        }
                    }
                }

                if let Some(cap) = re.stage_script_path.captures(&low) {
                    if let Some(stage_m) = cap.get(1) {
                        let stage_dir = stage_m.as_str();
                        let script_name = posix_basename(norm_path);
                        if !STANDARD_INITRAMFS_HOOK_SCRIPTS.contains(&script_name) {
                            let mut aliases = vec!["INITRAMFS_UNAUTHORIZED_HOOK"];
                            if stage_dir.contains("premount") {
                                aliases.push("INITRAMFS_PREMOUNT_HOOK_ADDED");
                            }
                            rep.add_finding(
                                "INITRAMFS_SUSPICIOUS_HOOK",
                                Severity::High,
                                "initramfs",
                                format!(
                                    "Non-standard early-boot hook script '{norm_path}' in {stage_dir}"
                                ),
                                json!({
                                    "path": norm_path,
                                    "stage": stage_dir,
                                    "segment_index": ent.segment_index,
                                    "codec": ent.codec,
                                    "sha256": ent.sha256,
                                }),
                                &aliases,
                                None,
                            );
                        }
                    }
                }

                if low.ends_with("scripts/local-top/cryptroot") && re.cryptroot_susp.is_match(&text) {
                    rep.add_finding(
                        "INITRAMFS_SUSPICIOUS_HOOK",
                        Severity::High,
                        "initramfs",
                        format!("Suspicious modification detected in cryptroot script '{norm_path}'"),
                        json!({ "path": norm_path, "sha256": ent.sha256 }),
                        &["INITRAMFS_SCRIPT_MODIFIED", "INITRAMFS_CRYPTTAB_TAMPERED"],
                        None,
                    );
                }

                for (pat_name, m_str) in find_suspicious_script_patterns(&text) {
                    let mut aliases = vec!["INITRAMFS_UNAUTHORIZED_HOOK"];
                    if init_targets.contains(&low) {
                        aliases.push("INITRAMFS_INIT_MODIFIED");
                    }
                    let sev = if matches!(
                        pat_name,
                        "reverse_shell" | "raw_block_write" | "rootfs_persistence_inject"
                    ) {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    rep.add_finding(
                        "INITRAMFS_SUSPICIOUS_HOOK",
                        sev,
                        "initramfs",
                        format!("Suspicious early-boot command ({pat_name}) in '{norm_path}'"),
                        json!({
                            "path": norm_path,
                            "pattern": pat_name,
                            "match": sanitize_text_preview(m_str.as_bytes(), 80),
                            "segment_index": ent.segment_index,
                        }),
                        &aliases,
                        None,
                    );
                }

                if low.starts_with("lib/cryptsetup/scripts/")
                    || low.starts_with("usr/lib/cryptsetup/scripts/")
                {
                    let sbase = posix_basename(&low);
                    if !STANDARD_CRYPTSETUP_SCRIPTS.contains(&sbase) {
                        rep.add_finding(
                            "INITRAMFS_CRYPTTAB_KEYSCRIPT",
                            Severity::High,
                            "initramfs",
                            format!(
                                "Non-standard cryptsetup keyscript binary/script embedded: '{norm_path}'"
                            ),
                            json!({
                                "path": norm_path,
                                "sha256": ent.sha256,
                                "segment_index": ent.segment_index,
                            }),
                            &["INITRAMFS_KEYSCRIPT_INJECTED"],
                            None,
                        );
                    }
                }
            }
        }

        // (C) Udev rules RUN+= / PROGRAM= auditing (D2-05, BYP4-04)
        if (low.starts_with("etc/udev/rules.d/")
            || low.starts_with("lib/udev/rules.d/")
            || low.starts_with("usr/lib/udev/rules.d/"))
            && low.ends_with(".rules")
        {
            if let Some(ref content) = ent.content {
                let is_etc_udev = low.starts_with("etc/udev/rules.d/");
                let text = String::from_utf8_lossy(content);
                for (idx, line) in text.lines().enumerate() {
                    let lineno = idx + 1;
                    let stripped = line.trim();
                    if stripped.is_empty() || stripped.starts_with('#') {
                        continue;
                    }
                    for cap in re.udev_run.captures_iter(stripped) {
                        let kind = cap.name("kind").map(|m| m.as_str()).unwrap_or("");
                        let val = cap
                            .name("val")
                            .or_else(|| cap.name("sval"))
                            .map(|m| m.as_str().trim())
                            .unwrap_or("");
                        if val.is_empty() || kind.to_ascii_lowercase().contains("{builtin}") {
                            continue;
                        }
                        let cmd_tok = val.split_whitespace().next().unwrap_or("");
                        let cmd_norm = posix_normpath(cmd_tok);
                        let has_dotdot_cmd = cmd_tok.split('/').any(|p| p == "..");
                        let is_std_bin = !has_dotdot_cmd
                            && (STANDARD_UDEV_RUN_BINARIES.contains(&cmd_norm.as_str())
                                || cmd_norm.starts_with("/lib/udev/")
                                || cmd_norm.starts_with("/usr/lib/udev/"));
                        let padded_val = format!(" {val} ");
                        let is_shell_c = matches!(
                            cmd_norm.as_str(),
                            "sh" | "bash"
                                | "dash"
                                | "ash"
                                | "/bin/sh"
                                | "/usr/bin/sh"
                                | "/bin/bash"
                                | "/usr/bin/bash"
                                | "/bin/dash"
                                | "/usr/bin/dash"
                        ) && padded_val.contains(" -c ");
                        let has_shell_susp = !find_suspicious_script_patterns(val).is_empty();

                        if is_etc_udev
                            || has_dotdot_cmd
                            || is_shell_c
                            || !is_std_bin
                            || has_shell_susp
                        {
                            let sev = if has_dotdot_cmd || (is_shell_c && has_shell_susp) {
                                Severity::Critical
                            } else {
                                Severity::High
                            };
                            rep.add_finding(
                                "INITRAMFS_UDEV_RUN_HOOK",
                                sev,
                                "initramfs",
                                format!(
                                    "Suspicious udev {kind} target '{cmd_tok}' in '{norm_path}' line {lineno}"
                                ),
                                json!({
                                    "path": norm_path,
                                    "line_number": lineno,
                                    "run_kind": kind,
                                    "run_target": val,
                                    "normalized_command": cmd_norm,
                                    "segment_index": ent.segment_index,
                                }),
                                &["INITRAMFS_UDEV_RUN_RULE_ADDED"],
                                None,
                            );
                        }
                    }
                }
            }
        }

        // (D) Systemd-initrd units & generators auditing (D2-05)
        if low.starts_with("etc/systemd/system-generators/") {
            rep.add_finding(
                "INITRAMFS_SYSTEMD_HOOK",
                Severity::High,
                "initramfs",
                format!("Custom systemd-initrd generator in /etc: '{norm_path}'"),
                json!({
                    "path": norm_path,
                    "sha256": ent.sha256,
                    "segment_index": ent.segment_index,
                }),
                &["INITRAMFS_GENERATOR_ADDED"],
                None,
            );
        } else if low.starts_with("usr/lib/systemd/system-generators/")
            || low.starts_with("lib/systemd/system-generators/")
        {
            let gen_name = posix_basename(norm_path);
            if !STANDARD_SYSTEMD_INITRD_GENERATORS.contains(&gen_name) {
                rep.add_finding(
                    "INITRAMFS_SYSTEMD_HOOK",
                    Severity::High,
                    "initramfs",
                    format!("Non-standard systemd-initrd generator: '{norm_path}'"),
                    json!({
                        "path": norm_path,
                        "generator": gen_name,
                        "sha256": ent.sha256,
                        "segment_index": ent.segment_index,
                    }),
                    &["INITRAMFS_GENERATOR_ADDED"],
                    None,
                );
            }
        } else if low.starts_with("etc/systemd/system/")
            && (low.ends_with(".service")
                || low.ends_with(".timer")
                || low.ends_with(".socket")
                || low.ends_with(".conf")
                || low.contains(".wants/"))
        {
            let mut exec_starts: Vec<String> = Vec::new();
            if let Some(ref content) = ent.content {
                for ln in String::from_utf8_lossy(content).lines() {
                    let s = ln.trim();
                    if s.starts_with("ExecStart=")
                        || s.starts_with("ExecStartPre=")
                        || s.starts_with("ExecStartPost=")
                    {
                        exec_starts.push(s.to_string());
                    }
                }
            }
            rep.add_finding(
                "INITRAMFS_SYSTEMD_HOOK",
                Severity::High,
                "initramfs",
                format!("Custom systemd-initrd unit/drop-in in /etc: '{norm_path}'"),
                json!({
                    "path": norm_path,
                    "exec_starts": exec_starts,
                    "sha256": ent.sha256,
                    "segment_index": ent.segment_index,
                }),
                &["INITRAMFS_SYSTEMD_UNIT_ADDED"],
                None,
            );
        } else if (low.starts_with("usr/lib/systemd/system/")
            || low.starts_with("lib/systemd/system/"))
            && low.ends_with(".service")
        {
            if let Some(ref content) = ent.content {
                for ln in String::from_utf8_lossy(content).lines() {
                    let ls = ln.trim();
                    if ls.starts_with("ExecStart=") || ls.starts_with("ExecStartPre=") {
                        if let Some((_, cmd)) = ls.split_once('=') {
                            if !find_suspicious_script_patterns(cmd).is_empty()
                                || re.systemd_exec_tool.is_match(cmd)
                            {
                                rep.add_finding(
                                    "INITRAMFS_SYSTEMD_HOOK",
                                    Severity::High,
                                    "initramfs",
                                    format!("Suspicious ExecStart in initrd systemd service '{norm_path}'"),
                                    json!({
                                        "path": norm_path,
                                        "exec": sanitize_text_preview(cmd.as_bytes(), 100),
                                    }),
                                    &["INITRAMFS_SYSTEMD_UNIT_ADDED"],
                                    None,
                                );
                            }
                        }
                    }
                }
            }
        }

        // (E) Embedded .ko* Kernel Module Deep Analysis + Rootfs Cross-Check (D2-04)
        if is_ko_extension(&low) {
            if !low.starts_with("lib/modules/") && !low.starts_with("usr/lib/modules/") {
                rep.add_finding(
                    "INITRAMFS_ROGUE_MODULE",
                    Severity::High,
                    "initramfs",
                    format!("Kernel module embedded at non-standard initramfs path: '{norm_path}'"),
                    json!({ "path": norm_path, "segment_index": ent.segment_index }),
                    &["INITRAMFS_UNEXPECTED_KMOD", "LKM_ANOMALOUS_LOCATION"],
                    None,
                );
            }
            if let Some(ref content) = ent.content {
                let lkm_rep = analyze_lkm_bytes(content, norm_path, expected_release, false);
                let mut extra = Map::new();
                extra.insert("initramfs_path".to_string(), Value::String(norm_path.clone()));
                rep.merge_subreport(&lkm_rep, &format!("initramfs:{norm_path}"), Some(&extra));

                if let Some(rf_map) = rootfs_modules {
                    let initrd_sha256 = lkm_rep
                        .metadata
                        .get("sha256")
                        .and_then(Value::as_str)
                        .unwrap_or(&ent.sha256);
                    match lookup_rootfs_module(rf_map, norm_path) {
                        None => {
                            rep.add_finding(
                                "INITRAMFS_ROGUE_MODULE",
                                Severity::High,
                                "initramfs",
                                format!("Initramfs module '{norm_path}' has no matching module in rootfs"),
                                json!({
                                    "initramfs_path": norm_path,
                                    "initramfs_sha256": initrd_sha256,
                                    "segment_index": ent.segment_index,
                                }),
                                &["INITRAMFS_UNEXPECTED_KMOD"],
                                None,
                            );
                        }
                        Some((rf_key, rf_sha256)) => {
                            if !rf_sha256.eq_ignore_ascii_case(initrd_sha256) {
                                rep.add_finding(
                                    "INITRAMFS_MODULE_ROOTFS_DIVERGENCE",
                                    Severity::Critical,
                                    "initramfs",
                                    format!(
                                        "Initramfs module '{norm_path}' diverges from rootfs copy '{rf_key}'"
                                    ),
                                    json!({
                                        "initramfs_path": norm_path,
                                        "rootfs_path": rf_key,
                                        "initramfs_sha256": initrd_sha256,
                                        "rootfs_sha256": rf_sha256,
                                        "segment_index": ent.segment_index,
                                    }),
                                    &["INITRAMFS_ROOTFS_KMOD_DIVERGENCE"],
                                    None,
                                );
                            }
                        }
                    }
                }
            }
        } else if let Some(ref content) = ent.content {
            // (F) Content-sniff non-.ko* members for disguised EM_BPF OR raw/compressed ET_REL .ko* (BYP4-04)
            if content.len() >= 20 {
                if is_em_bpf_header(&ent.sniff, 0) {
                    let bpf_rep = analyze_ebpf_bytes(content, norm_path, false, true);
                    let mut extra = Map::new();
                    extra.insert("initramfs_path".to_string(), Value::String(norm_path.clone()));
                    rep.merge_subreport(&bpf_rep, &format!("initramfs:{norm_path}"), Some(&extra));
                } else {
                    let mut inner_bytes_owned: Option<Vec<u8>> = None;
                    let mut inner_codec: Option<StreamCodec> = None;

                    if ent.sniff.starts_with(ELF_MAGIC) {
                        inner_bytes_owned = Some(content.clone());
                    } else if let Some(cand_codec) = detect_stream_codec(&ent.sniff, 0) {
                        if matches!(
                            cand_codec,
                            StreamCodec::Xz
                                | StreamCodec::Gzip
                                | StreamCodec::Zstd
                                | StreamCodec::Lz4Frame
                                | StreamCodec::Lz4Legacy
                                | StreamCodec::Bzip2
                        ) {
                            if let Ok((dec_b, codec_used)) =
                                decompress_single_blob(content, 4 * 1024 * 1024, MAX_RATIO)
                            {
                                if dec_b.len() >= 52 && dec_b.starts_with(ELF_MAGIC) {
                                    inner_bytes_owned = Some(dec_b);
                                    inner_codec = codec_used;
                                }
                            }
                        }
                    }

                    if let Some(inner_bytes) = inner_bytes_owned {
                        let codec_str = inner_codec.map(StreamCodec::as_str);
                        if is_em_bpf_header(&inner_bytes, 0) {
                            let bpf_rep = analyze_ebpf_bytes(&inner_bytes, norm_path, false, true);
                            let mut extra = Map::new();
                            extra.insert("initramfs_path".to_string(), Value::String(norm_path.clone()));
                            extra.insert(
                                "compressed_wrapper".to_string(),
                                codec_str
                                    .map(|s| Value::String(s.to_string()))
                                    .unwrap_or(Value::Null),
                            );
                            rep.merge_subreport(
                                &bpf_rep,
                                &format!("initramfs:{norm_path}"),
                                Some(&extra),
                            );
                        } else if let Ok(cand_elf) = parse_elf_structure(&inner_bytes) {
                            if cand_elf.e_type == ET_REL {
                                let sec_names: BTreeSet<&str> = cand_elf
                                    .sections
                                    .iter()
                                    .map(|s| s.name.as_str())
                                    .filter(|s| !s.is_empty())
                                    .collect();
                                if sec_names.contains(".modinfo")
                                    || sec_names.contains(".gnu.linkonce.this_module")
                                {
                                    let dec_sha = sha256_hex(&inner_bytes);
                                    rep.add_finding(
                                        "INITRAMFS_DISGUISED_KMOD",
                                        Severity::Critical,
                                        "initramfs",
                                        format!(
                                            "Disguised kernel module ({} ET_REL ELF) embedded at non-standard initramfs path '{norm_path}'",
                                            codec_str.unwrap_or("raw")
                                        ),
                                        json!({
                                            "path": norm_path,
                                            "compressed_wrapper": codec_str,
                                            "decompressed_sha256": dec_sha,
                                            "segment_index": ent.segment_index,
                                        }),
                                        &[
                                            "INITRAMFS_ROGUE_MODULE",
                                            "INITRAMFS_UNEXPECTED_KMOD",
                                            "LKM_ANOMALOUS_LOCATION",
                                        ],
                                        None,
                                    );
                                    let lkm_rep = analyze_lkm_bytes(
                                        &inner_bytes,
                                        norm_path,
                                        expected_release,
                                        false,
                                    );
                                    let mut extra = Map::new();
                                    extra.insert(
                                        "initramfs_path".to_string(),
                                        Value::String(norm_path.clone()),
                                    );
                                    extra.insert(
                                        "compressed_wrapper".to_string(),
                                        codec_str
                                            .map(|s| Value::String(s.to_string()))
                                            .unwrap_or(Value::Null),
                                    );
                                    rep.merge_subreport(
                                        &lkm_rep,
                                        &format!("initramfs:{norm_path}"),
                                        Some(&extra),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Analyze an initramfs image file strictly read-only (zero host disk writes).
/// If `rootfs_dir` is provided and `rootfs_modules` is `None`, automatically builds
/// the in-memory `rootfs_modules` SHA-256 map from `rootfs_dir`.
pub fn analyze_initramfs_file(
    path: &Path,
    rootfs_dir: Option<&Path>,
    rootfs_modules: Option<&HashMap<String, String>>,
    expected_release: Option<&str>,
    baseline: Option<&HashMap<String, String>>,
) -> ForensicReport {
    let display = sanitize_str(&path.to_string_lossy());
    match read_file_bounded(path, MAX_RAW_ARTIFACT_BYTES) {
        Ok((data, file_size, truncated)) => {
            if truncated {
                let mut rep = ReportBuilder::new(&display, "initramfs");
                rep.stats
                    .insert("raw_size_bytes".to_string(), json!(file_size));
                rep.add_gap(
                    "RESILIENCE_OVERSIZE_INITRAMFS",
                    format!(
                        "Initramfs file size ({file_size} bytes) exceeded {MAX_RAW_ARTIFACT_BYTES} cap"
                    ),
                    json!({ "file_size": file_size }),
                    &[],
                    None,
                );
                return rep.build();
            }
            let owned_rf_map = if rootfs_modules.is_none() {
                rootfs_dir.map(collect_rootfs_modules)
            } else {
                None
            };
            let rf_ref = rootfs_modules.or(owned_rf_map.as_ref());
            analyze_initramfs_bytes(&data, &display, rf_ref, expected_release, baseline)
        }
        Err(e) => {
            let mut rep = ReportBuilder::new(&display, "initramfs");
            rep.add_gap(
                "RESILIENCE_IO_READ_ERROR",
                format!("Failed reading initramfs file: {e}"),
                json!({ "error": e.to_string() }),
                &[],
                None,
            );
            rep.build()
        }
    }
}
