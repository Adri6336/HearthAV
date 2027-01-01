//! Bounds-checked pure-Rust ELF32/ELF64 provenance note and dynamic-linker inspector.
//!
//! Extracts `.note.gnu.build-id` (`NT_GNU_BUILD_ID`), `.note.package` (FDO packaging metadata),
//! `DT_AUDIT`/`DT_DEPAUDIT`, `DT_RUNPATH`/`DT_RPATH`, `DT_NEEDED`, and `PT_INTERP` without
//! `unsafe` code or unchecked slicing.

use serde::{Deserialize, Serialize};

use crate::md5::format_bytes_hex;

/// Anomaly tag: malformed or out-of-bounds ELF header/program/section table.
pub const ANOMALY_ELF_MALFORMED_HEADER: &str = "RESILIENCE_ELF_MALFORMED_HEADER";
/// Anomaly tag: malformed, fake, all-zero, tiny, low-entropy, or conflicting GNU Build-ID.
pub const ANOMALY_ELF_FAKE_BUILD_ID: &str = "ELF_FAKE_BUILD_ID";
/// Anomaly tag: ELF binary lacks a `.note.gnu.build-id` note.
pub const ANOMALY_ELF_MISSING_BUILD_ID: &str = "ELF_MISSING_BUILD_ID";
/// Anomaly tag: `.note.package` FDO note contains malformed UTF-8 or JSON.
pub const ANOMALY_ELF_MALFORMED_FDO_NOTE: &str = "ELF_MALFORMED_FDO_NOTE";
/// Anomaly tag: `DT_AUDIT` or `DT_DEPAUDIT` dynamic-linker audit hijack present.
pub const ANOMALY_ELF_DT_AUDIT_HIJACK: &str = "ELF_DT_AUDIT_HIJACK";
/// Anomaly tag: `DT_RUNPATH` or `DT_RPATH` points to volatile/relative path (`/tmp`, `/dev/shm`, `/var/tmp`, etc.).
pub const ANOMALY_ELF_SUSPICIOUS_RUNPATH: &str = "ELF_SUSPICIOUS_RUNPATH";
/// Anomaly tag: `DT_NEEDED` references a volatile or traversal path.
pub const ANOMALY_ELF_SUSPICIOUS_DT_NEEDED: &str = "ELF_SUSPICIOUS_DT_NEEDED";
/// Anomaly tag: `PT_INTERP` points outside standard `/lib` or `/usr/lib` loader paths.
pub const ANOMALY_ELF_UNEXPECTED_INTERP: &str = "ELF_UNEXPECTED_INTERP";

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;

const SHT_STRTAB: u32 = 3;
const SHT_DYNAMIC: u32 = 6;
const SHT_NOTE: u32 = 7;

const NT_GNU_BUILD_ID: u32 = 3;
const NT_FDO_PACKAGING_METADATA: u32 = 0xCAFE_1A7E;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const DT_RPATH: i64 = 15;
const DT_RUNPATH: i64 = 29;
const DT_DEPAUDIT: i64 = 0x6FFF_FEFB;
const DT_AUDIT: i64 = 0x6FFF_FEFC;

const MAX_PHNUM: usize = 4096;
const MAX_SHNUM: usize = 65535;
const MAX_DYN_ENTRIES: usize = 4096;
const MAX_NOTE_NAME_LEN: usize = 1024;
const MAX_NOTE_DESC_LEN: usize = 65536;
const MAX_DYNSTR_SIZE: usize = 4 * 1024 * 1024;

const SUSPICIOUS_PATH_PREFIXES: [&str; 4] = ["/tmp", "/dev/shm", "/var/tmp", "/run/shm"];

/// Parsed FreeDesktop.org `.note.package` JSON metadata (`NT_FDO_PACKAGING_METADATA`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FdoPackageNote {
    #[serde(rename = "type")]
    pub package_type: String,
    pub name: String,
    pub version: String,
    pub os: Option<String>,
    pub os_version: Option<String>,
    pub architecture: Option<String>,
}

/// Structural ELF provenance inspection result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfProvenance {
    pub is_elf: bool,
    pub valid_header: bool,
    pub bits: u8,
    pub is_little_endian: bool,
    pub e_type: u16,
    pub e_machine: u16,
    pub build_id: Option<String>,
    pub build_id_len: Option<usize>,
    pub build_id_anomaly: Option<String>,
    pub fdo_package_note: Option<FdoPackageNote>,
    pub dt_audit: Vec<String>,
    pub dt_runpath: Vec<String>,
    pub dt_needed: Vec<String>,
    pub interp: Option<String>,
    pub anomalies: Vec<String>,
}

impl Default for ElfProvenance {
    fn default() -> Self {
        Self {
            is_elf: false,
            valid_header: false,
            bits: 0,
            is_little_endian: true,
            e_type: 0,
            e_machine: 0,
            build_id: None,
            build_id_len: None,
            build_id_anomaly: None,
            fdo_package_note: None,
            dt_audit: Vec::new(),
            dt_runpath: Vec::new(),
            dt_needed: Vec::new(),
            interp: None,
            anomalies: Vec::new(),
        }
    }
}

impl ElfProvenance {
    /// Returns `true` if the specified anomaly tag is present.
    #[must_use]
    pub fn has_anomaly(&self, tag: &str) -> bool {
        self.anomalies.iter().any(|a| a == tag)
    }

    fn push_anomaly(&mut self, tag: &str) {
        if !self.anomalies.iter().any(|a| a == tag) {
            self.anomalies.push(tag.to_string());
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PtLoad {
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
}

#[derive(Debug, Clone, Copy)]
struct SectionHeader {
    sh_name: u32,
    sh_type: u32,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_addralign: u64,
}

#[inline]
fn read_u16(data: &[u8], off: usize, le: bool) -> Option<u16> {
    let end = off.checked_add(2)?;
    let slice = data.get(off..end)?;
    let arr = <[u8; 2]>::try_from(slice).ok()?;
    Some(if le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

#[inline]
fn read_u32(data: &[u8], off: usize, le: bool) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = data.get(off..end)?;
    let arr = <[u8; 4]>::try_from(slice).ok()?;
    Some(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

#[inline]
fn read_u64(data: &[u8], off: usize, le: bool) -> Option<u64> {
    let end = off.checked_add(8)?;
    let slice = data.get(off..end)?;
    let arr = <[u8; 8]>::try_from(slice).ok()?;
    Some(if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

#[inline]
fn read_i32(data: &[u8], off: usize, le: bool) -> Option<i32> {
    read_u32(data, off, le).map(|v| v as i32)
}

#[inline]
fn read_i64(data: &[u8], off: usize, le: bool) -> Option<i64> {
    read_u64(data, off, le).map(|v| v as i64)
}

fn read_cstr(data: &[u8], off: usize, limit: usize) -> Option<String> {
    let tail = data.get(off..)?;
    let capped = tail.get(..tail.len().min(limit))?;
    let nul_pos = capped.iter().position(|&b| b == 0).unwrap_or(capped.len());
    let raw = capped.get(..nul_pos)?;
    Some(String::from_utf8_lossy(raw).into_owned())
}

#[inline]
fn align_up(val: usize, align: usize) -> Option<usize> {
    if align <= 1 {
        return Some(val);
    }
    let mask = align.checked_sub(1)?;
    val.checked_add(mask).map(|v| v & !mask)
}

fn check_build_id_quality(desc: &[u8]) -> Option<&'static str> {
    if desc.len() < 8 {
        return Some("tiny_build_id");
    }
    if desc.len() > 64 {
        return Some("oversized_build_id");
    }
    if desc.iter().all(|&b| b == 0) {
        return Some("all_zero_build_id");
    }

    let mut seen = [false; 256];
    let mut unique_count: usize = 0;
    for &b in desc {
        if let Some(slot) = seen.get_mut(usize::from(b)) {
            if !*slot {
                *slot = true;
                unique_count += 1;
            }
        }
    }
    if unique_count <= 2 {
        return Some("low_entropy_build_id");
    }

    // Check short repeating pattern (period 2 or 4 across the entire descriptor).
    for period in [2usize, 4usize] {
        if desc.len() >= period.saturating_mul(2) {
            if let Some(prefix) = desc.get(..period) {
                let repeats = desc
                    .chunks(period)
                    .all(|chunk| prefix.get(..chunk.len()) == Some(chunk));
                if repeats {
                    return Some("repeating_pattern_build_id");
                }
            }
        }
    }

    // Check strictly sequential (+1 or -1 mod 256).
    let mut asc = true;
    let mut desc_seq = true;
    for pair in desc.windows(2) {
        if let [prev, cur] = *pair {
            if cur != prev.wrapping_add(1) {
                asc = false;
            }
            if cur != prev.wrapping_sub(1) {
                desc_seq = false;
            }
        }
    }
    if asc || desc_seq {
        return Some("sequential_build_id");
    }

    None
}

fn parse_note_stream(
    note_bytes: &[u8],
    align: usize,
    le: bool,
    is_build_id_section: bool,
    out: &mut ElfProvenance,
) {
    let mut pos: usize = 0;
    let nlen = note_bytes.len();
    let mut found_build_id_here = false;

    while pos.checked_add(12).is_some_and(|end| end <= nlen) {
        let Some(namesz_u32) = read_u32(note_bytes, pos, le) else {
            break;
        };
        let Some(descsz_u32) = read_u32(note_bytes, pos + 4, le) else {
            break;
        };
        let Some(ntype) = read_u32(note_bytes, pos + 8, le) else {
            break;
        };
        pos += 12;

        let namesz = usize::try_from(namesz_u32).unwrap_or(usize::MAX);
        let descsz = usize::try_from(descsz_u32).unwrap_or(usize::MAX);

        if namesz > MAX_NOTE_NAME_LEN || descsz > MAX_NOTE_DESC_LEN {
            if is_build_id_section {
                out.build_id_anomaly = Some("malformed_build_id_note_size".to_string());
                out.push_anomaly(ANOMALY_ELF_FAKE_BUILD_ID);
            }
            break;
        }

        let Some(name_end) = pos.checked_add(namesz) else {
            break;
        };
        let Some(name_aligned) = align_up(name_end, align) else {
            break;
        };
        let Some(desc_end) = name_aligned.checked_add(descsz) else {
            break;
        };
        let Some(next_pos) = align_up(desc_end, align) else {
            break;
        };

        let Some(raw_name) = note_bytes.get(pos..name_end) else {
            if is_build_id_section {
                out.build_id_anomaly = Some("truncated_build_id_note".to_string());
                out.push_anomaly(ANOMALY_ELF_FAKE_BUILD_ID);
            }
            break;
        };
        let trimmed_name_len = raw_name
            .iter()
            .rposition(|&b| b != 0)
            .map_or(0, |idx| idx + 1);
        let name = raw_name.get(..trimmed_name_len).unwrap_or(&[]);

        let Some(desc) = note_bytes.get(name_aligned..desc_end) else {
            if name == b"GNU" && ntype == NT_GNU_BUILD_ID || is_build_id_section {
                out.build_id_anomaly = Some("truncated_build_id_desc".to_string());
                out.push_anomaly(ANOMALY_ELF_FAKE_BUILD_ID);
            }
            break;
        };

        if name == b"GNU" && ntype == NT_GNU_BUILD_ID {
            found_build_id_here = true;
            let hex = format_bytes_hex(desc);
            if let Some(existing) = &out.build_id {
                if existing != &hex {
                    out.build_id_anomaly = Some("conflicting_build_id".to_string());
                    out.push_anomaly(ANOMALY_ELF_FAKE_BUILD_ID);
                }
            } else {
                out.build_id = Some(hex);
                out.build_id_len = Some(desc.len());
            }

            if let Some(reason) = check_build_id_quality(desc) {
                out.build_id_anomaly = Some(reason.to_string());
                out.push_anomaly(ANOMALY_ELF_FAKE_BUILD_ID);
            }
        } else if name == b"FDO" && ntype == NT_FDO_PACKAGING_METADATA {
            let trim_len = desc
                .iter()
                .rposition(|&b| b != 0)
                .map_or(0, |idx| idx + 1);
            let json_bytes = desc.get(..trim_len).unwrap_or(&[]);
            match std::str::from_utf8(json_bytes)
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            {
                Some(serde_json::Value::Object(map)) => {
                    let get_str = |k: &str| -> String {
                        map.get(k)
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_string()
                    };
                    let get_opt = |k: &str| -> Option<String> {
                        map.get(k).and_then(|v| v.as_str()).map(ToString::to_string)
                    };
                    out.fdo_package_note = Some(FdoPackageNote {
                        package_type: get_str("type"),
                        name: get_str("name"),
                        version: get_str("version"),
                        os: get_opt("os"),
                        os_version: get_opt("osVersion"),
                        architecture: get_opt("architecture"),
                    });
                }
                _ => {
                    out.push_anomaly(ANOMALY_ELF_MALFORMED_FDO_NOTE);
                }
            }
        }

        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }

    if is_build_id_section && !found_build_id_here {
        out.build_id_anomaly = Some("malformed_or_empty_build_id_section".to_string());
        out.push_anomaly(ANOMALY_ELF_FAKE_BUILD_ID);
    }
}

fn is_suspicious_path_component(comp: &str) -> bool {
    let c = comp.trim();
    let is_origin = c.starts_with("$ORIGIN") || c.starts_with("${ORIGIN}");
    if c.is_empty() || c == "." || c == ".." || c.starts_with("./") || c.starts_with("../")
        || (!is_origin && c.split('/').any(|s| s == ".."))
    {
        return true;
    }
    if is_origin {
        let bad_rel = c.split('/').filter(|&s| s == "..").count() > 1
            || c.split_once("/../").is_some_and(|(_, r)| r != "lib" && r != "lib64" && !r.starts_with("lib/") && !r.starts_with("lib64/"));
        return bad_rel || SUSPICIOUS_PATH_PREFIXES.iter().any(|p| c.contains(p));
    }
    for prefix in SUSPICIOUS_PATH_PREFIXES {
        if c == prefix {
            return true;
        }
        if let Some(rest) = c.strip_prefix(prefix) {
            if rest.starts_with('/') {
                return true;
            }
        }
    }
    false
}

fn is_suspicious_dt_needed(lib: &str) -> bool {
    if lib.contains("..") {
        return true;
    }
    if lib.contains('/') {
        for prefix in SUSPICIOUS_PATH_PREFIXES {
            if lib == prefix || lib.strip_prefix(prefix).is_some_and(|r| r.starts_with('/')) {
                return true;
            }
        }
    }
    false
}

fn vaddr_to_offset(pt_loads: &[PtLoad], vaddr: u64) -> Option<usize> {
    for seg in pt_loads {
        let seg_end = seg.p_vaddr.checked_add(seg.p_filesz)?;
        if vaddr >= seg.p_vaddr && vaddr < seg_end {
            let delta = vaddr.checked_sub(seg.p_vaddr)?;
            let file_off = seg.p_offset.checked_add(delta)?;
            return usize::try_from(file_off).ok();
        }
    }
    None
}

fn parse_dynamic_section(
    bytes: &[u8],
    dyn_range: (usize, usize),
    is64: bool,
    le: bool,
    pt_loads: &[PtLoad],
    fallback_dynstr: Option<(usize, usize)>,
    out: &mut ElfProvenance,
) {
    let (dyn_off, dyn_sz) = dyn_range;
    let Some(dyn_end) = dyn_off.checked_add(dyn_sz) else {
        return;
    };
    if dyn_end > bytes.len() {
        return;
    }

    let ent_sz: usize = if is64 { 16 } else { 8 };
    if dyn_sz / ent_sz > MAX_DYN_ENTRIES {
        out.push_anomaly("ELF_DYNAMIC_TABLE_TRUNCATED");
    }
    let count = (dyn_sz / ent_sz).min(MAX_DYN_ENTRIES);

    let mut strtab_va: Option<u64> = None;
    let mut strsz: usize = 0;
    let mut needed_offs: Vec<usize> = Vec::new();
    let mut rpath_offs: Vec<usize> = Vec::new();
    let mut audit_offs: Vec<usize> = Vec::new();
    let mut saw_audit_tag = false;

    for i in 0..count {
        let Some(doff) = i.checked_mul(ent_sz).and_then(|d| dyn_off.checked_add(d)) else {
            break;
        };
        let (d_tag, d_val) = if is64 {
            let (Some(tag), Some(val)) = (read_i64(bytes, doff, le), read_u64(bytes, doff + 8, le))
            else {
                break;
            };
            (tag, val)
        } else {
            let (Some(tag), Some(val)) = (read_i32(bytes, doff, le), read_u32(bytes, doff + 4, le))
            else {
                break;
            };
            (i64::from(tag), u64::from(val))
        };

        if d_tag == DT_NULL {
            break;
        } else if d_tag == DT_STRTAB {
            strtab_va = Some(d_val);
        } else if d_tag == DT_STRSZ {
            strsz = usize::try_from(d_val).unwrap_or(MAX_DYNSTR_SIZE).min(MAX_DYNSTR_SIZE);
        } else if d_tag == DT_NEEDED {
            if let Ok(off) = usize::try_from(d_val) {
                needed_offs.push(off);
            }
        } else if d_tag == DT_RPATH || d_tag == DT_RUNPATH {
            if let Ok(off) = usize::try_from(d_val) {
                rpath_offs.push(off);
            }
        } else if d_tag == DT_AUDIT || d_tag == DT_DEPAUDIT {
            saw_audit_tag = true;
            if let Ok(off) = usize::try_from(d_val) {
                audit_offs.push(off);
            }
        }
    }

    if saw_audit_tag {
        out.push_anomaly(ANOMALY_ELF_DT_AUDIT_HIJACK);
    }

    let dynstr_range: Option<(usize, usize)> = strtab_va
        .and_then(|va| vaddr_to_offset(pt_loads, va))
        .map(|st_off| {
            let sz = if strsz > 0 { strsz } else { 65536 };
            let end = st_off.saturating_add(sz).min(bytes.len());
            (st_off, end)
        })
        .or_else(|| {
            fallback_dynstr.map(|(off, sz)| {
                let end = off.saturating_add(sz.min(MAX_DYNSTR_SIZE)).min(bytes.len());
                (off, end)
            })
        });

    let Some((st_start, st_end)) = dynstr_range else {
        return;
    };
    let Some(dynstr) = bytes.get(st_start..st_end) else {
        return;
    };

    for noff in needed_offs {
        if let Some(lib) = read_cstr(dynstr, noff, 256) {
            if !lib.is_empty() {
                if is_suspicious_dt_needed(&lib) {
                    out.push_anomaly(ANOMALY_ELF_SUSPICIOUS_DT_NEEDED);
                }
                if !out.dt_needed.iter().any(|x| x == &lib) {
                    out.dt_needed.push(lib);
                }
            }
        }
    }

    for roff in rpath_offs {
        if let Some(rp) = read_cstr(dynstr, roff, 512) {
            if !rp.is_empty() {
                if rp.split(':').any(is_suspicious_path_component) {
                    out.push_anomaly(ANOMALY_ELF_SUSPICIOUS_RUNPATH);
                }
                if !out.dt_runpath.iter().any(|x| x == &rp) {
                    out.dt_runpath.push(rp);
                }
            }
        }
    }

    for aoff in audit_offs {
        if let Some(aud) = read_cstr(dynstr, aoff, 512) {
            if !aud.is_empty() && !out.dt_audit.iter().any(|x| x == &aud) {
                out.dt_audit.push(aud);
            }
        }
    }
}

/// Inspects an ELF32 or ELF64 binary buffer for provenance notes (`.note.gnu.build-id`,
/// `.note.package`) and dynamic-linker hijack indicators (`DT_AUDIT`, `DT_RUNPATH`/`DT_RPATH`,
/// `DT_NEEDED`, `PT_INTERP`).
#[must_use]
pub fn inspect_elf_provenance(bytes: &[u8]) -> ElfProvenance {
    let mut out = ElfProvenance::default();

    if bytes.get(0..4) != Some(b"\x7fELF") {
        return out;
    }
    out.is_elf = true;

    let n = bytes.len();
    if n < 52 {
        out.push_anomaly(ANOMALY_ELF_MALFORMED_HEADER);
        return out;
    }

    let ei_class = bytes.get(4).copied().unwrap_or(0);
    let ei_data = bytes.get(5).copied().unwrap_or(0);
    let ei_ver = bytes.get(6).copied().unwrap_or(0);
    if (ei_class != 1 && ei_class != 2) || (ei_data != 1 && ei_data != 2) || ei_ver != 1 {
        out.push_anomaly(ANOMALY_ELF_MALFORMED_HEADER);
        return out;
    }

    let is64 = ei_class == 2;
    let le = ei_data == 1;
    out.bits = if is64 { 64 } else { 32 };
    out.is_little_endian = le;

    if is64 && n < 64 {
        out.push_anomaly(ANOMALY_ELF_MALFORMED_HEADER);
        return out;
    }

    let Some(e_type) = read_u16(bytes, 16, le) else {
        out.push_anomaly(ANOMALY_ELF_MALFORMED_HEADER);
        return out;
    };
    let Some(e_machine) = read_u16(bytes, 18, le) else {
        out.push_anomaly(ANOMALY_ELF_MALFORMED_HEADER);
        return out;
    };
    let (e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = if is64 {
        let (Some(phoff), Some(shoff), Some(phent), Some(phnum), Some(shent), Some(shnum), Some(shstr)) = (
            read_u64(bytes, 32, le),
            read_u64(bytes, 40, le),
            read_u16(bytes, 54, le),
            read_u16(bytes, 56, le),
            read_u16(bytes, 58, le),
            read_u16(bytes, 60, le),
            read_u16(bytes, 62, le),
        ) else {
            out.push_anomaly(ANOMALY_ELF_MALFORMED_HEADER);
            return out;
        };
        (phoff, shoff, phent, phnum, shent, shnum, shstr)
    } else {
        let (Some(phoff), Some(shoff), Some(phent), Some(phnum), Some(shent), Some(shnum), Some(shstr)) = (
            read_u32(bytes, 28, le).map(u64::from),
            read_u32(bytes, 32, le).map(u64::from),
            read_u16(bytes, 42, le),
            read_u16(bytes, 44, le),
            read_u16(bytes, 46, le),
            read_u16(bytes, 48, le),
            read_u16(bytes, 50, le),
        ) else {
            out.push_anomaly(ANOMALY_ELF_MALFORMED_HEADER);
            return out;
        };
        (phoff, shoff, phent, phnum, shent, shnum, shstr)
    };

    out.valid_header = true;
    out.e_type = e_type;
    out.e_machine = e_machine;

    let min_phent: usize = if is64 { 56 } else { 32 };
    let min_shent: usize = if is64 { 64 } else { 40 };
    let phnum = usize::from(e_phnum);
    let phentsize = usize::from(e_phentsize);
    let shnum = usize::from(e_shnum);
    let shentsize = usize::from(e_shentsize);

    // Parse Program Headers.
    let mut pt_loads: Vec<PtLoad> = Vec::new();
    let mut pt_dynamic: Option<(usize, usize)> = None;

    if phnum > MAX_PHNUM || (phnum > 0 && phentsize < min_phent) {
        out.push_anomaly(ANOMALY_ELF_MALFORMED_HEADER);
    } else if phnum > 0 {
        let phoff_us = usize::try_from(e_phoff).ok();
        let ph_table_end = phoff_us
            .and_then(|o| phnum.checked_mul(phentsize).and_then(|sz| o.checked_add(sz)));
        if ph_table_end.is_none_or(|end| end > n) {
            out.push_anomaly(ANOMALY_ELF_MALFORMED_HEADER);
        } else if let Some(phoff) = phoff_us {
            for i in 0..phnum {
                let Some(off) = i.checked_mul(phentsize).and_then(|d| phoff.checked_add(d)) else {
                    break;
                };
                let (p_type, p_offset, p_vaddr, p_filesz, p_align) = if is64 {
                    let (Some(pt), Some(po), Some(pv), Some(pf), Some(pa)) = (
                        read_u32(bytes, off, le),
                        read_u64(bytes, off + 8, le),
                        read_u64(bytes, off + 16, le),
                        read_u64(bytes, off + 32, le),
                        read_u64(bytes, off + 48, le),
                    ) else {
                        break;
                    };
                    (pt, po, pv, pf, pa)
                } else {
                    let (Some(pt), Some(po), Some(pv), Some(pf), Some(pa)) = (
                        read_u32(bytes, off, le),
                        read_u32(bytes, off + 4, le).map(u64::from),
                        read_u32(bytes, off + 8, le).map(u64::from),
                        read_u32(bytes, off + 16, le).map(u64::from),
                        read_u32(bytes, off + 28, le).map(u64::from),
                    ) else {
                        break;
                    };
                    (pt, po, pv, pf, pa)
                };

                let seg_end = p_offset.checked_add(p_filesz);
                if seg_end.is_none_or(|end| end > n as u64) {
                    out.push_anomaly(ANOMALY_ELF_MALFORMED_HEADER);
                    continue;
                }

                match p_type {
                    PT_LOAD => {
                        pt_loads.push(PtLoad {
                            p_offset,
                            p_vaddr,
                            p_filesz,
                        });
                    }
                    PT_DYNAMIC => {
                        if let (Ok(o), Ok(s)) = (usize::try_from(p_offset), usize::try_from(p_filesz))
                        {
                            pt_dynamic = Some((o, s));
                        }
                    }
                    PT_INTERP => {
                        if let (Ok(o), Ok(s)) = (usize::try_from(p_offset), usize::try_from(p_filesz))
                        {
                            if s > 0 {
                                if let Some(interp) = read_cstr(bytes, o, s.min(256)) {
                                    if !interp.is_empty()
                                        && ((!interp.starts_with("/lib/") && !interp.starts_with("/lib64/") && !interp.starts_with("/usr/lib/") && !interp.starts_with("/usr/lib64/"))
                                            || interp.split('/').any(|c| c == ".." || c == "."))
                                    {
                                        out.push_anomaly(ANOMALY_ELF_UNEXPECTED_INTERP);
                                    }
                                    out.interp = Some(interp);
                                }
                            }
                        }
                    }
                    PT_NOTE => {
                        if let (Ok(o), Ok(s)) = (usize::try_from(p_offset), usize::try_from(p_filesz))
                        {
                            if s > 0 {
                                if let Some(end) = o.checked_add(s) {
                                    if let Some(note_slice) = bytes.get(o..end) {
                                        let align = if is64 && p_align == 8 { 8 } else { 4 };
                                        parse_note_stream(note_slice, align, le, false, &mut out);
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    // Parse Section Headers (for SHT_NOTE & SHT_DYNAMIC fallback).
    let mut sections: Vec<SectionHeader> = Vec::new();
    let mut sht_dynamic: Option<(usize, usize, u32)> = None;

    if shnum > MAX_SHNUM || (shnum > 0 && shentsize < min_shent) {
        out.push_anomaly(ANOMALY_ELF_MALFORMED_HEADER);
    } else if shnum > 0 && e_shoff > 0 {
        let shoff_us = usize::try_from(e_shoff).ok();
        let sh_table_end = shoff_us
            .and_then(|o| shnum.checked_mul(shentsize).and_then(|sz| o.checked_add(sz)));
        if sh_table_end.is_none_or(|end| end > n) {
            out.push_anomaly(ANOMALY_ELF_MALFORMED_HEADER);
        } else if let Some(shoff) = shoff_us {
            for i in 0..shnum {
                let Some(off) = i.checked_mul(shentsize).and_then(|d| shoff.checked_add(d)) else {
                    break;
                };
                let sec = if is64 {
                    let (Some(sh_name), Some(sh_type), Some(sh_offset), Some(sh_size), Some(sh_link), Some(sh_addralign)) = (
                        read_u32(bytes, off, le),
                        read_u32(bytes, off + 4, le),
                        read_u64(bytes, off + 24, le),
                        read_u64(bytes, off + 32, le),
                        read_u32(bytes, off + 40, le),
                        read_u64(bytes, off + 48, le),
                    ) else {
                        break;
                    };
                    SectionHeader {
                        sh_name,
                        sh_type,
                        sh_offset,
                        sh_size,
                        sh_link,
                        sh_addralign,
                    }
                } else {
                    let (Some(sh_name), Some(sh_type), Some(sh_offset), Some(sh_size), Some(sh_link), Some(sh_addralign)) = (
                        read_u32(bytes, off, le),
                        read_u32(bytes, off + 4, le),
                        read_u32(bytes, off + 16, le).map(u64::from),
                        read_u32(bytes, off + 20, le).map(u64::from),
                        read_u32(bytes, off + 24, le),
                        read_u32(bytes, off + 32, le).map(u64::from),
                    ) else {
                        break;
                    };
                    SectionHeader {
                        sh_name,
                        sh_type,
                        sh_offset,
                        sh_size,
                        sh_link,
                        sh_addralign,
                    }
                };
                sections.push(sec);
            }

            let shstrtab: Option<&[u8]> = sections
                .get(usize::from(e_shstrndx))
                .and_then(|sh| {
                    let o = usize::try_from(sh.sh_offset).ok()?;
                    let s = usize::try_from(sh.sh_size).ok()?;
                    let end = o.checked_add(s)?;
                    bytes.get(o..end)
                });

            for sec in &sections {
                let sec_name = shstrtab
                    .and_then(|tab| read_cstr(tab, usize::try_from(sec.sh_name).ok()?, 128))
                    .unwrap_or_default();

                if sec.sh_type == SHT_NOTE || sec_name == ".note.gnu.build-id" || sec_name == ".note.package" {
                    let is_bid_sec = sec_name == ".note.gnu.build-id";
                    if let (Ok(o), Ok(s)) = (usize::try_from(sec.sh_offset), usize::try_from(sec.sh_size)) {
                        if let Some(note_slice) = o.checked_add(s).and_then(|end| bytes.get(o..end)) {
                            let align = if is64 && sec.sh_addralign == 8 && !is_bid_sec {
                                8
                            } else {
                                4
                            };
                            parse_note_stream(note_slice, align, le, is_bid_sec, &mut out);
                        } else if is_bid_sec {
                            out.build_id_anomaly = Some("out_of_bounds_build_id_section".to_string());
                            out.push_anomaly(ANOMALY_ELF_FAKE_BUILD_ID);
                        }
                    }
                } else if sec.sh_type == SHT_DYNAMIC && sht_dynamic.is_none() {
                    if let (Ok(o), Ok(s)) = (usize::try_from(sec.sh_offset), usize::try_from(sec.sh_size)) {
                        sht_dynamic = Some((o, s, sec.sh_link));
                    }
                }
            }
        }
    }

    // Parse Dynamic section (prefer PT_DYNAMIC, fallback to SHT_DYNAMIC).
    let fallback_dynstr: Option<(usize, usize)> = sht_dynamic.and_then(|(_, _, link)| {
        let str_sec = sections.get(usize::try_from(link).ok()?)?;
        if str_sec.sh_type != SHT_STRTAB {
            return None;
        }
        let o = usize::try_from(str_sec.sh_offset).ok()?;
        let s = usize::try_from(str_sec.sh_size).ok()?;
        Some((o, s))
    });

    if let Some((dyn_off, dyn_sz)) = pt_dynamic {
        parse_dynamic_section(
            bytes,
            (dyn_off, dyn_sz),
            is64,
            le,
            &pt_loads,
            fallback_dynstr,
            &mut out,
        );
    } else if let Some((dyn_off, dyn_sz, _)) = sht_dynamic {
        parse_dynamic_section(
            bytes,
            (dyn_off, dyn_sz),
            is64,
            le,
            &pt_loads,
            fallback_dynstr,
            &mut out,
        );
    }

    out.anomalies.sort();
    out.anomalies.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_note(name: &[u8], ntype: u32, desc: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut name_nul = name.to_vec();
        name_nul.push(0);
        out.extend_from_slice(&(name_nul.len() as u32).to_le_bytes());
        out.extend_from_slice(&(desc.len() as u32).to_le_bytes());
        out.extend_from_slice(&ntype.to_le_bytes());
        out.extend_from_slice(&name_nul);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend_from_slice(desc);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out
    }

    fn build_minimal_elf64(note: Option<&[u8]>, dyn_entries: &[(i64, u64)], dynstr: &[u8]) -> Vec<u8> {
        let mut ph_count: u16 = 1; // PT_LOAD covering entire file
        if note.is_some() {
            ph_count += 1;
        }
        if !dyn_entries.is_empty() {
            ph_count += 1;
        }

        let ehdr_sz: usize = 64;
        let phdr_sz: usize = 56;
        let ph_table_sz = usize::from(ph_count) * phdr_sz;
        let mut payload_off = ehdr_sz + ph_table_sz;

        let note_off = payload_off;
        let note_len = note.map_or(0, <[u8]>::len);
        payload_off += note_len;

        // Align dynamic table to 8 bytes.
        while !payload_off.is_multiple_of(8) {
            payload_off += 1;
        }
        let dyn_off = payload_off;
        let mut dyn_bytes = Vec::new();
        if !dyn_entries.is_empty() {
            // Leave placeholder for DT_STRTAB / DT_STRSZ, compute strtab offset after entries.
            let total_entries = dyn_entries.len() + 3; // + DT_STRTAB + DT_STRSZ + DT_NULL
            let dyn_sz = total_entries * 16;
            let strtab_off = dyn_off + dyn_sz;

            dyn_bytes.extend_from_slice(&DT_STRTAB.to_le_bytes());
            dyn_bytes.extend_from_slice(&(strtab_off as u64).to_le_bytes());
            dyn_bytes.extend_from_slice(&DT_STRSZ.to_le_bytes());
            dyn_bytes.extend_from_slice(&(dynstr.len() as u64).to_le_bytes());
            for &(tag, val) in dyn_entries {
                dyn_bytes.extend_from_slice(&tag.to_le_bytes());
                dyn_bytes.extend_from_slice(&val.to_le_bytes());
            }
            dyn_bytes.extend_from_slice(&DT_NULL.to_le_bytes());
            dyn_bytes.extend_from_slice(&0u64.to_le_bytes());
        }
        let dyn_len = dyn_bytes.len();
        let total_len = if dyn_len > 0 {
            dyn_off + dyn_len + dynstr.len()
        } else {
            payload_off
        };

        let mut buf = vec![0u8; total_len];
        // ELF64 LE header
        if let Some(h) = buf.get_mut(0..16) {
            h.copy_from_slice(&[
                0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ]);
        }
        if let Some(s) = buf.get_mut(16..18) {
            s.copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        }
        if let Some(s) = buf.get_mut(18..20) {
            s.copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        }
        if let Some(s) = buf.get_mut(20..24) {
            s.copy_from_slice(&1u32.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(32..40) {
            s.copy_from_slice(&(ehdr_sz as u64).to_le_bytes()); // e_phoff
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

        let write_ph = |buf: &mut [u8],
                        idx: usize,
                        p_type: u32,
                        p_off: usize,
                        p_sz: usize,
                        p_align: u64| {
            let base = ehdr_sz + idx * phdr_sz;
            if let Some(s) = buf.get_mut(base..base + 4) {
                s.copy_from_slice(&p_type.to_le_bytes());
            }
            if let Some(s) = buf.get_mut(base + 4..base + 8) {
                s.copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
            }
            if let Some(s) = buf.get_mut(base + 8..base + 16) {
                s.copy_from_slice(&(p_off as u64).to_le_bytes());
            }
            if let Some(s) = buf.get_mut(base + 16..base + 24) {
                s.copy_from_slice(&(p_off as u64).to_le_bytes()); // identity vaddr
            }
            if let Some(s) = buf.get_mut(base + 24..base + 32) {
                s.copy_from_slice(&(p_off as u64).to_le_bytes());
            }
            if let Some(s) = buf.get_mut(base + 32..base + 40) {
                s.copy_from_slice(&(p_sz as u64).to_le_bytes());
            }
            if let Some(s) = buf.get_mut(base + 40..base + 48) {
                s.copy_from_slice(&(p_sz as u64).to_le_bytes());
            }
            if let Some(s) = buf.get_mut(base + 48..base + 56) {
                s.copy_from_slice(&p_align.to_le_bytes());
            }
        };

        let mut ph_idx = 0;
        write_ph(&mut buf, ph_idx, PT_LOAD, 0, total_len, 0x1000);
        ph_idx += 1;
        if let Some(nb) = note {
            write_ph(&mut buf, ph_idx, PT_NOTE, note_off, nb.len(), 4);
            ph_idx += 1;
            if let Some(dst) = buf.get_mut(note_off..note_off + nb.len()) {
                dst.copy_from_slice(nb);
            }
        }
        if dyn_len > 0 {
            write_ph(&mut buf, ph_idx, PT_DYNAMIC, dyn_off, dyn_len, 8);
            if let Some(dst) = buf.get_mut(dyn_off..dyn_off + dyn_len) {
                dst.copy_from_slice(&dyn_bytes);
            }
            let str_off = dyn_off + dyn_len;
            if let Some(dst) = buf.get_mut(str_off..str_off + dynstr.len()) {
                dst.copy_from_slice(dynstr);
            }
        }

        buf
    }

    #[test]
    fn valid_gnu_build_id_and_fdo_note_parsed_cleanly() {
        let bid_bytes: [u8; 20] = [
            0x12, 0x34, 0xab, 0xcd, 0x56, 0x78, 0x9e, 0xf0, 0x41, 0x22, 0x73, 0x84, 0x95, 0xa6,
            0xb7, 0xc8, 0xd9, 0xea, 0xfb, 0x0c,
        ];
        let mut notes = build_note(b"GNU", NT_GNU_BUILD_ID, &bid_bytes);
        let fdo_json = br#"{"type":"deb","name":"coreutils","version":"9.4-3","os":"ubuntu"}"#;
        notes.extend_from_slice(&build_note(b"FDO", NT_FDO_PACKAGING_METADATA, fdo_json));

        let elf = build_minimal_elf64(Some(&notes), &[], b"");
        let res = inspect_elf_provenance(&elf);
        assert!(res.is_elf);
        assert!(res.valid_header);
        assert_eq!(res.bits, 64);
        assert_eq!(
            res.build_id.as_deref(),
            Some("1234abcd56789ef04122738495a6b7c8d9eafb0c")
        );
        assert_eq!(res.build_id_len, Some(20));
        assert!(res.build_id_anomaly.is_none());
        assert!(res.anomalies.is_empty());

        let fdo = res.fdo_package_note;
        assert_eq!(
            fdo,
            Some(FdoPackageNote {
                package_type: "deb".to_string(),
                name: "coreutils".to_string(),
                version: "9.4-3".to_string(),
                os: Some("ubuntu".to_string()),
                os_version: None,
                architecture: None,
            })
        );
    }

    #[test]
    fn detects_fake_all_zero_tiny_and_repeating_build_ids() {
        // All-zero Build-ID
        let zero_note = build_note(b"GNU", NT_GNU_BUILD_ID, &[0u8; 20]);
        let elf_zero = build_minimal_elf64(Some(&zero_note), &[], b"");
        let res_zero = inspect_elf_provenance(&elf_zero);
        assert!(res_zero.has_anomaly(ANOMALY_ELF_FAKE_BUILD_ID));
        assert_eq!(res_zero.build_id_anomaly.as_deref(), Some("all_zero_build_id"));

        // Tiny 4-byte Build-ID
        let tiny_note = build_note(b"GNU", NT_GNU_BUILD_ID, &[0xde, 0xad, 0xbe, 0xef]);
        let elf_tiny = build_minimal_elf64(Some(&tiny_note), &[], b"");
        let res_tiny = inspect_elf_provenance(&elf_tiny);
        assert!(res_tiny.has_anomaly(ANOMALY_ELF_FAKE_BUILD_ID));
        assert_eq!(res_tiny.build_id_anomaly.as_deref(), Some("tiny_build_id"));

        // Repeating 4-byte pattern Build-ID
        let rep_note = build_note(
            b"GNU",
            NT_GNU_BUILD_ID,
            &[
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde,
                0xad, 0xbe, 0xef,
            ],
        );
        let elf_rep = build_minimal_elf64(Some(&rep_note), &[], b"");
        let res_rep = inspect_elf_provenance(&elf_rep);
        assert!(res_rep.has_anomaly(ANOMALY_ELF_FAKE_BUILD_ID));
        assert_eq!(
            res_rep.build_id_anomaly.as_deref(),
            Some("repeating_pattern_build_id")
        );

        // Low-entropy constant 0x41 Build-ID
        let const_note = build_note(b"GNU", NT_GNU_BUILD_ID, &[0x41u8; 20]);
        let elf_const = build_minimal_elf64(Some(&const_note), &[], b"");
        let res_const = inspect_elf_provenance(&elf_const);
        assert!(res_const.has_anomaly(ANOMALY_ELF_FAKE_BUILD_ID));
    }

    #[test]
    fn detects_dt_audit_and_volatile_runpath_rpath() {
        // dynstr: "\0/tmp/.ld_audit_hook.so\0/dev/shm/libs:/usr/lib\0/var/tmp/x\0"
        let dynstr = b"\0/tmp/.ld_audit_hook.so\0/dev/shm/libs:/usr/lib\0/var/tmp/x\0";
        let audit_off: u64 = 1;
        let runpath_off: u64 = 24;
        let rpath_off: u64 = 47;

        let elf = build_minimal_elf64(
            None,
            &[
                (DT_AUDIT, audit_off),
                (DT_RUNPATH, runpath_off),
                (DT_RPATH, rpath_off),
            ],
            dynstr,
        );
        let res = inspect_elf_provenance(&elf);
        assert!(res.has_anomaly(ANOMALY_ELF_DT_AUDIT_HIJACK));
        assert!(res.has_anomaly(ANOMALY_ELF_SUSPICIOUS_RUNPATH));
        assert_eq!(res.dt_audit, vec!["/tmp/.ld_audit_hook.so".to_string()]);
        assert_eq!(
            res.dt_runpath,
            vec![
                "/dev/shm/libs:/usr/lib".to_string(),
                "/var/tmp/x".to_string()
            ]
        );
    }

    #[test]
    fn benign_origin_runpath_is_not_flagged() {
        let dynstr = b"\0$ORIGIN/../lib:/usr/lib/x86_64-linux-gnu\0";
        let elf = build_minimal_elf64(None, &[(DT_RUNPATH, 1)], dynstr);
        let res = inspect_elf_provenance(&elf);
        assert!(!res.has_anomaly(ANOMALY_ELF_SUSPICIOUS_RUNPATH));
        assert!(!res.has_anomaly(ANOMALY_ELF_DT_AUDIT_HIJACK));
    }

    #[test]
    fn elf32_build_id_and_malformed_headers_handled_safely() {
        // Truncated ELF header
        let trunc = inspect_elf_provenance(b"\x7fELF\x02\x01\x01");
        assert!(trunc.is_elf);
        assert!(!trunc.valid_header);
        assert!(trunc.has_anomaly(ANOMALY_ELF_MALFORMED_HEADER));

        // Non-ELF
        let non_elf = inspect_elf_provenance(b"#!/bin/sh\necho ok\n");
        assert!(!non_elf.is_elf);
        assert!(non_elf.anomalies.is_empty());

        // Minimal ELF32 LE with PT_NOTE Build-ID
        let note = build_note(
            b"GNU",
            NT_GNU_BUILD_ID,
            &[
                0xa1, 0xb2, 0xc3, 0xd4, 0x05, 0x16, 0x27, 0x38, 0x49, 0x5a, 0x6b, 0x7c, 0x8d,
                0x9e, 0xaf, 0x10,
            ],
        );
        let ehdr_sz = 52usize;
        let phdr_sz = 32usize;
        let note_off = ehdr_sz + phdr_sz;
        let mut buf = vec![0u8; note_off + note.len()];
        if let Some(h) = buf.get_mut(0..16) {
            h.copy_from_slice(&[
                0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ]);
        }
        if let Some(s) = buf.get_mut(16..18) {
            s.copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        }
        if let Some(s) = buf.get_mut(18..20) {
            s.copy_from_slice(&3u16.to_le_bytes()); // EM_386
        }
        if let Some(s) = buf.get_mut(20..24) {
            s.copy_from_slice(&1u32.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(28..32) {
            s.copy_from_slice(&(ehdr_sz as u32).to_le_bytes());
        }
        if let Some(s) = buf.get_mut(40..42) {
            s.copy_from_slice(&(ehdr_sz as u16).to_le_bytes());
        }
        if let Some(s) = buf.get_mut(42..44) {
            s.copy_from_slice(&(phdr_sz as u16).to_le_bytes());
        }
        if let Some(s) = buf.get_mut(44..46) {
            s.copy_from_slice(&1u16.to_le_bytes());
        }
        // PT_NOTE (32-bit phdr: p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align)
        if let Some(s) = buf.get_mut(ehdr_sz..ehdr_sz + 4) {
            s.copy_from_slice(&PT_NOTE.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(ehdr_sz + 4..ehdr_sz + 8) {
            s.copy_from_slice(&(note_off as u32).to_le_bytes());
        }
        if let Some(s) = buf.get_mut(ehdr_sz + 16..ehdr_sz + 20) {
            s.copy_from_slice(&(note.len() as u32).to_le_bytes());
        }
        if let Some(s) = buf.get_mut(ehdr_sz + 28..ehdr_sz + 32) {
            s.copy_from_slice(&4u32.to_le_bytes());
        }
        if let Some(dst) = buf.get_mut(note_off..note_off + note.len()) {
            dst.copy_from_slice(&note);
        }
        let res32 = inspect_elf_provenance(&buf);
        assert!(res32.valid_header);
        assert_eq!(res32.bits, 32);
        assert_eq!(
            res32.build_id.as_deref(),
            Some("a1b2c3d405162738495a6b7c8d9eaf10")
        );
        assert!(res32.anomalies.is_empty());
    }

    #[test]
    fn detects_depaudit_suspicious_dt_needed_origin_tmp_and_malformed_fdo_note() {
        // Malformed FDO JSON note + valid Build-ID
        let mut notes = build_note(
            b"GNU",
            NT_GNU_BUILD_ID,
            &[
                0x9a, 0x1b, 0x7c, 0x3d, 0x5e, 0x4f, 0x80, 0x21, 0x62, 0xa3, 0xe4, 0xc5, 0x06,
                0xd7, 0xb8, 0xf9,
            ],
        );
        notes.extend_from_slice(&build_note(b"FDO", NT_FDO_PACKAGING_METADATA, b"{bad json"));

        let dynstr = b"\0/var/tmp/audit2.so\0$ORIGIN/../../tmp\0/tmp/evil.so\0";
        let depaudit_off: u64 = 1;
        let origin_tmp_off: u64 = 20;
        let needed_off: u64 = 38;

        let elf = build_minimal_elf64(
            Some(&notes),
            &[
                (DT_DEPAUDIT, depaudit_off),
                (DT_RUNPATH, origin_tmp_off),
                (DT_NEEDED, needed_off),
            ],
            dynstr,
        );
        let res = inspect_elf_provenance(&elf);
        assert!(res.has_anomaly(ANOMALY_ELF_DT_AUDIT_HIJACK));
        assert!(res.has_anomaly(ANOMALY_ELF_SUSPICIOUS_RUNPATH));
        assert!(res.has_anomaly(ANOMALY_ELF_SUSPICIOUS_DT_NEEDED));
        assert!(res.has_anomaly(ANOMALY_ELF_MALFORMED_FDO_NOTE));
        assert!(res.build_id_anomaly.is_none());
        assert_eq!(res.dt_audit, vec!["/var/tmp/audit2.so".to_string()]);
        assert_eq!(res.dt_needed, vec!["/tmp/evil.so".to_string()]);
    }
}
