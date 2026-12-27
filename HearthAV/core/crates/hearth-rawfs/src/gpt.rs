//! Whole-disk GPT & MBR partition-table forensics, gap payload carving, and filesystem auto-detection.

use crate::btrfs::scan_btrfs_partition;
use crate::ext4::scan_ext4_partition;
use crate::fat32::scan_fat32_partition;
use crate::luks::scan_luks_partition;
use crate::xfs::scan_xfs_partition;
use crate::reader::{
    count_nonzero, crc32, decode_flags_list, find_nonzero_runs, inspect_bootcode, is_all_zero,
    mem_diff_count, read_u16_le, read_u32_le, read_u64_le, read_u8, sha256_hex, shannon_entropy,
    PartitionSlice, RawImageReader, RAWSCAN_FLAG_HIGH_ENTROPY, RAWSCAN_FLAG_HLT_SLED,
    RAWSCAN_FLAG_NOP_SLED, RAWSCAN_FLAG_X86_BOOT_OP,
};
use crate::types::{
    decode_gpt_guid, hex_encode, round4, sanitize_bytes_name, sanitize_text_preview,
    strip_leading_zeros, CarvedSource, PartitionInfo, ScanContext, Severity, GUID_BIOS_BOOT,
    MAX_GAP_SCAN_BYTES, MAX_GPT_ENTRIES,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Probe both 512-byte (offset 512) and 4Kn 4096-byte (offset 4096) LBA 1 locations
/// for a GPT `"EFI PART"` header signature.
#[must_use]
pub fn detect_gpt_sector_size(reader: &RawImageReader) -> Option<u64> {
    if reader.size() >= 1024 && reader.pread(512, 8).as_slice() == b"EFI PART" {
        return Some(512);
    }
    if reader.size() >= 8192 && reader.pread(4096, 8).as_slice() == b"EFI PART" {
        return Some(4096);
    }
    None
}

#[derive(Debug, Clone)]
pub struct GptHeader {
    pub revision: u32,
    pub header_size: u32,
    pub header_crc32: u32,
    pub computed_header_crc32: u32,
    pub header_crc_valid: bool,
    pub my_lba: u64,
    pub alternate_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub disk_guid: String,
    pub partition_entry_lba: u64,
    pub num_partition_entries: u32,
    pub sizeof_partition_entry: u32,
    pub entries_crc32: u32,
}

#[must_use]
pub fn parse_gpt_header(raw_sec: &[u8]) -> Option<GptHeader> {
    if raw_sec.len() < 92 || raw_sec.get(0..8) != Some(b"EFI PART") {
        return None;
    }
    let revision = read_u32_le(raw_sec, 8)?;
    let header_size = read_u32_le(raw_sec, 12)?;
    let header_crc32 = read_u32_le(raw_sec, 16)?;
    let my_lba = read_u64_le(raw_sec, 24)?;
    let alternate_lba = read_u64_le(raw_sec, 32)?;
    let first_usable_lba = read_u64_le(raw_sec, 40)?;
    let last_usable_lba = read_u64_le(raw_sec, 48)?;
    let disk_guid = decode_gpt_guid(raw_sec.get(56..72).unwrap_or_default());
    let partition_entry_lba = read_u64_le(raw_sec, 72)?;
    let num_partition_entries = read_u32_le(raw_sec, 80)?;
    let sizeof_partition_entry = read_u32_le(raw_sec, 84)?;
    let entries_crc32 = read_u32_le(raw_sec, 88)?;

    let mut crc_valid = false;
    let mut computed_crc = 0u32;
    let hsz = usize::try_from(header_size).unwrap_or(usize::MAX);
    if hsz >= 92 && hsz <= raw_sec.len() {
        if let Some(hdr_slice) = raw_sec.get(..hsz) {
            let mut hdr_copy = hdr_slice.to_vec();
            if let Some(crc_slot) = hdr_copy.get_mut(16..20) {
                crc_slot.fill(0);
            }
            computed_crc = crc32(&hdr_copy);
            crc_valid = computed_crc == header_crc32;
        }
    }

    Some(GptHeader {
        revision,
        header_size,
        header_crc32,
        computed_header_crc32: computed_crc,
        header_crc_valid: crc_valid,
        my_lba,
        alternate_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        partition_entry_lba,
        num_partition_entries,
        sizeof_partition_entry,
        entries_crc32,
    })
}

fn decode_utf16le_name(raw: &[u8]) -> String {
    let mut units = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let Ok(arr) = <[u8; 2]>::try_from(pair) else {
            continue;
        };
        let cu = u16::from_le_bytes(arr);
        if cu == 0 {
            break;
        }
        units.push(cu);
    }
    let decoded = String::from_utf16_lossy(&units);
    sanitize_bytes_name(decoded.as_bytes()).text
}

fn scan_raw_gap(
    ctx: &mut ScanContext,
    reader: &RawImageReader,
    lba_start: u64,
    lba_end: u64,
    sector_size: u64,
    code: &str,
    label: &str,
) {
    if lba_end < lba_start || sector_size == 0 {
        return;
    }
    let Some(byte_start) = lba_start.checked_mul(sector_size) else {
        return;
    };
    let Some(num_lbas) = lba_end.checked_sub(lba_start).and_then(|d| d.checked_add(1)) else {
        return;
    };
    let Some(total_bytes) = num_lbas.checked_mul(sector_size) else {
        return;
    };
    if byte_start >= reader.size() {
        return;
    }
    let scan_bytes = total_bytes
        .min(MAX_GAP_SCAN_BYTES)
        .min(reader.size().saturating_sub(byte_start));
    if scan_bytes == 0 {
        return;
    }

    let chunk_size: u64 = 1024 * 1024;
    let sec_usize = usize::try_from(sector_size).unwrap_or(512);
    let mut rel = 0u64;

    while rel < scan_bytes {
        let to_read = usize::try_from(chunk_size.min(scan_bytes.saturating_sub(rel))).unwrap_or(0);
        if to_read == 0 {
            break;
        }
        let buf = reader.pread(byte_start.saturating_add(rel), to_read);
        if buf.is_empty() {
            break;
        }
        if !is_all_zero(&buf) {
            let (runs, _) = find_nonzero_runs(&buf, sec_usize, 1, 32);
            for r in runs {
                let abs_off = byte_start
                    .saturating_add(rel)
                    .saturating_add(r.offset as u64);
                let r_lba_start = abs_off / sector_size;
                let r_lba_end = abs_off
                    .saturating_add((r.length as u64).saturating_sub(1))
                    / sector_size;
                let run_bytes = buf
                    .get(r.offset..r.offset.saturating_add(r.length))
                    .unwrap_or_default();
                let flags_list = decode_flags_list(r.flags);
                let mut aliases: Vec<&str> = vec!["BOOT_GAP_NONZERO"];
                if code == "BOOT_POST_GPT_GAP_NONZERO" {
                    aliases.push("BOOT_POST_GPT_GAP_PAYLOAD");
                }
                if r.entropy > 7.0 {
                    aliases.push("ENTROPY_HIGH_UNALLOCATED");
                }
                let sha = sha256_hex(run_bytes);
                let mut ev = Map::new();
                ev.insert("gap_label".to_string(), Value::from(label));
                ev.insert("lba_start".to_string(), Value::from(r_lba_start));
                ev.insert("lba_end".to_string(), Value::from(r_lba_end));
                ev.insert("byte_offset".to_string(), Value::from(abs_off));
                ev.insert("byte_count".to_string(), Value::from(r.length as u64));
                ev.insert("nonzero_bytes".to_string(), Value::from(r.nonzero_count as u64));
                ev.insert("entropy".to_string(), Value::from(r.entropy));
                ev.insert("crc32".to_string(), Value::from(format!("0x{:08x}", r.crc32)));
                ev.insert("sha256".to_string(), Value::from(sha.clone()));
                ev.insert(
                    "magic_flags".to_string(),
                    Value::Array(flags_list.into_iter().map(Value::from).collect()),
                );
                ev.insert(
                    "preview".to_string(),
                    Value::from(sanitize_text_preview(run_bytes, 64)),
                );

                let sev = if matches!(
                    code,
                    "BOOT_POST_GPT_GAP_NONZERO"
                        | "BOOT_PRE_GPT_ENTRIES_GAP_NONZERO"
                        | "BOOT_POST_BACKUP_GPT_GAP_NONZERO"
                ) {
                    Severity::Critical
                } else {
                    Severity::High
                };
                ctx.add_finding(
                    code,
                    sev,
                    "boot_chain",
                    format!(
                        "Non-zero hidden payload in {label} (LBA {r_lba_start}..{r_lba_end}, {} bytes, H={})",
                        r.length, r.entropy
                    ),
                    ev,
                    &aliases,
                    None,
                );
                let carved_src = if matches!(
                    code,
                    "BOOT_POST_GPT_GAP_NONZERO"
                        | "BOOT_PRE_GPT_ENTRIES_GAP_NONZERO"
                        | "BOOT_POST_BACKUP_GPT_GAP_NONZERO"
                ) {
                    CarvedSource::PostGptGap
                } else {
                    CarvedSource::InterPartitionGap
                };
                ctx.add_carved_payload(
                    carved_src,
                    format!("{label}_lba_{r_lba_start}_{r_lba_end}"),
                    None,
                    Some(abs_off),
                    None,
                    sha,
                    run_bytes,
                );
            }
        }
        rel = rel.saturating_add(buf.len() as u64);
    }
}

/// Full forensic audit of a GPT-partitioned disk image.
pub fn scan_gpt_disk(ctx: &mut ScanContext, reader: &RawImageReader, sector_size: u64) {
    ctx.image_type = "gpt_disk".to_string();
    let sec_usize = usize::try_from(sector_size).unwrap_or(512);
    let mbr = reader.pread(0, sec_usize);
    if mbr.len() < 512 {
        let mut ev = Map::new();
        ev.insert("size".to_string(), Value::from(reader.size()));
        ctx.add_gap(
            "RESILIENCE_TRUNCATED_IMAGE",
            "Truncated LBA 0 MBR sector on GPT disk",
            ev,
            &[],
            None,
        );
        return;
    }

    // 1. Inspect LBA 0 Protective MBR bootstrap code [0..440)
    let mut is_protective = false;
    for i in 0..4usize {
        if read_u8(&mbr, 446usize.saturating_add(i.saturating_mul(16)).saturating_add(4))
            == Some(0xEE)
        {
            is_protective = true;
            break;
        }
    }

    let bootcode = mbr.get(0..440).unwrap_or_default();
    let bc_info = inspect_bootcode(bootcode);
    if is_protective && bc_info.nonzero > 0 {
        let severity = if (bc_info.flags
            & (RAWSCAN_FLAG_NOP_SLED | RAWSCAN_FLAG_HIGH_ENTROPY | RAWSCAN_FLAG_X86_BOOT_OP))
            != 0
        {
            Severity::Critical
        } else {
            Severity::High
        };
        let mut ev = Map::new();
        ev.insert("lba".to_string(), Value::from(0u64));
        ev.insert("protective_mbr".to_string(), Value::from(true));
        ev.insert("nonzero_bytes".to_string(), Value::from(bc_info.nonzero as u64));
        ev.insert("entropy".to_string(), Value::from(bc_info.entropy));
        ev.insert("max_nop_run".to_string(), Value::from(bc_info.max_nop_run as u64));
        ev.insert(
            "flags".to_string(),
            Value::Array(
                decode_flags_list(bc_info.flags)
                    .into_iter()
                    .map(Value::from)
                    .collect(),
            ),
        );
        ev.insert("sha256".to_string(), Value::from(sha256_hex(bootcode)));
        ev.insert("preview".to_string(), Value::from(sanitize_text_preview(bootcode, 64)));
        ctx.add_finding(
            "BOOT_MBR_CODE_MODIFIED",
            severity,
            "boot_chain",
            format!(
                "Unexpected non-zero bootstrap code in GPT Protective MBR LBA 0 ({} bytes, H={})",
                bc_info.nonzero, bc_info.entropy
            ),
            ev,
            &[],
            None,
        );
    }

    // 1b. On 4Kn (sector_size > 512) GPT disks, inspect LBA 0 trailing bytes [512..sec_usize)
    //     for hidden bootkits/payloads (RV-B-13).
    if sec_usize > 512 && mbr.len() > 512 {
        let mbr_trail = mbr.get(512..).unwrap_or_default();
        let trail_nz = count_nonzero(mbr_trail);
        if trail_nz > 0 {
            let sha = sha256_hex(mbr_trail);
            let mut ev = Map::new();
            ev.insert("lba".to_string(), Value::from(0u64));
            ev.insert("sector_size".to_string(), Value::from(sector_size));
            ev.insert("byte_offset".to_string(), Value::from(512u64));
            ev.insert("byte_count".to_string(), Value::from(mbr_trail.len() as u64));
            ev.insert("nonzero_bytes".to_string(), Value::from(trail_nz as u64));
            ev.insert(
                "entropy".to_string(),
                Value::from(round4(shannon_entropy(mbr_trail))),
            );
            ev.insert("sha256".to_string(), Value::from(sha.clone()));
            ev.insert(
                "preview".to_string(),
                Value::from(sanitize_text_preview(strip_leading_zeros(mbr_trail), 64)),
            );
            ctx.add_finding(
                "BOOT_MBR_LBA0_TRAILING_NONZERO",
                Severity::High,
                "boot_chain",
                format!(
                    "Non-zero payload ({trail_nz} bytes) hidden in LBA 0 MBR trailing bytes [512..{})",
                    mbr.len()
                ),
                ev,
                &["BOOT_GAP_NONZERO"],
                None,
            );
            ctx.add_carved_payload(
                CarvedSource::GptHeaderReserved,
                "mbr_lba0_trailing_bytes",
                None,
                Some(512),
                None,
                sha,
                mbr_trail,
            );
        }
    }

    // 2. Parse & validate Primary GPT Header (LBA 1)
    let pri_sec = reader.pread(sector_size, sec_usize);
    let Some(pri) = parse_gpt_header(&pri_sec) else {
        let mut ev = Map::new();
        ev.insert("lba".to_string(), Value::from(1u64));
        ctx.add_gap(
            "BOOT_GPT_HEADER_INVALID",
            "Primary GPT header at LBA 1 missing or invalid signature",
            ev,
            &[],
            None,
        );
        return;
    };

    if !pri.header_crc_valid {
        let mut ev = Map::new();
        ev.insert("lba".to_string(), Value::from(1u64));
        ev.insert(
            "stored_crc32".to_string(),
            Value::from(format!("0x{:08x}", pri.header_crc32)),
        );
        ev.insert(
            "computed_crc32".to_string(),
            Value::from(format!("0x{:08x}", pri.computed_header_crc32)),
        );
        ctx.add_finding(
            "BOOT_GPT_HEADER_CRC_INVALID",
            Severity::Critical,
            "boot_chain",
            "Primary GPT header CRC32 mismatch",
            ev,
            &[],
            None,
        );
    }

    // Always inspect Primary GPT header trailing reserved/extended bytes [92..sector_size)
    // regardless of declared `header_size` (UEFI §5.3.2 GPT v1.0 fixed header is 92 bytes).
    if pri_sec.len() > 92 {
        let pri_res = pri_sec.get(92..).unwrap_or_default();
        let pri_res_nz = count_nonzero(pri_res);
        if pri_res_nz > 0 {
            let sha = sha256_hex(pri_res);
            let off = sector_size.saturating_add(92);
            let mut ev = Map::new();
            ev.insert("lba".to_string(), Value::from(1u64));
            ev.insert("header_size".to_string(), Value::from(pri.header_size));
            ev.insert("header_extended".to_string(), Value::from(pri.header_size > 92));
            ev.insert("byte_offset".to_string(), Value::from(off));
            ev.insert("nonzero_bytes".to_string(), Value::from(pri_res_nz as u64));
            ev.insert("entropy".to_string(), Value::from(round4(shannon_entropy(pri_res))));
            ev.insert("sha256".to_string(), Value::from(sha.clone()));
            ev.insert(
                "preview".to_string(),
                Value::from(sanitize_text_preview(strip_leading_zeros(pri_res), 64)),
            );
            ctx.add_finding(
                "BOOT_GPT_HEADER_RESERVED_NONZERO",
                Severity::High,
                "boot_chain",
                format!(
                    "Non-zero payload ({pri_res_nz} bytes) hidden in Primary GPT header reserved bytes [92..{}) (LBA 1, header_size={})",
                    pri_sec.len(),
                    pri.header_size
                ),
                ev,
                &[],
                None,
            );
            ctx.add_carved_payload(
                CarvedSource::GptHeaderReserved,
                "primary_gpt_header_reserved_lba1",
                None,
                Some(off),
                None,
                sha,
                pri_res,
            );
        }
    }

    let num_entries = pri.num_partition_entries;
    let entry_size = pri.sizeof_partition_entry;
    if num_entries == 0
        || num_entries > MAX_GPT_ENTRIES
        || !(128..=4096).contains(&entry_size)
        || (entry_size % 8) != 0
    {
        let mut ev = Map::new();
        ev.insert("num_entries".to_string(), Value::from(num_entries));
        ev.insert("entry_size".to_string(), Value::from(entry_size));
        ctx.add_gap(
            "BOOT_GPT_HEADER_INVALID",
            "Out-of-bounds GPT partition entry table geometry",
            ev,
            &[],
            None,
        );
        return;
    }

    let Some(entries_bytes_len_u64) = u64::from(num_entries).checked_mul(u64::from(entry_size)) else {
        return;
    };
    let Ok(entries_bytes_len) = usize::try_from(entries_bytes_len_u64) else {
        return;
    };
    let Some(pri_entries_off) = pri.partition_entry_lba.checked_mul(sector_size) else {
        return;
    };
    let pri_entries_raw = reader.pread(pri_entries_off, entries_bytes_len);
    if pri_entries_raw.len() < entries_bytes_len {
        let mut ev = Map::new();
        ev.insert("expected".to_string(), Value::from(entries_bytes_len as u64));
        ev.insert("actual".to_string(), Value::from(pri_entries_raw.len() as u64));
        ctx.add_gap(
            "RESILIENCE_TRUNCATED_IMAGE",
            "Primary GPT partition entry array truncated",
            ev,
            &[],
            None,
        );
        return;
    }

    let computed_entries_crc = crc32(&pri_entries_raw);
    if computed_entries_crc != pri.entries_crc32 {
        let mut ev = Map::new();
        ev.insert(
            "stored_crc32".to_string(),
            Value::from(format!("0x{:08x}", pri.entries_crc32)),
        );
        ev.insert(
            "computed_crc32".to_string(),
            Value::from(format!("0x{computed_entries_crc:08x}")),
        );
        ctx.add_finding(
            "BOOT_GPT_ENTRIES_CRC_INVALID",
            Severity::Critical,
            "boot_chain",
            "Primary GPT partition entries array CRC32 mismatch",
            ev,
            &[],
            None,
        );
    }

    // 3. Parse & Cross-Check Backup GPT Header + Entries
    let total_lbas = reader.size() / sector_size;
    let bak_lba = if pri.alternate_lba == 0 || pri.alternate_lba >= total_lbas {
        total_lbas.saturating_sub(1)
    } else {
        pri.alternate_lba
    };

    let bak_sec = bak_lba
        .checked_mul(sector_size)
        .map_or_else(Vec::new, |off| reader.pread(off, sec_usize));
    let bak_opt = parse_gpt_header(&bak_sec);

    if let Some(ref bak) = bak_opt {
        let mut mismatches: Vec<String> = Vec::new();
        if !bak.header_crc_valid {
            mismatches.push("backup_header_crc_invalid".to_string());
        }
        if bak.my_lba != pri.alternate_lba {
            mismatches.push("my_lba_mismatch".to_string());
        }
        if bak.alternate_lba != pri.my_lba {
            mismatches.push("alternate_lba_mismatch".to_string());
        }
        if bak.disk_guid != pri.disk_guid {
            mismatches.push("disk_guid_mismatch".to_string());
        }
        if bak.first_usable_lba != pri.first_usable_lba {
            mismatches.push("first_usable_lba_mismatch".to_string());
        }
        if bak.last_usable_lba != pri.last_usable_lba {
            mismatches.push("last_usable_lba_mismatch".to_string());
        }
        if bak.num_partition_entries != pri.num_partition_entries {
            mismatches.push("num_entries_mismatch".to_string());
        }
        if bak.sizeof_partition_entry != pri.sizeof_partition_entry {
            mismatches.push("entry_size_mismatch".to_string());
        }
        if bak.entries_crc32 != pri.entries_crc32 {
            mismatches.push("entries_crc32_mismatch".to_string());
        }

        let bak_entries_raw = bak
            .partition_entry_lba
            .checked_mul(sector_size)
            .map_or_else(Vec::new, |off| reader.pread(off, entries_bytes_len));
        if bak_entries_raw.len() != entries_bytes_len {
            mismatches.push("backup_entries_truncated".to_string());
        } else {
            if crc32(&bak_entries_raw) != bak.entries_crc32 {
                mismatches.push("backup_entries_crc_invalid".to_string());
            }
            let (diff_cnt, first_diff) = mem_diff_count(&pri_entries_raw, &bak_entries_raw);
            if diff_cnt > 0 {
                let fd = first_diff.unwrap_or(0);
                mismatches.push(format!("entries_byte_diff:{diff_cnt}@0x{fd:x}"));
            }
        }

        if !mismatches.is_empty() {
            let mut ev = Map::new();
            ev.insert("primary_lba".to_string(), Value::from(pri.my_lba));
            ev.insert("backup_lba".to_string(), Value::from(bak_lba));
            ev.insert(
                "mismatches".to_string(),
                Value::Array(mismatches.iter().cloned().map(Value::String).collect()),
            );
            ctx.add_finding(
                "BOOT_GPT_BACKUP_MISMATCH",
                Severity::High,
                "boot_chain",
                format!("Primary vs Backup GPT mismatch ({})", mismatches.join(", ")),
                ev,
                &[],
                None,
            );
        }

        // Always inspect Backup GPT header trailing reserved/extended bytes [92..sector_size)
        // regardless of declared `header_size`.
        if bak_sec.len() > 92 {
            let bak_res = bak_sec.get(92..).unwrap_or_default();
            let bak_res_nz = count_nonzero(bak_res);
            if bak_res_nz > 0 {
                let sha = sha256_hex(bak_res);
                let off = bak_lba.saturating_mul(sector_size).saturating_add(92);
                let mut ev = Map::new();
                ev.insert("lba".to_string(), Value::from(bak_lba));
                ev.insert("header_size".to_string(), Value::from(bak.header_size));
                ev.insert("header_extended".to_string(), Value::from(bak.header_size > 92));
                ev.insert("byte_offset".to_string(), Value::from(off));
                ev.insert("nonzero_bytes".to_string(), Value::from(bak_res_nz as u64));
                ev.insert("entropy".to_string(), Value::from(round4(shannon_entropy(bak_res))));
                ev.insert("sha256".to_string(), Value::from(sha.clone()));
                ev.insert(
                    "preview".to_string(),
                    Value::from(sanitize_text_preview(strip_leading_zeros(bak_res), 64)),
                );
                ctx.add_finding(
                    "BOOT_GPT_HEADER_RESERVED_NONZERO",
                    Severity::High,
                    "boot_chain",
                    format!(
                        "Non-zero payload ({bak_res_nz} bytes) hidden in Backup GPT header reserved bytes [92..{}) (LBA {bak_lba}, header_size={})",
                        bak_sec.len(),
                        bak.header_size
                    ),
                    ev,
                    &[],
                    None,
                );
                ctx.add_carved_payload(
                    CarvedSource::GptHeaderReserved,
                    format!("backup_gpt_header_reserved_lba{bak_lba}"),
                    None,
                    Some(off),
                    None,
                    sha,
                    bak_res,
                );
            }
        }
    } else {
        let mut ev = Map::new();
        ev.insert("expected_backup_lba".to_string(), Value::from(bak_lba));
        ev.insert("total_lbas".to_string(), Value::from(total_lbas));
        ctx.add_finding(
            "BOOT_GPT_BACKUP_MISMATCH",
            Severity::High,
            "boot_chain",
            format!("Backup GPT header missing or corrupt at LBA {bak_lba}"),
            ev,
            &[],
            None,
        );
    }

    // 4. Parse Partition Entries & Scan Unused Slots + Active Extended Bytes [128..entry_size)
    let mut active_parts: Vec<PartitionInfo> = Vec::new();
    let mut dirty_slots: Vec<u32> = Vec::new();
    let mut dirty_nonzero_total = 0u64;
    let mut dirty_hasher = Sha256::new();
    let mut dirty_blob: Vec<u8> = Vec::new();
    let mut dirty_active_ext_slots: Vec<u32> = Vec::new();
    let mut dirty_active_ext_nonzero = 0u64;
    let mut dirty_active_ext_hasher = Sha256::new();
    let mut dirty_active_ext_blob: Vec<u8> = Vec::new();
    let esz = usize::try_from(entry_size).unwrap_or(128);

    for idx in 0..num_entries {
        let off = usize::try_from(idx).unwrap_or(0).saturating_mul(esz);
        let Some(ent) = pri_entries_raw.get(off..off.saturating_add(esz)) else {
            break;
        };
        let type_guid_raw = ent.get(0..16).unwrap_or_default();
        if is_all_zero(type_guid_raw) {
            let nz = count_nonzero(ent);
            if nz > 0 {
                dirty_slots.push(idx);
                dirty_nonzero_total = dirty_nonzero_total.saturating_add(nz as u64);
                dirty_hasher.update(ent);
                if dirty_blob.len() < 256 * 1024 {
                    dirty_blob.extend_from_slice(ent);
                }
            }
            continue;
        }

        // For active GPT entries with entry_size > 128, scan trailing extended bytes [128..entry_size)
        // for hidden payloads (standard UEFI partition entry fields occupy only [0..128)).
        if esz > 128 {
            let ext_bytes = ent.get(128..esz).unwrap_or_default();
            let ext_nz = count_nonzero(ext_bytes);
            if ext_nz > 0 {
                dirty_active_ext_slots.push(idx);
                dirty_active_ext_nonzero = dirty_active_ext_nonzero.saturating_add(ext_nz as u64);
                dirty_active_ext_hasher.update(ext_bytes);
                if dirty_active_ext_blob.len() < 256 * 1024 {
                    let rem = (256usize * 1024).saturating_sub(dirty_active_ext_blob.len());
                    dirty_active_ext_blob
                        .extend_from_slice(ext_bytes.get(..ext_bytes.len().min(rem)).unwrap_or_default());
                }
            }
        }

        let type_guid = decode_gpt_guid(type_guid_raw);
        let unique_guid = decode_gpt_guid(ent.get(16..32).unwrap_or_default());
        let start_lba = read_u64_le(ent, 32).unwrap_or(0);
        let end_lba = read_u64_le(ent, 40).unwrap_or(0);
        let attrs = read_u64_le(ent, 48).unwrap_or(0);
        let pname_safe = decode_utf16le_name(ent.get(56..128).unwrap_or_default());

        let end_byte = end_lba
            .checked_add(1)
            .and_then(|n| n.checked_mul(sector_size));
        if start_lba == 0 || end_lba < start_lba || end_byte.is_none_or(|eb| eb > reader.size()) {
            let mut ev = Map::new();
            ev.insert("slot".to_string(), Value::from(idx));
            ev.insert("start_lba".to_string(), Value::from(start_lba));
            ev.insert("end_lba".to_string(), Value::from(end_lba));
            ev.insert("total_lbas".to_string(), Value::from(total_lbas));
            ctx.add_gap(
                "BOOT_GPT_PARTITION_OOB",
                format!(
                    "GPT partition {} LBA range ({start_lba}..{end_lba}) out of disk bounds",
                    idx.saturating_add(1)
                ),
                ev,
                &[],
                None,
            );
            continue;
        }

        let size_bytes = end_lba
            .saturating_sub(start_lba)
            .saturating_add(1)
            .saturating_mul(sector_size);
        active_parts.push(PartitionInfo {
            index: idx.saturating_add(1),
            name: pname_safe,
            type_guid: Some(type_guid),
            unique_guid: Some(unique_guid),
            mbr_type: None,
            start_lba,
            end_lba,
            size_bytes,
            attributes: Some(format!("0x{attrs:016x}")),
            detected_fs: "unknown".to_string(),
        });
    }

    if !dirty_slots.is_empty() {
        let sha = hex_encode(&dirty_hasher.finalize());
        let mut ev = Map::new();
        ev.insert(
            "dirty_slot_indices".to_string(),
            Value::Array(dirty_slots.iter().take(32).map(|&s| Value::from(s)).collect()),
        );
        ev.insert("dirty_slot_count".to_string(), Value::from(dirty_slots.len() as u64));
        ev.insert("total_nonzero_bytes".to_string(), Value::from(dirty_nonzero_total));
        ev.insert("sha256".to_string(), Value::from(sha.clone()));
        ctx.add_finding(
            "BOOT_GPT_UNUSED_ENTRY_DIRTY",
            Severity::High,
            "boot_chain",
            format!("Non-zero data hidden in {} unused GPT partition entry slot(s)", dirty_slots.len()),
            ev,
            &["BOOT_GPT_UNUSED_ENTRY_NONZERO"],
            None,
        );
        ctx.add_carved_payload(
            CarvedSource::GptUnusedEntry,
            "gpt_unused_entry_slots",
            None,
            Some(pri_entries_off),
            None,
            sha,
            &dirty_blob,
        );
    }

    if !dirty_active_ext_slots.is_empty() {
        let sha = hex_encode(&dirty_active_ext_hasher.finalize());
        let mut ev = Map::new();
        ev.insert("entry_size".to_string(), Value::from(entry_size));
        ev.insert(
            "active_slot_indices".to_string(),
            Value::Array(
                dirty_active_ext_slots
                    .iter()
                    .take(32)
                    .map(|&s| Value::from(s))
                    .collect(),
            ),
        );
        ev.insert(
            "active_slot_count".to_string(),
            Value::from(dirty_active_ext_slots.len() as u64),
        );
        ev.insert(
            "total_nonzero_bytes".to_string(),
            Value::from(dirty_active_ext_nonzero),
        );
        ev.insert("sha256".to_string(), Value::from(sha.clone()));
        ev.insert(
            "preview".to_string(),
            Value::from(sanitize_text_preview(
                strip_leading_zeros(&dirty_active_ext_blob),
                64,
            )),
        );
        ctx.add_finding(
            "BOOT_GPT_ACTIVE_ENTRY_EXTENDED_NONZERO",
            Severity::High,
            "boot_chain",
            format!(
                "Non-zero payload ({dirty_active_ext_nonzero} bytes) hidden in extended bytes [128..{entry_size}) of {} active GPT partition entry slot(s)",
                dirty_active_ext_slots.len()
            ),
            ev,
            &["BOOT_GPT_ENTRY_EXTENDED_NONZERO"],
            None,
        );
        ctx.add_carved_payload(
            CarvedSource::GptUnusedEntry,
            "gpt_active_entry_extended_slots",
            None,
            Some(pri_entries_off),
            None,
            sha,
            &dirty_active_ext_blob,
        );
    }

    active_parts.sort_by_key(|p| p.start_lba);

    // Check overlapping partitions
    for pair in active_parts.windows(2) {
        if let (Some(a), Some(b)) = (pair.first(), pair.get(1)) {
            if a.end_lba >= b.start_lba {
                let mut ev = Map::new();
                ev.insert(
                    "part_a".to_string(),
                    serde_json::to_value(a).unwrap_or(Value::Null),
                );
                ev.insert(
                    "part_b".to_string(),
                    serde_json::to_value(b).unwrap_or(Value::Null),
                );
                ctx.add_finding(
                    "BOOT_GPT_PARTITION_OVERLAP",
                    Severity::Critical,
                    "boot_chain",
                    format!("Overlapping GPT partitions {} and {}", a.index, b.index),
                    ev,
                    &[],
                    None,
                );
            }
        }
    }

    // 5. Post-GPT Gap (LBA 34 .. first_partition_start - 1) & Inter-Partition Gaps
    // ALWAYS scan unpartitioned post-GPT gap even if a decoy BIOS Boot partition exists
    // elsewhere (BYP-01) OR if `active_parts` is completely empty!
    let gpt_entries_sectors = entries_bytes_len_u64.saturating_add(sector_size - 1) / sector_size;
    let gpt_entries_end_lba = pri
        .partition_entry_lba
        .saturating_add(gpt_entries_sectors)
        .saturating_sub(1);
    let post_gpt_start = gpt_entries_end_lba.saturating_add(1);
    let bak_entries_start = bak_opt.as_ref().map_or_else(
        || total_lbas.saturating_sub(1).saturating_sub(gpt_entries_sectors),
        |b| b.partition_entry_lba,
    );

    // 5a. Pre-GPT-entries gap [2 .. pri.partition_entry_lba - 1] when partition_entry_lba > 2 (RV-B-13).
    if pri.partition_entry_lba > 2 {
        scan_raw_gap(
            ctx,
            reader,
            2,
            pri.partition_entry_lba.saturating_sub(1),
            sector_size,
            "BOOT_PRE_GPT_ENTRIES_GAP_NONZERO",
            "pre_gpt_entries_gap",
        );
    }

    if let Some(first_part) = active_parts.first() {
        if first_part.start_lba > post_gpt_start {
            scan_raw_gap(
                ctx,
                reader,
                post_gpt_start,
                first_part.start_lba.saturating_sub(1),
                sector_size,
                "BOOT_POST_GPT_GAP_NONZERO",
                "post_gpt_gap",
            );
        }

        for pair in active_parts.windows(2) {
            if let (Some(a), Some(b)) = (pair.first(), pair.get(1)) {
                let gap_s = a.end_lba.saturating_add(1);
                if b.start_lba > gap_s {
                    let gap_e = b.start_lba.saturating_sub(1);
                    scan_raw_gap(
                        ctx,
                        reader,
                        gap_s,
                        gap_e,
                        sector_size,
                        "BOOT_INTER_PARTITION_GAP_NONZERO",
                        &format!("inter_partition_gap_{}_{}", a.index, b.index),
                    );
                }
            }
        }

        if let Some(last_part) = active_parts.last() {
            let trail_s = last_part.end_lba.saturating_add(1);
            if bak_entries_start > trail_s {
                scan_raw_gap(
                    ctx,
                    reader,
                    trail_s,
                    bak_entries_start.saturating_sub(1),
                    sector_size,
                    "BOOT_INTER_PARTITION_GAP_NONZERO",
                    "post_last_partition_gap",
                );
            }
        }
    } else if bak_entries_start > post_gpt_start {
        scan_raw_gap(
            ctx,
            reader,
            post_gpt_start,
            bak_entries_start.saturating_sub(1),
            sector_size,
            "BOOT_POST_GPT_GAP_NONZERO",
            "post_gpt_gap",
        );
    }

    // 5b. Gap between backup GPT entries and backup GPT header, plus any trailing sectors
    //     past backup GPT header when alternate_lba < total_lbas - 1 (RV-B-13).
    let bak_entries_end = bak_entries_start
        .saturating_add(gpt_entries_sectors)
        .saturating_sub(1);
    let bak_pre_hdr_start = bak_entries_end.saturating_add(1);
    if bak_lba > bak_pre_hdr_start {
        scan_raw_gap(
            ctx,
            reader,
            bak_pre_hdr_start,
            bak_lba.saturating_sub(1),
            sector_size,
            "BOOT_POST_BACKUP_GPT_GAP_NONZERO",
            "backup_gpt_entries_to_header_gap",
        );
    }
    if bak_lba.saturating_add(1) < total_lbas {
        scan_raw_gap(
            ctx,
            reader,
            bak_lba.saturating_add(1),
            total_lbas.saturating_sub(1),
            sector_size,
            "BOOT_POST_BACKUP_GPT_GAP_NONZERO",
            "post_backup_gpt_gap",
        );
    }

    // 6. Inspect Each Partition's Filesystem
    for mut pinfo in active_parts {
        let Some(base_off) = pinfo.start_lba.checked_mul(sector_size) else {
            continue;
        };
        let label = format!("gpt_p{}", pinfo.index);
        let pslice = PartitionSlice::new(reader, base_off, pinfo.size_bytes, label.clone());
        let fs_kind = detect_partition_fs(&pslice);
        pinfo.detected_fs = fs_kind.to_string();
        let type_guid = pinfo
            .type_guid
            .clone()
            .or_else(|| pinfo.mbr_type.as_ref().map(|t| format!("mbr:{t}")))
            .unwrap_or_default();
        let part_size = pinfo.size_bytes;
        ctx.partitions.push(pinfo);
        match fs_kind {
            "fat32" => scan_fat32_partition(ctx, pslice, &label),
            "ext4" => scan_ext4_partition(ctx, pslice, &label),
            "btrfs" => scan_btrfs_partition(ctx, pslice, &label),
            "xfs" => scan_xfs_partition(ctx, pslice, &label),
            "luks" => {
                let _ = scan_luks_partition(ctx, &pslice, &label, &type_guid);
            }
            other => emit_unsupported_partition_gap(ctx, &pslice, &label, other, &type_guid, part_size),
        }
    }
}

/// Full forensic audit of a legacy MBR-partitioned disk image.
pub fn scan_mbr_disk(ctx: &mut ScanContext, reader: &RawImageReader, sector_size: u64) {
    ctx.image_type = "mbr_disk".to_string();
    let sec_usize = usize::try_from(sector_size).unwrap_or(512);
    let mbr = reader.pread(0, sec_usize);
    if mbr.len() < 512 {
        let mut ev = Map::new();
        ev.insert("size".to_string(), Value::from(reader.size()));
        ctx.add_gap(
            "RESILIENCE_TRUNCATED_IMAGE",
            "Truncated MBR disk image",
            ev,
            &[],
            None,
        );
        return;
    }

    let bootcode = mbr.get(0..440).unwrap_or_default();
    let bc_info = inspect_bootcode(bootcode);
    if bc_info.max_nop_run >= 16 || (bc_info.flags & RAWSCAN_FLAG_HLT_SLED) != 0 {
        let mut ev = Map::new();
        ev.insert("lba".to_string(), Value::from(0u64));
        ev.insert("protective_mbr".to_string(), Value::from(false));
        ev.insert("nonzero_bytes".to_string(), Value::from(bc_info.nonzero as u64));
        ev.insert("entropy".to_string(), Value::from(bc_info.entropy));
        ev.insert("max_nop_run".to_string(), Value::from(bc_info.max_nop_run as u64));
        ev.insert("sha256".to_string(), Value::from(sha256_hex(bootcode)));
        ctx.add_finding(
            "BOOT_MBR_CODE_MODIFIED",
            Severity::High,
            "boot_chain",
            format!("Suspicious NOP/HLT sled in legacy MBR LBA 0 (max_nop={})", bc_info.max_nop_run),
            ev,
            &[],
            None,
        );
    }

    let total_lbas = reader.size() / sector_size;
    let mut parts: Vec<PartitionInfo> = Vec::new();
    for idx in 0..4usize {
        let base = 446usize.saturating_add(idx.saturating_mul(16));
        let Some(ent) = mbr.get(base..base.saturating_add(16)) else {
            break;
        };
        let ptype = read_u8(ent, 4).unwrap_or(0);
        if ptype == 0 {
            continue;
        }
        let start_lba = u64::from(read_u32_le(ent, 8).unwrap_or(0));
        let num_secs = u64::from(read_u32_le(ent, 12).unwrap_or(0));
        if start_lba == 0
            || num_secs == 0
            || start_lba.checked_add(num_secs).is_none_or(|e| e > total_lbas)
        {
            let mut ev = Map::new();
            ev.insert("slot".to_string(), Value::from((idx + 1) as u64));
            ev.insert("start_lba".to_string(), Value::from(start_lba));
            ev.insert("num_sectors".to_string(), Value::from(num_secs));
            ctx.add_gap(
                "BOOT_MBR_PARTITION_OOB",
                format!("MBR partition {} out of disk bounds", idx + 1),
                ev,
                &[],
                None,
            );
            continue;
        }
        parts.push(PartitionInfo {
            index: (idx + 1) as u32,
            name: format!("mbr_p{}", idx + 1),
            type_guid: None,
            unique_guid: None,
            mbr_type: Some(format!("0x{ptype:02x}")),
            start_lba,
            end_lba: start_lba.saturating_add(num_secs).saturating_sub(1),
            size_bytes: num_secs.saturating_mul(sector_size),
            attributes: None,
            detected_fs: "unknown".to_string(),
        });
    }

    parts.sort_by_key(|p| p.start_lba);
    for pair in parts.windows(2) {
        if let (Some(a), Some(b)) = (pair.first(), pair.get(1)) {
            let gap_s = a.end_lba.saturating_add(1);
            if b.start_lba > gap_s {
                scan_raw_gap(
                    ctx,
                    reader,
                    gap_s,
                    b.start_lba.saturating_sub(1),
                    sector_size,
                    "BOOT_INTER_PARTITION_GAP_NONZERO",
                    &format!("mbr_inter_gap_{}_{}", a.index, b.index),
                );
            }
        }
    }

    for mut pinfo in parts {
        let Some(base_off) = pinfo.start_lba.checked_mul(sector_size) else {
            continue;
        };
        let label = format!("mbr_p{}", pinfo.index);
        let pslice = PartitionSlice::new(reader, base_off, pinfo.size_bytes, label.clone());
        let fs_kind = detect_partition_fs(&pslice);
        pinfo.detected_fs = fs_kind.to_string();
        let type_guid = pinfo
            .type_guid
            .clone()
            .or_else(|| pinfo.mbr_type.as_ref().map(|t| format!("mbr:{t}")))
            .unwrap_or_default();
        let part_size = pinfo.size_bytes;
        ctx.partitions.push(pinfo);
        match fs_kind {
            "fat32" => scan_fat32_partition(ctx, pslice, &label),
            "ext4" => scan_ext4_partition(ctx, pslice, &label),
            "btrfs" => scan_btrfs_partition(ctx, pslice, &label),
            "xfs" => scan_xfs_partition(ctx, pslice, &label),
            "luks" => {
                let _ = scan_luks_partition(ctx, &pslice, &label, &type_guid);
            }
            other => emit_unsupported_partition_gap(ctx, &pslice, &label, other, &type_guid, part_size),
        }
    }
}

/// Detect whether a 512-byte boot sector looks like a FAT32 VBR.
#[must_use]
pub fn looks_like_fat32_vbr(sec0: &[u8]) -> bool {
    if sec0.len() < 512 {
        return false;
    }
    let has_sig = sec0.get(510..512) == Some(&[0x55, 0xAA]);
    let has_jmp = matches!(read_u8(sec0, 0), Some(0xEB | 0xE9));
    let has_fat32_str =
        sec0.get(82..87) == Some(b"FAT32") || sec0.get(54..57) == Some(b"FAT");
    let oem = sec0.get(3..11).unwrap_or_default();
    const FAT_OEMS: &[&[u8]] = &[b"mkfs.fat", b"MSDOS", b"MSWIN", b"BSD", b"IBM", b"FRDOS"];
    let has_fat_oem = FAT_OEMS.iter().any(|p| oem.starts_with(p));

    if has_fat32_str {
        return true;
    }
    if has_sig && has_jmp && has_fat_oem {
        return true;
    }
    if has_sig && has_jmp {
        let byts = read_u16_le(sec0, 11).unwrap_or(0);
        let spc = read_u8(sec0, 13).unwrap_or(0);
        let nfats = read_u8(sec0, 16).unwrap_or(0);
        let fatsz32 = read_u32_le(sec0, 36).unwrap_or(0);
        if matches!(byts, 512 | 1024 | 2048 | 4096)
            && matches!(spc, 1 | 2 | 4 | 8 | 16 | 32 | 64 | 128)
            && matches!(nfats, 1 | 2)
            && fatsz32 > 0
        {
            return true;
        }
    }
    false
}

/// Detect whether LBA 0 holds a valid legacy MBR partition table.
#[must_use]
pub fn looks_like_mbr_partition_table(sec0: &[u8], total_size: u64) -> bool {
    if sec0.len() < 512 || sec0.get(510..512) != Some(&[0x55, 0xAA]) {
        return false;
    }
    let total_lbas = total_size / 512;
    let mut valid_parts = 0usize;
    for i in 0..4usize {
        let base = 446usize.saturating_add(i.saturating_mul(16));
        let Some(ent) = sec0.get(base..base.saturating_add(16)) else {
            return false;
        };
        let boot_flag = read_u8(ent, 0).unwrap_or(0);
        let ptype = read_u8(ent, 4).unwrap_or(0);
        if ptype == 0 {
            continue;
        }
        if !matches!(boot_flag, 0x00 | 0x80) {
            return false;
        }
        let start_lba = u64::from(read_u32_le(ent, 8).unwrap_or(0));
        let num_secs = u64::from(read_u32_le(ent, 12).unwrap_or(0));
        if start_lba > 0
            && num_secs > 0
            && start_lba.checked_add(num_secs).is_some_and(|e| e <= total_lbas)
        {
            valid_parts = valid_parts.saturating_add(1);
        } else {
            return false;
        }
    }
    valid_parts > 0
}

/// Stream-scan a partition slice up to `limit` bytes to locate the first non-zero byte offset.
fn find_first_nonzero_offset(pslice: &PartitionSlice<'_>, limit: u64) -> Option<u64> {
    let total = pslice.size().min(limit);
    let chunk_size: u64 = 1024 * 1024;
    let mut rel = 0u64;
    while rel < total {
        let to_read = usize::try_from(chunk_size.min(total.saturating_sub(rel))).unwrap_or(0);
        if to_read == 0 {
            break;
        }
        let buf = pslice.pread(rel, to_read);
        if buf.is_empty() {
            break;
        }
        if !is_all_zero(&buf) {
            if let Some(idx) = buf.iter().position(|&b| b != 0) {
                return Some(rel.saturating_add(idx as u64));
            }
        }
        rel = rel.saturating_add(buf.len() as u64);
    }
    None
}

/// Inspect a BIOS Boot partition (`GUID_BIOS_BOOT`) for non-zero raw bootcode / hidden payloads
/// and carve every non-zero run for downstream deep inspection.
fn inspect_bios_boot_partition(
    ctx: &mut ScanContext,
    pslice: &PartitionSlice<'_>,
    label: &str,
    size_bytes: u64,
) {
    let scan_bytes = size_bytes.min(MAX_GAP_SCAN_BYTES);
    let chunk_size: u64 = 1024 * 1024;
    let mut rel = 0u64;
    let mut found_nonzero = false;

    while rel < scan_bytes {
        let to_read = usize::try_from(chunk_size.min(scan_bytes.saturating_sub(rel))).unwrap_or(0);
        if to_read == 0 {
            break;
        }
        let buf = pslice.pread(rel, to_read);
        if buf.is_empty() {
            break;
        }
        if !is_all_zero(&buf) {
            found_nonzero = true;
            let (runs, _) = find_nonzero_runs(&buf, 512, 1, 32);
            for r in runs {
                let rel_off = rel.saturating_add(r.offset as u64);
                let run_bytes = buf
                    .get(r.offset..r.offset.saturating_add(r.length))
                    .unwrap_or_default();
                let sha = sha256_hex(run_bytes);
                let flags_list = decode_flags_list(r.flags);
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::String(label.to_string()));
                ev.insert("type_guid".to_string(), Value::String(GUID_BIOS_BOOT.to_string()));
                ev.insert("partition_offset".to_string(), Value::from(rel_off));
                ev.insert("byte_count".to_string(), Value::from(r.length as u64));
                ev.insert("nonzero_bytes".to_string(), Value::from(r.nonzero_count as u64));
                ev.insert("entropy".to_string(), Value::from(r.entropy));
                ev.insert("sha256".to_string(), Value::from(sha.clone()));
                ev.insert(
                    "magic_flags".to_string(),
                    Value::Array(flags_list.into_iter().map(Value::from).collect()),
                );
                ev.insert(
                    "preview".to_string(),
                    Value::from(sanitize_text_preview(run_bytes, 64)),
                );
                ctx.add_finding(
                    "BOOT_BIOS_BOOT_PARTITION_NONZERO",
                    Severity::High,
                    "boot_chain",
                    format!(
                        "Non-zero payload ({} bytes, H={}) inside BIOS Boot partition {label} at offset {rel_off}",
                        r.length, r.entropy
                    ),
                    ev,
                    &["BOOT_BIOS_BOOT_PAYLOAD"],
                    None,
                );
                ctx.add_carved_payload(
                    CarvedSource::PostGptGap,
                    format!("bios_boot_{label}_off_{rel_off}"),
                    Some(label),
                    Some(rel_off),
                    None,
                    sha,
                    run_bytes,
                );
            }
        }
        rel = rel.saturating_add(buf.len() as u64);
    }

    if size_bytes > MAX_GAP_SCAN_BYTES {
        let mut ev = Map::new();
        ev.insert("partition".to_string(), Value::String(label.to_string()));
        ev.insert("detected_fs".to_string(), Value::String("bios_boot".to_string()));
        ev.insert("type_guid".to_string(), Value::String(GUID_BIOS_BOOT.to_string()));
        ev.insert("size_bytes".to_string(), Value::from(size_bytes));
        ev.insert("scanned_bytes".to_string(), Value::from(scan_bytes));
        ev.insert("found_nonzero".to_string(), Value::from(found_nonzero));
        ctx.add_gap(
            "FS_UNSUPPORTED_PARTITION",
            format!(
                "BIOS Boot partition {label} ({size_bytes} bytes) exceeds {MAX_GAP_SCAN_BYTES}-byte raw scan cap"
            ),
            ev,
            &["RAWFS_UNSUPPORTED_FS"],
            Some(&format!("rawfs:bios_boot_capped:{label}")),
        );
    }
}

/// Emit a fail-closed `FS_UNSUPPORTED_PARTITION` coverage gap for non-ext4/non-FAT32
/// partitions (Btrfs, XFS, LUKS/dm-crypt, LVM2, F2FS, NTFS, exFAT, Swap, or non-zero unknown)
/// and carve non-zero BIOS Boot partitions so zero-mount scans never silently report `CLEAN`
/// while skipping an uninspected volume or hidden payload.
fn emit_unsupported_partition_gap(
    ctx: &mut ScanContext,
    pslice: &PartitionSlice<'_>,
    label: &str,
    fs_kind: &str,
    type_guid: &str,
    size_bytes: u64,
) {
    // Never silently ignore BIOS Boot partitions: scan and carve any non-zero payload.
    if type_guid.eq_ignore_ascii_case(GUID_BIOS_BOOT) {
        inspect_bios_boot_partition(ctx, pslice, label, size_bytes);
        return;
    }

    let is_swap_type = fs_kind == "swap"
        || type_guid.eq_ignore_ascii_case("0657fd6d-a4ab-43c4-84e5-0933c84b4f4f")
        || type_guid.eq_ignore_ascii_case("mbr:0x82");

    // For unknown or swap-typed partitions, only treat them as empty unformatted placeholders
    // if the ENTIRE partition fits within MAX_GAP_SCAN_BYTES and is verified 100% all-zero.
    // Never skip based on two 4 KiB probes!
    let mut first_nz_off: Option<u64> = None;
    if (fs_kind == "unknown" || is_swap_type) && size_bytes <= MAX_GAP_SCAN_BYTES {
        first_nz_off = find_first_nonzero_offset(pslice, size_bytes);
        if first_nz_off.is_none() {
            return;
        }
    }

    let effective_fs = if is_swap_type && fs_kind == "unknown" {
        "swap"
    } else {
        fs_kind
    };
    let mut ev = Map::new();
    ev.insert("partition".to_string(), Value::String(label.to_string()));
    ev.insert(
        "detected_fs".to_string(),
        Value::String(effective_fs.to_string()),
    );
    ev.insert("type_guid".to_string(), Value::String(type_guid.to_string()));
    ev.insert("size_bytes".to_string(), Value::from(size_bytes));
    if let Some(off) = first_nz_off {
        ev.insert("first_nonzero_offset".to_string(), Value::from(off));
    }
    ctx.add_gap(
        "FS_UNSUPPORTED_PARTITION",
        format!(
            "Partition {label} uses unsupported, swap, or uninspected volume '{effective_fs}' ({size_bytes} bytes); zero-mount inspection covers ext4 and FAT32 only"
        ),
        ev,
        &["RAWFS_UNSUPPORTED_FS"],
        Some(&format!("rawfs:unsupported_part:{label}:{effective_fs}")),
    );
}

/// Detect the filesystem or container signature inside a partition slice.
#[must_use]
pub fn detect_partition_fs(pslice: &PartitionSlice<'_>) -> &'static str {
    let sb_magic = pslice.pread(1024 + 56, 2);
    if read_u16_le(&sb_magic, 0) == Some(0xEF53) {
        return "ext4";
    }
    let sec0 = pslice.pread(0, 512);
    if looks_like_fat32_vbr(&sec0) {
        return "fat32";
    }
    if sec0.get(0..6) == Some(b"LUKS\xba\xbe".as_slice()) {
        return "luks";
    }
    if sec0.get(0..4) == Some(b"XFSB".as_slice()) {
        return "xfs";
    }
    if sec0.get(3..11) == Some(b"NTFS    ".as_slice()) {
        return "ntfs";
    }
    if sec0.get(3..11) == Some(b"EXFAT   ".as_slice()) {
        return "exfat";
    }
    let btrfs_magic = pslice.pread(65536 + 64, 8);
    if btrfs_magic.as_slice() == b"_BHRfS_M" {
        return "btrfs";
    }
    let f2fs_magic = pslice.pread(1024, 4);
    if read_u32_le(&f2fs_magic, 0) == Some(0xF2F5_2010) {
        return "f2fs";
    }
    for lvm_off in [512u64, 0, 1024, 1536] {
        let lbl = pslice.pread(lvm_off, 8);
        if lbl.as_slice() == b"LABELONE" {
            return "lvm2";
        }
    }
    for swap_off in [4086u64, 16374, 65526] {
        let sw = pslice.pread(swap_off, 10);
        if sw.as_slice() == b"SWAPSPACE2" || sw.as_slice() == b"SWAP-SPACE" {
            return "swap";
        }
    }
    "unknown"
}

/// Discover all readable partition slices `(label, fs_kind, base_offset, size)` in a raw disk
/// or standalone partition image (used by zero-mount snapshot & ESP extraction APIs).
#[must_use]
pub fn discover_partition_slices(reader: &RawImageReader) -> Vec<(String, &'static str, u64, u64)> {
    let mut out = Vec::new();
    if reader.size() < 512 {
        return out;
    }
    let sec0 = reader.pread(0, 512);
    let ext4_magic = reader.pread(1024 + 56, 2);

    let has_protective_ee = sec0.get(510..512) == Some(&[0x55, 0xAA])
        && (0..4usize).any(|i| read_u8(&sec0, 446 + i * 16 + 4) == Some(0xEE));

    let gpt_sector_size = detect_gpt_sector_size(reader)
        .or_else(|| has_protective_ee.then_some(512u64));

    if let Some(sector_size) = gpt_sector_size {
        let sec_usize = usize::try_from(sector_size).unwrap_or(512);
        let sec1 = reader.pread(sector_size, sec_usize);
        if let Some(pri) = parse_gpt_header(&sec1) {
            if pri.num_partition_entries > 0
                && pri.num_partition_entries <= MAX_GPT_ENTRIES
                && pri.sizeof_partition_entry >= 128
                && pri.sizeof_partition_entry <= 4096
            {
                let esz = usize::try_from(pri.sizeof_partition_entry).unwrap_or(128);
                let total_bytes = usize::try_from(
                    u64::from(pri.num_partition_entries)
                        .saturating_mul(u64::from(pri.sizeof_partition_entry)),
                )
                .unwrap_or(0);
                if let Some(off) = pri.partition_entry_lba.checked_mul(sector_size) {
                    let entries = reader.pread(off, total_bytes);
                    for idx in 0..pri.num_partition_entries {
                        let eo = usize::try_from(idx).unwrap_or(0).saturating_mul(esz);
                        let Some(ent) = entries.get(eo..eo.saturating_add(esz)) else {
                            break;
                        };
                        if is_all_zero(ent.get(0..16).unwrap_or_default()) {
                            continue;
                        }
                        let start_lba = read_u64_le(ent, 32).unwrap_or(0);
                        let end_lba = read_u64_le(ent, 40).unwrap_or(0);
                        if start_lba == 0 || end_lba < start_lba {
                            continue;
                        }
                        let Some(base_off) = start_lba.checked_mul(sector_size) else {
                            continue;
                        };
                        let Some(size_bytes) = end_lba
                            .checked_sub(start_lba)
                            .and_then(|d| d.checked_add(1))
                            .and_then(|n| n.checked_mul(sector_size))
                        else {
                            continue;
                        };
                        if base_off.checked_add(size_bytes).is_none_or(|e| e > reader.size()) {
                            continue;
                        }
                        let label = format!("gpt_p{}", idx.saturating_add(1));
                        let pslice = PartitionSlice::new(reader, base_off, size_bytes, label.clone());
                        let fs_kind = detect_partition_fs(&pslice);
                        out.push((label, fs_kind, base_off, size_bytes));
                    }
                }
            }
        }
    } else if read_u16_le(&ext4_magic, 0) == Some(0xEF53) {
        out.push(("ext4_root".to_string(), "ext4", 0, reader.size()));
    } else if looks_like_fat32_vbr(&sec0) {
        out.push(("fat32_root".to_string(), "fat32", 0, reader.size()));
    } else if sec0.get(0..6) == Some(b"LUKS\xba\xbe".as_slice()) {
        out.push(("luks_root".to_string(), "luks", 0, reader.size()));
    } else if sec0.get(0..4) == Some(b"XFSB".as_slice()) {
        out.push(("xfs_root".to_string(), "xfs", 0, reader.size()));
    } else if looks_like_mbr_partition_table(&sec0, reader.size()) {
        let total_lbas = reader.size() / 512;
        for idx in 0..4usize {
            let base = 446usize.saturating_add(idx.saturating_mul(16));
            let Some(ent) = sec0.get(base..base.saturating_add(16)) else {
                break;
            };
            if read_u8(ent, 4).unwrap_or(0) == 0 {
                continue;
            }
            let start_lba = u64::from(read_u32_le(ent, 8).unwrap_or(0));
            let num_secs = u64::from(read_u32_le(ent, 12).unwrap_or(0));
            if start_lba == 0 || num_secs == 0 || start_lba.saturating_add(num_secs) > total_lbas {
                continue;
            }
            let base_off = start_lba.saturating_mul(512);
            let size_bytes = num_secs.saturating_mul(512);
            let label = format!("mbr_p{}", idx + 1);
            let pslice = PartitionSlice::new(reader, base_off, size_bytes, label.clone());
            let fs_kind = detect_partition_fs(&pslice);
            out.push((label, fs_kind, base_off, size_bytes));
        }
    } else if reader.pread(65536 + 64, 8).as_slice() == b"_BHRfS_M" {
        out.push(("btrfs_root".to_string(), "btrfs", 0, reader.size()));
    }
    out
}
