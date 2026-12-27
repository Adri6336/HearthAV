//! `hearth-rawfs` — HearthBoot Production Zero-Unsafe, Zero-Mount, Read-Only Raw-Disk &
//! Filesystem Forensic Scanner.
//!
//! Strict safety invariants:
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]`.
//! - Strictly read-only (`File::open` + `FileExt::read_at`), zero mounts, zero writes.
//! - Overflow-checked arithmetic and visited-block/cluster bitsets preventing any infinite loop.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

pub mod bootcfg;
pub mod btrfs;
pub mod ext4;
pub mod fat32;
pub mod gpt;
pub mod luks;
pub mod macb;
pub mod pe32;
pub mod reader;
pub mod types;
pub mod xfs;

use crate::btrfs::{scan_btrfs_partition, BtrfsVolume};
use crate::ext4::{scan_ext4_partition, Ext4Volume};
use crate::fat32::{scan_fat32_partition, Fat32Volume};
use crate::gpt::{
    detect_gpt_sector_size, discover_partition_slices, looks_like_fat32_vbr,
    looks_like_mbr_partition_table, scan_gpt_disk, scan_mbr_disk,
};
use crate::luks::scan_luks_partition;
use crate::pe32::analyze_pe32_efi;
use crate::xfs::{scan_xfs_partition, XfsVolume};
use crate::reader::{read_u16_le, read_u8, PartitionSlice, RawImageReader};
use crate::types::{
    hex_encode, sanitize_bytes_name, Ext4Snapshot, RawFsError, RawFsReport, ScanContext,
    MAX_FILE_READ_BYTES, SECTOR_SIZE_DEFAULT,
};
use serde_json::{Map, Value};
use std::path::Path;
use std::time::Instant;

/// Scan a raw disk image (GPT/MBR), standalone FAT32 partition image,
/// standalone ext4 partition image, or standalone PE32+ (`.efi`) binary.
///
/// Strictly read-only (`File::open` + `read_at`) and zero-mount.
pub fn scan_image(path: &Path) -> Result<RawFsReport, RawFsError> {
    let t0 = Instant::now();
    let reader = RawImageReader::open(path)?;
    let path_str = path.to_string_lossy();
    let mut ctx = ScanContext::new(&path_str, reader.size());

    if reader.size() < 512 {
        let len = usize::try_from(reader.size()).unwrap_or(0);
        let head = reader.pread(0, len);
        if head.starts_with(b"MZ") {
            ctx.image_type = "pe32_efi".to_string();
            let safe_path = sanitize_bytes_name(path_str.as_bytes()).text;
            analyze_pe32_efi(&mut ctx, &head, &safe_path);
        } else {
            let mut ev = Map::new();
            ev.insert("size".to_string(), Value::from(reader.size()));
            ctx.add_gap(
                "RESILIENCE_TRUNCATED_IMAGE",
                format!("Image is empty or truncated ({} bytes < 512B sector)", reader.size()),
                ev,
                &[],
                None,
            );
        }
        return Ok(ctx.build_report(t0.elapsed().as_secs_f64(), reader.bytes_read()));
    }

    let sec0 = reader.pread(0, 512);
    let ext4_magic = reader.pread(1024 + 56, 2);

    let has_protective_ee = sec0.get(510..512) == Some(&[0x55, 0xAA])
        && (0..4usize).any(|i| read_u8(&sec0, 446 + i * 16 + 4) == Some(0xEE));

    // Priority 1: GPT Disk (probe both 512B offset 512 and 4Kn offset 4096 LBA 1 headers,
    // or Protective MBR 0xEE)
    if let Some(gpt_sector_size) = detect_gpt_sector_size(&reader) {
        scan_gpt_disk(&mut ctx, &reader, gpt_sector_size);
    } else if has_protective_ee {
        scan_gpt_disk(&mut ctx, &reader, SECTOR_SIZE_DEFAULT);
    // Priority 2: Standalone Ext4 Partition (0xEF53 at offset 1080)
    } else if read_u16_le(&ext4_magic, 0) == Some(0xEF53) {
        ctx.image_type = "ext4_partition".to_string();
        let pslice = PartitionSlice::new(&reader, 0, reader.size(), "ext4_root");
        scan_ext4_partition(&mut ctx, pslice, "ext4_root");
    // Priority 3: Standalone FAT32 Partition
    } else if looks_like_fat32_vbr(&sec0) {
        ctx.image_type = "fat32_partition".to_string();
        let pslice = PartitionSlice::new(&reader, 0, reader.size(), "fat32_root");
        scan_fat32_partition(&mut ctx, pslice, "fat32_root");
    // Priority 3b: Standalone LUKS1/LUKS2 Container
    } else if sec0.get(0..6) == Some(b"LUKS\xba\xbe".as_slice()) {
        ctx.image_type = "luks_container".to_string();
        let pslice = PartitionSlice::new(&reader, 0, reader.size(), "luks_root");
        let _ = scan_luks_partition(&mut ctx, &pslice, "luks_root", "standalone");
    // Priority 3c: Standalone XFS Partition
    } else if sec0.get(0..4) == Some(b"XFSB".as_slice()) {
        ctx.image_type = "xfs_partition".to_string();
        let pslice = PartitionSlice::new(&reader, 0, reader.size(), "xfs_root");
        scan_xfs_partition(&mut ctx, pslice, "xfs_root");
    // Priority 4: Legacy MBR Disk
    } else if looks_like_mbr_partition_table(&sec0, reader.size()) {
        scan_mbr_disk(&mut ctx, &reader, SECTOR_SIZE_DEFAULT);
    // Priority 4b: Standalone Btrfs Partition
    } else if reader.pread(65536 + 64, 8).as_slice() == b"_BHRfS_M" {
        ctx.image_type = "btrfs_partition".to_string();
        let pslice = PartitionSlice::new(&reader, 0, reader.size(), "btrfs_root");
        scan_btrfs_partition(&mut ctx, pslice, "btrfs_root");
    // Priority 5: Standalone UEFI PE32+ (.efi) binary
    } else if sec0.get(0..2) == Some(b"MZ") {
        ctx.image_type = "pe32_efi".to_string();
        let cap = usize::try_from(reader.size())
            .unwrap_or(MAX_FILE_READ_BYTES)
            .min(MAX_FILE_READ_BYTES);
        let data = reader.pread(0, cap);
        let safe_path = sanitize_bytes_name(path_str.as_bytes()).text;
        analyze_pe32_efi(&mut ctx, &data, &safe_path);
    } else {
        let mut ev = Map::new();
        ev.insert("size".to_string(), Value::from(reader.size()));
        ev.insert(
            "head_hex".to_string(),
            Value::from(hex_encode(sec0.get(..16.min(sec0.len())).unwrap_or_default())),
        );
        ctx.add_gap(
            "RESILIENCE_TRUNCATED_IMAGE",
            "Unrecognized, corrupt, or truncated raw disk/filesystem image",
            ev,
            &[],
            None,
        );
    }

    Ok(ctx.build_report(t0.elapsed().as_secs_f64(), reader.bytes_read()))
}

/// Extract an in-memory zero-mount Ext4 snapshot (all file entries, metadata, SHA-256 digests,
/// and xattrs) from either a standalone ext4 image or the first ext4 partition of a GPT/MBR disk.
pub fn extract_ext4_snapshot(path: &Path) -> Result<Ext4Snapshot, RawFsError> {
    let reader = RawImageReader::open(path)?;
    let slices = discover_partition_slices(&reader);
    for (label, fs_kind, base_off, size_bytes) in slices {
        if fs_kind == "ext4" {
            let pslice = PartitionSlice::new(&reader, base_off, size_bytes, label.clone());
            let mut vol = Ext4Volume::new(pslice, &label);
            if let Some(snap) = vol.build_snapshot(MAX_FILE_READ_BYTES) {
                return Ok(snap);
            }
        }
    }
    Err(RawFsError::FilesystemNotFound("ext4"))
}

/// Extract all Ext4 snapshots (multi-partition disks) from a raw image.
pub fn extract_all_ext4_snapshots(path: &Path) -> Result<Vec<Ext4Snapshot>, RawFsError> {
    let reader = RawImageReader::open(path)?;
    let slices = discover_partition_slices(&reader);
    let mut snapshots = Vec::new();
    for (label, fs_kind, base_off, size_bytes) in slices {
        if fs_kind == "ext4" {
            let pslice = PartitionSlice::new(&reader, base_off, size_bytes, label.clone());
            let mut vol = Ext4Volume::new(pslice, &label);
            if let Some(snap) = vol.build_snapshot(MAX_FILE_READ_BYTES) {
                snapshots.push(snap);
            }
        }
    }
    Ok(snapshots)
}

/// Zero-mount bounded file-byte reader for any path on an ext4 partition inside `image_path`
/// (supports `/var/lib/dpkg/*`, `/boot/*`, `/lib/modules/*`, `/etc/*`, `/usr/*`, `/opt/*`).
pub fn read_ext4_file_bytes(
    image_path: &Path,
    target_path: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, RawFsError> {
    let reader = RawImageReader::open(image_path)?;
    let slices = discover_partition_slices(&reader);
    for (label, fs_kind, base_off, size_bytes) in slices {
        if fs_kind == "ext4" {
            let pslice = PartitionSlice::new(&reader, base_off, size_bytes, label.clone());
            let mut vol = Ext4Volume::new(pslice, &label);
            if let Some(bytes) = vol.read_path_bytes(target_path, max_bytes) {
                return Ok(Some(bytes));
            }
        }
    }
    Ok(None)
}

/// Zero-mount bounded file-byte reader for any path on a Btrfs partition inside `image_path`.
pub fn read_btrfs_file_bytes(
    image_path: &Path,
    target_path: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, RawFsError> {
    let reader = RawImageReader::open(image_path)?;
    let slices = discover_partition_slices(&reader);
    for (label, fs_kind, base_off, size_bytes) in slices {
        if fs_kind == "btrfs" {
            let pslice = PartitionSlice::new(&reader, base_off, size_bytes, label.clone());
            if let Some(mut vol) = BtrfsVolume::open(pslice, &label) {
                if let Some(bytes) = vol.read_path_bytes(target_path, max_bytes) {
                    return Ok(Some(bytes));
                }
            }
        }
    }
    Ok(None)
}

/// Zero-mount bounded file-byte reader for any path on an XFS partition inside `image_path`.
pub fn read_xfs_file_bytes(
    image_path: &Path,
    target_path: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, RawFsError> {
    let reader = RawImageReader::open(image_path)?;
    let slices = discover_partition_slices(&reader);
    for (label, fs_kind, base_off, size_bytes) in slices {
        if fs_kind == "xfs" {
            let pslice = PartitionSlice::new(&reader, base_off, size_bytes, label.clone());
            if let Some(mut vol) = XfsVolume::open(pslice, &label) {
                if let Some(bytes) = vol.read_path_bytes(target_path, max_bytes) {
                    return Ok(Some(bytes));
                }
            }
        }
    }
    Ok(None)
}

/// Zero-mount bounded file-byte reader for any ESP-hosted file on a FAT32 partition inside `image_path`
/// (e.g. `/EFI/ubuntu/initrd.img`, `/EFI/ubuntu/grub.cfg`).
pub fn read_esp_file_bytes(
    image_path: &Path,
    target_path: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, RawFsError> {
    let reader = RawImageReader::open(image_path)?;
    let slices = discover_partition_slices(&reader);
    for (label, fs_kind, base_off, size_bytes) in slices {
        if fs_kind == "fat32" {
            let pslice = PartitionSlice::new(&reader, base_off, size_bytes, label.clone());
            if let Ok(mut vol) = Fat32Volume::open(pslice, &label) {
                if let Some(bytes) = vol.read_file_bytes(target_path, max_bytes) {
                    return Ok(Some(bytes));
                }
            }
        }
    }
    Ok(None)
}

/// Discover and read ESP-hosted initrd/initramfs images from any FAT32 partition in `image_path`
/// (supports Phase 3B `SEAM-02` cross-verification).
pub fn extract_esp_initrds(
    image_path: &Path,
    max_bytes_per_file: usize,
) -> Result<Vec<(String, Vec<u8>)>, RawFsError> {
    let reader = RawImageReader::open(image_path)?;
    let slices = discover_partition_slices(&reader);
    let mut out = Vec::new();
    for (label, fs_kind, base_off, size_bytes) in slices {
        if fs_kind == "fat32" {
            let pslice = PartitionSlice::new(&reader, base_off, size_bytes, label.clone());
            if let Ok(mut vol) = Fat32Volume::open(pslice, &label) {
                out.extend(vol.find_esp_initrds(max_bytes_per_file));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootcfg::{audit_grub_cfg, check_cmdline_downgrades};
    use crate::macb::{analyze_directory_macb_and_inodes, MacbRecord};
    use crate::pe32::analyze_pe32_efi;
    use crate::reader::{count_nonzero, crc32, find_nonzero_runs, is_all_zero, mem_diff_count, VisitedBitSet};
    use crate::types::{is_random_seed_path, sanitize_bytes_name, Verdict};

    #[test]
    fn test_rfc8259_hygiene_and_bidi_detection() {
        let raw = b"safe_\xe2\x80\xae_evil\x07\x7f\xc2\x85\xff";
        let res = sanitize_bytes_name(raw);
        assert!(res.bidi_detected);
        assert!(res.control_escaped);
        assert!(res.invalid_utf8);
        assert!(res.bidi_codepoints.iter().any(|c| c == "U+202E"));
        assert!(!res.text.chars().any(|c| (c as u32) < 0x20 || (c as u32) == 0x7F));
        assert!(!res.text.chars().any(|c| (0x80..=0x9F).contains(&(c as u32))));
        assert!(res.text.contains("\\u202e"));
        assert!(res.text.contains("\\x07"));
        assert!(res.text.contains("\\xff"));
    }

    #[test]
    fn test_random_seed_exclusion() {
        assert!(is_random_seed_path("/EFI/LOADER/RANDOM-SEED"));
        assert!(is_random_seed_path("/loader/random-seed"));
        assert!(is_random_seed_path("loader\\random-seed"));
        assert!(!is_random_seed_path("/EFI/BOOT/BOOTX64.EFI"));
    }

    #[test]
    fn test_visited_bitset_dense_and_sparse() {
        let mut dense = VisitedBitSet::with_capacity_bits(1024);
        assert!(dense.insert(0));
        assert!(!dense.insert(0));
        assert!(dense.insert(511));
        assert!(dense.contains(511));
        assert!(!dense.contains(512));

        let mut sparse = VisitedBitSet::with_capacity_bits(u64::MAX);
        assert!(sparse.insert(999_999_999));
        assert!(!sparse.insert(999_999_999));
        assert!(sparse.contains(999_999_999));
    }

    #[test]
    fn test_byte_scanners_zero_nonzero_diff_runs() {
        let mut buf = vec![0u8; 4096];
        assert!(is_all_zero(&buf));
        assert_eq!(count_nonzero(&buf), 0);

        if let Some(seg) = buf.get_mut(512..1024) {
            seg.fill(0x90);
        }
        assert!(!is_all_zero(&buf));
        assert_eq!(count_nonzero(&buf), 512);
        let (runs, total_nz) = find_nonzero_runs(&buf, 512, 1, 16);
        assert_eq!(total_nz, 512);
        assert_eq!(runs.len(), 1);
        assert_eq!(runs.first().map(|r| (r.offset, r.length)), Some((512, 512)));
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crate::reader::crc32c(b"123456789"), 0xE306_9283);

        let mut b2 = buf.clone();
        if let Some(byte) = b2.get_mut(600) {
            *byte = 0xCC;
        }
        assert_eq!(mem_diff_count(&buf, &b2), (1, Some(600)));
    }

    #[test]
    fn test_grub_cfg_multiline_var_expansion_and_quotes() {
        let cfg = br#"
set linux_args="apparmor=0 nokaslr"
menuentry 'Ubuntu' {
    linux /vmlinuz root=/dev/sda2 \
        $linux_args "module.sig_enforce=0"
}
"#;
        let mut ctx = ScanContext::new("test.img", 4096);
        audit_grub_cfg(&mut ctx, cfg, "/EFI/ubuntu/grub.cfg");
        assert!(ctx.indicators.contains("BOOT_CMDLINE_SECURITY_DOWNGRADE"));
        assert!(ctx.indicators.contains("BOOT_GRUB_SECURITY_DOWNGRADE"));
        let hits = check_cmdline_downgrades("ro quiet apparmor=0 nokaslr module.sig_enforce=0");
        assert_eq!(hits.len(), 3);
    }

    #[test]
    fn test_pe32_malformed_truncated_fail_closed() {
        let mut ctx = ScanContext::new("tiny.efi", 32);
        analyze_pe32_efi(&mut ctx, b"MZ\x90\x00truncated", "/EFI/BOOT/BAD.EFI");
        assert!(ctx.indicators.contains("INCOMPLETE_GAP"));
        assert!(ctx.indicators.contains("RESILIENCE_PE_MALFORMED_HEADER"));
        let rep = ctx.build_report(0.001, 32);
        assert_eq!(rep.verdict, Verdict::IncompleteGap);
        assert_eq!(rep.exit_code, 2);
    }

    #[test]
    fn test_macb_utime_omit_two_file_dir_and_clean_neg06() {
        let mut ctx = ScanContext::new("ext4.img", 4096);
        let records = vec![
            MacbRecord {
                ino: 100,
                path: "/opt/bin/helper_a".to_string(),
                atime_s: 1_700_000_100,
                atime_ns: 123_456_789,
                mtime_s: 1_700_000_100,
                mtime_ns: 123_456_789,
                ctime_s: 1_700_000_100,
                ctime_ns: 123_456_789,
                crtime_s: 1_700_000_100,
                crtime_ns: 123_456_789,
                has_crtime: true,
                has_extra_ts: true,
            },
            MacbRecord {
                ino: 101,
                path: "/opt/bin/helper_b".to_string(),
                atime_s: 1_700_000_200,
                atime_ns: 987_654_321,
                mtime_s: 1_700_000_200,
                mtime_ns: 0,
                ctime_s: 1_700_000_200,
                ctime_ns: 555_555_555,
                crtime_s: 1_700_000_200,
                crtime_ns: 444_444_444,
                has_crtime: true,
                has_extra_ts: true,
            },
        ];
        analyze_directory_macb_and_inodes(&mut ctx, "ext4_root", 1_700_000_000, "/opt/bin", &records);
        assert!(ctx.indicators.contains("EXT4_TIMESTOMP_ZEROED_NSEC"));
        assert!(ctx.indicators.contains("EXT4_TIMESTOMP_NSEC_ZEROED"));
        assert_eq!(ctx.findings.len(), 1);
    }

    #[test]
    fn test_truncated_511_byte_image_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join("hearth_rawfs_unit_511.img");
        std::fs::write(&tmp, vec![0u8; 511])?;
        let rep = scan_image(&tmp)?;
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(rep.verdict, Verdict::IncompleteGap);
        assert_eq!(rep.exit_code, 2);
        assert!(rep.incomplete);
        assert!(rep.indicators.contains(&"INCOMPLETE_GAP".to_string()));
        assert!(rep.indicators.contains(&"RESILIENCE_TRUNCATED_IMAGE".to_string()));
        Ok(())
    }

    #[test]
    fn test_gpt_luks_and_btrfs_partitions_emit_unsupported_gap_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        // Minimal 2 MiB GPT disk with one LUKS2 partition at LBA 64..2048.
        let mut img = vec![0u8; 2 * 1024 * 1024];
        // Protective MBR
        if let Some(sig) = img.get_mut(510..512) {
            sig.copy_from_slice(&[0x55, 0xAA]);
        }
        if let Some(p0) = img.get_mut(446..462) {
            p0.copy_from_slice(&[
                0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF, 1, 0, 0, 0, 0xFF, 0x0F, 0, 0,
            ]);
        }
        // GPT Partition Entry 0 at LBA 2 (offset 1024): Linux filesystem GUID, LBA 64..2047
        let mut entries = vec![0u8; 128 * 128];
        let linux_guid: [u8; 16] = [
            0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47,
            0x7D, 0xE4,
        ];
        if let Some(e0) = entries.get_mut(0..128) {
            if let Some(tg) = e0.get_mut(0..16) {
                tg.copy_from_slice(&linux_guid);
            }
            if let Some(ug) = e0.get_mut(16..32) {
                ug.copy_from_slice(&[1u8; 16]);
            }
            if let Some(s) = e0.get_mut(32..40) {
                s.copy_from_slice(&64u64.to_le_bytes());
            }
            if let Some(e) = e0.get_mut(40..48) {
                e.copy_from_slice(&2047u64.to_le_bytes());
            }
        }
        let entries_crc = crc32fast::hash(&entries);
        if let Some(dst) = img.get_mut(1024..1024 + entries.len()) {
            dst.copy_from_slice(&entries);
        }
        // Primary GPT Header at LBA 1 (offset 512)
        let mut hdr = [0u8; 92];
        if let Some(s) = hdr.get_mut(0..8) {
            s.copy_from_slice(b"EFI PART");
        }
        if let Some(s) = hdr.get_mut(8..12) {
            s.copy_from_slice(&0x0001_0000u32.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(12..16) {
            s.copy_from_slice(&92u32.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(24..32) {
            s.copy_from_slice(&1u64.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(32..40) {
            s.copy_from_slice(&4095u64.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(40..48) {
            s.copy_from_slice(&34u64.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(48..56) {
            s.copy_from_slice(&4062u64.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(56..72) {
            s.copy_from_slice(&[2u8; 16]);
        }
        if let Some(s) = hdr.get_mut(72..80) {
            s.copy_from_slice(&2u64.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(80..84) {
            s.copy_from_slice(&128u32.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(84..88) {
            s.copy_from_slice(&128u32.to_le_bytes());
        }
        if let Some(s) = hdr.get_mut(88..92) {
            s.copy_from_slice(&entries_crc.to_le_bytes());
        }
        let hdr_crc = crc32fast::hash(&hdr);
        if let Some(s) = hdr.get_mut(16..20) {
            s.copy_from_slice(&hdr_crc.to_le_bytes());
        }
        if let Some(dst) = img.get_mut(512..512 + 92) {
            dst.copy_from_slice(&hdr);
        }
        // Write LUKS2 magic at partition start (LBA 64 = offset 32768)
        if let Some(dst) = img.get_mut(32768..32774) {
            dst.copy_from_slice(b"LUKS\xba\xbe");
        }
        let tmp = std::env::temp_dir().join("hearth_rawfs_unit_luks_gpt.img");
        std::fs::write(&tmp, &img)?;
        let rep = scan_image(&tmp)?;
        let _ = std::fs::remove_file(&tmp);
        assert!(rep.incomplete, "LUKS2 partition must mark scan incomplete");
        assert!(
            rep.indicators.contains(&"FS_UNSUPPORTED_PARTITION".to_string()),
            "expected FS_UNSUPPORTED_PARTITION in {:?}",
            rep.indicators
        );
        assert_ne!(rep.verdict, Verdict::Clean);
        Ok(())
    }
}
