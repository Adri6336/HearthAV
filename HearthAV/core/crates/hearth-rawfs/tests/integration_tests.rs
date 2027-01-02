//! Integration tests for `hearth-rawfs` covering synthetic GPT, FAT32, PE32+, GRUB2/systemd-boot,
//! Ext4 zero-mount snapshot extraction, and carved payload recovery.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use hearth_rawfs::bootcfg::{audit_grubenv, audit_sdboot_entry_conf, audit_sdboot_loader_conf};
use hearth_rawfs::pe32::analyze_pe32_efi;
use hearth_rawfs::reader::crc32;
use hearth_rawfs::types::{CarvedSource, ScanContext, Verdict};
use hearth_rawfs::{
    extract_esp_initrds, extract_ext4_snapshot, read_esp_file_bytes, read_ext4_file_bytes,
    scan_image,
};
use std::path::PathBuf;
use std::process::Command;

fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
    if let Some(dst) = buf.get_mut(off..off.saturating_add(2)) {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}

fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    if let Some(dst) = buf.get_mut(off..off.saturating_add(4)) {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}

fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
    if let Some(dst) = buf.get_mut(off..off.saturating_add(8)) {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("hearth_rawfs_it_{}_{name}", std::process::id()))
}

/// Build a minimal valid GPT disk image with optional post-GPT gap payload,
/// GPT header reserved bytes payload, and decoy BIOS Boot partition.
fn build_synthetic_gpt_with_byp01_payloads() -> Vec<u8> {
    let total_lbas: u64 = 4096;
    let mut img = vec![0u8; (total_lbas as usize).saturating_mul(512)];

    // Protective MBR at LBA 0 (zeroed bootcode, 0xEE partition, 0x55AA sig)
    if let Some(slot) = img.get_mut(446..462) {
        if let Some(pt) = slot.get_mut(4) {
            *pt = 0xEE;
        }
        write_u32_le(slot, 8, 1);
        write_u32_le(slot, 12, (total_lbas - 1) as u32);
    }
    if let Some(sig) = img.get_mut(510..512) {
        sig.copy_from_slice(&[0x55, 0xAA]);
    }

    // Partition entries at LBA 2..33 (128 entries x 128 bytes = 16384 bytes)
    let mut entries = vec![0u8; 128 * 128];
    // Entry 0: decoy BIOS Boot partition at LBA 2040..2047
    if let Some(e0) = entries.get_mut(0..128) {
        // BIOS Boot GUID mixed-endian: 21686148-6449-6e6f-744e-656564454649
        let bios_guid: [u8; 16] = [
            0x48, 0x61, 0x68, 0x21, 0x49, 0x64, 0x6f, 0x6e, 0x74, 0x4e, 0x65, 0x65, 0x64, 0x45,
            0x46, 0x49,
        ];
        if let Some(g) = e0.get_mut(0..16) {
            g.copy_from_slice(&bios_guid);
        }
        if let Some(u) = e0.get_mut(16..32) {
            u.fill(0x11);
        }
        write_u64_le(e0, 32, 2040);
        write_u64_le(e0, 40, 2047);
    }
    let entries_crc = crc32(&entries);

    // Copy primary entries to LBA 2 and backup entries to LBA total_lbas - 33
    if let Some(dst) = img.get_mut(2 * 512..34 * 512) {
        dst.copy_from_slice(&entries);
    }
    let bak_ent_lba = total_lbas - 33;
    let bak_ent_off = (bak_ent_lba as usize).saturating_mul(512);
    if let Some(dst) = img.get_mut(bak_ent_off..bak_ent_off.saturating_add(entries.len())) {
        dst.copy_from_slice(&entries);
    }

    // Primary GPT header at LBA 1
    let mut pri_hdr = vec![0u8; 512];
    if let Some(sig) = pri_hdr.get_mut(0..8) {
        sig.copy_from_slice(b"EFI PART");
    }
    write_u32_le(&mut pri_hdr, 8, 0x0001_0000);
    write_u32_le(&mut pri_hdr, 12, 92);
    write_u64_le(&mut pri_hdr, 24, 1);
    write_u64_le(&mut pri_hdr, 32, total_lbas - 1);
    write_u64_le(&mut pri_hdr, 40, 34);
    write_u64_le(&mut pri_hdr, 48, total_lbas - 34);
    if let Some(dg) = pri_hdr.get_mut(56..72) {
        dg.fill(0x22);
    }
    write_u64_le(&mut pri_hdr, 72, 2);
    write_u32_le(&mut pri_hdr, 80, 128);
    write_u32_le(&mut pri_hdr, 84, 128);
    write_u32_le(&mut pri_hdr, 88, entries_crc);
    let pri_crc = crc32(pri_hdr.get(..92).unwrap_or_default());
    write_u32_le(&mut pri_hdr, 16, pri_crc);

    // Inject hidden payload into LBA 1 reserved bytes [92..220) (CRC stays valid!)
    if let Some(res) = pri_hdr.get_mut(92..220) {
        res.fill(0xA5);
    }
    if let Some(dst) = img.get_mut(512..1024) {
        dst.copy_from_slice(&pri_hdr);
    }

    // Backup GPT header at last LBA
    let mut bak_hdr = vec![0u8; 512];
    if let Some(sig) = bak_hdr.get_mut(0..8) {
        sig.copy_from_slice(b"EFI PART");
    }
    write_u32_le(&mut bak_hdr, 8, 0x0001_0000);
    write_u32_le(&mut bak_hdr, 12, 92);
    write_u64_le(&mut bak_hdr, 24, total_lbas - 1);
    write_u64_le(&mut bak_hdr, 32, 1);
    write_u64_le(&mut bak_hdr, 40, 34);
    write_u64_le(&mut bak_hdr, 48, total_lbas - 34);
    if let Some(dg) = bak_hdr.get_mut(56..72) {
        dg.fill(0x22);
    }
    write_u64_le(&mut bak_hdr, 72, bak_ent_lba);
    write_u32_le(&mut bak_hdr, 80, 128);
    write_u32_le(&mut bak_hdr, 84, 128);
    write_u32_le(&mut bak_hdr, 88, entries_crc);
    let bak_crc = crc32(bak_hdr.get(..92).unwrap_or_default());
    write_u32_le(&mut bak_hdr, 16, bak_crc);
    let bak_off = ((total_lbas - 1) as usize).saturating_mul(512);
    if let Some(dst) = img.get_mut(bak_off..bak_off.saturating_add(512)) {
        dst.copy_from_slice(&bak_hdr);
    }

    // Inject hidden payload deep in post-GPT gap at LBA 1000..1003 (before decoy BIOS Boot!)
    let gap_off = 1000usize.saturating_mul(512);
    if let Some(dst) = img.get_mut(gap_off..gap_off.saturating_add(2048)) {
        if let Some(head) = dst.get_mut(0..4) {
            head.copy_from_slice(b"\x7fELF");
        }
        if let Some(tail) = dst.get_mut(4..) {
            tail.fill(0x90);
        }
    }

    img
}

#[test]
fn test_gpt_byp01_decoy_bios_boot_and_carved_payloads() -> Result<(), Box<dyn std::error::Error>> {
    let img_path = temp_path("byp01.img");
    let img = build_synthetic_gpt_with_byp01_payloads();
    std::fs::write(&img_path, &img)?;

    let rep = scan_image(&img_path)?;
    let _ = std::fs::remove_file(&img_path);

    assert_eq!(rep.verdict, Verdict::Findings);
    assert_eq!(rep.exit_code, 1);
    assert!(rep.indicators.contains(&"BOOT_POST_GPT_GAP_NONZERO".to_string()));
    assert!(rep.indicators.contains(&"BOOT_POST_GPT_GAP_PAYLOAD".to_string()));
    assert!(rep.indicators.contains(&"BOOT_GPT_HEADER_RESERVED_NONZERO".to_string()));
    assert!(rep
        .carved_payloads
        .iter()
        .any(|c| c.source == CarvedSource::PostGptGap && c.bytes.starts_with(b"\x7fELF")));
    assert!(rep
        .carved_payloads
        .iter()
        .any(|c| c.source == CarvedSource::GptHeaderReserved && c.bytes.len() == 420));
    Ok(())
}

#[test]
fn test_pe32_oob_section_continues_into_malformed_asn1() {
    // Construct minimal PE32+ with 1 OOB section AND a malformed SECURITY directory (D6-07)
    let mut pe = vec![0u8; 1024];
    if let Some(s) = pe.get_mut(0..2) {
        s.copy_from_slice(b"MZ");
    }
    write_u32_le(&mut pe, 60, 0x80);
    if let Some(s) = pe.get_mut(0x80..0x84) {
        s.copy_from_slice(b"PE\x00\x00");
    }
    write_u16_le(&mut pe, 0x84, 0x8664); // AMD64
    write_u16_le(&mut pe, 0x86, 1); // 1 section
    write_u16_le(&mut pe, 0x94, 240); // OptionalHeader64 size
    let opt = 0x98usize;
    write_u16_le(&mut pe, opt, 0x020B); // PE32+
    write_u32_le(&mut pe, opt + 16, 0x1000); // EntryPoint
    write_u32_le(&mut pe, opt + 60, 0x200); // SizeOfHeaders
    write_u16_le(&mut pe, opt + 68, 10); // EFI_APPLICATION
    write_u32_le(&mut pe, opt + 108, 16); // NumberOfRvaAndSizes
    // DataDirectory[4] (SECURITY): offset=0x300, size=0x7FFF_FFF0 (OOB cert bomb)
    write_u32_le(&mut pe, opt + 112 + 32, 0x300);
    write_u32_le(&mut pe, opt + 112 + 36, 0x7FFF_FFF0);

    // Section 0 at opt + 240 = 0x188: raw_ptr=0x400, raw_size=0x10000 (OOB!)
    let sec = opt + 240;
    if let Some(name) = pe.get_mut(sec..sec + 4) {
        name.copy_from_slice(b".oob");
    }
    write_u32_le(&mut pe, sec + 8, 0x1000);
    write_u32_le(&mut pe, sec + 12, 0x1000);
    write_u32_le(&mut pe, sec + 16, 0x10000);
    write_u32_le(&mut pe, sec + 20, 0x400);
    write_u32_le(&mut pe, sec + 36, 0x6000_0020);

    let mut ctx = ScanContext::new("oob_cert.efi", pe.len() as u64);
    analyze_pe32_efi(&mut ctx, &pe, "/EFI/BOOT/OOB_CERT.EFI");
    assert!(ctx.indicators.contains("RESILIENCE_PE_MALFORMED_HEADER"));
    assert!(ctx.indicators.contains("RESILIENCE_ASN1_MALFORMED_CERT"));
    assert!(ctx.indicators.contains("INCOMPLETE_GAP"));
}

#[test]
fn test_bootcfg_grubenv_and_sdboot_auditors() {
    let mut ctx = ScanContext::new("boot.img", 4096);
    audit_grubenv(
        &mut ctx,
        b"# GRUB Environment Block\nsaved_entry=rogue_debug_boot\nkernelopts=ro selinux=0\n",
        "/boot/grub/grubenv",
    );
    audit_sdboot_loader_conf(
        &mut ctx,
        b"default rogue-shell.conf\neditor yes\n",
        "/loader/loader.conf",
    );
    audit_sdboot_entry_conf(
        &mut ctx,
        b"title Bad\nlinux /vmlinuz\ninitrd /initrd1.img\ninitrd /initrd2.img\noptions root=/dev/sda2 nokaslr\n",
        "/loader/entries/bad.conf",
    );

    assert!(ctx.indicators.contains("BOOT_GRUBENV_REDIRECT"));
    assert!(ctx.indicators.contains("BOOT_CMDLINE_SECURITY_DOWNGRADE"));
    assert!(ctx.indicators.contains("BOOT_SDBOOT_CONFIG_TAMPERED"));
    assert!(ctx.indicators.contains("BOOT_SDBOOT_ROGUE_ENTRY"));
    assert!(ctx.indicators.contains("BOOT_SYSTEMD_BOOT_ROGUE_ENTRY"));
}

#[test]
fn test_zero_mount_ext4_snapshot_and_esp_initrd_extraction() -> Result<(), Box<dyn std::error::Error>> {
    // Only run external mkfs check if mkfs.ext4 & mkfs.fat/mtools are installed (they are on this host)
    let has_mkfs_ext4 = Command::new("which")
        .arg("mkfs.ext4")
        .output()
        .is_ok_and(|o| o.status.success());
    let has_mkfs_fat = Command::new("which")
        .arg("mkfs.fat")
        .output()
        .is_ok_and(|o| o.status.success());
    let has_mcopy = Command::new("which")
        .arg("mcopy")
        .output()
        .is_ok_and(|o| o.status.success());

    if has_mkfs_ext4 {
        let stage = temp_path("ext4_stage");
        let ext4_img = temp_path("zero_mount.ext4");
        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_file(&ext4_img);

        std::fs::create_dir_all(stage.join("etc"))?;
        std::fs::create_dir_all(stage.join("var/lib/dpkg"))?;
        std::fs::write(stage.join("etc/hostname"), b"hearth-node-01\n")?;
        std::fs::write(stage.join("var/lib/dpkg/status"), b"Package: base-files\nStatus: install ok installed\n")?;

        let f = std::fs::File::create(&ext4_img)?;
        f.set_len(8 * 1024 * 1024)?;
        drop(f);

        let st = Command::new("mkfs.ext4")
            .args(["-q", "-F", "-d"])
            .arg(&stage)
            .arg(&ext4_img)
            .status()?;
        assert!(st.success());

        let snap = extract_ext4_snapshot(&ext4_img)?;
        assert!(snap.files.iter().any(|e| e.path == "/etc/hostname" && e.sha256.is_some()));
        assert!(snap.files.iter().any(|e| e.path == "/var/lib/dpkg/status"));

        let hn = read_ext4_file_bytes(&ext4_img, "/etc/hostname", 4096)?;
        assert_eq!(hn.as_deref(), Some(b"hearth-node-01\n".as_slice()));

        let rep = scan_image(&ext4_img)?;
        assert_eq!(rep.verdict, Verdict::Clean);
        assert_eq!(rep.exit_code, 0);

        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_file(&ext4_img);
    }

    if has_mkfs_fat && has_mcopy {
        let fat_img = temp_path("esp_seam02.fat32");
        let initrd_tmp = temp_path("initrd_payload.img");
        let grub_tmp = temp_path("grub_seam02.cfg");
        let _ = std::fs::remove_file(&fat_img);

        let f = std::fs::File::create(&fat_img)?;
        f.set_len(34 * 1024 * 1024)?;
        drop(f);

        let initrd_bytes = vec![0x1Fu8, 0x8B, 0x08, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
        let mut padded_initrd = initrd_bytes.clone();
        padded_initrd.resize(128, 0x41);
        std::fs::write(&initrd_tmp, &padded_initrd)?;
        std::fs::write(
            &grub_tmp,
            b"menuentry 'Ubuntu' {\n  linux /vmlinuz root=/dev/sda2 ro quiet\n  initrd /EFI/ubuntu/initrd.img\n}\n",
        )?;

        assert!(Command::new("mkfs.fat")
            .args(["-F", "32"])
            .arg(&fat_img)
            .status()?
            .success());
        assert!(Command::new("mmd")
            .args(["-i"])
            .arg(&fat_img)
            .args(["::/EFI", "::/EFI/ubuntu"])
            .status()?
            .success());
        assert!(Command::new("mcopy")
            .args(["-i"])
            .arg(&fat_img)
            .arg(&initrd_tmp)
            .arg("::/EFI/ubuntu/initrd.img")
            .status()?
            .success());
        assert!(Command::new("mcopy")
            .args(["-i"])
            .arg(&fat_img)
            .arg(&grub_tmp)
            .arg("::/EFI/ubuntu/grub.cfg")
            .status()?
            .success());

        let direct = read_esp_file_bytes(&fat_img, "/EFI/ubuntu/initrd.img", 1024 * 1024)?;
        assert_eq!(direct.as_deref(), Some(padded_initrd.as_slice()));

        let discovered = extract_esp_initrds(&fat_img, 1024 * 1024)?;
        assert_eq!(discovered.len(), 1);
        assert_eq!(
            discovered.first().map(|(_, b)| b.as_slice()),
            Some(padded_initrd.as_slice())
        );

        let _ = std::fs::remove_file(&fat_img);
        let _ = std::fs::remove_file(&initrd_tmp);
        let _ = std::fs::remove_file(&grub_tmp);
    }

    Ok(())
}

/// Build a customizable valid GPT disk image supporting 512B or 4Kn (4096B) sectors,
/// custom `header_size`, custom `entry_size`, and arbitrary partition entries.
#[allow(clippy::too_many_arguments)]
fn build_custom_gpt_disk(
    sector_size: usize,
    total_lbas: u64,
    header_size: u32,
    num_entries: u32,
    entry_size: u32,
    entries_bytes: &[u8],
    pri_reserved_fill: Option<(usize, &[u8])>,
) -> Vec<u8> {
    let mut img = vec![0u8; (total_lbas as usize).saturating_mul(sector_size)];

    // Protective MBR at LBA 0
    if let Some(slot) = img.get_mut(446..462) {
        if let Some(pt) = slot.get_mut(4) {
            *pt = 0xEE;
        }
        write_u32_le(slot, 8, 1);
        write_u32_le(slot, 12, (total_lbas.saturating_sub(1)).min(u64::from(u32::MAX)) as u32);
    }
    if let Some(sig) = img.get_mut(510..512) {
        sig.copy_from_slice(&[0x55, 0xAA]);
    }

    let entries_sectors = (entries_bytes.len() as u64).div_ceil(sector_size as u64);
    let pri_ent_lba = 2u64;
    let bak_ent_lba = total_lbas.saturating_sub(1).saturating_sub(entries_sectors);
    let first_usable = pri_ent_lba.saturating_add(entries_sectors);
    let last_usable = bak_ent_lba.saturating_sub(1);
    let entries_crc = crc32(entries_bytes);

    let pri_ent_off = (pri_ent_lba as usize).saturating_mul(sector_size);
    if let Some(dst) = img.get_mut(pri_ent_off..pri_ent_off.saturating_add(entries_bytes.len())) {
        dst.copy_from_slice(entries_bytes);
    }
    let bak_ent_off = (bak_ent_lba as usize).saturating_mul(sector_size);
    if let Some(dst) = img.get_mut(bak_ent_off..bak_ent_off.saturating_add(entries_bytes.len())) {
        dst.copy_from_slice(entries_bytes);
    }

    let make_hdr = |my_lba: u64, alt_lba: u64, ent_lba: u64, res_opt: Option<(usize, &[u8])>| {
        let mut hdr = vec![0u8; sector_size];
        if let Some(sig) = hdr.get_mut(0..8) {
            sig.copy_from_slice(b"EFI PART");
        }
        write_u32_le(&mut hdr, 8, 0x0001_0000);
        write_u32_le(&mut hdr, 12, header_size);
        write_u64_le(&mut hdr, 24, my_lba);
        write_u64_le(&mut hdr, 32, alt_lba);
        write_u64_le(&mut hdr, 40, first_usable);
        write_u64_le(&mut hdr, 48, last_usable);
        if let Some(dg) = hdr.get_mut(56..72) {
            dg.fill(0x33);
        }
        write_u64_le(&mut hdr, 72, ent_lba);
        write_u32_le(&mut hdr, 80, num_entries);
        write_u32_le(&mut hdr, 84, entry_size);
        write_u32_le(&mut hdr, 88, entries_crc);
        if let Some((off, payload)) = res_opt {
            if let Some(dst) = hdr.get_mut(off..off.saturating_add(payload.len())) {
                dst.copy_from_slice(payload);
            }
        }
        let hsz = (header_size as usize).min(sector_size);
        let crc = crc32(hdr.get(..hsz).unwrap_or_default());
        write_u32_le(&mut hdr, 16, crc);
        hdr
    };

    let pri_hdr = make_hdr(1, total_lbas - 1, pri_ent_lba, pri_reserved_fill);
    if let Some(dst) = img.get_mut(sector_size..sector_size.saturating_mul(2)) {
        dst.copy_from_slice(&pri_hdr);
    }
    let bak_hdr = make_hdr(total_lbas - 1, 1, bak_ent_lba, None);
    let bak_off = ((total_lbas - 1) as usize).saturating_mul(sector_size);
    if let Some(dst) = img.get_mut(bak_off..bak_off.saturating_add(sector_size)) {
        dst.copy_from_slice(&bak_hdr);
    }
    img
}

#[test]
fn test_v2_051_four_gpt_bypasses_and_4kn_support() -> Result<(), Box<dyn std::error::Error>> {
    let linux_guid: [u8; 16] = [
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D,
        0xE4,
    ];
    let bios_guid: [u8; 16] = [
        0x48, 0x61, 0x68, 0x21, 0x49, 0x64, 0x6f, 0x6e, 0x74, 0x4e, 0x65, 0x65, 0x64, 0x45, 0x46,
        0x49,
    ];
    let swap_guid: [u8; 16] = [
        0x6D, 0xFD, 0x57, 0x06, 0xAB, 0xA4, 0xC4, 0x43, 0x84, 0xE5, 0x09, 0x33, 0xC8, 0x4B, 0x4F,
        0x4F,
    ];

    // Bypass 1: header_size = 512 with hidden bootkit inside [92..512) and valid CRC32
    {
        let entries = vec![0u8; 128 * 128];
        let payload = b"\x7fELF_HIDDEN_IN_EXTENDED_GPT_HEADER_512";
        let img = build_custom_gpt_disk(512, 2048, 512, 128, 128, &entries, Some((92, payload)));
        let p = temp_path("v2_051_hdr512.img");
        std::fs::write(&p, &img)?;
        let rep = scan_image(&p)?;
        let _ = std::fs::remove_file(&p);
        assert_eq!(rep.verdict, Verdict::Findings);
        assert!(
            rep.indicators
                .contains(&"BOOT_GPT_HEADER_RESERVED_NONZERO".to_string()),
            "header_size=512 payload must fire BOOT_GPT_HEADER_RESERVED_NONZERO: {:?}",
            rep.indicators
        );
        assert!(rep
            .carved_payloads
            .iter()
            .any(|c| c.source == CarvedSource::GptHeaderReserved && c.bytes.starts_with(payload)));
    }

    // Bypass 2: entry_size = 4096 with active GPT entry hiding payload in [128..4096)
    {
        let mut entries = vec![0u8; 4 * 4096];
        if let Some(e0) = entries.get_mut(0..4096) {
            if let Some(g) = e0.get_mut(0..16) {
                g.copy_from_slice(&linux_guid);
            }
            if let Some(u) = e0.get_mut(16..32) {
                u.fill(0x44);
            }
            write_u64_le(e0, 32, 100);
            write_u64_le(e0, 40, 200);
            if let Some(ext) = e0.get_mut(128..160) {
                ext.copy_from_slice(b"\x7fELF_ACTIVE_ENTRY_4096_PAYLOAD!!");
            }
        }
        let img = build_custom_gpt_disk(512, 2048, 92, 4, 4096, &entries, None);
        let p = temp_path("v2_051_ent4096.img");
        std::fs::write(&p, &img)?;
        let rep = scan_image(&p)?;
        let _ = std::fs::remove_file(&p);
        assert_eq!(rep.verdict, Verdict::Findings);
        assert!(
            rep.indicators
                .contains(&"BOOT_GPT_ACTIVE_ENTRY_EXTENDED_NONZERO".to_string()),
            "entry_size=4096 active entry payload must fire: {:?}",
            rep.indicators
        );
        assert!(rep.carved_payloads.iter().any(|c| {
            c.label == "gpt_active_entry_extended_slots"
                && c.bytes.starts_with(b"\x7fELF_ACTIVE_ENTRY_4096_PAYLOAD!!")
        }));
    }

    // Bypass 3a: Non-zero BIOS Boot partition must be inspected & carved (not silently ignored)
    {
        let mut entries = vec![0u8; 128 * 128];
        if let Some(e0) = entries.get_mut(0..128) {
            if let Some(g) = e0.get_mut(0..16) {
                g.copy_from_slice(&bios_guid);
            }
            if let Some(u) = e0.get_mut(16..32) {
                u.fill(0x55);
            }
            write_u64_le(e0, 32, 34);
            write_u64_le(e0, 40, 200);
        }
        let mut img = build_custom_gpt_disk(512, 2048, 92, 128, 128, &entries, None);
        let p_off = 34usize * 512 + 512;
        if let Some(dst) = img.get_mut(p_off..p_off + 32) {
            dst.copy_from_slice(b"\x7fELF_BIOS_BOOT_HIDDEN_BOOTKIT!!!");
        }
        let p = temp_path("v2_051_bios_boot.img");
        std::fs::write(&p, &img)?;
        let rep = scan_image(&p)?;
        let _ = std::fs::remove_file(&p);
        assert_eq!(rep.verdict, Verdict::Findings);
        assert!(
            rep.indicators
                .contains(&"BOOT_BIOS_BOOT_PARTITION_NONZERO".to_string()),
            "non-zero BIOS Boot partition must emit finding: {:?}",
            rep.indicators
        );
        assert!(rep
            .carved_payloads
            .iter()
            .any(|c| c.bytes.starts_with(b"\x7fELF_BIOS_BOOT_HIDDEN_BOOTKIT!!!")));
    }

    // Bypass 3b: Non-zero Swap partition must emit explicit coverage gap (never Verdict::Clean)
    {
        let mut entries = vec![0u8; 128 * 128];
        if let Some(e0) = entries.get_mut(0..128) {
            if let Some(g) = e0.get_mut(0..16) {
                g.copy_from_slice(&swap_guid);
            }
            if let Some(u) = e0.get_mut(16..32) {
                u.fill(0x66);
            }
            write_u64_le(e0, 32, 34);
            write_u64_le(e0, 40, 200);
        }
        let mut img = build_custom_gpt_disk(512, 2048, 92, 128, 128, &entries, None);
        let sw_off = 34usize * 512 + 4086;
        if let Some(dst) = img.get_mut(sw_off..sw_off + 10) {
            dst.copy_from_slice(b"SWAPSPACE2");
        }
        let p = temp_path("v2_051_swap.img");
        std::fs::write(&p, &img)?;
        let rep = scan_image(&p)?;
        let _ = std::fs::remove_file(&p);
        assert_ne!(rep.verdict, Verdict::Clean);
        assert!(rep.incomplete);
        assert!(rep
            .indicators
            .contains(&"FS_UNSUPPORTED_PARTITION".to_string()));
    }

    // Bypass 4: Unknown partition with zeros at offset 0..4096 and 65536..69632, payload at offset 4096
    {
        let mut entries = vec![0u8; 128 * 128];
        if let Some(e0) = entries.get_mut(0..128) {
            if let Some(g) = e0.get_mut(0..16) {
                g.copy_from_slice(&linux_guid);
            }
            if let Some(u) = e0.get_mut(16..32) {
                u.fill(0x77);
            }
            write_u64_le(e0, 32, 34);
            write_u64_le(e0, 40, 300);
        }
        let mut img = build_custom_gpt_disk(512, 2048, 92, 128, 128, &entries, None);
        // Offset 4096 inside partition (between the old 0..4096 and 65536..69632 probes!)
        let hide_off = 34usize * 512 + 4096;
        if let Some(dst) = img.get_mut(hide_off..hide_off + 16) {
            dst.copy_from_slice(b"\x7fELF_OFFSET_4096");
        }
        let p = temp_path("v2_051_off4096.img");
        std::fs::write(&p, &img)?;
        let rep = scan_image(&p)?;
        let _ = std::fs::remove_file(&p);
        assert_ne!(rep.verdict, Verdict::Clean);
        assert!(rep.incomplete);
        assert!(rep
            .indicators
            .contains(&"FS_UNSUPPORTED_PARTITION".to_string()));
    }

    // Bypass 5a: Empty active_parts GPT disk hiding payload in post-GPT gap (LBA 34+)
    {
        let entries = vec![0u8; 128 * 128];
        let mut img = build_custom_gpt_disk(512, 2048, 92, 128, 128, &entries, None);
        let gap_off = 40usize * 512;
        if let Some(dst) = img.get_mut(gap_off..gap_off + 24) {
            dst.copy_from_slice(b"\x7fELF_EMPTY_GPT_GAP_STAGE");
        }
        let p = temp_path("v2_051_empty_gpt_gap.img");
        std::fs::write(&p, &img)?;
        let rep = scan_image(&p)?;
        let _ = std::fs::remove_file(&p);
        assert_eq!(rep.verdict, Verdict::Findings);
        assert!(rep
            .indicators
            .contains(&"BOOT_POST_GPT_GAP_NONZERO".to_string()));
    }

    // Bypass 5b: 4Kn (4096-byte logical sector) GPT disk (LBA 1 at offset 4096)
    {
        let mut entries = vec![0u8; 128 * 128]; // 4 sectors at 4096B/sector (LBA 2..5)
        if let Some(e0) = entries.get_mut(0..128) {
            if let Some(g) = e0.get_mut(0..16) {
                g.copy_from_slice(&linux_guid);
            }
            if let Some(u) = e0.get_mut(16..32) {
                u.fill(0x88);
            }
            write_u64_le(e0, 32, 32);
            write_u64_le(e0, 40, 100);
        }
        let mut img = build_custom_gpt_disk(4096, 256, 92, 128, 128, &entries, None);
        // Write LUKS magic at LBA 32 * 4096 and hidden payload in 4Kn post-GPT gap at LBA 10 * 4096
        let luks_off = 32usize * 4096;
        if let Some(dst) = img.get_mut(luks_off..luks_off + 6) {
            dst.copy_from_slice(b"LUKS\xba\xbe");
        }
        let gap_off = 10usize * 4096;
        if let Some(dst) = img.get_mut(gap_off..gap_off + 20) {
            dst.copy_from_slice(b"\x7fELF_4KN_POSTGPT_GAP");
        }
        let p = temp_path("v2_051_4kn.img");
        std::fs::write(&p, &img)?;
        let rep = scan_image(&p)?;
        let _ = std::fs::remove_file(&p);
        assert_eq!(rep.image_type, "gpt_disk");
        assert_eq!(rep.partitions.len(), 1);
        assert_eq!(rep.partitions.first().map(|pi| pi.detected_fs.as_str()), Some("luks"));
        assert!(rep
            .indicators
            .contains(&"BOOT_POST_GPT_GAP_NONZERO".to_string()));
        assert!(rep
            .indicators
            .contains(&"FS_UNSUPPORTED_PARTITION".to_string()));
    }

    Ok(())
}

#[test]
fn test_rv_b_13_three_gpt_hidden_regions_detected_and_carved()
-> Result<(), Box<dyn std::error::Error>> {
    // Region 1: 4Kn (4096B sector) LBA 0 MBR trailing bytes [512..4096)
    {
        let entries = vec![0u8; 128 * 128];
        let mut img = build_custom_gpt_disk(4096, 256, 92, 128, 128, &entries, None);
        let payload = b"\x7fELF_4KN_LBA0_TRAILING_STAGE1!!";
        if let Some(dst) = img.get_mut(512..512 + payload.len()) {
            dst.copy_from_slice(payload);
        }
        let p = temp_path("rv_b_13_lba0_trail.img");
        std::fs::write(&p, &img)?;
        let rep = scan_image(&p)?;
        let _ = std::fs::remove_file(&p);
        assert_eq!(rep.verdict, Verdict::Findings);
        assert!(
            rep.indicators
                .contains(&"BOOT_MBR_LBA0_TRAILING_NONZERO".to_string()),
            "4Kn LBA 0 trailing [512..4096) must fire BOOT_MBR_LBA0_TRAILING_NONZERO: {:?}",
            rep.indicators
        );
        assert!(
            rep.carved_payloads
                .iter()
                .any(|c| c.label == "mbr_lba0_trailing_bytes" && c.bytes.starts_with(payload)),
            "4Kn LBA 0 trailing payload must be carved"
        );
    }

    // Region 2 & Region 3: Shifted pri.partition_entry_lba (> 2), shifted backup GPT header
    // (alternate_lba < total_lbas - 1), AND gap between backup entries and backup header!
    {
        let sector_size = 512usize;
        let total_lbas = 2048u64;
        let num_entries = 128u32;
        let entry_size = 128u32;
        let entries = vec![0u8; (num_entries * entry_size) as usize];
        let entries_crc = crc32(&entries);
        let ent_secs = (entries.len() as u64).div_ceil(sector_size as u64); // 32

        let pri_ent_lba = 20u64; // Leaves LBA 2..19 as pre-GPT-entries gap!
        let bak_lba = total_lbas - 32; // Leaves LBA (total_lbas-31)..(total_lbas-1) post-backup gap!
        let bak_ent_lba = bak_lba - ent_secs - 16; // Leaves 16 LBAs between backup entries and backup header!

        let mut img = vec![0u8; (total_lbas as usize) * sector_size];
        if let Some(p0) = img.get_mut(446..462) {
            if let Some(slot) = p0.get_mut(4) {
                *slot = 0xEE;
            }
            write_u32_le(p0, 8, 1);
            write_u32_le(p0, 12, (total_lbas - 1) as u32);
        }
        if let Some(sig) = img.get_mut(510..512) {
            sig.copy_from_slice(&[0x55, 0xAA]);
        }

        let write_slice = |buf: &mut [u8], lba: u64, data: &[u8]| {
            let off = (lba as usize) * sector_size;
            if let Some(dst) = buf.get_mut(off..off + data.len()) {
                dst.copy_from_slice(data);
            }
        };
        write_slice(&mut img, pri_ent_lba, &entries);
        write_slice(&mut img, bak_ent_lba, &entries);

        let make_hdr = |my_lba: u64, alt_lba: u64, ent_lba: u64| {
            let mut hdr = vec![0u8; sector_size];
            if let Some(sig) = hdr.get_mut(0..8) {
                sig.copy_from_slice(b"EFI PART");
            }
            write_u32_le(&mut hdr, 8, 0x0001_0000);
            write_u32_le(&mut hdr, 12, 92);
            write_u64_le(&mut hdr, 24, my_lba);
            write_u64_le(&mut hdr, 32, alt_lba);
            write_u64_le(&mut hdr, 40, pri_ent_lba + ent_secs);
            write_u64_le(&mut hdr, 48, bak_ent_lba - 1);
            if let Some(dg) = hdr.get_mut(56..72) {
                dg.fill(0x42);
            }
            write_u64_le(&mut hdr, 72, ent_lba);
            write_u32_le(&mut hdr, 80, num_entries);
            write_u32_le(&mut hdr, 84, entry_size);
            write_u32_le(&mut hdr, 88, entries_crc);
            let crc = crc32(hdr.get(..92).unwrap_or_default());
            write_u32_le(&mut hdr, 16, crc);
            hdr
        };
        write_slice(&mut img, 1, &make_hdr(1, bak_lba, pri_ent_lba));
        write_slice(&mut img, bak_lba, &make_hdr(bak_lba, 1, bak_ent_lba));

        // Inject hidden payloads in all 3 newly covered gaps:
        let pre_payload = b"\x7fELF_PRE_GPT_ENTRIES_LBA5_STAGE!";
        let mid_bak_payload = b"\x7fELF_BAK_ENTRIES_TO_HDR_GAP_STG!";
        let post_bak_payload = b"\x7fELF_POST_BACKUP_GPT_TAIL_STAGE!";
        write_slice(&mut img, 5, pre_payload);
        write_slice(&mut img, bak_ent_lba + ent_secs + 4, mid_bak_payload);
        write_slice(&mut img, bak_lba + 8, post_bak_payload);

        let p = temp_path("rv_b_13_shifted_gpt.img");
        std::fs::write(&p, &img)?;
        let rep = scan_image(&p)?;
        let _ = std::fs::remove_file(&p);
        assert_eq!(rep.verdict, Verdict::Findings);
        assert!(
            rep.indicators
                .contains(&"BOOT_PRE_GPT_ENTRIES_GAP_NONZERO".to_string()),
            "pre-GPT-entries gap [2..19] must fire BOOT_PRE_GPT_ENTRIES_GAP_NONZERO: {:?}",
            rep.indicators
        );
        assert!(
            rep.indicators
                .contains(&"BOOT_POST_BACKUP_GPT_GAP_NONZERO".to_string()),
            "post-backup GPT gap must fire BOOT_POST_BACKUP_GPT_GAP_NONZERO: {:?}",
            rep.indicators
        );
        for expected in [pre_payload.as_slice(), mid_bak_payload.as_slice(), post_bak_payload.as_slice()] {
            assert!(
                rep.carved_payloads
                    .iter()
                    .any(|c| c.bytes.starts_with(expected)),
                "expected carved payload starting with {:?}, carved labels: {:?}",
                std::str::from_utf8(expected),
                rep.carved_payloads
                    .iter()
                    .map(|c| c.label.as_str())
                    .collect::<Vec<_>>()
            );
        }
    }

    Ok(())
}

#[test]
fn luks2_area_overflow_and_secondary_hdr_size_mismatch_are_flagged() -> Result<(), Box<dyn std::error::Error>> {
    use sha2::{Digest, Sha256};

    let hdr_size = 16_384usize;
    let mut img = vec![0u8; hdr_size * 2];
    let json = format!(
        r#"{{"keyslots":{{"0":{{"type":"luks2","area":{{"type":"raw","offset":"{}","size":"64"}}}},"1":{{"type":"luks2","area":{{"type":"raw","offset":"65536","size":"0"}}}}}},"tokens":{{}},"segments":{{"0":{{"type":"crypt","encryption":"aes-xts-plain64"}}}},"digests":{{}}}}"#,
        u64::MAX - 8
    );

    let seal = |dst: &mut [u8], magic: &[u8; 6], hdr_sz: u64, off: u64| {
        dst[..6].copy_from_slice(magic);
        dst[6..8].copy_from_slice(&2u16.to_be_bytes());
        dst[0x08..0x10].copy_from_slice(&hdr_sz.to_be_bytes());
        dst[0x10..0x18].copy_from_slice(&1u64.to_be_bytes());
        dst[0x48..0x4E].copy_from_slice(b"sha256");
        dst[0xA8..0xAF].copy_from_slice(b"test-id");
        dst[0x100..0x108].copy_from_slice(&off.to_be_bytes());
        dst[0x1000..0x1000 + json.len()].copy_from_slice(json.as_bytes());
        dst[0x1C0..0x200].fill(0);
        let digest = Sha256::digest(&*dst);
        dst[0x1C0..0x1E0].copy_from_slice(&digest);
    };

    seal(&mut img[..hdr_size], b"LUKS\xba\xbe", hdr_size as u64, 0);
    seal(&mut img[hdr_size..], b"SKUL\xba\xbe", (hdr_size * 2) as u64, hdr_size as u64);

    let path = temp_path("s3_luks2_overflow.img");
    std::fs::write(&path, &img)?;
    let reader = hearth_rawfs::reader::RawImageReader::open(&path)?;
    let pslice = hearth_rawfs::reader::PartitionSlice::new(&reader, 0, img.len() as u64, "p1");
    let mut ctx = hearth_rawfs::types::ScanContext::new(&path.to_string_lossy(), img.len() as u64);
    let meta = hearth_rawfs::luks::scan_luks_partition(&mut ctx, &pslice, "p1", "0fc63daf-8483-4772-8e79-3d69d8477de4");
    let _ = std::fs::remove_file(&path);

    assert!(!meta.header_valid);
    assert!(ctx.findings.iter().any(|f| f.code == "LUKS_KEYSLOT_OVERLAP"));
    assert!(ctx.findings.iter().any(|f| f.code == "LUKS2_SECONDARY_HEADER_MISMATCH"));
    Ok(())
}
