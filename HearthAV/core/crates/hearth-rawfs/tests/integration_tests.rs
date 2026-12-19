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
