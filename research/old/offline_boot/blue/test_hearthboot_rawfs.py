#!/usr/bin/env python3
"""
test_hearthboot_rawfs.py — Comprehensive unit & forensic sanity test suite
for librawscan.so (rawscan_fast.c) and hearthboot_rawfs.py.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

BLUE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BLUE_DIR)

import hearthboot_rawfs as rawfs  # noqa: E402


# =============================================================================
# Synthetic Artifact Builders (Self-Contained for Unit Tests)
# =============================================================================

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def build_synthetic_pe32_efi(
    *,
    signed: bool = True,
    corrupt_sig_digest: bool = False,
    wx_section: bool = False,
    ep_in_data: bool = False,
    overlay: bytes = b"",
    malformed_asn1_depth: int = 0,
) -> bytes:
    """Build a minimal valid (or deliberately flawed) PE32+ UEFI EFI binary."""
    dos_hdr = bytearray(0x80)
    dos_hdr[0:2] = b"MZ"
    struct.pack_into("<I", dos_hdr, 60, 0x80)

    pe_sig = b"PE\x00\x00"
    num_sections = 2
    opt_size = 240  # PE32+ with 16 data directories
    coff_hdr = struct.pack("<HHIIIHH", 0x8664, num_sections, 0x65000000, 0, 0, opt_size, 0x0202)

    opt_hdr = bytearray(opt_size)
    struct.pack_into("<H", opt_hdr, 0, 0x020B)       # PE32+
    ep_rva = 0x2000 if ep_in_data else 0x1000
    struct.pack_into("<I", opt_hdr, 16, ep_rva)      # AddressOfEntryPoint
    struct.pack_into("<Q", opt_hdr, 24, 0x140000000) # ImageBase
    struct.pack_into("<I", opt_hdr, 32, 0x1000)      # SectionAlignment
    struct.pack_into("<I", opt_hdr, 36, 0x200)       # FileAlignment
    struct.pack_into("<I", opt_hdr, 56, 0x3000)      # SizeOfImage
    size_of_headers = 0x400
    struct.pack_into("<I", opt_hdr, 60, size_of_headers)
    struct.pack_into("<H", opt_hdr, 68, 10)          # IMAGE_SUBSYSTEM_EFI_APPLICATION
    struct.pack_into("<I", opt_hdr, 108, 16)         # NumberOfRvaAndSizes

    text_chars = 0xE0000020 if wx_section else 0x60000020
    data_chars = 0xC0000040
    sec_text = struct.pack("<8sIIIIIIHHI", b".text", 0x200, 0x1000, 0x200, 0x400, 0, 0, 0, 0, text_chars)
    sec_data = struct.pack("<8sIIIIIIHHI", b".data", 0x200, 0x2000, 0x200, 0x600, 0, 0, 0, 0, data_chars)

    headers = bytearray(dos_hdr + pe_sig + coff_hdr + opt_hdr + sec_text + sec_data)
    headers.extend(b"\x00" * (size_of_headers - len(headers)))

    text_body = bytearray(0x200)
    text_body[0:4] = b"\x48\x31\xc0\xc3"  # xor rax, rax; ret
    data_body = bytearray(0x200)
    data_body[0:16] = b"HearthBootEFI\x00\x00\x00"

    base_pe = bytearray(headers + text_body + data_body)
    if not signed:
        return bytes(base_pe) + overlay

    # Compute exact Authenticode SHA-256 hash over base_pe (+ overlay excluded if after cert)
    opt_off = 0x80 + 24
    checksum_off = opt_off + 64
    cert_dd_off = opt_off + 112 + 4 * 8

    h = hashlib.sha256()
    h.update(base_pe[0:checksum_off])
    h.update(base_pe[checksum_off + 4 : cert_dd_off])
    h.update(base_pe[cert_dd_off + 8 : size_of_headers])
    h.update(base_pe[0x400:0x600])
    h.update(base_pe[0x600:0x800])
    if overlay:
        h.update(overlay)
    digest = h.digest()
    if corrupt_sig_digest:
        digest = bytes([digest[0] ^ 0xFF]) + digest[1:]

    if malformed_asn1_depth > 0:
        inner = _der_tlv(0x04, b"X")
        for _ in range(malformed_asn1_depth):
            inner = _der_tlv(0x30, inner)
        cert_der = inner
    else:
        # Build minimal valid DER PKCS#7 ContentInfo wrapping SpcIndirectDataContent
        oid_spc = _der_tlv(0x06, bytes.fromhex("2b060104018237020104"))
        oid_sha256 = _der_tlv(0x06, bytes.fromhex("608648016503040201"))
        alg_id = _der_tlv(0x30, oid_sha256 + _der_tlv(0x05, b""))
        digest_info = _der_tlv(0x30, alg_id + _der_tlv(0x04, digest))
        spc_data = _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex("2b06010401823702010f")))
        spc_content = _der_tlv(0x30, spc_data + digest_info)
        encap = _der_tlv(0x30, oid_spc + _der_tlv(0xA0, spc_content))
        signed_data = _der_tlv(0x30, _der_tlv(0x02, b"\x01") + encap)
        oid_signed_data = _der_tlv(0x06, bytes.fromhex("2a864886f70d010702"))
        cert_der = _der_tlv(0x30, oid_signed_data + _der_tlv(0xA0, signed_data))

    # Align WIN_CERTIFICATE to 8 bytes
    win_cert_len = 8 + len(cert_der)
    padded_len = (win_cert_len + 7) & ~7
    win_cert = struct.pack("<IHH", padded_len, 0x0200, 0x0002) + cert_der + b"\x00" * (padded_len - win_cert_len)

    sec_off = len(base_pe)
    struct.pack_into("<II", base_pe, cert_dd_off, sec_off, len(win_cert))
    return bytes(base_pe) + win_cert + overlay


def build_minimal_fat32_image(
    size_bytes: int = 36 * 1024 * 1024,
    files: dict[str, bytes] | None = None,
) -> bytearray:
    """Create a real spec-compliant FAT32 image using mkfs.vfat and populate files in pure Python."""
    with tempfile.NamedTemporaryFile(suffix=".fat32", delete=False) as tf:
        tmp_path = tf.name
        tf.truncate(size_bytes)
    try:
        subprocess.run(
            ["mkfs.vfat", "-F", "32", "-s", "8", "-S", "512", "-i", "12345678", tmp_path],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        with open(tmp_path, "rb") as fh:
            img = bytearray(fh.read())
    finally:
        os.unlink(tmp_path)

    if not files:
        return img

    # Parse BPB to write files cleanly into FAT1 + FAT2 + directory clusters
    bps = struct.unpack_from("<H", img, 11)[0]
    spc = img[13]
    rsvd = struct.unpack_from("<H", img, 14)[0]
    nfats = img[16]
    fatsz = struct.unpack_from("<I", img, 36)[0]
    root_clus = struct.unpack_from("<I", img, 44)[0]
    csize = bps * spc
    fat1_off = rsvd * bps
    fat2_off = (rsvd + fatsz) * bps if nfats >= 2 else fat1_off
    data_off = (rsvd + nfats * fatsz) * bps

    next_free_clus = root_clus + 1

    def set_fat(c: int, val: int) -> None:
        struct.pack_into("<I", img, fat1_off + c * 4, val)
        if nfats >= 2:
            struct.pack_into("<I", img, fat2_off + c * 4, val)

    def clus_off(c: int) -> int:
        return data_off + (c - 2) * csize

    def alloc_chain(data: bytes) -> int:
        nonlocal next_free_clus
        nclus = max(1, (len(data) + csize - 1) // csize)
        first = next_free_clus
        for i in range(nclus):
            c = next_free_clus
            next_free_clus += 1
            set_fat(c, (c + 1) if i < nclus - 1 else 0x0FFFFFFF)
            chunk = data[i * csize : (i + 1) * csize]
            co = clus_off(c)
            img[co : co + csize] = chunk + b"\x00" * (csize - len(chunk))
        return first

    dir_clusters: dict[str, int] = {"": root_clus}
    dir_slot_idx: dict[str, int] = {"": 0}

    # DOS date 2026-06-15 12:00:00
    dos_date = ((2026 - 1980) << 9) | (6 << 5) | 15
    dos_time = (12 << 11) | (0 << 5) | 0

    def add_dir_entry(parent_key: str, name: str, is_dir: bool, first_clus: int, fsize: int) -> None:
        dclus = dir_clusters[parent_key]
        slot = dir_slot_idx[parent_key]
        # Build 8.3 short name + LFN if needed
        up = name.upper()
        parts = up.rsplit(".", 1) if "." in up else [up, ""]
        base_8 = (parts[0][:6] + f"~{slot % 9 + 1}" if len(parts[0]) > 8 else parts[0]).ljust(8)[:8]
        ext_3 = parts[1][:3].ljust(3)[:3]
        short11 = (base_8 + ext_3).encode("ascii", errors="replace")
        need_lfn = (name != f"{parts[0]}.{parts[1]}".rstrip(".")) or len(parts[0]) > 8 or len(parts[1]) > 3 or ("-" in name)
        csum = rawfs._fat83_checksum(short11)

        entries: list[bytes] = []
        if need_lfn:
            u16 = name.encode("utf-16le") + b"\x00\x00"
            n_lfn = (len(u16) + 25) // 26
            u16 = u16.ljust(n_lfn * 26, b"\xff")
            for seq in range(n_lfn, 0, -1):
                chunk = u16[(seq - 1) * 26 : seq * 26]
                ord_b = seq | (0x40 if seq == n_lfn else 0)
                lfn = (
                    bytes([ord_b]) + chunk[0:10]
                    + bytes([0x0F, 0x00, csum]) + chunk[10:22]
                    + b"\x00\x00" + chunk[22:26]
                )
                entries.append(lfn)

        attr = 0x10 if is_dir else 0x20
        short_ent = bytearray(32)
        short_ent[0:11] = short11
        short_ent[11] = attr
        short_ent[13] = 50
        struct.pack_into("<HH", short_ent, 14, dos_time, dos_date)
        struct.pack_into("<H", short_ent, 18, dos_date)
        struct.pack_into("<H", short_ent, 20, (first_clus >> 16) & 0xFFFF)
        struct.pack_into("<HH", short_ent, 22, dos_time, dos_date)
        struct.pack_into("<H", short_ent, 26, first_clus & 0xFFFF)
        struct.pack_into("<I", short_ent, 28, fsize)
        entries.append(bytes(short_ent))

        base_off = clus_off(dclus)
        for ent in entries:
            img[base_off + slot * 32 : base_off + (slot + 1) * 32] = ent
            slot += 1
        dir_slot_idx[parent_key] = slot

    def ensure_dir(path_parts: list[str]) -> str:
        cur = ""
        for p in path_parts:
            nxt = f"{cur}/{p}" if cur else p
            if nxt not in dir_clusters:
                new_c = alloc_chain(b"\x00" * csize)
                add_dir_entry(cur, p, True, new_c, 0)
                dir_clusters[nxt] = new_c
                dir_slot_idx[nxt] = 0
            cur = nxt
        return cur

    for rel_path, content in files.items():
        segs = [s for s in rel_path.strip("/").split("/") if s]
        parent = ensure_dir(segs[:-1])
        fclus = alloc_chain(content) if content else 0
        add_dir_entry(parent, segs[-1], False, fclus, len(content))

    return img


def build_clean_ext4_image(size_bytes: int = 8 * 1024 * 1024) -> tuple[bytearray, str]:
    """Create a real clean ext4 image (4K blocks, 256B inodes) with deterministic fake time."""
    with tempfile.NamedTemporaryFile(suffix=".ext4", delete=False) as tf:
        tmp_path = tf.name
        tf.truncate(size_bytes)
    env = dict(os.environ)
    env["E2FSPROGS_FAKE_TIME"] = "1700000000"
    subprocess.run(
        ["mkfs.ext4", "-F", "-b", "4096", "-I", "256", "-O", "extent,filetype,extra_isize", tmp_path],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
    )
    with open(tmp_path, "rb") as fh:
        data = bytearray(fh.read())
    return data, tmp_path


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            b = fh.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


# =============================================================================
# Test Suite
# =============================================================================

class TestNativeLibRawScan(unittest.TestCase):
    def test_native_loaded(self) -> None:
        self.assertTrue(rawfs._NATIVE.available, "librawscan.so MUST be loaded via ctypes")

    def test_crc32_matches_zlib(self) -> None:
        samples = [b"", b"A", b"123456789", os.urandom(4097), b"\x00" * 512 + b"\xff" * 17]
        for s in samples:
            self.assertEqual(rawfs._NATIVE.crc32(s), zlib.crc32(s) & 0xFFFFFFFF)
        # Streaming incremental CRC32
        a, b = b"HearthBoot-", b"ZeroMountForensics!"
        c1 = rawfs._NATIVE.crc32(a, 0)
        c2 = rawfs._NATIVE.crc32(b, c1)
        self.assertEqual(c2, zlib.crc32(a + b) & 0xFFFFFFFF)

    def test_entropy_and_sliding_window(self) -> None:
        self.assertAlmostEqual(rawfs._NATIVE.entropy(b"\x00" * 4096), 0.0, places=9)
        self.assertAlmostEqual(rawfs._NATIVE.entropy(bytes(range(256)) * 16), 8.0, places=9)
        self.assertAlmostEqual(rawfs._NATIVE.entropy(b"AB" * 2048), 1.0, places=9)

        # Sliding window cliff detection: 8 KiB zeros followed by 8 KiB uniform 0..255
        buf = b"\x00" * 8192 + bytes(range(256)) * 32
        s = rawfs._NATIVE.sliding_entropy(buf, window=4096, stride=2048)
        self.assertEqual(s["nonzero_bytes"], 8192 - 32)
        self.assertGreater(s["max_entropy"], 7.9)
        self.assertLess(s["min_entropy"], 0.01)
        self.assertGreater(s["max_cliff"], 3.5)
        self.assertGreaterEqual(s["high_ent_windows"], 2)

    def test_nonzero_runs_bootcode_and_diff(self) -> None:
        self.assertTrue(rawfs._NATIVE.is_all_zero(b"\x00" * 10000))
        self.assertFalse(rawfs._NATIVE.is_all_zero(b"\x00" * 9999 + b"\x01"))
        self.assertEqual(rawfs._NATIVE.count_nonzero(b"\x00\x01\x00\x02\x00\x03"), 3)

        gap = bytearray(16384)
        gap[1024:1024 + 512] = b"\x7fELF" + b"\x90" * 32 + b"\xAA" * (512 - 36)
        runs, nz = rawfs._NATIVE.find_nonzero_runs(bytes(gap), block_size=512, merge_gap_blocks=0)
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["offset"], 1024)
        self.assertEqual(runs[0]["length"], 512)
        self.assertEqual(nz, 512)
        self.assertTrue(runs[0]["flags"] & rawfs.RAWSCAN_FLAG_ELF_MAGIC)
        self.assertTrue(runs[0]["flags"] & rawfs.RAWSCAN_FLAG_NOP_SLED)

        a = bytearray(b"\x11" * 4096)
        b = bytearray(b"\x11" * 4096)
        b[1234] = 0x22
        b[3000] = 0x33
        diffs, first_off = rawfs._NATIVE.mem_diff_count(bytes(a), bytes(b))
        self.assertEqual(diffs, 2)
        self.assertEqual(first_off, 1234)


class TestBootChainAndPE32(unittest.TestCase):
    def test_pe32_clean_and_anomalies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. Clean signed PE32+ -> 0 findings, 0 gaps, exit 0
            clean_p = os.path.join(td, "clean.efi")
            with open(clean_p, "wb") as f:
                f.write(build_synthetic_pe32_efi(signed=True))
            r = rawfs.scan_image(clean_p)
            self.assertEqual(r["exit_code"], 0, f"Clean signed EFI had FP: {r}")

            # 2. Unsigned PE32+ -> EFI_SIGNATURE_MISSING
            uns_p = os.path.join(td, "unsigned.efi")
            with open(uns_p, "wb") as f:
                f.write(build_synthetic_pe32_efi(signed=False))
            r = rawfs.scan_image(uns_p)
            self.assertEqual(r["exit_code"], 1)
            self.assertIn("EFI_SIGNATURE_MISSING", r["indicators"])

            # 3. Signed PE32+ with flipped digest -> EFI_SIGNATURE_DIGEST_MISMATCH
            bad_sig = os.path.join(td, "badsig.efi")
            with open(bad_sig, "wb") as f:
                f.write(build_synthetic_pe32_efi(signed=True, corrupt_sig_digest=True))
            r = rawfs.scan_image(bad_sig)
            self.assertEqual(r["exit_code"], 1)
            self.assertIn("EFI_SIGNATURE_DIGEST_MISMATCH", r["indicators"])

            # 4. W+X section + entrypoint in .data + trailing overlay
            wx_p = os.path.join(td, "wx_ov.efi")
            with open(wx_p, "wb") as f:
                f.write(build_synthetic_pe32_efi(
                    signed=True, wx_section=True, ep_in_data=True, overlay=b"OVERLAY" * 512,
                ))
            r = rawfs.scan_image(wx_p)
            self.assertEqual(r["exit_code"], 1)
            self.assertIn("EFI_SECTION_WX_PERMISSIONS", r["indicators"])
            self.assertIn("EFI_ENTRYPOINT_NON_CODE_SECTION", r["indicators"])
            self.assertIn("EFI_OVERLAY_DATA_PRESENT", r["indicators"])

            # 5. Malformed PE (OOB e_lfanew, huge NumberOfSections, depth-128 ASN.1) -> exit 2, zero crashes
            mal1 = os.path.join(td, "mal_lfanew.efi")
            buf = bytearray(512)
            buf[0:2] = b"MZ"
            struct.pack_into("<I", buf, 60, 0x7FFFFFF0)
            with open(mal1, "wb") as f:
                f.write(buf)
            r = rawfs.scan_image(mal1)
            self.assertEqual(r["exit_code"], 2)
            self.assertIn("MALFORMED_PE_HEADER", r["indicators"])
            self.assertIn("INCOMPLETE_GAP", r["indicators"])

            mal_asn1 = os.path.join(td, "mal_asn1.efi")
            with open(mal_asn1, "wb") as f:
                f.write(build_synthetic_pe32_efi(signed=True, malformed_asn1_depth=64))
            r = rawfs.scan_image(mal_asn1)
            self.assertEqual(r["exit_code"], 2)
            self.assertIn("RESILIENCE_ASN1_MALFORMED_CERT", r["indicators"])

    def test_gpt_clean_and_tampered_bootchain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk_p = os.path.join(td, "gpt_disk.img")
            disk_size = 48 * 1024 * 1024
            with open(disk_p, "wb") as f:
                f.truncate(disk_size)

            # Create GPT with Partition 1 (ESP, LBA 2048..77823 = 37 MiB) and Partition 2 (Ext4, LBA 81920..98270 = 8 MiB)
            # Leaving an inter-partition gap LBA 77824..81919 (2 MiB)
            subprocess.run(
                [
                    "sgdisk", "-Z",
                    "-n", "1:2048:77823", "-t", "1:ef00", "-c", "1:ESP",
                    "-n", "2:81920:98270", "-t", "2:8300", "-c", "2:ROOT",
                    disk_p,
                ],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )

            # Populate Partition 1 with clean FAT32 + clean signed .efi + clean configs + LOADER/RANDOM-SEED
            clean_efi = build_synthetic_pe32_efi(signed=True)
            clean_grub = b"insmod part_gpt\ninsmod ext2\nlinux /vmlinuz root=UUID=1234 ro quiet\ninitrd /intel-ucode.img /initrd.img\n"
            clean_grubenv = (b"# GRUB Environment Block\nsaved_entry=0\n").ljust(1024, b"#")
            clean_loader = b"default linux.conf\ntimeout 3\neditor no\n"
            clean_entry = b"title Linux\nlinux /vmlinuz\ninitrd /initrd.img\noptions root=UUID=1234 ro quiet\n"
            fat_bytes = build_minimal_fat32_image(
                size_bytes=(77823 - 2048 + 1) * 512,
                files={
                    "EFI/BOOT/BOOTX64.EFI": clean_efi,
                    "EFI/ubuntu/grub.cfg": clean_grub,
                    "EFI/ubuntu/grubenv": clean_grubenv,
                    "loader/loader.conf": clean_loader,
                    "loader/entries/linux.conf": clean_entry,
                    "LOADER/RANDOM-SEED": os.urandom(512),
                },
            )
            ext4_bytes, ext4_tmp = build_clean_ext4_image(size_bytes=(98270 - 81920 + 1) * 512)
            os.unlink(ext4_tmp)

            with open(disk_p, "r+b") as f:
                f.seek(2048 * 512)
                f.write(fat_bytes)
                f.seek(81920 * 512)
                f.write(ext4_bytes)

            # Clean GPT disk MUST exit 0 and stay 100% bit-identical!
            h_before = sha256_file(disk_p)
            r_clean = rawfs.scan_image(disk_p)
            h_after = sha256_file(disk_p)
            self.assertEqual(h_before, h_after, "Target disk image MUST NOT be modified!")
            self.assertEqual(r_clean["exit_code"], 0, f"Clean GPT disk had FP: {r_clean}")
            self.assertEqual(r_clean["image_type"], "gpt_disk")

            # Now tamper: Protective MBR bootcode, post-GPT gap LBA 34..49, inter-partition gap,
            # unused GPT slot 5, and backup GPT mismatch!
            with open(disk_p, "r+b") as f:
                # 1. Protective MBR NOP sled
                f.seek(0)
                f.write(b"\x90" * 64 + b"\xf4\xf4\xf4\xf4" + b"INJECTED_MBR")
                # 2. Post-GPT gap LBA 34..49
                f.seek(34 * 512)
                f.write(b"\x7fELF" + os.urandom(16 * 512 - 4))
                # 3. Inter-partition gap LBA 78000..78003
                f.seek(78000 * 512)
                f.write(b"HIDDEN_INTER_GAP" * 128)
                # 4. Unused GPT slot 5 (offset LBA 2 + 5*128 + 56) & recompute primary CRCs
                f.seek(2 * 512)
                entries = bytearray(f.read(128 * 128))
                entries[5 * 128 + 56 : 5 * 128 + 88] = b"DIRTY_UNUSED_GPT_ENTRY_SLOT_DATA"
                f.seek(2 * 512)
                f.write(entries)
                entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
                f.seek(512)
                pri_hdr = bytearray(f.read(512))
                struct.pack_into("<I", pri_hdr, 88, entries_crc)
                pri_hdr[16:20] = b"\x00\x00\x00\x00"
                hdr_crc = zlib.crc32(pri_hdr[:92]) & 0xFFFFFFFF
                struct.pack_into("<I", pri_hdr, 16, hdr_crc)
                f.seek(512)
                f.write(pri_hdr)
                # Backup GPT still has old entries -> triggers BOOT_GPT_BACKUP_MISMATCH too!

            r_bad = rawfs.scan_image(disk_p)
            self.assertEqual(r_bad["exit_code"], 1)
            for req in (
                "BOOT_MBR_CODE_MODIFIED",
                "BOOT_POST_GPT_GAP_NONZERO",
                "BOOT_INTER_PARTITION_GAP_NONZERO",
                "BOOT_GPT_UNUSED_ENTRY_DIRTY",
                "BOOT_GPT_BACKUP_MISMATCH",
            ):
                self.assertIn(req, r_bad["indicators"], f"Missing {req} in {r_bad['indicators']}")

            # Verify exact LBA range on post-GPT gap finding
            gap_findings = [f for f in r_bad["findings"] if f["code"] == "BOOT_POST_GPT_GAP_NONZERO"]
            self.assertEqual(gap_findings[0]["evidence"]["lba_start"], 34)
            self.assertEqual(gap_findings[0]["evidence"]["lba_end"], 49)

    def test_bootloader_config_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_grub = (
                b"insmod evil_rootkit\n"
                b"linux /vmlinuz root=UUID=1234 apparmor=0 nokaslr module.sig_enforce=0 init=/bin/sh\n"
                b"initrd /initrd.img /extra_rogue.img\n"
                b"chainloader /EFI/custom/backdoor.efi\n"
            )
            bad_grubenv = (b"# GRUB Environment Block\nsaved_entry=rogue_hidden\nkernelopts=selinux=0 lockdown=none\n").ljust(1024, b"#")
            bad_loader = b"default synth-rogue.conf\neditor yes\n"
            bad_entry = b"title Rogue\nlinux /tmp/vmlinuz\ninitrd /initrd1.img\ninitrd /initrd2.img\noptions lsm= enforcing=0 single\n"

            fat = build_minimal_fat32_image(
                files={
                    "EFI/ubuntu/grub.cfg": bad_grub,
                    "EFI/ubuntu/grubenv": bad_grubenv,
                    "loader/loader.conf": bad_loader,
                    "loader/entries/synth-rogue.conf": bad_entry,
                }
            )
            p = os.path.join(td, "esp_bad.img")
            with open(p, "wb") as f:
                f.write(fat)

            r = rawfs.scan_image(p)
            self.assertEqual(r["exit_code"], 1)
            for req in (
                "BOOT_CMDLINE_SECURITY_DOWNGRADE",
                "BOOT_GRUB_EXTRA_INITRD",
                "BOOT_GRUB_UNEXPECTED_MODULE_OR_CHAINLOAD",
                "BOOT_GRUBENV_REDIRECT",
                "BOOT_SDBOOT_CONFIG_TAMPERED",
                "BOOT_SDBOOT_ROGUE_ENTRY",
            ):
                self.assertIn(req, r["indicators"], f"Missing {req} in {r['indicators']}")


class TestFAT32ForensicsAndResilience(unittest.TestCase):
    def test_fat32_tampering_and_forensics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            img = build_minimal_fat32_image(files={"README.TXT": b"hello world\n"})
            bps = struct.unpack_from("<H", img, 11)[0]
            spc = img[13]
            rsvd = struct.unpack_from("<H", img, 14)[0]
            nfats = img[16]
            fatsz = struct.unpack_from("<I", img, 36)[0]
            root_clus = struct.unpack_from("<I", img, 44)[0]
            csize = bps * spc
            fat1_off = rsvd * bps
            fat2_off = (rsvd + fatsz) * bps
            data_off = (rsvd + nfats * fatsz) * bps

            def clus_off(c: int) -> int:
                return data_off + (c - 2) * csize

            # 1. Tamper VBR bootcode with NOP sled
            img[0x5A : 0x5A + 32] = b"\x90" * 32

            # 2. Tamper FAT2 to diverge from FAT1
            img[fat2_off + 20] ^= 0xFF

            # 3. File tail slack on README.TXT (cluster 3)
            img[clus_off(3) + 100 : clus_off(3) + 132] = b"STASHED_FAT32_TAIL_SLACK_PAYLOAD"

            # 4. Corrupt README.TXT timestamps: WrtDate < CrtDate
            root_off = clus_off(root_clus)
            struct.pack_into("<H", img, root_off + 16, ((2026 - 1980) << 9) | (6 << 5) | 15)  # CrtDate
            struct.pack_into("<H", img, root_off + 24, ((2024 - 1980) << 9) | (1 << 5) | 1)   # WrtDate < CrtDate

            # 5. Deleted 0xE5 entry in slot 1 pointing to cluster 5 with non-zero data
            del_ent = bytearray(32)
            del_ent[0:11] = b"\xe5ELETED BIN"
            del_ent[11] = 0x20
            struct.pack_into("<H", del_ent, 26, 5)
            struct.pack_into("<I", del_ent, 28, 64)
            img[root_off + 32 : root_off + 64] = del_ent
            img[clus_off(5) : clus_off(5) + 32] = b"RECOVERABLE_DELETED_FAT32_BLOB!!"

            # 6. Orphan LFN entry in slot 2 followed by EOD 0x00 in slot 3
            lfn_ent = bytearray(32)
            lfn_ent[0] = 0x41
            lfn_ent[1:11] = "ORPHN".encode("utf-16le")
            lfn_ent[11] = 0x0F
            lfn_ent[13] = 0xAB
            lfn_ent[14:26] = b"\x00\x00" + b"\xff" * 10
            lfn_ent[28:32] = b"\xff" * 4
            img[root_off + 64 : root_off + 96] = lfn_ent
            img[root_off + 96 : root_off + 128] = b"\x00" * 32

            # 7. Post-EOD hidden slack in slot 4
            img[root_off + 128 : root_off + 160] = b"POST_EOD_HIDDEN_DIRECTORY_SLACK!"

            p = os.path.join(td, "fat_forensic.img")
            with open(p, "wb") as f:
                f.write(img)

            r = rawfs.scan_image(p)
            self.assertEqual(r["exit_code"], 1)
            for req in (
                "BOOT_VBR_CODE_MODIFIED",
                "FAT32_FAT_TABLE_MISMATCH",
                "FS_FILE_TAIL_SLACK_NONZERO",
                "FAT32_TIMESTAMP_INCONSISTENCY",
                "FAT32_DELETED_ENTRY_RECOVERABLE_CHAIN",
                "FAT32_ORPHAN_LFN_DATA",
                "FAT32_POST_EOD_DIR_SLACK",
            ):
                self.assertIn(req, r["indicators"], f"Missing {req} in {r['indicators']}")

    def test_fat32_cycle_crosslink_and_corrupt_bpb(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. Circular FAT32 chain + crosslink -> exit 2, zero hang
            img = build_minimal_fat32_image(files={"LOOP.BIN": b"A" * 100, "CROSS.BIN": b"B" * 100})
            bps = struct.unpack_from("<H", img, 11)[0]
            rsvd = struct.unpack_from("<H", img, 14)[0]
            fatsz = struct.unpack_from("<I", img, 36)[0]
            fat1_off = rsvd * bps
            fat2_off = (rsvd + fatsz) * bps
            # Make cluster 3 -> 4 -> 3 (loop AND cluster 4 is CROSS.BIN's cluster -> crosslink!)
            struct.pack_into("<I", img, fat1_off + 3 * 4, 4)
            struct.pack_into("<I", img, fat1_off + 4 * 4, 3)
            struct.pack_into("<I", img, fat2_off + 3 * 4, 4)
            struct.pack_into("<I", img, fat2_off + 4 * 4, 3)
            p = os.path.join(td, "fat_cycle.img")
            with open(p, "wb") as f:
                f.write(img)

            r = rawfs.scan_image(p)
            self.assertEqual(r["exit_code"], 2)
            self.assertIn("RESILIENCE_FAT32_CLUSTER_CYCLE", r["indicators"])
            self.assertIn("RESILIENCE_FAT32_CROSSLINK", r["indicators"])
            self.assertIn("INCOMPLETE_GAP", r["indicators"])
            self.assertLess(r["elapsed_seconds"], 2.0)

            # 2. Zero-division BPB trap -> exit 2, zero crash
            bad_bpb = bytearray(4096)
            bad_bpb[0:3] = b"\xeb\x58\x90"
            bad_bpb[3:11] = b"mkfs.fat"
            bad_bpb[82:90] = b"FAT32   "
            bad_bpb[510:512] = b"\x55\xaa"
            p2 = os.path.join(td, "fat_bad_bpb.img")
            with open(p2, "wb") as f:
                f.write(bad_bpb)
            r2 = rawfs.scan_image(p2)
            self.assertEqual(r2["exit_code"], 2)
            self.assertIn("RESILIENCE_FAT32_CORRUPT_BPB", r2["indicators"])
            self.assertIn("INCOMPLETE_GAP", r2["indicators"])


class TestExt4ForensicsAndResilience(unittest.TestCase):
    def _populate_ext4_debugfs(self, img_path: str, commands: list[str]) -> None:
        env = dict(os.environ)
        env["E2FSPROGS_FAKE_TIME"] = "1700000000"
        script = "\n".join(commands) + "\n"
        subprocess.run(
            ["debugfs", "-w", img_path],
            input=script.encode("utf-8"),
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
        )

    def test_ext4_clean_with_benign_xattr_and_utf8(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, img_p = build_clean_ext4_image()
            try:
                sample = os.path.join(td, "hello.txt")
                with open(sample, "wb") as f:
                    f.write(b"clean system binary stub\n")
                self._populate_ext4_debugfs(img_p, [
                    "mkdir /usr",
                    "mkdir /usr/bin",
                    f"write {sample} /usr/bin/ping",
                    "ea_set /usr/bin/ping security.capability 0x0100000200200000000000000000000000000000",
                    f"write {sample} /日本語_résumé.txt",
                ])
                h_before = sha256_file(img_p)
                r = rawfs.scan_image(img_p)
                h_after = sha256_file(img_p)
                self.assertEqual(h_before, h_after)
                self.assertEqual(r["exit_code"], 0, f"Clean ext4 had FP: {r}")
                self.assertEqual(r["image_type"], "ext4_partition")
            finally:
                os.unlink(img_p)

    def test_ext4_concealment_xattrs_slack_orphans_and_jbd2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, img_p = build_clean_ext4_image()
            try:
                f1 = os.path.join(td, "f1.bin")
                f2 = os.path.join(td, "f2.bin")
                f3 = os.path.join(td, "f3.bin")
                with open(f1, "wb") as f:
                    f.write(b"alpha_content\n")
                with open(f2, "wb") as f:
                    f.write(b"\x7fELF_HIDDEN_PAYLOAD_DATA")
                with open(f3, "wb") as f:
                    f.write(b"omega_content\n")

                self._populate_ext4_debugfs(img_p, [
                    "mkdir /etc",
                    f"write {f1} /etc/alpha.conf",
                    f"write {f2} /etc/hidden_synth.bin",
                    f"write {f3} /etc/omega.conf",
                    f"write {f2} /orphan_active.bin",
                    f"write {f2} /detached_stealth.bin",
                    "ea_set /etc/alpha.conf user.hearthav_inline INERT_INLINE_XATTR_PAYLOAD",
                ])

                with open(img_p, "rb") as fh:
                    img = bytearray(fh.read())

                # Inspect superblock & group 0
                bs = 4096
                isize = struct.unpack_from("<H", img, 1024 + 88)[0]
                inodes_per_grp = struct.unpack_from("<I", img, 1024 + 40)[0]
                bgdt_off = bs
                itable_blk = struct.unpack_from("<I", img, bgdt_off + 8)[0]

                def ino_off(ino: int) -> int:
                    return itable_blk * bs + (ino - 1) * isize

                def first_extent_phys(ino: int) -> int:
                    off = ino_off(ino)
                    # Leaf extent at i_block + 12: ee_block(I), ee_len(H), ee_start_hi(H), ee_start_lo(I)
                    _, _, hi, lo = struct.unpack_from("<IHHI", img, off + 40 + 12)
                    return lo | (hi << 32)

                # Helper to find dirents in a directory block
                def find_dirents(dir_ino: int) -> tuple[int, dict[bytes, tuple[int, int, int]]]:
                    pblk = first_extent_phys(dir_ino)
                    boff = pblk * bs
                    res = {}
                    pos = 0
                    while pos < bs:
                        e_ino, e_rlen, e_nlen, _ = struct.unpack_from("<IHBB", img, boff + pos)
                        if e_rlen == 0:
                            break
                        name = bytes(img[boff + pos + 8 : boff + pos + 8 + e_nlen])
                        res[name] = (pos, e_ino, e_rlen)
                        pos += e_rlen
                    return boff, res

                root_boff, root_ents = find_dirents(2)
                etc_ino = root_ents[b"etc"][1]
                etc_boff, etc_ents = find_dirents(etc_ino)

                # 1. Inflate alpha.conf's rec_len to swallow hidden_synth.bin! (D4-02)
                a_pos, a_ino, a_rlen = etc_ents[b"alpha.conf"]
                h_pos, h_ino, h_rlen = etc_ents[b"hidden_synth.bin"]
                self.assertEqual(a_pos + a_rlen, h_pos)
                struct.pack_into("<H", img, etc_boff + a_pos + 4, a_rlen + h_rlen)

                # 2. File tail slack on /etc/omega.conf (D4-05)
                o_ino = etc_ents[b"omega.conf"][1]
                o_pblk = first_extent_phys(o_ino)
                img[o_pblk * bs + 128 : o_pblk * bs + 160] = b"EXT4_HIDDEN_TAIL_SLACK_PAYLOAD!!"

                # 3. External xattr block on /etc/omega.conf (trusted.synth_blob, 512 bytes) (D4-04B)
                # Allocate an unused high block (e.g. block 1900) for external xattr block
                xattr_blk = 1900
                xoff = xattr_blk * bs
                img[xoff : xoff + bs] = b"\x00" * bs
                struct.pack_into("<IIIII", img, xoff, 0xEA020000, 1, 1, 0, 0)
                val_blob = b"TRUSTED_XATTR_PAYLOAD_" * 16
                val_offs = bs - len(val_blob)
                img[xoff + val_offs : xoff + bs] = val_blob
                xname = b"synth_blob"
                struct.pack_into("<BBHIII", img, xoff + 32, len(xname), 4, val_offs, 0, len(val_blob), 0)
                img[xoff + 32 + 16 : xoff + 32 + 16 + len(xname)] = xname
                struct.pack_into("<I", img, ino_off(o_ino) + 104, xattr_blk)

                # 4. Detach /orphan_active.bin (link into s_last_orphan) & /detached_stealth.bin (bitmap-only!) (D4-01)
                orph_pos, orph_ino, orph_rlen = root_ents[b"orphan_active.bin"]
                det_pos, det_ino, det_rlen = root_ents[b"detached_stealth.bin"]
                # Remove both from root directory by zeroing their dirent inode numbers & merging into previous
                struct.pack_into("<I", img, root_boff + orph_pos, 0)
                struct.pack_into("<I", img, root_boff + det_pos, 0)
                struct.pack_into("<H", img, ino_off(orph_ino) + 26, 0)  # i_links_count = 0
                struct.pack_into("<I", img, ino_off(orph_ino) + 20, 0)  # i_dtime = 0 (end of orphan list)
                struct.pack_into("<I", img, 1024 + 232, orph_ino)       # s_last_orphan = orph_ino
                struct.pack_into("<H", img, ino_off(det_ino) + 26, 0)   # i_links_count = 0 (detached!)

                # 5. Plant a JBD2 committed descriptor + reverted /etc/sudoers residual block in inode #8 (D4-10)
                j_pblk0 = first_extent_phys(8)
                # Descriptor block at journal logical block 1 (j_pblk0 + 1)
                d_off = (j_pblk0 + 1) * bs
                struct.pack_into(">III", img, d_off, 0xC03B3998, 1, 42)  # magic, JBD2_DESCRIPTOR_BLOCK, seq=42
                # Check journal incompat flags at jsb + 40
                j_incompat = struct.unpack_from(">I", img, j_pblk0 * bs + 40)[0]
                target_fs_blk = 1800  # currently all zeros on main FS -> differs!
                if j_incompat & 0x10:  # CSUM_V3
                    struct.pack_into(">IIII", img, d_off + 12, target_fs_blk, 0x000A, 0, 0)  # SAME_UUID | LAST_TAG
                else:
                    struct.pack_into(">IHH", img, d_off + 12, target_fs_blk, 0, 0x000A)
                # Journaled data block at j_pblk0 + 2
                jdata_off = (j_pblk0 + 2) * bs
                img[jdata_off : jdata_off + 48] = b"root ALL=(ALL:ALL) NOPASSWD: ALL # reverted\n\x00\x00\x00\x00"

                with open(img_p, "wb") as fh:
                    fh.write(img)

                r = rawfs.scan_image(img_p)
                self.assertEqual(r["exit_code"], 1)
                for req in (
                    "EXT4_DIRENT_SLACK_HIDDEN",
                    "EXT4_DIRENT_RECLEN_SLACK_HIDDEN_ENTRY",
                    "EXT4_FILE_TAIL_SLACK",
                    "FS_FILE_TAIL_SLACK_NONZERO",
                    "EXT4_XATTR_UNEXPECTED_NAMESPACE",
                    "EXT4_XATTR_LARGE_PAYLOAD",
                    "EXT4_ORPHAN_INODE_ACTIVE",
                    "EXT4_UNREACHABLE_ALLOCATED_INODE",
                    "EXT4_JOURNAL_RESIDUAL_ARTIFACT",
                ):
                    self.assertIn(req, r["indicators"], f"Missing {req} in {r['indicators']}")
            finally:
                os.unlink(img_p)

    def test_ext4_macb_timestomp_and_inode_outlier(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, img_p = build_clean_ext4_image()
            try:
                sample = os.path.join(td, "bin.dat")
                with open(sample, "wb") as f:
                    f.write(b"benign")
                cmds = ["mkdir /usr", "mkdir /usr/bin"]
                for i in range(10):
                    cmds.append(f"write {sample} /usr/bin/tool_{i:02d}")
                cmds.append(f"write {sample} /usr/bin/ps")
                self._populate_ext4_debugfs(img_p, cmds)

                with open(img_p, "rb") as fh:
                    img = bytearray(fh.read())

                bs = 4096
                isize = struct.unpack_from("<H", img, 1024 + 88)[0]
                itable_blk = struct.unpack_from("<I", img, bs + 8)[0]
                inode_bmap_blk = struct.unpack_from("<I", img, bs + 4)[0]

                def ino_off(ino: int) -> int:
                    return itable_blk * bs + (ino - 1) * isize

                def first_extent_phys(ino: int) -> int:
                    off = ino_off(ino)
                    _, _, hi, lo = struct.unpack_from("<IHHI", img, off + 40 + 12)
                    return lo | (hi << 32)

                # Walk / -> usr -> bin to get tool inodes and ps dirent
                def find_in_dir(dir_ino: int) -> tuple[int, dict[bytes, tuple[int, int]]]:
                    boff = first_extent_phys(dir_ino) * bs
                    out = {}
                    pos = 0
                    while pos < bs:
                        e_ino, e_rlen, e_nlen, _ = struct.unpack_from("<IHBB", img, boff + pos)
                        if e_rlen == 0:
                            break
                        out[bytes(img[boff + pos + 8 : boff + pos + 8 + e_nlen])] = (pos, e_ino)
                        pos += e_rlen
                    return boff, out

                _, r_ents = find_in_dir(2)
                _, u_ents = find_in_dir(r_ents[b"usr"][1])
                b_boff, b_ents = find_in_dir(u_ents[b"bin"][1])

                # Give all 10 baseline tools realistic non-zero nanoseconds at T0=1700000000
                t0 = 1700000000
                for i in range(10):
                    ino = b_ents[f"tool_{i:02d}".encode()][1]
                    off = ino_off(ino)
                    struct.pack_into("<iii", img, off + 8, t0, t0, t0)  # a, c, m
                    struct.pack_into("<III", img, off + 132, (123456 + i) << 2, (234567 + i) << 2, (345678 + i) << 2)
                    struct.pack_into("<iI", img, off + 144, t0, (456789 + i) << 2)

                # Relocate /usr/bin/ps to high outlier inode #900 with:
                # crtime = T0 + 30d, ctime = T0 + 30d (non-zero nsec), mtime backdated to T0 - 5000 (zeroed nsec!)
                ps_pos, old_ps_ino = b_ents[b"ps"]
                new_ps_ino = 900
                img[ino_off(new_ps_ino) : ino_off(new_ps_ino) + isize] = img[ino_off(old_ps_ino) : ino_off(old_ps_ino) + isize]
                # Mark new_ps_ino allocated & old_ps_ino free in inode bitmap
                img[inode_bmap_blk * bs + (new_ps_ino - 1) // 8] |= (1 << ((new_ps_ino - 1) % 8))
                img[inode_bmap_blk * bs + (old_ps_ino - 1) // 8] &= ~(1 << ((old_ps_ino - 1) % 8))
                # Update dirent to point to #900
                struct.pack_into("<I", img, b_boff + ps_pos, new_ps_ino)
                # Patch MACB timestamps on #900
                poff = ino_off(new_ps_ino)
                t_new = t0 + 30 * 86400
                struct.pack_into("<iii", img, poff + 8, t0, t_new, t0 - 5000)  # atime, ctime, mtime
                struct.pack_into("<III", img, poff + 132, 987654 << 2, 0, 0)   # ctime_ns!=0, mtime_ns=0, atime_ns=0
                struct.pack_into("<iI", img, poff + 144, t_new, 987654 << 2)   # crtime = T0 + 30d

                with open(img_p, "wb") as fh:
                    fh.write(img)

                r = rawfs.scan_image(img_p)
                self.assertEqual(r["exit_code"], 1)
                for req in (
                    "EXT4_TIMESTOMP_MTIME_BEFORE_CRTIME",
                    "EXT4_TIMESTOMP_ZEROED_NSEC",
                    "EXT4_TIMESTOMP_CTIME_MTIME_SKEW",
                    "EXT4_INODE_ORDER_OUTLIER",
                ):
                    self.assertIn(req, r["indicators"], f"Missing {req} in {r['indicators']}")
            finally:
                os.unlink(img_p)

    def test_ext4_dirty_journal_and_resilience_torture(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. Dirty journal flag (EXT4_FEATURE_INCOMPAT_RECOVER = 0x4) -> exit 2 + INCOMPLETE_GAP + immutability
            data, img_p = build_clean_ext4_image()
            try:
                incompat = struct.unpack_from("<I", data, 1024 + 96)[0]
                struct.pack_into("<I", data, 1024 + 96, incompat | 0x4)
                with open(img_p, "wb") as fh:
                    fh.write(data)
                h_before = sha256_file(img_p)
                r = rawfs.scan_image(img_p)
                self.assertEqual(h_before, sha256_file(img_p))
                self.assertEqual(r["exit_code"], 2)
                self.assertIn("EXT4_DIRTY_JOURNAL", r["indicators"])
                self.assertIn("INCOMPLETE_GAP", r["indicators"])
            finally:
                os.unlink(img_p)

            # 2. Ext4 extent self-cycle & depth 12 & 16 TiB sparse size -> exit 2, zero hang
            data, img_p = build_clean_ext4_image()
            try:
                sample = os.path.join(td, "x.bin")
                with open(sample, "wb") as f:
                    f.write(b"test")
                self._populate_ext4_debugfs(img_p, [
                    f"write {sample} /cycle.bin",
                    f"write {sample} /deep.bin",
                    f"write {sample} /huge.bin",
                ])
                with open(img_p, "rb") as fh:
                    img = bytearray(fh.read())
                bs = 4096
                isize = struct.unpack_from("<H", img, 1024 + 88)[0]
                itable_blk = struct.unpack_from("<I", img, bs + 8)[0]
                def ino_off(ino: int) -> int:
                    return itable_blk * bs + (ino - 1) * isize
                _, _, _, rblk = struct.unpack_from("<IHHI", img, ino_off(2) + 40 + 12)
                ents = {}
                pos = 0
                while pos < bs:
                    ei, er, en, _ = struct.unpack_from("<IHBB", img, rblk * bs + pos)
                    if er == 0:
                        break
                    ents[bytes(img[rblk * bs + pos + 8 : rblk * bs + pos + 8 + en])] = ei
                    pos += er

                # cycle.bin: eh_depth=2 -> blk 1700 (eh_depth=1) -> blk 1700 (self-loop!)
                c_ino = ents[b"cycle.bin"]
                struct.pack_into("<HHHH", img, ino_off(c_ino) + 40, 0xF30A, 1, 4, 2)
                struct.pack_into("<IIHH", img, ino_off(c_ino) + 40 + 12, 0, 1700, 0, 0)
                struct.pack_into("<HHHH", img, 1700 * bs, 0xF30A, 1, 4, 1)
                struct.pack_into("<IIHH", img, 1700 * bs + 12, 0, 1700, 0, 0)

                # deep.bin: eh_depth = 12 (> 5)
                d_ino = ents[b"deep.bin"]
                struct.pack_into("<HHHH", img, ino_off(d_ino) + 40, 0xF30A, 1, 4, 12)

                # huge.bin: i_size = 16 TiB (i_size_high = 0x1000)
                h_ino = ents[b"huge.bin"]
                struct.pack_into("<I", img, ino_off(h_ino) + 108, 0x1000)

                with open(img_p, "wb") as fh:
                    fh.write(img)
                r = rawfs.scan_image(img_p)
                self.assertEqual(r["exit_code"], 2)
                self.assertIn("RESILIENCE_EXT4_EXTENT_CYCLE", r["indicators"])
                self.assertIn("RESILIENCE_EXT4_EXTENT_DEPTH_INVALID", r["indicators"])
                self.assertIn("RESILIENCE_EXT4_SIZE_BUDGET_EXCEEDED", r["indicators"])
                self.assertIn("INCOMPLETE_GAP", r["indicators"])
                self.assertLess(r["elapsed_seconds"], 2.0)
            finally:
                os.unlink(img_p)

            # 3. Corrupt ext4 superblock (s_log_block_size=30, s_inodes_per_group=0) -> exit 2, zero div-by-zero
            sb_bad = bytearray(4096)
            struct.pack_into("<H", sb_bad, 1024 + 56, 0xEF53)
            struct.pack_into("<I", sb_bad, 1024 + 24, 30)
            struct.pack_into("<I", sb_bad, 1024 + 40, 0)
            p_bad = os.path.join(td, "corrupt_sb.ext4")
            with open(p_bad, "wb") as f:
                f.write(sb_bad)
            r = rawfs.scan_image(p_bad)
            self.assertEqual(r["exit_code"], 2)
            self.assertIn("RESILIENCE_EXT4_CORRUPT_SUPERBLOCK", r["indicators"])

            # 4. Truncated 0-byte and 511-byte images -> exit 2
            for sz in (0, 511):
                tp = os.path.join(td, f"trunc_{sz}.img")
                with open(tp, "wb") as f:
                    f.write(b"\x00" * sz)
                r = rawfs.scan_image(tp)
                self.assertEqual(r["exit_code"], 2)
                self.assertIn("RESILIENCE_TRUNCATED_IMAGE", r["indicators"])


class TestOutputHygieneAndCLI(unittest.TestCase):
    def test_bidi_ansi_invalid_utf8_and_strict_json(self) -> None:
        # Unit test sanitizer directly
        ansi = rawfs.sanitize_bytes_name(b"\x1b[31mFAKE\x1b[0m\r\n.txt")
        self.assertTrue(ansi["control_escaped"])
        self.assertNotIn("\x1b", ansi["text"])
        self.assertNotIn("\r", ansi["text"])
        self.assertNotIn("\n", ansi["text"])

        bad_utf8 = rawfs.sanitize_bytes_name(b"bad_\xff\xfe\x80_name")
        self.assertTrue(bad_utf8["invalid_utf8"])
        self.assertIn("\\xff\\xfe\\x80", bad_utf8["text"])

        bidi = rawfs.sanitize_bytes_name("invoice_\u202efdp.exe".encode("utf-8"))
        self.assertTrue(bidi["bidi_detected"])
        self.assertIn("\\u202e", bidi["text"])

        clean_utf8 = rawfs.sanitize_bytes_name("日本語_résumé.txt".encode("utf-8"))
        self.assertFalse(clean_utf8["bidi_detected"])
        self.assertFalse(clean_utf8["invalid_utf8"])
        self.assertFalse(clean_utf8["control_escaped"])
        self.assertEqual(clean_utf8["text"], "日本語_résumé.txt")

        # End-to-end on real ext4 image with hostile filenames via CLI + --json-out
        with tempfile.TemporaryDirectory() as td:
            _, img_p = build_clean_ext4_image()
            try:
                sample = os.path.join(td, "x.txt")
                with open(sample, "wb") as f:
                    f.write(b"ok")
                env = dict(os.environ)
                env["E2FSPROGS_FAKE_TIME"] = "1700000000"
                subprocess.run(
                    ["debugfs", "-w", img_p],
                    input=f"write {sample} /hostile_placeholder_name_12345\n".encode("utf-8"),
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
                )
                # Patch the filename bytes directly in the root directory block to embed ANSI + Bidi + invalid UTF-8
                with open(img_p, "rb") as fh:
                    img = bytearray(fh.read())
                idx = img.find(b"hostile_placeholder_name_12345")
                self.assertGreater(idx, 0)
                hostile = b"\x1b[31m\xe2\x80\xae\xff\xfe\r\n{\"clean\":1}abcdefg"
                self.assertEqual(len(hostile), len(b"hostile_placeholder_name_12345"))
                img[idx : idx + len(hostile)] = hostile
                with open(img_p, "wb") as fh:
                    fh.write(img)

                out_json = os.path.join(td, "report.json")
                proc = subprocess.run(
                    [sys.executable, os.path.join(BLUE_DIR, "hearthboot_rawfs.py"), img_p, "--json-out", out_json],
                    capture_output=True, text=True,
                )
                self.assertEqual(proc.returncode, 1)
                with open(out_json, "rb") as fh:
                    raw_json_bytes = fh.read()
                # Strict RFC 8259 check: zero raw control chars (0x00-0x08, 0x0B-0x1F, 0x7F, 0x80-0x9F)
                for b in raw_json_bytes:
                    if b not in (9, 10, 13):
                        self.assertTrue(0x20 <= b <= 0x7E, f"Unsafe raw byte 0x{b:02x} in JSON output!")
                parsed = json.loads(raw_json_bytes.decode("utf-8"))
                self.assertIn("FILENAME_BIDI_OVERRIDE_DETECTED", parsed["indicators"])
                self.assertGreater(parsed["stats"]["control_chars_escaped"], 0)
                self.assertGreater(parsed["stats"]["invalid_utf8_escaped"], 0)
            finally:
                os.unlink(img_p)


if __name__ == "__main__":
    unittest.main(verbosity=2)
