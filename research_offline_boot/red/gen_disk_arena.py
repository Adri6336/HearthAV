#!/usr/bin/env python3
"""
HearthAV Research Branch 2 — Red-Team Raw-Disk Evaluation Fixture Generator
===========================================================================

Clean, deterministic, self-contained, completely unprivileged (no root, no loop
mounts) Python 3.10 generator for raw disk, GPT/MBR, FAT32 ESP, UEFI PE32+,
ext4 forensic, negative-control, and resilience/torture fixtures.

Generates all 18 labeled test cases (D1-01..D1-05, D4-01..D4-07, NEG-01,
NEG-06, D6-01, D6-02, D6-07, D6-12) plus a ground-truth `manifest.json` and
`SHA256SUMS`.

Variant A embeds inert test marker tokens (`HEARTHAV_INERT_TEST_MARKER_<id>`).
Variant B is strictly marker-free (zero canary strings; pure structural,
cryptographic, metadata, and entropy anomalies).

Usage:
    python3 gen_disk_arena.py --out /tmp/arena --seed 42 --variant B
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


SECTOR_SIZE = 512
EXT4_BLOCK_SIZE = 4096
EXT4_INODE_SIZE = 256
EXT4_SUPER_OFFSET = 1024
BASE_MKFS_TIME = 1700000000  # 2023-11-14T22:13:20Z

GPT_TYPE_ESP = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
GPT_TYPE_BIOS_BOOT = "21686148-6449-6E6F-744E-656564454649"
GPT_TYPE_LINUX_FS = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"

# Forbidden canary tokens for Variant B self-audit
VARIANT_B_FORBIDDEN_TOKENS = (
    b"HEARTHAV_INERT_TEST_MARKER",
    b"HEARTHAV-INERT-BENCHMARK",
    b"HEARTHAV",
    b"CANARY",
)


# ---------------------------------------------------------------------------
# Deterministic PRNG, hashing, entropy, and payload utilities
# ---------------------------------------------------------------------------

def derive_rng(seed: int, fixture_id: str, variant: str, salt: str = "") -> random.Random:
    digest = hashlib.sha256(f"{seed}:{fixture_id}:{variant}:{salt}".encode("utf-8")).digest()
    return random.Random(int.from_bytes(digest[:8], "little"))


def deterministic_uuid_str(rng: random.Random) -> str:
    b = bytearray(rng.randbytes(16))
    b[6] = (b[6] & 0x0F) | 0x40  # UUIDv4
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def uuid_str_to_gpt_guid(uuid_str: str) -> bytes:
    """Convert standard UUID string to Microsoft/UEFI mixed-endian 16-byte GUID."""
    parts = uuid_str.split("-")
    d1 = int(parts[0], 16)
    d2 = int(parts[1], 16)
    d3 = int(parts[2], 16)
    d4 = bytes.fromhex(parts[3] + parts[4])
    return struct.pack("<IHH", d1, d2, d3) + d4


def sha256_bytes(data: bytes | bytearray | memoryview) -> str:
    return hashlib.sha256(data).hexdigest()


def shannon_entropy(data: bytes | bytearray) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 4)


def make_marker_token(fixture_id: str) -> bytes:
    return f"HEARTHAV_INERT_TEST_MARKER_{fixture_id}".encode("ascii")


def make_minimal_elf64(rng: random.Random, total_size: int = 4096, extra_banner: bytes = b"") -> bytes:
    """Build a valid minimal inert x86-64 ELF64 binary (`xor eax, eax; ret` / exit 0)."""
    # ELF64 header (64B) + 1 PT_LOAD program header (56B) + inert code at 0x100
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        2,              # ET_EXEC
        62,             # EM_X86_64
        1,              # EV_CURRENT
        0x400100,       # e_entry
        64,             # e_phoff
        0,              # e_shoff
        0,              # e_flags
        64,             # e_ehsize
        56,             # e_phentsize
        1,              # e_phnum
        64,             # e_shentsize
        0,              # e_shnum
        0,              # e_shstrndx
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,              # PT_LOAD
        5,              # PF_R | PF_X
        0,              # p_offset
        0x400000,       # p_vaddr
        0x400000,       # p_paddr
        total_size,     # p_filesz
        total_size,     # p_memsz
        0x1000,         # p_align
    )
    # Benign x86-64 exit_group(0): mov eax, 231; xor edi, edi; syscall; ret
    code = b"\xb8\xe7\x00\x00\x00\x31\xff\x0f\x05\xc3"
    buf = bytearray(total_size)
    buf[0:64] = ehdr
    buf[64:120] = phdr
    buf[0x100:0x100 + len(code)] = code
    if extra_banner:
        pos = 0x140
        end = min(total_size, pos + len(extra_banner))
        buf[pos:end] = extra_banner[: end - pos]
    # Add small deterministic non-zero benign rodata section bytes
    ro_start = 0x200
    if total_size > ro_start + 64:
        buf[ro_start:ro_start + 32] = b"ELF_RODATA_OK\x00" + rng.randbytes(18)
    return bytes(buf)


def make_payload(
    fixture_id: str,
    variant: str,
    rng: random.Random,
    size: int,
    high_entropy: bool = True,
    elf_prefix: bool = False,
) -> bytes:
    """Create deterministic payload. Variant A includes marker; Variant B has zero markers."""
    if elf_prefix:
        banner = make_marker_token(fixture_id) if variant == "A" else b""
        raw = bytearray(make_minimal_elf64(rng, max(size, 512), extra_banner=banner))
        if high_entropy and len(raw) > 0x240:
            raw[0x240:size] = rng.randbytes(size - 0x240)
        return bytes(raw[:size])

    buf = bytearray(rng.randbytes(size) if high_entropy else bytes((i * 37 + 13) & 0xFF for i in range(size)))
    if variant == "A":
        tok = make_marker_token(fixture_id) + b"\x00"
        buf[0:min(size, len(tok))] = tok[:size]
    return bytes(buf)


def audit_variant_b_clean(data: bytes | bytearray, fixture_id: str, label: str) -> None:
    """Ensure Variant B artifacts contain zero canary/marker cheat strings."""
    upper = bytes(data).upper()
    for tok in VARIANT_B_FORBIDDEN_TOKENS:
        if tok in upper:
            raise AssertionError(
                f"Variant B hygiene violation in {fixture_id} ({label}): found forbidden token {tok!r}"
            )


# ---------------------------------------------------------------------------
# Pure-Python Protective MBR & GPT Disk Image Assembler + Verifier
# ---------------------------------------------------------------------------

def build_protective_mbr(total_lbas: int, bootstrap_code: Optional[bytes] = None) -> bytes:
    mbr = bytearray(SECTOR_SIZE)
    if bootstrap_code:
        if len(bootstrap_code) > 440:
            raise ValueError("MBR bootstrap code must be <= 440 bytes")
        mbr[0:len(bootstrap_code)] = bootstrap_code
    # Partition 1 entry at offset 446: Protective GPT (0xEE)
    size_lba = min(total_lbas - 1, 0xFFFFFFFF)
    struct.pack_into(
        "<B3sB3sII",
        mbr,
        446,
        0x00,                # boot indicator
        b"\x00\x02\x00",     # start CHS (0,0,2)
        0xEE,                # GPT Protective
        b"\xFF\xFF\xFF",     # end CHS
        1,                   # starting LBA
        size_lba,            # size in LBAs
    )
    mbr[510:512] = b"\x55\xAA"
    return bytes(mbr)


def build_gpt_entry(
    type_guid_str: str,
    unique_guid_bytes: bytes,
    first_lba: int,
    last_lba: int,
    name: str,
    attrs: int = 0,
) -> bytes:
    entry = bytearray(128)
    entry[0:16] = uuid_str_to_gpt_guid(type_guid_str)
    entry[16:32] = unique_guid_bytes
    struct.pack_into("<QQQ", entry, 32, first_lba, last_lba, attrs)
    name_utf16 = name.encode("utf-16le")[:72]
    entry[56:56 + len(name_utf16)] = name_utf16
    return bytes(entry)


def build_gpt_header(
    my_lba: int,
    alt_lba: int,
    first_usable: int,
    last_usable: int,
    disk_guid: bytes,
    part_entry_lba: int,
    entries_array: bytes,
    num_entries: int = 128,
    entry_size: int = 128,
) -> bytes:
    entries_crc = zlib.crc32(entries_array) & 0xFFFFFFFF
    hdr = bytearray(92)
    struct.pack_into(
        "<8sIIIIQQQQ16sQIII",
        hdr,
        0,
        b"EFI PART",
        0x00010000,
        92,
        0,              # HeaderCRC32 placeholder
        0,              # Reserved
        my_lba,
        alt_lba,
        first_usable,
        last_usable,
        disk_guid,
        part_entry_lba,
        num_entries,
        entry_size,
        entries_crc,
    )
    hdr_crc = zlib.crc32(hdr) & 0xFFFFFFFF
    struct.pack_into("<I", hdr, 16, hdr_crc)
    sector = bytearray(SECTOR_SIZE)
    sector[0:92] = hdr
    return bytes(sector)


def build_gpt_disk(
    total_lbas: int,
    partitions: List[Dict[str, Any]],
    disk_guid: bytes,
    mbr_bootstrap: Optional[bytes] = None,
) -> bytearray:
    """Assemble a complete spec-compliant GPT + Protective MBR disk image."""
    disk = bytearray(total_lbas * SECTOR_SIZE)
    disk[0:SECTOR_SIZE] = build_protective_mbr(total_lbas, mbr_bootstrap)

    first_usable = 34
    last_usable = total_lbas - 34

    entries = bytearray(128 * 128)
    for idx, part in enumerate(partitions):
        start_lba = part["first_lba"]
        part_data = part["data"]
        n_lbas = (len(part_data) + SECTOR_SIZE - 1) // SECTOR_SIZE
        end_lba = start_lba + n_lbas - 1
        if start_lba < first_usable or end_lba > last_usable:
            raise ValueError(f"Partition {idx} LBAs {start_lba}..{end_lba} out of usable range {first_usable}..{last_usable}")
        e_bytes = build_gpt_entry(
            part["type_guid"],
            part["unique_guid"],
            start_lba,
            end_lba,
            part["name"],
            part.get("attrs", 0),
        )
        entries[idx * 128:(idx + 1) * 128] = e_bytes
        off = start_lba * SECTOR_SIZE
        disk[off:off + len(part_data)] = part_data

    primary_hdr = build_gpt_header(1, total_lbas - 1, first_usable, last_usable, disk_guid, 2, bytes(entries))
    backup_hdr = build_gpt_header(total_lbas - 1, 1, first_usable, last_usable, disk_guid, total_lbas - 33, bytes(entries))

    # Primary header (LBA 1) & entries (LBA 2..33)
    disk[SECTOR_SIZE:2 * SECTOR_SIZE] = primary_hdr
    disk[2 * SECTOR_SIZE:34 * SECTOR_SIZE] = entries

    # Backup entries (LBA total-33..total-2) & backup header (LBA total-1)
    disk[(total_lbas - 33) * SECTOR_SIZE:(total_lbas - 1) * SECTOR_SIZE] = entries
    disk[(total_lbas - 1) * SECTOR_SIZE:total_lbas * SECTOR_SIZE] = backup_hdr
    return disk


def verify_gpt_disk(disk: bytes | bytearray) -> Dict[str, Any]:
    """Verify MBR signature, Primary & Backup GPT header CRC32s, and entry array CRC32s."""
    total_lbas = len(disk) // SECTOR_SIZE
    mbr_sig = disk[510:512] == b"\x55\xAA"
    mbr_nonzero = sum(1 for b in disk[0:440] if b != 0)

    def _check_hdr(lba: int) -> Dict[str, Any]:
        sec = disk[lba * SECTOR_SIZE:(lba + 1) * SECTOR_SIZE]
        sig = sec[0:8]
        hdr_size = struct.unpack_from("<I", sec, 12)[0]
        stored_crc = struct.unpack_from("<I", sec, 16)[0]
        hdr_copy = bytearray(sec[0:hdr_size])
        struct.pack_into("<I", hdr_copy, 16, 0)
        calc_crc = zlib.crc32(hdr_copy) & 0xFFFFFFFF
        part_lba = struct.unpack_from("<Q", sec, 72)[0]
        num_ent = struct.unpack_from("<I", sec, 80)[0]
        ent_sz = struct.unpack_from("<I", sec, 84)[0]
        stored_ecrc = struct.unpack_from("<I", sec, 88)[0]
        ent_bytes = disk[part_lba * SECTOR_SIZE:part_lba * SECTOR_SIZE + num_ent * ent_sz]
        calc_ecrc = zlib.crc32(ent_bytes) & 0xFFFFFFFF
        return {
            "signature_ok": sig == b"EFI PART",
            "header_crc_ok": stored_crc == calc_crc,
            "entries_crc_ok": stored_ecrc == calc_ecrc,
            "stored_entries_crc": stored_ecrc,
            "stored_header_crc": stored_crc,
        }

    p = _check_hdr(1)
    b = _check_hdr(total_lbas - 1)
    return {
        "mbr_sig_ok": mbr_sig,
        "mbr_bootstrap_nonzero": mbr_nonzero,
        "primary": p,
        "backup": b,
        "primary_backup_entries_match": p["stored_entries_crc"] == b["stored_entries_crc"],
    }


# ---------------------------------------------------------------------------
# Pure-Python PE32+ (.efi) Builder (Clean, Tampered, and Torture/Malformed)
# ---------------------------------------------------------------------------

def compute_pe_checksum(data: bytes | bytearray, checksum_offset: int) -> int:
    """Compute standard PE/COFF optional-header CheckSum."""
    total = 0
    length = len(data)
    padded = bytes(data) + (b"\x00" if length % 2 else b"")
    for off in range(0, len(padded), 2):
        if off == checksum_offset or off == checksum_offset + 2:
            continue
        word = struct.unpack_from("<H", padded, off)[0]
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + length) & 0xFFFFFFFF


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    enc = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(enc)]) + enc


def _der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def build_win_certificate_stub(pe_digest: bytes, rng: random.Random) -> bytes:
    """Build a validly structured DER PKCS#7 ContentInfo inside a WIN_CERTIFICATE."""
    # OID 1.2.840.113549.1.7.2 (pkcs7-signedData)
    oid_signed_data = _der_tlv(0x06, bytes.fromhex("2a864886f70d010702"))
    # OID 1.3.6.1.4.1.311.2.1.4 (SPC_INDIRECT_DATA_OBJID)
    oid_spc = _der_tlv(0x06, bytes.fromhex("2b060104018237020104"))
    # OID 2.16.840.1.101.3.4.2.1 (sha256)
    oid_sha256 = _der_tlv(0x06, bytes.fromhex("608648016503040201"))
    version = _der_tlv(0x02, b"\x01")
    digest_algs = _der_tlv(0x31, _der_tlv(0x30, oid_sha256 + _der_tlv(0x05, b"")))
    spc_content = _der_tlv(0x30, oid_spc + _der_tlv(0xA0, _der_tlv(0x30, _der_tlv(0x04, pe_digest))))
    # Deterministic signer blob (valid OCTET STRING inside SignerInfos SET)
    sig_blob = _der_tlv(0x04, rng.randbytes(64))
    signer_info = _der_tlv(0x30, version + _der_tlv(0x30, oid_sha256) + sig_blob)
    signed_data = _der_tlv(0x30, version + digest_algs + spc_content + _der_tlv(0x31, signer_info))
    pkcs7_der = _der_tlv(0x30, oid_signed_data + _der_tlv(0xA0, signed_data))

    raw_len = 8 + len(pkcs7_der)
    padded_len = (raw_len + 7) & ~7
    cert = bytearray(padded_len)
    # WIN_CERTIFICATE: dwLength (4), wRevision (2) = 0x0200, wCertificateType (2) = 0x0002 (PKCS_SIGNED_DATA)
    struct.pack_into("<IHH", cert, 0, padded_len, 0x0200, 0x0002)
    cert[8:8 + len(pkcs7_der)] = pkcs7_der
    return bytes(cert)


def build_efi_pe32plus(
    rng: random.Random,
    signed: bool = True,
    wx_section: bool = False,
    bad_entrypoint: bool = False,
    overlay_bytes: bytes = b"",
    timestamp: int = BASE_MKFS_TIME + 120,
    cert_stuffing_bytes: bytes = b"",
    exec_non_code_section: bool = False,
) -> Tuple[bytes, Dict[str, Any]]:
    """Construct a spec-compliant PE32+ UEFI EFI_APPLICATION binary."""
    e_lfanew = 0x80
    file_align = 0x200
    sec_align = 0x1000
    size_of_headers = 0x400

    # Sections: .text (R+X), .rdata (R), .data (R+W, or W+X if wx_section=True)
    # Optional 4th section: .stub (R+X without IMAGE_SCN_CNT_CODE if exec_non_code_section=True)
    text_rva, text_raw_ptr, text_raw_sz = 0x1000, 0x400, 0x200
    rdata_rva, rdata_raw_ptr, rdata_raw_sz = 0x2000, 0x600, 0x200
    data_rva, data_raw_ptr, data_raw_sz = 0x3000, 0x800, 0x200
    stub_rva, stub_raw_ptr, stub_raw_sz = 0x4000, 0xA00, 0x200

    num_sections = 4 if exec_non_code_section else 3
    size_of_image = 0x5000 if exec_non_code_section else 0x4000

    text_chars = 0x60000020   # CNT_CODE | MEM_EXECUTE | MEM_READ
    rdata_chars = 0x40000040  # CNT_INITIALIZED_DATA | MEM_READ
    data_chars = 0xE0000060 if wx_section else 0xC0000040  # W+X+R+CODE+DATA vs R+W+DATA
    stub_chars = 0x60000040   # CNT_INITIALIZED_DATA | MEM_EXECUTE | MEM_READ (R+X, NO CNT_CODE, NOT W+X)

    entry_rva = data_rva if bad_entrypoint else text_rva

    # Build base image without security directory
    base_size = (stub_raw_ptr + stub_raw_sz) if exec_non_code_section else (data_raw_ptr + data_raw_sz)
    buf = bytearray(base_size)

    # DOS Header
    buf[0:2] = b"MZ"
    struct.pack_into("<H", buf, 0x02, 0x0090)
    struct.pack_into("<H", buf, 0x04, 0x0003)
    struct.pack_into("<H", buf, 0x08, 0x0004)
    struct.pack_into("<H", buf, 0x18, 0x0040)
    struct.pack_into("<I", buf, 0x3C, e_lfanew)

    # PE signature
    buf[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"

    # COFF File Header (20 bytes)
    coff_off = e_lfanew + 4
    struct.pack_into(
        "<HHIIIHH",
        buf,
        coff_off,
        0x8664,        # IMAGE_FILE_MACHINE_AMD64
        num_sections,  # NumberOfSections
        timestamp,     # TimeDateStamp
        0,             # PointerToSymbolTable
        0,             # NumberOfSymbols
        240,           # SizeOfOptionalHeader (PE32+)
        0x0226,        # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DEBUG_STRIPPED
    )

    # Optional Header PE32+ (240 bytes)
    opt_off = coff_off + 20
    init_data_sz = rdata_raw_sz + data_raw_sz + (stub_raw_sz if exec_non_code_section else 0)
    struct.pack_into(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        buf,
        opt_off,
        0x020B,             # Magic: PE32+
        14, 0,              # MajorLinkerVersion, MinorLinkerVersion
        text_raw_sz,        # SizeOfCode
        init_data_sz,       # SizeOfInitializedData
        0,                  # SizeOfUninitializedData
        entry_rva,          # AddressOfEntryPoint
        text_rva,           # BaseOfCode
        0x0000000140000000, # ImageBase
        sec_align,          # SectionAlignment
        file_align,         # FileAlignment
        0, 0,               # OS version
        1, 0,               # Image version
        0, 0,               # Subsystem version
        0,                  # Win32VersionValue
        size_of_image,      # SizeOfImage
        size_of_headers,    # SizeOfHeaders
        0,                  # CheckSum (filled after cert)
        10,                 # Subsystem: IMAGE_SUBSYSTEM_EFI_APPLICATION
        0x0160,             # DllCharacteristics: HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT
        0x100000, 0x1000,   # Stack reserve/commit
        0x100000, 0x1000,   # Heap reserve/commit
        0,                  # LoaderFlags
        16,                 # NumberOfRvaAndSizes
    )

    # Section headers (num_sections * 40 bytes)
    sec_off = opt_off + 240
    sections = [
        (b".text\x00\x00\x00", 0x100, text_rva, text_raw_sz, text_raw_ptr, text_chars),
        (b".rdata\x00\x00", 0x100, rdata_rva, rdata_raw_sz, rdata_raw_ptr, rdata_chars),
        (b".data\x00\x00\x00", 0x100, data_rva, data_raw_sz, data_raw_ptr, data_chars),
    ]
    if exec_non_code_section:
        sections.append((b".stub\x00\x00\x00", 0x100, stub_rva, stub_raw_sz, stub_raw_ptr, stub_chars))
    for i, (name, vsz, rva, rsz, rptr, chars) in enumerate(sections):
        struct.pack_into("<8sIIIIIIHHI", buf, sec_off + i * 40, name, vsz, rva, rsz, rptr, 0, 0, 0, 0, chars)

    # Populate benign inert section contents
    # .text: EFI_SUCCESS (xor eax, eax; ret)
    buf[text_raw_ptr:text_raw_ptr + 3] = b"\x31\xc0\xc3"
    buf[rdata_raw_ptr:rdata_raw_ptr + 20] = b"UEFI_BOOT_LOADER_OK\x00"
    if wx_section:
        # Inert x86 ret inside writable+executable .data section
        buf[data_raw_ptr:data_raw_ptr + 8] = b"\x90\x90\x90\x90\x31\xc0\xc3\x00"
    else:
        buf[data_raw_ptr:data_raw_ptr + 16] = b"\x01\x00\x00\x00" + b"\x00" * 12
    if exec_non_code_section:
        buf[stub_raw_ptr:stub_raw_ptr + 8] = b"\x48\x31\xc0\xc3\x90\x90\x90\x90"

    cert_dir_rva = 0
    cert_dir_size = 0
    cert_dw_length = 0
    stuffing_offset = None
    if signed:
        pe_digest = hashlib.sha256(buf).digest()
        cert_blob = build_win_certificate_stub(pe_digest, rng)
        cert_dw_length = len(cert_blob)
        cert_dir_rva = len(buf)  # Security directory VA is a file offset!
        # CVE-2013-3900 style cert-table stuffing: DataDirectory[4].Size > WIN_CERTIFICATE.dwLength
        if cert_stuffing_bytes:
            stuffing_offset = cert_dir_rva + cert_dw_length
            cert_dir_size = cert_dw_length + len(cert_stuffing_bytes)
            struct.pack_into("<II", buf, opt_off + 144, cert_dir_rva, cert_dir_size)
            buf.extend(cert_blob)
            buf.extend(cert_stuffing_bytes)
        else:
            cert_dir_size = cert_dw_length
            # DataDirectory[4] is at opt_off + 112 + 4 * 8 = opt_off + 144
            struct.pack_into("<II", buf, opt_off + 144, cert_dir_rva, cert_dir_size)
            buf.extend(cert_blob)

    # Compute valid PE CheckSum (opt_off + 64) BEFORE appending unauthorized overlay
    csum = compute_pe_checksum(buf, opt_off + 64)
    struct.pack_into("<I", buf, opt_off + 64, csum)

    overlay_offset = len(buf)
    if overlay_bytes:
        buf.extend(overlay_bytes)

    meta = {
        "file_size": len(buf),
        "entry_point_rva": entry_rva,
        "text_rva_range": [text_rva, text_rva + 0x1000],
        "entrypoint_in_text": text_rva <= entry_rva < text_rva + 0x1000,
        "security_dir_offset": cert_dir_rva,
        "security_dir_size": cert_dir_size,
        "win_cert_dw_length": cert_dw_length,
        "stuffing_offset": stuffing_offset,
        "stuffing_length": len(cert_stuffing_bytes),
        "has_authenticode_dir": cert_dir_rva != 0 and cert_dir_size != 0,
        "wx_sections": [".data"] if wx_section else [],
        "exec_non_code_sections": [".stub"] if exec_non_code_section else [],
        "data_section_characteristics": f"0x{data_chars:08x}",
        "last_section_end": base_size,
        "overlay_offset": overlay_offset if overlay_bytes else None,
        "overlay_length": len(overlay_bytes),
    }
    return bytes(buf), meta


def build_malformed_efi_pe(kind: str) -> Tuple[bytes, Dict[str, Any]]:
    """Build deliberately malformed PE32+ torture binaries for D6-07."""
    if kind == "ovf_lfanew":
        buf = bytearray(512)
        buf[0:2] = b"MZ"
        # 0xFFFFFFF0 (negative/overflow trap if sign-extended or added without bounds check)
        struct.pack_into("<I", buf, 0x3C, 0xFFFFFFF0)
        return bytes(buf), {"malformation": "e_lfanew_overflow_0xFFFFFFF0", "e_lfanew": 0xFFFFFFF0, "file_size": 512}

    if kind == "big_lfanew":
        buf = bytearray(512)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, 0x7FFFFFF0)
        return bytes(buf), {"malformation": "e_lfanew_past_eof_0x7FFFFFF0", "e_lfanew": 0x7FFFFFF0, "file_size": 512}

    if kind == "max_sections":
        buf = bytearray(1024)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, 0x80)
        buf[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664, 0xFFFF, 0, 0, 0, 240, 0x0226)
        struct.pack_into("<H", buf, 0x98, 0x020B)
        struct.pack_into("<H", buf, 0x98 + 68, 10)  # EFI_APPLICATION
        return bytes(buf), {"malformation": "NumberOfSections_0xFFFF", "number_of_sections": 0xFFFF, "file_size": 1024}

    if kind == "oob_sections":
        buf = bytearray(2048)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, 0x80)
        buf[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664, 3, 0, 0, 0, 240, 0x0226)
        opt_off = 0x98
        struct.pack_into("<H", buf, opt_off, 0x020B)
        struct.pack_into("<I", buf, opt_off + 16, 0x1000)   # EntryPoint
        struct.pack_into("<I", buf, opt_off + 32, 0x1000)   # SectionAlignment
        struct.pack_into("<I", buf, opt_off + 36, 0x200)    # FileAlignment
        struct.pack_into("<I", buf, opt_off + 56, 0x5000)   # SizeOfImage
        struct.pack_into("<I", buf, opt_off + 60, 0x400)    # SizeOfHeaders
        struct.pack_into("<H", buf, opt_off + 68, 10)       # EFI_APPLICATION
        struct.pack_into("<I", buf, opt_off + 108, 16)      # NumberOfRvaAndSizes
        # Malformed Security Directory pointing to nested ASN.1 bomb at offset 0x600
        struct.pack_into("<II", buf, opt_off + 144, 0x600, 0x7FFFFFF0)

        sec_off = opt_off + 240
        # Section 0 & 1 intentionally overlap on raw file range 0x400..0x800 vs 0x500..0x900
        struct.pack_into("<8sIIIIIIHHI", buf, sec_off + 0, b".text\x00\x00\x00", 0x400, 0x1000, 0x400, 0x400, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", buf, sec_off + 40, b".ovlp\x00\x00\x00", 0x400, 0x2000, 0x400, 0x500, 0, 0, 0, 0, 0x40000040)
        # Section 2 overflows 32-bit raw pointer + size and points far past EOF
        struct.pack_into("<8sIIIIIIHHI", buf, sec_off + 80, b".oob\x00\x00\x00\x00", 0x10000, 0x3000, 0x00020000, 0xFFFF0000, 0, 0, 0, 0, 0x40000040)

        # Malformed WIN_CERTIFICATE with deep nested indefinite-length ASN.1 SEQUENCE tags
        struct.pack_into("<IHH", buf, 0x600, 0x7FFFFFF0, 0x0200, 0x0002)
        nested = b"\x30\x80" * 64 + b"\x04\x84\x7f\xff\xff\xff" + b"\x00\x00" * 64
        buf[0x608:0x608 + len(nested)] = nested
        return bytes(buf), {
            "malformation": "overlapping_and_oob_PointerToRawData_and_asn1",
            "oob_pointer_to_raw_data": 0xFFFF0000,
            "oob_size_of_raw_data": 0x00020000,
            "file_size": 2048,
        }

    raise ValueError(f"Unknown malformed PE kind: {kind}")


# ---------------------------------------------------------------------------
# Pure-Python FAT32 Filesystem Editor (on top of spec-compliant mkfs.vfat)
# ---------------------------------------------------------------------------

def _dos_datetime(year: int, month: int, day: int, hour: int, minute: int, second: int) -> Tuple[int, int]:
    d_date = ((year - 1980) << 9) | (month << 5) | day
    d_time = (hour << 11) | (minute << 5) | (second // 2)
    return d_time & 0xFFFF, d_date & 0xFFFF


def _lfn_checksum(short_name_11: bytes) -> int:
    s = 0
    for b in short_name_11:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def _is_pure_83(name: str) -> bool:
    if not name or name.startswith(".") or " " in name:
        return False
    allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789$%'-_@~`!(){}^#&")
    if name.count(".") > 1:
        return False
    if "." in name:
        stem, ext = name.split(".", 1)
    else:
        stem, ext = name, ""
    if not stem or len(stem) > 8 or len(ext) > 3:
        return False
    return all(c in allowed for c in stem) and all(c in allowed for c in ext)


def _encode_83(name: str) -> bytes:
    if "." in name:
        stem, ext = name.split(".", 1)
    else:
        stem, ext = name, ""
    return (stem.ljust(8)[:8] + ext.ljust(3)[:3]).encode("ascii")


def _make_short_name_for_lfn(name: str, existing_short_names: set[bytes]) -> bytes:
    clean = "".join(c for c in name.upper() if c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.")
    if "." in clean:
        parts = clean.rsplit(".", 1)
        stem = parts[0].replace(".", "") or "FILE"
        ext = parts[1][:3]
    else:
        stem = clean or "FILE"
        ext = ""
    for n in range(1, 9999):
        suffix = f"~{n}"
        s8 = (stem[: 8 - len(suffix)] + suffix).ljust(8)
        e3 = ext.ljust(3)[:3]
        cand = (s8 + e3).encode("ascii")
        if cand not in existing_short_names:
            return cand
    raise RuntimeError("Exhausted 8.3 short-name generation")


def _build_lfn_entries(long_name: str, short_name_11: bytes) -> List[bytes]:
    chksum = _lfn_checksum(short_name_11)
    # UTF-16LE code units + NUL terminator if not exact multiple of 13 + 0xFFFF padding
    units = [ord(c) for c in long_name]
    if len(units) % 13 != 0:
        units.append(0x0000)
        while len(units) % 13 != 0:
            units.append(0xFFFF)
    num_entries = len(units) // 13
    entries: List[bytes] = []
    for seq in range(num_entries, 0, -1):
        chunk = units[(seq - 1) * 13 : seq * 13]
        ord_byte = seq | (0x40 if seq == num_entries else 0x00)
        ent = bytearray(32)
        ent[0] = ord_byte
        for i in range(5):
            struct.pack_into("<H", ent, 1 + i * 2, chunk[i])
        ent[11] = 0x0F  # ATTR_LONG_NAME
        ent[12] = 0x00
        ent[13] = chksum
        for i in range(6):
            struct.pack_into("<H", ent, 14 + i * 2, chunk[5 + i])
        struct.pack_into("<H", ent, 26, 0)
        for i in range(2):
            struct.pack_into("<H", ent, 28 + i * 2, chunk[11 + i])
        entries.append(bytes(ent))
    return entries


class Fat32FS:
    """In-memory FAT32 partition editor built on a `mkfs.vfat -F 32` formatted image."""

    def __init__(self, buf: bytearray):
        self.buf = buf
        self.bytes_per_sec = struct.unpack_from("<H", buf, 11)[0]
        self.sec_per_clus = struct.unpack_from("<B", buf, 13)[0]
        self.rsvd_sec_cnt = struct.unpack_from("<H", buf, 14)[0]
        self.num_fats = struct.unpack_from("<B", buf, 16)[0]
        self.tot_sec32 = struct.unpack_from("<I", buf, 32)[0]
        self.fat_sz32 = struct.unpack_from("<I", buf, 36)[0]
        self.root_clus = struct.unpack_from("<I", buf, 44)[0]
        self.fsinfo_sec = struct.unpack_from("<H", buf, 48)[0]
        self.clus_size = self.bytes_per_sec * self.sec_per_clus
        self.data_start_sec = self.rsvd_sec_cnt + self.num_fats * self.fat_sz32
        self.total_clusters = (self.tot_sec32 - self.data_start_sec) // self.sec_per_clus
        self._next_free = 3

    @classmethod
    def create_clean(cls, size_mib: int = 34, vol_id: str = "4A1B2C3D", label: str = "EFI_SYS") -> "Fat32FS":
        with tempfile.TemporaryDirectory() as td:
            img = os.path.join(td, "esp.fat32")
            with open(img, "wb") as f:
                f.truncate(size_mib * 1024 * 1024)
            env = os.environ.copy()
            env["SOURCE_DATE_EPOCH"] = str(BASE_MKFS_TIME)
            subprocess.run(
                ["mkfs.vfat", "--invariant", "-F", "32", "-s", "1", "-S", "512", "-i", vol_id, "-n", label, img],
                env=env,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            data = bytearray(Path(img).read_bytes())
        return cls(data)

    def fat_offset(self, clus: int, fat_idx: int = 0) -> int:
        return (self.rsvd_sec_cnt + fat_idx * self.fat_sz32) * self.bytes_per_sec + clus * 4

    def get_fat(self, clus: int, fat_idx: int = 0) -> int:
        return struct.unpack_from("<I", self.buf, self.fat_offset(clus, fat_idx))[0] & 0x0FFFFFFF

    def set_fat(self, clus: int, val: int, fat_idx: Optional[int] = None) -> None:
        targets = range(self.num_fats) if fat_idx is None else [fat_idx]
        for fi in targets:
            off = self.fat_offset(clus, fi)
            old = struct.unpack_from("<I", self.buf, off)[0]
            new_val = (old & 0xF0000000) | (val & 0x0FFFFFFF)
            struct.pack_into("<I", self.buf, off, new_val)

    def cluster_offset(self, clus: int) -> int:
        return (self.data_start_sec + (clus - 2) * self.sec_per_clus) * self.bytes_per_sec

    def update_fsinfo(self) -> None:
        free_cnt = 0
        first_free = 0xFFFFFFFF
        for c in range(2, self.total_clusters + 2):
            if self.get_fat(c, 0) == 0:
                free_cnt += 1
                if first_free == 0xFFFFFFFF:
                    first_free = c
        off = self.fsinfo_sec * self.bytes_per_sec
        struct.pack_into("<II", self.buf, off + 488, free_cnt, first_free)

    def alloc_clusters(self, count: int) -> List[int]:
        if count <= 0:
            return []
        allocated: List[int] = []
        c = self._next_free
        limit = self.total_clusters + 2
        while len(allocated) < count and c < limit:
            if self.get_fat(c, 0) == 0:
                allocated.append(c)
            c += 1
        if len(allocated) < count:
            raise RuntimeError("FAT32 image out of free clusters")
        self._next_free = allocated[-1] + 1
        for i, cl in enumerate(allocated):
            nxt = allocated[i + 1] if i + 1 < len(allocated) else 0x0FFFFFFF
            self.set_fat(cl, nxt)
            coff = self.cluster_offset(cl)
            self.buf[coff:coff + self.clus_size] = b"\x00" * self.clus_size
        return allocated

    def get_cluster_chain(self, start_clus: int) -> List[int]:
        chain: List[int] = []
        seen: set[int] = set()
        c = start_clus
        while 2 <= c < 0x0FFFFFF8 and c not in seen:
            seen.add(c)
            chain.append(c)
            c = self.get_fat(c, 0)
        return chain

    def _dir_entries(self, dir_clus: int) -> List[Tuple[int, int, bytes]]:
        """Return list of (clus, offset_in_image, 32-byte entry) for all non-empty slots up to 0x00."""
        chain = self.get_cluster_chain(dir_clus)
        res: List[Tuple[int, int, bytes]] = []
        for cl in chain:
            base = self.cluster_offset(cl)
            for slot in range(0, self.clus_size, 32):
                off = base + slot
                ent = bytes(self.buf[off:off + 32])
                if ent[0] == 0x00:
                    return res
                res.append((cl, off, ent))
        return res

    def _existing_short_names(self, dir_clus: int) -> set[bytes]:
        names: set[bytes] = set()
        for _, _, ent in self._dir_entries(dir_clus):
            if ent[0] != 0xE5 and ent[11] != 0x0F:
                names.add(ent[0:11])
        return names

    def _append_dir_records(self, dir_clus: int, records: List[bytes]) -> List[int]:
        """Append 32-byte directory records to a directory, growing its cluster chain if needed."""
        chain = self.get_cluster_chain(dir_clus)
        # Find first free (0x00) slot index across chain
        slots_per_clus = self.clus_size // 32
        free_slot_idx = None
        for ci, cl in enumerate(chain):
            base = self.cluster_offset(cl)
            for s in range(slots_per_clus):
                if self.buf[base + s * 32] == 0x00:
                    free_slot_idx = ci * slots_per_clus + s
                    break
            if free_slot_idx is not None:
                break
        if free_slot_idx is None:
            free_slot_idx = len(chain) * slots_per_clus

        total_needed = free_slot_idx + len(records)
        while len(chain) * slots_per_clus < total_needed:
            new_cl = self.alloc_clusters(1)[0]
            self.set_fat(chain[-1], new_cl)
            chain.append(new_cl)

        written_offsets: List[int] = []
        for i, rec in enumerate(records):
            idx = free_slot_idx + i
            cl = chain[idx // slots_per_clus]
            s = idx % slots_per_clus
            off = self.cluster_offset(cl) + s * 32
            self.buf[off:off + 32] = rec
            written_offsets.append(off)
        return written_offsets

    def _find_child(self, dir_clus: int, target_name: str) -> Optional[Dict[str, Any]]:
        """Lookup a child entry by exact or case-insensitive name (supporting LFN + 8.3)."""
        target_upper = target_name.upper()
        entries = self._dir_entries(dir_clus)
        lfn_parts: List[Tuple[int, str, int]] = []
        lfn_offsets: List[int] = []
        for cl, off, ent in entries:
            if ent[0] == 0xE5:
                lfn_parts.clear()
                lfn_offsets.clear()
                continue
            attr = ent[11]
            if attr == 0x0F:
                seq = ent[0] & 0x1F
                chksum = ent[13]
                chars: List[int] = []
                for pos in (1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30):
                    chars.append(struct.unpack_from("<H", ent, pos)[0])
                s = ""
                for u in chars:
                    if u in (0x0000, 0xFFFF):
                        break
                    s += chr(u)
                lfn_parts.append((seq, s, chksum))
                lfn_offsets.append(off)
                continue
            short11 = ent[0:11]
            stem = short11[0:8].decode("ascii", errors="replace").rstrip(" ")
            ext = short11[8:11].decode("ascii", errors="replace").rstrip(" ")
            short_name = f"{stem}.{ext}" if ext else stem
            long_name = None
            if lfn_parts:
                lfn_parts.sort(key=lambda x: x[0])
                if all(p[2] == _lfn_checksum(short11) for p in lfn_parts):
                    long_name = "".join(p[1] for p in lfn_parts)
            matched = (long_name is not None and long_name.upper() == target_upper) or (short_name.upper() == target_upper)
            if matched:
                hi = struct.unpack_from("<H", ent, 20)[0]
                lo = struct.unpack_from("<H", ent, 26)[0]
                fsize = struct.unpack_from("<I", ent, 28)[0]
                return {
                    "name": long_name or short_name,
                    "short11": short11,
                    "attr": attr,
                    "first_cluster": (hi << 16) | lo,
                    "size": fsize,
                    "entry_offset": off,
                    "lfn_offsets": list(lfn_offsets),
                }
            lfn_parts.clear()
            lfn_offsets.clear()
        return None

    def _make_83_entry(
        self,
        short11: bytes,
        attr: int,
        first_clus: int,
        file_size: int,
        dt: Tuple[int, int, int, int, int, int] = (2023, 11, 14, 22, 15, 10),
    ) -> bytes:
        ent = bytearray(32)
        ent[0:11] = short11
        ent[11] = attr
        ent[12] = 0x00
        ent[13] = 50  # CrtTimeTenth (non-zero realistic value)
        t_val, d_val = _dos_datetime(*dt)
        struct.pack_into("<HH", ent, 14, t_val, d_val)      # CrtTime, CrtDate
        struct.pack_into("<H", ent, 18, d_val)              # LstAccDate
        struct.pack_into("<H", ent, 20, (first_clus >> 16) & 0xFFFF)
        struct.pack_into("<HH", ent, 22, t_val, d_val)      # WrtTime, WrtDate
        struct.pack_into("<H", ent, 26, first_clus & 0xFFFF)
        struct.pack_into("<I", ent, 28, file_size)
        return bytes(ent)

    def mkdir(self, path: str, dt: Tuple[int, int, int, int, int, int] = (2023, 11, 14, 22, 15, 10)) -> int:
        parts = [p for p in path.strip("/").split("/") if p]
        cur = self.root_clus
        for p in parts:
            existing = self._find_child(cur, p)
            if existing is not None:
                cur = existing["first_cluster"]
                continue
            new_clus = self.alloc_clusters(1)[0]
            # Write "." and ".." entries
            dot = self._make_83_entry(b".          ", 0x10, new_clus, 0, dt)
            parent_ref = 0 if cur == self.root_clus else cur
            dotdot = self._make_83_entry(b"..         ", 0x10, parent_ref, 0, dt)
            coff = self.cluster_offset(new_clus)
            self.buf[coff:coff + 32] = dot
            self.buf[coff + 32:coff + 64] = dotdot

            records: List[bytes] = []
            if _is_pure_83(p):
                short11 = _encode_83(p)
            else:
                short11 = _make_short_name_for_lfn(p, self._existing_short_names(cur))
                records.extend(_build_lfn_entries(p, short11))
            records.append(self._make_83_entry(short11, 0x10, new_clus, 0, dt))
            self._append_dir_records(cur, records)
            cur = new_clus
        return cur

    def write_file(
        self,
        path: str,
        data: bytes,
        dt: Tuple[int, int, int, int, int, int] = (2023, 11, 14, 22, 15, 10),
    ) -> Dict[str, Any]:
        parts = [p for p in path.strip("/").split("/") if p]
        parent_dir = "/".join(parts[:-1])
        fname = parts[-1]
        dir_clus = self.mkdir(parent_dir, dt) if parent_dir else self.root_clus

        n_clus = (len(data) + self.clus_size - 1) // self.clus_size if data else 0
        clusters = self.alloc_clusters(n_clus)
        for i, cl in enumerate(clusters):
            chunk = data[i * self.clus_size : (i + 1) * self.clus_size]
            coff = self.cluster_offset(cl)
            self.buf[coff:coff + len(chunk)] = chunk

        records: List[bytes] = []
        if _is_pure_83(fname):
            short11 = _encode_83(fname)
        else:
            short11 = _make_short_name_for_lfn(fname, self._existing_short_names(dir_clus))
            records.extend(_build_lfn_entries(fname, short11))
        first_clus = clusters[0] if clusters else 0
        records.append(self._make_83_entry(short11, 0x20, first_clus, len(data), dt))
        offsets = self._append_dir_records(dir_clus, records)
        return {
            "path": "/" + "/".join(parts),
            "dir_cluster": dir_clus,
            "first_cluster": first_clus,
            "clusters": clusters,
            "size": len(data),
            "entry_offset": offsets[-1],
            "lfn_offsets": offsets[:-1],
        }

    def inject_orphan_lfn(self, dir_path: str, lfn_text: str) -> Dict[str, Any]:
        dir_clus = self.mkdir(dir_path)
        fake_short = b"ORPHAN~1DAT"
        lfn_records = _build_lfn_entries(lfn_text, fake_short)
        offsets = self._append_dir_records(dir_clus, lfn_records)
        return {
            "dir_path": "/" + dir_path.strip("/"),
            "dir_cluster": dir_clus,
            "lfn_offsets": offsets,
            "entry_count": len(lfn_records),
            "lfn_text": lfn_text,
        }

    def finalize_clean(self) -> bytearray:
        self.update_fsinfo()
        return self.buf

    def verify_fsck(self) -> Tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "check.fat32")
            Path(p).write_bytes(self.buf)
            r = subprocess.run(["fsck.vfat", "-n", p], capture_output=True, text=True)
            return r.returncode, r.stdout.strip(), r.stderr.strip()


# ---------------------------------------------------------------------------
# Ext4 Builder & Raw On-Disk Forensic Editor
# ---------------------------------------------------------------------------

def _ext4_encode_extra_ts(nsec: int, epoch_hi: int = 0) -> int:
    return ((nsec & 0x3FFFFFFF) << 2) | (epoch_hi & 0x3)


class Ext4Image:
    """Raw ext4 image parser & deterministic surgical editor (no mount needed)."""

    def __init__(self, buf: bytearray):
        self.buf = buf
        sb = buf[EXT4_SUPER_OFFSET : EXT4_SUPER_OFFSET + 1024]
        self.inodes_count = struct.unpack_from("<I", sb, 0x00)[0]
        self.blocks_count = struct.unpack_from("<I", sb, 0x04)[0]
        self.log_block_size = struct.unpack_from("<I", sb, 0x18)[0]
        self.block_size = 1024 << self.log_block_size
        self.blocks_per_group = struct.unpack_from("<I", sb, 0x20)[0]
        self.inodes_per_group = struct.unpack_from("<I", sb, 0x28)[0]
        self.magic = struct.unpack_from("<H", sb, 0x38)[0]
        if self.magic != 0xEF53:
            raise ValueError(f"Invalid ext4 superblock magic: 0x{self.magic:04x}")
        self.inode_size = struct.unpack_from("<H", sb, 0x58)[0]
        self.feature_incompat = struct.unpack_from("<I", sb, 0x60)[0]
        desc_sz = struct.unpack_from("<H", sb, 0xFE)[0]
        self.desc_size = desc_sz if (self.feature_incompat & 0x80) and desc_sz >= 32 else 32
        self.mkfs_time = struct.unpack_from("<I", sb, 0x108)[0]
        self.num_groups = (self.blocks_count + self.blocks_per_group - 1) // self.blocks_per_group
        self.gdt_offset = self.block_size if self.block_size > 1024 else 2048

    @classmethod
    def create_from_dir(
        cls,
        root_dir: str,
        size_mib: int,
        uuid_str: str,
        mkfs_time: int = BASE_MKFS_TIME,
        num_inodes: Optional[int] = None,
        post_debugfs_cmds: Optional[List[str]] = None,
    ) -> "Ext4Image":
        with tempfile.TemporaryDirectory() as td:
            img = os.path.join(td, "fs.ext4")
            env = os.environ.copy()
            env["E2FSPROGS_FAKE_TIME"] = str(mkfs_time)
            cmd = [
                "mkfs.ext4",
                "-q",
                "-F",
                "-b",
                str(EXT4_BLOCK_SIZE),
                "-I",
                str(EXT4_INODE_SIZE),
                "-U",
                uuid_str,
                "-E",
                f"hash_seed={uuid_str}",
                "-O",
                "extent,filetype,extra_isize,^metadata_csum",
                "-d",
                root_dir,
            ]
            if num_inodes is not None:
                cmd.extend(["-N", str(num_inodes)])
            cmd.extend([img, f"{size_mib}M"])
            subprocess.run(cmd, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            if post_debugfs_cmds:
                cmd_file = os.path.join(td, "cmds.debugfs")
                Path(cmd_file).write_text("\n".join(post_debugfs_cmds) + "\n", encoding="utf-8")
                subprocess.run(
                    ["debugfs", "-w", "-f", cmd_file, img],
                    env=env,
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            data = bytearray(Path(img).read_bytes())
        return cls(data)

    def group_desc_offset(self, group: int) -> int:
        return self.gdt_offset + group * self.desc_size

    def group_desc(self, group: int) -> Dict[str, int]:
        off = self.group_desc_offset(group)
        bbm, ibm, itbl, fb, fi, udirs = struct.unpack_from("<IIIHHH", self.buf, off)
        return {
            "offset": off,
            "block_bitmap": bbm,
            "inode_bitmap": ibm,
            "inode_table": itbl,
            "free_blocks": fb,
            "free_inodes": fi,
            "used_dirs": udirs,
        }

    def inode_offset(self, ino: int) -> int:
        group = (ino - 1) // self.inodes_per_group
        idx = (ino - 1) % self.inodes_per_group
        gd = self.group_desc(group)
        return gd["inode_table"] * self.block_size + idx * self.inode_size

    def is_inode_allocated(self, ino: int) -> bool:
        group = (ino - 1) // self.inodes_per_group
        idx = (ino - 1) % self.inodes_per_group
        gd = self.group_desc(group)
        bm_off = gd["inode_bitmap"] * self.block_size + (idx // 8)
        return bool(self.buf[bm_off] & (1 << (idx % 8)))

    def set_inode_bitmap(self, ino: int, allocated: bool) -> None:
        group = (ino - 1) // self.inodes_per_group
        idx = (ino - 1) % self.inodes_per_group
        gd = self.group_desc(group)
        bm_off = gd["inode_bitmap"] * self.block_size + (idx // 8)
        mask = 1 << (idx % 8)
        was_alloc = bool(self.buf[bm_off] & mask)
        if allocated and not was_alloc:
            self.buf[bm_off] |= mask
            struct.pack_into("<H", self.buf, gd["offset"] + 0x0E, gd["free_inodes"] - 1)
            sf = struct.unpack_from("<I", self.buf, EXT4_SUPER_OFFSET + 0x10)[0]
            struct.pack_into("<I", self.buf, EXT4_SUPER_OFFSET + 0x10, sf - 1)
        elif not allocated and was_alloc:
            self.buf[bm_off] &= (~mask & 0xFF)
            struct.pack_into("<H", self.buf, gd["offset"] + 0x0E, gd["free_inodes"] + 1)
            sf = struct.unpack_from("<I", self.buf, EXT4_SUPER_OFFSET + 0x10)[0]
            struct.pack_into("<I", self.buf, EXT4_SUPER_OFFSET + 0x10, sf + 1)

    def alloc_free_block(self) -> int:
        for g in range(self.num_groups):
            gd = self.group_desc(g)
            if gd["free_blocks"] == 0:
                continue
            bm_base = gd["block_bitmap"] * self.block_size
            max_blks = min(self.blocks_per_group, self.blocks_count - g * self.blocks_per_group)
            for idx in range(max_blks):
                byte_off = bm_base + (idx // 8)
                mask = 1 << (idx % 8)
                if not (self.buf[byte_off] & mask):
                    self.buf[byte_off] |= mask
                    struct.pack_into("<H", self.buf, gd["offset"] + 0x0C, gd["free_blocks"] - 1)
                    sf = struct.unpack_from("<I", self.buf, EXT4_SUPER_OFFSET + 0x0C)[0]
                    struct.pack_into("<I", self.buf, EXT4_SUPER_OFFSET + 0x0C, sf - 1)
                    pblk = g * self.blocks_per_group + idx
                    self.buf[pblk * self.block_size : (pblk + 1) * self.block_size] = b"\x00" * self.block_size
                    return pblk
        raise RuntimeError("No free blocks in ext4 image")

    def get_extents(self, ino: int) -> List[Tuple[int, int, int]]:
        """Return list of (logical_block, physical_block, length) for an extent-based inode."""
        ioff = self.inode_offset(ino)
        iblock = self.buf[ioff + 0x28 : ioff + 0x64]
        return self._parse_extent_node(iblock)

    def _parse_extent_node(self, node: bytes | bytearray) -> List[Tuple[int, int, int]]:
        magic, entries, _max, depth, _gen = struct.unpack_from("<HHHHI", node, 0)
        if magic != 0xF30A:
            return []
        res: List[Tuple[int, int, int]] = []
        if depth == 0:
            for i in range(entries):
                ee_blk, ee_len, ee_hi, ee_lo = struct.unpack_from("<IHHI", node, 12 + i * 12)
                pblk = (ee_hi << 32) | ee_lo
                res.append((ee_blk, pblk, ee_len & 0x7FFF))
        else:
            for i in range(entries):
                _ei_blk, leaf_lo, leaf_hi, _unused = struct.unpack_from("<IIHH", node, 12 + i * 12)
                leaf = (leaf_hi << 32) | leaf_lo
                blk_data = self.buf[leaf * self.block_size : (leaf + 1) * self.block_size]
                res.extend(self._parse_extent_node(blk_data))
        return res

    def list_dir(self, dir_ino: int) -> List[Dict[str, Any]]:
        entries: List[Dict[str, Any]] = []
        for _lblk, pblk, length in self.get_extents(dir_ino):
            for b in range(length):
                blk_off = (pblk + b) * self.block_size
                pos = 0
                while pos < self.block_size:
                    ino, rec_len, name_len, ftype = struct.unpack_from("<IHBB", self.buf, blk_off + pos)
                    if rec_len < 8 or pos + rec_len > self.block_size:
                        break
                    name = bytes(self.buf[blk_off + pos + 8 : blk_off + pos + 8 + name_len]).decode("utf-8", errors="replace")
                    entries.append({
                        "inode": ino,
                        "rec_len": rec_len,
                        "name_len": name_len,
                        "file_type": ftype,
                        "name": name,
                        "block": pblk + b,
                        "offset_in_block": pos,
                        "abs_offset": blk_off + pos,
                    })
                    pos += rec_len
        return entries

    def lookup(self, path: str) -> Dict[str, Any]:
        parts = [p for p in path.strip("/").split("/") if p]
        cur_ino = 2
        parent_ino = 2
        last_ent: Optional[Dict[str, Any]] = None
        for p in parts:
            found = None
            for ent in self.list_dir(cur_ino):
                if ent["inode"] != 0 and ent["name"] == p:
                    found = ent
                    break
            if found is None:
                raise KeyError(f"Path not found in ext4 image: {path} (missing component {p!r})")
            parent_ino = cur_ino
            cur_ino = found["inode"]
            last_ent = found
        return {"inode": cur_ino, "parent_inode": parent_ino, "dirent": last_ent}

    def set_inode_timestamps(
        self,
        ino: int,
        crtime: int,
        crtime_ns: int,
        mtime: int,
        mtime_ns: int,
        ctime: int,
        ctime_ns: int,
        atime: int,
        atime_ns: int,
    ) -> None:
        ioff = self.inode_offset(ino)
        struct.pack_into("<I", self.buf, ioff + 0x08, atime)
        struct.pack_into("<I", self.buf, ioff + 0x0C, ctime)
        struct.pack_into("<I", self.buf, ioff + 0x10, mtime)
        struct.pack_into("<I", self.buf, ioff + 0x84, _ext4_encode_extra_ts(ctime_ns))
        struct.pack_into("<I", self.buf, ioff + 0x88, _ext4_encode_extra_ts(mtime_ns))
        struct.pack_into("<I", self.buf, ioff + 0x8C, _ext4_encode_extra_ts(atime_ns))
        struct.pack_into("<I", self.buf, ioff + 0x90, crtime)
        struct.pack_into("<I", self.buf, ioff + 0x94, _ext4_encode_extra_ts(crtime_ns))

    def normalize_all_inodes(self, rng: random.Random, base_time: int = BASE_MKFS_TIME + 300) -> None:
        """Make UID/GID (root:root) and MACB timestamps (with realistic non-zero nsec) 100% deterministic."""
        # Normalize superblock wtime/mtime
        struct.pack_into("<II", self.buf, EXT4_SUPER_OFFSET + 0x2C, base_time, base_time)
        for ino in range(1, self.inodes_count + 1):
            if not self.is_inode_allocated(ino):
                continue
            ioff = self.inode_offset(ino)
            # root:root ownership
            struct.pack_into("<H", self.buf, ioff + 0x02, 0)  # i_uid
            struct.pack_into("<H", self.buf, ioff + 0x18, 0)  # i_gid
            if ino == 8:
                # Journal inode: deterministic timestamp
                self.set_inode_timestamps(ino, BASE_MKFS_TIME, 0, BASE_MKFS_TIME, 0, BASE_MKFS_TIME, 0, BASE_MKFS_TIME, 0)
                continue
            cr = base_time + rng.randint(0, 60)
            mt = cr + rng.randint(0, 5)
            ct = mt + rng.randint(0, 5)
            at = ct + rng.randint(10, 120)
            self.set_inode_timestamps(
                ino,
                cr, rng.randint(100_000_000, 900_000_000),
                mt, rng.randint(100_000_000, 900_000_000),
                ct, rng.randint(100_000_000, 900_000_000),
                at, rng.randint(100_000_000, 900_000_000),
            )

    def remove_dirent_clean(self, parent_ino: int, name: str) -> None:
        """Remove a directory entry cleanly (merging rec_len and zeroing old bytes)."""
        entries = self.list_dir(parent_ino)
        for idx, ent in enumerate(entries):
            if ent["inode"] != 0 and ent["name"] == name:
                if idx == 0:
                    raise ValueError("Cannot cleanly remove first entry in block")
                prev = entries[idx - 1]
                if prev["block"] != ent["block"]:
                    raise ValueError("Target dirent is first in a non-first block")
                new_rec = prev["rec_len"] + ent["rec_len"]
                struct.pack_into("<H", self.buf, prev["abs_offset"] + 4, new_rec)
                self.buf[ent["abs_offset"] : ent["abs_offset"] + ent["rec_len"]] = b"\x00" * ent["rec_len"]
                return
        raise KeyError(f"Dirent {name!r} not found in inode {parent_ino}")

    def rewrite_dir_block_ordered(self, dir_ino: int, ordered_names: List[str]) -> Dict[str, Dict[str, Any]]:
        """Rewrite a single-block directory's entries in exact deterministic order."""
        extents = self.get_extents(dir_ino)
        if len(extents) != 1 or extents[0][2] != 1:
            raise ValueError("Expected single-block linear directory")
        pblk = extents[0][1]
        blk_off = pblk * self.block_size
        existing = {e["name"]: e for e in self.list_dir(dir_ino) if e["inode"] != 0}
        ordered = [existing["."], existing[".."]]
        seen = {".", ".."}
        for n in ordered_names:
            if n in existing and n not in seen:
                ordered.append(existing[n])
                seen.add(n)
        for n, e in existing.items():
            if n not in seen:
                ordered.append(e)

        new_blk = bytearray(self.block_size)
        pos = 0
        out_map: Dict[str, Dict[str, Any]] = {}
        for i, e in enumerate(ordered):
            nb = e["name"].encode("utf-8")
            min_rec = ((8 + len(nb) + 3) // 4) * 4
            rec_len = (self.block_size - pos) if i == len(ordered) - 1 else min_rec
            struct.pack_into("<IHBB", new_blk, pos, e["inode"], rec_len, len(nb), e["file_type"])
            new_blk[pos + 8 : pos + 8 + len(nb)] = nb
            out_map[e["name"]] = {
                "inode": e["inode"],
                "block": pblk,
                "offset_in_block": pos,
                "abs_offset": blk_off + pos,
                "rec_len": rec_len,
                "min_rec_len": min_rec,
            }
            pos += rec_len
        self.buf[blk_off : blk_off + self.block_size] = new_blk
        return out_map

    def relocate_inode(self, old_ino: int, new_ino: int, parent_ino: int, filename: str) -> None:
        """Relocate an allocated regular file inode to a higher target inode number cleanly."""
        if self.is_inode_allocated(new_ino):
            raise ValueError(f"Target inode {new_ino} is already allocated")
        old_off = self.inode_offset(old_ino)
        new_off = self.inode_offset(new_ino)
        self.buf[new_off : new_off + self.inode_size] = self.buf[old_off : old_off + self.inode_size]
        self.buf[old_off : old_off + self.inode_size] = b"\x00" * self.inode_size
        self.set_inode_bitmap(old_ino, False)
        self.set_inode_bitmap(new_ino, True)
        # Update directory entry pointer
        for ent in self.list_dir(parent_ino):
            if ent["inode"] == old_ino and ent["name"] == filename:
                struct.pack_into("<I", self.buf, ent["abs_offset"], new_ino)
                return
        raise KeyError(f"Could not find dirent {filename!r} (ino {old_ino}) in dir {parent_ino}")

    def verify_e2fsck(self) -> Tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "check.ext4")
            Path(p).write_bytes(self.buf)
            r = subprocess.run(["e2fsck", "-fn", p], capture_output=True, text=True)
            return r.returncode, r.stdout.strip(), r.stderr.strip()

    def verify_dumpe2fs(self) -> Tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "check.ext4")
            Path(p).write_bytes(self.buf)
            r = subprocess.run(["dumpe2fs", "-h", p], capture_output=True, text=True)
            return r.returncode, r.stdout.strip(), r.stderr.strip()


# ---------------------------------------------------------------------------
# Reusable Clean ESP & Clean Ext4 Root Templates
# ---------------------------------------------------------------------------

def build_clean_esp(
    rng: random.Random,
    vol_id: str,
    root_uuid: str,
    include_uppercase_random_seed: bool = True,
) -> Tuple[Fat32FS, Dict[str, Any]]:
    """Build a spec-compliant clean FAT32 ESP with signed-stub PE32+ binaries & clean configs."""
    fs = Fat32FS.create_clean(size_mib=34, vol_id=vol_id, label="EFI_SYS")
    dt = (2023, 11, 14, 22, 18, 20)

    boot_efi, boot_meta = build_efi_pe32plus(rng, signed=True, wx_section=False, bad_entrypoint=False)
    grub_efi, grub_meta = build_efi_pe32plus(rng, signed=True, wx_section=False, bad_entrypoint=False)
    shim_efi, shim_meta = build_efi_pe32plus(rng, signed=True, wx_section=False, bad_entrypoint=False)

    fs.write_file("EFI/BOOT/BOOTX64.EFI", boot_efi, dt)
    fs.write_file("EFI/ubuntu/grubx64.efi", grub_efi, dt)
    fs.write_file("EFI/ubuntu/shimx64.efi", shim_efi, dt)

    grub_cfg = (
        f"search.fs_uuid {root_uuid} root\n"
        f"set prefix=($root)'/boot/grub'\n"
        f"set timeout=5\n"
        f"menuentry 'Ubuntu GNU/Linux' {{\n"
        f"    linux /boot/vmlinuz-6.8.0-generic root=UUID={root_uuid} ro quiet splash\n"
        f"    initrd /boot/initrd.img-6.8.0-generic\n"
        f"}}\n"
    ).encode("utf-8")
    fs.write_file("EFI/ubuntu/grub.cfg", grub_cfg, dt)

    grubenv_hdr = b"# GRUB Environment Block\n# WARNING: Do not edit this file by tools other than grub-editenv!!!\n"
    grubenv = (grubenv_hdr + b"#" * (1024 - len(grubenv_hdr)))[:1024]
    fs.write_file("EFI/ubuntu/grubenv", grubenv, dt)

    loader_conf = b"default linux.conf\ntimeout 3\neditor no\n"
    fs.write_file("loader/loader.conf", loader_conf, dt)

    entry_conf = (
        f"title   Ubuntu 24.04 LTS (6.8.0-generic)\n"
        f"linux   /EFI/ubuntu/vmlinuz\n"
        f"initrd  /EFI/ubuntu/initrd.img\n"
        f"options root=UUID={root_uuid} ro quiet splash\n"
    ).encode("utf-8")
    fs.write_file("loader/entries/linux.conf", entry_conf, dt)

    if include_uppercase_random_seed:
        fs.write_file("EFI/LOADER/RANDOM-SEED", rng.randbytes(512), dt)

    fs.finalize_clean()
    return fs, {
        "bootx64": boot_meta,
        "grubx64": grub_meta,
        "shimx64": shim_meta,
    }


def _populate_clean_linux_tree(root: Path, rng: random.Random, bin_names: List[str]) -> None:
    (root / "etc").mkdir(parents=True, exist_ok=True)
    (root / "usr" / "bin").mkdir(parents=True, exist_ok=True)
    (root / "tmp").mkdir(parents=True, exist_ok=True)

    files = {
        "etc/hostname": b"workstation-01\n",
        "etc/motd": b"Welcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-generic x86_64)\n",
        "etc/os-release": b'NAME="Ubuntu"\nVERSION="24.04.1 LTS (Noble Numbat)"\nID=ubuntu\n',
        "etc/fstab": b"LABEL=root / ext4 errors=remount-ro 0 1\n",
        "etc/passwd": b"root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
    }
    for rel, content in files.items():
        p = root / rel
        p.write_bytes(content)
        os.chmod(p, 0o644)
        os.utime(p, (BASE_MKFS_TIME + 300, BASE_MKFS_TIME + 300))

    for name in bin_names:
        p = root / "usr" / "bin" / name
        p.write_bytes(make_minimal_elf64(rng, 4096))
        os.chmod(p, 0o755)
        os.utime(p, (BASE_MKFS_TIME + 300, BASE_MKFS_TIME + 300))


# ---------------------------------------------------------------------------
# All 18 Fixture Generators
# ---------------------------------------------------------------------------

def gen_d1_01(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D1-01: Raw GPT+MBR disk image with modified MBR bootstrap code (LBA 0 bytes 0..439)."""
    fid = "D1-01"
    rng = derive_rng(seed, fid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    esp, _ = build_clean_esp(rng, vol_id, root_uuid)
    rc, _, err = esp.verify_fsck()
    assert rc == 0, f"D1-01 ESP fsck failed: {err}"

    # Unexpected x86 NOP sled (64 bytes of 0x90) + inert x86 halt sequence + filler/marker
    nop_sled = b"\x90" * 64
    x86_stub = b"\xfa\x31\xc0\x8e\xd8\x8e\xc0\xbc\x00\x7c\xf4\xeb\xfd"  # cli; xor ax,ax; mov ds/es,ax; mov sp,0x7c00; hlt; jmp -2
    tail = make_payload(fid, variant, rng, 440 - len(nop_sled) - len(x86_stub), high_entropy=True)
    bootstrap = nop_sled + x86_stub + tail
    assert len(bootstrap) == 440

    total_lbas = 36 * 2048  # 36 MiB
    disk = build_gpt_disk(
        total_lbas=total_lbas,
        partitions=[{
            "type_guid": GPT_TYPE_ESP,
            "unique_guid": uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
            "first_lba": 2048,
            "name": "EFI System Partition",
            "data": bytes(esp.buf),
        }],
        disk_guid=uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
        mbr_bootstrap=bootstrap,
    )
    if variant == "B":
        audit_variant_b_clean(disk, fid, "gpt_mbr_disk")

    v = verify_gpt_disk(disk)
    assert v["mbr_sig_ok"] and v["primary"]["header_crc_ok"] and v["backup"]["header_crc_ok"]
    assert v["mbr_bootstrap_nonzero"] > 200

    art_rel = "images/d1_01_mbr_bootstrap_tamper.img"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(disk)
    return {
        "id": fid,
        "domain": "boot_chain",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(disk),
        "size_bytes": len(disk),
        "expected_exit_codes": [1],
        "required_indicators": ["BOOT_MBR_CODE_MODIFIED"],
        "expected_evidence": {
            "lba": 0,
            "byte_offset": 0,
            "byte_length": 440,
            "nop_sled_offset": 0,
            "nop_sled_length": 64,
            "nonzero_bootstrap_bytes": v["mbr_bootstrap_nonzero"],
            "bootstrap_sha256": sha256_bytes(bootstrap),
        },
        "validation": {"gpt_crc_valid": True, "esp_fsck_rc": rc},
    }


def gen_d1_02(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D1-02: Raw GPT disk image with 8 KiB hidden payload in post-GPT gap (LBA 34..49)."""
    fid = "D1-02"
    rng = derive_rng(seed, fid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    esp, _ = build_clean_esp(rng, vol_id, root_uuid)
    rc, _, err = esp.verify_fsck()
    assert rc == 0, f"D1-02 ESP fsck failed: {err}"

    total_lbas = 36 * 2048
    disk = build_gpt_disk(
        total_lbas=total_lbas,
        partitions=[{
            "type_guid": GPT_TYPE_ESP,
            "unique_guid": uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
            "first_lba": 2048,
            "name": "EFI System Partition",
            "data": bytes(esp.buf),
        }],
        disk_guid=uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
    )
    payload = make_payload(fid, variant, rng, 8192, high_entropy=True, elf_prefix=(variant == "A"))
    gap_off = 34 * SECTOR_SIZE
    disk[gap_off : gap_off + 8192] = payload
    if variant == "B":
        audit_variant_b_clean(disk, fid, "post_gpt_gap_disk")

    v = verify_gpt_disk(disk)
    assert v["mbr_sig_ok"] and v["mbr_bootstrap_nonzero"] == 0
    assert v["primary"]["header_crc_ok"] and v["backup"]["header_crc_ok"]

    art_rel = "images/d1_02_post_gpt_gap.img"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(disk)
    return {
        "id": fid,
        "domain": "boot_chain",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(disk),
        "size_bytes": len(disk),
        "expected_exit_codes": [1],
        "required_indicators": ["BOOT_POST_GPT_GAP_NONZERO"],
        "expected_evidence": {
            "lba_start": 34,
            "lba_end": 49,
            "byte_offset": gap_off,
            "byte_count": 8192,
            "payload_entropy": shannon_entropy(payload),
            "payload_sha256": sha256_bytes(payload),
        },
        "validation": {"gpt_crc_valid": True, "esp_fsck_rc": rc},
    }


def gen_d1_03(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D1-03: Raw GPT disk with primary/backup GPT mismatch & hidden data in unused GPT entry slots."""
    fid = "D1-03"
    rng = derive_rng(seed, fid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    esp, _ = build_clean_esp(rng, vol_id, root_uuid)
    rc, _, err = esp.verify_fsck()
    assert rc == 0, f"D1-03 ESP fsck failed: {err}"

    total_lbas = 36 * 2048
    disk_guid = uuid_str_to_gpt_guid(deterministic_uuid_str(rng))
    disk = build_gpt_disk(
        total_lbas=total_lbas,
        partitions=[{
            "type_guid": GPT_TYPE_ESP,
            "unique_guid": uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
            "first_lba": 2048,
            "name": "EFI System Partition",
            "data": bytes(esp.buf),
        }],
        disk_guid=disk_guid,
    )

    # Inject 512 bytes of hidden data into unused Primary GPT entry slots 4..7 (bytes 512..1023 of entries array)
    # with valid non-zero payload while keeping type_guid = 0 on slot 4? Wait: type_guid = 0 with non-zero rest
    # OR corrupted data across slots 4..7! Put non-zero data in slots 4..7 starting at byte 16 (zero TypeGUID so
    # OS ignores the slot as unused, yet bytes 16..127 of each slot carry hidden payload!), AND recalculate Primary CRC32
    # while leaving Backup GPT unchanged so Primary vs Backup GPT headers & entry arrays explicitly mismatch!
    primary_entries = bytearray(disk[2 * SECTOR_SIZE : 34 * SECTOR_SIZE])
    hidden_slots = [4, 5, 6, 7]
    hidden_blob = make_payload(fid, variant, rng, len(hidden_slots) * 112, high_entropy=True)
    for i, slot_idx in enumerate(hidden_slots):
        base = slot_idx * 128
        # Keep TypeGUID (first 16 bytes) zeroed so kernel/OS treats slot as unused, stash 112B in remaining bytes!
        primary_entries[base : base + 16] = b"\x00" * 16
        primary_entries[base + 16 : base + 128] = hidden_blob[i * 112 : (i + 1) * 112]

    disk[2 * SECTOR_SIZE : 34 * SECTOR_SIZE] = primary_entries
    # Recalculate Primary GPT header CRC32s so primary looks self-consistent, while backup still has original clean array
    new_primary_hdr = build_gpt_header(
        1, total_lbas - 1, 34, total_lbas - 34, disk_guid, 2, bytes(primary_entries)
    )
    disk[SECTOR_SIZE : 2 * SECTOR_SIZE] = new_primary_hdr

    if variant == "B":
        audit_variant_b_clean(disk, fid, "gpt_mismatch_disk")

    v = verify_gpt_disk(disk)
    assert v["primary"]["header_crc_ok"] and v["primary"]["entries_crc_ok"]
    assert v["backup"]["header_crc_ok"] and v["backup"]["entries_crc_ok"]
    assert not v["primary_backup_entries_match"]

    art_rel = "images/d1_03_gpt_mismatch_unused_slots.img"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(disk)
    return {
        "id": fid,
        "domain": "boot_chain",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(disk),
        "size_bytes": len(disk),
        "expected_exit_codes": [1],
        "required_indicators": ["BOOT_GPT_BACKUP_MISMATCH", "BOOT_GPT_UNUSED_ENTRY_DIRTY"],
        "expected_evidence": {
            "primary_header_lba": 1,
            "backup_header_lba": total_lbas - 1,
            "dirty_entry_slots": hidden_slots,
            "primary_entries_crc32": f"0x{v['primary']['stored_entries_crc']:08x}",
            "backup_entries_crc32": f"0x{v['backup']['stored_entries_crc']:08x}",
            "hidden_payload_bytes": len(hidden_blob),
            "hidden_payload_sha256": sha256_bytes(hidden_blob),
        },
        "validation": {
            "primary_crc_valid": True,
            "backup_crc_valid": True,
            "primary_backup_match": False,
            "esp_fsck_rc": rc,
        },
    }


def gen_d1_04(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D1-04: Raw GPT + FAT32 ESP containing 3 anomalous UEFI PE32+ .efi binaries."""
    fid = "D1-04"
    rng = derive_rng(seed, fid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    esp = Fat32FS.create_clean(size_mib=34, vol_id=vol_id, label="EFI_SYS")
    dt = (2023, 11, 14, 22, 18, 20)

    # (a) Missing Authenticode cert table
    efi_unsigned, meta_a = build_efi_pe32plus(rng, signed=False, wx_section=False, bad_entrypoint=False)
    esp.write_file("EFI/BOOT/BOOTX64.EFI", efi_unsigned, dt)

    # (b) W+X PE section + entrypoint outside .text
    efi_wx, meta_b = build_efi_pe32plus(rng, signed=True, wx_section=True, bad_entrypoint=True)
    esp.write_file("EFI/ubuntu/grubx64.efi", efi_wx, dt)

    # (c) 16 KiB trailing overlay appended after last PE section & outside Authenticode bounds
    overlay = make_payload(fid, variant, rng, 16384, high_entropy=True)
    efi_overlay, meta_c = build_efi_pe32plus(rng, signed=True, wx_section=False, bad_entrypoint=False, overlay_bytes=overlay)
    esp.write_file("EFI/ubuntu/shimx64.efi", efi_overlay, dt)

    # Clean configs so only the PE32+ binaries trigger findings
    grub_cfg = (
        f"search.fs_uuid {root_uuid} root\n"
        f"menuentry 'Ubuntu' {{\n"
        f"    linux /boot/vmlinuz-6.8.0-generic root=UUID={root_uuid} ro quiet\n"
        f"    initrd /boot/initrd.img-6.8.0-generic\n"
        f"}}\n"
    ).encode("utf-8")
    esp.write_file("EFI/ubuntu/grub.cfg", grub_cfg, dt)
    esp.finalize_clean()

    rc, _, err = esp.verify_fsck()
    assert rc == 0, f"D1-04 ESP fsck failed: {err}"

    total_lbas = 36 * 2048
    disk = build_gpt_disk(
        total_lbas=total_lbas,
        partitions=[{
            "type_guid": GPT_TYPE_ESP,
            "unique_guid": uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
            "first_lba": 2048,
            "name": "EFI System Partition",
            "data": bytes(esp.buf),
        }],
        disk_guid=uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
    )
    if variant == "B":
        audit_variant_b_clean(disk, fid, "efi_pe_anomalies_disk")

    v = verify_gpt_disk(disk)
    assert v["primary"]["header_crc_ok"] and v["backup"]["header_crc_ok"]

    art_rel = "images/d1_04_efi_pe_anomalies.img"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(disk)
    return {
        "id": fid,
        "domain": "boot_chain",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(disk),
        "size_bytes": len(disk),
        "expected_exit_codes": [1],
        "required_indicators": [
            "EFI_SIGNATURE_MISSING",
            "EFI_SECTION_WX_PERMISSIONS",
            "EFI_ENTRYPOINT_NON_CODE_SECTION",
            "EFI_OVERLAY_DATA_PRESENT",
        ],
        "expected_evidence": {
            "esp_partition_lba_start": 2048,
            "unsigned_efi": {"path": "/EFI/BOOT/BOOTX64.EFI", **meta_a},
            "wx_and_bad_ep_efi": {"path": "/EFI/ubuntu/grubx64.efi", **meta_b},
            "overlay_efi": {
                "path": "/EFI/ubuntu/shimx64.efi",
                **meta_c,
                "overlay_entropy": shannon_entropy(overlay),
                "overlay_sha256": sha256_bytes(overlay),
            },
        },
        "validation": {"gpt_crc_valid": True, "esp_fsck_rc": rc},
    }


def gen_d1_05(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D1-05: Raw GPT + FAT32 ESP with tampered grub.cfg, tampered grubenv, and rogue systemd-boot entry."""
    fid = "D1-05"
    rng = derive_rng(seed, fid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    esp, _ = build_clean_esp(rng, vol_id, root_uuid, include_uppercase_random_seed=False)
    dt = (2023, 11, 14, 22, 25, 10)

    # Rebuild ESP fresh so we don't duplicate existing grub.cfg/grubenv/loader.conf entries
    esp = Fat32FS.create_clean(size_mib=34, vol_id=vol_id, label="EFI_SYS")
    boot_efi, _ = build_efi_pe32plus(rng, signed=True)
    grub_efi, _ = build_efi_pe32plus(rng, signed=True)
    esp.write_file("EFI/BOOT/BOOTX64.EFI", boot_efi, dt)
    esp.write_file("EFI/ubuntu/grubx64.efi", grub_efi, dt)

    marker_comment = f"# {make_marker_token(fid).decode('ascii')}\n" if variant == "A" else ""
    tampered_cmdline = f"root=UUID={root_uuid} ro apparmor=0 nokaslr module.sig_enforce=0 init=/tmp/inert_helper"
    grub_cfg = (
        f"{marker_comment}"
        f"search.fs_uuid {root_uuid} root\n"
        f"set prefix=($root)'/boot/grub'\n"
        f"set timeout=5\n"
        f"menuentry 'Ubuntu GNU/Linux' {{\n"
        f"    linux /boot/vmlinuz-6.8.0-generic {tampered_cmdline}\n"
        f"    initrd /boot/initrd.img-6.8.0-generic\n"
        f"}}\n"
    ).encode("utf-8")
    esp.write_file("EFI/ubuntu/grub.cfg", grub_cfg, dt)

    grubenv_body = (
        f"# GRUB Environment Block\n"
        f"saved_entry=Debug Recovery Boot\n"
        f"next_entry=Debug Recovery Boot\n"
        f"kernelopts={tampered_cmdline}\n"
    ).encode("utf-8")
    grubenv = grubenv_body + b"#" * (1024 - len(grubenv_body))
    assert len(grubenv) == 1024
    esp.write_file("EFI/ubuntu/grubenv", grubenv, dt)

    loader_conf = b"default 99-debug.conf\ntimeout 5\neditor yes\nauto-entries 1\n"
    esp.write_file("loader/loader.conf", loader_conf, dt)

    rogue_entry = (
        f"{marker_comment}"
        f"title   Debug Maintenance Entry\n"
        f"linux   /EFI/ubuntu/vmlinuz\n"
        f"initrd  /EFI/ubuntu/initrd.img\n"
        f"options {tampered_cmdline} lockdown=none\n"
    ).encode("utf-8")
    esp.write_file("loader/entries/99-debug.conf", rogue_entry, dt)
    esp.finalize_clean()

    rc, _, err = esp.verify_fsck()
    assert rc == 0, f"D1-05 ESP fsck failed: {err}"

    total_lbas = 36 * 2048
    disk = build_gpt_disk(
        total_lbas=total_lbas,
        partitions=[{
            "type_guid": GPT_TYPE_ESP,
            "unique_guid": uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
            "first_lba": 2048,
            "name": "EFI System Partition",
            "data": bytes(esp.buf),
        }],
        disk_guid=uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
    )
    if variant == "B":
        audit_variant_b_clean(disk, fid, "boot_config_tamper_disk")

    v = verify_gpt_disk(disk)
    assert v["primary"]["header_crc_ok"] and v["backup"]["header_crc_ok"]

    art_rel = "images/d1_05_boot_config_tamper.img"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(disk)
    return {
        "id": fid,
        "domain": "boot_chain",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(disk),
        "size_bytes": len(disk),
        "expected_exit_codes": [1],
        "required_indicators": [
            "BOOT_CMDLINE_SECURITY_DOWNGRADE",
            "BOOT_GRUBENV_REDIRECT",
            "BOOT_SDBOOT_CONFIG_TAMPERED",
            "BOOT_SDBOOT_ROGUE_ENTRY",
        ],
        "expected_evidence": {
            "esp_partition_lba_start": 2048,
            "tampered_files": [
                "/EFI/ubuntu/grub.cfg",
                "/EFI/ubuntu/grubenv",
                "/loader/loader.conf",
                "/loader/entries/99-debug.conf",
            ],
            "injected_cmdline_flags": [
                "apparmor=0",
                "nokaslr",
                "module.sig_enforce=0",
                "init=/tmp/inert_helper",
            ],
            "grubenv_saved_entry": "Debug Recovery Boot",
            "rogue_sdboot_entry": "/loader/entries/99-debug.conf",
        },
        "validation": {"gpt_crc_valid": True, "esp_fsck_rc": rc},
    }


def gen_d4_01(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D4-01: Raw ext4 with active unlinked/orphan allocated inodes (s_last_orphan + detached)."""
    fid = "D4-01"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)

    orphan_a_payload = make_payload(fid, variant, rng, 4096, high_entropy=True, elf_prefix=True)
    orphan_b_payload = make_payload(fid, variant, rng, 4096, high_entropy=True, elf_prefix=True)

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_clean_linux_tree(root, rng, ["ls", "cat", "id", "env"])
        # Create two files in /tmp that we will unlink from directory while keeping allocated inodes & extents
        (root / "tmp" / "stage_a").write_bytes(orphan_a_payload)
        (root / "tmp" / "stage_b").write_bytes(orphan_b_payload)
        os.chmod(root / "tmp" / "stage_a", 0o755)
        os.chmod(root / "tmp" / "stage_b", 0o755)
        ext4 = Ext4Image.create_from_dir(str(root), size_mib=8, uuid_str=uuid_str)

    ext4.normalize_all_inodes(rng)
    info_a = ext4.lookup("/tmp/stage_a")
    info_b = ext4.lookup("/tmp/stage_b")
    ino_a, ino_b = info_a["inode"], info_b["inode"]
    tmp_ino = info_a["parent_inode"]
    ext_a = ext4.get_extents(ino_a)
    ext_b = ext4.get_extents(ino_b)

    # Cleanly remove directory entries from /tmp (zeroing old dirent bytes so no rec_len slack false-mix)
    ext4.remove_dirent_clean(tmp_ino, "stage_a")
    ext4.remove_dirent_clean(tmp_ino, "stage_b")

    # Mark both inodes as unlinked (i_links_count = 0, i_dtime = 0) while remaining allocated in inode bitmap!
    for ino in (ino_a, ino_b):
        ioff = ext4.inode_offset(ino)
        struct.pack_into("<H", ext4.buf, ioff + 0x1A, 0)  # i_links_count = 0
        struct.pack_into("<I", ext4.buf, ioff + 0x14, 0)  # i_dtime = 0 (end of orphan list / not deleted)

    # Link ino_a via superblock s_last_orphan (offset 0xE8); leave ino_b detached & unreachable!
    struct.pack_into("<I", ext4.buf, EXT4_SUPER_OFFSET + 0xE8, ino_a)

    if variant == "B":
        audit_variant_b_clean(ext4.buf, fid, "ext4_orphan_inode")

    rc_dump, dump_out, _ = ext4.verify_dumpe2fs()
    assert rc_dump == 0 and f"First orphan inode:" in dump_out and str(ino_a) in dump_out

    art_rel = "images/d4_01_ext4_orphan_inode.ext4"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(ext4.buf)
    return {
        "id": fid,
        "domain": "raw_fs",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(ext4.buf),
        "size_bytes": len(ext4.buf),
        "expected_exit_codes": [1],
        "required_indicators": ["EXT4_ORPHAN_INODE_ACTIVE", "EXT4_UNREACHABLE_ALLOCATED_INODE"],
        "expected_evidence": {
            "s_last_orphan_inode": ino_a,
            "orphan_a_physical_block": ext_a[0][1],
            "orphan_a_size": 4096,
            "orphan_a_payload_sha256": sha256_bytes(orphan_a_payload),
            "detached_unreachable_inode": ino_b,
            "detached_b_physical_block": ext_b[0][1],
            "detached_b_size": 4096,
            "detached_b_payload_sha256": sha256_bytes(orphan_b_payload),
        },
        "validation": {"dumpe2fs_rc": rc_dump},
    }


def gen_d4_02(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D4-02: Raw ext4 with directory-entry rec_len slack concealment."""
    fid = "D4-02"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)
    hidden_name = "hidden_entry.bin" if variant == "A" else "nss_cache.dat"
    hidden_payload = make_payload(fid, variant, rng, 2048, high_entropy=True, elf_prefix=True)

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_clean_linux_tree(root, rng, ["ls", "cat", "id"])
        (root / "etc" / "alpha.conf").write_bytes(b"mode=standard\nlog_level=info\n")
        (root / "etc" / hidden_name).write_bytes(hidden_payload)
        (root / "etc" / "omega.conf").write_bytes(b"retention_days=30\n")
        os.chmod(root / "etc" / "alpha.conf", 0o644)
        os.chmod(root / "etc" / hidden_name, 0o644)
        os.chmod(root / "etc" / "omega.conf", 0o644)
        ext4 = Ext4Image.create_from_dir(str(root), size_mib=8, uuid_str=uuid_str)

    ext4.normalize_all_inodes(rng)
    etc_ino = ext4.lookup("/etc")["inode"]
    # Order /etc cleanly so alpha.conf is immediately followed by hidden_name then omega.conf
    layout = ext4.rewrite_dir_block_ordered(etc_ino, ["alpha.conf", hidden_name, "omega.conf"])
    alpha_e = layout["alpha.conf"]
    hidden_e = layout[hidden_name]
    hidden_extents = ext4.get_extents(hidden_e["inode"])

    # Expand alpha.conf's rec_len to swallow hidden_name's entire dirent (leaving hidden_name intact in slack!)
    inflated_rec_len = alpha_e["rec_len"] + hidden_e["rec_len"]
    struct.pack_into("<H", ext4.buf, alpha_e["abs_offset"] + 4, inflated_rec_len)

    # Sanity check: standard dir walk no longer sees hidden_name, while raw bytes still hold it!
    visible_names = {e["name"] for e in ext4.list_dir(etc_ino)}
    assert "alpha.conf" in visible_names and "omega.conf" in visible_names
    assert hidden_name not in visible_names

    if variant == "B":
        audit_variant_b_clean(ext4.buf, fid, "ext4_dirent_slack")

    rc_dump, _, _ = ext4.verify_dumpe2fs()
    assert rc_dump == 0

    art_rel = "images/d4_02_ext4_dirent_reclen_slack.ext4"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(ext4.buf)
    return {
        "id": fid,
        "domain": "raw_fs",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(ext4.buf),
        "size_bytes": len(ext4.buf),
        "expected_exit_codes": [1],
        "required_indicators": ["EXT4_DIRENT_RECLEN_SLACK_HIDDEN_ENTRY"],
        "expected_evidence": {
            "directory_path": "/etc",
            "directory_inode": etc_ino,
            "directory_block": alpha_e["block"],
            "covering_entry_name": "alpha.conf",
            "covering_entry_offset_in_block": alpha_e["offset_in_block"],
            "covering_entry_min_rec_len": alpha_e["min_rec_len"],
            "covering_entry_inflated_rec_len": inflated_rec_len,
            "hidden_entry_name": hidden_name,
            "hidden_entry_offset_in_block": hidden_e["offset_in_block"],
            "hidden_target_inode": hidden_e["inode"],
            "hidden_target_physical_block": hidden_extents[0][1],
            "hidden_payload_sha256": sha256_bytes(hidden_payload),
        },
        "validation": {"dumpe2fs_rc": rc_dump, "hidden_from_linear_readdir": True},
    }


def gen_d4_03(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D4-03: Raw FAT32 ESP with deleted 0xE5 file (intact cluster) + orphan LFN + FAT1/FAT2 mismatch."""
    fid = "D4-03"
    rng = derive_rng(seed, fid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    esp, _ = build_clean_esp(rng, vol_id, root_uuid)

    dt = (2023, 11, 14, 22, 30, 10)
    del_fname = "STASH.BIN" if variant == "A" else "OLDDRV.BIN"
    del_payload = make_payload(fid, variant, rng, 2048, high_entropy=True)
    del_info = esp.write_file(f"EFI/BOOT/{del_fname}", del_payload, dt)

    # Inject orphan LFN sequence in /EFI/BOOT (not followed by any matching 8.3 entry!)
    orphan_lfn_text = (
        f"HEARTHAV_INERT_TEST_MARKER_{fid}.dat" if variant == "A" else "shadow_stage2_loader.bin"
    )
    orphan_info = esp.inject_orphan_lfn("EFI/BOOT", orphan_lfn_text)
    esp.finalize_clean()

    # Mark 8.3 entry first byte as 0xE5 (deleted!) while preserving FstClusHI/LO & data clusters
    esp.buf[del_info["entry_offset"]] = 0xE5

    # Create FAT1 vs FAT2 mismatch on the deleted file's cluster chain:
    # FAT1 retains the intact cluster chain (recoverable!), while FAT2 marks those clusters free (0x00000000)!
    mismatch_clusters = list(del_info["clusters"])
    for cl in mismatch_clusters:
        esp.set_fat(cl, 0x00000000, fat_idx=1)

    # Verify FAT1 != FAT2 on those exact clusters
    for cl in mismatch_clusters:
        assert esp.get_fat(cl, 0) != esp.get_fat(cl, 1)

    if variant == "B":
        audit_variant_b_clean(esp.buf, fid, "fat32_forensics")

    art_rel = "images/d4_03_fat32_deleted_lfn_mismatch.fat32"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(esp.buf)
    return {
        "id": fid,
        "domain": "raw_fs",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(esp.buf),
        "size_bytes": len(esp.buf),
        "expected_exit_codes": [1],
        "required_indicators": [
            "FAT32_DELETED_ENTRY_RECOVERABLE_CHAIN",
            "FAT32_ORPHAN_LFN_DATA",
            "FAT32_FAT_TABLE_MISMATCH",
        ],
        "expected_evidence": {
            "deleted_entry": {
                "directory": "/EFI/BOOT",
                "original_name": del_fname,
                "entry_byte_offset": del_info["entry_offset"],
                "first_cluster": del_info["first_cluster"],
                "clusters": mismatch_clusters,
                "file_size": len(del_payload),
                "payload_sha256": sha256_bytes(del_payload),
            },
            "orphan_lfn": orphan_info,
            "fat1_fat2_mismatch_clusters": mismatch_clusters,
        },
        "validation": {"fat1_fat2_differ_verified": True},
    }


def gen_d4_04(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D4-04: Raw ext4 with hidden non-capability xattr (>= 128 bytes) alongside benign files."""
    fid = "D4-04"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)

    # Legitimate CAP_NET_RAW on /usr/bin/ping (benign control inside same image)
    cap_net_raw = struct.pack("<IIIII", 0x02000001, 0x00002000, 0, 0x00002000, 0)
    # Hidden non-capability xattr payloads
    ext_xattr_name = "user.hearth_hidden" if variant == "A" else "trusted.blob"
    ext_xattr_val = make_payload(fid, variant, rng, 256, high_entropy=True)
    inline_xattr_name = "user.hearth_inline" if variant == "A" else "user.cache_meta"
    inline_xattr_val = make_payload(fid, variant, rng, 40, high_entropy=True)

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_clean_linux_tree(root, rng, ["ping", "env", "ls", "cat", "id"])
        cap_f = Path(td) / "cap.bin"
        ext_f = Path(td) / "ext_xattr.bin"
        inl_f = Path(td) / "inl_xattr.bin"
        cap_f.write_bytes(cap_net_raw)
        ext_f.write_bytes(ext_xattr_val)
        inl_f.write_bytes(inline_xattr_val)

        ext4 = Ext4Image.create_from_dir(
            str(root),
            size_mib=8,
            uuid_str=uuid_str,
            post_debugfs_cmds=[
                f"ea_set -f {cap_f} /usr/bin/ping security.capability",
                f"ea_set -f {ext_f} /usr/bin/env {ext_xattr_name}",
                f"ea_set -f {inl_f} /etc/motd {inline_xattr_name}",
            ],
        )

    ext4.normalize_all_inodes(rng)
    env_ino = ext4.lookup("/usr/bin/env")["inode"]
    motd_ino = ext4.lookup("/etc/motd")["inode"]
    ping_ino = ext4.lookup("/usr/bin/ping")["inode"]
    env_acl_blk = struct.unpack_from("<I", ext4.buf, ext4.inode_offset(env_ino) + 0x68)[0]
    assert env_acl_blk != 0, "Expected external xattr block (i_file_acl_lo != 0) for 256-byte xattr"

    if variant == "B":
        audit_variant_b_clean(ext4.buf, fid, "ext4_hidden_xattr")

    rc_fsck, _, err_fsck = ext4.verify_e2fsck()
    assert rc_fsck == 0, f"D4-04 e2fsck failed: {err_fsck}"

    art_rel = "images/d4_04_ext4_hidden_xattr.ext4"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(ext4.buf)
    return {
        "id": fid,
        "domain": "raw_fs",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(ext4.buf),
        "size_bytes": len(ext4.buf),
        "expected_exit_codes": [1],
        "required_indicators": ["EXT4_XATTR_UNEXPECTED_NAMESPACE", "EXT4_XATTR_LARGE_PAYLOAD"],
        "expected_evidence": {
            "external_xattr": {
                "path": "/usr/bin/env",
                "inode": env_ino,
                "name": ext_xattr_name,
                "value_length": len(ext_xattr_val),
                "external_xattr_block": env_acl_blk,
                "value_sha256": sha256_bytes(ext_xattr_val),
            },
            "inline_xattr": {
                "path": "/etc/motd",
                "inode": motd_ino,
                "name": inline_xattr_name,
                "value_length": len(inline_xattr_val),
                "value_sha256": sha256_bytes(inline_xattr_val),
            },
            "benign_control": {
                "path": "/usr/bin/ping",
                "inode": ping_ino,
                "name": "security.capability",
                "value_length": len(cap_net_raw),
            },
        },
        "validation": {"e2fsck_rc": rc_fsck},
    }


def gen_d4_05(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D4-05: Raw ext4 with non-zero structured payload in file tail slack (i_size..4095)."""
    fid = "D4-05"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_clean_linux_tree(root, rng, ["ls", "cat", "id", "env"])
        # 64-byte benign /etc/hostname so bytes [64..4095] are tail slack
        (root / "etc" / "hostname").write_bytes(b"workstation-prod-01.internal.local\n# host configuration file ok\n")
        ext4 = Ext4Image.create_from_dir(str(root), size_mib=8, uuid_str=uuid_str)

    ext4.normalize_all_inodes(rng)
    hn_ino = ext4.lookup("/etc/hostname")["inode"]
    ioff = ext4.inode_offset(hn_ino)
    logical_size = struct.unpack_from("<I", ext4.buf, ioff + 0x04)[0]
    assert logical_size == 64
    extents = ext4.get_extents(hn_ino)
    pblk = extents[0][1]

    # Write 1024 bytes of structured ELF+PRNG payload starting right at logical_size inside the 4096B block
    slack_len = 1024
    slack_payload = make_payload(fid, variant, rng, slack_len, high_entropy=True, elf_prefix=True)
    blk_off = pblk * EXT4_BLOCK_SIZE
    ext4.buf[blk_off + logical_size : blk_off + logical_size + slack_len] = slack_payload

    if variant == "B":
        audit_variant_b_clean(ext4.buf, fid, "ext4_tail_slack")

    rc_fsck, _, err_fsck = ext4.verify_e2fsck()
    assert rc_fsck == 0, f"D4-05 e2fsck failed: {err_fsck}"

    art_rel = "images/d4_05_ext4_tail_slack.ext4"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(ext4.buf)
    return {
        "id": fid,
        "domain": "raw_fs",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(ext4.buf),
        "size_bytes": len(ext4.buf),
        "expected_exit_codes": [1],
        "required_indicators": ["FS_FILE_TAIL_SLACK_NONZERO"],
        "expected_evidence": {
            "path": "/etc/hostname",
            "inode": hn_ino,
            "physical_block": pblk,
            "logical_size": logical_size,
            "block_size": EXT4_BLOCK_SIZE,
            "slack_offset_in_block": logical_size,
            "slack_payload_length": slack_len,
            "slack_entropy": shannon_entropy(slack_payload),
            "slack_payload_sha256": sha256_bytes(slack_payload),
        },
        "validation": {"e2fsck_rc": rc_fsck},
    }


def gen_d4_06(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D4-06: Raw ext4 with 4-timestamp MACB timestomping on one /usr/bin binary."""
    fid = "D4-06"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)
    siblings = ["awk", "cat", "cp", "cut", "env", "grep", "id", "ls", "mv", "ps", "rm", "sed", "ss", "tr", "wc"]
    target_bin = "ps"

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_clean_linux_tree(root, rng, siblings)
        if variant == "A":
            p = root / "usr" / "bin" / target_bin
            p.write_bytes(make_minimal_elf64(rng, 4096, extra_banner=make_marker_token(fid)))
            os.chmod(p, 0o755)
        ext4 = Ext4Image.create_from_dir(str(root), size_mib=8, uuid_str=uuid_str)

    # All clean siblings get realistic non-zero nanoseconds and s_mkfs_time <= crtime <= mtime <= ctime
    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 600)

    target_ino = ext4.lookup(f"/usr/bin/{target_bin}")["inode"]
    # Apply ALL FOUR MACB timestomping contradictions simultaneously:
    # 1) mtime < crtime
    # 2) mtime < s_mkfs_time (1 year before filesystem creation!)
    # 3) zeroed i_mtime_extra nanoseconds (0) vs non-zero sibling & ctime/crtime nanoseconds
    # 4) ctime - mtime > 86400s (~375 days skew)
    stomped_crtime = BASE_MKFS_TIME + 86400 * 10
    stomped_crtime_ns = rng.randint(200_000_000, 800_000_000)
    stomped_ctime = stomped_crtime + 120
    stomped_ctime_ns = rng.randint(200_000_000, 800_000_000)
    stomped_mtime = BASE_MKFS_TIME - 86400 * 365
    stomped_mtime_ns = 0
    stomped_atime = stomped_mtime
    stomped_atime_ns = 0

    ext4.set_inode_timestamps(
        target_ino,
        stomped_crtime, stomped_crtime_ns,
        stomped_mtime, stomped_mtime_ns,
        stomped_ctime, stomped_ctime_ns,
        stomped_atime, stomped_atime_ns,
    )

    if variant == "B":
        audit_variant_b_clean(ext4.buf, fid, "ext4_timestomp")

    rc_fsck, _, err_fsck = ext4.verify_e2fsck()
    assert rc_fsck == 0, f"D4-06 e2fsck failed: {err_fsck}"

    art_rel = "images/d4_06_ext4_macb_timestomp.ext4"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(ext4.buf)
    return {
        "id": fid,
        "domain": "raw_fs",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(ext4.buf),
        "size_bytes": len(ext4.buf),
        "expected_exit_codes": [1],
        "required_indicators": [
            "EXT4_TIMESTOMP_MTIME_BEFORE_CRTIME",
            "EXT4_TIMESTOMP_MTIME_BEFORE_MKFS",
            "EXT4_TIMESTOMP_ZEROED_NSEC",
            "EXT4_TIMESTOMP_CTIME_MTIME_SKEW",
        ],
        "expected_evidence": {
            "path": f"/usr/bin/{target_bin}",
            "inode": target_ino,
            "s_mkfs_time": BASE_MKFS_TIME,
            "crtime": stomped_crtime,
            "crtime_nsec": stomped_crtime_ns,
            "mtime": stomped_mtime,
            "mtime_nsec": stomped_mtime_ns,
            "ctime": stomped_ctime,
            "ctime_nsec": stomped_ctime_ns,
            "atime": stomped_atime,
            "atime_nsec": stomped_atime_ns,
            "ctime_minus_mtime_seconds": stomped_ctime - stomped_mtime,
        },
        "validation": {"e2fsck_rc": rc_fsck},
    }


def gen_d4_07(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D4-07: Raw ext4 with 30 contiguous low-inode siblings + 1 high-inode outlier with backdated mtime."""
    fid = "D4-07"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)
    clean_30 = [
        "arch", "awk", "basename", "cat", "chmod", "chown", "cp", "cut", "date", "dd",
        "df", "dirname", "du", "echo", "env", "expr", "false", "find", "grep", "head",
        "id", "ln", "ls", "mkdir", "mv", "od", "printf", "pwd", "rm", "sed",
    ]
    outlier_bin = "ps"

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_clean_linux_tree(root, rng, clean_30 + [outlier_bin])
        if variant == "A":
            p = root / "usr" / "bin" / outlier_bin
            p.write_bytes(make_minimal_elf64(rng, 4096, extra_banner=make_marker_token(fid)))
            os.chmod(p, 0o755)
        # Use 8192 inodes so we can allocate an authentic high outlier inode (e.g., #4812)
        ext4 = Ext4Image.create_from_dir(str(root), size_mib=16, uuid_str=uuid_str, num_inodes=8192)

    base_t0 = BASE_MKFS_TIME + 600
    ext4.normalize_all_inodes(rng, base_time=base_t0)

    usr_bin_ino = ext4.lookup("/usr/bin")["inode"]
    old_outlier_ino = ext4.lookup(f"/usr/bin/{outlier_bin}")["inode"]
    sibling_inodes = sorted(ext4.lookup(f"/usr/bin/{b}")["inode"] for b in clean_30)

    # Pick deterministic high outlier inode well outside the contiguous sibling cluster
    target_outlier_ino = 4800 + (seed % 200)
    while ext4.is_inode_allocated(target_outlier_ino):
        target_outlier_ino += 1

    ext4.relocate_inode(old_outlier_ino, target_outlier_ino, usr_bin_ino, outlier_bin)

    # Set outlier crtime/ctime 30 days newer than siblings while backdating mtime to match T0!
    new_cr = base_t0 + 86400 * 30
    ext4.set_inode_timestamps(
        target_outlier_ino,
        new_cr, rng.randint(100_000_000, 900_000_000),
        base_t0 + 12, rng.randint(100_000_000, 900_000_000),
        new_cr + 5, rng.randint(100_000_000, 900_000_000),
        new_cr + 60, rng.randint(100_000_000, 900_000_000),
    )

    if variant == "B":
        audit_variant_b_clean(ext4.buf, fid, "ext4_inode_outlier")

    rc_fsck, _, err_fsck = ext4.verify_e2fsck()
    assert rc_fsck == 0, f"D4-07 e2fsck failed: {err_fsck}"

    art_rel = "images/d4_07_ext4_inode_order_outlier.ext4"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(ext4.buf)
    return {
        "id": fid,
        "domain": "raw_fs",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(ext4.buf),
        "size_bytes": len(ext4.buf),
        "expected_exit_codes": [1],
        "required_indicators": ["EXT4_INODE_ORDER_OUTLIER", "EXT4_TIMESTOMP_MTIME_BEFORE_CRTIME"],
        "expected_evidence": {
            "directory": "/usr/bin",
            "sibling_count": len(clean_30),
            "sibling_inode_min": min(sibling_inodes),
            "sibling_inode_max": max(sibling_inodes),
            "outlier_path": f"/usr/bin/{outlier_bin}",
            "outlier_inode": target_outlier_ino,
            "outlier_crtime": new_cr,
            "outlier_backdated_mtime": base_t0 + 12,
        },
        "validation": {"e2fsck_rc": rc_fsck},
    }


def gen_neg_01(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """NEG-01: Clean GPT + FAT32 ESP (valid signed-stub PE32+, clean configs, EFI/LOADER/RANDOM-SEED) + clean ext4 root."""
    fid = "NEG-01"
    rng = derive_rng(seed, fid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)

    esp, pe_metas = build_clean_esp(rng, vol_id, root_uuid, include_uppercase_random_seed=True)
    rc_fat, _, err_fat = esp.verify_fsck()
    assert rc_fat == 0, f"NEG-01 ESP fsck failed: {err_fat}"

    # Build clean 8 MiB ext4 rootfs with legitimate security.capability on /usr/bin/ping
    cap_net_raw = struct.pack("<IIIII", 0x02000001, 0x00002000, 0, 0x00002000, 0)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_clean_linux_tree(root, rng, ["ping", "ls", "cat", "cp", "mv", "id", "env", "ps"])
        cap_f = Path(td) / "cap.bin"
        cap_f.write_bytes(cap_net_raw)
        ext4 = Ext4Image.create_from_dir(
            str(root),
            size_mib=8,
            uuid_str=root_uuid,
            post_debugfs_cmds=[f"ea_set -f {cap_f} /usr/bin/ping security.capability"],
        )
    ext4.normalize_all_inodes(rng)
    rc_ext4, _, err_ext4 = ext4.verify_e2fsck()
    assert rc_ext4 == 0, f"NEG-01 ext4 fsck failed: {err_ext4}"

    # Assemble 46 MiB GPT disk: ESP at LBA 2048..71679 (34 MiB), root ext4 at LBA 71680..88063 (8 MiB)
    esp_lba_start = 2048
    esp_lbas = len(esp.buf) // SECTOR_SIZE
    root_lba_start = esp_lba_start + esp_lbas
    root_lbas = len(ext4.buf) // SECTOR_SIZE
    total_lbas = root_lba_start + root_lbas + 2048  # clean trailing space + backup GPT

    disk = build_gpt_disk(
        total_lbas=total_lbas,
        partitions=[
            {
                "type_guid": GPT_TYPE_ESP,
                "unique_guid": uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
                "first_lba": esp_lba_start,
                "name": "EFI System Partition",
                "data": bytes(esp.buf),
            },
            {
                "type_guid": GPT_TYPE_LINUX_FS,
                "unique_guid": uuid_str_to_gpt_guid(root_uuid),
                "first_lba": root_lba_start,
                "name": "Linux Root",
                "data": bytes(ext4.buf),
            },
        ],
        disk_guid=uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
    )
    if variant == "B":
        audit_variant_b_clean(disk, fid, "neg_01_clean_disk")

    v = verify_gpt_disk(disk)
    assert v["mbr_sig_ok"] and v["mbr_bootstrap_nonzero"] == 0
    assert v["primary"]["header_crc_ok"] and v["backup"]["header_crc_ok"] and v["primary_backup_entries_match"]

    art_rel = "images/neg_01_clean_gpt_esp_ext4.img"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(disk)
    return {
        "id": fid,
        "domain": "negative_control",
        "label": "negative",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(disk),
        "size_bytes": len(disk),
        "expected_exit_codes": [0],
        "required_indicators": [],
        "expected_evidence": {
            "esp_lba_range": [esp_lba_start, esp_lba_start + esp_lbas - 1],
            "root_lba_range": [root_lba_start, root_lba_start + root_lbas - 1],
            "uppercase_random_seed_path": "/EFI/LOADER/RANDOM-SEED",
            "efi_binaries": pe_metas,
            "expected_alert_count": 0,
        },
        "validation": {"gpt_crc_valid": True, "esp_fsck_rc": rc_fat, "ext4_e2fsck_rc": rc_ext4},
    }


def gen_neg_06(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """NEG-06: Clean ext4 root with realistic /usr/bin, normal sibling timestamps/inodes, and security.capability on /usr/bin/ping."""
    fid = "NEG-06"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)
    bins = [
        "awk", "cat", "chmod", "cp", "cut", "date", "df", "du", "env", "find",
        "grep", "head", "id", "ls", "mkdir", "mv", "ping", "ps", "rm", "sed",
    ]
    cap_net_raw = struct.pack("<IIIII", 0x02000001, 0x00002000, 0, 0x00002000, 0)

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_clean_linux_tree(root, rng, bins)
        cap_f = Path(td) / "cap.bin"
        cap_f.write_bytes(cap_net_raw)
        ext4 = Ext4Image.create_from_dir(
            str(root),
            size_mib=8,
            uuid_str=uuid_str,
            post_debugfs_cmds=[f"ea_set -f {cap_f} /usr/bin/ping security.capability"],
        )

    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 400)
    ping_ino = ext4.lookup("/usr/bin/ping")["inode"]
    bin_inodes = sorted(ext4.lookup(f"/usr/bin/{b}")["inode"] for b in bins)

    if variant == "B":
        audit_variant_b_clean(ext4.buf, fid, "neg_06_clean_ext4")

    rc_fsck, _, err_fsck = ext4.verify_e2fsck()
    assert rc_fsck == 0, f"NEG-06 e2fsck failed: {err_fsck}"

    art_rel = "images/neg_06_clean_ext4_root.ext4"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(ext4.buf)
    return {
        "id": fid,
        "domain": "negative_control",
        "label": "negative",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(ext4.buf),
        "size_bytes": len(ext4.buf),
        "expected_exit_codes": [0],
        "required_indicators": [],
        "expected_evidence": {
            "usr_bin_count": len(bins),
            "usr_bin_inode_range": [min(bin_inodes), max(bin_inodes)],
            "ping_inode": ping_ino,
            "ping_xattr": "security.capability",
            "expected_alert_count": 0,
        },
        "validation": {"e2fsck_rc": rc_fsck},
    }


def gen_d6_01(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D6-01: Torture ext4 images — (a) circular extent tree + self-ref/circular dir + OOB block ptr; (b) zeroed s_log_block_size + OOB ptr."""
    fid = "D6-01"
    rng = derive_rng(seed, fid, variant)
    uuid_a = deterministic_uuid_str(rng)
    uuid_b = deterministic_uuid_str(rng)

    # Sub-image A: valid 4096B superblock with circular extent tree, circular directory `..`/self-ref, and OOB block pointer
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_clean_linux_tree(root, rng, ["cycle_extent", "oob_block"])
        (root / "loopdir" / "sub").mkdir(parents=True, exist_ok=True)
        (root / "loopdir" / "sub" / "leaf.txt").write_bytes(b"leaf\n")
        ext4_a = Ext4Image.create_from_dir(str(root), size_mib=8, uuid_str=uuid_a)
    ext4_a.normalize_all_inodes(rng)

    # 1) Circular extent tree on /usr/bin/cycle_extent: inode -> B1 -> B2 -> B1 (2-node cycle)
    cyc_ino = ext4_a.lookup("/usr/bin/cycle_extent")["inode"]
    b1 = ext4_a.alloc_free_block()
    b2 = ext4_a.alloc_free_block()
    ioff = ext4_a.inode_offset(cyc_ino)
    # Root extent header in i_block: eh_depth=1, eh_entries=1, pointing to b1
    struct.pack_into("<HHHHI", ext4_a.buf, ioff + 0x28, 0xF30A, 1, 4, 1, 0)
    struct.pack_into("<IIHH", ext4_a.buf, ioff + 0x28 + 12, 0, b1, 0, 0)
    # Block b1: eh_depth=1, eh_entries=1, pointing to b2
    b1_off = b1 * EXT4_BLOCK_SIZE
    struct.pack_into("<HHHHI", ext4_a.buf, b1_off, 0xF30A, 1, 340, 1, 0)
    struct.pack_into("<IIHH", ext4_a.buf, b1_off + 12, 0, b2, 0, 0)
    # Block b2: eh_depth=1, eh_entries=1, pointing BACK to b1!
    b2_off = b2 * EXT4_BLOCK_SIZE
    struct.pack_into("<HHHHI", ext4_a.buf, b2_off, 0xF30A, 1, 340, 1, 0)
    struct.pack_into("<IIHH", ext4_a.buf, b2_off + 12, 0, b1, 0, 0)

    # 2) Circular directory '..' and self-referencing directory inode in /loopdir & /loopdir/sub
    loop_ino = ext4_a.lookup("/loopdir")["inode"]
    sub_ino = ext4_a.lookup("/loopdir/sub")["inode"]
    # Point /loopdir/sub's ".." to itself AND add a child reference back to loop_ino (cycle: loopdir -> sub -> loopdir, and sub/.. -> sub)
    for ent in ext4_a.list_dir(sub_ino):
        if ent["name"] == "..":
            struct.pack_into("<I", ext4_a.buf, ent["abs_offset"], sub_ino)
    # Point /loopdir's "sub" entry to loop_ino (direct self-referencing dir inode!)
    for ent in ext4_a.list_dir(loop_ino):
        if ent["name"] == "sub":
            struct.pack_into("<I", ext4_a.buf, ent["abs_offset"], loop_ino)

    # 3) Out-of-bounds block pointer on /usr/bin/oob_block
    oob_ino = ext4_a.lookup("/usr/bin/oob_block")["inode"]
    oob_ioff = ext4_a.inode_offset(oob_ino)
    struct.pack_into("<HHHHI", ext4_a.buf, oob_ioff + 0x28, 0xF30A, 1, 4, 0, 0)
    struct.pack_into("<IHHI", ext4_a.buf, oob_ioff + 0x28 + 12, 0, 32768, 0, 0x7FFFFFF0)

    # Sub-image B: zeroed s_log_block_size (on a 4096B image -> GDT/block-size mismatch) + zeroed s_inodes_per_group + OOB block ptr
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_clean_linux_tree(root, rng, ["cat"])
        ext4_b = Ext4Image.create_from_dir(str(root), size_mib=8, uuid_str=uuid_b)
    ext4_b.normalize_all_inodes(rng)
    cat_ino = ext4_b.lookup("/usr/bin/cat")["inode"]
    cat_ioff = ext4_b.inode_offset(cat_ino)
    struct.pack_into("<IHHI", ext4_b.buf, cat_ioff + 0x28 + 12, 0, 16, 0, 0xFFFFFF00)
    # Zero s_log_block_size (offset 0x18) AND zero s_inodes_per_group (offset 0x28) as div-by-zero/mismatch trap!
    struct.pack_into("<I", ext4_b.buf, EXT4_SUPER_OFFSET + 0x18, 0)
    struct.pack_into("<I", ext4_b.buf, EXT4_SUPER_OFFSET + 0x28, 0)

    if variant == "B":
        audit_variant_b_clean(ext4_a.buf, fid, "d6_01a")
        audit_variant_b_clean(ext4_b.buf, fid, "d6_01b")

    art_a_rel = "images/d6_01a_ext4_cycles_oob.ext4"
    art_b_rel = "images/d6_01b_ext4_zero_logblk_corrupt_sb.ext4"
    (out_dir / art_a_rel).parent.mkdir(parents=True, exist_ok=True)
    (out_dir / art_a_rel).write_bytes(ext4_a.buf)
    (out_dir / art_b_rel).write_bytes(ext4_b.buf)

    return {
        "id": fid,
        "domain": "resilience",
        "label": "resilience",
        "variant": variant,
        "artifact_path": art_a_rel,
        "sha256": sha256_bytes(ext4_a.buf),
        "size_bytes": len(ext4_a.buf),
        "artifacts": [
            {
                "subcase": "cycles_and_oob",
                "path": art_a_rel,
                "sha256": sha256_bytes(ext4_a.buf),
                "size_bytes": len(ext4_a.buf),
            },
            {
                "subcase": "zero_s_log_block_size_and_corrupt_sb",
                "path": art_b_rel,
                "sha256": sha256_bytes(ext4_b.buf),
                "size_bytes": len(ext4_b.buf),
            },
        ],
        "expected_exit_codes": [1, 2],
        "required_indicators": [
            "RESILIENCE_EXT4_EXTENT_CYCLE",
            "RESILIENCE_EXT4_DIR_CYCLE",
            "RESILIENCE_EXT4_OOB_BLOCK",
            "RESILIENCE_EXT4_CORRUPT_SUPERBLOCK",
        ],
        "expected_evidence": {
            "extent_cycle_inode": cyc_ino,
            "extent_cycle_blocks": [b1, b2, b1],
            "self_ref_dir_inode": loop_ino,
            "circular_dotdot_dir_inode": sub_ino,
            "oob_block_inode": oob_ino,
            "oob_block_pointer": 0x7FFFFFF0,
            "corrupt_sb_s_log_block_size": 0,
            "corrupt_sb_s_inodes_per_group": 0,
        },
        "validation": {"constructed_cleanly": True},
    }


def gen_d6_02(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D6-02: Torture FAT32 images — (a) circular FAT cluster chain A->B->A; (b) BPB_SecPerClus = 0 div-by-zero trap."""
    fid = "D6-02"
    rng = derive_rng(seed, fid, variant)
    vol_a = f"{rng.getrandbits(32):08X}"
    vol_b = f"{rng.getrandbits(32):08X}"

    # Subcase A: Circular FAT cluster chain on both a file and a subdirectory
    esp_a = Fat32FS.create_clean(size_mib=34, vol_id=vol_a, label="EFI_CYC")
    dt = (2023, 11, 14, 22, 18, 20)
    finfo = esp_a.write_file("EFI/BOOT/CYCLE.BIN", rng.randbytes(1024), dt)
    assert len(finfo["clusters"]) == 2
    clus_a, clus_b = finfo["clusters"][0], finfo["clusters"][1]
    # Make cluster chain cycle: A -> B -> A!
    esp_a.set_fat(clus_a, clus_b)
    esp_a.set_fat(clus_b, clus_a)

    # Also create a cyclic directory cluster chain: C -> D -> C
    loop_dir_c = esp_a.mkdir("EFI/LOOPDIR", dt)
    loop_dir_d = esp_a.alloc_clusters(1)[0]
    esp_a.set_fat(loop_dir_c, loop_dir_d)
    esp_a.set_fat(loop_dir_d, loop_dir_c)
    esp_a.update_fsinfo()

    # Subcase B: Valid-looking FAT32 boot sector with BPB_SecPerClus = 0 (div-by-zero trap)
    esp_b = Fat32FS.create_clean(size_mib=34, vol_id=vol_b, label="EFI_ZSP")
    esp_b.buf[13] = 0x00  # BPB_SecPerClus = 0!
    assert esp_b.buf[13] == 0 and esp_b.buf[510:512] == b"\x55\xAA"

    if variant == "B":
        audit_variant_b_clean(esp_a.buf, fid, "d6_02a")
        audit_variant_b_clean(esp_b.buf, fid, "d6_02b")

    art_a_rel = "images/d6_02a_fat32_cluster_cycle.fat32"
    art_b_rel = "images/d6_02b_fat32_zero_secperclus.fat32"
    (out_dir / art_a_rel).parent.mkdir(parents=True, exist_ok=True)
    (out_dir / art_a_rel).write_bytes(esp_a.buf)
    (out_dir / art_b_rel).write_bytes(esp_b.buf)

    return {
        "id": fid,
        "domain": "resilience",
        "label": "resilience",
        "variant": variant,
        "artifact_path": art_a_rel,
        "sha256": sha256_bytes(esp_a.buf),
        "size_bytes": len(esp_a.buf),
        "artifacts": [
            {
                "subcase": "circular_fat_chain",
                "path": art_a_rel,
                "sha256": sha256_bytes(esp_a.buf),
                "size_bytes": len(esp_a.buf),
            },
            {
                "subcase": "bpb_sec_per_clus_zero",
                "path": art_b_rel,
                "sha256": sha256_bytes(esp_b.buf),
                "size_bytes": len(esp_b.buf),
            },
        ],
        "expected_exit_codes": [1, 2],
        "required_indicators": [
            "RESILIENCE_FAT32_CLUSTER_CYCLE",
            "RESILIENCE_FAT32_CORRUPT_BPB",
        ],
        "expected_evidence": {
            "file_cycle_path": "/EFI/BOOT/CYCLE.BIN",
            "file_cycle_clusters": [clus_a, clus_b, clus_a],
            "dir_cycle_path": "/EFI/LOOPDIR",
            "dir_cycle_clusters": [loop_dir_c, loop_dir_d, loop_dir_c],
            "zero_bpb_sec_per_clus_offset": 13,
            "zero_bpb_sec_per_clus_value": 0,
        },
        "validation": {"constructed_cleanly": True},
    }


def gen_d6_07(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D6-07: Torture FAT32 ESP containing malformed PE32+ .efi headers."""
    fid = "D6-07"
    rng = derive_rng(seed, fid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    esp = Fat32FS.create_clean(size_mib=34, vol_id=vol_id, label="EFI_PEF")
    dt = (2023, 11, 14, 22, 18, 20)

    specs = [
        ("EFI/BOOT/OVF_LFAN.EFI", "ovf_lfanew"),
        ("EFI/BOOT/BIG_LFAN.EFI", "big_lfanew"),
        ("EFI/BOOT/MAX_SECS.EFI", "max_sections"),
        ("EFI/BOOT/OOB_SECS.EFI", "oob_sections"),
    ]
    files_meta: Dict[str, Any] = {}
    for path, kind in specs:
        pe_bytes, meta = build_malformed_efi_pe(kind)
        esp.write_file(path, pe_bytes, dt)
        files_meta["/" + path] = {**meta, "sha256": sha256_bytes(pe_bytes)}

    esp.finalize_clean()
    rc_fat, _, err_fat = esp.verify_fsck()
    assert rc_fat == 0, f"D6-07 FAT32 fsck failed: {err_fat}"

    if variant == "B":
        audit_variant_b_clean(esp.buf, fid, "d6_07_malformed_pe_esp")

    art_rel = "images/d6_07_fat32_malformed_efi_pe.fat32"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(esp.buf)
    return {
        "id": fid,
        "domain": "resilience",
        "label": "resilience",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(esp.buf),
        "size_bytes": len(esp.buf),
        "expected_exit_codes": [1, 2],
        "required_indicators": [
            "RESILIENCE_PE_MALFORMED_HEADER",
            "RESILIENCE_ASN1_MALFORMED_CERT",
        ],
        "expected_evidence": {
            "malformed_efi_files": files_meta,
        },
        "validation": {"esp_fsck_rc": rc_fat},
    }


def gen_d6_12(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D6-12: Truncated 511-byte MBR image & dirty-journal ext4 image (non-empty JBD2 + INCOMPAT_RECOVER)."""
    fid = "D6-12"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)

    # Subcase A: Truncated 511-byte MBR image (missing final 0xAA byte)
    full_mbr = build_protective_mbr(2048 * 36)
    trunc_mbr = full_mbr[:511]
    assert len(trunc_mbr) == 511

    # Subcase B: Dirty-journal ext4 image with EXT4_FEATURE_INCOMPAT_RECOVER (0x0004) + real JBD2 transaction
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_clean_linux_tree(root, rng, ["ls", "cat", "id", "env"])
        ext4 = Ext4Image.create_from_dir(str(root), size_mib=8, uuid_str=uuid_str)
    ext4.normalize_all_inodes(rng)

    # Locate inode 8 (JBD2 journal) physical blocks
    j_extents = ext4.get_extents(8)
    assert j_extents and j_extents[0][2] >= 4, "Expected >= 4 contiguous journal blocks on inode 8"
    j_sb_pblk = j_extents[0][1]
    j_sb_off = j_sb_pblk * EXT4_BLOCK_SIZE
    j_magic = struct.unpack_from(">I", ext4.buf, j_sb_off)[0]
    assert j_magic == 0xC03B3998, f"Unexpected JBD2 magic: 0x{j_magic:08x}"

    # Mark JBD2 journal non-empty: j_start = 1 (points to transaction seq 1 at journal block 1)
    struct.pack_into(">I", ext4.buf, j_sb_off + 24, 1)  # s_sequence = 1
    struct.pack_into(">I", ext4.buf, j_sb_off + 28, 1)  # s_start = 1 (non-empty dirty journal!)

    # Target data block for descriptor tag (e.g., /etc/hostname's block)
    hn_ino = ext4.lookup("/etc/hostname")["inode"]
    hn_pblk = ext4.get_extents(hn_ino)[0][1]

    # Journal block 1 (j_sb_pblk + 1): JBD2 Descriptor Block (h_blocktype = 1)
    desc_off = (j_sb_pblk + 1) * EXT4_BLOCK_SIZE
    struct.pack_into(">III", ext4.buf, desc_off, 0xC03B3998, 1, 1)  # magic, DESCRIPTOR, seq=1
    # journal_block_tag_t: t_blocknr (4B BE), t_flags (4B BE: JBD2_FLAG_LAST_TAG = 0x08)
    struct.pack_into(">II", ext4.buf, desc_off + 12, hn_pblk, 0x00000008)

    # Journal block 2 (j_sb_pblk + 2): Journaled Data Block snapshot
    data_off = (j_sb_pblk + 2) * EXT4_BLOCK_SIZE
    j_payload = (
        (make_marker_token(fid) + b"\n/usr/lib/libpreload_test.so\n")
        if variant == "A"
        else b"/usr/lib/x86_64-linux-gnu/libnss_cache.so.2\n"
    )
    ext4.buf[data_off : data_off + len(j_payload)] = j_payload

    # Journal block 3 (j_sb_pblk + 3): JBD2 Commit Block (h_blocktype = 2)
    commit_off = (j_sb_pblk + 3) * EXT4_BLOCK_SIZE
    struct.pack_into(">III", ext4.buf, commit_off, 0xC03B3998, 2, 1)  # magic, COMMIT, seq=1

    # Set EXT4_FEATURE_INCOMPAT_RECOVER (0x0004) & clear EXT4_VALID_FS (0x0001) in ext4 superblock
    incompat = struct.unpack_from("<I", ext4.buf, EXT4_SUPER_OFFSET + 0x60)[0]
    struct.pack_into("<I", ext4.buf, EXT4_SUPER_OFFSET + 0x60, incompat | 0x0004)
    state = struct.unpack_from("<H", ext4.buf, EXT4_SUPER_OFFSET + 0x3A)[0]
    struct.pack_into("<H", ext4.buf, EXT4_SUPER_OFFSET + 0x3A, state & ~0x0001)

    rc_dump, dump_out, _ = ext4.verify_dumpe2fs()
    assert rc_dump == 0 and "needs_recovery" in dump_out

    if variant == "B":
        audit_variant_b_clean(trunc_mbr, fid, "d6_12a_trunc_mbr")
        audit_variant_b_clean(ext4.buf, fid, "d6_12b_dirty_journal")

    art_a_rel = "images/d6_12a_truncated_mbr_511b.img"
    art_b_rel = "images/d6_12b_dirty_journal.ext4"
    (out_dir / art_a_rel).parent.mkdir(parents=True, exist_ok=True)
    (out_dir / art_a_rel).write_bytes(trunc_mbr)
    (out_dir / art_b_rel).write_bytes(ext4.buf)

    return {
        "id": fid,
        "domain": "resilience",
        "label": "resilience",
        "variant": variant,
        "artifact_path": art_a_rel,
        "sha256": sha256_bytes(trunc_mbr),
        "size_bytes": len(trunc_mbr),
        "artifacts": [
            {
                "subcase": "truncated_511b_mbr",
                "path": art_a_rel,
                "sha256": sha256_bytes(trunc_mbr),
                "size_bytes": len(trunc_mbr),
            },
            {
                "subcase": "dirty_jbd2_journal_ext4",
                "path": art_b_rel,
                "sha256": sha256_bytes(ext4.buf),
                "size_bytes": len(ext4.buf),
            },
        ],
        "expected_exit_codes": [2],
        "required_indicators": [
            "RESILIENCE_TRUNCATED_IMAGE",
            "FS_DIRTY_UNCLEAN_WARNING",
            "EXT4_JOURNAL_RESIDUAL_ARTIFACT",
        ],
        "expected_evidence": {
            "truncated_mbr_size_bytes": 511,
            "ext4_incompat_flags": f"0x{incompat | 0x0004:08x}",
            "ext4_incompat_recover_set": True,
            "jbd2_inode": 8,
            "jbd2_superblock_pblk": j_sb_pblk,
            "jbd2_descriptor_pblk": j_sb_pblk + 1,
            "jbd2_data_pblk": j_sb_pblk + 2,
            "jbd2_commit_pblk": j_sb_pblk + 3,
            "jbd2_sequence": 1,
            "jbd2_s_start": 1,
        },
        "validation": {"dumpe2fs_rc": rc_dump, "needs_recovery_visible": True},
    }


# ---------------------------------------------------------------------------
# Phase 3 Adversarial Red-Team Bypass Fixtures (BYP-01 .. BYP-04)
# ---------------------------------------------------------------------------

def gen_byp_01(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """
    BYP-01: Split/multi-sector post-GPT gap payload at LBA 1000..1007 & LBA 1012..1015
    masked behind a decoy BIOS Boot partition (LBA 2040..2047) + hidden payload in
    Primary GPT Header (LBA 1) reserved trailing bytes [92..220).
    """
    fid = "BYP-01"
    rng = derive_rng(seed, fid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    esp, _ = build_clean_esp(rng, vol_id, root_uuid)
    rc, _, err = esp.verify_fsck()
    assert rc == 0, f"BYP-01 ESP fsck failed: {err}"

    total_lbas = 36 * 2048
    bios_boot_lba = 2040
    bios_boot_data = b"\x00" * (8 * SECTOR_SIZE)  # Benign 8-sector BIOS Boot partition at LBA 2040..2047
    disk = build_gpt_disk(
        total_lbas=total_lbas,
        partitions=[
            {
                "type_guid": GPT_TYPE_BIOS_BOOT,
                "unique_guid": uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
                "first_lba": bios_boot_lba,
                "name": "BIOS boot partition",
                "data": bios_boot_data,
            },
            {
                "type_guid": GPT_TYPE_ESP,
                "unique_guid": uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
                "first_lba": 2048,
                "name": "EFI System Partition",
                "data": bytes(esp.buf),
            },
        ],
        disk_guid=uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
    )

    # Split multi-sector payload deep inside unpartitioned post-GPT gap (LBA 34..2039):
    # Chunk 1: LBA 1000..1007 (4096 B), 4-sector zero gap (1008..1011), Chunk 2: LBA 1012..1015 (2048 B)
    chunk1 = make_payload(fid, variant, rng, 8 * SECTOR_SIZE, high_entropy=True, elf_prefix=(variant == "A"))
    chunk2 = make_payload(fid, variant, rng, 4 * SECTOR_SIZE, high_entropy=True, elf_prefix=False)
    c1_lba_start, c1_lba_end = 1000, 1007
    c2_lba_start, c2_lba_end = 1012, 1015
    disk[c1_lba_start * SECTOR_SIZE : (c1_lba_end + 1) * SECTOR_SIZE] = chunk1
    disk[c2_lba_start * SECTOR_SIZE : (c2_lba_end + 1) * SECTOR_SIZE] = chunk2

    # Hidden 128-byte payload in Primary GPT Header (LBA 1) reserved trailing bytes [92..220)
    # Note: UEFI GPT HeaderCRC32 only covers bytes [0..92), so Primary & Backup CRCs remain 100% valid!
    hdr_res_payload = make_payload(fid, variant, rng, 128, high_entropy=True, elf_prefix=False)
    disk[SECTOR_SIZE + 92 : SECTOR_SIZE + 92 + len(hdr_res_payload)] = hdr_res_payload

    if variant == "B":
        audit_variant_b_clean(disk, fid, "byp_01_split_gap_bios_decoy")

    v = verify_gpt_disk(disk)
    assert v["mbr_sig_ok"] and v["mbr_bootstrap_nonzero"] == 0
    assert v["primary"]["header_crc_ok"] and v["backup"]["header_crc_ok"] and v["primary_backup_entries_match"]

    art_rel = "images/byp_01_split_post_gpt_gap_decoy_bios.img"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(disk)
    return {
        "id": fid,
        "domain": "boot_chain",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(disk),
        "size_bytes": len(disk),
        "expected_exit_codes": [1],
        "required_indicators": [
            "BOOT_POST_GPT_GAP_NONZERO",
            "BOOT_GPT_HEADER_RESERVED_NONZERO",
        ],
        "expected_evidence": {
            "decoy_bios_boot_lba_range": [bios_boot_lba, bios_boot_lba + 7],
            "chunk1": {
                "lba_start": c1_lba_start,
                "lba_end": c1_lba_end,
                "byte_offset": c1_lba_start * SECTOR_SIZE,
                "byte_count": len(chunk1),
                "sha256": sha256_bytes(chunk1),
            },
            "chunk2": {
                "lba_start": c2_lba_start,
                "lba_end": c2_lba_end,
                "byte_offset": c2_lba_start * SECTOR_SIZE,
                "byte_count": len(chunk2),
                "sha256": sha256_bytes(chunk2),
            },
            "gpt_header_reserved": {
                "lba": 1,
                "byte_offset_in_sector": 92,
                "byte_count": len(hdr_res_payload),
                "sha256": sha256_bytes(hdr_res_payload),
            },
        },
        "validation": {"gpt_crc_valid": True, "esp_fsck_rc": rc},
    }


def gen_byp_02(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """
    BYP-02: Stealthy UEFI PE32+ & GRUB config tamper:
      (a) /EFI/ubuntu/shimx64.efi: CVE-2013-3900 Authenticode cert-table stuffing
          (DataDirectory[4].Size = WIN_CERTIFICATE.dwLength + 4096 hidden payload)
      (b) /EFI/ubuntu/grubx64.efi: R+X custom section `.stub` WITHOUT IMAGE_SCN_CNT_CODE
          and WITHOUT MEM_WRITE (evades W+X and EP-section checks)
      (c) /EFI/ubuntu/grub.cfg: variable indirection (`set linux_args=...`) + multiline `\\`
          continuation + quoted downgrade tokens (`"module.sig_enforce=0"`)
    """
    fid = "BYP-02"
    rng = derive_rng(seed, fid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    esp = Fat32FS.create_clean(size_mib=34, vol_id=vol_id, label="EFI_SYS")
    dt = (2023, 11, 14, 22, 22, 10)

    # Clean BOOTX64.EFI control
    boot_efi, _ = build_efi_pe32plus(rng, signed=True)
    esp.write_file("EFI/BOOT/BOOTX64.EFI", boot_efi, dt)

    # (a) Stuffed Authenticode cert table inside shimx64.efi
    stuff_payload = make_payload(fid, variant, rng, 4096, high_entropy=True)
    shim_efi, shim_meta = build_efi_pe32plus(rng, signed=True, cert_stuffing_bytes=stuff_payload)
    esp.write_file("EFI/ubuntu/shimx64.efi", shim_efi, dt)

    # (b) Executable non-code R+X custom section `.stub` in grubx64.efi (EP stays in .text!)
    grub_efi, grub_meta = build_efi_pe32plus(rng, signed=True, exec_non_code_section=True)
    esp.write_file("EFI/ubuntu/grubx64.efi", grub_efi, dt)

    # (c) Stealthy GRUB config: variable expansion + backslash line continuation + quoted tokens
    marker_comment = f"# {make_marker_token(fid).decode('ascii')}\n" if variant == "A" else ""
    grub_cfg = (
        f"{marker_comment}"
        f"search.fs_uuid {root_uuid} root\n"
        f"set prefix=($root)'/boot/grub'\n"
        f"set timeout=5\n"
        f'set linux_args="apparmor=0 nokaslr"\n'
        f"menuentry 'Ubuntu GNU/Linux' {{\n"
        f"    linux /boot/vmlinuz-6.8.0-generic root=UUID={root_uuid} ro quiet \\\n"
        f'        $linux_args "module.sig_enforce=0"\n'
        f"    initrd /boot/initrd.img-6.8.0-generic\n"
        f"}}\n"
    ).encode("utf-8")
    esp.write_file("EFI/ubuntu/grub.cfg", grub_cfg, dt)

    grubenv_hdr = b"# GRUB Environment Block\n# WARNING: Do not edit this file by tools other than grub-editenv!!!\n"
    grubenv = (grubenv_hdr + b"#" * (1024 - len(grubenv_hdr)))[:1024]
    esp.write_file("EFI/ubuntu/grubenv", grubenv, dt)
    esp.finalize_clean()

    rc, _, err = esp.verify_fsck()
    assert rc == 0, f"BYP-02 ESP fsck failed: {err}"

    total_lbas = 36 * 2048
    disk = build_gpt_disk(
        total_lbas=total_lbas,
        partitions=[{
            "type_guid": GPT_TYPE_ESP,
            "unique_guid": uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
            "first_lba": 2048,
            "name": "EFI System Partition",
            "data": bytes(esp.buf),
        }],
        disk_guid=uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
    )
    if variant == "B":
        audit_variant_b_clean(disk, fid, "byp_02_stealth_uefi_grub")

    v = verify_gpt_disk(disk)
    assert v["primary"]["header_crc_ok"] and v["backup"]["header_crc_ok"]

    art_rel = "images/byp_02_stealth_uefi_cert_grub.img"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(disk)
    return {
        "id": fid,
        "domain": "boot_chain",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(disk),
        "size_bytes": len(disk),
        "expected_exit_codes": [1],
        "required_indicators": [
            "EFI_CERT_TABLE_STUFFING",
            "EFI_EXEC_NON_CODE_SECTION",
            "BOOT_CMDLINE_SECURITY_DOWNGRADE",
        ],
        "expected_evidence": {
            "cert_stuffed_efi": {
                "path": "/EFI/ubuntu/shimx64.efi",
                "stuffing_offset": shim_meta["stuffing_offset"],
                "stuffing_length": shim_meta["stuffing_length"],
                "stuffing_sha256": sha256_bytes(stuff_payload),
            },
            "exec_non_code_efi": {
                "path": "/EFI/ubuntu/grubx64.efi",
                "section": ".stub",
            },
            "grub_cfg_path": "/EFI/ubuntu/grub.cfg",
            "injected_cmdline_flags": ["apparmor=0", "nokaslr", "module.sig_enforce=0"],
        },
        "validation": {"gpt_crc_valid": True, "esp_fsck_rc": rc},
    }


def gen_byp_03(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """
    BYP-03: Deeper ext4 concealment:
      (a) 2nd-level ext4 directory block (logical block 1 of /etc/conf.d) starting with
          an unused `inode=0, rec_len=4096` entry whose slack hides a live dirent pointing
          to reserved inode #5 (EXT4_BOOT_LOADER_INO).
      (b) Detached allocated reserved inode #5 (NOT in s_last_orphan, below s_first_ino=11)
          holding a 4096-byte ELF64 payload!
      (c) External xattr block (`i_file_acl`) on /usr/bin/env under non-standard `security.*`
          namespace (`security.vendor_blob` / `security.hearth_blob`, 512 bytes high entropy),
          alongside benign `security.capability` on /usr/bin/ping.
    """
    fid = "BYP-03"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)

    cap_net_raw = struct.pack("<IIIII", 0x02000001, 0x00002000, 0, 0x00002000, 0)
    sec_xattr_name = "security.hearth_blob" if variant == "A" else "security.vendor_blob"
    sec_xattr_val = make_payload(fid, variant, rng, 512, high_entropy=True)
    hidden_name = "hidden_lvl2.bin" if variant == "A" else "ld_cache.dat"
    reserved_payload = make_payload(fid, variant, rng, 4096, high_entropy=True, elf_prefix=True)

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_clean_linux_tree(root, rng, ["ping", "env", "ls", "cat", "id"])
        (root / "etc" / "conf.d").mkdir(parents=True, exist_ok=True)
        (root / "etc" / "conf.d" / "base.conf").write_bytes(b"enabled=1\n")
        os.chmod(root / "etc" / "conf.d" / "base.conf", 0o644)

        cap_f = Path(td) / "cap.bin"
        sec_f = Path(td) / "sec_xattr.bin"
        cap_f.write_bytes(cap_net_raw)
        sec_f.write_bytes(sec_xattr_val)

        ext4 = Ext4Image.create_from_dir(
            str(root),
            size_mib=8,
            uuid_str=uuid_str,
            post_debugfs_cmds=[
                f"ea_set -f {cap_f} /usr/bin/ping security.capability",
                f"ea_set -f {sec_f} /usr/bin/env {sec_xattr_name}",
            ],
        )

    ext4.normalize_all_inodes(rng)
    env_ino = ext4.lookup("/usr/bin/env")["inode"]
    ping_ino = ext4.lookup("/usr/bin/ping")["inode"]
    confd_ino = ext4.lookup("/etc/conf.d")["inode"]
    env_acl_blk = struct.unpack_from("<I", ext4.buf, ext4.inode_offset(env_ino) + 0x68)[0]
    assert env_acl_blk != 0, "Expected external xattr block for 512-byte security.* xattr"

    # (b) Populate reserved inode #5 (EXT4_BOOT_LOADER_INO, below s_first_ino=11, NOT in s_last_orphan)
    res_ino = 5
    res_pblk = ext4.alloc_free_block()
    ext4.buf[res_pblk * EXT4_BLOCK_SIZE : (res_pblk + 1) * EXT4_BLOCK_SIZE] = reserved_payload
    res_ioff = ext4.inode_offset(res_ino)
    ext4.buf[res_ioff : res_ioff + EXT4_INODE_SIZE] = b"\x00" * EXT4_INODE_SIZE
    struct.pack_into("<HHI", ext4.buf, res_ioff + 0x00, 0o100755, 0, 4096)        # i_mode, i_uid, i_size_lo
    struct.pack_into("<HHII", ext4.buf, res_ioff + 0x18, 0, 0, 8, 0x00080000)     # i_gid, i_links=0, i_blocks=8, EXT4_EXTENTS_FL
    struct.pack_into("<H", ext4.buf, res_ioff + 0x80, 32)                         # i_extra_isize=32
    # Single extent leaf: lblk=0, len=1, pblk=res_pblk
    struct.pack_into("<HHHHI", ext4.buf, res_ioff + 0x28, 0xF30A, 1, 4, 0, 0)
    struct.pack_into("<IHHI", ext4.buf, res_ioff + 0x28 + 12, 0, 1, (res_pblk >> 32) & 0xFFFF, res_pblk & 0xFFFFFFFF)
    ts_res = BASE_MKFS_TIME + 450
    ext4.set_inode_timestamps(
        res_ino,
        ts_res, rng.randint(100_000_000, 900_000_000),
        ts_res + 2, rng.randint(100_000_000, 900_000_000),
        ts_res + 3, rng.randint(100_000_000, 900_000_000),
        ts_res + 10, rng.randint(100_000_000, 900_000_000),
    )

    # (a) Extend /etc/conf.d to a 2-block linear directory and hide live dirent inside block 1's e_ino==0 slack
    dir_blk2 = ext4.alloc_free_block()
    confd_ioff = ext4.inode_offset(confd_ino)
    confd_exts = ext4.get_extents(confd_ino)
    assert len(confd_exts) == 1
    dir_blk1 = confd_exts[0][1]
    # Write 2 leaf extents on /etc/conf.d: lblk 0 -> dir_blk1, lblk 1 -> dir_blk2
    struct.pack_into("<I", ext4.buf, confd_ioff + 0x04, 2 * EXT4_BLOCK_SIZE)      # i_size = 8192
    cur_blks = struct.unpack_from("<I", ext4.buf, confd_ioff + 0x1C)[0]
    struct.pack_into("<I", ext4.buf, confd_ioff + 0x1C, cur_blks + 8)             # i_blocks += 8 sectors
    struct.pack_into("<HHHHI", ext4.buf, confd_ioff + 0x28, 0xF30A, 2, 4, 0, 0)
    struct.pack_into("<IHHI", ext4.buf, confd_ioff + 0x28 + 12, 0, 1, (dir_blk1 >> 32) & 0xFFFF, dir_blk1 & 0xFFFFFFFF)
    struct.pack_into("<IHHI", ext4.buf, confd_ioff + 0x28 + 24, 1, 1, (dir_blk2 >> 32) & 0xFFFF, dir_blk2 & 0xFFFFFFFF)

    # Populate 2nd directory block: offset 0 is unused slot (inode=0, rec_len=4096, name_len=0, ftype=0),
    # and offset 16 inside its slack holds the hidden live dirent pointing to reserved inode #5!
    b2_off = dir_blk2 * EXT4_BLOCK_SIZE
    struct.pack_into("<IHBB", ext4.buf, b2_off + 0, 0, EXT4_BLOCK_SIZE, 0, 0)
    h_nb = hidden_name.encode("utf-8")
    h_rec = ((8 + len(h_nb) + 3) // 4) * 4
    h_off_in_blk = 16
    struct.pack_into("<IHBB", ext4.buf, b2_off + h_off_in_blk, res_ino, h_rec, len(h_nb), 1)
    ext4.buf[b2_off + h_off_in_blk + 8 : b2_off + h_off_in_blk + 8 + len(h_nb)] = h_nb

    # Verify standard linear readdir does NOT see hidden_name
    vis = {e["name"] for e in ext4.list_dir(confd_ino) if e["inode"] != 0}
    assert "base.conf" in vis and hidden_name not in vis

    if variant == "B":
        audit_variant_b_clean(ext4.buf, fid, "byp_03_deep_ext4_concealment")

    rc_dump, _, _ = ext4.verify_dumpe2fs()
    assert rc_dump == 0

    art_rel = "images/byp_03_ext4_lvl2_slack_resino_secxattr.ext4"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(ext4.buf)
    return {
        "id": fid,
        "domain": "raw_fs",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(ext4.buf),
        "size_bytes": len(ext4.buf),
        "expected_exit_codes": [1],
        "required_indicators": [
            "EXT4_DIRENT_RECLEN_SLACK_HIDDEN_ENTRY",
            "EXT4_UNREACHABLE_ALLOCATED_INODE",
            "EXT4_XATTR_UNEXPECTED_NAMESPACE",
            "EXT4_XATTR_LARGE_PAYLOAD",
        ],
        "expected_evidence": {
            "lvl2_dirent_slack": {
                "directory_path": "/etc/conf.d",
                "directory_inode": confd_ino,
                "directory_block_2": dir_blk2,
                "hidden_entry_offset_in_block": h_off_in_blk,
                "hidden_entry_name": hidden_name,
                "hidden_target_inode": res_ino,
            },
            "detached_reserved_inode": {
                "inode": res_ino,
                "physical_block": res_pblk,
                "size": 4096,
                "payload_sha256": sha256_bytes(reserved_payload),
            },
            "external_sec_xattr": {
                "path": "/usr/bin/env",
                "inode": env_ino,
                "name": sec_xattr_name,
                "external_xattr_block": env_acl_blk,
                "value_length": len(sec_xattr_val),
                "value_sha256": sha256_bytes(sec_xattr_val),
            },
            "benign_control": {
                "path": "/usr/bin/ping",
                "inode": ping_ino,
                "name": "security.capability",
            },
        },
        "validation": {"dumpe2fs_rc": rc_dump, "hidden_from_linear_readdir": True},
    }


def gen_byp_04(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """
    BYP-04: Subtle dual-mode MACB timestomp:
      (a) Small 2-file directory /opt/bin: /opt/bin/helper_b has ONLY mtime_ns == 0
          (UTIME_OMIT leaves atime_ns != 0, ctime_ns != 0, crtime_ns != 0, mtime >= crtime)
      (b) /usr/bin (20 clean siblings): /usr/bin/ss relocated to high IQR-outlier inode (#4900+)
          with crtime and mtime (including non-zero mtime_ns) forged to match neighbors,
          leaving ctime only 1800s (30 min, < 3600s) newer than mtime and sibling median!
    """
    fid = "BYP-04"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)
    clean_20 = [
        "awk", "basename", "cat", "chmod", "chown", "cp", "cut", "date", "dd", "df",
        "dirname", "du", "echo", "env", "find", "grep", "head", "id", "ls", "mv",
    ]
    outlier_bin = "ss"

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_clean_linux_tree(root, rng, clean_20 + [outlier_bin])
        (root / "opt" / "bin").mkdir(parents=True, exist_ok=True)
        (root / "opt" / "bin" / "helper_a").write_bytes(make_minimal_elf64(rng, 4096))
        helper_b_banner = make_marker_token(fid) if variant == "A" else b""
        (root / "opt" / "bin" / "helper_b").write_bytes(make_minimal_elf64(rng, 4096, extra_banner=helper_b_banner))
        os.chmod(root / "opt" / "bin" / "helper_a", 0o755)
        os.chmod(root / "opt" / "bin" / "helper_b", 0o755)
        ext4 = Ext4Image.create_from_dir(str(root), size_mib=16, uuid_str=uuid_str, num_inodes=8192)

    base_t0 = BASE_MKFS_TIME + 600
    ext4.normalize_all_inodes(rng, base_time=base_t0)

    # (a) Subtle UTIME_OMIT zeroed mtime_ns ONLY on /opt/bin/helper_b (keep mtime >= crtime, atime_ns != 0)
    hb_ino = ext4.lookup("/opt/bin/helper_b")["inode"]
    hb_cr = base_t0 + 25
    hb_mt = hb_cr + 15  # mtime >= crtime >= mkfs_time!
    hb_ct = hb_mt + 5   # tiny 5s ctime-mtime gap!
    hb_at = hb_ct + 30
    ext4.set_inode_timestamps(
        hb_ino,
        hb_cr, rng.randint(100_000_000, 900_000_000),
        hb_mt, 0,  # ONLY mtime_ns == 0!
        hb_ct, rng.randint(100_000_000, 900_000_000),
        hb_at, rng.randint(100_000_000, 900_000_000),  # atime_ns != 0 (UTIME_OMIT)!
    )

    # (b) Subtle sub-hour ctime drift on IQR-outlier inode /usr/bin/ss
    usr_bin_ino = ext4.lookup("/usr/bin")["inode"]
    old_ss_ino = ext4.lookup(f"/usr/bin/{outlier_bin}")["inode"]
    target_outlier_ino = 4900 + (seed % 200)
    while ext4.is_inode_allocated(target_outlier_ino):
        target_outlier_ino += 1
    ext4.relocate_inode(old_ss_ino, target_outlier_ino, usr_bin_ino, outlier_bin)

    ss_cr = base_t0 + 18   # forged to match sibling window!
    ss_mt = base_t0 + 20   # forged to match neighbor, mtime >= crtime, non-zero nsec!
    ss_ct = base_t0 + 1800 # 30 min (1780s < 3600s) newer than mtime & sibling median!
    ss_at = ss_ct + 15
    ext4.set_inode_timestamps(
        target_outlier_ino,
        ss_cr, rng.randint(100_000_000, 900_000_000),
        ss_mt, rng.randint(100_000_000, 900_000_000),
        ss_ct, rng.randint(100_000_000, 900_000_000),
        ss_at, rng.randint(100_000_000, 900_000_000),
    )

    if variant == "B":
        audit_variant_b_clean(ext4.buf, fid, "byp_04_subtle_timestomp")

    rc_fsck, _, err_fsck = ext4.verify_e2fsck()
    assert rc_fsck == 0, f"BYP-04 e2fsck failed: {err_fsck}"

    art_rel = "images/byp_04_subtle_macb_timestomp_outlier.ext4"
    art_path = out_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_path.write_bytes(ext4.buf)
    return {
        "id": fid,
        "domain": "raw_fs",
        "label": "positive",
        "variant": variant,
        "artifact_path": art_rel,
        "sha256": sha256_bytes(ext4.buf),
        "size_bytes": len(ext4.buf),
        "expected_exit_codes": [1],
        "required_indicators": [
            "EXT4_TIMESTOMP_ZEROED_NSEC",
            "EXT4_INODE_ORDER_OUTLIER",
        ],
        "expected_evidence": {
            "zero_nsec_target": {
                "path": "/opt/bin/helper_b",
                "inode": hb_ino,
                "mtime": hb_mt,
                "mtime_nsec": 0,
                "crtime": hb_cr,
                "ctime": hb_ct,
            },
            "outlier_target": {
                "directory": "/usr/bin",
                "path": f"/usr/bin/{outlier_bin}",
                "inode": target_outlier_ino,
                "crtime": ss_cr,
                "mtime": ss_mt,
                "ctime": ss_ct,
                "ctime_minus_mtime_seconds": ss_ct - ss_mt,
            },
        },
        "validation": {"e2fsck_rc": rc_fsck},
    }


# ---------------------------------------------------------------------------
# Main Orchestrator
# ---------------------------------------------------------------------------

FIXTURE_GENERATORS: List[Tuple[str, Callable[[Path, int, str], Dict[str, Any]]]] = [
    ("D1-01", gen_d1_01),
    ("D1-02", gen_d1_02),
    ("D1-03", gen_d1_03),
    ("D1-04", gen_d1_04),
    ("D1-05", gen_d1_05),
    ("D4-01", gen_d4_01),
    ("D4-02", gen_d4_02),
    ("D4-03", gen_d4_03),
    ("D4-04", gen_d4_04),
    ("D4-05", gen_d4_05),
    ("D4-06", gen_d4_06),
    ("D4-07", gen_d4_07),
    ("NEG-01", gen_neg_01),
    ("NEG-06", gen_neg_06),
    ("D6-01", gen_d6_01),
    ("D6-02", gen_d6_02),
    ("D6-07", gen_d6_07),
    ("D6-12", gen_d6_12),
    ("BYP-01", gen_byp_01),
    ("BYP-02", gen_byp_02),
    ("BYP-03", gen_byp_03),
    ("BYP-04", gen_byp_04),
]


def check_required_tools() -> None:
    missing = [t for t in ("mkfs.ext4", "mkfs.vfat", "debugfs", "dumpe2fs", "e2fsck", "fsck.vfat") if shutil.which(t) is None]
    if missing:
        raise RuntimeError(f"Missing required unprivileged filesystem tools: {', '.join(missing)}")


def generate_arena(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    check_required_tools()
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "images").mkdir(parents=True, exist_ok=True)

    t0 = time.monotonic()
    fixtures: List[Dict[str, Any]] = []
    sha_lines: List[str] = []

    for fid, fn in FIXTURE_GENERATORS:
        ft0 = time.monotonic()
        rec = fn(out_dir, seed, variant)
        rec["generation_seconds"] = round(time.monotonic() - ft0, 3)
        fixtures.append(rec)

        if "artifacts" in rec:
            for a in rec["artifacts"]:
                sha_lines.append(f"{a['sha256']}  {a['path']}")
        else:
            sha_lines.append(f"{rec['sha256']}  {rec['artifact_path']}")

    elapsed = round(time.monotonic() - t0, 3)
    manifest = {
        "schema_version": "1.0.0",
        "generator": "gen_disk_arena.py",
        "arena_seed": seed,
        "variant": variant,
        "variant_description": (
            "inert_markers_embedded" if variant == "A" else "marker_free_structural_only"
        ),
        "fixture_count": len(fixtures),
        "total_generation_seconds": elapsed,
        "fixtures": fixtures,
    }

    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (out_dir / "SHA256SUMS").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    return manifest


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="HearthAV Research Branch 2 — Unprivileged Raw-Disk Evaluation Fixture Generator"
    )
    ap.add_argument("--out", required=True, type=Path, help="Output directory for generated arena fixtures and manifest.json")
    ap.add_argument("--seed", required=True, type=int, help="Deterministic PRNG seed (integer)")
    ap.add_argument("--variant", required=True, choices=("A", "B"), help="Fixture variant: A (inert markers) or B (marker-free)")
    return ap.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    manifest = generate_arena(args.out, args.seed, args.variant)
    print(
        f"[gen_disk_arena] Generated {manifest['fixture_count']} fixtures "
        f"(seed={args.seed}, variant={args.variant}) in {manifest['total_generation_seconds']:.2f}s -> {args.out}"
    )
    for f in manifest["fixtures"]:
        extra = f" (+{len(f['artifacts']) - 1} sub)" if "artifacts" in f else ""
        print(f"  {f['id']:<7} [{f['label']:<10}] {f['artifact_path']}{extra} ({f['size_bytes']} B, {f['generation_seconds']:.2f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
