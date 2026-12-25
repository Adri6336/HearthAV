#!/usr/bin/env python3
"""
Self-test suite for hearthboot_kernel_forensics.py (HearthBoot Pillar C).
Covers:
  - Zstd RFC 8878 exact frame boundary parsing
  - Multi-segment streaming initramfs analysis (D2-01..D2-08, NEG-03, LZ4/Bzip2, D6-04 bombs)
  - LKM .ko* deep static analysis (D3-01..D3-05, NEG-04, D6-06 malformed ELF, real host /lib/modules)
  - eBPF EM_BPF analysis & libbpf skeleton carving (D3-06..D3-08, NEG-05, raw + gzip/zlib embedded)
  - Persistence cross-linker (/etc/modules-load.d + /etc/systemd/system)
  - CLI exit codes (0/1/2) & RFC 8259 JSON / Bidi / control-char hygiene
"""

from __future__ import annotations

import bz2
import datetime
import glob
import gzip
import hashlib
import json
import lzma
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from typing import Dict, List, Optional, Tuple

import lz4.frame
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hearthboot_kernel_forensics as hkf


# =============================================================================
# Synthetic Builders (Strictly Inert Test Artifacts)
# =============================================================================

def build_cpio_newc(entries: List[Tuple[bytes, int, bytes]]) -> bytes:
    """Build a valid CPIO newc (070701) archive from [(raw_name, mode, data), ...]."""
    out = bytearray()
    ino = 1
    for raw_name, mode, body in entries:
        name_z = raw_name + b"\x00"
        namesize = len(name_z)
        filesize = len(body)
        nlink = 2 if stat.S_ISDIR(mode) else 1
        hdr = (
            f"070701"
            f"{ino:08x}{mode:08x}{0:08x}{0:08x}{nlink:08x}{1700000000:08x}"
            f"{filesize:08x}{0:08x}{0:08x}{0:08x}{0:08x}{namesize:08x}{0:08x}"
        ).encode("ascii")
        out.extend(hdr)
        out.extend(name_z)
        out.extend(b"\x00" * ((4 - ((110 + namesize) % 4)) % 4))
        out.extend(body)
        out.extend(b"\x00" * ((4 - (filesize % 4)) % 4))
        ino += 1
    # TRAILER!!!
    tr = b"TRAILER!!!\x00"
    hdr = (
        f"070701"
        f"{0:08x}{0:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
        f"{0:08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(tr):08x}{0:08x}"
    ).encode("ascii")
    out.extend(hdr)
    out.extend(tr)
    out.extend(b"\x00" * ((4 - ((110 + len(tr)) % 4)) % 4))
    return bytes(out)


def zstd_compress(raw: bytes, extra_args: Optional[List[str]] = None) -> bytes:
    cmd = ["/usr/bin/zstd", "-q", "-c"] + (extra_args or [])
    p = subprocess.run(cmd, input=raw, capture_output=True, check=True)
    return p.stdout


def xz_compress_crc32(raw: bytes) -> bytes:
    return lzma.compress(raw, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def build_minimal_pkcs7_der() -> bytes:
    """Build a structurally valid PKCS#7 SignedData DER blob (matching kernel sign-file layout)."""
    oid_sd = _der_tlv(0x06, hkf.OID_SIGNED_DATA)
    oid_sha256 = _der_tlv(0x06, bytes.fromhex("608648016503040201"))
    alg_id = _der_tlv(0x30, oid_sha256 + b"\x05\x00")
    digest_algs = _der_tlv(0x31, alg_id)
    encap = _der_tlv(0x30, _der_tlv(0x06, hkf.OID_PKCS7_DATA))
    signer_infos = _der_tlv(0x31, b"")
    signed_data = _der_tlv(0x30, _der_tlv(0x02, b"\x01") + digest_algs + encap + signer_infos)
    return _der_tlv(0x30, oid_sd + _der_tlv(0xA0, signed_data))


def append_module_sig(elf_bytes: bytes, sig_blob: bytes, sig_len_override: Optional[int] = None, id_type: int = 2) -> bytes:
    slen = len(sig_blob) if sig_len_override is None else sig_len_override
    hdr = struct.pack(">BBBBBBBBI", 0, 0, id_type, 0, 0, 0, 0, 0, slen)
    return elf_bytes + sig_blob + hdr + hkf.MODULE_SIG_MAGIC


def generate_test_ca_and_sign(payload: bytes) -> Tuple[bytes, bytes]:
    """Generate a self-signed RSA X.509 cert and detached PKCS#7 DER signature over payload."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "HearthAV-Test-Signer")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    sig_der = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(payload)
        .add_signer(cert, key, hashes.SHA256())
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature])
    )
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    return cert_der, sig_der


def build_synthetic_elf64(
    e_type: int,
    e_machine: int,
    extra_sections: List[Tuple[str, int, int, bytes, int, int, int]],
    undef_symbols: Optional[List[str]] = None,
    defined_symbols: Optional[List[str]] = None,
    reloc_symbols: Optional[List[str]] = None,
) -> bytes:
    """
    Build a clean, valid ELF64 file with arbitrary sections, .symtab/.strtab, and .rela.text.
    extra_sections: [(name, sh_type, sh_flags, data, sh_link, sh_info, sh_entsize), ...]
    """
    shstr = bytearray(b"\x00")
    strtab = bytearray(b"\x00")

    def add_shstr(s: str) -> int:
        off = len(shstr)
        shstr.extend(s.encode("ascii") + b"\x00")
        return off

    def add_str(s: str) -> int:
        off = len(strtab)
        strtab.extend(s.encode("ascii") + b"\x00")
        return off

    # Build raw section list: index 0 is SHT_NULL
    sec_defs: List[Dict[str, object]] = [{
        "name_off": 0, "type": 0, "flags": 0, "data": b"", "link": 0, "info": 0, "entsize": 0,
    }]

    for sname, stype, sflags, sdata, slink, sinfo, sentsize in extra_sections:
        sec_defs.append({
            "name_off": add_shstr(sname),
            "type": stype,
            "flags": sflags,
            "data": sdata,
            "link": slink,
            "info": sinfo,
            "entsize": sentsize,
        })

    # Optional .symtab + .strtab + .rela.text
    if undef_symbols or defined_symbols or reloc_symbols:
        symtab_bytes = bytearray(24)  # STN_UNDEF entry 0
        sym_index: Dict[str, int] = {}
        idx_cur = 1
        for sym in (defined_symbols or []):
            noff = add_str(sym)
            # st_name, st_info (STB_GLOBAL|STT_FUNC = 0x12), st_other, st_shndx=1, st_value=0, st_size=0
            symtab_bytes.extend(struct.pack("<IBBHQQ", noff, 0x12, 0, 1, 0, 0))
            sym_index[sym] = idx_cur
            idx_cur += 1
        for sym in (undef_symbols or []):
            if sym in sym_index:
                continue
            noff = add_str(sym)
            symtab_bytes.extend(struct.pack("<IBBHQQ", noff, 0x10, 0, 0, 0, 0))
            sym_index[sym] = idx_cur
            idx_cur += 1

        strtab_idx = len(sec_defs)
        sec_defs.append({
            "name_off": add_shstr(".strtab"),
            "type": hkf.SHT_STRTAB,
            "flags": 0,
            "data": bytes(strtab),
            "link": 0,
            "info": 0,
            "entsize": 0,
        })
        symtab_idx = len(sec_defs)
        sec_defs.append({
            "name_off": add_shstr(".symtab"),
            "type": hkf.SHT_SYMTAB,
            "flags": 0,
            "data": bytes(symtab_bytes),
            "link": strtab_idx,
            "info": 1,
            "entsize": 24,
        })
        if reloc_symbols:
            rela_bytes = bytearray()
            for ri, rsym in enumerate(reloc_symbols):
                sidx = sym_index[rsym]
                r_info = (sidx << 32) | 4  # R_X86_64_PLT32
                rela_bytes.extend(struct.pack("<QQq", ri * 8, r_info, -4))
            sec_defs.append({
                "name_off": add_shstr(".rela.text"),
                "type": hkf.SHT_RELA,
                "flags": 0,
                "data": bytes(rela_bytes),
                "link": symtab_idx,
                "info": 1,
                "entsize": 24,
            })

    # Add .shstrtab last
    shstr_name_off = add_shstr(".shstrtab")
    shstr_idx = len(sec_defs)
    sec_defs.append({
        "name_off": shstr_name_off,
        "type": hkf.SHT_STRTAB,
        "flags": 0,
        "data": bytes(shstr),
        "link": 0,
        "info": 0,
        "entsize": 0,
    })

    # Lay out file: 64B ELF header + section payloads (aligned to 8B) + section header table
    body = bytearray(64)
    shdrs = bytearray()
    for sd in sec_defs:
        sdata = sd["data"]
        assert isinstance(sdata, bytes)
        if sd["type"] == 0:
            off = 0
        else:
            pad = (8 - (len(body) % 8)) % 8
            body.extend(b"\x00" * pad)
            off = len(body)
            body.extend(sdata)
        shdrs.extend(struct.pack(
            "<IIQQQQIIQQ",
            sd["name_off"], sd["type"], sd["flags"], 0, off, len(sdata),
            sd["link"], sd["info"], 8, sd["entsize"],
        ))

    pad = (8 - (len(body) % 8)) % 8
    body.extend(b"\x00" * pad)
    e_shoff = len(body)
    body.extend(shdrs)

    # Patch ELF64 header
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        e_type, e_machine, 1, 0, 0, e_shoff, 0, 64, 56, 0, 64, len(sec_defs), shstr_idx,
    )
    body[:64] = ehdr
    return bytes(body)


def build_benign_ko(vermagic: str = "6.8.0-synth SMP preempt mod_unload", intree: bool = True, signed: bool = True) -> bytes:
    modinfo = f"license=GPL\x00vermagic={vermagic}\x00name=synth_temp\x00"
    if intree:
        modinfo += "intree=Y\x00"
    elf = build_synthetic_elf64(
        e_type=hkf.ET_REL,
        e_machine=62,  # EM_X86_64
        extra_sections=[
            (".text", hkf.SHT_PROGBITS, hkf.SHF_EXECINSTR, b"\xc3" * 16, 0, 0, 0),
            (".modinfo", hkf.SHT_PROGBITS, 0, modinfo.encode("ascii"), 0, 0, 0),
            (".gnu.linkonce.this_module", hkf.SHT_PROGBITS, 0, b"\x00" * 64, 0, 0, 0),
        ],
        undef_symbols=["_printk", "kmalloc_caches", "kfree", "pci_register_driver"],
        defined_symbols=["__this_module", "init_module"],
        reloc_symbols=["_printk"],
    )
    if signed:
        elf = append_module_sig(elf, build_minimal_pkcs7_der())
    return elf


def bpf_insn(opcode: int, dst: int = 0, src: int = 0, off: int = 0, imm: int = 0) -> bytes:
    regs = (dst & 0x0F) | ((src & 0x0F) << 4)
    return struct.pack("<BBhi", opcode, regs, off, imm)


def build_ebpf_elf(
    prog_sections: List[Tuple[str, bytes]],
    license_str: str = "GPL",
    with_maps: bool = True,
    with_btf: bool = True,
) -> bytes:
    secs: List[Tuple[str, int, int, bytes, int, int, int]] = []
    for name, code in prog_sections:
        secs.append((name, hkf.SHT_PROGBITS, hkf.SHF_EXECINSTR, code, 0, 0, 0))
    secs.append(("license", hkf.SHT_PROGBITS, 0, license_str.encode("ascii") + b"\x00", 0, 0, 0))
    if with_maps:
        secs.append((".maps", hkf.SHT_PROGBITS, 0, b"\x00" * 32, 0, 0, 0))
    if with_btf:
        secs.append((".BTF", hkf.SHT_PROGBITS, 0, b"\x9f\xeb\x01\x00" + b"\x00" * 20, 0, 0, 0))
    return build_synthetic_elf64(e_type=hkf.ET_REL, e_machine=hkf.EM_BPF, extra_sections=secs)


# =============================================================================
# Test Cases
# =============================================================================

def test_zstd_frame_boundaries() -> None:
    payload1 = b"A" * 1234 + b"hello zstd frame 1"
    payload2 = b"B" * 2345 + b"hello zstd frame 2"
    f1 = zstd_compress(payload1)
    f2 = zstd_compress(payload2, ["--no-check"])
    f3_rle = zstd_compress(b"\x00" * 500_000)
    trailing = b"TRAILING_OVERLAY_BYTES_12345"

    blob = f1 + f2 + f3_rle + trailing
    e1, _, _ = hkf.parse_zstd_frame_boundary(blob, 0)
    assert e1 == len(f1), f"Frame 1 end mismatch: {e1} != {len(f1)}"
    e2, _, _ = hkf.parse_zstd_frame_boundary(blob, e1)
    assert e2 == len(f1) + len(f2), f"Frame 2 end mismatch: {e2}"
    e3, _, rle_exp = hkf.parse_zstd_frame_boundary(blob, e2)
    assert e3 == len(f1) + len(f2) + len(f3_rle), f"Frame 3 end mismatch: {e3}"
    assert rle_exp >= 300_000, f"Expected RLE expansion >= 300000, got {rle_exp}"
    assert blob[e3:] == trailing
    print("[PASS] test_zstd_frame_boundaries")


def test_initramfs_clean_neg03(tmp: str) -> None:
    rootfs = os.path.join(tmp, "rootfs_clean")
    mod_rel = "lib/modules/6.8.0-synth/kernel/drivers/hwmon/synth_temp.ko.zst"
    ko_bytes = build_benign_ko("6.8.0-synth SMP preempt mod_unload", intree=True, signed=True)
    ko_zst = zstd_compress(ko_bytes)
    os.makedirs(os.path.join(rootfs, os.path.dirname(mod_rel)), exist_ok=True)
    with open(os.path.join(rootfs, mod_rel), "wb") as fh:
        fh.write(ko_zst)

    seg0 = build_cpio_newc([
        (b"kernel", stat.S_IFDIR | 0o755, b""),
        (b"kernel/x86/microcode/GenuineIntel.bin", stat.S_IFREG | 0o644, b"\x01\x00\x00\x00" * 256),
    ])
    seg1_cpio = build_cpio_newc([
        (b"init", stat.S_IFREG | 0o755, b"#!/bin/sh\n. /scripts/functions\n. /scripts/local\nrun_scripts /scripts/init-premount\nexec switch_root /root /sbin/init\n"),
        (b"bin", stat.S_IFLNK | 0o777, b"usr/bin"),
        (b"usr/bin/sh", stat.S_IFREG | 0o755, b"#!/bin/sh\n"),
        (b"scripts/functions", stat.S_IFREG | 0o644, b"run_scripts() { :; }\n"),
        (b"scripts/local", stat.S_IFREG | 0o644, b"mountroot() { :; }\n"),
        (b"etc/crypttab", stat.S_IFREG | 0o644, b"cryptdata UUID=1111-2222 none luks,discard\n"),
        (b"usr/lib/udev/rules.d/80-drivers.rules", stat.S_IFREG | 0o644, b'ACTION=="add", RUN{builtin}+="kmod load $env{MODALIAS}"\n'),
        (b"usr/lib/systemd/system-generators/systemd-fstab-generator", stat.S_IFREG | 0o755, b"#!/bin/sh\n"),
        (mod_rel.encode("ascii"), stat.S_IFREG | 0o644, ko_zst),
    ])
    seg1 = zstd_compress(seg1_cpio)
    img_path = os.path.join(tmp, "neg03_clean.img")
    with open(img_path, "wb") as fh:
        fh.write(seg0 + b"\x00\x00\x00\x00" + seg1)

    rep = hkf.analyze_initramfs(img_path, rootfs_dir=rootfs, expected_release="6.8.0-synth")
    assert rep["verdict"] == "CLEAN", f"Expected CLEAN on NEG-03, got {rep}"
    assert rep["exit_code"] == 0
    assert rep["stats"]["segment_count"] == 2
    print("[PASS] test_initramfs_clean_neg03")


def test_initramfs_d2_all_threats(tmp: str) -> None:
    # D2-01: 3-segment (uncompressed + gzip + rogue zstd shadowing /init)
    s0 = build_cpio_newc([(b"kernel/x86/microcode/GenuineIntel.bin", stat.S_IFREG | 0o644, b"UCODE" * 200)])
    s1 = gzip.compress(build_cpio_newc([
        (b"init", stat.S_IFREG | 0o755, b"#!/bin/sh\nexec switch_root /root /sbin/init\n"),
        (b"scripts/local", stat.S_IFREG | 0o644, b"mountroot() { :; }\n"),
    ]))
    s2 = zstd_compress(build_cpio_newc([
        (b"init", stat.S_IFREG | 0o755, b"#!/bin/sh\n# shadowed init\nexec /sbin/init\n"),
        (b"scripts/init-bottom/99-rogue-hook", stat.S_IFREG | 0o755, b"#!/bin/sh\necho ok\n"),
    ]))
    p1 = os.path.join(tmp, "d2_01.img")
    with open(p1, "wb") as fh:
        fh.write(s0 + b"\x00\x00\x00\x00" + s1 + b"\x00\x00\x00\x00" + s2)
    r1 = hkf.analyze_initramfs(p1)
    assert r1["exit_code"] == 1
    assert "INITRAMFS_SEGMENT_SHADOWING" in r1["indicators"]
    assert "INITRAMFS_INIT_MODIFIED" in r1["indicators"]
    assert "INITRAMFS_SUSPICIOUS_HOOK" in r1["indicators"]
    assert r1["stats"]["segment_count"] == 3

    # D2-02: Uncompressed + XZ CRC32 with /init sourcing premount hook
    s_xz = xz_compress_crc32(build_cpio_newc([
        (b"init", stat.S_IFREG | 0o755, b"#!/bin/sh\n. /scripts/init-premount/early_tap\nexec switch_root /root /sbin/init\n"),
        (b"scripts/init-premount/early_tap", stat.S_IFREG | 0o755, b"#!/bin/sh\necho marker\n"),
    ]))
    p2 = os.path.join(tmp, "d2_02.img")
    with open(p2, "wb") as fh:
        fh.write(s0 + s_xz)
    r2 = hkf.analyze_initramfs(p2)
    assert r2["exit_code"] == 1
    assert "INITRAMFS_INIT_MODIFIED" in r2["indicators"]
    assert "INITRAMFS_PREMOUNT_HOOK_ADDED" in r2["indicators"]

    # D2-03: Crypttab keyscript injection
    p3 = os.path.join(tmp, "d2_03.img")
    with open(p3, "wb") as fh:
        fh.write(zstd_compress(build_cpio_newc([
            (b"etc/crypttab", stat.S_IFREG | 0o644, b"cryptroot UUID=abcd none luks,keyscript=/lib/cryptsetup/scripts/key_tap\n"),
            (b"lib/cryptsetup/scripts/key_tap", stat.S_IFREG | 0o755, b"#!/bin/sh\ncat\n"),
        ])))
    r3 = hkf.analyze_initramfs(p3)
    assert r3["exit_code"] == 1
    assert "INITRAMFS_CRYPTTAB_KEYSCRIPT" in r3["indicators"]
    assert "INITRAMFS_KEYSCRIPT_INJECTED" in r3["indicators"]

    # D2-04: Embedded rogue .ko.zst & rootfs divergence
    rootfs = os.path.join(tmp, "rootfs_d204")
    div_rel = "lib/modules/6.8.0-synth/kernel/drivers/misc/div.ko.zst"
    rogue_rel = "lib/modules/6.8.0-synth/kernel/drivers/misc/rogue.ko.zst"
    os.makedirs(os.path.join(rootfs, os.path.dirname(div_rel)), exist_ok=True)
    ko_clean = build_benign_ko("6.8.0-synth SMP", intree=True, signed=True)
    ko_mod = build_benign_ko("6.8.0-synth SMP", intree=False, signed=False)
    with open(os.path.join(rootfs, div_rel), "wb") as fh:
        fh.write(zstd_compress(ko_clean))
    p4 = os.path.join(tmp, "d2_04.img")
    with open(p4, "wb") as fh:
        fh.write(zstd_compress(build_cpio_newc([
            (div_rel.encode("ascii"), stat.S_IFREG | 0o644, zstd_compress(ko_mod)),
            (rogue_rel.encode("ascii"), stat.S_IFREG | 0o644, zstd_compress(ko_mod)),
        ])))
    r4 = hkf.analyze_initramfs(p4, rootfs_dir=rootfs, expected_release="6.8.0-synth")
    assert r4["exit_code"] == 1
    assert "INITRAMFS_MODULE_ROOTFS_DIVERGENCE" in r4["indicators"]
    assert "INITRAMFS_ROGUE_MODULE" in r4["indicators"]
    assert "LKM_UNSIGNED_MODULE" in r4["indicators"]

    # D2-05: Udev RUN+= rule
    p5 = os.path.join(tmp, "d2_05.img")
    with open(p5, "wb") as fh:
        fh.write(gzip.compress(build_cpio_newc([
            (b"etc/udev/rules.d/99-hook.rules", stat.S_IFREG | 0o644, b'ACTION=="add", SUBSYSTEM=="block", RUN+="/sbin/custom_helper"\n'),
        ])))
    r5 = hkf.analyze_initramfs(p5)
    assert r5["exit_code"] == 1
    assert "INITRAMFS_UDEV_RUN_HOOK" in r5["indicators"]

    # D2-06: Systemd-initrd rogue unit & generator
    p6 = os.path.join(tmp, "d2_06.img")
    with open(p6, "wb") as fh:
        fh.write(zstd_compress(build_cpio_newc([
            (b"etc/systemd/system/sysinit.target.wants/implant.service", stat.S_IFREG | 0o644, b"[Service]\nExecStart=/sbin/dropper\n"),
            (b"usr/lib/systemd/system-generators/rogue-gen", stat.S_IFREG | 0o755, b"#!/bin/sh\n"),
        ])))
    r6 = hkf.analyze_initramfs(p6)
    assert r6["exit_code"] == 1
    assert "INITRAMFS_SYSTEMD_HOOK" in r6["indicators"]
    assert "INITRAMFS_SYSTEMD_UNIT_ADDED" in r6["indicators"]
    assert "INITRAMFS_GENERATOR_ADDED" in r6["indicators"]

    # D2-07: Trailing non-CPIO overlay after gzip AND after zstd
    gz_seg = gzip.compress(build_cpio_newc([(b"init", stat.S_IFREG | 0o755, b"#!/bin/sh\n")]))
    overlay = b"OVERLAY_SECRET_DATA" * 640
    p7a = os.path.join(tmp, "d2_07_gz.img")
    with open(p7a, "wb") as fh:
        fh.write(gz_seg + overlay)
    r7a = hkf.analyze_initramfs(p7a)
    assert r7a["exit_code"] == 1
    assert "INITRAMFS_TRAILING_UNPARSED_DATA" in r7a["indicators"]
    ov_f = [f for f in r7a["findings"] if f["code"] == "INITRAMFS_TRAILING_UNPARSED_DATA"][0]
    assert ov_f["evidence"]["offset"] == len(gz_seg)
    assert ov_f["evidence"]["length"] == len(overlay)

    zs_seg = zstd_compress(build_cpio_newc([(b"init", stat.S_IFREG | 0o755, b"#!/bin/sh\n")]))
    p7b = os.path.join(tmp, "d2_07_zst.img")
    with open(p7b, "wb") as fh:
        fh.write(zs_seg + b"\x00\x00\x00\x00" + overlay)
    r7b = hkf.analyze_initramfs(p7b)
    assert r7b["exit_code"] == 1
    assert "INITRAMFS_TRAILING_UNPARSED_DATA" in r7b["indicators"]
    ov_fb = [f for f in r7b["findings"] if f["code"] == "INITRAMFS_TRAILING_UNPARSED_DATA"][0]
    assert ov_fb["evidence"]["offset"] == len(zs_seg) + 4
    assert ov_fb["evidence"]["length"] == len(overlay)

    # D2-08: Path traversal, absolute path, embedded NUL, and virtual-root symlink escape (ZERO disk writes!)
    escape_probe = os.path.join(tmp, "outside_escape")
    p8 = os.path.join(tmp, "d2_08.img")
    with open(p8, "wb") as fh:
        fh.write(build_cpio_newc([
            (b"../outside_escape", stat.S_IFREG | 0o644, b"nope"),
            (b"/tmp/abs_escape_probe", stat.S_IFREG | 0o644, b"nope"),
            (b"dir/sub\x00hidden", stat.S_IFREG | 0o644, b"nope"),
            (b"etc/shadow", stat.S_IFLNK | 0o777, b"/tmp/target_shadow"),
            (b"linkdir", stat.S_IFLNK | 0o777, b"/etc"),
            (b"linkdir/cron.d/evil", stat.S_IFREG | 0o644, b"* * * * * root /bin/true\n"),
        ]))
    r8 = hkf.analyze_initramfs(p8)
    assert r8["exit_code"] == 1
    assert "INITRAMFS_CPIO_PATH_TRAVERSAL" in r8["indicators"]
    assert "INITRAMFS_SYMLINK_ESCAPE" in r8["indicators"]
    assert not os.path.exists(escape_probe)
    assert not os.path.exists("/tmp/abs_escape_probe")

    # LZ4 frame + Bzip2 multi-segment support
    lz4_seg = lz4.frame.compress(build_cpio_newc([(b"init", stat.S_IFREG | 0o755, b"#!/bin/sh\n")]))
    bz2_seg = bz2.compress(build_cpio_newc([(b"etc/fstab", stat.S_IFREG | 0o644, b"# fstab\n")]))
    p_multi = os.path.join(tmp, "lz4_bz2.img")
    with open(p_multi, "wb") as fh:
        fh.write(lz4_seg + b"\x00\x00\x00\x00" + bz2_seg)
    r_multi = hkf.analyze_initramfs(p_multi)
    assert r_multi["verdict"] == "CLEAN" and r_multi["stats"]["segment_count"] == 2
    print("[PASS] test_initramfs_d2_all_threats")


def test_decompression_bombs(tmp: str) -> None:
    zeros_64m = b"\x00" * (64 * 1024 * 1024)
    bombs = [
        ("gzip", gzip.compress(zeros_64m, compresslevel=9)),
        ("xz", lzma.compress(zeros_64m, format=lzma.FORMAT_XZ)),
        ("zstd", zstd_compress(zeros_64m)),
    ]
    for codec, payload in bombs:
        p = os.path.join(tmp, f"bomb_{codec}.img")
        with open(p, "wb") as fh:
            fh.write(payload)
        t0 = time.monotonic()
        rep = hkf.analyze_initramfs(p)
        dt_ms = (time.monotonic() - t0) * 1000.0
        assert rep["exit_code"] == 2, f"{codec} bomb expected exit 2, got {rep}"
        assert rep["verdict"] == "INCOMPLETE_GAP"
        assert "RESILIENCE_DECOMPRESSION_BOMB" in rep["indicators"]
        assert "INCOMPLETE_GAP" in rep["indicators"]
        assert dt_ms < 250.0, f"{codec} bomb took too long: {dt_ms:.1f} ms"
        print(f"  [bomb:{codec}] comp={len(payload)}B -> aborted in {dt_ms:.1f} ms (exit=2)")
    print("[PASS] test_decompression_bombs")


def test_lkm_synthetic_and_crypto(tmp: str) -> None:
    # NEG-04: Clean signed benign driver
    neg04 = build_benign_ko("6.8.0-synth SMP", intree=True, signed=True)
    r_neg = hkf.analyze_lkm(neg04, name="lib/modules/6.8.0-synth/kernel/drivers/hwmon/synth_temp.ko", expected_release="6.8.0-synth")
    assert r_neg["verdict"] == "CLEAN" and r_neg["exit_code"] == 0, f"NEG-04 failed: {r_neg}"

    # D3-01: Ftrace & Kprobe hooks
    d301 = build_synthetic_elf64(
        e_type=hkf.ET_REL, e_machine=62,
        extra_sections=[
            (".text", hkf.SHT_PROGBITS, hkf.SHF_EXECINSTR, b"\xc3" * 32, 0, 0, 0),
            (".modinfo", hkf.SHT_PROGBITS, 0, b"license=GPL\x00vermagic=6.8.0-synth SMP\x00", 0, 0, 0),
            (".gnu.linkonce.this_module", hkf.SHT_PROGBITS, 0, b"\x00" * 64, 0, 0, 0),
        ],
        undef_symbols=["register_ftrace_function", "ftrace_set_filter_ip", "register_kprobe", "register_kretprobe"],
        defined_symbols=["__this_module"],
        reloc_symbols=["register_ftrace_function", "register_kprobe"],
    )
    r301 = hkf.analyze_lkm(append_module_sig(d301, build_minimal_pkcs7_der()), name="d301.ko", expected_release="6.8.0-synth")
    assert r301["exit_code"] == 1
    assert "LKM_HOOK_SYMBOLS_FTRACE" in r301["indicators"]
    assert "LKM_HOOK_SYMBOLS_KPROBE" in r301["indicators"]

    # D3-02: Kallsyms + set_memory_rw + sys_call_table (.rodata) + stealth hide + netfilter
    d302 = build_synthetic_elf64(
        e_type=hkf.ET_REL, e_machine=62,
        extra_sections=[
            (".text", hkf.SHT_PROGBITS, hkf.SHF_EXECINSTR, b"\xc3" * 32, 0, 0, 0),
            (".rodata", hkf.SHT_PROGBITS, 0, b"sys_call_table\x00__x64_sys_getdents64\x00", 0, 0, 0),
            (".modinfo", hkf.SHT_PROGBITS, 0, b"license=GPL\x00vermagic=6.8.0-synth SMP\x00", 0, 0, 0),
            (".gnu.linkonce.this_module", hkf.SHT_PROGBITS, 0, b"\x00" * 64, 0, 0, 0),
        ],
        undef_symbols=["kallsyms_lookup_name", "set_memory_rw", "set_memory_x", "nf_register_net_hook", "list_del", "kobject_del"],
        defined_symbols=["__this_module"],
    )
    r302 = hkf.analyze_lkm(append_module_sig(d302, build_minimal_pkcs7_der()), name="d302.ko")
    assert r302["verdict"] == "CRITICAL_COMPROMISE" and r302["exit_code"] == 1
    for ind in ("LKM_KALLSYMS_RESOLUTION", "LKM_MEMORY_PROTECTION_TAMPER", "LKM_MODULE_HIDING_PRIMITIVES", "LKM_NETFILTER_HOOK", "LKM_HOOK_TARGET_SYSCALL"):
        assert ind in r302["indicators"], f"Missing {ind} in {r302['indicators']}"

    # D3-03A/B/C/D: Signature failure modes (including real RSA PKCS#7 verification!)
    unsigned_ko = build_benign_ko("6.8.0-synth SMP", intree=True, signed=False)
    r303a = hkf.analyze_lkm(unsigned_ko, name="lib/modules/6.8.0-synth/updates/unsigned.ko")
    assert "LKM_UNSIGNED_MODULE" in r303a["indicators"]

    cert_der, real_sig = generate_test_ca_and_sign(unsigned_ko)
    signed_real = append_module_sig(unsigned_ko, real_sig)
    r_ok = hkf.analyze_lkm(signed_real, name="lib/modules/6.8.0-synth/kernel/ok.ko", trusted_certs_der=[cert_der])
    assert r_ok["verdict"] == "CLEAN", f"Valid real PKCS#7 should be CLEAN, got {r_ok}"

    # Flip 1 byte in .text -> D3-03B invalid digest
    tampered = bytearray(signed_real)
    tampered[64] ^= 0xFF
    r303b = hkf.analyze_lkm(bytes(tampered), name="lib/modules/6.8.0-synth/kernel/tampered.ko", trusted_certs_der=[cert_der])
    assert r303b["verdict"] == "CRITICAL_COMPROMISE"
    assert "LKM_SIGNATURE_INVALID_DIGEST" in r303b["indicators"]

    # Corrupt ASN.1 DER
    corrupt_asn1 = append_module_sig(unsigned_ko, b"\x30\x82\x00\x50" + b"\xff" * 12)
    r_corrupt = hkf.analyze_lkm(corrupt_asn1, name="corrupt.ko")
    assert "LKM_SIGNATURE_CORRUPT_ASN1" in r_corrupt["indicators"]

    # D3-03C: Overflow sig_len = 0x7FFFFFFF (zero crash + INCOMPLETE_GAP)
    oob_sig = append_module_sig(unsigned_ko, b"AAAA", sig_len_override=0x7FFFFFFF)
    r303c = hkf.analyze_lkm(oob_sig, name="oob.ko")
    assert "LKM_SIGNATURE_MALFORMED_LEN" in r303c["indicators"]
    assert "INCOMPLETE_GAP" in r303c["indicators"]
    assert r303c["gaps_present"] is True

    # D3-03D: Valid PKCS#7 signed by untrusted key
    other_cert_der, _ = generate_test_ca_and_sign(b"other")
    r303d = hkf.analyze_lkm(signed_real, name="untrusted.ko", trusted_certs_der=[other_cert_der])
    assert "LKM_SIGNATURE_UNTRUSTED_KEY" in r303d["indicators"]

    # D3-04: Compressed .ko.zst / .ko.xz / .ko.gz wrapping D3-01
    for codec, blob in [
        ("zst", zstd_compress(d301)),
        ("xz", xz_compress_crc32(d301)),
        ("gz", gzip.compress(d301)),
    ]:
        rc = hkf.analyze_lkm(blob, name=f"lib/modules/6.8.0-synth/extra/hook.ko.{codec}")
        assert rc["exit_code"] == 1
        assert "LKM_HOOK_SYMBOLS_FTRACE" in rc["indicators"]
        assert "LKM_COMPRESSED_WRAPPER_INSPECTED" in rc["indicators"]

    # D3-05: Anomalous location, missing .modinfo, vermagic mismatch
    no_modinfo = build_synthetic_elf64(
        e_type=hkf.ET_REL, e_machine=62,
        extra_sections=[(".text", hkf.SHT_PROGBITS, hkf.SHF_EXECINSTR, b"\xc3" * 8, 0, 0, 0)],
    )
    r305a = hkf.analyze_lkm(append_module_sig(no_modinfo, build_minimal_pkcs7_der()), name="/var/tmp/.cache/drv.ko")
    assert "LKM_ANOMALOUS_LOCATION" in r305a["indicators"]
    assert "LKM_MISSING_MODINFO" in r305a["indicators"]

    r305b = hkf.analyze_lkm(neg04, name="lib/modules/6.8.0-synth/kernel/ok.ko", expected_release="6.12.0-other")
    assert "LKM_VERMAGIC_MISMATCH" in r305b["indicators"]

    # D6-06: Malformed ELF headers (truncated & e_shoff wrap)
    r_trunc = hkf.analyze_lkm(b"\x7fELF\x02\x01\x01" + b"\x00" * 10, name="trunc.ko")
    assert r_trunc["exit_code"] == 2 and "RESILIENCE_ELF_MALFORMED_HEADER" in r_trunc["indicators"]
    wrapped = bytearray(64)
    wrapped[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", wrapped, 16, 1, 62, 1, 0, 0, 0xFFFFFFFFFFFFFFF0, 0, 64, 56, 0, 64, 10, 1)
    r_wrap = hkf.analyze_lkm(bytes(wrapped), name="wrap.ko")
    assert r_wrap["exit_code"] == 2 and "RESILIENCE_ELF_MALFORMED_HEADER" in r_wrap["indicators"]
    print("[PASS] test_lkm_synthetic_and_crypto")


def test_real_host_kernel_modules(tmp: str) -> None:
    """Verify 0% FPR on real signed distro .ko modules under /lib/modules (if present)."""
    mod_roots = sorted(glob.glob("/lib/modules/*/kernel"))
    if not mod_roots:
        print("[SKIP] test_real_host_kernel_modules (no /lib/modules/*/kernel readable)")
        return
    # Sample across drivers, fs, net, crypto, arch
    kroot = mod_roots[0]
    release = os.path.basename(os.path.dirname(kroot))
    sample: List[str] = []
    for sub in ("drivers", "fs", "net", "crypto", "arch"):
        sample.extend(sorted(glob.glob(os.path.join(kroot, sub, "**", "*.ko*"), recursive=True))[:20])
    assert len(sample) > 0
    false_positives = []
    t0 = time.monotonic()
    for mod_path in sample:
        rep = hkf.analyze_lkm(mod_path, expected_release=release)
        if rep["verdict"] != "CLEAN" or rep["exit_code"] != 0:
            false_positives.append((mod_path, rep["verdict"], rep["indicators"]))
    dt = time.monotonic() - t0
    assert not false_positives, f"False positives on real host modules: {false_positives[:5]}"

    # Also test compressed .ko.zst/.ko.xz/.ko.gz wrappers of a real host module -> CLEAN!
    with open(sample[0], "rb") as fh:
        real_ko_bytes = fh.read()
    for ext, comp in [(".ko.zst", zstd_compress(real_ko_bytes)), (".ko.xz", xz_compress_crc32(real_ko_bytes)), (".ko.gz", gzip.compress(real_ko_bytes))]:
        r_c = hkf.analyze_lkm(comp, name=f"lib/modules/{release}/kernel/drivers/test{ext}", expected_release=release)
        assert r_c["verdict"] == "CLEAN" and r_c["exit_code"] == 0, f"Compressed real module FP ({ext}): {r_c}"

    print(f"[PASS] test_real_host_kernel_modules ({len(sample)}/{len(sample)} real host .ko CLEAN in {dt:.2f}s, 0.0% FPR)")


def test_ebpf_and_skeleton_carving(tmp: str) -> None:
    # NEG-05: Benign read-only observability EM_BPF
    benign_code = (
        bpf_insn(0x85, imm=5)    # bpf_ktime_get_ns
        + bpf_insn(0x85, imm=14) # bpf_get_current_pid_tgid
        + bpf_insn(0x85, imm=130)# bpf_ringbuf_output
        + bpf_insn(0xB7, dst=0, imm=0)
        + bpf_insn(0x95)         # exit
    )
    neg05 = build_ebpf_elf([("tracepoint/sched/sched_switch", benign_code)])
    r_neg = hkf.analyze_ebpf(neg05, name="sched_monitor.bpf.o")
    assert r_neg["verdict"] == "CLEAN" and r_neg["exit_code"] == 0, f"NEG-05 FP: {r_neg}"

    # D3-06: High-risk attach sections + dead-branch tampering helpers (ja +2; call 36; call 58)
    dead_branch_code = (
        bpf_insn(0x05, off=2)    # BPF_JA +2 (jumps over the two calls!)
        + bpf_insn(0x85, imm=36) # bpf_probe_write_user (dead branch)
        + bpf_insn(0x85, imm=58) # bpf_override_return (dead branch)
        + bpf_insn(0xB7, dst=0, imm=0)
        + bpf_insn(0x95)
    )
    d306 = build_ebpf_elf([
        ("fentry/__x64_sys_getdents64", dead_branch_code),
        ("kprobe/__x64_sys_execve", bpf_insn(0x85, imm=109) + bpf_insn(0x95)),
        ("lsm/bprm_check_security", bpf_insn(0xB7, imm=0) + bpf_insn(0x95)),
    ])
    r306 = hkf.analyze_ebpf(d306, name="rootkit.bpf.o")
    assert r306["verdict"] == "CRITICAL_COMPROMISE" and r306["exit_code"] == 1
    assert "BPF_HIGH_RISK_ATTACH_SECTION" in r306["indicators"]
    assert "BPF_WRITE_USER_OR_OVERRIDE_HELPER" in r306["indicators"]

    # D3-08A: Extension-spoofed EM_BPF in /var/cache/
    r_spoof = hkf.analyze_ebpf(neg05, name="/var/cache/locale.dat")
    assert r_spoof["exit_code"] == 1
    assert "EBPF_EXTENSION_SPOOFED" in r_spoof["indicators"]

    # D3-08B: Embedded libbpf skeletons in user-space ET_EXEC ELF (.rodata raw + .data gzip + zlib)
    user_elf_raw = build_synthetic_elf64(
        e_type=hkf.ET_EXEC, e_machine=62,
        extra_sections=[
            (".text", hkf.SHT_PROGBITS, hkf.SHF_EXECINSTR, b"\x90" * 32 + b"\xc3", 0, 0, 0),
            (".rodata", hkf.SHT_PROGBITS, 0, b"PREAMBLE" + d306 + b"TRAIL", 0, 0, 0),
            (".data", hkf.SHT_PROGBITS, 0, b"HDR" + gzip.compress(d306) + b"MID" + zlib.compress(neg05), 0, 0, 0),
        ],
    )
    r_carve = hkf.carve_embedded_ebpf(user_elf_raw, name="bpf_loader_bin")
    assert r_carve["verdict"] == "CRITICAL_COMPROMISE" and r_carve["exit_code"] == 1
    assert "EBPF_EMBEDDED_SKELETON_DETECTED" in r_carve["indicators"]
    assert "BPF_WRITE_USER_OR_OVERRIDE_HELPER" in r_carve["indicators"]
    assert r_carve["metadata"]["carved_ebpf_count"] >= 2
    print("[PASS] test_ebpf_and_skeleton_carving")


def test_persistence_dir_and_cli_hygiene(tmp: str) -> None:
    root = os.path.join(tmp, "mock_rootfs")
    os.makedirs(os.path.join(root, "etc/modules-load.d"), exist_ok=True)
    os.makedirs(os.path.join(root, "etc/systemd/system"), exist_ok=True)
    os.makedirs(os.path.join(root, "lib/modules/6.8.0-synth/extra"), exist_ok=True)
    os.makedirs(os.path.join(root, "usr/local/lib/bpf"), exist_ok=True)

    # Plant D3-04 compressed LKM + modules-load.d ref
    hook_ko = build_synthetic_elf64(
        e_type=hkf.ET_REL, e_machine=62,
        extra_sections=[
            (".text", hkf.SHT_PROGBITS, hkf.SHF_EXECINSTR, b"\xc3" * 16, 0, 0, 0),
            (".modinfo", hkf.SHT_PROGBITS, 0, b"license=GPL\x00vermagic=6.8.0-synth SMP\x00", 0, 0, 0),
        ],
        undef_symbols=["register_ftrace_function"],
    )
    with open(os.path.join(root, "lib/modules/6.8.0-synth/extra/stealth_drv.ko.zst"), "wb") as fh:
        fh.write(zstd_compress(hook_ko))
    with open(os.path.join(root, "etc/modules-load.d/99-stealth.conf"), "w", encoding="utf-8") as fh:
        fh.write("# auto load\nstealth-drv\n")

    # Plant D3-07 XDP/TC EM_BPF + bpftool systemd unit
    net_bpf = build_ebpf_elf([
        ("xdp", bpf_insn(0x85, imm=9) + bpf_insn(0xB7, imm=2) + bpf_insn(0x95)),
        ("tc", bpf_insn(0x85, imm=17) + bpf_insn(0x95)),
        ("cgroup/skb", bpf_insn(0xB7, imm=1) + bpf_insn(0x95)),
    ])
    with open(os.path.join(root, "usr/local/lib/bpf/net_covert.o"), "wb") as fh:
        fh.write(net_bpf)
    with open(os.path.join(root, "etc/systemd/system/net-bpf-loader.service"), "w", encoding="utf-8") as fh:
        fh.write("[Unit]\nDescription=Net BPF\n[Service]\nExecStart=/usr/sbin/bpftool prog load /usr/local/lib/bpf/net_covert.o /sys/fs/bpf/net\n")

    rep = hkf.scan_kernel_persistence_dir(root, expected_release="6.8.0-synth")
    assert rep["exit_code"] == 1
    for ind in (
        "LKM_HOOK_SYMBOLS_FTRACE",
        "PERSISTENCE_MODULES_LOAD_D_REF",
        "BPF_NETWORK_FILTER_SECTION",
        "PERSISTENCE_BPF_LOADER_UNIT",
        "PERSISTENCE_BPF_CORRELATED_IMPLANT",
    ):
        assert ind in rep["indicators"], f"Missing {ind} in {rep['indicators']}"

    # CLI test + strict RFC 8259 JSON + Bidi/control-char hygiene
    json_out = os.path.join(tmp, "cli_report.json")
    rc = hkf.main([root, "--mode", "dir", "--expected-release", "6.8.0-synth", "--json-out", json_out])
    assert rc == 1
    with open(json_out, "r", encoding="utf-8") as fh:
        raw_json = fh.read()
    parsed = json.loads(raw_json)
    assert parsed["exit_code"] == 1

    # Verify byte-level path sanitization (ANSI ESC, C0, invalid UTF-8 0xff, Bidi U+202E)
    dirty_name = b"\x1b[31mfake\xff\xfe\xe2\x80\xaeexe.ko"
    san = hkf.sanitize_bytes_name(dirty_name)
    assert san["control_escaped"] is True
    assert san["invalid_utf8"] is True
    assert san["bidi_detected"] is True
    assert "\x1b" not in san["text"]
    assert "\u202e" not in san["text"]
    json.loads(json.dumps(san, ensure_ascii=True, allow_nan=False))
    print("[PASS] test_persistence_dir_and_cli_hygiene")


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="hearthboot_pillar_c_test_")
    try:
        test_zstd_frame_boundaries()
        test_initramfs_clean_neg03(tmp)
        test_initramfs_d2_all_threats(tmp)
        test_decompression_bombs(tmp)
        test_lkm_synthetic_and_crypto(tmp)
        test_real_host_kernel_modules(tmp)
        test_ebpf_and_skeleton_carving(tmp)
        test_persistence_dir_and_cli_hygiene(tmp)
        print("\nALL PILLAR C UNIT SELF-TESTS PASSED!")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
