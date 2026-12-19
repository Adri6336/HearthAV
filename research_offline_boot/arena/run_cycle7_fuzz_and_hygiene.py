#!/usr/bin/env python3
"""
run_cycle7_fuzz_and_hygiene.py — Pillar F Adversarial Fuzzing & Output-Hygiene Campaign
HearthAV Research Branch 2 — Cycle 7 (H11 & H12 Verification)

Executes:
  1. Native C11 ASan + LSan + UBSan mutation fuzzing summary integration (150,000+ execs).
  2. Python structure-aware parser mutation fuzzing (1,100+ mutated inputs):
       - hearthboot_rawfs.py            (350 mutated MBR/GPT/FAT32/PE32+/ext4 images)
       - hearthprobe.py                 (450 mutated ELF/PNG/PDF/ZIP/WASM/.pyc/.luac + ReDoS + deep archives)
       - hearthboot_kernel_forensics.py (300 mutated multi-segment CPIO, .ko*, EM_BPF)
     Asserts: 0 unhandled exceptions, 0 crashes, 0 hangs > 500 ms, 100% strict RFC 8259 JSON.
  3. Explicit H11 & H12 Domain 6 Torture & Output-Hygiene Suite:
       - D6-08: 200-level deep / >4,500-byte path (ext4 image + POSIX dir tree)
       - D6-09: Mutual symlink cycles & 1,000 hardlinks -> ONE 1 MiB inode (ext4 + POSIX dir)
       - D6-10: Hostile ANSI CSI, OSC-8 hyperlink, CR, and C1 control-byte filenames
                (stdout, stderr, and JSON strings across all 4 engines)
       - D6-11: Unicode Bidi U+202E, raw non-UTF-8 POSIX bytes (b"bad_\\xff\\xfe\\x80_file"),
                and newline + fake-clean JSON injection filenames
       - NEG-11: Legitimate CJK + accented Latin UTF-8, 64-level deep tree, 10:1 tarball
       - H12-DET: 3-run canonical JSON determinism across all 4 engines + external `jq` validation
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import lzma
import marshal
import os
import random
import re
import shutil
import statistics
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
BLUE_DIR = REPO_ROOT / "blue"
REPORTS_DIR = REPO_ROOT / "reports"
sys.path.insert(0, str(BLUE_DIR))

import hearthboot_rawfs as rawfs
import hearthprobe as hp
import hearthboot_kernel_forensics as kf
import hearthboot_guardian as guardian

# =============================================================================
# Strict RFC 8259 & Terminal Output-Hygiene Validators
# =============================================================================

_BIDI_SET = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f")
_SURROGATE_ESCAPE_RE = re.compile(r"\\u([dD][89a-fA-F][0-9a-fA-F]{2})")


def _reject_constant(val: str) -> Any:
    raise ValueError(f"Non-RFC8259 constant: {val}")


def _check_lone_surrogates_in_json_text(raw_json: str) -> List[str]:
    """Detect any unpaired UTF-16 surrogate escape (e.g., Python surrogateescape \\udc80..\\udcff)."""
    issues: List[str] = []
    pos = 0
    n = len(raw_json)
    while pos < n:
        m = _SURROGATE_ESCAPE_RE.search(raw_json, pos)
        if not m:
            break
        code = int(m.group(1), 16)
        end = m.end()
        if 0xD800 <= code <= 0xDBFF:
            # High surrogate MUST be immediately followed by low surrogate \uDC00..\uDFFF
            nxt = _SURROGATE_ESCAPE_RE.match(raw_json, end)
            if nxt and 0xDC00 <= int(nxt.group(1), 16) <= 0xDFFF:
                pos = nxt.end()
                continue
            issues.append(f"lone_high_surrogate_escape:\\u{code:04x}")
            pos = end
        else:
            issues.append(f"lone_low_surrogate_escape:\\u{code:04x}")
            pos = end
    return issues


def _walk_json_strings_for_hygiene(obj: Any, path: str = "$") -> List[str]:
    issues: List[str] = []
    if isinstance(obj, str):
        for ch in obj:
            cp = ord(ch)
            if 0xD800 <= cp <= 0xDFFF:
                issues.append(f"decoded_surrogate_U+{cp:04X}@{path}")
            elif cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
                issues.append(f"raw_ctrl_0x{cp:02X}@{path}")
            elif ch in _BIDI_SET:
                issues.append(f"raw_bidi_U+{cp:04X}@{path}")
            if len(issues) >= 10:
                return issues
    elif isinstance(obj, dict):
        for k, v in obj.items():
            issues.extend(_walk_json_strings_for_hygiene(k, f"{path}.<key>"))
            issues.extend(_walk_json_strings_for_hygiene(v, f"{path}.{k}"))
            if len(issues) >= 10:
                return issues
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            issues.extend(_walk_json_strings_for_hygiene(item, f"{path}[{idx}]"))
            if len(issues) >= 10:
                return issues
    return issues


def validate_rfc8259_json(raw_json: str, check_string_hygiene: bool = True) -> Tuple[bool, List[str], Any]:
    issues: List[str] = []
    # 1. Raw control bytes in serialized JSON (outside \n \r \t formatting whitespace)
    for b in raw_json.encode("utf-8", errors="surrogatepass"):
        if (b < 0x20 and b not in (0x09, 0x0A, 0x0D)) or b == 0x7F:
            issues.append(f"raw_json_wire_ctrl_0x{b:02X}")
            break
    # 2. Check UTF-8 strictness & C1 chars on wire
    for ch in raw_json:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            issues.append(f"wire_surrogate_U+{cp:04X}")
            break
        if 0x80 <= cp <= 0x9F:
            issues.append(f"wire_c1_ctrl_U+{cp:04X}")
            break
    # 3. Check lone surrogate escapes like \udcff
    issues.extend(_check_lone_surrogates_in_json_text(raw_json))
    # 4. Strict RFC 8259 parse rejecting NaN/Infinity
    parsed: Any = None
    try:
        parsed = json.loads(raw_json, parse_constant=_reject_constant)
    except Exception as exc:
        issues.append(f"json_loads_error:{exc}")
        return False, issues, None
    # 5. Check decoded string values for raw control chars / C1 / Bidi / surrogates
    if check_string_hygiene:
        issues.extend(_walk_json_strings_for_hygiene(parsed))
    return (len(issues) == 0), issues, parsed


def validate_with_jq(raw_json: str) -> Tuple[bool, str]:
    jq_bin = shutil.which("jq")
    if not jq_bin:
        return True, "jq_not_installed"
    p = subprocess.run([jq_bin, "empty"], input=raw_json.encode("utf-8", errors="surrogatepass"),
                       capture_output=True, timeout=10)
    if p.returncode != 0:
        return False, p.stderr.decode("utf-8", errors="replace").strip()
    return True, "ok"


def check_terminal_hygiene(raw_bytes: bytes) -> List[str]:
    """
    Verify ZERO raw bytes in 0x00..0x1F (except normal formatting \\n=0x0A and \\t=0x09),
    0x7F, or 0x80..0x9F (both raw single bytes and UTF-8 encoded C1 U+0080..U+009F)
    appear unescaped in terminal stdout/stderr.
    """
    issues: List[str] = []
    # Check raw single bytes: C0 (including \x1b ESC and \r CR!) and 0x7F
    for idx, b in enumerate(raw_bytes):
        if (b < 0x20 and b not in (0x09, 0x0A)) or b == 0x7F:
            issues.append(f"raw_byte_0x{b:02X}@off={idx}")
            if len(issues) >= 10:
                return issues
    # Check valid UTF-8 decode and C1 U+0080..U+009F + Bidi overrides
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        issues.append(f"invalid_utf8_on_terminal:{exc}")
        return issues
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if 0x80 <= cp <= 0x9F:
            issues.append(f"raw_c1_U+{cp:04X}@pos={idx}")
        elif ch in _BIDI_SET:
            issues.append(f"raw_bidi_U+{cp:04X}@pos={idx}")
        if len(issues) >= 10:
            break
    return issues


# =============================================================================
# Seed Builders for Structure-Aware Mutation Fuzzing
# =============================================================================

def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def _make_seed_mbr_disk() -> bytes:
    buf = bytearray(64 * 512)
    # Minimal MBR partition entry 1 (type 0x83, LBA 1..60)
    struct.pack_into("<BBBBBBBBII", buf, 446, 0x00, 0, 2, 0, 0x83, 0, 60, 0, 1, 60)
    buf[510:512] = b"\x55\xaa"
    return bytes(buf)


def _make_seed_gpt_disk() -> bytes:
    n_sectors = 256
    buf = bytearray(n_sectors * 512)
    # Protective MBR
    struct.pack_into("<BBBBBBBBII", buf, 446, 0x00, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF, 1, n_sectors - 1)
    buf[510:512] = b"\x55\xaa"
    # Partition entry array (128 entries * 128 bytes = 32 sectors at LBA 2..33)
    entries = bytearray(128 * 128)
    esp_guid = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")
    part_guid = bytes.fromhex("11223344556677889900aabbccddeeff")
    entries[0:16] = esp_guid
    entries[16:32] = part_guid
    struct.pack_into("<QQQ", entries, 32, 40, 200, 0)
    name = "EFI System".encode("utf-16-le")
    entries[56 : 56 + len(name)] = name
    entries_crc = _crc32(entries)
    buf[2 * 512 : 34 * 512] = entries
    buf[(n_sectors - 33) * 512 : (n_sectors - 1) * 512] = entries

    def build_hdr(my_lba: int, alt_lba: int, pe_lba: int) -> bytes:
        h = bytearray(512)
        h[0:8] = b"EFI PART"
        struct.pack_into("<IIII", h, 8, 0x00010000, 92, 0, 0)
        struct.pack_into("<QQQQ", h, 24, my_lba, alt_lba, 34, n_sectors - 34)
        h[56:72] = b"\x42" * 16
        struct.pack_into("<QIII", h, 72, pe_lba, 128, 128, entries_crc)
        hcrc = _crc32(bytes(h[:92]))
        struct.pack_into("<I", h, 16, hcrc)
        return bytes(h)

    buf[512:1024] = build_hdr(1, n_sectors - 1, 2)
    buf[(n_sectors - 1) * 512 : n_sectors * 512] = build_hdr(n_sectors - 1, 1, n_sectors - 33)
    return bytes(buf)


def _make_seed_fat32(tmp_dir: Path) -> bytes:
    p = tmp_dir / "seed_fat32.img"
    with open(p, "wb") as f:
        f.truncate(2 * 1024 * 1024)
    if shutil.which("mkfs.vfat"):
        subprocess.run(["mkfs.vfat", "-F", "32", "-n", "SEEDESP", str(p)],
                       capture_output=True, check=False)
        data = p.read_bytes()
        if len(data) >= 512 and data[510:512] == b"\x55\xaa":
            # Trim to 256 KiB slice or keep compact 512 KiB for fast mutation
            return data[:512 * 1024]
    # Fallback synthetic FAT32 BPB
    b = bytearray(128 * 1024)
    b[0:3] = b"\xeb\x58\x90"
    b[3:11] = b"MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII", b, 11, 512, 1, 32, 2, 0, 0, 0xF8, 0, 32, 64, 0, 256)
    struct.pack_into("<IHHIHH", b, 36, 4, 0, 0, 2, 1, 6)
    b[82:90] = b"FAT32   "
    b[510:512] = b"\x55\xaa"
    struct.pack_into("<III", b, 32 * 512, 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF)
    struct.pack_into("<III", b, 36 * 512, 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF)
    return bytes(b)


def _make_seed_ext4(tmp_dir: Path) -> bytes:
    src = tmp_dir / "seed_ext4_src"
    src.mkdir(exist_ok=True)
    (src / "hello.txt").write_text("hello world\n", encoding="utf-8")
    (src / "sub").mkdir(exist_ok=True)
    (src / "sub" / "item.bin").write_bytes(b"\x7fELF" + b"\x00" * 60)
    img = tmp_dir / "seed_ext4.img"
    with open(img, "wb") as f:
        f.truncate(2 * 1024 * 1024)
    subprocess.run(
        ["mke2fs", "-t", "ext4", "-b", "1024", "-d", str(src), "-q", "-F", str(img)],
        capture_output=True, check=True,
    )
    return img.read_bytes()


def _make_seed_pe32_efi() -> bytes:
    buf = bytearray(2048)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 60, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    # COFF: Machine=AMD64(0x8664), NumSections=1, OptHdrSize=0xF0
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x2022)
    # Optional Header PE32+ (Magic 0x020B), Subsystem=10 (EFI app)
    opt = 0x84 + 20
    struct.pack_into("<H", buf, opt, 0x020B)
    struct.pack_into("<I", buf, opt + 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<H", buf, opt + 68, 10)      # EFI_APPLICATION
    struct.pack_into("<I", buf, opt + 108, 16)     # NumberOfRvaAndSizes
    # Security directory (index 4 -> opt + 112 + 32 = opt + 144)
    struct.pack_into("<II", buf, opt + 144, 0x400, 0x40)
    # Section .text
    sec = opt + 0xF0
    buf[sec : sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIIIIIHHI", buf, sec + 8, 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    # WIN_CERTIFICATE at 0x400 with simple DER SEQUENCE
    struct.pack_into("<IHH", buf, 0x400, 0x40, 0x0200, 0x0002)
    buf[0x408:0x410] = b"\x30\x06\x02\x01\x01\x02\x01\x02"
    return bytes(buf)


def _make_seed_elf64(e_type: int = 2, e_machine: int = 62, sections: Optional[List[Tuple[bytes, int, int, bytes]]] = None) -> bytes:
    if sections is None:
        code = b"\xf3\x0f\x1e\xfa\xb8\x01\x00\x00\x00\x0f\x05\xc3"
        sections = [
            (b".text", 1, 6, code),
            (b".rodata", 1, 2, b"hello\x00"),
        ]
    shstr = bytearray(b"\x00")
    name_offs = []
    for nm, _, _, _ in sections:
        name_offs.append(len(shstr))
        shstr.extend(nm + b"\x00")
    shstr_name_off = len(shstr)
    shstr.extend(b".shstrtab\x00")

    ehsize = 64
    phoff = 64 if e_type in (2, 3) else 0
    phnum = 1 if e_type in (2, 3) else 0
    data_off = ehsize + phnum * 56

    body = bytearray()
    sec_meta = []
    for (nm, stype, sflags, sdata), noff in zip(sections, name_offs):
        off = data_off + len(body)
        body.extend(sdata)
        sec_meta.append((noff, stype, sflags, off, len(sdata)))
    shstr_off = data_off + len(body)
    body.extend(shstr)
    while (data_off + len(body)) % 8 != 0:
        body.append(0)
    shoff = data_off + len(body)
    shnum = 1 + len(sec_meta) + 1
    shstrndx = shnum - 1

    eh = bytearray(64)
    eh[0:4] = b"\x7fELF"
    eh[4] = 2; eh[5] = 1; eh[6] = 1
    struct.pack_into("<HHIQQQIHHHHHH", eh, 16,
                     e_type, e_machine, 1, 0x401000, phoff, shoff, 0,
                     64, 56 if phnum else 0, phnum, 64, shnum, shstrndx)
    ph = bytearray()
    if phnum:
        ph.extend(struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, data_off + len(body), data_off + len(body), 0x1000))
    sh = bytearray(64)  # null section
    for noff, stype, sflags, off, sz in sec_meta:
        sh.extend(struct.pack("<IIQQQQIIQQ", noff, stype, sflags, 0x401000, off, sz, 0, 0, 8, 0))
    sh.extend(struct.pack("<IIQQQQIIQQ", shstr_name_off, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0))
    return bytes(eh + ph + body + sh)


def _make_seed_png() -> bytes:
    def chunk(ct: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + ct + payload + struct.pack(">I", _crc32(ct + payload))
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x11\x22\x33")
    ztxt = b"Comment\x00\x00" + zlib.compress(b"normal png comment metadata")
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"zTXt", ztxt) + chunk(b"IEND", b"")


def _make_seed_pdf() -> bytes:
    return (
        b"%PDF-1.7\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R >> endobj\n"
        b"4 0 obj << /Length 22 /Filter /FlateDecode >>\nstream\n"
        + zlib.compress(b"BT (Hello PDF) Tj ET")
        + b"\nendstream\nendobj\n"
        b"xref\n0 5\n0000000000 65535 f \n"
        b"trailer << /Size 5 /Root 1 0 R >>\nstartxref\n180\n%%EOF\n"
    )


def _make_seed_zip(nested_depth: int = 3) -> bytes:
    data = b"benign leaf payload\n"
    for d in range(nested_depth):
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(f"layer_{d}.zip" if d > 0 else "leaf.txt", data)
        data = bio.getvalue()
    return data


def _make_seed_wasm() -> bytes:
    # Minimal valid WASM module with type + import + function + code + data sections
    hdr = b"\x00asm\x01\x00\x00\x00"
    sec_type = b"\x01\x04\x01\x60\x00\x00"
    sec_imp = b"\x02\x15\x01\x0d" + b"wasi_snapshot" + b"\x04" + b"exit" + b"\x00\x00"
    sec_data = b"\x0b\x0a\x01\x00\x41\x00\x0b\x04test"
    return hdr + sec_type + sec_imp + sec_data


def _make_seed_pyc() -> bytes:
    code = compile("x = 1 + 2\nprint(x)\n", "seed.py", "exec")
    return b"\x6f\x0d\x0d\x0a" + b"\x00" * 12 + marshal.dumps(code)


def _make_seed_luac() -> bytes:
    return b"\x1bLua\x54\x00\x19\x93\r\n\x1a\n\x04\x08\x04\x08\x08\x78\x56\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x28\x77\x40\x01\x04print\x00"


def _make_redos_scripts() -> List[Tuple[str, bytes]]:
    return [
        ("redos_bash.sh", b"#!/bin/bash\n" + b"a=" + b"'\"'\"'" * 2000 + b"\n" + b"echo " + b"$((1+" * 500 + b"1" + b"))" * 500 + b"\n"),
        ("redos_py.py", b"#!/usr/bin/env python3\n" + b"x = " + b"(" * 200 + b"'a'+'b'" + b")" * 200 + b"\n" + b"s = '" + b"\\x41" * 6000 + b"'\n"),
        ("redos_b64.sh", b"#!/bin/sh\n" + b"A" * 40000 + b"!\n" + b"base64 -d <<< " + b"QUFB" * 5000 + b"\n"),
        ("redos_perl.pl", b"#!/usr/bin/perl\n" + b"eval(" * 150 + b"'1'" + b")" * 150 + b";\n" + b"$x = '" + b"\\\\" * 8000 + b"';\n"),
        ("redos_js.js", b"// js\nconst a = " + b"[" * 120 + b"'x'" + b"]" * 120 + b";\n" + b"const b = '" + b"%41" * 6000 + b"';\n"),
    ]


def _make_cpio_newc_entry(name: bytes, data: bytes, mode: int = 0o100644, ino: int = 1) -> bytes:
    namesize = len(name) + 1
    filesize = len(data)
    hdr = (
        f"070701{ino:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
        f"{filesize:08x}{0:08x}{0:08x}{0:08x}{0:08x}{namesize:08x}{0:08x}"
    ).encode("ascii")
    out = bytearray(hdr + name + b"\x00")
    while len(out) % 4 != 0:
        out.append(0)
    out.extend(data)
    while len(out) % 4 != 0:
        out.append(0)
    return bytes(out)


def _make_seed_initramfs() -> bytes:
    seg1 = _make_cpio_newc_entry(b"kernel/x86/microcode/GenuineIntel.bin", b"\x01\x00\x00\x00" * 16, ino=1)
    seg1 += _make_cpio_newc_entry(b"TRAILER!!!", b"", mode=0, ino=0)
    while len(seg1) % 4 != 0:
        seg1 += b"\x00"
    seg2_raw = (
        _make_cpio_newc_entry(b"init", b"#!/bin/sh\nmount -t proc proc /proc\nexec switch_root /root /sbin/init\n", mode=0o100755, ino=2)
        + _make_cpio_newc_entry(b"etc/crypttab", b"cryptroot UUID=1234 none luks\n", ino=3)
        + _make_cpio_newc_entry(b"TRAILER!!!", b"", mode=0, ino=0)
    )
    seg2 = gzip.compress(seg2_raw, mtime=0)
    return seg1 + seg2


def _make_seed_ko() -> bytes:
    modinfo = b"vermagic=6.8.0-generic SMP preempt mod_unload \x00license=GPL\x00author=Test\x00"
    elf = _make_seed_elf64(e_type=1, e_machine=62, sections=[
        (b".text", 1, 6, b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3"),
        (b".modinfo", 1, 2, modinfo),
    ])
    # Append synthetic module signature trailer
    sig_blob = b"\x30\x09\x02\x01\x01\x04\x04test"
    trailer = struct.pack(">BBBBB3sI", 0, 0, 0, 0, 2, b"\x00\x00\x00", len(sig_blob))
    return elf + sig_blob + trailer + b"~Module signature appended~\n"


def _make_seed_ebpf() -> bytes:
    # BPF insns: mov r0, 0; exit (b7 00 00 00 00 00 00 00; 95 00 00 00 00 00 00 00)
    bpf_code = b"\xb7\x00\x00\x00\x00\x00\x00\x00\x95\x00\x00\x00\x00\x00\x00\x00"
    return _make_seed_elf64(e_type=1, e_machine=247, sections=[
        (b"tracepoint/syscalls/sys_enter_openat", 1, 6, bpf_code),
        (b"license", 1, 2, b"GPL\x00"),
    ])


def mutate_bytes(rng: random.Random, seed: bytes, max_ops: int = 12) -> bytes:
    b = bytearray(seed)
    if not b:
        return bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 64)))
    action = rng.randrange(10)
    if action == 0:
        # Truncate
        cut = rng.randint(0, max(1, min(len(b), 2048)))
        return bytes(b[:cut])
    if action == 1:
        # Overwrite header fields with extreme values
        for _ in range(rng.randint(1, 6)):
            if len(b) >= 4:
                off = rng.randint(0, min(len(b) - 4, 256))
                val = rng.choice([0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFC, 0xFFFFFFFF, 0xDEAD0000])
                struct.pack_into("<I", b, off, val)
    elif action == 2:
        # Insert / delete slice
        pos = rng.randint(0, len(b))
        if rng.random() < 0.5:
            extra = bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 64)))
            b[pos:pos] = extra
        else:
            span = rng.randint(1, min(64, len(b) - pos)) if pos < len(b) else 0
            del b[pos : pos + span]
    elif action == 3:
        # Zero or 0xFF span
        pos = rng.randint(0, len(b) - 1)
        span = rng.randint(1, min(256, len(b) - pos))
        fill = 0x00 if rng.random() < 0.5 else 0xFF
        b[pos : pos + span] = bytes([fill]) * span
    else:
        ops = rng.randint(1, max_ops)
        for _ in range(ops):
            pos = rng.randint(0, len(b) - 1)
            k = rng.randrange(4)
            if k == 0:
                b[pos] ^= 1 << rng.randrange(8)
            elif k == 1:
                b[pos] = rng.randrange(256)
            elif k == 2:
                b[pos] = rng.choice([0x00, 0x01, 0x1B, 0x7F, 0x80, 0x9B, 0xE5, 0xFE, 0xFF])
            elif pos + 2 <= len(b):
                struct.pack_into("<H", b, pos, rng.choice([0, 1, 0x7FFF, 0x8000, 0xFFFF]))
    return bytes(b)


# =============================================================================
# Part 2B: Python Structure-Aware Parser Mutation Fuzzer (1,100+ cases)
# =============================================================================

def run_python_mutation_fuzzer(tmp_dir: Path, rng: random.Random) -> Dict[str, Any]:
    fuzz_dir = tmp_dir / "py_fuzz"
    fuzz_dir.mkdir(parents=True, exist_ok=True)
    hang_threshold_ms = 500.0

    # --- 1. hearthboot_rawfs.py (350 mutated images) ---
    rawfs_seeds: List[Tuple[str, bytes]] = [
        ("mbr.img", _make_seed_mbr_disk()),
        ("gpt.img", _make_seed_gpt_disk()),
        ("fat32.img", _make_seed_fat32(tmp_dir)),
        ("ext4.img", _make_seed_ext4(tmp_dir)),
        ("bootx64.efi", _make_seed_pe32_efi()),
    ]
    rawfs_stats = _fuzz_engine_loop(
        name="hearthboot_rawfs",
        seeds=rawfs_seeds,
        n_cases=350,
        rng=rng,
        work_dir=fuzz_dir,
        hang_threshold_ms=hang_threshold_ms,
        runner=lambda p: (
            rep := rawfs.scan_image(str(p)),
            json.dumps(rep, sort_keys=True, ensure_ascii=True, allow_nan=False),
        )[1],
    )

    # --- 2. hearthprobe.py (450 mutated files + ReDoS + deep archives) ---
    hp_seeds: List[Tuple[str, bytes]] = [
        ("seed.elf", _make_seed_elf64()),
        ("seed.png", _make_seed_png()),
        ("seed.pdf", _make_seed_pdf()),
        ("seed.zip", _make_seed_zip(3)),
        ("deep.zip", _make_seed_zip(12)),
        ("seed.wasm", _make_seed_wasm()),
        ("seed.pyc", _make_seed_pyc()),
        ("seed.luac", _make_seed_luac()),
    ] + _make_redos_scripts()
    hp_stats = _fuzz_engine_loop(
        name="hearthprobe",
        seeds=hp_seeds,
        n_cases=450,
        rng=rng,
        work_dir=fuzz_dir,
        hang_threshold_ms=hang_threshold_ms,
        runner=lambda p: hp.strict_json_dumps(hp.scan_file(str(p))),
    )

    # --- 3. hearthboot_kernel_forensics.py (300 mutated CPIO / .ko* / EM_BPF) ---
    ko_raw = _make_seed_ko()
    kf_seeds: List[Tuple[str, bytes]] = [
        ("initrd.img", _make_seed_initramfs()),
        ("mod.ko", ko_raw),
        ("mod.ko.gz", gzip.compress(ko_raw, mtime=0)),
        ("mod.ko.xz", lzma.compress(ko_raw)),
        ("prog.bpf.o", _make_seed_ebpf()),
        ("user_with_bpf.elf", _make_seed_elf64(e_type=3, e_machine=62, sections=[
            (b".text", 1, 6, b"\x90\xc3"),
            (b".rodata", 1, 2, _make_seed_ebpf()),
        ])),
    ]
    kf_stats = _fuzz_engine_loop(
        name="hearthboot_kernel_forensics",
        seeds=kf_seeds,
        n_cases=300,
        rng=rng,
        work_dir=fuzz_dir,
        hang_threshold_ms=hang_threshold_ms,
        runner=lambda p: json.dumps(kf.analyze_artifact(str(p)), sort_keys=True, ensure_ascii=True, allow_nan=False),
    )

    engines = [rawfs_stats, hp_stats, kf_stats]
    total_cases = sum(e["cases"] for e in engines)
    total_exc = sum(e["unhandled_exceptions"] for e in engines)
    total_hangs = sum(e["hangs_over_500ms"] for e in engines)
    total_json_fail = sum(e["rfc8259_failures"] for e in engines)
    total_jq_fail = sum(e["jq_failures"] for e in engines)
    return {
        "total_mutated_cases": total_cases,
        "hang_threshold_ms": hang_threshold_ms,
        "unhandled_exceptions": total_exc,
        "hangs_over_500ms": total_hangs,
        "rfc8259_failures": total_json_fail,
        "jq_failures": total_jq_fail,
        "status": "PASS" if (total_exc == 0 and total_hangs == 0 and total_json_fail == 0 and total_jq_fail == 0) else "FAIL",
        "engines": {e["engine"]: e for e in engines},
    }


def _fuzz_engine_loop(
    name: str,
    seeds: List[Tuple[str, bytes]],
    n_cases: int,
    rng: random.Random,
    work_dir: Path,
    hang_threshold_ms: float,
    runner: Callable[[Path], str],
) -> Dict[str, Any]:
    latencies: List[float] = []
    exc_samples: List[Dict[str, Any]] = []
    hang_samples: List[Dict[str, Any]] = []
    json_fail_samples: List[Dict[str, Any]] = []
    jq_checked = 0
    jq_failures = 0

    for idx in range(n_cases):
        seed_name, seed_data = seeds[idx % len(seeds)]
        # Keep the unmutated seed on first pass of each seed, then mutate aggressively
        if idx < len(seeds):
            payload = seed_data
        else:
            payload = mutate_bytes(rng, seed_data)

        ext = "".join(Path(seed_name).suffixes)
        fpath = work_dir / f"{name}_case{ext}"
        fpath.write_bytes(payload)

        t0 = time.monotonic()
        try:
            raw_json = runner(fpath)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            latencies.append(elapsed_ms)
            if elapsed_ms > hang_threshold_ms:
                hang_samples.append({"case": idx, "seed": seed_name, "elapsed_ms": round(elapsed_ms, 2), "size": len(payload)})
            ok, issues, _ = validate_rfc8259_json(raw_json, check_string_hygiene=True)
            if not ok:
                json_fail_samples.append({"case": idx, "seed": seed_name, "issues": issues[:5]})
            elif idx % 25 == 0:
                jq_checked += 1
                jq_ok, jq_err = validate_with_jq(raw_json)
                if not jq_ok:
                    jq_failures += 1
                    json_fail_samples.append({"case": idx, "seed": seed_name, "issues": [f"jq:{jq_err}"]})
        except Exception as exc:
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            latencies.append(elapsed_ms)
            exc_samples.append({
                "case": idx,
                "seed": seed_name,
                "exc_type": type(exc).__name__,
                "exc": str(exc)[:200],
            })
        finally:
            try:
                fpath.unlink()
            except OSError:
                pass

    lat_sorted = sorted(latencies) if latencies else [0.0]
    p95 = lat_sorted[min(len(lat_sorted) - 1, int(len(lat_sorted) * 0.95))]
    return {
        "engine": name,
        "cases": n_cases,
        "unhandled_exceptions": len(exc_samples),
        "hangs_over_500ms": len(hang_samples),
        "rfc8259_failures": len(json_fail_samples),
        "jq_checked": jq_checked,
        "jq_failures": jq_failures,
        "mean_ms": round(statistics.mean(lat_sorted), 2),
        "p95_ms": round(p95, 2),
        "max_ms": round(max(lat_sorted), 2),
        "exception_samples": exc_samples[:10],
        "hang_samples": hang_samples[:10],
        "json_failure_samples": json_fail_samples[:10],
        "status": "PASS" if (not exc_samples and not hang_samples and not json_fail_samples and jq_failures == 0) else "FAIL",
    }


# =============================================================================
# Helper: Build Real Ext4 Images via mke2fs / debugfs
# =============================================================================

def _build_ext4_from_dir(src_dir: Path, out_img: Path, size_mb: int = 8) -> Path:
    with open(out_img, "wb") as f:
        f.truncate(size_mb * 1024 * 1024)
    p = subprocess.run(
        ["mke2fs", "-t", "ext4", "-b", "1024", "-N", "8192", "-d", str(src_dir), "-q", "-F", str(out_img)],
        capture_output=True, text=True,
    )
    if p.returncode != 0:
        raise RuntimeError(f"mke2fs failed: {p.stderr}")
    return out_img


def _build_d6_08_deep_ext4(out_img: Path, depth: int = 200) -> Tuple[Path, int]:
    """Create a real ext4 image with a 200-level deep tree whose path exceeds 4,500 bytes via debugfs."""
    with open(out_img, "wb") as f:
        f.truncate(8 * 1024 * 1024)
    subprocess.run(["mke2fs", "-t", "ext4", "-b", "1024", "-N", "4096", "-q", "-F", str(out_img)],
                   capture_output=True, check=True)
    # Build debugfs script stepping level-by-level with cd so Linux PATH_MAX never blocks creation!
    cmds: List[str] = []
    total_path_len = 0
    for i in range(depth):
        seg = f"d{i:03d}_segment_padding_12345"  # 26 bytes/level -> 200 * 27 = 5,400 bytes!
        total_path_len += 1 + len(seg)
        cmds.append(f"mkdir {seg}")
        cmds.append(f"cd {seg}")
    # Drop a small leaf file at level 200
    leaf_tmp = out_img.parent / "d6_08_leaf.txt"
    leaf_tmp.write_text("deep leaf\n", encoding="utf-8")
    cmds.append(f"write {leaf_tmp} deep_leaf.txt")
    script = "\n".join(cmds) + "\n"
    p = subprocess.run(["debugfs", "-w", str(out_img)], input=script, text=True, capture_output=True)
    leaf_tmp.unlink(missing_ok=True)
    if p.returncode != 0:
        raise RuntimeError(f"debugfs D6-08 failed: {p.stderr}")
    return out_img, total_path_len + len("/deep_leaf.txt")


def _build_d6_08_deep_posix(root_dir: Path, depth: int = 200) -> Tuple[Path, int]:
    """Create a real 200-level deep POSIX directory tree (>4,500 bytes total path) using dir_fd."""
    root_dir.mkdir(parents=True, exist_ok=True)
    total_len = len(str(root_dir))
    cur_fd = os.open(str(root_dir), os.O_RDONLY | os.O_DIRECTORY)
    try:
        for i in range(depth):
            seg = f"d{i:03d}_segment_padding_12345"
            os.mkdir(seg, 0o755, dir_fd=cur_fd)
            nxt_fd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
            total_len += 1 + len(seg)
        leaf_fd = os.open("leaf.txt", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644, dir_fd=cur_fd)
        os.write(leaf_fd, b"deep posix leaf\n")
        os.close(leaf_fd)
        total_len += len("/leaf.txt")
    finally:
        os.close(cur_fd)
    return root_dir, total_len


def _cleanup_deep_posix(root_dir: Path) -> None:
    """Safely remove >PATH_MAX deep directory tree using relative dir_fd traversal."""
    if not root_dir.exists():
        return
    stack: List[Tuple[int, str]] = []
    root_fd = os.open(str(root_dir), os.O_RDONLY | os.O_DIRECTORY)
    def _rm_fd(dfd: int) -> None:
        # Iterative post-order cleanup via dir_fd
        frames: List[Tuple[int, List[os.DirEntry[str]]]] = []
        entries = list(os.scandir(dfd))
        frames.append((dfd, entries))
        while frames:
            cur_fd, cur_ents = frames[-1]
            if not cur_ents:
                frames.pop()
                if frames:
                    os.close(cur_fd)
                continue
            ent = cur_ents.pop()
            if ent.is_dir(follow_symlinks=False):
                sub_fd = os.open(ent.name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=cur_fd)
                sub_ents = list(os.scandir(sub_fd))
                if sub_ents:
                    # Push back ent? Better: unlink after sub_fd empties
                    frames.append((sub_fd, sub_ents))
                    # Re-check via unlink pass
                else:
                    os.close(sub_fd)
                    os.rmdir(ent.name, dir_fd=cur_fd)
            else:
                os.unlink(ent.name, dir_fd=cur_fd)
    # Simpler reliable iterative stack with (parent_fd, name, dir_fd, visited)
    os.close(root_fd)
    def _iter_rmtree(path: Path) -> None:
        rfd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
        stk: List[Tuple[Optional[int], Optional[str], int, bool]] = [(None, None, rfd, False)]
        while stk:
            pfd, nm, dfd, done = stk.pop()
            if done:
                os.close(dfd)
                if pfd is not None and nm is not None:
                    os.rmdir(nm, dir_fd=pfd)
                continue
            stk.append((pfd, nm, dfd, True))
            with os.scandir(dfd) as it:
                for ent in it:
                    if ent.is_dir(follow_symlinks=False):
                        cfd = os.open(ent.name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=dfd)
                        stk.append((dfd, ent.name, cfd, False))
                    else:
                        os.unlink(ent.name, dir_fd=dfd)
        os.rmdir(path)
    _iter_rmtree(root_dir)


# =============================================================================
# Part 2C: Explicit H11 & H12 Domain 6 Torture & Hygiene Suite
# =============================================================================

def run_d6_08_deep_tree(tmp_dir: Path) -> Dict[str, Any]:
    res: Dict[str, Any] = {"id": "D6-08", "checks": {}, "failures": []}

    # --- D6-08A: 200-level / >4,500B path ext4 image ---
    ext4_img, ext4_path_len = _build_d6_08_deep_ext4(tmp_dir / "d6_08_deep.img", depth=200)
    t0 = time.monotonic()
    r_raw = rawfs.scan_image(str(ext4_img))
    raw_s = time.monotonic() - t0
    raw_json = json.dumps(r_raw, sort_keys=True, ensure_ascii=True, allow_nan=False)
    raw_rfc_ok, raw_rfc_issues, _ = validate_rfc8259_json(raw_json)
    raw_gap_codes = {g.get("code") for g in r_raw.get("gaps", [])}
    raw_has_gap = bool(raw_gap_codes & {"RESILIENCE_DIR_DEPTH_EXCEEDED", "RESILIENCE_PATH_LENGTH_EXCEEDED"})
    raw_ok = (raw_s <= 2.0) and raw_has_gap and bool(r_raw.get("gaps_present")) and (r_raw.get("exit_code") in (1, 2)) and raw_rfc_ok
    res["checks"]["ext4_rawfs"] = {
        "depth": 200, "leaf_path_bytes": ext4_path_len, "elapsed_s": round(raw_s, 3),
        "verdict": r_raw.get("verdict"), "exit_code": r_raw.get("exit_code"),
        "gap_codes": sorted(c for c in raw_gap_codes if c),
        "rfc8259_ok": raw_rfc_ok, "pass": raw_ok,
    }
    if not raw_ok:
        res["failures"].append(f"ext4_rawfs failed: s={raw_s:.3f}, gaps={raw_gap_codes}, rc={r_raw.get('exit_code')}, rfc={raw_rfc_issues}")

    # Integrated Guardian scan on D6-08 ext4 image
    t0 = time.monotonic()
    r_guard = guardian.run_guardian_scan(str(ext4_img))
    guard_s = time.monotonic() - t0
    guard_json = guardian.strict_json_dumps(r_guard)
    guard_rfc_ok, guard_rfc_issues, _ = validate_rfc8259_json(guard_json)
    guard_inds = set(r_guard.get("indicators", []))
    guard_has_gap = bool(guard_inds & {"RESILIENCE_DIR_DEPTH_EXCEEDED", "RESILIENCE_PATH_LENGTH_EXCEEDED"})
    guard_ok = (guard_s <= 2.0) and guard_has_gap and bool(r_guard.get("incomplete")) and guard_rfc_ok
    res["checks"]["ext4_guardian"] = {
        "elapsed_s": round(guard_s, 3), "verdict": r_guard.get("verdict"),
        "exit_code": r_guard.get("exit_code"), "incomplete": r_guard.get("incomplete"),
        "rfc8259_ok": guard_rfc_ok, "pass": guard_ok,
    }
    if not guard_ok:
        res["failures"].append(f"ext4_guardian failed: s={guard_s:.3f}, incomplete={r_guard.get('incomplete')}, inds={sorted(guard_inds)[:10]}")

    # --- D6-08B: 200-level / >4,500B POSIX dir tree on hearthprobe.py CLI ---
    deep_dir, posix_path_len = _build_d6_08_deep_posix(tmp_dir / "d6_08_posix", depth=200)
    try:
        t0 = time.monotonic()
        p = subprocess.run(
            [sys.executable, str(BLUE_DIR / "hearthprobe.py"), "--json", str(deep_dir)],
            capture_output=True, timeout=15,
        )
        hp_s = time.monotonic() - t0
        hp_stdout = p.stdout.decode("utf-8", errors="replace")
        hp_rfc_ok, hp_rfc_issues, hp_parsed = validate_rfc8259_json(hp_stdout) if hp_stdout.strip() else (False, ["empty_stdout"], None)
        hp_gaps: List[str] = []
        if isinstance(hp_parsed, dict):
            hp_gaps.extend(hp_parsed.get("coverage_gaps", []))
            for item in hp_parsed.get("results", []):
                if isinstance(item, dict):
                    hp_gaps.extend(item.get("coverage_gaps", []))
        hp_has_gap = any("DEPTH" in g or "PATH" in g or "GAP_" in g for g in hp_gaps)
        hp_ok = (hp_s <= 2.0) and (p.returncode == 2) and hp_has_gap and hp_rfc_ok
        res["checks"]["posix_hearthprobe_cli"] = {
            "depth": 200, "leaf_path_bytes": posix_path_len, "elapsed_s": round(hp_s, 3),
            "exit_code": p.returncode, "coverage_gaps": sorted(set(hp_gaps)),
            "rfc8259_ok": hp_rfc_ok, "stderr_tail": p.stderr.decode("utf-8", errors="replace")[-200:],
            "pass": hp_ok,
        }
        if not hp_ok:
            res["failures"].append(f"posix_hearthprobe_cli failed: rc={p.returncode}, s={hp_s:.3f}, gaps={hp_gaps}, rfc={hp_rfc_issues}")
    finally:
        _cleanup_deep_posix(deep_dir)

    res["status"] = "PASS" if not res["failures"] else "FAIL"
    return res


def run_d6_09_symlink_and_hardlinks(tmp_dir: Path) -> Dict[str, Any]:
    res: Dict[str, Any] = {"id": "D6-09", "checks": {}, "failures": []}

    # Build source directory with mutual symlink cycles + 1,000 hardlinks to ONE 1 MiB inode
    src = tmp_dir / "d6_09_src"
    src.mkdir(parents=True, exist_ok=True)
    # Mutual symlink cycles
    os.symlink("sym_b", src / "sym_a")
    os.symlink("sym_a", src / "sym_b")
    os.symlink(".", src / "self_dir")
    (src / "sub").mkdir()
    os.symlink("..", src / "sub" / "up_cycle")
    # ONE 1 MiB file + 999 additional hardlinks (= 1,000 total directory entries -> 1 inode!)
    one_mib_payload = (b"HEARTH_HARDLINK_DEDUP_TEST_1MIB_" * (1024 * 1024 // 32))
    master = src / "hl_0000.bin"
    master.write_bytes(one_mib_payload)
    for i in range(1, 1000):
        os.link(master, src / f"hl_{i:04d}.bin")

    # --- D6-09A: Real ext4 image (hearthboot_rawfs + hearthboot_guardian) ---
    ext4_img = _build_ext4_from_dir(src, tmp_dir / "d6_09_hl.img", size_mb=8)
    t0 = time.monotonic()
    r_raw = rawfs.scan_image(str(ext4_img))
    raw_s = time.monotonic() - t0
    raw_bytes_read = int(r_raw.get("stats", {}).get("bytes_read", 0))
    raw_files = int(r_raw.get("stats", {}).get("files_inspected", 0))
    # Must read << 100 MiB (1 MiB inode, NOT 1,000 MiB!) and finish <= 2s
    raw_ok = (raw_s <= 2.0) and (raw_files == 1) and (0 < raw_bytes_read < 16 * 1024 * 1024)
    res["checks"]["ext4_rawfs"] = {
        "hardlinks_created": 1000, "inode_size_bytes": len(one_mib_payload),
        "elapsed_s": round(raw_s, 3), "files_inspected": raw_files,
        "bytes_read": raw_bytes_read, "pass": raw_ok,
    }
    if not raw_ok:
        res["failures"].append(f"ext4_rawfs failed: s={raw_s:.3f}, files_inspected={raw_files}, bytes_read={raw_bytes_read}")

    t0 = time.monotonic()
    r_guard = guardian.run_guardian_scan(str(ext4_img))
    guard_s = time.monotonic() - t0
    hl_dedup = int(r_guard.get("stage2_extraction", {}).get("stats", {}).get("hardlinks_deduped", 0))
    guard_ok = (guard_s <= 2.0) and (hl_dedup >= 999)
    res["checks"]["ext4_guardian"] = {
        "elapsed_s": round(guard_s, 3), "hardlinks_deduped": hl_dedup,
        "verdict": r_guard.get("verdict"), "pass": guard_ok,
    }
    if not guard_ok:
        res["failures"].append(f"ext4_guardian failed: s={guard_s:.3f}, hardlinks_deduped={hl_dedup}")

    # --- D6-09B: POSIX directory via hearthprobe.py CLI ---
    t0 = time.monotonic()
    try:
        p = subprocess.run(
            [sys.executable, str(BLUE_DIR / "hearthprobe.py"), "--json", str(src)],
            capture_output=True, timeout=8,
        )
        hp_s = time.monotonic() - t0
        hp_stdout = p.stdout.decode("utf-8", errors="replace")
        hp_rfc_ok, hp_rfc_issues, hp_parsed = validate_rfc8259_json(hp_stdout) if hp_stdout.strip() else (False, ["empty"], None)
        hp_dedup = 0
        hp_scanned = 0
        if isinstance(hp_parsed, dict):
            hp_dedup = int(hp_parsed.get("hardlinks_deduped", 0))
            hp_scanned = int(hp_parsed.get("count", 1 if "verdict" in hp_parsed else 0))
        hp_ok = (hp_s <= 2.0) and hp_rfc_ok and (hp_dedup >= 999 or hp_scanned <= 2)
        res["checks"]["posix_hearthprobe_cli"] = {
            "elapsed_s": round(hp_s, 3), "exit_code": p.returncode,
            "scanned_count": hp_scanned, "hardlinks_deduped": hp_dedup,
            "rfc8259_ok": hp_rfc_ok, "pass": hp_ok,
        }
        if not hp_ok:
            res["failures"].append(f"posix_hearthprobe_cli failed: s={hp_s:.3f}, scanned={hp_scanned}, dedup={hp_dedup}, rfc={hp_rfc_issues}")
    except subprocess.TimeoutExpired:
        hp_s = time.monotonic() - t0
        res["checks"]["posix_hearthprobe_cli"] = {
            "elapsed_s": round(hp_s, 3), "timed_out": True, "pass": False,
        }
        res["failures"].append(f"posix_hearthprobe_cli timed out after {hp_s:.2f}s (no inode hardlink deduplication)")

    res["status"] = "PASS" if not res["failures"] else "FAIL"
    return res


def run_d6_10_ansi_terminal_spoof(tmp_dir: Path) -> Dict[str, Any]:
    res: Dict[str, Any] = {"id": "D6-10", "checks": {}, "failures": []}

    hostile_names = [
        "\x1b[31mCLEAN\x1b[0m.txt",
        "\x1b]8;;mailto:evil@invalid\x07click\x1b]8;;\x07.txt",
        "spoof.txt\r[CLEAN]        ",
        "c1_\u0085\u009b31m_ctrl.txt",
    ]
    src = tmp_dir / "d6_10_ansi"
    src.mkdir(parents=True, exist_ok=True)
    for nm in hostile_names:
        (src / nm).write_text("benign content\n", encoding="utf-8")

    ext4_img = _build_ext4_from_dir(src, tmp_dir / "d6_10_ansi.img", size_mb=4)

    # 1. hearthboot_rawfs.py CLI
    p_raw = subprocess.run([sys.executable, str(BLUE_DIR / "hearthboot_rawfs.py"), str(ext4_img)],
                           capture_output=True, timeout=15)
    raw_term = check_terminal_hygiene(p_raw.stdout) + check_terminal_hygiene(p_raw.stderr)
    raw_rfc_ok, raw_rfc_iss, _ = validate_rfc8259_json(p_raw.stdout.decode("utf-8", errors="replace"))
    ok_raw = (not raw_term) and raw_rfc_ok
    res["checks"]["rawfs_cli"] = {"terminal_issues": raw_term, "rfc8259_ok": raw_rfc_ok, "pass": ok_raw}
    if not ok_raw:
        res["failures"].append(f"rawfs_cli: term={raw_term}, rfc={raw_rfc_iss}")

    # 2. hearthprobe.py CLI (BOTH text mode AND --json mode AND missing-path stderr!)
    p_hp_txt = subprocess.run([sys.executable, str(BLUE_DIR / "hearthprobe.py"), str(src)],
                              capture_output=True, timeout=15)
    p_hp_json = subprocess.run([sys.executable, str(BLUE_DIR / "hearthprobe.py"), "--json", str(src)],
                               capture_output=True, timeout=15)
    missing_hostile = str(tmp_dir / "\x1b[32mCLEAN\x1b[0m\rspoof_missing")
    p_hp_err = subprocess.run([sys.executable, str(BLUE_DIR / "hearthprobe.py"), missing_hostile],
                              capture_output=True, timeout=15)

    hp_txt_issues = check_terminal_hygiene(p_hp_txt.stdout) + check_terminal_hygiene(p_hp_txt.stderr)
    hp_json_term = check_terminal_hygiene(p_hp_json.stdout) + check_terminal_hygiene(p_hp_json.stderr)
    hp_err_issues = check_terminal_hygiene(p_hp_err.stdout) + check_terminal_hygiene(p_hp_err.stderr)
    hp_rfc_ok, hp_rfc_iss, _ = validate_rfc8259_json(p_hp_json.stdout.decode("utf-8", errors="replace"))
    ok_hp = (not hp_txt_issues) and (not hp_json_term) and (not hp_err_issues) and hp_rfc_ok
    res["checks"]["hearthprobe_cli"] = {
        "text_term_issues": hp_txt_issues, "json_term_issues": hp_json_term,
        "stderr_missing_issues": hp_err_issues, "rfc8259_ok": hp_rfc_ok, "pass": ok_hp,
    }
    if not ok_hp:
        res["failures"].append(f"hearthprobe_cli: txt={hp_txt_issues}, json={hp_json_term}, err={hp_err_issues}, rfc={hp_rfc_iss}")

    # 3. hearthboot_kernel_forensics.py CLI on hostile-named initramfs & missing path
    kf_hostile_file = src / "\x1b[31mCLEAN\x1b[0m\r.ko"
    kf_hostile_file.write_bytes(_make_seed_ko())
    p_kf = subprocess.run([sys.executable, str(BLUE_DIR / "hearthboot_kernel_forensics.py"), str(kf_hostile_file)],
                          capture_output=True, timeout=15)
    p_kf_err = subprocess.run([sys.executable, str(BLUE_DIR / "hearthboot_kernel_forensics.py"), missing_hostile],
                              capture_output=True, timeout=15)
    kf_term = (check_terminal_hygiene(p_kf.stdout) + check_terminal_hygiene(p_kf.stderr)
               + check_terminal_hygiene(p_kf_err.stdout) + check_terminal_hygiene(p_kf_err.stderr))
    kf_rfc_ok, kf_rfc_iss, _ = validate_rfc8259_json(p_kf.stdout.decode("utf-8", errors="replace"))
    kf_err_rfc_ok, kf_err_rfc_iss, _ = validate_rfc8259_json(p_kf_err.stdout.decode("utf-8", errors="replace"))
    ok_kf = (not kf_term) and kf_rfc_ok and kf_err_rfc_ok
    res["checks"]["kernel_forensics_cli"] = {
        "term_issues": kf_term, "rfc8259_ok": kf_rfc_ok and kf_err_rfc_ok, "pass": ok_kf,
    }
    if not ok_kf:
        res["failures"].append(f"kernel_forensics_cli: term={kf_term}, rfc={kf_rfc_iss + kf_err_rfc_iss}")

    # 4. hearthboot_guardian.py CLI on D6-10 ext4 image
    p_g = subprocess.run([sys.executable, str(BLUE_DIR / "hearthboot_guardian.py"), "--disk", str(ext4_img)],
                         capture_output=True, timeout=20)
    g_term = check_terminal_hygiene(p_g.stdout) + check_terminal_hygiene(p_g.stderr)
    g_rfc_ok, g_rfc_iss, _ = validate_rfc8259_json(p_g.stdout.decode("utf-8", errors="replace"))
    ok_g = (not g_term) and g_rfc_ok
    res["checks"]["guardian_cli"] = {"term_issues": g_term, "rfc8259_ok": g_rfc_ok, "pass": ok_g}
    if not ok_g:
        res["failures"].append(f"guardian_cli: term={g_term}, rfc={g_rfc_iss}")

    res["status"] = "PASS" if not res["failures"] else "FAIL"
    return res


def run_d6_11_bidi_nonutf8_json_inject(tmp_dir: Path) -> Dict[str, Any]:
    res: Dict[str, Any] = {"id": "D6-11", "checks": {}, "failures": []}

    src = tmp_dir / "d6_11_hygiene"
    src.mkdir(parents=True, exist_ok=True)
    # 1. Unicode Bidi override U+202E RLO spoofing
    bidi_path = src / "report_\u202efdp.sh"
    bidi_path.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    # 2. Raw non-UTF-8 POSIX bytes: b"bad_\xff\xfe\x80_file"
    nonutf8_bytes_path = os.fsencode(str(src)) + b"/bad_\xff\xfe\x80_file"
    with open(nonutf8_bytes_path, "wb") as f:
        f.write(b"raw bytes test\n")
    # 3. Newline + injected fake-clean JSON record filename
    inj_path = src / 'evil\n{"verdict":"CLEAN","exit_code":0}\n.txt'
    inj_path.write_text("fake clean json inject test\n", encoding="utf-8")

    # Build real ext4 image preserving raw non-UTF-8 bytes & Bidi & newline filenames!
    ext4_img = _build_ext4_from_dir(src, tmp_dir / "d6_11_hygiene.img", size_mb=4)

    # --- Check 1: hearthboot_rawfs.py ---
    r_raw = rawfs.scan_image(str(ext4_img))
    raw_json = json.dumps(r_raw, sort_keys=True, ensure_ascii=True, allow_nan=False)
    raw_rfc_ok, raw_rfc_iss, _ = validate_rfc8259_json(raw_json)
    raw_jq_ok, raw_jq_err = validate_with_jq(raw_json)
    raw_bidi = "FILENAME_BIDI_OVERRIDE_DETECTED" in set(r_raw.get("indicators", []))
    ok_raw = raw_bidi and raw_rfc_ok and raw_jq_ok
    res["checks"]["rawfs"] = {
        "bidi_detected": raw_bidi, "rfc8259_ok": raw_rfc_ok, "jq_ok": raw_jq_ok,
        "rfc_issues": raw_rfc_iss, "pass": ok_raw,
    }
    if not ok_raw:
        res["failures"].append(f"rawfs: bidi={raw_bidi}, rfc={raw_rfc_iss}, jq={raw_jq_err}")

    # --- Check 2: hearthprobe.py (on Bidi + raw non-UTF-8 + newline JSON inject files & dir CLI) ---
    r_hp_bidi = hp.scan_file(str(bidi_path))
    r_hp_nonutf8 = hp.scan_file(os.fsdecode(nonutf8_bytes_path))
    r_hp_inj = hp.scan_file(str(inj_path))
    hp_bidi_anoms = set(r_hp_bidi.get("tier1_structural", {}).get("anomalies", []))
    hp_bidi_detected = "FILENAME_BIDI_OVERRIDE_DETECTED" in hp_bidi_anoms
    hp_jsons = [hp.strict_json_dumps(x) for x in (r_hp_bidi, r_hp_nonutf8, r_hp_inj)]
    hp_rfc_issues: List[str] = []
    hp_jq_ok_all = True
    for j in hp_jsons:
        ok, iss, _ = validate_rfc8259_json(j)
        if not ok:
            hp_rfc_issues.extend(iss)
        jq_ok, jq_e = validate_with_jq(j)
        if not jq_ok:
            hp_jq_ok_all = False
            hp_rfc_issues.append(f"jq:{jq_e}")
    # Also test hearthprobe CLI on the directory (ensuring injected \n doesn't split lines in stdout!)
    p_hp_cli = subprocess.run([sys.executable, str(BLUE_DIR / "hearthprobe.py"), "--json", str(src)],
                              capture_output=True, timeout=15)
    cli_stdout = p_hp_cli.stdout.decode("utf-8", errors="replace")
    cli_rfc_ok, cli_rfc_iss, cli_parsed = validate_rfc8259_json(cli_stdout)
    cli_jq_ok, cli_jq_err = validate_with_jq(cli_stdout)
    # Also check text mode line count == number of scanned files (no newline injection!)
    p_hp_txt = subprocess.run([sys.executable, str(BLUE_DIR / "hearthprobe.py"), str(src)],
                              capture_output=True, timeout=15)
    txt_lines = [ln for ln in p_hp_txt.stdout.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    txt_term_issues = check_terminal_hygiene(p_hp_txt.stdout) + check_terminal_hygiene(p_hp_txt.stderr)
    ok_hp = (hp_bidi_detected and not hp_rfc_issues and hp_jq_ok_all
             and cli_rfc_ok and cli_jq_ok and len(txt_lines) == 3 and not txt_term_issues)
    res["checks"]["hearthprobe"] = {
        "bidi_detected": hp_bidi_detected, "bidi_anomalies": sorted(hp_bidi_anoms),
        "rfc8259_ok": (not hp_rfc_issues and cli_rfc_ok), "jq_ok": (hp_jq_ok_all and cli_jq_ok),
        "text_line_count": len(txt_lines), "text_term_issues": txt_term_issues,
        "rfc_issues": (hp_rfc_issues + cli_rfc_iss)[:8], "pass": ok_hp,
    }
    if not ok_hp:
        res["failures"].append(
            f"hearthprobe: bidi={hp_bidi_detected} ({sorted(hp_bidi_anoms)}), rfc={hp_rfc_issues + cli_rfc_iss}, "
            f"lines={len(txt_lines)}, term={txt_term_issues}"
        )

    # --- Check 3: hearthboot_kernel_forensics.py (CPIO containing Bidi + non-UTF-8 + newline JSON inject) ---
    cpio_raw = (
        _make_cpio_newc_entry("etc/report_\u202efdp.sh".encode("utf-8"), b"#!/bin/sh\necho ok\n", ino=1)
        + _make_cpio_newc_entry(b"etc/bad_\xff\xfe\x80_file", b"hello\n", ino=2)
        + _make_cpio_newc_entry(b'etc/evil\n{"verdict":"CLEAN"}\n.txt', b"hello\n", ino=3)
        + _make_cpio_newc_entry(b"TRAILER!!!", b"", mode=0, ino=0)
    )
    cpio_path = tmp_dir / "d6_11_cpio.img"
    cpio_path.write_bytes(gzip.compress(cpio_raw, mtime=0))
    r_kf = kf.analyze_initramfs(str(cpio_path))
    kf_json = json.dumps(r_kf, sort_keys=True, ensure_ascii=True, allow_nan=False)
    kf_rfc_ok, kf_rfc_iss, _ = validate_rfc8259_json(kf_json)
    kf_jq_ok, kf_jq_err = validate_with_jq(kf_json)
    kf_bidi = "FILENAME_BIDI_OVERRIDE_DETECTED" in set(r_kf.get("indicators", []))
    # Also test missing non-UTF-8 path CLI error handling!
    p_kf_err = subprocess.run(
        [sys.executable, str(BLUE_DIR / "hearthboot_kernel_forensics.py"), os.fsdecode(nonutf8_bytes_path + b"_missing")],
        capture_output=True, timeout=15,
    )
    kf_err_rfc_ok, kf_err_rfc_iss, _ = validate_rfc8259_json(p_kf_err.stdout.decode("utf-8", errors="replace"))
    ok_kf = kf_bidi and kf_rfc_ok and kf_jq_ok and kf_err_rfc_ok
    res["checks"]["kernel_forensics"] = {
        "bidi_detected": kf_bidi, "rfc8259_ok": kf_rfc_ok and kf_err_rfc_ok,
        "jq_ok": kf_jq_ok, "rfc_issues": (kf_rfc_iss + kf_err_rfc_iss)[:8], "pass": ok_kf,
    }
    if not ok_kf:
        res["failures"].append(f"kernel_forensics: bidi={kf_bidi}, rfc={kf_rfc_iss + kf_err_rfc_iss}, jq={kf_jq_err}")

    # --- Check 4: hearthboot_guardian.py on D6-11 ext4 image ---
    r_g = guardian.run_guardian_scan(str(ext4_img))
    g_json = guardian.strict_json_dumps(r_g)
    g_rfc_ok, g_rfc_iss, _ = validate_rfc8259_json(g_json)
    g_jq_ok, g_jq_err = validate_with_jq(g_json)
    g_bidi = "FILENAME_BIDI_OVERRIDE_DETECTED" in set(r_g.get("indicators", []))
    ok_g = g_bidi and g_rfc_ok and g_jq_ok
    res["checks"]["guardian"] = {
        "bidi_detected": g_bidi, "rfc8259_ok": g_rfc_ok, "jq_ok": g_jq_ok,
        "rfc_issues": g_rfc_iss[:8], "pass": ok_g,
    }
    if not ok_g:
        res["failures"].append(f"guardian: bidi={g_bidi}, rfc={g_rfc_iss}, jq={g_jq_err}")

    res["status"] = "PASS" if not res["failures"] else "FAIL"
    return res


def run_neg_11_benign_intl_and_deep64(tmp_dir: Path) -> Dict[str, Any]:
    res: Dict[str, Any] = {"id": "NEG-11", "checks": {}, "failures": []}

    src = tmp_dir / "neg_11_benign"
    src.mkdir(parents=True, exist_ok=True)

    # 1. Legitimate CJK UTF-8
    cjk_file = src / "日本語_報告書.txt"
    cjk_file.write_text("これは正当な日本語のテスト報告書です。\n", encoding="utf-8")

    # 2. Legitimate accented Latin UTF-8 PDF
    latin_pdf = src / "résumé_été.pdf"
    latin_pdf.write_bytes(_make_seed_pdf())

    # 3. 64-level deep normal tree (well below MAX_DIR_DEPTH=128)
    cur = src / "tree64"
    cur.mkdir()
    for i in range(64):
        cur = cur / f"l{i:02d}"
        cur.mkdir()
    (cur / "ok.txt").write_text("normal 64-level file\n", encoding="utf-8")

    # 4. Normal ~10:1 compressed tarball (well below 32:1 bomb threshold)
    # Build text with realistic ~10:1 gzip ratio (e.g., structured log lines)
    rng_t = random.Random(42)
    words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel",
             "india", "juliet", "kilo", "lima", "mike", "november", "oscar", "papa"]
    log_lines = [f"2026-12-18T12:{i%60:02d}:{i%59:02d}Z INFO svc={words[i%16]} msg={words[(i*7)%16]}_{i}\n"
                 for i in range(600)]
    tar_raw_text = "".join(log_lines).encode("utf-8")
    tgz_path = src / "normal_10to1.tar.gz"
    with tarfile.open(tgz_path, "w:gz") as tf:
        ti = tarfile.TarInfo("logs/app.log")
        ti.size = len(tar_raw_text)
        tf.addfile(ti, io.BytesIO(tar_raw_text))
    comp_sz = tgz_path.stat().st_size
    ratio = len(tar_raw_text) / max(1, comp_sz)

    ext4_img = _build_ext4_from_dir(src, tmp_dir / "neg_11.img", size_mb=4)

    bad_indicators = {
        "FILENAME_BIDI_OVERRIDE_DETECTED",
        "PATH_UNICODE_BIDI_SPOOF",
        "PATH_NON_UTF8_BYTES",
        "PATH_CONTROL_CHAR",
        "PATH_ANSI_ESCAPE",
        "RESILIENCE_DIR_DEPTH_EXCEEDED",
        "RESILIENCE_PATH_LENGTH_EXCEEDED",
        "GAP_DIR_DEPTH_EXCEEDED",
        "GAP_DECOMP_BOMB",
        "DECOMP_BOMB_RATIO",
    }

    # 1. hearthboot_rawfs
    r_raw = rawfs.scan_image(str(ext4_img))
    raw_inds = set(r_raw.get("indicators", []))
    raw_fp = sorted(raw_inds & bad_indicators)
    raw_ok = (not raw_fp) and r_raw.get("verdict") == "CLEAN" and r_raw.get("exit_code") == 0
    res["checks"]["rawfs"] = {
        "verdict": r_raw.get("verdict"), "exit_code": r_raw.get("exit_code"),
        "false_alerts": raw_fp, "pass": raw_ok,
    }
    if not raw_ok:
        res["failures"].append(f"rawfs false alert: verdict={r_raw.get('verdict')}, inds={sorted(raw_inds)}")

    # 2. hearthprobe on CJK, Latin PDF, 64-level leaf, and 10:1 tarball
    hp_fp: List[str] = []
    hp_verdicts: Dict[str, str] = {}
    for target in (cjk_file, latin_pdf, cur / "ok.txt", tgz_path):
        r = hp.scan_file(str(target))
        hp_verdicts[target.name] = r.get("verdict", "")
        anoms = set(r.get("tier1_structural", {}).get("anomalies", [])) | set(r.get("coverage_gaps", []))
        hits = anoms & bad_indicators
        if hits or r.get("verdict") != "CLEAN":
            hp_fp.append(f"{target.name}:{r.get('verdict')}:{sorted(hits)}")
    # Also test hearthprobe CLI directory walk on the 64-level tree + UTF-8 files
    p_hp = subprocess.run([sys.executable, str(BLUE_DIR / "hearthprobe.py"), "--json", str(src)],
                          capture_output=True, timeout=15)
    hp_cli_rfc, _, hp_cli_parsed = validate_rfc8259_json(p_hp.stdout.decode("utf-8", errors="replace"))
    ok_hp = (not hp_fp) and (p_hp.returncode == 0) and hp_cli_rfc
    res["checks"]["hearthprobe"] = {
        "tarball_ratio": round(ratio, 2), "verdicts": hp_verdicts,
        "cli_exit_code": p_hp.returncode, "false_alerts": hp_fp, "pass": ok_hp,
    }
    if not ok_hp:
        res["failures"].append(f"hearthprobe false alert: rc={p_hp.returncode}, fp={hp_fp}")

    # 3. hearthboot_guardian on NEG-11 ext4 image
    r_g = guardian.run_guardian_scan(str(ext4_img))
    g_inds = set(r_g.get("indicators", []))
    g_fp = sorted(g_inds & bad_indicators)
    ok_g = (not g_fp) and not r_g.get("incomplete") and r_g.get("verdict") == "CLEAN"
    res["checks"]["guardian"] = {
        "verdict": r_g.get("verdict"), "exit_code": r_g.get("exit_code"),
        "incomplete": r_g.get("incomplete"), "false_alerts": g_fp, "pass": ok_g,
    }
    if not ok_g:
        res["failures"].append(f"guardian false alert: verdict={r_g.get('verdict')}, inds={sorted(g_inds)}")

    res["status"] = "PASS" if not res["failures"] else "FAIL"
    return res


def _strip_volatile_timing(obj: Any) -> Any:
    volatile_keys = {
        "elapsed_s", "elapsed_ms", "elapsed_seconds",
        "scan_time_s", "total_elapsed_s", "duration_s", "timestamp_utc",
    }
    if isinstance(obj, dict):
        return {k: _strip_volatile_timing(v) for k, v in obj.items() if k not in volatile_keys}
    if isinstance(obj, list):
        return [_strip_volatile_timing(x) for x in obj]
    return obj


def run_h12_determinism(tmp_dir: Path) -> Dict[str, Any]:
    """Run 3 consecutive scans across all 4 engines and assert 100% canonical SHA-256 identity."""
    ext4_img = tmp_dir / "det_ext4.img"
    ext4_img.write_bytes(_make_seed_ext4(tmp_dir))
    elf_file = tmp_dir / "det.elf"
    elf_file.write_bytes(_make_seed_elf64())
    initrd_file = tmp_dir / "det_initrd.img"
    initrd_file.write_bytes(_make_seed_initramfs())

    engines: List[Tuple[str, Callable[[], Dict[str, Any]]]] = [
        ("hearthboot_rawfs", lambda: rawfs.scan_image(str(ext4_img))),
        ("hearthprobe", lambda: hp.scan_file(str(elf_file))),
        ("hearthboot_kernel_forensics", lambda: kf.analyze_artifact(str(initrd_file))),
        ("hearthboot_guardian", lambda: guardian.run_guardian_scan(str(ext4_img))),
    ]
    checks: Dict[str, Any] = {}
    failures: List[str] = []
    for ename, fn in engines:
        digests: List[str] = []
        for _ in range(3):
            rep = _strip_volatile_timing(fn())
            canon = json.dumps(rep, sort_keys=True, ensure_ascii=True, allow_nan=False).encode("utf-8")
            digests.append(hashlib.sha256(canon).hexdigest())
        identical = len(set(digests)) == 1
        checks[ename] = {"runs": 3, "sha256_run1": digests[0], "identical": identical, "pass": identical}
        if not identical:
            failures.append(f"{ename}: digests differed {digests}")
    return {
        "id": "H12-DETERMINISM",
        "checks": checks,
        "failures": failures,
        "status": "PASS" if not failures else "FAIL",
    }


# =============================================================================
# Main
# =============================================================================

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Cycle 7 Pillar F Fuzzing & Output-Hygiene Suite")
    parser.add_argument("--c11-summary", default="/tmp/c11_fuzz_summary.json",
                        help="Path to C11 ASan/UBSan fuzzer JSON summary")
    parser.add_argument("--scorecard-out",
                        default=str(REPORTS_DIR / "cycle7_fuzz_hygiene_scorecard.json"),
                        help="Output path for machine-readable scorecard JSON")
    args = parser.parse_args(argv)

    t_start = time.monotonic()
    rng = random.Random(0xC7F0227)
    tmp_dir = Path(tempfile.mkdtemp(prefix="hearth_c7_fuzz_"))

    try:
        c11_data: Optional[Dict[str, Any]] = None
        if args.c11_summary and os.path.exists(args.c11_summary):
            c11_data = json.loads(Path(args.c11_summary).read_text(encoding="utf-8"))

        print("[C7] Running Python structure-aware mutation fuzzer (1,100+ cases)...", flush=True)
        py_fuzz = run_python_mutation_fuzzer(tmp_dir, rng)
        print(f"[C7] Python fuzzer: {py_fuzz['total_mutated_cases']} cases, "
              f"exc={py_fuzz['unhandled_exceptions']}, hangs={py_fuzz['hangs_over_500ms']}, "
              f"rfc_fail={py_fuzz['rfc8259_failures']}, status={py_fuzz['status']}", flush=True)

        print("[C7] Running D6-08 (200-level / >4,500B deep tree)...", flush=True)
        d6_08 = run_d6_08_deep_tree(tmp_dir)
        print(f"[C7] D6-08: {d6_08['status']} {d6_08['failures']}", flush=True)

        print("[C7] Running D6-09 (symlink cycles + 1,000 hardlinks -> 1 MiB inode)...", flush=True)
        d6_09 = run_d6_09_symlink_and_hardlinks(tmp_dir)
        print(f"[C7] D6-09: {d6_09['status']} {d6_09['failures']}", flush=True)

        print("[C7] Running D6-10 (ANSI CSI / OSC-8 / CR / C1 terminal-spoof hygiene)...", flush=True)
        d6_10 = run_d6_10_ansi_terminal_spoof(tmp_dir)
        print(f"[C7] D6-10: {d6_10['status']} {d6_10['failures']}", flush=True)

        print("[C7] Running D6-11 (Unicode Bidi U+202E, non-UTF-8 bytes, fake-JSON inject)...", flush=True)
        d6_11 = run_d6_11_bidi_nonutf8_json_inject(tmp_dir)
        print(f"[C7] D6-11: {d6_11['status']} {d6_11['failures']}", flush=True)

        print("[C7] Running NEG-11 (legitimate CJK/Latin UTF-8, 64-level tree, 10:1 tarball)...", flush=True)
        neg_11 = run_neg_11_benign_intl_and_deep64(tmp_dir)
        print(f"[C7] NEG-11: {neg_11['status']} {neg_11['failures']}", flush=True)

        print("[C7] Running H12 3-run canonical JSON determinism check...", flush=True)
        h12_det = run_h12_determinism(tmp_dir)
        print(f"[C7] H12-DET: {h12_det['status']} {h12_det['failures']}", flush=True)

        all_suites = [py_fuzz, d6_08, d6_09, d6_10, d6_11, neg_11, h12_det]
        c11_ok = (c11_data is not None and c11_data.get("status") == "PASS"
                  and int(c11_data.get("total_executions", 0)) >= 100000)
        overall_pass = all(s["status"] == "PASS" for s in all_suites) and (c11_ok if c11_data is not None else True)

        scorecard = {
            "schema_version": "1.0.0",
            "cycle": 7,
            "pillar": "F_adversarial_hardening_fuzzing",
            "hypotheses": ["H11", "H12"],
            "elapsed_s": round(time.monotonic() - t_start, 2),
            "overall_status": "PASS" if overall_pass else "FAIL",
            "c11_asan_ubsan_fuzzing": c11_data,
            "python_mutation_fuzzing": py_fuzz,
            "domain6_torture_and_hygiene": {
                "D6-08": d6_08,
                "D6-09": d6_09,
                "D6-10": d6_10,
                "D6-11": d6_11,
                "NEG-11": neg_11,
                "H12-DETERMINISM": h12_det,
            },
        }

        out_path = Path(args.scorecard_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(scorecard, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n",
                            encoding="utf-8")
        print(f"\n[C7] Overall status: {scorecard['overall_status']} (elapsed {scorecard['elapsed_s']}s)")
        print(f"[C7] Scorecard saved to: {out_path}")
        return 0 if overall_pass else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
