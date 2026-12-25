# SPDX-License-Identifier: GPL-2.0-only
"""200 deterministic structure-aware parser resilience & latency stress fixtures (FRLA).

Tests HearthAV's custom static parsers against 10 structural stress classes (20 cases each):
  1. Deeply nested ZIP containers (depths 12..31)
  2. High-ratio compression streams (GZIP, ZLIB/ZIP, BZ2, XZ, ZSTD RLE)
  3. Malformed ELF headers (OOB phoff/shoff, e_shnum=65535, overlapping segments, truncated)
  4. Malformed Python .pyc marshal buffers (deep nesting, truncated, invalid type tags)
  5. Malformed WASM / JVM / LuaC bytecode headers (LEB128 overflows, huge counts)
  6. Regex backtracking / ReDoS stress buffers (repeated quotes, chr chains, comment floods)
  7. Deeply nested JSON / XML / HTML / SVG documents
  8. Corrupt TAR / AR / CPIO archive headers
  9. Corrupt PNG / JPEG / GIF / PDF containers
 10. Multi-layer encoding / BiDi / NUL / UTF-16 BOM stress buffers

All inputs are inert synthetic parser-test bytes and are NEVER executed.
"""

from __future__ import annotations

import base64
import struct
import zlib
from typing import Any

from corpus.payload_factory import (
    deterministic_entropy_bytes,
    make_ar,
    make_cpio_newc,
    make_elf64,
    make_gif89a,
    make_jpeg,
    make_pdf,
    make_png,
    make_tar,
    make_zip,
)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _f(
    idx: int,
    group: str,
    title: str,
    filename: str,
    *,
    payload_bytes: bytes | None = None,
    payload_text: str | None = None,
    payload_spec: dict[str, Any] | None = None,
) -> dict[str, Any]:
    case: dict[str, Any] = {
        "id": f"FRLA_{idx:03d}",
        "category": "frla_fuzz",
        "family": "containers_polyglots",
        "fuzz_group": group,
        "title": title,
        "filename": filename,
        "mode": 0o644,
        "rust_shared": False,
    }
    if payload_spec is not None:
        case["payload_spec"] = payload_spec
    elif payload_bytes is not None:
        case["payload_b64"] = _b64(payload_bytes)
    else:
        case["payload_text"] = payload_text or ""
    return case


def build_fuzz_cases() -> list[dict[str, Any]]:
    """Return 200 deterministic parser stress cases across 10 groups (20 each)."""
    cases: list[dict[str, Any]] = []
    idx = 1

    # -------------------------------------------------------------------------
    # Group 1: Deeply nested ZIP containers (20 cases)
    # -------------------------------------------------------------------------
    for i in range(20):
        depth = 12 + (i % 14)  # depths 12..25
        cases.append(_f(
            idx, "nested_zip", f"Nested ZIP depth={depth} variant {i + 1}", f"fuzz_nested_{idx:03d}.zip",
            payload_spec={
                "kind": "nested_zip",
                "depth": depth,
                "inner_name": f"leaf_{i:02d}.txt",
                "inner_text": f"synthetic nested leaf payload #{i} marker\n",
            },
        ))
        idx += 1

    # -------------------------------------------------------------------------
    # Group 2: Compression ratio bombs (20 cases)
    # -------------------------------------------------------------------------
    bomb_kinds = ("gzip_bomb", "zip_bomb", "bz2_bomb", "xz_bomb", "zstd_bomb")
    for i in range(20):
        bkind = bomb_kinds[i % len(bomb_kinds)]
        ext = {"gzip_bomb": ".gz", "zip_bomb": ".zip", "bz2_bomb": ".bz2", "xz_bomb": ".xz", "zstd_bomb": ".zst"}[bkind]
        uncomp = (8 + (i % 5) * 4) * 1024 * 1024 + (i * 4096)
        spec: dict[str, Any] = {"kind": bkind, "uncompressed_bytes": uncomp}
        if bkind == "zip_bomb":
            spec["member"] = f"zeros_{i:02d}.bin"
        cases.append(_f(idx, "compression_bomb", f"{bkind} {uncomp // (1024*1024)} MiB variant {i + 1}", f"fuzz_bomb_{idx:03d}{ext}", payload_spec=spec))
        idx += 1

    # -------------------------------------------------------------------------
    # Group 3: Malformed ELF headers (20 cases)
    # -------------------------------------------------------------------------
    base_elf = bytearray(make_elf64(rodata=b"elf-fuzz-base\x00"))
    for i in range(20):
        buf = bytearray(base_elf)
        if i == 0:
            struct.pack_into("<H", buf, 60, 65535)  # e_shnum = 65535
        elif i == 1:
            struct.pack_into("<H", buf, 56, 65535)  # e_phnum = 65535
        elif i == 2:
            struct.pack_into("<Q", buf, 32, 0xFFFFFFFFFFFF0000)  # e_phoff OOB
        elif i == 3:
            struct.pack_into("<Q", buf, 40, 0xFFFFFFFFFFFF0000)  # e_shoff OOB
        elif i == 4:
            struct.pack_into("<H", buf, 58, 0)  # e_shentsize = 0
        elif i == 5:
            struct.pack_into("<H", buf, 54, 0)  # e_phentsize = 0
        elif i == 6:
            struct.pack_into("<H", buf, 62, 65535)  # e_shstrndx OOB
        elif i == 7:
            buf = buf[:64]  # truncated right after ehdr
        elif i == 8:
            buf = buf[:24]  # truncated mid-ehdr
        elif i == 9:
            buf[4] = 99  # invalid EI_CLASS
        elif i == 10:
            buf[5] = 99  # invalid EI_DATA
        elif i == 11:
            struct.pack_into("<H", buf, 18, 0xFFFF)  # unknown e_machine
        elif i == 12:
            # Big-endian ELF64 with huge shoff
            buf[5] = 2
            struct.pack_into(">Q", buf, 40, 0x7FFFFFFF)
        elif i == 13:
            # ELF32 header claiming 64-bit phdr sizes
            buf[4] = 1
            struct.pack_into("<H", buf, 42, 56)
            struct.pack_into("<H", buf, 44, 512)
        elif i == 14:
            # Self-referential DT_DYNAMIC loop
            buf = bytearray(make_elf64(dt_audit="/tmp/a", dt_rpath="/tmp/b"))
            dyn_off = buf.find(b"/tmp/a")
            if dyn_off > 0:
                buf[dyn_off : dyn_off + 4] = b"\xff\xff\xff\xff"
        elif i == 15:
            # Overlapping PT_LOAD with huge p_filesz
            struct.pack_into("<Q", buf, 64 + 32, 0xFFFFFFFF)
        elif i == 16:
            # Zeroed section table with shnum=256
            struct.pack_into("<H", buf, 60, 256)
            buf.extend(b"\x00" * 512)
        elif i == 17:
            # Corrupted shstrtab with non-terminated high bytes
            buf.extend(b"\xff" * 4096)
        elif i == 18:
            # Truncated eBPF ELF
            buf = bytearray(make_elf64(e_machine=247, e_type=1))[:96]
        else:
            # Random header mutations seeded deterministically
            buf = bytearray(b"\x7fELF\x02\x01\x01\x00" + deterministic_entropy_bytes(256 + i * 17, f"elf-fuzz-{i}"))
        # Unique 4-byte tail marker so every fuzz input has unique SHA-256
        buf.extend(struct.pack("<I", 0xF3000000 + i))
        cases.append(_f(idx, "malformed_elf", f"Malformed ELF header case {i + 1}", f"fuzz_elf_{idx:03d}.elf", payload_bytes=bytes(buf)))
        idx += 1

    # -------------------------------------------------------------------------
    # Group 4: Malformed .pyc marshal buffers (20 cases)
    # -------------------------------------------------------------------------
    for i in range(20):
        hdr = struct.pack("<H2sIII", 3495, b"\r\n", 0, 1767225600, 100 + i)
        if i < 5:
            # Deep nested tuples in marshal (`(` + len=1 repeated)
            depth = 200 + i * 100
            body = (b"(\x01\x00\x00\x00" * depth) + b"N"
        elif i < 10:
            # Huge declared tuple/list size with truncated body
            body = b"(\xff\xff\xff\x7f" + struct.pack("<I", i) + b"s\x04\x00\x00\x00test"
        elif i < 15:
            # Cyclic marshal ref markers (FLAG_REF=0x80 + TYPE_REF='r')
            body = b"\xa8\x01\x00\x00\x00r\x00\x00\x00\x00" + bytes([i])
        else:
            # Invalid marshal type codes + random tail
            body = b"c" + deterministic_entropy_bytes(128 + i * 13, f"pyc-fuzz-{i}")
        cases.append(_f(idx, "malformed_pyc", f"Malformed .pyc marshal case {i + 1}", f"fuzz_pyc_{idx:03d}.pyc", payload_bytes=hdr + body))
        idx += 1

    # -------------------------------------------------------------------------
    # Group 5: Malformed WASM / JVM / LuaC headers (20 cases)
    # -------------------------------------------------------------------------
    for i in range(20):
        if i < 7:
            # WASM LEB128 varint overflow (64 continuation bytes) + huge section size
            body = b"\x00asm\x01\x00\x00\x00" + bytes([1 + (i % 11)]) + (b"\x80" * (24 + i * 4)) + b"\x7f" + struct.pack("<I", i)
            ext = ".wasm"
        elif i < 14:
            # JVM classfile with huge constant pool count 65535 & truncated entries
            body = b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 61, 65535) + b"\x01\xff\xff" + deterministic_entropy_bytes(64 + i * 8, f"jvm-fuzz-{i}")
            ext = ".class"
        else:
            # LuaC with huge string sizes and corrupt bytecode
            body = b"\x1bLua\x54\x00\x19\x93\r\n\x1a\n" + b"\xff" * (32 + i * 4) + deterministic_entropy_bytes(64, f"luac-fuzz-{i}")
            ext = ".luac"
        cases.append(_f(idx, "malformed_bytecode", f"Malformed bytecode header {ext} case {i + 1}", f"fuzz_bc_{idx:03d}{ext}", payload_bytes=body))
        idx += 1

    # -------------------------------------------------------------------------
    # Group 6: ReDoS & Regex Backtracking Stress Inputs (20 cases)
    # -------------------------------------------------------------------------
    redos_patterns: list[tuple[str, str, str, str, int]] = [
        ("quote_join_flood", ".sh", "#!/bin/bash\nX=", "''+", 60000),
        ("chr_chain_flood", ".py", "x=", "chr(65)+", 24000),
        ("html_comment_open", ".md", "# Notes\n", "<!-- comment text ", 10000),
        ("b64_almost_valid", ".py", "DATA='", "QUFBQUFBQUFBQUFBQUFBQUFB!", 8000),
        ("curl_spaces_pipe", ".sh", "#!/bin/bash\ncurl https://redos-05.example/x", "   ", 70000),
        ("nested_parens", ".js", "const x = ", "(", 120000),
        ("hash_comment_lines", ".py", "#!/usr/bin/env python3\n", "# benign comment line\n", 11000),
        ("backslash_escape_flood", ".sh", "#!/bin/bash\nS=$'", "\\x41", 55000),
        ("percent_escape_flood", ".js", "const u='", "%41", 70000),
        ("multiline_b64_flood", ".txt", "", "QUFBQUFBQUFBQUFB\n", 12000),
        ("long_single_line_spaces", ".sh", "#!/bin/bash\necho ", "a ", 100000),
        ("exec_prefix_repeat", ".desktop", "[Desktop Entry]\n", "Exec=echo test ", 12000),
        ("mcp_key_repeat", ".json", '{"mcpServers":{', '"k":"v",', 25000),
        ("rot13_quotes_flood", ".py", "# rot13\n", "'aaaaaaaaaaaaaaaaaaaa'+", 9000),
        ("unicode_escape_flood", ".py", "s='", "\\u0041", 38000),
        ("url_flood", ".sh", "#!/bin/bash\n", "https://redos-16.example/a ", 8000),
        ("var_concat_flood", ".sh", "#!/bin/bash\n", "a=1;b=$a;", 22000),
        ("pipe_flood", ".sh", "#!/bin/bash\necho hi", " | cat", 35000),
        ("bracket_key_flood", ".toml", "[hooks]\n", "key='val'\n", 20000),
        ("nul_separated_tokens", ".py", "#!/usr/bin/env python3\n", "token\x00", 35000),
    ]
    for i, (rname, ext, pfx, unit, cnt) in enumerate(redos_patterns):
        cases.append(_f(
            idx, "redos_backtracking", f"ReDoS stress: {rname}", f"fuzz_redos_{idx:03d}{ext}",
            payload_spec={"kind": "repeat_bytes", "prefix": pfx, "unit": unit, "count": cnt, "suffix": f"\n# end {i}\n"},
        ))
        idx += 1

    # -------------------------------------------------------------------------
    # Group 7: Deeply nested JSON / XML / HTML / SVG documents (20 cases)
    # -------------------------------------------------------------------------
    for i in range(20):
        depth = 400 + i * 80
        kind_i = i % 4
        if kind_i == 0:
            txt = ("[" * depth) + str(i) + ("]" * depth)
            ext = ".json"
        elif kind_i == 1:
            txt = ('{"a":' * depth) + str(i) + ("}" * depth)
            ext = ".json"
        elif kind_i == 2:
            txt = ("<div>" * depth) + f"leaf-{i}" + ("</div>" * depth)
            ext = ".html"
        else:
            txt = "<svg>" + ("<g>" * depth) + f"<text>{i}</text>" + ("</g>" * depth) + "</svg>"
            ext = ".svg"
        cases.append(_f(idx, "deep_nesting", f"Deep nesting depth={depth} ({ext})", f"fuzz_nest_{idx:03d}{ext}", payload_text=txt))
        idx += 1

    # -------------------------------------------------------------------------
    # Group 8: Corrupt TAR / AR / CPIO headers (20 cases)
    # -------------------------------------------------------------------------
    for i in range(20):
        if i < 7:
            # Corrupt TAR headers (bad checksum, huge octal size, base-256 size, huge traversal)
            raw = bytearray(make_tar([(f"member_{i}.txt", b"tar fuzz data\n")], mode="w"))
            if i == 0:
                raw[124:135] = b"77777777777"  # huge octal size
            elif i == 1:
                raw[124:136] = b"\x80\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff"  # GNU base-256 huge size
            elif i == 2:
                raw[148:156] = b"0000000\x00"  # wrong checksum
            elif i == 3:
                raw = raw[:300]  # truncated tar header
            elif i == 4:
                raw[:90] = (b"../" * 30)[:90]
            elif i == 5:
                raw[124:135] = b"-0000000123"
            else:
                raw.extend(b"ustar\x0000" * 128)
            ext = ".tar"
        elif i < 14:
            # Corrupt AR/.deb archives
            raw = bytearray(make_ar([(f"item_{i}", b"ar fuzz data\n")]))
            if i == 7:
                raw[8 + 48 : 8 + 58] = b"9999999999"  # huge member size
            elif i == 8:
                raw[8 + 48 : 8 + 58] = b"-12345    "  # negative size
            elif i == 9:
                raw[8 + 48 : 8 + 58] = b"notanumber"
            elif i == 10:
                raw = raw[:40]
            elif i == 11:
                raw.extend(b"!<arch>\n" * 64)
            elif i == 12:
                raw = bytearray(b"!<arch>\n" + b"0" * 60 + b"data" * 100)
            else:
                raw = bytearray(b"!<arch>\n" + deterministic_entropy_bytes(256 + i, f"ar-fuzz-{i}"))
            ext = ".deb"
        else:
            # Corrupt CPIO archives
            raw = bytearray(make_cpio_newc([(f"f_{i}.txt", b"cpio fuzz\n")]))
            if i == 14:
                raw[54:62] = b"ffffffff"  # huge filesize
            elif i == 15:
                raw[94:102] = b"ffffffff"  # huge namesize
            elif i == 16:
                raw[54:62] = b"ZZZZZZZZ"  # invalid hex
            elif i == 17:
                raw = raw[:60]
            elif i == 18:
                raw.extend(b"070701" * 128)
            else:
                raw = bytearray(b"070701" + deterministic_entropy_bytes(256 + i, f"cpio-fuzz-{i}"))
            ext = ".cpio"
        raw.extend(struct.pack("<I", 0xF8000000 + i))
        cases.append(_f(idx, "corrupt_archive", f"Corrupt {ext} archive case {i + 1}", f"fuzz_arc_{idx:03d}{ext}", payload_bytes=bytes(raw)))
        idx += 1

    # -------------------------------------------------------------------------
    # Group 9: Corrupt PNG / JPEG / GIF / PDF streams (20 cases)
    # -------------------------------------------------------------------------
    for i in range(20):
        if i < 5:
            # Corrupt PNG chunks (0xffffffff length, bad zTXt zlib, truncated IHDR)
            raw = bytearray(make_png(text_chunks=[("zTXt", "Comment", f"png-fuzz-{i}")]))
            if i == 0:
                struct.pack_into(">I", raw, 8, 0xFFFFFFFF)
            elif i == 1:
                pos = raw.find(b"zTXt")
                if pos != -1:
                    raw[pos + 12 : pos + 20] = b"\xff\xff\xff\xff\xff\xff\xff\xff"
            elif i == 2:
                raw = raw[:20]
            elif i == 3:
                raw.extend(b"\x00\x00\x00\x00tEXt" * 64)
            else:
                raw = bytearray(b"\x89PNG\r\n\x1a\n" + deterministic_entropy_bytes(300, f"png-fuzz-{i}"))
            ext = ".png"
        elif i < 10:
            # Corrupt JPEG markers
            raw = bytearray(make_jpeg(comment=f"jpeg-fuzz-{i}".encode("ascii")))
            if i == 5:
                raw[4:6] = b"\x00\x00"  # zero segment length
            elif i == 6:
                raw[4:6] = b"\xff\xff"  # huge segment length
            elif i == 7:
                raw = raw[:6]
            elif i == 8:
                raw.extend(b"\xff\xfe\x00\x02" * 100)
            else:
                raw = bytearray(b"\xff\xd8\xff\xe1" + deterministic_entropy_bytes(300, f"jpg-fuzz-{i}"))
            ext = ".jpg"
        elif i < 15:
            # Corrupt GIF89a sub-blocks
            raw = bytearray(make_gif89a(comment=f"gif-fuzz-{i}".encode("ascii")))
            if i == 10:
                raw.extend(b"\x21\xfe\xff" + b"A" * 10)  # truncated 255-byte subblock
            elif i == 11:
                raw = raw[:10]
            elif i == 12:
                raw.extend(b"\x21\xfe\x01A" * 200)
            elif i == 13:
                raw = bytearray(b"GIF89a" + b"\x00" * 512)
            else:
                raw = bytearray(b"GIF89a" + deterministic_entropy_bytes(300, f"gif-fuzz-{i}"))
            ext = ".gif"
        else:
            # Corrupt PDF /FlateDecode & xref loops
            if i == 15:
                # Invalid zlib inside /FlateDecode stream
                raw = bytearray(b"%PDF-1.7\n1 0 obj\n<< /Length 20 /Filter /FlateDecode >>\nstream\n" + b"\x78\x9c\xff\xff\xff\xff" * 4 + b"\nendstream\nendobj\n%%EOF\n")
            elif i == 16:
                # Bomb zlib inside PDF /FlateDecode stream
                comp = zlib.compress(b"Z" * (4 * 1024 * 1024))
                raw = bytearray(f"%PDF-1.7\n1 0 obj\n<< /Length {len(comp)} /Filter /FlateDecode >>\nstream\n".encode("ascii") + comp + b"\nendstream\nendobj\n%%EOF\n")
            elif i == 17:
                raw = bytearray(make_pdf(body_text=f"pdf-trunc-{i}")[:80])
            elif i == 18:
                raw = bytearray(b"%PDF-1.7\n" + (b"/OpenAction /JS (x) " * 1000) + b"\n%%EOF\n")
            else:
                raw = bytearray(b"%PDF-1.7\n" + deterministic_entropy_bytes(400, f"pdf-fuzz-{i}"))
            ext = ".pdf"
        raw.extend(struct.pack("<I", 0xF9000000 + i))
        cases.append(_f(idx, "corrupt_media_pdf", f"Corrupt {ext} stream case {i + 1}", f"fuzz_med_{idx:03d}{ext}", payload_bytes=bytes(raw)))
        idx += 1

    # -------------------------------------------------------------------------
    # Group 10: Encoding / BiDi / NUL / UTF-16 / Multi-Layer Torture (20 cases)
    # -------------------------------------------------------------------------
    for i in range(20):
        if i < 4:
            # 128 KiB zero-width character storm
            unit = "\u200b\u200c\u200d\u2060"
            cases.append(_f(
                idx, "encoding_torture", f"Zero-width storm variant {i + 1}", f"fuzz_zw_{idx:03d}.py",
                payload_spec={"kind": "repeat_bytes", "prefix": f"# zw {i}\n", "unit": unit, "count": 10000 + i * 500, "suffix": "\nx=1\n"},
            ))
        elif i < 8:
            # BiDi override alternating storm
            unit = "\u202eabc\u202c\u2066xyz\u2069"
            cases.append(_f(
                idx, "encoding_torture", f"BiDi override storm variant {i + 1}", f"fuzz_bidi_{idx:03d}.sh",
                payload_spec={"kind": "repeat_bytes", "prefix": f"#!/bin/bash\n# bidi {i}\n", "unit": unit, "count": 6000 + i * 300, "suffix": "\necho ok\n"},
            ))
        elif i < 12:
            # 6..9 layer nested base64 encoding
            layers = 6 + (i - 8)
            cur = f"synthetic multi-layer base64 test #{i}\n".encode("ascii")
            for _ in range(layers):
                cur = base64.b64encode(cur)
            cases.append(_f(idx, "encoding_torture", f"{layers}-layer nested base64 stress", f"fuzz_b64_{idx:03d}.txt", payload_bytes=cur))
        elif i < 16:
            # Invalid UTF-16 BOM + odd-length surrogate bytes
            bom = b"\xff\xfe" if i % 2 == 0 else b"\xfe\xff"
            raw = bom + b"\x00\xd8\x00\xdc\xff" * (2000 + i * 50) + struct.pack("<I", i)
            cases.append(_f(idx, "encoding_torture", f"Malformed UTF-16 surrogate buffer variant {i + 1}", f"fuzz_u16_{idx:03d}.py", payload_bytes=raw))
        else:
            # High-NUL sparse binary disguised with .sh extension
            raw = b"#!/bin/bash\n" + (b"\x00" * (4096 + i * 256)) + b"echo ok\n" + struct.pack("<I", i)
            cases.append(_f(idx, "encoding_torture", f"NUL-flood .sh buffer variant {i + 1}", f"fuzz_nul_{idx:03d}.sh", payload_bytes=raw))
        idx += 1

    return cases
