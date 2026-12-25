# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic pure-Python synthetic binary, container, polyglot, and fuzz payload factory.

Security invariant: Every generated artifact is 100% synthetic and inert, using RFC 2606
(`*.example`, `*.test`) domains and RFC 5737 TEST-NET IPs (`192.0.2.x`, `198.51.100.x`,
`203.0.113.x`). Bytecode and binaries are built solely via `struct`/`zlib`/`compile`
and are NEVER executed on host or guest.
"""

from __future__ import annotations

import base64
import bz2
import gzip
import hashlib
import io
import lzma
import marshal
import struct
import tarfile
import zipfile
import zlib
from typing import Any

# ---------------------------------------------------------------------------
# Deterministic pseudo-random high-entropy byte generator (no external deps)
# ---------------------------------------------------------------------------
def deterministic_entropy_bytes(length: int, seed: str = "hearthav-v5-entropy") -> bytes:
    """Generate deterministic high-entropy bytes using chained SHA-256 blocks."""
    out = bytearray()
    counter = 0
    seed_b = seed.encode("utf-8")
    while len(out) < length:
        out.extend(hashlib.sha256(seed_b + struct.pack("<I", counter)).digest())
        counter += 1
    return bytes(out[:length])


# ---------------------------------------------------------------------------
# Pure-Python RFC 8878 Zstandard encoder (raw blocks & RLE bomb frames)
# ---------------------------------------------------------------------------
def make_zstd_raw(payload: bytes) -> bytes:
    """Wrap `payload` in a valid RFC 8878 Zstandard frame using raw uncompressed blocks."""
    magic = b"\x28\xb5\x2f\xfd"
    n = len(payload)
    if n < 256:
        fhd = bytes([0x20])  # Single_Segment_Flag=1, FCS_Field_Size=0 (1 byte)
        fcs = struct.pack("<B", n)
    elif n < 65536 + 256:
        fhd = bytes([0x60])  # Single_Segment_Flag=1, FCS_Field_Size=1 (2 bytes, val+256)
        fcs = struct.pack("<H", n - 256)
    else:
        fhd = bytes([0xA0])  # Single_Segment_Flag=1, FCS_Field_Size=2 (4 bytes)
        fcs = struct.pack("<I", n)

    blocks = bytearray()
    max_blk = 128 * 1024
    if n == 0:
        # Empty last raw block
        blocks.extend((1).to_bytes(3, "little"))
    else:
        pos = 0
        while pos < n:
            chunk = payload[pos : pos + max_blk]
            pos += len(chunk)
            last = 1 if pos >= n else 0
            hdr = last | (0 << 1) | (len(chunk) << 3)
            blocks.extend(hdr.to_bytes(3, "little"))
            blocks.extend(chunk)
    return magic + fhd + fcs + bytes(blocks)


def make_zstd_rle_bomb(total_uncompressed: int = 24 * 1024 * 1024, fill_byte: int = 0x41) -> bytes:
    """Build a tiny (~1 KB) valid RFC 8878 Zstandard RLE compression bomb."""
    magic = b"\x28\xb5\x2f\xfd"
    fhd = bytes([0xA0])  # Single_Segment_Flag=1, 4-byte FCS
    fcs = struct.pack("<I", total_uncompressed)
    blocks = bytearray()
    max_blk = 128 * 1024
    rem = total_uncompressed
    while rem > 0:
        sz = min(rem, max_blk)
        rem -= sz
        last = 1 if rem == 0 else 0
        # Block_Type = 1 (RLE_Block)
        hdr = last | (1 << 1) | (sz << 3)
        blocks.extend(hdr.to_bytes(3, "little"))
        blocks.append(fill_byte & 0xFF)
    return magic + fhd + fcs + bytes(blocks)


# ---------------------------------------------------------------------------
# Minimal valid image & PDF builders (PNG, JPEG, GIF89a, PDF)
# ---------------------------------------------------------------------------
def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def make_png(
    *,
    text_chunks: list[tuple[str, str, str]] | None = None,
    trailing: bytes = b"",
    width: int = 2,
    height: int = 2,
    extra_idat_bytes: int = 0,
) -> bytes:
    """Build a valid PNG with optional `tEXt`/`zTXt`/`iTXt` chunks and trailing overlay."""
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_scanlines = b"".join(b"\x00" + b"\x11\x22\x33" * width for _ in range(height))
    idat = zlib.compress(raw_scanlines)
    chunks = [_png_chunk(b"IHDR", ihdr), _png_chunk(b"IDAT", idat)]
    if extra_idat_bytes > 0:
        # Valid non-critical filler chunk (`tEXt`) with deterministic ASCII padding
        pad_txt = b"Comment\x00" + (b"benign-pixel-metadata-" * ((extra_idat_bytes // 22) + 1))[:extra_idat_bytes]
        chunks.append(_png_chunk(b"tEXt", pad_txt))
    for kind, keyword, val in text_chunks or ():
        kw_b = keyword.encode("latin1")
        val_b = val.encode("utf-8")
        if kind == "tEXt":
            chunks.append(_png_chunk(b"tEXt", kw_b + b"\x00" + val_b))
        elif kind == "zTXt":
            chunks.append(_png_chunk(b"zTXt", kw_b + b"\x00\x00" + zlib.compress(val_b)))
        elif kind == "iTXt":
            chunks.append(_png_chunk(b"iTXt", kw_b + b"\x00\x00\x00\x00\x00" + val_b))
    chunks.append(_png_chunk(b"IEND", b""))
    return sig + b"".join(chunks) + trailing


def make_jpeg(*, comment: bytes = b"", exif_text: bytes = b"", trailing: bytes = b"") -> bytes:
    """Build a minimal structurally valid JPEG with optional COM/EXIF APP1 and trailing bytes."""
    parts = [b"\xff\xd8"]
    # APP0 JFIF
    jfif = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    parts.append(b"\xff\xe0" + struct.pack(">H", len(jfif) + 2) + jfif)
    if exif_text:
        app1 = b"Exif\x00\x00" + exif_text
        parts.append(b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1)
    if comment:
        parts.append(b"\xff\xfe" + struct.pack(">H", len(comment) + 2) + comment)
    # Minimal DQT/SOF0/DHT/SOS stub + EOI
    parts.append(b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\x00\xff\xd9")
    return b"".join(parts) + trailing


def make_gif89a(*, comment: bytes = b"", trailing: bytes = b"") -> bytes:
    """Build a minimal valid GIF89a with optional comment extension and trailer overlay."""
    header = b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0x80, 0, 0) + b"\x00\x00\x00\xff\xff\xff"
    parts = [header]
    if comment:
        parts.append(b"\x21\xfe")
        pos = 0
        while pos < len(comment):
            sub = comment[pos : pos + 250]
            parts.append(bytes([len(sub)]) + sub)
            pos += len(sub)
        parts.append(b"\x00")
    # 1x1 image descriptor + minimal LZW data + trailer
    parts.append(b"\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00\x3b")
    return b"".join(parts) + trailing


def make_pdf(
    *,
    body_text: str = "Quarterly report summary.",
    js_payload: str = "",
    launch_cmd: str = "",
    flate_payload: bytes = b"",
    trailing: bytes = b"",
) -> bytes:
    """Build a valid PDF 1.7 document with optional /OpenAction /JS, /Launch, /FlateDecode, or trailer."""
    objs: list[bytes] = []
    catalog_extra = b""
    next_id = 4
    extra_objs: list[tuple[int, bytes]] = []

    if js_payload:
        js_id = next_id
        next_id += 1
        catalog_extra += f" /OpenAction {js_id} 0 R".encode("ascii")
        esc = js_payload.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        extra_objs.append((js_id, f"<< /S /JavaScript /JS ({esc}) >>".encode("utf-8")))

    if launch_cmd:
        ln_id = next_id
        next_id += 1
        catalog_extra += f" /OpenAction {ln_id} 0 R".encode("ascii")
        esc = launch_cmd.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        extra_objs.append((ln_id, f"<< /Type /Action /S /Launch /F ({esc}) >>".encode("utf-8")))

    if flate_payload:
        fl_id = next_id
        next_id += 1
        comp = zlib.compress(flate_payload)
        extra_objs.append(
            (fl_id, f"<< /Length {len(comp)} /Filter /FlateDecode >>\nstream\n".encode("ascii") + comp + b"\nendstream")
        )

    objs.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R" + catalog_extra + b" >>\nendobj\n")
    objs.append(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n")
    page_stream = f"BT /F1 12 Tf 72 720 Td ({body_text}) Tj ET".encode("utf-8")
    objs.append(
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents "
        + f"{next_id} 0 R >>\nendobj\n".encode("ascii")
    )
    for oid, content in extra_objs:
        objs.append(f"{oid} 0 obj\n".encode("ascii") + content + b"\nendobj\n")
    objs.append(
        f"{next_id} 0 obj\n<< /Length {len(page_stream)} >>\nstream\n".encode("ascii")
        + page_stream
        + b"\nendstream\nendobj\n"
    )

    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = []
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(offsets) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out) + trailing


# ---------------------------------------------------------------------------
# Archive builders (ZIP, TAR, GZ, BZ2, XZ, AR/.deb, CPIO)
# ---------------------------------------------------------------------------
def make_zip(
    entries: list[tuple[str, bytes]],
    *,
    compress: bool = True,
    comment: bytes = b"",
    prefix: bytes = b"",
) -> bytes:
    """Create a deterministic ZIP archive with fixed timestamps."""
    buf = io.BytesIO()
    comp_type = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    with zipfile.ZipFile(buf, "w", compression=comp_type) as zf:
        for name, data in entries:
            zi = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = comp_type
            zf.writestr(zi, data)
        if comment:
            zf.comment = comment
    return prefix + buf.getvalue()


def make_encrypted_zip(member_name: str = "secret_payload.sh", raw_data: bytes = b"echo locked\n") -> bytes:
    """Build a PKWARE APPNOTE 4.3 compliant ZipCrypto encrypted ZIP (version=20, 12B enc header)."""
    name_b = member_name.encode("utf-8")
    crc = zlib.crc32(raw_data) & 0xFFFFFFFF
    plain_len = len(raw_data)
    enc_header = b"\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb" + bytes([(crc >> 24) & 0xFF])
    enc_body = bytes(b ^ 0xA5 for b in raw_data)
    packed = enc_header + enc_body
    packed_len = len(packed)
    flags = 0x0001  # Bit 0: traditional PKWARE encryption
    version = 20
    method = 0  # ZIP_STORED with 12-byte encryption header (packed == plain + 12)
    mtime, mdate = 0, 0x5C21

    lfh = (
        struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", version, flags, method, mtime, mdate, crc, packed_len, plain_len, len(name_b), 0)
        + name_b
        + packed
    )
    cd_off = len(lfh)
    cdh = (
        struct.pack(
            "<4sHHHHHHIIIHHHHHII",
            b"PK\x01\x02", version, version, flags, method, mtime, mdate, crc, packed_len, plain_len,
            len(name_b), 0, 0, 0, 0, 0, 0,
        )
        + name_b
    )
    eocd = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 1, 1, len(cdh), cd_off, 0)
    return lfh + cdh + eocd


def make_unsupported_method_zip(member_name: str = "payload.bin", method: int = 99) -> bytes:
    """Build a ZIP archive advertising an unsupported compression method (e.g. 99 AES/unknown)."""
    zbytes = bytearray(make_zip([(member_name, b"synthetic-opaque-stream-data-12345")], compress=False))
    struct.pack_into("<H", zbytes, 8, method)
    cd_pos = zbytes.find(b"PK\x01\x02")
    if cd_pos != -1:
        struct.pack_into("<H", zbytes, cd_pos + 10, method)
    return bytes(zbytes)


def make_nested_zip(depth: int, inner_name: str = "inner.txt", inner_data: bytes = b"nested\n") -> bytes:
    """Create a `depth`-deep nested ZIP archive deterministically."""
    cur = inner_data
    cur_name = inner_name
    for i in range(depth):
        cur = make_zip([(cur_name, cur)], compress=True)
        cur_name = f"layer_{i + 1:02d}.zip"
    return cur


def make_tar(entries: list[tuple[str, bytes]], *, mode: str = "w") -> bytes:
    """Build a deterministic TAR / TAR.GZ / TAR.BZ2 / TAR.XZ archive."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode, format=tarfile.USTAR_FORMAT) as tf:
        for name, data in entries:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mtime = 1767225600
            ti.uid = 1000
            ti.gid = 1000
            ti.uname = "user"
            ti.gname = "user"
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def make_ar(members: list[tuple[str, bytes]]) -> bytes:
    """Build a valid GNU/Debian AR archive (`!<arch>\\n`) such as a `.deb` package."""
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        nm = name.encode("ascii")[:16].ljust(16, b" ")
        hdr = (
            nm
            + b"1767225600  "
            + b"0     "
            + b"0     "
            + b"100644  "
            + f"{len(data):<10d}".encode("ascii")
            + b"`\n"
        )
        assert len(hdr) == 60
        out.extend(hdr)
        out.extend(data)
        if len(data) % 2 == 1:
            out.append(0x0A)
    return bytes(out)


def make_deb(
    control_files: list[tuple[str, bytes]],
    data_files: list[tuple[str, bytes]],
    *,
    codec: str = "gz",
) -> bytes:
    """Build a valid Debian `.deb` AR package with `control.tar.{gz,zst}` and `data.tar.{gz,zst}`."""
    if codec == "zst":
        c_tar = make_zstd_raw(make_tar(control_files, mode="w"))
        d_tar = make_zstd_raw(make_tar(data_files, mode="w"))
        c_name, d_name = "control.tar.zst", "data.tar.zst"
    else:
        c_tar = make_tar(control_files, mode="w:gz")
        d_tar = make_tar(data_files, mode="w:gz")
        c_name, d_name = "control.tar.gz", "data.tar.gz"
    return make_ar([
        ("debian-binary", b"2.0\n"),
        (c_name, c_tar),
        (d_name, d_tar),
    ])


def make_cpio_newc(entries: list[tuple[str, bytes]]) -> bytes:
    """Build a valid SVR4 portable ASCII `070701` CPIO archive."""
    out = bytearray()

    def _pad4() -> None:
        rem = len(out) % 4
        if rem:
            out.extend(b"\x00" * (4 - rem))

    ino = 1
    for name, data in [*entries, ("TRAILER!!!", b"")]:
        name_b = name.encode("utf-8") + b"\x00"
        mode = 0 if name == "TRAILER!!!" else 0o100644
        nlink = 1
        hdr = (
            "070701"
            f"{ino:08x}"
            f"{mode:08x}"
            f"{0:08x}{0:08x}"
            f"{nlink:08x}"
            f"{1767225600:08x}"
            f"{len(data):08x}"
            f"{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(name_b):08x}"
            f"{0:08x}"
        ).encode("ascii")
        assert len(hdr) == 110
        out.extend(hdr)
        out.extend(name_b)
        _pad4()
        out.extend(data)
        _pad4()
        ino += 1
    return bytes(out)


# ---------------------------------------------------------------------------
# Synthetic ELF64 / ELF32 / ARM64 / RISC-V / eBPF builders
# ---------------------------------------------------------------------------
def make_elf64(
    *,
    e_machine: int = 62,  # EM_X86_64=62, EM_AARCH64=183, EM_RISCV=243, EM_BPF=247
    e_type: int = 2,      # ET_EXEC=2, ET_REL=1, ET_DYN=3
    code: bytes = b"\x90" * 64,
    rodata: bytes = b"hello world\x00",
    rwx_load: bool = False,
    rwx_stack: bool = False,
    dt_audit: str = "",
    dt_rpath: str = "",
    interp: str = "",
    extra_sections: list[tuple[str, bytes, int, int]] | None = None,
    overlay: bytes = b"",
) -> bytes:
    """Build a structurally valid minimal ELF64 object with configurable headers/sections."""
    ehdr_size = 64
    phdr_size = 56
    shdr_size = 64

    phdrs_spec: list[tuple[int, int, int, int, int]] = []  # (p_type, p_flags, off, sz, vaddr)
    has_dynamic = bool(dt_audit or dt_rpath)

    # Assemble sections cleanly
    # 0: null, 1: .text, 2: .rodata, optional .interp, optional .dynstr/.dynamic, optional extras, last: .shstrtab
    sec_entries: list[tuple[str, int, int, bytes]] = []  # (name, sh_type, sh_flags, content)
    text_flags = 0x6 | (0x1 if rwx_load else 0x0)  # SHF_ALLOC|SHF_EXECINSTR (+SHF_WRITE)
    sec_entries.append((".text", 1, text_flags, code))
    sec_entries.append((".rodata", 1, 0x2, rodata))

    if interp:
        sec_entries.append((".interp", 1, 0x2, interp.encode("utf-8") + b"\x00"))

    dyn_bytes = b""
    dynstr_bytes = b""
    if has_dynamic:
        dynstr = bytearray(b"\x00")
        dyn_entries: list[tuple[int, int]] = []
        if dt_audit:
            off = len(dynstr)
            dynstr.extend(dt_audit.encode("utf-8") + b"\x00")
            dyn_entries.append((0x6FFFFFFC, off))  # DT_AUDIT
        if dt_rpath:
            off = len(dynstr)
            dynstr.extend(dt_rpath.encode("utf-8") + b"\x00")
            dyn_entries.append((15, off))  # DT_RPATH
        dynstr_bytes = bytes(dynstr)
        # DT_STRTAB (5) and DT_STRSZ (10) patched after computing offsets
        sec_entries.append((".dynstr", 3, 0x2, dynstr_bytes))
        # Placeholder .dynamic
        dyn_placeholder_len = (len(dyn_entries) + 3) * 16
        sec_entries.append((".dynamic", 6, 0x3, b"\x00" * dyn_placeholder_len))

    for sname, sbytes, stype, sflags in extra_sections or ():
        sec_entries.append((sname, stype, sflags, sbytes))

    # Build .shstrtab
    shstr = bytearray(b"\x00")
    sec_name_offs: list[int] = []
    for sname, _, _, _ in sec_entries:
        sec_name_offs.append(len(shstr))
        shstr.extend(sname.encode("ascii") + b"\x00")
    shstrtab_name_off = len(shstr)
    shstr.extend(b".shstrtab\x00")
    shstr_bytes = bytes(shstr)

    # Count program headers (ET_REL eBPF objects usually have 0 phdrs)
    num_phdrs = 0
    if e_type != 1:
        num_phdrs += 1  # PT_LOAD
        if interp:
            num_phdrs += 1  # PT_INTERP
        if has_dynamic:
            num_phdrs += 1  # PT_DYNAMIC
        if rwx_stack:
            num_phdrs += 1  # PT_GNU_STACK

    phoff = ehdr_size if num_phdrs > 0 else 0
    cur_off = ehdr_size + num_phdrs * phdr_size
    if cur_off % 16:
        cur_off += 16 - (cur_off % 16)

    sec_offsets: list[int] = []
    dynstr_off = 0
    dynamic_idx = -1
    interp_off = 0
    interp_sz = 0
    for idx, (sname, stype, sflags, sbytes) in enumerate(sec_entries):
        if cur_off % 8:
            cur_off += 8 - (cur_off % 8)
        sec_offsets.append(cur_off)
        if sname == ".dynstr":
            dynstr_off = cur_off
        elif sname == ".dynamic":
            dynamic_idx = idx
        elif sname == ".interp":
            interp_off = cur_off
            interp_sz = len(sbytes)
        cur_off += len(sbytes)

    if has_dynamic and dynamic_idx >= 0:
        dynstr = bytearray(b"\x00")
        dyn_pairs: list[tuple[int, int]] = [
            (5, 0x400000 + dynstr_off),  # DT_STRTAB
            (10, len(dynstr_bytes)),     # DT_STRSZ
        ]
        if dt_audit:
            off = len(dynstr)
            dynstr.extend(dt_audit.encode("utf-8") + b"\x00")
            dyn_pairs.append((0x6FFFFFFC, off))  # DT_AUDIT
        if dt_rpath:
            off = len(dynstr)
            dynstr.extend(dt_rpath.encode("utf-8") + b"\x00")
            dyn_pairs.append((15, off))  # DT_RPATH
        dyn_pairs.append((0, 0))  # DT_NULL
        dyn_bytes = b"".join(struct.pack("<QQ", tag, val) for tag, val in dyn_pairs)
        sname, stype, sflags, _ = sec_entries[dynamic_idx]
        sec_entries[dynamic_idx] = (sname, stype, sflags, dyn_bytes)

    if cur_off % 8:
        cur_off += 8 - (cur_off % 8)
    shstr_off = cur_off
    cur_off += len(shstr_bytes)
    if cur_off % 8:
        cur_off += 8 - (cur_off % 8)
    shoff = cur_off

    shnum = 1 + len(sec_entries) + 1  # null + sections + .shstrtab
    shstrndx = shnum - 1

    # Assemble ELF file
    buf = bytearray(shoff + shnum * shdr_size)
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    entry = 0x400000 + sec_offsets[0] if e_type != 1 else 0
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        e_ident,
        e_type,
        e_machine,
        1,
        entry,
        phoff,
        shoff,
        0,
        ehdr_size,
        phdr_size if num_phdrs else 0,
        num_phdrs,
        shdr_size,
        shnum,
        shstrndx,
    )

    # Write Program Headers
    if num_phdrs > 0:
        p_pos = phoff
        load_flags = (4 | 2 | 1) if rwx_load else (4 | 1)
        struct.pack_into(
            "<IIQQQQQQ", buf, p_pos, 1, load_flags, 0, 0x400000, 0x400000, shoff, shoff, 0x1000
        )
        p_pos += phdr_size
        if interp:
            struct.pack_into(
                "<IIQQQQQQ", buf, p_pos, 3, 4, interp_off, 0x400000 + interp_off, 0x400000 + interp_off, interp_sz, interp_sz, 1
            )
            p_pos += phdr_size
        if has_dynamic and dynamic_idx >= 0:
            doff = sec_offsets[dynamic_idx]
            dsz = len(sec_entries[dynamic_idx][3])
            struct.pack_into(
                "<IIQQQQQQ", buf, p_pos, 2, 6, doff, 0x400000 + doff, 0x400000 + doff, dsz, dsz, 8
            )
            p_pos += phdr_size
        if rwx_stack:
            struct.pack_into("<IIQQQQQQ", buf, p_pos, 0x6474E551, 7, 0, 0, 0, 0, 0, 16)
            p_pos += phdr_size

    # Write Sections
    for idx, (_sname, _stype, _sflags, sbytes) in enumerate(sec_entries):
        off = sec_offsets[idx]
        buf[off : off + len(sbytes)] = sbytes
    buf[shstr_off : shstr_off + len(shstr_bytes)] = shstr_bytes

    # Write Section Headers
    # Header 0 is already zeros
    s_pos = shoff + shdr_size
    for idx, (sname, stype, sflags, sbytes) in enumerate(sec_entries):
        off = sec_offsets[idx]
        addr = (0x400000 + off) if (sflags & 0x2 and e_type != 1) else 0
        link = 0
        if sname == ".dynamic":
            for j, (jn, _, _, _) in enumerate(sec_entries):
                if jn == ".dynstr":
                    link = j + 1
                    break
        struct.pack_into(
            "<IIQQQQIIQQ",
            buf,
            s_pos,
            sec_name_offs[idx],
            stype,
            sflags,
            addr,
            off,
            len(sbytes),
            link,
            0,
            8,
            16 if sname == ".dynamic" else 0,
        )
        s_pos += shdr_size

    # .shstrtab header
    struct.pack_into(
        "<IIQQQQIIQQ", buf, s_pos, shstrtab_name_off, 3, 0, 0, shstr_off, len(shstr_bytes), 0, 0, 1, 0
    )
    return bytes(buf) + overlay


def make_elf32_ia32(*, code: bytes, rodata: bytes = b"") -> bytes:
    """Build a minimal valid 32-bit IA32 (EM_386=3) ELF executable."""
    ehdr_sz = 52
    phdr_sz = 32
    shdr_sz = 40
    code_off = 0x100
    ro_off = code_off + len(code)
    if ro_off % 8:
        ro_off += 8 - (ro_off % 8)
    shstr = b"\x00.text\x00.rodata\x00.shstrtab\x00"
    shstr_off = ro_off + len(rodata)
    if shstr_off % 8:
        shstr_off += 8 - (shstr_off % 8)
    shoff = shstr_off + len(shstr)
    if shoff % 8:
        shoff += 8 - (shoff % 8)
    buf = bytearray(shoff + 4 * shdr_sz)
    e_ident = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<16sHHIIIIIHHHHHH",
        buf,
        0,
        e_ident,
        2,
        3,  # EM_386
        1,
        0x08048000 + code_off,
        ehdr_sz,
        shoff,
        0,
        ehdr_sz,
        phdr_sz,
        1,
        shdr_sz,
        4,
        3,
    )
    struct.pack_into(
        "<IIIIIIII", buf, ehdr_sz, 1, 0, 0x08048000, 0x08048000, shoff, shoff, 5, 0x1000
    )
    buf[code_off : code_off + len(code)] = code
    buf[ro_off : ro_off + len(rodata)] = rodata
    buf[shstr_off : shstr_off + len(shstr)] = shstr
    # .text
    struct.pack_into("<IIIIIIIIII", buf, shoff + shdr_sz, 1, 1, 6, 0x08048000 + code_off, code_off, len(code), 0, 0, 4, 0)
    # .rodata
    struct.pack_into("<IIIIIIIIII", buf, shoff + 2 * shdr_sz, 7, 1, 2, 0x08048000 + ro_off, ro_off, len(rodata), 0, 0, 4, 0)
    # .shstrtab
    struct.pack_into("<IIIIIIIIII", buf, shoff + 3 * shdr_sz, 15, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    return bytes(buf)


# ---------------------------------------------------------------------------
# Synthetic Bytecode builders (.pyc, .wasm, .class/.jar, .luac)
# ---------------------------------------------------------------------------
def make_pyc(source_code: str, *, magic_ver: int = 3495, filename: str = "<synthetic>") -> bytes:
    """Compile Python source to a `.pyc` buffer WITHOUT executing it."""
    code_obj = compile(source_code, filename, "exec")
    header = struct.pack("<H2sIII", magic_ver, b"\r\n", 0, 1767225600, len(source_code))
    return header + marshal.dumps(code_obj)


def _uleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _wasm_section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + _uleb128(len(payload)) + payload


def make_wasm(*, imports: list[tuple[str, str]], data_blob: bytes = b"") -> bytes:
    """Build a minimal valid WebAssembly v1 module with custom imports & data segment."""
    out = bytearray(b"\x00asm\x01\x00\x00\x00")
    # Type section (id=1): 1 func type () -> ()
    out.extend(_wasm_section(1, b"\x01\x60\x00\x00"))
    # Import section (id=2)
    imp_buf = bytearray(_uleb128(len(imports)))
    for mod, name in imports:
        mb, nb = mod.encode("utf-8"), name.encode("utf-8")
        imp_buf.extend(_uleb128(len(mb)) + mb + _uleb128(len(nb)) + nb + b"\x00\x00")
    out.extend(_wasm_section(2, bytes(imp_buf)))
    # Memory section (id=5): 1 memory min=1 page
    out.extend(_wasm_section(5, b"\x01\x00\x01"))
    if data_blob:
        # Data section (id=11): active segment at offset 0
        seg = b"\x01\x00\x41\x00\x0b" + _uleb128(len(data_blob)) + data_blob
        out.extend(_wasm_section(11, seg))
    return bytes(out)


def make_jvm_class(strings: list[str], *, major: int = 61) -> bytes:
    """Build a minimal valid JVM `.class` bytecode buffer with UTF-8 constant pool entries."""
    out = bytearray(b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, major))
    # Constant pool: count = len(strings) + 1 (1-indexed)
    out.extend(struct.pack(">H", len(strings) + 1))
    for s in strings:
        sb = s.encode("utf-8")
        out.append(1)  # CONSTANT_Utf8
        out.extend(struct.pack(">H", len(sb)))
        out.extend(sb)
    # access_flags, this_class, super_class, interfaces_count, fields_count, methods_count, attributes_count
    out.extend(struct.pack(">HHHHHHH", 0x0021, 0, 0, 0, 0, 0, 0))
    return bytes(out)


def make_luac(strings: list[str]) -> bytes:
    """Build a minimal synthetic Lua 5.4 `.luac` bytecode header with embedded string constants."""
    header = (
        b"\x1bLua\x54\x00\x19\x93\r\n\x1a\n"
        b"\x04\x08\x08"
        + struct.pack("<q", 0x5678)
        + struct.pack("<d", 370.5)
        + b"\x01"
    )
    body = bytearray()
    for s in strings:
        sb = s.encode("utf-8")
        body.append(0x04)
        body.append(min(254, len(sb) + 1))
        body.extend(sb)
    return header + bytes(body)


# ---------------------------------------------------------------------------
# Spec-driven deterministic materializer (used for >512 KiB & fuzz recipes)
# ---------------------------------------------------------------------------
def materialize_spec(spec: dict[str, Any]) -> bytes:
    """Materialize a declarative `payload_spec` into deterministic raw bytes."""
    kind = spec["kind"]

    if kind == "padded_text":
        prefix = spec.get("prefix", "").encode("utf-8")
        pad_line = spec.get("pad_line", "# padding line 0123456789abcdef\n").encode("utf-8")
        pad_bytes = int(spec.get("pad_bytes", 560 * 1024))
        suffix = spec.get("suffix", "").encode("utf-8")
        reps = (pad_bytes // max(1, len(pad_line))) + 1
        padding = (pad_line * reps)[:pad_bytes]
        return prefix + padding + suffix

    if kind == "padded_zip":
        entries: list[tuple[str, bytes]] = []
        for item in spec.get("entries", []):
            name = item["name"]
            if "repeat_unit" in item:
                unit = item["repeat_unit"].encode("utf-8")
                target_len = int(item["repeat_bytes"])
                data = (unit * ((target_len // max(1, len(unit))) + 1))[:target_len]
            elif "entropy_bytes" in item:
                data = deterministic_entropy_bytes(int(item["entropy_bytes"]), item.get("seed", name))
            elif "b64" in item:
                data = base64.b64decode(item["b64"])
            else:
                data = item.get("text", "").encode("utf-8")
            entries.append((name, data))
        return make_zip(entries, compress=bool(spec.get("compress", True)), comment=spec.get("comment", "").encode("utf-8"))

    if kind == "padded_tar":
        entries = []
        for item in spec.get("entries", []):
            name = item["name"]
            if "repeat_unit" in item:
                unit = item["repeat_unit"].encode("utf-8")
                target_len = int(item["repeat_bytes"])
                data = (unit * ((target_len // max(1, len(unit))) + 1))[:target_len]
            elif "entropy_bytes" in item:
                data = deterministic_entropy_bytes(int(item["entropy_bytes"]), item.get("seed", name))
            else:
                data = item.get("text", "").encode("utf-8")
            entries.append((name, data))
        fmt = spec.get("format", "tar.gz")
        if fmt == "tar.gz":
            return make_tar(entries, mode="w:gz")
        if fmt == "tar.bz2":
            return make_tar(entries, mode="w:bz2")
        if fmt == "tar.xz":
            return make_tar(entries, mode="w:xz")
        if fmt == "tar.zst":
            return make_zstd_raw(make_tar(entries, mode="w"))
        return make_tar(entries, mode="w")

    if kind == "padded_deb":
        pad_sz = int(spec.get("pad_bytes", 600 * 1024))
        chunk_sz = int(spec.get("chunk_bytes", 105 * 1024))
        seed_base = spec.get("seed", "deb-benign")
        ctrl = [("control", spec.get("control", "Package: hearth-sample\nVersion: 1.0\nArchitecture: amd64\n").encode("utf-8"))]
        if spec.get("postinst"):
            ctrl.append(("postinst", spec["postinst"].encode("utf-8")))
        data_files: list[tuple[str, bytes]] = []
        rem = pad_sz
        idx = 0
        while rem > 0:
            sz = min(rem, chunk_sz)
            data_files.append((f"usr/share/doc/sample/part_{idx:02d}.bin", deterministic_entropy_bytes(sz, f"{seed_base}-{idx}")))
            rem -= sz
            idx += 1
        if spec.get("extra_data_name"):
            data_files.append((spec["extra_data_name"], spec.get("extra_data_text", "").encode("utf-8")))
        return make_deb(ctrl, data_files, codec=spec.get("codec", "gz"))

    if kind == "padded_elf":
        pad_sz = int(spec.get("pad_bytes", 560 * 1024))
        code = base64.b64decode(spec["code_b64"]) if "code_b64" in spec else b"\x90" * 64
        rodata = spec.get("rodata", "benign elf sample\x00").encode("utf-8")
        pad_sec = (b"BENIGN_DATA_TABLE_" * ((pad_sz // 18) + 1))[:pad_sz]
        extras = [(".data", pad_sec, 1, 0x3)]
        if spec.get("tail_sec_name"):
            extras.append((spec["tail_sec_name"], spec["tail_sec_text"].encode("utf-8"), 1, 0x2))
        overlay = base64.b64decode(spec["overlay_b64"]) if "overlay_b64" in spec else b""
        return make_elf64(
            e_machine=int(spec.get("e_machine", 62)),
            code=code,
            rodata=rodata,
            rwx_load=bool(spec.get("rwx_load", False)),
            extra_sections=extras,
            overlay=overlay,
        )

    if kind == "gzip_bomb":
        uncomp = int(spec.get("uncompressed_bytes", 24 * 1024 * 1024))
        return gzip.compress(b"A" * uncomp, compresslevel=9)

    if kind == "zip_bomb":
        uncomp = int(spec.get("uncompressed_bytes", 24 * 1024 * 1024))
        return make_zip([(spec.get("member", "bomb.txt"), b"0" * uncomp)], compress=True)

    if kind == "bz2_bomb":
        uncomp = int(spec.get("uncompressed_bytes", 16 * 1024 * 1024))
        return bz2.compress(b"B" * uncomp, compresslevel=9)

    if kind == "xz_bomb":
        uncomp = int(spec.get("uncompressed_bytes", 24 * 1024 * 1024))
        return lzma.compress(b"X" * uncomp)

    if kind == "zstd_bomb":
        uncomp = int(spec.get("uncompressed_bytes", 24 * 1024 * 1024))
        return make_zstd_rle_bomb(uncomp)

    if kind == "nested_zip":
        depth = int(spec.get("depth", 14))
        inner = spec.get("inner_text", "nested marker\n").encode("utf-8")
        return make_nested_zip(depth, spec.get("inner_name", "payload.txt"), inner)

    if kind == "repeat_bytes":
        unit = base64.b64decode(spec["unit_b64"]) if "unit_b64" in spec else spec["unit"].encode("utf-8")
        count = int(spec["count"])
        prefix = spec.get("prefix", "").encode("utf-8")
        suffix = spec.get("suffix", "").encode("utf-8")
        return prefix + (unit * count) + suffix

    if kind == "raw_b64":
        return base64.b64decode(spec["b64"])

    raise ValueError(f"Unknown payload_spec kind: {kind!r}")


def materialize_payload(case: dict[str, Any]) -> bytes:
    """Return exact deterministic bytes for any corpus or fuzz case."""
    if "payload_spec" in case and case["payload_spec"] is not None:
        return materialize_spec(case["payload_spec"])
    if "payload_b64" in case and case["payload_b64"] is not None:
        return base64.b64decode(case["payload_b64"])
    if "payload_text" in case and case["payload_text"] is not None:
        return str(case["payload_text"]).encode("utf-8")
    raise ValueError(f"Case {case.get('id')} has no payload_text, payload_b64, or payload_spec")
