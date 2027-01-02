# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests for Wave 5B ransomware container physics and 9-offset sampling."""
from contextlib import nullcontext
import io
import os
from pathlib import Path
import random
import sqlite3
import struct
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import document_changes as dc
import scanner


def _build_zip(entries: list[tuple[str, bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, payload, method in entries:
            info = zipfile.ZipInfo(name)
            info.compress_type = method
            zf.writestr(info, payload)
    return buf.getvalue()


def _parse_first_cdh(data: bytes) -> tuple[int, int, int, int, int]:
    eocd = data.rfind(b"PK\x05\x06")
    _d, _cd_d, _dc, _cd_cnt, _cd_size, cd_off, _cm_len = struct.unpack_from("<HHHHIIH", data, eocd + 4)
    (cd_method,) = struct.unpack_from("<H", data, cd_off + 10)
    (cd_comp_size,) = struct.unpack_from("<I", data, cd_off + 20)
    (lfh_off,) = struct.unpack_from("<I", data, cd_off + 42)
    (lfh_fname_len,) = struct.unpack_from("<H", data, lfh_off + 26)
    (lfh_extra_len,) = struct.unpack_from("<H", data, lfh_off + 28)
    data_off = lfh_off + 30 + lfh_fname_len + lfh_extra_len
    return cd_off, lfh_off, data_off, cd_method, cd_comp_size


def _build_classic_pdf(body: bytes = b"Hello PDF report\n" * 60) -> bytes:
    header = b"%PDF-1.7\n"
    obj1 = b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    obj2 = b"2 0 obj\n<< /Length " + str(len(body)).encode("ascii") + b" >>\nstream\n" + body + b"\nendstream\nendobj\n"
    prefix = header + obj1 + obj2
    xref_off = len(prefix)
    xref = (
        b"xref\n0 3\n"
        b"0000000000 65535 f \n"
        + f"{len(header):010d} 00000 n \n".encode("ascii")
        + f"{len(header) + len(obj1):010d} 00000 n \n".encode("ascii")
    )
    trailer = f"trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n".encode("ascii")
    return prefix + xref + trailer


def _build_xref_stream_pdf() -> bytes:
    header = b"%PDF-1.7\n"
    obj1 = b"1 0 obj\n<< /Type /Catalog >>\nendobj\n"
    xref_off = len(header) + len(obj1)
    xref_obj = b"2 0 obj\n<< /Type /XRef /Size 3 /W [1 2 1] /Length 12 >>\nstream\n" + b"\x00" * 12 + b"\nendstream\nendobj\n"
    trailer = f"startxref\n{xref_off}\n%%EOF\n".encode("ascii")
    return header + obj1 + xref_obj + trailer


def _build_sqlite_bytes(tmp_dir: str, *, wal: bool = False, rows: int = 200) -> bytes:
    db_path = Path(tmp_dir) / ("wal.sqlite" if wal else "std.sqlite")
    conn = sqlite3.connect(db_path)
    try:
        if wal:
            conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
        conn.executemany(
            "INSERT INTO notes (body) VALUES (?)",
            [(f"Quarterly finance note row {i} " * 8,) for i in range(rows)],
        )
        conn.commit()
    finally:
        conn.close()
    return db_path.read_bytes()


def _corrupt_deflate_payload(zip_bytes: bytes) -> bytes:
    _cd_off, _lfh_off, data_off, _method, comp_size = _parse_first_cdh(zip_bytes)
    buf = bytearray(zip_bytes)
    # Deterministic invalid raw-deflate block header: BTYPE=0b11 (reserved) always raises zlib.error.
    span = min(comp_size, 512)
    buf[data_off] = 0x06
    for i in range(1, span):
        buf[data_off + i] = (i * 37 + 13) & 0xFF
    return bytes(buf)


class ZipContainerPhysicsTests(unittest.TestCase):
    def test_valid_stored_deflated_ooxml_and_partial_stream_archives(self):
        stored = _build_zip([("mimetype", b"application/vnd.oasis.opendocument.text", zipfile.ZIP_STORED)])
        empty_stored = _build_zip([("empty.txt", b"", zipfile.ZIP_STORED)])
        small_deflated = _build_zip([("note.txt", b"hello world " * 40, zipfile.ZIP_DEFLATED)])
        # Deterministic high-entropy payload so compressed size truly exceeds _ZIP_DEFLATE_PROBE_BYTES (2048 B).
        noisy_text = random.Random(12345).randbytes(10000)
        large_deflated = _build_zip([("word/document.xml", noisy_text, zipfile.ZIP_DEFLATED)])
        self.assertGreater(len(large_deflated), 4096)
        self.assertGreater(_parse_first_cdh(large_deflated)[4], dc._ZIP_DEFLATE_PROBE_BYTES)
        ooxml = _build_zip([
            ("[Content_Types].xml", b"<Types>" + b"<Override/>" * 400 + b"</Types>", zipfile.ZIP_DEFLATED),
            ("word/document.xml", b"<document>quarterly report</document>" * 50, zipfile.ZIP_DEFLATED),
        ])
        for sfx, data in (
            (".zip", stored),
            (".zip", empty_stored),
            (".zip", small_deflated),
            (".docx", large_deflated),
            (".xlsx", ooxml),
            (".odt", stored),
            (".epub", stored),
        ):
            with self.subTest(sfx=sfx, size=len(data)):
                self.assertTrue(
                    dc.check_container_trailer_integrity(sfx, data[-4096:], len(data), raw_data=data),
                )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.docx"
            p.write_bytes(ooxml)
            with scanner.regular(p) as fd:
                self.assertTrue(
                    dc.check_container_trailer_integrity(".docx", ooxml[-4096:], len(ooxml), fd=fd),
                )
            self.assertFalse(
                dc.routine_rename_damaged(p, p, ".bak", scanner.regular, lambda _: nullcontext()),
            )

    def test_valid_data_descriptor_encrypted_and_zip64_local_offset_skip(self):
        # Data descriptor: LFH has comp_size=0 and gp_flag bit 3 set; CDH retains real comp_size.
        base = _build_zip([("a.xml", b"<xml>valid payload</xml>" * 80, zipfile.ZIP_DEFLATED)])
        cd_off, lfh_off, _data_off, _method, _comp_size = _parse_first_cdh(base)
        dd = bytearray(base)
        struct.pack_into("<H", dd, lfh_off + 6, 0x08)
        struct.pack_into("<III", dd, lfh_off + 14, 0, 0, 0)
        struct.pack_into("<H", dd, cd_off + 8, 0x08)
        self.assertTrue(
            dc.check_container_trailer_integrity(".docx", bytes(dd[-4096:]), len(dd), raw_data=bytes(dd)),
        )

        # Password-protected ZIP: both CDH and LFH set bit 0 (encrypted), payload is ciphertext.
        enc = bytearray(_corrupt_deflate_payload(base))
        struct.pack_into("<H", enc, lfh_off + 6, 0x01)
        struct.pack_into("<H", enc, cd_off + 8, 0x01)
        self.assertTrue(
            dc.check_container_trailer_integrity(".zip", bytes(enc[-4096:]), len(enc), raw_data=bytes(enc)),
        )

        # Non-ZIP64 0xFFFFFFFF sentinel and out-of-bounds local_hdr_off must fail closed (False).
        for bad_off in (0xFFFFFFFF, len(base) + 4096):
            z = bytearray(base)
            struct.pack_into("<I", z, cd_off + 42, bad_off)
            self.assertFalse(
                dc.check_container_trailer_integrity(".zip", bytes(z[-4096:]), len(z), raw_data=bytes(z)),
            )

        # Non-zero uncompressed size with zero compressed size must fail closed.
        zero_comp = bytearray(base)
        struct.pack_into("<I", zero_comp, cd_off + 20, 0)
        struct.pack_into("<I", zero_comp, cd_off + 24, 256)
        self.assertFalse(
            dc.check_container_trailer_integrity(".zip", bytes(zero_comp[-4096:]), len(zero_comp), raw_data=bytes(zero_comp)),
        )

    def test_multi_entry_zip_sampling_zip64_bounds_encryption_flip_and_tail_unification(self):
        # 12 entries: entry #0 clean; corrupt middle (#6), last (#11), and largest non-stored (#3).
        entries = [(f"f{i}.txt", (b"hello world " * 30) if i != 3 else (b"BIGDATA " * 1200), zipfile.ZIP_DEFLATED) for i in range(12)]
        clean = _build_zip(entries)
        eocd = clean.rfind(b"PK\x05\x06")
        _d, _cdd, _dc, _cnt, cd_sz, cd_off, _cm = struct.unpack_from("<HHHHIIH", clean, eocd + 4)
        cd_records = []
        pos = cd_off
        while pos < cd_off + cd_sz:
            fn_l, ex_l, cm_l = struct.unpack_from("<HHH", clean, pos + 28)
            comp_sz = struct.unpack_from("<I", clean, pos + 20)[0]
            lfh_off = struct.unpack_from("<I", clean, pos + 42)[0]
            lfn, lex = struct.unpack_from("<HH", clean, lfh_off + 26)
            cd_records.append((pos, lfh_off + 30 + lfn + lex, comp_sz))
            pos += 46 + fn_l + ex_l + cm_l
        for bad_idx in (3, 6, 11):
            with self.subTest(bad_idx=bad_idx):
                buf = bytearray(clean)
                data_off = cd_records[bad_idx][1]
                buf[data_off] = 0x06
                self.assertFalse(dc.check_container_trailer_integrity(".zip", bytes(buf[-4096:]), len(buf), raw_data=bytes(buf)))

        # Encryption bit False -> True transition detected while keeping 11-tuple contract.
        enc_buf = bytearray(clean)
        struct.pack_into("<H", enc_buf, cd_records[0][0] + 8, 0x01)
        bp = dc.format_profile_from_bytes(".zip", clean)
        ap = dc.format_profile_from_bytes(".zip", bytes(enc_buf))
        self.assertEqual(len(bp), 11)
        self.assertEqual(len(ap), 11)
        self.assertGreaterEqual(dc.analyze_structural_damage(bp, ap), 0.85)

        # ZIP64 trailer: cd_off64 + cd_size64 > eocd64_off must fail closed; valid ZIP64 extra offset passes.
        def _make_zip64(cd_size_override=None, use_extra_off=False):
            payload = b"valid zip64 payload " * 40
            base_z = _build_zip([("a.txt", payload, zipfile.ZIP_DEFLATED)])
            e0 = base_z.rfind(b"PK\x05\x06")
            _d0, _cdd0, _dc0, cnt0, cds0, cdo0, _cm0 = struct.unpack_from("<HHHHIIH", base_z, e0 + 4)
            cd_bytes = bytearray(base_z[cdo0:cdo0 + cds0])
            if use_extra_off:
                lfh_off0 = struct.unpack_from("<I", cd_bytes, 42)[0]
                fn_l, ex_l, cm_l = struct.unpack_from("<HHH", cd_bytes, 28)
                z64_extra = struct.pack("<HHQ", 0x0001, 8, lfh_off0)
                struct.pack_into("<H", cd_bytes, 30, ex_l + len(z64_extra))
                struct.pack_into("<I", cd_bytes, 42, 0xFFFFFFFF)
                ins = 46 + fn_l + ex_l
                cd_bytes[ins:ins] = z64_extra
                cds0 = len(cd_bytes)
            eocd64_off = cdo0 + cds0
            eff_cds = cds0 if cd_size_override is None else cd_size_override
            eocd64 = b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 44, 45, 45, 0, 0, cnt0, cnt0, eff_cds, cdo0)
            loc64 = b"PK\x06\x07" + struct.pack("<IQI", 0, eocd64_off, 1)
            eocd = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, cnt0, cnt0, 0xFFFFFFFF, 0xFFFFFFFF, 0)
            return base_z[:cdo0] + bytes(cd_bytes) + eocd64 + loc64 + eocd

        z64_ok = _make_zip64(use_extra_off=True)
        self.assertTrue(dc.check_container_trailer_integrity(".zip", z64_ok[-4096:], len(z64_ok), raw_data=z64_ok))
        z64_overlap = _make_zip64(cd_size_override=len(z64_ok))
        self.assertFalse(dc.check_container_trailer_integrity(".zip", z64_overlap[-4096:], len(z64_overlap), raw_data=z64_overlap))

        # Unified tail window: ZIP with 2500-byte comment passes both profile and routine_rename_damaged.
        comment_zip = bytearray(clean)
        comment = b"c" * 2500
        struct.pack_into("<H", comment_zip, eocd + 20, len(comment))
        comment_zip.extend(comment)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "commented.zip"
            p.write_bytes(bytes(comment_zip))
            prof = dc.read_file_profile(p, scanner.regular, lambda _: nullcontext())
            self.assertTrue(prof[7])
            self.assertFalse(dc.routine_rename_damaged(p, p, ".bak", scanner.regular, lambda _: nullcontext()))

    def test_head_tail_preserving_zip_corruption_detected(self):
        clean = _build_zip([
            ("word/document.xml", b"<w:p>Confidential contract clause.</w:p>\n" * 300, zipfile.ZIP_DEFLATED),
            ("word/styles.xml", b"<w:styles/>" * 200, zipfile.ZIP_DEFLATED),
        ])
        cd_off, lfh_off, _data_off, _method, _comp_size = _parse_first_cdh(clean)

        # 1. Corrupted deflate stream body with LFH/CDH/EOCD intact.
        corrupt_body = _corrupt_deflate_payload(clean)
        self.assertFalse(
            dc.check_container_trailer_integrity(".docx", corrupt_body[-4096:], len(corrupt_body), raw_data=corrupt_body),
        )
        bp = dc.format_profile_from_bytes(".docx", clean)
        ap = dc.format_profile_from_bytes(".docx", corrupt_body)
        self.assertGreaterEqual(dc.analyze_structural_damage(bp, ap), 0.80)

        # Also verify head+tail-preserving deflate corruption on a large (> 4 KiB) archive.
        noisy_text = random.Random(54321).randbytes(10000)
        large_clean = _build_zip([("word/document.xml", noisy_text, zipfile.ZIP_DEFLATED)])
        self.assertGreater(len(large_clean), 4096)
        self.assertGreater(_parse_first_cdh(large_clean)[4], dc._ZIP_DEFLATE_PROBE_BYTES)
        large_corrupt = _corrupt_deflate_payload(large_clean)
        self.assertFalse(
            dc.check_container_trailer_integrity(
                ".docx", large_corrupt[-4096:], len(large_corrupt), raw_data=large_corrupt,
            ),
        )
        self.assertGreaterEqual(
            dc.analyze_structural_damage(
                dc.format_profile_from_bytes(".docx", large_clean),
                dc.format_profile_from_bytes(".docx", large_corrupt),
            ),
            0.80,
        )

        # 2. Corrupted LFH magic pointed to by CDH.
        corrupt_lfh_magic = bytearray(clean)
        corrupt_lfh_magic[lfh_off:lfh_off + 4] = b"\xde\xad\xbe\xef"
        self.assertFalse(
            dc.check_container_trailer_integrity(
                ".zip", bytes(corrupt_lfh_magic[-4096:]), len(corrupt_lfh_magic), raw_data=bytes(corrupt_lfh_magic),
            ),
        )

        # 3. Corrupted / mismatched compression method.
        mismatch = bytearray(clean)
        struct.pack_into("<H", mismatch, lfh_off + 8, 0)
        self.assertFalse(
            dc.check_container_trailer_integrity(".zip", bytes(mismatch[-4096:]), len(mismatch), raw_data=bytes(mismatch)),
        )
        garbled_both = bytearray(clean)
        struct.pack_into("<H", garbled_both, lfh_off + 8, 0xBEEF)
        struct.pack_into("<H", garbled_both, cd_off + 10, 0xBEEF)
        self.assertFalse(
            dc.check_container_trailer_integrity(
                ".zip", bytes(garbled_both[-4096:]), len(garbled_both), raw_data=bytes(garbled_both),
            ),
        )

        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "contract.docx.bak"
            bad.write_bytes(corrupt_body)
            self.assertTrue(
                dc.routine_rename_damaged(Path(td) / "contract.docx", bad, ".bak", scanner.regular, lambda _: nullcontext()),
            )


class PdfContainerPhysicsTests(unittest.TestCase):
    def test_valid_classic_xref_and_xref_stream_pdfs(self):
        classic = _build_classic_pdf()
        stream_pdf = _build_xref_stream_pdf()
        for label, data in (("classic", classic), ("xref_stream", stream_pdf)):
            with self.subTest(label=label):
                self.assertTrue(
                    dc.check_container_trailer_integrity(".pdf", data[-4096:], len(data), raw_data=data),
                )
        # Gracefully skip xref target read when neither fd nor raw_data is supplied.
        self.assertTrue(dc.check_container_trailer_integrity(".pdf", classic[-4096:], len(classic)))

        # Leading whitespace before xref keyword is valid PDF syntax.
        ws_pdf = classic.replace(b"xref\n0 3", b"  \r\nxref\n0 3", 1)
        self.assertTrue(dc.check_container_trailer_integrity(".pdf", ws_pdf[-4096:], len(ws_pdf), raw_data=ws_pdf))

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ok.pdf"
            p.write_bytes(classic)
            with scanner.regular(p) as fd:
                self.assertTrue(dc.check_container_trailer_integrity(".pdf", classic[-4096:], len(classic), fd=fd))
            self.assertFalse(dc.routine_rename_damaged(p, p, ".bak", scanner.regular, lambda _: nullcontext()))

    def test_head_tail_preserving_pdf_xref_corruption_detected(self):
        clean = _build_classic_pdf(b"Financial statement paragraph.\n" * 200)
        xref_off = clean.rfind(b"xref\n0 3")
        self.assertGreater(xref_off, 0)

        for label, patch_bytes in (
            ("ciphertext", os.urandom(32)),
            ("zero_wiper", b"\x00" * 32),
            ("garbage_ascii", b"XXXX" * 8),
            ("xref_suffix_garbage", b"xrefGARBAGE\n"),
        ):
            with self.subTest(label=label):
                damaged = bytearray(clean)
                damaged[xref_off:xref_off + len(patch_bytes)] = patch_bytes
                damaged_b = bytes(damaged)
                self.assertFalse(
                    dc.check_container_trailer_integrity(".pdf", damaged_b[-4096:], len(damaged_b), raw_data=damaged_b),
                )
                bp = dc.format_profile_from_bytes(".pdf", clean)
                ap = dc.format_profile_from_bytes(".pdf", damaged_b)
                self.assertGreaterEqual(dc.analyze_structural_damage(bp, ap), 0.80)

        # Dummy object without /Type /XRef and /Type /XRef smuggled inside stream must fail closed.
        for bad_pdf in (
            b"%PDF-1.7\n1 0 obj <random>\nstartxref\n9\n%%EOF\n",
            b"%PDF-1.7\n1 0 obj\n<< /Length 12 >>\nstream\n/Type /XRef\nendstream\nendobj\nstartxref\n9\n%%EOF\n",
        ):
            self.assertFalse(dc.check_container_trailer_integrity(".pdf", bad_pdf[-4096:], len(bad_pdf), raw_data=bad_pdf))


class SqliteContainerPhysicsTests(unittest.TestCase):
    def test_valid_sqlite_databases_and_edge_headers(self):
        with tempfile.TemporaryDirectory() as td:
            for wal in (False, True):
                data = _build_sqlite_bytes(td, wal=wal)
                for sfx in (".sqlite", ".sqlite3", ".db"):
                    self.assertTrue(dc.is_valid_format_sample(sfx, data[:1536]))
                    self.assertTrue(
                        dc.check_container_trailer_integrity(sfx, data[-4096:], len(data), raw_data=data),
                    )
            # 65536-byte page size encoded as BE u16 == 1 is valid per SQLite spec.
            hdr_64k = b"SQLite format 3\x00" + struct.pack(">HBBBBBB", 1, 1, 1, 0, 64, 32, 32)
            self.assertTrue(dc.is_valid_format_sample(".sqlite", hdr_64k))
            # Short 16..23 byte header with valid magic skips full header check without FP.
            self.assertTrue(dc.is_valid_format_sample(".sqlite", b"SQLite format 3\x00\x10\x00"))
            self.assertIsNone(dc.check_container_trailer_integrity(".sqlite", b"SQLite format 3\x00\x10\x00"))

            p = Path(td) / "std.sqlite"
            with scanner.regular(p) as fd:
                raw = p.read_bytes()
                self.assertTrue(dc.check_container_trailer_integrity(".sqlite", raw[-4096:], len(raw), fd=fd))
            self.assertFalse(dc.routine_rename_damaged(p, p, ".bak", scanner.regular, lambda _: nullcontext()))

    def test_sqlite_header_and_midfile_corruption_detected(self):
        with tempfile.TemporaryDirectory() as td:
            clean = _build_sqlite_bytes(td, wal=False, rows=400)
            cases = [
                ("bad_page_size_zero", 16, struct.pack(">H", 0)),
                ("bad_page_size_nonpow2", 16, struct.pack(">H", 1000)),
                ("bad_write_ver", 18, b"\x03"),
                ("bad_read_ver", 19, b"\x00"),
                ("bad_max_payload", 21, b"\x41"),
                ("bad_min_payload", 22, b"\x21"),
                ("bad_leaf_payload", 23, b"\x10"),
                ("bad_db_size_pages", 28, struct.pack(">I", 0x7FFFFFFF)),
                ("bad_schema_format", 44, struct.pack(">I", 9)),
                ("bad_text_encoding", 56, struct.pack(">I", 7)),
                ("bad_btree_page_type", 100, b"\xff"),
            ]
            # Freshly initialized empty SQLite DBs must not false-positive.
            for name, sql in (("empty", None), ("pragma_only", "PRAGMA user_version=1"), ("empty_vacuum", "VACUUM")):
                ep = Path(td) / f"{name}.sqlite"
                conn = sqlite3.connect(ep)
                if sql:
                    conn.execute(sql)
                    conn.commit()
                conn.close()
                raw_e = ep.read_bytes()
                if len(raw_e) >= 16:
                    self.assertTrue(dc.is_valid_format_sample(".sqlite", raw_e[:1536], file_size=len(raw_e)))
                    self.assertTrue(dc.check_container_trailer_integrity(".sqlite", raw_e[-4096:], len(raw_e), raw_data=raw_e))
            bp = dc.format_profile_from_bytes(".sqlite", clean)
            for label, offset, replacement in cases:
                with self.subTest(label=label):
                    bad = bytearray(clean)
                    bad[offset:offset + len(replacement)] = replacement
                    bad_b = bytes(bad)
                    if label != "bad_db_size_pages":
                        self.assertFalse(dc.is_valid_format_sample(".sqlite", bad_b[:1536]))
                    self.assertFalse(dc.is_valid_format_sample(".sqlite", bad_b[:1536], file_size=len(bad_b)))
                    self.assertFalse(
                        dc.check_container_trailer_integrity(".sqlite", bad_b[-4096:], len(bad_b), raw_data=bad_b),
                    )
                    ap = dc.format_profile_from_bytes(".sqlite", bad_b)
                    self.assertGreaterEqual(dc.analyze_structural_damage(bp, ap), 0.85)

            # Valid SQLite header preserved, mid-file page encrypted.
            mid_off = (len(clean) - dc._SAMPLE_BLOCK) // 2
            mid_enc = bytearray(clean)
            mid_enc[mid_off:mid_off + dc._SAMPLE_BLOCK] = os.urandom(dc._SAMPLE_BLOCK)
            mid_enc_b = bytes(mid_enc)
            self.assertTrue(dc.is_valid_format_sample(".sqlite", mid_enc_b[:1536]))
            self.assertGreaterEqual(
                dc.analyze_structural_damage(bp, dc.format_profile_from_bytes(".sqlite", mid_enc_b)),
                0.85,
            )


class FourJitterSamplingTests(unittest.TestCase):
    def test_sample_budget_distinct_offsets_and_backwards_compat(self):
        self.assertEqual(9 * dc._SAMPLE_BLOCK, 13824)
        self.assertLessEqual(9 * dc._SAMPLE_BLOCK, 16 * 1024)

        body = b"%PDF-1.7\n" + (b"line of structured report text.\n" * 2000) + b"\nstartxref\n10\n%%EOF\n"
        seed = b"0123456789abcdef"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "big.pdf"
            p.write_bytes(body)
            with scanner.regular(p) as fd:
                st = os.fstat(fd)
                head, q1, mid, q3, tail, fsize, jitter, extra_jitter = dc.read_multioffset_sample(fd, seed=seed)
                self.assertEqual(fsize, len(body))
                self.assertEqual(len(head) + len(q1) + len(mid) + len(q3) + len(tail) + len(jitter[1]) + len(jitter[3]) + len(extra_jitter[1]) + len(extra_jitter[3]), 9 * dc._SAMPLE_BLOCK)
                j_offs = [jitter[0], jitter[2], extra_jitter[0], extra_jitter[2]]
                self.assertEqual(len(set(j_offs)), 4)
                max_off = len(body) - dc._SAMPLE_BLOCK
                for off in j_offs:
                    self.assertGreaterEqual(off, int(max_off * 0.05))
                    self.assertLessEqual(off, int(max_off * 0.95))
                # Matches format_profile_from_bytes for same inode & seed.
                prof = dc.format_profile_from_sample(
                    ".pdf", head, mid, tail, q1=q1, q3=q3, file_size=fsize, fd=fd,
                    jitter=jitter, extra_jitter=extra_jitter,
                )
                prof_mem = dc.format_profile_from_bytes(".pdf", body, inode=st.st_ino, seed=seed)
                self.assertEqual(len(prof), 11)
                self.assertEqual(len(prof[9]), 6)
                self.assertEqual(len(prof[10]), 6)
                self.assertEqual(prof[9][0], prof_mem[9][0])
                self.assertEqual(prof[9][3], prof_mem[9][3])
                self.assertEqual(prof[10][0], prof_mem[10][0])
                self.assertEqual(prof[10][3], prof_mem[10][3])

                # read_file_profile works end-to-end.
                end_to_end = dc.read_file_profile(p, scanner.regular, lambda _: nullcontext())
                self.assertIsNotNone(end_to_end)
                self.assertEqual(len(end_to_end), 11)

        # Old 10-element signature (no extra_jitter) and max_profile_entropy backwards compat.
        old_prof = dc.format_profile_from_sample(".txt", b"hello " * 200, b"mid " * 200, b"tail " * 200)
        self.assertEqual(len(old_prof), 11)
        self.assertEqual(old_prof[10], (0, 0.0, b"", 0, 0.0, b""))
        self.assertGreaterEqual(dc.max_profile_entropy(old_prof[:10]), 0.0)

    def test_j3_and_j4_detect_localized_damage_and_entropy(self):
        clean_head = b"%PDF-1.7\n" + b"A" * (dc._SAMPLE_BLOCK - 9)
        clean_blk = b"structured report body content.\n" * 48
        enc_blk = os.urandom(dc._SAMPLE_BLOCK)
        for slot in ("j3", "j4"):
            with self.subTest(slot=slot):
                before = dc.format_profile_from_sample(
                    ".pdf",
                    clean_head,
                    clean_blk,
                    clean_blk,
                    q1=clean_blk,
                    q3=clean_blk,
                    jitter=(2000, clean_blk, 4000, clean_blk),
                    extra_jitter=(6000, clean_blk, 8000, clean_blk),
                )
                j3 = enc_blk if slot == "j3" else clean_blk
                j4 = enc_blk if slot == "j4" else clean_blk
                after = dc.format_profile_from_sample(
                    ".pdf",
                    clean_head,
                    clean_blk,
                    clean_blk,
                    q1=clean_blk,
                    q3=clean_blk,
                    jitter=(2000, clean_blk, 4000, clean_blk),
                    extra_jitter=(6000, j3, 8000, j4),
                )
                self.assertGreater(dc.max_profile_entropy(after), 0.90)
                self.assertGreaterEqual(dc.analyze_structural_damage(before, after), 0.85)


if __name__ == "__main__":
    unittest.main()
