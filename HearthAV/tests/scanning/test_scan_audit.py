# SPDX-License-Identifier: GPL-2.0-only
"""End-to-end coverage checks with inert local fixtures and simulated failures."""
import bz2
from collections import Counter
import gettext
import gzip
import io
import lzma
import os
from pathlib import Path
import runpy
import struct
import tarfile
import tempfile
import time
import unittest
import warnings
from unittest.mock import Mock, patch
import zipfile

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import alert_rules
import hearthprobe as probe
import hearthprobe_containers as containers
import inspection
import monitor
import scanner


class Coverage(unittest.TestCase):
    @staticmethod
    def catalog(order):
        """Build a small, valid MO file without an external translation compiler."""
        original = [b"", b"First", b"Options", b"Welcome"]
        translated = [b"Content-Type: text/plain; charset=UTF-8\n", b"Ayuda " * 65,
                      "Cómo ajustar las opciones de la aplicación".encode(), b"Bienvenido " * 39]
        n = len(original)
        start = 28 + 16 * n
        table = bytearray(struct.pack(order + "7I", 0x950412DE, 0, n, 28, 28 + 8*n, 0, 0))
        strings = bytearray()
        for value in original + translated:
            table.extend(struct.pack(order + "2I", len(value), start + len(strings)))
            strings.extend(value + b"\0")
        result = bytes(table + strings)
        assert gettext.GNUTranslations(io.BytesIO(result)).gettext("Options") == translated[2].decode()
        return result

    def test_ordinary_localized_text_is_not_a_truncated_archive(self):
        samples = [
            b"<html><body>" + b"Ayuda " * 65 + "Cómo ajustar las opciones de la aplicación".encode()
            + b"Bienvenido " * 39 + b"</body></html>",
            b"Text " * 85 + "Ref. pública de GNU ustar en la ayuda.\n".encode() + b"Text " * 85,
            self.catalog("<"), self.catalog(">"),
        ]
        for i, raw in enumerate(samples):
            with self.subTest(sample=i):
                offset = raw.index(b"ustar ") - 257
                self.assertGreater(offset, 0)
                self.assertTrue(containers._is_valid_tar_header(raw[offset:]))
                self.assertLess(containers._parse_tar_size(raw[offset+124:offset+136]), 0)
                self.assertIsNone(containers._find_tar_in_overlay(raw))
                result = containers.inspect_containers_and_carve(self.path, raw)
                self.assertEqual(result["limits"], [])
                self.path.write_bytes(raw)
                self.assertFalse(scanner.incomplete(self.scan()))

    def test_text_window_requires_complete_utf8_even_on_split_characters(self):
        for character in ("é", "€", "🍐"):
            encoded = character.encode()
            for n in range(1, len(encoded)):
                # Exactly n bytes of the first and final glyph precede each boundary.
                start = b"Guide " * 30
                left = encoded + b"t" * (257 - len(encoded) + n)
                right = b"ustar " + b"t" * (512 - 257 - 6 - n) + encoded
                pos = len(start) + n
                text = start + left + right + b" trailing text"
                with self.subTest(character=character, n=n):
                    self.assertEqual(text.index(b"ustar ") - 257, pos)
                    self.assertIsNone(containers._find_tar_in_overlay(text))
                    for index in (len(start), pos + 512):
                        corrupt = text[:index] + b"\xff" + text[index+1:]
                        self.assertEqual(containers._find_tar_in_overlay(corrupt), pos)
                    self.assertEqual(containers._find_tar_in_overlay(text[:pos+512]), pos)
        for space in ("\u00a0", "\u202f", "\u2003"):
            text = b"Label " * 80 + ("ajustar la" + space + "vista").encode() + b" text" * 110
            self.assertIsNone(containers._find_tar_in_overlay(text))

    def test_ordinary_translation_preserves_subsequent_archive_and_its_limits(self):
        for fmt in (tarfile.GNU_FORMAT, tarfile.USTAR_FORMAT):
            body = "Présentation de la réunion".encode()
            member = tarfile.TarInfo("agenda.txt")
            member.size = len(body)
            header = member.tobuf(format=fmt)
            for lead in (b"Title " * 70 + "Es fácil ajustar la vista".encode() + b" x" * 300,
                         self.catalog("<")):
                with self.subTest(fmt=fmt, binary=b"\0" in lead):
                    raw = lead + header + body + bytes(1536 - len(body))
                    self.assertEqual(containers._find_tar_in_overlay(raw), len(lead))
                    parsed = containers.inspect_containers_and_carve(self.path, raw)
                    self.assertIn(body, [value for _, value in parsed["extracted_views"]])
                    truncated = containers.inspect_containers_and_carve(self.path, lead + header + body[:-1])
                    self.assertIn("archive:tar_member_truncated", truncated["limits"])
                    bad_size = header[:124] + b"?" * 12 + header[136:]
                    partial = containers.inspect_containers_and_carve(self.path, lead + bad_size)
                    self.assertIn("archive:tar_header_checksum", partial["limits"])
                    self.assertIn("archive:tar_member_truncated", partial["limits"])
                    bad_checksum = header[:148] + b"?" * 8 + header[156:]
                    damaged = containers.inspect_containers_and_carve(self.path, lead + bad_checksum + body)
                    self.assertIn("archive:tar_header_checksum", damaged["limits"])
                    self.assertIn(body, [value for _, value in damaged["extracted_views"]])

    def test_archive_uncertainty_survives_nontext_and_numeric_evidence(self):
        raw = b"Text " * 85 + "Cómo ajustar la vista".encode() + b"Text " * 90
        pos = raw.index(b"ustar ") - 257
        for index, field in [(100, b"0000644 "), (124, b"00000000022 "), (148, b"1234567 "),
                             (263, b" \0"), (42, b"\0"), (53, b"\x01"), (67, b"\xff")]:
            with self.subTest(index=index):
                candidate = raw[:pos+index] + field + raw[pos+index+len(field):]
                self.assertEqual(containers._find_tar_in_overlay(candidate), pos)
        for order in ("<", ">"):
            catalog = self.catalog(order)
            table = 28 + 8*4
            damaged = [
                bytes(4) + catalog[4:],
                catalog[:8] + b"\xff" * 4 + catalog[12:],
                catalog[:16] + b"\xff" * 4 + catalog[20:],
                catalog[:table+16] + b"\xff" * 8 + catalog[table+24:],
            ]
            for data in damaged:
                self.assertEqual(containers._find_tar_in_overlay(data), data.index(b"ustar ") - 257)

    def test_embedded_tar_distinguishes_source_text_and_partial_members(self):
        note = b"# ordinary note\n" * 25 + b'GNU_MAGIC = b"ustar  "' + b"# comment\n" * 40
        def inspect(raw):
            return containers.inspect_containers_and_carve(self.path, raw)

        self.assertEqual(inspect(note)["limits"], [])
        self.assertIsNone(containers._find_tar_in_overlay(note))
        indented = b"# " + b" " * 257 + b"ustar header" + b" " * 250
        self.assertIsNone(containers._find_tar_in_overlay(indented))
        for fmt in (tarfile.GNU_FORMAT, tarfile.USTAR_FORMAT):
            body = b"meeting notes"
            member = tarfile.TarInfo("letter.txt")
            member.size = len(body)
            header = member.tobuf(format=fmt)
            data = note + header + body + bytes(512 - len(body))
            self.assertEqual(containers._find_tar_in_overlay(data), len(note))
            self.assertIn(body, [content for _, content in inspect(data)["extracted_views"]])
            for prefix in (b"", note):
                self.assertIn("archive:tar_member_truncated", inspect(prefix + header + body[:-1])["limits"])
            damaged = header[:124] + b"?" * 12 + header[136:]
            self.assertIn("archive:tar_member_truncated", inspect(damaged)["limits"])

    def test_base64_alphabet_compatibility(self):
        import hearthprobe_deobfuscate as tokens
        import hearthshell_deobf as shell
        with warnings.catch_warnings():
            warnings.simplefilter("error", FutureWarning)
            for text in ("+/8=", "-_8=", "-/8=", "+_8"):
                with self.subTest(text=text):
                    self.assertEqual(tokens._decode_single_token("b64", text), b"\xfb\xff")
                    self.assertEqual(shell._safe_b64decode(text), b"\xfb\xff")
            self.assertIsNone(tokens._decode_single_token("b64", "-?8="))

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "notes"
        self.path.write_bytes(b"ordinary text")
        self.engine = Mock(info={"db_time": time.time()})
        self.engine.scan.return_value = None

    def scan(self):
        return scanner.inspect_file(self.path, self.engine)[0]

    def test_stream_eof_and_decoder_memory(self):
        for encode in (gzip.compress, bz2.compress, lzma.compress):
            with self.subTest(codec=encode.__module__):
                valid = encode(b"hello from the local archive\n")
                self.path.write_bytes(valid)
                self.assertEqual(self.scan(), [])
                self.path.write_bytes(valid[:-4])
                self.assertTrue(scanner.incomplete(self.scan()))
        self.path.write_bytes(lzma.compress(b"compressed control"))
        with patch.object(containers.lzma, "LZMADecompressor", wraps=lzma.LZMADecompressor) as decoder:
            self.assertEqual(self.scan(), [])
            self.assertGreater(decoder.call_args.kwargs["memlimit"], 0)

    def test_consecutive_streams_share_a_budget(self):
        for encode in (gzip.compress, bz2.compress, lzma.compress):
            with self.subTest(codec=encode.__module__):
                a, b = encode(b"first "), encode(b"second")
                report = containers.inspect_containers_and_carve(self.path, a + b)
                self.assertEqual(report["limits"], [])
                self.assertEqual(report["extracted_views"][0][1], b"first second")
                if encode is not bz2.compress:
                    report = containers.inspect_containers_and_carve(self.path, a + bytes(4) + b)
                    self.assertEqual(report["limits"], [])
                    self.assertEqual(report["extracted_views"][0][1], b"first second")
                with patch.object(containers, "MAX_MEMBER_BYTES", 11):
                    report = containers.inspect_containers_and_carve(self.path, a + b)
                    self.assertTrue(report["limits"])
                    self.assertEqual(report["extracted_views"][0][1], b"first secon")
                for data in (a[:10], a + b[:-4], a + b"?", a * 9):
                    self.path.write_bytes(data)
                    self.assertTrue(scanner.incomplete(self.scan()))

    def test_ratio_limit_keeps_match_and_blocks_action(self):
        self.path.write_bytes(gzip.compress(b"0" * 70000))
        self.engine.scan.return_value = ("match", "ClamAV · Inert.Test")
        self.assertTrue(probe.scan_file(self.path)["limits"])
        worker = monitor.Scans(None, Mock())
        worker.profile = Mock()
        worker.profile.score.return_value = False
        worker.responder = Mock()
        worker.settings = dict(worker.settings, learn=True, auto_quarantine=True)
        with patch.object(monitor.response, "request") as request:
            worker.check(self.path, self.engine)
            request.assert_not_called()
        self.assertFalse(worker.profile.score.call_args.args[3])
        self.assertEqual(worker.counts["match"], 1)
        self.assertEqual(worker.counts["unknown"], 1)
        self.assertEqual(worker.counts["limit"], 1)
        with scanner.regular(self.path) as fd:
            hits = scanner.inspect_static(self.path, fd, os.fstat(fd), offline=True)
        self.assertTrue(scanner.incomplete(hits))
        self.assertEqual(alert_rules.classify(*hits[0])[:2], ("coverage", "coverage.archive_bomb"))

    def test_final_clipped_member_and_stage_budget(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("note.txt", b"some notes")
        self.path.write_bytes(buf.getvalue())
        for module, key in [(containers, "MAX_MEMBER_BYTES"), (probe, "MAX_STAGE1_BUDGET_BYTES")]:
            with self.subTest(key=key), patch.object(module, key, 10):
                self.assertEqual(self.scan(), [])
            with self.subTest(key=key), patch.object(module, key, 9):
                self.assertTrue(scanner.incomplete(self.scan()))

    def test_zip_directory_alone_cannot_confirm_content_coverage(self):
        with zipfile.ZipFile(self.path, "w") as archive:
            archive.writestr("readme.txt", bytes(scanner.ARCHIVE_BUDGET))
        self.assertIn(("limit", inspection.PROBE_OVERSIZE), self.scan())
        self.engine.scan.assert_called_once()

    def test_binary_view_budgets_only_mark_omitted_work(self):
        self.path.write_bytes(b"\x7fELF" + bytes(60))
        with patch.object(probe, "analyze_binary_and_bytecode") as parser, \
                patch.object(probe, "MAX_RECOVERED_VIEWS_PER_BIN", 1), \
                patch.object(probe, "MAX_RECOVERED_VIEW_BYTES", 4):
            for views, partial in (([("text", b"abcd")], False), ([("text", b"abcde")], True),
                                   ([("a", b"abcd"), ("b", b"test")], True)):
                parser.return_value = {"recovered_views": views}
                self.assertEqual(scanner.incomplete(self.scan()), partial)

    def test_probe_failure_is_local_and_retains_signature(self):
        self.engine.scan.return_value = ("match", "ClamAV · Inert.Test")
        with patch.object(probe, "scan_bytes", side_effect=ValueError("private filename")):
            hits = self.scan()
            self.engine.scan.assert_called_once()
            self.assertIn(self.engine.scan.return_value, hits)
            self.assertTrue(scanner.incomplete(hits))
            self.assertNotIn("private filename", str(hits))
        self.engine.scan.return_value = None
        self.assertEqual(self.scan(), [])

    def test_partial_native_evidence(self):
        review = ("review", "ClamAV · Inert.Test / incomplete: I/O error")
        self.engine.scan.return_value = review
        hits = self.scan()
        self.assertIn(review, hits)
        self.assertTrue(scanner.incomplete(hits))
        self.assertEqual(sum(level == "error" for level, _ in hits), 1)

    def test_dead_engine_preserves_earlier_review_and_still_forces_reload(self):
        scan = runpy.run_path(str(Path(__file__).resolve().parents[2] / "hearthav"))["scan_paths"]
        self.engine.scan.side_effect = RuntimeError("lost worker")
        log = Mock()
        background = monitor.Scans(None, log.emit)
        with patch.object(scanner, "rules", return_value=[inspection.REMOTE_CODE]), \
                patch.object(scanner, "Engine") as factory, patch("builtins.print"):
            factory.return_value.__enter__.return_value = self.engine
            with self.assertRaisesRegex(RuntimeError, "lost worker"):
                scan([self.path], log, Counter())
            review, gap = log.emit.call_args_list
            self.assertEqual(review.args, ("review", self.path, inspection.REMOTE_CODE, ""))
            self.assertEqual(gap.args[:2], ("error", self.path))
            self.assertIn("Manual scan interrupted", gap.args[2])
            self.assertEqual(gap.args[3], "")
            log.reset_mock()
            with self.assertRaisesRegex(RuntimeError, "lost worker"):
                background.check(self.path, self.engine)
            log.emit.assert_called_once_with("review", self.path, inspection.REMOTE_CODE, "")
        self.assertNotIn(self.path, background.cache)

    def test_closed_worker_suggests_resources_without_assuming_oom(self):
        engine = object.__new__(scanner.Engine)
        engine.sock = Mock()
        engine.sock.recv.side_effect = [b"OK", b""]
        self.assertEqual(engine.receive(), "OK")
        with self.assertRaisesRegex(RuntimeError, r"worker stopped\. Check available memory, .*database.*log"):
            engine.receive()

    def test_prose_reference_is_not_a_command(self):
        for prose in (b"Manual curl(1) and eval() reference.",
                      b"Depends on curl, used to download help.\nThe system() function."):
            self.path.write_bytes(gzip.compress(prose))
            self.assertEqual(self.scan(), [])
            self.path.write_bytes(gzip.compress(prose + b"\ncurl https://example.invalid/"))
            self.assertIn(("review", inspection.PROBE_FETCH_EXEC), self.scan())

    def test_static_read_error_keeps_independent_warning(self):
        self.engine.scan.return_value = ("match", "ClamAV · Inert")
        observer = Mock()
        with patch.object(scanner, "_read_at", side_effect=OSError):
            hits, _, _ = scanner.inspect_file(self.path, self.engine, observer)
        self.assertIn(self.engine.scan.return_value, hits)
        self.assertTrue(scanner.incomplete(hits))
        observer.assert_not_called()

    def test_early_review_survives_a_parser_failure(self):
        emit = Mock()
        worker = monitor.EarlyReview(emit)
        with patch.object(probe, "inspect_bytes", side_effect=RecursionError):
            worker.inspect(self.path)
        emit.assert_called_once_with("error", self.path, inspection.PROBE_FAILED)
        emit.reset_mock()
        worker.inspect(self.path)
        emit.assert_not_called()

    def test_uncertain_file_not_used_as_clean_training_data(self):
        self.path.write_bytes(gzip.compress(b"bounded input")[:-4])
        observer = Mock(return_value=None)
        hits, _, _ = scanner.inspect_file(self.path, self.engine, observer)
        self.assertTrue(scanner.incomplete(hits))
        self.assertIs(observer.call_args.args[-1], False)

    def test_fast_incomplete_does_not_disable_next_scan(self):
        with patch.object(monitor, "database_stamp", return_value=()), \
                patch.object(monitor, "require_full_scan", return_value=False), \
                patch.object(monitor, "Engine", return_value=self.engine), monitor.OnDemand() as gate:
            gate.fast.proc = Mock()
            gate.fast.client = Mock()
            gate.fast.client.recv.side_effect = [b"incomplete", b"no-match"]
            hits = []
            gate.inspect(4, 32, hits)
            self.engine.scan.assert_called_once()
            self.assertEqual(hits, [])
            gate.inspect(5, 32, hits)
            self.assertEqual(hits, [("limit", inspection.FAST_ONLY)])
            self.engine.scan.assert_called_once()

    def test_standalone_short_read_and_special_objects(self):
        with patch.object(probe.os, "read", return_value=b""):
            self.assertEqual(probe.scan_file(self.path)["verdict"], "limit")
        pipe = self.path.with_suffix(".fifo")
        os.mkfifo(pipe)
        original = os.open

        def check_open(path, flags, *args, **kwargs):
            if Path(path) == pipe or str(path) == pipe.name:
                self.assertTrue(flags & os.O_PATH)
            return original(path, flags, *args, **kwargs)
        with patch.object(probe.os, "open", side_effect=check_open):
            self.assertEqual(probe.scan_file(pipe)["verdict"], "limit")

    def test_manual_definition_boundaries(self):
        scan = runpy.run_path(str(Path(__file__).resolve().parents[2] / "hearthav"))["scan_paths"]
        now = 2000000000
        with patch.object(scanner, "Engine") as engine, patch("builtins.print"), \
                patch.object(time, "time", return_value=now):
            engine.return_value.__enter__.return_value = self.engine
            for age, expected in [(-3601, 2), (-3600, 0), (scanner.STALE-1, 0), (scanner.STALE, 2)]:
                with self.subTest(age=age):
                    self.engine.info["db_time"] = now - age
                    self.assertEqual(scan([self.path], Mock(), Counter()), expected)

    def test_home_scan_advice_does_not_change_results_or_quick_scan(self):
        import deception
        scan = runpy.run_path(str(Path(__file__).resolve().parents[2] / "hearthav"))["scan_paths"]
        home = self.path.parent
        with patch.object(scanner, "Engine") as factory, patch.object(scanner, "HOME", home), \
                patch.object(scanner, "desktop_dirs", return_value=[self.path]):
            factory.return_value.__enter__.return_value = self.engine
            for targets, advice in (([home], True), ([self.path], False), ([], False)):
                with self.subTest(targets=targets), patch("builtins.print") as output:
                    counts = Counter()
                    self.assertEqual(scan(targets, Mock(), counts), 0)
                    self.assertEqual(counts, {"checked": 1})
                    lines = [c.args[0] for c in output.call_args_list]
                    self.assertEqual(deception.HOME_SCAN_NOTICE in lines, advice)
                    self.assertTrue(lines[-1].startswith("Checked 1 file · 0 signature hits"))
            self.assertTrue(scanner.covers_home([home.parent]))
            self.assertFalse(scanner.covers_home([home / "Documents"]))


if __name__ == "__main__":
    unittest.main()
