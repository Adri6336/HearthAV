# SPDX-License-Identifier: GPL-2.0-only
"""Defensive scanner contracts using inert text, local archives and injected errors."""
import base64
import bz2
import gzip
import io
import lzma
import os
from pathlib import Path
import tarfile
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
import zipfile

import alert_rules
import events
import hearthprobe as probe
import hearthprobe_acg as acg
import hearthprobe_containers as containers
import hearthprobe_ml as statistical
import inspection
import monitor
import scanner
import test_archive_stores as archives


def packed(data, name="notes.txt", compression=zipfile.ZIP_STORED):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=compression) as zf:
        if data is not None:
            zf.writestr(name, data)
    return stream.getvalue()


class LocalScan(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "local.zip"
        self.path.write_bytes(packed(b"meeting notes"))
        self.engine = Mock(info={"db_time": time.time()})
        self.engine.scan.return_value = None

    def scan(self, observer=None):
        return scanner.inspect_file(self.path, self.engine, observer)[0]

    def offline(self):
        with scanner.regular(self.path) as fd:
            return scanner.inspect_static(self.path, fd, os.fstat(fd), offline=True)


class IndependentEvidence(LocalScan):
    MATCH = ("match", "ClamAV · Inert.Test")
    PRIVATE = "private diagnostic"

    def test_parser_exceptions_keep_signatures_and_no_clean_observation(self):
        for target in ("scanner.rules", "inspection.archive_inventory", "hearthprobe.inspect_fd"):
            with self.subTest(target=target):
                self.engine.scan.reset_mock()
                self.engine.scan.return_value = self.MATCH
                observer = Mock(return_value=None)
                with patch(target, side_effect=ValueError(self.PRIVATE)):
                    findings = self.scan(observer)
                    self.assertIn(self.MATCH, findings)
                    self.assertTrue(scanner.incomplete(findings))
                    self.assertNotIn(self.PRIVATE, str(findings))
                    self.assertTrue(scanner.incomplete(self.offline()))
                    self.engine.scan.assert_called_once()
                    self.assertFalse(observer.call_args.args[-1])
                self.engine.scan.return_value = None
                self.assertEqual(self.scan(), [])

    def test_observer_exception_preserves_evidence_and_blocks_response(self):
        self.engine.scan.return_value = self.MATCH
        worker = monitor.Scans(None, Mock())
        worker.profile = Mock()
        worker.profile.score.side_effect = ValueError(self.PRIVATE)
        worker.settings = dict(worker.settings, learn=True, auto_quarantine=True)
        worker.responder = Mock()
        with patch.object(monitor.response, "request") as request:
            worker.check(self.path, self.engine)
            request.assert_not_called()
        self.assertNotIn(self.PRIVATE, str(worker.emit.call_args_list))
        self.assertEqual(worker.counts["match"], 1)
        self.assertEqual(worker.counts["unknown"], 1)
        self.assertNotIn(self.path, worker.cache)

    def test_secondary_rule_faults_keep_signatures(self):
        self.engine.scan.return_value = self.MATCH
        self.path = self.path.with_suffix(".txt")
        self.path.write_bytes(b"notes")
        with patch.object(scanner, "_extra_sample", return_value=b"notes"), \
                patch.object(scanner, "rules", side_effect=[[], RecursionError(self.PRIVATE)]):
            findings = self.scan(Mock(return_value="review outlier"))
        self.assertIn(self.MATCH, findings)
        self.assertIn(("review", "review outlier"), findings)
        self.assertNotIn(self.PRIVATE, str(findings))
        self.assertTrue(scanner.incomplete(findings))

    def test_offline_retry_failure_keeps_sampling_gap(self):
        sample = b"MZ"
        with patch.object(scanner, "_samples", return_value=(sample, sample, inspection.BINARY_GAP)), \
                patch.object(scanner, "_read_at", return_value=sample), \
                patch.object(scanner, "rules", side_effect=[["inert"], ValueError(self.PRIVATE)]):
            findings = self.offline()
        self.assertIn(("review", "inert"), findings)
        self.assertIn(("limit", inspection.BINARY_GAP), findings)
        self.assertNotIn(self.PRIVATE, str(findings))

    def test_allocation_faults_do_not_discard_a_match(self):
        self.engine.scan.return_value = self.MATCH
        for target in ("scanner._samples", "scanner.digest"):
            with self.subTest(target=target), patch(target, side_effect=MemoryError):
                findings = self.scan()
                self.assertIn(self.MATCH, findings)
                self.assertTrue(scanner.incomplete(findings))
        with patch("scanner._samples", side_effect=MemoryError):
            self.assertTrue(scanner.incomplete(self.offline()))

    def test_cancellation_is_not_a_parser_failure(self):
        with patch("scanner.rules", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.scan()
        self.engine.scan.assert_not_called()

    def test_known_coverage_reasons_are_identifiable(self):
        for reason in (inspection.ARCHIVE_LOCKED, inspection.STATIC_READ_FAILED,
                       inspection.RULES_FAILED, inspection.OBSERVER_FAILED):
            with self.subTest(reason=reason):
                kind, rule, _, _ = alert_rules.classify("limit", reason)
                self.assertEqual(kind, "coverage")
                self.assertTrue(rule.startswith("coverage."), rule)


class BufferedCoverage(LocalScan):
    def test_declared_size_must_match_an_entire_buffer(self):
        for data in (b"", b"m", b"minutes"):
            self.assertEqual(probe.scan_bytes("notes", data, len(data))["verdict"], "clean")
            for size in (len(data) - 1, len(data) + 1):
                with self.subTest(length=len(data), size=size):
                    result = probe.scan_bytes("notes", data, size)
                    self.assertEqual(result["verdict"], "limit")
                    self.assertTrue(result["limits"])

    def test_public_buffer_obeys_read_cap(self):
        with patch.object(probe, "MAX_READ_BYTES", 16), \
                patch.object(probe, "inspect_containers_and_carve",
                             wraps=probe.inspect_containers_and_carve) as inspect:
            self.assertEqual(probe.scan_bytes("notes", b"n" * 16)["limits"], [])
            self.assertTrue(probe.scan_bytes("notes", b"n" * 17)["limits"])
        self.assertEqual(len(inspect.call_args.args[1]), 16)

    def test_descriptor_sampling_retains_desktop_contract(self):
        self.path = self.path.with_suffix(".dat")
        self.path.write_bytes(b"ordinary text " * 10)
        with patch.object(scanner, "SAMPLE", 64):
            self.assertEqual(self.scan(), [])
        limits = []
        probe.inspect_fd(self.path, -1, self.path.stat(), b"", b"", limits=limits)
        self.assertTrue(limits)

    def test_short_inner_stream_headers_in_memory(self):
        for encode in (gzip.compress, bz2.compress, lzma.compress, packed):
            data = encode(b"meeting notes")
            with self.subTest(codec=encode):
                self.path.write_bytes(packed(data))
                self.assertEqual(self.scan(), [])
                for clipped in (data[:10], data[:-4]):
                    self.path.write_bytes(packed(clipped))
                    self.assertIn(("limit", inspection.PROBE_PARTIAL), self.scan())
                    self.assertTrue(scanner.incomplete(self.offline()))
                self.assertTrue(probe.scan_bytes("stream", data[:-4])["limits"])


def tar_notes(body=b"notes", fmt=tarfile.USTAR_FORMAT, name="minutes.txt"):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=fmt) as archive:
        member = tarfile.TarInfo(name)
        member.size = len(body)
        archive.addfile(member, io.BytesIO(body))
    return output.getvalue()


def ar_notes():
    def record(name, data):
        fields = (name + "/", "0", "0", "0", "100644", str(len(data)))
        widths = (16, 12, 6, 6, 8, 10)
        header = "".join(s.ljust(n) for s, n in zip(fields, widths)).encode()
        return header + b"`\n" + data + (b"\n" if len(data) % 2 else b"")
    return b"!<arch>\n" + record("a.txt", b"note") + record("b.txt", b"notes")


def cpio_notes():
    def record(name, data):
        fields = (1, 0o100644, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name) + 1, 0)
        header = b"070701" + "".join(f"{v:08x}" for v in fields).encode() + name + b"\0"
        return header + bytes(-len(header) % 4) + data + bytes(-len(data) % 4)
    return record(b"note.txt", b"notes") + record(b"TRAILER!!!", b"")


class ArchiveBoundaries(LocalScan):
    def test_tar_header_body_and_terminal_blocks(self):
        for fmt in (tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT):
            data = tar_notes(fmt=fmt)
            self.assertEqual(probe.scan_bytes("notes.tar", data)["limits"], [])
            for end in (512, 600, 1024, 1100, 1536):
                with self.subTest(fmt=fmt, length=end):
                    self.path = self.path.with_suffix(".tar")
                    self.path.write_bytes(data[:end])
                    self.assertTrue(scanner.incomplete(self.scan()))
                    self.assertTrue(scanner.incomplete(self.offline()))
                    self.path.write_bytes(gzip.compress(data[:end]))
                    self.assertTrue(scanner.incomplete(self.scan()))
            self.assertEqual(probe.scan_bytes("notes.tar", data[:2048])["limits"], [])

    def test_long_name_records_obey_the_same_budget(self):
        data = tar_notes(fmt=tarfile.GNU_FORMAT, name="letters/" + "a" * 120)
        for budget, partial in ((1, True), (2, False)):
            with self.subTest(budget=budget), patch.object(containers, "MAX_CD_ENTRIES_SCANNED", budget):
                self.assertEqual(bool(probe.scan_bytes("notes.tar", data)["limits"]), partial)

    def test_unfinished_ar_and_cpio_records_report_gaps(self):
        for name, data, cuts in (("notes.ar", ar_notes(), (10, 78, -1)),
                                 ("notes.cpio", cpio_notes(), (80, 135, -1))):
            self.assertEqual(probe.scan_bytes(name, data)["limits"], [])
            for end in cuts:
                with self.subTest(name=name, end=end):
                    self.assertTrue(probe.scan_bytes(name, data[:end])["limits"])
                    self.path.write_bytes(packed(data[:end]))
                    self.assertTrue(scanner.incomplete(self.scan()))

    def test_prefix_can_end_at_a_valid_stream_boundary(self):
        for data in (gzip.compress(b"first notes"), bz2.compress(b"first notes"),
                     lzma.compress(b"first notes"), ar_notes(), cpio_notes()):
            with self.subTest(magic=data[:6]), patch.object(scanner, "SAMPLE", len(data)):
                self.path = self.path.with_suffix(".dat")
                self.path.write_bytes(data)
                self.assertEqual(self.scan(), [])
                self.path.write_bytes(data * 2)
                self.assertIn(("limit", inspection.PROBE_PARTIAL), self.scan())


class ArchiveConsistency(LocalScan):
    def test_tar_checksum_and_trailing_data(self):
        good = tar_notes(name="lecture-été.txt")
        self.assertEqual(probe.scan_bytes("lecture.tar", good)["limits"], [])
        for data in (good.replace(b"lecture", b"Lecture"), good + good):
            with self.subTest(size=len(data)):
                report = containers.inspect_containers_and_carve(Path("lecture.tar"), data)
                self.assertTrue(report["limits"])
                self.assertIn(b"notes", [body for _, body in report["extracted_views"]])

    def test_empty_zip_must_be_verified(self):
        for comment in (b"", b"Archive created today", bytes(4096)):
            data = packed(None)[:-2] + len(comment).to_bytes(2, "little") + comment
            self.path.write_bytes(data)
            self.assertEqual(self.scan(), [])
            self.assertEqual(self.offline(), [])
            self.path.write_bytes(data[:-1])
            self.assertTrue(scanner.incomplete(self.scan()))
        self.path.write_bytes(bytes(22))
        self.assertTrue(scanner.incomplete(self.scan()))

    def test_zip_crc_and_member_size_are_checked(self):
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
            data = packed(b"notes", compression=compression)
            with self.subTest(compression=compression):
                self.assertFalse(probe.scan_bytes("meeting.zip", data)["limits"])
                for local, directory in ((14, 16), (22, 24)):
                    changed = bytearray(data)
                    changed[local] ^= 1
                    changed[data.index(b"PK\x01\x02") + directory] ^= 1
                    report = containers.inspect_containers_and_carve(Path("meeting.zip"), bytes(changed))
                    self.assertTrue(report["limits"])
                    self.assertIn(b"notes", [body for _, body in report["extracted_views"]])

    def test_reviewed_archive_checks_coverage_without_full_reanalysis(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for name in (".ssh/id_rsa", ".aws/credentials", ".git-credentials"):
                zf.writestr(name, b"meeting notes")
        self.path.write_bytes(buf.getvalue())
        with patch.object(probe, "scan_bytes") as analysis:
            self.assertEqual(self.scan(), [("review", inspection.ARCHIVE_STORES)])
            analysis.assert_not_called()
        with patch.object(probe, "inspect_containers_and_carve", side_effect=ValueError):
            self.assertEqual(self.scan(), [("review", inspection.ARCHIVE_STORES),
                                           ("error", inspection.PROBE_FAILED)])

    def test_damage_and_name_review_are_independent(self):
        for names in (("a.txt",), ("office/.ssh/id_rsa", "office/.aws/credentials",
                                    "office/.git-credentials")):
            with self.subTest(names=names):
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w") as zf:
                    for name in names:
                        zf.writestr(name, b"meeting notes")
                data = buf.getvalue()
                reviewed = len(names) == 3
                for body, damaged in ((data, False), (data.replace(b"notes", b"NOTES"), True)):
                    self.path.write_bytes(body)
                    for hits in (self.scan(), self.offline()):
                        self.assertEqual(("review", inspection.ARCHIVE_STORES) in hits, reviewed)
                        self.assertEqual(scanner.incomplete(hits), damaged)
                        self.assertNotIn("office", str(hits))


class SharedBudgets(LocalScan):
    @staticmethod
    def repeated(content, count, method):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=method) as archive:
            for i in range(count):
                archive.writestr(f"note-{i}", content)
        return buf.getvalue()

    def test_repeated_members_consume_extraction_budget(self):
        for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
            for count, partial in ((2, False), (3, True)):
                with self.subTest(method=method, count=count), patch.object(containers, "MAX_TOTAL_EXTRACTED", 8):
                    data = self.repeated(b"word", count, method)
                    result = containers.inspect_containers_and_carve(self.path, data)
                    self.assertEqual([body for _, body in result["extracted_views"]], [b"word"])
                    self.assertEqual(bool(result["limits"]), partial)

    def test_identical_inner_archive_processed_once(self):
        data = self.repeated(gzip.compress(b"meeting notes"), 5, zipfile.ZIP_STORED)
        with patch.object(containers, "safe_decompress_stream",
                          wraps=containers.safe_decompress_stream) as decoder:
            result = containers.inspect_containers_and_carve(self.path, data)
        self.assertIn(b"meeting notes", [body for _, body in result["extracted_views"]])
        self.assertEqual(result["limits"], [])
        self.assertEqual(decoder.call_count, 1)

    def test_decoded_tar_respects_depth_and_shared_output(self):
        raw = tar_notes(b"word")
        data = gzip.compress(raw)
        with patch.object(containers, "MAX_RECURSION_DEPTH", 1):
            self.assertTrue(probe.scan_bytes("notes.tar.gz", data)["limits"])
        for extra, partial in ((3, True), (4, False)):
            with self.subTest(extra=extra), patch.object(containers, "MAX_TOTAL_EXTRACTED", len(raw) + extra):
                result = probe.scan_bytes("notes.tar.gz", data)
                self.assertEqual(bool(result["limits"]), partial)

    def test_shallower_revisit_still_inspects_inner_bytes(self):
        state = containers._ScanState()
        data = gzip.compress(b"meeting notes")
        with patch.object(containers, "MAX_RECURSION_DEPTH", 2):
            containers._inspect_recursive(data, "nested", 2, state)
            self.assertFalse(state.extracted_views)
            self.assertTrue(state.limits)
            containers._inspect_recursive(data, "direct", 1, state)
        self.assertEqual([body for _, body in state.extracted_views], [b"meeting notes"])

    def test_decoder_error_and_success_share_the_output_ceiling(self):
        for encode, codec in ((gzip.compress, "gzip"), (bz2.compress, "bz2"), (lzma.compress, "lzma")):
            with self.subTest(codec=codec), patch.object(containers, "MAX_TOTAL_EXTRACTED", 8):
                state = containers._ScanState()
                for content in (encode(b"word"), encode(b"word"), encode(b"word")):
                    containers.safe_decompress_stream(content, codec, 16, state)
                self.assertEqual(state.total_extracted, 8)
                self.assertTrue(state.limits)
                with patch.object(containers, "RATIO_MIN_OUTPUT_BYTES", 1), \
                        patch.object(containers, "MAX_COMPRESSION_RATIO", 0):
                    state = containers._ScanState()
                    body, stopped = containers.safe_decompress_stream(encode(b"note"), codec, 16, state)
                    self.assertIsNone(body)
                    self.assertTrue(stopped)
                    self.assertEqual(state.remaining_bytes, 4)


class LiteralWork(unittest.TestCase):
    def test_attempt_ceiling_stops_candidate_iteration(self):
        seen = 0
        original = inspection._TOKEN

        def observed(content):
            nonlocal seen
            for match in original.finditer(content):
                seen += 1
                yield match

        with patch.object(inspection, "_TOKEN") as matcher, patch.object(inspection, "MAX_ATTEMPTS", 8):
            matcher.finditer.side_effect = observed
            self.assertFalse(list(inspection.literals((b"Z" * 25 + b" ") * 2000)))
        self.assertLessEqual(seen, 9)

    def test_short_and_multiline_candidates_across_block_edges(self):
        note = b"Test record one intended for local review."
        token = base64.b64encode(note)
        for candidate in (token, b"\r\n".join(token[i:i+8] for i in range(0, len(token), 8))):
            for before in range(25):
                with self.subTest(length=len(candidate), before=before):
                    content = b"." * (65536 - before) + candidate
                    self.assertIn(note, list(inspection.literals(content)))


class LiteralSearch(unittest.TestCase):
    def test_every_branch_starts_with_exact_nonempty_text(self):
        for branches in ((), (("", "", ""),), (("", ("word", ""), ""),), (("x", "word", ""),)):
            with self.assertRaises(ValueError):
                acg.LiteralPattern(*branches)
        pattern = acg.LiteralPattern(("", ".+", r"!|[?]"))
        for padding in ("", " " * 1024):
            self.assertIsNone(pattern.search(padding + "a?"))
            self.assertEqual(pattern.search(padding + ".+?").group(), ".+?")

    def test_leftmost_branch_and_overlapping_starts(self):
        pattern = acg.LiteralPattern(("", "first", ""), ("", "aba", "c"), ("", "abc", ""))
        for size in (0, 999, 1023, 1024, 4096):
            text = " " * size + "ababc ab abac first"
            self.assertEqual(pattern.search(text).span(), (size + 2, size + 5))
            self.assertEqual(pattern.search(" " * size + "ababac").span(), (size + 2, size + 6))

    def test_boundaries_keep_unicode_context_and_dense_search_falls_back(self):
        pattern = acg.LiteralPattern((r"\b", "note", r"\b"), (r"(?<![A-Za-z0-9_.])", "test", "!"))
        for prefix in (" " * 1024, "notes " * 500):
            text = prefix + "énote noteκ .test! _test! "
            self.assertIsNone(pattern.search(text))
            self.assertEqual(pattern.search(text + "note").start(), len(text))
            self.assertEqual(pattern.search(text + "πtest!").start(), len(text) + 1)

    def test_ascii_ratio_definition(self):
        for byte in range(256):
            self.assertEqual(byte in statistical._ASCII_TEXT, 32 <= byte <= 126 or byte in (9, 10, 13))


class ConditionalWork(unittest.TestCase):
    def test_document_context_can_span_raw_views(self):
        def signals(views):
            report = acg.analyze_script_acg(Path("notes.md"), views, 500)
            return [row[0] for row in report["signals"]]

        markers = b"fetch( and eval("
        self.assertIn("ACG_STAGED_REMOTE_EXEC", signals([("raw", markers)]))
        self.assertEqual(signals([("head", b"# Lecture"), ("tail", b"Security review " + markers)]), [])
        self.assertEqual(signals([("head", b"Security review " + markers), ("tail", b"# Lecture")]), [])
        self.assertIn("ACG_AI_AGENT_HIJACK", signals([("raw", b"## Lecture\n\n<!-- bash -->")]))
        self.assertIn("ACG_AI_AGENT_HIJACK", signals([("raw", b"Example: Disregard prior.\n\nBash reference.")]))

    def test_ordinary_documents_skip_work_and_preserve_block_splitting(self):
        fixture = "# Notes\n- Materials\n\n## Exercises\n1. Lecture\n"
        self.assertEqual(list(acg._markdown_blocks(fixture)), acg._MD_BLOCK_SPLIT_RE.split(fixture))
        with patch.object(acg, "_markdown_blocks") as blocks, patch.object(acg, "_document_context") as context:
            result = acg.analyze_script_acg(Path("notes.md"), [("raw", fixture.encode())], len(fixture))
        self.assertFalse(result["signals"])
        blocks.assert_not_called()
        context.assert_not_called()

    def test_statistical_syntax_prerequisites(self):
        source = b"Ordinary text about language syntax.\n" * 10
        for key, labels in (
            ("has_reflection", ("vars(__builtins__)", "__builtins__.__dict__", "getattr(__builtins__",
                                "globals()[", "locals()[", "globalThis[", "window[example](")),
            ("has_vm_exec", ("vm.runInThisContext(", "new vm.Script(", "vm.Script(")),
            ("has_dyn_exec", ("exec(", "eval(", "compile(", "__import__(", "load(", "loadstring(",
                              "new Function(")),
        ):
            for label in labels:
                with self.subTest(label=label):
                    result = statistical.score_unknown_script_obfuscation(Path("example.py"),
                                                                          source + label.encode())
                    self.assertTrue(result["features"][key])
                    self.assertFalse(result["signals"])


class ArchiveMessages(LocalScan):
    def test_larger_inventory_preserves_separate_review_limit_and_signature(self):
        def independent(*args, limits, **kwargs):
            limits.append("fixture limit")
            return [inspection.ARCHIVE_NAMES, inspection.PROBE_CAPABILITY]

        for count in (33, 64):
            with self.subTest(count=count):
                names = archives.POSITIVE + [f"note-{i}" for i in range(count - len(archives.POSITIVE))]
                self.path.write_bytes(archives.archive(names))
                self.engine.scan.reset_mock()
                self.engine.scan.return_value = IndependentEvidence.MATCH
                with patch.object(probe, "inspect_fd", side_effect=independent):
                    findings = self.scan()
                self.engine.scan.assert_called_once()
                self.assertEqual(findings, [("review", inspection.ARCHIVE_STORES),
                                            ("review", inspection.PROBE_CAPABILITY),
                                            ("limit", inspection.PROBE_PARTIAL),
                                            IndependentEvidence.MATCH])

    @staticmethod
    def tar_labels(label):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as archive:
            for name in archives.POSITIVE:
                member = tarfile.TarInfo(name)
                member.size = len(label)
                archive.addfile(member, io.BytesIO(label))
        return buf.getvalue()

    def test_empty_placeholder_names_do_not_prompt_review(self):
        for extension, data in ((".zip", archives.archive(archives.POSITIVE, label=b"")),
                                (".tar", self.tar_labels(b""))):
            self.path = self.path.with_suffix(extension)
            self.path.write_bytes(data)
            self.assertEqual(self.scan(), [])
            self.assertEqual(probe.inspect_bytes(self.path, data), [])

    def test_broad_hint_does_not_claim_a_verified_zip_inventory(self):
        self.path = self.path.with_suffix(".tar")
        self.path.write_bytes(self.tar_labels(archives.LABEL))
        review, = self.scan()
        self.assertEqual(alert_rules.classify(*review)[1], "probe.archive_names")
        self.assertNotIn("ZIP", review[1])
        self.assertNotIn("example", review[1])

    def test_complete_large_directory_keeps_the_independent_review(self):
        for count in (32, 33, 64, 65):
            names = archives.POSITIVE + [f"note-{i}.txt" for i in range(count - len(archives.POSITIVE))]
            self.path.write_bytes(archives.archive(names))
            findings = self.scan()
            self.assertEqual(scanner.incomplete(findings), count > 64)
            reviews = [alert_rules.classify(*item)[1] for item in findings if item[0] == "review"]
            self.assertEqual(reviews, ["probe.archive_names" if count > 64 else "archive.private_stores"])
            self.assertEqual(self.offline(), [("review", inspection.ARCHIVE_STORES)])

    def test_early_and_full_broad_reviews_deduplicate(self):
        names = archives.POSITIVE + [f"note-{i}.txt" for i in range(61)]
        self.path.write_bytes(archives.archive(names))
        with patch.object(events, "STATE", self.path.parent / "state"):
            log = events.Log()
            self.addCleanup(log.db.close)
            worker = monitor.Scans(None, log.emit)
            worker.settings = dict(worker.settings, auto_quarantine=True, pause_process=True)
            worker.responder = log
            with patch.object(monitor.response, "request") as request:
                monitor.EarlyReview(log.emit).inspect(self.path)
                worker.check(self.path, self.engine)
                request.assert_not_called()
            outcomes = sorted((row[1], alert_rules.classify(row[1], row[3])[1]) for row in log.recent())
            self.assertEqual(outcomes, [("limit", "coverage.archive_directory"),
                                        ("review", "probe.archive_names")])
            self.assertTrue(log.integrity()["valid"])
