# SPDX-License-Identifier: GPL-2.0-only
"""Focused unit tests for Workstream W3: runtime/mesh spine, format physics & anti-blinding."""
from contextlib import nullcontext
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import adaptive
import behavior as b
import browser
import deception_evidence as de
import document_changes as dc
import hearth_mesh_bridge as bridge
import hearth_mesh_rules as rules
import mem_inspector_rules as mir
import scanner


class FormatPhysicsTests(unittest.TestCase):
    def test_magic_destruction_catches_wiper_base32_and_high_entropy_reencrypt(self):
        # PDF re-encrypted (already high entropy before & after) -> >= 0.85
        clean_pdf = b"%PDF-1.7\n" + os.urandom(4096)
        enc_pdf = os.urandom(4105)
        bp = dc.format_profile_from_bytes(".pdf", clean_pdf)
        ap = dc.format_profile_from_bytes(".pdf", enc_pdf)
        self.assertGreaterEqual(dc.analyze_structural_damage(bp, ap), 0.85)

        # Zero-fill wiper (after entropy == 0.0) -> >= 0.85
        zero_pdf = b"\x00" * 4096
        zp = dc.format_profile_from_bytes(".pdf", zero_pdf)
        self.assertGreaterEqual(dc.analyze_structural_damage(bp, zp), 0.85)

        # Base32/hex ciphertext on text doc (after entropy <= 0.72) -> >= 0.85
        txt_clean = b"Hello quarterly report line.\n" * 200
        hex_cipher = (b"deadbeef01234567" * 300)
        # Valid UTF-8 hex is still valid text magic unless binary; test on SQLite/KDBX/ZIP/PNG
        kdbx_clean = b"\x03\xd9\xa2\x9a" + os.urandom(4096)
        self.assertGreaterEqual(
            dc.analyze_structural_damage(
                dc.format_profile_from_bytes(".kdbx", kdbx_clean),
                dc.format_profile_from_bytes(".kdbx", hex_cipher),
            ),
            0.85,
        )
        # Ordinary edit preserves valid magic -> 0.0
        txt_edit = b"Hello updated quarterly report line.\n" * 200
        self.assertEqual(
            dc.analyze_structural_damage(
                dc.format_profile_from_bytes(".txt", txt_clean),
                dc.format_profile_from_bytes(".txt", txt_edit),
            ),
            0.0,
        )

    def test_intermittent_offset_4096_encryption_detected(self):
        head = b"%PDF-1.7\n" + b"A" * 2039
        mid_clean = b"report body text line.\n" * 100
        tail_clean = b"footer line.\n" * 200
        mid_enc = os.urandom(2048)
        bp = dc.format_profile_from_sample(".pdf", head, mid_clean[:2048], tail_clean[:2048])
        ap = dc.format_profile_from_sample(".pdf", head, mid_enc, tail_clean[:2048])
        self.assertGreaterEqual(dc.analyze_structural_damage(bp, ap), 0.85)

    def test_wave1b_5offset_25_75_and_container_trailer_integrity(self):
        # PoC #8a: 20% intermittent encryption strictly at 25% or 75% (0%, 50%, 100% untouched)
        clean_blk = b"structured report body content.\n" * 64
        enc_blk = os.urandom(2048)
        for pos in ("q1", "q3"):
            full_clean = b"%PDF-1.7\n" + clean_blk * 12 + b"\nstartxref\n123\n%%EOF\n"
            buf = bytearray(full_clean)
            max_off = len(buf) - 2048
            off = int(max_off * (0.25 if pos == "q1" else 0.75))
            buf[off:off + 2048] = enc_blk
            bp = dc.format_profile_from_bytes(".pdf", full_clean)
            ap = dc.format_profile_from_bytes(".pdf", bytes(buf))
            self.assertGreaterEqual(dc.analyze_structural_damage(bp, ap), 0.80, pos)

        # PoC #8b: Container trailer loss with magic bytes & high entropy preserved
        cd_off = 4100
        cd_entry = b"PK\x01\x02" + b"\x00" * 42
        zip_eocd_ok = (
            b"PK\x05\x06"
            + (0).to_bytes(2, "little") + (0).to_bytes(2, "little")
            + (1).to_bytes(2, "little") + (1).to_bytes(2, "little")
            + len(cd_entry).to_bytes(4, "little") + cd_off.to_bytes(4, "little")
            + (0).to_bytes(2, "little")
        )
        zip_lfh = b"PK\x03\x04" + b"\x00" * 26
        zip_ok = zip_lfh + os.urandom(cd_off - len(zip_lfh)) + cd_entry + zip_eocd_ok
        zip_bad = zip_ok[:4100] + os.urandom(len(cd_entry) + len(zip_eocd_ok))
        self.assertGreaterEqual(dc.analyze_structural_damage(dc.format_profile_from_bytes(".zip", zip_ok), dc.format_profile_from_bytes(".zip", zip_bad)), 0.80)

        pdf_body = os.urandom(1225) + b"xref\n0 1\n0000000000 65535 f \ntrailer\n<<>>\n" + os.urandom(4096 - 1225 - 42)
        pdf_ok = b"%PDF-1.7\n" + pdf_body + b"\nstartxref\n1234\n%%EOF\n"
        pdf_bad = pdf_ok[:4105] + os.urandom(24)
        self.assertGreaterEqual(dc.analyze_structural_damage(dc.format_profile_from_bytes(".pdf", pdf_ok), dc.format_profile_from_bytes(".pdf", pdf_bad)), 0.80)

        png_ok = b"\x89PNG\r\n\x1a\n" + os.urandom(4096) + dc._PNG_IEND
        png_bad = png_ok[:4104] + os.urandom(len(dc._PNG_IEND))
        self.assertGreaterEqual(dc.analyze_structural_damage(dc.format_profile_from_bytes(".png", png_ok), dc.format_profile_from_bytes(".png", png_bad)), 0.80)

        jpg_ok = b"\xff\xd8\xff" + os.urandom(4096) + b"\xff\xd9"
        jpg_bad = jpg_ok[:4100] + os.urandom(8)
        self.assertGreaterEqual(dc.analyze_structural_damage(dc.format_profile_from_bytes(".jpg", jpg_ok), dc.format_profile_from_bytes(".jpg", jpg_bad)), 0.80)

        # PoC #8c: routine_rename_damaged catches magic-preserving tail corruption
        with tempfile.TemporaryDirectory() as td:
            side = Path(td) / "report.pdf.bak"
            side.write_bytes(pdf_bad)
            self.assertTrue(dc.routine_rename_damaged(Path(td) / "report.pdf", side, ".bak", scanner.regular, lambda _: nullcontext()))
            side_good = Path(td) / "ok.pdf.bak"
            side_good.write_bytes(pdf_ok)
            self.assertFalse(dc.routine_rename_damaged(Path(td) / "ok.pdf", side_good, ".bak", scanner.regular, lambda _: nullcontext()))

        # PoC #8d: Isolated single-path slow-drip write sampling bypasses len(recent)>=3 gate
        ch = b.Changes(Mock())
        with tempfile.TemporaryDirectory() as td:
            doc = Path(td) / "slow.pdf"
            doc.write_bytes(pdf_ok)
            ch._prior_profiles[doc] = dc.format_profile_from_bytes(".pdf", pdf_ok)
            doc.write_bytes(pdf_bad)
            self.assertTrue(ch._should_sample_write(doc, 10.0))
            ch._sample_write_entropy(doc, 10.0)
            self.assertFalse(ch._should_sample_write(doc, 11.0))  # 2s per-path rate limit
            self.assertEqual(ch._slow_drip.count(10.0), 1)

    def test_slow_drip_tracker_and_routine_rename_damage(self):
        tracker = dc.SlowDripStructuralTracker()
        self.assertFalse(tracker.record("a", 0.0))
        self.assertFalse(tracker.record("b", 300.0))
        self.assertTrue(tracker.record("c", 1700.0))
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "a.pdf.bak"
            bad.write_bytes(b"\x00" * 128)
            good = Path(td) / "b.pdf.bak"
            good.write_bytes(b"%PDF-1.7\nxref\n0 1\n0000000000 65535 f \ntrailer\n<<>>\n" + b"x" * 128 + b"\nstartxref\n9\n%%EOF\n")
            self.assertTrue(dc.routine_rename_damaged(Path(td) / "a.pdf", bad, ".bak", scanner.regular, lambda _: nullcontext()))
            self.assertFalse(dc.routine_rename_damaged(Path(td) / "b.pdf", good, ".bak", scanner.regular, lambda _: nullcontext()))
            real_gz = Path(td) / "c.txt.gz"
            real_gz.write_bytes(b"\x1f\x8b\x08\x00" + b"x" * 128)
            fake_gz = Path(td) / "d.txt.gz"
            fake_gz.write_bytes(b"\x99\x88\x77\x66" + b"x" * 128)
            self.assertFalse(dc.routine_rename_damaged(Path(td) / "c.txt", real_gz, ".gz", scanner.regular, lambda _: nullcontext()))
            self.assertTrue(dc.routine_rename_damaged(Path(td) / "d.txt", fake_gz, ".gz", scanner.regular, lambda _: nullcontext()))

    def test_round2_jitter_trailers_and_slow_drip_2_files_31min(self):
        # 7 offsets * 1536 B == 10.5 KiB <= 12 KiB
        self.assertLessEqual(7 * dc._SAMPLE_BLOCK, 12 * 1024)

        # PoC #8 (R2): 58% PDF intermittent encryption caught across seeded jitter offsets
        clean_blk = b"structured report body content.\n" * 48
        full_clean = b"%PDF-1.7\n" + clean_blk * 20 + b"\nstartxref\n123\n%%EOF\n"
        buf = bytearray(full_clean)
        enc_start = int((len(buf) - dc._SAMPLE_BLOCK) * 0.58)
        buf[enc_start:enc_start + 3072] = os.urandom(3072)
        caught = 0
        for trial in range(64):
            seed = trial.to_bytes(16, "little")
            bp = dc.format_profile_from_bytes(".pdf", full_clean, inode=42, seed=seed)
            ap = dc.format_profile_from_bytes(".pdf", bytes(buf), inode=42, seed=seed)
            if dc.analyze_structural_damage(bp, ap) >= 0.80:
                caught += 1
        self.assertGreater(caught, 0)

        # PoC #8 (R2): Fake ZIP (0, 0) EOCD and non-CDH pointer rejected
        fake_eocd_zero = b"PK\x05\x06" + b"\x00" * 18
        fake_zip_zero = b"PK\x03\x04" + b"A" * 200 + fake_eocd_zero
        self.assertFalse(dc.check_container_trailer_integrity(".zip", fake_zip_zero[-256:], len(fake_zip_zero), raw_data=fake_zip_zero))
        fake_eocd_bad_ptr = b"PK\x05\x06" + (0).to_bytes(4, "little") + (1).to_bytes(4, "little") + (46).to_bytes(4, "little") + (4).to_bytes(4, "little") + (0).to_bytes(2, "little")
        fake_zip_bad_ptr = b"PK\x03\x04" + b"X" * 200 + fake_eocd_bad_ptr
        self.assertFalse(dc.check_container_trailer_integrity(".zip", fake_zip_bad_ptr[-256:], len(fake_zip_bad_ptr), raw_data=fake_zip_bad_ptr))

        # PoC #8 (R3): Fake ZIP64 sentinel EOCD without valid ZIP64 Locator/EOCD/CDH MUST return False
        import struct as _struct
        fake_zip64_poc = b"PK\x03\x04" + b"\x00" * 40 + b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00\x00"
        self.assertFalse(dc.check_container_trailer_integrity(".zip", fake_zip64_poc, len(fake_zip64_poc), raw_data=fake_zip64_poc))
        # Valid ZIP64 fixture: local file + CDH + ZIP64 EOCD + ZIP64 Locator + sentinel EOCD -> True
        z64_prefix = b"PK\x03\x04" + b"\x00" * 60
        z64_cd_off = len(z64_prefix)
        z64_cd = b"PK\x01\x02" + b"\x00" * 42
        z64_eocd64_off = z64_cd_off + len(z64_cd)
        z64_eocd64 = (
            b"PK\x06\x06"
            + _struct.pack("<QHHII", 44, 45, 45, 0, 0)
            + _struct.pack("<QQQQ", 1, 1, len(z64_cd), z64_cd_off)
        )
        z64_loc = b"PK\x06\x07" + _struct.pack("<IQI", 0, z64_eocd64_off, 1)
        z64_eocd = b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00\x00"
        valid_zip64 = z64_prefix + z64_cd + z64_eocd64 + z64_loc + z64_eocd
        self.assertTrue(dc.check_container_trailer_integrity(".zip", valid_zip64[-256:], len(valid_zip64), raw_data=valid_zip64))
        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "ok64.zip"
            zp.write_bytes(valid_zip64)
            with scanner.regular(zp) as zfd:
                self.assertTrue(dc.check_container_trailer_integrity(".zip", valid_zip64[-256:], len(valid_zip64), fd=zfd))
            bp = Path(td) / "bad64.zip"
            bp.write_bytes(fake_zip64_poc)
            with scanner.regular(bp) as bfd:
                self.assertFalse(dc.check_container_trailer_integrity(".zip", fake_zip64_poc, len(fake_zip64_poc), fd=bfd))

        # PoC #8 (R2): Fake PDF startxref 0 %%EOF and out-of-bounds startxref rejected
        pdf_zero = b"%PDF-1.7\n" + b"A" * 200 + b"\nstartxref\n0\n%%EOF\n"
        self.assertFalse(dc.check_container_trailer_integrity(".pdf", pdf_zero, len(pdf_zero)))
        pdf_oob = b"%PDF-1.7\n" + b"A" * 200 + b"\nstartxref\n999999\n%%EOF\n"
        self.assertFalse(dc.check_container_trailer_integrity(".pdf", pdf_oob, len(pdf_oob)))

        # PoC #8 (R2): Buried PNG IEND (> 16 bytes from EOF) rejected; trailing IEND accepted
        png_buried = b"\x89PNG\r\n\x1a\n" + b"A" * 200 + dc._PNG_IEND + os.urandom(32)
        self.assertFalse(dc.check_container_trailer_integrity(".png", png_buried[-128:], len(png_buried)))
        png_ok = b"\x89PNG\r\n\x1a\n" + b"A" * 200 + dc._PNG_IEND
        self.assertTrue(dc.check_container_trailer_integrity(".png", png_ok[-128:], len(png_ok)))

        # PoC #8 (R2): JPEG EOI mid-tail (> 4 bytes from EOF) rejected; trailing EOI accepted
        jpg_mid = b"\xff\xd8\xff" + b"A" * 200 + b"\xff\xd9" + os.urandom(16)
        self.assertFalse(dc.check_container_trailer_integrity(".jpg", jpg_mid[-128:], len(jpg_mid)))
        jpg_ok = b"\xff\xd8\xff" + b"A" * 200 + b"\xff\xd9\n"
        self.assertTrue(dc.check_container_trailer_integrity(".jpg", jpg_ok[-128:], len(jpg_ok)))

        # PoC #8 (R2): SlowDrip 60-min window, 2 extreme events (score>=0.90) / 31 min triggers!
        tr = dc.SlowDripStructuralTracker()
        self.assertEqual(tr.WINDOW_SECONDS, 3600.0)
        self.assertFalse(tr.record("f1.pdf", 0.0, score=0.95))
        self.assertTrue(tr.record("f2.pdf", 1860.0, score=0.92))
        tr2 = dc.SlowDripStructuralTracker()
        self.assertFalse(tr2.record("f1.pdf", 0.0, score=0.85))
        self.assertFalse(tr2.record("f2.pdf", 1860.0, score=0.85))
        self.assertTrue(tr2.record("f3.pdf", 2400.0, score=0.85))

    def test_documents_expanded(self):
        for ext in (".kdbx", ".json", ".yaml", ".yml", ".toml", ".env", ".pem", ".key", ".tar", ".7z", ".mp4", ".mov", ".mkv"):
            self.assertIn(ext, b.DOCUMENTS)


class SpineAndAntiBlindingTests(unittest.TestCase):
    def test_49_fd_process_not_blinded_for_baseline_or_immune(self):
        p = b.Processes(Mock(), [])
        p.baseline = Mock()
        p.baseline.score.return_value = False
        seen = []
        p.immune_observer = lambda *args: seen.append(args)
        ident = ("300", b"901", "/usr/bin/python3")
        stat_b = b"(python3) " + b"0 " * 17 + b"1 0 901"
        io_val = {"r": 0, "w": 0}
        names = [str(i) for i in range(49)] + ["49"]
        entries = [SimpleNamespace(name=n, path=f"/proc/300/fd/{n}") for n in names]

        def open_fn(path, mode="rb"):
            if path.endswith("/stat"):
                return io.BytesIO(stat_b)
            return io.BytesIO(f"rchar: {io_val['r']}\nwchar: {io_val['w']}\n".encode())

        def readlink_fn(path):
            if path.endswith("/exe"):
                return ident[2]
            if path.endswith("/49"):
                return "socket:[999]"
            return "/dev/null"

        with patch("builtins.open", side_effect=open_fn), \
                patch.object(b.os, "scandir", side_effect=lambda _: nullcontext(iter(entries))), \
                patch.object(b.os, "readlink", side_effect=readlink_fn), \
                patch.object(b.os, "stat", return_value=SimpleNamespace(st_uid=os.getuid())), \
                patch.object(b, "tcp_snapshot", return_value=set()), \
                patch.object(b.time, "clock_gettime", return_value=10.0):
            p.dynamic(ident, b"", set())
            io_val["r"] = 100
            io_val["w"] = 50
            p.dynamic(ident, b"", set())
        self.assertTrue(p.baseline.score.called)
        # Never train on high-FD partial scans!
        self.assertFalse(p.baseline.score.call_args.args[3])

    def test_tmp_build_prefix_requires_owner_and_toolchain_ancestry(self):
        self.assertEqual(mir.BENIGN_TMP_BUILD_PREFIXES, ())
        # PoC #15: spoofed comm="go" without trusted /proc/<ppid>/exe MUST be rejected!
        self.assertFalse(mir.is_verified_tmp_build_path("/tmp/go-build-1/prog", owner_uid=1000, expected_uid=1000, parent_comms=("go",)))
        self.assertFalse(mir.is_verified_tmp_build_path("/tmp/go-build-1/prog", owner_uid=1000, expected_uid=1000, parent_exes=("/tmp/fake/go",)))
        self.assertFalse(mir.is_verified_tmp_build_path("/tmp/go-build-1/../evil/prog", owner_uid=1000, expected_uid=1000, parent_exes=("/usr/bin/go",)))
        self.assertFalse(mir.is_verified_tmp_build_path("/tmp/pytest-of-u/run", owner_uid=1000, expected_uid=1000, parent_exes=("/usr/bin/python3.evil",)))
        # PoC #15 (R2): NEVER allow /tmp/.cargo/bin or /tmp/.rustup/ via substring match!
        import pwd
        uid = os.getuid()
        home = pwd.getpwuid(uid).pw_dir.rstrip("/")
        self.assertFalse(mir.is_verified_tmp_build_path("/tmp/go-build-1/prog", owner_uid=uid, expected_uid=uid, parent_exes=("/tmp/.cargo/bin/go",)))
        self.assertFalse(mir.is_verified_tmp_build_path("/tmp/pytest-of-u/run", owner_uid=uid, expected_uid=uid, parent_exes=("/tmp/.rustup/toolchains/x/python3.12",)))
        self.assertFalse(mir.is_verified_tmp_build_path("/tmp/go-build-1/prog", owner_uid=uid, expected_uid=uid, parent_exes=(f"{home}/.cargo/bin/../tmp/go",)))
        self.assertTrue(mir.is_verified_tmp_build_path("/tmp/go-build-1/prog", owner_uid=uid, expected_uid=uid, parent_exes=(f"{home}/.cargo/bin/go",)))
        self.assertTrue(mir.is_verified_tmp_build_path("/tmp/pytest-of-u/run", owner_uid=uid, expected_uid=uid, parent_exes=(f"{home}/.rustup/toolchains/stable/python3.12",)))
        self.assertTrue(mir.is_verified_tmp_build_path("/tmp/pytest-of-u/run", owner_uid=uid, expected_uid=uid, parent_exes=("/usr/bin/python3.12",)))
        self.assertTrue(mir.is_verified_tmp_build_path("/tmp/pytest-of-u/run", owner_uid=1000, expected_uid=1000, parent_exes=("/usr/bin/python3.11",)))
        self.assertTrue(mir.is_verified_tmp_build_path("/tmp/go-build-1/prog", owner_uid=1000, expected_uid=1000, parent_exes=("/usr/bin/go",)))
        self.assertFalse(mir.is_verified_tmp_build_path("/tmp/go-build-1/prog", owner_uid=1001, expected_uid=1000, parent_exes=("/usr/bin/go",)))
        # C1-1: python3.X MUST NOT authorize non-Python /tmp prefixes (go-build, jna-).
        self.assertFalse(mir.is_verified_tmp_build_path("/tmp/go-build-1/prog", owner_uid=1000, expected_uid=1000, parent_exes=("/usr/bin/python3.12",)))
        self.assertFalse(mir.is_verified_tmp_build_path("/tmp/jna-123/lib.so", owner_uid=1000, expected_uid=1000, parent_exes=("/usr/bin/python3.12",), mapping=True))
        self.assertTrue(mir.is_verified_tmp_build_path("/tmp/pip-build-env-1/wheel", owner_uid=1000, expected_uid=1000, parent_exes=("/usr/bin/python3.12",)))
        # C1-1: distant trusted grandparent MUST NOT vouch for untrusted immediate parent.
        self.assertFalse(mir.is_verified_tmp_build_path("/tmp/pytest-of-u/run", owner_uid=1000, expected_uid=1000, parent_exes=("/tmp/.cargo/bin/go", "/usr/bin/python3.12")))
        self.assertFalse(mir.is_verified_tmp_build_path("/tmp/go-build-1/prog", owner_uid=1000, expected_uid=1000, parent_exes=("/tmp/evil", "/usr/bin/go")))
        # C1-1: _proc_ancestry_exes returns ONLY the immediate parent (depth 1).
        from io import BytesIO
        status_map = {
            "/proc/300/status": b"PPid:\t200\n",
            "/proc/200/status": b"PPid:\t100\n",
        }
        link_map = {
            "/proc/200/exe": "/tmp/.cargo/bin/go",
            "/proc/100/exe": "/usr/bin/python3.12",
        }
        with patch("builtins.open", side_effect=lambda p, *a, **k: BytesIO(status_map[p])), \
                patch.object(b.os, "readlink", side_effect=lambda p: link_map[p]):
            self.assertEqual(b._proc_ancestry_exes("/proc/300"), ("/tmp/.cargo/bin/go",))

    def test_mesh_bridge_tactics_new_rules_and_confused_deputy(self):
        o_cred = bridge.observation_from_alert("process.remote_credentials", "cred (PID 9)", pid=9, exe="/usr/bin/code")
        self.assertEqual(o_cred.tactic, rules.TAC_CREDENTIAL)
        self.assertTrue(o_cred.out_of_envelope)
        o_ctcp = bridge.observation_from_alert("process.credential_then_tcp", "cred (PID 9)", pid=9)
        self.assertEqual(o_ctcp.tactic, rules.TAC_EXFIL_C2)
        for rid, exp_tac in (
            ("adaptive.process", rules.TAC_DEFENSE_EVASION),
            ("adaptive.file", rules.TAC_EXECUTION),
            ("document.structural_damage", rules.TAC_IMPACT),
            ("startup.change", rules.TAC_PERSISTENCE),
            ("browser.extension", rules.TAC_PERSISTENCE),
            ("scan.match", rules.TAC_EXECUTION),
        ):
            obs = bridge.observation_from_alert(rid, "msg", pid=9, exe="/usr/bin/code")
            self.assertIsNotNone(obs, rid)
            self.assertEqual(obs.tactic, exp_tac, rid)
            if rid in ("startup.change", "browser.extension"):
                self.assertTrue(obs.out_of_envelope, rid)
        # PoC #22: browser updating its own extension is NOT out_of_envelope;
        # browser touching startup.change / sensor.credential_egress / sensor.persistence_write IS!
        self.assertFalse(bridge.observation_from_alert("browser.extension", "ext", pid=9, exe="/usr/bin/firefox").out_of_envelope)
        self.assertTrue(bridge.observation_from_alert("startup.change", "rc", pid=9, exe="/usr/bin/firefox").out_of_envelope)
        self.assertTrue(bridge.observation_from_alert("sensor.credential_egress", "cred", pid=9, exe="/usr/bin/firefox").out_of_envelope)
        self.assertTrue(bridge.observation_from_alert("sensor.persistence_write", "pers", pid=9, exe="/usr/bin/firefox").out_of_envelope)
        self.assertTrue(bridge.observation_from_alert("browser.extension", "ext", pid=9, exe="/usr/bin/code").out_of_envelope)

    def test_benign_role_flatpak_snap_gaming_and_spoof_rejection(self):
        self.assertEqual(rules.classify_verified_benign_role("/var/lib/flatpak/app/org.mozilla.firefox/current/active/files/lib/firefox/firefox-bin"), "browser")
        self.assertEqual(rules.classify_verified_benign_role("/snap/chromium/2900/usr/lib/chromium-browser/chrome"), "browser")
        self.assertEqual(rules.classify_verified_benign_role("/var/lib/flatpak/app/com.valvesoftware.Steam/current/active/files/bin/steam"), "gaming")
        self.assertEqual(rules.classify_verified_benign_role("/usr/lib/steam/steam"), "gaming")
        self.assertEqual(rules.classify_verified_benign_role("/home/alice/.local/share/flatpak/app/org.mozilla.firefox/firefox"), "")
        self.assertEqual(rules.classify_verified_benign_role("/snap/firefox/../evil/firefox"), "")

    def test_secrets_and_startup_expansions(self):
        for sample in (
            b"/home/u/.config/google-chrome/default/cookies",
            b"/home/u/.config/chromium/default/local state",
            b"/home/u/vault.kdbx",
            b"/home/u/.config/bitwarden/data.json",
            b"/home/u/.config/1password/data",
            b"/home/u/.password-store/work.gpg",
            b"/home/u/.gnupg/private-keys-v1.d/key",
        ):
            self.assertIsNotNone(scanner.SECRETS.search(sample), sample)
        startup_strs = {str(p) for p in scanner.STARTUP}
        for rel in (".claude/hooks", ".claude/CLAUDE.md", ".cursor/rules", ".config/Cursor/User/settings.json", ".config/git/config", ".ssh/config", ".bashrc.d", ".bash_logout"):
            self.assertTrue(any(s.endswith("/" + rel) for s in startup_strs), rel)

    def test_browser_mv3_optional_scripting_and_prefs(self):
        manifest = json.dumps({
            "manifest_version": 3,
            "optional_permissions": ["scripting"],
            "optional_host_permissions": ["https://github.com/*"],
        }).encode()
        broad, complete, _, _ = browser.permission_details(manifest)
        self.assertTrue(complete)
        self.assertTrue(broad)
        prefs = json.dumps({"extensions": {"settings": {"abcd1234": {"location": 4}, "goodext": {"location": 1}}}}).encode()
        self.assertEqual(browser.Browser._unpacked_or_external_prefs(prefs), [("abcd1234", 4)])

    def test_deception_cli_dev_read_does_not_tier_zero(self):
        eng = de.EvidenceEngine()
        for i in range(4):
            dec = eng.record(de.PILLAR_COLD_REAL, float(i), target_id=f"t{i}", dir_id=f"d{i}", interactive_human=False, cli_dev_read=True)
            self.assertFalse(eng.events[-1]["tier_zero"])
            self.assertNotEqual(dec["reason_code"], "tier_zero_invariant")

    def test_adaptive_process_warmup_exclusion_and_salient_single_flip(self):
        # PoC #23: index 11 (new_code) must NOT be in _SALIENT_BINARY_INDICES (routine JIT/dlopen)
        self.assertNotIn(11, adaptive._SALIENT_BINARY_INDICES)
        base = adaptive.Baseline()
        # Risky vector (deleted=1.0) must NOT train during warmup
        risky = [0.0, 0.0, 1.0] + [0.0] * 9
        base.score("process", "p1", risky, True, "balanced")
        self.assertEqual(base.models["process"].samples, 0)
        # Trained clean process model detects single high-salience binary flip (deleted=1.0)
        m = base.models["process"]
        clean = [0.0] * 12
        for _ in range(120):
            m.observe(clean, True, "balanced", salient_indices=adaptive._SALIENT_BINARY_INDICES)
        novel, loss, thresh, _ = m.observe(risky, False, "balanced", salient_indices=adaptive._SALIENT_BINARY_INDICES)
        self.assertGreater(loss, 0.085)
        self.assertGreater(loss, thresh)
        # new_code=1.0 alone must NOT trigger salient single-flip spike above ceiling
        jit_vec = [0.0] * 11 + [1.0]
        _, jit_loss, jit_thresh, _ = m.observe(jit_vec, False, "balanced", salient_indices=adaptive._SALIENT_BINARY_INDICES)
        self.assertLess(jit_loss, jit_thresh)


if __name__ == "__main__":
    unittest.main()
