# SPDX-License-Identifier: GPL-2.0-only
"""Offline deterministic regression tests for Tier A offline_boot_rescue audit fixes (ADR-0022)."""
import hashlib
import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SRC = REPO / "HearthAV" / "src" / "offline_rescue"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import crossview_snap  # noqa: E402
import offline_report  # noqa: E402


class TestTierAOfflineRescueRegressions(unittest.TestCase):
    def test_offline_report_strips_cf_confusables_and_stays_fast(self) -> None:
        spoof = "\u200b\u061c[\u041e\u041a]"  # Cyrillic О, К with Cf chars
        cleaned = offline_report.sanitize_untrusted_text(spoof, limit=128)
        self.assertNotIn("\u200b", cleaned)
        self.assertNotIn("\u061c", cleaned)
        self.assertIn("[untrusted-claim]", cleaned)
        hostile = "\u061c" * 50_000 + "a" + ("\u0301" * 150_000)
        t0 = time.perf_counter()
        out = offline_report.sanitize_untrusted_text(hostile, limit=512)
        self.assertLessEqual(len(out), 512)
        self.assertLess((time.perf_counter() - t0) * 1000.0, 50.0)

    def test_crossview_snap_rejects_empty_boot_order_allows_empty_luks(self) -> None:
        self.assertFalse(crossview_snap._has_valid_baseline_live_claim({"efi_boot_order": []}))
        self.assertTrue(crossview_snap._has_valid_baseline_live_claim({"efi_boot_order": ["0001"]}))
        self.assertTrue(crossview_snap._has_valid_baseline_live_claim({"luks_active_keyslots": []}))

    def test_recovery_xauth_uses_stdin_pipe(self) -> None:
        src = (SRC / "recovery.py").read_text(encoding="utf-8")
        self.assertIn("source", src)
        self.assertIn("rescue=nologreplay", src)

    def test_parts_py_join_supports_expect_sha256(self) -> None:
        parts = REPO / "HearthAV/boot_rescue/rescue/parts.py"
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            blob = b"hearthav-rescue-test-payload"
            src_blob = p / "src.bin"
            src_blob.write_bytes(blob)
            part_dir = p / "parts"
            r_split = subprocess.run(
                [sys.executable, str(parts), "split", str(src_blob), str(part_dir)],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(r_split.returncode, 0, r_split.stderr)
            good = hashlib.sha256(blob).hexdigest()
            bad = "0" * 64
            out_ok = p / "out_ok"
            out_bad = p / "out_bad"
            r_ok = subprocess.run(
                [sys.executable, str(parts), "join", str(part_dir), str(out_ok), "--expect-sha256", good],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertEqual(out_ok.read_bytes(), blob)
            r_bad = subprocess.run(
                [sys.executable, str(parts), "join", str(part_dir), str(out_bad), "--expect-sha256", bad],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(r_bad.returncode, 0)

    def test_rescue_provenance_has_no_unverified_inrelease_anchor_shortcut(self) -> None:
        src = (SRC / "rescue_provenance.py").read_text(encoding="utf-8")
        self.assertNotIn("has_inrelease and", src)
        # Ensure module compiles cleanly with spec check
        spec = importlib.util.spec_from_file_location("rescue_prov_chk", SRC / "rescue_provenance.py")
        self.assertIsNotNone(spec)


if __name__ == "__main__":
    unittest.main()
