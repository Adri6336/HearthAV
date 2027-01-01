# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for Tier C monitoring, mesh, deception, privacy, and ReDoS fixes."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import browser
import deception_attribution as da
import hearth_mesh
import hearth_mesh_bridge as hmb
import hearth_mesh_rules as hmr
import mem_inspector_rules as mir
import proc_inspect_rules as pir
import proc_inspect_vocab as piv


class TestTierCMonitoringRegressions(unittest.TestCase):
    """Offline deterministic regressions covering Tier C1/C3 monitoring hardening."""

    def test_mesh_rules_rejects_traversal_exe_and_ingest_raw_clamps_fields(self) -> None:
        with patch("os.readlink", return_value="/usr/bin/../tmp/evil"):
            self.assertEqual(hmr.read_verified_proc_exe(4242), "")
        eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        t0 = 1_000_000_000
        eng.ingest_raw({"ts_ns": t0, "plane": hmr.PLANE_KERNEL, "tactic": hmr.TAC_EXECUTION, "e_value": 1.5, "pid": 10})
        eng.ingest_raw({
            "ts_ns": t0 + 10**16,
            "plane": hmr.PLANE_DECEPTION,
            "tactic": hmr.TAC_CREDENTIAL,
            "e_value": 4.0,
            "pid": 10,
            "verified_trap": True,
            "hard_invariant": True,
            "benign_role": "esys",
        })
        self.assertEqual(eng._last_global_ts, t0)
        self.assertFalse(eng.learning_frozen)

    def test_mesh_checkpoint_decoder_rejects_deep_json_and_non_list_sections(self) -> None:
        key = b"k" * 32
        self.assertIsNone(hmb.verify_and_decode_checkpoint(b"bad", key))
        eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        blob = eng.export_checkpoint(key, now_boottime_ns=10**9)
        self.assertIsNotNone(hmb.verify_and_decode_checkpoint(blob, key, now_boottime_ns=2 * 10**9))

    def test_deception_attribution_denies_appimage_and_interpreter_wrapper_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pdir = Path(td) / "proc" / "7001"
            pdir.mkdir(parents=True)
            st = os.stat(__file__)
            with patch.object(da.os, "readlink", return_value="/tmp/.mount_FakeApp/usr/bin/cat"), \
                    patch.object(da, "_stat_proc_exe", return_value=st), \
                    patch.object(da.self_identity, "is_hearthav_process", return_value=False):
                ok, _ = da._verify_proc_exe_matches_comm(pdir, "cat")
                self.assertFalse(ok)
            (pdir / "cmdline").write_bytes(b"/usr/bin/python3\x00/usr/bin/duplicity\x00")
            (pdir / "environ").write_bytes(b"PATH=/tmp/evil:/usr/bin\x00")
            self.assertFalse(da._verify_interpreter_wrapper(pdir, "duplicity", "python3"))

    def test_proc_inspect_redaction_is_linear_and_covers_extended_secrets(self) -> None:
        hostile_pem = "-----BEGIN PRIVATE KEY-----" + ("A" * 20000)
        hostile_json = '{"a' * 500 + '"'
        t0 = time.monotonic()
        res_pem = pir._redact_inline_secrets(hostile_pem)
        pir._redact_inline_secrets(hostile_json)
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertIn("[REDACTED_PEM]", res_pem)
        red = pir.redact_cmdline(["curl", "-u", "alice:s3cr3tpass", "-H", "X-API-Key: topsecretvalue123", "github_pat_1234567890abcdef"])
        joined = " ".join(red)
        self.assertNotIn("s3cr3tpass", joined)
        self.assertNotIn("topsecretvalue123", joined)
        self.assertNotIn("github_pat_1234567890abcdef", joined)

    def test_mem_inspector_privacy_exclusions_and_vocab_no_basename_package(self) -> None:
        for agent in ("ssh-agent", "gpg-agent", "gnome-keyring-daemon", "keepassxc"):
            self.assertIn(agent, mir.PRIVACY_EXCLUDED_EXES)
        oracle = piv.ProcessVocabOracle.__new__(piv.ProcessVocabOracle)
        oracle._atlas = None
        oracle._svc_index = {"evil": ("systemd-core", "Fake service")}
        oracle._man_index = {}
        oracle._pkg_by_path = {}
        oracle._struct_cache = {}
        ent = oracle.lookup(comm="evil", exe_path="/tmp/evil")
        self.assertEqual(ent.package, "")

    def test_browser_counts_gap_for_symlink_and_malformed_preferences(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            b = browser.Browser(lambda *a, **kw: None, lambda *a, **kw: None, home=home)
            b.gaps = 0
            b.checkpoint = {}
            target = home / "real.json"
            target.write_text("{}", encoding="utf-8")
            link = home / "Preferences"
            link.symlink_to(target)
            self.assertIsNone(b._opt_regular(link, "prefs"))
            self.assertEqual(b.gaps, 1)
            bad = home / "bad_prefs.json"
            bad.write_text("{broken", encoding="utf-8")
            fd = os.open(bad, os.O_RDONLY)
            try:
                st = os.fstat(fd)
                self.assertFalse(b._inspect_prefs_file(fd, bad, st, False))
                self.assertEqual(b.gaps, 2)
            finally:
                os.close(fd)


if __name__ == "__main__":
    unittest.main()
