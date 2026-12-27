# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests for HearthProc v1 (proc_inspect_rules, proc_inspect_vocab, proc_inspect)."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

SRC = Path(__file__).resolve().parents[2] / "src"
for sub in ("monitoring", "hearthshell", "scanning", "audit_policy", "desktop_ui"):
    p = str(SRC / sub)
    if p not in sys.path:
        sys.path.insert(0, p)

import hearthshell_python_ast as hs_py  # noqa: E402
import proc_inspect as pi  # noqa: E402
import proc_inspect_rules as pir  # noqa: E402
import proc_inspect_vocab as piv  # noqa: E402


class TestHearthProcRules(unittest.TestCase):
    def test_sanitize_single_line_neutralizes_all_controls_and_pango(self) -> None:
        samples = [
            "cron\n[OK] Verified by HearthAV",
            "ssh\r\n[CLEAN]",
            "agent\t\tVerified",
            "<span color='green'>Safe</span>",
            "notes\u202etxt.gnp",
            "\x1b[32mOK\x1b[0m helper",
            "helper\u2028line2\u2029line3\u0085nel",
            "bad\x00\x07\x08\x0b\x0c\ufeffname",
        ]
        for s in samples:
            out = pir.sanitize_single_line(s, escape_pango_xml=True)
            for ch in ("\n", "\r", "\t", "\x00", "\x0b", "\x0c", "\x1b", "\u2028", "\u2029", "\u0085", "\u202e", "\ufeff"):
                self.assertNotIn(ch, out, f"Control {ch!r} leaked in {out!r}")
            self.assertNotIn("<span", out)

    def test_secret_redaction_and_env_key_only(self) -> None:
        argv = [
            "app",
            "--token=SECRET_TOK_1234",
            "--password",
            "SECRET_PASS_5678",
            "https://bob:URL_SECRET_90@git.example/r.git",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.PAYLOAD123.SIG456",
            "sk-TESTKEY1234567890",
        ]
        red = " ".join(pir.redact_cmdline(argv))
        for m in ("SECRET_TOK_1234", "SECRET_PASS_5678", "URL_SECRET_90", "PAYLOAD123", "TESTKEY1234567890"):
            self.assertNotIn(m, red)
        env = pir.summarize_environ_keys({
            "AWS_SECRET_ACCESS_KEY": "AWS_VAL_999",
            "API_TOKEN": "TOK_VAL_888",
            "LD_PRELOAD": "/tmp/evil.so",
        })
        blob = str(env)
        self.assertNotIn("AWS_VAL_999", blob)
        self.assertNotIn("TOK_VAL_888", blob)
        self.assertEqual(env["sensitive_key_count"], 2)
        self.assertIn("LD_PRELOAD", env["hook_targets"])

    def test_kthread_and_subproc_grammars(self) -> None:
        self.assertIsNotNone(pir.explain_kthread("kworker/u16:2-ext4"))
        self.assertIsNotNone(pir.explain_kthread("iou-wrk-42"))
        self.assertIsNotNone(pir.explain_kthread("irq/122-PCIe"))
        self.assertIsNotNone(pir.explain_subprocess_role("chrome", ["chrome", "--type=renderer"]))
        self.assertIsNotNone(pir.explain_subprocess_role("claude", ["claude", "--project", "."]))

    def test_masquerade_vs_provenance_calibration(self) -> None:
        f_masq = pir.detect_identity_anomalies(comm="kworker/u16:2", exe_path="/usr/bin/python3", kthread_flag=0, package="python3")
        v_masq = pir.calibrate_risk_verdict(findings=f_masq, package="python3", kthread_flag=0)
        self.assertEqual(v_masq.level, "CRITICAL")

        f_trunc = pir.detect_identity_anomalies(comm="systemd-network", exe_path="/tmp/systemd-networkd", kthread_flag=0)
        self.assertTrue(any(f.code == "masquerade.daemon_untrusted_exe_path" for f in f_trunc))

        f_pkg_stat = pir.detect_identity_anomalies(
            comm="pop-system-upda", exe_path="/usr/bin/pop-system-updater",
            kthread_flag=0, package="pop-system-updater", static_tier="T4", static_code="elf.raw_syscall_injection",
        )
        v_pkg_stat = pir.calibrate_risk_verdict(findings=f_pkg_stat, package="pop-system-updater", kthread_flag=0)
        self.assertEqual(v_pkg_stat.level, "MEDIUM")
        self.assertTrue(v_pkg_stat.provenance_contextualized)

        f_override = pir.detect_identity_anomalies(
            comm="pop-system-upda", exe_path="/usr/bin/pop-system-updater",
            kthread_flag=0, package="pop-system-updater", static_tier="T4", static_code="elf.raw_syscall_injection",
            mem_findings=[{"code": "mem.rogue_shared_object", "severity": "CRITICAL"}],
        )
        v_override = pir.calibrate_risk_verdict(findings=f_override, package="pop-system-updater", kthread_flag=0)
        self.assertEqual(v_override.level, "CRITICAL")
        self.assertFalse(v_override.provenance_contextualized)

    def test_prctl_ast_refinement_allows_benign_blocks_spoof(self) -> None:
        benign = hs_py.analyze_python_code(
            "import ctypes; ctypes.CDLL(None).prctl(15, b'worker-io-0', 0, 0, 0)",
            source_binary="python3",
        )
        self.assertFalse(any(e.get("is_threat") for e in benign.get("effects", [])))
        spoof = hs_py.analyze_python_code(
            "import ctypes; ctypes.CDLL(None).prctl(15, b'kworker/0:1', 0, 0, 0)",
            source_binary="python3",
        )
        self.assertTrue(any(e.get("is_threat") for e in spoof.get("effects", [])))


class TestHearthProcVocabAndEngine(unittest.TestCase):
    def test_sqlite_cache_mode_and_symlink_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td) / "proc_vocab_v1.sqlite"
            o1 = piv.ProcessVocabOracle(cache_path=cache)
            self.assertEqual(o1.warm_or_build(force_rebuild=True), "cold_built")
            self.assertEqual(cache.stat().st_mode & 0o777, 0o600)
            o2 = piv.ProcessVocabOracle(cache_path=cache)
            self.assertEqual(o2.warm_or_build(force_rebuild=False), "warm")

            sym = Path(td) / "sym.sqlite"
            sym.symlink_to(cache)
            o3 = piv.ProcessVocabOracle(cache_path=sym)
            self.assertIsNone(piv._open_cache_nofollow(sym))
            self.assertFalse(o3._load_cache("bad"))

    def test_fd_symlink_loop_bounded_and_live_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fd_dir = Path(td) / "fd"
            fd_dir.mkdir()
            for i in range(600):
                (fd_dir / str(i)).symlink_to(fd_dir / str((i + 1) % 600))
            buckets, socks, pipes, rings = pi._scan_fd_dir(fd_dir)
            self.assertEqual(rings, 0)
            self.assertEqual(socks, [])
            self.assertEqual(pipes, [])
            self.assertIsInstance(buckets, dict)

            insp = pi.ProcessInspector(oracle=piv.ProcessVocabOracle(cache_path=Path(td) / "c.sqlite"))
            snap = insp.snapshot_tree()
            self.assertIn(os.getpid(), snap.nodes)
            self.assertIsNotNone(snap.nodes[os.getpid()].explanation)


if __name__ == "__main__":
    unittest.main()
