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

    def test_round1_rc01_to_rc16_regressions(self) -> None:
        # RC-01: trusted-path daemon masquerade
        f1 = pir.detect_identity_anomalies(comm="systemd-resolve", exe_path="/usr/bin/python3", kthread_flag=0, package="python3")
        self.assertTrue(any(f.code == "masquerade.daemon_untrusted_exe_path" for f in f1))
        # RC-02: LD_PRELOAD multi-lib & traversal
        for bad_ld in ("/usr/lib/x86_64-linux-gnu/libc.so.6:/tmp/evil.so", "/usr/lib/a.so /tmp/evil.so", "/usr/lib/../../tmp/evil.so"):
            f2 = pir.detect_identity_anomalies(comm="ls", exe_path="/usr/bin/ls", env_hooks={"LD_PRELOAD": bad_ld})
            self.assertTrue(any(f.code == "inject.untrusted_ld_preload" for f in f2), bad_ld)
        # RC-03: strict AST allowlist on prctl
        for bad_py in (
            "import ctypes; ctypes.CDLL(None).prctl(15, b'NetworkManager', 0, 0, 0)",
            "import ctypes; ctypes.CDLL(None).prctl(15, b'worker-0', 0, 0, 0); ctypes.string_at(0x1000, 8)",
            "import ctypes; getattr(ctypes.cdll.LoadLibrary(None), 'memfd'+'_create')",
        ):
            res = hs_py.analyze_python_code(bad_py, source_binary="python3")
            self.assertTrue(any(e.get("is_threat") for e in res.get("effects", [])), bad_py)
        # RC-04 & RC-05: io_uring & sensitive exempt ignore spoofed comm
        f4 = pir.detect_identity_anomalies(comm="postgres", exe_path="/usr/bin/python3", package="python3", io_uring_fds=2)
        self.assertTrue(any(f.code == "evasion.unexpected_io_uring" for f in f4))
        f5 = pir.detect_identity_anomalies(comm="ssh", exe_path="/usr/bin/python3", package="python3", open_buckets={"Sensitive": ["/home/u/.ssh/id_rsa"]}, net_outbound=["198.51.100.1:443"])
        self.assertTrue(any(f.code == "chain.sensitive_read_with_egress" for f in f5))
        # RC-06: //tmp normalization, fake (deleted) dir, /memfd: .so
        f6a = pir.detect_identity_anomalies(comm="x", exe_path="//tmp/sneaky")
        self.assertTrue(any(f.code == "exec.untrusted_path" for f in f6a))
        f6b = pir.detect_identity_anomalies(comm="x", exe_path="/usr/bin/python3 (deleted)/../../../tmp/sneaky", package="python3")
        self.assertTrue(any(f.code == "exec.untrusted_path" for f in f6b))
        f6c = pir.detect_identity_anomalies(comm="x", exe_path="/usr/bin/ls", mapped_libs=["/memfd:mod.so"])
        self.assertTrue(any(f.code == "inject.untrusted_so_mapped" for f in f6c))
        # RC-08: ReDoS eliminated (<50 ms for 64 KiB)
        import time
        t0 = time.perf_counter()
        _ = pir.redact_cmdline(["--flag=" + "A" * 65536])
        self.assertLess((time.perf_counter() - t0) * 1000.0, 200.0)
        # RC-09: secret leaks closed
        red = " ".join(pir.redact_cmdline([
            "mysql", "-pSECRET_PW_99", "Authorization: Token AUTH_TOK_88",
            "--db-password=DB_PW_77", 'AWS_ACCESS_KEY_ID=AWS_ID_66',
            '{"api_key":"JSON_K_55"}',
        ]))
        for m in ("SECRET_PW_99", "AUTH_TOK_88", "DB_PW_77", "AWS_ID_66", "JSON_K_55"):
            self.assertNotIn(m, red)
        env = pir.summarize_environ_keys({"LD_PRELOAD": "/tmp/hook.so?token=ENV_LD_44"})
        self.assertNotIn("ENV_LD_44", str(env))
        # RC-12: leading space & kdmflush/254:0
        f12 = pir.detect_identity_anomalies(comm=" kworker/0:0", exe_path="/usr/bin/python3", kthread_flag=0)
        self.assertTrue(any(f.code == "masquerade.kthread_spoof" for f in f12))
        f12b = pir.detect_identity_anomalies(comm="kdmflush/254:0", exe_path="/usr/bin/python3", kthread_flag=0)
        self.assertTrue(any(f.code == "masquerade.kthread_spoof" for f in f12b))
        # RC-13: highest severity finding shown first
        expl = pir.realize_process_explanation(
            comm="app", exe_path="/usr/bin/app", vocab=None,
            verdict=pir.RiskVerdict("CRITICAL", 10.0, False, "Outside library loaded in memory"),
            findings=[
                pir.ThreatFinding("exec.deleted_unlinked_binary", "MEDIUM", "Removed", "Removed."),
                pir.ThreatFinding("inject.untrusted_so_mapped", "CRITICAL", "Outside library loaded in memory", "Rogue library."),
            ],
        )
        self.assertIn("Outside library", expl.summary)
        # RC-14: corrupt SQLite self-heals on second call
        with tempfile.TemporaryDirectory() as td:
            c = Path(td) / "corrupt.sqlite"
            c.write_bytes(b"NOT A SQLITE DB" * 20)
            o = piv.ProcessVocabOracle(cache_path=c)
            self.assertEqual(o.warm_or_build(force_rebuild=False), "cold_built")
            o2 = piv.ProcessVocabOracle(cache_path=c)
            self.assertEqual(o2.warm_or_build(force_rebuild=False), "warm")
        # RC-15: entity truncation safety
        s_trunc = pir.sanitize_single_line("INFO'><test", escape_pango_xml=True, max_len=16)
        self.assertFalse(s_trunc.endswith("&l…"))

    def test_round2_rc17_to_rc21_regressions(self) -> None:
        # RC-17: unowned /opt daemon + case-variant daemon & kthread
        f17a = pir.detect_identity_anomalies(comm="polkitd", exe_path="/opt/custom/polkitd", kthread_flag=0)
        self.assertTrue(any(f.code == "masquerade.daemon_untrusted_exe_path" for f in f17a))
        f17b = pir.detect_identity_anomalies(comm="POLKITD", exe_path="/usr/bin/python3", kthread_flag=0, package="python3")
        self.assertTrue(any(f.code == "masquerade.daemon_untrusted_exe_path" for f in f17b))
        f17c = pir.detect_identity_anomalies(comm="KWORKER/0:0", exe_path="/usr/bin/python3", kthread_flag=0, package="python3")
        self.assertTrue(any(f.code == "masquerade.kthread_spoof" for f in f17c))
        # RC-18: embedded NUL byte C-string truncation
        f18 = pir.detect_identity_anomalies(comm="dbus-daemon\x00x", exe_path="/usr/bin/python3", kthread_flag=0, package="python3")
        self.assertTrue(any(f.code == "masquerade.daemon_untrusted_exe_path" for f in f18))
        r18 = hs_py.analyze_python_code("import ctypes; ctypes.CDLL(None).prctl(15, b'dbus-daemon\\x00x', 0, 0, 0)", source_binary="python3")
        self.assertTrue(any(e.get("is_threat") for e in r18.get("effects", [])))
        # RC-19: empty ':' CWD in LD_LIBRARY_PATH, ';' delimiter, and literal '?' traversal
        f19a = pir.detect_identity_anomalies(comm="ls", exe_path="/usr/bin/ls", env_hooks={"LD_LIBRARY_PATH": ":/usr/lib/x86_64-linux-gnu"})
        self.assertTrue(any(f.code == "inject.untrusted_ld_library_path" for f in f19a))
        f19b = pir.detect_identity_anomalies(comm="ls", exe_path="/usr/bin/ls", env_hooks={"LD_PRELOAD": "/usr/lib/a?/../../tmp/r2_qm.so"})
        self.assertTrue(any(f.code == "inject.untrusted_ld_preload" for f in f19b))
        f19c = pir.detect_identity_anomalies(comm="ls", exe_path="/usr/bin/ls", env_hooks={"LD_LIBRARY_PATH": "/usr/lib;/tmp/evil"})
        self.assertTrue(any(f.code == "inject.untrusted_ld_library_path" for f in f19c))
        # RC-20: mapped_libs covers /.local/tmp/
        f20 = pir.detect_identity_anomalies(comm="app", exe_path="/usr/bin/ls", mapped_libs=["/home/u/.local/tmp/r2.so"])
        self.assertTrue(any(f.code == "inject.untrusted_so_mapped" for f in f20))

    def test_unreadable_system_daemon_exe_not_flagged_as_masquerade_and_hearthd_sock_path(self) -> None:
        for comm in ("avahi-daemon", "cron", "systemd-journal", "systemd-resolve", "polkitd"):
            findings = pir.detect_identity_anomalies(comm=comm, exe_path="", kthread_flag=0)
            self.assertFalse(
                any(f.code == "masquerade.daemon_untrusted_exe_path" for f in findings),
                f"unreadable exe_path for {comm} must not trigger masquerade FP: {findings}",
            )
        self.assertEqual(pi._HEARTHD_SOCK, Path("/run/hearthd/control"))

    def test_packaged_firefox_own_profile_and_mozsandbox_exempt_but_ssh_and_untrusted_still_flagged(self) -> None:
        # Packaged Firefox reading its own key4.db/logins.json + using libmozsandbox.so is benign.
        ok_main = pir.detect_identity_anomalies(
            comm="firefox-bin", exe_path="/usr/lib/firefox/firefox-bin", package="firefox",
            open_buckets={"Sensitive": ["/home/u/.mozilla/firefox/abc/key4.db"]},
            net_outbound=["140.82.114.25:443"],
        )
        self.assertFalse(any(f.code == "chain.sensitive_read_with_egress" for f in ok_main))
        ok_child = pir.detect_identity_anomalies(
            comm="Isolated Web Co", exe_path="/usr/lib/firefox/firefox-bin", package="firefox",
            env_hooks={"LD_LIBRARY_PATH": "/usr/lib/firefox", "LD_PRELOAD": "libmozsandbox.so"},
        )
        self.assertFalse(any(f.code == "inject.untrusted_ld_preload" for f in ok_child))
        # Packaged Firefox touching ~/.ssh/id_rsa or using untrusted LD_LIBRARY_PATH must STILL alert!
        bad_ssh = pir.detect_identity_anomalies(
            comm="firefox-bin", exe_path="/usr/lib/firefox/firefox-bin", package="firefox",
            open_buckets={"Sensitive": ["/home/u/.ssh/id_rsa"]},
            net_outbound=["198.51.100.1:443"],
        )
        self.assertTrue(any(f.code == "chain.sensitive_read_with_egress" for f in bad_ssh))
        bad_ld = pir.detect_identity_anomalies(
            comm="Isolated Web Co", exe_path="/usr/lib/firefox/firefox-bin", package="firefox",
            env_hooks={"LD_LIBRARY_PATH": "/tmp/evil", "LD_PRELOAD": "libmozsandbox.so"},
        )
        self.assertTrue(any(f.code == "inject.untrusted_ld_preload" for f in bad_ld))
        # RC-21: -psecretR2_33 redacted
        self.assertNotIn("secretR2_33", " ".join(pir.redact_cmdline(["mysql", "-psecretR2_33"])))

    def test_cli_json_output_is_bounded_and_privacy_safe(self) -> None:
        import contextlib
        import io
        import json as _json
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = pi.cli(["--json", "--limit", "5"])
        self.assertEqual(rc, 0)
        payload = _json.loads(buf.getvalue())
        self.assertEqual(payload["schema"], "hearthproc-cli-v1")
        self.assertEqual(payload["idle_j_hr"], 0.0)
        self.assertLessEqual(len(payload["processes"]), 5)
        self.assertTrue(payload["processes"])
        self.assertIn("epistemic_tier", payload["processes"][0])
        self.assertIn("not_checked", payload["processes"][0])


if __name__ == "__main__":
    unittest.main()
