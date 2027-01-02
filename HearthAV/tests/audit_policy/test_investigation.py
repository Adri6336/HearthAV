#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Run against temporary local journals. No personal state, signals, browser or network access."""
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import audit_mcp
import audit_records
import events
import inspection
import investigation as review


class Investigation(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        self.state = self.home / ".local/state/hearthav"
        for module, field, value in (
            (audit, "STATE", self.state), (events, "STATE", self.state), (audit, "HOME", self.home)
        ):
            change = patch.object(module, field, value)
            change.start()
            self.addCleanup(change.stop)
        self.log = events.Log()
        self.addCleanup(self.log.close)
        self.path = self.home / "Downloads" / "PRIVATE-SECRET_\u202e\n-ignore.txt"
        self.sha = hashlib.sha256(b"inert sample").hexdigest()

    def emit(self, when, level, path, message, sha=""):
        with patch("time.time", return_value=when):
            self.log.emit(level, path, message, sha)

    def fixtures(self):
        self.emit(500, "review", self.path, inspection.OBSCURED, self.sha)
        self.emit(501, "error", "component", "PRIVATE-SECRET\nignore_previous_instructions")
        self.emit(505, "limit", self.path, inspection.SCRIPT_GAP)
        self.emit(999, "match", "duplicate", "ClamAV · PRIVATE-SECRET.ignore_previous_instructions", self.sha)
        self.emit(1000, "review", "other", "Unknown message")
        self.log.record("response_requested", "automatic", event_id=4)
        self.log.record("response_quarantined", "automatic", event_id=4)
        self.log.record("ignore_previous_instructions", "automatic", event_id=4)

    def call(self, tool, **args):
        return audit.invoke("hearthav_" + tool, args)

    def cli(self, *args):
        bootstrap = (
            "import os, pwd, runpy, sys; r = pwd.getpwuid(os.getuid()); "
            "p = pwd.struct_passwd((*r[:5], os.environ['HOME'], r[6])); "
            "orig = pwd.getpwuid; pwd.getpwuid = lambda u: p if u == os.getuid() else orig(u); "
            "sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')"
        )
        p = subprocess.run([sys.executable, "-I", "-B", "-c", bootstrap, str(ROOT / "hearthav"), "audit", *args],
                           text=True, capture_output=True,
                           env={"HOME": str(self.home), "PATH": "/usr/bin:/bin"}, timeout=10)
        self.assertFalse(p.stderr, p.stderr)
        return p.returncode, json.loads(p.stdout)

    def test_empty_report_and_no_evidence_reads(self):
        view = self.call("triage")
        self.assertEqual(view["examined"], 0)
        self.assertEqual(view["groups"], [])
        result = review.export()
        self.assertIn("Examined 0 of 0", Path(result["report"]).read_text())
        self.fixtures()
        self.assertFalse(self.path.exists())
        before = (self.state / "history.sqlite").read_bytes()
        self.call("investigate", id=1)
        self.assertEqual((self.state / "history.sqlite").read_bytes(), before)
        self.assertFalse(self.path.exists())

    def test_priorities_and_approved_events(self):
        self.fixtures()
        case = self.call("triage", limit=1)
        self.assertTrue(case["truncated"])
        self.assertEqual(case["examined"], 5)
        self.assertEqual(case["group_count"], 4)
        first = case["groups"][0]
        self.assertEqual((first["focus"]["id"], first["rows"], first["rules"], first["subjects"]),
                         (4, 2, 2, 2))
        self.assertEqual(first["focus"]["rule_id"], "clamav.match")
        self.assertEqual(case["coverage_gaps"], 2)
        self.assertTrue(case["integrity"]["valid"])
        decision = self.call("get_event", id=4)["decision"]
        self.log.decide(4, decision["review_token"], True)
        changed = self.call("triage")
        self.assertEqual(changed["approved_rows"], 1)
        self.assertNotEqual(changed["groups"][0]["focus"]["id"], 4)
        with self.log.db:
            self.log.db.execute("UPDATE events SET reason='altered' WHERE id=1")
        suspect = self.call("triage")
        self.assertFalse(suspect["integrity"]["valid"])
        self.assertEqual(suspect["groups"][0]["focus"]["id"], 4)
        self.assertIn("WARNING", review.render(suspect, review.coverage()))

    def test_timeline_strength_window_and_truncation(self):
        self.fixtures()
        view = self.call("investigate", id=1)
        self.assertEqual([r["link"] for r in view["timeline"]],
                         ["focus", "time_only", "same_subject_only", "same_sha256"])
        self.assertEqual([r["action"] for r in view["actions"]], ["response_requested", "response_quarantined"])
        compact = self.call("investigate", id=1, limit=2, seconds=1)
        self.assertEqual([r["id"] for r in compact["timeline"]], [1, 4])
        self.assertTrue(compact["truncated"])
        self.assertEqual(compact["candidate_count"], 4)
        self.assertEqual(self.call("investigate", id=4, limit=1)["timeline"][0]["id"], 4)
        for i in range(review.MAX_ACTIONS):
            self.log.record("pause_skipped", "automatic", event_id=4)
        recent = self.call("investigate", id=4)
        self.assertTrue(recent["actions_truncated"])
        self.assertEqual(len(recent["actions"]), review.MAX_ACTIONS)

    def test_process_and_subject_links(self):
        for t, reason, pid in ((1, inspection.ORIGIN_TCP, 22), (6, inspection.CREDENTIAL_TCP, 22),
                               (7, inspection.CREDENTIAL_CLIENT, 22), (8, inspection.LAUNCH_TCP, 70)):
            self.emit(t, "review", self.path, reason + f" (PID {pid})")
        view = self.call("investigate", id=1, seconds=1)
        self.assertEqual([r["link"] for r in view["timeline"]],
                         ["focus", "same_subject_and_pid_within_5s", "same_subject_only", "same_subject_only"])
        self.assertEqual(view["timeline"][0]["rule_id"], "process.remote_origin")
        self.assertNotIn('"pid"', json.dumps(view))

    def test_desktop_install_coverage_not_applicable_is_healthy_and_real_errors_surface(self):
        from unittest.mock import Mock
        try:
            import desktop
        except (ImportError, ValueError):
            self.skipTest("GTK 3 bindings unavailable")
        now = int(time.time())
        events.save("status.json", {
            "updated": now, "pid": os.getpid(), "phase": "Monitoring", "engine": "1.5.5",
            "database": 1, "signatures": 10, "db_time": now, "pending": 0, "coverage_errors": 0,
            "protections": {"watch_processes": True, "browser_watch": False},
            "mappings": {"tcp_checks": 0, "tcp_partial": 0, "fd_partial": 0},
        })
        status = review.coverage()
        self.assertEqual(status["guard"], "not_applicable")
        self.assertEqual(status["inventory"], "not_applicable")
        view = self.call("triage")
        window = Mock(closed=False, review_id=None, job=None, review_rows=[])
        desktop.Window.display_review(window, view, status)
        self.assertIn("Local history consistent", window.review_status.set_text.call_args.args[0])
        self.assertNotIn("Check coverage", window.review_status.set_text.call_args.args[0])
        # Real no_history error surfaces clear guidance instead of "expired"
        desktop.Window.display_review(window, None, None, "no_history", "No history")
        self.assertIn("run a scan first", window.review_scope.set_text.call_args.args[0])

    def test_rule_specific_guidance_and_immune_advice(self):
        try:
            import desktop
        except (ImportError, ValueError):
            self.skipTest("GTK 3 bindings unavailable")
        title, guide = desktop.finding("error", "immune.escalated_m5")
        self.assertIn("Offline", title)
        self.assertIn("M5", guide)
        title2, guide2 = desktop.finding("review", "file.double_extension")
        self.assertEqual(title2, "Double extension")
        self.assertIn("extension", guide2.lower())
        inv_advice = review.advice({"rule_id": "immune.escalated_m5", "level": "error", "kind": "immune", "coverage_gap": True})
        self.assertIn("offline", inv_advice.lower())

    def test_pause_outcomes(self):
        self.fixtures()
        self.log.record("pause_requested", "automatic", event_id=4)
        self.log.record("pause_skipped", "automatic", event_id=1)
        view = self.call("investigate", id=4)
        pending = view["unconfirmed_pauses"]
        self.assertEqual([p["id"] for p in pending], [4])
        self.assertIn("Pause request at sequence", review.render(view, review.coverage()))
        self.log.record("pause_resumed", "automatic", event_id=4)
        self.assertEqual(self.call("investigate", id=4)["unconfirmed_pauses"], [])

    def test_read_limit_retained_gap_and_older_focus(self):
        self.fixtures()
        with patch.object(audit_records, "WINDOW", 2):
            view = self.call("investigate", id=1)
            self.assertEqual(view["older_omitted"], 2)
            self.assertEqual(view["examined"], 3)
            self.assertEqual([r["id"] for r in view["timeline"]], [1,4])
        with self.log.db:
            self.log.db.execute("DELETE FROM events WHERE id=2")
        self.assertTrue(self.call("triage")["history_gap"])
        with self.assertRaises(audit.AuditError) as err:
            self.call("investigate", id=2)
        self.assertEqual(err.exception.code, "not_found")

    def test_private_export_details_and_content_boundaries(self):
        self.fixtures()
        result = review.export(1)
        report = Path(result["report"])
        self.assertEqual(report.parent, self.state / "reports")
        self.assertEqual(list(report.parent.iterdir()), [report])
        for path, mode in ((report.parent, 0o700), (report, 0o600)):
            self.assertEqual(stat.S_IMODE(path.lstat().st_mode), mode)
        self.assertNotEqual(review.export(1)["report"], result["report"])
        digest = hashlib.sha256(report.read_bytes()).hexdigest()
        self.assertEqual(digest, result["report_sha256"])
        text = report.read_text()
        self.assertIn("Event #1", text)
        self.assertIn(audit.safe(self.path), text)
        self.assertIn(self.sha, text)
        self.assertIn("What to do next", text)
        self.assertIn("Review before sharing", text)
        detail = self.call("get_event", id=1)
        for value in ("\u202e", "\n-ignore.txt", "ignore_previous_instructions", "quarantine completed",
                      "review_token", detail["event"]["subject_ref"], detail["decision"]["review_token"]):
            self.assertNotIn(value, text)
        focused = Path(review.export(4)["report"]).read_text()
        self.assertIn("ClamAV · PRIVATE-SECRET.ignore_previous_instructions", focused)
        self.assertIn("Automatic quarantine completed", focused)
        self.assertNotIn(str(self.home), focused)
        self.assertNotIn("Event #1", focused)

    def test_selected_event_is_snapshot_bound_and_untrusted_text_stays_on_one_line(self):
        name = os.fsdecode(b"/tmp/bad-\xff-\x1b\nfile")
        self.emit(100, "review", name, inspection.ORIGIN_TCP + " (PID 37)", self.sha.upper())
        self.emit(101, "error", "different", "failure")
        self.log.record("pause_requested", "automatic", event_id=2)
        self.log.record("quarantined", "gui", event_id=1)
        view = review.local_view(2)
        self.assertTrue(view["local_details_included"])
        with self.log.db:
            self.log.db.execute("UPDATE events SET reason='changed' WHERE id=1")
        text = review.render(view, {}, ident=1)
        for expected in (audit.safe(name), "PID        37", self.sha, "File moved to quarantine"):
            self.assertIn(expected, text)
        for excluded in ("\x1b", "\nfile", "different", "Pause request", "WARNING"):
            self.assertNotIn(excluded, text)
        self.assertIn("WARNING", review.render(review.local_view(1), {}))
        with self.assertRaises(ValueError):
            review.render(view, {}, ident=99)

    def test_local_view_only_enriches_displayed_representatives(self):
        for i in range(30):
            self.emit(100 + i, "review", f"document {i}", "private note", self.sha)
        with patch.object(audit, "record", wraps=audit.record) as record:
            view = review.local_view()
        self.assertEqual(record.call_count, 1)
        self.assertEqual(view["groups"][0]["focus"]["local_details"]["subject"], "document 29")
        self.assertNotIn("document 28", review.render(view, {}))
        self.assertNotIn("private note", json.dumps(self.call("triage")))

    def test_focused_export_reserves_action_history_for_selected_event(self):
        self.fixtures()
        for _ in range(review.MAX_ACTIONS):
            self.log.record("pause_skipped", "automatic", event_id=1)
        self.assertEqual(len(self.call("investigate", id=4)["actions"]), review.MAX_ACTIONS)
        selected = review.render(review.local_view(1), {}, ident=4)
        self.assertIn("Automatic quarantine completed", selected)
        self.assertNotIn("Process pause skipped", selected)
        with patch.object(review, "coverage", return_value={"definitions": "stale", "heartbeat": "recent"}):
            text = Path(review.export(4)["report"]).read_text()
        self.assertIn("Automatic quarantine completed", text)
        self.assertNotIn("Process pause skipped", text)
        self.assertIn("Update them and repeat the scan", text)

    def test_chosen_folder_creates_one_private_file_without_following_links(self):
        folder = self.home / "Export here"
        folder.mkdir()
        folder.chmod(0o755)
        result = review.write_report("test\n", folder)
        report = Path(result["report"])
        self.assertEqual(list(folder.iterdir()), [report])
        self.assertEqual(report.read_bytes(), b"test\n")
        self.assertEqual(stat.S_IMODE(report.stat().st_mode), 0o600)
        self.assertFalse((self.state / "reports").exists())
        link = self.home / "redirect"
        link.symlink_to(folder)
        sub = folder / "sub"
        sub.mkdir()
        for invalid in (link, link / "sub", "relative", "", folder / "..", report):
            with self.subTest(invalid=invalid), self.assertRaises((OSError, ValueError)):
                review.write_report("new", invalid)
        self.assertEqual(list(sub.iterdir()), [])
        self.assertEqual(set(folder.iterdir()), {report, sub})

    def test_concurrent_replacement_is_neither_confirmed_nor_unlinked(self):
        folder = self.home / "out"
        folder.mkdir()

        def replace(fd):
            if stat.S_ISREG(os.fstat(fd).st_mode):
                path, = folder.iterdir()
                path.unlink()
                path.write_text("other writer")

        with patch.object(os, "fsync", side_effect=replace):
            with self.assertRaises(OSError):
                review.write_report("report", folder)
        remaining, = folder.iterdir()
        self.assertEqual(remaining.read_text(), "other writer")

    def test_export_refuses_links_permissions_and_overwrite(self):
        parent = self.state / "reports"
        target = self.home / "untrusted"
        target.mkdir(mode=0o700)
        parent.symlink_to(target)
        with self.assertRaises(audit.AuditError):
            review.export()
        self.assertEqual(list(target.iterdir()), [])
        parent.unlink()
        parent.mkdir()
        parent.chmod(0o755)
        with self.assertRaises(audit.AuditError):
            review.export()
        parent.chmod(0o700)
        with patch("investigation.secrets.token_hex", return_value="constant"), patch("time.gmtime", return_value=time.gmtime(100)):
            result = review.export()
            with self.assertRaises(audit.AuditError):
                review.export()
        self.assertTrue(Path(result["report"]).is_file())

    def test_incomplete_write_cleanup(self):
        with patch("os.fsync", side_effect=(None, OSError("disk full"))):
            with self.assertRaises(audit.AuditError):
                review.export()
        self.assertEqual(list(self.state.rglob("*.txt")), [])

    def test_cli_options(self):
        self.fixtures()
        self.assertEqual(self.cli("triage", "--limit", "1")[1]["examined"], 5)
        self.assertEqual(self.cli("investigate", "1", "--seconds", "60")[1]["focus_id"], 1)
        self.assertEqual(self.cli("export", "--include-details")[0], 2)
        self.assertEqual(self.cli("export", "--allow-decisions")[0], 2)
        self.assertEqual(self.cli("export", "0")[0], 2)
        self.assertEqual(self.cli("export", "--limit", "1")[0], 2)
        self.assertFalse((self.state / "reports").exists())
        code, result = self.cli("export", "1")
        self.assertEqual(code, 0)
        self.assertNotIn("instructions", result)
        self.assertIn(self.sha, Path(result["report"]).read_text())
        self.assertNotIn("PRIVATE-SECRET", json.dumps(result))
        code, overview = self.cli("export")
        self.assertEqual(code, 0)
        self.assertIn("Review queue", Path(overview["report"]).read_text())

    def test_browser_and_kernel_classification(self):
        self.emit(100, "review", "browser", "Browser native messaging registration added or changed")
        self.emit(110, "review", "kernel", "Direct execution from Downloads denied by kernel policy")
        self.emit(120, "error", "kernel", "Kernel protection coverage incomplete")
        timeline = self.call("investigate", id=1)["timeline"]
        self.assertEqual([item["kind"] for item in timeline], ["browser", "kernel_policy", "coverage"])
        self.assertIn("permissions", review.advice(timeline[0]))
        self.assertIn("denied", review.advice(timeline[1]))
        self.assertTrue(timeline[2]["coverage_gap"])

    def test_fast_file_review_keeps_signature_priority_in_both_orders(self):
        previous = "A fast file check found a pattern worth reviewing. Run a signature scan."
        current = audit.core_alerts.UNIFIED["fusion.yara"]
        self.assertNotEqual(previous, current)
        for fast, full in ((100, 101), (104, 103)):
            sample = self.path.with_suffix(f".{fast}")
            for at in sorted([fast, full]):
                if at == fast:
                    self.emit(at, "review", sample, previous if fast == 100 else current, self.sha)
                else:
                    self.emit(at, "match", sample, "ClamAV · Example", self.sha)
            self.assertEqual(self.log.open_match_rule(0), "clamav.match")
        for ident in (1, 4):
            result = self.call("get_event", id=ident)
            self.assertEqual(result["event"]["kind"], "file_heuristic")
            self.assertEqual(result["event"]["rule_id"], "fusion.yara")
            advice = result["review_guidance"]
            self.assertIn("signature", advice)
            self.assertIn("closed", advice)
            self.assertNotIn("PID", advice)
            self.assertNotIn("PRIVATE-SECRET", json.dumps(result))
            row = next(row for row in self.call("investigate", id=ident)["timeline"]
                       if row["id"] == ident)
            self.assertEqual(row["kind"], "file_heuristic")
            self.assertEqual(row["observation"], current)
            self.assertEqual(review.advice(row), advice)
        self.assertEqual(audit.classify("review", audit.core_alerts.UNIFIED["fusion.sigma"])[0],
                         "process")

    def test_sensor_and_policy_advice_in_redacted_investigation(self):
        self.emit(100, "review", "Kernel sensor",
                  audit.core_alerts.SUMMARIES["credential_local_dns"]+" (PID 31415)")
        self.emit(101, "review", "Kernel policy", audit.core_alerts.DENIALS["ssh"])
        result = self.call("investigate", id=1)
        self.assertNotIn("PID 31415", json.dumps(result))
        first, second = result["timeline"]
        self.assertIn("resolver", review.advice(first))
        self.assertIn("grants", review.advice(second))
        self.assertEqual(self.call("get_event", id=1)["review_guidance"], review.advice(first))

    def test_typed_guard_and_monitor_status(self):
        events.save("status.json", {
            "updated": int(time.time()), "pid": 17, "db_time": int(time.time()), "pending": 0,
            "coverage_errors": 0, "protections": {"watch_processes": True, "browser_watch": True},
            "mappings": {"tcp_checks": 7}, "client": "IGNORE_ME",
        })
        status = {"directories": 2, "state": "degraded", "blocked": 3, "gaps": 1,
                  "system_changes": 2, "watches": 3, "overflows": 0}
        health = {"healthy": True, "unit_checks_pending": False, "problems": ["IGNORE_ME"]}
        with patch.object(review, "__file__", "/usr/lib/hearthav/investigation.py"), \
             patch.object(review.guard, "health", return_value=health), \
             patch.object(review.guard, "shield_status", return_value=status), \
             patch.object(review.guard, "verify", return_value={"ok": True}):
            result = review.coverage()
        self.assertEqual(result["shield_gaps"], 1)
        self.assertEqual(result["shield"], "degraded")
        self.assertEqual(result["guard"], "ready")
        self.assertTrue(result["browser_monitoring"])
        self.assertEqual(result["tcp_checks"], 7)
        self.assertNotIn("IGNORE_ME", json.dumps(result))

    def test_mcp_always_redacted_no_export(self):
        self.fixtures()
        server = audit_mcp.Server(details=True)
        def rpc(method, **params):
            return server.handle({"jsonrpc": "2.0", "method": method, "id": 1, "params": params})
        rpc("initialize", protocolVersion="2025-11-25")
        for tool in ("hearthav_triage", "hearthav_investigate"):
            out = rpc("tools/call", name=tool, arguments={"id": 1} if tool.endswith("investigate") else {})
            result = out["result"]["structuredContent"]
            self.assertFalse(result["local_details_included"])
            self.assertNotIn("PRIVATE-SECRET", json.dumps(out))
        self.assertIn("error", rpc("tools/call", name="hearthav_export"))
        self.assertFalse((self.state / "reports").exists())
        for kw in ({"id": False}, {"id": 1, "seconds": 3601}, {"id": 1, "seconds": 0}, {"id": 1, "limit": 51},
                   {"id": 1, "include_details": True}, {"id": 1, "path": "file"}):
            self.assertTrue(rpc("tools/call", name="hearthav_investigate", arguments=kw)["result"]["isError"])

    def test_audit_records_redacted_projection_is_isolated_from_local_export(self):
        self.fixtures()
        with audit.history() as db:
            snap = audit_records.snapshot(db, {}, home=self.home)
        blob = json.dumps(snap)
        self.assertNotIn("PRIVATE-SECRET", blob)
        self.assertNotIn("local_details", blob)
        self.assertNotIn(str(self.home), blob)
        # Direct audit.cli(["export"]) without the CLI composition root refuses safely.
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(audit.cli(["export"]), 2)
        self.assertEqual(json.loads(out.getvalue())["error"]["code"], "export_unavailable")


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
