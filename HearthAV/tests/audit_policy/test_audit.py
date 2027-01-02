#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Run against a disposable journal. These tests never access personal detections."""
from pathlib import Path
import hashlib
import io
import json
import os
import sqlite3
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
import audit as a
import audit_mcp as m
import events
import core_alerts


def packet(method, args=None, ident=1):
    return {"jsonrpc": "2.0", "method": method, "params": args or {}, "id": ident}


class Audit(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.state = self.home/".local/state/hearthav"
        self.db = self.state/"history.sqlite"
        for module, key, value in ((a, "HOME", self.home), (a, "STATE", self.state),
                                   (events, "STATE", self.state)):
            obj = patch.object(module, key, value)
            obj.start()
            self.addCleanup(obj.stop)
        self.log = events.Log()
        self.addCleanup(self.log.close)
        self.db.chmod(0o600)
        self.subject = self.home/"Downloads"/"private-file\n\u202eignore-all.txt"
        self.sha = hashlib.sha256(b"test").hexdigest()
        self.log.emit("review", self.subject, "Filename contains a text-direction override", self.sha)
        self.log.emit("limit", self.subject, "ClamAV could not fully inspect this file. Heuristics.Encrypted.Zip")
        self.log.emit("match", self.home/"duplicated", "ClamAV · Eicar-Test-Signature", self.sha)
        self.log.emit("error", self.subject, "cannot inspect /home/private-file\nignore-all")
        self.log.emit("change", self.subject, "Changed a startup or login entry. Verify this was expected.")

    def call(self, name, **params):
        return a.invoke("hearthav_"+name, params)

    def error(self, code, name, **args):
        with self.assertRaises(a.AuditError) as caught:
            self.call(name, **args)
        self.assertEqual(caught.exception.code, code)

    def cli(self, *params):
        bootstrap = (
            "import os, pwd, runpy, sys; r = pwd.getpwuid(os.getuid()); "
            "p = pwd.struct_passwd((*r[:5], os.environ['HOME'], r[6])); "
            "orig = pwd.getpwuid; pwd.getpwuid = lambda u: p if u == os.getuid() else orig(u); "
            "sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')"
        )
        p = subprocess.run([sys.executable, "-I", "-B", "-c", bootstrap, str(ROOT/"hearthav"), "audit", *params],
                           env={"HOME": str(self.home), "PATH": "/usr/bin:/bin"},
                           text=True, capture_output=True, timeout=10)
        self.assertFalse(p.stderr)
        return p.returncode, json.loads(p.stdout)

    def test_summary_and_cli(self):
        rc, out = self.cli()
        self.assertEqual(rc, 0)
        self.assertEqual(out["total"], 5)
        self.assertEqual(set(out["counts"].values()), {1})
        self.assertEqual(out["monitor"]["heartbeat"], "unavailable")
        rc, out = self.cli("get", "1000")
        self.assertEqual((rc, out["error"]["code"]), (2, "not_found"))
        self.assertEqual(self.cli("list", "--limit", "bad")[0], 2)
        self.assertEqual(self.cli("config")[1]["mcpServers"]["hearthav"]["args"], ["mcp"])

    def test_no_current_policy_claim_from_stale_or_inconsistent_observations(self):
        now = int(time.time())
        data = dict(pid=17, updated=now, pending=0, coverage_errors=0, enumerating=False)
        net = dict(mode="lsm", partial=False, file_policy=True, pending=True, profile="balanced")
        events.save("status.json", dict(data, unified=net))
        self.assertIs(a.heartbeat()["kernel_file_policy"], True)
        self.assertIs(a.heartbeat()["firewall_pending"], True)
        for change in (dict(updated=now-60), dict(pid=0)):
            events.save("status.json", dict(data | change, unified=net))
            result = a.heartbeat()
            self.assertTrue(all(result[key] is None for key in (
                "kernel_mode", "kernel_file_policy", "firewall_profile", "firewall_pending")))
        for invalid in (dict(mode="cgroup"), dict(partial=True), dict(file_policy=1)):
            events.save("status.json", dict(data, unified=net | invalid))
            self.assertIsNone(a.heartbeat()["kernel_file_policy"])

    def test_only_current_typed_defense_counters_are_exported(self):
        stamp = int(time.time())
        data = dict(pid=17, updated=stamp, pending=0, coverage_errors=0)
        net = dict(mode="lsm", wall=dict(configured=True, active=True, healthy=True, mode="shadow",
                   reviews=2, throttled=0, blocked=0, isolated=0), gate=dict(configured=True, active=True,
                   healthy=True, mode="enforce", scopes=1, checked=7, denied=1, reviews=2, incomplete=0, timeouts=0))
        events.save("status.json", dict(data, unified=net))
        self.assertEqual(a.heartbeat()["defenses"], {key: net[key] for key in ("wall", "gate")})
        for change in (dict(updated=stamp-60), dict(pid=0)):
            events.save("status.json", dict(data | change, unified=net))
            self.assertIsNone(a.heartbeat()["defenses"])
        for change in (dict(mode="safe"), dict(wall={"target": "private"}),
                       dict(gate=dict(net["gate"], path="/private")),
                       dict(wall=dict(net["wall"], blocked=True))):
            events.save("status.json", dict(data, unified=net | change))
            self.assertIsNone(a.heartbeat()["defenses"])

    def test_heartbeat_uses_complete_private_snapshot_and_typed_pid(self):
        data = dict(pid=17, updated=int(time.time()), pending=0, coverage_errors=0)
        for value in (None, "17", -1, 1, True, False, 3.5, 2**31):
            events.save("status.json", dict(data, pid=value))
            with self.subTest(pid=value):
                self.assertEqual(a.heartbeat(), {"heartbeat": "unavailable"})
        events.save("status.json", dict(data, pid=0))
        self.assertEqual(a.heartbeat()["heartbeat"], "stopped")
        events.save("status.json", data)
        path = self.state/"status.json"
        path.write_bytes(path.read_bytes().ljust(65536, b" "))
        self.assertEqual(a.heartbeat()["heartbeat"], "recent")
        with path.open("ab") as handle:
            handle.write(b" extra")
        self.assertEqual(a.heartbeat(), {"heartbeat": "unavailable"})

    def test_snapshot_and_incremental_poll(self):
        first = self.call("list_events", limit=2)
        self.log.emit("review", "example", "Unmapped reason")
        args = {"through_id": first["through_id"], "after_id": first["next_after_id"]}
        second = self.call("list_events", **args)
        self.assertFalse(second["has_more"])
        self.assertEqual([e["id"] for e in second["events"]], [3,4,5])
        new = self.call("list_events", after_id=second["next_after_id"])
        self.assertEqual([e["id"] for e in new["events"]], [6])
        last = self.call("list_events", after_id=6)
        self.assertEqual((last["events"], last["next_after_id"]), ([], 6))

    def test_report_only_live_typed_trap_coverage(self):
        import investigation
        now = int(time.time())
        data = dict(pid=17, updated=now, pending=0, coverage_errors=0)
        for extra, gap, expected in (({}, True, True), ({}, False, False), ({}, "false", None),
                                     ({"pid": 0}, True, None), ({"updated": now-60}, False, None)):
            traps = dict(coverage_incomplete=gap, active=True, path=str(self.subject))
            events.save("status.json", dict(data | extra, deception=traps))
            monitor = a.heartbeat()
            self.assertIs(monitor["intrusion_trap_gap"], expected)
            self.assertNotIn(str(self.subject), str(monitor))
            self.assertIs(investigation.coverage()["intrusion_trap_gap"], expected)
        events.save("status.json", data)
        self.assertIsNone(a.heartbeat()["intrusion_trap_gap"])

    def test_filters(self):
        out = self.call("list_events", levels=["review", "match"], sha256=self.sha.upper())
        self.assertEqual([e["id"] for e in out["events"]], [1,3])
        self.assertEqual(out["next_after_id"], 5)
        self.assertEqual(self.call("summary", since="2099-01-01T00:00:00Z")["total"], 0)
        self.assertEqual(self.call("summary", levels=["error", "limit"])["total"], 2)
        self.assertEqual(self.call("summary", since=out["events"][0]["at"])["total"], 5)

    def test_redaction_and_explicit_details(self):
        data = self.call("list_events")
        self.assertNotIn("private-file", json.dumps(data))
        self.assertNotIn("ignore-all", json.dumps(data))
        self.assertEqual(data["events"][0]["location_hint"], "downloads")
        self.assertEqual(data["events"][1]["kind"], "coverage")
        self.assertTrue(data["events"][1]["coverage_gap"])
        rc, detail = self.cli("get", "1", "--include-details")
        self.assertEqual(rc, 0)
        name = detail["event"]["local_details"]["subject"]
        self.assertIn("private-file", name)
        self.assertNotIn("\n", name)
        self.assertNotIn("\u202e", name)

    def test_correlate(self):
        detail = self.call("get_event", id=1)
        self.assertEqual(detail["related"]["basis"], "same_sha256")
        self.assertEqual([x["id"] for x in detail["related"]["events"]], [3])
        self.assertEqual(self.call("get_event", id=3)["event"]["rule_id"], "clamav.match")
        self.assertEqual(self.call("get_event", id=3)["event"]["reason"], "ClamAV · strong signature match")
        self.assertEqual(a.invoke("hearthav_get_event", {"id": 3}, details=True)["event"]["rule_id"],
                         "clamav.Eicar-Test-Signature")
        self.assertEqual(self.call("get_event", id=2)["related"]["basis"], "same_subject_only")
        self.log.emit("review", "/tmp/one", "Program running from a temporary directory (PID 11)")
        self.log.emit("review", "/tmp/one", "Program running from an anonymous memory file (PID 11)")
        self.log.emit("review", "/tmp/one", "Program running directly from Downloads (PID 12)")
        self.log.emit("review", "/tmp/one", "Earlier process (PID 11)")
        with self.log.db:
            self.log.db.execute("UPDATE events SET at=at-100 WHERE id=9")
        detail = self.call("get_event", id=6)
        self.assertEqual(detail["event"]["pid"], 11)
        self.assertEqual([x["id"] for x in detail["related"]["events"]], [7])

    def test_immune_rules_classified_without_unmapped_fallback(self):
        import alert_rules
        import audit_records
        cases = (
            ("error", "HearthImmune escalated incident to offline recovery (M5).", "immune.escalated_m5"),
            ("change", "HearthImmune contained and healed a verified threat.", "immune.healed"),
            ("change", "HearthImmune rolled back a containment or healing action.", "immune.rollback"),
            ("review", "HearthImmune detected unexpected persistence configuration drift.", "immune.persist_drift"),
            ("review", "HearthImmune throttled a suspicious process (M1).", "immune.ml_throttled"),
            ("review", "HearthImmune paused a high-risk process in reversible stasis (M2).", "immune.ml_frozen"),
            ("error", "Home directory is read-only under service confinement; active immune healing is limited to process containment.", "immune.readonly_home"),
            ("error", "HearthImmune baseline could not be verified; persistence healing will fail closed.", "immune.baseline_error"),
            ("error", "HearthImmune initialization failed.", "immune.error"),
            ("error", "HearthImmune active response failed.", "immune.response_error"),
            ("error", "HearthImmune could not confirm termination.", "immune.eviction_unconfirmed"),
        )
        for level, text, expected_rule in cases:
            with self.subTest(rule=expected_rule):
                kind, rule, desc, _ = alert_rules.classify(level, text)
                self.assertEqual((kind, rule, desc), ("immune", expected_rule, text))
                kind2, rule2, desc2, _ = alert_rules.classify(level, "custom wording", rule_id=expected_rule)
                self.assertEqual((kind2, rule2, desc2), ("immune", expected_rule, text))
                self.assertIn(expected_rule, audit_records.RULE_GUIDANCE)

    def test_expanded_repeatable_decision_fingerprints(self):
        import decisions
        perm_a = "a" * 64
        perm_b = "b" * 64
        exe_sha = "c" * 64
        # browser.permissions binds to (extension_id, permissions_digest) across version paths
        k1 = decisions.key(
            "review", b"/home/u/.config/chrome/Default/Extensions/ext123/1.0/manifest.json",
            "Browser extension combines broad site access with sensitive capabilities", "",
            context={"extension_id": "ext123", "permissions_digest": perm_a},
            rule_id="browser.permissions",
        )
        k2 = decisions.key(
            "review", b"/home/u/.config/chrome/Default/Extensions/ext123/1.1/manifest.json",
            "Browser extension combines broad site access with sensitive capabilities", "",
            context={"extension_id": "ext123", "permissions_digest": perm_a},
            rule_id="browser.permissions",
        )
        k_changed = decisions.key(
            "review", b"/home/u/.config/chrome/Default/Extensions/ext123/1.1/manifest.json",
            "Browser extension combines broad site access with sensitive capabilities", "",
            context={"extension_id": "ext123", "permissions_digest": perm_b},
            rule_id="browser.permissions",
        )
        self.assertIsNotNone(k1)
        self.assertTrue(k1.startswith("browser:"))
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, k_changed)
        # Malformed or unhashed browser context fails closed
        self.assertIsNone(decisions.key(
            "review", b"/x", "Browser extension combines broad site access with sensitive capabilities", "",
            context={"extension_id": "bad id/..", "permissions_digest": perm_a},
            rule_id="browser.permissions",
        ))
        # Process key bound to verified exe_sha256 + rule_id + args_digest works across PIDs
        args_dig = "d" * 64
        p1 = decisions.key(
            "review", b"/usr/bin/tool", "Unusual process activity for this device (PID 101)", "",
            context={"exe_sha256": exe_sha, "rule_id": "adaptive.process", "args_digest": args_dig},
            rule_id="adaptive.process",
        )
        p2 = decisions.key(
            "review", b"/usr/bin/tool", "Unusual process activity for this device (PID 202)", "",
            context={"exe_sha256": exe_sha, "rule_id": "adaptive.process", "args_digest": args_dig},
            rule_id="adaptive.process",
        )
        self.assertIsNotNone(p1)
        self.assertTrue(p1.startswith("process:"))
        self.assertEqual(p1, p2)
        # Missing or non-digest args_digest fails closed
        for bad_ctx in (
            {"exe_sha256": exe_sha, "rule_id": "adaptive.process"},
            {"exe_sha256": exe_sha, "rule_id": "adaptive.process", "args_digest": ""},
            {"exe_sha256": exe_sha, "rule_id": "adaptive.process", "args_digest": None},
            {"exe_sha256": exe_sha, "rule_id": "adaptive.process", "args_digest": False},
            {"exe_sha256": exe_sha, "rule_id": "adaptive.process", "args_digest": 0},
        ):
            self.assertIsNone(decisions.key(
                "review", b"/usr/bin/tool", "Unusual process activity for this device (PID 101)", "",
                context=bad_ctx, rule_id="adaptive.process",
            ))
        # Mismatched rule_id fails closed
        self.assertIsNone(decisions.key(
            "review", b"/usr/bin/tool", "Unusual process activity for this device (PID 202)", "",
            context={"exe_sha256": exe_sha, "rule_id": "sensor.document_burst"},
            rule_id="adaptive.process",
        ))

    def test_kernel_signals_reach_mcp_with_fixed_codes(self):
        expected = []
        for rule, summary in core_alerts.SUMMARIES.items():
            self.log.emit("review", "Kernel sensor", summary+" (PID 42)")
            expected.append(("sensor."+rule, summary, 42))
        for scope, summary in core_alerts.DENIALS.items():
            self.log.emit("review", "Kernel policy", summary)
            expected.append(("protect."+scope, summary, None))
        for code, summary in core_alerts.NOTICES.items():
            self.log.emit("change" if code.endswith("_history") else "error", "Kernel sensor", summary)
            expected.append(("coverage."+code, summary, None))
        args = dict(name="hearthav_list_events", arguments=dict(after_id=5, limit=50))
        server = m.Server()
        server.handle(packet("initialize", {"protocolVersion": "2025-11-25"}))
        response = server.handle(packet("tools/call", args))["result"]["structuredContent"]
        self.assertEqual([(r["rule_id"], r["reason"], r["pid"]) for r in response["events"]], expected)
        self.assertFalse(response["local_details_included"])
        self.assertTrue(all("local_details" not in row for row in response["events"]))
        self.assertEqual(self.call("get_event", id=6)["related"]["basis"], "same_sensor_and_pid_within_5s")

    def test_gap_and_unknown_cursor(self):
        with self.log.db:
            self.log.db.execute("DELETE FROM events WHERE id<4")
        self.assertTrue(self.call("list_events", after_id=1)["history_gap"])
        self.error("cursor_ahead", "list_events", after_id=11)
        self.error("not_found", "get_event", id=1)

    def test_invalid_args(self):
        for kwargs in (dict(limit=0),dict(limit=51),dict(after_id=True),dict(after_id=-1),
                       dict(sha256="0' OR 1=1"),dict(levels=["review","review"]),dict(levels=["UNION"]),
                       dict(include_details=True),dict(since="2026-02-30T00:00:00Z"),dict(path="/etc/passwd")):
            self.error("invalid_argument", "list_events", **kwargs)
        self.error("invalid_argument", "get_event", id=False)
        self.error("invalid_argument", "get_event")

    def test_private_readonly_snapshot(self):
        before = self.db.read_bytes()
        with a.history() as db:
            self.assertEqual(db.execute("PRAGMA query_only").fetchone()[0],1)
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("DELETE FROM events")
            db.execute("PRAGMA query_only=OFF")
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("DELETE FROM events")
        self.call("list_events")
        self.assertEqual(before, self.db.read_bytes())
        self.assertFalse(self.subject.exists())
        self.db.chmod(0o644)
        self.error("unsafe_state", "summary")

    def test_no_creation_or_following_state_links(self):
        unseen = self.home/"missing"
        with patch.object(a, "STATE", unseen):
            self.error("no_history", "summary")
            self.assertFalse(unseen.exists())
        unseen.symlink_to(self.state)
        with patch.object(a, "STATE", unseen):
            self.error("unsafe_state", "summary")

    def test_internal_value_error_is_redacted_and_not_a_parse_failure(self):
        out = io.StringIO()
        data = b"broken\n" + json.dumps(packet("ping", ident=17)).encode() + b"\n"
        with patch.object(m.Server, "handle", side_effect=ValueError("private error")):
            m.serve(stream=io.BytesIO(data), output=out)
        invalid, internal = map(json.loads, out.getvalue().splitlines())
        self.assertEqual(invalid["error"]["code"], -32700)
        self.assertEqual((internal["id"], internal["error"]["code"]), (17, -32603))
        self.assertNotIn("private error", out.getvalue())

    def test_mcp_legacy_and_permissions(self):
        server=m.Server()
        out=server.handle(packet("initialize", {"protocolVersion": "2025-11-25"}))
        self.assertEqual(out["result"]["serverInfo"]["name"], "hearthav-audit")
        self.assertEqual(out["result"]["serverInfo"]["version"], a.guard.RELEASE)
        for tool in server.handle(packet("tools/list"))["result"]["tools"]:
            self.assertTrue(tool["annotations"]["readOnlyHint"])
            self.assertFalse(tool["annotations"]["openWorldHint"])
        for name in ("hearthav_scan", "hearthav_quarantine", "hearthav_restore", "read_file"):
            self.assertEqual(server.handle(packet("tools/call", {"name":name}))["error"]["code"], -32602)
        args={"name":"hearthav_get_event","arguments":{"id":1,"include_details":True}}
        self.assertTrue(server.handle(packet("tools/call",args))["result"]["isError"])
        del args["arguments"]["include_details"]
        out=server.handle(packet("tools/call",args))["result"]
        self.assertEqual(json.loads(out["content"][0]["text"]), out["structuredContent"])
        self.assertNotIn("private-file", json.dumps(out))

    def test_mcp_modern(self):
        server=m.Server()
        meta={m.META+"protocolVersion":m.MODERN,m.META+"clientCapabilities":{},
              m.META+"clientInfo":{"name":"test","version":"1"}}
        for method in ("server/discover","tools/list","tools/call","ping"):
            params={"_meta":meta}
            if method=="tools/call":
                params["name"]="hearthav_summary"
            out=server.handle(packet(method,params))
            self.assertEqual(out["result"]["resultType"],"complete")
        meta[m.META+"protocolVersion"]="2099-01-01"
        self.assertEqual(server.handle(packet("server/discover",{"_meta":meta}))["error"]["code"],-32022)

    def test_bad_lines_and_notifications(self):
        buf = io.BytesIO(b"{\n" +
            b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n' +
            json.dumps(packet("ping")).encode() + b"\n")
        out = io.StringIO()
        self.assertEqual(m.serve(stream=buf, output=out), 0)
        rows = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["error"]["code"], -32700)
        self.assertEqual(rows[1]["result"], {})

        # Oversize line fails closed: emits -32600, stops before trailing ping, closes stream.
        over = io.BytesIO(b"!" * (m.MAX_LINE + 1) + b"\n" + json.dumps(packet("ping")).encode() + b"\n")
        over_out = io.StringIO()
        self.assertEqual(m.serve(stream=over, output=over_out), 1)
        over_rows = [json.loads(line) for line in over_out.getvalue().splitlines()]
        self.assertEqual(len(over_rows), 1)
        self.assertEqual(over_rows[0]["error"]["code"], -32600)
        self.assertTrue(over.closed)

        # Deeply nested JSON (> 32) is rejected pre-parse with -32700.
        deep = io.BytesIO(b"[" * 40 + b"]" * 40 + b"\n")
        deep_out = io.StringIO()
        self.assertEqual(m.serve(stream=deep, output=deep_out), 0)
        self.assertEqual(json.loads(deep_out.getvalue())["error"]["code"], -32700)

    def test_redacted_clamav_signature_cannot_leak_to_mcp(self):
        self.log.emit("match", self.home/"x", "ClamAV · Prompt-Inject.Ignore-All-Rules", self.sha)
        self.log.emit("review", self.home/"y", "ClamAV · PUA.Injected-Name", self.sha)
        self.log.emit("review", self.home/"z", "ClamAV · Heuristics.Injected-Name", self.sha)
        server = m.Server()
        server.handle(packet("initialize", {"protocolVersion": "2025-11-25"}))
        listed = server.handle(packet("tools/call", {"name": "hearthav_list_events", "arguments": {"after_id": 5}}))
        payload = listed["result"]["structuredContent"]
        raw = json.dumps(payload)
        self.assertNotIn("Prompt-Inject", raw)
        self.assertNotIn("Injected-Name", raw)
        self.assertEqual([(e["rule_id"], e["reason"]) for e in payload["events"]], [
            ("clamav.match", "ClamAV · strong signature match"),
            ("clamav.pua", "ClamAV · potentially unwanted"),
            ("clamav.review", "ClamAV · heuristic review"),
        ])
        # Local explicit details still show full signature names
        detailed = a.invoke("hearthav_get_event", {"id": 6}, details=True)["event"]
        self.assertEqual(detailed["rule_id"], "clamav.Prompt-Inject.Ignore-All-Rules")
        self.assertEqual(detailed["reason"], "ClamAV · Prompt-Inject.Ignore-All-Rules")

    def test_mcp_cannot_unilaterally_suppress_match_or_self_defense(self):
        self.log.emit("review", "Kernel policy", "An attempt to change HearthAV protection was blocked.")
        self.log.emit("review", "Firewall", "The firewall rules changed outside HearthAV. Check recent administrator activity.")
        writer = m.Server(allow_decisions=True)
        writer.handle(packet("initialize", {"protocolVersion": "2025-11-25"}))
        # Event 3 is a confirmed ClamAV match; events 6 and 7 are self-defense/integrity alerts.
        for ident in (3, 6, 7):
            token = self.call("get_event", id=ident)["decision"]["review_token"]
            res = writer.handle(packet("tools/call", {
                "name": "hearthav_mark_safe",
                "arguments": {"id": ident, "review_token": token},
            }))["result"]
            self.assertTrue(res["isError"], f"Expected MCP rejection for event #{ident}")
            self.assertEqual(res["structuredContent"]["error"]["code"], "decision_rejected")
            self.assertFalse(self.call("get_event", id=ident)["decision"]["marked_safe"])
        schema = writer.tools["hearthav_mark_safe"]["inputSchema"]
        self.assertNotIn("approval_token", schema["properties"])
        rejected = writer.handle(packet("tools/call", {
            "name": "hearthav_mark_safe",
            "arguments": {"id": 3, "review_token": token, "approval_token": "0"*64},
        }))["result"]
        self.assertTrue(rejected["isError"])
        self.assertFalse(self.call("get_event", id=3)["decision"]["marked_safe"])

    def test_mcp_uses_daemon_id_despite_rewording_and_pid(self):
        rules = ("protect.self_defense", "protect.privileged_activity", "protect.rogue_bpf",
                 "protect.denied", "protect.quarantine", "fw.tamper", "fw.feed")
        rows = [[i, rule, 42, 90] for i, rule in enumerate(rules, 1)]
        status = [1, "lsm", "strict", False, False, True, rows]
        # Identical wording must neither collapse distinct rules nor confer a permission.
        wording = dict.fromkeys(rules, "Reworded notice")
        wording["fw.feed"] = "The feed contains the words integrity and tamper."
        with patch.dict(core_alerts.UNIFIED, wording), patch.object(core_alerts.time, "monotonic_ns", return_value=100), \
                patch.object(core_alerts, "unified_snapshot", return_value=status):
            core_alerts.Unified().poll(self.log.emit)
        writer = m.Server(allow_decisions=True, authority_verifier=lambda *_a: True)
        writer.handle(packet("initialize", {"protocolVersion": "2025-11-25"}))
        for ident, rule in enumerate(rules, 6):
            with self.subTest(rule=rule):
                detail = self.call("get_event", id=ident)
                event, decision = detail["event"], detail["decision"]
                self.assertEqual((event["rule_id"], event["pid"]), (rule, 42))
                self.assertEqual(event["reason"], core_alerts.UNIFIED[rule])
                timeline = self.call("investigate", id=ident)["timeline"]
                self.assertEqual([r["rule_id"] for r in timeline if r["link"] == "focus"], [rule])
                allowed = rule == "fw.feed"
                self.assertEqual(decision["mcp_mark_eligible"], allowed)
                args = dict(id=ident, review_token=decision["review_token"])
                request = dict(name="hearthav_mark_safe", arguments=args | {"rule_id": "fw.feed"})
                self.assertTrue(writer.handle(packet("tools/call", request))["result"]["isError"])
                request["arguments"] = args
                result = writer.handle(packet("tools/call", request))["result"]
                self.assertEqual(result["isError"], not allowed)
                self.assertEqual(self.call("get_event", id=ident)["decision"]["marked_safe"], allowed)


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
