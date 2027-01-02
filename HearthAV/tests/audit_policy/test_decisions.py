#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests with temporary local history and inert samples only."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import audit_mcp
import behavior
import decisions
import events
import inspection
import ledger
import monitor
import scanner

REASON = "Executable content disguised as a document or picture"


class Decisions(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.home = Path(scratch.name)
        self.state = self.home/".local/state/hearthav"
        for mod in (audit, events, monitor, scanner):
            obj = patch.object(mod, "STATE", self.state)
            obj.start()
            self.addCleanup(obj.stop)
        self.log = events.Log()
        self.addCleanup(self.log.close)
        self.sample = self.home/"picture.jpg"
        self.sample.write_bytes(b"\x7fELFsample")
        self.sha = hashlib.sha256(self.sample.read_bytes()).hexdigest()

    def emit(self):
        return self.log.emit("review", self.sample, REASON, self.sha)

    def test_fast_file_label_preserves_only_its_original_approval(self):
        previous = "A fast file check found a pattern worth reviewing. Run a signature scan."
        current = audit.core_alerts.UNIFIED["fusion.yara"]
        self.assertNotEqual(previous, current)
        self.log.emit("review", self.sample, previous, self.sha)
        row, = self.log.recent(with_ids=True)
        self.assertEqual(row[6]["rule_id"], "fusion.yara")
        self.log.decide(row[5], row[6]["review_token"], True)
        self.assertFalse(self.log.emit("review", self.sample, current, self.sha))
        self.assertTrue(self.log.emit("review", self.sample, current, "b"*64))
        self.assertTrue(self.log.emit("review", self.home/"other", current, self.sha))
        self.assertTrue(self.log.emit("review", self.sample, current, self.sha, rule_id="fusion.sigma"))
        self.assertTrue(self.log.emit("match", self.sample, "ClamAV · Example", self.sha))
        self.assertEqual(self.log.open_match_rule(0), "clamav.match")

    def test_static_file_reviews_keep_exact_decisions_and_original_evidence(self):
        cases = (
            ("probe.capability", inspection.PROBE_CAPABILITY,
             "Abstract capability analysis detected a high-risk multi-stage behavior graph"),
            ("probe.binary", inspection.PROBE_BINARY,
             "Deep binary or bytecode analysis detected raw syscalls, packing, or implant morphology"),
            ("probe.obfuscation", inspection.PROBE_OBFUSCATION,
             "Deep deobfuscation or cryptanalysis recovered hidden high-risk indicators"),
            ("probe.unknown", inspection.PROBE_UNKNOWN,
             "Statistical anomaly analysis detected high-risk unknown obfuscation or cipher rewrite"),
            ("probe.polyglot", inspection.PROBE_POLYGLOT,
             "File contains a polyglot, masqueraded format, or suspicious embedded container"),
        )
        for rule, current, old in cases:
            for recorded in (None, rule):
                with self.subTest(rule=rule, recorded=recorded):
                    self.assertNotEqual(current, old)
                    self.assertEqual(inspection.SIGNALS[current], rule)
                    self.assertTrue(decisions.mcp_restricted("review", rule))
                    for phrase in (old, current):
                        self.assertEqual(audit.classify("review", phrase, rule_id=recorded),
                                         ("file_heuristic", rule, current, None))
                    self.log.emit("review", self.sample, old, self.sha, rule_id=recorded)
                    row = self.log.recent(1, with_ids=True)[0]
                    self.assertEqual(row[6]["rule_id"], rule)
                    event = self.get(row[5])["event"]
                    self.assertEqual(event["reason"], current)
                    self.assertNotIn(old, json.dumps(event))
                    self.assertEqual(row[3], old)
                    self.log.decide(row[5], row[6]["review_token"], True)
                    self.assertFalse(self.log.emit("review", self.sample, current, self.sha, rule_id=recorded))
                    self.assertTrue(self.log.emit("review", self.sample, current, "b"*64, rule_id=recorded))
                    self.assertTrue(self.log.emit("review", self.home/"other", current, self.sha, rule_id=recorded))
                    self.assertTrue(self.log.emit("review", self.sample, current, self.sha, rule_id="other.review"))
        self.assertTrue(self.log.emit("match", self.sample, "ClamAV · Example", self.sha))
        self.assertEqual(self.log.open_match_rule(0), "clamav.match")
        self.assertTrue(self.log.integrity()["valid"])

    def test_display_rule_preserves_unresolved_evidence_and_legacy_tokens(self):
        import deception
        self.assertIsNone(self.log.open_match_rule(0))
        self.log.emit("match", self.sample, "ClamAV · Example", self.sha)
        self.log.emit("match", "file trap", "ClamAV · Example", rule_id="deception.major")
        self.assertEqual(self.log.open_match_rule(0), "deception.major")
        trap, file = self.log.recent(with_ids=True)
        self.assertEqual([trap[6]["rule_id"], file[6]["rule_id"]], ["deception.major", "clamav.match"])
        self.log.decide(file[5], file[6]["review_token"], True)
        self.assertEqual(self.log.open_match_rule(0), "deception.major")
        self.log.decide(trap[5], trap[6]["review_token"], True)
        self.assertFalse(self.log.open_matches(0))
        self.log.emit("match", "legacy", deception.MAJOR_ALERT)
        # Model an old text-only row, retaining its original v1 decision token.
        with self.log.db as db:
            db.execute("UPDATE events SET rule_id=NULL WHERE id=3")
            key = db.execute("SELECT safety_key FROM events WHERE id=3").fetchone()[0]
            token = decisions.state(db, 3, key, "match", None)["review_token"]
        latest = self.log.recent(1, with_ids=True)[0][6]
        self.assertEqual(latest["rule_id"], "deception.major")
        self.assertEqual(latest["review_token"], token)
        self.assertEqual(self.log.open_match_rule(0), "deception.major")
        self.log.emit("match", "other", "Example")
        self.assertEqual(self.log.open_match_rule(0), "other.match")

    def get(self, ident=1):
        return audit.invoke("hearthav_get_event", {"id": ident})

    def decide(self, ident=1, mark=True):
        return self.log.decide(ident, self.get(ident)["decision"]["review_token"], mark)

    def test_exact_rule_hash_and_path(self):
        self.emit()
        self.assertEqual(self.decide()["scope"], "file")
        self.assertFalse(self.emit())
        self.assertFalse(self.log.recent())
        self.assertTrue(self.log.emit("review", self.sample, REASON, "f"*64))
        self.assertTrue(self.log.emit("review", self.sample, REASON+" new", self.sha))
        self.assertTrue(self.log.emit("review", self.home/"other.jpg", REASON, self.sha))
        self.assertTrue(self.log.emit("match", self.sample, REASON, self.sha))
        self.assertEqual(audit.invoke("hearthav_summary", {})["total"],4)
        self.assertEqual(audit.invoke("hearthav_summary", {"safe_only":True})["total"],1)
        self.assertEqual(self.get()["decision"]["suppressed_observations"],1)
        self.assertEqual(self.sample.read_bytes(), b"\x7fELFsample")

    def check_changed_history(self, replace):
        finding = ("match", self.sample, "inert", self.sha)
        self.log.emit(*finding)
        token = self.decide()["review_token"]
        path = self.state / "history.sqlite"
        if replace:
            other = self.state / "substitute"
            shutil.copy(path, other)
            other.replace(path)
        else:
            path.chmod(0o640)
        # No periodic full integrity pass between the change and these calls.
        self.assertTrue(self.log.open_matches(0))
        self.assertTrue(self.log.recent())
        self.assertTrue(self.log.emit(*finding))
        with self.assertRaisesRegex(ValueError, "integrity"):
            self.log.decide(1, token, False)
        self.assertEqual(self.log.db.execute("SELECT repeats FROM approvals").fetchone(), (0,))
        self.assertEqual(self.log.integrity()["issue"], "history_replaced")

    def test_replaced_history_cannot_apply_approvals(self):
        self.check_changed_history(True)

    def test_shared_history_cannot_apply_approvals(self):
        self.check_changed_history(False)

    def test_open_history_cannot_suppress_after_state_directory_privacy_loss(self):
        match = ("match", self.sample, "inert", self.sha)
        self.log.emit(*match)
        self.decide()
        self.state.chmod(0o755)
        self.assertTrue(self.log.open_matches(0))
        self.assertTrue(self.log.emit(*match))
        self.assertTrue(self.log.recent())
        self.assertEqual(self.log.integrity()["issue"], "history_replaced")
        self.state.chmod(0o700)
        self.assertTrue(self.log.recent())  # Still waiting for verification.
        self.assertTrue(self.log.integrity()["valid"])
        self.assertFalse(self.log.recent())

    def test_privacy_loss_during_policy_check_cannot_hide_a_finding(self):
        match = ("match", self.sample, "inert", self.sha)
        self.log.emit(*match)
        self.decide()
        check = ledger.can_suppress

        def change(db):
            result = check(db)
            self.state.chmod(0o755)
            return result

        for method, observe in (("list", self.log.recent), ("open", lambda: self.log.open_matches(0)),
                                ("repeat", lambda: self.log.emit(*match))):
            with self.subTest(method=method), patch.object(ledger, "can_suppress", side_effect=change):
                self.assertTrue(observe())
                self.assertFalse(self.log.trust_approvals)
                self.state.chmod(0o700)
                self.assertTrue(self.log.integrity()["valid"])
        self.assertEqual(self.log.db.execute("SELECT repeats FROM approvals").fetchone(), (0,))

    def check_interrupted_approval(self, actor, path):
        self.emit()
        token = self.get()["decision"]["review_token"]
        add = ledger.add

        def interrupt(db, action, *args, **kwargs):
            add(db, action, *args, **kwargs)
            if action == "mark_safe":
                path.chmod(0o755 if path == self.state else 0o640)

        with patch.object(ledger, "add", side_effect=interrupt):
            if actor == "gui":
                with self.assertRaisesRegex(ValueError, "integrity"):
                    self.log.decide(1, token, True)
            else:
                with self.assertRaises(audit.AuditError) as result:
                    audit.invoke("hearthav_mark_safe", dict(id=1, review_token=token), writer=actor)
                self.assertEqual(result.exception.code, "decision_rejected")
        self.assertIsNone(self.log.db.execute("SELECT 1 FROM approvals").fetchone())
        self.assertIsNone(self.log.db.execute("SELECT 1 FROM decision_history").fetchone())
        self.assertTrue(self.log.recent())

    def test_interrupted_gui_approval(self):
        self.check_interrupted_approval("gui", self.state)

    def test_interrupted_cli_approval(self):
        self.check_interrupted_approval("cli", self.state)

    def test_interrupted_mcp_approval(self):
        self.check_interrupted_approval("mcp", self.state)

    def test_mcp_rechecks_the_file_as_well_as_the_parent(self):
        self.check_interrupted_approval("mcp", self.state / "history.sqlite")

    def test_change_during_desktop_decision_rolls_back(self):
        self.check_interrupted_approval("gui", self.state / "history.sqlite")

    def check_consistent_read(self, read):
        self.log.emit("match", self.sample, "inert", self.sha)
        other = sqlite3.connect(self.state / "history.sqlite")
        self.addCleanup(other.close)
        can_suppress = ledger.can_suppress

        def interrupted(db):
            valid = can_suppress(db)
            # Simulate another component committing a row without a matching
            # policy binding, between validation and use in the reader.
            with other:
                other.execute("""INSERT INTO approvals(key,event_id,marked,actor)
                                  SELECT safety_key,id,0,'cli' FROM events WHERE id=1""")
            return valid

        with patch.object(ledger, "can_suppress", side_effect=interrupted):
            self.assertTrue(read())
        self.assertFalse(self.log.db.in_transaction)
        self.assertTrue(read())
        self.assertEqual(self.log.integrity()["issue"], "approval_mismatch")

    def test_recent_uses_snapshot_with_verified_approvals(self):
        self.check_consistent_read(self.log.recent)

    def test_open_matches_uses_snapshot_with_verified_approvals(self):
        self.check_consistent_read(lambda: self.log.open_matches(0))

    def test_journal_encoding_stays_compatible_with_recorded_history(self):
        values = [None, [], {"z": "old", "a": [True, False, None, -2, 3.25]},
                  ["line\nbreak", "字", "\udcff", "\\", 2**63, {"a": "é"}]]
        for value in values:
            raw = json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
            self.assertEqual(ledger.digest(value), hashlib.sha256(raw.encode()).hexdigest())
        with self.assertRaises(ValueError):
            ledger.digest({"value": float("nan")})

    def test_path_index_upgrade_preserves_existing_decisions(self):
        self.emit()
        self.decide()
        with self.log.db:
            self.log.db.execute("DROP INDEX IF EXISTS by_path_time")
        before = self.log.integrity()
        other = events.Log()
        self.addCleanup(other.close)
        self.assertEqual(other.integrity(), before)
        self.assertFalse(other.emit("review", self.sample, REASON, self.sha))
        self.assertTrue(other.emit("review", self.home / "new.jpg", REASON, self.sha))
        self.assertTrue(other.integrity()["valid"])

    def test_restart_notification_and_undo(self):
        self.emit()
        view = self.get()["decision"]
        self.decide()
        second = events.Log(desktop=True)
        self.addCleanup(second.close)
        with patch.object(events.subprocess, "run") as notify:
            self.assertFalse(second.emit("review", self.sample, REASON, self.sha))
            notify.assert_not_called()
        self.assertFalse(second.recent())
        self.assertEqual(len(second.recent(safe_only=True)),1)
        with self.assertRaises(ValueError):
            self.log.decide(1,view["review_token"],False)
        self.decide(mark=False)
        self.assertTrue(self.emit())
        self.assertEqual(len(second.recent()),1)
        self.assertEqual([r["action"] for r in self.get()["decision_history"]],["undo_safe","mark_safe"])

    def test_event_only_and_limits(self):
        self.log.emit("review", self.home, "Historical event without fingerprint")
        self.assertEqual(self.decide()["scope"],"event")
        self.assertTrue(self.log.emit("review", self.home, "Historical event without fingerprint"))
        self.assertEqual(len(self.log.recent()),1)
        for i,level in enumerate(("error","limit","match"),3):
            self.log.emit(level,self.sample,"test / incomplete: engine" if level=="match" else "test")
            self.assertIsNone(self.get(i)["decision"]["scope"])
            with self.assertRaises(ValueError):
                self.log.decide(i,"a"*64,True)

    def test_process_context(self):
        def report(pid, context):
            return self.log.emit("review", "/tmp/fixture", f"Program running from a temporary directory (PID {pid})",
                                 context=context)
        report(15,"1"*64)
        self.assertEqual(self.decide()["scope"],"process")
        self.assertFalse(report(48,"1"*64))
        self.assertTrue(report(48,"2"*64))
        self.assertTrue(report(48,""))
        self.assertEqual(len(self.log.recent()),2)

    def test_startup_transition(self):
        watch = behavior.Startup(self.log.emit, lambda *a:None, [self.home/"startup"])
        watch.check()
        target = self.home/"startup"
        target.write_text("expected")
        watch.check()
        self.assertEqual(self.decide()["scope"],"startup")
        target.unlink()
        watch.check()
        target.write_text("expected")
        watch.check()
        self.assertEqual(self.get()["decision"]["suppressed_observations"],1)
        target.write_text("different")
        watch.check()
        self.assertEqual(len(self.log.recent()),2)

    def test_monitor_scans_after_approval(self):
        self.emit()
        self.decide()
        class Fake:
            calls = 0
            def scan(self, fd):
                self.calls += 1
        stub = Fake()
        worker = monitor.Scans(monitor.Queue(), self.log.emit)
        worker.check(self.sample,stub)
        self.assertEqual(worker.counts["review"],0)
        self.sample.write_bytes(b"\x7fELFchanged")
        worker.check(self.sample,stub)
        self.assertEqual(worker.counts["review"],1)
        self.assertEqual(stub.calls,2)

    def test_mcp_permission_and_tokens(self):
        self.log.emit("review", self.sample, "Heuristic review", self.sha, rule_id="fw.feed")
        def rpc(server, method, **params):
            return server.handle({"jsonrpc":"2.0","method":method,"id":1,"params":params})
        reader = audit_mcp.Server()
        writer = audit_mcp.Server(allow_decisions=True, authority_verifier=lambda *_a: True)
        unconfirmed = audit_mcp.Server(allow_decisions=True, authority_verifier=lambda *_a: False)
        for server in (reader, writer, unconfirmed):
            rpc(server,"initialize",protocolVersion="2025-11-25")
        self.assertEqual(len(rpc(reader,"tools/list")["result"]["tools"]),7)
        tools=rpc(writer,"tools/list")["result"]["tools"]
        self.assertEqual(len(tools),9)
        self.assertFalse(tools[-1]["annotations"]["readOnlyHint"])
        args={"id":1, "review_token": self.get()["decision"]["review_token"]}
        self.assertIn("error",rpc(reader,"tools/call",name="hearthav_mark_safe",arguments=args))
        self.assertTrue(rpc(unconfirmed,"tools/call",name="hearthav_mark_safe",arguments=args)["result"]["isError"])
        self.assertFalse(self.get()["decision"]["marked_safe"])
        result=rpc(writer,"tools/call",name="hearthav_mark_safe",arguments=args)["result"]
        self.assertTrue(result["structuredContent"]["decision"]["marked_safe"])
        self.assertEqual(self.get()["decision"]["actor"],"mcp")
        self.assertTrue(rpc(writer,"tools/call",name="hearthav_undo_safe",arguments=args)["result"]["isError"])
        args["review_token"]=self.get()["decision"]["review_token"]
        self.assertFalse(rpc(writer,"tools/call",name="hearthav_undo_safe",arguments=args)["result"]["isError"])
        self.assertFalse(self.get()["decision"]["marked_safe"])

    def test_retention(self):
        with patch("time.time", return_value=1):
            self.emit()
        self.decide()
        for n in range(99):
            self.log.emit("error",str(n),"test")
        self.assertTrue(self.get()["decision"]["marked_safe"])
        self.decide(mark=False)
        self.assertTrue(self.emit())

    def test_mcp_allows_only_known_advisories(self):
        known = set(audit.SIGNALS.values()) | {"activity.bulk", "clamav.pua", "clamav.review"}
        self.assertLessEqual(decisions.MCP_ADVISORIES, known)
        for rule in known:
            if rule.startswith(("protect.", "shield.")) or rule == "fw.tamper":
                self.assertTrue(decisions.mcp_restricted("review", rule), rule)
        self.assertTrue(decisions.mcp_restricted("match", "file.direction_override"))

    def test_restricted_ids_and_unknowns_block_both_mcp_mark_and_undo(self):
        for ident, rule in enumerate(("protect.ssh", "shield.blocked", "shield.configuration",
                                      "coverage.ledger", "coverage.learning_integrity", "coverage.policy_history",
                                      "fw.unknown-private-id", None), 1):
            with self.subTest(rule=rule):
                self.log.emit("change", self.sample, "New wording", rule_id=rule)
                result = self.get(ident)
                self.assertFalse(result["decision"]["mcp_mark_eligible"])
                self.assertNotIn("unknown-private-id", json.dumps(result))
                args = dict(id=ident, review_token=result["decision"]["review_token"])
                with self.assertRaises(audit.AuditError) as denied:
                    audit.invoke("hearthav_mark_safe", args, writer="mcp")
                self.assertEqual(denied.exception.code, "decision_rejected")
                local = audit.invoke("hearthav_mark_safe", args, writer="cli")["decision"]
                self.assertTrue(local["marked_safe"])
                args["review_token"] = local["review_token"]
                with self.assertRaises(audit.AuditError) as undo_denied:
                    audit.invoke("hearthav_undo_safe", args, writer="mcp")
                self.assertEqual(undo_denied.exception.code, "decision_rejected")
                self.assertTrue(self.get(ident)["decision"]["marked_safe"])
                undo = audit.invoke("hearthav_undo_safe", args, writer="cli")
                self.assertFalse(undo["decision"]["marked_safe"])

    def test_rule_id_binds_approval_token_and_evidence(self):
        args = ("review", self.sample, "Shared wording", self.sha)
        self.log.emit(*args, rule_id="fw.feed")
        self.decide()
        self.assertFalse(self.log.emit(*args, rule_id="fw.feed"))
        self.assertTrue(self.log.emit(*args, rule_id="fw.tamper"))
        before = self.get(2)["decision"]
        self.assertFalse(before["marked_safe"])
        with self.log.db:
            self.log.db.execute("UPDATE events SET rule_id='fw.feed' WHERE id=2")
        after = self.get(2)["decision"]
        self.assertNotEqual(before["review_token"], after["review_token"])
        self.assertEqual(self.log.integrity()["issue"], "evidence_mismatch")
        with self.assertRaisesRegex(ValueError, "integrity"):
            decisions.change(self.log.db, 2, after["review_token"], True, "mcp")

    def test_pre_id_journal_keeps_its_chain_and_existing_approvals(self):
        db = self.log.db
        name = os.fsencode(self.sample)
        key = decisions.key("review", name, REASON, self.sha)
        with db:
            db.execute("ALTER TABLE events DROP COLUMN rule_id")
            db.execute("INSERT INTO events VALUES(1,1,'review',?,?,?,?)", (name, REASON, self.sha, key))
            old_digest = ledger.digest([1, 1, "review", name.hex(), REASON, self.sha, key])
            ledger.add(db, "detection", "scanner", event_id=1, evidence=old_digest)
        old = self.get()
        self.assertEqual(old["event"]["rule_id"], "file.disguised_executable")
        self.assertFalse(old["decision"]["mcp_mark_eligible"])
        self.assertFalse(ledger.has_rule_ids(db))
        self.decide()
        self.assertTrue(self.log.integrity()["valid"])
        with db:
            decisions.initialize(db)
        self.assertTrue(self.log.integrity()["valid"])
        self.assertFalse(self.emit())
        self.assertTrue(self.get()["decision"]["marked_safe"])
        self.decide(mark=False)
        with self.assertRaisesRegex(ValueError, "MCP cannot"):
            decisions.change(db, 1, self.get()["decision"]["review_token"], True, "mcp")
        self.assertTrue(self.emit())
        self.assertFalse(self.get(2)["decision"]["mcp_mark_eligible"])
        self.log.emit("review", self.sample, "Heuristic review", self.sha, rule_id="fw.feed")
        self.assertTrue(self.get(3)["decision"]["mcp_mark_eligible"])

    def test_w2b_severe_rules_removed_from_mcp_advisories(self):
        removed = (
            "process.credential_client", "process.deleted_mapping", "process.mapping_origin",
            "process.piped_interpreter", "process.remote_launch", "process.remote_stdio",
            "script.decode_execute", "script.download_shell", "script.remote_code",
            "script.remote_startup", "file.disguised_executable", "file.double_extension",
            "file.direction_override", "fusion.yara", "fusion.sigma", "fusion.eql",
            "agent.dns_denied", "agent.isolated", "activity.destructive_rush",
            "activity.extension_rush",
        )
        for rid in removed:
            with self.subTest(rule_id=rid):
                self.assertNotIn(rid, decisions.MCP_ADVISORIES)
                for level in ("review", "change", "match"):
                    self.assertTrue(decisions.mcp_restricted(level, rid))
        self.log.emit("review", self.sample, "Severe finding", self.sha, rule_id="fusion.yara")
        tok = self.get(1)["decision"]["review_token"]
        with self.assertRaises(audit.AuditError) as denied_mark:
            audit.invoke("hearthav_mark_safe", {"id": 1, "review_token": tok}, writer="mcp")
        self.assertEqual(denied_mark.exception.code, "decision_rejected")
        local = audit.invoke("hearthav_mark_safe", {"id": 1, "review_token": tok}, writer="cli")["decision"]
        self.assertTrue(local["marked_safe"])
        with self.assertRaises(audit.AuditError) as denied_undo:
            audit.invoke("hearthav_undo_safe", {"id": 1, "review_token": local["review_token"]}, writer="mcp")
        self.assertEqual(denied_undo.exception.code, "decision_rejected")
        self.assertTrue(self.get(1)["decision"]["marked_safe"])
        self.assertFalse(
            audit.invoke("hearthav_undo_safe", {"id": 1, "review_token": local["review_token"]}, writer="cli")["decision"]["marked_safe"]
        )

    def test_w2b_rejects_legacy_wildcard_exe_context(self):
        exe_sha = "a" * 64
        args_a = "1" * 64
        args_b = "2" * 64
        self.assertIsNone(
            decisions.key(
                "review", b"/usr/bin/tool", "Unusual process (PID 10)", "",
                context=f"exe:{exe_sha}:process.temp", rule_id="process.temp",
            )
        )
        self.assertTrue(
            self.log.emit(
                "review", "/usr/bin/tool", "Unusual process (PID 10)",
                context=f"exe:{exe_sha}:process.temp", rule_id="process.temp",
            )
        )
        self.assertEqual(self.get(1)["decision"]["scope"], "event")
        k_a = decisions.key(
            "review", b"/usr/bin/tool", "Unusual process (PID 10)", "",
            context={"exe_sha256": exe_sha, "rule_id": "adaptive.process", "args_digest": args_a},
            rule_id="adaptive.process",
        )
        k_b = decisions.key(
            "review", b"/usr/bin/tool", "Unusual process (PID 10)", "",
            context={"exe_sha256": exe_sha, "rule_id": "adaptive.process", "args_digest": args_b},
            rule_id="adaptive.process",
        )
        self.assertIsNotNone(k_a)
        self.assertTrue(k_a.startswith("process:"))
        self.assertNotEqual(k_a, k_b)
        for bad_args in (None, "", False, 0):
            self.assertIsNone(
                decisions.key(
                    "review", b"/usr/bin/tool", "Unusual process (PID 10)", "",
                    context={"exe_sha256": exe_sha, "rule_id": "adaptive.process", "args_digest": bad_args},
                    rule_id="adaptive.process",
                )
            )

    def test_w2b_gui_decide_enforces_enrolled_fido2_and_blocks_missing_after_enrollment(self):
        import authority_gate as ag
        from test_authority_gate import make_sk_keypair_and_sig

        seed = b"\x63" * 32
        now_ns = 500 * 1_000_000_000
        gate = ag.AuthorityGate(
            self.state,
            boot_id_provider=lambda: "boot-gui-1",
            clock_ns_provider=lambda: now_ns,
        )
        pub_line, _ = make_sk_keypair_and_sig(seed, b"init", counter=1)
        gate.enroll_fido2(pub_line, verify_required=True)

        self.emit()
        token = self.get(1)["decision"]["review_token"]

        # Without touch proof, GUI actor fails closed once FIDO2 is enrolled.
        with self.assertRaisesRegex(ValueError, "physical_touch_required"):
            self.log.decide(1, token, True, authority_gate=gate)
        self.assertFalse(self.get(1)["decision"]["marked_safe"])

        # Stale token fails before invoking prompt_signer (anti-prompt-bombing).
        prompted = []
        with self.assertRaisesRegex(ValueError, "Stale or incorrect"):
            self.log.decide(1, "0" * 64, True, authority_gate=gate, prompt_signer=lambda ch: prompted.append(ch))
        self.assertEqual(prompted, [])

        # Cross-domain replay (proof minted for domain="cli") must fail on GUI.
        digest_cli = ag.target_digest("cli", "hearthav_mark_safe", 1, token, True)
        ch_cli = gate.create_challenge("cli", "hearthav_mark_safe", digest_cli)
        _, sig_cli = make_sk_keypair_and_sig(seed, ch_cli, counter=2)
        with self.assertRaisesRegex(ValueError, "domain_or_action_mismatch"):
            self.log.decide(
                1, token, True, authority_gate=gate,
                touch_proof={"challenge": ch_cli.text, "signature": sig_cli},
            )
        self.assertFalse(self.get(1)["decision"]["marked_safe"])

        # Valid domain="gui" proof succeeds and records authority="fido2" in activity ledger.
        digest_gui = ag.target_digest("gui", "hearthav_mark_safe", 1, token, True)
        ch_gui = gate.create_challenge("gui", "hearthav_mark_safe", digest_gui)
        _, sig_gui = make_sk_keypair_and_sig(seed, ch_gui, counter=3)
        res = self.log.decide(
            1, token, True, authority_gate=gate,
            touch_proof={"challenge": ch_gui.text, "signature": sig_gui},
        )
        self.assertTrue(res["marked_safe"])
        row = self.log.db.execute(
            "SELECT data FROM activity WHERE action='mark_safe' ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(json.loads(row[0]).get("authority"), "fido2")

        # Undo via GUI without proof also fails closed.
        with self.assertRaisesRegex(ValueError, "physical_touch_required"):
            self.log.decide(1, res["review_token"], False, authority_gate=gate)
        self.assertTrue(self.get(1)["decision"]["marked_safe"])

        # Deleting authority.json after enrollment blocks GUI decide (missing_after_enrollment).
        gate.config_path.unlink()
        with self.assertRaisesRegex(ValueError, "missing_after_enrollment"):
            self.log.decide(1, res["review_token"], False, authority_gate=gate)
        self.assertTrue(self.get(1)["decision"]["marked_safe"])

    def test_audit_invoke_verifies_ledger_before_write_authority(self):
        self.emit()
        tok = self.get(1)["decision"]["review_token"]
        called = []
        with patch.object(audit.ledger, "verify", return_value={"valid": False, "issue": "tampered"}):
            with self.assertRaises(audit.AuditError) as ctx:
                audit.invoke(
                    "hearthav_mark_safe",
                    {"id": 1, "review_token": tok},
                    writer="cli",
                    require_physical_touch=True,
                    authority_verifier=lambda *_a: (called.append(True), True)[1],
                )
        self.assertEqual(ctx.exception.code, "decision_rejected")
        self.assertEqual(called, [])

    def test_migration(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY,at INTEGER,level TEXT,path BLOB,reason TEXT,sha TEXT)")
        db.execute("INSERT INTO events VALUES (1,0,'review',?,?,?)",
                   (os.fsencode(self.sample), "Downloads content directly into a shell", self.sha))
        with db:
            decisions.initialize(db)
            decisions.initialize(db)
        actual = db.execute("SELECT safety_key FROM events").fetchone()[0]
        self.assertEqual(actual,decisions.key("review",os.fsencode(self.sample),
                         "Contains a download-to-shell pattern, possibly in an example",self.sha))

    def test_real_manual_safe_round_trip(self):
        bootstrap = (
            "import os, pwd, runpy, sys; r = pwd.getpwuid(os.getuid()); "
            "p = pwd.struct_passwd((*r[:5], os.environ['HOME'], r[6])); "
            "orig = pwd.getpwuid; pwd.getpwuid = lambda u: p if u == os.getuid() else orig(u); "
            "sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')"
        )
        def cli(*args):
            return subprocess.run([sys.executable, "-I", "-B", "-c", bootstrap, str(ROOT/"hearthav"), *args],
                                  capture_output=True, text=True,
                                  env={"HOME":str(self.home), "PATH":"/usr/bin:/bin"}, timeout=150)
        self.emit()
        token = self.get()["decision"]["review_token"]
        # Headless CLI without local console session or FIDO2 proof must fail closed (AP-1).
        denied = cli("audit","mark-safe","1","--review-token",token)
        self.assertEqual(denied.returncode,2,denied.stdout+denied.stderr)
        self.assertIn("authorization_required",denied.stdout+denied.stderr)
        # Complete the round-trip via the internal log API.
        self.log.decide(1,token,True)
        self.assertTrue(self.get()["decision"]["marked_safe"])
        def _sole_stale_db_error(res):
            return (
                res.returncode == 2
                and "[ERROR] FreshClam" in res.stdout
                and "Threat lists are too old or dated in the future." in res.stdout
            )

        check=cli("scan",str(self.sample))
        if _sole_stale_db_error(check):
            self.assertIn("0 signature hits · 0 heuristic flags · 0 limits · 1 errors", check.stdout)
        else:
            self.assertEqual(check.returncode,0,check.stdout+check.stderr)
        self.assertNotIn(REASON,check.stdout)
        self.assertTrue(self.get()["decision"]["suppressed_observations"])
        self.log.decide(1,self.get()["decision"]["review_token"],False)
        check=cli("scan",str(self.sample))
        if _sole_stale_db_error(check):
            self.assertIn("0 signature hits · 1 heuristic flags · 0 limits · 1 errors", check.stdout)
        else:
            self.assertEqual(check.returncode,1,check.stdout+check.stderr)
        self.assertIn(REASON,check.stdout)


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
