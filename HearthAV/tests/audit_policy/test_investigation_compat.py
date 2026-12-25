# SPDX-License-Identifier: GPL-2.0-only
"""Read synthetic histories without touching installed services or personal state."""
from contextlib import closing, ExitStack
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import audit_mcp
import audit_records
import deception
import events
import investigation as review
import ledger


OLD_MAJOR = next(text for text, code in deception.SIGNALS.items()
                 if code == "deception.major" and text != deception.MAJOR_ALERT)


class LocalHistory(unittest.TestCase):
    def setUp(self):
        scope = ExitStack()
        self.addCleanup(scope.close)
        self.home = Path(scope.enter_context(tempfile.TemporaryDirectory()))
        self.state = self.home / ".state"
        for module, name, value in ((audit, "STATE", self.state), (events, "STATE", self.state),
                                    (audit, "HOME", self.home)):
            scope.enter_context(patch.object(module, name, value))
        scope.enter_context(patch.object(ledger.guard, "local_anchor", return_value=None))
        self.log = events.Log()
        scope.callback(self.log.close)

    def call(self, suffix, **args):
        return audit.invoke("hearthav_" + suffix, args)

    def document_gap(self):
        for i in range(1, 6):
            level = "change" if i == 3 else "review"
            self.log.emit(level, "document " + str(i), "fixture")
        with self.log.db:
            self.log.db.execute("DELETE FROM events WHERE id=2")
            ledger.add(self.log.db, "event_pruned", "system", event_id=2)


class Pagination(LocalHistory):
    def test_retained_gaps_are_computed_before_filters_within_requested_interval(self):
        self.document_gap()
        for tool in ("summary", "list_events"):
            for filters in ({}, {"levels": ["change"]}, {"levels": ["match"]}, {"safe_only": True}):
                with self.subTest(tool=tool, filters=filters):
                    self.assertTrue(self.call(tool, **filters)["history_gap"])
                    self.assertTrue(self.call(tool, after_id=1, through_id=2, **filters)["history_gap"])
                    self.assertFalse(self.call(tool, after_id=2, **filters)["history_gap"])
                    self.assertFalse(self.call(tool, through_id=1, **filters)["history_gap"])
                    self.assertFalse(self.call(tool, after_id=1, through_id=1, **filters)["history_gap"])

    def test_fixed_end_excludes_new_rows_and_empty_filter_still_advances(self):
        self.document_gap()
        first = self.call("list_events", limit=1)
        self.assertEqual(first["next_after_id"], 1)
        self.assertTrue(first["has_more"])
        self.log.emit("review", "appended", "fixture")
        after = first["next_after_id"]
        end = first["through_id"]
        rest = self.call("list_events", after_id=after, through_id=end)
        self.assertTrue(rest["history_gap"])
        self.assertEqual([e["id"] for e in rest["events"]], [3, 4, 5])
        self.assertFalse(rest["has_more"])
        empty = self.call("list_events", after_id=after, through_id=end, levels=["match"])
        self.assertEqual((empty["next_after_id"], empty["events"], empty["has_more"]), (5, [], False))
        self.assertEqual(self.call("list_events", after_id=empty["next_after_id"])["events"][0]["id"], 6)

    def test_all_protocol_variants_relay_scope_and_history_gap(self):
        self.document_gap()
        for version in (audit_mcp.MODERN, *audit_mcp.LEGACY):
            server = audit_mcp.Server()
            params = {"name": "hearthav_list_events", "arguments": {"through_id": 4, "limit": 1}}
            if version == audit_mcp.MODERN:
                params["_meta"] = {audit_mcp.META + "protocolVersion": version,
                                   audit_mcp.META + "clientInfo": {},
                                   audit_mcp.META + "clientCapabilities": {}}
            else:
                server.handle(dict(jsonrpc="2.0", id=1, method="initialize", params={"protocolVersion": version}))
            result = server.handle(dict(jsonrpc="2.0", id=2, method="tools/call", params=params))["result"]
            body = json.loads(result["content"][0]["text"])
            if "structuredContent" in result:
                self.assertEqual(body, result["structuredContent"])
            self.assertTrue(body["history_gap"])
            self.assertEqual((body["through_id"], body["next_after_id"]), (4, 1))
            self.assertNotIn("stable list", server.instructions.lower())
            self.assertIn("retention", server.instructions.lower())

    def test_tools_list_has_no_followup_page_even_with_false_cursor(self):
        server = audit_mcp.Server()
        server.handle(dict(jsonrpc="2.0", id=1, method="initialize", params={"protocolVersion": "2025-11-25"}))
        for cursor in (False, 0, [], "next"):
            result = server.handle(dict(jsonrpc="2.0", id=2, method="tools/list", params={"cursor": cursor}))
            self.assertEqual(result["error"]["code"], -32602)


class MonitorCoverage(unittest.TestCase):
    NOW = 2_000_000_000

    def setUp(self):
        scope = ExitStack()
        self.addCleanup(scope.close)
        self.reader = scope.enter_context(patch.object(audit.guard, "read_file"))
        scope.enter_context(patch.object(audit, "private"))
        scope.enter_context(patch("time.time", return_value=self.NOW))
        self.current = dict(pid=17, updated=self.NOW, phase="Monitoring", engine="1.5.5", database=5,
                            signatures=7, db_time=self.NOW, coverage_errors=0, pending=0,
                            counts=dict(match=3), protections=dict(watch_processes=True, browser_watch=True),
                            deception=dict(major_alert=True, major_count=2, coverage_incomplete=False,
                                           active=True, path="private-label"))

    def reports(self, **changes):
        self.reader.return_value = json.dumps(self.current | changes)
        return audit.heartbeat(), review.coverage()

    def test_live_observations_distinguish_definition_age_and_missing_inputs(self):
        for stamp, stale, status in ((self.NOW, False, "within_age_limit"),
                                     (self.NOW - 72 * 3600, True, "stale"),
                                     (self.NOW + 3601, True, "stale"), (None, None, "unknown")):
            source, coverage = self.reports(db_time=stamp)
            self.assertIs(source["definitions_stale"], stale)
            self.assertEqual(coverage["definitions"], status)
            self.assertEqual(coverage["heartbeat"], "recent")
            self.assertTrue(coverage["process_monitoring"])
            self.assertEqual(source["engine"], "1.5.5")

    def test_stale_or_stopped_retains_last_recorded_major_but_not_current_protection(self):
        for changes in ({"updated": self.NOW - 30}, {"pid": 0}):
            source, coverage = self.reports(**changes)
            for key in ("engine", "definitions_stale", "intrusion_trap_gap", "kernel_file_policy"):
                self.assertIsNone(source[key], key)
            self.assertIsNone(coverage.get("process_monitoring"))
            self.assertEqual(coverage["definitions"], "unknown")
            for record in (source, coverage):
                self.assertIs(record["recorded_major_alert"], True)
                self.assertEqual(record["recorded_major_count"], 2)
                self.assertEqual(record["recorded_matches"], 3)
                self.assertNotIn("private-label", json.dumps(record))

    def test_recent_heartbeat_does_not_turn_unavailable_engine_into_coverage(self):
        for changes in (dict(phase="Loading signatures"), dict(phase="Scanner stopped"), dict(phase=None),
                        dict(scanner_state="engine"), dict(engine="unavailable"), dict(engine=1.5),
                        dict(on_demand=True), dict(database=None), dict(database=False), dict(signatures=0)):
            with self.subTest(changes=changes):
                source, coverage = self.reports(**changes)
                self.assertIsNone(source["definitions_stale"])
                self.assertIsNone(source["engine"])
                self.assertEqual(coverage["definitions"], "unknown")
                self.assertEqual(coverage["recorded_major_count"], 2)
                self.assertNotEqual(source["background_signatures"], "standard")

    def test_partial_telemetry_is_not_replaced_by_false_or_zero(self):
        source, coverage = self.reports(protections=None, mappings={"tcp_checks": True},
                                        pending="pending", coverage_errors=False, counts={"match": True},
                                        deception={"major_alert": "true", "major_count": -1, "path": "private-label"})
        self.assertEqual(source["heartbeat"], "recent")
        self.assertIsNone(source["mapping_probes"]["tcp_checks"])
        self.assertIsNone(source["protections"]["learn"])
        self.assertIsNone(coverage["process_monitoring"])
        for field in ("pending", "watch_errors", "recorded_major_alert", "recorded_major_count", "recorded_matches"):
            self.assertIsNone(source[field])
            self.assertIsNone(coverage[field])
        self.assertNotIn("private-label", json.dumps(source))

    def test_recorded_major_count_survives_later_non_major_observation(self):
        source, coverage = self.reports(deception={"major_alert": False, "major_count": 2},
                                        mappings={"tcp_checks": None}, browser={"completed": "none"})
        self.assertIs(source["recorded_major_alert"], False)
        self.assertEqual(coverage["recorded_major_count"], 2)
        self.assertIsNone(coverage["browser_pass_completed"])
        self.assertIsNone(coverage["tcp_checks"])


class OptionalHealth(LocalHistory):
    def setUp(self):
        super().setUp()
        context = ExitStack()
        self.addCleanup(context.close)
        for module in (audit, review):
            context.enter_context(patch.object(module, "__file__", f"/usr/lib/hearthav/{module.__name__}.py"))
        context.enter_context(patch.object(audit, "_downloads_snapshot", return_value=({}, {})))
        self.guard = context.enter_context(patch.object(audit.guard, "health", return_value={
            "healthy": True, "unit_checks_pending": False, "last_incident": {"time": 1}}))
        self.inventory = context.enter_context(patch.object(audit.guard, "verify", return_value={"ok": True}))
        self.shield = context.enter_context(patch.object(audit.guard, "shield_status", return_value={
            "state": "degraded", "watches": 10, "directories": 2, "blocked": 1, "overflows": 0,
            "system_changes": 0, "gaps": 1}))
        self.log.emit("match", "document", deception.MAJOR_ALERT, rule_id="deception.major")

    def test_each_missing_backend_preserves_history_and_other_health_observations(self):
        expected = {"guard": "ready", "inventory": "passed", "shield": "degraded"}
        for key, service in (("guard", self.guard), ("inventory", self.inventory), ("shield", self.shield)):
            with self.subTest(key=key):
                service.side_effect = OSError("unavailable-fixture")
                try:
                    status = review.coverage()
                    self.assertEqual({k: status[k] for k in expected}, expected | {key: "unavailable"})
                    self.assertNotIn("unavailable-fixture", json.dumps(status))
                    public = self.call("security")
                    self.assertTrue(public["activity"]["valid"])
                    self.assertIsNone(public["package" if key == "inventory" else key])
                    text = Path(review.export()["report"]).read_text()
                    self.assertIn(key + "=unavailable", text)
                    self.assertIn("deception.major", text)
                    self.assertNotIn("unavailable-fixture", text)
                finally:
                    service.side_effect = None

    def test_partial_platform_or_shield_does_not_invent_passes_or_erase_incidents(self):
        self.inventory.return_value = {"ok": "pending"}
        self.shield.return_value = {"state": "active", "watches": "unknown"}
        self.guard.return_value["platform"] = {"indicators": ["private"], "last_critical": {"time": 2}}
        status = review.coverage()
        self.assertEqual(status["shield"], "unavailable")
        self.assertEqual(status["inventory"], "unavailable")
        self.assertTrue(status["prior_incident"])
        self.assertTrue(status["prior_critical_change"])
        self.assertEqual(status["platform_indicators"], 1)
        self.assertIsNone(status["platform_gaps"])
        self.assertNotIn("private", json.dumps(status))

    def test_stale_shield_does_not_appear_to_have_zero_gaps(self):
        self.shield.return_value.update(state="stale", gaps=0)
        result = review.coverage()
        self.assertEqual(result["shield"], "stale")
        self.assertIsNone(result.get("shield_gaps"))


class LegacyHistory(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY,at INTEGER,level TEXT,path BLOB,reason TEXT,sha TEXT)")
        self.db.executemany("INSERT INTO events VALUES(?,?,?,?,?,?)", (
            (1, 10, "match", b"legacy-trap", OLD_MAJOR, ""),
            (2, 20, "review", b"legacy-label", "fixture", ""),
        ))
        self.db.commit()

    def query(self, name, **args):
        self.db.execute("PRAGMA query_only=ON")
        return audit.query(self.db, "hearthav_" + name, args, False)

    def test_event_only_journal_keeps_known_findings_and_explicit_omissions(self):
        before = list(self.db.iterdump())
        for name, args in (("triage", {}), ("investigate", {"id": 1})):
            result = self.query(name, **args)
            self.assertFalse(result["integrity"]["valid"])
            self.assertFalse(result["approvals_available"])
            self.assertFalse(result["actions_available"])
            self.assertIsNone(result["approved_rows"])
            self.assertEqual(result["actions"], [])
            self.assertEqual(result["counts"]["match"], 1)
            text = review.render(result, {"heartbeat": "unavailable"})
            for fragment in ("deception.major", "WARNING", "Approval history unavailable", "Response history unavailable"):
                self.assertIn(fragment, text)
            self.assertNotIn("legacy-label", text)
            self.assertNotIn("legacy-trap", text)
        self.assertEqual(list(self.db.iterdump()), before)

    def test_partial_upgrade_does_not_hide_visible_records_or_offer_decisions(self):
        self.db.execute("ALTER TABLE events ADD COLUMN safety_key TEXT")
        self.db.execute("UPDATE events SET safety_key='event:2' WHERE id=2")
        for name in ("summary", "list_events", "triage"):
            view = self.query(name)
            self.assertFalse(view["approvals_available"])
        detail = self.query("get_event", id=2)
        self.assertFalse(detail["decision"]["mcp_mark_eligible"])
        self.assertNotIn("review_token", detail["decision"])
        self.assertIsNone(detail["event"]["marked_safe"])
        self.assertFalse(self.query("summary", safe_only=True)["approvals_available"])

    def test_pre_rule_id_journal_with_intact_activity_still_verifies(self):
        import decisions
        self.db.execute("ALTER TABLE events ADD COLUMN safety_key TEXT")
        decisions.initialize(self.db)
        self.db.execute("ALTER TABLE events DROP COLUMN rule_id")
        ledger.initialize(self.db)
        self.db.commit()
        with patch.object(ledger.guard, "local_anchor", return_value=None):
            result = self.query("triage")
        self.assertTrue(result["integrity"]["valid"])
        self.assertTrue(result["actions_available"])
        self.assertTrue(result["approvals_available"])
        self.assertEqual(result["groups"][0]["focus"]["rule_id"], "deception.major")


class ActionWindows(LocalHistory):
    def test_retained_expiration_is_a_linked_outcome(self):
        self.log.emit("review", "document", "unmapped")
        self.log.record("response_requested", "automatic", event_id=1)
        self.log.record("response_expired", "automatic", event_id=1)
        result = self.call("investigate", id=1)
        self.assertTrue(result["integrity"]["valid"])
        self.assertEqual([a["action"] for a in result["actions"]], ["response_requested", "response_expired"])
        self.assertFalse(result["actions_truncated"])

    def test_bound_covers_delayed_retention_without_transferring_unrelated_rows(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("CREATE TABLE activity(seq INTEGER PRIMARY KEY,at INTEGER,action TEXT,actor TEXT,data TEXT)")
            db.execute("INSERT INTO activity VALUES(1,100,'response_requested','automatic',?)",
                       (json.dumps({"event_id": 1}),))
            db.executemany("INSERT INTO activity VALUES(?,100,'detection','scanner','{}')",
                           ((n,) for n in range(2, ledger.RETENTION + 502)))
            transferred = 0

            def transfer(_, row):
                nonlocal transferred
                transferred += 1
                return row

            db.row_factory = transfer
            actions, omitted = review.linked_actions(db, {1})
            self.assertFalse(omitted)
            self.assertEqual([a["sequence"] for a in actions], [1])
            self.assertLessEqual(transferred, 3)
            with patch.object(ledger, "MAX_BACKLOG", 10):
                actions, omitted = review.linked_actions(db, {1})
                self.assertTrue(omitted)
                self.assertFalse(actions)

    def test_unavailable_action_payload_preserves_valid_links_and_major_finding(self):
        self.log.emit("match", "document", deception.MAJOR_ALERT, rule_id="deception.major")
        self.log.record("response_requested", "automatic", event_id=1)
        self.log.record("response_expired", "automatic", event_id=1)
        with self.log.db:
            self.log.db.execute("UPDATE activity SET data='{' WHERE action='response_requested'")
        result = self.call("investigate", id=1)
        self.assertFalse(result["integrity"]["valid"])
        self.assertEqual(result["timeline"][0]["rule_id"], "deception.major")
        self.assertTrue(result["actions_truncated"])
        self.assertEqual([a["action"] for a in result["actions"]], ["response_expired"])

    def test_event_window_omissions_are_visible_even_when_all_groups_fit(self):
        self.document_gap()
        with patch.object(audit_records, "WINDOW", 1):
            result = self.call("triage", limit=1)
            self.assertEqual(result["group_count"], 1)
            self.assertEqual(result["older_omitted"], 3)
            self.assertTrue(result["window_truncated"])
            self.assertFalse(result["results_truncated"])
            self.assertTrue(result["truncated"])
            focused = self.call("investigate", id=1)
            self.assertTrue(focused["window_truncated"])
            self.assertEqual(focused["older_omitted"], 2)
            self.assertTrue(focused["truncated"])
        current = self.call("triage", limit=1)
        self.assertTrue(current["results_truncated"])
        self.assertFalse(current["window_truncated"])


class RecordedAlerts(LocalHistory):
    def test_legacy_and_forward_wording_use_current_descriptions_for_recorded_ids(self):
        self.log.emit("match", "first", OLD_MAJOR, rule_id="deception.major")
        self.log.emit("match", "second", "changed wording", rule_id="deception.major")
        self.log.emit("match", "third", "ClamAV · Synthetic")
        report = self.call("list_events")
        for event in report["events"][:2]:
            self.assertEqual((event["rule_id"], event["reason"]), ("deception.major", deception.MAJOR_ALERT))
        detail = audit.invoke("hearthav_get_event", {"id": 1}, details=True)["event"]
        self.assertEqual(detail["local_details"]["original_reason"], OLD_MAJOR)
        self.assertEqual(detail["reason"], deception.MAJOR_ALERT)
        self.assertNotIn("changed wording", json.dumps(report))
        self.assertNotIn("High-confidence", json.dumps(report))

    def test_immediate_major_alert_is_visible_ahead_of_a_later_signature(self):
        self.log.emit("match", "trap", deception.MAJOR_ALERT, rule_id="deception.major")
        self.log.emit("match", "file", "ClamAV · Synthetic")
        view = self.call("triage", limit=1)
        first = view["groups"][0]
        self.assertEqual(first["focus"]["rule_id"], "deception.major")
        self.assertIn("offline scan", first["guidance"])
        text = review.render(view, {"heartbeat": "unavailable"})
        self.assertNotIn("A match is a signature hit", text)
        self.assertIn("major alert", text.lower())

    def test_unrecognized_future_match_does_not_claim_a_signature_or_repeat_raw_text(self):
        self.log.emit("match", "document", "future wording", rule_id="other.future")
        detail = self.call("get_event", id=1)
        traced = self.call("investigate", id=1)
        self.assertEqual(detail["event"]["rule_id"], "other.match")
        for value in (detail["review_guidance"], traced["guidance"]):
            self.assertNotIn("signature", value.lower())
        self.assertNotIn("future wording", json.dumps([detail, traced]))
        self.assertFalse(detail["decision"]["mcp_mark_eligible"])


class BoundedSummaries(LocalHistory):
    def test_representatives_get_guidance_only_when_requested(self):
        records = [(dict(id=i, at="2026-12-20T00:00:00Z", subject="S" + str(i), content=None,
                         rule_id="other.review", level="review", kind="other", approval_id=None,
                         coverage_gap=False), i, None) for i in range(1, 6001)]
        with patch.object(audit_records, "advice", wraps=audit_records.advice) as advice:
            result = review.triage(records, True, 5)
        self.assertEqual(result["group_count"], 6000)
        self.assertEqual(advice.call_count, 5)
        self.assertEqual([r["focus"]["id"] for r in result["groups"]], [6000, 5999, 5998, 5997, 5996])
        self.assertTrue(result["truncated"])

    def test_bounded_rankings_match_larger_group_and_timeline_views(self):
        for i in range(35):
            self.log.emit("review" if i % 3 else "match", f"document-{i}", f"note-{i}", f"{i % 28:064x}")
        complete = self.call("triage", limit=50)
        for n in (1, 3, 10):
            result = self.call("triage", limit=n)
            self.assertEqual(result["groups"], complete["groups"][:n])
            self.assertEqual(result["group_count"], 28)
        timeline = self.call("investigate", id=1, limit=2)
        self.assertEqual([row["id"] for row in timeline["timeline"]], [1, 29])
        self.assertTrue(timeline["results_truncated"])


class PartialSummaries(LocalHistory):
    def test_summary_counts_incomplete_findings_next_to_limits_without_double_counting(self):
        for level, name in (("match", "one"), ("review", "two"), ("limit", "three")):
            self.log.emit(level, name, "ClamAV · Synthetic / incomplete: fixture")
        self.log.emit("match", "ordinary", "ClamAV · Synthetic")
        self.log.emit("error", "component", "unavailable")
        for filters, expected in (({}, 4), ({"levels": ["match"]}, 1), ({"after_id": 2, "through_id": 4}, 1),
                                  ({"levels": ["change"]}, 0), ({"safe_only": True}, 0)):
            summary = self.call("summary", **filters)
            events_page = self.call("list_events", **filters)
            self.assertEqual(summary["coverage_gaps"], expected)
            self.assertEqual(summary["coverage_gaps"], sum(r["coverage_gap"] for r in events_page["events"]))
        self.assertEqual(self.call("triage")["coverage_gaps"], self.call("summary")["coverage_gaps"])

    def test_activity_cursor_ahead_is_distinct_from_unavailable_history(self):
        self.log.emit("review", "document", "example")
        page = self.call("activity")
        end = page["next_after_id"]
        self.assertFalse(self.call("activity", after_id=end)["has_more"])
        with self.assertRaises(audit.AuditError) as failure:
            self.call("activity", after_id=end + 1)
        self.assertEqual(failure.exception.code, "cursor_ahead")

    def test_missing_activity_sequences_are_visible_alongside_invalid_integrity(self):
        self.log.emit("review", "first", "fixture")
        self.log.emit("review", "second", "fixture")
        with self.log.db:
            self.log.db.execute("DELETE FROM activity WHERE seq=2")
        page = self.call("activity")
        self.assertFalse(page["integrity"]["valid"])
        self.assertTrue(page["history_gap"])
        self.assertEqual([item["sequence"] for item in page["activity"]], [1, 3])
