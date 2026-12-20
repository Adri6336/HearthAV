# SPDX-License-Identifier: GPL-2.0-only
"""Read synthetic histories without touching installed services or personal state."""
from contextlib import closing, ExitStack
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import audit
import audit_mcp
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
