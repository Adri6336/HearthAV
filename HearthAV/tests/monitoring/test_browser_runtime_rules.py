#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests for browser_runtime_rules.py, behavior.py wiring, and browser.py hardening."""
import ast
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401

import alert_rules
import behavior
import browser
import browser_runtime_rules as brr
import events
import preferences


class TestBrowserRuntimeRules(unittest.TestCase):
    def test_pure_leaf_has_zero_io_or_gtk_imports(self) -> None:
        src = (Path(__file__).resolve().parents[2] / "src/monitoring/browser_runtime_rules.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(src)
        self.assertTrue(isinstance(ast.get_docstring(tree), str) and ast.get_docstring(tree))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported, {"posixpath", "stat"})

    def test_inspect_browser_launch_flags(self) -> None:
        cases = (
            ("chrome", ["chrome", "--remote-debugging-port=9222"], (brr.BROWSER_DEBUG_FLAG,)),
            ("google-chrome", ["google-chrome", "--remote-debugging-port", "9222"], (brr.BROWSER_DEBUG_FLAG,)),
            ("chromium", ["chromium", "--remote-debugging-port"], (brr.BROWSER_DEBUG_FLAG,)),
            ("electron", ["electron", "--remote-debugging-pipe"], (brr.BROWSER_DEBUG_FLAG,)),
            ("electron28", [b"/usr/bin/electron28", b"--load-extension=/tmp/evil"], (brr.BROWSER_LOAD_EXT_FLAG,)),
            ("code", ["code", "--load-extension", "/home/u/ext"], (brr.BROWSER_LOAD_EXT_FLAG,)),
            ("brave-browser", ["brave-browser", "--disable-web-security"], (brr.BROWSER_DISABLE_WEBSEC_FLAG,)),
            ("firefox", ["firefox", "--user-data-dir=/tmp/prof"], (brr.BROWSER_TEMP_PROFILE_FLAG,)),
            ("firefox", ["firefox", "--user-data-dir", "/dev/shm/prof"], (brr.BROWSER_TEMP_PROFILE_FLAG,)),
            ("vivaldi-bin", ["vivaldi-bin", "--user-data-dir=/home/u/Downloads/p"], (brr.BROWSER_TEMP_PROFILE_FLAG,)),
            ("obsidian", ["obsidian", "--user-data-dir=/home/u/x/../../../tmp/p"], (brr.BROWSER_TEMP_PROFILE_FLAG,)),
            ("chrome", ["--remote-debugging-port=9222", "--disable-web-security"],
             (brr.BROWSER_DEBUG_FLAG, brr.BROWSER_DISABLE_WEBSEC_FLAG)),
            # Benign cases and non-browser executables
            ("chrome", ["chrome", "--user-data-dir=/home/u/.config/google-chrome"], ()),
            ("chrome", ["chrome", "--", "--remote-debugging-port=9222"], ()),
            ("bash", ["bash", "--remote-debugging-port=9222"], ()),
            ("chrome (deleted)", ["chrome", "--disable-web-security"], (brr.BROWSER_DISABLE_WEBSEC_FLAG,)),
        )
        for exe, argv, expected in cases:
            with self.subTest(exe=exe, argv=argv):
                self.assertEqual(brr.inspect_browser_launch_flags(exe, argv), expected)
        # Deduplication
        self.assertEqual(
            brr.inspect_browser_launch_flags("chrome", ["chrome", "--remote-debugging-pipe", "--remote-debugging-port=1"]),
            (brr.BROWSER_DEBUG_FLAG,),
        )

    def test_is_suspicious_asar_path_and_mode(self) -> None:
        self.assertFalse(brr.is_suspicious_asar_path_and_mode("/usr/lib/obsidian/app.asar", 0, 0o100644))
        self.assertFalse(brr.is_suspicious_asar_path_and_mode("/opt/Discord/resources/app.asar", 0, 0o644))
        self.assertFalse(brr.is_suspicious_asar_path_and_mode("/home/u/.local/share/app/app.asar", 1000, 0o100644))
        self.assertTrue(brr.is_suspicious_asar_path_and_mode("/usr/lib/obsidian/app.asar", 1000, 0o100644))
        self.assertTrue(brr.is_suspicious_asar_path_and_mode("/opt/Discord/resources/app.asar", 0, 0o100664))
        self.assertTrue(brr.is_suspicious_asar_path_and_mode("/opt/Discord/resources/app.asar", 0, 0o100646))
        self.assertTrue(brr.is_suspicious_asar_path_and_mode("/opt/Discord/resources/app.asar", 0, 0o104644))
        self.assertTrue(brr.is_suspicious_asar_path_and_mode("/opt/Discord/resources/app.asar", 0, 0o102644))
        self.assertTrue(brr.is_suspicious_asar_path_and_mode("/usr/share/app/app.asar", 0, stat.S_IFLNK | 0o777))
        self.assertFalse(brr.is_system_electron_asar("/usr/lib/../tmp/app.asar"))
        self.assertFalse(brr.is_suspicious_asar_path_and_mode("/usr/lib/../tmp/app.asar", 1000, 0o100644))
        self.assertTrue(brr.is_system_electron_asar("/usr/lib/obsidian/app.asar (deleted)"))
        self.assertFalse(brr.is_system_electron_asar("/usr/lib/../tmp/app.asar (deleted)"))
        self.assertTrue(brr.is_suspicious_asar_path_and_mode("/usr/lib/app/app.asar", True, 0o100644))

    def test_ai_ide_config_paths_and_behavior_wiring(self) -> None:
        required = (
            "claude_desktop_config.json",
            "cline_mcp_settings.json",
            "mcp_config.json",
            ".vscode/mcp.json",
            ".vscode/tasks.json",
            ".vscode/settings.json",
            ".cursor/mcp.json",
            ".codex/config.toml",
            ".gemini/settings.json",
            ".zed/settings.json",
            "AGENTS.md",
            "GEMINI.md",
            ".github/copilot-instructions.md",
        )
        joined = "\n".join(brr.AI_IDE_CONFIG_PATHS)
        for item in required:
            self.assertIn(item, joined)
        self.assertTrue(brr.is_ai_ide_config_target("/home/u/repo/AGENTS.md"))
        self.assertTrue(brr.is_ai_ide_config_target("/home/u/.config/Claude/claude_desktop_config.json"))
        self.assertTrue(brr.is_ai_ide_config_target("/home/u/.github/copilot-instructions.md"))
        self.assertTrue(brr.is_ai_ide_config_target("/tmp/repo/.claude/AGENTS.md"))
        self.assertFalse(brr.is_ai_ide_config_target("/tmp/some-cloned-repo/AGENTS.md"))
        self.assertFalse(brr.is_ai_ide_config_target("/var/tmp/some-cloned-repo/GEMINI.md"))
        self.assertFalse(brr.is_ai_ide_config_target("/home/u/repo/myAGENTS.md"))
        self.assertTrue(behavior._is_persistence_target("/home/u/.gemini/antigravity/mcp_config.json"))
        self.assertTrue(behavior._is_persistence_target("/home/u/.zed/settings.json"))
        dev_paths = {str(p) for p in behavior.developer_paths()}
        for rel in brr.AI_IDE_CONFIG_PATHS:
            self.assertIn(str(behavior.HOME / rel), dev_paths)
        self.assertIn(
            brr.BROWSER_DEBUG_FLAG,
            behavior.process_rules("/usr/bin/google-chrome", [b"google-chrome", b"--remote-debugging-port=9222"], []),
        )
        import audit_records
        import decisions
        import hearth_mesh_bridge as bridge
        for reason in (
            brr.BROWSER_DEBUG_FLAG,
            brr.BROWSER_LOAD_EXT_FLAG,
            brr.BROWSER_DISABLE_WEBSEC_FLAG,
            brr.BROWSER_TEMP_PROFILE_FLAG,
            brr.ELECTRON_ASAR_TAMPER,
        ):
            with self.subTest(reason=reason):
                rid = behavior._PROCESS_RULE_IDS[reason]
                self.assertEqual(alert_rules.SIGNALS[reason], rid)
                self.assertIn(rid, audit_records.RULE_GUIDANCE)
                self.assertIn(rid, bridge._EXACT_ALERT_SPECS)
                self.assertNotIn(rid, decisions.MCP_ADVISORIES)
                self.assertNotIn(rid, events._ROUTINE_CHANGE_RULES)

    def test_behavior_launch_evidence_checks_browser_cmdline_and_asar(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proc_dir = Path(td)
            (proc_dir / "fd").mkdir()
            (proc_dir / "cmdline").write_bytes(b"/usr/bin/electron\0--disable-web-security\0")
            fake_asar = "/usr/lib/fake-electron/app.asar"
            (proc_dir / "fd" / "7").symlink_to(fake_asar)
            ident = ("1234", b"5678", "/usr/bin/electron")
            fake_st = os.stat_result((stat.S_IFREG | 0o666, 1, 1, 1, 1000, 1000, 10, 0, 0, 0))
            with patch.object(behavior, "process_identity", return_value=ident), \
                 patch.object(behavior, "process_context", return_value=""), \
                 patch.object(behavior.os, "stat", return_value=os.stat_result(
                     (stat.S_IFDIR | 0o555, 1, 1, 1, os.getuid(), os.getgid(), 0, 0, 0, 0)
                 )), \
                 patch.object(behavior.os, "lstat", side_effect=lambda p: fake_st if p == fake_asar else os.lstat(p)):
                reasons, _ctx = behavior.launch_evidence(str(proc_dir), ident, [])
            self.assertIn(brr.BROWSER_DISABLE_WEBSEC_FLAG, reasons)
            self.assertIn(brr.ELECTRON_ASAR_TAMPER, reasons)


class TestBrowserHardeningAndRuleIds(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.home = Path(td.name)
        self.state = self.home / "state"
        self.state.mkdir(mode=0o700)
        for mod in (events, preferences):
            p = patch.object(mod, "STATE", self.state)
            p.start()
            self.addCleanup(p.stop)
        self.emitted = []
        self.scans = []

    def make_watch(self, **kw) -> browser.Browser:
        def emit(level, subject, msg, *args, **kwargs):
            self.emitted.append((level, subject, msg, args, kwargs))

        return browser.Browser(emit, lambda *a: self.scans.append(a), self.home, report_rule_ids=True, **kw)

    def test_exact_rule_id_contracts_and_notice_classification(self) -> None:
        ext = self.home / ".config/chromium/System Profile/Extensions/extabc123/1"
        ext.mkdir(parents=True)
        manifest = ext / "manifest.json"
        manifest.write_text(json.dumps({
            "permissions": ["cookies", "declarativeNetRequestWithHostAccess"],
            "host_permissions": ["<all_urls>"],
            "declarative_net_request": {
                "rule_resources": [
                    {"id": "r1", "enabled": True, "path": "_locales/en/hidden_block.json"},
                    {"id": "r2", "enabled": True, "path": "data/custom.json"},
                    {"id": "bad1", "enabled": True, "path": "../escape.json"},
                    {"id": "bad2", "enabled": True, "path": "/etc/passwd.json"},
                ],
            },
        }))
        w = self.make_watch()
        list(w.check())
        reviews = [e for e in self.emitted if e[0] == "review"]
        self.assertEqual(len(reviews), 1)
        self.assertEqual(reviews[0][4]["rule_id"], "browser.permissions")
        self.assertEqual(reviews[0][4]["context"]["extension_id"], "extabc123")
        self.assertEqual(len(reviews[0][4]["context"]["permissions_digest"]), 64)
        self.assertEqual(alert_rules.classify("review", reviews[0][2], rule_id="browser.permissions")[:2],
                         ("browser", "browser.permissions"))

        self.emitted.clear()
        self.scans.clear()
        (ext / "worker.cjs").write_text("// cjs worker")
        (ext / "rules.json").write_text("[]")
        (ext / "data").mkdir()
        (ext / "data" / "custom.json").write_text("[]")
        (ext / "_locales" / "en").mkdir(parents=True)
        (ext / "_locales" / "en" / "hidden_block.json").write_text("[]")
        (ext / "_locales" / "en" / "messages.json").write_text("{}")
        list(w.check())
        changes = [e for e in self.emitted if e[0] == "change"]
        self.assertTrue(any(e[4]["rule_id"] == "browser.extension_change" for e in changes))
        self.assertIsNone(events._notice_class("change", changes[0][1], "browser.extension_change"))
        scanned = {Path(s[0]).name for s in self.scans}
        self.assertIn("worker.cjs", scanned)
        self.assertIn("rules.json", scanned)
        self.assertIn("custom.json", scanned)
        self.assertIn("hidden_block.json", scanned)
        self.assertNotIn("messages.json", scanned)

    def test_native_messaging_manifest_flags_risky_targets_and_uses_exact_rule_id(self) -> None:
        host_dir = self.home / ".config/google-chrome/NativeMessagingHosts"
        host_dir.mkdir(parents=True)
        sys_bridge = self.home / "sys_bridges"
        sys_bridge.mkdir()
        sys_policy = self.home / "sys_policies"
        sys_policy.mkdir()
        w = self.make_watch(system_bridge_dirs=(sys_bridge,), system_policy_dirs=(sys_policy,))
        list(w.check())
        self.emitted.clear()

        user_bin = self.home / "user_host"
        user_bin.write_text("#!/bin/sh\n")
        user_bin.chmod(0o755)
        cases = (
            ("tmp.json", {"path": "/tmp/evil_host"}),
            ("shm.json", {"path": "/dev/shm/evil_host"}),
            ("dl.json", {"path": str(self.home / "Downloads/evil_host")}),
            ("interp.json", {"path": "/usr/bin/python3"}),
            ("perl5.json", {"path": "/usr/bin/perl5"}),
            ("ruby3.json", {"path": "/usr/bin/ruby3"}),
            ("php8.json", {"path": "/usr/bin/php8"}),
            ("lua5.json", {"path": "/usr/bin/lua5"}),
            ("missing_home.json", {"path": str(self.home / ".local/bin/missing_host")}),
            ("rel.json", {"path": "relative/host"}),
            ("writable.json", {"path": str(user_bin)}),
        )
        for name, doc in cases:
            (host_dir / name).write_text(json.dumps(doc))
        (sys_bridge / "clean.json").write_text(json.dumps({"path": "/usr/bin/true"}))
        (sys_bridge / "missing_sys.json").write_text(json.dumps({"path": "/usr/bin/nonexistent-hearth-test-host"}))
        (sys_policy / "managed.json").write_text(json.dumps({"ExtensionInstallForcelist": []}))
        list(w.check())

        reviews = {Path(e[1]).name: e for e in self.emitted if e[0] == "review"}
        for name, _ in cases:
            self.assertIn(name, reviews)
            self.assertEqual(reviews[name][4]["rule_id"], "browser.native_messaging")
        self.assertNotIn("missing_sys.json", reviews)
        changes = {Path(e[1]).name: e for e in self.emitted if e[0] == "change"}
        self.assertIn("clean.json", changes)
        self.assertEqual(changes["clean.json"][4]["rule_id"], "browser.native_messaging")
        self.assertEqual(events._notice_class("change", changes["clean.json"][1], "browser.native_messaging"),
                         "change.browser")
        import decisions
        self.assertIn("managed.json", changes)
        self.assertEqual(changes["managed.json"][4]["rule_id"], "browser.policy_change")
        self.assertEqual(events._notice_class("change", changes["managed.json"][1], "browser.policy_change"),
                         "change.browser")
        self.assertTrue(decisions.mcp_restricted("change", "browser.policy_change"))

        # Oversize/malformed bridge JSON counts as a gap without failing the walk.
        (host_dir / "bad.json").write_bytes(b" " * (browser.MAX_BRIDGE_MANIFEST + 1))
        list(w.check())
        self.assertEqual(w.status["state"], "partial")

    def test_expanded_profiles_secure_prefs_and_sensitive_permissions(self) -> None:
        sec_prefs = self.home / ".config/chromium/Default/Secure Preferences"
        sec_prefs.parent.mkdir(parents=True)
        sec_prefs.write_text(json.dumps({"extensions": {"settings": {"sideload1": {"location": 4}}}}))
        for rel in browser.FIREFOX_DIRECT:
            p = self.home / rel / "abc.default/extensions/ext1.xpi"
            p.parent.mkdir(parents=True)
            p.write_bytes(b"xpi")
            nh = self.home / rel / "native-messaging-hosts/h.json"
            nh.parent.mkdir(parents=True)
            nh.write_text("{}")
        w = self.make_watch()
        list(w.check())
        reviews = [e for e in self.emitted if e[0] == "review"]
        self.assertTrue(any(e[4]["rule_id"] == "browser.extension_review" and "Secure Preferences" in str(e[1])
                            for e in reviews))
        scanned_strs = {str(s[0]) for s in self.scans}
        for rel in browser.FIREFOX_DIRECT:
            self.assertTrue(any(rel in s and s.endswith("ext1.xpi") for s in scanned_strs), rel)
            self.assertTrue(any(rel in s and s.endswith("h.json") for s in scanned_strs), rel)
        for perm in (
            "webRequest", "declarativeNetRequest", "declarativeNetRequestWithHostAccess",
            "clipboardWrite", "tabCapture", "desktopCapture", "offscreen",
            "browsingData", "identity", "downloads", "sessions",
        ):
            with self.subTest(perm=perm):
                self.assertTrue(browser.wide_permissions(json.dumps({
                    "permissions": [perm], "host_permissions": ["<all_urls>"],
                })))
        for expected_chr in (
            ".config/opera",
            ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser",
            ".var/app/com.microsoft.Edge/config/microsoft-edge",
            ".var/app/com.vivaldi.Vivaldi/config/vivaldi",
            "snap/brave/common/.config/BraveSoftware/Brave-Browser",
        ):
            self.assertIn(expected_chr, browser.CHROMIUM)


if __name__ == "__main__":
    unittest.main()
