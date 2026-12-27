#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""All changes confined to temporary data. No sudo, installer entry point, real bus or GUI."""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import events
import guard
import installer
import ledger
import notify
import package
import vault


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.uid = os.getuid()

    def swap(self, obj, key, value):
        p = patch.object(obj, key, value)
        p.start()
        self.addCleanup(p.stop)


class Packaging(Fixture):
    def test_desktop_requires_gtk_svg_loader(self):
        # The installed window loads its SVG icon before it can show a warning.
        self.assertIn("librsvg2-common", package.DEPENDENCIES)
        self.assertIn(b"librsvg2-common", package.CONTROL)

    def test_archive_content_and_digest(self):
        # Exercise this checkout, without replacing the signed release artifact.
        self.swap(package, "PACKAGE", self.root/"fixture.deb")
        package.build(package.PACKAGE)
        blob = package.PACKAGE.read_bytes()
        self.assertEqual(installer.trusted_package(guard.sha(blob)), blob)
        package.build(package.PACKAGE)
        self.assertEqual(package.PACKAGE.read_bytes(), blob)
        with self.assertRaises(ValueError):
            installer.trusted_package("a"*64)
        for invalid in (blob[:-20], blob+b"unexpected", blob.replace(b"control.tar.xz",b"outside.tar.xz")):
            with self.assertRaises(ValueError):
                package.validate(invalid)

    def test_package_budget_is_separate_from_file_budget(self):
        self.assertEqual(guard.MAX, 4 * 1024**2)
        self.assertEqual(package.MAX_PACKAGE_BYTES, 12 * 1024**2)
        self.swap(package, "PACKAGE", self.root / "oversize.deb")
        with package.PACKAGE.open("wb") as out:
            out.truncate(package.MAX_PACKAGE_BYTES + 1)
        with patch.object(guard, "sha", side_effect=AssertionError("read oversized file")), \
                self.assertRaisesRegex(ValueError, "size"):
            installer.trusted_package("a" * 64)

    def test_no_scripts_or_path_escape(self):
        for key in ("postinst", "../control", "/control", "control"):
            blob = io.BytesIO()
            with tarfile.open(fileobj=blob, mode="w:xz") as tf:
                item = tarfile.TarInfo(key)
                item.mode = 0o4755 if key == "control" else 0o644
                tf.addfile(item, io.BytesIO())
            with self.assertRaises(ValueError):
                package.validate_tar(blob.getvalue(), {"control":b""}, {})

    def test_staging_aborts_before_dpkg(self):
        calls = []
        def mock(program, *args, **kw):
            calls.append(program)
            if program == "mktemp":
                return "/run/hearthav-install.abcdefgh12"
            if program == "tee":
                self.assertEqual(kw["data"], b"test")
            return "wrong digest"
        with patch.object(installer, "admin", mock), patch.object(subprocess, "run", side_effect=AssertionError):
            with self.assertRaises(ValueError):
                installer.staged_install(b"test")
        self.assertEqual(calls, ["mktemp","tee","sha256sum","unlink","rmdir"])

    def test_staging_rejects_unknown_path(self):
        with patch.object(installer, "admin", return_value="/tmp/example") as admin:
            with self.assertRaises(ValueError):
                installer.staged_install(b"test")
            admin.assert_called_once()

    def test_user_and_service_names(self):
        def user(name="alex", uid=1001, home="/home/alex"):
            return SimpleNamespace(pw_uid=uid, pw_name=name, pw_dir=home)
        self.assertEqual(installer.account(user())[1], "hearthav-monitor@alex.service")
        for bad in (user(uid=0), user("root",0,"/root"), user(home="/home/another"),
                    user("a/b", home="/home/a/b"), user("-option", home="/home/-option")):
            with self.assertRaises(ValueError):
                installer.account(bad)

    def test_guard_account(self):
        account = SimpleNamespace(pw_uid=985, pw_gid=984, pw_gecos="HearthAV integrity service",
                                  pw_dir="/nonexistent", pw_shell="/usr/sbin/nologin")
        group = SimpleNamespace(gr_gid=984, gr_mem=[])
        with patch.object(installer.pwd, "getpwnam", return_value=account), \
                patch.object(installer.grp, "getgrnam", return_value=group), \
                patch.object(os, "getgrouplist", return_value=[984]) as groups:
            installer.guard_identity(allow_missing=False)
            groups.return_value = [984, 27]
            with self.assertRaises(ValueError):
                installer.guard_identity(allow_missing=True)
            groups.return_value = [984]
            account.pw_shell = "/bin/bash"
            with self.assertRaises(ValueError):
                installer.guard_identity(allow_missing=True)
        with patch.object(installer.pwd, "getpwnam", side_effect=KeyError), \
                patch.object(installer.grp, "getgrnam", side_effect=KeyError):
            installer.guard_identity(allow_missing=True)
            with self.assertRaises(ValueError):
                installer.guard_identity(allow_missing=False)

    def test_installed_guard_identity_is_verified(self):
        unit = (ROOT/"system/hearthav-guard.service").read_text()
        self.assertIn("User="+installer.IDENTITY, unit.splitlines())
        data = package.files()[0]
        self.assertIn(guard.SYSUSERS, json.loads(data[guard.MANIFEST])["sha256"])
        self.assertIn("u "+installer.IDENTITY+' - "HearthAV integrity service" /nonexistent /usr/sbin/nologin',
                      data[guard.SYSUSERS].decode().splitlines())

    def test_shadow_command_refused(self):
        folder = self.root/".local/bin"
        folder.mkdir(parents=True)
        (folder/"hearthav").symlink_to("/other")
        with self.assertRaises(ValueError):
            installer.legacy_layout(self.root)

    def test_service_override_preflight(self):
        with patch.object(installer, "run", return_value="LoadState=loaded\nDropInPaths=/override\n"
                          "FragmentPath=/lib/systemd/system/hearthav-guard.service\nNeedDaemonReload=no"):
            with self.assertRaises(ValueError):
                installer.check_units("hearthav-monitor@alex.service")

    def test_services_unprivileged(self):
        for role in ("guard","monitor@"):
            unit = (ROOT/"system"/("hearthav-"+role+".service")).read_text()
            lines = unit.splitlines()
            for flag in ("NoNewPrivileges=yes", "CapabilityBoundingSet=", "PrivateTmp=yes",
                         "ProtectSystem=strict", "WantedBy=multi-user.target"):
                self.assertIn(flag, lines)
            if role == "guard":
                self.assertIn("RestrictAddressFamilies=AF_UNIX", lines)
            else:
                self.assertIn("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", lines)
                self.assertIn("IPAddressDeny=any", lines)
                self.assertIn("IPAddressAllow=localhost", lines)
            self.assertNotIn("User=root", unit)
        self.assertIn("DynamicUser=yes",(ROOT/"system/hearthav-guard.service").read_text())
        self.assertIn("User=%i",(ROOT/"system/hearthav-monitor@.service").read_text())

    def test_polkit_policy_and_python_versions(self):
        import xml.etree.ElementTree as ET
        policy = ROOT / "system/org.hearthav.control.policy"
        self.assertTrue(policy.is_file())
        tree = ET.parse(policy)
        action = tree.find(".//action[@id='org.hearthav.control']")
        self.assertIsNotNone(action)
        self.assertEqual(action.findtext("defaults/allow_any"), "no")
        self.assertEqual(action.findtext("defaults/allow_inactive"), "no")
        self.assertEqual(action.findtext("defaults/allow_active"), "auth_admin")
        ann = {el.attrib["key"]: el.text for el in action.findall("annotate")}
        self.assertEqual(ann["org.freedesktop.policykit.exec.path"], "/usr/bin/hearth-ctl")
        self.assertEqual(ann["org.freedesktop.policykit.exec.allow_gui"], "false")
        self.assertEqual(package.MIN_PYTHON, (3, 10))
        self.assertEqual(package.python_bounds((3, 14, 0)), ("3.14", "3.15"))

    def test_symlinked_home_allowed_but_state_symlinks_rejected(self):
        import scanner
        real_home = self.root / "var/home/alice"
        real_home.mkdir(parents=True)
        link_home_root = self.root / "home"
        link_home_root.symlink_to(self.root / "var/home")
        home = link_home_root / "alice"
        state = home / ".local/state/hearthav"
        with patch.object(scanner, "HOME", home), patch.object(events, "STATE", state):
            events.prepare()
            self.assertTrue(state.is_dir())
            # Replacing a component inside HOME/.local/state with a symlink must fail!
            target = self.root / "escape"
            target.mkdir(mode=0o700)
            import shutil
            shutil.rmtree(state)
            state.symlink_to(target)
            with self.assertRaises(RuntimeError):
                events.prepare()
            state.unlink()
            # Replacing an intermediate component inside HOME (.local/state) with a symlink must also fail!
            shutil.rmtree(state.parent)
            state.parent.symlink_to(target)
            with self.assertRaises(RuntimeError):
                events.prepare()


class Integrity(Fixture):
    def setUp(self):
        super().setUp()
        package.stage(self.root)
        self.entry = self.root/guard.LIB/"scanner.py"

    def check(self):
        return guard.verify(self.root,self.uid)["ok"]

    def test_tree_contents_and_mode(self):
        self.assertTrue(self.check())
        self.assertFalse(guard.verify(self.root, self.uid+1)["ok"])
        self.entry.chmod(0o664)
        self.assertFalse(self.check())
        self.entry.chmod(0o644)
        self.entry.write_text("changed")
        self.assertFalse(self.check())
        self.entry.unlink()
        self.assertFalse(self.check())
        os.mkfifo(self.entry)
        self.assertFalse(self.check())

    def test_manifest_damage(self):
        (self.root/guard.MANIFEST).write_text("{}")
        self.assertFalse(self.check())

    def test_extra_import_or_hardlink(self):
        extra = self.entry.with_name("unexpected.py")
        extra.touch()
        self.assertFalse(self.check())
        extra.unlink()
        os.link(self.entry,self.root/"alias")
        self.assertFalse(self.check())

    def test_path_substitution(self):
        parent = self.entry.parent
        parent.rename(self.root/"elsewhere")
        parent.symlink_to(self.root/"elsewhere")
        self.assertFalse(self.check())

    def test_critical_and_recovery(self):
        current = {"entries":{},"gaps":[]}
        original = guard.verify(self.root,self.uid)
        with patch.object(guard,"report") as report:
            prev, _ = guard.advance({},original,[],current,1)
            self.entry.write_text("damage")
            damaged = guard.verify(self.root,self.uid)
            prev, public = guard.advance(prev,damaged,[],current,2)
            self.assertIn("package_integrity",public["problems"])
            self.assertEqual(report.call_args.args,(2,"integrity_alarm"))
            prev, public = guard.advance(prev,original,[],current,3)
            self.assertTrue(public["healthy"])
            self.assertEqual(public["last_incident"]["time"],2)
            _, public = guard.advance(prev,{**original,"manifest":"other"},[],current,4)
            self.assertIn("manifest_drift",public["problems"])

    def test_startup_snapshot(self):
        conf = self.root/"etc/cron.d"
        conf.mkdir(parents=True)
        (conf/"file").write_text("private text")
        (conf/"link").symlink_to(self.root)
        before = guard.snapshot(self.root)
        self.assertNotIn("private text",str(before))
        self.assertEqual(len(before["entries"]),3)
        (conf/"file").write_text("new text")
        self.assertNotEqual(before,guard.snapshot(self.root))

    def test_services_and_age(self):
        self.assertTrue(guard.definitions(self.root))
        daily = self.root/"daily.cvd"
        daily.write_text("test")
        self.assertEqual(guard.definitions(self.root), ["main_database_missing","bytecode_database_missing"])
        (self.root/"main.cvd").write_text("test")
        (self.root/"bytecode.cld").write_text("test")
        self.assertFalse(guard.definitions(self.root))
        os.utime(daily,(1234,1234))
        self.assertTrue(guard.definitions(self.root))
        unit = "hearthav-monitor@alice.service"
        self.swap(guard, "WANTS", self.root)
        def show(args, **kw):
            name = args[-1].replace("@alice", "@")
            return SimpleNamespace(stdout="ActiveState=active\nUnitFileState=enabled\n"
                                   "FragmentPath=/usr/lib/systemd/system/"+name+"\n")
        with patch.object(subprocess, "run", side_effect=show):
            self.assertIn("no_boot_scanner", guard.units())
            (self.root/unit).touch()
            self.assertEqual(guard.units(),[])
        with patch.object(subprocess, "run", return_value=SimpleNamespace(
                stdout="ActiveState=activating\nSubState=auto-restart\nDropInPaths=/unexpected")):
            issues = guard.units()
            for kind in ("monitor_inactive","guard_override","updates_not_enabled"):
                self.assertIn(kind,issues)

    def test_startup_status(self):
        self.assertEqual(guard.readiness({"healthy": True, "unit_checks_pending": True}), "pending")
        self.assertEqual(guard.readiness({"healthy": True}), "pending")
        self.assertEqual(guard.readiness({"healthy": False, "unit_checks_pending": True}), "alert")
        self.assertEqual(guard.readiness({"healthy": True, "unit_checks_pending": False}), "ready")

    def test_stale_guard(self):
        self.swap(guard, "RUNTIME", self.root/"health.json")
        self.assertFalse(guard.health()["healthy"])
        guard.atomic(guard.RUNTIME, {"healthy":True,"checked_at":10}, 0o644)
        self.assertFalse(guard.health()["healthy"])


class Activity(Fixture):
    def setUp(self):
        super().setUp()
        self.state = self.root/"state"
        for mod in (audit, events, notify, vault):
            self.swap(mod, "STATE", self.state)
        self.swap(vault, "HOME", self.root)
        self.swap(vault, "VAULT", self.state/"quarantine")
        self.log = events.Log()
        self.addCleanup(self.log.close)
        self.finding = ("review", self.root/"private.name", "private reason", "d"*64)
        self.log.emit(*self.finding)

    def test_security_and_activity_read_only(self):
        self.assertTrue(audit.invoke("hearthav_security",{})["activity"]["valid"])
        page = audit.invoke("hearthav_activity",{"limit":1})
        self.assertTrue(page["has_more"])
        page = audit.invoke("hearthav_activity",{"after_id":page["next_after_id"]})
        self.assertEqual(page["activity"][0]["action"],"detection")
        self.assertNotIn("private",json.dumps(page))
        with self.assertRaises(audit.AuditError):
            audit.invoke("hearthav_security", {"path":"/"})
        with patch.object(audit,"STATE",self.root/"missing"):
            self.assertFalse(audit.invoke("hearthav_security",{})["activity"]["valid"])

    def test_approval_edit_cannot_silence(self):
        with self.log.db:
            self.log.db.execute("INSERT INTO approvals(key,event_id,marked,actor) SELECT safety_key,1,0,'cli' FROM events")
        self.assertFalse(self.log.integrity()["valid"])
        self.assertTrue(self.log.emit(*self.finding))
        self.assertTrue(self.log.recent())
        self.assertGreater(audit.invoke("hearthav_summary",{})["total"],0)

    def test_evidence_changed_or_deleted(self):
        with self.log.db:
            self.log.db.execute("UPDATE events SET reason='different'")
        self.assertEqual(self.log.integrity()["issue"],"evidence_mismatch")
        with self.log.db:
            self.log.db.execute("DELETE FROM events")
        self.assertEqual(self.log.integrity()["issue"],"evidence_missing")

    def test_chain_break_prevents_decisions(self):
        decision = audit.invoke("hearthav_get_event",{"id":1})["decision"]
        with self.log.db:
            self.log.db.execute("UPDATE activity SET action='changed' WHERE seq=1")
        self.assertFalse(self.log.integrity()["valid"])
        with self.assertRaises(ValueError):
            self.log.decide(1,decision["review_token"],True)

    def test_retention(self):
        with patch.object(ledger, "RETENTION", 50):
            for _ in range(100):
                self.log.record("scan_started","manual")
        self.assertTrue(self.log.integrity()["valid"])
        self.assertTrue(audit.invoke("hearthav_activity",{})["history_gap"])

    def test_vault_tamper(self):
        path = self.root/"document"
        path.write_bytes(b"example")
        key = vault.isolate(path,guard.sha(b"example"))
        meta = vault.VAULT/key/"info.json"
        info = json.loads(meta.read_text())
        meta.write_text(json.dumps({**info,"mode":0o777}))
        with self.assertRaises(ValueError):
            vault.restore(key)
        self.assertFalse(path.exists())
        self.assertTrue(self.log.integrity()["valid"])
        self.assertEqual(audit.invoke("hearthav_activity",{})["activity"][-1]["action"],"restore_failed")

    def test_relay_retry_and_prior_incident(self):
        cursor = {}
        health = {"healthy":True,"checked_at":2000,"last_incident":{"time":1500}}
        status = {"pid":10,"updated":2000,"started":1950,"phase":"Loading signatures","audit":{"valid":True}}
        with patch.object(notify, "send", return_value=False) as send:
            notify.alarms(cursor,health,status,2000)
            self.assertTrue(send.call_args.args[0])
            self.assertEqual(send.call_args.args[1], "Earlier protection failure")
            self.assertNotIn("incident",cursor)
        with patch.object(notify, "send", return_value=True) as send:
            notify.alarms(cursor,health,status,2001)
            notify.alarms(cursor,health,status,2002)
            self.assertEqual(send.call_count,1)
            notify.alarms(cursor,{},status,2003)
            notify.alarms(cursor,{},status,2004)
            self.assertEqual(send.call_count,2)
            self.assertTrue(send.call_args.args[0])
            notify.alarms(cursor,{},status,3000)
            self.assertEqual(send.call_count,3)

    def test_relay_match_no_details(self):
        cursor = {}
        self.log.emit("match",self.root/"private","private reason","d"*64)
        with patch.object(notify,"send",return_value=True) as send:
            notify.findings(cursor)
            notify.findings(cursor)
            send.assert_called_once()
            self.assertTrue(send.call_args.args[0])
            self.assertNotIn("private",str(send.call_args))
            self.assertEqual(cursor["event_id"],2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
