# SPDX-License-Identifier: GPL-2.0-only
"""Inert, unprivileged release, admission and account fixtures."""
import copy
import errno
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import generation as gen
import guard
import managed

A, B = "a"*64, "b"*64
ACCOUNTS = {1000: "alex", 59999: "sam"}
USERS = ("root:x:0:0::/root:/bin/bash\nsvc:x:500:500::/var:/usr/sbin/nologin\n"
         "sam:x:59999:59999::/home/sam:/bin/sh\nalex:x:1000:1000::/home/alex:/bin/sh\n")
IMAGE = dict(package="demo", path="/usr/bin/editor", sha256=A, scope="documents")
POLICY = dict(format="hearth-policy-v1", distribution="test-1", kernel="fixture", firewall=guard.sha(b"strict\n"),
              configuration={}, listeners=[], readers=[dict(package="bash", path="/usr/bin/bash", sha256=B)],
              accounts=[dict(uid=uid, name=name, grants=[IMAGE]) for uid, name in ACCOUNTS.items()])


class Bundle(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root/"src"
        self.source.mkdir()
        self.store = self.root/"store"
        self.store.mkdir()
        self.keys = {"minimum": 1}
        for role in ("release", "emergency"):
            key = self.root/role
            gen.openssl("genpkey", "-algorithm", "ED25519", "-out", key)
            public = gen.openssl("pkey", "-in", key, "-pubout", "-outform", "DER")
            self.keys[role] = public[12:].hex()
        self.keys["release"] = [self.keys["release"]]
        for name in gen.PAYLOAD:
            (self.source/name).write_bytes(gen.encode(POLICY) if name == "policy.json" else name.encode())
        self.record = dict(format="hearth-managed-v1", serial=3, issued=100, expires=200,
                           key=self.keys["release"][0], files={k: guard.sha((self.source/k).read_bytes())
                                                               for k in gen.PAYLOAD}, desktop=B, core=A)
        self.issue()

    def signature(self, payload, role):
        message = self.root/"message"
        message.write_bytes(payload)
        return gen.openssl("pkeyutl", "-sign", "-inkey", self.root/role, "-in", message, "-rawin")

    def issue(self):
        raw = gen.encode(self.record)
        (self.source/"manifest.json").write_bytes(raw)
        (self.source/"manifest.sig").write_bytes(self.signature(raw, "release"))

    def stage(self):
        return gen.stage(self.source, self.store, self.keys, 105)

    def test_verify_the_staged_copy_and_keep_previous_on_failure(self):
        identity, data = self.stage()
        self.assertEqual(data, self.record)
        self.assertEqual(self.stage(), (identity, data))
        (self.source/"core.deb").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "Changed payload"):
            self.stage()
        self.assertEqual(list(self.store.iterdir()), [self.store/identity])
        gen.manifest(self.store/identity, self.keys, 199)
        (self.store/identity/"desktop.deb").write_bytes(b"wrong")
        with self.assertRaises(ValueError):
            gen.manifest(self.store/identity, self.keys, 199)

    def test_invalid_inventory_and_bad_links(self):
        extra = self.source/"extra"
        extra.touch()
        with self.assertRaises(ValueError):
            self.stage()
        extra.unlink()
        for kind in ("symlink", "hardlink", "pipe"):
            dest = self.source/"recovery.iso"
            dest.unlink()
            if kind == "symlink":
                dest.symlink_to(self.source/"policy.json")
            elif kind == "hardlink":
                dest.hardlink_to(self.source/"policy.json")
            else:
                os.mkfifo(dest)
            with self.assertRaises(ValueError):
                self.stage()
        self.assertFalse(list(self.store.iterdir()))

    def test_low_space_during_staging_preserves_recovery_copy(self):
        identity, data = self.stage()
        with patch.object(gen.shutil, "disk_usage", side_effect=[
                SimpleNamespace(free=gen.RESERVE+1024), SimpleNamespace(free=gen.RESERVE)]):
            with self.assertRaisesRegex(ValueError, "free for recovery"):
                self.stage()
        self.assertEqual(list(self.store.iterdir()), [self.store/identity])
        self.assertEqual(gen.manifest(self.store/identity, self.keys, 105), (identity, data))

    def test_expiry_floor_unknown_key_bad_signature_and_schema(self):
        for keys, at in ((self.keys, 99), (self.keys, 200), (dict(self.keys, minimum=4), 110),
                         (dict(self.keys, release=[B]), 110)):
            with self.assertRaises(ValueError):
                gen.manifest(self.source, keys, at)
        with self.assertRaises(ValueError):
            gen.verify_signature(gen.PUBLIC_PREFIX+bytes(32), b"message", bytes(64))
        (self.source/"manifest.sig").write_bytes(bytes(64))
        with self.assertRaises(ValueError):
            self.stage()
        self.record["serial"] = True
        self.issue()
        with self.assertRaises(ValueError):
            self.stage()
        with self.assertRaises(ValueError):
            gen.decode(b'{"x":1,"x":1}\n', ("x",))

    def test_separate_emergency_approval_and_no_counter_reset(self):
        old = gen.transition(None, A, {"serial": 2}, self.keys, 105)
        active = gen.transition(old, B, self.record, self.keys, 105)
        self.assertEqual(active, dict(active=B, high=3, previous=A, epoch=2))
        raw = gen.encode({"format": "hearth-rollback-v1", "from": B, "to": A, "epoch": 2,
                          "issued": 101, "expires": 150})
        approval = (raw, self.signature(raw, "emergency"))
        for permit, at in ((None, 105), ((raw, self.signature(raw, "release")), 105),
                           (approval, 100), (approval, 150)):
            with self.assertRaises(ValueError):
                gen.transition(active, A, {"serial": 2}, self.keys, at, permit)
        restored = gen.transition(active, A, {"serial": 2}, self.keys, 105, approval)
        self.assertEqual(restored, dict(active=A, previous=B, high=3, epoch=3))
        for record in (restored, dict(active, epoch=4), dict(active, previous="f"*64)):
            with self.assertRaises(ValueError):
                gen.transition(record, A, {"serial": 2}, self.keys, 105, approval)
        with self.assertRaises(ValueError):
            gen.transition(restored, B, self.record, self.keys, 105)

    def test_interrupted_checkpoint_never_replaces_prior_record(self):
        with patch.object(gen, "STATE", self.store):
            gen.commit({"active": A, "previous": None, "epoch": 1, "high": 5})
            with patch.object(gen.os, "replace", side_effect=OSError("disk full")), self.assertRaises(OSError):
                gen.commit({"active": B, "previous": A, "epoch": 2, "high": 6})
            self.assertEqual(json.loads((self.store/"checkpoint").read_bytes())["active"], A)


class Rosters(unittest.TestCase):
    def test_all_interactive_accounts_and_limits(self):
        self.assertEqual(guard.desktop_accounts(USERS), ACCOUNTS)
        for row in ("alex:x:1200:0::/home/alex:/bin/sh", "ali:x:1000:0::/home/ali:/bin/sh",
                    "low:x:501:0::/home/low:/bin/sh", "hi:x:60000:0::/home/hi:/bin/sh",
                    "ali:x:2010:0::/mnt/ali:/bin/bash", "invalid"):
            with self.assertRaises(ValueError):
                guard.desktop_accounts(USERS+row)
        users = [f"u{i}:x:{1000+i}:20::/home/u{i}:/bin/sh\n" for i in range(65)]
        self.assertEqual(len(guard.desktop_accounts("".join(users[:-1]))), 64)
        with self.assertRaises(ValueError):
            guard.desktop_accounts("".join(users))

    def test_signed_policy_requires_each_account_and_exact_image(self):
        doc = managed.policy(gen.encode(POLICY), ACCOUNTS)
        generated = managed.configuration(doc, ACCOUNTS, A)
        self.assertEqual(generated["enroll"], b"1000 59999\n")
        self.assertEqual(generated["managed"], (A+"\n").encode())
        self.assertEqual(generated["readers"], b"/usr/bin/bash\n")
        self.assertEqual(generated["grants-59999"], b"documents /usr/bin/editor\n")
        self.assertEqual(len(managed.unit_names(ACCOUNTS)), 4)
        for changes in ({"name": "new"}, {"uid": 1000}, {"grants": []}, {"grants": [IMAGE]*17},
                        {"grants": [IMAGE, IMAGE]}, {"grants": [dict(IMAGE, path="/usr/bin/../bin/editor")]},
                        {"grants": [dict(IMAGE, path="/usr/bin/python3")]}, {"grants": [dict(IMAGE, scope="all")]}):
            doc = copy.deepcopy(POLICY)
            doc["accounts"][1].update(changes)
            with self.assertRaises(ValueError):
                managed.policy(gen.encode(doc), ACCOUNTS)
        for changes in (dict(readers=[]), dict(readers=[IMAGE]), dict(listeners=["tcp/70000"]),
                        dict(configuration={"scan": "on-demand\n"}), dict(configuration={"../evil": "x\n"})):
            with self.assertRaises(ValueError):
                managed.policy(gen.encode(dict(POLICY, **changes)), ACCOUNTS)

    def test_wall_and_gate_are_explicit_and_bound_to_the_reviewed_generation(self):
        pins = "eth0 192.0.2.1 02:00:00:00:00:02\neth0 2001:db8::1 02:00:00:00:00:03\n"
        gate = "1000 shadow /home/alex/Downloads\n59999 enforce /home/sam/Incoming files\n"
        config = {"gate": gate, "wall": "strict\n", "wall-neighbors": pins}
        doc = managed.policy(gen.encode(dict(POLICY, configuration=config)), ACCOUNTS)
        generated = managed.configuration(doc, ACCOUNTS, A)
        for name, text in config.items():
            self.assertEqual(generated[name], text.encode("ascii"))
        for changed in ({"wall": "yes\n"}, {"wall": "off\n"}, {"wall-neighbors": pins+pins},
                        {"wall-neighbors": pins.replace("02:", "03:")},
                        {"wall-neighbors": pins.replace("eth0", "lo")},
                        {"wall-neighbors": pins.replace("192.0.2.1", "::ffff:192.0.2.1")},
                        {"gate": gate+gate}, {"gate": gate+"1000 enforce /home/alex/Other\n"},
                        {"gate": "1000 shadow /home/sam/Downloads\n"}, {"gate": "1000 shadow /home/alex/../sam\n"},
                        {"gate": "1000 enforce /home/alex\n"}, {"gate": "0 shadow /home/alex/Downloads\n"},
                        {"gate": "1001 enforce /home/another/Downloads\n"},
                        {"gate": "".join(f"1000 shadow /home/alex/{n}\n" for n in range(65))}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                managed.policy(gen.encode(dict(POLICY, configuration=config | changed)), ACCOUNTS)

    def test_discover_required_readers_and_refuse_uncertain_login_shells(self):
        files = [Path("/usr/bin")/n for n in ("node", "nodejs", "bash", "python3.12", "perl", "editor")]
        def resolve(path, *, strict):
            self.assertTrue(strict)
            return Path({"/bin/sh": "/usr/bin/dash", "/usr/bin/nodejs": "/usr/bin/node",
                         "/usr/bin/python3": "/usr/bin/python3.12"}.get(str(path), path))
        shell = SimpleNamespace(pw_shell="/usr/bin/bash")
        with patch.object(managed, "local_accounts", return_value=ACCOUNTS), \
                patch.object(managed.pwd, "getpwuid", return_value=shell), \
                patch.object(Path, "iterdir", return_value=files), patch.object(Path, "resolve", resolve):
            found = managed.required_readers()
            self.assertEqual(found, ["/usr/bin/"+n for n in ("bash", "dash", "node", "perl", "python3.12")])
            with self.assertRaisesRegex(ValueError, "python3.12"):
                managed.validate_readers(POLICY, found)
            for name in ("/usr/bin/custom", "/home/alex/bash", "bash", "/usr/bin/../bin/bash"):
                shell.pw_shell = name
                with self.assertRaises(ValueError):
                    managed.required_readers()
        readers = [dict(package="example", path=path, sha256=A) for path in found]
        for extra in ("ruby3.2", "php8.2", "fish"):
            readers.append(dict(package="example", path="/usr/bin/"+extra, sha256=A))
        doc = managed.policy(gen.encode(dict(POLICY, readers=readers)), ACCOUNTS)
        managed.validate_readers(doc, found)
        with self.assertRaises(ValueError):
            managed.policy(gen.encode(dict(POLICY, readers=readers+[dict(readers[0], path="/usr/bin/zsh")])), ACCOUNTS)
        for item in readers:
            with self.assertRaises(ValueError):
                managed.check_image_fields(dict(item, scope="documents"), False)

    def test_multiple_links_allowed_only_for_restricted_interpreter_checks(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"perl"
            path.write_bytes(b"fixture")
            (Path(folder)/"alias").hardlink_to(path)
            self.assertEqual(gen.transfer(path, 8, denied_reader=True), guard.sha(b"fixture"))
            with self.assertRaises(ValueError):
                gen.transfer(path, 8)
            with (Path(folder)/"copy").open("wb") as dest, self.assertRaises(ValueError):
                gen.transfer(path, 8, dest, denied_reader=True)

    def test_managed_reader_needs_both_manifests_even_if_marker_disappears(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(guard, "MANAGED", Path(tmp)/"missing"), \
                patch.object(guard, "WANTS", Path(tmp)), patch.object(guard, "LSM", False), \
                patch.object(guard, "verify", return_value={"ok": True}) as desktop, \
                patch.object(guard, "verify_core", return_value={"failures": [], "unified": True}) as core:
            self.assertIsNone(guard.reader_launcher())
            (Path(tmp)/"hearth-managed.service").touch()
            self.assertEqual(guard.reader_launcher(), guard.UNIFIED_DESK)
            guard.verify_reader(guard.reader_launcher())
            with self.assertRaises(ValueError):
                guard.verify_reader(guard.DESK)
            desktop.return_value["ok"] = False
            with self.assertRaises(ValueError):
                guard.verify_reader(guard.reader_launcher())
            desktop.return_value["ok"] = True
            core.return_value["failures"] = ["changed"]
            with self.assertRaises(ValueError):
                guard.verify_reader(guard.reader_launcher())

    def test_last_scanner_is_checked_and_a_missing_instance_is_a_gap(self):
        accounts = {1000+i: "user"+str(i) for i in range(64)}
        with tempfile.TemporaryDirectory() as tmp, patch.object(guard, "WANTS", Path(tmp)), \
                patch.object(guard, "managed_roster", return_value=accounts):
            units = sorted(managed.unit_names(accounts)[:64])
            for name in units+["hearthd.service"]:
                (Path(tmp)/name).touch()
            def show(args, **kwargs):
                unit = args[-1]
                template = unit
                user = "hearthd"
                if "@" in unit:
                    user = unit.split("@")[1][:-8]
                    template = "hearthav-monitor@.service"
                text = ("ActiveState=active\nUnitFileState=enabled\nNotifyAccess=main\nWatchdogUSec=60s\n"
                        "DynamicUser=no\nUser="+user+"\nFragmentPath=/usr/lib/systemd/system/"+template+
                        "\nType="+("notify" if user == "hearthd" else "simple")+"\nStatusText=ok\n")
                return subprocess.CompletedProcess(args, 0, text)
            with patch.object(guard.subprocess, "run", side_effect=show):
                observed = {}
                self.assertEqual(guard.units(observed, runtime=Path(tmp)), [])
                self.assertEqual(set(observed), set(units))
                (Path(tmp)/units[-1]).unlink()
                self.assertIn("managed_roster_mismatch", guard.units(runtime=Path(tmp)))

    def test_an_unconfirmed_account_does_not_advance_or_erase_either_pin(self):
        units = managed.unit_names(ACCOUNTS)[:2]
        reports = {unit: f"HAV2 10 4 1 {head} 0 {A} 123 {int(time.time())} {A} ready" for unit, head in zip(units, (A, B))}
        errors = []
        pins = guard.monitor_anchors({}, reports, errors, True, 12, True)
        self.assertFalse(errors)
        self.assertEqual(len(pins), 2)
        previous = {"audit_anchors": pins}
        reports[units[0]] = f"HAV2 12 5 2 {B} 1 {A} 123 {int(time.time())} {A} ready"
        reports[units[1]] = f"HAV2 12 5 2 {A} 1 {A} 123 {int(time.time())} {A} ready"
        self.assertEqual(guard.monitor_anchors(previous, reports, errors, True, 13, True), pins)
        self.assertIn("checkpoint_unconfirmed", errors)
        errors.clear()
        del reports[units[1]]
        self.assertEqual(guard.monitor_anchors(previous, reports, errors, True, 13, True), pins)
        self.assertIn("monitor_identity_changed", errors)
        errors.clear()
        legacy = {"audit_anchor": pins[guard.sha(units[0].encode())]}
        self.assertEqual(len(guard.monitor_anchors(legacy, reports, errors, True, 13, False)), 1)
        self.assertFalse(errors)

    def test_missing_marker_with_enabled_service_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(guard, "MANAGED", Path(tmp)/"missing"), \
                patch.object(guard, "WANTS", Path(tmp)):
            self.assertIsNone(guard.managed_generation())
            (Path(tmp)/"hearth-managed.service").touch()
            with self.assertRaises(ValueError):
                guard.managed_generation()

    def test_no_ready_label_for_incomplete_status(self):
        net = dict(mode="lsm", profile="strict", file_policy=True, pending=False, partial=False, control=True)
        state = dict(active=True, engine="test", unified=net, db_time=time.time(),
                     scanner_state="ready", audit={"valid": True})
        with patch.object(guard, "managed_generation", return_value=A), \
                patch.object(guard, "managed_roster", return_value={os.getuid(): "alex"}), \
                patch.object(guard, "health", return_value=dict(healthy=True, unit_checks_pending=False)) as health, \
                patch.object(guard, "managed_lease", return_value=True) as lease:
            self.assertEqual(guard.managed_status(state), "ready")
            for change in (dict(db_time=0), dict(audit=None), dict(scanner_state=None), dict(coverage_errors=2),
                           dict(browser={"state": "partial"}), dict(xdg_changed=True), dict(scanner_state="queue")):
                self.assertEqual(guard.managed_status(state | change), "unavailable")
            for change in (dict(mode="cgroup"), dict(partial=True), dict(file_policy=False), dict(pending=True),
                           dict(profile="balanced"), dict(control=False), dict(zones_unavailable=True),
                           dict(gate={"configured": True, "healthy": True, "active": False}),
                           dict(wall={"configured": True, "healthy": False, "active": True})):
                self.assertEqual(guard.managed_status(dict(state, unified=net | change)), "unavailable")
            both = dict(net, gate=dict(configured=False, active=False, healthy=False),
                        wall=dict(configured=True, active=True, healthy=True))
            self.assertEqual(guard.managed_status(dict(state, unified=both)), "ready")
            lease.return_value = False
            self.assertEqual(guard.managed_status(state), "unavailable")
            lease.return_value = True
            health.return_value = {"healthy": False}
            self.assertEqual(guard.managed_status(state), "unavailable")

    def test_exposure_is_local_and_mount_aliases_stop_preflight(self):
        rows = "tcp LISTEN 0 2 127.0.0.1:3400 0.0.0.0:*\nudp UNCONN 0 2 [::]:80 [::]:*\n"
        self.assertEqual(managed.exposure(rows), ["udp/80"])
        with self.assertRaises(ValueError):
            managed.exposure("unexpected")
        root = "1 0 8:1 / / rw - ext4 /dev/test rw\n"
        path = Path("/home/alex")
        self.assertEqual(managed.mounts(root, path), ("1", "8:1", "ext4"))
        for bad in ("2 1 8:1 / /home/alex/Downloads rw - ext4 /dev/test rw",
                    "3 1 8:2 / /home rw - nfs server rw"):
            with self.assertRaises(ValueError):
                managed.mounts(root+bad, path)

    def test_reject_trial_before_any_state_change(self):
        with patch.object(managed, "verify_config"), patch.object(guard, "managed_generation", return_value=None), \
                patch.object(managed, "run", return_value=b"unknown\n") as run, \
                patch.object(managed, "probe") as probe, patch.object(gen, "write_new") as write:
            with self.assertRaises(ValueError):
                managed.enroll(A, ACCOUNTS, managed.configuration(POLICY, ACCOUNTS, A), POLICY)
            run.assert_called_once_with(managed.CTL, "managed-trial", "1000", "59999")
            probe.assert_not_called()
            write.assert_not_called()

    def test_live_checks_need_all_scanners_both_probes_and_exact_firewall(self):
        units = managed.unit_names(ACCOUNTS)[:2]
        status = f"HAV2 1 4 1 {A} 0 {A} 123 {int(time.time())} {A} ready"
        pins = guard.monitor_anchors({}, dict.fromkeys(units, status), [], True, 1, True)
        health = dict(healthy=True, unit_checks_pending=False, audit_anchors=pins, manifest=A,
                      core_manifest=B, core_unified=True)
        with patch.object(guard, "managed_roster", return_value=ACCOUNTS), \
                patch.object(guard, "managed_service_issues", return_value=[]) as issues, \
                patch.object(guard, "health", return_value=health), patch.object(managed, "probe") as probe, \
                patch.object(managed, "run", side_effect=[b"active\nactive\n", b"revision\nstrict\n", b"ready\n"]) as run:
            managed.live(A, ACCOUNTS, POLICY, dict(desktop=A, core=B), probes=True)
            self.assertEqual(probe.call_count, 2)
            self.assertEqual(run.call_args.args, (managed.CTL, "managed-ready", A, "1000", "59999"))
            for replies in ([b"active\ninactive\n"], [b"active\nactive\n", b"id\nother\n"],
                            [b"active\nactive\n", b"id\nstrict\n", b"unknown\n"]):
                run.side_effect = replies
                with self.assertRaises(ValueError):
                    managed.live(A, ACCOUNTS, POLICY, dict(desktop=A, core=B), probes=True)

            issues.return_value = ["monitor_stalled"]
            with self.assertRaisesRegex(ValueError, "monitor_stalled"):
                managed.live(A, ACCOUNTS, POLICY, dict(desktop=A, core=B), probes=False)

    def test_console_repair_preserves_the_previous_tree_and_refuses_live_replacement(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(managed, "CONFIG", Path(folder)/"hearthd"), \
                patch.object(guard, "trusted_parent"), patch.object(guard, "READY", Path(folder)/"lease"), \
                patch.object(managed, "run", return_value=b"active") as state:
            managed.CONFIG.mkdir()
            (managed.CONFIG/"old").write_text("preserve")
            issued = managed.configuration(POLICY, ACCOUNTS, B)
            with self.assertRaises(ValueError):
                managed.repair(issued)
            self.assertTrue((managed.CONFIG/"old").is_file())
            state.return_value = b"inactive"
            managed.repair(issued)
            self.assertEqual((managed.CONFIG/"managed").read_bytes(), (B+"\n").encode())
            self.assertEqual(next(Path(folder).glob(".hearth-recovery-*/hearthd/old")).read_text(), "preserve")
            self.assertEqual((managed.CONFIG/"enroll").read_text(), "1000 59999\n")

    def test_watch_withdraws_lease_on_live_failure_without_changing_policy(self):
        import contextlib
        with contextlib.ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            stack.enter_context(patch.dict(os.environ, {"RUNTIME_DIRECTORY": str(folder)}))
            stack.enter_context(patch.object(guard, "READY", folder/"ready"))
            stack.enter_context(patch.object(guard, "managed_generation", return_value=A))
            stack.enter_context(patch.object(gen, "checkpoint", return_value={"active": A}))
            stack.enter_context(patch.object(managed, "load", return_value=(
                dict(issued=1, expires=2**61), ACCOUNTS, POLICY, {})))
            stack.enter_context(patch.object(managed, "restart_identity", return_value=b"abc"))
            for name in ("verify_installed", "verify_config", "compatibility", "check_services"):
                stack.enter_context(patch.object(managed, name))
            stack.enter_context(patch.object(managed, "live", side_effect=[None, ValueError("test loss")]))
            stack.enter_context(patch.object(managed.time, "sleep"))
            issued = []
            stack.enter_context(patch.object(managed, "notify", side_effect=lambda _: issued.append(guard.READY.read_text())))
            with self.assertRaisesRegex(ValueError, "test loss"):
                managed.watch()
            self.assertEqual(issued, [A+"\n", A+"\n"])
            self.assertFalse(guard.READY.exists())

    def test_deduplicated_ownership_batch_and_executable_aliases(self):
        result = subprocess.CompletedProcess([], 1, b"bash: /bin/bash\ndemo:amd64: /usr/bin/editor\n")
        with patch.object(managed, "image_identity") as image, patch.object(subprocess, "run", return_value=result), \
                patch.object(Path, "is_symlink", return_value=True), patch.object(Path, "lstat") as st, \
                patch.object(os, "readlink", return_value="usr/bin"):
            st.return_value.st_uid = 0
            managed.package_images(POLICY)
            self.assertEqual(image.call_count, 2)
            for rows in (b"", b"another: /usr/bin/editor\nbash: /bin/bash\n",
                         b"bash: /bin/bash\nbash: /usr/bin/bash\ndemo: /usr/bin/editor\n"):
                result.stdout = rows
                with self.assertRaises(ValueError):
                    managed.package_images(POLICY)

    def test_nonzero_freshness_and_service_identity_required(self):
        with patch.object(managed, "run", return_value=b"0"*32+b"\n"), self.assertRaises(ValueError):
            managed.restart_identity()
        with patch.object(managed, "run", return_value=b"Id=hearth-managed.service\nDropInPaths=/unexpected"):
            with self.assertRaises(ValueError):
                managed.check_services(ACCOUNTS)

    def test_unprivileged_probe_rejects_a_successful_write_and_localized_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in (".config", "Documents", "Downloads", "Desktop"):
                (root/name).mkdir(mode=0o700)
            def check(mode):
                return subprocess.run(["/usr/bin/python3", "-IBS", "-c", managed.PROBE, root, mode],
                                      capture_output=True, timeout=5).returncode
            self.assertEqual(check("prepare"), 0)
            self.assertNotEqual(check("probe"), 0)
            (root/".config/user-dirs.dirs").write_text('XDG_DOWNLOAD_DIR="$HOME/Autre"\n')
            self.assertNotEqual(check("check"), 0)
            (root/".config/user-dirs.dirs").write_text('XDG_DESKTOP_DIR="$HOME/Bureau"\n')
            self.assertNotEqual(check("check"), 0)


class PolicyPublication(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.policy = self.root / "hearthd"
        self.files = {"policy": b"new policy", "managed": b"marker"}
        for item in (patch.object(managed, "CONFIG", self.policy),
                     patch.object(guard, "trusted_parent"),
                     patch.object(guard, "READY", self.root / "lease"),
                     patch.object(managed, "probe"),
                     patch.object(managed, "run", side_effect=self.fake_service)):
            item.start()
            self.addCleanup(item.stop)

    @staticmethod
    def fake_service(program, *args):
        if program == "/usr/sbin/nft":
            return b""
        if program == managed.SYSTEMCTL and args[0] == "show":
            return b"inactive"
        raise AssertionError("Unexpected command")

    def test_missing_api_refuses_before_staging(self):
        with patch.object(managed.ctypes, "CDLL", return_value=object()):
            with self.assertRaisesRegex(OSError, "renameat2"):
                managed.prepare(self.files, ACCOUNTS)
            with self.assertRaisesRegex(OSError, "renameat2"):
                managed.repair(self.files)
            self.assertEqual(list(self.root.iterdir()), [])
            self.policy.mkdir()
            (self.policy / "old").write_bytes(b"preserve")
            with self.assertRaisesRegex(OSError, "renameat2"):
                managed.repair(self.files)
        self.assertEqual(list(self.root.iterdir()), [self.policy])
        self.assertEqual((self.policy / "old").read_bytes(), b"preserve")

    def test_filesystem_refusal_never_replaces_policy(self):
        api = Mock()
        api.renameat2.return_value = -1
        with patch.object(managed.ctypes, "CDLL", return_value=api), \
             patch.object(managed.ctypes, "get_errno", return_value=errno.EOPNOTSUPP):
            with self.assertRaises(OSError) as error:
                managed.prepare(self.files, ACCOUNTS)
            self.assertEqual(error.exception.errno, errno.EOPNOTSUPP)
            self.assertFalse(self.policy.exists())
            self.policy.mkdir()
            (self.policy / "old").write_bytes(b"preserve")
            with self.assertRaises(OSError) as error:
                managed.repair(self.files)
            self.assertEqual(error.exception.errno, errno.EOPNOTSUPP)
        self.assertEqual([call.args[-1] for call in api.renameat2.call_args_list], [1, 2])
        self.assertEqual((self.policy / "old").read_bytes(), b"preserve")
        self.assertFalse((self.policy / "managed").exists())

    def test_new_policy_uses_no_overwrite(self):
        managed.prepare(self.files, ACCOUNTS)
        self.assertEqual((self.policy / "policy").read_bytes(), b"new policy")
        self.assertFalse((self.policy / "managed").exists())

    def test_repair_without_existing_policy(self):
        managed.repair(self.files)
        self.assertEqual((self.policy / "managed").read_bytes(), b"marker")

    def check_changed_target(self, action, existing=False):
        sync = gen.sync_dir
        observed = []
        if existing:
            self.policy.mkdir()
            (self.policy / "old").write_bytes(b"preserve")

        def changed(path):
            sync(path)
            if path.name == self.policy.name and not observed:
                if existing:
                    self.policy.rename(self.root / "previous")
                self.policy.mkdir()
                observed.append(self.policy.stat())

        with patch.object(gen, "sync_dir", side_effect=changed), \
             self.assertRaises(ValueError if existing else FileExistsError):
            action()
        self.assertTrue(os.path.samestat(observed[0], self.policy.stat()))
        self.assertEqual(list(self.policy.iterdir()), [])
        if existing:
            self.assertEqual((self.root / "previous" / "old").read_bytes(), b"preserve")

    def test_prepare_refuses_a_concurrent_new_directory(self):
        self.check_changed_target(lambda: managed.prepare(self.files, ACCOUNTS))

    def test_repair_does_not_switch_to_exchange_on_concurrent_creation(self):
        self.check_changed_target(lambda: managed.repair(self.files))

    def test_repair_refuses_exchange_after_replacement(self):
        self.check_changed_target(lambda: managed.repair(self.files), existing=True)


if __name__ == "__main__":
    unittest.main()
