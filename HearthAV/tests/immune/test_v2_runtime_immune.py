# SPDX-License-Identifier: GPL-2.0-only
"""Adversarial and regression tests for V2-053 through V2-060 (Runtime, Deception & Immune)."""
from __future__ import annotations

from contextlib import closing, nullcontext
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import behavior as bh
import browser
import deception
import decisions
import events
import hearth_immune
import hearth_immune_persist
import hearthprobe
import hi_bindings
import ledger
import monitor
import notify
import preferences
import scanner
import self_identity


class TestV2053ImmuneBaselineSafety(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hav_v2_053_")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.sys_root = self.root / "sys"
        self.state = self.home / ".local/state/hearthav-desktop"
        (self.home / "Documents").mkdir(parents=True)
        (self.home / "Downloads").mkdir(parents=True)
        (self.home / ".ssh").mkdir(mode=0o700, parents=True)
        (self.home / ".config/autostart").mkdir(parents=True)
        (self.sys_root / "etc").mkdir(parents=True)
        self.bashrc = self.home / ".bashrc"
        self.auth_keys = self.home / ".ssh/authorized_keys"
        self.gitconfig = self.home / ".gitconfig"
        self.bashrc.write_text("# user bashrc\nexport EDITOR=vim\n", encoding="utf-8")
        self.auth_keys.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest user@host\n", encoding="utf-8")
        self.gitconfig.write_text("[user]\n\tname = Alice\n", encoding="utf-8")

    def test_empty_baseline_refuses_to_delete_user_files_and_escalates_m5(self) -> None:
        healer = hearth_immune_persist.PersistenceHealer(
            home_root=self.home,
            sys_root=self.sys_root,
            baseline_dir=self.root / "baseline",
            vault_dir=self.root / "vault",
            mountinfo_path=self.root / "no_mountinfo",
        )
        self.assertFalse(healer.baseline_loaded)

        # scan_diffs MUST fail closed with baseline_not_loaded (never classify user configs as rogue_new)
        diffs = healer.scan_diffs()
        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0]["kind"], "baseline_not_loaded")
        self.assertFalse(any(d.get("kind") == "rogue_new" for d in diffs))

        # heal() MUST refuse to touch or unlink any user config file
        report = healer.heal("inc-no-baseline")
        self.assertEqual(report.removed_rogue_files, ())
        self.assertEqual(report.hunk_reverted_files, ())
        self.assertIn("BASELINE_NOT_LOADED", report.failed_targets.values())
        self.assertTrue(self.bashrc.is_file())
        self.assertTrue(self.auth_keys.is_file())
        self.assertTrue(self.gitconfig.is_file())

        # End-to-end ImmuneEngine without baseline MUST escalate M5 and keep all user files intact
        engine = hearth_immune.ImmuneEngine(
            state_dir=self.state / "immune",
            home_root=self.home,
            sys_root=self.sys_root,
            protected_roots=[self.home / "Documents"],
            mountinfo_path=self.root / "no_mountinfo",
            preferences={"watch_processes": True, "immune_heal": True, "immune_mode": "graduated"},
        )
        self.addCleanup(engine.close)
        sig = hearth_immune.ThreatSignal(
            incident_id="inc-empty-engine",
            lineage_id="lin-empty",
            pids=(),
            score=0.95,
            corroborated=True,
            detector_sources=("deception.major",),
            canary_tripped=True,
        )
        res = engine.handle_signal(sig)
        self.assertEqual(res.status, hearth_immune.HealStatus.ESCALATED_M5)
        self.assertTrue(self.bashrc.is_file())
        self.assertTrue(self.auth_keys.is_file())
        self.assertTrue(self.gitconfig.is_file())

    def test_preferences_save_and_cli_initialize_immune_baseline(self) -> None:
        with patch.dict(os.environ, HOME=str(self.home), DISPLAY="", WAYLAND_DISPLAY=""), \
                patch.multiple(scanner, HOME=self.home, STATE=self.state), \
                patch.object(events, "STATE", self.state), \
                patch.object(preferences, "STATE", self.state):
            # If baseline init fails, save() must fail closed without committing immune_heal=True
            with closing(events.Log()) as log:
                with patch.object(hearth_immune, "initialize_baseline", side_effect=OSError("disk full")):
                    with self.assertRaisesRegex(ValueError, "baseline could not be initialized"):
                        preferences.save({"immune_heal": True}, log)
                self.assertIs(preferences.read(log)["immune_heal"], False)

            # Enabling via preferences.cli(["immune_heal=true"]) captures verified baseline automatically
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                preferences.cli(["immune_heal=true"])
            saved = json.loads(buf.getvalue())
            self.assertTrue(saved["immune_heal"])
            manifest_path = self.state / "immune" / "baseline" / "baseline_manifest.json"
            self.assertTrue(manifest_path.is_file())
            self.assertTrue((self.state / "immune" / "immune.key").is_file())
            # No settings edit can replace a missing manifest behind the user's back.
            manifest_path.unlink()
            with closing(events.Log()) as log:
                preferences.save({"learn": not saved["learn"]}, log)
            self.assertFalse(manifest_path.exists())


class TestV2054MonitorImmuneIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hav_v2_054_")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.state = self.home / ".local/state/hearthav-desktop"
        (self.home / "Documents").mkdir(parents=True)
        self.state.mkdir(parents=True, mode=0o700)

    def test_dispatch_immune_major_updates_esys_guard_and_emits_m5(self) -> None:
        engine = hearth_immune.ImmuneEngine(
            state_dir=self.state / "immune",
            home_root=self.home,
            sys_root=self.root / "sys",
            protected_roots=[self.home / "Documents"],
            mountinfo_path=self.root / "no_mountinfo",
            preferences={"watch_processes": True, "immune_heal": True, "immune_mode": "graduated"},
        )
        self.addCleanup(engine.close)
        # Stub handle_signal to return an M5 HealIncidentReport without signaling real PIDs
        m5_report = hi_bindings.HealIncidentReport(
            incident_id="live-1-999999",
            status=hearth_immune.HealStatus.ESCALATED_M5,
            trust_level=hi_bindings.TrustLevel.L3,
            final_response=hi_bindings.ResponseLevel.M5,
            containment=None,
            rollback=None,
            persist_heal=None,
            verification=None,
            proof_ids=(),
            m5_manifest_path=str(self.state / "immune" / "m5_escalation.json"),
            total_elapsed_ms=1.0,
        )
        engine.handle_signal = Mock(return_value=m5_report)

        mon = monitor.Monitor.__new__(monitor.Monitor)
        mon.immune = engine
        mon.deception = SimpleNamespace(recent_attributed_proc=Mock(return_value=(999999, 7711)))
        mon.log = Mock()

        with patch("hearth_mesh_bridge.read_proc_start_ticks", return_value=7711), \
                patch.object(self_identity, "is_hearthav_process", return_value=False), \
                patch.object(self_identity, "hearthav_sibling_pids", return_value=(4242, 4343)):
            mon._dispatch_immune_major()

        # Both ImmuneEngine.esys_guard and reflex.esys_guard share the same instance and received sibling PIDs
        self.assertEqual(engine.esys_guard.extra_protected_pids, frozenset({4242, 4343}))
        self.assertEqual(engine.reflex.esys_guard.extra_protected_pids, frozenset({4242, 4343}))
        mon.log.emit.assert_called_once()
        self.assertEqual(mon.log.emit.call_args.kwargs.get("rule_id"), "immune.escalated_m5")

    def test_handle_does_not_call_broken_post_write_record_pre_write(self) -> None:
        docs = self.home / "Documents"
        note = docs / "report.txt"
        note.write_text("clean", encoding="utf-8")
        fake_shadow = Mock()
        mon = monitor.Monitor.__new__(monitor.Monitor)
        mon.watches = Mock(read=Mock(return_value=[(note, bh.CLOSE_WRITE)]))
        mon.root_paths = set()
        mon.roots = []
        mon.bulk = [docs]
        mon.burst = Mock()
        mon.immune = SimpleNamespace(shadow=fake_shadow)
        mon.deception = SimpleNamespace(last_attributed_pid=12345)
        mon.tasks = Mock()
        mon.quick = Mock()
        mon.sweeps = []
        mon.reset_at = None
        mon.log = Mock()
        mon.problem = Mock()
        mon.handle()
        fake_shadow.record_pre_write.assert_not_called()

    def test_sync_immune_detects_readonly_home_and_emits_honest_notice(self) -> None:
        # Guided setup enrolls before the read-only service starts.
        hearth_immune.initialize_baseline(home=self.home, state_dir=self.state / "immune")
        mon = monitor.Monitor.__new__(monitor.Monitor)
        mon.settings = {"immune_heal": True, "watch_processes": True}
        mon.immune = None
        mon.immune_readonly_home = False
        mon._immune_readonly_reported = False
        mon.bulk = [self.home / "Documents"]
        mon.log = Mock()

        fake_statvfs = SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
        with patch.object(monitor, "HOME", self.home), \
                patch.object(monitor.events, "STATE", self.state), \
                patch.object(monitor.os, "statvfs", return_value=fake_statvfs):
            mon._sync_immune()
            self.addCleanup(lambda: mon.immune.close() if mon.immune else None)
            self.assertTrue(mon.immune_readonly_home)
            self.assertIsNotNone(mon.immune)
            self.assertEqual(mon.immune.preferences["immune_mode"], "freeze_only")
            self.assertTrue(mon.immune.persist.baseline_loaded)
            rule_ids = [c.kwargs.get("rule_id") for c in mon.log.emit.call_args_list]
            self.assertIn("immune.readonly_home", rule_ids)


class TestV2055DeceptionHardening(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hav_v2_055_")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_flatpak_and_appimage_verified_while_fake_tmp_rejected(self) -> None:
        # 1. Flatpak /app/bin/obsidian: host path does not exist, proc_dir/exe stat works via mount-ns
        fp_proc = self.root / "proc" / "5001"
        (fp_proc / "root").mkdir(parents=True)
        (fp_proc / "root" / ".flatpak-info").write_text("[Application]\nname=md.obsidian.Obsidian\n", encoding="utf-8")
        (fp_proc / "mountinfo").write_text(
            "100 99 8:1 /var/lib/flatpak/app/md.obsidian.Obsidian/x86_64/stable/active/files /app ro,nosuid,nodev - ext4 /dev/sda1 ro\n",
            encoding="utf-8",
        )
        (fp_proc / "cgroup").write_text(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-md.obsidian.Obsidian-5001.scope\n",
            encoding="utf-8",
        )
        real_bin = self.root / "obsidian_ro_bin"
        real_bin.write_bytes(b"\x7fELF")
        real_bin.chmod(0o555)
        fake_stat = real_bin.stat()

        real_readlink = os.readlink
        real_stat = os.stat

        def fp_readlink(p):
            if Path(p) == fp_proc / "exe":
                return "/app/bin/obsidian"
            return real_readlink(p)

        def fp_stat(p, *a, **kw):
            if Path(p) == fp_proc / "exe":
                return fake_stat
            return real_stat(p, *a, **kw)

        with patch.object(deception.os, "readlink", side_effect=fp_readlink), \
                patch.object(deception.os, "stat", side_effect=fp_stat):
            ok, base = deception._verify_proc_exe_matches_comm(fp_proc, "obsidian")
        self.assertTrue(ok)
        self.assertEqual(base, "obsidian")

        # 2. AppImage /tmp/.mount_Obsidi123/obsidian with ro fuse.* in mountinfo verifies cleanly
        ai_proc = self.root / "proc" / "5002"
        ai_proc.mkdir(parents=True)
        (ai_proc / "mountinfo").write_text(
            "101 99 0:55 / /tmp/.mount_Obsidi123 ro,nosuid,nodev - fuse.Obsidian.AppImage Obsidian.AppImage ro\n",
            encoding="utf-8",
        )

        def ai_readlink(p):
            if Path(p) == ai_proc / "exe":
                return "/tmp/.mount_Obsidi123/obsidian"
            return real_readlink(p)

        def ai_stat(p, *a, **kw):
            if Path(p) == ai_proc / "exe":
                return fake_stat
            return real_stat(p, *a, **kw)

        with patch.object(deception.os, "readlink", side_effect=ai_readlink), \
                patch.object(deception.os, "stat", side_effect=ai_stat):
            ok_ai, base_ai = deception._verify_proc_exe_matches_comm(ai_proc, "obsidian")
        self.assertTrue(ok_ai)
        self.assertEqual(base_ai, "obsidian")

        # 3. Fake /tmp/.mount_evil/obsidian WITHOUT ro fuse.* in mountinfo MUST fail!
        (ai_proc / "mountinfo").write_text(
            "101 99 0:55 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n",
            encoding="utf-8",
        )
        with patch.object(deception.os, "readlink", side_effect=ai_readlink), \
                patch.object(deception.os, "stat", side_effect=ai_stat):
            ok_fake, _ = deception._verify_proc_exe_matches_comm(ai_proc, "obsidian")
        self.assertFalse(ok_fake)

    def test_interpreter_wrapper_spoofing_blocked_for_duplicity_and_timeshift(self) -> None:
        pdir = self.root / "proc" / "6001"
        pdir.mkdir(parents=True)
        # Attacker: /usr/bin/python3 -c 'prctl(PR_SET_NAME, "duplicity")'
        (pdir / "cmdline").write_bytes(b"python3\0-c\0import os\0")
        (pdir / "environ").write_bytes(b"HOME=/home/u\0PATH=/usr/bin\0")
        ok_dash_c, base = deception._verify_proc_exe_matches_comm(pdir, "duplicity", exe=sys.executable)
        self.assertFalse(ok_dash_c)

        # Attacker: /usr/bin/python3 /usr/bin/duplicity with PYTHONPATH hijacking
        (pdir / "cmdline").write_bytes(b"python3\0/usr/bin/duplicity\0")
        (pdir / "environ").write_bytes(b"PYTHONPATH=/tmp/evil\0HOME=/home/u\0")
        fake_root_script_stat = os.stat_result((stat.S_IFREG | 0o755, 1, 1, 1, 0, 0, 100, 0, 0, 0))
        real_stat = os.stat

        def stat_with_duplicity(p, *a, **kw):
            if str(p) in ("/usr/bin/duplicity", sys.executable):
                return fake_root_script_stat
            return real_stat(p, *a, **kw)

        with patch("deception_attribution.os.stat", side_effect=stat_with_duplicity):
            ok_env_hijack, _ = deception._verify_proc_exe_matches_comm(pdir, "duplicity", exe=sys.executable)
            self.assertFalse(ok_env_hijack)

            # Legitimate root-owned /usr/bin/duplicity with clean environ passes!
            (pdir / "environ").write_bytes(b"HOME=/home/u\0PATH=/usr/bin\0")
            ok_legit, _ = deception._verify_proc_exe_matches_comm(pdir, "duplicity", exe=sys.executable)
            self.assertTrue(ok_legit)

        # Attacker: /bin/bash -c 'evil' claiming timeshift-launc
        (pdir / "cmdline").write_bytes(b"bash\0-c\0cat ~/.ssh/id_rsa\0")
        (pdir / "environ").write_bytes(b"HOME=/home/u\0")
        ok_bash, _ = deception._verify_proc_exe_matches_comm(pdir, "timeshift-launc", exe="/bin/bash")
        self.assertFalse(ok_bash)

    def test_benign_reader_never_exempted_on_credential_decoy_and_htop_spoof_caught(self) -> None:
        emitted: list[tuple] = []
        mgr = object.__new__(deception.DeceptionManager)
        cred = dict(
            path=Path("/home/u/.ssh/id_ed25519_backup"),
            role="ssh_cred",
            pillar=deception.PILLAR_CREDENTIAL,
            dir_id="d_ssh",
            target_id="cred1",
        )
        mgr.__dict__.update(
            manifest={"decoys": [], "zombies": []},
            armed_cold={},
            disarmed_cold=deception.OrderedDict(),
            wd_map={1: cred},
            cold_candidates={},
            inotify_fd=None,
            attribution_timeouts=0,
            last_attributed_pid=None,
            last_recon_check=0.0,
            recon_reported={},
            _recon_queue=[],
            emit=lambda lvl, subj, msg, **kw: emitted.append((lvl, kw.get("rule_id"))),
            engine=deception.EvidenceEngine(sensitivity="balanced"),
        )
        # Even verified duplicity or tracker-extract MUST NOT be exempted on PILLAR_CREDENTIAL!
        with patch.object(deception, "_attribute_open_path", return_value=(7001, "duplicity", False)), \
                patch.object(deception, "_seat_recently_active", return_value=False), \
                patch.object(deception, "_gui_session_active", return_value=False):
            mgr._handle_inotify_event(1, deception.IN_OPEN, 100.0)
        self.assertIn(("review", "deception.credential_read"), emitted)

        # PR_SET_NAME("htop") backed by /tmp/stealer scraping /proc/*/environ MUST alert!
        emitted.clear()
        fake_proc = self.root / "proc" / "7002"
        (fake_proc / "fd").mkdir(parents=True)
        (fake_proc / "comm").write_text("htop\n", encoding="utf-8")
        stealer = self.root / "stealer"
        stealer.write_bytes(b"\x7fELF")
        stealer.chmod(0o755)
        (fake_proc / "exe").symlink_to(stealer)
        for i in range(10):
            (fake_proc / "fd" / str(i + 3)).symlink_to(f"/proc/{8000 + i}/environ")
        mgr._recon_queue = [(7002, str(fake_proc))]
        mgr.inspect_process_recon(200.0)
        self.assertIn(("review", "deception.meta_recon"), emitted)

    def test_timeshift_respects_deadline_and_disarmed_cold_capped(self) -> None:
        # Expired deadline must NEVER invoke os.scandir
        deception._TIMESHIFT_CACHE.clear()
        with patch.object(deception.os, "scandir", side_effect=AssertionError("should not scandir")):
            self.assertFalse(deception._timeshift_backup_active(deadline=time.monotonic() - 1.0))

        # disarmed_cold OrderedDict cap at MAX_DISARMED_COLD (4096)
        mgr = object.__new__(deception.DeceptionManager)
        mgr.disarmed_cold = deception.OrderedDict()
        for i in range(deception.MAX_DISARMED_COLD + 50):
            mgr._disarm_cold_path(f"/home/u/Documents/f_{i}.pdf")
        self.assertEqual(len(mgr.disarmed_cold), deception.MAX_DISARMED_COLD)
        self.assertNotIn("/home/u/Documents/f_0.pdf", mgr.disarmed_cold)
        self.assertIn(f"/home/u/Documents/f_{deception.MAX_DISARMED_COLD + 49}.pdf", mgr.disarmed_cold)


class TestV2056And059BehaviorBrowserDecisions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hav_v2_056_059_")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.state = self.home / ".local/state/hearthav-desktop"
        self.home.mkdir()
        self.state.mkdir(parents=True, mode=0o700)

    def test_v2_056_benign_temp_origins_and_mappings_not_flagged(self) -> None:
        for ok_exe in (
            "/tmp/.mount_Obsidi12345/obsidian",
            "/tmp/go-build12345/b001/exe/main",
            "/tmp/pip-build-env-abc/overlay/bin/pytest",
            "/tmp/pytest-of-alice/pytest-0/run",
        ):
            self.assertFalse(bh.risky_origin(ok_exe, []), ok_exe)
        self.assertTrue(bh.risky_origin("/tmp/evil_dropper", []))
        self.assertTrue(bh.risky_origin("/memfd:stage2", []))

        maps_ok = (
            b"7f001000-7f002000 r-xp 00000000 08:01 10 /tmp/pip-build-env-abc/libfoo.so\n"
            b"7f003000-7f004000 r-xp 00000000 08:01 11 /tmp/go-build999/cgo.so\n"
            b"7f005000-7f006000 r-xp 00000000 08:01 12 /tmp/.mount_App1/libbar.so\n"
        )
        self.assertEqual(bh.mapping_rules(maps_ok, "/usr/bin/python3"), set())
        maps_bad = b"7f001000-7f002000 r-xp 00000000 08:01 10 /tmp/injected.so\n"
        self.assertEqual(bh.mapping_rules(maps_bad, "/usr/bin/python3"), {bh.TEMP_MAPPING})

        # dynamic() must NOT mark AppImage exe as volatile -> no ORIGIN_TCP on normal TCP socket
        emitted: list[tuple] = []
        procs = bh.Processes(lambda *a, **kw: emitted.append((a, kw)), [])
        app_id = ("23", b"901", "/tmp/.mount_Obsidi12345/obsidian")
        stat_bytes = b"(obsidian) " + b"0 " * 17 + b"1 0 901"
        with patch("builtins.open", side_effect=lambda *a, **kw: io.BytesIO(stat_bytes)), \
                patch.object(bh, "fd_observations", return_value=({"/proc/23/fd/4": "42"}, False)), \
                patch.object(bh, "tcp_snapshot", return_value={"42"}), \
                patch.object(bh.os, "readlink", side_effect=lambda p: app_id[2] if p.endswith("/exe") else "socket:[42]"), \
                patch.object(bh.os, "stat", return_value=SimpleNamespace(st_uid=os.getuid())), \
                patch.object(bh.time, "clock_gettime", return_value=100.0):
            procs.dynamic(app_id, b"", set())
        self.assertEqual(emitted, [])

    def test_v2_059_browser_and_process_scopes_activate_in_decisions(self) -> None:
        with patch.object(events, "STATE", self.state), \
                patch.object(preferences, "STATE", self.state):
            with closing(events.Log()) as log:
                # 1. Browser extension scope: version bump with reordered identical permissions stays suppressed
                ext_v1 = self.home / ".config/chromium/Default/Extensions/cjpalhdlnbpafiamejdnhcphjbkeiagm/1.0"
                ext_v1.mkdir(parents=True)
                m1 = ext_v1 / "manifest.json"
                m1.write_text(
                    json.dumps({
                        "version": "1.0",
                        "permissions": ["cookies", "tabs"],
                        "host_permissions": ["<all_urls>"],
                        "content_scripts": [{"matches": ["https://*/*"]}],
                    }),
                    encoding="utf-8",
                )
                watcher = browser.Browser(log.emit, lambda *a: None, self.home)
                list(watcher.check())
                rows = log.recent(10, with_ids=True)
                self.assertEqual(len(rows), 1)
                ev_id, details = rows[0][5], rows[0][6]
                self.assertEqual(details["scope"], "browser")
                # Mark safe under "browser" scope
                log.decide(ev_id, details["review_token"], True)

                # Update to version 1.1 with identical permissions in different order -> suppressed!
                ext_v2 = self.home / ".config/chromium/Default/Extensions/cjpalhdlnbpafiamejdnhcphjbkeiagm/1.1"
                ext_v2.mkdir(parents=True)
                m2 = ext_v2 / "manifest.json"
                m2.write_text(
                    json.dumps({
                        "version": "1.1",
                        "permissions": ["tabs", "cookies"],
                        "host_permissions": ["<all_urls>"],
                        "content_scripts": [{"matches": ["https://*/*"]}],
                    }),
                    encoding="utf-8",
                )
                watcher.force_scan = True
                list(watcher.check())
                self.assertEqual(log.attention_counts(), {})

                # Escalated permission ("debugger") -> new permissions_digest -> re-alerts!
                ext_v3 = self.home / ".config/chromium/Default/Extensions/cjpalhdlnbpafiamejdnhcphjbkeiagm/1.2"
                ext_v3.mkdir(parents=True)
                (ext_v3 / "manifest.json").write_text(
                    json.dumps({
                        "version": "1.2",
                        "permissions": ["cookies", "tabs", "debugger"],
                        "host_permissions": ["<all_urls>"],
                        "content_scripts": [{"matches": ["https://*/*"]}],
                    }),
                    encoding="utf-8",
                )
                watcher.force_scan = True
                list(watcher.check())
                self.assertEqual(log.attention_counts(), {"review": 1})

                # 2. Process scope: real binary SHA-256 activates "process" scope across different PIDs
                fake_bin = self.root / "my_tool"
                fake_bin.write_bytes(b"\x7fELF_FAKE_TOOL_BINARY_V1")
                fake_bin.chmod(0o755)
                pdir1 = self.root / "proc_p1"
                pdir2 = self.root / "proc_p2"
                pdir1.mkdir()
                pdir2.mkdir()
                (pdir1 / "exe").symlink_to(fake_bin)
                (pdir2 / "exe").symlink_to(fake_bin)

                procs = bh.Processes(log.emit, [])
                procs._emit_process_review(str(pdir1), str(fake_bin), "1111", bh.TEMP_MAPPING, "process.temporary_mapping")
                rows_p = log.recent(10, with_ids=True)
                proc_row = next(r for r in rows_p if r[2] == str(fake_bin))
                self.assertEqual(proc_row[6]["scope"], "process")
                log.decide(proc_row[5], proc_row[6]["review_token"], True)

                # Same binary + same rule under a NEW PID (2222) is suppressed by the "process" decision!
                emitted_again = log.emit(
                    "review",
                    str(fake_bin),
                    bh.TEMP_MAPPING + " (PID 2222)",
                    context=bh._process_exe_context(str(pdir2), str(fake_bin), "process.temporary_mapping"),
                )
                self.assertIs(emitted_again, False)


class TestV2057DismissedEventsChainingAndSnapshot(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hav_v2_057_")
        self.addCleanup(self._tmp.cleanup)
        self.state = Path(self._tmp.name) / "state"
        self.state.mkdir(mode=0o700)

    def test_dismissed_tampering_breaks_ledger_and_preinserted_id_rejected(self) -> None:
        with patch.object(events, "STATE", self.state):
            with closing(events.Log()) as log:
                log.emit("match", "/tmp/bad1", "ClamAV · Test.One", "1" * 64)
                log.emit("match", "/tmp/bad2", "ClamAV · Test.Two", "2" * 64)
                self.assertEqual(log.attention_counts(), {"match": 2})

                # Legitimate dismissal keeps ledger valid and clears event 1
                log.dismiss(1, actor="gui")
                self.assertTrue(log.integrity()["valid"])
                self.assertEqual(log.attention_counts(), {"match": 1})

                # dashboard_snapshot() fetches all 4 sections inside ONE read transaction
                with patch.object(log, "_can_suppress", wraps=log._can_suppress) as spy_sup, \
                        patch.object(log, "_resolved_map", wraps=log._resolved_map) as spy_res:
                    snap = log.dashboard_snapshot(limit=50)
                self.assertEqual(spy_sup.call_count, 1)
                self.assertEqual(spy_res.call_count, 1)
                self.assertEqual(snap["counts"], {"match": 1})
                self.assertEqual(len(snap["recent"]), 1)
                self.assertEqual(len(snap["latest"]), 1)
                self.assertEqual(snap["open_match"], "clamav.match")

                # Attack 1: Direct raw SQLite insert into dismissed_events breaks ledger.verify()
                # and MUST NOT suppress event 2!
                raw_conn = sqlite3.connect(self.state / "history.sqlite")
                self.addCleanup(raw_conn.close)
                raw_conn.execute(
                    "INSERT INTO dismissed_events(event_id, at, action, actor) VALUES (2, ?, 'dismissed', 'gui')",
                    (int(time.time()) + 10,),
                )
                raw_conn.commit()

                check = log.integrity()
                self.assertFalse(check["valid"])
                self.assertEqual(check["issue"], "approval_mismatch")
                # Because ledger is tampered, ALL dismissals are ignored (both event 1 and 2 reappear!)
                self.assertEqual(log.attention_counts(), {"match": 2})
                self.assertEqual(log.open_match_rule(0), "clamav.match")
                # Refuses to launder tamper via another dismiss()
                with self.assertRaisesRegex(ValueError, "integrity"):
                    log.dismiss(2, actor="gui")

                # Attack 2: Pre-inserted dismissal with at < events.at rejected even in notify.finding_categories()
                raw_conn.execute("DELETE FROM dismissed_events WHERE event_id = 2")
                raw_conn.execute(
                    "INSERT INTO dismissed_events(event_id, at, action, actor) VALUES (2, 1, 'dismissed', 'gui')"
                )
                raw_conn.commit()
                self.assertIn("match", notify.finding_categories(raw_conn, 1, verified=True))
                self.assertIn("match", notify.finding_categories(raw_conn, 0, verified=False))


class TestV2058ImmuneRegexVectorsAndHiCore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hav_v2_058_")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.sys_root = self.root / "sys"
        self.home.mkdir(mode=0o700)
        self.sys_root.mkdir(mode=0o700)

    def test_proxycommand_redos_linear_and_key_not_clobbered_and_vectors_covered(self) -> None:
        # 1. ProxyCommand ReDoS check (< 10 ms on 20 KB spaces)
        for payload in (
            "proxycommand" + " " * 20000,
            "proxycommand" + " " * 20000 + "safe",
            "proxycommand " * 3000,
        ):
            t0 = time.perf_counter()
            hearth_immune_persist._line_looks_malicious(payload)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLess(elapsed_ms, 10.0, f"ReDoS regression: {elapsed_ms:.2f} ms")
        self.assertTrue(hearth_immune_persist._line_looks_malicious("ProxyCommand /bin/sh -c /tmp/evil"))
        self.assertTrue(hearth_immune_persist._line_looks_malicious("ProxyCommand=/tmp/implant"))

        # 2. capture_baseline(sign_key=None) MUST preserve existing self._sign_key
        key = b"\x42" * 32
        healer = hearth_immune_persist.PersistenceHealer(
            home_root=self.home,
            sys_root=self.sys_root,
            baseline_dir=self.root / "baseline",
            vault_dir=self.root / "vault",
            mountinfo_path=self.root / "no_mountinfo",
            sign_key=key,
        )
        healer.capture_baseline(label="clean")  # sign_key defaults to None!
        self.assertEqual(healer._sign_key, key)
        sig_obj = json.loads((self.root / "baseline" / "baseline_manifest.json.sig").read_text())
        self.assertTrue(sig_obj["hmac_enabled"])
        self.assertTrue(healer.verify_baseline_integrity())

        # 3. Recursive ~/.local/share/applications + all newly added user persistence vectors detected
        planted = [
            self.home / ".local/share/applications/nested/evil.desktop",
            self.home / ".config/mimeapps.list",
            self.home / ".local/share/flatpak/overrides/global",
            self.home / ".ssh/config.d/99-backdoor.conf",
            self.home / ".gdbinit",
            self.home / ".inputrc",
            self.home / ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts/evil.json",
            self.home / ".config/vivaldi/NativeMessagingHosts/evil.json",
            self.home / ".config/microsoft-edge/NativeMessagingHosts/evil.json",
            self.home / ".librewolf/native-messaging-hosts/evil.json",
            self.home / "snap/firefox/common/.mozilla/native-messaging-hosts/evil.json",
            self.home / "snap/chromium/common/chromium/NativeMessagingHosts/evil.json",
            self.home / ".claude/settings.json",
            self.home / ".config/Code/User/mcp.json",
            self.home / ".cursor/mcp.json",
        ]
        for p in planted:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("# planted\n", encoding="utf-8")
        diffs = healer.scan_diffs()
        detected = {d["path"] for d in diffs}
        for p in planted:
            self.assertIn(str(p.resolve()), detected, f"Missed vector: {p}")

    def test_hi_core_cosmic_esys_and_sibling_peer_safety(self) -> None:
        core = hi_bindings.get_core()

        # 1. All COSMIC / Wayland / X11 compositors protected in E_sys via fake proc_root
        fake_proc = self.root / "fake_proc"
        fake_proc.mkdir()
        for idx, comp in enumerate(
            ("cosmic-comp", "cosmic-greeter", "cosmic-session", "cosmic-panel",
             "labwc", "river", "niri", "xfwm4", "marco", "cinnamon", "openbox"),
            start=50000,
        ):
            pdir = fake_proc / str(idx)
            pdir.mkdir()
            (pdir / "status").write_text("Pid:\t" + str(idx) + "\nPPid:\t1\nVmSize:\t1000 kB\n")
            (pdir / "cmdline").write_bytes(comp.encode("ascii") + b"\0")
            (pdir / "exe").symlink_to(f"/usr/bin/{comp}")
            self.assertTrue(core.is_esys_pid(idx, fake_proc), f"{comp} missing from E_sys")

        # 2. hi_kill_group_antirespawn MUST NOT kill innocent sibling peers in a shared pgrp
        # when seed_pid != pgrp, while STILL killing target + its descendants!
        helper_code = """
import os, subprocess, sys, time
# Leader starts a new session/pgrp; spawn innocent sibling + target (with grandchild) in same pgrp
sibling = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
target_code = '''
import subprocess, sys, time
gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
print(gc.pid, flush=True)
time.sleep(30)
'''
target = subprocess.Popen([sys.executable, "-c", target_code], stdout=subprocess.PIPE, text=True)
gc_pid = int(target.stdout.readline().strip())
print(f"{os.getpid()} {sibling.pid} {target.pid} {gc_pid}", flush=True)
time.sleep(30)
"""
        leader = subprocess.Popen(
            [sys.executable, "-c", helper_code],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            start_new_session=True,
        )
        try:
            line = leader.stdout.readline().strip()
            leader_pid, sibling_pid, target_pid, gc_pid = map(int, line.split())
            self.assertEqual(os.getpgid(target_pid), leader_pid)
            self.assertEqual(os.getpgid(sibling_pid), leader_pid)
            self.assertNotEqual(target_pid, leader_pid)

            res = core.kill_group_antirespawn([target_pid])
            self.assertGreaterEqual(res.killed_count, 2)
            time.sleep(0.1)

            # Target and its grandchild MUST be dead (or zombie), while leader & innocent sibling LIVE!
            for alive_pid in (leader_pid, sibling_pid):
                stat_txt = Path(f"/proc/{alive_pid}/stat").read_text()
                state_ch = stat_txt.rsplit(") ", 1)[1].split()[0]
                self.assertNotIn(state_ch, ("Z", "X", "x"), f"Innocent peer {alive_pid} was killed!")
            for dead_pid in (target_pid, gc_pid):
                p = Path(f"/proc/{dead_pid}/stat")
                if p.exists():
                    state_ch = p.read_text().rsplit(") ", 1)[1].split()[0]
                    self.assertIn(state_ch, ("Z", "X", "x"), f"Target/descendant {dead_pid} survived!")
        finally:
            if leader.stdout is not None:
                leader.stdout.close()
            try:
                os.killpg(leader.pid, 9)
            except OSError:
                pass
            leader.wait(timeout=3)


class TestV2060RuntimeEfficiency(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hav_v2_060_")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_behavior_check_skips_is_hearthav_for_seen_processes(self) -> None:
        proc_dir = self.root / "proc"
        p1 = proc_dir / "4242"
        p1.mkdir(parents=True)
        (p1 / "exe").symlink_to("/usr/bin/sleep")
        (p1 / "stat").write_bytes(b"(sleep) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 901")
        procs = bh.Processes(Mock(), [])
        procs.batch = 0

        with patch.object(self_identity, "is_hearthav_process", return_value=False) as spy:
            with os.scandir(proc_dir) as it1, patch.object(bh.os, "scandir", return_value=it1):
                procs.check()
            self.assertEqual(spy.call_count, 1)
            # Second pass: identity already in self.seen -> must NOT call is_hearthav_process again!
            with os.scandir(proc_dir) as it2, patch.object(bh.os, "scandir", return_value=it2):
                procs.check()
            self.assertEqual(spy.call_count, 1)

    def test_deception_recon_batches_pids_and_relaxes_economy_cadence(self) -> None:
        fake_proc = self.root / "proc"
        for i in range(6):
            p = fake_proc / str(9000 + i)
            (p / "fd").mkdir(parents=True)
            (p / "comm").write_text("worker\n", encoding="utf-8")
            (p / "exe").symlink_to("/usr/bin/true")

        mgr = object.__new__(deception.DeceptionManager)
        mgr.__dict__.update(
            last_recon_check=0.0,
            recon_reported={},
            _recon_queue=[],
            emit=Mock(),
            engine=deception.EvidenceEngine(sensitivity="balanced"),
        )
        # In economy mode, cadence is 30s (at now=20.0 it does not start a new scan)
        real_scandir = os.scandir
        with patch.object(
            deception.os,
            "scandir",
            side_effect=lambda p: real_scandir(fake_proc) if p == "/proc" else real_scandir(p),
        ):
            mgr.inspect_process_recon(20.0, economy=True, max_pids=2)
            self.assertEqual(len(mgr._recon_queue), 0)
            # At now=31.0 it snapshots 6 PIDs and processes only 2 in this tick (4 remaining)
            mgr.inspect_process_recon(31.0, economy=True, max_pids=2)
            self.assertEqual(len(mgr._recon_queue), 4)
            # Next tick drains 2 more
            mgr.inspect_process_recon(32.0, economy=True, max_pids=2)
            self.assertEqual(len(mgr._recon_queue), 2)

    def test_monitor_bulk_pruning_watch_budget_enospc_backoff_and_probe_cache(self) -> None:
        # 1. _walk_bulk_dirs prunes .git, node_modules, target, __pycache__, .venv, .tox
        bulk = self.root / "Documents"
        keep = bulk / "projects" / "app"
        keep.mkdir(parents=True)
        pruned = [bulk / d / "deep" for d in (".git", "node_modules", "target", "__pycache__", ".venv", ".tox")]
        for d in pruned:
            d.mkdir(parents=True)
        watched: list[Path] = []
        list(monitor._walk_bulk_dirs(bulk, lambda *a: None, lambda p, _r: watched.append(p)))
        self.assertIn(bulk, watched)
        self.assertIn(keep, watched)
        for d in pruned:
            self.assertNotIn(d.parent, watched)
            self.assertNotIn(d, watched)

        # 2. watch_directory caps at watch_budget and backs off exponentially on ENOSPC
        mon = monitor.Monitor.__new__(monitor.Monitor)
        mon.root_paths = {bulk}
        mon.root_watches = {}
        mon.watch_budget = 2
        mon._enospc_backoff = 0.0
        mon._enospc_until = 0.0
        mon._watch_budget_warned = False
        mon.watch_checked = True
        mon.watches = Mock(paths={1: bulk, 2: keep})
        mon.problem = Mock()
        mon.watch_directory(bulk / "extra", "/proc/self/fd/9")
        mon.watches.add.assert_not_called()
        mon.problem.assert_called_once()

        mon.watch_budget = 100
        mon._watch_budget_warned = False
        mon.watches.add.side_effect = OSError(errno.ENOSPC, "No space left on device")
        mon.watch_directory(bulk / "sub1", "/proc/self/fd/9")
        self.assertEqual(mon._enospc_backoff, 5.0)
        # During backoff window, further non-root watch additions do not hammer inotify_add_watch
        mon.watches.add.reset_mock()
        mon.watch_directory(bulk / "sub2", "/proc/self/fd/9")
        mon.watches.add.assert_not_called()

        # 3. EarlyReview -> Scans ProbeCache avoids duplicate Python hearthprobe on identical stamp
        sample_file = self.root / "script.py"
        sample_file.write_text("print('hello clean script')\n", encoding="utf-8")
        cache = monitor.ProbeCache()
        quick = monitor.EarlyReview(Mock(), probe_cache=cache)
        scans = monitor.Scans(monitor.Queue(), Mock(), probe_cache=cache)
        fake_engine = Mock()
        fake_engine.scan.return_value = None
        fake_engine.info = {"db_time": int(time.time())}

        quick.inspect(sample_file)
        with patch.object(hearthprobe, "inspect_fd", wraps=hearthprobe.inspect_fd) as spy_fd:
            scans.check(sample_file, fake_engine)
            spy_fd.assert_not_called()
            fake_engine.scan.assert_called_once()

            sample_file.write_text("print('modified content')\n", encoding="utf-8")
            scans.check(sample_file, fake_engine)
            self.assertEqual(spy_fd.call_count, 1)


if __name__ == "__main__":
    unittest.main()
