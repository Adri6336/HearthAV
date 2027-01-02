# SPDX-License-Identifier: GPL-2.0-only
"""Unit and adversarial tests for HearthAV self-identity, trap immunity, and runtime fixes."""
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import adaptive
import behavior as bh
import browser
import deception
import monitor
import preservation
import response
import self_identity


def _patch_python_stat_root():
    """In mapped user namespaces (/usr/bin/python3 owned by 65534), present uid=0 only for interpreter stat."""
    real_stat = os.stat
    def _fake_stat(path, *args, **kwargs):
        st = real_stat(path, *args, **kwargs)
        if str(path).startswith(("/usr/bin/python3", "/bin/python3")) and st.st_uid == 65534:
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0,
                                   st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
        return st
    return patch.object(self_identity.os, "stat", side_effect=_fake_stat)


class SelfIdentitySecurityTests(unittest.TestCase):
    def test_rejects_spoofed_tmp_script_with_hearthav_basename(self):
        """Regression for AUD-003/T3-05: /tmp/evil/setup_desktop.py must NEVER pass."""
        with tempfile.TemporaryDirectory(prefix="hearthav-spoof-") as tmp:
            fake_proc = Path(tmp) / "99999"
            fake_proc.mkdir()
            fake_script = Path("/tmp") / f"hearthav-spoof-test-{os.getpid()}.py"
            fake_script.write_text("# spoof\n", encoding="utf-8")
            self.addCleanup(lambda: fake_script.unlink(missing_ok=True))
            # Create a spoof named setup_desktop.py inside /tmp
            spoof_dir = Path(tmp) / "evil"
            spoof_dir.mkdir()
            spoof = spoof_dir / "setup_desktop.py"
            spoof.write_text("# spoof\n", encoding="utf-8")
            (fake_proc / "cmdline").write_bytes(b"/usr/bin/python3\x00-IB\x00" + os.fsencode(spoof) + b"\x00")
            with patch.object(self_identity.os, "readlink", return_value="/usr/bin/python3"):
                self.assertFalse(self_identity.is_hearthav_process(fake_proc))
                self.assertFalse(deception._is_hearthav_process(fake_proc))

    def test_accepts_anchored_hearthav_entrypoint_with_multiple_flags(self):
        """Real python3 -I -B -S <HERE>/hearthav scan (script at argv[4]) must pass."""
        with tempfile.TemporaryDirectory(prefix="hearthav-real-") as tmp:
            fake_proc = Path(tmp) / "99998"
            fake_proc.mkdir()
            hearthav_path = self_identity.HERE / "hearthav"
            (fake_proc / "cmdline").write_bytes(
                b"/usr/bin/python3\x00-I\x00-B\x00-S\x00" + os.fsencode(hearthav_path) + b"\x00scan\x00"
            )
            # check-source.py runs from a /tmp staging copy; production strictly rejects /tmp dirs.
            here_in_tmp = str(self_identity.HERE).startswith(("/tmp/", "/var/tmp/"))
            real_verified_dir = self_identity._is_verified_hearth_dir
            def verified_dir_for_here(directory, uid):
                resolved = Path(directory).resolve()
                here_resolved = self_identity.HERE.resolve()
                if here_in_tmp and (resolved == here_resolved or resolved.parent == here_resolved / "src"):
                    return True
                return real_verified_dir(directory, uid)
            with patch.object(self_identity.os, "readlink", return_value="/usr/bin/python3"), \
                    _patch_python_stat_root(), \
                    patch.object(self_identity, "_is_verified_hearth_dir", side_effect=verified_dir_for_here):
                self.assertTrue(self_identity.is_hearthav_process(fake_proc))
                self.assertTrue(deception._is_hearthav_process(fake_proc))

    def test_rejects_python_dash_c_flag(self):
        with tempfile.TemporaryDirectory(prefix="hearthav-dashc-") as tmp:
            fake_proc = Path(tmp) / "99997"
            fake_proc.mkdir()
            (fake_proc / "cmdline").write_bytes(
                b"/usr/bin/python3\x00-IB\x00-c\x00" + os.fsencode(self_identity.HERE / "hearthav") + b"\x00"
            )
            with patch.object(self_identity.os, "readlink", return_value="/usr/bin/python3"):
                self.assertFalse(self_identity.is_hearthav_process(fake_proc))

    def test_managed_decoy_records_verifies_hmac_and_detects_tamper(self):
        with tempfile.TemporaryDirectory(prefix="hearthav-decoy-id-") as tmp:
            home = Path(tmp) / "home"
            state = Path(tmp) / "state"
            (home / "Documents").mkdir(parents=True, mode=0o700)
            state.mkdir(mode=0o700)
            manifest = deception.provision(home, state)
            records = self_identity.managed_decoy_records((state,))
            self.assertEqual(len(records), len(manifest["decoys"]))
            for item in manifest["decoys"]:
                st = Path(item["path"]).lstat()
                self.assertTrue(self_identity.is_managed_decoy_stat(st, records))
            # If a decoy is modified (new content/ctime/inode), is_managed_decoy_stat fails closed!
            doc = Path(next(d["path"] for d in manifest["decoys"] if d["role"] == "doc_ransom"))
            replacement = doc.with_name(doc.name + ".new")
            replacement.write_bytes(b"attacker payload")
            os.replace(replacement, doc)
            self.assertFalse(self_identity.is_managed_decoy_stat(doc.lstat(), records))
            # Two writes can share the same timestamp on a fast filesystem.
            # Keep size and apparent metadata identical while checking the real bytes.
            index = state / "decoy-inodes.json"
            stamp, lstat = index.lstat(), Path.lstat
            body = index.read_text(encoding="ascii")
            mac = json.loads(body)["mac"]
            index.write_text(body.replace(mac, "0" * len(mac)), encoding="ascii")
            self.assertEqual(index.stat().st_size, stamp.st_size)
            with patch.object(Path, "lstat", lambda p: stamp if p == index else lstat(p)):
                self.assertEqual(self_identity.managed_decoy_records((state,)), {})

    def test_offline_decoy_view_expires_when_monitor_takes_existing_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            home, state = Path(tmp) / "home", Path(tmp) / "state"
            (home / "Documents").mkdir(parents=True, mode=0o700)
            state.mkdir(mode=0o700)
            deception.provision(home, state)
            with (state / "monitor.lock").open("a") as lock:
                initial = self_identity.managed_decoy_records((state,))
                self.assertTrue(initial)
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertEqual(self_identity.managed_decoy_records((state,)), {})
            self.assertEqual(self_identity.managed_decoy_records((state,)), initial)

    def test_in_process_suppress_self_read_blocks_cold_trap_false_alarm(self):
        with tempfile.TemporaryDirectory(prefix="hearthav-selfread-") as tmp:
            home = Path(tmp) / "home"
            state = Path(tmp) / "state"
            docs = home / "Documents"
            docs.mkdir(parents=True, mode=0o700)
            state.mkdir(mode=0o700)
            old_doc = docs / "archive.txt"
            old_doc.write_bytes(b"old content\n" * 200)
            old_ts = time.time() - 60 * 86400
            os.utime(old_doc, (old_ts, old_ts))
            emitted = []
            mgr = deception.DeceptionManager(
                lambda *a, **kw: emitted.append((a, kw)),
                home=home, state_dir=state, active_sockets=False,
            )
            self.addCleanup(mgr.close)
            self.assertEqual(mgr.refresh_cold_pool(time.monotonic(), force=True), 1)
            with self_identity.suppress_self_read(old_doc):
                _ = old_doc.read_bytes()
            mgr.poll(time.monotonic())
            self.assertEqual(emitted, [])

    def test_observe_candidate_rejects_active_scan_roots(self):
        with tempfile.TemporaryDirectory(prefix="hearthav-cand-") as tmp:
            home = Path(tmp) / "home"
            state = Path(tmp) / "state"
            (home / "Downloads").mkdir(parents=True, mode=0o700)
            (home / "Documents").mkdir(parents=True, mode=0o700)
            state.mkdir(mode=0o700)
            dl_file = home / "Downloads" / "old.pdf"
            doc_file = home / "Documents" / "old.pdf"
            for f in (dl_file, doc_file):
                f.write_bytes(b"x" * 2048)
                old_ts = time.time() - 60 * 86400
                os.utime(f, (old_ts, old_ts))
            mgr = deception.DeceptionManager(lambda *a, **kw: None, home=home, state_dir=state, active_sockets=False)
            self.addCleanup(mgr.close)
            mgr.observe_candidate(dl_file, dl_file.lstat())
            mgr.observe_candidate(doc_file, doc_file.lstat())
            self.assertNotIn(str(dl_file), mgr.cold_candidates)
            self.assertIn(str(doc_file), mgr.cold_candidates)

    def test_hearthav_comm_not_poisoned_as_spoofed_python3(self):
        """Regression for T3-02: hearthav (python3 shebang) must verify cleanly, never spoofed:*."""
        with tempfile.TemporaryDirectory(prefix="hearthav-verify-") as tmp:
            fake_proc = Path(tmp) / "99996"
            fake_proc.mkdir()
            (fake_proc / "cmdline").write_bytes(
                b"/usr/bin/python3\x00-I\x00" + os.fsencode(self_identity.HERE / "hearthav") + b"\x00scan\x00"
            )
            here_in_tmp = str(self_identity.HERE).startswith(("/tmp/", "/var/tmp/"))
            real_verified_dir = self_identity._is_verified_hearth_dir
            def verified_dir_for_here(directory, uid):
                resolved = Path(directory).resolve()
                here_resolved = self_identity.HERE.resolve()
                if here_in_tmp and (resolved == here_resolved or resolved.parent == here_resolved / "src"):
                    return True
                return real_verified_dir(directory, uid)
            with patch.object(self_identity.os, "readlink", return_value="/usr/bin/python3"), \
                    _patch_python_stat_root(), \
                    patch.object(self_identity, "_is_verified_hearth_dir", side_effect=verified_dir_for_here):
                ok, base = deception._verify_proc_exe_matches_comm(fake_proc, "hearthav", "/usr/bin/python3")
            self.assertTrue(ok)
            self.assertEqual(base, "python3")

    def test_monitor_shadow_record_and_immune_major_do_not_crash(self):
        """Regression for V2-054: no broken post-write record_pre_write, esys_guard populated, M5 alerted."""
        import hearth_immune
        with tempfile.TemporaryDirectory(prefix="hearthav-moncrash-") as tmp:
            docs = Path(tmp) / "Documents"
            docs.mkdir()
            note = docs / "note.txt"
            note.write_text("hello world", encoding="utf-8")
            fake_shadow = Mock()
            fake_esys = SimpleNamespace(extra_protected_pids=frozenset())
            fake_immune = SimpleNamespace(
                shadow=fake_shadow,
                esys_guard=fake_esys,
                reflex=SimpleNamespace(esys_guard=fake_esys),
                handle_signal=Mock(return_value=SimpleNamespace(status=hearth_immune.HealStatus.ESCALATED_M5)),
            )
            mon = monitor.Monitor.__new__(monitor.Monitor)
            mon.watches = Mock(read=Mock(return_value=[(note, bh.CLOSE_WRITE)]))
            mon.root_paths = set()
            mon.roots = []
            mon.bulk = [docs]
            mon.burst = Mock()
            mon.immune = fake_immune
            mon.deception = SimpleNamespace(recent_attributed_proc=Mock(return_value=(424242, 9911)))
            mon.tasks = Mock()
            mon.quick = Mock()
            mon.sweeps = []
            mon.reset_at = None
            mon.log = Mock()
            mon.problem = Mock()
            # Post-IN_CLOSE_WRITE must NOT synchronously call record_pre_write on the main loop
            mon.handle()
            fake_shadow.record_pre_write.assert_not_called()
            # _dispatch_immune_major must populate esys_guard and emit immune.escalated_m5 on M5
            with patch("hearth_mesh_bridge.read_proc_start_ticks", return_value=9911), \
                    patch.object(self_identity, "is_hearthav_process", return_value=False), \
                    patch.object(self_identity, "hearthav_sibling_pids", return_value=(11111,)):
                mon._dispatch_immune_major()
            self.assertIn(11111, fake_esys.extra_protected_pids)
            fake_immune.handle_signal.assert_called_once()
            sig = fake_immune.handle_signal.call_args.args[0]
            self.assertEqual(sig.pids, (424242,))
            self.assertFalse(sig.canary_tripped)
            self.assertFalse(sig.corroborated)
            self.assertTrue(any(c.args and c.args[0] == "error" and "M5" in " ".join(map(str, c.args))
                                for c in mon.log.emit.call_args_list)
                            or any(c.kwargs.get("rule") == "immune.escalated_m5"
                                   for c in mon.log.emit.call_args_list))

    def test_behavior_appimage_temp_and_etc_permission_denied(self):
        """Benign AppImage /tmp/.mount_ and unprivileged /etc EACCES must not FP; live strict_mount flags unverified /tmp/go-build."""
        self.assertEqual(bh.process_rules("/tmp/.mount_Obsidi1234/obsidian", [b"obsidian"], []), [])
        self.assertEqual(bh.process_rules("/tmp/go-build123/b001/exe/main", [b"main"], []), [])
        self.assertIn("Program running from a temporary directory",
                      bh.process_rules("/tmp/go-build123/b001/exe/main", [b"main"], [], strict_mount=True))
        self.assertIn("Program running from a temporary directory",
                      bh.process_rules("/tmp/dropper", [b"/tmp/dropper"], []))
        emitted = []
        with patch.object(bh, "load", return_value=None), patch.object(bh, "save"):
            startup = bh.Startup(lambda *a, **kw: emitted.append(a), lambda *a: None, roots=[Path("/etc/cron.d")])
            with patch.object(bh, "walk", side_effect=lambda root, err, **kw: (err(root / "secret", "Permission denied"), iter(()))[1]):
                startup.check()
        self.assertEqual([e for e in emitted if e[0] == "error"], [])

    def test_adaptive_restore_accepts_integer_json_zero_and_one(self):
        model = adaptive.Model()
        model.samples = 1
        snap = adaptive._GuardState().snapshot(model)
        snap["loss_window"] = [0]
        snap["anchor_mean"] = 0
        snap["peak_drift_l2"] = 0
        restored = adaptive._GuardState.restore(model, snap)
        self.assertEqual(list(restored.loss_window), [0.0])

    def test_response_headroom_falls_back_to_memavailable_without_cgroup_v2(self):
        fake_meminfo = "MemTotal:        8000000 kB\nMemAvailable:    4000000 kB\n"
        real_read = Path.read_text
        real_is_file = Path.is_file

        def fake_read(self, *a, **kw):
            if str(self) == "/proc/meminfo":
                return fake_meminfo
            if str(self) == "/proc/self/cgroup":
                return "1:memory:/\n"
            return real_read(self, *a, **kw)

        def fake_isfile(self):
            if str(self) == "/sys/fs/cgroup/cgroup.controllers":
                return False
            return real_is_file(self)

        with patch.object(Path, "read_text", fake_read), patch.object(Path, "is_file", fake_isfile):
            self.assertEqual(response.headroom(), 4000000 * 1024)

    def test_rejects_ld_gconv_and_ptrace_on_python_and_native_procs(self):
        """S2: non-root Python and native processes fail closed on LD_*/GCONV_PATH or TracerPid != 0."""
        here_in_tmp = str(self_identity.HERE).startswith(("/tmp/", "/var/tmp/"))
        real_verified_dir = self_identity._is_verified_hearth_dir

        def verified_dir_for_here(directory, uid):
            resolved = Path(directory).resolve()
            here_resolved = self_identity.HERE.resolve()
            if here_in_tmp and (resolved == here_resolved or resolved.parent == here_resolved / "src"):
                return True
            return real_verified_dir(directory, uid)

        bad_envs = (
            b"LD_PRELOAD=/tmp/evil.so\x00",
            b"LD_LIBRARY_PATH=/tmp/evil\x00",
            b"GCONV_PATH=/tmp/evil\x00",
        )
        with tempfile.TemporaryDirectory(prefix="hearthav-s2-") as tmp:
            root = Path(tmp)
            # 1. Python entrypoint
            py_proc = root / "99990"
            py_proc.mkdir()
            (py_proc / "cmdline").write_bytes(
                b"/usr/bin/python3\x00-I\x00" + os.fsencode(self_identity.HERE / "hearthav") + b"\x00scan\x00"
            )
            with patch.object(self_identity.os, "readlink", return_value="/usr/bin/python3"), \
                    _patch_python_stat_root(), \
                    patch.object(self_identity, "_is_verified_hearth_dir", side_effect=verified_dir_for_here):
                (py_proc / "status").write_text("Name:\tpython3\nTracerPid:\t0\n", encoding="utf-8")
                (py_proc / "environ").write_bytes(b"PATH=/usr/bin\x00LD_PRELOAD=\x00")
                self.assertTrue(self_identity.is_hearthav_process(py_proc))
                for env_bytes in bad_envs:
                    (py_proc / "environ").write_bytes(env_bytes)
                    self.assertFalse(self_identity.is_hearthav_process(py_proc), env_bytes)
                (py_proc / "environ").write_bytes(b"PATH=/usr/bin\x00")
                (py_proc / "status").write_text("Name:\tpython3\nTracerPid:\t1234\n", encoding="utf-8")
                self.assertFalse(self_identity.is_hearthav_process(py_proc))
                # Strict mode fails closed when status file is absent.
                (py_proc / "status").unlink()
                self.assertFalse(self_identity._proc_is_untraced(py_proc, strict=True))
                self.assertTrue(self_identity._proc_is_untraced(py_proc, strict=False))

            # 2. Branch 1 (SYSTEM_EXECUTABLES)
            sys_bin = root / "hearth-ctl"
            sys_bin.write_bytes(b"\x7fELF")
            os.chmod(sys_bin, 0o755)
            sys_proc = root / "99991"
            sys_proc.mkdir()
            sys_uid = os.getuid()
            with patch.object(self_identity, "SYSTEM_EXECUTABLES", frozenset({str(sys_bin)})), \
                    patch.object(self_identity, "_system_root_uids", return_value=frozenset({sys_uid})), \
                    patch.object(self_identity.os, "readlink", return_value=str(sys_bin)):
                (sys_proc / "status").write_text("Name:\thearth-ctl\nTracerPid:\t0\n", encoding="utf-8")
                (sys_proc / "environ").write_bytes(b"PATH=/usr/bin\x00")
                self.assertTrue(self_identity.is_hearthav_process(sys_proc))
                for env_bytes in bad_envs:
                    (sys_proc / "environ").write_bytes(env_bytes)
                    self.assertFalse(self_identity.is_hearthav_process(sys_proc), env_bytes)
                (sys_proc / "environ").write_bytes(b"PATH=/usr/bin\x00")
                (sys_proc / "status").write_text("Name:\thearth-ctl\nTracerPid:\t555\n", encoding="utf-8")
                self.assertFalse(self_identity.is_hearthav_process(sys_proc))

            # 3. Branch 2 (LOCAL_NATIVE_NAMES)
            local_dir = root / "local"
            local_dir.mkdir(mode=0o700)
            local_bin = local_dir / "hearth-engine"
            local_bin.write_bytes(b"\x7fELF")
            os.chmod(local_bin, 0o755)
            nat_proc = root / "99992"
            nat_proc.mkdir()
            with patch.object(self_identity, "SYSTEM_EXECUTABLES", frozenset()), \
                    patch.object(self_identity, "_is_verified_hearth_dir", return_value=True), \
                    patch.object(self_identity.os, "readlink", return_value=str(local_bin)):
                (nat_proc / "status").write_text("Name:\thearth-engine\nTracerPid:\t0\n", encoding="utf-8")
                (nat_proc / "environ").write_bytes(b"PATH=/usr/bin\x00")
                self.assertTrue(self_identity.is_hearthav_process(nat_proc))
                for env_bytes in bad_envs:
                    (nat_proc / "environ").write_bytes(env_bytes)
                    self.assertFalse(self_identity.is_hearthav_process(nat_proc), env_bytes)
                (nat_proc / "environ").write_bytes(b"PATH=/usr/bin\x00")
                (nat_proc / "status").write_text("Name:\thearth-engine\nTracerPid:\t777\n", encoding="utf-8")
                self.assertFalse(self_identity.is_hearthav_process(nat_proc))

    def test_wave3a_root_proc_clean_no_nobody_root_and_anchored_state_dirs(self):
        # 1. _system_root_uids never trusts UID 65534 (nobody), even if /usr/bin reports 65534
        self_identity._system_root_uids.cache_clear()
        with patch.object(self_identity.os, "stat", return_value=SimpleNamespace(st_uid=65534)):
            self.assertEqual(self_identity._system_root_uids(), frozenset({0}))
            self.assertNotIn(65534, self_identity._system_root_uids())
        self_identity._system_root_uids.cache_clear()

        # 2. _proc_is_clean checks readable status/environ even for proc_uid == 0, while EACCES stays non-fatal
        with tempfile.TemporaryDirectory(prefix="hearthav-rootclean-") as tmp:
            proc_dir = Path(tmp) / "42"
            proc_dir.mkdir()
            (proc_dir / "status").write_text("Name:\thearthd\nTracerPid:\t0\n", encoding="utf-8")
            (proc_dir / "environ").write_bytes(b"PATH=/usr/bin\x00")
            self.assertTrue(self_identity._proc_is_clean(proc_dir, 0, 1000))
            for bad_env in (b"LD_PRELOAD=/tmp/evil.so\x00", b"LD_AUDIT=/tmp/a.so\x00", b"GCONV_PATH=/tmp/g\x00"):
                (proc_dir / "environ").write_bytes(bad_env)
                self.assertFalse(self_identity._proc_is_clean(proc_dir, 0, 1000), bad_env)
            (proc_dir / "environ").write_bytes(b"PATH=/usr/bin\x00")
            (proc_dir / "status").write_text("Name:\thearthd\nTracerPid:\t999\n", encoding="utf-8")
            self.assertFalse(self_identity._proc_is_clean(proc_dir, 0, 1000))
            # Unprivileged caller encountering PermissionError on root environ/status stays non-fatal
            (proc_dir / "status").write_text("Name:\thearthd\nTracerPid:\t0\n", encoding="utf-8")
            orig_read_bytes = Path.read_bytes
            orig_read_text = Path.read_text
            def _deny_env(p, *a, **kw):
                if p == proc_dir / "environ":
                    raise PermissionError("denied")
                return orig_read_bytes(p, *a, **kw)
            def _deny_status(p, *a, **kw):
                if p == proc_dir / "status":
                    raise PermissionError("denied")
                return orig_read_text(p, *a, **kw)
            with patch.object(Path, "read_bytes", _deny_env), patch.object(Path, "read_text", _deny_status):
                self.assertTrue(self_identity._proc_is_clean(proc_dir, 0, 1000))
            # _verify_python_proc also rejects traced root Python processes when status is readable
            (proc_dir / "cmdline").write_bytes(
                b"/usr/bin/python3\x00-I\x00" + os.fsencode(self_identity.HERE / "hearthav") + b"\x00scan\x00"
            )
            (proc_dir / "status").write_text("Name:\tpython3\nTracerPid:\t321\n", encoding="utf-8")
            self.assertFalse(self_identity._verify_python_proc(proc_dir, 1000, 0))

        # 3. state_directories ignores untrusted $HOME and rejects XDG_STATE_HOME outside passwd home
        with tempfile.TemporaryDirectory(prefix="hearthav-statedir-") as tmp:
            canon = Path(tmp) / "home"
            canon.mkdir(mode=0o700)
            outside = Path(tmp) / "outside"
            outside.mkdir(mode=0o700)
            inside = canon / ".custom-state"
            inside.mkdir(mode=0o700)
            escape = canon / "escape-link"
            escape.symlink_to(outside)
            subdir = "hearthav-desktop" if self_identity._is_desktop_install_mode() else "hearthav"
            default_expected = (canon / ".local" / "state" / subdir,)
            with patch.object(self_identity, "_user_home_dir", return_value=canon):
                with patch.dict(os.environ, {"HOME": str(outside), "XDG_STATE_HOME": ""}, clear=False):
                    self.assertEqual(self_identity.state_directories(), default_expected)
                with patch.dict(os.environ, {"HOME": str(outside), "XDG_STATE_HOME": str(outside)}, clear=False):
                    self.assertEqual(self_identity.state_directories(), default_expected)
                with patch.dict(os.environ, {"XDG_STATE_HOME": str(canon / ".." / "outside")}, clear=False):
                    self.assertEqual(self_identity.state_directories(), default_expected)
                with patch.dict(os.environ, {"XDG_STATE_HOME": str(escape)}, clear=False):
                    self.assertEqual(self_identity.state_directories(), default_expected)
                with patch.dict(os.environ, {"XDG_STATE_HOME": str(inside)}, clear=False):
                    self.assertEqual(self_identity.state_directories(), (inside / subdir,))
            # Fail closed to /nonexistent when neither passwd nor Path.home() is available
            with patch.object(self_identity, "_user_home_dir", return_value=None):
                self.assertEqual(self_identity.state_directories(), (Path("/nonexistent") / ".local" / "state" / subdir,))


if __name__ == "__main__":
    unittest.main()
