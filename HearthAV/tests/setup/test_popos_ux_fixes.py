# SPDX-License-Identifier: GPL-2.0-only
"""Regression and adversarial tests for Pop!_OS UX, Start Watching, Timeshift, Progress, Installer, and Unlock."""
import hashlib
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401

import deception
import monitor
import offline_ui
import recovery
import scanner
import setup_desktop as setup
from boot_rescue.offline_boot import host, premount


class StartWatchingTests(unittest.TestCase):
    def test_monitor_imports_home_and_sync_immune_does_not_raise_nameerror(self):
        self.assertTrue(hasattr(monitor, "HOME"))
        self.assertEqual(monitor.HOME, scanner.HOME)
        fake = SimpleNamespace(
            settings={"immune_heal": True, "watch_processes": True},
            immune=None,
            bulk=[],
        )
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            state_dir.mkdir()
            engine_mock = Mock()
            with patch.object(monitor.events, "STATE", state_dir), \
                    patch("hearth_immune.available", return_value=True), \
                    patch("hearth_immune.ImmuneEngine", return_value=engine_mock) as ctor:
                monitor.Monitor._sync_immune(fake)
            ctor.assert_called_once()
            self.assertIs(fake.immune, engine_mock)


class TimeshiftExclusionTests(unittest.TestCase):
    def test_scanner_skips_only_root_owned_canonical_timeshift_dirs(self):
        root_dir = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        user_dir = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=1000)
        writable_dir = SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_uid=0)
        reg_file = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0)

        for allowed in (
            Path("/timeshift/snapshots"),
            Path("/timeshift/snapshots-daily"),
            Path("/timeshift/snapshots-ondemand"),
            Path("/timeshift-btrfs/snapshots"),
            Path("/run/timeshift"),
            Path("/mnt/backup/timeshift/snapshots"),
            Path("/media/user/usb/timeshift/snapshots-weekly"),
        ):
            self.assertTrue(scanner.is_timeshift_snapshot_dir(allowed, root_dir), str(allowed))
            self.assertFalse(scanner.is_timeshift_snapshot_dir(allowed, user_dir), str(allowed))
            self.assertFalse(scanner.is_timeshift_snapshot_dir(allowed, writable_dir), str(allowed))
            self.assertFalse(scanner.is_timeshift_snapshot_dir(allowed, reg_file), str(allowed))

        for must_not_skip in (
            Path("/home/user/timeshift/snapshots"),
            Path("/tmp/timeshift/snapshots"),
            Path("/timeshift/other"),
            Path("/var/log/timeshift"),
        ):
            self.assertFalse(scanner.is_timeshift_snapshot_dir(must_not_skip, root_dir), str(must_not_skip))

    def test_recovery_skips_only_root_owned_canonical_timeshift_keys(self):
        root_dir = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        user_dir = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=1000)
        writable_dir = SimpleNamespace(st_mode=stat.S_IFDIR | 0o775, st_uid=0)

        for key in ("root/timeshift/snapshots", "root/timeshift/snapshots-boot",
                    "root/timeshift-btrfs/snapshots", "root/run/timeshift"):
            self.assertTrue(recovery.is_timeshift_snapshot_key(key, root_dir), key)
            self.assertFalse(recovery.is_timeshift_snapshot_key(key, user_dir), key)
            self.assertFalse(recovery.is_timeshift_snapshot_key(key, writable_dir), key)

        self.assertFalse(recovery.is_timeshift_snapshot_key("root/home/alice/timeshift/snapshots", root_dir))
        self.assertFalse(recovery.is_timeshift_snapshot_key("root/usr/bin", root_dir))

    def test_deception_recognizes_timeshift_and_rejects_unprivileged_run_timeshift(self):
        self.assertIn("timeshift", deception.BENIGN_READER_NAMES)
        self.assertIn("timeshift-gtk", deception.BENIGN_READER_NAMES)
        with tempfile.TemporaryDirectory() as tmp:
            fake_run = Path(tmp) / "timeshift"
            fake_run.mkdir(mode=0o755)
            (fake_run / "99999").mkdir(mode=0o755)
            with patch.object(deception, "Path", side_effect=lambda p: fake_run if p == "/run/timeshift" else Path(p)):
                # Unprivileged directory (st_uid != 0) must never pass.
                if os.getuid() != 0:
                    self.assertFalse(deception._timeshift_backup_active())


class ProgressReportingTests(unittest.TestCase):
    def test_recovery_walk_percent_clamps_and_blends_inodes_and_bytes(self):
        w = recovery.Walk(lambda fd, key: ("", []))
        self.assertIsNone(w.percent())
        w.total_inodes = 1000
        w.total_bytes = 10000
        w.d["entries"] = 500
        w.d["bytes"] = 5000
        self.assertEqual(w.percent(), 50)
        w.d["entries"] = 2000
        w.d["bytes"] = 20000
        self.assertEqual(w.percent(), 99)

    def test_premount_console_renders_percentage_bar(self):
        ui = premount.Console()
        ui.info = {"engine": "1.5.0", "database": 27000, "signatures": 8500000}
        ui.workers = 4
        ui.percent = 64
        ui.skipped_snapshots = 2
        frame = "\n".join(ui.frame("Inspecting the system drive", {"submitted": 1200, "bytes": 0}, "Hint"))
        self.assertIn("64%", frame)
        self.assertIn("Timeshift skips", frame)

    def test_setup_guide_step_prints_percentage(self):
        guide = setup.Guide(terminal=True)
        buf = io.StringIO()
        with patch.object(sys, "stdout", buf):
            guide.step("Building scanner…", 68)
        self.assertIn("[ 68%] Building scanner…", buf.getvalue())


def _synthetic_deb_bytes(pkg, data_entries):
    def _ar(name, payload):
        hdr = f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(payload):<10}`\n".encode("ascii")
        return hdr + payload + (b"\n" if len(payload) % 2 else b"")

    def _tar(items):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for item in items:
                info = tarfile.TarInfo(name=item["name"])
                info.uid = 0
                info.gid = 0
                info.uname = "root"
                info.gname = "root"
                data = item["data"]
                info.type = tarfile.REGTYPE
                info.mode = item.get("mode", 0o644)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        return buf.getvalue()

    ctrl = (
        f"Package: {pkg}\nVersion: 4.1.0\nArchitecture: amd64\n"
        f"Maintainer: Test <test@example.invalid>\nDescription: Synthetic test deb\n"
    ).encode("utf-8")
    return (
        b"!<arch>\n"
        + _ar("debian-binary", b"2.0\n")
        + _ar("control.tar.gz", _tar([{"name": "./control", "data": ctrl}]))
        + _ar("data.tar.gz", _tar(data_entries))
    )


def _valid_offline_deb_bytes():
    boot = ROOT / "boot_rescue/offline_boot"
    return _synthetic_deb_bytes("hearthav-offline", [
        {"name": "./usr/lib/hearthav-offline/host.py", "data": (boot / "host.py").read_bytes()},
        {"name": "./usr/lib/hearthav-offline/rescue-options", "data": (boot / "rescue-options").read_bytes()},
        {"name": "./usr/lib/hearthav-offline/offline_report.py", "data": _paths.source_path("offline_report.py").read_bytes()},
        {"name": "./usr/lib/systemd/system/hearthav-offline.service",
         "data": (boot / "hearthav-offline.service").read_bytes()},
    ])


def _valid_rescue_deb_bytes():
    return _synthetic_deb_bytes("hearthav-rescue", [
        {"name": "./usr/lib/hearthav-rescue-image/vmlinuz", "data": b"kernel" * 16},
        {"name": "./usr/lib/hearthav-rescue-image/initrd.img", "data": b"initrd" * 16},
    ])


class InstallerBundlingTests(unittest.TestCase):
    def test_build_setup_embeds_pinned_offline_deb_preserving_source_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            deb = work / "HearthAV-Offline-amd64.deb"
            deb_payload = _valid_offline_deb_bytes()
            deb.write_bytes(deb_payload)
            out = work / "HearthAV-Setup.run"
            subprocess.run([sys.executable, "-IB", str(ROOT / "packaging/build-setup.py"),
                            "--offline", str(deb), str(out)], check=True, cwd="/")
            # Source check must still pass when offline companion is embedded.
            subprocess.run([sys.executable, "-IB", str(ROOT / "packaging/build-setup.py"),
                            "--check-source", str(out)], check=True, cwd="/")
            with zipfile.ZipFile(out) as zf:
                self.assertEqual(zf.read("offline.deb"), deb_payload)
                setup_src = zf.read("setup_desktop.py").decode("utf-8")
                expected_pin = repr((len(deb_payload), hashlib.sha256(deb_payload).hexdigest()))
                self.assertIn(f"OFFLINE_PIN = {expected_pin}", setup_src)

    def test_build_setup_embeds_rescue_and_offline_sources_in_single_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            offline_deb = work / "HearthAV-Offline-amd64.deb"
            rescue_deb = work / "HearthAV-Rescue-amd64.deb"
            offline_bytes = _valid_offline_deb_bytes()
            rescue_bytes = _valid_rescue_deb_bytes()
            offline_deb.write_bytes(offline_bytes)
            rescue_deb.write_bytes(rescue_bytes)
            out = work / "HearthAV-Setup.run"
            subprocess.run([sys.executable, "-IB", str(ROOT / "packaging/build-setup.py"),
                            "--offline", str(offline_deb), "--rescue", str(rescue_deb), str(out)],
                           check=True, cwd="/")
            subprocess.run([sys.executable, "-IB", str(ROOT / "packaging/build-setup.py"),
                            "--check-source", str(out)], check=True, cwd="/")
            with zipfile.ZipFile(out) as zf:
                names = set(zf.namelist())
                self.assertIn("offline.deb", names)
                self.assertIn("rescue.deb", names)
                self.assertIn("rescue_iso.py", names)
                self.assertFalse(any(name.endswith(".iso") for name in names))
                self.assertIn("build-offline.py", names)
                self.assertIn("offline_boot/unlock-banner", names)
                self.assertEqual(zf.getinfo("rescue.deb").compress_type, zipfile.ZIP_STORED)
                setup_src = zf.read("setup_desktop.py").decode("utf-8")
                rpin = (len(rescue_bytes), hashlib.sha256(rescue_bytes).hexdigest())
                self.assertIn(f"RESCUE_PIN = {repr(rpin)}", setup_src)

            # Verify on-demand streaming extraction and SHA-256 verification.
            logs = []
            fake_guide = SimpleNamespace(log=logs.append)
            extracted = work / "extracted-rescue.deb"
            with patch.object(setup, "RESCUE_PIN", rpin), \
                    patch.dict(os.environ, {"HEARTHAV_BUNDLE_ARCHIVE": str(out)}), \
                    patch.object(setup, "executable", return_value=True), \
                    patch.object(subprocess, "check_output", return_value="hearthav-rescue\tamd64\n"):
                self.assertTrue(setup._embedded_rescue_available())
                verified = setup._extract_embedded_rescue(fake_guide, extracted)
            self.assertEqual(verified, extracted)
            self.assertEqual(extracted.read_bytes(), rescue_bytes)
            self.assertTrue(any("Extracted" in line and "100%" in line for line in logs))

            # Tampered pin must fail closed and delete extracted output.
            bad_extracted = work / "bad-rescue.deb"
            with patch.object(setup, "RESCUE_PIN", (len(rescue_bytes), "0" * 64)), \
                    patch.dict(os.environ, {"HEARTHAV_BUNDLE_ARCHIVE": str(out)}):
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    setup._extract_embedded_rescue(fake_guide, bad_extracted)
            self.assertFalse(bad_extracted.exists())

    def test_verbose_installer_streams_sanitized_stdout_and_stderr_lines(self):
        logs = []
        streaming_guide = SimpleNamespace(stream_output=True, log=logs.append)
        cmd = [sys.executable, "-c",
               "import sys; sys.stdout.write('\\x1b[31mstep one\\x1b[0m\\nline two\\rline three\\n'); "
               "sys.stderr.write('stderr line\\n')"]
        setup.run(cmd, "failed", guide=streaming_guide)
        self.assertTrue(logs[0].startswith("$ "))
        self.assertIn("step one", logs)
        self.assertIn("line two", logs)
        self.assertIn("line three", logs)
        self.assertIn("stderr line", logs)
        self.assertFalse(any("\x1b" in line for line in logs))

    def test_verified_deb_rejects_symlinks_world_writable_and_bad_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            real = work / "HearthAV-Offline-amd64.deb"
            data = b"sample-deb-bytes"
            real.write_bytes(data)
            real.chmod(0o644)
            pin = (len(data), hashlib.sha256(data).hexdigest())

            link = work / "link.deb"
            link.symlink_to(real)
            self.assertIsNone(setup._verified_deb(link, "hearthav-offline", pin=pin))

            self.assertIsNone(setup._verified_deb(real, "hearthav-offline", pin=(len(data), "0" * 64)))

            real.chmod(0o666)
            self.assertIsNone(setup._verified_deb(real, "hearthav-offline", pin=pin))
            real.chmod(0o644)

            with patch.object(setup, "executable", return_value=True), \
                    patch.object(subprocess, "check_output", return_value="hearthav-offline\tamd64\n"):
                self.assertEqual(setup._verified_deb(real, "hearthav-offline", pin=pin), real)
            with patch.object(setup, "executable", return_value=True), \
                    patch.object(subprocess, "check_output", return_value="other-pkg\tamd64\n"):
                self.assertIsNone(setup._verified_deb(real, "hearthav-offline", pin=pin))


class OfflineAndUnlockTests(unittest.TestCase):
    def test_secure_boot_enabled_parses_efi_var(self):
        with tempfile.TemporaryDirectory() as tmp:
            var = Path(tmp) / "SecureBoot"
            var.write_bytes(b"\x06\x00\x00\x00\x01")
            with patch.object(offline_ui, "SECURE_BOOT", var):
                self.assertTrue(offline_ui.secure_boot_enabled())
            var.write_bytes(b"\x06\x00\x00\x00\x00")
            with patch.object(offline_ui, "SECURE_BOOT", var):
                self.assertFalse(offline_ui.secure_boot_enabled())

    def test_rescue_unlock_ui_validation_and_readonly_cryptsetup(self):
        from boot_rescue.rescue import unlock_ui
        valid_dev = "/dev/mapper/hearthav-" + "a" * 24
        valid_map = "hearthav-" + "b" * 24
        self.assertTrue(unlock_ui.DEVICE_RE.fullmatch(valid_dev))
        self.assertTrue(unlock_ui.MAPPER_RE.fullmatch(valid_map))
        self.assertIsNone(unlock_ui.DEVICE_RE.fullmatch("/dev/mapper/../evil"))
        self.assertIsNone(unlock_ui.MAPPER_RE.fullmatch("--option"))

        with patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run_mock:
            rc = unlock_ui.unlock_attempt("/usr/sbin/cryptsetup", valid_dev, valid_map, b"secret-pass")
        self.assertEqual(rc, 0)
        args = run_mock.call_args.args[0]
        self.assertEqual(args, [
            "/usr/sbin/cryptsetup", "open", "--type", "luks", "--readonly",
            "--disable-external-tokens", "--key-file", "-", valid_dev, valid_map,
        ])
        self.assertEqual(run_mock.call_args.kwargs["input"], b"secret-pass")

    def test_host_progress_banner_and_unlock_banner_script_syntax(self):
        banner = ROOT / "boot_rescue" / "offline_boot" / "unlock-banner"
        self.assertTrue(banner.is_file())
        res = subprocess.run(["/bin/sh", "-n", str(banner)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)


class SourceInstallerScriptTests(unittest.TestCase):
    def test_install_hearthav_script_syntax_help_and_check(self):
        script = ROOT.parent / "install-hearthav.sh"
        self.assertTrue(script.is_file())
        self.assertTrue(os.access(script, os.X_OK))
        for p in _paths.installer_script_paths(ROOT.parent):
            syntax = subprocess.run(["/bin/bash", "-n", str(p)], capture_output=True, text=True)
            self.assertEqual(syntax.returncode, 0, f"{p}: {syntax.stderr}")
        help_res = subprocess.run([str(script), "--help"], capture_output=True, text=True, timeout=15)
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        self.assertIn("--check", help_res.stdout)
        self.assertIn("--gui", help_res.stdout)
        self.assertIn("--uninstall", help_res.stdout)
        self.assertIn("--purge", help_res.stdout)
        self.assertIn("--install-rescue", help_res.stdout)
        self.assertIn("~/HearthAV-Rescue/", help_res.stdout)
        self.assertIn("--no-rescue", help_res.stdout)
        self.assertIn("--no-bpf-lsm", help_res.stdout)
        self.assertIn("--rebuild", help_res.stdout)
        check_res = subprocess.run([str(script), "--check"], capture_output=True, text=True, timeout=15)
        self.assertEqual(check_res.returncode, 0, check_res.stderr)
        self.assertIn("Preview Only (--check)", check_res.stdout)
        self.assertIn("Preview complete (--check)", check_res.stdout)
        no_rescue = subprocess.run(
            [str(script), "--check", "--no-rescue", "--no-bpf-lsm"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(no_rescue.returncode, 0, no_rescue.stderr)
        self.assertIn("Preview complete (--check)", no_rescue.stdout)
        bad_res = subprocess.run([str(script), "--unknown-flag"], capture_output=True, text=True, timeout=15)
        self.assertEqual(bad_res.returncode, 2)

    def test_installer_tui_emblem_sanitizer_and_menu_deps(self):
        import installer_tui as tui
        rows, inks = tui.build_emblem(unicode_blocks=True)
        self.assertEqual(len(rows), tui.ART_HEIGHT)
        self.assertEqual(len(rows[0]), tui.ART_WIDTH)
        self.assertTrue(any("█" in r for r in rows))
        self.assertTrue(any("E" in i and "L" in i for i in inks))
        # Noisy apt/partial-load lines are stripped
        self.assertIsNone(tui._sanitize_activity_line("42% [Working]"))
        self.assertIsNone(tui._sanitize_activity_line("Reading database ... 65%"))
        self.assertEqual(tui._sanitize_activity_line("12%\rBuilt hearthd cleanly"), "Built hearthd cleanly")
        # Menu dependency enforcement
        opts = [
            {"id": "unified", "enabled": False, "available": True},
            {"id": "bpf_lsm", "enabled": True, "available": True},
            {"id": "gate", "enabled": True, "available": True},
            {"id": "watch", "enabled": False, "available": True},
            {"id": "enhanced", "enabled": True, "available": True},
            {"id": "offline", "enabled": False, "available": True},
            {"id": "rescue", "enabled": True, "available": True},
        ]
        tui._enforce_option_deps(opts)
        by_id = {o["id"]: o["enabled"] for o in opts}
        self.assertFalse(by_id["bpf_lsm"])
        self.assertFalse(by_id["gate"])
        self.assertFalse(by_id["enhanced"])
        self.assertFalse(by_id["rescue"])

    def test_deception_login_benign_readers_and_ack_dismissal(self):
        self.assertIn("gnome-keyring-d", deception.BENIGN_READER_NAMES)
        self.assertIn("gcr-ssh-agent", deception.BENIGN_READER_NAMES)
        self.assertIn("ssh-agent", deception.BENIGN_READER_NAMES)
        self.assertIn("hearth-ctl", deception.BENIGN_READER_NAMES)
        import desktop
        with tempfile.TemporaryDirectory() as tmp:
            ack_file = Path(tmp) / "deception.ack"
            win = desktop.Window.__new__(desktop.Window)
            win._last_status_data = {"pid": 4321, "deception": {"major_alert": True, "major_count": 1}}
            with patch.object(desktop.Window, "_deception_ack_path", staticmethod(lambda: ack_file)), \
                    patch.object(desktop.events, "STATE", Path(tmp)):
                self.assertFalse(win._deception_acknowledged({"pid": 4321}, {"major_alert": True, "major_count": 1}))
                win._write_deception_ack()
                self.assertTrue(win._deception_acknowledged({"pid": 4321}, {"major_alert": True, "major_count": 1}))
                # A new trap firing (major_count=2) or a new monitor PID immediately un-dismisses
                self.assertFalse(win._deception_acknowledged({"pid": 4321}, {"major_alert": True, "major_count": 2}))
                self.assertFalse(win._deception_acknowledged({"pid": 9999}, {"major_alert": True, "major_count": 1}))

    def test_setup_desktop_yes_and_desktop_shortcut_cli_flags(self):
        res = subprocess.run(
            [sys.executable, "-IB", str(_paths.source_path("setup_desktop.py")), "--help"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--yes", res.stdout)
        self.assertIn("--desktop-shortcut", res.stdout)


    def test_build_rescue_stage_handles_both_cvd_and_cld(self):
        import time
        from importlib.util import module_from_spec, spec_from_file_location
        spec = spec_from_file_location("build_rescue_mod", ROOT / "packaging/build-rescue.py")
        mod = module_from_spec(spec)
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as tmp:
            defs = Path(tmp) / "clamav"
            defs.mkdir()
            (defs / "main.cvd").write_bytes(b"main-cvd")
            (defs / "daily.cvd").write_bytes(b"old-daily-cvd")
            time.sleep(0.01)
            (defs / "daily.cld").write_bytes(b"new-daily-cld")
            (defs / "bytecode.cvd").write_bytes(b"bytecode-cvd")
            out = Path(tmp) / "kit"
            out.mkdir()
            mod.stage(out, defs)
            self.assertTrue((out / "db" / "main.cvd").is_file())
            self.assertTrue((out / "db" / "daily.cld").is_file())
            self.assertFalse((out / "db" / "daily.cvd").exists())
            self.assertTrue((out / "db" / "bytecode.cvd").is_file())


if __name__ == "__main__":
    unittest.main()
