#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic regression & adversarial tests for v2 pre-release audit findings V2-061..V2-065."""
import ast
import errno
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401

import audit
import events
import guard
import notify


def _load_hearthav_cli():
    return runpy.run_path(str(ROOT / "hearthav"))


class TestV2061GuardFreshClamAndBootInventory(unittest.TestCase):
    """V2-061: guard.py zero-import isolation, FreshClam timer/openSUSE units & multi-distro /boot."""

    def test_guard_zero_local_imports_invariant(self):
        tree = ast.parse(_paths.source_path("guard.py").read_text(encoding="utf-8"))
        stdlib = sys.stdlib_module_names
        local_modules = {p.stem for p in ROOT.glob("*.py")}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertIn(top, stdlib, f"Non-stdlib import in guard.py: {top}")
                    self.assertNotIn(top, local_modules, f"Local import in guard.py: {top}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertIn(top, stdlib, f"Non-stdlib import in guard.py: {top}")
                self.assertNotIn(top, local_modules, f"Local import in guard.py: {top}")

    def _run_units_with_responses(self, responses):
        with tempfile.TemporaryDirectory() as tmp:
            wants = Path(tmp) / "wants"
            runtime = Path(tmp) / "run"
            wants.mkdir()
            runtime.mkdir()
            monitor_unit = "hearthav-monitor@alice.service"
            (wants / monitor_unit).touch()

            def fake_show(args, **kwargs):
                unit = args[-1]
                if unit in responses:
                    val = responses[unit]
                    if isinstance(val, Exception):
                        raise val
                    return SimpleNamespace(stdout=val)
                template = unit.replace("@alice", "@")
                return SimpleNamespace(
                    stdout=(
                        "LoadState=loaded\nActiveState=active\nSubState=running\n"
                        "UnitFileState=enabled\nNeedDaemonReload=no\n"
                        f"FragmentPath=/usr/lib/systemd/system/{template}\n"
                    )
                )

            with patch.object(guard, "WANTS", wants), \
                    patch.object(guard, "managed_roster", return_value=None), \
                    patch.object(subprocess, "run", side_effect=fake_show):
                return guard.units(runtime=runtime)

    def test_freshclam_debian13_timer_only_no_false_alerts(self):
        issues = self._run_units_with_responses({
            "clamav-freshclam.service": (
                "LoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=disabled\n"
                "NeedDaemonReload=no\nFragmentPath=/usr/lib/systemd/system/clamav-freshclam.service\n"
            ),
            "clamav-freshclam-once.timer": (
                "LoadState=loaded\nActiveState=active\nSubState=waiting\nUnitFileState=enabled\n"
                "NeedDaemonReload=no\nFragmentPath=/usr/lib/systemd/system/clamav-freshclam-once.timer\n"
            ),
        })
        self.assertEqual(issues, [])

    def test_freshclam_opensuse_daemon_and_timer_and_extended_states(self):
        not_found = "LoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=\n"
        # openSUSE daemon active + enabled-runtime
        issues = self._run_units_with_responses({
            "clamav-freshclam.service": not_found,
            "clamav-freshclam-once.timer": not_found,
            "freshclam.service": (
                "LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled-runtime\n"
                "NeedDaemonReload=no\nFragmentPath=/usr/lib/systemd/system/freshclam.service\n"
            ),
        })
        self.assertEqual(issues, [])

        # openSUSE timer active with every valid systemd enabled/static file state
        for state in ("enabled", "enabled-runtime", "static", "indirect", "alias", "generated"):
            with self.subTest(unit_file_state=state):
                issues = self._run_units_with_responses({
                    "clamav-freshclam.service": not_found,
                    "clamav-freshclam-once.timer": not_found,
                    "freshclam.service": (
                        "LoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=disabled\n"
                        "NeedDaemonReload=no\nFragmentPath=/usr/lib/systemd/system/freshclam.service\n"
                    ),
                    "freshclam.timer": (
                        f"LoadState=loaded\nActiveState=active\nSubState=waiting\nUnitFileState={state}\n"
                        "NeedDaemonReload=no\nFragmentPath=/usr/lib/systemd/system/freshclam.timer\n"
                    ),
                })
                self.assertEqual(issues, [])

    def test_freshclam_adversarial_and_fail_closed_states(self):
        not_found = "LoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=\n"
        masked = "LoadState=masked\nActiveState=inactive\nSubState=dead\nUnitFileState=masked\n"

        # All units missing or masked -> both inactive and not_enabled
        issues = self._run_units_with_responses({
            "clamav-freshclam.service": masked,
            "clamav-freshclam-once.timer": not_found,
            "freshclam.service": not_found,
            "freshclam.timer": not_found,
        })
        self.assertEqual(issues, ["updates_inactive", "updates_not_enabled"])

        # Inactive static unit must NOT pass as enabled (fail closed)
        issues = self._run_units_with_responses({
            "clamav-freshclam.service": (
                "LoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=static\n"
                "NeedDaemonReload=no\nFragmentPath=/usr/lib/systemd/system/clamav-freshclam.service\n"
            ),
            "clamav-freshclam-once.timer": not_found,
            "freshclam.service": not_found,
            "freshclam.timer": not_found,
        })
        self.assertEqual(issues, ["updates_inactive", "updates_not_enabled"])

        # Active but disabled daemon -> updates_not_enabled only
        issues = self._run_units_with_responses({
            "clamav-freshclam.service": (
                "LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=disabled\n"
                "NeedDaemonReload=no\nFragmentPath=/usr/lib/systemd/system/clamav-freshclam.service\n"
            ),
            "clamav-freshclam-once.timer": not_found,
            "freshclam.service": not_found,
            "freshclam.timer": not_found,
        })
        self.assertEqual(issues, ["updates_not_enabled"])

        # Enabled but failed daemon -> updates_inactive only
        issues = self._run_units_with_responses({
            "clamav-freshclam.service": (
                "LoadState=loaded\nActiveState=failed\nSubState=failed\nUnitFileState=enabled\n"
                "NeedDaemonReload=no\nFragmentPath=/usr/lib/systemd/system/clamav-freshclam.service\n"
            ),
            "clamav-freshclam-once.timer": not_found,
            "freshclam.service": not_found,
            "freshclam.timer": not_found,
        })
        self.assertEqual(issues, ["updates_inactive"])

        # Split state: daemon enabled+inactive while timer active+disabled -> fail closed
        issues = self._run_units_with_responses({
            "clamav-freshclam.service": (
                "LoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=enabled\n"
                "NeedDaemonReload=no\nFragmentPath=/usr/lib/systemd/system/clamav-freshclam.service\n"
            ),
            "clamav-freshclam-once.timer": (
                "LoadState=loaded\nActiveState=active\nSubState=waiting\nUnitFileState=disabled\n"
                "NeedDaemonReload=no\nFragmentPath=/usr/lib/systemd/system/clamav-freshclam-once.timer\n"
            ),
            "freshclam.service": not_found,
            "freshclam.timer": not_found,
        })
        self.assertIn("updates_not_enabled", issues)

        # DropInPaths / FragmentPath / NeedDaemonReload overrides on FreshClam units must be caught
        for override_line in (
            "DropInPaths=/etc/systemd/system/clamav-freshclam.service.d/override.conf\n"
            "FragmentPath=/usr/lib/systemd/system/clamav-freshclam.service\nNeedDaemonReload=no\n",
            "FragmentPath=/etc/systemd/system/clamav-freshclam.service\nNeedDaemonReload=no\n",
            "FragmentPath=/usr/lib/systemd/system/clamav-freshclam.service\nNeedDaemonReload=yes\n",
        ):
            issues = self._run_units_with_responses({
                "clamav-freshclam.service": (
                    "LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n"
                    + override_line
                ),
                "clamav-freshclam-once.timer": not_found,
                "freshclam.service": not_found,
                "freshclam.timer": not_found,
            })
            self.assertEqual(issues, ["updates_override"], override_line)

        # Override on active timer unit must also be caught
        issues = self._run_units_with_responses({
            "clamav-freshclam.service": not_found,
            "clamav-freshclam-once.timer": (
                "LoadState=loaded\nActiveState=active\nSubState=waiting\nUnitFileState=enabled\n"
                "FragmentPath=/usr/lib/systemd/system/clamav-freshclam-once.timer\n"
                "DropInPaths=/etc/systemd/system/clamav-freshclam-once.timer.d/evil.conf\n"
            ),
            "freshclam.service": not_found,
            "freshclam.timer": not_found,
        })
        self.assertEqual(issues, ["updates_override"])

        # systemctl error -> updates_check_failed
        issues = self._run_units_with_responses({
            "clamav-freshclam.service": subprocess.CalledProcessError(1, ["systemctl"]),
        })
        self.assertEqual(issues, ["updates_check_failed"])

    def test_wave3a_signed_pkg_transition_checkpoint_anchor_and_snapshot_quota(self):
        # 1. approved_package_transition requires Ed25519 signature when upgrade.pub exists
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            before, after = "a" * 64, "b" * 64
            trans = root / guard.PKG_TRANSITION
            trans.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            trans.parent.chmod(0o755)
            key_path = root / guard.UPGRADE_KEY
            key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            key_path.parent.chmod(0o755)
            boot = root / "proc/sys/kernel/random/boot_id"
            boot.parent.mkdir(parents=True, exist_ok=True)
            boot_id = "73349225-20a5-4b5f-a513-d4ac7ac70004"
            boot.write_text(boot_id + "\n", encoding="ascii")
            seed = root / "ed25519.pem"
            subprocess.check_call(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519", "-out", str(seed)],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            der = subprocess.check_output(["/usr/bin/openssl", "pkey", "-in", str(seed), "-pubout", "-outform", "DER"])
            key_path.write_text(der[-32:].hex() + "\n", encoding="ascii")
            key_path.chmod(0o644)
            with patch.object(guard.time, "clock_gettime", return_value=110) as clock:
                # Unsigned record MUST be rejected when upgrade.pub is present
                trans.write_text(f"{before} {after} 100 220\n", encoding="ascii")
                trans.chmod(0o644)
                self.assertFalse(guard.approved_package_transition(before, after, root, os.getuid()))
                # Validly signed record passes
                body = f"hearth-upgrade-v1 {boot_id} {before} {after} 100 220\n"
                trans.write_text(body, encoding="ascii")
                sig = subprocess.check_output(["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(seed), "-in", str(trans)])
                trans.write_text(body + sig.hex() + "\n", encoding="ascii")
                self.assertTrue(guard.approved_package_transition(before, after, root, os.getuid()))
                self.assertFalse(guard.approved_package_transition(after, before, root, os.getuid()))
                clock.return_value = 220
                self.assertFalse(guard.approved_package_transition(before, after, root, os.getuid()))
                clock.return_value = 110
                # Tampered signature fails closed
                trans.write_text(body + "00" * 64 + "\n", encoding="ascii")
                self.assertFalse(guard.approved_package_transition(before, after, root, os.getuid()))
                # Dangling symlink upgrade.pub fails closed (no downgrade to unsigned)
                key_path.unlink()
                key_path.symlink_to(root / "missing-key.pub")
                trans.write_text(f"{before} {after} 100 220\n", encoding="ascii")
                self.assertFalse(guard.approved_package_transition(before, after, root, os.getuid()))
                # Removing upgrade.pub while hearthd exists still fails closed
                key_path.unlink()
                hd = root / guard.CORE_LIB / "hearthd"
                hd.parent.mkdir(parents=True, exist_ok=True)
                hd.write_bytes(b"stub")
                self.assertFalse(guard.approved_package_transition(before, after, root, os.getuid()))

        # 2. load_checkpoint catches missing-both erasure when external anchor/sentinel exists
        with tempfile.TemporaryDirectory() as tmp:
            cp = Path(tmp) / "checkpoint.json"
            with patch.object(guard, "PERSIST", cp), \
                    patch.object(guard, "UPGRADE_KEY", str(Path(tmp) / "absent-upgrade.pub").lstrip("/")), \
                    patch.object(guard, "managed_generation", return_value=None):
                self.assertEqual(guard.load_checkpoint(), {})
                self.assertEqual(guard.load_checkpoint(anchor_exists=False), {})
                self.assertEqual(guard.load_checkpoint(anchor_exists=True), {"corrupt": True})
                with patch.object(guard, "managed_generation", return_value="f" * 64):
                    self.assertEqual(guard.load_checkpoint(), {"corrupt": True})
                with patch.object(guard, "managed_generation", side_effect=ValueError("missing")):
                    self.assertEqual(guard.load_checkpoint(), {"corrupt": True})
                # Deleting both primary and backup after save_checkpoint leaves .enrolled sentinel
                guard.save_checkpoint({"snapshot": {"entries": {}, "gaps": []}, "problems": []})
                cp.unlink()
                cp.with_suffix(".backup").unlink()
                self.assertEqual(guard.load_checkpoint(), {"corrupt": True})

        # 3. snapshot enforces fair-share per-root quota before global overflow (<= 4096 examined)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            early = root / "etc/cron.d"
            late = root / "etc/udev/rules.d"
            early.mkdir(parents=True)
            late.mkdir(parents=True)
            for i in range(4200):
                (early / f"f{i:04d}").write_bytes(b"x")
            for i in range(80):
                (late / f"r{i:02d}.rules").write_bytes(b"r")
            snap = guard.snapshot(root)
            self.assertIn("entry_limit", snap["gaps"])
            self.assertLessEqual(len(snap["entries"]), 4096)
            for i in range(80):
                self.assertIn(f"etc/udev/rules.d/r{i:02d}.rules", snap["entries"])
            # Exact 4096 examined targets (including etc/cron.d + missing top-level etc/* lstats)
            # must terminate cleanly without infinite loop or false entry_limit
            exact_root = Path(tmp) / "exact"
            cron = exact_root / "etc/cron.d"
            cron.mkdir(parents=True)
            missing_etc = sum(1 for w in guard.WATCH if w.startswith("etc/") and w.count("/") == 1 and w != "etc/cron.d")
            file_count = 4096 - 1 - missing_etc
            for i in range(file_count):
                (cron / f"e{i:04d}").write_bytes(b"x")
            exact_snap = guard.snapshot(exact_root)
            self.assertNotIn("entry_limit", exact_snap["gaps"])
            self.assertEqual(len(exact_snap["entries"]), 1 + file_count)

    def test_guard_system_files_tracks_multidistro_boot_and_arm64_riscv_sdboot(self):
        self.assertIn("usr/lib/systemd/boot/efi/systemd-bootaa64.efi", guard.CORE)
        self.assertIn("usr/lib/systemd/boot/efi/systemd-bootriscv64.efi", guard.CORE)
        py_ver = f"python{sys.version_info.major}.{sys.version_info.minor}"
        boot_files = {
            f"usr/bin/{py_ver}": b"py",
            "boot/vmlinuz-6.8.0": b"vmlinuz",
            "boot/vmlinux-6.8.0": b"vmlinux",
            "boot/Image-6.8.0": b"arm64-image",
            "boot/initrd.img-6.8.0": b"debian-initrd",
            "boot/initrd-6.8.0": b"suse-initrd",
            "boot/initramfs-linux.img": b"arch-initramfs",
            "boot/initramfs-6.8.0.img": b"fedora-initramfs",
            "boot/config-6.8.0": b"CONFIG_BPF=y\n",
            "boot/System.map-6.8.0": b"00000000 T _text\n",
            "usr/lib/systemd/boot/efi/systemd-bootaa64.efi": b"aa64-efi",
            "usr/lib/systemd/boot/efi/systemd-bootriscv64.efi": b"riscv64-efi",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, body in boot_files.items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(body)
                p.chmod(0o644)
            (root / "usr/bin/python3").symlink_to(py_ver)
            for d in [root, *(p for p in root.rglob("*") if not p.is_symlink() and p.is_dir())]:
                d.chmod(0o755)
            records, gaps = guard.system_files(root, {}, owner=os.getuid())
            self.assertEqual(gaps, [])
            for rel in boot_files:
                self.assertIn(rel, records, f"Missing tracked file: {rel}")


class TestV2062HonestUnifiedRescueReadiness(unittest.TestCase):
    """V2-062: Remove disabled Early-Boot ready claims; unify systemd-boot/vmlinuz/initrd/host/FS checks."""

    def test_no_misleading_early_boot_ready_claims_in_source(self):
        for fname in ("desktop.py", "hearthav", "offline_ui.py"):
            src = _paths.source_path(fname).read_text(encoding="utf-8")
            self.assertNotIn("Early-Boot Console Scan is ready", src, fname)
            self.assertNotIn("Early-Boot Scan ready", src, fname)
            self.assertNotIn("early_boot_only", src, fname)
            self.assertNotIn("early_boot_sb", src, fname)

    def test_desktop_probe_rescue_status_honest_states(self):
        try:
            import desktop
            import offline_ui
        except (ImportError, ValueError):
            self.skipTest("GTK 3 bindings unavailable")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            state_dir = base / "offline-state"
            user_dir = state_dir / str(os.getuid())
            user_dir.mkdir(parents=True)
            efivars = base / "efivars"
            efivars.mkdir()
            loader = efivars / "LoaderInfo"
            sb = efivars / "SecureBoot"
            helper = base / "host.py"
            rescue_dir = base / "rescue"
            rescue_dir.mkdir()
            initrd = rescue_dir / "initrd.img"
            vmlinuz = rescue_dir / "vmlinuz"

            with patch.multiple(
                offline_ui,
                EFIVARS=efivars,
                LOADER_INFO=loader,
                SECURE_BOOT=sb,
                HELPER=helper,
                RESCUE=initrd,
                RESCUE_KERNEL=vmlinuz,
            ), patch.object(offline_ui.reports, "STATE", state_dir), \
                    patch.object(offline_ui.subprocess, "check_output", side_effect=OSError("no bootctl")):
                # SteamOS home-only sandbox
                chip, tone, _ = desktop.probe_rescue_status(home_only=True)
                self.assertEqual((chip, tone), ("N/A", None))

                # GRUB2 / missing systemd-boot even if helper + rescue images exist
                helper.write_text("# helper\n")
                initrd.write_bytes(b"initrd")
                vmlinuz.write_bytes(b"vmlinuz")
                chip, tone, detail = desktop.probe_rescue_status(home_only=False)
                self.assertEqual(tone, "caution")
                self.assertIn("GRUB2", detail)

                # systemd-boot active, vmlinuz missing (only initrd + host.py present) -> NEVER green safe!
                loader.write_bytes(b"\x00\x00\x00\x00" + "systemd-boot 255\x00".encode("utf-16-le"))
                vmlinuz.unlink()
                chip, tone, detail = desktop.probe_rescue_status(home_only=False)
                self.assertEqual(tone, "caution")
                self.assertIn("vmlinuz", detail)

                # Both images present, Secure Boot ON -> caution, no Early-Boot claim
                vmlinuz.write_bytes(b"vmlinuz")
                sb.write_bytes(b"\x06\x00\x00\x00\x01")
                chip, tone, detail = desktop.probe_rescue_status(home_only=False)
                self.assertEqual(tone, "caution")
                self.assertIn("Secure Boot", detail)
                self.assertNotIn("Early-Boot", detail)

                # Secure Boot OFF, unsupported root FS -> caution (NOT safe!)
                sb.write_bytes(b"\x06\x00\x00\x00\x00")
                for fs in ("zfs", "ntfs", "f2fs"):
                    with patch.object(offline_ui, "root_fstype", return_value=fs):
                        chip, tone, detail = desktop.probe_rescue_status(home_only=False)
                        self.assertEqual(tone, "caution", fs)
                        self.assertIn(fs, detail)
                        self.assertIn("ext4", detail)

                # Secure Boot OFF, ext4/btrfs/xfs root FS -> Rescue ready (safe)
                for fs in ("ext4", "btrfs", "xfs"):
                    with patch.object(offline_ui, "root_fstype", return_value=fs):
                        chip, tone, detail = desktop.probe_rescue_status(home_only=False)
                        self.assertEqual((chip, tone), ("Rescue ready", "safe"), fs)

                # Legacy ready.json -> caution; Rescue ready.json -> Prepared safe
                ready = user_dir / "ready.json"
                ready.write_text(json.dumps({"request": "a" * 32, "rescue": False}))
                ready.chmod(0o400)
                chip, tone, _ = desktop.probe_rescue_status(home_only=False)
                self.assertEqual((chip, tone), ("Legacy prep", "caution"))
                ready.chmod(0o600)
                ready.write_text(json.dumps({"request": "a" * 32, "rescue": True}))
                ready.chmod(0o400)
                chip, tone, _ = desktop.probe_rescue_status(home_only=False)
                self.assertEqual((chip, tone), ("Prepared", "safe"))

    def test_hearthav_cli_rescue_readiness_matches_desktop_and_offline_ui(self):
        cli = _load_hearthav_cli()
        probe = cli["_rescue_readiness"]
        globs = probe.__globals__
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            state_dir = base / "offline-state"
            user_dir = state_dir / str(os.getuid())
            user_dir.mkdir(parents=True)
            efivars = base / "efivars"
            efivars.mkdir()
            loader = efivars / "LoaderInfo"
            sb = efivars / "SecureBoot"
            helper = base / "host.py"
            initrd = base / "initrd.img"
            vmlinuz = base / "vmlinuz"

            with patch.dict(globs, {
                "OFFLINE_STATE": state_dir,
                "OFFLINE_HELPER": helper,
                "RESCUE_INITRD": initrd,
                "RESCUE_KERNEL": vmlinuz,
                "EFIVARS": efivars,
                "LOADER_INFO_VAR": loader,
                "SECURE_BOOT_VAR": sb,
            }), patch.object(globs["subprocess"], "check_output", side_effect=OSError("no bootctl")):
                # GRUB2 / missing systemd-boot
                helper.write_text("# stub\n")
                initrd.write_bytes(b"initrd")
                vmlinuz.write_bytes(b"vmlinuz")
                res = probe()
                self.assertEqual(res["state"], "unsupported_bootloader")
                self.assertFalse(res["bootloader_ok"])

                # systemd-boot active, missing vmlinuz -> rescue_missing (NOT early_boot_only!)
                loader.write_bytes(b"\x00\x00\x00\x00" + "systemd-boot 255\x00".encode("utf-16-le"))
                vmlinuz.unlink()
                res = probe()
                self.assertEqual(res["state"], "rescue_missing")
                self.assertFalse(res["rescue_installed"])

                # Secure Boot ON -> secure_boot_on
                vmlinuz.write_bytes(b"vmlinuz")
                sb.write_bytes(b"\x06\x00\x00\x00\x01")
                res = probe()
                self.assertEqual(res["state"], "secure_boot_on")

                # Secure Boot OFF + unsupported FS -> unsupported_fs
                sb.write_bytes(b"\x06\x00\x00\x00\x00")
                for fs in ("zfs", "ntfs", "f2fs"):
                    with patch.dict(globs, {"_root_fstype": lambda _fs=fs: _fs}):
                        res = probe()
                        self.assertEqual(res["state"], "unsupported_fs")
                        self.assertEqual(res["root_fs"], fs)
                        self.assertIn(fs, res["summary"])

                # Secure Boot OFF + ext4/btrfs/xfs -> rescue_ready
                for fs in ("ext4", "btrfs", "xfs"):
                    with patch.dict(globs, {"_root_fstype": lambda _fs=fs: _fs}):
                        res = probe()
                        self.assertEqual(res["state"], "rescue_ready")
                        self.assertTrue(res["bootloader_ok"])
                        self.assertEqual(res["root_fs"], fs)

    def test_offline_ui_platform_issue_and_display_surface_btrfs_and_xfs(self):
        try:
            import offline_ui
        except (ImportError, ValueError):
            self.skipTest("GTK 3 bindings unavailable")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            efivars = base / "efivars"
            efivars.mkdir()
            loader = efivars / "LoaderInfo"
            loader.write_bytes(b"\x00\x00\x00\x00" + "systemd-boot 255\x00".encode("utf-16-le"))
            sb = efivars / "SecureBoot"
            sb.write_bytes(b"\x06\x00\x00\x00\x00")
            helper = base / "host.py"
            helper.write_text("# stub\n")
            auth = base / "pkexec"
            auth.write_text("# stub\n")
            initrd = base / "initrd.img"
            vmlinuz = base / "vmlinuz"
            initrd.write_bytes(b"initrd")
            vmlinuz.write_bytes(b"vmlinuz")

            with patch.multiple(
                offline_ui,
                EFIVARS=efivars,
                LOADER_INFO=loader,
                SECURE_BOOT=sb,
                HELPER=helper,
                AUTH=auth,
                RESCUE=initrd,
                RESCUE_KERNEL=vmlinuz,
            ):
                for fs in ("zfs", "ntfs", "f2fs"):
                    msg = offline_ui.platform_issue(False, root_fs=fs)
                    self.assertIn(fs, msg)
                    self.assertIn("ext4", msg)
                for fs in ("ext4", "btrfs", "xfs"):
                    self.assertEqual(offline_ui.platform_issue(False, root_fs=fs), "", fs)

                # Verify Offline.refresh() does not discard _kind from system_volume()
                # and display() refuses to show green READY on unsupported filesystems (e.g. zfs).
                page = offline_ui.Offline.__new__(offline_ui.Offline)
                page.window = Mock(offline_busy=False, closed=False, managed=False)
                page.home_only = False
                page.root = base / "user"
                page.root.mkdir()
                page.reading = False
                page.request = ""
                page.rescue_ready = False
                page.rescue_available = False
                page.raw = None
                page.cancel = Mock()
                page.primary = Mock()
                page.reload = Mock()
                page.stop_run = Mock()
                page.status = Mock()
                page.message = Mock()
                page.spinner = Mock()
                page.progress = Mock()
                page.volume = Mock()
                page.rescue_card = Mock()
                page.rescue_tag = Mock()
                page.rescue_desc = Mock()
                page.body = Mock()
                page.body.get_children.return_value = []
                page.view = Mock()
                page.recent = Mock()

                def run_inline(target, **_kw):
                    t = Mock()
                    t.start.side_effect = target
                    return t

                # The empty report also creates a label. Keep this mock page usable without a display.
                with patch.object(offline_ui, "label"), \
                        patch.object(offline_ui, "system_volume", return_value=("System volume / zfs", "zfs")), \
                        patch.object(offline_ui.GLib, "idle_add", side_effect=lambda fn, *a: fn(*a)), \
                        patch.object(offline_ui.alloy, "tone") as tone_mock, \
                        patch.object(offline_ui.alloy, "activity"), \
                        patch.object(offline_ui.threading, "Thread", side_effect=run_inline):
                    page.refresh()

                self.assertFalse(page.rescue_available)
                page.rescue_tag.set_text.assert_called_with("○  UNSUPPORTED FILESYSTEM")
                tone_mock.assert_called_with(page.rescue_tag, "caution")
                page.primary.set_sensitive.assert_called_with(False)

                with patch.object(offline_ui, "label"), \
                        patch.object(offline_ui, "system_volume", return_value=("System volume / btrfs", "btrfs")), \
                        patch.object(offline_ui.GLib, "idle_add", side_effect=lambda fn, *a: fn(*a)), \
                        patch.object(offline_ui.alloy, "tone") as tone_mock, \
                        patch.object(offline_ui.alloy, "activity"), \
                        patch.object(offline_ui.threading, "Thread", side_effect=run_inline):
                    page.refresh()

                self.assertTrue(page.rescue_available)


class TestV2063DeceptionAckCliSyncImmuneBaselineAndSnapshot(unittest.TestCase):
    """V2-063: Fail-closed deception ack, synced hearthav status, immune baseline init, dashboard_snapshot."""

    def test_deception_acknowledged_fails_closed_on_missing_or_invalid_fields(self):
        try:
            import desktop
        except (ImportError, ValueError):
            self.skipTest("GTK 3 bindings unavailable")

        with tempfile.TemporaryDirectory() as tmp:
            ack_file = Path(tmp) / "deception.ack"
            win = desktop.Window.__new__(desktop.Window)
            win._last_status_data = {"pid": 4321, "deception": {"major_alert": True, "major_count": 2}}
            with patch.object(desktop.Window, "_deception_ack_path", staticmethod(lambda: ack_file)), \
                    patch.object(desktop.events, "STATE", Path(tmp)):
                win._write_deception_ack()
                self.assertTrue(win._deception_acknowledged({"pid": 4321}, {"major_alert": True, "major_count": 1}))
                self.assertTrue(win._deception_acknowledged({"pid": 4321}, {"major_alert": True, "major_count": 2}))
                # Fail closed on missing, None, bool, string, zero, negative, or incremented major_count
                for bad_decoy in (
                    {"major_alert": True},
                    {"major_alert": True, "major_count": None},
                    {"major_alert": True, "major_count": True},
                    {"major_alert": True, "major_count": "1"},
                    {"major_alert": True, "major_count": 0},
                    {"major_alert": True, "major_count": -1},
                    {"major_alert": True, "major_count": 3},
                    None,
                ):
                    with self.subTest(decoy=bad_decoy):
                        self.assertFalse(win._deception_acknowledged({"pid": 4321}, bad_decoy))
                # Fail closed when audit integrity failed
                self.assertFalse(
                    win._deception_acknowledged(
                        {"pid": 4321, "audit": {"valid": False}},
                        {"major_alert": True, "major_count": 1},
                    )
                )
                # Fail closed if ack file has loose permissions or is a symlink
                ack_file.chmod(0o644)
                self.assertFalse(win._deception_acknowledged({"pid": 4321}, {"major_alert": True, "major_count": 1}))
                ack_file.chmod(0o600)
                real_copy = Path(tmp) / "real.ack"
                real_copy.write_bytes(ack_file.read_bytes())
                real_copy.chmod(0o600)
                ack_file.unlink()
                ack_file.symlink_to(real_copy)
                self.assertFalse(win._deception_acknowledged({"pid": 4321}, {"major_alert": True, "major_count": 1}))

    def test_hearthav_status_synced_with_gui_dismissal_and_resists_spoofed_ack(self):
        cli = _load_hearthav_cli()
        show_status = cli["show_status"]
        globs = show_status.__globals__
        now = int(time.time())
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir(mode=0o700)
            with patch.object(events, "STATE", state), \
                    patch.object(notify, "STATE", state), \
                    patch.object(globs["events"], "STATE", state):
                log = events.Log()
                self.addCleanup(log.close)
                log.desktop = False
                log.emit("match", "Intrusion traps", "Major intrusion trap triggered", rule_id="deception.major")
                open_ids = log.open_events_for_rule("deception.major")
                self.assertEqual(len(open_ids), 1)

                base_status = {
                    "active": True,
                    "pid": 5555,
                    "phase": "Monitoring",
                    "engine": "1.5.0",
                    "database": 27000,
                    "signatures": 8500000,
                    "db_time": now,
                    "landlock": 4,
                    "folders": [],
                    "bulk": [],
                    "watches": 10,
                    "startup": 1,
                    "checked_processes": 5,
                    "counts": {"checked": 10},
                    "pending": 0,
                    "coverage_errors": 0,
                    "audit": {"valid": True},
                    "deception": {"active": True, "major_alert": True, "major_count": 1, "coverage_incomplete": False},
                }

                def run_status(status_payload):
                    lines = []
                    with patch.object(globs["events"], "display_status", return_value=status_payload), \
                            patch.object(globs["guard"], "managed_status", return_value=None), \
                            patch.object(globs["s"], "HERE", Path(tmp)), \
                            patch.object(audit, "downloads_policy", return_value="ready"), \
                            patch("builtins.print", side_effect=lambda *a, **kw: lines.append(" ".join(map(str, a)))):
                        rc = show_status()
                    return rc, "\n".join(lines)

                # 1. Undismissed major alert -> CRITICAL, exit code 2
                rc, text = run_status(base_status)
                self.assertEqual(rc, 2)
                self.assertIn("CRITICAL  Intrusion trap threshold reached", text)
                self.assertIn("Critical attention required", text)

                # 2. Spoofed deception.ack WITHOUT dismissing event in events.Log -> STILL CRITICAL!
                ack_path = state / "deception.ack"
                ack_path.write_text(json.dumps({"pid": 5555, "major_count": 1, "at": now}), encoding="ascii")
                ack_path.chmod(0o600)
                rc, text = run_status(base_status)
                self.assertEqual(rc, 2)
                self.assertIn("CRITICAL  Intrusion trap threshold reached", text)

                # 3. Legitimate dismissal in events.Log + valid deception.ack -> synced OK (exit 0)!
                log.dismiss(open_ids[0], actor="gui")
                rc, text = run_status(base_status)
                self.assertEqual(rc, 0)
                self.assertNotIn("CRITICAL  Intrusion trap threshold reached", text)
                self.assertIn("Active (Monitoring)", text)
                self.assertIn("Dismissed for this monitor session", text)

                # 4. New trap firing (major_count increments to 2) -> immediately re-alerts!
                escalated = dict(base_status, deception=dict(base_status["deception"], major_count=2))
                rc, text = run_status(escalated)
                self.assertEqual(rc, 2)
                self.assertIn("CRITICAL  Intrusion trap threshold reached", text)

                # 5. Missing major_count -> fails closed!
                missing_cnt = dict(base_status, deception={"active": True, "major_alert": True})
                rc, text = run_status(missing_cnt)
                self.assertEqual(rc, 2)
                self.assertIn("CRITICAL  Intrusion trap threshold reached", text)

    def test_desktop_save_settings_initializes_immune_baseline_before_saving(self):
        try:
            import desktop
        except (ImportError, ValueError):
            self.skipTest("GTK 3 bindings unavailable")

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            order = []

            def fake_init(**kwargs):
                order.append(("init", kwargs))
                return {"ok": True}

            def fake_save(changes, log, **kwargs):
                order.append(("save", changes["immune_heal"]))
                return dict(changes)

            win = desktop.Window.__new__(desktop.Window)
            win.saved_settings = {"watch_processes": True, "immune_heal": False, "bash_inspector": False,
                                  "auto_quarantine": False, "pause_process": False}
            win.busy = False
            win.saving_settings = False
            win.log = Mock()
            win.result = Mock()
            win.settings_changed = Mock()
            win.settings_saved = Mock(side_effect=lambda *_: setattr(win, "saving_settings", False))
            win.draft = Mock(return_value={
                "watch_processes": True, "immune_heal": True, "bash_inspector": False,
                "auto_quarantine": False, "pause_process": False,
            })
            captured = []
            win.background = Mock(side_effect=lambda fn: captured.append(fn()))

            with patch.object(desktop.events, "STATE", state), \
                    patch.object(desktop.hearth_immune, "available", return_value=True), \
                    patch.object(desktop.hearth_immune, "initialize_baseline", side_effect=fake_init), \
                    patch.object(desktop.preferences, "save", side_effect=fake_save), \
                    patch.object(desktop.GLib, "idle_add", side_effect=lambda fn, *a: fn(*a)):
                desktop.Window.save_settings(win)

            self.assertEqual([step[0] for step in order], ["init", "save"])
            self.assertEqual(order[0][1]["state_dir"], state / "immune")
            self.assertIn("baseline initialized", captured[0].lower())

            # Fail closed: if initialize_baseline fails, preferences.save must NOT be called!
            order.clear()
            captured.clear()
            with patch.object(desktop.events, "STATE", state), \
                    patch.object(desktop.hearth_immune, "available", return_value=True), \
                    patch.object(desktop.hearth_immune, "initialize_baseline", side_effect=OSError("disk full")), \
                    patch.object(desktop.preferences, "save", side_effect=fake_save), \
                    patch.object(desktop.GLib, "idle_add", side_effect=lambda fn, *a: fn(*a)):
                desktop.Window.save_settings(win)

            self.assertEqual(order, [])
            self.assertIn("not saved", captured[0].lower())

            # Already enabled -> does not re-initialize baseline on unrelated save
            order.clear()
            win.saved_settings["immune_heal"] = True
            with patch.object(desktop.events, "STATE", state), \
                    patch.object(desktop.hearth_immune, "available", return_value=True), \
                    patch.object(desktop.hearth_immune, "initialize_baseline", side_effect=fake_init) as init_m, \
                    patch.object(desktop.preferences, "save", side_effect=fake_save), \
                    patch.object(desktop.GLib, "idle_add", side_effect=lambda fn, *a: fn(*a)):
                desktop.Window.save_settings(win)
            init_m.assert_not_called()
            self.assertEqual(order, [("save", True)])

    def test_desktop_read_dashboard_log_uses_dashboard_snapshot_and_falls_back(self):
        try:
            import desktop
        except (ImportError, ValueError):
            self.skipTest("GTK 3 bindings unavailable")

        # 1. Dict-returning dashboard_snapshot() avoids the 4 redundant calls
        snap_log = Mock()
        snap_log.dashboard_snapshot = Mock(return_value={
            "attention_counts": {"match": 1},
            "history": [("row1",)],
            "latest": [("latest1",)],
            "open_match_rule": "clamav.match",
        })
        att, hist, latest, hit = desktop._read_dashboard_log(
            snap_log, limit=250, flags=(False, True), load_rows=True, attention_only=False, match_since=100,
        )
        self.assertEqual(att, {"match": 1})
        self.assertEqual(hist, [("row1",)])
        self.assertEqual(latest, [("latest1",)])
        self.assertEqual(hit, "clamav.match")
        snap_log.dashboard_snapshot.assert_called_once()
        snap_log.attention_counts.assert_not_called()
        snap_log.recent.assert_not_called()
        snap_log.open_match_rule.assert_not_called()

        # 2. Tuple-returning dashboard_snapshot()
        tuple_log = Mock()
        tuple_log.dashboard_snapshot = lambda limit=250, *, include_limits=True, load_rows=True, since=None: (
            {"review": 2}, [("r",)], [("l",)], None
        )
        att, hist, latest, hit = desktop._read_dashboard_log(
            tuple_log, limit=250, flags=(False, False), load_rows=False, attention_only=True, match_since=None,
        )
        self.assertEqual(att, {"review": 2})
        self.assertIsNone(hist)
        self.assertEqual(latest, [("l",)])
        self.assertIs(hit, False)

        # 3. Fallback when dashboard_snapshot is absent
        legacy_log = SimpleNamespace(
            attention_counts=Mock(return_value={"match": 3}),
            recent=Mock(side_effect=[[("h",)], [("last",)]]),
            open_match_rule=Mock(return_value="deception.major"),
        )
        att, hist, latest, hit = desktop._read_dashboard_log(
            legacy_log, limit=250, flags=(False, True), load_rows=True, attention_only=False, match_since=50,
        )
        self.assertEqual((att, hist, latest, hit), ({"match": 3}, [("h",)], [("last",)], "deception.major"))


class TestV2064OfflineUiSafePkexecCancel(unittest.TestCase):
    """V2-064: PermissionError on setuid pkexec cancel keeps UI locked until helper truly finishes."""

    def _make_stub_page(self, offline_ui):
        page = offline_ui.Offline.__new__(offline_ui.Offline)
        page.window = Mock(offline_busy=False, closed=False, managed=False)
        page.request = ""
        page.primary = Mock()
        page.cancel = Mock()
        page.reload = Mock()
        page.stop_run = Mock()
        page.spinner = Mock()
        page.progress = Mock()
        page.status = Mock()
        page.message = Mock()
        page._proc_lock = threading.Lock()
        page._active_proc = None
        page._active_cancel = None
        page._active_cancel_blocked = None
        return page

    def _run_eperm_helper(self, offline_ui, helper_code):
        page = self._make_stub_page(offline_ui)
        done_events = []
        done_flag = threading.Event()
        page.finished = Mock(side_effect=lambda *a: (
            setattr(page.window, "offline_busy", False),
            done_events.append(a),
            done_flag.set(),
        ))
        real_popen = subprocess.Popen

        class SetuidStubPopen:
            def __init__(self, *args, **kwargs):
                self._inner = real_popen(*args, **kwargs)
                self.stdout = self._inner.stdout

            def poll(self):
                return self._inner.poll()

            def wait(self, timeout=None):
                return self._inner.wait(timeout=timeout)

            def terminate(self):
                raise PermissionError(errno.EPERM, "Operation not permitted")

            def kill(self):
                raise PermissionError(errno.EPERM, "Operation not permitted")

        cmd = [sys.executable, "-c", helper_code]
        with patch.object(offline_ui, "command", return_value=cmd), \
                patch.object(offline_ui.subprocess, "Popen", SetuidStubPopen), \
                patch.object(offline_ui.alloy, "activity"), \
                patch.object(offline_ui.GLib, "idle_add", side_effect=lambda fn, *a: fn(*a)):
            page.run("rescue")
            for _ in range(50):
                with page._proc_lock:
                    if page._active_proc is not None:
                        break
                time.sleep(0.01)
            page.abort_run()
            # Immediately after EPERM cancel, UI MUST remain locked while helper is still running!
            self.assertTrue(page.window.offline_busy)
            self.assertFalse(done_flag.is_set())
            self.assertTrue(done_flag.wait(timeout=5), "worker did not finish after privileged helper exited")
        return page, done_events

    def test_abort_run_permission_error_waits_for_helper_and_reports_true_success(self):
        try:
            import offline_ui
        except (ImportError, ValueError):
            self.skipTest("GTK 3 bindings unavailable")

        code = (
            "import sys, time\n"
            "print('Progress: 50% · Staging image', flush=True)\n"
            "time.sleep(0.35)\n"
            "print('Progress: 100% · Done', flush=True)\n"
            "sys.exit(0)\n"
        )
        page, done_events = self._run_eperm_helper(offline_ui, code)
        self.assertFalse(page.window.offline_busy)
        page.stop_run.set_sensitive.assert_called_with(False)
        status_texts = [call.args[0] for call in page.status.set_text.call_args_list]
        self.assertTrue(any("Waiting for privileged helper to finish" in t for t in status_texts))
        self.assertEqual(len(done_events), 1)
        action, ok, msg = done_events[0]
        self.assertEqual(action, "rescue")
        self.assertTrue(ok)
        self.assertNotIn("was cancelled", msg.lower())

    def test_abort_run_permission_error_nonzero_exit_never_falsely_claims_cancelled(self):
        try:
            import offline_ui
        except (ImportError, ValueError):
            self.skipTest("GTK 3 bindings unavailable")

        code = (
            "import sys, time\n"
            "time.sleep(0.25)\n"
            "print('Not enough EFI space on /boot/efi', flush=True)\n"
            "sys.exit(1)\n"
        )
        page, done_events = self._run_eperm_helper(offline_ui, code)
        self.assertEqual(len(done_events), 1)
        _action, ok, msg = done_events[0]
        self.assertFalse(ok)
        self.assertIn("Not enough EFI space", msg)
        self.assertNotIn("was cancelled", msg.lower())


class TestV2065GenDocsAstCtypesDetection(unittest.TestCase):
    """V2-065: gen_docs.py detects ctypes FFI strictly via Python AST imports, not raw substrings."""

    def test_gen_docs_uses_ast_not_substring_for_ctypes_ffi(self):
        gen_path = ROOT / "tools" / "gen_docs.py"
        src = gen_path.read_text(encoding="utf-8")
        self.assertNotIn('"CDLL" in src', src)
        self.assertNotIn('"ctypes." in src', src)

        sys.path.insert(0, str(ROOT / "tools"))
        try:
            import gen_docs
            mods, *_ = gen_docs.extract_python_modules()
        finally:
            if str(ROOT / "tools") in sys.path:
                sys.path.remove(str(ROOT / "tools"))

        self.assertFalse(mods["hearthprobe_acg"]["uses_ctypes"])
        self.assertFalse(mods["hearthshell_translate"]["uses_ctypes"])
        for real_ffi in ("hi_bindings", "managed", "notify", "recovery", "script_guest", "setup_stage", "vault"):
            self.assertTrue(mods[real_ffi]["uses_ctypes"], f"Missed real ctypes FFI module: {real_ffi}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
