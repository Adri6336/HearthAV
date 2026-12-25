# SPDX-License-Identifier: GPL-2.0-only
"""Production integration tests for HearthImmune inside HearthAV/."""
from __future__ import annotations

from contextlib import closing, redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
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
import audit
import events
import guard
import hearth_immune
import hi_bindings
import portable
import preferences
import scanner
import setup_desktop as setup


def _spawn_sleeper(duration: float = 30.0) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [sys.executable, "-c", f"import time; time.sleep({duration})"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def _wait_reap(proc: subprocess.Popen[bytes], timeout: float = 2.0) -> None:
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2.0)


class TestHearthImmuneProduction(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hav_immune_test_")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.sys_root = self.root / "sys"
        self.state = self.home / ".local/state/hearthav-desktop"
        self.app = self.home / ".local/share/hearthav-desktop"
        (self.home / "Documents").mkdir(parents=True)
        (self.home / "Downloads").mkdir(parents=True)
        (self.home / ".config/autostart").mkdir(parents=True)
        (self.sys_root / "etc").mkdir(parents=True)
        (self.home / ".bashrc").write_text("# clean user bashrc\n", encoding="utf-8")

        for p in (
            patch.dict(os.environ, HOME=str(self.home), DISPLAY="", WAYLAND_DISPLAY=""),
            patch.multiple(
                scanner,
                HOME=self.home,
                STATE=self.state,
                HERE=self.app,
                DESKTOP_INSTALL=True,
            ),
            patch.object(events, "STATE", self.state),
            patch.object(preferences, "STATE", self.state),
        ):
            p.start()
            self.addCleanup(p.stop)

    def test_native_availability_and_packaging_inventory(self) -> None:
        self.assertTrue(hearth_immune.available())
        core = hi_bindings.get_core()
        self.assertEqual(core.abi_version(), hi_bindings.HI_ABI_VERSION)
        expected_lib = Path(hearth_immune.__file__).resolve().parent / "libhi_core.so"
        if not expected_lib.is_file():
            expected_lib = Path(hearth_immune.__file__).resolve().parent / "prebuilt" / "libhi_core.so"
        self.assertEqual(
            core.lib_path.resolve(),
            expected_lib.resolve(),
        )

        # Packaging & integrity inventory checks
        for mod in guard.IMMUNE_MODULES:
            self.assertIn(f"{guard.LIB}/{mod}.py", guard.SOURCES)
        if os.uname().machine in hearth_immune.SUPPORTED_ARCHES:
            self.assertIn(f"{guard.LIB}/libhi_core.so", guard.SOURCES)
            self.assertIn(f"{guard.LIB}/libhi_core.so", guard.EXEC)
        psrc = portable.sources()
        for needed in ("build-immune.sh", "hi_core.c", "hi_core.h", "hearth_immune.py", "hi_bindings.py"):
            self.assertIn(needed, psrc)

        # Native FIFO non-blocking & quota=0 sanity on production libhi_core.so
        fifo = self.root / "p.fifo"
        os.mkfifo(fifo)
        with self.assertRaises(hi_bindings.HICorruptError):
            core.sha256_path(fifo)
        sample = self.root / "sample.txt"
        sample.write_bytes(b"abc")
        with self.assertRaises(hi_bindings.HIQuotaError):
            core.copy_file_safe(sample, self.root / "out.txt", max_bytes=0)

    def test_preferences_fail_closed_validation_and_legacy_migration(self) -> None:
        # Fail-closed default
        self.assertIs(preferences.DEFAULTS["immune_heal"], False)
        self.assertIs(preferences.read()["immune_heal"], False)

        # Requires watch_processes=True
        with self.assertRaisesRegex(ValueError, "Process monitoring is required"):
            preferences.validate({"immune_heal": True, "watch_processes": False})
        with self.assertRaises(ValueError):
            preferences.validate({"immune_heal": 1})

        # Legacy migration 1: file predates immune_heal only
        with closing(events.Log()) as log:
            old_no_immune = {k: v for k, v in preferences.DEFAULTS.items() if k != "immune_heal"}
            with patch.object(preferences, "DEFAULTS", old_no_immune):
                preferences.save({"energy": "economy"}, log)
            upgraded = preferences.read(log)
            self.assertIs(upgraded["immune_heal"], False)
            self.assertEqual(upgraded["energy"], "economy")

            # Tampering immune_heal=True on disk MUST fail closed!
            events.save(preferences.NAME, upgraded | {"immune_heal": True})
            with self.assertRaises(ValueError):
                preferences.read(log)

        # Legacy migration 2: file predates BOTH bash_inspector and immune_heal
        shutil.rmtree(self.state)
        with closing(events.Log()) as log:
            old_both = {
                k: v for k, v in preferences.DEFAULTS.items()
                if k not in ("bash_inspector", "immune_heal")
            }
            with patch.object(preferences, "DEFAULTS", old_both):
                preferences.save({"sensitivity": "cautious"}, log)
            upgraded2 = preferences.read(log)
            self.assertIs(upgraded2["bash_inspector"], False)
            self.assertIs(upgraded2["immune_heal"], False)
            self.assertEqual(upgraded2["sensitivity"], "cautious")

    def test_setup_preselection_baseline_init_and_audit_flag(self) -> None:
        with patch.object(setup.platform, "machine", return_value="x86_64"):
            plan = setup.protection_plan(setup.Options(watch=True), SimpleNamespace())
            self.assertTrue(plan.immune_heal)
            self.assertTrue(plan.can_immune)
            self.assertIn("Active immune healing", plan.describe())

            plan_optout = setup.protection_plan(
                setup.Options(watch=True), SimpleNamespace(immune_heal=False)
            )
            self.assertFalse(plan_optout.immune_heal)

            # apply_setup saves immune_heal=True and initializes baseline under STATE/immune
            import bash_inspector
            with patch.object(bash_inspector, "available", return_value=True):
                preferences.apply_setup(plan.expected, plan.changes(), str(plan.root))
            saved = preferences.read()
            self.assertTrue(saved["immune_heal"])
            immune_dir = self.state / "immune"
            self.assertEqual(stat.S_IMODE(os.lstat(immune_dir).st_mode), 0o700)
            self.assertTrue((immune_dir / "baseline" / "baseline_manifest.json").is_file())

            # apply_protection note check
            opts = setup.Options(watch=True, protection=plan)
            import bash_gnome
            with patch.object(subprocess, "run"), \
                 patch.object(bash_gnome, "gnome_wayland", return_value=False), \
                 patch.object(bash_gnome, "refresh", return_value=(None, False)):
                setup.apply_protection(Mock(), opts)
            self.assertIn("Active immune healing enabled.", opts.notes)

        # Audit heartbeat includes immune_heal key
        status_path = self.state / "status.json"
        status_path.write_text(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "updated": time.time(),
                    "phase": "Monitoring",
                    "protections": {"immune_heal": True, "watch_processes": True},
                }
            ),
            encoding="utf-8",
        )
        os.chmod(status_path, 0o600)
        with patch.object(audit, "STATE", self.state), \
             patch.object(guard, "monitor_pid", return_value=True):
            summary = audit.heartbeat()
        self.assertIn("immune_heal", summary["protections"])
        self.assertTrue(summary["protections"]["immune_heal"])

    def test_cli_status_baseline_verify_and_e2e_l1_heal_undo_and_l3_m5(self) -> None:
        immune_state = self.state / "immune"

        def run_cli(*argv: str) -> tuple[int, dict]:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = hearth_immune.cli(
                    [
                        "--state-dir", str(immune_state),
                        "--home-root", str(self.home),
                        "--sys-root", str(self.sys_root),
                        *argv,
                    ]
                )
            return rc, json.loads(buf.getvalue())

        # 1. baseline command
        rc_b, data_b = run_cli("baseline")
        self.assertEqual(rc_b, 0)
        self.assertTrue(data_b["ok"])

        # 2. status command
        rc_s, data_s = run_cli("status")
        self.assertEqual(rc_s, 0)
        self.assertTrue(data_s["available"])
        self.assertEqual(data_s["abi_version"], 1)
        self.assertTrue(data_s["baseline_present"])
        self.assertTrue(data_s["baseline_valid"])
        self.assertTrue(data_s["ledger_valid"])
        self.assertFalse(data_s["m5_escalated"])

        # 3. verify command on clean sandbox
        rc_v, data_v = run_cli("verify")
        self.assertEqual(rc_v, 0)
        self.assertEqual(data_v["verdict"], "verified_clean")

        # 4. End-to-end L1 ransomware + persistence attack -> M4 heal -> CLI undo
        doc = self.home / "Documents" / "budget.txt"
        doc.write_bytes(b"Q4 Budget: 42000\n")
        boot_dir = self.root / "boot"
        bpf_dir = self.root / "bpf"
        boot_dir.mkdir()
        bpf_dir.mkdir()
        (boot_dir / "initrd.img").write_bytes(b"INITRAMFS_CLEAN")

        engine = hearth_immune.ImmuneEngine(
            state_dir=immune_state,
            home_root=self.home,
            sys_root=self.sys_root,
            protected_roots=[self.home / "Documents"],
            boot_root=boot_dir,
            bpf_root=bpf_dir,
            preferences={
                "watch_processes": True,
                "immune_heal": True,
                "immune_mode": "graduated",
            },
        )
        try:
            engine.shadow.snapshot_existing_baseline(self.home / "Documents")
            engine.persist.capture_baseline(label="clean")
            engine.verifier.capture_clean_attestation()

            proc = _spawn_sleeper(30.0)
            try:
                lineage = f"pid:{proc.pid}"
                engine.shadow.record_pre_write(doc, lineage, proc.pid)
                doc.write_bytes(b"ENCRYPTED_BY_SYNTH_RANSOM")
                rogue = self.home / ".config/autostart/evil.desktop"
                rogue.write_text("[Desktop Entry]\nExec=/tmp/evil\n", encoding="utf-8")

                sig = hearth_immune.ThreatSignal(
                    incident_id="inc-prod-l1",
                    lineage_id=lineage,
                    pids=(proc.pid,),
                    score=0.95,
                    corroborated=True,
                    detector_sources=("hearth-probe", "canary"),
                    trust_hint=hearth_immune.TrustLevel.L1,
                    canary_tripped=True,
                )
                rep = engine.handle_signal(sig)
                self.assertEqual(rep.status, hearth_immune.HealStatus.HEALED_VERIFIED)
                self.assertEqual(doc.read_bytes(), b"Q4 Budget: 42000\n")
                self.assertFalse(rogue.exists())
            finally:
                _wait_reap(proc)
        finally:
            engine.close()

        # Undo via CLI (`hearthav immune undo inc-prod-l1`)
        rc_u, data_u = run_cli("undo", "inc-prod-l1")
        self.assertEqual(rc_u, 0)
        self.assertEqual(data_u["failed"], {})
        self.assertGreaterEqual(data_u["restored_count"], 2)
        self.assertEqual(doc.read_bytes(), b"ENCRYPTED_BY_SYNTH_RANSOM")
        self.assertTrue((self.home / ".config/autostart/evil.desktop").exists())

        # 5. L3 kernel/boot tamper -> unconditional M5 escalation & status reflects m5_escalated=True
        engine2 = hearth_immune.ImmuneEngine(
            state_dir=immune_state,
            home_root=self.home,
            sys_root=self.sys_root,
            protected_roots=[self.home / "Documents"],
            boot_root=boot_dir,
            bpf_root=bpf_dir,
            preferences={"watch_processes": True, "immune_heal": True},
        )
        try:
            engine2.verifier.capture_clean_attestation()
            (boot_dir / "initrd.img").write_bytes(b"INITRAMFS_TAMPERED")
            sig_l3 = hearth_immune.ThreatSignal(
                incident_id="inc-prod-l3",
                lineage_id="lin-l3",
                pids=(),
                score=0.99,
                corroborated=True,
                detector_sources=("boot-audit", "crossview"),
                trust_hint=hearth_immune.TrustLevel.L3,
            )
            rep_l3 = engine2.handle_signal(sig_l3)
            self.assertEqual(rep_l3.status, hearth_immune.HealStatus.ESCALATED_M5)
            self.assertIsNotNone(rep_l3.m5_manifest_path)
            self.assertEqual(stat.S_IMODE(os.lstat(rep_l3.m5_manifest_path).st_mode), 0o600)
        finally:
            engine2.close()

        rc_s2, data_s2 = run_cli("status")
        self.assertEqual(rc_s2, 0)
        self.assertTrue(data_s2["m5_escalated"])

    def test_hearthav_cli_dispatch_help(self) -> None:
        hearthav_bin = Path(hearth_immune.__file__).resolve().parent / "hearthav"
        res = subprocess.run(
            [sys.executable, "-IB", str(hearthav_bin), "immune", "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("status", res.stdout)
        self.assertIn("verify", res.stdout)
        self.assertIn("baseline", res.stdout)
        self.assertIn("undo", res.stdout)


if __name__ == "__main__":
    unittest.main()
