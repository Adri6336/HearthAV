# SPDX-License-Identifier: GPL-2.0-only
"""Empirical audit regression tests for offline_rescue, boot_rescue, and packaging (Worker 7)."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
for sub in ("offline_rescue", "audit_policy", "scanning", "hearthshell", "desktop_ui", "monitoring"):
    p = str(SRC / sub)
    if p not in sys.path:
        sys.path.insert(0, p)

TESTS_OFFLINE = Path(__file__).resolve().parent
if str(TESTS_OFFLINE) not in sys.path:
    sys.path.insert(0, str(TESTS_OFFLINE))

import crossview_snap as snap  # noqa: E402
import offline_report  # noqa: E402
import recovery  # noqa: E402
import rescue_pipeline as pipeline  # noqa: E402
import rescue_power_therm as therm  # noqa: E402
from test_tpm2_lsk import MockTpm2WireTransport  # noqa: E402


def _load_controller():
    path = ROOT / "boot_rescue" / "rescue" / "controller.py"
    spec = importlib.util.spec_from_file_location("hearth_audit_controller", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    # Stub premount module if not present in flat source path
    if "premount" not in sys.modules:
        fake_premount = SimpleNamespace(
            OfflineWalk=object,
            worker_count=lambda: 1,
            start_workers=lambda *a, **kw: ({}, []),
        )
        with patch.dict(sys.modules, {"premount": fake_premount}):
            spec.loader.exec_module(mod)
    else:
        spec.loader.exec_module(mod)
    return mod


class TestAuditRegressions(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "rootfs"
        self.root.mkdir()
        self.key = b"0123456789abcdef0123456789abcdef"
        self._write("usr/bin/sudo", b"sudo-bytes", mode=0o755)
        self._write(
            f"sys/firmware/efi/efivars/SecureBoot-{snap.EFI_GLOBAL_GUID}",
            b"\x06\x00\x00\x00\x01",
        )

    def _write(self, rel: str, data: bytes, mode: int = 0o644) -> Path:
        p = self.root / rel.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        p.chmod(mode)
        return p

    # H41: verify_live_snapshot fails closed when verify_key is None on HMAC snapshot
    # and collect_live_snapshot honors explicit signing_key ahead of TPM2 LSK.
    def test_h41_verify_fails_closed_without_key_and_honors_explicit_signing_key(self) -> None:
        tpm_secret = b"tpm-secret-key-must-not-override"
        mock_tpm = MockTpm2WireTransport(tpm_secret, provisioned=True)

        doc = snap.collect_live_snapshot(
            self.root,
            signing_key=self.key,
            tpm_transport=mock_tpm,
            require_tpm=False,
        )
        # Explicit signing_key must be honored ahead of TPM2 LSK.
        self.assertFalse(doc["tpm_backed"])
        self.assertEqual(mock_tpm.commands_seen, [])
        self.assertTrue(snap.verify_live_snapshot(doc, verify_key=self.key)["valid"])
        self.assertFalse(snap.verify_live_snapshot(doc, verify_key=tpm_secret)["valid"])

        # Missing verify_key on claimed HMAC snapshot must fail closed.
        vres = snap.verify_live_snapshot(doc, verify_key=None)
        self.assertFalse(vres["valid"])
        self.assertIsNone(vres["snapshot"])
        codes = [f["code"] for f in vres["findings"]]
        self.assertIn("CV_SNAPSHOT_SIG_UNVERIFIED", codes)

        # CLI --verify without --key-file must exit non-zero and report CV_SNAPSHOT_SIG_UNVERIFIED.
        snap_path = self.tmp / "signed.json"
        snap_path.write_bytes(snap.canonical_json_bytes(doc))
        proc = subprocess.run(
            [sys.executable, str(SRC / "offline_rescue" / "crossview_snap.py"), "--verify", str(snap_path)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 1)
        summary = json.loads(proc.stdout)
        self.assertFalse(summary["valid"])
        self.assertIn("CV_SNAPSHOT_SIG_UNVERIFIED", [f["code"] for f in summary["findings"]])

    # H43: quick_forensic Session.inspect decodes cleanly through offline_report.decode
    # and records unexecuted forensic stages honestly in not_checked.
    def test_h43_quick_forensic_decodes_and_reports_unexecuted_stages(self) -> None:
        ctrl = _load_controller()
        session = ctrl.Session(SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO()), None)
        session.inputs = {"/dev/vda2": ((1, 2, 3), "ext4", 20)}
        session.send = lambda *a, **kw: None
        session.next_update = session.next_telemetry = session.start = 0

        with patch.object(ctrl, "probe", return_value="ext4"), \
                patch.object(ctrl.scan, "source", return_value=(1, 2, 3)), \
                patch.object(ctrl.scan, "isolated_lvm", return_value="ok"), \
                patch.object(ctrl.scan, "new_mapping", return_value=("mapped", 2)), \
                patch.object(therm, "sample_battery_state", return_value=therm.BatterySnapshot(present=True, on_ac=True, capacity_pct=90)), \
                patch.object(therm, "sample_hwmon_sensors", return_value=therm.ThermalSnapshot(cpu_temp_c=45.0, nvme_temp_c=35.0)):
            res = session.inspect("/dev/vda2", "auto", mode="quick")

        req_id = "a" * 32
        report = dict(
            format=offline_report.FORMAT,
            request=req_id,
            device="/dev/vda2",
            started_utc="2026-12-27T00:00:00+00:00",
            finished_utc="2026-12-27T00:00:05+00:00",
            **res,
        )
        decoded = offline_report.decode(json.dumps(report).encode("utf-8"), expected=req_id)
        self.assertEqual(decoded["status"], "complete")
        self.assertEqual(decoded["scan_mode"], "quick_forensic")
        self.assertEqual(decoded["submitted"], 0)
        nc = decoded["epistemic_boundary"]["not_checked"]
        for expected_gap in (
            "stage0_tpm_efivars_not_executed",
            "stage1_rawfs_esp_not_executed",
            "stage2_rawfs_fs_not_executed",
            "stage3_kernel_forensics_not_executed",
            "stage5_persistence_graph_not_executed",
            "stage6_dedup_not_executed",
            "offline_entries_unavailable",
        ):
            self.assertIn(expected_gap, nc)

        # full_deep / non-quick_forensic with submitted == 0 must still fail decode.
        bad = dict(report, scan_mode="full_deep")
        with self.assertRaises(ValueError):
            offline_report.decode(json.dumps(bad).encode("utf-8"), expected=req_id)

    # H44: recovery.mount supports ext4, btrfs, xfs with per-FS options, magic, and root inode,
    # and lvm_auto accepts ext4, btrfs, and xfs.
    def test_h44_recovery_mount_and_lvm_auto_multi_fs(self) -> None:
        cases = [
            ("ext4", "ro,noload,nosuid,nodev,noexec", 0xEF53, 2),
            ("btrfs", "ro,rescue=nologreplay,nosuid,nodev,noexec", 0x9123683E, 256),
            ("xfs", "ro,norecovery,nosuid,nodev,noexec", 0x58465342, 64),
        ]
        for fs, expected_opts, magic, ino in cases:
            with self.subTest(fs=fs), tempfile.TemporaryDirectory() as tmp, \
                    patch.object(recovery, "sysblock") as node, \
                    patch.object(recovery, "run") as run, \
                    patch.object(recovery.os, "fstat", return_value=SimpleNamespace(st_dev=42, st_ino=ino)), \
                    patch.object(recovery.os, "fstatvfs", return_value=SimpleNamespace(f_flag=recovery.REQUIRED)), \
                    patch.object(recovery, "_fstatfs_magic", return_value=magic), \
                    contextlib.ExitStack() as stack:
                node.return_value.__truediv__.return_value.iterdir.return_value = []
                fd = recovery.mount(stack, "root", "/dev/mapper/test", 42, Path(tmp), fs_type=fs)
                self.assertIsInstance(fd, int)
                mount_args = run.call_args_list[0].args
                self.assertIn(fs, mount_args)
                self.assertIn(expected_opts, mount_args)

        # Wrong filesystem magic must fail closed.
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(recovery, "sysblock") as node, \
                patch.object(recovery, "run"), \
                patch.object(recovery.os, "fstat", return_value=SimpleNamespace(st_dev=42, st_ino=256)), \
                patch.object(recovery.os, "fstatvfs", return_value=SimpleNamespace(f_flag=recovery.REQUIRED)), \
                patch.object(recovery, "_fstatfs_magic", return_value=0xEF53), \
                contextlib.ExitStack() as stack:
            node.return_value.__truediv__.return_value.iterdir.return_value = []
            with self.assertRaisesRegex(ValueError, "Unsafe recovery mount"):
                recovery.mount(stack, "root", "/dev/mapper/test", 42, Path(tmp), fs_type="btrfs")

        # lvm_auto must accept btrfs and xfs as well as ext4.
        for target_fs in ("ext4", "btrfs", "xfs"):
            with self.subTest(lvm_auto_fs=target_fs), \
                    patch.object(recovery, "_lvm_reports", return_value=({}, "pv", "lv")), \
                    patch.object(recovery, "discover_linear_lvs", return_value=[("vg/swap", 0, 10), ("vg/root", 10, 100)]), \
                    patch.object(recovery, "new_mapping", side_effect=[("/dev/dm-1", 1), ("/dev/dm-2", 2)]), \
                    contextlib.ExitStack() as stack:
                mapped, dev = recovery.lvm_auto(
                    stack, "/dev/sda2", 1, probe_fn=lambda m, t=target_fs: t if m == "/dev/dm-2" else "swap"
                )
                self.assertEqual((mapped, dev), ("/dev/dm-2", 2))

    # H45: _collect_luks_active_keyslots reads sys/devices/virtual/block/<dm> behind /sys/block/dm-* symlinks.
    def test_h45_luks_keyslots_via_virtual_block_symlink_layout(self) -> None:
        hdr_size = 16384
        luks2 = bytearray(hdr_size)
        luks2[0:6] = b"LUKS\xba\xbe"
        luks2[6:8] = struct.pack(">H", 2)
        luks2[8:16] = struct.pack(">Q", hdr_size)
        luks2_json = b'{"keyslots":{"0":{"type":"luks2"},"3":{"type":"luks2"}},"tokens":{},"segments":{}}'
        luks2[4096 : 4096 + len(luks2_json)] = luks2_json

        # Real directory lives in sys/devices/virtual/block/dm-0; sys/block/dm-0 is a symlink!
        self._write("sys/devices/virtual/block/dm-0/dm/uuid", b"CRYPT-LUKS2-abcdef0123456789-root\n")
        self._write("sys/devices/virtual/block/dm-0/slaves/vda2", b"")
        (self.root / "sys/block").mkdir(parents=True, exist_ok=True)
        (self.root / "sys/block/dm-0").symlink_to("../devices/virtual/block/dm-0")
        self._write("dev/vda2", bytes(luks2))

        doc = snap.collect_live_snapshot(self.root, signing_key=self.key, quiesced=True)
        self.assertEqual(doc["live_claims"]["luks_active_keyslots"], [0, 3])

    # H46: unsigned snapshot emits sig_alg="NONE" and controller reports status="unsigned" (not missing key)
    # and passes real offline_entries when available.
    def test_h46_unsigned_sig_alg_none_and_controller_offline_entries(self) -> None:
        unsigned_doc = snap.collect_live_snapshot(self.root, signing_key=None, require_tpm=False)
        self.assertEqual(unsigned_doc["sig_alg"], "NONE")
        self.assertFalse(unsigned_doc["tpm_backed"])
        self.assertNotIn("signature", unsigned_doc)

        raw_unsigned = snap.canonical_json_bytes(unsigned_doc)
        unsigned_sha = hashlib.sha256(raw_unsigned).hexdigest()
        ctrl = _load_controller()
        req = "b" * 32
        part_uuid = "11111111-2222-3333-4444-555555555555"

        def _fake_mount(cmd, *args, **kwargs):
            if cmd == "mount":
                folder = Path(args[-1])
                efi = folder / "EFI"
                efi.mkdir(parents=True, exist_ok=True)
                (efi / f"hearthav-{req}.vsnap").write_bytes(raw_unsigned)

        orig_td = tempfile.TemporaryDirectory
        with patch.object(ctrl, "partitions", return_value=["/dev/vda1"]), \
                patch.object(ctrl, "probe", side_effect=lambda p, k=None: part_uuid if k == "PART_ENTRY_UUID" else "vfat"), \
                patch.object(ctrl.scan, "source", return_value=(99, 1, 1)), \
                patch.object(ctrl.scan, "run", side_effect=_fake_mount), \
                patch.object(ctrl.scan, "unmount", return_value=None), \
                patch.object(ctrl.os, "stat", return_value=SimpleNamespace(st_dev=99)), \
                patch.object(ctrl.reports, "read", side_effect=lambda p, _m, _u: Path(p).read_bytes()), \
                patch.object(ctrl.tempfile, "TemporaryDirectory", side_effect=lambda **_kw: orig_td(dir=str(self.tmp))), \
                patch.object(ctrl, "_load_livesnap_verify_key", return_value=None):
            res = ctrl._verify_esp_livesnap((req, part_uuid, "c" * 64), unsigned_sha)

        self.assertEqual(res["status"], "unsigned")
        self.assertFalse(res["valid"])
        self.assertIn("livesnap_unsigned", res["reasons"])
        self.assertNotEqual(res["status"], "unverified_missing_key")
        self.assertFalse(res["offline_entries_available"])

        # Signed snapshot verified with real offline_entries detects a hidden file.
        signed_doc = snap.collect_live_snapshot(self.root, signing_key=self.key)
        raw_signed = snap.canonical_json_bytes(signed_doc)
        signed_sha = hashlib.sha256(raw_signed).hexdigest()

        def _fake_mount_signed(cmd, *args, **kwargs):
            if cmd == "mount":
                folder = Path(args[-1])
                efi = folder / "EFI"
                efi.mkdir(parents=True, exist_ok=True)
                (efi / f"hearthav-{req}.vsnap").write_bytes(raw_signed)

        offline_entries = [{"path": "/usr/bin/hidden_rootkit", "sha256": "d" * 64}]
        with patch.object(ctrl, "partitions", return_value=["/dev/vda1"]), \
                patch.object(ctrl, "probe", side_effect=lambda p, k=None: part_uuid if k == "PART_ENTRY_UUID" else "vfat"), \
                patch.object(ctrl.scan, "source", return_value=(99, 1, 1)), \
                patch.object(ctrl.scan, "run", side_effect=_fake_mount_signed), \
                patch.object(ctrl.scan, "unmount", return_value=None), \
                patch.object(ctrl.reports, "read", side_effect=lambda p, _m, _u: Path(p).read_bytes()), \
                patch.object(ctrl.tempfile, "TemporaryDirectory", side_effect=lambda **_kw: orig_td(dir=str(self.tmp))), \
                patch.object(ctrl.os, "stat", return_value=SimpleNamespace(st_dev=99)):
            res_signed = ctrl._verify_esp_livesnap(
                (req, part_uuid, "c" * 64),
                signed_sha,
                verify_key=self.key,
                offline_entries=offline_entries,
            )

        self.assertTrue(res_signed["offline_entries_available"])
        self.assertFalse(res_signed["valid"])
        self.assertTrue(res_signed["detected"])

    # M-Off3: build-core.py stages hearthboot-guardian in unified_stage.
    def test_m_off3_build_core_stages_hearthboot_guardian(self) -> None:
        text = (ROOT / "packaging" / "build-core.py").read_text(encoding="utf-8")
        self.assertIn('"hearthboot-guardian"', text)
        self.assertIn('("hearthd", "hearth-ctl", "hearth-recovery", "hearth-scan-worker", "hearth-feedd", "hearthboot-guardian")', text)

    def test_install6_unified_stage_matches_guard_and_build_offline(self) -> None:
        import ast
        import os

        import guard
        import self_identity

        # 1. Verify build-core.py unified_stage binaries + hearth-desk + hearth-sandbox == guard.UNIFIED_COMMANDS.
        bc_path = ROOT / "packaging" / "build-core.py"
        bc_tree = ast.parse(bc_path.read_text(encoding="utf-8"), filename=str(bc_path))
        staged_names: set[str] = set()
        for node in ast.walk(bc_tree):
            if isinstance(node, ast.FunctionDef) and node.name == "unified_stage":
                for sub in ast.walk(node):
                    if isinstance(sub, ast.For) and isinstance(sub.target, ast.Name) and sub.target.id == "name":
                        if isinstance(sub.iter, ast.Tuple) and all(isinstance(e, ast.Constant) for e in sub.iter.elts):
                            vals = [e.value for e in sub.iter.elts]
                            if "hearthd" in vals:
                                staged_names.update(vals)
        expected_cmds = {"usr/bin/hearth-sandbox"} | {
            ("usr/bin/" if n == "hearth-ctl" else f"{guard.CORE_LIB}/") + n
            for n in staged_names | {"hearth-desk"}
        }
        self.assertEqual(expected_cmds, guard.UNIFIED_COMMANDS)
        self.assertIn("/usr/lib/hearthav-core/hearthboot-guardian", self_identity.SYSTEM_EXECUTABLES)

        # 2. A realistic unified core-stage (0700 root, 0755 subdirs/cmds, 0644 units/docs/SHA256SUMS)
        #    passes guard.verify_core and build-offline.source_index.
        spec = importlib.util.spec_from_file_location("build_offline_install6", ROOT / "packaging" / "build-offline.py")
        assert spec is not None and spec.loader is not None
        build_offline = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(build_offline)

        uid = os.getuid()
        core_stage = self.tmp / "core-stage"
        core_stage.mkdir(mode=0o700)
        os.chmod(core_stage, 0o700)
        lines = []
        for item in sorted(guard.UNIFIED_FILES):
            fpath = core_stage / item
            fpath.parent.mkdir(parents=True, exist_ok=True)
            fpath.write_bytes(b"fixture-" + item.encode("ascii"))
            lines.append(f"{hashlib.sha256(fpath.read_bytes()).hexdigest()}  {item}\n")
        for p in sorted(core_stage.rglob("*")):
            if p.is_dir():
                p.chmod(0o755)
            else:
                rel = str(p.relative_to(core_stage))
                p.chmod(0o755 if rel in guard.UNIFIED_COMMANDS else 0o644)
        manifest = core_stage / guard.CORE_MANIFEST
        manifest.write_text("".join(lines), encoding="ascii")
        manifest.chmod(0o644)

        rep = guard.verify_core(core_stage, uid)
        self.assertTrue(rep.get("unified"))
        self.assertEqual(rep["failures"], [])
        idx = build_offline.source_index(core_stage)
        self.assertIn("core", idx)

        # 3. Current manifest omitting hearthboot-guardian fails with manifest_invalid
        #    and build-offline surfaces the failure detail.
        cur_bad = self.tmp / "core-missing-guardian"
        cur_bad.mkdir(mode=0o700)
        os.chmod(cur_bad, 0o700)
        bad_lines = []
        for item in sorted(guard.UNIFIED_FILES - {f"{guard.CORE_LIB}/hearthboot-guardian"}):
            fpath = cur_bad / item
            fpath.parent.mkdir(parents=True, exist_ok=True)
            fpath.write_bytes(b"fixture")
            bad_lines.append(f"{hashlib.sha256(fpath.read_bytes()).hexdigest()}  {item}\n")
        for p in sorted(cur_bad.rglob("*")):
            p.chmod(0o755 if p.is_dir() or str(p.relative_to(cur_bad)) in guard.UNIFIED_COMMANDS else 0o644)
        bad_manifest = cur_bad / guard.CORE_MANIFEST
        bad_manifest.write_text("".join(bad_lines), encoding="ascii")
        bad_manifest.chmod(0o644)
        bad_rep = guard.verify_core(cur_bad, uid)
        self.assertEqual(bad_rep["failures"], [{"path": guard.CORE_MANIFEST, "cause": "manifest_invalid"}])
        with self.assertRaisesRegex(
            ValueError,
            r"Use the same clean unified core stage as build-setup\.py\. \(usr/share/doc/hearthav-core/SHA256SUMS:manifest_invalid\)",
        ):
            build_offline.source_index(cur_bad)

        # 4. Signed dev6.1 legacy manifest (PRE_GATE_UNIT_SHA, omitting GATE_UNIT and hearthboot-guardian) passes.
        legacy = self.tmp / "core-dev61"
        legacy.mkdir(mode=0o700)
        os.chmod(legacy, 0o700)
        leg_lines = []
        for item in sorted(guard.UNIFIED_FILES - {guard.GATE_UNIT, f"{guard.CORE_LIB}/hearthboot-guardian", guard.CONTROL_POLICY}):
            fpath = legacy / item
            fpath.parent.mkdir(parents=True, exist_ok=True)
            fpath.write_bytes(b"legacy")
            digest = (
                guard.PRE_GATE_UNIT_SHA
                if item == "usr/lib/systemd/system/hearthd.service"
                else hashlib.sha256(fpath.read_bytes()).hexdigest()
            )
            leg_lines.append(f"{digest}  {item}\n")
        for p in sorted(legacy.rglob("*")):
            p.chmod(0o755 if p.is_dir() or str(p.relative_to(legacy)) in guard.UNIFIED_COMMANDS else 0o644)
        leg_manifest = legacy / guard.CORE_MANIFEST
        leg_manifest.write_text("".join(leg_lines), encoding="ascii")
        leg_manifest.chmod(0o644)
        leg_rep = guard.verify_core(legacy, uid)
        self.assertTrue(leg_rep.get("unified"))
        # Only hearthd.service content differs because we pinned PRE_GATE_UNIT_SHA without the real file bytes.
        self.assertEqual(
            leg_rep["failures"],
            [{"path": "usr/lib/systemd/system/hearthd.service", "cause": "content"}],
        )

        # 5. Immediately preceding unified manifest (has GATE_UNIT & hearthboot-guardian, omits CONTROL_POLICY) passes.
        prev_u = self.tmp / "core-prev-unified"
        prev_u.mkdir(mode=0o700)
        os.chmod(prev_u, 0o700)
        prev_lines = []
        for item in sorted(guard.UNIFIED_FILES - {guard.CONTROL_POLICY}):
            fpath = prev_u / item
            fpath.parent.mkdir(parents=True, exist_ok=True)
            fpath.write_bytes(b"prev-" + item.encode("ascii"))
            prev_lines.append(f"{hashlib.sha256(fpath.read_bytes()).hexdigest()}  {item}\n")
        for p in sorted(prev_u.rglob("*")):
            p.chmod(0o755 if p.is_dir() or str(p.relative_to(prev_u)) in guard.UNIFIED_COMMANDS else 0o644)
        prev_manifest = prev_u / guard.CORE_MANIFEST
        prev_manifest.write_text("".join(prev_lines), encoding="ascii")
        prev_manifest.chmod(0o644)
        prev_rep = guard.verify_core(prev_u, uid)
        self.assertTrue(prev_rep.get("unified"))
        self.assertEqual(prev_rep["failures"], [])

        # Unmanifested CONTROL_POLICY on disk alongside previous manifest still fails unexpected_entries.
        extra_pol = prev_u / guard.CONTROL_POLICY
        extra_pol.parent.mkdir(parents=True, exist_ok=True)
        extra_pol.write_bytes(b"<policyconfig/>")
        extra_pol.chmod(0o644)
        extra_rep = guard.verify_core(prev_u, uid)
        self.assertIn({"path": guard.CONTROL_POLICY, "cause": "unexpected_entries"}, extra_rep["failures"])


if __name__ == "__main__":
    unittest.main()
