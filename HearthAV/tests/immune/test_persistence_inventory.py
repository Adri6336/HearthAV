# SPDX-License-Identifier: GPL-2.0-only
"""Offline checks that incomplete inventories cannot authorize persistence changes."""
from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import hearth_immune
import hearth_immune_inventory as inventory
import hearth_immune_persist as persist
from hearth_immune_verify import PostHealVerifier
from hi_bindings import TrustLevel, VerifyVerdict, canonical_json


class PersistenceInventory(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory(prefix="hav_inventory_")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.home = self.root / "home"
        self.system = self.root / "sys"
        self.system.mkdir()
        self.apps = self.home / ".config" / "autostart"
        self.apps.mkdir(parents=True)
        self.profile = self.home / ".profile"
        self.profile.write_bytes(b"# preferred desktop\n")
        self.mountinfo = self.root / "mountinfo"
        self.key = b"t" * 32
        self.healer = self._new_healer()

    def _new_healer(self) -> persist.PersistenceHealer:
        return persist.PersistenceHealer(
            home_root=self.home, sys_root=self.system,
            baseline_dir=self.root / "baseline", vault_dir=self.root / "vault",
            sign_key=self.key, mountinfo_path=self.mountinfo,
        )

    def _verify(self, *, mountinfo: Path | None = None):
        return PostHealVerifier(
            proc_root=self.root / "proc", boot_root=self.root / "boot", bpf_root=self.root / "bpf",
            mountinfo_path=mountinfo or self.mountinfo, persist_healer=self.healer,
        ).verify("inventory-test")

    def _baseline_bytes(self) -> list[bytes]:
        return [
            path.read_bytes() for path in
            (self.healer._manifest_path, self.healer._sig_path, self.healer._anchor_path)
        ]

    def _assert_blocked(self, reason: str, target: Path) -> None:
        previous = target.read_bytes()
        diffs = self.healer.scan_diffs(full_verify=True)
        self.assertEqual([d["kind"] for d in diffs], ["inventory_incomplete"])
        self.assertEqual(diffs[0]["error"], reason)
        report = self.healer.heal("inventory-test", tainted_paths=[target])
        self.assertIn(reason, report.failed_targets.values())
        self.assertEqual(report.vectors_scanned, 0)
        self.assertEqual(report.proofs, ())
        self.assertEqual(report.removed_rogue_files, ())
        self.assertEqual(report.hunk_reverted_files, ())
        self.assertEqual(target.read_bytes(), previous)
        verification = self._verify()
        self.assertEqual(verification.verdict, VerifyVerdict.RESIDUAL_DETECTED)
        self.assertTrue(any(
            item.code == "PERSISTENCE_INCOMPLETE" and reason in item.detail
            for item in verification.findings
        ))

    def test_exact_shared_file_budget_and_new_artifact_overflow(self) -> None:
        (self.apps / "notes.desktop").write_bytes(b"# notes")
        with patch.object(persist, "MAX_ENUM_FILES", 2):
            self.healer.capture_baseline()
            self.assertTrue(self._new_healer().load_baseline())
            self.assertEqual(self.healer.scan_diffs(), [])
            before = self._baseline_bytes()

            # Later fixed targets share the budget with directory children.
            extra = self.home / ".gitconfig"
            extra.write_bytes(b"# my settings")
            self._assert_blocked("INVENTORY_FILE_LIMIT", extra)
            with self.assertRaisesRegex(inventory.InventoryIncomplete, "FILE_LIMIT"):
                self.healer.capture_baseline(sign_key=b"x" * 32)
            self.assertEqual(before, self._baseline_bytes())
            self.assertTrue(self.healer.verify_baseline_integrity())
            extra.unlink()
            self.assertEqual(self._verify().verdict, VerifyVerdict.VERIFIED_CLEAN)

    def test_incident_acts_only_on_exact_changed_targets_and_reports_the_rest(self) -> None:
        self.healer.capture_baseline()
        notes = self.apps / "notes.desktop"
        related = self.apps / "notes.desktop.old"
        notes.write_bytes(b"# my notes\n")
        related.write_bytes(b"# revision\n")
        self.profile.write_bytes(b"# preferred desktop\n# user alias\n")
        for requested in ((), [self.apps], [self.home / "report.txt"]):
            with self.subTest(requested=requested):
                report = self.healer.heal("unattributed", tainted_paths=requested)
                self.assertEqual(report.proofs, ())
                self.assertEqual(report.failed_targets, {})
                self.assertTrue(related.is_file())
        for invalid in (Path("notes.desktop"), self.apps / ".." / "autostart" / notes.name):
            report = self.healer.heal("invalid", tainted_paths=(notes, invalid))
            self.assertIn("INVENTORY_INVALID_TARGET", report.failed_targets.values())
            self.assertTrue(notes.is_file())
        report = self.healer.heal("exact", tainted_paths=[related, related])
        self.assertEqual(report.removed_rogue_files, (str(related),))
        self.assertFalse(related.exists())
        self.assertEqual([p.target_path for p in report.proofs], [str(related)])
        self.assertEqual(notes.read_bytes(), b"# my notes\n")
        self.assertEqual(self.profile.read_bytes(), b"# preferred desktop\n# user alias\n")
        result = self._verify()
        self.assertEqual(result.verdict, VerifyVerdict.RESIDUAL_DETECTED)
        self.assertEqual(set(result.persistence_residuals), {str(notes), str(self.profile)})

    def test_empty_and_explicit_scope_never_open_a_restricted_directory(self) -> None:
        self.healer.capture_baseline()
        extra = self.apps / "mail.desktop"
        extra.write_bytes(b"# mail\n")
        self.addCleanup(os.chmod, self.apps, 0o700)
        self.apps.chmod(0)
        for targets in ((), (extra,)):
            report = self.healer.heal("restricted", tainted_paths=targets)
            self.assertEqual(self.apps.stat().st_mode & 0o777, 0)
            self.assertIn("INVENTORY_DIRECTORY_DENIED", report.failed_targets.values())
            self.assertFalse(report.proofs)
        self.apps.chmod(0o700)
        self.assertEqual(extra.read_bytes(), b"# mail\n")

    def test_a_scan_cache_hit_cannot_authorize_a_clean_verdict_or_repair(self) -> None:
        fresh = self.profile.stat().st_ctime_ns
        with patch.object(persist.time, "time_ns", return_value=fresh):
            self.healer.capture_baseline()
            self.assertEqual(self.healer.scan_diffs(), [])
        self.assertNotIn(str(self.profile), self.healer._stat_cache)
        self.assertFalse(self.healer.heal("unchanged", tainted_paths=(self.profile,)).proofs)
        self.profile.write_bytes(b"# preferred desktop\n# change\n")
        info = self.profile.stat()
        # Simulate a clean cache entry from a different file version in the same tick.
        with patch.object(persist.time, "time_ns", return_value=info.st_ctime_ns + 2_000_000_000):
            for action in ("verify", "repair"):
                self.healer._stat_cache[str(self.profile)] = self.healer._stat_sig(info)
                self.assertEqual(self.healer.scan_diffs(), [])
                if action == "verify":
                    self.assertEqual(self._verify().verdict, VerifyVerdict.RESIDUAL_DETECTED)
                else:
                    report = self.healer.heal("changed", tainted_paths=(self.profile,))
                    self.assertEqual(report.hunk_reverted_files, (str(self.profile),))
        self.assertEqual(self.profile.read_bytes(), b"# preferred desktop\n")

    def test_recursive_directories_and_filtered_entries_are_bounded(self) -> None:
        self.healer.capture_baseline()
        packages = self.home / ".local/lib/python3.10/site-packages"
        packages.mkdir(parents=True)
        for i in range(8):
            (packages / f"module{i}.py").write_bytes(b"# placeholder\n")
        with patch.object(inventory, "MAX_ENUM_ENTRIES", 4):
            self._assert_blocked("INVENTORY_ENTRY_LIMIT", self.profile)
        self.assertEqual(self.healer.scan_diffs(), [])
        unit_root = self.home / ".config/systemd/user"
        for i in range(12):
            (unit_root / str(i)).mkdir(parents=True)
        with patch.object(inventory, "MAX_ENUM_ENTRIES", 12):
            self._assert_blocked("INVENTORY_ENTRY_LIMIT", self.profile)

    def test_escaped_payload_and_attestations_must_fit_before_publication(self) -> None:
        self.healer.capture_baseline()
        before = self._baseline_bytes()
        with patch.object(persist, "_MAX_MANIFEST_BYTES", len(before[0])):
            self.assertTrue(self._new_healer().load_baseline())
            self.profile.write_bytes(b"\0" * 150)
            with self.assertRaisesRegex(inventory.InventoryIncomplete, "MANIFEST_SIZE_LIMIT"):
                self.healer.capture_baseline()
        with patch.object(persist, "_MAX_ATTESTATION_BYTES", 40):
            with self.assertRaisesRegex(inventory.InventoryIncomplete, "MANIFEST_SIZE_LIMIT"):
                self.healer.capture_baseline()
        self.assertEqual(before, self._baseline_bytes())
        self.assertTrue(self.healer.verify_baseline_integrity())

    def test_directory_iteration_error_discards_prior_results(self) -> None:
        self.healer.capture_baseline()
        before = self._baseline_bytes()
        extra = self.apps / "music.desktop"
        extra.write_bytes(b"# music")
        real = inventory.Inventory._entries

        def partial(obj, path, expected):
            yield from real(obj, path, expected)
            if path == self.apps:
                raise OSError("interrupted enumeration")

        with patch.object(inventory.Inventory, "_entries", partial):
            self._assert_blocked("INVENTORY_READ_ERROR", extra)
            with self.assertRaisesRegex(inventory.InventoryIncomplete, "READ_ERROR"):
                self.healer.capture_baseline()
        self.assertEqual(self._baseline_bytes(), before)
        self.assertEqual(self.healer.scan_diffs()[0]["kind"], "rogue_new")

    def test_missing_whole_root_and_invalid_state_directory_preserve_snapshot(self) -> None:
        self.healer.capture_baseline()
        before = self._baseline_bytes()
        moved = self.root / "not-mounted"
        self.home.rename(moved)
        self._assert_blocked("INVENTORY_ROOT_UNAVAILABLE", moved / ".profile")
        with self.assertRaisesRegex(inventory.InventoryIncomplete, "ROOT_UNAVAILABLE"):
            self.healer.capture_baseline()
        moved.rename(self.home)
        self.assertEqual(self._baseline_bytes(), before)
        (self.healer.baseline_dir / "extra.json").write_bytes(b"{}")
        with self.assertRaisesRegex(inventory.InventoryIncomplete, "STATE_DIRECTORY"):
            self.healer.capture_baseline()
        self.assertEqual(self._baseline_bytes(), before)

    def test_failed_content_read_is_not_permission_to_apply_other_edits(self) -> None:
        self.healer.capture_baseline()
        extra = self.apps / "calendar.desktop"
        extra.write_bytes(b"# calendar")
        self.profile.write_bytes(b"# updated")
        read = self.healer._safe_read_bytes

        def fail_on_profile(path, *args, **kwargs):
            if path == self.profile:
                return None, "read_failed"
            return read(path, *args, **kwargs)

        with patch.object(self.healer, "_safe_read_bytes", side_effect=fail_on_profile):
            self._assert_blocked("INVENTORY_READ_ERROR", extra)
            with self.assertRaisesRegex(inventory.InventoryIncomplete, "READ_ERROR"):
                self.healer.capture_baseline()
        self.assertEqual(self.profile.read_bytes(), b"# updated")

    def test_transient_read_error_differs_from_a_completed_removal(self) -> None:
        self.healer.capture_baseline()
        real = os.lstat

        def gone(path, *args, **kwargs):
            if path == self.profile:
                raise FileNotFoundError()
            return real(path, *args, **kwargs)

        with patch.object(os, "lstat", side_effect=gone):
            self._assert_blocked("INVENTORY_READ_ERROR", self.profile)
        self.profile.unlink()
        self.assertEqual(self.healer.scan_diffs(), [])
        report = self.healer.heal("removed")
        self.assertEqual(report.failed_targets, {})
        self.assertFalse(self.profile.exists())
        self.assertEqual(self._verify().verdict, VerifyVerdict.VERIFIED_CLEAN)
        # A replacement of a type outside the inventory isn't a removal.
        os.mkfifo(self.profile)
        self.assertEqual(self.healer.scan_diffs()[0]["kind"], "inventory_incomplete")

    def test_linked_config_tree_stops_at_the_link_then_holds_on_visibility_change(self) -> None:
        config = self.home / ".config"
        external = self.root / "dotfiles"
        config.rename(external)
        config.symlink_to(external)
        settings = external / "autostart" / "profile.desktop"
        settings.write_bytes(b"# ordinary settings")
        manifest = self.healer.capture_baseline()
        self.assertTrue(manifest["files"][str(config)]["excluded_link"])
        self.assertNotIn(str(settings), manifest["files"])
        self.assertNotIn(str(self.apps / settings.name), manifest["files"])
        settings.write_bytes(b"# ordinary update")
        self.assertEqual(self._verify().verdict, VerifyVerdict.VERIFIED_CLEAN)
        self.assertEqual(self.healer.heal("linked").proofs, ())
        config.unlink()
        external.rename(config)
        self._assert_blocked("INVENTORY_VISIBILITY_CHANGED", self.apps / settings.name)

    def test_ordinary_systemd_target_links_and_missing_optional_roots(self) -> None:
        units = self.home / ".config/systemd/user"
        wants = units / "default.target.wants"
        wants.mkdir(parents=True)
        (units / "music.service").write_bytes(b"# fixture")
        (wants / "music.service").symlink_to("../music.service")
        (wants / "optional.service").symlink_to("../optional.service")
        manifest = self.healer.capture_baseline()
        self.assertEqual(len(manifest["files"]), 4)
        self.assertTrue(self._new_healer().load_baseline())
        self.assertEqual(self._verify().verdict, VerifyVerdict.VERIFIED_CLEAN)
        self.assertEqual(self.healer.heal("unchanged").proofs, ())
        self.assertTrue((wants / "optional.service").is_symlink())

    def test_formerly_opaque_directory_children_never_count_as_new(self) -> None:
        existing = self.apps / "photos.desktop"
        existing.write_bytes(b"# photos")
        real = os.scandir
        stamp = os.stat(self.apps)

        def restricted(path):
            if isinstance(path, int) and os.path.samestat(os.fstat(path), stamp):
                raise PermissionError()
            return real(path)

        with patch.object(os, "scandir", side_effect=restricted):
            captured = self.healer.capture_baseline()
            self.assertTrue(captured["files"][str(self.apps)]["unreadable_baseline"])
        self._assert_blocked("INVENTORY_VISIBILITY_CHANGED", existing)

    def test_unlocked_directory_rescan_uses_same_limits(self) -> None:
        self.healer.capture_baseline()
        children = [self.apps / f"notes{i}.desktop" for i in range(3)]
        for path in children:
            path.write_bytes(b"# desktop")
        self.addCleanup(os.chmod, self.apps, 0o700)
        self.apps.chmod(0)
        with patch.object(persist, "MAX_ENUM_FILES", 2):
            report = self.healer.heal("rescan")
        self.assertEqual(self.apps.stat().st_mode & 0o777, 0)
        self.apps.chmod(0o700)
        self.assertIn("INVENTORY_FILE_LIMIT", report.failed_targets.values())
        self.assertEqual(report.proofs, ())
        self.assertTrue(all(child.is_file() for child in children))

    def test_load_uses_verified_bytes_once_and_heal_rechecks(self) -> None:
        self.healer.capture_baseline()
        reader = self._new_healer()
        read = reader._safe_read_bytes
        seen = []

        def replace_after_read(path, *args, **kwargs):
            result = read(path, *args, **kwargs)
            if path == reader._manifest_path:
                seen.append(path)
                path.write_bytes(b'{"files":{}}')
            return result

        with patch.object(reader, "_safe_read_bytes", side_effect=replace_after_read):
            self.assertTrue(reader.load_baseline())
        self.assertEqual(seen, [reader._manifest_path])
        self.assertIn(str(self.profile), reader._baseline_files)
        self.assertFalse(reader.verify_baseline_integrity())
        self.assertIn("BASELINE_POISONED", reader.heal("changed").failed_targets.values())
        self.assertTrue(self.profile.exists())

    def test_state_scope_shape_and_private_inode_checks(self) -> None:
        manifest = self.healer.capture_baseline()
        manifest["files"].clear()
        self.assertEqual(self.healer.scan_diffs(), [])
        reader = self._new_healer()
        reader.home_root = self.root / "other"
        self.assertFalse(reader.load_baseline())
        path = self.healer._sig_path
        previous = path.read_bytes()
        for bad in (b"[]", b"null", b'{"raw_file_digest":"\\u00ff"}', b"[" * 2000, b"\xff"):
            with self.subTest(size=len(bad)):
                path.write_bytes(bad)
                self.assertFalse(self._new_healer().load_baseline())
        path.write_bytes(previous)
        path.chmod(0o644)
        self.assertFalse(self._new_healer().load_baseline())
        path.chmod(0o600)
        os.link(path, self.root / "alias")
        self.assertFalse(self._new_healer().load_baseline())

    def test_legacy_manifest_below_and_at_old_cutoff(self) -> None:
        manifest = self.healer.capture_baseline()
        # Produce a normal v1 snapshot, with no completeness declaration.
        manifest.pop("inventory_complete")
        manifest.pop("manifest_digest")

        def signed(payload):
            return hmac.new(self.key, canonical_json(payload).encode("ascii"), hashlib.sha256).hexdigest()

        manifest["manifest_digest"] = signed(manifest)
        raw = canonical_json(manifest).encode("ascii")
        self.healer._manifest_path.write_bytes(raw)
        for path in (self.healer._sig_path, self.healer._anchor_path):
            obj = json.loads(path.read_bytes())
            obj.update(
                raw_file_digest=signed(manifest), raw_file_size=len(raw),
                manifest_digest=manifest["manifest_digest"],
            )
            path.write_text(canonical_json(obj), encoding="ascii")
        self.healer = self._new_healer()
        self.assertTrue(self.healer.load_baseline())
        self.assertEqual(self.healer.scan_diffs(), [])
        with patch.object(persist, "MAX_ENUM_FILES", 1):
            self.assertFalse(self.healer.load_baseline())
            self._assert_blocked("INVENTORY_BASELINE_LIMIT", self.profile)

    def test_invalid_mount_table_prevents_repair_and_clean_result(self) -> None:
        self.healer.capture_baseline()
        self.mountinfo.write_text("incomplete\n", encoding="ascii")
        self._assert_blocked("MOUNTINFO_MALFORMED", self.profile)
        self.mountinfo.write_bytes(b"17 10 0:4 / /bad\\000name rw - tmpfs tmpfs rw\n")
        self._assert_blocked("MOUNTINFO_MALFORMED", self.profile)
        self.mountinfo.write_bytes(b"x" * (inventory.MAX_MOUNT_LINE + 1))
        self._assert_blocked("MOUNTINFO_LIMIT", self.profile)
        self.mountinfo.unlink()
        os.mkfifo(self.mountinfo)
        self._assert_blocked("MOUNTINFO_UNAVAILABLE", self.profile)

    def test_mount_fields_preserve_literal_octal_text_and_non_utf8_bytes(self) -> None:
        self.mountinfo.write_bytes(
            b"17 10 0:4 /root\\011dir /logs\\040a\\012b\\134040\xc2\xa0\xff rw shared:1"
            b" - fuse.notes /dev/space\\040name rw\n"
        )
        point = os.fsdecode(b"/logs a\nb\\040\xc2\xa0\xff")
        self.assertEqual(list(inventory.mount_records(self.mountinfo)), [
            (point, "fuse.notes", "/root\tdir", "/dev/space name"),
        ])
        sig = self.healer._mount_sig(point, "fuse.notes", "/root\tdir")
        self.assertEqual(os.fsencode(sig), b"/logs a\\012b\\134040\xc2\xa0\xff\tfuse.notes\t/root\\011dir")
        self.healer.capture_baseline()
        self.assertTrue(self._new_healer().load_baseline())
        self.assertEqual(self.healer.scan_diffs(), [])

    def test_changed_mount_under_escaped_home_is_visible(self) -> None:
        self.home = self.home.rename(self.root / "desktop\tprofile\\040")
        self.healer = self._new_healer()
        self.healer.capture_baseline()
        escaped = os.fsencode(self.root) + b"/desktop\\011profile\\134040/.config/autostart"
        self.mountinfo.write_bytes(b"17 10 0:4 / " + escaped + b" rw - tmpfs tmpfs rw\n")
        result = self._verify()
        self.assertEqual(result.verdict, VerifyVerdict.ESCALATE_M5)
        self.assertEqual(result.persistence_residuals, (str(self.home / ".config/autostart"),))

    def test_nested_home_is_user_scope_even_with_system_root_slash(self) -> None:
        # Both files use SHELL_PROFILE, so the vector alone cannot establish scope.
        self.healer.sys_root = self.root
        system_setting = self.root / "etc/profile.d/notes"
        system_setting.parent.mkdir(parents=True)
        self.healer.capture_baseline()
        self.profile.write_bytes(b"# new preference\n")
        system_setting.write_bytes(b"# shared preference\n")
        result = self._verify()
        levels = {f.artifact: f.severity for f in result.findings if f.code == "PERSISTENCE_RESIDUAL"}
        self.assertEqual(levels, {str(self.profile): TrustLevel.L1, str(system_setting): TrustLevel.L2})
        self.healer.sys_root = Path("/")
        self.assertFalse(self.healer.is_system_path(self.profile))
        self.assertTrue(self.healer.is_system_path(self.root / "home-other/.profile"))
        self.assertTrue(self.healer.is_system_path("/etc/profile.d/notes"))

    def test_second_mount_view_retains_original_and_protects_files(self) -> None:
        self.healer.capture_baseline()
        other = self.root / "second-view"
        other.write_text(
            f"17 10 0:4 / {self.apps} rw - tmpfs tmpfs rw\n", encoding="ascii",
        )
        self.assertEqual(self._verify(mountinfo=other).verdict, VerifyVerdict.ESCALATE_M5)
        self.assertEqual(self.healer.mountinfo_path, self.mountinfo)
        self.assertEqual(self._verify().verdict, VerifyVerdict.VERIFIED_CLEAN)
        self.mountinfo.write_bytes(other.read_bytes())
        new = self.apps / "mail.desktop"
        new.write_bytes(b"# mail")
        report = self.healer.heal("mount-change")
        self.assertEqual(report.bind_mounts_flagged, (str(self.apps),))
        self.assertTrue(new.exists())

    def test_raw_name_and_symlink_target_round_trip(self) -> None:
        self.healer.capture_baseline()
        target = self.apps / os.fsdecode(b"example-\xfe")
        value = os.fsdecode(b"document-\xff")
        target.symlink_to(value)
        report = self.healer.heal("symlink")
        self.assertEqual(report.removed_rogue_files, (str(target),))
        self.assertTrue(self.healer.undo_proof(report.proofs[0]))
        self.assertEqual(os.readlink(target), value)
        self.healer.capture_baseline()
        self.assertEqual(self.healer.scan_diffs(), [])

    def test_unavailable_live_baseline_does_not_stop_process_controls(self) -> None:
        engine = hearth_immune.ImmuneEngine(
            state_dir=self.root / "state", home_root=self.home, sys_root=self.system,
            protected_roots=[], mountinfo_path=self.mountinfo, sign_key=self.key,
        )
        self.addCleanup(engine.close)
        with patch.object(persist, "MAX_ENUM_FILES", 0), patch.object(engine, "start_control_server") as start:
            self.assertFalse(engine.prepare_live_session(readonly_home=True))
            start.assert_called_once()
        self.assertFalse(engine.persist.baseline_loaded)
        self.assertFalse(engine.persist._manifest_path.exists())

    def test_startup_does_not_reenroll_an_absent_or_partial_baseline(self) -> None:
        state = self.root / "state"
        engine = hearth_immune.ImmuneEngine(
            state_dir=state, home_root=self.home, sys_root=self.system,
            protected_roots=[], mountinfo_path=self.mountinfo, sign_key=self.key,
        )
        self.addCleanup(engine.close)
        with patch.object(engine, "start_control_server"):
            self.assertFalse(engine.prepare_live_session())
            self.assertFalse(engine.persist._manifest_path.exists())
            engine.persist.capture_baseline()
            sig, anchor = engine.persist._sig_path, engine.persist._anchor_path
            before = (sig.read_bytes(), anchor.read_bytes())
            self.profile.write_bytes(b"# changed after enrollment\n")
            engine.persist._manifest_path.unlink()
            self.assertFalse(engine.prepare_live_session())
            self.assertFalse(engine.persist.baseline_loaded)
            with self.assertRaisesRegex(inventory.InventoryIncomplete, "BASELINE_VERIFICATION_FAILED"):
                engine.persist.enroll_baseline()
            self.assertEqual(before, (sig.read_bytes(), anchor.read_bytes()))
            self.assertFalse(engine.persist._manifest_path.exists())
            sig.unlink()
            with self.assertRaisesRegex(inventory.InventoryIncomplete, "BASELINE_VERIFICATION_FAILED"):
                engine.persist.enroll_baseline()
            self.assertEqual(before[1], anchor.read_bytes())

    def test_enable_is_idempotent_and_explicit_cli_refresh_can_replace_state(self) -> None:
        state = self.root / "state"
        inputs = dict(home=self.home, state_dir=state, sys_root=self.system)
        initial = hearth_immune.initialize_baseline(**inputs)
        self.profile.write_bytes(b"# edited\n")
        self.assertEqual(hearth_immune.initialize_baseline(**inputs), initial)
        manifest = state / "baseline" / "baseline_manifest.json"
        manifest.unlink()
        with self.assertRaisesRegex(inventory.InventoryIncomplete, "BASELINE_VERIFICATION_FAILED"):
            hearth_immune.initialize_baseline(**inputs)
        self.assertFalse(manifest.exists())
        result = io.StringIO()
        with redirect_stdout(result):
            code = hearth_immune.cli([
                "--state-dir", str(state), "--home-root", str(self.home),
                "--sys-root", str(self.system), "baseline",
            ])
        self.assertEqual(code, 0)
        self.assertNotEqual(json.loads(result.getvalue())["manifest_digest"], initial["manifest_digest"])
        self.assertEqual(hearth_immune.initialize_baseline(**inputs), json.loads(result.getvalue()))

    def test_explicit_refresh_waits_for_live_lease_and_never_purges_shadows(self) -> None:
        state = self.root / "state"
        inputs = dict(home=self.home, state_dir=state, sys_root=self.system)
        initial = hearth_immune.initialize_baseline(**inputs)

        def refresh():
            result = io.StringIO()
            with redirect_stdout(result):
                code = hearth_immune.cli([
                    "--state-dir", str(state), "--home-root", str(self.home),
                    "--sys-root", str(self.system), "baseline",
                ])
            return code, json.loads(result.getvalue())

        live = hearth_immune.ImmuneEngine(
            state_dir=state, home_root=self.home, sys_root=self.system, protected_roots=[],
        )
        try:
            with patch.object(live, "start_control_server"):
                self.assertTrue(live.prepare_live_session(readonly_home=True))
            self.healer = live.persist
            original = self._baseline_bytes()
            shadow = live.shadow_dir / "retained.shadow"
            shadow.write_bytes(b"protected copy")
            self.profile.write_bytes(b"# trusted update\n")
            code, result = refresh()
            self.assertEqual(code, 2)
            self.assertFalse(result["ok"])
            self.assertEqual(result["error"], "LIVE_BASELINE_IN_USE")
            self.assertEqual(self._baseline_bytes(), original)
            self.assertTrue(live.persist.verify_baseline_integrity())
            self.assertEqual(hearth_immune.initialize_baseline(**inputs), initial)
            self.assertEqual(shadow.read_bytes(), b"protected copy")
        finally:
            live.close(save_checkpoint=False)

        code, result = refresh()
        self.assertEqual(code, 0)
        self.assertNotEqual(result["manifest_digest"], initial["manifest_digest"])
        self.assertEqual(hearth_immune.initialize_baseline(**inputs), result)
        self.assertEqual(shadow.read_bytes(), b"protected copy")

    def test_cli_reports_capped_enrollment_without_publishing(self) -> None:
        state = self.root / "state"
        result = io.StringIO()
        with patch.object(persist, "MAX_ENUM_FILES", 0), redirect_stdout(result):
            code = hearth_immune.cli([
                "--state-dir", str(state), "--home-root", str(self.home),
                "--sys-root", str(self.system), "baseline",
            ])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(result.getvalue()), {"ok": False, "error": "INVENTORY_FILE_LIMIT"})
        self.assertFalse((state / "baseline" / "baseline_manifest.json").exists())

    def test_mount_records_accepts_empty_source_but_rejects_empty_required_fields(self) -> None:
        self.mountinfo.write_bytes(
            b"1547 664 0:55 / / ro,relatime - tmpfs  rw,uid=1000,gid=1000\n"
            b"1548 1547 0:56 / /proc rw,nosuid,nodev,noexec - proc  rw\n"
            b"1549 1547 0:7 / /dev rw,nosuid - devtmpfs udev rw\n"
        )
        records = list(inventory.mount_records(self.mountinfo))
        self.assertEqual(
            records,
            [
                ("/", "tmpfs", "/", ""),
                ("/proc", "proc", "/", ""),
                ("/dev", "devtmpfs", "/", "udev"),
            ],
        )
        for bad in (
            b"1 0 0:1 / / ro -   rw\n",
            b"1 0 0:1  / ro - tmpfs udev rw\n",
            b"1 0 0:1 /  ro - tmpfs udev rw\n",
            b"1 0 0:1 / / ro - tmpfs a\\000b rw\n",
        ):
            with self.subTest(bad=bad):
                self.mountinfo.write_bytes(bad)
                with self.assertRaisesRegex(inventory.InventoryIncomplete, "MOUNTINFO_MALFORMED"):
                    list(inventory.mount_records(self.mountinfo))

    def test_python_version_symlink_is_recorded_and_reported(self) -> None:
        self.healer.capture_baseline()
        evil = self.root / "evil_py"
        sp = evil / "site-packages"
        sp.mkdir(parents=True)
        (sp / "backdoor.pth").write_bytes(b"import os\n")
        lib = self.home / ".local" / "lib"
        lib.mkdir(parents=True)
        link = lib / "python3.10"
        link.symlink_to(evil)
        diffs = self.healer.scan_diffs(full_verify=True)
        self.assertEqual([d["kind"] for d in diffs], ["inventory_incomplete"])
        self.assertEqual(diffs[0]["error"], "INVENTORY_VISIBILITY_CHANGED")
        verification = self._verify()
        self.assertEqual(verification.verdict, VerifyVerdict.RESIDUAL_DETECTED)
