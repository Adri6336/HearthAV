# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests for the zero-dependency state_fs leaf module."""
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import state_fs


class StateFsTests(unittest.TestCase):
    """Verify symlink rejection, stat stamping, and private 0700 state creation."""

    def test_regular_and_stamp_reject_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "file.json"
            target.write_text('{"ok": true}\n', encoding="utf-8")
            link = root / "link.json"
            link.symlink_to(target)

            with state_fs.regular(target) as fd:
                st = os.fstat(fd)
                self.assertEqual(state_fs.stamp(st), state_fs.stamp(target.lstat()))
                self.assertEqual(os.pread(fd, 64, 0), b'{"ok": true}\n')

            with self.assertRaises((OSError, ValueError)):
                with state_fs.regular(link):
                    pass

    def test_safe_state_path_and_private_file_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            state = home / ".local/state/hearthav-desktop"
            state.mkdir(parents=True, mode=0o700)
            self.assertTrue(state_fs.safe_state_path(state, home))

            sym = home / ".local/state/link-state"
            sym.symlink_to(state)
            self.assertFalse(state_fs.safe_state_path(sym, home))

            priv = state / "sample.json"
            priv.write_text("{}", encoding="utf-8")
            os.chmod(priv, 0o600)
            self.assertTrue(state_fs.is_private_file(priv.lstat()))
            os.chmod(priv, 0o644)
            self.assertFalse(state_fs.is_private_file(priv.lstat()))

    def test_ensure_state_dir_creates_0700_dir_and_0600_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            state = home / ".local/state/hearthav-desktop"
            home.mkdir(mode=0o700)
            out = state_fs.ensure_state_dir(state, home)
            self.assertEqual(out, state)
            self.assertEqual(stat.S_IMODE(state.lstat().st_mode), 0o700)
            hist = state / "history.sqlite"
            self.assertTrue(hist.is_file())
            self.assertEqual(stat.S_IMODE(hist.lstat().st_mode), 0o600)

            # A world-readable existing file inside state must fail closed.
            bad = state / "status.json"
            bad.write_text("{}", encoding="utf-8")
            os.chmod(bad, 0o644)
            with self.assertRaisesRegex(RuntimeError, "unsafe state file"):
                state_fs.ensure_state_dir(state, home)

    def test_preferences_store_read_only_fallback_without_log_factory(self):
        from unittest.mock import patch
        import events
        import preferences_store
        import scanner

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            state = home / ".local/state/hearthav-desktop"
            home.mkdir(mode=0o700)
            with patch.multiple(scanner, HOME=home, STATE=state), \
                    patch.object(events, "STATE", state), \
                    patch.object(preferences_store, "_log_factory", None):
                # Missing both history.sqlite and preferences.json returns defaults.
                self.assertEqual(preferences_store.read(), preferences_store.DEFAULTS)
                # Once history.sqlite exists, _ReadOnlyLog verifies it read-only.
                state_fs.ensure_state_dir(state, home)
                from contextlib import closing
                with closing(events.Log()):
                    pass
                self.assertEqual(preferences_store.read(), preferences_store.DEFAULTS)
                # Stray preferences.json without ledger binding must fail closed.
                (state / "history.sqlite").unlink()
                pref = state / preferences_store.NAME
                pref.write_text("{}", encoding="utf-8")
                os.chmod(pref, 0o600)
                with self.assertRaisesRegex(ValueError, "could not be verified"):
                    preferences_store.read()

    def test_exclusive_upg_validation_rejects_shared_groups_and_accepts_private_upg(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        alice = SimpleNamespace(pw_name="alice", pw_uid=1000, pw_gid=1000)
        bob_other_gid = SimpleNamespace(pw_name="bob", pw_uid=1001, pw_gid=1001)
        carol_same_gid = SimpleNamespace(pw_name="carol", pw_uid=1002, pw_gid=1000)
        gr_private = SimpleNamespace(gr_name="alice", gr_gid=1000, gr_mem=[])
        gr_private_self = SimpleNamespace(gr_name="alice", gr_gid=1000, gr_mem=["alice"])
        gr_multi = SimpleNamespace(gr_name="alice", gr_gid=1000, gr_mem=["alice", "bob"])
        gr_wrong_name = SimpleNamespace(gr_name="devs", gr_gid=1000, gr_mem=[])

        with patch.object(state_fs.pwd, "getpwuid", return_value=alice), \
                patch.object(state_fs.pwd, "getpwall", return_value=[alice, bob_other_gid]), \
                patch.object(state_fs.grp, "getgrgid", return_value=gr_private):
            self.assertTrue(state_fs._is_personal_upg(1000, 1000))
            # Shared system group `users` (gid=100) is always rejected.
            self.assertFalse(state_fs._is_personal_upg(1000, 100))

        with patch.object(state_fs.pwd, "getpwuid", return_value=alice), \
                patch.object(state_fs.pwd, "getpwall", return_value=[alice, bob_other_gid]), \
                patch.object(state_fs.grp, "getgrgid", return_value=gr_private_self):
            self.assertTrue(state_fs._is_personal_upg(1000, 1000))

        with patch.object(state_fs.pwd, "getpwuid", return_value=alice), \
                patch.object(state_fs.pwd, "getpwall", return_value=[alice, bob_other_gid]), \
                patch.object(state_fs.grp, "getgrgid", return_value=gr_multi):
            self.assertFalse(state_fs._is_personal_upg(1000, 1000))

        with patch.object(state_fs.pwd, "getpwuid", return_value=alice), \
                patch.object(state_fs.pwd, "getpwall", return_value=[alice, bob_other_gid]), \
                patch.object(state_fs.grp, "getgrgid", return_value=gr_wrong_name):
            self.assertFalse(state_fs._is_personal_upg(1000, 1000))

        with patch.object(state_fs.pwd, "getpwuid", return_value=alice), \
                patch.object(state_fs.pwd, "getpwall", return_value=[alice, carol_same_gid]), \
                patch.object(state_fs.grp, "getgrgid", return_value=gr_private):
            self.assertFalse(state_fs._is_personal_upg(1000, 1000))

        # _verify_lib_ancestors rejects group-writable ancestor when _is_personal_upg returns False.
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp) / "gw"
            parent.mkdir(mode=0o775)
            os.chmod(parent, 0o775)
            lib_file = parent / "libtest.so"
            lib_file.write_bytes(b"")
            with patch.object(state_fs, "_is_personal_upg", return_value=False):
                with self.assertRaisesRegex(PermissionError, "Group-writable library ancestor"):
                    state_fs._verify_lib_ancestors(lib_file, is_root=False, allow_upg=True)
            with patch.object(state_fs, "_is_personal_upg", return_value=True):
                state_fs._verify_lib_ancestors(lib_file, is_root=False, allow_upg=True)

    def test_resolve_canonical_home_anchors_to_passwd_and_falls_back(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        pw = SimpleNamespace(pw_dir="/home/canonical")
        with patch.dict(os.environ, {"HOME": "/tmp/spoofed-home"}, clear=False), \
                patch.object(state_fs.pwd, "getpwuid", return_value=pw):
            self.assertEqual(state_fs._resolve_canonical_home(), Path("/home/canonical"))

        with patch.object(state_fs.pwd, "getpwuid", side_effect=KeyError("missing")), \
                patch.object(Path, "home", return_value=Path("/home/fallback")):
            self.assertEqual(state_fs._resolve_canonical_home(), Path("/home/fallback"))

        for exc in (KeyError("missing"), OSError("no passwd"), RuntimeError("no home")):
            with patch.object(state_fs.pwd, "getpwuid", side_effect=exc), \
                    patch.object(Path, "home", side_effect=RuntimeError("no home")):
                self.assertEqual(state_fs._resolve_canonical_home(), Path("/nonexistent"))

        self.assertEqual(
            state_fs.STATE,
            state_fs.HOME / ".local/state" / ("hearthav-desktop" if state_fs.DESKTOP_INSTALL else "hearthav"),
        )


if __name__ == "__main__":
    unittest.main()
