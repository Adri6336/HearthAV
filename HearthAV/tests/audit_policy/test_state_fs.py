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


if __name__ == "__main__":
    unittest.main()
