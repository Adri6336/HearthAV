# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary document names in private Linux homes, with real Python filesystem codecs."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


def xdg(home):
    import audit
    import scanner

    config = home / ".config/user-dirs.dirs"
    config.parent.mkdir(mode=0o700)
    paths = {}
    for key, name in (("DOWNLOAD", "Téléchargements"), ("DESKTOP", "الطاولة"), ("DOCUMENTS", "文書")):
        root = home / os.fsdecode(name.encode())
        root.mkdir()
        paths[key] = root
        (root / os.fsdecode(b"Caf\xe9.txt")).write_bytes(b"Library timetable.\n")
    for prefix in (b"$HOME", os.fsencode(home)):
        content = b"".join(b"XDG_" + key.encode() + b'_DIR="' + prefix + b"/" +
                           os.fsencode(root.name) + b'"\n' for key, root in paths.items())
        config.write_bytes(content)
        config.chmod(0o600)
        errors = []
        for root in scanner.desktop_dirs()[:2]:
            files = [path for path, _ in scanner.walk(root, lambda *args: errors.append(args))]
            assert files == [root / os.fsdecode(b"Caf\xe9.txt")] and not errors
            assert audit.location(os.fsencode(files[0])) == ("downloads" if root == paths["DOWNLOAD"] else "desktop")
        assert scanner.downloads_target(home) == paths["DOWNLOAD"]
        assert scanner.documents_target(home) == paths["DOCUMENTS"]
        assert scanner.desktop_dirs()[:2] == [paths["DOWNLOAD"], paths["DESKTOP"]]
    config.chmod(0o666)
    assert scanner.response_root() is None
    config.chmod(0o600)
    config.write_bytes(b"# Caf\xe9\n" + content)
    assert scanner.response_root() is None


def startup(home, stage):
    import behavior
    import events
    import scanner
    from decisions import fingerprint

    from unittest.mock import patch

    # Only string metadata is needed to exercise saved link targets.
    utf8 = "Café"
    escaped = utf8.encode().decode("ascii", "surrogateescape")
    for original in (utf8, escaped):
        with patch.object(behavior, "load", return_value={"reference": ["link", original]}):
            assert behavior._startup_snapshot()["reference"] == ["link", os.fsdecode(utf8.encode())]
    with patch.object(behavior, "load", return_value={utf8: ["file"], escaped: ["file"]}):
        with unittest.TestCase().assertRaisesRegex(ValueError, "Ambiguous"):
            behavior._startup_snapshot()

    folder = home / "library"
    names = [s.encode() for s in ("Summer", "Café", "Cafe\u0301", "東京", "الطاولة", "🌲")] + [b"Caf\xe9"]
    files = [folder / os.fsdecode(name + b".txt") for name in names]
    if stage == "initial":
        events.STATE.mkdir(parents=True, mode=0o700)
        folder.mkdir()
        for path in files:
            path.write_bytes(b"Library opening times.\n")
    alerts = []

    def note(level, path, reason, **kwargs):
        alerts.append((level, os.fsencode(path), reason.split()[0], kwargs.get("context")))

    tracker = behavior.Startup(note, lambda *_: None, [folder])
    state = scanner.STATE / "startup.json"
    before = state.read_bytes() if state.exists() else None
    tracker.check()
    assert not alerts, alerts
    assert {os.fsencode(key) for key in tracker.previous} == set(map(os.fsencode, files))
    if before is not None:
        assert state.read_bytes() == before
    if stage == "edit":
        old = tracker.previous
        changed, renamed = files[1], files[-1]
        added = folder / os.fsdecode("Édition.txt".encode())
        changed.write_bytes(b"New library opening times.\n")
        renamed.rename(added)
        tracker.check()
        assert set(alerts) == {
            ("change", os.fsencode(p), action, fingerprint(old.get(str(p)), tracker.previous.get(str(p))))
            for p, action in ((changed, "Changed"), (renamed, "Removed"), (added, "Added"))
        }
        assert len(alerts) == 3


class FilenamePortability(unittest.TestCase):
    def test_launcher_help_in_ascii_and_utf8(self):
        launcher = Path(__file__).resolve().parents[2] / "hearthav"
        for mode, dot in ((0, b"\\xb7"), (1, "·".encode())):
            with self.subTest(utf8=mode), tempfile.TemporaryDirectory() as root:
                result = subprocess.run([sys.executable, "-IB", "-X", f"utf8={mode}", launcher, "--help"],
                                        env={"HOME": root, "LC_ALL": "C", "PATH": "/usr/bin:/bin"},
                                        cwd=root, capture_output=True, timeout=20)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(b"HearthAV " + dot + b" local Linux desktop scanner", result.stdout)

    def run_case(self, home, utf8, stage):
        result = subprocess.run(
            [sys.executable, "-IBS", "-X", "utf8=" + str(utf8), str(Path(__file__).resolve()), "--case", stage],
            cwd=home, env={"HOME": str(home), "LC_ALL": "C", "HEARTH_FILENAME_FIXTURE": "1"},
            capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_desktop_locations(self):
        for mode in (0, 1):
            with self.subTest(utf8=mode), tempfile.TemporaryDirectory() as root:
                self.run_case(Path(root), mode, "xdg")

    def test_restart_preserves_names_and_real_changes(self):
        for mode in (0, 1):
            with self.subTest(utf8=mode), tempfile.TemporaryDirectory() as root:
                home = Path(root) / os.fsdecode("Château".encode())
                home.mkdir(mode=0o700)
                self.run_case(home, mode, "initial")
                self.run_case(home, 1 - mode, "edit")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--case"]:
        if os.environ.get("HEARTH_FILENAME_FIXTURE") != "1" or Path.cwd() != Path.home():
            raise SystemExit("Run through the temporary-home test harness")
        import pwd
        _orig_getpwuid = pwd.getpwuid
        _fixture_home = str(Path.home())
        def _fake_pw(uid):
            e = _orig_getpwuid(uid)
            return pwd.struct_passwd((e.pw_name, e.pw_passwd, e.pw_uid, e.pw_gid, e.pw_gecos, _fixture_home, e.pw_shell)) if uid == os.getuid() else e
        pwd.getpwuid = _fake_pw
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        import _paths  # noqa: F401
        assert sys.getfilesystemencoding() == ("utf-8" if sys.flags.utf8_mode else "ascii")
        if sys.argv[2] == "xdg":
            xdg(Path.home())
        else:
            startup(Path.home(), sys.argv[2])
    else:
        unittest.main()
