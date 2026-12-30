# SPDX-License-Identifier: GPL-2.0-only
"""Exercise GitHub Rescue uploads without disks, network access or privileges."""
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
from boot_rescue.rescue import parts


class RescueParts(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "rescue.iso"
        self.source.write_bytes(bytes(range(127)))
        self.folder = self.root / "github upload"
        self.output = self.root / "recovered.iso"
        self.manifest = self.folder / parts.MANIFEST
        self.first = self.folder / "part-0001.bin"

    def test_browser_limit_and_roundtrip_including_exact_boundary(self):
        self.assertLess(parts.PART_SIZE, 25 * 1024**2)
        for width, sizes in ((32, [32, 32, 32, 31]), (127, [127]), (128, [127])):
            with self.subTest(width=width), patch.object(parts, "PART_SIZE", width):
                folder, output = self.root / f"parts-{width}", self.root / f"new-{width}"
                expected = hashlib.sha256(self.source.read_bytes()).hexdigest()
                self.assertEqual(parts.split(self.source, folder), expected)
                self.assertEqual([p.stat().st_size for p in sorted(folder.glob("*.bin"))], sizes)
                self.assertEqual(parts.join(folder, output), expected)
                self.assertEqual(output.read_bytes(), self.source.read_bytes())

    def test_no_overwrite_or_symlink_following(self):
        link = self.root / "link"
        link.symlink_to(self.source)
        with self.assertRaises(OSError):
            parts.split(link, self.folder)
        parts.split(self.source, self.folder)
        with self.assertRaises(FileExistsError):
            parts.split(self.source, self.folder)
        for target in (self.source, link):
            with self.assertRaises(FileExistsError):
                parts.join(self.folder, target)
        self.assertEqual(link.read_bytes(), bytes(range(127)))
        for path in (self.folder, self.manifest, self.first):
            backup = path.with_suffix(".bak")
            path.rename(backup)
            path.symlink_to(backup)
            with self.assertRaises(OSError):
                parts.join(self.folder, self.output)
            path.unlink()
            backup.rename(path)
        self.assertFalse(self.output.exists())

    def test_absent_damaged_and_special_parts_do_not_publish_or_leak_temporary_files(self):
        parts.split(self.source, self.folder)
        original = set(self.root.iterdir())
        self.first.unlink()
        with self.assertRaises(FileNotFoundError):
            parts.join(self.folder, self.output)
        os.mkfifo(self.first)
        with self.assertRaises(ValueError):
            parts.join(self.folder, self.output)
        self.first.unlink()
        for length in (126, 127, 128):
            self.first.write_bytes(bytes(length))
            with self.assertRaises(ValueError):
                parts.join(self.folder, self.output)
        self.assertEqual(set(self.root.iterdir()), original)

    def test_rejects_invalid_manifest_before_publishing(self):
        parts.split(self.source, self.folder)
        original = self.manifest.read_bytes()
        digest = hashlib.sha256(self.source.read_bytes()).hexdigest().encode()
        for bad in (b"", b"\xff", original + b" " * 8192, original.splitlines()[0],
                    original.replace(b" 127 ", b" 9999999999 "),
                    original.replace(digest, b"0" * 64, 1),
                    original.replace(self.first.name.encode(), b"../rescue.iso")):
            self.manifest.write_bytes(bad)
            with self.assertRaises(ValueError):
                parts.join(self.folder, self.output)
            self.assertFalse(self.output.exists())

    def test_cli_works_from_another_directory(self):
        command = [sys.executable, "-IB", Path(parts.__file__).resolve()]
        for args in (["split", self.source, self.folder], ["join", self.folder, self.output]):
            subprocess.run(command + args, cwd=self.root, check=True, capture_output=True)
        self.assertEqual(self.output.read_bytes(), self.source.read_bytes())

    def test_build_option_splits_only_the_finished_iso(self):
        script = Path(parts.__file__).resolve().parents[2] / "packaging/build-rescue.py"
        spec = spec_from_file_location("rescue_builder", script)
        builder = module_from_spec(spec)
        spec.loader.exec_module(builder)
        run = subprocess.run

        def simulate_docker(command, **options):
            # Exercise a cold image cache without querying a local daemon.
            if command[:3] == ["docker", "image", "inspect"]:
                return subprocess.CompletedProcess(command, 1, stdout="", stderr="fixture cache miss")
            if command[:2] == ["docker", "build"]:
                self.assertIn("--label", command)
                return subprocess.CompletedProcess(command, 0)
            if command[:2] == ["docker", "run"]:
                self.assertIn("--network=none", command)
                (folder / "HearthAV-Rescue-amd64.iso").write_bytes(self.source.read_bytes())
                return subprocess.CompletedProcess(command, 0)
            self.assertEqual(command[:4], [sys.executable, "-IB", builder.LIVE / "parts.py", "split"])
            options.setdefault("capture_output", True)
            return run(command, **options)

        with patch.object(builder, "_staging_parent", return_value=self.root), \
                patch.object(builder, "stage"), patch.object(builder.subprocess, "run", simulate_docker), \
                patch("builtins.print"):
            for enabled in (False, True):
                folder = self.root / str(enabled)
                builder.build(folder, self.root, github_parts=enabled)
                self.assertEqual((folder / "github").exists(), enabled)
                if enabled:
                    digest = parts.join(folder / "github", self.output)
                    readme = (folder / "github" / "README.txt").read_text(encoding="ascii")
                    self.assertIn(digest + "  HearthAV-Rescue-amd64.iso", readme)
                    self.assertEqual(self.output.read_bytes(), self.source.read_bytes())


if __name__ == "__main__":
    unittest.main()
