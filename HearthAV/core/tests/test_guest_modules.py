#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Kernel test image staging with text stand-ins. Never load a host module."""
import gzip
import lzma
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest

guest = runpy.run_path(str(Path(__file__).resolve().parents[1] / "crates/hearth-netlink/guest.py"))
stage_modules = guest["stage_modules"]


class Modules(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tree = Path(directory.name) / "kernel"
        self.root = self.tree.parent / "image"
        self.tree.mkdir()
        self.root.mkdir()

    def test_mixed_compression_preserves_order_and_ignores_unrelated_files(self):
        (self.tree / "plain.ko").write_bytes(b"plain")
        (self.tree / "other.ko").write_bytes(b"other")
        (self.tree / "nested").mkdir()
        (self.tree / "nested/x.ko.xz").write_bytes(lzma.compress(b"x"))
        (self.tree / "g.ko.gz").write_bytes(gzip.compress(b"g"))
        keys = ["nfnetlink", "x", "plain", "tun", "g"]
        self.assertEqual(stage_modules(self.tree, self.root, keys), ["x", "plain", "g"])
        self.assertEqual({p.stem: p.read_bytes() for p in self.root.iterdir()},
                         {"plain": b"plain", "x": b"x", "g": b"g"})

    @unittest.skipUnless(shutil.which("zstd"), "zstd unavailable")
    def test_zstandard_and_both_optional_modules_present(self):
        data = subprocess.check_output(["zstd", "-q", "-c"], input=b"guest only")
        (self.tree / "nfnetlink.ko.zst").write_bytes(data)
        (self.tree / "tun.ko").write_bytes(b"tun")
        self.assertEqual(stage_modules(self.tree, self.root, ["nfnetlink", "tun"]), ["nfnetlink", "tun"])
        self.assertEqual((self.root / "nfnetlink.ko").read_bytes(), b"guest only")

    def test_missing_duplicate_and_bad_compressed_input_stop_the_build(self):
        with self.assertRaisesRegex(SystemExit, "Missing.*required"):
            stage_modules(self.tree, self.root, ["required"])
        (self.tree / "a.ko").write_bytes(b"plain")
        (self.tree / "a.ko.gz").write_bytes(b"not compressed")
        with self.assertRaisesRegex(SystemExit, "Multiple"):
            stage_modules(self.tree, self.root, ["a"])
        (self.tree / "a.ko").unlink()
        with self.assertRaises(subprocess.CalledProcessError):
            stage_modules(self.tree, self.root, ["a"])

    def test_driver_prerequisites_come_from_the_matching_index(self):
        dependencies = guest["wireguard_modules"]
        self.assertEqual(dependencies(self.tree)[-1], "wireguard")
        index = self.tree.parent / "modules.dep"
        index.write_text("kernel/driver/wireguard.ko.zst: kernel/helper.ko.zst kernel/base.ko.gz\n")
        self.assertEqual(dependencies(self.tree), ["base", "helper", "wireguard"])
        for name in ("base", "helper", "wireguard"):
            (self.tree / (name + ".ko")).write_bytes(b"example")
        self.assertEqual(stage_modules(self.tree, self.root, ["base", *dependencies(self.tree)]),
                         ["base", "helper", "wireguard"])
        index.write_text("kernel/other.ko:\n")
        with self.assertRaisesRegex(SystemExit, "missing"):
            dependencies(self.tree)


if __name__ == "__main__":
    unittest.main()
