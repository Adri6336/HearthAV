# SPDX-License-Identifier: GPL-2.0-only
"""Focused offline unit tests for HearthAV/packaging/build-core.py."""
from __future__ import annotations

import hashlib
import importlib.util
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import guard


def _load_build_core():
    spec = importlib.util.spec_from_file_location(
        "build_core", _paths.HEARTH_ROOT / "packaging" / "build-core.py",
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def _load_build_setup():
    spec = importlib.util.spec_from_file_location(
        "build_setup", _paths.HEARTH_ROOT / "packaging" / "build-setup.py",
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


bc = _load_build_core()


class TestBuildCoreHardening(unittest.TestCase):
    """Exercise env quarantine, path/ancestor checks, UPG validation, and copy safety."""

    def test_effective_user_home_and_bootstrap_paths(self) -> None:
        pw_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
        self.assertEqual(bc._effective_user_home({"HOME": "/nonexistent/evil"}), pw_home)
        self.assertEqual(bc._effective_user_home({"HOME": f"{pw_home}/../etc"}), pw_home)
        self.assertEqual(bc._effective_user_home({"HOME": f"{pw_home}\x00x"}), pw_home)

        self.assertTrue(bc._is_installer_bootstrap_dir("rust-toolchain"))
        self.assertTrue(bc._is_installer_bootstrap_dir("build.abcd1234"))
        self.assertFalse(bc._is_installer_bootstrap_dir("../escape"))
        self.assertFalse(bc._is_installer_bootstrap_dir("build.a"))

        if not (bc.ROOT / "LICENSE").exists():
            (bc.ROOT / "LICENSE").write_text("GPL-2.0-only\n", encoding="utf-8")
            self.addCleanup((bc.ROOT / "LICENSE").unlink)
        with tempfile.TemporaryDirectory() as td:
            eff = Path(td)
            self.assertTrue(bc._is_installer_bootstrap_rust_home(eff / ".cache/hearthav-installer/rust-toolchain/cargo", eff))
            self.assertFalse(bc._is_installer_bootstrap_rust_home(eff / ".cache/hearthav-installer/rust-toolchain/cargo/bin", eff))
            self.assertFalse(bc._is_installer_bootstrap_rust_home(eff / ".cache/other/cargo", eff))
            self.assertTrue(bc._is_installer_bootstrap_rust_bin(eff / ".cache/hearthav-installer/rust-toolchain/cargo/bin", eff))
            self.assertTrue(
                bc._is_installer_bootstrap_rust_bin(
                    eff / ".cache/hearthav-installer/rust-toolchain/rustup/toolchains/1.85.0-x86_64/bin", eff,
                )
            )
            self.assertFalse(bc._is_installer_bootstrap_rust_bin(eff / ".cache/hearthav-installer/rust-toolchain/cargo", eff))
            # Presence of config.toml inside bootstrap cargo/ disqualifies cargo/bin.
            cfg = eff / ".cache/hearthav-installer/rust-toolchain/cargo/config.toml"
            cfg.parent.mkdir(parents=True)
            cfg.write_text("[build]\n", encoding="utf-8")
            self.assertFalse(bc._is_installer_bootstrap_rust_bin(eff / ".cache/hearthav-installer/rust-toolchain/cargo/bin", eff))

    def test_ancestor_cargo_config_detection_fails_closed(self) -> None:
        if not (bc.ROOT / "LICENSE").exists():
            (bc.ROOT / "LICENSE").write_text("GPL-2.0-only\n", encoding="utf-8")
            self.addCleanup((bc.ROOT / "LICENSE").unlink)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "repo" / "core"
            ws.mkdir(parents=True)
            self.assertEqual(bc._find_ancestor_cargo_configs(ws), [])
            anc_cfg = root / ".cargo" / "config.toml"
            anc_cfg.parent.mkdir()
            anc_cfg.write_text("[net]\n", encoding="utf-8")
            self.assertIn(anc_cfg, bc._find_ancestor_cargo_configs(ws))
            with self.assertRaises(PermissionError):
                bc._assert_no_ancestor_cargo_configs(ws)

    def test_private_upg_gid_validation(self) -> None:
        pw = "alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n"
        gr_ok = "alice:x:1000:\n"
        gr_shared = "alice:x:1000:bob\n"
        gr_wrong = "staff:x:1000:\n"
        self.assertFalse(bc._is_private_upg_gid(1000, 100, passwd_text=pw, group_text=gr_ok))
        self.assertTrue(bc._is_private_upg_gid(1000, 1000, passwd_text=pw, group_text=gr_ok))
        self.assertFalse(bc._is_private_upg_gid(1000, 1000, passwd_text=pw, group_text=gr_shared))
        self.assertFalse(bc._is_private_upg_gid(1000, 1000, passwd_text=pw, group_text=gr_wrong))
        pw_dup = pw + "carol:x:1002:1000::/home/carol:/bin/bash\n"
        self.assertFalse(bc._is_private_upg_gid(1000, 1000, passwd_text=pw_dup, group_text=gr_ok))

    def test_sanitized_cargo_env_strips_untrusted_vars(self) -> None:
        raw = {
            "HOME": "/tmp/fake-home",
            "RUSTC_WRAPPER": "/tmp/evil-wrapper",
            "HTTP_PROXY": "http://127.0.0.1:9999",
            "CC": "/tmp/evil-cc",
            "PATH": "/tmp/evil:/usr/bin:/bin",
            "CARGO_HOME": "/tmp/evil-cargo",
            "RUSTUP_TOOLCHAIN": "1.85.0",
            "CARGO_BUILD_JOBS": "4",
            "CLANG": "clang-18",
            "USER": "tester",
            "BAD\x00KEY": "val",
        }
        with patch.object(bc, "_effective_user_home", return_value=Path("/nonexistent/home")):
            env = bc._sanitized_cargo_env(raw, offline=True)
        self.assertNotIn("RUSTC_WRAPPER", env)
        self.assertNotIn("HTTP_PROXY", env)
        self.assertNotIn("CC", env)
        self.assertNotIn("/tmp/evil", env["PATH"].split(":"))
        self.assertEqual(env["CARGO_HOME"], bc._BLOCKED_CARGO_HOME)
        self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
        self.assertEqual(env["CARGO_BUILD_RUSTC_WRAPPER"], "")
        self.assertEqual(env["CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"], "")
        self.assertEqual(env["RUSTUP_TOOLCHAIN"], "1.85.0")
        self.assertEqual(env["CARGO_BUILD_JOBS"], "4")
        self.assertEqual(env["CLANG"], "clang-18")
        self.assertEqual(env["SOURCE_DATE_EPOCH"], "1700000000")
        self.assertTrue(all("\x00" not in k and "\x00" not in v for k, v in env.items()))

    def test_copy_regular_nofollow_and_safe_dir_ancestors(self) -> None:
        if not (bc.ROOT / "LICENSE").exists():
            (bc.ROOT / "LICENSE").write_text("GPL-2.0-only\n", encoding="utf-8")
            self.addCleanup((bc.ROOT / "LICENSE").unlink)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "bin"
            src.write_bytes(b"ELF")
            os.chmod(src, 0o755)
            dst = root / "out"
            bc._copy_regular_nofollow(src, dst)
            self.assertEqual(dst.read_bytes(), b"ELF")

            sym = root / "sym"
            sym.symlink_to(src)
            with self.assertRaises(OSError):
                bc._copy_regular_nofollow(sym, root / "out2")

            gw = root / "gw"
            gw.write_bytes(b"ELF")
            os.chmod(gw, 0o775)
            with self.assertRaises(PermissionError):
                bc._copy_regular_nofollow(gw, root / "out3")

            hl = root / "hl"
            os.link(src, hl)
            with self.assertRaises(PermissionError):
                bc._copy_regular_nofollow(src, root / "out4")

            self.assertIsNone(bc._verified_safe_dir_ancestors(Path("relative")))
            self.assertIsNone(bc._verified_safe_dir_ancestors(root / ".." / root.name))
            self.assertIsNone(bc._verified_safe_dir_ancestors(sym))

    def test_system_first_env_and_preflight_failures(self) -> None:
        env = {"PATH": "/custom/rust/bin:/usr/bin:/bin"}
        reordered = bc._system_first_env(env)
        self.assertEqual(reordered["PATH"], "/usr/bin:/bin:/custom/rust/bin")
        self.assertIs(bc._system_first_env(reordered), reordered)

        with patch.object(bc.shutil, "which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "missing required build tool"):
                bc._preflight_unified_toolchain({"PATH": "/usr/bin"})

        with patch.object(bc.shutil, "which", return_value="/usr/bin/clang"), \
             patch.object(bc.subprocess, "run", return_value=SimpleNamespace(returncode=1, stderr=b"no bpf target\n")):
            with self.assertRaisesRegex(RuntimeError, "cannot compile eBPF"):
                bc._preflight_unified_toolchain({"PATH": "/usr/bin", "CLANG": "clang"})

    def test_fetch_workspace_rejects_bad_target_triple(self) -> None:
        with patch.object(bc, "_assert_no_ancestor_cargo_configs"), \
             patch.object(bc, "_sanitized_cargo_env", return_value={}):
            with self.assertRaises(ValueError):
                bc.fetch_workspace("--config=evil")

    def test_stage_inventories_match_guard_and_pass_verify_core(self) -> None:
        self.addCleanup(os.umask, os.umask(0o022))
        build_setup = _load_build_setup()
        elf_stub = b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + (62).to_bytes(2, "little") + b"\x00" * 44
        unified_bins = (
            "hearthd", "hearth-ctl", "hearth-recovery", "hearth-scan-worker", "hearth-feedd", "hearthboot-guardian",
        )

        def _write_elf(path: Path) -> None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(elf_stub)
            os.chmod(path, 0o755)

        def fake_run(cmd, env=None, check=False, **kwargs):
            cmd0 = Path(str(cmd[0]))
            if cmd0.name == "cargo":
                release_dir = Path(env["CARGO_TARGET_DIR"]) / "release"
                for name in unified_bins:
                    _write_elf(release_dir / name)
                return SimpleNamespace(returncode=0)
            if str(cmd0).endswith("confinement/lsm/build-desk.sh"):
                _write_elf(Path(cmd[2]))
                return SimpleNamespace(returncode=0)
            if str(cmd0).endswith("confinement/sensor/build.sh"):
                _write_elf(Path(cmd[1]))
                return SimpleNamespace(returncode=0)
            if str(cmd0).endswith("confinement/lsm/build.sh"):
                _write_elf(Path(cmd[2]))
                return SimpleNamespace(returncode=0)
            if str(cmd0).endswith("confinement/sandbox/build.sh"):
                _write_elf(Path(cmd[1]))
                return SimpleNamespace(returncode=0)
            raise AssertionError(f"Unexpected subprocess call: {cmd!r}")

        if not (bc.ROOT / "LICENSE").exists():
            (bc.ROOT / "LICENSE").write_text("GPL-2.0-only\n", encoding="utf-8")
            self.addCleanup((bc.ROOT / "LICENSE").unlink)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dest_unified = root / "unified"
            dest_legacy = root / "legacy"
            bundle_out = root / "HearthAV-Setup.run"
            with patch.object(bc, "_assert_no_ancestor_cargo_configs"), \
                 patch.object(bc, "_preflight_unified_toolchain", return_value="/usr/bin/clang"), \
                 patch.object(bc.subprocess, "run", side_effect=fake_run):
                bc.stage(dest_unified, unified=True)
                bc.stage(dest_legacy, unified=False)

            for dest, expected, is_unified in (
                (dest_unified, guard.UNIFIED_FILES, True),
                (dest_legacy, guard.CORE_FILES, False),
            ):
                staged = {str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file()}
                self.assertEqual(staged - {guard.CORE_MANIFEST}, expected)
                sums = {}
                for line in (dest / guard.CORE_MANIFEST).read_text(encoding="ascii").splitlines():
                    digest, sep, rel = line.partition("  ")
                    self.assertTrue(sep)
                    sums[rel] = digest
                self.assertEqual(set(sums), expected)
                for rel, digest in sums.items():
                    self.assertEqual(digest, hashlib.sha256((dest / rel).read_bytes()).hexdigest())
                rep = guard.verify_core(dest, os.getuid())
                self.assertEqual(rep["failures"], [])
                self.assertIs(rep["unified"], is_unified)

            build_setup.build(bundle_out, stage=dest_unified)
            self.assertTrue(bundle_out.is_file())
            self.assertEqual(stat.S_IMODE(bundle_out.lstat().st_mode), 0o755)
            with zipfile.ZipFile(bundle_out) as zf:
                self.assertIn("core.bin", zf.namelist())


if __name__ == "__main__":
    unittest.main()
