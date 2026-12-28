# SPDX-License-Identifier: GPL-2.0-only
"""Static and runtime portability tests for HearthAV eBPF ABI and toolchain preflight."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTH_ROOT = REPO_ROOT / "HearthAV"
BUILD_CORE_PATH = HEARTH_ROOT / "packaging" / "build-core.py"


def _load_build_core():
    spec = importlib.util.spec_from_file_location("hearth_build_core", BUILD_CORE_PATH)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def _iter_bpf_sources():
    for pattern in (
        "core/bpf/*.bpf.c",
        "core/bpf/include/*.h",
        "confinement/*/*.bpf.c",
        "confinement/*/*.h",
    ):
        for path in sorted(HEARTH_ROOT.glob(pattern)):
            yield path


def _find_clang():
    for cand in ("clang", "clang-20", "clang-19", "clang-18", "clang-17", "clang-16", "clang-15", "clang-14"):
        found = shutil.which(cand)
        if found:
            return found
    return None


class BpfPortabilityTests(unittest.TestCase):
    def test_noinline_and_non_always_inline_bpf_helpers_respect_5_arg_abi(self):
        func_re = re.compile(
            r"(?m)^(?:static\s+|HEARTH_BPF_GLOBAL\s+)?(?:__always_inline\s+|__noinline\s+|inline\s+|__attribute__\s*\(\([^)]*\)\)\s+)*"
            r"[A-Za-z_][\w\s\*]*?\b([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*\{"
        )
        violations = []
        for path in _iter_bpf_sources():
            text = path.read_text(encoding="utf-8", errors="replace")
            for match in func_re.finditer(text):
                name = match.group(1)
                if name in ("if", "for", "while", "switch", "BPF_PROG"):
                    continue
                sig = " ".join(match.group(0).split())
                if "__always_inline" in sig or "always_inline" in sig:
                    continue
                args = [a.strip() for a in match.group(2).split(",") if a.strip() and a.strip() != "void"]
                if len(args) > 5:
                    line = text[: match.start()].count("\n") + 1
                    violations.append(f"{path.relative_to(REPO_ROOT)}:{line}: {name} has {len(args)} args ({sig})")
        self.assertEqual(violations, [], "BPF functions exceeding 5-arg ABI:\n" + "\n".join(violations))

    def test_c_bpf_gate_unit_tests_compile_and_pass_strict(self):
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc not installed")
        with tempfile.TemporaryDirectory() as tmp:
            for src_name in ("test_managed.c", "test_gate.c"):
                src = HEARTH_ROOT / "confinement" / "lsm" / src_name
                out = Path(tmp) / src.stem
                comp = subprocess.run(
                    [gcc, "-O2", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(out)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(comp.returncode, 0, f"{src_name} compile failed:\n{comp.stderr}")
                run = subprocess.run([str(out)], capture_output=True, text=True, check=False)
                self.assertEqual(run.returncode, 0, f"{src_name} failed:\n{run.stderr}")

    def test_clang_bpf_compile_when_available(self):
        clang = _find_clang()
        if not clang:
            self.skipTest("clang not installed in this environment")
        with tempfile.TemporaryDirectory() as tmp:
            out_obj = Path(tmp) / "plane.o"
            cmd = [
                clang, "-target", "bpf", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-Wframe-larger-than=512", "-D__TARGET_ARCH_x86",
            ]
            multiarch = Path("/usr/include/x86_64-linux-gnu")
            if multiarch.is_dir():
                cmd.append(f"-I{multiarch}")
            cmd.extend(["-c", str(HEARTH_ROOT / "core" / "bpf" / "plane.bpf.c"), "-o", str(out_obj)])
            res = subprocess.run(cmd, cwd=HEARTH_ROOT / "core" / "bpf", capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"{clang} failed compiling plane.bpf.c:\n{res.stderr}")

    def test_build_core_clang_allowlist_and_preflight(self):
        bc = _load_build_core()
        for ver in ("clang-19", "clang-20"):
            san = bc._sanitized_cargo_env({"CLANG": ver, "PATH": "/usr/bin:/bin"})
            self.assertEqual(san.get("CLANG"), ver)

        env = {"PATH": "/usr/bin:/bin"}
        with patch.object(bc.shutil, "which", side_effect=lambda name, path="": f"/usr/bin/{name}" if name in ("cargo", "rustc", "cmake", "clang-19") else None):
            ok_proc = subprocess.CompletedProcess([], 0, stdout=b"", stderr=b"")
            with patch.object(bc.subprocess, "run", return_value=ok_proc) as mock_run:
                chosen = bc._preflight_unified_toolchain(env)
                self.assertEqual(chosen, "/usr/bin/clang-19")
                self.assertIn("-target", mock_run.call_args[0][0])
                self.assertIn("bpf", mock_run.call_args[0][0])

        with patch.object(bc.shutil, "which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "missing required build tool"):
                bc._preflight_unified_toolchain(env)

        with patch.object(bc.shutil, "which", side_effect=lambda name, path="": f"/usr/bin/{name}" if name in ("cargo", "rustc", "cmake") else None):
            with self.assertRaisesRegex(RuntimeError, "no clang compiler found"):
                bc._preflight_unified_toolchain(env)

        with patch.object(bc.shutil, "which", side_effect=lambda name, path="": f"/usr/bin/{name}" if name in ("cargo", "rustc", "cmake", "clang") else None):
            bad_proc = subprocess.CompletedProcess([], 1, stdout=b"", stderr=b"error: unable to create target: 'No available targets are compatible with triple \"bpf\"'\n")
            with patch.object(bc.subprocess, "run", return_value=bad_proc):
                with self.assertRaisesRegex(RuntimeError, "cannot compile eBPF"):
                    bc._preflight_unified_toolchain(env)


if __name__ == "__main__":
    unittest.main()
