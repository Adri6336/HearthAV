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


def _find_llvm_objdump():
    for cand in (
        "llvm-objdump",
        "llvm-objdump-20",
        "llvm-objdump-19",
        "llvm-objdump-18",
        "llvm-objdump-17",
        "llvm-objdump-16",
        "llvm-objdump-15",
        "llvm-objdump-14",
    ):
        found = shutil.which(cand)
        if found:
            return found
    return None


def _find_libbpf_include():
    """Return an include directory containing bpf/bpf_helpers.h, or None."""
    import os

    candidates = []
    if os.environ.get("DEP_BPF_INCLUDE"):
        candidates.append(Path(os.environ["DEP_BPF_INCLUDE"]))
    candidates.append(Path("/usr/include"))
    for base in (
        HEARTH_ROOT / "core" / "target",
        Path(os.environ.get("HEARTH_CARGO_CACHE", "")) if os.environ.get("HEARTH_CARGO_CACHE") else None,
        Path.home() / ".cache" / "hearthav-installer" / "cargo-target",
    ):
        if base and base.is_dir():
            for hdr in sorted(base.glob("**/libbpf-sys*/**/include/bpf/bpf_helpers.h")):
                candidates.append(hdr.parent.parent)
    for inc in candidates:
        if (inc / "bpf" / "bpf_helpers.h").is_file():
            return inc
    return None


def _round_up_32(x: int) -> int:
    return 32 if x == 0 else ((x + 31) // 32) * 32


def _analyze_bpf_combined_stacks(obj_path: Path, llvm_objdump: str, readelf: str):
    """Compute max combined call-graph stack depth per BPF entry program.

    Mirrors Linux kernel verifier `check_max_stack_depth_subprog`:
    non-leaf frames round up to 32-byte granularity (min 32 B); leaf frames use exact depth.
    """
    sym_out = subprocess.check_output([readelf, "-sW", str(obj_path)], text=True, stderr=subprocess.DEVNULL)
    func_syms = set()
    for line in sym_out.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[3] == "FUNC":
            func_syms.add(parts[7])

    dis_out = subprocess.check_output([llvm_objdump, "-d", "-r", str(obj_path)], text=True)
    lines = dis_out.splitlines()
    sec = ""
    sym_by_sec_addr = {}
    funcs = {}
    for line in lines:
        sm = re.match(r"^Disassembly of section (\S+):", line)
        if sm:
            sec = sm.group(1)
            continue
        fm = re.match(r"^([0-9a-f]+) <([^>]+)>:", line)
        if fm and fm.group(2) in func_syms:
            addr = int(fm.group(1), 16)
            name = fm.group(2)
            sym_by_sec_addr[(sec, addr)] = name
            funcs[name] = {"sec": sec, "addr": addr, "stack": 0, "calls": set()}

    sec = ""
    cur = None
    last_was_call = False
    last_call_imm = None
    reg_r10_off = {}
    for line in lines:
        sm = re.match(r"^Disassembly of section (\S+):", line)
        if sm:
            sec = sm.group(1)
            cur = None
            reg_r10_off = {}
            continue
        fm = re.match(r"^([0-9a-f]+) <([^>]+)>:", line)
        if fm:
            name = fm.group(2)
            if name in funcs:
                cur = name
                last_was_call = False
                last_call_imm = None
            reg_r10_off = {}
            continue
        if cur is None:
            continue

        rm = re.search(r"R_BPF_64_32\s+(\S+)", line)
        if rm and last_was_call:
            tgt = rm.group(1)
            if tgt in funcs:
                funcs[cur]["calls"].add(tgt)
            elif tgt == ".text" and last_call_imm is not None:
                resolved = sym_by_sec_addr.get((".text", (last_call_imm + 1) * 8))
                if resolved:
                    funcs[cur]["calls"].add(resolved)
            continue

        parts = line.split("\t")
        if len(parts) < 3:
            continue
        idx_str = parts[0].strip().rstrip(":")
        if not idx_str.isdigit():
            continue
        insn_idx = int(idx_str)
        raw_bytes = parts[1].strip().split()
        asm = parts[2].strip()

        for om in re.finditer(r"r10\s*-\s*(0x[0-9a-f]+|\d+)", asm):
            val = int(om.group(1), 0)
            if val > funcs[cur]["stack"]:
                funcs[cur]["stack"] = val

        m_copy = re.match(r"^(r\d+)\s*=\s*r10$", asm)
        if m_copy:
            reg_r10_off[m_copy.group(1)] = 0
        else:
            m_add = re.match(r"^(r\d+)\s*\+=\s*(-?(?:0x[0-9a-f]+|\d+))$", asm)
            if m_add and m_add.group(1) in reg_r10_off:
                reg = m_add.group(1)
                reg_r10_off[reg] += int(m_add.group(2), 0)
                off = -reg_r10_off[reg]
                if off > funcs[cur]["stack"]:
                    funcs[cur]["stack"] = off
            else:
                m_def = re.match(r"^(r\d+)\s*=", asm)
                if m_def:
                    reg_r10_off.pop(m_def.group(1), None)

        last_was_call = False
        last_call_imm = None
        if len(raw_bytes) >= 8 and raw_bytes[0] == "85" and raw_bytes[1] == "10":
            last_was_call = True
            imm = int.from_bytes(bytes(int(b, 16) for b in raw_bytes[4:8]), "little", signed=True)
            last_call_imm = imm
            if sec == ".text" and imm != -1:
                tgt = sym_by_sec_addr.get((sec, (insn_idx + 1 + imm) * 8))
                if tgt:
                    funcs[cur]["calls"].add(tgt)
            for r in ("r0", "r1", "r2", "r3", "r4", "r5"):
                reg_r10_off.pop(r, None)
        elif asm.startswith("call "):
            for r in ("r0", "r1", "r2", "r3", "r4", "r5"):
                reg_r10_off.pop(r, None)

    def max_stack(fn, visited=()):
        if fn in visited:
            return (0, [f"{fn}(CYCLE)"])
        info = funcs[fn]
        if not info["calls"]:
            return (info["stack"], [f"{fn}({info['stack']})"])
        best_total = info["stack"]
        best_chain = [f"{fn}({info['stack']})"]
        nonleaf = _round_up_32(info["stack"])
        for callee in sorted(info["calls"]):
            sub_total, sub_chain = max_stack(callee, visited + (fn,))
            total = nonleaf + sub_total
            if total > best_total:
                best_total = total
                best_chain = [f"{fn}({info['stack']}->{nonleaf})"] + sub_chain
        return (best_total, best_chain)

    results = []
    for name, info in funcs.items():
        if info["sec"] == ".text":
            continue
        total, chain = max_stack(name)
        results.append((total, name, info["sec"], " -> ".join(chain)))
    results.sort(reverse=True)
    return results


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

    def test_clang_bpf_compile_and_combined_stack_budget(self):
        clang = _find_clang()
        if not clang:
            self.skipTest("clang not installed in this environment")
        libbpf_inc = _find_libbpf_include()
        if not libbpf_inc:
            self.skipTest("libbpf headers (bpf/bpf_helpers.h) not found in system or cargo build cache")
        llvm_objdump = _find_llvm_objdump()
        readelf = shutil.which("readelf")
        targets = [
            HEARTH_ROOT / "core" / "bpf" / "plane.bpf.c",
            HEARTH_ROOT / "confinement" / "sensor" / "sensor.bpf.c",
            HEARTH_ROOT / "confinement" / "lsm" / "gate.bpf.c",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for src in targets:
                out_obj = Path(tmp) / f"{src.parent.name}_{src.stem}.o"
                cmd = [
                    clang, "-target", "bpf", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                    "-Wframe-larger-than=512", "-D__TARGET_ARCH_x86",
                    f"-I{libbpf_inc}",
                ]
                multiarch = Path("/usr/include/x86_64-linux-gnu")
                if multiarch.is_dir():
                    cmd.append(f"-I{multiarch}")
                cmd.extend(["-c", str(src), "-o", str(out_obj)])
                res = subprocess.run(cmd, cwd=src.parent, capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, f"{clang} failed compiling {src.name}:\n{res.stderr}")
                if llvm_objdump and readelf:
                    stacks = _analyze_bpf_combined_stacks(out_obj, llvm_objdump, readelf)
                    self.assertGreater(len(stacks), 0, f"no BPF entry programs found in {src.name}")
                    overflows = [
                        f"{src.relative_to(REPO_ROOT)}: {prog} ({sec}) combined stack {total} B > 512 B [{chain}]"
                        for total, prog, sec, chain in stacks
                        if total > 512
                    ]
                    self.assertEqual(overflows, [], "BPF combined stack overflow:\n" + "\n".join(overflows))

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
