#!/usr/bin/env python3
"""
HearthWall Cycle 8 (Pillar G: H14) — eBPF CO-RE Blueprint Static Verifier,
ABI Parity & Stack-Frame Audit Harness.

Audits all production eBPF CO-RE blueprints under blue/ebpf_blueprints/:
  - hw_xdp_stateful.bpf.c
  - hw_lsm_identity.bpf.c
  - hw_tc_sockops_dpi.bpf.c

Verifies:
  1. Zero forbidden constructs (malloc/calloc/realloc/free/alloca, float/double,
     unbounded loops, recursion, >5-arg __noinline BPF subprograms).
  2. Strict GCC C11 CO-RE shim build (-O2 -std=c11 -Wall -Wextra -Werror
     -Wframe-larger-than=512 -fstack-usage): 0 warnings, every BPF stack frame
     static and <= 512 bytes.
  3. Compile-time _Static_assert ABI parity (128B hw_sock_identity_t, 1024B
     hw_beacon_ring_t, 15-bit taint mask, reason codes, map alignments) +
     live runtime verification of all three blueprints.
  4. Honest probe of local clang BPF backend & bpftool availability, emitting
     exact clang -target bpf + bpftool prog load + QEMU guest validation commands.

Writes structured report to: reports/cycle8_ebpf_verification.json
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple


BLUEPRINTS = [
    "hw_xdp_stateful.bpf.c",
    "hw_lsm_identity.bpf.c",
    "hw_tc_sockops_dpi.bpf.c",
]


def strip_c_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
    src = re.sub(r"//[^\n]*", " ", src)
    return src


def extract_functions(clean_src: str) -> List[Tuple[str, str, str, str]]:
    """Extract (qualifiers, name, params, body) for C functions."""
    pattern = re.compile(
        r"(static\s+(?:__always_inline|__noinline)\s+[\w\s\*]+?|"
        r"(?:int|void)\s+(?:BPF_PROG\s*\()?)\s*"
        r"([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^;{]*)\)\s*\{",
        re.M,
    )
    funcs: List[Tuple[str, str, str, str]] = []
    for m in pattern.finditer(clean_src):
        quals = m.group(1).strip()
        name = m.group(2).strip()
        params = m.group(3).strip()
        if name in ("if", "for", "while", "switch", "BPF_PROG"):
            continue
        start = m.end()
        depth = 1
        i = start
        n = len(clean_src)
        while i < n and depth > 0:
            ch = clean_src[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
        body = clean_src[start : i - 1]
        funcs.append((quals, name, params, body))
    return funcs


def audit_bpf_source(path: Path) -> Dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    clean = strip_c_comments(raw)

    violations: List[str] = []

    # 1. Forbidden dynamic allocation calls
    for tok in ("malloc", "calloc", "realloc", "free", "alloca"):
        if re.search(rf"\b{tok}\s*\(", clean):
            violations.append(f"forbidden dynamic allocation call: {tok}()")

    # 2. Forbidden floating-point types (not permitted in Linux eBPF)
    for fp in ("float", "double"):
        if re.search(rf"\b{fp}\b", clean):
            violations.append(f"forbidden floating-point type: {fp}")

    # 3. Forbidden unbounded loops (allow only do { ... } while (0) macro idioms)
    if re.search(r"\bfor\s*\(\s*;\s*;\s*\)", clean):
        violations.append("unbounded for(;;) loop detected")
    for wm in re.finditer(r"\bwhile\s*\(([^)]*)\)", clean):
        cond = wm.group(1).strip()
        if cond != "0":
            violations.append(f"unbounded/non-trivial while({cond}) loop detected")

    # 4. Check all for(...) loops have explicit compile-time upper bounds
    for_loops = re.findall(r"\bfor\s*\(([^)]*)\)", clean)
    bounded_loops = 0
    for fl in for_loops:
        if re.search(r"<\s*(?:[A-Z0-9_]+|\d+)", fl):
            bounded_loops += 1
        else:
            violations.append(f"potentially unbounded for loop: for({fl})")

    # 5. Check direct recursion and __noinline <= 5 BPF register argument limit
    funcs = extract_functions(clean)
    noinline_checked = 0
    for quals, name, params, body in funcs:
        if re.search(rf"\b{re.escape(name)}\s*\(", body):
            violations.append(f"direct recursion detected in {name}()")
        if "__noinline" in quals:
            noinline_checked += 1
            plist = [p.strip() for p in params.split(",") if p.strip() and p.strip() != "void"]
            if len(plist) > 5:
                violations.append(
                    f"__noinline BPF subprogram {name}() has {len(plist)} args (> 5 BPF R1..R5 limit)"
                )

    # 6. Check GPL SEC("license") and SEC(...) programs/maps
    has_gpl_license = bool(re.search(r'SEC\s*\(\s*"license"\s*\)\s*=\s*"GPL"', clean))
    if not has_gpl_license:
        violations.append('missing SEC("license") = "GPL"')

    sections = re.findall(r'SEC\s*\(\s*"([^"]+)"\s*\)', clean)
    prog_sections = [s for s in sections if s not in (".maps", "license")]
    map_count = sum(1 for s in sections if s == ".maps")
    has_core_preserve = "preserve_access_index" in raw
    static_asserts = len(re.findall(r"\b_Static_assert\s*\(", clean))

    return {
        "file": path.name,
        "lines": len(raw.splitlines()),
        "bytes": len(raw.encode("utf-8")),
        "prog_sections": prog_sections,
        "map_count": map_count,
        "static_asserts": static_asserts,
        "bounded_for_loops": bounded_loops,
        "noinline_subprogs_checked": noinline_checked,
        "has_gpl_license": has_gpl_license,
        "has_core_preserve_access_index": has_core_preserve,
        "violations": violations,
        "passed": len(violations) == 0,
    }


def parse_stack_usage(su_path: Path) -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    for line in su_path.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split("\t")
        if len(parts) < 3:
            continue
        loc, size_str, qualifier = parts[0], parts[1], parts[2]
        # Format: file:line:col:func
        loc_parts = loc.split(":")
        fname = loc_parts[0]
        func_name = loc_parts[-1]
        stack_bytes = int(size_str)
        entries.append(
            {
                "file": fname,
                "function": func_name,
                "stack_bytes": stack_bytes,
                "qualifier": qualifier,
                "is_bpf_blueprint": fname.endswith(".bpf.c"),
            }
        )
    entries.sort(key=lambda e: (-e["stack_bytes"], e["file"], e["function"]))
    return entries


def probe_toolchain() -> Dict[str, Any]:
    gcc_path = shutil.which("gcc")
    clang_path = shutil.which("clang")
    bpftool_path = shutil.which("bpftool")

    gcc_version = ""
    if gcc_path:
        r = subprocess.run([gcc_path, "--version"], capture_output=True, text=True, check=False)
        gcc_version = (r.stdout.splitlines() or [""])[0].strip()

    clang_version = ""
    clang_bpf_available = False
    if clang_path:
        r = subprocess.run([clang_path, "--version"], capture_output=True, text=True, check=False)
        clang_version = (r.stdout.splitlines() or [""])[0].strip()
        # Probe actual -target bpf compilation capability
        probe_cmd = [clang_path, "-O2", "-target", "bpf", "-x", "c", "-c", "-", "-o", "/dev/null"]
        pr = subprocess.run(probe_cmd, input="int x(void){return 0;}\n", capture_output=True, text=True, check=False)
        clang_bpf_available = pr.returncode == 0

    bpftool_version = ""
    if bpftool_path:
        r = subprocess.run([bpftool_path, "version"], capture_output=True, text=True, check=False)
        bpftool_version = (r.stdout.splitlines() or [""])[0].strip()

    return {
        "host_kernel": platform.release(),
        "host_arch": platform.machine(),
        "gcc_available": gcc_path is not None,
        "gcc_version": gcc_version,
        "clang_available": clang_path is not None,
        "clang_version": clang_version,
        "clang_bpf_available": clang_bpf_available,
        "bpftool_available": bpftool_path is not None,
        "bpftool_version": bpftool_version,
    }


def main() -> int:
    bp_dir = Path(__file__).resolve().parent
    rf_root = bp_dir.parent.parent
    report_path = rf_root / "reports" / "cycle8_ebpf_verification.json"

    # 1. Static source audit of all three blueprints
    source_audits: List[Dict[str, Any]] = []
    all_sources_pass = True
    for name in BLUEPRINTS:
        p = bp_dir / name
        res = audit_bpf_source(p)
        source_audits.append(res)
        if not res["passed"]:
            all_sources_pass = False

    # 2. Compile hw_ebpf_abi_check.c with strict GCC C11 + 512B kernel stack limit
    src_c = bp_dir / "hw_ebpf_abi_check.c"
    bin_out = bp_dir / "hw_ebpf_abi_check"
    su_out = bp_dir / "hw_ebpf_abi_check.su"
    compile_cmd = [
        "gcc",
        "-O2",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wframe-larger-than=512",
        "-fstack-usage",
        str(src_c),
        "-o",
        str(bin_out),
    ]
    comp = subprocess.run(compile_cmd, cwd=str(bp_dir), capture_output=True, text=True, check=False)
    compile_passed = comp.returncode == 0 and comp.stderr.strip() == ""

    stack_entries: List[Dict[str, Any]] = []
    bpf_stack_entries: List[Dict[str, Any]] = []
    max_bpf_stack = 0
    max_any_stack = 0
    dynamic_bpf_frames = 0
    if compile_passed and su_out.exists():
        stack_entries = parse_stack_usage(su_out)
        bpf_stack_entries = [e for e in stack_entries if e["is_bpf_blueprint"]]
        if bpf_stack_entries:
            max_bpf_stack = max(e["stack_bytes"] for e in bpf_stack_entries)
            dynamic_bpf_frames = sum(1 for e in bpf_stack_entries if e["qualifier"] != "static")
        if stack_entries:
            max_any_stack = max(e["stack_bytes"] for e in stack_entries)

    stack_limit_passed = compile_passed and max_bpf_stack <= 512 and max_any_stack <= 512 and dynamic_bpf_frames == 0

    # 3. Execute hw_ebpf_abi_check runtime ABI & functional tests
    runtime_passed = False
    runtime_output: Dict[str, Any] = {}
    runtime_stderr = ""
    if compile_passed and bin_out.exists():
        run_res = subprocess.run([str(bin_out)], cwd=str(bp_dir), capture_output=True, text=True, check=False)
        runtime_stderr = run_res.stderr.strip()
        if run_res.returncode == 0:
            try:
                runtime_output = json.loads(run_res.stdout)
                runtime_passed = runtime_output.get("status") == "PASS"
            except json.JSONDecodeError as exc:
                runtime_stderr = f"invalid JSON from hw_ebpf_abi_check: {exc}"

    # 4. Probe host toolchain honestly
    toolchain = probe_toolchain()

    overall_passed = all_sources_pass and compile_passed and stack_limit_passed and runtime_passed

    report: Dict[str, Any] = {
        "schema_version": "hearthwall.cycle8.ebpf_verification.v1",
        "hypothesis": "H14",
        "overall_status": "PASS" if overall_passed else "FAIL",
        "toolchain": toolchain,
        "gcc_shim_verification": {
            "command": " ".join(compile_cmd),
            "exit_code": comp.returncode,
            "warnings_count": 0 if compile_passed else len(comp.stderr.splitlines()),
            "stderr": comp.stderr.strip(),
            "compile_passed": compile_passed,
            "stack_frame_limit_bytes": 512,
            "max_bpf_function_stack_bytes": max_bpf_stack,
            "max_all_function_stack_bytes": max_any_stack,
            "dynamic_bpf_stack_frames": dynamic_bpf_frames,
            "stack_limit_passed": stack_limit_passed,
            "bpf_function_stack_frames": bpf_stack_entries,
        },
        "abi_and_runtime_verification": {
            "passed": runtime_passed,
            "stderr": runtime_stderr,
            "result": runtime_output,
        },
        "blueprint_static_audits": source_audits,
        "live_kernel_validation_commands": {
            "clang_core_compile_xdp": (
                "clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Wextra -Werror "
                "-I/usr/include/x86_64-linux-gnu -I$DEP_BPF_INCLUDE "
                "-c research_firewall/blue/ebpf_blueprints/hw_xdp_stateful.bpf.c "
                "-o /tmp/hw_xdp_stateful.bpf.o"
            ),
            "clang_core_compile_lsm": (
                "clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Wextra -Werror "
                "-I/usr/include/x86_64-linux-gnu -I$DEP_BPF_INCLUDE "
                "-c research_firewall/blue/ebpf_blueprints/hw_lsm_identity.bpf.c "
                "-o /tmp/hw_lsm_identity.bpf.o"
            ),
            "clang_core_compile_tc_sockops": (
                "clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Wextra -Werror "
                "-I/usr/include/x86_64-linux-gnu -I$DEP_BPF_INCLUDE "
                "-c research_firewall/blue/ebpf_blueprints/hw_tc_sockops_dpi.bpf.c "
                "-o /tmp/hw_tc_sockops_dpi.bpf.o"
            ),
            "bpftool_verifier_load_xdp": (
                "sudo bpftool -d prog load /tmp/hw_xdp_stateful.bpf.o "
                "/sys/fs/bpf/hw_xdp_stateful type xdp"
            ),
            "bpftool_verifier_load_lsm": (
                "sudo bpftool -d prog loadall /tmp/hw_lsm_identity.bpf.o "
                "/sys/fs/bpf/hw_lsm_identity"
            ),
            "bpftool_verifier_load_tc_sockops": (
                "sudo bpftool -d prog loadall /tmp/hw_tc_sockops_dpi.bpf.o "
                "/sys/fs/bpf/hw_tc_sockops_dpi"
            ),
            "hearthav_cargo_live_build": (
                "cd HearthAV/core && cargo test --locked --offline -p hearth-bpf --features live && "
                "cargo build --locked --offline -p hearthd --features hearthd/live"
            ),
            "qemu_guest_validation_lsm_firewall_handover": (
                "cd HearthAV/core && python3 -I bpf/tests/guest.py --kernel \"$KERNEL\" "
                "--daemon target/debug/hearthd --systemd --firewall \"$MODULES\" "
                "--handover --guarded --controls target/debug/hearth-ctl "
                "--barrier target/debug/hearth-recovery"
            ),
        },
    }

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    print(json.dumps({
        "overall_status": report["overall_status"],
        "clang_bpf_available": toolchain["clang_bpf_available"],
        "max_bpf_stack_bytes": max_bpf_stack,
        "dynamic_bpf_frames": dynamic_bpf_frames,
        "blueprints_audited": len(source_audits),
        "all_sources_pass": all_sources_pass,
        "compile_passed": compile_passed,
        "runtime_passed": runtime_passed,
        "report_path": str(report_path),
    }, indent=2))
    return 0 if overall_passed else 1


if __name__ == "__main__":
    sys.exit(main())
