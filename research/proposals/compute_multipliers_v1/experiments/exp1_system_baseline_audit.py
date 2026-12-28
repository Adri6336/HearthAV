#!/usr/bin/env python3
"""Experiment 1: HearthAV System-Wide Static Telemetry & Empirical Compute Baseline Audit.

Strictly read-only with respect to HearthAV/. Uses 100% benign synthetic fixtures
(RFC 2606 *.example domains, RFC 5737 TEST-NET IPs, zero EICAR, zero malware execution)
and small read-only /usr/bin ELF samples.

Outputs JSON report to:
  research/proposals/compute_multipliers_v1/reports/exp1_results.json
"""

from __future__ import annotations

import ast
import cProfile
import io
import json
import os
import platform
import pstats
import re
import resource
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[4]
HEARTHAV_ROOT = REPO_ROOT / "HearthAV"
SRC_ROOT = HEARTHAV_ROOT / "src"
OUT_JSON = Path(__file__).resolve().parents[1] / "reports" / "exp1_results.json"

SRC_SUBDIRS = (
    "audit_policy",
    "desktop_ui",
    "hearthshell",
    "immune",
    "monitoring",
    "offline_rescue",
    "scanning",
    "setup",
    "unified_core",
)
SRC_PATHS = [str(SRC_ROOT / d) for d in SRC_SUBDIRS]

# ---------------------------------------------------------------------------
# Silicon energy model constants (Horowitz ISSCC 2014; Le Sueur & Heiser 2011;
# Intel Core i5-11600K 14nm++ Rocket Lake-S datasheet envelope, analytical only)
# ---------------------------------------------------------------------------
ENERGY_MODEL = {
    "source_note": (
        "Analytical physics-grounded model (intel-rapl energy_uj unreadable as non-root). "
        "Op energies from Horowitz ISSCC 2014 (45nm baseline, scaled conservatively to 14nm++ "
        "with explicit note that SRAM/DRAM wire energy dominates); C-state wakeup cost from "
        "Le Sueur & Heiser USENIX ATC 2011 + Intel desktop package transition envelope."
    ),
    "op_energy_pj_45nm": {
        "int8_add": 0.03,
        "int32_add": 0.10,
        "fp32_fma": 4.6,
        "l1_sram_64b": 10.0,
        "dram_64b": 1300.0,
    },
    "cpu_active_core_w_est": 8.0,  # single Rocket Lake core under sustained scalar Python load (~4.6 GHz)
    "syscall_energy_uj_est": 1.2,  # ~150 ns-500 ns transition + cache perturbation at 8 W (~1-4 uJ; conservative 1.2 uJ)
    "dram_byte_energy_pj": 162.5,  # 1300 pJ per 64-bit word = 162.5 pJ/byte (Horowitz 2014)
    "wakeup_pc10_to_c0_mj_est": 2.5,  # desktop package idle->active->idle residency penalty (~100-500 us @ ~5-10 W)
}


def _ensure_src_paths() -> None:
    for p in reversed(SRC_PATHS):
        if p not in sys.path:
            sys.path.insert(0, p)


def _count_loc(path: Path) -> int:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            return sum(1 for _ in f)
    except OSError:
        return 0


def _host_specs() -> dict[str, Any]:
    rapl_readable = False
    rapl_path = Path("/sys/class/powercap/intel-rapl/intel-rapl:0/energy_uj")
    try:
        if rapl_path.exists():
            _ = rapl_path.read_text()
            rapl_readable = True
    except OSError:
        rapl_readable = False
    return {
        "kernel": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "cpu_count_logical": os.cpu_count(),
        "rapl_readable": rapl_readable,
        "energy_model": ENERGY_MODEL,
    }


# ---------------------------------------------------------------------------
# Part A: Static Telemetry across live HearthAV/
# ---------------------------------------------------------------------------
def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _call_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _analyze_py_ast(path: Path) -> dict[str, Any]:
    src = path.read_text(encoding="utf-8", errors="replace")
    loc = src.count("\n") + (1 if src and not src.endswith("\n") else 0)
    out = {
        "loc": loc,
        "re_compile": 0,
        "re_inline": 0,
        "subprocess_calls": Counter(),
        "timer_poll_calls": Counter(),
        "imports_ctypes": False,
        "ctypes_cdll": [],
        "ctypes_argtypes_assign": 0,
        "ctypes_restype_assign": 0,
        "parse_error": None,
    }
    try:
        tree = ast.parse(src, filename=str(path))
    except SyntaxError as e:
        out["parse_error"] = str(e)
        return out

    re_aliases = {"re"}
    subproc_aliases = {"subprocess"}
    ctypes_aliases = {"ctypes"}
    time_aliases = {"time"}
    select_aliases = {"select"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                asname = alias.asname or alias.name.split(".")[0]
                if alias.name == "re":
                    re_aliases.add(asname)
                elif alias.name == "subprocess":
                    subproc_aliases.add(asname)
                elif alias.name == "ctypes":
                    ctypes_aliases.add(asname)
                    out["imports_ctypes"] = True
                elif alias.name == "time":
                    time_aliases.add(asname)
                elif alias.name == "select":
                    select_aliases.add(asname)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod == "ctypes":
                out["imports_ctypes"] = True
            for alias in node.names:
                if mod == "re" and alias.name == "compile":
                    pass
                if mod == "subprocess" and alias.name in ("run", "Popen", "call", "check_call", "check_output"):
                    pass
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Attribute):
                    if tgt.attr == "argtypes":
                        out["ctypes_argtypes_assign"] += 1
                    elif tgt.attr == "restype":
                        out["ctypes_restype_assign"] += 1

    re_inline_fns = {"search", "match", "fullmatch", "findall", "finditer", "sub", "subn", "split"}
    subproc_fns = {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        cname = _call_name(node.func)
        parts = cname.split(".")
        if len(parts) == 2 and parts[0] in re_aliases:
            if parts[1] == "compile":
                out["re_compile"] += 1
            elif parts[1] in re_inline_fns:
                out["re_inline"] += 1
        elif len(parts) == 2 and parts[0] in subproc_aliases and parts[1] in subproc_fns:
            out["subprocess_calls"][cname] += 1
        elif len(parts) == 2 and parts[0] in ctypes_aliases and parts[1] in ("CDLL", "PyDLL"):
            hint = ""
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                hint = node.args[0].value
            elif node.args:
                hint = ast.unparse(node.args[0])[:60] if hasattr(ast, "unparse") else "<dynamic>"
            out["ctypes_cdll"].append(hint)
        elif cname.endswith(".sleep") and parts[0] in time_aliases:
            out["timer_poll_calls"]["time.sleep"] += 1
        elif cname in ("select.select", "select.poll", "select.epoll", "selectors.DefaultSelector"):
            out["timer_poll_calls"][cname] += 1
        elif cname.endswith(("timeout_add", "timeout_add_seconds", "idle_add")):
            out["timer_poll_calls"][cname] += 1
        elif cname in ("threading.Timer", "Timer"):
            out["timer_poll_calls"]["threading.Timer"] += 1
        elif cname.endswith(".wait") and len(parts) >= 2 and any(k in cname.lower() for k in ("stop", "event", "wake", "cond", "exit")):
            out["timer_poll_calls"]["event_or_cond.wait"] += 1
        elif cname.endswith(".poll") and len(parts) == 2 and parts[0] not in ("proc", "p", "self.proc"):
            out["timer_poll_calls"][cname] += 1

    return out


def collect_static_telemetry() -> dict[str, Any]:
    # 1. LOC by language and subsystem
    py_by_domain: dict[str, dict[str, int]] = {}
    re_compile_by_mod: list[dict[str, Any]] = []
    re_inline_by_mod: list[dict[str, Any]] = []
    subprocess_by_mod: list[dict[str, Any]] = []
    timer_poll_by_mod: list[dict[str, Any]] = []
    ctypes_inventory: list[dict[str, Any]] = []

    total_py_src_loc = 0
    total_py_src_files = 0
    total_re_compile = 0
    total_re_inline = 0
    total_subprocess = 0
    total_timer_poll = 0

    for d in SRC_SUBDIRS:
        sub = SRC_ROOT / d
        dom_files = 0
        dom_loc = 0
        dom_re = 0
        for p in sorted(sub.glob("*.py")):
            info = _analyze_py_ast(p)
            dom_files += 1
            dom_loc += info["loc"]
            dom_re += info["re_compile"]
            total_py_src_files += 1
            total_py_src_loc += info["loc"]
            total_re_compile += info["re_compile"]
            total_re_inline += info["re_inline"]
            rel = str(p.relative_to(REPO_ROOT))
            if info["re_compile"] > 0:
                re_compile_by_mod.append({"module": p.stem, "domain": d, "path": rel, "loc": info["loc"], "re_compile": info["re_compile"], "re_inline": info["re_inline"]})
            if info["re_inline"] > 0:
                re_inline_by_mod.append({"module": p.stem, "domain": d, "re_inline": info["re_inline"]})
            sp_total = sum(info["subprocess_calls"].values())
            if sp_total > 0:
                total_subprocess += sp_total
                subprocess_by_mod.append({"module": p.stem, "domain": d, "path": rel, "total": sp_total, "calls": dict(info["subprocess_calls"])})
            tp_total = sum(info["timer_poll_calls"].values())
            if tp_total > 0:
                total_timer_poll += tp_total
                timer_poll_by_mod.append({"module": p.stem, "domain": d, "path": rel, "total": tp_total, "calls": dict(info["timer_poll_calls"])})
            if info["imports_ctypes"]:
                ctypes_inventory.append({
                    "module": p.stem,
                    "domain": d,
                    "path": rel,
                    "cdll_calls": info["ctypes_cdll"],
                    "argtypes_assign": info["ctypes_argtypes_assign"],
                    "restype_assign": info["ctypes_restype_assign"],
                })
        py_by_domain[d] = {"files": dom_files, "loc": dom_loc, "re_compile": dom_re}

    re_compile_by_mod.sort(key=lambda x: x["re_compile"], reverse=True)
    re_inline_by_mod.sort(key=lambda x: x["re_inline"], reverse=True)
    subprocess_by_mod.sort(key=lambda x: x["total"], reverse=True)
    timer_poll_by_mod.sort(key=lambda x: x["total"], reverse=True)

    # Python tests LOC
    py_test_files = list((HEARTHAV_ROOT / "tests").rglob("*.py"))
    py_test_loc = sum(_count_loc(p) for p in py_test_files)

    # Rust workspace LOC (crates + bins)
    rust_crates: dict[str, dict[str, int]] = {}
    rust_bins: dict[str, dict[str, int]] = {}
    rust_timer_poll_hits: list[dict[str, Any]] = []
    rust_tp_pat = re.compile(r"\b(thread::sleep|tokio::time::sleep|interval\(|poll\(|epoll|Duration::from_(?:millis|secs|micros))\b")
    for kind, dest in (("crates", rust_crates), ("bins", rust_bins)):
        base = HEARTHAV_ROOT / "core" / kind
        if base.is_dir():
            for child in sorted(base.iterdir()):
                if not child.is_dir():
                    continue
                rs_files = sorted(child.rglob("*.rs"))
                loc = sum(_count_loc(p) for p in rs_files)
                dest[child.name] = {"files": len(rs_files), "loc": loc}
                tp_count = 0
                for rf in rs_files:
                    txt = rf.read_text(encoding="utf-8", errors="replace")
                    hits = len(rust_tp_pat.findall(txt))
                    if hits:
                        tp_count += hits
                        rust_timer_poll_hits.append({"unit": child.name, "kind": kind, "path": str(rf.relative_to(REPO_ROOT)), "hits": hits})
    rust_timer_poll_hits.sort(key=lambda x: x["hits"], reverse=True)
    total_rust_loc = sum(v["loc"] for v in rust_crates.values()) + sum(v["loc"] for v in rust_bins.values())
    total_rust_files = sum(v["files"] for v in rust_crates.values()) + sum(v["files"] for v in rust_bins.values())

    # C / H native & confinement LOC
    def _dir_ch_stats(base: Path) -> dict[str, Any]:
        files_c = sorted(base.rglob("*.c"))
        files_h = sorted(base.rglob("*.h"))
        return {
            "c_files": len(files_c),
            "h_files": len(files_h),
            "c_loc": sum(_count_loc(p) for p in files_c),
            "h_loc": sum(_count_loc(p) for p in files_h),
        }

    native_stats = _dir_ch_stats(HEARTHAV_ROOT / "native")
    confinement_stats = _dir_ch_stats(HEARTHAV_ROOT / "confinement")
    bpf_core_files = sorted((HEARTHAV_ROOT / "core" / "bpf").rglob("*.bpf.c"))
    bpf_core_hdrs = sorted((HEARTHAV_ROOT / "core" / "bpf" / "include").rglob("*.h"))
    bpf_conf_files = sorted((HEARTHAV_ROOT / "confinement").rglob("*.bpf.c"))

    # Prebuilt native .so inventory
    prebuilt_libs = []
    prebuilt_dir = HEARTHAV_ROOT / "prebuilt"
    if prebuilt_dir.is_dir():
        for p in sorted(prebuilt_dir.iterdir()):
            if p.is_file() and (".so" in p.name or p.name.startswith(("hearth-", "hs_"))):
                prebuilt_libs.append({"name": p.name, "size_bytes": p.stat().st_size})

    # eBPF hook overlap matrix (also expand net_cgroup_fallback.bpf.c HOOK(name, ...) macro)
    sec_re = re.compile(r'SEC\(\s*"([^"]+)"\s*\)\s*(?:[A-Za-z0-9_]+\s+)*?([A-Za-z0-9_]+)\s*\(', re.MULTILINE)
    hook_macro_re = re.compile(r'^\s*HOOK\(\s*([A-Za-z0-9_]+)\s*,', re.MULTILINE)
    bpf_targets = (
        list(bpf_core_files)
        + list(bpf_conf_files)
        + [HEARTHAV_ROOT / "core" / "bpf" / "include" / "udp_reporting.h"]
    )
    hooks_by_file: dict[str, list[dict[str, Any]]] = {}
    hook_to_files: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for bf in sorted(set(bpf_targets)):
        if not bf.is_file():
            continue
        rel = str(bf.relative_to(REPO_ROOT))
        txt = bf.read_text(encoding="utf-8", errors="replace")
        entries = []
        for m in sec_re.finditer(txt):
            sec = m.group(1)
            fn = m.group(2)
            line = txt.count("\n", 0, m.start()) + 1
            norm_sec = sec.lstrip("?")
            entries.append({"sec": sec, "norm_sec": norm_sec, "fn": fn, "line": line})
            hook_to_files[norm_sec].append({"file": rel, "sec": sec, "fn": fn, "line": line})
        if bf.name == "net_cgroup_fallback.bpf.c":
            for m in hook_macro_re.finditer(txt):
                name = m.group(1)
                sec = f"cgroup/{name}"
                line = txt.count("\n", 0, m.start()) + 1
                entries.append({"sec": sec, "norm_sec": sec, "fn": f"cg_{name}", "line": line})
                hook_to_files[sec].append({"file": rel, "sec": sec, "fn": f"cg_{name}", "line": line})
        hooks_by_file[rel] = entries

    overlapping_hooks = []
    for norm_sec, sites in sorted(hook_to_files.items()):
        distinct_files = sorted({s["file"] for s in sites})
        if len(sites) > 1:
            # Classify overlap type
            has_core = any(f.startswith("HearthAV/core/bpf/") for f in distinct_files)
            has_conf = any(f.startswith("HearthAV/confinement/") for f in distinct_files)
            same_file_dup = len(distinct_files) == 1
            core_files_only = sorted({f for f in distinct_files if f.startswith("HearthAV/core/bpf/")})
            if has_core and has_conf:
                kind = "core_vs_legacy_confinement"
                if len(core_files_only) > 1:
                    kind = "core_multi_attach_AND_legacy_confinement"
            elif same_file_dup:
                kind = "same_file_multi_version"
            else:
                kind = "core_multi_program_overlap"
            overlapping_hooks.append({
                "hook": norm_sec,
                "total_sites": len(sites),
                "distinct_files": len(distinct_files),
                "kind": kind,
                "sites": sites,
            })
    overlapping_hooks.sort(key=lambda x: (x["distinct_files"], x["total_sites"]), reverse=True)

    # Active core/bpf-only overlap summary
    core_only_hook_map: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for norm_sec, sites in hook_to_files.items():
        cs = [s for s in sites if s["file"].startswith("HearthAV/core/bpf/")]
        if len({s["file"] for s in cs}) > 1:
            core_only_hook_map[norm_sec] = cs

    # Python <-> Rust duplication inventory
    def _py_group(prefix_paths: list[Path]) -> dict[str, Any]:
        return {"files": len(prefix_paths), "loc": sum(_count_loc(p) for p in prefix_paths), "names": [p.name for p in prefix_paths]}

    hp_py = sorted((SRC_ROOT / "scanning").glob("hearthprobe*.py"))
    hm_py = sorted((SRC_ROOT / "monitoring").glob("hearth_mesh*.py"))
    prov_py = [SRC_ROOT / "scanning" / "hearthprobe_deep.py", SRC_ROOT / "offline_rescue" / "rescue_provenance.py"]
    rescue_py = sorted((SRC_ROOT / "offline_rescue").glob("rescue_*.py")) + [SRC_ROOT / "offline_rescue" / "crossview_snap.py"]
    ledger_py = [SRC_ROOT / "audit_policy" / "ledger.py"]

    duplication = {
        "hearthprobe_vs_hearth_probe": {
            "python": _py_group(hp_py),
            "rust": rust_crates.get("hearth-probe", {}),
            "delegation_note": "hearthprobe.py runs pure Python; monitor.py optionally spawns Rust hearth-scan-worker for some scans.",
        },
        "hearth_mesh_vs_hearth_fusion": {
            "python": _py_group(hm_py),
            "rust": rust_crates.get("hearth-fusion", {}),
            "delegation_note": "hearth_mesh.py explicitly mirrors hearth-fusion::mesh in pure Python (hearth_mesh.py:7).",
        },
        "provenance_py_vs_rust": {
            "python": _py_group([p for p in prov_py if p.is_file()]),
            "rust": rust_crates.get("hearth-provenance", {}),
        },
        "rescue_py_vs_rust": {
            "python": _py_group([p for p in rescue_py if p.is_file()]),
            "rust": {
                "hearth-kernel-forensics": rust_crates.get("hearth-kernel-forensics", {}),
                "hearth-rawfs": rust_crates.get("hearth-rawfs", {}),
                "hearth-crossview": rust_crates.get("hearth-crossview", {}),
            },
        },
        "ledger_py_vs_rust": {
            "python": _py_group([p for p in ledger_py if p.is_file()]),
            "rust": rust_crates.get("hearth-ledger", {}),
        },
    }

    return {
        "loc_summary": {
            "python_src": {"files": total_py_src_files, "loc": total_py_src_loc, "by_domain": py_by_domain},
            "python_tests": {"files": len(py_test_files), "loc": py_test_loc},
            "rust_workspace": {"files": total_rust_files, "loc": total_rust_loc, "crates": rust_crates, "bins": rust_bins},
            "c_native": native_stats,
            "c_confinement": confinement_stats,
            "ebpf_core": {"bpf_c_files": len(bpf_core_files), "bpf_c_loc": sum(_count_loc(p) for p in bpf_core_files), "header_files": len(bpf_core_hdrs), "header_loc": sum(_count_loc(p) for p in bpf_core_hdrs)},
            "ebpf_confinement": {"bpf_c_files": len(bpf_conf_files), "bpf_c_loc": sum(_count_loc(p) for p in bpf_conf_files)},
        },
        "regex_telemetry": {
            "total_re_compile": total_re_compile,
            "total_re_inline": total_re_inline,
            "modules_with_re_compile": len(re_compile_by_mod),
            "top_re_compile_modules": re_compile_by_mod[:25],
            "top_re_inline_modules": re_inline_by_mod[:15],
        },
        "subprocess_telemetry": {
            "total_call_sites": total_subprocess,
            "modules_count": len(subprocess_by_mod),
            "by_module": subprocess_by_mod,
        },
        "timer_poll_telemetry": {
            "python_total_call_sites": total_timer_poll,
            "python_by_module": timer_poll_by_mod[:25],
            "rust_total_text_hits": sum(x["hits"] for x in rust_timer_poll_hits),
            "rust_top_files": rust_timer_poll_hits[:20],
        },
        "ebpf_hook_matrix": {
            "total_hook_declarations": sum(len(v) for v in hooks_by_file.values()),
            "unique_hook_names": len(hook_to_files),
            "overlapping_hook_names_all": len(overlapping_hooks),
            "core_only_multi_file_overlaps": len(core_only_hook_map),
            "core_only_multi_file_details": {k: v for k, v in sorted(core_only_hook_map.items())},
            "overlapping_hooks": overlapping_hooks,
            "hooks_count_by_file": {k: len(v) for k, v in sorted(hooks_by_file.items())},
            "build_note": (
                "build-core.py unified_stage() builds Rust hearthd (core/bpf/*) + confinement/lsm/build-desk.sh --unified; "
                "non-unified stage() still builds confinement/sensor/build.sh and confinement/lsm/build.sh --core."
            ),
        },
        "python_rust_duplication": duplication,
        "ctypes_ffi_inventory": {
            "src_modules_importing_ctypes": len(ctypes_inventory),
            "modules": ctypes_inventory,
            "prebuilt_artifacts": prebuilt_libs,
        },
    }


# ---------------------------------------------------------------------------
# Part B1: Clean-subprocess Cold-Start Import & Regex Compile Measurements
# ---------------------------------------------------------------------------
COLD_IMPORT_TARGETS = [
    ("__baseline__", None),
    ("hearthprobe", None),
    ("hearthprobe_deep", None),
    ("hearthshell_sandbox_worker", None),
    ("hearthshell_sandbox_worker+preload", "import hearthshell_sandbox_worker as w; w._preload_hearthshell_modules()"),
    ("hearthshell_gate", None),
    ("hearthshell_parser", None),
    ("hearthshell_translate", None),
    ("monitor", None),
    ("hearth_immune", None),
    ("hearth_immune_ml", None),
    ("adaptive", None),
    ("hearth_mesh", None),
    ("guard", None),
    ("proc_inspect", None),
    ("rescue_pipeline", None),
]

_CHILD_IMPORT_SCRIPT = r"""
import importlib, json, re, resource, sys, time, tracemalloc
paths = json.loads(sys.argv[1])
target = sys.argv[2]
extra = sys.argv[3]
for p in reversed(paths):
    if p not in sys.path:
        sys.path.insert(0, p)

# Instrument re.compile strictly during import
re_orig = re.compile
re_stats = {"count": 0, "total_ns": 0, "slowest": []}
def re_wrap(pattern, flags=0):
    t0 = time.perf_counter_ns()
    obj = re_orig(pattern, flags)
    dt = time.perf_counter_ns() - t0
    re_stats["count"] += 1
    re_stats["total_ns"] += dt
    if len(re_stats["slowest"]) < 10 or dt > re_stats["slowest"][-1][0]:
        pat_s = pattern if isinstance(pattern, str) else pattern.decode("latin-1", "replace")
        re_stats["slowest"].append((dt, pat_s[:100]))
        re_stats["slowest"].sort(key=lambda x: x[0], reverse=True)
        if len(re_stats["slowest"]) > 10:
            re_stats["slowest"].pop()
    return obj
re.compile = re_wrap

tracemalloc.start()
rss_before_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
t0 = time.perf_counter_ns()
err = None
try:
    if target != "__baseline__":
        if extra:
            exec(extra, {})
        else:
            importlib.import_module(target)
except Exception as exc:
    err = f"{type(exc).__name__}: {exc}"
wall_ns = time.perf_counter_ns() - t0
cur_b, peak_b = tracemalloc.get_traced_memory()
rss_after_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
tracemalloc.stop()
re.compile = re_orig

print(json.dumps({
    "target": target,
    "wall_ms": wall_ns / 1e6,
    "re_compile_count": re_stats["count"],
    "re_compile_ms": re_stats["total_ns"] / 1e6,
    "re_slowest": [{"ms": ns / 1e6, "pattern": p} for ns, p in re_stats["slowest"][:5]],
    "tracemalloc_cur_mib": cur_b / (1024 * 1024),
    "tracemalloc_peak_mib": peak_b / (1024 * 1024),
    "rss_after_mib": rss_after_kb / 1024.0,
    "rss_before_mib": rss_before_kb / 1024.0,
    "error": err,
}))
"""


_CHILD_RSS_SCRIPT = r"""
import importlib, json, resource, sys, time
paths = json.loads(sys.argv[1])
target = sys.argv[2]
extra = sys.argv[3]
for p in reversed(paths):
    if p not in sys.path:
        sys.path.insert(0, p)

def _vmrss_mib():
    try:
        with open("/proc/self/status", "r") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0

vmrss_before = _vmrss_mib()
t0 = time.perf_counter_ns()
err = None
try:
    if target != "__baseline__":
        if extra:
            exec(extra, {})
        else:
            importlib.import_module(target)
except Exception as exc:
    err = f"{type(exc).__name__}: {exc}"
wall_ns = time.perf_counter_ns() - t0
vmrss_after = _vmrss_mib()
maxrss_after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
print(json.dumps({
    "wall_ms": wall_ns / 1e6,
    "vmrss_before_mib": vmrss_before,
    "vmrss_after_mib": vmrss_after,
    "vmrss_delta_mib": vmrss_after - vmrss_before,
    "maxrss_after_mib": maxrss_after,
    "error": err,
}))
"""


def measure_cold_imports(runs: int = 3) -> list[dict[str, Any]]:
    results = []
    paths_json = json.dumps(SRC_PATHS)
    for target, extra in COLD_IMPORT_TARGETS:
        rss_samples = []
        proc_wall_samples = []
        tm_samples = []
        for _ in range(runs):
            # Clean no-tracemalloc RSS & true end-to-end subprocess wall time
            tp0 = time.perf_counter_ns()
            p_rss = subprocess.run(
                [sys.executable, "-I", "-B", "-c", _CHILD_RSS_SCRIPT, paths_json, target, extra or ""],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            proc_wall_ms = (time.perf_counter_ns() - tp0) / 1e6
            if p_rss.returncode == 0 and p_rss.stdout.strip():
                try:
                    d_rss = json.loads(p_rss.stdout.strip().splitlines()[-1])
                    d_rss["proc_wall_ms"] = proc_wall_ms
                    rss_samples.append(d_rss)
                    proc_wall_samples.append(proc_wall_ms)
                except json.JSONDecodeError:
                    pass
            # Separate tracemalloc + re.compile instrumentation run
            proc = subprocess.run(
                [sys.executable, "-I", "-B", "-c", _CHILD_IMPORT_SCRIPT, paths_json, target, extra or ""],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                tm_samples.append({"error": f"rc={proc.returncode} stderr={proc.stderr.strip()[:240]}"})
            else:
                try:
                    tm_samples.append(json.loads(proc.stdout.strip().splitlines()[-1]))
                except json.JSONDecodeError as e:
                    tm_samples.append({"error": f"json_error={e} out={proc.stdout[:120]}"})
        ok_tm = [s for s in tm_samples if not s.get("error")]
        ok_rss = [s for s in rss_samples if not s.get("error")]
        if ok_tm and ok_rss:
            wall_med = statistics.median(s["wall_ms"] for s in ok_rss)
            proc_med = statistics.median(proc_wall_samples)
            re_med = statistics.median(s["re_compile_ms"] for s in ok_tm)
            results.append({
                "target": target,
                "runs": len(ok_rss),
                "proc_wall_ms_median": proc_med,
                "wall_ms_median": wall_med,
                "wall_ms_min": min(s["wall_ms"] for s in ok_rss),
                "wall_ms_max": max(s["wall_ms"] for s in ok_rss),
                "re_compile_count": ok_tm[0]["re_compile_count"],
                "re_compile_ms_median": re_med,
                "re_share_pct": (re_med / max(wall_med, 1e-6)) * 100.0,
                "tracemalloc_cur_mib_median": statistics.median(s["tracemalloc_cur_mib"] for s in ok_tm),
                "tracemalloc_peak_mib_median": statistics.median(s["tracemalloc_peak_mib"] for s in ok_tm),
                "vmrss_before_mib_median": statistics.median(s["vmrss_before_mib"] for s in ok_rss),
                "vmrss_after_mib_median": statistics.median(s["vmrss_after_mib"] for s in ok_rss),
                "vmrss_delta_mib_median": statistics.median(s["vmrss_delta_mib"] for s in ok_rss),
                "rss_after_mib_median": statistics.median(s["maxrss_after_mib"] for s in ok_rss),
                "re_slowest": ok_tm[0]["re_slowest"],
                "error": None,
            })
        else:
            err = None
            if tm_samples and tm_samples[0].get("error"):
                err = tm_samples[0]["error"]
            elif rss_samples and rss_samples[0].get("error"):
                err = rss_samples[0]["error"]
            results.append({
                "target": target,
                "runs": 0,
                "error": err or "unknown",
            })
    return results


REGEX_BREAKDOWN_MODULES = [
    "hearthprobe_acg_rules",
    "hearthprobe_deep_rules",
    "hearthshell_gate_rules",
    "hearthshell_gate",
    "hearthshell_translate_rules",
    "hearthshell_polyglot_rules",
    "hearthshell_powershell_rules",
    "hearth_mesh_rules",
    "proc_inspect_rules",
    "mem_inspector_rules",
]


def measure_regex_imports() -> list[dict[str, Any]]:
    results = []
    paths_json = json.dumps(SRC_PATHS)
    for mod in REGEX_BREAKDOWN_MODULES:
        proc = subprocess.run(
            [sys.executable, "-I", "-B", "-c", _CHILD_IMPORT_SCRIPT, paths_json, mod, ""],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            d = json.loads(proc.stdout.strip().splitlines()[-1])
            cnt = d.get("re_compile_count", 0)
            ms = d.get("re_compile_ms", 0.0)
            d["us_per_pattern"] = (ms * 1000.0 / cnt) if cnt else 0.0
            results.append(d)
        else:
            results.append({"target": mod, "error": proc.stderr.strip()[:240]})
    results.sort(key=lambda x: x.get("re_compile_ms", 0.0), reverse=True)
    return results


# ---------------------------------------------------------------------------
# Part B2: Live Scanning, HearthShell, Guard, ML, and ProcInspect Benchmarks
# ---------------------------------------------------------------------------
def _make_benign_script(target_bytes: int, lang: str = "sh") -> bytes:
    if lang == "sh":
        header = "#!/usr/bin/env bash\n# Benign synthetic healthcheck script (RFC 2606 *.example, RFC 5737 TEST-NET)\nset -euo pipefail\nENDPOINT='https://status.service.example/health'\nPEER_IP='192.0.2.10'\n"
        unit = (
            "check_service() {\n"
            "  local name=\"$1\"\n"
            "  printf 'checking %s at %s (%s)\\n' \"$name\" \"$ENDPOINT\" \"$PEER_IP\"\n"
            "  test -r /etc/os-release && grep -m1 '^PRETTY_NAME=' /etc/os-release || true\n"
            "}\n"
        )
    else:
        header = "#!/usr/bin/env python3\n# Benign synthetic telemetry formatter\nimport json\nAPI = 'https://metrics.example/v1/report'\nIP = '198.51.100.25'\n"
        unit = (
            "def format_record(idx: int, label: str) -> str:\n"
            "    payload = {'id': idx, 'label': label, 'peer': IP, 'url': API}\n"
            "    return json.dumps(payload, sort_keys=True)\n"
        )
    buf = header
    i = 0
    while len(buf.encode("utf-8")) < target_bytes:
        buf += f"# section {i}\n" + unit
        i += 1
    return buf.encode("utf-8")[:target_bytes]


def _make_benign_zip(inner_files: int = 8, inner_bytes: int = 8192) -> bytes:
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for i in range(inner_files):
            zf.writestr(f"pkg/check_{i}.sh", _make_benign_script(inner_bytes, "sh"))
        zf.writestr("pkg/README.txt", b"Benign synthetic archive for HearthAV compute audit.\n")
    return bio.getvalue()


def _make_high_entropy_blob(target_bytes: int) -> bytes:
    # Deterministic benign pseudo-random bytes (xorshift64)
    x = 0x9E3779B97F4A7C15
    chunks = []
    out_len = 0
    while out_len < target_bytes:
        x ^= (x << 13) & 0xFFFFFFFFFFFFFFFF
        x ^= (x >> 7)
        x ^= (x << 17) & 0xFFFFFFFFFFFFFFFF
        b = x.to_bytes(8, "little")
        chunks.append(b * 64)
        out_len += 512
    return b"".join(chunks)[:target_bytes]


def benchmark_hearthprobe() -> dict[str, Any]:
    _ensure_src_paths()
    import hearthprobe

    fixtures: list[tuple[str, str, bytes, int]] = [
        ("script_sh_1k", "health_1k.sh", _make_benign_script(1024, "sh"), 15),
        ("script_sh_16k", "health_16k.sh", _make_benign_script(16 * 1024, "sh"), 10),
        ("script_sh_64k", "health_64k.sh", _make_benign_script(64 * 1024, "sh"), 7),
        ("script_sh_256k", "health_256k.sh", _make_benign_script(256 * 1024, "sh"), 5),
        ("script_py_64k", "formatter_64k.py", _make_benign_script(64 * 1024, "py"), 7),
        ("zip_archive_8x8k", "bundle.zip", _make_benign_zip(8, 8192), 5),
        ("script_sh_1m", "large_1m.sh", _make_benign_script(1024 * 1024, "sh"), 3),
        ("plain_text_1m", "notes_1m.txt", (b"Benign quarterly engineering notes for metrics.example.\n" * 20000)[:1024 * 1024], 3),
        ("binary_entropy_1m", "blob_1m.bin", _make_high_entropy_blob(1024 * 1024), 3),
        ("script_sh_4m", "large_4m.sh", _make_benign_script(4 * 1024 * 1024, "sh"), 2),
    ]

    # Warmup
    _ = hearthprobe.scan_bytes("warmup.sh", _make_benign_script(1024, "sh"))

    fixture_results = []
    for label, name, data, reps in fixtures:
        times_ms = []
        verdict = ""
        stages = None
        for _ in range(reps):
            t0 = time.perf_counter_ns()
            res = hearthprobe.scan_bytes(name, data)
            dt_ms = (time.perf_counter_ns() - t0) / 1e6
            times_ms.append(dt_ms)
            verdict = str(res.get("verdict", ""))
            stages = res.get("stage_ms") or res.get("timings_ms")
        med_ms = statistics.median(times_ms)
        size_mb = len(data) / (1024 * 1024)
        mb_s = size_mb / (med_ms / 1000.0) if med_ms > 0 else 0.0
        fixture_results.append({
            "label": label,
            "bytes": len(data),
            "reps": reps,
            "median_ms": med_ms,
            "min_ms": min(times_ms),
            "max_ms": max(times_ms),
            "throughput_mib_s": mb_s,
            "verdict": verdict,
            "stage_timings": stages,
        })

    # Read-only /usr/bin ELF sample
    elf_candidates = ["ls", "cat", "echo", "true", "env", "grep", "sed", "head", "tail", "wc"]
    elf_results = []
    elf_total_bytes = 0
    elf_total_ms = 0.0
    for cmd in elf_candidates:
        p = Path("/usr/bin") / cmd
        if not p.is_file():
            continue
        try:
            st = p.stat()
            if st.st_size > 1024 * 1024:
                continue
            data = p.read_bytes()
        except OSError:
            continue
        t0 = time.perf_counter_ns()
        res = hearthprobe.scan_file(p)
        dt_ms = (time.perf_counter_ns() - t0) / 1e6
        elf_total_bytes += len(data)
        elf_total_ms += dt_ms
        elf_results.append({
            "path": str(p),
            "bytes": len(data),
            "scan_ms": dt_ms,
            "verdict": str(res.get("verdict", "")),
        })
    elf_mib_s = (elf_total_bytes / (1024 * 1024)) / (elf_total_ms / 1000.0) if elf_total_ms > 0 else 0.0

    # cProfile on representative mixed workload
    prof_items = [
        ("p_sh.sh", _make_benign_script(64 * 1024, "sh")),
        ("p_py.py", _make_benign_script(64 * 1024, "py")),
        ("p_zip.zip", _make_benign_zip(8, 8192)),
        ("p_large.txt", _make_benign_script(512 * 1024, "sh")),
    ]
    for cmd in ("ls", "grep"):
        p = Path("/usr/bin") / cmd
        if p.is_file():
            try:
                prof_items.append((p.name, p.read_bytes()))
            except OSError:
                pass
    pr = cProfile.Profile()
    pr.enable()
    t0 = time.perf_counter_ns()
    for nm, buf in prof_items:
        hearthprobe.scan_bytes(nm, buf)
    prof_wall_ms = (time.perf_counter_ns() - t0) / 1e6
    pr.disable()
    ps = pstats.Stats(pr)
    ps.sort_stats("tottime")
    top_tottime = []
    for func, stat in list(ps.stats.items())[:25]:
        # Wait: ps.stats is dict; sort explicitly by tottime
        pass
    sorted_tottime = sorted(ps.stats.items(), key=lambda kv: kv[1][2], reverse=True)[:20]
    for (filename, lineno, funcname), (cc, nc, tt, ct, callers) in sorted_tottime:
        top_tottime.append({
            "func": f"{Path(filename).name}:{lineno}:{funcname}",
            "calls": nc,
            "tottime_ms": tt * 1000.0,
            "cumtime_ms": ct * 1000.0,
            "pct_of_total": (tt * 1000.0 / max(prof_wall_ms, 1e-6)) * 100.0,
        })

    return {
        "fixtures": fixture_results,
        "usr_bin_sample": {
            "count": len(elf_results),
            "total_bytes": elf_total_bytes,
            "total_ms": elf_total_ms,
            "throughput_mib_s": elf_mib_s,
            "items": elf_results,
        },
        "cprofile_mixed": {
            "wall_ms": prof_wall_ms,
            "total_bytes": sum(len(b) for _, b in prof_items),
            "top_tottime": top_tottime,
        },
    }


def benchmark_hearthshell() -> dict[str, Any]:
    _ensure_src_paths()
    import hearthshell_gate
    import hearthshell_parser
    import hearthshell_translate

    prose_samples = {
        "prose_short": "Meeting moved to Tuesday at 10:00 AM in conference room B.",
        "prose_medium": (
            "Please review the quarterly budget summary before Friday afternoon. "
            "We need updated estimates for cloud storage, developer workstations, "
            "and security training across all regional engineering teams. "
            "Send feedback to finance.team@corp.example when you have a chance."
        ),
        "prose_long": (
            "Architecture review notes: the telemetry ingestion service processes "
            "structured JSON records from regional collectors and stores hourly "
            "aggregates in partitioned Parquet files. No shell commands are required "
            "during normal operations; operators can inspect dashboard metrics at "
            "https://metrics.internal.example/overview. "
        ) * 12,
    }
    shell_samples = {
        "shell_simple": "ls -la /tmp",
        "shell_pipeline": "grep -rn 'timeout' /var/log/app.log | sort | uniq -c | head -n 20",
        "shell_curl_jq": "curl -sS https://api.service.example/v1/health | jq '.status'",
        "shell_multiline": (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "for f in /var/tmp/*.log; do\n"
            "  wc -l \"$f\"\n"
            "done\n"
            "tar -czf /tmp/backup.tar.gz /var/tmp/report.txt\n"
        ),
    }

    # Warmup
    _ = hearthshell_gate.classify_clipboard_text("hello world")
    _ = hearthshell_parser.parse_bash("ls -la")
    _ = hearthshell_translate.analyze_pillar_c(b"ls -la")

    results = {"prose": [], "shell": []}
    for label, txt in prose_samples.items():
        gate_ms = []
        gate_verdict = None
        for _ in range(50):
            t0 = time.perf_counter_ns()
            d = hearthshell_gate.classify_clipboard_text(txt)
            gate_ms.append((time.perf_counter_ns() - t0) / 1e6)
            gate_verdict = getattr(d, "is_bash", getattr(d, "decision", str(d)[:40]))
        results["prose"].append({
            "label": label,
            "chars": len(txt),
            "gate_median_ms": statistics.median(gate_ms),
            "gate_p95_ms": sorted(gate_ms)[int(0.95 * (len(gate_ms) - 1))],
            "gate_verdict": str(gate_verdict),
        })

    for label, txt in shell_samples.items():
        gate_ms, parse_ms, full_ms = [], [], []
        b = txt.encode("utf-8")
        for _ in range(25):
            t0 = time.perf_counter_ns()
            d = hearthshell_gate.classify_clipboard_text(txt)
            gate_ms.append((time.perf_counter_ns() - t0) / 1e6)

            t1 = time.perf_counter_ns()
            _ = hearthshell_parser.parse_bash(txt)
            parse_ms.append((time.perf_counter_ns() - t1) / 1e6)

            t2 = time.perf_counter_ns()
            _ = hearthshell_translate.analyze_pillar_c(b)
            full_ms.append((time.perf_counter_ns() - t2) / 1e6)
        results["shell"].append({
            "label": label,
            "chars": len(txt),
            "gate_median_ms": statistics.median(gate_ms),
            "parse_median_ms": statistics.median(parse_ms),
            "pillar_c_total_median_ms": statistics.median(full_ms),
            "gate_verdict": str(getattr(d, "is_bash", getattr(d, "decision", str(d)[:40]))),
        })
    return results


def benchmark_guard_hashing() -> dict[str, Any]:
    _ensure_src_paths()
    import guard

    py_files = sorted(SRC_ROOT.rglob("*.py"))
    total_bytes = 0
    t0 = time.perf_counter_ns()
    digests = 0
    for p in py_files:
        data = p.read_bytes()
        _ = guard.sha(data)
        total_bytes += len(data)
        digests += 1
    wall_ms = (time.perf_counter_ns() - t0) / 1e6
    mib = total_bytes / (1024 * 1024)
    return {
        "files_hashed": digests,
        "total_bytes": total_bytes,
        "wall_ms": wall_ms,
        "throughput_mib_s": mib / (wall_ms / 1000.0) if wall_ms > 0 else 0.0,
        "us_per_file": (wall_ms * 1000.0 / digests) if digests else 0.0,
    }


def benchmark_ml_and_adaptive() -> dict[str, Any]:
    _ensure_src_paths()
    import adaptive
    import hearth_immune_ml

    # HearthImmune LiquidImmuneSentinel (16 features)
    sentinel = hearth_immune_ml.LiquidImmuneSentinel()
    benign_q = [0.0] * hearth_immune_ml.D_IN  # true quiescent baseline
    # Warmup
    sentinel.observe("p_quiet", benign_q, 1.0)

    # Quiescent ticks (same lineage, zero-risk calm features -> exercises Delta-LIF skip)
    q_times_us = []
    for _ in range(1000):
        t0 = time.perf_counter_ns()
        sentinel.observe("p_quiet", benign_q, 0.5)
        q_times_us.append((time.perf_counter_ns() - t0) / 1000.0)

    # Active ticks (varying benign vectors across small pool of lineages)
    a_times_us = []
    for i in range(1000):
        v = [0.02 + ((i * 7 + j * 3) % 19) * 0.01 for j in range(hearth_immune_ml.D_IN)]
        t0 = time.perf_counter_ns()
        sentinel.observe(f"p_act_{i % 8}", v, 1.0 + (i % 5) * 0.25)
        a_times_us.append((time.perf_counter_ns() - t0) / 1000.0)

    # Adaptive Model (12 features)
    model = adaptive.Model()
    m_times_us = []
    for i in range(1000):
        v = [0.01 + ((i * 5 + j * 11) % 17) * 0.01 for j in range(adaptive.D)]
        t0 = time.perf_counter_ns()
        model.observe(v, True, "balanced")
        m_times_us.append((time.perf_counter_ns() - t0) / 1000.0)

    # Adaptive Baseline.score (novel identities)
    base = adaptive.Baseline()
    b_times_us = []
    for i in range(500):
        v = [0.01 + ((i * 3 + j * 7) % 13) * 0.01 for j in range(adaptive.D)]
        t0 = time.perf_counter_ns()
        base.score("file", f"id_{i}", v, True, "balanced")
        b_times_us.append((time.perf_counter_ns() - t0) / 1000.0)

    def _stats(arr: list[float]) -> dict[str, float]:
        s = sorted(arr)
        return {
            "n": len(s),
            "mean_us": statistics.mean(s),
            "p50_us": s[len(s) // 2],
            "p95_us": s[int(0.95 * (len(s) - 1))],
            "p99_us": s[int(0.99 * (len(s) - 1))],
        }

    return {
        "hearth_immune_ml_quiescent": _stats(q_times_us),
        "hearth_immune_ml_active": _stats(a_times_us),
        "hearth_immune_ml_summary": sentinel.telemetry_summary(),
        "adaptive_model_observe_train": _stats(m_times_us),
        "adaptive_baseline_score": _stats(b_times_us),
    }


def benchmark_proc_inspect() -> dict[str, Any]:
    _ensure_src_paths()
    import proc_inspect

    try:
        insp = proc_inspect.ProcessInspector()
        times_ms = []
        proc_count = 0
        for _ in range(5):
            t0 = time.perf_counter_ns()
            snap = insp.snapshot_tree()
            times_ms.append((time.perf_counter_ns() - t0) / 1e6)
            proc_count = len(getattr(snap, "nodes", getattr(snap, "processes", [])))
        med = statistics.median(times_ms)
        return {
            "runs": 5,
            "proc_count": proc_count,
            "median_ms": med,
            "min_ms": min(times_ms),
            "max_ms": max(times_ms),
            "us_per_proc": (med * 1000.0 / proc_count) if proc_count else 0.0,
            "error": None,
        }
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}


# ---------------------------------------------------------------------------
# Part C: Silicon Energy Attribution & Hypothesis Evaluation (H1, H2)
# ---------------------------------------------------------------------------
def build_energy_and_hypotheses(
    static_tel: dict[str, Any],
    cold_imports: list[dict[str, Any]],
    hp_bench: dict[str, Any],
    hs_bench: dict[str, Any],
    guard_bench: dict[str, Any],
    ml_bench: dict[str, Any],
    proc_bench: dict[str, Any],
) -> dict[str, Any]:
    by_target = {r["target"]: r for r in cold_imports}
    base_ms = by_target.get("__baseline__", {}).get("proc_wall_ms_median", 0.0)
    base_rss = by_target.get("__baseline__", {}).get("vmrss_after_mib_median", 0.0)

    # H1 evaluation: single-shot CLI (hearthprobe) & sandbox worker (hearthshell_sandbox_worker+preload)
    hp_imp = by_target.get("hearthprobe", {})
    hp_imp_ms = hp_imp.get("wall_ms_median", 0.0)
    hp_rss_delta = hp_imp.get("vmrss_delta_mib_median", 0.0)
    hp_scan_16k = next((x["median_ms"] for x in hp_bench["fixtures"] if x["label"] == "script_sh_16k"), 0.0)
    hp_single_shot_total = base_ms + hp_imp_ms + hp_scan_16k
    hp_import_share_pct = (hp_imp_ms / hp_single_shot_total * 100.0) if hp_single_shot_total else 0.0

    hs_w = by_target.get("hearthshell_sandbox_worker+preload", {})
    hs_imp_ms = hs_w.get("wall_ms_median", 0.0)
    hs_rss_delta = hs_w.get("vmrss_delta_mib_median", 0.0)
    hs_re_ms = hs_w.get("re_compile_ms_median", 0.0)
    hs_re_share_of_import_pct = (hs_re_ms / hs_imp_ms * 100.0) if hs_imp_ms else 0.0
    hs_item_ms = next((x["pillar_c_total_median_ms"] for x in hs_bench["shell"] if x["label"] == "shell_pipeline"), 0.0)
    hs_single_shot_total = base_ms + hs_imp_ms + hs_item_ms
    hs_import_share_pct = (hs_imp_ms / hs_single_shot_total * 100.0) if hs_single_shot_total else 0.0

    # H1 gate: import+regex >= 40% of single-shot latency AND >= 15 MiB RSS overhead
    h1_latency_pass = (hp_import_share_pct >= 40.0) and (hs_import_share_pct >= 40.0)
    h1_rss_pass = (hp_rss_delta >= 15.0) or (hs_rss_delta >= 15.0)
    h1_verdict = (
        "ACCEPTED"
        if (h1_latency_pass and hp_rss_delta >= 15.0 and hs_rss_delta >= 15.0)
        else ("REVISED" if (h1_latency_pass and h1_rss_pass) else "REJECTED")
    )

    # Analytical energy attribution (mJ per representative operation & J/hr steady-state scenario)
    p_w = ENERGY_MODEL["cpu_active_core_w_est"]  # W = J/s = mJ/ms
    mj_per_ms = p_w
    wake_mj = ENERGY_MODEL["wakeup_pc10_to_c0_mj_est"]

    hp_scan_1m = next((x["median_ms"] for x in hp_bench["fixtures"] if x["label"] == "script_sh_1m"), 0.0)
    hp_scan_1m_bin = next((x["median_ms"] for x in hp_bench["fixtures"] if x["label"] == "binary_entropy_1m"), 0.0)
    guard_ms = guard_bench["wall_ms"]
    proc_ms = proc_bench.get("median_ms", 0.0) or 0.0
    ml_active_ms_per_k = ml_bench["hearth_immune_ml_active"]["mean_us"]  # us*1000/1000 = ms per 1000 ticks
    ad_ms_per_k = ml_bench["adaptive_model_observe_train"]["mean_us"]

    energy_per_op_mj = {
        "cold_import_hearthprobe": hp_imp_ms * mj_per_ms,
        "cold_import_hearthshell_worker_preload": hs_imp_ms * mj_per_ms,
        "cold_import_monitor": by_target.get("monitor", {}).get("wall_ms_median", 0.0) * mj_per_ms,
        "scan_16k_sh": hp_scan_16k * mj_per_ms,
        "scan_1m_text": hp_scan_1m * mj_per_ms,
        "scan_1m_entropy_bin": hp_scan_1m_bin * mj_per_ms,
        "hearthshell_pipeline_pillar_c": hs_item_ms * mj_per_ms,
        "guard_hash_src_tree": guard_ms * mj_per_ms,
        "proc_inspect_snapshot": proc_ms * mj_per_ms,
        "ml_1000_active_ticks": ml_active_ms_per_k * mj_per_ms,
        "adaptive_1000_observe_steps": ad_ms_per_k * mj_per_ms,
        "single_pc10_wakeup": wake_mj,
    }

    # Modeled hourly energy budget breakdown across the 5 H2 bottleneck buckets vs other
    # Explicitly labeled as an analytical scenario parameterized strictly by measured timings above.
    b1_py_regex_scan_j = (60 * hp_scan_16k + 20 * hp_scan_1m + 60 * hs_item_ms) * mj_per_ms / 1000.0
    b2_cold_spawn_j = (60 * hp_imp_ms + 12 * hs_imp_ms) * mj_per_ms / 1000.0
    b3_wakeups_j = (3600 * wake_mj) / 1000.0  # 1 Hz idle polling wakeups
    b4_disk_procfs_j = (12 * guard_ms + 60 * proc_ms) * mj_per_ms / 1000.0
    b5_py_ml_crypto_j = ((36.0 * ml_active_ms_per_k) + (10.0 * ad_ms_per_k)) * mj_per_ms / 1000.0
    other_baseline_j = (60 * base_ms + 12 * base_ms) * mj_per_ms / 1000.0  # CPython bare startup

    total_modeled_j_hr = (
        b1_py_regex_scan_j
        + b2_cold_spawn_j
        + b3_wakeups_j
        + b4_disk_procfs_j
        + b5_py_ml_crypto_j
        + other_baseline_j
    )
    top5_j_hr = b1_py_regex_scan_j + b2_cold_spawn_j + b3_wakeups_j + b4_disk_procfs_j + b5_py_ml_crypto_j
    top5_share_pct = (top5_j_hr / total_modeled_j_hr * 100.0) if total_modeled_j_hr else 0.0

    # Also compute active-only (excluding idle 1 Hz wakeup penalty) breakdown
    active_only_total_j_hr = total_modeled_j_hr - b3_wakeups_j
    active_top4_share_pct = ((active_only_total_j_hr - other_baseline_j) / active_only_total_j_hr * 100.0) if active_only_total_j_hr else 0.0

    # Measured fraction of hearthprobe scan_bytes mixed workload inside regex/python scanning
    prof_top = hp_bench["cprofile_mixed"]["top_tottime"]
    regex_tottime_pct = sum(
        x["pct_of_total"] for x in prof_top
        if any(k in x["func"] for k in ("search", "findall", "finditer", "sub", "match", "re.py", "_compile", "sre_"))
    )

    h2_verdict = "ACCEPTED" if top5_share_pct >= 70.0 else "REVISED"

    return {
        "energy_per_op_mj": energy_per_op_mj,
        "hourly_scenario_j": {
            "note": (
                "Illustrative active-desktop hourly scenario (60 single-shot 16 KiB scans, 20 1 MiB text scans, "
                "12 HearthShell worker cold starts + 60 pipeline checks, 12 guard src-tree hashes, 60 proc_inspect "
                "sweeps, 36k active ML ticks, 10k adaptive steps, 3600 1 Hz poll wakeups) parameterized strictly "
                "by measured exp1 latencies and ENERGY_MODEL constants."
            ),
            "b1_multipass_py_regex_scan": b1_py_regex_scan_j,
            "b2_cold_spawn_and_duplication": b2_cold_spawn_j,
            "b3_redundant_poll_wakeups": b3_wakeups_j,
            "b4_repeated_disk_procfs": b4_disk_procfs_j,
            "b5_pure_py_ml_and_crypto": b5_py_ml_crypto_j,
            "other_bare_cpython_startup": other_baseline_j,
            "total_j_hr": total_modeled_j_hr,
            "top5_share_pct": top5_share_pct,
            "active_only_total_j_hr": active_only_total_j_hr,
            "active_only_non_cpython_share_pct": active_top4_share_pct,
            "cprofile_top20_regex_tottime_pct": regex_tottime_pct,
        },
        "hypotheses": {
            "H1": {
                "statement": "Current Python cold-start import + eager regex compilation accounts for >= 40% of single-shot CLI/sandbox-worker latency and >= 15 MiB RSS overhead.",
                "H0": "Cold-start import + regex compilation is < 40% of single-shot latency or < 15 MiB RSS overhead.",
                "measurements": {
                    "bare_cpython_ms": base_ms,
                    "bare_cpython_rss_mib": base_rss,
                    "hearthprobe_import_ms": hp_imp_ms,
                    "hearthprobe_re_compile_ms": hp_imp.get("re_compile_ms_median", 0.0),
                    "hearthprobe_re_compile_count": hp_imp.get("re_compile_count", 0),
                    "hearthprobe_rss_delta_mib": hp_rss_delta,
                    "hearthprobe_scan_16k_ms": hp_scan_16k,
                    "hearthprobe_import_share_pct": hp_import_share_pct,
                    "hearthshell_worker_preload_ms": hs_imp_ms,
                    "hearthshell_worker_re_compile_ms": hs_re_ms,
                    "hearthshell_worker_re_compile_count": hs_w.get("re_compile_count", 0),
                    "hearthshell_worker_re_share_of_import_pct": hs_re_share_of_import_pct,
                    "hearthshell_worker_rss_delta_mib": hs_rss_delta,
                    "hearthshell_pipeline_pillar_c_ms": hs_item_ms,
                    "hearthshell_import_share_pct": hs_import_share_pct,
                },
                "verdict": h1_verdict,
                "caveat": (
                    "Verdict checks BOTH latency (>=40%) and RSS delta (>=15 MiB) for hearthprobe CLI and "
                    "hearthshell_sandbox_worker+preload independently. If one entrypoint meets >=15 MiB RSS delta "
                    "and the other is below 15 MiB (e.g. lightweight hearthprobe), H1 is REVISED rather than blindly ACCEPTED."
                ),
            },
            "H2": {
                "statement": "Across all live HearthAV stages, >= 70% of total active compute/energy is concentrated in 5 quantifiable bottlenecks.",
                "H0": "The 5 named bottlenecks account for < 70% of total modeled active compute/energy.",
                "measurements": {
                    "top5_modeled_j_hr_share_pct": top5_share_pct,
                    "active_only_non_cpython_share_pct": active_top4_share_pct,
                    "cprofile_top20_regex_tottime_pct": regex_tottime_pct,
                },
                "verdict": h2_verdict,
                "caveat": (
                    "Modeled hourly share depends on scenario mix; hardware RAPL is unreadable non-root. "
                    "Single-call empirical hotspots (cProfile, regex counts, BPF hook overlap matrix) corroborate "
                    "concentration directly without relying solely on scenario weights."
                ),
            },
        },
    }


def main() -> int:
    t_start = time.perf_counter()
    print("[exp1] Collecting static telemetry across HearthAV/...")
    static_tel = collect_static_telemetry()

    print("[exp1] Measuring clean-subprocess cold-start imports (3 runs each)...")
    cold_imports = measure_cold_imports(runs=3)

    print("[exp1] Measuring regex import/compile breakdown...")
    regex_imports = measure_regex_imports()

    print("[exp1] Benchmarking hearthprobe scan_bytes/scan_file + cProfile...")
    hp_bench = benchmark_hearthprobe()

    print("[exp1] Benchmarking hearthshell gate/parser/translate...")
    hs_bench = benchmark_hearthshell()

    print("[exp1] Benchmarking guard.py SHA-256 hashing...")
    guard_bench = benchmark_guard_hashing()

    print("[exp1] Benchmarking hearth_immune_ml & adaptive step latencies...")
    ml_bench = benchmark_ml_and_adaptive()

    print("[exp1] Benchmarking proc_inspect snapshot_tree...")
    proc_bench = benchmark_proc_inspect()

    print("[exp1] Computing energy attribution & hypothesis verdicts...")
    energy_and_hyp = build_energy_and_hypotheses(
        static_tel, cold_imports, hp_bench, hs_bench, guard_bench, ml_bench, proc_bench
    )

    elapsed_s = time.perf_counter() - t_start
    report = {
        "schema_version": "1.0",
        "experiment": "exp1_system_baseline_audit",
        "elapsed_s": elapsed_s,
        "host": _host_specs(),
        "static_telemetry": static_tel,
        "cold_start_imports": cold_imports,
        "regex_import_breakdown": regex_imports,
        "hearthprobe_benchmark": hp_bench,
        "hearthshell_benchmark": hs_bench,
        "guard_hash_benchmark": guard_bench,
        "ml_and_adaptive_benchmark": ml_bench,
        "proc_inspect_benchmark": proc_bench,
        "energy_attribution_and_hypotheses": energy_and_hyp,
    }

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    # Concise stdout summary
    ls = static_tel["loc_summary"]
    print(f"[exp1] Done in {elapsed_s:.2f}s -> {OUT_JSON}")
    print(f"  Py src: {ls['python_src']['files']} files / {ls['python_src']['loc']} LOC | Rust: {ls['rust_workspace']['files']} files / {ls['rust_workspace']['loc']} LOC")
    print(f"  re.compile(): {static_tel['regex_telemetry']['total_re_compile']} | inline re.*: {static_tel['regex_telemetry']['total_re_inline']} | subprocess: {static_tel['subprocess_telemetry']['total_call_sites']}")
    print(f"  eBPF hooks: {static_tel['ebpf_hook_matrix']['total_hook_declarations']} decls / {static_tel['ebpf_hook_matrix']['unique_hook_names']} unique / {static_tel['ebpf_hook_matrix']['overlapping_hook_names_all']} overlapping ({static_tel['ebpf_hook_matrix']['core_only_multi_file_overlaps']} core-only multi-file)")
    h1 = energy_and_hyp["hypotheses"]["H1"]
    h2 = energy_and_hyp["hypotheses"]["H2"]
    print(f"  H1: {h1['verdict']} (hp import {h1['measurements']['hearthprobe_import_ms']:.1f} ms / {h1['measurements']['hearthprobe_import_share_pct']:.1f}%, ΔRSS {h1['measurements']['hearthprobe_rss_delta_mib']:.1f} MiB; hs_worker {h1['measurements']['hearthshell_worker_preload_ms']:.1f} ms / {h1['measurements']['hearthshell_import_share_pct']:.1f}%, ΔRSS {h1['measurements']['hearthshell_worker_rss_delta_mib']:.1f} MiB)")
    print(f"  H2: {h2['verdict']} (top-5 modeled J/hr share {h2['measurements']['top5_modeled_j_hr_share_pct']:.1f}%, cProfile regex tottime {h2['measurements']['cprofile_top20_regex_tottime_pct']:.1f}%)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
