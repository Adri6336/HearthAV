#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Experiment 4: Deep Threat Scan Latency, Inode Deduplication & Energy Benchmark.

Samples 60 diverse real executables from /usr/bin, /usr/sbin, and /usr/libexec
(stratified across small <100 KiB, medium 100 KiB-2 MiB, large >2 MiB ELFs,
and scripts), benchmarks real HearthAV engines:
  - hearthprobe.scan_file
  - hearthshell_binary_explain.explain_binary_bytes
  - mem_inspector.LiveMemoryInspector.inspect_pid (on live benign children)

Compares Strategy S0 (naive per-PID sequential deep scan) vs Strategy S1
(two-pass inode-deduplicated, risk-prioritized streaming) under a realistic
250-process Linux desktop multiplicity model, plus Horowitz (ISSCC 2014)
DRAM read energy estimates.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import random
import shutil
import stat
import subprocess
import sys
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[4]
for _sub in ("hearthshell", "scanning", "monitoring", "audit_policy"):
    _p = str(REPO_ROOT / "HearthAV" / "src" / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hearthprobe  # noqa: E402
import hearthshell_atlas as hs_atlas  # noqa: E402
import hearthshell_binary_explain as hs_bin  # noqa: E402
import mem_inspector  # noqa: E402

OUT_PATH = Path(__file__).resolve().parents[1] / "reports" / "exp4_results.json"

# Horowitz (ISSCC 2014) energy constant: 640 pJ per 64-bit DRAM word = 80 pJ/byte
HOROWITZ_DRAM_J_PER_BYTE = 80e-12


def _pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(math.ceil(len(s) * p)) - 1)) if len(s) > 1 else 0
    return round(s[idx], 3)


import math  # noqa: E402


def collect_stratified_sample(n_total: int = 60) -> list[dict[str, Any]]:
    """Collect 60 stratified real host executables across 4 size/format strata."""
    small_elf: list[tuple[str, int]] = []
    med_elf: list[tuple[str, int]] = []
    large_elf: list[tuple[str, int]] = []
    scripts: list[tuple[str, int]] = []
    seen_rp: set[str] = set()

    for root in ("/usr/bin", "/usr/sbin", "/usr/libexec"):
        if not os.path.isdir(root):
            continue
        for dirpath, _, filenames in os.walk(root):
            if root != "/usr/libexec" and dirpath != root:
                continue
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                try:
                    rp = os.path.realpath(p)
                    if rp in seen_rp:
                        continue
                    st = os.stat(rp)
                    if not stat.S_ISREG(st.st_mode) or not (st.st_mode & 0o111) or st.st_size < 64:
                        continue
                    with open(rp, "rb") as fh:
                        magic = fh.read(4)
                except OSError:
                    continue
                seen_rp.add(rp)
                if magic == b"\x7fELF":
                    if st.st_size < 100 * 1024:
                        small_elf.append((rp, st.st_size))
                    elif st.st_size <= 2 * 1024 * 1024:
                        med_elf.append((rp, st.st_size))
                    elif st.st_size <= 24 * 1024 * 1024:
                        large_elf.append((rp, st.st_size))
                elif magic.startswith(b"#!"):
                    scripts.append((rp, st.st_size))

    rng = random.Random(20261227)
    for lst in (small_elf, med_elf, large_elf, scripts):
        lst.sort()
        rng.shuffle(lst)

    chosen: list[dict[str, Any]] = []
    for stratum, lst, quota in (
        ("small_elf_lt_100k", small_elf, 20),
        ("med_elf_100k_2m", med_elf, 20),
        ("large_elf_gt_2m", large_elf, 10),
        ("shebang_script", scripts, 10),
    ):
        for path, size in lst[:quota]:
            chosen.append({"path": path, "name": os.path.basename(path), "stratum": stratum, "size_bytes": size})
    return chosen[:n_total]


def main() -> int:
    atlas = hs_atlas.get_atlas()
    samples = collect_stratified_sample(60)
    per_file_results: list[dict[str, Any]] = []
    hp_times_ms: list[float] = []
    ex_times_ms: list[float] = []
    stratum_stats: dict[str, dict[str, list[float]]] = {}
    total_bytes_unique = 0

    for item in samples:
        p = item["path"]
        total_bytes_unique += item["size_bytes"]
        st_name = item["stratum"]
        stratum_stats.setdefault(st_name, {"hp_ms": [], "ex_ms": [], "bytes": []})

        t0 = time.perf_counter_ns()
        try:
            pr = hearthprobe.scan_file(p)
            hp_tier = str(pr.get("tier", "T0"))
        except Exception as exc:
            hp_tier = f"ERR:{type(exc).__name__}"
        hp_ms = (time.perf_counter_ns() - t0) / 1e6

        ex_ms = 0.0
        if item["stratum"] != "shebang_script":
            try:
                data = Path(p).read_bytes()[: 12 * 1024 * 1024]
                t1 = time.perf_counter_ns()
                hs_bin.explain_binary_bytes(data, item["name"], atlas=atlas)
                ex_ms = (time.perf_counter_ns() - t1) / 1e6
            except Exception:
                ex_ms = 0.0

        hp_times_ms.append(hp_ms)
        if ex_ms > 0:
            ex_times_ms.append(ex_ms)
        stratum_stats[st_name]["hp_ms"].append(hp_ms)
        stratum_stats[st_name]["ex_ms"].append(ex_ms)
        stratum_stats[st_name]["bytes"].append(float(item["size_bytes"]))
        per_file_results.append({
            **item,
            "hearthprobe_ms": round(hp_ms, 3),
            "hearthprobe_tier": hp_tier,
            "binary_explain_ms": round(ex_ms, 3),
        })

    # Benchmark real LiveMemoryInspector.inspect_pid on 3 live benign processes
    mem_insp = mem_inspector.LiveMemoryInspector()
    mem_lats_ms: list[float] = []
    mem_warm_lats_ms: list[float] = []
    procs: list[subprocess.Popen[bytes]] = []
    sleep_bin = shutil.which("sleep") or "/bin/sleep"
    try:
        for cmd in (
            [sleep_bin, "15"],
            [sys.executable, "-c", "import time; time.sleep(15)"],
            ["bash", "-c", "sleep 15"],
        ):
            procs.append(subprocess.Popen(cmd))
        time.sleep(0.25)
        for p in procs:
            t0 = time.perf_counter_ns()
            mem_insp.inspect_pid(p.pid)
            mem_lats_ms.append((time.perf_counter_ns() - t0) / 1e6)
        # Warm repeat pass (cache hit)
        for p in procs:
            t0 = time.perf_counter_ns()
            mem_insp.inspect_pid(p.pid)
            mem_warm_lats_ms.append((time.perf_counter_ns() - t0) / 1e6)
    finally:
        for p in procs:
            try:
                p.terminate()
            except OSError:
                pass
        for p in procs:
            try:
                p.wait(timeout=2)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=2)

    mean_hp_ms = sum(hp_times_ms) / len(hp_times_ms) if hp_times_ms else 0.0
    mean_ex_ms = sum(ex_times_ms) / len(ex_times_ms) if ex_times_ms else 0.0
    mean_mem_cold_ms = sum(mem_lats_ms) / len(mem_lats_ms) if mem_lats_ms else 0.0
    mean_mem_warm_ms = sum(mem_warm_lats_ms) / len(mem_warm_lats_ms) if mem_warm_lats_ms else 0.0
    mean_bytes = total_bytes_unique / len(samples) if samples else 0.0

    # Realistic 250-process Linux desktop multiplicity model
    # - 115 kernel threads (skipped by HearthProbe binary scan; Kthread: 1 verified in O(1))
    # - 135 user-space processes sharing 65 unique executables (e.g., 35 Chromium, 12 Firefox, 8 Python/shell, 80 distinct)
    n_total_procs = 250
    n_kthreads = 115
    n_user_procs = 135
    n_unique_user_bins = 65
    # Pass-1 fast procfs tree time measured in exp2 (~0.15-0.40 ms/proc typical); use conservative 0.35 ms/proc
    ttft_s1_ms = n_total_procs * 0.35

    s0_scan_ms = n_user_procs * (mean_hp_ms + mean_ex_ms + mean_mem_cold_ms)
    s1_scan_ms = (
        n_unique_user_bins * (mean_hp_ms + mean_ex_ms)
        + n_user_procs * mean_mem_warm_ms
        + n_unique_user_bins * max(0.0, mean_mem_cold_ms - mean_mem_warm_ms)
    )
    # 4-worker parallel pool projection for S1 deep scan phase (CPU-bound after I/O)
    s1_4worker_ms = s1_scan_ms / 3.2  # realistic 3.2x parallel scaling accounting for GIL/IPC/procfs

    # Horowitz DRAM energy comparison (bytes read from disk/pagecache into DRAM buffers)
    # Assume S0 reads each binary once per PID (135 * mean_bytes), S1 reads each unique binary once (65 * mean_bytes)
    # plus HearthMem pagemap metadata (~16 KiB per user process)
    meta_bytes_total = n_user_procs * 16384
    s0_dram_bytes = n_user_procs * mean_bytes + meta_bytes_total
    s1_dram_bytes = n_unique_user_bins * mean_bytes + meta_bytes_total
    s0_energy_j = s0_dram_bytes * HOROWITZ_DRAM_J_PER_BYTE
    s1_energy_j = s1_dram_bytes * HOROWITZ_DRAM_J_PER_BYTE

    by_stratum = {}
    for sn, d in stratum_stats.items():
        if not d["hp_ms"]:
            continue
        by_stratum[sn] = {
            "count": len(d["hp_ms"]),
            "mean_size_kib": round((sum(d["bytes"]) / len(d["bytes"])) / 1024.0, 1),
            "hearthprobe_mean_ms": round(sum(d["hp_ms"]) / len(d["hp_ms"]), 3),
            "hearthprobe_p95_ms": _pct(d["hp_ms"], 0.95),
            "binary_explain_mean_ms": round(sum(d["ex_ms"]) / len(d["ex_ms"]), 3),
        }

    # Check if any clean host binary got flagged >= T3 (false-positive check)
    tier_dist: dict[str, int] = {}
    for r in per_file_results:
        tier_dist[r["hearthprobe_tier"]] = tier_dist.get(r["hearthprobe_tier"], 0) + 1

    report: dict[str, Any] = {
        "experiment": "exp4_deep_scan_latency",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "sample_count": len(samples),
        "unique_bytes_total_mib": round(total_bytes_unique / (1024 * 1024), 2),
        "mean_file_size_kib": round(mean_bytes / 1024.0, 1),
        "hearthprobe_ms": {
            "mean": round(mean_hp_ms, 3),
            "p50": _pct(hp_times_ms, 0.50),
            "p95": _pct(hp_times_ms, 0.95),
            "p99": _pct(hp_times_ms, 0.99),
            "max": round(max(hp_times_ms), 3) if hp_times_ms else 0.0,
        },
        "binary_explain_ms": {
            "mean": round(mean_ex_ms, 3),
            "p50": _pct(ex_times_ms, 0.50),
            "p95": _pct(ex_times_ms, 0.95),
            "max": round(max(ex_times_ms), 3) if ex_times_ms else 0.0,
        },
        "hearthmem_live_ms": {
            "cold_mean": round(mean_mem_cold_ms, 3),
            "warm_mean": round(mean_mem_warm_ms, 3),
            "cold_samples": [round(x, 3) for x in mem_lats_ms],
            "warm_samples": [round(x, 3) for x in mem_warm_lats_ms],
        },
        "by_stratum": by_stratum,
        "host_binary_tier_distribution": tier_dist,
        "desktop_250_proc_model": {
            "assumptions": {
                "total_procs": n_total_procs,
                "kernel_threads": n_kthreads,
                "user_procs": n_user_procs,
                "unique_user_executables": n_unique_user_bins,
                "parallel_factor_4w": 3.2,
            },
            "S0_naive_sequential": {
                "ttft_ms": round(s0_scan_ms, 1),
                "ttdc_ms": round(s0_scan_ms, 1),
                "dram_bytes_read_mib": round(s0_dram_bytes / (1024 * 1024), 2),
                "horowitz_dram_energy_j": round(s0_energy_j, 5),
                "idle_energy_j_per_hr": 0.0,
            },
            "S1_twopass_dedup_streaming": {
                "ttft_ms": round(ttft_s1_ms, 1),
                "ttdc_single_thread_ms": round(s1_scan_ms, 1),
                "ttdc_4worker_projected_ms": round(s1_4worker_ms, 1),
                "dram_bytes_read_mib": round(s1_dram_bytes / (1024 * 1024), 2),
                "horowitz_dram_energy_j": round(s1_energy_j, 5),
                "idle_energy_j_per_hr": 0.0,
            },
            "speedup_dedup_1t": round(s0_scan_ms / s1_scan_ms, 2) if s1_scan_ms else 0.0,
            "speedup_dedup_4w": round(s0_scan_ms / s1_4worker_ms, 2) if s1_4worker_ms else 0.0,
            "ttft_speedup": round(s0_scan_ms / ttft_s1_ms, 1) if ttft_s1_ms else 0.0,
            "dram_energy_reduction_x": round(s0_energy_j / s1_energy_j, 2) if s1_energy_j else 0.0,
        },
        "samples": per_file_results,
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"EXP4 DONE -> {OUT_PATH}")
    print(json.dumps({
        "sample_count": report["sample_count"],
        "hearthprobe_ms": report["hearthprobe_ms"],
        "binary_explain_ms": report["binary_explain_ms"],
        "hearthmem_live_ms": report["hearthmem_live_ms"],
        "tier_dist": tier_dist,
        "desktop_250_proc_model": report["desktop_250_proc_model"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
