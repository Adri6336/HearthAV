#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record S5-C0 baseline and S5-C1 ablation verdicts (H1-H5) and open H6 (M3b Zero-smaps PTE)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import research_tracker_mem as tr  # noqa: E402


def main() -> int:
    raw = json.loads((ROOT / "reports" / "s5_ablation_raw.json").read_text(encoding="utf-8"))
    models = raw["models"]

    # Record S5_C0_BASELINE (M0)
    m0 = models["M0"]
    tr.record_benchmark_cycle({
        "cycle_id": "S5_C0_BASELINE",
        "description": "Unmodified production HearthAV (behavior.py metadata-only, no live executable/RAM scan) in Linux 6.8 KVM",
        "vm_kernel": m0["vm_kernel"],
        "summary": m0["summary"],
        "categories": m0["categories"],
    })
    # Record S5_C1_M3_INITIAL (M3)
    m3 = models["M3"]
    tr.record_benchmark_cycle({
        "cycle_id": "S5_C1_M3_INITIAL",
        "description": "Initial 3-Tier smaps HearthMem (M3) ablation vs M1 (Brute-Force), M2 (RWX-only), M4a/M4b (clear_refs soft-dirty)",
        "vm_kernel": m3["vm_kernel"],
        "summary": m3["summary"],
        "categories": m3["categories"],
    })

    tr.upsert_hypothesis({
        "id": "H1",
        "status": "ACCEPTED",
        "vm_evidence": m0["summary"],
        "conclusion": (
            f"ACCEPTED: Unmodified HearthAV (M0) achieved only {m0['summary']['in_memory_threat_recall_pct']}% IMTR "
            f"(3/11 threats), {m0['summary']['evasion_stealth_resilience_pct']}% EVSR, and 0.0% CIFA in Linux 6.8 KVM — "
            "confirming complete blindness to running malicious ELFs, CoW .text patches, W^X two-step shellcode, "
            "headerless reflective ELF, unpacked-in-RAM crypters, GOT/PLT hijacks, sleep obfuscation, and AI-APT implants."
        ),
    })

    m1 = models["M1"]
    tr.upsert_hypothesis({
        "id": "H2",
        "status": "REJECTED",
        "vm_evidence": m1["summary"],
        "conclusion": (
            f"REJECTED (Law 2): Brute-force periodic full-VMA scanning (M1) burned {m1['summary']['est_energy_mj_per_hr']:.1f} mJ/hr "
            f"({m1['summary']['cpu_duty_pct']:.2f}% CPU duty, 116.5 GiB/hr DRAM reads, 5.21M syscalls/hr, BEEP={m1['summary']['battery_energy_efficiency_pct']}%, "
            f"p99={m1['summary']['scan_p99_ms']} ms) while still missing CoW .text patches, rogue .so, and GOT/PLT hijacks (CIFA=16.7%). "
            "Provides our verified empirical E_ref_bruteforce = 2,517,908 mJ/hr reference denominator."
        ),
    })

    m2 = models["M2"]
    tr.upsert_hypothesis({
        "id": "H3",
        "status": "REVISED",
        "vm_evidence": m2["summary"],
        "conclusion": (
            f"REVISED (Law 2): Metadata-filtered RWX/memfd/deleted scanning (M2) hit BEEP={m2['summary']['battery_energy_efficiency_pct']}% "
            f"(133.9x lower energy than M1), but failed security gates catastrophically: IMTR={m2['summary']['in_memory_threat_recall_pct']}%, "
            f"EVSR={m2['summary']['evasion_stealth_resilience_pct']}%, CIFA=0.0%, and false-positived on benign Python libffi RWX (FPR=11.1%)."
        ),
    })

    tr.upsert_hypothesis({
        "id": "H4",
        "status": "REVISED",
        "vm_evidence": m3["summary"],
        "conclusion": (
            f"REVISED (Law 2): M3 immediately achieved 100.0% IMTR (11/11), 100.0% EVSR (8/8), 100.0% CIFA (6/6), 100.0% NDPS, "
            f"and 30.4x energy reduction vs M1, BUT KVM measurement uncovered 3 concrete engineering defects: "
            "(1) Real production HearthProbe bug on Ubuntu 24.04 /usr/bin/python3.12 (0x20 ASCII case-flip key on 'MEMFD_CREATE' + 4 MiB truncation) causing 33.3% BTFR and 30.7 ms p99; "
            "(2) Unconditional watched=True on benign libffi/JIT + full-maps digest churn on busy rw-p workers capped quiescent skip at 74.1% (0.652% CPU); "
            "(3) Parsing full ASCII /proc/<pid>/smaps caused 25.2 ms latency on 1,500-VMA fragmentation bomb. Superseded by H6 (M3b Zero-smaps Binary PTE)."
        ),
    })

    m4a, m4b = models["M4a"], models["M4b"]
    tr.upsert_hypothesis({
        "id": "H5",
        "status": "ACCEPTED",
        "vm_evidence": {
            "M3_passive_mj_hr": m3["summary"]["est_energy_mj_per_hr"],
            "M4a_blanket_clear_refs_mj_hr": m4a["summary"]["est_energy_mj_per_hr"],
            "M4b_selective_clear_refs_mj_hr": m4b["summary"]["est_energy_mj_per_hr"],
            "M3_target_minflt": m3["details"]["beep"]["target_minor_faults_delta"],
            "M4a_target_minflt": m4a["details"]["beep"]["target_minor_faults_delta"],
            "M4b_target_minflt": m4b["details"]["beep"]["target_minor_faults_delta"],
        },
        "conclusion": (
            "ACCEPTED (Null Falsified): Empirical KVM ablation proved active clear_refs(4) soft-dirty resets are strictly "
            "dominated by passive PTE/VMA-epoch tracking: blanket clear_refs(4) (M4a) increased syscalls +31.4% (384.8k -> 505.5k/hr), "
            "induced +21.3% extra minor page faults on the busy target (160 -> 194), increased energy (82.8 -> 84.8 J/hr), and risks CRIU interference. "
            "HearthMem therefore commits to 100% passive read-only PTE introspection."
        ),
    })

    tr.upsert_hypothesis({
        "id": "H6",
        "cycle": "S5-C2",
        "parent_hypothesis": "H4",
        "title": "Zero-smaps Binary PTE Introspection + Executable-Projection Epoch Gate + HearthProbe Case-Flip Fix (M3b)",
        "owner_agent": "Memory-Introspection Systems Architect",
        "branch": "research/memory-inspector-v1",
        "status": "TESTING",
        "problem": (
            "M3's full ASCII /proc/<pid>/smaps walks (25.2 ms on 1,500-VMA bomb, 0.652% CPU duty), watched=True "
            "pinning on verified-clean libffi/JIT VMAs (74.1% skip), and truncated-ELF / 0x20 ASCII case-flip XOR "
            "false positive on /usr/bin/python3.12 prevented M3 from clearing BTFR <= 1%, BEEP >= 90%, and p99 <= 25 ms."
        ),
        "hypothesis": (
            "Eliminating /proc/<pid>/smaps completely in favor of compact /proc/<pid>/maps + O(exec_VMAs) binary "
            "8-byte /proc/<pid>/pagemap pread() (bit 63 present, bit 62 swapped, bit 61 file=0 CoW-scar), projecting "
            "the quiescent epoch digest strictly over executable/watched VMAs (with 1-pread .text pagemap CoW check "
            "when minflt changes), clearing verified-clean JIT/libffi VMAs for quiescent skip, and fixing HearthProbe's "
            "0x20 ASCII case-flip XOR bug + untruncated/system-provenance ELF handling will achieve IMTR=100%, BTFR=0%, "
            "EVSR=100%, CIFA=100%, BEEP >= 96% (>92% skip, <0.15% CPU, >100x energy reduction vs M1), NDPS=100%, "
            "FRLA=100% (p99 <= 10 ms)."
        ),
        "null_hypothesis": (
            "H0: Dropping smaps for binary pagemap pread() misses CoW patches, sleep flips, or anonymous exec threats, "
            "or still exceeds 0.25% CPU duty / 25 ms p99 latency."
        ),
        "acceptance_criteria": (
            "IMTR >= 96%, BTFR = 0.0%, EVSR >= 95%, CIFA >= 95%, BEEP >= 95% (dram_skip >= 90%, cpu_duty <= 0.25%, "
            "energy_reduction >= 80x vs M1), NDPS = 100%, FRLA = 100% (p99 <= 25 ms), ZREG = 100%."
        ),
        "mechanism": (
            "Replace O(total_VMA * total_PTE) ASCII smaps walks with O(exec_VMA) binary 8-byte pagemap pread() + "
            "executable-projection VMA epoch hashing + 0x20 case-flip guard in hearthprobe_binary_cpu.py."
        ),
    })

    tr.update_state(current_phase="Cycle 2 · Testing H6 (M3b Zero-smaps Binary PTE + Executable-Projection Epoch Gate)")
    tr.append_event(
        "ABLATION_C1",
        "Coordinator",
        "Recorded S5-C0/C1: H1 ACCEPTED (M0 27.3% IMTR), H2 REJECTED (M1 2.52 J/hr), H3 REVISED (M2 27.3% IMTR), H4 REVISED (M3 100% IMTR/EVSR/CIFA; found real Ubuntu python3.12 0x20 XOR FP & smaps CPU bottleneck), H5 ACCEPTED (passive PTE beats clear_refs). Opened H6 (M3b).",
    )
    print("Recorded C0/C1 verdicts and opened H6.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
