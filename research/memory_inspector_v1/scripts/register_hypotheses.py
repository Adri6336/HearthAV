#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Register falsifiable Session 5 hypotheses (H1-H5) with explicit H0 null hypotheses (Law 1)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import research_tracker_mem as tr  # noqa: E402


HYPOTHESES = [
    {
        "id": "H1",
        "cycle": "S5-C0",
        "title": "Quantify Production Baseline Blindness on Live Running Executables & In-Memory Threats (M0)",
        "owner_agent": "Live-Process Corpus & Energy Scientist",
        "branch": "research/memory-inspector-v1",
        "status": "TESTING",
        "problem": (
            "HearthAV's HearthProbe ELF scanner is comprehensive on disk, yet behavior.py never scans "
            "live /proc/<pid>/exe binaries (explicitly skipping deleted & memfd: binaries) and inspects "
            "only /proc/<pid>/maps text metadata—leaving running executables, CoW-patched .text, W^X "
            "two-step shellcode, reflective ELF, unpacked-in-RAM payloads, GOT hijacks, sleep obfuscation, "
            "and AI-APT fileless implants uninspected."
        ),
        "hypothesis": (
            "Measuring unmodified HearthAV (behavior.py + on-disk HearthProbe) against a live compiled "
            "10-archetype threat + 8-family benign-twin KVM benchmark will expose severe recall blindness "
            "(IMTR <= 35%, EVSR <= 35%, CIFA <= 25%) while confirming baseline benign FPR <= 1%."
        ),
        "null_hypothesis": (
            "H0: Existing behavior.py metadata heuristics already detect >= 80% of live in-memory threats "
            "with high forensic attribution fidelity."
        ),
        "acceptance_criteria": (
            "Reproducible air-gapped Linux 6.8 KVM JSON baseline (s5_c0_baseline.json) with 10 real-process "
            "threat archetypes, 8 real-process benign twins, 100-process battery workload, privacy canary, "
            "and adversarial memory-bomb fuzzers."
        ),
        "mechanism": (
            "Compile and spawn real benign-synthetic ELF/C and Python live processes inside the air-gapped "
            "KVM guest (RFC 2606/5737 safe fixtures) and evaluate unmodified HearthAV process inspection."
        ),
    },
    {
        "id": "H2",
        "cycle": "S5-C1",
        "title": "Brute-Force Periodic Full-VMA Memory Scanning (M1 — Law 2 Battery/Energy Falsification Test)",
        "owner_agent": "Memory-Introspection Systems Architect",
        "branch": "research/memory-inspector-v1",
        "status": "PROPOSED",
        "problem": (
            "The naive solution to live memory scanning is iterating all readable VMAs of every process "
            "on every poll tick via process_vm_readv and feeding raw RAM into HearthProbe."
        ),
        "hypothesis": (
            "Periodic full-VMA memory scanning will achieve high recall (IMTR >= 80%) on readable processes, "
            "but will violate Horowitz (2014) DRAM energy budgets (BEEP < 50%, 0% quiescent skip, >25x "
            "energy burn), fail tail-latency SLAs (p99 > 25 ms), and remain blind on unprivileged siblings."
        ),
        "null_hypothesis": (
            "H0: Brute-force full-VMA scanning achieves BEEP >= 90% and scan_p99_ms <= 25 ms on a realistic "
            "100-process desktop workload in KVM."
        ),
        "acceptance_criteria": (
            "IMTR >= 96%, BTFR <= 1%, BEEP >= 90%, cpu_duty_pct <= 0.25%, scan_p99_ms <= 25 ms, swap_in = 0. "
            "(Predicted REJECTED under Law 2—providing the empirical reference energy baseline E_ref_bruteforce.)"
        ),
        "mechanism": (
            "Read all resident readable VMAs per process each tick via process_vm_readv without VMA-epoch "
            "skipping or dirty-page gating, measuring exact DRAM bytes, syscalls, CPU duty, and Horowitz energy."
        ),
    },
    {
        "id": "H3",
        "cycle": "S5-C1",
        "title": "Metadata-Filtered RWX/memfd/Deleted VMA Scanner (M2 — Precision & Stealth Adequacy Test)",
        "owner_agent": "Memory-Introspection Systems Architect",
        "branch": "research/memory-inspector-v1",
        "status": "PROPOSED",
        "problem": (
            "Filtering reads to only rwxp, memfd:, and (deleted) VMAs dramatically cuts DRAM traffic, "
            "and is the most common industry heuristic in lightweight Linux memory scanners."
        ),
        "hypothesis": (
            "RWX/memfd-only filtering will cut DRAM energy dramatically (BEEP >= 80%) but will suffer "
            "structural evasion gaps (IMTR < 70%, EVSR < 60%) against W^X two-step RW->RX shellcode, "
            "in-place CoW .text patching, GOT/PLT hijacking, sleep obfuscation, and benign libffi RWX FPR."
        ),
        "null_hypothesis": (
            "H0: RWX/memfd-only VMA filtering achieves >= 95% IMTR/EVSR and <= 1% BTFR without needing "
            "CoW-scar detection, temporal flip tracking, or JIT discrimination."
        ),
        "acceptance_criteria": (
            "IMTR >= 96%, BTFR <= 1%, EVSR >= 95%, CIFA >= 95%, BEEP >= 90%, NDPS = 100%."
        ),
        "mechanism": (
            "Inspect only VMAs containing 'wx', '/memfd:', or '(deleted)' in /proc/<pid>/maps."
        ),
    },
    {
        "id": "H4",
        "cycle": "S5-C2",
        "title": "HearthMem 3-Tier Dual-Plane Differential Memory Inspector (M3: VMA-Epoch + CoW-Scar + Resident Scatter-Gather + JIT Discriminator + HearthProbe Bridge)",
        "owner_agent": "Memory-Introspection Systems Architect",
        "branch": "research/memory-inspector-v1",
        "status": "PROPOSED",
        "problem": (
            "HearthAV needs a single battery-optimized architecture that (a) scans all running executables "
            "(including deleted & memfd) once per binary identity, (b) catches W^X two-step injection, "
            "CoW .text patching, headerless reflective ELF, unpacked-in-RAM payloads, GOT/PLT hijacks, "
            "sleep obfuscation, and AI-APT fileless implants, (c) maintains 0% FPR on libffi/JIT/tmpfs, "
            "(d) works gracefully under default Yama ptrace_scope=1, and (e) skips >90% of DRAM reads on idle ticks."
        ),
        "hypothesis": (
            "Uniting (1) Tier-0 SRAM-cached VMA-epoch topology skipping + cached /proc/<pid>/exe HearthProbe "
            "scanning + smaps Anonymous>0 / pagemap bit-61 file=0 CoW-scar oracle (immune to tmpfs "
            "Private_Dirty FPs) + temporal RX<->RW flip tracking, (2) Tier-1 resident-only (pagemap bit-63) "
            "single-syscall process_vm_readv scatter-gather with zero SIGSTOP, and (3) Tier-2 disk-vs-memory "
            ".text diff + GOT/PLT target audit + JIT-vs-shellcode structural discriminator + privacy-safe "
            "HearthProbe Stage 1-3 bridge will achieve IMTR >= 96%, BTFR <= 1%, EVSR >= 95%, CIFA >= 95%, "
            "BEEP >= 92% (>= 25x energy reduction vs M1, >90% DRAM skip, <= 0.25% CPU duty, 0 swap-ins), "
            "NDPS = 100%, FRLA = 100% (p99 <= 25 ms)."
        ),
        "null_hypothesis": (
            "H0: The 3-tier architecture fails to simultaneously achieve >= 96% IMTR/EVSR, <= 1% BTFR, "
            "and >= 90% BEEP (<= 0.25% CPU duty), or suffers privacy/TOCTOU/p99 regressions."
        ),
        "acceptance_criteria": (
            "IMTR >= 96%, BTFR <= 1% (target 0%), EVSR >= 95%, CIFA >= 95%, BEEP >= 90%, NDPS = 100%, "
            "FRLA = 100%, scan_p99_ms <= 25 ms, swap_in = 0, ZREG = 100%."
        ),
        "mechanism": (
            "Zero-dependency Python 3.10+ stdlib + libc ctypes process_vm_readv + /proc/{maps,smaps,pagemap,exe} "
            "integrated with HearthProbe Stage 1-3 & HearthImmune telemetry."
        ),
    },
    {
        "id": "H5",
        "cycle": "S5-C2",
        "title": "Active clear_refs(4) Soft-Dirty PTE Reset Ablation vs Passive smaps/pagemap Epoch Diffing (M4 vs M3)",
        "owner_agent": "Memory-Introspection Systems Architect",
        "branch": "research/memory-inspector-v1",
        "status": "PROPOSED",
        "problem": (
            "Writing '4' to /proc/<pid>/clear_refs enables hardware PTE soft-dirty write tracking per page, "
            "but triggers kernel page-table walks, write-protect faults, and TLB shootdowns on busy targets "
            "(and can conflict with CRIU/checkpointing tools)."
        ),
        "hypothesis": (
            "Targeted selective clear_refs(4) ONLY on flagged suspicious/watching processes will improve "
            "incremental dirty-page localization on multi-MB anonymous buffers, whereas unconditional "
            "blanket clear_refs(4) on all 100 desktop processes will degrade target throughput/CPU energy "
            "compared to passive smaps/VMA-epoch gating (M3)."
        ),
        "null_hypothesis": (
            "H0: Blanket clear_refs(4) across all processes beats passive M3 in battery energy with zero "
            "target perturbation, OR selective soft-dirty offers no incremental advantage over M3."
        ),
        "acceptance_criteria": (
            "Controlled KVM ablation measuring both inspector energy AND target-process soft-dirty page-fault "
            "overhead (minor faults delta, CPU delta, DRAM bytes saved) on busy benign workers vs stealth mutators."
        ),
        "mechanism": (
            "Measure /proc/<pid>/stat minor-fault deltas and Horowitz energy across M3 (passive), M4a "
            "(blanket clear_refs), and M4b (selective suspicious-only soft-dirty) inside Linux 6.8 KVM."
        ),
    },
]


def main() -> int:
    for h in HYPOTHESES:
        tr.upsert_hypothesis(h)
    tr.append_event(
        "HYPOTHESES_REGISTERED",
        "Coordinator",
        f"Registered {len(HYPOTHESES)} falsifiable Session 5 hypotheses (H1-H5) with explicit H0 null hypotheses and numeric KVM gates.",
    )
    print(f"Registered {len(HYPOTHESES)} hypotheses into {tr.HYPOTHESES_FILE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
