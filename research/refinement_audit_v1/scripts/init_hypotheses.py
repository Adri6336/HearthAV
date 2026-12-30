#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pre-register falsifiable hypotheses H1-H7 (Law 1) before production edits."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

TRACKER = Path(__file__).resolve().parent / "research_tracker_ra1.py"

HYPOTHESES = [
    (
        "H1",
        "C1",
        "Rust GNU ar // string-table parsing removes archive.path_traversal & carve.embedded_elf cascade",
        "Implementing SVR4 // long-name parsing and skipping carve_non_zero_magics on clean root ar archives does not eliminate benign ar traversal/carve FPs or breaks detection of // hidden ../ traversal.",
    ),
    (
        "H2",
        "C2",
        "ELF SHT_NOBITS .debug, Linux-host W^X e_machine, COM32R ABI & carved-ELF precision (Py↔Rs)",
        "Structural ELF/COM32R/UEFI gating fails to suppress detached .debug, DSP/MCU firmware, SYSLINUX COM32R, and ET_REL/UEFI carve FPs or reduces recall on Linux-host RWX / SHT_PROGBITS init_array / polyglot ELF payloads.",
    ),
    (
        "H3",
        "C3",
        "Validated .mo magic gate, compressed stream virtual-path preservation & troff/doc suppression (Py↔Rs)",
        "Adding structural GNU Gettext .mo gating, fixing !gzip/!bz2/!xz/!zstd virtual-path extraction, and syncing troff/texinfo/changelog doc suppression fails to drop .mo/.gz manpage FPs or allows spoofed-header script evasion.",
    ),
    (
        "H4",
        "C4",
        "Declarative header/policy/packaging syntax gating + Stage 2 signal-name & Ruby/Perl parity (Py↔Rs)",
        "Call-syntax gating for memfd_create/fexecve/ptrace, write-verb gating for systemd_generator, declarative format guards, and Stage 2 signal-name/Ruby/Perl sync do not eliminate declarative FPs or diverge from offensive recall.",
    ),
    (
        "H5",
        "C5",
        "Stage 1 XOR precision hardening & bounded-time latency tail optimization (Py↔Rs)",
        "Hardening klen<4 XOR cribs, prefix-filtering CPython XOR loops, and bounding large-text/archive Stage 1 fan-out fail to achieve Py p99<50ms / Rs p99<15ms or miss real XOR-obfuscated payloads.",
    ),
    (
        "H6",
        "C6",
        "HearthProbe Deep v1 base-rate=0.05, MicroVM gating, .gem/.mo magic & dissonance routing",
        "Passing DEFAULT_BASE_RATE=0.05, requiring anomaly/high-dissonance for MicroVM on clean unowned files, suppressing redundant T4 tampered MicroVM, and adding ustar/.mo magic fail to reduce clean unowned risk<15 and MVM<1%.",
    ),
    (
        "H7",
        "C7",
        "HearthImmune ML v2 elapsed obs_ts decay, trusted rename calm-gate & HearthMesh role parity (Py↔Rs)",
        "Optional obs_ts elapsed-time ODE decay and trusted-origin rename_unlink_rate gate fail to bound P11/P12 max_state_norm<=0.45, fail to raise P02/P03/P08 calm-skip safely, or miss synthetic ransomware/dropper wakes.",
    ),
]


def main() -> int:
    subprocess.run([sys.executable, str(TRACKER), "init"], check=True)
    for hid, cycle, title, h0 in HYPOTHESES:
        subprocess.run(
            [
                sys.executable,
                str(TRACKER),
                "hyp",
                "--id",
                hid,
                "--cycle",
                cycle,
                "--title",
                title,
                "--h0",
                h0,
                "--status",
                "PLANNED",
            ],
            check=True,
        )
    print(f"Initialized {len(HYPOTHESES)} pre-registered hypotheses.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
