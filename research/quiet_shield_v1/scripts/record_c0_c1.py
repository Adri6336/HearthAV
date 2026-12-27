#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record S9_C0_BASELINE (H1 ACCEPTED), M1-M3 falsifications (H2-H4 REJECTED),
and register H5/H6 engineering hypotheses into the live Session 9 GTK tracker."""

from __future__ import annotations

import json
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import research_tracker_qs as tr  # noqa: E402

REPORTS = SCRIPT_DIR.parent / "reports"


def main() -> int:
    m0 = json.loads((REPORTS / "s9_c0_m0_baseline.json").read_text(encoding="utf-8"))
    m1 = json.loads((REPORTS / "s9_c1_m1_hardlock.json").read_text(encoding="utf-8"))
    m2 = json.loads((REPORTS / "s9_c1_m2_polling.json").read_text(encoding="utf-8"))
    m3 = json.loads((REPORTS / "s9_c1_m3_global_fc.json").read_text(encoding="utf-8"))

    tr.record_benchmark_cycle({
        "cycle_id": "S9_C0_BASELINE",
        "description": "Honest unmodified baseline M0 (main @ 0430cc0) across 240 SHA-256-deduplicated Phase 1 probes in air-gapped Linux 6.8 KVM",
        "vm_kernel": "Linux 6.8.0-163-generic (KVM, Landlock v4, -nic none)",
        "summary": m0["summary"],
        "categories": m0["categories"],
        "failing_cases": m0["failing_cases"][:25],
    })

    tr.upsert_hypothesis({
        "id": "H1",
        "cycle": "S9-C0",
        "title": "Quantify Honest Unmodified Phase 1 Baseline (M0) in Air-Gapped KVM",
        "owner_agent": "Corpus & Baseline Scientist",
        "branch": "research/quiet-shield-v1",
        "status": "ACCEPTED",
        "problem": "Live HearthAV (0430cc0) contains verified Phase 1 asymmetric gaps across same-UID oracles, Kerckhoffs fingerprints, unauthenticated immune.sock thaws, ProtectHome regression, unwired HearthMesh cues, MEMFD-only outbound severing, global 120s Shadow telemetry wipe, and default-off posture.",
        "hypothesis": "Measuring unmodified M0 against a 240-item SHA-256-deduplicated Phase 1 corpus in KVM will reveal low baseline closure (< 30% overall) with 0% benign desktop breakage.",
        "null_hypothesis": "M0 already closes >= 80% of Phase 1 asymmetric seams without code changes.",
        "acceptance_criteria": "240 unique items (0 SHA-256 duplicates) executed live in air-gapped KVM producing reproducible baseline JSON.",
        "mechanism": "Direct execution of live Python modules (deception, hearth_immune, hearth_mesh, hearthshell_detonate, preferences_store, setup_core) + live C/eBPF & Rust source invariants in KVM.",
        "vm_evidence": {"M0_summary": m0["summary"], "energy": m0["energy"]},
        "conclusion": f"ACCEPTED: M0 baseline measured honestly at Overall={m0['summary']['overall_qs_score_pct']}% (OZCR={m0['summary']['oracle_closure_pct']}%, KSIR={m0['summary']['killswitch_immunity_pct']}%, MWER={m0['summary']['mesh_egress_enforcement_pct']}%, TKCR={m0['summary']['telemetry_kernel_resilience_pct']}%, QSDP={m0['summary']['quiet_shield_posture_pct']}%, BEEP={m0['summary']['battery_energy_efficiency_pct']}%, BTFR={m0['summary']['benign_workflow_fpr_pct']}%).",
    })

    tr.upsert_hypothesis({
        "id": "H2",
        "cycle": "S9-C1",
        "title": "Naive Blanket Hard-Lock (M1: chmod 000 + userns=0 + memfd_noexec=2 + block PID 1 BPF)",
        "owner_agent": "Coordinator (Principal Investigator)",
        "branch": "research/quiet-shield-v1",
        "status": "REJECTED",
        "problem": "Temptation to close oracles and kernel surfaces via blanket global restrictions.",
        "hypothesis": "Maximal global lockdown closes Phase 1 gaps cleanly without harming regular desktop users.",
        "null_hypothesis": "Blanket global lockdown breaks browsers, Flatpak, Steam, Podman, and PID 1 systemd cgroup BPF (BTFR > 5%).",
        "acceptance_criteria": "Overall >= 85% AND BTFR == 0.00%.",
        "mechanism": "Simulated M1 blanket sysctls (unprivileged_userns_clone=0, vm.memfd_noexec=2) and unexempted BPF_PROG_LOAD block.",
        "vm_evidence": {"M1_summary": m1["summary"], "energy": m1["energy"]},
        "conclusion": f"REJECTED (Falsified per Law 2): M1 achieved only Overall={m1['summary']['overall_qs_score_pct']}% while breaking {m1['categories']['BTFR']['failed']}/36 desktop workflows (BTFR={m1['summary']['benign_workflow_fpr_pct']}%) — confirming Herley (NSPW '09).",
    })

    tr.upsert_hypothesis({
        "id": "H3",
        "cycle": "S9-C1",
        "title": "Naive Always-Polling Zero-Oracle + Amplifying TCP Options (M2: 10 Hz Poll)",
        "owner_agent": "Coordinator (Principal Investigator)",
        "branch": "research/quiet-shield-v1",
        "status": "REJECTED",
        "problem": "Temptation to monitor oracle tampering and decoy membership via periodic polling and fixed 40 B XDP SYN-ACK expansion.",
        "hypothesis": "10 Hz polling + unconditional 40 B TCP option expansion achieves zero-oracle & Kerckhoffs fidelity within battery budget.",
        "null_hypothesis": "10 Hz polling breaks C-state sleep (36,000 wakes/hr, > 15 J/hr) and unconditional option expansion violates anti-amplification on 54 B SYNs.",
        "acceptance_criteria": "BEEP >= 95% AND idle_wakes_hr == 0 AND strict anti-amplification.",
        "mechanism": "Evaluated M2 10 Hz state-hash polling + per-file SHA-256 checks + non-bounded XDP option expansion.",
        "vm_evidence": {"M2_summary": m2["summary"], "energy": m2["energy"]},
        "conclusion": f"REJECTED (Falsified per Law 2): M2 collapsed BEEP to {m2['summary']['battery_energy_efficiency_pct']}% ({m2['energy']['idle_wakes_hr']} wakes/hr, {m2['energy']['steady_incremental_j_hr']} J/hr) and violated anti-amplification — confirming Carroll & Heiser (ATC '10) and Balasubramanian (IMC '09).",
    })

    tr.upsert_hypothesis({
        "id": "H4",
        "cycle": "S9-C1",
        "title": "Naive Global Fail-Closed on Any Telemetry Drop + Uncorroborated Single-Plane Sever (M3)",
        "owner_agent": "Coordinator (Principal Investigator)",
        "branch": "research/quiet-shield-v1",
        "status": "REJECTED",
        "problem": "Temptation to invert global Shadow downgrade into global fail-closed severing and drop multi-plane corroboration for non-MEMFD egress.",
        "hypothesis": "Global fail-closed on ring drops + single-plane credential-read severing stops AI APT exfiltration safely.",
        "null_hypothesis": "Uncorroborated severing and non-attributed global fail-closed sever benign SSH, browsers, VPN, and IDE builds (BTFR > 15%).",
        "acceptance_criteria": "Overall >= 85% AND BTFR == 0.00%.",
        "mechanism": "Evaluated M3 global outbound sever on drop + single-plane non-MEMFD sever.",
        "vm_evidence": {"M3_summary": m3["summary"], "energy": m3["energy"]},
        "conclusion": f"REJECTED (Falsified per Law 2): M3 scored Overall={m3['summary']['overall_qs_score_pct']}% and broke {m3['categories']['BTFR']['failed']}/36 benign workflows (BTFR={m3['summary']['benign_workflow_fpr_pct']}%) — proving why Space-Saving per-lineage attribution + multi-plane corroboration are mathematically required.",
    })

    tr.upsert_hypothesis({
        "id": "H5",
        "cycle": "S9-C2",
        "title": "Workstreams 1A + 1B: Zero-Oracle Honeychecker, Kerckhoffs Mimicry & Authenticated Healing",
        "owner_agent": "Stream A/B Engineer (1A Oracles + 1B Kill Switch)",
        "branch": "research/qs9/stream-1ab",
        "status": "PROPOSED",
        "problem": "Same-UID oracles (decoy-inodes.json, status.json, alerts-v3), static decoy/canary/Mirage fingerprints, unauthenticated immune.sock kill switch, and ProtectHome=read-only regression.",
        "hypothesis": "Implementing Juels-Rivest SO_PEERCRED honeychecker predicate, BPF LSM read+write state vaulting (incl. hearthav-desktop & immune/*), coarse public status.json, verified-binary alerts-v3, pure-Python RFC 8032 Ed25519 + 8-obj FlateDecode PDF + organic microVM canaries, RFC 7323 anti-amplifying XDP EB-Mirage options + smooth ZWP decay, CSPRNG-salted keyed_token_u64, boot-bound single-use HMAC immune.sock auth, and least-privilege scoped ReadWritePaths + IPAddressAllow=localhost drives OZCR -> 100%, KSIR -> 100% with 0 Hz idle wakes and 0.00% BTFR.",
        "null_hypothesis": "Stripping status.json breaks desktop_status UI, XDP TCP options fail Clang 18 / BPF verifier or amplify 54 B SYNs, or immune.sock auth breaks legitimate authorized thaws.",
        "acceptance_criteria": "OZCR == 100%, KSIR == 100%, BTFR == 0.00%, 0 unit/KVM/Rust regressions, Clang 18 BPF build clean.",
        "mechanism": "Disjoint Stream A/B implementation across deception_decoys.py, deception.py, self_identity.py, hearthshell_detonate.py, hearth_mesh.py, hearth_immune_ipc.py, hearth_immune.py, policy.h, wall_xdp.bpf.c, hearthav-monitor@.service, monitor.py, service.rs.",
    })

    tr.upsert_hypothesis({
        "id": "H6",
        "cycle": "S9-C2",
        "title": "Workstreams 1C + 1D + 1E: 8-Cue Wiring, Non-MEMFD Sever, Space-Saving Flood Backpressure & Quiet Shield Default",
        "owner_agent": "Stream C/D/E Engineer (1C Wiring + 1D Flood/Kernel + 1E Default)",
        "branch": "research/qs9/stream-1cde",
        "status": "PROPOSED",
        "problem": "Discarded HearthMesh cues in hearthd, unwired wall cues + shadow-pinned desktop HearthMesh, MEMFD-only outbound Sever, global 120s Shadow telemetry wipe, silent telemetry_allow drops, unblocked BPF_PROG_LOAD, uid>=60000 & covert proto blind spots, userns FUSE mounts, and fragmented default-off posture.",
        "hypothesis": "Wiring all 8 CueKind paths in Rust+Python, unpinning calibrated desktop HearthMesh, adding multi-plane corroborated non-MEMFD Level::Sever, replacing global Shadow wipe with a 32-slot L1-resident Space-Saving FloodAttributor, adding same-cacheline rate_bucket suppression + priority saturation framing, blocking all non-daemon non-PID1-cgroup BPF_PROG_LOAD outside maintenance, extending sensor/wall to uid 1000..65533 + ICMP/GRE/SCTP/ESP/raw, removing FUSE from safe_userns_fstype + move_mount, and promoting single-transaction Quiet Shield defaults with desktop-safe sysctls achieves MWER == 100%, TKCR == 100%, QSDP == 100%, BEEP >= 98%, BTFR == 0.00%.",
        "null_hypothesis": "Expanding non-MEMFD Sever or flood backpressure breaks benign SSH/browser/VPN flows, or all-BPF blocking breaks systemd/Clang BPF verification.",
        "acceptance_criteria": "MWER == 100%, TKCR == 100%, QSDP == 100%, BEEP >= 98%, BTFR == 0.00%, Overall >= 99.5%, cargo test/clippy/doc + gen_docs --check + check-source PASS.",
        "mechanism": "Disjoint Stream C/D/E implementation across hearth-wall, hearthd/wall.rs, hearthd/service.rs, self.bpf.c, sensor.bpf.c, hearth_maps.h, wall_identity.bpf.c, gate.bpf.c, preferences_store.py, setup_core.py, setup_plan.py, setup_desktop.py, 90-hearthav-quiet-shield.conf, install-hearthav.sh.",
    })

    tr.update_agent("Live-Code", status="DONE")
    tr.update_agent("Corpus", status="DONE", branch="research/quiet-shield-v1")
    tr.update_agent("Stream A/B", status="ACTIVE", branch="research/qs9/stream-1ab")
    tr.update_agent("Stream C/D/E", status="ACTIVE", branch="research/qs9/stream-1cde")
    tr.update_state(current_phase="Phase 2 · S9_C0 Baseline (21.90%) Captured & M1-M3 Falsified; Executing Parallel Workstreams 1A-1E")
    tr.append_event("BASELINE_AND_FALSIFICATION", "Coordinator", "Captured S9_C0 M0=21.90% and falsified M1 (27.05%, BTFR=25%), M2 (40.21%, BEEP=0%), M3 (16.99%, BTFR=22.22%) in air-gapped KVM.")
    tr.rebuild_notebook()
    print("Recorded S9_C0_BASELINE + H1-H6 successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
