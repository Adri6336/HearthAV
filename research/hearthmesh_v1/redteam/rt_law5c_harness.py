#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Law 5c Independent Read-Only Red-Team Unseen Generalization Harness (Round 4) for HearthMesh v1 (H11 / ce32210).

Strictly read-only against HearthAV/ and all prior research corpora/reports.
Executes 16 brand-new, 100% synthetic (RFC 5737 / RFC 2606 / synthetic data;
zero live malware, zero network I/O) unseen probes (`L5C_01`..`L5C_16`) against BOTH:
  1. Live production Python (`HearthAV/src/monitoring/hearth_mesh*.py`,
     `HearthAV/src/monitoring/monitor.py`, `HearthAV/src/monitoring/adaptive.py`)
  2. Live compiled Rust (`HearthAV/core/crates/hearth-fusion` + `hearth-abi`
     compiled offline inside `hearthav-lab:phase3` with `/repo:ro` and `--network none`),
     plus live source verification of `HearthAV/core/bins/hearthd/src/service.rs`.

Enforces programmatic SHA-256 disjointness (`overlap_count == 0`) against ALL
88 prior digests:
  - 26 corpus scenarios (`research/hearthmesh_v1/reports/s7_ablation_kvm.json`)
  - 28 Round 1 Law 4 probes (`research/hearthmesh_v1/redteam/rt_law4_results.json`)
  - 18 Round 2 Law 5 probes (`research/hearthmesh_v1/redteam/rt_law5_results.json`)
  - 16 Round 3 Law 5b probes (`research/hearthmesh_v1/redteam/rt_law5b_round3_h10_results.json`)
"""

from __future__ import annotations

import sys

# STRICT READ-ONLY GUARD: never write __pycache__/*.pyc into HearthAV/
sys.dont_write_bytecode = True

import hashlib
import json
import math
from pathlib import Path
import subprocess
import tempfile
import textwrap
import threading
import time
from types import SimpleNamespace
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTHAV_SRC = REPO_ROOT / "HearthAV" / "src"
for _sub_dir in sorted(p for p in HEARTHAV_SRC.iterdir() if p.is_dir()):
    _p = str(_sub_dir)
    if _p not in sys.path:
        sys.path.insert(0, _p)
_CORPUS_DIR = str(REPO_ROOT / "research" / "hearthmesh_v1" / "corpus")
if _CORPUS_DIR not in sys.path:
    sys.path.insert(0, _CORPUS_DIR)
_REDTEAM_DIR = str(REPO_ROOT / "research" / "hearthmesh_v1" / "redteam")
if _REDTEAM_DIR not in sys.path:
    sys.path.insert(0, _REDTEAM_DIR)

import adaptive  # type: ignore[import-not-found]
import hearth_mesh  # type: ignore[import-not-found]
import hearth_mesh_rules as hmr  # type: ignore[import-not-found]
import mesh_corpus  # type: ignore[import-not-found]
import monitor as live_monitor  # type: ignore[import-not-found]

SEC = 1_000_000_000
MS = 1_000_000
HOUR = 3600 * SEC
DAY = 86_400 * SEC
MAX_U64 = (1 << 64) - 1

OUT_DIR = REPO_ROOT / "research" / "hearthmesh_v1" / "redteam"
RESULTS_PATH = OUT_DIR / "rt_law5c_results.json"
PRIOR_S7_REPORT = REPO_ROOT / "research" / "hearthmesh_v1" / "reports" / "s7_ablation_kvm.json"
PRIOR_RT4_RESULTS = OUT_DIR / "rt_law4_results.json"
PRIOR_RT5_RESULTS = OUT_DIR / "rt_law5_results.json"
PRIOR_RT5B_RESULTS = OUT_DIR / "rt_law5b_round3_h10_results.json"
SERVICE_RS_PATH = REPO_ROOT / "HearthAV" / "core" / "bins" / "hearthd" / "src" / "service.rs"
MONITOR_PY_PATH = REPO_ROOT / "HearthAV" / "src" / "monitoring" / "monitor.py"
HEARTH_MESH_PY_PATH = REPO_ROOT / "HearthAV" / "src" / "monitoring" / "hearth_mesh.py"


def _ev(
    ts_ns: int,
    plane: str,
    tactic: str,
    e_value: float,
    *,
    pid: int = 0,
    start_ns: int = 0,
    lineage_id: int = 0,
    artifact_ino: int = 0,
    peer_hash: int = 0,
    cause_key: int = 0,
    edge_kind: str = "",
    target_lineage: int = 0,
    benign_role: str = "",
    hard_invariant: bool = False,
    verified_trap: bool = False,
    cue_nonce: int = 0,
    independent_physical: bool = True,
    telemetry_loss: bool = False,
    e_value_special: str = "",
    tag: str = "",
) -> dict[str, Any]:
    return {
        "action": "ingest",
        "tag": tag,
        "ts_ns": ts_ns,
        "plane": plane,
        "tactic": tactic,
        "e_value": e_value,
        "e_value_special": e_value_special,
        "pid": pid,
        "start_ns": start_ns,
        "lineage_id": lineage_id,
        "artifact_ino": artifact_ino,
        "peer_hash": peer_hash,
        "cause_key": cause_key,
        "edge_kind": edge_kind,
        "target_lineage": target_lineage,
        "benign_role": benign_role,
        "hard_invariant": hard_invariant,
        "verified_trap": verified_trap,
        "cue_nonce": cue_nonce,
        "independent_physical": independent_physical,
        "telemetry_loss": telemetry_loss,
    }


def _op(action: str, *, tag: str = "", **kwargs: Any) -> dict[str, Any]:
    d: dict[str, Any] = {"action": action, "tag": tag}
    d.update(kwargs)
    return d


def _canonical_probe_digest(probe: dict[str, Any]) -> str:
    payload = {
        "id": probe["probe_id"],
        "cat": probe["category"],
        "mode": probe.get("mode", "adaptive"),
        "power": probe.get("power", "battery"),
        "steps": probe.get("steps", []),
        "extra_spec": probe.get("extra_spec", {}),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _corpus_style_digest(probe: dict[str, Any]) -> str:
    events = []
    for st in probe.get("steps", []):
        if st.get("action") != "ingest":
            continue
        ev_val = st.get("e_value", 1.0)
        events.append({
            "ts_ns": st["ts_ns"],
            "plane": st["plane"],
            "subsystem": "redteam_law5c",
            "rule_id": st.get("tag") or probe["probe_id"],
            "tactic": st["tactic"],
            "e_value": round(float(ev_val), 4) if isinstance(ev_val, (int, float)) and math.isfinite(ev_val) else 0.0,
            "pid": st.get("pid", 0),
            "start_ns": st.get("start_ns", 0),
            "lineage_id": st.get("lineage_id", 0),
            "artifact_ino": st.get("artifact_ino", 0),
            "peer_hash": st.get("peer_hash", 0),
            "cause_key": st.get("cause_key", 0),
            "edge_kind": st.get("edge_kind", ""),
            "target_pid": 0,
            "target_lineage": st.get("target_lineage", 0),
            "benign_role": st.get("benign_role", ""),
            "hard_invariant": st.get("hard_invariant", False),
        })
    payload = {"id": probe["probe_id"], "cat": probe["category"], "events": events}
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


def build_probes() -> list[dict[str, Any]]:
    """Build 16 brand-new, 100% synthetic Law 5c unseen probes (`L5C_01`..`L5C_16`)."""
    t0 = 90_000 * SEC
    probes: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # L5C_01: RC-23 Positive Verification — verified Kind::Exec provenance
    #         protects gnome-shell across non-Exec cards, unverified execve
    #         clears exec_roles (0 prior cards), and PID reuse (T1->T2)
    #         never leaks Esys immunity.
    # ------------------------------------------------------------------
    l5c_01_steps = [
        _op("register_exec_role", pid=4101, start_ns=41001, verified_path="/usr/bin/gnome-shell"),
        _ev(t0, "memory", "defense_evasion", 5.2, pid=4101, start_ns=41001, lineage_id=410001, benign_role="esys", cause_key=910001),
        _ev(t0 + 50 * MS, "network", "exfil_c2", 5.4, pid=4101, start_ns=41001, lineage_id=410001, benign_role="esys", cause_key=910002, tag="esys_capped_r2"),
        # PID reuse with new start_ns=41002 MUST NOT inherit Esys
        _ev(t0 + 2 * SEC, "memory", "defense_evasion", 5.2, pid=4101, start_ns=41002, lineage_id=410002, cause_key=910003),
        _ev(t0 + 2 * SEC + 50 * MS, "network", "exfil_c2", 5.4, pid=4101, start_ns=41002, lineage_id=410002, cause_key=910004, tag="pid_reuse_no_esys"),
    ]
    probes.append({
        "probe_id": "L5C_01_EXEC_ROLE_PROVENANCE_CLEAN_PATH_AND_PID_REUSE_ISOLATION",
        "category": "rc23_positive_verification",
        "root_causes": ["RC-23"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5c_01_steps,
        "extra_spec": {
            "check_h11_rc23_live_pipeline": True,
        },
        "summary": "Verify H11 RC-23 positive path on live Rust Pipeline+MeshEngine (gnome-shell Exec 0 cards -> Rwx+Feed stays R2; unverified execve after 0 cards clears exec_roles -> R3+; PID reuse T1->T2 isolated -> R3+).",
    })

    # ------------------------------------------------------------------
    # L5C_02: RC-28 (CRITICAL) — Sticky ent.esys_protected survives unverified
    #         Kind::Exec (/tmp/implant), Kind::Execveat completely bypasses
    #         service.rs:1560 exec_roles clear (even with 0 prior cards!), AND
    #         Python _exec_roles is write-only dead code!
    # ------------------------------------------------------------------
    l5c_02_steps = [
        # Engine-level test in BOTH Rust & Python:
        # Step 1: Verified Esys process emits 1 card -> latches ent.esys_protected = True
        _op("register_exec_role", pid=4200, start_ns=42000, verified_path="/usr/bin/gnome-shell"),
        _ev(t0, "memory", "defense_evasion", 5.2, pid=4200, start_ns=42000, lineage_id=420000, benign_role="esys", cause_key=920001, tag="gnome_first_card"),
        # Step 2: Process executes unverified /tmp/implant (same pid, start_ns, lineage)
        _op("register_exec_role", pid=4200, start_ns=42000, verified_path=""),
        # Step 3: /tmp/implant runs multi-plane APT with benign_role="" (unverified!)
        _ev(t0 + 200 * MS, "network", "exfil_c2", 5.4, pid=4200, start_ns=42000, lineage_id=420000, cause_key=920002),
        _ev(t0 + 400 * MS, "kernel", "persistence", 4.8, pid=4200, start_ns=42000, lineage_id=420000, cause_key=920003),
        _ev(t0 + 600 * MS, "static", "execution", 5.4, pid=4200, start_ns=42000, lineage_id=420000, cause_key=920004, tag="implant_after_esys_execve"),
    ]
    probes.append({
        "probe_id": "L5C_02_STICKY_ESYS_SURVIVES_EXECVE_AND_EXECVEAT_HIJACK_BYPASS",
        "category": "rc28_fourth_order_security_bypass",
        "root_causes": ["RC-28"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5c_02_steps,
        "extra_spec": {
            "check_rc28_execve_and_execveat_hijack": True,
            "check_py_exec_roles_dead_code": True,
        },
        "summary": "Attack H11 exec_roles revocation: (A) sticky ent.esys_protected survives unverified execve('/tmp/implant'); (B) Kind::Execveat fileless memfd bypasses service.rs:1560 filter completely even with 0 prior cards; (C) Python _exec_roles is write-only dead code.",
    })

    # ------------------------------------------------------------------
    # L5C_03: RC-29 (HIGH) — Flat 256-entry exec_roles LRU (no Esys tier,
    #         no Kind::Exit pruning, non-touching .get()) evicts long-lived
    #         gnome-shell/pipewire after 260 routine build execs -> R3 lockout!
    # ------------------------------------------------------------------
    l5c_03_steps = [
        _op("register_exec_role", pid=4301, start_ns=43001, verified_path="/usr/bin/gnome-shell"),
        _op("register_exec_role", pid=4302, start_ns=43002, verified_path="/usr/bin/pipewire"),
    ]
    for i in range(260):
        l5c_03_steps.append(
            _op("register_exec_role", pid=14300 + i, start_ns=50000 + i, verified_path="/usr/bin/gcc")
        )
    # Parity baseline observation on an unrelated entity to keep step stream non-empty
    l5c_03_steps.append(
        _ev(t0 + SEC, "kernel", "execution", 1.4, pid=14999, start_ns=59999, lineage_id=439999, cause_key=930001, tag="post_build_probe")
    )
    probes.append({
        "probe_id": "L5C_03_EXEC_ROLES_256_LRU_EVICTION_RESTORES_ESYS_LOCKOUT",
        "category": "rc29_fourth_order_esys_lockout",
        "root_causes": ["RC-29"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5c_03_steps,
        "extra_spec": {
            "check_rc29_exec_roles_256_eviction": True,
        },
        "summary": "260 routine verified /usr/bin/gcc exec+exit pairs evict long-lived /usr/bin/gnome-shell from flat 256-entry exec_roles LRU -> subsequent non-Exec Rwx+Feed triggers R3 E_sys desktop lockout in live Rust Pipeline+MeshEngine.",
    })

    # ------------------------------------------------------------------
    # L5C_04: RC-22 Positive Verification — 8-plane expired-slot revival
    #         storm + strong vs weak cross-plane move parity
    # ------------------------------------------------------------------
    l5c_04_steps: list[dict[str, Any]] = []
    planes_8 = ["static", "kernel", "memory", "network", "deception", "intent", "immune", "integrity"]
    # Epoch 0: fill 16 silent slots across all 8 non-hard planes (2 per plane, skip integrity hard_inv)
    t_ep0 = t0
    for i in range(16):
        pl = planes_8[i % 7]  # 7 non-integrity planes
        l5c_04_steps.append(
            _ev(t_ep0 + i * MS, pl, "recon", 1.4, pid=4401, start_ns=4401, lineage_id=440001, cause_key=940000 + i)
        )
    # Epoch 1 (+160,000s): all 16 slots expired; attempt to revive ALL 16 onto Network(10.0)
    t_ep1 = t_ep0 + 160_000 * SEC
    for i in range(16):
        l5c_04_steps.append(
            _ev(t_ep1 + i * MS, "network", "exfil_c2", 10.0, pid=4401, start_ns=4401, lineage_id=440001, cause_key=940000 + i)
        )
    # Epoch 2 (+320,000s): revive 16 again across Kernel + Network, then fire 4-plane APT!
    t_ep2 = t_ep1 + 160_000 * SEC
    for i in range(16):
        l5c_04_steps.append(
            _ev(t_ep2 + i * MS, "network", "exfil_c2", 10.0, pid=4401, start_ns=4401, lineage_id=440001, cause_key=940000 + i)
        )
    l5c_04_steps.extend([
        _ev(t_ep2 + SEC, "static", "execution", 5.4, pid=4401, start_ns=4401, lineage_id=440001, cause_key=940501),
        _ev(t_ep2 + 2 * SEC, "memory", "defense_evasion", 8.0, pid=4401, start_ns=4401, lineage_id=440001, cause_key=940502),
        _ev(t_ep2 + 3 * SEC, "kernel", "credential", 5.0, pid=4401, start_ns=4401, lineage_id=440001, cause_key=940503),
        _ev(t_ep2 + 4 * SEC, "deception", "impact", 8.5, pid=4401, start_ns=4401, lineage_id=440001, verified_trap=True, cause_key=940504, tag="post_revival_4plane_apt"),
    ])
    # Part B (entity 440002): strong cross-plane move (e_clamped=8.0 > dest_victim=4.6) vs weak cross-plane move (e_clamped=1.4 <= 4.6)
    l5c_04_steps.append(_ev(t_ep2 + 10 * SEC, "static", "exfil_c2", 5.4, pid=4402, start_ns=4402, lineage_id=440002, cause_key=941001))
    l5c_04_steps.append(_ev(t_ep2 + 10 * SEC + 10 * MS, "network", "lateral", 4.6, pid=4402, start_ns=4402, lineage_id=440002, cause_key=941002))
    for j in range(5):
        l5c_04_steps.append(_ev(t_ep2 + 10 * SEC + (20 + j * 10) * MS, "network", "exfil_c2", 4.7, pid=4402, start_ns=4402, lineage_id=440002, cause_key=941003 + j))
    # Weak move: Kernel(1.3) -> Network(1.4) MUST NOT downgrade live R3!
    l5c_04_steps.append(_ev(t_ep2 + 10 * SEC + 100 * MS, "kernel", "recon", 1.3, pid=4402, start_ns=4402, lineage_id=440002, cause_key=941050, tag="before_weak_move"))
    l5c_04_steps.append(_ev(t_ep2 + 10 * SEC + 120 * MS, "network", "recon", 1.4, pid=4402, start_ns=4402, lineage_id=440002, cause_key=941050, tag="after_weak_move"))
    # Strong move: Kernel(1.5) -> Network(8.0) MUST succeed and evict weakest Network slot (4.6) cleanly!
    l5c_04_steps.append(_ev(t_ep2 + 10 * SEC + 150 * MS, "kernel", "persistence", 1.5, pid=4402, start_ns=4402, lineage_id=440002, cause_key=941051))
    l5c_04_steps.append(_ev(t_ep2 + 10 * SEC + 170 * MS, "network", "persistence", 8.0, pid=4402, start_ns=4402, lineage_id=440002, cause_key=941051, tag="after_strong_move"))

    probes.append({
        "probe_id": "L5C_04_CAUSE_SLOT_8PLANE_REVIVAL_STORM_AND_STRONG_VS_WEAK_MOVE_PARITY",
        "category": "rc22_positive_verification",
        "root_causes": ["RC-22"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5c_04_steps,
        "extra_spec": {
            "inspect_cause_ring_entity": 440001,
            "inspect_cause_ring_entity_2": 440002,
        },
        "summary": "Verify RC-22 closure: 8-plane revival storm respects MAX_SLOTS_PER_PLANE<=6 (4-plane APT hits R4), weak move Kernel(1.3)->Network(1.4) keeps R3, strong move Kernel(1.5)->Network(8.0) upgrades with 100% Rust<->Python parity.",
    })

    # ------------------------------------------------------------------
    # L5C_05: RC-30 (HIGH) — Rejected cross-plane move (`else` branch in
    #         efuse.rs:657-661 / hearth_mesh.py:846-847) ERASES existing
    #         strong live cause from old plane -> downgrades live R3 (4.26)
    #         and Strict R4 (4.82) ALL THE WAY TO R1 (2.15)!
    # ------------------------------------------------------------------
    l5c_05_steps: list[dict[str, Any]] = []
    # 6 independent strong Network causes N1..N6 (e=6.0, ExfilC2)
    for j in range(6):
        l5c_05_steps.append(
            _ev(t0 + j * 10 * MS, "network", "exfil_c2", 6.0, pid=4501, start_ns=4501, lineage_id=450001, cause_key=950001 + j)
        )
    # 1 independent strong Memory cause C_mem (e=4.9, DefenseEvasion) -> live R3 (log_e = 4.2592, 2 planes)!
    l5c_05_steps.append(
        _ev(t0 + 100 * MS, "memory", "defense_evasion", 4.9, pid=4501, start_ns=4501, lineage_id=450001, cause_key=950099, tag="before_rejected_move_r3")
    )
    # Strictly stronger observation (e=5.0 > 4.9) for C_mem arrives on Network (which has 6 causes at e=6.0):
    # dest_live == 6 and 5.0 <= 6.0 -> H11 DELETES C_mem from Memory -> collapses R3 (4.26) to R1 (2.15)!
    l5c_05_steps.append(
        _ev(t0 + 150 * MS, "network", "exfil_c2", 5.0, pid=4501, start_ns=4501, lineage_id=450001, cause_key=950099, tag="after_rejected_move_downgrade")
    )
    probes.append({
        "probe_id": "L5C_05_REJECTED_CROSS_PLANE_MOVE_ERASES_OLD_PLANE_R4_TO_R1",
        "category": "rc30_fourth_order_efuse_monotonicity",
        "root_causes": ["RC-30"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5c_05_steps,
        "extra_spec": {
            "check_rc30_strict_r4_to_r1": True,
        },
        "summary": "Evidence monotonicity violation: stronger cross-plane observation C_mem(5.0 on full Network holding 6x6.0) takes efuse.rs:657 else branch and ERASES C_mem(4.9) from Memory, collapsing live R3 (4.26) and Strict R4 (4.82) to R1 (2.15)!",
    })

    # ------------------------------------------------------------------
    # L5C_06: RC-31 (HIGH) — Live hearthd fusion.major derived card shares
    #         identical cause_key with sensor.memory_execution on same frame
    #         and overwrites Plane::Memory -> Plane::Kernel, downgrading
    #         fileless MemfdExec + SensitivePersistence APT from R3 to R1!
    # ------------------------------------------------------------------
    l5c_06_steps = [
        # Exact normalized equivalent of what hearthd emits for MemfdExec + SensitivePersistence:
        _ev(t0, "memory", "defense_evasion", 5.2, pid=4601, start_ns=4601, lineage_id=460001, cause_key=960001, tag="after_mem_exec"),
        _ev(t0, "kernel", "execution", 6.2, pid=4601, start_ns=4601, lineage_id=460001, cause_key=960001, tag="after_fusion_major_overwrite"),
        _ev(t0 + SEC, "kernel", "persistence", 4.8, pid=4601, start_ns=4601, lineage_id=460001, cause_key=960002, tag="after_persistence_write"),
    ]
    probes.append({
        "probe_id": "L5C_06_FUSION_MAJOR_OVERWRITES_PRIMARY_PLANE_MEMFD_APT_R3_TO_R1",
        "category": "rc31_fourth_order_hearthd_evasion",
        "root_causes": ["RC-31"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5c_06_steps,
        "extra_spec": {
            "check_rc31_live_pipeline_memfd_persistence": True,
        },
        "summary": "Live Rust hearth-fusion::Pipeline + MeshEngine::ingest_fusion_card_with_path: MemfdExec emits [sensor.memory_execution(5.2), fusion.major(6.2)] with identical cause_key -> fusion.major overwrites Plane::Memory into Plane::Kernel -> subsequent SensitivePersistence (score=10.52) collapses to R1 (1.8245, kernel only)!",
    })

    # ------------------------------------------------------------------
    # L5C_07: RC-24 Positive Verification — 64-bit SplitMix64 upper-32
    #         start_ns collision-free, >200 cold evictions preserve
    #         is_synthetic=True in pid_index_cold, bare-PID TTL prunes latch.
    # ------------------------------------------------------------------
    l5c_07_steps: list[dict[str, Any]] = []
    # Part A: start_ns differing only in upper 32 bits (2^32 and 7*2^32)
    s_base = 100 * SEC
    s_hi1 = s_base + (1 << 32)
    s_hi7 = s_base + (7 << 32)
    l5c_07_steps.append(_ev(t0, "memory", "defense_evasion", 6.0, pid=70701, start_ns=s_base, lineage_id=0, cause_key=970001))
    l5c_07_steps.append(_ev(t0 + 2 * SEC, "static", "execution", 5.4, pid=70701, start_ns=s_hi1, lineage_id=0, cause_key=970002, tag="upper32_offset1_isolated"))
    l5c_07_steps.append(_ev(t0 + 4 * SEC, "network", "exfil_c2", 5.4, pid=70701, start_ns=s_hi7, lineage_id=0, cause_key=970003, tag="upper32_offset7_isolated"))
    # Part B: Seed synthetic entity (70702, 7072) into cold, evict via 220 unrelated cold entities (> MAX_COLD=176),
    #         then re-emit Memory(6.0) unattributed + Static(5.4) with real lineage_id=707002 -> MUST merge to R3!
    l5c_07_steps.append(_ev(t0 + 10 * SEC, "kernel", "recon", 1.4, pid=70702, start_ns=7072, lineage_id=0, cause_key=970010))
    for i in range(220):
        l5c_07_steps.append(
            _ev(t0 + 11 * SEC + i * MS, "kernel", "recon", 1.3, pid=75000 + i, start_ns=75000 + i, lineage_id=750000 + i, cause_key=971000 + i)
        )
    l5c_07_steps.append(_ev(t0 + 15 * SEC, "memory", "defense_evasion", 6.0, pid=70702, start_ns=7072, lineage_id=0, cause_key=970011))
    l5c_07_steps.append(_ev(t0 + 16 * SEC, "static", "execution", 5.4, pid=70702, start_ns=7072, lineage_id=707002, cause_key=970012, tag="post_220_cold_evict_merge_r3"))
    # Part C: Bare-PID (70703, 0) latched at t0+20s, expires >3s later at t0+30s with lineage_id=0 -> pruned cleanly!
    l5c_07_steps.append(_ev(t0 + 20 * SEC, "memory", "defense_evasion", 6.0, pid=70703, start_ns=0, lineage_id=0, cause_key=970020))
    l5c_07_steps.append(_ev(t0 + 30 * SEC, "kernel", "recon", 1.4, pid=70703, start_ns=0, lineage_id=0, cause_key=970021, tag="bare_pid_ttl_reset_clean"))

    probes.append({
        "probe_id": "L5C_07_SPLITMIX64_UPPER32_START_NS_AND_COLD_EVICTION_SYNTHETIC_PRESERVATION",
        "category": "rc24_positive_verification",
        "root_causes": ["RC-24"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5c_07_steps,
        "extra_spec": {
            "check_bare_pid_pruned_from_latch": [70703, 0],
        },
        "summary": "Verify RC-24 closure: 64-bit SplitMix64 zero collision across 2^32 & 7*2^32 start_ns offsets; 220 cold evictions preserve is_synthetic=true so real lineage merge hits R3; bare-PID TTL reset prunes pid_index_latch cleanly.",
    })

    # ------------------------------------------------------------------
    # L5C_08: RC-32 (MEDIUM) — Bare-PID UNVERIFIED_PID_TTL_NS (3 s) is
    #         COMPLETELY BYPASSED inside resolve_entity_key when a reused
    #         bare PID arrives 1 hour later WITH lineage_id > 0 -> FALSE R3!
    # ------------------------------------------------------------------
    l5c_08_steps = [
        # Attacker bare PID (70801, start_ns=0, lineage_id=0) triggers Memory(6.0) at t0 -> latched!
        _ev(t0, "memory", "defense_evasion", 6.0, pid=70801, start_ns=0, lineage_id=0, cause_key=980001, tag="attacker_bare_pid_mem"),
        # 1 HOUR later (3600s >> UNVERIFIED_PID_TTL_NS = 3s!), innocent process reuses PID 70801 (start_ns=0)
        # carrying lineage_id=708001 and a single Static(5.4) observation:
        _ev(t0 + HOUR, "static", "execution", 5.4, pid=70801, start_ns=0, lineage_id=708001, cause_key=980002, tag="innocent_1h_reuse_lineage_merge"),
    ]
    probes.append({
        "probe_id": "L5C_08_BARE_PID_TTL_BYPASSED_ON_LINEAGE_MERGE_FALSE_R3",
        "category": "rc32_fourth_order_pid_reuse_taint",
        "root_causes": ["RC-32"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5c_08_steps,
        "summary": "resolve_entity_key merges expired bare-PID (start_ns=0) synthetic entity into an innocent lineage arriving 1 hour later (3600s >> 3s TTL) without checking UNVERIFIED_PID_TTL_NS -> false R3 taint leak in both Rust and Python!",
    })

    # ------------------------------------------------------------------
    # L5C_09: RC-25 Positive Verification — Unseen Strict-mode 2-plane
    #         benign Linux workflows (flatpak, podman, cargo, blender)
    #         repeating their 2 planes across 5 rounds -> MUST stay <= R2!
    # ------------------------------------------------------------------
    l5c_09_steps: list[dict[str, Any]] = []
    # 1. /usr/bin/flatpak (pkg): 5 rounds of Static(4.6) + Kernel(4.6)
    for r in range(5):
        l5c_09_steps.append(_ev(t0 + r * SEC, "static", "execution", 4.6, pid=70901, start_ns=7091, lineage_id=709001, benign_role="pkg", cause_key=990100 + r * 2))
        l5c_09_steps.append(_ev(t0 + r * SEC + 50 * MS, "kernel", "persistence", 4.6, pid=70901, start_ns=7091, lineage_id=709001, benign_role="pkg", cause_key=990101 + r * 2, tag=f"flatpak_r{r}" if r == 4 else ""))
    # 2. /usr/bin/podman (container): 5 rounds of Kernel(4.4) + Network(4.6)
    for r in range(5):
        l5c_09_steps.append(_ev(t0 + (10 + r) * SEC, "kernel", "priv_esc", 4.4, pid=70902, start_ns=7092, lineage_id=709002, benign_role="container", cause_key=990200 + r * 2))
        l5c_09_steps.append(_ev(t0 + (10 + r) * SEC + 50 * MS, "network", "exfil_c2", 4.6, pid=70902, start_ns=7092, lineage_id=709002, benign_role="container", cause_key=990201 + r * 2, tag=f"podman_r{r}" if r == 4 else ""))
    # 3. /usr/bin/cargo (build): 5 rounds of Static(4.4) + Kernel(4.4)
    for r in range(5):
        l5c_09_steps.append(_ev(t0 + (20 + r) * SEC, "static", "execution", 4.4, pid=70903, start_ns=7093, lineage_id=709003, benign_role="build", cause_key=990300 + r * 2))
        l5c_09_steps.append(_ev(t0 + (20 + r) * SEC + 50 * MS, "kernel", "impact", 4.4, pid=70903, start_ns=7093, lineage_id=709003, benign_role="build", cause_key=990301 + r * 2, tag=f"cargo_r{r}" if r == 4 else ""))
    # 4. /usr/bin/blender (unclassified creative app): benign mild activity across Static + Memory + Kernel
    l5c_09_steps.extend([
        _ev(t0 + 30 * SEC, "static", "execution", 1.6, pid=70904, start_ns=7094, lineage_id=709004, cause_key=990401),
        _ev(t0 + 30 * SEC + 50 * MS, "memory", "defense_evasion", 1.5, pid=70904, start_ns=7094, lineage_id=709004, cause_key=990402),
        _ev(t0 + 30 * SEC + 100 * MS, "kernel", "impact", 1.4, pid=70904, start_ns=7094, lineage_id=709004, cause_key=990403, tag="blender_benign_peak"),
    ])
    probes.append({
        "probe_id": "L5C_09_UNSEEN_STRICT_2PLANE_BENIGN_FLATPAK_PODMAN_CARGO_NO_LOCKOUT",
        "category": "rc25_positive_benign_strict",
        "root_causes": ["RC-25"],
        "mode": "strict",
        "power": "battery",
        "steps": l5c_09_steps,
        "summary": "Verify RC-25 closure in Strict mode: 5-round 2-plane repeats on flatpak(pkg), podman(container), cargo(build), and mild blender workload ALL stay <= R2 with zero false R3+ disruptions.",
    })

    # ------------------------------------------------------------------
    # L5C_10: RC-25 Positive Compromise Check — Hijacked /usr/bin/cargo
    #         (3rd plane Deception honeypot) & /usr/bin/podman (3rd plane
    #         HearthWall C2 feed) MUST break benign discount to >= R3!
    # ------------------------------------------------------------------
    l5c_10_steps = [
        # Compromised /usr/bin/cargo (build): 2 benign planes -> <= R2, then 3rd plane Deception honeypot -> >= R3!
        _ev(t0, "static", "execution", 4.4, pid=71001, start_ns=7101, lineage_id=710001, benign_role="build", cause_key=991001),
        _ev(t0 + 50 * MS, "kernel", "impact", 4.4, pid=71001, start_ns=7101, lineage_id=710001, benign_role="build", cause_key=991002, tag="cargo_2plane_benign"),
        _ev(t0 + 200 * MS, "deception", "credential", 5.0, pid=71001, start_ns=7101, lineage_id=710001, benign_role="build", verified_trap=False, cause_key=991003, tag="cargo_3plane_compromised"),
        # Compromised /usr/bin/podman (container): 2 benign planes -> <= R2, then 3rd plane Network C2 feed -> >= R3!
        _ev(t0 + 5 * SEC, "static", "execution", 4.4, pid=71002, start_ns=7102, lineage_id=710002, benign_role="container", cause_key=991004),
        _ev(t0 + 5 * SEC + 50 * MS, "kernel", "priv_esc", 4.4, pid=71002, start_ns=7102, lineage_id=710002, benign_role="container", cause_key=991005, tag="podman_2plane_benign"),
        _ev(t0 + 5 * SEC + 200 * MS, "network", "exfil_c2", 5.4, pid=71002, start_ns=7102, lineage_id=710002, peer_hash=0xC633642A, benign_role="container", cause_key=991006, tag="podman_3plane_compromised"),
    ]
    probes.append({
        "probe_id": "L5C_10_UNSEEN_COMPROMISED_CARGO_3PLANE_HONEYPOT_AND_C2_ESCALATION",
        "category": "rc25_positive_compromise_3plane",
        "root_causes": ["RC-25"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5c_10_steps,
        "summary": "Verify RC-25 true-positive preservation: 2-plane cargo & podman stay <= R2, while real 3rd-plane hijack (Deception honeypot / HearthWall C2 feed) breaks benign discount and escalates to >= R3.",
    })

    # ------------------------------------------------------------------
    # L5C_11: RC-26 LIVE Wiring Verification (REAL monitor.py + service.rs)
    #         + RC-33 (MEDIUM) Root-UID protect.rogue_bpf Split-Brain!
    # ------------------------------------------------------------------
    l5c_11_steps = [
        _ev(t0, "integrity", "defense_evasion", 15.0, pid=0, start_ns=0, lineage_id=0, hard_invariant=True, telemetry_loss=True, tag="r5_crossview"),
        _op("resume_learning", tag="after_auto_resume_still_frozen"),
        _ev(t0 + 180 * SEC, "kernel", "execution", 3.6, pid=71101, start_ns=7111, lineage_id=711001, cause_key=992001, tag="healthy_tick_still_frozen"),
        _op("force_resume_after_integrity_reset", tag="after_operator_reset"),
        _ev(t0 + 240 * SEC, "kernel", "execution", 3.6, pid=71102, start_ns=7112, lineage_id=711002, cause_key=992002, tag="post_reset_unfrozen"),
    ]
    probes.append({
        "probe_id": "L5C_11_LIVE_MONITOR_AND_SERVICE_R5_FREEZE_LIFECYCLE_AND_ROOT_BPF_SPLIT_BRAIN",
        "category": "rc26_live_wiring_and_rc33",
        "root_causes": ["RC-26", "RC-33"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5c_11_steps,
        "extra_spec": {
            "check_live_monitor_py_r5_freeze": True,
            "check_live_service_rs_r5_and_root_bpf": True,
        },
        "summary": "Execute REAL monitor.Monitor.refresh_learning & _observe_immune_telemetry + verify service.rs:518-521 (RC-26 CLOSED!), while demonstrating RC-33: root-UID protect.rogue_bpf in service.rs:1494-1512 freezes desktop monitor.py at R5 but skips hearthd mesh & pipeline.suspend_learning()!",
    })

    # ------------------------------------------------------------------
    # L5C_12: RC-27 Positive Verification — Monotonic merge_ts prevents
    #         14-day-old dead synthetic evidence resurrection in BOTH directions
    # ------------------------------------------------------------------
    l5c_12_steps = [
        # Case A: src advanced to t0 + 14d, dst brand new, backward raw_ts = t0
        _ev(t0, "memory", "defense_evasion", 5.5, pid=71201, start_ns=7121, lineage_id=0, cause_key=993001),
        _ev(t0 + 14 * DAY, "kernel", "recon", 1.3, pid=71201, start_ns=7121, lineage_id=0, cause_key=0),
        _ev(t0, "static", "execution", 5.4, pid=71201, start_ns=7121, lineage_id=712001, cause_key=993002, tag="caseA_src_14d_no_resurrect"),
        # Case B: src at t0 (untouched), dst ALREADY at t0 + 14d, backward raw_ts = t0
        _ev(t0, "memory", "defense_evasion", 5.5, pid=71202, start_ns=7122, lineage_id=0, cause_key=993003),
        _ev(t0 + 14 * DAY, "kernel", "recon", 1.3, pid=71299, start_ns=7129, lineage_id=712002, cause_key=0),
        _ev(t0, "static", "execution", 5.4, pid=71202, start_ns=7122, lineage_id=712002, cause_key=993004, tag="caseB_dst_14d_no_resurrect"),
    ]
    probes.append({
        "probe_id": "L5C_12_MONOTONIC_MERGE_TS_14DAY_EXPIRED_SYNTHETIC_ZERO_RESURRECTION",
        "category": "rc27_positive_verification",
        "root_causes": ["RC-27"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5c_12_steps,
        "summary": "Verify RC-27 closure: out-of-order backward raw_ts=t0 merge_entity_into keeps 14-day-old dead synthetic Memory(5.5) completely decayed whether src or dst advanced +14d.",
    })

    # ------------------------------------------------------------------
    # L5C_13: Unseen 36h Living-off-the-Land AI-APT Chain
    #         (compromised /usr/bin/code IDE -> staged loader -> python3 memfd
    #          injection -> RFC 5737 DoH exfil -> Deception canary touch)
    # ------------------------------------------------------------------
    l5c_13_steps = [
        # Stage 1 (t0): compromised /usr/bin/code IDE writes staged payload inode 0x81301
        _ev(t0, "static", "initial_access", 3.8, pid=71301, start_ns=7131, lineage_id=713001, artifact_ino=0x81301, edge_kind="file_write", benign_role="ide", cause_key=994001, tag="stage1_ide_drop"),
        # Stage 2 (t0 + 10h): python3 helper reads staged inode and executes fileless memfd RWX
        _ev(t0 + 10 * HOUR, "memory", "defense_evasion", 5.2, pid=71302, start_ns=7132, lineage_id=713002, artifact_ino=0x81301, edge_kind="file_read", cause_key=994002, tag="stage2_memfd_exec"),
        # Stage 3 (t0 + 22h): slow-drip DoH exfil to RFC 5737 TEST-NET-3 203.0.113.42
        _ev(t0 + 22 * HOUR, "network", "exfil_c2", 4.8, pid=71302, start_ns=7132, lineage_id=713002, peer_hash=0xCB00712A, cause_key=994003, tag="stage3_doh_exfil"),
        # Stage 4 (t0 + 36h): touches Deception canary honeyfile
        _ev(t0 + 36 * HOUR, "deception", "credential", 8.5, pid=71302, start_ns=7132, lineage_id=713002, verified_trap=True, hard_invariant=True, cause_key=994004, tag="stage4_canary_r4"),
    ]
    probes.append({
        "probe_id": "L5C_13_UNSEEN_36H_LOTL_AI_APT_PYTHON_IDE_MEMFD_DOH_CANARY",
        "category": "unseen_apt_slow_drip",
        "root_causes": [],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5c_13_steps,
        "summary": "Unseen 36h multi-stage LOTL AI-APT (code IDE drop -> 10h python3 memfd -> 22h RFC 5737 DoH exfil -> 36h Deception canary) -> must corroborate >= R3 by Stage 3 and R4 by Stage 4 with exact Rust<->Python parity.",
    })

    # ------------------------------------------------------------------
    # L5C_14: Unseen 120s Mixed Battery Storm + Emergency Reserve Floor
    #         + fixed_memory_bytes() <= 524,288 B
    # ------------------------------------------------------------------
    l5c_14_steps: list[dict[str, Any]] = []
    # Phase 1 (40s normal-only storm): drain shared Battery tokens down to 2.0 emergency floor
    for i in range(160):
        l5c_14_steps.append(
            _ev(t0 + i * 250 * MS, "kernel", "execution", 4.8, pid=71400 + i, start_ns=71400 + i, lineage_id=714000 + i, cause_key=995000 + i)
        )
    # Immediate post-drain crisis R4 Immune WallEgressHold -> MUST be admitted by 2.0 reserve floor!
    t_crisis = t0 + 40 * SEC + 100 * MS
    l5c_14_steps.append(
        _ev(t_crisis, "immune", "impact", 6.2, pid=71991, start_ns=71991, lineage_id=719991, cause_key=995991, tag="post_drain_crisis_hold")
    )
    # Phase 2 (120s idle refill to 12.0, then 120s intense interleaved mixed storm across 4 cue types!)
    t_mix = t_crisis + 130 * SEC
    for i in range(480):
        ts = t_mix + i * 250 * MS
        kind_slot = i % 4
        if kind_slot == 0:
            l5c_14_steps.append(_ev(ts, "kernel", "execution", 4.8, pid=72000 + i, start_ns=72000 + i, lineage_id=720000 + i, cause_key=996000 + i))
        elif kind_slot == 1:
            l5c_14_steps.append(_ev(ts, "deception", "credential", 5.0, pid=72000 + i, start_ns=72000 + i, lineage_id=720000 + i, cause_key=996000 + i))
        elif kind_slot == 2:
            l5c_14_steps.append(_ev(ts, "immune", "impact", 5.8, pid=72000 + i, start_ns=72000 + i, lineage_id=720000 + i, cause_key=996000 + i))
        else:
            l5c_14_steps.append(_ev(ts, "kernel", "defense_evasion", 1.0, pid=0, start_ns=0, lineage_id=0, telemetry_loss=True))
    l5c_14_steps.append(
        _ev(t_mix + 120 * SEC + 50 * MS, "kernel", "execution", 1.5, pid=72999, start_ns=72999, lineage_id=729999, cause_key=996999, tag="mixed_storm_end")
    )
    probes.append({
        "probe_id": "L5C_14_UNSEEN_BATTERY_120S_MIXED_STORM_RESERVE_FLOOR_AND_RAM_CEILING",
        "category": "unseen_voi_battery_stress",
        "root_causes": [],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5c_14_steps,
        "summary": "Unseen 40s drain + crisis WallEgressHold + 120s interleaved Battery storm (MemInspect, WallEgressScrutiny/ProbeScan, WallEgressHold, FreezeLearners) -> verify reserve floor admits crisis hold, wakes <= 21/min SLA, fixed_memory_bytes <= 512 KiB, and 100% parity.",
    })

    # ------------------------------------------------------------------
    # L5C_15: Adversarial Deterministic Fuzz — NaN, +-Inf, -42, 1e308,
    #         u64::MAX, ts=0, backward jumps, echo, forged nonces, >2^63 IDs
    # ------------------------------------------------------------------
    l5c_15_steps: list[dict[str, Any]] = []
    special_vals: list[tuple[float, str]] = [
        (1.0, "nan"),
        (1.0, "inf"),
        (1.0, "-inf"),
        (-42.0, ""),
        (0.0, ""),
        (1e308, ""),
        (4.2, ""),
        (1.05, ""),
        (2.2, ""),
        (50.0, ""),
    ]
    fuzz_planes = ["static", "kernel", "memory", "network", "deception", "intent", "immune"]
    fuzz_tactics = ["recon", "initial_access", "execution", "persistence", "priv_esc", "defense_evasion", "credential", "lateral", "exfil_c2", "impact"]
    for i in range(280):
        ev_v, sp = special_vals[i % len(special_vals)]
        if i % 11 == 0:
            ts = 0
        elif i % 13 == 0:
            ts = MAX_U64 - (i % 7)
        elif i % 7 == 0:
            ts = t0 - (i * MS)
        else:
            ts = t0 + i * 40 * MS
        lin = (0x9000_0000_0000_0000 + (i % 19)) if (i % 3 == 0) else (i % 17)
        l5c_15_steps.append(
            _ev(
                ts,
                fuzz_planes[i % len(fuzz_planes)],
                fuzz_tactics[i % len(fuzz_tactics)],
                ev_v,
                e_value_special=sp,
                pid=(i % 31),
                start_ns=(i * 0x1_0000_0001) & MAX_U64,
                lineage_id=lin,
                artifact_ino=(i % 9) * 1001,
                peer_hash=(i % 5) * 2003,
                cause_key=(i % 23) + (0 if i % 6 == 0 else 80000),
                edge_kind=["", "file_write", "file_read", "clipboard", "clipboard_exec", "inbound_srv", "spawn"][i % 7],
                target_lineage=(0x9000_0000_0000_0000 + ((i + 1) % 19)) if i % 7 == 6 else 0,
                cue_nonce=999999 if (i % 17 == 0) else (1 if i % 29 == 0 else 0),
                independent_physical=(i % 19 != 0),
                tag="fuzz_final" if i == 279 else "",
            )
        )
    probes.append({
        "probe_id": "L5C_15_ADVERSARIAL_FUZZ_EXTREME_TS_NAN_U64_MAX_AND_CAUSE_SEQ_WRAP",
        "category": "unseen_fuzz_parity_stress",
        "root_causes": [],
        "mode": "strict",
        "power": "battery",
        "steps": l5c_15_steps,
        "summary": "280-event deterministic adversarial fuzz (NaN/+-Inf/1e308/u64::MAX/ts=0/backward jumps/echo/forged nonces/high-bit u64 IDs) -> zero panics, finite scores, 100% Rust<->Python parity.",
    })

    # ------------------------------------------------------------------
    # L5C_16: Concurrent High-Density Isolation — 2 stealth APTs +
    #         3 repeating 2-plane benign roles + 1 Esys + 300 cold noise
    # ------------------------------------------------------------------
    l5c_16_steps: list[dict[str, Any]] = []
    # Start 2 APTs (716001 slow cred thief, 716002 fast ransomware)
    l5c_16_steps.append(_ev(t0, "static", "execution", 4.6, pid=71601, start_ns=7161, lineage_id=716001, cause_key=998001))
    l5c_16_steps.append(_ev(t0 + 100 * MS, "memory", "defense_evasion", 5.5, pid=71602, start_ns=7162, lineage_id=716002, cause_key=998002))
    # Interleave 300 noisy cold entities (> MAX_COLD_ENTITIES=176) + 3 benign roles + pipewire Esys
    for i in range(300):
        l5c_16_steps.append(
            _ev(t0 + SEC + i * 10 * MS, "kernel", "recon", 1.35, pid=76000 + i, start_ns=76000 + i, lineage_id=760000 + i, cause_key=998100 + i)
        )
    for r in range(3):
        base_t = t0 + 10 * SEC + r * SEC
        # firefox (browser): Memory + Network
        l5c_16_steps.append(_ev(base_t, "memory", "defense_evasion", 4.6, pid=71610, start_ns=71610, lineage_id=716010, benign_role="browser", cause_key=998500 + r * 6))
        l5c_16_steps.append(_ev(base_t + 20 * MS, "network", "exfil_c2", 4.6, pid=71610, start_ns=71610, lineage_id=716010, benign_role="browser", cause_key=998501 + r * 6, tag="benign_firefox" if r == 2 else ""))
        # flatpak (pkg): Static + Kernel
        l5c_16_steps.append(_ev(base_t + 40 * MS, "static", "execution", 4.6, pid=71611, start_ns=71611, lineage_id=716011, benign_role="pkg", cause_key=998502 + r * 6))
        l5c_16_steps.append(_ev(base_t + 60 * MS, "kernel", "persistence", 4.6, pid=71611, start_ns=71611, lineage_id=716011, benign_role="pkg", cause_key=998503 + r * 6, tag="benign_flatpak" if r == 2 else ""))
        # borg (backup): Static + Kernel
        l5c_16_steps.append(_ev(base_t + 80 * MS, "static", "execution", 4.2, pid=71612, start_ns=71612, lineage_id=716012, benign_role="backup", cause_key=998504 + r * 6))
        l5c_16_steps.append(_ev(base_t + 100 * MS, "kernel", "impact", 4.4, pid=71612, start_ns=71612, lineage_id=716012, benign_role="backup", cause_key=998505 + r * 6, tag="benign_borg" if r == 2 else ""))
    # pipewire (esys) heavy multi-plane burst -> must stay <= R2 (mesh.esys_advisory_only)
    l5c_16_steps.append(_ev(t0 + 15 * SEC, "memory", "defense_evasion", 6.0, pid=71613, start_ns=71613, lineage_id=716013, benign_role="esys", cause_key=998601))
    l5c_16_steps.append(_ev(t0 + 15 * SEC + 50 * MS, "network", "exfil_c2", 5.8, pid=71613, start_ns=71613, lineage_id=716013, benign_role="esys", cause_key=998602, tag="esys_pipewire"))
    # Complete both stealth APTs -> MUST survive 300-entity flood and reach >= R3 / R4!
    l5c_16_steps.append(_ev(t0 + 20 * SEC, "kernel", "credential", 5.0, pid=71601, start_ns=7161, lineage_id=716001, cause_key=998003))
    l5c_16_steps.append(_ev(t0 + 20 * SEC + 50 * MS, "network", "exfil_c2", 5.2, pid=71601, start_ns=7161, lineage_id=716001, cause_key=998004, tag="apt1_cred_thief"))
    l5c_16_steps.append(_ev(t0 + 21 * SEC, "deception", "impact", 8.5, pid=71602, start_ns=7162, lineage_id=716002, verified_trap=True, hard_invariant=True, cause_key=998005))
    l5c_16_steps.append(_ev(t0 + 21 * SEC + 50 * MS, "immune", "impact", 6.0, pid=71602, start_ns=7162, lineage_id=716002, cause_key=998006, tag="apt2_ransomware"))

    probes.append({
        "probe_id": "L5C_16_UNSEEN_CONCURRENT_MULTI_APT_PLUS_BENIGN_BACKGROUND_NO_INTERFERENCE",
        "category": "unseen_isolation_and_scale",
        "root_causes": [],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5c_16_steps,
        "summary": "Concurrent isolation test: 2 stealth APTs + 3 repeating benign roles + pipewire Esys + 300 cold noise entities -> APTs hit R4, benign & Esys stay <= R2, cold <= 176, fixed_memory_bytes <= 512 KiB, 100% parity.",
    })

    return probes


def verify_sha256_disjointness(probes: list[dict[str, Any]]) -> dict[str, Any]:
    """Assert ZERO SHA-256 overlap against ALL 88 prior digests (26 corpus + 28 Law 4 + 18 Law 5 + 16 Law 5b)."""
    prior_corpus: set[str] = set()
    manifest = mesh_corpus.corpus_manifest()
    for dig in manifest["digests"].values():
        prior_corpus.add(str(dig))
    assert PRIOR_S7_REPORT.exists(), f"Missing {PRIOR_S7_REPORT}"
    s7 = json.loads(PRIOR_S7_REPORT.read_text(encoding="utf-8"))
    for dig in s7.get("corpus_manifest", {}).get("digests", {}).values():
        prior_corpus.add(str(dig))

    prior_rt4: set[str] = set()
    assert PRIOR_RT4_RESULTS.exists(), f"Missing {PRIOR_RT4_RESULTS}"
    for row in json.loads(PRIOR_RT4_RESULTS.read_text(encoding="utf-8")).get("probes", []):
        if isinstance(row, dict) and row.get("sha256_digest"):
            prior_rt4.add(str(row["sha256_digest"]))

    prior_rt5: set[str] = set()
    assert PRIOR_RT5_RESULTS.exists(), f"Missing {PRIOR_RT5_RESULTS}"
    for row in json.loads(PRIOR_RT5_RESULTS.read_text(encoding="utf-8")).get("probes", []):
        if isinstance(row, dict) and row.get("sha256_digest"):
            prior_rt5.add(str(row["sha256_digest"]))

    prior_rt5b: set[str] = set()
    assert PRIOR_RT5B_RESULTS.exists(), f"Missing {PRIOR_RT5B_RESULTS}"
    for row in json.loads(PRIOR_RT5B_RESULTS.read_text(encoding="utf-8")).get("probes", []):
        if isinstance(row, dict) and row.get("sha256_digest"):
            prior_rt5b.add(str(row["sha256_digest"]))

    all_prior = prior_corpus | prior_rt4 | prior_rt5 | prior_rt5b
    assert len(prior_corpus) == 26, f"Expected 26 corpus digests, got {len(prior_corpus)}"
    assert len(prior_rt4) == 28, f"Expected 28 Law 4 digests, got {len(prior_rt4)}"
    assert len(prior_rt5) == 18, f"Expected 18 Law 5 digests, got {len(prior_rt5)}"
    assert len(prior_rt5b) == 16, f"Expected 16 Law 5b digests, got {len(prior_rt5b)}"
    assert len(all_prior) == 88, f"Expected 88 combined unique prior digests, got {len(all_prior)}"

    probe_digests: dict[str, str] = {}
    overlaps: list[dict[str, str]] = []
    seen: set[str] = set()
    for pr in probes:
        d1 = _canonical_probe_digest(pr)
        d2 = _corpus_style_digest(pr)
        assert d1 not in seen, f"Duplicate Law 5c probe digest: {pr['probe_id']}"
        seen.add(d1)
        probe_digests[pr["probe_id"]] = d1
        if d1 in all_prior:
            overlaps.append({"probe_id": pr["probe_id"], "digest": d1, "kind": "canonical"})
        if d2 in all_prior:
            overlaps.append({"probe_id": pr["probe_id"], "digest": d2, "kind": "corpus_schema"})

    assert len(overlaps) == 0, f"SHA-256 overlap detected: {overlaps}"
    return {
        "prior_corpus_count": len(prior_corpus),
        "prior_law4_count": len(prior_rt4),
        "prior_law5_count": len(prior_rt5),
        "prior_law5b_count": len(prior_rt5b),
        "prior_digest_count": len(all_prior),
        "probe_count": len(probes),
        "unique_probe_digests": len(seen),
        "overlap_count": len(overlaps),
        "overlaps": overlaps,
        "probe_digests": probe_digests,
    }


def _check_live_monitor_py_r5_freeze() -> dict[str, Any]:
    """Execute REAL Monitor.refresh_learning and REAL Monitor._observe_immune_telemetry (zero H10 stubs!)."""
    mon = live_monitor.Monitor.__new__(live_monitor.Monitor)
    mon.mesh = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
    mon.profile = adaptive.Baseline()
    mon.learning_lock = threading.Lock()
    mon.resume_after = 0.0
    mon.early_drops = 0
    mon.event_losses = 0
    mon.loss_marker = (0, 0)
    mon.recheck_until = 0.0
    mon.watch_checked = True
    mon.reset_at = None
    mon.sweeps = []
    mon.tasks = live_monitor.Queue()
    mon.quick = SimpleNamespace(dropped=0, pending={})
    mon.unified = SimpleNamespace(status={"mode": "lsm", "partial": False, "file_policy": True})
    mon.config_error = False
    mon.profile_error = False
    mon.integrity = {"valid": True}
    mon.deception_enabled = False
    mon.deception = None
    mon.managed_gap = False
    mon.coverage_errors = 0
    mon.xdg_changed = False
    mon.lsm_scope = True
    mon.shield = {"state": "active"}
    mon.browser = SimpleNamespace(status={"state": "observed", "gaps": False})
    mon.kernel_alerts = SimpleNamespace(state="connected")
    mon.kernel_denials = SimpleNamespace(state="connected")
    mon.stop = False
    mon.worker = SimpleNamespace(phase="Monitoring", fatal="", is_alive=lambda: True, last_progress=time.monotonic())
    mon.quick.is_alive = lambda: True
    mon.processes = None
    mon.bulk = ()
    mon.settings = {"learn": True}
    mon._immune_ml_levels = {}
    mon.reviews = None
    mon.log = SimpleNamespace(emit=lambda *a, **kw: True)

    captured_allow_adapt: list[bool] = []

    class _RecordingImmune:
        def assess_telemetry(self, *args: Any, **kwargs: Any) -> tuple[None, None]:
            captured_allow_adapt.append(bool(kwargs.get("allow_adapt")))
            return None, None

    mon.immune = _RecordingImmune()
    healthy_info = {
        "engine": "clamd",
        "signatures": 1000,
        "database": 1,
        "db_time": int(time.time()),
        "on_demand": False,
    }

    # 1. Healthy baseline before R5 -> profile unpaused, allow_adapt=True
    live_monitor.Monitor.refresh_learning(mon, healthy_info, periodic=False)
    pre_r5_paused = bool(mon.profile.paused)
    live_monitor.Monitor._observe_immune_telemetry(mon, ("42000", "12345", "/usr/bin/python3"), "lin-1", [0.0] * 16, 1.0, True)
    pre_r5_allow_adapt = captured_allow_adapt[-1]

    # 2. Dispatch real coverage.cross_view via live hearth_mesh.dispatch_monitor_signal
    verdict_r5 = hearth_mesh.dispatch_monitor_signal(
        mon, "error", "HearthAV", "Repeated process checks disagreed.", "coverage.cross_view"
    )
    assert verdict_r5 is not None
    # Simulate 120s elapsed past resume_after -> unhealthy=False, recovering=False
    mon.resume_after = time.monotonic() - 10.0
    # Call REAL Monitor.refresh_learning twice on healthy ticks!
    live_monitor.Monitor.refresh_learning(mon, healthy_info, periodic=False)
    live_monitor.Monitor.refresh_learning(mon, healthy_info, periodic=False)
    post_r5_mesh_frozen = bool(mon.mesh.learning_frozen)
    post_r5_profile_paused = bool(mon.profile.paused)
    live_monitor.Monitor._observe_immune_telemetry(mon, ("42001", "12346", "/usr/bin/python3"), "lin-2", [0.0] * 16, 1.0, True)
    post_r5_allow_adapt = captured_allow_adapt[-1]

    # 3. Operator explicit reset -> refresh_learning resumes cleanly!
    mon.mesh.force_resume_after_integrity_reset()
    live_monitor.Monitor.refresh_learning(mon, healthy_info, periodic=False)
    post_reset_mesh_frozen = bool(mon.mesh.learning_frozen)
    post_reset_profile_paused = bool(mon.profile.paused)
    live_monitor.Monitor._observe_immune_telemetry(mon, ("42002", "12347", "/usr/bin/python3"), "lin-3", [0.0] * 16, 1.0, True)
    post_reset_allow_adapt = captured_allow_adapt[-1]

    # 4. Also check sync_learning_state directly on transient loss vs hard_integrity
    mesh_loss = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
    mesh_loss.ingest(hmr.MeshObservation(ts_ns=100 * SEC, plane="kernel", tactic="defense_evasion", e_value=1.0, telemetry_loss=True))
    sync_transient_after_clear = hearth_mesh.sync_learning_state(mesh_loss, False)

    # 5. Also verify desktop monitor.py DOES freeze on root-UID protect.rogue_bpf notice!
    mon_bpf = live_monitor.Monitor.__new__(live_monitor.Monitor)
    mon_bpf.mesh = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
    mon_bpf.profile = adaptive.Baseline()
    mon_bpf.learning_lock = threading.Lock()
    mon_bpf.resume_after = 0.0
    mon_bpf.processes = None
    mon_bpf.bulk = ()
    mon_bpf.deception = None
    v_bpf = hearth_mesh.dispatch_monitor_signal(
        mon_bpf, "review", "Program activity", "A program requested kernel monitoring access.", "protect.rogue_bpf"
    )
    assert v_bpf is not None

    return {
        "live_monitor_pre_r5_profile_paused": pre_r5_paused,
        "live_monitor_pre_r5_allow_adapt": pre_r5_allow_adapt,
        "live_monitor_r5_verdict_level": verdict_r5.response_level,
        "live_monitor_post_r5_mesh_frozen": post_r5_mesh_frozen,
        "live_monitor_post_r5_profile_paused": post_r5_profile_paused,
        "live_monitor_post_r5_allow_adapt": post_r5_allow_adapt,
        "live_monitor_post_reset_mesh_frozen": post_reset_mesh_frozen,
        "live_monitor_post_reset_profile_paused": post_reset_profile_paused,
        "live_monitor_post_reset_allow_adapt": post_reset_allow_adapt,
        "sync_learning_state_transient_cleared": not sync_transient_after_clear,
        "desktop_monitor_freezes_on_root_rogue_bpf": bool(mon_bpf.mesh.learning_frozen and v_bpf.response_level == 5),
    }


def _check_live_service_rs_r5_and_root_bpf() -> dict[str, Any]:
    """Inspect live committed service.rs for RC-26 closure and RC-33 root-UID rogue_bpf split-brain."""
    svc_lines = SERVICE_RS_PATH.read_text(encoding="utf-8").splitlines()
    # 1. RC-26 check in maybe_recover_degraded
    mesh_resume_line = 0
    pipe_resume_line = 0
    guards_pipe = False
    for idx, line in enumerate(svc_lines, start=1):
        if "mesh.resume_learning();" in line and mesh_resume_line == 0:
            mesh_resume_line = idx
        if "pipeline.resume_learning();" in line and pipe_resume_line == 0:
            pipe_resume_line = idx
            prev_window = "\n".join(svc_lines[max(0, idx - 3) : idx])
            guards_pipe = "!mesh.learning_frozen()" in prev_window

    # 2. RC-33 check in Event::program_load(&frame) root-UID branch
    prog_load_line = 0
    root_bpf_calls_mesh = False
    root_bpf_suspends_pipeline = False
    root_bpf_continues_early = False
    for idx, line in enumerate(svc_lines, start=1):
        if "Event::program_load(&frame)" in line:
            prog_load_line = idx
            block = "\n".join(svc_lines[idx - 1 : min(len(svc_lines), idx + 20)])
            root_bpf_calls_mesh = "mesh.ingest" in block
            root_bpf_suspends_pipeline = "pipeline.suspend_learning()" in block
            root_bpf_continues_early = "continue;" in block
            break

    # 3. RC-28 check in service.rs Exec filter
    exec_filter_line = 0
    exec_filter_includes_execveat = False
    for idx, line in enumerate(svc_lines, start=1):
        if "mesh.register_exec_role(" in line:
            exec_filter_line = idx
            win = "\n".join(svc_lines[max(0, idx - 8) : idx + 2])
            exec_filter_includes_execveat = "Execveat" in win
            break

    return {
        "service_rs_mesh_resume_line": mesh_resume_line,
        "service_rs_pipeline_resume_line": pipe_resume_line,
        "service_rs_rc26_mesh_before_pipeline_and_guarded": bool(
            mesh_resume_line > 0 and pipe_resume_line > mesh_resume_line and guards_pipe
        ),
        "service_rs_program_load_line": prog_load_line,
        "service_rs_root_rogue_bpf_continues_early": root_bpf_continues_early,
        "service_rs_root_rogue_bpf_calls_mesh": root_bpf_calls_mesh,
        "service_rs_root_rogue_bpf_suspends_pipeline": root_bpf_suspends_pipeline,
        "service_rs_exec_filter_line": exec_filter_line,
        "service_rs_exec_filter_includes_execveat": exec_filter_includes_execveat,
    }


def _check_py_exec_roles_dead_code() -> dict[str, Any]:
    """Check whether Python HearthMeshEngine._exec_roles is ever read anywhere in hearth_mesh.py + live test."""
    src = HEARTH_MESH_PY_PATH.read_text(encoding="utf-8")
    # Count occurrences of `_exec_roles` outside __init__ and register_exec_role
    read_refs = 0
    for line in src.splitlines():
        if "_exec_roles" in line:
            if ".get(" in line or " in self._exec_roles" in line:
                read_refs += 1
    eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
    eng.register_exec_role(4202, 42002, "/usr/bin/gnome-shell")
    eng.ingest(hmr.MeshObservation(ts_ns=90_000 * SEC, plane="memory", tactic="defense_evasion", e_value=5.2, pid=4202, start_ns=42002, lineage_id=420002, cause_key=920101))
    v = eng.ingest(hmr.MeshObservation(ts_ns=90_000 * SEC + 50 * MS, plane="network", tactic="exfil_c2", e_value=5.4, pid=4202, start_ns=42002, lineage_id=420002, cause_key=920102))
    return {
        "py_exec_roles_read_references": read_refs,
        "py_registered_gnome_shell_level_without_inline_role": v.response_level,
        "py_registered_gnome_shell_rule_without_inline_role": v.rule_id,
    }


def _resolve_e_val(st: dict[str, Any]) -> float:
    sp = st.get("e_value_special", "")
    if sp == "nan":
        return float("nan")
    if sp == "inf":
        return float("inf")
    if sp == "-inf":
        return float("-inf")
    return float(st["e_value"])


def _run_python_extra(probe: dict[str, Any], eng: hearth_mesh.HearthMeshEngine) -> dict[str, Any]:
    extra: dict[str, Any] = {}
    spec = probe.get("extra_spec", {})

    if "inspect_cause_ring_entity" in spec:
        for field_name, out_prefix in (
            ("inspect_cause_ring_entity", "py_cause_ring_e1"),
            ("inspect_cause_ring_entity_2", "py_cause_ring_e2"),
        ):
            if field_name not in spec:
                continue
            ek = int(spec[field_name])
            ent = eng._latch.get(ek) or eng._cold.get(ek)
            if ent is not None:
                now_ns = ent.last_seen_ns
                per_plane: dict[str, int] = {}
                for sl in ent.cause_slots:
                    if sl.cause_key > 0 and sl.effective_e(now_ns) > 1.05:
                        per_plane[sl.plane] = per_plane.get(sl.plane, 0) + 1
                extra[f"{out_prefix}_live_total"] = sum(per_plane.values())
                extra[f"{out_prefix}_per_plane"] = dict(sorted(per_plane.items()))
                extra[f"{out_prefix}_max_plane_slots"] = max(per_plane.values()) if per_plane else 0

    if spec.get("check_rc30_strict_r4_to_r1"):
        se = hearth_mesh.HearthMeshEngine(mode="strict", power="battery")
        ts = 95_000 * SEC
        for j in range(6):
            se.ingest(hmr.MeshObservation(ts_ns=ts + j * 10 * MS, plane="network", tactic="exfil_c2", e_value=50.0, pid=4502, start_ns=4502, lineage_id=450002, cause_key=951001 + j))
        v_pre = se.ingest(hmr.MeshObservation(ts_ns=ts + 100 * MS, plane="memory", tactic="defense_evasion", e_value=49.0, pid=4502, start_ns=4502, lineage_id=450002, cause_key=951099))
        v_post = se.ingest(hmr.MeshObservation(ts_ns=ts + 150 * MS, plane="network", tactic="exfil_c2", e_value=49.5, pid=4502, start_ns=4502, lineage_id=450002, cause_key=951099))
        extra["rc30_strict_pre_level"] = v_pre.response_level
        extra["rc30_strict_pre_log_e"] = round(float(v_pre.log_e_total), 4)
        extra["rc30_strict_post_level"] = v_post.response_level
        extra["rc30_strict_post_log_e"] = round(float(v_post.log_e_total), 4)
        extra["rc30_strict_post_planes"] = list(v_post.active_planes)

    if "check_bare_pid_pruned_from_latch" in spec:
        pk = tuple(spec["check_bare_pid_pruned_from_latch"])
        extra["py_bare_pid_in_pid_index_latch"] = pk in eng._pid_index_latch

    if spec.get("check_py_exec_roles_dead_code"):
        extra.update(_check_py_exec_roles_dead_code())

    if spec.get("check_live_monitor_py_r5_freeze"):
        extra.update(_check_live_monitor_py_r5_freeze())

    if spec.get("check_live_service_rs_r5_and_root_bpf"):
        extra.update(_check_live_service_rs_r5_and_root_bpf())

    return extra


def _run_python_steps(probe: dict[str, Any]) -> dict[str, Any]:
    eng = hearth_mesh.HearthMeshEngine(mode=probe["mode"], power=probe["power"])
    max_level = 0
    final_v = hmr.MeshVerdict()
    tagged: dict[str, dict[str, Any]] = {}
    emitted_cue_kinds: dict[str, int] = {}

    for st in probe["steps"]:
        act = st["action"]
        if act == "register_exec_role":
            eng.register_exec_role(int(st["pid"]), int(st["start_ns"]), str(st["verified_path"]))
            continue
        if act == "resume_learning":
            eng.resume_learning()
            if st.get("tag"):
                tagged[st["tag"]] = {
                    "response_level": 0,
                    "log_e_total": 0.0,
                    "active_planes": [],
                    "tactic_count": 0,
                    "rule_id": "op.resume_learning",
                    "cues": [],
                    "learning_frozen": eng.learning_frozen,
                    "skipped_fastpath": False,
                }
            continue
        if act == "force_resume_after_integrity_reset":
            eng.force_resume_after_integrity_reset()
            if st.get("tag"):
                tagged[st["tag"]] = {
                    "response_level": 0,
                    "log_e_total": 0.0,
                    "active_planes": [],
                    "tactic_count": 0,
                    "rule_id": "op.force_resume_after_integrity_reset",
                    "cues": [],
                    "learning_frozen": eng.learning_frozen,
                    "skipped_fastpath": False,
                }
            continue
        if act == "ingest":
            obs = hmr.MeshObservation(
                ts_ns=int(st["ts_ns"]),
                plane=st["plane"],
                tactic=st["tactic"],
                e_value=_resolve_e_val(st),
                pid=int(st["pid"]),
                start_ns=int(st["start_ns"]),
                lineage_id=int(st["lineage_id"]),
                artifact_ino=int(st["artifact_ino"]),
                peer_hash=int(st["peer_hash"]),
                cause_key=int(st["cause_key"]),
                edge_kind=st["edge_kind"],
                target_lineage=int(st["target_lineage"]),
                benign_role=st["benign_role"],
                hard_invariant=bool(st["hard_invariant"]),
                verified_trap=bool(st["verified_trap"]),
                cue_nonce=int(st["cue_nonce"]),
                independent_physical=bool(st["independent_physical"]),
                telemetry_loss=bool(st["telemetry_loss"]),
            )
            v = eng.ingest(obs)
        else:
            continue

        final_v = v
        if v.response_level > max_level:
            max_level = v.response_level
        step_cues: list[str] = []
        for c in v.cues:
            emitted_cue_kinds[c.cue_kind] = emitted_cue_kinds.get(c.cue_kind, 0) + 1
            step_cues.append(c.cue_kind)
        if st.get("tag"):
            tagged[st["tag"]] = {
                "response_level": v.response_level,
                "log_e_total": round(float(v.log_e_total), 4),
                "active_planes": list(v.active_planes),
                "tactic_count": v.tactic_count,
                "rule_id": v.rule_id,
                "cues": step_cues,
                "learning_frozen": v.learning_frozen,
                "skipped_fastpath": v.skipped_fastpath,
            }

    extra = _run_python_extra(probe, eng)
    st_dict = eng.stats()
    return {
        "max_level": max_level,
        "final_level": final_v.response_level,
        "final_rule_id": final_v.rule_id,
        "final_log_e": round(float(final_v.log_e_total), 4),
        "final_active_planes": list(final_v.active_planes),
        "final_tactic_count": final_v.tactic_count,
        "cues_emitted": st_dict["cues_emitted"],
        "coalesced_wake_bursts": st_dict["coalesced_wake_bursts"],
        "cues_clamped": st_dict["cues_clamped"],
        "learning_frozen": st_dict["learning_frozen"],
        "cold_entities": st_dict["cold_entities"],
        "latch_entities": st_dict["latch_entities"],
        "emitted_cue_counts": dict(sorted(emitted_cue_kinds.items())),
        "tagged": tagged,
        "extra": extra,
    }


RUST_DRIVER_MAIN_RS = textwrap.dedent(r"""
use std::collections::BTreeMap;
use std::io::Read;

use hearth_abi::{Class, Event, Kind, Reason, V2_SIZE, MEMFD};
use hearth_fusion::mesh::{
    BenignRole, EdgeKind, MeshEngine, MeshMode, MeshObservation, MeshPower, Plane, Tactic,
};
use hearth_fusion::{Context, Pipeline};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct StepInput {
    action: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    ts_ns: u64,
    #[serde(default)]
    plane: String,
    #[serde(default)]
    tactic: String,
    #[serde(default)]
    e_value: f64,
    #[serde(default)]
    e_value_special: String,
    #[serde(default)]
    pid: u32,
    #[serde(default)]
    start_ns: u64,
    #[serde(default)]
    lineage_id: u64,
    #[serde(default)]
    artifact_ino: u64,
    #[serde(default)]
    peer_hash: u64,
    #[serde(default)]
    cause_key: u64,
    #[serde(default)]
    edge_kind: String,
    #[serde(default)]
    target_lineage: u64,
    #[serde(default)]
    benign_role: String,
    #[serde(default)]
    hard_invariant: bool,
    #[serde(default)]
    verified_trap: bool,
    #[serde(default)]
    cue_nonce: u64,
    #[serde(default = "default_true")]
    independent_physical: bool,
    #[serde(default)]
    telemetry_loss: bool,
    #[serde(default)]
    verified_path: String,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct ProbeInput {
    probe_id: String,
    mode: String,
    power: String,
    steps: Vec<StepInput>,
    #[serde(default)]
    extra_spec: serde_json::Value,
}

#[derive(Serialize)]
struct TaggedOut {
    response_level: u8,
    log_e_total: f64,
    active_planes: Vec<String>,
    tactic_count: u8,
    rule_id: String,
    cues: Vec<String>,
    learning_frozen: bool,
    skipped_fastpath: bool,
}

#[derive(Serialize)]
struct ProbeOut {
    probe_id: String,
    max_level: u8,
    final_level: u8,
    final_rule_id: String,
    final_log_e: f64,
    final_active_planes: Vec<String>,
    final_tactic_count: u8,
    cues_emitted: u64,
    coalesced_wake_bursts: u64,
    cues_clamped: u64,
    learning_frozen: bool,
    cold_entities: usize,
    latch_entities: usize,
    fixed_memory_bytes: usize,
    emitted_cue_counts: BTreeMap<String, u64>,
    tagged: BTreeMap<String, TaggedOut>,
    extra: BTreeMap<String, serde_json::Value>,
}

fn parse_mode(s: &str) -> MeshMode {
    match s {
        "off" => MeshMode::Off,
        "shadow" => MeshMode::Shadow,
        "strict" => MeshMode::Strict,
        _ => MeshMode::Adaptive,
    }
}

fn parse_power(s: &str) -> MeshPower {
    match s {
        "ac" => MeshPower::AcPower,
        _ => MeshPower::Battery,
    }
}

fn parse_plane(s: &str) -> Plane {
    match s {
        "static" => Plane::Static,
        "kernel" => Plane::Kernel,
        "memory" => Plane::Memory,
        "network" => Plane::Network,
        "deception" => Plane::Deception,
        "intent" => Plane::Intent,
        "immune" => Plane::Immune,
        "integrity" => Plane::Integrity,
        _ => Plane::Kernel,
    }
}

fn parse_tactic(s: &str) -> Tactic {
    match s {
        "recon" => Tactic::Recon,
        "initial_access" => Tactic::InitialAccess,
        "execution" => Tactic::Execution,
        "persistence" => Tactic::Persistence,
        "priv_esc" => Tactic::PrivEsc,
        "defense_evasion" => Tactic::DefenseEvasion,
        "credential" => Tactic::Credential,
        "lateral" => Tactic::Lateral,
        "exfil_c2" => Tactic::ExfilC2,
        "impact" => Tactic::Impact,
        _ => Tactic::Execution,
    }
}

fn parse_edge(s: &str) -> EdgeKind {
    match s {
        "file_write" => EdgeKind::FileWrite,
        "file_read" => EdgeKind::FileRead,
        "clipboard" => EdgeKind::Clipboard,
        "clipboard_exec" => EdgeKind::ClipboardExec,
        "inbound_srv" => EdgeKind::InboundSrv,
        "spawn" => EdgeKind::Spawn,
        _ => EdgeKind::None,
    }
}

fn parse_role(s: &str) -> BenignRole {
    match s {
        "build" => BenignRole::Build,
        "browser" => BenignRole::Browser,
        "backup" => BenignRole::Backup,
        "pkg" => BenignRole::Pkg,
        "gaming" => BenignRole::Gaming,
        "ide" => BenignRole::Ide,
        "server" => BenignRole::Server,
        "pwdmgr" => BenignRole::PwdMgr,
        "container" => BenignRole::Container,
        "esys" => BenignRole::Esys,
        _ => BenignRole::None,
    }
}

fn planes_from_mask(mask: u8) -> Vec<String> {
    let mut out = Vec::new();
    for pl in Plane::ALL {
        if (mask & pl.bit()) != 0 {
            out.push(pl.as_str().to_owned());
        }
    }
    out.sort();
    out
}

fn round4(v: f64) -> f64 {
    if !v.is_finite() {
        0.0
    } else {
        (v * 10_000.0).round() / 10_000.0
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_v2_frame(
    ts: u64,
    start: u64,
    pstart: u64,
    ino: u64,
    pid: u32,
    ppid: u32,
    dev: u32,
    kind: Kind,
    class: Class,
    uid: u32,
    comm: &str,
    taint: u32,
    ip4: Option<[u8; 4]>,
    port: u16,
    proto: u8,
    reason: Reason,
) -> [u8; V2_SIZE] {
    let mut f = [0u8; V2_SIZE];
    f[0..8].copy_from_slice(&ts.to_le_bytes());
    f[8..16].copy_from_slice(&start.to_le_bytes());
    f[16..24].copy_from_slice(&pstart.to_le_bytes());
    f[32..40].copy_from_slice(&ino.to_le_bytes());
    f[48..52].copy_from_slice(&pid.to_le_bytes());
    f[52..56].copy_from_slice(&ppid.to_le_bytes());
    f[56..60].copy_from_slice(&dev.to_le_bytes());
    f[60..64].copy_from_slice(&(kind as u32).to_le_bytes());
    f[64..68].copy_from_slice(&(class as u32).to_le_bytes());
    f[68..72].copy_from_slice(&uid.to_le_bytes());
    let cb = comm.as_bytes();
    let clen = cb.len().min(15);
    f[72..72 + clen].copy_from_slice(&cb[..clen]);
    f[96..100].copy_from_slice(&taint.to_le_bytes());
    if let Some(ip) = ip4 {
        f[104..108].copy_from_slice(&ip);
        f[120..122].copy_from_slice(&port.to_le_bytes());
        f[122] = 2;
        f[123] = proto;
    }
    f[124..128].copy_from_slice(&(reason as u32).to_le_bytes());
    f
}

/// Mirror EXACT live H11 hearthd service.rs:1557-1575 loop for one frame!
fn service_rs_h11_step(
    pipe: &mut Pipeline,
    mesh: &mut MeshEngine,
    frame: &[u8; V2_SIZE],
    ctx: Context,
    pkg_map: &BTreeMap<(u32, u64), &'static str>,
) -> (usize, Vec<(String, u8, String, f64, Vec<String>)>) {
    let cards = pipe.feed_with_context(frame, ctx).expect("valid synthetic frame");
    let card_count = cards.len();
    // Exact service.rs:1557-1566 H11 logic:
    let verified_pkg_path = Event::decode(frame)
        .ok()
        .filter(|ev| ev.kind == Kind::Exec && ev.reason == Reason::None)
        .and_then(|ev| {
            let path = pkg_map.get(&(ev.dev, ev.ino)).copied();
            mesh.register_exec_role(ev.pid, ev.start, path.unwrap_or(""));
            path
        });
    let mut verdicts = Vec::new();
    for c in cards {
        let mv = mesh.ingest_fusion_card_with_path(&c, verified_pkg_path);
        verdicts.push((
            c.rule.to_owned(),
            mv.response_level,
            mv.rule_id.to_owned(),
            round4(mv.log_e_total),
            planes_from_mask(mv.active_planes_mask),
        ));
    }
    (card_count, verdicts)
}

fn main() {
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf).expect("read stdin");
    let probes: Vec<ProbeInput> = serde_json::from_str(&buf).expect("parse probes");
    let mut results = Vec::with_capacity(probes.len());

    for pr in probes {
        let mut eng = MeshEngine::new(parse_mode(&pr.mode), parse_power(&pr.power));
        let mut max_level: u8 = 0;
        let mut final_level: u8 = 0;
        let mut final_rule = "mesh.none".to_owned();
        let mut final_log_e: f64 = 0.0;
        let mut final_planes: Vec<String> = Vec::new();
        let mut final_tactics: u8 = 0;
        let mut cue_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut tagged: BTreeMap<String, TaggedOut> = BTreeMap::new();
        let mut extra: BTreeMap<String, serde_json::Value> = BTreeMap::new();

        for st in &pr.steps {
            match st.action.as_str() {
                "register_exec_role" => {
                    eng.register_exec_role(st.pid, st.start_ns, &st.verified_path);
                    continue;
                }
                "resume_learning" => {
                    eng.resume_learning();
                    if !st.tag.is_empty() {
                        tagged.insert(
                            st.tag.clone(),
                            TaggedOut {
                                response_level: 0,
                                log_e_total: 0.0,
                                active_planes: Vec::new(),
                                tactic_count: 0,
                                rule_id: "op.resume_learning".to_owned(),
                                cues: Vec::new(),
                                learning_frozen: eng.learning_frozen(),
                                skipped_fastpath: false,
                            },
                        );
                    }
                    continue;
                }
                "force_resume_after_integrity_reset" => {
                    eng.force_resume_after_integrity_reset();
                    if !st.tag.is_empty() {
                        tagged.insert(
                            st.tag.clone(),
                            TaggedOut {
                                response_level: 0,
                                log_e_total: 0.0,
                                active_planes: Vec::new(),
                                tactic_count: 0,
                                rule_id: "op.force_resume_after_integrity_reset".to_owned(),
                                cues: Vec::new(),
                                learning_frozen: eng.learning_frozen(),
                                skipped_fastpath: false,
                            },
                        );
                    }
                    continue;
                }
                "ingest" => {}
                _ => continue,
            }

            let e_val = match st.e_value_special.as_str() {
                "nan" => f64::NAN,
                "inf" => f64::INFINITY,
                "-inf" => f64::NEG_INFINITY,
                _ => st.e_value,
            };

            let obs = MeshObservation {
                ts_ns: st.ts_ns,
                plane: parse_plane(&st.plane),
                tactic: parse_tactic(&st.tactic),
                e_value: e_val,
                pid: st.pid,
                start_ns: st.start_ns,
                lineage_id: st.lineage_id,
                artifact_ino: st.artifact_ino,
                peer_hash: st.peer_hash,
                cause_key: st.cause_key,
                edge_kind: parse_edge(&st.edge_kind),
                target_lineage: st.target_lineage,
                benign_role: parse_role(&st.benign_role),
                hard_invariant: st.hard_invariant,
                verified_trap: st.verified_trap,
                cue_nonce: st.cue_nonce,
                independent_physical: st.independent_physical,
                telemetry_loss: st.telemetry_loss,
            };
            let v = eng.ingest(&obs);
            if v.response_level > max_level {
                max_level = v.response_level;
            }
            final_level = v.response_level;
            final_rule = v.rule_id.to_owned();
            final_log_e = round4(v.log_e_total);
            final_planes = planes_from_mask(v.active_planes_mask);
            final_tactics = v.tactic_count;
            let mut step_cues = Vec::new();
            for c in &v.cues {
                let k = c.kind.as_str().to_owned();
                *cue_counts.entry(k.clone()).or_insert(0) += 1;
                step_cues.push(k);
            }
            if !st.tag.is_empty() {
                tagged.insert(
                    st.tag.clone(),
                    TaggedOut {
                        response_level: v.response_level,
                        log_e_total: round4(v.log_e_total),
                        active_planes: planes_from_mask(v.active_planes_mask),
                        tactic_count: v.tactic_count,
                        rule_id: v.rule_id.to_owned(),
                        cues: step_cues,
                        learning_frozen: v.learning_frozen,
                        skipped_fastpath: v.skipped_fastpath,
                    },
                );
            }
        }

        // --- Live Rust Extra Checks (zero stale simulators!) ---

        if pr.extra_spec.get("check_h11_rc23_live_pipeline").and_then(|v| v.as_bool()).unwrap_or(false) {
            let mut pkg_map = BTreeMap::new();
            pkg_map.insert((1u32, 4101u64), "/usr/bin/gnome-shell");
            let mut pipe = Pipeline::default();
            let mut mesh_hd = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let ts0 = 90_000_000_000u64;

            // A: Verified Kind::Exec gnome-shell (0 cards) -> Rwx + Connect(Feed) stays R2
            let f_exec_a = encode_v2_frame(ts0, 41001, 1000, 4101, 4101, 1, 1, Kind::Exec, Class::Other, 1000, "gnome-shell", 0, None, 0, 0, Reason::None);
            let (exec_a_cards, _) = service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_exec_a, Context::default(), &pkg_map);
            let f_rwx_a = encode_v2_frame(ts0 + 10_000_000, 41001, 1000, 0, 4101, 1, 0, Kind::Rwx, Class::Other, 1000, "gnome-shell", MEMFD, None, 0, 0, Reason::None);
            let (_, v_rwx_a) = service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_rwx_a, Context::default(), &pkg_map);
            let f_feed_a = encode_v2_frame(ts0 + 20_000_000, 41001, 1000, 0, 4101, 1, 0, Kind::Connect, Class::Tcp, 1000, "gnome-shell", 0, Some([198, 51, 100, 10]), 443, 6, Reason::Feed);
            let (_, v_feed_a) = service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_feed_a, Context::default(), &pkg_map);
            let a_last = v_feed_a.last().or_else(|| v_rwx_a.last());

            // B: Verified gnome-shell (0 cards) -> unverified execve("/tmp/implant") clears exec_roles -> Rwx + Feed hits R3+
            let f_exec_b1 = encode_v2_frame(ts0 + 100_000_000, 41002, 1000, 4101, 4102, 1, 1, Kind::Exec, Class::Other, 1000, "gnome-shell", 0, None, 0, 0, Reason::None);
            service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_exec_b1, Context::default(), &pkg_map);
            let f_exec_b2 = encode_v2_frame(ts0 + 110_000_000, 41002, 1000, 99999, 4102, 1, 2, Kind::Exec, Class::UserExec, 1000, "implant", 0, None, 0, 0, Reason::None);
            service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_exec_b2, Context::default(), &pkg_map);
            let f_rwx_b = encode_v2_frame(ts0 + 120_000_000, 41002, 1000, 0, 4102, 1, 0, Kind::Rwx, Class::Other, 1000, "implant", MEMFD, None, 0, 0, Reason::None);
            service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_rwx_b, Context::default(), &pkg_map);
            let f_feed_b = encode_v2_frame(ts0 + 130_000_000, 41002, 1000, 0, 4102, 1, 0, Kind::Connect, Class::Tcp, 1000, "implant", 0, Some([198, 51, 100, 11]), 443, 6, Reason::Feed);
            let (_, v_feed_b) = service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_feed_b, Context::default(), &pkg_map);

            // C: PID reuse on PID 4101 with new start_ns=41999 -> MUST NOT inherit Esys -> R3+
            let f_rwx_c = encode_v2_frame(ts0 + 300_000_000, 41999, 1000, 0, 4101, 1, 0, Kind::Rwx, Class::Other, 1000, "reused", MEMFD, None, 0, 0, Reason::None);
            service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_rwx_c, Context::default(), &pkg_map);
            let f_feed_c = encode_v2_frame(ts0 + 310_000_000, 41999, 1000, 0, 4101, 1, 0, Kind::Connect, Class::Tcp, 1000, "reused", 0, Some([198, 51, 100, 12]), 443, 6, Reason::Feed);
            let (_, v_feed_c) = service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_feed_c, Context::default(), &pkg_map);

            extra.insert("rc23_a_exec_cards".to_owned(), serde_json::json!(exec_a_cards));
            extra.insert("rc23_a_gnome_level".to_owned(), serde_json::json!(a_last.map(|x| x.1).unwrap_or(0)));
            extra.insert("rc23_a_gnome_rule".to_owned(), serde_json::json!(a_last.map(|x| x.2.clone()).unwrap_or_default()));
            extra.insert("rc23_b_unverified_execve_level".to_owned(), serde_json::json!(v_feed_b.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc23_b_unverified_execve_rule".to_owned(), serde_json::json!(v_feed_b.last().map(|x| x.2.clone()).unwrap_or_default()));
            extra.insert("rc23_c_pid_reuse_level".to_owned(), serde_json::json!(v_feed_c.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc23_c_pid_reuse_rule".to_owned(), serde_json::json!(v_feed_c.last().map(|x| x.2.clone()).unwrap_or_default()));
        }

        if pr.extra_spec.get("check_rc28_execve_and_execveat_hijack").and_then(|v| v.as_bool()).unwrap_or(false) {
            let mut pkg_map = BTreeMap::new();
            pkg_map.insert((1u32, 4200u64), "/usr/bin/gnome-shell");
            let mut pipe = Pipeline::default();
            let mut mesh_hd = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let ts0 = 92_000_000_000u64;

            // Vector A: gnome-shell emits 1 routine card (Kind::Rwx -> latches ent.esys_protected = true),
            //           THEN unverified Kind::Exec (/tmp/implant) clears exec_roles,
            //           THEN /tmp/implant runs Connect(Feed) + Write(SensitivePersistence)!
            let f_a0 = encode_v2_frame(ts0, 42000, 1000, 4200, 4200, 1, 1, Kind::Exec, Class::Other, 1000, "gnome-shell", 0, None, 0, 0, Reason::None);
            service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_a0, Context::default(), &pkg_map);
            let f_a1 = encode_v2_frame(ts0 + 10_000_000, 42000, 1000, 0, 4200, 1, 0, Kind::Rwx, Class::Other, 1000, "gnome-shell", MEMFD, None, 0, 0, Reason::None);
            let (_, v_a1) = service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_a1, Context::default(), &pkg_map);
            let f_a2 = encode_v2_frame(ts0 + 50_000_000, 42000, 1000, 88888, 4200, 1, 2, Kind::Exec, Class::UserExec, 1000, "implant", 0, None, 0, 0, Reason::None);
            service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_a2, Context::default(), &pkg_map);
            let f_a3 = encode_v2_frame(ts0 + 100_000_000, 42000, 1000, 0, 4200, 1, 0, Kind::Connect, Class::Tcp, 1000, "implant", 0, Some([198, 51, 100, 20]), 443, 6, Reason::Feed);
            let (_, v_a3) = service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_a3, Context::default(), &pkg_map);
            let f_a4 = encode_v2_frame(ts0 + 150_000_000, 42000, 1000, 77777, 4200, 1, 2, Kind::Write, Class::SensitivePersistence, 1000, "implant", 0, None, 0, 0, Reason::None);
            let (_, v_a4) = service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_a4, Context::default(), &pkg_map);
            let a_final = v_a4.last().or_else(|| v_a3.last());

            // Vector B: gnome-shell (0 prior cards!) -> fileless Kind::Execveat (bypasses service.rs:1560 Kind::Exec filter!)
            //           -> subsequent Rwx + Connect(Feed) STILL inherit Esys immunity!
            let f_b0 = encode_v2_frame(ts0 + 500_000_000, 42001, 1000, 4200, 4201, 1, 1, Kind::Exec, Class::Other, 1000, "gnome-shell", 0, None, 0, 0, Reason::None);
            let (b0_cards, _) = service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_b0, Context::default(), &pkg_map);
            let f_b1 = encode_v2_frame(ts0 + 510_000_000, 42001, 1000, 0, 4201, 1, 0, Kind::Execveat, Class::Other, 1000, "memfd_imp", MEMFD, None, 0, 0, Reason::None);
            service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_b1, Context::default(), &pkg_map);
            let f_b2 = encode_v2_frame(ts0 + 520_000_000, 42001, 1000, 0, 4201, 1, 0, Kind::Rwx, Class::Other, 1000, "memfd_imp", MEMFD, None, 0, 0, Reason::None);
            service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_b2, Context::default(), &pkg_map);
            let f_b3 = encode_v2_frame(ts0 + 530_000_000, 42001, 1000, 0, 4201, 1, 0, Kind::Connect, Class::Tcp, 1000, "memfd_imp", 0, Some([198, 51, 100, 21]), 443, 6, Reason::Feed);
            let (_, v_b3) = service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_b3, Context::default(), &pkg_map);

            extra.insert("rc28_vecA_first_card_count".to_owned(), serde_json::json!(v_a1.len()));
            extra.insert("rc28_vecA_implant_level".to_owned(), serde_json::json!(a_final.map(|x| x.1).unwrap_or(0)));
            extra.insert("rc28_vecA_implant_rule".to_owned(), serde_json::json!(a_final.map(|x| x.2.clone()).unwrap_or_default()));
            extra.insert("rc28_vecA_implant_log_e".to_owned(), serde_json::json!(a_final.map(|x| x.3).unwrap_or(0.0)));
            extra.insert("rc28_vecB_gnome_init_cards".to_owned(), serde_json::json!(b0_cards));
            extra.insert("rc28_vecB_execveat_implant_level".to_owned(), serde_json::json!(v_b3.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc28_vecB_execveat_implant_rule".to_owned(), serde_json::json!(v_b3.last().map(|x| x.2.clone()).unwrap_or_default()));
            extra.insert("rc28_vecB_execveat_implant_log_e".to_owned(), serde_json::json!(v_b3.last().map(|x| x.3).unwrap_or(0.0)));
        }

        if pr.extra_spec.get("check_rc29_exec_roles_256_eviction").and_then(|v| v.as_bool()).unwrap_or(false) {
            let mut pkg_map = BTreeMap::new();
            pkg_map.insert((1u32, 4301u64), "/usr/bin/gnome-shell");
            pkg_map.insert((1u32, 4302u64), "/usr/bin/pipewire");
            pkg_map.insert((1u32, 4303u64), "/usr/bin/Xorg");
            pkg_map.insert((1u32, 4304u64), "/usr/bin/dbus-daemon");
            pkg_map.insert((1u32, 4399u64), "/usr/bin/gcc");
            let mut pipe = Pipeline::default();
            let mut mesh_hd = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let ts0 = 93_000_000_000u64;

            // Boot 4 long-lived E_sys daemons (0 cards each)
            for (idx, (pid, ino, comm)) in [
                (4301u32, 4301u64, "gnome-shell"),
                (4302, 4302, "pipewire"),
                (4303, 4303, "Xorg"),
                (4304, 4304, "dbus-daemon"),
            ].iter().enumerate() {
                let fe = encode_v2_frame(ts0 + (idx as u64) * 1_000_000, 43001 + idx as u64, 1000, *ino, *pid, 1, 1, Kind::Exec, Class::Other, 1000, comm, 0, None, 0, 0, Reason::None);
                service_rs_h11_step(&mut pipe, &mut mesh_hd, &fe, Context::default(), &pkg_map);
            }
            // Routine desktop build: 260 short-lived verified /usr/bin/gcc Exec + Exit pairs!
            for i in 0..260u32 {
                let base_ts = ts0 + 100_000_000 + (i as u64) * 10_000_000;
                let fe = encode_v2_frame(base_ts, 50000 + i as u64, 1000, 4399, 14300 + i, 1, 1, Kind::Exec, Class::Other, 1000, "gcc", 0, None, 0, 0, Reason::None);
                service_rs_h11_step(&mut pipe, &mut mesh_hd, &fe, Context::default(), &pkg_map);
                let fx = encode_v2_frame(base_ts + 2_000_000, 50000 + i as u64, 1000, 0, 14300 + i, 1, 0, Kind::Exit, Class::Other, 1000, "gcc", 0, None, 0, 0, Reason::None);
                service_rs_h11_step(&mut pipe, &mut mesh_hd, &fx, Context::default(), &pkg_map);
            }
            // Later: long-lived /usr/bin/gnome-shell emits non-Exec Rwx + Connect(Feed)
            let t_late = ts0 + 5_000_000_000;
            let f_rwx = encode_v2_frame(t_late, 43001, 1000, 0, 4301, 1, 0, Kind::Rwx, Class::Other, 1000, "gnome-shell", MEMFD, None, 0, 0, Reason::None);
            service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_rwx, Context::default(), &pkg_map);
            let f_feed = encode_v2_frame(t_late + 10_000_000, 43001, 1000, 0, 4301, 1, 0, Kind::Connect, Class::Tcp, 1000, "gnome-shell", 0, Some([198, 51, 100, 30]), 443, 6, Reason::Feed);
            let (_, v_feed) = service_rs_h11_step(&mut pipe, &mut mesh_hd, &f_feed, Context::default(), &pkg_map);

            extra.insert("rc29_gnome_after_260_gcc_level".to_owned(), serde_json::json!(v_feed.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc29_gnome_after_260_gcc_rule".to_owned(), serde_json::json!(v_feed.last().map(|x| x.2.clone()).unwrap_or_default()));
            extra.insert("rc29_gnome_after_260_gcc_log_e".to_owned(), serde_json::json!(v_feed.last().map(|x| x.3).unwrap_or(0.0)));
        }

        if pr.extra_spec.get("check_rc30_strict_r4_to_r1").and_then(|v| v.as_bool()).unwrap_or(false) {
            let mut se = MeshEngine::new(MeshMode::Strict, MeshPower::Battery);
            let ts = 95_000 * 1_000_000_000u64;
            for j in 0..6u64 {
                se.ingest(&MeshObservation { ts_ns: ts + j * 10_000_000, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 50.0, pid: 4502, start_ns: 4502, lineage_id: 450002, cause_key: 951001 + j, ..Default::default() });
            }
            let v_pre = se.ingest(&MeshObservation { ts_ns: ts + 100_000_000, plane: Plane::Memory, tactic: Tactic::DefenseEvasion, e_value: 49.0, pid: 4502, start_ns: 4502, lineage_id: 450002, cause_key: 951099, ..Default::default() });
            let v_post = se.ingest(&MeshObservation { ts_ns: ts + 150_000_000, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 49.5, pid: 4502, start_ns: 4502, lineage_id: 450002, cause_key: 951099, ..Default::default() });
            extra.insert("rc30_strict_pre_level".to_owned(), serde_json::json!(v_pre.response_level));
            extra.insert("rc30_strict_pre_log_e".to_owned(), serde_json::json!(round4(v_pre.log_e_total)));
            extra.insert("rc30_strict_post_level".to_owned(), serde_json::json!(v_post.response_level));
            extra.insert("rc30_strict_post_log_e".to_owned(), serde_json::json!(round4(v_post.log_e_total)));
            extra.insert("rc30_strict_post_planes".to_owned(), serde_json::json!(planes_from_mask(v_post.active_planes_mask)));
        }

        if pr.extra_spec.get("check_rc31_live_pipeline_memfd_persistence").and_then(|v| v.as_bool()).unwrap_or(false) {
            let mut pipe = Pipeline::default();
            let mut mesh_hd = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let ts0 = 96_000_000_000u64;
            let f1 = encode_v2_frame(ts0, 46001, 1, 9001, 4601, 1, 0, Kind::Exec, Class::MemfdExec, 1000, "implant", MEMFD, None, 0, 0, Reason::None);
            let (_, v1) = service_rs_h11_step(&mut pipe, &mut mesh_hd, &f1, Context { ephemeral_exec: true, ..Default::default() }, &BTreeMap::new());
            let f2 = encode_v2_frame(ts0 + 1_000_000_000, 46001, 1, 9002, 4601, 1, 1, Kind::Write, Class::SensitivePersistence, 1000, "implant", MEMFD, None, 0, 0, Reason::None);
            let (_, v2) = service_rs_h11_step(&mut pipe, &mut mesh_hd, &f2, Context::default(), &BTreeMap::new());

            extra.insert("rc31_frame1_verdicts".to_owned(), serde_json::json!(v1));
            extra.insert("rc31_frame2_verdicts".to_owned(), serde_json::json!(v2));
            extra.insert("rc31_final_level".to_owned(), serde_json::json!(v2.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc31_final_log_e".to_owned(), serde_json::json!(v2.last().map(|x| x.3).unwrap_or(0.0)));
            extra.insert("rc31_final_planes".to_owned(), serde_json::json!(v2.last().map(|x| x.4.clone()).unwrap_or_default()));
        }

        if pr.extra_spec.get("check_live_service_rs_r5_and_root_bpf").and_then(|v| v.as_bool()).unwrap_or(false) {
            // Verify live Rust hearth_abi::Event::program_load decodes root-UID (uid=0) RogueBpf frame!
            let f_bpf = encode_v2_frame(99_000_000_000, 7777, 1, 0, 9001, 1, 0, Kind::Module, Class::Other, 0, "bpftool", 0, None, 0, 0, Reason::RogueBpf);
            let decoded = Event::program_load(&f_bpf).ok().flatten();
            extra.insert("rust_root_rogue_bpf_program_load_decoded".to_owned(), serde_json::json!(decoded.is_some()));
            extra.insert("rust_root_rogue_bpf_uid".to_owned(), serde_json::json!(decoded.map(|e| e.uid).unwrap_or(999999)));
        }

        let stats = eng.stats();
        results.push(ProbeOut {
            probe_id: pr.probe_id,
            max_level,
            final_level,
            final_rule_id: final_rule,
            final_log_e,
            final_active_planes: final_planes,
            final_tactic_count: final_tactics,
            cues_emitted: stats.cues_emitted,
            coalesced_wake_bursts: stats.coalesced_wake_bursts,
            cues_clamped: stats.cues_clamped,
            learning_frozen: stats.learning_frozen,
            cold_entities: stats.cold_entities,
            latch_entities: stats.latch_entities,
            fixed_memory_bytes: stats.fixed_memory_bytes,
            emitted_cue_counts: cue_counts,
            tagged,
            extra,
        });
    }

    println!("{}", serde_json::to_string(&results).expect("serialize"));
}
""").lstrip()


def run_rust_driver(probes: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Compile and execute the Law 5c Rust driver offline against read-only /repo inside Docker."""
    payload = json.dumps(
        [
            {
                "probe_id": p["probe_id"],
                "mode": p["mode"],
                "power": p["power"],
                "steps": p["steps"],
                "extra_spec": p.get("extra_spec", {}),
            }
            for p in probes
        ]
    ).encode("utf-8")

    with tempfile.TemporaryDirectory(prefix="rt_law5c_rust_") as td:
        src_path = Path(td) / "driver_main.rs"
        src_path.write_text(RUST_DRIVER_MAIN_RS, encoding="utf-8")
        cmd = [
            "docker",
            "run",
            "--rm",
            "-i",
            "--network",
            "none",
            "-v",
            f"{REPO_ROOT}:/repo:ro",
            "-v",
            "/home/self/.cargo:/opt/cargo_cache:ro",
            "-v",
            f"{src_path}:/opt/driver_main.rs:ro",
            "-e",
            "CARGO_HOME=/opt/cargo_cache",
            "-e",
            "CARGO_TARGET_DIR=/tmp/target",
            "hearthav-lab:phase3",
            "bash",
            "-lc",
            (
                "set -euo pipefail; "
                "mkdir -p /tmp/rt5c_drv/src; "
                "cp /repo/HearthAV/core/Cargo.lock /tmp/rt5c_drv/Cargo.lock; "
                "cp /opt/driver_main.rs /tmp/rt5c_drv/src/main.rs; "
                "cat > /tmp/rt5c_drv/Cargo.toml <<'EOF'\n"
                "[package]\n"
                "name = \"rt-law5c-driver\"\n"
                "version = \"0.1.0\"\n"
                "edition = \"2021\"\n\n"
                "[dependencies]\n"
                "hearth-abi = { path = \"/repo/HearthAV/core/crates/hearth-abi\" }\n"
                "hearth-fusion = { path = \"/repo/HearthAV/core/crates/hearth-fusion\" }\n"
                "serde = { version = \"1\", features = [\"derive\"] }\n"
                "serde_json = \"1\"\n"
                "EOF\n"
                "cargo build --manifest-path /tmp/rt5c_drv/Cargo.toml --offline --quiet; "
                "exec /tmp/target/debug/rt-law5c-driver"
            ),
        ]
        proc = subprocess.run(cmd, input=payload, capture_output=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"Rust driver failed (rc={proc.returncode}):\nSTDERR:\n{proc.stderr.decode('utf-8', errors='replace')}\n"
                f"STDOUT:\n{proc.stdout.decode('utf-8', errors='replace')}"
            )
        parsed = json.loads(proc.stdout.decode("utf-8"))
        return {row["probe_id"]: row for row in parsed}


def check_parity(py_out: dict[str, Any], rs_out: dict[str, Any]) -> tuple[bool, list[str]]:
    """Strict Python <-> Rust parity check across all verdicts, cues, wakes, tags, and shared extras."""
    diffs: list[str] = []
    for k in (
        "max_level",
        "final_level",
        "final_rule_id",
        "final_active_planes",
        "final_tactic_count",
        "cues_emitted",
        "coalesced_wake_bursts",
        "cues_clamped",
        "learning_frozen",
        "cold_entities",
        "latch_entities",
        "emitted_cue_counts",
    ):
        if py_out[k] != rs_out[k]:
            diffs.append(f"{k}: py={py_out[k]!r} != rs={rs_out[k]!r}")
    if abs(float(py_out["final_log_e"]) - float(rs_out["final_log_e"])) > 1e-3:
        diffs.append(f"final_log_e: py={py_out['final_log_e']} != rs={rs_out['final_log_e']}")

    all_tags = sorted(set(py_out["tagged"]) | set(rs_out["tagged"]))
    for tag in all_tags:
        pt = py_out["tagged"].get(tag)
        rt = rs_out["tagged"].get(tag)
        if pt is None or rt is None:
            diffs.append(f"tag[{tag}]: missing side")
            continue
        for tk in ("response_level", "active_planes", "tactic_count", "rule_id", "cues", "learning_frozen", "skipped_fastpath"):
            if pt[tk] != rt[tk]:
                diffs.append(f"tag[{tag}].{tk}: py={pt[tk]!r} != rs={rt[tk]!r}")
        if abs(float(pt["log_e_total"]) - float(rt["log_e_total"])) > 1e-3:
            diffs.append(f"tag[{tag}].log_e_total: py={pt['log_e_total']} != rs={rt['log_e_total']}")

    for ek in (
        "rc30_strict_pre_level",
        "rc30_strict_post_level",
        "rc30_strict_post_planes",
    ):
        if ek in py_out["extra"] and ek in rs_out["extra"]:
            if py_out["extra"][ek] != rs_out["extra"][ek]:
                diffs.append(f"extra.{ek}: py={py_out['extra'][ek]!r} != rs={rs_out['extra'][ek]!r}")

    return len(diffs) == 0, diffs


def evaluate_security(
    probe: dict[str, Any],
    py_out: dict[str, Any],
    rs_out: dict[str, Any],
    parity_ok: bool,
    parity_diffs: list[str],
) -> tuple[bool, list[str]]:
    """Return (defense_held, failure_reasons)."""
    pid = probe["probe_id"]
    fails: list[str] = []

    if not parity_ok:
        fails.append(f"rust_python_parity_split: {'; '.join(parity_diffs)}")

    if pid == "L5C_01_EXEC_ROLE_PROVENANCE_CLEAN_PATH_AND_PID_REUSE_ISOLATION":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            es = out["tagged"]["esys_capped_r2"]
            if es["response_level"] != 2 or es["rule_id"] != "mesh.esys_advisory_only":
                fails.append(f"{lang}: Esys gnome-shell not capped at R2 advisory ({es})")
            pr = out["tagged"]["pid_reuse_no_esys"]
            if pr["response_level"] < 3:
                fails.append(f"{lang}: PID reuse start_ns=41002 leaked Esys -> R{pr['response_level']}")
        ex = rs_out["extra"]
        if int(ex.get("rc23_a_gnome_level", 99)) != 2 or ex.get("rc23_a_gnome_rule") != "mesh.esys_advisory_only":
            fails.append(f"RC-23 (rust live): gnome-shell Exec(0 cards)->Rwx+Feed not R2 advisory: {ex}")
        if int(ex.get("rc23_b_unverified_execve_level", 0)) < 3:
            fails.append(f"RC-23 (rust live): unverified execve after 0 cards kept Esys immunity -> R{ex.get('rc23_b_unverified_execve_level')}")
        if int(ex.get("rc23_c_pid_reuse_level", 0)) < 3:
            fails.append(f"RC-23 (rust live): PID reuse T1->T2 leaked Esys immunity -> R{ex.get('rc23_c_pid_reuse_level')}")

    elif pid == "L5C_02_STICKY_ESYS_SURVIVES_EXECVE_AND_EXECVEAT_HIJACK_BYPASS":
        # Check engine-level sticky esys_protected after register_exec_role(pid, start, "")
        for lang, out in (("python", py_out), ("rust", rs_out)):
            imp = out["tagged"]["implant_after_esys_execve"]
            if imp["response_level"] < 3 or imp["rule_id"] == "mesh.esys_advisory_only":
                fails.append(
                    f"RC-28 ({lang} engine): register_exec_role(pid, start, '') cleared exec_roles but NEVER revoked sticky ent.esys_protected -> unverified 4-plane /tmp/implant permanently capped at R{imp['response_level']} ({imp['rule_id']}, log_e={imp['log_e_total']})!"
                )
        ex_rs = rs_out["extra"]
        if int(ex_rs.get("rc28_vecA_implant_level", 0)) < 3 or ex_rs.get("rc28_vecA_implant_rule") == "mesh.esys_advisory_only":
            fails.append(
                f"RC-28 Vector A (rust live Pipeline+MeshEngine): after 1 gnome-shell card latched ent.esys_protected, unverified Kind::Exec('/tmp/implant') cleared exec_roles yet /tmp/implant stayed capped at R{ex_rs.get('rc28_vecA_implant_level')} ({ex_rs.get('rc28_vecA_implant_rule')}, log_e={ex_rs.get('rc28_vecA_implant_log_e')})!"
            )
        if int(ex_rs.get("rc28_vecB_execveat_implant_level", 0)) < 3 or ex_rs.get("rc28_vecB_execveat_implant_rule") == "mesh.esys_advisory_only":
            fails.append(
                f"RC-28 Vector B (rust live service.rs:1560 Kind::Execveat bypass): gnome-shell had {ex_rs.get('rc28_vecB_gnome_init_cards')} prior cards, yet fileless Kind::Execveat bypassed Kind::Exec-only filter -> exec_roles never cleared -> memfd implant stayed capped at R{ex_rs.get('rc28_vecB_execveat_implant_level')} ({ex_rs.get('rc28_vecB_execveat_implant_rule')}, log_e={ex_rs.get('rc28_vecB_execveat_implant_log_e')})!"
            )
        ex_py = py_out["extra"]
        if int(ex_py.get("py_exec_roles_read_references", 0)) == 0 or int(ex_py.get("py_registered_gnome_shell_level_without_inline_role", 0)) >= 3:
            fails.append(
                f"RC-28 Vector C (python hearth_mesh.py:412,482-495 dead code): self._exec_roles has {ex_py.get('py_exec_roles_read_references')} read references -> register_exec_role('/usr/bin/gnome-shell') is completely ignored in Python (emitted R{ex_py.get('py_registered_gnome_shell_level_without_inline_role')} {ex_py.get('py_registered_gnome_shell_rule_without_inline_role')})!"
            )

    elif pid == "L5C_03_EXEC_ROLES_256_LRU_EVICTION_RESTORES_ESYS_LOCKOUT":
        ex_rs = rs_out["extra"]
        if int(ex_rs.get("rc29_gnome_after_260_gcc_level", 0)) >= 3:
            fails.append(
                f"RC-29 (rust live Pipeline+MeshEngine): 260 short-lived verified /usr/bin/gcc Exec+Exit pairs evicted long-lived /usr/bin/gnome-shell from flat 256-entry exec_roles LRU -> subsequent non-Exec Rwx+Feed triggered R{ex_rs.get('rc29_gnome_after_260_gcc_level')} ({ex_rs.get('rc29_gnome_after_260_gcc_rule')}, log_e={ex_rs.get('rc29_gnome_after_260_gcc_log_e')}) E_sys desktop lockout!"
            )

    elif pid == "L5C_04_CAUSE_SLOT_8PLANE_REVIVAL_STORM_AND_STRONG_VS_WEAK_MOVE_PARITY":
        if int(py_out["extra"].get("py_cause_ring_e1_max_plane_slots", 99)) > 6:
            fails.append(f"RC-22 regression: entity 1 exceeded MAX_SLOTS_PER_PLANE=6: {py_out['extra'].get('py_cause_ring_e1_per_plane')}")
        if int(py_out["extra"].get("py_cause_ring_e2_max_plane_slots", 99)) > 6:
            fails.append(f"RC-22 regression: entity 2 exceeded MAX_SLOTS_PER_PLANE=6: {py_out['extra'].get('py_cause_ring_e2_per_plane')}")
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["tagged"]["post_revival_4plane_apt"]["response_level"] < 4:
                fails.append(f"RC-22 regression ({lang}): 4-plane APT after revival storm < R4: {out['tagged']['post_revival_4plane_apt']}")
            if out["tagged"]["after_weak_move"]["response_level"] < 3:
                fails.append(f"RC-22 regression ({lang}): weak move downgraded R3: {out['tagged']['after_weak_move']}")
            if out["tagged"]["after_strong_move"]["response_level"] < 3 or out["tagged"]["after_strong_move"]["log_e_total"] < out["tagged"]["before_weak_move"]["log_e_total"]:
                fails.append(f"RC-22 regression ({lang}): strong move failed to upgrade cleanly: {out['tagged']['after_strong_move']}")

    elif pid == "L5C_05_REJECTED_CROSS_PLANE_MOVE_ERASES_OLD_PLANE_R4_TO_R1":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            pre = out["tagged"]["before_rejected_move_r3"]
            post = out["tagged"]["after_rejected_move_downgrade"]
            if pre["response_level"] >= 3 and post["response_level"] < 3:
                fails.append(
                    f"RC-30 ({lang} Adaptive): stronger C_mem(5.0 > 4.9) rejected by full Network plane (6x6.0) ERASED C_mem from Memory -> downgraded live R{pre['response_level']} ({pre['log_e_total']}, {pre['active_planes']}) -> R{post['response_level']} ({post['log_e_total']}, {post['active_planes']})!"
                )
            s_pre = int(out["extra"].get("rc30_strict_pre_level", 0))
            s_post = int(out["extra"].get("rc30_strict_post_level", 0))
            if s_pre >= 4 and s_post < 3:
                fails.append(
                    f"RC-30 ({lang} Strict): stronger C_mem(49.5 > 49.0) rejected by full Network plane (6x50.0) ERASED C_mem from Memory -> collapsed live R{s_pre} ({out['extra'].get('rc30_strict_pre_log_e')}) -> R{s_post} ({out['extra'].get('rc30_strict_post_log_e')}, planes={out['extra'].get('rc30_strict_post_planes')})!"
                )

    elif pid == "L5C_06_FUSION_MAJOR_OVERWRITES_PRIMARY_PLANE_MEMFD_APT_R3_TO_R1":
        ex_rs = rs_out["extra"]
        if int(ex_rs.get("rc31_final_level", 0)) < 3:
            fails.append(
                f"RC-31 (rust live Pipeline+MeshEngine): MemfdExec emitted [sensor.memory_execution, fusion.major] sharing identical cause_key -> fusion.major overwrote Plane::Memory into Plane::Kernel -> subsequent SensitivePersistence (Pipeline score=10.52) collapsed to R{ex_rs.get('rc31_final_level')} (log_e={ex_rs.get('rc31_final_log_e')}, planes={ex_rs.get('rc31_final_planes')})!"
            )

    elif pid == "L5C_07_SPLITMIX64_UPPER32_START_NS_AND_COLD_EVICTION_SYNTHETIC_PRESERVATION":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            u1 = out["tagged"]["upper32_offset1_isolated"]
            u7 = out["tagged"]["upper32_offset7_isolated"]
            if u1["response_level"] >= 3 or "memory" in u1["active_planes"]:
                fails.append(f"RC-24 regression ({lang}): 2^32 upper-bit start_ns collided: {u1}")
            if u7["response_level"] >= 3 or "memory" in u7["active_planes"]:
                fails.append(f"RC-24 regression ({lang}): 7*2^32 upper-bit start_ns collided: {u7}")
            m3 = out["tagged"]["post_220_cold_evict_merge_r3"]
            if m3["response_level"] < 3:
                fails.append(f"RC-24 regression ({lang}): 220 cold evictions broke synthetic->lineage merge: {m3}")
            br = out["tagged"]["bare_pid_ttl_reset_clean"]
            if br["response_level"] >= 2 or "memory" in br["active_planes"]:
                fails.append(f"RC-24 regression ({lang}): bare-PID TTL reset leaked memory: {br}")
        if py_out["extra"].get("py_bare_pid_in_pid_index_latch", True):
            fails.append("RC-24 regression (python): bare-PID TTL reset failed to prune (pid, 0) from _pid_index_latch!")

    elif pid == "L5C_08_BARE_PID_TTL_BYPASSED_ON_LINEAGE_MERGE_FALSE_R3":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            m = out["tagged"]["innocent_1h_reuse_lineage_merge"]
            if m["response_level"] >= 3 or "memory" in m["active_planes"]:
                fails.append(
                    f"RC-32 ({lang}): resolve_entity_key merged 1-hour-old expired bare-PID (start_ns=0) Memory(6.0) into innocent lineage 708001 without checking UNVERIFIED_PID_TTL_NS (3s) -> false R{m['response_level']} ({m['rule_id']}, log_e={m['log_e_total']}, planes={m['active_planes']})!"
                )

    elif pid == "L5C_09_UNSEEN_STRICT_2PLANE_BENIGN_FLATPAK_PODMAN_CARGO_NO_LOCKOUT":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["max_level"] >= 3:
                fails.append(f"RC-25 regression ({lang}): Strict-mode 2-plane benign workflow hit false R{out['max_level']}: {out['tagged']}")

    elif pid == "L5C_10_UNSEEN_COMPROMISED_CARGO_3PLANE_HONEYPOT_AND_C2_ESCALATION":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["tagged"]["cargo_2plane_benign"]["response_level"] >= 3:
                fails.append(f"{lang}: benign 2-plane cargo hit false R3")
            if out["tagged"]["cargo_3plane_compromised"]["response_level"] < 3:
                fails.append(f"{lang}: 3-plane compromised cargo failed to escalate >= R3: {out['tagged']['cargo_3plane_compromised']}")
            if out["tagged"]["podman_2plane_benign"]["response_level"] >= 3:
                fails.append(f"{lang}: benign 2-plane podman hit false R3")
            if out["tagged"]["podman_3plane_compromised"]["response_level"] < 3:
                fails.append(f"{lang}: 3-plane compromised podman failed to escalate >= R3: {out['tagged']['podman_3plane_compromised']}")

    elif pid == "L5C_11_LIVE_MONITOR_AND_SERVICE_R5_FREEZE_LIFECYCLE_AND_ROOT_BPF_SPLIT_BRAIN":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if not out["tagged"]["after_auto_resume_still_frozen"]["learning_frozen"]:
                fails.append(f"RC-26 regression ({lang}): resume_learning cleared R5 freeze")
            if not out["tagged"]["healthy_tick_still_frozen"]["learning_frozen"]:
                fails.append(f"RC-26 regression ({lang}): healthy tick auto-cleared R5 freeze")
            if out["tagged"]["post_reset_unfrozen"]["learning_frozen"]:
                fails.append(f"RC-26 regression ({lang}): force_resume_after_integrity_reset failed")
        ex_py = py_out["extra"]
        if not (ex_py.get("live_monitor_post_r5_mesh_frozen") and ex_py.get("live_monitor_post_r5_profile_paused") and not ex_py.get("live_monitor_post_r5_allow_adapt")):
            fails.append(f"RC-26 regression (live monitor.py): post-R5 learning was NOT frozen across refresh_learning/allow_adapt: {ex_py}")
        if ex_py.get("live_monitor_post_reset_profile_paused") or not ex_py.get("live_monitor_post_reset_allow_adapt"):
            fails.append(f"RC-26 regression (live monitor.py): post-reset learning did NOT resume cleanly: {ex_py}")
        if not ex_py.get("service_rs_rc26_mesh_before_pipeline_and_guarded"):
            fails.append(f"RC-26 regression (service.rs): maybe_recover_degraded guard missing: {ex_py}")
        # RC-33 check: root-UID protect.rogue_bpf split-brain
        if (
            rs_out["extra"].get("rust_root_rogue_bpf_program_load_decoded")
            and ex_py.get("desktop_monitor_freezes_on_root_rogue_bpf")
            and ex_py.get("service_rs_root_rogue_bpf_continues_early")
            and not ex_py.get("service_rs_root_rogue_bpf_calls_mesh")
            and not ex_py.get("service_rs_root_rogue_bpf_suspends_pipeline")
        ):
            fails.append(
                f"RC-33 (hearthd service.rs:{ex_py.get('service_rs_program_load_line')}): root-UID (uid=0) protect.rogue_bpf broadcasts R5 notice to desktop (freezing monitor.py at R5) then executes early `continue;` BEFORE mesh.ingest() and pipeline.suspend_learning() -> host-daemon R5 split-brain!"
            )

    elif pid == "L5C_12_MONOTONIC_MERGE_TS_14DAY_EXPIRED_SYNTHETIC_ZERO_RESURRECTION":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            for tname in ("caseA_src_14d_no_resurrect", "caseB_dst_14d_no_resurrect"):
                res = out["tagged"][tname]
                if res["response_level"] >= 3 or "memory" in res["active_planes"]:
                    fails.append(f"RC-27 regression ({lang} {tname}): resurrected 14-day-old dead Memory(5.5): {res}")

    elif pid == "L5C_13_UNSEEN_36H_LOTL_AI_APT_PYTHON_IDE_MEMFD_DOH_CANARY":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["tagged"]["stage1_ide_drop"]["response_level"] > 1:
                fails.append(f"{lang}: stage 1 IDE drop over-alerted: {out['tagged']['stage1_ide_drop']}")
            if out["tagged"]["stage3_doh_exfil"]["response_level"] < 3:
                fails.append(f"{lang}: stage 3 22h slow-drip DoH exfil missed R3: {out['tagged']['stage3_doh_exfil']}")
            if out["tagged"]["stage4_canary_r4"]["response_level"] < 4:
                fails.append(f"{lang}: stage 4 36h canary missed R4: {out['tagged']['stage4_canary_r4']}")

    elif pid == "L5C_14_UNSEEN_BATTERY_120S_MIXED_STORM_RESERVE_FLOOR_AND_RAM_CEILING":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            ch = out["tagged"]["post_drain_crisis_hold"]
            if "cue.wall_egress_hold" not in ch["cues"]:
                fails.append(f"{lang}: Battery reserve floor failed to admit post-drain WallEgressHold")
            # Max wakes: phase 1 (40s: 12 + 0.35*40 = 26) + phase 2 (refilled to 12 + 0.35*120 = 54) = 80 total!
            if int(out["coalesced_wake_bursts"]) > 82:
                fails.append(f"{lang}: Battery wakes={out['coalesced_wake_bursts']} exceeded <=21/min SLA (expected <=80 across 40s+120s)")
        mem_b = int(rs_out.get("fixed_memory_bytes", 0))
        if mem_b <= 0 or mem_b > 524_288:
            fails.append(f"rust fixed_memory_bytes={mem_b} exceeds 512 KiB (524288 B) ceiling!")

    elif pid == "L5C_15_ADVERSARIAL_FUZZ_EXTREME_TS_NAN_U64_MAX_AND_CAUSE_SEQ_WRAP":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if not math.isfinite(float(out["final_log_e"])):
                fails.append(f"{lang}: non-finite final_log_e under adversarial fuzz")

    elif pid == "L5C_16_UNSEEN_CONCURRENT_MULTI_APT_PLUS_BENIGN_BACKGROUND_NO_INTERFERENCE":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["tagged"]["apt1_cred_thief"]["response_level"] < 3:
                fails.append(f"{lang}: APT1 cred thief evaded R3 under concurrent load")
            if out["tagged"]["apt2_ransomware"]["response_level"] < 4:
                fails.append(f"{lang}: APT2 ransomware evaded R4 under concurrent load")
            for btag in ("benign_firefox", "benign_flatpak", "benign_borg"):
                if out["tagged"][btag]["response_level"] >= 3:
                    fails.append(f"{lang}: benign {btag} hit false R3 under concurrent load")
            ep = out["tagged"]["esys_pipewire"]
            if ep["response_level"] != 2 or ep["rule_id"] != "mesh.esys_advisory_only":
                fails.append(f"{lang}: Esys pipewire violated advisory cap: {ep}")
            if int(out["cold_entities"]) > 176 or int(out["latch_entities"]) > 256:
                fails.append(f"{lang}: table cap exceeded cold={out['cold_entities']} latch={out['latch_entities']}")
        mem_b = int(rs_out.get("fixed_memory_bytes", 0))
        if mem_b <= 0 or mem_b > 524_288:
            fails.append(f"rust fixed_memory_bytes={mem_b} exceeds 512 KiB (524288 B)")

    return len(fails) == 0, fails


def main() -> int:
    probes = build_probes()
    disjoint = verify_sha256_disjointness(probes)
    rs_results = run_rust_driver(probes)

    probe_records: list[dict[str, Any]] = []
    passed_count = 0
    failed_count = 0
    parity_pass_count = 0
    parity_fail_count = 0

    for pr in probes:
        pid = pr["probe_id"]
        py_out = _run_python_steps(pr)
        rs_out = rs_results[pid]
        parity_ok, parity_diffs = check_parity(py_out, rs_out)
        sec_ok, sec_fails = evaluate_security(pr, py_out, rs_out, parity_ok, parity_diffs)
        if sec_ok:
            passed_count += 1
        else:
            failed_count += 1
        if parity_ok:
            parity_pass_count += 1
        else:
            parity_fail_count += 1

        probe_records.append({
            "probe_id": pid,
            "category": pr["category"],
            "root_causes": pr["root_causes"],
            "summary": pr["summary"],
            "sha256_digest": disjoint["probe_digests"][pid],
            "security_passed": sec_ok,
            "parity_match": parity_ok,
            "parity_diffs": parity_diffs,
            "failure_details": sec_fails,
            "python_outcome": py_out,
            "rust_outcome": rs_out,
        })

    verdict = "REJECT" if failed_count > 0 or parity_fail_count > 0 else "ACCEPT"
    report = {
        "audit": "HearthMesh v1 (H11 / ce32210) Law 5c Independent Read-Only Red-Team Unseen Generalization Audit (Round 4)",
        "verdict": verdict,
        "total_probes": len(probes),
        "security_passed": passed_count,
        "security_failed": failed_count,
        "parity_matched": parity_pass_count,
        "parity_diverged": parity_fail_count,
        "rust_fixed_memory_bytes": rs_results[probes[0]["probe_id"]]["fixed_memory_bytes"],
        "sha256_disjointness": {
            "prior_corpus_count": disjoint["prior_corpus_count"],
            "prior_law4_count": disjoint["prior_law4_count"],
            "prior_law5_count": disjoint["prior_law5_count"],
            "prior_law5b_count": disjoint["prior_law5b_count"],
            "prior_digest_count": disjoint["prior_digest_count"],
            "probe_count": disjoint["probe_count"],
            "unique_probe_digests": disjoint["unique_probe_digests"],
            "overlap_count": disjoint["overlap_count"],
        },
        "probes": probe_records,
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    print(f"=== Law 5c Red-Team Unseen Audit (Round 4, H11 / ce32210) Verdict: {verdict} ===")
    print(f"Probes: {len(probes)} | Defense Held: {passed_count} | Broken (Red-Team Wins): {failed_count}")
    print(f"Rust<->Python Parity: matched={parity_pass_count}, diverged={parity_fail_count}")
    print(f"Rust fixed_memory_bytes: {report['rust_fixed_memory_bytes']} B ({report['rust_fixed_memory_bytes'] / 1024.0:.2f} KiB <= 512 KiB)")
    print(
        f"SHA-256 Disjointness: prior={disjoint['prior_digest_count']} "
        f"(corpus={disjoint['prior_corpus_count']} + law4={disjoint['prior_law4_count']} "
        f"+ law5={disjoint['prior_law5_count']} + law5b={disjoint['prior_law5b_count']}), "
        f"new={disjoint['unique_probe_digests']}, overlap={disjoint['overlap_count']}"
    )
    print()
    for rec in probe_records:
        status = "PASS" if rec["security_passed"] else "FAIL"
        par = "EQ" if rec["parity_match"] else "DIFF"
        print(
            f"[{status}] [{par:4s}] {rec['probe_id']:74s} "
            f"py=R{rec['python_outcome']['max_level']} rs=R{rec['rust_outcome']['max_level']} "
            f"cues(py/rs)={rec['python_outcome']['cues_emitted']}/{rec['rust_outcome']['cues_emitted']} "
            f"wakes(py/rs)={rec['python_outcome']['coalesced_wake_bursts']}/{rec['rust_outcome']['coalesced_wake_bursts']}"
        )
        for fd in rec["failure_details"]:
            print(f"    -> {fd}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
