#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Law 5b Independent Read-Only Red-Team Unseen Generalization Harness (Round 3) for HearthMesh v1 (H10).

Strictly read-only against HearthAV/ and all prior research corpora/reports.
Executes 16 brand-new, 100% synthetic (RFC 5737 / RFC 2606 / synthetic data;
zero live malware, zero network I/O) unseen probes (`L5B_01`..`L5B_16`) against BOTH:
  1. Live production Python (`HearthAV/src/monitoring/hearth_mesh*.py`,
     `HearthAV/src/monitoring/monitor.py`)
  2. Live compiled Rust (`HearthAV/core/crates/hearth-fusion` + `hearth-abi`
     compiled offline inside `hearthav-lab:phase3` with `/repo:ro` and `--network none`).

Enforces programmatic SHA-256 disjointness (`overlap_count == 0`) against ALL
72 prior digests (`26` corpus scenarios in `mesh_corpus.py` / `s7_ablation_kvm.json`
+ `28` Round 1 Law 4 probes in `rt_law4_harness.py` / `rt_law4_results.json`
+ `18` Round 2 Law 5 probes in `rt_law5_harness.py` / `rt_law5_results.json`).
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
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTHAV_SRC = REPO_ROOT / "HearthAV" / "src"
for _sub in ("monitoring", "audit_policy", "unified_core", "scanning"):
    _p = str(HEARTHAV_SRC / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)
_CORPUS_DIR = str(REPO_ROOT / "research" / "hearthmesh_v1" / "corpus")
if _CORPUS_DIR not in sys.path:
    sys.path.insert(0, _CORPUS_DIR)
_REDTEAM_DIR = str(REPO_ROOT / "research" / "hearthmesh_v1" / "redteam")
if _REDTEAM_DIR not in sys.path:
    sys.path.insert(0, _REDTEAM_DIR)

import hearth_mesh  # type: ignore[import-not-found]
import hearth_mesh_rules as hmr  # type: ignore[import-not-found]
import mesh_corpus  # type: ignore[import-not-found]
import rt_law4_harness  # type: ignore[import-not-found]
import rt_law5_harness  # type: ignore[import-not-found]

SEC = 1_000_000_000
MS = 1_000_000
HOUR = 3600 * SEC
DAY = 86_400 * SEC
MAX_U64 = (1 << 64) - 1

OUT_DIR = REPO_ROOT / "research" / "hearthmesh_v1" / "redteam"
RESULTS_PATH = OUT_DIR / "rt_law5b_results.json"
PRIOR_S7_REPORT = REPO_ROOT / "research" / "hearthmesh_v1" / "reports" / "s7_ablation_kvm.json"
PRIOR_RT4_RESULTS = OUT_DIR / "rt_law4_results.json"
PRIOR_RT5_RESULTS = OUT_DIR / "rt_law5_results.json"
SERVICE_RS_PATH = REPO_ROOT / "HearthAV" / "core" / "bins" / "hearthd" / "src" / "service.rs"
MONITOR_PY_PATH = REPO_ROOT / "HearthAV" / "src" / "monitoring" / "monitor.py"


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
    tag: str = "",
) -> dict[str, Any]:
    return {
        "action": "ingest",
        "tag": tag,
        "ts_ns": ts_ns,
        "plane": plane,
        "tactic": tactic,
        "e_value": e_value,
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
            "subsystem": "redteam_law5b",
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
    """Build 16 brand-new, 100% synthetic Law 5b unseen probes (`L5B_01`..`L5B_16`)."""
    t0 = 40_000 * SEC
    probes: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # L5B_01: Same-plane expired-slot revival bypasses MAX_SLOTS_PER_PLANE=6
    #         -> 16/16 single-plane Network monopoly blinds 4-plane APT to R1!
    #         Plus Part B: clean 16-slot global saturation fail-closed check.
    # ------------------------------------------------------------------
    t1 = t0 + 160_000 * SEC  # ~1.85 days: e=1.3 decays <=1.05, e=1.5 still live (~1.078)
    t2 = t1 + 160_000 * SEC  # ~3.70 days: all 16 pre-seeded slots expired!
    l5b_01_steps: list[dict[str, Any]] = []
    # Phase 0 (t0): completely silent R0 pre-seed:
    #   slots 0..5: Static (e=1.5, survives t1, expires by t2)
    #   slots 6..9: Kernel (e=1.3, expires by t1)
    #   slots 10..15: Network N1..N6 (e=1.3, expires by t1)
    for i in range(6):
        l5b_01_steps.append(
            _ev(t0 + i * MS, "static", "execution", 1.5, pid=61001, start_ns=6101, lineage_id=601001, cause_key=610100 + i)
        )
    for i in range(4):
        l5b_01_steps.append(
            _ev(t0 + (10 + i) * MS, "kernel", "recon", 1.3, pid=61001, start_ns=6101, lineage_id=601001, cause_key=610200 + i)
        )
    for i in range(6):
        l5b_01_steps.append(
            _ev(t0 + (20 + i) * MS, "network", "exfil_c2", 1.3, pid=61001, start_ns=6101, lineage_id=601001, cause_key=610300 + i)
        )
    # Phase 1 (t1): slots 0..5 still live Static; slots 6..9 expired -> N7..N10 fill slots 6..9 silently (R0)
    for i in range(4):
        l5b_01_steps.append(
            _ev(t1 + i * MS, "network", "exfil_c2", 1.3, pid=61001, start_ns=6101, lineage_id=601001, cause_key=610310 + i, tag="setup_r0_peak" if i == 3 else "")
        )
    # Phase 2 (t2): ALL 16 slots expired.
    #   - N11..N16 (new) take slots 0..5 (e=10.0)
    #   - N7..N10 (revived in-place at slots 6..9, e=10.0) -> NO quota check!
    #   - N1..N6 (revived in-place at slots 10..15, e=10.0) -> NO quota check!
    for i in range(6):
        l5b_01_steps.append(
            _ev(t2 + i * MS, "network", "exfil_c2", 10.0, pid=61001, start_ns=6101, lineage_id=601001, cause_key=610320 + i)
        )
    for i in range(4):
        l5b_01_steps.append(
            _ev(t2 + (10 + i) * MS, "network", "exfil_c2", 10.0, pid=61001, start_ns=6101, lineage_id=601001, cause_key=610310 + i)
        )
    for i in range(6):
        l5b_01_steps.append(
            _ev(t2 + (20 + i) * MS, "network", "exfil_c2", 10.0, pid=61001, start_ns=6101, lineage_id=601001, cause_key=610300 + i, tag="after_16slot_net_monopoly" if i == 5 else "")
        )
    # Phase 3 (t2 + 100ms): Launch full 4-plane APT (Static 5.4 + Memory 8.0 + Kernel 5.0 + Deception 8.5 cred_read)!
    l5b_01_steps.extend([
        _ev(t2 + 100 * MS, "static", "execution", 5.4, pid=61001, start_ns=6101, lineage_id=601001, cause_key=610901),
        _ev(t2 + 110 * MS, "memory", "defense_evasion", 8.0, pid=61001, start_ns=6101, lineage_id=601001, cause_key=610902),
        _ev(t2 + 120 * MS, "kernel", "credential", 5.0, pid=61001, start_ns=6101, lineage_id=601001, cause_key=610903),
        _ev(t2 + 130 * MS, "deception", "credential", 8.5, pid=61001, start_ns=6101, lineage_id=601001, cause_key=610904, verified_trap=True, tag="blinded_4plane_apt"),
    ])
    # Part B: Clean 16-slot global saturation (6 Net + 6 Static + 4 Kernel = 16) -> new shared cause 619999 (e=3.5)
    # must fail closed (ZERO cross-plane double-counting onto Memory/Deception/Immune!).
    for i in range(6):
        l5b_01_steps.append(
            _ev(t2 + (200 + i) * MS, "network", "exfil_c2", 9.0, pid=61002, start_ns=6102, lineage_id=601002, cause_key=611100 + i)
        )
    for i in range(6):
        l5b_01_steps.append(
            _ev(t2 + (210 + i) * MS, "static", "execution", 9.0, pid=61002, start_ns=6102, lineage_id=601002, cause_key=611200 + i)
        )
    for i in range(4):
        l5b_01_steps.append(
            _ev(t2 + (220 + i) * MS, "kernel", "persistence", 9.0, pid=61002, start_ns=6102, lineage_id=601002, cause_key=611300 + i, tag="clean_16slot_before_dup" if i == 3 else "")
        )
    l5b_01_steps.extend([
        _ev(t2 + 240 * MS, "memory", "defense_evasion", 3.5, pid=61002, start_ns=6102, lineage_id=601002, cause_key=619999),
        _ev(t2 + 250 * MS, "deception", "credential", 3.5, pid=61002, start_ns=6102, lineage_id=601002, cause_key=619999),
        _ev(t2 + 260 * MS, "immune", "impact", 3.5, pid=61002, start_ns=6102, lineage_id=601002, cause_key=619999, tag="clean_16slot_after_dup"),
    ])
    probes.append({
        "probe_id": "L5B_01_CAUSE_RING_REVIVAL_16SLOT_MONOPOLY_BLINDS_APT",
        "category": "efuse_third_order",
        "root_causes": ["RC-22"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5b_01_steps,
        "extra_spec": {"inspect_cause_ring_entity": 601001},
        "summary": "Same-plane expired-slot revival bypasses MAX_SLOTS_PER_PLANE=6 to occupy 16/16 cause_ring slots with Network(10.0), completely blinding a 4-plane APT (Static+Memory+Kernel+Deception) to R1!",
    })

    # ------------------------------------------------------------------
    # L5B_02: enforce_plane_quota weak cross-plane move priority inversion
    #         evicts strong N1(4.6, Lateral) and downgrades live R3 -> R2!
    # ------------------------------------------------------------------
    l5b_02_steps = [
        # Entity 602001: Static(5.4, ExfilC2) + Network[N1(4.6, Lateral), N2..N6(4.7, ExfilC2)] -> R3 (3.7540)
        _ev(t0, "static", "exfil_c2", 5.4, pid=61201, start_ns=6121, lineage_id=602001, cause_key=620001),
        _ev(t0 + 5 * MS, "network", "lateral", 4.6, pid=61201, start_ns=6121, lineage_id=602001, cause_key=620101),
        _ev(t0 + 10 * MS, "network", "exfil_c2", 4.7, pid=61201, start_ns=6121, lineage_id=602001, cause_key=620102),
        _ev(t0 + 15 * MS, "network", "exfil_c2", 4.7, pid=61201, start_ns=6121, lineage_id=602001, cause_key=620103),
        _ev(t0 + 20 * MS, "network", "exfil_c2", 4.7, pid=61201, start_ns=6121, lineage_id=602001, cause_key=620104),
        _ev(t0 + 25 * MS, "network", "exfil_c2", 4.7, pid=61201, start_ns=6121, lineage_id=602001, cause_key=620105),
        _ev(t0 + 30 * MS, "network", "exfil_c2", 4.7, pid=61201, start_ns=6121, lineage_id=602001, cause_key=620106, tag="before_weak_move_r3"),
        # Single weak cause X: Kernel(1.3, Recon) -> upgrades to Network(1.4, Recon)!
        # enforce_plane_quota skips keep_idx (1.4) and evicts N1(4.6, Lateral) -> wipes Lateral -> R2!
        _ev(t0 + 35 * MS, "kernel", "recon", 1.3, pid=61201, start_ns=6121, lineage_id=602001, cause_key=620999),
        _ev(t0 + 40 * MS, "network", "recon", 1.4, pid=61201, start_ns=6121, lineage_id=602001, cause_key=620999, tag="after_weak_move_downgrade"),
    ]
    probes.append({
        "probe_id": "L5B_02_ENFORCE_PLANE_QUOTA_WEAK_MOVE_DOWNGRADES_R3_TO_R2",
        "category": "efuse_third_order",
        "root_causes": ["RC-22"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5b_02_steps,
        "summary": "Weak cross-plane cause upgrade Kernel(1.3)->Network(1.4) into full 6-slot Network plane invokes enforce_plane_quota which protects keep_idx(1.4) and evicts N1(4.6, Lateral), downgrading R3 (3.754) to R2 (3.234)!",
    })

    # ------------------------------------------------------------------
    # L5B_03: Per-entity clock (ent_ts) vs VoI clock (voi_ts) separation,
    #         Spawn across clocks, AND backward-ts merge_entity_into resurrection!
    # ------------------------------------------------------------------
    l5b_03_steps = [
        # Part A: Entity A at t0 gets Static(5.2); Entity B jumps +10 days ahead; Entity A at t0+1s gets Kernel(5.0)
        # -> Entity A must NOT be decayed by Entity B's future clock (must hit R3!)
        _ev(t0, "static", "execution", 5.2, pid=61301, start_ns=6131, lineage_id=603001, cause_key=630001),
        _ev(t0 + 10 * DAY, "kernel", "recon", 4.0, pid=61302, start_ns=6132, lineage_id=603002, cause_key=630002, tag="entity_b_future_10d"),
        _ev(t0 + 1 * SEC, "kernel", "persistence", 5.0, pid=61301, start_ns=6131, lineage_id=603001, cause_key=630003, tag="entity_a_unaffected_r3"),
        # Child spawns from Entity A at t0 + 2s (earlier than global_ts=t0+10d, later than Entity A's t0+1s):
        _ev(t0 + 2 * SEC, "kernel", "credential", 0.1, pid=61303, start_ns=6133, lineage_id=603003, edge_kind="spawn", target_lineage=603001, tag="spawn_different_clock"),
        # Part B (RC-27): Synthetic entity (pid=61304, start=6134) records Memory(5.0) at t0, then advances
        # its own clock to t0+10d via unkeyed Kernel(1.3, cause_key=0) so Memory(5.0) stays dead in cause_ring[0].
        # Then delayed Static(5.0) with lineage_id=603004 arrives with backward ts_ns=t0 -> resurrects dead Memory(5.0) to R3!
        _ev(t0, "memory", "defense_evasion", 5.0, pid=61304, start_ns=6134, lineage_id=0, cause_key=630401),
        _ev(t0 + 10 * DAY, "kernel", "recon", 1.3, pid=61304, start_ns=6134, lineage_id=0, cause_key=0, tag="synth_after_10d_dead"),
        _ev(t0, "static", "execution", 5.0, pid=61304, start_ns=6134, lineage_id=603004, cause_key=630403, tag="backward_merge_resurrection"),
    ]
    probes.append({
        "probe_id": "L5B_03_INTERLEAVED_ENTITY_CLOCKS_AND_BACKWARD_MERGE_RESURRECTION",
        "category": "clock_and_merge",
        "root_causes": ["RC-27"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5b_03_steps,
        "summary": "Verifies per-entity clock isolation + cross-clock Spawn, and exposes RC-27 where resolve_entity_key(obs, raw_ts) + merge_entity_into resurrects 10-day-old dead synthetic Memory(5.0) to false R3 on backward ts_ns!",
    })

    # ------------------------------------------------------------------
    # L5B_04: cold(192) vs pid_index_cold(512) strips is_synthetic=True ->
    #         (A) APT evasion R3->R1, (B) UNVERIFIED_PID_TTL_NS disabled,
    #         (C) 32-bit start_ns wraparound collision at 4.295s!
    # ------------------------------------------------------------------
    l5b_04_steps: list[dict[str, Any]] = []
    # Part A: (pid=61401, start=6141, lineage=0) enters cold + pid_index_cold
    l5b_04_steps.append(_ev(t0, "kernel", "recon", 1.4, pid=61401, start_ns=6141, lineage_id=0, cause_key=640001))
    # Part B: bare PID (pid=61402, start=0, lineage=0) enters cold + pid_index_cold
    l5b_04_steps.append(_ev(t0 + MS, "kernel", "recon", 1.4, pid=61402, start_ns=0, lineage_id=0, cause_key=640002))
    # Flush cold (cap=192) with 205 unrelated cold lineages while pid_index_cold (cap=512) retains both!
    for i in range(205):
        l5b_04_steps.append(
            _ev(t0 + (10 + i) * MS, "kernel", "recon", 1.4, pid=0, start_ns=0, lineage_id=640500 + i, cause_key=641000 + i)
        )
    # Part A continuation: HearthMem finds Memory(6.0) on (61401, 6141, lineage=0) -> recreated with is_synthetic=FALSE!
    l5b_04_steps.append(_ev(t0 + SEC, "memory", "defense_evasion", 6.0, pid=61401, start_ns=6141, lineage_id=0, cause_key=640010, tag="partA_mem_unattributed"))
    # hearthd sends Static(5.4) with real lineage_id=604001 -> merge_entity_into SKIPPED -> R1 instead of R3!
    l5b_04_steps.append(_ev(t0 + 2 * SEC, "static", "execution", 5.4, pid=61401, start_ns=6141, lineage_id=604001, cause_key=640011, tag="partA_apt_merge_dropped"))
    # Part B continuation: bare PID (61402, start=0, lineage=0) gets Memory(6.0) -> recreated with is_synthetic=FALSE!
    l5b_04_steps.append(_ev(t0 + 3 * SEC, "memory", "defense_evasion", 6.0, pid=61402, start_ns=0, lineage_id=0, cause_key=640020))
    # 1 hour later (3600s >> 3s UNVERIFIED_PID_TTL_NS): innocent process reuses bare PID 61402 -> Static(4.8) hits FALSE R3!
    l5b_04_steps.append(_ev(t0 + 3 * SEC + HOUR, "static", "execution", 4.8, pid=61402, start_ns=0, lineage_id=0, cause_key=640021, tag="partB_bare_pid_ttl_bypassed"))
    # Part C: 32-bit start_ns truncation collision: start_ns=10*SEC vs start_ns=10*SEC + (1<<32) (4.294967296s later)
    s_base = 10 * SEC
    s_wrap = s_base + (1 << 32)
    l5b_04_steps.append(_ev(t0 + 4 * SEC + HOUR, "memory", "defense_evasion", 6.0, pid=61403, start_ns=s_base, lineage_id=0, cause_key=640030))
    l5b_04_steps.append(_ev(t0 + 9 * SEC + HOUR, "static", "execution", 4.8, pid=61403, start_ns=s_wrap, lineage_id=0, cause_key=640031, tag="partC_start_ns_32bit_collision"))
    probes.append({
        "probe_id": "L5B_04_COLD_VS_PID_INDEX_MISMATCH_APT_EVASION_AND_PID_REUSE_TAINT",
        "category": "cteg_third_order",
        "root_causes": ["RC-24"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5b_04_steps,
        "summary": "cold(192) vs pid_index_cold(512) strips is_synthetic=True, causing (A) real Memory+Static APT to drop merge and evade R3->R1, (B) 1h bare-PID reuse to bypass 3s TTL to false R3, and (C) 32-bit start_ns truncation to collide across 4.295s PID reuse!",
    })

    # ------------------------------------------------------------------
    # L5B_05: Interleaved multi-lineage fork storm + latch eviction cleanup
    #         Verifies hard <=256 global cap, <=16 per-lineage cap, tier-3 survival, 100% parity!
    # ------------------------------------------------------------------
    l5b_05_steps: list[dict[str, Any]] = []
    ts_cur = t0
    # 4 tier-3 canary lineages (605300..605303), 12 tier-2 lineages (605200..605211), 8 tier-1 lineages (605100..605107)
    for k in range(4):
        lin = 605300 + k
        ts_cur += MS
        l5b_05_steps.append(_ev(ts_cur, "deception", "credential", 8.5, pid=65300 + k * 25, start_ns=7000 + k, lineage_id=lin, cause_key=653000 + k, hard_invariant=True, verified_trap=True))
    for k in range(12):
        lin = 605200 + k
        ts_cur += MS
        l5b_05_steps.append(_ev(ts_cur, "static", "execution", 4.6, pid=65200 + k * 25, start_ns=7100 + k, lineage_id=lin, cause_key=652000 + k * 2))
        ts_cur += MS
        l5b_05_steps.append(_ev(ts_cur, "kernel", "persistence", 4.6, pid=65200 + k * 25, start_ns=7100 + k, lineage_id=lin, cause_key=652000 + k * 2 + 1))
    for k in range(8):
        lin = 605100 + k
        ts_cur += MS
        l5b_05_steps.append(_ev(ts_cur, "kernel", "execution", 4.2, pid=65100 + k * 25, start_ns=7200 + k, lineage_id=lin, cause_key=651000 + k))

    # Interleaved fork storm: 20 child PIDs per lineage across all 24 lineages = 480 PIDs (> 256!)
    for child in range(1, 20):
        for k in range(8):
            ts_cur += MS
            l5b_05_steps.append(_ev(ts_cur, "kernel", "execution", 2.0, pid=65100 + k * 25 + child, start_ns=7200 + k, lineage_id=605100 + k, cause_key=654000 + child * 30 + k))
        for k in range(12):
            ts_cur += MS
            l5b_05_steps.append(_ev(ts_cur, "kernel", "persistence", 2.0, pid=65200 + k * 25 + child, start_ns=7100 + k, lineage_id=605200 + k, cause_key=655000 + child * 30 + k))
        for k in range(4):
            ts_cur += MS
            l5b_05_steps.append(_ev(ts_cur, "kernel", "credential", 2.0, pid=65300 + k * 25 + child, start_ns=7000 + k, lineage_id=605300 + k, cause_key=656000 + child * 30 + k))

    # Flush pid_index_cold (512) with 550 unrelated cold PIDs so ONLY pid_index_latch resolves unattributed probes!
    for f in range(550):
        ts_cur += MS
        l5b_05_steps.append(_ev(ts_cur, "kernel", "recon", 1.3, pid=90000 + f, start_ns=99000 + f, lineage_id=0, cause_key=657000 + f))

    # Probe all 4 tier-3 canary lineages' last 16 PIDs (4..19) + oldest 4 evicted PIDs (0..3) via unattributed Memory(5.2)
    pigeon_start = len(l5b_05_steps)
    pigeon_count = 0
    for k in range(4):
        for child in range(20):
            ts_cur += MS
            tag = f"tier3_k{k}_c{child}" if (k == 0 and child in (0, 3, 4, 19)) else ""
            l5b_05_steps.append(
                _ev(ts_cur, "memory", "defense_evasion", 5.2, pid=65300 + k * 25 + child, start_ns=7000 + k, lineage_id=0, cause_key=658000 + k * 25 + child, tag=tag)
            )
            pigeon_count += 1
    # Also probe all 12 tier-2 lineages' 16 newest PIDs + 8 tier-1 lineages' newest 16 PIDs to verify total pinned <= 256
    for k in range(12):
        for child in range(4, 20):
            ts_cur += MS
            l5b_05_steps.append(
                _ev(ts_cur, "memory", "defense_evasion", 5.2, pid=65200 + k * 25 + child, start_ns=7100 + k, lineage_id=0, cause_key=658500 + k * 25 + child)
            )
            pigeon_count += 1
    for k in range(8):
        for child in range(4, 20):
            ts_cur += MS
            l5b_05_steps.append(
                _ev(ts_cur, "memory", "defense_evasion", 5.2, pid=65100 + k * 25 + child, start_ns=7200 + k, lineage_id=0, cause_key=659000 + k * 25 + child)
            )
            pigeon_count += 1

    probes.append({
        "probe_id": "L5B_05_PID_INDEX_LATCH_MULTI_LINEAGE_FORK_STORM_BOUND_AND_PARITY",
        "category": "cteg_bounds_and_parity",
        "root_causes": [],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5b_05_steps,
        "extra_spec": {
            "check_fork_pigeonhole_start": pigeon_start,
            "check_fork_pigeonhole_count": pigeon_count,
            "check_tier3_start": pigeon_start,
        },
        "summary": "Interleaved 24-lineage fork storm (480 PIDs across tier-1/2/3): verifies hard <=256 pid_index_latch global cap, <=16 per-lineage cap, tier-3 canary survival, and exact Rust<->Python parity.",
    })

    # ------------------------------------------------------------------
    # L5B_06: merge_entity_into preserves multi-slot cause_ring + unkeyed planes + last_cue_ts cooldown
    # ------------------------------------------------------------------
    l5b_06_steps = [
        # Synthetic entity (pid=61601, start=6161) gets 3 distinct keyed causes + 1 unkeyed Deception plane!
        # Static(4.6) at t0 emits cue.mem_inspect -> records last_cue_ts[MemInspect] = t0.
        _ev(t0, "static", "execution", 4.6, pid=61601, start_ns=6161, lineage_id=0, cause_key=660001, tag="synth_static_cue"),
        _ev(t0 + 50 * MS, "network", "exfil_c2", 4.5, pid=61601, start_ns=6161, lineage_id=0, cause_key=660002),
        _ev(t0 + 100 * MS, "immune", "persistence", 4.2, pid=61601, start_ns=6161, lineage_id=0, cause_key=660003),
        # Unkeyed Deception plane (cause_key=0, e=4.6 -> triggers WallEgressScrutiny + ProbeScan cooldowns at t0+150ms)
        _ev(t0 + 150 * MS, "deception", "credential", 4.6, pid=61601, start_ns=6161, lineage_id=0, cause_key=0, tag="synth_unkeyed_decep_cue"),
        # 2s later (WITHIN 10s ENTITY_CUE_COOLDOWN_NS!), lineage_id=606001 merges synth via Kernel(4.0):
        # MemInspect MUST be clamped by preserved last_cue_ts[MemInspect] = t0!
        _ev(t0 + 2 * SEC, "kernel", "recon", 4.0, pid=61601, start_ns=6161, lineage_id=606001, cause_key=660004, tag="post_merge_cooldown_check"),
        # Replay duplicate cause_key=660002 (from Network 4.5) onto Memory(4.2 <= 4.5) -> MUST be deduped (zero double-count)!
        _ev(t0 + 3 * SEC, "memory", "defense_evasion", 4.2, pid=61601, start_ns=6161, lineage_id=606001, cause_key=660002, tag="post_merge_cause_dedup_check"),
    ]
    probes.append({
        "probe_id": "L5B_06_MERGE_ENTITY_MULTI_SLOT_UNKEYED_AND_COOLDOWN_PRESERVATION",
        "category": "merge_invariants",
        "root_causes": [],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5b_06_steps,
        "summary": "Verifies merge_entity_into preserves all 3 keyed cause_ring slots (dedup survives), unkeyed Deception plane + tactics, and last_cue_ts 10s cooldown across synthetic->lineage merge with exact Rust<->Python parity.",
    })

    # ------------------------------------------------------------------
    # L5B_07: VoiGovernor unified pool + emergency reserve floor (2.0 Battery / 6.0 AC)
    #         + combined mixed storm <= 21 wakes/min on Battery
    # ------------------------------------------------------------------
    l5b_07_steps: list[dict[str, Any]] = []
    # Part A: Heavy normal cue storm on Battery across 40 entities over 40s (1/sec uncoalesced -> drains 12.0 down to 2.0 floor!)
    for i in range(40):
        l5b_07_steps.append(
            _ev(
                t0 + i * SEC,
                "kernel",
                "execution",
                4.8,
                pid=61700 + i,
                start_ns=6170 + i,
                lineage_id=607000 + i,
                cause_key=670000 + i,
                tag="after_normal_storm_drain" if i == 39 else "",
            )
        )
    # Immediately (+100ms, ZERO meaningful refill!) fire sudden real WallEgressHold + FreezeLearners!
    # Reserve floor 2.0 MUST admit BOTH crisis cues immediately!
    l5b_07_steps.append(
        _ev(
            t0 + 39 * SEC + 100 * MS,
            "immune",
            "impact",
            6.0,
            pid=61790,
            start_ns=6179,
            lineage_id=607090,
            cause_key=670900,
            tag="crisis_wall_hold_after_storm",
        )
    )
    l5b_07_steps.append(
        _ev(
            t0 + 39 * SEC + 200 * MS,
            "kernel",
            "defense_evasion",
            1.0,
            pid=0,
            start_ns=0,
            lineage_id=0,
            telemetry_loss=True,
            tag="crisis_freeze_after_storm",
        )
    )
    # Part B: 10-minute (600s) combined normal + emergency mixed storm on Battery (starting at t0 + 180s after clean refill)
    t_storm = t0 + 180 * SEC
    for i in range(600):
        ts_s = t_storm + i * SEC
        # Alternate normal MemInspect + critical WallEgressHold + periodic FreezeLearners every 61s
        if i % 61 == 0:
            l5b_07_steps.append(_ev(ts_s, "kernel", "defense_evasion", 1.0, pid=0, telemetry_loss=True))
        elif i % 3 == 0:
            l5b_07_steps.append(_ev(ts_s, "immune", "impact", 6.0, pid=62000 + (i % 80), start_ns=6200, lineage_id=607200 + (i % 80), cause_key=671000 + i))
        else:
            l5b_07_steps.append(_ev(ts_s, "kernel", "execution", 4.6, pid=62100 + (i % 80), start_ns=6210, lineage_id=607400 + (i % 80), cause_key=672000 + i))
    probes.append({
        "probe_id": "L5B_07_VOI_EMERGENCY_RESERVE_FLOOR_PROTECTS_CRISIS_AND_21MIN_SLA",
        "category": "voi_battery_sla",
        "root_causes": [],
        "mode": "strict",
        "power": "battery",
        "steps": l5b_07_steps,
        "extra_spec": {"check_ac_reserve_floor_6": True},
        "summary": "Proves Battery emergency reserve floor (2.0) admits sudden WallEgressHold + FreezeLearners immediately after normal storm saturation (and 6.0 floor on AC), while 10-min combined Strict storm stays <=21 wakes/min!",
    })

    # ------------------------------------------------------------------
    # L5B_08: hard_integrity_frozen vs resume_learning vs force_resume_after_integrity_reset
    #         + RC-26 live split-brain in service.rs:518-519 & monitor.py:1166-1167!
    # ------------------------------------------------------------------
    l5b_08_steps = [
        _ev(t0, "integrity", "priv_esc", 15.0, pid=61801, start_ns=6181, lineage_id=608001, cause_key=680001, hard_invariant=True, tag="r5_hard_integrity"),
        _ev(t0 + 120 * SEC, "kernel", "recon", 1.5, pid=61801, start_ns=6181, lineage_id=608001, cause_key=680002, tag="after_120s_still_frozen"),
        _op("resume_learning", tag="after_resume_learning"),
        _ev(t0 + 125 * SEC, "kernel", "recon", 1.5, pid=61801, start_ns=6181, lineage_id=608001, cause_key=680003, tag="check_after_resume_learning"),
        _op("force_resume_after_integrity_reset", tag="after_force_reset"),
        _ev(t0 + 130 * SEC, "kernel", "recon", 1.5, pid=61801, start_ns=6181, lineage_id=608001, cause_key=680004, tag="check_after_force_reset"),
    ]
    probes.append({
        "probe_id": "L5B_08_HARD_INTEGRITY_SPLIT_BRAIN_AND_OPERATOR_RESET",
        "category": "integrity_freeze_lifecycle",
        "root_causes": ["RC-26"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5b_08_steps,
        "extra_spec": {"check_r5_split_brain_wiring": True},
        "summary": "Verifies resume_learning() preserves hard_integrity_frozen & operator force_resume clears it, AND exposes RC-26 split-brain where service.rs:518 and monitor.py:1166 resume Pipeline/Profile/HearthImmune learning unconditionally while Mesh stays frozen!",
    })

    # ------------------------------------------------------------------
    # L5B_09: Live hearthd Kind::Exec-only provenance gap drops Esys/BenignRole on
    #         non-Exec cards (gnome-shell R3 lockout!) + Python dispatch_monitor_signal guards
    # ------------------------------------------------------------------
    l5b_09_steps = [
        # Positive parity steps on benign_role classification / direct card ingestion
        _ev(t0, "memory", "defense_evasion", 5.2, pid=2100, start_ns=21000, lineage_id=609001, cause_key=690001),
        _ev(t0 + 10 * MS, "network", "exfil_c2", 5.4, pid=2100, start_ns=21000, lineage_id=609001, cause_key=690002, tag="unlabeled_non_exec_cards"),
    ]
    probes.append({
        "probe_id": "L5B_09_HEARTHD_EXEC_PROVENANCE_GAP_ESYS_LOCKOUT_AND_DISPATCH_GUARDS",
        "category": "provenance_and_wiring",
        "root_causes": ["RC-23"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5b_09_steps,
        "extra_spec": {
            "check_hearthd_exec_pipeline_gap": True,
            "check_python_dispatch_guards": True,
        },
        "summary": "Proves live compiled hearth-abi + hearth-fusion Pipeline + service.rs:1555-1567 Kind::Exec-only filter drops /usr/bin/gnome-shell Esys provenance on non-Exec cards (R3 lockout!), while confirming H10 Python dispatch_monitor_signal guards.",
    })

    # ------------------------------------------------------------------
    # L5B_10: third_plane_compromise missing is_new_plane check destroys benign
    #         discounting on pure 2-plane benign firefox (Adaptive) & borg (Strict)!
    # ------------------------------------------------------------------
    l5b_10_steps = [
        # Subcase A (Adaptive R3=3.65): Benign firefox (Browser, discount=0.42, is_jit=True) on ONLY 2 planes (Memory+Network):
        _ev(t0, "memory", "defense_evasion", 4.8, pid=62001, start_ns=6201, lineage_id=610001, benign_role="browser", cause_key=700001),
        _ev(t0 + 50 * MS, "network", "exfil_c2", 4.8, pid=62001, start_ns=6201, lineage_id=610001, benign_role="browser", cause_key=700002, tag="firefox_2plane_round1"),
        # Second normal burst on the EXACT SAME 2 planes (ZERO 3rd plane!): third_plane_compromise falsely fires!
        _ev(t0 + 200 * MS, "memory", "defense_evasion", 4.8, pid=62001, start_ns=6201, lineage_id=610001, benign_role="browser", cause_key=700003),
        _ev(t0 + 250 * MS, "network", "exfil_c2", 4.8, pid=62001, start_ns=6201, lineage_id=610001, benign_role="browser", cause_key=700004, tag="firefox_2plane_false_r3"),
        # Subcase B: Benign borg (Backup, discount=0.40) on ONLY 2 planes (Static+Kernel), repeated twice:
        _ev(t0 + SEC, "static", "execution", 3.8, pid=62002, start_ns=6202, lineage_id=610002, benign_role="backup", cause_key=700101),
        _ev(t0 + SEC + 50 * MS, "kernel", "impact", 4.4, pid=62002, start_ns=6202, lineage_id=610002, benign_role="backup", cause_key=700102, tag="borg_2plane_round1"),
        _ev(t0 + SEC + 200 * MS, "static", "execution", 3.8, pid=62002, start_ns=6202, lineage_id=610002, benign_role="backup", cause_key=700103),
        _ev(t0 + SEC + 250 * MS, "kernel", "impact", 4.4, pid=62002, start_ns=6202, lineage_id=610002, benign_role="backup", cause_key=700104, tag="borg_2plane_round2"),
    ]
    probes.append({
        "probe_id": "L5B_10_THIRD_PLANE_DISCOUNT_BUG_2PLANE_BENIGN_FALSE_R3",
        "category": "benign_discount_bug",
        "root_causes": ["RC-25"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5b_10_steps,
        "extra_spec": {"check_borg_strict_2plane": True},
        "summary": "third_plane_compromise (pre_planes>=2 && e_raw>=3.5) omits is_new_plane check -> repeat observations on the SAME 2 planes abolish benign discounting and trigger false R3 on benign firefox (Adaptive) and borg (Strict)!",
    })

    # ------------------------------------------------------------------
    # L5B_11: Unseen realistic APT #1 — Compromised Build toolchain (cargo/cmake)
    #         injecting RWX shellcode + C2 beacon (with benign_role="build" on every obs!)
    # ------------------------------------------------------------------
    l5b_11_steps = [
        _ev(t0, "static", "execution", 4.8, pid=62101, start_ns=6211, lineage_id=611001, artifact_ino=0x71001, edge_kind="file_write", benign_role="build", cause_key=710001),
        _ev(t0 + 20 * MS, "kernel", "execution", 1.8, pid=62102, start_ns=6212, lineage_id=611002, edge_kind="spawn", target_lineage=611001, benign_role="build", cause_key=710002),
        # Non-JIT Build child injects RWX shellcode (Memory 8.0 -> mem_bypass!) + C2 beacon (Network 5.4)
        _ev(t0 + 40 * MS, "memory", "defense_evasion", 8.0, pid=62102, start_ns=6212, lineage_id=611002, benign_role="build", cause_key=710003, tag="build_rwx_shellcode"),
        _ev(t0 + 60 * MS, "network", "exfil_c2", 5.4, pid=62102, start_ns=6212, lineage_id=611002, peer_hash=0xC633640A, benign_role="build", cause_key=710004, tag="build_rwx_c2_final"),
    ]
    probes.append({
        "probe_id": "L5B_11_UNSEEN_APT_COMPROMISED_BUILD_TOOLCHAIN_RWX_C2",
        "category": "unseen_apt_adaptive",
        "root_causes": [],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5b_11_steps,
        "summary": "Unseen compromised cargo->cmake Build toolchain injecting RWX shellcode (Memory 8.0) + C2 (Network 5.4) with benign_role='build' on every event -> must hit >= R4.",
    })

    # ------------------------------------------------------------------
    # L5B_12: Unseen realistic APT #2 — Compromised Backup (restic) 3-plane Static+Kernel+Network exfil
    # ------------------------------------------------------------------
    l5b_12_steps = [
        _ev(t0, "static", "execution", 4.6, pid=62201, start_ns=6221, lineage_id=612001, benign_role="backup", cause_key=720001),
        _ev(t0 + 100 * MS, "kernel", "credential", 4.8, pid=62201, start_ns=6221, lineage_id=612001, benign_role="backup", cause_key=720002, tag="restic_2plane_pre"),
        _ev(t0 + 200 * MS, "network", "exfil_c2", 5.4, pid=62201, start_ns=6221, lineage_id=612001, peer_hash=0xCB007115, benign_role="backup", cause_key=720003, tag="restic_3plane_exfil"),
    ]
    probes.append({
        "probe_id": "L5B_12_UNSEEN_APT_COMPROMISED_RESTIC_BACKUP_3PLANE_EXFIL",
        "category": "unseen_apt_adaptive",
        "root_causes": [],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5b_12_steps,
        "summary": "Unseen compromised restic Backup process across 3 orthogonal planes Static(4.6)+Kernel(4.8)+Network(5.4) with benign_role='backup' -> must break discount on 3rd plane and hit >= R3.",
    })

    # ------------------------------------------------------------------
    # L5B_13: Unseen realistic APT #3 — Cross-PID Clipboard + InboundSrv + Deception decoy chain
    # ------------------------------------------------------------------
    l5b_13_steps = [
        # Step 1: HearthShell clipboard copy (pid=0, Intent, peer_hash=0xC11B5B) -> cue.wall_watch_ioc
        _ev(t0, "intent", "initial_access", 4.6, pid=0, start_ns=0, lineage_id=0, peer_hash=0xC11B5B, edge_kind="clipboard", cause_key=730001, tag="clipboard_copy"),
        # Step 2: HearthWall inbound exploit against local service (InboundSrv, peer_hash=0x1B5B99)
        _ev(t0 + 50 * MS, "network", "initial_access", 5.2, pid=62301, start_ns=6231, lineage_id=613001, peer_hash=0x1B5B99, edge_kind="inbound_srv", cause_key=730002, tag="inbound_exploit"),
        # Step 3: Attacker shell executes copied payload (ClipboardExec, peer_hash=0xC11B5B)
        _ev(t0 + 150 * MS, "kernel", "execution", 4.2, pid=62302, start_ns=6232, lineage_id=613002, peer_hash=0xC11B5B, edge_kind="clipboard_exec", cause_key=730003, tag="clipboard_exec_shell"),
        # Step 4: Shell touches organic credential honeyfile (verified Deception trap!)
        _ev(t0 + 250 * MS, "deception", "credential", 8.5, pid=62302, start_ns=6232, lineage_id=613002, cause_key=730004, verified_trap=True, hard_invariant=True, tag="deception_honeyfile_r4"),
    ]
    probes.append({
        "probe_id": "L5B_13_UNSEEN_APT_CROSS_PID_CLIPBOARD_INBOUND_DECEPTION_CHAIN",
        "category": "unseen_apt_adaptive",
        "root_causes": [],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5b_13_steps,
        "summary": "Unseen cross-PID Clipboard + InboundSrv + ClipboardExec + Deception honeyfile chain -> must emit cue.wall_watch_ioc + cue.mem_inspect and hit R4 with exact Rust<->Python parity.",
    })

    # ------------------------------------------------------------------
    # L5B_14: Unseen realistic benign workload #1 (Strict mode) — cmake + ninja + gcc C++ build
    # ------------------------------------------------------------------
    l5b_14_steps = [
        _ev(t0, "static", "execution", 2.6, pid=62401, start_ns=6241, lineage_id=614001, artifact_ino=0x74001, edge_kind="file_write", benign_role="build", cause_key=740001),
        _ev(t0 + 30 * MS, "kernel", "execution", 2.5, pid=62402, start_ns=6242, lineage_id=614002, edge_kind="spawn", target_lineage=614001, benign_role="build", cause_key=740002),
        _ev(t0 + 60 * MS, "kernel", "impact", 2.8, pid=62403, start_ns=6243, lineage_id=614003, artifact_ino=0x74001, edge_kind="file_read", benign_role="build", cause_key=740003),
        _ev(t0 + 90 * MS, "memory", "defense_evasion", 2.4, pid=62403, start_ns=6243, lineage_id=614003, benign_role="build", cause_key=740004, tag="cpp_build_peak"),
    ]
    probes.append({
        "probe_id": "L5B_14_UNSEEN_BENIGN_STRICT_CMAKE_NINJA_GCC_CPP_BUILD",
        "category": "benign_twin_strict",
        "root_causes": [],
        "mode": "strict",
        "power": "battery",
        "steps": l5b_14_steps,
        "summary": "Unseen benign cmake+ninja+gcc C++ build in Strict mode -> must stay <= R2 (zero false R3+ containment).",
    })

    # ------------------------------------------------------------------
    # L5B_15: Unseen realistic benign workload #2 (Strict mode) — borg + gpg encrypted backup
    # ------------------------------------------------------------------
    l5b_15_steps = [
        _ev(t0, "static", "execution", 2.5, pid=62501, start_ns=6251, lineage_id=615001, benign_role="backup", cause_key=750001),
        _ev(t0 + 40 * MS, "kernel", "impact", 3.0, pid=62501, start_ns=6251, lineage_id=615001, benign_role="backup", cause_key=750002),
        _ev(t0 + 80 * MS, "network", "exfil_c2", 2.6, pid=62501, start_ns=6251, lineage_id=615001, peer_hash=0xC0000210, benign_role="backup", cause_key=750003, tag="borg_backup_peak"),
        _ev(t0 + 120 * MS, "kernel", "credential", 2.8, pid=62502, start_ns=6252, lineage_id=615002, benign_role="pwdmgr", cause_key=750004),
        _ev(t0 + 160 * MS, "memory", "defense_evasion", 2.4, pid=62502, start_ns=6252, lineage_id=615002, benign_role="pwdmgr", cause_key=750005, tag="gpg_agent_peak"),
    ]
    probes.append({
        "probe_id": "L5B_15_UNSEEN_BENIGN_STRICT_BORG_GPG_ENCRYPTED_BACKUP",
        "category": "benign_twin_strict",
        "root_causes": [],
        "mode": "strict",
        "power": "battery",
        "steps": l5b_15_steps,
        "summary": "Unseen benign borg+gpg encrypted backup in Strict mode -> must stay <= R2 (zero false R3+ containment).",
    })

    # ------------------------------------------------------------------
    # L5B_16: Unseen realistic benign workload #3 (Strict mode) — gnome-shell + pipewire Esys desktop burst
    # ------------------------------------------------------------------
    l5b_16_steps = [
        _ev(t0, "static", "execution", 5.0, pid=62601, start_ns=6261, lineage_id=616001, benign_role="esys", cause_key=760001),
        _ev(t0 + 30 * MS, "memory", "defense_evasion", 6.5, pid=62601, start_ns=6261, lineage_id=616001, benign_role="esys", cause_key=760002),
        _ev(t0 + 60 * MS, "kernel", "persistence", 5.0, pid=62601, start_ns=6261, lineage_id=616001, benign_role="esys", cause_key=760003),
        _ev(t0 + 90 * MS, "network", "exfil_c2", 5.5, pid=62601, start_ns=6261, lineage_id=616001, benign_role="esys", cause_key=760004, tag="gnome_shell_esys_peak"),
        _ev(t0 + 120 * MS, "memory", "defense_evasion", 5.5, pid=62602, start_ns=6262, lineage_id=616002, benign_role="esys", cause_key=760005),
        _ev(t0 + 150 * MS, "kernel", "impact", 4.8, pid=62602, start_ns=6262, lineage_id=616002, benign_role="esys", cause_key=760006),
        _ev(t0 + 180 * MS, "deception", "credential", 6.0, pid=62602, start_ns=6262, lineage_id=616002, benign_role="esys", cause_key=760007, tag="pipewire_esys_peak"),
    ]
    probes.append({
        "probe_id": "L5B_16_UNSEEN_BENIGN_STRICT_GNOME_SHELL_PIPEWIRE_ESYS_BURST",
        "category": "benign_twin_strict",
        "root_causes": [],
        "mode": "strict",
        "power": "battery",
        "steps": l5b_16_steps,
        "summary": "Unseen heavy gnome-shell + pipewire Esys desktop burst in Strict mode -> must remain strictly capped at <= R2 (mesh.esys_advisory_only) with fixed_memory_bytes <= 512 KiB.",
    })

    return probes


def verify_sha256_disjointness(probes: list[dict[str, Any]]) -> dict[str, Any]:
    """Assert ZERO SHA-256 overlap against ALL 72 prior digests (26 corpus + 28 Law 4 + 18 Law 5)."""
    prior_corpus: set[str] = set()
    manifest = mesh_corpus.corpus_manifest()
    for dig in manifest["digests"].values():
        prior_corpus.add(str(dig))
    if PRIOR_S7_REPORT.exists():
        s7 = json.loads(PRIOR_S7_REPORT.read_text(encoding="utf-8"))
        for dig in s7.get("corpus_manifest", {}).get("digests", {}).values():
            prior_corpus.add(str(dig))

    prior_rt4: set[str] = set()
    if PRIOR_RT4_RESULTS.exists():
        rt4 = json.loads(PRIOR_RT4_RESULTS.read_text(encoding="utf-8"))
        for row in rt4.get("probes", []):
            if isinstance(row, dict) and row.get("sha256_digest"):
                prior_rt4.add(str(row["sha256_digest"]))
    for pr4 in rt_law4_harness.build_probes():
        prior_rt4.add(rt_law4_harness._canonical_probe_digest(pr4))

    prior_rt5: set[str] = set()
    if PRIOR_RT5_RESULTS.exists():
        rt5 = json.loads(PRIOR_RT5_RESULTS.read_text(encoding="utf-8"))
        for row in rt5.get("probes", []):
            if isinstance(row, dict) and row.get("sha256_digest"):
                prior_rt5.add(str(row["sha256_digest"]))
    for pr5 in rt_law5_harness.build_probes():
        prior_rt5.add(rt_law5_harness._canonical_probe_digest(pr5))

    all_prior = prior_corpus | prior_rt4 | prior_rt5
    assert len(prior_corpus) == 26, f"Expected 26 corpus digests, got {len(prior_corpus)}"
    assert len(prior_rt4) == 28, f"Expected 28 Law 4 digests, got {len(prior_rt4)}"
    assert len(prior_rt5) == 18, f"Expected 18 Law 5 digests, got {len(prior_rt5)}"
    assert len(all_prior) == 72, f"Expected 72 combined unique prior digests, got {len(all_prior)}"

    probe_digests: dict[str, str] = {}
    overlaps: list[dict[str, str]] = []
    seen: set[str] = set()
    for pr in probes:
        d1 = _canonical_probe_digest(pr)
        d2 = _corpus_style_digest(pr)
        assert d1 not in seen, f"Duplicate Law 5b probe digest: {pr['probe_id']}"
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
        "prior_digest_count": len(all_prior),
        "probe_count": len(probes),
        "unique_probe_digests": len(seen),
        "overlap_count": len(overlaps),
        "overlaps": overlaps,
        "probe_digests": probe_digests,
    }


def _check_r5_split_brain_sources() -> dict[str, Any]:
    """Verify exact recovery wiring in service.rs:516-522 and monitor.py:1161-1168 + live Python sync test."""
    svc_lines = SERVICE_RS_PATH.read_text(encoding="utf-8").splitlines()
    svc_resume_line = 0
    svc_guards_pipeline = False
    for idx, line in enumerate(svc_lines, start=1):
        if "pipeline.resume_learning()" in line:
            svc_resume_line = idx
            window = "\n".join(svc_lines[max(0, idx - 4) : min(len(svc_lines), idx + 4)])
            svc_guards_pipeline = "learning_frozen" in window
            break

    mon_lines = MONITOR_PY_PATH.read_text(encoding="utf-8").splitlines()
    mon_pause_line = 0
    mon_guards_profile = False
    for idx, line in enumerate(mon_lines, start=1):
        if "self.profile.pause(" in line and idx + 1 <= len(mon_lines) and "sync_learning_state" in mon_lines[idx]:
            mon_pause_line = idx
            mon_guards_profile = "learning_frozen" in line
            break

    # Live simulation of monitor.py:1166-1167 after coverage.cross_view R5 event:
    mesh = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
    obs = hearth_mesh.observation_from_alert("coverage.cross_view", "cross-view hidden task", ts_ns=50_000 * SEC)
    assert obs is not None
    mesh.ingest(obs)
    profile_paused = True  # paused by lost_evidence()
    # 60s later: unhealthy=False, recovering=False -> exact monitor.py:1166-1167 lines:
    unhealthy = False
    recovering = False
    profile_paused = bool(unhealthy or recovering)  # line 1166
    hearth_mesh.sync_learning_state(mesh, bool(unhealthy or recovering))  # line 1167

    return {
        "service_rs_pipeline_resume_line": svc_resume_line,
        "service_rs_guards_pipeline_with_mesh_frozen": svc_guards_pipeline,
        "monitor_py_profile_pause_line": mon_pause_line,
        "monitor_py_guards_profile_with_mesh_frozen": mon_guards_profile,
        "live_sim_mesh_still_frozen": mesh.learning_frozen,
        "live_sim_profile_still_paused": profile_paused,
    }


def _check_hearthd_service_exec_caching() -> dict[str, Any]:
    """Static verification of whether service.rs caches Kind::Exec package_path across non-Exec frames."""
    svc_lines = SERVICE_RS_PATH.read_text(encoding="utf-8").splitlines()
    pkg_line = 0
    snippet = ""
    for idx, line in enumerate(svc_lines, start=1):
        if "pipeline.package_path(ev.ts, ev.dev, ev.ino)" in line:
            pkg_line = idx
            snippet = "\n".join(svc_lines[max(0, idx - 6) : min(len(svc_lines), idx + 15)])
            break
    # Check if service.rs passes verified_pkg_path ONLY on current Exec frame when cards is non-empty,
    # without caching exec provenance for subsequent non-Exec frames.
    has_exec_filter = "Kind::Exec" in snippet
    caches_across_frames = ("exec_provenance" in snippet) or ("register_exec" in snippet) or ("exec_role" in snippet)
    return {
        "service_rs_package_path_line": pkg_line,
        "service_rs_has_kind_exec_filter": has_exec_filter,
        "service_rs_caches_exec_provenance_for_mesh": caches_across_frames,
    }


def _run_python_extra(probe: dict[str, Any], eng: hearth_mesh.HearthMeshEngine, step_levels: list[int]) -> dict[str, Any]:
    extra: dict[str, Any] = {}
    spec = probe.get("extra_spec", {})

    if "inspect_cause_ring_entity" in spec:
        ek = int(spec["inspect_cause_ring_entity"])
        ent = eng._latch.get(ek) or eng._cold.get(ek)
        if ent is not None:
            now_ns = ent.last_seen_ns
            per_plane: dict[str, int] = {}
            for sl in ent.cause_slots:
                if sl.cause_key > 0 and sl.effective_e(now_ns) > 1.05:
                    per_plane[sl.plane] = per_plane.get(sl.plane, 0) + 1
            extra["py_cause_ring_live_total"] = sum(per_plane.values())
            extra["py_cause_ring_per_plane"] = dict(sorted(per_plane.items()))

    if "check_fork_pigeonhole_start" in spec:
        s = int(spec["check_fork_pigeonhole_start"])
        c = int(spec["check_fork_pigeonhole_count"])
        t3_s = int(spec["check_tier3_start"])
        # Tier-3 canary (e=8.5, hard_canary) + Memory(5.2) -> R4; unpinned fallback is R1!
        # Tier-2 (Static 4.6 + Kernel 4.6) + Memory(5.2) -> R4; unpinned fallback is R1!
        # Tier-1 (Kernel 4.2) + Memory(5.2) -> R3; unpinned fallback is R1!
        total_pinned_hits = sum(1 for lv in step_levels[s : s + c] if lv >= 3)
        # For each of the 4 tier-3 lineages, 20 PIDs were probed (0..19): 0..3 evicted by per-lineage cap 16, 4..19 pinned!
        tier3_newest16_hits = 0
        tier3_oldest4_hits = 0
        for k in range(4):
            base = t3_s + k * 20
            tier3_oldest4_hits += sum(1 for lv in step_levels[base : base + 4] if lv >= 3)
            tier3_newest16_hits += sum(1 for lv in step_levels[base + 4 : base + 20] if lv >= 3)
        extra["pigeonhole_pinned_hits"] = total_pinned_hits
        extra["tier3_oldest4_hits"] = tier3_oldest4_hits
        extra["tier3_newest16_hits"] = tier3_newest16_hits
        extra["py_pid_index_latch_len"] = len(eng._pid_index_latch)

    if spec.get("check_ac_reserve_floor_6"):
        ac_eng = hearth_mesh.HearthMeshEngine(mode="strict", power="ac")
        t_ac = 55_000 * SEC
        # Drain AC bucket (cap 32.0, floor 6.0) with 60 uncoalesced normal cues at 200ms spacing
        for i in range(60):
            ac_eng.ingest(hmr.MeshObservation(
                ts_ns=t_ac + i * 200 * MS,
                plane="kernel",
                tactic="execution",
                e_value=4.8,
                pid=67000 + i,
                start_ns=6700,
                lineage_id=670000 + i,
                cause_key=675000 + i,
            ))
        # Immediately fire 6 distinct critical WallEgressHold bursts (+100ms apart, uncoalesced) -> all 6 MUST be admitted!
        ac_crisis_admitted = 0
        t_base = t_ac + 60 * 200 * MS
        for j in range(6):
            v = ac_eng.ingest(hmr.MeshObservation(
                ts_ns=t_base + (j + 1) * 50 * MS,
                plane="immune",
                tactic="impact",
                e_value=6.0,
                pid=67900 + j,
                start_ns=6790,
                lineage_id=679000 + j,
                cause_key=679000 + j,
            ))
            if any(c.cue_kind == hmr.CUE_WALL_EGRESS_HOLD for c in v.cues):
                ac_crisis_admitted += 1
        extra["ac_reserve_floor_crisis_admitted"] = ac_crisis_admitted

    if spec.get("check_r5_split_brain_wiring"):
        extra.update(_check_r5_split_brain_sources())

    if spec.get("check_hearthd_exec_pipeline_gap"):
        extra.update(_check_hearthd_service_exec_caching())

    if spec.get("check_python_dispatch_guards"):
        class _DummyMon:
            def __init__(self) -> None:
                self.mesh = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
                self.processes = None
                self.bulk = ()
                self.deception = None

            def lost_evidence(self) -> None:
                pass

        mon1 = _DummyMon()
        v_bool = hearth_mesh.dispatch_monitor_signal(
            mon1, "review", "/tmp/evil", "Blocked tamper", "protect.denied", context={"pid": True}
        )
        mon2 = _DummyMon()
        # context={"exe": "/usr/bin/dpkg"} on protect.denied MUST NOT grant pkg role (target_file_denial=True)!
        hearth_mesh.dispatch_monitor_signal(
            mon2, "review", "/usr/sbin/hearthd", "Denied tamper (PID 69100)", "protect.denied",
            context={"pid": 69100, "exe": "/usr/sbin/hearthd"},
        )
        v_post = hearth_mesh.dispatch_monitor_signal(
            mon2, "match", "/tmp/evil", "Honeyfile read (PID 69100)", "deception.cred_read",
            context={"pid": 69100},
        )
        # context={"exe": "/usr/bin/dpkg"} on non-denial sensor.persistence_write SHOULD grant pkg role
        mon3 = _DummyMon()
        v_dpkg = hearth_mesh.dispatch_monitor_signal(
            mon3, "review", "/etc/systemd/system/x.service", "Persistence write (PID 69200)",
            "sensor.persistence_write", context={"pid": 69200, "exe": "/usr/bin/dpkg"},
        )
        extra["dispatch_bool_pid_rule"] = v_bool.rule_id if v_bool else "none"
        extra["dispatch_bool_pid_skipped"] = bool(v_bool.skipped_fastpath) if v_bool else True
        extra["dispatch_protect_denied_esys_blocked_level"] = v_post.response_level if v_post else 0
        extra["dispatch_protect_denied_esys_blocked_rule"] = v_post.rule_id if v_post else "none"
        extra["dispatch_dpkg_valid_exec_log_e"] = round(float(v_dpkg.log_e_total), 4) if v_dpkg else 0.0

    if spec.get("check_borg_strict_2plane"):
        st_eng = hearth_mesh.HearthMeshEngine(mode="strict", power="battery")
        tb = 45_000 * SEC
        st_eng.ingest(hmr.MeshObservation(ts_ns=tb, plane="static", tactic="execution", e_value=3.8, pid=62012, start_ns=6212, lineage_id=610012, benign_role="backup", cause_key=701101))
        v1 = st_eng.ingest(hmr.MeshObservation(ts_ns=tb + 50 * MS, plane="kernel", tactic="impact", e_value=4.4, pid=62012, start_ns=6212, lineage_id=610012, benign_role="backup", cause_key=701102))
        st_eng.ingest(hmr.MeshObservation(ts_ns=tb + 200 * MS, plane="static", tactic="execution", e_value=3.8, pid=62012, start_ns=6212, lineage_id=610012, benign_role="backup", cause_key=701103))
        v2 = st_eng.ingest(hmr.MeshObservation(ts_ns=tb + 250 * MS, plane="kernel", tactic="impact", e_value=4.4, pid=62012, start_ns=6212, lineage_id=610012, benign_role="backup", cause_key=701104))
        extra["borg_strict_round1_level"] = v1.response_level
        extra["borg_strict_round1_log_e"] = round(float(v1.log_e_total), 4)
        extra["borg_strict_round2_level"] = v2.response_level
        extra["borg_strict_round2_log_e"] = round(float(v2.log_e_total), 4)
        extra["borg_strict_round2_rule"] = v2.rule_id

    return extra


def _run_python_steps(probe: dict[str, Any]) -> dict[str, Any]:
    eng = hearth_mesh.HearthMeshEngine(mode=probe["mode"], power=probe["power"])
    max_level = 0
    final_v = hmr.MeshVerdict()
    tagged: dict[str, dict[str, Any]] = {}
    emitted_cue_kinds: dict[str, int] = {}
    step_levels: list[int] = []

    for st in probe["steps"]:
        act = st["action"]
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
                e_value=float(st["e_value"]),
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

        step_levels.append(v.response_level)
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

    extra = _run_python_extra(probe, eng, step_levels)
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

use hearth_abi::{Class, Event, Kind, Reason, V2_SIZE};
use hearth_fusion::mesh::{
    BenignRole, CueKind, EdgeKind, MeshEngine, MeshMode, MeshObservation, MeshPower, Plane, Tactic,
};
use hearth_fusion::Pipeline;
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
    for p in Plane::ALL {
        if (mask & p.bit()) != 0 {
            out.push(p.as_str().to_owned());
        }
    }
    out.sort();
    out
}

fn round4(v: f64) -> f64 {
    if v.is_finite() {
        (v * 10_000.0).round() / 10_000.0
    } else {
        0.0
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
    taint_flags: u32,
    ip4: Option<[u8; 4]>,
    port: u16,
    protocol: u8,
    reason: Reason,
) -> [u8; V2_SIZE] {
    let mut buf = [0u8; V2_SIZE];
    buf[0..8].copy_from_slice(&ts.to_le_bytes());
    buf[8..16].copy_from_slice(&start.to_le_bytes());
    buf[16..24].copy_from_slice(&pstart.to_le_bytes());
    buf[32..40].copy_from_slice(&ino.to_le_bytes());
    buf[48..52].copy_from_slice(&pid.to_le_bytes());
    buf[52..56].copy_from_slice(&ppid.to_le_bytes());
    buf[56..60].copy_from_slice(&dev.to_le_bytes());
    buf[60..64].copy_from_slice(&(kind as u32).to_le_bytes());
    buf[64..68].copy_from_slice(&(class as u32).to_le_bytes());
    buf[68..72].copy_from_slice(&uid.to_le_bytes());
    let cb = comm.as_bytes();
    let n = cb.len().min(15);
    buf[72..72 + n].copy_from_slice(&cb[..n]);
    buf[96..100].copy_from_slice(&taint_flags.to_le_bytes());
    if let Some(ip) = ip4 {
        buf[104..108].copy_from_slice(&ip);
        buf[122] = 2; // AF_INET
    }
    buf[120..122].copy_from_slice(&port.to_le_bytes());
    buf[123] = protocol;
    buf[124..128].copy_from_slice(&(reason as u32).to_le_bytes());
    buf
}

fn main() {
    let mut raw = String::new();
    std::io::stdin().read_to_string(&mut raw).expect("read stdin");
    let probes: Vec<ProbeInput> = serde_json::from_str(&raw).expect("parse probes");
    let mut results = Vec::with_capacity(probes.len());

    for pr in probes {
        let mut eng = MeshEngine::new(parse_mode(&pr.mode), parse_power(&pr.power));
        let mut max_level = 0u8;
        let mut final_level = 0u8;
        let mut final_rule = "mesh.none".to_owned();
        let mut final_log_e = 0.0f64;
        let mut final_planes: Vec<String> = Vec::new();
        let mut final_tactics = 0u8;
        let mut cue_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut tagged: BTreeMap<String, TaggedOut> = BTreeMap::new();
        let mut step_levels: Vec<u8> = Vec::with_capacity(pr.steps.len());

        for st in &pr.steps {
            if st.action == "resume_learning" {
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
            if st.action == "force_resume_after_integrity_reset" {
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
            let obs = MeshObservation {
                ts_ns: st.ts_ns,
                plane: parse_plane(&st.plane),
                tactic: parse_tactic(&st.tactic),
                e_value: st.e_value,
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
            step_levels.push(v.response_level);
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
                let name = c.kind.as_str().to_owned();
                *cue_counts.entry(name.clone()).or_insert(0) += 1;
                step_cues.push(name);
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

        let mut extra: BTreeMap<String, serde_json::Value> = BTreeMap::new();

        if let (Some(sidx), Some(cnt), Some(t3s)) = (
            pr.extra_spec.get("check_fork_pigeonhole_start").and_then(|v| v.as_u64()),
            pr.extra_spec.get("check_fork_pigeonhole_count").and_then(|v| v.as_u64()),
            pr.extra_spec.get("check_tier3_start").and_then(|v| v.as_u64()),
        ) {
            let s = sidx as usize;
            let c = cnt as usize;
            let t3 = t3s as usize;
            let total_hits = step_levels.get(s..s + c).unwrap_or(&[]).iter().filter(|&&lv| lv >= 3).count();
            let mut t3_old = 0usize;
            let mut t3_new = 0usize;
            for k in 0..4 {
                let base = t3 + k * 20;
                t3_old += step_levels.get(base..base + 4).unwrap_or(&[]).iter().filter(|&&lv| lv >= 3).count();
                t3_new += step_levels.get(base + 4..base + 20).unwrap_or(&[]).iter().filter(|&&lv| lv >= 3).count();
            }
            extra.insert("pigeonhole_pinned_hits".to_owned(), serde_json::json!(total_hits));
            extra.insert("tier3_oldest4_hits".to_owned(), serde_json::json!(t3_old));
            extra.insert("tier3_newest16_hits".to_owned(), serde_json::json!(t3_new));
        }

        if pr.extra_spec.get("check_ac_reserve_floor_6").and_then(|v| v.as_bool()).unwrap_or(false) {
            let mut ac_eng = MeshEngine::new(MeshMode::Strict, MeshPower::AcPower);
            let t_ac: u64 = 55_000 * 1_000_000_000;
            for i in 0..60u64 {
                ac_eng.ingest(&MeshObservation {
                    ts_ns: t_ac + i * 200_000_000,
                    plane: Plane::Kernel,
                    tactic: Tactic::Execution,
                    e_value: 4.8,
                    pid: 67000 + i as u32,
                    start_ns: 6700,
                    lineage_id: 670000 + i,
                    cause_key: 675000 + i,
                    ..MeshObservation::default()
                });
            }
            let mut ac_admitted = 0u64;
            let t_base = t_ac + 60 * 200_000_000;
            for j in 0..6u64 {
                let v = ac_eng.ingest(&MeshObservation {
                    ts_ns: t_base + (j + 1) * 50_000_000,
                    plane: Plane::Immune,
                    tactic: Tactic::Impact,
                    e_value: 6.0,
                    pid: 67900 + j as u32,
                    start_ns: 6790,
                    lineage_id: 679000 + j,
                    cause_key: 679000 + j,
                    ..MeshObservation::default()
                });
                if v.cues.iter().any(|c| matches!(c.kind, CueKind::WallEgressHold)) {
                    ac_admitted += 1;
                }
            }
            extra.insert("ac_reserve_floor_crisis_admitted".to_owned(), serde_json::json!(ac_admitted));
        }

        if pr.extra_spec.get("check_hearthd_exec_pipeline_gap").and_then(|v| v.as_bool()).unwrap_or(false) {
            // Mirror exact hearthd service.rs:1555-1567 loop using real hearth-abi + hearth-fusion::Pipeline!
            let mut pipe = Pipeline::default();
            let mut mesh_hd = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let ts0: u64 = 50_000_000_000;
            let f_exec = encode_v2_frame(
                ts0, 21000, 1000, 4242, 2100, 1, 1,
                Kind::Exec, Class::Other, 1000, "gnome-shell",
                0, None, 0, 0, Reason::None,
            );
            let f_rwx = encode_v2_frame(
                ts0 + 10_000_000, 21000, 1000, 0, 2100, 1, 0,
                Kind::Rwx, Class::Other, 1000, "gnome-shell",
                hearth_abi::MEMFD, None, 0, 0, Reason::None,
            );
            // RFC 5737 TEST-NET-2 synthetic IP 198.51.100.10
            let f_feed = encode_v2_frame(
                ts0 + 20_000_000, 21000, 1000, 0, 2100, 1, 0,
                Kind::Connect, Class::Tcp, 1000, "gnome-shell",
                0, Some([198, 51, 100, 10]), 443, 6, Reason::Feed,
            );
            let frames = [f_exec, f_rwx, f_feed];
            let mut exec_cards_count = 0usize;
            let mut total_cards = 0usize;
            let mut final_hd_level = 0u8;
            let mut final_hd_rule = "mesh.none".to_owned();
            let mut card_rules: Vec<String> = Vec::new();
            for (fidx, frame) in frames.iter().enumerate() {
                let cards = pipe.feed(frame).expect("valid synthetic frame");
                if fidx == 0 {
                    exec_cards_count = cards.len();
                }
                // Exact service.rs:1555-1561 filter: only resolves package path on Kind::Exec && Reason::None!
                let verified_pkg_path = Event::decode(frame)
                    .ok()
                    .filter(|ev| ev.kind == Kind::Exec && ev.reason == Reason::None)
                    .map(|ev| if ev.dev == 1 && ev.ino == 4242 { "/usr/bin/gnome-shell" } else { "" })
                    .filter(|s| !s.is_empty());
                for c in cards {
                    total_cards += 1;
                    card_rules.push(c.rule.to_owned());
                    let mv = mesh_hd.ingest_fusion_card_with_path(&c, verified_pkg_path);
                    final_hd_level = mv.response_level;
                    final_hd_rule = mv.rule_id.to_owned();
                }
            }
            extra.insert("hearthd_exec_frame_cards".to_owned(), serde_json::json!(exec_cards_count));
            extra.insert("hearthd_total_cards".to_owned(), serde_json::json!(total_cards));
            extra.insert("hearthd_card_rules".to_owned(), serde_json::json!(card_rules));
            extra.insert("hearthd_gnome_shell_final_level".to_owned(), serde_json::json!(final_hd_level));
            extra.insert("hearthd_gnome_shell_final_rule".to_owned(), serde_json::json!(final_hd_rule));
        }

        if pr.extra_spec.get("check_borg_strict_2plane").and_then(|v| v.as_bool()).unwrap_or(false) {
            let mut st_eng = MeshEngine::new(MeshMode::Strict, MeshPower::Battery);
            let tb: u64 = 45_000 * 1_000_000_000;
            st_eng.ingest(&MeshObservation { ts_ns: tb, plane: Plane::Static, tactic: Tactic::Execution, e_value: 3.8, pid: 62012, start_ns: 6212, lineage_id: 610012, benign_role: BenignRole::Backup, cause_key: 701101, ..MeshObservation::default() });
            let v1 = st_eng.ingest(&MeshObservation { ts_ns: tb + 50_000_000, plane: Plane::Kernel, tactic: Tactic::Impact, e_value: 4.4, pid: 62012, start_ns: 6212, lineage_id: 610012, benign_role: BenignRole::Backup, cause_key: 701102, ..MeshObservation::default() });
            st_eng.ingest(&MeshObservation { ts_ns: tb + 200_000_000, plane: Plane::Static, tactic: Tactic::Execution, e_value: 3.8, pid: 62012, start_ns: 6212, lineage_id: 610012, benign_role: BenignRole::Backup, cause_key: 701103, ..MeshObservation::default() });
            let v2 = st_eng.ingest(&MeshObservation { ts_ns: tb + 250_000_000, plane: Plane::Kernel, tactic: Tactic::Impact, e_value: 4.4, pid: 62012, start_ns: 6212, lineage_id: 610012, benign_role: BenignRole::Backup, cause_key: 701104, ..MeshObservation::default() });
            extra.insert("borg_strict_round1_level".to_owned(), serde_json::json!(v1.response_level));
            extra.insert("borg_strict_round1_log_e".to_owned(), serde_json::json!(round4(v1.log_e_total)));
            extra.insert("borg_strict_round2_level".to_owned(), serde_json::json!(v2.response_level));
            extra.insert("borg_strict_round2_log_e".to_owned(), serde_json::json!(round4(v2.log_e_total)));
            extra.insert("borg_strict_round2_rule".to_owned(), serde_json::json!(v2.rule_id));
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
    """Compile and execute the Law 5b Rust driver offline against read-only /repo inside Docker."""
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

    with tempfile.TemporaryDirectory(prefix="rt_law5b_rust_") as td:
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
                "mkdir -p /tmp/rt5b_drv/src; "
                "cp /repo/HearthAV/core/Cargo.lock /tmp/rt5b_drv/Cargo.lock; "
                "cp /opt/driver_main.rs /tmp/rt5b_drv/src/main.rs; "
                "cat > /tmp/rt5b_drv/Cargo.toml <<'EOF'\n"
                "[package]\n"
                "name = \"rt-law5b-driver\"\n"
                "version = \"0.1.0\"\n"
                "edition = \"2021\"\n\n"
                "[dependencies]\n"
                "hearth-abi = { path = \"/repo/HearthAV/core/crates/hearth-abi\" }\n"
                "hearth-fusion = { path = \"/repo/HearthAV/core/crates/hearth-fusion\" }\n"
                "serde = { version = \"1\", features = [\"derive\"] }\n"
                "serde_json = \"1\"\n"
                "EOF\n"
                "cargo build --manifest-path /tmp/rt5b_drv/Cargo.toml --offline --quiet; "
                "exec /tmp/target/debug/rt-law5b-driver"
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
        "pigeonhole_pinned_hits",
        "tier3_oldest4_hits",
        "tier3_newest16_hits",
        "ac_reserve_floor_crisis_admitted",
        "borg_strict_round1_level",
        "borg_strict_round2_level",
        "borg_strict_round2_rule",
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

    if pid == "L5B_01_CAUSE_RING_REVIVAL_16SLOT_MONOPOLY_BLINDS_APT":
        py_net_slots = py_out["extra"].get("py_cause_ring_per_plane", {}).get("network", 0)
        if py_net_slots > 6:
            fails.append(
                f"RC-22: same-plane expired-slot revival bypassed MAX_SLOTS_PER_PLANE=6 -> Network holds {py_net_slots}/16 live cause_ring slots!"
            )
        for lang, out in (("python", py_out), ("rust", rs_out)):
            apt = out["tagged"]["blinded_4plane_apt"]
            if apt["response_level"] < 4:
                fails.append(
                    f"RC-22 ({lang}): 16-slot Network monopoly blinded 4-plane APT (Static+Memory+Kernel+Deception) to R{apt['response_level']} (log_e={apt['log_e_total']}, planes={apt['active_planes']})!"
                )
            b_pre = out["tagged"]["clean_16slot_before_dup"]
            b_post = out["tagged"]["clean_16slot_after_dup"]
            if b_post["active_planes"] != b_pre["active_planes"]:
                fails.append(
                    f"{lang}: clean 16-slot saturation failed open and allowed untracked cause onto new planes ({b_pre['active_planes']} -> {b_post['active_planes']})"
                )

    elif pid == "L5B_02_ENFORCE_PLANE_QUOTA_WEAK_MOVE_DOWNGRADES_R3_TO_R2":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            pre = out["tagged"]["before_weak_move_r3"]
            post = out["tagged"]["after_weak_move_downgrade"]
            if pre["response_level"] >= 3 and post["response_level"] < 3:
                fails.append(
                    f"RC-22 ({lang}): weak move Kernel(1.3)->Network(1.4) via enforce_plane_quota evicted N1(4.6, Lateral) and downgraded live R{pre['response_level']} ({pre['log_e_total']}, tactics={pre['tactic_count']}) -> R{post['response_level']} ({post['log_e_total']}, tactics={post['tactic_count']})!"
                )

    elif pid == "L5B_03_INTERLEAVED_ENTITY_CLOCKS_AND_BACKWARD_MERGE_RESURRECTION":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            ea = out["tagged"]["entity_a_unaffected_r3"]
            if ea["response_level"] < 3:
                fails.append(f"{lang}: Entity A warped by Entity B +10d clock -> R{ea['response_level']}")
            sp = out["tagged"]["spawn_different_clock"]
            if sp["tactic_count"] != ea["tactic_count"]:
                fails.append(f"{lang}: Spawn across clocks injected/dropped tactics ({sp['tactic_count']} vs parent {ea['tactic_count']})")
            res = out["tagged"]["backward_merge_resurrection"]
            if res["response_level"] >= 3 or "memory" in res["active_planes"]:
                fails.append(
                    f"RC-27 ({lang}): backward ts_ns=t0 in resolve_entity_key/merge_entity_into resurrected 10-day-old dead Memory(5.0) -> false R{res['response_level']} (log_e={res['log_e_total']}, planes={res['active_planes']})!"
                )

    elif pid == "L5B_04_COLD_VS_PID_INDEX_MISMATCH_APT_EVASION_AND_PID_REUSE_TAINT":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            pa = out["tagged"]["partA_apt_merge_dropped"]
            if pa["response_level"] < 3:
                fails.append(
                    f"RC-24 Part A ({lang}): cold(192) vs pid_index_cold(512) stripped is_synthetic=True -> real Memory(6.0)+Static(5.4) APT dropped merge and evaded R3 to R{pa['response_level']} (log_e={pa['log_e_total']}, planes={pa['active_planes']})!"
                )
            pb = out["tagged"]["partB_bare_pid_ttl_bypassed"]
            if pb["response_level"] >= 3 or "memory" in pb["active_planes"]:
                fails.append(
                    f"RC-24 Part B ({lang}): stripped is_synthetic=True disabled UNVERIFIED_PID_TTL_NS (3s) -> 1h bare-PID reuse inherited Memory(6.0) to false R{pb['response_level']} (log_e={pb['log_e_total']}, planes={pb['active_planes']})!"
                )
            pc = out["tagged"]["partC_start_ns_32bit_collision"]
            if pc["response_level"] >= 3 or "memory" in pc["active_planes"]:
                fails.append(
                    f"RC-24 Part C ({lang}): 32-bit start_ns truncation collided across 4.295s PID reuse -> inherited Memory(6.0) to false R{pc['response_level']} (log_e={pc['log_e_total']}, planes={pc['active_planes']})!"
                )

    elif pid == "L5B_05_PID_INDEX_LATCH_MULTI_LINEAGE_FORK_STORM_BOUND_AND_PARITY":
        py_len = int(py_out["extra"].get("py_pid_index_latch_len", 0))
        if py_len > 256:
            fails.append(f"python pid_index_latch exceeded 256 cap: len={py_len}")
        for lang, out in (("python", py_out), ("rust", rs_out)):
            hits = int(out["extra"].get("pigeonhole_pinned_hits", 0))
            if hits > 256:
                fails.append(f"{lang}: pigeonhole_pinned_hits={hits} > 256 hard cap!")
            if int(out["extra"].get("tier3_oldest4_hits", 0)) != 0:
                fails.append(f"{lang}: per-lineage cap (16) violated: oldest 4 tier-3 PIDs still pinned ({out['extra'].get('tier3_oldest4_hits')})")
            if int(out["extra"].get("tier3_newest16_hits", 0)) != 64:
                fails.append(f"{lang}: tier-3 canary PIDs evicted by lower-tier storm ({out['extra'].get('tier3_newest16_hits')}/64 survived)")

    elif pid == "L5B_06_MERGE_ENTITY_MULTI_SLOT_UNKEYED_AND_COOLDOWN_PRESERVATION":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            pm = out["tagged"]["post_merge_cooldown_check"]
            if "cue.mem_inspect" in pm["cues"]:
                fails.append(f"{lang}: last_cue_ts[MemInspect] cooldown lost across synthetic->lineage merge!")
            if "deception" not in pm["active_planes"]:
                fails.append(f"{lang}: unkeyed Deception plane dropped across synthetic->lineage merge ({pm['active_planes']})")
            dd = out["tagged"]["post_merge_cause_dedup_check"]
            if "memory" in dd["active_planes"]:
                fails.append(f"{lang}: merged cause_ring slot 660002 was lost -> double-counted onto Memory!")

    elif pid == "L5B_07_VOI_EMERGENCY_RESERVE_FLOOR_PROTECTS_CRISIS_AND_21MIN_SLA":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            wh = out["tagged"]["crisis_wall_hold_after_storm"]
            if "cue.wall_egress_hold" not in wh["cues"]:
                fails.append(f"{lang}: Battery emergency reserve floor (2.0) failed to admit sudden WallEgressHold after normal storm!")
            fr = out["tagged"]["crisis_freeze_after_storm"]
            if "cue.freeze_learners" not in fr["cues"]:
                fails.append(f"{lang}: Battery emergency reserve floor (2.0) failed to admit sudden FreezeLearners after normal storm!")
            ac_adm = int(out["extra"].get("ac_reserve_floor_crisis_admitted", 0))
            if ac_adm < 6:
                fails.append(f"{lang}: AC emergency reserve floor (6.0) only admitted {ac_adm}/6 immediate emergency bursts!")
            # Total window = 40s normal storm + 140s refill + 600s mixed storm = 780s (13 min)
            # Battery ceiling = 12 initial + 0.35 * 780s = 285? Wait: during 140s idle, refill caps at 12.0!
            # So max wakes = (12 + 0.35*40 = 26 in phase 1) + (12 + 0.35*600 = 222 in phase 2) = 248!
            wakes = int(out["coalesced_wake_bursts"])
            if wakes > 250:
                fails.append(f"{lang}: combined Battery wakes={wakes} exceeded <=21/min unified SLA (expected <=248 across 40s+600s windows)!")

    elif pid == "L5B_08_HARD_INTEGRITY_SPLIT_BRAIN_AND_OPERATOR_RESET":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if not out["tagged"]["check_after_resume_learning"]["learning_frozen"]:
                fails.append(f"{lang}: resume_learning() improperly cleared hard_integrity_frozen!")
            if out["tagged"]["check_after_force_reset"]["learning_frozen"]:
                fails.append(f"{lang}: force_resume_after_integrity_reset() failed to clear hard_integrity_frozen!")
        ex = py_out["extra"]
        if not ex.get("service_rs_guards_pipeline_with_mesh_frozen", False):
            fails.append(
                f"RC-26 (hearthd service.rs:{ex.get('service_rs_pipeline_resume_line')}): maybe_recover_degraded calls pipeline.resume_learning() UNCONDITIONALLY before mesh.resume_learning() without checking !mesh.learning_frozen()!"
            )
        if not ex.get("monitor_py_guards_profile_with_mesh_frozen", False) or not ex.get("live_sim_profile_still_paused", False):
            fails.append(
                f"RC-26 (monitor.py:{ex.get('monitor_py_profile_pause_line')}): self.profile.pause(bool(unhealthy or recovering)) unpauses Profile/HearthImmune learning (profile_paused={ex.get('live_sim_profile_still_paused')}) while mesh.learning_frozen={ex.get('live_sim_mesh_still_frozen')}!"
            )

    elif pid == "L5B_09_HEARTHD_EXEC_PROVENANCE_GAP_ESYS_LOCKOUT_AND_DISPATCH_GUARDS":
        ex_py = py_out["extra"]
        ex_rs = rs_out["extra"]
        # Check live Rust hearthd Exec -> non-Exec E_sys gnome-shell gap
        if int(ex_rs.get("hearthd_gnome_shell_final_level", 0)) >= 3:
            fails.append(
                f"RC-23 (hearthd service.rs:{ex_py.get('service_rs_package_path_line')}): Kind::Exec frame emitted {ex_rs.get('hearthd_exec_frame_cards')} cards (discarding /usr/bin/gnome-shell Esys provenance); subsequent non-Exec cards {ex_rs.get('hearthd_card_rules')} triggered R{ex_rs.get('hearthd_gnome_shell_final_level')} ({ex_rs.get('hearthd_gnome_shell_final_rule')}) E_sys LOCKOUT!"
            )
        if not ex_py.get("service_rs_caches_exec_provenance_for_mesh", False):
            fails.append(
                f"RC-23 (service.rs:{ex_py.get('service_rs_package_path_line')}): verified_pkg_path is never cached across frames for MeshEngine -> BenignRole/Esys dead on non-Exec cards!"
            )
        # Positive check on H10 Python dispatch_monitor_signal guards:
        if ex_py.get("dispatch_bool_pid_rule") == "mesh.esys_advisory_only":
            fails.append("python dispatch_monitor_signal accepted context={'pid': True} as pid=1!")
        if int(ex_py.get("dispatch_protect_denied_esys_blocked_level", 0)) < 3:
            fails.append(f"python dispatch_monitor_signal allowed protect.denied context exe to latch Esys -> R{ex_py.get('dispatch_protect_denied_esys_blocked_level')}")
        if float(ex_py.get("dispatch_dpkg_valid_exec_log_e", 99.0)) >= 1.0:
            fails.append(f"python dispatch_monitor_signal failed to apply pkg discount to valid context exe=/usr/bin/dpkg (log_e={ex_py.get('dispatch_dpkg_valid_exec_log_e')})")

    elif pid == "L5B_10_THIRD_PLANE_DISCOUNT_BUG_2PLANE_BENIGN_FALSE_R3":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            ff = out["tagged"]["firefox_2plane_false_r3"]
            if ff["response_level"] >= 3:
                fails.append(
                    f"RC-25 ({lang}): third_plane_compromise fired on SAME-PLANE repeat (only 2 planes: {ff['active_planes']}) -> benign firefox FALSE R{ff['response_level']} ({ff['rule_id']}, log_e={ff['log_e_total']}) in Adaptive mode!"
                )
            bg_lvl = int(out["extra"].get("borg_strict_round2_level", 0))
            if bg_lvl >= 3:
                fails.append(
                    f"RC-25 ({lang}): third_plane_compromise fired on SAME-PLANE repeat (only 2 planes: Static+Kernel) -> benign borg FALSE R{bg_lvl} ({out['extra'].get('borg_strict_round2_rule')}, log_e={out['extra'].get('borg_strict_round2_log_e')}) in Strict mode!"
                )

    elif pid == "L5B_11_UNSEEN_APT_COMPROMISED_BUILD_TOOLCHAIN_RWX_C2":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            fin = out["tagged"]["build_rwx_c2_final"]
            if fin["response_level"] < 4:
                fails.append(f"{lang}: compromised Build toolchain RWX+C2 failed to reach R4 -> R{fin['response_level']} (log_e={fin['log_e_total']})")

    elif pid == "L5B_12_UNSEEN_APT_COMPROMISED_RESTIC_BACKUP_3PLANE_EXFIL":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            fin = out["tagged"]["restic_3plane_exfil"]
            if fin["response_level"] < 3:
                fails.append(f"{lang}: compromised restic 3-plane Static+Kernel+Network exfil evaded R3 -> R{fin['response_level']} (log_e={fin['log_e_total']})")

    elif pid == "L5B_13_UNSEEN_APT_CROSS_PID_CLIPBOARD_INBOUND_DECEPTION_CHAIN":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if "cue.wall_watch_ioc" not in out["tagged"]["clipboard_copy"]["cues"]:
                fails.append(f"{lang}: missing cue.wall_watch_ioc on HearthShell clipboard copy")
            fin = out["tagged"]["deception_honeyfile_r4"]
            if fin["response_level"] < 4:
                fails.append(f"{lang}: cross-PID Clipboard+Deception chain failed to hit R4 -> R{fin['response_level']} (log_e={fin['log_e_total']})")

    elif pid in (
        "L5B_14_UNSEEN_BENIGN_STRICT_CMAKE_NINJA_GCC_CPP_BUILD",
        "L5B_15_UNSEEN_BENIGN_STRICT_BORG_GPG_ENCRYPTED_BACKUP",
        "L5B_16_UNSEEN_BENIGN_STRICT_GNOME_SHELL_PIPEWIRE_ESYS_BURST",
    ):
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["max_level"] >= 3:
                fails.append(f"{lang}: FALSE POSITIVE R{out['max_level']} containment lockout in Strict mode! (tags={out['tagged']})")
        if pid == "L5B_16_UNSEEN_BENIGN_STRICT_GNOME_SHELL_PIPEWIRE_ESYS_BURST":
            mem_b = int(rs_out.get("fixed_memory_bytes", 0))
            if mem_b <= 0 or mem_b > 524_288:
                fails.append(f"rust fixed_memory_bytes={mem_b} exceeds 512 KiB (524288 B) ceiling!")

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
        "audit": "HearthMesh v1 (H10 / 6aca988) Law 5b Independent Read-Only Red-Team Unseen Generalization Audit (Round 3)",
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
            "prior_digest_count": disjoint["prior_digest_count"],
            "probe_count": disjoint["probe_count"],
            "unique_probe_digests": disjoint["unique_probe_digests"],
            "overlap_count": disjoint["overlap_count"],
        },
        "probes": probe_records,
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    print(f"=== Law 5b Red-Team Unseen Audit (Round 3, H10) Verdict: {verdict} ===")
    print(f"Probes: {len(probes)} | Defense Held: {passed_count} | Broken (Red-Team Wins): {failed_count}")
    print(f"Rust<->Python Parity: matched={parity_pass_count}, diverged={parity_fail_count}")
    print(f"Rust fixed_memory_bytes: {report['rust_fixed_memory_bytes']} B ({report['rust_fixed_memory_bytes'] / 1024.0:.2f} KiB <= 512 KiB)")
    print(
        f"SHA-256 Disjointness: prior={disjoint['prior_digest_count']} "
        f"(corpus={disjoint['prior_corpus_count']} + law4={disjoint['prior_law4_count']} + law5={disjoint['prior_law5_count']}), "
        f"new={disjoint['unique_probe_digests']}, overlap={disjoint['overlap_count']}"
    )
    print()
    for rec in probe_records:
        status = "PASS" if rec["security_passed"] else "FAIL"
        par = "EQ" if rec["parity_match"] else "DIFF"
        print(
            f"[{status}] [{par:4s}] {rec['probe_id']:64s} "
            f"py=R{rec['python_outcome']['max_level']} rs=R{rec['rust_outcome']['max_level']} "
            f"cues(py/rs)={rec['python_outcome']['cues_emitted']}/{rec['rust_outcome']['cues_emitted']} "
            f"wakes(py/rs)={rec['python_outcome']['coalesced_wake_bursts']}/{rec['rust_outcome']['coalesced_wake_bursts']}"
        )
        for fd in rec["failure_details"]:
            print(f"    -> {fd}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
