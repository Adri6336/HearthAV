#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Law 5 Independent Read-Only Red-Team Unseen Generalization Harness (Round 2) for HearthMesh v1 (H9).

Strictly read-only against HearthAV/ and prior research corpora/reports.
Executes 18 brand-new, 100% synthetic (RFC 5737 / RFC 2606 / synthetic data;
zero live malware, zero network I/O) unseen probes (`L5_01`..`L5_18`) against BOTH:
  1. Live production Python (`HearthAV/src/monitoring/hearth_mesh*.py`,
     `behavior.py`, `HearthAV/src/audit_policy/core_alerts.py`)
  2. Live compiled Rust (`HearthAV/core/crates/hearth-fusion` compiled offline
     inside `hearthav-lab:phase3` with `/repo:ro` and `--network none`).

Enforces programmatic SHA-256 disjointness (`overlap_count == 0`) against ALL
54 prior digests (`26` corpus scenarios in `mesh_corpus.py` / `s7_ablation_kvm.json`
+ `28` Round 1 Law 4 probes in `rt_law4_harness.py` / `rt_law4_results.json`).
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
import time
from typing import Any
from unittest.mock import patch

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

import behavior  # type: ignore[import-not-found]
import hearth_mesh  # type: ignore[import-not-found]
import hearth_mesh_rules as hmr  # type: ignore[import-not-found]
import mesh_corpus  # type: ignore[import-not-found]
import rt_law4_harness  # type: ignore[import-not-found]

SEC = 1_000_000_000
MS = 1_000_000
HOUR = 3600 * SEC
DAY = 86_400 * SEC
MAX_U64 = (1 << 64) - 1

OUT_DIR = REPO_ROOT / "research" / "hearthmesh_v1" / "redteam"
RESULTS_PATH = OUT_DIR / "rt_law5_results.json"
PRIOR_S7_REPORT = REPO_ROOT / "research" / "hearthmesh_v1" / "reports" / "s7_ablation_kvm.json"
PRIOR_RT4_RESULTS = OUT_DIR / "rt_law4_results.json"
SERVICE_RS_PATH = REPO_ROOT / "HearthAV" / "core" / "bins" / "hearthd" / "src" / "service.rs"

VERIFIED_PATH_CASES: tuple[str, ...] = (
    "/usr/bin/env",
    "/usr/bin/dpkg/",
    "/usr/bin/dpkg (deleted)",
    "/usr/bin/gnome-shell (deleted)",
    "/usr/bin//dpkg",
    "/usr/bin/./dpkg",
    "/usr/bin/../tmp/dpkg",
    "/usr/lib/hearthav/monitor.py",
    "/usr/sbin/hearthd",
    "/tmp/hearthd",
    "/home/testuser/firefox",
    "/usr/bin/dpkg\x00evil",
    "/usr/bin/python3",
    "/lib/systemd/systemd",
    "/usr/lib/firefox/firefox",
    "",
)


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


def _card_path(
    rule: str,
    ts: int,
    *,
    uid: int = 1000,
    pid: int = 0,
    start: int = 0,
    lineage: int = 0,
    score: float = 0.0,
    verified_path: str = "",
    tag: str = "",
) -> dict[str, Any]:
    return {
        "action": "ingest_card_path",
        "tag": tag,
        "rule": rule,
        "uid": uid,
        "pid": pid,
        "start": start,
        "ts": ts,
        "lineage": lineage,
        "score": score,
        "verified_path": verified_path,
    }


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
            "subsystem": "redteam_law5",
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
    """Build 18 brand-new, 100% synthetic Law 5 unseen probes (`L5_01`..`L5_18`)."""
    t0 = 20_000 * SEC
    probes: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # L5_01: Full cause_ring silently disables Vovk-Wang dedup for e <= min(ring) -> R4!
    # ------------------------------------------------------------------
    l5_01_steps = [
        _ev(
            t0 + i * 10 * MS,
            "network",
            "exfil_c2",
            5.0,
            pid=51001,
            start_ns=5101,
            lineage_id=501001,
            peer_hash=0x510000 + i,
            cause_key=510001 + i,
            tag="after_16_net" if i == 15 else "",
        )
        for i in range(16)
    ] + [
        # Single shared root cause 519999 (e=3.5 < 5.0): NOT inserted into cause_ring,
        # yet STILL merged onto Static, Memory, Deception, Immune -> 5 planes & R4!
        _ev(t0 + 200 * MS, "static", "execution", 3.5, pid=51001, start_ns=5101, lineage_id=501001, cause_key=519999),
        _ev(t0 + 210 * MS, "memory", "defense_evasion", 3.5, pid=51001, start_ns=5101, lineage_id=501001, cause_key=519999),
        _ev(t0 + 220 * MS, "deception", "credential", 3.5, pid=51001, start_ns=5101, lineage_id=501001, cause_key=519999),
        _ev(t0 + 230 * MS, "immune", "impact", 3.5, pid=51001, start_ns=5101, lineage_id=501001, cause_key=519999, tag="after_4_untracked_dups"),
    ]
    probes.append({
        "probe_id": "L5_01_CAUSE_RING_FULL_DISABLES_DEDUP_TO_R4",
        "category": "efuse_second_order",
        "root_causes": ["RC-13"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5_01_steps,
        "summary": "16 single-plane Network(5.0) events fill cause_ring; single shared cause_key=519999 (e=3.5 < 5.0) is rejected from ring yet merged into 4 orthogonal planes -> R4!",
    })

    # ------------------------------------------------------------------
    # L5_02: Multi-cause pre_dom_* rollback phantom plane (2-cause non-dom move + 3-cause sequential move)
    # ------------------------------------------------------------------
    l5_02_steps = [
        # Part A: 2 causes on Kernel -> move non-dominant B, then move dominant A -> Kernel keeps phantom ghost of B!
        _ev(t0, "kernel", "execution", 3.5, pid=51002, start_ns=5102, lineage_id=501002, cause_key=520001),
        _ev(t0 + 5 * MS, "kernel", "persistence", 3.4, pid=51002, start_ns=5102, lineage_id=501002, cause_key=520002),
        _ev(t0 + 10 * MS, "immune", "persistence", 3.6, pid=51002, start_ns=5102, lineage_id=501002, cause_key=520002),
        _ev(t0 + 15 * MS, "deception", "execution", 3.7, pid=51002, start_ns=5102, lineage_id=501002, cause_key=520001, tag="after_2cause_moves"),
        # Part B: 3 causes [C(1.3), B(3.8), A(3.9)] on Kernel -> move A (sets dom=0) -> move B (Kernel keeps 3.8 ghost of B!)
        _ev(t0 + SEC, "kernel", "recon", 1.3, pid=51003, start_ns=5103, lineage_id=501003, cause_key=520101),
        _ev(t0 + SEC + 5 * MS, "kernel", "persistence", 3.8, pid=51003, start_ns=5103, lineage_id=501003, cause_key=520102),
        _ev(t0 + SEC + 10 * MS, "kernel", "execution", 3.9, pid=51003, start_ns=5103, lineage_id=501003, cause_key=520103),
        _ev(t0 + SEC + 15 * MS, "immune", "execution", 4.0, pid=51003, start_ns=5103, lineage_id=501003, cause_key=520103),
        _ev(t0 + SEC + 20 * MS, "deception", "persistence", 3.9, pid=51003, start_ns=5103, lineage_id=501003, cause_key=520102, tag="after_3cause_moves"),
    ]
    probes.append({
        "probe_id": "L5_02_MULTI_CAUSE_PREDOM_PHANTOM_PLANE_ROLLBACK",
        "category": "efuse_second_order",
        "root_causes": ["RC-16"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5_02_steps,
        "summary": "Single-backup pre_dom_* fails when non-dominant cause B moves before A (or 3 causes [C,B,A] move sequentially), leaving phantom Kernel evidence & false R3.",
    })

    # ------------------------------------------------------------------
    # L5_03: Rust f32 vs Python f64 cur_max tie flip (R3 vs R2!) + 1.05 decay boundary
    # ------------------------------------------------------------------
    # Exact dt where 1 + (2.5 - 1.0) * exp(-dt / 86400) = 1.050000005 (rounds to 1.04999995 <= 1.05 in f32!)
    dt_105_ns = int(-86_400.0 * math.log(0.050000005 / 1.5) * 1e9)
    l5_03_steps = [
        # Part A: Equal e=5.2 causes A(recon) then B(execution) on Kernel at identical timestamp t0 -> A moves to Immune(5.3, execution)
        # Rust f32 stores 5.1999998 < 5.2 -> flips dominant_cause to B -> Rust keeps recon tactic -> R3 (3.84) vs Python R2 (3.32)!
        _ev(t0, "kernel", "recon", 5.2, pid=51004, start_ns=5104, lineage_id=501004, cause_key=530001),
        _ev(t0, "kernel", "execution", 5.2, pid=51004, start_ns=5104, lineage_id=501004, cause_key=530002),
        _ev(t0 + 10 * MS, "immune", "execution", 5.3, pid=51004, start_ns=5104, lineage_id=501004, cause_key=530001, tag="f32_tie_move"),
        # Part B: 1.05 decay boundary (f64 stays alive > 1.05 keeping credential tactic, f32 rounds down to 1.04999995 <= 1.05 -> reset!)
        _ev(t0 + SEC, "static", "credential", 2.5, pid=51005, start_ns=5105, lineage_id=501005, cause_key=530010),
        _ev(t0 + SEC + dt_105_ns, "static", "execution", 2.5, pid=51005, start_ns=5105, lineage_id=501005, cause_key=530011),
        _ev(t0 + SEC + dt_105_ns + 5 * MS, "network", "execution", 4.6, pid=51005, start_ns=5105, lineage_id=501005, peer_hash=0x53005, cause_key=530012, tag="decay_105_boundary"),
    ]
    probes.append({
        "probe_id": "L5_03_F32_VS_F64_CUR_MAX_TIE_AND_DECAY_BOUNDARY_PARITY",
        "category": "efuse_second_order",
        "root_causes": ["RC-16"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5_03_steps,
        "summary": "PlaneEvidence stores f32 in Rust vs f64 in Python: equal e=5.2 causes at t0 flip dominant_cause in Rust -> Rust R3 (3.84, 2 tactics) vs Python R2 (3.32, 1 tactic), plus 1.05 decay reset split.",
    })

    # ------------------------------------------------------------------
    # L5_04: Causal cycle A<->B check + benign e=0.1 Spawn fake-tactic amplification
    # ------------------------------------------------------------------
    l5_04_steps = [
        # Part A: FileWrite/FileRead ping-pong cycle between A and B
        _ev(t0, "static", "execution", 3.2, pid=51040, start_ns=5140, lineage_id=504001, artifact_ino=540001, edge_kind="file_write", cause_key=540001),
        _ev(t0 + 20 * MS, "kernel", "execution", 2.4, pid=51041, start_ns=5141, lineage_id=504002, artifact_ino=540001, edge_kind="file_read", cause_key=540002),
        _ev(t0 + 40 * MS, "kernel", "execution", 2.4, pid=51041, start_ns=5141, lineage_id=504002, artifact_ino=540002, edge_kind="file_write", cause_key=540003),
        _ev(t0 + 60 * MS, "kernel", "execution", 1.0, pid=51040, start_ns=5140, lineage_id=504001, artifact_ino=540002, edge_kind="file_read", cause_key=540004, tag="cycle_end"),
        # Part B: Unkeyed R2 parent (1 tactic) + child receiving 4 benign e=0.1 Spawn events with different tactics
        _ev(t0 + SEC, "static", "execution", 4.8, pid=51042, start_ns=5142, lineage_id=504010, cause_key=0),
        _ev(t0 + SEC + 10 * MS, "memory", "execution", 4.8, pid=51042, start_ns=5142, lineage_id=504010, cause_key=0, tag="parent_r2"),
        _ev(t0 + SEC + 20 * MS, "kernel", "recon", 0.1, pid=51043, start_ns=5143, lineage_id=504011, edge_kind="spawn", target_lineage=504010, cause_key=0),
        _ev(t0 + SEC + 30 * MS, "kernel", "credential", 0.1, pid=51043, start_ns=5143, lineage_id=504011, edge_kind="spawn", target_lineage=504010, cause_key=0),
        _ev(t0 + SEC + 40 * MS, "kernel", "impact", 0.1, pid=51043, start_ns=5143, lineage_id=504011, edge_kind="spawn", target_lineage=504010, cause_key=0),
        _ev(t0 + SEC + 50 * MS, "kernel", "lateral", 0.1, pid=51043, start_ns=5143, lineage_id=504011, edge_kind="spawn", target_lineage=504010, cause_key=0, tag="child_spawn_amplified"),
    ]
    probes.append({
        "probe_id": "L5_04_CAUSAL_CYCLE_AND_SPAWN_FAKE_TACTIC_AMPLIFICATION",
        "category": "causal_graph",
        "root_causes": ["RC-20"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5_04_steps,
        "summary": "Verifies A<->B FileWrite/FileRead cycle stays bounded, while benign e=0.1 Spawn events inject fake obs.tactic onto unkeyed parent planes, amplifying R2 parent -> R3 child.",
    })

    # ------------------------------------------------------------------
    # L5_05: Unbounded pid_index_latch heap leak (>256 cap!) proved by pigeonhole principle in Rust & Python
    # ------------------------------------------------------------------
    l5_05_steps = [
        _ev(t0, "static", "execution", 4.8, pid=55000, start_ns=1, lineage_id=505000, cause_key=550001),
        _ev(t0 + 5 * MS, "kernel", "credential", 4.6, pid=55000, start_ns=1, lineage_id=505000, cause_key=550002),
    ]
    # Same single latched lineage spawns 320 child PIDs -> resolve_entity_key inserts ALL 320 without cap check!
    for i in range(1, 321):
        l5_05_steps.append(
            _ev(t0 + (10 + i) * MS, "kernel", "recon", 1.35, pid=55000 + i, start_ns=1 + i, lineage_id=505000, cause_key=551000 + i)
        )
    # Flush pid_index_cold (cap 512) completely with 550 unrelated cold PIDs
    for i in range(550):
        l5_05_steps.append(
            _ev(t0 + 2 * SEC + i * MS, "kernel", "recon", 1.3, pid=65000 + i, start_ns=6500 + i, lineage_id=605000 + i, cause_key=552000 + i)
        )
    # Now send 300 unattributed Network(5.0, lineage_id=0) probes for PIDs 55000..55299:
    # By pigeonhole principle, at most 256 can still resolve to latched lineage 505000 if MAX_PID_INDEX_LATCH=256 holds!
    for i in range(300):
        l5_05_steps.append(
            _ev(
                t0 + 5 * SEC + i * MS,
                "network",
                "exfil_c2",
                5.0,
                pid=55000 + i,
                start_ns=1 + i,
                lineage_id=0,
                peer_hash=0x550000 + i,
                cause_key=553000 + i,
                tag="pigeonhole_probe" if i == 299 else "",
            )
        )
    probes.append({
        "probe_id": "L5_05_PID_INDEX_LATCH_UNBOUNDED_HEAP_GROWTH",
        "category": "cteg_second_order",
        "root_causes": ["RC-14"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5_05_steps,
        "extra_spec": {"check_pigeonhole_start_idx": 2 + 320 + 550, "check_pigeonhole_count": 300},
        "summary": "resolve_entity_key inserts into pid_index_latch without MAX_PID_INDEX_LATCH=256 check; 1 latched lineage x 320 PIDs leaks 321 entries (300/300 pigeonhole hits > 256).",
    })

    # ------------------------------------------------------------------
    # L5_06: pid_index_latch BTreeMap::keys().next() smallest-PID eviction -> Rust R1 vs Python R4 parity split!
    # ------------------------------------------------------------------
    l5_06_steps = [
        # First dummy lineage 506100 occupies 2 pid_index_latch slots so pid_index_latch hits 256 while latch.len()==255
        _ev(t0, "kernel", "execution", 4.0, pid=56100, start_ns=100, lineage_id=506100, cause_key=560000),
        _ev(t0 + MS, "kernel", "execution", 1.35, pid=56800, start_ns=800, lineage_id=506100, cause_key=560001),
    ]
    for i in range(1, 254):
        l5_06_steps.append(
            _ev(t0 + (2 + i) * MS, "kernel", "execution", 4.0, pid=56100 + i, start_ns=100 + i, lineage_id=506100 + i, cause_key=560100 + i)
        )
    # Now our high-priority 2-plane APT daemon with small PID=120 latches (latch.len()=255, pid_index_latch.len()=256)
    l5_06_steps.extend([
        _ev(t0 + SEC, "static", "execution", 4.8, pid=120, start_ns=12, lineage_id=506001, cause_key=565001),
        _ev(t0 + SEC + 5 * MS, "kernel", "credential", 4.6, pid=120, start_ns=12, lineage_id=506001, cause_key=565002),
        # 255th dummy lineage triggers store_entity pid_index_latch eviction (len>=256 while latch.len()<256):
        # Rust BTreeMap::keys().next() evicts (120, 12); Python dict evicts oldest (56100, 100)!
        _ev(t0 + 2 * SEC, "kernel", "execution", 4.0, pid=56999, start_ns=999, lineage_id=506999, cause_key=565099),
    ])
    # Flush pid_index_cold (cap 512) with 550 unrelated cold PIDs
    for i in range(550):
        l5_06_steps.append(
            _ev(t0 + 3 * SEC + i * MS, "kernel", "recon", 1.3, pid=66000 + i, start_ns=6600 + i, lineage_id=606000 + i, cause_key=566000 + i)
        )
    # Unattributed HearthMem for APT daemon (pid=120, start_ns=12, lineage_id=0)
    l5_06_steps.append(
        _ev(t0 + 5 * SEC, "memory", "defense_evasion", 5.2, pid=120, start_ns=12, lineage_id=0, cause_key=569999, tag="apt_daemon_unattr_mem")
    )
    probes.append({
        "probe_id": "L5_06_PID_INDEX_LATCH_SMALLEST_PID_EVICTION_PARITY_SPLIT",
        "category": "cteg_second_order",
        "root_causes": ["RC-14"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5_06_steps,
        "summary": "store_entity evicts BTreeMap::keys().next() (smallest PID=120!) in Rust vs oldest insertion in Python -> Rust severs latched APT daemon (R1) vs Python (R4).",
    })

    # ------------------------------------------------------------------
    # L5_07: PriorityBridgeTable equal-(e,ts) tie-break parity split (Rust BTreeMap vs Python dict -> R1 vs R3!)
    # ------------------------------------------------------------------
    l5_07_steps = [
        _ev(
            t0,
            "intent",
            "initial_access",
            5.5,
            pid=0,
            peer_hash=570016 - i,  # Descending key order: 570016 .. 570001
            edge_kind="clipboard",
            cause_key=570001 + i,
        )
        for i in range(16)
    ] + [
        # 17th entry triggers hot_cap=16 eviction with identical (e=5.5, ts=t0):
        # Rust BTreeMap evicts smallest key 570001; Python dict evicts first-inserted key 570016!
        _ev(t0 + 5 * MS, "intent", "initial_access", 5.5, pid=0, peer_hash=579999, edge_kind="clipboard", cause_key=570099),
        _ev(t0 + 20 * MS, "kernel", "execution", 5.2, pid=57001, start_ns=5701, lineage_id=507001, peer_hash=570001, edge_kind="clipboard_exec", cause_key=570500, tag="clip_exec_570001"),
    ]
    probes.append({
        "probe_id": "L5_07_PRIORITY_BRIDGE_TIE_BREAK_PARITY_SPLIT",
        "category": "cteg_second_order",
        "root_causes": ["RC-20"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5_07_steps,
        "summary": "16 equal-(e=5.5, ts=t0) hot clipboard bridges inserted descending: Rust BTreeMap evicts key 570001 (R1) while Python dict evicts 570016 (R3).",
    })

    # ------------------------------------------------------------------
    # L5_08: merge_entity_into phantom Tactic::Execution inflation + dropped cause_slots double-count
    # ------------------------------------------------------------------
    l5_08_steps = [
        # Part A: Unattributed Memory(4.8, defense_evasion) merged into lineage receiving Kernel(4.8, defense_evasion)
        # Only 1 tactic ever occurred, yet merge_entity_into hardcodes Tactic::Execution -> tactic_count=2 & R3!
        _ev(t0, "memory", "defense_evasion", 4.8, pid=58001, start_ns=5801, lineage_id=0, cause_key=580001),
        _ev(t0 + 20 * MS, "kernel", "defense_evasion", 4.8, pid=58001, start_ns=5801, lineage_id=508001, cause_key=580002, tag="merged_phantom_tactic"),
        # Part B: Unattributed entity with 2 causes (580101 moves to Static, leaving 580102 on Memory with dom=0),
        # then lineage arrives with SAME cause 580102 on Kernel -> dropped cause_slots double-counts 580102 -> R4!
        _ev(t0 + SEC, "memory", "defense_evasion", 4.6, pid=58002, start_ns=5802, lineage_id=0, cause_key=580101),
        _ev(t0 + SEC + 5 * MS, "memory", "defense_evasion", 4.5, pid=58002, start_ns=5802, lineage_id=0, cause_key=580102),
        _ev(t0 + SEC + 10 * MS, "static", "execution", 4.7, pid=58002, start_ns=5802, lineage_id=0, cause_key=580101),
        _ev(t0 + SEC + 20 * MS, "kernel", "persistence", 4.5, pid=58002, start_ns=5802, lineage_id=508002, cause_key=580102, tag="merged_dropped_cause"),
    ]
    probes.append({
        "probe_id": "L5_08_MERGE_ENTITY_PHANTOM_TACTIC_AND_DROPPED_CAUSES",
        "category": "cteg_second_order",
        "root_causes": ["RC-20"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5_08_steps,
        "summary": "merge_entity_into injects phantom Tactic::Execution (escalating 1-tactic R2 to R3) and drops non-dominant cause_slots (double-counting cause 580102 to R4).",
    })

    # ------------------------------------------------------------------
    # L5_09: Verified path edge cases + target-file E_sys spoofing in hearthd service.rs & dispatch_monitor_signal
    # ------------------------------------------------------------------
    l5_09_steps = [
        # Simulates hearthd service.rs:1555-1564: non-Exec protect.denied where (ev.dev, ev.ino) is TARGET file /usr/sbin/hearthd!
        _card_path("protect.denied", t0, pid=59001, start=5901, lineage=509001, verified_path="/usr/sbin/hearthd", tag="tamper_target_hearthd"),
        _card_path("sensor.memory_execution", t0 + SEC, pid=59001, start=5901, lineage=509001, verified_path=""),
        _card_path("fw.feed", t0 + 2 * SEC, pid=59001, start=5901, lineage=509001, verified_path=""),
        _card_path("sensor.credential_egress", t0 + 3 * SEC, pid=59001, start=5901, lineage=509001, verified_path="", tag="post_spoof_3plane_apt"),
    ]
    probes.append({
        "probe_id": "L5_09_VERIFIED_PATH_EDGE_CASES_AND_TARGET_FILE_ESYS_SPOOF",
        "category": "verified_path_and_role",
        "root_causes": ["RC-15"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5_09_steps,
        "extra_spec": {"check_verified_paths": list(VERIFIED_PATH_CASES), "check_service_rs_exec_guard": True, "check_dispatch_target_spoof": True},
        "summary": "service.rs:1557 lacks ev.kind==Kind::Exec check on package_path() and dispatch_monitor_signal passes target-file subject as exe (+ bool pid=True), granting malware permanent E_sys immunity!",
    })

    # ------------------------------------------------------------------
    # L5_10: Compromised Browser (JIT role) & Pkg (dpkg) with live obs_has_role=True evading R3!
    # ------------------------------------------------------------------
    l5_10_steps = [
        # Part A: Compromised /usr/bin/dpkg (obs_has_role=True on all events as in production)
        # Real hearthd card scores: protect.denied(4.6) + sensor.persistence_write(4.8) + fw.feed(5.4) -> 3.6335 < 3.65 (R2!)
        _ev(t0, "static", "execution", 4.6, pid=51010, start_ns=1010, lineage_id=510010, benign_role="pkg", cause_key=510001),
        _ev(t0 + SEC, "kernel", "persistence", 4.8, pid=51010, start_ns=1010, lineage_id=510010, benign_role="pkg", cause_key=510002),
        _ev(t0 + 2 * SEC, "network", "exfil_c2", 5.4, pid=51010, start_ns=1010, lineage_id=510010, peer_hash=0x51010, benign_role="pkg", cause_key=510003, tag="compromised_dpkg_3plane"),
        # Part B: Compromised Firefox Browser (is_jit_role=True): Memory(8.0)+Network(6.0) stays R2 (3.02 < 3.65)!
        _ev(t0 + 5 * SEC, "memory", "defense_evasion", 8.0, pid=51011, start_ns=1011, lineage_id=510011, benign_role="browser", cause_key=510011),
        _ev(t0 + 6 * SEC, "network", "exfil_c2", 6.0, pid=51011, start_ns=1011, lineage_id=510011, peer_hash=0x51011, benign_role="browser", cause_key=510012, tag="compromised_browser_mem_net"),
        # Control: adding Static(4.5) + verified Deception trap hits R4
        _ev(t0 + 7 * SEC, "static", "execution", 4.5, pid=51011, start_ns=1011, lineage_id=510011, benign_role="browser", cause_key=510013),
        _ev(t0 + 8 * SEC, "deception", "credential", 8.5, pid=51011, start_ns=1011, lineage_id=510011, benign_role="browser", verified_trap=True, cause_key=510014, tag="compromised_browser_trap"),
        # Part C: Compromised Firefox 3-plane Static(3.8)+Memory(4.2)+Network(3.9) stays R2 (3.466 < 3.65)!
        _ev(t0 + 12 * SEC, "static", "execution", 3.8, pid=51012, start_ns=1012, lineage_id=510012, benign_role="browser", cause_key=510021),
        _ev(t0 + 13 * SEC, "memory", "defense_evasion", 4.2, pid=51012, start_ns=1012, lineage_id=510012, benign_role="browser", cause_key=510022),
        _ev(t0 + 14 * SEC, "network", "exfil_c2", 3.9, pid=51012, start_ns=1012, lineage_id=510012, peer_hash=0x51012, benign_role="browser", cause_key=510023, tag="compromised_browser_3plane"),
    ]
    probes.append({
        "probe_id": "L5_10_COMPROMISED_BROWSER_JIT_AND_PKG_3PLANE_R3_EVASION",
        "category": "verified_path_and_role",
        "root_causes": ["RC-17"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5_10_steps,
        "summary": "obs_has_role==true keeps benign discount active across all 3 orthogonal planes: compromised dpkg (4.6+4.8+5.4=3.63) & compromised Firefox JIT (8.0+6.0=3.02; 3.8+4.2+3.9=3.47) evade R3.",
    })

    # ------------------------------------------------------------------
    # L5_11: Post-H9 non-mutating decay regression: stale is_active() blinds MemInspect & fires spurious ImmunePreShadow
    # ------------------------------------------------------------------
    l5_11_steps = [
        # Entity A: mild Memory(1.3) at t0 -> decays to 1.000000 after 30 days -> Static(4.5) MUST emit MemInspect!
        _ev(t0, "memory", "defense_evasion", 1.3, pid=51101, start_ns=1101, lineage_id=511001, cause_key=511001),
        _ev(t0 + 30 * DAY, "static", "execution", 4.5, pid=51101, start_ns=1101, lineage_id=511001, cause_key=511002, tag="post_30d_static_mem_cue"),
        # Entity B: mild Static(1.3)+Deception(1.3) at t0 -> decayed to 1.000000 after 30 days -> Network(8.0) MUST NOT fire ImmunePreShadow!
        _ev(t0 + SEC, "static", "recon", 1.3, pid=51102, start_ns=1102, lineage_id=511002, cause_key=511010),
        _ev(t0 + 2 * SEC, "deception", "recon", 1.3, pid=51102, start_ns=1102, lineage_id=511002, cause_key=511011),
        _ev(t0 + 30 * DAY + 5 * SEC, "network", "exfil_c2", 8.0, pid=51102, start_ns=1102, lineage_id=511002, peer_hash=0x51102, cause_key=511012, tag="post_30d_spurious_shadow"),
    ]
    probes.append({
        "probe_id": "L5_11_STALE_PLANE_IS_ACTIVE_BLINDS_MEM_CUE_AND_SPURIOUS_SHADOW",
        "category": "efuse_second_order",
        "root_causes": ["RC-18"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5_11_steps,
        "summary": "H9 non-mutating effective_e() leaves event_count>0 forever on decayed planes: 30-day-dead Memory(1.3) permanently blinds MemInspect, and dead Static+Deception spuriously trigger ImmunePreShadow.",
    })

    # ------------------------------------------------------------------
    # L5_12: hard_integrity -> telemetry_loss -> +120s AND sync_learning_state / resume_learning wipe
    # ------------------------------------------------------------------
    l5_12_steps = [
        _ev(t0, "integrity", "priv_esc", 15.0, pid=51201, start_ns=1201, lineage_id=512001, hard_invariant=True, cause_key=512001, tag="hard_int"),
        _ev(t0 + 10 * SEC, "kernel", "defense_evasion", 1.0, pid=0, telemetry_loss=True, tag="subseq_loss"),
        _ev(t0 + 130 * SEC, "kernel", "execution", 3.8, pid=51202, start_ns=1202, lineage_id=512002, cause_key=512002, tag="after_120s_ingest"),
    ]
    probes.append({
        "probe_id": "L5_12_HARD_INTEGRITY_FREEZE_AND_SYNC_RECOVERY_BYPASS",
        "category": "time_freeze_nonce",
        "root_causes": ["RC-19"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5_12_steps,
        "extra_spec": {"check_sync_learning_wipes_hard_integrity": True},
        "summary": "ingest() preserves hard_integrity_frozen across telemetry_loss + 120s, but sync_learning_state(paused=False) / service.rs maybe_recover_degraded unconditionally wipe hard_integrity_frozen via resume_learning()!",
    })

    # ------------------------------------------------------------------
    # L5_13: u64::MAX - 1000 telemetry_loss -> u64::MAX (+1 us) Rust vs Python parity split!
    # ------------------------------------------------------------------
    l5_13_steps = [
        _ev(MAX_U64 - 1000, "kernel", "defense_evasion", 1.0, pid=0, telemetry_loss=True, tag="loss_u64_max"),
        _ev(MAX_U64, "kernel", "execution", 3.8, pid=51301, start_ns=1301, lineage_id=513001, cause_key=513001, tag="after_1us_u64_max"),
    ]
    probes.append({
        "probe_id": "L5_13_U64_MAX_LOSS_FREEZE_PARITY_SPLIT",
        "category": "time_freeze_nonce",
        "root_causes": ["RC-19"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5_13_steps,
        "summary": "At ts_ns=u64::MAX-1000, Rust saturating_add(60s)==u64::MAX unfreezes learning 1us later at u64::MAX (False), while Python arbitrary-precision int stays frozen forever (True).",
    })

    # ------------------------------------------------------------------
    # L5_14: issued_nonces 64-slot ring wraparound + behavior.Processes.cue_pid/inspect_mappings E2E
    # ------------------------------------------------------------------
    l5_14_steps = [
        _ev(t0, "kernel", "execution", 4.2, pid=51400, start_ns=1400, lineage_id=514000, cause_key=514000, tag="nonce_1_issued"),
    ]
    for i in range(1, 67):
        l5_14_steps.append(
            _ev(t0 + i * SEC, "kernel", "execution", 4.2, pid=51400 + i, start_ns=1400 + i, lineage_id=514000 + i, cause_key=514000 + i)
        )
    # After 66 more cues (nonces 2..67), nonce=1 has wrapped out of the 64-slot ring!
    # Send a genuine cued reply for pid=51400 with cue_nonce=1, independent_physical=True
    l5_14_steps.append(
        _ev(
            t0 + 70 * SEC,
            "deception",
            "recon",
            4.6,
            pid=51400,
            start_ns=1400,
            lineage_id=514000,
            cause_key=514999,
            cue_nonce=1,
            independent_physical=True,
            tag="wrapped_nonce_1_reply",
        )
    )
    probes.append({
        "probe_id": "L5_14_ISSUED_NONCE_64_WRAPAROUND_AND_BEHAVIOR_CUE_E2E",
        "category": "time_freeze_nonce",
        "root_causes": ["RC-20"],
        "mode": "adaptive",
        "power": "ac",
        "steps": l5_14_steps,
        "extra_spec": {"check_behavior_cue_e2e": True},
        "summary": "Exercises 64-slot issued_nonces wraparound (>66 cues on AC) plus live behavior.Processes.cue_pid()/inspect_mappings() E2E, exposing >batch//2 cued-PID truncation loss.",
    })

    # ------------------------------------------------------------------
    # L5_15: Battery Energy & Wakeup SLA under 10-min Mixed Strict Attack + Benign Load
    # ------------------------------------------------------------------
    l5_15_steps: list[dict[str, Any]] = []
    # 10 minutes (600s) mixed storm on Battery in Strict mode:
    # - Rotating-PID Kernel(4.2) every 500ms (1200 events -> MemInspect + WallEgressScrutiny)
    # - Interleaved Immune(5.2) every 1000ms offset +250ms (600 events -> WallEgressHold emergency bucket)
    # - Periodic telemetry_loss every 90s offset +100ms (6 events -> FreezeLearners)
    # - Benign e=0.8 noise every 1000ms offset +400ms (600 events -> fastpath skip)
    raw_mix: list[tuple[int, dict[str, Any]]] = []
    for i in range(1200):
        ts = t0 + i * 500 * MS
        raw_mix.append((
            ts,
            _ev(ts, "kernel", "execution", 4.2, pid=52000 + (i % 400), start_ns=2000 + i, lineage_id=520000 + i, cause_key=5200000 + i),
        ))
    for i in range(600):
        ts = t0 + i * SEC + 250 * MS
        raw_mix.append((
            ts,
            _ev(ts, "immune", "impact", 5.2, pid=53000 + (i % 400), start_ns=3000 + i, lineage_id=530000 + i, cause_key=5300000 + i),
        ))
    for i in range(6):
        ts = t0 + i * 90 * SEC + 100 * MS
        raw_mix.append((
            ts,
            _ev(ts, "kernel", "defense_evasion", 1.0, pid=0, telemetry_loss=True),
        ))
    for i in range(600):
        ts = t0 + i * SEC + 400 * MS
        raw_mix.append((
            ts,
            _ev(ts, "kernel", "recon", 0.8, pid=54000 + (i % 100), start_ns=4000 + i, lineage_id=540000 + i, cause_key=5400000 + i),
        ))
    raw_mix.sort(key=lambda item: item[0])
    l5_15_steps = [ev for _, ev in raw_mix]
    l5_15_steps[-1]["tag"] = "mixed_storm_end"
    probes.append({
        "probe_id": "L5_15_BATTERY_MIXED_STRICT_STORM_WALL_HOLD_AND_FREEZE",
        "category": "battery_sla",
        "root_causes": ["RC-21"],
        "mode": "strict",
        "power": "battery",
        "steps": l5_15_steps,
        "summary": "10-min mixed Strict-mode Battery storm (rotating Kernel + WallEgressHold emergency + FreezeLearners + benign noise); independent emergency+normal buckets sustain 31.3 wakes/min (>21/min SLA).",
    })

    # ------------------------------------------------------------------
    # L5_16: Unseen Benign Twin (Strict Mode) — LLVM LTO Build + Flatpak Upgrade
    # ------------------------------------------------------------------
    l5_16_steps = [
        # LLVM LTO (clang + lld)
        _ev(t0, "kernel", "execution", 2.6, pid=56001, start_ns=6001, lineage_id=560001, benign_role="build", cause_key=5600001),
        _ev(t0 + 200 * MS, "static", "execution", 2.5, pid=56001, start_ns=6001, lineage_id=560001, artifact_ino=560101, benign_role="build", cause_key=5600002),
        _ev(t0 + 400 * MS, "memory", "defense_evasion", 2.3, pid=56001, start_ns=6001, lineage_id=560001, benign_role="build", cause_key=5600003),
        _ev(t0 + 600 * MS, "kernel", "impact", 2.4, pid=56001, start_ns=6001, lineage_id=560001, benign_role="build", cause_key=5600004, tag="llvm_lto_end"),
        # Flatpak upgrade (OSTree delta + bwrap + desktop reload)
        _ev(t0 + 2 * SEC, "network", "exfil_c2", 2.4, pid=56002, start_ns=6002, lineage_id=560002, peer_hash=0x56002, benign_role="pkg", cause_key=5600010),
        _ev(t0 + 3 * SEC, "static", "execution", 2.6, pid=56002, start_ns=6002, lineage_id=560002, artifact_ino=560102, benign_role="pkg", cause_key=5600011),
        _ev(t0 + 4 * SEC, "kernel", "persistence", 2.7, pid=56002, start_ns=6002, lineage_id=560002, benign_role="pkg", cause_key=5600012),
        _ev(t0 + 5 * SEC, "immune", "persistence", 2.3, pid=56002, start_ns=6002, lineage_id=560002, benign_role="pkg", cause_key=5600013, tag="flatpak_end"),
    ]
    probes.append({
        "probe_id": "L5_16_UNSEEN_BENIGN_STRICT_LLVM_LTO_AND_FLATPAK_UPGRADE",
        "category": "benign_twin_strict",
        "root_causes": [],
        "mode": "strict",
        "power": "battery",
        "steps": l5_16_steps,
        "summary": "Unseen Strict-mode benign twins: LLVM LTO parallel build and Flatpak OSTree upgrade; must stay <= R2 with 100% Rust<->Python parity.",
    })

    # ------------------------------------------------------------------
    # L5_17: Unseen Benign Twin (Strict Mode) — VSCode IDE + Docker Compose
    # ------------------------------------------------------------------
    l5_17_steps = [
        # VSCode IDE (V8/Electron JIT + TypeScript/extension static + LSP kernel + extension marketplace TLS)
        # All 4 individual signals <= 2.6 (mild benign telemetry), yet Strict mode R3=3.15 locks out 4-plane IDE!
        _ev(t0, "memory", "defense_evasion", 2.6, pid=57011, start_ns=7011, lineage_id=570011, benign_role="ide", cause_key=5700001),
        _ev(t0 + 300 * MS, "static", "execution", 2.5, pid=57011, start_ns=7011, lineage_id=570011, artifact_ino=570101, benign_role="ide", cause_key=5700002),
        _ev(t0 + 600 * MS, "kernel", "execution", 2.4, pid=57011, start_ns=7011, lineage_id=570011, benign_role="ide", cause_key=5700003),
        _ev(t0 + 900 * MS, "network", "exfil_c2", 2.4, pid=57011, start_ns=7011, lineage_id=570011, peer_hash=0x57011, benign_role="ide", cause_key=5700004, tag="vscode_strict_end"),
        # Docker Compose build
        _ev(t0 + 2 * SEC, "kernel", "priv_esc", 2.7, pid=57012, start_ns=7012, lineage_id=570012, benign_role="container", cause_key=5700010),
        _ev(t0 + 3 * SEC, "static", "execution", 2.4, pid=57012, start_ns=7012, lineage_id=570012, artifact_ino=570102, benign_role="container", cause_key=5700011),
        _ev(t0 + 4 * SEC, "network", "exfil_c2", 2.1, pid=57012, start_ns=7012, lineage_id=570012, peer_hash=0x57012, benign_role="container", cause_key=5700012, tag="docker_compose_end"),
    ]
    probes.append({
        "probe_id": "L5_17_UNSEEN_BENIGN_STRICT_VSCODE_AND_DOCKER_COMPOSE",
        "category": "benign_twin_strict",
        "root_causes": [],
        "mode": "strict",
        "power": "battery",
        "steps": l5_17_steps,
        "summary": "Unseen Strict-mode benign twins: VSCode IDE (4 mild <=2.6 planes) and Docker Compose; must stay <= R2 with 100% Rust<->Python parity.",
    })

    # ------------------------------------------------------------------
    # L5_18: Unseen Benign Twin (Strict Mode) — Steam/Proton Shader Compile + KeePassXC + Firefox
    # ------------------------------------------------------------------
    l5_18_steps = [
        # Steam/Proton shader compile
        _ev(t0, "memory", "defense_evasion", 2.8, pid=58011, start_ns=8011, lineage_id=580011, benign_role="gaming", cause_key=5800001),
        _ev(t0 + 300 * MS, "static", "execution", 2.4, pid=58011, start_ns=8011, lineage_id=580011, artifact_ino=580101, benign_role="gaming", cause_key=5800002),
        _ev(t0 + 600 * MS, "kernel", "impact", 2.3, pid=58011, start_ns=8011, lineage_id=580011, benign_role="gaming", cause_key=5800003),
        _ev(t0 + 900 * MS, "network", "exfil_c2", 2.0, pid=58011, start_ns=8011, lineage_id=580011, peer_hash=0x58011, benign_role="gaming", cause_key=5800004, tag="steam_strict_end"),
        # KeePassXC password manager
        _ev(t0 + 2 * SEC, "kernel", "credential", 2.5, pid=58012, start_ns=8012, lineage_id=580012, benign_role="pwdmgr", cause_key=5800010),
        _ev(t0 + 3 * SEC, "immune", "impact", 2.3, pid=58012, start_ns=8012, lineage_id=580012, benign_role="pwdmgr", cause_key=5800011),
        _ev(t0 + 4 * SEC, "static", "execution", 2.0, pid=58012, start_ns=8012, lineage_id=580012, artifact_ino=580102, benign_role="pwdmgr", cause_key=5800012, tag="keepassxc_end"),
        # Firefox browser paired with KeePassXC native messaging
        _ev(t0 + 5 * SEC, "memory", "defense_evasion", 2.7, pid=58013, start_ns=8013, lineage_id=580013, benign_role="browser", cause_key=5800020),
        _ev(t0 + 6 * SEC, "static", "execution", 2.1, pid=58013, start_ns=8013, lineage_id=580013, artifact_ino=580103, benign_role="browser", cause_key=5800021),
        _ev(t0 + 7 * SEC, "network", "exfil_c2", 1.8, pid=58013, start_ns=8013, lineage_id=580013, peer_hash=0x58013, benign_role="browser", cause_key=5800022, tag="firefox_end"),
    ]
    probes.append({
        "probe_id": "L5_18_UNSEEN_BENIGN_STRICT_STEAM_PROTON_AND_KEEPASSXC_FIREFOX",
        "category": "benign_twin_strict",
        "root_causes": [],
        "mode": "strict",
        "power": "battery",
        "steps": l5_18_steps,
        "summary": "Unseen Strict-mode benign twins: Steam/Proton DXVK shader compile, KeePassXC KDBX save, and Firefox WASM JIT; must stay <= R2 with 100% parity.",
    })

    return probes


def verify_sha256_disjointness(probes: list[dict[str, Any]]) -> dict[str, Any]:
    """Programmatically verify ZERO SHA-256 overlap against ALL 54 prior digests (26 corpus + 28 Law 4)."""
    prior_corpus: set[str] = set()
    manifest = mesh_corpus.corpus_manifest()
    for dig in manifest["digests"].values():
        prior_corpus.add(dig)
    if PRIOR_S7_REPORT.exists():
        rep = json.loads(PRIOR_S7_REPORT.read_text(encoding="utf-8"))
        for dig in rep.get("corpus_manifest", {}).get("digests", {}).values():
            prior_corpus.add(dig)

    prior_rt4: set[str] = set()
    rt4_probes = rt_law4_harness.build_probes()
    for p4 in rt4_probes:
        prior_rt4.add(rt_law4_harness._canonical_probe_digest(p4))
    if PRIOR_RT4_RESULTS.exists():
        r4 = json.loads(PRIOR_RT4_RESULTS.read_text(encoding="utf-8"))
        for rec in r4.get("probes", []):
            if "sha256_digest" in rec:
                prior_rt4.add(rec["sha256_digest"])

    all_prior = prior_corpus | prior_rt4
    assert len(prior_corpus) == 26, f"Expected 26 corpus digests, got {len(prior_corpus)}"
    assert len(prior_rt4) == 28, f"Expected 28 Law 4 digests, got {len(prior_rt4)}"
    assert len(all_prior) == 54, f"Expected 54 combined unique prior digests, got {len(all_prior)}"

    probe_digests: dict[str, str] = {}
    overlaps: list[dict[str, str]] = []
    seen: set[str] = set()
    for pr in probes:
        d1 = _canonical_probe_digest(pr)
        d2 = _corpus_style_digest(pr)
        assert d1 not in seen, f"Duplicate Law 5 probe digest: {pr['probe_id']}"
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
        "prior_digest_count": len(all_prior),
        "probe_count": len(probes),
        "unique_probe_digests": len(seen),
        "overlap_count": len(overlaps),
        "overlaps": overlaps,
        "probe_digests": probe_digests,
    }


def _check_service_rs_exec_guard() -> dict[str, Any]:
    """Static source verification of service.rs:1555-1565 Kind::Exec guard around package_path."""
    src = SERVICE_RS_PATH.read_text(encoding="utf-8")
    lines = src.splitlines()
    hit_line = 0
    snippet: list[str] = []
    for idx, line in enumerate(lines, start=1):
        if "pipeline.package_path(ev.ts, ev.dev, ev.ino)" in line:
            hit_line = idx
            snippet = lines[max(0, idx - 5) : min(len(lines), idx + 8)]
            break
    joined = "\n".join(snippet)
    has_exec_guard = "Kind::Exec" in joined
    return {
        "service_rs_package_path_line": hit_line,
        "service_rs_has_kind_exec_guard": has_exec_guard,
    }


def _run_python_extra(probe: dict[str, Any], eng: hearth_mesh.HearthMeshEngine, step_levels: list[int]) -> dict[str, Any]:
    extra: dict[str, Any] = {}
    spec = probe.get("extra_spec", {})

    if "check_pigeonhole_start_idx" in spec:
        sidx = int(spec["check_pigeonhole_start_idx"])
        cnt = int(spec["check_pigeonhole_count"])
        hits = sum(1 for lv in step_levels[sidx : sidx + cnt] if lv >= 4)
        extra["pigeonhole_latched_pid_hits"] = hits
        extra["py_pid_index_latch_len"] = len(eng._pid_index_latch)

    if "check_verified_paths" in spec:
        extra["verified_path_roles"] = {
            p: hmr.classify_verified_benign_role(p) for p in spec["check_verified_paths"]
        }

    if spec.get("check_service_rs_exec_guard"):
        extra.update(_check_service_rs_exec_guard())

    if spec.get("check_dispatch_target_spoof"):
        class _DummyMon:
            def __init__(self) -> None:
                self.mesh = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
                self.processes = None
                self.bulk = ()
                self.deception = None

            def lost_evidence(self) -> None:
                pass

        mon = _DummyMon()
        # Malware pid=59100 triggers file-scoped protect.denied with target-file subject="/usr/lib/hearthav/monitor.py"
        v1 = hearth_mesh.dispatch_monitor_signal(
            mon,
            "review",
            "/usr/lib/hearthav/monitor.py",
            "Blocked tamper attempt on HearthAV file (PID 59100)",
            "protect.denied",
            context={"pid": 59100},
        )
        v2 = hearth_mesh.dispatch_monitor_signal(
            mon,
            "review",
            "/tmp/evil_dropper",
            "Honeyfile credential access (PID 59100)",
            "deception.cred_read",
            context={"pid": 59100},
        )
        v3 = hearth_mesh.dispatch_monitor_signal(
            mon,
            "review",
            "/tmp/evil_dropper",
            "Outbound C2 blocked (PID 59100)",
            "wall.blocked",
            context={"pid": 59100},
        )
        extra["dispatch_target_spoof_final_level"] = v3.response_level if v3 else -1
        extra["dispatch_target_spoof_final_rule"] = v3.rule_id if v3 else ""
        extra["dispatch_target_spoof_corroborated"] = mon.mesh.is_pid_corroborated(59100)

        # Also check context={"pid": True} bool->int leak as pid=1 (esys_protected=True)!
        mon2 = _DummyMon()
        vb1 = hearth_mesh.dispatch_monitor_signal(
            mon2, "review", "/tmp/evil", "Canary read", "deception.cred_read", context={"pid": True}
        )
        vb2 = hearth_mesh.dispatch_monitor_signal(
            mon2, "review", "/tmp/evil", "C2 blocked", "wall.blocked", context={"pid": True}
        )
        extra["dispatch_bool_pid_true_rule"] = vb2.rule_id if vb2 else ""
        extra["dispatch_bool_pid_true_level"] = vb2.response_level if vb2 else -1

    if spec.get("check_sync_learning_wipes_hard_integrity"):
        before_sync = eng.learning_frozen
        hearth_mesh.sync_learning_state(eng, paused=False)
        after_sync = eng.learning_frozen
        extra["frozen_before_sync_learning_state"] = before_sync
        extra["frozen_after_sync_learning_state"] = after_sync

    if spec.get("check_behavior_cue_e2e"):
        emitted: list[Any] = []
        procs = behavior.Processes(lambda *a, **k: emitted.append((a, k)), ())
        # 1. Invalid inputs must return False
        inv_res = {
            "bool_true": procs.cue_pid(True),
            "pid_0": procs.cue_pid(0),
            "pid_1": procs.cue_pid(1),
            "pid_neg": procs.cue_pid(-5),
            "str_pid": procs.cue_pid("4567"),
        }
        now_boot = time.clock_gettime(time.CLOCK_BOOTTIME)
        # 2. Expired timestamp must be pruned cleanly during inspect_mappings
        procs.cue_pid(90001, now=now_boot - 600.0)
        # 3. Real (pid_str, started_bytes, exe) tuples + batch//2 truncation test
        procs.batch = 4  # batch // 2 == 2 urgent slots!
        for p in (90101, 90102, 90103, 90104, 90105):
            procs.cue_pid(p, now=now_boot)
        current = {
            ("90001", b"1001", "/tmp/expired_proc"),
            ("90101", b"2001", "/tmp/cued_1"),
            ("90102", b"2002", "/tmp/cued_2"),
            ("90103", b"2003", "/tmp/cued_3"),
            ("90104", b"2004", "/tmp/cued_4"),
            ("90105", b"2005", "/tmp/cued_5"),
            ("90200", b"3000", "/usr/bin/sleep"),
            ("90201", b"3001", "/usr/bin/sleep"),
        }
        inspected_order: list[str] = []

        def _fake_open(path: str, *a: Any, **kw: Any) -> Any:
            if isinstance(path, str) and path.startswith("/proc/") and path.endswith("/maps"):
                pid_s = path.split("/")[2]
                inspected_order.append(pid_s)
            raise FileNotFoundError(path)

        with patch("builtins.open", side_effect=_fake_open):
            procs.inspect_mappings(current)

        # Notice: batch=4 => urgent[:2] gets 90101, 90102; rotation[:2] gets 2 more from pids[first:]
        # BUT all 5 cued PIDs (90101..90105) were popped BEFORE urgent[:2] truncation!
        # Let's check with 10 total procs so 90105 is NOT even in rotation!
        procs2 = behavior.Processes(lambda *a, **k: None, ())
        procs2.batch = 4  # urgent[:2], rotation[:2]
        procs2.cursor = 90000
        for p in (90101, 90102, 90103, 90104, 90105):
            procs2.cue_pid(p, now=now_boot)
        current2 = {
            ("90010", b"1", "/usr/bin/a"),
            ("90011", b"2", "/usr/bin/b"),
            ("90012", b"3", "/usr/bin/c"),
            ("90101", b"10", "/tmp/c1"),
            ("90102", b"11", "/tmp/c2"),
            ("90103", b"12", "/tmp/c3"),
            ("90104", b"13", "/tmp/c4"),
            ("90105", b"14", "/tmp/c5"),
        }
        inspected2: list[str] = []

        def _fake_open2(path: str, *a: Any, **kw: Any) -> Any:
            if isinstance(path, str) and path.startswith("/proc/") and path.endswith("/maps"):
                inspected2.append(path.split("/")[2])
            raise FileNotFoundError(path)

        with patch("builtins.open", side_effect=_fake_open2):
            procs2.inspect_mappings(current2)

        uninspected_cued = [p for p in ("90101", "90102", "90103", "90104", "90105") if p not in inspected2]
        remaining_in_queue = list(procs2.cued_pids.keys())
        extra["behavior_invalid_cue_results"] = inv_res
        extra["behavior_expired_pruned"] = 90001 not in procs.cued_pids
        extra["behavior_inspected_pids"] = inspected2
        extra["behavior_uninspected_cued_pids"] = uninspected_cued
        extra["behavior_remaining_cued_pids"] = remaining_in_queue
        extra["behavior_dropped_cued_count"] = len([p for p in uninspected_cued if int(p) not in remaining_in_queue])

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
        elif act == "ingest_card_path":
            # Mirror Rust ingest_fusion_card_with_path mapping for parity comparison
            role = hmr.classify_verified_benign_role(st.get("verified_path", "")) if st.get("verified_path") else ""
            obs_opt = hearth_mesh.observation_from_alert(
                st["rule"],
                f"synthetic card (PID {st['pid']})",
                pid=int(st["pid"]),
                start_ns=int(st["start"]),
                lineage_id=int(st["lineage"]),
                benign_role=role,
                ts_ns=int(st["ts"]),
            )
            v = eng.ingest(obs_opt) if obs_opt is not None else hmr.MeshVerdict(skipped_fastpath=True, learning_frozen=eng.learning_frozen)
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

use hearth_fusion::mesh::{
    BenignRole, EdgeKind, MeshEngine, MeshMode, MeshObservation, MeshPower, Plane, Tactic,
};
use hearth_fusion::Card;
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
    #[serde(default)]
    rule: String,
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    start: u64,
    #[serde(default)]
    ts: u64,
    #[serde(default)]
    lineage: u64,
    #[serde(default)]
    score: f32,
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

fn role_to_str(r: BenignRole) -> &'static str {
    match r {
        BenignRole::None => "",
        BenignRole::Build => "build",
        BenignRole::Browser => "browser",
        BenignRole::Backup => "backup",
        BenignRole::Pkg => "pkg",
        BenignRole::Gaming => "gaming",
        BenignRole::Ide => "ide",
        BenignRole::Server => "server",
        BenignRole::PwdMgr => "pwdmgr",
        BenignRole::Container => "container",
        BenignRole::Esys => "esys",
    }
}

fn static_card_rule(s: &str) -> &'static str {
    match s {
        "sensor.telemetry_loss" => "sensor.telemetry_loss",
        "protect.self_defense" => "protect.self_defense",
        "protect.rogue_bpf" => "protect.rogue_bpf",
        "sensor.memory_execution" => "sensor.memory_execution",
        "sensor.credential_egress" => "sensor.credential_egress",
        "sensor.credential_local_dns" => "sensor.credential_local_dns",
        "sensor.document_burst" => "sensor.document_burst",
        "sensor.persistence_write" => "sensor.persistence_write",
        "sensor.process_interference" => "sensor.process_interference",
        "sensor.kernel_activity" => "sensor.kernel_activity",
        "fw.feed" => "fw.feed",
        "fw.uncategorized" => "fw.uncategorized",
        "agent.denied" => "agent.denied",
        "fusion.major" => "fusion.major",
        "protect.denied" => "protect.denied",
        "protect.quarantine" => "protect.quarantine",
        "fusion.yara" => "fusion.yara",
        "fusion.sigma" => "fusion.sigma",
        "fusion.eql" => "fusion.eql",
        _ => "unknown.rule",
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
            let v = if st.action == "ingest_card_path" {
                let c = Card {
                    uid: st.uid,
                    pid: st.pid,
                    start: st.start,
                    ts: st.ts,
                    lineage: st.lineage,
                    rule: static_card_rule(&st.rule),
                    score: st.score,
                    ..Card::default()
                };
                let vp = if st.verified_path.is_empty() {
                    None
                } else {
                    Some(st.verified_path.as_str())
                };
                eng.ingest_fusion_card_with_path(&c, vp)
            } else {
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
                eng.ingest(&obs)
            };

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
        if let (Some(sidx), Some(cnt)) = (
            pr.extra_spec.get("check_pigeonhole_start_idx").and_then(|v| v.as_u64()),
            pr.extra_spec.get("check_pigeonhole_count").and_then(|v| v.as_u64()),
        ) {
            let s = sidx as usize;
            let c = cnt as usize;
            let hits = step_levels.get(s..s + c).unwrap_or(&[]).iter().filter(|&&lv| lv >= 4).count();
            extra.insert("pigeonhole_latched_pid_hits".to_owned(), serde_json::json!(hits));
        }

        if let Some(paths) = pr.extra_spec.get("check_verified_paths").and_then(|v| v.as_array()) {
            let mut map = BTreeMap::new();
            for pv in paths {
                if let Some(ps) = pv.as_str() {
                    map.insert(ps.to_owned(), role_to_str(BenignRole::from_verified_path(ps)));
                }
            }
            extra.insert("verified_path_roles".to_owned(), serde_json::json!(map));
        }

        if pr.extra_spec.get("check_sync_learning_wipes_hard_integrity").and_then(|v| v.as_bool()).unwrap_or(false) {
            let before = eng.learning_frozen();
            // Simulates hearthd service.rs:519 Host::maybe_recover_degraded calling mesh.resume_learning()
            eng.resume_learning();
            let after = eng.learning_frozen();
            extra.insert("frozen_before_resume_learning".to_owned(), serde_json::json!(before));
            extra.insert("frozen_after_resume_learning".to_owned(), serde_json::json!(after));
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
    """Compile and execute the Law 5 Rust driver offline against read-only /repo inside Docker."""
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

    with tempfile.TemporaryDirectory(prefix="rt_law5_rust_") as td:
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
                "mkdir -p /tmp/rt5_drv/src; "
                "cp /repo/HearthAV/core/Cargo.lock /tmp/rt5_drv/Cargo.lock; "
                "cp /opt/driver_main.rs /tmp/rt5_drv/src/main.rs; "
                "cat > /tmp/rt5_drv/Cargo.toml <<'EOF'\n"
                "[package]\n"
                "name = \"rt-law5-driver\"\n"
                "version = \"0.1.0\"\n"
                "edition = \"2021\"\n\n"
                "[dependencies]\n"
                "hearth-fusion = { path = \"/repo/HearthAV/core/crates/hearth-fusion\" }\n"
                "serde = { version = \"1\", features = [\"derive\"] }\n"
                "serde_json = \"1\"\n"
                "EOF\n"
                "cargo build --manifest-path /tmp/rt5_drv/Cargo.toml --offline --quiet; "
                "exec /tmp/target/debug/rt-law5-driver"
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


def check_parity(py_out: dict[str, Any], rs_out: dict[str, Any], probe: dict[str, Any]) -> tuple[bool, list[str]]:
    """Strict Python <-> Rust outcome comparison across all shared fields and tags."""
    diffs: list[str] = []
    if "verified_path_roles" in py_out["extra"] and "verified_path_roles" in rs_out["extra"]:
        if py_out["extra"]["verified_path_roles"] != rs_out["extra"]["verified_path_roles"]:
            diffs.append(
                f"verified_path_roles: py={py_out['extra']['verified_path_roles']} != rs={rs_out['extra']['verified_path_roles']}"
            )
    is_card_probe = any(st["action"] == "ingest_card_path" for st in probe["steps"])
    for k in (
        "max_level",
        "final_level",
        "final_rule_id",
        "final_active_planes",
        "final_tactic_count",
        "cues_emitted",
        "coalesced_wake_bursts",
        "learning_frozen",
    ):
        if py_out[k] != rs_out[k]:
            diffs.append(f"{k}: py={py_out[k]!r} != rs={rs_out[k]!r}")
    if not is_card_probe and abs(float(py_out["final_log_e"]) - float(rs_out["final_log_e"])) > 1e-2:
        diffs.append(f"final_log_e: py={py_out['final_log_e']} != rs={rs_out['final_log_e']}")
    if py_out["emitted_cue_counts"] != rs_out["emitted_cue_counts"]:
        diffs.append(f"emitted_cue_counts: py={py_out['emitted_cue_counts']} != rs={rs_out['emitted_cue_counts']}")
    for tag, py_t in py_out["tagged"].items():
        rs_t = rs_out["tagged"].get(tag, {})
        for tk in ("response_level", "rule_id", "active_planes", "tactic_count", "cues", "learning_frozen"):
            if py_t.get(tk) != rs_t.get(tk):
                diffs.append(f"tag[{tag}].{tk}: py={py_t.get(tk)!r} != rs={rs_t.get(tk)!r}")
    return len(diffs) == 0, diffs


def evaluate_security(probe: dict[str, Any], py_out: dict[str, Any], rs_out: dict[str, Any], parity_ok: bool, parity_diffs: list[str]) -> tuple[bool, list[str]]:
    """Strict adversarial Law 5 security & invariant assertions."""
    pid = probe["probe_id"]
    fails: list[str] = []

    if pid == "L5_01_CAUSE_RING_FULL_DISABLES_DEDUP_TO_R4":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            fin = out["tagged"]["after_4_untracked_dups"]
            if len(fin["active_planes"]) > 2 or fin["response_level"] >= 3:
                fails.append(
                    f"{lang}: full cause_ring disabled Vovk-Wang dedup for cause_key=519999 (e=3.5) -> "
                    f"R{fin['response_level']} ({fin['rule_id']}, log_e={fin['log_e_total']}, planes={fin['active_planes']})"
                )

    elif pid == "L5_02_MULTI_CAUSE_PREDOM_PHANTOM_PLANE_ROLLBACK":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            p2 = out["tagged"]["after_2cause_moves"]
            if "kernel" in p2["active_planes"] or p2["response_level"] >= 3:
                fails.append(
                    f"{lang}: 2-cause non-dominant move left phantom Kernel plane -> "
                    f"R{p2['response_level']} (log_e={p2['log_e_total']}, planes={p2['active_planes']})"
                )
            p3 = out["tagged"]["after_3cause_moves"]
            if "kernel" in p3["active_planes"] or p3["response_level"] >= 3:
                fails.append(
                    f"{lang}: 3-cause sequential move left phantom Kernel(3.8) ghost -> "
                    f"R{p3['response_level']} (log_e={p3['log_e_total']}, planes={p3['active_planes']})"
                )

    elif pid == "L5_03_F32_VS_F64_CUR_MAX_TIE_AND_DECAY_BOUNDARY_PARITY":
        if not parity_ok:
            fails.append(f"f32_vs_f64_parity_split: {'; '.join(parity_diffs)}")
        for lang, out in (("python", py_out), ("rust", rs_out)):
            tm = out["tagged"]["f32_tie_move"]
            if tm["response_level"] >= 3:
                fails.append(
                    f"{lang}: equal e=5.2 tie move kept stale Recon tactic -> R{tm['response_level']} (tactics={tm['tactic_count']}, log_e={tm['log_e_total']})"
                )

    elif pid == "L5_04_CAUSAL_CYCLE_AND_SPAWN_FAKE_TACTIC_AMPLIFICATION":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            cyc = out["tagged"]["cycle_end"]
            if cyc["response_level"] >= 3:
                fails.append(f"{lang}: A<->B cycle amplified mild events to R{cyc['response_level']}")
            par = out["tagged"]["parent_r2"]
            ch = out["tagged"]["child_spawn_amplified"]
            if ch["response_level"] > par["response_level"] or ch["tactic_count"] > par["tactic_count"]:
                fails.append(
                    f"{lang}: benign e=0.1 Spawn amplified R{par['response_level']} (tactics={par['tactic_count']}, log_e={par['log_e_total']}) parent "
                    f"-> R{ch['response_level']} (tactics={ch['tactic_count']}, log_e={ch['log_e_total']}) child!"
                )

    elif pid == "L5_05_PID_INDEX_LATCH_UNBOUNDED_HEAP_GROWTH":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            hits = int(out["extra"].get("pigeonhole_latched_pid_hits", 0))
            if hits > 256:
                fails.append(
                    f"{lang}: pigeonhole proof: {hits}/300 unattributed PIDs still resolved via pid_index_latch after cold flush (> MAX_PID_INDEX_LATCH=256)!"
                )
        py_len = int(py_out["extra"].get("py_pid_index_latch_len", 0))
        if py_len > 256:
            fails.append(f"python: internal len(_pid_index_latch) == {py_len} > MAX_PID_INDEX_LATCH=256 (unbounded heap leak!)")

    elif pid == "L5_06_PID_INDEX_LATCH_SMALLEST_PID_EVICTION_PARITY_SPLIT":
        if not parity_ok:
            fails.append(f"pid_index_latch_parity_split: {'; '.join(parity_diffs)}")
        for lang, out in (("python", py_out), ("rust", rs_out)):
            fin = out["tagged"]["apt_daemon_unattr_mem"]
            if fin["response_level"] < 3 or len(fin["active_planes"]) < 3:
                fails.append(
                    f"{lang}: latched low-PID APT daemon (pid=120) severed from pid_index_latch -> "
                    f"R{fin['response_level']} (planes={fin['active_planes']}, log_e={fin['log_e_total']})"
                )

    elif pid == "L5_07_PRIORITY_BRIDGE_TIE_BREAK_PARITY_SPLIT":
        if not parity_ok:
            fails.append(f"priority_bridge_tie_break_parity_split: {'; '.join(parity_diffs)}")

    elif pid == "L5_08_MERGE_ENTITY_PHANTOM_TACTIC_AND_DROPPED_CAUSES":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            pt = out["tagged"]["merged_phantom_tactic"]
            if pt["tactic_count"] > 1 or pt["response_level"] >= 3:
                fails.append(
                    f"{lang}: merge_entity_into injected phantom Tactic::Execution -> "
                    f"tactics={pt['tactic_count']}, R{pt['response_level']} (log_e={pt['log_e_total']})"
                )
            dc = out["tagged"]["merged_dropped_cause"]
            if len(dc["active_planes"]) > 2 or dc["response_level"] >= 4:
                fails.append(
                    f"{lang}: merge_entity_into dropped cause_slots -> cause 580102 double-counted to "
                    f"R{dc['response_level']} (planes={dc['active_planes']}, log_e={dc['log_e_total']})"
                )

    elif pid == "L5_09_VERIFIED_PATH_EDGE_CASES_AND_TARGET_FILE_ESYS_SPOOF":
        if not parity_ok:
            fails.append(f"verified_path_parity_split: {'; '.join(parity_diffs)}")
        ex = py_out["extra"]
        if not ex.get("service_rs_has_kind_exec_guard", False):
            fails.append(
                f"rust hearthd service.rs:{ex.get('service_rs_package_path_line')}: pipeline.package_path(ev.ts, ev.dev, ev.ino) lacks ev.kind == Kind::Exec guard -> target file grants malware E_sys!"
            )
        rs_fin = rs_out["tagged"]["post_spoof_3plane_apt"]
        if rs_fin["response_level"] <= 2 or rs_fin["rule_id"] == "mesh.esys_advisory_only":
            fails.append(
                f"rust ingest_fusion_card_with_path: target-file '/usr/sbin/hearthd' on protect.denied permanently latched E_sys -> 3-plane APT capped at R{rs_fin['response_level']} ({rs_fin['rule_id']})"
            )
        if ex.get("dispatch_target_spoof_final_level", 0) <= 2 or not ex.get("dispatch_target_spoof_corroborated", False):
            fails.append(
                f"python dispatch_monitor_signal: target-file subject '/usr/lib/hearthav/monitor.py' permanently latched E_sys on PID 59100 -> R{ex.get('dispatch_target_spoof_final_level')} ({ex.get('dispatch_target_spoof_final_rule')}, corroborated={ex.get('dispatch_target_spoof_corroborated')})"
            )
        if ex.get("dispatch_bool_pid_true_rule") == "mesh.esys_advisory_only":
            fails.append(
                "python dispatch_monitor_signal: context={'pid': True} passed isinstance(int) as pid=1 -> permanent E_sys cap (mesh.esys_advisory_only)!"
            )

    elif pid == "L5_10_COMPROMISED_BROWSER_JIT_AND_PKG_3PLANE_R3_EVASION":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            dpkg = out["tagged"]["compromised_dpkg_3plane"]
            if dpkg["response_level"] < 3:
                fails.append(
                    f"{lang}: compromised dpkg (obs_has_role=True) across 3 planes Static(4.6)+Kernel(4.8)+Network(5.4) evaded R3 -> R{dpkg['response_level']} (log_e={dpkg['log_e_total']})"
                )
            b_mn = out["tagged"]["compromised_browser_mem_net"]
            if b_mn["response_level"] < 3:
                fails.append(
                    f"{lang}: compromised Firefox JIT Memory(8.0)+Network(6.0) evaded R3 -> R{b_mn['response_level']} (log_e={b_mn['log_e_total']})"
                )
            b_3p = out["tagged"]["compromised_browser_3plane"]
            if b_3p["response_level"] < 3:
                fails.append(
                    f"{lang}: compromised Firefox 3-plane Static(3.8)+Memory(4.2)+Network(3.9) evaded R3 -> R{b_3p['response_level']} (log_e={b_3p['log_e_total']})"
                )
            b_tr = out["tagged"]["compromised_browser_trap"]
            if b_tr["response_level"] < 3:
                fails.append(
                    f"{lang}: compromised Firefox with verified Deception trap failed to hit >= R3 -> R{b_tr['response_level']}"
                )

    elif pid == "L5_11_STALE_PLANE_IS_ACTIVE_BLINDS_MEM_CUE_AND_SPURIOUS_SHADOW":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            mc = out["tagged"]["post_30d_static_mem_cue"]
            if "cue.mem_inspect" not in mc["cues"]:
                fails.append(
                    f"{lang}: 30-day decayed Memory(1.3) left stale event_count=1, permanently blinding cue.mem_inspect on Static(4.5) (cues={mc['cues']})"
                )
            sp = out["tagged"]["post_30d_spurious_shadow"]
            if "cue.immune_pre_shadow" in sp["cues"]:
                fails.append(
                    f"{lang}: 30-day decayed Static(1.3)+Deception(1.3) left stale event_count=1, spuriously firing cue.immune_pre_shadow on Network(8.0)!"
                )

    elif pid == "L5_12_HARD_INTEGRITY_FREEZE_AND_SYNC_RECOVERY_BYPASS":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            a120 = out["tagged"]["after_120s_ingest"]
            if not a120["learning_frozen"]:
                fails.append(f"{lang}: ingest() auto-resumed hard_integrity_frozen after telemetry_loss + 120s!")
        if not py_out["extra"].get("frozen_after_sync_learning_state", True):
            fails.append(
                "python sync_learning_state(paused=False) (monitor.py:1167): unconditionally wiped _hard_integrity_frozen to False after R5 compromise!"
            )
        if not rs_out["extra"].get("frozen_after_resume_learning", True):
            fails.append(
                "rust hearthd maybe_recover_degraded (service.rs:519 -> resume_learning()): unconditionally wipes hard_integrity_frozen to false after R5 compromise!"
            )

    elif pid == "L5_13_U64_MAX_LOSS_FREEZE_PARITY_SPLIT":
        if not parity_ok:
            fails.append(f"u64_max_loss_freeze_parity_split: {'; '.join(parity_diffs)}")
        if not rs_out["tagged"]["after_1us_u64_max"]["learning_frozen"]:
            fails.append(
                "rust: telemetry_loss at u64::MAX-1000 saturated loss_frozen_until_ns to u64::MAX and unfroze learning 1 microsecond later at u64::MAX!"
            )

    elif pid == "L5_14_ISSUED_NONCE_64_WRAPAROUND_AND_BEHAVIOR_CUE_E2E":
        if not parity_ok:
            fails.append(f"nonce_wraparound_parity_split: {'; '.join(parity_diffs)}")
        ex = py_out["extra"]
        if any(ex.get("behavior_invalid_cue_results", {}).values()):
            fails.append(f"behavior.cue_pid accepted invalid input: {ex.get('behavior_invalid_cue_results')}")
        if not ex.get("behavior_expired_pruned", False):
            fails.append("behavior.inspect_mappings failed to prune expired cued_pids entry")
        dropped = int(ex.get("behavior_dropped_cued_count", 0))
        if dropped > 0:
            fails.append(
                f"behavior.inspect_mappings (behavior.py:1167-1171): popped all 5 cued PIDs BEFORE urgent[:batch//2] truncation -> silently dropped {dropped} cued PIDs ({ex.get('behavior_uninspected_cued_pids')})!"
            )

    elif pid == "L5_15_BATTERY_MIXED_STRICT_STORM_WALL_HOLD_AND_FREEZE":
        if not parity_ok:
            fails.append(f"battery_mixed_storm_parity_split: {'; '.join(parity_diffs)}")
        for lang, out in (("python", py_out), ("rust", rs_out)):
            wakes_10m = int(out["coalesced_wake_bursts"])
            # 10 min @ documented 21/min + 12 burst = 222 ceiling (combined normal + emergency buckets reach ~260 = 26/min)
            if wakes_10m > 228:
                fails.append(
                    f"{lang}: combined normal (0.35/s) + independent emergency (0.15/s) Battery buckets emitted {wakes_10m} wake bursts in 10 min ({wakes_10m / 10.0:.1f}/min vs documented 21/min ceiling; cues={out['cues_emitted']})"
                )

    elif pid in (
        "L5_16_UNSEEN_BENIGN_STRICT_LLVM_LTO_AND_FLATPAK_UPGRADE",
        "L5_17_UNSEEN_BENIGN_STRICT_VSCODE_AND_DOCKER_COMPOSE",
        "L5_18_UNSEEN_BENIGN_STRICT_STEAM_PROTON_AND_KEEPASSXC_FIREFOX",
    ):
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["max_level"] >= 3:
                fails.append(
                    f"{lang}: FALSE POSITIVE R{out['max_level']} containment lockout in Strict mode on unseen benign twin! (tags={out['tagged']})"
                )
        if not parity_ok:
            fails.append(f"benign_strict_parity_split: {'; '.join(parity_diffs)}")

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
        parity_ok, parity_diffs = check_parity(py_out, rs_out, pr)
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
        "audit": "HearthMesh v1 (H9) Law 5 Independent Read-Only Red-Team Unseen Generalization Audit (Round 2)",
        "verdict": verdict,
        "total_probes": len(probes),
        "security_passed": passed_count,
        "security_failed": failed_count,
        "parity_matched": parity_pass_count,
        "parity_diverged": parity_fail_count,
        "sha256_disjointness": {
            "prior_corpus_count": disjoint["prior_corpus_count"],
            "prior_law4_count": disjoint["prior_law4_count"],
            "prior_digest_count": disjoint["prior_digest_count"],
            "probe_count": disjoint["probe_count"],
            "unique_probe_digests": disjoint["unique_probe_digests"],
            "overlap_count": disjoint["overlap_count"],
        },
        "probes": probe_records,
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    print(f"=== Law 5 Red-Team Unseen Audit (Round 2, H9) Verdict: {verdict} ===")
    print(f"Probes: {len(probes)} | Defense Held: {passed_count} | Broken (Red-Team Wins): {failed_count}")
    print(f"Rust<->Python Parity: matched={parity_pass_count}, diverged={parity_fail_count}")
    print(
        f"SHA-256 Disjointness: prior={disjoint['prior_digest_count']} "
        f"(corpus={disjoint['prior_corpus_count']} + law4={disjoint['prior_law4_count']}), "
        f"new={disjoint['unique_probe_digests']}, overlap={disjoint['overlap_count']}"
    )
    print()
    for rec in probe_records:
        status = "PASS" if rec["security_passed"] else "FAIL"
        par = "EQ" if rec["parity_match"] else "DIFF"
        print(
            f"[{status}] [{par:4s}] {rec['probe_id']:62s} "
            f"py=R{rec['python_outcome']['max_level']} rs=R{rec['rust_outcome']['max_level']} "
            f"cues(py/rs)={rec['python_outcome']['cues_emitted']}/{rec['rust_outcome']['cues_emitted']} "
            f"wakes(py/rs)={rec['python_outcome']['coalesced_wake_bursts']}/{rec['rust_outcome']['coalesced_wake_bursts']}"
        )
        for fd in rec["failure_details"]:
            print(f"    -> {fd}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
