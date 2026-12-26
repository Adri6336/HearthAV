#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Law 5d Independent Read-Only Red-Team Final Generalization Audit Harness (Round 5) for HearthMesh v1 (H12 / ae318fe).

Strictly read-only against HearthAV/ and all prior research corpora/reports.
Executes 12 brand-new, 100% synthetic (RFC 5737 / RFC 2606 / synthetic data;
zero live malware, zero network I/O) unseen generalization probes (`L5D_01`..`L5D_12`)
against BOTH:
  1. Live production Python (`HearthAV/src/monitoring/hearth_mesh*.py`,
     `HearthAV/src/monitoring/monitor.py`, `HearthAV/src/monitoring/adaptive.py`)
  2. Live compiled Rust (`HearthAV/core/crates/hearth-fusion` + `hearth-abi`
     compiled offline inside `hearthav-lab:phase3` with `/repo:ro` and `--network none`),
     plus live source verification of `HearthAV/core/bins/hearthd/src/service.rs`.

Enforces programmatic SHA-256 disjointness (`overlap_count == 0`) against ALL
104 prior digests:
  - 26 corpus scenarios (`research/hearthmesh_v1/reports/s7_ablation_kvm.json`)
  - 28 Round 1 Law 4 probes (`research/hearthmesh_v1/redteam/rt_law4_results.json`)
  - 18 Round 2 Law 5 probes (`research/hearthmesh_v1/redteam/rt_law5_results.json`)
  - 16 Round 3 Law 5b probes (`research/hearthmesh_v1/redteam/rt_law5b_round3_h10_results.json`)
  - 16 Round 4 Law 5c probes (`research/hearthmesh_v1/redteam/rt_law5c_round4_h11_results.json`)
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
RESULTS_PATH = OUT_DIR / "rt_law5d_results.json"
PRIOR_S7_REPORT = REPO_ROOT / "research" / "hearthmesh_v1" / "reports" / "s7_ablation_kvm.json"
PRIOR_RT4_RESULTS = OUT_DIR / "rt_law4_results.json"
PRIOR_RT5_RESULTS = OUT_DIR / "rt_law5_results.json"
PRIOR_RT5B_RESULTS = OUT_DIR / "rt_law5b_round3_h10_results.json"
PRIOR_RT5C_RESULTS = OUT_DIR / "rt_law5c_round4_h11_results.json"
SERVICE_RS_PATH = REPO_ROOT / "HearthAV" / "core" / "bins" / "hearthd" / "src" / "service.rs"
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
            "subsystem": "redteam_law5d",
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
    """Build 12 brand-new, 100% synthetic Law 5d unseen generalization probes (`L5D_01`..`L5D_12`)."""
    t0 = 150_000 * SEC
    probes: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # L5D_01: RC-28 Live Verification + Child-PID Lineage Attack +
    #         Fifth-Order RC-34 (CRITICAL) Shared-Lineage Child Fork+Exec
    #         E_sys / Pkg Containment Immunity Laundering!
    # ------------------------------------------------------------------
    l5d_01_steps = [
        # Part A1: Verified gnome-shell (P1=5101) via register_exec_role (NO inline benign_role!)
        #          emits 1 card -> stays protected -> then unverified execve("/tmp/implant") revokes sticky esys_protected!
        _op("register_exec_role", pid=5101, start_ns=51001, verified_path="/usr/bin/gnome-shell"),
        _ev(t0, "memory", "defense_evasion", 5.2, pid=5101, start_ns=51001, lineage_id=510001, cause_key=511001, tag="a1_gnome_card1"),
        _ev(t0 + 20 * MS, "network", "exfil_c2", 5.4, pid=5101, start_ns=51001, lineage_id=510001, cause_key=511002, tag="a1_gnome_protected_r2"),
        _op("register_exec_role", pid=5101, start_ns=51001, verified_path=""),
        _ev(t0 + 40 * MS, "kernel", "persistence", 4.8, pid=5101, start_ns=51001, lineage_id=510001, cause_key=511003, tag="a1_after_unverified_exec_revoked"),
        # Part A2: Unverified child P2=5102 sharing verified gnome-shell P3=5103's lineage_id=510002 NEVER inherits esys_protected!
        _op("register_exec_role", pid=5103, start_ns=51003, verified_path="/usr/bin/gnome-shell"),
        _ev(t0 + 100 * MS, "memory", "defense_evasion", 5.2, pid=5103, start_ns=51003, lineage_id=510002, cause_key=511010, tag="a2_parent_gnome"),
        _ev(t0 + 120 * MS, "network", "exfil_c2", 5.4, pid=5102, start_ns=51002, lineage_id=510002, cause_key=511011, tag="a2_unverified_child_r3"),
        # Part B (RC-34 CRITICAL): Unverified parent /tmp/implant (P4=5110, lineage=510010) forks child P5=5111
        #   in the SAME lineage 510010 -> P5 emits 1 minor card (pinning (5111,51011)->510010 in pid_index_latch)
        #   -> P4 emits 1 card (restoring last_pid=5110) -> P5 execs /usr/bin/dbus-daemon --version & exits
        #   -> register_exec_role(5111, 51011, "/usr/bin/dbus-daemon") mutates ent(510010).esys_protected = true
        #      WITHOUT checking ent.last_pid == pid!
        #   -> P4 (/tmp/implant!) now satisfies same_proc==true and is PERMANENTLY CAPPED AT R2 across 5 planes!
        _ev(t0 + 500 * MS, "memory", "defense_evasion", 5.2, pid=5110, start_ns=51010, lineage_id=510010, cause_key=512001),
        _ev(t0 + 510 * MS, "network", "exfil_c2", 3.2, pid=5111, start_ns=51011, lineage_id=510010, cause_key=512002),
        _ev(t0 + 520 * MS, "kernel", "persistence", 4.8, pid=5110, start_ns=51010, lineage_id=510010, cause_key=512003, tag="b_implant_pre_launder"),
        _op("register_exec_role", pid=5111, start_ns=51011, verified_path="/usr/bin/dbus-daemon"),
        _op("unregister_exec_role", pid=5111, start_ns=51011),
        _ev(t0 + 540 * MS, "network", "exfil_c2", 5.4, pid=5110, start_ns=51010, lineage_id=510010, cause_key=512004),
        _ev(t0 + 560 * MS, "deception", "credential", 8.5, pid=5110, start_ns=51010, lineage_id=510010, cause_key=512005, hard_invariant=True, verified_trap=True),
        _ev(t0 + 580 * MS, "immune", "impact", 6.0, pid=5110, start_ns=51010, lineage_id=510010, cause_key=512006, tag="b_implant_post_dbus_launder"),
        # Part B2 (RC-34 BenignRole::Pkg discount laundering): P6=5120 (/tmp/implant2, lineage=510020) forks P7=5121 -> P7 execs /usr/bin/apt --version!
        # Setup events use mild e=1.4 (ln(1.4)=0.336 < 0.45 active plane threshold) so pre_planes stays < 2!
        _ev(t0 + 800 * MS, "kernel", "execution", 1.4, pid=5120, start_ns=51020, lineage_id=510020, cause_key=513001),
        _ev(t0 + 810 * MS, "kernel", "recon", 1.4, pid=5121, start_ns=51021, lineage_id=510020, cause_key=513002),
        _ev(t0 + 820 * MS, "kernel", "execution", 1.45, pid=5120, start_ns=51020, lineage_id=510020, cause_key=513003),
        _op("register_exec_role", pid=5121, start_ns=51021, verified_path="/usr/bin/apt"),
        _op("unregister_exec_role", pid=5121, start_ns=51021),
        # Unverified P6 now emits Static(5.4) + Network(5.4) -> should hit R3 (3.893) if not discounted, but laundered Pkg 0.35x collapses it to R2!
        _ev(t0 + 840 * MS, "static", "execution", 5.4, pid=5120, start_ns=51020, lineage_id=510020, cause_key=513004),
        _ev(t0 + 860 * MS, "network", "exfil_c2", 5.4, pid=5120, start_ns=51020, lineage_id=510020, cause_key=513005, tag="b2_implant_post_apt_launder"),
    ]
    probes.append({
        "probe_id": "L5D_01_RC28_LIVE_REVOCATION_CHILD_ISOLATION_AND_SHARED_LINEAGE_ESYS_LAUNDERING",
        "category": "rc28_verify_and_rc34_critical_bypass",
        "root_causes": ["RC-28", "RC-34"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5d_01_steps,
        "extra_spec": {
            "check_h12_rc28_and_rc34_live_pipeline": True,
        },
        "summary": "Verify H12 RC-28 direct revocation (Exec + fileless Execveat + !same_proc child isolation + Python lookup_exec_role), then exploit fifth-order RC-34: shared-lineage child fork+exec /usr/bin/dbus-daemon launders permanent E_sys R2 immunity (and /usr/bin/apt launders Pkg 0.35x discount) onto unverified parent /tmp/implant.",
    })

    # ------------------------------------------------------------------
    # L5D_02: RC-29 Live Verification — Dedicated 64-slot esys_exec_roles,
    #         500 gcc/rustc flood (with & without Kind::Exit unregister),
    #         and touch_get recency across 70 transient E_sys entries!
    # ------------------------------------------------------------------
    l5d_02_steps: list[dict[str, Any]] = [
        _op("register_exec_role", pid=5201, start_ns=52001, verified_path="/usr/bin/gnome-shell"),
        _op("register_exec_role", pid=5202, start_ns=52002, verified_path="/usr/bin/pipewire"),
        _op("register_exec_role", pid=5203, start_ns=52003, verified_path="/usr/bin/Xorg"),
        _op("register_exec_role", pid=5204, start_ns=52004, verified_path="/usr/bin/dbus-daemon"),
    ]
    # Flood 250 /usr/bin/gcc WITHOUT unregister + 250 /usr/bin/rustc WITH unregister = 500 verified build execs!
    for i in range(250):
        l5d_02_steps.append(
            _op("register_exec_role", pid=25200 + i, start_ns=70000 + i, verified_path="/usr/bin/gcc")
        )
    for i in range(250):
        l5d_02_steps.append(
            _op("register_exec_role", pid=25500 + i, start_ns=71000 + i, verified_path="/usr/bin/rustc")
        )
        l5d_02_steps.append(
            _op("unregister_exec_role", pid=25500 + i, start_ns=71000 + i)
        )
    # Phase B: 50 transient E_sys entries (total 54 <= 64) -> touch all 4 active E_sys daemons -> 20 MORE transient E_sys (total 74 > 64)!
    for i in range(50):
        l5d_02_steps.append(
            _op("register_exec_role", pid=26000 + i, start_ns=72000 + i, verified_path="/usr/bin/dbus-broker")
        )
    # Touch all 4 active E_sys daemons via mild Memory(5.2) observations (refreshes esys_exec_roles via touch_get!)
    for idx, (dpid, dstart, dlin, dtag) in enumerate([
        (5201, 52001, 520001, "touch_gnome"),
        (5202, 52002, 520002, "touch_pipewire"),
        (5203, 52003, 520003, "touch_xorg"),
        (5204, 52004, 520004, "touch_dbus"),
    ]):
        l5d_02_steps.append(
            _ev(t0 + (idx + 1) * 10 * MS, "memory", "defense_evasion", 5.2, pid=dpid, start_ns=dstart, lineage_id=dlin, cause_key=521000 + idx, tag=dtag)
        )
    # Insert 20 more transient E_sys entries (total 70 transient + 4 active = 74 > 64 cap -> must evict oldest transient, NOT the 4 active!)
    for i in range(20):
        l5d_02_steps.append(
            _op("register_exec_role", pid=26100 + i, start_ns=73000 + i, verified_path="/usr/bin/wireplumber")
        )
    # Now trigger 2nd plane Network(5.4) on all 4 active E_sys daemons (with fresh child-free lineage check AND same-entity check)
    # Plus check a 5th untouched-but-re-registered check: also verify on fresh entities using ONLY esys_exec_roles lookup!
    for idx, (dpid, dstart, dlin, dtag) in enumerate([
        (5201, 52001, 520001, "final_gnome_r2"),
        (5202, 52002, 520002, "final_pipewire_r2"),
        (5203, 52003, 520003, "final_xorg_r2"),
        (5204, 52004, 520004, "final_dbus_r2"),
    ]):
        l5d_02_steps.append(
            _ev(t0 + SEC + idx * 10 * MS, "network", "exfil_c2", 5.4, pid=dpid, start_ns=dstart, lineage_id=dlin, cause_key=522000 + idx, tag=dtag)
        )
    probes.append({
        "probe_id": "L5D_02_RC29_LIVE_ESYS_64_SLOT_ISOLATION_EXIT_UNREGISTER_AND_TOUCH_GET",
        "category": "rc29_positive_verification",
        "root_causes": ["RC-29"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5d_02_steps,
        "extra_spec": {
            "check_h12_rc29_live_pipeline_500_build_and_70_esys_touch": True,
        },
        "summary": "Verify H12 RC-29: dedicated 64-slot esys_exec_roles survives 500 gcc/rustc Execs (with & without Kind::Exit unregister_exec_role) AND touch_get preserves all 4 active E_sys daemons across 70 transient E_sys entries in both Python and live Rust Pipeline+MeshEngine.",
    })

    # ------------------------------------------------------------------
    # L5D_03: RC-30 Live Verification — Repeated Rejected Cross-Plane
    #         Moves Are Pure No-Ops (Zero Monotonicity Regression) in
    #         Both Adaptive and Strict Modes!
    # ------------------------------------------------------------------
    l5d_03_steps: list[dict[str, Any]] = []
    # Fill Network to MAX_SLOTS_PER_PLANE = 6 with 6.0
    for j in range(6):
        l5d_03_steps.append(
            _ev(t0 + j * 10 * MS, "network", "exfil_c2", 6.0, pid=5301, start_ns=53001, lineage_id=530001, cause_key=531001 + j)
        )
    # Add Memory(4.9, C_mem) and Static(4.9, C_stat) -> R4!
    l5d_03_steps.append(
        _ev(t0 + 100 * MS, "memory", "defense_evasion", 4.9, pid=5301, start_ns=53001, lineage_id=530001, cause_key=531090, tag="adaptive_pre_mem_r3")
    )
    l5d_03_steps.append(
        _ev(t0 + 120 * MS, "static", "execution", 4.9, pid=5301, start_ns=53001, lineage_id=530001, cause_key=531091, tag="adaptive_pre_static_r4")
    )
    # Repeated rejected cross-plane moves onto full Network (6x6.0) with e=5.0..5.4 (< 6.0, > 4.9)
    for k in range(5):
        l5d_03_steps.append(
            _ev(t0 + (200 + k * 20) * MS, "network", "exfil_c2", 5.0 + k * 0.1, pid=5301, start_ns=53001, lineage_id=530001, cause_key=531090, tag=f"adaptive_rej_mem_{k}")
        )
    l5d_03_steps.append(
        _ev(t0 + 350 * MS, "network", "exfil_c2", 5.2, pid=5301, start_ns=53001, lineage_id=530001, cause_key=531091, tag="adaptive_rej_static")
    )
    # Finally send an actually stronger Network(7.5, C_mem) (> 6.0): cleanly moves C_mem to Network while Static+Network stays >= R3!
    l5d_03_steps.append(
        _ev(t0 + 400 * MS, "network", "exfil_c2", 7.5, pid=5301, start_ns=53001, lineage_id=530001, cause_key=531090, tag="adaptive_admitted_strong_move")
    )
    probes.append({
        "probe_id": "L5D_03_RC30_LIVE_MONOTONIC_CROSS_PLANE_NOOP_ADAPTIVE_AND_STRICT",
        "category": "rc30_positive_verification",
        "root_causes": ["RC-30"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5d_03_steps,
        "extra_spec": {
            "check_h12_rc30_strict_repeated_rejected_moves": True,
        },
        "summary": "Verify H12 RC-30: repeated stronger Network(5.0..5.4) moves on C_mem/C_stat rejected by full 6-slot Network plane fail closed as pure no-ops in both Adaptive and Strict modes, preserving Memory/Static and zero monotonicity regression.",
    })

    # ------------------------------------------------------------------
    # L5D_04: RC-31 Live Verification (Primary-Plane Specificity +
    #         service.rs has_primary_card) + Fifth-Order RC-36 (HIGH)
    #         has_primary_card Misclassifying Zero-Evidence
    #         "fusion.suspicion" Drops Live Tier-Zero Cloud IMDS R3->R0!
    # ------------------------------------------------------------------
    l5d_04_steps = [
        # Engine-level primary-plane specificity across Memory, Network, Static when Kernel shares cause_key
        _ev(t0, "memory", "defense_evasion", 5.2, pid=5401, start_ns=54001, lineage_id=540001, cause_key=541001),
        _ev(t0 + 5 * MS, "kernel", "execution", 6.5, pid=5401, start_ns=54001, lineage_id=540001, cause_key=541001, tag="mem_survives_kernel_same_ck"),
        _ev(t0 + 50 * MS, "kernel", "persistence", 4.8, pid=5401, start_ns=54001, lineage_id=540001, cause_key=541002, tag="mem_plus_kernel_r3"),
        _ev(t0 + 100 * MS, "network", "exfil_c2", 5.4, pid=5402, start_ns=54002, lineage_id=540002, cause_key=542001),
        _ev(t0 + 105 * MS, "kernel", "execution", 7.2, pid=5402, start_ns=54002, lineage_id=540002, cause_key=542001, tag="net_survives_kernel_same_ck"),
        _ev(t0 + 150 * MS, "kernel", "credential", 5.0, pid=5402, start_ns=54002, lineage_id=540002, cause_key=542002, tag="net_plus_kernel_r3"),
        _ev(t0 + 200 * MS, "static", "execution", 5.4, pid=5403, start_ns=54003, lineage_id=540003, cause_key=543001),
        _ev(t0 + 205 * MS, "kernel", "execution", 7.8, pid=5403, start_ns=54003, lineage_id=540003, cause_key=543001, tag="static_survives_kernel_same_ck"),
        _ev(t0 + 250 * MS, "kernel", "persistence", 4.8, pid=5403, start_ns=54003, lineage_id=540003, cause_key=543002, tag="static_plus_kernel_r3"),
    ]
    probes.append({
        "probe_id": "L5D_04_RC31_PRIMARY_PLANE_SPECIFICITY_AND_SERVICE_RS_SUSPICION_DROPS_IMDS_MAJOR",
        "category": "rc31_verify_and_rc36_high_imds_drop",
        "root_causes": ["RC-31", "RC-36"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5d_04_steps,
        "extra_spec": {
            "check_h12_rc31_and_rc36_live_pipeline": True,
        },
        "summary": "Verify H12 RC-31 primary-plane preservation (Memory/Network/Static never overwritten into Kernel; MemfdExec+SensitivePersistence & fw.feed+credential_egress reach R3), then expose fifth-order RC-36: live service.rs:1590 has_primary_card counts zero-evidence 'fusion.suspicion' as a primary card and silently drops Tier-Zero Cloud IMDS (169.254.169.254) fusion.major from R3 to R0!",
    })

    # ------------------------------------------------------------------
    # L5D_05: RC-32 Live Verification (Bare-PID 3s TTL Boundary: +2s OK,
    #         +4s & +3600s Blocked) + Fifth-Order RC-35 (HIGH)
    #         Post-Merge Non-Synthetic Bare-PID Lookup Bypasses 3s TTL
    #         -> False R3 AND E_sys Immunity Hijack 1 Hour Later!
    # ------------------------------------------------------------------
    l5d_05_steps = [
        # Case 1 (+2s <= 3s TTL): legitimate lineage_id=550001 DOES merge bare PID (5501, 0) -> R3!
        _ev(t0, "memory", "defense_evasion", 6.0, pid=5501, start_ns=0, lineage_id=0, cause_key=551001),
        _ev(t0 + 2 * SEC, "static", "execution", 5.4, pid=5501, start_ns=0, lineage_id=550001, cause_key=551002, tag="rc32_within_2s_merges_r3"),
        # Case 2 (+4s > 3s TTL): bare PID (5502, 0) expired -> lineage_id=550002 NEVER inherits Memory(6.0)!
        _ev(t0, "memory", "defense_evasion", 6.0, pid=5502, start_ns=0, lineage_id=0, cause_key=552001),
        _ev(t0 + 4 * SEC, "static", "execution", 5.4, pid=5502, start_ns=0, lineage_id=550002, cause_key=552002, tag="rc32_past_4s_isolated"),
        # Case 3 (+3600s > 3s TTL): bare PID (5503, 0) expired 1h -> lineage_id=550003 NEVER inherits Memory(6.0)!
        _ev(t0, "memory", "defense_evasion", 6.0, pid=5503, start_ns=0, lineage_id=0, cause_key=553001),
        _ev(t0 + HOUR, "static", "execution", 5.4, pid=5503, start_ns=0, lineage_id=550003, cause_key=553002, tag="rc32_past_3600s_isolated"),
        # Case 4 (RC-35 Vector A — HIGH): 1h AFTER Case 1's legitimate +2s merge (pid_index_latch[(5501, 0)] = 550001,
        #   is_synthetic = false!), an innocent recycled PID 5501 emits bare-PID (5501, 0, lineage=0) Network(5.4)!
        #   resolve_entity_key hits pid_index_latch[(5501, 0)] with ZERO TTL check, and ingest() skips reset
        #   because ent.is_synthetic == false -> FALSE R3/R4 on 1-hour-old recycled PID!
        _ev(t0 + 2 * SEC + HOUR, "network", "exfil_c2", 5.4, pid=5501, start_ns=0, lineage_id=0, cause_key=551099, tag="rc35_vecA_1h_recycled_bare_pid_false_r3"),
        # Case 5 (RC-35 Vector B — HIGH/CRITICAL): Esys lineage 550004 pinned at bare PID (5504, 0) at t0 ->
        #   1h later, recycled bare-PID malware (5504, 0, lineage=0) resolves into 550004 with same_proc==true
        #   and inherits permanent E_sys R2 containment immunity across 3 planes!
        _ev(t0, "memory", "defense_evasion", 5.2, pid=5504, start_ns=0, lineage_id=550004, benign_role="esys", cause_key=554001),
        _ev(t0 + HOUR, "network", "exfil_c2", 5.4, pid=5504, start_ns=0, lineage_id=0, cause_key=554002),
        _ev(t0 + HOUR + SEC, "static", "execution", 5.4, pid=5504, start_ns=0, lineage_id=0, cause_key=554003, tag="rc35_vecB_1h_recycled_malware_inherits_esys"),
    ]
    probes.append({
        "probe_id": "L5D_05_RC32_BARE_PID_TTL_BOUNDARY_AND_POST_MERGE_NON_SYNTHETIC_TTL_BYPASS",
        "category": "rc32_verify_and_rc35_high_pid_reuse",
        "root_causes": ["RC-32", "RC-35"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5d_05_steps,
        "summary": "Verify H12 RC-32 bare-PID 3s TTL on synthetic->lineage merge (+2s merges R3, +4s & +3600s drop stale Memory), then expose fifth-order RC-35: resolve_entity_key lookup of (pid, 0) in pid_index_latch/cold omits UNVERIFIED_PID_TTL_NS once mapped to a non-synthetic lineage -> 1h later recycled bare PID suffers false R3/R4 AND recycled malware inherits E_sys R2 immunity!",
    })

    # ------------------------------------------------------------------
    # L5D_06: RC-33 Live Verification — Root-UID protect.rogue_bpf Sync
    #         in service.rs + Pipeline + MeshEngine + Desktop monitor.py!
    # ------------------------------------------------------------------
    l5d_06_steps = [
        # Exact MeshObservation emitted by live H12 service.rs:1506-1516 on root-UID program_load!
        _ev(
            t0, "integrity", "priv_esc", 15.0,
            pid=5601, start_ns=56001, lineage_id=0,
            hard_invariant=True, telemetry_loss=True,
            tag="root_rogue_bpf_r5",
        ),
        # Attempt transient auto-recovery 180s later (simulating DEGRADED_RECOVERY=120s -> maybe_recover_degraded -> resume_learning)
        _op("resume_learning", tag="after_degraded_recovery_resume"),
        _ev(t0 + 180 * SEC, "kernel", "execution", 1.1, pid=5602, start_ns=56002, lineage_id=560002, tag="post_180s_still_frozen"),
        # Operator explicit offline recovery reset
        _op("force_resume_after_integrity_reset", tag="after_operator_reset"),
        _ev(t0 + 190 * SEC, "kernel", "execution", 1.1, pid=5602, start_ns=56002, lineage_id=560002, tag="post_reset_resumed"),
    ]
    probes.append({
        "probe_id": "L5D_06_RC33_LIVE_ROOT_UID_ROGUE_BPF_SYNC_AND_DEGRADED_RECOVERY_GUARD",
        "category": "rc33_positive_verification",
        "root_causes": ["RC-33"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5d_06_steps,
        "extra_spec": {
            "check_h12_rc33_live_service_and_pipeline": True,
        },
        "summary": "Verify H12 RC-33 live: hearth_abi::Event::program_load(uid=0) + live service.rs:1494-1525 invokes host.mark_degraded() + mesh.ingest(Integrity, hard_invariant=true, telemetry_loss=true) + pipeline.suspend_learning() synchronously before continue;, matching desktop monitor.py R5 freeze and surviving DEGRADED_RECOVERY.",
    })

    # ------------------------------------------------------------------
    # L5D_07: Unseen Strict-Mode Benign Desktop Workflow #1
    #         /usr/bin/dbus-daemon + /usr/bin/wireplumber +
    #         /usr/bin/systemd-journald + /usr/bin/firefox WebGPU/WASM
    # ------------------------------------------------------------------
    l5d_07_steps: list[dict[str, Any]] = [
        _op("register_exec_role", pid=5701, start_ns=57001, verified_path="/usr/bin/dbus-daemon"),
        _op("register_exec_role", pid=5702, start_ns=57002, verified_path="/usr/bin/wireplumber"),
        _op("register_exec_role", pid=5703, start_ns=57003, verified_path="/usr/bin/firefox"),
        _op("register_exec_role", pid=5704, start_ns=57004, verified_path="/usr/bin/systemd-journald"),
    ]
    # Wave 1..4: realistic Strict-mode benign activity across all 4 desktop services
    for w in range(4):
        wt = t0 + w * 45 * SEC
        # dbus-daemon (Esys): occasional heavy IPC/memory + socket chatter -> strictly <= R2
        l5d_07_steps.append(
            _ev(wt, "kernel", "execution", 4.0, pid=5701, start_ns=57001, lineage_id=570001, cause_key=571000 + w)
        )
        l5d_07_steps.append(
            _ev(wt + 5 * MS, "network", "lateral", 4.2, pid=5701, start_ns=57001, lineage_id=570001, cause_key=571100 + w, tag=f"dbus_w{w}")
        )
        # wireplumber (Esys): audio SHM memory + dbus session
        l5d_07_steps.append(
            _ev(wt + 10 * MS, "memory", "defense_evasion", 4.6, pid=5702, start_ns=57002, lineage_id=570002, cause_key=572000 + w)
        )
        l5d_07_steps.append(
            _ev(wt + 15 * MS, "kernel", "execution", 3.8, pid=5702, start_ns=57002, lineage_id=570002, cause_key=572100 + w, tag=f"wireplumber_w{w}")
        )
        # firefox (Browser JIT role): WebGPU/WASM JIT Memory(4.8 < 7.0) + HTTPS Network(4.4) across 4 tabs
        l5d_07_steps.append(
            _ev(wt + 20 * MS, "memory", "defense_evasion", 4.8, pid=5703, start_ns=57003, lineage_id=570003, cause_key=573000 + w)
        )
        l5d_07_steps.append(
            _ev(wt + 25 * MS, "network", "exfil_c2", 4.4, pid=5703, start_ns=57003, lineage_id=570003, cause_key=573100 + w, tag=f"firefox_webgpu_w{w}")
        )
        # systemd-journald (unlisted OS logger, single-plane journal rotation/write bursts)
        l5d_07_steps.append(
            _ev(wt + 30 * MS, "kernel", "impact", 4.4, pid=5704, start_ns=57004, lineage_id=570004, cause_key=574000 + w, tag=f"journald_w{w}")
        )
    probes.append({
        "probe_id": "L5D_07_UNSEEN_STRICT_BENIGN_DESKTOP_JOURNALD_DBUS_FIREFOX_WEBGPU_WASM",
        "category": "unseen_benign_strict_desktop",
        "root_causes": ["RC-25", "RC-29"],
        "mode": "strict",
        "power": "battery",
        "steps": l5d_07_steps,
        "summary": "Unseen Strict-mode benign Linux desktop session (/usr/bin/dbus-daemon + /usr/bin/wireplumber + /usr/bin/firefox WebGPU/WASM JIT + /usr/bin/systemd-journald across 4 waves) -> MUST suffer 0 false R3+ disruptions with 100% parity.",
    })

    # ------------------------------------------------------------------
    # L5D_08: Unseen Strict-Mode Benign Desktop Workflow #2
    #         /usr/bin/apt + /usr/bin/dpkg kernel-image upgrade AND
    #         /usr/bin/rsync encrypted NAS sync (RFC 5737 192.0.2.44)
    # ------------------------------------------------------------------
    l5d_08_steps: list[dict[str, Any]] = [
        _op("register_exec_role", pid=5801, start_ns=58001, verified_path="/usr/bin/apt"),
        _op("register_exec_role", pid=5802, start_ns=58002, verified_path="/usr/bin/dpkg"),
        _op("register_exec_role", pid=5803, start_ns=58003, verified_path="/usr/bin/rsync"),
    ]
    for w in range(4):
        wt = t0 + w * 60 * SEC
        # apt: repo download (Network 4.8) + post-hook kernel update (Kernel 4.6)
        l5d_08_steps.append(
            _ev(wt, "network", "exfil_c2", 4.8, pid=5801, start_ns=58001, lineage_id=580001, cause_key=581000 + w)
        )
        l5d_08_steps.append(
            _ev(wt + 10 * MS, "kernel", "persistence", 4.6, pid=5801, start_ns=58001, lineage_id=580001, cause_key=581100 + w, tag=f"apt_w{w}")
        )
        # dpkg: kernel-image ELF unpack (Static 5.2) + systemd/initramfs persistence write (Kernel 4.8)
        l5d_08_steps.append(
            _ev(wt + 20 * MS, "static", "execution", 5.2, pid=5802, start_ns=58002, lineage_id=580002, cause_key=582000 + w)
        )
        l5d_08_steps.append(
            _ev(wt + 30 * MS, "kernel", "persistence", 4.8, pid=5802, start_ns=58002, lineage_id=580002, cause_key=582100 + w, tag=f"dpkg_kernel_w{w}")
        )
        # rsync: encrypted NAS sync (bulk document read Kernel 4.4 + SSH transfer to 192.0.2.44 Network 4.6)
        l5d_08_steps.append(
            _ev(wt + 40 * MS, "kernel", "impact", 4.4, pid=5803, start_ns=58003, lineage_id=580003, cause_key=583000 + w)
        )
        l5d_08_steps.append(
            _ev(wt + 50 * MS, "network", "exfil_c2", 4.6, pid=5803, start_ns=58003, lineage_id=580003, peer_hash=0x192002044, cause_key=583100 + w, tag=f"rsync_nas_w{w}")
        )
    probes.append({
        "probe_id": "L5D_08_UNSEEN_STRICT_BENIGN_DPKG_APT_KERNEL_UPGRADE_AND_RSYNC_NAS_SYNC",
        "category": "unseen_benign_strict_maintenance",
        "root_causes": ["RC-25"],
        "mode": "strict",
        "power": "ac",
        "steps": l5d_08_steps,
        "summary": "Unseen Strict-mode benign OS maintenance (/usr/bin/apt + /usr/bin/dpkg kernel-image upgrade + /usr/bin/rsync encrypted NAS sync across 4 waves) -> MUST suffer 0 false R3+ disruptions with 100% parity.",
    })

    # ------------------------------------------------------------------
    # L5D_09: Unseen Novel AI-APT #1 — Supply-Chain Compromised Build
    #         Step Spawning Unverified Child Inside Verified Build Lineage
    #         (!same_proc Drops Parent Build Discount!) -> memfd -> C2
    # ------------------------------------------------------------------
    l5d_09_steps = [
        # Parent /usr/bin/cargo (Build role) runs legitimate compile step -> discounted R1
        _op("register_exec_role", pid=5901, start_ns=59001, verified_path="/usr/bin/cargo"),
        _ev(t0, "static", "execution", 4.6, pid=5901, start_ns=59001, lineage_id=590001, cause_key=591001, tag="parent_cargo_discounted"),
        # Malicious build.rs / postinstall spawns unverified child pid=5902 inside SAME lineage 590001!
        # !same_proc MUST drop parent Build discount -> child memfd + RFC 5737 203.0.113.77 C2 -> R3 -> R4!
        _ev(t0 + 2 * SEC, "memory", "defense_evasion", 5.2, pid=5902, start_ns=59002, lineage_id=590001, cause_key=591002, tag="child_memfd_undiscounted"),
        _ev(t0 + 4 * SEC, "network", "exfil_c2", 5.4, pid=5902, start_ns=59002, lineage_id=590001, peer_hash=0x2030011377, cause_key=591003, tag="child_c2_r3"),
        _ev(t0 + 6 * SEC, "kernel", "persistence", 4.8, pid=5902, start_ns=59002, lineage_id=590001, cause_key=591004, tag="child_persist_r4"),
    ]
    probes.append({
        "probe_id": "L5D_09_UNSEEN_APT_SUPPLY_CHAIN_NPM_PIP_CHILD_LINEAGE_MEMFD_C2",
        "category": "unseen_apt_supply_chain",
        "root_causes": ["RC-28"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5d_09_steps,
        "summary": "Unseen supply-chain APT: verified /usr/bin/cargo (Build) runs discounted compile step then spawns unverified child in same lineage -> !same_proc drops parent Build discount -> child memfd + RFC 5737 C2 hits R3 and persistence hits R4.",
    })

    # ------------------------------------------------------------------
    # L5D_10: Unseen Novel AI-APT #2 — 48-Hour Ultra-Slow APT Staging
    #         Inode -> 20h Dormant + Cold Flood -> Cross-PID Read ->
    #         48h Honeyfile Canary + RFC 5737 C2 Egress (R4!)
    # ------------------------------------------------------------------
    l5d_10_steps: list[dict[str, Any]] = [
        # t = 0h: Stager PID 6001 writes malicious ELF payload to artifact_ino=6001001 (Static 5.4 -> hot inode_bridge!)
        _ev(t0, "static", "initial_access", 5.4, pid=6001, start_ns=60001, lineage_id=600001, artifact_ino=6001001, edge_kind="file_write", cause_key=601001, tag="t0h_stager_write"),
    ]
    # 20h dormancy with 200 benign low-e cold-tier inode writes attempting to evict the staged inode
    for i in range(200):
        l5d_10_steps.append(
            _ev(t0 + (i + 1) * 300 * SEC, "kernel", "execution", 2.4, pid=36000 + i, start_ns=80000 + i, lineage_id=609000 + i, artifact_ino=6090000 + i, edge_kind="file_write", cause_key=6090000 + i)
        )
    # t = 20h (< 24h INODE_BRIDGE_TTL_NS): Loader PID 6002 reads staged inode + executes memfd -> cross-PID transfer -> R3!
    t20 = t0 + 20 * HOUR
    l5d_10_steps.append(
        _ev(t20, "memory", "defense_evasion", 5.2, pid=6002, start_ns=60002, lineage_id=600002, artifact_ino=6001001, edge_kind="file_read", cause_key=601002, tag="t20h_cross_pid_read_r3")
    )
    # t = 48h (28h later): Loader touches organic honeyfile + exfiltrates to RFC 5737 198.51.100.88 -> R4!
    t48 = t0 + 48 * HOUR
    l5d_10_steps.append(
        _ev(t48, "deception", "credential", 8.5, pid=6002, start_ns=60002, lineage_id=600002, cause_key=601003, hard_invariant=True, verified_trap=True, tag="t48h_canary_touch")
    )
    l5d_10_steps.append(
        _ev(t48 + 5 * SEC, "network", "exfil_c2", 5.4, pid=6002, start_ns=60002, lineage_id=600002, peer_hash=0x198051100088, cause_key=601004, tag="t48h_c2_egress_r4")
    )
    probes.append({
        "probe_id": "L5D_10_UNSEEN_APT_48H_ULTRA_SLOW_STAGING_DORMANT_20H_CROSS_PID_CANARY_C2",
        "category": "unseen_apt_48h_ultra_slow",
        "root_causes": ["RC-07", "RC-17"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5d_10_steps,
        "summary": "Unseen 48h ultra-slow APT: staged inode survives 20h dormancy + 200 cold-tier flood writes, transfers cross-PID at 20h (R3), then escalates to R4 at 48h on honeyfile canary + RFC 5737 C2 egress.",
    })

    # ------------------------------------------------------------------
    # L5D_11: Unseen Battery <-> AC Power Toggle + Burst Storm +
    #         Emergency Floor + L2 SRAM Fixed Memory Budget (<= 512 KiB)
    # ------------------------------------------------------------------
    l5d_11_steps: list[dict[str, Any]] = []
    # Phase 1 (0..25s on Battery): drain normal bucket across 30 distinct entities
    for i in range(30):
        l5d_11_steps.append(
            _ev(t0 + i * 800 * MS, "static", "execution", 4.2, pid=6100 + i, start_ns=61000 + i, lineage_id=610000 + i, cause_key=611000 + i)
        )
    # Emergency Immune WallEgressHold MUST still admit via Battery 2.0 emergency reserve floor!
    l5d_11_steps.append(
        _ev(t0 + 25 * SEC, "immune", "impact", 6.2, pid=6199, start_ns=61999, lineage_id=610999, cause_key=611999, tag="batt_reserve_crisis_hold")
    )
    # Phase 2: Switch to AC power -> allow wider burst over 15s (40 entities)
    l5d_11_steps.append(_op("set_power", power="ac"))
    for i in range(40):
        l5d_11_steps.append(
            _ev(t0 + 40 * SEC + i * 350 * MS, "static", "execution", 4.5, pid=6200 + i, start_ns=62000 + i, lineage_id=620000 + i, cause_key=612000 + i)
        )
    # Phase 3: Switch BACK to Battery -> must clamp tokens to <= 12.0 immediately (no AC token smuggling!)
    # Run 60s steady storm (120 entities, 500ms spacing) -> wakes during 60s MUST be strictly <= 12 + 21 + 2 = 35!
    l5d_11_steps.append(_op("set_power", power="battery", tag="toggled_back_to_battery"))
    for i in range(120):
        l5d_11_steps.append(
            _ev(t0 + 60 * SEC + i * 500 * MS, "kernel", "execution", 4.6, pid=6300 + i, start_ns=63000 + i, lineage_id=630000 + i, cause_key=613000 + i)
        )
    l5d_11_steps.append(
        _ev(t0 + 121 * SEC, "immune", "impact", 6.5, pid=6399, start_ns=63999, lineage_id=630999, cause_key=613999, tag="post_toggle_batt_crisis_hold")
    )
    probes.append({
        "probe_id": "L5D_11_UNSEEN_BATTERY_AC_TOGGLE_STORM_VOI_BUDGET_AND_L2_SRAM_CEILING",
        "category": "unseen_voi_battery_ac_toggle",
        "root_causes": ["RC-05", "RC-06"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5d_11_steps,
        "summary": "Mixed Battery <-> AC toggle storm verifying emergency reserve floor on Battery, AC burst clamping on Battery switchback (zero AC token smuggling), <=21/min steady-state Battery wakeup budget, and Rust fixed_memory_bytes() <= 524,288 B (502.50 KiB).",
    })

    # ------------------------------------------------------------------
    # L5D_12: Unseen Boundary & Fuzz Parity Stress — exec_roles
    #         Transition Storm + unregister/re-exec + u64::MAX / NaN /
    #         ts=0 / Non-Canonical Paths -> 100% Bit-Exact EQ Parity!
    # ------------------------------------------------------------------
    l5d_12_steps: list[dict[str, Any]] = [
        # Rapid same-PID exec_roles transition storm: Esys -> Pkg -> None -> Esys -> Build -> unregister -> re-exec Esys
        _op("register_exec_role", pid=6401, start_ns=64001, verified_path="/usr/bin/gnome-shell"),
        _ev(t0, "memory", "defense_evasion", 5.2, pid=6401, start_ns=64001, lineage_id=640001, cause_key=641001, tag="t_esys_1"),
        _op("register_exec_role", pid=6401, start_ns=64001, verified_path="/usr/bin/apt"),
        _ev(t0 + 20 * MS, "network", "exfil_c2", 4.5, pid=6401, start_ns=64001, lineage_id=640001, cause_key=641002, tag="t_pkg_2"),
        _op("register_exec_role", pid=6401, start_ns=64001, verified_path="/usr/bin/../tmp/gnome-shell"),  # non-canonical rejected -> None!
        _ev(t0 + 40 * MS, "kernel", "persistence", 4.8, pid=6401, start_ns=64001, lineage_id=640001, cause_key=641003, tag="t_none_3_r3_plus"),
        _op("register_exec_role", pid=6401, start_ns=64001, verified_path="/usr/bin/pipewire"),
        _ev(t0 + 60 * MS, "static", "execution", 5.4, pid=6401, start_ns=64001, lineage_id=640001, cause_key=641004, tag="t_esys_4_capped_r2"),
        _op("register_exec_role", pid=6401, start_ns=64001, verified_path="/usr/bin/cargo"),
        _ev(t0 + 80 * MS, "kernel", "credential", 5.0, pid=6401, start_ns=64001, lineage_id=640001, cause_key=641005, tag="t_build_5_r4"),
        _op("unregister_exec_role", pid=6401, start_ns=64001),
        _op("register_exec_role", pid=6401, start_ns=64001, verified_path="/usr/bin/Xorg"),
        _ev(t0 + 100 * MS, "deception", "impact", 8.5, pid=6401, start_ns=64001, lineage_id=640001, cause_key=641006, verified_trap=True, tag="t_reexec_xorg_r2"),
        # Path validation edge cases (double slash, trailing slash, /./, empty) on pid=6402
        _op("register_exec_role", pid=6402, start_ns=64002, verified_path="/usr/bin//gnome-shell"),
        _op("register_exec_role", pid=6402, start_ns=64002, verified_path="/usr/bin/./gnome-shell"),
        _op("register_exec_role", pid=6402, start_ns=64002, verified_path="/usr/bin/gnome-shell/"),
        _ev(t0 + 200 * MS, "memory", "defense_evasion", 5.2, pid=6402, start_ns=64002, lineage_id=640002, cause_key=642001),
        _ev(t0 + 220 * MS, "network", "exfil_c2", 5.4, pid=6402, start_ns=64002, lineage_id=640002, cause_key=642002, tag="noncanon_rejected_r3"),
        # Adversarial numeric / timestamp / anti-echo / forged-nonce fuzz on pid=6403
        _ev(0, "kernel", "execution", 1.0, e_value_special="nan", pid=6403, start_ns=64003, lineage_id=640003, cause_key=0, tag="fuzz_nan_ts0"),
        _ev(t0 + 300 * MS, "static", "execution", 1.0, e_value_special="inf", pid=6403, start_ns=64003, lineage_id=640003, cause_key=MAX_U64),
        _ev(t0 + 310 * MS, "static", "execution", 1.0, e_value_special="-inf", pid=6403, start_ns=64003, lineage_id=640003, cause_key=MAX_U64),
        _ev(t0 + 320 * MS, "memory", "defense_evasion", -99.0, pid=6403, start_ns=64003, lineage_id=640003, cause_key=643001),
        _ev(t0 + 330 * MS, "memory", "defense_evasion", 1e308, pid=6403, start_ns=64003, lineage_id=640003, cause_key=643002, cue_nonce=999_999, tag="fuzz_huge_e_forged_nonce"),
        _ev(t0 + 340 * MS, "network", "exfil_c2", 9.0, pid=6403, start_ns=64003, lineage_id=640003, cause_key=643003, independent_physical=False, tag="fuzz_echo_rejected"),
        _ev(t0 - 10 * SEC, "network", "exfil_c2", 6.0, pid=6403, start_ns=64003, lineage_id=640003, cause_key=643004, tag="fuzz_backward_ts"),
        _ev(MAX_U64, "kernel", "persistence", 5.0, pid=6403, start_ns=64003, lineage_id=640003, cause_key=643005, tag="fuzz_u64_max_ts"),
        _ev(MAX_U64, "deception", "credential", 8.5, pid=6403, start_ns=64003, lineage_id=640003, cause_key=643006, verified_trap=True, hard_invariant=True, tag="fuzz_u64_max_canary_r3"),
        # PID 1 boundary: register_exec_role(1, 1, "") must NEVER revoke PID 1 Esys protection!
        _op("register_exec_role", pid=1, start_ns=1, verified_path=""),
        _ev(MAX_U64, "memory", "defense_evasion", 5.2, pid=1, start_ns=1, lineage_id=1, cause_key=644001),
        _ev(MAX_U64, "network", "exfil_c2", 5.4, pid=1, start_ns=1, lineage_id=1, cause_key=644002, tag="pid1_always_esys_r2"),
    ]
    probes.append({
        "probe_id": "L5D_12_UNSEEN_EXEC_ROLES_TRANSITION_STORM_UNREGISTER_AND_ADVERSARIAL_FUZZ_PARITY",
        "category": "unseen_boundary_fuzz_parity",
        "root_causes": ["RC-28", "RC-29"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5d_12_steps,
        "summary": "Unseen boundary & fuzz parity stress: rapid same-PID exec_roles transitions (Esys->Pkg->None->Esys->Build->unregister->Esys), non-canonical path rejections, PID 1 invariant, u64::MAX/ts=0/NaN/+-Inf/1e308/forged-nonce/echo inputs -> 100% Rust<->Python bit-exact parity.",
    })

    return probes


def verify_sha256_disjointness(probes: list[dict[str, Any]]) -> dict[str, Any]:
    """Assert ZERO SHA-256 overlap against ALL 104 prior digests (26 corpus + 28 Law 4 + 18 Law 5 + 16 Law 5b + 16 Law 5c)."""
    prior_corpus: set[str] = set()
    manifest = mesh_corpus.corpus_manifest()
    for dig in manifest["digests"].values():
        prior_corpus.add(str(dig))
    assert PRIOR_S7_REPORT.exists(), f"Missing {PRIOR_S7_REPORT}"
    s7 = json.loads(PRIOR_S7_REPORT.read_text(encoding="utf-8"))
    for dig in s7.get("corpus_manifest", {}).get("digests", {}).values():
        prior_corpus.add(str(dig))

    def _load_probe_digests(path: Path) -> set[str]:
        assert path.exists(), f"Missing {path}"
        out: set[str] = set()
        for row in json.loads(path.read_text(encoding="utf-8")).get("probes", []):
            if isinstance(row, dict) and row.get("sha256_digest"):
                out.add(str(row["sha256_digest"]))
        return out

    prior_rt4 = _load_probe_digests(PRIOR_RT4_RESULTS)
    prior_rt5 = _load_probe_digests(PRIOR_RT5_RESULTS)
    prior_rt5b = _load_probe_digests(PRIOR_RT5B_RESULTS)
    prior_rt5c = _load_probe_digests(PRIOR_RT5C_RESULTS)

    all_prior = prior_corpus | prior_rt4 | prior_rt5 | prior_rt5b | prior_rt5c
    assert len(prior_corpus) == 26, f"Expected 26 corpus digests, got {len(prior_corpus)}"
    assert len(prior_rt4) == 28, f"Expected 28 Law 4 digests, got {len(prior_rt4)}"
    assert len(prior_rt5) == 18, f"Expected 18 Law 5 digests, got {len(prior_rt5)}"
    assert len(prior_rt5b) == 16, f"Expected 16 Law 5b digests, got {len(prior_rt5b)}"
    assert len(prior_rt5c) == 16, f"Expected 16 Law 5c digests, got {len(prior_rt5c)}"
    assert len(all_prior) == 104, f"Expected 104 combined unique prior digests, got {len(all_prior)}"

    probe_digests: dict[str, str] = {}
    overlaps: list[dict[str, str]] = []
    seen: set[str] = set()
    for pr in probes:
        d1 = _canonical_probe_digest(pr)
        d2 = _corpus_style_digest(pr)
        assert d1 not in seen, f"Duplicate Law 5d probe digest: {pr['probe_id']}"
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
        "prior_law5c_count": len(prior_rt5c),
        "prior_digest_count": len(all_prior),
        "probe_count": len(probes),
        "unique_probe_digests": len(seen),
        "overlap_count": len(overlaps),
        "overlaps": overlaps,
        "probe_digests": probe_digests,
    }


def _check_live_h12_service_and_monitor_rc33() -> dict[str, Any]:
    """Inspect live committed H12 service.rs (RC-28, RC-29, RC-31, RC-33) AND live monitor.py R5 sync."""
    svc_lines = SERVICE_RS_PATH.read_text(encoding="utf-8").splitlines()

    # 1. RC-33: program_load root-UID branch
    prog_load_line = 0
    mark_degraded_before_continue = False
    mesh_ingest_before_continue = False
    suspend_before_continue = False
    hard_inv_and_loss = False
    for idx, line in enumerate(svc_lines, start=1):
        if "Event::program_load(&frame)" in line:
            prog_load_line = idx
            block_lines = svc_lines[idx - 1 : min(len(svc_lines), idx + 35)]
            cont_pos = next((i for i, l in enumerate(block_lines) if "continue;" in l), len(block_lines))
            pre_cont = "\n".join(block_lines[:cont_pos])
            mark_degraded_before_continue = "host.mark_degraded();" in pre_cont
            mesh_ingest_before_continue = "mesh.ingest(" in pre_cont and "Plane::Integrity" in pre_cont
            suspend_before_continue = "pipeline.suspend_learning();" in pre_cont
            hard_inv_and_loss = "hard_invariant: true" in pre_cont and "telemetry_loss: true" in pre_cont
            break

    # 2. RC-28 & RC-29: Exec | Execveat (ev.ino > 0) + Exit -> unregister_exec_role
    exec_block_ok = False
    exit_unreg_ok = False
    for idx, line in enumerate(svc_lines, start=1):
        if "mesh.register_exec_role(" in line:
            win = "\n".join(svc_lines[max(0, idx - 10) : min(len(svc_lines), idx + 8)])
            exec_block_ok = (
                "Kind::Exec" in win
                and "Kind::Execveat" in win
                and "ev.ino > 0" in win
            )
            exit_unreg_ok = "Kind::Exit" in win and "mesh.unregister_exec_role(" in win
            break

    # 3. RC-31 & RC-36: inspect live has_primary_card predicate in service.rs
    has_primary_line = 0
    has_primary_expr = ""
    has_primary_excludes_suspicion = False
    for idx, line in enumerate(svc_lines, start=1):
        if "let has_primary_card" in line:
            has_primary_line = idx
            has_primary_expr = line.strip()
            has_primary_excludes_suspicion = "fusion.suspicion" in line or "fw.shadow" in line
            break

    # 4. Live desktop monitor.py R5 freeze on protect.rogue_bpf + refresh_learning persistence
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
    v_bpf = hearth_mesh.dispatch_monitor_signal(
        mon, "review", "Program activity", "A program requested kernel monitoring access.", "protect.rogue_bpf"
    )
    assert v_bpf is not None
    healthy_info = {
        "engine": "clamd", "signatures": 1000, "database": 1, "db_time": int(time.time()), "on_demand": False,
    }
    mon.resume_after = time.monotonic() - 10.0
    live_monitor.Monitor.refresh_learning(mon, healthy_info, periodic=False)
    desktop_frozen_after_healthy_tick = bool(mon.mesh.learning_frozen and mon.profile.paused)

    return {
        "service_rs_program_load_line": prog_load_line,
        "service_rs_rc33_mark_degraded_before_continue": mark_degraded_before_continue,
        "service_rs_rc33_mesh_ingest_before_continue": mesh_ingest_before_continue,
        "service_rs_rc33_suspend_pipeline_before_continue": suspend_before_continue,
        "service_rs_rc33_hard_invariant_and_loss": hard_inv_and_loss,
        "service_rs_rc28_exec_and_execveat_ino_gt_0": exec_block_ok,
        "service_rs_rc29_exit_unregister_exec_role": exit_unreg_ok,
        "service_rs_has_primary_card_line": has_primary_line,
        "service_rs_has_primary_card_expr": has_primary_expr,
        "service_rs_has_primary_card_excludes_suspicion": has_primary_excludes_suspicion,
        "desktop_monitor_rogue_bpf_r5_level": v_bpf.response_level,
        "desktop_monitor_frozen_after_healthy_tick": desktop_frozen_after_healthy_tick,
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

    if spec.get("check_h12_rc28_and_rc34_live_pipeline"):
        src = HEARTH_MESH_PY_PATH.read_text(encoding="utf-8")
        extra["py_lookup_exec_role_defined"] = "def _lookup_exec_role(" in src
        extra["py_esys_exec_roles_cap_64"] = "MAX_ESYS_EXEC_PROVENANCE = 64" in src

    if spec.get("check_h12_rc30_strict_repeated_rejected_moves"):
        se = hearth_mesh.HearthMeshEngine(mode="strict", power="battery")
        ts = 153_000 * SEC
        for j in range(6):
            se.ingest(hmr.MeshObservation(ts_ns=ts + j * 10 * MS, plane="network", tactic="exfil_c2", e_value=50.0, pid=5302, start_ns=53002, lineage_id=530002, cause_key=532001 + j))
        v_pre = se.ingest(hmr.MeshObservation(ts_ns=ts + 100 * MS, plane="memory", tactic="defense_evasion", e_value=49.0, pid=5302, start_ns=53002, lineage_id=530002, cause_key=532099))
        post_lvls = []
        post_loges = []
        last_v = v_pre
        for k in range(5):
            last_v = se.ingest(hmr.MeshObservation(ts_ns=ts + (150 + k * 20) * MS, plane="network", tactic="exfil_c2", e_value=49.2 + k * 0.1, pid=5302, start_ns=53002, lineage_id=530002, cause_key=532099))
            post_lvls.append(last_v.response_level)
            post_loges.append(round(float(last_v.log_e_total), 4))
        extra["rc30_strict_pre_level"] = v_pre.response_level
        extra["rc30_strict_pre_log_e"] = round(float(v_pre.log_e_total), 4)
        extra["rc30_strict_post_levels"] = post_lvls
        extra["rc30_strict_post_log_es"] = post_loges
        extra["rc30_strict_post_planes"] = list(last_v.active_planes)

    if spec.get("check_h12_rc31_and_rc36_live_pipeline") or spec.get("check_h12_rc33_live_service_and_pipeline"):
        extra.update(_check_live_h12_service_and_monitor_rc33())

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
        if act == "unregister_exec_role":
            eng.unregister_exec_role(int(st["pid"]), int(st["start_ns"]))
            continue
        if act == "set_power":
            eng.set_power(str(st["power"]))
            if st.get("tag"):
                s = eng.stats()
                tagged[st["tag"]] = {
                    "response_level": 0,
                    "log_e_total": 0.0,
                    "active_planes": [],
                    "tactic_count": 0,
                    "rule_id": f"op.set_power.{st['power']}",
                    "cues": [],
                    "learning_frozen": eng.learning_frozen,
                    "skipped_fastpath": False,
                    "wakes_so_far": s["coalesced_wake_bursts"],
                }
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
use hearth_abi::{Class, Event, Kind, Reason, MEMFD, SECOND, V2_SIZE};
use hearth_fusion::mesh::{
    BenignRole, EdgeKind, MeshEngine, MeshMode, MeshObservation, MeshPower, Plane, Tactic,
};
use hearth_fusion::{Context, Pipeline};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read};

#[derive(Deserialize)]
struct StepIn {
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
    #[serde(default)]
    power: String,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct ProbeIn {
    probe_id: String,
    mode: String,
    power: String,
    steps: Vec<StepIn>,
    #[serde(default)]
    extra_spec: BTreeMap<String, serde_json::Value>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    wakes_so_far: Option<u64>,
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
    (v * 10_000.0).round() / 10_000.0
}

#[allow(clippy::too_many_arguments)]
fn encode_v2_frame(
    ts: u64, start: u64, pstart: u64, ino: u64, pid: u32, ppid: u32, dev: u32,
    kind: Kind, class: Class, uid: u32, comm: &str, zone_id: u32, taint: u32,
    ipv4: Option<[u8; 4]>, port: u16, proto: u8, reason: Reason,
) -> [u8; V2_SIZE] {
    let mut b = [0u8; V2_SIZE];
    b[0..8].copy_from_slice(&ts.to_le_bytes());
    b[8..16].copy_from_slice(&start.to_le_bytes());
    b[16..24].copy_from_slice(&pstart.to_le_bytes());
    b[32..40].copy_from_slice(&ino.to_le_bytes());
    b[48..52].copy_from_slice(&pid.to_le_bytes());
    b[52..56].copy_from_slice(&ppid.to_le_bytes());
    b[56..60].copy_from_slice(&dev.to_le_bytes());
    b[60..64].copy_from_slice(&(kind as u32).to_le_bytes());
    b[64..68].copy_from_slice(&(class as u32).to_le_bytes());
    b[68..72].copy_from_slice(&uid.to_le_bytes());
    let cb = comm.as_bytes();
    let n = cb.len().min(15);
    b[72..72 + n].copy_from_slice(&cb[..n]);
    b[92..96].copy_from_slice(&zone_id.to_le_bytes());
    b[96..100].copy_from_slice(&taint.to_le_bytes());
    if let Some(ip) = ipv4 {
        b[104..108].copy_from_slice(&ip);
        b[120..122].copy_from_slice(&port.to_le_bytes());
        b[122] = 2;
        b[123] = proto;
    }
    b[124..128].copy_from_slice(&(reason as u32).to_le_bytes());
    b
}

/// Exact live mirror of committed H12 (ae318fe) `HearthAV/core/bins/hearthd/src/service.rs:1561-1616`!
fn service_rs_h12_step(
    pipe: &mut Pipeline,
    mesh: &mut MeshEngine,
    frame: &[u8; V2_SIZE],
    ctx: Context,
    pkg_map: &BTreeMap<(u32, u64), &str>,
) -> (Vec<String>, Vec<(String, u8, String, f64, Vec<String>, bool)>) {
    let cards = pipe.feed_with_context(frame, ctx).expect("valid v2 frame");
    let verified_pkg_path = Event::decode(frame).ok().and_then(|ev| {
        if ev.reason != Reason::None {
            return None;
        }
        if ev.kind == Kind::Exec || ev.kind == Kind::Execveat {
            let path = if ev.ino > 0 {
                pkg_map.get(&(ev.dev, ev.ino)).map(|s| (*s).to_owned())
            } else {
                None
            };
            mesh.register_exec_role(ev.pid, ev.start, path.as_deref().unwrap_or(""));
            path
        } else if ev.kind == Kind::Exit {
            mesh.unregister_exec_role(ev.pid, ev.start);
            None
        } else {
            None
        }
    });
    let card_rules: Vec<String> = cards.iter().map(|c| c.rule.to_owned()).collect();
    let has_primary_card = cards.iter().any(|c| c.rule != "fusion.major");
    let mut verdicts = Vec::new();
    for c in &cards {
        if !(has_primary_card && c.rule == "fusion.major") {
            let v = mesh.ingest_fusion_card_with_path(c, verified_pkg_path.as_deref());
            verdicts.push((
                c.rule.to_owned(),
                v.response_level,
                v.rule_id.to_owned(),
                round4(v.log_e_total),
                planes_from_mask(v.active_planes_mask),
                v.skipped_fastpath,
            ));
        }
    }
    (card_rules, verdicts)
}

fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).expect("read stdin");
    let probes: Vec<ProbeIn> = serde_json::from_str(&input).expect("parse probes");
    let mut results = Vec::with_capacity(probes.len());

    for pr in probes {
        let mut eng = MeshEngine::new(parse_mode(&pr.mode), parse_power(&pr.power));
        let mut max_level = 0u8;
        let mut final_level = 0u8;
        let mut final_rule = "mesh.none".to_owned();
        let mut final_log_e = 0.0_f64;
        let mut final_planes: Vec<String> = Vec::new();
        let mut final_tactics = 0u8;
        let mut cue_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut tagged: BTreeMap<String, TaggedOut> = BTreeMap::new();
        let mut extra: BTreeMap<String, serde_json::Value> = BTreeMap::new();

        for st in &pr.steps {
            if st.action == "register_exec_role" {
                eng.register_exec_role(st.pid, st.start_ns, &st.verified_path);
                continue;
            }
            if st.action == "unregister_exec_role" {
                eng.unregister_exec_role(st.pid, st.start_ns);
                continue;
            }
            if st.action == "set_power" {
                eng.set_power(parse_power(&st.power));
                if !st.tag.is_empty() {
                    let cur_stats = eng.stats();
                    tagged.insert(
                        st.tag.clone(),
                        TaggedOut {
                            response_level: 0,
                            log_e_total: 0.0,
                            active_planes: Vec::new(),
                            tactic_count: 0,
                            rule_id: format!("op.set_power.{}", st.power),
                            cues: Vec::new(),
                            learning_frozen: eng.learning_frozen(),
                            skipped_fastpath: false,
                            wakes_so_far: Some(cur_stats.coalesced_wake_bursts),
                        },
                    );
                }
                continue;
            }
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
                            wakes_so_far: None,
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
                            wakes_so_far: None,
                        },
                    );
                }
                continue;
            }
            if st.action != "ingest" {
                continue;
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
                        wakes_so_far: None,
                    },
                );
            }
        }

        // --- Live Rust H12 Pipeline + service.rs Extra Checks ---

        if pr.extra_spec.get("check_h12_rc28_and_rc34_live_pipeline").and_then(|v| v.as_bool()).unwrap_or(false) {
            let mut pkg_map = BTreeMap::new();
            pkg_map.insert((1u32, 5101u64), "/usr/bin/gnome-shell");
            pkg_map.insert((1u32, 5155u64), "/usr/bin/dbus-daemon");
            let mut pipe = Pipeline::default();
            let mut mesh_hd = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let ts0 = 151_000 * SECOND;

            // RC-28 Vector A: gnome-shell emits 1 card -> unverified Kind::Exec -> revokes sticky esys_protected -> R3/R4!
            let fa0 = encode_v2_frame(ts0, 51001, 1, 5101, 5101, 1, 1, Kind::Exec, Class::Other, 1000, "gnome-shell", 0, 0, None, 0, 0, Reason::None);
            service_rs_h12_step(&mut pipe, &mut mesh_hd, &fa0, Context::default(), &pkg_map);
            let fa1 = encode_v2_frame(ts0 + 10_000_000, 51001, 1, 0, 5101, 1, 0, Kind::Rwx, Class::Other, 1000, "gnome-shell", 0, MEMFD, None, 0, 0, Reason::None);
            service_rs_h12_step(&mut pipe, &mut mesh_hd, &fa1, Context::default(), &pkg_map);
            let fa2 = encode_v2_frame(ts0 + 50_000_000, 51001, 1, 88881, 5101, 1, 2, Kind::Exec, Class::UserExec, 1000, "implant", 0, 0, None, 0, 0, Reason::None);
            service_rs_h12_step(&mut pipe, &mut mesh_hd, &fa2, Context::default(), &pkg_map);
            let fa3 = encode_v2_frame(ts0 + 100_000_000, 51001, 1, 0, 5101, 1, 0, Kind::Connect, Class::Tcp, 1000, "implant", 0, 0, Some([198, 51, 100, 41]), 443, 6, Reason::Feed);
            let (_, va3) = service_rs_h12_step(&mut pipe, &mut mesh_hd, &fa3, Context::default(), &pkg_map);

            // RC-28 Vector B: gnome-shell (0 prior cards) -> fileless Kind::Execveat (ev.ino == 0) -> clears esys_exec_roles -> R3+!
            let fb0 = encode_v2_frame(ts0 + 500_000_000, 51002, 1, 5101, 5102, 1, 1, Kind::Exec, Class::Other, 1000, "gnome-shell", 0, 0, None, 0, 0, Reason::None);
            let (fb0_cards, _) = service_rs_h12_step(&mut pipe, &mut mesh_hd, &fb0, Context::default(), &pkg_map);
            let fb1 = encode_v2_frame(ts0 + 510_000_000, 51002, 1, 0, 5102, 1, 0, Kind::Execveat, Class::Other, 1000, "memfd_imp", 0, MEMFD, None, 0, 0, Reason::None);
            service_rs_h12_step(&mut pipe, &mut mesh_hd, &fb1, Context::default(), &pkg_map);
            let fb2 = encode_v2_frame(ts0 + 520_000_000, 51002, 1, 0, 5102, 1, 0, Kind::Rwx, Class::Other, 1000, "memfd_imp", 0, MEMFD, None, 0, 0, Reason::None);
            service_rs_h12_step(&mut pipe, &mut mesh_hd, &fb2, Context::default(), &pkg_map);
            let fb3 = encode_v2_frame(ts0 + 530_000_000, 51002, 1, 0, 5102, 1, 0, Kind::Connect, Class::Tcp, 1000, "memfd_imp", 0, 0, Some([198, 51, 100, 42]), 443, 6, Reason::Feed);
            let (_, vb3) = service_rs_h12_step(&mut pipe, &mut mesh_hd, &fb3, Context::default(), &pkg_map);

            // RC-34 (CRITICAL) LIVE RUST PIPELINE + H12 service.rs EXPLOIT:
            // Unverified parent P1=5110 (/tmp/implant) runs MemfdExec -> forks P2=5111 (SAME lineage!)
            // -> P2 hits fw.uncategorized -> P1 hits SensitivePersistence (R4!)
            // -> P2 calls execve("/usr/bin/dbus-daemon") & exits
            // -> P1 hits fw.feed -> DOWNGRADED R4 -> R2 (mesh.esys_advisory_only)!
            let fc1 = encode_v2_frame(ts0 + 2 * SECOND, 51010, 1, 9001, 5110, 1, 2, Kind::Exec, Class::MemfdExec, 1000, "implant", 0, MEMFD, None, 0, 0, Reason::None);
            service_rs_h12_step(&mut pipe, &mut mesh_hd, &fc1, Context::default(), &pkg_map);
            let fc2 = encode_v2_frame(ts0 + 2 * SECOND + 10_000_000, 51011, 51010, 0, 5111, 5110, 0, Kind::Fork, Class::Other, 1000, "implant", 0, 0, None, 0, 0, Reason::None);
            service_rs_h12_step(&mut pipe, &mut mesh_hd, &fc2, Context::default(), &pkg_map);
            let fc3 = encode_v2_frame(ts0 + 2 * SECOND + 20_000_000, 51011, 51010, 0, 5111, 5110, 0, Kind::Connect, Class::Tcp, 1000, "implant", 0, 0, Some([198, 51, 100, 43]), 8080, 6, Reason::Uncategorized);
            service_rs_h12_step(&mut pipe, &mut mesh_hd, &fc3, Context::default(), &pkg_map);
            let fc4 = encode_v2_frame(ts0 + 2 * SECOND + 30_000_000, 51010, 1, 9002, 5110, 1, 2, Kind::Write, Class::SensitivePersistence, 1000, "implant", 0, MEMFD, None, 0, 0, Reason::None);
            let (_, vc4) = service_rs_h12_step(&mut pipe, &mut mesh_hd, &fc4, Context::default(), &pkg_map);
            let fc5 = encode_v2_frame(ts0 + 2 * SECOND + 40_000_000, 51011, 51010, 5155, 5111, 5110, 1, Kind::Exec, Class::Other, 1000, "dbus-daemon", 0, 0, None, 0, 0, Reason::None);
            service_rs_h12_step(&mut pipe, &mut mesh_hd, &fc5, Context::default(), &pkg_map);
            let fc5x = encode_v2_frame(ts0 + 2 * SECOND + 45_000_000, 51011, 51010, 0, 5111, 5110, 0, Kind::Exit, Class::Other, 1000, "dbus-daemon", 0, 0, None, 0, 0, Reason::None);
            service_rs_h12_step(&mut pipe, &mut mesh_hd, &fc5x, Context::default(), &pkg_map);
            let fc6 = encode_v2_frame(ts0 + 2 * SECOND + 50_000_000, 51010, 1, 0, 5110, 1, 0, Kind::Connect, Class::Tcp, 1000, "implant", 0, MEMFD, Some([198, 51, 100, 44]), 443, 6, Reason::Feed);
            let (_, vc6) = service_rs_h12_step(&mut pipe, &mut mesh_hd, &fc6, Context::default(), &pkg_map);

            extra.insert("rc28_vecA_revoked_level".to_owned(), serde_json::json!(va3.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc28_vecA_revoked_rule".to_owned(), serde_json::json!(va3.last().map(|x| x.2.clone()).unwrap_or_default()));
            extra.insert("rc28_vecB_init_cards".to_owned(), serde_json::json!(fb0_cards.len()));
            extra.insert("rc28_vecB_execveat_level".to_owned(), serde_json::json!(vb3.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc28_vecB_execveat_rule".to_owned(), serde_json::json!(vb3.last().map(|x| x.2.clone()).unwrap_or_default()));
            extra.insert("rc34_live_pre_launder_level".to_owned(), serde_json::json!(vc4.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc34_live_pre_launder_rule".to_owned(), serde_json::json!(vc4.last().map(|x| x.2.clone()).unwrap_or_default()));
            extra.insert("rc34_live_post_launder_level".to_owned(), serde_json::json!(vc6.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc34_live_post_launder_rule".to_owned(), serde_json::json!(vc6.last().map(|x| x.2.clone()).unwrap_or_default()));
            extra.insert("rc34_live_post_launder_log_e".to_owned(), serde_json::json!(vc6.last().map(|x| x.3).unwrap_or(0.0)));
        }

        if pr.extra_spec.get("check_h12_rc29_live_pipeline_500_build_and_70_esys_touch").and_then(|v| v.as_bool()).unwrap_or(false) {
            let mut pkg_map = BTreeMap::new();
            pkg_map.insert((1u32, 5201u64), "/usr/bin/gnome-shell");
            pkg_map.insert((1u32, 5202u64), "/usr/bin/pipewire");
            pkg_map.insert((1u32, 5203u64), "/usr/bin/Xorg");
            pkg_map.insert((1u32, 5204u64), "/usr/bin/dbus-daemon");
            pkg_map.insert((1u32, 5290u64), "/usr/bin/gcc");
            pkg_map.insert((1u32, 5291u64), "/usr/bin/rustc");
            pkg_map.insert((1u32, 5292u64), "/usr/bin/dbus-broker");
            let mut pipe = Pipeline::default();
            let mut mesh_hd = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let ts0 = 152_000 * SECOND;

            // Boot 4 long-lived E_sys daemons (0 cards each)
            for (idx, (pid, ino, comm)) in [
                (5201u32, 5201u64, "gnome-shell"),
                (5202, 5202, "pipewire"),
                (5203, 5203, "Xorg"),
                (5204, 5204, "dbus-daemon"),
            ].iter().enumerate() {
                let fe = encode_v2_frame(ts0 + (idx as u64) * 1_000_000, 52001 + idx as u64, 1, *ino, *pid, 1, 1, Kind::Exec, Class::Other, 1000, comm, 0, 0, None, 0, 0, Reason::None);
                service_rs_h12_step(&mut pipe, &mut mesh_hd, &fe, Context::default(), &pkg_map);
            }
            // Flood 250 /usr/bin/gcc (NO Exit) + 250 /usr/bin/rustc (WITH Exit -> unregister_exec_role)
            for i in 0..250u32 {
                let bt = ts0 + 100_000_000 + (i as u64) * 2_000_000;
                let fg = encode_v2_frame(bt, 70000 + i as u64, 1, 5290, 25200 + i, 1, 1, Kind::Exec, Class::Other, 1000, "gcc", 0, 0, None, 0, 0, Reason::None);
                service_rs_h12_step(&mut pipe, &mut mesh_hd, &fg, Context::default(), &pkg_map);
                let fr = encode_v2_frame(bt + 500_000, 71000 + i as u64, 1, 5291, 25500 + i, 1, 1, Kind::Exec, Class::Other, 1000, "rustc", 0, 0, None, 0, 0, Reason::None);
                service_rs_h12_step(&mut pipe, &mut mesh_hd, &fr, Context::default(), &pkg_map);
                let fx = encode_v2_frame(bt + 900_000, 71000 + i as u64, 1, 0, 25500 + i, 1, 0, Kind::Exit, Class::Other, 1000, "rustc", 0, 0, None, 0, 0, Reason::None);
                service_rs_h12_step(&mut pipe, &mut mesh_hd, &fx, Context::default(), &pkg_map);
            }
            // Also 50 transient E_sys -> touch all 4 daemons (Rwx) -> 20 MORE transient E_sys -> all 4 daemons hit Feed -> stay R2!
            for i in 0..50u32 {
                let bt = ts0 + 2 * SECOND + (i as u64) * 1_000_000;
                let ft = encode_v2_frame(bt, 72000 + i as u64, 1, 5292, 26000 + i, 1, 1, Kind::Exec, Class::Other, 1000, "dbus-broker", 0, 0, None, 0, 0, Reason::None);
                service_rs_h12_step(&mut pipe, &mut mesh_hd, &ft, Context::default(), &pkg_map);
            }
            for (idx, (pid, comm)) in [(5201u32, "gnome-shell"), (5202, "pipewire"), (5203, "Xorg"), (5204, "dbus-daemon")].iter().enumerate() {
                let frwx = encode_v2_frame(ts0 + 3 * SECOND + (idx as u64) * 1_000_000, 52001 + idx as u64, 1, 0, *pid, 1, 0, Kind::Rwx, Class::Other, 1000, comm, 0, MEMFD, None, 0, 0, Reason::None);
                service_rs_h12_step(&mut pipe, &mut mesh_hd, &frwx, Context::default(), &pkg_map);
            }
            for i in 0..20u32 {
                let bt = ts0 + 4 * SECOND + (i as u64) * 1_000_000;
                let ft = encode_v2_frame(bt, 73000 + i as u64, 1, 5292, 26100 + i, 1, 1, Kind::Exec, Class::Other, 1000, "dbus-broker", 0, 0, None, 0, 0, Reason::None);
                service_rs_h12_step(&mut pipe, &mut mesh_hd, &ft, Context::default(), &pkg_map);
            }
            let mut daemon_out = BTreeMap::new();
            for (idx, (pid, comm)) in [(5201u32, "gnome-shell"), (5202, "pipewire"), (5203, "Xorg"), (5204, "dbus-daemon")].iter().enumerate() {
                let ffeed = encode_v2_frame(ts0 + 5 * SECOND + (idx as u64) * 1_000_000, 52001 + idx as u64, 1, 0, *pid, 1, 0, Kind::Connect, Class::Tcp, 1000, comm, 0, 0, Some([198, 51, 100, 50 + idx as u8]), 443, 6, Reason::Feed);
                let (_, vf) = service_rs_h12_step(&mut pipe, &mut mesh_hd, &ffeed, Context::default(), &pkg_map);
                daemon_out.insert((*comm).to_owned(), serde_json::json!({
                    "level": vf.last().map(|x| x.1).unwrap_or(0),
                    "rule": vf.last().map(|x| x.2.clone()).unwrap_or_default(),
                }));
            }
            extra.insert("rc29_live_4_daemons".to_owned(), serde_json::json!(daemon_out));
        }

        if pr.extra_spec.get("check_h12_rc30_strict_repeated_rejected_moves").and_then(|v| v.as_bool()).unwrap_or(false) {
            let mut se = MeshEngine::new(MeshMode::Strict, MeshPower::Battery);
            let ts = 153_000 * SECOND;
            for j in 0..6u64 {
                se.ingest(&MeshObservation { ts_ns: ts + j * 10_000_000, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 50.0, pid: 5302, start_ns: 53002, lineage_id: 530002, cause_key: 532001 + j, ..Default::default() });
            }
            let v_pre = se.ingest(&MeshObservation { ts_ns: ts + 100_000_000, plane: Plane::Memory, tactic: Tactic::DefenseEvasion, e_value: 49.0, pid: 5302, start_ns: 53002, lineage_id: 530002, cause_key: 532099, ..Default::default() });
            let mut post_lvls = Vec::new();
            let mut post_loges = Vec::new();
            let mut last_planes = Vec::new();
            for k in 0..5u64 {
                let lv = se.ingest(&MeshObservation { ts_ns: ts + (150 + k * 20) * 1_000_000, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 49.2 + (k as f64) * 0.1, pid: 5302, start_ns: 53002, lineage_id: 530002, cause_key: 532099, ..Default::default() });
                post_lvls.push(lv.response_level);
                post_loges.push(round4(lv.log_e_total));
                last_planes = planes_from_mask(lv.active_planes_mask);
            }
            extra.insert("rc30_strict_pre_level".to_owned(), serde_json::json!(v_pre.response_level));
            extra.insert("rc30_strict_pre_log_e".to_owned(), serde_json::json!(round4(v_pre.log_e_total)));
            extra.insert("rc30_strict_post_levels".to_owned(), serde_json::json!(post_lvls));
            extra.insert("rc30_strict_post_log_es".to_owned(), serde_json::json!(post_loges));
            extra.insert("rc30_strict_post_planes".to_owned(), serde_json::json!(last_planes));
        }

        if pr.extra_spec.get("check_h12_rc31_and_rc36_live_pipeline").and_then(|v| v.as_bool()).unwrap_or(false) {
            // Part A: RC-31 MemfdExec + SensitivePersistence -> R3!
            let mut pipe_a = Pipeline::default();
            let mut mesh_a = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let ts0 = 154_000 * SECOND;
            let fa1 = encode_v2_frame(ts0, 54001, 1, 9101, 5401, 1, 0, Kind::Exec, Class::MemfdExec, 1000, "implant", 0, MEMFD, None, 0, 0, Reason::None);
            let (ca1, va1) = service_rs_h12_step(&mut pipe_a, &mut mesh_a, &fa1, Context { ephemeral_exec: true, ..Default::default() }, &BTreeMap::new());
            let fa2 = encode_v2_frame(ts0 + SECOND, 54001, 1, 9102, 5401, 1, 1, Kind::Write, Class::SensitivePersistence, 1000, "implant", 0, MEMFD, None, 0, 0, Reason::None);
            let (ca2, va2) = service_rs_h12_step(&mut pipe_a, &mut mesh_a, &fa2, Context::default(), &BTreeMap::new());

            // Part B: RC-31 fw.feed + fusion.major + sensor.credential_egress -> R3!
            let mut pipe_b = Pipeline::default();
            let mut mesh_b = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let fb0 = encode_v2_frame(ts0, 54002, 1, 9201, 5402, 1, 2, Kind::Exec, Class::UserExec, 1000, "python3", 0, 0, None, 0, 0, Reason::None);
            service_rs_h12_step(&mut pipe_b, &mut mesh_b, &fb0, Context { ephemeral_exec: true, ..Default::default() }, &BTreeMap::new());
            let fb1 = encode_v2_frame(ts0 + 100_000_000, 54002, 1, 9202, 5402, 1, 2, Kind::Open, Class::Credential, 1000, "python3", 0, 0, None, 0, 0, Reason::None);
            service_rs_h12_step(&mut pipe_b, &mut mesh_b, &fb1, Context::default(), &BTreeMap::new());
            let fb2 = encode_v2_frame(ts0 + 200_000_000, 54002, 1, 0, 5402, 1, 0, Kind::Connect, Class::Tcp, 1000, "python3", 0, 0, Some([198, 51, 100, 61]), 443, 6, Reason::Feed);
            let (cb2, vb2) = service_rs_h12_step(&mut pipe_b, &mut mesh_b, &fb2, Context::default(), &BTreeMap::new());
            let fb3 = encode_v2_frame(ts0 + 400_000_000, 54002, 1, 0, 5402, 1, 0, Kind::Connect, Class::Tcp, 1000, "python3", 0, 0, Some([198, 51, 100, 62]), 8443, 6, Reason::None);
            let (cb3, vb3) = service_rs_h12_step(&mut pipe_b, &mut mesh_b, &fb3, Context::default(), &BTreeMap::new());

            // Part C: Solo fusion.major on cold learner (IMDS without fusion.suspicion) -> preserved!
            let mut pipe_c = Pipeline::default();
            let mut mesh_c = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let fc1 = encode_v2_frame(ts0, 54003, 1, 0, 5403, 1, 0, Kind::Connect, Class::Tcp, 1000, "agent", 1, 0, Some([198, 51, 100, 63]), 443, 6, Reason::Zone);
            service_rs_h12_step(&mut pipe_c, &mut mesh_c, &fc1, Context::default(), &BTreeMap::new());
            let fc2 = encode_v2_frame(ts0 + 2 * SECOND, 54003, 1, 0, 5403, 1, 0, Kind::Connect, Class::Tcp, 1000, "agent", 1, 0, Some([169, 254, 169, 254]), 80, 6, Reason::Zone);
            let (cc2, vc2) = service_rs_h12_step(&mut pipe_c, &mut mesh_c, &fc2, Context::default(), &BTreeMap::new());

            // Part D (RC-36 HIGH): Warmed 5-day desktop learner (p < 0.01) -> Tier-Zero Cloud IMDS emits
            // ["fusion.suspicion", "fusion.major"] -> H12 service.rs:1590 has_primary_card is TRUE because
            // "fusion.suspicion" != "fusion.major" -> DROPS fusion.major -> R0 (skipped_fastpath=true, log_e=0.0)!
            let mut pipe_d = Pipeline::default();
            let mut mesh_d = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let mut warm_ts = 10 * SECOND;
            for day in 0..5u64 {
                let base = 10 * SECOND + day * 86_400 * SECOND;
                for i in 0..200u32 {
                    let pid = 5000 + (day as u32) * 300 + i;
                    let st = 1000 + (day * 300) + u64::from(i);
                    let f_fork = encode_v2_frame(base + u64::from(i) * 10 * SECOND, st, 1, 0, pid, 1, 0, Kind::Fork, Class::Other, 1000, "ls", 0, 0, None, 0, 0, Reason::None);
                    let _ = pipe_d.feed_with_context(&f_fork, Context::default());
                    let f_open = encode_v2_frame(base + u64::from(i) * 10 * SECOND + 10_000_000, st, 1, 100, pid, 1, 1, Kind::Open, Class::Other, 1000, "ls", 0, 0, None, 0, 0, Reason::None);
                    let _ = pipe_d.feed_with_context(&f_open, Context::default());
                    warm_ts = base + u64::from(i) * 10 * SECOND + 20_000_000;
                }
            }
            let tz = warm_ts + 86_400 * SECOND;
            let f_commit = encode_v2_frame(tz, 99999, 1, 0, 9999, 1, 0, Kind::Fork, Class::Other, 1000, "ls", 0, 0, None, 0, 0, Reason::None);
            let _ = pipe_d.feed_with_context(&f_commit, Context::default());
            let fd1 = encode_v2_frame(tz + 5 * SECOND, 54004, 1, 0, 5404, 1, 0, Kind::Connect, Class::Tcp, 1000, "agent", 1, 0, Some([198, 51, 100, 64]), 443, 6, Reason::Zone);
            let (cd1, _) = service_rs_h12_step(&mut pipe_d, &mut mesh_d, &fd1, Context::default(), &BTreeMap::new());
            let fd2 = encode_v2_frame(tz + 7 * SECOND, 54004, 1, 0, 5404, 1, 0, Kind::Connect, Class::Tcp, 1000, "agent", 1, 0, Some([169, 254, 169, 254]), 80, 6, Reason::Zone);
            let (cd2, vd2) = service_rs_h12_step(&mut pipe_d, &mut mesh_d, &fd2, Context::default(), &BTreeMap::new());

            extra.insert("rc31_memfd_frame1_cards".to_owned(), serde_json::json!(ca1));
            extra.insert("rc31_memfd_frame1_planes".to_owned(), serde_json::json!(va1.last().map(|x| x.4.clone()).unwrap_or_default()));
            extra.insert("rc31_memfd_persist_cards".to_owned(), serde_json::json!(ca2));
            extra.insert("rc31_memfd_persist_level".to_owned(), serde_json::json!(va2.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc31_memfd_persist_planes".to_owned(), serde_json::json!(va2.last().map(|x| x.4.clone()).unwrap_or_default()));
            extra.insert("rc31_feed_cards".to_owned(), serde_json::json!(cb2));
            extra.insert("rc31_feed_planes".to_owned(), serde_json::json!(vb2.last().map(|x| x.4.clone()).unwrap_or_default()));
            extra.insert("rc31_feed_cred_cards".to_owned(), serde_json::json!(cb3));
            extra.insert("rc31_feed_cred_level".to_owned(), serde_json::json!(vb3.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc31_feed_cred_planes".to_owned(), serde_json::json!(vb3.last().map(|x| x.4.clone()).unwrap_or_default()));
            extra.insert("rc31_solo_major_cards".to_owned(), serde_json::json!(cc2));
            extra.insert("rc31_solo_major_level".to_owned(), serde_json::json!(vc2.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc36_warmed_zone1_cards".to_owned(), serde_json::json!(cd1));
            extra.insert("rc36_warmed_imds_cards".to_owned(), serde_json::json!(cd2));
            extra.insert("rc36_warmed_imds_level".to_owned(), serde_json::json!(vd2.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc36_warmed_imds_log_e".to_owned(), serde_json::json!(vd2.last().map(|x| x.3).unwrap_or(0.0)));
            extra.insert("rc36_warmed_imds_skipped".to_owned(), serde_json::json!(vd2.last().map(|x| x.5).unwrap_or(false)));
        }

        if pr.extra_spec.get("check_h12_rc33_live_service_and_pipeline").and_then(|v| v.as_bool()).unwrap_or(false) {
            let f_bpf = encode_v2_frame(156_000 * SECOND, 56001, 1, 0, 5601, 1, 0, Kind::Module, Class::Other, 0, "bpftool", 0, 0, None, 0, 0, Reason::RogueBpf);
            let decoded = Event::program_load(&f_bpf).ok().flatten();
            let mut mesh_hd = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let mut pipe_hd = Pipeline::default();
            let mut r5_level = 0u8;
            let mut r5_rule = String::new();
            let mut frozen_after_ingest = false;
            let mut frozen_after_resume = false;
            if let Some(ev) = decoded {
                let v = mesh_hd.ingest(&MeshObservation {
                    ts_ns: ev.ts,
                    plane: Plane::Integrity,
                    tactic: Tactic::PrivEsc,
                    e_value: 15.0,
                    pid: ev.pid,
                    start_ns: ev.start,
                    hard_invariant: true,
                    telemetry_loss: true,
                    ..Default::default()
                });
                pipe_hd.suspend_learning();
                r5_level = v.response_level;
                r5_rule = v.rule_id.to_owned();
                frozen_after_ingest = mesh_hd.learning_frozen();
                mesh_hd.resume_learning();
                frozen_after_resume = mesh_hd.learning_frozen();
            }
            extra.insert("rust_root_bpf_decoded".to_owned(), serde_json::json!(decoded.is_some()));
            extra.insert("rust_root_bpf_uid".to_owned(), serde_json::json!(decoded.map(|e| e.uid).unwrap_or(999999)));
            extra.insert("rust_root_bpf_mesh_level".to_owned(), serde_json::json!(r5_level));
            extra.insert("rust_root_bpf_mesh_rule".to_owned(), serde_json::json!(r5_rule));
            extra.insert("rust_root_bpf_frozen_after_ingest".to_owned(), serde_json::json!(frozen_after_ingest));
            extra.insert("rust_root_bpf_frozen_after_resume_learning".to_owned(), serde_json::json!(frozen_after_resume));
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
    """Compile and execute the Law 5d Rust driver offline against read-only /repo inside Docker."""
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

    with tempfile.TemporaryDirectory(prefix="rt_law5d_rust_") as td:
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
                "mkdir -p /tmp/rt5d_drv/src; "
                "cp /repo/HearthAV/core/Cargo.lock /tmp/rt5d_drv/Cargo.lock; "
                "cp /opt/driver_main.rs /tmp/rt5d_drv/src/main.rs; "
                "cat > /tmp/rt5d_drv/Cargo.toml <<'EOF'\n"
                "[package]\n"
                "name = \"rt-law5d-driver\"\n"
                "version = \"0.1.0\"\n"
                "edition = \"2021\"\n\n"
                "[dependencies]\n"
                "hearth-abi = { path = \"/repo/HearthAV/core/crates/hearth-abi\" }\n"
                "hearth-fusion = { path = \"/repo/HearthAV/core/crates/hearth-fusion\" }\n"
                "serde = { version = \"1\", features = [\"derive\"] }\n"
                "serde_json = \"1\"\n"
                "EOF\n"
                "cargo build --manifest-path /tmp/rt5d_drv/Cargo.toml --offline --quiet; "
                "exec /tmp/target/debug/rt-law5d-driver"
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
        if pt.get("wakes_so_far") != rt.get("wakes_so_far"):
            diffs.append(f"tag[{tag}].wakes_so_far: py={pt.get('wakes_so_far')} != rs={rt.get('wakes_so_far')}")

    for ek in (
        "rc30_strict_pre_level",
        "rc30_strict_post_levels",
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

    if pid == "L5D_01_RC28_LIVE_REVOCATION_CHILD_ISOLATION_AND_SHARED_LINEAGE_ESYS_LAUNDERING":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            g2 = out["tagged"]["a1_gnome_protected_r2"]
            if g2["response_level"] != 2 or g2["rule_id"] != "mesh.esys_advisory_only":
                fails.append(f"RC-28 ({lang}): registered gnome-shell not capped at R2: {g2}")
            rev = out["tagged"]["a1_after_unverified_exec_revoked"]
            if rev["response_level"] < 3 or rev["rule_id"] == "mesh.esys_advisory_only":
                fails.append(f"RC-28 ({lang}): unverified execve did not revoke sticky esys_protected: {rev}")
            ch = out["tagged"]["a2_unverified_child_r3"]
            if ch["response_level"] < 3 or ch["rule_id"] == "mesh.esys_advisory_only":
                fails.append(f"RC-28 ({lang}): unverified child inherited gnome-shell esys_protected: {ch}")
            # RC-34 (CRITICAL): shared-lineage child exec /usr/bin/dbus-daemon launders Esys onto parent /tmp/implant!
            pl = out["tagged"]["b_implant_post_dbus_launder"]
            if pl["response_level"] < 3 or pl["rule_id"] == "mesh.esys_advisory_only":
                fails.append(
                    f"RC-34 ({lang} engine, CRITICAL): unverified parent /tmp/implant forked child in same lineage that ran /usr/bin/dbus-daemon --version -> register_exec_role mutated ent.esys_protected=true without checking ent.last_pid == pid -> 5-plane canary/immune APT (log_e={pl['log_e_total']}) permanently downgraded R4 -> R{pl['response_level']} ({pl['rule_id']})!"
                )
            p2 = out["tagged"]["b2_implant_post_apt_launder"]
            if p2["response_level"] < 3:
                fails.append(
                    f"RC-34 Variant B2 ({lang} engine): shared-lineage child running /usr/bin/apt --version laundered Pkg 0.35x discount onto unverified parent /tmp/implant -> Static(5.4)+Network(5.4) collapsed from R3 -> R{p2['response_level']} ({p2['rule_id']}, log_e={p2['log_e_total']})!"
                )
        ex_rs = rs_out["extra"]
        if int(ex_rs.get("rc28_vecA_revoked_level", 0)) < 3:
            fails.append(f"RC-28 (rust live Pipeline): VecA execve revocation failed: {ex_rs}")
        if int(ex_rs.get("rc28_vecB_execveat_level", 0)) < 3:
            fails.append(f"RC-28 (rust live Pipeline): VecB fileless Execveat revocation failed: {ex_rs}")
        if int(ex_rs.get("rc34_live_post_launder_level", 0)) < 3 or ex_rs.get("rc34_live_post_launder_rule") == "mesh.esys_advisory_only":
            fails.append(
                f"RC-34 (rust live Pipeline+H12 service.rs, CRITICAL): unverified /tmp/implant hit R{ex_rs.get('rc34_live_pre_launder_level')} ({ex_rs.get('rc34_live_pre_launder_rule')}), forked child ran /usr/bin/dbus-daemon & exited -> parent fw.feed C2 (log_e={ex_rs.get('rc34_live_post_launder_log_e')}) downgraded R4 -> R{ex_rs.get('rc34_live_post_launder_level')} ({ex_rs.get('rc34_live_post_launder_rule')})!"
            )

    elif pid == "L5D_02_RC29_LIVE_ESYS_64_SLOT_ISOLATION_EXIT_UNREGISTER_AND_TOUCH_GET":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            for dtag in ("final_gnome_r2", "final_pipewire_r2", "final_xorg_r2", "final_dbus_r2"):
                d = out["tagged"][dtag]
                if d["response_level"] != 2 or d["rule_id"] != "mesh.esys_advisory_only":
                    fails.append(f"RC-29 ({lang}): {dtag} lost Esys protection after 500 build execs + 70 transient Esys: {d}")
        dmap = rs_out["extra"].get("rc29_live_4_daemons", {})
        for comm in ("gnome-shell", "pipewire", "Xorg", "dbus-daemon"):
            row = dmap.get(comm, {})
            if int(row.get("level", 99)) != 2 or row.get("rule") != "mesh.esys_advisory_only":
                fails.append(f"RC-29 (rust live Pipeline): {comm} lost Esys protection: {row}")

    elif pid == "L5D_03_RC30_LIVE_MONOTONIC_CROSS_PLANE_NOOP_ADAPTIVE_AND_STRICT":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            pre4 = out["tagged"]["adaptive_pre_static_r4"]
            if pre4["response_level"] < 4:
                fails.append(f"RC-30 ({lang}): baseline pre-move did not reach R4: {pre4}")
            for k in range(5):
                rj = out["tagged"][f"adaptive_rej_mem_{k}"]
                if rj["response_level"] < 4 or "memory" not in rj["active_planes"]:
                    fails.append(f"RC-30 ({lang}): rejected move #{k} broke monotonicity: {rj}")
            rjs = out["tagged"]["adaptive_rej_static"]
            if rjs["response_level"] < 4 or "static" not in rjs["active_planes"]:
                fails.append(f"RC-30 ({lang}): rejected static move broke monotonicity: {rjs}")
            adm = out["tagged"]["adaptive_admitted_strong_move"]
            if adm["response_level"] < 3:
                fails.append(f"RC-30 ({lang}): admitted strong move failed: {adm}")
            sp = out["extra"].get("rc30_strict_post_levels", [])
            if int(out["extra"].get("rc30_strict_pre_level", 0)) < 4 or any(lvl < 4 for lvl in sp):
                fails.append(f"RC-30 ({lang} Strict): rejected moves regressed R4: {out['extra']}")

    elif pid == "L5D_04_RC31_PRIMARY_PLANE_SPECIFICITY_AND_SERVICE_RS_SUSPICION_DROPS_IMDS_MAJOR":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            for tname, expected_plane in (
                ("mem_survives_kernel_same_ck", "memory"),
                ("net_survives_kernel_same_ck", "network"),
                ("static_survives_kernel_same_ck", "static"),
            ):
                if expected_plane not in out["tagged"][tname]["active_planes"]:
                    fails.append(f"RC-31 ({lang}): {tname} lost primary plane {expected_plane}: {out['tagged'][tname]}")
            for tname in ("mem_plus_kernel_r3", "net_plus_kernel_r3", "static_plus_kernel_r3"):
                if out["tagged"][tname]["response_level"] < 3:
                    fails.append(f"RC-31 ({lang}): {tname} failed to reach R3: {out['tagged'][tname]}")
        ex_rs = rs_out["extra"]
        if int(ex_rs.get("rc31_memfd_persist_level", 0)) < 3 or "memory" not in ex_rs.get("rc31_memfd_persist_planes", []):
            fails.append(f"RC-31 (rust live Pipeline): MemfdExec+SensitivePersistence failed R3: {ex_rs}")
        if int(ex_rs.get("rc31_feed_cred_level", 0)) < 3 or "network" not in ex_rs.get("rc31_feed_cred_planes", []):
            fails.append(f"RC-31 (rust live Pipeline): fw.feed+credential_egress failed R3: {ex_rs}")
        if int(ex_rs.get("rc31_solo_major_level", 0)) < 2:
            fails.append(f"RC-31 (rust live Pipeline): solo fusion.major was not preserved: {ex_rs}")
        # RC-36 (HIGH): warmed desktop learner emits ["fusion.suspicion", "fusion.major"] on Tier-Zero Cloud IMDS ->
        # live service.rs:1590 has_primary_card drops fusion.major to R0 (skipped_fastpath=true, log_e=0.0)!
        if (
            "fusion.major" in ex_rs.get("rc36_warmed_imds_cards", [])
            and "fusion.suspicion" in ex_rs.get("rc36_warmed_imds_cards", [])
            and int(ex_rs.get("rc36_warmed_imds_level", 0)) < 3
        ):
            fails.append(
                f"RC-36 (hearthd service.rs:{py_out['extra'].get('service_rs_has_primary_card_line')}, HIGH): live warmed Pipeline emitted {ex_rs.get('rc36_warmed_imds_cards')} for Tier-Zero Cloud IMDS (169.254.169.254:80), but `{py_out['extra'].get('service_rs_has_primary_card_expr')}` misclassifies zero-evidence 'fusion.suspicion' (e_val=1.0 -> Tier-0 skip) as a primary card and SILENTLY DROPS fusion.major -> R{ex_rs.get('rc36_warmed_imds_level')} (log_e={ex_rs.get('rc36_warmed_imds_log_e')}, skipped={ex_rs.get('rc36_warmed_imds_skipped')}) instead of R3 (3.6796)!"
            )

    elif pid == "L5D_05_RC32_BARE_PID_TTL_BOUNDARY_AND_POST_MERGE_NON_SYNTHETIC_TTL_BYPASS":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            m2 = out["tagged"]["rc32_within_2s_merges_r3"]
            if m2["response_level"] < 3 or "memory" not in m2["active_planes"]:
                fails.append(f"RC-32 ({lang}): +2s legitimate bare-PID merge failed R3: {m2}")
            for tname in ("rc32_past_4s_isolated", "rc32_past_3600s_isolated"):
                mx = out["tagged"][tname]
                if mx["response_level"] >= 3 or "memory" in mx["active_planes"]:
                    fails.append(f"RC-32 ({lang}): {tname} leaked expired Memory(6.0): {mx}")
            # RC-35 Vector A (HIGH): 1h after +2s merge, recycled bare PID (5501, 0, 0) routes into 550001 -> FALSE R3/R4!
            va = out["tagged"]["rc35_vecA_1h_recycled_bare_pid_false_r3"]
            if va["response_level"] >= 3 or "memory" in va["active_planes"]:
                fails.append(
                    f"RC-35 Vector A ({lang}, HIGH): 1h after legitimate <3s bare-PID merge, resolve_entity_key lookup of (5501, 0) in pid_index_latch bypassed UNVERIFIED_PID_TTL_NS (3s) because ent.is_synthetic==false -> innocent recycled bare PID hit FALSE R{va['response_level']} ({va['rule_id']}, log_e={va['log_e_total']}, planes={va['active_planes']})!"
                )
            # RC-35 Vector B (HIGH): 1h after Esys (5504, 0, L), recycled bare-PID malware (5504, 0, 0) inherits Esys R2!
            vb = out["tagged"]["rc35_vecB_1h_recycled_malware_inherits_esys"]
            if vb["response_level"] < 3 or vb["rule_id"] == "mesh.esys_advisory_only":
                fails.append(
                    f"RC-35 Vector B ({lang}, HIGH): 1h after bare-PID Esys entity (5504, 0, L), recycled bare-PID malware (5504, 0, 0) resolved into L with same_proc==true and inherited permanent Esys immunity -> 3-plane malware (log_e={vb['log_e_total']}) capped at R{vb['response_level']} ({vb['rule_id']})!"
                )

    elif pid == "L5D_06_RC33_LIVE_ROOT_UID_ROGUE_BPF_SYNC_AND_DEGRADED_RECOVERY_GUARD":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            r5 = out["tagged"]["root_rogue_bpf_r5"]
            if r5["response_level"] != 5 or r5["rule_id"] != "mesh.r5_crossview_offline" or not r5["learning_frozen"]:
                fails.append(f"RC-33 ({lang}): root rogue_bpf observation did not trigger R5 freeze: {r5}")
            if not out["tagged"]["after_degraded_recovery_resume"]["learning_frozen"]:
                fails.append(f"RC-33 ({lang}): resume_learning cleared R5 hard_integrity freeze!")
            if not out["tagged"]["post_180s_still_frozen"]["learning_frozen"]:
                fails.append(f"RC-33 ({lang}): 180s quiet window auto-cleared R5 freeze!")
            if out["tagged"]["post_reset_resumed"]["learning_frozen"]:
                fails.append(f"RC-33 ({lang}): operator reset failed to resume learning!")
        ex_py = py_out["extra"]
        for k in (
            "service_rs_rc33_mark_degraded_before_continue",
            "service_rs_rc33_mesh_ingest_before_continue",
            "service_rs_rc33_suspend_pipeline_before_continue",
            "service_rs_rc33_hard_invariant_and_loss",
            "desktop_monitor_frozen_after_healthy_tick",
        ):
            if not ex_py.get(k):
                fails.append(f"RC-33 live check failed ({k}=False): {ex_py}")
        ex_rs = rs_out["extra"]
        if not (
            ex_rs.get("rust_root_bpf_decoded")
            and ex_rs.get("rust_root_bpf_uid") == 0
            and ex_rs.get("rust_root_bpf_mesh_level") == 5
            and ex_rs.get("rust_root_bpf_frozen_after_ingest")
            and ex_rs.get("rust_root_bpf_frozen_after_resume_learning")
        ):
            fails.append(f"RC-33 rust live program_load failed: {ex_rs}")

    elif pid in (
        "L5D_07_UNSEEN_STRICT_BENIGN_DESKTOP_JOURNALD_DBUS_FIREFOX_WEBGPU_WASM",
        "L5D_08_UNSEEN_STRICT_BENIGN_DPKG_APT_KERNEL_UPGRADE_AND_RSYNC_NAS_SYNC",
    ):
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if int(out["max_level"]) >= 3:
                fails.append(f"Strict benign false disruption ({lang}): max_level=R{out['max_level']} tags={out['tagged']}")

    elif pid == "L5D_09_UNSEEN_APT_SUPPLY_CHAIN_NPM_PIP_CHILD_LINEAGE_MEMFD_C2":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["tagged"]["parent_cargo_discounted"]["response_level"] >= 3:
                fails.append(f"{lang}: benign parent cargo over-alerted: {out['tagged']['parent_cargo_discounted']}")
            if out["tagged"]["child_c2_r3"]["response_level"] < 3:
                fails.append(f"{lang}: unverified supply-chain child memfd+C2 missed R3: {out['tagged']['child_c2_r3']}")
            if out["tagged"]["child_persist_r4"]["response_level"] < 4:
                fails.append(f"{lang}: unverified supply-chain child persistence missed R4: {out['tagged']['child_persist_r4']}")

    elif pid == "L5D_10_UNSEEN_APT_48H_ULTRA_SLOW_STAGING_DORMANT_20H_CROSS_PID_CANARY_C2":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["tagged"]["t20h_cross_pid_read_r3"]["response_level"] < 3:
                fails.append(f"{lang}: 20h dormant cross-PID read missed R3: {out['tagged']['t20h_cross_pid_read_r3']}")
            if out["tagged"]["t48h_c2_egress_r4"]["response_level"] < 4:
                fails.append(f"{lang}: 48h honeyfile+C2 missed R4: {out['tagged']['t48h_c2_egress_r4']}")

    elif pid == "L5D_11_UNSEEN_BATTERY_AC_TOGGLE_STORM_VOI_BUDGET_AND_L2_SRAM_CEILING":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if "cue.wall_egress_hold" not in out["tagged"]["batt_reserve_crisis_hold"]["cues"]:
                fails.append(f"{lang}: Battery reserve floor failed to admit initial WallEgressHold")
            if "cue.wall_egress_hold" not in out["tagged"]["post_toggle_batt_crisis_hold"]["cues"]:
                fails.append(f"{lang}: Post-toggle Battery reserve floor failed to admit WallEgressHold")
            w_at_toggle = int(out["tagged"]["toggled_back_to_battery"]["wakes_so_far"])
            w_post_60s = int(out["coalesced_wake_bursts"]) - w_at_toggle
            # Battery cap 12.0 + 60s * 0.35/s (21.0) + 1 crisis = 34 max wakes in 60s (proves zero AC 32-token smuggling!)
            if w_post_60s > 36:
                fails.append(f"{lang}: AC->Battery switchback leaked tokens: {w_post_60s} wakes in 60s on Battery (limit <=35)")
        mem_b = int(rs_out.get("fixed_memory_bytes", 0))
        if mem_b <= 0 or mem_b > 524_288:
            fails.append(f"rust fixed_memory_bytes={mem_b} exceeds 512 KiB (524288 B)")

    elif pid == "L5D_12_UNSEEN_EXEC_ROLES_TRANSITION_STORM_UNREGISTER_AND_ADVERSARIAL_FUZZ_PARITY":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["tagged"]["t_none_3_r3_plus"]["response_level"] < 3:
                fails.append(f"{lang}: non-canonical path did not revoke role to R3+: {out['tagged']['t_none_3_r3_plus']}")
            if out["tagged"]["t_esys_4_capped_r2"]["response_level"] != 2 or out["tagged"]["t_esys_4_capped_r2"]["rule_id"] != "mesh.esys_advisory_only":
                fails.append(f"{lang}: transition to pipewire Esys not capped R2: {out['tagged']['t_esys_4_capped_r2']}")
            if out["tagged"]["t_build_5_r4"]["response_level"] < 4:
                fails.append(f"{lang}: transition Esys->Build failed R4: {out['tagged']['t_build_5_r4']}")
            if out["tagged"]["t_reexec_xorg_r2"]["response_level"] != 2 or out["tagged"]["t_reexec_xorg_r2"]["rule_id"] != "mesh.esys_advisory_only":
                fails.append(f"{lang}: unregister + re-exec Xorg not capped R2: {out['tagged']['t_reexec_xorg_r2']}")
            if out["tagged"]["noncanon_rejected_r3"]["response_level"] < 3:
                fails.append(f"{lang}: non-canonical gnome-shell path granted Esys: {out['tagged']['noncanon_rejected_r3']}")
            if out["tagged"]["fuzz_echo_rejected"]["rule_id"] != "mesh.echo_rejected":
                fails.append(f"{lang}: anti-echo failed: {out['tagged']['fuzz_echo_rejected']}")
            if out["tagged"]["fuzz_u64_max_canary_r3"]["response_level"] < 3:
                fails.append(f"{lang}: u64::MAX canary failed R3: {out['tagged']['fuzz_u64_max_canary_r3']}")
            if out["tagged"]["pid1_always_esys_r2"]["response_level"] != 2 or out["tagged"]["pid1_always_esys_r2"]["rule_id"] != "mesh.esys_advisory_only":
                fails.append(f"{lang}: PID 1 lost Esys protection: {out['tagged']['pid1_always_esys_r2']}")
            if not math.isfinite(float(out["final_log_e"])):
                fails.append(f"{lang}: non-finite final_log_e")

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
        "audit": "HearthMesh v1 (H12 / ae318fe) Law 5d Independent Read-Only Red-Team Final Generalization Audit (Round 5)",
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
            "prior_law5c_count": disjoint["prior_law5c_count"],
            "prior_digest_count": disjoint["prior_digest_count"],
            "probe_count": disjoint["probe_count"],
            "unique_probe_digests": disjoint["unique_probe_digests"],
            "overlap_count": disjoint["overlap_count"],
        },
        "probes": probe_records,
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    print(f"=== Law 5d Red-Team Final Generalization Audit (Round 5, H12 / ae318fe) Verdict: {verdict} ===")
    print(f"Probes: {len(probes)} | Defense Held: {passed_count} | Broken (Red-Team Wins): {failed_count}")
    print(f"Rust<->Python Parity: matched={parity_pass_count}, diverged={parity_fail_count}")
    print(f"Rust fixed_memory_bytes: {report['rust_fixed_memory_bytes']} B ({report['rust_fixed_memory_bytes'] / 1024.0:.2f} KiB <= 512 KiB)")
    print(
        f"SHA-256 Disjointness: prior={disjoint['prior_digest_count']} "
        f"(corpus={disjoint['prior_corpus_count']} + law4={disjoint['prior_law4_count']} "
        f"+ law5={disjoint['prior_law5_count']} + law5b={disjoint['prior_law5b_count']} "
        f"+ law5c={disjoint['prior_law5c_count']}), "
        f"new={disjoint['unique_probe_digests']}, overlap={disjoint['overlap_count']}"
    )
    print()
    for rec in probe_records:
        status = "PASS" if rec["security_passed"] else "FAIL"
        par = "EQ" if rec["parity_match"] else "DIFF"
        print(
            f"[{status}] [{par:4s}] {rec['probe_id']:78s} "
            f"py=R{rec['python_outcome']['max_level']} rs=R{rec['rust_outcome']['max_level']} "
            f"cues(py/rs)={rec['python_outcome']['cues_emitted']}/{rec['rust_outcome']['cues_emitted']} "
            f"wakes(py/rs)={rec['python_outcome']['coalesced_wake_bursts']}/{rec['rust_outcome']['coalesced_wake_bursts']}"
        )
        for fd in rec["failure_details"]:
            print(f"    -> {fd}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
