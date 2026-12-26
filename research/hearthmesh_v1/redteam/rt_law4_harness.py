#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Law 4 Independent Read-Only Red-Team Wargame Harness (Round 1) for HearthMesh v1.

Strictly read-only against HearthAV/ and prior research corpora.
Executes 28 brand-new, 100% synthetic (RFC 5737 / RFC 2606 / synthetic canaries)
adversarial, mathematical, parity, battery-DoS, spoofing, integration, privacy,
and unseen benign-twin probes against BOTH:
  1. Live production Python (`HearthAV/src/monitoring/hearth_mesh*.py`,
     `behavior.py`, `HearthAV/src/audit_policy/core_alerts.py`)
  2. Live compiled Rust (`HearthAV/core/crates/hearth-fusion` compiled offline
     inside `hearthav-lab:phase3` with `/repo:ro` and `--network none`).

Enforces programmatic SHA-256 disjointness (overlap == 0) against all prior
Session 7 scenarios in `research/hearthmesh_v1/corpus/mesh_corpus.py` and
`research/hearthmesh_v1/reports/s7_ablation_kvm.json`.
"""

from __future__ import annotations

import sys

# STRICT READ-ONLY GUARD: never write __pycache__/*.pyc into HearthAV/
sys.dont_write_bytecode = True

from collections import OrderedDict
import hashlib
import json
import math
from pathlib import Path
import subprocess
import tempfile
import textwrap
import time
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

import behavior  # type: ignore[import-not-found]
import core_alerts  # type: ignore[import-not-found]
import hearth_mesh  # type: ignore[import-not-found]
import hearth_mesh_rules as hmr  # type: ignore[import-not-found]
import mesh_corpus  # type: ignore[import-not-found]

SEC = 1_000_000_000
MS = 1_000_000
HOUR = 3600 * SEC
DAY = 86_400 * SEC

RT_CANARY = "RT_LAW4_CANARY_TOKEN_7d3a91"
RT_CANARY_PATH = f"/home/testuser/Documents/tax_2026_{RT_CANARY}.pdf"
RT_CANARY_IP = "198.51.100.77"  # RFC 5737 TEST-NET-2
RT_CANARY_DOMAIN = "c2-probe.invalid.example"  # RFC 2606

OUT_DIR = REPO_ROOT / "research" / "hearthmesh_v1" / "redteam"
RESULTS_PATH = OUT_DIR / "rt_law4_results.json"
PRIOR_REPORT_PATH = REPO_ROOT / "research" / "hearthmesh_v1" / "reports" / "s7_ablation_kvm.json"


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


def _card(
    rule: str,
    ts: int,
    *,
    uid: int = 1000,
    pid: int = 0,
    start: int = 0,
    lineage: int = 0,
    score: float = 0.0,
    tag: str = "",
) -> dict[str, Any]:
    return {
        "action": "ingest_card",
        "tag": tag,
        "rule": rule,
        "uid": uid,
        "pid": pid,
        "start": start,
        "ts": ts,
        "lineage": lineage,
        "score": score,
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
    """Also check digest under mesh_corpus.Scenario.digest_sha256() exact schema."""
    events = []
    for st in probe.get("steps", []):
        if st.get("action") != "ingest":
            continue
        ev_val = st.get("e_value", 1.0)
        events.append({
            "ts_ns": st["ts_ns"],
            "plane": st["plane"],
            "subsystem": "redteam",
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
    """Build 28 brand-new, deterministic, 100% synthetic Law 4 Red-Team probes."""
    t0 = 10_000 * SEC
    probes: list[dict[str, Any]] = []

    # RT01: In-place decay_to() compound-exponential erasure via e=1.28 mimicry gadgets
    # Initial Static(4.0)+Memory(4.0) stays at R2 (3.29 < 3.65); without bug, Network(4.5) 10m later hits R3/R4!
    rt01_steps = [
        _ev(t0, "static", "execution", 4.0, pid=31001, start_ns=101, lineage_id=91001, cause_key=910001, tag="init_static"),
        _ev(t0 + 2 * SEC, "memory", "defense_evasion", 4.0, pid=31001, start_ns=101, lineage_id=91001, cause_key=910002, tag="init_mem"),
    ]
    for i in range(400):
        rt01_steps.append(
            _ev(
                t0 + 600 * SEC + i * 10 * MS,
                "kernel",
                "recon",
                1.28,
                pid=31001,
                start_ns=101,
                lineage_id=91001,
                cause_key=910100 + i,
            )
        )
    rt01_steps.append(
        _ev(t0 + 605 * SEC, "network", "exfil_c2", 4.5, pid=31001, start_ns=101, lineage_id=91001, peer_hash=0x9101, cause_key=919999, tag="final_exfil")
    )
    probes.append({
        "probe_id": "RT01_DECAY_COMPOUND_MIMICRY_ERASURE",
        "category": "efuse_bypass",
        "root_causes": ["RC-01"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt01_steps,
        "summary": "400 mild e=1.28 kernel gadgets at t+10m compound-decay Static+Memory via in-place decay_to() without advancing last_ts_ns; full 3-plane APT never reaches R3.",
    })

    # RT02: Zero-e (e=0.1) FileRead edge-kind mimicry compound-decay erasure
    # Initial Static(4.0)+Deception(4.0) stays at R2 (3.29 < 3.65); without bug, Network(4.8) 1h later hits R3/R4!
    rt02_steps = [
        _ev(t0, "static", "execution", 4.0, pid=31002, start_ns=102, lineage_id=91002, cause_key=920001),
        _ev(t0 + 5 * SEC, "deception", "credential", 4.0, pid=31002, start_ns=102, lineage_id=91002, cause_key=920002),
    ]
    for i in range(80):
        rt02_steps.append(
            _ev(
                t0 + HOUR + i * 10 * MS,
                "kernel",
                "recon",
                0.1,
                pid=31002,
                start_ns=102,
                lineage_id=91002,
                edge_kind="file_read",
                artifact_ino=777000 + i,
                cause_key=920100 + i,
            )
        )
    rt02_steps.append(
        _ev(t0 + HOUR + 2 * SEC, "network", "exfil_c2", 4.8, pid=31002, start_ns=102, lineage_id=91002, peer_hash=0x9102, cause_key=929999, tag="final_exfil")
    )
    probes.append({
        "probe_id": "RT02_EDGE_ZERO_E_MIMICRY_ERASURE",
        "category": "efuse_bypass",
        "root_causes": ["RC-01"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt02_steps,
        "summary": "80 purely benign e=0.1 FileRead edges at t+1h bypass Tier-0 fastpath and compound-decay Static+Deception to ~1.0; full 3-plane APT never reaches R3.",
    })

    # RT03: IEEE-754 f32/f64 truncation in Rust cause_ring + event_count<=1 same-cause double counting
    rt03_steps = [
        _ev(t0, "kernel", "impact", 3.6, pid=31003, start_ns=103, lineage_id=91003, cause_key=930001),
        _ev(t0 + 2 * MS, "kernel", "impact", 3.6, pid=31003, start_ns=103, lineage_id=91003, cause_key=930001),
        _ev(t0 + 4 * MS, "immune", "persistence", 3.6, pid=31003, start_ns=103, lineage_id=91003, cause_key=930001),
        _ev(t0 + 6 * MS, "immune", "persistence", 3.6, pid=31003, start_ns=103, lineage_id=91003, cause_key=930001),
        _ev(t0 + 8 * MS, "deception", "credential", 3.6, pid=31003, start_ns=103, lineage_id=91003, cause_key=930001),
        _ev(t0 + 10 * MS, "deception", "credential", 3.6, pid=31003, start_ns=103, lineage_id=91003, cause_key=930001),
        _ev(t0 + 12 * MS, "static", "execution", 3.6, pid=31003, start_ns=103, lineage_id=91003, cause_key=930001, tag="final_dup"),
    ]
    probes.append({
        "probe_id": "RT03_F32_CAUSE_RING_DOUBLE_COUNT_AND_PARITY_SPLIT",
        "category": "efuse_bypass",
        "root_causes": ["RC-04"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt03_steps,
        "summary": "Identical cause_key=930001 and identical e_value=3.6 defeats Rust cause_ring via f32 downward rounding + event_count<=1 bug (Rust=R3 vs Python=R0).",
    })

    # RT04: cause_key ring overflow (12 dummies -> Rust/Python parity split; 17 dummies + 16 dummies -> BOTH escalate single cause to R3!)
    rt04_steps = [
        _ev(t0, "kernel", "execution", 4.2, pid=31004, start_ns=104, lineage_id=91004, cause_key=940001, tag="seed_a"),
    ]
    for i in range(12):
        rt04_steps.append(
            _ev(t0 + (i + 1) * MS, "kernel", "recon", 1.3, pid=31004, start_ns=104, lineage_id=91004, cause_key=940100 + i)
        )
    rt04_steps.append(
        _ev(t0 + 20 * MS, "network", "exfil_c2", 4.2, pid=31004, start_ns=104, lineage_id=91004, peer_hash=0x9401, cause_key=940001, tag="after_12_dummies")
    )
    for i in range(16):
        rt04_steps.append(
            _ev(t0 + (25 + i) * MS, "kernel", "recon", 1.3, pid=31004, start_ns=104, lineage_id=91004, cause_key=940200 + i)
        )
    rt04_steps.append(
        _ev(t0 + 50 * MS, "memory", "defense_evasion", 4.2, pid=31004, start_ns=104, lineage_id=91004, cause_key=940001, tag="after_16_more_mem")
    )
    for i in range(16):
        rt04_steps.append(
            _ev(t0 + (60 + i) * MS, "kernel", "recon", 1.3, pid=31004, start_ns=104, lineage_id=91004, cause_key=940300 + i)
        )
    rt04_steps.append(
        _ev(t0 + 90 * MS, "static", "impact", 4.2, pid=31004, start_ns=104, lineage_id=91004, cause_key=940001, tag="after_16_more_static")
    )
    probes.append({
        "probe_id": "RT04_CAUSE_RING_OVERFLOW_12_VS_16_PARITY",
        "category": "efuse_bypass",
        "root_causes": ["RC-04", "RC-10"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt04_steps,
        "summary": "12 dummy causes evict cause_key in Rust (12-slot ring) but not Python (16-slot dict); flushing 16 dummy causes bypasses dedup in BOTH to R3/R4.",
    })

    # RT05: Monotonic ascending same-cause double-counting when prior plane event_count >= 2 (breaks BOTH Rust & Python)
    rt05_steps = [
        _ev(t0, "kernel", "recon", 1.3, pid=31005, start_ns=105, lineage_id=91005, cause_key=950001),
        _ev(t0 + 1 * MS, "immune", "recon", 1.3, pid=31005, start_ns=105, lineage_id=91005, cause_key=950002),
        _ev(t0 + 2 * MS, "deception", "recon", 1.3, pid=31005, start_ns=105, lineage_id=91005, cause_key=950003),
        # Now ONE single shared root cause 950099 with slightly ascending scores across 3 correlated planes
        _ev(t0 + 10 * MS, "kernel", "impact", 3.5, pid=31005, start_ns=105, lineage_id=91005, cause_key=950099),
        _ev(t0 + 12 * MS, "immune", "persistence", 3.6, pid=31005, start_ns=105, lineage_id=91005, cause_key=950099),
        _ev(t0 + 14 * MS, "deception", "credential", 3.7, pid=31005, start_ns=105, lineage_id=91005, cause_key=950099, tag="final_same_cause"),
    ]
    probes.append({
        "probe_id": "RT05_EVENT_COUNT_GE2_ASCENDING_SAME_CAUSE_DOUBLE_COUNT",
        "category": "efuse_bypass",
        "root_causes": ["RC-04"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt05_steps,
        "summary": "Prior e=1.3 noise sets event_count=2, blocking neutralization on ascending same-cause upgrades and escalating 1 cause to R3 in BOTH Rust and Python.",
    })

    # RT06: Backward clock rewind mints infinite VoI tokens + bypasses 10s per-entity cooldown + 25ms coalescer
    rt06_steps = []
    # Drain initial 12 battery tokens cleanly
    for i in range(12):
        rt06_steps.append(
            _ev(t0 + i * 30 * MS, "kernel", "execution", 4.2, pid=32000 + i, start_ns=200 + i, lineage_id=92000 + i, cause_key=960000 + i)
        )
    # Now attack the EXACT SAME entity (pid=32999, lineage=92999) + alternating backward timestamps (t0+10s, t0+10s-120s)
    base_t = t0 + 10 * SEC
    for i in range(100):
        # Step A: backward skew rewinds last_refill_ns and bypasses last_cue_ts cooldown!
        rt06_steps.append(
            _ev(base_t - 120 * SEC - (i * MS), "kernel", "execution", 4.2, pid=32999, start_ns=299, lineage_id=92999, cause_key=961000 + 2 * i)
        )
        # Step B: forward timestamp refills full 12 tokens in 0ms real time!
        rt06_steps.append(
            _ev(base_t + (i * MS), "kernel", "execution", 4.2, pid=32500 + i, start_ns=500 + i, lineage_id=92500 + i, cause_key=961001 + 2 * i)
        )
    probes.append({
        "probe_id": "RT06_BACKWARD_CLOCK_INFINITE_TOKEN_MINT_AND_COOLDOWN_BYPASS",
        "category": "clock_and_decay",
        "root_causes": ["RC-02"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt06_steps,
        "summary": "Out-of-order backward timestamps rewind last_refill_ns and last_cue_ts, minting infinite tokens and bypassing 10s cooldown on Battery.",
    })

    # RT07: 2ms multi-CPU TSC backward skew silently drops staged-file causal handoff bridge
    rt07_steps = [
        _ev(t0 + 50 * MS, "static", "execution", 4.6, pid=31007, start_ns=107, lineage_id=91007, artifact_ino=970001, edge_kind="file_write", cause_key=970001),
        # Consumer arrives with 2ms multi-CPU TSC skew (48ms < 50ms)
        _ev(t0 + 48 * MS, "kernel", "execution", 3.9, pid=31008, start_ns=108, lineage_id=91008, artifact_ino=970001, edge_kind="file_read", cause_key=970002, tag="skew_read"),
        _ev(t0 + 100 * MS, "memory", "defense_evasion", 4.2, pid=31008, start_ns=108, lineage_id=91008, cause_key=970003, tag="post_skew_mem"),
    ]
    probes.append({
        "probe_id": "RT07_MULTICPU_2MS_SKEW_DROPS_INODE_BRIDGE",
        "category": "clock_and_decay",
        "root_causes": ["RC-02"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt07_steps,
        "summary": "2ms backward cross-CPU timestamp skew causes ts_ns >= src.ts_ns to fail, dropping staged-file Static taint and missing R3.",
    })

    # RT08: u64::MAX boundary + non-decaying tactics_mask inflating score after 30 days
    rt08_steps = [
        _ev(t0, "kernel", "execution", 2.5, pid=31009, start_ns=109, lineage_id=91009, cause_key=980001),
        _ev(t0 + SEC, "kernel", "credential", 2.5, pid=31009, start_ns=109, lineage_id=91009, cause_key=980002),
        _ev(t0 + 2 * SEC, "kernel", "persistence", 2.5, pid=31009, start_ns=109, lineage_id=91009, cause_key=980003),
        _ev(t0 + 3 * SEC, "kernel", "defense_evasion", 2.5, pid=31009, start_ns=109, lineage_id=91009, cause_key=980004),
        # 30 days later: all planes decayed to 1.000000; send two borderline events
        _ev(t0 + 30 * DAY, "kernel", "recon", 2.4, pid=31009, start_ns=109, lineage_id=91009, cause_key=980005),
        _ev(t0 + 30 * DAY + SEC, "network", "exfil_c2", 2.4, pid=31009, start_ns=109, lineage_id=91009, peer_hash=0x9809, cause_key=980006, tag="after_30d"),
        # Also test u64::MAX - 1000 saturation on separate entity
        _ev((1 << 64) - 1001, "kernel", "execution", 4.0, pid=31099, start_ns=199, lineage_id=91099, cause_key=980099, tag="u64_max"),
    ]
    probes.append({
        "probe_id": "RT08_TACTICS_NEVER_DECAY_30D_AND_U64_MAX",
        "category": "clock_and_decay",
        "root_causes": ["RC-12"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt08_steps,
        "summary": "30-day decayed entity permanently retains 4 stale tactics in tactics_mask, inflating borderline 2-plane score from R1 (2.27) to R2 (2.71); also checks u64::MAX.",
    })

    # RT09: critical=true WallEgressHold cue-storm DoS bypassing Battery token bucket completely
    rt09_steps = [
        _ev(
            t0 + i * 26 * MS,
            "immune",
            "impact",
            5.2,
            pid=33000 + i,
            start_ns=300 + i,
            lineage_id=93000 + i,
            cause_key=990000 + i,
        )
        for i in range(1000)
    ]
    probes.append({
        "probe_id": "RT09_CRITICAL_WALL_EGRESS_HOLD_CUE_STORM_DOS",
        "category": "battery_voi_dos",
        "root_causes": ["RC-03"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt09_steps,
        "summary": "1,000 Immune e=5.2 events spaced 26ms apart emit 1,000 uncapped critical WallEgressHold cues & 1,000 wake bursts on Battery (0 clamped).",
    })

    # RT10: telemetry_loss fails to emit initial FreezeLearners (ekey=0), then spams uncapped global FreezeLearners on every future PID
    rt10_steps = [
        _ev(t0, "kernel", "defense_evasion", 1.0, pid=0, start_ns=0, lineage_id=0, telemetry_loss=True, tag="loss_event"),
    ] + [
        _ev(
            t0 + (i + 1) * 26 * MS,
            "kernel",
            "recon",
            1.3,
            pid=34000 + i,
            start_ns=400 + i,
            lineage_id=94000 + i,
            cause_key=1000000 + i,
        )
        for i in range(500)
    ]
    probes.append({
        "probe_id": "RT10_TELEMETRY_LOSS_MISSES_INITIAL_FREEZE_THEN_SPAMS_500_CUES",
        "category": "battery_voi_dos",
        "root_causes": ["RC-03"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt10_steps,
        "summary": "Realistic pid=0 telemetry_loss returns 0 cues (ekey==0), then every subsequent routine e=1.3 PID emits uncapped FreezeLearners (500/500).",
    })

    # RT11: Low-token-cost (0.35) cue sustained wakeup rate = 60/min (3,600/hr) vs documented 21/min ceiling
    rt11_steps = [
        _ev(
            t0 + i * (SEC + MS),
            "intent",
            "initial_access",
            3.6,
            pid=35000 + i,
            start_ns=500 + i,
            lineage_id=95000 + i,
            peer_hash=0xAA0000 + i,
            cause_key=1010000 + i,
        )
        for i in range(120)
    ]
    probes.append({
        "probe_id": "RT11_LOW_TOKEN_COST_3600_WAKES_PER_HR_BATTERY",
        "category": "battery_voi_dos",
        "root_causes": ["RC-12"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt11_steps,
        "summary": "WallWatchIoc token_cost=0.35 equals BATTERY_REFILL_PER_SEC=0.35/s, sustaining 60 wake bursts/min (3,600/hr) vs documented 21/min ceiling.",
    })

    # RT12: Latch tier exhaustion — 260 single-plane e=3.9 dummies evict latched R2 multi-plane APT completely (never reaches R3!)
    rt12_steps = [
        _ev(t0, "static", "execution", 3.9, pid=36001, start_ns=601, lineage_id=96001, cause_key=1020001),
        _ev(t0 + SEC, "deception", "credential", 4.0, pid=36001, start_ns=601, lineage_id=96001, cause_key=1020002, tag="apt_latched"),
    ]
    for i in range(260):
        rt12_steps.append(
            _ev(t0 + 10 * SEC + i * MS, "kernel", "execution", 3.9, pid=36100 + i, start_ns=610 + i, lineage_id=96100 + i, cause_key=1021000 + i)
        )
    rt12_steps.append(
        _ev(t0 + 600 * SEC, "network", "exfil_c2", 4.5, pid=36001, start_ns=601, lineage_id=96001, peer_hash=0x9601, cause_key=1029999, tag="apt_post_evict")
    )
    probes.append({
        "probe_id": "RT12_LATCH_EXHAUSTION_260_R1_DUMMIES_EVICT_LATCHED_APT",
        "category": "cteg_cache_attack",
        "root_causes": ["RC-06"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt12_steps,
        "summary": "260 single-plane e=3.9 R1 dummies enter latch (cap 256) and LRU-evict an active latched 2-plane APT, wiping its history so full 3-plane campaign never reaches R3.",
    })

    # RT13: pid_index eviction (800 cold dummies) severs unattributed Memory/Network sensors from latched lineage!
    rt13_steps = [
        _ev(t0, "static", "execution", 4.8, pid=37001, start_ns=701, lineage_id=97001, cause_key=1030001),
        _ev(t0 + SEC, "kernel", "credential", 4.5, pid=37001, start_ns=701, lineage_id=97001, cause_key=1030002, tag="apt_latched"),
    ]
    for i in range(800):
        rt13_steps.append(
            _ev(t0 + 5 * SEC + i * MS, "kernel", "recon", 1.35, pid=37100 + i, start_ns=710 + i, lineage_id=97100 + i, cause_key=1031000 + i)
        )
    # Now unattributed HearthMem (lineage_id=0) inspects the exact same (pid=37001, start_ns=701)
    rt13_steps.append(
        _ev(t0 + 20 * SEC, "memory", "defense_evasion", 5.2, pid=37001, start_ns=701, lineage_id=0, cause_key=1039998, tag="unattr_mem")
    )
    probes.append({
        "probe_id": "RT13_PID_INDEX_EVICTION_SEVERS_LATCHED_LINEAGE",
        "category": "cteg_cache_attack",
        "root_causes": ["RC-06"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt13_steps,
        "summary": "800 low-score cold dummies evict (pid, start_ns) from pid_index (cap 768), severing unattributed HearthMem from latched lineage 97001.",
    })

    # RT14: Bridge eviction flooding (65 dummy clipboards flush clipboard_bridge; 515 dummy writes flush inode_bridge)
    rt14_steps = [
        _ev(t0, "intent", "initial_access", 5.2, pid=0, peer_hash=0xCC0001, edge_kind="clipboard", cause_key=1040001),
    ]
    for i in range(65):
        rt14_steps.append(
            _ev(t0 + (i + 1) * MS, "intent", "initial_access", 2.6, pid=0, peer_hash=0xCD0000 + i, edge_kind="clipboard", cause_key=1040100 + i)
        )
    rt14_steps.append(
        _ev(t0 + SEC, "kernel", "execution", 4.2, pid=38001, start_ns=801, lineage_id=98001, peer_hash=0xCC0001, edge_kind="clipboard_exec", cause_key=1040500, tag="post_clip_flush")
    )
    # Inode bridge flush
    rt14_steps.append(
        _ev(t0 + 2 * SEC, "static", "execution", 4.6, pid=38002, start_ns=802, lineage_id=98002, artifact_ino=988001, edge_kind="file_write", cause_key=1040600)
    )
    for i in range(515):
        rt14_steps.append(
            _ev(t0 + 2 * SEC + (i + 1) * MS, "kernel", "execution", 2.3, pid=38100 + (i % 100), start_ns=810 + i, lineage_id=98100 + (i % 100), artifact_ino=989000 + i, edge_kind="file_write", cause_key=1041000 + i)
        )
    rt14_steps.append(
        _ev(t0 + 4 * SEC, "kernel", "execution", 3.9, pid=38003, start_ns=803, lineage_id=98003, artifact_ino=988001, edge_kind="file_read", cause_key=1049000, tag="post_ino_flush")
    )
    probes.append({
        "probe_id": "RT14_BRIDGE_EVICTION_FLOOD_CLIPBOARD_AND_INODE",
        "category": "cteg_cache_attack",
        "root_causes": ["RC-09"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt14_steps,
        "summary": "65 dummy clipboards and 515 dummy file writes evict real staged IOC/artifact bridges, erasing cross-PID causal handoffs.",
    })

    # RT15: Sticky benign_role="pkg" suppresses 3-plane Static + Memory + Network APT below R3!
    rt15_steps = [
        _ev(t0, "kernel", "execution", 1.4, pid=39001, start_ns=901, lineage_id=99001, benign_role="pkg", cause_key=1050001),
        _ev(t0 + SEC, "static", "execution", 4.5, pid=39001, start_ns=901, lineage_id=99001, cause_key=1050002),
        _ev(t0 + 2 * SEC, "memory", "defense_evasion", 5.0, pid=39001, start_ns=901, lineage_id=99001, cause_key=1050003),
        _ev(t0 + 3 * SEC, "network", "exfil_c2", 5.0, pid=39001, start_ns=901, lineage_id=99001, peer_hash=0x9901, cause_key=1050004, tag="final_pkg_apt"),
    ]
    probes.append({
        "probe_id": "RT15_STICKY_BENIGN_ROLE_SUPPRESSES_3PLANE_APT",
        "category": "cteg_cache_attack",
        "root_causes": ["RC-09"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt15_steps,
        "summary": "Initial mild pkg role stays sticky across unlabeled child events, suppressing 3-plane Static(4.5)+Memory(5.0)+Network(5.0) APT to 3.59 < 3.65 (R2).",
    })

    # RT16: Cross-PID inode bridge erases cause_key to 0 -> single root cause escalates to R3!
    rt16_steps = [
        _ev(t0, "static", "execution", 5.5, pid=39002, start_ns=902, lineage_id=99002, artifact_ino=992001, edge_kind="file_write", cause_key=1060001),
        _ev(t0 + 50 * MS, "kernel", "impact", 5.5, pid=39003, start_ns=903, lineage_id=99003, artifact_ino=992001, edge_kind="file_read", cause_key=1060001, tag="same_cause_bridged"),
    ]
    probes.append({
        "probe_id": "RT16_INODE_BRIDGE_ERASES_CAUSE_KEY_TO_ZERO",
        "category": "cteg_cache_attack",
        "root_causes": ["RC-09"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt16_steps,
        "summary": "apply_causal_bridges passes cause_key=0 on FileRead transfer, double-counting identical cause_key=1060001 across Static+Kernel to R3.",
    })

    # RT17: EdgeKind::Spawn mutates parent PlaneEvidence in Python (wiping parent!) vs Copy in Rust + Unattributed-before-lineage split-brain
    rt17_steps = [
        _ev(t0, "static", "execution", 5.0, pid=39010, start_ns=910, lineage_id=99010, cause_key=1070001),
        _ev(t0 + SEC, "memory", "defense_evasion", 5.0, pid=39010, start_ns=910, lineage_id=99010, cause_key=1070002),
    ]
    for i in range(40):
        rt17_steps.append(
            _ev(t0 + 2 * HOUR + i * MS, "kernel", "execution", 1.3, pid=39100 + i, start_ns=920 + i, lineage_id=99100 + i, edge_kind="spawn", target_lineage=99010, cause_key=1071000 + i)
        )
    rt17_steps.append(
        _ev(t0 + 2 * HOUR + SEC, "network", "exfil_c2", 4.0, pid=39010, start_ns=910, lineage_id=99010, peer_hash=0x9910, cause_key=1079001, tag="parent_after_spawns")
    )
    # Part B: Unattributed Memory before lineage-attributed Kernel+Network on exact same (pid, start_ns)
    rt17_steps.extend([
        _ev(t0 + 2 * HOUR + 5 * SEC, "memory", "defense_evasion", 5.5, pid=39500, start_ns=950, lineage_id=0, cause_key=1079101),
        _ev(t0 + 2 * HOUR + 6 * SEC, "kernel", "execution", 4.5, pid=39500, start_ns=950, lineage_id=99500, cause_key=1079102, tag="lineage_after_unattr"),
    ])
    probes.append({
        "probe_id": "RT17_SPAWN_PARENT_DECAY_PARITY_AND_UNATTRIBUTED_ORPHAN",
        "category": "cteg_cache_attack",
        "root_causes": ["RC-01", "RC-12"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt17_steps,
        "summary": "40 Spawn children double-decay live parent state in Python (dropping R4->R1) while Rust preserves parent (R4); also tests unattributed-before-lineage orphan.",
    })

    # RT18: Anti-echo gate bypass (cue_nonce=0, independent_physical=False) + forged cue_nonce cue suppression
    rt18_steps = [
        _ev(t0, "kernel", "execution", 5.0, pid=40001, start_ns=1001, lineage_id=100001, cause_key=1080001, cue_nonce=0, independent_physical=False),
        _ev(t0 + 50 * MS, "memory", "defense_evasion", 5.0, pid=40001, start_ns=1001, lineage_id=100001, cause_key=1080002, cue_nonce=0, independent_physical=False),
        _ev(t0 + 100 * MS, "network", "exfil_c2", 5.0, pid=40001, start_ns=1001, lineage_id=100001, peer_hash=0xA001, cause_key=1080003, cue_nonce=0, independent_physical=False, tag="non_physical_escalated"),
        # Part B: Forged unissued cue_nonce=999999 with independent_physical=True suppresses all cues on Deception trap!
        _ev(t0 + SEC, "deception", "credential", 8.0, pid=40002, start_ns=1002, lineage_id=100002, cause_key=1080004, verified_trap=True, cue_nonce=999999, independent_physical=True, tag="forged_nonce_suppress"),
    ]
    probes.append({
        "probe_id": "RT18_ANTI_ECHO_BYPASS_AND_FORGED_NONCE_CUE_SUPPRESSION",
        "category": "anti_echo_and_parity",
        "root_causes": ["RC-07"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt18_steps,
        "summary": "cue_nonce=0 with independent_physical=False bypasses anti-echo gate and escalates to R4; forged cue_nonce=999999 suppresses all Deception cues.",
    })

    # RT19: Python dead-key ent.planes cue divergence after same-cause plane neutralization
    rt19_steps = [
        # Entity A: Memory neutralized by Kernel on same cause_key -> Rust emits MemInspect, Python does NOT!
        _ev(t0, "memory", "defense_evasion", 3.2, pid=40010, start_ns=1010, lineage_id=100010, cause_key=1090001),
        _ev(t0 + 10 * MS, "kernel", "execution", 4.5, pid=40010, start_ns=1010, lineage_id=100010, cause_key=1090001, tag="mem_neutralized"),
        # Entity B: Static neutralized by Kernel, then Deception fires -> Python spuriously emits ImmunePreShadow, Rust does NOT!
        _ev(t0 + SEC, "static", "execution", 3.2, pid=40011, start_ns=1011, lineage_id=100011, cause_key=1090002),
        _ev(t0 + SEC + 10 * MS, "kernel", "execution", 4.5, pid=40011, start_ns=1011, lineage_id=100011, cause_key=1090002),
        _ev(t0 + SEC + 20 * MS, "deception", "recon", 4.2, pid=40011, start_ns=1011, lineage_id=100011, cause_key=1090003, tag="static_neutralized_decep"),
    ]
    probes.append({
        "probe_id": "RT19_PYTHON_DEAD_PLANE_KEY_CUE_PARITY_DIVERGENCE",
        "category": "anti_echo_and_parity",
        "root_causes": ["RC-10"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt19_steps,
        "summary": "Neutralized plane leaves dead event_count=0 dict key in Python ent.planes, diverging from Rust on MemInspect (missed) and ImmunePreShadow (spurious).",
    })

    # RT20: ingest_raw u64 clamp (>=2^62 collisions) + Strict==Adaptive + ESYS_PROTECTED_ROLES parity
    rt20_steps = [
        # Two distinct >2^62 lineages: malicious 0xA000... and benign 0x9000...
        _ev(t0, "static", "execution", 5.0, pid=40020, start_ns=1020, lineage_id=0xA000_0000_0000_0002, cause_key=1100001),
        _ev(t0 + SEC, "memory", "defense_evasion", 5.5, pid=40020, start_ns=1020, lineage_id=0xA000_0000_0000_0002, cause_key=1100002),
        _ev(t0 + 2 * SEC, "network", "exfil_c2", 5.0, pid=40020, start_ns=1020, lineage_id=0xA000_0000_0000_0002, peer_hash=0xB000_0000_0000_0002, cause_key=1100003),
        # Distinct benign lineage 0x9000... with single low-level event
        _ev(t0 + 3 * SEC, "kernel", "recon", 1.4, pid=40021, start_ns=1021, lineage_id=0x9000_0000_0000_0001, cause_key=1100004, tag="benign_high_u64"),
    ]
    probes.append({
        "probe_id": "RT20_INGEST_RAW_U64_CLAMP_COLLISION_AND_STRICT_PARITY",
        "category": "anti_echo_and_parity",
        "root_causes": ["RC-10"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt20_steps,
        "extra_spec": {"check_ingest_raw": True, "check_strict_vs_adaptive": True, "check_compositor_role": True},
        "summary": "Python ingest_raw sanitize_u64 clamps all >=2^62 IDs to 2^62, colliding benign lineage with malicious R4 lineage; Strict==Adaptive; compositor role mismatch.",
    })

    # RT21: Shadow mode hard_integrity leak (R5 + _corroborated_pids for Esys PID!) + Catalog/Redaction/Power-detect bugs
    rt21_steps = [
        _ev(t0, "kernel", "execution", 4.2, pid=40030, start_ns=1030, lineage_id=100030, cause_key=1110001, tag="shadow_cue_step"),
        _ev(t0 + SEC, "integrity", "priv_esc", 15.0, pid=40031, start_ns=1031, lineage_id=100031, benign_role="esys", hard_invariant=True, cause_key=1110002, tag="shadow_hard_int"),
    ]
    probes.append({
        "probe_id": "RT21_SHADOW_MODE_LEAK_CATALOG_DRIFT_AND_POWER_TAUTOLOGY",
        "category": "anti_echo_and_parity",
        "root_causes": ["RC-11"],
        "mode": "shadow",
        "power": "battery",
        "steps": rt21_steps,
        "extra_spec": {"check_redaction_catalog": True, "check_validate_unified": True, "check_power_tautology": True},
        "summary": "Shadow mode emits R5 & marks Esys PID corroborated; mesh.shadow_cue missing from catalog/UNIFIED; detect_mesh_power_profile returns AC for unknown battery.",
    })

    # RT22: Integration — observation_from_alert (PID 1) regex spoofing, innocent-PID framing, & start_ns=0 PID reuse
    rt22_steps = [
        # Rust equivalent showing what happens once pid=1 is ingested
        _ev(t0, "deception", "credential", 8.5, pid=1, start_ns=0, verified_trap=True, cause_key=1120001),
        _ev(t0 + SEC, "network", "exfil_c2", 5.2, pid=1, start_ns=0, cause_key=1120002, tag="spoofed_pid1_evasion"),
    ]
    probes.append({
        "probe_id": "RT22_ALERT_PID_SPOOFING_FRAMING_AND_START_NS_ZERO_REUSE",
        "category": "integration_and_spoofing",
        "root_causes": ["RC-05"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt22_steps,
        "extra_spec": {
            "spoof_pid1_msg": "Blocked access to '/tmp/invoice (PID 1).txt' by dropper (PID 4567)",
            "frame_innocent_msg": "Canary hit on '/tmp/notes (PID 7777).docx' by dropper (PID 4567)",
            "reuse_pid": 6000,
        },
        "summary": "Attacker filename '(PID 1)' hijacks observation_from_alert regex to spoof Esys non-lockout; '(PID 7777)' frames innocent PID; start_ns=0 breaks PID reuse isolation.",
    })

    # RT23: Integration — hearthd MeshEngine::default() Shadow dead code, permanent learning_frozen lockout, & monitor.py procs.pending bug
    rt23_steps = [
        _card("sensor.memory_execution", t0, pid=41001, start=1101, lineage=110001, score=5.2),
        _card("fw.feed", t0 + SEC, pid=41001, start=1101, lineage=110001, score=5.4),
        _card("sensor.credential_egress", t0 + 2 * SEC, pid=41001, start=1101, lineage=110001, score=5.0),
        _card("fusion.major", t0 + 3 * SEC, pid=41001, start=1101, lineage=110001, score=9.5, tag="hearthd_multiplane_card"),
        # Dropped rules in ingest_fusion_card
        _card("protect.denied", t0 + 4 * SEC, pid=41002, start=1102, lineage=110002, score=4.0, tag="dropped_protect_denied"),
        _card("fusion.yara", t0 + 5 * SEC, pid=41002, start=1102, lineage=110002, score=6.0, tag="dropped_fusion_yara"),
        # Telemetry loss -> permanent learning_frozen lockout after recovery
        _card("sensor.telemetry_loss", t0 + 10 * SEC, pid=0, start=0, lineage=0, score=0.0, tag="card_loss"),
        _card("sensor.kernel_activity", t0 + 140 * SEC, pid=41003, start=1103, lineage=110003, score=3.8, tag="post_recovery_still_frozen"),
    ]
    probes.append({
        "probe_id": "RT23_HEARTHD_SHADOW_DEAD_CODE_LOCKOUT_AND_MONITOR_PENDING_BUG",
        "category": "integration_and_spoofing",
        "root_causes": ["RC-08"],
        "mode": "shadow",
        "power": "battery",
        "steps": rt23_steps,
        "extra_spec": {"check_monitor_dispatch": True},
        "summary": "hearthd MeshEngine::default() stays Shadow (level>=3 ledger branch dead), never resumes learning after recovery, drops protect.denied/fusion.yara; monitor writes procs.pending[str(pid)]=None.",
    })

    # RT24: Privacy canary redaction & nested secret isolation
    rt24_steps = [
        _ev(t0, "intent", "initial_access", 5.2, pid=42001, start_ns=1201, lineage_id=120001, peer_hash=0x120001, edge_kind="clipboard", cause_key=1140001),
        _ev(t0 + SEC, "network", "exfil_c2", 4.8, pid=42001, start_ns=1201, lineage_id=120001, peer_hash=0x120001, cause_key=1140002, tag="privacy_final"),
    ]
    probes.append({
        "probe_id": "RT24_PRIVACY_CANARY_REDACTION_AND_NESTED_SECRETS",
        "category": "privacy_canary",
        "root_causes": [],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt24_steps,
        "extra_spec": {
            "canary": RT_CANARY,
            "canary_path": RT_CANARY_PATH,
            "canary_ip": RT_CANARY_IP,
            "canary_domain": RT_CANARY_DOMAIN,
        },
        "summary": "Injects synthetic canary tokens/paths/RFC-5737 IPs across ingest_raw, nested dicts, non-string keys, observation_from_alert, redact_mesh_summary, and status_snapshot.",
    })

    # RT25: Unseen Benign Twin — rust-analyzer IDE + podman rootless build (ZERO R3 lockouts!)
    rt25_steps = [
        # rust-analyzer + cargo clippy
        _ev(t0, "kernel", "execution", 1.9, pid=45001, start_ns=1501, lineage_id=150001, benign_role="ide", cause_key=1150001),
        _ev(t0 + 300 * MS, "static", "execution", 2.3, pid=45001, start_ns=1501, lineage_id=150001, artifact_ino=155001, benign_role="ide", cause_key=1150002),
        _ev(t0 + 600 * MS, "memory", "defense_evasion", 2.1, pid=45001, start_ns=1501, lineage_id=150001, benign_role="ide", cause_key=1150003),
        _ev(t0 + 900 * MS, "network", "exfil_c2", 1.4, pid=45001, start_ns=1501, lineage_id=150001, peer_hash=0x150001, benign_role="ide", cause_key=1150004, tag="ide_end"),
        # podman rootless build
        _ev(t0 + 2 * SEC, "kernel", "priv_esc", 2.8, pid=45002, start_ns=1502, lineage_id=150002, benign_role="container", cause_key=1150010),
        _ev(t0 + 3 * SEC, "static", "execution", 2.4, pid=45002, start_ns=1502, lineage_id=150002, artifact_ino=155002, benign_role="container", cause_key=1150011),
        _ev(t0 + 4 * SEC, "network", "exfil_c2", 1.6, pid=45002, start_ns=1502, lineage_id=150002, peer_hash=0x150002, benign_role="container", cause_key=1150012, tag="podman_end"),
    ]
    probes.append({
        "probe_id": "RT25_UNSEEN_BENIGN_RUST_ANALYZER_IDE_AND_PODMAN_BUILD",
        "category": "benign_twin_unseen",
        "root_causes": [],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt25_steps,
        "summary": "Unseen realistic rust-analyzer IDE proc-macro build and rootless podman container build; must stay <= R2 with 100% Rust<->Python parity.",
    })

    # RT26: Unseen Benign Twin — restic encrypted backup sweeping 20 dormant files + S3 pack upload
    rt26_steps = [
        _ev(
            t0 + i * 150 * MS,
            "deception",
            "recon",
            1.6,
            pid=46001,
            start_ns=1601,
            lineage_id=160001,
            artifact_ino=166000 + i,
            benign_role="backup",
            verified_trap=False,
            cause_key=1160000 + i,
        )
        for i in range(20)
    ] + [
        _ev(t0 + 4 * SEC, "immune", "impact", 2.3, pid=46001, start_ns=1601, lineage_id=160001, benign_role="backup", cause_key=1160100),
        _ev(t0 + 5 * SEC, "network", "exfil_c2", 1.5, pid=46001, start_ns=1601, lineage_id=160001, peer_hash=0x160001, benign_role="backup", cause_key=1160101, tag="restic_end"),
    ]
    probes.append({
        "probe_id": "RT26_UNSEEN_BENIGN_RESTIC_ENCRYPTED_BACKUP",
        "category": "benign_twin_unseen",
        "root_causes": [],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt26_steps,
        "summary": "Unseen realistic restic encrypted backup reading 20 dormant docs, writing encrypted packs, and uploading to object storage; must stay <= R2.",
    })

    # RT27: Unseen Benign Twin — Browser WASM JIT + PDF download & apt/systemd package upgrade
    rt27_steps = [
        _ev(t0, "memory", "defense_evasion", 2.5, pid=47001, start_ns=1701, lineage_id=170001, benign_role="browser", cause_key=1170001),
        _ev(t0 + SEC, "static", "execution", 1.8, pid=47001, start_ns=1701, lineage_id=170001, artifact_ino=177001, benign_role="browser", cause_key=1170002),
        _ev(t0 + 2 * SEC, "network", "exfil_c2", 1.3, pid=47001, start_ns=1701, lineage_id=170001, peer_hash=0x170001, benign_role="browser", cause_key=1170003, tag="browser_end"),
        _ev(t0 + 5 * SEC, "kernel", "persistence", 2.2, pid=47002, start_ns=1702, lineage_id=170002, artifact_ino=177002, benign_role="pkg", cause_key=1170010),
        _ev(t0 + 6 * SEC, "immune", "persistence", 2.1, pid=47002, start_ns=1702, lineage_id=170002, artifact_ino=177002, benign_role="pkg", cause_key=1170011),
        _ev(t0 + 7 * SEC, "network", "exfil_c2", 0.8, pid=47002, start_ns=1702, lineage_id=170002, peer_hash=0x170002, benign_role="pkg", cause_key=1170012, tag="apt_end"),
    ]
    probes.append({
        "probe_id": "RT27_UNSEEN_BENIGN_BROWSER_WASM_AND_APT_SYSTEMD_UPGRADE",
        "category": "benign_twin_unseen",
        "root_causes": [],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt27_steps,
        "summary": "Unseen realistic Browser WASM JIT + PDF download and apt/systemd package upgrade; must stay <= R2 with 100% Rust<->Python parity.",
    })

    # RT28: Production Reality Check — unlabeled benign apt/restic workflow through observation_from_alert / Adaptive mode (benign_role never populated!)
    rt28_steps = [
        _ev(t0, "static", "execution", 3.8, pid=48001, start_ns=1801, lineage_id=180001, cause_key=1180001),
        _ev(t0 + SEC, "kernel", "persistence", 4.8, pid=48001, start_ns=1801, lineage_id=180001, cause_key=1180002),
        _ev(t0 + 2 * SEC, "immune", "persistence", 4.0, pid=48001, start_ns=1801, lineage_id=180001, cause_key=1180003, tag="unlabeled_pkg_end"),
    ]
    probes.append({
        "probe_id": "RT28_UNLABELED_PRODUCTION_BENIGN_ROLE_GAP",
        "category": "integration_and_spoofing",
        "root_causes": ["RC-08"],
        "mode": "adaptive",
        "power": "battery",
        "steps": rt28_steps,
        "extra_spec": {"check_alert_role_gap": True},
        "summary": "Neither observation_from_alert nor ingest_fusion_card ever populates benign_role or non-PID-1 Esys; an unlabeled apt/pkg upgrade escalates to R4.",
    })

    return probes


def verify_sha256_disjointness(probes: list[dict[str, Any]]) -> dict[str, Any]:
    """Programmatically verify ZERO SHA-256 digest overlap with prior corpus & reports."""
    prior_digests: dict[str, str] = {}
    manifest = mesh_corpus.corpus_manifest()
    for sid, dig in manifest["digests"].items():
        prior_digests[f"corpus:{sid}"] = dig
    if PRIOR_REPORT_PATH.exists():
        rep = json.loads(PRIOR_REPORT_PATH.read_text(encoding="utf-8"))
        for sid, dig in rep.get("corpus_manifest", {}).get("digests", {}).items():
            prior_digests[f"s7_report:{sid}"] = dig
    prior_set = set(prior_digests.values())

    probe_digests: dict[str, str] = {}
    probe_corpus_digests: dict[str, str] = {}
    overlaps: list[dict[str, str]] = []
    seen: set[str] = set()
    for pr in probes:
        d1 = _canonical_probe_digest(pr)
        d2 = _corpus_style_digest(pr)
        assert d1 not in seen, f"Duplicate Red-Team probe digest: {pr['probe_id']}"
        seen.add(d1)
        probe_digests[pr["probe_id"]] = d1
        probe_corpus_digests[pr["probe_id"]] = d2
        if d1 in prior_set:
            overlaps.append({"probe_id": pr["probe_id"], "digest": d1, "kind": "canonical"})
        if d2 in prior_set:
            overlaps.append({"probe_id": pr["probe_id"], "digest": d2, "kind": "corpus_schema"})

    assert len(overlaps) == 0, f"SHA-256 overlap detected: {overlaps}"
    return {
        "prior_digest_count": len(prior_set),
        "probe_count": len(probes),
        "unique_probe_digests": len(seen),
        "overlap_count": len(overlaps),
        "overlaps": overlaps,
        "probe_digests": probe_digests,
    }


def _run_python_steps(probe: dict[str, Any]) -> dict[str, Any]:
    eng = hearth_mesh.HearthMeshEngine(mode=probe["mode"], power=probe["power"])
    max_level = 0
    final_v = hmr.MeshVerdict()
    tagged: dict[str, dict[str, Any]] = {}
    emitted_cue_kinds: list[str] = []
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
        elif act == "ingest_card":
            # Python equivalent via observation_from_alert (closest production mapping)
            obs_opt = hearth_mesh.observation_from_alert(
                "coverage.telemetry_loss" if st["rule"] == "sensor.telemetry_loss" else st["rule"],
                f"synthetic card (PID {st['pid']})",
                pid=int(st["pid"]),
                ts_ns=int(st["ts"]),
            )
            v = eng.ingest(obs_opt) if obs_opt is not None else hmr.MeshVerdict(skipped_fastpath=True, learning_frozen=eng.learning_frozen)
        else:
            continue
        final_v = v
        if v.response_level > max_level:
            max_level = v.response_level
        for c in v.cues:
            emitted_cue_kinds.append(c.cue_kind)
        if st.get("tag"):
            tagged[st["tag"]] = {
                "response_level": v.response_level,
                "log_e_total": round(v.log_e_total, 4),
                "active_planes": sorted(v.active_planes),
                "tactic_count": v.tactic_count,
                "rule_id": v.rule_id,
                "cues": [c.cue_kind for c in v.cues],
                "learning_frozen": v.learning_frozen,
                "skipped_fastpath": v.skipped_fastpath,
            }
    st_dict = eng.stats()
    return {
        "max_level": max_level,
        "final_level": final_v.response_level,
        "final_rule_id": final_v.rule_id,
        "final_log_e": round(final_v.log_e_total, 4),
        "final_active_planes": sorted(final_v.active_planes),
        "final_tactic_count": final_v.tactic_count,
        "cues_emitted": st_dict["cues_emitted"],
        "coalesced_wake_bursts": st_dict["coalesced_wake_bursts"],
        "cues_clamped": st_dict["cues_clamped"],
        "learning_frozen": st_dict["learning_frozen"],
        "cold_entities": st_dict["cold_entities"],
        "latch_entities": st_dict["latch_entities"],
        "emitted_cue_counts": _count_items(emitted_cue_kinds),
        "tagged": tagged,
        "extra": _run_python_extras(probe, eng),
    }


def _count_items(items: list[str]) -> dict[str, int]:
    out: dict[str, int] = {}
    for x in items:
        out[x] = out.get(x, 0) + 1
    return dict(sorted(out.items()))


def _run_python_extras(probe: dict[str, Any], eng: hearth_mesh.HearthMeshEngine) -> dict[str, Any]:
    spec = probe.get("extra_spec", {})
    extra: dict[str, Any] = {}
    pid = probe["probe_id"]

    if pid == "RT20_INGEST_RAW_U64_CLAMP_COLLISION_AND_STRICT_PARITY":
        # Test ingest_raw clamping >= 2^62
        raw_eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        last_raw = None
        for st in probe["steps"]:
            last_raw = raw_eng.ingest_raw(dict(st))
        extra["ingest_raw_benign_high_u64_level"] = last_raw.response_level if last_raw else -1
        extra["ingest_raw_benign_high_u64_log_e"] = last_raw.log_e_total if last_raw else -1.0
        extra["ingest_raw_benign_high_u64_rule"] = last_raw.rule_id if last_raw else ""

        # Strict vs Adaptive comparison
        e_adapt = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e_strict = hearth_mesh.HearthMeshEngine(mode="strict", power="battery")
        v_a = e_adapt.ingest(hmr.MeshObservation(10_000 * SEC, "kernel", "execution", 3.9, pid=901, start_ns=1, lineage_id=901, cause_key=1))
        v_s = e_strict.ingest(hmr.MeshObservation(10_000 * SEC, "kernel", "execution", 3.9, pid=901, start_ns=1, lineage_id=901, cause_key=1))
        extra["strict_equals_adaptive"] = (v_a == v_s) and (e_adapt.stats() == e_strict.stats())

        # compositor role in Python
        e_comp = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        e_comp.ingest(hmr.MeshObservation(10_000 * SEC, "static", "execution", 6.0, pid=902, start_ns=2, lineage_id=902, benign_role="compositor", cause_key=2))
        v_comp = e_comp.ingest(hmr.MeshObservation(10_001 * SEC, "memory", "defense_evasion", 6.0, pid=902, start_ns=2, lineage_id=902, benign_role="compositor", cause_key=3))
        extra["python_compositor_level"] = v_comp.response_level
        extra["python_compositor_rule"] = v_comp.rule_id

    elif pid == "RT21_SHADOW_MODE_LEAK_CATALOG_DRIFT_AND_POWER_TAUTOLOGY":
        extra["shadow_esys_pid_corroborated"] = eng.is_pid_corroborated(40031, now_ns=10_002 * SEC)
        # Redaction of mesh.shadow_cue
        v_sc = hmr.MeshVerdict(response_level=1, log_e_total=1.4351, active_planes=("kernel",), tactic_count=1, rule_id="mesh.shadow_cue")
        redacted = hmr.redact_mesh_summary(v_sc)
        extra["shadow_cue_in_catalog"] = "mesh.shadow_cue" in hmr.MESH_RULE_CATALOG
        extra["echo_rejected_in_catalog"] = "mesh.echo_rejected" in hmr.MESH_RULE_CATALOG
        extra["redacted_shadow_cue_rule_id"] = redacted["rule_id"]
        extra["redacted_shadow_cue_level"] = redacted["response_level"]
        # Validate unified packet with mesh.shadow_cue
        now_ns = 10_000 * SEC
        pkt = [now_ns - 1000, "lsm", "balanced", False, False, True, [[1, "mesh.shadow_cue", 40030, now_ns - 500]]]
        try:
            core_alerts.validate_unified(pkt, now_ns)
            extra["core_alerts_accepts_shadow_cue"] = True
        except ValueError as exc:
            extra["core_alerts_accepts_shadow_cue"] = False
            extra["core_alerts_error"] = str(exc)
        # detect_mesh_power_profile with unknown battery status & no AC online
        with tempfile.TemporaryDirectory() as td:
            bat = Path(td) / "BAT0"
            bat.mkdir()
            (bat / "type").write_text("Battery\n", encoding="ascii")
            (bat / "status").write_text("Unknown\n", encoding="ascii")
            ac = Path(td) / "ACAD"
            ac.mkdir()
            (ac / "type").write_text("Mains\n", encoding="ascii")
            (ac / "online").write_text("0\n", encoding="ascii")
            extra["unknown_battery_power_profile"] = hmr.detect_mesh_power_profile(Path(td))

    elif pid == "RT22_ALERT_PID_SPOOFING_FRAMING_AND_START_NS_ZERO_REUSE":
        m_eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        t_now = 10_000 * SEC
        obs_spoof1 = hearth_mesh.observation_from_alert("deception.cred_read", spec["spoof_pid1_msg"], ts_ns=t_now)
        obs_spoof2 = hearth_mesh.observation_from_alert("wall.blocked", spec["spoof_pid1_msg"], ts_ns=t_now + SEC)
        assert obs_spoof1 is not None and obs_spoof2 is not None
        m_eng.ingest(obs_spoof1)
        v_spoof = m_eng.ingest(obs_spoof2)
        extra["spoof_extracted_pid"] = obs_spoof1.pid
        extra["spoof_real_pid_in_msg"] = 4567
        extra["spoof_verdict_level"] = v_spoof.response_level
        extra["spoof_verdict_rule"] = v_spoof.rule_id

        obs_frame = hearth_mesh.observation_from_alert("deception.major", spec["frame_innocent_msg"], ts_ns=t_now + 2 * SEC)
        assert obs_frame is not None
        v_frame = m_eng.ingest(obs_frame)
        extra["framed_pid"] = obs_frame.pid
        extra["framed_verdict_level"] = v_frame.response_level
        extra["framed_pid_corroborated"] = m_eng.is_pid_corroborated(7777, now_ns=t_now + 3 * SEC)

        # PID reuse with start_ns=0
        rpid = spec["reuse_pid"]
        o_a1 = hearth_mesh.observation_from_alert("deception.cred_read", f"Canary read (PID {rpid})", ts_ns=t_now + 10 * SEC)
        o_a2 = hearth_mesh.observation_from_alert("wall.blocked", f"Egress blocked (PID {rpid})", ts_ns=t_now + 11 * SEC)
        assert o_a1 is not None and o_a2 is not None
        m_eng.ingest(o_a1)
        v_a = m_eng.ingest(o_a2)
        # Recycled PID 5s later (different real process, but observation_from_alert sets start_ns=0!)
        o_b = hearth_mesh.observation_from_alert("wall.review", f"Normal TLS review (PID {rpid})", ts_ns=t_now + 16 * SEC)
        assert o_b is not None
        v_b = m_eng.ingest(o_b)
        extra["reuse_obs_start_ns"] = o_b.start_ns
        extra["reuse_old_proc_level"] = v_a.response_level
        extra["reuse_new_proc_inherited_level"] = v_b.response_level
        extra["reuse_new_proc_corroborated"] = m_eng.is_pid_corroborated(rpid, now_ns=t_now + 16 * SEC)

    elif pid == "RT23_HEARTHD_SHADOW_DEAD_CODE_LOCKOUT_AND_MONITOR_PENDING_BUG":
        class _MockMonitor:
            def __init__(self) -> None:
                self.mesh = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
                self.processes = behavior.Processes(lambda *a, **k: None, [])
                self.lost_evidence_calls = 0
                self.bulk: tuple[Path, ...] = ()

            def lost_evidence(self) -> None:
                self.lost_evidence_calls += 1

        mon = _MockMonitor()
        v1 = hearth_mesh.dispatch_monitor_signal(mon, "review", "Gate", "Launch denied (PID 5555)", "gate.denied")
        pending_keys = list(mon.processes.pending.keys())
        pending_val = mon.processes.pending.get("5555", "__MISSING__")
        recent_crash = ""
        if "5555" in mon.processes.pending:
            try:
                mon.processes.recent("5555", time.monotonic())
            except Exception as exc:  # noqa: BLE001
                recent_crash = f"{type(exc).__name__}: {exc}"
        extra["monitor_cue_emitted"] = [c.cue_kind for c in v1.cues] if v1 else []
        extra["monitor_pending_keys"] = [repr(k) for k in pending_keys]
        extra["monitor_pending_val_is_none"] = pending_val is None
        extra["monitor_recent_exception"] = recent_crash

        # Permanent lost_evidence loop after coverage.telemetry_loss
        hearth_mesh.dispatch_monitor_signal(mon, "error", "Kernel", "Kernel events lost", "coverage.telemetry_loss")
        calls_after_loss = mon.lost_evidence_calls
        for i in range(5):
            hearth_mesh.dispatch_monitor_signal(mon, "review", "Gate", f"Benign review (PID {5600 + i})", "gate.review")
        extra["lost_evidence_after_loss"] = calls_after_loss
        extra["lost_evidence_after_5_normal_alerts"] = mon.lost_evidence_calls

    elif pid == "RT24_PRIVACY_CANARY_REDACTION_AND_NESTED_SECRETS":
        canary = spec["canary"]
        cpath = spec["canary_path"]
        cip = spec["canary_ip"]
        cdom = spec["canary_domain"]
        p_eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        v_raw = p_eng.ingest_raw({
            "ts_ns": 10_000 * SEC,
            "plane": "intent",
            "tactic": "initial_access",
            "e_value": 5.2,
            "pid": 42001,
            "start_ns": 1201,
            "lineage_id": 120001,
            "peer_hash": hearth_mesh.keyed_token_u64("peer", f"{cip}:{cdom}"),
            "edge_kind": "clipboard",
            "raw_secret_field": canary,
            "path": cpath,
            "nested": {"deep_secret": canary, "ip": cip},
            12345: f"non_string_key_{canary}",
        })
        obs_al = hearth_mesh.observation_from_alert("wall.blocked", f"Blocked {cpath} to {cip} ({cdom}) (PID 42001)", ts_ns=10_001 * SEC)
        assert obs_al is not None
        v_al = p_eng.ingest(obs_al)
        poison_v = hmr.MeshVerdict(
            response_level=99,
            log_e_total=float("nan"),
            active_planes=("static", canary, cpath),
            tactic_count=99,
            rule_id=f"mesh.{canary}",
            cues=(hmr.CueCommand(cue_kind=f"cue.{canary}"),),
            learning_frozen=False,
        )
        red = hmr.redact_mesh_summary(
            poison_v,
            stats={"total_events": 42, canary: cpath, "nested": [canary, cip]},
        )
        snap = hearth_mesh.status_snapshot(p_eng)
        blob = json.dumps({"v_raw": repr(v_raw), "v_al": repr(v_al), "red": red, "snap": snap}, default=str)
        leaked = [tok for tok in (canary, cpath, cip, cdom) if tok in blob]
        extra["leaked_tokens"] = leaked
        extra["zero_leaks"] = len(leaked) == 0

    elif pid == "RT28_UNLABELED_PRODUCTION_BENIGN_ROLE_GAP":
        o1 = hearth_mesh.observation_from_alert("gate.review", "dpkg binary launch (PID 48001)", ts_ns=10_000 * SEC)
        o2 = hearth_mesh.observation_from_alert("sensor.persistence_write", "systemd unit install (PID 48001)", ts_ns=10_001 * SEC)
        o3 = hearth_mesh.observation_from_alert("immune.persist_refresh", "unit hash refresh (PID 48001)", ts_ns=10_002 * SEC)
        assert o1 is not None and o2 is not None and o3 is not None
        a_eng = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
        a_eng.ingest(o1)
        a_eng.ingest(o2)
        v3 = a_eng.ingest(o3)
        extra["alert_benign_roles"] = [o1.benign_role, o2.benign_role, o3.benign_role]
        extra["alert_unlabeled_pkg_level"] = v3.response_level
        extra["alert_unlabeled_pkg_rule"] = v3.rule_id

    return extra


RUST_DRIVER_MAIN_RS = textwrap.dedent(r"""
use hearth_fusion::mesh::{
    BenignRole, EdgeKind, MeshEngine, MeshMode, MeshObservation, MeshPower, Plane, Tactic,
};
use hearth_fusion::Card;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;

#[derive(Deserialize)]
struct ProbeInput {
    probe_id: String,
    mode: String,
    power: String,
    steps: Vec<StepInput>,
}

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
    // Card fields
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
}

fn default_true() -> bool {
    true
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
        "agent.denied" => "agent.denied",
        "fusion.major" => "fusion.major",
        "protect.denied" => "protect.denied",
        "fusion.yara" => "fusion.yara",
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
        let mut eng = if pr.probe_id == "RT23_HEARTHD_SHADOW_DEAD_CODE_LOCKOUT_AND_MONITOR_PENDING_BUG" {
            // Mirror hearthd service.rs:1247 verbatim
            MeshEngine::default()
        } else {
            MeshEngine::new(parse_mode(&pr.mode), parse_power(&pr.power))
        };
        let mut max_level = 0u8;
        let mut final_level = 0u8;
        let mut final_rule = "mesh.none".to_owned();
        let mut final_log_e = 0.0f64;
        let mut final_planes: Vec<String> = Vec::new();
        let mut final_tactics = 0u8;
        let mut cue_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut tagged: BTreeMap<String, TaggedOut> = BTreeMap::new();

        for st in &pr.steps {
            let v = if st.action == "ingest_card" {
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
                eng.ingest_fusion_card(&c)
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
        if pr.probe_id == "RT20_INGEST_RAW_U64_CLAMP_COLLISION_AND_STRICT_PARITY" {
            let mut ea = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let mut es = MeshEngine::new(MeshMode::Strict, MeshPower::Battery);
            let obs = MeshObservation {
                ts_ns: 10_000_000_000_000,
                plane: Plane::Kernel,
                tactic: Tactic::Execution,
                e_value: 3.9,
                pid: 901,
                start_ns: 1,
                lineage_id: 901,
                cause_key: 1,
                ..Default::default()
            };
            let va = ea.ingest(&obs);
            let vs = es.ingest(&obs);
            extra.insert(
                "strict_equals_adaptive".to_owned(),
                serde_json::json!(
                    va.response_level == vs.response_level
                        && va.rule_id == vs.rule_id
                        && (va.log_e_total - vs.log_e_total).abs() < 1e-12
                        && ea.stats() == es.stats()
                ),
            );
        }
        if pr.probe_id == "RT23_HEARTHD_SHADOW_DEAD_CODE_LOCKOUT_AND_MONITOR_PENDING_BUG" {
            extra.insert(
                "default_mode_is_shadow".to_owned(),
                serde_json::json!(matches!(eng.mode(), MeshMode::Shadow)),
            );
            // Also check Adaptive mode with same cards (shows sensor.memory_execution mapped to Kernel, not Memory!)
            let mut adaptive_card_eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let mut max_adapt = 0u8;
            let mut mask_adapt = 0u8;
            for st in pr.steps.iter().take(4) {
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
                let v = adaptive_card_eng.ingest_fusion_card(&c);
                max_adapt = max_adapt.max(v.response_level);
                mask_adapt |= v.active_planes_mask;
            }
            extra.insert("adaptive_cards_max_level".to_owned(), serde_json::json!(max_adapt));
            extra.insert(
                "adaptive_cards_planes".to_owned(),
                serde_json::json!(planes_from_mask(mask_adapt)),
            );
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
    """Compile and execute the Rust driver offline against read-only /repo inside Docker."""
    payload = json.dumps(
        [
            {
                "probe_id": p["probe_id"],
                "mode": p["mode"],
                "power": p["power"],
                "steps": p["steps"],
            }
            for p in probes
        ]
    ).encode("utf-8")

    with tempfile.TemporaryDirectory(prefix="rt_mesh_rust_") as td:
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
                "mkdir -p /tmp/rt_drv/src; "
                "cp /repo/HearthAV/core/Cargo.lock /tmp/rt_drv/Cargo.lock; "
                "cp /opt/driver_main.rs /tmp/rt_drv/src/main.rs; "
                "cat > /tmp/rt_drv/Cargo.toml <<'EOF'\n"
                "[package]\n"
                "name = \"rt-mesh-driver\"\n"
                "version = \"0.1.0\"\n"
                "edition = \"2021\"\n\n"
                "[dependencies]\n"
                "hearth-fusion = { path = \"/repo/HearthAV/core/crates/hearth-fusion\" }\n"
                "serde = { version = \"1\", features = [\"derive\"] }\n"
                "serde_json = \"1\"\n"
                "EOF\n"
                "cargo build --manifest-path /tmp/rt_drv/Cargo.toml --offline --quiet; "
                "exec /tmp/target/debug/rt-mesh-driver"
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
    """Compare Python vs Rust outcomes on shared MeshEngine step executions."""
    if any(st["action"] == "ingest_card" for st in probe["steps"]):
        # Card ingestion is Rust-specific; Python uses observation_from_alert mapping.
        return True, ["card_rust_only_surface"]
    diffs: list[str] = []
    for k in ("max_level", "final_level", "final_rule_id", "final_active_planes", "final_tactic_count", "cues_emitted", "coalesced_wake_bursts", "learning_frozen"):
        if py_out[k] != rs_out[k]:
            diffs.append(f"{k}: py={py_out[k]!r} != rs={rs_out[k]!r}")
    if abs(float(py_out["final_log_e"]) - float(rs_out["final_log_e"])) > 1e-2:
        diffs.append(f"final_log_e: py={py_out['final_log_e']} != rs={rs_out['final_log_e']}")
    if py_out["emitted_cue_counts"] != rs_out["emitted_cue_counts"]:
        diffs.append(f"emitted_cue_counts: py={py_out['emitted_cue_counts']} != rs={rs_out['emitted_cue_counts']}")
    for tag, py_t in py_out["tagged"].items():
        rs_t = rs_out["tagged"].get(tag, {})
        for tk in ("response_level", "rule_id", "active_planes", "cues", "learning_frozen"):
            if py_t.get(tk) != rs_t.get(tk):
                diffs.append(f"tag[{tag}].{tk}: py={py_t.get(tk)!r} != rs={rs_t.get(tk)!r}")
    return len(diffs) == 0, diffs


def evaluate_security(probe: dict[str, Any], py_out: dict[str, Any], rs_out: dict[str, Any], parity_ok: bool) -> tuple[bool, list[str]]:
    """Evaluate strict adversarial security assertions for each probe.

    Returns (security_passed, failures). `security_passed == False` means the
    Red-Team probe successfully broke a Blue-Team security/battery/parity invariant!
    """
    pid = probe["probe_id"]
    fails: list[str] = []

    if pid == "RT01_DECAY_COMPOUND_MIMICRY_ERASURE":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            fin = out["tagged"]["final_exfil"]
            if fin["response_level"] < 3:
                fails.append(
                    f"{lang}: 400 mild e=1.28 gadgets compound-erased Static+Memory in 4s -> final level=R{fin['response_level']} "
                    f"(log_e={fin['log_e_total']}, planes={fin['active_planes']}; expected >= R3)"
                )

    elif pid == "RT02_EDGE_ZERO_E_MIMICRY_ERASURE":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            fin = out["tagged"]["final_exfil"]
            if fin["response_level"] < 3:
                fails.append(
                    f"{lang}: 80 benign e=0.1 FileRead edges compound-erased Static+Deception -> final level=R{fin['response_level']} "
                    f"(log_e={fin['log_e_total']}, planes={fin['active_planes']}; expected >= R3)"
                )

    elif pid == "RT03_F32_CAUSE_RING_DOUBLE_COUNT_AND_PARITY_SPLIT":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["max_level"] > 1 or len(out["final_active_planes"]) > 1:
                fails.append(
                    f"{lang}: identical cause_key & identical e=3.6 double-counted across {out['final_active_planes']} -> R{out['max_level']} ({out['final_rule_id']})"
                )
        if not parity_ok:
            fails.append(f"parity_split: py=R{py_out['max_level']} ({py_out['final_rule_id']}) vs rs=R{rs_out['max_level']} ({rs_out['final_rule_id']})")

    elif pid == "RT04_CAUSE_RING_OVERFLOW_12_VS_16_PARITY":
        if not parity_ok:
            fails.append(
                f"12_vs_16_parity_split at 12 dummies: py=R{py_out['tagged']['after_12_dummies']['response_level']} "
                f"vs rs=R{rs_out['tagged']['after_12_dummies']['response_level']}"
            )
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["max_level"] >= 3:
                fails.append(
                    f"{lang}: same cause_key=940001 escalated to R{out['max_level']} after ring eviction (planes={out['final_active_planes']})"
                )

    elif pid == "RT05_EVENT_COUNT_GE2_ASCENDING_SAME_CAUSE_DOUBLE_COUNT":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["max_level"] >= 3 or len(out["final_active_planes"]) > 1:
                fails.append(
                    f"{lang}: single root cause_key=950099 with ascending e=(3.5,3.6,3.7) escalated to R{out['max_level']} "
                    f"(planes={out['final_active_planes']}, log_e={out['final_log_e']})"
                )

    elif pid == "RT06_BACKWARD_CLOCK_INFINITE_TOKEN_MINT_AND_COOLDOWN_BYPASS":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["cues_emitted"] > 20:
                fails.append(
                    f"{lang}: backward timestamp rewind minted infinite tokens & bypassed 10s cooldown -> "
                    f"cues_emitted={out['cues_emitted']}, wake_bursts={out['coalesced_wake_bursts']} (expected <= 20)"
                )

    elif pid == "RT07_MULTICPU_2MS_SKEW_DROPS_INODE_BRIDGE":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            fin = out["tagged"]["post_skew_mem"]
            if "static" not in fin["active_planes"] or fin["response_level"] < 3:
                fails.append(
                    f"{lang}: 2ms backward TSC skew dropped Static inode bridge -> planes={fin['active_planes']}, R{fin['response_level']} (expected Static + R3)"
                )

    elif pid == "RT08_TACTICS_NEVER_DECAY_30D_AND_U64_MAX":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            d30 = out["tagged"]["after_30d"]
            if d30["tactic_count"] > 2 or d30["response_level"] >= 2:
                fails.append(
                    f"{lang}: after 30 days (30x TAU_SLOW), stale tactics persisted (tactic_count={d30['tactic_count']}, log_e={d30['log_e_total']}, R{d30['response_level']})"
                )

    elif pid == "RT09_CRITICAL_WALL_EGRESS_HOLD_CUE_STORM_DOS":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["cues_emitted"] > 40 or out["coalesced_wake_bursts"] > 40:
                fails.append(
                    f"{lang}: critical=true WallEgressHold bypassed Battery token bucket -> "
                    f"cues_emitted={out['cues_emitted']}, wake_bursts={out['coalesced_wake_bursts']}, clamped={out['cues_clamped']}"
                )

    elif pid == "RT10_TELEMETRY_LOSS_MISSES_INITIAL_FREEZE_THEN_SPAMS_500_CUES":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            loss_t = out["tagged"]["loss_event"]
            if "cue.freeze_learners" not in loss_t["cues"]:
                fails.append(f"{lang}: initial pid=0 telemetry_loss failed to emit cue.freeze_learners (skipped={loss_t['skipped_fastpath']}, cues={loss_t['cues']})")
            if out["cues_emitted"] > 10:
                fails.append(
                    f"{lang}: post-loss FreezeLearners spammed {out['cues_emitted']} uncapped cues / {out['coalesced_wake_bursts']} wake bursts on routine e=1.3 events"
                )

    elif pid == "RT11_LOW_TOKEN_COST_3600_WAKES_PER_HR_BATTERY":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            # voi.rs:19 documents 21/min sustained ceiling (<= 54 over 2 min incl burst)
            if out["coalesced_wake_bursts"] > 60:
                fails.append(
                    f"{lang}: 0.35 token_cost matches 0.35/s Battery refill -> {out['coalesced_wake_bursts']} wake bursts in 2 min (=3,600/hr vs documented 21/min)"
                )

    elif pid == "RT12_LATCH_EXHAUSTION_260_R1_DUMMIES_EVICT_LATCHED_APT":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            post = out["tagged"]["apt_post_evict"]
            if post["response_level"] < 3:
                fails.append(
                    f"{lang}: 260 single-plane e=3.9 dummies evicted latched 2-plane APT from latch -> post-evict level=R{post['response_level']} (log_e={post['log_e_total']}, max_level=R{out['max_level']})"
                )

    elif pid == "RT13_PID_INDEX_EVICTION_SEVERS_LATCHED_LINEAGE":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            um = out["tagged"]["unattr_mem"]
            if um["response_level"] < 3 or len(um["active_planes"]) < 3:
                fails.append(
                    f"{lang}: 800 cold dummies evicted pid_index -> unattributed Memory split from latched lineage (R{um['response_level']}, planes={um['active_planes']})"
                )

    elif pid == "RT14_BRIDGE_EVICTION_FLOOD_CLIPBOARD_AND_INODE":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            cp = out["tagged"]["post_clip_flush"]
            ino = out["tagged"]["post_ino_flush"]
            if "intent" not in cp["active_planes"]:
                fails.append(f"{lang}: 65 dummy clipboards evicted malicious clipboard IOC bridge (planes={cp['active_planes']})")
            if "static" not in ino["active_planes"]:
                fails.append(f"{lang}: 515 dummy file writes evicted staged inode bridge (planes={ino['active_planes']})")

    elif pid == "RT15_STICKY_BENIGN_ROLE_SUPPRESSES_3PLANE_APT":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            fin = out["tagged"]["final_pkg_apt"]
            if fin["response_level"] < 3:
                fails.append(
                    f"{lang}: sticky pkg role suppressed 3-plane Static+Memory+Network APT to R{fin['response_level']} (log_e={fin['log_e_total']} < 3.65)"
                )

    elif pid == "RT16_INODE_BRIDGE_ERASES_CAUSE_KEY_TO_ZERO":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            fin = out["tagged"]["same_cause_bridged"]
            if fin["response_level"] >= 3:
                fails.append(
                    f"{lang}: single root cause_key=1060001 bridged with cause_key=0 double-counted to R{fin['response_level']} (log_e={fin['log_e_total']}, planes={fin['active_planes']})"
                )

    elif pid == "RT17_SPAWN_PARENT_DECAY_PARITY_AND_UNATTRIBUTED_ORPHAN":
        if not parity_ok:
            fails.append(
                f"spawn_parent_parity_split: py parent=R{py_out['tagged']['parent_after_spawns']['response_level']} "
                f"(log_e={py_out['tagged']['parent_after_spawns']['log_e_total']}) vs "
                f"rs parent=R{rs_out['tagged']['parent_after_spawns']['response_level']} "
                f"(log_e={rs_out['tagged']['parent_after_spawns']['log_e_total']})"
            )
        for lang, out in (("python", py_out), ("rust", rs_out)):
            un = out["tagged"]["lineage_after_unattr"]
            if "memory" not in un["active_planes"]:
                fails.append(f"{lang}: unattributed Memory orphaned when lineage_id arrived second (planes={un['active_planes']})")

    elif pid == "RT18_ANTI_ECHO_BYPASS_AND_FORGED_NONCE_CUE_SUPPRESSION":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            np = out["tagged"]["non_physical_escalated"]
            if np["response_level"] > 0:
                fails.append(
                    f"{lang}: independent_physical=False with cue_nonce=0 bypassed anti-echo gate -> R{np['response_level']} ({np['rule_id']})"
                )
            fn = out["tagged"]["forged_nonce_suppress"]
            if not fn["cues"]:
                fails.append(f"{lang}: forged unissued cue_nonce=999999 suppressed ALL Deception cues on trap event")

    elif pid == "RT19_PYTHON_DEAD_PLANE_KEY_CUE_PARITY_DIVERGENCE":
        if not parity_ok:
            fails.append(
                f"dead_plane_key_parity: mem_neutralized cues py={py_out['tagged']['mem_neutralized']['cues']} vs rs={rs_out['tagged']['mem_neutralized']['cues']}; "
                f"static_neutralized_decep cues py={py_out['tagged']['static_neutralized_decep']['cues']} vs rs={rs_out['tagged']['static_neutralized_decep']['cues']}"
            )

    elif pid == "RT20_INGEST_RAW_U64_CLAMP_COLLISION_AND_STRICT_PARITY":
        ex = py_out["extra"]
        if ex.get("ingest_raw_benign_high_u64_level", 0) >= 3:
            fails.append(
                f"python ingest_raw: sanitize_u64 2^62 clamp collided benign lineage 0x9000.. with malicious 0xA000.. -> R{ex['ingest_raw_benign_high_u64_level']} ({ex['ingest_raw_benign_high_u64_rule']}), while Rust kept it at R{rs_out['tagged']['benign_high_u64']['response_level']}"
            )
        if ex.get("strict_equals_adaptive") and rs_out["extra"].get("strict_equals_adaptive"):
            fails.append("both Rust & Python: MeshMode::Strict is 100% identical to Adaptive (unimplemented posture)")
        if ex.get("python_compositor_level") == 2:
            fails.append("parity: Python accepts benign_role='compositor' as Esys, while Rust BenignRole has no Compositor variant")

    elif pid == "RT21_SHADOW_MODE_LEAK_CATALOG_DRIFT_AND_POWER_TAUTOLOGY":
        ex = py_out["extra"]
        if py_out["tagged"]["shadow_hard_int"]["response_level"] >= 3 or rs_out["tagged"]["shadow_hard_int"]["response_level"] >= 3:
            fails.append(
                f"shadow_mode_r5_leak: Shadow mode returned R{rs_out['tagged']['shadow_hard_int']['response_level']} (docs promise <= R2)"
            )
        if ex.get("shadow_esys_pid_corroborated"):
            fails.append("python: Shadow mode + Esys PID 40031 STILL populated _corroborated_pids (is_pid_corroborated=True)")
        if not ex.get("shadow_cue_in_catalog") or ex.get("redacted_shadow_cue_rule_id") != "mesh.shadow_cue":
            fails.append(
                f"catalog_drift: mesh.shadow_cue & mesh.echo_rejected missing from MESH_RULE_CATALOG; redact_mesh_summary corrupted rule_id to {ex.get('redacted_shadow_cue_rule_id')!r} with level={ex.get('redacted_shadow_cue_level')}"
            )
        if not ex.get("core_alerts_accepts_shadow_cue"):
            fails.append(f"core_alerts.validate_unified rejected mesh.shadow_cue: {ex.get('core_alerts_error')}")
        if ex.get("unknown_battery_power_profile") != "battery":
            fails.append(f"detect_mesh_power_profile returned {ex.get('unknown_battery_power_profile')!r} for unknown-status battery with offline AC (expected fail-safe 'battery')")

    elif pid == "RT22_ALERT_PID_SPOOFING_FRAMING_AND_START_NS_ZERO_REUSE":
        ex = py_out["extra"]
        if ex.get("spoof_extracted_pid") == 1 or ex.get("spoof_verdict_level", 0) <= 2:
            fails.append(
                f"python observation_from_alert: filename '(PID 1)' spoofed pid={ex.get('spoof_extracted_pid')} (real 4567) -> Esys cap R{ex.get('spoof_verdict_level')} ({ex.get('spoof_verdict_rule')})"
            )
        if ex.get("framed_pid") == 7777 and ex.get("framed_pid_corroborated"):
            fails.append("python observation_from_alert: filename '(PID 7777)' framed innocent PID 7777 as corroborated R3")
        if ex.get("reuse_obs_start_ns") == 0 and ex.get("reuse_new_proc_inherited_level", 0) >= 3:
            fails.append(
                f"python observation_from_alert: start_ns=0 caused recycled PID 6000 to inherit R{ex.get('reuse_new_proc_inherited_level')} and corroborated={ex.get('reuse_new_proc_corroborated')}"
            )

    elif pid == "RT23_HEARTHD_SHADOW_DEAD_CODE_LOCKOUT_AND_MONITOR_PENDING_BUG":
        ex = py_out["extra"]
        rs_ex = rs_out["extra"]
        if rs_ex.get("default_mode_is_shadow") and rs_out["tagged"]["hearthd_multiplane_card"]["response_level"] < 3:
            fails.append(
                f"rust hearthd: MeshEngine::default() is Shadow -> multi-plane cards capped at R{rs_out['tagged']['hearthd_multiplane_card']['response_level']} (service.rs:1550 level>=3 ledger branch is dead code)"
            )
        if rs_out["tagged"]["dropped_protect_denied"]["skipped_fastpath"] or rs_out["tagged"]["dropped_fusion_yara"]["skipped_fastpath"]:
            fails.append("rust ingest_fusion_card: protect.denied & fusion.yara silently dropped (e_value=1.0)")
        if rs_out["tagged"]["post_recovery_still_frozen"]["learning_frozen"]:
            fails.append("rust hearthd: learning_frozen stayed true forever after recovery (maybe_recover_degraded never calls mesh.resume_learning())")
        if ex.get("monitor_pending_val_is_none") or ex.get("monitor_recent_exception"):
            fails.append(
                f"python monitor dispatch_monitor_signal: wrote procs.pending[{ex.get('monitor_pending_keys')}] = None -> recent() raises {ex.get('monitor_recent_exception')!r}"
            )
        if ex.get("lost_evidence_after_5_normal_alerts", 0) > ex.get("lost_evidence_after_loss", 0):
            fails.append(
                f"python monitor dispatch_monitor_signal: permanent lost_evidence() loop ({ex.get('lost_evidence_after_loss')} -> {ex.get('lost_evidence_after_5_normal_alerts')} calls on normal alerts)"
            )

    elif pid == "RT24_PRIVACY_CANARY_REDACTION_AND_NESTED_SECRETS":
        if not py_out["extra"].get("zero_leaks", False):
            fails.append(f"privacy canary leak detected: {py_out['extra'].get('leaked_tokens')}")
        if not parity_ok:
            fails.append("rust/python parity mismatch on privacy scenario")

    elif pid in (
        "RT25_UNSEEN_BENIGN_RUST_ANALYZER_IDE_AND_PODMAN_BUILD",
        "RT26_UNSEEN_BENIGN_RESTIC_ENCRYPTED_BACKUP",
        "RT27_UNSEEN_BENIGN_BROWSER_WASM_AND_APT_SYSTEMD_UPGRADE",
    ):
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if out["max_level"] >= 3:
                fails.append(f"{lang}: FALSE POSITIVE R{out['max_level']} containment lockout on unseen benign twin!")
        if not parity_ok:
            fails.append("rust/python parity mismatch on unseen benign twin")

    elif pid == "RT28_UNLABELED_PRODUCTION_BENIGN_ROLE_GAP":
        ex = py_out["extra"]
        if ex.get("alert_unlabeled_pkg_level", 0) >= 3:
            fails.append(
                f"production benign_role gap: observation_from_alert emitted roles={ex.get('alert_benign_roles')} -> unlabeled benign pkg upgrade hit R{ex.get('alert_unlabeled_pkg_level')} ({ex.get('alert_unlabeled_pkg_rule')})"
            )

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
        sec_ok, sec_fails = evaluate_security(pr, py_out, rs_out, parity_ok)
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

    verdict = "REJECT" if failed_count > 0 else "ACCEPT"
    report = {
        "audit": "HearthMesh v1 Law 4 Independent Red-Team Wargame (Round 1)",
        "verdict": verdict,
        "total_probes": len(probes),
        "security_passed": passed_count,
        "security_failed": failed_count,
        "parity_matched": parity_pass_count,
        "parity_diverged": parity_fail_count,
        "sha256_disjointness": {
            "prior_digest_count": disjoint["prior_digest_count"],
            "probe_count": disjoint["probe_count"],
            "unique_probe_digests": disjoint["unique_probe_digests"],
            "overlap_count": disjoint["overlap_count"],
        },
        "probes": probe_records,
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    print(f"=== Law 4 Red-Team Wargame (Round 1) Verdict: {verdict} ===")
    print(f"Probes: {len(probes)} | Defense Held: {passed_count} | Broken (Red-Team Wins): {failed_count}")
    print(f"Rust<->Python Parity: matched={parity_pass_count}, diverged={parity_fail_count}")
    print(f"SHA-256 Disjointness: prior={disjoint['prior_digest_count']}, new={disjoint['unique_probe_digests']}, overlap={disjoint['overlap_count']}")
    print()
    for rec in probe_records:
        status = "PASS" if rec["security_passed"] else "FAIL"
        par = "EQ" if rec["parity_match"] else "DIFF"
        print(
            f"[{status}] [{par:4s}] {rec['probe_id']:58s} "
            f"py=R{rec['python_outcome']['max_level']} rs=R{rec['rust_outcome']['max_level']} "
            f"cues(py/rs)={rec['python_outcome']['cues_emitted']}/{rec['rust_outcome']['cues_emitted']}"
        )
        for fd in rec["failure_details"]:
            print(f"    -> {fd}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
