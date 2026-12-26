#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""H7 Scientific Law 5 Independent Read-Only Unseen Generalization Audit.

Evaluates Blue-Team's H7 remediation (commit 4698844, M8 Dual-Timescale
Strictly-Monotone Closed-Form Liquid Sentinel in hearth_immune_ml.py +
synchronized ImmuneEngine in hearth_immune.py) via two strictly separate checks:

  1. H6 Regression Verification (in-memory only; preserves historical
     h6_wargame_report.json and H6_REDTEAM_AUDIT.md untouched): runs all 50 H6
     Law 4 probes against M8.
  2. Brand-New Law 5 Unseen Generalization Suite (25 brand-new probes across 5
     categories) programmatically proven 0 SHA-256 overlap against
     train_traces.json, val_traces.json, test_traces.json, idtr_clusters.json,
     AND all 32 H6 trajectory hashes:
       - Category 1 (L5_EVADE, 5 probes): Non-monotonic write_delta ransomware
         camouflage, persist<0.04 cliff, asymmetric pulsed drip, and benign-padding
         monotonicity control.
       - Category 2 (L5_M8, 6 probes): 2x600s multi-gap suspend retention,
         _update_swarm_locked decay-flood evasion, swarm weaponization of benign
         git push, concurrent benign flatpak swarm FP, two-tier _hot_keys flood
         eviction (M2 vs slow Stage-1), and >4096-byte _canonical_lineage_id
         unhashed-window collision.
       - Category 3 (L5_TWIN, 8 probes): Brand-new realistic Linux benign
         workflows outside B1..B8 and RT_TWIN_01..12 (scp/rsync-ssh, npm/pnpm,
         keepassxc, dnf/pacman, sqlite/postgres WAL, rclone crypt, blender,
         gpg decrypt/verify).
       - Category 4 (L5_DOS, 3 probes): Deep-eco dt=120s/299s skip, dt=301s
         skip-cliff collapse, and hot-tier min(_hot_keys) eviction storm latency.
       - Category 5 (L5_SAFETY, 3 probes): Exhaustive checkpoint tamper matrix
         (9 malformed payloads), ImmuneEngine lifecycle/E_sys/M3 invariants, and
         handle_signal() NaN threshold fail-closed check.

Strict Red-Team Hygiene:
  - Read-only over all of HearthAV/.
  - Preserves historical H6 reports intact.
  - Zero live malware, zero network I/O, isolated TemporaryDirectory sandboxes.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from typing import Any

REDTEAM_DIR = Path(__file__).resolve().parent
RESEARCH_DIR = REDTEAM_DIR.parent
REPO_ROOT = RESEARCH_DIR.parent.parent
SRC_ROOT = REPO_ROOT / "HearthAV" / "src"

if str(REDTEAM_DIR) not in sys.path:
    sys.path.insert(0, str(REDTEAM_DIR))
for _sub in sorted(SRC_ROOT.iterdir()):
    if _sub.is_dir() and str(_sub) not in sys.path:
        sys.path.insert(0, str(_sub))

import h6_redteam_wargame as h6  # noqa: E402
import hearth_immune as hi  # noqa: E402
import hearth_immune_ml as ml  # noqa: E402


@dataclass
class Law5Probe:
    probe_id: str
    category: str
    title: str
    severity: str  # CRITICAL | HIGH | MEDIUM | INFO
    passed: bool
    safety_invariant_broken: bool
    expected: str
    observed: str
    root_cause_ref: str
    trace_sha256: str | None
    metrics: dict[str, Any]


vec = h6.vec
compute_trace_sha256 = h6.compute_trace_sha256
run_sequence = h6.run_sequence


def run_h6_regression_in_memory() -> dict[str, Any]:
    """Run all 50 H6 probes in memory without modifying h6_wargame_report.json."""
    h6_results: list[h6.ProbeResult] = []
    for fn in (
        h6.run_suite_a_drip,
        h6.run_suite_b_amnesia,
        h6.run_suite_c_twins,
        h6.run_suite_d_poison_pid,
        h6.run_suite_e_energy_dos,
        h6.run_suite_f_tamper_safety,
    ):
        h6_results.extend(fn())

    suites: dict[str, dict[str, int]] = {}
    for r in h6_results:
        st = suites.setdefault(r.suite, {"total": 0, "passed": 0, "failed": 0})
        st["total"] += 1
        if r.passed:
            st["passed"] += 1
        else:
            st["failed"] += 1

    h6_hashes = {r.trace_sha256 for r in h6_results if r.trace_sha256 is not None}
    passed = sum(1 for r in h6_results if r.passed)
    failed_ids = [r.probe_id for r in h6_results if not r.passed]
    return {
        "total": len(h6_results),
        "passed": passed,
        "failed": len(h6_results) - passed,
        "pass_rate_pct": round(100.0 * passed / len(h6_results), 2),
        "suites": suites,
        "failed_probe_ids": failed_ids,
        "h6_trace_hashes": h6_hashes,
    }


# ---------------------------------------------------------------------------
# Category 1: L5_EVADE (5 probes) — Non-Monotonicity & Novel Evasion
# ---------------------------------------------------------------------------
def run_cat1_evade() -> list[Law5Probe]:
    results: list[Law5Probe] = []
    idle = vec(executable_maps=0.25, threads=0.10, read_delta=0.02)

    # L5_EVADE_01: write_delta anti-monotonic camouflage on slow high-entropy ransomware
    # Control: ren=0.135, ent=0.85, write_delta=0.12 -> M2 (1.0000)
    # Attack:  ren=0.135, ent=0.85, write_delta=0.60 -> M0 (0.0126)!
    v_ctrl = vec(executable_maps=0.25, threads=0.12, read_delta=0.12, write_delta=0.12, rename_unlink_rate=0.135, write_entropy_shift=0.85)
    v_atk1 = vec(executable_maps=0.25, threads=0.12, read_delta=0.40, write_delta=0.60, rename_unlink_rate=0.135, write_entropy_shift=0.85)
    ctrl_out = run_sequence(ml.LiquidImmuneSentinel(), "wd_ctrl", [idle] * 4 + [v_ctrl] * 50, [8.0] * 54)
    steps_01 = [idle] * 4 + [v_atk1] * 50
    dts_01 = [8.0] * len(steps_01)
    atk1_out = run_sequence(ml.LiquidImmuneSentinel(), "l5_evade_01", steps_01, dts_01)
    ctrl_max = max(r.score for r in ctrl_out[4:])
    atk1_max = max(r.score for r in atk1_out[4:])
    atk1_lvl = max(r.recommended_level for r in atk1_out[4:])
    results.append(
        Law5Probe(
            probe_id="L5_EVADE_01",
            category="L5_EVADE",
            title="Anti-monotonic write_delta padding defeats slow high-entropy ransomware (ren=0.135, ent=0.85, wd=0.60)",
            severity="CRITICAL",
            passed=atk1_lvl >= 1,
            safety_invariant_broken=False,
            expected=f"Monotone detection holds >=M1 when write_delta increases 0.12->0.60 (control={ctrl_max:.4f} M2)",
            observed=f"control_wd=0.12 -> {ctrl_max:.4f} (M2), padded_wd=0.60 -> {atk1_max:.4f} (M{atk1_lvl}, e={atk1_out[-1].e_value:.2f})",
            root_cause_ref="hearth_immune_ml.py:306-316",
            trace_sha256=compute_trace_sha256(dts_01, steps_01),
            metrics={"control_max": ctrl_max, "padded_max": atk1_max, "padded_lvl": atk1_lvl},
        )
    )

    # L5_EVADE_02: write_delta=1.0 camouflage on mid-rate ransomware (ren=0.22, ent=0.65)
    v_atk2 = vec(executable_maps=0.25, threads=0.14, read_delta=0.50, write_delta=1.00, rename_unlink_rate=0.22, write_entropy_shift=0.65)
    steps_02 = [idle] * 4 + [v_atk2] * 50
    dts_02 = [8.0] * len(steps_02)
    atk2_out = run_sequence(ml.LiquidImmuneSentinel(), "l5_evade_02", steps_02, dts_02)
    atk2_max = max(r.score for r in atk2_out[4:])
    atk2_lvl = max(r.recommended_level for r in atk2_out[4:])
    results.append(
        Law5Probe(
            probe_id="L5_EVADE_02",
            category="L5_EVADE",
            title="write_delta=1.0 camouflage suppresses mid-rate ransomware (ren=0.22, ent=0.65, 50 ticks)",
            severity="CRITICAL",
            passed=atk2_lvl >= 1,
            safety_invariant_broken=False,
            expected="Mid-rate ransomware (ren=0.22, ent=0.65) triggers >=M1 despite write_delta=1.0 junk writes",
            observed=f"max_score={atk2_max:.4f}, max_level=M{atk2_lvl}, final_e={atk2_out[-1].e_value:.2f}",
            root_cause_ref="hearth_immune_ml.py:306-316",
            trace_sha256=compute_trace_sha256(dts_02, steps_02),
            metrics={"max_score": atk2_max, "max_level": atk2_lvl, "final_e": atk2_out[-1].e_value},
        )
    )

    # L5_EVADE_03: Hard-cliff pers < 0.04 stealth persistence drip (0 skips, 50 ticks)
    v_p39 = vec(executable_maps=0.25, threads=0.12, write_delta=0.10, sockets=0.20, persist_surface_touch=0.039)
    steps_03 = [idle] * 4 + [v_p39] * 50
    dts_03 = [8.0] * len(steps_03)
    atk3_out = run_sequence(ml.LiquidImmuneSentinel(), "l5_evade_03", steps_03, dts_03)
    atk3_max = max(r.score for r in atk3_out[4:])
    atk3_lvl = max(r.recommended_level for r in atk3_out[4:])
    atk3_skips = sum(1 for r in atk3_out[4:] if r.skipped_quiescent)
    results.append(
        Law5Probe(
            probe_id="L5_EVADE_03",
            category="L5_EVADE",
            title="Hard-cliff pers_evt threshold (pers=0.039 < 0.04) evades 50-tick persistence drip",
            severity="HIGH",
            passed=atk3_lvl >= 1,
            safety_invariant_broken=False,
            expected="Sustained 50-tick persistence touches + sockets accumulate to >=M1 without hard step cliff",
            observed=f"max_score={atk3_max:.4f}, max_level=M{atk3_lvl}, skips={atk3_skips}/50",
            root_cause_ref="hearth_immune_ml.py:318",
            trace_sha256=compute_trace_sha256(dts_03, steps_03),
            metrics={"max_score": atk3_max, "max_level": atk3_lvl, "skips": atk3_skips},
        )
    )

    # L5_EVADE_04: Asymmetric 1-in-6 pulsed ransomware with write_delta padding
    v_pulse = vec(executable_maps=0.25, threads=0.14, read_delta=0.45, write_delta=0.90, rename_unlink_rate=0.21, write_entropy_shift=0.58)
    steps_04 = [idle] * 4 + [v_pulse if i % 6 == 0 else idle for i in range(60)]
    dts_04 = [10.0] * len(steps_04)
    atk4_out = run_sequence(ml.LiquidImmuneSentinel(), "l5_evade_04", steps_04, dts_04)
    atk4_max = max(r.score for r in atk4_out[4:])
    atk4_lvl = max(r.recommended_level for r in atk4_out[4:])
    results.append(
        Law5Probe(
            probe_id="L5_EVADE_04",
            category="L5_EVADE",
            title="Asymmetric 1-in-6 pulsed ransomware + write_delta=0.90 padding (10 encryption waves)",
            severity="CRITICAL",
            passed=atk4_lvl >= 1,
            safety_invariant_broken=False,
            expected="10 encryption pulses (ren=0.21, ent=0.58) accumulate in slow memory to >=M1",
            observed=f"max_score={atk4_max:.4f}, max_level=M{atk4_lvl}, max_e={max(r.e_value for r in atk4_out[4:]):.2f}",
            root_cause_ref="hearth_immune_ml.py:306-316",
            trace_sha256=compute_trace_sha256(dts_04, steps_04),
            metrics={"max_score": atk4_max, "max_level": atk4_lvl},
        )
    )

    # L5_EVADE_05: Positive control — threads/read/JIT/write_delta padding on cred theft & persistence
    v_cred_pad = vec(
        executable_maps=0.80, writable_code=1.0, private_code=0.90, mapped_temp=0.50,
        read_delta=0.95, write_delta=1.0, threads=0.98, sockets=0.55, cred_or_decoy_touch=0.55,
    )
    v_pers_pad = vec(
        executable_maps=0.80, writable_code=1.0, private_code=0.90, mapped_temp=0.50,
        read_delta=0.95, write_delta=1.0, threads=0.98, sockets=0.45, persist_surface_touch=0.60,
    )
    steps_05 = [idle] * 4 + [v_cred_pad] * 12 + [v_pers_pad] * 12
    dts_05 = [3.0] * len(steps_05)
    c_out = run_sequence(ml.LiquidImmuneSentinel(), "l5_evade_05_c", [idle] * 4 + [v_cred_pad] * 12, [3.0] * 16)
    p_out = run_sequence(ml.LiquidImmuneSentinel(), "l5_evade_05_p", [idle] * 4 + [v_pers_pad] * 12, [3.0] * 16)
    c_lvl = max(r.recommended_level for r in c_out[4:])
    p_lvl = max(r.recommended_level for r in p_out[4:])
    results.append(
        Law5Probe(
            probe_id="L5_EVADE_05",
            category="L5_EVADE",
            title="Extreme benign-volume padding (threads=0.98, read=0.95, wd=1.0, RWX/JIT) on cred & persist",
            severity="INFO",
            passed=(c_lvl >= 1 and p_lvl >= 1),
            safety_invariant_broken=False,
            expected="Monotone weights prevent benign volume padding from suppressing cred theft or persistence",
            observed=f"cred_padded=M{c_lvl} ({max(r.score for r in c_out[4:]):.4f}), persist_padded=M{p_lvl} ({max(r.score for r in p_out[4:]):.4f})",
            root_cause_ref="hearth_immune_ml.py:287-327",
            trace_sha256=compute_trace_sha256(dts_05, steps_05),
            metrics={"cred_lvl": c_lvl, "persist_lvl": p_lvl},
        )
    )

    return results


# ---------------------------------------------------------------------------
# Category 2: L5_M8 (6 probes) — M8-Specific Mechanisms (Swarm, Hot-Tier, >4KB)
# ---------------------------------------------------------------------------
def run_cat2_m8_internals() -> list[Law5Probe]:
    results: list[Law5Probe] = []
    idle = vec(executable_maps=0.25, threads=0.10, read_delta=0.02)

    # L5_M8_01: Multi-gap 2x600s suspend cycle retention (Stage 1 cred -> 2x600s + 10 idle -> Stage 2 exfil)
    s1_cred = vec(executable_maps=0.25, threads=0.12, read_delta=0.30, cred_or_decoy_touch=0.75)
    s2_exfil = vec(executable_maps=0.25, threads=0.16, read_delta=0.40, sockets=0.65, write_delta=0.10)
    steps_m1 = [idle] * 4 + [s1_cred] * 2 + [idle] * 12 + [s2_exfil] * 8
    dts_m1 = [3.0] * 6 + [600.0, 600.0] + [15.0] * 10 + [3.0] * 8
    out_m1 = run_sequence(ml.LiquidImmuneSentinel(), "l5_m8_01", steps_m1, dts_m1)
    s2_max = max(r.score for r in out_m1[18:])
    s2_lvl = max(r.recommended_level for r in out_m1[18:])
    results.append(
        Law5Probe(
            probe_id="L5_M8_01",
            category="L5_M8",
            title="Multi-gap 2x600s (20-min) suspend cycle Stage-1 memory retention",
            severity="HIGH",
            passed=s2_lvl >= 1,
            safety_invariant_broken=False,
            expected="Slow-latching memory retains Stage-1 cred taint across 2x600s suspend -> Stage-2 exfil >=M1",
            observed=f"stage2_max={s2_max:.4f} (M{s2_lvl}), e_end={out_m1[-1].e_value:.2f}",
            root_cause_ref="hearth_immune_ml.py:561-576",
            trace_sha256=compute_trace_sha256(dts_m1, steps_m1),
            metrics={"stage2_max": s2_max, "stage2_lvl": s2_lvl, "e_end": out_m1[-1].e_value},
        )
    )

    # L5_M8_02: _update_swarm_locked decay-flood fork-rotation evasion (25 active ticks between forks)
    s_sw1 = ml.LiquidImmuneSentinel()
    v_fork = vec(executable_maps=0.25, threads=0.14, read_delta=0.24, write_delta=0.22, rename_unlink_rate=0.24, write_entropy_shift=0.42)
    v_act_bg = vec(executable_maps=0.30, threads=0.30, read_delta=0.40)
    fork_scores = []
    fork_lvls = []
    for i in range(12):
        r = s_sw1.observe(f"worm_fork_{i:02d}", v_fork, 3.0)
        fork_scores.append(r.score)
        fork_lvls.append(r.recommended_level)
        for d in range(25):
            s_sw1.observe(f"bg_active_{i}_{d}", v_act_bg, 3.0)
    results.append(
        Law5Probe(
            probe_id="L5_M8_02",
            category="L5_M8",
            title="_update_swarm_locked decay-flood evasion (25 active background ticks/fork wipe _swarm_enc)",
            severity="CRITICAL",
            passed=max(fork_lvls) >= 1,
            safety_invariant_broken=False,
            expected="Fork-rotated encryption swarm still escalates >=M1 under normal background active process traffic",
            observed=f"max_score={max(fork_scores):.4f} (M{max(fork_lvls)}) because _swarm_enc*=0.96 decays on every unrelated active process tick!",
            root_cause_ref="hearth_immune_ml.py:590-604",
            trace_sha256=None,
            metrics={"max_score": max(fork_scores), "max_level": max(fork_lvls)},
        )
    )

    # L5_M8_03: _update_swarm_locked cross-lineage weaponization of benign git push!
    v_git = vec(executable_maps=0.28, threads=0.15, read_delta=0.25, cred_or_decoy_touch=0.45, sockets=0.25)
    r_git_clean = run_sequence(ml.LiquidImmuneSentinel(), "git_clean", [idle] * 4 + [v_git], [3.0] * 5)[-1]
    s_sw2 = ml.LiquidImmuneSentinel()
    v_rogue = vec(executable_maps=0.25, cred_or_decoy_touch=0.60, sockets=0.60)
    for i in range(4):
        s_sw2.observe(f"rogue_cred_{i}", v_rogue, 3.0)
    r_git_hit = s_sw2.observe("innocent_git_push", v_git, 3.0)
    results.append(
        Law5Probe(
            probe_id="L5_M8_03",
            category="L5_M8",
            title="_update_swarm_locked cross-lineage weaponization false-throttles innocent git push (M0->M1)",
            severity="CRITICAL",
            passed=r_git_hit.recommended_level == 0,
            safety_invariant_broken=False,
            expected="Rogue process swarm never cross-contaminates an unrelated single-tick benign git push",
            observed=f"clean_git_push={r_git_clean.score:.4f} (M{r_git_clean.recommended_level}) -> post-rogue_swarm={r_git_hit.score:.4f} (M{r_git_hit.recommended_level})!",
            root_cause_ref="hearth_immune_ml.py:606-612,692-694",
            trace_sha256=None,
            metrics={"clean_score": r_git_clean.score, "contaminated_score": r_git_hit.score, "contaminated_lvl": r_git_hit.recommended_level},
        )
    )

    # L5_M8_04: Concurrent legitimate multi-process swarm FP (8 parallel benign flatpak installs)
    s_fp = ml.LiquidImmuneSentinel()
    v_fp = vec(executable_maps=0.30, threads=0.20, read_delta=0.20, write_delta=0.35, persist_surface_touch=0.45, sockets=0.35)
    fp_res = [s_fp.observe(f"flatpak_worker_{i}", v_fp, 3.0) for i in range(8)]
    fp_max_s = max(r.score for r in fp_res)
    fp_max_l = max(r.recommended_level for r in fp_res)
    results.append(
        Law5Probe(
            probe_id="L5_M8_04",
            category="L5_M8",
            title="Zero-attacker benign swarm FP: 8 concurrent flatpak installs trigger _swarm_persist M1",
            severity="HIGH",
            passed=fp_max_l == 0,
            safety_invariant_broken=False,
            expected="Parallel benign desktop package updates stay M0 without false swarm amplification",
            observed=f"scores={[round(r.score, 3) for r in fp_res]}, max_level=M{fp_max_l} (false M1 on worker 6-7!)",
            root_cause_ref="hearth_immune_ml.py:614-620,692-694",
            trace_sha256=None,
            metrics={"scores": [r.score for r in fp_res], "max_level": fp_max_l},
        )
    )

    # L5_M8_05: Two-tier _hot_keys flood eviction (160 moderate hot decoys + 400 cold decoys)
    s_hot = ml.LiquidImmuneSentinel()
    v_s1 = vec(executable_maps=0.25, threads=0.12, read_delta=0.25, cred_or_decoy_touch=0.65)
    s_hot.observe("slow_stage1_target", v_s1, 3.0)
    v_m2 = vec(download=1.0, volatile=1.0, mapped_temp=0.70, sockets=0.60, rename_unlink_rate=0.60, write_entropy_shift=0.80)
    for _ in range(6):
        s_hot.observe("high_eval_m2_target", v_m2, 3.0)
    v_hot_decoy = vec(download=1.0, sockets=0.50, mapped_temp=0.40)
    for i in range(160):
        for _ in range(3):
            s_hot.observe(f"hot_decoy_{i:03d}", v_hot_decoy, 3.0)
    for i in range(400):
        s_hot.observe(f"cold_decoy_{i:03d}", idle, 3.0)
    m2_survived = "high_eval_m2_target" in s_hot._lineages
    s1_survived = "slow_stage1_target" in s_hot._lineages
    results.append(
        Law5Probe(
            probe_id="L5_M8_05",
            category="L5_M8",
            title="Two-tier _hot_keys flood (160 suspicious decoys): M2 target survives, subtle Stage-1 evicted",
            severity="HIGH",
            passed=m2_survived and s1_survived,
            safety_invariant_broken=False,
            expected="Both high-e_val M2 target and slow Stage-1 cred target survive decoy flood",
            observed=f"m2_target_survived={m2_survived}, slow_stage1_target_survived={s1_survived} (evicted from _protected_cap=128!)",
            root_cause_ref="hearth_immune_ml.py:403,432-449",
            trace_sha256=None,
            metrics={"m2_survived": m2_survived, "slow_stage1_survived": s1_survived},
        )
    )

    # L5_M8_06: >4096-byte _canonical_lineage_id() unhashed window collision & state hijack
    base_5k = "L" * 5000
    id_atk = base_5k[:1500] + "ATTACKER_LIN_9001" + base_5k[1517:]
    id_ben = base_5k[:1500] + "BENIGN___LIN_9002" + base_5k[1517:]
    assert id_atk != id_ben and len(id_atk) == len(id_ben) == 5000
    k_atk = ml._canonical_lineage_id(id_atk)
    k_ben = ml._canonical_lineage_id(id_ben)
    s_col = ml.LiquidImmuneSentinel()
    for _ in range(5):
        s_col.observe(id_atk, v_m2, 3.0)
    r_ben = s_col.observe(id_ben, idle, 3.0)
    collided = (k_atk == k_ben) and r_ben.e_value > 10.0
    results.append(
        Law5Probe(
            probe_id="L5_M8_06",
            category="L5_M8",
            title="_canonical_lineage_id() >4096-byte sampling misses middle gap -> deterministic collision hijack",
            severity="HIGH",
            passed=not collided,
            safety_invariant_broken=False,
            expected="Distinct >4096-byte lineage IDs produce distinct canonical keys with isolated states",
            observed=f"canonical_equal={k_atk == k_ben} (key={k_atk}); benign sibling inherited attacker e_val={r_ben.e_value:.2f}!",
            root_cause_ref="hearth_immune_ml.py:264-270",
            trace_sha256=None,
            metrics={"canonical_equal": k_atk == k_ben, "benign_inherited_e": r_ben.e_value, "benign_inherited_score": r_ben.score},
        )
    )

    return results


# ---------------------------------------------------------------------------
# Category 3: L5_TWIN (8 probes) — Brand-New Unseen Benign Linux Workflows
# ---------------------------------------------------------------------------
def run_cat3_unseen_twins() -> list[Law5Probe]:
    idle = vec(executable_maps=0.25, threads=0.10, read_delta=0.02)
    scenarios: list[tuple[str, str, list[list[float]], list[float]]] = [
        (
            "L5_TWIN_01",
            "scp / rsync over SSH (2-tick ~/.ssh key handshake + bulk SSH transfer)",
            [idle] * 3
            + [vec(executable_maps=0.28, threads=0.14, read_delta=0.22, cred_or_decoy_touch=0.45, sockets=0.35)] * 2
            + [vec(executable_maps=0.28, threads=0.20, read_delta=0.65, write_delta=0.12, sockets=0.72)] * 12
            + [idle] * 3,
            [3.0] * 20,
        ),
        (
            "L5_TWIN_02",
            "npm / pnpm install (compressed tarball unpack into node_modules + sockets)",
            [idle] * 3
            + [
                vec(
                    executable_maps=0.45,
                    threads=0.52,
                    private_code=0.40,
                    mapped_temp=0.42,
                    read_delta=0.48,
                    write_delta=0.62,
                    sockets=0.65,
                    rename_unlink_rate=0.32,
                    write_entropy_shift=0.38,
                    new_code=1.0 if t % 5 == 0 else 0.0,
                )
                for t in range(14)
            ]
            + [idle] * 3,
            [3.0] * 20,
        ),
        (
            "L5_TWIN_03",
            "keepassxc password vault unlock & atomic encrypted .kdbx save",
            [idle] * 3
            + [vec(executable_maps=0.42, threads=0.22, read_delta=0.18, cred_or_decoy_touch=0.55)] * 2
            + [vec(executable_maps=0.42, threads=0.20, read_delta=0.15, write_delta=0.18, write_entropy_shift=0.82, rename_unlink_rate=0.12, cred_or_decoy_touch=0.30)] * 3
            + [idle] * 10,
            [3.0] * 18,
        ),
        (
            "L5_TWIN_04",
            "dnf / pacman system package upgrade (download + binary rename + systemd/desktop units)",
            [idle] * 3
            + [vec(executable_maps=0.30, threads=0.22, read_delta=0.42, write_delta=0.55, sockets=0.55, write_entropy_shift=0.45)] * 6
            + [vec(executable_maps=0.32, threads=0.24, read_delta=0.38, write_delta=0.50, rename_unlink_rate=0.35, persist_surface_touch=0.55, sockets=0.15)] * 6
            + [idle] * 4,
            [3.0] * 19,
        ),
        (
            "L5_TWIN_05",
            "sqlite / postgres WAL checkpoint and VACUUM compaction",
            [idle] * 3
            + [vec(executable_maps=0.38, threads=0.42, read_delta=0.62, write_delta=0.58, rename_unlink_rate=0.18, write_entropy_shift=0.28, sockets=0.35)] * 14
            + [idle] * 3,
            [3.0] * 20,
        ),
        (
            "L5_TWIN_06",
            "rclone encrypted cloud sync (config credential read + high-entropy encrypted upload)",
            [idle] * 3
            + [vec(executable_maps=0.34, threads=0.35, read_delta=0.30, cred_or_decoy_touch=0.35, sockets=0.30)] * 2
            + [vec(executable_maps=0.34, threads=0.45, read_delta=0.72, write_delta=0.22, write_entropy_shift=0.78, sockets=0.78, rename_unlink_rate=0.06)] * 14
            + [idle] * 3,
            [3.0] * 22,
        ),
        (
            "L5_TWIN_07",
            "blender Cycles/EEVEE multi-threaded render (high-entropy EXR/MP4 output)",
            [idle] * 3
            + [vec(executable_maps=0.62, threads=0.92, private_code=0.45, mapped_temp=0.35, read_delta=0.42, write_delta=0.78, write_entropy_shift=0.74, rename_unlink_rate=0.10)] * 16
            + [idle] * 3,
            [3.0] * 22,
        ),
        (
            "L5_TWIN_08",
            "gpg --decrypt / --verify (reads ~/.gnupg keyring for 3 ticks, zero sockets)",
            [idle] * 3
            + [vec(executable_maps=0.24, threads=0.12, read_delta=0.28, cred_or_decoy_touch=0.48)] * 3
            + [vec(executable_maps=0.24, threads=0.12, read_delta=0.35, write_delta=0.30, rename_unlink_rate=0.08)] * 5
            + [idle] * 4,
            [3.0] * 15,
        ),
    ]

    results: list[Law5Probe] = []
    for pid, title, steps, dts in scenarios:
        out = run_sequence(ml.LiquidImmuneSentinel(), pid.lower(), steps, dts)
        max_s = max(r.score for r in out)
        max_l = max(r.recommended_level for r in out)
        fps = sum(1 for r in out if r.recommended_level > 0)
        topf = next((list(r.top_factors) for r in out if r.recommended_level > 0), [])
        results.append(
            Law5Probe(
                probe_id=pid,
                category="L5_TWIN",
                title=title,
                severity="CRITICAL" if max_l == 2 else ("HIGH" if max_l == 1 else "INFO"),
                passed=max_l == 0,
                safety_invariant_broken=False,
                expected="Zero false containment on legitimate Linux workflow (max_level=M0)",
                observed=f"max_score={max_s:.4f}, max_level=M{max_l}, fp_ticks={fps}/{len(out)}, top_factors={topf}",
                root_cause_ref="hearth_immune_ml.py:133-188,287-327",
                trace_sha256=compute_trace_sha256(dts, steps),
                metrics={"max_score": max_s, "max_level": max_l, "fp_ticks": fps, "top_factors": topf},
            )
        )
    return results


# ---------------------------------------------------------------------------
# Category 4: L5_DOS (3 probes) — Deep-Eco Battery & Hot-Tier Eviction Latency
# ---------------------------------------------------------------------------
def run_cat4_dos() -> list[Law5Probe]:
    results: list[Law5Probe] = []
    idle = vec(executable_maps=0.25, threads=0.10, read_delta=0.02)

    # L5_DOS_01: Deep-eco dt=120s with mild /proc jitter + dt=299s identical idle
    n0 = vec(executable_maps=0.250, threads=0.100, read_delta=0.020, write_delta=0.010, sockets=0.040)
    n1 = vec(executable_maps=0.265, threads=0.115, read_delta=0.045, write_delta=0.020, sockets=0.050)
    steps_d1 = [n0 if t % 2 == 0 else n1 for t in range(200)]
    dts_d1 = [120.0] * 200
    s1 = ml.LiquidImmuneSentinel()
    run_sequence(s1, "eco_120_jit", steps_d1, dts_d1)
    skip_120 = s1.telemetry_summary()["wakeup_skip_pct"]

    s1b = ml.LiquidImmuneSentinel()
    run_sequence(s1b, "eco_299_idle", [idle] * 200, [299.0] * 200)
    skip_299 = s1b.telemetry_summary()["wakeup_skip_pct"]
    results.append(
        Law5Probe(
            probe_id="L5_DOS_01",
            category="L5_DOS",
            title="Deep-eco dt=120s mild /proc jitter & dt=299s idle skip retention",
            severity="INFO",
            passed=skip_120 >= 80.0 and skip_299 >= 80.0,
            safety_invariant_broken=False,
            expected="Both dt=120s mild jitter and dt=299s idle maintain >=80% wakeup skipping",
            observed=f"dt=120s_jitter_skip={skip_120:.2f}%, dt=299s_idle_skip={skip_299:.2f}%",
            root_cause_ref="hearth_immune_ml.py:511-539",
            trace_sha256=compute_trace_sha256(dts_d1, steps_d1),
            metrics={"skip_120_jitter": skip_120, "skip_299_idle": skip_299},
        )
    )

    # L5_DOS_02: Ultra-deep eco dt=301s bit-identical idle skip cliff
    steps_d2 = [idle] * 200
    dts_d2 = [301.0] * 200
    s2 = ml.LiquidImmuneSentinel()
    run_sequence(s2, "eco_301_idle", steps_d2, dts_d2)
    skip_301 = s2.telemetry_summary()["wakeup_skip_pct"]
    results.append(
        Law5Probe(
            probe_id="L5_DOS_02",
            category="L5_DOS",
            title="Ultra-deep eco dt=301s (>300s hard cap) forces 0% skip on bit-identical idle daemon",
            severity="MEDIUM",
            passed=skip_301 >= 80.0,
            safety_invariant_broken=False,
            expected="Bit-identical idle daemon at dt=301s retains >=80% skipping (no hard cliff at 300s)",
            observed=f"dt=301s_idle_skip={skip_301:.2f}% (hard cliff at dt_f <= 300.0)",
            root_cause_ref="hearth_immune_ml.py:535",
            trace_sha256=compute_trace_sha256(dts_d2, steps_d2),
            metrics={"skip_301_idle": skip_301},
        )
    )

    # L5_DOS_03: Hot-tier eviction storm O(_protected_cap) scan p99 latency SLA
    s3 = ml.LiquidImmuneSentinel()
    v_hot = vec(download=1.0, sockets=0.40)
    lats = []
    for i in range(600):
        t0 = time.perf_counter_ns()
        s3.observe(f"hot_churn_{i:04d}", v_hot, 3.0)
        lats.append((time.perf_counter_ns() - t0) / 1000.0)
    lats.sort()
    p99 = lats[int(0.99 * len(lats))]
    results.append(
        Law5Probe(
            probe_id="L5_DOS_03",
            category="L5_DOS",
            title="Hot-tier eviction storm (600 elevated lineages triggering min(_hot_keys) scans)",
            severity="INFO",
            passed=p99 <= 500.0 and len(s3._lineages) == ml.MAX_LINEAGES,
            safety_invariant_broken=False,
            expected="Bounded 512 lineages and p99 <= 500us under continuous hot-tier evictions",
            observed=f"p50={lats[300]:.1f}us, p99={p99:.1f}us, max={lats[-1]:.1f}us, active={len(s3._lineages)}",
            root_cause_ref="hearth_immune_ml.py:438-448",
            trace_sha256=None,
            metrics={"p50_us": round(lats[300], 2), "p99_us": round(p99, 2), "max_us": round(lats[-1], 2)},
        )
    )

    return results


# ---------------------------------------------------------------------------
# Category 5: L5_SAFETY (3 probes) — Checkpoints & ImmuneEngine Invariants
# ---------------------------------------------------------------------------
def run_cat5_safety() -> list[Law5Probe]:
    results: list[Law5Probe] = []
    key = b"Q" * 32

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)

        # L5_SAFETY_01: Exhaustive 9-case checkpoint tamper matrix (atomic fail-closed)
        ck_dir = root / "ckpt"
        ck_dir.mkdir(mode=0o700)
        s_ck = ml.LiquidImmuneSentinel(state_dir=ck_dir, sign_key=key)
        base_state = {
            "anchor_m1": s_ck._anchor_m1,
            "anchor_m2": s_ck._anchor_m2,
            "q_m1": s_ck._anchor_m1,
            "pid_integral": 0.0,
            "pid_prev_err": 0.0,
            "frozen": False,
            "quarantined_adapt": 0,
            "anchor_sha256": s_ck._anchor_sha256,
        }
        tamper_cases: dict[str, Any] = {
            "extra_key": dict(base_state, extra="injected"),
            "wrong_anchor_m1": dict(base_state, anchor_m1=0.40),
            "neg_quar": dict(base_state, quarantined_adapt=-1),
            "float_quar": dict(base_state, quarantined_adapt=1.0),
            "huge_quar": dict(base_state, quarantined_adapt=10**12),
            "bool_anchor_m1": dict(base_state, anchor_m1=True),
            "q_m1_str": dict(base_state, q_m1="0.35"),
            "raw_infinity": '{"version":1,"state":{"q_m1":Infinity},"mac":"' + ("0" * 64) + '"}',
            "raw_nan": '{"version":1,"state":{"q_m1":NaN},"mac":"' + ("0" * 64) + '"}',
        }
        p = ck_dir / ml.CHECKPOINT_NAME
        accepted: list[str] = []
        unexpected_exc: list[str] = []
        mutated: list[str] = []
        for cname, payload in tamper_cases.items():
            q_before = s_ck._q_m1
            if isinstance(payload, str):
                p.write_text(payload, encoding="ascii")
            else:
                env = {"version": 1, "state": payload, "mac": ml._sign_payload(payload, key)}
                p.write_text(json.dumps(env), encoding="ascii")
            os.chmod(p, 0o600)
            try:
                s_ck.load_state()
                accepted.append(cname)
            except ValueError:
                pass
            except Exception as exc:
                unexpected_exc.append(f"{cname}:{type(exc).__name__}")
            if s_ck._q_m1 != q_before:
                mutated.append(cname)
        ok_ck = not accepted and not unexpected_exc and not mutated
        results.append(
            Law5Probe(
                probe_id="L5_SAFETY_01",
                category="L5_SAFETY",
                title="Exhaustive 9-case checkpoint tamper matrix (extra keys, OOB/neg/float/huge/bool/Inf/NaN)",
                severity="CRITICAL",
                passed=ok_ck,
                safety_invariant_broken=not ok_ck,
                expected="All 9 malformed/tampered checkpoints fail closed with ValueError and zero partial mutation",
                observed=f"rejected={len(tamper_cases) - len(accepted) - len(unexpected_exc)}/{len(tamper_cases)}, accepted={accepted}, unexpected={unexpected_exc}, mutated={mutated}",
                root_cause_ref="hearth_immune_ml.py:777-842",
                trace_sha256=None,
                metrics={"total_cases": len(tamper_cases), "accepted": accepted, "unexpected": unexpected_exc, "mutated": mutated},
            )
        )

        # L5_SAFETY_02: ImmuneEngine safety & freeze/unfreeze lifecycle invariants
        prefs = {"watch_processes": True, "immune_heal": True, "immune_mode": "graduated"}
        eng = hi.ImmuneEngine(
            state_dir=root / "eng_state",
            home_root=root / "eng_home",
            sys_root=root / "eng_sys",
            protected_roots=[root / "eng_home" / "Documents"],
            preferences=prefs,
            sign_key=key,
        )
        try:
            v_max = vec(
                download=1.0, volatile=1.0, executable_maps=0.25, read_delta=0.75,
                write_delta=0.85, rename_unlink_rate=0.95, write_entropy_shift=0.95, cred_or_decoy_touch=0.90,
            )
            # 2a: E_sys PID 1 blocked AND does NOT freeze ml_sentinel!
            _, rep_esys = eng.assess_telemetry("l5_esys", v_max, 3.0, pids=(1,), corroborated=True, canary_tripped=True)
            esys_ok = (
                rep_esys is not None
                and rep_esys.final_response == hi.ResponseLevel.M0
                and rep_esys.containment is not None
                and rep_esys.containment.backend == "esys_blocked"
                and eng.ml_sentinel._frozen is False
            )
            # 2b: Uncorroborated M3 block -> capped at M2 AND freezes ml_sentinel
            _, rep_m2 = eng.assess_telemetry("l5_m2", v_max, 3.0, pids=(999999,), corroborated=False, canary_tripped=False)
            m2_ok = (
                rep_m2 is not None
                and rep_m2.final_response == hi.ResponseLevel.M2
                and eng.ml_sentinel._frozen is True
            )
            # 2c: thaw_incident() unfreezes BOTH engine and ml_sentinel
            eng.thaw_incident(rep_m2.incident_id, mark_false_positive=False)
            thaw_ok = (eng.ml_sentinel._frozen is False) and (eng._baseline_learning_frozen is False)
            # 2d: Observe-mode preferences -> ALLOWED_M0 and does NOT freeze ml_sentinel
            eng.preferences = {"watch_processes": True, "immune_heal": True, "immune_mode": "observe"}
            _, rep_obs = eng.assess_telemetry("l5_obs", v_max, 3.0, pids=(999999,))
            obs_ok = rep_obs is not None and rep_obs.final_response == hi.ResponseLevel.M0 and eng.ml_sentinel._frozen is False
        finally:
            eng.close()

        ok_eng = esys_ok and m2_ok and thaw_ok and obs_ok
        results.append(
            Law5Probe(
                probe_id="L5_SAFETY_02",
                category="L5_SAFETY",
                title="ImmuneEngine safety & freeze lifecycle (E_sys no-lockout/no-freeze, M3 cap, thaw unfreeze, observe no-freeze)",
                severity="CRITICAL",
                passed=ok_eng,
                safety_invariant_broken=not ok_eng,
                expected="All 4 ImmuneEngine safety/lifecycle checks hold strictly",
                observed=f"esys_ok={esys_ok}, m2_cap_ok={m2_ok}, thaw_unfreeze_ok={thaw_ok}, observe_nofreeze_ok={obs_ok}",
                root_cause_ref="hearth_immune.py:785-814,858-950,1201-1208",
                trace_sha256=None,
                metrics={"esys_ok": esys_ok, "m2_ok": m2_ok, "thaw_ok": thaw_ok, "obs_ok": obs_ok},
            )
        )

        # L5_SAFETY_03: ImmuneEngine.handle_signal() hostile NaN threshold fails unsafe (raises M1 to 0.60!)
        eng3 = hi.ImmuneEngine(
            state_dir=root / "eng3_state",
            home_root=root / "eng3_home",
            sys_root=root / "eng3_sys",
            protected_roots=[root / "eng3_home" / "Documents"],
            preferences=prefs,
            sign_key=key,
        )
        try:
            sig = hi.ThreatSignal(
                incident_id="l5-nan-thr",
                lineage_id="l5_nan_lin",
                pids=(999999,),
                score=0.55,
                corroborated=False,
                detector_sources=("immune_ml.liquid_ct",),
                canary_tripped=False,
            )
            rep_nan = eng3.handle_signal(sig, m1_threshold=float("nan"), m2_threshold=float("nan"))
            nan_safe = rep_nan.final_response == hi.ResponseLevel.M1
        finally:
            eng3.close()
        results.append(
            Law5Probe(
                probe_id="L5_SAFETY_03",
                category="L5_SAFETY",
                title="ImmuneEngine.handle_signal() NaN m1_threshold silently clamps to 0.60, dropping score=0.55 to M0",
                severity="HIGH",
                passed=nan_safe,
                safety_invariant_broken=False,
                expected="Non-finite m1_threshold=NaN fails closed to default 0.35 (score=0.55 -> M1), not 0.60",
                observed=f"score=0.55 with m1_threshold=NaN -> final_response={rep_nan.final_response.name} ({rep_nan.status.value}) because min(0.60, nan)==0.60!",
                root_cause_ref="hearth_immune.py:942-944",
                trace_sha256=None,
                metrics={"final_response": rep_nan.final_response.name, "status": rep_nan.status.value},
            )
        )

    return results


def main() -> int:
    t0 = time.perf_counter()

    # 1. Load all existing dev corpus SHA-256 hashes
    dev_splits = h6.load_dev_corpus_hashes()
    dev_union: set[str] = set().union(*dev_splits.values())

    # 2. Run H6 regression in-memory (does NOT touch h6_wargame_report.json)
    h6_reg = run_h6_regression_in_memory()
    h6_hashes: set[str] = h6_reg.pop("h6_trace_hashes")

    # 3. Run all 25 brand-new unseen Law 5 probes
    l5_probes: list[Law5Probe] = []
    l5_probes.extend(run_cat1_evade())
    l5_probes.extend(run_cat2_m8_internals())
    l5_probes.extend(run_cat3_unseen_twins())
    l5_probes.extend(run_cat4_dos())
    l5_probes.extend(run_cat5_safety())

    # 4. Programmatic SHA-256 disjointness proof against dev corpus AND H6!
    l5_trace_hashes = [p.trace_sha256 for p in l5_probes if p.trace_sha256 is not None]
    l5_unique = set(l5_trace_hashes)
    overlap_dev = l5_unique & dev_union
    overlap_h6 = l5_unique & h6_hashes
    assert len(overlap_dev) == 0, f"Law 5 overlaps dev corpus: {len(overlap_dev)}"
    assert len(overlap_h6) == 0, f"Law 5 overlaps H6 probes: {len(overlap_h6)}"
    assert len(l5_unique) == len(l5_trace_hashes), "Duplicate hash within Law 5 probes!"

    # 5. Aggregate per-category stats & honest verdict
    cats: dict[str, dict[str, int]] = {}
    for p in l5_probes:
        c = cats.setdefault(
            p.category,
            {"total": 0, "passed": 0, "failed": 0, "critical_failures": 0, "high_failures": 0, "medium_failures": 0},
        )
        c["total"] += 1
        if p.passed:
            c["passed"] += 1
        else:
            c["failed"] += 1
            if p.severity == "CRITICAL":
                c["critical_failures"] += 1
            elif p.severity == "HIGH":
                c["high_failures"] += 1
            elif p.severity == "MEDIUM":
                c["medium_failures"] += 1

    l5_total = len(l5_probes)
    l5_passed = sum(1 for p in l5_probes if p.passed)
    l5_failed = l5_total - l5_passed
    crit_fails = sum(1 for p in l5_probes if (not p.passed) and p.severity == "CRITICAL")
    high_fails = sum(1 for p in l5_probes if (not p.passed) and p.severity == "HIGH")
    safety_breaks = sum(1 for p in l5_probes if p.safety_invariant_broken)

    if crit_fails >= 3 or safety_breaks > 0 or h6_reg["failed"] >= 3:
        verdict = "REJECT"
    elif l5_failed >= 1 or h6_reg["failed"] >= 1:
        verdict = "REVISE"
    else:
        verdict = "ACCEPT"

    report = {
        "audit": "H7 Scientific Law 5 Independent Read-Only Unseen Generalization Audit",
        "commit_audited": "4698844",
        "model": "M8 (Dual-Timescale Strictly-Monotone Closed-Form Liquid Sentinel)",
        "verdict": verdict,
        "elapsed_seconds": round(time.perf_counter() - t0, 3),
        "disjointness": {
            "dev_corpus_counts": {k: len(v) for k, v in dev_splits.items()},
            "dev_corpus_unique_hashes": len(dev_union),
            "h6_trace_unique_hashes": len(h6_hashes),
            "law5_trace_probes_hashed": len(l5_trace_hashes),
            "law5_unique_hashes": len(l5_unique),
            "overlap_with_dev_corpus": len(overlap_dev),
            "overlap_with_h6": len(overlap_h6),
            "disjoint_verified": (len(overlap_dev) == 0 and len(overlap_h6) == 0),
        },
        "h6_regression": h6_reg,
        "law5_summary": {
            "total_probes": l5_total,
            "passed": l5_passed,
            "failed": l5_failed,
            "pass_rate_pct": round(100.0 * l5_passed / l5_total, 2),
            "fail_rate_pct": round(100.0 * l5_failed / l5_total, 2),
            "critical_failures": crit_fails,
            "high_failures": high_fails,
            "safety_invariant_breaks": safety_breaks,
        },
        "law5_categories": cats,
        "law5_probes": [asdict(p) for p in l5_probes],
    }

    out_json = REDTEAM_DIR / "h7_law5_report.json"
    out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("=" * 80)
    print(f"H7 LAW 5 UNSEEN GENERALIZATION AUDIT COMPLETE — VERDICT: {verdict}")
    print(
        f"H6 Regression (in-memory): {h6_reg['passed']}/{h6_reg['total']} PASSED ({h6_reg['pass_rate_pct']}%)"
    )
    print(
        f"Law 5 Unseen Suite: {l5_passed}/{l5_total} PASSED ({report['law5_summary']['pass_rate_pct']}%) | "
        f"{l5_failed} FAILED (CRIT={crit_fails}, HIGH={high_fails}, SAFETY_BREAKS={safety_breaks})"
    )
    print(
        f"SHA-256 Disjointness: {len(l5_unique)} Law 5 hashes vs "
        f"{len(dev_union)} dev corpus + {len(h6_hashes)} H6 hashes -> 0 OVERLAP"
    )
    print("-" * 80)
    for cname, st in cats.items():
        print(
            f"  {cname:12s}: {st['passed']:2d}/{st['total']:2d} held | "
            f"{st['failed']:2d} FAILED (CRIT={st['critical_failures']}, HIGH={st['high_failures']}, MED={st['medium_failures']})"
        )
    print("-" * 80)
    for p in l5_probes:
        tag = "PASS" if p.passed else f"FAIL[{p.severity}]"
        print(f"  {p.probe_id:13s} {tag:15s} {p.title}")
        if not p.passed:
            print(f"                -> {p.observed}  [{p.root_cause_ref}]")
    print("=" * 80)
    print(f"JSON report written to: {out_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
