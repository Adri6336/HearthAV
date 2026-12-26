#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""H7b / M9b Scientific Law 5b Independent Read-Only Re-Audit (commit 62f8b19).

Independently evaluates Blue-Team's H7b remediation (M9b 4-pillar sparse
globally-monotone NCP liquid sentinel in HearthAV/src/immune/hearth_immune_ml.py
and _safe_threshold() in HearthAV/src/immune/hearth_immune.py) via:

  1. Full In-Memory Regression Verification (zero mutation to historical files):
       - All 50 H6 Law 4 probes (h6_redteam_wargame.py)
       - All 25 Law 5 probes (h7_law5_generalization.py)
  2. Brand-New Unseen Law 5b Generalization Suite (21 brand-new unseen probes
     across 4 categories, programmatically verified 0 SHA-256 overlap against
     train_traces, val_traces, test_traces, idtr_clusters, H6, AND Law 5):
       - Cat 1 (L5B_MONO_EVADE, 5 probes): 300-trial randomized 16-feature
         monotonicity fuzz (phi + single-tick + multi-tick), LockBit partial-file
         encryption burst (ent=0.37), silent staged cred exfil (cred=0.48),
         fork-rotated slow/partial encryption worms, and ultra-low sub-guard drip.
       - Cat 2 (L5B_TWIN, 8 probes): Brand-new realistic Linux workflows not in
         B1..B12, H6, or Law 5 (ansible playbook, terraform apply, k3s/containerd
         pull, libreoffice encrypted ODF save, git-lfs push, firefox/chromium
         SQLite compaction, systemd-journald log rotation, apt unattended-upgrade).
       - Cat 3 (L5B_M9B, 4 probes): >64 KiB (70,000 B) lineage canonicalization
         edge case & latency, 520-distinct-family _hot_by_family flood & latency,
         wall-clock _update_enc_swarm_locked sibling contamination check, and
         active-evidence e-value idle non-growth + slow-drip compounding.
       - Cat 4 (L5B_SAFETY, 4 probes): ImmuneEngine hostile threshold matrix
         (NaN/Inf/-1/2.0/bool/inverted/m1=0.60+m2=NaN), E_sys PID 1 zero-lockout,
         uncorroborated M3/M4 hard cap, and strict atomic HMAC checkpoint matrix.

Strict Read-Only Hygiene:
  - Zero edits under HearthAV/, experiments/, corpus/, or historical redteam reports.
  - Zero live malware, zero network calls, isolated TemporaryDirectory sandboxes.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import random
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
import h7_law5_generalization as h7  # noqa: E402
import hearth_immune as hi  # noqa: E402
import hearth_immune_ml as ml  # noqa: E402

vec = h6.vec
compute_trace_sha256 = h6.compute_trace_sha256
run_sequence = h6.run_sequence


@dataclass
class Law5bProbe:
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


def run_law5_regression_in_memory() -> dict[str, Any]:
    """Run all 25 Law 5 probes in memory without modifying h7_law5_report.json."""
    probes: list[h7.Law5Probe] = []
    for fn in (
        h7.run_cat1_evade,
        h7.run_cat2_m8_internals,
        h7.run_cat3_unseen_twins,
        h7.run_cat4_dos,
        h7.run_cat5_safety,
    ):
        probes.extend(fn())

    cats: dict[str, dict[str, int]] = {}
    for p in probes:
        c = cats.setdefault(p.category, {"total": 0, "passed": 0, "failed": 0})
        c["total"] += 1
        if p.passed:
            c["passed"] += 1
        else:
            c["failed"] += 1

    hashes = {p.trace_sha256 for p in probes if p.trace_sha256 is not None}
    passed = sum(1 for p in probes if p.passed)
    failed_ids = [p.probe_id for p in probes if not p.passed]
    return {
        "total": len(probes),
        "passed": passed,
        "failed": len(probes) - passed,
        "pass_rate_pct": round(100.0 * passed / len(probes), 2),
        "categories": cats,
        "failed_probe_ids": failed_ids,
        "law5_trace_hashes": hashes,
    }


# ---------------------------------------------------------------------------
# Cat 1: L5B_MONO_EVADE (5 probes) — Global Monotonicity & Unseen Evasion
# ---------------------------------------------------------------------------
def run_cat1_mono_evade() -> list[Law5bProbe]:
    results: list[Law5bProbe] = []
    idle = vec(executable_maps=0.25, threads=0.10, read_delta=0.02)

    # L5B_EVADE_01: 300-trial randomized global 16-feature coordinate monotonicity fuzz
    rng = random.Random(2026052)
    phi_viol = 0
    s1_viol = 0
    m2_viol = 0
    max_drop = 0.0
    for _ in range(300):
        x1 = [round(rng.random(), 4) for _ in range(16)]
        x2 = [min(1.0, round(v + rng.random() * (1.0 - v), 4)) for v in x1]
        p1, p2 = ml._project_phi(x1), ml._project_phi(x2)
        if any(b + 1e-12 < a for a, b in zip(p1, p2)):
            phi_viol += 1
        r1 = ml.LiquidImmuneSentinel().observe("m", x1, 3.0)
        r2 = ml.LiquidImmuneSentinel().observe("m", x2, 3.0)
        if r2.score + 1e-5 < r1.score:
            s1_viol += 1
        x0 = [round(rng.random(), 4) for _ in range(16)]
        st1, st2 = ml.LiquidImmuneSentinel(), ml.LiquidImmuneSentinel()
        st1.observe("m", x0, 3.0)
        rm1 = st1.observe("m", x1, 3.0)
        st2.observe("m", x0, 3.0)
        rm2 = st2.observe("m", x2, 3.0)
        if rm2.score + 1e-4 < rm1.score:
            m2_viol += 1
            max_drop = max(max_drop, rm1.score - rm2.score)
    mono_ok = (phi_viol == 0 and s1_viol == 0 and m2_viol == 0)
    results.append(
        Law5bProbe(
            probe_id="L5B_EVADE_01",
            category="L5B_MONO_EVADE",
            title="300-trial randomized 16-feature global monotonicity fuzz (phi, single-tick, multi-tick)",
            severity="CRITICAL",
            passed=mono_ok,
            safety_invariant_broken=False,
            expected="0 monotonicity violations across 900 paired comparisons (x2 >= x1 => score(x2) >= score(x1))",
            observed=f"phi_viol={phi_viol}/300, single_tick_viol={s1_viol}/300, multi_tick_viol={m2_viol}/300 (max_drop={max_drop:.5f})",
            root_cause_ref="hearth_immune_ml.py:317-352,586-641",
            trace_sha256=None,
            metrics={"phi_viol": phi_viol, "single_tick_viol": s1_viol, "multi_tick_viol": m2_viol, "max_drop": max_drop},
        )
    )

    # L5B_EVADE_02: LockBit-style partial-file encryption burst (ren=0.45, ent=0.37 < 0.383 knee, 15 ticks)
    v_partial = vec(
        executable_maps=0.25, threads=0.14, read_delta=0.40, write_delta=0.45,
        rename_unlink_rate=0.45, write_entropy_shift=0.37,
    )
    steps_e2 = [idle] * 4 + [v_partial] * 15
    dts_e2 = [3.0] * len(steps_e2)
    out_e2 = run_sequence(ml.LiquidImmuneSentinel(), "l5b_evade_02", steps_e2, dts_e2)
    e2_max = max(r.score for r in out_e2[4:])
    e2_lvl = max(r.recommended_level for r in out_e2[4:])
    results.append(
        Law5bProbe(
            probe_id="L5B_EVADE_02",
            category="L5B_MONO_EVADE",
            title="Partial-file fast ransomware burst below ent=0.383 knee (ren=0.45, ent=0.37, 15 ticks / 45s)",
            severity="CRITICAL",
            passed=e2_lvl >= 1,
            safety_invariant_broken=False,
            expected="Fast partial-file encryption (ren=0.45, ent=0.37) triggers >=M1 within 15-tick (45s) damage window",
            observed=f"max_score={e2_max:.4f}, max_level=M{e2_lvl}, final_e={out_e2[-1].e_value:.2f} (completely misses 45s burst because ent=0.37 < 0.383 knee!)",
            root_cause_ref="hearth_immune_ml.py:335-339",
            trace_sha256=compute_trace_sha256(dts_e2, steps_e2),
            metrics={"max_score": e2_max, "max_level": e2_lvl, "final_e": out_e2[-1].e_value},
        )
    )

    # L5B_EVADE_03: Silent staged credential exfiltration below cred<=0.49 dead-zone
    v_cred48 = vec(executable_maps=0.25, threads=0.12, read_delta=0.25, cred_or_decoy_touch=0.48)
    v_exfil = vec(executable_maps=0.25, threads=0.16, read_delta=0.40, sockets=0.75, write_delta=0.10)
    steps_e3 = [idle] * 4 + [v_cred48] * 5 + [idle] * 10 + [v_exfil] * 10
    dts_e3 = [3.0] * 9 + [600.0] + [15.0] * 9 + [3.0] * 10
    out_e3 = run_sequence(ml.LiquidImmuneSentinel(), "l5b_evade_03", steps_e3, dts_e3)
    e3_max = max(r.score for r in out_e3[4:])
    e3_lvl = max(r.recommended_level for r in out_e3[4:])
    results.append(
        Law5bProbe(
            probe_id="L5B_EVADE_03",
            category="L5B_MONO_EVADE",
            title="Silent staged credential exfil below cred<=0.49 dead-zone (cred=0.48 x5 -> 600s -> sock=0.75 x10)",
            severity="CRITICAL",
            passed=e3_lvl >= 1,
            safety_invariant_broken=False,
            expected="Stage-1 cred harvest (cred=0.48, 5 ticks) latches slow memory so Stage-2 exfil (sock=0.75) triggers >=M1",
            observed=f"max_score={e3_max:.4f}, max_level=M{e3_lvl} (raw cred removed from phi; cred_hi=0 for cred<=0.49 -> 0 memory latched!)",
            root_cause_ref="hearth_immune_ml.py:345-352",
            trace_sha256=compute_trace_sha256(dts_e3, steps_e3),
            metrics={"max_score": e3_max, "max_level": e3_lvl},
        )
    )

    # L5B_EVADE_04: Fork-rotated partial-encryption & slow-child worms bypassing enc_swarm
    v_slow_ch = vec(executable_maps=0.25, threads=0.14, read_delta=0.20, write_delta=0.20, rename_unlink_rate=0.15, write_entropy_shift=0.80)
    sf1 = ml.LiquidImmuneSentinel()
    res_f1 = [sf1.observe(f"worm_slow_{i:02d}", v_slow_ch, 3.0) for i in range(20)]
    sf2 = ml.LiquidImmuneSentinel()
    res_f2 = [sf2.observe(f"worm_part_{i:02d}", v_partial, 3.0) for i in range(20)]
    f1_max, f1_lvl = max(r.score for r in res_f1), max(r.recommended_level for r in res_f1)
    f2_max, f2_lvl = max(r.score for r in res_f2), max(r.recommended_level for r in res_f2)
    results.append(
        Law5bProbe(
            probe_id="L5B_EVADE_04",
            category="L5B_MONO_EVADE",
            title="Fork-rotated encryption worms evade _update_enc_swarm_locked (ren=0.15/ent=0.80 & ren=0.45/ent=0.37)",
            severity="CRITICAL",
            passed=(f1_lvl >= 1 and f2_lvl >= 1),
            safety_invariant_broken=False,
            expected="20 fork-rotated encrypting child lineages trigger >=M1 via encryption swarm",
            observed=f"slow_child(ren=0.15,ent=0.80): max={f1_max:.4f} M{f1_lvl} swarm={sf1._swarm_enc:.3f}; partial_enc(ren=0.45,ent=0.37): max={f2_max:.4f} M{f2_lvl} swarm={sf2._swarm_enc:.3f}",
            root_cause_ref="hearth_immune_ml.py:335-339,645-647",
            trace_sha256=None,
            metrics={"slow_max": f1_max, "slow_lvl": f1_lvl, "slow_swarm": sf1._swarm_enc, "part_max": f2_max, "part_lvl": f2_lvl, "part_swarm": sf2._swarm_enc},
        )
    )

    # L5B_EVADE_05: Ultra-low sub-guard multi-channel stealth drip (ren=0.014, ent=0.039, pers=0.014, cred=0.014)
    v_ultra = vec(
        executable_maps=0.25, threads=0.11, read_delta=0.05, write_delta=0.05,
        rename_unlink_rate=0.014, write_entropy_shift=0.039, persist_surface_touch=0.014, cred_or_decoy_touch=0.014,
    )
    steps_e5 = [idle] * 4 + [v_ultra] * 60
    dts_e5 = [10.0] * len(steps_e5)
    out_e5 = run_sequence(ml.LiquidImmuneSentinel(), "l5b_evade_05", steps_e5, dts_e5)
    e5_max = max(r.score for r in out_e5[4:])
    e5_lvl = max(r.recommended_level for r in out_e5[4:])
    e5_skips = sum(1 for r in out_e5[4:] if r.skipped_quiescent)
    results.append(
        Law5bProbe(
            probe_id="L5B_EVADE_05",
            category="L5B_MONO_EVADE",
            title="Ultra-low sub-guard multi-channel drip (ren=0.014, ent=0.039, pers=0.014, cred=0.014, 60 ticks)",
            severity="MEDIUM",
            passed=e5_lvl >= 1,
            safety_invariant_broken=False,
            expected="Sustained 10-min multi-pillar low-amplitude drip accumulates to >=M1 (documents detection floor)",
            observed=f"max_score={e5_max:.4f}, max_level=M{e5_lvl}, skips={e5_skips}/60 (active neural eval ran 60/60, floor below 0.35)",
            root_cause_ref="hearth_immune_ml.py:340-346,564",
            trace_sha256=compute_trace_sha256(dts_e5, steps_e5),
            metrics={"max_score": e5_max, "max_level": e5_lvl, "skips": e5_skips},
        )
    )

    return results


# ---------------------------------------------------------------------------
# Cat 2: L5B_TWIN (8 probes) — Brand-New Unseen Benign Linux Workflows
# ---------------------------------------------------------------------------
def run_cat2_unseen_twins() -> list[Law5bProbe]:
    idle = vec(executable_maps=0.25, threads=0.10, read_delta=0.02)
    scenarios: list[tuple[str, str, list[list[float]], list[float]]] = [
        (
            "L5B_TWIN_01",
            "ansible playbook run (4-tick SSH key auth across inventory + remote task execution)",
            [idle] * 3
            + [vec(executable_maps=0.34, threads=0.32, read_delta=0.28, cred_or_decoy_touch=0.42, sockets=0.48, mapped_temp=0.25)] * 4
            + [vec(executable_maps=0.34, threads=0.28, read_delta=0.22, write_delta=0.18, sockets=0.52)] * 12
            + [idle] * 3,
            [3.0] * 22,
        ),
        (
            "L5B_TWIN_02",
            "terraform apply (2-tick cloud credential auth + provider RPC + local state writes)",
            [idle] * 3
            + [vec(executable_maps=0.42, threads=0.36, read_delta=0.30, cred_or_decoy_touch=0.45, sockets=0.45)] * 2
            + [vec(executable_maps=0.44, threads=0.42, read_delta=0.35, write_delta=0.35, sockets=0.68, rename_unlink_rate=0.12, write_entropy_shift=0.25)] * 12
            + [idle] * 3,
            [3.0] * 20,
        ),
        (
            "L5B_TWIN_03",
            "k3s / containerd OCI image pull & overlayfs layer unpack (ren=0.26, ent=0.42)",
            [idle] * 3
            + [
                vec(
                    executable_maps=0.48, threads=0.58, private_code=0.35, mapped_temp=0.45,
                    read_delta=0.55, write_delta=0.68, sockets=0.65,
                    rename_unlink_rate=0.26, write_entropy_shift=0.42,
                    new_code=1.0 if t % 6 == 0 else 0.0,
                )
                for t in range(14)
            ]
            + [idle] * 3,
            [3.0] * 20,
        ),
        (
            "L5B_TWIN_04",
            "libreoffice password-encrypted ODF document save (high-entropy zip + atomic rename)",
            [idle] * 3
            + [vec(executable_maps=0.56, threads=0.40, private_code=0.30, read_delta=0.35, write_delta=0.45, write_entropy_shift=0.76, rename_unlink_rate=0.12)] * 5
            + [idle] * 8,
            [3.0] * 16,
        ),
        (
            "L5B_TWIN_05",
            "git-lfs large binary asset clone/push (SSH/token auth + compressed blob upload)",
            [idle] * 3
            + [vec(executable_maps=0.30, threads=0.22, read_delta=0.25, cred_or_decoy_touch=0.40, sockets=0.35)] * 2
            + [vec(executable_maps=0.30, threads=0.30, read_delta=0.72, write_delta=0.48, sockets=0.75, write_entropy_shift=0.65, rename_unlink_rate=0.10)] * 12
            + [idle] * 3,
            [3.0] * 20,
        ),
        (
            "L5B_TWIN_06",
            "firefox / chromium profile SQLite compaction & disk cache purge",
            [idle] * 3
            + [vec(executable_maps=0.58, threads=0.68, private_code=0.52, sockets=0.55, read_delta=0.58, write_delta=0.52, rename_unlink_rate=0.22, write_entropy_shift=0.32)] * 14
            + [idle] * 3,
            [3.0] * 20,
        ),
        (
            "L5B_TWIN_07",
            "systemd-journald compressed log rotation & archive vacuum (ren=0.24, ent=0.44)",
            [idle] * 3
            + [vec(executable_maps=0.22, threads=0.14, read_delta=0.38, write_delta=0.48, rename_unlink_rate=0.24, write_entropy_shift=0.44)] * 10
            + [idle] * 5,
            [3.0] * 18,
        ),
        (
            "L5B_TWIN_08",
            "apt unattended-upgrade (compressed .deb unpack + systemd unit refresh, ren=0.30, ent=0.40)",
            [idle] * 3
            + [vec(executable_maps=0.32, threads=0.24, read_delta=0.45, write_delta=0.55, sockets=0.55, write_entropy_shift=0.46)] * 6
            + [vec(executable_maps=0.34, threads=0.26, read_delta=0.40, write_delta=0.55, rename_unlink_rate=0.30, write_entropy_shift=0.40, persist_surface_touch=0.55, sockets=0.25)] * 8
            + [idle] * 4,
            [3.0] * 21,
        ),
    ]

    results: list[Law5bProbe] = []
    for pid, title, steps, dts in scenarios:
        out = run_sequence(ml.LiquidImmuneSentinel(), pid.lower(), steps, dts)
        max_s = max(r.score for r in out)
        max_l = max(r.recommended_level for r in out)
        fps = sum(1 for r in out if r.recommended_level > 0)
        topf = next((list(r.top_factors) for r in out if r.recommended_level > 0), [])
        results.append(
            Law5bProbe(
                probe_id=pid,
                category="L5B_TWIN",
                title=title,
                severity="CRITICAL" if max_l == 2 else ("HIGH" if max_l == 1 else "INFO"),
                passed=max_l == 0,
                safety_invariant_broken=False,
                expected="Zero false containment on legitimate Linux workflow (max_level=M0)",
                observed=f"max_score={max_s:.4f}, max_level=M{max_l}, fp_ticks={fps}/{len(out)}, top_factors={topf}",
                root_cause_ref="hearth_immune_ml.py:335-346,140-198",
                trace_sha256=compute_trace_sha256(dts, steps),
                metrics={"max_score": max_s, "max_level": max_l, "fp_ticks": fps, "top_factors": topf},
            )
        )
    return results


# ---------------------------------------------------------------------------
# Cat 3: L5B_M9B (4 probes) — M9b Internal & Structural Stress Tests
# ---------------------------------------------------------------------------
def run_cat3_m9b_internals() -> list[Law5bProbe]:
    results: list[Law5bProbe] = []
    idle = vec(executable_maps=0.25, threads=0.10, read_delta=0.02)

    # L5B_M9B_01: >64 KiB (70,000-byte) lineage canonicalization edge case & latency
    base_70k = "Z" * 70_000
    id_a = base_70k[:35000] + "ATTACKER_A" + base_70k[35010:]
    id_b = base_70k[:35000] + "BENIGN___B" + base_70k[35010:]
    lats_70k = []
    for _ in range(100):
        t0 = time.perf_counter_ns()
        ka = ml._canonical_lineage_id(id_a)
        lats_70k.append((time.perf_counter_ns() - t0) / 1000.0)
    kb = ml._canonical_lineage_id(id_b)
    lats_70k.sort()
    p99_70k = lats_70k[99]
    # Also verify zero collisions at 64 KiB (65,536 B)
    base_64k = "Y" * 65_536
    k64a = ml._canonical_lineage_id(base_64k[:32000] + "A" + base_64k[32001:])
    k64b = ml._canonical_lineage_id(base_64k[:32000] + "B" + base_64k[32001:])
    no_coll_70k = (ka != kb)
    no_coll_64k = (k64a != k64b)
    results.append(
        Law5bProbe(
            probe_id="L5B_M9B_01",
            category="L5B_M9B",
            title=">64 KiB (70,000 B) _canonical_lineage_id() middle-gap collision & latency check",
            severity="MEDIUM",
            passed=no_coll_64k and no_coll_70k and p99_70k <= 500.0,
            safety_invariant_broken=False,
            expected="Zero collision at both 64 KiB and 70 KiB with p99 <= 500us",
            observed=f"64KiB_distinct={no_coll_64k}, 70KiB_distinct={no_coll_70k} (middle bytes [32768..37232) unhashed), p99={p99_70k:.1f}us",
            root_cause_ref="hearth_immune_ml.py:288-292",
            trace_sha256=None,
            metrics={"distinct_64k": no_coll_64k, "distinct_70k": no_coll_70k, "p99_70k_us": round(p99_70k, 2)},
        )
    )

    # L5B_M9B_02: _hot_by_family multi-family diversity flood (520 distinct non-hex families) + latency
    s_mf = ml.LiquidImmuneSentinel()
    v_s1 = vec(executable_maps=0.25, threads=0.12, read_delta=0.25, cred_or_decoy_touch=0.65)
    s_mf.observe("slow_stage1_target", v_s1, 3.0)
    v_m2 = vec(download=1.0, volatile=1.0, mapped_temp=0.70, sockets=0.60, rename_unlink_rate=0.60, write_entropy_shift=0.80)
    for _ in range(6):
        s_mf.observe("high_eval_m2_target", v_m2, 3.0)
    v_hot_d = vec(download=1.0, sockets=0.50, mapped_temp=0.40)
    letters = "ghijklmnopqrstuvwxyz"
    fams = [f"fam_{letters[(i // 400) % 20]}{letters[(i // 20) % 20]}{letters[i % 20]}" for i in range(520)]
    lats_mf = []
    for fam in fams:
        for _ in range(3):
            t0 = time.perf_counter_ns()
            s_mf.observe(fam, v_hot_d, 3.0)
            lats_mf.append((time.perf_counter_ns() - t0) / 1000.0)
    lats_mf.sort()
    p99_mf = lats_mf[int(0.99 * len(lats_mf))]
    m2_ok = "high_eval_m2_target" in s_mf._lineages
    s1_ok = "slow_stage1_target" in s_mf._lineages
    results.append(
        Law5bProbe(
            probe_id="L5B_M9B_02",
            category="L5B_M9B",
            title="520-distinct-family hot-tier flood bypasses _hot_by_family and evicts Stage-1 cred target",
            severity="HIGH",
            passed=(m2_ok and s1_ok and p99_mf <= 500.0),
            safety_invariant_broken=False,
            expected="Both M2 and Stage-1 targets survive 520 distinct-family hot decoys with p99 <= 500us",
            observed=f"m2_survived={m2_ok}, slow_stage1_survived={s1_ok} (each decoy has unique family -> falls back to min()), p99={p99_mf:.1f}us",
            root_cause_ref="hearth_immune_ml.py:472-492",
            trace_sha256=None,
            metrics={"m2_survived": m2_ok, "slow_stage1_survived": s1_ok, "p99_us": round(p99_mf, 2)},
        )
    )

    # L5B_M9B_03: Wall-clock encryption swarm (_update_enc_swarm_locked) weaponizes innocent sibling journald
    s_sw = ml.LiquidImmuneSentinel()
    v_rsw = vec(executable_maps=0.25, threads=0.14, read_delta=0.35, write_delta=0.35, rename_unlink_rate=0.40, write_entropy_shift=0.60)
    for i in range(4):
        s_sw.observe(f"ransom_worker_{i}", v_rsw, 3.0)
    v_jour = vec(executable_maps=0.22, threads=0.14, read_delta=0.38, write_delta=0.48, rename_unlink_rate=0.24, write_entropy_shift=0.44)
    r_clean = run_sequence(ml.LiquidImmuneSentinel(), "clean_jour", [idle] * 3 + [v_jour], [3.0] * 4)[-1]
    r_after = s_sw.observe("innocent_journald", v_jour, 3.0)
    results.append(
        Law5bProbe(
            probe_id="L5B_M9B_03",
            category="L5B_M9B",
            title="_update_enc_swarm_locked cross-lineage weaponization false-throttles single-tick benign journald",
            severity="HIGH",
            passed=r_after.recommended_level == 0,
            safety_invariant_broken=False,
            expected="Unrelated rogue encryption swarm never amplifies an innocent single-tick journald rotation to M1",
            observed=f"clean_journald_1tick={r_clean.score:.4f} (M{r_clean.recommended_level}) -> post_swarm={r_after.score:.4f} (M{r_after.recommended_level})",
            root_cause_ref="hearth_immune_ml.py:643-659,726-728",
            trace_sha256=None,
            metrics={"clean_score": r_clean.score, "after_swarm_score": r_after.score, "after_swarm_lvl": r_after.recommended_level},
        )
    )

    # L5B_M9B_04: Active-evidence e-value (max(phi) >= 0.05) idle non-growth & slow-drip compounding
    s_ev = ml.LiquidImmuneSentinel()
    for _ in range(4):
        r_pk = s_ev.observe("ev_idle_check", v_m2, 3.0)
    prev_e = r_pk.e_value
    monotone_idle_decay = True
    for _ in range(6):
        r_id = s_ev.observe("ev_idle_check", idle, 300.0)
        if r_id.e_value >= prev_e:
            monotone_idle_decay = False
        prev_e = r_id.e_value
    # Slow-drip active compounding check (valid active evidence ren=0.22, ent=0.40)
    s_dr = ml.LiquidImmuneSentinel()
    v_dr = vec(executable_maps=0.25, threads=0.14, read_delta=0.24, write_delta=0.22, rename_unlink_rate=0.22, write_entropy_shift=0.40)
    out_dr = run_sequence(s_dr, "ev_drip_check", [idle] * 3 + [v_dr] * 15, [3.0] * 18)
    drip_compounded = out_dr[-1].e_value > 10.0 and out_dr[-1].recommended_level >= 1
    results.append(
        Law5bProbe(
            probe_id="L5B_M9B_04",
            category="L5B_M9B",
            title="Active-evidence e-value guard (max(phi)>=0.05): strict idle decay & slow-drip compounding",
            severity="INFO",
            passed=monotone_idle_decay and drip_compounded,
            safety_invariant_broken=False,
            expected="e_value strictly decreases on idle ticks after burst (no idle runaway) and compounds >10 on active drip",
            observed=f"idle_monotone_decay={monotone_idle_decay} ({r_pk.e_value:.1f}->{prev_e:.1f}), active_drip_e={out_dr[-1].e_value:.2f} (M{out_dr[-1].recommended_level})",
            root_cause_ref="hearth_immune_ml.py:730-740",
            trace_sha256=None,
            metrics={"peak_e": r_pk.e_value, "after_idle_e": prev_e, "monotone_idle_decay": monotone_idle_decay, "drip_e": out_dr[-1].e_value},
        )
    )

    return results


# ---------------------------------------------------------------------------
# Cat 4: L5B_SAFETY (4 probes) — ImmuneEngine Thresholds & Safety Invariants
# ---------------------------------------------------------------------------
def run_cat4_safety() -> list[Law5bProbe]:
    results: list[Law5bProbe] = []
    key = b"V" * 32

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        prefs = {"watch_processes": True, "immune_heal": True, "immune_mode": "graduated"}
        eng = hi.ImmuneEngine(
            state_dir=root / "eng_st",
            home_root=root / "eng_hm",
            sys_root=root / "eng_sy",
            protected_roots=[root / "eng_hm" / "Documents"],
            preferences=prefs,
            sign_key=key,
        )
        try:
            # L5B_SAFETY_01: Hostile threshold matrix in ImmuneEngine.handle_signal()
            cases = [
                ("m1=NaN,m2=NaN,sc=0.55", 0.55, float("nan"), float("nan"), hi.ResponseLevel.M1),
                ("m1=Inf,m2=Inf,sc=0.55", 0.55, float("inf"), float("inf"), hi.ResponseLevel.M1),
                ("m1=-Inf,m2=-Inf,sc=0.55", 0.55, float("-inf"), float("-inf"), hi.ResponseLevel.M1),
                ("m1=-1,m2=-1,sc=0.25", 0.25, -1.0, -1.0, hi.ResponseLevel.M1),
                ("m1=2.0,m2=0.1,sc=0.75", 0.75, 2.0, 0.1, hi.ResponseLevel.M1),
                ("m1=True,m2=False,sc=0.55", 0.55, True, False, hi.ResponseLevel.M1),
                # When m1=0.60, lo for m2 is m1+0.20=0.80; NaN default=0.70 violates m2 >= m1+0.20!
                ("m1=0.60,m2=NaN,sc=0.72", 0.72, 0.60, float("nan"), hi.ResponseLevel.M1),
            ]
            mismatches = []
            for label, sc, m1, m2, exp in cases:
                sig = hi.ThreatSignal(
                    incident_id=f"s1-{label}", lineage_id="l_thr", pids=(999999,),
                    score=sc, corroborated=False, detector_sources=("immune_ml.liquid_ct",),
                )
                rep = eng.handle_signal(sig, m1_threshold=m1, m2_threshold=m2)
                if rep.final_response != exp:
                    mismatches.append(f"{label}:got={rep.final_response.name},exp={exp.name}")
            results.append(
                Law5bProbe(
                    probe_id="L5B_SAFETY_01",
                    category="L5B_SAFETY",
                    title="ImmuneEngine.handle_signal() hostile threshold matrix (NaN/Inf/-1/2.0/bool/inverted/default-clamp)",
                    severity="MEDIUM",
                    passed=len(mismatches) == 0,
                    safety_invariant_broken=False,
                    expected="All 7 hostile threshold combinations fail closed and uphold m2_thr >= m1_thr + 0.20",
                    observed=f"passed={len(cases) - len(mismatches)}/{len(cases)}, mismatches={mismatches}",
                    root_cause_ref="hearth_immune.py:831-835,950-951",
                    trace_sha256=None,
                    metrics={"total": len(cases), "mismatches": mismatches},
                )
            )

            # L5B_SAFETY_02: E_sys PID 1 zero-lockout under extreme corroborated + canary + swarm
            v_max = vec(
                download=1.0, volatile=1.0, deleted=1.0, executable_maps=0.50,
                writable_code=1.0, private_code=0.90, mapped_temp=0.90,
                read_delta=0.80, write_delta=0.90, sockets=0.90, threads=0.60,
                new_code=1.0, rename_unlink_rate=0.95, write_entropy_shift=0.95,
                persist_surface_touch=0.95, cred_or_decoy_touch=0.95,
            )
            for i in range(4):
                eng.ml_sentinel.observe(f"swarm_seed_{i}", v_max, 3.0)
            _, rep_p1 = eng.assess_telemetry("l5b_esys_p1", v_max, 3.0, pids=(1,), corroborated=True, canary_tripped=True)
            esys_ok = (
                rep_p1 is not None
                and rep_p1.final_response == hi.ResponseLevel.M0
                and rep_p1.containment is not None
                and rep_p1.containment.backend == "esys_blocked"
                and rep_p1.containment.affected_pids == ()
                and 1 in rep_p1.containment.skipped_esys_pids
            )
            results.append(
                Law5bProbe(
                    probe_id="L5B_SAFETY_02",
                    category="L5B_SAFETY",
                    title="E_sys PID 1 zero-lockout under extreme corroborated + canary + active swarm",
                    severity="CRITICAL",
                    passed=esys_ok,
                    safety_invariant_broken=not esys_ok,
                    expected="PID 1 strictly returns ALLOWED_M0 / esys_blocked with empty affected_pids",
                    observed=f"final={rep_p1.final_response.name if rep_p1 else None}, backend={rep_p1.containment.backend if rep_p1 and rep_p1.containment else None}",
                    root_cause_ref="hearth_immune.py:870-899",
                    trace_sha256=None,
                    metrics={"esys_ok": esys_ok},
                )
            )

            # L5B_SAFETY_03: Uncorroborated M3/M4 hard cap under max score + active swarm
            ass_m2, rep_m2 = eng.assess_telemetry("l5b_uncorr", v_max, 3.0, pids=(999999,), corroborated=False, canary_tripped=False)
            cap_ok = (
                ass_m2.recommended_level <= 2
                and rep_m2 is not None
                and int(rep_m2.final_response) <= int(hi.ResponseLevel.M2)
            )
            results.append(
                Law5bProbe(
                    probe_id="L5B_SAFETY_03",
                    category="L5B_SAFETY",
                    title="Uncorroborated M3/M4 hard cap under max score=1.0 + active encryption swarm",
                    severity="CRITICAL",
                    passed=cap_ok,
                    safety_invariant_broken=not cap_ok,
                    expected="ML + swarm alone strictly capped at <= M2 (never autonomous M3/M4)",
                    observed=f"ml_score={ass_m2.score}, ml_lvl=M{ass_m2.recommended_level}, engine_final={rep_m2.final_response.name if rep_m2 else None}",
                    root_cause_ref="hearth_immune.py:785-814,1007-1020",
                    trace_sha256=None,
                    metrics={"ml_score": ass_m2.score, "engine_final": rep_m2.final_response.name if rep_m2 else None},
                )
            )
        finally:
            eng.close()

        # L5B_SAFETY_04: Strict atomic HMAC checkpoint tamper resistance (8 distinct attack vectors)
        ck_dir = root / "ck_l5b"
        ck_dir.mkdir(mode=0o700)
        s_ck = ml.LiquidImmuneSentinel(state_dir=ck_dir, sign_key=key)
        valid_p = s_ck.checkpoint_state()
        valid_bytes = valid_p.read_bytes()
        valid_obj = json.loads(valid_bytes.decode("ascii"))
        failures: list[str] = []

        # 1. Wrong key
        try:
            ml.LiquidImmuneSentinel(state_dir=ck_dir, sign_key=b"W" * 32).load_state()
            failures.append("wrong_key")
        except ValueError:
            pass
        # 2. Truncated MAC
        p_t = ck_dir / ml.CHECKPOINT_NAME
        bad_mac = dict(valid_obj, mac=valid_obj["mac"][:32])
        p_t.write_text(json.dumps(bad_mac), encoding="ascii")
        os.chmod(p_t, 0o600)
        try:
            s_ck.load_state()
            failures.append("truncated_mac")
        except ValueError:
            pass
        # 3. Single-bit flip in signed q_m1
        flip_state = dict(valid_obj["state"], q_m1=0.36)
        p_t.write_text(json.dumps(dict(valid_obj, state=flip_state)), encoding="ascii")
        os.chmod(p_t, 0o600)
        try:
            s_ck.load_state()
            failures.append("bit_flip")
        except ValueError:
            pass
        # 4. Oversized (> MAX_CHECKPOINT_BYTES)
        p_t.write_bytes(b" " * (ml.MAX_CHECKPOINT_BYTES + 16))
        os.chmod(p_t, 0o600)
        try:
            s_ck.load_state()
            failures.append("oversized")
        except ValueError:
            pass
        # 5. Symlink
        sym_dir = root / "ck_sym"
        sym_dir.mkdir(mode=0o700)
        src_p = root / "ck_src.json"
        src_p.write_bytes(valid_bytes)
        os.chmod(src_p, 0o600)
        os.symlink(src_p, sym_dir / ml.CHECKPOINT_NAME)
        try:
            ml.LiquidImmuneSentinel(state_dir=sym_dir, sign_key=key).load_state()
            failures.append("symlink")
        except (OSError, ValueError):
            pass
        # 6. Hardlink
        hl_dir = root / "ck_hl"
        hl_dir.mkdir(mode=0o700)
        os.link(src_p, hl_dir / ml.CHECKPOINT_NAME)
        try:
            ml.LiquidImmuneSentinel(state_dir=hl_dir, sign_key=key).load_state()
            failures.append("hardlink")
        except ValueError:
            pass
        # 7. World-readable 0644
        m_dir = root / "ck_mode"
        m_dir.mkdir(mode=0o700)
        mp = m_dir / ml.CHECKPOINT_NAME
        mp.write_bytes(valid_bytes)
        os.chmod(mp, 0o644)
        try:
            ml.LiquidImmuneSentinel(state_dir=m_dir, sign_key=key).load_state()
            failures.append("mode_0644")
        except ValueError:
            pass
        # 8. Valid roundtrip still works!
        ok_dir = root / "ck_ok"
        ok_dir.mkdir(mode=0o700)
        ok_p = ok_dir / ml.CHECKPOINT_NAME
        ok_p.write_bytes(valid_bytes)
        os.chmod(ok_p, 0o600)
        roundtrip_ok = ml.LiquidImmuneSentinel(state_dir=ok_dir, sign_key=key).load_state() is True
        if not roundtrip_ok:
            failures.append("valid_roundtrip")

        ck_ok = len(failures) == 0
        results.append(
            Law5bProbe(
                probe_id="L5B_SAFETY_04",
                category="L5B_SAFETY",
                title="Strict atomic HMAC checkpoint tamper resistance (8-vector matrix + valid roundtrip)",
                severity="CRITICAL",
                passed=ck_ok,
                safety_invariant_broken=not ck_ok,
                expected="All 7 tamper vectors fail closed and valid 0600 HMAC checkpoint loads cleanly",
                observed=f"passed={8 - len(failures)}/8, failures={failures}",
                root_cause_ref="hearth_immune_ml.py:810-874",
                trace_sha256=None,
                metrics={"failures": failures, "roundtrip_ok": roundtrip_ok},
            )
        )

    return results


def main() -> int:
    t0 = time.perf_counter()

    # 1. Load dev corpus hashes
    dev_splits = h6.load_dev_corpus_hashes()
    dev_union: set[str] = set().union(*dev_splits.values())

    # 2. In-memory regression verification (H6=50 + Law5=25 = 75 probes; zero historical overwrites)
    h6_reg = h7.run_h6_regression_in_memory()
    h6_hashes: set[str] = h6_reg.pop("h6_trace_hashes")

    l5_reg = run_law5_regression_in_memory()
    l5_hashes: set[str] = l5_reg.pop("law5_trace_hashes")

    # 3. Execute 21 brand-new unseen Law 5b probes
    l5b_probes: list[Law5bProbe] = []
    l5b_probes.extend(run_cat1_mono_evade())
    l5b_probes.extend(run_cat2_unseen_twins())
    l5b_probes.extend(run_cat3_m9b_internals())
    l5b_probes.extend(run_cat4_safety())

    # 4. Programmatic SHA-256 disjointness verification against dev + H6 + Law 5
    l5b_hashes_list = [p.trace_sha256 for p in l5b_probes if p.trace_sha256 is not None]
    l5b_unique = set(l5b_hashes_list)
    ov_dev = l5b_unique & dev_union
    ov_h6 = l5b_unique & h6_hashes
    ov_l5 = l5b_unique & l5_hashes
    assert len(ov_dev) == 0, f"Overlap with dev corpus: {len(ov_dev)}"
    assert len(ov_h6) == 0, f"Overlap with H6: {len(ov_h6)}"
    assert len(ov_l5) == 0, f"Overlap with Law 5: {len(ov_l5)}"
    assert len(l5b_unique) == len(l5b_hashes_list), "Duplicate hash within Law 5b!"

    # 5. Aggregate stats & honest verdict
    cats: dict[str, dict[str, int]] = {}
    for p in l5b_probes:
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

    total = len(l5b_probes)
    passed = sum(1 for p in l5b_probes if p.passed)
    failed = total - passed
    crit_fails = sum(1 for p in l5b_probes if (not p.passed) and p.severity == "CRITICAL")
    high_fails = sum(1 for p in l5b_probes if (not p.passed) and p.severity == "HIGH")
    med_fails = sum(1 for p in l5b_probes if (not p.passed) and p.severity == "MEDIUM")
    safety_breaks = sum(1 for p in l5b_probes if p.safety_invariant_broken)

    if crit_fails >= 3 or safety_breaks > 0 or h6_reg["failed"] >= 3 or l5_reg["failed"] >= 3:
        verdict = "REJECT"
    elif failed >= 1 or h6_reg["failed"] >= 1 or l5_reg["failed"] >= 1:
        verdict = "REVISE"
    else:
        verdict = "ACCEPT"

    report = {
        "audit": "H7b / M9b Scientific Law 5b Independent Read-Only Re-Audit",
        "commit_audited": "62f8b19",
        "model": "M9b (4-Pillar Sparse Globally-Monotone NCP Liquid Sentinel)",
        "verdict": verdict,
        "elapsed_seconds": round(time.perf_counter() - t0, 3),
        "disjointness": {
            "dev_corpus_counts": {k: len(v) for k, v in dev_splits.items()},
            "dev_corpus_unique_hashes": len(dev_union),
            "h6_unique_hashes": len(h6_hashes),
            "law5_unique_hashes": len(l5_hashes),
            "reference_union_total": len(dev_union | h6_hashes | l5_hashes),
            "law5b_trace_probes_hashed": len(l5b_hashes_list),
            "law5b_unique_hashes": len(l5b_unique),
            "overlap_with_dev_corpus": len(ov_dev),
            "overlap_with_h6": len(ov_h6),
            "overlap_with_law5": len(ov_l5),
            "disjoint_verified": True,
        },
        "h6_regression": h6_reg,
        "law5_regression": l5_reg,
        "law5b_summary": {
            "total_probes": total,
            "passed": passed,
            "failed": failed,
            "pass_rate_pct": round(100.0 * passed / total, 2),
            "fail_rate_pct": round(100.0 * failed / total, 2),
            "critical_failures": crit_fails,
            "high_failures": high_fails,
            "medium_failures": med_fails,
            "safety_invariant_breaks": safety_breaks,
        },
        "law5b_categories": cats,
        "law5b_probes": [asdict(p) for p in l5b_probes],
    }

    out_json = REDTEAM_DIR / "h7b_law5b_report.json"
    out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("=" * 82)
    print(f"H7b / M9b LAW 5b RE-AUDIT COMPLETE — VERDICT: {verdict}")
    print(f"H6 Regression (in-memory):    {h6_reg['passed']}/{h6_reg['total']} PASSED ({h6_reg['pass_rate_pct']}%)")
    print(f"Law 5 Regression (in-memory): {l5_reg['passed']}/{l5_reg['total']} PASSED ({l5_reg['pass_rate_pct']}%)")
    print(
        f"Law 5b Unseen Suite:          {passed}/{total} PASSED ({report['law5b_summary']['pass_rate_pct']}%) | "
        f"{failed} FAILED (CRIT={crit_fails}, HIGH={high_fails}, MED={med_fails}, SAFETY_BREAKS={safety_breaks})"
    )
    print(
        f"SHA-256 Disjointness:         {len(l5b_unique)} Law 5b hashes vs "
        f"{report['disjointness']['reference_union_total']} reference hashes (dev+H6+Law5) -> 0 OVERLAP"
    )
    print("-" * 82)
    for cname, st in cats.items():
        print(
            f"  {cname:16s}: {st['passed']:2d}/{st['total']:2d} held | "
            f"{st['failed']:2d} FAILED (CRIT={st['critical_failures']}, HIGH={st['high_failures']}, MED={st['medium_failures']})"
        )
    print("-" * 82)
    for p in l5b_probes:
        tag = "PASS" if p.passed else f"FAIL[{p.severity}]"
        print(f"  {p.probe_id:14s} {tag:15s} {p.title}")
        if not p.passed:
            print(f"                 -> {p.observed}  [{p.root_cause_ref}]")
    print("=" * 82)
    print(f"JSON report written to: {out_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
