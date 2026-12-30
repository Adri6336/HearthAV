#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One-shot held-out `ambient-data/` test (`50-60m`) + leave-one-distro-out evaluator (ZERO ClamAV).

Requires `--final-oneshot-confirm` to preserve TESSERACT chronological split hygiene.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
AMBIENT_16CH_DIR = (
    REPO_ROOT / "research" / "iso_corpus_lab" / "export_repo" / "ambient-data" / "data" / "immune_16ch"
)
for _p in (
    REPO_ROOT / "HearthAV" / "src" / "immune",
    REPO_ROOT / "HearthAV" / "src" / "monitoring",
    REPO_ROOT / "HearthAV" / "tools" / "audit_lab",
):
    sp = str(_p)
    if sp not in sys.path:
        sys.path.insert(0, sp)

import hearth_immune_ml  # type: ignore[import-not-found]
import hearth_mesh_rules  # type: ignore[import-not-found]
import stats as al_stats  # type: ignore[import-not-found]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--final-oneshot-confirm", action="store_true")
    ap.add_argument("--out-json", required=True)
    args = ap.parse_args()
    if not args.final_oneshot_confirm:
        raise SystemExit("REFUSED: ambient test evaluation requires --final-oneshot-confirm.")

    paths = sorted(AMBIENT_16CH_DIR.glob("*/*.csv.gz"))
    per_distro: dict[str, dict[str, Any]] = {}
    tot_test = 0
    tot_m1 = 0
    tot_m2 = 0
    tot_skip = 0

    for p in paths:
        distro = p.parent.name
        sentinel = hearth_immune_ml.LiquidImmuneSentinel()
        n_test = 0
        m1 = 0
        m2 = 0
        skip = 0
        max_score = 0.0
        max_norm = 0.0
        mean_score_acc = 0.0
        p12_norms: list[float] = []
        p12_scores: list[float] = []
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            reader = csv.reader(fh)
            hdr = next(reader)
            idx_split = hdr.index("split")
            idx_phase = hdr.index("phase_id")
            idx_pid = hdr.index("pid")
            idx_comm = hdr.index("comm")
            idx_trel = hdr.index("t_rel_s")
            ch_start = len(hdr) - 16
            for row in reader:
                split = row[idx_split]
                phase = row[idx_phase]
                feats = [float(x) for x in row[ch_start:]]
                t_rel = float(row[idx_trel])
                lin = f"{row[idx_pid]}:{row[idx_comm]}"
                res = sentinel.observe(lin, feats, 2.0, obs_ts=t_rel)
                if split == "test":
                    n_test += 1
                    tot_test += 1
                    if res.recommended_level >= 1:
                        m1 += 1
                        tot_m1 += 1
                    if res.recommended_level >= 2:
                        m2 += 1
                        tot_m2 += 1
                    if res.skipped_quiescent:
                        skip += 1
                        tot_skip += 1
                    sc = float(res.score)
                    nm = float(res.state_norm)
                    max_score = max(max_score, sc)
                    max_norm = max(max_norm, nm)
                    mean_score_acc += sc
                    if phase == "P12_cooldown_idle":
                        p12_norms.append(nm)
                        p12_scores.append(sc)
        ci_lo, ci_hi = al_stats.clopper_pearson_ci(m1, max(1, n_test))
        per_distro[distro] = {
            "n_test": n_test,
            "m1_alerts": m1,
            "m2_alerts": m2,
            "m1_ci95_pct": [round(100.0 * ci_lo, 5), round(100.0 * ci_hi, 5)],
            "calm_skip_pct": round(100.0 * skip / max(1, n_test), 2),
            "mean_score": round(mean_score_acc / max(1, n_test), 5),
            "max_score": round(max_score, 5),
            "max_state_norm": round(max_norm, 4),
            "p12_max_norm": round(max(p12_norms) if p12_norms else 0.0, 4),
            "p12_mean_score": round(sum(p12_scores) / max(1, len(p12_scores)), 5),
        }

    # Synthetic wake non-regression check
    atk = hearth_immune_ml.LiquidImmuneSentinel()
    ransom_vec = [0.0, 1.0, 0.0, 0.25, 0.0, 0.5, 0.0, 0.8, 0.9, 0.0, 0.2, 0.5, 0.9, 0.9, 0.0, 0.0]
    ransom_woke = any(not atk.observe("9999:evil", ransom_vec, 2.0).skipped_quiescent for _ in range(6))
    drop_vec = [1.0, 1.0, 0.0, 0.5, 1.0, 1.0, 1.0, 0.4, 0.4, 0.5, 0.2, 0.8, 0.0, 0.0, 0.8, 0.5]
    drop_woke = not atk.observe("9998:drop", drop_vec, 2.0).skipped_quiescent

    roles = {
        k: hearth_mesh_rules.classify_verified_benign_role(v)
        for k, v in {
            "dpkg-query": "/usr/bin/dpkg-query",
            "cc1": "/usr/lib/gcc/x86_64-linux-gnu/14/cc1",
            "cc1plus": "/usr/lib/gcc/x86_64-linux-gnu/14/cc1plus",
            "collect2": "/usr/lib/gcc/x86_64-linux-gnu/14/collect2",
            "as": "/usr/bin/as",
            "ar": "/usr/bin/ar",
            "ranlib": "/usr/bin/ranlib",
            "tmp_spoof": "/tmp/dpkg-query",
            "traversal_spoof": "/usr/bin/../tmp/cc1",
        }.items()
    }

    ci_lo, ci_hi = al_stats.clopper_pearson_ci(tot_m1, max(1, tot_test))
    out = {
        "split": "test",
        "total_test_samples": tot_test,
        "total_m1_alerts": tot_m1,
        "total_m2_alerts": tot_m2,
        "pooled_m1_ci95_pct": [round(100.0 * ci_lo, 5), round(100.0 * ci_hi, 5)],
        "pooled_calm_skip_pct": round(100.0 * tot_skip / max(1, tot_test), 2),
        "lodo_all_zero_alerts": all(d["m1_alerts"] == 0 and d["m2_alerts"] == 0 for d in per_distro.values()),
        "synthetic_ransomware_woke": ransom_woke,
        "synthetic_dropper_woke": drop_woke,
        "roles": roles,
        "per_distro": per_distro,
    }
    out_p = Path(args.out_json)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
