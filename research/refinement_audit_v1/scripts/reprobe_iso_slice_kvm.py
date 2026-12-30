#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real-ISO air-gapped KVM slice re-prober & before/after metrology (ZERO ClamAV).

Enforces TESSERACT split discipline:
  - `--split trainval`: selects strictly `ml_split in ("train", "val")` for tuning/validation.
  - `--split test --final-oneshot-confirm`: evaluates held-out `ml_split == "test"` ONCE.
"""

from __future__ import annotations

import argparse
import collections
import csv
import gzip
import hashlib
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
SCAN_DATA = REPO_ROOT / "research" / "iso_corpus_lab" / "export_repo" / "scan-data" / "data" / "ml_tables"
ISO_LAB = REPO_ROOT / "research" / "iso_corpus_lab"
GUEST_PROBER = Path(__file__).resolve().parent / "guest_slice_prober.py"

sys.path.insert(0, str(ISO_LAB))
sys.path.insert(0, str(REPO_ROOT / "HearthAV" / "tools" / "audit_lab"))

from iso_vm_runner import run_iso_in_vm  # type: ignore[import-not-found]
import stats as al_stats  # type: ignore[import-not-found]

DISTROS: dict[str, dict[str, Any]] = {
    "debian-13.8-netinst": {
        "side": "benign",
        "iso": REPO_ROOT / "research/corpus/benign/debian-13.8.0-amd64-netinst.iso",
        "mode": "deb_pool",
    },
    "linuxmint-27-cinnamon": {
        "side": "benign",
        "iso": REPO_ROOT / "research/corpus/benign/linuxmint-27-cinnamon-64bit.iso",
        "mode": "squashfs",
    },
    "pop-os-26.04": {
        "side": "benign",
        "iso": REPO_ROOT / "research/corpus/benign/pop-os_26.04_amd64_generic_9.iso",
        "mode": "squashfs",
    },
    "ubuntu-26.04.1-desktop": {
        "side": "benign",
        "iso": REPO_ROOT / "research/corpus/benign/ubuntu-26.04.1-desktop-amd64.iso",
        "mode": "squashfs",
    },
    "kali-2026.4-everything": {
        "side": "redteam",
        "iso": REPO_ROOT / "research/corpus/redteam/kali-linux-2026.4-installer-everything-amd64.iso",
        "mode": "deb_pool",
    },
    "parrot-security-7.5": {
        "side": "redteam",
        "iso": REPO_ROOT / "research/corpus/redteam/Parrot-security-7.5_amd64.iso",
        "mode": "squashfs",
    },
}


def _stable_bucket(key: str) -> int:
    return int.from_bytes(hashlib.blake2b(key.encode("utf-8", errors="replace"), digest_size=4).digest(), "big") % 1000


def _select_targets(
    distro: str,
    side: str,
    split: str,
    *,
    max_slow: int = 350,
    max_parity: int = 400,
    max_clean: int = 400,
    max_rt_off: int = 500,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    shards = sorted((SCAN_DATA / side / distro).glob("features_part_*.csv.gz"))
    selected: dict[str, dict[str, Any]] = {}
    slow_cands: list[tuple[float, dict[str, Any]]] = []
    parity_cands: list[dict[str, Any]] = []
    clean_cands: list[tuple[int, dict[str, Any]]] = []
    rt_cands: list[tuple[int, dict[str, Any]]] = []
    totals = collections.Counter()

    def _to_rec(r: dict[str, str], bucket: str) -> dict[str, Any]:
        return {
            "rel_path": r["rel_path"],
            "package": r["package"],
            "stratum": r["stratum"],
            "buckets": [bucket],
            "old_py_det": r["py_detected"] == "1",
            "old_rs_det": r["rs_detected"] == "1",
            "old_py_ms": float(r["py_elapsed_ms"] or 0.0),
            "old_rs_ms": float(r["rs_elapsed_ms"] or 0.0),
            "old_py_sigs": r["py_signal_codes"],
            "old_rs_sig": r["rs_top_signal"],
            "do_deep": False,
        }

    def _merge(rec: dict[str, Any]) -> None:
        rp = rec["rel_path"]
        if rp in selected:
            for b in rec["buckets"]:
                if b not in selected[rp]["buckets"]:
                    selected[rp]["buckets"].append(b)
        else:
            selected[rp] = rec

    for sp in shards:
        with gzip.open(sp, "rt", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                if split == "trainval" and r["ml_split"] == "test":
                    continue
                if split == "test" and r["ml_split"] != "test":
                    continue
                st = r["stratum"]
                py_d = r["py_detected"] == "1"
                rs_d = r["rs_detected"] == "1"
                fs = r["full_scanned"] == "1"
                totals["total_rows"] += 1
                if st in ("benign_os_base", "benign_dev_docs"):
                    totals["strict_benign_n"] += 1
                    if py_d: totals["old_strict_py_fp"] += 1
                    if rs_d: totals["old_strict_rs_fp"] += 1
                    if py_d or rs_d:
                        _merge(_to_rec(r, "strict_bfp"))
                    elif fs and _stable_bucket(r["content_sha256"]) < 40:
                        clean_cands.append((_stable_bucket(r["rel_path"]), _to_rec(r, "clean_sample")))
                if fs and py_d != rs_d:
                    parity_cands.append(_to_rec(r, "parity_dis"))
                if fs:
                    pms = float(r["py_elapsed_ms"] or 0.0)
                    rms = float(r["rs_elapsed_ms"] or 0.0)
                    if pms > 250.0 or rms > 250.0:
                        slow_cands.append((max(pms, rms), _to_rec(r, "slow250")))
                if st == "redteam_offensive_payload":
                    totals["rt_off_n"] += 1
                    if py_d: totals["old_rt_py_tp"] += 1
                    if rs_d: totals["old_rt_rs_tp"] += 1
                    if py_d or rs_d:
                        rt_cands.append((_stable_bucket(r["rel_path"]), _to_rec(r, "rt_off_det")))

    slow_cands.sort(key=lambda x: -x[0])
    for _ms, rec in slow_cands[:max_slow]:
        _merge(rec)
    for rec in sorted(parity_cands, key=lambda x: _stable_bucket(x["rel_path"]))[:max_parity]:
        _merge(rec)
    clean_cands.sort(key=lambda x: x[0])
    for _b, rec in clean_cands[:max_clean]:
        _merge(rec)
    rt_cands.sort(key=lambda x: x[0])
    for _b, rec in rt_cands[:max_rt_off]:
        _merge(rec)

    # Mark deterministic Deep v1 subset (up to 120 benign + 60 offensive)
    d_ben = 0
    d_off = 0
    for rec in selected.values():
        if rec["stratum"] in ("benign_os_base", "benign_dev_docs") and "clean_sample" in rec["buckets"] and d_ben < 120:
            rec["do_deep"] = True
            d_ben += 1
        elif rec["stratum"] == "redteam_offensive_payload" and d_off < 60:
            rec["do_deep"] = True
            d_off += 1

    return list(selected.values()), dict(totals)


def _quantile(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))
    return round(s[idx], 3)


def _summarize(all_rows: list[dict[str, Any]], totals_by_distro: dict[str, dict[str, int]]) -> dict[str, Any]:
    dedup: dict[tuple[str, str], dict[str, Any]] = {}
    for r in all_rows:
        dedup[(r.get("distro", ""), r["rel_path"])] = r
    all_rows = list(dedup.values())
    strict_rows = [r for r in all_rows if r["stratum"] in ("benign_os_base", "benign_dev_docs")]
    strict_bfp = [r for r in strict_rows if "strict_bfp" in r["buckets"]]
    strict_clean = [r for r in strict_rows if "clean_sample" in r["buckets"]]
    rt_rows = [r for r in all_rows if "rt_off_det" in r["buckets"]]
    slow_rows = [r for r in all_rows if "slow250" in r["buckets"]]

    old_py_bfp = sum(1 for r in strict_bfp if r["old_py_det"])
    new_py_bfp = sum(1 for r in strict_bfp if r["new_py_det"])
    old_rs_bfp = sum(1 for r in strict_bfp if r["old_rs_det"])
    new_rs_bfp = sum(1 for r in strict_bfp if r["new_rs_det"])
    clean_new_py_fp = sum(1 for r in strict_clean if r["new_py_det"])
    clean_new_rs_fp = sum(1 for r in strict_clean if r["new_rs_det"])

    old_rt_py = sum(1 for r in rt_rows if r["old_py_det"])
    new_rt_py = sum(1 for r in rt_rows if r["new_py_det"])
    old_rt_rs = sum(1 for r in rt_rows if r["old_rs_det"])
    new_rt_rs = sum(1 for r in rt_rows if r["new_rs_det"])

    both = sum(1 for r in all_rows if r["new_py_det"] and r["new_rs_det"])
    py_only = sum(1 for r in all_rows if r["new_py_det"] and not r["new_rs_det"])
    rs_only = sum(1 for r in all_rows if not r["new_py_det"] and r["new_rs_det"])
    neither = sum(1 for r in all_rows if not r["new_py_det"] and not r["new_rs_det"])
    kappa_new = al_stats.cohens_kappa([[both, py_only], [rs_only, neither]]) if all_rows else 0.0

    o_both = sum(1 for r in all_rows if r["old_py_det"] and r["old_rs_det"])
    o_py = sum(1 for r in all_rows if r["old_py_det"] and not r["old_rs_det"])
    o_rs = sum(1 for r in all_rows if not r["old_py_det"] and r["old_rs_det"])
    o_none = sum(1 for r in all_rows if not r["old_py_det"] and not r["old_rs_det"])
    kappa_old = al_stats.cohens_kappa([[o_both, o_py], [o_rs, o_none]]) if all_rows else 0.0

    old_py_ms = [r["old_py_ms"] for r in slow_rows]
    new_py_ms = [r["new_py_ms"] for r in slow_rows]
    old_rs_ms = [r["old_rs_ms"] for r in slow_rows]
    new_rs_ms = [r["new_rs_ms"] for r in slow_rows]

    deep_ben = [r["deep"] for r in strict_clean if r.get("deep")]
    deep_off = [r["deep"] for r in rt_rows if r.get("deep")]

    # Residual FP clusters (top signal codes, pkgs, exts, and parity pairs)
    py_res_sigs = collections.Counter()
    rs_res_sigs = collections.Counter()
    py_res_pkgs = collections.Counter()
    rs_res_pkgs = collections.Counter()
    py_res_exts = collections.Counter()
    rs_res_exts = collections.Counter()
    parity_pairs = collections.Counter()
    for r in strict_bfp:
        ext = Path(r["rel_path"]).suffix.lower() or "<none>"
        if r["new_py_det"]:
            py_res_pkgs[r["package"] or "<unowned>"] += 1
            py_res_exts[ext] += 1
            for s in r["new_py_sigs"]:
                py_res_sigs[s] += 1
        if r["new_rs_det"]:
            rs_res_pkgs[r["package"] or "<unowned>"] += 1
            rs_res_exts[ext] += 1
            rs_res_sigs[r["new_rs_sig"] or "?"] += 1
    for r in all_rows:
        if r["new_py_det"] != r["new_rs_det"]:
            pk = ",".join(r["new_py_sigs"][:2]) if r["new_py_det"] else "CLEAN"
            rk = (r["new_rs_sig"] or "DET") if r["new_rs_det"] else "CLEAN"
            parity_pairs[(pk, rk)] += 1

    # Extrapolated strict benign FPR (matched population)
    tot_sb_n = sum(t.get("strict_benign_n", 0) for t in totals_by_distro.values())
    tot_old_py = sum(t.get("old_strict_py_fp", 0) for t in totals_by_distro.values())
    tot_old_rs = sum(t.get("old_strict_rs_fp", 0) for t in totals_by_distro.values())
    py_surv = (new_py_bfp / max(1, old_py_bfp)) if old_py_bfp else 0.0
    rs_surv = (new_rs_bfp / max(1, old_rs_bfp)) if old_rs_bfp else 0.0
    est_py_fp_cnt = int(round(tot_old_py * py_surv))
    est_rs_fp_cnt = int(round(tot_old_rs * rs_surv))
    est_py_fpr = est_py_fp_cnt / max(1, tot_sb_n)
    est_rs_fpr = est_rs_fp_cnt / max(1, tot_sb_n)

    return {
        "rows_reprobed": len(all_rows),
        "strict_bfp_reprobed": len(strict_bfp),
        "old_py_bfp": old_py_bfp,
        "new_py_bfp": new_py_bfp,
        "py_fp_reduction_pct": round(100.0 * (1.0 - py_surv), 2),
        "old_rs_bfp": old_rs_bfp,
        "new_rs_bfp": new_rs_bfp,
        "rs_fp_reduction_pct": round(100.0 * (1.0 - rs_surv), 2),
        "clean_sample_n": len(strict_clean),
        "clean_sample_new_py_fp": clean_new_py_fp,
        "clean_sample_new_rs_fp": clean_new_rs_fp,
        "est_py_fpr_pct": round(100.0 * est_py_fpr, 4),
        "est_rs_fpr_pct": round(100.0 * est_rs_fpr, 4),
        "est_py_ppv_1e4": round(100.0 * al_stats.base_rate_ppv(0.90, est_py_fpr, 1e-4), 2),
        "est_rs_ppv_1e4": round(100.0 * al_stats.base_rate_ppv(0.90, est_rs_fpr, 1e-4), 2),
        "rt_off_reprobed": len(rt_rows),
        "old_rt_py_tp": old_rt_py,
        "new_rt_py_tp": new_rt_py,
        "rt_py_retention_pct": round(100.0 * new_rt_py / max(1, old_rt_py), 2) if old_rt_py else 100.0,
        "old_rt_rs_tp": old_rt_rs,
        "new_rt_rs_tp": new_rt_rs,
        "rt_rs_retention_pct": round(100.0 * new_rt_rs / max(1, old_rt_rs), 2) if old_rt_rs else 100.0,
        "slice_kappa_old": round(float(kappa_old), 4),
        "slice_kappa_new": round(float(kappa_new), 4),
        "slice_parity_matrix_new": {"both": both, "py_only": py_only, "rs_only": rs_only, "neither": neither},
        "slow250_n": len(slow_rows),
        "old_py_slow_gt250": sum(1 for x in old_py_ms if x > 250.0),
        "new_py_slow_gt250": sum(1 for x in new_py_ms if x > 250.0),
        "old_py_slow_p50_p95_p99_max": [_quantile(old_py_ms, 0.5), _quantile(old_py_ms, 0.95), _quantile(old_py_ms, 0.99), _quantile(old_py_ms, 1.0)],
        "new_py_slow_p50_p95_p99_max": [_quantile(new_py_ms, 0.5), _quantile(new_py_ms, 0.95), _quantile(new_py_ms, 0.99), _quantile(new_py_ms, 1.0)],
        "old_rs_slow_gt250": sum(1 for x in old_rs_ms if x > 250.0),
        "new_rs_slow_gt250": sum(1 for x in new_rs_ms if x > 250.0),
        "new_rs_slow_p50_p95_p99_max": [_quantile(new_rs_ms, 0.5), _quantile(new_rs_ms, 0.95), _quantile(new_rs_ms, 0.99), _quantile(new_rs_ms, 1.0)],
        "deep_benign_n": len(deep_ben),
        "deep_benign_unowned_mean_risk": round(sum(d["unowned_risk"] for d in deep_ben) / max(1, len(deep_ben)), 2),
        "deep_benign_unowned_mvm": sum(1 for d in deep_ben if d["unowned_mvm"]),
        "deep_off_n": len(deep_off),
        "deep_off_unowned_mean_risk": round(sum(d["unowned_risk"] for d in deep_off) / max(1, len(deep_off)), 2),
        "top_py_residual_sigs": py_res_sigs.most_common(12),
        "top_rs_residual_sigs": rs_res_sigs.most_common(12),
        "top_py_residual_pkgs": py_res_pkgs.most_common(20),
        "top_rs_residual_pkgs": rs_res_pkgs.most_common(20),
        "top_py_residual_exts": py_res_exts.most_common(15),
        "top_rs_residual_exts": rs_res_exts.most_common(15),
        "top_parity_dis_pairs": [
            {"py": k[0], "rs": k[1], "count": v} for k, v in parity_pairs.most_common(20)
        ],
        "py_residual_sample": [
            {"rel_path": r["rel_path"], "pkg": r["package"], "sigs": r["new_py_sigs"]}
            for r in strict_bfp if r["new_py_det"]
        ][:20],
        "rs_residual_sample": [
            {"rel_path": r["rel_path"], "pkg": r["package"], "sig": r["new_rs_sig"]}
            for r in strict_bfp if r["new_rs_det"]
        ][:20],
        "py_parity_dis_sample": [
            {"rel_path": r["rel_path"], "pkg": r["package"], "stratum": r["stratum"], "py": r["new_py_sigs"], "rs": r["new_rs_sig"]}
            for r in all_rows if r["new_py_det"] != r["new_rs_det"]
        ][:20],
        "slow_residual_sample": sorted(
            [{"rel_path": r["rel_path"], "pkg": r["package"], "sz": r["size_bytes"], "py_ms": r["new_py_ms"], "rs_ms": r["new_rs_ms"]} for r in slow_rows if r["new_py_ms"] > 250.0 or r["new_rs_ms"] > 250.0],
            key=lambda x: -max(x["py_ms"], x["rs_ms"]),
        )[:15],
        "rt_drop_sample": [
            {"rel_path": r["rel_path"], "pkg": r["package"], "old_py": r["old_py_sigs"], "old_rs": r["old_rs_sig"], "new_py": r["new_py_det"], "new_rs": r["new_rs_det"]}
            for r in rt_rows if (r["old_py_det"] and not r["new_py_det"]) or (r["old_rs_det"] and not r["new_rs_det"])
        ][:20],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", choices=["trainval", "test"], required=True)
    ap.add_argument("--final-oneshot-confirm", action="store_true")
    ap.add_argument("--distros", default=",".join(DISTROS.keys()))
    ap.add_argument("--timeout-s", type=int, default=900)
    ap.add_argument("--out-json", required=True)
    args = ap.parse_args()

    if args.split == "test" and not args.final_oneshot_confirm:
        raise SystemExit("REFUSED: --split test requires --final-oneshot-confirm to prevent accidental leakage.")

    distro_list = [d.strip() for d in args.distros.split(",") if d.strip()]
    guest_src = GUEST_PROBER.read_bytes()
    all_rows: list[dict[str, Any]] = []
    totals_by_distro: dict[str, dict[str, int]] = {}
    t_start = time.monotonic()

    for distro in distro_list:
        cfg = DISTROS[distro]
        print(f"[reprobe] selecting {args.split} targets for {distro}...", flush=True)
        targets, totals = _select_targets(distro, cfg["side"], args.split)
        totals_by_distro[distro] = totals
        print(f"[reprobe] {distro}: {len(targets)} target files selected (totals={totals})", flush=True)
        if not targets:
            continue
        with tempfile.TemporaryDirectory(prefix=f"ra1_kvm_{distro}_") as td:
            out_dir = Path(td)
            manifest = {"mode": cfg["mode"], "distro": distro, "targets": targets}
            res = run_iso_in_vm(
                command=["python3", "-B", "/workspace/guest_slice_prober.py"],
                iso_path=cfg["iso"],
                output_dir=out_dir,
                repo_root=REPO_ROOT,
                timeout_s=args.timeout_s,
                memory_mb=8192,
                cpus=8,
                out_mb=256,
                scratch_mb=2048,
                extra_files={
                    "guest_slice_prober.py": guest_src,
                    "manifest.json": json.dumps(manifest),
                },
            )
            print(f"[reprobe] {distro}: ok={res['ok']} rc={res['exit_code']} elapsed={res['elapsed_s']}s", flush=True)
            if not res["ok"]:
                print(res.get("stderr", "")[-1000:], file=sys.stderr)
                continue
            rfile = out_dir / "slice_results.jsonl"
            if rfile.is_file():
                for ln in rfile.read_text(encoding="utf-8").splitlines():
                    if ln.strip():
                        row = json.loads(ln)
                        row["distro"] = distro
                        all_rows.append(row)

    summary = _summarize(all_rows, totals_by_distro)
    summary["split"] = args.split
    summary["distros"] = distro_list
    summary["wall_elapsed_s"] = round(time.monotonic() - t_start, 2)
    out_p = Path(args.out_json)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
