#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Experiment 3: Git Evolutionary Churn, Temporal Coupling, Branch Entropy & Red-Team History.

Read-only mining of:
  - Full git history (merge + non-merge counts, daily velocity, commit sizes, cross-language commits)
  - Tornhill Churn x Cognitive Complexity composite hotspots on live HearthAV/ files
  - Hidden temporal coupling (co-changes with NO static import edge), categorized into:
      (a) inventory_tax (subsystems.json <-> guard.py <-> hearthshell_sandbox_worker.py)
      (b) cross_language_parity_tax (Rust <-> Python mirrors)
      (c) hidden_logic_coupling (other non-test pairs without static imports)
  - Multi-agent git branch sprawl
  - Session 1-15 Red-Team audit convergence telemetry from research/README.md
"""
from __future__ import annotations

import collections
import json
import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
HEARTH_ROOT = REPO_ROOT / "HearthAV"
GRAPH_PATH = HEARTH_ROOT / "docs" / "generated" / "codebase_graph.json"
MANIFEST_PATH = HEARTH_ROOT / "docs" / "subsystems.json"
EXP2_PATH = Path(__file__).resolve().parents[1] / "reports" / "exp2_results.json"
OUT_PATH = Path(__file__).resolve().parents[1] / "reports" / "exp3_results.json"


def file_lang(f: str) -> str | None:
    if f.endswith(".py"):
        return "py"
    if f.endswith(".rs"):
        return "rs"
    if f.endswith(".bpf.c"):
        return "bpf"
    if f.endswith((".c", ".h")):
        return "c"
    if f.endswith(".sh"):
        return "sh"
    if f.endswith(".service"):
        return "systemd"
    return None


def main() -> None:
    graph = json.loads(GRAPH_PATH.read_text(encoding="utf-8"))
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    exp2 = json.loads(EXP2_PATH.read_text(encoding="utf-8")) if EXP2_PATH.exists() else {}
    py_mods = graph["python_modules"]

    # Map py rel path -> cog_c (compute quick map via exp2 if present, else from top list)
    cog_by_path: dict[str, int] = {}
    if exp2:
        for row in exp2["python_runtime"]["top_12_modules_by_cog_c"]:
            cog_by_path["HearthAV/" + row["rel"]] = row["total_cog_c"]
    # Also compute exact CogC for all Python modules touched frequently by importing exp2 helper
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import exp2_cognitive_goodhart_polyglot as e2
    for m, info in py_mods.items():
        p = HEARTH_ROOT / info["rel"]
        if p.exists():
            mrow, _ = e2.analyze_python_file(p, info["rel"])
            cog_by_path["HearthAV/" + info["rel"]] = mrow["total_cog_c"]

    # Subsystem ownership map
    py_owner = {("HearthAV/" + py_mods[m]["rel"]): s["id"] for s in manifest["subsystems"] for m in s["py_modules"] if m in py_mods}
    rust_owner = {}
    for s in manifest["subsystems"]:
        for c in s["rust_crates"]:
            rust_owner[f"HearthAV/core/crates/{c}/"] = s["id"]
        for b in s["rust_bins"]:
            rust_owner[f"HearthAV/core/bins/{b}/"] = s["id"]

    def get_sub(f: str) -> str | None:
        if f in py_owner:
            return py_owner[f]
        for pref, sid in rust_owner.items():
            if f.startswith(pref):
                return sid
        if f.startswith("HearthAV/core/bpf/"):
            return "unified_core_bpf"
        if f.startswith("HearthAV/confinement/"):
            return "legacy_kernel_confinement"
        return None

    total_commits = int(subprocess.check_output(["git", "rev-list", "--count", "HEAD"], text=True).strip())
    log = subprocess.check_output(
        ["git", "log", "--no-merges", "--name-only", "--pretty=format:COMMIT|%H|%ad|%s", "--date=short"],
        text=True,
        errors="replace",
    )
    commits = []
    cur = None
    for line in log.splitlines():
        if line.startswith("COMMIT|"):
            if cur is not None:
                commits.append(cur)
            _, sha, dt, subj = line.split("|", 3)
            cur = {"sha": sha, "date": dt, "subj": subj, "files": []}
        elif line.strip() and cur is not None:
            cur["files"].append(line.strip())
    if cur is not None:
        commits.append(cur)

    day_counts: collections.Counter[str] = collections.Counter()
    commit_sizes: list[int] = []
    cross_lang_commits = 0
    multi_sub_commits = 0
    hearth_commits = 0
    all_churn: collections.Counter[str] = collections.Counter()
    live_churn: collections.Counter[str] = collections.Counter()
    live_pair_co: collections.Counter[tuple[str, str]] = collections.Counter()
    all_hearth_pair_co: collections.Counter[tuple[str, str]] = collections.Counter()

    for c in commits:
        day_counts[c["date"]] += 1
        hfiles = [f for f in c["files"] if f.startswith("HearthAV/") and not f.startswith("HearthAV/docs/generated/")]
        if not hfiles:
            continue
        hearth_commits += 1
        uniq_h = sorted(set(hfiles))
        commit_sizes.append(len(uniq_h))
        langs = {file_lang(f) for f in uniq_h} - {None}
        if len(langs) >= 2:
            cross_lang_commits += 1
        subs = {get_sub(f) for f in uniq_h} - {None}
        if len(subs) >= 2:
            multi_sub_commits += 1
        for f in uniq_h:
            all_churn[f] += 1
            if (REPO_ROOT / f).exists():
                live_churn[f] += 1
        # Temporal coupling over non-mega commits (<= 25 HearthAV files)
        if 2 <= len(uniq_h) <= 25:
            live_u = [f for f in uniq_h if (REPO_ROOT / f).exists()]
            for i in range(len(uniq_h)):
                for j in range(i + 1, len(uniq_h)):
                    all_hearth_pair_co[(uniq_h[i], uniq_h[j])] += 1
            for i in range(len(live_u)):
                for j in range(i + 1, len(live_u)):
                    live_pair_co[(live_u[i], live_u[j])] += 1

    commit_sizes.sort()

    # Static edges (undirected Python imports)
    static_edges: set[tuple[str, str]] = set()
    for m, info in py_mods.items():
        p1 = "HearthAV/" + info["rel"]
        for imp in info["imports"]:
            if imp in py_mods:
                p2 = "HearthAV/" + py_mods[imp]["rel"]
                static_edges.add((min(p1, p2), max(p1, p2)))

    # Classify live hidden temporal coupling pairs (non-test, co >= 6, strength >= 0.35, no static edge)
    inventory_files = {
        "HearthAV/docs/subsystems.json",
        "HearthAV/src/audit_policy/guard.py",
        "HearthAV/src/hearthshell/hearthshell_sandbox_worker.py",
        "HearthAV/src/offline_rescue/recovery.py",
        "HearthAV/packaging/build-setup.py",
        "HearthAV/packaging/portable.py",
        "HearthAV/packaging/build-offline.py",
        "HearthAV/packaging/build-rescue.py",
    }

    def is_test_path(p: str) -> bool:
        name = Path(p).name
        return "/tests/" in p or name.startswith("test_") or name == "tests.rs"

    inv_tax_pairs = []
    parity_tax_pairs = []
    hidden_logic_pairs = []
    for (a, b), co in live_pair_co.items():
        if co < 6 or is_test_path(a) or is_test_path(b):
            continue
        if (a, b) in static_edges:
            continue
        strength = co / min(live_churn[a], live_churn[b])
        if strength < 0.35:
            continue
        la, lb = file_lang(a), file_lang(b)
        entry = {
            "file_a": a,
            "file_b": b,
            "co_changes": co,
            "churn_a": live_churn[a],
            "churn_b": live_churn[b],
            "strength": round(strength, 3),
            "lang_a": la,
            "lang_b": lb,
        }
        if a in inventory_files or b in inventory_files:
            inv_tax_pairs.append(entry)
        elif la and lb and la != lb:
            parity_tax_pairs.append(entry)
        else:
            hidden_logic_pairs.append(entry)

    for lst in (inv_tax_pairs, parity_tax_pairs, hidden_logic_pairs):
        lst.sort(key=lambda x: (-x["co_changes"], -x["strength"], x["file_a"]))

    # Tornhill Churn x Cognitive Complexity composite hotspots (Python live files)
    py_hotspots = []
    max_ch = max((live_churn[f] for f in cog_by_path), default=1)
    max_cg = max(cog_by_path.values(), default=1)
    for f, cog in cog_by_path.items():
        ch = live_churn.get(f, 0)
        score = (ch / max_ch) * (cog / max_cg) * 100.0
        py_hotspots.append({
            "file": f,
            "commits": ch,
            "cog_c": cog,
            "loc": py_mods[Path(f).stem]["loc"] if Path(f).stem in py_mods else 0,
            "hotspot_score": round(score, 2),
        })
    py_hotspots.sort(key=lambda x: (-x["hotspot_score"], -x["commits"]))

    # Branch sprawl
    raw_branches = subprocess.check_output(["git", "branch", "-a"], text=True).splitlines()
    branches = [b.lstrip("* ").strip() for b in raw_branches if "->" not in b]
    subagent_b = [b for b in branches if "subagent-" in b]
    research_b = [b for b in branches if "research/" in b]

    # Session 1-15 Red-Team convergence parsed from research/README.md + CLI_AND_POLICY_SURFACE.md
    cli_doc = (HEARTH_ROOT / "docs/generated/CLI_AND_POLICY_SURFACE.md").read_text(encoding="utf-8", errors="replace")
    rt_sessions = []
    for line in cli_doc.splitlines():
        if line.startswith("| `research/") and "Session " in line:
            cols = [c.strip() for c in line.split("|")]
            if len(cols) < 7:
                continue
            rdir = cols[1].strip("`")
            status = cols[3].strip("`")
            subs = [s.strip().strip("`") for s in cols[4].split(",") if s.strip()]
            notes = cols[6]
            m_sess = re.search(r"Session (\d+)", cols[2])
            sess_num = int(m_sess.group(1)) if m_sess else None
            m_rounds = re.search(r"(\d+)-round", notes)
            rounds = int(m_rounds.group(1)) if m_rounds else None
            m_rc = re.search(r"RC[23]?-0?1\.\.(?:RC\d*-)?0?(\d+)", notes)
            # Better: sum explicit RC ranges like RC-01..12 + RC2-01..06
            rc_ranges = re.findall(r"RC\d*-0?(\d+)\.\.0?(\d+)", notes)
            rc_total = sum(int(hi) - int(lo) + 1 for lo, hi in rc_ranges) if rc_ranges else None
            if rc_total is None:
                m_rc2 = re.search(r"RC-1\.\.(\d+)", notes)
                if m_rc2:
                    rc_total = int(m_rc2.group(1))
            if sess_num is not None:
                rt_sessions.append({
                    "session": sess_num,
                    "dir": rdir,
                    "status": status,
                    "subsystem_count": len(subs),
                    "subsystems": subs,
                    "redteam_rounds": rounds,
                    "rc_closed": rc_total,
                })
    rt_sessions.sort(key=lambda x: x["session"])
    sessions_with_rc = [s for s in rt_sessions if s["rc_closed"] is not None and s["redteam_rounds"] is not None]

    # Top live churn (all langs)
    top_live_churn = [{"file": f, "commits": c} for f, c in live_churn.most_common(20)]

    # Compute exact percentage of days/velocity
    days_sorted = sorted(day_counts.items())
    results = {
        "git_history": {
            "total_commits": total_commits,
            "non_merge_commits": len(commits),
            "hearthav_non_merge_commits": hearth_commits,
            "active_days": len(days_sorted),
            "first_date": days_sorted[0][0] if days_sorted else "",
            "last_date": days_sorted[-1][0] if days_sorted else "",
            "commits_by_date": dict(days_sorted),
            "commit_size_hearthav": {
                "median": commit_sizes[len(commit_sizes) // 2],
                "p90": commit_sizes[int(len(commit_sizes) * 0.90)],
                "p99": commit_sizes[int(len(commit_sizes) * 0.99)],
                "max": commit_sizes[-1],
            },
            "cross_language_commits": cross_lang_commits,
            "cross_language_pct": round(cross_lang_commits / max(1, hearth_commits) * 100, 2),
            "multi_subsystem_commits": multi_sub_commits,
            "multi_subsystem_pct": round(multi_sub_commits / max(1, hearth_commits) * 100, 2),
        },
        "top_20_live_churn": top_live_churn,
        "top_15_python_hotspots_churn_x_cogc": py_hotspots[:15],
        "hidden_temporal_coupling": {
            "threshold_co_changes": 6,
            "threshold_strength": 0.35,
            "inventory_tax_count": len(inv_tax_pairs),
            "parity_tax_count": len(parity_tax_pairs),
            "hidden_logic_count": len(hidden_logic_pairs),
            "inventory_tax_top": inv_tax_pairs[:12],
            "parity_tax_top": parity_tax_pairs[:12],
            "hidden_logic_top": hidden_logic_pairs[:12],
        },
        "branch_entropy": {
            "total_branches_incl_remote": len(branches),
            "subagent_branches": len(subagent_b),
            "research_branches": len(research_b),
        },
        "redteam_convergence": {
            "sessions_parsed": len(rt_sessions),
            "sessions_with_round_and_rc": len(sessions_with_rc),
            "total_redteam_rounds": sum(s["redteam_rounds"] for s in sessions_with_rc),
            "total_rcs_closed": sum(s["rc_closed"] for s in sessions_with_rc),
            "mean_rounds_per_session": round(sum(s["redteam_rounds"] for s in sessions_with_rc) / max(1, len(sessions_with_rc)), 2),
            "mean_rcs_per_session": round(sum(s["rc_closed"] for s in sessions_with_rc) / max(1, len(sessions_with_rc)), 2),
            "sessions": rt_sessions,
        },
    }

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_PATH}")
    gh = results["git_history"]
    print(f"  Git: {gh['total_commits']} total, {gh['hearthav_non_merge_commits']} HearthAV non-merge, {gh['active_days']} days ({gh['first_date']}..{gh['last_date']})")
    print(f"  Cross-lang commits: {gh['cross_language_pct']}%, multi-subsystem: {gh['multi_subsystem_pct']}%")
    htc = results["hidden_temporal_coupling"]
    print(f"  Hidden coupling: inv_tax={htc['inventory_tax_count']}, parity_tax={htc['parity_tax_count']}, logic={htc['hidden_logic_count']}")
    print(f"  Branches: {results['branch_entropy']['total_branches_incl_remote']} total, {results['branch_entropy']['subagent_branches']} subagent-*, {results['branch_entropy']['research_branches']} research/*")
    rtc = results["redteam_convergence"]
    print(f"  Red-Team ({rtc['sessions_with_round_and_rc']} sessions w/ exact RC counts): {rtc['total_redteam_rounds']} rounds, {rtc['total_rcs_closed']} RCs closed (mean {rtc['mean_rounds_per_session']} rounds, {rtc['mean_rcs_per_session']} RCs)")


if __name__ == "__main__":
    main()
