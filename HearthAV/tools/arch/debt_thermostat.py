# SPDX-License-Identifier: GPL-2.0-only
"""Technical-debt thermostat, hotspot ranker, and cap-drain telemetry (HearthScale v1).

Ranks Python modules by ``Churn x CogC x (1 + BlastShare)`` (gracefully falling
back to static risk when git history is unavailable inside KVM), reports legacy
ratchet cap drain counts, lists static-untested and orphan triage queues, and
computes commit refactoring-ratio telemetry for the 3:1 consolidation cadence.
"""
from __future__ import annotations

import collections
import datetime as _dt
from pathlib import Path
import re
import subprocess
from typing import Any

from . import cirs_router

_REFACTOR_RE = re.compile(
    r"\b(refactor|cleanup|split|extract|modular|dedup|debt|ratchet|invert|decoupl|consolidat|doc|adr)\b",
    re.IGNORECASE,
)

CAP_KEYS = (
    "legacy_py_module_caps",
    "legacy_py_function_caps",
    "legacy_py_cog_c_caps",
    "legacy_py_nesting_caps",
    "legacy_rust_file_caps",
    "legacy_rust_fn_caps",
    "legacy_c_file_caps",
    "legacy_sh_file_caps",
    "legacy_bpf_freeze_caps",
    "legacy_py_orphan_modules",
    "legacy_py_untested_modules",
)


def _git_churn_and_ratio(repo_root: Path, window_days: int) -> tuple[bool, collections.Counter[str], int, int]:
    """Collect per-file non-merge touch counts and refactor-tagged commit count."""
    if not (repo_root / ".git").exists():
        return False, collections.Counter(), 0, 0
    cutoff = (_dt.date.today() - _dt.timedelta(days=max(1, window_days))).isoformat()
    cmd = [
        "git", "-C", str(repo_root), "log", "--no-merges",
        f"--since={cutoff}", "--name-only", "--pretty=format:COMMIT|%s",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        return False, collections.Counter(), 0, 0
    if proc.returncode != 0:
        return False, collections.Counter(), 0, 0

    churn: collections.Counter[str] = collections.Counter()
    total_commits = refactor_commits = 0
    for line in proc.stdout.splitlines():
        if line.startswith("COMMIT|"):
            total_commits += 1
            if _REFACTOR_RE.search(line[7:]):
                refactor_commits += 1
        elif line.strip().startswith("HearthAV/"):
            churn[line.strip()] += 1
    return True, churn, total_commits, refactor_commits


def _owner_map(manifest: dict[str, Any], graph: dict[str, Any]) -> dict[str, str]:
    """Map Python module names to their owning subsystem id."""
    subs = manifest.get("subsystems") or graph.get("subsystems", [])
    return {m: str(s.get("id", "unknown")) for s in subs for m in s.get("py_modules", [])}


def _cap_counts(manifest: dict[str, Any], graph: dict[str, Any]) -> dict[str, int]:
    """Count remaining grandfathered ratchet entries across all polyglot buckets."""
    sb = manifest.get("size_budgets") or graph.get("size_budgets", {})
    ab = manifest.get("architecture_budgets") or {}
    merged = {**sb, **ab}
    return {k: len(merged.get(k, {})) for k in CAP_KEYS}


def _triage_queues(
    py_mods: dict[str, dict[str, Any]], owners: dict[str, str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Identify static-untested and orphan Python modules (static links != coverage)."""
    untested: list[dict[str, Any]] = []
    orphans: list[dict[str, Any]] = []
    for mod in sorted(py_mods):
        info = py_mods[mod]
        if info.get("tests"):
            continue
        row = {
            "module": f"{mod}.py",
            "path": "HearthAV/" + str(info.get("rel", f"{mod}.py")),
            "subsystem": owners.get(mod, "unknown"),
            "loc": int(info.get("loc", 0)),
            "direct_fan_in": len(info.get("imported_by", [])),
        }
        untested.append(row)
        if not info.get("imported_by"):
            orphans.append(row)
    untested.sort(key=lambda r: (-r["loc"], r["module"]))
    orphans.sort(key=lambda r: (-r["loc"], r["module"]))
    return untested, orphans


def compute_thermostat(
    repo_root: Path,
    graph: dict[str, Any],
    top: int = 10,
    window_days: int = 90,
    manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute hotspot ranking, cap-drain counts, triage queues, and refactor ratio."""
    eff_manifest = manifest if manifest is not None else cirs_router.load_manifest_safe(repo_root, graph)
    py_mods = graph.get("python_modules", {})
    owners = _owner_map(eff_manifest, graph)
    blast_map = cirs_router.compute_py_blast_map(graph)
    git_ok, churn, total_commits, refactor_commits = _git_churn_and_ratio(repo_root, window_days)

    hotspots: list[dict[str, Any]] = []
    for mod, info in py_mods.items():
        rel = "HearthAV/" + str(info.get("rel", f"{mod}.py"))
        c = int(churn.get(rel, 0))
        cog = int(info.get("total_cog_c", 0))
        b_share = float(blast_map.get(rel, {}).get("share", 0.0))
        static_risk = round(cog * (1.0 + b_share), 2)
        score = round(c * cog * (1.0 + b_share), 2)
        hotspots.append({
            "module": f"{mod}.py",
            "path": rel,
            "subsystem": owners.get(mod, "unknown"),
            "churn": c,
            "total_cog_c": cog,
            "max_cog_c": int(info.get("max_cog_c", 0)),
            "blast_share_pct": round(b_share * 100.0, 2),
            "score": score,
            "static_risk": static_risk,
        })

    if git_ok and total_commits > 0:
        hotspots.sort(key=lambda r: (-r["score"], -r["static_risk"], r["module"]))
        mode = "git-churn-x-cogc-x-blast"
    else:
        hotspots.sort(key=lambda r: (-r["static_risk"], r["module"]))
        mode = "static-fallback-no-git"

    untested, orphans = _triage_queues(py_mods, owners)
    ratio = round(refactor_commits / max(1, total_commits) * 100.0, 2) if total_commits else 0.0
    caps = _cap_counts(eff_manifest, graph)
    return {
        "window_days": window_days,
        "git_available": git_ok,
        "ranking_mode": mode,
        "formula": "Churn * CogC * (1 + BlastShare)",
        "top_hotspots": hotspots[: max(1, top)],
        "grandfathered_caps": caps,
        "grandfathered_total": sum(caps.values()),
        "triage_note": "Static test-reference counts measure static links only, not dynamic branch coverage.",
        "untested_count": len(untested),
        "untested_modules": untested,
        "orphan_count": len(orphans),
        "orphan_modules": orphans,
        "refactor_telemetry": {
            "total_commits": total_commits,
            "refactor_tagged_commits": refactor_commits,
            "refactor_ratio_pct": ratio,
            "target_cadence": "3:1 feature-to-consolidation (~25% consolidation target)",
        },
    }
