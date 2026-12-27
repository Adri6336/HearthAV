#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Atomic scientific state tracker for HearthMesh v2 (Session 14).

Maintains `STATE.json`, `hypotheses.json`, `benchmarks.json`, `events.jsonl`, and
`LAB_NOTEBOOK.md` under `research/hearthmesh_v2/` so the real-time GTK 3
research viewer displays every hypothesis (H1-H14), KVM & native Rust benchmark
cycle, 10 moved-goalpost KPIs, independent Red-Team audit, and verdict live.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
RESEARCH_ROOT = REPO_ROOT / "research" / "hearthmesh_v2"
STATE_DIR = RESEARCH_ROOT / "state"
STATE_FILE = STATE_DIR / "STATE.json"
HYPOTHESES_FILE = STATE_DIR / "hypotheses.json"
BENCHMARKS_FILE = STATE_DIR / "benchmarks.json"
EVENTS_FILE = STATE_DIR / "events.jsonl"
NOTEBOOK_FILE = RESEARCH_ROOT / "LAB_NOTEBOOK.md"

DEFAULT_KPIS: list[dict[str, Any]] = [
    {"key": "overall_v2_pct", "label": "Overall v2 Score", "unit": "%", "lower_is_better": False, "baseline": None, "current": None, "target": 98.0},
    {"key": "swarm_conf_recall_pct", "label": "Swarm/Deputy Recall", "unit": "%", "lower_is_better": False, "baseline": None, "current": None, "target": 98.0},
    {"key": "benign_twin_fpr_pct", "label": "Benign-Twin FPR", "unit": "%", "lower_is_better": True, "baseline": None, "current": None, "target": 0.0},
    {"key": "flash_ttd_ms", "label": "Flash-Vanish TTD", "unit": "ms", "lower_is_better": True, "baseline": None, "current": None, "target": 20.0},
    {"key": "idle_wakeups_hr", "label": "Idle Wakeups/hr", "unit": "/hr", "lower_is_better": True, "baseline": None, "current": None, "target": 360.0},
    {"key": "martingale_validity_pct", "label": "Ville/Order Validity", "unit": "%", "lower_is_better": False, "baseline": None, "current": None, "target": 100.0},
    {"key": "evsi_deep_eff_pct", "label": "EVSI/DeepProbe Eff", "unit": "%", "lower_is_better": False, "baseline": None, "current": None, "target": 95.0},
    {"key": "cut_fuse_orch_pct", "label": "Cut-Fuse Orch", "unit": "%", "lower_is_better": False, "baseline": None, "current": None, "target": 100.0},
    {"key": "beep_v2_pct", "label": "Battery/RAM BEEP", "unit": "%", "lower_is_better": False, "baseline": None, "current": None, "target": 98.0},
    {"key": "parity_frla_pct", "label": "Parity/Fuzz/p99", "unit": "%", "lower_is_better": False, "baseline": None, "current": None, "target": 100.0},
    {"key": "zreg_prvs_pct", "label": "ZREG/PRVS/Build", "unit": "%", "lower_is_better": False, "baseline": None, "current": None, "target": 100.0},
]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, indent=2, sort_keys=False).encode("utf-8") + b"\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        os.write(fd, raw)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        Path(tmp_name).unlink(missing_ok=True)
        raise


def _read_json(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def append_event(kind: str, actor: str, message: str, *, details: dict[str, Any] | None = None) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": utc_now(),
        "kind": kind,
        "actor": actor,
        "message": message,
        "details": details or {},
    }
    with EVENTS_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=False) + "\n")
        fh.flush()


def collect_git_snapshot() -> dict[str, Any]:
    """Read current branch, research branches, and commits ahead of main."""
    try:
        cur = subprocess.run(
            ["git", "branch", "--show-current"],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=5, check=False,
        ).stdout.strip()
        br_out = subprocess.run(
            ["git", "for-each-ref", "--sort=-committerdate",
             "--format=%(refname:short)\t%(objectname:short)\t%(committerdate:relative)\t%(subject)",
             "refs/heads/research/"],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=5, check=False,
        ).stdout.splitlines()
        branches = []
        for line in br_out:
            parts = line.split("\t", 3)
            if len(parts) == 4:
                branches.append({"name": parts[0], "sha": parts[1], "when": parts[2], "subject": parts[3]})
        log_out = subprocess.run(
            ["git", "log", "--oneline", "--decorate", "-n", "30", "main..HEAD"],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=5, check=False,
        ).stdout.splitlines()
        all_ahead = subprocess.run(
            ["git", "rev-list", "--count", "main..HEAD"],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=5, check=False,
        ).stdout.strip()
        return {
            "current_branch": cur,
            "base_branch": "main",
            "research_branches": branches,
            "commits_ahead_of_main": int(all_ahead) if all_ahead.isdigit() else len(log_out),
            "recent_commits": log_out,
        }
    except Exception as exc:
        return {"current_branch": "unknown", "base_branch": "main", "research_branches": [], "error": str(exc)}


def render_notebook() -> None:
    """Rebuild LAB_NOTEBOOK.md from atomic JSON state files."""
    state = _read_json(STATE_FILE, {})
    hyps = _read_json(HYPOTHESES_FILE, {"hypotheses": []}).get("hypotheses", [])
    benches = _read_json(BENCHMARKS_FILE, {"cycles": []}).get("cycles", [])
    lines = [
        "# HearthMesh v2 (Session 14) — Scientific Lab Notebook",
        "",
        f"- **Updated:** {utc_now()}",
        f"- **Status:** `{state.get('status', 'INIT')}`",
        f"- **Phase:** {state.get('current_phase', '—')}",
        f"- **Branch:** `{(state.get('git') or {}).get('current_branch', 'research/hearthmesh-v2')}` (`main` untouched)",
        f"- **VM Lab Runs:** `{state.get('vm_runs', 0)}`",
        "",
        "## 1. KPI Summary",
        "",
        "| Metric | Baseline (`M0`) | Current | Target | Unit |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]
    for k in state.get("kpis", []):
        b = "—" if k.get("baseline") is None else f"{k['baseline']:.2f}"
        c = "—" if k.get("current") is None else f"{k['current']:.2f}"
        t = f"{k['target']:.2f}"
        lines.append(f"| {k['label']} | {b} | **{c}** | {t} | {k['unit']} |")
    lines.extend(["", "## 2. Hypotheses Ledger (`H1`–`H14`)", "", "| ID | Cycle | Title | Status | Evidence |", "| :--- | :---: | :--- | :---: | :--- |"])
    for h in hyps:
        ev = (h.get("vm_evidence") or h.get("conclusion") or "—").replace("|", "/").replace("\n", " ")[:180]
        lines.append(f"| `{h['id']}` | `{h.get('cycle', '')}` | {h['title']} | **{h['status']}** | {ev} |")
    lines.extend(["", "## 3. Benchmark Cycles", ""])
    for c in benches:
        s = c.get("summary") or {}
        lines.append(f"- **`{c['cycle_id']}`** ({c.get('env', 'KVM')}): {c.get('description', '')} — Overall=`{s.get('overall_v2_pct', '—')}%`, Swarm/Dep=`{s.get('swarm_conf_recall_pct', '—')}%`, BTFR=`{s.get('benign_twin_fpr_pct', '—')}%`, FlashTTD=`{s.get('flash_ttd_ms', '—')} ms`, IdleWakes=`{s.get('idle_wakeups_hr', '—')}/hr`")
    NOTEBOOK_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def init_state() -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    state = {
        "program": "HearthMesh v2 (Session 14)",
        "subtitle": "Battery-Conscious Cross-Subsystem Orchestration Against Autonomous AI APTs & Novel Malware",
        "status": "RUNNING",
        "current_phase": "Phase 0 · Toolkit Bootup & Literature Review",
        "started_at": utc_now(),
        "updated_at": utc_now(),
        "vm_runs": 0,
        "kpis": DEFAULT_KPIS,
        "agents": [
            {"role": "Coordinator", "branch": "research/hearthmesh-v2", "status": "ACTIVE"},
            {"role": "Corpus & Metrics Scientist", "branch": "research/hm2/corpus", "status": "QUEUED"},
            {"role": "Stream A (Rust/eBPF/hearthd)", "branch": "research/hm2/stream-a", "status": "QUEUED"},
            {"role": "Stream B (Python/Desktop/Shipping)", "branch": "research/hm2/stream-b", "status": "QUEUED"},
            {"role": "Independent Red-Team Auditor", "branch": "research/hm2/redteam", "status": "QUEUED"},
        ],
        "git": collect_git_snapshot(),
    }
    _atomic_write_json(STATE_FILE, state)
    if not HYPOTHESES_FILE.exists():
        _atomic_write_json(HYPOTHESES_FILE, {"hypotheses": []})
    if not BENCHMARKS_FILE.exists():
        _atomic_write_json(BENCHMARKS_FILE, {"cycles": []})
    append_event("INIT", "Coordinator", "Booted Session 14 HearthMesh v2 scientific toolkit on research/hearthmesh-v2")
    render_notebook()


def upsert_hypothesis(card: dict[str, Any]) -> None:
    doc = _read_json(HYPOTHESES_FILE, {"hypotheses": []})
    hyps = doc.get("hypotheses", [])
    for idx, existing in enumerate(hyps):
        if existing.get("id") == card.get("id"):
            merged = dict(existing)
            merged.update(card)
            hyps[idx] = merged
            break
    else:
        hyps.append(card)
    doc["hypotheses"] = hyps
    _atomic_write_json(HYPOTHESES_FILE, doc)
    render_notebook()


def upsert_benchmark(cycle: dict[str, Any], *, set_baseline: bool = False, set_current: bool = False) -> None:
    doc = _read_json(BENCHMARKS_FILE, {"cycles": []})
    cycles = doc.get("cycles", [])
    for idx, existing in enumerate(cycles):
        if existing.get("cycle_id") == cycle.get("cycle_id"):
            cycles[idx] = cycle
            break
    else:
        cycles.append(cycle)
    doc["cycles"] = cycles
    _atomic_write_json(BENCHMARKS_FILE, doc)
    state = _read_json(STATE_FILE, {})
    summary = cycle.get("summary") or {}
    for k in state.get("kpis", []):
        key = k["key"]
        if key in summary and summary[key] is not None:
            val = float(summary[key])
            if set_baseline:
                k["baseline"] = val
            if set_current:
                k["current"] = val
    state["vm_runs"] = int(state.get("vm_runs", 0)) + 1
    state["updated_at"] = utc_now()
    state["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, state)
    render_notebook()


def set_phase(text: str, *, status: str | None = None) -> None:
    state = _read_json(STATE_FILE, {})
    state["current_phase"] = text
    if status:
        state["status"] = status
    state["updated_at"] = utc_now()
    state["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, state)
    append_event("PHASE", "Coordinator", text)
    render_notebook()


def set_agent(role: str, status: str) -> None:
    state = _read_json(STATE_FILE, {})
    for a in state.get("agents", []):
        if a["role"] == role:
            a["status"] = status
            break
    state["updated_at"] = utc_now()
    _atomic_write_json(STATE_FILE, state)


def main() -> int:
    ap = argparse.ArgumentParser(description="HearthMesh v2 atomic scientific tracker")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    p_phase = sub.add_parser("phase")
    p_phase.add_argument("text")
    p_phase.add_argument("--status", default=None)
    p_ev = sub.add_parser("event")
    p_ev.add_argument("kind")
    p_ev.add_argument("actor")
    p_ev.add_argument("message")
    sub.add_parser("sync-git")
    args = ap.parse_args()
    if args.cmd == "init":
        init_state()
    elif args.cmd == "phase":
        set_phase(args.text, status=args.status)
    elif args.cmd == "event":
        append_event(args.kind, args.actor, args.message)
    elif args.cmd == "sync-git":
        state = _read_json(STATE_FILE, {})
        state["git"] = collect_git_snapshot()
        state["updated_at"] = utc_now()
        _atomic_write_json(STATE_FILE, state)
        render_notebook()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
