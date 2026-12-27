#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Atomic scientific state tracker for HearthRescue v2 (Session 12).

Maintains `STATE.json`, `hypotheses.json`, `benchmarks.json`, `events.jsonl`, and
`LAB_NOTEBOOK.md` under `research/offline_rescue_v2/` so the real-time GTK 3
research viewer displays every hypothesis (H1-H12), KVM benchmark cycle,
M0..M6* ablation, independent Red-Team audits (Laws 4, 5 & 5b), and verdicts live.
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
RESEARCH_ROOT = REPO_ROOT / "research" / "offline_rescue_v2"
STATE_DIR = RESEARCH_ROOT / "state"
STATE_FILE = STATE_DIR / "STATE.json"
HYPOTHESES_FILE = STATE_DIR / "hypotheses.json"
BENCHMARKS_FILE = STATE_DIR / "benchmarks.json"
EVENTS_FILE = STATE_DIR / "events.jsonl"
NOTEBOOK_FILE = RESEARCH_ROOT / "LAB_NOTEBOOK.md"

KPI_KEYS = (
    "str_pct",
    "btfr_pct",
    "cvr_pct",
    "ttfcf_s",
    "beep_pct",
    "therm_pct",
    "sentinel_pct",
    "uiinj_frr_pct",
    "xview_pct",
    "overall_or_score_pct",
)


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
        dir_fd = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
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


def append_event(
    kind: str, actor: str, message: str, *, details: dict[str, Any] | None = None
) -> None:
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
                branches.append({
                    "name": parts[0],
                    "sha": parts[1],
                    "when": parts[2],
                    "subject": parts[3],
                })
        base_ref = "main"
        log_out = subprocess.run(
            ["git", "log", "--oneline", "--decorate", "-n", "40", f"{base_ref}..HEAD"],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=5, check=False,
        ).stdout.splitlines()
        all_ahead = subprocess.run(
            ["git", "rev-list", "--count", f"{base_ref}..HEAD"],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=5, check=False,
        ).stdout.strip()
        return {
            "current_branch": cur,
            "base_branch": base_ref,
            "research_branches": branches,
            "commits_ahead_of_main": int(all_ahead) if all_ahead.isdigit() else len(log_out),
            "recent_commits": log_out,
        }
    except Exception as exc:
        return {"error": str(exc), "current_branch": "unknown", "research_branches": []}


def render_lab_notebook() -> None:
    """Rebuild `LAB_NOTEBOOK.md` deterministically from atomic JSON state files."""
    state = _read_json(STATE_FILE, {})
    hyps = _read_json(HYPOTHESES_FILE, {"hypotheses": []}).get("hypotheses", [])
    benches = _read_json(BENCHMARKS_FILE, {"cycles": []}).get("cycles", [])

    lines = [
        f"# {state.get('program', 'HearthRescue v2 (Session 12)')} — Live Scientific Lab Notebook",
        "",
        f"- **Updated:** {utc_now()}",
        f"- **Status:** `{state.get('status', 'INITIALIZING')}`",
        f"- **Phase:** {state.get('current_phase', 'Phase 0')}",
        f"- **Branch:** `{state.get('git', {}).get('current_branch', 'research/offline-rescue-v2')}`",
        f"- **KVM VM Runs:** {state.get('vm_lab', {}).get('runs', 0)}",
        "",
        "## Primary KPIs (Baseline vs Current)",
        "",
        "| KPI | Baseline (`M0`) | Current | Target |",
        "| :--- | :---: | :---: | :---: |",
    ]
    base_k = state.get("kpis", {}).get("baseline", {})
    curr_k = state.get("kpis", {}).get("current", {})
    targets = {
        "str_pct": ">= 99.0%",
        "btfr_pct": "== 0.00%",
        "cvr_pct": ">= 75.0%",
        "ttfcf_s": "<= 15.0 s",
        "beep_pct": ">= 96.0%",
        "therm_pct": "== 100.0%",
        "sentinel_pct": "== 100.0%",
        "uiinj_frr_pct": "== 100.0%",
        "xview_pct": "== 100.0%",
        "overall_or_score_pct": ">= 99.0%",
    }
    for key in KPI_KEYS:
        bv = base_k.get(key, "—")
        cv = curr_k.get(key, "—")
        lines.append(f"| `{key}` | `{bv}` | **`{cv}`** | `{targets[key]}` |")

    lines.extend([
        "",
        "## Falsifiable Hypothesis Ledger",
        "",
        "| ID | Status | Title | Evidence Summary |",
        "| :---: | :---: | :--- | :--- |",
    ])
    for h in hyps:
        ev = str(h.get("vm_evidence", "")).replace("\n", " ")[:200]
        lines.append(f"| **`{h.get('id', '?')}`** | `{h.get('status', 'PROPOSED')}` | {h.get('title', '')} | {ev} |")

    lines.extend([
        "",
        "## Benchmark Cycles",
        "",
        "| Cycle ID | Description | Overall % | STR % | BTFR % | CVR % | TTFCF s | BEEP % | THERM % | SENT % | UI/FRR % | XVIEW % |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ])
    for c in benches:
        s = c.get("summary", {})
        lines.append(
            f"| `{c.get('cycle_id', '?')}` | {c.get('description', '')} | "
            f"{s.get('overall_or_score_pct', '—')} | {s.get('str_pct', '—')} | {s.get('btfr_pct', '—')} | "
            f"{s.get('cvr_pct', '—')} | {s.get('ttfcf_s', '—')} | {s.get('beep_pct', '—')} | "
            f"{s.get('therm_pct', '—')} | {s.get('sentinel_pct', '—')} | {s.get('uiinj_frr_pct', '—')} | "
            f"{s.get('xview_pct', '—')} |"
        )
    NOTEBOOK_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def cmd_init(_: argparse.Namespace) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    state = {
        "program": "HearthRescue v2 (Session 12)",
        "subtitle": "Forensic-First, Live-Instantiated Cross-View, Tri-Domain Thermal & Battery-Optimal Offline Rescue",
        "status": "RUNNING",
        "current_phase": "Phase 0 · Toolkit Bootup & Falsifiable Hypotheses",
        "updated_at": utc_now(),
        "vm_lab": {"image": "hearthav-kvm-testvm:v1", "runs": 0, "guest_kernel": "6.8.0-163-generic"},
        "kpis": {"baseline": {}, "current": {}},
        "agents": [
            {"name": "Coordinator", "role": "Architecture & Integration", "branch": "research/offline-rescue-v2", "status": "ACTIVE"},
        ],
        "git": collect_git_snapshot(),
    }
    if not STATE_FILE.is_file():
        _atomic_write_json(STATE_FILE, state)
    if not HYPOTHESES_FILE.is_file():
        _atomic_write_json(HYPOTHESES_FILE, {"hypotheses": []})
    if not BENCHMARKS_FILE.is_file():
        _atomic_write_json(BENCHMARKS_FILE, {"cycles": []})
    if not EVENTS_FILE.is_file():
        EVENTS_FILE.write_text("", encoding="utf-8")
    append_event("INIT", "Coordinator", "Initialized Session 12 HearthRescue v2 research tracker")
    render_lab_notebook()


def cmd_phase(args: argparse.Namespace) -> None:
    state = _read_json(STATE_FILE, {})
    state["current_phase"] = args.text
    if args.status:
        state["status"] = args.status
    state["updated_at"] = utc_now()
    state["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, state)
    append_event("PHASE", "Coordinator", args.text)
    render_lab_notebook()


def cmd_event(args: argparse.Namespace) -> None:
    append_event(args.kind, args.actor, args.message)
    render_lab_notebook()


def cmd_sync_git(_: argparse.Namespace) -> None:
    state = _read_json(STATE_FILE, {})
    state["git"] = collect_git_snapshot()
    state["updated_at"] = utc_now()
    _atomic_write_json(STATE_FILE, state)
    render_lab_notebook()


def upsert_hypothesis(card: dict[str, Any]) -> None:
    data = _read_json(HYPOTHESES_FILE, {"hypotheses": []})
    items = data.setdefault("hypotheses", [])
    for idx, existing in enumerate(items):
        if existing.get("id") == card.get("id"):
            items[idx] = card
            break
    else:
        items.append(card)
    _atomic_write_json(HYPOTHESES_FILE, data)
    render_lab_notebook()


def upsert_benchmark(cycle: dict[str, Any], *, set_baseline: bool = False, set_current: bool = True) -> None:
    data = _read_json(BENCHMARKS_FILE, {"cycles": []})
    items = data.setdefault("cycles", [])
    for idx, existing in enumerate(items):
        if existing.get("cycle_id") == cycle.get("cycle_id"):
            items[idx] = cycle
            break
    else:
        items.append(cycle)
    _atomic_write_json(BENCHMARKS_FILE, data)
    state = _read_json(STATE_FILE, {})
    summary = cycle.get("summary", {})
    if set_baseline:
        state.setdefault("kpis", {})["baseline"] = {k: summary.get(k) for k in KPI_KEYS if k in summary}
    if set_current:
        state.setdefault("kpis", {})["current"] = {k: summary.get(k) for k in KPI_KEYS if k in summary}
    state.setdefault("vm_lab", {})["runs"] = int(state.get("vm_lab", {}).get("runs", 0)) + 1
    state["updated_at"] = utc_now()
    state["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, state)
    render_lab_notebook()


def main() -> int:
    parser = argparse.ArgumentParser(description="HearthRescue v2 atomic research tracker")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").set_defaults(func=cmd_init)
    p_phase = sub.add_parser("phase")
    p_phase.add_argument("text")
    p_phase.add_argument("--status", default="")
    p_phase.set_defaults(func=cmd_phase)
    p_ev = sub.add_parser("event")
    p_ev.add_argument("kind")
    p_ev.add_argument("actor")
    p_ev.add_argument("message")
    p_ev.set_defaults(func=cmd_event)
    sub.add_parser("sync-git").set_defaults(func=cmd_sync_git)
    args = parser.parse_args()
    args.func(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
