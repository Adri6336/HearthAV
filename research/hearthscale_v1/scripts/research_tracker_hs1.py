#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Atomic scientific state tracker for HearthScale v1 (Session 17).

Maintains `STATE.json`, `hypotheses.json`, `benchmarks.json`, `events.jsonl`, and
auto-rendered `LAB_NOTEBOOK.md` under `research/hearthscale_v1/` using atomic
`mkstemp` + `fsync` + `os.replace` writes for the live GTK 3 research viewer.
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
RESEARCH_ROOT = REPO_ROOT / "research" / "hearthscale_v1"
STATE_DIR = RESEARCH_ROOT / "state"
STATE_FILE = STATE_DIR / "STATE.json"
HYPOTHESES_FILE = STATE_DIR / "hypotheses.json"
BENCHMARKS_FILE = STATE_DIR / "benchmarks.json"
EVENTS_FILE = STATE_DIR / "events.jsonl"
NOTEBOOK_FILE = RESEARCH_ROOT / "LAB_NOTEBOOK.md"

DEFAULT_KPIS = [
    {"key": "subsystem_pc_pct", "label": "PC_sub (H1/H5)", "unit": "%", "baseline": None, "current": None, "target": 37.5, "lower_is_better": True},
    {"key": "max_subsystem_scc", "label": "Max SCC (H1/H5)", "unit": "", "baseline": None, "current": None, "target": 1.0, "lower_is_better": True},
    {"key": "py_dl_drh", "label": "DL_DRH (H6b)", "unit": "", "baseline": None, "current": None, "target": 0.40, "lower_is_better": False},
    {"key": "new_cogc50_fnr_pct", "label": "CogC>50 FNR (H2)", "unit": "%", "baseline": None, "current": None, "target": 0.0, "lower_is_better": True},
    {"key": "polyglot_ratchet_cov_pct", "label": "Polyglot Ratchets", "unit": "%", "baseline": None, "current": None, "target": 100.0, "lower_is_better": False},
    {"key": "manual_inventory_sites", "label": "Inv Sites (H4)", "unit": "", "baseline": None, "current": None, "target": 1.0, "lower_is_better": True},
    {"key": "crosslang_abi_cov_pct", "label": "ABI Cov (H7)", "unit": "%", "baseline": None, "current": None, "target": 50.0, "lower_is_better": False},
    {"key": "tcb_frozen_pass_pct", "label": "TCB/BPF Freeze", "unit": "%", "baseline": None, "current": None, "target": 100.0, "lower_is_better": False},
    {"key": "warm_fitness_p99_ms", "label": "Warm p99 (H9b)", "unit": " ms", "baseline": None, "current": None, "target": 500.0, "lower_is_better": True},
]

DEFAULT_AGENTS = [
    {"role": "Coordinator (Session 17)", "branch": "research/hearthscale-v1", "status": "ACTIVE"},
    {"role": "Corpus & Metrics Scientist (C0)", "branch": "research/hs1/corpus", "status": "PLANNED"},
    {"role": "Stream A — Fitness Engine (A1)", "branch": "research/hs1/stream-a", "status": "PLANNED"},
    {"role": "Stream C — ABI Contracts (A3)", "branch": "research/hs1/stream-c", "status": "PLANNED"},
    {"role": "Stream B — Manifests/Ship (A2)", "branch": "research/hs1/stream-b", "status": "PLANNED"},
    {"role": "Stream D — 12-Unit DAG (O1/O4)", "branch": "research/hs1/stream-d", "status": "PLANNED"},
    {"role": "Stream E — CLI/ADRs/Docs (A4/O2)", "branch": "research/hs1/stream-e", "status": "PLANNED"},
    {"role": "Independent Red-Team (Law 4/5)", "branch": "research/hs1/redteam", "status": "PLANNED"},
]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _atomic_write_json(path: Path, payload: Any) -> None:
    _atomic_write_text(path, json.dumps(payload, indent=2) + "\n")


def _read_json(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def append_event(kind: str, actor: str, message: str) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    rec = {"ts": utc_now(), "kind": kind, "actor": actor, "message": message}
    with EVENTS_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def collect_git_snapshot() -> dict[str, Any]:
    def _git(*args: str) -> str:
        res = subprocess.run(["git", *args], cwd=REPO_ROOT, capture_output=True, text=True, check=False)
        return res.stdout.strip() if res.returncode == 0 else ""

    branch = _git("rev-parse", "--abbrev-ref", "HEAD") or "unknown"
    head = _git("rev-parse", "--short", "HEAD") or "unknown"
    ahead = _git("rev-list", "--count", "main..HEAD")
    recent = _git("log", "--oneline", "-n", "12", "main..HEAD")
    return {
        "current_branch": branch,
        "head_sha": head,
        "commits_ahead_of_main": int(ahead) if ahead.isdigit() else 0,
        "recent_commits": [ln for ln in recent.splitlines() if ln.strip()],
    }


def render_notebook() -> None:
    state = _read_json(STATE_FILE, {})
    hyps = _read_json(HYPOTHESES_FILE, {"hypotheses": []}).get("hypotheses", [])
    benches = _read_json(BENCHMARKS_FILE, {"cycles": []}).get("cycles", [])
    lines = [
        "# HearthScale v1 (Session 17) — Live Lab Notebook",
        "",
        f"- **Status:** `{state.get('status', 'RUNNING')}`",
        f"- **Phase:** {state.get('current_phase', '—')}",
        f"- **VM Runs:** {state.get('vm_runs', 0)}",
        f"- **Updated:** {state.get('updated_at', '—')}",
        f"- **Branch:** `{state.get('git', {}).get('current_branch', '—')}` (`{state.get('git', {}).get('head_sha', '—')}`)",
        "",
        "## KPI Snapshot",
        "",
        "| KPI | Baseline (`C0`) | Current | Target |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for k in state.get("kpis", []):
        b = "—" if k["baseline"] is None else f"{k['baseline']}{k['unit']}"
        c = "—" if k["current"] is None else f"{k['current']}{k['unit']}"
        lines.append(f"| {k['label']} | {b} | {c} | {k['target']}{k['unit']} |")

    lines += ["", "## Hypotheses Ledger", "", "| ID | Cycle | Title | Status | Evidence |", "| :---: | :--- | :--- | :---: | :--- |"]
    for h in hyps:
        ev = (h.get("vm_evidence") or h.get("conclusion") or "—").replace("|", "\\|")
        lines.append(f"| `{h['id']}` | {h.get('cycle', '')} | {h['title']} | **`{h['status']}`** | {ev} |")

    lines += ["", "## Benchmark Cycles", ""]
    for c in benches:
        lines.append(f"### `{c['cycle_id']}` ({c.get('env', 'KVM')})")
        lines.append(f"- **Description:** {c.get('description', '')}")
        lines.append(f"- **Summary:** `{json.dumps(c.get('summary', {}), sort_keys=True)}`")
        lines.append("")

    _atomic_write_text(NOTEBOOK_FILE, "\n".join(lines).rstrip() + "\n")


def init_state() -> None:
    if not STATE_FILE.is_file():
        payload = {
            "program": "HearthScale v1 (Session 17)",
            "status": "RUNNING",
            "current_phase": "Phase 0 · Booting Scientific Methodology & Toolkit",
            "vm_runs": 1,
            "updated_at": utc_now(),
            "kpis": DEFAULT_KPIS,
            "agents": DEFAULT_AGENTS,
            "git": collect_git_snapshot(),
        }
        _atomic_write_json(STATE_FILE, payload)
    if not HYPOTHESES_FILE.is_file():
        _atomic_write_json(HYPOTHESES_FILE, {"hypotheses": []})
    if not BENCHMARKS_FILE.is_file():
        _atomic_write_json(BENCHMARKS_FILE, {"cycles": []})
    append_event("INIT", "Coordinator", "Initialized Session 17 HearthScale v1 scientific state tracker on research/hearthscale-v1")
    render_notebook()


def update_phase(phase: str, actor: str = "Coordinator") -> None:
    state = _read_json(STATE_FILE, {})
    state["current_phase"] = phase
    state["updated_at"] = utc_now()
    state["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, state)
    append_event("PHASE", actor, phase)
    render_notebook()


def update_agent(role_prefix: str, status: str, branch: str | None = None) -> None:
    state = _read_json(STATE_FILE, {})
    for agent in state.get("agents", []):
        if agent["role"].startswith(role_prefix):
            agent["status"] = status
            if branch:
                agent["branch"] = branch
    state["updated_at"] = utc_now()
    _atomic_write_json(STATE_FILE, state)
    render_notebook()


def record_cycle(cycle_id: str, description: str, summary: dict[str, Any], env: str = "KVM", set_baseline: bool = False, bump_vm: bool = True) -> None:
    benches = _read_json(BENCHMARKS_FILE, {"cycles": []})
    entry = {
        "cycle_id": cycle_id,
        "recorded_at": utc_now(),
        "env": env,
        "description": description,
        "summary": summary,
    }
    cycles = [c for c in benches.get("cycles", []) if c.get("cycle_id") != cycle_id]
    cycles.append(entry)
    benches["cycles"] = cycles
    _atomic_write_json(BENCHMARKS_FILE, benches)

    state = _read_json(STATE_FILE, {})
    if bump_vm:
        state["vm_runs"] = int(state.get("vm_runs", 0)) + 1
    for k in state.get("kpis", []):
        key = k["key"]
        if key in summary and summary[key] is not None:
            k["current"] = summary[key]
            if set_baseline or k["baseline"] is None:
                k["baseline"] = summary[key]
    state["updated_at"] = utc_now()
    state["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, state)
    append_event("BENCHMARK_VM" if env.startswith("KVM") else "BENCHMARK", "Coordinator", f"Recorded {cycle_id}: {description}")
    render_notebook()


def set_hypothesis_verdict(hyp_id: str, status: str, evidence: str, commit_sha: str = "", peer_review: str = "", conclusion: str = "") -> None:
    data = _read_json(HYPOTHESES_FILE, {"hypotheses": []})
    found = False
    for h in data.get("hypotheses", []):
        if h["id"] == hyp_id:
            h["status"] = status
            if evidence:
                h["vm_evidence"] = evidence
            if commit_sha:
                h["commit_sha"] = commit_sha
                h["revert_cmd"] = f"git revert -m 1 {commit_sha}"
            if peer_review:
                h["peer_review"] = peer_review
            if conclusion:
                h["conclusion"] = conclusion
            found = True
            break
    if not found:
        raise KeyError(f"Unknown hypothesis id: {hyp_id}")
    _atomic_write_json(HYPOTHESES_FILE, data)
    append_event("VERDICT", "Coordinator", f"{hyp_id} -> {status}: {evidence[:140]}")
    render_notebook()


def sync_git() -> None:
    state = _read_json(STATE_FILE, {})
    state["git"] = collect_git_snapshot()
    state["updated_at"] = utc_now()
    _atomic_write_json(STATE_FILE, state)
    render_notebook()


def mark_complete(summary: str) -> None:
    state = _read_json(STATE_FILE, {})
    state["status"] = "COMPLETE"
    state["current_phase"] = f"COMPLETE · {summary}"
    state["updated_at"] = utc_now()
    state["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, state)
    append_event("COMPLETE", "Coordinator", summary)
    render_notebook()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    p_phase = sub.add_parser("phase")
    p_phase.add_argument("text")
    p_event = sub.add_parser("event")
    p_event.add_argument("kind")
    p_event.add_argument("actor")
    p_event.add_argument("message")
    p_agent = sub.add_parser("agent")
    p_agent.add_argument("role_prefix")
    p_agent.add_argument("status")
    p_agent.add_argument("--branch", default=None)
    p_cycle = sub.add_parser("cycle")
    p_cycle.add_argument("cycle_id")
    p_cycle.add_argument("description")
    p_cycle.add_argument("summary_json")
    p_cycle.add_argument("--env", default="KVM")
    p_cycle.add_argument("--baseline", action="store_true")
    p_cycle.add_argument("--no-bump-vm", action="store_true")
    p_hyp = sub.add_parser("verdict")
    p_hyp.add_argument("hyp_id")
    p_hyp.add_argument("status", choices=["PROPOSED", "TESTING", "ACCEPTED", "REVISED", "REJECTED"])
    p_hyp.add_argument("evidence")
    p_hyp.add_argument("--commit", default="")
    p_hyp.add_argument("--peer-review", default="")
    p_hyp.add_argument("--conclusion", default="")
    sub.add_parser("sync-git")
    p_done = sub.add_parser("complete")
    p_done.add_argument("summary")

    args = parser.parse_args()
    if args.cmd == "init":
        init_state()
    elif args.cmd == "phase":
        update_phase(args.text)
    elif args.cmd == "event":
        append_event(args.kind, args.actor, args.message)
        sync_git()
    elif args.cmd == "agent":
        update_agent(args.role_prefix, args.status, args.branch)
    elif args.cmd == "cycle":
        record_cycle(args.cycle_id, args.description, json.loads(args.summary_json), args.env, args.baseline, not args.no_bump_vm)
    elif args.cmd == "verdict":
        set_hypothesis_verdict(args.hyp_id, args.status, args.evidence, args.commit, args.peer_review, args.conclusion)
    elif args.cmd == "sync-git":
        sync_git()
    elif args.cmd == "complete":
        mark_complete(args.summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
