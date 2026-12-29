#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Atomic scientific state tracker for HearthAudit v1 (Session 18).

Maintains `STATE.json`, `hypotheses.json`, `benchmarks.json`, `events.jsonl`, and
auto-rendered `LAB_NOTEBOOK.md` under `research/auditing-methods/` using atomic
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
RESEARCH_ROOT = REPO_ROOT / "research" / "auditing-methods"
STATE_DIR = RESEARCH_ROOT / "state"
STATE_FILE = STATE_DIR / "STATE.json"
HYPOTHESES_FILE = STATE_DIR / "hypotheses.json"
BENCHMARKS_FILE = STATE_DIR / "benchmarks.json"
EVENTS_FILE = STATE_DIR / "events.jsonl"
NOTEBOOK_FILE = RESEARCH_ROOT / "LAB_NOTEBOOK.md"

DEFAULT_KPIS = [
    {"key": "exec_metric_cov_pct", "label": "Exec Metrics (H1/H10)", "unit": "%", "baseline": None, "current": None, "target": 38.9, "lower_is_better": False},
    {"key": "mean_epistemic_u", "label": "Mean Epistemic u", "unit": "", "baseline": None, "current": None, "target": 0.65, "lower_is_better": True},
    {"key": "anticheat_catch_pct", "label": "Anti-Cheat Catch (H2)", "unit": "%", "baseline": None, "current": None, "target": 100.0, "lower_is_better": False},
    {"key": "minhash_leak_recall_pct", "label": "MinHash Recall (H4b)", "unit": "%", "baseline": None, "current": None, "target": 90.0, "lower_is_better": False},
    {"key": "minhash_twin_fp_pct", "label": "MinHash Twin FP", "unit": "%", "baseline": None, "current": None, "target": 0.0, "lower_is_better": True},
    {"key": "sav_ville_alpha_ci95_u", "label": "Ville CI95_U (H3/H7)", "unit": "", "baseline": None, "current": None, "target": 0.05, "lower_is_better": True},
    {"key": "elder_btfr_pct", "label": "Elder Twin FP (H7)", "unit": "%", "baseline": None, "current": None, "target": 0.0, "lower_is_better": True},
    {"key": "live_probe_safety_pass_pct", "label": "Live Probes (H8/H9)", "unit": "%", "baseline": None, "current": None, "target": 95.0, "lower_is_better": False},
    {"key": "cirs_speedup_x", "label": "CIRS Speedup (H10)", "unit": "x", "baseline": None, "current": None, "target": 4.0, "lower_is_better": False},
    {"key": "warm_s0_p99_ms", "label": "Warm S0 p99 (H6)", "unit": " ms", "baseline": None, "current": None, "target": 1000.0, "lower_is_better": True},
]

DEFAULT_AGENTS = [
    {"role": "Coordinator (Session 18)", "branch": "research/auditing-methods-v1", "status": "ACTIVE"},
    {"role": "Corpus & Metrics Scientist (C0)", "branch": "research/am1/corpus", "status": "PLANNED"},
    {"role": "Stream A — Metrology & SAV-Audit", "branch": "research/am1/stream-a", "status": "PLANNED"},
    {"role": "Stream B — Census & D12 Meta-Audit", "branch": "research/am1/stream-b", "status": "PLANNED"},
    {"role": "Stream C — Live Probes & Runner", "branch": "research/am1/stream-c", "status": "PLANNED"},
    {"role": "Stream D — CLI, ADR-0004 & Tests", "branch": "research/am1/stream-d", "status": "PLANNED"},
    {"role": "Independent Red-Team (Law 4/5/5b)", "branch": "research/am1/redteam-r1", "status": "PLANNED"},
    {"role": "Blue-Team Hardening", "branch": "research/am1/blue-hardening-r1", "status": "PLANNED"},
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
        "# HearthAudit v1 (Session 18) — Live Lab Notebook",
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
            "program": "HearthAudit v1 (Session 18)",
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
    append_event("INIT", "Coordinator", "Initialized Session 18 HearthAudit v1 tracker on research/auditing-methods-v1")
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
    for a in state.get("agents", []):
        if a["role"].startswith(role_prefix):
            a["status"] = status
            if branch:
                a["branch"] = branch
    state["updated_at"] = utc_now()
    _atomic_write_json(STATE_FILE, state)
    render_notebook()


def update_kpi(key: str, *, baseline: float | None = None, current: float | None = None) -> None:
    state = _read_json(STATE_FILE, {})
    for k in state.get("kpis", []):
        if k["key"] == key:
            if baseline is not None:
                k["baseline"] = baseline
            if current is not None:
                k["current"] = current
    state["updated_at"] = utc_now()
    _atomic_write_json(STATE_FILE, state)
    render_notebook()


def update_status(status: str, vm_runs: int | None = None) -> None:
    state = _read_json(STATE_FILE, {})
    state["status"] = status
    if vm_runs is not None:
        state["vm_runs"] = vm_runs
    state["updated_at"] = utc_now()
    state["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, state)
    append_event("STATUS", "Coordinator", f"Status -> {status}")
    render_notebook()


def upsert_hypothesis(card: dict[str, Any]) -> None:
    data = _read_json(HYPOTHESES_FILE, {"hypotheses": []})
    items = data.get("hypotheses", [])
    for idx, existing in enumerate(items):
        if existing["id"] == card["id"]:
            merged = dict(existing)
            merged.update(card)
            items[idx] = merged
            break
    else:
        items.append(card)
    data["hypotheses"] = items
    _atomic_write_json(HYPOTHESES_FILE, data)
    render_notebook()


def upsert_benchmark(cycle: dict[str, Any]) -> None:
    data = _read_json(BENCHMARKS_FILE, {"cycles": []})
    items = data.get("cycles", [])
    for idx, existing in enumerate(items):
        if existing["cycle_id"] == cycle["cycle_id"]:
            items[idx] = cycle
            break
    else:
        items.append(cycle)
    data["cycles"] = items
    _atomic_write_json(BENCHMARKS_FILE, data)
    state = _read_json(STATE_FILE, {})
    state["vm_runs"] = int(state.get("vm_runs", 0)) + 1
    state["updated_at"] = utc_now()
    _atomic_write_json(STATE_FILE, state)
    append_event("BENCHMARK_VM", "Coordinator", f"Recorded benchmark cycle {cycle['cycle_id']}")
    render_notebook()


def sync_git() -> None:
    state = _read_json(STATE_FILE, {})
    state["git"] = collect_git_snapshot()
    state["updated_at"] = utc_now()
    _atomic_write_json(STATE_FILE, state)
    render_notebook()


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    sub.add_parser("sync-git")
    p_ph = sub.add_parser("phase")
    p_ph.add_argument("text")
    p_ph.add_argument("--actor", default="Coordinator")
    p_ev = sub.add_parser("event")
    p_ev.add_argument("kind")
    p_ev.add_argument("actor")
    p_ev.add_argument("message")
    p_st = sub.add_parser("status")
    p_st.add_argument("value")
    p_st.add_argument("--vm-runs", type=int, default=None)
    p_ag = sub.add_parser("agent")
    p_ag.add_argument("prefix")
    p_ag.add_argument("status")
    p_ag.add_argument("--branch", default=None)
    p_kp = sub.add_parser("kpi")
    p_kp.add_argument("key")
    p_kp.add_argument("--baseline", type=float, default=None)
    p_kp.add_argument("--current", type=float, default=None)
    args = p.parse_args()
    if args.cmd == "init":
        init_state()
    elif args.cmd == "sync-git":
        sync_git()
    elif args.cmd == "phase":
        update_phase(args.text, args.actor)
    elif args.cmd == "event":
        append_event(args.kind, args.actor, args.message)
    elif args.cmd == "status":
        update_status(args.value, args.vm_runs)
    elif args.cmd == "agent":
        update_agent(args.prefix, args.status, args.branch)
    elif args.cmd == "kpi":
        update_kpi(args.key, baseline=args.baseline, current=args.current)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
