#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Atomic scientific state tracker for Refinement Audit v1.

Maintains `STATE.json`, `hypotheses.json`, `benchmarks.json`, `events.jsonl`, and
auto-rendered `LAB_NOTEBOOK.md` under `research/refinement_audit_v1/` using atomic
`mkstemp` + `fsync` + `os.replace` writes for the live GTK 3 viewer.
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
RESEARCH_ROOT = REPO_ROOT / "research" / "refinement_audit_v1"
STATE_DIR = RESEARCH_ROOT / "state"
STATE_FILE = STATE_DIR / "STATE.json"
HYPOTHESES_FILE = STATE_DIR / "hypotheses.json"
BENCHMARKS_FILE = STATE_DIR / "benchmarks.json"
EVENTS_FILE = STATE_DIR / "events.jsonl"
NOTEBOOK_FILE = RESEARCH_ROOT / "LAB_NOTEBOOK.md"

DEFAULT_KPIS = [
    {"key": "py_benign_fpr_pct", "label": "Py Benign FPR", "unit": "%", "baseline": 0.4464, "current": None, "target": 0.05, "lower_is_better": True},
    {"key": "rs_benign_fpr_pct", "label": "Rs Benign FPR", "unit": "%", "baseline": 0.4066, "current": None, "target": 0.05, "lower_is_better": True},
    {"key": "redteam_recall_pct", "label": "Red-Team Recall", "unit": "%", "baseline": 2.958, "current": None, "target": 2.80, "lower_is_better": False},
    {"key": "py_rs_kappa", "label": "Py↔Rs Kappa", "unit": "", "baseline": 0.6900, "current": None, "target": 0.90, "lower_is_better": False},
    {"key": "py_p99_ms", "label": "Py Latency p99", "unit": " ms", "baseline": 158.69, "current": None, "target": 50.0, "lower_is_better": True},
    {"key": "rs_p99_ms", "label": "Rs Latency p99", "unit": " ms", "baseline": 22.11, "current": None, "target": 15.0, "lower_is_better": True},
    {"key": "deep_cf_unowned_mvm_pct", "label": "Deep Unowned MVM", "unit": "%", "baseline": 14.98, "current": None, "target": 1.0, "lower_is_better": True},
    {"key": "immune_calm_skip_p02_08_pct", "label": "Calm-Skip P02/03/08", "unit": "%", "baseline": None, "current": None, "target": 50.0, "lower_is_better": False},
    {"key": "immune_p12_max_norm", "label": "Immune P11/12 Norm", "unit": "", "baseline": None, "current": None, "target": 0.45, "lower_is_better": True},
]

DEFAULT_AGENTS = [
    {"role": "Coordinator & Engineer", "branch": "research/refinement-audit-v1", "status": "ACTIVE"},
    {"role": "Independent Red-Team (Law 4/5)", "branch": "read-only subagent", "status": "PLANNED"},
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
        "# Refinement Audit v1 — Live Lab Notebook",
        "",
        f"- **Status:** `{state.get('status', 'RUNNING')}`",
        f"- **Phase:** {state.get('current_phase', '—')}",
        f"- **KVM Runs:** {state.get('vm_runs', 0)}",
        f"- **Updated:** {state.get('updated_at', '—')}",
        "",
        "## KPIs (non-compensatory gates)",
        "",
        "| Metric | Baseline (`C0`) | Current | Target |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for k in state.get("kpis", []):
        op = "<=" if k.get("lower_is_better") else ">="
        lines.append(
            f"| {k['label']} (`{k['key']}`) | `{k.get('baseline')}` | `{k.get('current')}` | `{op} {k['target']}{k['unit']}` |"
        )
    lines.extend(["", "## Hypotheses", ""])
    for h in hyps:
        lines.append(f"- **[{h['status']}] {h['id']}** ({h.get('cycle', '')}): {h['title']}")
        lines.append(f"  - H0: {h.get('null_hypothesis', '')}")
        if h.get("evidence"):
            lines.append(f"  - Evidence: {h['evidence']}")
    lines.extend(["", "## Benchmark Cycles", ""])
    for c in benches:
        s = c.get("summary") or {}
        kv = ", ".join(f"`{k}={v}`" for k, v in sorted(s.items()))
        lines.append(f"- **{c['cycle_id']}** ({c.get('env', 'local')}): {c.get('description', '')}")
        if kv:
            lines.append(f"  - {kv}")
    _atomic_write_text(NOTEBOOK_FILE, "\n".join(lines) + "\n")


def cmd_init(_args: argparse.Namespace) -> int:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    if not STATE_FILE.is_file():
        state = {
            "program": "refinement_audit_v1",
            "status": "RUNNING",
            "current_phase": "Step 0 — Toolkit booted & ADR-0005 authored",
            "vm_runs": 0,
            "updated_at": utc_now(),
            "kpis": DEFAULT_KPIS,
            "agents": DEFAULT_AGENTS,
            "git": collect_git_snapshot(),
        }
        _atomic_write_json(STATE_FILE, state)
    if not HYPOTHESES_FILE.is_file():
        _atomic_write_json(HYPOTHESES_FILE, {"hypotheses": []})
    if not BENCHMARKS_FILE.is_file():
        _atomic_write_json(BENCHMARKS_FILE, {"cycles": []})
    append_event("INIT", "coordinator", "Refinement Audit v1 scientific tracker initialized.")
    render_notebook()
    return 0


def cmd_phase(args: argparse.Namespace) -> int:
    state = _read_json(STATE_FILE, {})
    state["current_phase"] = args.phase
    if args.status:
        state["status"] = args.status
    if args.inc_vm:
        state["vm_runs"] = int(state.get("vm_runs", 0)) + 1
    state["updated_at"] = utc_now()
    state["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, state)
    append_event("PHASE", "coordinator", args.phase)
    render_notebook()
    return 0


def cmd_kpi(args: argparse.Namespace) -> int:
    state = _read_json(STATE_FILE, {})
    for k in state.get("kpis", []):
        if k["key"] == args.key:
            val = float(args.value)
            if args.baseline:
                k["baseline"] = val
            else:
                k["current"] = val
            break
    else:
        raise SystemExit(f"Unknown KPI key: {args.key}")
    state["updated_at"] = utc_now()
    state["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, state)
    append_event("KPI", "coordinator", f"{args.key}={'base:' if args.baseline else ''}{args.value}")
    render_notebook()
    return 0


def cmd_hyp(args: argparse.Namespace) -> int:
    data = _read_json(HYPOTHESES_FILE, {"hypotheses": []})
    hyps = data["hypotheses"]
    found = None
    for h in hyps:
        if h["id"] == args.id:
            found = h
            break
    if found is None:
        found = {"id": args.id, "title": args.title or args.id, "null_hypothesis": args.h0 or "", "cycle": args.cycle or "", "status": args.status or "PLANNED", "evidence": args.evidence or ""}
        hyps.append(found)
    else:
        if args.title:
            found["title"] = args.title
        if args.h0:
            found["null_hypothesis"] = args.h0
        if args.cycle:
            found["cycle"] = args.cycle
        if args.status:
            found["status"] = args.status
        if args.evidence is not None:
            found["evidence"] = args.evidence
    _atomic_write_json(HYPOTHESES_FILE, data)
    append_event("HYP", args.id, f"[{found['status']}] {found['title']} {found.get('evidence', '')[:160]}")
    render_notebook()
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    data = _read_json(BENCHMARKS_FILE, {"cycles": []})
    summary = json.loads(args.summary_json)
    rec = {
        "cycle_id": args.cycle_id,
        "ts": utc_now(),
        "env": args.env,
        "description": args.description,
        "summary": summary,
    }
    data["cycles"].append(rec)
    _atomic_write_json(BENCHMARKS_FILE, data)
    append_event("BENCH", args.cycle_id, f"{args.env}: {args.description}")
    render_notebook()
    return 0


def cmd_event(args: argparse.Namespace) -> int:
    append_event(args.kind, args.actor, args.message)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("phase")
    p.add_argument("--phase", required=True)
    p.add_argument("--status", default="")
    p.add_argument("--inc-vm", action="store_true")
    p.set_defaults(func=cmd_phase)

    p = sub.add_parser("kpi")
    p.add_argument("--key", required=True)
    p.add_argument("--value", required=True)
    p.add_argument("--baseline", action="store_true")
    p.set_defaults(func=cmd_kpi)

    p = sub.add_parser("hyp")
    p.add_argument("--id", required=True)
    p.add_argument("--title", default="")
    p.add_argument("--h0", default="")
    p.add_argument("--cycle", default="")
    p.add_argument("--status", default="")
    p.add_argument("--evidence", default=None)
    p.set_defaults(func=cmd_hyp)

    p = sub.add_parser("bench")
    p.add_argument("--cycle-id", required=True)
    p.add_argument("--env", default="local")
    p.add_argument("--description", default="")
    p.add_argument("--summary-json", required=True)
    p.set_defaults(func=cmd_bench)

    p = sub.add_parser("event")
    p.add_argument("--kind", default="NOTE")
    p.add_argument("--actor", default="coordinator")
    p.add_argument("--message", required=True)
    p.set_defaults(func=cmd_event)

    args = ap.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
