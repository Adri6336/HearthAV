#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Atomic scientific state tracker for HearthShell v4 (Session 2 — Moved-Goalpost Defense).

Maintains `STATE.json`, `hypotheses.json`, `benchmarks.json`, `events.jsonl`, and
`LAB_NOTEBOOK.md` under `research_bash_inspector_v4/` so the real-time GTK 3
research viewer displays every hypothesis (H13+), KVM VM test run, peer review,
and ACCEPT/REJECT/REVISED verdict live.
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
RESEARCH_ROOT = REPO_ROOT / "research" / "hearthshell_v4"
STATE_DIR = RESEARCH_ROOT / "state"
STATE_FILE = STATE_DIR / "STATE.json"
HYPOTHESES_FILE = STATE_DIR / "hypotheses.json"
BENCHMARKS_FILE = STATE_DIR / "benchmarks.json"
EVENTS_FILE = STATE_DIR / "events.jsonl"
NOTEBOOK_FILE = RESEARCH_ROOT / "LAB_NOTEBOOK.md"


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
    """Read current branch, v4 research branches, and commits ahead of v3/main."""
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
        base_ref = "research/bash-inspector-v3"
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
            "commits_ahead_of_v3": int(all_ahead) if all_ahead.isdigit() else len(log_out),
            "recent_commits": log_out,
        }
    except Exception as exc:
        return {
            "current_branch": "unknown",
            "base_branch": "research/bash-inspector-v3",
            "research_branches": [],
            "commits_ahead_of_v3": 0,
            "recent_commits": [],
            "error": str(exc),
        }


def init_program() -> dict[str, Any]:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    state = {
        "program": "HearthShell v4 (Session 2) — Moved-Goalpost Defense Indicators Program",
        "branch": "research/bash-inspector-v4",
        "started_at": utc_now(),
        "updated_at": utc_now(),
        "status": "RUNNING",
        "current_phase": "Phase 0 · Defining 7 Moved-Goalpost Defense Indicators & Launching Session 2",
        "vm_lab": {
            "status": "READY",
            "isolation": "Hardware KVM (hearthav-kvm-testvm:v1, Linux 6.8.0-163-generic, Landlock v4, Seccomp mode 2, -nic none)",
            "kernel": "Linux 6.8.0-163-generic (KVM)",
            "runs_completed": 1,
            "last_run_at": utc_now(),
        },
        "kpis": {
            "baseline": {},
            "current": {},
        },
        "agents": [
            {"name": "Coordinator (Principal Investigator)", "branch": "research/bash-inspector-v4", "status": "ACTIVE", "focus": "Session 2 orchestration, hypothesis design, KVM verification, merges"},
            {"name": "Defense Metrics & Adversarial Suite Scientist", "branch": "research/bi-v4/corpus-v4-metrics", "status": "PENDING", "focus": "7-indicator v4 defense corpus, metamorphic clusters, 18-scenario PKI & local-context VM lab"},
            {"name": "Explanation Fidelity & Actionable Defense Engineer", "branch": "research/bi-v4/explain-actionable", "status": "PENDING", "focus": "Anti-flooding disclosure (EFI), blast-radius, reversibility, MITRE & safe alternatives (ADSS)"},
            {"name": "Polyglot, Cloud & Supply-Chain Engineer", "branch": "research/bi-v4/polyglot-supplychain", "status": "PENDING", "focus": "gawk/node/perl/ruby/php/lua unfolding, K8s/Helm/Pip/Npm/Make escapes (PLRD) & kill-chains (KCC)"},
            {"name": "Metamorphic, Local-Context & Resilience Engineer", "branch": "research/bi-v4/metamorphic-resilience", "status": "PENDING", "focus": "Metamorphic invariance (MIR), live PKI/HTTP bombs & local-context (SCLH), p99 & fuzzing (TLDC)"},
            {"name": "Independent Red-Team Wargame Reviewer", "branch": "research/bi-v4/redteam-v4", "status": "PENDING", "focus": "Unseen multi-indicator adversarial audits, benign-twin traps & ACCEPT/REVISE/REJECT sign-off"},
            {"name": "Blue-Team Hardening Engineer", "branch": "research/bi-v4/blue-hardening-v4", "status": "PENDING", "focus": "Root-cause remediation of Red-Team Wargame findings & final generalization"},
        ],
        "git": collect_git_snapshot(),
    }
    _atomic_write_json(STATE_FILE, state)
    if not HYPOTHESES_FILE.is_file():
        _atomic_write_json(HYPOTHESES_FILE, [])
    if not BENCHMARKS_FILE.is_file():
        _atomic_write_json(BENCHMARKS_FILE, {"cycles": []})
    append_event(
        "PROGRAM_INIT",
        "Coordinator",
        "Initialized HearthShell v4 (Session 2) moved-goalpost defense research program on branch research/bash-inspector-v4 with 7 new defense indicators (EFI, MIR, PLRD, KCC/BTS, ADSS, SCLH, TLDC).",
    )
    rebuild_notebook()
    return state


def update_state(**updates: Any) -> dict[str, Any]:
    state = _read_json(STATE_FILE, {})
    for k, v in updates.items():
        if isinstance(v, dict) and isinstance(state.get(k), dict):
            state[k].update(v)
        else:
            state[k] = v
    state["updated_at"] = utc_now()
    state["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, state)
    return state


def update_agent(name_prefix: str, *, status: str | None = None, focus: str | None = None, branch: str | None = None) -> None:
    state = _read_json(STATE_FILE, {})
    agents = state.get("agents", [])
    matched = False
    for ag in agents:
        if ag["name"].lower().startswith(name_prefix.lower()) or (branch and ag.get("branch") == branch):
            if status is not None:
                ag["status"] = status
            if focus is not None:
                ag["focus"] = focus
            if branch is not None:
                ag["branch"] = branch
            matched = True
            break
    if not matched:
        agents.append({"name": name_prefix, "branch": branch or "", "status": status or "ACTIVE", "focus": focus or ""})
    state["agents"] = agents
    state["updated_at"] = utc_now()
    state["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, state)


def upsert_hypothesis(hyp: dict[str, Any]) -> None:
    hyps: list[dict[str, Any]] = _read_json(HYPOTHESES_FILE, [])
    hid = hyp["id"]
    hyp["updated_at"] = utc_now()
    hyp.setdefault("created_at", hyp["updated_at"])
    replaced = False
    for idx, existing in enumerate(hyps):
        if existing.get("id") == hid:
            merged = dict(existing)
            merged.update(hyp)
            hyps[idx] = merged
            replaced = True
            break
    if not replaced:
        hyps.append(hyp)
    _atomic_write_json(HYPOTHESES_FILE, hyps)
    update_state()
    rebuild_notebook()


def record_benchmark_cycle(cycle_record: dict[str, Any]) -> None:
    bdata = _read_json(BENCHMARKS_FILE, {"cycles": []})
    cycles: list[dict[str, Any]] = bdata.get("cycles", [])
    cid = cycle_record["cycle_id"]
    cycle_record["recorded_at"] = utc_now()
    replaced = False
    for idx, c in enumerate(cycles):
        if c.get("cycle_id") == cid:
            cycles[idx] = cycle_record
            replaced = True
            break
    if not replaced:
        cycles.append(cycle_record)
    bdata["cycles"] = cycles
    _atomic_write_json(BENCHMARKS_FILE, bdata)

    summary = cycle_record.get("summary", {})
    state = _read_json(STATE_FILE, {})
    kpis = state.setdefault("kpis", {"baseline": {}, "current": {}})
    if cid == "S2_C0_BASELINE" or not kpis.get("baseline"):
        kpis["baseline"] = summary
    kpis["current"] = summary
    vm_lab = state.setdefault("vm_lab", {})
    vm_lab["runs_completed"] = int(vm_lab.get("runs_completed", 0)) + 1
    vm_lab["last_run_at"] = utc_now()
    if cycle_record.get("vm_kernel"):
        vm_lab["kernel"] = cycle_record["vm_kernel"]
    state["updated_at"] = utc_now()
    state["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, state)
    rebuild_notebook()


def rebuild_notebook() -> None:
    """Render an up-to-date human-readable LAB_NOTEBOOK.md from live Session 2 JSON state."""
    state = _read_json(STATE_FILE, {})
    hyps = _read_json(HYPOTHESES_FILE, [])
    bdata = _read_json(BENCHMARKS_FILE, {"cycles": []})

    lines = [
        "# HearthShell v4 (Session 2) — Moved-Goalpost Defense Lab Notebook",
        "",
        f"- **Branch:** `{state.get('branch', 'research/bash-inspector-v4')}`",
        f"- **Status:** `{state.get('status', 'RUNNING')}` — {state.get('current_phase', '')}",
        f"- **Started:** {state.get('started_at', '')} · **Last Updated:** {state.get('updated_at', '')}",
        f"- **Secure VM Lab:** `{state.get('vm_lab', {}).get('status', 'UNKNOWN')}` ({state.get('vm_lab', {}).get('isolation', '')}, runs: {state.get('vm_lab', {}).get('runs_completed', 0)})",
        "",
        "## Headline Moved-Goalpost KPI Progression (KVM VM Measured)",
        "",
        "| Indicator / Metric | Baseline (`S2_C0_BASELINE`) | Current | Delta |",
        "| :--- | :---: | :---: | :---: |",
    ]
    base_kpi = state.get("kpis", {}).get("baseline", {})
    cur_kpi = state.get("kpis", {}).get("current", {})
    for k in list(dict.fromkeys(list(base_kpi.keys()) + list(cur_kpi.keys()))):
        bv = base_kpi.get(k, "—")
        cv = cur_kpi.get(k, "—")
        delta = "—"
        if isinstance(bv, (int, float)) and isinstance(cv, (int, float)):
            d = cv - bv
            delta = f"{d:+.2f}" if isinstance(d, float) else f"{d:+d}"
        lines.append(f"| `{k}` | `{bv}` | `{cv}` | `{delta}` |")

    lines += [
        "",
        "## Session 2 Hypotheses Ledger (`H13`+)",
        "",
        "| ID | Cycle | Status | Branch | Commit | Title |",
        "| :--- | :---: | :---: | :--- | :---: | :--- |",
    ]
    for h in hyps:
        lines.append(
            f"| **{h.get('id')}** | {h.get('cycle', '')} | **{h.get('status', '')}** | "
            f"`{h.get('branch', '')}` | `{h.get('commit_sha', '—')}` | {h.get('title', '')} |"
        )

    for h in hyps:
        lines += [
            "",
            f"### {h.get('id')}: {h.get('title', '')} [{h.get('status', '')}]",
            "",
            f"- **Owner:** {h.get('owner_agent', '')} · **Branch:** `{h.get('branch', '')}` · **Commit:** `{h.get('commit_sha', 'pending')}`",
            f"- **Problem:** {h.get('problem', '')}",
            f"- **Hypothesis:** {h.get('hypothesis', '')}",
            f"- **Acceptance Criteria:** {h.get('acceptance_criteria', '')}",
        ]
        ev = h.get("vm_evidence") or {}
        if ev:
            lines.append(f"- **KVM VM Evidence:** `{json.dumps(ev, sort_keys=True)}`")
        pr = h.get("peer_review") or {}
        if pr:
            lines.append(f"- **Peer Review ({pr.get('reviewer_agent', 'Reviewer')}):** **{pr.get('verdict', '')}** — {pr.get('findings', '')}")
        if h.get("conclusion"):
            lines.append(f"- **Conclusion:** {h['conclusion']}")
        if h.get("revert_cmd"):
            lines.append(f"- **Revert Command:** `{h['revert_cmd']}`")

    cycles = bdata.get("cycles", [])
    if cycles:
        lines += ["", "## VM Benchmark Cycles", ""]
        for c in cycles:
            lines.append(f"- **{c.get('cycle_id')}** ({c.get('recorded_at', '')}): `{json.dumps(c.get('summary', {}), sort_keys=True)}`")

    NOTEBOOK_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Update HearthShell v4 (Session 2) research tracker state.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    p_ev = sub.add_parser("event")
    p_ev.add_argument("kind")
    p_ev.add_argument("actor")
    p_ev.add_argument("message")
    p_phase = sub.add_parser("phase")
    p_phase.add_argument("phase")
    p_phase.add_argument("--status", default="RUNNING")
    sub.add_parser("sync-git")
    args = parser.parse_args()
    if args.cmd == "init":
        init_program()
    elif args.cmd == "event":
        append_event(args.kind, args.actor, args.message)
    elif args.cmd == "phase":
        update_state(current_phase=args.phase, status=args.status)
        append_event("PHASE_CHANGE", "Coordinator", f"Entered {args.phase} ({args.status})")
    elif args.cmd == "sync-git":
        update_state()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
