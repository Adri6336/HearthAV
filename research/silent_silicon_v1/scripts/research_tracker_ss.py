#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Atomic scientific state tracker for Silent Silicon v1 (Session 10 — Phase 2).

Maintains `STATE.json`, `hypotheses.json`, `benchmarks.json`, `events.jsonl`, and
`LAB_NOTEBOOK.md` under `research/silent_silicon_v1/` so the real-time GTK 3
research viewer displays every hypothesis (H1+), KVM/Rust/eBPF benchmark cycle,
Phase 2 silent-silicon & surgical-isolation ablation (M0..M6), independent
Red-Team audits (Laws 4 & 5), and verdicts live.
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
RESEARCH_ROOT = REPO_ROOT / "research" / "silent_silicon_v1"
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
        return {
            "current_branch": "unknown",
            "base_branch": "main",
            "research_branches": [],
            "commits_ahead_of_main": 0,
            "recent_commits": [],
            "error": str(exc),
        }


def init_program() -> dict[str, Any]:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    state = {
        "program": "Silent Silicon v1 (Session 10) — Phase 2 Silent Silicon & Surgical Isolation (HW TPM2, External V_pkg & RawFS, dev/agent Zones & BenignRole/STARTUP, FIDO2 Authority Gates, Agentic C2 Turn-Taking Detector)",
        "branch": "research/silent-silicon-v1",
        "started_at": utc_now(),
        "updated_at": utc_now(),
        "status": "RUNNING",
        "current_phase": "Phase 0 · Booted Scientific Toolkit on research/silent-silicon-v1, Verified Air-Gapped KVM & Rust 1.95 / Clang 18 Lab",
        "vm_lab": {
            "status": "READY",
            "isolation": "Hardware KVM (hearthav-kvm-testvm:v1, Linux 6.8.0-163-generic, Landlock v4, -nic none) + Offline Rust 1.95 / Clang 18 eBPF Lab (hearthav-lab:phase3)",
            "kernel": "Linux 6.8.0-163-generic (KVM)",
            "runs_completed": 1,
            "last_run_at": utc_now(),
        },
        "kpis": {
            "baseline": {},
            "current": {},
        },
        "agents": [
            {"name": "Coordinator (Principal Investigator)", "branch": "research/silent-silicon-v1", "status": "ACTIVE", "focus": "Session 10 orchestration, peer-reviewed literature synthesis, falsifiable hypotheses (M0..M6), KVM/Rust/eBPF verification & graduation"},
            {"name": "Phase 2A–2D Codebase Auditors (x4)", "branch": "research/silent-silicon-v1", "status": "ACTIVE", "focus": "Exact file:line ground-truth audit across Workstreams 2A (TPM2/V_pkg/RawFS), 2B (Zones/BenignRole/STARTUP), 2C (FIDO2/Polkit), 2D (Agentic C2)"},
            {"name": "Corpus & Baseline Scientist", "branch": "research/ss10/corpus", "status": "PENDING", "focus": "SHA-256 deduplicated Phase 2 adversarial + minimal-pair benign twin + battery/wake corpus & honest S10_C0_BASELINE + M1–M3 ablations"},
            {"name": "Stream 2A Engineer (HW TPM2, V_pkg & RawFS)", "branch": "research/ss10/stream-2a", "status": "PENDING", "focus": "Real TPM2_Quote/Unseal/SRK-param-enc/PolicyAuthorize, offline_firmware_state, external signed V_pkg, TPM2 crossview_snap, Btrfs/XFS/LUKS rawfs"},
            {"name": "Stream 2B Engineer (Zones, BenignRole & STARTUP)", "branch": "research/ss10/stream-2b", "status": "PENDING", "focus": "hearth-ctl run --zone dev|agent, Build/Ide/Browser discount revocation (Rust+Py parity), expanded policy.h STARTUP & E_sys plugin protection"},
            {"name": "Stream 2C+2D Engineer (FIDO2 Gates & Agentic C2)", "branch": "research/ss10/stream-2cd", "status": "PENDING", "focus": "FIDO2+Polkit physical-touch gates (MCP/unlock/immune) + ssh ed25519-sk assistant; low-overhead Agentic C2 turn-taking detector in hearth-wall->HearthMesh"},
            {"name": "Independent Red-Team Reviewer (Read-Only)", "branch": "research/ss10/redteam", "status": "PENDING", "focus": "Law 4 & Law 5 SHA-256 disjoint Phase 2 TPM2/V_pkg/zone/FIDO2/MCP/C2/benign-twin wargame"},
            {"name": "Blue-Team Hardening Engineer", "branch": "research/silent-silicon-v1", "status": "PENDING", "focus": "Root-cause remediation of Red-Team findings & Law 5 unseen generalization sign-off"},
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
        "Initialized Silent Silicon v1 (Session 10 — Phase 2) on research/silent-silicon-v1 with 8 Phase 2 KPIs (STTR, SZPR, PTAG, ACTD, SILO, BEEP, BTFR, Overall).",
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
    if cid == "S10_C0_BASELINE" or not kpis.get("baseline"):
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
    """Render an up-to-date human-readable LAB_NOTEBOOK.md from live Session 10 JSON state."""
    state = _read_json(STATE_FILE, {})
    hyps = _read_json(HYPOTHESES_FILE, [])
    bdata = _read_json(BENCHMARKS_FILE, {"cycles": []})

    lines = [
        "# Silent Silicon v1 (Session 10 — Phase 2) — Scientific Lab Notebook",
        "",
        f"- **Branch:** `{state.get('branch', 'research/silent-silicon-v1')}`",
        f"- **Status:** `{state.get('status', 'RUNNING')}` — {state.get('current_phase', '')}",
        f"- **Started:** {state.get('started_at', '')} · **Last Updated:** {state.get('updated_at', '')}",
        f"- **Secure VM Lab:** `{state.get('vm_lab', {}).get('status', 'UNKNOWN')}` ({state.get('vm_lab', {}).get('isolation', '')}, runs: {state.get('vm_lab', {}).get('runs_completed', 0)})",
        "",
        "## Headline Phase 2 Silent Silicon, Surgical Isolation, UX & Battery KPI Progression",
        "",
        "| Indicator / Metric | Baseline (`S10_C0_BASELINE`) | Current | Delta |",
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
        "## Session 10 Hypotheses Ledger (`H1`+)",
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
            f"### {h.get('id')} — {h.get('title')} (`{h.get('status')}`)",
            f"- **Cycle:** {h.get('cycle', '—')} · **Owner:** {h.get('owner_agent', '—')} · **Branch:** `{h.get('branch', '—')}` · **Commit:** `{h.get('commit_sha', 'pending')}`",
            f"- **Problem:** {h.get('problem', '—')}",
            f"- **Hypothesis:** {h.get('hypothesis', '—')}",
            f"- **Null Hypothesis (`H0`):** {h.get('null_hypothesis', '—')}",
            f"- **Acceptance Criteria:** {h.get('acceptance_criteria', '—')}",
        ]
        if h.get("conclusion"):
            lines.append(f"- **Conclusion:** {h.get('conclusion')}")

    cycles = bdata.get("cycles", [])
    if cycles:
        lines += ["", "## Recorded Benchmark Cycles", ""]
        for c in cycles:
            lines.append(f"- **`{c.get('cycle_id')}`** ({c.get('recorded_at', '')}): {c.get('description', '')}")
            lines.append(f"  - Summary: `{json.dumps(c.get('summary', {}), sort_keys=True)}`")

    NOTEBOOK_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Silent Silicon v1 (Session 10) scientific tracker CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    sub.add_parser("sync-git")
    p_phase = sub.add_parser("phase")
    p_phase.add_argument("text")
    p_ev = sub.add_parser("event")
    p_ev.add_argument("kind")
    p_ev.add_argument("actor")
    p_ev.add_argument("message")
    args = parser.parse_args()

    if args.cmd == "init":
        init_program()
    elif args.cmd == "sync-git":
        update_state()
        rebuild_notebook()
    elif args.cmd == "phase":
        update_state(current_phase=args.text)
        append_event("PHASE", "Coordinator", args.text)
        rebuild_notebook()
    elif args.cmd == "event":
        append_event(args.kind, args.actor, args.message)
        rebuild_notebook()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
