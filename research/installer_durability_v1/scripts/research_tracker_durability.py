#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Atomic scientific state tracker for Installer Durability v1 (Session 16).

Maintains `STATE.json`, `hypotheses.json`, `benchmarks.json`, `events.jsonl`, and
auto-rendered `LAB_NOTEBOOK.md` under `research/installer_durability_v1/` so the live
GTK 3 research viewer displays every hypothesis (H1-H5), benchmark cycle, and verdict.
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
RESEARCH_ROOT = REPO_ROOT / "research" / "installer_durability_v1"
STATE_DIR = RESEARCH_ROOT / "state"
STATE_FILE = STATE_DIR / "STATE.json"
HYPOTHESES_FILE = STATE_DIR / "hypotheses.json"
BENCHMARKS_FILE = STATE_DIR / "benchmarks.json"
EVENTS_FILE = STATE_DIR / "events.jsonl"
NOTEBOOK_FILE = RESEARCH_ROOT / "LAB_NOTEBOOK.md"

DEFAULT_KPIS = [
    {"key": "composite_pct", "label": "Composite", "unit": "%", "baseline": None, "current": None, "target": 100.0},
    {"key": "bpf_abi_pct", "label": "BPF_ABI (H1)", "unit": "%", "baseline": None, "current": None, "target": 100.0},
    {"key": "build_preflight_pct", "label": "PREFLIGHT (H2)", "unit": "%", "baseline": None, "current": None, "target": 100.0},
    {"key": "luna_style_pct", "label": "LUNA_STYLE (H3)", "unit": "%", "baseline": None, "current": None, "target": 100.0},
    {"key": "err_root_cause_pct", "label": "ROOT_CAUSE (H4)", "unit": "%", "baseline": None, "current": None, "target": 100.0},
    {"key": "wcag_pct", "label": "WCAG (H3)", "unit": "%", "baseline": None, "current": None, "target": 100.0},
    {"key": "regression_pct", "label": "ZERO_REG (H5)", "unit": "%", "baseline": None, "current": None, "target": 100.0},
]

INITIAL_HYPOTHESES = [
    {
        "id": "H1",
        "cycle": "Step 2 · eBPF ABI",
        "title": "Eliminate 6-Arg eBPF Subprogram Violations & Force always_inline",
        "owner_agent": "Coordinator",
        "branch": "main (working tree)",
        "status": "PROPOSED",
        "problem": "install2.log fails on Pop!_OS Clang 14 with `defined with too many args` because alias_unresolved_scope takes 6 arguments in both core/bpf/gate.bpf.c and confinement/lsm/gate.bpf.c; home_class_ex has 6 args with hint-only inline.",
        "hypothesis": "Removing struct buffer *buf from alias_unresolved_scope (looking up &scratch internally) brings both copies to 5 args (R1-R5), and always_inline protects home_class_ex.",
        "null_hypothesis": "Any __noinline or non-always_inline BPF helper exceeds 5 args, or test_managed.c/test_gate.c fail or warn under -Wall -Wextra -Werror.",
        "acceptance_criteria": "0 BPF ABI violations in static audit; test_managed.c and test_gate.c pass with -Wall -Wextra -Werror.",
        "mechanism": "HearthAV/core/bpf/gate.bpf.c, HearthAV/confinement/lsm/gate.bpf.c, HearthAV/confinement/sensor/policy.h",
        "commit_sha": "",
        "revert_cmd": "",
        "vm_evidence": "",
        "peer_review": "PENDING",
        "conclusion": "",
    },
    {
        "id": "H2",
        "cycle": "Step 3 · Build Durability",
        "title": "Multi-Version Clang Discovery, <1s BPF Preflight & Clean Errors",
        "owner_agent": "Coordinator",
        "branch": "main (working tree)",
        "status": "PROPOSED",
        "problem": "build-core.py compiles ~220 Rust crates before discovering Clang BPF failures, only probes clang/clang-14, omits clang-19/20 in allowlist, and prints raw Python CalledProcessError tracebacks.",
        "hypothesis": "Probing clang/clang-20..14, running a 1-line -target bpf compile probe before cargo build, printing compiler provenance in build.rs, and formatting errors cleanly prevents wasted builds and clarifies failures.",
        "null_hypothesis": "Missing/broken BPF clang reaches cargo build or emits raw Python tracebacks instead of actionable diagnostics.",
        "acceptance_criteria": "100% preflight coverage across build-core.py, hearth-bpf/build.rs, and build-bpf.sh; unit tests pass for valid, missing, and broken clang.",
        "mechanism": "HearthAV/core/crates/hearth-bpf/build.rs, HearthAV/packaging/build-bpf.sh, HearthAV/packaging/build-core.py",
        "commit_sha": "",
        "revert_cmd": "",
        "vm_evidence": "",
        "peer_review": "PENDING",
        "conclusion": "",
    },
    {
        "id": "H3",
        "cycle": "Step 4 · Luna XP Consistency",
        "title": "Native Luna XP Callout Rendering Across All Installer States",
        "owner_agent": "Coordinator",
        "branch": "main (working tree)",
        "status": "PROPOSED",
        "problem": "installer_tui.py explicitly drops out of Luna XP back to Classic Alloy peach/purple whenever state['callout'] is set (errors, warnings, completion, preview).",
        "hypothesis": "Adding _paint_callout_panel and T0 callout handling in installer_tui_compositor.py and removing the Alloy fallback in installer_tui.py preserves unified Luna XP styling across every terminal state with WCAG >= 5.05:1 and zero green on fail/warn.",
        "null_hypothesis": "Any --theme xp callout falls back to Classic Alloy, drops below 5.05:1 contrast, leaks green on fail/warn, or clips Full log path.",
        "acceptance_criteria": "100% Luna XP parity across progress/fail/warn/ok/preview; WCAG >= 5.05:1; 0 green on fail/warn; T4..T0 clean rendering.",
        "mechanism": "HearthAV/src/desktop_ui/installer_tui_compositor.py, HearthAV/src/desktop_ui/installer_tui.py",
        "commit_sha": "",
        "revert_cmd": "",
        "vm_evidence": "",
        "peer_review": "PENDING",
        "conclusion": "",
    },
    {
        "id": "H4",
        "cycle": "Step 4 · Error Diagnostics",
        "title": "Root-Cause Compiler Diagnostic Extraction & TUI-Aware fail()",
        "owner_agent": "Coordinator",
        "branch": "main (working tree)",
        "status": "PROPOSED",
        "problem": "cmd_run error regex misses file:line:col: error: diagnostics and surfaces subprocess.CalledProcessError; install-hearthav.sh fail() bypasses the TUI callout panel after dashboard startup.",
        "hypothesis": "Classifying error lines into specific/summary/wrapper prioritizes real root causes ahead of wrappers (preserving sudo: lines[0] compat), and TUI-aware fail() renders post-startup errors in the active theme.",
        "null_hypothesis": "install2.log failure stream shows CalledProcessError instead of ./gate.bpf.c:705:23, sudo test breaks, or post-TUI fail() bypasses callout rendering.",
        "acceptance_criteria": "100% root-cause extraction on install2.log replay & sudo compat tests; TUI-aware fail() verified via bash syntax & tests.",
        "mechanism": "HearthAV/src/desktop_ui/installer_tui_term.py, HearthAV/src/desktop_ui/installer_tui.py, install-hearthav.sh",
        "commit_sha": "",
        "revert_cmd": "",
        "vm_evidence": "",
        "peer_review": "PENDING",
        "conclusion": "",
    },
    {
        "id": "H5",
        "cycle": "Step 5 · Verification Gate",
        "title": "Zero-Regression Portability Suite, Doc Drift & Modularity Budgets",
        "owner_agent": "Coordinator",
        "branch": "main (working tree)",
        "status": "PROPOSED",
        "problem": "No automated test previously guarded against >5-arg BPF functions or Luna XP callout fallback regressions.",
        "hypothesis": "Adding test_bpf_portability.py and Luna callout/error tests protects against future regressions while keeping installer_tui.py <= 2,000 LOC and gen_docs.py --check exit 0.",
        "null_hypothesis": "Any unit test fails, doc drift occurs, or size/cycle budget is violated.",
        "acceptance_criteria": "gen_docs.py --check exit 0; confinement, desktop_ui TUI, setup, docs, and auditing toolkit test suites pass.",
        "mechanism": "HearthAV/tests/confinement/test_bpf_portability.py, HearthAV/tests/desktop_ui/test_luna_tui.py, HearthAV/tests/desktop_ui/test_installer_tui.py",
        "commit_sha": "",
        "revert_cmd": "",
        "vm_evidence": "",
        "peer_review": "PENDING",
        "conclusion": "",
    },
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
    entry = {"ts": utc_now(), "kind": kind, "actor": actor, "message": message, "details": details or {}}
    with EVENTS_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=False) + "\n")
        fh.flush()


def collect_git_snapshot() -> dict[str, Any]:
    try:
        cur = subprocess.run(["git", "branch", "--show-current"], cwd=REPO_ROOT, capture_output=True, text=True, timeout=5, check=False).stdout.strip()
        log_out = subprocess.run(["git", "log", "--oneline", "--decorate", "-n", "15"], cwd=REPO_ROOT, capture_output=True, text=True, timeout=5, check=False).stdout.splitlines()
        dirty = subprocess.run(["git", "status", "--short"], cwd=REPO_ROOT, capture_output=True, text=True, timeout=5, check=False).stdout.splitlines()
        return {
            "current_branch": cur or "detached",
            "base_branch": "main",
            "dirty_files": len(dirty),
            "recent_commits": log_out,
        }
    except Exception as exc:
        return {"current_branch": "unknown", "base_branch": "main", "dirty_files": 0, "recent_commits": [str(exc)]}


def render_notebook() -> None:
    st = _read_json(STATE_FILE, {})
    hyps = _read_json(HYPOTHESES_FILE, {"hypotheses": []}).get("hypotheses", [])
    benches = _read_json(BENCHMARKS_FILE, {"cycles": []}).get("cycles", [])
    lines = [
        "# Installer Durability v1 (Session 16) — Auto-Rendered Lab Notebook",
        "",
        f"- **Status:** `{st.get('status', 'RUNNING')}`",
        f"- **Phase:** {st.get('current_phase', '—')}",
        f"- **Verification Runs:** {st.get('vm_runs', 0)}",
        f"- **Updated:** {st.get('updated_at', '—')}",
        "",
        "## KPIs",
        "",
        "| Metric | Baseline (`C0`) | Current | Target |",
        "| :--- | ---: | ---: | ---: |",
    ]
    for k in st.get("kpis", []):
        b = "—" if k.get("baseline") is None else f"{k['baseline']:.2f}{k['unit']}"
        c = "—" if k.get("current") is None else f"{k['current']:.2f}{k['unit']}"
        lines.append(f"| {k['label']} | {b} | {c} | {k['target']:.0f}{k['unit']} |")
    lines.extend(["", "## Hypotheses", ""])
    for h in hyps:
        lines.append(f"### `{h['id']}` [{h['status']}] — {h['title']}")
        lines.append(f"- **Cycle:** {h.get('cycle', '—')} | **Branch:** `{h.get('branch', '—')}`")
        lines.append(f"- **Null ($H_0$):** {h.get('null_hypothesis', '—')}")
        if h.get("vm_evidence"):
            lines.append(f"- **Evidence:** {h['vm_evidence']}")
        if h.get("conclusion"):
            lines.append(f"- **Conclusion:** {h['conclusion']}")
        lines.append("")
    lines.extend(["## Benchmark Cycles", ""])
    for c in benches:
        lines.append(f"### `{c['cycle_id']}` ({c.get('env', 'Host')})")
        lines.append(c.get("description", ""))
        lines.append("```json")
        lines.append(json.dumps(c.get("summary", {}), indent=2))
        lines.append("```")
        lines.append("")
    NOTEBOOK_FILE.write_text("\n".join(lines), encoding="utf-8")


def cmd_init(_args: argparse.Namespace) -> None:
    if not STATE_FILE.is_file():
        state = {
            "program": "Installer Durability v1 (Session 16)",
            "status": "RUNNING",
            "current_phase": "Step 1 · Scientific Workflow Initialized (Pre-Baseline)",
            "vm_runs": 0,
            "updated_at": utc_now(),
            "kpis": DEFAULT_KPIS,
            "agents": [{"role": "Coordinator", "branch": "main (working tree)", "status": "ACTIVE"}],
            "git": collect_git_snapshot(),
        }
        _atomic_write_json(STATE_FILE, state)
    if not HYPOTHESES_FILE.is_file():
        _atomic_write_json(HYPOTHESES_FILE, {"hypotheses": INITIAL_HYPOTHESES})
    if not BENCHMARKS_FILE.is_file():
        _atomic_write_json(BENCHMARKS_FILE, {"cycles": []})
    append_event("INIT", "Coordinator", "Initialized Installer Durability v1 (Session 16) tracker with hypotheses H1-H5")
    render_notebook()
    print(f"Initialized {STATE_DIR}")


def cmd_phase(args: argparse.Namespace) -> None:
    st = _read_json(STATE_FILE, {})
    st["current_phase"] = args.text
    st["updated_at"] = utc_now()
    st["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, st)
    append_event("PHASE", "Coordinator", args.text)
    render_notebook()


def cmd_status(args: argparse.Namespace) -> None:
    st = _read_json(STATE_FILE, {})
    st["status"] = args.value
    st["updated_at"] = utc_now()
    st["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, st)
    append_event("STATUS", "Coordinator", f"Program status -> {args.value}")
    render_notebook()


def cmd_event(args: argparse.Namespace) -> None:
    append_event(args.kind, args.actor, args.message)
    render_notebook()


def cmd_sync_git(_args: argparse.Namespace) -> None:
    st = _read_json(STATE_FILE, {})
    st["git"] = collect_git_snapshot()
    st["updated_at"] = utc_now()
    _atomic_write_json(STATE_FILE, st)
    render_notebook()


def cmd_hyp(args: argparse.Namespace) -> None:
    data = _read_json(HYPOTHESES_FILE, {"hypotheses": []})
    found = next((h for h in data["hypotheses"] if h["id"] == args.id), None)
    if found is None:
        found = {"id": args.id, "cycle": "", "title": args.id, "status": args.status or "PROPOSED"}
        data["hypotheses"].append(found)
    for field in ("status", "evidence", "conclusion", "peer_review"):
        val = getattr(args, field, None)
        if val:
            found["vm_evidence" if field == "evidence" else field] = val
    _atomic_write_json(HYPOTHESES_FILE, data)
    append_event("HYPOTHESIS", "Coordinator", f"{args.id} -> {found.get('status')} ({args.evidence or found.get('title', '')})")
    render_notebook()


def cmd_record_bench(args: argparse.Namespace) -> None:
    report = json.loads(Path(args.json_file).read_text(encoding="utf-8"))
    summary = report.get("summary", {})
    bdata = _read_json(BENCHMARKS_FILE, {"cycles": []})
    cycles = [c for c in bdata["cycles"] if c["cycle_id"] != args.cycle_id]
    cycles.append({
        "cycle_id": args.cycle_id,
        "description": args.description,
        "env": report.get("env", "Host"),
        "summary": summary,
        "notes": report.get("notes", []),
        "recorded_at": utc_now(),
    })
    bdata["cycles"] = cycles
    _atomic_write_json(BENCHMARKS_FILE, bdata)

    st = _read_json(STATE_FILE, {})
    st["vm_runs"] = int(st.get("vm_runs", 0)) + 1
    for k in st.get("kpis", []):
        key = k["key"]
        if key in summary and summary[key] is not None:
            val = float(summary[key])
            if args.baseline or k.get("baseline") is None:
                k["baseline"] = val
            k["current"] = val
    st["updated_at"] = utc_now()
    st["git"] = collect_git_snapshot()
    _atomic_write_json(STATE_FILE, st)
    append_event("BENCHMARK", "Coordinator", f"{args.cycle_id}: Composite={summary.get('composite_pct')}% ({args.description})")
    render_notebook()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    sub.add_parser("sync-git")
    p = sub.add_parser("phase"); p.add_argument("text")
    p = sub.add_parser("status"); p.add_argument("value", choices=("RUNNING", "COMPLETE", "PAUSED"))
    p = sub.add_parser("event"); p.add_argument("kind"); p.add_argument("actor"); p.add_argument("message")
    p = sub.add_parser("hyp")
    p.add_argument("id")
    p.add_argument("--status")
    p.add_argument("--evidence")
    p.add_argument("--conclusion")
    p.add_argument("--peer-review")
    p = sub.add_parser("record-bench")
    p.add_argument("cycle_id")
    p.add_argument("json_file")
    p.add_argument("--description", default="")
    p.add_argument("--baseline", action="store_true")
    args = ap.parse_args()
    {
        "init": cmd_init,
        "sync-git": cmd_sync_git,
        "phase": cmd_phase,
        "status": cmd_status,
        "event": cmd_event,
        "hyp": cmd_hyp,
        "record-bench": cmd_record_bench,
    }[args.cmd](args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
