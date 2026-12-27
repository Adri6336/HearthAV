#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Atomic scientific state tracker for LunaTUI v1 (Session 15).

Maintains `STATE.json`, `hypotheses.json`, `benchmarks.json`, `events.jsonl`, and
auto-rendered `LAB_NOTEBOOK.md` under `research/luna_tui_installer_v1/` so the live
GTK 3 research viewer displays every hypothesis (H1+), KVM benchmark cycle,
Red-Team audit, and verdict in real time.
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
RESEARCH_ROOT = REPO_ROOT / "research" / "luna_tui_installer_v1"
STATE_DIR = RESEARCH_ROOT / "state"
STATE_FILE = STATE_DIR / "STATE.json"
HYPOTHESES_FILE = STATE_DIR / "hypotheses.json"
BENCHMARKS_FILE = STATE_DIR / "benchmarks.json"
EVENTS_FILE = STATE_DIR / "events.jsonl"
NOTEBOOK_FILE = RESEARCH_ROOT / "LAB_NOTEBOOK.md"

DEFAULT_KPIS = [
    {"key": "composite_pct", "label": "Composite", "unit": "%", "baseline": None, "current": None, "target": 98.0},
    {"key": "probe_pct", "label": "PROBE (H1)", "unit": "%", "baseline": None, "current": None, "target": 100.0},
    {"key": "diff_pct", "label": "DIFF (H2)", "unit": "%", "baseline": None, "current": None, "target": 100.0},
    {"key": "aesth_pct", "label": "AESTH (H3)", "unit": "%", "baseline": None, "current": None, "target": 100.0},
    {"key": "reflow_pct", "label": "REFLOW (H4)", "unit": "%", "baseline": None, "current": None, "target": 100.0},
    {"key": "power_pct", "label": "POWER (H5)", "unit": "%", "baseline": None, "current": None, "target": 100.0},
    {"key": "interact_pct", "label": "INTERACT (H5)", "unit": "%", "baseline": None, "current": None, "target": 100.0},
    {"key": "compat_pct", "label": "COMPAT (H6)", "unit": "%", "baseline": None, "current": None, "target": 100.0},
    {"key": "sec_zreg_pct", "label": "SEC_ZREG (H6)", "unit": "%", "baseline": None, "current": None, "target": 100.0},
]

INITIAL_HYPOTHESES = [
    {
        "id": "H1",
        "cycle": "Phase 1 · Stream A",
        "title": "Env-Quarantine-Proof DA1-Sentinel In-Band Probing",
        "owner_agent": "Stream A Leaf Engineer",
        "branch": "research/lt1/stream-a",
        "status": "PROPOSED",
        "problem": "install-hearthav.sh env -i quarantine strips TERM_PROGRAM, VTE_VERSION, TMUX, KITTY_WINDOW_ID, blinding terminal capability detection.",
        "hypothesis": "A single pipelined DA1-terminated probe (DECRQM ?2026$p, XTVERSION, CSI 16/18/19 t, ?1006$p, optional Kitty APC) recovers exact capabilities under env -i in <=20 ms with 0 leaked bytes.",
        "null_hypothesis": "Probe hangs, misidentifies terminals/tmux, violates 4,096 B cap, or leaks bytes into menu input.",
        "acceptance_criteria": "100% accuracy on 14-terminal fake-PTY corpus; p99 <= 20 ms local PTY; 0 leaked bytes; env -i allowlist untouched.",
        "mechanism": "installer_tui_term.py: build_probe_sequence(), parse_probe_response(), probe_terminal_caps(), 0600 tui-caps.json cache.",
        "commit_sha": "",
        "revert_cmd": "",
        "vm_evidence": "",
        "peer_review": "PENDING",
        "conclusion": "",
    },
    {
        "id": "H2",
        "cycle": "Phase 2 · Stream B",
        "title": "Retained-Mode Cell-Diff Compositor & DEC Mode 2026 Framing",
        "owner_agent": "Stream B Compositor/WM Engineer",
        "branch": "research/lt1/stream-b",
        "status": "PROPOSED",
        "problem": "Current full-screen \\x1b[H...\\x1b[K\\r\\n...\\x1b[J redraws pollute primary scrollback, transmit unchanged cells, and tear mid-frame.",
        "hypothesis": "A double-buffered wide-char-safe CellGrid with run-length SGR diff emission, single atomic os.write(), alt-screen ?1049h/l, and DEC ?2026h..l cuts bytes/tick >=5x with zero tearing.",
        "null_hypothesis": "Differential emission fails to achieve >=5x byte reduction, corrupts CJK wide chars, or emits >1 os.write() per frame.",
        "acceptance_criteria": ">=5x byte reduction across 30-tick build stream; 100% Mode 2026 framing when supported; 1 write/frame; clean LIFO teardown receipt.",
        "mechanism": "installer_tui_compositor.py: CellGrid, diff_frames(), write_frame(), TerminalLifecycle.",
        "commit_sha": "",
        "revert_cmd": "",
        "vm_evidence": "",
        "peer_review": "PENDING",
        "conclusion": "",
    },
    {
        "id": "H3",
        "cycle": "Phase 1 · Stream A",
        "title": "Analytical Bliss Meadow, SrcOver Shadows, Bayer T2 Dithering & Luna Contrast",
        "owner_agent": "Stream A Leaf Engineer",
        "branch": "research/lt1/stream-a",
        "status": "PROPOSED",
        "problem": "Installer uses Classic palette with 10-color chunky emblem, flat bar, and undithered 256c banding instead of HearthAV's Luna XP aesthetic.",
        "hypothesis": "Exact desktop_themes.py LUNA tokens, LUT-optimized xp.py Bliss renderer, Porter-Duff SrcOver shadows, and 4x4 Bayer T2 dithering deliver XP parity with >=5.05:1 contrast in <=1.2 ms at 120x36.",
        "null_hypothesis": "Contrast falls below 5.05:1, safety semantics leak Luna green onto warning/destructive controls, or Bliss regen exceeds 1.2 ms median.",
        "acceptance_criteria": "min contrast >= 5.05:1; 100% LUNA token parity; 0 green on warning/uninstall/purge; Bliss <= 1.2 ms median at 120x36; Bayer deterministic.",
        "mechanism": "installer_tui_luna.py: LUNA_TOKENS, wcag_contrast_ratio(), button_palette(), blend_src_over(), bayer4_dither_rgb(), render_bliss_canvas().",
        "commit_sha": "",
        "revert_cmd": "",
        "vm_evidence": "",
        "peer_review": "PENDING",
        "conclusion": "",
    },
    {
        "id": "H4",
        "cycle": "Phase 3 · Stream B & C",
        "title": "Three-Layer Dynamic Windowing & Instant cmd_run() SIGWINCH Reflow",
        "owner_agent": "Stream B & C Engineers",
        "branch": "research/lt1/stream-b",
        "status": "PROPOSED",
        "problem": "cmd_run() omits SigwinchWakeup.fd causing 0.25-1.50 s resize lag; layout caps at fixed MAX_WIDTH=120 without fit_page() or responsive breakpoints.",
        "hypothesis": "Wiring SigwinchWakeup.fd into cmd_run()'s selector with 16 ms burst coalescing plus 5-breakpoint fit_page() and gated CSI 8 t achieves p99 <= 16 ms reflow with 0 overflows.",
        "null_hypothesis": "Resize still stalls under DC draw_interval=1.5s, causes idle timer wakeups, or overflows cells across 15x2..240x80.",
        "acceptance_criteria": "p99 <= 16 ms resize-to-frame in cmd_run(); 0 overflows across 25 sizes 15x2..240x80; 5/5 breakpoints; Layer-3 CSI 8 t strictly gated & restored.",
        "mechanism": "installer_tui_wm.py + installer_tui.py cmd_run() selector integration.",
        "commit_sha": "",
        "revert_cmd": "",
        "vm_evidence": "",
        "peer_review": "PENDING",
        "conclusion": "",
    },
    {
        "id": "H5",
        "cycle": "Phase 3 · Stream B & C",
        "title": "Zero-Motion-Wakeup Battery Mouse (?1002h) & Full Keyboard/Mouse Interaction",
        "owner_agent": "Stream B & C Engineers",
        "branch": "research/lt1/stream-b",
        "status": "PROPOSED",
        "problem": "Current installer uses cooked line-numeric prompts only; naive ?1003h mouse hover wakes Python on every pointer move across the terminal on battery.",
        "hypothesis": "Defaulting to ?1002h (button+drag only) + SGR ?1006h provides full click, toggle, drag-move, corner drag-resize, [□]/[×], and scroll wheel with 0 idle hover wakeups on DC.",
        "null_hypothesis": "Non-clicked mouse sweeps wake the process on DC, drag/resize/scroll fail, or mouse clicks bypass armed P1+ typed challenges.",
        "acceptance_criteria": "0 idle menu wakeups/hr; 0 wakeups per 1,000 non-clicked DC mouse moves; 100% keyboard+mouse matrix; 0 P1+ challenge bypasses.",
        "mechanism": "installer_tui_wm.py: InputDecoder, WindowManager, FocusRing + TerminalLifecycle (?1002h default).",
        "commit_sha": "",
        "revert_cmd": "",
        "vm_evidence": "",
        "peer_review": "PENDING",
        "conclusion": "",
    },
    {
        "id": "H6",
        "cycle": "Phase 4 · Stream C",
        "title": "Persistent SO_PEERCRED Session, T4-T0 Parity & Zero Security/Test Regression",
        "owner_agent": "Stream C Integration Engineer",
        "branch": "research/lt1/stream-c",
        "status": "PROPOSED",
        "problem": "Per-step subprocess spawning breaks retained cell diffs and flashes between steps; new modules must respect strict modularity, shipping, and security invariants.",
        "hypothesis": "A 0600 Unix-socket session with SO_PEERCRED check, <=64 KiB JSON framing, atomic suspend_tty/resume_tty sudo handoff, and full T4-T0/TERM=linux/Trojan Source hygiene passes 100% with zero regressions.",
        "null_hypothesis": "Any session security flaw, TERM=linux VGA drop risk, Trojan Source leak, import cycle, size-budget breach, or existing test regression occurs.",
        "acceptance_criteria": "100% COMPAT & SEC_ZREG; 100% existing + new tests pass; gen_docs.py --check exit 0; bash -n install-hearthav.sh exit 0.",
        "mechanism": "installer_tui.py session + install-hearthav.sh integration + subsystems.json registration.",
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
        log_out = subprocess.run(["git", "log", "--oneline", "--decorate", "-n", "30", "main..HEAD"], cwd=REPO_ROOT, capture_output=True, text=True, timeout=5, check=False).stdout.splitlines()
        ahead = subprocess.run(["git", "rev-list", "--count", "main..HEAD"], cwd=REPO_ROOT, capture_output=True, text=True, timeout=5, check=False).stdout.strip()
        return {
            "current_branch": cur,
            "base_branch": "main",
            "commits_ahead_of_main": int(ahead) if ahead.isdigit() else len(log_out),
            "recent_commits": log_out,
        }
    except Exception as exc:
        return {"current_branch": "unknown", "base_branch": "main", "commits_ahead_of_main": 0, "recent_commits": [str(exc)]}


def render_notebook() -> None:
    st = _read_json(STATE_FILE, {})
    hyps = _read_json(HYPOTHESES_FILE, {"hypotheses": []}).get("hypotheses", [])
    benches = _read_json(BENCHMARKS_FILE, {"cycles": []}).get("cycles", [])
    lines = [
        "# LunaTUI v1 (Session 15) — Auto-Rendered Lab Notebook",
        "",
        f"- **Status:** `{st.get('status', 'RUNNING')}`",
        f"- **Phase:** {st.get('current_phase', '—')}",
        f"- **VM Runs:** {st.get('vm_runs', 0)}",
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
        lines.append(f"### `{c['cycle_id']}` ({c.get('env', 'KVM')})")
        lines.append(c.get("description", ""))
        lines.append("```json")
        lines.append(json.dumps(c.get("summary", {}), indent=2))
        lines.append("```")
        lines.append("")
    NOTEBOOK_FILE.write_text("\n".join(lines), encoding="utf-8")


def cmd_init(_args: argparse.Namespace) -> None:
    if not STATE_FILE.is_file():
        state = {
            "program": "LunaTUI v1 (Session 15)",
            "status": "RUNNING",
            "current_phase": "Step 1 · Scientific Toolkit Initialized (Pre-Baseline)",
            "vm_runs": 0,
            "updated_at": utc_now(),
            "kpis": DEFAULT_KPIS,
            "agents": [],
            "git": collect_git_snapshot(),
        }
        _atomic_write_json(STATE_FILE, state)
    if not HYPOTHESES_FILE.is_file():
        _atomic_write_json(HYPOTHESES_FILE, {"hypotheses": INITIAL_HYPOTHESES})
    if not BENCHMARKS_FILE.is_file():
        _atomic_write_json(BENCHMARKS_FILE, {"cycles": []})
    append_event("INIT", "Coordinator", "Initialized LunaTUI v1 (Session 15) tracker with falsifiable hypotheses H1-H6")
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


def cmd_agent(args: argparse.Namespace) -> None:
    st = _read_json(STATE_FILE, {})
    agents = [a for a in st.get("agents", []) if a["role"] != args.role]
    agents.append({"role": args.role, "branch": args.branch, "status": args.status})
    st["agents"] = agents
    st["updated_at"] = utc_now()
    _atomic_write_json(STATE_FILE, st)
    append_event("AGENT", args.role, f"{args.status} on {args.branch}")
    render_notebook()


def cmd_hyp(args: argparse.Namespace) -> None:
    data = _read_json(HYPOTHESES_FILE, {"hypotheses": []})
    found = None
    for h in data["hypotheses"]:
        if h["id"] == args.id:
            found = h
            break
    if found is None:
        found = {"id": args.id, "cycle": args.cycle or "", "title": args.title or args.id, "status": args.status}
        data["hypotheses"].append(found)
    if args.status:
        found["status"] = args.status
    if args.cycle:
        found["cycle"] = args.cycle
    if args.title:
        found["title"] = args.title
    if args.evidence:
        found["vm_evidence"] = args.evidence
    if args.conclusion:
        found["conclusion"] = args.conclusion
    if args.commit:
        found["commit_sha"] = args.commit
    if args.revert:
        found["revert_cmd"] = args.revert
    if args.peer_review:
        found["peer_review"] = args.peer_review
    if args.null_hypothesis:
        found["null_hypothesis"] = args.null_hypothesis
    _atomic_write_json(HYPOTHESES_FILE, data)
    append_event("HYPOTHESIS", "Coordinator", f"{args.id} -> {found.get('status')} ({args.evidence or args.title or ''})")
    render_notebook()


def cmd_record_bench(args: argparse.Namespace) -> None:
    report = json.loads(Path(args.json_file).read_text(encoding="utf-8"))
    summary = report.get("summary", {})
    bdata = _read_json(BENCHMARKS_FILE, {"cycles": []})
    cycles = [c for c in bdata["cycles"] if c["cycle_id"] != args.cycle_id]
    cycles.append({
        "cycle_id": args.cycle_id,
        "description": args.description,
        "env": report.get("env", "KVM Linux 6.8"),
        "vm_kernel": report.get("vm_kernel", ""),
        "summary": summary,
        "categories": report.get("categories", {}),
        "failing_cases": report.get("failing_cases", []),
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
    append_event("BENCHMARK_VM", "Coordinator", f"{args.cycle_id}: Composite={summary.get('composite_pct')}% ({args.description})")
    render_notebook()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    sub.add_parser("sync-git")
    p = sub.add_parser("phase"); p.add_argument("text")
    p = sub.add_parser("status"); p.add_argument("value", choices=("RUNNING", "COMPLETE", "PAUSED"))
    p = sub.add_parser("event"); p.add_argument("kind"); p.add_argument("actor"); p.add_argument("message")
    p = sub.add_parser("agent"); p.add_argument("role"); p.add_argument("branch"); p.add_argument("status")
    p = sub.add_parser("hyp")
    p.add_argument("id")
    p.add_argument("--status")
    p.add_argument("--cycle")
    p.add_argument("--title")
    p.add_argument("--evidence")
    p.add_argument("--conclusion")
    p.add_argument("--commit")
    p.add_argument("--revert")
    p.add_argument("--peer-review")
    p.add_argument("--null-hypothesis")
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
        "agent": cmd_agent,
        "hyp": cmd_hyp,
        "record-bench": cmd_record_bench,
    }[args.cmd](args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
