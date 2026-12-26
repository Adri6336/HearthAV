#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Session 8 adaptation of the HearthAV tracker. One writer, atomic viewer snapshots."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import tempfile

LAB = Path(__file__).resolve().parents[1]
STATE = LAB / "state"


def replace(path, data):
    """Publish a whole file, even while the GTK viewer is refreshing."""
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as out:
        try:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
            out.close()
            os.replace(out.name, path)
        finally:
            Path(out.name).unlink(missing_ok=True)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=LAB, text=True).strip()


def read(name, default=None):
    path = STATE / name
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def update(command, message, timestamp, *, key="", status="", evidence=None):
    STATE.mkdir(exist_ok=True)
    state = read("STATE.json", {})
    cards = read("hypotheses.json", [])
    runs = read("benchmarks.json", {"cycles": []})
    cycles = runs["cycles"]
    if command == "init":
        if state:
            raise SystemExit("Session already initialized")
        state.update(program="Session 8 · Desktop appearance and sound", started_at=timestamp,
                     status="RUNNING", agents=["Desktop investigator"], vm_lab={"runs_completed": 0})
    elif not state:
        raise SystemExit("Initialize the session first")
    if command in {"init", "phase", "finish"}:
        state["current_phase"] = message
    if command == "finish":
        state["status"] = "COMPLETE"
    elif command == "phase":
        state["status"] = "RUNNING"
    if command == "cycle":
        record = json.loads(Path(evidence).read_text(encoding="utf-8"))
        if any(c["cycle_id"] == key for c in cycles):
            raise SystemExit("Cycle exists. Record a new cycle.")
        cycles.append(dict(record, recorded_at=timestamp, cycle_id=key, description=message))
        state["vm_lab"] = {"runs_completed": len(cycles), "kernel": record["vm_kernel"]}
        state["kpis"] = {"baseline": cycles[0]["summary"], "current": record["summary"]}
    if command == "verdict":
        item = next(h for h in cards if h["id"] == key)
        item.update(status=status, conclusion=message, commit_sha=git("rev-parse", "--short", "HEAD"))
    state.update(branch=git("branch", "--show-current"), updated_at=timestamp,
                 git={"head_at_measurement": git("rev-parse", "--short", "HEAD"),
                      "base": git("merge-base", "main", "HEAD")})
    events = STATE / "events.jsonl"
    history = events.read_text(encoding="utf-8") if events.exists() else ""
    event = dict(ts=timestamp, kind=command, id=key, status=status, message=message)
    replace(events, history + json.dumps(event, ensure_ascii=False) + "\n")
    for name, data in [("hypotheses.json", cards), ("benchmarks.json", runs), ("STATE.json", state)]:
        replace(STATE / name, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    lines = ["# " + state["program"], "", state["current_phase"], "",
             "| KVM cycle | Themes | Banks | Events | Unique WAVs | Invalid |",
             "| --- | ---: | ---: | ---: | ---: | ---: |"]
    for cycle in cycles:
        s = cycle["summary"]
        lines.append(f"| {cycle['cycle_id']} | {s['themes']} | {s['banks']} | {s['cues']} "
                     f"| {s['unique_wavs']} | {s['invalid']} |")
    for card in cards:
        lines += ["", f"## {card['id']} · {card['title']} · {card['status']}", "",
                  card["hypothesis"], "", "H0 — " + card["null_hypothesis"], "",
                  card["acceptance_criteria"], "", card.get("conclusion", "Pending.")]
    lines += ["", "## Log", ""]
    for line in events.read_text(encoding="utf-8").splitlines():
        entry = json.loads(line)
        lines.append(f"- {entry['ts']} · {entry['kind']} {entry['id']} — {entry['message']}")
    replace(LAB / "LAB_NOTEBOOK.md", "\n".join(lines) + "\n")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("command", choices=["init", "event", "phase", "cycle", "verdict", "finish"])
    cli.add_argument("message")
    cli.add_argument("--key", default="")
    cli.add_argument("--status", choices=["PROPOSED", "TESTING", "REVISED", "ACCEPTED", "REJECTED"])
    cli.add_argument("--evidence", type=Path)
    options = cli.parse_args()
    if options.command == "cycle" and not (options.evidence and options.key):
        cli.error("cycle requires --key and --evidence")
    if options.command == "verdict" and not (options.key and options.status):
        cli.error("verdict requires --key and --status")
    update(**vars(options), timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"))
