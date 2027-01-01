# SPDX-License-Identifier: GPL-2.0-only
"""Test opt-in, ordinary documents and opt-out in check-managed's private guest only."""
from contextlib import ExitStack, closing
import json
import os
from pathlib import Path
import pwd
import runpy
import select
import sqlite3
import statistics
import subprocess
import sys
import time


HOME = Path("/home/alex")
STATE = HOME/".local/state/hearthav"
DOCS = HOME/"Documents"
TICKS = 12


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def guest_only():
    require("hearth_vm_fixture" in Path("/proc/cmdline").read_text().split()
            and os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 1000
            and pwd.getpwuid(1000).pw_name == "alex" and Path.home() == HOME
            and sys.flags.isolated and sys.flags.no_site and DOCS.resolve(strict=True) == DOCS
            and Path(__file__).resolve() == Path("/monitored_desktop.py")
            and "0::/user.slice/user-1000.slice/desktop-fixture.service" in Path("/proc/self/cgroup").read_text().splitlines()
            and not os.path.lexists(STATE/"preferences.json"),
            "Expected a fresh isolated HearthAV test guest")
    # A new profile can already contain the monitor's decoy.
    require(not any(os.path.lexists(DOCS/name) for name in ("notes.md", ".revision.tmp", "save.db"))
            and not any(DOCS.glob("backup-*.zip")), "Workload files already present")
    os.umask(0o077)


def check_workers(workers):
    """An exempt test process cannot exercise the ordinary app response path."""
    sys.path.insert(0, "/usr/lib/hearthav")
    import hi_bindings
    import self_identity

    core = hi_bindings.get_core()
    for role, proc in workers.items():
        require(proc.poll() is None and not core.is_esys_pid(proc.pid)
                and not self_identity.is_hearthav_process(proc.pid), f"Unexpected exemption for {role}")


def cli(*args):
    output = subprocess.check_output(["/usr/bin/python3", "-IBS", "/usr/lib/hearthav/hearthav", *args],
                                     text=True, timeout=30)
    return json.loads(output)


def status():
    return json.loads((STATE/"status.json").read_text())


def ready(start, enabled):
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        current = status()
        require(all(current[key] == start[key] for key in ("pid", "started_monotonic", "boot_id"))
                and not current["config_error"], "Monitor restarted or settings failed")
        if current["protections"]["immune_heal"] is enabled and current["immune"]["active"] is enabled:
            require(current["protections"]["watch_processes"] and current["audit"]["valid"]
                    and current["coverage_errors"] == current["event_losses"] == 0,
                    "Monitor coverage incomplete")
            return current
        time.sleep(.25)
    raise RuntimeError("Protection change did not reach the monitor")


def inspect():
    summary = cli("immune", "status")
    require(summary["enabled"] and summary["live_monitor_active"] and summary["baseline_valid"]
            and summary["ledger_valid"] and not summary["ml_checkpoint_error"], "Unverified immune state")
    require(not any(summary["incidents"].values()) and not summary["m5_escalated"], "Unexpected incident")
    return summary["ml_sentinel"]["total_ticks"]


def check_activity():
    with closing(sqlite3.connect(f"file:{STATE}/history.sqlite?mode=ro", uri=True)) as db:
        rows = db.execute("SELECT level, rule_id, count(*) FROM events GROUP BY level, rule_id").fetchall()
    require(not any(code and code.startswith("immune.") for _, code, _ in rows),
            "Unexpected response or immune error")
    reviews = {code: count for level, code, count in rows if level == "review" and code}
    require(reviews.get("activity.bulk_changes") and reviews.get("activity.slow_changes"),
            "Expected both document review windows to observe backups")
    return reviews


def child(stack, script, *args):
    proc = subprocess.Popen([sys.executable, "-IBS", "-c", script, *args],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    stack.callback(proc.stdin.close)
    stack.callback(proc.stdout.close)
    stack.callback(proc.wait, timeout=5)
    stack.callback(proc.kill)
    return proc


def release_control():
    """Only after checking ordinary work, exercise an intentional pause on an inert peer."""
    listeners = list(STATE.glob(".session-sync-*.sock"))
    require(len(listeners) == 1 and listeners[0].is_socket(), "Expected a single guest decoy")
    script = """import os, socket, sys
state = os.urandom(16).hex()
print(state, flush=True)
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
    client.connect(sys.argv[1])
    print(input(), state, flush=True)
"""
    with ExitStack() as stack:
        other = child(stack, "print(input(), flush=True)")
        peer = child(stack, script, str(listeners[0]))
        require(select.select([peer.stdout], [], [], 5)[0], "Peer did not start")
        memory = peer.stdout.readline().strip()
        require(len(memory) == 32, "Peer state missing")
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and peer.poll() is None:
            summary = cli("immune", "status")
            require(summary["live_monitor_active"] and summary["ledger_valid"], "Unverified hold history")
            holds = summary["incidents"]["active_holds"]
            if holds:
                break
            time.sleep(.3)
        else:
            raise RuntimeError("Expected a reversible hold")
        require(len(holds) == 1 and holds[0]["level"] == "M2" and holds[0]["pids"] == [peer.pid]
                and not summary["incidents"]["pending_undo"], "Unexpected intervention")
        output, _ = other.communicate("responsive\n", timeout=5)
        require(other.returncode == 0 and output == "responsive\n", "Unrelated child interrupted")
        require(Path(f"/proc/{peer.pid}/stat").read_text().rsplit(") ", 1)[-1].startswith("T "),
                "Peer did not stay paused")
        reply = cli("immune", "thaw", holds[0]["incident_id"], "--false-positive")
        require(reply["thawed"] and reply["false_positive"]
                and reply["handled_by"] in ("live_monitor", "direct_fallback"), "Release failed")
        # The peer stays alive awaiting input. An exit cannot clear the hold for this assertion.
        inspect()
        output, _ = peer.communicate("resumed\n", timeout=5)
        require(peer.returncode == 0 and output == f"resumed {memory}\n", "Peer state changed")
        return reply["handled_by"]


def run():
    guest_only()
    tasks = runpy.run_path("/desktop_load.py")
    start = status()
    require(str(DOCS) in start["bulk"] and start["protections"]["watch_processes"]
            and not start["immune"]["active"], "Unexpected initial state")
    require(cli("settings", "immune_heal=true")["immune_heal"], "Opt-in failed")
    before = ready(start, True)
    base = inspect()
    elapsed = []
    with ExitStack() as stack:
        workers = {role: tasks["worker"](stack, DOCS, role) for role in ("save", "editor", "console", "archive")}
        check_workers(workers)
        for tick in range(TICKS):
            time.sleep(3)
            elapsed.append(tasks["cycle"](workers, tick))
            if tick == 5:
                inspect()
        for proc in workers.values():
            proc.stdin.close()
            require(proc.wait(timeout=10) == 0, "Child did not finish normally")
    time.sleep(5)
    ticks = inspect() - base
    end = ready(start, True)
    mappings = end["mappings"]["inspected"] - before["mappings"]["inspected"]
    require(ticks > 0 and mappings > 0, "Missing model or mapping observations")
    require(cli("immune", "verify")["verdict"] == "verified_clean", "Unexpected persistence change")
    tasks["check_outputs"](DOCS, TICKS, True)
    reviews = check_activity()
    release = release_control()
    inspect()
    tasks["check_outputs"](DOCS, TICKS, True)
    require(not cli("settings", "immune_heal=false")["immune_heal"], "Opt-out failed")
    ready(start, False)
    print("DESKTOP PASS", json.dumps(dict(cycles=TICKS, ticks=ticks, reviews=reviews, mapping_checks=mappings,
                                          release=release,
                                          median_ms=round(statistics.median(elapsed), 2),
                                          slowest_ms=round(max(elapsed), 2),
                                          readonly_home=before["immune"]["readonly_home"])), flush=True)


if __name__ == "__main__":
    run()
