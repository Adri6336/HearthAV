# SPDX-License-Identifier: GPL-2.0-only
"""Read local monitor liveness and memory limits without loading the response engine."""
import json
import os
from pathlib import Path
import time

import guard


def monitor_status(state_dir: Path) -> dict:
    """Read just the local heartbeat without querying the unified service."""
    try:
        state = json.loads(guard.read_file(state_dir / "status.json", 65536, os.getuid(), 0o600))
    except (ValueError, OSError, RecursionError):
        return {"active": False}
    if not isinstance(state, dict):
        return {"active": False}
    pid = state.get("pid")
    if not guard.monitor_pid(pid, allow_stopped=True):
        return {"active": False}
    state["active"] = bool(pid) and guard.fresh(state, "updated", 30, time.time())
    if state["active"]:
        try:
            os.kill(state["pid"], 0)
        except OSError:
            state["active"] = False
    return state


def memory_headroom(*, manual: bool) -> int | None:
    """Return available bytes or None. Manual scans discount reclaimable cache and soft limits."""
    try:
        fields = next(row.split() for row in Path("/proc/meminfo").read_text().splitlines()
                      if row.startswith("MemAvailable:"))
        if len(fields) != 3 or fields[2] != "kB":
            return None
        free = int(fields[1]) * 1024
        if free < 0:
            return None
        group = next((row[3:] for row in Path("/proc/self/cgroup").read_text().splitlines()
                      if row.startswith("0::")), None)
        root = Path("/sys/fs/cgroup")
        if group is None or not (root / "cgroup.controllers").is_file():
            # Cgroup v1 / OpenRC / containers without v2 controllers still report
            # physical MemAvailable; fall back to physical free RAM instead of 0.
            return free
        relative = Path(group).relative_to("/")
        if ".." in relative.parts or len(relative.parts) > 64:
            return None
        level = root / relative
        while True:
            # A machine-wide v2 root has no memory.max. A namespace root can.
            if (level / "memory.max").is_file():
                used = int((level / "memory.current").read_text())
                if used < 0:
                    return None
                for name in (("memory.max",) if manual else ("memory.high", "memory.max")):
                    limit = (level / name).read_text().strip()
                    if limit != "max":
                        remaining = int(limit) - used
                        if manual and remaining < free:
                            # A soft throttle or a large file cache alone should
                            # not prevent a requested scan. Exclude tmpfs/shmem.
                            stats = dict(line.split() for line in (level / "memory.stat").read_text().splitlines())
                            cache = int(stats["file"]) - int(stats["shmem"])
                            remaining += min(used, max(0, cache))
                        free = min(free, remaining)
            elif level != root:
                # A service below a slice without delegated accounting may
                # only have limits at its ancestors; keep walking up if subtree_control
                # is unreadable or does not delegate memory to this child.
                try:
                    sub = (level.parent / "cgroup.subtree_control").read_text().split()
                except OSError:
                    sub = ()
                if "memory" in sub and (level / "memory.current").is_file():
                    return None
            if level == root:
                return max(0, free)
            level = level.parent
    except (OSError, ValueError, KeyError, StopIteration):
        return None
