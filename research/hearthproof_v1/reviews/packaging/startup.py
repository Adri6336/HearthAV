#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Time fresh staged HearthShell workers and compare inert replies in alternating order."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
INPUTS = ("printf 'hello world'\n", "echo one\necho two\n", "printf '%s' \"winter\"\n")
ORDER = ("before", "after", "after", "before") * 3
FLAGS = ("landlock_active", "seccomp_active", "no_new_privs", "python_isolated_mode", "python_dont_write_bytecode")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sample(tree):
    lib = tree / "usr/lib/hearthav"
    sys.path.insert(0, str(lib))
    import guard
    require(guard.SYSTEM_PYTHON and guard.verify(tree, os.getuid())["ok"], "unverified site tree")
    start = time.monotonic_ns()
    import hearthshell_sandbox as sandbox
    broker = sandbox.HearthShellSandboxBroker(enable_rust_worker=False)
    try:
        ping = broker.ping()
        elapsed = time.monotonic_ns() - start
        require(ping["status"] == "ok" and broker.startup_timeout_s == 6.0, "startup or timeout")
        conf = ping["worker_confinement"]
        require(all(conf[k] is True for k in FLAGS), "confinement")
        replies = []
        for script in INPUTS:
            result = broker.inspect_script(script)
            require(result.pop("confined_worker_pid") == ping["pid"] and not result["limited"], "worker response")
            replies.append(result)
        require(broker.workers_spawned == 1 and broker.workers_recycled == 0, "unexpected restart")
    finally:
        broker.close()
    # Inspect module origins in a separate in-process preload after timing.
    import hearthshell_sandbox_worker as worker
    worker._preload_hearthshell_modules()
    names = guard._SHIPPING_MANIFEST["worker_preloads"]
    require(len(set(names)) == len(names) == 37, "worker roster")
    require(all(Path(sys.modules[n].__file__) == lib / (n + ".py") for n in names), "preload origins")
    require(guard.verify(tree, os.getuid())["ok"], "changed site tree")
    return dict(startup_ns=elapsed, preload_count=len(names), caches=len(guard.BYTECODE), confinement=conf,
                replies_sha256=digest(json.dumps(replies, sort_keys=True).encode()))


def verify(report):
    require(report["runner"] == digest(Path(__file__).read_bytes()) and report["inputs"] == list(INPUTS), "input drift")
    rows = report["runs"]
    require([r["side"] for r in rows] == list(ORDER), "order")
    require(len({r["replies_sha256"] for r in rows}) == 1 and
            len(bytes.fromhex(rows[0]["replies_sha256"])) == 32, "reply mismatch")
    for row in rows:
        require(row["caches"] == (66 if row["side"] == "before" else 22) and row["preload_count"] == 37, "inventory")
        require(all(row["confinement"][k] is True for k in FLAGS), "worker flags")
        require(type(row["startup_ns"]) is int and 0 < row["startup_ns"] <= 6_000_000_000, "startup")
    for side in ("before", "after"):
        samples = [row["startup_ns"] / 1e6 for row in rows if row["side"] == side]
        print(side, f"median {statistics.median(samples):.2f} ms, maximum {max(samples):.2f} ms")


def capture(output, before, after):
    report = dict(runner=digest(Path(__file__).read_bytes()), inputs=list(INPUTS), runs=[])
    for side in ORDER:
        tree = before if side == "before" else after
        data = subprocess.check_output([sys.executable, "-IBS", __file__, "--sample", tree.resolve()], timeout=30)
        report["runs"].append(dict(side=side, **json.loads(data)))
    with output.open("x") as target:
        json.dump(report, target, sort_keys=True, indent=2)
        target.write("\n")
    verify(report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", nargs=3, type=Path, metavar=("NEW_FILE", "BEFORE_TREE", "AFTER_TREE"))
    parser.add_argument("--sample", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.sample:
        print(json.dumps(sample(args.sample)))
    elif args.capture:
        capture(*args.capture)
    else:
        verify(json.loads((HERE / "startup.json").read_bytes()))
