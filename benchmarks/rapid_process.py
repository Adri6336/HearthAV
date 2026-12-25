#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Opt-in timing of the live PID hint and launch probe for owned sleep children."""
import argparse
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
import tempfile
import time


PERIOD = 0.4
LIFETIME = 0.55
TRIALS = 10


def run(home):
    os.environ["HOME"] = home
    _hearth = Path(__file__).resolve().parents[1] / "HearthAV"
    sys.path.insert(0, str(_hearth))
    if (_hearth / "src").is_dir():
        for _sub in sorted((_hearth / "src").iterdir()):
            if _sub.is_dir():
                sys.path.insert(0, str(_sub))
    from behavior import Processes

    class ChildOnly(Processes):
        def rapid_launch(self, pid):
            # Filter BEFORE opening a numeric proc directory. The child cannot
            # have its PID recycled before it exits and its parent reaps it.
            if pid != str(self.child.pid) or self.child.poll() is not None:
                return None
            return super().rapid_launch(pid)

    def unexpected(*args, **kwargs):
        raise RuntimeError("Unexpected finding for a benign sleep child")

    latency, cpu = [], []
    for n in range(TRIALS):
        sampler = ChildOnly(unexpected, [])
        start = time.monotonic()
        sampler.rapid(start, True)
        if sampler.rapid_pid is None:
            raise SystemExit("PID cursor unavailable in this environment")
        # Stagger starts evenly across one idle monitor interval.
        time.sleep(PERIOD * (n + 0.5) / TRIALS)
        with subprocess.Popen(
            ["/usr/bin/sleep", str(LIFETIME)], cwd=home, env={"HOME": home, "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ) as child:
            launched = time.monotonic()
            sampler.child = child
            time.sleep(max(0, start + PERIOD - launched))
            before = time.process_time()
            sampler.rapid(time.monotonic(), True)
            finished = time.monotonic()
            if sampler.stats["rapid_probed"] == 1:
                latency.append((finished - launched) * 1000)
                cpu.append((time.process_time() - before) * 1e6)
            if child.wait() != 0:
                raise SystemExit("Sleep child did not exit normally")
    report = dict(trials=TRIALS, probed=len(latency), interval_ms=PERIOD * 1000,
                  sleep_ms=LIFETIME * 1000, reviews=0)
    if latency:
        report.update(probe_median_ms=round(median(latency), 2), probe_max_ms=round(max(latency), 2),
                      probe_min_ms=round(min(latency), 2), check_cpu_median_us=round(median(cpu), 2))
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true", help="start ten sequential sleep children")
    if not parser.parse_args().run:
        parser.print_help()
    elif os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit("Run as a regular desktop user")
    else:
        with tempfile.TemporaryDirectory(prefix="hearthav-probe-") as folder:
            run(folder)
