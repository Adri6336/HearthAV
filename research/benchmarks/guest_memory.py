#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Run bounded manual scans in a disposable systemd guest. No existing service is changed."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def measure(exe, home, limit):
    path, = [line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines()
             if line.startswith("0::")]
    group = Path("/sys/fs/cgroup") / path.lstrip("/")
    require(group.name.startswith("hearthav-memory-") and
            int((group / "memory.max").read_text()) == limit * 1024**2 and
            int((group / "memory.swap.max").read_text()) == 0, "Missing private cgroup limits")
    marker = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
              b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    inbox = home / "Documents"
    inbox.mkdir()
    fixtures = {inbox / "note.txt": b"Meeting notes\n", inbox / "control.txt": marker}
    for item, data in fixtures.items():
        item.write_bytes(data)
    env = dict(HOME=str(home), PATH="/usr/bin:/bin", LANG="C.UTF-8", DBUS_SESSION_BUS_ADDRESS="disabled:")
    start = time.monotonic()
    scan = subprocess.run([exe, "scan", inbox], cwd=home, env=env, capture_output=True,
                          text=True, errors="replace", timeout=180)
    elapsed = time.monotonic() - start
    counters = dict(line.split() for line in (group / "memory.events").read_text().splitlines())
    peak = int((group / "memory.peak").read_text())
    require(all(item.read_bytes() == data for item, data in fixtures.items()), "Changed control")
    hit = ("Checked 2 files · 1 signature hits · 0 heuristic flags · 0 limits · 0 errors"
           in scan.stdout and "eicar" in scan.stdout.lower() and str(inbox / "control.txt") in scan.stdout)
    result = ("matched" if scan.returncode == 1 and hit else
              "incomplete" if scan.returncode == 2 and bool(scan.stderr.strip() or "errors" in scan.stdout)
              else "unexpected")
    return dict(limit_mib=limit, peak_kib=peak // 1024, outcome=result, exit=scan.returncode,
                oom_kills=int(counters["oom_kill"]), seconds=round(elapsed, 3),
                worker_stopped="ClamAV worker stopped" in scan.stderr,
                memory_message="memory" in scan.stderr.lower(), controls_intact=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--guest-system-manager", action="store_true",
                        help="Use sudo -n systemd-run with the current unprivileged UID in a guest lacking user limits.")
    parser.add_argument("scanner", type=Path)
    parser.add_argument("--group-home", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--limit", type=int, choices=(1536, 1024, 768), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if (not os.getuid() or os.getuid() != os.geteuid() or
            subprocess.check_output(["systemd-detect-virt", "--vm"], text=True).strip() not in ("kvm", "qemu")):
        parser.error("Use an ordinary account in a disposable QEMU guest.")
    exe = args.scanner.resolve(strict=True)
    if args.group_home:
        print(json.dumps(measure(exe, args.group_home, args.limit), sort_keys=True))
        return
    trials = []
    for limit in (1536, 1024, 768, 1536):
        with tempfile.TemporaryDirectory(prefix="hearthav-limits-", dir=Path.home()) as tmp:
            name = "hearthav-memory-" + os.urandom(8).hex()
            manager = (["sudo", "-n", "/usr/bin/systemd-run", f"--uid={os.getuid()}", f"--gid={os.getgid()}"]
                       if args.guest_system_manager else ["systemd-run", "--user"])
            task = [*manager, "--pipe", "--quiet", "--wait", "--collect", "--unit", name,
                    "-p", f"MemoryMax={limit}M", "-p", "MemorySwapMax=0", "-p", "OOMPolicy=continue",
                    "-p", "LimitCORE=0", "-p", "NoNewPrivileges=yes", "-p", "RuntimeMaxSec=210",
                    "/usr/bin/python3", "-IB", str(Path(__file__).resolve()), "--disposable-guest",
                    str(exe), "--group-home", tmp, "--limit", str(limit)]
            report = json.loads(subprocess.check_output(task, text=True, timeout=230))
            print(json.dumps(report, sort_keys=True), flush=True)
            trials.append(report["outcome"])
    require(trials[0] == trials[-1] == "matched" and "unexpected" not in trials,
            "Missing recovery, detection or explicit incomplete result")


if __name__ == "__main__":
    main()
