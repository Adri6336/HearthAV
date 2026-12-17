#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Guest-only test of a short-lived child, attempted egress and redacted delivery."""
import os
from pathlib import Path
import socket
import sys
import time

if (Path(__file__).resolve() != Path("/sensor_guest.py") or os.getuid() != 1000
        or not sys.flags.isolated or not sys.flags.no_site or Path.cwd() != Path("/home/alex")
        or "hearth_vm_fixture" not in Path("/proc/cmdline").read_text().split()
        or set(os.listdir("/sys/class/net")) != {"lo"}):
    raise SystemExit("Requires a disposable guest with no network adapter")

sys.path.insert(0, "/usr/lib/hearthav-core")
import core_alerts
from correlation import SUMMARIES


def check():
    stream = core_alerts.Alerts()
    reports = []
    child = os.fork()
    if not child:
        # Attempt to open the harmless fixture. No bytes are read or sent.
        os.close(os.open(".aws/core-fixture", os.O_RDONLY))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect_ex(("192.0.2.1", 53))
        os._exit(0)
    if os.waitpid(child, 0)[1]:
        raise RuntimeError("Child failed")
    for index in range(5):
        Path(f"Documents/empty-{index}").touch()
    expected = [("review", "Kernel sensor", f"{SUMMARIES[rule]} (PID {pid})")
                for rule, pid in (("credential_egress", child), ("document_burst", os.getpid()))]
    for _ in range(50):
        stream.poll(lambda *args: reports.append(args))
        if len(reports) >= 2:
            break
        time.sleep(.05)
    stream.poll(lambda *args: reports.append(args))
    if reports != expected or stream.state != "connected":
        raise RuntimeError(f"Expected two redacted advisories, received {reports!r}")
    print("CORE_SENSOR_PASS", flush=True)


check()
