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
sys.path.insert(0, "/usr/lib/hearthav")
import core_alerts
from correlation import DOCUMENT_COUNT, SUMMARIES


def check():
    stream = core_alerts.Alerts()
    reports = []
    # A project subdirectory with a familiar name is outside the policy.
    project = Path("project/Documents")
    project.mkdir(parents=True)
    for index in range(DOCUMENT_COUNT):
        (project/str(index)).touch()
    child = os.fork()
    if not child:
        # Attempt to open the harmless fixture. No bytes are read or sent.
        os.close(os.open(".aws/core-fixture", os.O_RDONLY))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect_ex(("192.0.2.1", 53))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect_ex(("127.0.0.53", 53))
        os._exit(0)
    if os.waitpid(child, 0)[1]:
        raise RuntimeError("Child failed")
    # Only mutations of pre-existing empty fixtures. No writable opens here.
    nested = Path("Documents/Downloads").joinpath(*(["sub"] * 80))
    if {p.name for p in nested.iterdir()} != {str(i) for i in range(DOCUMENT_COUNT)}:
        raise RuntimeError("Document fixtures no longer match the sensor threshold")
    (nested/"0").rename(nested/"moved")
    (nested/"1").rename("Documents/renamed")
    (nested/"2").unlink()
    (nested/"3").unlink()
    for index in range(4, DOCUMENT_COUNT):
        os.truncate(nested/str(index), 0)
    expected = [("review", "Kernel sensor", f"{SUMMARIES[rule]} (PID {pid})", "sensor." + rule)
                for rule, pid in (("credential_egress", child), ("credential_local_dns", child),
                                  ("document_burst", os.getpid()))]
    for _ in range(50):
        stream.poll(lambda *args, rule_id: reports.append((*args, rule_id)))
        if len(reports) >= len(expected):
            break
        time.sleep(.2)
    stream.poll(lambda *args, rule_id: reports.append((*args, rule_id)))
    if reports != expected or stream.state != "connected":
        raise RuntimeError(f"Expected three redacted advisories, received {reports!r}")
    print("CORE_SENSOR_PASS", flush=True)


def extended(case):
    # The inline and stdin controls never read any credential contents.
    # Their deliberately empty connection attempts have no payload.
    expected = "persistence_write"
    if case in ("inline", "stdin"):
        os.close(os.open(".netrc" if case == "inline" else ".config/gh/core-fixture", os.O_RDONLY))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect_ex(("127.0.0.53" if case == "inline" else "192.0.2.1", 53))
        expected = "credential_local_dns" if case == "inline" else "credential_egress"
    elif case == "authorized":
        os.close(os.open(".ssh/authorized_keys", os.O_WRONLY))
    elif case in ("bind", "dedicated"):
        source = "Downloads/empty" if case == "bind" else "/srv/hearthav/1000/Downloads/empty"
        os.close(os.open(source, os.O_RDONLY))
        # Ordinary profile access is advisory only with additional evidence.
        os.close(os.open(".profile", os.O_WRONLY))
    else:
        raise RuntimeError("Unknown guest control")
    for _ in range(25):
        _, rows = core_alerts.validate(core_alerts.snapshot(1000), time.monotonic_ns())
        rules = [rule for _, rule, pid, _ in rows if pid == os.getpid()]
        if rules == [expected]:
            print("Verified", case, expected, flush=True)
            return
        time.sleep(.2)
    raise RuntimeError(f"Missing {case} advisory, received {rules}")


if len(sys.argv) == 1:
    check()
else:
    extended(sys.argv[1])
