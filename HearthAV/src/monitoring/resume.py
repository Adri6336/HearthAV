# SPDX-License-Identifier: GPL-2.0-only
"""Fail-safe for a bounded pause. Receives only inherited pidfds and a private pipe."""
import os
import select
import signal
import sys
import time

MAX_IMAGES = 16
RESCUE_SECONDS = 30
DONE = b"\xff"


def watch(reader, pidfds):
    armed = set()
    deadline = time.monotonic() + RESCUE_SECONDS
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([reader], [], [], remaining)[0]:
                break
            command = os.read(reader, 1)
            if command == DONE:
                armed.clear()
                return
            if not command or command[0] >= len(pidfds):
                break
            armed.add(pidfds[command[0]])
    finally:
        for fd in armed:
            try:
                signal.pidfd_send_signal(fd, signal.SIGCONT)
            except OSError:
                continue


if __name__ == "__main__":
    if not 1 <= len(sys.argv) - 1 <= MAX_IMAGES or os.geteuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit(2)
    # Keep the rescue path alive on ordinary desktop service shutdown or terminal hangup.
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    fds = tuple(map(int, sys.argv[1:]))
    os.write(1, b"R")
    watch(0, fds)
