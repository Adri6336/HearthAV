#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise one trusted local worker with paired, independent inert controls.

The only file descriptors sent are fresh read-only handles on private
synthetic fixtures. Read only the worker's process and thread counters.
"""
import argparse
from collections import Counter
from contextlib import ExitStack
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_worker_memory import snapshot


def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def fixture(folder, positive, depth):
    value = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
             b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" if positive else b"Meeting notes for Monday.\n")
    for n in range(depth):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as z:
            z.writestr(zipfile.ZipInfo("meeting.zip" if n else "note.txt"), value,
                       compress_type=zipfile.ZIP_DEFLATED)
        value = stream.getvalue()
    path = folder / f"fixture-{positive}-{depth}"
    path.write_bytes(value)
    return path, value


def restrictions(child, expected):
    result = []
    directory = Path("/proc") / str(child.pid) / "task"
    for entry in directory.iterdir():
        record = dict(line.split(":", 1) for line in (entry / "status").read_text().splitlines())
        status = {k: int(record[k]) for k in ("NoNewPrivs", "Seccomp", "Seccomp_filters", "Threads")}
        require(status["NoNewPrivs"] == 1 and status["Seccomp"] == 2
                and status["Seccomp_filters"] >= 2 and status["Threads"] == expected,
                "Unexpected worker thread or filter state")
        result.append(status)
    require(len(result) == expected, "Unexpected thread count")
    return result


def trial(program, live, batches, reverse, idle=False, startup_timeout=120, shutdown_timeout=5):
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        root = Path(directory)
        work = root / "worker"
        work.mkdir(mode=0o700)
        inputs = {(value, n): fixture(root, value, n) for value in (0, 1) for n in range(3)}
        parents = []
        children = []
        for _ in range(2 if live else 1):
            parent, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
            parents.append(stack.enter_context(parent))
            children.append(stack.enter_context(child))
            parent.settimeout(120)
        command = [str(program), str(work)]
        if live:
            command.extend(("--monitor", str(children[1].fileno())))
        elif idle:
            command.append("--background")
        start = time.monotonic()
        proc = subprocess.Popen(command, stdin=children[0], stdout=subprocess.DEVNULL, cwd=work,
                                pass_fds=tuple(c.fileno() for c in children[1:]),
                                env={"TMPDIR": str(work), "LANG": "C", "PATH": "/usr/bin:/bin"})
        for child in children:
            child.close()
        try:
            parents[0].settimeout(startup_timeout)
            reply = parents[0].recv(1024).decode().split()
            load = time.monotonic()-start
            parents[0].settimeout(120)
            require(len(reply) == 6 and reply[0] == ("READY-LIVE" if live else "READY")
                    and int(reply[-1]) >= 3, "Worker not ready")
            state = restrictions(proc, len(parents))
            ready = snapshot(proc)
            checked = Counter()
            started = time.monotonic()

            def send(channel, key):
                with inputs[key][0].open("rb") as src:
                    require(socket.send_fds(parents[channel], [b"S"], [src.fileno()]) == 1, "Bad send")

            def receive(channel, key):
                result = parents[channel].recv(1024)
                positive, depth = key
                require((result.startswith(b"HIT ") and b"eicar" in result.lower()) if positive else result == b"OK",
                        "Wrong channel result or unexpected verdict")
                checked[f"{channel}/{positive}/{depth}"] += 1

            for i in range(batches):
                if idle and i and i % 24 == 0:
                    require(parents[0].send(b"I") == 1 and parents[0].recv(1024) == b"IDLE",
                            "Wrong idle acknowledgement")
                keys = [(i % 2, i % 3), (1 - i % 2, (i + 1) % 3)]
                order = (1, 0) if (i // 6) % 2 else (0, 1)
                if live:
                    for c in order:
                        send(c, keys[c])
                    for c in (order[::-1] if (i // 12) % 2 else order):
                        receive(c, keys[c])
                else:
                    for c in order:
                        send(0, keys[c])
                        receive(0, keys[c])
            after = snapshot(proc)
            elapsed = time.monotonic()-started
            require(restrictions(proc, len(parents)) == state, "Filter or thread changed")
            if live:
                # End one channel while a final answer is still pending on the other.
                remaining = int(reverse)
                key = (1, 2)
                send(remaining, key)
                parents[1-remaining].close()
                receive(remaining, key)
            require(all(path.read_bytes() == content for path, content in inputs.values()), "Changed fixture")
        finally:
            closing = time.monotonic()
            for parent in parents:
                parent.close()
            try:
                proc.wait(timeout=shutdown_timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            shutdown = time.monotonic()-closing
        require(proc.returncode == 0, "Worker failed during shutdown")
        return dict(live=live, batches=batches, remaining_channel=int(reverse) if live else None,
                    idle_requests=(batches-1)//24 if idle else 0,
                    startup_timeout_s=startup_timeout, within_default=load <= 120,
                    shutdown_timeout_s=shutdown_timeout, shutdown_s=round(shutdown, 4),
                    within_close_grace=shutdown <= 2, within_native_test=shutdown <= 5,
                    worker=reply, restrictions=state, counts=checked, startup_s=round(load, 4),
                    scan_s=round(elapsed, 4), cpu_s=round(after["cpu_s"]-ready["cpu_s"], 3),
                    ready=ready, after=after, exit=proc.returncode)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", type=Path)
    parser.add_argument("--batches", type=int, default=96)
    parser.add_argument("--idle", action="store_true", help="Test the optional background idle acknowledgement")
    parser.add_argument("--emulated-startup", action="store_true",
                        help="Diagnose slow emulation with up to 900 s to start and 120 s to stop. "
                             "Record normal deadlines separately.")
    options = parser.parse_args()
    program = options.program.resolve(strict=True)
    require(os.getuid() == os.geteuid() != 0 and program.is_file() and program.stat().st_uid == os.getuid()
            and not program.stat().st_mode & 0o022, "Use an unprivileged, locally built test executable")
    require(24 <= options.batches <= 1024 and options.batches % 24 == 0, "Use a multiple of 24")
    for i, live in enumerate((False, True, True, False)):
        result = trial(program, live, options.batches, i == 2, options.idle,
                       startup_timeout=900 if options.emulated_startup else 120,
                       shutdown_timeout=120 if options.emulated_startup else 5)
        print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
