"""One process, one public input stream, no reviewer data or execution of fixtures."""

import ctypes
import os
from pathlib import Path
import resource
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sources import AV, MEMORY, PACK, PUBLIC_BYTES, PUBLIC_SHA256, SCAN, SHELL, check_public, relative

sys.path[:0] = [str(SHELL), str(SCAN)]
import hearthshell_sandbox_worker as sandbox
import stress
from static_views import compare
from wire import APIS, answer, canonical, digest, request


def engage():
    native = sandbox._load_confinement_lib(AV / "prebuilt")
    status = sandbox.HsConfinementStatus()
    rc = native.hs_engage_phase2_confinement(1, 1, ctypes.byref(status))
    if rc or not (status.landlock_active and status.seccomp_active and status.no_new_privs
                  and status.stdout_devnull):
        raise RuntimeError(f"Phase-2 unavailable, rc={rc}, status={status.err_code}")
    return {k: getattr(status, k) for k, _ in status._fields_}


def public_replay(payload):
    replies, static = bytearray(), bytearray()
    times = {name: [] for name in (*APIS, "static")}
    for index, line in enumerate(payload.splitlines(keepends=True)):
        start = time.perf_counter_ns()
        row = request(line)
        replies.extend(canonical(answer(row)))
        times[row["api"]].append(time.perf_counter_ns() - start)
        if row["api"] == "summarize":
            start = time.perf_counter_ns()
            view = compare(index, row["args"][0])
            if view is not None:
                static.extend(canonical(view))
                times["static"].append(time.perf_counter_ns() - start)
    return replies, static, times


def run(mode):
    if mode not in ("direct", "phase2") or not sys.flags.isolated or not sys.dont_write_bytecode:
        raise ValueError("Expected python3 -I -B and an explicit mode")
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
    payload = sys.stdin.buffer.read(PUBLIC_BYTES + 1)
    check_public(payload)
    meta = {
        "kernel": os.uname().release, "arch": os.uname().machine, "uid": os.getuid(),
        "cpus": len(os.sched_getaffinity(0)), "python": sys.version, "mode": mode,
        "memory_limit": MEMORY, "public_sha256": PUBLIC_SHA256,
        "pack": {relative(path): digest(path.read_bytes()) for path in PACK},
    }
    meta["phase2"] = engage() if mode == "phase2" else None
    replies, static, meta["public_ns"] = public_replay(payload)
    corpus, meta["samples"] = stress.run()
    meta["digests"] = {"replies": digest(replies), "static": digest(static),
                       "corpus": digest(canonical(corpus))}
    meta["peak_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return canonical({"meta": meta, "replies": replies.decode("ascii"),
                      "static": static.decode("ascii"), "corpus": corpus})


if __name__ == "__main__":
    # Phase-2 redirects stdout. The status and responses use a pre-opened pipe.
    with os.fdopen(os.dup(1), "wb") as output:
        output.write(run(*sys.argv[1:]))
