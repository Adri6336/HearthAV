"""One isolated process. Preload before Phase-2 and send measurements only over a pipe."""

import ctypes
import json
import os
from pathlib import Path
import resource
import sys
import time

HERE = Path(__file__).resolve().parent
AV = HERE.parents[2] / "HearthAV"
sys.path[:0] = [str(HERE), str(AV / "src/monitoring"), str(AV / "src/hearthshell")]
import hearthshell_sandbox_worker as sandbox
from inputs import make_inputs
from mesh_replay import direct
from public import canonical, digest
from stress import stress

MEMORY = 512 * 1024 * 1024


def engage():
    native = sandbox._load_confinement_lib(AV / "src/hearthshell")
    status = sandbox.HsConfinementStatus()
    rc = native.hs_engage_phase2_confinement(1, 1, ctypes.byref(status))
    if rc or not (status.landlock_active and status.seccomp_active and status.no_new_privs
                  and status.stdout_devnull):
        raise RuntimeError(f"Phase-2 unavailable, rc={rc}, status={status.err_code}")
    return {k: getattr(status, k) for k, _ in status._fields_}


def run(mode, library, expected_lib, expected_input):
    if mode not in ("direct", "phase2") or not sys.flags.isolated or not sys.dont_write_bytecode:
        raise ValueError("Expected python3 -I -B and an explicit worker mode")
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
    if digest(Path(library).read_bytes()) != expected_lib:
        raise ValueError("Compiled probe changed")
    probe = ctypes.CDLL(library)
    probe.c0_replay.argtypes = []
    probe.c0_replay.restype = ctypes.c_char_p
    header = {"kernel": os.uname().release, "arch": os.uname().machine, "uid": os.getuid(),
              "python": sys.version.split()[0], "mode": mode, "memory_limit": MEMORY,
              "probe_sha256": expected_lib}
    header["phase2"] = engage() if mode == "phase2" else None
    start = time.perf_counter_ns()
    data = make_inputs()
    if digest(canonical(data)) != expected_input:
        raise ValueError("Reconstructed observations do not match the Rust input")
    t0 = time.perf_counter_ns()
    python = direct(data)
    t1 = time.perf_counter_ns()
    rust = json.loads(probe.c0_replay())
    t2 = time.perf_counter_ns()
    stress_data, timings = stress()
    measurements = {"input_sha256": expected_input, "python": python, "rust": rust, "stress": stress_data}
    header.update({"input_build_ns": t0 - start, "python_batch_ns": t1 - t0,
                   "rust_batch_with_decode_ns": t2 - t1, "stress": timings,
                   "result_sha256": digest(canonical(measurements))})
    return canonical({"measurements": measurements, "metadata": header})


if __name__ == "__main__":
    # One pre-opened result pipe remains usable after stdout is sent to /dev/null.
    output = os.fdopen(os.dup(1), "wb")
    with output:
        output.write(run(*sys.argv[1:]))
