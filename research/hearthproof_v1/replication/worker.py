"""Evaluate the pinned Python helper in a fresh interpreter per pin and mode."""

import ctypes
import hashlib
import json
import math
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import oracle


def lock_down():
    """Reuse the production worker's ABI and status checks in the guest only."""
    import hearthshell_sandbox_worker as sandbox

    lib = sandbox._load_confinement_lib(Path.cwd())
    status = sandbox.HsConfinementStatus()
    rc = lib.hs_engage_phase2_confinement(1, 1, ctypes.byref(status))
    if rc or not (status.landlock_active and status.seccomp_active and status.no_new_privs):
        raise RuntimeError(f"Phase-2 failed {rc}")
    try:
        with Path(__file__).open("rb"):
            raise RuntimeError("file open succeeded after Phase-2")
    except PermissionError as exc:
        meta = {"open_errno": exc.errno}
    for name in ("landlock_abi", "landlock_active", "seccomp_active", "mdwe_active",
                 "no_new_privs", "stdout_devnull", "bpf_insn_count"):
        meta[name] = getattr(status, name)
    print(json.dumps(meta), file=sys.stderr, flush=True)
    # Parent inspects /proc before releasing this child to start the calculation.
    if sys.stdin.buffer.read(1) != b"1":
        raise RuntimeError("missing parent confirmation")


def main():
    _, label, mode, source_sha256 = sys.argv
    if label not in {"proposal", "baseline"} or mode not in {"direct", "phase2"}:
        raise ValueError("unknown pin or mode")
    source = Path(label) / "hearth_mesh_rules.py"
    if hashlib.sha256(source.read_bytes()).hexdigest() != source_sha256:
        raise RuntimeError("helper digest mismatch")
    sys.path.insert(0, str(source.parent.resolve()))
    import hearth_mesh_rules as rules

    if Path(rules.__file__).resolve() != source.resolve() or rules.ORDERED_PLANES != oracle.PLANES:
        raise RuntimeError("unexpected module or plane order")
    if mode == "phase2":
        lock_down()
    scores = [math.exp(rules.convex_mixture_log_e(dict(zip(oracle.PLANES, row))))
              for row in oracle.inputs()]
    # stderr is an existing pipe. Phase-2 already redirected stdout to /dev/null.
    print(json.dumps(scores, allow_nan=False), file=sys.stderr)


if __name__ == "__main__":
    main()
