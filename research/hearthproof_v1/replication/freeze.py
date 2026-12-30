"""Reconstruct the registered H5a fixture and Git source fingerprints without runtime imports."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
import oracle

PINS = {
    "proposal": "417518960b8bf2a3ec31dbdc8ebb2a855db59bb5",
    "baseline": "68b4324a9787d6a86e5c2236fe0a1b555c6af09a",
}
PYTHON = "HearthAV/src/monitoring/hearth_mesh_rules.py"
RUST = "HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs"
MONITOR_TEST = "HearthAV/tests/monitoring/test_hearth_mesh_v2.py"
LAB = "HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py"
CONFINEMENT = (
    "HearthAV/native/hearthshell/hs_confinement.c",
    "HearthAV/native/hearthshell/hs_confinement.h",
    "HearthAV/src/hearthshell/hearthshell_sandbox_worker.py",
)
IMAGE = "sha256:1d6c71de523086974926946e13191b3357f28d698e29dfa48790f44f74adc0e0"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
            + "\n").encode("ascii")


def source(label, path):
    return subprocess.check_output(["git", "show", f"{PINS[label]}:{path}"], cwd=ROOT)


def cut(data, start, end):
    begin = data.index(start)
    return data[begin:data.index(end, begin) + len(end)]


def pinned(label):
    py = source(label, PYTHON)
    rs = source(label, RUST)
    table = cut(py, b"_VERIFIED_BASENAME_ROLES:", b"\n}")
    roles = cut(rs, b"        match base {", b"\n        }")
    return {
        "commit": PINS[label],
        "source_sha256": {PYTHON: digest(py), RUST: digest(rs),
                          MONITOR_TEST: digest(source(label, MONITOR_TEST))},
        "python_helper_sha256": digest(cut(py, b"def convex_mixture_log_e(", b"log_terms))\n")),
        "rust_helper_sha256": digest(cut(rs, b"pub fn convex_mixture_log_e_from_log_p(", b"\n}\n")),
        "python_except_roles_sha256": digest(py.replace(table, b"", 1)),
        "rust_except_roles_sha256": digest(rs.replace(roles, b"", 1)),
    }


def fixture():
    """Bind ordered inputs together with both exact fractions and negative controls."""
    return {
        "planes": oracle.PLANES,
        "vectors": [(v, str(f), str(r)) for v, f, r in oracle.references()],
        "controls": oracle.controls(),
    }


def register():
    oracle.check_reference()
    pins = {label: pinned(label) for label in PINS}
    for name in ("python_helper", "rust_helper", "python_except_roles", "rust_except_roles"):
        key = name + "_sha256"
        if pins["proposal"][key] != pins["baseline"][key]:
            raise ValueError("unexpected change in " + key)
    tools = (LAB, *CONFINEMENT)
    return {
        "experiment": "H5a", "mode": "known discovery, independent enumeration",
        "threshold": oracle.LIMIT, "absolute_tolerance": str(oracle.TOLERANCE),
        "sampling": "exhaustive", "seed": None, "pins": pins,
        "controls": oracle.controls(), "fixture_sha256": digest(canonical(fixture())),
        "design_sha256": {s: digest((HERE / s).read_bytes()) for s in
                          ("PLAN.md", "oracle.py", "freeze.py", "worker.py", "rust_probe.rs")},
        "tools_sha256": {s: digest(source("baseline", s)) for s in tools},
        "kvm_image": IMAGE, "host_python": "3.10.12", "rustc": "1.94.0 (4a4ef493e 2026-03-02)",
        "rustc_flags": ["--edition=2021", "-Dwarnings", "-O", "-Coverflow-checks=yes"],
    }


def verify():
    expected = json.loads((HERE / "freeze.json").read_bytes())
    if expected != register():
        raise ValueError("design, source or fixture drift")
    for path, sha in expected["tools_sha256"].items():
        if digest((ROOT / path).read_bytes()) != sha:
            raise ValueError("lab source drift in " + path)
    return expected


if __name__ == "__main__":
    print(json.dumps(register(), indent=2, sort_keys=True))
