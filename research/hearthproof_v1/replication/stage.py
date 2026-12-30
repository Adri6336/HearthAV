"""Run one H5a round in an isolated staging directory, on host or inside KVM."""

import hashlib
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

PINS = ("proposal", "baseline")
NATIVE = "HearthAV/native/hearthshell/hs_confinement.c"


def kernel_status(pid):
    text = Path(f"/proc/{pid}/status").read_text()
    wanted = {"NoNewPrivs", "Seccomp", "Seccomp_filters"}
    return {k: int(v.strip()) for line in text.splitlines()
            for k, _, v in [line.partition(":")] if k in wanted}


def validate_phase2(status):
    seen = status["observed"]
    if (seen["Seccomp"] != 2 or seen["NoNewPrivs"] != 1
            or seen["Seccomp_filters"] <= status["parent_filters"]
            or not all(status[k] > 0 for k in ("landlock_active", "seccomp_active",
                       "no_new_privs", "stdout_devnull", "bpf_insn_count",
                       "landlock_abi", "open_errno"))):
        raise RuntimeError(f"incomplete guest attestation {status}")


def phase2(command):
    """Observe Phase-2 externally while the child waits on the release pipe."""
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as child:
        try:
            header = child.stderr.readline()
            if not header.startswith("{"):
                raise RuntimeError(header + child.stderr.read())
            status = json.loads(header)
            status["observed"] = kernel_status(child.pid)
            status["parent_filters"] = kernel_status("self").get("Seccomp_filters", 0)
            validate_phase2(status)
            out, data = child.communicate("1", timeout=15)
            if child.returncode or out:
                raise RuntimeError(f"phase2 error {child.returncode}: {data}")
            return json.loads(data), status
        finally:
            if child.poll() is None:
                child.kill()


def rust_scores(label, expected_sha):
    program = Path(label) / "probe"
    if hashlib.sha256(program.read_bytes()).hexdigest() != expected_sha:
        raise ValueError("Rust binary changed")
    program.chmod(0o700)
    output = subprocess.check_output([str(program)], text=True, timeout=15)
    scores, state = [], []
    for expected, line in enumerate(output.splitlines()):
        index, helper, snapshot = line.split()
        if int(index) != expected:
            raise ValueError("Rust vector order changed")
        scores.append(float(helper))
        state.append(float(snapshot))
    return scores, state


def run(guest):
    report = {"python": platform.python_version(), "machine": platform.machine(),
              "kernel": platform.release(), "uid": os.getuid(), "pins": {}}
    if guest:
        report["interfaces"] = sorted(p.name for p in Path("/sys/class/net").iterdir())
        if report["uid"] != 1000 or report["interfaces"] != ["lo"]:
            raise RuntimeError("unexpected guest identity or interfaces")
        report["cc"] = subprocess.check_output(["cc", "--version"], text=True).splitlines()[0]
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O3",
                        "-D_FORTIFY_SOURCE=2", "-fstack-protector-strong", "-fPIC", "-shared",
                        "-Wl,-z,relro,-z,now,-z,noexecstack", NATIVE, "-o", "libhs_confinement.so"],
                       check=True, timeout=30)
    manifest = json.loads(Path("stage.json").read_bytes())
    for label in PINS:
        command = [sys.executable, "-IBS", "worker.py", label, "direct", manifest[label]["helper"]]
        result = subprocess.run(command, text=True, capture_output=True, timeout=15)
        if result.returncode or result.stdout:
            raise RuntimeError(result.stderr)
        pin = {"python": json.loads(result.stderr)}
        if guest:
            command[4] = "phase2"
            pin["phase2"], pin["attestation"] = phase2(command)
        pin["rust"], pin["rust_state"] = rust_scores(label, manifest[label]["binary"])
        report["pins"][label] = pin
    return report


if __name__ == "__main__":
    is_guest = sys.argv[1:] == ["--guest"]
    results = json.dumps(run(is_guest), sort_keys=True, allow_nan=False)
    if is_guest:
        Path("/out/round.json").write_text(results)
    else:
        print(results)
