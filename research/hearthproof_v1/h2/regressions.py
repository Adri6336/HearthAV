"""Re-run existing policy tests on the host and two fresh offline KVM boots."""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pins

LAB = "HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py"
LAB_SHA = "40bf07adcb74787221ca16035b95f45a72e848917b74075716ea062ba65d006a"
IMAGE = "sha256:1d6c71de523086974926946e13191b3357f28d698e29dfa48790f44f74adc0e0"
CAPS = {"cpus": 4, "memory_mb": 4096, "timeout_s": 300, "out_mb": 32}
LSM = "HearthAV/confinement/lsm"
PB = "research/hearthproof_v1/redteam/pb"
H2 = pins.HERE.relative_to(pins.ROOT).as_posix()
CORE = (
    *(f"{LSM}/{name}" for name in ("test_gate.c", "test_managed.c", "config.c", "config.h",
                                    "gate.h", "gate.bpf.c", "policy.h")),
    "HearthAV/core/bpf/include/core_types.h", "HearthAV/core/bpf/gate.bpf.c",
    "HearthAV/core/bpf/include/gate_policy.h",
    *(f"{PB}/{name}" for name in ("cases.json", "probe.c", "test_policy.py")),
    f"{H2}/regressions.py", f"{H2}/pins.py",
)
CFLAGS = ("-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
          "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2")
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}


def solver_files():
    import model
    import run

    return (
        *(f"{H2}/{name}" for name in run.manifest()["driver"] if name != "pins.py"),
        f"{H2}/proofs/abi.h", *(f"{H2}/proofs/{entry[0]}.c" for entry in model.OBLIGATIONS),
    )


def check(*args, count=None, timeout=60):
    proc = subprocess.run(args, env=ENV, cwd=pins.ROOT, text=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    if proc.returncode or (count and not re.search(fr"Ran {count} tests in [^\n]+\n\nOK\n$", proc.stdout)):
        raise RuntimeError(f"{args[0]} exited {proc.returncode}\n{proc.stdout}")
    return {"exit_code": proc.returncode, "log": proc.stdout}


def regress(guest):
    if not os.getuid() or os.geteuid() != os.getuid():
        raise RuntimeError("ordinary account required")
    data = {
        "uid": os.getuid(), "kernel": platform.release(), "python": platform.python_version(),
        "cc": check("cc", "--version")["log"].splitlines()[0], "tests": {},
    }
    if guest:
        data["interfaces"] = sorted(p.name for p in Path("/sys/class/net").iterdir())
        data["boot_id_sha256"] = pins.sha(Path("/proc/sys/kernel/random/boot_id").read_bytes())
        if data["interfaces"] != ["lo"] or data["uid"] != 1000:
            raise RuntimeError("unexpected guest")
    with tempfile.TemporaryDirectory() as temp:
        for name in ("test_gate", "test_managed"):
            exe = Path(temp) / name
            data["tests"][name + "_build"] = check(
                "cc", *CFLAGS, f"{LSM}/{name}.c", "-o", str(exe))
            data["tests"][name] = check(str(exe))
        data["tests"]["test_policy"] = check("python3", "-IBS", f"{PB}/test_policy.py", "-v", count=3)
        if not guest:
            data["tests"]["test_desk"] = check("python3", "-IB", f"{LSM}/test_desk.py",
                                                "-v", count=12)
    return data


def dump(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def guest_work():
    report = regress(True)
    tool = pins.ROOT / "cbmc"
    if tool.exists():
        pins.check_bytes(tool.read_bytes(), pins.CBMC_SHA256, "cbmc")
        tool.chmod(0o700)
        report["solver"] = check("python3", "-IBS", f"{H2}/run.py", "--cbmc", str(tool),
                                 "--output", "/out/solver", timeout=240)
    dump(Path("/out/report.json"), report)


def boot(output, tool=None):
    import vm_runner

    roots = CORE
    files = {}
    if tool:
        roots += solver_files()
        files = {"cbmc": tool.read_bytes(), pins.SPEC: pins.load_inputs()["spec.h"].encode("ascii")}
    with tempfile.TemporaryDirectory() as stage:
        result = vm_runner.run_in_vm(
            repo_root=pins.ROOT, command=["python3", "-IBS", f"{H2}/regressions.py", "--guest"],
            pack_roots=roots, extra_files=files, output_dir=stage, image_tag=IMAGE, auto_build=False,
            **CAPS)
        if not result["ok"] or "report.json" not in result["output_files"]:
            raise RuntimeError(result)
        report = json.loads((Path(stage) / "report.json").read_bytes())
        if result["guest_kernel"] != report["kernel"] or ("solver" in report) != bool(tool):
            raise RuntimeError("guest and runner disagree")
        if tool:
            import run

            solver = Path(stage) / "solver"
            if run.verify(solver)["summary"]["cbmc_gate"] != "PASS":
                raise RuntimeError("guest evidence failed regrade")
            target = output / "solver"
            target.mkdir()
            for name in ("results.json", "traces.json", "cbmc.zip"):
                shutil.copyfile(solver / name, target / name)
    report["runner"] = result
    report["packed_sha256"] = {name: pins.sha((pins.ROOT / name).read_bytes()) for name in roots}
    report["packed_sha256"].update({name: pins.sha(data) for name, data in files.items()})
    return report


def host_work(output, tool):
    pins.check_bytes((pins.ROOT / LAB).read_bytes(), LAB_SHA, LAB)
    sys.path.insert(0, str((pins.ROOT / LAB).parent))
    executable, _ = pins.checker(tool)
    output.mkdir(parents=True)
    report = {
        "vm_runner_sha256": LAB_SHA, "image": IMAGE, "caps": CAPS, "cflags": CFLAGS,
        "host": regress(False), "boots": [],
    }
    for candidate in (executable, None):
        report["boots"].append(boot(output, candidate))
        dump(output / "regressions.json", report)
    if len({boot["boot_id_sha256"] for boot in report["boots"]}) != 2:
        raise RuntimeError("expected two distinct boots")
    print(f"Host and two guest boots passed. Evidence in {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--output", type=Path, help="new directory for the reports")
    parser.add_argument("--cbmc", type=Path, help="pinned CBMC executable")
    options = parser.parse_args()
    if options.guest:
        guest_work()
    elif options.output and options.cbmc:
        host_work(options.output, options.cbmc)
    else:
        parser.error("expected --output and --cbmc")
