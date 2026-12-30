"""Collect two fresh host runs and two independent Direct plus Phase-2 KVM boots."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from public import BASELINE, canonical, digest
from sources import CONFINEMENT, HERE, LAB, MONITORING, ROOT, RUNTIME, build, source_hashes

WORKER = HERE / "worker.py"
PROGRAMS = (WORKER, HERE / "public.py", HERE / "inputs.py", HERE / "stress.py",
            HERE / "mesh_replay.py", HERE / "sources.py", HERE / "campaign.py")
WORKER_LIMIT = 180
BOOT_LIMIT = 420


def worker(mode, library, sha, expected):
    start = time.perf_counter_ns()
    raw = subprocess.check_output([sys.executable, "-I", "-B", str(WORKER), mode,
                                   str(library), sha, expected], timeout=WORKER_LIMIT)
    result = json.loads(raw)
    elapsed = time.perf_counter_ns() - start
    data = result["measurements"]
    meta = result["metadata"]
    if (data["input_sha256"] != expected or meta["result_sha256"] != digest(canonical(data))
            or meta["mode"] != mode or meta["probe_sha256"] != sha):
        raise ValueError("Unbound worker output")
    meta["worker_wall_ns"] = elapsed
    return result


def guest(library, sha, expected):
    if Path.cwd() != Path("/workspace") or Path("/out").is_symlink():
        raise ValueError("Expected the VM lab guest")
    results = [worker(mode, library, sha, expected) for mode in ("direct", "phase2")]
    Path("/out/results.json").write_bytes(canonical(results))


def boot(library, sha, expected):
    sys.path.insert(0, str(LAB))
    import vm_runner
    roots = tuple(str(path.relative_to(ROOT)) for path in (*PROGRAMS, *RUNTIME, *CONFINEMENT))
    with tempfile.TemporaryDirectory(prefix="utd-guest-") as tmp:
        result = vm_runner.run_in_vm(
            ROOT, ["python3", "-I", "-B", str(Path(__file__).resolve().relative_to(ROOT)),
                   "--guest", "/workspace/c0.so", sha, expected],
            timeout_s=BOOT_LIMIT, memory_mb=2048, cpus=2, output_dir=tmp, auto_build=False,
            pack_roots=roots, extra_files={"c0.so": library.read_bytes()})
        if not result["ok"]:
            raise RuntimeError(f"KVM failed: {result['exit_code']} {result['stdout']} {result['stderr']}")
        results = json.loads((Path(tmp) / "results.json").read_bytes())
        info = {k: result[k] for k in ("guest_kernel", "landlock_abi", "elapsed_s", "exit_code")}
        info.update({"cpus": 2, "memory_mib": 2048, "image": vm_runner.IMAGE_TAG})
        return info, results


def collect(out, kvm):
    pinned = source_hashes()
    out.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(MONITORING))
    from inputs import make_inputs
    payload = canonical(make_inputs())
    expected = digest(payload)
    (out / "inputs.json").write_bytes(payload)
    with tempfile.TemporaryDirectory(prefix="utd-build-") as work:
        library, versions = build(Path(work), payload)
        sha = digest(library.read_bytes())
        metadata = {"baseline": BASELINE, "production": pinned, "tools": versions,
                    "probe_sha256": sha, "input_sha256": expected, "worker_limit_s": WORKER_LIMIT,
                    "guest_limit_s": BOOT_LIMIT, "boots": [],
                    "harness": {p.name: digest(p.read_bytes()) for p in (*PROGRAMS, HERE / "probe.rs")}}
        for number in (1, 2):
            results = [worker("direct", library, sha, expected)]
            if kvm:
                info, vm_results = boot(library, sha, expected)
                metadata["boots"].append(info)
                results.extend(vm_results)
            for source, result in zip(("host", "guest-direct", "guest-phase2"), results):
                name = f"{source}-{number}"
                (out / f"{name}.json").write_bytes(canonical(result))
                print(name, result["metadata"]["result_sha256"], flush=True)
        (out / "manifest.json").write_bytes(canonical(metadata))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--guest", nargs=3, help=argparse.SUPPRESS)
    group.add_argument("--out", type=Path, help="new directory for raw measurements")
    parser.add_argument("--kvm", action="store_true", help="also run the two offline lab guests")
    args = parser.parse_args()
    if args.guest:
        guest(*args.guest)
    else:
        collect(args.out, args.kvm)
