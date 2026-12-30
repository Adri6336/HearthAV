"""Collect two host runs, then two offline KVM boots with Direct and Phase-2."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sources import (BOOT_LIMIT, HERE, LAB, MEMORY, PACK, PUBLIC_BYTES, PUBLIC_ROWS, PUBLIC_SHA256,
                     ROOT, WORKER_LIMIT, check_public, manifest, relative)
from wire import canonical, digest

WORKER = HERE / "worker.py"
MODES = ("direct", "phase2")
COUNTS = {"adapt": 2112, "summarize": 1770, "realize": 2163, "observe": 4326, "static": 885}
OUTPUTS = {"replies": "replies.jsonl", "static": "static.jsonl", "corpus": "corpus.json"}


def save(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def worker(mode, payload):
    start = time.perf_counter_ns()
    raw = subprocess.check_output([sys.executable, "-I", "-B", str(WORKER), mode],
                                  input=payload, timeout=WORKER_LIMIT)
    result = json.loads(raw)
    result["meta"]["worker_wall_ns"] = time.perf_counter_ns() - start
    return result


def bind(result, mode, pin):
    """Bind results to the staged files and lock, including native Phase-2 status."""
    meta = result["meta"]
    sources = pin["production"] | pin["harness"] | pin["adapters"]
    expected = {path: sources[path] for path in pin["pack_roots"]}
    if (meta["mode"] != mode or meta["pack"] != expected or meta["memory_limit"] != MEMORY
            or meta["public_sha256"] != PUBLIC_SHA256
            or {k: len(v) for k, v in meta["public_ns"].items()} != COUNTS):
        raise ValueError("Worker input, mode, limits or batch sizes differ")
    status = meta["phase2"]
    if mode == "phase2":
        if not status or not all(status[k] == 1 for k in (
                "landlock_active", "seccomp_active", "no_new_privs", "stdout_devnull")):
            raise ValueError("Phase-2 flags missing")
    elif status is not None:
        raise ValueError("Direct run unexpectedly marked confined")
    data = {"replies": result["replies"].encode("ascii"), "static": result["static"].encode("ascii"),
            "corpus": canonical(result["corpus"])}
    if (meta["digests"] != {k: digest(v) for k, v in data.items()}
            or data["replies"].count(b"\n") != PUBLIC_ROWS
            or data["static"].count(b"\n") != COUNTS["static"]):
        raise ValueError("Reply, static or timing corpus mismatch")
    return data


def record(out, name, result, mode, pin):
    try:
        data = bind(result, mode, pin)
        for key, path in OUTPUTS.items():
            if name == "host-1":
                save(out / path, data[key])
            elif (out / path).read_bytes() != data[key]:
                raise ValueError(f"{name} disagrees with host-1 on {key}")
    except Exception:
        save(out / f"{name}-divergence.json", canonical(result))
        raise
    save(out / f"{name}.json", canonical(result["meta"]))
    print(name, result["meta"]["digests"], flush=True)


def guest():
    if Path.cwd() != Path("/workspace") or Path("/out").is_symlink():
        raise ValueError("Expected the lab guest")
    payload = Path("challenge.jsonl").read_bytes()
    check_public(payload)
    for mode in MODES:
        save(Path("/out") / f"{mode}.json", canonical(worker(mode, payload)))


def boot(payload):
    sys.path.insert(0, str(LAB))
    import vm_runner

    image = subprocess.check_output(
        ["docker", "image", "inspect", "--format", "{{.Id}}", vm_runner.IMAGE_TAG],
        timeout=20, text=True).strip()
    if not image.startswith("sha256:") or len(image) != 71:
        raise ValueError("Missing lab image digest")
    with tempfile.TemporaryDirectory(prefix="c1-guest-") as tmp:
        result = vm_runner.run_in_vm(
            ROOT, ["python3", "-I", "-B", relative(HERE / "campaign.py"), "--guest"],
            timeout_s=BOOT_LIMIT, memory_mb=2048, cpus=2, output_dir=tmp, out_mb=64,
            auto_build=False, image_tag=image, pack_roots=tuple(map(relative, PACK)),
            extra_files={"challenge.jsonl": payload})
        if not result["ok"]:
            raise RuntimeError(f"KVM failed: {result['exit_code']} {result['stdout']} {result['stderr']}")
        results = [json.loads((Path(tmp) / f"{mode}.json").read_bytes()) for mode in MODES]
        info = {k: result[k] for k in ("guest_kernel", "landlock_abi", "elapsed_s", "exit_code")}
        info.update({"cpus": 2, "memory_mib": 2048, "image": vm_runner.IMAGE_TAG, "image_id": image})
        return info, results


def collect(path, out, guests):
    pin = manifest()
    with path.open("rb") as stream:
        payload = stream.read(PUBLIC_BYTES + 1)
    check_public(payload)
    if not guests:
        out.mkdir(parents=True, exist_ok=False)
        save(out / "manifest.json", canonical(pin))
        for i in (1, 2):
            record(out, f"host-{i}", worker("direct", payload), "direct", pin)
        return
    if (out / "manifest.json").read_bytes() != canonical(pin):
        raise ValueError("Guest run requires the same committed harness and source state")
    for i in (1, 2):
        host = json.loads((out / f"host-{i}.json").read_bytes())
        if host["digests"] != {k: digest((out / v).read_bytes()) for k, v in OUTPUTS.items()}:
            raise ValueError("Host evidence changed")
    for i in (1, 2):
        info, results = boot(payload)
        save(out / f"boot-{i}.json", canonical(info))
        for mode, result in zip(MODES, results, strict=True):
            record(out, f"guest-{mode}-{i}", result, mode, pin)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public", type=Path, help="locked reviewer export")
    parser.add_argument("--out", type=Path, help="new output directory, reused with --guests")
    parser.add_argument("--guests", action="store_true", help="add the two guest boots after host runs")
    parser.add_argument("--guest", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.guest:
        guest()
    elif args.public and args.out:
        collect(args.public, args.out, args.guests)
    else:
        parser.error("--public and --out are required")
