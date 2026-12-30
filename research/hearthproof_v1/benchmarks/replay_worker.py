"""Replay only the registered kernel and data files in an air-gapped KVM guest."""

import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import subprocess


def checksum(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    os.chdir(Path(__file__).resolve().parent)
    uid = os.getuid()
    interfaces = sorted(p.name for p in Path("/sys/class/net").iterdir())
    if uid != 1000 or os.geteuid() != uid or interfaces != ["lo"]:
        raise RuntimeError("expected an unprivileged, loopback-only guest")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    # Lean reserves large virtual stacks. The guest separately bounds physical RAM.
    resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
    spec = json.loads(Path("job.json").read_bytes())
    binary = Path("lean4lean")
    if checksum(binary) != spec["binary_sha256"]:
        raise RuntimeError("kernel digest mismatch")
    results = {}
    for key, row in sorted(spec["streams"].items()):
        path = Path(key + ".ndjson")
        if checksum(path) != row["sha256"]:
            raise RuntimeError("stream digest mismatch")
        proc = subprocess.run(["./lean4lean", "--import", str(path)], timeout=15,
                              stdin=subprocess.DEVNULL, capture_output=True,
                              env={"PATH": "/usr/bin:/bin", "LEAN_NUM_THREADS": "2",
                                   "LEAN_ABORT_ON_PANIC": "1"})
        if (proc.returncode != 0 or proc.stderr or
                proc.stdout != f"checked {row['count']} declarations\n".encode()):
            raise RuntimeError(f"unexpected raw replay for {key}: {proc.returncode}, {proc.stderr[:160]}")
        results[key] = {"sha256": checksum(path), "stdout": proc.stdout.decode().strip()}
    report = {"uid": uid, "interfaces": interfaces, "kernel": platform.release(),
              "address_space_limit": resource.getrlimit(resource.RLIMIT_AS)[0],
              "peak_child_rss_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
              "binary_sha256": checksum(binary), "outputs": results}
    Path("/out/replay.json").write_text(json.dumps(report, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
