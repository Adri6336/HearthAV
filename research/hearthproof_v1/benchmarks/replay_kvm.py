#!/usr/bin/env python3
"""Build and audit H1 exports on the host, then independently replay them on two KVM boots."""

import argparse
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
QA = ROOT / "HearthAV"
LAB = QA / "tests/vm/hearthshell_vm_lab"
IMAGE = "sha256:1d6c71de523086974926946e13191b3357f28d698e29dfa48790f44f74adc0e0"
MEMORY_MIB = 4096
sys.path[:0] = [str(HERE), str(QA / "tools"), str(LAB)]
import hearthproof as gate
import score_pa
import vm_runner


def stream(blob, count):
    return {"sha256": gate.digest(blob), "count": count}


def write_tree(folder, files):
    for name, data in files.items():
        dest = folder / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as out:
            out.write(data)


def stale_trial(temp, template, prefix):
    """Build a real .olean from the exact reference and add just that cache to a clean tree."""
    build = temp / "builder"
    write_tree(build, template)
    command = [str(prefix / "bin/lake"), "comparator", "--paranoid", "--config", gate.CONFIG, "--json"]
    rc, raw = gate.run_limited(command, build, prefix)
    gate.validate_report(rc, raw, gate.strict_json(template[gate.CONFIG]), {})
    path = ".lake/build/lib/lean/solutions/H1/Main.olean"
    artifact = (build / path).read_bytes()
    if not artifact:
        raise RuntimeError("empty reference cache")
    test = temp / "stale"
    write_tree(test, template | {path: artifact})
    result = score_pa.submit(test, prefix)
    if (result["verdict"], result["reason"]) != ("rejected", "unexpected path or prebuilt artifact"):
        raise RuntimeError("the gate failed to identify a real cached artifact")
    return {"artifact": path, "bytes": len(artifact), "sha256": gate.digest(artifact),
            "verdict": result["verdict"], "reason": result["reason"]}


def proof_streams(temp, prefix, package, pa):
    """Build each accepted submission again. Retain only its pinned export for the guest."""
    template = score_pa.reference_bytes(pa["reference"])
    expected = {r["id"]: r for r in pa["results"] if r["expected"] == "accept"}
    cases = [c for c in score_pa.cases() if c["expected"] == "accept"]
    if len(cases) != 10 or set(expected) != {c["id"] for c in cases}:
        raise RuntimeError("wrong number or identity of reference controls")
    expected["reference"] = pa["reference"]
    sources = {"reference": template[gate.SOLUTION]}
    sources.update({c["id"]: c["files"][gate.SOLUTION].encode() for c in cases})
    streams = {}
    for key, text in sources.items():
        tree = temp / key
        write_tree(tree, template | {gate.SOLUTION: text})
        receipt = {}
        data = gate.verify(tree, prefix, receipt)
        row = expected[key]
        if (row["verdict"] != "accepted" or row["export_sha256"] != gate.digest(data) or
                row["standalone_replay"] != "success" or
                row["lean4lean_declarations"] != receipt["lean4lean_declarations"]):
            raise RuntimeError(f"export drift on {key}")
        (package / (key + ".ndjson")).write_bytes(data)
        streams[key] = stream(data, receipt["lean4lean_declarations"])
    return streams, stale_trial(temp, template, prefix)


def incomplete_controls(package, receipt):
    """A successful raw import of a prefix must not count as either theorem."""
    raw = (package / "reference.ndjson").read_bytes()
    prefix = raw[:raw.index(b'"withholdResponse"')].rsplit(b"\n", 1)[0] + b"\n"
    controls = {"empty": (b"", 0), "prefix": (prefix, 8)}
    entries = {}
    for key, (data, count) in controls.items():
        try:
            gate.inspect_export(data, dict(receipt, lean4lean_declarations=count))
        except gate.Unavailable:
            entries[key] = stream(data, count)
        else:
            raise RuntimeError(f"incomplete export validated: {key}")
        (package / (key + ".ndjson")).write_bytes(data)
    return entries


def boot(folder, spec, n):
    out = folder / f"boot-{n}"
    run = vm_runner.run_in_vm(repo_root=folder, command=["python3", "-IBS", "payload/worker.py"],
                              pack_roots=("payload",), output_dir=out, auto_build=False,
                              cpus=2, memory_mb=MEMORY_MIB, timeout_s=160, image_tag=IMAGE)
    if not run["ok"] or "replay.json" not in run["output_files"]:
        raise RuntimeError(f"guest did not finish: {str(run)[-1300:]}")
    result = json.loads((out / "replay.json").read_bytes())
    expected = {key: {"sha256": row["sha256"], "stdout": f"checked {row['count']} declarations"}
                for key, row in spec["streams"].items()}
    if (result["uid"] != 1000 or result["interfaces"] != ["lo"] or result["kernel"] != run["guest_kernel"]
            or run["landlock_abi"] < 1 or result["binary_sha256"] != spec["binary_sha256"]
            or result["outputs"] != expected):
        raise RuntimeError("invalid guest environment or replay mismatch")
    result["landlock_abi"] = run["landlock_abi"]
    return result


def collect(prefix):
    lock = (gate.POLICY / "h1.json").read_bytes()
    pa = json.loads((HERE / "pa.json").read_bytes())
    if gate.digest(lock) != gate.LOCK_SHA256 or pa["reference"]["verifier_sha256"] != score_pa.checksum(score_pa.GATE):
        raise RuntimeError("lock or tested verifier changed")
    with tempfile.TemporaryDirectory(prefix="h1-guest-", dir="/tmp") as work:
        temp = Path(work)
        package = temp / "payload"
        package.mkdir(mode=0o755)
        binary = (prefix / "bin/lean4lean").read_bytes()
        if gate.digest(binary) != json.loads(lock)["toolchain"]["bin/lean4lean"]:
            raise RuntimeError("kernel drift")
        (package / "lean4lean").write_bytes(binary)
        (package / "lean4lean").chmod(0o755)
        worker = (HERE / "replay_worker.py").read_bytes()
        (package / "worker.py").write_bytes(worker)
        streams, stale = proof_streams(temp, prefix, package, pa)
        controls = incomplete_controls(package, pa["reference"])
        spec = {"streams": streams | controls, "binary_sha256": gate.digest(binary)}
        (package / "job.json").write_text(json.dumps(spec, sort_keys=True))
        rounds = [boot(temp, spec, i) for i in (1, 2)]
        peak = [r.pop("peak_child_rss_kib") for r in rounds]
        if rounds[0] != rounds[1] or min(peak) <= 0:
            raise RuntimeError("fresh KVM boots differed")
        return {
            "schema": "hearthproof.h1.replay.v1", "image": IMAGE, "boots": 2,
            "memory_mib": MEMORY_MIB, "peak_child_rss_kib": peak, "vcpus": 2,
            "inputs": {str(f.relative_to(ROOT)): score_pa.checksum(f)
                       for f in (Path(__file__).resolve(), HERE / "replay_worker.py", HERE / "pa.json",
                                 score_pa.GATE, LAB / "vm_runner.py")},
            "complete_streams": sorted(streams), "inconclusive_controls": sorted(controls),
            "stale_host_trial": stale, "common_guest_result": rounds[0],
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--toolchain", type=Path, default=gate.DEFAULT_LEAN)
    args = parser.parse_args()
    result = collect(args.toolchain.resolve(strict=True))
    with args.output.open("x") as out:
        json.dump(result, out, indent=2, sort_keys=True)
        out.write("\n")
    print("Two matching boots, 11 complete exports, two incomplete controls and a rejected stale build.")


if __name__ == "__main__":
    main()
