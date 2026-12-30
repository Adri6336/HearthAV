"""Check captured measurements, deduplicate equal replays and verify the published bundle."""

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign import PROGRAMS
from inventory import matrix
from public import BASELINE, canonical, digest, public_bytes
from score import diagnostics, evaluate, require
from sources import HERE, MONITORING, source_hashes

EVIDENCE = HERE.parent / "evidence"
FIXTURE = HERE.parent / "fixtures/discovery/transfer-v1.jsonl"
WORKERS = ("host", "guest-direct", "guest-phase2")


def read(path):
    return json.loads(path.read_bytes())


def pretty(data):
    return (json.dumps(data, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def lines(rows):
    return b"".join(canonical(row) + b"\n" for row in rows)


def check_pinned(manifest):
    require(manifest["baseline"] == BASELINE and manifest["production"] == source_hashes(),
            "Production digest changed")


def check_sources(manifest, data):
    require(manifest["harness"] == {p.name: digest(p.read_bytes()) for p in (*PROGRAMS, HERE / "probe.rs")},
            "Harness digest changed")
    require(public_bytes() == FIXTURE.read_bytes(), "Public family changed")
    sys.path.insert(0, str(MONITORING))
    from inputs import make_inputs
    require(canonical(make_inputs()) == canonical(data), "Input reconstruction differs")
    require(digest(canonical(data)) == manifest["input_sha256"], "Input digest mismatch")


def check_meta(metadata, result, manifest):
    from stress import COUNT, SIZES, metrics
    sample_keys = {f"{kib}_{kind}" for kib in SIZES for kind in ("simple", "stress")}
    require(set(result["stress"]) == sample_keys, "Missing stress input")
    require(set(metadata) == {f"{mode}-{n}" for mode in WORKERS for n in (1, 2)},
            "Need two runs in each mode")
    require(len(manifest["boots"]) == 2, "Need two independent boots")
    for name, record in metadata.items():
        require(record["result_sha256"] == digest(canonical(result)), f"Result mismatch in {name}")
        require(record["probe_sha256"] == manifest["probe_sha256"], f"Different binary in {name}")
        phase2 = name.startswith("guest-phase2")
        require(record["mode"] == ("phase2" if phase2 else "direct"), f"Wrong mode for {name}")
        if name.startswith("guest"):
            boot = manifest["boots"][int(name[-1]) - 1]
            require(boot["exit_code"] == 0 and boot["guest_kernel"] == record["kernel"] and
                    boot["landlock_abi"] > 0 and record["uid"] == 1000, f"Bad guest in {name}")
        if phase2:
            status = record["phase2"]
            require(status["landlock_abi"] == boot["landlock_abi"] and
                    all(status[k] == 1 for k in ("landlock_active", "seccomp_active",
                        "no_new_privs", "stdout_devnull")) and status["bpf_insn_count"] > 0,
                    f"Confinement missing from {name}")
        else:
            require(record["phase2"] is None, f"Unexpected confinement on {name}")
        require(set(record["stress"]) == sample_keys, "Missing timings")
        for key, timing in record["stress"].items():
            samples = timing["elapsed_ns"]
            require(len(samples) == COUNT == result["stress"][key]["fixtures"] and min(samples) > 0,
                    f"Missing samples from {name} {key}")
            calculated = metrics(samples)
            calculated["rss_hwm_kib"] = timing["rss_hwm_kib"]
            require(timing == calculated and timing["rss_hwm_kib"] > 0, f"Timing mismatch {name} {key}")


def artifacts(data, result, manifest, metadata):
    """One lossless representative for each set of identical prefix sequences."""
    check_sources(manifest, data)
    check_meta(metadata, result, manifest)
    table, field_counts = matrix(data, result["rust"])
    queries, transfer, totals = evaluate(data, result, table)
    side, controls, side_counts = diagnostics(data, result)
    latency = ["run,suite,n,p50_ms,p95_ms,p99_ms,max_ms,rss_hwm_kib,at_or_above_250_ms"]
    for name, record in sorted(metadata.items()):
        for suite, sample in sorted(record["stress"].items()):
            ranks = [f"{sample[k] / 1e6:.6f}" for k in ("p50", "p95", "p99", "max")]
            latency.append(",".join([name, suite, str(len(sample["elapsed_ns"])), *ranks,
                                     str(sample["rss_hwm_kib"]), str(sample["at_or_above_budget"])]))
    files = {"latency.csv": ("\n".join(latency) + "\n").encode(),
             "fields.csv": table, "queries.jsonl": lines(queries), "prefixes.jsonl": lines(transfer),
             "diagnostics.jsonl": lines(side), "controls.json": pretty(controls),
             "manifest.json": pretty(manifest), "runs.jsonl": lines(
                 {"run": k, **v} for k, v in sorted(metadata.items()))}
    summary = {"result_sha256": digest(canonical(result)), "public_sha256": digest(public_bytes()),
               "artifacts": {key: digest(value) for key, value in files.items()},
               "scoring": {p.name: digest(p.read_bytes()) for p in
                           (HERE / "inventory.py", HERE / "score.py", HERE / "report.py")},
               "field_counts": field_counts, "transfer": totals, "diagnostics": side_counts}
    samples = [s for m in metadata.values() for s in m["stress"].values()]
    summary["stress"] = {"runs": len(metadata), "timed_samples": sum(len(s["elapsed_ns"]) for s in samples),
                         "at_or_above_250_ms": sum(s["at_or_above_budget"] for s in samples),
                         "max_ns": max(s["max"] for s in samples)}
    files["summary.json"] = pretty(summary)
    return files


def from_capture(capture):
    manifest = read(capture / "manifest.json")
    check_pinned(manifest)
    data = read(capture / "inputs.json")
    results = {f"{k}-{i}": read(capture / f"{k}-{i}.json") for k in WORKERS for i in (1, 2)}
    reference = results["host-1"]["measurements"]
    for name, item in results.items():
        require(canonical(reference) == canonical(item["measurements"]), f"Replay mismatch {name}")
    return artifacts(data, reference, manifest, {k: v["metadata"] for k, v in results.items()})


def unpack(folder):
    """Reconstruct all non-timing inputs and outputs from the small checked-in tables."""
    def records(name):
        return [json.loads(line) for line in (folder / name).read_bytes().splitlines()]
    public = records("prefixes.jsonl")
    side = records("diagnostics.jsonl")
    controls = read(folder / "controls.json")
    manifest = read(folder / "manifest.json")
    check_pinned(manifest)
    metadata = {r.pop("run"): r for r in records("runs.jsonl")}
    data = {"transfer": [r["trace"] for r in public], "side": {r["case"]: r["trace"] for r in side},
            "frames": {r["case"]: r["frame"] for r in side if r["frame"] is not None},
            "receiver": {k: v["frame"] for k, v in controls["receiver"].items()}}
    # The role list order is frozen in the input generator, not the display table.
    sys.path.insert(0, str(MONITORING))
    from inputs import make_inputs
    data["roles"] = make_inputs()["roles"]
    result = {"stress": controls["stress"], "input_sha256": manifest["input_sha256"]}
    for key in ("python", "rust"):
        result[key] = {"transfer": [[r[key]] * 12 for r in public],
                       "side": {r["case"]: r[key] for r in side},
                       "roles": [controls["roles"][path] for path in data["roles"]]}
    result["python"]["boundaries"] = controls["boundaries"]
    result["rust"].update({"native_card": controls["native_card"], "bridge": controls["rust_bridge"],
                           "frames": {r["case"]: r["accepted"] for r in side if r["frame"] is not None},
                           "receiver": {k: v["observed"] for k, v in controls["receiver"].items()}})
    return data, result, manifest, metadata


def verify(folder):
    files = artifacts(*unpack(folder))
    for name, content in files.items():
        require((folder / name).read_bytes() == content, f"Stale evidence: {name}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", type=Path, help="completed two-boot capture to score")
    parser.add_argument("--bundle", type=Path, default=EVIDENCE)
    args = parser.parse_args()
    if args.capture:
        files = from_capture(args.capture)
        args.bundle.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            with (args.bundle / name).open("xb") as out:
                out.write(content)
    verify(args.bundle)
    print("Verified Unified C0", read(args.bundle / "summary.json")["result_sha256"])


if __name__ == "__main__":
    main()
