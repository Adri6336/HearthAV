"""Execute and verify the offline H2 proof and seeded-control battery."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
from time import monotonic
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from judge import grade, read_json, require
import model
import mutations
from pins import BASELINE, CBMC_SHA256, HERE, REVIEW, SOURCES, checker, load_inputs, sha

LIMIT = 120
SCOPE = {
    "hearth_streq": ("literal", "step"),
    "home_prefix_match": ("home",),
    "unsafe_managed_image": ("image",),
    "is_quarantine_path": ("home", "literal", "quarantine"),
    "is_python_site_persist": ("literal", "version", "leaf"),
    "classify_access": ("literal", "home", "version", "leaf", "secret", "front", "relative"),
}
ENV = {"LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin", "TZ": "UTC"}


def manifest():
    files = ("run.py", "pins.py", "judge.py", "model.py", "mutations.py", "properties.json")
    return {"baseline": BASELINE, "independent_spec": REVIEW, "sources": SOURCES,
            "driver": {f: sha((HERE / f).read_bytes()) for f in files}}


def plan():
    inputs = load_inputs()
    inventory = read_json((HERE / "properties.json").read_bytes())
    cases = {c["id"]: c for c in read_json(inputs["cases.json"])}
    jobs = [*model.proof_jobs(inputs), *mutations.jobs(inputs)]
    require(len(jobs) == len(inventory) == 54 and {j.id for j in jobs} == set(inventory),
            "missing proof unit or seeded change")
    return jobs, inventory, cases


def command(job):
    return ["main.c", *model.SAFETY, *job.options]


def execute(job, executable):
    start = monotonic()
    with tempfile.TemporaryDirectory(prefix="h2-") as folder:
        for filename, text in job.files.items():
            (Path(folder) / filename).write_text(text)
        try:
            proc = subprocess.run([str(executable), *command(job)], env=ENV, cwd=folder,
                                  stdin=subprocess.DEVNULL, capture_output=True, timeout=150)
            return job, monotonic() - start, proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            return job, monotonic() - start, None, exc.stdout or b"", b"checker timeout"
        except OSError as exc:
            return job, monotonic() - start, None, b"", str(exc).encode()


def describe(job, elapsed, rc, data, err, inventory, cases):
    verdict, trace = grade(job, data, err, rc, inventory, cases)
    item = {
        "id": job.id, "kind": job.kind, "arm": job.arm,
        "elapsed_seconds": round(elapsed, 6), "exit_code": rc,
        "args": command(job), "source_sha256": {k: sha(v.encode()) for k, v in job.files.items()},
        "raw": f"cbmc.zip#{job.id}.json", "raw_sha256": sha(data), "stderr_sha256": sha(err),
        **verdict,
    }
    if trace:
        item["trace_file"] = f"traces.json#{job.id}"
    return item, trace


def overview(jobs, traces, wall):
    passed = {r["id"] for r in jobs if r["status"] == "PASS"}
    targets = {fn: all(unit in passed for unit in deps) for fn, deps in SCOPE.items()}
    clean = {r["id"][:-6] for r in jobs if r["kind"] == "clean" and r["id"] in passed}
    detected = {cid for cid in traces if cid in clean and cid in passed}
    status = "PASS"
    if wall > LIMIT or any(j["status"] == "FAIL" for j in jobs):
        status = "FAIL"
    elif len(passed) != 54 or len(detected) != 22:
        status = "INCONCLUSIVE"
    return {
        "cbmc_gate": status, "targets": targets, "passed_jobs": len(passed),
        "seeded_cases": 22, "clean_pairs": len(clean), "detected_pairs": len(detected),
        "attributed_arm_failures": sum(len(traces[k]["failures"]) for k in detected),
        "mutation_twin_checks_passed": sum(1 for j in jobs if j["kind"] == "mutation"
            for prop in j.get("properties", []) if prop["description"].endswith(".twin")
            and prop["status"] == "SUCCESS"),
        "wall_limit_seconds": LIMIT, "inside_wall_limit": wall <= LIMIT,
    }


def run(output, path, workers):
    start = monotonic()
    cpus = sorted(os.sched_getaffinity(0))[:workers]
    require(len(cpus) == workers and 1 <= workers <= 4, "insufficient CPU affinity")
    os.sched_setaffinity(0, cpus)
    executable, version = checker(path)
    jobs, inventory, cases = plan()
    output.mkdir(parents=True)
    meta = {
        "schema": 1, "pins": manifest(), "cpu_affinity": cpus,
        "date_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tool": {"version": version, "sha256": CBMC_SHA256, "python": platform.python_version(),
                 "kernel": platform.release(), "machine": platform.machine(),
                 "gcc": subprocess.check_output(["gcc", "--version"], env=ENV, text=True).splitlines()[0]},
        "jobs": [],
    }
    traces = {}
    with zipfile.ZipFile(output / "cbmc.zip", "x", compression=zipfile.ZIP_DEFLATED) as archive:
        with ThreadPoolExecutor(workers) as pool:
            for phase in ("proof", "mutation"):
                batch = [j for j in jobs if (phase == "proof") == (j.kind == "proof")]
                t0 = monotonic()
                # A worker invokes one checker at a time. Grade all outcomes, even after failure.
                for result in pool.map(lambda j: execute(j, executable), batch):
                    job, _, _, raw, err = result
                    archive.writestr(f"{job.id}.json", raw)
                    if err:
                        archive.writestr(f"{job.id}.err", err)
                    record, trace = describe(*result, inventory, cases)
                    if trace:
                        traces[job.id] = trace
                    meta["jobs"].append(record)
                meta[f"{phase}_seconds"] = round(monotonic() - t0, 6)
    (output / "traces.json").write_text(json.dumps(traces, indent=2, sort_keys=True) + "\n")
    meta["output_sha256"] = {k: sha((output / k).read_bytes()) for k in ("cbmc.zip", "traces.json")}
    meta["wall_seconds"] = round(monotonic() - start, 6)
    meta["summary"] = overview(meta["jobs"], traces, meta["wall_seconds"])
    (output / "results.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
    return meta


def verify(output):
    """Re-derive the verdict from raw CBMC output and regenerate every model input."""
    jobs, inventory, cases = plan()
    meta = read_json((output / "results.json").read_bytes())
    require(meta["schema"] == 1 and meta["pins"] == manifest(), "version or pin mismatch")
    require(meta["tool"]["sha256"] == CBMC_SHA256 and
            meta["tool"]["version"] == "6.11.0 (cbmc-6.11.0)", "wrong tool")
    require(1 <= len(meta["cpu_affinity"]) <= 4, "invalid worker count")
    for field in ("proof_seconds", "mutation_seconds", "wall_seconds"):
        require(math.isfinite(meta[field]) and meta[field] > 0, "invalid timing")
    require(meta["proof_seconds"] + meta["mutation_seconds"] <= meta["wall_seconds"] + 2e-6,
            "inconsistent stage timings")
    require(meta["output_sha256"] == {k: sha((output / k).read_bytes())
                                    for k in ("cbmc.zip", "traces.json")}, "output drift")
    traces, records = {}, []
    with zipfile.ZipFile(output / "cbmc.zip") as archive:
        names = archive.namelist()
        require(len(set(names)) == len(names), "duplicate archive member")
        require(sum(f.file_size for f in archive.infolist()) <= 128 << 20, "oversized evidence")
        expected = {job.id + ".json" for job in jobs}
        allowed = expected | {job.id + ".err" for job in jobs}
        require(expected <= set(names) <= allowed, "archive contents mismatch")
        for job, item in zip(jobs, meta["jobs"], strict=True):
            elapsed = item["elapsed_seconds"]
            require(0 < elapsed <= meta["wall_seconds"], "impossible elapsed time")
            raw = archive.read(f"{job.id}.json")
            err = archive.read(f"{job.id}.err") if f"{job.id}.err" in names else b""
            record, trace = describe(job, elapsed, item["exit_code"], raw, err, inventory, cases)
            require(record == item, f"job mismatch: {job.id}")
            if trace:
                traces[job.id] = trace
            records.append(record)
    for phase in ("proof", "mutation"):
        part = [j["elapsed_seconds"] for j in records if (j["kind"] == "proof") == (phase == "proof")]
        ceiling = meta[f"{phase}_seconds"] + 2e-6
        require(max(part) <= ceiling and sum(part) <= len(meta["cpu_affinity"]) * ceiling,
                "phase timing inconsistent with worker count")
    require(read_json((output / "traces.json").read_bytes()) == traces, "trace mismatch")
    require(meta["summary"] == overview(records, traces, meta["wall_seconds"]), "grade mismatch")
    return meta


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    task = parser.add_mutually_exclusive_group(required=True)
    task.add_argument("--output", type=Path, help="new directory for the full uncached experiment")
    task.add_argument("--verify", type=Path, help="verify a recorded run, with no solver required")
    parser.add_argument("--cbmc", type=Path, help="path to pinned CBMC 6.11.0")
    parser.add_argument("--jobs", type=int, choices=(1, 2, 3, 4), default=4)
    options = parser.parse_args()
    if options.output and not options.cbmc:
        parser.error("--output requires --cbmc")
    data = (verify(options.verify) if options.verify
            else run(options.output, options.cbmc, options.jobs))
    print(json.dumps({k: data[k] for k in ("proof_seconds", "mutation_seconds",
                                           "wall_seconds", "summary")}, indent=2))
    return 0 if data["summary"]["cbmc_gate"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
