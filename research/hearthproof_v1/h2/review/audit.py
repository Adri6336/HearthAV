"""Independent H2 receipt checks. Read pinned CBMC outputs without importing the driver."""

import argparse
from collections import Counter
from hashlib import sha256
import json
import math
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE))
from test_contract import LSM, PB, PINS

DRIVER = "4cd80b133097476cbe153a07c6d96aba01ea3a4f"
INVENTORY = "e3dfa662b58f4aa3630a72199725a88f7743a5fdb570f5333740f4d59ca7cebc"
TOOL = "01ae2ae74a9dc5673631e42256f780393081650f4a22d6f4220566c0deb1643a"
BOUNDARY = "b54f9e0d462c3d906d2c72a643eb05313a05ba256ec8dd5a25f388af8b3c48ae"
PROOFS = {
    "literal": ["literal"], "step": ["advance", "progress", "step_equivalence"],
    "home": ["home"], "image": ["image"], "quarantine": ["quarantine"],
    "leaf": ["leaf"], "version": ["owned_leaf", "version"], "secret": ["secret"],
    "relative": ["python_call", "relative"], "front": ["owned_relative", "front"],
}
SCOPE = {"OTHER": 0, "DOWNLOADS": 1, "DOCUMENTS": 6, "STARTUP": 8}
SAFETY = {"--signed-overflow-check", "--unsigned-overflow-check", "--pointer-overflow-check",
          "--undefined-shift-check", "--pointer-check", "--pointer-primitive-check",
          "--bounds-check", "--div-by-zero-check", "--enum-range-check",
          "--unwinding-assertions", "--little-endian", "--LP64", "--c11", "--trace"}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def stable(value):
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def decode(raw):
    def unique(items):
        obj = dict(items)
        require(len(obj) == len(items), "duplicate field")
        return obj

    def reject(_):
        raise ValueError("non-finite constant")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=reject)


def lock():
    for path, pin in PINS.items():
        require(digest(path.read_bytes()) == pin, path.name)
    raw = subprocess.check_output(
        ["git", "show", f"{DRIVER}:research/hearthproof_v1/h2/properties.json"],
        cwd=ROOT, timeout=10)
    require(digest(raw) == INVENTORY, "unrecognized property names")
    return decode(raw), {row["id"]: row for row in decode((PB / "cases.json").read_bytes())}


def boundary():
    """Direct user-space checks of both C preprocessing arms, without model substitutions."""
    source = HERE / "boundaries.c"
    require(digest(source.read_bytes()) == BOUNDARY, "boundary fixture changed")
    checks = {}
    for arm, flags in (("host", []), ("bpf", ["-D__bpf__", "-Wno-unknown-pragmas"])):
        for profile, options in (("debug", ["-O0", "-fsanitize=undefined", "-fno-sanitize-recover=all"]),
                                 ("release", ["-O2"])):
            with TemporaryDirectory() as folder:
                binary = Path(folder) / "boundary"
                subprocess.run(["cc", "-DHEARTH_UNIFIED_GATE", "-std=c11", "-Wall", "-Wextra",
                                "-Werror", "-I", str(LSM), *flags, *options,
                                str(source), "-o", str(binary)], check=True, timeout=60)
                outputs = [subprocess.check_output([str(binary)], timeout=20) for _ in range(2)]
            require(outputs == [b"pairs=12 sweep=8193 observations=8217\n"] * 2, "boundary check")
            checks[f"{arm}-{profile}"] = {"options": flags + options, "runs": 2,
                                        "summary": outputs[0].decode().strip()}
    return {"source": BOUNDARY, "checks": checks,
            "cc": subprocess.check_output(["cc", "--version"], text=True).splitlines()[0]}


def expected(case, clean):
    arms = ("host", "bpf")
    affected = set() if clean else {s for s in arms if case["branch"] in ("both", s)}
    witness = SCOPE.get(case["expect"], case["expect"])
    control = SCOPE.get(case["twin_expect"], case["twin_expect"])
    values = [control if a in affected else witness for a in arms] + [control, control]
    labels = {f"{case['id']}.{a}.{v}" for a in arms for v in ("witness", "twin")}
    failures = {f"{case['id']}.{a}.witness" for a in affected}
    return labels, failures, values


def trace_check(result, case_id, values):
    trace = result["trace"]
    fail = trace[-1]
    require(fail["stepType"] == "failure" and fail["property"] == result["property"] and
            fail["reason"] == result["description"], "unbound trace endpoint")
    outputs = [e for e in trace if e["stepType"] == "output"]
    require(len(outputs) == 1 and outputs[0]["outputID"] == case_id, "wrong trace case")
    observed = outputs[0]["values"]
    for value, target in zip(observed, values, strict=True):
        require(value["width"] == 32 and value["type"] == "signed int" and
                value["data"] == str(target) and value["binary"] == format(target, "032b"),
                "unexpected witness, untouched arm or twin")
    return len(trace)


def check_job(job, raw, pinned, cases, evidence):
    key = job["id"]
    require(job["raw_sha256"] == digest(raw) and job["stderr_sha256"] == digest(b""), key)
    require(SAFETY <= set(job["args"]) and "--partial-loops" not in job["args"], key)
    batch = decode(raw)
    require(batch[0] == {"program": "CBMC 6.11.0 (cbmc-6.11.0)"}, "wrong checker")
    require(all(set(r) == {"messageText", "messageType"} and r["messageType"] == "STATUS-MESSAGE"
                for r in batch[1:-3]), "unexpected diagnostic")
    require(set(batch[-3]) == {"result"}, "result packet missing")
    properties = batch[-3]["result"]
    names = sorted((p["property"], p["description"]) for p in properties)
    require(len({p for p, _ in names}) == len(names) == pinned["count"], "property count")
    require(stable(names) == pinned["sha256"], "property identity")
    if key in PROOFS:
        labels = {"H2." + suffix for suffix in PROOFS[key]}
        kind, failures, values = "proof", set(), []
        require(job["arm"] == "both", key)
    else:
        case_id = key.removesuffix("-clean")
        clean = case_id != key
        kind = "clean" if clean else "mutation"
        case = cases[case_id]
        labels, failures, values = expected(case, clean)
        require(job["arm"] == ("both" if clean else case["branch"]), key)
        require(evidence[case_id]["case"] == case and
                evidence[case_id]["clean" if clean else "observed"] == values, "case trace")
    require(job["kind"] == kind, "unexpected job family")
    require(Counter(p["description"] for p in properties if p["description"] in labels)
            == Counter(labels), "named assertion missing")
    traced = []
    for item in properties:
        failed = item["description"] in failures
        require(item["status"] == ("FAILURE" if failed else "SUCCESS"), item["property"])
        if failed:
            length = trace_check(item, case_id, values)
            traced.append({"claim": item["description"], "property": item["property"], "steps": length})
    if failures:
        require(traced == evidence[case_id]["failures"], "summary trace mismatch")
    require(batch[-2] == {"messageType": "STATUS-MESSAGE",
                          "messageText": "VERIFICATION FAILED" if failures else "VERIFICATION SUCCESSFUL"},
            "solver diagnostic mismatch")
    require(batch[-1] == {"cProverStatus": "failure" if failures else "success"} and
            job["exit_code"] == (10 if failures else 0), "solver status")
    require(job["status"] == "PASS" and job["counts"] == Counter(p["status"] for p in properties),
            "reported job score")
    return {"kind": kind, "source": job["source_sha256"], "options": job["args"],
            "properties": sorted((p["property"], p["description"], p["status"]) for p in properties),
            "traces": traced}


def review(directory, inventory, cases):
    files = {name: (directory / name).read_bytes() for name in ("cbmc.zip", "traces.json", "results.json")}
    report = decode(files["results.json"])
    traces = decode(files["traces.json"])
    require(set(traces) == set(cases) and len(cases) == 22, "case set")
    require(report["tool"]["sha256"] == TOOL and report["schema"] == 1, "tool or schema")
    require(report["output_sha256"] == {k: digest(files[k]) for k in ("cbmc.zip", "traces.json")},
            "output hash mismatch")
    ids = {j["id"] for j in report["jobs"]}
    require(len(ids) == len(report["jobs"]) == 54 and
            ids == set(inventory) == set(PROOFS) | set(cases) | {k + "-clean" for k in cases},
            "job set")
    times = [report[k] for k in ("proof_seconds", "mutation_seconds", "wall_seconds")]
    require(all(math.isfinite(t) and 0 < t <= 120 for t in times) and sum(times[:2]) <= times[-1],
            "timing")
    cores = report["cpu_affinity"]
    require(0 < len(cores) == len(set(cores)) <= 4, "cpu count")
    data = {}
    with ZipFile(directory / "cbmc.zip") as archive:
        require(len(archive.namelist()) == 54 and
                set(archive.namelist()) == {k + ".json" for k in ids}, "archive members")
        for job in report["jobs"]:
            key = job["id"]
            data[key] = check_job(job, archive.read(key + ".json"), inventory[key], cases, traces)
    counts = Counter()
    for j in data.values():
        counts[j["kind"]] += len(j["properties"])
    observed = sum(len(j["traces"]) for j in data.values())
    require(observed == 37, "wrong number of designated arm failures")
    return {"sha256": {k: digest(v) for k, v in files.items()}, "semantic_sha256": stable(data),
            "property_totals": counts, "seeded_trace_count": observed,
            **{k: report[k] for k in ("cpu_affinity", "date_utc", "proof_seconds",
                                       "mutation_seconds", "wall_seconds", "tool")}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", type=Path, nargs="+")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    inventory, cases = lock()
    reports = [review(path, inventory, cases) for path in args.runs]
    require(len({r["semantic_sha256"] for r in reports}) == 1, "replay drift")
    result = {"driver": DRIVER, "inventory": INVENTORY, "direct": boundary(), "reports": reports}
    with args.output.open("x", encoding="utf-8") as out:
        json.dump(result, out, sort_keys=True, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
