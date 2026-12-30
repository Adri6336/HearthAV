"""Recheck committed C1 receipts and replay the exact public requests independently."""

import argparse
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE))
from challenge import frozen, line
from probes import BASE, LOCK, replay
from score import assess, read_replies
from static_score import compare

COMMIT = "6805247c06e4234668459bbc14e639f5f653502a"
ORACLE = "ab73af38432004ede5a0ec40ffbb57fc68e68ee5"
CANDIDATE = "51d88c752f3ba0fc4f461e77205098f2a5411e75"
BASELINE = "46fcaa8e293a316e6cc27fdb9e04b4a8e4c2beb2"
GROUPS = {f"{a}-{b}-{c}" for a, b, c in product(("H8", "H9"), (96, 128, 256), ("simple", "stress"))}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def blob(revision, path):
    return subprocess.check_output(["git", "show", f"{revision}:{path}"], cwd=ROOT, timeout=20)


def digest(data):
    return sha256(data).hexdigest()


def committed_file(name):
    return blob(COMMIT, f"{BASE}/evidence/{name}")


def material():
    commitment = json.loads(committed_file("commitment.json"))
    require(commitment["candidate"] == CANDIDATE and commitment["challenge"] == ORACLE and
            commitment["run_revision"] == commitment["freeze"] == LOCK, "registration")
    streams = {}
    for name, expected in commitment["outputs"].items():
        data = committed_file(name)
        require({"bytes": len(data), "sha256": digest(data)} == expected, name)
        streams[Path(name).stem] = data
    records = {}
    for name, expected in commitment["run_files"].items():
        data = committed_file(name)
        require(digest(data) == expected, name)
        records[Path(name).stem] = json.loads(data)
    pin = records.pop("manifest")
    require(pin["head"] == LOCK and pin["challenge"] == ORACLE and pin["baseline"] == BASELINE and
            pin["candidate"] == CANDIDATE and pin["public_sha256"] == commitment["public_sha256"],
            "candidate pin")
    for section, revision in (("production", BASELINE), ("adapters", CANDIDATE), ("harness", LOCK)):
        for path, expected in pin[section].items():
            require(digest(blob(revision, path)) == digest(blob(LOCK, path)) == expected, path)
    return pin, records, streams


def timings(record, name):
    require(set(record["samples"]) == GROUPS, name)
    maxima = {}
    for key, series in record["samples"].items():
        require(len(series) == 110, "warmup plus measured count")
        require(all(type(ns) is int and 0 < ns and 0 < rss <= record["peak_kib"]
                    for ns, rss in series), "sample structure")
        maxima[key] = max(ns for ns, _ in series[10:])
    require(max(maxima.values()) < 250_000_000, "batch time limit")
    require(record["memory_limit"] == 512 << 20 and record["peak_kib"] < 512 << 10,
            "worker memory")
    require(0 < record["worker_wall_ns"] < 180_000_000_000, "worker elapsed")
    require({k: len(v) for k, v in record["public_ns"].items()} ==
            {"adapt": 2112, "summarize": 1770, "realize": 2163, "observe": 4326, "static": 885},
            "public sample count")
    return {"worker_wall_ns": record["worker_wall_ns"], "peak_kib": record["peak_kib"],
            "max_batch_ns": max(maxima.values()), "measured_batches": 1200}


def sessions(pin, records, digests):
    sources = pin["production"] | pin["harness"] | pin["adapters"]
    pack = {path: sources[path] for path in pin["pack_roots"]}
    require(len(pack) == 20 and not any("/review/" in p or "/sealed/" in p for p in pack),
            "unexpected staged roots")
    require(set(records) == {f"{group}-{i}" for group, i in
            product(("boot", "host", "guest-direct", "guest-phase2"), (1, 2))}, "run labels")
    evidence = {}
    for number in (1, 2):
        boot = records[f"boot-{number}"]
        require(boot["cpus"] == 2 and boot["memory_mib"] == 2048 and boot["exit_code"] == 0
                and 0 < boot["elapsed_s"] < 420 and boot["landlock_abi"] >= 1, "guest boot")
        for origin in ("host", "guest-direct", "guest-phase2"):
            label = f"{origin}-{number}"
            record = records[label]
            require(record["pack"] == pack and record["public_sha256"] == pin["public_sha256"]
                    and record["digests"] == digests, label)
            if origin != "host":
                require(record["kernel"] == boot["guest_kernel"] and record["cpus"] == 2, label)
            if origin == "guest-phase2":
                status = record["phase2"]
                require(record["mode"] == "phase2" and status["err_code"] == 0 and
                        status["landlock_abi"] == boot["landlock_abi"] and
                        all(status[k] == 1 for k in ("landlock_active", "seccomp_active",
                                                      "no_new_privs", "stdout_devnull")), label)
            else:
                require(record["mode"] == "direct" and record["phase2"] is None, label)
            evidence[label] = timings(record, label)
    return evidence


def verify():
    pin, records, streams = material()
    digests = {key: digest(data) for key, data in streams.items()}
    timings_by_run = sessions(pin, records, digests)
    corpus = json.loads(streams["corpus"])
    require(set(corpus) == GROUPS, "missing batch group")
    for name, entries in corpus.items():
        require(len(entries) == len({row["input_sha256"] for row in entries}) == 110, name)
        require(all(row["requests"] > 0 and len(row["output_sha256"]) == 64
                    and 0 <= row["pad_bytes"] < 1024 for row in entries), name)
    rows = frozen()
    payload = b"".join(line(task) for _, task, _ in rows)
    require(len(rows) == pin["public_rows"] and len(payload) == pin["public_bytes"]
            and digest(payload) == pin["public_sha256"], "request bytes")
    responses = read_replies(rows, payload, streams["replies"], digests["replies"])
    result = assess(rows, responses)
    result.update(input_sha256=digest(payload), reply_sha256=digests["replies"])
    require(result["all_exact"] and line(result) == line(json.loads(
        (HERE / "results/public.json").read_bytes())), "public score")
    baseline = compare(rows, streams["static"], digests["static"])
    require(line(baseline) == line(json.loads((HERE / "results/static.json").read_bytes())),
            "static subset score")
    for _ in range(2):
        require(replay(payload) == streams["replies"], "independent direct answer mismatch")
    return {"commitment": COMMIT, "challenge": ORACLE, "candidate": CANDIDATE, "harness": LOCK,
            "baseline": BASELINE, "public_sha256": digest(payload), "digests": digests,
            "bindings": len(pin["pack_roots"]), "recorded_runs": timings_by_run,
            "independent_direct_full_replies": 2, "verified_public_rows": len(rows)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = verify()
    with args.output.open("x", encoding="utf-8") as out:
        json.dump(report, out, sort_keys=True, indent=2)
        out.write("\n")
