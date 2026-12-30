"""Replay the frozen H5a inputs twice per environment and verify the evidence archive."""

import argparse
import csv
import io
import json
import math
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import freeze
import oracle
from stage import validate_phase2


def compiler():
    rustc = os.environ.get("RUSTC") or shutil.which("rustc")
    if rustc:
        return rustc
    return str(Path.home() / ".rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc")


def prepare(work, spec):
    """Compile both unmodified Git blobs, with no Cargo or network dependencies."""
    rustc = compiler()
    actual = subprocess.check_output([rustc, "--version"], text=True).strip()
    if actual != "rustc " + spec["rustc"] or platform.python_version() != spec["host_python"]:
        raise RuntimeError("use the frozen host tools or run --archive-only")
    for name in ("worker.py", "oracle.py", "stage.py"):
        shutil.copyfile(HERE / name, work / name)
    manifest = {}
    for label in freeze.PINS:
        target = work / label
        target.mkdir()
        for path in (freeze.PYTHON, freeze.RUST):
            data = freeze.source(label, path)
            if freeze.digest(data) != spec["pins"][label]["source_sha256"][path]:
                raise ValueError(f"wrong source for {label}/{path}")
            (target / Path(path).name).write_bytes(data)
        shutil.copyfile(HERE / "rust_probe.rs", target / "rust_probe.rs")
        subprocess.run([rustc, *spec["rustc_flags"], "rust_probe.rs", "-o", "probe"],
                       cwd=target, check=True, timeout=60)
        manifest[label] = {"binary": freeze.digest((target / "probe").read_bytes()),
                           "helper": spec["pins"][label]["source_sha256"][freeze.PYTHON]}
    (work / "stage.json").write_bytes(freeze.canonical(manifest))
    return manifest


def guest_round(work):
    """Only the C pair, ABI wrapper, staged Python files and test binaries cross into KVM."""
    sys.path.insert(0, str((freeze.ROOT / freeze.LAB).parent))
    import vm_runner

    files = {p.relative_to(work).as_posix(): p.read_bytes() for p in work.rglob("*")
             if p.is_file() and p.suffix != ".rs"}
    wrapper = freeze.CONFINEMENT[2]
    files[Path(wrapper).name] = freeze.source("baseline", wrapper)
    with tempfile.TemporaryDirectory() as out:
        result = vm_runner.run_in_vm(
            repo_root=freeze.ROOT, command=["python3", "-IBS", "stage.py", "--guest"],
            pack_roots=freeze.CONFINEMENT[:2], extra_files=files, output_dir=out,
            image_tag=freeze.IMAGE, auto_build=False, cpus=2, memory_mb=1024, timeout_s=120,
        )
        if not result["ok"] or "round.json" not in result["output_files"]:
            raise RuntimeError(result)
        report = json.loads((Path(out) / "round.json").read_bytes())
        if report["kernel"] != result["guest_kernel"] or any(
                pin["attestation"]["landlock_abi"] != result["landlock_abi"]
                for pin in report["pins"].values()):
            raise RuntimeError("VM runner and child disagree")
        return report


def score(column):
    """Count against the unrounded rational. No tolerance on threshold decisions."""
    if len(column) != 256:
        raise ValueError("incomplete result")
    errors = []
    for i, (value, (_, expected, _)) in enumerate(zip(column, oracle.references())):
        if type(value) is not float or not math.isfinite(value):
            raise ValueError(f"invalid measurement on vector {i}")
        error = abs(Fraction.from_float(value) - expected)
        if error > oracle.TOLERANCE or (value >= oracle.LIMIT) != (expected >= oracle.LIMIT):
            raise ValueError(f"score mismatch on vector {i}: {value} vs {expected}")
        errors.append(error)
    return {
        "crossings": sum(v >= oracle.LIMIT for v in column),
        "max_absolute_error": float(max(errors)), "worst_mask": errors.index(max(errors)),
        "max_float_reference_error": max(abs(v - float(s))
                                         for v, (_, s, _) in zip(column, oracle.references())),
        "score_sha256": freeze.digest(freeze.canonical(column)),
    }


def collect(name, rounds):
    """Collapse a column only after checking every repeat, pin and confinement mode."""
    if len(rounds) != 2 or rounds[0] != rounds[1]:
        raise ValueError(f"{name} repeat mismatch")
    report = rounds[0].copy()
    pins = report.pop("pins")
    columns = {}
    for kind in ("python", "rust", "rust_state"):
        first = pins["baseline"][kind]
        score(first)
        if pins["proposal"][kind] != first:
            raise ValueError(f"{kind} changed across revisions")
        columns[f"{name}_{kind}"] = first
    if name == "guest":
        for case in pins.values():
            if case["python"] != case["phase2"]:
                raise ValueError("direct vs Phase-2 mismatch")
        report["phase2"] = {k: v["attestation"] for k, v in pins.items()}
    report["repeats_per_pin"] = len(rounds)
    return report, columns


def csv_bytes(columns):
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(["mask", *oracle.PLANES, "floor_exact", "raw_exact", *sorted(columns)])
    for mask, (row, floor, raw) in enumerate(oracle.references()):
        writer.writerow([mask, *row, floor, raw, *(columns[k][mask] for k in sorted(columns))])
    return output.getvalue().encode("ascii")


def environment(summary):
    """Reject missing or contradictory attestation and provenance fields."""
    guest = summary["guest"]
    if guest["uid"] != 1000 or guest["interfaces"] != ["lo"] or set(guest["phase2"]) != set(freeze.PINS):
        raise ValueError("unexpected KVM report")
    for key in ("guest", "host"):
        if summary[key]["repeats_per_pin"] != 2:
            raise ValueError("missing repeat")
    for label in freeze.PINS:
        validate_phase2(guest["phase2"][label])
        expected = freeze.digest(freeze.source(label, freeze.PYTHON))
        if summary["programs"][label]["helper"] != expected:
            raise ValueError("helper provenance mismatch")


def archive():
    """Recalculate the exact domain and per-vector decisions without KVM or rustc."""
    summary = json.loads((HERE / "results.json").read_bytes())
    environment(summary)
    content = (HERE / "observed.csv").read_bytes()
    rows = list(csv.DictReader(io.StringIO(content.decode("ascii"))))
    columns = {f"{env}_{kind}": [float(row[f"{env}_{kind}"]) for row in rows]
               for env in ("host", "guest") for kind in ("python", "rust", "rust_state")}
    if (len(rows) != 256 or content != csv_bytes(columns) or
            freeze.digest(content) != summary["observed_sha256"] or
            summary["columns"] != {k: score(v) for k, v in columns.items()} or
            freeze.digest((HERE / "freeze.json").read_bytes()) != summary["freeze_sha256"]):
        raise ValueError("archive mismatch")
    return summary, columns


def run(with_guest, spec):
    summary = {"freeze_sha256": freeze.digest((HERE / "freeze.json").read_bytes())}
    with tempfile.TemporaryDirectory() as staging:
        work = Path(staging)
        summary["programs"] = prepare(work, spec)
        host = [json.loads(subprocess.check_output(
            [sys.executable, "-IBS", "stage.py"], cwd=work, timeout=90)) for _ in range(2)]
        summary["host"], columns = collect("host", host)
        if with_guest:
            rounds = [guest_round(work) for _ in range(2)]
            summary["guest"], extra = collect("guest", rounds)
            columns.update(extra)
            environment(summary)
    summary["columns"] = {k: score(v) for k, v in columns.items()}
    summary["observed_sha256"] = freeze.digest(csv_bytes(columns))
    return summary, columns


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--kvm", action="store_true", help="include two fresh KVM boots")
    mode.add_argument("--archive-only", action="store_true", help="verify archived data only")
    mode.add_argument("--record", type=Path, help="save full KVM replication to a new directory")
    args = parser.parse_args()
    spec = freeze.verify()
    if args.archive_only:
        summary, _ = archive()
    else:
        summary, columns = run(args.kvm or args.record is not None, spec)
        if args.record:
            args.record.mkdir()
            (args.record / "observed.csv").write_bytes(csv_bytes(columns))
            (args.record / "results.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
        elif (HERE / "results.json").is_file():
            _, expected = archive()
            if any(values != expected[name] for name, values in columns.items()):
                raise ValueError("new measurements differ from archive")
    print(json.dumps(summary, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
