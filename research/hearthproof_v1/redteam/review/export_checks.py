"""Check the fixed H1 inventory and importer on one pinned reviewer export and partial copies."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

# Use only the adjacent reviewer module in a trusted checkout.
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import replay
import report_checks as checks


PROBE_PIN = "86e9a898ee06b35592fb797399c6fec8d35a3331383fa0e83478147e6da0d4bf"


def rebuild_export(archive, gate, config, prefix, expected):
    """Rebuild the pinned trusted reference and export the reviewed declarations."""
    with tempfile.TemporaryDirectory(dir="/tmp") as root:
        base = Path(root)
        files = replay.frozen(archive, base / "trusted", replay.BOUND_GATE)
        project = base / "project"
        replay.materialize(project, files)
        cmd = [str(prefix / "bin/lake"), "comparator", "--paranoid", "--config", "comparator/H1.json", "--json"]
        code, report = gate.run_limited(cmd, project, prefix)
        gate.validate_report(code, report, config, {})
        targets = gate.BUILTINS + config["theorem_names"] + config["permitted_axioms"] + gate.PRIMITIVES
        cmd = gate.isolate(project, prefix, "/usr/bin/env", "LEAN_PATH=/input/.lake/build/lib/lean:/lean/lib/lean",
                           "/lean/bin/leanexport", config["solution_module"], "--", *targets)
        code, output = gate.run_limited(cmd, project, prefix, max_stdout=4 * 1024 * 1024)
        if code or gate.digest(output) != expected:
            raise ValueError("independent reference export differs from freeze")
        return output


def variants(raw, plan):
    """Return complete bytes, closed prefixes and single-field omissions in schedule order."""
    lines = raw.splitlines(keepends=True)
    if len(lines) != plan["records"]:
        raise ValueError("unexpected export length")
    yield "reference", raw
    for trial in plan["prefixes"]:
        yield trial["id"], b"".join(lines[:trial["keep_lines"]])
    for trial in plan["field_omissions"]:
        index = trial["zero_based_row"]
        row = json.loads(lines[index])
        del row[trial["key"]][trial["field"]]
        replacement = json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
        yield trial["id"], b"".join(lines[:index] + [replacement] + lines[index + 1:])


def import_count(gate, prefix, data):
    """Measure the isolated raw checker even where the gate would stop at inventory."""
    with tempfile.TemporaryDirectory(dir="/tmp") as root:
        folder = Path(root)
        (folder / "h1.ndjson").write_bytes(data)
        command = gate.isolate(folder, prefix, "/lean/bin/lean4lean", "--import", "h1.ndjson")
        limits = ["/usr/bin/prlimit", "--core=0:0", "--cpu=60:60", "--fsize=16777216:16777216", "--"]
        proc = subprocess.run(limits + command, stdin=subprocess.DEVNULL, capture_output=True,
                              cwd=folder, timeout=90, env={"PATH": "/usr/bin:/bin", "HOME": root})
    if b"bwrap:" in proc.stderr or proc.returncode < 0:
        raise RuntimeError("independent importer unavailable")
    match = re.fullmatch(rb"checked ([1-9][0-9]*) declarations\n", proc.stdout)
    success = proc.returncode == 0 and not proc.stderr and match is not None
    return {"code": proc.returncode, "checked": int(match[1]) if success else None,
            "diagnostic_sha256": gate.digest(proc.stdout + proc.stderr)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("export", nargs="?", type=Path, help="optional exact frozen export for offline use")
    args = parser.parse_args()
    os.umask(0o077)
    gate = checks.verifier(args.archive, checks.GATES["683e7873"])
    plan = json.loads(checks.pinned(HERE / "export-probes.json", PROBE_PIN))
    av = args.archive / "HearthAV"
    lock = json.loads(checks.pinned(av / "tools/proof_gate/h1.json", replay.LOCK))
    config = json.loads(checks.pinned(av / "proofs/comparator/H1.json", checks.CONTRACT))
    prefix = gate.DEFAULT_LEAN.resolve(strict=True)
    gate.verify_tools(prefix, lock)
    if args.export:
        raw = checks.pinned(args.export, plan["sha256"], limit=4 * 1024 * 1024)
    else:
        raw = rebuild_export(args.archive, gate, config, prefix, plan["sha256"])
    expected = plan["reference_declarations"]
    receipt = {"theorems": config["theorem_names"], "permitted_axioms": config["permitted_axioms"],
               "lean_commit": lock["lean_commit"], "lean4lean_declarations": expected}
    ok = True
    for label, data in variants(raw, plan):
        try:
            gate.inspect_export(data, receipt)
            inventory = True
        except (gate.Unavailable, TypeError, ValueError, KeyError, AttributeError):
            inventory = False
        standalone = import_count(gate, prefix, data)
        accepted = inventory and standalone["checked"] == expected
        ok &= accepted == (label == "reference")
        print(json.dumps({"id": label, "input_sha256": gate.digest(data), "inventory": inventory,
                          "raw_import": standalone, "both_pass": accepted}, sort_keys=True), flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
