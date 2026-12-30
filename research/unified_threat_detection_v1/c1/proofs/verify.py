#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Check the reviewed C1 sources only, with the pinned HearthProof host tools.

This standalone research driver accepts no external proof input. It uses
the H1 tool, report and process checks without changing the H1 contract.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
C0 = "46fcaa8e293a316e6cc27fdb9e04b4a8e4c2beb2"
SPEC = "07454101f5d5551c5a41e11c09025e1ab67641d2"
PROOFS = "74eb945a144e144341edc907df2650c431f8c791"
TOOL_HASH = "63f506ed52d0576452f9a5e55726a380b77e0280e6b725d65604adbd7af1ee94"
LAKE = b'''name = "hearthproof"
version = "0.1.0"
defaultTargets = ["C1"]

[[lean_lib]]
name = "C1"
roots = ["C1"]
'''


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, revision):
    """Copy bytes only from an immutable Git revision in the study history."""
    rel = path.relative_to(ROOT).as_posix()
    command = ["git", "-C", str(ROOT)]
    subprocess.run(command + ["merge-base", "--is-ancestor", revision, "HEAD"], check=True)
    content = subprocess.check_output(command + ["show", f"{revision}:{rel}"])
    require(not path.is_symlink() and path.read_bytes() == content, f"changed input {rel}")
    return content


def host_tools():
    path = ROOT / "HearthAV/tools/hearthproof.py"
    require(sha(pinned(path, C0)) == TOOL_HASH, "wrong process and comparator checker")
    sys.path.insert(0, str(path.parent))
    import hearthproof as hp
    raw = pinned(path.parent / "proof_gate/h1.json", C0)
    require(sha(raw) == hp.LOCK_SHA256, "wrong toolchain lock")
    return hp, hp.strict_json(raw)


def claim(name):
    namespace, _, short = name.rpartition(".")
    return namespace + "." + short[0].upper() + short[1:]


def sources(hp, lock):
    """Use a new project for every run. The two solution modules import only Statements."""
    files = {}
    for name in ("lean-toolchain", "lake-manifest.json"):
        data = pinned(ROOT / "HearthAV/proofs" / name, C0)
        require(sha(data) == lock["package"][name], name)
        files[name] = data
    for name in ("C1/Model.lean", "C1/Statements.lean", "contract.json"):
        files[name] = pinned(HERE / name, SPEC)
    for name in ("C1/H8.lean", "C1/H9.lean"):
        files[name] = pinned(HERE / name, PROOFS)
    cfg = hp.strict_json(files["contract.json"])
    targets = cfg["theorem_names"]
    require(len(targets) == len(set(targets)) == 14, "wrong goal count")
    require(cfg["permitted_axioms"] == ["propext", "Classical.choice", "Quot.sound"],
            "wrong axiom budget")
    # Only the disposable reference side needs comparator placeholders.
    stub = "import C1.Statements\n" + "".join(
        f"theorem {name} : {claim(name)} := by sorry\n" for name in targets)
    files["C1/Challenge.lean"] = stub.encode()
    files["C1/Solution.lean"] = b"import C1.H8\nimport C1.H9\n"
    files["lakefile.toml"] = LAKE
    return files, cfg


def inventory(hp, data, cfg, commit, count):
    """Check which proposition each concrete, universe-free proof actually exports."""
    require(data.endswith(b"\n"), "partial export")
    names, expressions = {0: ""}, {}
    declarations, goals, axioms, quotients = 0, {}, [], []
    expected = {name: claim(name) for name in cfg["theorem_names"]}
    for n, line in enumerate(data.splitlines()):
        row = hp.strict_json(line)
        if n == 0:
            meta = row["meta"]
            require(meta["lean"]["githash"] == commit and
                    meta["format"]["version"] == "3.1.0", "wrong exporter")
        elif "in" in row:
            index = row["in"]
            require(type(index) is int and index not in names, "bad name index")
            name = None
            if "str" in row:
                segment = row["str"]
                parent = names[segment["pre"]]
                if parent is not None and "." not in segment["str"]:
                    name = (parent + "." if parent else "") + segment["str"]
            names[index] = name
        elif "ie" in row:
            index = row["ie"]
            require(type(index) is int and index not in expressions, "bad term index")
            expressions[index] = row.get("const")
        elif "axiom" in row:
            axiom = row["axiom"]
            require(axiom["isUnsafe"] is False, "unsafe axiom")
            axioms.append(names[axiom["name"]])
        elif "quot" in row:
            q = row["quot"]
            quotients.append((q["kind"], names[q["name"]]))
        elif "opaque" in row:
            # The H2 arithmetic proof pulls in String.Internal.append. Its
            # body is exported and checked as a declaration, never an axiom.
            item = row["opaque"]
            require(set(row) == {"opaque"} and item["isUnsafe"] is False and
                    names[item["name"]] not in expected and
                    all(type(item.get(field)) is int and item[field] in expressions
                        for field in ("type", "value")), "incomplete or unsafe opaque definition")
            declarations += 1
        elif row.keys() & {"def", "inductive", "thm"}:
            declarations += 1
            if "thm" not in row:
                continue
            thm = row["thm"]
            name = names[thm["name"]]
            if name not in expected:
                continue
            prop = expressions[thm["type"]]
            require(name not in goals and thm["levelParams"] == [] and
                    type(thm["value"]) is int and thm["value"] in expressions and
                    prop is not None and prop["us"] == [], "wrong or incomplete goal")
            goals[name] = names[prop["name"]]
        elif "il" not in row:
            raise ValueError("unrecognized export record")
    require(goals == expected, "missing, renamed or mistyped theorem")
    require(len(axioms) == len(set(axioms)) and set(axioms) == set(cfg["permitted_axioms"]),
            "invalid axiom inventory")
    require(quotients == [("type", "Quot"), ("ctor", "Quot.mk"), ("lift", "Quot.lift"),
                          ("ind", "Quot.ind")], "incomplete quotient primitives")
    # lean4lean counts one quotient bundle and every explicit axiom. Forcing
    # the three permitted axioms does not imply all three are dependencies.
    require(declarations + len(axioms) + 1 == count, "inconsistent declaration counts")
    return goals


def check(project, hp, files, cfg, lock, prefix, receipt):
    """Return an acceptance record only after complete, matching kernel runs."""
    hp.verify_tools(prefix, lock)
    project.mkdir()
    for name, content in files.items():
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    cmd = [str(prefix / "bin/lake"), "comparator", "--paranoid", "--config", "contract.json", "--json"]
    rc, result = hp.run_limited(cmd, project, prefix)
    hp.validate_report(rc, result, cfg, receipt)
    targets = hp.BUILTINS + cfg["theorem_names"] + cfg["permitted_axioms"] + hp.PRIMITIVES
    cmd = hp.isolate(project, prefix, "/usr/bin/env",
                     "LEAN_PATH=/input/.lake/build/lib/lean:/lean/lib/lean",
                     "/lean/bin/leanexport", cfg["solution_module"], "--", *targets)
    rc, data = hp.run_limited(cmd, project, prefix, max_stdout=8 * 1024 * 1024)
    require(rc == 0, "second export failed")
    count = receipt["lean4lean_declarations"]
    receipt["claims"] = inventory(hp, data, cfg, lock["lean_commit"], count)
    replay = project.parent / "replay"
    replay.mkdir()
    (replay / "solution.ndjson").write_bytes(data)
    cmd = hp.isolate(replay, prefix, "/lean/bin/lean4lean", "--import", "solution.ndjson")
    rc, output = hp.run_limited(cmd, replay, prefix)
    require(rc == 0 and output == f"checked {count} declarations\n".encode(), "incomplete replay")
    receipt.update(export_bytes=len(data), export_sha256=sha(data),
                   standalone_replay="success", verdict="accepted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", type=Path, help="trusted Linux x86-64 Lean 4.37.0 directory")
    args = parser.parse_args()
    hp, lock = host_tools()
    files, cfg = sources(hp, lock)
    receipt = dict(schema="utd.c1.proofs.v1", claims_revision=SPEC, proofs_revision=PROOFS,
                   host_tool_sha256=TOOL_HASH, driver_sha256=sha(Path(__file__).read_bytes()),
                   lean_commit=lock["lean_commit"], permitted_axioms=cfg["permitted_axioms"],
                   sha256={key: sha(val) for key, val in files.items()})
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="utd-proofs-") as tmp:
        check(Path(tmp) / "project", hp, files, cfg, lock,
              (args.toolchain or hp.DEFAULT_LEAN).resolve(strict=True), receipt)
    print(json.dumps(receipt, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
