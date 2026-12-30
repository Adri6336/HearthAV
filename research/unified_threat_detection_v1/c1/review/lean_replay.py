"""Independent Lean 4.37 replay of pinned C1 model proofs in clean directories."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[4]
MODEL = "07454101f5d5551c5a41e11c09025e1ab67641d2"
CANDIDATE = "74eb945a144e144341edc907df2650c431f8c791"
BASE = "research/unified_threat_detection_v1/c1/proofs"
PINS = {
    "C1/Model.lean": "a05abc37dae560d00d9a60f3000da4351979afb9fc7b3b17746253e8f2b336fc",
    "C1/Statements.lean": "31b9474b9b5e81b20046cc0eb9aebc25ac6e7d4be694c040e0ef0553f041fea6",
    "contract.json": "70215d8eba25cd89949409a0887b31b5e58e012b7940137bf956764b095c00bd",
    "C1/H8.lean": "4876c5f95d83f30b6d84b68701effc4b474751efd94f931ceaf39d797073deb2",
    "C1/H9.lean": "c98b626ec11683372531a27af14bb97d53ed281ebc78bc5bb7512af29d28d3a1",
}
TOOL_PIN = "777d421f5471de45674c32a4680d2734b6ef8a8e11ca99c119c48c44dfd05f5f"
PREFIX = Path.home() / ".elan/toolchains/leanprover--lean4---v4.37.0"
QUOT = {"type": "Quot", "ctor": "Quot.mk", "lift": "Quot.lift", "ind": "Quot.ind"}


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def tools():
    data = (ROOT / "HearthAV/tools/proof_gate/h1.json").read_bytes()
    require(sha256(data).hexdigest() == TOOL_PIN, "toolchain registry changed")
    lock = json.loads(data)
    for path, checksum in lock["toolchain"].items():
        require(sha256((PREFIX / path).read_bytes()).hexdigest() == checksum, path)
    return lock["lean_commit"]


def snapshot(directory):
    """Read only individually reviewed sources. No caller-supplied proof input."""
    (directory / "C1").mkdir()
    for path, expected in PINS.items():
        revision = CANDIDATE if path in ("C1/H8.lean", "C1/H9.lean") else MODEL
        data = subprocess.check_output(["git", "show", f"{revision}:{BASE}/{path}"],
                                       cwd=ROOT, timeout=15)
        require(sha256(data).hexdigest() == expected, path)
        (directory / path).write_bytes(data)
    return json.loads((directory / "contract.json").read_bytes())


def run(directory, binary, *args):
    env = {"HOME": str(directory), "PATH": f"{PREFIX}/bin:/usr/bin:/bin",
           "LEAN_PATH": str(directory), "LC_ALL": "C.UTF-8"}
    proc = subprocess.run([str(PREFIX / "bin" / binary), *args], cwd=directory,
                          env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    require(proc.returncode == 0 and not proc.stderr, (binary, proc.returncode,
                                                       proc.stderr[:512], proc.stdout[:512]))
    return proc.stdout


def proposition(name):
    stem, theorem = name.rsplit(".", 1)
    return stem + "." + theorem[0].upper() + theorem[1:]


def compile_targets(directory, config):
    targets = config["theorem_names"]
    require(len(set(targets)) == len(targets) == 14, "expected 14 names")
    checks = ["import C1.H8", "import C1.H9"]
    for name in targets:
        checks.extend([f"example : {proposition(name)} := {name}", f"#print axioms {name}"])
    (directory / "Check.lean").write_text("\n".join(checks) + "\n", encoding="utf-8")
    for name in ("C1/Model", "C1/Statements", "C1/H8", "C1/H9", "Check"):
        out = run(directory, "lean", "-DwarningAsError=true", "-o", name + ".olean", name + ".lean")
        if name != "Check":
            require(not out, "unexpected compiler output")
    closure = {}
    for name, record in zip(targets, out.decode().splitlines(), strict=True):
        if record == f"'{name}' does not depend on any axioms":
            closure[name] = []
            continue
        match = re.fullmatch(r"'([^']+)' depends on axioms: \[([^\]]+)\]", record)
        require(match and match.group(1) == name, "unrecognized axiom report")
        axioms = sorted(match.group(2).split(", "))
        require(set(axioms) <= set(config["permitted_axioms"]), "unexpected axiom")
        closure[name] = axioms
    return closure


def inventory(data, commit, bindings, closure):
    """Decode the actual theorem expression references before counting a replay."""
    require(data.endswith(b"\n"), "truncated export")
    rows = iter(map(json.loads, data.splitlines()))
    meta = next(rows)["meta"]
    require(meta["lean"]["githash"] == commit and meta["format"]["version"] == "3.1.0",
            "incorrect exporter")
    names, expr, definitions, axioms, quotient = {0: ""}, {}, set(), set(), {}
    counts, found = Counter(), {}
    for row in rows:
        if "in" in row:
            piece = row.get("str", row.get("num"))
            name = str(piece.get("str", piece.get("i")))
            require(row["in"] not in names, "repeated name index")
            names[row["in"]] = (names[piece["pre"]] + "." + name).lstrip(".")
        elif "ie" in row:
            require(row["ie"] not in expr, "repeated expression index")
            expr[row["ie"]] = row.get("const")
        elif "il" in row:
            continue
        else:
            tag, = row
            require(tag in ("thm", "def", "axiom", "inductive", "quot"), "unknown declaration")
            counts[tag] += 1
            decl = row[tag]
            if tag == "inductive":
                continue
            name = names[decl["name"]]
            if tag == "quot":
                quotient[decl["kind"]] = name
            elif tag == "axiom":
                require(decl["isUnsafe"] is False, "unsafe axiom")
                axioms.add(name)
            elif tag == "def":
                require(decl["safety"] == "safe", "unexpected non-safe definition")
                definitions.add(name)
            elif tag == "thm" and name in bindings:
                const = expr[decl["type"]]
                require(const and const["us"] == [] and decl["levelParams"] == []
                        and decl["value"] in expr and name not in found, "unbound theorem")
                actual = names[const["name"]]
                require(actual == proposition(name) and actual in definitions, "wrong theorem type")
                found[name] = actual
    require(set(found) == set(bindings), "missing theorem")
    require(quotient == QUOT and counts["quot"] == 4, "incomplete quotient")
    used = {a for name in bindings for a in closure[name]}
    require(axioms == used and len(axioms) == counts["axiom"], "unexpected export axioms")
    # For this tool version a complete quotient bundle contributes one item.
    size = counts["def"] + counts["thm"] + counts["inductive"] + counts["axiom"] + 1
    return {"sha256": sha256(data).hexdigest(), "declarations": size, "groups": counts,
            "axioms": sorted(axioms), "types": found}


def replay(lean_commit):
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        config = snapshot(directory)
        closure = compile_targets(directory, config)
        targets = config["theorem_names"]
        result = {"axioms": closure, "exports": {}}
        for tag, selected in (("H8", targets[:8]), ("H9", targets[8:]),
                              ("both", targets), ("missing-last", targets[:-1])):
            data = run(directory, "leanexport", "Check", "--", *QUOT.values(), *selected)
            evidence = inventory(data, lean_commit, selected, closure)
            (directory / "proof.ndjson").write_bytes(data)
            received = run(directory, "lean4lean", "--import", "proof.ndjson").decode()
            require(received == f"checked {evidence['declarations']} declarations\n",
                    "standalone replay count mismatch")
            evidence["importer"] = received.strip()
            if tag == "missing-last":
                try:
                    inventory(data, lean_commit, targets, closure)
                except ValueError as error:
                    require(str(error) == "missing theorem", "unexpected negative control")
                    evidence["full_claim"] = "rejected as missing theorem"
                else:
                    raise ValueError("subset accepted as a full replay")
            result["exports"][tag] = evidence
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    commit = tools()
    first = replay(commit)
    require(replay(commit) == first, "fresh replay divergence")
    first.update(model=MODEL, candidate=CANDIDATE, source_pins=PINS, lean_commit=commit,
                 tool_registry=TOOL_PIN, identical_replays=2)
    with args.output.open("x", encoding="utf-8") as out:
        json.dump(first, out, sort_keys=True, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
