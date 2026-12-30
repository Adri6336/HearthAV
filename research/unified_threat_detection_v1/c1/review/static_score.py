"""Independent common-subset check on inert static analyzer reports only."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from challenge import frozen, line

FIELDS = {"index", "source_sha256", "program_sha256", "shell", "acg_predicates", "acg_public"}
BASELINES = ("shell", "acg_predicates")


def source_digest(program):
    """Serialize the registration's lowering via a stack. Never run the syntax."""
    stack = [("", "", program)]
    leaves = {"skip": "pass", "read": 'Path("fixture.invalid").read_bytes()',
              "write": 'Path("fixture.invalid").write_bytes(b"")', "else": "else:"}
    result = sha256()
    while stack:
        pad, name, node = stack.pop()
        if isinstance(node, str):
            statement = leaves[node]
        else:
            tag, left, right = node
            body = pad + ("    " if tag == "branch" else "")
            stack.append((body, name + "R", right))
            if tag == "branch":
                stack.append((pad, name, "else"))
            stack.append((body, name + "L", left))
            if tag == "seq":
                continue
            statement = "if choice_root" + name + ":"
        result.update((pad + statement + "\n").encode("ascii"))
    return result.hexdigest()


def compare(rows, data, commitment):
    if sha256(data).hexdigest() != commitment:
        raise ValueError("static report commitment mismatch")
    subset = [(i, task["args"][0], expected) for i, (key, task, expected) in enumerate(rows)
              if key[0] == "may"]
    counts = {name: Counter() for name in BASELINES}
    witnesses = {}
    records = data.splitlines(keepends=True)
    for (index, program, truth), raw in zip(subset, records, strict=True):
        record = json.loads(raw)
        if line(record) != raw or set(record) != FIELDS:
            raise ValueError(f"noncanonical static report at request {index}")
        if (type(record["index"]) is not int or record["index"] != index or
                record["source_sha256"] != source_digest(program) or
                record["program_sha256"] != sha256(line(program)).hexdigest()):
            raise ValueError(f"program or lowering mismatch at request {index}")
        for name in BASELINES:
            actual = record[name]
            if (not isinstance(actual, list) or any(x not in ("read", "write") for x in actual)
                    or actual != sorted(set(actual))):
                raise ValueError(f"unsupported comparator shape for {name} at {index}")
            counts[name]["exact"] += int(actual == truth)
            counts[name]["missing"] += int(bool(set(truth) - set(actual)))
            counts[name]["extra"] += int(bool(set(actual) - set(truth)))
            if actual != truth:
                witnesses.setdefault(name, {"index": index, "program": program,
                                            "expected": truth, "received": actual})
    return {"sha256": commitment, "bound_rows": len(records), "comparisons": counts,
            "acg_public": "unsupported general effect-set query",
            "first_discrepancy_per_comparator": witnesses}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--static", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = compare(frozen(), args.static.read_bytes(), args.sha256)
    with args.output.open("x", encoding="utf-8") as out:
        json.dump(result, out, sort_keys=True, indent=2, allow_nan=False)
        out.write("\n")


if __name__ == "__main__":
    main()
