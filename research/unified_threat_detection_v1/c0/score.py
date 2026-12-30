"""Score public transfer separately from diagnostic prefix, parser and timing checks."""

from collections import Counter
import csv
import io

from public import COORDINATES, PLANES, canonical, digest, label, public_cases

VARIANTS = ("original", "renamed", "swapped", "relayed", "combined")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def project(trace, matrix):
    """Require a documented exact semantic carrier in *both* direct contracts."""
    inventory = {(row["plane"], row["field"]): row for row in
                 csv.DictReader(io.StringIO(matrix.decode()))}
    facts = {}
    for event in trace:
        for coordinate, field in COORDINATES.items():
            row = inventory[event["plane"], field]
            if row["py_struct"] == row["rust_struct"] == "exact":
                value = event[field]
                require(value in (0, 1) and facts.get(coordinate, value) == value,
                        f"Unusable or conflicting {coordinate} witness")
                facts[coordinate] = value
    return facts


def first_missing(visible, recovered):
    status = label(visible)
    if status == "unknown" or label(recovered) != "unknown":
        return None
    return next(k for k in COORDINATES if k in visible and k not in recovered and
                (status == "positive" or visible[k] != (k != "A")))


def query_rows(trace, matrix):
    """Keep the fixed denominator. A shared byte stream has witnesses for both answers."""
    recovered = project(trace, matrix)
    actual = label(recovered)
    rows = []
    for case in public_cases():
        facts = case["visible"]["facts"]
        expected = label(facts)
        require(expected == case["expected"], "Public label changed")
        require(all(facts.get(k) == v for k, v in recovered.items()), "Fact leakage")
        rows.append({
            "id": case["id"], "mask": case["mask"], "lab": expected, "baseline": actual,
            "lab_facts": facts, "baseline_facts": recovered,
            "lab_sha256": digest(canonical(case["visible"])),
            "baseline_sha256": digest(canonical(trace)),
            "first_missing": first_missing(facts, recovered),
        })
    # Check ambiguity against the *full* transferred trace, independently of any scoring field.
    labels = {row["lab"] for row in rows}
    require({"positive", "negative"} <= labels and actual == "unknown",
            "Definite answer on an observationally mixed class")
    return rows


def counts(rows, key):
    counts = Counter(r[key] for r in rows)
    return {name: counts[name] for name in ("positive", "negative", "unknown", "invalid")}


def comparable(result):
    return {**result, "log_e": round(result["log_e"], 4)}


def compare_prefixes(trace, python, rust, public):
    require(len(trace) == len(python) == len(rust), "Incomplete prefix list")
    for index, (event, py, rs) in enumerate(zip(trace, python, rust)):
        if comparable(py["final"]) != comparable(rs["final"]):
            raise ValueError(f"Different prefix {index} for {digest(canonical(trace))}: {py} {rs}")
        if public and event["independent_physical"]:
            require(comparable(py["selector"]) == comparable(rs["entity_only"]),
                    f"Entity-only mismatch at prefix {index}")
        if not event["independent_physical"]:
            require(py["selector"] is None and py["final"]["rule"] == "mesh.echo_rejected",
                    "Relayed report received fresh credit")


def evaluate(data, results, matrix):
    py, rust = results["python"], results["rust"]
    require(results["input_sha256"] == digest(canonical(data)), "Mismatched inputs")
    require(len(py["transfer"]) == len(rust["transfer"]) == len(data["transfer"]) == len(VARIANTS),
            "Missing a transformation")
    rows = query_rows(data["transfer"][0], matrix)
    public = []
    for i, variant in enumerate(VARIANTS):
        trace = data["transfer"][i]
        require(not project(trace, matrix), "Unreviewed transfer fact")
        for outputs in (py["transfer"][i], rust["transfer"][i]):
            require(len(outputs) == len(rows) and len({canonical(r) for r in outputs}) == 1,
                    "Case-dependent output on identical transferred bytes")
        python, native = py["transfer"][i][0], rust["transfer"][i][0]
        compare_prefixes(trace, python, native, True)
        require(python[-1]["final"] == py["transfer"][0][0][-1]["final"],
                "Transformed final output changed")
        public.append({"variant": variant, "cases": len(rows), "trace": trace,
                       "python": python, "rust": native})
    unknown = sum(r["lab"] == "unknown" for r in rows)
    summary = {"expected": 12, "attempted": len(rows), "completed": len(rows),
               "lab": counts(rows, "lab"), "transferred": counts(rows, "baseline"),
               "first_missing": dict(Counter(r["first_missing"] for r in rows if r["first_missing"])),
               "lost_decisions": sum(bool(r["first_missing"]) for r in rows),
               "already_ambiguous": unknown, "unsupported_definite": 0,
               "unsupported_complete_transactions": sum(len(r["baseline_facts"]) < 4 for r in rows),
               "decisive": sum(r["baseline"] != "unknown" for r in rows),
               "prefix_comparisons": sum(len(row["trace"]) * len(rows) for row in public),
               "transformed_cases": (len(public) - 1) * len(rows),
               "ambiguous_witness_ids": {key: next(r["id"] for r in rows if r["lab"] == key
                                                  and r["mask"] == "-" and r["lab_facts"]["C"])
                                         for key in ("positive", "negative")},
               "last_level": public[0]["python"][-1]["final"]["level"],
               "last_log_e": public[0]["python"][-1]["final"]["log_e"],
               "native_card_log_e": rust["native_card"][-1]["log_e"]}
    return rows, public, summary


def diagnostics(data, results):
    py, rust = results["python"], results["rust"]
    require(data["side"].keys() == py["side"].keys() == rust["side"].keys(), "Missing side trace")
    require(data["frames"].keys() == rust["frames"].keys(), "Missing frame")
    require(data["receiver"].keys() == rust["receiver"].keys(), "Missing parser control")
    require(len(data["roles"]) == len(py["roles"]) and py["roles"] == rust["roles"], "Role mismatch")
    require(rust["bridge"] == [r["py_bridge"] for r in py["boundaries"]] == [True, True, False],
            "Bridge clock discrepancy")
    controls = rust["receiver"]
    for k, answer in controls.items():
        require((answer is None) == (k in {"unknown_plane", "absent_type", "over_limit"}),
                f"Unexpected parser control outcome: {k}")
    for plane in PLANES:
        require(controls[plane]["plane"] == plane and
                controls[plane]["hard"] == (plane == "deception"), f"Bad parser mapping for {plane}")
    require(not controls["declared_loss"]["loss"] and not controls["derived"]["physical"]
            and not controls["no_trap"]["hard"] and controls["clamped"]["e"] == 50,
            "Parser flags or clamp changed")
    require(not any(rust["frames"].values()), "New sender frame accepted. Review the matrix.")
    side, changes = [], []
    for key, trace in data["side"].items():
        python, native = py["side"][key], rust["side"][key]
        compare_prefixes(trace, python, native, False)
        for i, row in enumerate(python, 1):
            if row["selector"] and row["selector"]["level"] != row["final"]["level"]:
                changes.append(f"{key}/{i}")
        side.append({"case": key, "trace": trace, "python": python, "rust": native,
                     "frame": data["frames"].get(key), "accepted": rust["frames"].get(key)})
    extra = {"roles": dict(zip(data["roles"], py["roles"])), "boundaries": py["boundaries"],
             "rust_bridge": rust["bridge"], "native_card": rust["native_card"],
             "receiver": {k: {"frame": v, "observed": controls[k]} for k, v in data["receiver"].items()},
             "stress": results["stress"]}
    summary = {"prefix_comparisons": sum(len(v) for v in data["side"].values()), "cases": len(side),
               "selector_to_final_changes": changes, "receiver_controls": len(controls),
               "controls_parsed": sum(bool(v) for v in controls.values()),
               "frames": len(rust["frames"]), "frames_parsed": sum(bool(v) for v in rust["frames"].values()),
               "roles": len(py["roles"]), "role_differences": 0}
    return side, extra, summary
