"""Fail-closed grading of pinned CBMC reports, controls and P-B counterexamples."""

import json
from collections import Counter

from pins import sha


class Incomplete(ValueError):
    """An absent, contradictory or malformed report cannot resolve an obligation."""


def require(condition, reason):
    if not condition:
        raise Incomplete(reason)


def unique_fields(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, "duplicate JSON field")
        obj[key] = value
    return obj


def read_json(data):
    def reject(value):
        raise Incomplete(f"non-finite JSON: {value}")
    return json.loads(data, object_pairs_hook=unique_fields, parse_constant=reject)


def property_inventory(rows):
    """Only property IDs and meanings are locked. Never assume a property status."""
    pairs = sorted((r["property"], r["description"]) for r in rows)
    encoded = json.dumps(pairs, separators=(",", ":")).encode()
    return {"count": len(rows), "sha256": sha(encoded)}


def properties(report):
    require(report[0]["program"] == "CBMC 6.11.0 (cbmc-6.11.0)", "checker mismatch")
    require(all(item.get("messageType", "STATUS-MESSAGE") == "STATUS-MESSAGE"
                for item in report), "checker emitted a diagnostic")
    require(sum("cProverStatus" in item for item in report) == 1, "multiple terminal records")
    bodies = [item["result"] for item in report if "result" in item]
    require(len(bodies) == 1 and bodies[0], "expected one nonempty result")
    rows = bodies[0]
    require(len(set(r["property"] for r in rows)) == len(rows), "duplicate property ID")
    require(all(r["status"] in {"SUCCESS", "FAILURE"} for r in rows), "unfinished property")
    return rows


def observed_outputs(row, cid):
    trace = row["trace"]
    end = trace[-1]
    require(end["stepType"] == "failure" and end["property"] == row["property"]
            and end["reason"] == row["description"], "unattributed failure")
    events = [v for v in trace if v["stepType"] == "output"]
    require(len(events) == 1 and events[0]["outputID"] == cid, "wrong output event")
    values = events[0]["values"]
    require(len(values) == 4, "missing witness or twin")
    for v in values:
        require(v["type"] == "signed int" and v["width"] == 32 and
                v["binary"] == f'{int(v["data"]):032b}', "malformed CBMC signed int")
    return [int(v["data"]) for v in values]


def trace_summary(job, failed, case):
    """A mutation must give its specific alternate result and keep both twin answers."""
    scope = {"OTHER": 0, "DOWNLOADS": 1, "DOCUMENTS": 6, "STARTUP": 8}
    expect = scope.get(case["expect"], case["expect"])
    twin = scope.get(case["twin_expect"], case["twin_expect"])
    target = [twin if label in job.failures else expect for label in job.claims[:2]]
    target.extend([twin, twin])
    events = []
    for row in failed:
        values = observed_outputs(row, job.id)
        require(values == target, f"trace output mismatch in {job.id}")
        events.append({"claim": row["description"], "property": row["property"],
                       "steps": len(row["trace"])})
    return {"case": case, "clean": [expect, expect, twin, twin],
            "observed": values, "failures": events}


def grade(job, raw, errors, rc, inventory, cases):
    """Keep infrastructure failures separate from a false property on a tested input."""
    result = {"status": "INCONCLUSIVE"}
    try:
        require(not errors and type(rc) is int and rc in (0, 10), "checker failure or stderr")
        report = read_json(raw)
        rows = properties(report)
        failed = [r for r in rows if r["status"] == "FAILURE"]
        expected_end = "failure" if failed else "success"
        require((10 if failed else 0) == rc and report[-1] == {"cProverStatus": expected_end},
                "inconsistent exit or terminal status")
        explicit = [r for r in rows if r["description"] in job.claims]
        result["properties"] = [
            {"id": r["property"], "description": r["description"], "status": r["status"]}
            for r in rows if r["description"] in job.claims or r["status"] == "FAILURE"
        ]
        result["counts"] = dict(Counter(r["status"] for r in rows))
        require(Counter(r["description"] for r in explicit) == Counter(job.claims),
                "missing or duplicate assertion")
        require(property_inventory(rows) == inventory[job.id], "checker property inventory drift")
        if any(".unwind." in r["property"] or ".no-body." in r["property"] for r in failed):
            raise Incomplete("loop exhaustion or missing implementation")
        if Counter(r["description"] for r in failed) != Counter(job.failures):
            result.update(status="FAIL", reason="unexpected failing assertion set")
            return result, None
        trace = trace_summary(job, failed, cases[job.id]) if failed else None
        result["status"] = "PASS"
        return result, trace
    except (ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
        result["reason"] = str(exc)
        return result, None
