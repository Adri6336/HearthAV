"""H8 public truth by construction. No production or candidate imports."""

from copy import deepcopy
from hashlib import sha256
from itertools import product

MINUTE = 60_000_000_000
GRACE = 50_000_000
PLANES = {
    "static": ("possible", "may_write"),
    "kernel": ("attempted", "open_for_write"),
    "memory": ("observed", "executable_mapping"),
    "network": ("observed", "connection"),
    "deception": ("completed", "canary_change"),
    "intent": ("intended", "write_request"),
    "immune": ("observed", "persistence_match"),
    "integrity": ("completed", "object_change"),
}
ACTIVITIES = ("single", "child", "handoff", "peer")
IDENTITIES = ("fresh", "reuse", "version", "epoch")
ARRIVALS = ("ordered", "concurrent", "reversed", "cutoff")
SUPPORT = ("direct", "relay")
DEFECTS = ("generation", "coverage", "cycle", "conflict")


def opaque(slot, name):
    """Allocate a typed handle. No ordinal or result is encoded in a record."""
    return sha256(f"hearth-c1-public-names-v1/{slot}/{name}".encode()).hexdigest()[:20]


def graph(slot, plane, activity, identity, arrival, support):
    """Build the graph first. The five operations and closure are explicit."""
    def name(role):
        return opaque(slot, role)

    phase, fact = PLANES[plane]
    offset = (7_901_137_621, -43_410_000_037, 0, 58_000_003_017)[slot % 4]
    minute = 30_000_000 + slot
    left = minute * MINUTE - offset
    right = left + MINUTE
    target = right - 100_000_000
    base = [name("epoch"), 701, left - 500_000_000]
    other = [name("epoch"), 811, left + 100_000_000]
    resource = [name("resource"), 2]
    earlier = [name("epoch"), 933, left - 2 * MINUTE]
    former = [name("prior"), 1]
    if identity == "reuse":
        earlier[1] = base[1]
    elif identity == "version":
        former[0] = resource[0]
    elif identity == "epoch":
        # Same PID and start token in another epoch. The recorded timestamp
        # precedes today's report, with no cross-epoch dependency inferred.
        earlier = [name("old-epoch"), base[1], base[2]]

    first = "spawn" if activity == "child" else "sequence"
    second = "handoff" if activity == "handoff" else "sequence"
    edges = [[name("a"), first, name("b")], [name("b"), second, name("c")]]
    reach = [[name(a), name(b)] for a, b in (("a", "b"), ("b", "c"), ("a", "c"))]
    nodes = []

    def record(op, subject, obj, event, received, value, *, relay=False):
        observation = name(op + ("-relay" if relay else "-source"))
        root = name(op + "-measurement")
        # h is in the preceding minute. All other operations are in the
        # designated minute and their deliveries meet their own deadline.
        index = minute - 1 if op == "h" else minute
        nodes.append({
            "id": observation, "op": name(op), "plane": plane, "subject": subject,
            "object": obj, "event_ns": event, "arrival_ns": received,
            "phase": phase, "fact": fact, "value": value,
            "cue": name("cue") if op in ("b", "c") else None,
            "origin": None if relay else root,
            "parents": [name(op + "-source")] if relay else [],
            "coverage": [event - 37, event + 1], "bin": index,
            "ready_bin": index, "roots": [root],
        })

    # h is a historical distractor. Operation d is independent of a→b→c.
    # Only the handoff context links two subjects via one object generation.
    old = left - 200_000_000
    record("h", earlier, former, old, old + 1, False)
    at = left + 400_000_000
    bt = left + 900_000_000
    ar = target + 12 if arrival == "reversed" else at + 1
    br = target + 11 if arrival == "reversed" else bt + 1
    cr = right + GRACE if arrival == "cutoff" else target + 3
    dt = target if arrival == "concurrent" else target - 2_000_000
    dr = cr if arrival == "concurrent" else dt + 1
    focal = other if activity in ("child", "handoff") else base
    record("a", base, [name("initial"), 1], at, ar, True)
    record("b", other if activity == "child" else base, resource, bt, br, False)
    record("d", other if activity == "peer" else base, [name("side"), 3], dt, dr, True)
    record("c", focal, resource, target, cr - int(support == "relay"), True)
    if support == "relay":
        record("c", focal, resource, target, cr, True, relay=True)
    return offset, {"status": "ok", "nodes": sorted(nodes, key=lambda n: n["id"]),
                    "edges": sorted(edges), "reach": sorted(reach), "late": []}


def project(offset, truth):
    """Drop derived fields, serialize only supplied facts and incoming edges."""
    events = []
    for node in truth["nodes"]:
        event = {k: v for k, v in node.items() if k not in ("bin", "ready_bin", "roots")}
        event["deps"] = [[a, kind] for a, kind, b in truth["edges"] if b == node["op"]]
        events.append(event)
    return {"utc_offset_ns": offset,
            "events": sorted(events, key=lambda e: (e["arrival_ns"], e["id"]))}


def paired(slot, stream, defect):
    """Change one report or add one incompatible value. b has a sole report."""
    pair = deepcopy(stream)
    reports = {e["op"]: e for e in pair["events"]}
    b = reports[opaque(slot, "b")]
    if defect == "generation":
        b["subject"] = [*b["subject"][:2], 0]
    elif defect == "coverage":
        b["coverage"] = None
    elif defect == "cycle":
        reports[opaque(slot, "a")]["deps"].append([opaque(slot, "c"), "sequence"])
    else:
        pair["events"].append(dict(b, value=True))
        pair["events"].sort(key=lambda e: (e["arrival_ns"], e["id"]))
    return pair, {"status": "unknown" if defect in ("generation", "coverage") else "invalid"}


def finite():
    """Rows contain reviewer-only keys, the public request and the answer."""
    slots = iter(sorted(range(1024), key=lambda s: opaque(s, "permutation")))
    for plane_index, plane in enumerate(PLANES):
        for a, i, t, s in product(range(4), range(4), range(4), range(2)):
            context = (plane, ACTIVITIES[a], IDENTITIES[i], ARRIVALS[t], SUPPORT[s])
            slot = next(slots)
            offset, truth = graph(slot, *context)
            stream = project(offset, truth)
            yield ("graph", *context), {"api": "adapt", "args": [stream]}, truth
            defect = DEFECTS[(plane_index + a + i + t + 2 * s) % 4]
            twin, status = paired(slot, stream, defect)
            yield ("defect", defect, *context), {"api": "adapt", "args": [twin]}, status


def boundaries():
    """Tabulated event/arrival UTC offsets from a minute boundary, in ns."""
    probes = (
        (-1, GRACE - 1, -1, -1), (-1, GRACE, -1, -1), (-1, GRACE + 1, -1, 0),
        (0, 0, 0, 0), (1, 1, 0, 0), (0, MINUTE + GRACE, 0, 0),
        (0, MINUTE + GRACE + 1, 0, 1), (-1, 2 * MINUTE + GRACE + 1, -1, 2),
    )
    for p, plane in enumerate(PLANES):
        offset, base = graph(1024 + p, plane, "single", "fresh", "ordered", "direct")
        original = next(n for n in base["nodes"] if n["op"] == opaque(1024 + p, "a"))
        # Include a negative UTC instant and a non-integral-minute mapping.
        boundary = 0 if p % 2 == 0 else 47
        shift = -5 * MINUTE + offset
        edge = boundary * MINUTE - shift
        for index, (dt, da, db, dr) in enumerate(probes):
            node = dict(original, event_ns=edge + dt, arrival_ns=edge + da,
                        bin=boundary + db, ready_bin=boundary + dr,
                        subject=[original["subject"][0], 701, 17],
                        coverage=[edge + dt, edge + dt + 1])
            truth = {"status": "ok", "nodes": [node], "edges": [], "reach": [],
                     "late": [node["id"]] if dr > db else []}
            yield ("timing", plane, index), {"api": "adapt", "args": [project(shift, truth)]}, truth
