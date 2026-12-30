"""H8 adapter for bounded, synthetic, typed observations. See PROTOCOL.md."""

from collections import deque

MINUTE = 60_000_000_000
LATENESS = 50_000_000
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
FIELDS = frozenset((
    "id", "op", "plane", "subject", "object", "event_ns", "arrival_ns",
    "phase", "fact", "value", "origin", "parents", "cue", "coverage", "deps",
))
RELAY_FIELDS = ("op", "subject", "object", "phase", "fact", "value")


class _Unknown(Exception):
    """This query is outside the supported domain or lacks a binding."""


class _Invalid(Exception):
    """The observations contradict a required invariant."""


def _identifier(value):
    return (type(value) is str and 0 < len(value) <= 64
            and value != "0" and value.isprintable())


def _integer(value, minimum):
    return type(value) is int and value >= minimum


def _vector(value, n):
    return type(value) is list and len(value) == n


def _check_event(event):
    if type(event) is not dict or event.keys() != FIELDS:
        raise _Unknown
    subject, obj, span = event["subject"], event["object"], event["coverage"]
    if not (_vector(subject, 3) and _identifier(subject[0])
            and _integer(subject[1], 1) and _integer(subject[2], 1)
            and _vector(obj, 2) and _identifier(obj[0]) and _integer(obj[1], 1)):
        raise _Unknown
    at = event["event_ns"]
    if not (_integer(at, 0) and _integer(event["arrival_ns"], at)
            and _vector(span, 2) and _integer(span[0], 0) and span[0] <= at
            and _integer(span[1], at + 1)):
        raise _Unknown
    if not (_identifier(event["id"]) and _identifier(event["op"])
            and type(event["plane"]) is str
            and PLANES.get(event["plane"]) == (event["phase"], event["fact"])
            and type(event["value"]) is bool
            and (event["cue"] is None or _identifier(event["cue"]))):
        raise _Unknown
    parents = event["parents"]
    if type(parents) is not list or not all(map(_identifier, parents)):
        raise _Unknown
    if parents:
        if event["origin"] is not None:
            raise _Unknown
    elif not _identifier(event["origin"]):
        raise _Unknown
    if type(event["deps"]) is not list:
        raise _Unknown
    for dep in event["deps"]:
        if not (_vector(dep, 2) and _identifier(dep[0])
                and dep[1] in ("sequence", "spawn", "handoff")):
            raise _Unknown


def _index(stream):
    if not (type(stream) is dict and stream.keys() == {"utc_offset_ns", "events"}
            and type(stream["utc_offset_ns"]) is int and type(stream["events"]) is list
            and 1 <= len(stream["events"]) <= 1024):
        raise _Unknown
    reports, edges = {}, set()
    for event in stream["events"]:
        _check_event(event)
        if reports.setdefault(event["id"], event) != event:
            raise _Invalid
        if len(reports) > 128:
            raise _Unknown
        for parent, kind in event["deps"]:
            edges.add((parent, kind, event["op"]))
            if len(edges) > 512:
                raise _Unknown
    return reports, edges


def _topological(parents):
    """Yield parents before their children, rejecting dangling links and cycles."""
    pending = {node: len(pred) for node, pred in parents.items()}
    children = {node: [] for node in parents}
    for child, predecessors in parents.items():
        for parent in predecessors:
            if parent not in children:
                raise _Unknown
            children[parent].append(child)
    ready = deque(node for node in pending if not pending[node])
    seen = 0
    while ready:
        node = ready.popleft()
        seen += 1
        yield node
        for child in children[node]:
            pending[child] -= 1
            if not pending[child]:
                ready.append(child)
    if seen != len(parents):
        raise _Invalid


def _reachability(reports, edges):
    incoming = {event["op"]: set() for event in reports.values()}
    for parent, _, child in edges:
        incoming[child].add(parent)
    ancestors = {}
    for child in _topological(incoming):
        ancestors[child] = incoming[child].copy()
        for parent in incoming[child]:
            ancestors[child].update(ancestors[parent])
    return sorted([p, c] for c, pred in ancestors.items() for p in pred)


def _roots(reports):
    incoming = {i: set(event["parents"]) for i, event in reports.items()}
    roots = {}
    for child in _topological(incoming):
        event = reports[child]
        if not incoming[child]:
            roots[child] = {event["origin"]}
            continue
        roots[child] = set()
        for parent in incoming[child]:
            if any(event[k] != reports[parent][k] for k in RELAY_FIELDS):
                raise _Invalid
            roots[child].update(roots[parent])
    return roots


def _node(event, roots, offset):
    node = {k: v for k, v in event.items() if k != "deps"}
    for field in ("subject", "object", "coverage"):
        node[field] = node[field].copy()
    node["parents"] = sorted(node["parents"])
    node["roots"] = sorted(roots)
    node["bin"] = (event["event_ns"] + offset) // MINUTE
    # At equality, the arrival is still available for the closing bin.
    first_close = (event["arrival_ns"] + offset - LATENESS - 1) // MINUTE
    node["ready_bin"] = max(node["bin"], first_close)
    return node


def adapt(stream):
    """Preserve typed observations, attribution and strict operation order."""
    try:
        reports, edges = _index(stream)
        reach = _reachability(reports, edges)
        roots = _roots(reports)
    except _Unknown:
        return {"status": "unknown"}
    except _Invalid:
        return {"status": "invalid"}
    nodes = [_node(reports[i], roots[i], stream["utc_offset_ns"]) for i in sorted(reports)]
    return {
        "status": "ok",
        "nodes": nodes,
        "edges": [list(edge) for edge in sorted(edges)],
        "reach": reach,
        "late": [n["id"] for n in nodes if n["ready_bin"] > n["bin"]],
    }
