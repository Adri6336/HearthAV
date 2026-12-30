"""Author-side synthetic regressions. Independent public scoring is separate."""

from copy import deepcopy
import unittest

import h8


def event(i, **updates):
    fields = {
        "id": i, "op": i, "plane": "static", "phase": "possible", "fact": "may_write",
        "subject": ["boot", 1, 2], "object": ["f", 3], "event_ns": 10,
        "arrival_ns": 10, "value": True, "origin": i, "parents": [], "cue": None,
        "coverage": [0, 100], "deps": [],
    }
    return fields | updates


def graph(*events, offset=0):
    return h8.adapt({"utc_offset_ns": offset, "events": list(events)})


class GraphTests(unittest.TestCase):
    def test_independent_activities_share_clocks_origin_and_cue(self):
        a, b = event("a", origin="z", cue="c"), event("b", origin="z", cue="c")
        self.assertEqual(graph(a, b), graph(b, a, b))
        result = graph(b, a)
        self.assertEqual(result["edges"], [])
        self.assertEqual(result["reach"], [])
        expected = [{**e, "bin": 0, "ready_bin": 0, "roots": ["z"]} for e in (a, b)]
        for e in expected:
            e.pop("deps")
        self.assertEqual(result["nodes"], expected)

    def test_preserve_each_fact_type_and_no_upgrading(self):
        for plane, (phase, fact) in h8.PLANES.items():
            with self.subTest(plane=plane):
                e = event("obs", plane=plane, phase=phase, fact=fact, value=False)
                node = graph(e)["nodes"][0]
                self.assertEqual((node["phase"], node["fact"], node["value"]), (phase, fact, False))
        self.assertEqual(graph(event("a", phase="completed")), {"status": "unknown"})

    def test_generations_survive_and_reach_is_exact(self):
        a = event("a", arrival_ns=80)
        b = event("b", subject=["boot", 1, 3], deps=[["a", "spawn"]])
        c = event("c", object=["f", 4], deps=[["b", "handoff"], ["b", "sequence"]] * 2)
        d = event("d", subject=["boot2", 1, 2])
        result = graph(d, c, a, b)
        self.assertEqual(result["reach"], [["a", "b"], ["a", "c"], ["b", "c"]])
        self.assertEqual(result["edges"], [["a", "spawn", "b"], ["b", "handoff", "c"],
                                            ["b", "sequence", "c"]])
        self.assertEqual([n["subject"] for n in result["nodes"]], [e["subject"] for e in (a, b, c, d)])
        self.assertEqual(result["nodes"][2]["object"], ["f", 4])

    def test_attribution_is_independent_of_operation_order(self):
        a, b = event("a", op="s"), event("b", op="s")
        c = event("c", op="s", origin=None, parents=["b", "a"])
        d = event("d", op="s", origin=None, parents=["a", "c"])
        result = graph(d, b, c, a)
        self.assertEqual(result["reach"], [])
        self.assertEqual(result["nodes"][2]["parents"], ["a", "b"])
        self.assertEqual(result["nodes"][3]["roots"], ["a", "b"])
        self.assertEqual(graph(a, b, c, d | {"value": False}), {"status": "invalid"})
        self.assertEqual(graph(a, b, c, d | {"object": ["f", 4]}), {"status": "invalid"})

    def test_missing_binding_and_out_of_scope(self):
        for key, value in (
            ("subject", None), ("subject", ["0", 2, 3]), ("subject", ["boot", 1, 0]),
            ("subject", ["boot", True, 3]), ("object", ["f", 0]), ("object", ["", 1]),
            ("coverage", [0, 10]), ("coverage", None), ("value", 1), ("id", "a" * 65),
            ("event_ns", 11), ("origin", None), ("parents", ["q"]), ("plane", []),
            ("deps", [["absent", "handoff"]]), ("deps", [["a", "unsupported"]]),
        ):
            with self.subTest(field=key, value=value):
                self.assertEqual(graph(event("e", **{key: value})), {"status": "unknown"})
        for key in event("e"):
            e = event("e")
            del e[key]
            self.assertEqual(graph(e), {"status": "unknown"})
        self.assertEqual(graph(event("a", origin=None, parents=["b"])), {"status": "unknown"})
        self.assertEqual(graph(event("e"), offset=True), {"status": "unknown"})

    def test_invalid_cycles_and_conflicts_persist_on_extension(self):
        for prefix in (
            [event("a", deps=[["a", "sequence"]])],
            [event("a", deps=[["b", "spawn"]]), event("b", deps=[["a", "sequence"]])],
            [event("a"), event("a", value=False)],
            [event("a", op="s", origin=None, parents=["b"]),
             event("b", op="s", origin=None, parents=["a"])],
        ):
            self.assertEqual(graph(*prefix), {"status": "invalid"})
            self.assertEqual(graph(*prefix, event("extra")), {"status": "invalid"})

    def test_size_limits(self):
        self.assertEqual(graph(), {"status": "unknown"})
        self.assertEqual(graph(*[event("e")] * 1024)["status"], "ok")
        self.assertEqual(graph(*[event("e")] * 1025), {"status": "unknown"})
        reports = [event(str(i + 1)) for i in range(128)]
        self.assertEqual(len(graph(*reports)["nodes"]), 128)
        self.assertEqual(graph(*reports, event("extra")), {"status": "unknown"})
        for row in reports[32:48]:
            row["deps"] = [[r["op"], "sequence"] for r in reports[:32]]
        self.assertEqual(len(graph(*reports)["edges"]), 512)
        reports[48]["deps"] = [["1", "sequence"]]
        self.assertEqual(graph(*reports), {"status": "unknown"})


class TimeTests(unittest.TestCase):
    def test_cutoff_is_inclusive_and_offsets_signed(self):
        m, late = 60_000_000_000, 50_000_000
        for offset in (0, 100, -100, -m - 1):
            event_bin = (10 + offset) // m
            cutoff = (event_bin + 1) * m + late - offset
            for shift, delay in ((-1, 0), (0, 0), (1, 1), (m + 1, 2)):
                result = graph(event("e", arrival_ns=cutoff + shift), offset=offset)
                self.assertEqual(result["late"], ["e"] if delay else [])
                self.assertEqual(result["nodes"][0]["ready_bin"], event_bin + delay)
        for shift, target in ((-1, 0), (0, 1), (1, 1)):
            e = event("e", event_ns=m + shift, arrival_ns=m + shift, coverage=[0, m + 2])
            self.assertEqual(graph(e)["nodes"][0]["bin"], target)

    def test_next_transition_reevaluates_without_rewriting(self):
        events = [event("a"), event("b", arrival_ns=60_050_000_001, deps=[["a", "sequence"]])]
        def at_close(cutoff):
            return graph(*(e for e in events if e["arrival_ns"] <= cutoff))
        first = at_close(60_050_000_000)
        frozen = deepcopy(first)
        second = at_close(120_050_000_000)
        self.assertEqual(first["reach"], [])
        self.assertEqual(second["late"], ["b"])
        self.assertEqual(second["reach"], [["a", "b"]])
        events[0]["subject"][0] = "changed"
        second["nodes"][0]["object"][0] = "changed"
        self.assertEqual(first, frozen)
        self.assertEqual(events[0]["object"][0], "f")
