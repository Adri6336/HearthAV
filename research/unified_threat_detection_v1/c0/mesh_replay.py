"""Instrument the Python selector without changing its return value or dispatching cues."""

from hearth_mesh import HearthMeshEngine
from hearth_mesh_rules import MeshObservation, classify_verified_benign_role

from inputs import boundaries


class TraceMesh(HearthMeshEngine):
    selected = None

    def _select_response(self, ent, log_e, active_planes):
        level, rule = super()._select_response(ent, log_e, active_planes)
        self.selected = {"level": level, "rule": rule, "log_e": log_e}
        return level, rule


def replay(trace):
    engine = TraceMesh(mode="adaptive", power="ac")
    results = []
    for event in trace:
        engine.selected = None
        verdict = engine.ingest(MeshObservation(**event))
        results.append({
            "selector": engine.selected,
            "final": {"level": verdict.response_level, "rule": verdict.rule_id,
                      "log_e": verdict.log_e_total, "planes": sorted(verdict.active_planes),
                      "tactics": verdict.tactic_count, "frozen": verdict.learning_frozen,
                      "skipped": verdict.skipped_fastpath,
                      "cues": [cue.cue_kind for cue in verdict.cues]},
        })
    return results


def direct(payload):
    return {"transfer": [[replay(trace) for _ in range(12)] for trace in payload["transfer"]],
            "side": {key: replay(trace) for key, trace in payload["side"].items()},
            "roles": [classify_verified_benign_role(path) for path in payload["roles"]],
            "boundaries": boundaries()}
