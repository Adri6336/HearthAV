"""Construct inert Python observations, wire bytes and separately marked controls."""

from contextlib import nullcontext
from dataclasses import asdict, replace
from types import SimpleNamespace
from unittest.mock import patch

import hearth_mesh_bridge as bridge
import hearth_mesh_rules as rules

from public import CUTOFF, PLANES, SECOND, canonical, context

VARIANTS = {"original": {}, "renamed": {"rename": True}, "swapped": {"swap": True},
            "relayed": {"relay": True}, "combined": {"rename": True, "swap": True, "relay": True}}
ALERTS = {
    "static": "fusion.yara", "kernel": "sensor.persistence_write",
    "memory": "sensor.memory_execution", "network": "wall.inbound.notice",
    "deception": "deception.canary_mutation", "immune": "immune.persist",
    "integrity": "coverage.cross_view",
}
TARGET = {"pid": 101, "start_ns": 11 * SECOND, "lineage_id": 33, "ts_ns": 61 * SECOND}


def alert(rule, independent_physical=True, **fields):
    obs = bridge.observation_from_alert(rule, "", **fields, read_proc_exe_fn=lambda _: "")
    if obs is None:
        raise ValueError(f"Unsupported discovery alert {rule}")
    return replace(obs, independent_physical=independent_physical)


def packet(obs):
    """Capture the actual serializer bytes using a memory-only socket stand-in."""
    captured = []

    def send(frame, _flags):
        captured.append(frame)
        return len(frame)

    sink = SimpleNamespace(setblocking=lambda _: None, connect=lambda _: None, send=send,
                           recv=lambda _: b"ok")
    socket = SimpleNamespace(AF_UNIX=1, SOCK_SEQPACKET=5, socket=lambda *_: nullcontext(sink))
    ready = SimpleNamespace(select=lambda *_: ([sink], [], []))
    path = SimpleNamespace(exists=lambda: True)
    with patch.object(bridge, "socket", socket), patch.object(bridge, "select", ready), \
            patch.object(bridge, "Path", lambda _: path):
        if not bridge.send_mesh_obs_ipc(obs, uid=1000, sock_path="memory", verify_owner=False):
            raise ValueError("Sender rejected the inert fixture")
    frame, = captured
    return frame.decode("ascii")


def intent(tier=3, domains=()):
    captured = []
    with patch.object(bridge, "send_mesh_obs_ipc", lambda obs, **_: captured.append(obs) is None):
        bridge.emit_hearthshell_intent(
            {"tier_num": tier, "extracted_iocs": {"domains": list(domains)}},
            ts_ns=TARGET["ts_ns"])
    return captured


def plane_inputs():
    by_plane = {plane: alert(rule, **TARGET) for plane, rule in ALERTS.items()}
    by_plane["intent"], = intent(domains=("observer.invalid",))
    return [by_plane[p] for p in PLANES]


def diagnostic_pairs(planes):
    static, kernel, _, _, _, _, _, _ = planes
    # Controls are one-variable comparisons unless explicitly a sequence.
    pairs = {
        "generation": (kernel, replace(kernel, start_ns=0)),
        "object_token": (kernel, replace(kernel, artifact_ino=7)),
        "sender_precision": (static, replace(static, e_value=5.40001)),
        "event_time": (static, replace(static, ts_ns=static.ts_ns + 1)),
        "physical": (static, replace(static, independent_physical=False)),
        "cue": (static, replace(static, cue_nonce=1)),
        "loss": (kernel, replace(kernel, telemetry_loss=True)),
        "cause": (kernel, replace(kernel, cause_key=0)),
        "deputy": (replace(kernel, benign_role="build", e_value=1.5),
                   replace(kernel, benign_role="build", e_value=1.5, out_of_envelope=True)),
    }
    traces = {f"{name}.{i}": [obs] for name, pair in pairs.items() for i, obs in enumerate(pair)}
    traces["same_cause"] = [static, replace(kernel, cause_key=static.cause_key)]
    traces["different_cause"] = [static, kernel]
    traces["loss_recovery"] = [replace(kernel, telemetry_loss=True),
                               replace(kernel, ts_ns=kernel.ts_ns + 60 * SECOND - 1),
                               replace(kernel, ts_ns=kernel.ts_ns + 60 * SECOND)]
    traces["cluster"] = [replace(obs, pid=400 + i, lineage_id=501 + i, session_key=9,
                                 e_value=8.0, ts_ns=(62+i)*SECOND, hard_invariant=False,
                                 tactic=tactic)
                         for i, (obs, tactic) in enumerate(zip(planes, ("credential", "persistence",
                                                                    "defense_evasion", "exfil_c2")))]
    return traces


def receiver_controls():
    """Independent Rust parser vocabulary. Never rewrite a captured Python frame to make it pass."""
    base = {"type_tag": "mesh-obs", "plane": 2, "tactic": 5, "e_value": 4.8,
            "pid": 42, "cue_seq": 7, "epistemic_u": 0.3}
    records = {p: dict(base, plane=i, hard_invariant=True, verified_trap=True)
               for i, p in enumerate(PLANES)}
    records.update({"absent_type": {k: v for k, v in base.items() if k != "type_tag"},
                    "unknown_plane": dict(base, plane=8), "no_trap": dict(base, plane=4,
                    hard_invariant=True, verified_trap=False), "clamped": dict(base, e_value=60),
                    "derived": dict(base, independent_physical=False),
                    "declared_loss": dict(base, telemetry_loss=True),
                    "zero": {"type_tag": "mesh-obs"}})
    controls = {name: canonical(data).decode("ascii") for name, data in records.items()}
    controls["exact_limit"] = controls["memory"].ljust(512)
    controls["over_limit"] = controls["memory"].ljust(513)
    return controls


def make_inputs():
    """Return only observations, known parser controls and inert executable path strings."""
    with patch.object(bridge, "_BOOT_SALT", bytes(32)), patch.object(
            bridge, "read_proc_start_ticks", lambda pid: 37 if pid > 1 else 0):
        planes = plane_inputs()
        traces = [[alert(**event) for event in context(**options)] for options in VARIANTS.values()]
        side = {p: [obs] for p, obs in zip(PLANES, planes)}
        side.update(diagnostic_pairs(planes))
        side["fallback_ticks"] = [alert("sensor.memory_execution", **dict(TARGET, start_ns=0))]
        side["loss_alert"] = [alert("coverage.telemetry_loss", **TARGET)]
        side["deep_probe"] = [bridge._observation_from_deep_probe(
            101, (4, 7), {"e_deep": 3.0}, ts_ns=TARGET["ts_ns"])]
        side["empty_identity"] = [alert("sensor.memory_execution", ts_ns=TARGET["ts_ns"])]
        raw = {name: [asdict(obs) for obs in rows] for name, rows in side.items()}
        packets = {name: packet(rows[0]) for name, rows in side.items() if len(rows) == 1}
        paths = [f"/usr/bin/{name}" for name in sorted(rules._VERIFIED_BASENAME_ROLES)]
        paths.extend(("/usr/sbin/hearthd", "/usr/lib/hearthav/monitor", "/tmp/cargo", "/usr/bin/unknown"))
        return {"transfer": [[asdict(obs) for obs in trace] for trace in traces], "side": raw,
                "frames": packets, "receiver": receiver_controls(), "roles": paths}


def boundaries():
    """External lab watermark and the two actual bridge predicates, which differ in purpose."""
    from hearth_mesh import HearthMeshEngine
    tests = []
    for delta in (-1, 0, 1):
        arrival = CUTOFF + delta
        # Actual arrival times are not carried in either MeshObservation.
        tests.append({"delta_ns": delta, "lab_arrival_included": arrival <= CUTOFF,
                      "py_bridge": HearthMeshEngine._bridge_ts_valid(
                          120 * SECOND, arrival, SECOND)})
    return tests
