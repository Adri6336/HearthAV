"""Audit field carriers separately from semantic witnesses and parser compatibility."""

import ast
import csv
import io
import json
import re
from collections import Counter

from public import COORDINATES, PLANES, canonical
from sources import AV, DAEMON, MESH, MONITORING, extracts, function_block

# Native observation fields, including units and the meaning of sentinels.
# Types below are checked against the Rust declaration, names against both.
FIELDS = {
    "ts_ns": ("u64", "ns", "0 uses prior time or 1, Python BOOTTIME vs Rust monotonic"),
    "plane": ("Plane", "enum", "Rust 0 is static, Python strings"),
    "tactic": ("Tactic", "enum", "Rust 0 is recon, Python strings"),
    "e_value": ("f64", "dimensionless", "1 neutral, Python clamps 1000, Rust parser 50"),
    "pid": ("u32", "PID", "0 unattributed, not a generation"),
    "start_ns": ("u64", "ns or ticks", "0 unresolved, Python proc fallback returns field 22 ticks"),
    "lineage_id": ("u64", "token", "0 unattributed"),
    "artifact_ino": ("u64", "token", "0 none, no object version"),
    "peer_hash": ("u64", "token", "0 none, no ownership assertion"),
    "cause_key": ("u64", "token", "0 unkeyed, rule/PID/second key lacks origin proof"),
    "edge_kind": ("EdgeKind", "enum", "empty or 0 none, no strict dependency certificate"),
    "target_lineage": ("u64", "token", "0 none"),
    "benign_role": ("BenignRole", "enum", "empty or None, no authority evidence"),
    "hard_invariant": ("bool", "flag", "false default, parser restricts to verified deception"),
    "verified_trap": ("bool", "flag", "false default, assertion only"),
    "cue_nonce": ("u64", "sequence", "Rust cue_seq, 0 none"),
    "independent_physical": ("bool", "flag", "true default, no attestation"),
    "telemetry_loss": ("bool", "flag", "false default, no interval certificate"),
    "epistemic_u": ("f64", "fraction", "-1 unset, valid 0..1"),
    "delta_u_exp": ("f64", "fraction", "-1 unset, valid 0..1"),
    "dissonance": ("f64", "fraction", "0 default, valid 0..1"),
    "session_key": ("u64", "token", "0 disabled"),
    "taint_flags": ("u32", "bitmask", "0 no flags"),
    "out_of_envelope": ("bool", "flag", "false default"),
}
# Status concerns the named witness, not the presence of similarly named metadata.
GAPS = {
    "observation_id": "No immutable report identifier",
    "epoch": "Boot context is not a per-record epoch",
    "arrival_time": "Receiver timestamp cannot carry both clocks",
    "clock_map": "No certified monotonic to UTC offset",
    "operation_id": "No selected operation identifier",
    "phase": "An edge or tactic does not certify operation outcome",
    "object_version": "Device/inode token omits file generation",
    "strict_dependency": "No witnessed partial order",
    "origin_attestation": "No independent measurement ledger",
    "parent_origins": "No derivation parent list",
    "certified_coverage": "No complete positive or negative interval",
    "grant_scope": "No operation-bound grant scope",
    "grant_interval": "No authority validity interval",
    "may_write": "No explicit effect set in MeshObservation",
    "completed_change": "Activity need not complete, no certified no-change",
    "protected_version": "No protection assertion on this object version",
    "verified_operation_generation": "No operation and epoch bound to this process",
    "valid_authority": "Neither complete denial nor validated grant",
}
WIRE = {"plane": "plane", "tactic": "tactic", "e_value": "e", "pid": "pid", "start_ns": "start_ns",
        "lineage_id": "lineage", "artifact_ino": "ino", "peer_hash": "peer_hash",
        "cause_key": "cause_key", "edge_kind": "edge", "epistemic_u": "u", "delta_u_exp": "du",
        "dissonance": "diss", "taint_flags": "taint", "hard_invariant": "hard",
        "out_of_envelope": "ooe"}
PARSER = {k: {"lineage_id": "lineage", "cue_nonce": "cue_seq"}.get(k, k) for k in FIELDS
          if k not in ("ts_ns", "edge_kind", "target_lineage", "benign_role", "telemetry_loss")}
TAG = "type_tag"
FLOATS = {"e_value", "epistemic_u", "delta_u_exp", "dissonance"}


def check_contract(data):
    """Fail on drift rather than silently expanding aliases or assigning new defaults."""
    src = ast.parse((MONITORING / "hearth_mesh_rules.py").read_text())
    obs, = (n for n in src.body if isinstance(n, ast.ClassDef) and n.name == "MeshObservation")
    py = [node.target.id for node in obs.body if isinstance(node, ast.AnnAssign)]
    rust = function_block(MESH / "mod.rs", "pub struct MeshObservation {", "\n}")
    actual = dict(re.findall(r"pub (\w+): (\w+),", rust))
    expected = {("cue_seq" if k == "cue_nonce" else k): pair[0] for k, pair in FIELDS.items()}
    if list(FIELDS) != py or actual != expected or set(COORDINATES.values()) - GAPS.keys():
        raise ValueError("Unreviewed observation schema")
    plane = function_block(MESH / "efuse.rs", "pub enum Plane {", "\n}")
    codes = {name.lower(): int(raw) for name, raw in re.findall(r"(\w+) = (\d+),", plane)}
    if codes != {p: i for i, p in enumerate(PLANES)}:
        raise ValueError("Plane order drift")
    role_table = function_block(MESH / "efuse.rs", "pub fn from_verified_path(path: &str)",
                                "_ => Self::None").split("match base {")[1]
    basenames = set(re.findall(r'"([^"]+)"', role_table))
    expected_paths = {f"/usr/bin/{name}" for name in basenames}
    sentinels = {"/usr/sbin/hearthd", "/usr/lib/hearthav/monitor", "/tmp/cargo", "/usr/bin/unknown"}
    if set(data["roles"]) != expected_paths | sentinels:
        raise ValueError("Unreviewed role table")
    for name in PLANES:
        if data["side"][name][0]["plane"] != name:
            raise ValueError(f"Unsupported plane {name}")
    parser = extracts()["C0_PARSER"].split("struct MeshObsFrame {")[1].split("    }")[0]
    if set(re.findall(r"^        (\w+): \w+,$", parser, re.M)) != {TAG, *PARSER.values()}:
        raise ValueError("Unreviewed parser schema")
    for frame in data["frames"].values():
        if set(json.loads(frame)) != {"kind", *WIRE.values()} or len(frame) > 512:
            raise ValueError("Unreviewed serializer schema")
    # Verify the dispatch path before interpreting the offline byte comparison.
    checks = {
        MONITORING / "hearth_mesh_bridge.py": (
            'json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("ascii")',
            'Path(f"/run/hearthd/uid-{target_uid}/wall-cues")', "return send_mesh_obs_ipc(obs,",
            "send_mesh_obs_ipc(obs, sock_path=sock_path", "start_ns = read_proc_start_ticks(pid)"),
        DAEMON / "service.rs": ('format!("uid-{id}/wall-cues")', "ipc::receive(&peer, false)",
                                "mesh_orch::parse_mesh_obs(&packet, obs_ts)",
                                "self.wall.apply_mesh_cue(uid, &packet, obs_ts)"),
        DAEMON / "wall.rs": ('"wall_egress_scrutiny" =>', '"wall_egress_hold" =>', '"wall_watch_ioc" =>'),
        AV / "core/crates/hearth-ipc/src/lib.rs": ("buf.truncate(len);", "Ok((buf, files.pop()))"),
        AV / "core/bpf/sensor.bpf.c": ('SEC("fentry/security_file_open")', "e.kind = WRITE;"),
        DAEMON / "mesh_orch.rs": ("pub(super) fn mesh_obs_now_ns()", "super::now()"),
    }
    for path, tokens in checks.items():
        text = path.read_text()
        if any(token not in text for token in tokens):
            raise ValueError(f"Review the source path in {path}")


def submission(plane, field, value):
    """Inputs explicitly supplied, or recovered by the normal converter/intent hook."""
    if plane != "intent" and field in {"pid", "start_ns", "lineage_id", "ts_ns"}:
        return "exact", "exact"
    if field == "ts_ns":
        return "exact", "exact"
    if field in {"plane", "tactic", "e_value"}:
        return "absent", "lossy"
    if field == "independent_physical":
        return "absent", "unverified"
    if field in {"cause_key", "edge_kind", "peer_hash", "hard_invariant", "verified_trap",
                 "telemetry_loss"} and value:
        return "absent", "lossy"
    if field in {"epistemic_u", "delta_u_exp"} and value != -1:
        return "absent", "lossy"
    return "absent", "absent"


def wire_alignment(field):
    """Compare declarations before parsing, without converting or repairing a frame."""
    if field not in WIRE:
        return "omitted"
    if field not in PARSER:
        return "unknown_key"
    if WIRE[field] != PARSER[field]:
        return "different_key"
    if field in ("plane", "tactic"):
        return "string_vs_u8"
    return "same_key_and_sample_type"


def matrix(data, native):
    check_contract(data)
    rows = []
    for plane in PLANES:
        sample = data["side"][plane][0]
        frame = json.loads(data["frames"][plane])
        if native["frames"][plane] is not None:
            raise ValueError("New receiver mapping requires independent field review")
        for field, (typ, unit, meaning) in FIELDS.items():
            supplied, converted = submission(plane, field, sample[field])
            sent = "lossy" if field in FLOATS else "exact" if field in WIRE else "absent"
            parsed = ("lossy" if field in {"hard_invariant", "e_value"} else
                      "exact" if field in PARSER else "absent")
            rows.append([plane, field, typ, unit, meaning, supplied, converted,
                         canonical(sample[field]).decode(), "exact", "exact",
                         WIRE.get(field, ""), sent,
                         canonical(frame[WIRE[field]]).decode() if field in WIRE else "",
                         PARSER.get(field, ""), parsed, wire_alignment(field), "absent"])
        for field, meaning in GAPS.items():
            rows.append([plane, field, "", "", meaning, "absent", "absent", "", "absent", "absent",
                         "", "absent", "", "", "absent", "omitted", "absent"])
    header = ["plane", "field", "rust_type", "unit", "interpretation", "supplied_to_converter",
              "converted", "py_sample", "py_struct", "rust_struct", "sender_key", "sender",
              "sent_value", "parser_key", "native_parser", "wire_alignment", "sent_to_parser"]
    stream = io.StringIO()
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(rows)
    counts = {col: dict(Counter(row[header.index(col)] for row in rows))
              for col in ("converted", "py_struct", "rust_struct", "sender", "native_parser",
                          "wire_alignment", "sent_to_parser")}
    return stream.getvalue().encode(), counts
