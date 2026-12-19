#!/usr/bin/env python3
"""
HearthWall Cycle 8 (Pillar G: H13) — Unified Fuzzing, Memory-Safety & Performance Verification Suite.

Executes three verification stages and saves the consolidated machine-readable scorecard to:
  /home/self/Repo/Security/HearthAV/research_firewall/reports/cycle8_fuzz_perf_scorecard.json

Stages:
  1. C11 ASan/UBSan/LSan Adversarial Fuzzing (`fuzz_hearthwall_c11`):
     - Executes >= 520,000 iterations (130,000+ per C11 engine) with strict
       ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:halt_on_error=1 and
       UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1.
     - Verifies 0 crashes, 0 ASan/UBSan/LSan violations, and max single-exec < 5 ms.
  2. Hostile Python Mutation Fuzzing (>= 2,400 cases):
     - 1,200 hostile mutation cases against `hearthwall_autopolicy.py`
     - 1,200 hostile mutation cases against `hearthwall_unified.py`
     - Tests hostile Unicode/ANSI CSI/OSC/Bidi/null-byte strings, extreme timestamps,
       NaN/Inf/negative floats, malformed hex packets, missing fields, non-dict events,
       and 100-deep nested dicts.
     - Verifies 0 unhandled exceptions, 0 raw/escaped ANSI/Bidi/control escapes,
       and 100% strict RFC 8259 JSON compliance (`parse_constant` rejects NaN/Infinity).
  3. Consolidated -O3 C11 & Pillar E Performance, Slab Memory, Peak RSS & Idle CPU Profiling:
     - Pillar A (`libhw_stateful.so`): Mpps, p50/p95/p99 ns, exact slab bytes.
     - Pillar B (`libhw_identity.so`): Mops/s, p50/p95/p99 ns, exact slab bytes.
     - Pillar C (`libhw_proto.so`): TLS/DNS/QUIC-v1/QUIC-v2 p50/p95/p99 ns & Mops/s, exact slab bytes.
     - Pillar D (`libhw_behavior.so`): flow/shell/conn/l2/spectral_eval p50/p95/p99 ns & Mops/s, exact slab bytes.
     - Pillar E (`hearthwall_autopolicy.py`): kops/s, p50/p95/p99 us.
     - Live 5-engine Aggregate C11 Slab Bytes, Peak RSS (VmHWM / ru_maxrss), and
       1.0s quiescent event-driven idle CPU % (target: 0.00%, zero polling threads).
"""

from __future__ import annotations

import gc
import json
import math
import os
import platform
import random
import resource
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

ARENA_DIR = Path(__file__).resolve().parent
ROOT_DIR = ARENA_DIR.parent
BLUE_DIR = ROOT_DIR / "blue"
REPORTS_DIR = ROOT_DIR / "reports"
SCORECARD_PATH = REPORTS_DIR / "cycle8_fuzz_perf_scorecard.json"

FUZZ_SRC = ARENA_DIR / "fuzz_hearthwall_c11.c"
FUZZ_BIN = ARENA_DIR / "fuzz_hearthwall_c11"

if str(BLUE_DIR) not in sys.path:
    sys.path.insert(0, str(BLUE_DIR))

import hearthwall_packet as pa
import hearthwall_identity as pb
import hearthwall_proto as pc
import hearthwall_behavior as pd
import hearthwall_autopolicy as pe
import hearthwall_unified as pf


# =============================================================================
# Strict RFC 8259 & Escape-Hygiene Validators
# =============================================================================

def _reject_rfc8259_constant(token: str) -> Any:
    raise ValueError(f"Non-RFC-8259 JSON constant emitted: {token!r}")


def _walk_check_decoded_strings(obj: Any, path: str = "$") -> List[str]:
    """Recursively verify decoded JSON strings contain zero C0/C1/ANSI/Bidi/null escapes."""
    bad: List[str] = []
    if isinstance(obj, str):
        if pf.has_unsafe_control_or_bidi(obj):
            bad.append(f"{path}: unsafe control/ANSI/Bidi in {obj[:64]!r}")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if pf.has_unsafe_control_or_bidi(str(k)):
                bad.append(f"{path}.<key>: unsafe control/ANSI/Bidi in key {str(k)[:64]!r}")
            bad.extend(_walk_check_decoded_strings(v, f"{path}.{k}"))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            bad.extend(_walk_check_decoded_strings(item, f"{path}[{i}]"))
    return bad


def verify_strict_rfc8259_and_clean(json_str: str) -> Tuple[bool, str]:
    """Verify strict RFC 8259 JSON AND zero raw/escaped ANSI/Bidi/control bytes."""
    if pf.has_unsafe_control_or_bidi(json_str):
        return False, "Raw/escaped ANSI, Bidi, or C0/C1 control char in serialized JSON"
    try:
        parsed = json.loads(json_str, parse_constant=_reject_rfc8259_constant)
    except Exception as exc:
        return False, f"Strict RFC 8259 JSON parse error: {exc}"
    bad_strs = _walk_check_decoded_strings(parsed)
    if bad_strs:
        return False, bad_strs[0]
    return True, "OK"


# =============================================================================
# Stage 1: Execute Compiled C11 ASan/UBSan/LSan Binary
# =============================================================================

def ensure_fuzz_binary_built() -> Dict[str, Any]:
    """Compile fuzz_hearthwall_c11 with ASan+UBSan if missing or stale."""
    sources = [
        FUZZ_SRC,
        BLUE_DIR / "hw_stateful_core.c",
        BLUE_DIR / "hw_identity_engine.c",
        BLUE_DIR / "hw_proto_dpi.c",
        BLUE_DIR / "hw_apt_behavior.c",
        BLUE_DIR / "hw_stateful_core.h",
        BLUE_DIR / "hw_identity_engine.h",
        BLUE_DIR / "hw_proto_dpi.h",
        BLUE_DIR / "hw_apt_behavior.h",
    ]
    needs_compile = not FUZZ_BIN.exists()
    if not needs_compile:
        bin_mtime = FUZZ_BIN.stat().st_mtime
        if any(p.stat().st_mtime > bin_mtime for p in sources):
            needs_compile = True

    cmd = [
        "gcc", "-O1", "-g", "-std=c11",
        "-Wall", "-Wextra", "-Werror",
        "-fsanitize=address,undefined",
        "-fno-omit-frame-pointer",
        str(FUZZ_SRC),
        str(BLUE_DIR / "hw_stateful_core.c"),
        str(BLUE_DIR / "hw_identity_engine.c"),
        str(BLUE_DIR / "hw_proto_dpi.c"),
        str(BLUE_DIR / "hw_apt_behavior.c"),
        f"-I{BLUE_DIR}",
        "-lm",
        "-o", str(FUZZ_BIN),
    ]
    recompiled = False
    if needs_compile:
        t0 = time.perf_counter()
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"ASan/UBSan fuzzer compile failed:\n{res.stderr}\n{res.stdout}")
        recompiled = True
        compile_sec = round(time.perf_counter() - t0, 3)
    else:
        compile_sec = 0.0

    return {
        "binary": str(FUZZ_BIN),
        "recompiled": recompiled,
        "compile_sec": compile_sec,
        "flags": "-O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -lm",
    }


def run_c11_asan_ubsan_fuzzer(per_engine_iters: int = 130_000) -> Dict[str, Any]:
    """Run the compiled C11 ASan/UBSan/LSan fuzzer and capture its structured report."""
    build_info = ensure_fuzz_binary_built()
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

    t0 = time.perf_counter()
    proc = subprocess.run(
        [str(FUZZ_BIN), str(per_engine_iters)],
        capture_output=True,
        text=True,
        env=env,
        timeout=180,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    if proc.returncode != 0:
        raise RuntimeError(
            f"C11 ASan/UBSan fuzzer exited with code {proc.returncode}!\n"
            f"STDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}"
        )

    report = json.loads(proc.stdout)
    report["build"] = build_info
    report["exit_code"] = proc.returncode
    report["stderr_bytes"] = len(proc.stderr.encode("utf-8"))
    report["subprocess_wall_ms"] = round(elapsed_ms, 3)
    report["latency_budget_5ms_passed"] = (
        report["over_5ms_iterations"] == 0 and report["max_single_iter_ms"] < 5.0
    )
    return report


# =============================================================================
# Stage 2: Hostile Python Mutation Fuzzing (>= 2,400 cases)
# =============================================================================

HOSTILE_STRINGS: Tuple[str, ...] = (
    "\x1b[31mRED_ANSI\x1b[0m",
    "\x1b]0;OSC_TITLE_INJECT\x07payload",
    "\x1b]52;c;ZWNobyBoYWNrZWQ=\x1b\\after",
    "\x1b\x1b[31mNESTED_CSI\x1b[0m[32m",
    "\\u001b[31mDOUBLE_ESCAPED\\u001b[0m",
    "\\x1b[1;31mHEX_ESCAPED\\x1b[0m",
    "prefix\u202eBIDI_RLO_SPOOF.exe\u202c",
    "iso\u2066LRI\u2067RLI\u2068FSI\u2069PDI\u061cALM",
    "null\x00byte\x01\x02\x07\x08\x0b\x0c\x1f\x7f\x80\x9b31m\x9dOSC\x9c",
    "line\u2028sep\u2029para\ufeffbom\u200bzwsp\U000e0041tag",
    "A" * 2048,
    "",
    "../../etc/shadow\x00.png",
    "dns.google.\x1b[2J\u202e",
)

HOSTILE_FLOATS: Tuple[Any, ...] = (
    float("nan"),
    float("inf"),
    float("-inf"),
    -0.0,
    -1.0,
    -1e300,
    1e308,
    1e-308,
    0.0,
    0.5,
    1.0,
    999999.99,
)

HOSTILE_TIMESTAMPS: Tuple[Any, ...] = (
    0,
    -1,
    -10**18,
    10**18,
    (1 << 64) - 1,
    (1 << 64) + 999,
    10**30,
    float("nan"),
    float("inf"),
    float("-inf"),
    "not_a_timestamp",
    None,
)

MALFORMED_HEX: Tuple[Any, ...] = (
    "",
    "0",
    "00",
    "abc",
    "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
    "deadbeef" * 3,
    "45000014",
    "60000000",
    "ff" * 4500,
    None,
    12345,
)


def _make_nested_dict(depth: int, leaf: Any) -> Dict[str, Any]:
    root: Dict[str, Any] = {}
    cur = root
    for d in range(depth):
        key = f"k{d}\x1b[31m\u202e" if (d % 17 == 0) else f"lvl_{d}"
        nxt: Dict[str, Any] = {}
        cur[key] = nxt
        cur = nxt
    cur["leaf"] = leaf
    return root


def run_python_mutation_fuzzing(
    autopolicy_cases: int = 1200,
    unified_cases: int = 1200,
    seed: int = 20261219,
) -> Dict[str, Any]:
    """Run >= 2,400 structured & hostile Python mutation fuzz cases across Pillar E & Pillar F."""
    rng = random.Random(seed)
    t0_all = time.perf_counter()

    # -----------------------------------------------------------------
    # Part A: hearthwall_autopolicy.py hostile mutation fuzzing (1,200)
    # -----------------------------------------------------------------
    eng_e = pe.AutoPolicyEngine()
    ap_exceptions: List[str] = []
    ap_unsafe_escapes = 0
    ap_rfc8259_failures = 0
    ap_max_us = 0.0
    t0_ap = time.perf_counter()

    tiers = [pe.ProvTier.TIER0_DISTRO_VERIFIED, pe.ProvTier.TIER1_SYSTEM_LOCAL,
             pe.ProvTier.TIER2_USER_TRUSTED, pe.ProvTier.TIER3_UNTRUSTED]
    bad_ips = ["169.254.169.254", "::ffff:169.254.169.254", "127.0.0.1", "10.0.0.1",
               "93.184.216.34", "not-an-ip", "", "\x1b[31m1.2.3.4", "::1", "999.999.999.999"]

    for i in range(autopolicy_cases):
        if i > 0 and i % 400 == 0:
            eng_e = pe.AutoPolicyEngine()

        t_start = time.perf_counter_ns()
        try:
            hs1 = rng.choice(HOSTILE_STRINGS)
            hs2 = rng.choice(HOSTILE_STRINGS)
            prov = pe.BinaryProvenance(
                provenance_tier=rng.choice(tiers),
                binary_class=rng.choice(["unknown", "web_browser", "offline_app", hs1]),
                pkg_verified=rng.choice([True, False]),
                systemd_unit_type=rng.choice(["", "simple", hs2]),
                uid=rng.choice([0, 1000, -1, 65535, 2**32]),
                taint_mask=rng.choice([0, 1, 0x7FFF, 0xFFFFFFFF, -5, int(pe.TaintMask.MEMFD)]),
                binary_path=rng.choice(["/usr/bin/firefox", "/tmp/" + hs1, hs2]),
                binary_sha256=rng.choice(["a" * 64, hs1, ""]),
                cgroup_id=rng.choice([1, 100, 999999, 2**63 - 1, -1]),
                lineage_id=rng.choice([1, 42, rng.randint(1, 5000), 2**63]),
                is_cloud_agent=rng.choice([True, False]),
                is_management_critical=rng.choice([True, False]),
            )
            fl = pe.FlowContext(
                flow_id=f"f{i}-{hs1}",
                dst_ip=rng.choice(bad_ips),
                dst_port=rng.choice([0, 22, 53, 80, 443, 2375, 65535, -1, 99999]),
                dst_domain=rng.choice(["example.com", "dns.google", hs2, ""]),
                l4_proto=rng.choice([1, 6, 17, 47, 255, 0]),
                family=rng.choice([1, 2, 10, 17, 40, 44, 99]),
                ts_sec=rng.choice([time.time(), 0.0, -100.0, 1e20, float("nan"), float("inf"), float("-inf")]),
                unix_path=rng.choice(["", "/var/run/docker.sock", hs1]),
            )
            ev = pe.MultiPillarEvidence(
                provenance=prov,
                flow=fl,
                pillar_a=pe.PillarSignal(
                    score=rng.choice(HOSTILE_FLOATS),
                    p_value=rng.choice([None, 1e-6, 0.5, 1.0, float("nan"), float("inf"), float("-inf"), -5.0]),
                    flags=frozenset([rng.choice(["tcp_overlap_conflict", hs1, ""])]),
                    active=rng.choice([True, False]),
                ),
                pillar_b=pe.PillarSignal(
                    score=rng.choice(HOSTILE_FLOATS),
                    p_value=rng.choice([None, 1e-5, 0.2, float("nan"), float("inf"), -1.0]),
                    flags=frozenset([rng.choice(["crossview_ghost_flow", "stdin_is_sock", hs2])]),
                    active=rng.choice([True, False]),
                ),
                pillar_c=pe.PillarSignal(
                    score=rng.choice(HOSTILE_FLOATS),
                    p_value=rng.choice([None, 1e-4, 0.9, float("nan"), float("-inf")]),
                    flags=frozenset([rng.choice(["tls_stack_dissonance", "cleartext_shell", hs1])]),
                    active=rng.choice([True, False]),
                ),
                pillar_d=pe.PillarSignal(
                    score=rng.choice(HOSTILE_FLOATS),
                    p_value=rng.choice([None, 1e-4, 0.8, float("nan"), float("inf")]),
                    flags=frozenset([rng.choice(["reverse_shell_cadence", "cloud_imds_attempt", "beacon_detected", hs2])]),
                    active=rng.choice([True, False]),
                ),
                pillar_d_dim=rng.choice(["beacon", "exfil", "pivot", hs1]),
                active_poisoning_tamper=rng.choice([False, False, False, True]),
            )
            res = eng_e.evaluate(ev)
            jstr = res.to_canonical_json()
            ok, msg = verify_strict_rfc8259_and_clean(jstr)
            if not ok:
                if "ANSI" in msg or "Bidi" in msg or "control" in msg:
                    ap_unsafe_escapes += 1
                else:
                    ap_rfc8259_failures += 1

            # Also fuzz calibrator directly with hostile scores & epoch advances
            if i % 15 == 0:
                eng_e.calibrator.submit_sample(
                    cap_class=res.capability_class,
                    dimension=rng.choice(["packet", "identity", "proto", "beacon"]),
                    score=rng.choice(HOSTILE_FLOATS),
                    prov=prov,
                    envelope_violation=False,
                )
            if i % 60 == 0:
                eng_e.calibrator.advance_epoch(res.capability_class, "packet")
        except Exception as exc:
            ap_exceptions.append(f"case {i}: {type(exc).__name__}: {exc}")
        dt_us = (time.perf_counter_ns() - t_start) / 1000.0
        if dt_us > ap_max_us:
            ap_max_us = dt_us

    ap_elapsed_ms = (time.perf_counter() - t0_ap) * 1000.0

    # -----------------------------------------------------------------
    # Part B: hearthwall_unified.py hostile mutation fuzzing (1,200)
    # -----------------------------------------------------------------
    eng_u = pf.HearthWallUnifiedEngine()
    # Seed one valid process so stateful paths also get hammered alongside missing/hostile ones
    eng_u.process_event({
        "type": "process_spawn",
        "pid": 2000,
        "start_time_ns": 1_000_000_000,
        "uid": 1000,
        "cgroup_id": 500,
        "binary_path": "/usr/bin/curl",
        "provenance_tier": 0,
        "pkg_verified": True,
    })

    deep_100 = _make_nested_dict(100, HOSTILE_STRINGS[0] + HOSTILE_STRINGS[6])
    deep_150 = _make_nested_dict(150, HOSTILE_STRINGS[8])

    u_exceptions: List[str] = []
    u_unsafe_escapes = 0
    u_rfc8259_failures = 0
    u_max_us = 0.0
    u_malformed_caught = 0
    t0_u = time.perf_counter()

    event_types = [
        "process_spawn", "process_fork", "process_exec", "process_exit",
        "process_ptrace", "process_priv_esc", "process_anon_exec_mmap", "process_stdin_is_sock",
        "socket_create", "socket_bind", "socket_connect", "socket_sendmsg", "socket_recvmsg",
        "socket_close", "scm_rights_recv", "splice_sensitive_fd", "io_uring_net",
        "encap_check", "bpf_prog_load", "nft_table_op", "bump_policy_epoch",
        "crossview_xdp", "crossview_lsm", "crossview_audit", "crossview_reset",
        "wire_packet", "bare_ip_check", "shell_frame", "l2_event",
        "calibration_sample", "calibration_epoch", "global_policy_mutation",
        "roaming_update", "pkg_upgrade", "direct_policy_eval", "atomic_policy_reload",
        "", "unknown_event_type", HOSTILE_STRINGS[0],
    ]

    for i in range(unified_cases):
        if i > 0 and i % 400 == 0:
            eng_u.close()
            eng_u = pf.HearthWallUnifiedEngine()
            eng_u.process_event({
                "type": "process_spawn",
                "pid": 2000,
                "start_time_ns": 1_000_000_000,
                "uid": 1000,
                "cgroup_id": 500,
                "binary_path": "/usr/bin/curl",
                "provenance_tier": 0,
                "pkg_verified": True,
            })

        t_start = time.perf_counter_ns()
        try:
            mode = i % 10
            if mode == 0:
                # Non-dict / completely empty / missing-field events
                evt: Any = rng.choice([None, [], 42, "raw_string\x1b[31m", {}, {"type": rng.choice(event_types)}])
            elif mode == 1:
                # 100-deep and 150-deep nested dicts with ANSI/Bidi/null leaves
                nested = deep_100 if (i % 20 == 1) else deep_150
                evt = {
                    "type": rng.choice(["process_spawn", "direct_policy_eval", "wire_packet"]),
                    "pid": rng.choice([2000, 3000 + i, -1, 2**40]),
                    "ts_ns": rng.choice(HOSTILE_TIMESTAMPS),
                    "binary_path": rng.choice(HOSTILE_STRINGS),
                    "cmdline": rng.choice(HOSTILE_STRINGS),
                    "flow_id": rng.choice(HOSTILE_STRINGS),
                    "nested_payload": nested,
                }
                # Also directly verify sanitize_obj + canonical_json on 100-deep nested dict
                cj_deep = pf.canonical_json(nested)
                ok_d, msg_d = verify_strict_rfc8259_and_clean(cj_deep)
                if not ok_d:
                    if "ANSI" in msg_d or "Bidi" in msg_d or "control" in msg_d:
                        u_unsafe_escapes += 1
                    else:
                        u_rfc8259_failures += 1
            elif mode == 2:
                # Malformed hex packets in wire_packet / process_exec
                et = rng.choice(["wire_packet", "process_exec", "process_spawn"])
                evt = {
                    "type": et,
                    "pid": rng.choice([2000, 999999, -5]),
                    "ts_ns": rng.choice(HOSTILE_TIMESTAMPS),
                    "pkt_hex": rng.choice(MALFORMED_HEX),
                    "raw_hex": rng.choice(MALFORMED_HEX),
                    "binary_sha256": rng.choice(MALFORMED_HEX),
                    "binary_path": rng.choice(HOSTILE_STRINGS),
                    "flow_id": rng.choice(HOSTILE_STRINGS),
                }
            elif mode == 3:
                # Hostile NaN/Inf/negative floats in direct_policy_eval / calibration_sample / flow_telemetry
                evt = {
                    "type": rng.choice(["direct_policy_eval", "calibration_sample", "shell_frame"]),
                    "pid": rng.choice([2000, 40404]),
                    "ts_ns": rng.choice(HOSTILE_TIMESTAMPS),
                    "ts_sec": rng.choice(HOSTILE_FLOATS),
                    "score": rng.choice(HOSTILE_FLOATS),
                    "payload_entropy": rng.choice(HOSTILE_FLOATS),
                    "quic_pad_ratio": rng.choice(HOSTILE_FLOATS),
                    "scores": {
                        "a": rng.choice(HOSTILE_FLOATS),
                        "b": rng.choice(HOSTILE_FLOATS),
                        "c": rng.choice(HOSTILE_FLOATS),
                        "d": rng.choice(HOSTILE_FLOATS),
                    },
                    "p_values": {
                        "a": rng.choice(HOSTILE_FLOATS),
                        "b": rng.choice(HOSTILE_FLOATS),
                    },
                    "flow_id": rng.choice(HOSTILE_STRINGS),
                }
            elif mode == 4:
                # Process lifecycle mutations with hostile strings & extreme ints
                evt = {
                    "type": rng.choice(["process_spawn", "process_fork", "process_exec", "process_exit"]),
                    "pid": rng.choice([2000, 5000 + (i % 50), 0, -9, 2**35]),
                    "parent_pid": rng.choice([2000, 99999, -1]),
                    "child_pid": rng.choice([6000 + (i % 50), -2]),
                    "start_time_ns": rng.choice(HOSTILE_TIMESTAMPS),
                    "child_start_ns": rng.choice(HOSTILE_TIMESTAMPS),
                    "uid": rng.choice([0, 1000, -1, 2**33]),
                    "cgroup_id": rng.choice([1, 500, 2**64 - 1, -10]),
                    "binary_path": rng.choice(HOSTILE_STRINGS),
                    "cmdline": rng.choice(HOSTILE_STRINGS),
                    "script_arg": rng.choice(HOSTILE_STRINGS),
                    "env_vars": rng.choice(HOSTILE_STRINGS),
                    "provenance_tier": rng.choice([0, 3, -1, 99, "TIER3", HOSTILE_STRINGS[0]]),
                    "taint_mask": rng.choice([0, 0x7FFF, 0xFFFFFFFF, -1, "MEMFD|PTRACE", HOSTILE_STRINGS[0]]),
                }
            else:
                # Broad randomized event dispatch across all 36+ event types
                et = rng.choice(event_types)
                evt = {
                    "type": et,
                    "pid": rng.choice([2000, 2001, 99999, -1]),
                    "sender_pid": rng.choice([2000, 99999]),
                    "recv_pid": rng.choice([2000, 99999]),
                    "tracer_pid": rng.choice([2000, 99999]),
                    "target_pid": rng.choice([2000, 99999]),
                    "sock_cookie": rng.choice([0, 1001, 2**64 - 1, -1]),
                    "flow_id": f"uf{i}-{rng.choice(HOSTILE_STRINGS)}",
                    "ts_ns": rng.choice(HOSTILE_TIMESTAMPS),
                    "dst_ip": rng.choice(bad_ips),
                    "src_ip": rng.choice(bad_ips),
                    "ip": rng.choice(bad_ips),
                    "mac": rng.choice(["aa:bb:cc:dd:ee:ff", "bad-mac", HOSTILE_STRINGS[0]]),
                    "dst_port": rng.choice([0, 22, 53, 443, 65535, -1, 70000]),
                    "src_port": rng.choice([0, 12345, 65535, -5]),
                    "family": rng.choice([2, 10, 17, 44, -1, 999]),
                    "protocol": rng.choice([1, 6, 17, 47, 255, -1]),
                    "bytes": rng.choice([0, 64, 2**32 - 1, -10]),
                    "payload_len": rng.choice([0, 16, 2**32 - 1, -1]),
                    "table_name": rng.choice(HOSTILE_STRINGS),
                    "family_name": rng.choice(HOSTILE_STRINGS),
                    "pkt_hex": rng.choice(MALFORMED_HEX),
                    "event_type": rng.choice(["arp_reply", "ndp_na", "ipv6_ra", "learn_pin", HOSTILE_STRINGS[0]]),
                }

            out = eng_u.process_event(evt)
            if isinstance(out, dict) and out.get("malformed_event"):
                u_malformed_caught += 1
            jstr = pf.canonical_json(out)
            ok, msg = verify_strict_rfc8259_and_clean(jstr)
            if not ok:
                if "ANSI" in msg or "Bidi" in msg or "control" in msg:
                    u_unsafe_escapes += 1
                else:
                    u_rfc8259_failures += 1
        except Exception as exc:
            u_exceptions.append(f"case {i}: {type(exc).__name__}: {exc}")
        dt_us = (time.perf_counter_ns() - t_start) / 1000.0
        if dt_us > u_max_us:
            u_max_us = dt_us

    # Verify exported alerts & killchains are also 100% clean RFC 8259 JSON
    final_export_json = pf.canonical_json({
        "alerts": eng_u.alert_queue.export_alerts(),
        "killchains": eng_u.killchain_correlator.export_narratives(),
    })
    ok_exp, _ = verify_strict_rfc8259_and_clean(final_export_json)
    if not ok_exp:
        u_unsafe_escapes += 1

    eng_u.close()
    u_elapsed_ms = (time.perf_counter() - t0_u) * 1000.0
    total_ms = (time.perf_counter() - t0_all) * 1000.0

    return {
        "total_cases": autopolicy_cases + unified_cases,
        "total_wall_ms": round(total_ms, 3),
        "unhandled_exceptions_total": len(ap_exceptions) + len(u_exceptions),
        "raw_ansi_bidi_escapes_total": ap_unsafe_escapes + u_unsafe_escapes,
        "rfc8259_json_failures_total": ap_rfc8259_failures + u_rfc8259_failures,
        "hearthwall_autopolicy": {
            "cases": autopolicy_cases,
            "wall_ms": round(ap_elapsed_ms, 3),
            "max_case_us": round(ap_max_us, 3),
            "unhandled_exceptions": len(ap_exceptions),
            "raw_ansi_bidi_escapes": ap_unsafe_escapes,
            "rfc8259_json_failures": ap_rfc8259_failures,
            "sample_exceptions": ap_exceptions[:5],
        },
        "hearthwall_unified": {
            "cases": unified_cases,
            "wall_ms": round(u_elapsed_ms, 3),
            "max_case_us": round(u_max_us, 3),
            "malformed_safely_rejected": u_malformed_caught,
            "unhandled_exceptions": len(u_exceptions),
            "raw_ansi_bidi_escapes": u_unsafe_escapes,
            "rfc8259_json_failures": u_rfc8259_failures,
            "sample_exceptions": u_exceptions[:5],
        },
    }


# =============================================================================
# Stage 3: Consolidated -O3 C11 + Pillar E Performance, Slab, RSS & Idle CPU
# =============================================================================

def _read_proc_status_kb() -> Dict[str, int]:
    """Read VmHWM (Peak RSS) and VmRSS (Current RSS) in KiB from /proc/self/status."""
    out: Dict[str, int] = {}
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            for key in ("VmHWM", "VmRSS", "VmSize"):
                if line.startswith(key + ":"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        out[key] = int(parts[1])
    except OSError:
        pass
    return out


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(math.ceil((pct / 100.0) * len(sorted_vals))) - 1)
    return sorted_vals[max(0, idx)]


def run_consolidated_perf_and_efficiency() -> Dict[str, Any]:
    """Profile all four -O3 C11 shared libraries, Pillar E, aggregate slab, Peak RSS & idle CPU."""

    # 1. Pillar A: libhw_stateful.so (-O3 native hw_bench_batch)
    eng_a = pa.HearthWallPacketEngine()
    a_slab = eng_a.slab_bytes()
    a_flow_entry = eng_a.flow_entry_bytes()
    # Establish a realistic TCP flow first, then benchmark 200,000 in-window packets
    src_ip, dst_ip = "10.0.1.10", "198.51.100.42"
    sport, dport = 44123, 443
    syn = pa.build_ipv4_tcp(src_ip, dst_ip, sport, dport, seq=1000, ack=0, flags=0x02)
    synack = pa.build_ipv4_tcp(dst_ip, src_ip, dport, sport, seq=5000, ack=1001, flags=0x12)
    ack = pa.build_ipv4_tcp(src_ip, dst_ip, sport, dport, seq=1001, ack=5001, flags=0x10)
    eng_a.process_packet(syn, 1_000_000_000, pa.Dir.EGRESS)
    eng_a.process_packet(synack, 1_001_000_000, pa.Dir.INGRESS)
    eng_a.process_packet(ack, 1_002_000_000, pa.Dir.EGRESS)

    # Build a 200,000-packet established TCP stream batch (unique valid ACK/keepalive packets across 64 flows)
    batch_count = 200_000
    base_pkts = []
    for k in range(64):
        sp = 30000 + k
        s0 = pa.build_ipv4_tcp(src_ip, dst_ip, sp, dport, seq=1000, ack=0, flags=0x02)
        s1 = pa.build_ipv4_tcp(dst_ip, src_ip, dport, sp, seq=5000, ack=1001, flags=0x12)
        s2 = pa.build_ipv4_tcp(src_ip, dst_ip, sp, dport, seq=1001, ack=5001, flags=0x10)
        eng_a.process_packet(s0, 1_000_000_000, pa.Dir.EGRESS)
        eng_a.process_packet(s1, 1_001_000_000, pa.Dir.INGRESS)
        eng_a.process_packet(s2, 1_002_000_000, pa.Dir.EGRESS)
        base_pkts.append(s2)
    pkts_a = [base_pkts[i & 63] for i in range(batch_count)]
    dirs_a = [int(pa.Dir.EGRESS)] * batch_count
    bench_a = eng_a.bench_batch(pkts_a, dirs_a)
    eng_a.close()

    # 2. Pillar B: libhw_identity.so (-O3 native hw_id_bench_sendmsg)
    eng_b = pb.IdentityEngine()
    b_slab = int(eng_b.slab_bytes)
    b_sock_id = int(eng_b.sock_identity_bytes)
    info = pb.ExecInfo(
        pid=4242,
        start_time_ns=1_000_000_000,
        uid=1000,
        euid=1000,
        cgroup_id=777,
        dev=1,
        ino=9999,
        binary_sha256_prefix=pb.sha256_prefix("/usr/bin/firefox"),
        provenance_tier=pb.ProvTier.TIER0_DISTRO_VERIFIED,
        cap_class=pb.CapClass.WEB_BROWSER,
    )
    eng_b.register_task(info)
    eng_b.check_socket_create(4242, 1_000_000_000, 0xCAFE0001, pb.Family.AF_INET, pb.SockType.SOCK_STREAM, pb.Proto.TCP)
    eng_b.check_connect(4242, 1_000_000_000, 777, 0xCAFE0001, "93.184.216.34", 443)
    eng_b.check_sendmsg(4242, 1_000_000_000, 777, 0xCAFE0001, False, 128)  # warm epoch cache
    bench_b = eng_b.bench_sendmsg(4242, 1_000_000_000, 777, 0xCAFE0001, iterations=200_000)
    eng_b.close()

    # 3. Pillar C: libhw_proto.so (-O3 native hw_proto_bench)
    bench_c = pc.ProtoDPIEngine.bench(iters=5_000)
    c_slab = int(bench_c["slab_bytes"])
    c_tls_mops = round(1000.0 / max(1.0, float(bench_c["tls_p50_ns"])), 4)
    c_dns_mops = round(1000.0 / max(1.0, float(bench_c["dns_p50_ns"])), 4)
    c_qv1_mops = round(1000.0 / max(1.0, float(bench_c["quic_v1_p50_ns"])), 4)
    c_qv2_mops = round(1000.0 / max(1.0, float(bench_c["quic_v2_p50_ns"])), 4)

    # 4. Pillar D: libhw_behavior.so (-O3 native hw_beh_bench)
    bench_d = pd.run_benchmark(iters=10_000)
    d_slab = int(bench_d["slab_bytes"])
    d_ring_bytes = int(bench_d["beacon_ring_bytes"])

    # 5. Pillar E: hearthwall_autopolicy.py (10,000 warm evaluations)
    eng_e = pe.AutoPolicyEngine()
    prov_e = pe.BinaryProvenance(
        provenance_tier=pe.ProvTier.TIER0_DISTRO_VERIFIED,
        binary_class="web_browser",
        pkg_verified=True,
        binary_path="/usr/bin/firefox",
        uid=1000,
        cgroup_id=200,
        lineage_id=8888,
    )
    flow_e = pe.FlowContext(
        flow_id="bench-flow-1",
        dst_ip="93.184.216.34",
        dst_port=443,
        dst_domain="example.com",
        l4_proto=pe.L4_TCP,
        family=pe.AF_INET,
        ts_sec=1700000000.0,
    )
    ev_e = pe.MultiPillarEvidence(
        provenance=prov_e,
        flow=flow_e,
        pillar_a=pe.PillarSignal(score=0.10, p_value=None, active=False),
        pillar_b=pe.PillarSignal(score=0.05, p_value=None, active=False),
        pillar_c=pe.PillarSignal(score=0.12, p_value=None, active=False),
        pillar_d=pe.PillarSignal(score=0.08, p_value=None, active=False),
    )
    # Warmup
    for _ in range(500):
        eng_e.evaluate(ev_e, auto_calibrate=False)
    e_iters = 10_000
    e_samples_us: List[float] = []
    t_e0 = time.perf_counter_ns()
    for _ in range(e_iters):
        ts0 = time.perf_counter_ns()
        eng_e.evaluate(ev_e, auto_calibrate=False)
        e_samples_us.append((time.perf_counter_ns() - ts0) / 1000.0)
    e_wall_s = (time.perf_counter_ns() - t_e0) / 1e9
    e_samples_us.sort()
    e_ops_per_sec = e_iters / max(1e-9, e_wall_s)

    # 6. Isolated Live 5-Engine Subprocess Measurement:
    #    Peak RSS (VmHWM / ru_maxrss), Live RSS (VmRSS), and 1.0s Quiescent Idle CPU
    #    measured cleanly without benchmark harness packet-list allocation noise!
    probe_code = (
        "import gc, json, resource, sys, threading, time\n"
        "from pathlib import Path\n"
        f"sys.path.insert(0, {str(BLUE_DIR)!r})\n"
        "import hearthwall_unified as pf\n"
        "eng = pf.HearthWallUnifiedEngine()\n"
        "eng.process_event({'type':'process_spawn','pid':5001,'start_time_ns':1000000000,"
        "'uid':1000,'cgroup_id':101,'binary_path':'/usr/bin/firefox','provenance_tier':0,'pkg_verified':True})\n"
        "gc.collect()\n"
        "threads = threading.active_count()\n"
        "ru0 = resource.getrusage(resource.RUSAGE_SELF)\n"
        "c0 = time.process_time()\n"
        "w0 = time.perf_counter()\n"
        "time.sleep(1.0)\n"
        "wdt = time.perf_counter() - w0\n"
        "cdt = time.process_time() - c0\n"
        "ru1 = resource.getrusage(resource.RUSAGE_SELF)\n"
        "rcdt = (ru1.ru_utime - ru0.ru_utime) + (ru1.ru_stime - ru0.ru_stime)\n"
        "st = {}\n"
        "for line in Path('/proc/self/status').read_text().splitlines():\n"
        "    for k in ('VmHWM', 'VmRSS'):\n"
        "        if line.startswith(k + ':'):\n"
        "            p = line.split()\n"
        "            if len(p) >= 2 and p[1].isdigit(): st[k] = int(p[1])\n"
        "eng.close()\n"
        "print(json.dumps({'wall_s': wdt, 'cpu_s': cdt, 'rusage_cpu_s': rcdt, "
        "'ru_maxrss_kb': int(ru1.ru_maxrss), 'vm_hwm_kb': st.get('VmHWM', int(ru1.ru_maxrss)), "
        "'vm_rss_kb': st.get('VmRSS', int(ru1.ru_maxrss)), 'threads': threads}))\n"
    )
    probe_proc = subprocess.run(
        [sys.executable, "-c", probe_code],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    probe = json.loads(probe_proc.stdout.strip())
    wall_dt = float(probe["wall_s"])
    cpu_dt = float(probe["cpu_s"])
    rusage_cpu_dt = float(probe["rusage_cpu_s"])
    idle_cpu_pct = (cpu_dt / max(1e-9, wall_dt)) * 100.0
    rusage_idle_cpu_pct = (rusage_cpu_dt / max(1e-9, wall_dt)) * 100.0
    active_threads = int(probe["threads"])
    ru_maxrss_kb = int(probe["ru_maxrss_kb"])
    vm_hwm_kb = int(probe["vm_hwm_kb"])
    vm_rss_kb = int(probe["vm_rss_kb"])

    harness_mem_kb = _read_proc_status_kb()
    harness_hwm_kb = harness_mem_kb.get("VmHWM", int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss))

    total_c11_slab_bytes = a_slab + b_slab + c_slab + d_slab

    return {
        "c11_engines": {
            "pillar_a_stateful": {
                "library": "libhw_stateful.so",
                "iterations": int(bench_a.count),
                "throughput_mpps": round(float(bench_a.mpps), 4),
                "p50_ns": int(bench_a.p50_ns),
                "p95_ns": int(bench_a.p95_ns),
                "p99_ns": int(bench_a.p99_ns),
                "slab_bytes": int(a_slab),
                "slab_mib": round(a_slab / (1024.0 * 1024.0), 4),
                "flow_entry_bytes": int(a_flow_entry),
            },
            "pillar_b_identity": {
                "library": "libhw_identity.so",
                "iterations": int(bench_b.iterations),
                "throughput_mops_s": round(float(bench_b.ops_per_sec) / 1e6, 4),
                "ops_per_sec": round(float(bench_b.ops_per_sec), 2),
                "p50_ns": int(bench_b.p50_ns),
                "p95_ns": int(bench_b.p95_ns),
                "p99_ns": int(bench_b.p99_ns),
                "slab_bytes": int(b_slab),
                "slab_mib": round(b_slab / (1024.0 * 1024.0), 4),
                "sock_identity_bytes": int(b_sock_id),
            },
            "pillar_c_proto_dpi": {
                "library": "libhw_proto.so",
                "iterations": int(bench_c["iters"]),
                "tls_p50_ns": int(bench_c["tls_p50_ns"]),
                "tls_p95_ns": int(bench_c["tls_p95_ns"]),
                "tls_p99_ns": int(bench_c["tls_p99_ns"]),
                "tls_implied_mops_s": c_tls_mops,
                "dns_p50_ns": int(bench_c["dns_p50_ns"]),
                "dns_p95_ns": int(bench_c["dns_p95_ns"]),
                "dns_p99_ns": int(bench_c["dns_p99_ns"]),
                "dns_implied_mops_s": c_dns_mops,
                "quic_v1_p50_ns": int(bench_c["quic_v1_p50_ns"]),
                "quic_v1_p95_ns": int(bench_c["quic_v1_p95_ns"]),
                "quic_v1_p99_ns": int(bench_c["quic_v1_p99_ns"]),
                "quic_v1_implied_mops_s": c_qv1_mops,
                "quic_v2_p50_ns": int(bench_c["quic_v2_p50_ns"]),
                "quic_v2_p95_ns": int(bench_c["quic_v2_p95_ns"]),
                "quic_v2_p99_ns": int(bench_c["quic_v2_p99_ns"]),
                "quic_v2_implied_mops_s": c_qv2_mops,
                "slab_bytes": int(c_slab),
                "slab_mib": round(c_slab / (1024.0 * 1024.0), 4),
            },
            "pillar_d_apt_behavior": {
                "library": "libhw_behavior.so",
                "iterations": int(bench_d["iters"]),
                "flow_throughput_mops_s": round(float(bench_d["flow_eps"]) / 1e6, 4),
                "flow_eps": round(float(bench_d["flow_eps"]), 2),
                "flow_p50_ns": int(bench_d["flow_p50_ns"]),
                "flow_p95_ns": int(bench_d["flow_p95_ns"]),
                "flow_p99_ns": int(bench_d["flow_p99_ns"]),
                "shell_p50_ns": int(bench_d["shell_p50_ns"]),
                "shell_p95_ns": int(bench_d["shell_p95_ns"]),
                "shell_p99_ns": int(bench_d["shell_p99_ns"]),
                "conn_p50_ns": int(bench_d["conn_p50_ns"]),
                "conn_p95_ns": int(bench_d["conn_p95_ns"]),
                "conn_p99_ns": int(bench_d["conn_p99_ns"]),
                "l2_p50_ns": int(bench_d["l2_p50_ns"]),
                "l2_p95_ns": int(bench_d["l2_p95_ns"]),
                "l2_p99_ns": int(bench_d["l2_p99_ns"]),
                "spectral_eval_p50_ns": int(bench_d["eval_p50_ns"]),
                "spectral_eval_p95_ns": int(bench_d["eval_p95_ns"]),
                "spectral_eval_p99_ns": int(bench_d["eval_p99_ns"]),
                "slab_bytes": int(d_slab),
                "slab_mib": round(d_slab / (1024.0 * 1024.0), 4),
                "beacon_ring_bytes": int(d_ring_bytes),
            },
        },
        "python_engines": {
            "pillar_e_autopolicy": {
                "module": "hearthwall_autopolicy.py",
                "iterations": e_iters,
                "throughput_kops_s": round(e_ops_per_sec / 1e3, 3),
                "throughput_mops_s": round(e_ops_per_sec / 1e6, 6),
                "p50_us": round(_percentile(e_samples_us, 50.0), 3),
                "p95_us": round(_percentile(e_samples_us, 95.0), 3),
                "p99_us": round(_percentile(e_samples_us, 99.0), 3),
            },
        },
        "memory_and_efficiency": {
            "aggregate_c11_slab_bytes": int(total_c11_slab_bytes),
            "aggregate_c11_slab_mib": round(total_c11_slab_bytes / (1024.0 * 1024.0), 4),
            "per_engine_slab_bytes": {
                "pillar_a_stateful": int(a_slab),
                "pillar_b_identity": int(b_slab),
                "pillar_c_proto_dpi": int(c_slab),
                "pillar_d_apt_behavior": int(d_slab),
            },
            "peak_rss_ru_maxrss_kib": ru_maxrss_kb,
            "peak_rss_ru_maxrss_mib": round(ru_maxrss_kb / 1024.0, 3),
            "peak_rss_vmhwm_kib": vm_hwm_kb,
            "peak_rss_vmhwm_mib": round(vm_hwm_kb / 1024.0, 3),
            "live_rss_vmrss_kib": vm_rss_kb,
            "live_rss_vmrss_mib": round(vm_rss_kb / 1024.0, 3),
            "benchmark_harness_peak_rss_mib": round(harness_hwm_kb / 1024.0, 3),
            "idle_quiescent_wall_s": round(wall_dt, 4),
            "idle_process_cpu_s": round(cpu_dt, 6),
            "idle_rusage_cpu_s": round(rusage_cpu_dt, 6),
            "idle_cpu_pct": round(idle_cpu_pct, 4),
            "idle_rusage_cpu_pct": round(rusage_idle_cpu_pct, 4),
            "idle_cpu_zero_verified": (round(idle_cpu_pct, 2) == 0.0 and active_threads == 1),
            "active_threads_quiescent": active_threads,
        },
    }


# =============================================================================
# Main Driver & Scorecard Persistence
# =============================================================================

BUGS_CAUGHT_AND_FIXED: List[Dict[str, str]] = [
    {
        "id": "C8-C11-01",
        "component": "blue/hw_proto_dpi.c",
        "location": "hw_proto_inspect_dns (line ~3155)",
        "category": "64-bit unsigned timestamp wraparound",
        "description": "DNS RRset expiry calculation `ctx->now_ns + ttl_clamped * 1e9` wrapped around near UINT64_MAX (e.g. UINT64_MAX - 1000), causing freshly cached RRsets to appear immediately expired in hw_proto_dns_lookup().",
        "fix": "Replaced with overflow-safe saturating addition capping expiry_ns at UINT64_MAX; verified with explicit UINT64_MAX - 1000 regression assertion in fuzz_hearthwall_c11.c and recompiled -O3 libhw_proto.so.",
    },
    {
        "id": "C8-C11-02",
        "component": "blue/hw_proto_dpi.c",
        "location": "hw_dns_proc_dga_get & hw_dns_tun_get (lines ~2875, ~2929)",
        "category": "64-bit unsigned sliding-window wraparound",
        "description": "60-second DNS tunneling & DGA window check `now_ns > win_start_ns + 60e9` wrapped near UINT64_MAX, resetting detection windows on every packet.",
        "fix": "Replaced with wrap-safe subtraction `now_ns > win_start_ns && (now_ns - win_start_ns) > 60000000000ULL`; recompiled -O3 libhw_proto.so.",
    },
    {
        "id": "C8-C11-03",
        "component": "blue/hw_apt_behavior.c",
        "location": "evaluate_lineage_exfil (line ~1474)",
        "category": "32-bit unsigned integer wraparound",
        "description": "ICMP asymmetric payload check `evt->bytes_out > evt->bytes_in + 32U` wrapped around when bytes_in >= 0xFFFFFFE0U (e.g. UINT32_MAX), falsely flagging tiny outbound ICMP packets as asymmetric exfiltration.",
        "fix": "Widened arithmetic to 64-bit `(uint64_t)evt->bytes_out > (uint64_t)evt->bytes_in + 32ULL`; verified with explicit boundary check in fuzz_hearthwall_c11.c and recompiled -O3 libhw_behavior.so.",
    },
    {
        "id": "C8-C11-04",
        "component": "blue/hw_apt_behavior.c",
        "location": "evaluate_lineage_exfil (lines ~1470, ~1480, ~1489)",
        "category": "Non-finite (+Inf/NaN) float acceptance",
        "description": "Unchecked `evt->payload_entropy >= 5.0f` and `evt->quic_pad_ratio >= 0.35f` allowed +INFINITY inputs to increment covert-exfil counters and trigger false HW_BEH_ACT_BLOCK verdicts.",
        "fix": "Added `isfinite()` and domain-range bounds ([0.0, 8.0] for entropy, [0.0, 1.0] for QUIC padding ratio) plus full finite-float verdict assertions in fuzz_hearthwall_c11.c; recompiled -O3 libhw_behavior.so.",
    },
    {
        "id": "C8-PY-01",
        "component": "blue/hearthwall_autopolicy.py",
        "location": "DecisionResult.to_canonical_dict / to_canonical_json / _emit_major_alert / evaluate / _StratumCalibrator",
        "category": "Raw ANSI/Bidi leak, NaN/Inf RFC 8259 violation & calibrator poisoning",
        "description": "Direct calls to AutoPolicyEngine with hostile ANSI/Bidi/null flow_ids or NaN/Inf timestamps/scores/p-values leaked raw escape codes into canonical JSON, could emit non-RFC-8259 Infinity/NaN floats, or stage NaN scores into calibrator epochs.",
        "fix": "Added fixed-point ANSI/C0/C1/Bidi sanitizer `_sanitize_policy_text`, finite-float clamping `_safe_finite_float`, strict `allow_nan=False` in JSON serialization, safe taint coercion, and non-finite rejection in `_StratumCalibrator`.",
    },
    {
        "id": "C8-PY-02",
        "component": "blue/hearthwall_unified.py",
        "location": "process_event / _next_ts_ns / sanitize_obj / process_exec",
        "category": "Unhandled exceptions on malformed/hostile events & recursion bound",
        "description": "Missing fields, non-dict events, malformed hex in process_exec binary_sha256, NaN/Inf timestamps in _next_ts_ns, and >1000-deep nested dicts could raise unhandled KeyError/ValueError/TypeError/RecursionError.",
        "fix": "Added depth-bounded `sanitize_obj(_max_depth=128)`, NaN/Inf/range-safe `_next_ts_ns`, safe hex fallback in `process_exec`, and defensive boundary error handling in `process_event()` returning sanitized structured rejection verdicts.",
    },
]


def main() -> int:
    t0 = time.perf_counter()
    print("[1/3] Running C11 ASan/UBSan/LSan adversarial fuzzer (>= 520,000 execs)...", flush=True)
    c11_fuzz = run_c11_asan_ubsan_fuzzer(per_engine_iters=130_000)
    print(
        f"      DONE: {c11_fuzz['total_iterations']:,} execs in {c11_fuzz['wall_time_ms']:.1f} ms | "
        f"max_iter={c11_fuzz['max_single_iter_us']:.1f} us | violations={c11_fuzz['asan_ubsan_lsan_violations']}",
        flush=True,
    )

    print("[2/3] Running hostile Python mutation fuzzing (>= 2,400 cases)...", flush=True)
    py_fuzz = run_python_mutation_fuzzing(autopolicy_cases=1200, unified_cases=1200)
    print(
        f"      DONE: {py_fuzz['total_cases']:,} cases in {py_fuzz['total_wall_ms']:.1f} ms | "
        f"exceptions={py_fuzz['unhandled_exceptions_total']} | "
        f"unsafe_escapes={py_fuzz['raw_ansi_bidi_escapes_total']} | "
        f"rfc8259_failures={py_fuzz['rfc8259_json_failures_total']}",
        flush=True,
    )

    print("[3/3] Profiling -O3 C11 engines, Pillar E, Slab Bytes, Peak RSS & Idle CPU...", flush=True)
    perf = run_consolidated_perf_and_efficiency()
    mem = perf["memory_and_efficiency"]
    print(
        f"      DONE: Aggregate C11 Slab={mem['aggregate_c11_slab_mib']:.2f} MiB | "
        f"Peak RSS={mem['peak_rss_vmhwm_mib']:.2f} MiB | "
        f"Idle CPU={mem['idle_cpu_pct']:.4f}% (threads={mem['active_threads_quiescent']})",
        flush=True,
    )

    all_passed = (
        c11_fuzz["exit_code"] == 0
        and c11_fuzz["total_iterations"] >= 500_000
        and c11_fuzz["crashes"] == 0
        and c11_fuzz["asan_ubsan_lsan_violations"] == 0
        and c11_fuzz["latency_budget_5ms_passed"]
        and py_fuzz["total_cases"] >= 2_000
        and py_fuzz["unhandled_exceptions_total"] == 0
        and py_fuzz["raw_ansi_bidi_escapes_total"] == 0
        and py_fuzz["rfc8259_json_failures_total"] == 0
        and mem["idle_cpu_zero_verified"]
    )

    scorecard: Dict[str, Any] = {
        "schema_version": "hearthwall.cycle8.h13.fuzz_perf.v1",
        "cycle": 8,
        "pillar": "G",
        "hypothesis": "H13",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "cpu_count": os.cpu_count(),
        },
        "overall_pass": all_passed,
        "total_benchmark_wall_s": round(time.perf_counter() - t0, 3),
        "c11_asan_ubsan_fuzz": c11_fuzz,
        "python_mutation_fuzz": py_fuzz,
        "performance_and_efficiency": perf,
        "bugs_caught_and_fixed": BUGS_CAUGHT_AND_FIXED,
    }

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    compact = json.dumps(scorecard, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    ok_sc, msg_sc = verify_strict_rfc8259_and_clean(compact)
    if not ok_sc:
        raise RuntimeError(f"Generated scorecard failed strict RFC 8259 / hygiene check: {msg_sc}")
    serialized = json.dumps(scorecard, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
    SCORECARD_PATH.write_text(serialized, encoding="utf-8")
    print(f"\nScorecard written to: {SCORECARD_PATH} (overall_pass={all_passed})", flush=True)
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
