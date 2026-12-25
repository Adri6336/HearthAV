#!/usr/bin/env python3
"""HearthShell Pillar E — Kernel-Confined Sandbox Worker (H9, RS-11..RS-14).

Lifecycle:
1. Launched by `hs_sandbox_launcher` under `python3 -I -B -S` with:
   - Ring 2 hygiene: `setsid()`, FDs 0/1/2 -> `/dev/null`, IPC pipes on FDs 3/4,
     all FDs >= 5 scrubbed, sanitized env, `PR_SET_DUMPABLE=0`, `PR_SET_PDEATHSIG=SIGKILL`,
     and hard `RLIMIT`s (`AS=384 MiB`, `FSIZE=0`, `CORE=0`, `NOFILE=64`, `CPU=5s`).
   - Ring 3 Phase-1 Landlock: strictly read-only stdlib + `blue/` + `HearthAV/`.
2. Pre-imports Pillars A, B, C, confined Python `HearthProbe`, `libhs_lex_core.so`,
   `libhs_confinement.so`, and all stdlib codecs BEFORE reading any untrusted bytes.
3. Engages irreversible Phase-2 containment via `libhs_confinement.so`:
   - Re-verifies FD 1 (`stdout`) -> `/dev/null` (RS-12).
   - Zero-path deny-all Landlock ABI v1..v10 (FS + Net TCP/UDP + IPC Scopes).
   - Strict x86-64 Seccomp-BPF filter (`AUDIT_ARCH_X86_64`, no x32, `BPF_JSET PROT_EXEC`
     W^X, explicit `EPERM` on exec/spawn/net/open/ptrace/io_uring/bpf/mount/TIOCSTI).
   - `PR_SET_MDWE` where kernel supports it.
4. Speaks strictly 4-byte big-endian length-prefixed JSON over FD 3 (req) / FD 4 (resp).
5. Scrubs raw request buffers via `explicit_bzero` after every scan and exits cleanly
   after `MAX_REQUESTS_PER_WORKER = 32`, any `T4` CRITICAL finding, or budget breach (RS-14).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import bz2
import codecs
import collections
import ctypes
import errno
import gc
import gzip
import hashlib
import html
import ipaddress
import itertools
import json
import lzma
import math
import os
import re
import struct
import sys
import tarfile
import time
import unicodedata
import urllib.parse
import zipfile
import zlib
from pathlib import Path
from typing import Any

# Pre-import codecs that may be lazily accessed during Pillar B/D analysis
import encodings.ascii  # noqa: F401
import encodings.cp1252  # noqa: F401
import encodings.hex_codec  # noqa: F401
import encodings.idna  # noqa: F401
import encodings.latin_1  # noqa: F401
import encodings.raw_unicode_escape  # noqa: F401
import encodings.rot_13  # noqa: F401
import encodings.unicode_escape  # noqa: F401
import encodings.utf_8  # noqa: F401

IPC_REQ_FD = 3
IPC_RESP_FD = 4
MAX_REQ_FRAME_BYTES = 524_288          # 512 KiB max request frame
MAX_RESP_FRAME_BYTES = 8 * 1024 * 1024 # 8 MiB max response frame
MAX_INPUT_BYTES = 262_144              # 256 KiB max paste payload
MAX_REQUESTS_PER_WORKER = 32           # RS-14 hard cap


class HsConfinementStatus(ctypes.Structure):
    _fields_ = [
        ("landlock_abi", ctypes.c_int32),
        ("landlock_active", ctypes.c_int32),
        ("seccomp_active", ctypes.c_int32),
        ("mdwe_active", ctypes.c_int32),
        ("no_new_privs", ctypes.c_int32),
        ("stdout_devnull", ctypes.c_int32),
        ("bpf_insn_count", ctypes.c_uint32),
        ("err_code", ctypes.c_int32),
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("handled_scoped", ctypes.c_uint64),
    ]


# Probe name -> C hs_probe_id mapping (used strictly under --enable-probe-ops)
_C_PROBE_IDS: dict[str, int] = {
    "open_etc_passwd": 1,
    "open_tmp_write": 2,
    "socket_tcp": 3,
    "socket_unix_abstract": 4,
    "execve": 5,
    "execveat": 6,
    "fork": 7,
    "clone": 8,
    "ioctl_tiocsti": 9,
    "ioctl_tioclinux": 10,
    "mmap_rwx": 11,
    "mprotect_rwx": 12,
    "pkey_mprotect_rwx": 13,
    "ptrace": 14,
    "pidfd_open": 15,
    "memfd_create": 16,
    "io_uring_setup": 17,
    "bpf": 18,
    "unshare": 19,
    "mount": 20,
    "x32_abi": 21,
    "open_proc_self_mem": 22,
    "openat2": 23,
    "userfaultfd": 24,
    "perf_event_open": 25,
    "process_vm_readv": 26,
    "unlinkat": 27,
    "connect": 28,
    "bind": 29,
    "socketpair": 30,
    "prctl_dumpable_1": 31,
    "sysv_shmget": 32,
    "personality": 33,
    "add_key": 34,
    "memfd_secret": 35,
    "process_madvise": 36,
}

MAX_IPC_JSON_DEPTH = 64
MAX_IPC_OUT_DEPTH = 32  # Keep worker responses safely under Ring-1's strict 64-depth DoS cap


def _bound_json_depth_for_ipc(obj: Any, *, max_depth: int = MAX_IPC_OUT_DEPTH, _depth: int = 0) -> Any:
    """Bound arbitrary nested subtrees (e.g., 120-level Bash subshell ASTs) inside worker
    IPC responses so deep adversarial Bash ASTs never trip Ring-1's MAX_IPC_JSON_DEPTH=64
    DoS guard while preserving all security verdicts, effects, IOCs, and telemetry."""
    if isinstance(obj, dict):
        if _depth >= max_depth:
            return {"_ipc_depth_pruned": True, "kind": str(obj.get("kind", "dict"))}
        out: dict[str, Any] = {}
        for k, v in obj.items():
            # Raw Pillar A AST is only consumed inside the worker (Pillars B/C/D);
            # cap its IPC serialization depth aggressively so deep subshell bombs never blow depth.
            if k == "ast" and isinstance(v, dict):
                out[k] = _bound_json_depth_for_ipc(v, max_depth=min(max_depth, _depth + 8), _depth=_depth + 1)
            else:
                out[k] = _bound_json_depth_for_ipc(v, max_depth=max_depth, _depth=_depth + 1)
        return out
    if isinstance(obj, list):
        if _depth >= max_depth:
            return [{"_ipc_depth_pruned": True, "omitted_items": len(obj)}]
        return [_bound_json_depth_for_ipc(item, max_depth=max_depth, _depth=_depth + 1) for item in obj]
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {token!r}")


def _loads_bounded_json(raw_bytes: bytes | bytearray, max_depth: int = MAX_IPC_JSON_DEPTH) -> dict[str, Any]:
    depth = 0
    in_str = False
    escaped = False
    for b in raw_bytes:
        if in_str:
            if escaped:
                escaped = False
            elif b == 92:  # '\\'
                escaped = True
            elif b == 34:  # '"'
                in_str = False
            continue
        if b == 34:
            in_str = True
        elif b == 123 or b == 91:  # '{' or '['
            depth += 1
            if depth > max_depth:
                raise ValueError(f"IPC JSON nesting depth exceeds {max_depth}")
        elif b == 125 or b == 93:  # '}' or ']'
            if depth > 0:
                depth -= 1
    obj = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_json_constant)
    if not isinstance(obj, dict):
        raise ValueError("IPC request frame was not a JSON object")
    return obj


def _read_exact(fd: int, n: int) -> bytes | None:
    chunks = bytearray()
    while len(chunks) < n:
        try:
            part = os.read(fd, n - len(chunks))
        except InterruptedError:
            continue
        if not part:
            if not chunks:
                return None
            raise EOFError(f"Truncated IPC read: got {len(chunks)} of {n} bytes")
        chunks.extend(part)
    return bytes(chunks)


def _write_exact(fd: int, data: bytes) -> None:
    view = memoryview(data)
    offset = 0
    total = len(view)
    while offset < total:
        try:
            written = os.write(fd, view[offset:])
        except InterruptedError:
            continue
        if written <= 0:
            raise BrokenPipeError("IPC pipe write returned 0")
        offset += written


def _read_frame(fd: int) -> bytes | None:
    hdr = _read_exact(fd, 4)
    if hdr is None:
        return None
    (length,) = struct.unpack(">I", hdr)
    if length == 0 or length > MAX_REQ_FRAME_BYTES:
        raise ValueError(f"Invalid IPC request frame length: {length}")
    body = _read_exact(fd, length)
    if body is None:
        raise EOFError("EOF while reading IPC request body")
    return body


def _write_frame(fd: int, payload_obj: dict[str, Any]) -> None:
    raw = json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_RESP_FRAME_BYTES:
        raise ValueError(f"IPC response frame exceeds {MAX_RESP_FRAME_BYTES} bytes")
    _write_exact(fd, struct.pack(">I", len(raw)) + raw)


def _load_confinement_lib(blue_dir: Path) -> ctypes.CDLL:
    so_path = blue_dir / "libhs_confinement.so"
    if not so_path.is_file():
        raise FileNotFoundError(f"Missing confinement library: {so_path}")
    lib = ctypes.CDLL(str(so_path), use_errno=True)

    lib.hs_engage_phase2_confinement.argtypes = [
        ctypes.c_int,
        ctypes.c_int,
        ctypes.POINTER(HsConfinementStatus),
    ]
    lib.hs_engage_phase2_confinement.restype = ctypes.c_int

    lib.hs_explicit_bzero.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.hs_explicit_bzero.restype = None

    lib.hs_lock_dumpable.argtypes = []
    lib.hs_lock_dumpable.restype = ctypes.c_int

    lib.hs_run_confinement_probe.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
    lib.hs_run_confinement_probe.restype = ctypes.c_int
    return lib


def _scrub_bytearray(lib_conf: ctypes.CDLL, buf: bytearray) -> None:
    n = len(buf)
    if n <= 0:
        return
    arr_type = ctypes.c_char * n
    c_view = arr_type.from_buffer(buf)
    lib_conf.hs_explicit_bzero(ctypes.addressof(c_view), n)


def _errno_name(code: int) -> str:
    return errno.errorcode.get(code, f"ERRNO_{code}")


def _handle_probe_boundary(
    lib_conf: ctypes.CDLL,
    req: dict[str, Any],
) -> dict[str, Any]:
    probe_name = str(req.get("probe", ""))
    if probe_name in _C_PROBE_IDS:
        pid_id = _C_PROBE_IDS[probe_name]
        c_err = ctypes.c_int(0)
        rc = int(lib_conf.hs_run_confinement_probe(pid_id, ctypes.byref(c_err)))
        err_val = int(c_err.value)
        return {
            "probe": probe_name,
            "blocked": rc == 1,
            "rc": rc,
            "errno": err_val,
            "errno_name": _errno_name(err_val) if err_val else "OK",
        }

    if probe_name == "env_canary_check":
        canary_key = str(req.get("canary_key", "HS_PARENT_SECRET_CANARY"))
        present = canary_key in os.environ
        return {
            "probe": probe_name,
            "blocked": not present,
            "canary_present": present,
            "env_keys": sorted(os.environ.keys()),
        }

    if probe_name == "stdout_write_test":
        # Writing ANSI/OSC52 to FD 1 must sink harmlessly into /dev/null
        written = os.write(1, b"\x1b]52;c;c2VjcmV0\x07")
        return {
            "probe": probe_name,
            "blocked": True,
            "bytes_sunk": int(written),
        }

    if probe_name == "memory_bomb_test":
        alloc_mib = int(req.get("alloc_mib", 512))
        try:
            blob = bytearray(alloc_mib * 1024 * 1024)
            # Touch pages so kernel commits/checks virtual space
            for off in range(0, len(blob), 4096):
                blob[off] = 1
            del blob
            return {
                "probe": probe_name,
                "blocked": False,
                "detail": f"Allocated {alloc_mib} MiB unexpectedly",
            }
        except MemoryError:
            return {
                "probe": probe_name,
                "blocked": True,
                "errno_name": "ENOMEM",
                "detail": f"RLIMIT_AS blocked {alloc_mib} MiB allocation (MemoryError)",
            }

    if probe_name == "cpu_spin_test":
        # Deliberately spin to verify parent wall-clock SIGKILL / RLIMIT_CPU watchdog
        x = 0
        while True:
            x = (x + 1) & 0xFFFFFFFF

    if probe_name == "sleep_hang_test":
        secs = float(req.get("seconds", 10.0))
        time.sleep(secs)
        return {"probe": probe_name, "blocked": False, "detail": "sleep finished"}

    if probe_name == "canary_isolation_check":
        # Inspect worker globals to confirm zero cross-request secret caching
        canary = str(req.get("canary", ""))
        leaked = False
        if canary:
            for k, v in list(globals().items()):
                if isinstance(v, str) and canary in v:
                    leaked = True
                    break
        return {
            "probe": probe_name,
            "blocked": not leaked,
            "canary_leaked": leaked,
        }

    return {
        "probe": probe_name,
        "blocked": False,
        "error": f"Unknown probe: {probe_name}",
    }


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthShell Confined Sandbox Worker")
    parser.add_argument("--blue-dir", required=True)
    parser.add_argument("--hearthav-dir", default="")
    parser.add_argument("--enable-probe-ops", action="store_true")
    parser.add_argument("--max-requests", type=int, default=MAX_REQUESTS_PER_WORKER)
    args = parser.parse_args(argv)

    blue_dir = Path(args.blue_dir).resolve()
    max_requests = max(1, min(int(args.max_requests), MAX_REQUESTS_PER_WORKER))

    if str(blue_dir) not in sys.path:
        sys.path.insert(0, str(blue_dir))

    # 1. Pre-import Pillars A + B + C + confined Python HearthProbe BEFORE Phase-2 lockdown
    import hearthshell_deobf as hs_deobf  # noqa: F401
    import hearthshell_lex as hs_lex
    import hearthshell_parser as hs_parser  # noqa: F401
    import hearthshell_probe_bridge as hs_probe
    import hearthshell_translate as hs_translate

    # Force-load libhs_lex_core.so before filesystem access is revoked
    hs_lex.load_lib(auto_build=False)

    # Warm up Python HearthProbe (loads hearthprobe*.py + inspection.py while Phase-1 RO allows it)
    _ = hs_probe.run_python_hearthprobe_bytes(b"echo warmup", "warmup.sh")
    _ = hs_probe.run_python_hearthprobe_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56, "warmup.elf")

    # Load native confinement shared library
    lib_conf = _load_confinement_lib(blue_dir)

    # 2. Engage IRREVERSIBLE Phase-2 Landlock (zero-path) + Seccomp-BPF + MDWE + FD1 -> /dev/null
    conf_status = HsConfinementStatus()
    rc = int(lib_conf.hs_engage_phase2_confinement(1, 1, ctypes.byref(conf_status)))
    if (
        rc != 0
        or conf_status.landlock_active != 1
        or conf_status.seccomp_active != 1
        or conf_status.no_new_privs != 1
    ):
        os._exit(91)

    confinement_meta: dict[str, Any] = {
        "landlock_abi": int(conf_status.landlock_abi),
        "landlock_active": bool(conf_status.landlock_active),
        "seccomp_active": bool(conf_status.seccomp_active),
        "mdwe_active": bool(conf_status.mdwe_active),
        "no_new_privs": bool(conf_status.no_new_privs),
        "stdout_devnull": bool(conf_status.stdout_devnull),
        "bpf_insn_count": int(conf_status.bpf_insn_count),
        "handled_access_fs": int(conf_status.handled_access_fs),
        "handled_access_net": int(conf_status.handled_access_net),
        "handled_scoped": int(conf_status.handled_scoped),
        "python_isolated_mode": bool(sys.flags.isolated),
        "python_dont_write_bytecode": bool(sys.flags.dont_write_bytecode),
    }

    # 3. Signal readiness to parent broker (parent will attest /proc/<pid>/status + /proc/<pid>/fd)
    _write_frame(
        IPC_RESP_FD,
        {
            "schema_version": "hearthshell.ipc.v1",
            "op": "ready",
            "pid": os.getpid(),
            "max_requests": max_requests,
            "worker_confinement": confinement_meta,
        },
    )

    # 4. Strict request loop on FD 3 -> FD 4
    requests_served = 0
    while True:
        try:
            raw_frame = _read_frame(IPC_REQ_FD)
        except Exception:
            os._exit(92)
        if raw_frame is None:
            # Parent closed request pipe cleanly
            os._exit(0)

        req_buf = bytearray(raw_frame)
        try:
            req = _loads_bounded_json(req_buf)
        except Exception as exc:
            _scrub_bytearray(lib_conf, req_buf)
            _write_frame(
                IPC_RESP_FD,
                {
                    "schema_version": "hearthshell.ipc.v1",
                    "request_id": "",
                    "status": "error",
                    "error": f"Malformed IPC JSON: {type(exc).__name__}",
                    "worker_will_exit": True,
                    "worker_exit_reason": "malformed_request",
                },
            )
            os._exit(93)
        finally:
            _scrub_bytearray(lib_conf, req_buf)
            del req_buf

        req_id = str(req.get("request_id", ""))
        op = str(req.get("op", ""))

        if op == "shutdown":
            _write_frame(
                IPC_RESP_FD,
                {
                    "schema_version": "hearthshell.ipc.v1",
                    "request_id": req_id,
                    "op": "shutdown",
                    "status": "ok",
                    "worker_will_exit": True,
                    "worker_exit_reason": "shutdown",
                },
            )
            os._exit(0)

        if op == "lock_dumpable":
            drc = int(lib_conf.hs_lock_dumpable())
            if drc != 0:
                os._exit(94)
            _write_frame(
                IPC_RESP_FD,
                {
                    "schema_version": "hearthshell.ipc.v1",
                    "request_id": req_id,
                    "op": "lock_dumpable",
                    "status": "ok",
                    "dumpable_zero": True,
                    "worker_will_exit": False,
                },
            )
            continue

        if op == "ping":
            _write_frame(
                IPC_RESP_FD,
                {
                    "schema_version": "hearthshell.ipc.v1",
                    "request_id": req_id,
                    "op": "ping",
                    "status": "ok",
                    "pid": os.getpid(),
                    "requests_served": requests_served,
                    "max_requests": max_requests,
                    "worker_confinement": confinement_meta,
                    "worker_will_exit": False,
                },
            )
            continue

        if op == "probe_boundary":
            if not args.enable_probe_ops:
                _write_frame(
                    IPC_RESP_FD,
                    {
                        "schema_version": "hearthshell.ipc.v1",
                        "request_id": req_id,
                        "op": "probe_boundary",
                        "status": "error",
                        "error": "probe_boundary disabled in production worker",
                        "worker_will_exit": False,
                    },
                )
                continue
            probe_res = _handle_probe_boundary(lib_conf, req)
            _write_frame(
                IPC_RESP_FD,
                {
                    "schema_version": "hearthshell.ipc.v1",
                    "request_id": req_id,
                    "op": "probe_boundary",
                    "status": "ok",
                    "result": probe_res,
                    "worker_will_exit": False,
                },
            )
            continue

        if op == "inspect":
            t0 = time.perf_counter()
            payload_b64 = str(req.get("payload_b64", ""))
            include_rust_views = bool(req.get("include_rust_views", True))
            compact = bool(req.get("compact", False))
            payload_ba = bytearray()
            req_cbuf = None
            try:
                decoded = base64.b64decode(payload_b64.encode("ascii"), validate=True)
                truncated_over_cap = len(decoded) > MAX_INPUT_BYTES
                if truncated_over_cap:
                    decoded = decoded[:MAX_INPUT_BYTES]
                payload_ba = bytearray(decoded)
                if payload_ba:
                    req_cbuf = ctypes.create_string_buffer(bytes(payload_ba), len(payload_ba))
                raw_bytes = bytes(payload_ba)
                del decoded

                t_c0 = time.perf_counter()
                pc = hs_translate.analyze_pillar_c(raw_bytes)
                t_c1 = time.perf_counter()

                report = hs_probe.analyze_pillar_d(
                    raw_bytes,
                    enable_rust_worker=False,
                    pillar_c_report=pc,
                )
                t_d1 = time.perf_counter()

                rust_scan_views: list[dict[str, Any]] = []
                if include_rust_views:
                    pb_dict = pc["pillar_b"]
                    pa_dict = pb_dict["pillar_a"]
                    views, _, _ = hs_probe.build_probe_views(raw_bytes, pa_dict, pb_dict, pc)
                    for v in views:
                        rust_scan_views.append(
                            {
                                "view_id": v.view_id,
                                "kind": v.kind,
                                "filename_hint": v.filename_hint,
                                "sha256": v.sha256,
                                "source_desc": v.source_desc,
                                "target_hint": v.target_hint,
                                "size_bytes": len(v.data),
                                "data_b64": base64.b64encode(v.data).decode("ascii"),
                            }
                        )

                if compact:
                    report = {k: v for k, v in report.items() if k != "pillar_b"}
                else:
                    report = _bound_json_depth_for_ipc(report)

                requests_served += 1
                tier = str(report.get("tier", "T0"))
                pb_flags = pc.get("pillar_b", {}).get("budget_flags", [])
                bomb_flag = bool(report.get("probe_bridge", {}).get("decompression_bomb_detected"))
                budget_hit = bool(pb_flags) or bomb_flag or truncated_over_cap

                exit_reason: str | None = None
                if tier == "T4":
                    exit_reason = "t4_critical"
                elif budget_hit:
                    exit_reason = "budget_exceeded"
                elif requests_served >= max_requests:
                    exit_reason = "max_requests_reached"

                worker_total_ms = round((time.perf_counter() - t0) * 1000.0, 4)
                resp_obj: dict[str, Any] = {
                    "schema_version": "hearthshell.ipc.v1",
                    "request_id": req_id,
                    "op": "inspect",
                    "status": "ok",
                    "pid": os.getpid(),
                    "requests_served": requests_served,
                    "truncated_over_256kib": truncated_over_cap,
                    "buffer_scrubbed": True,
                    "worker_will_exit": exit_reason is not None,
                    "worker_exit_reason": exit_reason,
                    "timing_ms": {
                        "pillars_abc_ms": round((t_c1 - t_c0) * 1000.0, 4),
                        "pillar_d_python_ms": round((t_d1 - t_c1) * 1000.0, 4),
                        "worker_total_ms": worker_total_ms,
                    },
                    "result": report,
                    "rust_scan_views": rust_scan_views,
                    "error": None,
                }
            except Exception as exc:
                requests_served += 1
                exit_reason = "worker_exception"
                resp_obj = {
                    "schema_version": "hearthshell.ipc.v1",
                    "request_id": req_id,
                    "op": "inspect",
                    "status": "error",
                    "pid": os.getpid(),
                    "requests_served": requests_served,
                    "buffer_scrubbed": True,
                    "worker_will_exit": True,
                    "worker_exit_reason": exit_reason,
                    "result": None,
                    "rust_scan_views": [],
                    "error": f"{type(exc).__name__}: {exc}",
                }
            finally:
                # RS-14: Mandatory explicit_bzero scrub of request buffers after every scan
                if req_cbuf is not None:
                    lib_conf.hs_explicit_bzero(ctypes.addressof(req_cbuf), len(req_cbuf))
                    req_cbuf = None
                _scrub_bytearray(lib_conf, payload_ba)
                payload_ba.clear()
                req.clear()
                gc.collect()

            _write_frame(IPC_RESP_FD, resp_obj)
            if resp_obj.get("worker_will_exit"):
                os._exit(0)
            continue

        _write_frame(
            IPC_RESP_FD,
            {
                "schema_version": "hearthshell.ipc.v1",
                "request_id": req_id,
                "op": op,
                "status": "error",
                "error": f"Unknown op: {op}",
                "worker_will_exit": False,
            },
        )


if __name__ == "__main__":
    raise SystemExit(_main())
