#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Experiment 2: Live Process Tree, Spatial 'What & Where' Telemetry & Secret Redaction.

Spawns a benign 6-process subtree inside the sandbox, inspects it via a prototype
on-request process snapshotter, cleans up all child processes in `try...finally`,
and measures:
  - Full PPID tree reconstruction + thread count + Linux 6.4+ Kthread/Seccomp/NoNewPrivs/CapEff
  - TOCTOU identity pinning via (pid, starttime_ticks, exe_dev_ino) + os.pidfd_open
  - Spatial 'where it does it' correlation: cwd, open files bucketed semantically,
    /proc/net/{tcp,tcp6,unix} socket-inode matching, and cross-PID pipe:[inode] peer linking
  - Deterministic Zoom-0 and Zoom-1 plain-English realization
  - Strict 0% secret leakage verification on mock CLI tokens/JWTs/AWS keys
  - Per-process snapshot latency and projected scaling to a 250-process desktop
"""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[4]
for _sub in ("hearthshell", "scanning", "monitoring", "audit_policy"):
    _p = str(REPO_ROOT / "HearthAV" / "src" / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hearthshell_atlas as hs_atlas  # noqa: E402
import hearthshell_lex as hs_lex  # noqa: E402

OUT_PATH = Path(__file__).resolve().parents[1] / "reports" / "exp2_results.json"

# Mock secret markers (strictly synthetic test values — MUST NOT appear in outputs)
MOCK_CLI_SECRET = "sk-TEST_SECRET_9999"
MOCK_JWT_SECRET = "MOCK_JWT_ABC_1234567890"
MOCK_AWS_SECRET = "AKIAIOSFODNN7EXAMPLE"

_SECRET_FLAG_RE = re.compile(
    r"(?i)(--?(?:token|secret|password|passwd|api[-_]?key|auth|bearer|credential|key)[=\s]+)([^\s'\"]+)"
)
_BEARER_RE = re.compile(r"(?i)(authorization:\s*bearer\s+)([^\s'\"]+)")
_KEY_VAL_SECRET_RE = re.compile(r"(?i)\b(sk-[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b")


def redact_secrets(text: str) -> tuple[str, int]:
    """Redact credentials, bearer tokens, and known API key patterns before display."""
    redactions = 0

    def _sub_flag(m: re.Match[str]) -> str:
        nonlocal redactions
        redactions += 1
        return f"{m.group(1)}[REDACTED]"

    s = _SECRET_FLAG_RE.sub(_sub_flag, text)
    s = _BEARER_RE.sub(_sub_flag, s)

    def _sub_tok(_: re.Match[str]) -> str:
        nonlocal redactions
        redactions += 1
        return "[REDACTED_KEY]"

    s = _KEY_VAL_SECRET_RE.sub(_sub_tok, s)
    return s, redactions


_TCP_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
    "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
    "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}


def _decode_ipv4(hex_addr: str) -> str:
    try:
        raw = bytes.fromhex(hex_addr)
        if len(raw) == 4:
            return str(ipaddress.IPv4Address(raw[::-1]))
    except ValueError:
        pass
    return hex_addr


def _decode_ipv6(hex_addr: str) -> str:
    try:
        raw = bytes.fromhex(hex_addr)
        if len(raw) == 16:
            # Linux /proc/net/tcp6 stores 4 little-endian 32-bit words
            be = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
            return str(ipaddress.IPv6Address(be))
    except ValueError:
        pass
    return hex_addr


def parse_net_tables() -> dict[str, dict[str, Any]]:
    """Build inode -> socket endpoint metadata map from /proc/net/{tcp,tcp6,udp,unix}."""
    inode_map: dict[str, dict[str, Any]] = {}
    for proto, path, v6 in (
        ("tcp", "/proc/net/tcp", False),
        ("tcp6", "/proc/net/tcp6", True),
        ("udp", "/proc/net/udp", False),
    ):
        try:
            lines = Path(path).read_text(encoding="ascii", errors="ignore").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10:
                continue
            l_ip, l_p = parts[1].split(":", 1)
            r_ip, r_p = parts[2].split(":", 1)
            state = _TCP_STATES.get(parts[3], parts[3])
            inode = parts[9]
            dec = _decode_ipv6 if v6 else _decode_ipv4
            inode_map[inode] = {
                "proto": proto,
                "local": f"{dec(l_ip)}:{int(l_p, 16)}",
                "remote": f"{dec(r_ip)}:{int(r_p, 16)}",
                "state": state,
            }
    try:
        ulines = Path("/proc/net/unix").read_text(encoding="ascii", errors="ignore").splitlines()[1:]
        for line in ulines:
            parts = line.split()
            if len(parts) >= 7:
                inode = parts[6]
                upath = parts[7] if len(parts) > 7 else "(unnamed)"
                inode_map[inode] = {"proto": "unix", "path": upath, "state": "UNIX"}
    except OSError:
        pass
    return inode_map


def _parse_stat(raw: str) -> dict[str, Any]:
    rpar = raw.rfind(")")
    if rpar < 0:
        return {}
    lpar = raw.find("(")
    comm = raw[lpar + 1:rpar] if lpar >= 0 else ""
    rest = raw[rpar + 2:].split()
    return {
        "comm": comm,
        "state": rest[0] if len(rest) > 0 else "?",
        "ppid": int(rest[1]) if len(rest) > 1 and rest[1].lstrip("-").isdigit() else 0,
        "starttime_ticks": rest[19] if len(rest) > 19 else "0",
    }


def _parse_status(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in raw.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def _bucket_path(target: str) -> str:
    if target.startswith("pipe:["):
        return "pipes"
    if target.startswith("socket:["):
        return "sockets"
    if target.startswith(("anon_inode:", "memfd:")):
        return "special_fd"
    if target.startswith(("/dev/", "/proc/", "/sys/")):
        return "devices_special"
    if target.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
        return "temp_workspace"
    if target.startswith(("/usr/", "/lib/", "/etc/")):
        return "system_files"
    if target.startswith("/home/"):
        return "home_files"
    return "other_files"


def snapshot_pid(
    pid: int,
    net_map: dict[str, dict[str, Any]],
    atlas: hs_atlas.HearthShellAtlas,
    pipe_writers: dict[str, list[int]],
    pipe_readers: dict[str, list[int]],
) -> dict[str, Any] | None:
    """Capture TOCTOU-pinned process snapshot with spatial 'what & where' metadata."""
    base = Path(f"/proc/{pid}")
    t0 = time.perf_counter_ns()
    pidfd = -1
    pidfd_ok = False
    try:
        pidfd = os.pidfd_open(pid, 0)
        pidfd_ok = True
    except OSError:
        pass
    try:
        stat1 = _parse_stat((base / "stat").read_text(encoding="utf-8", errors="replace"))
        status = _parse_status((base / "status").read_text(encoding="utf-8", errors="replace"))
        try:
            exe = os.readlink(base / "exe")
        except OSError:
            exe = ""
        try:
            exe_st = os.stat(base / "exe")
            exe_dev_ino = f"{exe_st.st_dev}:{exe_st.st_ino}"
        except OSError:
            exe_dev_ino = ""
        try:
            cwd = os.readlink(base / "cwd")
        except OSError:
            cwd = ""
        try:
            raw_cmd = (base / "cmdline").read_bytes()
            cmd_parts = [p.decode("utf-8", errors="replace") for p in raw_cmd.split(b"\x00") if p]
            raw_cmdline = " ".join(cmd_parts)
        except OSError:
            raw_cmdline = ""

        # Redact secrets before storing or displaying anything
        safe_cmdline, redaction_count = redact_secrets(raw_cmdline)
        safe_cmdline_disp, _ = hs_lex.escape_display(safe_cmdline[:220], escape_pango_xml=True)

        # Open FDs & pipe/socket resolution
        buckets: dict[str, list[str]] = defaultdict(list)
        sockets: list[dict[str, Any]] = []
        pipes: list[dict[str, str]] = []
        fd_dir = base / "fd"
        fd_count = 0
        try:
            with os.scandir(fd_dir) as it:
                for ent in it:
                    fd_count += 1
                    try:
                        target = os.readlink(ent.path)
                    except OSError:
                        continue
                    b = _bucket_path(target)
                    if len(buckets[b]) < 8:
                        buckets[b].append(target)
                    if target.startswith("socket:[") and target.endswith("]"):
                        ino = target[8:-1]
                        meta = net_map.get(ino, {"proto": "unknown", "state": "UNKNOWN"})
                        sockets.append({"fd": ent.name, "inode": ino, **meta})
                    elif target.startswith("pipe:[") and target.endswith("]"):
                        ino = target[6:-1]
                        mode = "rw"
                        try:
                            fdinfo = (base / "fdinfo" / ent.name).read_text(encoding="ascii", errors="ignore")
                            for line in fdinfo.splitlines():
                                if line.startswith("flags:"):
                                    fl = int(line.split()[1], 8)
                                    acc = fl & 3
                                    mode = "read" if acc == 0 else ("write" if acc == 1 else "rw")
                        except OSError:
                            pass
                        if mode in ("write", "rw"):
                            pipe_writers[ino].append(pid)
                        if mode in ("read", "rw"):
                            pipe_readers[ino].append(pid)
                        pipes.append({"fd": ent.name, "inode": ino, "mode": mode})
        except OSError:
            pass

        # Post-read TOCTOU identity re-check
        stat2 = _parse_stat((base / "stat").read_text(encoding="utf-8", errors="replace"))
        toctou_stable = (stat1.get("starttime_ticks") == stat2.get("starttime_ticks"))

        # Check env ONLY for existence of sensitive names (never retain values!)
        env_redacted_keys = 0
        try:
            raw_env = (base / "environ").read_bytes()
            for entry in raw_env.split(b"\x00"):
                if b"=" in entry:
                    k = entry.split(b"=", 1)[0].decode("ascii", errors="ignore").upper()
                    if any(tok in k for tok in ("SECRET", "TOKEN", "PASSWORD", "API_KEY", "AUTH")):
                        env_redacted_keys += 1
        except OSError:
            pass

        exe_base = os.path.basename(exe) if exe else stat1.get("comm", "")
        spec = atlas.lookup_cmd(exe_base)
        what_short = spec.summary if spec else f"runs {exe_base}"

        # Deterministic Zoom-0 and Zoom-1 plain-English explanations
        z0 = f"{exe_base} (PID {pid}): {what_short}."
        if sockets:
            s_desc = [
                f"{s.get('proto', '?').upper()} {s.get('state', '')} {s.get('local', s.get('path', ''))}"
                + (f" -> {s['remote']}" if s.get("remote") and s.get("remote") != "0.0.0.0:0" else "")
                for s in sockets[:3]
            ]
            z0 += f" Active network/IPC: {', '.join(s_desc)}."
        z1 = (
            f"Runs from {exe or 'unknown path'} inside working directory {cwd or 'unknown'} "
            f"with {status.get('Threads', '1')} thread(s) and {fd_count} open descriptor(s). "
            f"Security posture: Kthread={status.get('Kthread', 'n/a')}, "
            f"NoNewPrivs={status.get('NoNewPrivs', 'n/a')}, Seccomp={status.get('Seccomp', 'n/a')}, "
            f"CapEff={status.get('CapEff', 'n/a')}, TracerPid={status.get('TracerPid', 'n/a')}."
        )

        elapsed_us = (time.perf_counter_ns() - t0) / 1000.0
        return {
            "pid": pid,
            "ppid": stat1.get("ppid", 0),
            "comm": stat1.get("comm", ""),
            "exe": exe,
            "pin": {"pid": pid, "starttime_ticks": stat1.get("starttime_ticks"), "exe_dev_ino": exe_dev_ino},
            "pidfd_opened": pidfd_ok,
            "toctou_stable": toctou_stable,
            "cwd": cwd,
            "threads": int(status.get("Threads", "1")) if status.get("Threads", "1").isdigit() else 1,
            "kthread": status.get("Kthread", "n/a"),
            "no_new_privs": status.get("NoNewPrivs", "n/a"),
            "seccomp": status.get("Seccomp", "n/a"),
            "cap_eff": status.get("CapEff", "n/a"),
            "tracer_pid": status.get("TracerPid", "n/a"),
            "safe_cmdline": safe_cmdline_disp,
            "cmdline_redactions": redaction_count,
            "env_sensitive_keys_detected_not_logged": env_redacted_keys,
            "fd_count": fd_count,
            "fd_buckets": {k: len(v) for k, v in buckets.items()},
            "sample_temp_files": buckets.get("temp_workspace", [])[:4],
            "sockets": sockets,
            "pipes": pipes,
            "pipe_peers": [],
            "zoom0": z0,
            "zoom1": z1,
            "snapshot_us": round(elapsed_us, 1),
        }
    except OSError:
        return None
    finally:
        if pidfd >= 0:
            try:
                os.close(pidfd)
            except OSError:
                pass


def main() -> int:
    atlas = hs_atlas.get_atlas()
    procs: list[subprocess.Popen[bytes]] = []
    server_sock: socket.socket | None = None
    tmp = tempfile.TemporaryDirectory(prefix="hearthproc_exp2_")
    tmp_dir = Path(tmp.name)
    data_file = tmp_dir / "workspace_notes.txt"
    data_file.write_text("benign local workspace file\n", encoding="utf-8")

    try:
        # 1. Parent bash pipeline: python3 producer | python3 consumer
        p_pipe = subprocess.Popen(
            [
                "bash", "-c",
                "python3 -c 'import time, sys; sys.stdout.write(\"ping\\n\"); sys.stdout.flush(); time.sleep(20)' | "
                "python3 -c 'import time, sys; _ = sys.stdin.readline(); time.sleep(20)'",
            ],
            cwd=str(tmp_dir),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(p_pipe)

        # 2. Loopback TCP server + client (ephemeral port on 127.0.0.1)
        port_file = tmp_dir / "srv_port.txt"
        srv_code = (
            "import socket, time, pathlib; "
            "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(2); "
            f"pathlib.Path({str(port_file)!r}).write_text(str(s.getsockname()[1])); "
            "conn, _ = s.accept(); time.sleep(20)"
        )
        p_srv = subprocess.Popen([sys.executable, "-c", srv_code], cwd=str(tmp_dir))
        procs.append(p_srv)
        for _ in range(50):
            if port_file.is_file() and port_file.read_text().strip().isdigit():
                break
            time.sleep(0.05)
        port = int(port_file.read_text().strip())

        cli_code = (
            f"import socket, time; c = socket.create_connection(('127.0.0.1', {port}), timeout=3); "
            "time.sleep(20)"
        )
        p_cli = subprocess.Popen([sys.executable, "-c", cli_code], cwd=str(tmp_dir))
        procs.append(p_cli)

        # 3. File-I/O worker holding open read/write file in workspace
        io_code = (
            f"import time; f = open({str(data_file)!r}, 'r+'); f.seek(0); "
            "time.sleep(20)"
        )
        p_io = subprocess.Popen([sys.executable, "-c", io_code], cwd=str(tmp_dir))
        procs.append(p_io)

        # 4. Secret-bearing worker (CLI token + JWT + AWS env var)
        sec_env = dict(os.environ)
        sec_env["AWS_SECRET_ACCESS_KEY"] = MOCK_AWS_SECRET
        sec_code = "import time; time.sleep(20)"
        p_sec = subprocess.Popen(
            [
                sys.executable, "-c", sec_code,
                f"--token={MOCK_CLI_SECRET}",
                f"Authorization: Bearer {MOCK_JWT_SECRET}",
            ],
            cwd=str(tmp_dir),
            env=sec_env,
        )
        procs.append(p_sec)

        # Allow children to establish sockets/pipes/FDs
        time.sleep(0.4)

        # Collect full snapshot across all visible PIDs
        t_all = time.perf_counter_ns()
        net_map = parse_net_tables()
        t_net_ms = (time.perf_counter_ns() - t_all) / 1e6

        all_pids = [int(d) for d in os.listdir("/proc") if d.isdigit()]
        pipe_writers: dict[str, list[int]] = defaultdict(list)
        pipe_readers: dict[str, list[int]] = defaultdict(list)
        snapshots: dict[int, dict[str, Any]] = {}

        for pid in sorted(all_pids):
            snap = snapshot_pid(pid, net_map, atlas, pipe_writers, pipe_readers)
            if snap is not None:
                snapshots[pid] = snap

        # Resolve cross-PID pipe peers
        pipe_edges: list[dict[str, Any]] = []
        for ino in set(pipe_writers) | set(pipe_readers):
            ws = sorted(set(pipe_writers[ino]))
            rs = sorted(set(pipe_readers[ino]))
            if ws and rs:
                for w in ws:
                    for r in rs:
                        if w != r:
                            pipe_edges.append({"inode": ino, "writer_pid": w, "reader_pid": r})
                            if w in snapshots:
                                snapshots[w]["pipe_peers"].append(f"writes pipe to PID {r} ({snapshots.get(r, {}).get('comm', '?')})")
                            if r in snapshots:
                                snapshots[r]["pipe_peers"].append(f"reads pipe from PID {w} ({snapshots.get(w, {}).get('comm', '?')})")

        total_snap_ms = (time.perf_counter_ns() - t_all) / 1e6

        # Build PPID tree rooted at our spawned processes (plus children)
        children_of: dict[int, list[int]] = defaultdict(list)
        for pid, snap in snapshots.items():
            children_of[snap["ppid"]].append(pid)

        target_pids: set[int] = set()
        stack = [p.pid for p in procs]
        while stack:
            cur = stack.pop()
            if cur in snapshots and cur not in target_pids:
                target_pids.add(cur)
                stack.extend(children_of.get(cur, []))

        subtree = [snapshots[pid] for pid in sorted(target_pids)]

        # Strict secret-leakage verification across ENTIRE serialized output
        serialized = json.dumps(subtree)
        leaked_marker_labels = [
            label
            for label, marker in (
                ("cli_marker", MOCK_CLI_SECRET),
                ("jwt_marker", MOCK_JWT_SECRET),
                ("aws_marker", MOCK_AWS_SECRET),
            )
            if marker in serialized
        ]

        # Latency statistics
        lats = sorted(s["snapshot_us"] for s in snapshots.values())
        mean_us = sum(lats) / len(lats) if lats else 0.0
        p50_us = lats[len(lats) // 2] if lats else 0.0
        p95_us = lats[min(len(lats) - 1, int(len(lats) * 0.95))] if lats else 0.0
        proj_250_ms = round((t_net_ms + (mean_us * 250.0) / 1000.0), 2)

        tcp_established_linked = sum(
            1 for s in subtree for sk in s["sockets"]
            if sk.get("proto") == "tcp" and sk.get("state") == "ESTABLISHED"
        )
        tcp_listen_linked = sum(
            1 for s in subtree for sk in s["sockets"]
            if sk.get("proto") == "tcp" and sk.get("state") == "LISTEN"
        )
        pidfd_ok_count = sum(1 for s in subtree if s["pidfd_opened"])
        toctou_ok_count = sum(1 for s in subtree if s["toctou_stable"])
        kthread_ok_count = sum(1 for s in subtree if s["kthread"] == "0")

        report: dict[str, Any] = {
            "experiment": "exp2_live_proc_inspection",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "visible_pids_total": len(snapshots),
            "spawned_subtree_pids": len(subtree),
            "latency": {
                "proc_net_parse_ms": round(t_net_ms, 3),
                "total_snapshot_ms": round(total_snap_ms, 3),
                "per_pid_mean_us": round(mean_us, 1),
                "per_pid_p50_us": round(p50_us, 1),
                "per_pid_p95_us": round(p95_us, 1),
                "projected_250_proc_tree_ms": proj_250_ms,
            },
            "invariants": {
                "pidfd_pin_success": f"{pidfd_ok_count}/{len(subtree)}",
                "toctou_stable": f"{toctou_ok_count}/{len(subtree)}",
                "kthread_flag_verified_0": f"{kthread_ok_count}/{len(subtree)}",
                "pipe_cross_pid_edges": len(pipe_edges),
                "tcp_listen_endpoints_linked": tcp_listen_linked,
                "tcp_established_endpoints_linked": tcp_established_linked,
                "temp_workspace_file_attributed": any(
                    any(str(data_file) in f for f in s["sample_temp_files"])
                    for s in subtree
                ),
                "secret_markers_leaked": leaked_marker_labels,
                "secret_leakage_pct": round(len(leaked_marker_labels) / 3.0 * 100.0, 2),
                "cli_redactions_triggered": sum(s["cmdline_redactions"] for s in subtree),
                "env_sensitive_keys_counted_not_logged": sum(
                    s["env_sensitive_keys_detected_not_logged"] for s in subtree
                ),
            },
            "pipe_edges": pipe_edges,
            "subtree": subtree,
        }
        OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        OUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"EXP2 DONE -> {OUT_PATH}")
        print(json.dumps({"latency": report["latency"], "invariants": report["invariants"]}, indent=2))
        return 0
    finally:
        if server_sock is not None:
            server_sock.close()
        for p in procs:
            try:
                p.terminate()
            except OSError:
                pass
        for p in procs:
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=2)
        tmp.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
