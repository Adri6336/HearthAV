# SPDX-License-Identifier: GPL-2.0-only
"""HearthProc v1: On-request, battery-optimized two-pass live process inspector.

Strictly user-triggered (0.0 J/hr idle energy, 0 background timers, 0 SIGSTOP,
0 swap-ins). Coordinates:
  - Pass 1 (snapshot_tree): Fast procfs PPID tree, pidfd/TOCTOU pinning,
    Linux 6.4+ Kthread: check, /proc/net socket & pipe-peer correlation,
    io_uring fdinfo detection, namespace divergence, secret redaction, and
    instant T0-T2 plain-English realization.
  - Pass 2 (stream_deep_scan): Risk-first inode-deduplicated bounded worker
    pool running HearthMem v1, HearthProbe static scan (incl. memfd/deleted
    via /proc/<pid>/exe), HearthShell Python AST inline payload inspection,
    optional hearthd cross-view delta, and provenance-calibrated risk fusion.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path, PurePosixPath
import socket
import stat
import struct
import threading
import time
from typing import Any, Callable

import hearthprobe
import hearthshell_python_ast as hs_py
from mem_inspector import LiveMemoryInspector
from proc_inspect_rules import (
    INTERPRETER_BASENAMES,
    ProcessNode,
    RiskVerdict,
    SpatialContext,
    ThreatFinding,
    _redact_inline_secrets,
    calibrate_risk_verdict,
    detect_identity_anomalies,
    realize_process_explanation,
    redact_cmdline,
    sanitize_single_line,
    summarize_environ_keys,
)
from proc_inspect_vocab import ProcessVocabOracle

MAX_PIDS = 8192
MAX_FDS = 512
MAX_CMDLINE_BYTES = 65536
MAX_ENV_BYTES = 65536
MAX_MAPS_LINES = 512
MAX_HASH_BYTES = 16 * 1024 * 1024
_HEARTHD_SOCK = Path("/run/hearthd/control")
_SENSITIVE_PATH_MARKERS = (
    "/.ssh/", "/.gnupg/", "/.aws/", "/.kube/", "/etc/shadow", "/etc/gshadow",
    "key4.db", "logins.json", "/.config/google-chrome/", "/.mozilla/firefox/",
)
_TCP_STATES_LISTEN = frozenset({"0A"})
_TCP_STATES_ESTAB = frozenset({"01"})


@dataclass
class SnapshotResult:
    nodes: dict[int, ProcessNode]
    children: dict[int, list[int]]
    ttft_ms: float
    ptrace_limited: bool
    hearthd_present: bool
    unique_exec_count: int = 0
    ttdc_ms: float = 0.0
    dram_bytes_read: int = 0
    dram_energy_j: float = 0.0


def _read_bounded(path: str | Path, max_bytes: int = 16384) -> bytes:
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return b""
    try:
        chunks: list[bytes] = []
        total = 0
        while total < max_bytes:
            buf = os.read(fd, min(8192, max_bytes - total))
            if not buf:
                break
            chunks.append(buf)
            total += len(buf)
        return b"".join(chunks)
    except OSError:
        return b""
    finally:
        os.close(fd)


def _decode_ipv4_hex(raw: str) -> str:
    try:
        ip_hex, port_hex = raw.split(":", 1)
        ip_bytes = struct.pack("<I", int(ip_hex, 16))
        return f"{socket.inet_ntop(socket.AF_INET, ip_bytes)}:{int(port_hex, 16)}"
    except Exception:
        return ""


def _decode_ipv6_hex(raw: str) -> str:
    try:
        ip_hex, port_hex = raw.split(":", 1)
        if len(ip_hex) != 32:
            return ""
        words = [struct.pack("<I", int(ip_hex[i:i + 8], 16)) for i in range(0, 32, 8)]
        return f"[{socket.inet_ntop(socket.AF_INET6, b''.join(words))}]:{int(port_hex, 16)}"
    except Exception:
        return ""


def _parse_proc_net() -> tuple[dict[str, tuple[str, str]], set[str]]:
    """Parse /proc/net/{tcp,tcp6,udp,udp6,unix} into socket_inode -> (kind, endpoint)."""
    inet_map: dict[str, tuple[str, str]] = {}
    unix_inodes: set[str] = set()
    for fname, is_v6 in (("tcp", False), ("tcp6", True), ("udp", False), ("udp6", True)):
        raw = _read_bounded(f"/proc/net/{fname}", max_bytes=256 * 1024).decode("utf-8", errors="replace")
        for line in raw.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 10:
                continue
            local_ep = _decode_ipv6_hex(parts[1]) if is_v6 else _decode_ipv4_hex(parts[1])
            remote_ep = _decode_ipv6_hex(parts[2]) if is_v6 else _decode_ipv4_hex(parts[2])
            state = parts[3]
            inode = parts[9]
            if not inode or inode == "0":
                continue
            if state in _TCP_STATES_LISTEN:
                inet_map[inode] = ("listen", local_ep)
            elif state in _TCP_STATES_ESTAB and remote_ep:
                inet_map[inode] = ("outbound", remote_ep)
            elif fname.startswith("udp") and remote_ep and not remote_ep.endswith(":0"):
                inet_map[inode] = ("outbound", remote_ep)
    raw_unix = _read_bounded("/proc/net/unix", max_bytes=256 * 1024).decode("utf-8", errors="replace")
    for line in raw_unix.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 7:
            unix_inodes.add(parts[6])
    return inet_map, unix_inodes


def _parse_stat(raw: str) -> tuple[str, str, int, int]:
    """Return (comm, state, ppid, starttime_ticks) from /proc/<pid>/stat."""
    lp = raw.find("(")
    rp = raw.rfind(")")
    if lp < 0 or rp <= lp:
        return "", "?", 0, 0
    comm = raw[lp + 1:rp]
    rest = raw[rp + 2:].split()
    state = rest[0] if rest else "?"
    ppid = int(rest[1]) if len(rest) > 1 and rest[1].isdigit() else 0
    starttime = int(rest[19]) if len(rest) > 19 and rest[19].isdigit() else 0
    return comm, state, ppid, starttime


def _parse_status(raw: str) -> dict[str, Any]:
    out: dict[str, Any] = {"kthread": 0, "seccomp": 0, "nnp": 0, "tracer_pid": 0, "cap_eff": "0"}
    for line in raw.splitlines():
        if line.startswith("Kthread:"):
            v = line.split(":", 1)[1].strip()
            out["kthread"] = 1 if v == "1" else 0
        elif line.startswith("Seccomp:"):
            v = line.split(":", 1)[1].strip()
            out["seccomp"] = int(v) if v.isdigit() else 0
        elif line.startswith("NoNewPrivs:"):
            v = line.split(":", 1)[1].strip()
            out["nnp"] = int(v) if v.isdigit() else 0
        elif line.startswith("TracerPid:"):
            v = line.split(":", 1)[1].strip()
            out["tracer_pid"] = int(v) if v.isdigit() else 0
        elif line.startswith("CapEff:"):
            out["cap_eff"] = line.split(":", 1)[1].strip()
    return out


def _bucket_path(target: str, buckets: dict[str, list[str]]) -> None:
    if any(m in target for m in _SENSITIVE_PATH_MARKERS):
        bucket = "Sensitive"
    elif target.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
        bucket = "Temp"
    elif target.startswith("/home/"):
        bucket = "Home"
    elif target.startswith(("/dev/", "/proc/", "/sys/")):
        bucket = "Devices"
    elif target.startswith("/"):
        bucket = "System"
    else:
        return
    lst = buckets.setdefault(bucket, [])
    if len(lst) < 12:
        lst.append(sanitize_single_line(target, escape_pango_xml=False, max_len=140))


def _scan_fd_dir(fd_dir: Path) -> tuple[dict[str, list[str]], list[str], list[str], int]:
    """Bounded scan of /proc/<pid>/fd returning (buckets, socket_inodes, pipe_inodes, io_uring_fds).

    Strictly caps entries at MAX_FDS and uses readlink() only (zero recursion / symlink loop immunity).
    """
    buckets: dict[str, list[str]] = {}
    sock_inodes: list[str] = []
    pipe_inodes: list[str] = []
    io_uring_fds = 0
    try:
        entries = os.scandir(str(fd_dir))
    except OSError:
        return buckets, sock_inodes, pipe_inodes, io_uring_fds
    with entries:
        for idx, entry in enumerate(entries):
            if idx >= MAX_FDS:
                break
            try:
                target = os.readlink(entry.path)
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                sock_inodes.append(target[8:-1])
            elif target.startswith("pipe:[") and target.endswith("]"):
                pipe_inodes.append(target[6:-1])
            elif "anon_inode:[io_uring]" in target or "io_uring" in target:
                io_uring_fds += 1
            elif target.startswith("/"):
                _bucket_path(target, buckets)
    return buckets, sock_inodes, pipe_inodes, io_uring_fds


def _read_ns_map(pid: int) -> dict[str, str]:
    ns: dict[str, str] = {}
    for kind in ("mnt", "pid", "net", "user", "ipc"):
        try:
            ns[kind] = os.readlink(f"/proc/{pid}/ns/{kind}")
        except OSError:
            continue
    return ns


def _read_mapped_libs(pid: int) -> list[str]:
    raw = _read_bounded(f"/proc/{pid}/maps", max_bytes=64 * 1024).decode("utf-8", errors="replace")
    libs: list[str] = []
    seen: set[str] = set()
    for line in raw.splitlines()[:MAX_MAPS_LINES]:
        if ".so" not in line:
            continue
        parts = line.split(None, 5)
        if len(parts) < 6:
            continue
        path = parts[5].strip()
        if path.startswith("/") and path not in seen:
            seen.add(path)
            libs.append(path)
            if len(libs) >= 64:
                break
    return libs


def _read_ptrace_scope_limited() -> bool:
    raw = _read_bounded("/proc/sys/kernel/yama/ptrace_scope", max_bytes=16).strip()
    return raw in (b"1", b"2", b"3")


def _probe_hearthd_present() -> bool:
    uid_dir = _HEARTHD_SOCK.parent / f"uid-{os.getuid()}"
    for cand in (_HEARTHD_SOCK, uid_dir / "alerts-v3", uid_dir / "alerts-v2", uid_dir / "alerts"):
        try:
            st = os.lstat(str(cand))
            if stat.S_ISSOCK(st.st_mode):
                return True
        except OSError:
            continue
    return False


def _pin_pidfd(pid: int) -> int | None:
    fn = getattr(os, "pidfd_open", None)
    if fn is None:
        return None
    try:
        return fn(pid, 0)
    except OSError:
        return None


def _read_exe_bytes_and_sha(exe_fd_or_path: str) -> tuple[bytes, str, int]:
    """Bounded read + SHA-256 of executable path or `/proc/<pid>/exe` magic link."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    if not exe_fd_or_path.startswith("/proc/"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(exe_fd_or_path, flags)
    except OSError:
        return b"", "", 0
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_HASH_BYTES:
            return b"", "", 0
        h = hashlib.sha256()
        chunks: list[bytes] = []
        total = 0
        while total < MAX_HASH_BYTES:
            buf = os.read(fd, min(65536, MAX_HASH_BYTES - total))
            if not buf:
                break
            chunks.append(buf)
            h.update(buf)
            total += len(buf)
        return b"".join(chunks), h.hexdigest(), total
    except OSError:
        return b"", "", 0
    finally:
        os.close(fd)


def _hash_exe(exe_fd_or_path: str) -> tuple[str, int]:
    """Bounded SHA-256 read of executable path (returns hex_digest, bytes_read)."""
    _data, digest, total = _read_exe_bytes_and_sha(exe_fd_or_path)
    return digest, total


def _analyze_inline_python(argv: list[str]) -> list[ThreatFinding]:
    """Inspect inline python -c/-ec/-uc payloads via HearthShell Python AST (RC-11)."""
    code = ""
    for i, arg in enumerate(argv[:24]):
        if arg == "--":
            break
        if (arg == "-c" or (arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:])) and i + 1 < len(argv):
            code = argv[i + 1]
            break
    if not code or len(code) > 32768:
        return []
    try:
        res = hs_py.analyze_python_code(code, source_binary="python3")
    except Exception:
        return []
    findings: list[ThreatFinding] = []
    for eff in res.get("effects", []):
        if eff.get("is_threat"):
            sev = str(eff.get("severity", "HIGH")).upper()
            findings.append(ThreatFinding(
                "lotl.python_ast_payload",
                sev if sev in ("LOW", "MEDIUM", "HIGH", "CRITICAL") else "HIGH",
                "Inline Python code looks risky",
                sanitize_single_line(_redact_inline_secrets(str(eff.get("summary", "Inline Python script uses risky system actions."))), escape_pango_xml=False, max_len=180),
                "T1059.006",
                sanitize_single_line(_redact_inline_secrets(str(eff.get("evidence", "py_ast"))), escape_pango_xml=False, max_len=64),
            ))
    return findings


def evaluate_synthetic_process(item: dict[str, Any], oracle: ProcessVocabOracle) -> tuple[list[ThreatFinding], RiskVerdict]:
    """Evaluate a synthetic benchmark fixture through the exact same fusion pipeline."""
    comm = str(item.get("comm", ""))
    exe = str(item.get("exe", ""))
    argv = list(item.get("argv", []))
    kflag = int(item.get("kthread_flag", 0))
    pkg = item.get("package") or oracle.lookup_package(exe)

    findings = detect_identity_anomalies(
        comm=comm,
        exe_path=exe,
        argv=argv,
        kthread_flag=kflag,
        env_hooks=item.get("env_hooks", {}),
        mapped_libs=item.get("mapped_libs", []),
        io_uring_fds=int(item.get("io_uring_fds", 0)),
        package=pkg,
        mem_findings=item.get("mem_findings", []),
        static_tier=item.get("static_tier"),
        static_code=item.get("static_code"),
        open_buckets=item.get("open_buckets", {}),
        net_outbound=item.get("net_outbound", []),
        pipe_from_net=bool(item.get("pipe_from_net", False)),
        parent_name=str(item.get("parent_name", "")),
        ns_diverged=item.get("ns_diverged", []),
        hidden_from_procfs=bool(item.get("hidden_from_procfs", False)),
    )
    exe_base = PurePosixPath(exe.split(" (deleted)", 1)[0]).name if exe else ""
    if exe_base.startswith("python") or comm.startswith("python"):
        findings.extend(_analyze_inline_python(argv))
    verdict = calibrate_risk_verdict(findings=findings, package=pkg, kthread_flag=kflag)
    return findings, verdict


class ProcessInspector:
    """Two-pass on-request process inspector with zero background timers."""

    def __init__(self, oracle: ProcessVocabOracle | None = None) -> None:
        self.oracle = oracle or ProcessVocabOracle()
        self._mem = LiveMemoryInspector()
        self._mem_lock = threading.Lock()
        self._scan_cache: dict[str, tuple[str, list[dict[str, str]], int]] = {}
        self._cache_lock = threading.Lock()

    def snapshot_tree(self) -> SnapshotResult:
        """Pass 1: Fast TOCTOU-pinned procfs snapshot with instant T0-T2 explanations."""
        t0 = time.perf_counter()
        self.oracle.warm_or_build(force_rebuild=False)
        inet_map, unix_inodes = _parse_proc_net()
        pid1_ns = _read_ns_map(1)
        ptrace_limited = _read_ptrace_scope_limited()
        hearthd_present = _probe_hearthd_present()

        nodes: dict[int, ProcessNode] = {}
        pipe_owners: dict[str, list[int]] = {}
        pid_pipes: dict[int, list[str]] = {}
        raw_argv_map: dict[int, list[str]] = {}

        try:
            proc_entries = [e.name for e in os.scandir("/proc") if e.name.isdigit()]
        except OSError:
            proc_entries = []

        for pid_s in sorted(proc_entries, key=int)[:MAX_PIDS]:
            pid = int(pid_s)
            pidfd = _pin_pidfd(pid)
            try:
                stat_raw = _read_bounded(f"/proc/{pid}/stat", 2048).decode("utf-8", errors="replace")
                if not stat_raw:
                    continue
                comm, state, ppid, starttime = _parse_stat(stat_raw)
                st_info = _parse_status(_read_bounded(f"/proc/{pid}/status", 8192).decode("utf-8", errors="replace"))
                kflag = int(st_info["kthread"])
                try:
                    exe_path = os.readlink(f"/proc/{pid}/exe")
                except OSError:
                    exe_path = ""
                try:
                    cwd = os.readlink(f"/proc/{pid}/cwd")
                except OSError:
                    cwd = ""
                exe_dev_ino = ""
                try:
                    st_exe = os.stat(f"/proc/{pid}/exe")
                    exe_dev_ino = f"{st_exe.st_dev}:{st_exe.st_ino}:{st_exe.st_size}:{st_exe.st_mtime_ns}"
                except OSError:
                    pass

                cmd_raw = _read_bounded(f"/proc/{pid}/cmdline", MAX_CMDLINE_BYTES)
                argv = [p.decode("utf-8", errors="replace") for p in cmd_raw.split(b"\x00") if p] if cmd_raw else []
                env_raw = _read_bounded(f"/proc/{pid}/environ", MAX_ENV_BYTES)
                env_dict: dict[str, str] = {}
                if env_raw:
                    for item in env_raw.split(b"\x00"):
                        if b"=" in item:
                            k, v = item.split(b"=", 1)
                            env_dict[k.decode("utf-8", errors="replace")] = v.decode("utf-8", errors="replace")
                env_sum = summarize_environ_keys(env_dict)

                buckets, sock_inodes, pipe_inodes, io_uring_fds = _scan_fd_dir(Path(f"/proc/{pid}/fd"))
                net_listen: list[str] = []
                net_outbound: list[str] = []
                unix_cnt = 0
                for sino in sock_inodes:
                    if sino in inet_map:
                        kind, ep = inet_map[sino]
                        if kind == "listen" and len(net_listen) < 16:
                            net_listen.append(ep)
                        elif kind == "outbound" and len(net_outbound) < 16:
                            net_outbound.append(ep)
                    elif sino in unix_inodes:
                        unix_cnt += 1

                ns_map = _read_ns_map(pid)
                ns_div = [k for k, v in ns_map.items() if k in pid1_ns and v != pid1_ns[k]]
                mapped_libs = _read_mapped_libs(pid) if kflag == 0 else []
                # TOCTOU starttime re-check at end of per-PID collection (reject empty stat).
                stat_raw2 = _read_bounded(f"/proc/{pid}/stat", 2048).decode("utf-8", errors="replace")
                if not stat_raw2:
                    continue
                _, _, _, starttime2 = _parse_stat(stat_raw2)
                if starttime2 != starttime:
                    continue
                raw_argv_map[pid] = argv
                pid_pipes[pid] = pipe_inodes
                for pino in pipe_inodes:
                    pipe_owners.setdefault(pino, []).append(pid)
                vocab = self.oracle.lookup(exe_path=exe_path, comm=comm, argv=argv, kthread_flag=kflag)
                node = ProcessNode(
                    pid=pid,
                    ppid=ppid,
                    comm=comm,
                    exe_path=exe_path,
                    state=state,
                    kthread_flag=kflag,
                    starttime_ticks=starttime,
                    exe_dev_ino=exe_dev_ino,
                    argv_redacted=redact_cmdline(argv),
                    env_summary=env_sum,
                    security_posture=st_info,
                    spatial=SpatialContext(
                        cwd=sanitize_single_line(cwd, escape_pango_xml=False, max_len=140),
                        open_buckets=buckets,
                        net_listen=net_listen,
                        net_outbound=net_outbound,
                        unix_sockets=unix_cnt,
                        io_uring_fds=io_uring_fds,
                        ns_diverged=ns_div,
                    ),
                    vocab=vocab,
                    mapped_libs=mapped_libs,
                )
                nodes[pid] = node
            finally:
                if pidfd is not None:
                    try:
                        os.close(pidfd)
                    except OSError:
                        pass

        # Resolve pipe peer PIDs and build parent -> children adjacency list.
        children: dict[int, list[int]] = {}
        for pid, node in nodes.items():
            children.setdefault(node.ppid, []).append(pid)
            peers: set[int] = set()
            for pino in pid_pipes.get(pid, []):
                for owner in pipe_owners.get(pino, []):
                    if owner != pid:
                        peers.add(owner)
            if peers:
                node.spatial = SpatialContext(
                    cwd=node.spatial.cwd,
                    open_buckets=node.spatial.open_buckets,
                    net_listen=node.spatial.net_listen,
                    net_outbound=node.spatial.net_outbound,
                    unix_sockets=node.spatial.unix_sockets,
                    pipe_peers=sorted(peers)[:12],
                    io_uring_fds=node.spatial.io_uring_fds,
                    ns_diverged=node.spatial.ns_diverged,
                )

        # Quick Pass-1 identity check & explanation so Zoom-0 is immediately truthful.
        for pid, node in nodes.items():
            parent = nodes.get(node.ppid)
            parent_name = parent.comm if parent else ""
            pipe_from_net = any(bool(nodes[p].spatial.net_outbound) for p in node.spatial.pipe_peers if p in nodes)
            pkg = (node.vocab.package if node.vocab else "") or self.oracle.lookup_package(node.exe_path)
            findings = detect_identity_anomalies(
                comm=node.comm,
                exe_path=node.exe_path,
                argv=raw_argv_map.get(pid, []),
                kthread_flag=node.kthread_flag,
                env_hooks=node.env_summary.get("hook_targets", {}),
                mapped_libs=node.mapped_libs,
                io_uring_fds=node.spatial.io_uring_fds,
                package=pkg,
                open_buckets=node.spatial.open_buckets,
                net_outbound=node.spatial.net_outbound,
                pipe_from_net=pipe_from_net,
                parent_name=parent_name,
                ns_diverged=node.spatial.ns_diverged,
            )
            exe_base = PurePosixPath(node.exe_path.split(" (deleted)", 1)[0]).name if node.exe_path else ""
            if exe_base.startswith("python") or node.comm.startswith("python"):
                findings.extend(_analyze_inline_python(raw_argv_map.get(pid, [])))
            node.findings = findings
            node.verdict = calibrate_risk_verdict(findings=findings, package=pkg, kthread_flag=node.kthread_flag)
            node.explanation = realize_process_explanation(
                comm=node.comm,
                exe_path=node.exe_path,
                vocab=node.vocab,
                verdict=node.verdict,
                findings=node.findings,
                kthread_flag=node.kthread_flag,
                open_buckets=node.spatial.open_buckets,
                net_outbound=node.spatial.net_outbound,
                ptrace_limited=ptrace_limited,
                hearthd_present=hearthd_present,
            )

        ttft_ms = (time.perf_counter() - t0) * 1000.0
        uniq = {n.exe_dev_ino for n in nodes.values() if n.kthread_flag == 0 and n.exe_dev_ino}
        return SnapshotResult(
            nodes=nodes,
            children=children,
            ttft_ms=ttft_ms,
            ptrace_limited=ptrace_limited,
            hearthd_present=hearthd_present,
            unique_exec_count=len(uniq),
        )

    def _scan_unique_exe(self, pid: int, exe_path: str, dev_ino: str) -> tuple[str, list[dict[str, str]], int]:
        key = dev_ino or exe_path
        with self._cache_lock:
            cached = self._scan_cache.get(key)
            if cached is not None:
                return cached[0], cached[1], 0
        # Open /proc/<pid>/exe directly to support (deleted) and /memfd:* binaries.
        scan_target = f"/proc/{pid}/exe" if ("(deleted)" in exe_path or exe_path.startswith("/memfd:")) else exe_path
        data, sha, nbytes = _read_exe_bytes_and_sha(scan_target)
        static_hits: list[dict[str, str]] = []
        if data:
            try:
                res = hearthprobe.scan_bytes(exe_path or scan_target, data, raw_size=nbytes)
                if isinstance(res, dict):
                    tier = str(res.get("tier", "T0"))
                    if tier in ("T3", "T4"):
                        raw_sigs = res.get("signals")
                        codes: list[str] = []
                        if isinstance(raw_sigs, list):
                            for sig in raw_sigs:
                                if isinstance(sig, dict) and sig.get("code"):
                                    codes.append(str(sig["code"]))
                                elif isinstance(sig, (list, tuple)) and sig and sig[0]:
                                    codes.append(str(sig[0]))
                        if not codes:
                            codes = [str(c) for c in (res.get("codes") or res.get("reasons") or []) if c]
                        static_hits.append({"tier": tier, "code": codes[0] if codes else "heuristic_match"})
            except Exception:
                pass
        val = (sha, static_hits, nbytes)
        with self._cache_lock:
            if len(self._scan_cache) < 512:
                self._scan_cache[key] = val
        return val

    def stream_deep_scan(
        self,
        snap: SnapshotResult,
        *,
        on_update: Callable[[ProcessNode], None] | None = None,
        cancel_event: threading.Event | None = None,
        max_workers: int = 4,
    ) -> SnapshotResult:
        """Pass 2: Risk-first inode-deduplicated streaming deep scan (HearthMem + HearthProbe)."""
        t0 = time.perf_counter()
        # Priority order: 1) flagged/untrusted, 2) net/interpreters, 3) other user procs.
        def _priority(n: ProcessNode) -> int:
            if n.verdict.level in ("HIGH", "CRITICAL"):
                return 0
            if n.spatial.net_outbound or n.comm in INTERPRETER_BASENAMES:
                return 1
            return 2

        targets = sorted([n for n in snap.nodes.values() if n.kthread_flag == 0], key=_priority)
        total_bytes = 0
        workers = max(1, min(max_workers, os.cpu_count() or 2))

        def _do_one(node: ProcessNode) -> tuple[ProcessNode, int]:
            if cancel_event is not None and cancel_event.is_set():
                return node, 0
            # Re-verify PID identity before deep scanning to prevent PID-reuse TOCTOU.
            stat_now = _read_bounded(f"/proc/{node.pid}/stat", 2048).decode("utf-8", errors="replace")
            if not stat_now:
                node.mem_mode = "gone"
                return node, 0
            _, _, _, cur_start = _parse_stat(stat_now)
            if cur_start != node.starttime_ticks:
                node.mem_mode = "gone"
                return node, 0
            sha, static_hits, nbytes = self._scan_unique_exe(node.pid, node.exe_path, node.exe_dev_ino)
            mem_findings: list[dict[str, Any]] = []
            mem_mode = "plane_b"
            try:
                with self._mem_lock:
                    mrep = self._mem.inspect_pid(node.pid)
                mem_mode = str(getattr(mrep, "mem_read_mode", getattr(mrep, "mode", "plane_b")))
                for mf in getattr(mrep, "findings", []) or []:
                    mem_findings.append({
                        "code": getattr(mf, "rule_id", None) or getattr(mf, "code", "mem.anomaly"),
                        "severity": getattr(mf, "severity", "HIGH"),
                    })
            except Exception:
                mem_mode = "unavailable"
            node.exe_sha256 = sha
            node.mem_mode = mem_mode
            pkg = (node.vocab.package if node.vocab else "") or self.oracle.lookup_package(node.exe_path)
            extra = detect_identity_anomalies(
                comm=node.comm,
                exe_path=node.exe_path,
                kthread_flag=node.kthread_flag,
                env_hooks=node.env_summary.get("hook_targets", {}),
                mapped_libs=node.mapped_libs,
                io_uring_fds=node.spatial.io_uring_fds,
                package=pkg,
                mem_findings=mem_findings,
                static_tier=static_hits[0]["tier"] if static_hits else None,
                static_code=static_hits[0]["code"] if static_hits else None,
                open_buckets=node.spatial.open_buckets,
                net_outbound=node.spatial.net_outbound,
                ns_diverged=node.spatial.ns_diverged,
            )
            seen_codes = {f.code for f in node.findings}
            for ef in extra:
                if ef.code not in seen_codes:
                    node.findings.append(ef)
                    seen_codes.add(ef.code)
            node.verdict = calibrate_risk_verdict(findings=node.findings, package=pkg, kthread_flag=node.kthread_flag)
            node.explanation = realize_process_explanation(
                comm=node.comm,
                exe_path=node.exe_path,
                vocab=node.vocab,
                verdict=node.verdict,
                findings=node.findings,
                kthread_flag=node.kthread_flag,
                open_buckets=node.spatial.open_buckets,
                net_outbound=node.spatial.net_outbound,
                ptrace_limited=snap.ptrace_limited,
                hearthd_present=snap.hearthd_present,
            )
            node.deep_scanned = True
            return node, nbytes

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(_do_one, n) for n in targets]
            for fut in as_completed(futs):
                if cancel_event is not None and cancel_event.is_set():
                    break
                try:
                    node, nb = fut.result()
                    total_bytes += nb
                    if on_update is not None:
                        on_update(node)
                except Exception:
                    continue

        snap.ttdc_ms = (time.perf_counter() - t0) * 1000.0
        snap.dram_bytes_read = total_bytes
        # Horowitz (ISSCC 2014): ~80 pJ/byte off-chip DRAM read energy model.
        snap.dram_energy_j = total_bytes * 80e-12
        return snap


def cli(argv: list[str] | None = None) -> int:
    """Command-line entrypoint for `hearthav processes` (on-request, 0.0 J/hr idle)."""
    import argparse
    import json as _json

    parser = argparse.ArgumentParser(
        prog="hearthav processes",
        description="Inspect running processes on request with plain-English explanations and threat checks.",
    )
    parser.add_argument("--deep", action="store_true", help="run Pass-2 HearthMem + HearthProbe + AST deep scan")
    parser.add_argument("--needs-review", action="store_true", help="show only MEDIUM/HIGH/CRITICAL entries")
    parser.add_argument("--json", action="store_true", help="output redacted JSON report")
    parser.add_argument("--limit", type=int, default=50, help="max processes to print (1..2000)")
    args = parser.parse_args(argv)
    limit = max(1, min(2000, int(args.limit)))

    inspector = ProcessInspector()
    snap = inspector.snapshot_tree()
    if args.deep:
        inspector.stream_deep_scan(snap)

    _rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    ordered = sorted(
        snap.nodes.values(),
        key=lambda n: (-_rank.get(n.verdict.level, 0), n.pid),
    )
    if args.needs_review:
        ordered = [n for n in ordered if n.verdict.level in ("MEDIUM", "HIGH", "CRITICAL")]
    shown = ordered[:limit]

    if args.json:
        payload = {
            "schema": "hearthproc-cli-v1",
            "ttft_ms": round(snap.ttft_ms, 2),
            "ttdc_ms": round(snap.ttdc_ms, 2),
            "deep_scanned": bool(args.deep),
            "total_processes": len(snap.nodes),
            "unique_exec_count": snap.unique_exec_count,
            "ptrace_limited": snap.ptrace_limited,
            "hearthd_present": snap.hearthd_present,
            "idle_j_hr": 0.0,
            "processes": [
                {
                    "pid": n.pid,
                    "ppid": n.ppid,
                    "comm": sanitize_single_line(n.comm, escape_pango_xml=False, max_len=48),
                    "state": sanitize_single_line(n.state, escape_pango_xml=False, max_len=4),
                    "kthread": n.kthread_flag,
                    "risk": n.verdict.level,
                    "epistemic_tier": n.explanation.epistemic_tier if n.explanation else "E4",
                    "summary": sanitize_single_line(n.explanation.summary if n.explanation else "", escape_pango_xml=False, max_len=240),
                    "why_flagged": sanitize_single_line(n.explanation.why_flagged if n.explanation else "", escape_pango_xml=False, max_len=240),
                    "not_checked": sanitize_single_line(n.explanation.not_checked if n.explanation else "", escape_pango_xml=False, max_len=240),
                    "package": sanitize_single_line(n.vocab.package if n.vocab else "", escape_pango_xml=False, max_len=64),
                    "findings": [f.code for f in n.findings],
                    "argv_redacted": n.argv_redacted[:12],
                    "io_uring_fds": n.spatial.io_uring_fds,
                }
                for n in shown
            ],
        }
        print(_json.dumps(payload, indent=2))
        return 0

    print(
        f"HearthProc v1 · {len(snap.nodes)} processes "
        f"({snap.unique_exec_count} unique binaries) · "
        f"tree {snap.ttft_ms:.0f} ms"
        + (f" · deep {snap.ttdc_ms:.0f} ms" if args.deep else "")
        + " · idle 0.0 J/hr"
    )
    for n in shown:
        expl = n.explanation
        tier = expl.epistemic_tier if expl else "E4"
        summ = sanitize_single_line(expl.summary if expl else "", escape_pango_xml=False, max_len=120)
        name = sanitize_single_line(n.comm, escape_pango_xml=False, max_len=24)
        print(f"  {n.pid:>6}  [{n.verdict.level:<8}] {tier}  {name:<20}  {summ}")
    return 0
