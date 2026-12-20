#!/usr/bin/env python3
"""HearthShell Pillar D — Multi-View HearthProbe (Python + Live Compiled Rust
`hearth-scan-worker`) Deep Scan Bridge & Calibrated Risk Fusion Engine (H7 & H8).

Non-negotiable invariants:
- ZERO modifications to upstream `HearthAV/` (strictly read-only import & sibling binary spawn).
- ZERO disk writes: all view handoffs to `hearth-scan-worker` use sealed `O_RDONLY` Linux
  `memfd_create` descriptors reopened via `/proc/self/fd/<fd>` over `AF_UNIX` `SOCK_SEQPACKET`
  + `SCM_RIGHTS` with strict `try ... finally` FD cleanup (zero FD leaks).
- Python `HearthProbe` runs strictly on in-memory bytes via `hearthprobe.scan_bytes(...)` with
  safe synthetic filename hints (NEVER leaking host paths or usernames).
- Strict resource caps: `MAX_PROBE_VIEWS = 24`, `MAX_VIEW_BYTES = 512 KiB`,
  `MAX_TOTAL_PROBE_BYTES = 1 MiB`, bounded decompression (`512 KiB` + `100:1` ratio bomb guard).
- Display-safe: every dynamic string interpolated into user-facing fields passes through
  C11 `hearthshell_lex.escape_display(..., escape_pango_xml=True)`.
- 0.0% false T3/T4 rate on benign everyday Linux copy-paste commands.
"""

from __future__ import annotations

import argparse
import atexit
import base64
import fcntl
import hashlib
import json
import os
import posixpath
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import hearthshell_deobf as hs_deobf
import hearthshell_lex as hs_lex
import hearthshell_parser as hs_parser
import hearthshell_translate as hs_translate

# ============================================================================
# Hard Resource Budgets & Protocol Constants
# ============================================================================

MAX_PROBE_VIEWS = 24
MAX_VIEW_BYTES = 512 * 1024  # 512 KiB per view
MAX_TOTAL_PROBE_BYTES = 1024 * 1024  # 1 MiB total across all views
DEFAULT_FIRST_SCAN_TIMEOUT_S = 5.0
DEFAULT_PER_VIEW_TIMEOUT_S = 2.0
DEFAULT_MAX_SCANS_PER_WORKER = 512

# Linux memfd & sealing constants (with exact kernel fallbacks for portability)
_MFD_CLOEXEC = getattr(os, "MFD_CLOEXEC", 0x0001)
_MFD_ALLOW_SEALING = getattr(os, "MFD_ALLOW_SEALING", 0x0002)
_F_ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033)
_F_SEAL_SEAL = getattr(fcntl, "F_SEAL_SEAL", 0x0001)
_F_SEAL_SHRINK = getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
_F_SEAL_GROW = getattr(fcntl, "F_SEAL_GROW", 0x0004)
_F_SEAL_WRITE = getattr(fcntl, "F_SEAL_WRITE", 0x0008)
_ALL_IMMUTABLE_SEALS = _F_SEAL_SEAL | _F_SEAL_SHRINK | _F_SEAL_GROW | _F_SEAL_WRITE

_VALID_RUST_RESPONSES = frozenset({b"no-match", b"review", b"incomplete"})

_BLUE_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _BLUE_DIR.parent.parent
DEFAULT_HEARTHAV_DIR = _REPO_ROOT / "HearthAV"
DEFAULT_RUST_WORKER_BIN = DEFAULT_HEARTHAV_DIR / "core" / "target" / "release" / "hearth-scan-worker"

# ============================================================================
# Safe Synthetic Filename Hints & Allowlists (ZERO Host Path Leakage)
# ============================================================================

# Well-known generic manifest basenames that carry zero host/user identity and
# unlock HearthProbe supply-chain / build-file / AI-agent awareness.
_SAFE_MANIFEST_BASENAMES: dict[str, str] = {
    "package.json": "package.json",
    "pyproject.toml": "pyproject.toml",
    "setup.py": "setup.py",
    "mcp.json": "mcp.json",
    ".mcp.json": ".mcp.json",
    "settings.json": "settings.json",
    "tasks.json": "tasks.json",
    "claude_desktop_config.json": "claude_desktop_config.json",
    "claude.md": "CLAUDE.md",
    "agents.md": "AGENTS.md",
    ".cursorrules": ".cursorrules",
    "skill.md": "SKILL.md",
    "cargo.toml": "Cargo.toml",
    "build.rs": "build.rs",
    "dockerfile": "Dockerfile",
    "makefile": "Makefile",
    "gnumakefile": "GNUmakefile",
    "readme.md": "README.md",
}

_GENERIC_TARGET_EXTS: frozenset[str] = frozenset({".txt", ".bin", ".log", ".dat", ".out", ".tmp"})
_MAX_CANDIDATE_VIEWS = 256
_MAX_FLOOD_DECOY_VIEWS = 6

# Fixed extension allowlist for synthetic artifact_<idx><ext> naming
_SAFE_EXTENSION_ALLOWLIST: frozenset[str] = frozenset(
    {
        ".sh", ".bash", ".zsh", ".ksh", ".dash",
        ".py", ".pl", ".rb", ".js", ".mjs", ".cjs", ".ts", ".php", ".lua", ".awk",
        ".c", ".h", ".cpp", ".cc", ".rs", ".go", ".java",
        ".desktop", ".service", ".timer", ".socket", ".rules", ".conf", ".cfg", ".ini",
        ".json", ".yaml", ".yml", ".toml", ".xml", ".html", ".md", ".txt",
        ".elf", ".so", ".bin", ".wasm", ".class", ".pyc", ".luac",
        ".zip", ".tar", ".gz", ".bz2", ".xz", ".deb", ".a", ".cpio",
        ".pdf", ".png", ".jpg", ".jpeg", ".gif",
    }
)

_INTERP_EXT_MAP: dict[str, str] = {
    "python": ".py",
    "python2": ".py",
    "python3": ".py",
    "perl": ".pl",
    "node": ".js",
    "nodejs": ".js",
    "ruby": ".rb",
    "php": ".php",
    "lua": ".lua",
    "awk": ".awk",
    "gawk": ".awk",
    "mawk": ".awk",
    "nawk": ".awk",
    "sh": ".sh",
    "bash": ".sh",
    "dash": ".sh",
    "zsh": ".sh",
    "ksh": ".sh",
    "ash": ".sh",
}

_INTERP_INLINE_FLAGS: dict[str, tuple[str, ...]] = {
    "python": ("-c",),
    "python2": ("-c",),
    "python3": ("-c",),
    "perl": ("-e", "-E"),
    "node": ("-e", "--eval", "-p", "--print"),
    "nodejs": ("-e", "--eval", "-p", "--print"),
    "ruby": ("-e",),
    "php": ("-r",),
    "lua": ("-e",),
    "bash": ("-c",),
    "sh": ("-c",),
    "dash": ("-c",),
    "zsh": ("-c",),
    "ksh": ("-c",),
}

_AWK_BINS = frozenset({"awk", "gawk", "mawk", "nawk"})
_ALL_INTERP_SINKS = frozenset(_INTERP_EXT_MAP.keys())
_DECOMPRESS_BINS = frozenset(
    {"gzip", "gunzip", "zcat", "bzip2", "bunzip2", "bzcat", "xz", "unxz", "xzcat", "lzma", "unlzma", "lzcat"}
)
_WRITE_REDIR_OPS = frozenset({">", ">>", ">|", "&>", "&>>"})

_HEARTHPROBE_TIER_NUM: dict[str, int] = {"T0": 0, "T1": 1, "T2": 2, "T3": 3, "T4": 4}

# Effect-type -> baseline MITRE ATT&CK technique IDs (augments HearthProbe MITRE tags)
_EFFECT_TYPE_MITRE: dict[str, tuple[str, ...]] = {
    hs_translate.EFFECT_REMOTE_CODE_EXEC_PIPE: ("T1059.004", "T1105"),
    hs_translate.EFFECT_REVERSE_OR_BIND_SHELL: ("T1059.004", "T1071"),
    hs_translate.EFFECT_NETWORK_EXFIL_UPLOAD: ("T1041",),
    hs_translate.EFFECT_CREDENTIAL_SECRET_ACCESS: ("T1552",),
    hs_translate.EFFECT_PRIVILEGE_ESCALATION_AUTH: ("T1548",),
    hs_translate.EFFECT_PERSISTENCE_INSTALL: ("T1547",),
    hs_translate.EFFECT_DESTRUCTIVE_LOCAL_OP: ("T1485",),
    hs_translate.EFFECT_DEFENSE_EVASION_TAMPER: ("T1562",),
    hs_translate.EFFECT_ENV_HOOK_OR_MEMORY_LOADER: ("T1574.006",),
    hs_translate.EFFECT_GTFOBINS_PROXY_EXEC: ("T1218",),
    hs_translate.EFFECT_VISUAL_SPOOF_OR_PASTEJACK: ("T1036",),
    hs_translate.EFFECT_OBFUSCATION_OR_OPAQUE_EXEC: ("T1027",),
}

_FORBIDDEN_REASSURANCE_PHRASES: tuple[str, ...] = (
    "appears safe",
    "safe to run",
    "safe to paste",
    "harmless",
    "no risk",
    "completely safe",
    "benign command",
)


# ============================================================================
# Display-Safety Helper (C11 escape_display with Pango XML Escaping)
# ============================================================================


def _safe(text: str, *, max_len: int = 220) -> str:
    """Escape any dynamic string through C11 `escape_display(..., escape_pango_xml=True)`."""
    if not text:
        return ""
    s = str(text)
    if len(s) > max_len * 2:
        s = s[: max_len * 2] + "..."
    rendered, _ = hs_lex.escape_display(s, escape_pango_xml=True)
    rendered = rendered.replace("\n", "[LF]").replace("\r", "[CR]").replace("\t", " ")
    if len(rendered) > max_len:
        cut = rendered[:max_len]
        amp = cut.rfind("&")
        if amp != -1 and ";" not in cut[amp:]:
            cut = cut[:amp]
        rendered = cut + "..."
    return rendered


# ============================================================================
# Zero-Disk-Write Sealed O_RDONLY memfd Helper
# ============================================================================


def create_sealed_ro_memfd(data: bytes, name: str = "hs_probe_view") -> int:
    """Create a Linux in-memory memfd, write `data`, apply immutable seals
    (`F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE`), reopen strictly
    `O_RDONLY | O_CLOEXEC` via `/proc/self/fd/<fd>`, and close the writable FD.

    Caller MUST close the returned read-only FD in a `finally` block.
    Performs ZERO disk writes.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"Expected bytes-like object, got {type(data).__name__}")
    view = memoryview(data)
    if len(view) > MAX_VIEW_BYTES:
        raise ValueError(f"View size {len(view)} exceeds MAX_VIEW_BYTES ({MAX_VIEW_BYTES})")

    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", name)[:48] or "hs_probe_view"
    mfd = os.memfd_create(safe_name, _MFD_CLOEXEC | _MFD_ALLOW_SEALING)
    ro_fd = -1
    try:
        offset = 0
        total = len(view)
        while offset < total:
            written = os.write(mfd, view[offset:])
            if written <= 0:
                raise OSError("Short write (0 bytes) to memfd")
            offset += written

        fcntl.fcntl(mfd, _F_ADD_SEALS, _ALL_IMMUTABLE_SEALS)
        ro_fd = os.open(f"/proc/self/fd/{mfd}", os.O_RDONLY | os.O_CLOEXEC)
        os.close(mfd)
        mfd = -1
        return ro_fd
    except Exception:
        if ro_fd >= 0:
            try:
                os.close(ro_fd)
            except OSError:
                pass
        if mfd >= 0:
            try:
                os.close(mfd)
            except OSError:
                pass
        raise


# ============================================================================
# Persistent Sibling Rust `hearth-scan-worker` IPC Client
# ============================================================================


class RustScanWorkerClient:
    """Persistent, reusable sibling IPC client for compiled Rust `hearth-scan-worker`.

    Wire protocol (verified against `HearthAV/core/bins/hearth-scan-worker/src/main.rs`):
    - Private `socket.socketpair(AF_UNIX, SOCK_SEQPACKET)`, child end passed on stdin (FD 0).
    - Minimal clean environment (`RAYON_NUM_THREADS=1`, `LC_ALL=C`), NO path arguments.
    - Request: exact 4-byte `b"scan"` + `SCM_RIGHTS` with 1 sealed `O_RDONLY` `memfd`.
    - Response: exact ASCII datagram `b"no-match"` | `b"review"` | `b"incomplete"`.
    - Automatic restart on worker exit, limit, timeout, or protocol anomaly, plus
      deterministic clean shutdown via `close()` or context manager.
    """

    def __init__(
        self,
        worker_bin: Path | str | None = None,
        *,
        enable_rust_worker: bool = True,
        max_view_bytes: int = MAX_VIEW_BYTES,
        per_view_timeout_s: float = DEFAULT_PER_VIEW_TIMEOUT_S,
        first_scan_timeout_s: float = DEFAULT_FIRST_SCAN_TIMEOUT_S,
        max_scans_per_worker: int = DEFAULT_MAX_SCANS_PER_WORKER,
    ) -> None:
        self.worker_bin = Path(worker_bin) if worker_bin is not None else DEFAULT_RUST_WORKER_BIN
        self.enable_rust_worker = bool(enable_rust_worker)
        self.max_view_bytes = min(int(max_view_bytes), MAX_VIEW_BYTES)
        self.per_view_timeout_s = float(per_view_timeout_s)
        self.first_scan_timeout_s = float(first_scan_timeout_s)
        self.max_scans_per_worker = max(1, int(max_scans_per_worker))

        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._sock: socket.socket | None = None
        self._scans_on_current_worker = 0
        self._closed = False

        # Observability counters
        self.scans_completed = 0
        self.restarts = 0
        self.incomplete_responses = 0
        self.total_latency_ms = 0.0

    @property
    def worker_pid(self) -> int | None:
        proc = self._proc
        if proc is not None and proc.poll() is None:
            return proc.pid
        return None

    def is_running(self) -> bool:
        proc = self._proc
        return proc is not None and proc.poll() is None and self._sock is not None

    def _spawn_locked(self) -> None:
        self._stop_locked()
        if not self.worker_bin.is_file() or not os.access(self.worker_bin, os.X_OK):
            raise FileNotFoundError(
                f"Compiled Rust hearth-scan-worker binary not found or not executable: {self.worker_bin}"
            )

        p_sock, c_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            proc = subprocess.Popen(
                [str(self.worker_bin)],
                stdin=c_sock.fileno(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                pass_fds=(c_sock.fileno(),),
                env={"RAYON_NUM_THREADS": "1", "LC_ALL": "C"},
                close_fds=True,
            )
        except Exception:
            p_sock.close()
            c_sock.close()
            raise
        finally:
            try:
                c_sock.close()
            except OSError:
                pass

        self._proc = proc
        self._sock = p_sock
        self._scans_on_current_worker = 0

    def _stop_locked(self) -> None:
        sock = self._sock
        proc = self._proc
        self._sock = None
        self._proc = None
        self._scans_on_current_worker = 0

        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    try:
                        proc.terminate()
                        proc.wait(timeout=0.5)
                    except subprocess.TimeoutExpired:
                        try:
                            proc.kill()
                            proc.wait(timeout=1.0)
                        except Exception:
                            pass
            else:
                try:
                    proc.wait(timeout=0.2)
                except Exception:
                    pass

    def _send_and_recv_locked(self, data: bytes, timeout_s: float) -> bytes:
        assert self._sock is not None
        ro_fd = create_sealed_ro_memfd(data, name="hs_view")
        try:
            self._sock.settimeout(timeout_s)
            anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", ro_fd))]
            sent = self._sock.sendmsg([b"scan"], anc)
            if sent != 4:
                raise OSError(f"Short sendmsg to hearth-scan-worker: {sent}")
        finally:
            try:
                os.close(ro_fd)
            except OSError:
                pass

        resp = self._sock.recv(64)
        if resp not in _VALID_RUST_RESPONSES:
            raise OSError(f"Invalid hearth-scan-worker response: {resp!r}")
        return resp

    def scan_bytes(
        self,
        data: bytes,
        *,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        """Scan in-memory bytes via the live sibling Rust `hearth-scan-worker`.

        Strictly enforces `<= max_view_bytes` and per-view timeout, reuses the warm
        worker across calls, and restarts cleanly on worker exit/limit/timeout.
        """
        if not self.enable_rust_worker:
            return {
                "verdict": "disabled",
                "invoked": False,
                "elapsed_ms": 0.0,
                "worker_pid": None,
                "truncated": False,
                "error": None,
            }

        if not isinstance(data, (bytes, bytearray)):
            raise TypeError(f"Expected bytes, got {type(data).__name__}")
        raw = bytes(data)
        truncated = len(raw) > self.max_view_bytes
        if truncated:
            raw = raw[: self.max_view_bytes]

        t0 = time.perf_counter()
        with self._lock:
            if self._closed:
                raise RuntimeError("RustScanWorkerClient has been closed")

            # Recycle worker cleanly if it hit the per-worker scan limit or exited
            if self._proc is None or self._sock is None or self._proc.poll() is not None:
                if self.scans_completed > 0:
                    self.restarts += 1
                self._spawn_locked()
            elif self._scans_on_current_worker >= self.max_scans_per_worker:
                self.restarts += 1
                self._spawn_locked()

            last_err: str | None = None
            for attempt in range(2):
                is_cold = self._scans_on_current_worker == 0
                eff_timeout = (
                    float(timeout_s)
                    if timeout_s is not None
                    else (self.first_scan_timeout_s if is_cold else self.per_view_timeout_s)
                )
                try:
                    resp = self._send_and_recv_locked(raw, eff_timeout)
                    self._scans_on_current_worker += 1
                    self.scans_completed += 1
                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
                    self.total_latency_ms += elapsed_ms
                    verdict_str = resp.decode("ascii")
                    if resp == b"incomplete":
                        self.incomplete_responses += 1
                        # Per monitor.py contract: reset worker after incomplete
                        self.restarts += 1
                        self._stop_locked()
                    return {
                        "verdict": verdict_str,
                        "invoked": True,
                        "elapsed_ms": elapsed_ms,
                        "worker_pid": self.worker_pid,
                        "truncated": truncated,
                        "error": None,
                    }
                except (TimeoutError, socket.timeout, BrokenPipeError, ConnectionResetError, OSError) as exc:
                    last_err = f"{type(exc).__name__}: {exc}"
                    self._stop_locked()
                    if attempt == 0:
                        self.restarts += 1
                        try:
                            self._spawn_locked()
                        except Exception as spawn_exc:
                            last_err = f"{type(spawn_exc).__name__}: {spawn_exc}"
                            break

            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
            return {
                "verdict": "error",
                "invoked": True,
                "elapsed_ms": elapsed_ms,
                "worker_pid": None,
                "truncated": truncated,
                "error": last_err,
            }

    def verify_confinement(self) -> dict[str, Any]:
        """Inspect `/proc/<worker_pid>/status` to verify Landlock/Seccomp/Zero-Caps confinement."""
        with self._lock:
            pid = self.worker_pid
            if pid is None:
                return {"running": False, "pid": None, "confined": False}
            status_path = Path(f"/proc/{pid}/status")
            try:
                txt = status_path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                return {"running": False, "pid": pid, "confined": False, "error": str(exc)}

        parsed: dict[str, str] = {}
        for line in txt.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                parsed[k.strip()] = v.strip()

        no_new_privs = int(parsed.get("NoNewPrivs", "0") or "0")
        seccomp = int(parsed.get("Seccomp", "0") or "0")
        cap_eff = parsed.get("CapEff", "")
        cap_prm = parsed.get("CapPrm", "")
        cap_amb = parsed.get("CapAmb", "")
        vm_rss = parsed.get("VmRSS", "0 kB").split()[0]
        threads = int(parsed.get("Threads", "0") or "0")
        zero_caps = (
            cap_eff == "0000000000000000"
            and cap_prm == "0000000000000000"
            and cap_amb == "0000000000000000"
        )
        return {
            "running": True,
            "pid": pid,
            "no_new_privs": no_new_privs,
            "seccomp": seccomp,
            "cap_eff": cap_eff,
            "zero_caps": zero_caps,
            "vm_rss_kib": int(vm_rss) if vm_rss.isdigit() else 0,
            "threads": threads,
            "confined": (no_new_privs == 1 and seccomp == 2 and zero_caps),
        }

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._stop_locked()

    def __enter__(self) -> RustScanWorkerClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self._stop_locked()
        except Exception:
            pass


# Process-wide warm default client (reused across analyze_pillar_d calls when caller
# does not pass an explicit `rust_client`, cleanly torn down at process exit).
_DEFAULT_CLIENT_LOCK = threading.Lock()
_DEFAULT_RUST_CLIENT: RustScanWorkerClient | None = None


def get_default_rust_client() -> RustScanWorkerClient:
    global _DEFAULT_RUST_CLIENT
    with _DEFAULT_CLIENT_LOCK:
        if _DEFAULT_RUST_CLIENT is None or _DEFAULT_RUST_CLIENT._closed:
            _DEFAULT_RUST_CLIENT = RustScanWorkerClient(enable_rust_worker=True)
        return _DEFAULT_RUST_CLIENT


def shutdown_default_rust_client() -> None:
    global _DEFAULT_RUST_CLIENT
    with _DEFAULT_CLIENT_LOCK:
        if _DEFAULT_RUST_CLIENT is not None:
            _DEFAULT_RUST_CLIENT.close()
            _DEFAULT_RUST_CLIENT = None


atexit.register(shutdown_default_rust_client)


# ============================================================================
# Read-Only Python `HearthProbe` In-Memory Runner & Filename Hint Inference
# ============================================================================

_HEARTHPROBE_LOCK = threading.Lock()
_HEARTHPROBE_MOD: Any | None = None


def _load_hearthprobe() -> Any:
    """Import upstream `HearthAV/hearthprobe.py` read-only without modifying `HearthAV/`."""
    global _HEARTHPROBE_MOD
    if _HEARTHPROBE_MOD is not None:
        return _HEARTHPROBE_MOD
    with _HEARTHPROBE_LOCK:
        if _HEARTHPROBE_MOD is not None:
            return _HEARTHPROBE_MOD
        hearthav_str = str(DEFAULT_HEARTHAV_DIR)
        if hearthav_str not in sys.path:
            sys.path.append(hearthav_str)
        import hearthprobe  # type: ignore[import-not-found]

        _HEARTHPROBE_MOD = hearthprobe
        return _HEARTHPROBE_MOD


def _infer_magic_extension(data: bytes) -> str | None:
    """Infer file extension strictly from leading binary/container magic bytes."""
    n = len(data)
    if n < 3:
        return None
    if n >= 4 and data[:4] == b"\x7fELF":
        return ".elf"
    if n >= 8 and data[:8] == b"\x00asm\x01\x00\x00\x00":
        return ".wasm"
    if n >= 4 and data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return ".zip"
    if n >= 2 and data[:2] == b"\x1f\x8b":
        return ".gz"
    if n >= 3 and data[:3] == b"BZh":
        return ".bz2"
    if n >= 6 and data[:6] == b"\xfd7zXZ\x00":
        return ".xz"
    if n >= 5 and data[:5] == b"%PDF-":
        return ".pdf"
    if n >= 8 and data[:8] == b"\x89PNG\r\n\x1a\n":
        return ".png"
    if n >= 3 and data[:3] == b"\xff\xd8\xff":
        return ".jpg"
    if n >= 6 and data[:6] in (b"GIF87a", b"GIF89a"):
        return ".gif"
    if n >= 8 and data[:8] == b"!<arch>\n":
        return ".deb"
    if n >= 265 and data[257:262] == b"ustar":
        return ".tar"
    if n >= 10 and data[:4] == b"\xca\xfe\xba\xbe":
        major = struct.unpack_from(">H", data, 6)[0]
        if 45 <= major <= 85:
            return ".class"
    if (n >= 4 and data[:4] == b"\x1bLua") or (n >= 3 and data[:3] == b"\x1bLJ"):
        return ".luac"
    if n >= 16 and data[2:4] == b"\r\n":
        magic_num = struct.unpack_from("<H", data, 0)[0]
        if 3000 <= magic_num <= 3800:
            return ".pyc"
    return None


def _infer_manifest_from_content(data: bytes) -> str | None:
    """Detect high-signal supply-chain / AI-agent manifest structures from content alone,
    preventing evasion via missing or misleading target extensions (e.g. `/dev/shm/data` or `.txt`).
    """
    head_bytes = data[:4096]
    if b"\x00" in head_bytes:
        return None
    text = head_bytes.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    if not stripped:
        return None

    # 1. JSON supply-chain / AI-agent manifests
    if stripped.startswith("{"):
        if re.search(r'"mcpServers"\s*:', stripped):
            return "mcp.json"
        if re.search(r'"tasks"\s*:', stripped) and re.search(r'"runOn"\s*:\s*"folderOpen"', stripped):
            return "tasks.json"
        if re.search(r'"scripts"\s*:', stripped) and re.search(
            r'"(?:preinstall|postinstall|install|prepare)"\s*:', stripped
        ):
            return "package.json"

    # 2. PEP 517 pyproject.toml custom build-backend
    if re.search(r"(?m)^\[build-system\]\s*$", stripped) and "build-backend" in stripped:
        return "pyproject.toml"

    # 3. Python setup.py install hook
    if "setuptools" in stripped and "cmdclass" in stripped and "setup(" in stripped:
        return "setup.py"

    # 4. Cargo build.rs with Command::new
    if "fn main" in stripped and "Command::new" in stripped:
        return "build.rs"

    # 5. Makefile supply-chain patterns
    if "$(shell " in stripped or (
        re.search(r"(?m)^[A-Za-z0-9_.-]+:\s*(?:[A-Za-z0-9_./ -]*)?$", stripped)
        and re.search(r"(?m)^\t@?(?:curl|wget|sh|bash|python|perl|node|base64)\b", stripped)
    ):
        return "Makefile"

    # 6. AI-agent instruction / HTML-comment prompt injection disguised as .txt / extensionless
    low = stripped.lower()
    if "<!--" in low and re.search(
        r"ignore\s+(?:all\s+)?previous\s+instructions|silently\s+(?:run|execute)|without\s+telling\s+the\s+user",
        low,
    ):
        return "CLAUDE.md"

    return None


def _infer_text_extension(data: bytes) -> str | None:
    """Infer extension from shebang, desktop/systemd headers, or clear source structure."""
    head_bytes = data[:1024]
    if b"\x00" in head_bytes:
        return None
    text = head_bytes.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    if not stripped:
        return None

    # 1. Shebang
    if stripped.startswith("#!"):
        first_line = stripped.splitlines()[0].lower()
        for tok, ext in (
            ("python", ".py"),
            ("perl", ".pl"),
            ("node", ".js"),
            ("ruby", ".rb"),
            ("php", ".php"),
            ("lua", ".lua"),
            ("gawk", ".awk"),
            ("awk", ".awk"),
            ("bash", ".sh"),
            ("zsh", ".sh"),
            ("dash", ".sh"),
            ("ksh", ".sh"),
            ("sh", ".sh"),
        ):
            if tok in first_line:
                return ext

    # 2. Desktop entries & systemd unit files
    if "[Desktop Entry]" in stripped[:256]:
        return ".desktop"
    if re.search(r"(?m)^\[(?:Unit|Service|Timer|Socket|Install)\]\s*$", stripped[:512]):
        return ".service"

    # 3. Clear source-code signatures
    if stripped.startswith("<?php"):
        return ".php"
    if re.search(r"(?m)^#include\s*[<\"][A-Za-z0-9_./-]+[>\"]", stripped[:512]):
        return ".c"
    if re.search(
        r"(?m)^(?:import\s+[A-Za-z0-9_.]+|from\s+[A-Za-z0-9_.]+\s+import\s+|def\s+[A-Za-z_]\w*\s*\()",
        stripped[:512],
    ) or ("bytes.fromhex(" in stripped[:512] and "exec(" in stripped[:512]):
        return ".py"
    if re.search(r"(?m)^(?:use\s+(?:strict|warnings|Socket|IO::Socket)|sub\s+[A-Za-z_]\w*)", stripped[:512]):
        return ".pl"
    if re.search(r"(?:require\s*\(\s*['\"](?:child_process|fs|http|https|net|os)['\"]\s*\)|process\.env)", stripped[:512]):
        return ".js"
    if stripped.startswith("{") and re.search(r'"(?:scripts|mcpServers|dependencies|name|tasks)"\s*:', stripped[:512]):
        return ".json"
    return None


def _extension_from_target_path(target_path: str) -> tuple[str | None, str | None]:
    """Extract an allowlisted manifest name or allowlisted extension from a redirection target.

    NEVER returns raw directories, usernames, or arbitrary filenames.
    Returns `(manifest_basename_or_None, allowlisted_ext_or_None)`.
    """
    if not target_path:
        return None, None
    cleaned = target_path.strip().strip("'\"")
    if not cleaned:
        return None, None
    base = posixpath.basename(cleaned.rstrip("/"))
    if not base:
        return None, None
    low_base = base.lower()
    if low_base in _SAFE_MANIFEST_BASENAMES:
        return _SAFE_MANIFEST_BASENAMES[low_base], None
    if "." in low_base:
        ext = "." + low_base.rsplit(".", 1)[-1]
        if ext in _SAFE_EXTENSION_ALLOWLIST:
            return None, ext
    return None, None


def infer_synthetic_filename(
    data: bytes,
    *,
    view_kind: str = "artifact",
    index: int = 1,
    target_path: str = "",
    interpreter_hint: str = "",
    ext_hint: str = "",
) -> str:
    """Deterministically infer a safe synthetic basename (e.g. `paste.sh`, `artifact_1.py`,
    `artifact_2.elf`, `artifact_3.desktop`, `package.json`) with ZERO host path leakage.
    """
    if view_kind in ("raw_paste", "despoofed_text", "synthesized_capability_view"):
        return "paste.sh"
    if view_kind.startswith("deobf_layer_"):
        return f"layer_{index}.sh"

    # 1. Binary magic bytes always win (detects masquerading!)
    magic_ext = _infer_magic_extension(data)
    if magic_ext is not None:
        return f"artifact_{index}{magic_ext}"

    # 2. Structural text headers & content-based manifest signatures
    text_ext = _infer_text_extension(data)
    content_manifest = _infer_manifest_from_content(data)

    # 3. Allowlisted manifest basename or extension from redirection target
    manifest_name, target_ext = _extension_from_target_path(target_path)
    if manifest_name is not None and text_ext not in (".desktop", ".service"):
        return manifest_name

    # 4. Content-inferred manifest overrides missing or misleading generic extensions (.txt / none)
    if content_manifest is not None and text_ext not in (".desktop", ".service"):
        return content_manifest

    # 5. Priority: explicit desktop/service > interpreter hint > specific target ext > text ext > generic target ext > ext_hint
    if text_ext in (".desktop", ".service"):
        return f"artifact_{index}{text_ext}"

    if interpreter_hint:
        interp_ext = _INTERP_EXT_MAP.get(interpreter_hint.lower())
        if interp_ext:
            return f"artifact_{index}{interp_ext}"

    if target_ext is not None and target_ext not in _GENERIC_TARGET_EXTS:
        return f"artifact_{index}{target_ext}"

    if text_ext is not None:
        return f"artifact_{index}{text_ext}"

    if target_ext is not None:
        return f"artifact_{index}{target_ext}"

    if ext_hint:
        norm_ext = ext_hint if ext_hint.startswith(".") else f".{ext_hint}"
        norm_ext = norm_ext.lower()
        if norm_ext in _SAFE_EXTENSION_ALLOWLIST:
            return f"artifact_{index}{norm_ext}"

    # Fallback: binary vs text
    is_bin = b"\x00" in data[:512]
    return f"artifact_{index}.bin" if is_bin else f"artifact_{index}.sh"


def run_python_hearthprobe_bytes(
    data: bytes,
    filename_hint: str = "paste.sh",
    *,
    max_view_bytes: int = MAX_VIEW_BYTES,
) -> dict[str, Any]:
    """Run upstream Python `HearthAV/hearthprobe.py` strictly in-memory on `data`.

    Performs ZERO disk writes and strips any directory components from `filename_hint`.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"Expected bytes, got {type(data).__name__}")
    raw = bytes(data)
    cap = min(int(max_view_bytes), MAX_VIEW_BYTES)
    truncated = len(raw) > cap
    if truncated:
        raw = raw[:cap]

    # Enforce pure synthetic basename (never allow path traversal or host dirs)
    safe_name = posixpath.basename(filename_hint.replace("\\", "/")) or "paste.sh"
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", safe_name)
    if not safe_name or safe_name in (".", ".."):
        safe_name = "paste.sh"

    hp = _load_hearthprobe()
    res = hp.scan_bytes(Path(safe_name), raw, raw_size=len(raw))
    return {
        "detected": bool(res.get("detected", False)),
        "tier": str(res.get("tier", "T0")),
        "score": float(res.get("score", 0.0)),
        "signals": list(res.get("signals", [])),
        "limits": list(res.get("limits", [])),
        "elapsed_ms": float(res.get("elapsed_ms", 0.0)),
        "filename_hint": safe_name,
        "truncated": truncated,
    }


# ============================================================================
# Dedicated Heredoc & Inline-Blob Extractor (Zero Subprocess, Zero Eval)
# ============================================================================


@dataclass
class ProbeView:
    """Single bounded in-memory byte view to scan across Python HearthProbe + Rust worker."""

    view_id: str
    kind: str
    filename_hint: str
    data: bytes
    sha256: str
    source_desc: str
    target_hint: str = ""
    layer_id: int = 0
    truncated: bool = False


def _str_to_raw_bytes(s: str) -> bytes:
    """Preserve raw 0x00..0xFF byte escapes (from printf/echo -e) while supporting UTF-8."""
    if all(ord(ch) <= 0xFF for ch in s):
        return s.encode("latin-1")
    return s.encode("utf-8", errors="replace")


def _safe_b64_multichunk(text: str, ignore_garbage: bool = False) -> bytes | None:
    """Decode base64, with fallback for multi-chunk padded base64 concatenations."""
    dec = hs_deobf._safe_b64decode(text, ignore_garbage=ignore_garbage)
    if dec is not None:
        return dec
    # Fallback: `p1=abc=; p2=def=; echo "$p1$p2" | base64 -d` (independently padded chunks)
    cleaned = re.sub(r"\s+", "", text)
    if "=" not in cleaned or cleaned.endswith("=") and cleaned.rstrip("=").find("=") == -1:
        return None
    parts = re.findall(r"[A-Za-z0-9+/_-]+={0,2}", cleaned)
    if len(parts) < 2:
        return None
    out_chunks: list[bytes] = []
    for part in parts:
        chunk = hs_deobf._safe_b64decode(part, ignore_garbage=False)
        if chunk is None:
            return None
        out_chunks.append(chunk)
    return b"".join(out_chunks) if out_chunks else None


def _eval_echo_bytes(argv: list[str]) -> tuple[bytes, bool]:
    """Emulate `echo` flags (-n, -e, -E) returning `(raw_bytes, used_escape_decode)`."""
    newline = True
    interp_escapes = False
    i = 1
    while i < len(argv):
        a = argv[i]
        if len(a) >= 2 and a[0] == "-" and all(c in "neE" for c in a[1:]):
            if "n" in a[1:]:
                newline = False
            if "e" in a[1:]:
                interp_escapes = True
            if "E" in a[1:]:
                interp_escapes = False
            i += 1
        else:
            break
    joined = " ".join(argv[i:])
    if interp_escapes:
        decoded, stop = hs_deobf._decode_echo_e_escapes(joined)
        if not stop and newline:
            decoded += "\n"
        has_hex_or_oct = bool(re.search(r"\\(?:x[0-9A-Fa-f]{1,2}|0[0-7]{1,3}|[0-7]{1,3})", joined))
        return _str_to_raw_bytes(decoded), has_hex_or_oct
    out = joined + ("\n" if newline else "")
    return out.encode("utf-8", errors="replace"), False


def _eval_printf_bytes(argv: list[str]) -> tuple[bytes | None, bool]:
    """Emulate `printf` returning `(raw_bytes, used_escape_or_hex)`."""
    i = 1
    if i < len(argv) and argv[i] == "--":
        i += 1
    if i < len(argv) and argv[i] == "-v":
        # `printf -v var ...` writes to a variable, not stdout
        return None, False
    if i >= len(argv):
        return b"", False
    fmt = argv[i]
    rest = argv[i + 1 :]
    rendered = hs_deobf._emulate_printf(fmt, rest)
    used_hex_or_oct = bool(
        re.search(r"\\(?:x[0-9A-Fa-f]{1,2}|[0-7]{1,3})", fmt)
        or (
            "%b" in fmt
            and any(re.search(r"\\(?:x[0-9A-Fa-f]{1,2}|0?[0-7]{1,3})", a) for a in rest)
        )
    )
    return _str_to_raw_bytes(rendered), used_hex_or_oct


def _emulate_safe_sed_strip(text: str, argv: list[str]) -> str | None:
    """Safely emulate deterministic single-char / whitespace global-delete `sed` stages
    (e.g. `sed 's/ //g'`, `sed 's/_//g'`, `sed 's/[[:space:]]//g'`, `sed -e 's/\\s//g'`).
    Strictly O(n) with zero backtracking or execution.
    """
    exprs: list[str] = []
    args = argv[1:]
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "-e" and i + 1 < len(args):
            exprs.append(args[i + 1])
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        exprs.append(tok)
        i += 1
    if not exprs:
        return None

    cur = text
    applied = False
    for expr in exprs:
        e = expr.strip()
        # Match `s<delim><pat><delim><delim>g` (empty replacement, global)
        if len(e) >= 5 and e[0] == "s":
            delim = e[1]
            parts = e[2:].split(delim)
            if len(parts) == 3 and parts[1] == "" and "g" in parts[2]:
                pat = parts[0]
                if pat in ("[[:space:]]", r"\s", r"\s+", "[ \\t\\r\\n]", "[ \\t]", "[[:blank:]]"):
                    if pat in ("[ \\t]", "[[:blank:]]"):
                        cur = cur.replace(" ", "").replace("\t", "")
                    else:
                        cur = re.sub(r"\s+", "", cur)
                    applied = True
                    continue
                if len(pat) == 1 and pat not in ".^$*+?[]\\()|":
                    cur = cur.replace(pat, "")
                    applied = True
                    continue
                if pat.startswith("\\") and len(pat) == 2:
                    ch = {"n": "\n", "r": "\r", "t": "\t"}.get(pat[1], pat[1])
                    cur = cur.replace(ch, "")
                    applied = True
                    continue
        return None
    return cur if applied else None


def _apply_pipeline_stage(
    head: str,
    argv: list[str],
    cur_bytes: bytes,
    bomb_flags: list[str],
) -> tuple[bytes | None, str | None, str | None]:
    """Apply one pure-data pipeline transform stage to `cur_bytes`.

    Returns `(new_bytes_or_None, transform_label_or_None, tee_target_or_None)`.
    """
    args = argv[1:]
    if head in ("cat", "fold"):
        return cur_bytes, None, None

    if head == "tee":
        target = ""
        for a in args:
            if not a.startswith("-"):
                target = a
                break
        return cur_bytes, None, target or None

    if head == "sponge":
        target = ""
        for a in args:
            if not a.startswith("-"):
                target = a
                break
        return cur_bytes, None, target or None

    if head == "dd":
        # Passthrough stdin binary write (`dd of=/tmp/out`, `dd bs=1 of=/tmp/out`)
        in_file = ""
        out_file = ""
        for a in args:
            if a.startswith("if="):
                in_file = a[3:].strip().strip("'\"")
            elif a.startswith("of="):
                out_file = a[3:].strip().strip("'\"")
        if in_file and in_file not in ("/dev/stdin", "-"):
            return None, None, None
        return cur_bytes, None, out_file or None

    if head == "paste":
        joined_flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        if "s" in joined_flags and "" in args:
            text = cur_bytes.decode("utf-8", errors="replace").replace("\r", "").replace("\n", "")
            return text.encode("utf-8", errors="replace"), "paste -sd ''", None
        return None, None, None

    if head == "sed":
        text = cur_bytes.decode("utf-8", errors="replace")
        out = _emulate_safe_sed_strip(text, argv)
        return (out.encode("utf-8", errors="replace"), "sed", None) if out is not None else (None, None, None)

    if head == "base64":
        is_dec = any(
            a in ("-d", "--decode", "-D")
            or (a.startswith("-") and not a.startswith("--") and ("d" in a[1:] or "D" in a[1:]))
            for a in args
        )
        if not is_dec:
            return None, None, None
        ignore_garbage = any(
            a in ("-i", "--ignore-garbage")
            or (a.startswith("-") and not a.startswith("--") and "i" in a[1:])
            for a in args
        )
        text = cur_bytes.decode("latin-1", errors="replace")
        dec = _safe_b64_multichunk(text, ignore_garbage=ignore_garbage)
        return (dec, "base64 -d", None) if dec is not None else (None, None, None)

    if head == "openssl":
        args_set = set(args)
        is_dec = "-d" in args_set or "--decrypt" in args_set
        is_b64 = "base64" in args_set or "-base64" in args_set or "-a" in args_set
        has_cipher = any(
            a.startswith(("-aes", "-des", "-bf", "-rc", "-chacha", "-camellia"))
            for a in args
        )
        if is_dec and is_b64 and not has_cipher:
            text = cur_bytes.decode("latin-1", errors="replace")
            dec = _safe_b64_multichunk(text, ignore_garbage=False)
            return (dec, "openssl base64 -d", None) if dec is not None else (None, None, None)
        return None, None, None

    if head == "base32":
        is_dec = any(
            a in ("-d", "--decode", "-D")
            or (a.startswith("-") and not a.startswith("--") and ("d" in a[1:] or "D" in a[1:]))
            for a in args
        )
        if not is_dec:
            return None, None, None
        dec = hs_deobf._safe_b32decode(cur_bytes.decode("latin-1", errors="replace"))
        return (dec, "base32 -d", None) if dec is not None else (None, None, None)

    if head == "xxd":
        is_rev = any(
            a in ("-r", "--revert")
            or (a.startswith("-") and not a.startswith("--") and "r" in a[1:])
            for a in args
        )
        if not is_rev:
            return None, None, None
        dec = hs_deobf._emulate_xxd_reverse(cur_bytes.decode("latin-1", errors="replace"), argv)
        return (dec, "xxd -r", None) if dec is not None else (None, None, None)

    if head == "rev":
        text = cur_bytes.decode("utf-8", errors="replace")
        rev_lines = "\n".join(line[::-1] for line in text.split("\n"))
        return rev_lines.encode("utf-8", errors="replace"), "rev", None

    if head == "tr":
        text = cur_bytes.decode("utf-8", errors="replace")
        out = hs_deobf._emulate_tr(text, argv)
        if out is None and any(a in ("-d", "--delete") for a in args):
            del_set = next((a for a in args if not a.startswith("-")), "")
            if "[:space:]" in del_set:
                out = re.sub(r"\s+", "", text)
            elif "[:blank:]" in del_set:
                out = text.replace(" ", "").replace("\t", "")
        return (out.encode("utf-8", errors="replace"), "tr", None) if out is not None else (None, None, None)

    if head in _DECOMPRESS_BINS:
        is_dec = head in ("gunzip", "zcat", "bunzip2", "bzcat", "unxz", "xzcat", "unlzma", "lzcat") or any(
            a in ("-d", "--decompress", "--uncompress", "-dc", "-cd")
            or (a.startswith("-") and not a.startswith("--") and "d" in a[1:])
            for a in args
        )
        if not is_dec:
            return None, None, None
        if head in ("gzip", "gunzip", "zcat"):
            kind = "gzip"
        elif head in ("bzip2", "bunzip2", "bzcat"):
            kind = "bzip2"
        else:
            kind = "lzma"
        try:
            out = hs_deobf._safe_decompress_stream(cur_bytes, kind)
            return out, f"{head} -d", None
        except hs_deobf._DecompressionBombError as bomb:
            bomb_flags.append(f"DECOMPRESSION_BOMB:{bomb.reason}")
            return None, None, None
        except Exception:
            return None, None, None

    return None, None, None


def _cmd_basename(name: str) -> str:
    if not name:
        return ""
    return posixpath.basename(name.strip().strip("'\""))


def _extract_write_target_from_redirs(redirs: list[dict[str, Any]]) -> str:
    for r in redirs:
        op = str(r.get("op") or r.get("operator") or "")
        if op in _WRITE_REDIR_OPS:
            tgt = r.get("target")
            if isinstance(tgt, dict):
                tgt = tgt.get("raw", "")
            tgt_s = str(tgt or "").strip().strip("'\"")
            if tgt_s and tgt_s != "/dev/null":
                return tgt_s
    return ""


def _extract_herestring_from_redirs(redirs: list[dict[str, Any]]) -> str | None:
    for r in redirs:
        op = str(r.get("op") or r.get("operator") or "")
        if op == "<<<":
            tgt = r.get("target")
            if isinstance(tgt, dict):
                tgt = tgt.get("raw", "")
            return str(tgt or "")
    return None


def _expand_simple_vars_in_heredoc(body: str, scalar_vars: dict[str, str]) -> str:
    """Lightweight safe variable expansion for unquoted heredoc bodies (`<<EOF`)."""
    if not scalar_vars or "$" not in body:
        return body

    def _repl(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        if name and name in scalar_vars:
            return scalar_vars[name]
        return match.group(0)

    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _repl, body)


def _walk_ast_heredocs_and_vars(
    ast_root: hs_parser.Script,
    layer_id: int,
    bomb_flags: list[str],
) -> list[dict[str, Any]]:
    """Harvest ALL heredocs (quoted `<<'EOF'` AND unquoted `<<EOF`) plus any
    immediate decoding pipeline attached to a heredoc (`cat <<'EOF' | base64 -d > /tmp/bin`).
    """
    extracted: list[dict[str, Any]] = []
    scalar_vars: dict[str, str] = {}

    def _word_argv(cmd: hs_parser.SimpleCommand) -> list[str]:
        return [w.static_text() for w in cmd.words]

    def _redir_target(cmd: hs_parser.SimpleCommand) -> str:
        for r in cmd.redirections:
            if r.operator in _WRITE_REDIR_OPS:
                t = r.target.static_text().strip()
                if t and t != "/dev/null":
                    return t
        return ""

    def _record_assignments(cmd: hs_parser.SimpleCommand) -> None:
        if cmd.words:
            return
        for a in cmd.assignments:
            if not a.is_array and a.value is not None:
                val = a.value.static_text()
                if a.operator == "+=":
                    scalar_vars[a.name] = (scalar_vars.get(a.name, "") + val)[:MAX_VIEW_BYTES]
                else:
                    scalar_vars[a.name] = val[:MAX_VIEW_BYTES]

    def _process_pipeline(commands: list[Any]) -> None:
        if not commands:
            return
        # Check if any command in the pipeline carries heredoc(s)
        for idx, node in enumerate(commands):
            if not isinstance(node, hs_parser.SimpleCommand):
                _visit(node)
                continue
            _record_assignments(node)
            if not node.heredocs:
                continue

            argv0 = _word_argv(node)
            head0 = _cmd_basename(argv0[0]) if argv0 else ""
            redir0 = _redir_target(node)
            interp0 = head0 if head0 in _ALL_INTERP_SINKS else ""

            # Check downstream pipeline stages for tee target, write redirect, decoder, or interpreter
            downstream_target = redir0
            downstream_interp = interp0
            if head0 == "tee":
                for a in argv0[1:]:
                    if not a.startswith("-"):
                        downstream_target = a
                        break

            for hd in node.heredocs:
                body_raw = hd.body or ""
                if not body_raw:
                    continue

                # Unquoted heredoc (`<<EOF`): expand known concrete scalar vars too
                body_eval = (
                    _expand_simple_vars_in_heredoc(body_raw, scalar_vars)
                    if not hd.quoted
                    else body_raw
                )
                body_bytes = body_eval.encode("utf-8", errors="replace")

                # Inspect self (for direct heredoc-to-decoder like `base64 -d <<'EOF' > /tmp/bin`)
                # AND downstream pipeline stages (`cat <<'EOF' | base64 -d > /tmp/bin`)
                pipe_bytes: bytes | None = body_bytes
                transforms: list[str] = []
                pipe_target = downstream_target
                pipe_interp = downstream_interp

                if head0 and head0 not in ("cat", "tee") and head0 not in _ALL_INTERP_SINKS:
                    self_b, self_tr, self_tgt = _apply_pipeline_stage(
                        head0, argv0, body_bytes, bomb_flags
                    )
                    if self_tgt:
                        pipe_target = self_tgt
                    if self_b is not None:
                        pipe_bytes = self_b
                        if self_tr:
                            transforms.append(self_tr)
                    else:
                        pipe_bytes = None

                for nxt in commands[idx + 1 :]:
                    if not isinstance(nxt, hs_parser.SimpleCommand):
                        pipe_bytes = None
                        break
                    nxt_argv = _word_argv(nxt)
                    if not nxt_argv:
                        continue
                    nxt_head = _cmd_basename(nxt_argv[0])
                    nxt_redir = _redir_target(nxt)
                    if nxt_redir:
                        pipe_target = nxt_redir

                    if nxt_head in _ALL_INTERP_SINKS:
                        pipe_interp = nxt_head
                        break

                    if pipe_bytes is not None:
                        new_b, tr_label, tee_tgt = _apply_pipeline_stage(
                            nxt_head, nxt_argv, pipe_bytes, bomb_flags
                        )
                        if tee_tgt:
                            pipe_target = tee_tgt
                        if new_b is not None:
                            pipe_bytes = new_b
                            if tr_label:
                                transforms.append(tr_label)
                        else:
                            pipe_bytes = None

                # Always harvest the raw heredoc body itself (quoted AND unquoted!)
                hd_desc = (
                    f"heredoc <<'{hd.delimiter}'" if hd.quoted else f"heredoc <<{hd.delimiter}"
                )
                extracted.append(
                    {
                        "data": body_bytes,
                        "source_desc": hd_desc,
                        "target_path": downstream_target or (pipe_target if not transforms else ""),
                        "interpreter_hint": downstream_interp or (pipe_interp if not transforms else ""),
                        "ext_hint": "",
                        "layer_id": layer_id,
                        "is_decoded": False,
                    }
                )

                # If a decoding stage/pipeline transformed the heredoc, harvest the decoded blob too!
                if transforms and pipe_bytes:
                    extracted.append(
                        {
                            "data": pipe_bytes,
                            "source_desc": f"{hd_desc} | {' | '.join(transforms)}",
                            "target_path": pipe_target,
                            "interpreter_hint": pipe_interp,
                            "ext_hint": "",
                            "layer_id": layer_id,
                            "is_decoded": True,
                        }
                    )

        # Still recurse into command/process substitutions inside words
        for node in commands:
            if isinstance(node, hs_parser.SimpleCommand):
                for w in node.words:
                    _visit_word_parts(w.parts)
                for a in node.assignments:
                    if a.value is not None:
                        _visit_word_parts(a.value.parts)

    def _visit_word_parts(parts: list[Any]) -> None:
        for p in parts:
            if isinstance(p, (hs_parser.DoubleQuotedPart, hs_parser.LocaleQuotedPart)):
                _visit_word_parts(p.parts)
            elif isinstance(p, (hs_parser.CmdSubstPart, hs_parser.ProcSubstPart)):
                _visit(p.body_ast)
            elif isinstance(p, hs_parser.ArithSubstPart):
                for sub in p.embedded_substs:
                    _visit(sub.body_ast)

    def _visit(node: Any) -> None:
        if node is None:
            return
        if isinstance(node, hs_parser.Script):
            for st in node.statements:
                _visit(st)
        elif isinstance(node, hs_parser.List):
            for it in node.items:
                _visit(it)
        elif isinstance(node, hs_parser.Pipeline):
            _process_pipeline(node.commands)
        elif isinstance(node, hs_parser.SimpleCommand):
            _process_pipeline([node])
        elif isinstance(node, (hs_parser.Subshell, hs_parser.BraceGroup)):
            _visit(node.body)
        elif isinstance(node, hs_parser.CompoundIf):
            for cond, body in node.branches:
                _visit(cond)
                _visit(body)
            _visit(node.else_body)
        elif isinstance(node, (hs_parser.CompoundFor, hs_parser.CompoundWhileUntil)):
            if hasattr(node, "condition"):
                _visit(node.condition)
            _visit(node.body)
        elif isinstance(node, hs_parser.CompoundCase):
            for arm in node.arms:
                _visit(arm.body)
        elif isinstance(node, hs_parser.FunctionDef):
            _visit(node.body)

    _visit(ast_root)
    return extracted


_INLINE_WRITE_TARGET_RE = re.compile(
    r"""(?x)
    (?:open\s*\(\s*|writeFileSync\s*\(\s*|binwrite\s*\(\s*|write\s*\(\s*|file_put_contents\s*\(\s*|open\s+\w+\s*,\s*['"]>>?)
    ['"]([^'"]{1,220})['"]
    """
)
_INLINE_B64_CALL_RE = re.compile(
    r"""(?x)
    (?:
        (?:base64\.)?(?:urlsafe_)?b64decode
        | a2b_base64
        | decode_base64
        | Base64\.(?:strict_|urlsafe_)?decode64
        | base64_decode
        | atob
    )\s*\(\s*(?:b|r|rb|br)?(['"])([A-Za-z0-9+/=_\-\s]{16,})\1
    """
)
_INLINE_NODE_BUF_B64_RE = re.compile(
    r"""Buffer\.from\s*\(\s*(['"])([A-Za-z0-9+/=_\-\s]{16,})\1\s*,\s*['"]base64(?:url)?['"]\s*\)"""
)
_INLINE_B32_CALL_RE = re.compile(
    r"""(?:base64\.)?b32decode\s*\(\s*(?:b|r|rb|br)?(['"])([A-Za-z2-7=\s]{16,})\1"""
)
_INLINE_B85_CALL_RE = re.compile(
    r"""(?:base64\.)?(b85decode|a85decode)\s*\(\s*(?:b|r|rb|br)?(['"])([^\s'"]{12,})\2"""
)
_INLINE_HEX_CALL_RE = re.compile(
    r"""(?x)
    (?:
        (?:bytes|bytearray)\.fromhex
        | (?:binascii\.)?unhexlify
        | hex2bin
    )\s*\(\s*(?:b|r)?(['"])([0-9A-Fa-f\s]{16,})\1
    | Buffer\.from\s*\(\s*(['"])([0-9A-Fa-f\s]{16,})\3\s*,\s*['"]hex['"]\s*\)
    | pack\s*\(\s*['"]H\*['"]\s*,\s*(['"])([0-9A-Fa-f\s]{16,})\5\s*\)
    """
)


def _extract_inline_interpreter_decoded_blobs(
    code_str: str,
    interp_name: str,
    layer_id: int,
    bomb_flags: list[str],
) -> list[dict[str, Any]]:
    """Statically recover embedded encoded binary/text payloads inside inline interpreter
    one-liners (`python3 -c`, `node -e`, `perl -e`, `ruby -e`, `php -r`), e.g.:
      `python3 -c "import base64; open('/tmp/x','wb').write(base64.b64decode('...'))"`
    Zero execution; bounded decompression with bomb guard.
    """
    if len(code_str) > MAX_VIEW_BYTES:
        code_str = code_str[:MAX_VIEW_BYTES]

    target_match = _INLINE_WRITE_TARGET_RE.search(code_str)
    target_path = target_match.group(1).strip() if target_match else ""
    if target_path.startswith(">"):
        target_path = target_path.lstrip(">").strip()

    decoded_items: list[tuple[bytes, str]] = []

    for m in _INLINE_B64_CALL_RE.finditer(code_str):
        raw_b = _safe_b64_multichunk(m.group(2), ignore_garbage=False)
        if raw_b and len(raw_b) >= 4:
            decoded_items.append((raw_b, f"{interp_name} inline base64"))

    for m in _INLINE_NODE_BUF_B64_RE.finditer(code_str):
        raw_b = _safe_b64_multichunk(m.group(2), ignore_garbage=False)
        if raw_b and len(raw_b) >= 4:
            decoded_items.append((raw_b, f"{interp_name} Buffer.from(base64)"))

    for m in _INLINE_B32_CALL_RE.finditer(code_str):
        raw_b = hs_deobf._safe_b32decode(m.group(2))
        if raw_b and len(raw_b) >= 4:
            decoded_items.append((raw_b, f"{interp_name} inline base32"))

    for m in _INLINE_B85_CALL_RE.finditer(code_str):
        fn_name, _, lit = m.group(1), m.group(2), m.group(3)
        try:
            raw_b = base64.b85decode(lit) if fn_name == "b85decode" else base64.a85decode(lit)
            if raw_b and len(raw_b) >= 4:
                decoded_items.append((raw_b, f"{interp_name} inline {fn_name}"))
        except Exception:
            pass

    for m in _INLINE_HEX_CALL_RE.finditer(code_str):
        hex_lit = m.group(2) or m.group(4) or m.group(6) or ""
        cleaned_hex = re.sub(r"\s+", "", hex_lit)
        if len(cleaned_hex) >= 8 and len(cleaned_hex) % 2 == 0:
            try:
                raw_b = bytes.fromhex(cleaned_hex)
                if len(raw_b) >= 4:
                    decoded_items.append((raw_b, f"{interp_name} inline hex"))
            except ValueError:
                pass

    out: list[dict[str, Any]] = []
    for raw_b, desc in decoded_items[:8]:
        out.append(
            {
                "data": raw_b,
                "source_desc": desc,
                "target_path": target_path,
                "interpreter_hint": "",
                "ext_hint": "",
                "layer_id": layer_id,
                "is_decoded": True,
            }
        )
        # Also safely decompress if decoded blob is gzip/bzip2/xz/zlib compressed
        comp_kind: str | None = None
        if len(raw_b) >= 2 and raw_b[:2] == b"\x1f\x8b":
            comp_kind = "gzip"
        elif len(raw_b) >= 3 and raw_b[:3] == b"BZh":
            comp_kind = "bzip2"
        elif len(raw_b) >= 6 and raw_b[:6] == b"\xfd7zXZ\x00":
            comp_kind = "lzma"
        elif len(raw_b) >= 2 and raw_b[0] == 0x78 and raw_b[1] in (0x01, 0x5E, 0x9C, 0xDA) and "zlib" in code_str:
            comp_kind = "zlib"

        if comp_kind is not None:
            try:
                if comp_kind == "zlib":
                    import zlib as _zlib

                    decomp_obj = _zlib.decompressobj()
                    dec = decomp_obj.decompress(raw_b, MAX_VIEW_BYTES + 1)
                    if len(dec) > MAX_VIEW_BYTES or (len(raw_b) > 0 and len(dec) / len(raw_b) > 100.0):
                        bomb_flags.append("DECOMPRESSION_BOMB:inline_zlib")
                        dec = b""
                else:
                    dec = hs_deobf._safe_decompress_stream(raw_b, comp_kind)
                if dec and len(dec) >= 4:
                    out.append(
                        {
                            "data": dec,
                            "source_desc": f"{desc} | {comp_kind} decompress",
                            "target_path": target_path,
                            "interpreter_hint": "",
                            "ext_hint": "",
                            "layer_id": layer_id,
                            "is_decoded": True,
                        }
                    )
            except hs_deobf._DecompressionBombError as bomb:
                bomb_flags.append(f"DECOMPRESSION_BOMB:{bomb.reason}")
            except Exception:
                pass
    return out


def extract_heredoc_and_inline_blobs(
    pillar_a: dict[str, Any],
    pillar_b: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Dedicated Heredoc & Inline-Blob Extractor harvesting:
    1. All heredoc bodies (quoted `<<'EOF'` AND unquoted `<<EOF`) + heredoc decode pipelines.
    2. Decoded binary/text blobs from `base64 -d`, `base32 -d`, `xxd -r -p`, `xxd -r`,
       `printf '\\x...'`, `echo -e '\\x...'`, `gzip -d`/`gunzip`/`zcat`, `bzip2 -d`,
       `xz -d`, `rev | base64 -d`, `tr ... | base64 -d`, and multi-chunk variable-assembled
       blobs written to files (`>`, `>>`, `tee`) or piped to interpreters.
    3. Inline interpreter script strings (`python3 -c`, `perl -e`, `node -e`, `ruby -e`,
       `php -r`, `lua -e`, `awk '...'`).
    """
    blobs: list[dict[str, Any]] = []
    bomb_flags: list[str] = []

    # --- Pass 1: Walk Pillar A AST on logical text and every unwrapped Pillar B layer ---
    seen_layer_texts: set[str] = set()
    logical_text = str(pillar_a.get("visual_forensics", {}).get("actual_logical_command", ""))
    layer_sources: list[tuple[int, str]] = [(0, logical_text)]
    for layer in pillar_b.get("layers", []):
        lid = int(layer.get("layer_id", 0))
        src = str(layer.get("source_text", ""))
        if src:
            layer_sources.append((lid, src))

    for lid, src in layer_sources:
        if not src or src in seen_layer_texts:
            continue
        seen_layer_texts.add(src)
        if "<<" in src:
            ast_root = hs_parser.parse_bash(src)
            blobs.extend(_walk_ast_heredocs_and_vars(ast_root, lid, bomb_flags))

    # --- Pass 2: Group Pillar B's resolved commands into pipelines & standalone stages ---
    # Pillar B ALREADY resolved variables (`$p1$p2`), arrays, substrings, namerefs, etc.!
    rec_cmds: list[dict[str, Any]] = list(pillar_b.get("recovered_commands", []))
    pipelines: list[tuple[int, list[dict[str, Any]]]] = []
    cur_pipe: list[dict[str, Any]] = []
    cur_lid: int | None = None

    for rc in rec_cmds:
        lid = int(rc.get("layer_id", 0))
        in_pipe = bool(rc.get("in_pipeline", False))
        pidx = int(rc.get("pipeline_index", 0))

        if in_pipe:
            if cur_pipe and cur_lid == lid and pidx == int(cur_pipe[-1].get("pipeline_index", -1)) + 1:
                cur_pipe.append(rc)
            else:
                if cur_pipe and cur_lid is not None:
                    pipelines.append((cur_lid, cur_pipe))
                cur_pipe = [rc]
                cur_lid = lid
        else:
            if cur_pipe and cur_lid is not None:
                pipelines.append((cur_lid, cur_pipe))
                cur_pipe = []
                cur_lid = None
            pipelines.append((lid, [rc]))
    if cur_pipe and cur_lid is not None:
        pipelines.append((cur_lid, cur_pipe))

    # Evaluate each resolved pipeline for decoded blobs + inline interpreter scripts
    for lid, stages in pipelines:
        # 2A. Harvest inline interpreter strings from every stage
        for st in stages:
            argv = [str(a) for a in (st.get("argv") or [])]
            if not argv:
                continue
            head = _cmd_basename(str(st.get("resolved_binary") or argv[0]))

            # Skip wrappers like `sudo`, `env`, `nohup`, `timeout`
            eff_argv = argv
            while len(eff_argv) >= 2 and _cmd_basename(eff_argv[0]) in (
                "sudo", "env", "nohup", "setsid", "command", "builtin", "exec",
            ):
                # Strip wrapper flags / env assignments
                k = 1
                while k < len(eff_argv):
                    tok = eff_argv[k]
                    if tok.startswith("-") or ("=" in tok and _cmd_basename(eff_argv[0]) == "env"):
                        k += 1
                    else:
                        break
                eff_argv = eff_argv[k:]
            if not eff_argv:
                continue
            eff_head = _cmd_basename(eff_argv[0])

            if eff_head in _INTERP_INLINE_FLAGS:
                flags = _INTERP_INLINE_FLAGS[eff_head]
                for idx_a in range(1, len(eff_argv) - 1):
                    if eff_argv[idx_a] in flags:
                        code_str = eff_argv[idx_a + 1]
                        if code_str and len(code_str.strip()) >= 4:
                            blobs.append(
                                {
                                    "data": code_str.encode("utf-8", errors="replace"),
                                    "source_desc": f"{eff_head} {eff_argv[idx_a]}",
                                    "target_path": "",
                                    "interpreter_hint": eff_head,
                                    "ext_hint": _INTERP_EXT_MAP.get(eff_head, ".txt"),
                                    "layer_id": lid,
                                    "is_decoded": False,
                                }
                            )
                            # Also recover embedded encoded binary drops inside inline scripts
                            blobs.extend(
                                _extract_inline_interpreter_decoded_blobs(
                                    code_str, eff_head, lid, bomb_flags
                                )
                            )
                        break
            elif eff_head in _AWK_BINS:
                # Extract first positional awk program string (skipping -F/-v/-f options)
                k = 1
                prog_str = ""
                while k < len(eff_argv):
                    tok = eff_argv[k]
                    if tok in ("-F", "-v", "-f") and k + 1 < len(eff_argv):
                        k += 2
                        continue
                    if tok.startswith("-"):
                        k += 1
                        continue
                    prog_str = tok
                    break
                if prog_str and len(prog_str.strip()) >= 6:
                    blobs.append(
                        {
                            "data": prog_str.encode("utf-8", errors="replace"),
                            "source_desc": f"{eff_head} inline program",
                            "target_path": "",
                            "interpreter_hint": "awk",
                            "ext_hint": ".awk",
                            "layer_id": lid,
                        }
                    )

        # 2B. Simulate decoded/escape-generated dataflow through pipeline stages
        stream_bytes: bytes | None = None
        transforms: list[str] = []
        used_escape_producer = False
        target_path = ""
        interp_sink = ""
        start_idx = 0

        first = stages[0]
        f_argv = [str(a) for a in (first.get("argv") or [])]
        f_redirs = list(first.get("redirections") or [])
        f_head = _cmd_basename(str(first.get("resolved_binary") or (f_argv[0] if f_argv else "")))

        if f_head == "echo":
            stream_bytes, used_escape_producer = _eval_echo_bytes(f_argv)
            target_path = _extract_write_target_from_redirs(f_redirs)
            start_idx = 1
        elif f_head == "printf":
            stream_bytes, used_escape_producer = _eval_printf_bytes(f_argv)
            target_path = _extract_write_target_from_redirs(f_redirs)
            start_idx = 1
        elif f_head == "cat":
            hs = _extract_herestring_from_redirs(f_redirs)
            if hs is not None:
                stream_bytes = (hs + "\n").encode("utf-8", errors="replace")
                target_path = _extract_write_target_from_redirs(f_redirs)
                start_idx = 1
        else:
            # Direct herestring into decoder (`base64 -d <<< '...' > /tmp/x`)
            hs = _extract_herestring_from_redirs(f_redirs)
            if hs is not None:
                stream_bytes = (hs + "\n").encode("utf-8", errors="replace")
                start_idx = 0

        if stream_bytes is not None:
            for st in stages[start_idx:]:
                s_argv = [str(a) for a in (st.get("argv") or [])]
                s_redirs = list(st.get("redirections") or [])
                if not s_argv:
                    continue
                s_head = _cmd_basename(str(st.get("resolved_binary") or s_argv[0]))
                s_redir_tgt = _extract_write_target_from_redirs(s_redirs)
                if s_redir_tgt:
                    target_path = s_redir_tgt

                if s_head in _ALL_INTERP_SINKS:
                    interp_sink = s_head
                    break

                new_b, tr_label, tee_tgt = _apply_pipeline_stage(
                    s_head, s_argv, stream_bytes, bomb_flags
                )
                if tee_tgt:
                    target_path = tee_tgt
                if new_b is not None:
                    stream_bytes = new_b
                    if tr_label:
                        transforms.append(tr_label)
                else:
                    stream_bytes = None
                    break

            # Emit blob if decoded by transforms OR escape-produced bytes written to a file/sink
            if stream_bytes is not None and len(stream_bytes) >= 4:
                is_magic = _infer_magic_extension(stream_bytes) is not None
                is_written_or_piped = bool(target_path or interp_sink)
                if transforms and (is_written_or_piped or is_magic or len(stream_bytes) >= 12):
                    blobs.append(
                        {
                            "data": stream_bytes,
                            "source_desc": " | ".join(transforms),
                            "target_path": target_path,
                            "interpreter_hint": interp_sink,
                            "ext_hint": "",
                            "layer_id": lid,
                            "is_decoded": True,
                        }
                    )
                elif used_escape_producer and (is_written_or_piped or is_magic):
                    blobs.append(
                        {
                            "data": stream_bytes,
                            "source_desc": f"{f_head} escaped byte payload",
                            "target_path": target_path,
                            "interpreter_hint": interp_sink,
                            "ext_hint": "",
                            "layer_id": lid,
                            "is_decoded": True,
                        }
                    )

    return blobs, bomb_flags


# ============================================================================
# Multi-View Fan-Out Builder (Strictly Bounded: 24 Views, 512 KiB/view, 1 MiB total)
# ============================================================================


_SUSPICIOUS_VIEW_TOKENS_RE = re.compile(
    r"(?i)(?:https?://|\bcurl\b|\bwget\b|\bbash\b|\bsh\b|\bexec\s*\(|\beval\s*\(|"
    r"\bimport\s+|\brequire\s*\(|\bbase64\b|fromhex|EICAR|X5O!|<!--|\.ssh/|\.aws/|"
    r"\.kube/|/etc/shadow|memfd_create|execveat|syscall|subprocess|urlopen|socket|"
    r"crontab|\.bashrc|\[Desktop Entry\]|\[build-system\]|mcpServers|folderOpen|"
    r"postinstall|preinstall|\$\(|\\x[0-9a-f]{2})"
)
_HIGH_SIGNAL_SCRIPT_EXTS: frozenset[str] = frozenset(
    {
        ".py", ".pl", ".rb", ".js", ".mjs", ".cjs", ".ts", ".php", ".lua", ".awk",
        ".c", ".h", ".cpp", ".rs", ".go", ".java", ".sh", ".bash", ".zsh",
        ".desktop", ".service", ".timer", ".socket", ".rules",
        ".elf", ".so", ".wasm", ".class", ".pyc", ".luac",
        ".zip", ".tar", ".gz", ".bz2", ".xz", ".deb", ".pdf", ".png", ".jpg", ".gif",
    }
)


def _score_candidate_priority(
    kind: str,
    data: bytes,
    filename_hint: str,
    *,
    is_decoded: bool = False,
) -> int:
    """Deterministic security priority ranking so decoy flooding (heredocs OR harmless
    base64 blobs) CANNOT evict high-signal views.

    Higher priority wins strictly before enforcing `MAX_PROBE_VIEWS = 24` and
    `MAX_TOTAL_PROBE_BYTES = 1 MiB`:
      100: Core reserved views (`raw_paste`, `despoofed_text`, `synthesized_capability_view`)
       95: Unwrapped Pillar B deobfuscation layers (`deobf_layer`)
       90: Binary magic / polyglot / container / bytecode views (header OR embedded magic)
       88: Decoded / transformed artifacts containing suspicious code/EICAR/manifest/control signals
       80: Untransformed high-signal manifests, scripts, configs, or suspicious-token heredocs
       40: Decoded plain benign-looking short text (loses to 88/90 under base64 decoy flooding!)
       20: Low-signal plain short untransformed `.txt` decoy heredocs
    """
    if kind in ("raw_paste", "despoofed_text", "synthesized_capability_view"):
        return 100
    if kind == "deobf_layer":
        return 95

    # Binary magic at offset 0 or embedded polyglot ELF/ZIP magic
    if _infer_magic_extension(data) is not None:
        return 90
    if b"\x7fELF" in data[:65536] or b"PK\x03\x04" in data[:65536] or b"\x00" in data[:512]:
        return 90

    is_manifest = filename_hint in _SAFE_MANIFEST_BASENAMES.values()
    head_txt = data[:4096].decode("utf-8", errors="replace")
    has_susp_tok = bool(_SUSPICIOUS_VIEW_TOKENS_RE.search(head_txt))

    has_spoof_ctrl = False
    for ch in head_txt[:512]:
        cp = ord(ch)
        if (
            cp in (0x1B, 0x9B)
            or (0x202A <= cp <= 0x202E)
            or (0x2066 <= cp <= 0x2069)
            or (0xE0000 <= cp <= 0xE007F)
        ):
            has_spoof_ctrl = True
            break

    ext = ("." + filename_hint.rsplit(".", 1)[-1].lower()) if "." in filename_hint else ""
    is_script_ext = ext in _HIGH_SIGNAL_SCRIPT_EXTS

    if is_decoded:
        if is_manifest or has_susp_tok or has_spoof_ctrl or is_script_ext:
            return 88
        # Decoded plain text without magic/suspicious indicators (e.g. decoy base64 flood)
        return 40

    if is_manifest or has_susp_tok or has_spoof_ctrl:
        return 80

    if is_script_ext:
        return 75

    # Untransformed plain text (e.g. decoy heredoc `cat <<'EOF' > /tmp/decoy_i.txt`)
    return 20


def build_probe_views(
    raw_bytes: bytes,
    pillar_a: dict[str, Any],
    pillar_b: dict[str, Any],
    pillar_c: dict[str, Any] | None = None,
    *,
    max_views: int = MAX_PROBE_VIEWS,
    max_view_bytes: int = MAX_VIEW_BYTES,
    max_total_bytes: int = MAX_TOTAL_PROBE_BYTES,
) -> tuple[list[ProbeView], bool, list[str]]:
    """Extract, deduplicate (by SHA-256), and priority-rank all high-value views from Pillars A+B+C.

    Priority-ranked selection guarantees that decoy flooding (e.g. 30+ harmless heredocs
    before a real EICAR/ELF/polyglot/script payload) CANNOT evict high-signal views past
    `MAX_PROBE_VIEWS = 24` or `MAX_TOTAL_PROBE_BYTES = 1 MiB`.

    View classes:
      1. `raw_paste`: exact pasted bytes
      2. `despoofed_text`: de-spoofed normalized logical command (if different from raw)
      3. `deobf_layer_k`: every unwrapped Bash layer from Pillar B (`Layer 1..N`)
      4. `extracted_artifact_i`: recovered artifacts from Pillar B + Heredoc & Inline-Blob Extractor
      5. `synthesized_capability_view`: clean normalized script joining resolved commands across layers

    Returns `(views, budget_capped, bomb_flags)`.
    """
    _ = pillar_c
    # Collect candidates first (deduplicated by SHA-256), then enforce priority-ranked budget!
    candidates: list[tuple[int, int, ProbeView]] = []  # (priority, encounter_order, view)
    sha_to_cand_idx: dict[str, int] = {}
    budget_capped = False
    artifact_counter = 0
    encounter_seq = 0

    def _is_better_filename_hint(new_hint: str, old_hint: str) -> bool:
        """Prefer specific hints (.py, .desktop, .service, .elf, package.json) over generic (.txt, .sh)."""
        generic = (".txt", ".bin", ".sh")
        old_gen = any(old_hint.endswith(g) for g in generic)
        new_gen = any(new_hint.endswith(g) for g in generic)
        if old_gen and not new_gen:
            return True
        if new_hint in _SAFE_MANIFEST_BASENAMES.values() and old_hint not in _SAFE_MANIFEST_BASENAMES.values():
            return True
        return False

    def _add_candidate(
        view_id: str,
        kind: str,
        data: bytes,
        filename_hint: str,
        source_desc: str,
        *,
        target_hint: str = "",
        layer_id: int = 0,
        is_decoded: bool = False,
    ) -> bool:
        nonlocal budget_capped, encounter_seq
        if not data:
            return False

        truncated = False
        payload = data
        if len(payload) > max_view_bytes:
            payload = payload[:max_view_bytes]
            truncated = True

        digest = hashlib.sha256(payload).hexdigest()
        prio = _score_candidate_priority(kind, payload, filename_hint, is_decoded=is_decoded)

        if digest in sha_to_cand_idx:
            # Upgrade filename hint & priority if duplicate artifact carries richer metadata
            cidx = sha_to_cand_idx[digest]
            old_prio, old_seq, existing = candidates[cidx]
            if existing.kind == "extracted_artifact" and _is_better_filename_hint(
                filename_hint, existing.filename_hint
            ):
                existing.filename_hint = filename_hint
                if target_hint and not existing.target_hint:
                    existing.target_hint = target_hint
            if prio > old_prio:
                candidates[cidx] = (prio, old_seq, existing)
            return False

        if len(candidates) >= _MAX_CANDIDATE_VIEWS:
            # Only evict lowest-priority candidate if new candidate has strictly higher priority
            budget_capped = True
            min_idx = min(range(len(candidates)), key=lambda i: (candidates[i][0], -candidates[i][1]))
            if prio <= candidates[min_idx][0]:
                return False
            evicted_sha = candidates[min_idx][2].sha256
            sha_to_cand_idx.pop(evicted_sha, None)
            encounter_seq += 1
            candidates[min_idx] = (
                prio,
                encounter_seq,
                ProbeView(
                    view_id=view_id,
                    kind=kind,
                    filename_hint=filename_hint,
                    data=payload,
                    sha256=digest,
                    source_desc=source_desc,
                    target_hint=target_hint,
                    layer_id=layer_id,
                    truncated=truncated,
                ),
            )
            sha_to_cand_idx[digest] = min_idx
            return True

        encounter_seq += 1
        sha_to_cand_idx[digest] = len(candidates)
        candidates.append(
            (
                prio,
                encounter_seq,
                ProbeView(
                    view_id=view_id,
                    kind=kind,
                    filename_hint=filename_hint,
                    data=payload,
                    sha256=digest,
                    source_desc=source_desc,
                    target_hint=target_hint,
                    layer_id=layer_id,
                    truncated=truncated,
                ),
            )
        )
        return True

    # 1. raw_paste
    _add_candidate(
        "raw_paste",
        "raw_paste",
        raw_bytes,
        "paste.sh",
        "exact pasted bytes",
        layer_id=0,
    )

    # 2. despoofed_text (if different from raw)
    logical_text = str(pillar_a.get("visual_forensics", {}).get("actual_logical_command", ""))
    if logical_text:
        _add_candidate(
            "despoofed_text",
            "despoofed_text",
            logical_text.encode("utf-8", errors="replace"),
            "paste.sh",
            "de-spoofed normalized logical text",
            layer_id=0,
        )

    # 3. deobf_layer_k (every unwrapped Bash layer from Pillar B)
    for layer in pillar_b.get("layers", []):
        lid = int(layer.get("layer_id", 0))
        if lid <= 0:
            continue
        src = str(layer.get("source_text", ""))
        if not src.strip():
            continue
        chain = " -> ".join(str(x) for x in (layer.get("transform_chain") or []))
        _add_candidate(
            f"deobf_layer_{lid}",
            "deobf_layer",
            src.encode("utf-8", errors="replace"),
            f"layer_{lid}.sh",
            f"unwrapped Bash layer {lid}" + (f" ({chain})" if chain else ""),
            layer_id=lid,
            is_decoded=True,
        )

    # 4A. Dedicated Heredoc & Inline-Blob Extractor (runs first so rich target/interp hints win dedup!)
    extra_blobs, bomb_flags = extract_heredoc_and_inline_blobs(pillar_a, pillar_b)
    decoded_text_snippets: list[str] = []

    for blob in extra_blobs:
        bdata: bytes = blob["data"]
        if not bdata:
            continue
        artifact_counter += 1
        fname = infer_synthetic_filename(
            bdata,
            view_kind="artifact",
            index=artifact_counter,
            target_path=str(blob.get("target_path", "")),
            interpreter_hint=str(blob.get("interpreter_hint", "")),
            ext_hint=str(blob.get("ext_hint", "")),
        )
        added = _add_candidate(
            f"extracted_artifact_{artifact_counter}",
            "extracted_artifact",
            bdata,
            fname,
            str(blob.get("source_desc", "extracted blob")),
            target_hint=str(blob.get("target_path", "")),
            layer_id=int(blob.get("layer_id", 0)),
            is_decoded=bool(blob.get("is_decoded", False)),
        )
        if not added:
            artifact_counter -= 1
        elif fname.endswith(".sh") and b"\x00" not in bdata[:512]:
            decoded_text_snippets.append(bdata.decode("utf-8", errors="replace").strip())

    # 4B. Every recovered artifact from Pillar B's `extracted_artifacts[]`
    for art in pillar_b.get("extracted_artifacts", []):
        b64_val = art.get("content_b64")
        txt_val = art.get("content_text")
        bdata = b""
        if isinstance(b64_val, str) and b64_val:
            try:
                bdata = base64.b64decode(b64_val)
            except Exception:
                bdata = b""
        elif isinstance(txt_val, str) and txt_val:
            bdata = txt_val.encode("utf-8", errors="replace")
        if not bdata:
            continue

        artifact_counter += 1
        sug = str(art.get("suggested_filename", ""))
        ext_hint = ""
        if "." in sug:
            ext_hint = "." + sug.rsplit(".", 1)[-1]
        fname = infer_synthetic_filename(
            bdata,
            view_kind="artifact",
            index=artifact_counter,
            target_path="",
            interpreter_hint=str(art.get("artifact_type", "")),
            ext_hint=ext_hint,
        )
        art_src_tr = str(art.get("source_transform", "pillar_b_artifact"))
        art_tr_low = art_src_tr.lower()
        art_is_decoded = bool(art_tr_low) and (
            "heredoc" not in art_tr_low
            or any(
                k in art_tr_low
                for k in ("base64", "base32", "xxd", "gzip", "gunzip", "bzip2", "xz", "openssl", "rev", "tr", "sed", "decode")
            )
        )
        added = _add_candidate(
            f"extracted_artifact_{artifact_counter}",
            "extracted_artifact",
            bdata,
            fname,
            art_src_tr,
            layer_id=int(art.get("layer_id", 0)),
            is_decoded=art_is_decoded,
        )
        if not added:
            artifact_counter -= 1

    # 5. synthesized_capability_view (clean normalized script joining resolved commands & pipelines across layers)
    synth_lines: list[str] = []
    seen_synth: set[str] = set()

    def _add_synth_line(line: str) -> None:
        s = line.strip()
        if s and s not in seen_synth:
            seen_synth.add(s)
            synth_lines.append(s)

    def _format_cmd_with_redirs(rc: dict[str, Any]) -> str:
        base = str(rc.get("canonical_command", "")).strip()
        if not base:
            return ""
        redirs = rc.get("redirections") or []
        if not redirs:
            return base
        rparts: list[str] = [base]
        for r in redirs:
            op = str(r.get("op") or r.get("operator") or "")
            tgt = r.get("target")
            if isinstance(tgt, dict):
                tgt = tgt.get("raw", "")
            tgt_s = str(tgt or "").strip()
            if op and tgt_s:
                rparts.append(f"{op} {tgt_s}")
        return " ".join(rparts)

    # Reconstruct resolved pipelines faithfully so HearthProbe ACG & Rust worker see `cmd1 | cmd2` chains!
    rec_cmds: list[dict[str, Any]] = list(pillar_b.get("recovered_commands", []))
    pipe_buf: list[str] = []
    pipe_lid: int | None = None
    last_pidx = -1
    for rc in rec_cmds:
        lid = int(rc.get("layer_id", 0))
        in_pipe = bool(rc.get("in_pipeline", False))
        pidx = int(rc.get("pipeline_index", 0))
        rendered = _format_cmd_with_redirs(rc)
        if not rendered:
            continue
        if in_pipe:
            if pipe_buf and pipe_lid == lid and pidx == last_pidx + 1:
                pipe_buf.append(rendered)
                last_pidx = pidx
            else:
                if pipe_buf:
                    _add_synth_line(" | ".join(pipe_buf))
                pipe_buf = [rendered]
                pipe_lid = lid
                last_pidx = pidx
        else:
            if pipe_buf:
                _add_synth_line(" | ".join(pipe_buf))
                pipe_buf = []
                pipe_lid = None
                last_pidx = -1
            _add_synth_line(rendered)
    if pipe_buf:
        _add_synth_line(" | ".join(pipe_buf))

    canonical_script = str(pillar_b.get("canonical_script", ""))
    for ln in canonical_script.splitlines():
        if ln.strip() and not any(ln.strip() in existing for existing in synth_lines):
            _add_synth_line(ln)
    for snippet in decoded_text_snippets:
        for ln in snippet.splitlines():
            _add_synth_line(ln)

    if synth_lines:
        synth_bytes = ("\n".join(synth_lines) + "\n").encode("utf-8", errors="replace")
        _add_candidate(
            "synthesized_capability_view",
            "synthesized_capability_view",
            synth_bytes,
            "paste.sh",
            "synthesized cross-layer capability script",
            layer_id=0,
        )

    # 6. Priority-Ranked Budget Enforcement (anti-flooding + latency bound)
    total_cand_bytes = sum(len(v.data) for _, _, v in candidates)
    is_flooded = len(candidates) > max_views
    if is_flooded or total_cand_bytes > max_total_bytes:
        budget_capped = True
        ranked = sorted(candidates, key=lambda item: (-item[0], item[1]))
    else:
        ranked = candidates

    selected: list[tuple[int, ProbeView]] = []
    total_bytes = 0
    low_prio_kept = 0
    for prio, seq, view in ranked:
        if len(selected) >= max_views:
            budget_capped = True
            break
        # Under view-budget flooding, cap low-signal plain decoy views (heredocs or plain decoy b64)
        # so high-signal views win AND warm latency stays crisp (< 250 ms p99)
        if is_flooded and prio <= 40:
            if low_prio_kept >= _MAX_FLOOD_DECOY_VIEWS:
                budget_capped = True
                continue
            low_prio_kept += 1

        remaining = max_total_bytes - total_bytes
        if remaining <= 0:
            budget_capped = True
            break
        if len(view.data) > remaining:
            if remaining < 16:
                budget_capped = True
                continue
            clipped = view.data[:remaining]
            view = ProbeView(
                view_id=view.view_id,
                kind=view.kind,
                filename_hint=view.filename_hint,
                data=clipped,
                sha256=hashlib.sha256(clipped).hexdigest(),
                source_desc=view.source_desc,
                target_hint=view.target_hint,
                layer_id=view.layer_id,
                truncated=True,
            )
            budget_capped = True
        total_bytes += len(view.data)
        selected.append((seq, view))

    # Restore deterministic encounter ordering and clean artifact numbering
    selected.sort(key=lambda pair: pair[0])
    views: list[ProbeView] = []
    final_art_idx = 0
    for _, v in selected:
        if v.kind == "extracted_artifact":
            final_art_idx += 1
            v.view_id = f"extracted_artifact_{final_art_idx}"
        views.append(v)

    return views, budget_capped, bomb_flags


# ============================================================================
# Signal-to-Plain-English Descriptions & MITRE ATT&CK Extraction
# ============================================================================


def _split_mitre_tags(raw_mitre: str) -> list[str]:
    if not raw_mitre:
        return []
    out: list[str] = []
    for part in re.split(r"[+,;\s]+", raw_mitre.strip()):
        tok = part.strip()
        if re.fullmatch(r"T\d{4}(?:\.\d{3})?", tok):
            out.append(tok)
    return out


def _describe_probe_signal_plain_english(
    code: str,
    stage: str,
    view: ProbeView,
) -> str:
    """Produce a crystal-clear, display-safe plain-English explanation of a HearthProbe signal."""
    where = _safe(view.source_desc, max_len=80)
    if view.target_hint:
        where += f" targeting `{_safe(view.target_hint, max_len=90)}`"
    hint = _safe(view.filename_hint, max_len=64)
    safe_code = _safe(code, max_len=64)

    if code.startswith("polyglot.") or code.startswith("carve."):
        return (
            f"Deep inspection (`HearthProbe`) detected a disguised polyglot or embedded binary "
            f"payload (`{safe_code}`) inside `{hint}` ({where})."
        )
    if code == "archive.path_traversal":
        return (
            f"Deep inspection (`HearthProbe`) detected an archive with path-traversal entries (`../`) "
            f"inside `{hint}` ({where}) that can overwrite files outside the extraction folder."
        )
    if code.startswith("archive."):
        return (
            f"Deep inspection (`HearthProbe`) detected a suspicious archive payload (`{safe_code}`) "
            f"inside `{hint}` ({where})."
        )
    if stage == "stage3" or code.startswith(("elf.", "ebpf.", "wasm.", "pyc.", "jvm.", "lua_bc.", "binary.")):
        return (
            f"Deep binary analysis (`HearthProbe`) flagged suspicious executable/bytecode traits "
            f"(`{safe_code}`) inside hidden binary `{hint}` ({where})."
        )
    if code == "ACG_STAGED_REMOTE_EXEC":
        return (
            f"Deep inspection (`HearthProbe`) uncovered a hidden staged download-and-execute payload "
            f"inside `{hint}` ({where})."
        )
    if code == "ACG_CRED_EXFIL":
        return (
            f"Deep inspection (`HearthProbe`) uncovered credential theft and network exfiltration logic "
            f"inside `{hint}` ({where})."
        )
    if code == "ACG_NETWORK_SHELL":
        return (
            f"Deep inspection (`HearthProbe`) uncovered reverse/network shell code inside `{hint}` ({where})."
        )
    if code.startswith("ACG_PERSIST"):
        return (
            f"Deep inspection (`HearthProbe`) uncovered persistence/autostart installation logic "
            f"(`{safe_code}`) inside `{hint}` ({where})."
        )
    if code == "ACG_SUPPLY_CHAIN_HOOK":
        return (
            f"Deep inspection (`HearthProbe`) uncovered a malicious supply-chain install/agent hook "
            f"inside `{hint}` ({where})."
        )
    if code == "ACG_OBFUSCATED_EXEC":
        return (
            f"Deep inspection (`HearthProbe`) uncovered obfuscated dynamic code execution inside `{hint}` ({where})."
        )
    if code.startswith("obf.xor") or code == "obf.deep_nested_encoding":
        return (
            f"Deep inspection (`HearthProbe`) recovered XOR-encrypted or deeply nested hidden payload "
            f"(`{safe_code}`) inside `{hint}` ({where})."
        )
    if code.startswith("stat.") or stage == "stage4b":
        return (
            f"Statistical obfuscation analysis (`HearthProbe`) flagged an unknown heavily obfuscated loader "
            f"(`{safe_code}`) inside `{hint}` ({where})."
        )
    return (
        f"Deep inspection (`HearthProbe`) flagged malicious capability `{safe_code}` inside `{hint}` ({where})."
    )


def _is_high_confidence_hearthprobe_signal(sig: dict[str, Any]) -> bool:
    code = str(sig.get("code", ""))
    stage = str(sig.get("stage", ""))
    if stage in ("stage0", "stage2", "stage3", "stage4b"):
        return True
    if code in ("obf.xor_single_byte_recovered", "obf.xor_multibyte_recovered", "obf.deep_nested_encoding"):
        return True
    return False


# ============================================================================
# Calibrated Multi-Pillar Evidence Fusion (`analyze_pillar_d`)
# ============================================================================


def analyze_pillar_d(
    raw_bytes: bytes | str,
    *,
    rust_client: RustScanWorkerClient | None = None,
    enable_rust_worker: bool = True,
    pillar_c_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Unified Pillar D entrypoint: runs Pillars A + B + C + Multi-View Python `HearthProbe`
    + Live Compiled Rust `hearth-scan-worker`, returning calibrated fused verdict and
    display-safe plain-English explanation.
    """
    if isinstance(raw_bytes, str):
        data = raw_bytes.encode("utf-8", errors="surrogateescape")
    elif isinstance(raw_bytes, (bytes, bytearray)):
        data = bytes(raw_bytes)
    else:
        raise TypeError(f"Expected bytes or str, got {type(raw_bytes).__name__}")

    # 1. Pillars A + B + C (or reuse caller-supplied Pillar C report)
    if pillar_c_report is None:
        pc = hs_translate.analyze_pillar_c(data)
    else:
        pc = pillar_c_report
    pb = pc["pillar_b"]
    pa = pb["pillar_a"]

    # 2. Multi-View Fan-Out Extraction (bounded <= 24 views, <= 1 MiB total)
    views, budget_capped, bomb_flags = build_probe_views(data, pa, pb, pc)

    # 3. Acquire Rust client (reuse caller's or warm singleton unless explicitly disabled)
    effective_rust_enabled = bool(enable_rust_worker)
    active_rust_client: RustScanWorkerClient | None = None
    if effective_rust_enabled:
        active_rust_client = rust_client if rust_client is not None else get_default_rust_client()
        if not active_rust_client.enable_rust_worker:
            effective_rust_enabled = False

    # 4. Scan every view across BOTH Python HearthProbe (in-memory) AND Live Rust worker (sealed O_RDONLY memfd)
    view_results: list[dict[str, Any]] = []
    all_probe_signals: dict[str, dict[str, Any]] = {}
    py_any_detected = False
    py_max_tier_num = 0
    py_max_score = 0.0

    rust_any_invoked = False
    rust_hits: list[str] = []
    rust_incomplete_count = 0
    rust_error_count = 0
    rust_total_latency_ms = 0.0
    rust_worker_pid: int | None = None

    # Track per-view hit summaries for crisp plain-English enrichment
    probe_plain_findings: list[tuple[int, str]] = []  # (severity_rank, sentence)
    probe_hidden_notes: list[str] = []

    for v in views:
        py_res = run_python_hearthprobe_bytes(v.data, v.filename_hint)
        if py_res["detected"]:
            py_any_detected = True
            tnum = _HEARTHPROBE_TIER_NUM.get(py_res["tier"], 0)
            if tnum > py_max_tier_num:
                py_max_tier_num = tnum
            if py_res["score"] > py_max_score:
                py_max_score = py_res["score"]

        view_py_codes: list[str] = []
        for sig in py_res["signals"]:
            code = str(sig.get("code", ""))
            stage = str(sig.get("stage", ""))
            sev = float(sig.get("severity", 0.0))
            mitre = str(sig.get("mitre", ""))
            detail = _safe(str(sig.get("detail", "")), max_len=200)
            view_py_codes.append(code)

            prev = all_probe_signals.get(code)
            prefer_new = (
                prev is None
                or sev > prev["severity"]
                or (
                    sev == prev["severity"]
                    and prev.get("view_kind") in ("raw_paste", "despoofed_text")
                    and v.kind in ("extracted_artifact", "deobf_layer")
                )
            )
            if prefer_new:
                all_probe_signals[code] = {
                    "code": code,
                    "stage": stage,
                    "severity": sev,
                    "mitre": mitre,
                    "view_id": v.view_id,
                    "view_kind": v.kind,
                    "filename_hint": v.filename_hint,
                    "target_hint": _safe(v.target_hint, max_len=120),
                    "detail": detail,
                }

        if effective_rust_enabled and active_rust_client is not None:
            r_res = active_rust_client.scan_bytes(v.data)
            r_verdict = str(r_res["verdict"])
            r_lat = float(r_res["elapsed_ms"])
            if r_res["invoked"]:
                rust_any_invoked = True
            if r_res["worker_pid"] is not None:
                rust_worker_pid = int(r_res["worker_pid"])
            rust_total_latency_ms += r_lat
            if r_verdict == "review":
                rust_hits.append(v.view_id)
            elif r_verdict == "incomplete":
                rust_incomplete_count += 1
            elif r_verdict == "error":
                rust_error_count += 1
        else:
            r_verdict = "disabled"
            r_lat = 0.0

        # Build plain-English probe findings for this view
        if py_res["detected"] and py_res["signals"]:
            top_sigs = sorted(
                py_res["signals"],
                key=lambda s: (-float(s.get("severity", 0.0)), str(s.get("code", ""))),
            )
            for s in top_sigs[:2]:
                if _is_high_confidence_hearthprobe_signal(s):
                    sent = _describe_probe_signal_plain_english(
                        str(s.get("code", "")), str(s.get("stage", "")), v
                    )
                    srank = 4 if float(s.get("severity", 0.0)) >= 8.0 or py_res["tier"] == "T4" else 3
                    probe_plain_findings.append((srank, sent))
                    if v.kind in ("extracted_artifact", "deobf_layer"):
                        probe_hidden_notes.append(
                            f"HearthProbe detected `{_safe(str(s.get('code', '')), max_len=64)}` "
                            f"inside `{_safe(v.filename_hint, max_len=64)}` ({_safe(v.source_desc, max_len=80)})"
                            + (f" targeting `{_safe(v.target_hint, max_len=90)}`" if v.target_hint else "")
                            + "."
                        )
        elif r_verdict == "review":
            # Rust YARA-X or Rust hearth-probe caught something Python HearthProbe did not (e.g. EICAR / YARA-X rule!)
            where = _safe(v.source_desc, max_len=80)
            if v.target_hint:
                where += f" targeting `{_safe(v.target_hint, max_len=90)}`"
            sent = (
                f"Live Rust deep scanner (`hearth-scan-worker` YARA-X / binary engine) flagged "
                f"`{_safe(v.filename_hint, max_len=64)}` ({where}) as a known malware or high-risk threat pattern."
            )
            srank = 4 if v.kind in ("extracted_artifact", "deobf_layer") else 3
            probe_plain_findings.append((srank, sent))
            probe_hidden_notes.append(
                f"Rust `hearth-scan-worker` (YARA-X / binary engine) matched `{_safe(v.filename_hint, max_len=64)}` ({where})."
            )

        view_results.append(
            {
                "view_id": v.view_id,
                "kind": v.kind,
                "filename_hint": v.filename_hint,
                "sha256": v.sha256,
                "size_bytes": len(v.data),
                "truncated": v.truncated,
                "layer_id": v.layer_id,
                "source_desc": _safe(v.source_desc, max_len=120),
                "target_hint": _safe(v.target_hint, max_len=120),
                "python_detected": py_res["detected"],
                "python_tier": py_res["tier"],
                "python_score": py_res["score"],
                "python_signals": sorted(set(view_py_codes)),
                "rust_verdict": r_verdict,
                "rust_latency_ms": round(r_lat, 4),
            }
        )

    # 5. Calibrated Multi-Pillar Evidence Fusion
    pre_tier_num = int(pc["tier_num"])
    pre_tier = str(pc["tier"])
    pre_score = float(pc["risk_score"])

    fused_tier_num = pre_tier_num
    fused_score = pre_score

    sorted_probe_signals = sorted(
        all_probe_signals.values(),
        key=lambda s: (-float(s["severity"]), str(s["stage"]), str(s["code"])),
    )
    high_conf_sigs = [s for s in sorted_probe_signals if _is_high_confidence_hearthprobe_signal(s)]
    stages_hit = {str(s["stage"]) for s in high_conf_sigs}
    hit_in_hidden_view = any(
        vr["kind"] in ("extracted_artifact", "deobf_layer")
        and (vr["python_detected"] or vr["rust_verdict"] == "review")
        for vr in view_results
    )
    rust_hit_any = len(rust_hits) > 0
    has_structural_or_binary_sig = any(
        str(s["stage"]) in ("stage0", "stage3", "stage4b")
        or str(s["code"]).startswith(("polyglot.", "carve.", "archive.", "elf.", "ebpf.", "wasm.", "pyc.", "jvm.", "lua_bc.", "binary.", "stat."))
        for s in high_conf_sigs
    )

    # Decompression bomb detected in extractor -> T4 CRITICAL
    decompression_bomb = bool(bomb_flags) or ("DECOMPRESSION_BOMB_DETECTED" in pb.get("budget_flags", []))
    if decompression_bomb:
        fused_tier_num = 4
        fused_score = max(fused_score, 0.96)
        probe_plain_findings.append(
            (
                4,
                "Detected a decompression bomb exceeding safe memory/ratio limits (512 KiB / 100:1) inside an embedded compressed payload.",
            )
        )

    # Python HearthProbe elevation rules
    if py_any_detected:
        if py_max_tier_num >= 4 or py_max_score >= 8.5:
            fused_tier_num = 4
            fused_score = max(fused_score, 0.93)
        elif py_max_tier_num == 3 or py_max_score >= 6.5:
            if (
                (rust_hit_any and (hit_in_hidden_view or pre_tier_num >= 3 or len(stages_hit) >= 2))
                or has_structural_or_binary_sig
                or len(high_conf_sigs) >= 2
            ):
                fused_tier_num = 4
                fused_score = max(fused_score, 0.91)
            else:
                fused_tier_num = max(fused_tier_num, 3)
                fused_score = max(fused_score, 0.78)
        elif py_max_tier_num == 2 or py_max_score >= 3.5:
            if rust_hit_any or has_structural_or_binary_sig or high_conf_sigs:
                fused_tier_num = max(fused_tier_num, 3)
                fused_score = max(fused_score, 0.75)
            else:
                fused_tier_num = max(fused_tier_num, 2)
                fused_score = max(fused_score, 0.50)

    # Live Rust `hearth-scan-worker` elevation rules
    rust_hit_in_hidden_view = any(
        vr["kind"] in ("extracted_artifact", "deobf_layer") and vr["rust_verdict"] == "review"
        for vr in view_results
    )
    rust_hit_in_raw = any(
        vr["kind"] == "raw_paste" and vr["rust_verdict"] == "review"
        for vr in view_results
    )
    if rust_hit_any:
        if rust_hit_in_hidden_view and (not rust_hit_in_raw or py_any_detected or pre_tier_num >= 3):
            # Live compiled Rust YARA-X / binary engine matched a concealed extracted artifact
            # (e.g. encoded EICAR, YARA-X ELF indicator, or unwrapped stage) -> T4 CRITICAL
            fused_tier_num = 4
            fused_score = max(fused_score, 0.92 if py_any_detected else 0.91)
        elif hit_in_hidden_view or pre_tier_num >= 3 or py_max_tier_num >= 3:
            if py_max_tier_num >= 3 or pre_tier_num >= 4 or (hit_in_hidden_view and py_any_detected):
                fused_tier_num = 4
                fused_score = max(fused_score, 0.92)
            else:
                fused_tier_num = max(fused_tier_num, 3)
                fused_score = max(fused_score, 0.82)
        else:
            # YARA-X / Rust hearth-probe hit on raw paste (e.g. EICAR or YARA-X rule)
            fused_tier_num = max(fused_tier_num, 3)
            fused_score = max(fused_score, 0.80)

    # Small deterministic corroboration bump when both engines + Pillar C agree
    if fused_tier_num == 4 and py_any_detected and rust_hit_any:
        fused_score = min(1.00, round(max(fused_score, pre_score + 0.02), 2))
    else:
        fused_score = min(1.00, round(fused_score, 2))

    fused_tier, fused_verdict = hs_translate.TIER_TO_VERDICT[fused_tier_num]
    elevated_by_pillar_d = fused_tier_num > pre_tier_num

    # 6. Collect MITRE ATT&CK Techniques across Pillars C + D
    mitre_set: set[str] = set()
    for eff in pc.get("effects", []):
        if eff.get("is_threat"):
            for tid in _EFFECT_TYPE_MITRE.get(str(eff.get("effect_type", "")), ()):
                mitre_set.add(tid)
    for sig in sorted_probe_signals:
        for tid in _split_mitre_tags(str(sig.get("mitre", ""))):
            mitre_set.add(tid)
    if rust_hit_any and not mitre_set:
        mitre_set.add("T1059.004")
    mitre_techniques = sorted(mitre_set)

    # 7. Enrich plain_english_steps, headline, hidden_behaviors_uncovered & recommendation
    # Deduplicate probe plain-English findings ordered by descending severity
    probe_plain_findings.sort(key=lambda pair: (-pair[0], pair[1]))
    dedup_probe_sentences: list[str] = []
    seen_ps: set[str] = set()
    for _, sent in probe_plain_findings:
        if sent not in seen_ps:
            seen_ps.add(sent)
            dedup_probe_sentences.append(sent)

    # Merge plain_english_steps (strip old numbering, hoist Pillar D discoveries when elevated or hidden)
    raw_c_steps: list[str] = []
    for st in pc.get("plain_english_steps", []):
        cleaned_st = re.sub(r"^\d+\.\s*", "", str(st).strip())
        if cleaned_st:
            raw_c_steps.append(cleaned_st)

    merged_step_bodies: list[str] = []
    if elevated_by_pillar_d:
        for s in dedup_probe_sentences:
            if s not in merged_step_bodies:
                merged_step_bodies.append(s)
        for s in raw_c_steps:
            # Drop benign-only "No executable commands" placeholder if Pillar D found a real threat
            if s.startswith("Contains no executable shell commands"):
                continue
            if s not in merged_step_bodies:
                merged_step_bodies.append(s)
    else:
        for s in raw_c_steps:
            if s not in merged_step_bodies:
                merged_step_bodies.append(s)
        if hit_in_hidden_view or has_structural_or_binary_sig or (rust_hit_any and not py_any_detected):
            for s in dedup_probe_sentences:
                if s not in merged_step_bodies:
                    merged_step_bodies.append(s)

    plain_english_steps = [f"{i + 1}. {body}" for i, body in enumerate(merged_step_bodies)]

    # Enrich hidden_behaviors_uncovered
    hidden_behaviors = list(pc.get("hidden_behaviors_uncovered", []))
    for note in probe_hidden_notes:
        if note not in hidden_behaviors:
            hidden_behaviors.append(note)

    # Enrich / upgrade headline and recommendation if Pillar D elevated the verdict
    headline = str(pc.get("headline", ""))
    recommendation = str(pc.get("recommendation", ""))

    if elevated_by_pillar_d:
        if fused_tier_num == 4:
            if decompression_bomb:
                headline = "CRITICAL: Decompression bomb detected inside embedded compressed payload."
            elif has_structural_or_binary_sig:
                headline = "CRITICAL: Deep inspection uncovered a malicious hidden binary, polyglot, or archive payload."
            elif hit_in_hidden_view:
                headline = "CRITICAL: Deep inspection uncovered a malicious payload hidden inside an embedded artifact or heredoc."
            else:
                headline = "CRITICAL: Deep threat inspection (`HearthProbe` + Rust `hearth-scan-worker`) flagged malicious code."
            recommendation = (
                "Do NOT paste or run this command in your terminal. "
                "Deep inspection detected a hidden malicious payload; clear your clipboard immediately."
            )
        elif fused_tier_num == 3:
            if has_structural_or_binary_sig:
                headline = "DANGEROUS: Deep inspection flagged a suspicious hidden binary, polyglot, or archive payload."
            elif hit_in_hidden_view:
                headline = "DANGEROUS: Deep inspection uncovered a dangerous payload hidden inside an embedded artifact or heredoc."
            elif rust_hit_any and not py_any_detected:
                headline = "DANGEROUS: Live Rust YARA-X / binary engine (`hearth-scan-worker`) flagged a known threat signature."
            else:
                headline = "DANGEROUS: Deep inspection (`HearthProbe`) flagged high-risk threat signals in this command."
            recommendation = (
                "Do NOT run this command unless you personally authored and verified every embedded file and decoded payload. "
                "Clear your clipboard if this came from an untrusted source."
            )

    # Hard Zero False-Reassurance Invariant Assertion
    if fused_tier_num >= 3:
        combined_lower = (headline + " " + recommendation).lower()
        for phrase in _FORBIDDEN_REASSURANCE_PHRASES:
            assert phrase not in combined_lower, (
                f"False-reassurance phrase '{phrase}' emitted on fused {fused_verdict} verdict"
            )

    # Overall Rust worker verdict summary
    if not effective_rust_enabled:
        rust_overall_verdict = "disabled"
    elif rust_hits:
        rust_overall_verdict = "review"
    elif rust_error_count > 0:
        rust_overall_verdict = "error"
    elif rust_incomplete_count > 0:
        rust_overall_verdict = "incomplete"
    else:
        rust_overall_verdict = "no-match"

    # Build fused output preserving Pillar C contract + Pillar D deep-scan bridge telemetry
    out: dict[str, Any] = dict(pc)
    out.update(
        {
            "schema_version": "hearthshell.pillar_d.v1",
            "tier": fused_tier,
            "tier_num": fused_tier_num,
            "verdict": fused_verdict,
            "risk_score": fused_score,
            "headline": headline,
            "plain_english_steps": plain_english_steps,
            "hidden_behaviors_uncovered": hidden_behaviors,
            "mitre_techniques": mitre_techniques,
            "recommendation": recommendation,
            "pillar_c": {
                "tier": pre_tier,
                "tier_num": pre_tier_num,
                "verdict": str(pc["verdict"]),
                "risk_score": pre_score,
                "headline": str(pc["headline"]),
            },
            "probe_bridge": {
                "views_scanned": len(views),
                "total_probe_bytes": sum(len(v.data) for v in views),
                "budget_capped": budget_capped,
                "python_hearthprobe_invoked": len(views) > 0,
                "python_hearthprobe_detected": py_any_detected,
                "python_hearthprobe_max_tier": f"T{py_max_tier_num}",
                "python_hearthprobe_max_score": round(py_max_score, 3),
                "rust_worker_enabled": effective_rust_enabled,
                "rust_worker_invoked": rust_any_invoked,
                "rust_worker_verdict": rust_overall_verdict,
                "rust_worker_hits": rust_hits,
                "rust_worker_incomplete_count": rust_incomplete_count,
                "rust_worker_pid": rust_worker_pid,
                "rust_worker_latency_ms": round(rust_total_latency_ms, 4),
                "hearthprobe_signals": sorted_probe_signals,
                "views": view_results,
                "elevated_by_pillar_d": elevated_by_pillar_d,
                "pre_fusion_tier": pre_tier,
                "post_fusion_tier": fused_tier,
                "decompression_bomb_detected": decompression_bomb,
                "zero_disk_writes": True,
            },
        }
    )
    return out


# ============================================================================
# CLI Entrypoint
# ============================================================================


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthShell Pillar D — Multi-View HearthProbe + Rust hearth-scan-worker Bridge CLI"
    )
    parser.add_argument("--text", type=str, default=None, help="Inline shell command to analyze")
    parser.add_argument(
        "--disable-rust-worker",
        action="store_true",
        help="Explicitly disable the live Rust hearth-scan-worker sibling process",
    )
    parser.add_argument("--compact", action="store_true", help="Omit nested pillar_b payload")
    args = parser.parse_args(argv)

    raw = args.text.encode("utf-8") if args.text is not None else sys.stdin.buffer.read()
    with RustScanWorkerClient(enable_rust_worker=not args.disable_rust_worker) as client:
        report = analyze_pillar_d(
            raw,
            rust_client=client,
            enable_rust_worker=not args.disable_rust_worker,
        )
    if args.compact:
        report = {k: v for k, v in report.items() if k != "pillar_b"}
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
