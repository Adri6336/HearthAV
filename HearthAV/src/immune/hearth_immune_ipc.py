"""HearthImmune same-UID SO_PEERCRED control IPC and atomic thaw generation sync."""
from __future__ import annotations

import json
import os
import re
import secrets
import socket
import stat
import struct
import time
from pathlib import Path
from typing import Any, Callable

try:
    from .hi_bindings import (
        HI_REPLACE_FSYNC_DIR,
        HI_REPLACE_REJECT_HARDLINK,
        HICore,
        HIError,
        canonical_json,
    )
except ImportError:
    from hi_bindings import (
        HI_REPLACE_FSYNC_DIR,
        HI_REPLACE_REJECT_HARDLINK,
        HICore,
        HIError,
        canonical_json,
    )

INCIDENT_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
MAX_CONTROL_BYTES = 4096
THAW_GEN_NAME = "thaw.gen"
CONTROL_SOCK_NAME = "immune.sock"


def read_thaw_gen_stamp(state_dir: Path) -> tuple[int, int, int] | None:
    """Fast lstat check on owner-only thaw generation marker (zero SQLite overhead)."""
    try:
        st = os.lstat(Path(state_dir) / THAW_GEN_NAME)
    except OSError:
        return None
    if (
        not stat.S_ISREG(st.st_mode)
        or st.st_uid != os.getuid()
        or st.st_nlink != 1
        or (st.st_mode & 0o077)
    ):
        return None
    return (st.st_ino, st.st_mtime_ns, st.st_size)


def bump_thaw_gen(core: HICore, state_dir: Path, incident_id: str) -> tuple[int, int, int] | None:
    """Atomically publish a fresh 0600 thaw generation stamp for concurrent engines."""
    payload = canonical_json({
        "incident_id": str(incident_id)[:128],
        "ts_ns": time.time_ns(),
        "nonce": secrets.token_hex(8),
    }).encode("ascii")
    try:
        core.atomic_replace_file(
            Path(state_dir) / THAW_GEN_NAME,
            payload,
            mode=0o600,
            flags=HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
        )
        return read_thaw_gen_stamp(state_dir)
    except (HIError, OSError):
        return None


def socket_identity(path: Path) -> tuple[int, int, int] | None:
    """Verify a local Unix socket is owner-only, single-link, and non-symlink."""
    try:
        st = path.lstat()
    except OSError:
        return None
    if (
        not stat.S_ISSOCK(st.st_mode)
        or st.st_uid != os.getuid()
        or st.st_nlink != 1
        or (st.st_mode & 0o077)
    ):
        return None
    return (st.st_dev, st.st_ino, st.st_ctime_ns)


def peer_uid(sock: socket.socket) -> int | None:
    """Return kernel-verified SO_PEERCRED UID for a connected AF_UNIX socket."""
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        return int(uid)
    except OSError:
        return None


def request_live_thaw(
    state_dir: Path,
    incident_id: str,
    false_positive: bool,
    *,
    timeout: float = 2.5,
) -> dict[str, Any] | None:
    """Ask a running session monitor to reverse M1/M2 containment directly via SO_PEERCRED IPC."""
    if not INCIDENT_ID_RE.fullmatch(incident_id):
        return None
    sock_path = Path(state_dir) / CONTROL_SOCK_NAME
    if len(os.fsencode(sock_path)) > 104 or socket_identity(sock_path) is None:
        return None
    payload = canonical_json({
        "cmd": "thaw",
        "incident_id": incident_id,
        "false_positive": bool(false_positive),
    }).encode("ascii")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC) as cli_sock:
            cli_sock.settimeout(timeout)
            cli_sock.connect(str(sock_path))
            if peer_uid(cli_sock) != os.getuid():
                return None
            cli_sock.sendall(payload)
            raw = cli_sock.recv(MAX_CONTROL_BYTES)
    except OSError:
        return None
    try:
        reply = json.loads(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        return None
    if (
        isinstance(reply, dict)
        and reply.get("ok") is True
        and reply.get("incident_id") == incident_id
        and type(reply.get("thawed")) is bool
        and type(reply.get("ml_frozen")) is bool
    ):
        return reply
    return None


class ImmuneControlServer:
    """Non-blocking same-UID AF_UNIX SEQPACKET server for live containment reversal."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir)
        self._sock: socket.socket | None = None
        self._path: Path | None = None
        self._identity: tuple[int, int, int] | None = None

    def start(self) -> bool:
        if self._sock is not None:
            return True
        sock_path = self.state_dir / CONTROL_SOCK_NAME
        if len(os.fsencode(sock_path)) > 104:
            return False
        if socket_identity(sock_path) is not None:
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC) as probe:
                    probe.settimeout(0.2)
                    probe.connect(str(sock_path))
                return False
            except OSError:
                try:
                    sock_path.unlink()
                except OSError:
                    return False
        old_umask = os.umask(0o077)
        srv: socket.socket | None = None
        try:
            srv = socket.socket(
                socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC
            )
            srv.bind(str(sock_path))
            os.chmod(sock_path, 0o600)
            srv.listen(8)
            ident = socket_identity(sock_path)
            if ident is None:
                srv.close()
                return False
            self._sock = srv
            self._path = sock_path
            self._identity = ident
            return True
        except OSError:
            if srv is not None:
                srv.close()
            return False
        finally:
            os.umask(old_umask)

    def fileno(self) -> int | None:
        return self._sock.fileno() if self._sock is not None else None

    def stop(self) -> None:
        sock, self._sock = self._sock, None
        path, ident = self._path, self._identity
        self._path = self._identity = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if path is not None and ident is not None and socket_identity(path) == ident:
            try:
                path.unlink()
            except OSError:
                pass

    def poll(
        self,
        handle_thaw: Callable[[str, bool], tuple[bool, bool]],
        *,
        max_clients: int = 8,
    ) -> list[dict[str, Any]]:
        """Accept pending same-UID thaw requests and invoke `handle_thaw(incident_id, fp)`."""
        srv = self._sock
        if srv is None:
            return []
        handled: list[dict[str, Any]] = []
        for _ in range(max_clients):
            try:
                conn, _addr = srv.accept()
            except (BlockingIOError, OSError):
                break
            with conn:
                if peer_uid(conn) != os.getuid():
                    continue
                conn.settimeout(0.25)
                try:
                    raw = conn.recv(MAX_CONTROL_BYTES)
                    req = json.loads(raw.decode("ascii"))
                except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError):
                    continue
                if not isinstance(req, dict) or req.get("cmd") != "thaw":
                    continue
                inc_id = req.get("incident_id")
                fp = req.get("false_positive", False)
                if not isinstance(inc_id, str) or not INCIDENT_ID_RE.fullmatch(inc_id) or type(fp) is not bool:
                    continue
                thawed, ml_frozen = handle_thaw(inc_id, fp)
                reply = {
                    "ok": True,
                    "incident_id": inc_id,
                    "thawed": bool(thawed),
                    "false_positive": fp,
                    "ml_frozen": bool(ml_frozen),
                    "handled_by": "live_monitor",
                }
                try:
                    conn.sendall(canonical_json(reply).encode("ascii"))
                except OSError:
                    pass
                handled.append(reply)
        return handled
