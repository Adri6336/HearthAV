"""HearthImmune authenticated SO_PEERCRED control IPC and atomic thaw generation sync."""
from __future__ import annotations

from collections import OrderedDict
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import stat
import struct
import sys
import time
from pathlib import Path
from typing import Any, Callable, Sequence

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
_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
_CONTROL_PYTHON_ENTRYPOINTS = frozenset({"hearthav", "desktop.py", "hearth_immune.py", "monitor.py"})
_SHELL_NAMES = frozenset({"sh", "bash", "dash", "zsh", "ksh", "fish", "ash"})


def read_boot_id() -> str:
    """Read the kernel's per-boot UUID from `/proc/sys/kernel/random/boot_id`."""
    try:
        raw = _BOOT_ID_PATH.read_text(encoding="ascii").strip().lower()
        return raw if raw and len(raw) <= 64 else ""
    except OSError:
        return ""


def _boottime_ns() -> int:
    try:
        return int(time.clock_gettime_ns(time.CLOCK_BOOTTIME))
    except (AttributeError, OSError):
        return int(time.monotonic_ns())


def mint_thaw_token(
    sign_key: bytes,
    incident_id: str,
    false_positive: bool,
    *,
    ttl_seconds: float = 60.0,
    boot_id: str | None = None,
) -> dict[str, Any]:
    """Mint a single-use, boot-bound, CLOCK_BOOTTIME-expiring HMAC-SHA256 thaw token."""
    if not isinstance(sign_key, (bytes, bytearray)) or len(sign_key) < 16:
        raise ValueError("Invalid thaw signing key")
    if not isinstance(incident_id, str) or not INCIDENT_ID_RE.fullmatch(incident_id):
        raise ValueError("Invalid incident_id")
    ttl = float(ttl_seconds)
    if ttl <= 0.0 or ttl > 3600.0:
        raise ValueError("Invalid thaw token TTL")
    bid = read_boot_id() if boot_id is None else str(boot_id).strip().lower()
    if not bid:
        raise ValueError("Unable to read kernel boot_id")
    claims = {
        "v": 1,
        "boot_id": bid,
        "incident_id": incident_id,
        "false_positive": bool(false_positive),
        "nonce": secrets.token_hex(16),
        "exp_boot_ns": _boottime_ns() + int(ttl * 1_000_000_000),
    }
    mac = hmac.new(
        bytes(sign_key), canonical_json(claims).encode("ascii"), hashlib.sha256
    ).hexdigest()
    return {**claims, "mac": mac}


def verify_thaw_token(
    sign_key: bytes | None,
    token: Any,
    incident_id: str,
    false_positive: bool,
    *,
    consume: bool = True,
    consumed_nonces: OrderedDict[str, int] | set[str] | dict[str, int] | None = None,
    boot_id: str | None = None,
    max_consumed: int = 512,
) -> bool:
    """Verify an HMAC-SHA256 thaw token, enforcing boot_id, CLOCK_BOOTTIME expiry, and single-use replay."""
    if not isinstance(sign_key, (bytes, bytearray)) or len(sign_key) < 16:
        return False
    if not isinstance(token, dict):
        return False
    expected_bid = read_boot_id() if boot_id is None else str(boot_id).strip().lower()
    if not expected_bid:
        return False

    ver = token.get("v")
    tok_bid = token.get("boot_id")
    tok_inc = token.get("incident_id")
    tok_fp = token.get("false_positive")
    nonce = token.get("nonce")
    exp_boot_ns = token.get("exp_boot_ns")
    mac = token.get("mac")

    if (
        type(ver) is not int
        or ver != 1
        or not isinstance(tok_bid, str)
        or not hmac.compare_digest(tok_bid.lower(), expected_bid)
        or not isinstance(tok_inc, str)
        or not INCIDENT_ID_RE.fullmatch(tok_inc)
        or tok_inc != incident_id
        or type(tok_fp) is not bool
        or tok_fp != bool(false_positive)
        or not isinstance(nonce, str)
        or not (16 <= len(nonce) <= 128)
        or not nonce.isascii()
        or type(exp_boot_ns) is not int
        or not isinstance(mac, str)
        or len(mac) != 64
        or not mac.isascii()
    ):
        return False

    claims = {
        "v": 1,
        "boot_id": tok_bid,
        "incident_id": tok_inc,
        "false_positive": tok_fp,
        "nonce": nonce,
        "exp_boot_ns": exp_boot_ns,
    }
    expected_mac = hmac.new(
        bytes(sign_key), canonical_json(claims).encode("ascii"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(mac, expected_mac):
        return False

    now_boot_ns = _boottime_ns()
    if exp_boot_ns <= now_boot_ns:
        return False

    if consumed_nonces is not None:
        if nonce in consumed_nonces:
            return False
        if consume:
            if isinstance(consumed_nonces, OrderedDict):
                for old_n in [k for k, exp in consumed_nonces.items() if exp <= now_boot_ns]:
                    consumed_nonces.pop(old_n, None)
                while len(consumed_nonces) >= max_consumed:
                    consumed_nonces.popitem(last=False)
                consumed_nonces[nonce] = exp_boot_ns
            elif isinstance(consumed_nonces, set):
                if len(consumed_nonces) >= max_consumed:
                    consumed_nonces.clear()
                consumed_nonces.add(nonce)
            else:
                consumed_nonces[nonce] = exp_boot_ns
    return True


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


def peer_cred(sock: socket.socket) -> tuple[int, int] | None:
    """Return kernel-verified SO_PEERCRED `(pid, uid)` for a connected AF_UNIX socket."""
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, _gid = struct.unpack("3i", raw)
        if pid <= 0:
            return None
        return (int(pid), int(uid))
    except (OSError, struct.error):
        return None


def peer_uid(sock: socket.socket) -> int | None:
    """Return kernel-verified SO_PEERCRED UID for a connected AF_UNIX socket."""
    cred = peer_cred(sock)
    return cred[1] if cred is not None else None


def _normalize_cmdline(raw: Sequence[str | bytes] | bytes | None) -> list[bytes] | None:
    import self_identity as _si

    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        return _si._parse_raw_cmdline(bytes(raw))
    out: list[bytes] = []
    for item in raw:
        b = os.fsencode(item) if isinstance(item, str) else bytes(item)
        if not b or b"\x00" in b:
            return None
        out.append(b)
    return out if out else None


def is_verified_control_peer(
    sock: socket.socket | None = None,
    *,
    peer_pid: int | None = None,
    exe_override: str | None = None,
    cmdline_override: Sequence[str | bytes] | bytes | None = None,
) -> bool:
    """Verify that the IPC caller matches an anchored HearthAV launcher/CLI executable."""
    import self_identity as _si

    uid = os.getuid()
    synthetic = exe_override is not None or cmdline_override is not None
    if not synthetic:
        if sock is not None:
            cred = peer_cred(sock)
            if cred is None or cred[1] != uid:
                return False
            pid = cred[0]
        else:
            pid = peer_pid
        if not isinstance(pid, int) or pid <= 0:
            return False
        if pid == os.getpid():
            return True
        proc_dir = Path(f"/proc/{pid}")
        try:
            pst = proc_dir.lstat()
            if pst.st_uid not in (0, uid):
                return False
            exe = os.readlink(proc_dir / "exe")
            raw_cmd = (proc_dir / "cmdline").read_bytes()
        except OSError:
            return False
        if _si._has_unsafe_proc_environ(proc_dir, strict=(pst.st_uid == uid)):
            return False
        cmdline = _si._parse_raw_cmdline(raw_cmd)
    else:
        if sock is not None:
            cred = peer_cred(sock)
            if cred is None or cred[1] != uid:
                return False
        exe = str(exe_override or "")
        cmdline = _normalize_cmdline(cmdline_override)

    if (
        not exe
        or not exe.startswith("/")
        or exe.endswith(" (deleted)")
        or exe.startswith(("/memfd:", "/tmp/", "/var/tmp/", "/dev/shm/"))
        or Path(exe).name in _SHELL_NAMES
    ):
        return False

    if exe in _si.SYSTEM_EXECUTABLES:
        if not synthetic:
            try:
                est = os.stat(exe)
                if not stat.S_ISREG(est.st_mode) or est.st_uid not in _si._system_root_uids() or (est.st_mode & 0o022):
                    return False
            except OSError:
                return False
        return True

    is_py = exe.startswith(("/usr/bin/python3", "/bin/python3")) or (
        not synthetic and exe == os.path.realpath(sys.executable)
    )
    if not is_py:
        return False
    if not synthetic and not _si._is_trusted_python_exe(exe):
        return False
    if not cmdline:
        return False

    parsed = _si._extract_python_script_with_args(cmdline, require_isolated=False)
    if parsed is None:
        return False
    script, script_args = parsed
    if script.name not in _CONTROL_PYTHON_ENTRYPOINTS:
        return False
    script_str = str(script)
    if script_str.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) or "/Downloads/" in script_str:
        return False
    if script.name == "hearthav" and not _si._valid_python_script_args("hearthav", script_args):
        return False

    anchored_dirs = {
        "/usr/lib/hearthav",
        "/usr/lib/hearthav-core",
        str(_si.HERE),
        str(_si.HERE / "src" / "immune"),
    }
    if synthetic and str(script.parent) in anchored_dirs:
        return True
    try:
        resolved = script.resolve(strict=True)
        sst = resolved.lstat()
        if not stat.S_ISREG(sst.st_mode) or sst.st_uid not in (0, uid) or (sst.st_mode & 0o002):
            return False
        if _si._is_verified_hearth_dir(resolved.parent, uid):
            return True
        return resolved.parent == (_si.HERE / "src" / "immune").resolve(strict=True)
    except OSError:
        return False


def request_live_thaw(
    state_dir: Path,
    incident_id: str,
    false_positive: bool,
    *,
    timeout: float = 2.5,
    auth_token: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Ask a running session monitor to reverse M1/M2 containment via authenticated IPC."""
    if not INCIDENT_ID_RE.fullmatch(incident_id):
        return None
    sock_path = Path(state_dir) / CONTROL_SOCK_NAME
    if len(os.fsencode(sock_path)) > 104 or socket_identity(sock_path) is None:
        return None
    body: dict[str, Any] = {
        "cmd": "thaw",
        "incident_id": incident_id,
        "false_positive": bool(false_positive),
    }
    if auth_token is not None:
        body["auth_token"] = auth_token
    payload = canonical_json(body).encode("ascii")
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


def _send_unauthorized(conn: socket.socket) -> None:
    try:
        conn.sendall(canonical_json({"ok": False, "error": "unauthorized"}).encode("ascii"))
    except OSError:
        pass


class ImmuneControlServer:
    """Non-blocking same-UID AF_UNIX SEQPACKET server for authenticated live containment reversal."""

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
        handle_thaw: Callable[..., tuple[bool, bool]],
        *,
        max_clients: int = 8,
        verify_auth: Callable[[Any, str, bool], bool] | None = None,
        sign_key: bytes | None = None,
        consumed_nonces: OrderedDict[str, int] | set[str] | dict[str, int] | None = None,
        require_verified_peer: bool = True,
        peer_verifier: Callable[[socket.socket], bool] | None = None,
        require_auth: bool = False,
        pass_auth_token: bool = False,
    ) -> list[dict[str, Any]]:
        """Accept pending thaw requests, enforcing peer verification & HMAC auth before dispatch."""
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
                cred = peer_cred(conn)
                if cred is None or cred[1] != os.getuid():
                    _send_unauthorized(conn)
                    continue
                if require_verified_peer:
                    peer_ok = (
                        bool(peer_verifier(conn))
                        if peer_verifier is not None
                        else is_verified_control_peer(conn)
                    )
                    if not peer_ok:
                        _send_unauthorized(conn)
                        continue
                conn.settimeout(0.25)
                try:
                    raw = conn.recv(MAX_CONTROL_BYTES)
                    req = json.loads(raw.decode("ascii"))
                except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError):
                    continue
                if not isinstance(req, dict) or req.get("cmd") != "thaw":
                    _send_unauthorized(conn)
                    continue
                inc_id = req.get("incident_id")
                fp = req.get("false_positive", False)
                if not isinstance(inc_id, str) or not INCIDENT_ID_RE.fullmatch(inc_id) or type(fp) is not bool:
                    _send_unauthorized(conn)
                    continue
                auth_tok = req.get("auth_token")
                if verify_auth is not None:
                    auth_ok = bool(verify_auth(auth_tok, inc_id, fp))
                elif sign_key is not None:
                    auth_ok = verify_thaw_token(
                        sign_key,
                        auth_tok,
                        inc_id,
                        fp,
                        consume=True,
                        consumed_nonces=consumed_nonces,
                    )
                else:
                    auth_ok = not require_auth
                if not auth_ok:
                    _send_unauthorized(conn)
                    continue
                thawed, ml_frozen = (
                    handle_thaw(inc_id, fp, auth_tok)
                    if pass_auth_token
                    else handle_thaw(inc_id, fp)
                )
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
