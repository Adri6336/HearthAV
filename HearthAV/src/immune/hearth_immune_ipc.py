"""HearthImmune authenticated SO_PEERCRED control IPC and atomic thaw generation sync."""
from __future__ import annotations

from collections import OrderedDict
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import sqlite3
import stat
import struct
import sys
import tempfile
import threading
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
IMMUNE_KEY_NAME = "immune.key"
MAX_THAW_TTL_SECONDS = 3600
MAX_THAW_TTL_NS = MAX_THAW_TTL_SECONDS * 1_000_000_000
_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
_CONTROL_PYTHON_ENTRYPOINTS = frozenset({"hearthav", "desktop.py", "hearth_immune.py", "monitor.py"})
_IMMUNE_SCRIPT_SUBCOMMANDS = frozenset({"status", "verify", "baseline", "thaw", "undo", "reset-breaker"})
_IMMUNE_SCRIPT_FLAGS = frozenset({"--state-dir", "--home-root", "--sys-root", "--false-positive", "-h", "--help"})
_VALID_TOKEN_ACTIONS = frozenset({"thaw", "undo", "reset_breaker"})
_SHELL_NAMES = frozenset({"sh", "bash", "dash", "zsh", "ksh", "fish", "ash"})


def verify_immune_authority(
    state_dir: Path,
    action: str,
    target_id: str,
    *,
    touch_proof: dict[str, Any] | None = None,
    require_physical_touch: bool = False,
    authority_state_dir: Path | None = None,
    pkcheck_runner: Callable[..., Any] | None = None,
    env: Any = None,
    consume: bool = True,
) -> bool:
    """Layer optional FIDO2 / local-console Polkit verification atop HMAC immune tokens.

    Preserves 100% backwards compatibility when no FIDO2 key is enrolled and
    `require_physical_touch=False` (Session 9 KSIR), while strictly enforcing
    FIDO2 physical touch whenever `authority.json` is enrolled (no downgrade!)
    or whenever `require_physical_touch=True` / `touch_proof` is supplied.
    """
    import authority_gate

    auth_dir = Path(authority_state_dir) if authority_state_dir is not None else Path(state_dir).parent
    gate = authority_gate.AuthorityGate(auth_dir, pkcheck_runner=pkcheck_runner, env=env)
    enrolled_present = gate.has_enrolled_file()
    if not enrolled_present and not require_physical_touch and touch_proof is None:
        return True
    digest = authority_gate.target_digest("immune", action, str(target_id))
    result = gate.authorize(
        "immune",
        action,
        digest,
        proof=touch_proof if isinstance(touch_proof, dict) else None,
        allow_polkit_fallback=not enrolled_present,
        consume=consume,
    )
    return bool(result.ok)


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


def load_or_create_thaw_key(
    state_dir: Path,
    *,
    create: bool = False,
    broker_path: Path | None = None,
) -> bytes | None:
    """Load root-brokered thaw HMAC key if present, else BPF-LSM-vaulted 0600 state_dir/immune.key."""
    uid = os.getuid()
    bpath = Path(f"/run/hearthd/uid-{uid}/{IMMUNE_KEY_NAME}") if broker_path is None else Path(broker_path)
    try:
        bfd = os.open(bpath, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            bst = os.fstat(bfd)
            if (
                stat.S_ISREG(bst.st_mode)
                and bst.st_nlink == 1
                and bst.st_uid == 0
                and not (bst.st_mode & 0o022)
                and bst.st_size == 32
            ):
                bkey = os.pread(bfd, 33, 0)
                if len(bkey) == 32:
                    return bkey
        finally:
            os.close(bfd)
    except OSError:
        pass

    path = Path(state_dir) / IMMUNE_KEY_NAME
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_nlink != 1
                or st.st_uid != uid
                or (st.st_mode & 0o077)
                or st.st_size != 32
            ):
                raise ValueError("Unsafe immune HMAC key file")
            key = os.pread(fd, 33, 0)
            if len(key) != 32:
                raise ValueError("Invalid immune HMAC key length")
            return key
        finally:
            os.close(fd)
    except FileNotFoundError:
        if not create:
            return None
    key = secrets.token_bytes(32)
    with tempfile.NamedTemporaryFile(dir=state_dir) as tmp:
        os.fchmod(tmp.fileno(), 0o600)
        tmp.write(key)
        tmp.flush()
        os.fsync(tmp.fileno())
        try:
            os.link(tmp.name, path)
        except FileExistsError:
            return load_or_create_thaw_key(state_dir, create=False, broker_path=broker_path)
    return key


def _loads_control_json(raw: bytes, max_depth: int = 16) -> Any | None:
    """Parse bounded ASCII JSON safely, rejecting non-finite constants and deep nesting."""
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    depth = 0
    in_str = False
    esc = False
    for ch in text:
        if esc:
            esc = False
            continue
        if in_str:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                return None
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                return None

    def _reject_const(_tok: str) -> Any:
        raise ValueError("non-finite JSON constant")

    try:
        return json.loads(text, parse_constant=_reject_const)
    except (ValueError, json.JSONDecodeError, RecursionError):
        return None


def _prune_and_record_nonce(
    cache: OrderedDict[str, int] | set[str] | dict[str, int],
    nonce: str,
    exp_ns: int,
    now_ns: int,
    max_size: int,
) -> bool:
    """Record a consumed nonce without ever wiping unexpired entries."""
    if isinstance(cache, set):
        if len(cache) >= max_size:
            return False
        cache.add(nonce)
        return True
    expired = [k for k, exp in cache.items() if exp <= now_ns]
    for old_k in expired:
        cache.pop(old_k, None)
    if len(cache) >= max_size:
        if isinstance(cache, OrderedDict):
            cache.popitem(last=False)
        else:
            oldest = min(cache, key=cache.__getitem__)
            cache.pop(oldest, None)
    cache[nonce] = exp_ns
    return True


def _read_proc_cmdline_bounded(proc_dir: Path, max_bytes: int = 16384) -> bytes | None:
    """Read /proc/<pid>/cmdline via O_NOFOLLOW without unbounded allocation."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(proc_dir / "cmdline", flags)
    except OSError:
        return None
    try:
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, min(4096, max_bytes - total + 1))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            return None
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def _check_private_state_dir(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and (st.st_mode & 0o077) == 0


def compute_thaw_ledger_mac(
    thaw_key: bytes,
    boot_id: str,
    incident_id: str,
    nonce: str,
    *,
    mark_false_positive: bool = False,
    lineage_id: str = "",
    nonce_cache: dict[str, int] | None = None,
) -> str:
    """Compute boot-bound HMAC-SHA256 authenticating all fields of an `immune_thawed` ledger entry."""
    if not isinstance(thaw_key, (bytes, bytearray)) or len(thaw_key) < 16:
        raise ValueError("Invalid thaw HMAC key")
    bid = str(boot_id).strip().lower()
    if not bid or not isinstance(incident_id, str) or not INCIDENT_ID_RE.fullmatch(incident_id):
        raise ValueError("Invalid thaw ledger MAC inputs")
    if not isinstance(nonce, str) or not (16 <= len(nonce) <= 128) or not nonce.isascii():
        raise ValueError("Invalid thaw ledger nonce")
    if not isinstance(mark_false_positive, bool):
        raise ValueError("Invalid mark_false_positive flag")
    lin = str(lineage_id or "").strip()
    if len(lin) > 128 or not lin.isascii() or "|" in lin or "\n" in lin or "\x00" in lin:
        raise ValueError("Invalid thaw ledger lineage_id")
    msg = f"immune_thawed|{bid}|{incident_id}|{nonce}|{int(mark_false_positive)}|{lin}".encode("ascii")
    mac = hmac.new(bytes(thaw_key), msg, hashlib.sha256).hexdigest()
    if nonce_cache is not None:
        _prune_and_record_nonce(nonce_cache, nonce, _boottime_ns() + 86_400 * 1_000_000_000, _boottime_ns(), 1024)
    return mac


def verify_thaw_ledger_mac(
    thaw_key: bytes | None,
    event: dict[str, Any],
    *,
    boot_id: str | None = None,
    consume_conn: sqlite3.Connection | None = None,
    consume_lock: Any = None,
    mem_nonces: dict[str, int] | None = None,
) -> bool:
    """Strictly verify a boot-bound HMAC tag (and optional single-use nonce) on an `immune_thawed` ledger entry."""
    if not isinstance(thaw_key, (bytes, bytearray)) or len(thaw_key) < 16:
        return False
    if not isinstance(event, dict):
        return False
    expected_bid = read_boot_id() if boot_id is None else str(boot_id).strip().lower()
    if not expected_bid:
        return False
    ev_bid = event.get("boot_id")
    inc_id = event.get("incident_id")
    nonce = event.get("thaw_nonce")
    mac = event.get("auth_mac")
    fp = event.get("mark_false_positive", False)
    lin = event.get("lineage_id", "")
    if (
        not isinstance(ev_bid, str)
        or not hmac.compare_digest(ev_bid.strip().lower(), expected_bid)
        or not isinstance(inc_id, str)
        or not INCIDENT_ID_RE.fullmatch(inc_id)
        or not isinstance(nonce, str)
        or not (16 <= len(nonce) <= 128)
        or not nonce.isascii()
        or not isinstance(mac, str)
        or len(mac) != 64
        or not mac.isascii()
        or not isinstance(fp, bool)
        or not isinstance(lin, str)
        or len(lin) > 128
        or not lin.isascii()
        or "|" in lin
        or "\n" in lin
        or "\x00" in lin
    ):
        return False
    try:
        expected_mac = compute_thaw_ledger_mac(
            bytes(thaw_key),
            ev_bid.strip().lower(),
            inc_id,
            nonce,
            mark_false_positive=fp,
            lineage_id=lin,
        )
    except ValueError:
        return False
    if not hmac.compare_digest(mac, expected_mac):
        return False
    if mem_nonces is not None and nonce in mem_nonces:
        return False
    now_ns = _boottime_ns()
    exp_ns = now_ns + 86_400 * 1_000_000_000
    if consume_conn is not None:
        ev_seq = event.get("seq")
        if isinstance(ev_seq, int) and not isinstance(ev_seq, bool) and ev_seq > 0:
            def _has_earlier_dup() -> bool:
                rows = consume_conn.execute(
                    "SELECT body FROM ledger_entries WHERE action = 'immune_thawed' AND seq < ?",
                    (ev_seq,),
                ).fetchall()
                for (raw_body,) in rows:
                    try:
                        prev = json.loads(raw_body)
                    except (TypeError, ValueError, json.JSONDecodeError):
                        continue
                    if isinstance(prev, dict) and prev.get("thaw_nonce") == nonce:
                        return True
                return False

            try:
                if consume_lock is not None:
                    with consume_lock:
                        dup = _has_earlier_dup()
                else:
                    dup = _has_earlier_dup()
            except sqlite3.Error:
                return False
            if dup:
                return False
        if not check_and_consume_nonce_sqlite(
            consume_conn, nonce, exp_ns, expected_bid, now_ns, consume=True, lock=consume_lock
        ):
            return False
    if mem_nonces is not None and not _prune_and_record_nonce(mem_nonces, nonce, exp_ns, now_ns, 1024):
        return False
    return True


def ensure_consumed_nonces_table(conn: sqlite3.Connection) -> None:
    """Ensure the persistent replay-cache table exists in ledger.db."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS consumed_thaw_nonces (
            nonce TEXT PRIMARY KEY,
            exp_boot_ns INTEGER NOT NULL,
            boot_id TEXT NOT NULL
        )
        """
    )


def check_and_consume_nonce_sqlite(
    conn: sqlite3.Connection,
    nonce: str,
    exp_boot_ns: int,
    boot_id: str,
    now_boot_ns: int,
    *,
    consume: bool = True,
    lock: Any = None,
) -> bool:
    """Check (and optionally persist) a single-use thaw/undo nonce in SQLite ledger.db."""
    def _run() -> bool:
        ensure_consumed_nonces_table(conn)
        conn.execute(
            "DELETE FROM consumed_thaw_nonces WHERE boot_id != ? OR exp_boot_ns <= ?",
            (boot_id, int(now_boot_ns)),
        )
        exists = conn.execute(
            "SELECT 1 FROM consumed_thaw_nonces WHERE nonce = ?",
            (nonce,),
        ).fetchone()
        if exists is not None:
            return False
        if consume:
            conn.execute(
                "INSERT INTO consumed_thaw_nonces(nonce, exp_boot_ns, boot_id) VALUES (?, ?, ?)",
                (nonce, int(exp_boot_ns), boot_id),
            )
            conn.commit()
        return True

    try:
        if lock is not None:
            with lock:
                return _run()
        return _run()
    except sqlite3.Error:
        return False


def mint_thaw_token(
    sign_key: bytes,
    incident_id: str,
    false_positive: bool,
    *,
    ttl_seconds: float = 60.0,
    boot_id: str | None = None,
    action: str | None = None,
) -> dict[str, Any]:
    """Mint a single-use, boot-bound, CLOCK_BOOTTIME-expiring HMAC-SHA256 thaw/undo token."""
    if not isinstance(sign_key, (bytes, bytearray)) or len(sign_key) < 16:
        raise ValueError("Invalid thaw signing key")
    if not isinstance(incident_id, str) or not INCIDENT_ID_RE.fullmatch(incident_id):
        raise ValueError("Invalid incident_id")
    ttl = float(ttl_seconds)
    if ttl <= 0.0 or ttl > float(MAX_THAW_TTL_SECONDS):
        raise ValueError("Invalid thaw token TTL")
    if action is not None and action not in _VALID_TOKEN_ACTIONS:
        raise ValueError("Invalid token action")
    bid = read_boot_id() if boot_id is None else str(boot_id).strip().lower()
    if not bid:
        raise ValueError("Unable to read kernel boot_id")
    claims: dict[str, Any] = {
        "v": 1,
        "boot_id": bid,
        "incident_id": incident_id,
        "false_positive": bool(false_positive),
        "nonce": secrets.token_hex(16),
        "exp_boot_ns": _boottime_ns() + int(ttl * 1_000_000_000),
    }
    if action is not None:
        claims["action"] = action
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
    db_conn: sqlite3.Connection | None = None,
    db_lock: Any = None,
    allowed_actions: tuple[str, ...] = ("thaw",),
    ignore_false_positive: bool = False,
) -> bool:
    """Verify an HMAC-SHA256 thaw/undo token with boot_id, upper-bounded TTL, and persistent replay check."""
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
    has_action = "action" in token
    tok_act = token.get("action") if has_action else "thaw"

    if (
        type(ver) is not int
        or ver != 1
        or not isinstance(tok_bid, str)
        or not hmac.compare_digest(tok_bid.lower(), expected_bid)
        or not isinstance(tok_inc, str)
        or not INCIDENT_ID_RE.fullmatch(tok_inc)
        or tok_inc != incident_id
        or type(tok_fp) is not bool
        or (not ignore_false_positive and tok_fp != bool(false_positive))
        or not isinstance(tok_act, str)
        or tok_act not in _VALID_TOKEN_ACTIONS
        or tok_act not in allowed_actions
        or not isinstance(nonce, str)
        or not (16 <= len(nonce) <= 128)
        or not nonce.isascii()
        or type(exp_boot_ns) is not int
        or not isinstance(mac, str)
        or len(mac) != 64
        or not mac.isascii()
    ):
        return False

    claims: dict[str, Any] = {
        "v": 1,
        "boot_id": tok_bid,
        "incident_id": tok_inc,
        "false_positive": tok_fp,
        "nonce": nonce,
        "exp_boot_ns": exp_boot_ns,
    }
    if has_action:
        claims["action"] = tok_act
    expected_mac = hmac.new(
        bytes(sign_key), canonical_json(claims).encode("ascii"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(mac, expected_mac):
        return False

    now_boot_ns = _boottime_ns()
    if exp_boot_ns <= now_boot_ns or exp_boot_ns > now_boot_ns + MAX_THAW_TTL_NS:
        return False

    if consumed_nonces is not None and nonce in consumed_nonces:
        return False
    if db_conn is not None:
        if not check_and_consume_nonce_sqlite(
            db_conn,
            nonce,
            exp_boot_ns,
            expected_bid,
            now_boot_ns,
            consume=consume,
            lock=db_lock,
        ):
            return False

    if consumed_nonces is not None and consume:
        if not _prune_and_record_nonce(consumed_nonces, nonce, exp_boot_ns, now_boot_ns, max_consumed):
            return False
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
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
        pid, uid, _gid = struct.unpack("iII", raw)
        if pid <= 0 or uid == 0xFFFFFFFF:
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


def _valid_control_script_args(script_name: str, script_args: list[bytes]) -> bool:
    import self_identity as _si

    if not _si._valid_python_script_args(script_name, script_args):
        return False
    if script_name == "hearth_immune.py":
        if not script_args or len(script_args) > 10:
            return False
        if any(len(a) > 256 for a in script_args):
            return False
        try:
            first = os.fsdecode(script_args[0])
        except ValueError:
            return False
        return first in _IMMUNE_SCRIPT_SUBCOMMANDS or first in _IMMUNE_SCRIPT_FLAGS
    return True


def _read_proc_start_ticks_bounded(proc_dir: Path) -> int:
    """Read field 22 (starttime) from /proc/<pid>/stat safely via bounded O_NOFOLLOW."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(proc_dir / "stat", flags)
    except OSError:
        return 0
    try:
        raw = os.read(fd, 4096).decode("ascii", errors="ignore")
    except OSError:
        return 0
    finally:
        os.close(fd)
    rparen = raw.rfind(")")
    if rparen < 0:
        return 0
    fields = raw[rparen + 2:].split()
    return int(fields[19]) if len(fields) >= 20 and fields[19].isdigit() else 0


def _load_live_control_peer(
    sock: socket.socket | None, peer_pid: int | None, uid: int, _si: Any,
) -> tuple[bool, Path | None, str, list[bytes] | None, int]:
    if sock is not None:
        cred = peer_cred(sock)
        if cred is None or cred[1] not in (0, uid):
            return False, None, "", None, 0
        pid = cred[0]
    else:
        pid = peer_pid if isinstance(peer_pid, int) else -1
    if pid <= 0:
        return False, None, "", None, 0
    if pid == os.getpid() or _si.is_tracked_child(pid):
        return True, None, "", None, 0
    proc_dir = Path(f"/proc/{pid}")
    start_before = _read_proc_start_ticks_bounded(proc_dir)
    if start_before <= 0:
        return False, None, "", None, 0
    try:
        pst = proc_dir.lstat()
        if pst.st_uid not in (0, uid):
            return False, None, "", None, 0
        if os.readlink(proc_dir / "ns/user") != os.readlink("/proc/self/ns/user"):
            return False, None, "", None, 0
        exe = os.readlink(proc_dir / "exe")
        raw_cmd = _read_proc_cmdline_bounded(proc_dir)
        if raw_cmd is None:
            return False, None, "", None, 0
    except OSError:
        return False, None, "", None, 0
    if _si._has_unsafe_proc_environ(proc_dir, strict=(pst.st_uid == uid)):
        return False, None, "", None, 0
    return False, proc_dir, exe, _si._parse_raw_cmdline(raw_cmd), start_before


def _verify_system_control_exe(
    exe: str,
    proc_dir: Path | None,
    start_before: int,
    *,
    synthetic: bool,
    _si: Any,
) -> bool:
    if synthetic:
        return True
    try:
        est = os.stat(exe)
        if not stat.S_ISREG(est.st_mode) or est.st_uid not in _si._system_root_uids() or (est.st_mode & 0o022):
            return False
    except OSError:
        return False
    return proc_dir is None or _read_proc_start_ticks_bounded(proc_dir) == start_before


def _verify_control_script_anchor(script: Path, uid: int, *, synthetic: bool, _si: Any) -> bool:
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


def _verify_live_control_python_proc(
    proc_dir: Path, script_name: str, start_before: int, _si: Any,
) -> bool:
    if not _si._proc_stat_comm_valid(proc_dir, script_name):
        return False
    # Require kernel-enforced HearthAV systemd unit membership (same invariant as self_identity)
    # so live python3 -c exact-length argv rewrites always fail closed.
    if not _si._in_verified_hearthav_cgroup(proc_dir):
        return False
    return _read_proc_start_ticks_bounded(proc_dir) == start_before


def is_verified_control_peer(
    sock: socket.socket | None = None,
    *,
    peer_pid: int | None = None,
    exe_override: str | None = None,
    cmdline_override: Sequence[str | bytes] | bytes | None = None,
) -> bool:
    """Verify that the IPC caller matches an anchored, isolated HearthAV control executable."""
    import self_identity as _si

    uid = os.getuid()
    synthetic = exe_override is not None or cmdline_override is not None
    proc_dir: Path | None = None
    start_before = 0
    if not synthetic:
        trusted_self, proc_dir, exe, cmdline, start_before = _load_live_control_peer(sock, peer_pid, uid, _si)
        if trusted_self:
            return True
        if proc_dir is None:
            return False
    else:
        if sock is not None:
            cred = peer_cred(sock)
            if cred is None or cred[1] not in (0, uid):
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
        return _verify_system_control_exe(exe, proc_dir, start_before, synthetic=synthetic, _si=_si)

    is_py = exe.startswith(("/usr/bin/python3", "/bin/python3")) or (
        not synthetic and exe == os.path.realpath(sys.executable)
    )
    if not is_py or (not synthetic and not _si._is_trusted_python_exe(exe)) or not cmdline:
        return False

    parsed = _si._extract_python_script_with_args(cmdline, require_isolated=True)
    if parsed is None:
        return False
    script, script_args = parsed
    script_str = str(script)
    if (
        script.name not in _CONTROL_PYTHON_ENTRYPOINTS
        or script_str.startswith(("/tmp/", "/var/tmp/", "/dev/shm/"))
        or "/Downloads/" in script_str
        or not _valid_control_script_args(script.name, script_args)
    ):
        return False
    if not synthetic and proc_dir is not None:
        if not _verify_live_control_python_proc(proc_dir, script.name, start_before, _si):
            return False
    return _verify_control_script_anchor(script, uid, synthetic=synthetic, _si=_si)


def request_live_thaw(
    state_dir: Path,
    incident_id: str,
    false_positive: bool,
    *,
    timeout: float = 2.5,
    auth_token: dict[str, Any] | None = None,
    touch_proof: dict[str, Any] | None = None,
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
    if touch_proof is not None:
        body["touch_proof"] = touch_proof
    payload = canonical_json(body).encode("ascii")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC) as cli_sock:
            cli_sock.settimeout(timeout)
            cli_sock.connect(str(sock_path))
            if peer_uid(cli_sock) != os.getuid():
                return None
            cli_sock.sendall(payload)
            raw = cli_sock.recv(MAX_CONTROL_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_CONTROL_BYTES:
        return None
    reply = _loads_control_json(raw)
    if (
        isinstance(reply, dict)
        and reply.get("ok") is True
        and reply.get("incident_id") == incident_id
        and type(reply.get("thawed")) is bool
        and type(reply.get("ml_frozen")) is bool
    ):
        return reply
    return None


def request_live_undo(
    state_dir: Path,
    incident_id: str,
    *,
    timeout: float = 2.5,
    auth_token: dict[str, Any] | None = None,
    touch_proof: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Ask a running session monitor to undo an incident's heals via authenticated IPC."""
    if not INCIDENT_ID_RE.fullmatch(incident_id):
        return None
    sock_path = Path(state_dir) / CONTROL_SOCK_NAME
    if len(os.fsencode(sock_path)) > 104 or socket_identity(sock_path) is None:
        return None
    body: dict[str, Any] = {"cmd": "undo", "incident_id": incident_id}
    if auth_token is not None:
        body["auth_token"] = auth_token
    if touch_proof is not None:
        body["touch_proof"] = touch_proof
    payload = canonical_json(body).encode("ascii")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC) as cli_sock:
            cli_sock.settimeout(timeout)
            cli_sock.connect(str(sock_path))
            if peer_uid(cli_sock) != os.getuid():
                return None
            cli_sock.sendall(payload)
            raw = cli_sock.recv(MAX_CONTROL_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_CONTROL_BYTES:
        return None
    reply = _loads_control_json(raw)
    if isinstance(reply, dict) and reply.get("ok") is True and reply.get("cmd") == "undo":
        return reply
    return None


def request_live_reset_breaker(
    state_dir: Path,
    *,
    reason: str = "manual_reset",
    timeout: float = 2.5,
    auth_token: dict[str, Any] | None = None,
    touch_proof: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Ask a running session monitor to reset an open AutonomyCircuitBreaker via authenticated IPC."""
    clean_reason = str(reason or "manual_reset").strip()[:128]
    if not clean_reason or not clean_reason.isascii():
        return None
    sock_path = Path(state_dir) / CONTROL_SOCK_NAME
    if len(os.fsencode(sock_path)) > 104 or socket_identity(sock_path) is None:
        return None
    body: dict[str, Any] = {
        "cmd": "reset_breaker",
        "incident_id": "circuit-breaker",
        "reason": clean_reason,
    }
    if auth_token is not None:
        body["auth_token"] = auth_token
    if touch_proof is not None:
        body["touch_proof"] = touch_proof
    payload = canonical_json(body).encode("ascii")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC) as cli_sock:
            cli_sock.settimeout(timeout)
            cli_sock.connect(str(sock_path))
            if peer_uid(cli_sock) != os.getuid():
                return None
            cli_sock.sendall(payload)
            raw = cli_sock.recv(MAX_CONTROL_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_CONTROL_BYTES:
        return None
    reply = _loads_control_json(raw)
    if isinstance(reply, dict):
        if (
            reply.get("ok") is True
            and reply.get("cmd") == "reset_breaker"
            and type(reply.get("reset")) is bool
        ):
            return reply
        if reply.get("ok") is False:
            return {
                "ok": False,
                "cmd": "reset_breaker",
                "reset": False,
                "error": str(reply.get("error", "unauthorized")),
                "handled_by": "live_monitor",
            }
    return None


def _send_unauthorized(conn: socket.socket) -> None:
    try:
        conn.send(
            canonical_json({"ok": False, "error": "unauthorized"}).encode("ascii"),
            socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL,
        )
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
        if not _check_private_state_dir(self.state_dir):
            return False
        sock_path = self.state_dir / CONTROL_SOCK_NAME
        if len(os.fsencode(sock_path)) > 104:
            return False
        if socket_identity(sock_path) is not None:
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC) as probe:
                    probe.settimeout(0.2)
                    probe.connect(str(sock_path))
                return False
            except OSError as exc:
                if exc.errno != errno.ECONNREFUSED:
                    return False
                try:
                    sock_path.unlink()
                except OSError:
                    return False
        srv: socket.socket | None = None
        try:
            srv = socket.socket(
                socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC
            )
            srv.bind(str(sock_path))
            st = os.lstat(sock_path)
            if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.getuid():
                srv.close()
                return False
            os.chmod(sock_path, 0o600, follow_symlinks=False)
            srv.listen(8)
            ident = socket_identity(sock_path)
            if ident is None:
                srv.close()
                try:
                    sock_path.unlink()
                except OSError:
                    pass
                return False
            self._sock = srv
            self._path = sock_path
            self._identity = ident
            return True
        except OSError:
            if srv is not None:
                srv.close()
            return False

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

    @staticmethod
    def _read_control_request(conn: socket.socket) -> tuple[str, str, dict[str, Any]] | None:
        try:
            raw = conn.recv(MAX_CONTROL_BYTES + 1)
        except OSError:
            return None
        if len(raw) > MAX_CONTROL_BYTES:
            _send_unauthorized(conn)
            return None
        req = _loads_control_json(raw)
        if not isinstance(req, dict):
            _send_unauthorized(conn)
            return None
        cmd = req.get("cmd")
        if cmd not in ("thaw", "undo", "reset_breaker"):
            _send_unauthorized(conn)
            return None
        inc_id = req.get("incident_id", "circuit-breaker" if cmd == "reset_breaker" else None)
        if not isinstance(inc_id, str) or not INCIDENT_ID_RE.fullmatch(inc_id):
            _send_unauthorized(conn)
            return None
        touch_proof = req.get("touch_proof")
        if touch_proof is not None and not isinstance(touch_proof, dict):
            _send_unauthorized(conn)
            return None
        return cmd, inc_id, req

    def poll(
        self,
        handle_thaw: Callable[..., tuple[bool, bool]],
        *,
        handle_undo: Callable[..., Any] | None = None,
        handle_reset_breaker: Callable[..., bool] | None = None,
        max_clients: int = 8,
        verify_auth: Callable[[Any, str, bool], bool] | None = None,
        verify_undo_auth: Callable[[Any, str], bool] | None = None,
        verify_reset_auth: Callable[[Any, Any], bool] | None = None,
        sign_key: bytes | None = None,
        consumed_nonces: OrderedDict[str, int] | set[str] | dict[str, int] | None = None,
        require_verified_peer: bool = True,
        peer_verifier: Callable[[socket.socket], bool] | None = None,
        require_auth: bool = False,
        pass_auth_token: bool = False,
    ) -> list[dict[str, Any]]:
        """Accept pending thaw/undo/reset_breaker requests, enforcing peer & auth checks."""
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
                conn.settimeout(0.05)
                cred = peer_cred(conn)
                if cred is None or cred[1] not in (0, os.getuid()):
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
                parsed = self._read_control_request(conn)
                if parsed is None:
                    continue
                cmd, inc_id, req = parsed
                auth_tok = req.get("auth_token")
                touch_proof = req.get("touch_proof")
                if cmd == "reset_breaker":
                    if handle_reset_breaker is None:
                        _send_unauthorized(conn)
                        continue
                    reason = req.get("reason", "manual_reset")
                    if not isinstance(reason, str) or not (1 <= len(reason) <= 128) or not reason.isascii():
                        _send_unauthorized(conn)
                        continue
                    if verify_reset_auth is not None:
                        reset_ok = bool(verify_reset_auth(auth_tok, touch_proof))
                    elif sign_key is not None:
                        reset_ok = verify_thaw_token(
                            sign_key,
                            auth_tok,
                            "circuit-breaker",
                            False,
                            consume=True,
                            consumed_nonces=consumed_nonces,
                            allowed_actions=("reset_breaker",),
                            ignore_false_positive=True,
                        )
                    else:
                        reset_ok = not require_auth
                    if not reset_ok:
                        _send_unauthorized(conn)
                        continue
                    did_reset = bool(
                        handle_reset_breaker(reason, auth_tok, touch_proof)
                        if pass_auth_token
                        else handle_reset_breaker(reason)
                    )
                    if not did_reset:
                        _send_unauthorized(conn)
                        continue
                    reply = {
                        "ok": True,
                        "cmd": "reset_breaker",
                        "reset": True,
                        "handled_by": "live_monitor",
                    }
                    try:
                        conn.sendall(canonical_json(reply).encode("ascii"))
                    except OSError:
                        pass
                    handled.append(reply)
                    continue
                if cmd == "undo":
                    if handle_undo is None:
                        _send_unauthorized(conn)
                        continue
                    if verify_undo_auth is not None:
                        try:
                            undo_ok = bool(verify_undo_auth(auth_tok, inc_id, touch_proof))
                        except TypeError:
                            undo_ok = bool(verify_undo_auth(auth_tok, inc_id))
                    elif sign_key is not None:
                        undo_ok = verify_thaw_token(
                            sign_key,
                            auth_tok,
                            inc_id,
                            True,
                            consume=True,
                            consumed_nonces=consumed_nonces,
                            allowed_actions=("undo",),
                            ignore_false_positive=True,
                        )
                    else:
                        undo_ok = not require_auth
                    if not undo_ok:
                        _send_unauthorized(conn)
                        continue
                    if pass_auth_token:
                        rcpt = (
                            handle_undo(inc_id, auth_tok, touch_proof)
                            if touch_proof is not None
                            else handle_undo(inc_id, auth_tok)
                        )
                    else:
                        rcpt = handle_undo(inc_id)
                    if getattr(rcpt, "failed", {}).get("auth"):
                        _send_unauthorized(conn)
                        continue
                    reply = {
                        "ok": True,
                        "cmd": "undo",
                        "incident_id": inc_id,
                        "restored_count": int(getattr(rcpt, "restored_count", 0)),
                        "handled_by": "live_monitor",
                    }
                    try:
                        conn.sendall(canonical_json(reply).encode("ascii"))
                    except OSError:
                        pass
                    handled.append(reply)
                    continue
                fp = req.get("false_positive", False)
                if type(fp) is not bool:
                    _send_unauthorized(conn)
                    continue
                if verify_auth is not None:
                    try:
                        auth_ok = bool(verify_auth(auth_tok, inc_id, fp, touch_proof))
                    except TypeError:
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
                if pass_auth_token:
                    thawed, ml_frozen = (
                        handle_thaw(inc_id, fp, auth_tok, touch_proof)
                        if touch_proof is not None
                        else handle_thaw(inc_id, fp, auth_tok)
                    )
                else:
                    thawed, ml_frozen = handle_thaw(inc_id, fp)
                if not thawed and not verify_immune_authority(
                    self.state_dir, "thaw", inc_id, touch_proof=touch_proof, consume=False
                ):
                    _send_unauthorized(conn)
                    continue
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


def _tag_breaker_events(events: list[tuple[float, str]], bid: str) -> list[tuple[float, str]]:
    if not bid:
        return events
    return [(ts, k if k.startswith("boot:") else f"boot:{bid}|{k}") for ts, k in events]


def _untag_breaker_events(events: list[tuple[float, str]], bid: str, now: float) -> list[tuple[float, str]]:
    out: list[tuple[float, str]] = []
    for ts, k in events:
        if ts > now + 1.0:
            continue
        if k.startswith("boot:"):
            ebid, sep, raw_k = k[5:].partition("|")
            if not sep or (bid and ebid != bid):
                continue
            out.append((ts, raw_k))
        else:
            out.append((ts, k))
    return out


class AutonomyCircuitBreaker:
    """2-strike anti-weaponization circuit breaker (600s sliding window, W2-6 defense)."""

    def __init__(
        self,
        window_seconds: int = 600,
        max_fp_strikes: int = 2,
        max_unrelated_m3: int = 3,
        ledger: Any = None,
        max_canary_m3: int | None = None,
    ) -> None:
        self.window_seconds = max(1, int(window_seconds))
        self.max_fp_strikes = max(1, int(max_fp_strikes))
        self.max_unrelated_m3 = max(1, int(max_unrelated_m3))
        self.max_canary_m3 = max(self.max_unrelated_m3 * 2, 6) if max_canary_m3 is None else max(1, int(max_canary_m3))
        self._ledger = ledger
        self._lock = threading.RLock()
        self._open = False
        self._m3_events: list[tuple[float, str]] = []
        self._fp_events: list[tuple[float, str]] = []
        self._canary_events: list[tuple[float, str]] = []
        if self._ledger is not None:
            self._load_locked()

    @staticmethod
    def _now() -> float:
        return _boottime_ns() / 1_000_000_000.0

    def _load_locked(self) -> None:
        now, bid = self._now(), read_boot_id()
        persisted_open, m3_ev, fp_ev = self._ledger.load_breaker_state()
        self._open = persisted_open
        self._m3_events = _untag_breaker_events(m3_ev, bid, now)
        self._fp_events = _untag_breaker_events(fp_ev, bid, now)
        self._canary_events = _untag_breaker_events(self._ledger.load_canary_events(), bid, now)
        self._prune(now)

    def _persist(self) -> None:
        if self._ledger is not None:
            bid = read_boot_id()
            self._ledger.save_breaker_state(
                self._open,
                _tag_breaker_events(self._m3_events, bid),
                _tag_breaker_events(self._fp_events, bid),
                canary_events=_tag_breaker_events(self._canary_events, bid),
            )

    def _prune(self, now: float) -> None:
        cutoff = now - float(self.window_seconds)
        self._m3_events = [(ts, k) for ts, k in self._m3_events if ts >= cutoff]
        self._fp_events = [(ts, k) for ts, k in self._fp_events if ts >= cutoff]
        self._canary_events = [(ts, k) for ts, k in self._canary_events if ts >= cutoff]

    @property
    def is_open(self) -> bool:
        with self._lock:
            return self._open

    def record_m3_execution(
        self,
        lineage_id: str,
        binary_sha256: str | None = None,
        canary_tripped: bool = False,
    ) -> bool:
        """Records an autonomous M3 execution; returns True if breaker is now OPEN."""
        now = self._now()
        with self._lock:
            self._prune(now)
            if self._open:
                return True
            family_key = f"sha:{binary_sha256}" if binary_sha256 else f"lin:{lineage_id}"
            if canary_tripped:
                self._canary_events.append((now, family_key))
                if len({k for _ts, k in self._canary_events}) >= self.max_canary_m3:
                    self._open = True
                self._persist()
                return self._open
            self._m3_events.append((now, family_key))
            distinct_families = {k for _ts, k in self._m3_events}
            if len(distinct_families) >= self.max_unrelated_m3:
                self._open = True
            self._persist()
            return self._open

    def record_false_positive_undo(self, lineage_id: str) -> bool:
        """Records a false-positive thaw/undo strike; returns True if breaker is now OPEN."""
        now = self._now()
        with self._lock:
            self._prune(now)
            self._fp_events.append((now, str(lineage_id)))
            distinct_fp = {k for _ts, k in self._fp_events}
            if len(distinct_fp) >= self.max_fp_strikes:
                self._open = True
            self._persist()
            return self._open

    def reset(self, actor: str = "user", *, authorized: bool = False) -> None:
        _ = actor
        with self._lock:
            if (self._open or self._m3_events or self._fp_events or self._canary_events) and not authorized:
                raise PermissionError(
                    "AutonomyCircuitBreaker.reset requires verified human authorization "
                    "via ImmuneEngine.reset_circuit_breaker()"
                )
            self._open = False
            self._m3_events.clear()
            self._fp_events.clear()
            self._canary_events.clear()
            self._persist()

    def reload_from_ledger(self) -> None:
        """Synchronize circuit-breaker state written by another same-UID process."""
        if self._ledger is None:
            return
        with self._lock:
            self._load_locked()
