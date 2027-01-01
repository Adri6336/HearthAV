# SPDX-License-Identifier: GPL-2.0-only
"""Persistent unprivileged SO_PEERCRED Unix socket session server for LunaTUI."""
from __future__ import annotations

import argparse
from contextlib import suppress
import json
import os
from pathlib import Path
import signal
import socket
import stat
import struct
import sys
import time
from typing import Any, Callable

import installer_tui_term as _term

MAX_SESSION_MSG = 65536
SESSION_READ_DEADLINE_S = 2.0
SESSION_RECV_SLICE_S = 0.25
MAX_JSON_DEPTH = 32
_VALID_STEP_STATUSES = frozenset({"pending", "running", "ok", "warn", "skip", "fail"})
_STR_UPDATE_FIELDS = ("headline", "status", "detail", "elapsed", "activity", "callout_json")


def _verify_peer_cred(conn: Any) -> bool:
    """Verify Unix socket peer UID matches our own non-root UID before parsing bytes."""
    try:
        cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
        peer_pid, peer_uid, _gid = struct.unpack("iII", cred)
        return peer_pid > 0 and peer_uid == os.getuid() and peer_uid not in (0, 0xFFFFFFFF)
    except (OSError, struct.error, AttributeError):
        return False


def _validate_session_sock_path(sock_path: str | Path) -> Path:
    """Reject symlinked/insecure ancestor and parent directories, symlink targets, and non-socket files."""
    p = Path(sock_path)
    parent = p.parent
    cur = Path("/")
    if parent.is_absolute():
        for part in parent.parts[1:-1]:
            cur = cur / part
            st_anc = os.lstat(cur)
            if stat.S_ISLNK(st_anc.st_mode) or not stat.S_ISDIR(st_anc.st_mode):
                raise PermissionError(f"Unsafe session socket ancestor: {cur}")
            if (st_anc.st_mode & 0o002) and not (st_anc.st_mode & stat.S_ISVTX):
                raise PermissionError(f"World-writable session socket ancestor: {cur}")
    st_dir = os.lstat(parent)
    if (stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode)
            or st_dir.st_uid != os.getuid() or (st_dir.st_mode & 0o077) != 0):
        raise PermissionError(f"Unsafe session socket directory: {parent}")
    if os.path.lexists(p):
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.getuid():
            raise PermissionError(f"Refusing unsafe existing socket path: {p}")
        p.unlink()
    return p


def _check_json_depth(raw: bytes, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Reject deeply nested JSON payloads before invoking recursive json.loads."""
    depth = 0
    in_str = False
    escaped = False
    for b in raw:
        if in_str:
            if escaped:
                escaped = False
            elif b == 0x5C:  # backslash
                escaped = True
            elif b == 0x22:  # double quote
                in_str = False
            continue
        if b == 0x22:
            in_str = True
        elif b in (0x7B, 0x5B):  # { or [
            depth += 1
            if depth > max_depth:
                raise ValueError("json nesting too deep")
        elif b in (0x7D, 0x5D):  # } or ]
            depth = max(0, depth - 1)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def validate_update_fields(
    req: dict[str, Any],
    state: dict[str, Any],
    *,
    check_step_bounds: bool = True,
) -> argparse.Namespace:
    """Strictly validate update fields before mutating installer state."""
    pct = req.get("percent")
    if pct is not None:
        if not _is_strict_int(pct):
            raise ValueError("percent must be an integer")
        pct = max(0, min(100, pct))
    step = req.get("step")
    if step is not None:
        steps = state.get("steps") or []
        if not _is_strict_int(step):
            raise ValueError("step must be an integer")
        if check_step_bounds and not (0 <= step < len(steps)):
            raise ValueError("step out of range")
    for key in _STR_UPDATE_FIELDS:
        val = req.get(key)
        if val is not None and not isinstance(val, str):
            raise ValueError(f"{key} must be a string")
    status = req.get("status")
    if status is not None and status not in _VALID_STEP_STATUSES:
        raise ValueError("invalid step status")
    cjson = req.get("callout_json")
    if cjson:
        raw_c = cjson.encode("utf-8")
        if len(raw_c) > MAX_SESSION_MSG:
            raise ValueError("callout_json too large")
        _check_json_depth(raw_c, MAX_JSON_DEPTH)
        parsed = _strict_json_loads(cjson)
        if not isinstance(parsed, dict):
            raise ValueError("callout_json must be a JSON object")
    return argparse.Namespace(
        percent=pct,
        headline=req.get("headline"),
        step=step,
        status=status,
        detail=req.get("detail"),
        elapsed=req.get("elapsed"),
        activity=req.get("activity"),
        callout_json=cjson,
    )


def _read_bounded_line(
    conn: Any,
    *,
    max_bytes: int = MAX_SESSION_MSG,
    deadline_s: float = SESSION_READ_DEADLINE_S,
) -> tuple[bytes | None, str | None]:
    """Read one newline-terminated request under a strict total monotonic deadline."""
    deadline = time.monotonic() + max(0.05, float(deadline_s))
    buf = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, "request timeout"
        try:
            conn.settimeout(max(0.01, min(SESSION_RECV_SLICE_S, remaining)))
            chunk = conn.recv(min(4096, max_bytes + 1 - len(buf)))
        except socket.timeout:
            if time.monotonic() >= deadline:
                return None, "request timeout"
            continue
        except OSError:
            return (bytes(buf), None) if buf else (None, "connection closed")
        if not chunk:
            return bytes(buf), None
        nl = chunk.find(b"\n")
        if nl >= 0:
            buf.extend(chunk[:nl])
            if len(buf) > max_bytes:
                return None, "message too large"
            return bytes(buf), None
        buf.extend(chunk)
        if len(buf) > max_bytes:
            return None, "message too large"


def _reject_json_constant(token: str) -> Any:
    """Reject non-RFC-8259 JSON float constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"non-finite JSON constant rejected: {token}")


def _strict_json_loads(text: str) -> Any:
    return json.loads(text, parse_constant=_reject_json_constant)


def _send_json(conn: Any, payload: dict[str, Any]) -> None:
    with suppress(OSError):
        conn.sendall((json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8"))


def _handle_session_request(
    req: dict[str, Any],
    ctx: dict[str, Any],
    *,
    load_state: Callable[[str], dict[str, Any]] | None = None,
    save_state: Callable[[str, dict[str, Any]], None] | None = None,
    apply_update: Callable[[dict[str, Any], Any], dict[str, Any]] | None = None,
    paint_fn: Callable[..., Any] | None = None,
) -> tuple[dict[str, Any], bool]:
    """Dispatch one validated JSON command against persistent session state."""
    cmd = req.get("cmd")
    if not isinstance(cmd, str):
        return {"ok": False, "error": "invalid command"}, False
    cmd = cmd.strip().lower()
    caps, lc = ctx["caps"], ctx.get("lifecycle")
    if cmd == "caps":
        return {"ok": True, "result": {
            "color_tier": caps.color_tier, "render_tier": caps.render_tier or _term.resolve_render_tier(caps),
            "unicode_ok": caps.unicode_ok, "interactive": caps.interactive,
            "emulator": caps.emulator, "emulator_version": caps.emulator_version,
            "sync_output": caps.sync_output, "osc94_progress": caps.osc94_progress,
            "sgr_mouse": caps.sgr_mouse, "can_resize_window": caps.can_resize_window,
        }}, False
    if cmd == "update":
        if load_state is None or save_state is None or apply_update is None:
            return {"ok": False, "error": "update handler unavailable"}, False
        current = load_state(ctx["state_path"])
        ns = validate_update_fields(req, current)
        state = apply_update(current, ns)
        save_state(ctx["state_path"], state)
        ctx["state"] = state
        if lc is not None and not ctx["suspended"] and paint_fn is not None:
            ctx["front"], _ = paint_fn({**state, "mode": state.get("mode", "install")}, caps,
                                       front=ctx["front"], on_ac=ctx["on_ac"])
        return {"ok": True, "result": {"percent": state.get("percent", 0)}}, False
    if cmd == "suspend_tty":
        banner = req.get("banner")
        if banner is not None and not isinstance(banner, str):
            return {"ok": False, "error": "banner must be a string"}, False
        if lc is not None and not ctx["suspended"]:
            lc.suspend(banner or "Approve administrator access if prompted.")
            ctx["suspended"] = True
        return {"ok": True, "result": {"suspended": True}}, False
    if cmd == "resume_tty":
        if lc is not None and ctx["suspended"] and paint_fn is not None:
            lc.resume()
            ctx["suspended"] = False
            ctx["front"] = None
            state = ctx.get("state") or (load_state(ctx["state_path"]) if load_state else {})
            ctx["front"], _ = paint_fn({**state, "mode": state.get("mode", "install")}, caps,
                                       front=None, on_ac=ctx["on_ac"])
        elif lc is not None and ctx["suspended"]:
            lc.resume()
            ctx["suspended"] = False
            ctx["front"] = None
        return {"ok": True, "result": {"resumed": True}}, False
    if cmd == "menu":
        if load_state is None:
            return {"ok": False, "error": "menu handler unavailable"}, False
        state = load_state(ctx["state_path"])
        return {"ok": True, "result": {"action": "install", "options": {
            o["id"]: bool(o.get("enabled") and o.get("available", True)) for o in state.get("options") or []
        }}}, False
    if cmd == "run_step":
        return {"ok": True, "result": {"accepted": True, "step": req.get("step")}}, False
    if cmd == "confirm":
        return {"ok": False, "error": "interactive confirm required on tty"}, False
    if cmd == "finish":
        receipt = req.get("receipt")
        if receipt is not None:
            if not isinstance(receipt, (list, tuple)) or not all(isinstance(x, str) for x in receipt):
                return {"ok": False, "error": "receipt must be a list of strings"}, False
        if lc is not None:
            lc.__exit__(None, None, None)
            ctx["lifecycle"] = None
            if receipt:
                lc.print_receipt(list(receipt[:8]))
        return {"ok": True, "result": {"finished": True}}, True
    if cmd == "shutdown":
        return {"ok": True, "result": {"shutdown": True}}, True
    return {"ok": False, "error": f"unknown command: {cmd[:32]}"}, False


def run_session(
    args: Any,
    *,
    probe_caps: Callable[[Any, str], Any],
    read_power_policy: Callable[[], tuple[bool, float]],
    load_state: Callable[[str], dict[str, Any]],
    save_state: Callable[[str, dict[str, Any]], None],
    apply_update: Callable[[dict[str, Any], Any], dict[str, Any]],
    use_luna_xp: Callable[[Any, Any], bool],
    paint_fn: Callable[..., Any],
    lifecycle_cls: type[Any],
) -> int:
    """Run persistent unprivileged SO_PEERCRED Unix socket UI session server."""
    if os.geteuid() == 0:
        raise PermissionError("installer_tui session refuses to run as root")
    sock_path = _validate_session_sock_path(args.sock)
    caps = probe_caps(args, args.state)
    on_ac, _ = read_power_policy()
    state = load_state(args.state) if Path(args.state).is_file() else {}
    stop_flag = [False]
    prev_sigs: dict[int, Any] = {}

    def _stop(_sig: int, _frm: Any) -> None:
        stop_flag[0] = True

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    lc = None
    try:
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            with suppress(OSError, ValueError):
                prev_sigs[sig] = signal.signal(sig, _stop)
        old_umask = os.umask(0o177)
        try:
            srv.bind(str(sock_path))
        finally:
            os.umask(old_umask)
        os.chmod(sock_path, 0o600)
        srv.listen(4)
        srv.settimeout(0.25)
        if use_luna_xp(args, caps) and getattr(args, "alt_screen", False):
            lc = lifecycle_cls(fd_in=sys.stdin.fileno(), fd_out=sys.stdout.fileno(),
                               title="HearthAV Setup", on_ac=on_ac)
            lc.__enter__()
        ctx: dict[str, Any] = {
            "caps": caps, "state_path": args.state, "state": state, "lifecycle": lc,
            "suspended": False, "front": None, "on_ac": on_ac,
        }
        while not stop_flag[0]:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                if not _verify_peer_cred(conn):
                    continue
                raw, err = _read_bounded_line(conn)
                if err is not None:
                    if err != "connection closed":
                        _send_json(conn, {"ok": False, "error": err})
                    continue
                if raw is None:
                    continue
                try:
                    _check_json_depth(raw, MAX_JSON_DEPTH)
                    req = _strict_json_loads(raw.decode("utf-8"))
                    if not isinstance(req, dict):
                        raise ValueError("not object")
                    reply, should_stop = _handle_session_request(
                        req, ctx, load_state=load_state, save_state=save_state,
                        apply_update=apply_update, paint_fn=paint_fn,
                    )
                except (UnicodeDecodeError, ValueError, TypeError, KeyError, OSError, RecursionError):
                    _send_json(conn, {"ok": False, "error": "invalid request"})
                    continue
                lc = ctx.get("lifecycle")
                _send_json(conn, reply)
                if should_stop:
                    stop_flag[0] = True
    finally:
        if lc is not None:
            with suppress(Exception):
                lc.__exit__(None, None, None)
        with suppress(OSError):
            srv.close()
        with suppress(OSError):
            if os.path.lexists(sock_path) and stat.S_ISSOCK(os.lstat(sock_path).st_mode):
                sock_path.unlink()
        for sig, prev in prev_sigs.items():
            signal.signal(sig, prev)
    return 0
