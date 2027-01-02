# SPDX-License-Identifier: GPL-2.0-only
"""Safe zero-execution bytecode analyzers (.pyc, .wasm, JVM .class, Lua bytecode)."""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any

from hearthprobe_binary_cpu import _extract_ascii_runs
from hearthprobe_binary_defs import (
    MAX_BYTECODE_SCAN_BYTES,
    MAX_BYTECODE_TAIL_BYTES,
    MAX_JVM_CP_ENTRIES,
    MAX_MARSHAL_DEPTH,
    MAX_MARSHAL_NODES,
    MAX_WASM_ENTRIES,
    MAX_WASM_SECTIONS,
    _CRED_MARKERS_LOWER,
    _IMDS_MARKERS_LOWER,
)

# ---------------------------------------------------------------------------
# Safe Zero-Execution Bytecode Analyzers (.pyc, .wasm, .class, .luac)
# ---------------------------------------------------------------------------
def _walk_pyc_marshal_strings_detailed(data: bytes, offset: int) -> tuple[list[str], bool, int, int]:
    """Bounded static marshal string extractor returning `(strings, walk_ok, end_pos, nodes)`."""
    n = min(len(data), MAX_BYTECODE_SCAN_BYTES)
    pos = offset
    strings: list[str] = []
    nodes = 0

    def _read_u32() -> int | None:
        nonlocal pos
        if pos + 4 > n:
            return None
        val = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        return val

    def _visit(depth: int) -> bool:
        nonlocal pos, nodes
        if depth > MAX_MARSHAL_DEPTH or nodes >= MAX_MARSHAL_NODES or pos >= n:
            return False
        nodes += 1
        raw_tag = data[pos]
        pos += 1
        tag = raw_tag & 0x7F  # strip FLAG_REF (0x80)

        # Zero-payload singletons: NULL, NONE, STOPITER, ELLIPSIS, FALSE, TRUE
        if tag in (0x30, 0x4E, 0x53, 0x2E, 0x46, 0x54):
            return True
        # 4-byte scalars: INT ('i'), REF ('r'), BINARY_FLOAT? no 'g' is 8B
        if tag in (0x69, 0x72):  # 'i', 'r'
            if pos + 4 > n:
                return False
            pos += 4
            return True
        if tag in (0x49, 0x67):  # INT64 ('I'), BINARY_FLOAT ('g')
            if pos + 8 > n:
                return False
            pos += 8
            return True
        if tag == 0x79:  # BINARY_COMPLEX ('y')
            if pos + 16 > n:
                return False
            pos += 16
            return True
        if tag == 0x66:  # FLOAT ('f') 1-byte len + ascii
            if pos >= n:
                return False
            ln = data[pos]
            pos += 1 + ln
            return pos <= n
        if tag == 0x6C:  # LONG ('l') signed 32-bit digit count * 2 bytes
            if pos + 4 > n:
                return False
            nd = struct.unpack_from("<i", data, pos)[0]
            pos += 4 + abs(nd) * 2
            return pos <= n
        # Short ASCII strings: 'z' (0x7a), 'Z' (0x5a) -> 1-byte length
        if tag in (0x7A, 0x5A):
            if pos >= n:
                return False
            ln = data[pos]
            pos += 1
            if pos + ln > n:
                return False
            s = data[pos : pos + ln].decode("latin1", errors="replace")
            pos += ln
            if s:
                strings.append(s)
            return True
        # 4-byte length strings/bytes: 's', 't', 'u', 'a', 'A'
        if tag in (0x73, 0x74, 0x75, 0x61, 0x41):
            ln = _read_u32()
            if ln is None or ln > 65536 or pos + ln > n:
                return False
            raw = data[pos : pos + ln]
            pos += ln
            if tag != 0x73:  # 's' is often bytecode co_code, keep printable strings from t/u/a/A
                s = raw.decode("utf-8", errors="replace")
                if s:
                    strings.append(s)
            else:
                # Could be a bytes literal constant; keep if mostly printable
                if len(raw) >= 4 and sum(1 for b in raw if 32 <= b <= 126) / len(raw) >= 0.85:
                    strings.append(raw.decode("latin1", errors="replace"))
            return True
        # Small tuple: ')' with 1-byte length -> tag 0x29 is 4-byte, 0x29|0x80=0xA9 is SMALL_TUPLE!
        # Wait: TYPE_SMALL_TUPLE is literally ')' + 0x80 = 0xA9 (masked tag 0x29 with raw_tag == 0xA9? No:
        # In CPython marshal.c: TYPE_TUPLE = '(', 0x28; TYPE_SMALL_TUPLE = ')', 0x29!)
        if tag == 0x29:  # TYPE_SMALL_TUPLE (1-byte length)
            if pos >= n:
                return False
            cnt = data[pos]
            pos += 1
            for _ in range(cnt):
                if not _visit(depth + 1):
                    return False
            return True
        if tag in (0x28, 0x5B, 0x3C, 0x3E):  # TUPLE '(', LIST '[', SET '<', FROZENSET '>'
            cnt = _read_u32()
            if cnt is None or cnt > 4096:
                return False
            for _ in range(cnt):
                if not _visit(depth + 1):
                    return False
            return True
        if tag == 0x7B:  # DICT '{' terminated by TYPE_NULL ('0')
            while pos < n and nodes < MAX_MARSHAL_NODES:
                if (data[pos] & 0x7F) == 0x30:
                    pos += 1
                    return True
                if not _visit(depth + 1) or not _visit(depth + 1):
                    return False
            return False
        if tag == 0x63:  # TYPE_CODE ('c' / 0xe3 with FLAG_REF)
            # Python 3.8-3.10 code object: 6 u32 ints (argcount, posonlyargcount,
            # kwonlyargcount, nlocals, stacksize, flags) + 8 objects + 1 u32 (firstlineno) + 1 object (lnotab)
            # Python 3.11+ adds qualname/exceptiontable; if structure drifts, fallback catches all strings cleanly.
            if pos + 24 > n:
                return False
            pos += 24
            for _ in range(8):  # code, consts, names, varnames, freevars, cellvars, filename, name
                if not _visit(depth + 1):
                    return False
            if pos + 4 > n:
                return False
            pos += 4  # firstlineno
            if not _visit(depth + 1):  # lnotab / linetable
                return False
            return True
        return False

    ok = _visit(0)
    return strings, ok, pos, nodes


def _walk_pyc_marshal_strings(data: bytes, offset: int) -> list[str]:
    """Bounded static marshal string extractor (ZERO marshal.loads!)."""
    strings, _ok, _pos, _nodes = _walk_pyc_marshal_strings_detailed(data, offset)
    return strings


def _is_pyc(path: Path, data: bytes) -> bool:
    if len(data) < 16 or data[2:4] != b"\r\n":
        return False
    magic_num = struct.unpack_from("<H", data, 0)[0]
    # Python 3.0..3.15 magic numbers span roughly 3000..3800
    if 3000 <= magic_num <= 3800:
        return True
    return path.suffix.lower() == ".pyc"


_PYC_EXEC_PATTERNS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("subprocess", re.compile(rb"(?<![a-z0-9_])subprocess(?![a-z0-9_])")),
    ("os.system", re.compile(rb"(?<![a-z0-9_])os\.system(?![a-z0-9_])")),
    ("execve", re.compile(rb"(?<![a-z0-9_])execve(?:at)?(?![a-z0-9_])")),
    ("eval", re.compile(rb"(?<![a-z0-9_])eval(?![a-z0-9_])")),
    ("exec", re.compile(rb"(?<![a-z0-9_])exec(?![a-z0-9_])")),
    ("ctypes", re.compile(rb"(?<![a-z0-9_])ctypes(?![a-z0-9_])")),
)
_PYC_DECODE_PATTERNS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("b64decode", re.compile(rb"(?<![a-z0-9_])b64decode(?![a-z0-9_])")),
    ("b85decode", re.compile(rb"(?<![a-z0-9_])b85decode(?![a-z0-9_])")),
    ("b32decode", re.compile(rb"(?<![a-z0-9_])b32decode(?![a-z0-9_])")),
    ("zlib", re.compile(rb"(?<![a-z0-9_])zlib(?![a-z0-9_])")),
    ("fromhex", re.compile(rb"(?<![a-z0-9_])fromhex(?![a-z0-9_])")),
)


def _analyze_pyc(path: Path, data: bytes) -> dict[str, Any]:
    signals: list[tuple[str, float, str, str]] = []
    recovered_views: list[tuple[str, bytes]] = []
    limits: list[str] = []

    magic_num = struct.unpack_from("<H", data, 0)[0]
    # Header is 16 bytes on Python 3.7+ (12 bytes on 3.3-3.6)
    body_off = 16 if magic_num >= 3390 else 12
    size_capped = len(data) > MAX_BYTECODE_SCAN_BYTES
    if size_capped:
        limits.append("bytecode:size_capped")
    parsed_strings, walk_ok, walk_pos, walk_nodes = _walk_pyc_marshal_strings_detailed(data, body_off)
    scan_end = min(len(data), MAX_BYTECODE_SCAN_BYTES)
    if walk_nodes >= MAX_MARSHAL_NODES and "bytecode:size_capped" not in limits:
        limits.append("bytecode:size_capped")

    # Supplement with safe printable ASCII runs if walker terminated early, left unparsed bytes,
    # produced few strings, or file is size-capped (matches Rust stage3/bytecode.rs parity).
    if not walk_ok or walk_pos < scan_end or len(parsed_strings) < 3 or size_capped:
        seen = set(parsed_strings)
        if not walk_ok or walk_pos < scan_end or len(parsed_strings) < 3:
            fallback_start = body_off if len(parsed_strings) < 3 else max(walk_pos, body_off)
            pyc_body = data[fallback_start:scan_end]
            fallback_runs = _extract_ascii_runs(pyc_body, min_len=4, max_runs=1024)
            if len(fallback_runs) >= 1024:
                _rescue_tail_iocs(pyc_body, fallback_runs, limits)
            for r in fallback_runs:
                s = r.decode("latin1", errors="replace")
                if s not in seen:
                    parsed_strings.append(s)
                    seen.add(s)
        if size_capped:
            tail_runs = _extract_ascii_runs(data[-MAX_BYTECODE_TAIL_BYTES:], min_len=4, max_runs=512)
            for r in tail_runs:
                s = r.decode("latin1", errors="replace")
                if s not in seen:
                    parsed_strings.append(s)
                    seen.add(s)

    joined = "\n".join(parsed_strings)
    joined_bytes = joined.encode("utf-8", errors="replace")
    if joined_bytes:
        recovered_views.append(("pyc_strings", joined_bytes))

    low = joined_bytes.lower()
    cred_hits = [m.decode() for m in _CRED_MARKERS_LOWER if m in low]
    egress_hits = [
        m.decode()
        for m in (
            b"urllib.request",
            b"urlopen",
            b"requests.post",
            b"http://",
            b"https://",
            b"create_connection",
            b"sendall",
            b"getaddrinfo",
        )
        if m in low
    ]
    exec_hits = [name for name, rx in _PYC_EXEC_PATTERNS if rx.search(low)]
    decode_hits = [name for name, rx in _PYC_DECODE_PATTERNS if rx.search(low)]

    if cred_hits and egress_hits:
        signals.append(
            (
                "pyc.cred_egress_bytecode",
                8.5,
                "T1552.001",
                f"Compiled .pyc bytecode combines credential paths {cred_hits} with network egress {egress_hits}",
            )
        )
    elif exec_hits and (decode_hits or (egress_hits and cred_hits)):
        signals.append(
            (
                "pyc.suspicious_exec_bytecode",
                7.0,
                "T1059.006",
                f"Compiled .pyc bytecode combines execution {exec_hits} with decode/network {decode_hits + egress_hits}",
            )
        )

    return {
        "format": "pyc",
        "signals": signals,
        "recovered_views": recovered_views,
        "features": {
            "pyc_magic": magic_num,
            "string_count": len(parsed_strings),
        },
        "limits": limits,
    }


def _read_uleb128(data: bytes, pos: int) -> tuple[int | None, int]:
    """Safely decode an unsigned 32-bit LEB128 varint (strictly <= 5 bytes!)."""
    result = 0
    shift = 0
    n = len(data)
    for i in range(5):
        if pos >= n:
            return None, pos
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            if i == 4 and (b & 0xF0):
                return None, pos  # u32 overflow
            return result, pos
        shift += 7
    # Continuation bit still set after 5 bytes -> malformed/unbounded LEB128!
    return None, pos


def _analyze_wasm(path: Path, data: bytes) -> dict[str, Any]:
    signals: list[tuple[str, float, str, str]] = []
    recovered_views: list[tuple[str, bytes]] = []
    limits: list[str] = []
    features: dict[str, Any] = {
        "sections_parsed": 0,
        "malformed_leb128": False,
        "imports": [],
        "exports": [],
        "custom_sections": [],
    }

    pos = 8
    size_capped = len(data) > MAX_BYTECODE_SCAN_BYTES
    if size_capped:
        limits.append("bytecode:size_capped")
    n = min(len(data), MAX_BYTECODE_SCAN_BYTES)
    extracted: list[str] = []

    while pos < n and features["sections_parsed"] < MAX_WASM_SECTIONS:
        sec_id = data[pos]
        pos += 1
        sec_size, pos = _read_uleb128(data, pos)
        if sec_size is None:
            features["malformed_leb128"] = True
            break
        if sec_size > n - pos:
            features["malformed_leb128"] = True
            break

        sec_start = pos
        sec_end = pos + sec_size
        pos = sec_end
        features["sections_parsed"] += 1

        if sec_id == 0:  # Custom section
            name_len, p = _read_uleb128(data, sec_start)
            if name_len is not None and p + name_len <= sec_end:
                cname = data[p : p + name_len].decode("utf-8", errors="replace")
                features["custom_sections"].append(cname)
                extracted.append(cname)
                payload = data[p + name_len : sec_end]
                for r in _extract_ascii_runs(payload, min_len=3, max_runs=512):
                    extracted.append(r.decode("utf-8", errors="replace"))
        elif sec_id == 2:  # Import section
            cnt, p = _read_uleb128(data, sec_start)
            if cnt is not None:
                for _ in range(min(cnt, MAX_WASM_ENTRIES)):
                    mlen, p = _read_uleb128(data, p)
                    if mlen is None or p + mlen > sec_end:
                        break
                    mod = data[p : p + mlen].decode("utf-8", errors="replace")
                    p += mlen
                    flen, p = _read_uleb128(data, p)
                    if flen is None or p + flen > sec_end:
                        break
                    fld = data[p : p + flen].decode("utf-8", errors="replace")
                    p += flen
                    pair = f"{mod}.{fld}"
                    features["imports"].append(pair)
                    extracted.append(pair)
                    if p >= sec_end:
                        break
                    kind = data[p]
                    p += 1
                    # Skip import descriptor cleanly
                    if kind == 0:  # func typeidx
                        _, p = _read_uleb128(data, p)
                    elif kind == 1:  # table: elemtype + limits
                        p += 1
                        if p < sec_end:
                            lim_f = data[p]
                            p += 1
                            _, p = _read_uleb128(data, p)
                            if lim_f & 1:
                                _, p = _read_uleb128(data, p)
                    elif kind == 2:  # mem: limits
                        if p < sec_end:
                            lim_f = data[p]
                            p += 1
                            _, p = _read_uleb128(data, p)
                            if lim_f & 1:
                                _, p = _read_uleb128(data, p)
                    elif kind == 3:  # global: valtype + mut
                        p += 2
                    else:
                        break
        elif sec_id == 7:  # Export section
            cnt, p = _read_uleb128(data, sec_start)
            if cnt is not None:
                for _ in range(min(cnt, MAX_WASM_ENTRIES)):
                    elen, p = _read_uleb128(data, p)
                    if elen is None or p + elen > sec_end:
                        break
                    ename = data[p : p + elen].decode("utf-8", errors="replace")
                    p += elen
                    features["exports"].append(ename)
                    extracted.append(ename)
                    if p >= sec_end:
                        break
                    p += 1  # kind
                    _, p = _read_uleb128(data, p)  # index
        elif sec_id == 11:  # Data section
            for r in _extract_ascii_runs(data[sec_start:sec_end], min_len=4, max_runs=512):
                extracted.append(r.decode("utf-8", errors="replace"))

    if features["sections_parsed"] >= MAX_WASM_SECTIONS and pos < n and "bytecode:size_capped" not in limits:
        limits.append("bytecode:size_capped")

    if size_capped:
        for r in _extract_ascii_runs(data[-MAX_BYTECODE_TAIL_BYTES:], min_len=4, max_runs=512):
            extracted.append(r.decode("utf-8", errors="replace"))

    joined = "\n".join(extracted).encode("utf-8", errors="replace")
    if joined:
        recovered_views.append(("wasm_strings", joined))

    low = joined.lower()
    host_exec_hits = [
        m.decode()
        for m in (
            b"exec_host_cmd",
            b"proc_exec",
            b"shell_exec",
            b"sock_connect",
            b"http_post",
            b"spawn_shell",
        )
        if m in low
    ]
    cred_hits = [m.decode() for m in (_CRED_MARKERS_LOWER + _IMDS_MARKERS_LOWER) if m in low]
    net_hits = [m.decode() for m in (b"http://", b"https://", b"wasi_snapshot_preview1") if m in low]

    if (host_exec_hits and (cred_hits or net_hits)) or (cred_hits and (b"http://" in low or b"https://" in low)):
        signals.append(
            (
                "wasm.suspicious_host_implant",
                7.5,
                "T1059",
                f"WASM binary combines host-exec/WASI {host_exec_hits + net_hits} with credentials {cred_hits}",
            )
        )

    return {
        "format": "wasm",
        "signals": signals,
        "recovered_views": recovered_views,
        "features": features,
        "limits": limits,
    }


def _is_jvm_class(data: bytes) -> bool:
    if len(data) < 10 or data[:4] != b"\xca\xfe\xba\xbe":
        return False
    # Distinguish JVM class from Mach-O fat binary (where bytes 4..8 are small nfat_arch)
    major = struct.unpack_from(">H", data, 6)[0]
    return 45 <= major <= 85


def _analyze_jvm_class(path: Path, data: bytes) -> dict[str, Any]:
    signals: list[tuple[str, float, str, str]] = []
    recovered_views: list[tuple[str, bytes]] = []
    limits: list[str] = []

    minor, major, cp_count = struct.unpack_from(">HHH", data, 4)
    size_capped = len(data) > MAX_BYTECODE_SCAN_BYTES
    if size_capped:
        limits.append("bytecode:size_capped")
    n = min(len(data), MAX_BYTECODE_SCAN_BYTES)
    pos = 10

    utf8_pool: dict[int, str] = {}
    class_refs: dict[int, int] = {}
    nat_refs: dict[int, tuple[int, int]] = {}
    method_refs: list[tuple[int, int]] = []

    idx = 1
    if cp_count > MAX_JVM_CP_ENTRIES and "bytecode:size_capped" not in limits:
        limits.append("bytecode:size_capped")
    limit = min(cp_count, MAX_JVM_CP_ENTRIES)
    while idx < limit and pos < n:
        tag = data[pos]
        pos += 1
        if tag == 1:  # CONSTANT_Utf8
            if pos + 2 > n:
                break
            ln = struct.unpack_from(">H", data, pos)[0]
            pos += 2
            if pos + ln > n:
                break
            utf8_pool[idx] = data[pos : pos + ln].decode("utf-8", errors="replace")
            pos += ln
        elif tag in (3, 4):  # Integer, Float
            if pos + 4 > n:
                break
            pos += 4
        elif tag in (5, 6):  # Long, Double (2 slots)
            if pos + 8 > n:
                break
            pos += 8
            idx += 1
        elif tag in (7, 8, 16, 19, 20):  # Class, String, MethodType, Module, Package
            if pos + 2 > n:
                break
            ref = struct.unpack_from(">H", data, pos)[0]
            pos += 2
            if tag == 7:
                class_refs[idx] = ref
        elif tag in (9, 10, 11, 12, 17, 18):  # Fieldref, Methodref, InterfaceMethodref, NameAndType, Dynamic
            if pos + 4 > n:
                break
            a, b = struct.unpack_from(">HH", data, pos)
            pos += 4
            if tag == 12:
                nat_refs[idx] = (a, b)
            elif tag in (10, 11):
                method_refs.append((a, b))
        elif tag == 15:  # MethodHandle
            if pos + 3 > n:
                break
            pos += 3
        else:
            break
        idx += 1

    resolved_edges: list[str] = []
    for cls_i, nat_i in method_refs:
        cls_name = utf8_pool.get(class_refs.get(cls_i, -1), "")
        nat = nat_refs.get(nat_i)
        m_name = utf8_pool.get(nat[0], "") if nat else ""
        if cls_name and m_name:
            resolved_edges.append(f"{cls_name}.{m_name}")

    all_strings = list(utf8_pool.values()) + resolved_edges
    if size_capped:
        for r in _extract_ascii_runs(data[-MAX_BYTECODE_TAIL_BYTES:], min_len=4, max_runs=512):
            all_strings.append(r.decode("utf-8", errors="replace"))
    joined = "\n".join(all_strings).encode("utf-8", errors="replace")
    if joined:
        recovered_views.append(("jvm_class_cp", joined))

    low = joined.lower()
    has_exec = (
        (b"java/lang/runtime" in low and (b"exec" in low or b"getruntime" in low))
        or b"java/lang/processbuilder" in low
    )
    has_net = any(
        k in low
        for k in (
            b"java/net/httpurlconnection",
            b"java/net/url",
            b"java/net/socket",
            b"http://",
            b"https://",
        )
    )
    cred_hits = [m.decode() for m in (_CRED_MARKERS_LOWER + _IMDS_MARKERS_LOWER) if m in low]

    if has_exec and (cred_hits or has_net):
        signals.append(
            (
                "jvm.runtime_exec_implant",
                8.0,
                "T1059",
                f"JVM .class constant pool combines Runtime.exec/ProcessBuilder with network={has_net} and creds={cred_hits}",
            )
        )

    return {
        "format": "jvm_class",
        "signals": signals,
        "recovered_views": recovered_views,
        "features": {
            "jvm_major": major,
            "jvm_minor": minor,
            "cp_utf8_count": len(utf8_pool),
            "resolved_methods": resolved_edges[:64],
        },
        "limits": limits,
    }


def _rescue_tail_iocs(buf: bytes, out: list[bytes], limits: list[str]) -> None:
    if "bytecode:strings_capped" not in limits:
        limits.append("bytecode:strings_capped")
    seen = set(out)
    tail = buf[: 2 * 1024 * 1024]
    for kw in (b"http://", b"https://", b"/dev/tcp/", b"memfd_create", b"curl ", b"wget ", b"bash -i", b"exec(", b"eval("):
        rel = tail.find(kw)
        if rel != -1:
            snip = bytes(b for b in tail[max(0, rel - 16) : rel + 112] if 0x20 <= b <= 0x7E)
            if len(snip) >= 4 and snip not in seen:
                seen.add(snip)
                out.append(snip)


def _analyze_lua_bc(path: Path, data: bytes) -> dict[str, Any]:
    signals: list[tuple[str, float, str, str]] = []
    recovered_views: list[tuple[str, bytes]] = []
    limits: list[str] = []

    size_capped = len(data) > MAX_BYTECODE_SCAN_BYTES
    if size_capped:
        limits.append("bytecode:size_capped")
    body = data[4 : min(len(data), MAX_BYTECODE_SCAN_BYTES)]
    runs = _extract_ascii_runs(body, min_len=4, max_runs=1024)
    if len(runs) >= 1024:
        _rescue_tail_iocs(body, runs, limits)
    if size_capped:
        runs.extend(_extract_ascii_runs(data[-MAX_BYTECODE_TAIL_BYTES:], min_len=4, max_runs=512))
    joined = b"\n".join(runs)
    if joined:
        recovered_views.append(("lua_bc_strings", joined))

    low = joined.lower()
    exec_hits = [
        m.decode()
        for m in (b"io.popen", b"os.execute", b"ffi.cdef", b"loadstring")
        if m in low
    ]
    net_shell_hits = [
        m.decode()
        for m in (b"/dev/tcp/", b"/dev/udp/", b"socket.tcp", b"http://", b"https://", b"curl ", b"wget ")
        if m in low
    ]
    cred_hits = [m.decode() for m in (_CRED_MARKERS_LOWER + _IMDS_MARKERS_LOWER) if m in low]

    if exec_hits and (net_shell_hits or cred_hits):
        signals.append(
            (
                "lua_bc.exec_cred_implant",
                8.0,
                "T1059",
                f"Lua bytecode combines exec {exec_hits} with net/shell {net_shell_hits} and creds {cred_hits}",
            )
        )

    return {
        "format": "lua_bc",
        "signals": signals,
        "recovered_views": recovered_views,
        "features": {
            "lua_version_byte": data[4] if len(data) > 4 else 0,
            "string_count": len(runs),
        },
        "limits": limits,
    }

