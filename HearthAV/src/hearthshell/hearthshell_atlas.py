# SPDX-License-Identifier: GPL-2.0-only
"""Zero-copy mmap CLI & binary capability atlas wrapper plus safe manpage parser.

Maps `hs_atlas.bin` read-only via `libhs_atlas.so` (zero heap allocation, O(1)
FNV-1a lookup) with a pure-Python fallback reader for the exact same wire format,
and includes a zero-exec bounded roff (`man`/`mdoc`) extractor for local manpages.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import gzip
import os
from pathlib import Path
import re
import stat
import struct
from typing import Any
import zlib

# Wire ABI constants matching hs_atlas.h
HS_ATLAS_MAGIC = b"HSAT"
HS_ATLAS_VERSION = 1
HS_ATLAS_EMPTY_SLOT = 0xFFFFFFFF

HS_ROLE_READONLY = 1 << 0
HS_ROLE_WRITES_FS = 1 << 1
HS_ROLE_DESTRUCTIVE = 1 << 2
HS_ROLE_NET_FETCH = 1 << 3
HS_ROLE_NET_SEND = 1 << 4
HS_ROLE_NET_LISTEN = 1 << 5
HS_ROLE_PRIVILEGE = 1 << 6
HS_ROLE_EXEC_DELEGATE = 1 << 7
HS_ROLE_EMBEDDED_DSL = 1 << 8
HS_ROLE_PACKAGE_MGR = 1 << 9
HS_ROLE_PERSISTENCE = 1 << 10
HS_ROLE_CREDENTIAL = 1 << 11
HS_ROLE_KERNEL_OP = 1 << 12
HS_ROLE_CONTAINER_OP = 1 << 13
HS_ROLE_CRYPTO_OP = 1 << 14
HS_ROLE_ARCHIVE_OP = 1 << 15
HS_ROLE_BUILD_TOOL = 1 << 16
HS_ROLE_SYSTEM_ADMIN = 1 << 17
HS_ROLE_TEXT_FILTER = 1 << 18
HS_ROLE_VCS_OP = 1 << 19

HS_FROLE_TAKES_VALUE = 1 << 0
HS_FROLE_IS_SUBCOMMAND = 1 << 1
HS_FROLE_DESTRUCTIVE = 1 << 2
HS_FROLE_SECURITY_WEAKEN = 1 << 3
HS_FROLE_PRIVILEGE = 1 << 4
HS_FROLE_EXEC_DELEGATE = 1 << 5
HS_FROLE_URL_ARG = 1 << 6
HS_FROLE_PATH_WRITE = 1 << 7
HS_FROLE_PATH_READ = 1 << 8
HS_FROLE_IN_PLACE = 1 << 9
HS_FROLE_DRY_RUN = 1 << 10
HS_FROLE_FORCE = 1 << 11
HS_FROLE_SILENT = 1 << 12
HS_FROLE_RECURSIVE = 1 << 13
HS_FROLE_NET_UPLOAD = 1 << 14
HS_FROLE_NET_DOWNLOAD = 1 << 15
HS_FROLE_COMPRESS = 1 << 16
HS_FROLE_DECOMPRESS = 1 << 17
HS_FROLE_EXTRACT = 1 << 18
HS_FROLE_CREATE = 1 << 19

HS_DSL_NONE = 0
HS_DSL_SED = 1
HS_DSL_AWK = 2
HS_DSL_JQ = 3
HS_DSL_FIND = 4
HS_DSL_CHMOD = 5
HS_DSL_CRON = 6
HS_DSL_FIREWALL = 7
HS_DSL_OPENSSL = 8
HS_DSL_TRANSFER = 9
HS_DSL_INTERP = 10

_HEADER_FMT = "<4sHHIIIIIIIIIIIIII"
_CMD_FMT = "<IIIIIIHBBI"
_FLAG_FMT = "<IIIBBHII"
_CAP_FMT = "<IIIIBBHI"

if struct.calcsize(_HEADER_FMT) != 64:
    raise ImportError("hs_atlas_header struct size mismatch (expected 64 bytes)")
if struct.calcsize(_CMD_FMT) != 32:
    raise ImportError("hs_atlas_cmd_rec struct size mismatch (expected 32 bytes)")
if struct.calcsize(_FLAG_FMT) != 24:
    raise ImportError("hs_atlas_flag_rec struct size mismatch (expected 24 bytes)")
if struct.calcsize(_CAP_FMT) != 24:
    raise ImportError("hs_atlas_cap_rec struct size mismatch (expected 24 bytes)")

def _resolve_native(here: Path, name: str) -> Path:
    direct = here / name
    if direct.is_file():
        return direct
    for root in (here, here.parent.parent if here.parent.name == "src" else here):
        cand = root / "prebuilt" / name
        if cand.is_file():
            return cand
    return direct


_HERE = Path(__file__).resolve().parent
DEFAULT_ATLAS_BIN = _resolve_native(_HERE, "hs_atlas.bin")
DEFAULT_ATLAS_SO = _resolve_native(_HERE, "libhs_atlas.so")

MAX_MANPAGE_RAW_BYTES = 262_144
MAX_MANPAGE_TEXT_BYTES = 524_288


class _HsAtlasStruct(ctypes.Structure):
    _fields_ = [
        ("base", ctypes.c_void_p),
        ("mapped_len", ctypes.c_size_t),
        ("cmd_count", ctypes.c_uint32),
        ("flag_count", ctypes.c_uint32),
        ("cap_count", ctypes.c_uint32),
        ("str_pool_bytes", ctypes.c_uint32),
        ("cmd_hash_buckets", ctypes.c_uint32),
        ("cap_hash_buckets", ctypes.c_uint32),
        ("cmds", ctypes.c_void_p),
        ("flags", ctypes.c_void_p),
        ("caps", ctypes.c_void_p),
        ("cmd_hash", ctypes.c_void_p),
        ("cap_hash", ctypes.c_void_p),
        ("str_pool", ctypes.c_void_p),
        ("owns_mmap", ctypes.c_int),
    ]


if ctypes.sizeof(_HsAtlasStruct) != 96:
    raise ImportError("_HsAtlasStruct ABI size mismatch (expected 96 bytes)")


class _HsAtlasCmdView(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char_p),
        ("summary", ctypes.c_char_p),
        ("category", ctypes.c_char_p),
        ("verb", ctypes.c_char_p),
        ("role_mask", ctypes.c_uint32),
        ("flag_start", ctypes.c_uint32),
        ("flag_count", ctypes.c_uint16),
        ("base_impact", ctypes.c_uint8),
        ("dsl_kind", ctypes.c_uint8),
    ]


if ctypes.sizeof(_HsAtlasCmdView) != 48:
    raise ImportError("_HsAtlasCmdView ABI size mismatch (expected 48 bytes)")


class _HsAtlasFlagView(ctypes.Structure):
    _fields_ = [
        ("token", ctypes.c_char_p),
        ("desc", ctypes.c_char_p),
        ("value_slot", ctypes.c_char_p),
        ("role_mask", ctypes.c_uint32),
        ("impact_delta", ctypes.c_uint8),
        ("arity", ctypes.c_uint8),
        ("reserved", ctypes.c_uint16),
    ]


if ctypes.sizeof(_HsAtlasFlagView) != 32:
    raise ImportError("_HsAtlasFlagView ABI size mismatch (expected 32 bytes)")


class _HsAtlasCapView(ctypes.Structure):
    _fields_ = [
        ("symbol", ctypes.c_char_p),
        ("domain", ctypes.c_char_p),
        ("desc", ctypes.c_char_p),
        ("mitre", ctypes.c_char_p),
        ("risk_level", ctypes.c_uint8),
        ("kind", ctypes.c_uint8),
        ("reserved", ctypes.c_uint16),
        ("flags", ctypes.c_uint32),
    ]


if ctypes.sizeof(_HsAtlasCapView) != 40:
    raise ImportError("_HsAtlasCapView ABI size mismatch (expected 40 bytes)")


@dataclass(frozen=True)
class CommandSpec:
    name: str
    summary: str
    category: str
    verb: str
    role_mask: int
    flag_start: int
    flag_count: int
    base_impact: int
    dsl_kind: int
    source: str = "atlas"


@dataclass(frozen=True)
class FlagSpec:
    token: str
    desc: str
    value_slot: str
    role_mask: int
    impact_delta: int
    arity: int


@dataclass(frozen=True)
class CapabilitySpec:
    symbol: str
    domain: str
    desc: str
    mitre: str
    risk_level: int
    kind: int


def _fnv1a(text: str) -> int:
    h = 2166136261
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def _bind_native_lib(so_path: Path) -> ctypes.CDLL | None:
    if not so_path.is_file():
        return None
    try:
        import state_fs
        lib = state_fs.open_verified_shared_lib(so_path)
    except (OSError, ValueError, PermissionError):
        return None
    lib.hs_atlas_open_file.argtypes = [ctypes.c_char_p, ctypes.POINTER(_HsAtlasStruct)]
    lib.hs_atlas_open_file.restype = ctypes.c_int
    lib.hs_atlas_close.argtypes = [ctypes.POINTER(_HsAtlasStruct)]
    lib.hs_atlas_close.restype = None
    lib.hs_atlas_lookup_cmd.argtypes = [
        ctypes.POINTER(_HsAtlasStruct),
        ctypes.c_char_p,
        ctypes.POINTER(_HsAtlasCmdView),
    ]
    lib.hs_atlas_lookup_cmd.restype = ctypes.c_int
    lib.hs_atlas_lookup_flag.argtypes = [
        ctypes.POINTER(_HsAtlasStruct),
        ctypes.c_uint32,
        ctypes.c_uint16,
        ctypes.c_char_p,
        ctypes.POINTER(_HsAtlasFlagView),
    ]
    lib.hs_atlas_lookup_flag.restype = ctypes.c_int
    lib.hs_atlas_get_flag_at.argtypes = [
        ctypes.POINTER(_HsAtlasStruct),
        ctypes.c_uint32,
        ctypes.POINTER(_HsAtlasFlagView),
    ]
    lib.hs_atlas_get_flag_at.restype = ctypes.c_int
    lib.hs_atlas_lookup_cap.argtypes = [
        ctypes.POINTER(_HsAtlasStruct),
        ctypes.c_char_p,
        ctypes.POINTER(_HsAtlasCapView),
    ]
    lib.hs_atlas_lookup_cap.restype = ctypes.c_int
    return lib


class _PurePythonAtlas:
    """Bounds-checked pure-Python reader matching `hs_atlas.c` wire ABI."""

    def __init__(self, raw: bytes) -> None:
        if len(raw) < 64:
            raise ValueError("Atlas truncated")
        (
            magic,
            version,
            hdr_size,
            total_bytes,
            cmd_count,
            flag_count,
            cap_count,
            str_pool_bytes,
            cmd_buckets,
            cap_buckets,
            cmd_off,
            flag_off,
            cap_off,
            cmd_hash_off,
            cap_hash_off,
            str_off,
            crc,
        ) = struct.unpack_from(_HEADER_FMT, raw, 0)
        if magic != HS_ATLAS_MAGIC or version != HS_ATLAS_VERSION or hdr_size != 64:
            raise ValueError("Invalid atlas header")
        if total_bytes != len(raw) or len(raw) > 32 * 1024 * 1024:
            raise ValueError("Atlas length mismatch")
        if cmd_buckets == 0 or (cmd_buckets & (cmd_buckets - 1)) != 0:
            raise ValueError("Invalid command hash buckets")
        if cap_buckets == 0 or (cap_buckets & (cap_buckets - 1)) != 0:
            raise ValueError("Invalid capability hash buckets")
        if cmd_count >= cmd_buckets or cap_count >= cap_buckets or str_pool_bytes == 0:
            raise ValueError("Invalid atlas counts")
        checks = (
            (cmd_off, cmd_count * 32),
            (flag_off, flag_count * 24),
            (cap_off, cap_count * 24),
            (cmd_hash_off, cmd_buckets * 4),
            (cap_hash_off, cap_buckets * 4),
            (str_off, str_pool_bytes),
        )
        for off, sz in checks:
            if off < 64 or off + sz > len(raw) or (off & 3) != 0 and off != str_off:
                raise ValueError("Atlas section out of bounds or misaligned")
        if raw[str_off + str_pool_bytes - 1] != 0:
            raise ValueError("Atlas string pool missing trailing NUL")
        if (zlib.crc32(raw[64:]) & 0xFFFFFFFF) != crc:
            raise ValueError("Atlas CRC32 mismatch")
        self._raw = raw
        self.cmd_count = cmd_count
        self.flag_count = flag_count
        self.cap_count = cap_count
        self._cmd_off = cmd_off
        self._flag_off = flag_off
        self._cap_off = cap_off
        self._cmd_hash_off = cmd_hash_off
        self._cap_hash_off = cap_hash_off
        self._cmd_buckets = cmd_buckets
        self._cap_buckets = cap_buckets
        self._pool = raw[str_off : str_off + str_pool_bytes]

    def _cstr(self, off: int) -> str:
        end = self._pool.find(b"\x00", off)
        if end < 0:
            return ""
        return self._pool[off:end].decode("utf-8", errors="replace")

    def lookup_cmd(self, name: str) -> CommandSpec | None:
        if not name:
            return None
        mask = self._cmd_buckets - 1
        slot = _fnv1a(name) & mask
        for probe in range(self._cmd_buckets):
            idx = struct.unpack_from("<I", self._raw, self._cmd_hash_off + ((slot + probe) & mask) * 4)[0]
            if idx == HS_ATLAS_EMPTY_SLOT:
                return None
            rec = struct.unpack_from(_CMD_FMT, self._raw, self._cmd_off + idx * 32)
            cand = self._cstr(rec[0])
            if cand == name:
                return CommandSpec(
                    name=cand,
                    summary=self._cstr(rec[1]),
                    category=self._cstr(rec[2]),
                    verb=self._cstr(rec[3]),
                    role_mask=rec[4],
                    flag_start=rec[5],
                    flag_count=rec[6],
                    base_impact=rec[7],
                    dsl_kind=rec[8],
                )
        return None

    def lookup_flag(self, flag_start: int, flag_count: int, token: str) -> FlagSpec | None:
        if not token:
            return None
        for i in range(flag_count):
            rec = struct.unpack_from(_FLAG_FMT, self._raw, self._flag_off + (flag_start + i) * 24)
            cand = self._cstr(rec[0])
            if cand == token:
                return FlagSpec(
                    token=cand,
                    desc=self._cstr(rec[1]),
                    value_slot=self._cstr(rec[6]),
                    role_mask=rec[2],
                    impact_delta=rec[3],
                    arity=rec[4],
                )
        return None

    def list_flags(self, flag_start: int, flag_count: int) -> list[FlagSpec]:
        out: list[FlagSpec] = []
        for i in range(flag_count):
            rec = struct.unpack_from(_FLAG_FMT, self._raw, self._flag_off + (flag_start + i) * 24)
            out.append(
                FlagSpec(
                    token=self._cstr(rec[0]),
                    desc=self._cstr(rec[1]),
                    value_slot=self._cstr(rec[6]),
                    role_mask=rec[2],
                    impact_delta=rec[3],
                    arity=rec[4],
                )
            )
        return out

    def lookup_cap(self, symbol: str) -> CapabilitySpec | None:
        if not symbol:
            return None
        mask = self._cap_buckets - 1
        slot = _fnv1a(symbol) & mask
        for probe in range(self._cap_buckets):
            idx = struct.unpack_from("<I", self._raw, self._cap_hash_off + ((slot + probe) & mask) * 4)[0]
            if idx == HS_ATLAS_EMPTY_SLOT:
                return None
            rec = struct.unpack_from(_CAP_FMT, self._raw, self._cap_off + idx * 24)
            cand = self._cstr(rec[0])
            if cand == symbol:
                return CapabilitySpec(
                    symbol=cand,
                    domain=self._cstr(rec[1]),
                    desc=self._cstr(rec[2]),
                    mitre=self._cstr(rec[3]),
                    risk_level=rec[4],
                    kind=rec[5],
                )
        return None


class HearthShellAtlas:
    """Zero-copy read-only CLI & binary capability atlas with C11 mmap acceleration."""

    def __init__(
        self,
        bin_path: Path | None = None,
        so_path: Path | None = None,
    ) -> None:
        self.bin_path = Path(bin_path) if bin_path is not None else DEFAULT_ATLAS_BIN
        self.so_path = Path(so_path) if so_path is not None else DEFAULT_ATLAS_SO
        self._lib: ctypes.CDLL | None = None
        self._native: _HsAtlasStruct | None = None
        self._py: _PurePythonAtlas | None = None
        self._dynamic_manpages: dict[str, tuple[CommandSpec, dict[str, FlagSpec]]] = {}
        self.backend = "unavailable"
        self._open()

    def _open(self) -> None:
        if not self.bin_path.is_file():
            return
        lib = _bind_native_lib(self.so_path)
        if lib is not None:
            raw_path = os.fsencode(self.bin_path)
            if b"\x00" not in raw_path:
                st = _HsAtlasStruct()
                rc = int(lib.hs_atlas_open_file(raw_path, ctypes.byref(st)))
                if rc == 0:
                    self._lib = lib
                    self._native = st
                    self.backend = "c11_mmap"
                    return
        try:
            fd = os.open(
                str(self.bin_path),
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
            )
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size < 64 or st.st_size > 32 * 1024 * 1024:
                    raise ValueError("Unsafe atlas file")
                chunks: list[bytes] = []
                total = 0
                while total <= 32 * 1024 * 1024:
                    b = os.read(fd, 65536)
                    if not b:
                        break
                    total += len(b)
                    chunks.append(b)
                raw = b"".join(chunks)
            finally:
                os.close(fd)
            self._py = _PurePythonAtlas(raw)
            self.backend = "python_wire"
        except (OSError, ValueError):
            self._py = None
            self.backend = "unavailable"

    def close(self) -> None:
        if self._lib is not None and self._native is not None:
            self._lib.hs_atlas_close(ctypes.byref(self._native))
            self._native = None
        self._py = None

    def __enter__(self) -> "HearthAtlas":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    @property
    def stats(self) -> dict[str, Any]:
        if self._native is not None:
            return {
                "backend": self.backend,
                "commands": int(self._native.cmd_count),
                "flags": int(self._native.flag_count),
                "capabilities": int(self._native.cap_count),
                "mapped_bytes": int(self._native.mapped_len),
            }
        if self._py is not None:
            return {
                "backend": self.backend,
                "commands": self._py.cmd_count,
                "flags": self._py.flag_count,
                "capabilities": self._py.cap_count,
                "mapped_bytes": len(self._py._raw),
            }
        return {"backend": "unavailable", "commands": 0, "flags": 0, "capabilities": 0, "mapped_bytes": 0}

    def register_manpage(self, name: str, spec: CommandSpec, flags: dict[str, FlagSpec]) -> None:
        """Cache a Tier-C parsed local manpage schema (bounded to 64 entries)."""
        if len(self._dynamic_manpages) >= 64 and name not in self._dynamic_manpages:
            self._dynamic_manpages.pop(next(iter(self._dynamic_manpages)))
        self._dynamic_manpages[name] = (spec, flags)

    def _lookup_cmd_exact(self, token: str) -> CommandSpec | None:
        if not token or "\x00" in token:
            return None
        if self._lib is not None and self._native is not None:
            view = _HsAtlasCmdView()
            if self._lib.hs_atlas_lookup_cmd(
                ctypes.byref(self._native), token.encode("utf-8", errors="ignore"), ctypes.byref(view)
            ):
                return CommandSpec(
                    name=(view.name or b"").decode("utf-8", errors="replace"),
                    summary=(view.summary or b"").decode("utf-8", errors="replace"),
                    category=(view.category or b"").decode("utf-8", errors="replace"),
                    verb=(view.verb or b"").decode("utf-8", errors="replace"),
                    role_mask=int(view.role_mask),
                    flag_start=int(view.flag_start),
                    flag_count=int(view.flag_count),
                    base_impact=int(view.base_impact),
                    dsl_kind=int(view.dsl_kind),
                )
            return None
        if self._py is not None:
            return self._py.lookup_cmd(token)
        return None

    def lookup_cmd(self, name: str) -> CommandSpec | None:
        if not name or len(name) > 96:
            return None
        b = name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        if not b:
            return None
        # Build ordered candidate probe sequence: exact -> lowercase -> .exe-stripped
        candidates: list[str] = [b]
        b_low = b.lower()
        if b_low != b:
            candidates.append(b_low)
        if b_low.endswith(".exe") and len(b) > 4:
            stem = b[:-4]
            if stem not in candidates:
                candidates.append(stem)
            stem_low = stem.lower()
            if stem_low not in candidates:
                candidates.append(stem_low)
        for cand in candidates:
            hit = self._lookup_cmd_exact(cand)
            if hit is not None:
                return hit
        for cand in candidates:
            dyn = self._dynamic_manpages.get(cand)
            if dyn is not None:
                return dyn[0]
        return None

    def _lookup_flag_exact(self, cmd: CommandSpec, token: str) -> FlagSpec | None:
        if not token or "\x00" in token:
            return None
        if self._lib is not None and self._native is not None:
            view = _HsAtlasFlagView()
            if self._lib.hs_atlas_lookup_flag(
                ctypes.byref(self._native),
                cmd.flag_start,
                cmd.flag_count,
                token.encode("utf-8", errors="ignore"),
                ctypes.byref(view),
            ):
                return FlagSpec(
                    token=(view.token or b"").decode("utf-8", errors="replace"),
                    desc=(view.desc or b"").decode("utf-8", errors="replace"),
                    value_slot=(view.value_slot or b"").decode("utf-8", errors="replace"),
                    role_mask=int(view.role_mask),
                    impact_delta=int(view.impact_delta),
                    arity=int(view.arity),
                )
            return None
        if self._py is not None:
            return self._py.lookup_flag(cmd.flag_start, cmd.flag_count, token)
        return None

    def lookup_flag(self, cmd: CommandSpec, token: str) -> FlagSpec | None:
        if not token or len(token) > 96:
            return None
        if cmd.source == "manpage":
            dyn = self._dynamic_manpages.get(cmd.name)
            return dyn[1].get(token) if dyn is not None else None
        if cmd.flag_count <= 0:
            return None
        hit = self._lookup_flag_exact(cmd, token)
        if hit is not None:
            return hit
        if cmd.category == "powershell":
            t_low = token.lower()
            if t_low != token:
                return self._lookup_flag_exact(cmd, t_low)
        return None

    def lookup_cap(self, symbol: str) -> CapabilitySpec | None:
        if not symbol or len(symbol) > 128 or "\x00" in symbol:
            return None
        if self._lib is not None and self._native is not None:
            view = _HsAtlasCapView()
            if self._lib.hs_atlas_lookup_cap(
                ctypes.byref(self._native), symbol.encode("utf-8", errors="ignore"), ctypes.byref(view)
            ):
                return CapabilitySpec(
                    symbol=(view.symbol or b"").decode("utf-8", errors="replace"),
                    domain=(view.domain or b"").decode("utf-8", errors="replace"),
                    desc=(view.desc or b"").decode("utf-8", errors="replace"),
                    mitre=(view.mitre or b"").decode("utf-8", errors="replace"),
                    risk_level=int(view.risk_level),
                    kind=int(view.kind),
                )
            return None
        if self._py is not None:
            return self._py.lookup_cap(symbol)
        return None


# ============================================================================
# Tier-C Hardened Zero-Exec Roff (`man` / `mdoc`) Option & Summary Extractor
# ============================================================================

_ROFF_FONT_RE = re.compile(r"\\f(?:\[[^\]]*\]|\(..|.)|\\s[+-]?\d+|\\&|\\\|")
_ROFF_ESC_DASH_RE = re.compile(r"\\-")
_FLAG_HEAD_RE = re.compile(r"(?:^|[,\s])(--[A-Za-z0-9][A-Za-z0-9_-]*|-[A-Za-z0-9])(?:[=\s]+([A-Z][A-Z0-9_<>-]{1,20}))?")


def _clean_roff_line(line: str) -> str:
    s = _ROFF_ESC_DASH_RE.sub("-", line)
    s = _ROFF_FONT_RE.sub("", s)
    s = re.sub(r"\\[^a-zA-Z0-9]", "", s)
    return re.sub(r"\s+", " ", s).strip()


def _safe_decompress_manpage(raw: bytes) -> str:
    if len(raw) > MAX_MANPAGE_RAW_BYTES:
        raw = raw[:MAX_MANPAGE_RAW_BYTES]
    if raw[:2] == b"\x1f\x8b":
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = dec.decompress(raw, MAX_MANPAGE_TEXT_BYTES + 1)
        if len(out) > MAX_MANPAGE_TEXT_BYTES:
            out = out[:MAX_MANPAGE_TEXT_BYTES]
        return out.decode("utf-8", errors="replace")
    return raw[:MAX_MANPAGE_TEXT_BYTES].decode("utf-8", errors="replace")


def parse_manpage_bytes(cmd_name: str, raw: bytes) -> tuple[CommandSpec, dict[str, FlagSpec]] | None:
    """Parse a raw or gzipped roff manpage without ever invoking `man` or `groff`."""
    if not cmd_name or not raw:
        return None
    try:
        text = _safe_decompress_manpage(raw)
    except (zlib.error, gzip.BadGzipFile, OSError):
        return None

    lines = text.splitlines()
    section = ""
    name_summary = ""
    flags: dict[str, FlagSpec] = {}
    i = 0
    n = len(lines)
    while i < n and len(flags) < 96:
        line = lines[i].strip()
        if line.startswith((".SH ", ".Sh ")):
            section = _clean_roff_line(line[4:]).strip('"').upper()
            i += 1
            continue
        if not name_summary and line.startswith(".Nd "):
            name_summary = _clean_roff_line(line[4:])
        elif section == "NAME" and not name_summary:
            if line and not line.startswith("."):
                cleaned = _clean_roff_line(line)
                if " - " in cleaned:
                    name_summary = cleaned.split(" - ", 1)[1].strip()
                elif " — " in cleaned:
                    name_summary = cleaned.split(" — ", 1)[1].strip()
        elif section in ("OPTIONS", "DESCRIPTION", "FLAGS", "ARGUMENTS"):
            # Classic man macros: .TP / .IP followed by option line + desc line
            if line in (".TP", ".PP") or line.startswith((".TP ", ".IP ")):
                if line.startswith(".IP "):
                    opt_raw = _clean_roff_line(line[4:].strip('"'))
                    desc_idx = i + 1
                else:
                    opt_raw = _clean_roff_line(lines[i + 1]) if i + 1 < n else ""
                    if opt_raw.startswith((".B ", ".BI ", ".BR ", ".I ")):
                        opt_raw = _clean_roff_line(opt_raw.split(" ", 1)[1])
                    desc_idx = i + 2
                matches = list(_FLAG_HEAD_RE.finditer(opt_raw))
                if matches and desc_idx < n:
                    desc_parts: list[str] = []
                    j = desc_idx
                    while j < min(n, desc_idx + 4):
                        dl = lines[j].strip()
                        if dl.startswith((".TP", ".IP", ".SH", ".SS", ".PP")):
                            break
                        if dl.startswith((".B ", ".I ", ".BR ", ".IR ")):
                            dl = dl.split(" ", 1)[1]
                        elif dl.startswith("."):
                            j += 1
                            continue
                        cleaned_d = _clean_roff_line(dl)
                        if cleaned_d:
                            desc_parts.append(cleaned_d)
                        j += 1
                    desc_text = " ".join(desc_parts)[:160].rstrip(".")
                    if desc_text:
                        for m in matches[:4]:
                            tok = m.group(1)
                            vslot = (m.group(2) or "").lower()
                            arity = 1 if vslot else 0
                            frole = HS_FROLE_TAKES_VALUE if arity else 0
                            flags.setdefault(
                                tok,
                                FlagSpec(
                                    token=tok,
                                    desc=desc_text[0].lower() + desc_text[1:] if len(desc_text) > 1 else desc_text,
                                    value_slot=vslot,
                                    role_mask=frole,
                                    impact_delta=0,
                                    arity=arity,
                                ),
                            )
            # mdoc macro: .It Fl x Op Ar arg
            elif line.startswith(".It Fl "):
                rest = line[7:]
                toks = rest.split()
                if toks:
                    fl = "-" + toks[0].strip(",")
                    has_arg = "Ar" in toks[1:]
                    desc_parts = []
                    j = i + 1
                    while j < min(n, i + 4):
                        dl = lines[j].strip()
                        if dl.startswith((".It ", ".El", ".Sh ", ".Ss ")):
                            break
                        if not dl.startswith("."):
                            desc_parts.append(_clean_roff_line(dl))
                        j += 1
                    desc_text = " ".join(desc_parts)[:160].rstrip(".")
                    if desc_text:
                        flags.setdefault(
                            fl,
                            FlagSpec(
                                token=fl,
                                desc=desc_text,
                                value_slot="value" if has_arg else "",
                                role_mask=HS_FROLE_TAKES_VALUE if has_arg else 0,
                                impact_delta=0,
                                arity=1 if has_arg else 0,
                            ),
                        )
        i += 1

    if not name_summary and not flags:
        return None
    summary = (name_summary or f"runs local utility {cmd_name}")[:160].rstrip(".")
    spec = CommandSpec(
        name=cmd_name,
        summary=summary,
        category="local",
        verb="run",
        role_mask=0,
        flag_start=0,
        flag_count=len(flags),
        base_impact=1,
        dsl_kind=HS_DSL_NONE,
        source="manpage",
    )
    return spec, flags


# ============================================================================
# Deterministic Semantic Command-Family Fallback Resolver (H4)
# ============================================================================

_SELINUX_CMD_RE = re.compile(
    r"^(?:se(?:manage|module|policy|linux(?:enabled)?|info|search|alert|con|status|t(?:enforce|sebool|files|roubleshoot))(?:[_-][a-z0-9_-]+)?"
    r"|restorecon|getenforce|getsebool|chcon|matchpathcon|runcon|audit2(?:allow|why))$"
)
_SELINUX_RO_CMDS = frozenset({
    "sestatus", "seinfo", "sesearch", "sealert", "secon", "selinuxenabled",
    "getenforce", "getsebool", "matchpathcon", "audit2allow", "audit2why",
})
_VERSIONED_INTERP_RE = re.compile(
    r"^(python(?:2|3(?:\.\d+)*)|perl5(?:\.\d+)*|php(?:5|7|8)(?:\.\d+)*|ruby(?:2|3)(?:\.\d+)*|lua5(?:\.\d+)*|node\d+)$"
)
_VERSIONED_COMPILER_RE = re.compile(
    r"^(?:(?:[a-z0-9_]+-linux-[a-z0-9_]+-)?(?:gcc|g\+\+|cc|clang|clang\+\+)(?:-\d+)?|llvm-[a-z0-9_-]+)$"
)
_LVM_CMD_RE = re.compile(
    r"^(?:pv|vg|lv)(create|remove|extend|reduce|resize|change|convert|display|scan|rename|merge|split|s)$"
)
_PS_VERB_NOUN_RE = re.compile(r"^([A-Za-z]{2,14})-([A-Za-z][A-Za-z0-9]{1,48})$")

_PS_VERB_SPECS: dict[str, tuple[str, int, int]] = {
    # verb: (verb_phrase, role_mask, base_impact)
    "get": ("reads PowerShell resource", HS_ROLE_READONLY, 0),
    "test": ("tests PowerShell condition", HS_ROLE_READONLY, 0),
    "select": ("selects PowerShell objects", HS_ROLE_READONLY | HS_ROLE_TEXT_FILTER, 0),
    "where": ("filters PowerShell objects", HS_ROLE_READONLY | HS_ROLE_TEXT_FILTER, 0),
    "measure": ("measures PowerShell objects", HS_ROLE_READONLY | HS_ROLE_TEXT_FILTER, 0),
    "compare": ("compares PowerShell objects", HS_ROLE_READONLY | HS_ROLE_TEXT_FILTER, 0),
    "group": ("groups PowerShell objects", HS_ROLE_READONLY | HS_ROLE_TEXT_FILTER, 0),
    "sort": ("sorts PowerShell objects", HS_ROLE_READONLY | HS_ROLE_TEXT_FILTER, 0),
    "search": ("searches PowerShell resources", HS_ROLE_READONLY, 0),
    "find": ("searches PowerShell packages or resources", HS_ROLE_READONLY, 0),
    "show": ("displays PowerShell resource", HS_ROLE_READONLY, 0),
    "read": ("reads PowerShell input", HS_ROLE_READONLY, 0),
    "resolve": ("resolves PowerShell path or target", HS_ROLE_READONLY, 0),
    "convertfrom": ("parses structured data in PowerShell", HS_ROLE_READONLY | HS_ROLE_TEXT_FILTER, 0),
    "convertto": ("serializes PowerShell objects", HS_ROLE_READONLY | HS_ROLE_TEXT_FILTER, 0),
    "join": ("joins PowerShell strings or paths", HS_ROLE_READONLY, 0),
    "split": ("splits PowerShell strings or paths", HS_ROLE_READONLY, 0),
    "trace": ("traces PowerShell execution", HS_ROLE_READONLY, 0),
    "wait": ("waits for PowerShell task", HS_ROLE_READONLY, 0),
    "watch": ("monitors PowerShell resource", HS_ROLE_READONLY, 0),
    "invoke": ("invokes PowerShell action", HS_ROLE_EXEC_DELEGATE, 2),
    "remove": ("removes PowerShell item or resource", HS_ROLE_DESTRUCTIVE | HS_ROLE_WRITES_FS, 2),
    "clear": ("clears PowerShell content or state", HS_ROLE_DESTRUCTIVE | HS_ROLE_WRITES_FS, 2),
    "uninstall": ("uninstalls PowerShell package or component", HS_ROLE_DESTRUCTIVE | HS_ROLE_PACKAGE_MGR, 2),
    "unregister": ("unregisters PowerShell component or job", HS_ROLE_DESTRUCTIVE | HS_ROLE_SYSTEM_ADMIN, 2),
    "stop": ("stops PowerShell service, job, or process", HS_ROLE_SYSTEM_ADMIN, 2),
    "disable": ("disables PowerShell feature or security control", HS_ROLE_SYSTEM_ADMIN | HS_ROLE_PRIVILEGE, 2),
    "revoke": ("revokes PowerShell permission or trust", HS_ROLE_SYSTEM_ADMIN | HS_ROLE_PRIVILEGE, 2),
    "reset": ("resets PowerShell configuration or state", HS_ROLE_SYSTEM_ADMIN, 2),
    "register": ("registers persistent PowerShell task, event, or repo", HS_ROLE_PERSISTENCE | HS_ROLE_SYSTEM_ADMIN, 2),
    "install": ("downloads and installs PowerShell module or software", HS_ROLE_PACKAGE_MGR | HS_ROLE_NET_FETCH, 2),
    "enable": ("enables PowerShell service or feature", HS_ROLE_PERSISTENCE | HS_ROLE_SYSTEM_ADMIN, 2),
    "set": ("modifies PowerShell configuration or resource", HS_ROLE_WRITES_FS, 1),
    "add": ("adds PowerShell item, rule, or content", HS_ROLE_WRITES_FS, 1),
    "new": ("creates new PowerShell resource or object", HS_ROLE_WRITES_FS, 1),
    "update": ("updates PowerShell resource or module", HS_ROLE_WRITES_FS, 1),
    "write": ("writes PowerShell output or data", HS_ROLE_WRITES_FS, 1),
    "out": ("directs PowerShell output", HS_ROLE_WRITES_FS, 1),
    "export": ("exports PowerShell data to a file", HS_ROLE_WRITES_FS, 1),
    "import": ("imports external data or module into PowerShell", HS_ROLE_READONLY, 1),
    "copy": ("copies PowerShell items", HS_ROLE_WRITES_FS, 1),
    "move": ("moves PowerShell items", HS_ROLE_WRITES_FS, 1),
    "rename": ("renames PowerShell items", HS_ROLE_WRITES_FS, 1),
    "start": ("starts PowerShell process, job, or service", HS_ROLE_EXEC_DELEGATE, 1),
    "restart": ("restarts PowerShell service or host", HS_ROLE_SYSTEM_ADMIN, 2),
    "send": ("sends data over the network from PowerShell", HS_ROLE_NET_SEND, 2),
    "receive": ("receives PowerShell job or network data", HS_ROLE_NET_FETCH, 1),
    "connect": ("connects PowerShell to a remote endpoint", HS_ROLE_NET_SEND, 1),
    "disconnect": ("disconnects a remote PowerShell session", HS_ROLE_READONLY, 0),
    "enter": ("enters a remote or nested PowerShell session", HS_ROLE_EXEC_DELEGATE, 2),
    "exit": ("exits a nested PowerShell session", HS_ROLE_READONLY, 0),
    "compress": ("compresses files in PowerShell", HS_ROLE_ARCHIVE_OP | HS_ROLE_WRITES_FS, 1),
    "expand": ("extracts archives in PowerShell", HS_ROLE_ARCHIVE_OP | HS_ROLE_WRITES_FS, 1),
    "protect": ("encrypts data in PowerShell", HS_ROLE_CRYPTO_OP, 1),
    "unprotect": ("decrypts data in PowerShell", HS_ROLE_CRYPTO_OP, 1),
    "grant": ("grants permissions in PowerShell", HS_ROLE_PRIVILEGE, 2),
    "block": ("blocks a PowerShell resource or rule", HS_ROLE_SYSTEM_ADMIN, 2),
    "unblock": ("removes security restrictions on a file in PowerShell", HS_ROLE_WRITES_FS, 2),
    "save": ("saves PowerShell artifact or data locally", HS_ROLE_WRITES_FS, 1),
    "publish": ("publishes PowerShell artifact remotely", HS_ROLE_NET_SEND, 2),
    "backup": ("backs up data from PowerShell", HS_ROLE_WRITES_FS, 1),
    "restore": ("restores backed-up data in PowerShell", HS_ROLE_WRITES_FS, 2),
    "repair": ("repairs a resource in PowerShell", HS_ROLE_SYSTEM_ADMIN, 2),
    "mount": ("mounts a volume or image in PowerShell", HS_ROLE_SYSTEM_ADMIN | HS_ROLE_PRIVILEGE, 2),
    "dismount": ("unmounts a volume or image in PowerShell", HS_ROLE_SYSTEM_ADMIN | HS_ROLE_PRIVILEGE, 2),
}


def _inferred(
    name: str,
    summary: str,
    category: str,
    verb: str,
    role_mask: int,
    base_impact: int,
    dsl_kind: int = HS_DSL_NONE,
) -> CommandSpec:
    return CommandSpec(
        name=name,
        summary=summary,
        category=category,
        verb=verb,
        role_mask=role_mask,
        flag_start=0,
        flag_count=0,
        base_impact=base_impact,
        dsl_kind=dsl_kind,
        source="inferred",
    )


def _infer_linux_family(b_clean: str, low: str) -> CommandSpec | None:
    """Resolve well-known Linux/POSIX command prefixes and versioned toolchains."""
    if low.startswith("mkfs.") and len(b_clean) > 5:
        fs = b_clean[5:]
        return _inferred(b_clean, f"formats a block device as {fs} (erases all existing data)", "disk", f"format {fs}", HS_ROLE_DESTRUCTIVE | HS_ROLE_PRIVILEGE, 4)
    if low.startswith("fsck.") and len(b_clean) > 5:
        fs = b_clean[5:]
        return _inferred(b_clean, f"checks and repairs {fs} filesystems", "disk", f"check {fs}", HS_ROLE_SYSTEM_ADMIN | HS_ROLE_PRIVILEGE, 2)
    if low.startswith("tpm2_") and len(b_clean) > 5:
        act = low[5:]
        if any(k in act for k in ("clear", "undefine", "hierarchycontrol")):
            return _inferred(b_clean, f"performs destructive TPM 2.0 operation ({act})", "boot", "modify TPM", HS_ROLE_DESTRUCTIVE | HS_ROLE_CRYPTO_OP | HS_ROLE_PRIVILEGE, 3)
        if any(k in act for k in ("read", "getcap", "list", "quote", "check", "verify", "hash", "getrandom", "selftest")):
            return _inferred(b_clean, f"queries TPM 2.0 security state ({act})", "boot", "query TPM", HS_ROLE_READONLY | HS_ROLE_CRYPTO_OP, 0)
        if any(k in act for k in ("unseal", "decrypt", "activatecredential")):
            return _inferred(b_clean, f"unseals or decrypts TPM 2.0 secrets ({act})", "boot", "unseal TPM", HS_ROLE_CREDENTIAL | HS_ROLE_CRYPTO_OP, 2)
        return _inferred(b_clean, f"manages TPM 2.0 hardware security operations ({act})", "boot", "manage TPM", HS_ROLE_KERNEL_OP | HS_ROLE_CRYPTO_OP, 2)
    if low.startswith("systemd-") and len(b_clean) > 8:
        sub = low[8:]
        if any(sub.startswith(k) for k in ("analyze", "cgls", "cgtop", "delta", "detect-virt", "escape", "id128", "path", "ac-power")):
            return _inferred(b_clean, f"inspects systemd state ({b_clean})", "system", "inspect systemd", HS_ROLE_READONLY, 0)
        return _inferred(b_clean, f"performs systemd management operation ({b_clean})", "system", "manage systemd", HS_ROLE_SYSTEM_ADMIN, 2)
    if low.startswith("aa-") and len(b_clean) > 3:
        sub = low[3:]
        if sub in ("status", "enabled", "unconfined", "features-abi"):
            return _inferred(b_clean, f"inspects AppArmor confinement status ({b_clean})", "security", "check AppArmor", HS_ROLE_READONLY, 0)
        if sub in ("disable", "teardown", "complain", "remove"):
            return _inferred(b_clean, f"weakens or disables AppArmor confinement ({b_clean})", "security", "disable AppArmor", HS_ROLE_PRIVILEGE | HS_ROLE_SYSTEM_ADMIN, 3)
        return _inferred(b_clean, f"manages AppArmor confinement profiles ({b_clean})", "security", "manage AppArmor", HS_ROLE_PRIVILEGE | HS_ROLE_SYSTEM_ADMIN, 2)
    if _SELINUX_CMD_RE.match(low):
        if low in _SELINUX_RO_CMDS:
            return _inferred(b_clean, f"inspects SELinux security policy ({b_clean})", "security", "check SELinux", HS_ROLE_READONLY, 0)
        return _inferred(b_clean, f"manages SELinux policy or contexts ({b_clean})", "security", "manage SELinux", HS_ROLE_PRIVILEGE | HS_ROLE_SYSTEM_ADMIN, 2)
    if low.startswith("xfs_") and len(b_clean) > 4:
        sub = low[4:]
        if sub in ("info", "bmap", "estimate"):
            return _inferred(b_clean, f"inspects XFS filesystem metadata ({b_clean})", "disk", "inspect XFS", HS_ROLE_READONLY, 0)
        return _inferred(b_clean, f"administers or repairs XFS filesystems ({b_clean})", "disk", "manage XFS", HS_ROLE_SYSTEM_ADMIN | HS_ROLE_PRIVILEGE, 2)
    if low.startswith("btrfs-") and len(b_clean) > 6:
        sub = low[6:]
        if sub in ("find-root", "map-logical"):
            return _inferred(b_clean, f"inspects Btrfs filesystem structures ({b_clean})", "disk", "inspect Btrfs", HS_ROLE_READONLY, 0)
        return _inferred(b_clean, f"administers Btrfs filesystem structures ({b_clean})", "disk", "manage Btrfs", HS_ROLE_SYSTEM_ADMIN | HS_ROLE_PRIVILEGE, 2)
    if low.startswith("xbps-") and len(b_clean) > 5:
        if low in ("xbps-query", "xbps-checkvers"):
            return _inferred(b_clean, f"queries Void Linux XBPS packages ({b_clean})", "package", "query XBPS", HS_ROLE_READONLY, 0)
        return _inferred(b_clean, f"manages Void Linux XBPS packages ({b_clean})", "package", "manage XBPS", HS_ROLE_PACKAGE_MGR | HS_ROLE_SYSTEM_ADMIN, 2)
    if low.startswith("nix-") and len(b_clean) > 4:
        return _inferred(b_clean, f"manages Nix packages or store derivations ({b_clean})", "package", "manage Nix", HS_ROLE_PACKAGE_MGR | HS_ROLE_BUILD_TOOL, 1)
    if low.startswith("impacket-") and len(b_clean) > 9:
        return _inferred(b_clean, f"runs Impacket offensive network/Windows toolkit ({b_clean})", "security", "run Impacket", HS_ROLE_NET_SEND | HS_ROLE_CREDENTIAL | HS_ROLE_EXEC_DELEGATE, 3)
    if low.startswith(("grub-", "grub2-")):
        if low.endswith(("-probe", "-script-check")):
            return _inferred(b_clean, f"inspects GRUB bootloader configuration ({b_clean})", "boot", "inspect GRUB", HS_ROLE_READONLY, 0)
        return _inferred(b_clean, f"configures or installs the GRUB bootloader ({b_clean})", "boot", "manage GRUB", HS_ROLE_KERNEL_OP | HS_ROLE_SYSTEM_ADMIN | HS_ROLE_PRIVILEGE, 2)
    if low.startswith("qemu-system-"):
        return _inferred(b_clean, f"runs a QEMU virtual machine emulator ({b_clean})", "virtualization", "run QEMU VM", HS_ROLE_EXEC_DELEGATE, 1)
    if _VERSIONED_INTERP_RE.match(low):
        return _inferred(b_clean, f"runs {b_clean} interpreter code or scripts", "interpreter", f"run {b_clean}", HS_ROLE_EXEC_DELEGATE | HS_ROLE_EMBEDDED_DSL, 1, HS_DSL_INTERP)
    if _VERSIONED_COMPILER_RE.match(low):
        if low.startswith("llvm-") and any(low.endswith(s) for s in ("objdump", "readelf", "nm", "size", "symbolizer")):
            return _inferred(b_clean, f"inspects binary metadata using {b_clean}", "build", "inspect binary", HS_ROLE_READONLY, 0)
        return _inferred(b_clean, f"compiles or processes code using {b_clean}", "build", "compile", HS_ROLE_BUILD_TOOL | HS_ROLE_WRITES_FS, 1)
    m_lvm = _LVM_CMD_RE.match(low)
    if m_lvm:
        act = m_lvm.group(1)
        if act in ("remove", "reduce"):
            return _inferred(b_clean, f"deletes or shrinks LVM storage volume ({b_clean})", "disk", "delete LVM", HS_ROLE_DESTRUCTIVE | HS_ROLE_PRIVILEGE, 3)
        if act in ("display", "scan", "s"):
            return _inferred(b_clean, f"inspects LVM storage volumes ({b_clean})", "disk", "inspect LVM", HS_ROLE_READONLY, 0)
        return _inferred(b_clean, f"manages LVM storage volumes ({b_clean})", "disk", "manage LVM", HS_ROLE_SYSTEM_ADMIN | HS_ROLE_PRIVILEGE, 2)
    if low.startswith(("kubectl-", "docker-", "podman-")):
        return _inferred(b_clean, f"runs container/Kubernetes CLI extension ({b_clean})", "container", "manage container", HS_ROLE_CONTAINER_OP | HS_ROLE_EXEC_DELEGATE, 2)
    if low.startswith("git-") and len(b_clean) > 4:
        return _inferred(b_clean, f"runs Git subcommand extension ({b_clean})", "vcs", "run Git", HS_ROLE_VCS_OP | HS_ROLE_WRITES_FS, 1)
    if low.startswith("kafka-") and len(b_clean) > 6:
        return _inferred(b_clean, f"runs Apache Kafka cluster CLI tool ({b_clean})", "database", "manage Kafka", HS_ROLE_NET_FETCH | HS_ROLE_NET_SEND, 1)
    return None


def infer_command_spec(name: str) -> CommandSpec | None:
    """Deterministically infer a CommandSpec for recognized Linux & PowerShell command families."""
    if not name or len(name) > 96:
        return None
    b = name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].strip()
    if not b:
        return None
    b_clean = b[:-4] if b.lower().endswith(".exe") and len(b) > 4 else b
    low = b_clean.lower()

    linux_hit = _infer_linux_family(b_clean, low)
    if linux_hit is not None:
        return linux_hit

    m_ps = _PS_VERB_NOUN_RE.match(b_clean)
    if m_ps:
        verb_raw, noun_raw = m_ps.group(1), m_ps.group(2)
        vlow = verb_raw.lower()
        nlow = noun_raw.lower()
        if vlow == "format":
            if any(k in nlow for k in ("disk", "volume", "partition", "drive")):
                return _inferred(b_clean, f"formats storage volume via PowerShell `{b_clean}` (erases data)", "powershell", "format disk", HS_ROLE_DESTRUCTIVE | HS_ROLE_PRIVILEGE, 4)
            return _inferred(b_clean, f"formats PowerShell output using `{b_clean}`", "powershell", "format output", HS_ROLE_READONLY | HS_ROLE_TEXT_FILTER, 0)
        vspec = _PS_VERB_SPECS.get(vlow)
        if vspec is not None:
            vphrase, role, impact = vspec
            if vlow == "disable" and any(k in nlow for k in ("firewall", "defender", "mppreference", "audit", "security", "amsi", "antivirus")):
                impact = 3
            elif vlow in ("clear", "remove") and any(k in nlow for k in ("eventlog", "history", "disk", "partition", "volume", "audit")):
                impact = 3
            return _inferred(b_clean, f"{vphrase} (`{b_clean}`)", "powershell", vlow, role, impact)
    return None


_DEFAULT_ATLAS: HearthShellAtlas | None = None


def get_atlas() -> HearthShellAtlas:
    """Return the process-wide read-only mmap atlas singleton (warmed pre-Phase-2)."""
    global _DEFAULT_ATLAS
    if _DEFAULT_ATLAS is None:
        _DEFAULT_ATLAS = HearthShellAtlas()
    return _DEFAULT_ATLAS
