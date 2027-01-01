#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Offline deterministic compiler for HearthShell zero-copy binary atlas (hs_atlas.bin).

Compiles the modular Linux/POSIX/DevOps/Security/PowerShell-on-Linux command catalog
(`HearthAV/tools/atlas_catalog/`) and binary/ELF/Go/Rust/Python/syscall capability
lexicon into a compact, CRC32-verified, mmap-ready binary table matching `hs_atlas.h`.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import struct
import sys
import zlib

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

from atlas_catalog import collect_capabilities, collect_commands  # noqa: E402

# Wire ABI constants matching HearthAV/native/hearthshell/hs_atlas.h
MAGIC = b"HSAT"
VERSION = 1
HEADER_FMT = "<4sHHIIIIIIIIIIIIII"
CMD_FMT = "<IIIIIIHBBI"
FLAG_FMT = "<IIIBBHII"
CAP_FMT = "<IIIIBBHI"
EMPTY_SLOT = 0xFFFFFFFF

assert struct.calcsize(HEADER_FMT) == 64
assert struct.calcsize(CMD_FMT) == 32
assert struct.calcsize(FLAG_FMT) == 24
assert struct.calcsize(CAP_FMT) == 24


def fnv1a(text: str) -> int:
    """Compute 32-bit FNV-1a hash matching `hs_atlas_fnv1a()` in `hs_atlas.c`."""
    h = 2166136261
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def next_pow2(n: int) -> int:
    """Return the smallest power of two >= `n`."""
    p = 1
    while p < n:
        p <<= 1
    return p


class _StringPool:
    """Deduplicating NUL-terminated UTF-8 string pool with deterministic ordering."""

    def __init__(self) -> None:
        self._buf = bytearray(b"\x00")  # offset 0 == ""
        self._offsets: dict[str, int] = {"": 0}

    def intern(self, text: str) -> int:
        if text in self._offsets:
            return self._offsets[text]
        raw = text.encode("utf-8")
        if b"\x00" in raw:
            raise ValueError(f"NUL byte forbidden in atlas string: {text!r}")
        off = len(self._buf)
        self._buf.extend(raw)
        self._buf.append(0)
        self._offsets[text] = off
        return off

    def to_bytes(self) -> bytes:
        return bytes(self._buf)


def build_atlas_bytes() -> tuple[bytes, dict[str, int]]:
    """Compile all catalog modules into a deterministic `HSAT` v1 binary image."""
    detailed = collect_commands()
    cap_list = collect_capabilities()

    pool = _StringPool()
    cmd_names = sorted(detailed.keys())
    cmd_recs = bytearray()
    flag_recs = bytearray()
    total_flags = 0

    for name in cmd_names:
        summary, cat, verb, role, impact, dsl, flags = detailed[name]
        flag_start = total_flags
        flag_count = len(flags)
        if flag_count > 0xFFFF:
            raise ValueError(f"Too many flags for {name}: {flag_count}")
        for token, desc, frole, idelta, arity, vslot in flags:
            flag_recs.extend(
                struct.pack(
                    FLAG_FMT,
                    pool.intern(token),
                    pool.intern(desc),
                    frole,
                    idelta,
                    arity,
                    0,
                    pool.intern(vslot),
                    0,
                )
            )
        total_flags += flag_count
        cmd_recs.extend(
            struct.pack(
                CMD_FMT,
                pool.intern(name),
                pool.intern(summary),
                pool.intern(cat),
                pool.intern(verb),
                role,
                flag_start,
                flag_count,
                impact,
                dsl,
                0,
            )
        )

    cap_recs = bytearray()
    for sym, domain, desc, mitre, risk, kind in cap_list:
        cap_recs.extend(
            struct.pack(
                CAP_FMT,
                pool.intern(sym),
                pool.intern(domain),
                pool.intern(desc),
                pool.intern(mitre),
                risk,
                kind,
                0,
                0,
            )
        )

    # Open-addressed FNV-1a hash tables (<= 50% load factor for ~1.1 average probes)
    cmd_buckets = next_pow2(max(16, len(cmd_names) * 2 + 1))
    cmd_hash = [EMPTY_SLOT] * cmd_buckets
    for idx, name in enumerate(cmd_names):
        slot = fnv1a(name) & (cmd_buckets - 1)
        while cmd_hash[slot] != EMPTY_SLOT:
            slot = (slot + 1) & (cmd_buckets - 1)
        cmd_hash[slot] = idx

    cap_buckets = next_pow2(max(16, len(cap_list) * 2 + 1))
    cap_hash = [EMPTY_SLOT] * cap_buckets
    for idx, (sym, *_rest) in enumerate(cap_list):
        slot = fnv1a(sym) & (cap_buckets - 1)
        while cap_hash[slot] != EMPTY_SLOT:
            slot = (slot + 1) & (cap_buckets - 1)
        cap_hash[slot] = idx

    cmd_hash_bytes = struct.pack(f"<{cmd_buckets}I", *cmd_hash)
    cap_hash_bytes = struct.pack(f"<{cap_buckets}I", *cap_hash)
    str_pool_bytes = pool.to_bytes()

    off = 64
    cmd_table_off = off
    off += len(cmd_recs)
    flag_table_off = off
    off += len(flag_recs)
    cap_table_off = off
    off += len(cap_recs)
    cmd_hash_off = off
    off += len(cmd_hash_bytes)
    cap_hash_off = off
    off += len(cap_hash_bytes)
    str_pool_off = off
    off += len(str_pool_bytes)

    payload = (
        bytes(cmd_recs)
        + bytes(flag_recs)
        + bytes(cap_recs)
        + cmd_hash_bytes
        + cap_hash_bytes
        + str_pool_bytes
    )
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    header = struct.pack(
        HEADER_FMT,
        MAGIC,
        VERSION,
        64,
        off,
        len(cmd_names),
        total_flags,
        len(cap_list),
        len(str_pool_bytes),
        cmd_buckets,
        cap_buckets,
        cmd_table_off,
        flag_table_off,
        cap_table_off,
        cmd_hash_off,
        cap_hash_off,
        str_pool_off,
        crc,
    )
    stats = {
        "commands": len(cmd_names),
        "flags": total_flags,
        "capabilities": len(cap_list),
        "str_pool_bytes": len(str_pool_bytes),
        "total_bytes": off,
    }
    return header + payload, stats


def main() -> int:
    """CLI entrypoint for offline compilation of `hs_atlas.bin`."""
    parser = argparse.ArgumentParser(description="Compile HearthShell zero-copy binary atlas.")
    hearth_root = Path(__file__).resolve().parent.parent
    default_out = (
        hearth_root / "prebuilt" / "hs_atlas.bin"
        if (hearth_root / "prebuilt").is_dir()
        else hearth_root / "hs_atlas.bin"
    )
    parser.add_argument("-o", "--output", type=Path, default=default_out)
    args = parser.parse_args()
    data, stats = build_atlas_bytes()
    import os
    import tempfile
    args.output.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".hs_atlas.", suffix=".tmp", dir=str(args.output.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fchmod(fh.fileno(), 0o644)
            os.fsync(fh.fileno())
        tmp.replace(args.output)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    print(
        f"Built {args.output.name}: {stats['commands']} commands, "
        f"{stats['flags']} flags/subcommands, {stats['capabilities']} binary capabilities "
        f"({stats['total_bytes']:,} bytes)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
