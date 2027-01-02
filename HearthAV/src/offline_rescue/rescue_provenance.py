# SPDX-License-Identifier: GPL-2.0-only
"""Tamper-resistant multi-distro package provenance oracle for HearthRescue v2.

Pure Python standard library implementation providing read-only, O_NOFOLLOW-pinned
verification across Debian/Ubuntu (`dpkg` + APT anchors), Fedora/RHEL (`rpmdb.sqlite`),
Arch Linux (`pacman` gzip `mtree`), and embedded ELF `.note.package`
(`NT_FDO_PACKAGING_METADATA = 0xCAFE1A7E`) metadata.

Security invariants:
  - Never executes untrusted binaries, scripts, or archive handlers.
  - Anchors all filesystem reads with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and
    per-component directory traversal via `O_DIRECTORY | O_NOFOLLOW`.
  - Bounds `pacman` `mtree` gzip decompression strictly to 16 MiB to reject bombs.
  - Rejects unanchored local package DB entries from bypassing Stage-7 ClamAV on
    Tier-A critical paths and detects forged local `dpkg` manifests contradicting
    APT `InRelease`/`Release`/`Packages` or FDO note anchors.
  - Uses linear-time validation and non-backtracking regexes only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import struct
import tempfile
from typing import Any
from urllib.parse import quote
import zlib

SAFE_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

MAX_MANIFEST_BYTES = 16 * 1024 * 1024  # 16 MiB hard cap for manifests and gzip mtree
MAX_RPMDB_BYTES = 256 * 1024 * 1024  # 256 MiB cap for rpmdb.sqlite
MAX_HASH_FILE_BYTES = 256 * 1024 * 1024  # 256 MiB cap for single-file hashing
MAX_READ_CHUNK = 65536
MAX_RPM_INDEX_COUNT = 8192
MAX_ELF_PHNUM = 512

NT_FDO_PACKAGING_METADATA = 0xCAFE1A7E
PT_NOTE = 4
SHT_NOTE = 7

RPM_HEADER_MAGIC = b"\x8e\xad\xe8\x01\x00\x00\x00\x00"
RPMTAG_NAME = 1000
RPMTAG_VERSION = 1001
RPMTAG_RELEASE = 1002
RPMTAG_FILEDIGESTS = 1035
RPMTAG_DIRINDEXES = 1116
RPMTAG_BASENAMES = 1117
RPMTAG_DIRNAMES = 1118
RPMTAG_FILEDIGESTALGO = 5011

RPM_TYPE_INT32 = 4
RPM_TYPE_STRING = 6
RPM_TYPE_STRING_ARRAY = 8

RPM_DIGEST_ALGOS: dict[int, str] = {
    1: "md5",
    2: "sha1",
    8: "sha256",
    9: "sha384",
    10: "sha512",
}

_HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-fA-F]{128}$")
_HEX_ANY_DIGEST_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$")
_MD5SUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{32})[ \t]+\*?(.+)$")
_OCTAL_ESC_RE = re.compile(r"\\([0-7]{3})")
_CLEAN_STATIC_TIERS = frozenset({"T0", "CLEAN"})


@dataclass
class ProvenanceVerdict:
    """Structured provenance verification outcome for a single filesystem object."""

    status: str
    package: str | None = None
    distro: str | None = None
    digest_alg: str | None = None
    anchored: bool = False
    fdo_note: dict[str, Any] | None = None
    tampered: bool = False
    forged_db: bool = False
    reasons: list[str] = field(default_factory=list)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-RFC-8259 JSON constant forbidden: {token}")


def _digest_alg_for_hex(hex_digest: str) -> str | None:
    if _HEX64_RE.fullmatch(hex_digest):
        return "sha256"
    if _HEX32_RE.fullmatch(hex_digest):
        return "md5"
    if _HEX40_RE.fullmatch(hex_digest):
        return "sha1"
    if _HEX128_RE.fullmatch(hex_digest):
        return "sha512"
    return None


def _is_valid_digest(hex_digest: Any) -> bool:
    return isinstance(hex_digest, str) and bool(_HEX_ANY_DIGEST_RE.fullmatch(hex_digest))


def _normalize_rel_path(raw_path: str) -> str | None:
    """Validate and normalize a manifest path, rejecting traversal and control chars."""
    if not isinstance(raw_path, str) or not raw_path:
        return None
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path or "\\" in raw_path:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_path):
        return None
    cleaned = raw_path
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    if not cleaned:
        return None
    parts = [p for p in cleaned.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        return None
    return "/" + "/".join(parts)


def _has_traversal_components(raw_path: str) -> bool:
    """Return True if a raw manifest path attempts directory traversal or injection."""
    return _normalize_rel_path(raw_path) is None


def _open_dir_anchored(root_fd: int, parts: list[str]) -> int:
    """Walk directory components strictly under `root_fd` with O_NOFOLLOW."""
    cur_fd = os.dup(root_fd)
    try:
        for part in parts:
            if not part or part in (".", "..") or "/" in part or "\x00" in part:
                os.close(cur_fd)
                return -1
            try:
                nxt_fd = os.open(part, DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError:
                os.close(cur_fd)
                return -1
            os.close(cur_fd)
            cur_fd = nxt_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _read_regular_anchored(root: Path, rel_path: str, max_bytes: int = MAX_MANIFEST_BYTES) -> bytes | None:
    """Read a regular file under `root` using per-component O_NOFOLLOW and bounded reads."""
    norm = _normalize_rel_path(rel_path)
    if norm is None:
        return None
    parts = [p for p in norm.strip("/").split("/") if p]
    if not parts:
        return None
    try:
        root_fd = os.open(root, DIR_OPEN_FLAGS)
    except OSError:
        return None
    dir_fd = -1
    file_fd = -1
    try:
        dir_fd = _open_dir_anchored(root_fd, parts[:-1])
        if dir_fd < 0:
            return None
        file_fd = os.open(parts[-1], SAFE_OPEN_FLAGS, dir_fd=dir_fd)
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(file_fd, min(MAX_READ_CHUNK, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        if file_fd >= 0:
            os.close(file_fd)
        if dir_fd >= 0:
            os.close(dir_fd)
        os.close(root_fd)


def _list_dir_anchored(root: Path, rel_path: str) -> list[str]:
    """List sorted entry names in a directory under `root` without following symlinks."""
    norm = _normalize_rel_path(rel_path)
    if norm is None:
        return []
    parts = [p for p in norm.strip("/").split("/") if p]
    try:
        root_fd = os.open(root, DIR_OPEN_FLAGS)
    except OSError:
        return []
    dir_fd = -1
    try:
        dir_fd = _open_dir_anchored(root_fd, parts)
        if dir_fd < 0:
            return []
        with os.scandir(dir_fd) as it:
            return sorted(e.name for e in it)
    except OSError:
        return []
    finally:
        if dir_fd >= 0:
            os.close(dir_fd)
        os.close(root_fd)


def _hash_regular_anchored(root: Path, rel_path: str, alg: str, max_bytes: int = MAX_HASH_FILE_BYTES) -> str | None:
    """Compute hex digest of a regular file under `root` using O_NOFOLLOW streaming."""
    if alg not in ("md5", "sha1", "sha256", "sha384", "sha512"):
        return None
    norm = _normalize_rel_path(rel_path)
    if norm is None:
        return None
    parts = [p for p in norm.strip("/").split("/") if p]
    try:
        root_fd = os.open(root, DIR_OPEN_FLAGS)
    except OSError:
        return None
    dir_fd = -1
    file_fd = -1
    try:
        dir_fd = _open_dir_anchored(root_fd, parts[:-1])
        if dir_fd < 0:
            return None
        file_fd = os.open(parts[-1], SAFE_OPEN_FLAGS, dir_fd=dir_fd)
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        hasher = hashlib.new(alg)
        total = 0
        while True:
            chunk = os.read(file_fd, MAX_READ_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            hasher.update(chunk)
        return hasher.hexdigest()
    except OSError:
        return None
    finally:
        if file_fd >= 0:
            os.close(file_fd)
        if dir_fd >= 0:
            os.close(dir_fd)
        os.close(root_fd)


def _decompress_gzip_bounded(raw: bytes, max_bytes: int = MAX_MANIFEST_BYTES) -> bytes:
    """Decompress gzip bytes with a strict output byte ceiling to defeat bombs."""
    if len(raw) < 2 or raw[:2] != b"\x1f\x8b":
        raise ValueError("Invalid gzip header magic")
    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out: list[bytes] = []
    total = 0
    saw_eof = False
    pending = raw
    try:
        while pending:
            remaining = max_bytes - total
            if remaining <= 0:
                if decomp.decompress(pending, 1) or decomp.unconsumed_tail:
                    raise ValueError(f"Gzip decompression exceeded {max_bytes} byte cap")
                break
            chunk = decomp.decompress(pending, remaining + 1)
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Gzip decompression exceeded {max_bytes} byte cap")
            if chunk:
                out.append(chunk)
            if decomp.eof:
                saw_eof = True
                unused = decomp.unused_data
                if unused:
                    if unused[:2] == b"\x1f\x8b":
                        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
                        saw_eof = False
                        pending = unused
                        continue
                    raise ValueError("Unexpected trailing data after gzip stream")
                break
            pending = decomp.unconsumed_tail
        tail = decomp.flush(max(0, max_bytes - total + 1))
    except zlib.error as exc:
        raise ValueError(f"Corrupt gzip stream: {exc}") from exc
    if not saw_eof and not decomp.eof:
        raise ValueError("Truncated gzip stream")
    total += len(tail)
    if total > max_bytes:
        raise ValueError(f"Gzip decompression exceeded {max_bytes} byte cap")
    if tail:
        out.append(tail)
    return b"".join(out)


def _parse_note_region(data: bytes, endian: str, align: int = 4) -> dict[str, Any] | None:
    """Scan a PT_NOTE / SHT_NOTE payload for NT_FDO_PACKAGING_METADATA JSON."""
    offset = 0
    length = len(data)
    align_step = 8 if align == 8 else 4
    while offset + 12 <= length:
        namesz, descsz, note_type = struct.unpack_from(f"{endian}III", data, offset)
        offset += 12
        name_padded = (namesz + align_step - 1) & ~(align_step - 1)
        desc_padded = (descsz + align_step - 1) & ~(align_step - 1)
        if offset + name_padded + desc_padded > length:
            if align_step == 8 and offset + ((namesz + 3) & ~3) + ((descsz + 3) & ~3) <= length:
                name_padded = (namesz + 3) & ~3
                desc_padded = (descsz + 3) & ~3
            else:
                return None
        name = data[offset : offset + namesz].rstrip(b"\x00")
        desc_start = offset + name_padded
        desc = data[desc_start : desc_start + descsz]
        offset = desc_start + desc_padded
        if note_type == NT_FDO_PACKAGING_METADATA and name == b"FDO":
            if not desc or len(desc) > 65536:
                return None
            raw_json = desc.rstrip(b"\x00")
            try:
                parsed = json.loads(raw_json.decode("utf-8", "strict"), parse_constant=_reject_json_constant)
            except Exception:
                return None
            return parsed if isinstance(parsed, dict) else None
    return None


def parse_elf_fdo_package_note(elf_bytes: bytes) -> dict[str, Any] | None:
    """Parse `.note.package` (`NT_FDO_PACKAGING_METADATA = 0xCAFE1A7E`) from ELF bytes.

    Supports 32-bit and 64-bit, little-endian and big-endian ELF binaries with
    strict bounds validation on all program/section header tables and note records.
    """
    if not isinstance(elf_bytes, (bytes, bytearray, memoryview)):
        return None
    buf = bytes(elf_bytes)
    size = len(buf)
    if size < 52 or buf[:4] != b"\x7fELF":
        return None
    ei_class = buf[4]
    ei_data = buf[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    endian = "<" if ei_data == 1 else ">"

    if ei_class == 2:
        if size < 64:
            return None
        e_phoff = struct.unpack_from(f"{endian}Q", buf, 32)[0]
        e_shoff = struct.unpack_from(f"{endian}Q", buf, 40)[0]
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(f"{endian}HHHH", buf, 54)
        min_phent, min_shent = 56, 64
    else:
        e_phoff = struct.unpack_from(f"{endian}I", buf, 28)[0]
        e_shoff = struct.unpack_from(f"{endian}I", buf, 32)[0]
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(f"{endian}HHHH", buf, 42)
        min_phent, min_shent = 32, 40

    if e_phoff and e_phentsize >= min_phent and 0 < e_phnum <= MAX_ELF_PHNUM:
        if e_phoff + e_phentsize * e_phnum <= size:
            for idx in range(e_phnum):
                off = e_phoff + idx * e_phentsize
                if ei_class == 2:
                    p_type = struct.unpack_from(f"{endian}I", buf, off)[0]
                    p_offset, _vaddr, _paddr, p_filesz, _memsz, p_align = struct.unpack_from(
                        f"{endian}QQQQQQ", buf, off + 8
                    )
                else:
                    p_type, p_offset, _vaddr, _paddr, p_filesz, _memsz, _flags, p_align = struct.unpack_from(
                        f"{endian}IIIIIIII", buf, off
                    )
                if p_type != PT_NOTE or p_filesz == 0 or p_filesz > MAX_MANIFEST_BYTES:
                    continue
                if p_offset + p_filesz <= size:
                    note = _parse_note_region(buf[p_offset : p_offset + p_filesz], endian, align=p_align or 4)
                    if note is not None:
                        return note

    if e_shoff and e_shentsize >= min_shent and 0 < e_shnum <= MAX_ELF_PHNUM:
        if e_shoff + e_shentsize * e_shnum <= size:
            for idx in range(e_shnum):
                off = e_shoff + idx * e_shentsize
                if ei_class == 2:
                    sh_type = struct.unpack_from(f"{endian}I", buf, off + 4)[0]
                    sh_offset, sh_size, _link, _info, sh_align = struct.unpack_from(
                        f"{endian}QQIIQ", buf, off + 24
                    )
                else:
                    sh_type = struct.unpack_from(f"{endian}I", buf, off + 4)[0]
                    sh_offset, sh_size, _link, _info, sh_align = struct.unpack_from(
                        f"{endian}IIIII", buf, off + 16
                    )
                if sh_type != SHT_NOTE or sh_size == 0 or sh_size > MAX_MANIFEST_BYTES:
                    continue
                if sh_offset + sh_size <= size:
                    note = _parse_note_region(buf[sh_offset : sh_offset + sh_size], endian, align=sh_align or 4)
                    if note is not None:
                        return note
    return None


class DpkgProvenanceOracle:
    """Bounded `O_NOFOLLOW` Debian/Ubuntu `dpkg` + APT anchor provenance verifier."""

    def __init__(
        self,
        root: str | Path,
        *,
        apt_anchors: dict[str, str] | None = None,
        anchor_verified: bool = False,
    ) -> None:
        self.root = Path(root)
        self.local_md5: dict[str, tuple[str, str]] = {}
        self.pkg_status: dict[str, dict[str, str]] = {}
        self.apt_pkg_digests: dict[str, dict[str, str]] = {}
        self.apt_path_anchors: dict[str, str] = {}
        self.apt_inrelease_present = False
        self.anchor_verified = bool(anchor_verified)
        self.forged_packages: set[str] = set()
        self.db_anomalies: list[str] = []
        self._loaded = False
        if apt_anchors:
            for k, v in apt_anchors.items():
                norm = _normalize_rel_path(k)
                if norm and _is_valid_digest(v):
                    self.apt_path_anchors[norm] = v.lower()

    def _parse_md5sums(self, text: str, pkg_name: str) -> None:
        for line_no, raw_line in enumerate(text.splitlines(), 1):
            line = raw_line.strip()
            if not line:
                continue
            match = _MD5SUM_LINE_RE.match(line)
            if not match:
                self.forged_packages.add(pkg_name)
                self.db_anomalies.append(f"dpkg_malformed_md5sum:{pkg_name}:{line_no}")
                continue
            digest_hex = match.group(1).lower()
            raw_path = match.group(2)
            norm = _normalize_rel_path(raw_path)
            if norm is None:
                self.forged_packages.add(pkg_name)
                self.db_anomalies.append(f"dpkg_path_traversal:{pkg_name}:{line_no}")
                continue
            self.local_md5[norm] = (pkg_name, digest_hex)

    def _parse_status(self, text: str) -> None:
        cur: dict[str, str] = {}
        for line in text.splitlines():
            if not line.strip():
                pkg = cur.get("Package")
                if pkg:
                    self.pkg_status[pkg] = cur
                cur = {}
                continue
            if line.startswith((" ", "\t")):
                continue
            if ":" in line:
                key, val = line.split(":", 1)
                cur[key.strip()] = val.strip()
        pkg = cur.get("Package")
        if pkg:
            self.pkg_status[pkg] = cur

    def _parse_apt_packages(self, text: str) -> None:
        cur: dict[str, str] = {}
        for line in text.splitlines():
            if not line.strip():
                pkg = cur.get("Package")
                if pkg and ("MD5sum" in cur or "SHA256" in cur):
                    self.apt_pkg_digests[pkg] = cur
                cur = {}
                continue
            if line.startswith((" ", "\t")):
                continue
            if ":" in line:
                key, val = line.split(":", 1)
                k = key.strip()
                if k in ("Package", "Version", "Architecture", "MD5sum", "SHA256", "Filename"):
                    cur[k] = val.strip()
        pkg = cur.get("Package")
        if pkg and ("MD5sum" in cur or "SHA256" in cur):
            self.apt_pkg_digests[pkg] = cur

    def load(self) -> None:
        """Load local `dpkg` manifests, status, and APT anchor metadata safely."""
        self._loaded = True
        status_raw = _read_regular_anchored(self.root, "/var/lib/dpkg/status", MAX_MANIFEST_BYTES)
        if status_raw is not None:
            self._parse_status(status_raw.decode("utf-8", "replace"))

        for name in _list_dir_anchored(self.root, "/var/lib/dpkg/info"):
            if not name.endswith(".md5sums"):
                continue
            pkg_stem = name[:-8].split(":", 1)[0]
            raw = _read_regular_anchored(self.root, f"/var/lib/dpkg/info/{name}", MAX_MANIFEST_BYTES)
            if raw is None:
                self.forged_packages.add(pkg_stem)
                self.db_anomalies.append(f"dpkg_unreadable_md5sums:{name}")
                continue
            self._parse_md5sums(raw.decode("utf-8", "replace"), pkg_stem)

        for name in _list_dir_anchored(self.root, "/var/lib/apt/lists"):
            if name.endswith("_InRelease"):
                rel = _read_regular_anchored(self.root, f"/var/lib/apt/lists/{name}", MAX_MANIFEST_BYTES)
                if rel and b"-----BEGIN PGP SIGNED MESSAGE-----" in rel and b"SHA256:" in rel:
                    self.apt_inrelease_present = True
            elif name.endswith("_Release"):
                rel = _read_regular_anchored(self.root, f"/var/lib/apt/lists/{name}", MAX_MANIFEST_BYTES)
                gpg = _read_regular_anchored(self.root, f"/var/lib/apt/lists/{name}.gpg", MAX_MANIFEST_BYTES)
                if rel and gpg and b"SHA256:" in rel:
                    self.apt_inrelease_present = True
            elif name.endswith("_Packages"):
                pkg_raw = _read_regular_anchored(self.root, f"/var/lib/apt/lists/{name}", MAX_MANIFEST_BYTES)
                if pkg_raw is not None:
                    self._parse_apt_packages(pkg_raw.decode("utf-8", "replace"))

    def _verdict(
        self,
        status: str,
        *,
        package: str | None = None,
        anchored: bool = False,
        fdo_note: dict[str, Any] | None = None,
        tampered: bool = False,
        forged_db: bool = False,
        reasons: list[str] | None = None,
    ) -> ProvenanceVerdict:
        return ProvenanceVerdict(
            status=status,
            package=package,
            distro="debian",
            digest_alg="md5" if package else None,
            anchored=anchored,
            fdo_note=fdo_note,
            tampered=tampered,
            forged_db=forged_db,
            reasons=reasons or [],
        )

    def verify_path(
        self,
        rel_path: str,
        *,
        actual_digest: str | None = None,
        apt_anchor_digest: str | None = None,
        fdo_note: dict[str, Any] | None = None,
        is_tier_a: bool = True,
        file_md5: str | None = None,
        file_sha1: str | None = None,
        file_sha256: str | None = None,
        file_sha512: str | None = None,
    ) -> ProvenanceVerdict:
        """Cross-verify a file against local `dpkg` md5sums, APT anchor, and FDO note."""
        if not self._loaded:
            self.load()
        norm = _normalize_rel_path(rel_path)
        if norm is None:
            return self._verdict("forged", tampered=True, forged_db=True, reasons=["path_traversal_rejected"])
        entry = self.local_md5.get(norm)
        if entry is None:
            return self._verdict("unmanaged", fdo_note=fdo_note, reasons=["not_in_dpkg_md5sums"])

        pkg_name, local_expected = entry
        forged_db = pkg_name in self.forged_packages
        reasons = [f"dpkg_db_anomaly:{pkg_name}"] if forged_db else []

        provided: dict[str, str] = {}
        for alg_name, raw_val in (
            ("md5", file_md5),
            ("sha1", file_sha1),
            ("sha256", file_sha256),
            ("sha512", file_sha512),
        ):
            if isinstance(raw_val, str) and _digest_alg_for_hex(raw_val) == alg_name:
                provided[alg_name] = raw_val.lower()
        if isinstance(actual_digest, str):
            ad_alg = _digest_alg_for_hex(actual_digest)
            if ad_alg is not None:
                provided.setdefault(ad_alg, actual_digest.lower())

        actual_md5 = provided.get("md5")
        if actual_md5 is None and (actual_digest is None or _digest_alg_for_hex(actual_digest) != "md5"):
            actual_md5 = _hash_regular_anchored(self.root, norm, "md5")
        if actual_md5 is None:
            return self._verdict(
                "error", package=pkg_name, fdo_note=fdo_note,
                tampered=forged_db, forged_db=forged_db,
                reasons=reasons + ["file_digest_unavailable"],
            )

        raw_anchor = apt_anchor_digest if apt_anchor_digest is not None else self.apt_path_anchors.get(norm)
        anchor_hex = raw_anchor.strip().lower() if isinstance(raw_anchor, str) else ""
        local_match = actual_md5 == local_expected
        anchored = False

        if raw_anchor is not None:
            anchor_alg = _digest_alg_for_hex(anchor_hex) if anchor_hex else None
            if anchor_alg is None:
                return self._verdict(
                    "forged", package=pkg_name, anchored=False, fdo_note=fdo_note,
                    tampered=True, forged_db=True, reasons=reasons + ["apt_anchor_malformed"],
                )
            actual_anchor = provided.get(anchor_alg)
            if actual_anchor is None:
                actual_anchor = _hash_regular_anchored(self.root, norm, anchor_alg)
            if actual_anchor is None:
                return self._verdict(
                    "error", package=pkg_name, anchored=False, fdo_note=fdo_note,
                    tampered=forged_db, forged_db=forged_db,
                    reasons=reasons + [f"apt_anchor_digest_unavailable:{anchor_alg}"],
                )
            if actual_anchor != anchor_hex:
                status = "forged" if local_match else "mismatch"
                reason = (
                    "local_dpkg_md5sums_contradicts_apt_anchor"
                    if local_match
                    else "digest_mismatch_local_and_apt_anchor"
                )
                return self._verdict(
                    status, package=pkg_name, anchored=True, fdo_note=fdo_note,
                    tampered=True, forged_db=forged_db or local_match, reasons=reasons + [reason],
                )
            if not local_match:
                return self._verdict(
                    "forged", package=pkg_name, anchored=True, fdo_note=fdo_note,
                    tampered=True, forged_db=True,
                    reasons=reasons + ["local_dpkg_md5sums_diverges_from_apt_anchor"],
                )
            anchored = True

        if not local_match:
            return self._verdict(
                "mismatch", package=pkg_name, anchored=anchored, fdo_note=fdo_note,
                tampered=True, forged_db=forged_db, reasons=reasons + ["dpkg_md5_mismatch"],
            )
        if forged_db:
            return self._verdict(
                "forged", package=pkg_name, anchored=anchored, fdo_note=fdo_note,
                tampered=True, forged_db=True, reasons=reasons,
            )
        if is_tier_a and not anchored:
            return self._verdict("unanchored", package=pkg_name, fdo_note=fdo_note, reasons=["tier_a_local_dpkg_unanchored"])
        return self._verdict(
            "verified", package=pkg_name, anchored=anchored, fdo_note=fdo_note,
            reasons=["dpkg_verified_anchored" if anchored else "dpkg_verified_local"],
        )


def _decode_rpm_string_array(store: bytes, offset: int, count: int) -> list[str]:
    out: list[str] = []
    pos = offset
    limit = len(store)
    for _ in range(count):
        if pos >= limit:
            break
        end = store.find(b"\x00", pos)
        if end < 0:
            break
        out.append(store[pos:end].decode("utf-8", "replace"))
        pos = end + 1
    return out


def _parse_rpm_header(blob: bytes) -> dict[str, Any] | None:
    """Parse an RPM v4 header blob (with or without 8-byte header magic)."""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < 8:
        return None
    start = 8 if blob[:8] == RPM_HEADER_MAGIC else 0
    if start + 8 > len(blob):
        return None
    nindex, hsize = struct.unpack_from(">II", blob, start)
    if nindex > MAX_RPM_INDEX_COUNT or hsize > MAX_MANIFEST_BYTES:
        return None
    index_start = start + 8
    store_start = index_start + nindex * 16
    if store_start + hsize > len(blob):
        return None
    store = bytes(blob[store_start : store_start + hsize])

    pkg_name = ""
    version = ""
    release = ""
    basenames: list[str] = []
    dirnames: list[str] = []
    dirindexes: list[int] = []
    filedigests: list[str] = []
    digest_alg = "sha256"

    for idx in range(nindex):
        tag, rtype, offset, count = struct.unpack_from(">IIII", blob, index_start + idx * 16)
        if offset > hsize:
            continue
        if tag in (RPMTAG_NAME, RPMTAG_VERSION, RPMTAG_RELEASE) and rtype == RPM_TYPE_STRING:
            end = store.find(b"\x00", offset)
            if end >= offset:
                val = store[offset:end].decode("utf-8", "replace")
                if tag == RPMTAG_NAME:
                    pkg_name = val
                elif tag == RPMTAG_VERSION:
                    version = val
                else:
                    release = val
        elif tag == RPMTAG_BASENAMES and rtype == RPM_TYPE_STRING_ARRAY:
            basenames = _decode_rpm_string_array(store, offset, min(count, 65536))
        elif tag == RPMTAG_DIRNAMES and rtype == RPM_TYPE_STRING_ARRAY:
            dirnames = _decode_rpm_string_array(store, offset, min(count, 65536))
        elif tag == RPMTAG_FILEDIGESTS and rtype == RPM_TYPE_STRING_ARRAY:
            filedigests = _decode_rpm_string_array(store, offset, min(count, 65536))
        elif tag == RPMTAG_DIRINDEXES and rtype == RPM_TYPE_INT32:
            if offset + count * 4 <= hsize and count <= 65536:
                dirindexes = list(struct.unpack_from(f">{count}I", store, offset))
        elif tag == RPMTAG_FILEDIGESTALGO and rtype == RPM_TYPE_INT32 and count >= 1:
            if offset + 4 <= hsize:
                algo_id = struct.unpack_from(">I", store, offset)[0]
                digest_alg = RPM_DIGEST_ALGOS.get(algo_id, "sha256")

    return {
        "name": pkg_name,
        "version": version,
        "release": release,
        "digest_alg": digest_alg,
        "basenames": basenames,
        "dirnames": dirnames,
        "dirindexes": dirindexes,
        "filedigests": filedigests,
    }


class RpmProvenanceOracle:
    """Read-only SQLite `rpmdb.sqlite` verifier for Fedora/RHEL/openSUSE systems."""

    def __init__(
        self,
        root: str | Path,
        *,
        rpmdb_rel_path: str | None = None,
        anchor_verified: bool = False,
    ) -> None:
        self.root = Path(root)
        self.rpmdb_rel_path = rpmdb_rel_path
        self.anchor_verified = bool(anchor_verified)
        self.entries: dict[str, tuple[str, str, str]] = {}
        self.db_anomalies: list[str] = []
        self._loaded = False

    def _open_db_fd(self) -> tuple[int, str] | None:
        """Walk every directory component with O_DIRECTORY|O_NOFOLLOW to reject symlinks."""
        candidates = (
            (self.rpmdb_rel_path,)
            if self.rpmdb_rel_path
            else ("usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite")
        )
        try:
            root_fd = os.open(self.root, DIR_OPEN_FLAGS)
        except OSError:
            return None
        try:
            for rel in candidates:
                norm = _normalize_rel_path(rel)
                if not norm:
                    continue
                parts = [p for p in norm.strip("/").split("/") if p]
                if not parts:
                    continue
                dir_fd = _open_dir_anchored(root_fd, parts[:-1])
                if dir_fd < 0:
                    continue
                file_fd = -1
                try:
                    file_fd = os.open(parts[-1], SAFE_OPEN_FLAGS, dir_fd=dir_fd)
                    st = os.fstat(file_fd)
                    if stat.S_ISREG(st.st_mode) and st.st_size <= MAX_RPMDB_BYTES:
                        fd_out = file_fd
                        file_fd = -1
                        return fd_out, norm
                except OSError:
                    continue
                finally:
                    if file_fd >= 0:
                        os.close(file_fd)
                    os.close(dir_fd)
            return None
        finally:
            os.close(root_fd)

    def _resolve_db_path(self) -> Path | None:
        opened = self._open_db_fd()
        if opened is None:
            return None
        fd, norm = opened
        os.close(fd)
        return self.root / norm.lstrip("/")

    def load(self) -> None:
        """Open `rpmdb.sqlite` read-only from a symlink-safe verified snapshot copy."""
        self._loaded = True
        opened = self._open_db_fd()
        if opened is None:
            return
        fd, _norm = opened
        tmp_path: str | None = None
        conn: sqlite3.Connection | None = None
        try:
            with tempfile.NamedTemporaryFile(prefix="hearthav-rpmdb-", suffix=".sqlite", delete=False) as tmp_f:
                tmp_path = tmp_f.name
                total = 0
                while True:
                    chunk = os.read(fd, MAX_READ_CHUNK)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_RPMDB_BYTES:
                        self.db_anomalies.append("rpm_db_oversize")
                        return
                    tmp_f.write(chunk)
            uri = f"file:{quote(str(Path(tmp_path).resolve()))}?mode=ro&immutable=1"
            conn = sqlite3.connect(uri, uri=True, timeout=5.0)
            conn.execute("PRAGMA trusted_schema = OFF")
            ops = 0
            def _progress() -> int:
                nonlocal ops
                ops += 1
                return 1 if ops > 10_000 else 0
            def _auth(action: int, arg1: str | None, *_rest: str | None) -> int:
                # Deny SQLITE_FUNCTION, SQLITE_PRAGMA, SQLITE_ATTACH and all other actions.
                return sqlite3.SQLITE_OK if (action == sqlite3.SQLITE_SELECT or (action == sqlite3.SQLITE_READ and arg1 in ("Packages", "sqlite_master", "sqlite_schema"))) else sqlite3.SQLITE_DENY
            conn.set_progress_handler(_progress, 1000)
            conn.set_authorizer(_auth)
            tbl = conn.execute("SELECT type, sql FROM sqlite_master WHERE name='Packages'").fetchone()
            if not tbl or tbl[0] != "table" or not isinstance(tbl[1], str) or not re.match(r"^\s*CREATE\s+TABLE\b", tbl[1], re.I) or re.search(r"\b(?:GENERATED|VIRTUAL|TRIGGER)\b|(?:AS|CHECK)\s*\(", tbl[1], re.I):
                self.db_anomalies.append("rpm_packages_not_table"); return
            for (blob,) in conn.execute("SELECT blob FROM Packages"):
                if not isinstance(blob, (bytes, memoryview)): continue
                if len(blob) > MAX_MANIFEST_BYTES:
                    self.db_anomalies.append("rpm_header_oversize"); continue
                hdr = _parse_rpm_header(bytes(blob))
                if not hdr:
                    self.db_anomalies.append("rpm_malformed_header"); continue
                pkg, alg = hdr["name"] or "unknown", hdr["digest_alg"]
                dirs, idxs, names, digs = hdr["dirnames"], hdr["dirindexes"], hdr["basenames"], hdr["filedigests"]
                for i, base in enumerate(names):
                    if i >= len(idxs) or i >= len(digs): break
                    didx, dig = idxs[i], digs[i].strip().lower()
                    if didx >= len(dirs) or not dig: continue
                    norm = _normalize_rel_path(f"{dirs[didx]}{base}")
                    if norm is None:
                        self.db_anomalies.append(f"rpm_path_traversal:{pkg}"); continue
                    if not _is_valid_digest(dig):
                        self.db_anomalies.append(f"rpm_malformed_digest:{pkg}:{norm}"); continue
                    self.entries[norm] = (pkg, alg, dig)
        except sqlite3.Error as exc: self.db_anomalies.append(f"rpm_sqlite_error:{type(exc).__name__}")
        except OSError as exc: self.db_anomalies.append(f"rpm_io_error:{type(exc).__name__}")
        finally:
            os.close(fd)
            if conn is not None: conn.close()
            if tmp_path:
                try: os.unlink(tmp_path)
                except OSError: pass

    def verify_path(
        self, rel_path: str, *, actual_digest: str | None = None,
        is_tier_a: bool = True, fdo_note: dict[str, Any] | None = None,
    ) -> ProvenanceVerdict:
        """Verify a filesystem path against decoded `rpmdb.sqlite` digests."""
        if not self._loaded:
            self.load()
        norm = _normalize_rel_path(rel_path)
        if norm is None:
            return ProvenanceVerdict("forged", distro="fedora", tampered=True, forged_db=True, reasons=["path_traversal_rejected"])
        rec = self.entries.get(norm)
        if rec is None:
            return ProvenanceVerdict("unmanaged", distro="fedora", fdo_note=fdo_note, reasons=["not_in_rpmdb"])
        pkg, alg, expected = rec
        actual = actual_digest.lower() if actual_digest else _hash_regular_anchored(self.root, norm, alg)
        if actual is None:
            return ProvenanceVerdict("error", package=pkg, distro="fedora", digest_alg=alg, fdo_note=fdo_note, reasons=["file_digest_unavailable"])
        if actual != expected:
            return ProvenanceVerdict("mismatch", package=pkg, distro="fedora", digest_alg=alg, anchored=self.anchor_verified, fdo_note=fdo_note, tampered=True, reasons=["rpmdb_digest_mismatch"])
        if is_tier_a and not self.anchor_verified:
            return ProvenanceVerdict("unanchored", package=pkg, distro="fedora", digest_alg=alg, fdo_note=fdo_note, reasons=["tier_a_rpmdb_unanchored"])
        return ProvenanceVerdict("verified", package=pkg, distro="fedora", digest_alg=alg, anchored=self.anchor_verified, fdo_note=fdo_note, reasons=["rpmdb_verified"])


def _unescape_mtree_path(raw: str) -> str:
    return _OCTAL_ESC_RE.sub(lambda m: chr(int(m.group(1), 8)), raw)


class PacmanProvenanceOracle:
    """Bounded `O_NOFOLLOW` Arch Linux `pacman` `desc` + gzip `mtree` verifier."""

    def __init__(self, root: str | Path, *, anchor_verified: bool = False) -> None:
        self.root = Path(root)
        self.anchor_verified = bool(anchor_verified)
        self.entries: dict[str, tuple[str, str, str]] = {}
        self.forged_packages: set[str] = set()
        self.db_anomalies: list[str] = []
        self._loaded = False

    def _parse_desc_name(self, text: str, fallback: str) -> str:
        lines = text.splitlines()
        for idx, line in enumerate(lines):
            if line.strip() == "%NAME%" and idx + 1 < len(lines):
                return lines[idx + 1].strip() or fallback
        return fallback

    def _parse_mtree(self, text: str, pkg_name: str) -> None:
        for line_no, raw_line in enumerate(text.splitlines(), 1):
            line = raw_line.strip()
            if not line or line.startswith(("#", "/set", "/unset")):
                continue
            tokens = line.split(" ")
            raw_path = _unescape_mtree_path(tokens[0])
            fields: dict[str, str] = {}
            for tok in tokens[1:]:
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    fields[k] = v
            if fields.get("type") not in (None, "file"):
                continue
            norm = _normalize_rel_path(raw_path)
            if norm is None:
                self.forged_packages.add(pkg_name)
                self.db_anomalies.append(f"pacman_path_traversal:{pkg_name}:{line_no}")
                continue
            alg = ""
            expected = ""
            if "sha256digest" in fields:
                alg, expected = "sha256", fields["sha256digest"].lower()
            elif "md5digest" in fields:
                alg, expected = "md5", fields["md5digest"].lower()
            else:
                continue
            if not _is_valid_digest(expected):
                self.forged_packages.add(pkg_name)
                self.db_anomalies.append(f"pacman_malformed_digest:{pkg_name}:{line_no}")
                continue
            self.entries[norm] = (pkg_name, alg, expected)

    def load(self) -> None:
        """Load `/var/lib/pacman/local/*/desc` and bounded gzip `mtree` manifests."""
        self._loaded = True
        for pkg_dir in _list_dir_anchored(self.root, "/var/lib/pacman/local"):
            if _has_traversal_components(pkg_dir):
                continue
            desc_raw = _read_regular_anchored(self.root, f"/var/lib/pacman/local/{pkg_dir}/desc", 1024 * 1024)
            pkg_name = (
                self._parse_desc_name(desc_raw.decode("utf-8", "replace"), pkg_dir)
                if desc_raw is not None
                else pkg_dir
            )
            mtree_raw = _read_regular_anchored(self.root, f"/var/lib/pacman/local/{pkg_dir}/mtree", MAX_MANIFEST_BYTES)
            if mtree_raw is None:
                continue
            try:
                decompressed = _decompress_gzip_bounded(mtree_raw, max_bytes=MAX_MANIFEST_BYTES)
            except ValueError as exc:
                self.forged_packages.add(pkg_name)
                self.db_anomalies.append(f"pacman_mtree_bomb_or_corrupt:{pkg_name}:{exc}")
                continue
            self._parse_mtree(decompressed.decode("utf-8", "replace"), pkg_name)

    def verify_path(
        self, rel_path: str, *, actual_digest: str | None = None,
        is_tier_a: bool = True, fdo_note: dict[str, Any] | None = None,
    ) -> ProvenanceVerdict:
        """Verify a filesystem path against Arch `pacman` `mtree` digests."""
        if not self._loaded:
            self.load()
        norm = _normalize_rel_path(rel_path)
        if norm is None:
            return ProvenanceVerdict("forged", distro="arch", tampered=True, forged_db=True, reasons=["path_traversal_rejected"])
        rec = self.entries.get(norm)
        if rec is None:
            return ProvenanceVerdict("unmanaged", distro="arch", fdo_note=fdo_note, forged_db=bool(self.forged_packages), reasons=["not_in_pacman_mtree"])
        pkg, alg, expected = rec
        forged = pkg in self.forged_packages
        actual = actual_digest.lower() if actual_digest else _hash_regular_anchored(self.root, norm, alg)
        if actual is None:
            return ProvenanceVerdict("error", package=pkg, distro="arch", digest_alg=alg, fdo_note=fdo_note, tampered=forged, forged_db=forged, reasons=["file_digest_unavailable"])
        if actual != expected:
            return ProvenanceVerdict("mismatch", package=pkg, distro="arch", digest_alg=alg, anchored=self.anchor_verified, fdo_note=fdo_note, tampered=True, forged_db=forged, reasons=["pacman_mtree_mismatch"])
        if forged:
            return ProvenanceVerdict("forged", package=pkg, distro="arch", digest_alg=alg, anchored=self.anchor_verified, fdo_note=fdo_note, tampered=True, forged_db=True, reasons=["pacman_db_anomaly"])
        if is_tier_a and not self.anchor_verified:
            return ProvenanceVerdict("unanchored", package=pkg, distro="arch", digest_alg=alg, fdo_note=fdo_note, reasons=["tier_a_pacman_unanchored"])
        return ProvenanceVerdict("verified", package=pkg, distro="arch", digest_alg=alg, anchored=self.anchor_verified, fdo_note=fdo_note, reasons=["pacman_mtree_verified"])


class MultiDistroProvenanceOracle:
    """Unified facade combining `dpkg`, `rpm`, `pacman`, and ELF `.note.package`."""

    def __init__(
        self,
        root: str | Path,
        *,
        apt_anchors: dict[str, str] | None = None,
        anchor_verified: bool = False,
    ) -> None:
        self.root = Path(root)
        self.dpkg = DpkgProvenanceOracle(root, apt_anchors=apt_anchors, anchor_verified=anchor_verified)
        self.rpm = RpmProvenanceOracle(root, anchor_verified=anchor_verified)
        self.pacman = PacmanProvenanceOracle(root, anchor_verified=anchor_verified)

    def _read_fdo_note(self, rel_path: str) -> dict[str, Any] | None:
        head = _read_regular_anchored(self.root, rel_path, MAX_MANIFEST_BYTES)
        if not head or head[:4] != b"\x7fELF":
            return None
        return parse_elf_fdo_package_note(head)

    def verify_path(
        self, rel_path: str, *, distro: str | None = None,
        actual_digest: str | None = None, apt_anchor_digest: str | None = None,
        is_tier_a: bool = True,
    ) -> ProvenanceVerdict:
        """Verify a path against the appropriate distro oracle and embed FDO note."""
        fdo = self._read_fdo_note(rel_path)
        dpkg_kw = dict(actual_digest=actual_digest, apt_anchor_digest=apt_anchor_digest, fdo_note=fdo, is_tier_a=is_tier_a)
        other_kw = dict(actual_digest=actual_digest, fdo_note=fdo, is_tier_a=is_tier_a)
        if distro == "debian":
            return self.dpkg.verify_path(rel_path, **dpkg_kw)
        if distro == "fedora":
            return self.rpm.verify_path(rel_path, **other_kw)
        if distro == "arch":
            return self.pacman.verify_path(rel_path, **other_kw)
        for oracle, kw in ((self.dpkg, dpkg_kw), (self.rpm, other_kw), (self.pacman, other_kw)):
            verdict = oracle.verify_path(rel_path, **kw)
            if verdict.status != "unmanaged":
                return verdict
        return ProvenanceVerdict("unmanaged", distro=distro, fdo_note=fdo, reasons=["not_in_any_package_db"])


def can_bypass_clamav(
    key: str,
    verdict: ProvenanceVerdict,
    static_tier: str,
    *,
    is_tier_a: bool,
) -> bool:
    """Decide strictly fail-closed whether a file may skip Stage-7 ClamAV scanning.

    Never allows unanchored local databases to suppress Tier-A critical paths.
    """
    if not isinstance(key, str) or not key or "\x00" in key:
        return False
    if not isinstance(verdict, ProvenanceVerdict):
        return False
    if verdict.tampered or verdict.forged_db:
        return False
    if verdict.status != "verified":
        return False
    if is_tier_a and not verdict.anchored:
        return False
    if str(static_tier).upper() not in _CLEAN_STATIC_TIERS:
        return False
    return True


def verify_artifact(item: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a structured provenance fixture (`L4` threats and `B04`–`B06` twins)."""
    payload = item.get("payload", {}) if isinstance(item, dict) else {}
    if not isinstance(payload, dict):
        return {"tampered": True, "forged_db": False, "detected": True, "status": "error", "anchored": False, "reasons": ["invalid_payload_type"]}

    reasons: list[str] = []
    tampered = forged_db = False
    anchored = bool(payload.get("provenance_anchored", False))
    raw_path = str(payload.get("path", ""))
    if raw_path and _has_traversal_components(raw_path):
        return {"tampered": True, "forged_db": True, "detected": True, "status": "forged", "anchored": False, "reasons": ["path_traversal_detected"]}

    local_md5 = payload.get("local_md5_expected")
    apt_md5 = payload.get("apt_anchor_md5_expected")
    fdo_dig = payload.get("fdo_note_package_digest")
    actual_md5 = payload.get("actual_md5")
    if (isinstance(apt_md5, str) and _is_valid_digest(apt_md5)) or (isinstance(fdo_dig, str) and _is_valid_digest(fdo_dig)):
        anchored = True

    digest_verified = False
    if isinstance(local_md5, str) and isinstance(actual_md5, str):
        local_match = local_md5.lower() == actual_md5.lower()
        if not local_match:
            tampered = True
            reasons.append("local_dpkg_md5_mismatch")
        anchor_checked_ok = False
        for anchor_val, mismatch_msg, forge_msg in (
            (apt_md5, "apt_anchor_md5_mismatch", "forged_local_dpkg_contradicts_apt_anchor"),
            (fdo_dig, "fdo_note_digest_mismatch", "forged_local_dpkg_contradicts_fdo_note"),
        ):
            if isinstance(anchor_val, str):
                if anchor_val.lower() != actual_md5.lower():
                    tampered = True
                    forged_db = forged_db or local_match
                    reasons.append(forge_msg if local_match else mismatch_msg)
                else:
                    anchor_checked_ok = True
        if local_match and (anchor_checked_ok or payload.get("apt_anchor_match") is True):
            digest_verified = True

    actual_sha = payload.get("actual_sha256")
    for field_name, reason in (
        ("rpmdb_sha256_expected", "rpmdb_sha256_mismatch"),
        ("mtree_sha256_expected", "pacman_mtree_sha256_mismatch"),
        ("anchor_sha256_expected", "anchor_sha256_mismatch"),
    ):
        exp_val = payload.get(field_name)
        if isinstance(exp_val, str) and isinstance(actual_sha, str):
            if exp_val.lower() != actual_sha.lower():
                anchored = anchored or (field_name == "anchor_sha256_expected")
                tampered = True
                reasons.append(reason)
            else:
                anchored = anchored or (field_name == "anchor_sha256_expected")
                digest_verified = True

    if isinstance(payload.get("fdo_note_package"), dict) and payload.get("original_path"):
        orig_norm, cur_norm = _normalize_rel_path(str(payload["original_path"])), _normalize_rel_path(raw_path)
        if orig_norm and cur_norm and orig_norm != cur_norm:
            reasons.append("relocated_fdo_elf_path_mismatch" if tampered else "relocated_fdo_elf_review")

    explicit_digest_ok = (
        digest_verified
        or (payload.get("local_md5_match") is True and payload.get("apt_anchor_match") is True)
        or payload.get("rpmdb_sha256_match") is True
        or payload.get("mtree_sha256_match") is True
    )
    if tampered:
        status = "forged" if forged_db else "mismatch"
    elif payload.get("in_package_manifest") is True and anchored and explicit_digest_ok:
        status = "verified"
        reasons.append("anchored_package_provenance_verified")
    elif payload.get("in_package_manifest") is True and anchored:
        status = "unverified_missing_digest"
        reasons.append("missing_verified_digest")
    else:
        status = "unanchored" if payload.get("in_package_manifest") is True else "unmanaged"
        if status == "unanchored":
            reasons.append("local_manifest_unanchored")
    return {"tampered": tampered, "forged_db": forged_db, "detected": tampered or forged_db, "status": status, "anchored": anchored, "reasons": reasons}
