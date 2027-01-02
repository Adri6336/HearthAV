#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""HearthProbe Deep v1 — Cross-Engine Fusion, Provenance & Orchestrator.

Orchestrates zero-execution deep static inspection by fusing:
  - HearthProbe fast triage (`hearthprobe.scan_bytes`)
  - Stream A streaming scanner & rules (`hearthprobe_deep_stream`,
    `hearthprobe_deep_rules`), loaded lazily when available
  - Multi-distro read-only provenance (`dpkg` `.md5sums`, FDO `.note.package`
    ELF notes, `pacman` metadata, `rpm`/Flatpak hints) with merged-`/usr`
  - Cross-view live process linkage (`/proc/[0-9]*/exe`, `maps`, `cmdline`,
    `os.pidfd_open()` pinning, deleted/memfd/anon-RWX, optional HearthMem hint)
  - HearthShell specialists (`hearthshell_python_ast`, `hearthshell_powershell`,
    `hearthshell_pdg`, `hearthshell_binary_explain`) + semantic LOTL fallbacks
  - Monotone Subjective Logic `(b, d, u, a)` fusion, anytime-valid `e_deep`
    bridge (`PER_PLANE_LOG_CAP = 2.15`), opt-in `microvm_recommended`, and
    sanitized plain-English Zoom-0/1/2 reporting.

Pure Python 3.10+ stdlib at import time. Zero import cycles, zero untrusted
execution, zero automatic MicroVM detonation, and zero disk writes.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import inspect
import json
import math
import os
import re
import stat
import struct
import time
from pathlib import Path
from typing import Any

MAX_FULL_READ_BYTES = 32 * 1024 * 1024
CARVED_WINDOW_BYTES = 128 * 1024
MAX_CARVED_WINDOWS = 16
MAX_META_READ_BYTES = 4 * 1024 * 1024
MAX_MAPS_READ_BYTES = 1024 * 1024
PER_PLANE_LOG_CAP = 2.15
DEFAULT_BASE_RATE = 0.05
VERIFIED_BENIGN_EVIDENCE = 5.2
TAMPERED_MAL_EVIDENCE = 8.8

_SCRIPT_SUFFIXES = frozenset({".py", ".pyw", ".sh", ".bash", ".dash", ".zsh", ".pl", ".rb", ".ps1", ".psm1"})
_MERGED_USR_PREFIXES = ("/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/")
_NT_FDO_PACKAGING_METADATA = 0xCAFE1A7E
_PT_NOTE = 4
_SEV_MAP = {"CRITICAL": 8.6, "HIGH": 7.2, "MEDIUM": 4.2, "LOW": 1.5}
_FALLBACK_FORBIDDEN = (
    "appears safe", "safe to run", "safe to paste", "harmless",
    "no risk", "completely safe", "benign command", "all security checks passed", "verified safe",
)
_NATURE_LABELS = {
    "elf_bin": "Linux program file", "shared_lib": "shared app code file",
    "script": "text script file", "config_text": "settings or text file",
    "archive_comp": "packed archive file", "media_font": "picture or font file",
    "ml_artifact": "saved model file",
}
_EMPTY_PROV = {"status": "unowned", "package": "", "source": "none", "verified": False, "tampered": False, "benign_evidence": 0.0}
_EMPTY_LIVE = {"running": False, "pids": [], "pidfd_pinned": False, "unlinked": False, "memfd": False, "rwx_anon": False}

_DPKG_CACHE_KEY: tuple[str, int, int] | None = None
_DPKG_CACHE_MAP: dict[str, tuple[str, str]] = {}

_FB_ANSI_STR_RE = re.compile(r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[^\x07\x1b\x9c]{0,4096}(?:\x07|\x1b\\|\x9c)")
_FB_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?")
_FB_INVIS_RE = re.compile(r"[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
_FB_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_FB_COMB_RE = re.compile(r"[\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f]{3,}")

_PY_CONCAT_NORM_RE = re.compile(r"(['\"])\s*\+\s*\1")
_PY_SOCKET_RE = re.compile(r"\b(?:socket|SOCK_STREAM|connect|fileno)\b")
_PY_DUP2_RE = re.compile(r"(?:\bdup2\s*\(|['\"]dup2['\"])")
_PY_EXEC_RE = re.compile(r"(?:\b(?:subprocess\.(?:call|run|Popen|check_output)|os\.system|os\.exec\w*|pty\.spawn|posix_spawn)\b|\bsubprocess['\"]?\s*\)?\s*[.,\]]?\s*(?:['\"](?:Popen|call|run|check_output)['\"]|\.(?:Popen|call|run|check_output))|\bos\b.*['\"](?:system|popen|exec\w*)['\"])", re.DOTALL)
_PY_DYN_RE = re.compile(r"(?:\b(?:__import__|importlib\.import_module|exec|eval|compile)\s*\(|\[['\"]__import__['\"]\]|\bvars\s*\(\s*__builtins__\s*\))")
_PY_OBF_RE = re.compile(r"\b(?:base64|b64decode|zlib|decompress|codecs\.decode|rot_?13|fromhex|bytes\.fromhex|chr\()\b")
_PY_SH_HINT_RE = re.compile(r"(?:/bin/(?:ba|da|z)?sh|\bsh\s+-i\b|\bcurl\b|\bwget\b|/dev/tcp/|198\.51\.100\.|203\.0\.113\.|192\.0\.2\.)")
_PY_CTYPES_RE = re.compile(r"\bctypes\b.*\b(?:mprotect|mmap|memfd_create|syscall)\b", re.DOTALL)
_SH_DEVTCP_RE = re.compile(r"/dev/(?:tcp|udp)/[^\s'\";&|]+")
_SH_B64_PIPE_RE = re.compile(r"\b(?:base64|openssl\s+enc)\b[^\n|]{0,120}(?:-d|--decode|-base64)[^\n|]{0,80}\|\s*(?:sudo\s+)?(?:/bin/)?(?:ba|da|z|a)?sh\b", re.I)
_SH_DL_PIPE_RE = re.compile(r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:/bin/)?(?:ba|da|z|a)?(?:sh|python3?)\b", re.I)
_SH_MKFIFO_RE = re.compile(r"\bmkfifo\b[\s\S]{0,180}\b(?:nc|ncat|netcat|socat)\b[\s\S]{0,180}(?:/bin/(?:ba|da|z)?sh|\bsh\b)", re.I)
_SH_PY_INLINE_RE = re.compile(r"\bpython3?\s+-c\s+['\"](?=[^'\"]*socket)(?=[^'\"]*dup2)[^'\"]+['\"]", re.I)
_SH_EXFIL_RE = re.compile(r"(?:/etc/shadow|\.ssh/id_|/proc/self/environ)[\s\S]{0,160}\b(?:curl|wget|nc|ncat|socat)\b", re.I)
_PS_ENC_RE = re.compile(r"(?:^|\s)-(?:e|ec|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", re.I)
_PS_B64_IEX_RE = re.compile(r"FromBase64String[\s\S]{0,240}\b(?:IEX|Invoke-Expression)\b|\b(?:IEX|Invoke-Expression)\b[\s\S]{0,240}FromBase64String", re.I)
_PS_DL_IEX_RE = re.compile(r"\b(?:DownloadString|DownloadData|Net\.WebClient|Invoke-WebRequest|iwr|irm)\b[\s\S]{0,240}\b(?:IEX|Invoke-Expression)\b|\b(?:IEX|Invoke-Expression)\b[\s\S]{0,240}\b(?:DownloadString|DownloadData|Net\.WebClient|Invoke-WebRequest|iwr|irm)\b", re.I)


@dataclasses.dataclass
class DeepProbeResult:
    """Structured result emitted by `deep_probe_bytes` and `deep_probe_file`."""

    detected: bool
    tier: str
    score: float
    risk_score_100: float
    opinion: dict[str, Any]
    e_deep: float
    file_nature: str
    chameleon: bool
    coverage_ratio: float
    coverage_pct: float
    localized_offsets: list[int]
    peak_py_heap_mib: float
    early_exit: bool
    provenance: dict[str, Any]
    live_proc: dict[str, Any]
    specialists: list[str]
    findings: list[str]
    microvm_recommended: bool
    plain_english: str
    plain_english_zoom: dict[str, str]
    limits: list[str]
    source: str
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dict matching `CORPUS_CONTRACT.md`."""
        return dataclasses.asdict(self)


def _optional_import(name: str) -> Any | None:
    try:
        return __import__(name)
    except Exception:
        return None


def _call_with_supported_kwargs(fn: Any, *args: Any, **kwargs: Any) -> Any:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return fn(*args, **kwargs)
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
        return fn(*args, **kwargs)
    return fn(*args, **{k: v for k, v in kwargs.items() if k in sig.parameters})


def _sanitize_text(value: Any, *, max_len: int = 160) -> str:
    raw = str("" if value is None else value)
    for mod_name in ("hearthprobe_deep_rules", "hearthprobe_explain"):
        mod = _optional_import(mod_name)
        if mod is not None and hasattr(mod, "sanitize_display_text"):
            try:
                return str(mod.sanitize_display_text(raw, max_len=max_len))
            except Exception:
                pass
    out = _FB_COMB_RE.sub("", _FB_INVIS_RE.sub("", _FB_ANSI_CSI_RE.sub("", _FB_ANSI_STR_RE.sub("", raw))))
    out = _FB_CTRL_RE.sub(" ", out).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return " ".join(out.split())[:max_len]


@contextlib.contextmanager
def _open_regular_nofollow(path: Path):
    scan_files = _optional_import("scan_files")
    if scan_files is not None and hasattr(scan_files, "regular"):
        with scan_files.regular(path) as fd:
            yield fd
        return
    pflags = os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW
    node = os.open("/", pflags)
    try:
        for part in Path(os.path.abspath(path)).parts[1:]:
            nxt = os.open(part, pflags, dir_fd=node)
            os.close(node)
            node = nxt
        if not stat.S_ISREG(os.fstat(node).st_mode):
            raise ValueError("symbolic link or non-regular file")
        fd = os.open(f"/proc/self/fd/{node}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            yield fd
        finally:
            os.close(fd)
    finally:
        os.close(node)


def _read_fd_bounded(fd: int, max_bytes: int, offset: int = 0) -> bytes:
    chunks: list[bytes] = []
    pos, rem = offset, max(0, max_bytes)
    while rem > 0:
        chunk = os.pread(fd, min(rem, 1024 * 1024), pos)
        if not chunk:
            break
        chunks.append(chunk)
        pos += len(chunk)
        rem -= len(chunk)
    return b"".join(chunks)


def _safe_read_meta_text(path: Path, max_bytes: int = MAX_META_READ_BYTES) -> str:
    try:
        with _open_regular_nofollow(path) as fd:
            return _read_fd_bounded(fd, max_bytes, 0).decode("utf-8", errors="ignore")
    except (OSError, ValueError):
        return ""


def _prov_dict(status: str, pkg: str = "", source: str = "none", *, verified: bool = False, tampered: bool = False, ben: float = 0.0) -> dict[str, Any]:
    return {"status": status, "package": _sanitize_text(pkg, max_len=96), "source": source, "verified": verified, "tampered": tampered, "benign_evidence": ben}


def _merged_usr_aliases(path_str: str) -> tuple[str, ...]:
    norm = "/" + path_str.lstrip("/")
    aliases = [norm]
    if norm.startswith("/usr/") and norm[4:].startswith(_MERGED_USR_PREFIXES):
        aliases.append(norm[4:])
    elif norm.startswith(_MERGED_USR_PREFIXES):
        aliases.append("/usr" + norm)
    return tuple(dict.fromkeys(aliases))


def _load_dpkg_md5_index(info_dir: Path, *, use_cache: bool) -> dict[str, tuple[str, str]]:
    global _DPKG_CACHE_KEY, _DPKG_CACHE_MAP
    try:
        if not info_dir.is_dir():
            return {}
        st = info_dir.stat()
    except OSError:
        return {}
    key = (str(info_dir), st.st_mtime_ns, st.st_size)
    if use_cache and _DPKG_CACHE_KEY == key and _DPKG_CACHE_MAP:
        return _DPKG_CACHE_MAP
    index: dict[str, tuple[str, str]] = {}
    try:
        entries = list(info_dir.glob("*.md5sums"))[:8192]
    except OSError:
        return {}
    hex_chars = frozenset("0123456789abcdef")
    for entry in entries:
        pkg = entry.name[:-8].split(":", 1)[0]
        for line in _safe_read_meta_text(entry, max_bytes=2 * 1024 * 1024).splitlines():
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            digest, rel = parts[0].strip().lower(), parts[1].strip()
            if len(digest) == 32 and set(digest) <= hex_chars:
                for alias in _merged_usr_aliases(rel):
                    index.setdefault(alias, (pkg, digest))
    if use_cache:
        _DPKG_CACHE_KEY, _DPKG_CACHE_MAP = key, index
    return index


def _extract_fdo_package_note(data: bytes) -> dict[str, str] | None:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    ei_class, endian = data[4], ("<" if data[5] == 1 else (">" if data[5] == 2 else ""))
    if not endian or ei_class not in (1, 2):
        return None
    try:
        phoff_fmt, phoff_off, phent_off = ("Q", 32, 54) if ei_class == 2 else ("I", 28, 42)
        e_phoff = struct.unpack_from(f"{endian}{phoff_fmt}", data, phoff_off)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", data, phent_off)
        if e_phentsize < (56 if ei_class == 2 else 32) or e_phnum > 128:
            return None
        for i in range(e_phnum):
            base = e_phoff + i * e_phentsize
            if base + e_phentsize > len(data) or struct.unpack_from(f"{endian}I", data, base)[0] != _PT_NOTE:
                continue
            if ei_class == 2:
                p_offset, _, _, p_filesz = struct.unpack_from(f"{endian}QQQQ", data, base + 8)
            else:
                p_offset, _, _, p_filesz = struct.unpack_from(f"{endian}IIII", data, base + 4)
            pos, end = p_offset, min(len(data), p_offset + min(p_filesz, 65536))
            while pos + 12 <= end:
                nsz, dsz, ntype = struct.unpack_from(f"{endian}III", data, pos)
                pos += 12
                n_pad = pos + ((nsz + 3) & ~3)
                d_end = n_pad + dsz
                if d_end > end:
                    break
                if ntype == _NT_FDO_PACKAGING_METADATA and data[pos:pos + nsz].rstrip(b"\x00") == b"FDO":
                    meta = json.loads(data[n_pad:d_end].rstrip(b"\x00").decode("utf-8", errors="ignore"))
                    pkg = str(meta.get("name") or meta.get("package") or "") if isinstance(meta, dict) else ""
                    if pkg:
                        return {"package": _sanitize_text(pkg, max_len=96), "version": _sanitize_text(meta.get("version", ""), max_len=48)}
                pos = n_pad + ((dsz + 3) & ~3)
    except Exception:
        return None
    return None


def _hash_fd(fd: int) -> tuple[str | None, bytes]:
    h, head, pos = hashlib.md5(), bytearray(), 0
    try:
        while True:
            chunk = os.pread(fd, 65536, pos)
            if not chunk:
                break
            if len(head) < 262144:
                head.extend(chunk[: 262144 - len(head)])
            h.update(chunk)
            pos += len(chunk)
        return h.hexdigest(), bytes(head)
    except OSError:
        return None, b""


def _compute_input_digests(path: Path, data_or_fd: bytes | int | None) -> tuple[str | None, bytes]:
    if isinstance(data_or_fd, (bytes, bytearray)):
        buf = bytes(data_or_fd)
        return hashlib.md5(buf).hexdigest(), buf[:262144]
    if isinstance(data_or_fd, int):
        return _hash_fd(data_or_fd)
    try:
        with _open_regular_nofollow(path) as fd:
            return _hash_fd(fd)
    except (OSError, ValueError):
        return None, b""


def _candidate_pkg_paths(path: Path, root_dir: Path | None) -> list[str]:
    raw_str = os.path.abspath(str(path))
    real_str = os.path.realpath(raw_str)
    rbase = os.path.realpath(str(root_dir)).rstrip("/") if root_dir is not None else ""
    out: list[str] = []
    for s in (real_str, raw_str):
        if rbase and s.startswith(rbase + "/"):
            out.extend(_merged_usr_aliases(s[len(rbase):]))
        out.extend(_merged_usr_aliases(s))
    return list(dict.fromkeys(out))


def _check_pacman(candidates: list[str], digest: str | None, pacman_dir: Path) -> dict[str, Any] | None:
    targets = {c.lstrip("/") for c in candidates}
    try:
        pkg_dirs = list(pacman_dir.iterdir())[:2048]
    except OSError:
        return None
    for pdir in pkg_dirs:
        files_p = pdir / "files"
        if not files_p.is_file():
            continue
        if not any(ln.strip() in targets for ln in _safe_read_meta_text(files_p, 512 * 1024).splitlines()):
            continue
        mtree_p = pdir / "mtree"
        if digest and mtree_p.is_file():
            for ln in _safe_read_meta_text(mtree_p, 1024 * 1024).splitlines():
                if f"md5digest={digest}" in ln and any(t in ln for t in targets):
                    return _prov_dict("verified_os_package", pdir.name, "pacman", verified=True, ben=VERIFIED_BENIGN_EVIDENCE)
        return _prov_dict("owned_unverified", pdir.name, "pacman")
    return None


def verify_file_provenance(
    path: Path,
    data_or_fd: bytes | int | None = None,
    *,
    dpkg_info_dir: Path | None = None,
    root_dir: Path | None = None,
    pacman_local_dir: Path | None = None,
) -> dict[str, Any]:
    """Verify read-only OS package provenance without modifying state or following symlinks."""
    p = path if isinstance(path, Path) else Path(path)
    candidates = _candidate_pkg_paths(p, root_dir)
    info_dir = dpkg_info_dir if dpkg_info_dir is not None else Path("/var/lib/dpkg/info")
    dpkg_index = _load_dpkg_md5_index(info_dir, use_cache=(dpkg_info_dir is None))
    match = next((dpkg_index[c] for c in candidates if c in dpkg_index), None)

    digest: str | None = None
    head = b""
    if match is not None:
        pkg, expected_md5 = match
        digest, head = _compute_input_digests(p, data_or_fd)
        if digest is None:
            return _prov_dict("unreadable", pkg, "dpkg")
        if digest == expected_md5:
            return _prov_dict("verified_os_package", pkg, "dpkg", verified=True, ben=VERIFIED_BENIGN_EVIDENCE)
        return _prov_dict("tampered_os_package", pkg, "dpkg", tampered=True)

    pac_dir = pacman_local_dir if pacman_local_dir is not None else Path("/var/lib/pacman/local")
    if pac_dir.is_dir():
        if isinstance(data_or_fd, (bytes, bytearray)):
            digest, head = _compute_input_digests(p, data_or_fd)
        if (pac_res := _check_pacman(candidates, digest, pac_dir)) is not None:
            return pac_res

    if isinstance(data_or_fd, (bytes, bytearray)):
        head = bytes(data_or_fd[:262144])
    elif not head:
        _, head = _compute_input_digests(p, data_or_fd)
    if (fdo := _extract_fdo_package_note(head)) is not None:
        return _prov_dict("fdo_metadata_unverified", fdo["package"], "fdo_note")

    real_str = candidates[0] if candidates else str(p)
    if real_str.startswith("/app/") or "/flatpak/app/" in real_str:
        return _prov_dict("flatpak_path_unverified", "flatpak", "flatpak")
    if Path("/var/lib/rpm").is_dir() and real_str.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib")):
        return _prov_dict("rpm_host_unverified", "", "rpm")
    return dict(_EMPTY_PROV)


def _pin_pidfd(pid: int) -> bool:
    if not hasattr(os, "pidfd_open"):
        return False
    pfd: int | None = None
    try:
        pfd = os.pidfd_open(pid, 0)
        return True
    except OSError:
        return False
    finally:
        if pfd is not None:
            try:
                os.close(pfd)
            except OSError:
                pass


def _scan_maps(pid_dir: Path, target_ino: int, target_paths: set[str]) -> tuple[bool, bool, bool, bool]:
    try:
        with (pid_dir / "maps").open("rb") as fh:
            raw = fh.read(MAX_MAPS_READ_BYTES)
    except OSError:
        return False, False, False, False
    matched = unlinked = memfd = rwx_anon = False
    ino_tok = str(target_ino)
    deleted_targets = {f"{t} (deleted)" for t in target_paths}
    for line in raw.decode("utf-8", errors="ignore").splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        perms, ino, pname = parts[1], parts[4], (parts[5].strip() if len(parts) >= 6 else "")
        if "rwx" in perms and (not pname or pname.startswith("[")):
            rwx_anon = True
        clean = pname[:-10].strip() if pname.endswith(" (deleted)") else pname
        if (ino == ino_tok and ino_tok != "0" and (clean in target_paths or not clean)) or pname in target_paths or pname in deleted_targets:
            matched = True
            unlinked = unlinked or pname.endswith(" (deleted)")
            memfd = memfd or ("memfd:" in pname)
    return matched, unlinked, memfd, rwx_anon


def _cmdline_matches_script(pid_dir: Path, target_paths: set[str]) -> bool:
    try:
        raw = (pid_dir / "cmdline").read_bytes()[:8192]
    except OSError:
        return False
    argv = [tok.decode("utf-8", errors="ignore") for tok in raw.split(b"\x00") if tok]
    return any(tok in target_paths or os.path.abspath(tok) in target_paths for tok in argv[1:])


def _optional_hearthmem_hint(pid: int) -> str:
    if _optional_import("mem_inspector") is None:
        return ""
    try:
        for ln in (Path("/proc") / str(pid) / "status").read_text(encoding="utf-8", errors="ignore").splitlines():
            if ln.startswith("TracerPid:") and (val := ln.split(":", 1)[1].strip()) not in ("", "0"):
                return f"hearthmem:traced_by_pid_{val}"
    except OSError:
        pass
    return ""


def check_live_process_linkage(path: Path, *, max_pids: int = 2048) -> dict[str, Any]:
    """Cross-view check linking a file `(st_dev, st_ino)` or script path to running PIDs."""
    p = path if isinstance(path, Path) else Path(path)
    try:
        st = os.lstat(p)
    except OSError:
        return dict(_EMPTY_LIVE)
    proc_root = Path("/proc")
    try:
        entries = [e for e in os.listdir(proc_root) if e.isdigit()][:max_pids] if proc_root.is_dir() else []
    except OSError:
        return dict(_EMPTY_LIVE)

    abs_str = os.path.abspath(str(p))
    target_paths = {abs_str, os.path.realpath(abs_str)}
    is_script = p.suffix.lower() in _SCRIPT_SUFFIXES
    pids: list[int] = []
    hints: list[str] = []
    any_pidfd = any_unlinked = any_memfd = any_rwx = False

    for name in entries:
        pid, pid_dir = int(name), proc_root / name
        exe_hit = unlinked = memfd = False
        try:
            exe_st = os.stat(pid_dir / "exe")
            exe_hit = (exe_st.st_dev == st.st_dev and exe_st.st_ino == st.st_ino)
            if exe_hit:
                exe_tgt = os.readlink(pid_dir / "exe")
                unlinked, memfd = exe_tgt.endswith(" (deleted)"), ("memfd:" in exe_tgt)
        except OSError:
            pass
        map_hit, map_del, map_memfd, map_rwx = _scan_maps(pid_dir, st.st_ino, target_paths)
        cmd_hit = is_script and not exe_hit and not map_hit and _cmdline_matches_script(pid_dir, target_paths)
        if exe_hit or map_hit or cmd_hit:
            pids.append(pid)
            any_unlinked = any_unlinked or unlinked or map_del
            any_memfd = any_memfd or memfd or map_memfd
            any_rwx = any_rwx or map_rwx
            any_pidfd = _pin_pidfd(pid) or any_pidfd
            if hint := _optional_hearthmem_hint(pid):
                hints.append(hint)

    res: dict[str, Any] = {
        "running": bool(pids), "pids": sorted(pids)[:32], "pidfd_pinned": any_pidfd,
        "unlinked": any_unlinked, "memfd": any_memfd, "rwx_anon": any_rwx,
    }
    if hints:
        res["mem_hints"] = sorted(set(hints))[:8]
    return res


def _looks_like_python(text: str, name: str) -> bool:
    if name.lower().endswith((".py", ".pyw")):
        return True
    head = text[:256]
    return (head.startswith("#!") and "python" in head.splitlines()[0].lower()) or bool(re.search(r"\b(?:import\s+\w+|from\s+\w+\s+import|def\s+\w+\s*\()", text[:2048]))


def _looks_like_powershell(text: str, name: str) -> bool:
    return name.lower().endswith((".ps1", ".psm1", ".psd1")) or bool(re.search(r"(?:pwsh|powershell)\s+-|\b(?:Invoke-Expression|FromBase64String|Net\.WebClient|DownloadString|Invoke-WebRequest)\b|\bIEX\s*[\(\$\"']", text[:8192], re.I))


def _run_python_specialist(text: str) -> tuple[bool, float, list[str]]:
    mod = _optional_import("hearthshell_python_ast")
    if mod is None or not hasattr(mod, "analyze_python_code"):
        return False, 0.0, []
    try:
        res = mod.analyze_python_code(text, source_binary="python3")
    except Exception:
        return False, 0.0, []
    findings: list[str] = []
    max_sev = 0.0
    obf_tags = {str(t) for t in res.get("obfuscation_tags", [])}
    risky_shell_hint = any(
        any(tok in str(cmd).lower() for tok in ("curl ", "wget ", "nc ", "ncat ", "bash -i", "/dev/tcp", "base64 ", "chmod +x", "rm -rf", "python", "perl ", "sh -c"))
        for cmd in (res.get("embedded_shell_commands") or [])
    )
    iocs = res.get("iocs") or {}
    has_net_or_cred = bool(iocs.get("urls") or iocs.get("ips") or iocs.get("sensitive_paths"))
    for eff in res.get("effects", []):
        if eff.get("is_threat"):
            etype = str(eff.get("effect_type", "THREAT"))
            if etype == "GTFOBINS_PROXY_EXEC" and not (obf_tags or risky_shell_hint or has_net_or_cred):
                continue
            max_sev = max(max_sev, _SEV_MAP.get(str(eff.get("severity", "HIGH")).upper(), 6.8))
            findings.append(f"hearthshell_py:{etype}")
    for tag in obf_tags:
        if tag in ("OBF_PYTHON_DYNAMIC_IMPORT", "OBF_PYTHON_EVAL", "OBF_PYTHON_EXEC", "OBF_PYTHON_REFLECTION"):
            max_sev = max(max_sev, 6.6)
            findings.append(f"hearthshell_py:{tag}")
    return True, max_sev, sorted(set(findings))


def _run_powershell_specialist(text: str) -> tuple[bool, float, list[str]]:
    mod = _optional_import("hearthshell_powershell")
    if mod is None or not hasattr(mod, "analyze_powershell"):
        return False, 0.0, []
    invs: list[dict[str, Any]] = []
    if hasattr(mod, "extract_pwsh_invocations_from_text"):
        try:
            invs = list(mod.extract_pwsh_invocations_from_text(text) or [])
        except Exception:
            invs = []
    calls = [(str(i["script_text"]), bool(i.get("encoded_command")), list(i.get("evasion_flags") or [])) for i in invs[:4] if i.get("script_text")] or [(text, bool(_PS_ENC_RE.search(text)), [])]
    findings: list[str] = []
    max_sev = 0.0
    for stxt, enc, flags in calls:
        try:
            res = mod.analyze_powershell(stxt, encoded_command=enc, evasion_flags=flags)
        except Exception:
            continue
        for eff in res.get("effects", []):
            if eff.get("is_threat"):
                max_sev = max(max_sev, _SEV_MAP.get(str(eff.get("severity", "HIGH")).upper(), 7.0))
                findings.append(f"hearthshell_ps:{eff.get('effect_type', 'THREAT')}")
    return True, max_sev, sorted(set(findings))


def _run_shell_pdg_specialist(text: str) -> tuple[bool, float, list[str]]:
    parser_mod, pdg_mod = _optional_import("hearthshell_parser"), _optional_import("hearthshell_pdg")
    parse_fn = getattr(parser_mod, "parse_script", None) or getattr(parser_mod, "parse", None) if parser_mod else None
    if parse_fn is None or pdg_mod is None or not hasattr(pdg_mod, "build_pdg"):
        return False, 0.0, []
    try:
        graph = pdg_mod.build_pdg(parse_fn(text[:65536]))
        if hasattr(pdg_mod, "rewrite_idioms"):
            pdg_mod.rewrite_idioms(graph)
        findings = [f"hearthshell_pdg:{str(i)[:48]}" for i in (getattr(graph, "idioms", None) or []) if any(k in str(i).upper() for k in ("REMOTE_EXEC", "REVERSE_SHELL", "DROPPER", "EXFIL", "CRED"))]
        return True, (7.2 if findings else 0.0), sorted(set(findings))
    except Exception:
        return False, 0.0, []


def _run_elf_specialist(data: bytes, name: str) -> tuple[bool, float, list[str], dict[str, Any]]:
    mod = _optional_import("hearthshell_binary_explain")
    if mod is None or not hasattr(mod, "explain_binary_bytes"):
        return False, 0.0, [], {}
    try:
        res = mod.explain_binary_bytes(data, filename=name or "artifact.elf")
    except Exception:
        return False, 0.0, [], {}
    lvl = int(res.get("payload_level", 0) or 0)
    findings = [f"hearthshell_bin:{res.get('payload_code', f'B{lvl}')}"] if lvl >= 3 else []
    max_sev = 8.4 if lvl >= 4 else (6.6 if lvl == 3 else 0.0)
    if res.get("dt_audit"):
        max_sev = max(max_sev, 7.0)
        findings.append("hearthshell_bin:dt_audit_hook")
    return True, max_sev, findings, {"summary": _sanitize_text(res.get("summary", ""), max_len=240), "payload_code": str(res.get("payload_code", "B0")), "fdo_package": str(res.get("fdo_package", ""))}


def _fallback_semantic_lotl(text: str) -> tuple[float, list[str]]:
    # Fold adjacent string-literal concatenations ('du' + 'p2' -> 'dup2', '/bin/' + 'sh' -> '/bin/sh').
    norm = _PY_CONCAT_NORM_RE.sub("", text) if ("+" in text and ("'" in text or '"' in text)) else text
    checks = (
        (_PY_SOCKET_RE.search(norm) and _PY_DUP2_RE.search(norm) and (_PY_EXEC_RE.search(norm) or "/bin/sh" in norm or "/bin/bash" in norm), 8.6, "python_reverse_shell"),
        (_PY_DYN_RE.search(norm) and _PY_OBF_RE.search(norm) and (_PY_EXEC_RE.search(norm) or _PY_SH_HINT_RE.search(norm)), 7.4, "python_dynamic_obf_exec"),
        (_PY_CTYPES_RE.search(norm), 7.2, "python_ctypes_memory_loader"),
        (_SH_DEVTCP_RE.search(norm) and ("0>&" in norm or "1>&" in norm or "exec " in norm or "/bin/" in norm), 8.4, "bash_dev_tcp_shell"),
        (_SH_B64_PIPE_RE.search(norm), 8.2, "shell_base64_pipe_exec"),
        (_SH_DL_PIPE_RE.search(norm), 7.8, "shell_download_pipe_exec"),
        (_SH_MKFIFO_RE.search(norm), 8.4, "shell_mkfifo_netcat_shell"),
        (_SH_PY_INLINE_RE.search(norm), 8.5, "shell_python_inline_revshell"),
        (_SH_EXFIL_RE.search(norm), 7.8, "shell_secret_exfil"),
        (_PS_B64_IEX_RE.search(norm), 8.6, "ps_b64_iex"),
        (_PS_DL_IEX_RE.search(norm), 8.4, "ps_download_iex"),
        (_PS_ENC_RE.search(norm), 7.6, "ps_encoded_command"),
    )
    hits = [(sv, f"semantic_lotl:{tag}") for cond, sv, tag in checks if cond]
    return (max(sv for sv, _ in hits), sorted(t for _, t in hits)) if hits else (0.0, [])


def _strip_comment_filler_lines(text: str) -> str:
    """Drop blank and pure `#` comment filler lines while preserving shebang and code."""
    kept: list[str] = []
    for idx, line in enumerate(text.splitlines()):
        stripped = line.lstrip()
        if not stripped:
            continue
        if stripped.startswith("#") and not (idx == 0 and stripped.startswith("#!")):
            continue
        kept.append(line)
    return "\n".join(kept)


def _iter_sliding_views(text: str, win: int = 131072, stride: int = 65536):
    """Yield overlapping text windows without holding all copies in memory at once."""
    if len(text) <= win:
        return
    for off in range(stride, len(text), stride):
        chunk = text[off: off + win]
        if chunk.strip():
            yield chunk


def _build_specialist_views(cleaned: bytes) -> tuple[list[str], list[str], str, str]:
    """Build bounded text views (head, tail, comment-stripped) for specialist scanning."""
    win = 131072
    if len(cleaned) <= win:
        txt = cleaned.decode("utf-8", errors="ignore")
        return ([txt], [txt], "", "") if txt.strip() else ([], [], "", "")
    cap = 2 * 1024 * 1024
    head_bytes = cleaned[:cap]
    full_text = head_bytes.decode("utf-8", errors="ignore")
    tail_text = cleaned[-win:].decode("utf-8", errors="ignore")
    proj = _strip_comment_filler_lines(full_text) if (b"\n#" in head_bytes or head_bytes.startswith(b"#")) else ""
    ast_views: list[str] = [full_text[:win]]
    for cand in (tail_text, proj[:win] if proj else "", proj[-win:] if len(proj) > win else ""):
        if cand and cand.strip() and cand not in ast_views:
            ast_views.append(cand)
    return ast_views, list(ast_views), full_text, proj


def run_hearthshell_specialists(data: bytes, name: str, file_nature: str) -> dict[str, Any]:
    """Lazily invoke HearthShell specialists (null-pad & comment-flood immune) with LOTL fallback."""
    specs: list[str] = []
    findings: list[str] = []
    max_sev = 0.0
    elf_meta: dict[str, Any] = {}

    if data[:4] == b"\x7fELF" or file_nature in ("elf_bin", "shared_lib"):
        ok, sv, fnds, elf_meta = _run_elf_specialist(data, name)
        if ok:
            specs.append("hearthshell_binary_explain")
            max_sev, findings = max(max_sev, sv), findings + fnds
    if data[:4] != b"\x7fELF" and max_sev < 3.5:
        # Strip NUL padding before AST/text decoding so appended/prepended NULs cannot blind specialists.
        cleaned = data.replace(b"\x00", b"") if (b"\x00" in data and len(data) <= 2 * 1024 * 1024) else data
        ast_views, fb_base, full_text, proj_text = _build_specialist_views(cleaned)
        is_shell_hint = name.lower().endswith((".sh", ".bash", ".dash", ".zsh")) or file_nature == "script"
        for view in ast_views:
            if _looks_like_python(view, name):
                ok, sv, fnds = _run_python_specialist(view)
                if ok:
                    specs.append("hearthshell_python_ast")
                    max_sev, findings = max(max_sev, sv), findings + fnds
            if _looks_like_powershell(view, name):
                ok, sv, fnds = _run_powershell_specialist(view)
                if ok:
                    specs.append("hearthshell_powershell")
                    max_sev, findings = max(max_sev, sv), findings + fnds
            if is_shell_hint:
                ok, sv, fnds = _run_shell_pdg_specialist(view)
                if ok:
                    specs.append("hearthshell_pdg")
                    max_sev, findings = max(max_sev, sv), findings + fnds
            if max_sev >= 8.5:
                break
        if max_sev < 8.6:
            for view in fb_base:
                fb_sv, fb_fnds = _fallback_semantic_lotl(view)
                if fb_fnds:
                    specs.append("semantic_lotl_fallback")
                    max_sev, findings = max(max_sev, fb_sv), findings + fb_fnds
                    if max_sev >= 8.6:
                        break
        if max_sev < 8.6 and full_text:
            for view in _iter_sliding_views(full_text):
                fb_sv, fb_fnds = _fallback_semantic_lotl(view)
                if fb_fnds:
                    specs.append("semantic_lotl_fallback")
                    max_sev, findings = max(max_sev, fb_sv), findings + fb_fnds
                    if max_sev >= 8.6:
                        break
        if max_sev < 8.6 and proj_text:
            for view in _iter_sliding_views(proj_text):
                fb_sv, fb_fnds = _fallback_semantic_lotl(view)
                if fb_fnds:
                    specs.append("semantic_lotl_fallback")
                    max_sev, findings = max(max_sev, fb_sv), findings + fb_fnds
                    if max_sev >= 8.6:
                        break

    return {"specialists": sorted(set(specs)), "threat": max_sev >= 3.5, "severity": round(max_sev, 3), "findings": sorted(set(findings)), "elf_meta": elf_meta}


def _classify_nature_with_fallback(head: bytes, mid: bytes, tail: bytes, filename: str, size: int) -> tuple[str, bool]:
    rules = _optional_import("hearthprobe_deep_rules")
    if rules is not None and hasattr(rules, "classify_file_nature"):
        try:
            out = _call_with_supported_kwargs(rules.classify_file_nature, head, mid, tail, filename=filename, size=size)
            return (str(out.get("nature", "unknown")), bool(out.get("chameleon", False))) if isinstance(out, dict) else (str(out), False)
        except Exception:
            pass
    ext = Path(filename).suffix.lower() if filename else ""
    if head.startswith(b"\x7fELF"):
        is_so = ".so" in filename.lower() and len(head) >= 18 and struct.unpack_from("<H", head, 16)[0] == 3
        return ("shared_lib" if is_so else "elf_bin"), ext in (".png", ".jpg", ".jpeg", ".gif", ".txt", ".pdf", ".log")
    if _is_gguf_head(head) or ext in (".pkl", ".pickle", ".ckp", ".pt", ".pth", ".ckpt", ".safetensors", ".gguf", ".keras", ".onnx"):
        return "ml_artifact", False
    if head.startswith(b"#!") or ext in _SCRIPT_SUFFIXES:
        return "script", False
    if head.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ", b"PK\x03\x04", b"\x28\xb5\x2f\xfd")):
        return "archive_comp", ext in (".png", ".jpg", ".txt")
    if head.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"%PDF", b"OTTO")):
        return "media_font", False
    if ext in (".conf", ".cfg", ".ini", ".json", ".yaml", ".yml", ".xml", ".txt", ".md"):
        return "config_text", False
    return "unknown", False


def _looks_like_safetensors(data: bytes) -> bool:
    if len(data) < 12 or data[8:9] != b"{":
        return False
    hdr_len = struct.unpack_from("<Q", data, 0)[0]
    if not (2 <= hdr_len <= 100 * 1024 * 1024):
        return False
    head = data[8: min(len(data), 8 + min(hdr_len, 4096))]
    return b"data_offsets" in head or b"__metadata__" in head


def _looks_like_pickle_stream_safe(data: bytes) -> bool:
    rules = _optional_import("hearthprobe_deep_rules")
    if rules is not None and hasattr(rules, "_looks_like_pickle_stream"):
        return bool(rules._looks_like_pickle_stream(data[:256]))
    return len(data) >= 3 and data[0] == 0x80 and data[1] <= 5


def _is_gguf_head(data: bytes) -> bool:
    return len(data) >= 24 and data[:4] == b"GGUF" and data[5:8] == b"\x00\x00\x00" and data[4] in (1, 2, 3)


def _is_structured_container(data: bytes) -> bool:
    """Return True for binary/archive/ML formats whose trailing NUL bytes are structural."""
    if not data:
        return False
    if data.startswith((
        b"PK\x03\x04", b"PK\x05\x06", b"\x7fELF",
        b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05",
        b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"%PDF",
        b"\x1f\x8b", b"BZh", b"\xfd7zXZ", b"\x28\xb5\x2f\xfd",
    )) or _is_gguf_head(data):
        return True
    return _looks_like_safetensors(data)


def _extract_elf_xor_probe_slice(data: bytes) -> bytes:
    """Extract ELF `.rodata`/`.data`/trailing-overlay bytes for Mantovani/Friedman XOR probing."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return b""
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return data[:262144]
    endian = "<" if ei_data == 1 else ">"
    wide = ei_class == 2
    chunks: list[bytes] = []
    max_end = 0
    try:
        if wide:
            e_phoff, e_shoff = struct.unpack_from(endian + "QQ", data, 32)
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHHHH", data, 54)
        else:
            e_phoff, e_shoff = struct.unpack_from(endian + "II", data, 28)
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHHHH", data, 42)
        for i in range(min(e_phnum, 64)):
            off = e_phoff + i * e_phentsize
            if off + e_phentsize > len(data):
                break
            if wide:
                _pt, _pf, p_off, _va, _pa, p_filesz = struct.unpack_from(endian + "IIQQQQ", data, off)
            else:
                _pt, p_off, _va, _pa, p_filesz, _ms, _pf, _al = struct.unpack_from(endian + "IIIIIIII", data, off)
            max_end = max(max_end, p_off + p_filesz)
        if e_shoff > 0 and e_shnum > 0 and e_shentsize >= (64 if wide else 40) and e_shstrndx < e_shnum:
            max_end = max(max_end, e_shoff + e_shnum * e_shentsize)
            sh_base = e_shoff + e_shstrndx * e_shentsize
            if sh_base + e_shentsize <= len(data):
                if wide:
                    _, _, _, _, st_off, st_sz = struct.unpack_from(endian + "IIQQQQ", data, sh_base)
                else:
                    _, _, _, _, st_off, st_sz = struct.unpack_from(endian + "IIIIII", data, sh_base)
                shstr = data[st_off : min(len(data), st_off + min(st_sz, 65536))]
                for i in range(min(e_shnum, 256)):
                    so = e_shoff + i * e_shentsize
                    if so + e_shentsize > len(data):
                        break
                    if wide:
                        s_nm, s_ty, _, _, s_off, s_sz = struct.unpack_from(endian + "IIQQQQ", data, so)
                    else:
                        s_nm, s_ty, _, _, s_off, s_sz = struct.unpack_from(endian + "IIIIII", data, so)
                    if s_ty == 8 or s_off >= len(data) or s_sz == 0:
                        continue
                    nul = shstr.find(b"\x00", s_nm)
                    sname = shstr[s_nm : nul if nul != -1 else len(shstr)]
                    if sname in (b".rodata", b".data"):
                        chunks.append(data[s_off : min(len(data), s_off + min(s_sz, 131072))])
        if 0 < max_end < len(data):
            chunks.append(data[max_end : min(len(data), max_end + 131072)])
    except struct.error:
        pass
    return b"".join(chunks)[:262144] if chunks else data[:262144]


def _select_xor_probe_buf(
    data: bytes,
    is_elf: bool,
    is_non_xor_structured: bool,
) -> bytes:
    """Select the byte slice eligible for Mantovani/Friedman XOR probing."""
    if is_elf:
        return _extract_elf_xor_probe_slice(data)
    return b"" if is_non_xor_structured else data


_ML_SEV_RULES: tuple[tuple[str, float, bool], ...] = (
    ("ml.pickle.unsafe_callable_exec", 9.0, False),
    ("pickle.call_sink:", 9.0, False),
    ("pickle.inst_call:", 9.0, False),
    ("pickle.build_setstate_tamper", 8.5, False),
    ("gguf.jinja2_ssti", 8.5, False),
    ("pickle.sleepy_gadget:", 8.0, False),
    ("pickle.sleepy_token:", 8.0, False),
    ("safetensors.trailing_payload", 8.0, False),
    ("pickle.persid", 7.5, False),
    ("safetensors.offset_oob", 7.5, False),
    ("safetensors.header_oob", 7.5, False),
    ("pytorch.pkl_bomb", 7.5, False),
    ("pytorch.pkl_oversized", 7.5, False),
    ("safetensors.overlapping_spans", 7.0, False),
    ("pickle.ext_ref:", 6.5, False),
    ("pickle.op_limit_exceeded", 6.5, False),
    ("pickle.memo_limit_exceeded", 6.5, False),
    ("pickle.stack_limit_exceeded", 6.5, False),
    ("gguf.header_count_anomaly", 6.5, False),
    ("safetensors.invalid_json_header", 6.5, False),
    ("safetensors.non_object_header", 6.5, False),
    ("safetensors.bad_", 6.5, False),
    ("pickle.unknown_opcode", 6.0, True),
    ("pickle.dangerous_global:", 5.5, False),
    ("pytorch.member_count_limit", 5.5, False),
    ("pytorch.multiple_pkl_members", 5.5, False),
    ("gguf.unexpected_version", 4.5, False),
)


def _score_ml_finding(f: str, *, known_pickle: bool, is_ml_container: bool) -> float:
    if "pytorch.encrypted_member" in f or "pytorch.unreadable_member" in f:
        mem = f.split(":", 1)[1].lower() if ":" in f else ""
        return 6.5 if (is_ml_container or mem.endswith((".pkl", ".pickle")) or mem == "data.pkl") else 0.0
    if "pytorch.trailing_eocd_overlay" in f:
        return 6.0 if is_ml_container else 0.0
    if "safetensors.trailing_unreferenced_data" in f:
        return 4.5
    for needle, sev, need_known in _ML_SEV_RULES:
        if needle in f and (known_pickle or not need_known):
            return sev
    return 0.0


def _collect_ml_rule_findings(
    rules: Any, fn_name: str, data: bytes, kw: dict[str, Any], *,
    known_pickle: bool, is_ml_container: bool, limits: list[str] | None,
) -> tuple[float, list[str]]:
    mal_sev, found = 0.0, []
    try:
        mr = _call_with_supported_kwargs(getattr(rules, fn_name), data, **kw)
    except Exception:
        return mal_sev, found
    if not isinstance(mr, dict):
        return mal_sev, found
    if limits is not None:
        limits.extend(str(lim) for lim in (mr.get("limits") or ()))
    if not bool(mr.get("threat")):
        return mal_sev, found
    for raw_f in mr.get("findings") or ():
        fs = str(raw_f)
        sv = _score_ml_finding(fs, known_pickle=known_pickle, is_ml_container=is_ml_container)
        if sv > 0.0:
            mal_sev = max(mal_sev, sv)
            found.append(fs)
    return mal_sev, found


def _run_ml_auditors(
    rules: Any, data: bytes, *, name: str = "", is_pickle: bool, is_zip: bool, is_safetensors: bool,
    is_gguf: bool, known_pickle: bool, is_ml_container: bool, known_gguf: bool,
    total_file_size: int | None, limits: list[str] | None = None,
) -> tuple[float, list[str]]:
    mal_sev, findings = 0.0, []
    calls = (
        ("audit_pickle_bytes", is_pickle and not is_zip, {"known_pickle": known_pickle}),
        ("audit_pytorch_zip", is_zip, {"is_ml_container": is_ml_container}),
        ("audit_safetensors_bytes", is_safetensors, {"total_file_size": total_file_size}),
        ("audit_gguf_bytes", is_gguf, {"known_gguf": known_gguf}),
    )
    for fn_name, cond, kw in calls:
        if not cond or not hasattr(rules, fn_name):
            continue
        sv, found = _collect_ml_rule_findings(
            rules, fn_name, data, kw,
            known_pickle=known_pickle, is_ml_container=is_ml_container, limits=limits,
        )
        mal_sev = max(mal_sev, sv)
        findings.extend(found)
    if hasattr(rules, "detect_entropy_camouflaged_loader") and len(data) >= 4096:
        try:
            if rules.detect_entropy_camouflaged_loader(data):
                mal_sev = max(mal_sev, 7.8)
                findings.append("obf.entropy_camouflaged_loader")
        except Exception:
            pass
    cc = _optional_import("hearthprobe_container_common")
    if cc is not None:
        ext = Path(name).suffix.lower() if name else ""
        cc_gaps: list[str] = []
        cc_hits = (
            (cc.audit_keras_zip(data, ext=ext, gaps=cc_gaps) if is_zip else [])
            + cc.audit_onnx_bytes(data, ext=ext, gaps=cc_gaps)
        )
        if limits is not None:
            limits.extend(cc_gaps)
        for code, sev, _mitre, _detail in cc_hits:
            mal_sev = max(mal_sev, float(sev))
            findings.append(code)
    return mal_sev, findings


def _run_deep_rules_on_bytes(data: bytes, name: str, *, total_file_size: int | None = None) -> dict[str, Any]:
    rules = _optional_import("hearthprobe_deep_rules")
    if rules is None:
        return {"mal_severity": 0.0, "is_opaque": False, "findings": []}
    findings: list[str] = []
    mal_sev, is_opaque, low = 0.0, False, name.lower()
    is_safetensors = low.endswith(".safetensors") or _looks_like_safetensors(data)
    is_ml_container = low.endswith((".pt", ".pth", ".ckpt", ".bin"))
    is_zip = data[:4] == b"PK\x03\x04" or (low.endswith((".pt", ".pth", ".ckpt", ".pth.tar", ".zip", ".bin")) and b"PK\x05\x06" in data[-65557:])
    known_gguf = low.endswith(".gguf")
    is_gguf = known_gguf or _is_gguf_head(data)
    is_bin_pkl = len(data) >= 2 and data[0] == 0x80 and data[1] <= 5
    known_pickle = low.endswith((".pkl", ".pickle", ".ckp")) or (low.endswith((".pt", ".ckpt")) and is_bin_pkl)
    is_pickle = known_pickle or _looks_like_pickle_stream_safe(data)
    is_non_xor_structured = is_safetensors or is_zip or is_gguf or is_pickle or data.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"%PDF"))

    probe_buf = _select_xor_probe_buf(data, data[:4] == b"\x7fELF", is_non_xor_structured)
    if hasattr(rules, "analyze_block_info_theory") and len(probe_buf) >= 256:
        try:
            it = rules.analyze_block_info_theory(probe_buf[:262144])
            if isinstance(it, dict):
                if any(bool(it.get(k)) for k in ("packed_or_opaque", "is_opaque", "low_entropy_packed")):
                    is_opaque = True
                    if bool(it.get("low_entropy_packed")):
                        mal_sev = max(mal_sev, 6.2)
                        findings.append("info_theory:low_entropy_packed")
                if bool(it.get("xor_detected")):
                    mal_sev = max(mal_sev, 6.8)
                    findings.append("info_theory:xor_detected")
        except Exception:
            pass
    if hasattr(rules, "detect_repeating_xor") and len(probe_buf) >= 64:
        try:
            xr = rules.detect_repeating_xor(probe_buf[:65536])
            if isinstance(xr, dict) and bool(xr.get("detected")):
                mal_sev = max(mal_sev, 7.2)
                findings.append(f"xor:repeating_key_len_{int(xr.get('key_len', 0))}")
        except Exception:
            pass
    ml_limits: list[str] = []
    ml_sev, ml_findings = _run_ml_auditors(
        rules, data, name=name, is_pickle=is_pickle, is_zip=is_zip, is_safetensors=is_safetensors,
        is_gguf=is_gguf, known_pickle=known_pickle, is_ml_container=is_ml_container,
        known_gguf=known_gguf, total_file_size=total_file_size, limits=ml_limits,
    )
    return {"mal_severity": max(mal_sev, ml_sev), "is_opaque": is_opaque, "findings": sorted(set(findings + ml_findings)), "limits": ml_limits}


def _compute_opinion(mal_evidence: float, benign_evidence: float, coverage_ratio: float, semantic_clarity: float, *, is_opaque_unpacked: bool = False) -> dict[str, Any]:
    rules = _optional_import("hearthprobe_deep_rules")
    op_raw: Any = None
    if rules is not None and hasattr(rules, "compute_subjective_opinion"):
        try:
            op_raw = rules.compute_subjective_opinion(
                mal_evidence,
                benign_evidence,
                coverage_ratio,
                semantic_clarity,
                is_opaque_unpacked=is_opaque_unpacked,
                base_rate=DEFAULT_BASE_RATE,
            )
        except Exception:
            op_raw = None
    if op_raw is not None:
        getf = (lambda k, df: float(getattr(op_raw, k, df))) if hasattr(op_raw, "b") else (lambda k, df: float(op_raw.get(k, df)))
        b, d, u, a = getf("b", 0.0), getf("d", 0.0), getf("u", 1.0), getf("a", DEFAULT_BASE_RATE)
        diss = getattr(op_raw, "dissonance", None) if hasattr(op_raw, "b") else op_raw.get("dissonance")
    else:
        w_mal, w_ben = max(0.0, mal_evidence), max(0.0, benign_evidence)
        cov = max(0.0, min(1.0, coverage_ratio))
        clarity = min(0.35, max(0.0, semantic_clarity)) if is_opaque_unpacked else max(0.0, min(1.0, semantic_clarity))
        avail, w_total = cov * clarity, w_mal + w_ben + 2.0
        b, d = avail * (w_mal / w_total), avail * (w_ben / w_total)
        u, a, diss = max(0.0, 1.0 - b - d), DEFAULT_BASE_RATE, None

    if (coverage_ratio < 0.99 or is_opaque_unpacked) and mal_evidence < 3.5 and u < 0.35:
        need = 0.35 - u
        take_d = min(d, need)
        d -= take_d
        b -= min(b, max(0.0, need - take_d))
        u = max(0.35, 1.0 - b - d)
    if diss is None:
        diss = (2.0 * min(b, d) / (b + d)) if (b + d) > 1e-9 else 0.0
    projected = max(0.0, min(1.0, b + a * u))
    ep_tier = "high_uncertainty" if u >= 0.65 else ("conflicting_evidence" if diss >= 0.65 else ("moderate_uncertainty" if u >= 0.35 else "settled"))
    return {"b": round(b, 4), "d": round(d, 4), "u": round(u, 4), "a": round(a, 4), "dissonance": round(float(diss), 4), "projected": round(projected, 4), "epistemic_tier": ep_tier}


def _render_plain_english(ctx: dict[str, Any]) -> tuple[str, dict[str, str]]:
    name = _sanitize_text(ctx.get("name") or "this file", max_len=64)
    nature = _NATURE_LABELS.get(str(ctx.get("file_nature", "unknown")), "data file")
    prov, live, op = ctx["provenance"], ctx["live_proc"], ctx["opinion"]
    origin = "it fails the system pack check" if prov.get("tampered") else ("it matches an official system pack" if prov.get("verified") else "no system pack owns this file")
    score_100, cov_pct, uncert_pct = int(round(float(ctx["risk_score_100"]))), int(round(float(ctx["coverage_pct"]))), int(round(float(op["u"]) * 100.0))
    running = "yes, an active task is using this file" if live.get("running") else "no active task is using this file"

    if prov.get("tampered"):
        risk_txt, next_step = "This system file was changed from its expected copy.", "stop using it and restore the pack"
    elif ctx["detected"] and prov.get("verified"):
        risk_txt, next_step = "Some rules flagged parts, yet it matches its system pack.", "review the details before you remove it"
    elif ctx["detected"]:
        risk_txt, next_step = "Checks found risky signs inside this file.", "move it to quarantine and do not run it"
    elif cov_pct < 99 or uncert_pct >= 35:
        risk_txt, next_step = "Checked parts showed no clear danger, but gaps stay.", "run a slow full scan if you do not trust its source"
    else:
        risk_txt, next_step = "Checked rules saw no warning signs in this file.", "keep it only if you made or trust it"

    if cov_pct < 100:
        gap = f"We read {cov_pct}% of the file. Some parts stay unread, so doubt is {uncert_pct}%."
    elif uncert_pct >= 20:
        gap = f"We read all 100% of the file. Some risk signs stay unclear, so doubt is {uncert_pct}%."
    else:
        gap = f"We read all {cov_pct}% of the file. Doubt is {uncert_pct}%."
    zoom1 = f"{name} is a {nature}. Origin: {origin}. Risk score is {score_100} out of 100. {risk_txt} How sure we are: {gap} Running now: {running}. What to do: {next_step}."

    rules = _optional_import("hearthprobe_deep_rules")
    if rules is not None and hasattr(rules, "render_plain_english_report"):
        try:
            rendered = str(rules.render_plain_english_report({
                "name": name, "file_nature": nature, "origin": origin, "risk_score_100": score_100,
                "coverage_pct": cov_pct, "u": op["u"], "b": op["b"], "d": op["d"],
                "dissonance": op["dissonance"], "running": running, "next_step": next_step,
            }))
            forbidden = tuple(getattr(rules, "FORBIDDEN_REASSURANCE_PHRASES", _FALLBACK_FORBIDDEN))
            if rendered.strip() and not any(p.lower() in rendered.lower() for p in forbidden):
                zoom1 = rendered
        except Exception:
            pass

    zoom0 = f"{name}: risk {score_100}/100, {cov_pct}% read, doubt {uncert_pct}%."
    f_str = ", ".join(_sanitize_text(f, max_len=64) for f in ctx["findings"][:12]) or "none"
    zoom2 = (
        f"tier={ctx['tier']} score={ctx['score']} e_deep={ctx['e_deep']} b={op['b']} d={op['d']} u={op['u']} "
        f"dissonance={op['dissonance']} nature={ctx['file_nature']} chameleon={ctx['chameleon']} "
        f"prov={prov['status']}({prov['source']}:{prov['package']}) live_pids={live['pids']} "
        f"specialists=[{', '.join(ctx['specialists']) or 'none'}] findings=[{f_str}]"
    )
    return zoom1, {"zoom0": zoom0, "zoom1": zoom1, "zoom2": zoom2}


def _sample_large_file(fd: int, file_size: int) -> tuple[bytes, bytes, bytes, list[int], float]:
    win = min(CARVED_WINDOW_BYTES, file_size)
    head = _read_fd_bounded(fd, win, 0)
    mid_off = max(0, (file_size // 2) - (win // 2))
    mid = _read_fd_bounded(fd, win, mid_off) if file_size > win else b""
    tail_off = max(0, file_size - win)
    tail = _read_fd_bounded(fd, win, tail_off) if file_size > win * 2 else b""
    offs = [0, mid_off, tail_off][: (3 if tail else 2 if mid else 1)]
    return head, mid, tail, offs, min(1.0, (len(head) + len(mid) + len(tail)) / max(1, file_size))


_CLAIMED_BENIGN_EXTS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".svg", ".ico",
    ".pdf", ".txt", ".md", ".csv", ".doc", ".docx", ".rtf",
    ".conf", ".cfg", ".ini", ".log", ".json", ".yaml", ".yml",
    ".mp3", ".mp4", ".wav", ".ogg", ".flac", ".ttf", ".otf", ".woff", ".woff2",
})


def _fuse_and_build(
    *, name: str, mal_evidence: float, file_nature: str, chameleon: bool, coverage_ratio: float,
    is_opaque: bool, localized_offsets: list[int], peak_py_heap_mib: float, early_exit: bool,
    provenance: dict[str, Any], live_proc: dict[str, Any], specialists: list[str],
    findings: list[str], limits: list[str], source: str, t0: float,
) -> dict[str, Any]:
    cov = max(0.0, min(1.0, float(coverage_ratio)))
    all_findings, ben_ev = list(findings), 0.0
    if provenance.get("tampered"):
        mal_evidence = max(mal_evidence, TAMPERED_MAL_EVIDENCE)
        all_findings.append("provenance:tampered_os_package")
    elif provenance.get("verified"):
        ben_ev = float(provenance.get("benign_evidence", VERIFIED_BENIGN_EVIDENCE))
    for flag, sv, tag in (("unlinked", 5.5, "live_proc:unlinked_exe"), ("memfd", 6.2, "live_proc:memfd_exec")):
        if live_proc.get(flag):
            mal_evidence = max(mal_evidence, sv)
            all_findings.append(tag)
    claimed_ext = Path(name).suffix.lower() if name else ""
    if chameleon and claimed_ext in _CLAIMED_BENIGN_EXTS:
        mal_evidence = max(mal_evidence, 4.5)
        all_findings.append("nature:chameleon_masquerade")

    detected = mal_evidence >= 1.0
    clarity = 0.95 if detected else (0.35 if is_opaque else 0.95)
    opinion = _compute_opinion(mal_evidence, ben_ev, cov, clarity, is_opaque_unpacked=(is_opaque and not detected))
    e_deep = round(math.exp(min(PER_PLANE_LOG_CAP, max(0.0, 0.55 * mal_evidence))), 4)
    w_mal = max(0.0, float(mal_evidence))
    risk_100 = round(min(100.0, max(0.0, 100.0 * w_mal / (w_mal + 2.0))), 2)

    if detected:
        score = round(min(10.0, max(mal_evidence, risk_100 / 10.0)), 3)
        tier = "T4" if score >= 8.5 else ("T3" if score >= 6.5 else ("T2" if score >= 3.5 else "T1"))
    elif cov < 0.99 or is_opaque:
        score, tier = round(max(0.4, min(0.95, risk_100 / 10.0)), 3), "T1"
        risk_100 = round(max(risk_100, opinion["u"] * 10.0), 2)
    else:
        score, tier = round(min(0.95, risk_100 / 10.0), 3), "T0"

    microvm_rec = bool(
        not provenance.get("verified")
        and not provenance.get("tampered")
        and opinion["u"] >= 0.65
        and (
            (is_opaque and (chameleon or file_nature in ("elf_bin", "shared_lib", "ml_artifact")))
            or (
                (detected or risk_100 >= 20.0 or float(opinion.get("dissonance", 0.0)) >= 0.35)
                and file_nature in ("elf_bin", "shared_lib", "archive_comp", "ml_artifact")
            )
        )
    )
    dedup_findings = sorted(set(_sanitize_text(f, max_len=128) for f in all_findings if f))
    dedup_specs, cov_pct = sorted(set(specialists)), round(cov * 100.0, 2)
    plain, zoom = _render_plain_english({
        "name": name, "file_nature": file_nature, "chameleon": chameleon, "provenance": provenance,
        "live_proc": live_proc, "opinion": opinion, "risk_score_100": risk_100, "score": score,
        "tier": tier, "e_deep": e_deep, "detected": detected, "coverage_pct": cov_pct,
        "specialists": dedup_specs, "findings": dedup_findings,
    })
    return DeepProbeResult(
        detected=detected, tier=tier, score=score, risk_score_100=risk_100, opinion=opinion,
        e_deep=e_deep, file_nature=file_nature, chameleon=chameleon, coverage_ratio=round(cov, 4),
        coverage_pct=cov_pct, localized_offsets=sorted(set(int(o) for o in localized_offsets))[:32],
        peak_py_heap_mib=round(float(peak_py_heap_mib), 3), early_exit=bool(early_exit),
        provenance={k: provenance.get(k, _EMPTY_PROV[k]) for k in ("status", "package", "source", "verified", "tampered")},
        live_proc={k: live_proc.get(k, _EMPTY_LIVE[k]) for k in ("running", "pids", "pidfd_pinned", "unlinked", "memfd", "rwx_anon")},
        specialists=dedup_specs, findings=dedup_findings, microvm_recommended=microvm_rec,
        plain_english=plain, plain_english_zoom=zoom, limits=sorted(set(limits)),
        source=("mesh_voi" if source == "mesh_voi" else "user"),
        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 3),
    ).to_dict()


def _inspect_window_bytes(buf: bytes, name: str, total_size: int, file_nature: str, findings: list[str], specialists: list[str], limits: list[str]) -> tuple[float, bool]:
    mal_ev, is_opaque = 0.0, False
    hp = _optional_import("hearthprobe")
    if hp is not None and hasattr(hp, "scan_bytes"):
        try:
            hpr = hp.scan_bytes(name or "buffer.bin", buf, raw_size=total_size)
            mal_ev = max(mal_ev, float(hpr.get("score", 0.0)))
            specialists.append("hearthprobe")
            limits.extend(str(x) for x in hpr.get("limits", []))
            findings.extend(f"hearthprobe:{s['code']}" for s in hpr.get("signals", []) if s.get("code"))
        except Exception:
            limits.append("engine:hearthprobe_error")
    rr = _run_deep_rules_on_bytes(buf, name, total_file_size=total_size)
    if rr.get("limits"):
        limits.extend(str(x) for x in rr["limits"])
    if rr["findings"]:
        specialists.append("hearthprobe_deep_rules")
        findings.extend(rr["findings"])
    mal_ev, is_opaque = max(mal_ev, float(rr["mal_severity"])), bool(rr["is_opaque"])
    sr = run_hearthshell_specialists(buf, name, file_nature)
    specialists.extend(sr["specialists"])
    findings.extend(sr["findings"])
    return max(mal_ev, float(sr["severity"])), is_opaque


def _probe_bytes_impl(
    data: bytes, *, name: str = "", check_live_proc: bool = False, check_provenance: bool = False,
    source: str = "user", declared_size: int | None = None, provenance_override: dict[str, Any] | None = None,
    live_proc_override: dict[str, Any] | None = None, initial_limits: list[str] | None = None, t0: float | None = None,
) -> dict[str, Any]:
    start = time.perf_counter() if t0 is None else t0
    buf = data if isinstance(data, bytes) else bytes(data)
    actual_size = len(buf)
    total_size = max(actual_size, int(declared_size)) if declared_size is not None else actual_size
    cov = min(1.0, actual_size / max(1, total_size)) if total_size > 0 else 1.0
    limits = list(initial_limits or []) + ([f"bytes:truncated:{actual_size}/{total_size}"] if cov < 1.0 else [])
    # Always pass unmodified `buf` to binary/ML/archive/nature analyzers to preserve EOCD & tensor framing.
    file_nature, chameleon = _classify_nature_with_fallback(
        buf[:4096], buf[actual_size // 2: actual_size // 2 + 4096], buf[-4096:], name, total_size,
    )
    findings, specialists = [], []
    # Only for non-structured buffers with leading/trailing NUL padding, classify & inspect the
    # unpadded core so appended/prepended NUL runs cannot skew nature classification or hide scripts.
    core = buf.strip(b"\x00") if not _is_structured_container(buf) else buf
    if core and len(core) < actual_size:
        c_len = len(core)
        file_nature, chameleon = _classify_nature_with_fallback(
            core[:4096], core[c_len // 2: c_len // 2 + 4096], core[-4096:], name, c_len,
        )
        mal_ev, is_opaque = _inspect_window_bytes(core, name, c_len, file_nature, findings, specialists, limits)
    else:
        mal_ev, is_opaque = _inspect_window_bytes(buf, name, total_size, file_nature, findings, specialists, limits)
    prov = dict(provenance_override) if provenance_override is not None else (verify_file_provenance(Path(name), buf) if (check_provenance and name) else dict(_EMPTY_PROV))
    live = dict(live_proc_override) if live_proc_override is not None else (check_live_process_linkage(Path(name)) if (check_live_proc and name) else dict(_EMPTY_LIVE))
    return _fuse_and_build(
        name=name or "buffer.bin", mal_evidence=mal_ev, file_nature=file_nature, chameleon=chameleon,
        coverage_ratio=cov, is_opaque=is_opaque, localized_offsets=([0] if mal_ev >= 1.0 else []),
        peak_py_heap_mib=round(actual_size / (1024.0 * 1024.0), 3), early_exit=False,
        provenance=prov, live_proc=live, specialists=specialists, findings=findings,
        limits=limits, source=source, t0=start,
    )


def deep_probe_bytes(
    data: bytes, *, name: str = "", budget_ms: int | None = None, power: str = "auto",
    check_live_proc: bool = False, check_provenance: bool = False, source: str = "user",
    declared_size: int | None = None, provenance_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deep zero-execution inspection of an in-memory byte buffer."""
    _ = (budget_ms, power)
    return _probe_bytes_impl(
        data, name=name, check_live_proc=check_live_proc, check_provenance=check_provenance,
        source=source, declared_size=declared_size, provenance_override=provenance_override,
    )


def _stream_large_file(
    p: Path, fd: int, file_size: int, *, budget_ms: int | None, power: str,
    prov: dict[str, Any], live: dict[str, Any], source: str, t0: float,
    stream_res: dict[str, Any] | None = None,
) -> dict[str, Any]:
    findings, specialists, limits = [], [], []
    mal_ev, is_opaque, cov, peak_mib, early_exit, offsets = 0.0, False, 0.0, 0.0, False, []
    sres = stream_res
    if sres is None:
        stream_mod = _optional_import("hearthprobe_deep_stream")
        if stream_mod is not None and hasattr(stream_mod, "stream_deep_scan"):
            try:
                sres = _call_with_supported_kwargs(stream_mod.stream_deep_scan, p, budget_ms=budget_ms, power=power, block_size=65536, fd=fd)
            except Exception:
                limits.append("stream:error_fallback")
    if sres is not None:
        try:
            specialists.append("hearthprobe_deep_stream")
            if bool(sres.get("detected", sres.get("threat_detected", False))):
                raw_sc = float(sres.get("score", 0.0))
                mal_ev = max(mal_ev, (raw_sc / 10.0 if raw_sc > 10.0 else (raw_sc or 7.2)))
                findings.append(f"stream:detected:{sres.get('tier', 'T2')}")
            cov = float(sres.get("coverage_ratio", float(sres.get("coverage_pct", 0.0)) / 100.0))
            offsets = [int(o) for o in (sres.get("localized_offsets") or [])]
            peak_mib = float(sres.get("peak_py_heap_mib", 0.0))
            early_exit = bool(sres.get("early_exit", False))
            limits.extend(str(l) for l in (sres.get("limits") or []))
        except Exception:
            limits.append("stream:error_fallback")
    head, mid, tail, fb_offs, fb_cov = _sample_large_file(fd, file_size)
    if not offsets:
        offsets = fb_offs
    if cov <= 0.0:
        cov = fb_cov
        limits.append(f"file:large_sampled:{MAX_FULL_READ_BYTES}")
    file_nature, chameleon = _classify_nature_with_fallback(head, mid, tail, p.name, file_size)
    seen: set[int] = set()
    for raw_off in offsets[:MAX_CARVED_WINDOWS]:
        off = max(0, min(file_size, int(raw_off)))
        if off in seen or not (win := _read_fd_bounded(fd, CARVED_WINDOW_BYTES, off)):
            continue
        seen.add(off)
        w_ev, w_opq = _inspect_window_bytes(win, p.name, file_size, file_nature, findings, specialists, limits)
        mal_ev, is_opaque = max(mal_ev, w_ev), (is_opaque or w_opq)
    return _fuse_and_build(
        name=p.name, mal_evidence=mal_ev, file_nature=file_nature, chameleon=chameleon,
        coverage_ratio=cov, is_opaque=is_opaque, localized_offsets=offsets,
        peak_py_heap_mib=(peak_mib or round(CARVED_WINDOW_BYTES * 3 / (1024.0 * 1024.0), 3)),
        early_exit=early_exit, provenance=prov, live_proc=live, specialists=specialists,
        findings=findings, limits=limits, source=source, t0=t0,
    )


def deep_probe_file(
    path: str | Path, *, budget_ms: int | None = None, power: str = "auto",
    check_live_proc: bool = True, check_provenance: bool = True, source: str = "user",
) -> dict[str, Any]:
    """Deep zero-execution file inspection with pinned O_NOFOLLOW I/O & streaming."""
    t0, p, limits = time.perf_counter(), (path if isinstance(path, Path) else Path(path)), []
    try:
        with _open_regular_nofollow(p) as fd:
            file_size = int(os.fstat(fd).st_size)
            is_large = file_size > MAX_FULL_READ_BYTES
            prov = verify_file_provenance(p, None if is_large else fd) if check_provenance else dict(_EMPTY_PROV)
            live = check_live_process_linkage(p) if check_live_proc else dict(_EMPTY_LIVE)
            if is_large:
                return _stream_large_file(p, fd, file_size, budget_ms=budget_ms, power=power, prov=prov, live=live, source=source, t0=t0)
            if file_size >= 65536:
                stream_mod = _optional_import("hearthprobe_deep_stream")
                if stream_mod is not None and hasattr(stream_mod, "stream_deep_scan"):
                    try:
                        sres = _call_with_supported_kwargs(stream_mod.stream_deep_scan, p, budget_ms=budget_ms, power=power, block_size=65536, fd=fd)
                        if bool(sres.get("detected", sres.get("threat_detected", False))) and sres.get("localized_offsets"):
                            return _stream_large_file(p, fd, file_size, budget_ms=budget_ms, power=power, prov=prov, live=live, source=source, t0=t0, stream_res=sres)
                    except Exception:
                        pass
            data = _read_fd_bounded(fd, file_size, 0)
            if len(data) < file_size:
                limits.append("file:short_read")
            return _probe_bytes_impl(
                data, name=p.name, check_live_proc=False, check_provenance=False, source=source,
                declared_size=file_size, provenance_override=prov, live_proc_override=live, initial_limits=limits, t0=t0,
            )
    except ValueError:
        limits.append("file:not_regular")
    except OSError as exc:
        limits.append(f"file:read_error:{exc.errno}")
    return _fuse_and_build(
        name=p.name, mal_evidence=0.0, file_nature="unknown", chameleon=False, coverage_ratio=0.0,
        is_opaque=True, localized_offsets=[], peak_py_heap_mib=0.0, early_exit=False,
        provenance=dict(_EMPTY_PROV), live_proc=dict(_EMPTY_LIVE), specialists=[], findings=[],
        limits=limits, source=source, t0=t0,
    )


__all__ = [
    "DeepProbeResult",
    "verify_file_provenance",
    "check_live_process_linkage",
    "run_hearthshell_specialists",
    "deep_probe_bytes",
    "deep_probe_file",
]
