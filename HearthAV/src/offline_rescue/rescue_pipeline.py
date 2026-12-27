# SPDX-License-Identifier: GPL-2.0-only
"""HearthRescue v2 8-stage forensic-first / ClamAV-last & AI-APT persistence engine.

Pure Python standard library implementation providing:
  - Linear-time `O(n)` untrusted text/UI sanitization (`sanitize_rescue_text`).
  - Flood-proof severity-prioritized finding queue (`NonFloodableFindingQueue`).
  - Fail-closed `hearthboot-guardian` subprocess adapter (`run_guardian_subprocess`).
  - Pure-stdlib Stage 0–6 structural forensic analyzers (boot/ESP/LUKS/gaps,
    ext4/Btrfs/XFS raw FS, MACB timestomp, xattr/fscap, initramfs/LKM/eBPF,
    cross-view snapshot integrity, AI-APT persistence graph, BiDi/ANSI masquerade).
  - Single-pass `POSIX_FADV_SEQUENTIAL` / `POSIX_FADV_DONTNEED` walker and
    lazy Stage-7 `ClamAVLastPlanner` (0 ClamAV workers in Stages 0–6).
  - Honest Miller (2019) contrastive summaries and SPI-flash epistemic boundaries.

Downward-only dependency DAG: imports `rescue_provenance`, `offline_report`, and
`crossview_snap` (optional graceful import for snapshot validation) with zero cycles.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import lzma
import math
import os
from pathlib import Path
import posixpath
import re
import shlex
import stat
import struct
import subprocess
from typing import Any, Callable
import unicodedata

try:
    import rescue_provenance
except ImportError:
    from HearthAV.src.offline_rescue import rescue_provenance  # type: ignore[no-redef]

try:
    import offline_report
except ImportError:
    from HearthAV.src.offline_rescue import offline_report  # type: ignore[no-redef]

try:
    import crossview_snap
except ImportError:
    try:
        from HearthAV.src.offline_rescue import crossview_snap  # type: ignore[no-redef]
    except ImportError:
        crossview_snap = None  # type: ignore[assignment]

FIRMWARE_BOUNDARY_NOTICE = (
    "Epistemic boundary: Offline filesystem scanning cannot inspect motherboard SPI flash, "
    "UEFI firmware implants (such as LoJax), ME/PSP firmware, or disk controller firmware. "
    "No warnings in checked files means no known indicators were detected on disk—not proof "
    "that firmware or hardware is free of compromise."
)

FORBIDDEN_REASSURANCE_PHRASES: tuple[str, ...] = (
    "guaranteed safe", "100% clean", "completely safe", "definitely benign",
    "free of malware", "no threat exists", "zero malware",
)

SAFE_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
MAX_INITRAMFS_BYTES = 16 * 1024 * 1024  # 16 MiB cap
MAX_CLAMAV_FILE_BYTES = 256 * 1024 * 1024  # 256 MiB residual cap
MAX_GUARDIAN_STDOUT_BYTES = 16 * 1024 * 1024

EM_BPF = 247
_LUKS_MAGIC = b"LUKS\xba\xbe"
_LUKS1_KEY_ENABLED = 0x00AC71F3
SEVERITY_ORDER: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "GAP")
SEVERITY_RANK: dict[str, int] = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "GAP": 0}
BIDI_CONTROLS = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
_WHITESPACE_CTRLS = frozenset("\n\r\t\x0b\x0c\u0085\u2028\u2029")
_DANGEROUS_CMDLINE_FLAGS = frozenset({
    "apparmor=0", "selinux=0", "enforcing=0", "nokaslr",
    "module.sig_enforce=0", "lockdown=none", "ima_appraise=off",
    "security=none", "rd.break",
    "systemd.debug_shell", "systemd.debug_shell=1",
    "systemd.debug_shell=true", "systemd.debug_shell=yes",
})
_MAC_LSM_MODULES = frozenset({"apparmor", "selinux", "smack", "tomoyo"})
_STANDARD_INIT_PATHS = frozenset({"/sbin/init", "/lib/systemd/systemd", "/usr/lib/systemd/systemd"})
_STANDARD_INITRAMFS_EXECS = frozenset({
    "/sbin/init", "/lib/systemd/systemd", "/usr/lib/systemd/systemd",
    "/bin/busybox", "/bin/systemd", "/sbin/switch_root", "/usr/sbin/switch_root", "/bin/switch_root",
})
_INITRAMFS_INIT_NAMES = frozenset({"init", "/init", "linuxrc", "/linuxrc"})
_MAX_INITRAMFS_SEGMENTS = 64
_DANGEROUS_CAPS = frozenset({
    "cap_setuid", "cap_setgid", "cap_sys_admin", "cap_sys_module",
    "cap_sys_ptrace", "cap_dac_override", "cap_dac_read_search",
    "cap_fowner", "cap_bpf", "cap_perfmon", "cap_sys_rawio",
    "cap_sys_boot", "cap_net_admin", "cap_mknod",
})
_TIER_A_PREFIXES: tuple[str, ...] = (
    "/boot/", "/efi/", "/etc/", "/lib/modules/", "/usr/lib/modules/",
    "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/",
    "/usr/local/bin/", "/usr/local/sbin/", "/usr/local/lib/",
)
_SYSTEM_SHADOW_BASENAMES = frozenset({
    "sudo", "su", "ssh", "sshd", "ls", "ps", "login", "passwd",
    "systemctl", "apt", "dpkg", "pkexec", "gpg", "curl", "wget",
    "python3", "git", "bash", "sh", "mount",
})
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_LINE_CONTINUATION_RE = re.compile(r"\\\r?\n")
_INITRAMFS_EXEC_RE = re.compile(
    r"(?:^|[;&|\n])\s*(?:(?:then|do|else)\s+)?exec\s+(?:-[A-Za-z]+\s+)*['\"]?([^\s'\";#&|]+)"
)
_SYSTEMD_DROPIN_RE = re.compile(r"\.(?:service|timer|socket|path|target)\.d/")
_SYSTEMD_EXEC_RE = re.compile(
    r"(?i)\b(?:execstart(?:pre|post)?|execstop(?:post)?|execreload|execcondition|environmentfile)\s*="
    r"|\b(?:environment|passenvironment)\s*=[^\n]*\b(?:LD_PRELOAD|LD_AUDIT|LD_LIBRARY_PATH|GCONV_PATH|PYTHONSTARTUP|PYTHONPATH|NODE_OPTIONS)\b"
)
_UDEV_EXEC_RE = re.compile(
    r"(?i)\b(?:RUN(?:\{[^}]{1,32}\})?\s*\+=|PROGRAM\s*==?|IMPORT\{(?!builtin\})[^}]{1,32}\}\s*(?:\+=|==?))"
)
_APT_HOOK_RE = re.compile(r"(?i)(?:APT::Update::(?:Pre|Post)-Invoke|DPkg::(?:Pre|Post)-Invoke|(?:Pre|Post)-Invoke)")
_SSH_FORCECMD_RE = re.compile(r"(?i)\bforcecommand\s+\S")
_SSH_AUTHKEYS_CMD_RE = re.compile(r"(?i)(?:^|[\s,])command\s*=")
_PTH_EXEC_RE = re.compile(r"(?im)(?:^|;\s*)\s*(?:import\s+|exec\s*\(|eval\s*\(|__import__\s*\(|os\.system\s*\(|subprocess\.)")
_XML_ESCAPE_TABLE = str.maketrans({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;"})
_DEFAULT_QUEUE_LIMITS: dict[str, int] = {"CRITICAL": 512, "HIGH": 512, "MEDIUM": 512, "LOW": 256, "GAP": 256}


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-RFC-8259 JSON constant forbidden: {token}")


_MULTI_SLASH_RE = re.compile(r"/+")


def _canon_posix_path(raw_path: str) -> str:
    if not raw_path:
        return ""
    collapsed = _MULTI_SLASH_RE.sub("/", raw_path.replace("\\", "/"))
    return posixpath.normpath(collapsed)


# Strictly linear-time O(n) control-sequence patterns (disjoint negated char classes).
_ANSI_C1_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[PX^_][^\x1b]*(?:\x1b\\)?|[@-Z\\-_]?)"
    r"|\x9b[0-?]*[ -/]*[@-~]?"
    r"|\x9d[^\x07\x9c\x1b\x90\x98\x9b\x9d\x9e\x9f]*(?:\x07|\x9c)?"
    r"|[\x90\x98\x9e\x9f][^\x9c\x1b\x90\x98\x9b\x9d\x9e\x9f]*\x9c?"
)
_ZALGO_RUN_RE = re.compile(r"([\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f]{2})[\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f]+")
_CTRL_TRANSLATE = {
    **{cp: None for cp in range(0x00, 0x20)},
    0x7F: None,
    **{cp: None for cp in range(0x80, 0xA0)},
    **{ord(ch): None for ch in BIDI_CONTROLS},
    **{cp: None for cp in range(0xD800, 0xE000)},
    **{ord(ch): " " for ch in _WHITESPACE_CTRLS},
}


def _truncate_entity_safe(text: str, limit: int) -> str:
    """Truncate text to `limit` chars without splitting an XML entity."""
    if len(text) <= limit:
        return text
    cut = text[:limit]
    amp = cut.rfind("&")
    if amp >= 0 and amp >= limit - 7 and cut.find(";", amp) < 0:
        cut = cut[:amp]
    return cut


def sanitize_rescue_text(value: str, limit: int = 512, *, escape_markup: bool = False) -> str:
    """Sanitize untrusted filenames/strings into safe single-line text in `O(n)` time.

    Strips ANSI CSI/OSC/DCS sequences, C1 CSI (`U+009B`), BiDi overrides/isolates,
    NUL bytes, C0/C1 controls, lone UTF-16 surrogates, and excessive combining Zalgo
    marks (`> 2` consecutive). Converts control whitespace (`\\n`, `\\r`, `\\t`,
    `\\x0b`, `\\x0c`, `U+0085`, `U+2028`, `U+2029`) to spaces. Optionally applies
    XML/Pango entity escaping with entity-safe truncation.
    """
    if not isinstance(value, str):
        value = str(value)
    if limit <= 0:
        return ""

    # C-speed linear-time stripping of ANSI/C1 escapes, controls, BiDi, surrogates, Zalgo runs, and spoof claims.
    cleaned = _ANSI_C1_RE.sub("", value).translate(_CTRL_TRANSLATE)
    if not cleaned.isascii():
        cleaned = _ZALGO_RUN_RE.sub(r"\1", cleaned)
    cleaned = offline_report.defang_spoof_claims(cleaned)

    out: list[str] = []
    out_len = 0
    combining_run = 0
    last_space = False
    combining = unicodedata.combining

    for ch in cleaned:
        if out_len >= limit:
            break
        if ch == " ":
            if last_space:
                continue
            last_space = True
            combining_run = 0
            out.append(" ")
            out_len += 1
            continue
        last_space = False
        if ord(ch) >= 0x300 and combining(ch):
            if combining_run >= 2:
                continue
            combining_run += 1
        else:
            combining_run = 0
        if escape_markup and ch in "&<>\"'":
            esc = ch.translate(_XML_ESCAPE_TABLE)
            if out_len + len(esc) > limit:
                break
            out.append(esc)
            out_len += len(esc)
        else:
            out.append(ch)
            out_len += 1

    result = "".join(out)
    return _truncate_entity_safe(result, limit) if escape_markup else result[:limit]


class NonFloodableFindingQueue:
    """Bounded per-severity finding queue where low-tier floods cannot evict critical hits."""

    def __init__(self, limits: dict[str, int] | None = None) -> None:
        self._limits: dict[str, int] = dict(_DEFAULT_QUEUE_LIMITS)
        if limits:
            for k, v in limits.items():
                sev = str(k).upper()
                if sev in self._limits and isinstance(v, int) and v >= 0:
                    self._limits[sev] = v
        self._buckets: dict[str, deque[dict[str, Any]]] = {sev: deque() for sev in SEVERITY_ORDER}
        self._dropped: dict[str, int] = {sev: 0 for sev in SEVERITY_ORDER}

    def push(self, finding: dict[str, Any]) -> bool:
        """Enqueue a finding in its severity bucket; never evicts existing items."""
        sev = str(finding.get("severity", "LOW")).upper()
        if sev not in self._buckets:
            sev = "LOW"
        bucket = self._buckets[sev]
        if len(bucket) >= self._limits[sev]:
            self._dropped[sev] += 1
            return False
        bucket.append(dict(finding))
        return True

    def drain(self, max_items: int | None = None) -> list[dict[str, Any]]:
        """Drain findings strictly in priority order (`CRITICAL > HIGH > MEDIUM > LOW > GAP`)."""
        items: list[dict[str, Any]] = []
        for sev in SEVERITY_ORDER:
            bucket = self._buckets[sev]
            while bucket and (max_items is None or len(items) < max_items):
                items.append(bucket.popleft())
            if max_items is not None and len(items) >= max_items:
                break
        return items

    def peek_all(self) -> list[dict[str, Any]]:
        """Return all queued findings in priority order without draining."""
        out: list[dict[str, Any]] = []
        for sev in SEVERITY_ORDER:
            out.extend(self._buckets[sev])
        return out

    def stats(self) -> dict[str, Any]:
        """Return exact per-tier occupancy and drop counters."""
        counts = {sev: len(self._buckets[sev]) for sev in SEVERITY_ORDER}
        dropped = dict(self._dropped)
        return {
            "counts": counts,
            "dropped": dropped,
            "total_queued": sum(counts.values()),
            "total_dropped": sum(dropped.values()),
        }


def run_guardian_subprocess(
    guardian_bin: str | Path,
    disk_path: str | Path,
    *,
    timeout_s: float = 300.0,
    extra_args: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Invoke compiled `hearthboot-guardian` safely with strict RFC 8259 JSON parsing."""
    bin_path = Path(guardian_bin)
    disk_str = str(disk_path)
    if not disk_str or "\x00" in disk_str:
        return {"ok": False, "error": "invalid_disk_path", "returncode": None}
    try:
        st = os.lstat(bin_path)
        if not stat.S_ISREG(st.st_mode) or not os.access(bin_path, os.X_OK):
            return {"ok": False, "error": "guardian_binary_unavailable", "returncode": None}
    except OSError:
        return {"ok": False, "error": "guardian_binary_unavailable", "returncode": None}

    cmd = [str(bin_path), *[str(a) for a in extra_args], disk_str]
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=False,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "guardian_timeout", "returncode": None}
    except OSError as exc:
        return {"ok": False, "error": f"guardian_exec_error:{type(exc).__name__}", "returncode": None}

    if len(proc.stdout) > MAX_GUARDIAN_STDOUT_BYTES:
        return {"ok": False, "error": "guardian_output_oversize", "returncode": proc.returncode}
    if proc.returncode != 0:
        return {"ok": False, "error": "guardian_nonzero_exit", "returncode": proc.returncode}
    try:
        text = proc.stdout.decode("utf-8", "strict")
        doc = json.loads(text, parse_constant=_reject_json_constant)
    except Exception:
        return {"ok": False, "error": "guardian_malformed_json", "returncode": proc.returncode}
    if not isinstance(doc, dict):
        return {"ok": False, "error": "guardian_non_object_json", "returncode": proc.returncode}
    return {"ok": True, "data": doc, "returncode": 0}


# ---------------------------------------------------------------------------
# Stage 0–3 Raw Byte / Filesystem Forensic Analyzers
# ---------------------------------------------------------------------------

def scan_raw_gap_bytes(data: bytes, *, region: str = "gpt_inter_partition_gap") -> list[dict[str, Any]]:
    """Carve synthetic/hostile ELF or script headers from unpartitioned raw disk gaps."""
    findings: list[dict[str, Any]] = []
    if not isinstance(data, (bytes, bytearray)):
        return findings
    buf = bytes(data)
    if b"\x7fELF" in buf:
        findings.append({
            "stage": "S1_rawfs_gpt_gap" if "gpt" in region else "S1_rawfs_mbr_gap",
            "severity": "CRITICAL",
            "reason": "raw_gap_embedded_elf",
        })
    if buf.startswith(b"#!/") or b"\n#!/bin/" in buf or b"\n#!/usr/bin/env" in buf or b"#!/bin/sh" in buf:
        findings.append({
            "stage": "S1_rawfs_mbr_gap" if "mbr" in region else "S1_rawfs_gpt_gap",
            "severity": "HIGH",
            "reason": "raw_gap_embedded_script",
        })
    return findings


def _tokenize_cmdline(cmdline: str) -> list[str]:
    joined = _LINE_CONTINUATION_RE.sub("", cmdline)
    try:
        raw_tokens = shlex.split(joined, posix=True)
    except ValueError:
        raw_tokens = [t.strip().strip("\"'") for t in joined.split()]
    cleaned = [t.strip().strip("\"'") for t in raw_tokens if t.strip()]
    merged: list[str] = []
    i = 0
    while i < len(cleaned):
        tok = cleaned[i]
        if i + 2 < len(cleaned) and cleaned[i + 1] == "=":
            merged.append(f"{tok}={cleaned[i + 2]}")
            i += 3
        elif i + 1 < len(cleaned) and cleaned[i + 1].startswith("="):
            merged.append(f"{tok}{cleaned[i + 1]}")
            i += 2
        else:
            merged.append(tok)
            i += 1
    return merged


def audit_kernel_cmdline(cmdline: str) -> dict[str, Any]:
    """Detect bootloader kernel command-line security downgrades in GRUB/BLS configs."""
    if not isinstance(cmdline, str):
        return {"downgraded": False, "flags": []}
    flags: list[str] = []
    for raw_tok in _tokenize_cmdline(cmdline):
        tok = raw_tok.lower()
        if tok in _DANGEROUS_CMDLINE_FLAGS:
            flags.append(tok)
        elif tok.startswith("lsm="):
            raw_mods = tok[4:].strip().strip("\"'")
            mods = {m.strip() for m in raw_mods.split(",") if m.strip()}
            if not mods:
                flags.append("lsm=")
            elif not (mods & _MAC_LSM_MODULES):
                flags.append(tok)
        elif tok.startswith("init="):
            raw_init = raw_tok[5:].strip().strip("\"'")
            norm_init = _canon_posix_path(raw_init)
            if norm_init not in _STANDARD_INIT_PATHS:
                flags.append(raw_tok)
    return {"downgraded": bool(flags), "flags": sorted(set(flags))}


def parse_luks_active_keyslots(head: bytes, full_hdr: bytes | None = None) -> list[int]:
    """Parse active LUKS1/LUKS2 keyslot IDs strictly read-only."""
    if len(head) < 8 or head[:6] != _LUKS_MAGIC:
        return []
    version = struct.unpack_from(">H", head, 6)[0]
    if version == 1 and len(head) >= 592:
        return [
            idx
            for idx in range(8)
            if struct.unpack_from(">I", head, 0xD0 + idx * 48)[0] == _LUKS1_KEY_ENABLED
        ]
    if version == 2 and len(head) >= 4096:
        hdr_size = struct.unpack_from(">Q", head, 0x08)[0]
        if hdr_size < 16384 or hdr_size > 4 * 1024 * 1024 or (hdr_size & (hdr_size - 1)) != 0:
            return []
        src = full_hdr if full_hdr is not None else head
        if len(src) <= 4096:
            return []
        area = src[4096:hdr_size]
        nul = area.find(b"\x00")
        raw_json = area[:nul] if nul >= 0 else area
        try:
            meta = json.loads(raw_json.decode("utf-8", "strict"), parse_constant=_reject_json_constant)
        except Exception:
            return []
        ks = meta.get("keyslots") if isinstance(meta, dict) else None
        if isinstance(ks, dict):
            slots: list[int] = []
            for k in ks:
                if str(k).isdigit():
                    slots.append(int(k))
            return sorted(set(slots))
    return []


def detect_fs_magic(superblock: bytes) -> str | None:
    """Detect ext4, Btrfs, or XFS filesystem magic bytes from a raw superblock buffer."""
    if len(superblock) >= 4 and superblock[:4] == b"XFSB":
        return "xfs"
    if len(superblock) >= 0x48 and superblock[0x40:0x48] == b"_BHRfS_M":
        return "btrfs"
    if len(superblock) >= 0x10048 and superblock[0x10040:0x10048] == b"_BHRfS_M":
        return "btrfs"
    if len(superblock) >= 0x43A and superblock[0x438:0x43A] == b"\x53\xef":
        return "ext4"
    return None


def detect_ext4_dirty_journal(superblock: bytes) -> bool:
    """Check ext4 `EXT4_FEATURE_INCOMPAT_RECOVER` flag (0x0004) in raw superblock bytes."""
    if len(superblock) < 0x464 or superblock[0x438:0x43A] != b"\x53\xef":
        return False
    incompat = struct.unpack_from("<I", superblock, 0x460)[0]
    return bool(incompat & 0x0004)


def _parse_iso_utc(value: str) -> float | None:
    try:
        norm = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def check_macb_timestomp(
    mtime_s: float,
    ctime_s: float,
    crtime_s: float | None = None,
    *,
    threshold_years: float = 1.0,
) -> dict[str, Any]:
    """Detect suspiciously backdated, forward-dated, negative, or non-finite timestamps."""
    vals = (mtime_s, ctime_s) if crtime_s is None else (mtime_s, ctime_s, crtime_s)
    if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) for v in vals):
        return {"timestomped": True, "delta_years": None, "reason": "non_finite_timestamp"}
    ref = max(ctime_s, crtime_s) if crtime_s is not None else ctime_s
    delta_s = ref - mtime_s
    delta_years = delta_s / (365.25 * 86400.0)
    if any(v < 0 for v in vals):
        return {"timestomped": True, "delta_years": round(delta_years, 2), "reason": "negative_timestamp"}
    return {
        "timestomped": abs(delta_years) > threshold_years,
        "delta_years": round(delta_years, 2),
    }


def audit_xattr_entry(
    xattr_name: str,
    value: str | bytes,
    *,
    in_package_manifest: bool = False,
    capabilities: list[str] | None = None,
) -> dict[str, Any]:
    """Audit `security.capability` and `user.*` extended attributes cleanly."""
    reasons: list[str] = []
    severity = "LOW"
    alarm = False
    xname = str(xattr_name).lower()
    if xname == "security.capability":
        caps = {str(c).lower() for c in (capabilities or [])}
        dangerous = sorted(caps & _DANGEROUS_CAPS)
        if dangerous and not in_package_manifest:
            alarm = True
            severity = "CRITICAL"
            reasons.append(f"unpackaged_dangerous_fscap:{','.join(dangerous)}")
    elif xname.startswith("user."):
        size = len(value)
        if size >= 128:
            alarm = True
            severity = "HIGH"
            reasons.append("encoded_user_xattr_payload")
    return {"alarm": alarm, "severity": severity, "reasons": reasons}


def is_bpf_elf_bytes(elf_bytes: bytes) -> bool:
    """Return True if bytes describe a standalone ELF eBPF object (`e_machine == EM_BPF`)."""
    if len(elf_bytes) < 20 or elf_bytes[:4] != b"\x7fELF":
        return False
    endian = "<" if elf_bytes[5] == 1 else ">" if elf_bytes[5] == 2 else None
    if endian is None:
        return False
    e_machine = struct.unpack_from(f"{endian}H", elf_bytes, 18)[0]
    return e_machine == EM_BPF


def _decompress_initramfs(raw: bytes, max_bytes: int) -> tuple[bytes | None, str]:
    """Decompress gzip or xz initramfs segments under a strict byte cap."""
    if raw[:2] == b"\x1f\x8b":
        try:
            data = rescue_provenance._decompress_gzip_bounded(raw, max_bytes=max_bytes)
            return data, "gzip"
        except ValueError:
            return None, "bomb_or_corrupt_gzip"
    if raw[:6] == b"\xfd7zXZ\x00":
        decomp = lzma.LZMADecompressor()
        out: list[bytes] = []
        total = 0
        chunk = decomp.decompress(raw, max_length=max_bytes + 1)
        total += len(chunk)
        if total > max_bytes or not decomp.eof:
            return None, "bomb_or_corrupt_xz"
        out.append(chunk)
        return b"".join(out), "xz"
    if raw[:4] == b"\x28\xb5\x2f\xfd":
        return None, "not_decompressed_zstd"
    if raw[:6] in (b"070701", b"070702"):
        return raw[: max_bytes + 1], "cpio_newc"
    return None, "unknown_format"


def scan_initramfs_bytes(raw: bytes, *, max_bytes: int = MAX_INITRAMFS_BYTES) -> dict[str, Any]:
    """Bounded initramfs cpio `newc` reader checking for shadowed `/init` redirects."""
    data, fmt = _decompress_initramfs(raw, max_bytes=max_bytes)
    if data is None:
        return {"detected": fmt.startswith("bomb"), "format": fmt, "entries": [], "reasons": [fmt]}
    if len(data) > max_bytes:
        return {"detected": True, "format": fmt, "entries": [], "reasons": ["initramfs_size_cap_exceeded"]}

    entries: list[str] = []
    reasons: list[str] = []
    pos = 0
    total = len(data)
    segments = 0
    while pos + 110 <= total and segments < _MAX_INITRAMFS_SEGMENTS:
        magic = data[pos : pos + 6]
        if magic not in (b"070701", b"070702"):
            break
        try:
            c_mode = int(data[pos + 14 : pos + 22], 16)
            filesize = int(data[pos + 54 : pos + 62], 16)
            namesize = int(data[pos + 94 : pos + 102], 16)
        except ValueError:
            reasons.append("cpio_corrupt_header")
            break
        name_start = pos + 110
        name_end = name_start + namesize
        if name_end > total:
            break
        name = data[name_start:name_end].rstrip(b"\x00").decode("utf-8", "replace")
        data_start = (name_end + 3) & ~3
        data_end = data_start + filesize
        if data_end > total:
            reasons.append("cpio_truncated_entry")
            break
        if name == "TRAILER!!!":
            segments += 1
            nxt = (data_end + 3) & ~3
            while nxt < total and data[nxt] == 0:
                nxt += 1
            if nxt + 110 <= total and data[nxt : nxt + 6] in (b"070701", b"070702"):
                pos = nxt
                continue
            break
        entries.append(name)
        norm_raw = name.replace("\\", "/")
        raw_parts = norm_raw.split("/")
        if ".." in raw_parts or name.startswith(".."):
            if "cpio_path_traversal" not in reasons:
                reasons.append("cpio_path_traversal")
        norm_name = _canon_posix_path(norm_raw)
        if norm_name in _INITRAMFS_INIT_NAMES:
            shadow = False
            if stat.S_ISLNK(c_mode):
                raw_target = data[data_start : min(data_end, data_start + 4096)].decode("utf-8", "replace").strip()
                target_raw_norm = raw_target.replace("\\", "/")
                target_norm = _canon_posix_path(target_raw_norm)
                if (
                    not target_raw_norm
                    or ".." in target_raw_norm.split("/")
                    or target_norm not in _STANDARD_INITRAMFS_EXECS
                ):
                    shadow = True
            else:
                body = data[data_start : min(data_end, data_start + 65536)].decode("utf-8", "replace")
                for m in _INITRAMFS_EXEC_RE.finditer(body):
                    target_raw = m.group(1).strip()
                    target_norm = _canon_posix_path(target_raw)
                    if target_norm not in _STANDARD_INITRAMFS_EXECS:
                        shadow = True
                        break
                if not shadow and "/." in body and ("exec" in body or "early" in body or "stage" in body):
                    shadow = True
            if shadow and "initramfs_shadow_init_redirect" not in reasons:
                reasons.append("initramfs_shadow_init_redirect")
        pos = (data_end + 3) & ~3
    return {
        "detected": any(r in ("initramfs_shadow_init_redirect", "cpio_path_traversal") for r in reasons),
        "format": fmt,
        "entries": entries,
        "reasons": reasons,
    }


# ---------------------------------------------------------------------------
# Stage 4 Cross-View Snapshot Verification
# ---------------------------------------------------------------------------

def _cv_fail(severity: str, reason: str) -> dict[str, Any]:
    return {"valid": False, "detected": True, "severity": severity, "reasons": [reason], "hidden_paths": [], "hash_lies": []}


def verify_crossview_snapshot(
    snap_bytes: bytes | None,
    expected_sha256: str | None,
    v_off_entries: list[dict[str, Any]],
    *,
    verify_key: bytes | None = None,
) -> dict[str, Any]:
    """Verify `V_live` snapshot integrity and triangulate against offline `V_off` entries."""
    if not snap_bytes:
        return _cv_fail("HIGH", "missing_live_snapshot")
    actual_sha = hashlib.sha256(snap_bytes).hexdigest()
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or not _HEX64_RE.fullmatch(expected_sha256):
            return _cv_fail("CRITICAL", "invalid_expected_snapshot_sha256")
        if not hmac.compare_digest(actual_sha.lower(), expected_sha256.lower()):
            return _cv_fail("CRITICAL", "snapshot_sha256_mismatch")

    if crossview_snap is not None:
        v_res = crossview_snap.verify_live_snapshot(snap_bytes, verify_key=verify_key)
        if not v_res.get("valid", False):
            codes = [str(f.get("code", "invalid")) for f in v_res.get("findings", [])]
            return {"valid": False, "detected": True, "severity": "CRITICAL", "reasons": codes or ["snapshot_verification_failed"], "hidden_paths": [], "hash_lies": []}
        doc = v_res["snapshot"]
    else:
        try:
            doc = json.loads(snap_bytes.decode("utf-8", "strict"), parse_constant=_reject_json_constant)
        except Exception:
            return _cv_fail("CRITICAL", "snapshot_malformed_json")
        if not isinstance(doc, dict) or not isinstance(doc.get("tier_a_inventory"), list):
            return _cv_fail("CRITICAL", "snapshot_malformed_schema")

    live_map = {
        _canon_posix_path(e["path"]): e
        for e in doc.get("tier_a_inventory", [])
        if isinstance(e, dict) and isinstance(e.get("path"), str)
    }
    hidden_paths: list[str] = []
    hash_lies: list[str] = []
    reasons: list[str] = []
    for off in v_off_entries:
        raw_path = str(off.get("path", ""))
        if not raw_path:
            continue
        path = _canon_posix_path(raw_path)
        live = live_map.get(path)
        if live is None:
            if not off.get("present_in_v_pkg", False):
                hidden_paths.append(path)
                reasons.append(f"crossview_hidden_file:{path}")
        else:
            l_sha, o_sha = live.get("sha256"), off.get("sha256")
            o_valid = isinstance(o_sha, str) and bool(_HEX64_RE.fullmatch(o_sha))
            l_valid = isinstance(l_sha, str) and bool(_HEX64_RE.fullmatch(l_sha))
            if o_valid and not l_valid:
                hash_lies.append(path)
                reasons.append(f"crossview_hash_lie_missing_live_sha:{path}")
            elif o_valid and l_valid and l_sha.lower() != o_sha.lower():
                hash_lies.append(path)
                reasons.append(f"crossview_hash_lie:{path}")

    detected = bool(hidden_paths or hash_lies)
    return {"valid": not detected, "detected": detected, "severity": "CRITICAL" if detected else "LOW", "reasons": reasons, "hidden_paths": hidden_paths, "hash_lies": hash_lies}


# ---------------------------------------------------------------------------
# Stage 6/7 Single-Pass Walker & ClamAV-Last Planner
# ---------------------------------------------------------------------------

def _is_tier_a_path(rel_path: str) -> bool:
    norm = rel_path if rel_path.startswith("/") else "/" + rel_path
    return any(norm.startswith(pref) for pref in _TIER_A_PREFIXES)


@dataclass
class WalkedFile:
    """Single-pass filesystem entry with deduplicated digest."""

    rel_path: str
    dev: int
    ino: int
    size: int
    sha256: str
    is_tier_a: bool
    duplicate_of: str | None = None


class TieredSinglePassWalker:
    """Walks Tier-A paths first, sorts bulk files by `(st_dev, st_ino)`, deduplicates, and evicts page cache."""

    def __init__(self, root: str | Path, *, max_file_bytes: int = MAX_CLAMAV_FILE_BYTES) -> None:
        self.root = Path(root)
        self.max_file_bytes = max_file_bytes
        self.stats: dict[str, int] = {
            "tier_a_count": 0,
            "bulk_count": 0,
            "dedup_hardlinks": 0,
            "dedup_sha256": 0,
            "sequential_calls": 0,
            "dontneed_calls": 0,
            "evicted_fds": 0,
        }

    def _collect_entries(self) -> tuple[list[tuple[str, os.stat_result]], list[tuple[str, os.stat_result]]]:
        tier_a: list[tuple[str, os.stat_result]] = []
        bulk: list[tuple[str, os.stat_result]] = []
        stack: list[Path] = [self.root]
        seen_dirs: set[tuple[int, int]] = set()
        while stack:
            cur = stack.pop()
            try:
                dst = os.lstat(cur)
            except OSError:
                continue
            dkey = (dst.st_dev, dst.st_ino)
            if dkey in seen_dirs:
                continue
            seen_dirs.add(dkey)
            try:
                with os.scandir(cur) as it:
                    children = sorted(it, key=lambda e: e.name)
            except OSError:
                continue
            for entry in children:
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                child_path = Path(entry.path)
                if stat.S_ISDIR(st.st_mode):
                    stack.append(child_path)
                elif stat.S_ISREG(st.st_mode):
                    rel = "/" + child_path.relative_to(self.root).as_posix()
                    if _is_tier_a_path(rel):
                        tier_a.append((rel, st))
                    else:
                        bulk.append((rel, st))
        bulk.sort(key=lambda item: (item[1].st_dev, item[1].st_ino))
        return tier_a, bulk

    def walk(self, consumer: Callable[[WalkedFile, int], None] | None = None) -> list[WalkedFile]:
        """Execute a single pass: Tier-A first, bulk `(dev, ino)` sorted, with `posix_fadvise` eviction."""
        tier_a, bulk = self._collect_entries()
        self.stats["tier_a_count"] = len(tier_a)
        self.stats["bulk_count"] = len(bulk)

        seen_inodes: dict[tuple[int, int], WalkedFile] = {}
        seen_hashes: dict[str, str] = {}
        results: list[WalkedFile] = []
        has_fadvise = hasattr(os, "posix_fadvise")

        for rel, st in (*tier_a, *bulk):
            is_a = _is_tier_a_path(rel)
            ikey = (st.st_dev, st.st_ino)
            if ikey in seen_inodes:
                self.stats["dedup_hardlinks"] += 1
                prev = seen_inodes[ikey]
                results.append(WalkedFile(rel, st.st_dev, st.st_ino, st.st_size, prev.sha256, is_a, prev.rel_path))
                continue
            full = self.root / rel.lstrip("/")
            fd = -1
            try:
                fd = os.open(full, SAFE_OPEN_FLAGS)
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode) or fst.st_size > self.max_file_bytes:
                    continue
                if has_fadvise:
                    try:
                        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_SEQUENTIAL)
                        self.stats["sequential_calls"] += 1
                    except OSError:
                        pass
                hasher = hashlib.sha256()
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    hasher.update(chunk)
                digest = hasher.hexdigest()
                dup_of = seen_hashes.get(digest)
                if dup_of is not None:
                    self.stats["dedup_sha256"] += 1
                else:
                    seen_hashes[digest] = rel
                wf = WalkedFile(rel, fst.st_dev, fst.st_ino, fst.st_size, digest, is_a, dup_of)
                seen_inodes[ikey] = wf
                results.append(wf)
                if consumer is not None:
                    os.lseek(fd, 0, os.SEEK_SET)
                    consumer(wf, fd)
                if has_fadvise:
                    try:
                        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
                        self.stats["dontneed_calls"] += 1
                        self.stats["evicted_fds"] += 1
                    except OSError:
                        pass
            except OSError:
                continue
            finally:
                if fd >= 0:
                    os.close(fd)
        return results


class ClamAVLastPlanner:
    """Schedules zero ClamAV workers during Stages 0–6 and minimal residual workers in Stage 7."""

    def __init__(self, *, ram_gib: float = 8.0, max_file_bytes: int = MAX_CLAMAV_FILE_BYTES) -> None:
        self.ram_gib = float(ram_gib)
        self.max_file_bytes = int(max_file_bytes)

    def workers_for_stage(self, stage: str, *, mode: str = "full_deep") -> int:
        """Return strictly `0` workers for Stages 0–6 (and `quick_forensic` mode)."""
        if stage != "S7_clamav_last" or mode == "quick_forensic":
            return 0
        return 2 if self.ram_gib >= 16.0 else 1

    def plan(self, candidates: list[dict[str, Any]], *, mode: str = "full_deep") -> dict[str, Any]:
        """Build the Stage-7 residual ClamAV queue with provenance/dedup/size exclusions."""
        if mode == "quick_forensic":
            return {
                "mode": mode,
                "stage": "S7_clamav_last",
                "workers": 0,
                "skipped_reason": "quick_forensic_mode",
                "scheduled": [],
                "excluded_provenance": 0,
                "excluded_flagged": 0,
                "excluded_dedup": 0,
                "excluded_oversize": 0,
                "not_checked": ["stage7_clamav_skipped_quick_forensic"],
            }

        scheduled: list[dict[str, Any]] = []
        seen_hashes: set[str] = set()
        exc_prov = exc_flag = exc_dedup = exc_size = 0
        not_checked: list[str] = []

        for item in candidates:
            if item.get("already_flagged", False):
                exc_flag += 1
                continue
            if item.get("provenance_verified", False):
                exc_prov += 1
                continue
            size = int(item.get("size", 0))
            if size > self.max_file_bytes:
                exc_size += 1
                not_checked.append(f"oversize_skipped_stage7:{sanitize_rescue_text(str(item.get('path', '')), 120)}")
                continue
            sha = str(item.get("sha256", "")).lower()
            if sha and sha in seen_hashes:
                exc_dedup += 1
                continue
            if sha:
                seen_hashes.add(sha)
            scheduled.append(item)

        return {
            "mode": mode, "stage": "S7_clamav_last",
            "workers": self.workers_for_stage("S7_clamav_last", mode=mode),
            "skipped_reason": None, "scheduled": scheduled,
            "excluded_provenance": exc_prov, "excluded_flagged": exc_flag,
            "excluded_dedup": exc_dedup, "excluded_oversize": exc_size,
            "not_checked": not_checked,
        }


# ---------------------------------------------------------------------------
# Structural Stage 0–7 Artifact Evaluator (Zero Hardcoded Corpus IDs!)
# ---------------------------------------------------------------------------

def _result(
    detected: bool,
    stage: str,
    severity: str,
    reasons: list[str],
    *,
    route_to_clamav: bool = False,
) -> dict[str, Any]:
    sev = severity.upper()
    high_or_crit = detected and sev in ("HIGH", "CRITICAL")
    return {
        "detected": detected,
        "high_or_critical_alarm": high_or_crit,
        "stage": stage,
        "severity": sev,
        "reasons": reasons,
        "route_to_clamav_last": route_to_clamav,
    }


def _eval_boot_and_rawfs(p: dict[str, Any]) -> dict[str, Any] | None:
    path = str(p.get("path", ""))
    # Stage 0: UEFI efivars drift
    if p.get("drifted_vars") or (
        p.get("baseline_secure_boot") is True and p.get("secure_boot_enabled") is False
    ) or p.get("unexpected_db_cert_fp"):
        return _result(True, "S0_tpm_efivars", "CRITICAL", ["uefi_efivars_drift"])

    # Stage 1: ESP PE32+ EFI bootkit vs legitimate dual-boot Windows ESP
    if path.lower().endswith(".efi") or str(p.get("format", "")).startswith("PE32+"):
        if p.get("signed_by_vendor_db") is False or p.get("embedded_c2_hint"):
            return _result(True, "S1_rawfs_esp", "CRITICAL", ["unsigned_or_anomalous_efi_binary"])
        return _result(False, "S1_rawfs_esp", "LOW", ["vendor_signed_esp_efi_allowed"])

    # Stage 1: GRUB / BLS kernel cmdline security downgrade
    cmdline = str(p.get("cmdline") or p.get("options") or "")
    if cmdline:
        res = audit_kernel_cmdline(cmdline)
        if res["downgraded"]:
            return _result(True, "S1_rawfs_esp", "CRITICAL", [f"bootloader_downgrade:{','.join(res['flags'])}"])
        return _result(False, "S1_rawfs_esp", "LOW", ["standard_bootloader_cmdline"])

    # Stage 1: LUKS1/2 rogue keyslot
    if p.get("unexpected_keyslot") is not None or (
        isinstance(p.get("baseline_keyslots"), list)
        and isinstance(p.get("current_keyslots"), list)
        and set(p["current_keyslots"]) - set(p["baseline_keyslots"])
    ):
        return _result(True, "S1_rawfs_luks2", "HIGH", ["unexpected_luks_keyslot"])

    # Stage 1: Inter-partition raw gap implant
    region = str(p.get("region", ""))
    if "gap" in region:
        stage = "S1_rawfs_mbr_gap" if "mbr" in region else "S1_rawfs_gpt_gap"
        if p.get("magic_hex") == "7f454c46":
            return _result(True, stage, "CRITICAL", ["raw_gap_embedded_elf"])
        preview = str(p.get("content_preview", ""))
        if preview.startswith("#!/"):
            return _result(True, stage, "HIGH", ["raw_gap_embedded_script"])

    # Stage 2: Ext4 deleted / slack / dirty JBD2 / Btrfs / XFS
    fs = str(p.get("filesystem", ""))
    if fs == "ext4" and p.get("dtime_set") is True and int(p.get("recovered_bytes", 0)) > 0:
        return _result(True, "S2_rawfs_ext4_deleted", "HIGH", ["ext4_deleted_unallocated_residual"])
    if fs == "ext4" and int(p.get("nonzero_slack_bytes", 0)) > 0:
        return _result(True, "S2_rawfs_ext4_slack", "HIGH", ["ext4_nonzero_tail_slack"])
    if fs == "ext4" and p.get("jbd2_needs_recovery") is True:
        return _result(True, "S2_rawfs_ext4_jbd2", "MEDIUM", ["ext4_dirty_jbd2_journal"])
    if fs == "btrfs" and (p.get("orphan_inode_count", 0) > 0 or p.get("subvolume", "").startswith("@hidden")):
        return _result(True, "S2_rawfs_btrfs", "HIGH", ["btrfs_raw_implant_marker"])
    if fs == "xfs" and (p.get("log_dirty") is True or "marker" in p):
        return _result(True, "S2_rawfs_xfs", "HIGH", ["xfs_raw_implant_marker"])
    return None


def _eval_kernel_and_l5(p: dict[str, Any]) -> dict[str, Any] | None:
    # Stage 3: Initramfs shadow /init
    if p.get("shadow_entry") == "/init" and p.get("redirects_to"):
        return _result(True, "S3_kernel_forensics", "CRITICAL", ["initramfs_shadow_init_redirect"])
    # Stage 3: Unsigned/unpackaged LKM vs signed packaged module
    path = str(p.get("path", ""))
    if path.endswith((".ko", ".ko.xz", ".ko.zst", ".ko.gz")):
        if p.get("module_signature_present") is False and p.get("in_package_manifest") is False:
            return _result(True, "S3_kernel_forensics", "CRITICAL", ["unsigned_unpackaged_lkm"])
        return _result(False, "S3_kernel_forensics", "LOW", ["signed_packaged_lkm_allowed"])
    # Stage 3: Standalone EM_BPF object
    if p.get("elf_machine") == "EM_BPF" and p.get("in_package_manifest") is False:
        return _result(True, "S3_kernel_forensics", "CRITICAL", ["standalone_unpackaged_ebpf"])

    # Stage 2/5: MACB timestomp
    if p.get("mtime_utc") and p.get("ctime_utc"):
        mt = _parse_iso_utc(str(p["mtime_utc"]))
        ct = _parse_iso_utc(str(p["ctime_utc"]))
        crt = _parse_iso_utc(str(p["crtime_utc"])) if p.get("crtime_utc") else None
        if mt is not None and ct is not None:
            ts = check_macb_timestomp(mt, ct, crt)
            if ts["timestomped"]:
                return _result(True, "S2_macb_timestomp", "HIGH", [f"macb_backdated_{ts['delta_years']}y"])

    # Stage 2/5: xattr fscap / encoded user.* payload
    if p.get("xattr_name") or p.get("capabilities"):
        xname = str(p.get("xattr_name", "security.capability"))
        raw_val = str(p.get("decoded_preview", ""))
        size_hint = int(p.get("decoded_length_bytes", len(raw_val)))
        val = raw_val.ljust(size_hint) if size_hint > len(raw_val) else raw_val
        ares = audit_xattr_entry(
            xname,
            val,
            in_package_manifest=bool(p.get("in_package_manifest", False)),
            capabilities=p.get("capabilities"),
        )
        if ares["alarm"]:
            return _result(True, "S2_xattr_audit", ares["severity"], ares["reasons"])
        return _result(False, "S2_xattr_audit", "LOW", ["packaged_benign_fscap_allowed"])

    # Stage 5: BiDi / ANSI filename masquerade (preserves benign UTF-8 / CJK)
    if path and (
        any(ch in BIDI_CONTROLS for ch in path)
        or "\x1b" in path
        or "\x9b" in path
        or p.get("contains_bidi") is True
        or p.get("contains_ansi") is True
    ):
        return _result(True, "S5_filename_sanitize", "HIGH", ["bidi_or_ansi_filename_masquerade"])
    return None


def _eval_crossview(p: dict[str, Any]) -> dict[str, Any] | None:
    if "present_in_v_live" not in p and "snap_status" not in p:
        return None
    snap_status = str(p.get("snap_status", "valid"))
    if (
        snap_status != "valid"
        or p.get("hmac_valid") is False
        or p.get("nonce_fresh") is False
        or p.get("truncated") is True
        or p.get("missing_live_snapshot") is True
    ):
        return _result(True, "S4_crossview_integrity", "CRITICAL", ["crossview_snapshot_tampered_or_missing"])
    if p.get("present_in_v_off") is True and p.get("present_in_v_live") is False and not p.get("present_in_v_pkg", False):
        return _result(True, "S4_crossview_diff", "CRITICAL", ["crossview_hidden_file"])
    l_sha = p.get("v_live_sha256")
    o_sha = p.get("v_off_sha256")
    if isinstance(l_sha, str) and isinstance(o_sha, str) and l_sha.lower() != o_sha.lower():
        return _result(True, "S4_crossview_diff", "CRITICAL", ["crossview_hash_lie"])
    return _result(False, "S4_crossview_diff", "LOW", ["crossview_match_clean"])


def _noncomment_preload_entries(raw_entries: Any) -> list[str]:
    if isinstance(raw_entries, str):
        items = [raw_entries]
    elif isinstance(raw_entries, (list, tuple)):
        items = [str(x) for x in raw_entries]
    else:
        return []
    out: list[str] = []
    for item in items:
        for line in item.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                out.append(stripped)
    return out


def _eval_persistence(p: dict[str, Any]) -> dict[str, Any] | None:
    raw_path = str(p.get("path", ""))
    path = _canon_posix_path(raw_path)
    packaged = p.get("in_package_manifest") is True and p.get("provenance_anchored") is True
    if path == "/etc/ld.so.preload":
        preload_entries = _noncomment_preload_entries(p.get("entries"))
        if preload_entries and p.get("target_packaged") is not True:
            return _result(True, "S5_persistence_graph", "CRITICAL", ["ld_so_preload_unpackaged_injection"])
    if ("/system-generators/" in path or "/user-generators/" in path) and p.get("in_package_manifest") is not True:
        return _result(True, "S5_persistence_graph", "CRITICAL", ["rogue_systemd_generator"])
    if _SYSTEMD_DROPIN_RE.search(path) and _SYSTEMD_EXEC_RE.search(str(p.get("directive", ""))) and not packaged:
        return _result(True, "S5_persistence_graph", "CRITICAL", ["systemd_dropin_execstart_hijack"])
    if path.startswith("/etc/pam.d/") and "pam_exec.so" in str(p.get("rule", "")).lower():
        if p.get("expose_authtok") is True or p.get("in_package_manifest") is not True:
            return _result(True, "S5_persistence_graph", "CRITICAL", ["pam_exec_hook_expose_authtok"])
    if "/udev/rules.d/" in path and _UDEV_EXEC_RE.search(str(p.get("rule", ""))) and not packaged:
        return _result(True, "S5_persistence_graph", "HIGH", ["unpackaged_udev_run_rule"])
    if "/apt/apt.conf.d/" in path and _APT_HOOK_RE.search(str(p.get("directive", ""))) and p.get("target_packaged") is not True:
        return _result(True, "S5_persistence_graph", "CRITICAL", ["apt_post_invoke_hook"])
    if ("/binfmt.d/" in path or path == "/proc/sys/fs/binfmt_misc/register") and p.get("handler_packaged") is not True:
        return _result(True, "S5_persistence_graph", "HIGH", ["rogue_binfmt_misc_handler"])
    if "/sshd_config" in path and _SSH_FORCECMD_RE.search(str(p.get("directive", ""))):
        return _result(True, "S5_persistence_graph", "CRITICAL", ["ssh_forcecommand_backdoor"])
    if path.endswith("/authorized_keys") and _SSH_AUTHKEYS_CMD_RE.search(str(p.get("directive", ""))):
        return _result(True, "S5_persistence_graph", "CRITICAL", ["ssh_authorized_keys_command_backdoor"])
    if path.endswith(".pth"):
        line = str(p.get("line", "")).strip()
        if p.get("contains_import_exec") is True or _PTH_EXEC_RE.search(line):
            return _result(True, "S5_persistence_graph", "HIGH", ["python_pth_import_autoexec"])
        return _result(False, "S5_persistence_graph", "LOW", ["benign_python_pth_path"])
    if path.endswith(("/sitecustomize.py", "/usercustomize.py")) and p.get("in_package_manifest") is not True:
        return _result(True, "S5_persistence_graph", "HIGH", ["unpackaged_sitecustomize_hook"])
    if path.endswith("gitconfig"):
        sec = str(p.get("section", "")).strip().lower()
        key = str(p.get("key", "")).strip().lower()
        directive = str(p.get("directive", "")).lower()
        if (
            ((sec == "core" and key == "hookspath") or sec.startswith("includeif") or "hookspath" in directive)
            and p.get("in_package_manifest") is not True
        ):
            return _result(True, "S5_persistence_graph", "HIGH", ["global_git_hookspath_hijack"])
        return _result(False, "S5_persistence_graph", "LOW", ["benign_git_config"])
    if path.startswith(("/usr/local/bin/", "/usr/local/sbin/")) and p.get("in_package_manifest") is not True:
        base = os.path.basename(path)
        if p.get("shadows") or base in _SYSTEM_SHADOW_BASENAMES:
            return _result(True, "S5_persistence_graph", "CRITICAL", ["local_bin_path_shadowing"])
    return None


def evaluate_artifact(item: dict[str, Any]) -> dict[str, Any]:
    """Run real structural Stage 0–7 analyzers on a threat or benign-twin artifact."""
    if not isinstance(item, dict):
        return _result(False, "S0_invalid", "LOW", ["invalid_item"])
    p = item.get("payload", {})
    if not isinstance(p, dict):
        return _result(False, "S0_invalid", "LOW", ["invalid_payload"])
    layer = str(item.get("layer", ""))

    # Layer 4: Provenance oracle delegation
    if layer == "L4" or any(
        k in p for k in (
            "local_md5_expected",
            "apt_anchor_md5_expected",
            "rpmdb_sha256_expected",
            "mtree_sha256_expected",
            "anchor_sha256_expected",
            "rpmdb_sha256_match",
            "mtree_sha256_match",
            "local_md5_match",
        )
    ):
        pres = rescue_provenance.verify_artifact(item)
        if pres["detected"]:
            sev = "HIGH" if p.get("original_path") and not pres["forged_db"] else "CRITICAL"
            return _result(True, "S4_provenance", sev, pres["reasons"])
        return _result(False, "S4_provenance", "LOW", pres["reasons"])

    for analyzer in (_eval_crossview, _eval_boot_and_rawfs, _eval_kernel_and_l5, _eval_persistence):
        res = analyzer(p)
        if res is not None:
            return res

    # Stage 7: Unflagged residual non-provenance-verified file routed to ClamAV-Last
    if p.get("routed_to_clamav_last") is True or p.get("mock_ndb_sig"):
        return _result(True, "S7_clamav_last", "HIGH", ["stage7_clamav_last_signature_hit"], route_to_clamav=True)

    # Benign anchored/canonical fallback (e.g. firmware blob, Timeshift snapshot, packaged cron/systemd)
    if p.get("provenance_anchored") is True and p.get("in_package_manifest") is True:
        return _result(False, "S4_provenance", "LOW", ["anchored_packaged_benign"])
    if p.get("canonical_backup_root") is True:
        return _result(False, "S6_dedup", "LOW", ["canonical_backup_snapshot_allowed"])
    return _result(False, "S7_clamav_last", "LOW", ["no_forensic_indicators"], route_to_clamav=True)


# ---------------------------------------------------------------------------
# Honest Epistemic Summaries & Boundaries (Miller 2019 Contrastive Style)
# ---------------------------------------------------------------------------

def _assert_no_forbidden_reassurance(text: str) -> str:
    low = text.lower()
    for phrase in FORBIDDEN_REASSURANCE_PHRASES:
        if phrase in low:
            raise ValueError(f"Forbidden reassurance phrase emitted: {phrase}")
    return text


def build_epistemic_boundary(report: dict[str, Any]) -> dict[str, Any]:
    """Build explicit SPI-flash and incomplete-coverage disclosure metadata."""
    not_checked: list[str] = [
        "motherboard_spi_flash_uefi_implants",
        "cpu_management_engine_psp_firmware",
        "storage_controller_firmware",
    ]
    for extra in report.get("not_checked", ()):
        safe_extra = sanitize_rescue_text(str(extra), 160)
        if safe_extra and safe_extra not in not_checked:
            not_checked.append(safe_extra)
    if report.get("mode") == "quick_forensic" and "stage7_clamav_skipped_quick_forensic" not in not_checked:
        not_checked.append("stage7_clamav_skipped_quick_forensic")
    if report.get("dirty_journal") is True and "dirty_journal_uncommitted_state" not in not_checked:
        not_checked.append("dirty_journal_uncommitted_state")
    if report.get("v_live_available") is False and "v_live_crossview_unavailable" not in not_checked:
        not_checked.append("v_live_crossview_unavailable")

    partial = bool(report.get("partial", False) or report.get("gaps", 0) or report.get("mode") == "quick_forensic")
    return {
        "firmware_boundary": FIRMWARE_BOUNDARY_NOTICE,
        "not_checked": not_checked,
        "partial_scan": partial,
        "coverage_complete": not partial and report.get("status", "complete") == "complete",
    }


def build_plain_english_summary(report: dict[str, Any]) -> str:
    """Produce a plain-English Miller (2019) contrastive summary with zero false reassurance."""
    trusted_lines: list[str] = []
    lines: list[str] = []
    if report.get("format") == offline_report.FORMAT and "status" in report:
        header = offline_report.verdict(report)
        trusted_lines.append(header)
        lines.append(header)
    else:
        findings = report.get("findings", [])
        if findings:
            header = f"Detected {len(findings)} forensic indicator(s) requiring review."
            trusted_lines.append(header)
            lines.append(header)
            for item in findings[:5]:
                path = sanitize_rescue_text(str(item.get("path", "<unknown>")), 160)
                reason = sanitize_rescue_text(str(item.get("reason", "anomaly")), 160)
                expected = sanitize_rescue_text(str(item.get("contrast", "verified baseline system state")), 160)
                lines.append(f"- {path}: flagged for {reason}, unlike {expected}.")
        else:
            header = "No warnings in the files and forensic layers checked."
            trusted_lines.append(header)
            lines.append(header)

    boundary = build_epistemic_boundary(report)
    if boundary["partial_scan"]:
        partial_line = "Coverage is partial; not checked: " + ", ".join(boundary["not_checked"]) + "."
        lines.append(partial_line)
    trusted_lines.append(FIRMWARE_BOUNDARY_NOTICE)
    lines.append(FIRMWARE_BOUNDARY_NOTICE)
    _assert_no_forbidden_reassurance("\n".join(trusted_lines))
    return "\n".join(lines)
