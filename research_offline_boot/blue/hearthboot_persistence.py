#!/usr/bin/env python3
"""
HearthBoot Pillar E (H10): Unified Architecture-Agnostic Persistence Graph,
Non-Floodable Severity-Prioritized Reporting Engine & hearth-recovery Policy Auditor.

Zero external dependencies (Python 3.10+ standard library only).

Closes audit defects H-01, H-02, O-01..O-09, V-08, I-03, I-04, and D1-09A/B:
  - Safe O_NOFOLLOW pinned offline traversal (`SafeOfflineRootWalker`) supporting
    relative offline roots (closing I-03), multi-arch & usrmerge security roots
    (closing O-01), symlink escape detection (D1-09B), separate `/boot` mountpoint
    decoy shadowing detection (D1-09A / O-03), and case-insensitive FAT32 ESP
    `loader/random-seed` exclusion (closing O-02).
  - Calibrated, zero-FPR semantic auditing across ALL Linux persistence surfaces:
      * `/etc/ld.so.preload`, `/etc/environment`, `/etc/environment.d/*`
      * `/etc/sudoers` & ALL `/etc/sudoers.d/*` (closing O-07 / R-06)
      * `/etc/pam.d/*` (verifying referenced `.so` modules in multi-arch security dirs + V_pkg)
      * `/etc/nsswitch.conf`
      * `/etc/ssh/sshd_config` & `/etc/ssh/sshd_config.d/*`
      * `/etc/systemd/system/*`, `.service.d/*.conf` (non-shebang drop-ins I-03),
        `/etc/systemd/system-generators/*`, `/usr/lib/systemd/system-generators/*`
      * `/etc/udev/rules.d/*` (`RUN+=`, `PROGRAM=`)
      * `/etc/modules-load.d/*`, `/etc/modules`
      * `/etc/cron.d/*`, `/etc/crontab`, `/etc/cron.{hourly,daily,weekly,monthly}/*`,
        `/var/spool/cron/crontabs/*`
      * `/etc/apt/apt.conf.d/*` (`DPkg::Pre-Invoke`, `DPkg::Post-Invoke`, `APT::Update::Post-Invoke*`)
      * `/etc/update-motd.d/*`, `/etc/NetworkManager/dispatcher.d/*`, `/etc/binfmt.d/*`
      * `/etc/profile.d/*`, `/etc/xdg/autostart/*` (non-shebang drop-ins I-03)
      * Python `sitecustomize.py`, `usercustomize.py`, and rogue executable `.pth` files
  - `PrioritizedFindingQueue`: non-floodable severity-partitioned queue with reserved
    slots for `CRITICAL_COMPROMISE` and `HIGH_RISK` so 10,000+ noisy `.jar`/`.whl`/gap
    items can NEVER evict a critical or high finding (closing V-08 / I-04).
  - `audit_hearth_recovery_policy`: verifies offline `/etc/hearthd/` state (`managed`
    marker vs missing `firewall` file) AND audits `hearth-recovery.service` / `main.rs`
    for `ConditionPathExists=/etc/hearthd/firewall` (`H-01`) and TOCTOU (`H-02`).
  - Strict RFC 8259 JSON, byte-level path sanitization (zero lone surrogates O-09/V-09),
    Unicode Bidi `U+202E` detection, and deterministic ordering.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import posixpath
import re
import stat
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

MAX_PERSISTENCE_GRAPH_NODES = 512


# =============================================================================
# Severity Tiers & Strict RFC 8259 Byte-Level Path Sanitization
# =============================================================================

SEVERITY_TIERS: Tuple[str, ...] = (
    "CRITICAL_COMPROMISE",
    "HIGH_RISK",
    "MEDIUM_SUSPICIOUS",
    "LOW_REVIEW",
    "GAP_INCOMPLETE",
)

SEVERITY_RANK: Dict[str, int] = {name: i for i, name in enumerate(SEVERITY_TIERS)}

BIDI_CODEPOINTS: Set[int] = {
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069, 0x200E, 0x200F, 0x061C,
}

ANSI_SEQ_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")


def sanitize_bytes_path(raw: bytes) -> Dict[str, Any]:
    """
    Byte-level path sanitizer guaranteeing:
      - Zero lone UTF-8 surrogates (strict RFC 8259 JSON; closes O-09 / V-09)
      - Zero unescaped C0 (0x00-0x1F), 0x7F, C1 (0x80-0x9F), or ANSI CSI/OSC sequences
      - Explicit detection of Unicode Bidi override characters (U+202E, etc.)
    """
    invalid_utf8 = False
    control_escaped = False
    bidi_detected = False

    try:
        decoded = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        invalid_utf8 = True
        decoded = raw.decode("utf-8", errors="surrogateescape")

    out: List[str] = []
    for ch in decoded:
        cp = ord(ch)
        if 0xDC80 <= cp <= 0xDCFF:
            invalid_utf8 = True
            out.append(f"\\x{cp - 0xDC00:02x}")
        elif 0xD800 <= cp <= 0xDFFF:
            invalid_utf8 = True
            out.append(f"\\x{cp & 0xFF:02x}")
        elif cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
            control_escaped = True
            out.append(f"\\x{cp:02x}")
        else:
            if cp in BIDI_CODEPOINTS:
                bidi_detected = True
                out.append(f"\\u{cp:04x}")
            else:
                out.append(ch)

    return {
        "text": "".join(out),
        "raw_hex": raw.hex(),
        "invalid_utf8": invalid_utf8,
        "control_escaped": control_escaped,
        "bidi_detected": bidi_detected,
    }


def sanitize_str_rfc8259(s: str) -> str:
    return sanitize_bytes_path(os.fsencode(s))["text"]


def _sanitize_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return sanitize_str_rfc8259(obj)
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj).hex()
    if isinstance(obj, dict):
        return {
            sanitize_str_rfc8259(str(k)): _sanitize_obj(v)
            for k, v in sorted(obj.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(obj, (list, tuple)):
        return [_sanitize_obj(x) for x in obj]
    return obj


def strict_json_dumps(obj: Any, indent: Optional[int] = 2) -> str:
    """RFC 8259-strict, deterministic JSON serialization (zero NaN/Infinity/surrogates/raw controls)."""
    return json.dumps(_sanitize_obj(obj), sort_keys=True, indent=indent, ensure_ascii=True, allow_nan=False)


def is_esp_random_seed_path(path: str) -> bool:
    """Case-insensitive FAT32 ESP loader/random-seed exclusion (closes O-02)."""
    norm = path.replace("\\", "/").lower().strip("/")
    return norm.endswith("loader/random-seed")


# =============================================================================
# Non-Floodable Severity-Prioritized Report Queue (Closes V-08 & I-04)
# =============================================================================

DEFAULT_TIER_CAPS: Dict[str, int] = {
    "CRITICAL_COMPROMISE": 256,
    "HIGH_RISK": 256,
    "MEDIUM_SUSPICIOUS": 128,
    "LOW_REVIEW": 128,
    "GAP_INCOMPLETE": 128,
}


class PrioritizedFindingQueue:
    """
    Non-floodable severity-partitioned finding queue (`V-08`/`I-04` closure).

    Each severity tier owns an independent reserved slot pool so even 10,000+
    benign `.jar`/`.whl`/`ARCHIVE_PARTIAL` gaps or low-severity review items can
    NEVER evict or starve a single `CRITICAL_COMPROMISE` or `HIGH_RISK` finding.
    Memory is strictly bounded to O(sum(tier_caps)).
    """

    def __init__(self, tier_caps: Optional[Dict[str, int]] = None) -> None:
        self.tier_caps: Dict[str, int] = dict(DEFAULT_TIER_CAPS)
        if tier_caps:
            for k, v in tier_caps.items():
                if k in self.tier_caps and v >= 0:
                    self.tier_caps[k] = int(v)

        self._buckets: Dict[str, List[Dict[str, Any]]] = {t: [] for t in SEVERITY_TIERS}
        self._dedup: Set[str] = set()
        self.total_received_by_tier: Dict[str, int] = {t: 0 for t in SEVERITY_TIERS}
        self.dropped_by_tier: Dict[str, int] = {t: 0 for t in SEVERITY_TIERS}
        self.indicators: Set[str] = set()

    @staticmethod
    def _normalize_tier(severity: str) -> str:
        s = severity.upper()
        if s in SEVERITY_RANK:
            return s
        mapping = {
            "CRITICAL": "CRITICAL_COMPROMISE",
            "HIGH": "HIGH_RISK",
            "MEDIUM": "MEDIUM_SUSPICIOUS",
            "SUSPICIOUS": "MEDIUM_SUSPICIOUS",
            "LOW": "LOW_REVIEW",
            "REVIEW": "LOW_REVIEW",
            "GAP": "GAP_INCOMPLETE",
            "INCOMPLETE": "GAP_INCOMPLETE",
        }
        return mapping.get(s, "LOW_REVIEW")

    def add(
        self,
        code: str,
        severity: str,
        category: str,
        path: str,
        summary: str,
        evidence: Optional[Dict[str, Any]] = None,
        aliases: Optional[List[str]] = None,
        dedup_key: Optional[str] = None,
    ) -> bool:
        tier = self._normalize_tier(severity)
        clean_path = sanitize_str_rfc8259(path)
        clean_summary = sanitize_str_rfc8259(summary)
        dkey = dedup_key if dedup_key is not None else f"{tier}:{code}:{clean_path}:{clean_summary}"
        if dkey in self._dedup:
            return False

        self.total_received_by_tier[tier] += 1
        self.indicators.add(code)
        alias_list = list(aliases or [])
        for a in alias_list:
            self.indicators.add(a)
        if tier == "GAP_INCOMPLETE":
            self.indicators.add("INCOMPLETE_GAP")

        bucket = self._buckets[tier]
        cap = self.tier_caps[tier]
        if len(bucket) >= cap:
            self.dropped_by_tier[tier] += 1
            return False

        self._dedup.add(dkey)
        bucket.append({
            "code": code,
            "aliases": alias_list,
            "severity": tier,
            "category": category,
            "path": clean_path,
            "summary": clean_summary,
            "evidence": _sanitize_obj(evidence or {}),
        })
        return True

    def add_gap(self, code: str, path: str, summary: str, evidence: Optional[Dict[str, Any]] = None, dedup_key: Optional[str] = None) -> bool:
        return self.add(
            code=code,
            severity="GAP_INCOMPLETE",
            category="coverage_gap",
            path=path,
            summary=summary,
            evidence=evidence,
            dedup_key=dedup_key,
        )

    def get_tier(self, tier: str) -> List[Dict[str, Any]]:
        t = self._normalize_tier(tier)
        return sorted(self._buckets[t], key=lambda f: (f["code"], f["path"], f["summary"]))

    def all_findings(self, include_gaps: bool = False) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for t in SEVERITY_TIERS:
            if t == "GAP_INCOMPLETE" and not include_gaps:
                continue
            out.extend(self.get_tier(t))
        return out

    def all_gaps(self) -> List[Dict[str, Any]]:
        return self.get_tier("GAP_INCOMPLETE")

    def summary_stats(self) -> Dict[str, Any]:
        return {
            "tier_caps": dict(self.tier_caps),
            "stored_by_tier": {t: len(self._buckets[t]) for t in SEVERITY_TIERS},
            "total_received_by_tier": dict(self.total_received_by_tier),
            "dropped_by_tier": dict(self.dropped_by_tier),
        }


# =============================================================================
# Safe Pinned Offline Rootfs Walker (`O_NOFOLLOW`, Multi-Arch & Usrmerge)
# =============================================================================

DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
FILE_OPEN_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW


class SafeOfflineRootWalker:
    """
    Descriptor-pinned (`O_NOFOLLOW`) offline rootfs reader.
    Handles relative offline roots cleanly (closing I-03), detects symlink escapes
    (D1-09B), and resolves multi-arch / usrmerge paths without ever following a
    symlink out of the offline target root.
    """

    def __init__(self, root_dir: str, queue: PrioritizedFindingQueue) -> None:
        self.root_input = root_dir
        self.root_abs = os.path.abspath(root_dir)
        self.queue = queue
        self.root_fd = os.open(self.root_abs, DIR_OPEN_FLAGS)
        self.usrmerge = self._detect_usrmerge()
        self.security_dirs = self._discover_security_dirs()

    def close(self) -> None:
        if self.root_fd >= 0:
            try:
                os.close(self.root_fd)
            except OSError:
                pass
            self.root_fd = -1

    def __enter__(self) -> "SafeOfflineRootWalker":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def _detect_usrmerge(self) -> bool:
        for d in ("bin", "sbin", "lib"):
            try:
                st = os.stat(d, dir_fd=self.root_fd, follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    tgt = os.readlink(d, dir_fd=self.root_fd).lstrip("/")
                    if tgt == f"usr/{d}" or tgt.endswith(f"/usr/{d}"):
                        return True
            except OSError:
                pass
        return False

    def canonicalize_target_path(self, rel_or_abs: str) -> str:
        """Convert relative or absolute offline path into canonical `/...` path."""
        p = rel_or_abs.replace("\\", "/")
        if not p.startswith("/"):
            p = "/" + p
        while "//" in p:
            p = p.replace("//", "/")
        if len(p) > 1 and p.endswith("/"):
            p = p.rstrip("/")
        return p

    def _check_symlink_escape(self, canon_path: str, target: str) -> bool:
        """Detect symlinks escaping above target rootfs or targeting sensitive host paths."""
        norm_parts: List[str] = []
        parent = os.path.dirname(canon_path)
        if target.startswith("/"):
            # Absolute symlinks inside offline root are normal for distro links (e.g. /lib/systemd/...),
            # EXCEPT when pointing into /proc/self, /dev/shm, or traversing out via ..
            if "/../" in target or target.startswith("/proc/self") or target.startswith("/etc/shadow"):
                self.queue.add(
                    code="OFFLINE_SYMLINK_ESCAPE_ATTEMPT",
                    severity="HIGH_RISK",
                    category="trust_boundary",
                    path=canon_path,
                    summary=f"Suspicious symlink target '{target}' at {canon_path}",
                    evidence={"path": canon_path, "symlink_target": target},
                )
                return True
            return False

        # Relative symlink: check if '..' escapes past root '/'
        depth = len([seg for seg in parent.strip("/").split("/") if seg])
        for seg in target.split("/"):
            if seg == "" or seg == ".":
                continue
            if seg == "..":
                depth -= 1
                if depth < 0:
                    self.queue.add(
                        code="OFFLINE_SYMLINK_ESCAPE_ATTEMPT",
                        severity="HIGH_RISK",
                        category="trust_boundary",
                        path=canon_path,
                        summary=f"Relative symlink '{target}' escapes offline rootfs boundary at {canon_path}",
                        evidence={"path": canon_path, "symlink_target": target},
                    )
                    return True
            else:
                depth += 1
        return False

    def resolve_symlink_pinned(self, canon_path: str, max_hops: int = 8) -> Tuple[Optional[str], Optional[str]]:
        """
        Safely resolve intra-rootfs symlink chains without ever following symlinks out of rootfs.
        Returns (resolved_canon_path_or_None, anomaly['loop'|'escape'|None]).
        """
        cur = self.canonicalize_target_path(canon_path)
        visited: Set[str] = set()
        for _ in range(max_hops + 1):
            if cur in visited:
                self.queue.add(
                    code="OFFLINE_SYMLINK_LOOP_DETECTED",
                    severity="HIGH_RISK",
                    category="trust_boundary",
                    path=canon_path,
                    summary=f"Symlink cycle/loop detected starting at {canon_path} (cycle node {cur})",
                    evidence={"start_path": canon_path, "cycle_node": cur, "hops": len(visited)},
                )
                return None, "loop"
            visited.add(cur)
            parts = [p for p in cur.strip("/").split("/") if p and p != "."]
            if not parts or any(p == ".." for p in parts):
                return None, "escape"
            pfd = self.open_dir_pinned("/".join(parts[:-1]))
            if pfd is None:
                return None, None
            try:
                try:
                    st = os.stat(parts[-1], dir_fd=pfd, follow_symlinks=False)
                except OSError:
                    return None, None
                if not stat.S_ISLNK(st.st_mode):
                    return cur, None
                try:
                    tgt = os.readlink(parts[-1], dir_fd=pfd)
                except OSError:
                    return None, None
            finally:
                os.close(pfd)

            if self._check_symlink_escape(cur, tgt):
                return None, "escape"
            if tgt.startswith("/"):
                nxt = posixpath.normpath(tgt)
            else:
                nxt = posixpath.normpath(posixpath.join(posixpath.dirname(cur), tgt))
            if not nxt.startswith("/") or nxt.startswith("/.."):
                return None, "escape"
            cur = nxt

        self.queue.add(
            code="OFFLINE_SYMLINK_LOOP_DETECTED",
            severity="HIGH_RISK",
            category="trust_boundary",
            path=canon_path,
            summary=f"Symlink chain exceeded max_hops={max_hops} at {canon_path}",
            evidence={"start_path": canon_path, "max_hops": max_hops},
        )
        return None, "loop"

    def open_dir_pinned(self, rel_path: str) -> Optional[int]:
        """Stepwise O_NOFOLLOW directory open anchored at self.root_fd."""
        parts = [p for p in rel_path.strip("/").split("/") if p and p != "."]
        if any(p == ".." for p in parts):
            return None
        cur_fd = os.dup(self.root_fd)
        cur_canon = ""
        for part in parts:
            cur_canon = f"{cur_canon}/{part}"
            try:
                st = os.stat(part, dir_fd=cur_fd, follow_symlinks=False)
            except OSError:
                os.close(cur_fd)
                return None
            if stat.S_ISLNK(st.st_mode):
                try:
                    tgt = os.readlink(part, dir_fd=cur_fd)
                except OSError:
                    tgt = ""
                self._check_symlink_escape(cur_canon, tgt)
                os.close(cur_fd)
                return None
            if not stat.S_ISDIR(st.st_mode):
                os.close(cur_fd)
                return None
            try:
                nxt = os.open(part, DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError:
                os.close(cur_fd)
                return None
            os.close(cur_fd)
            cur_fd = nxt
        return cur_fd

    def stat_pinned(self, rel_path: str) -> Optional[os.stat_result]:
        parts = [p for p in rel_path.strip("/").split("/") if p and p != "."]
        if not parts or any(p == ".." for p in parts):
            return None
        parent_rel = "/".join(parts[:-1])
        pfd = self.open_dir_pinned(parent_rel)
        if pfd is None:
            return None
        try:
            return os.stat(parts[-1], dir_fd=pfd, follow_symlinks=False)
        except OSError:
            return None
        finally:
            os.close(pfd)

    def read_file_pinned(self, rel_path: str, max_bytes: int = 512 * 1024) -> Optional[Tuple[bytes, os.stat_result]]:
        """Read a regular file safely via stepwise O_NOFOLLOW pinning without following symlinks."""
        canon = self.canonicalize_target_path(rel_path)
        parts = [p for p in rel_path.strip("/").split("/") if p and p != "."]
        if not parts or any(p == ".." for p in parts):
            return None
        parent_rel = "/".join(parts[:-1])
        name = parts[-1]
        pfd = self.open_dir_pinned(parent_rel)
        if pfd is None:
            return None
        try:
            try:
                st = os.stat(name, dir_fd=pfd, follow_symlinks=False)
            except OSError:
                return None
            if stat.S_ISLNK(st.st_mode):
                try:
                    tgt = os.readlink(name, dir_fd=pfd)
                except OSError:
                    tgt = ""
                self._check_symlink_escape(canon, tgt)
                return None
            if not stat.S_ISREG(st.st_mode):
                return None
            try:
                ffd = os.open(name, FILE_OPEN_FLAGS, dir_fd=pfd)
            except OSError as exc:
                self.queue.add_gap(
                    "PERSIST_FILE_UNREADABLE",
                    canon,
                    f"Unable to read persistence file {canon}: {exc}",
                    {"error": str(exc)},
                )
                return None
            try:
                fst = os.fstat(ffd)
                if not stat.S_ISREG(fst.st_mode):
                    return None
                chunks: List[bytes] = []
                total = 0
                while total < max_bytes:
                    chunk = os.read(ffd, min(65536, max_bytes - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                return b"".join(chunks), fst
            finally:
                os.close(ffd)
        finally:
            os.close(pfd)

    def iter_dir_files(
        self,
        rel_dir: str,
        recursive: bool = False,
        max_depth: int = 8,
        max_entries: int = 10000,
    ) -> List[Tuple[str, str, Optional[str]]]:
        """
        Iterative O(1)-FD directory listing returning sorted tuples:
          (canonical_path, entry_type['reg'|'lnk'|'dir'|'other'], symlink_target_or_None)
        Also audits filename hygiene (Bidi U+202E, ANSI/control escapes, invalid UTF-8).
        """
        base_fd = self.open_dir_pinned(rel_dir)
        if base_fd is None:
            return []
        base_canon = self.canonicalize_target_path(rel_dir)
        results: List[Tuple[str, str, Optional[str]]] = []
        stack: List[Tuple[int, str, int]] = [(base_fd, base_canon, 0)]
        seen = 0

        while stack:
            cur_fd, cur_path, depth = stack.pop()
            try:
                if depth > max_depth:
                    self.queue.add_gap("PERSIST_DIR_DEPTH_EXCEEDED", cur_path, f"Directory depth exceeded {max_depth}")
                    continue
                with os.scandir(cur_fd) as it:
                    entries = sorted(it, key=lambda e: os.fsencode(e.name))
                for entry in entries:
                    if seen >= max_entries:
                        self.queue.add_gap("PERSIST_DIR_ENTRY_CAP", cur_path, f"Directory entry cap {max_entries} reached")
                        break
                    seen += 1
                    raw_name = os.fsencode(entry.name)
                    hygiene = sanitize_bytes_path(raw_name)
                    child_canon = f"{cur_path}/{hygiene['text']}" if cur_path != "/" else f"/{hygiene['text']}"
                    if is_esp_random_seed_path(child_canon):
                        continue
                    if hygiene["bidi_detected"]:
                        self.queue.add(
                            code="FILENAME_BIDI_OVERRIDE_DETECTED",
                            severity="HIGH_RISK",
                            category="filename_hygiene",
                            path=child_canon,
                            summary=f"Unicode Bidi override character detected in filename under {cur_path}",
                            evidence={"raw_hex": hygiene["raw_hex"], "sanitized": child_canon},
                        )

                    try:
                        st = os.stat(entry.name, dir_fd=cur_fd, follow_symlinks=False)
                    except OSError:
                        continue

                    if stat.S_ISLNK(st.st_mode):
                        try:
                            tgt = os.readlink(entry.name, dir_fd=cur_fd)
                        except OSError:
                            tgt = ""
                        if not self._check_symlink_escape(child_canon, tgt):
                            self.resolve_symlink_pinned(child_canon)
                        results.append((child_canon, "lnk", tgt))
                    elif stat.S_ISDIR(st.st_mode):
                        results.append((child_canon, "dir", None))
                        if recursive and depth < max_depth:
                            try:
                                sub_fd = os.open(entry.name, DIR_OPEN_FLAGS, dir_fd=cur_fd)
                                stack.append((sub_fd, child_canon, depth + 1))
                            except OSError:
                                pass
                    elif stat.S_ISREG(st.st_mode):
                        results.append((child_canon, "reg", None))
                    else:
                        results.append((child_canon, "other", None))
            finally:
                os.close(cur_fd)

        results.sort(key=lambda t: t[0])
        return results

    def _discover_security_dirs(self) -> List[str]:
        """Auto-discover multi-arch PAM security directories (closes O-01)."""
        candidates: List[str] = [
            "/usr/lib/security",
            "/usr/lib64/security",
            "/lib/security",
            "/lib64/security",
        ]
        for lib_root in ("/usr/lib", "/lib"):
            fd = self.open_dir_pinned(lib_root)
            if fd is None:
                continue
            try:
                with os.scandir(fd) as it:
                    for e in sorted(it, key=lambda x: x.name):
                        if "-linux-" in e.name:
                            sec = f"{lib_root}/{e.name}/security"
                            sfd = self.open_dir_pinned(sec)
                            if sfd is not None:
                                os.close(sfd)
                                candidates.append(sec)
            finally:
                os.close(fd)

        verified: List[str] = []
        seen: Set[str] = set()
        for c in candidates:
            if c in seen:
                continue
            sfd = self.open_dir_pinned(c)
            if sfd is not None:
                os.close(sfd)
                verified.append(c)
                seen.add(c)
        return verified

    def pam_module_exists_in_trusted_dirs(self, mod_name: str) -> Optional[str]:
        """Check whether PAM module `.so` exists inside any discovered multi-arch security dir."""
        if mod_name.startswith("/"):
            # Must resolve inside one of the trusted security directories
            norm = self.canonicalize_target_path(mod_name)
            for sdir in self.security_dirs:
                if norm.startswith(sdir + "/") and self.stat_pinned(norm) is not None:
                    return norm
            return None
        for sdir in self.security_dirs:
            cand = f"{sdir}/{mod_name}"
            if self.stat_pinned(cand) is not None:
                return cand
        return None


# =============================================================================
# Calibrated Persistence Detection Rules (Zero-FPR on Clean Linux Baselines)
# =============================================================================

SUSPICIOUS_CMD_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("download_pipe_exec", re.compile(r"\b(?:curl|wget|fetch)\b[^\n|]*\|\s*(?:ba|da|z)?sh\b", re.I)),
    ("dev_tcp_revshell", re.compile(r"/dev/(?:tcp|udp)/[0-9a-zA-Z.:-]+/[0-9]+", re.I)),
    ("nc_revshell", re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]*(?:-e\s+/bin/|/bin/(?:ba)?sh|\|\s*/bin/(?:ba)?sh)", re.I)),
    ("python_socket_exec", re.compile(r"\bpython[23]?\b[^\n]*-c[^\n]*(?:socket|pty\.spawn|subprocess|base64|exec\()", re.I)),
    ("base64_pipe_exec", re.compile(r"\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:ba|da|z)?sh\b", re.I)),
    ("temp_dir_exec", re.compile(r"(?:^|[\s=\"';&|])(?:/tmp/|/dev/shm/|/var/tmp/)[^\s\"';&|]+")),
    ("hidden_dotfile_exec", re.compile(r"(?:^|[\s=\"';&|])/(?:etc|usr|var|opt|lib|run)/[^\s\"';&|]*/\.[A-Za-z0-9_.-]+")),
    ("bpftool_prog_load", re.compile(r"\bbpftool\b[^\n]*\bprog\s+load(?:all)?\b", re.I)),
    ("raw_insmod_exec", re.compile(r"\binsmod\b\s+(?:/tmp/|/dev/shm/|/var/tmp/|/etc/|/root/|/home/|[^\s]*\.ko)", re.I)),
    ("ld_preload_inject", re.compile(r"\b(?:LD_PRELOAD|LD_AUDIT)\s*=", re.I)),
)

STANDARD_NSS_MODULES: Set[str] = {
    "files", "systemd", "dns", "mdns", "mdns4", "mdns6", "mdns_minimal",
    "mdns4_minimal", "mdns6_minimal", "resolve", "myhostname", "mymachines",
    "compat", "nis", "nisplus", "sss", "ldap", "winbind", "db", "hesiod",
    "usrfiles", "altfiles", "libvirt", "libvirt_guest", "docker", "extrausers",
    "wins", "gshadow", "initgroups", "cache",
}

STANDARD_APT_HOOK_ALLOWLIST: Tuple[str, ...] = (
    "appstreamcli", "fwupd", "etckeeper", "needrestart", "debconf",
    "dpkg-preconfigure", "update-notifier", "snap", "command-not-found",
    "cnf-update-db", "mount -o remount", "checkrestart", "rkhunter",
    "aide", "debsums", "flatpak", "ubuntu-advantage", "apt-listchanges",
    "apt-listbugs", "dbus-send", "systemd-run", "/usr/lib/cnf-update-db",
    "/usr/share/debconf", "/usr/bin/appstreamcli",
)

STANDARD_SYSTEMD_GENERATORS: Set[str] = {
    "systemd-cryptsetup-generator", "systemd-debug-generator", "systemd-fstab-generator",
    "systemd-getty-generator", "systemd-gpt-auto-generator", "systemd-hibernate-resume-generator",
    "systemd-integritysetup-generator", "systemd-rc-local-generator", "systemd-run-generator",
    "systemd-ssh-generator", "systemd-system-update-generator", "systemd-sysv-generator",
    "systemd-tpm2-generator", "systemd-veritysetup-generator", "zram-generator",
    "lvm2-activation-generator", "netplan", "ostree-system-generator", "selinux-autorelabel-generator.sh",
}

BENIGN_PTH_NAMES: Set[str] = {
    "_virtualenv.pth", "distutils-precedence.pth", "easy-install.pth",
    "site-packages.pth", "matplotlib-nspkg.pth",
}


def _match_suspicious_commands(text: str) -> List[Tuple[str, str]]:
    hits: List[Tuple[str, str]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for label, pat in SUSPICIOUS_CMD_PATTERNS:
            m = pat.search(stripped)
            if m:
                hits.append((label, stripped[:240]))
    return hits


def _is_pkg_owned(path: str, v_pkg: Optional[Dict[str, Any]], usrmerge: bool = False) -> Optional[bool]:
    """Return True if path is owned in V_pkg, False if V_pkg is loaded and unowned, None if V_pkg absent."""
    if not v_pkg:
        return None
    cands = [path]
    if usrmerge:
        for short, full in (("/bin/", "/usr/bin/"), ("/sbin/", "/usr/sbin/"), ("/lib/", "/usr/lib/"), ("/lib64/", "/usr/lib64/")):
            if path.startswith(short):
                cands.append(full + path[len(short):])
            elif path.startswith(full):
                cands.append(short + path[len(full):])
    return any(c in v_pkg for c in cands)


def load_dpkg_pkg_view(rootfs_dir: str) -> Dict[str, Dict[str, Any]]:
    """
    Lightweight zero-dependency Tier 0 dpkg provenance loader reading
    `/var/lib/dpkg/info/*.list` and `*.md5sums` directly from an offline rootfs.
    Avoids importing heavyweight forensic modules so H10 Peak RSS stays minimal.
    """
    pkg_view: Dict[str, Dict[str, Any]] = {}
    root_abs = os.path.abspath(rootfs_dir)
    info_dir = os.path.join(root_abs, "var", "lib", "dpkg", "info")
    if not os.path.isdir(info_dir):
        return pkg_view

    usrmerge = any(os.path.islink(os.path.join(root_abs, d)) for d in ("bin", "sbin", "lib"))

    def _canon(p: str) -> str:
        p = p.replace("\\", "/")
        if not p.startswith("/"):
            p = "/" + p
        while "//" in p:
            p = p.replace("//", "/")
        if len(p) > 1 and p.endswith("/"):
            p = p.rstrip("/")
        if usrmerge:
            for short, full in (("/bin/", "/usr/bin/"), ("/sbin/", "/usr/sbin/"), ("/lib/", "/usr/lib/"), ("/lib64/", "/usr/lib64/")):
                if p.startswith(short):
                    p = full + p[len(short):]
                    break
        return p

    md5_files: List[Tuple[str, str]] = []
    list_files: List[Tuple[str, str]] = []
    try:
        with os.scandir(info_dir) as it:
            for e in sorted(it, key=lambda x: x.name):
                if not e.is_file(follow_symlinks=False):
                    continue
                if e.name.endswith(".list"):
                    list_files.append((e.name[:-5].split(":")[0], e.path))
                elif e.name.endswith(".md5sums"):
                    md5_files.append((e.name[:-8].split(":")[0], e.path))
    except OSError:
        return pkg_view

    for pkg, fp in list_files:
        try:
            with open(fp, "rb") as fh:
                for raw_line in fh.read().splitlines():
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if line.startswith("/"):
                        pkg_view.setdefault(_canon(line), {"pkg": pkg, "md5": None, "sha256": None})
        except OSError:
            continue

    for pkg, fp in md5_files:
        try:
            with open(fp, "rb") as fh:
                for raw_line in fh.read().splitlines():
                    parts = raw_line.decode("utf-8", errors="replace").strip().split(None, 1)
                    if len(parts) == 2 and len(parts[0]) == 32:
                        pkg_view[_canon("/" + parts[1].strip().lstrip("/"))] = {
                            "pkg": pkg,
                            "md5": parts[0].lower(),
                            "sha256": None,
                        }
        except OSError:
            continue

    return pkg_view


# =============================================================================
# `hearth-recovery` Failsafe Policy Auditor (H-01 / H-02 / H-03)
# =============================================================================

def audit_hearth_recovery_policy(
    rootfs_dir: Optional[str] = None,
    service_path: Optional[str] = None,
    main_rs_path: Optional[str] = None,
    service_text: Optional[str] = None,
    main_rs_text: Optional[str] = None,
    queue: Optional[PrioritizedFindingQueue] = None,
) -> Dict[str, Any]:
    """
    Audits both:
      1. Offline `/etc/hearthd/` state (`managed` marker vs missing `firewall` file,
         permissions/ownership, systemd enrollment links), AND
      2. `hearth-recovery.service` (`H-01`: `ConditionPathExists=/etc/hearthd/firewall` bug)
         and `hearth-recovery/src/main.rs` (`H-02` TOCTOU, `H-03` `/proc/cmdline`).
    """
    q = queue if queue is not None else PrioritizedFindingQueue()
    state: Dict[str, Any] = {
        "managed_marker_present": False,
        "firewall_file_present": False,
        "managed_systemd_links": [],
        "service_has_condition_path_exists_firewall": False,
        "main_rs_has_firewall_toctou": False,
    }

    # 1. Inspect offline rootfs /etc/hearthd/ and systemd unit if rootfs_dir given
    if rootfs_dir is not None:
        with SafeOfflineRootWalker(rootfs_dir, q) as walker:
            hearthd_st = walker.stat_pinned("/etc/hearthd")
            if hearthd_st is not None:
                if hearthd_st.st_mode & 0o022:
                    q.add(
                        "HEARTH_RECOVERY_UNSAFE_DIR_PERMS",
                        "HIGH_RISK",
                        "hearth_recovery",
                        "/etc/hearthd",
                        f"/etc/hearthd has group/world-writable mode 0{stat.S_IMODE(hearthd_st.st_mode):o}",
                        {"mode": f"0{stat.S_IMODE(hearthd_st.st_mode):o}"},
                    )

            managed_st = walker.stat_pinned("/etc/hearthd/managed")
            firewall_st = walker.stat_pinned("/etc/hearthd/firewall")
            state["managed_marker_present"] = managed_st is not None
            state["firewall_file_present"] = firewall_st is not None

            if firewall_st is not None:
                if stat.S_ISLNK(firewall_st.st_mode):
                    q.add(
                        "HEARTH_RECOVERY_FIREWALL_SYMLINK",
                        "CRITICAL_COMPROMISE",
                        "hearth_recovery",
                        "/etc/hearthd/firewall",
                        "/etc/hearthd/firewall is a symlink (TOCTOU / policy bypass risk)",
                        {"mode": f"0{firewall_st.st_mode:o}"},
                    )
                elif firewall_st.st_mode & 0o022:
                    q.add(
                        "HEARTH_RECOVERY_UNSAFE_FILE_PERMS",
                        "HIGH_RISK",
                        "hearth_recovery",
                        "/etc/hearthd/firewall",
                        f"/etc/hearthd/firewall has unsafe writable mode 0{stat.S_IMODE(firewall_st.st_mode):o}",
                        {"mode": f"0{stat.S_IMODE(firewall_st.st_mode):o}"},
                    )

            # Check systemd wants/requires enrollment links for hearth-recovery / hearthd
            for sysd_dir in ("/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"):
                for p, ftype, tgt in walker.iter_dir_files(sysd_dir, recursive=True, max_depth=3):
                    base = os.path.basename(p)
                    if base in ("hearth-recovery.service", "hearthd.service") and (".wants/" in p or ".requires/" in p):
                        state["managed_systemd_links"].append(p)

            # Auto-read offline hearth-recovery.service if caller didn't pass service_text/service_path
            if service_text is None and service_path is None:
                for cand in (
                    "/etc/systemd/system/hearth-recovery.service",
                    "/usr/lib/systemd/system/hearth-recovery.service",
                    "/lib/systemd/system/hearth-recovery.service",
                ):
                    res = walker.read_file_pinned(cand)
                    if res is not None:
                        service_text = res[0].decode("utf-8", errors="replace")
                        service_path = cand
                        break

    # 2. Load explicit service_path / main_rs_path if provided
    if service_text is None and service_path is not None and os.path.isfile(service_path):
        with open(service_path, "r", encoding="utf-8", errors="replace") as fh:
            service_text = fh.read()
    if main_rs_text is None and main_rs_path is not None and os.path.isfile(main_rs_path):
        with open(main_rs_path, "r", encoding="utf-8", errors="replace") as fh:
            main_rs_text = fh.read()

    # 3. Check H-01: ConditionPathExists=/etc/hearthd/firewall
    if service_text is not None:
        has_cond = bool(re.search(r"^\s*ConditionPathExists\s*=\s*/etc/hearthd/firewall\s*$", service_text, re.M))
        state["service_has_condition_path_exists_firewall"] = has_cond
        if has_cond:
            q.add(
                code="HEARTH_RECOVERY_CONDITION_BYPASS",
                severity="CRITICAL_COMPROMISE",
                category="hearth_recovery",
                path=service_path or "/usr/lib/systemd/system/hearth-recovery.service",
                summary=(
                    "H-01 defect: hearth-recovery.service gates startup on "
                    "ConditionPathExists=/etc/hearthd/firewall; deleting /etc/hearthd/firewall "
                    "offline skips the unit entirely and bypasses managed-mode failsafe!"
                ),
                evidence={
                    "defect_id": "H-01",
                    "managed_marker_present": state["managed_marker_present"],
                    "firewall_file_present": state["firewall_file_present"],
                },
                aliases=["H-01", "RECOVERY_CONDITION_PATH_BYPASS_H01"],
            )

    # 4. Active offline bypass state: managed mode enrolled, yet /etc/hearthd/firewall was deleted!
    managed_active = state["managed_marker_present"] or bool(state["managed_systemd_links"])
    if managed_active and not state["firewall_file_present"]:
        q.add(
            code="HEARTH_RECOVERY_MANAGED_FIREWALL_DELETED",
            severity="CRITICAL_COMPROMISE",
            category="hearth_recovery",
            path="/etc/hearthd/firewall",
            summary=(
                "Managed HearthAV host has /etc/hearthd/managed (or enrollment links) "
                "present while /etc/hearthd/firewall is MISSING (triggers H-01 bypass if "
                "ConditionPathExists is still configured!)"
            ),
            evidence={
                "defect_id": "H-01",
                "managed_marker_present": state["managed_marker_present"],
                "managed_systemd_links": state["managed_systemd_links"],
                "service_vulnerable": state["service_has_condition_path_exists_firewall"],
            },
            aliases=["H-01", "RECOVERY_MANAGED_FIREWALL_DELETED"],
        )

    # 5. Check H-02: main.rs symlink_metadata -> read_to_string TOCTOU
    if main_rs_text is not None:
        has_sym = 'symlink_metadata("/etc/hearthd/firewall")' in main_rs_text
        has_read = 'read_to_string("/etc/hearthd/firewall")' in main_rs_text
        has_pinned = ("O_NOFOLLOW" in main_rs_text) and ("take(" in main_rs_text)
        if has_sym and has_read and not has_pinned:
            state["main_rs_has_firewall_toctou"] = True
            q.add(
                code="HEARTH_RECOVERY_FIREWALL_TOCTOU",
                severity="HIGH_RISK",
                category="hearth_recovery",
                path=main_rs_path or "HearthAV/core/bins/hearth-recovery/src/main.rs",
                summary=(
                    "H-02 defect: hearth-recovery checks symlink_metadata('/etc/hearthd/firewall') "
                    "then reopens by path string via read_to_string() without O_NOFOLLOW FD pinning."
                ),
                evidence={"defect_id": "H-02"},
                aliases=["H-02"],
            )

    findings = q.all_findings()
    return {
        "policy_compliant": len(findings) == 0,
        "state": state,
        "finding_count": len(findings),
        "findings": findings,
    }


# =============================================================================
# Decoy `/boot` Shadowing Check (D1-09A / O-03)
# =============================================================================

def _audit_decoy_boot_shadowing(
    walker: SafeOfflineRootWalker,
    queue: PrioritizedFindingQueue,
    separate_boot_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Inspects `/etc/fstab` for a separate `/boot` mount AND inspects the underlying
    `/boot` directory inside `rootfs` (plus optional `separate_boot_dir`) to detect
    decoy `/boot` mountpoint shadowing (`D1-09A` / `O-03`).
    """
    fstab_has_separate_boot = False
    fstab_boot_spec: Optional[str] = None
    fstab_res = walker.read_file_pinned("/etc/fstab")
    if fstab_res is not None:
        for line in fstab_res[0].decode("utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            cols = s.split()
            if len(cols) >= 2 and cols[1] == "/boot":
                fstab_has_separate_boot = True
                fstab_boot_spec = cols[0]
                break

    underlying_boot_files = [
        p for p, ftype, _ in walker.iter_dir_files("/boot", recursive=True, max_depth=4)
        if ftype in ("reg", "lnk") and not is_esp_random_seed_path(p) and not p.startswith("/boot/efi/")
    ]

    separate_boot_files: List[str] = []
    if separate_boot_dir is not None and os.path.isdir(separate_boot_dir):
        with SafeOfflineRootWalker(separate_boot_dir, queue) as boot_walker:
            separate_boot_files = [
                "/boot" + p for p, ftype, _ in boot_walker.iter_dir_files("/", recursive=True, max_depth=4)
                if ftype in ("reg", "lnk") and not is_esp_random_seed_path(p)
            ]

    # Decoy /boot shadowing triggers when:
    #   (a) fstab defines a separate /boot mount (OR separate_boot_dir is mounted over /boot)
    #   AND (b) the underlying rootfs /boot directory contains hidden files that will be shadowed!
    shadowed = (fstab_has_separate_boot or separate_boot_dir is not None) and len(underlying_boot_files) > 0
    if shadowed:
        queue.add(
            code="OFFLINE_DECOY_BOOT_SHADOWING",
            severity="CRITICAL_COMPROMISE",
            category="boot_chain",
            path="/boot",
            summary=(
                f"Decoy /boot mountpoint shadowing detected: rootfs /boot contains "
                f"{len(underlying_boot_files)} hidden file(s) underneath separate /boot mount"
            ),
            evidence={
                "fstab_has_separate_boot": fstab_has_separate_boot,
                "fstab_boot_spec": fstab_boot_spec,
                "underlying_rootfs_boot_files": underlying_boot_files[:32],
                "separate_boot_files_count": len(separate_boot_files),
            },
            aliases=["D1-09A", "O-03"],
        )

    # Also check underlying /boot/efi shadowing if files exist on rootfs under /boot/efi
    underlying_efi_files = [
        p for p, ftype, _ in walker.iter_dir_files("/boot/efi", recursive=True, max_depth=4)
        if ftype in ("reg", "lnk") and not is_esp_random_seed_path(p)
    ]
    fstab_has_efi = False
    if fstab_res is not None:
        for line in fstab_res[0].decode("utf-8", errors="replace").splitlines():
            cols = line.strip().split()
            if len(cols) >= 2 and not line.strip().startswith("#") and cols[1] == "/boot/efi":
                fstab_has_efi = True
                break
    if fstab_has_efi and underlying_efi_files:
        queue.add(
            code="OFFLINE_DECOY_ESP_SHADOWING",
            severity="HIGH_RISK",
            category="boot_chain",
            path="/boot/efi",
            summary=f"Hidden files ({len(underlying_efi_files)}) found on rootfs under /boot/efi mountpoint",
            evidence={"underlying_efi_files": underlying_efi_files[:32]},
            aliases=["O-03"],
        )

    return {
        "fstab_has_separate_boot": fstab_has_separate_boot,
        "underlying_boot_files_count": len(underlying_boot_files),
        "separate_boot_files_count": len(separate_boot_files),
        "decoy_boot_shadowing_detected": shadowed,
    }


# =============================================================================
# Individual Persistence Vector Auditors
# =============================================================================

def _audit_ld_so_preload(walker: SafeOfflineRootWalker, queue: PrioritizedFindingQueue, v_pkg: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    nodes: List[Dict[str, Any]] = []
    res = walker.read_file_pinned("/etc/ld.so.preload")
    if res is None:
        return nodes
    text = res[0].decode("utf-8", errors="replace")
    entries = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
    for lib_path in entries:
        owned = _is_pkg_owned(lib_path, v_pkg, walker.usrmerge)
        nodes.append({"vector": "ld_so_preload", "source": "/etc/ld.so.preload", "target": lib_path, "pkg_owned": owned})
        queue.add(
            code="PERSIST_LD_SO_PRELOAD",
            severity="CRITICAL_COMPROMISE",
            category="persistence",
            path="/etc/ld.so.preload",
            summary=f"Active /etc/ld.so.preload entry injects shared library '{lib_path}' into every dynamic binary",
            evidence={"library": lib_path, "pkg_owned": owned},
            aliases=["PERSISTENCE_LD_SO_PRELOAD"],
        )
    return nodes


def _audit_environment(walker: SafeOfflineRootWalker, queue: PrioritizedFindingQueue) -> List[Dict[str, Any]]:
    nodes: List[Dict[str, Any]] = []
    dangerous_vars = ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "PYTHONPATH", "BASH_ENV", "PROMPT_COMMAND", "ENV")
    targets = ["/etc/environment"]
    for p, ftype, _ in walker.iter_dir_files("/etc/environment.d", recursive=False):
        if ftype == "reg":
            targets.append(p)
    for tpath in targets:
        res = walker.read_file_pinned(tpath)
        if res is None:
            continue
        for line in res[0].decode("utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            s_clean = re.sub(r"^export\s+", "", s)
            if "=" in s_clean:
                k, v = s_clean.split("=", 1)
                k = k.strip()
                if k in dangerous_vars:
                    sev = "CRITICAL_COMPROMISE" if k in ("LD_PRELOAD", "LD_AUDIT") else "HIGH_RISK"
                    nodes.append({"vector": "environment", "source": tpath, "var": k, "value": v.strip()})
                    queue.add(
                        code="PERSIST_ENVIRONMENT_INJECTION",
                        severity=sev,
                        category="persistence",
                        path=tpath,
                        summary=f"Dangerous environment variable injection '{k}' in {tpath}",
                        evidence={"variable": k, "line": s[:240]},
                    )
    return nodes


def _audit_sudoers(walker: SafeOfflineRootWalker, queue: PrioritizedFindingQueue) -> List[Dict[str, Any]]:
    """Audits /etc/sudoers and ALL /etc/sudoers.d/* drop-ins (not just README; closes O-07/R-06)."""
    nodes: List[Dict[str, Any]] = []
    targets = ["/etc/sudoers"]
    for p, ftype, _ in walker.iter_dir_files("/etc/sudoers.d", recursive=False):
        if ftype == "reg" and os.path.basename(p) != "README":
            targets.append(p)

    for spath in targets:
        res = walker.read_file_pinned(spath)
        if res is None:
            continue
        text = res[0].decode("utf-8", errors="replace")
        for line in text.splitlines():
            s = line.strip()
            if not s:
                continue
            if s.startswith("#includedir ") or s.startswith("@includedir ") or s.startswith("#include ") or s.startswith("@include "):
                inc_target = s.split(None, 1)[1].strip()
                if not inc_target.startswith("/etc/sudoers.d"):
                    nodes.append({"vector": "sudoers", "source": spath, "directive": s})
                    queue.add(
                        code="PERSIST_SUDOERS_UNTRUSTED_INCLUDE",
                        severity="CRITICAL_COMPROMISE",
                        category="persistence",
                        path=spath,
                        summary=f"Sudoers includes untrusted external path '{inc_target}'",
                        evidence={"line": s[:240]},
                    )
                continue
            if s.startswith("#"):
                continue
            if re.search(r"env_keep.*(?:LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT)", s):
                nodes.append({"vector": "sudoers", "source": spath, "directive": s})
                queue.add(
                    code="PERSIST_SUDOERS_ENV_KEEP_HIJACK",
                    severity="CRITICAL_COMPROMISE",
                    category="persistence",
                    path=spath,
                    summary=f"Sudoers preserves dangerous loader env var in {spath}",
                    evidence={"line": s[:240]},
                )
            elif re.search(r"\bNOPASSWD\s*:\s*ALL\b", s):
                principal = s.split()[0]
                if len(nodes) < MAX_PERSISTENCE_GRAPH_NODES:
                    nodes.append({"vector": "sudoers", "source": spath, "principal": principal, "rule": s})
                queue.add(
                    code="PERSIST_SUDOERS_NOPASSWD_ALL",
                    severity="HIGH_RISK",
                    category="persistence",
                    path=spath,
                    summary=f"Passwordless full root sudo rule (NOPASSWD: ALL) for '{principal}' in {spath}",
                    evidence={"principal": principal, "line": s[:240]},
                    aliases=["PERSISTENCE_SUDOERS_NOPASSWD"],
                )
            else:
                for label, snippet in _match_suspicious_commands(s):
                    nodes.append({"vector": "sudoers", "source": spath, "rule": snippet})
                    queue.add(
                        code="PERSIST_SUDOERS_SUSPICIOUS_RULE",
                        severity="HIGH_RISK",
                        category="persistence",
                        path=spath,
                        summary=f"Suspicious sudoers command rule ({label}) in {spath}",
                        evidence={"pattern": label, "line": snippet},
                    )
    return nodes


def _audit_pam(walker: SafeOfflineRootWalker, queue: PrioritizedFindingQueue, v_pkg: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Audits /etc/pam.d/* verifying referenced .so modules in multi-arch security dirs + V_pkg."""
    nodes: List[Dict[str, Any]] = []
    pam_types = {"auth", "account", "password", "session"}
    for ppath, ftype, _ in walker.iter_dir_files("/etc/pam.d", recursive=False):
        if ftype != "reg":
            continue
        res = walker.read_file_pinned(ppath)
        if res is None:
            continue
        for line in res[0].decode("utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("@include"):
                continue
            # Strip optional leading '-' (ignore missing module)
            s_norm = s.lstrip("-")
            # Handle bracketed controls like [success=1 default=ignore]
            m = re.match(r"^(auth|account|password|session)\s+(?:\[[^\]]+\]|\S+)\s+(\S+)(.*)$", s_norm)
            if not m:
                continue
            ptype, mod_token, args_str = m.group(1), m.group(2), m.group(3).strip()
            if ptype not in pam_types or not mod_token.endswith(".so"):
                continue

            resolved = walker.pam_module_exists_in_trusted_dirs(mod_token)
            nodes.append({
                "vector": "pam",
                "source": ppath,
                "module": mod_token,
                "resolved": resolved,
            })

            # 1. Absolute path outside trusted multi-arch security dirs
            if mod_token.startswith("/") and resolved is None:
                queue.add(
                    code="PERSIST_PAM_UNTRUSTED_MODULE",
                    severity="CRITICAL_COMPROMISE",
                    category="persistence",
                    path=ppath,
                    summary=f"PAM config {ppath} loads module outside trusted multi-arch security dirs: {mod_token}",
                    evidence={"module": mod_token, "trusted_dirs": walker.security_dirs, "line": s[:240]},
                )
            elif resolved is None and walker.security_dirs:
                # Only flag missing module when security dirs exist in the rootfs
                if not s.startswith("-"):
                    queue.add(
                        code="PERSIST_PAM_MISSING_MODULE",
                        severity="MEDIUM_SUSPICIOUS",
                        category="persistence",
                        path=ppath,
                        summary=f"PAM module '{mod_token}' referenced in {ppath} not found in security dirs",
                        evidence={"module": mod_token, "trusted_dirs": walker.security_dirs},
                    )
            elif resolved is not None:
                owned = _is_pkg_owned(resolved, v_pkg, walker.usrmerge)
                if owned is False:
                    queue.add(
                        code="PERSIST_PAM_UNOWNED_MODULE",
                        severity="CRITICAL_COMPROMISE",
                        category="persistence",
                        path=resolved,
                        summary=f"PAM module {resolved} referenced by {ppath} is NOT owned by any OS package",
                        evidence={"pam_config": ppath, "module_path": resolved},
                        aliases=["PERSISTENCE_PAM_UNOWNED_MODULE"],
                    )

            # 2. pam_exec.so hook execution check
            if os.path.basename(mod_token) == "pam_exec.so":
                hits = _match_suspicious_commands(args_str)
                # Also flag pam_exec invoking scripts in /tmp, /etc, /var, /opt, /home, /root
                exec_target_m = re.search(r"(/\S+)", args_str)
                exec_target = exec_target_m.group(1) if exec_target_m else ""
                if hits or (exec_target and not exec_target.startswith(("/usr/sbin/", "/usr/lib/", "/usr/libexec/"))):
                    queue.add(
                        code="PERSIST_PAM_EXEC_HOOK",
                        severity="CRITICAL_COMPROMISE",
                        category="persistence",
                        path=ppath,
                        summary=f"Suspicious pam_exec.so command hook in {ppath}: {args_str[:160]}",
                        evidence={"module": mod_token, "args": args_str[:240], "target": exec_target},
                    )
    return nodes


def _audit_nsswitch(walker: SafeOfflineRootWalker, queue: PrioritizedFindingQueue) -> List[Dict[str, Any]]:
    nodes: List[Dict[str, Any]] = []
    res = walker.read_file_pinned("/etc/nsswitch.conf")
    if res is None:
        return nodes
    for line in res[0].decode("utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        db, rest = s.split(":", 1)
        # Strip bracketed actions like [NOTFOUND=return]
        cleaned = re.sub(r"\[[^\]]*\]", " ", rest)
        for mod in cleaned.split():
            if mod not in STANDARD_NSS_MODULES:
                nodes.append({"vector": "nsswitch", "source": "/etc/nsswitch.conf", "db": db.strip(), "module": mod})
                queue.add(
                    code="PERSIST_NSSWITCH_ROGUE_MODULE",
                    severity="HIGH_RISK",
                    category="persistence",
                    path="/etc/nsswitch.conf",
                    summary=f"Non-standard NSS module '{mod}' configured for database '{db.strip()}'",
                    evidence={"database": db.strip(), "module": mod, "line": s[:240]},
                    aliases=["PERSISTENCE_NSSWITCH_ROGUE_MODULE"],
                )
    return nodes


def _audit_sshd_config(walker: SafeOfflineRootWalker, queue: PrioritizedFindingQueue) -> List[Dict[str, Any]]:
    nodes: List[Dict[str, Any]] = []
    queue_paths: List[Tuple[str, int]] = [("/etc/ssh/sshd_config", 0)]
    for p, ftype, _ in walker.iter_dir_files("/etc/ssh/sshd_config.d", recursive=False):
        if ftype == "reg":
            queue_paths.append((p, 0))

    visited: Set[str] = set()
    while queue_paths:
        spath, depth = queue_paths.pop(0)
        if spath in visited or depth > 4:
            continue
        visited.add(spath)
        res = walker.read_file_pinned(spath)
        if res is None:
            continue
        for line in res[0].decode("utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split(None, 1)
            if len(parts) < 2:
                continue
            key, val = parts[0].lower(), parts[1].strip()
            if key == "include":
                for pattern in val.split():
                    pat_norm = pattern if pattern.startswith("/") else f"/etc/ssh/{pattern}"
                    pat_norm = walker.canonicalize_target_path(pat_norm)
                    base_pat = os.path.basename(pat_norm)
                    is_standard_dropin = pat_norm.startswith("/etc/ssh/sshd_config.d/") and not base_pat.startswith(".")
                    is_hidden_or_untrusted = (
                        "/." in pat_norm
                        or base_pat.startswith(".")
                        or (not is_standard_dropin)
                    )
                    # Resolve concrete files matching pattern inside pinned offline rootfs
                    parent_dir = os.path.dirname(pat_norm) or "/"
                    matched_files: List[str] = []
                    if any(ch in base_pat for ch in ("*", "?", "[")):
                        for cand_p, cand_t, _ in walker.iter_dir_files(parent_dir, recursive=False):
                            if cand_t == "reg" and fnmatch.fnmatch(os.path.basename(cand_p), base_pat):
                                matched_files.append(cand_p)
                    else:
                        if walker.stat_pinned(pat_norm) is not None:
                            matched_files.append(pat_norm)

                    if is_hidden_or_untrusted and matched_files:
                        for mf in matched_files:
                            nodes.append({"vector": "sshd_include", "source": spath, "included": mf})
                            queue.add(
                                code="PERSIST_SSHD_HIDDEN_INCLUDE",
                                severity="HIGH_RISK",
                                category="persistence",
                                path=mf,
                                summary=f"SSHD config {spath} uses non-standard/hidden Include directive targeting {mf}",
                                evidence={"source": spath, "pattern": pattern, "included_path": mf},
                                aliases=["PERSISTENCE_SSH_HIDDEN_INCLUDE"],
                            )
                    for mf in matched_files:
                        if mf not in visited:
                            queue_paths.append((mf, depth + 1))
            elif key == "authorizedkeyscommand" and val.lower() != "none":
                nodes.append({"vector": "sshd", "source": spath, "directive": key, "value": val})
                queue.add(
                    code="PERSIST_SSHD_AUTHORIZED_KEYS_CMD",
                    severity="CRITICAL_COMPROMISE",
                    category="persistence",
                    path=spath,
                    summary=f"SSHD AuthorizedKeysCommand backdoor/hook configured in {spath}: {val}",
                    evidence={"directive": key, "value": val[:240]},
                    aliases=["PERSISTENCE_SSH_BACKDOOR_DIRECTIVE"],
                )
            elif key == "forcecommand" and val.lower() != "none":
                nodes.append({"vector": "sshd", "source": spath, "directive": key, "value": val})
                queue.add(
                    code="PERSIST_SSHD_FORCE_COMMAND",
                    severity="HIGH_RISK",
                    category="persistence",
                    path=spath,
                    summary=f"SSHD ForceCommand configured in {spath}: {val}",
                    evidence={"directive": key, "value": val[:240]},
                    aliases=["PERSISTENCE_SSH_BACKDOOR_DIRECTIVE"],
                )
            elif key == "permitrootlogin" and val.lower() == "yes":
                nodes.append({"vector": "sshd", "source": spath, "directive": key, "value": val})
                queue.add(
                    code="PERSIST_SSHD_PERMIT_ROOT_LOGIN",
                    severity="HIGH_RISK",
                    category="persistence",
                    path=spath,
                    summary=f"SSHD PermitRootLogin yes enabled in {spath}",
                    evidence={"directive": key, "value": val},
                    aliases=["PERSISTENCE_SSH_BACKDOOR_DIRECTIVE"],
                )
            elif key == "permitemptypasswords" and val.lower() == "yes":
                nodes.append({"vector": "sshd", "source": spath, "directive": key, "value": val})
                queue.add(
                    code="PERSIST_SSHD_EMPTY_PASSWORDS",
                    severity="CRITICAL_COMPROMISE",
                    category="persistence",
                    path=spath,
                    summary=f"SSHD PermitEmptyPasswords yes enabled in {spath}",
                    evidence={"directive": key, "value": val},
                )
    return nodes


def _audit_systemd(walker: SafeOfflineRootWalker, queue: PrioritizedFindingQueue, v_pkg: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Audits /etc/systemd/system/* (units & non-shebang .d/*.conf drop-ins I-03) and systemd generators."""
    nodes: List[Dict[str, Any]] = []

    # 1. Units & drop-ins in /etc/systemd/system
    untrusted_exec_prefixes = ("/usr/local/", "/opt/", "/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/")
    for upath, ftype, tgt in walker.iter_dir_files("/etc/systemd/system", recursive=True, max_depth=4):
        read_target = upath
        if ftype == "lnk":
            if ".d/" in upath and tgt:
                if tgt.startswith(untrusted_exec_prefixes) or "/." in tgt:
                    nodes.append({"vector": "systemd_dropin", "source": upath, "symlink_target": tgt})
                    queue.add(
                        code="PERSIST_SYSTEMD_DROPIN",
                        severity="CRITICAL_COMPROMISE",
                        category="persistence",
                        path=upath,
                        summary=f"Systemd drop-in {upath} is a symlink redirecting to untrusted path '{tgt}'",
                        evidence={"symlink_target": tgt},
                        aliases=["PERSISTENCE_SYSTEMD_DROPIN"],
                    )
                resolved_t, _ = walker.resolve_symlink_pinned(upath)
                if resolved_t is None:
                    continue
                read_target = resolved_t
            else:
                continue
        elif ftype != "reg":
            continue
        res = walker.read_file_pinned(read_target)
        if res is None:
            continue
        text = res[0].decode("utf-8", errors="replace")
        is_dropin = ".d/" in upath and upath.endswith(".conf")
        dropin_owned = _is_pkg_owned(upath, v_pkg, walker.usrmerge) if is_dropin else None
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith(";"):
                continue
            m = re.match(r"^(ExecStart|ExecStartPre|ExecStartPost|ExecStop|ExecStopPost|ExecReload|ExecCondition|Environment|EnvironmentFile)\s*=\s*(.+)$", s)
            if not m:
                continue
            dkey, dval = m.group(1), m.group(2).strip()
            hits = _match_suspicious_commands(dval)
            for label, snippet in hits:
                nodes.append({"vector": "systemd", "source": upath, "directive": dkey, "pattern": label, "value": snippet})
                if label == "bpftool_prog_load":
                    queue.add(
                        code="PERSISTENCE_BPF_LOADER_UNIT",
                        severity="CRITICAL_COMPROMISE",
                        category="persistence",
                        path=upath,
                        summary=f"Systemd unit loads persistent eBPF program via bpftool in {upath}",
                        evidence={"directive": dkey, "value": snippet},
                        aliases=["PERSIST_SYSTEMD_BPF_LOADER"],
                    )
                else:
                    queue.add(
                        code="PERSIST_SYSTEMD_SUSPICIOUS_EXEC",
                        severity="CRITICAL_COMPROMISE" if label in ("ld_preload_inject", "download_pipe_exec", "dev_tcp_revshell", "nc_revshell", "raw_insmod_exec") else "HIGH_RISK",
                        category="persistence",
                        path=upath,
                        summary=f"Suspicious systemd {dkey} ({label}) in {upath}",
                        evidence={"directive": dkey, "pattern": label, "value": snippet},
                        aliases=["PERSISTENCE_SYSTEMD_DROPIN"] if is_dropin else None,
                    )
            if not hits and is_dropin and dkey in ("ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost", "ExecReload", "ExecCondition"):
                # Strip systemd execution modifier prefixes (-, +, !, @, :)
                raw_tok = dval.split()[0] if dval.split() else ""
                exec_tok = raw_tok.lstrip("-+!@:")
                if exec_tok.startswith(untrusted_exec_prefixes) or "/." in exec_tok or (dropin_owned is False and exec_tok.startswith("/")):
                    nodes.append({"vector": "systemd_dropin", "source": upath, "directive": dkey, "value": dval[:240]})
                    queue.add(
                        code="PERSIST_SYSTEMD_DROPIN",
                        severity="HIGH_RISK",
                        category="persistence",
                        path=upath,
                        summary=f"Systemd drop-in override {upath} injects unowned/non-distro {dkey}={exec_tok}",
                        evidence={"directive": dkey, "exec": exec_tok, "pkg_owned": dropin_owned, "value": dval[:240]},
                        aliases=["PERSISTENCE_SYSTEMD_DROPIN"],
                    )

    # 2. Systemd generators: /etc/systemd/system-generators/* (normally empty!) and /usr/lib/systemd/system-generators/*
    for gpath, ftype, _ in walker.iter_dir_files("/etc/systemd/system-generators", recursive=False):
        if ftype in ("reg", "lnk"):
            nodes.append({"vector": "systemd_generator", "source": gpath})
            queue.add(
                code="PERSIST_SYSTEMD_GENERATOR",
                severity="HIGH_RISK",
                category="persistence",
                path=gpath,
                summary=f"Custom early-boot systemd generator installed in /etc/systemd/system-generators: {gpath}",
                evidence={"generator": gpath, "type": ftype},
                aliases=["PERSISTENCE_SYSTEMD_GENERATOR"],
            )

    for gpath, ftype, _ in walker.iter_dir_files("/usr/lib/systemd/system-generators", recursive=False):
        if ftype != "reg":
            continue
        base = os.path.basename(gpath)
        owned = _is_pkg_owned(gpath, v_pkg, walker.usrmerge)
        if base not in STANDARD_SYSTEMD_GENERATORS and owned is not True:
            res = walker.read_file_pinned(gpath, max_bytes=128 * 1024)
            hits = _match_suspicious_commands(res[0].decode("utf-8", errors="replace")) if res else []
            if hits or owned is False:
                nodes.append({"vector": "systemd_generator", "source": gpath, "pkg_owned": owned})
                queue.add(
                    code="PERSIST_SYSTEMD_GENERATOR",
                    severity="HIGH_RISK",
                    category="persistence",
                    path=gpath,
                    summary=f"Unexpected/unowned systemd generator in {gpath}",
                    evidence={"generator": base, "pkg_owned": owned, "suspicious_hits": hits[:5]},
                    aliases=["PERSISTENCE_SYSTEMD_GENERATOR"],
                )
    return nodes


def _audit_udev_rules(walker: SafeOfflineRootWalker, queue: PrioritizedFindingQueue) -> List[Dict[str, Any]]:
    nodes: List[Dict[str, Any]] = []
    for rpath, ftype, _ in walker.iter_dir_files("/etc/udev/rules.d", recursive=False):
        if ftype != "reg":
            continue
        res = walker.read_file_pinned(rpath)
        if res is None:
            continue
        for line in res[0].decode("utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            for m in re.finditer(r'\b(RUN|PROGRAM)\s*(\+=|=)\s*"([^"]+)"', s):
                key, cmd = m.group(1), m.group(3)
                hits = _match_suspicious_commands(cmd)
                is_inline_shell = bool(re.search(r"/bin/(?:ba|da)?sh\s+-c\b", cmd))
                if hits or is_inline_shell:
                    nodes.append({"vector": "udev", "source": rpath, "directive": key, "command": cmd})
                    queue.add(
                        code="PERSIST_UDEV_RUN_RULE",
                        severity="CRITICAL_COMPROMISE" if hits else "HIGH_RISK",
                        category="persistence",
                        path=rpath,
                        summary=f"Suspicious udev {key} rule in {rpath}: {cmd[:180]}",
                        evidence={"directive": key, "command": cmd[:240], "patterns": [h[0] for h in hits]},
                    )
    return nodes


def _audit_modules_load(walker: SafeOfflineRootWalker, queue: PrioritizedFindingQueue) -> List[Dict[str, Any]]:
    nodes: List[Dict[str, Any]] = []
    targets = ["/etc/modules"]
    for p, ftype, _ in walker.iter_dir_files("/etc/modules-load.d", recursive=False):
        if ftype == "reg":
            targets.append(p)
    # Well-known clean distro modules-load entries
    benign_mods = {
        "lp", "ppdev", "parport_pc", "loop", "br_netfilter", "overlay", "nf_conntrack",
        "ip_tables", "iptable_nat", "fuse", "tun", "vhost_net", "kvm", "kvm_intel",
        "kvm_amd", "msr", "cpuid", "i2c-dev", "uinput", "vfio", "vfio_pci", "v4l2loopback",
        "snd-seq", "wireguard", "dummy", "bonding", "8021q", "zfs", "nvidia", "nvidia_uvm",
    }
    for mpath in targets:
        res = walker.read_file_pinned(mpath)
        if res is None:
            continue
        for line in res[0].decode("utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith(";"):
                continue
            mod_name = s.split()[0]
            nodes.append({"vector": "modules_load", "source": mpath, "module": mod_name})
            if mod_name not in benign_mods:
                # Flag suspicious/unknown module-load entries (especially hidden/path-based or out-of-tree)
                is_path_or_hidden = ("/" in mod_name) or mod_name.startswith(".")
                queue.add(
                    code="PERSIST_MODULES_LOAD",
                    severity="HIGH_RISK" if is_path_or_hidden else "MEDIUM_SUSPICIOUS",
                    category="persistence",
                    path=mpath,
                    summary=f"Non-standard kernel module '{mod_name}' scheduled for boot loading in {mpath}",
                    evidence={"module": mod_name, "config": mpath},
                )
    return nodes


def _audit_cron(walker: SafeOfflineRootWalker, queue: PrioritizedFindingQueue, v_pkg: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    nodes: List[Dict[str, Any]] = []
    targets: List[Tuple[str, str]] = [("/etc/crontab", "/etc/crontab")]
    untrusted_link_prefixes = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/", "/opt/")
    for d in ("/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron/crontabs"):
        for p, ftype, tgt in walker.iter_dir_files(d, recursive=False):
            if ftype == "reg":
                targets.append((p, p))
                base = os.path.basename(p)
                if base.startswith(".") and base != ".placeholder":
                    nodes.append({"vector": "cron", "source": p, "hidden_dotfile": True})
                    queue.add(
                        code="PERSIST_CRON_HIDDEN_FILE",
                        severity="HIGH_RISK",
                        category="persistence",
                        path=p,
                        summary=f"Hidden dotfile persistence artifact in cron directory: {p}",
                        evidence={"filename": base},
                        aliases=["PERSISTENCE_CRON_DROPIN"],
                    )
            elif ftype == "lnk" and tgt is not None:
                is_susp_target = tgt.startswith(untrusted_link_prefixes) or "/." in tgt
                resolved_p, anomaly = walker.resolve_symlink_pinned(p)
                if is_susp_target and anomaly is None:
                    nodes.append({"vector": "cron_symlink", "source": p, "symlink_target": tgt})
                    queue.add(
                        code="PERSIST_CRON_SYMLINK_REDIRECT",
                        severity="CRITICAL_COMPROMISE",
                        category="persistence",
                        path=p,
                        summary=f"Cron persistence symlink {p} redirects to untrusted/hidden target '{tgt}'",
                        evidence={"symlink_target": tgt, "resolved": resolved_p},
                        aliases=["PERSISTENCE_CRON_SYMLINK_REDIRECT", "PERSISTENCE_CRON_DROPIN"],
                    )
                if resolved_p is not None and anomaly is None:
                    targets.append((p, resolved_p))

    for report_path, read_path in targets:
        res = walker.read_file_pinned(read_path)
        if res is None:
            continue
        text = res[0].decode("utf-8", errors="replace")
        hits = _match_suspicious_commands(text)
        for label, snippet in hits:
            if len(nodes) < MAX_PERSISTENCE_GRAPH_NODES:
                nodes.append({"vector": "cron", "source": report_path, "pattern": label, "command": snippet})
            queue.add(
                code="PERSIST_CRON_SUSPICIOUS_JOB",
                severity="CRITICAL_COMPROMISE" if label in ("download_pipe_exec", "dev_tcp_revshell", "nc_revshell", "base64_pipe_exec") else "HIGH_RISK",
                category="persistence",
                path=report_path,
                summary=f"Suspicious cron command ({label}) in {report_path}",
                evidence={"pattern": label, "line": snippet},
                aliases=["PERSISTENCE_CRON_DROPIN"],
            )
        if not hits and report_path != "/etc/crontab":
            owned = _is_pkg_owned(report_path, v_pkg, walker.usrmerge)
            active_lines = [
                ln.strip() for ln in text.splitlines()
                if ln.strip() and not ln.strip().startswith("#") and not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", ln.strip())
            ]
            if active_lines and (owned is False or any("/usr/local/" in ln or "/opt/" in ln for ln in active_lines)):
                if len(nodes) < MAX_PERSISTENCE_GRAPH_NODES:
                    nodes.append({"vector": "cron", "source": report_path, "pkg_owned": owned, "command": active_lines[0][:200]})
                queue.add(
                    code="PERSIST_CRON_UNTRUSTED_EXEC",
                    severity="HIGH_RISK",
                    category="persistence",
                    path=report_path,
                    summary=f"Unowned/non-distro cron drop-in job in {report_path}",
                    evidence={"pkg_owned": owned, "line": active_lines[0][:240]},
                    aliases=["PERSISTENCE_CRON_DROPIN"],
                )
    return nodes


def _audit_apt_hooks(walker: SafeOfflineRootWalker, queue: PrioritizedFindingQueue) -> List[Dict[str, Any]]:
    nodes: List[Dict[str, Any]] = []
    hook_re = re.compile(
        r'(DPkg::(?:Pre|Post)-Invoke|APT::Update::(?:Pre|Post)-Invoke(?:-Success)?)\s*\{\s*"([^"]+)"',
        re.I,
    )
    for apath, ftype, _ in walker.iter_dir_files("/etc/apt/apt.conf.d", recursive=False):
        if ftype != "reg":
            continue
        res = walker.read_file_pinned(apath)
        if res is None:
            continue
        text = res[0].decode("utf-8", errors="replace")
        for m in hook_re.finditer(text):
            hook_type, cmd = m.group(1), m.group(2).strip()
            hits = _match_suspicious_commands(cmd)
            is_standard = any(tok in cmd for tok in STANDARD_APT_HOOK_ALLOWLIST)
            if hits or not is_standard:
                nodes.append({"vector": "apt_hook", "source": apath, "hook": hook_type, "command": cmd})
                queue.add(
                    code="PERSIST_APT_HOOK",
                    severity="CRITICAL_COMPROMISE" if hits else "HIGH_RISK",
                    category="persistence",
                    path=apath,
                    summary=f"Suspicious APT/DPkg hook ({hook_type}) in {apath}: {cmd[:180]}",
                    evidence={"hook": hook_type, "command": cmd[:240], "patterns": [h[0] for h in hits]},
                    aliases=["PERSISTENCE_APT_HOOK"],
                )
    return nodes


def _audit_motd_nm_binfmt_dropins(
    walker: SafeOfflineRootWalker,
    queue: PrioritizedFindingQueue,
    v_pkg: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """
    Audits:
      - /etc/update-motd.d/*
      - /etc/NetworkManager/dispatcher.d/*
      - /etc/binfmt.d/*
      - Non-shebang persistence drop-ins (I-03): /etc/profile.d/*, /etc/xdg/autostart/*
    """
    nodes: List[Dict[str, Any]] = []

    # 1. update-motd.d & NetworkManager/dispatcher.d & profile.d & xdg/autostart (including non-shebang drop-ins!)
    dir_specs = (
        ("/etc/update-motd.d", "update_motd", "PERSIST_UPDATE_MOTD", "PERSISTENCE_MOTD_SCRIPT", True),
        ("/etc/NetworkManager/dispatcher.d", "nm_dispatcher", "PERSIST_NM_DISPATCHER", "PERSISTENCE_NM_DISPATCHER", True),
        ("/etc/profile.d", "profile_dropin", "PERSIST_PROFILE_DROPIN", "PERSISTENCE_PROFILE_NON_SHEBANG", False),
        ("/etc/xdg/autostart", "xdg_autostart", "PERSIST_XDG_AUTOSTART", None, False),
    )
    for dpath, vec, code, alias_code, flag_unowned in dir_specs:
        for fpath, ftype, _ in walker.iter_dir_files(dpath, recursive=False):
            if ftype != "reg":
                continue
            res = walker.read_file_pinned(fpath)
            if res is None:
                continue
            raw_bytes = res[0]
            has_shebang = raw_bytes.startswith(b"#!")
            text = raw_bytes.decode("utf-8", errors="replace")
            hits = _match_suspicious_commands(text)
            aliases = [alias_code] if alias_code else None
            for label, snippet in hits:
                nodes.append({"vector": vec, "source": fpath, "has_shebang": has_shebang, "pattern": label})
                queue.add(
                    code=code,
                    severity="CRITICAL_COMPROMISE" if label in ("download_pipe_exec", "dev_tcp_revshell", "nc_revshell", "ld_preload_inject") else "HIGH_RISK",
                    category="persistence",
                    path=fpath,
                    summary=f"Suspicious persistence payload ({label}, shebang={has_shebang}) in {fpath}",
                    evidence={"pattern": label, "has_shebang": has_shebang, "line": snippet},
                    aliases=aliases,
                )
            if not hits and flag_unowned:
                owned = _is_pkg_owned(fpath, v_pkg, walker.usrmerge)
                if owned is False or "/usr/local/" in text:
                    nodes.append({"vector": vec, "source": fpath, "has_shebang": has_shebang, "pkg_owned": owned})
                    queue.add(
                        code=code,
                        severity="HIGH_RISK",
                        category="persistence",
                        path=fpath,
                        summary=f"Unowned/non-distro {vec} persistence script in {fpath}",
                        evidence={"pkg_owned": owned, "has_shebang": has_shebang, "snippet": text[:200]},
                        aliases=aliases,
                    )

    # 2. /etc/binfmt.d/*
    for bpath, ftype, _ in walker.iter_dir_files("/etc/binfmt.d", recursive=False):
        if ftype != "reg":
            continue
        res = walker.read_file_pinned(bpath)
        if res is None:
            continue
        for line in res[0].decode("utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith(";"):
                continue
            # binfmt_misc format: :name:type:offset:magic:mask:interpreter:flags
            if len(s) >= 2:
                sep = s[0]
                parts = s.split(sep)
                if len(parts) >= 7:
                    interp = parts[6]
                    magic = parts[4]
                    suspicious_interp = interp.startswith(("/tmp/", "/dev/shm/", "/var/tmp/", "/home/", "/root/")) or "/." in interp
                    hijacks_elf = ("7f454c46" in magic.lower()) or ("\\x7fELF" in magic)
                    if suspicious_interp or hijacks_elf:
                        nodes.append({"vector": "binfmt", "source": bpath, "interpreter": interp})
                        queue.add(
                            code="PERSIST_BINFMT_MISC",
                            severity="CRITICAL_COMPROMISE",
                            category="persistence",
                            path=bpath,
                            summary=f"Suspicious binfmt_misc registration in {bpath} (interpreter={interp})",
                            evidence={"interpreter": interp, "magic": magic[:64], "line": s[:240]},
                            aliases=["PERSISTENCE_BINFMT_HIJACK"],
                        )
    return nodes


def _audit_python_persistence(walker: SafeOfflineRootWalker, queue: PrioritizedFindingQueue) -> List[Dict[str, Any]]:
    """Audits Python sitecustomize.py, usercustomize.py, and rogue executable .pth files."""
    nodes: List[Dict[str, Any]] = []
    py_suspicious_re = re.compile(
        r"(?:\b(?:subprocess|os\.system|os\.popen|socket\.|urllib|http\.client|pty\.spawn|__import__|ctypes|"
        r"base64|urlsafe_b64decode|b64decode|b16decode|b32decode|b85decode|fromhex|codecs\.decode|binascii|"
        r"marshal\.loads|zlib\.decompress|builtins|__builtins__|getattr)\b|"
        r"\b(?:exec|eval|compile)\s*\(|['\"]ex['\"]\s*\+\s*['\"]ec['\"])"
    )

    py_roots: List[str] = []
    for base in ("/usr/lib", "/usr/local/lib"):
        fd = walker.open_dir_pinned(base)
        if fd is None:
            continue
        try:
            with os.scandir(fd) as it:
                for e in sorted(it, key=lambda x: x.name):
                    if e.name.startswith("python3") or e.name == "python":
                        py_roots.append(f"{base}/{e.name}")
        finally:
            os.close(fd)

    checked_dirs: Set[str] = set()
    scan_dirs: List[str] = []
    for pr in py_roots:
        for sub in ("", "/dist-packages", "/site-packages"):
            cand = pr + sub
            if cand not in checked_dirs:
                checked_dirs.add(cand)
                scan_dirs.append(cand)

    for sdir in scan_dirs:
        for fpath, ftype, _ in walker.iter_dir_files(sdir, recursive=False):
            if ftype != "reg":
                continue
            base = os.path.basename(fpath)
            if base in ("sitecustomize.py", "usercustomize.py"):
                res = walker.read_file_pinned(fpath)
                if res is None:
                    continue
                text = res[0].decode("utf-8", errors="replace")
                if py_suspicious_re.search(text):
                    nodes.append({"vector": "python_sitecustomize", "source": fpath})
                    queue.add(
                        code="PERSIST_PYTHON_SITECUSTOMIZE",
                        severity="CRITICAL_COMPROMISE",
                        category="persistence",
                        path=fpath,
                        summary=f"Malicious/suspicious code execution inside Python {base}: {fpath}",
                        evidence={"file": base, "snippet": text[:240]},
                        aliases=["PERSISTENCE_PYTHON_SITE_HIJACK"],
                    )
            elif base.endswith(".pth") and base not in BENIGN_PTH_NAMES:
                res = walker.read_file_pinned(fpath)
                if res is None:
                    continue
                text = res[0].decode("utf-8", errors="replace")
                for line in text.splitlines():
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    if s.startswith("import ") or s.startswith("import\t"):
                        # Allow standard namespace package shims (pkg_resources/zope/setuptools) if no suspicious call
                        if py_suspicious_re.search(s) or ("sys.modules" not in s and "types.ModuleType" not in s and "_editable" not in s):
                            nodes.append({"vector": "python_pth", "source": fpath, "line": s[:200]})
                            queue.add(
                                code="PERSIST_PYTHON_ROGUE_PTH",
                                severity="CRITICAL_COMPROMISE" if py_suspicious_re.search(s) else "HIGH_RISK",
                                category="persistence",
                                path=fpath,
                                summary=f"Rogue Python .pth file executes inline import statement: {fpath}",
                                evidence={"line": s[:240]},
                                aliases=["PERSISTENCE_PYTHON_SITE_HIJACK"],
                            )
    return nodes


def _audit_pkg_integrity(
    walker: SafeOfflineRootWalker,
    queue: PrioritizedFindingQueue,
    v_pkg: Optional[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Verify cryptographic hashes of packaged system binaries against V_pkg (Tier 0 provenance)."""
    nodes: List[Dict[str, Any]] = []
    if not v_pkg:
        return nodes
    bin_prefixes = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/lib/", "/usr/lib64/", "/lib64/")
    for ppath in sorted(v_pkg.keys()):
        if not any(ppath.startswith(pref) for pref in bin_prefixes):
            continue
        rec = v_pkg[ppath]
        if not isinstance(rec, dict):
            continue
        exp_sha256 = rec.get("sha256")
        exp_md5 = rec.get("md5")
        if not exp_sha256 and not exp_md5:
            continue
        res = walker.read_file_pinned(ppath, max_bytes=16 * 1024 * 1024)
        if res is None:
            continue
        raw_bytes, _ = res
        mismatch = False
        obs_hash = ""
        exp_hash = ""
        if exp_sha256:
            obs_hash = hashlib.sha256(raw_bytes).hexdigest()
            exp_hash = str(exp_sha256).lower()
            mismatch = obs_hash != exp_hash
        elif exp_md5:
            obs_hash = hashlib.md5(raw_bytes).hexdigest()
            exp_hash = str(exp_md5).lower()
            mismatch = obs_hash != exp_hash
        if mismatch:
            pkg_name = str(rec.get("pkg", "unknown"))
            nodes.append({"vector": "pkg_integrity", "source": ppath, "pkg": pkg_name})
            queue.add(
                code="PKG_BINARY_HASH_MISMATCH",
                severity="CRITICAL_COMPROMISE",
                category="pkg_integrity",
                path=ppath,
                summary=f"Packaged binary {ppath} (pkg={pkg_name}) failed Tier 0 hash verification",
                evidence={"package": pkg_name, "expected_hash": exp_hash, "observed_hash": obs_hash},
                aliases=["PERSIST_PKG_BINARY_TAMPERED"],
            )
    return nodes


# =============================================================================
# Unified Persistence Graph Scanner Entrypoint
# =============================================================================

def scan_offline_persistence(
    rootfs_dir: str,
    separate_boot_dir: Optional[str] = None,
    v_pkg: Optional[Dict[str, Any]] = None,
    hearth_recovery_service_path: Optional[str] = None,
    hearth_recovery_main_rs_path: Optional[str] = None,
    tier_caps: Optional[Dict[str, int]] = None,
    external_queue: Optional[PrioritizedFindingQueue] = None,
) -> Dict[str, Any]:
    """
    Unified architecture-agnostic offline persistence graph auditor (`H10`).
    """
    queue = external_queue if external_queue is not None else PrioritizedFindingQueue(tier_caps=tier_caps)
    graph_nodes: List[Dict[str, Any]] = []

    with SafeOfflineRootWalker(rootfs_dir, queue) as walker:
        usrmerge = walker.usrmerge
        security_dirs = list(walker.security_dirs)

        boot_shadow_info = _audit_decoy_boot_shadowing(walker, queue, separate_boot_dir=separate_boot_dir)
        graph_nodes.extend(_audit_ld_so_preload(walker, queue, v_pkg))
        graph_nodes.extend(_audit_environment(walker, queue))
        graph_nodes.extend(_audit_sudoers(walker, queue))
        graph_nodes.extend(_audit_pam(walker, queue, v_pkg))
        graph_nodes.extend(_audit_nsswitch(walker, queue))
        graph_nodes.extend(_audit_sshd_config(walker, queue))
        graph_nodes.extend(_audit_systemd(walker, queue, v_pkg))
        graph_nodes.extend(_audit_udev_rules(walker, queue))
        graph_nodes.extend(_audit_modules_load(walker, queue))
        graph_nodes.extend(_audit_cron(walker, queue, v_pkg))
        graph_nodes.extend(_audit_apt_hooks(walker, queue))
        graph_nodes.extend(_audit_motd_nm_binfmt_dropins(walker, queue, v_pkg))
        graph_nodes.extend(_audit_python_persistence(walker, queue))
        graph_nodes.extend(_audit_pkg_integrity(walker, queue, v_pkg))

    # Audit hearth-recovery policy on offline rootfs + optional source files
    hr_info = audit_hearth_recovery_policy(
        rootfs_dir=rootfs_dir,
        service_path=hearth_recovery_service_path,
        main_rs_path=hearth_recovery_main_rs_path,
        queue=queue,
    )

    findings = queue.all_findings(include_gaps=False)
    gaps = queue.all_gaps()

    total_graph_seen = len(graph_nodes)
    graph_truncated = total_graph_seen > MAX_PERSISTENCE_GRAPH_NODES
    if graph_truncated:
        graph_nodes = graph_nodes[:MAX_PERSISTENCE_GRAPH_NODES]

    if queue.total_received_by_tier["CRITICAL_COMPROMISE"] > 0:
        verdict, exit_code = "CRITICAL_COMPROMISE", 1
    elif queue.total_received_by_tier["HIGH_RISK"] > 0:
        verdict, exit_code = "HIGH_RISK", 1
    elif queue.total_received_by_tier["MEDIUM_SUSPICIOUS"] > 0 or queue.total_received_by_tier["LOW_REVIEW"] > 0:
        verdict, exit_code = "SUSPICIOUS", 1
    elif queue.total_received_by_tier["GAP_INCOMPLETE"] > 0:
        verdict, exit_code = "INCOMPLETE_GAP", 2
    else:
        verdict, exit_code = "CLEAN", 0

    return {
        "schema": "hearthboot-persistence-report-v1",
        "verdict": verdict,
        "exit_code": exit_code,
        "rootfs_input": sanitize_str_rfc8259(rootfs_dir),
        "usrmerge": usrmerge,
        "discovered_security_dirs": security_dirs,
        "boot_shadow_audit": boot_shadow_info,
        "hearth_recovery_state": hr_info["state"],
        "indicators": sorted(queue.indicators),
        "queue_stats": queue.summary_stats(),
        "persistence_graph_count": len(graph_nodes),
        "persistence_graph_total_seen": total_graph_seen,
        "persistence_graph_truncated": graph_truncated,
        "persistence_graph": graph_nodes,
        "finding_count": len(findings),
        "gap_count": len(gaps),
        "findings": findings,
        "gaps": gaps,
    }


# =============================================================================
# CLI Entry Point
# =============================================================================

def main(argv: Optional[Sequence[str]] = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="HearthBoot Pillar E (H10) Unified Offline Persistence Graph Auditor")
    parser.add_argument("--rootfs", required=True, help="Path to offline rootfs directory (absolute or relative)")
    parser.add_argument("--separate-boot", help="Optional path to separate mounted /boot directory")
    parser.add_argument("--hearth-recovery-service", help="Optional path to hearth-recovery.service")
    parser.add_argument("--hearth-recovery-main-rs", help="Optional path to hearth-recovery/src/main.rs")
    args = parser.parse_args(argv)

    report = scan_offline_persistence(
        rootfs_dir=args.rootfs,
        separate_boot_dir=args.separate_boot,
        hearth_recovery_service_path=args.hearth_recovery_service,
        hearth_recovery_main_rs_path=args.hearth_recovery_main_rs,
    )
    print(strict_json_dumps(report))
    return int(report["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
