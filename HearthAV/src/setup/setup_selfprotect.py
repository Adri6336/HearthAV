# SPDX-License-Identifier: GPL-2.0-only
"""Progressive P0-P5 self-protection ratchet, anti-APT disarm auth, crash-safe fsync commits & zero-orphan receipts."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import tempfile
import time
from typing import Any, Iterator

TRUSTED_SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
_TRUSTED_PATH_DIRS = frozenset({"/usr/sbin", "/usr/bin", "/sbin", "/bin"})
# Strict allowlist for sanitized installer/build child environments (RC-03):
# blocks BASH_FUNC_*, LD_*, PYTHON*, RUST*, CARGO_*, CC/CXX/CFLAGS/LDFLAGS,
# CURL_*, SSL_*, *_PROXY, GLIBC_TUNABLES, PERL*/RUBY*/NODE*, TMPDIR, etc.
_ALLOWED_ENV_KEYS = frozenset({
    "HOME", "USER", "LOGNAME", "SHELL",
    "TERM", "COLORTERM", "NO_COLOR", "FORCE_COLOR", "COLUMNS", "LINES",
    "LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "LC_COLLATE", "LC_TIME", "LC_NUMERIC", "TZ",
    "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
    "XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_CURRENT_DESKTOP", "XDG_SESSION_TYPE",
    "DBUS_SESSION_BUS_ADDRESS", "SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT",
    "SOURCE_DATE_EPOCH", "HEARTH_OWNER_AUTH_TOKEN", "HEARTH_CARGO_CACHE",
    "HEARTH_TRUSTED_RUSTUP_SHA256", "HEARTHAV_BUNDLE_DIR", "HEARTHAV_BUNDLE_ARCHIVE",
})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
_CHALLENGE_RE = re.compile(r"^HEARTH-[A-Z0-9]{4,}$")
_SEAL_KEY_RE = re.compile(
    r"^(?:setup_bundle|rescue_deb|activator_script|desktop_manifest|generation_receipt|owner_auth_token)$"
)
_MAX_LEASE_TTL_NS = 120 * 1_000_000_000  # Mirrors hearth-bpf transition_until 120s hard cap.
_OPEN_RO = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_OPEN_DIR = (
    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    | (os.O_DIRECTORY if hasattr(os, "O_DIRECTORY") else 0)
)

TIER_LABELS = {
    -1: "Unprotected · Pre-P0 (Bootstrap Quarantine Not Yet Armed)",
    0: "P0 · Bootstrap Quarantine (Env/PATH/Verified Python)",
    1: "P1 · Root-Sealed Staging, Activator & Generation Receipts",
    2: "P2 · Systemd/Landlock Confinement & Dual-Gate Disarm Guard",
    3: "P3 · Kernel eBPF LSM Guarded Mode (512-Anchor + Sibling Kill/Ptrace)",
    4: "P4 · HearthMesh Plane::Integrity & Immune Self-Healing",
    5: "P5 · Boot Attestation & Debian Live Offline Rescue Root-of-Trust",
}


@dataclass(frozen=True)
class ProtectionAssessment:
    """Verified active self-protection tier and transparent next-tier upgrade path."""

    tier: int
    label: str
    active_layers: tuple[str, ...]
    missing_for_next: tuple[str, ...]


@dataclass(frozen=True)
class RatchetDecision:
    """Monotonic anti-downgrade decision for protection-tier transitions."""

    allowed: bool
    prev_tier: int
    next_tier: int
    reason: str


@dataclass(frozen=True)
class LifecycleAuthDecision:
    """Dual-gate authorization verdict separating legitimate owners from AI-APT disarm."""

    allowed: bool
    method: str
    reason: str


def _is_strict_int(value: Any) -> bool:
    return type(value) is int


def _const_eq_str(a: str, b: str) -> bool:
    """Constant-time string comparison safe against non-ASCII chars and surrogates."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    try:
        return hmac.compare_digest(a.encode("utf-8", errors="strict"), b.encode("utf-8", errors="strict"))
    except UnicodeEncodeError:
        return False


def assess_protection_tier(
    *,
    env_sanitized: bool = False,
    root_sealed: bool = False,
    unit_confined: bool = False,
    bpf_guarded: bool = False,
    mesh_integrity: bool = False,
    offline_rescue: bool = False,
) -> ProtectionAssessment:
    """Compute highest contiguous verified self-protection tier (-1=Unprotected, P0..P5)."""
    checks = (
        (0, "bootstrap_env_quarantine", bool(env_sanitized), "Sanitize PATH/LD_PRELOAD/BASH_ENV and use root-owned python3 -IB"),
        (1, "root_sealed_staging_and_receipt", bool(root_sealed), "Root-seal staged bundle, activator script & generation receipt"),
        (2, "confinement_and_dual_gate_auth", bool(unit_confined), "Enable hardened systemd/Landlock confinement and dual-gate disarm guard"),
        (3, "kernel_bpf_lsm_guarded", bool(bpf_guarded), "Enable BPF LSM guarded mode (512-slot protected_disk + sibling signal/ptrace guard)"),
        (4, "hearthmesh_integrity_and_immune", bool(mesh_integrity), "Bridge SELF_DEFENSE tamper signals to HearthMesh Plane::Integrity + HearthImmune"),
        (5, "boot_and_offline_rescue_root", bool(offline_rescue), "Install verified Debian Live Offline Rescue & boot-time verification"),
    )
    active: list[str] = []
    tier = -1
    missing: list[str] = []
    for idx, name, present, hint in checks:
        if present and tier == idx - 1:
            tier = idx
            active.append(name)
        elif not present:
            missing.append(hint)
            break
        else:
            break
    return ProtectionAssessment(
        tier=tier,
        label=TIER_LABELS[tier],
        active_layers=tuple(active),
        missing_for_next=tuple(missing),
    )


def check_monotonic_ratchet(
    *,
    prev_tier: int,
    next_tier: int,
    explicit_downgrade_auth: bool = False,
) -> RatchetDecision:
    """Block silent protection-tier downgrades unless explicitly owner-authorized."""
    if not _is_strict_int(prev_tier) or not _is_strict_int(next_tier):
        return RatchetDecision(False, -1, -1, "Invalid protection tier type.")
    prev_i = max(-1, min(5, prev_tier))
    next_i = max(-1, min(5, next_tier))
    if next_i >= prev_i:
        return RatchetDecision(True, prev_i, next_i, "monotonic-upgrade-or-equal")
    if explicit_downgrade_auth:
        return RatchetDecision(True, prev_i, next_i, "owner-authorized-downgrade")
    return RatchetDecision(
        False, prev_i, next_i,
        f"Refused silent protection downgrade from P{prev_i} to P{next_i} without explicit owner authorization.",
    )


def sanitize_environment(env: dict[str, Any]) -> dict[str, str]:
    """Allowlist-quarantine installer/build env vars and pin PATH strictly to root system dirs."""
    out: dict[str, str] = {}
    if not isinstance(env, dict):
        return {"PATH": TRUSTED_SYSTEM_PATH}
    for raw_k, raw_v in env.items():
        if not isinstance(raw_k, str) or not isinstance(raw_v, str):
            continue
        if "\x00" in raw_k or "\x00" in raw_v:
            continue
        k = raw_k.strip()
        if k != raw_k or not k:
            continue
        if k == "CARGO_BUILD_JOBS":
            if raw_v.isascii() and raw_v.isdigit() and 1 <= int(raw_v) <= 256:
                out[k] = raw_v
            continue
        if k not in _ALLOWED_ENV_KEYS:
            continue
        out[k] = raw_v[:4096]

    raw_path = env.get("PATH", "") if isinstance(env.get("PATH"), str) else ""
    kept: list[str] = []
    for seg in raw_path.split(":"):
        if "\x00" in seg:
            continue
        norm = seg.rstrip("/")
        if norm in _TRUSTED_PATH_DIRS and norm not in kept:
            kept.append(norm)
    for req in ("/usr/sbin", "/usr/bin", "/sbin", "/bin"):
        if req not in kept:
            kept.append(req)
    out["PATH"] = ":".join(kept)
    return out


def _open_rel_dir_nofollow(root_fd: int, parts: tuple[str, ...]) -> int:
    """Walk relative directory parts strictly with O_NOFOLLOW | O_DIRECTORY | O_NONBLOCK."""
    cur_fd = os.dup(root_fd)
    try:
        for part in parts:
            if not part or part in (".", "..") or "/" in part or "\x00" in part:
                raise PermissionError(f"Invalid path component: {part!r}")
            nxt = os.open(part, _OPEN_DIR, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _read_regular_fd_bounded(
    fd: int,
    *,
    expected_uid: int | None,
    allow_group_read: bool,
    min_bytes: int = 1,
    max_bytes: int = 64 * 1024 * 1024,
) -> bytes | None:
    st = os.fstat(fd)
    bad_mask = 0o022 if allow_group_read else 0o077
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or (st.st_mode & bad_mask) != 0:
        return None
    if expected_uid is not None and st.st_uid != expected_uid:
        return None
    if not (min_bytes <= st.st_size <= max_bytes):
        return None
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(65536, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)
    if total < min_bytes:
        return None
    return b"".join(chunks)


def verify_regular_private_file(
    path: Path,
    *,
    expected_uid: int | None = None,
    allow_group_read: bool = False,
    max_bytes: int = 64 * 1024 * 1024,
) -> bool:
    """TOCTOU- and FIFO-safe descriptor check: O_NOFOLLOW | O_NONBLOCK + fstat + regular + nlink==1."""
    uid = os.getuid() if expected_uid is None else expected_uid
    try:
        fd = os.open(path, _OPEN_RO)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        bad_mode_mask = 0o022 if allow_group_read else 0o077
        return (
            stat.S_ISREG(st.st_mode)
            and st.st_uid == uid
            and st.st_nlink == 1
            and (st.st_mode & bad_mode_mask) == 0
            and 0 < st.st_size <= max_bytes
        )
    except OSError:
        return False
    finally:
        os.close(fd)


def fsync_directory(dir_path: Path) -> None:
    """Pillai et al. (USENIX OSDI 2014) durability barrier: fsync parent directory after rename."""
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    fd = os.open(dir_path, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write_durable(
    path: Path,
    data: bytes,
    *,
    mode: int = 0o644,
    _inject_crash_before_replace: bool = False,
) -> None:
    """Crash-consistent atomic commit: mkstemp -> write -> fsync(file) -> replace -> fsync(parent_dir)."""
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.tmp.", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        if _inject_crash_before_replace:
            raise RuntimeError("Injected pre-replace crash fault")
        os.replace(tmp_path, path)
        fsync_directory(parent)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _read_seal_entries(seal_path: Path, *, expect_root: bool = True) -> dict[str, str] | None:
    try:
        dir_fd = os.open(seal_path.parent, _OPEN_DIR)
    except OSError:
        return None
    fd = -1
    try:
        pst = os.fstat(dir_fd)
        if not stat.S_ISDIR(pst.st_mode) or (pst.st_mode & 0o022) != 0:
            return None
        if expect_root and pst.st_uid != 0:
            return None
        fd = os.open(seal_path.name, _OPEN_RO, dir_fd=dir_fd)
        data = _read_regular_fd_bounded(
            fd,
            expected_uid=0 if expect_root else None,
            allow_group_read=True,
            min_bytes=1,
            max_bytes=8192,
        )
        if data is None:
            return None
        raw = data.decode("ascii", errors="strict")
    except (OSError, UnicodeError):
        return None
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dir_fd)

    entries: dict[str, str] = {}
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        parts = s.split()
        if len(parts) != 2 or not _SEAL_KEY_RE.fullmatch(parts[0]) or not _SHA256_RE.fullmatch(parts[1]):
            return None
        if parts[0] in entries:
            return None
        entries[parts[0]] = parts[1]
    return entries


def _sha256_open_private(
    path: Path,
    *,
    expected_uid: int | None = None,
    allow_group_read: bool = False,
    dir_fd: int | None = None,
    max_bytes: int = 128 * 1024 * 1024,
) -> str | None:
    uid = os.getuid() if expected_uid is None else expected_uid
    try:
        fd = os.open(str(path), _OPEN_RO, dir_fd=dir_fd) if dir_fd is not None else os.open(path, _OPEN_RO)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        bad_mask = 0o022 if allow_group_read else 0o077
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != uid
            or st.st_nlink != 1
            or (st.st_mode & bad_mask) != 0
            or not (0 < st.st_size <= max_bytes)
        ):
            return None
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            h.update(chunk)
        return h.hexdigest() if total > 0 else None
    except OSError:
        return None
    finally:
        os.close(fd)


def read_verified_post_reboot_activator(
    script_path: Path,
    seal_path: Path,
    *,
    expect_root: bool = True,
) -> bytes | None:
    """Atomically read & verify post-reboot activator bytes from a single O_NOFOLLOW|O_NONBLOCK FD."""
    entries = _read_seal_entries(seal_path, expect_root=expect_root)
    if not entries or "activator_script" not in entries:
        return None
    try:
        dir_fd = os.open(script_path.parent, _OPEN_DIR)
    except OSError:
        return None
    fd = -1
    try:
        pst = os.fstat(dir_fd)
        if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != os.getuid() or (pst.st_mode & 0o022) != 0:
            return None
        fd = os.open(script_path.name, _OPEN_RO, dir_fd=dir_fd)
        data = _read_regular_fd_bounded(
            fd,
            expected_uid=os.getuid(),
            allow_group_read=False,
            min_bytes=4,
            max_bytes=256 * 1024,
        )
        if data is None or b"\x00" in data or not data.startswith(b"#!"):
            return None
        actual = hashlib.sha256(data).hexdigest()
        return data if hmac.compare_digest(actual, entries["activator_script"]) else None
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dir_fd)


def verify_post_reboot_activator(
    script_path: Path,
    seal_path: Path,
    *,
    expect_root: bool = True,
) -> bool:
    """Verify post-reboot activate-bpf-lsm.sh against its root-owned seal digest."""
    return read_verified_post_reboot_activator(script_path, seal_path, expect_root=expect_root) is not None


def exec_verified_activator(
    script_path: Path,
    seal_path: Path,
    *,
    expect_root: bool = True,
) -> int:
    """Verify activator once in memory and exec /bin/bash via anonymous memfd (zero TOCTOU)."""
    data = read_verified_post_reboot_activator(script_path, seal_path, expect_root=expect_root)
    if data is None:
        return 1
    mfd = os.memfd_create("hearthav-activator", 0)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(mfd, view[written:])
        os.lseek(mfd, 0, os.SEEK_SET)
        os.set_inheritable(mfd, True)
        clean_env = {
            k: v for k, v in sanitize_environment(dict(os.environ)).items()
            if not k.startswith(("HEARTHAV_BUNDLE_", "HEARTH_"))
        }
        os.execve("/bin/bash", ["/bin/bash", "-p", f"/proc/self/fd/{mfd}"], clean_env)
    except BaseException:
        os.close(mfd)
        raise
    return 1


def verify_user_unit_and_launcher(path: Path, *, expected_sha256: str) -> bool:
    """Verify a user systemd unit or CLI launcher file against an anchored SHA-256 digest."""
    if not isinstance(expected_sha256, str) or not _SHA256_RE.fullmatch(expected_sha256):
        return False
    actual = _sha256_open_private(path, expected_uid=os.getuid(), allow_group_read=True)
    return actual is not None and hmac.compare_digest(actual, expected_sha256)


def build_protected_runtime_manifest(app_dir: Path, files: list[Path]) -> dict[str, Any]:
    """Build canonical SHA-256 manifest covering desktop runtime files for root sealing."""
    entries: dict[str, str] = {}
    root = app_dir.resolve()
    for p in sorted(files, key=lambda x: str(x)):
        rel = p.resolve().relative_to(root).as_posix()
        dig = _sha256_open_private(p, expected_uid=os.getuid(), allow_group_read=True)
        if dig is None:
            raise ValueError(f"Unsafe runtime file excluded from manifest: {p}")
        entries[rel] = dig
    canonical = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("ascii")
    return {
        "schema_version": 1,
        "root": str(root),
        "file_count": len(entries),
        "manifest_sha256": hashlib.sha256(canonical).hexdigest(),
        "files": entries,
    }


def _collect_actual_tree_files(dir_fd: int, prefix: str, out: set[str], depth: int = 0) -> bool:
    """Walk directory tree via dir_fd without following symlinks; reject __pycache__ & rogue files."""
    if depth > 8:
        return False
    try:
        names = sorted(os.listdir(dir_fd))
    except OSError:
        return False
    for name in names:
        # Never skip __pycache__: python3 -IB still executes pre-existing trojanized .pyc files!
        if name == "__pycache__":
            return False
        rel = f"{prefix}/{name}" if prefix else name
        try:
            st = os.lstat(name, dir_fd=dir_fd)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            return False
        if stat.S_ISDIR(st.st_mode):
            try:
                sub_fd = os.open(name, _OPEN_DIR, dir_fd=dir_fd)
            except OSError:
                return False
            try:
                if not _collect_actual_tree_files(sub_fd, rel, out, depth + 1):
                    return False
            finally:
                os.close(sub_fd)
        elif stat.S_ISREG(st.st_mode):
            out.add(rel)
        else:
            return False
    return True


def verify_runtime_manifest(
    app_dir: Path,
    manifest: dict[str, Any],
    *,
    expected_manifest_sha256: str | None = None,
) -> bool:
    """Verify desktop runtime manifest via component-wise O_NOFOLLOW openat + extra-file rejection."""
    if not isinstance(manifest, dict):
        return False
    if not _is_strict_int(manifest.get("schema_version")) or manifest["schema_version"] != 1:
        return False
    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        return False
    if not _is_strict_int(manifest.get("file_count")) or manifest["file_count"] != len(files):
        return False
    claimed_sha = manifest.get("manifest_sha256", "")
    if not isinstance(claimed_sha, str) or not _SHA256_RE.fullmatch(claimed_sha):
        return False
    if expected_manifest_sha256 is not None:
        if not isinstance(expected_manifest_sha256, str) or not _SHA256_RE.fullmatch(expected_manifest_sha256):
            return False
        if not hmac.compare_digest(expected_manifest_sha256, claimed_sha):
            return False
    canonical = json.dumps(files, sort_keys=True, separators=(",", ":")).encode("ascii")
    if not hmac.compare_digest(hashlib.sha256(canonical).hexdigest(), claimed_sha):
        return False

    try:
        root_fd = os.open(app_dir, _OPEN_DIR)
    except OSError:
        return False
    try:
        rst = os.fstat(root_fd)
        if not stat.S_ISDIR(rst.st_mode) or rst.st_uid != os.getuid() or (rst.st_mode & 0o022) != 0:
            return False
        # Reject extra unmanifested files (e.g. dropped sitecustomize.py) or symlinks inside app_dir.
        actual_files: set[str] = set()
        if not _collect_actual_tree_files(root_fd, "", actual_files):
            return False
        if actual_files != set(files.keys()):
            return False
        for rel, expected in files.items():
            if (
                not isinstance(rel, str)
                or not isinstance(expected, str)
                or not rel
                or rel.startswith("/")
                or "\x00" in rel
                or not _SHA256_RE.fullmatch(expected)
            ):
                return False
            parts = tuple(rel.split("/"))
            if any(p in ("", ".", "..") for p in parts):
                return False
            parent_fd = _open_rel_dir_nofollow(root_fd, parts[:-1])
            try:
                actual = _sha256_open_private(
                    Path(parts[-1]),
                    expected_uid=os.getuid(),
                    allow_group_read=True,
                    dir_fd=parent_fd,
                )
            finally:
                os.close(parent_fd)
            if actual is None or not hmac.compare_digest(actual, expected):
                return False
        return True
    except (OSError, PermissionError):
        return False
    finally:
        os.close(root_fd)


def generate_ephemeral_challenge() -> str:
    """Generate a short human-readable ephemeral confirmation token resisting TIOCSTI/scripted disarm."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    code = "".join(secrets.choice(alphabet) for _ in range(4))
    return f"HEARTH-{code}"


def _verify_owner_auth_token(raw_tok: str, expected_token_sha256: str) -> LifecycleAuthDecision:
    if not (16 <= len(raw_tok) <= 256) or not isinstance(expected_token_sha256, str):
        return LifecycleAuthDecision(False, "token", "Invalid or unconfigured HEARTH_OWNER_AUTH_TOKEN.")
    try:
        tok_bytes = raw_tok.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return LifecycleAuthDecision(False, "token", "Invalid non-UTF-8 HEARTH_OWNER_AUTH_TOKEN.")
    if expected_token_sha256.startswith("scrypt$"):
        parts = expected_token_sha256.split("$")
        if len(parts) != 3 or not re.fullmatch(r"[0-9a-f]{32}", parts[1]) or not _SHA256_RE.fullmatch(parts[2]):
            return LifecycleAuthDecision(False, "token", "Invalid scrypt owner token verifier.")
        derived = hashlib.scrypt(tok_bytes, salt=bytes.fromhex(parts[1]), n=16384, r=8, p=1, dklen=32).hex()
        if _const_eq_str(derived, parts[2]):
            return LifecycleAuthDecision(True, "owner-token", "Authorized via verified out-of-band owner token.")
        return LifecycleAuthDecision(False, "token", "HEARTH_OWNER_AUTH_TOKEN digest mismatch.")
    if not _SHA256_RE.fullmatch(expected_token_sha256):
        return LifecycleAuthDecision(False, "token", "Invalid or unconfigured HEARTH_OWNER_AUTH_TOKEN.")
    if _const_eq_str(hashlib.sha256(tok_bytes).hexdigest(), expected_token_sha256):
        return LifecycleAuthDecision(True, "owner-token", "Authorized via verified out-of-band owner token.")
    return LifecycleAuthDecision(False, "token", "HEARTH_OWNER_AUTH_TOKEN digest mismatch.")


def authorize_destructive_lifecycle(
    *,
    action: str,
    auto_yes: bool,
    interactive_tty: bool,
    env: dict[str, Any],
    armed_tier: int,
    challenge_token: str = "",
    challenge_response: str = "",
    expected_token_sha256: str = "",
) -> LifecycleAuthDecision:
    """Dual-gate authorization separating legitimate owners from AI-APT silent disarm (--purge -y)."""
    if action not in ("uninstall", "purge"):
        return LifecycleAuthDecision(False, "invalid", f"Unsupported destructive action: {action}")
    if not _is_strict_int(armed_tier):
        return LifecycleAuthDecision(False, "invalid", "Invalid armed protection tier.")
    tier = max(-1, min(5, armed_tier))

    # Path 1: Out-of-band headless owner token (never stored plaintext on disk; verified via SHA-256).
    raw_tok = env.get("HEARTH_OWNER_AUTH_TOKEN", "") if isinstance(env, dict) else ""
    if isinstance(raw_tok, str) and raw_tok:
        return _verify_owner_auth_token(raw_tok, expected_token_sha256)

    # Path 2: Non-interactive -y is DENIED for purge on ANY sealed/installed tier (>= P1)
    # and for uninstall whenever >= P2 is armed (blocks AI-APT silent disarm!).
    if auto_yes or not interactive_tty:
        min_block_tier = 1 if action == "purge" else 2
        if tier >= min_block_tier:
            return LifecycleAuthDecision(
                False, "blocked-noninteractive",
                f"Blocked non-interactive --{action} -y while P{tier} self-protection is armed. "
                "Run interactively in a terminal or supply a verified HEARTH_OWNER_AUTH_TOKEN.",
            )
        return LifecycleAuthDecision(True, "unarmed-cli", f"Allowed at pre-hardening tier (P{tier}).")

    # Path 3: Interactive TTY human-presence challenge (FAIL-CLOSED when challenge missing at armed tiers).
    resp = challenge_response.strip().upper() if isinstance(challenge_response, str) else ""
    tok = challenge_token.strip().upper() if isinstance(challenge_token, str) else ""
    if action == "purge":
        if tier >= 1:
            if not _CHALLENGE_RE.fullmatch(tok):
                return LifecycleAuthDecision(False, "tty-challenge", "Missing or invalid ephemeral purge challenge token.")
            expected = f"PURGE {tok}"
            if _const_eq_str(resp, expected):
                return LifecycleAuthDecision(True, "tty-challenge", "Authorized via interactive human-presence purge challenge.")
            return LifecycleAuthDecision(False, "tty-challenge", f"Purge confirmation mismatch (expected '{expected}').")
        if tok:
            expected = f"PURGE {tok}"
            if _CHALLENGE_RE.fullmatch(tok) and _const_eq_str(resp, expected):
                return LifecycleAuthDecision(True, "tty-challenge", "Authorized via interactive purge challenge.")
            return LifecycleAuthDecision(False, "tty-challenge", f"Purge confirmation mismatch (expected '{expected}').")
        if _const_eq_str(resp, "PURGE"):
            return LifecycleAuthDecision(True, "tty-confirm", "Authorized via interactive PURGE confirmation.")
        return LifecycleAuthDecision(False, "tty-confirm", "Purge confirmation mismatch (expected 'PURGE').")

    # Standard uninstall: fail CLOSED at tier >= 2 unless a valid ephemeral challenge token is echoed.
    if tier >= 2:
        if not _CHALLENGE_RE.fullmatch(tok):
            return LifecycleAuthDecision(False, "tty-challenge", "Missing or invalid ephemeral uninstall challenge token.")
        expected = f"UNINSTALL {tok}"
        if _const_eq_str(resp, expected):
            return LifecycleAuthDecision(True, "tty-challenge", "Authorized via interactive uninstall challenge.")
        return LifecycleAuthDecision(False, "tty-challenge", f"Uninstall confirmation mismatch (expected '{expected}').")
    if tok:
        expected = f"UNINSTALL {tok}"
        if _CHALLENGE_RE.fullmatch(tok) and _const_eq_str(resp, expected):
            return LifecycleAuthDecision(True, "tty-challenge", "Authorized via interactive uninstall challenge.")
        return LifecycleAuthDecision(False, "tty-challenge", f"Uninstall confirmation mismatch (expected '{expected}').")
    if resp in ("Y", "YES"):
        return LifecycleAuthDecision(True, "tty-confirm", "Authorized via interactive confirmation.")
    return LifecycleAuthDecision(False, "tty-confirm", "Uninstall cancelled by user.")


_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
_BOOT_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _current_boot_id(boot_id_path: Path = _BOOT_ID_PATH) -> str:
    """Read and validate the current kernel boot UUID (/proc/sys/kernel/random/boot_id) to block cross-reboot replay (RC-60)."""
    fd = os.open(boot_id_path, _OPEN_RO)
    try:
        raw = os.read(fd, 64).decode("ascii", errors="strict").strip().lower()
    finally:
        os.close(fd)
    if not _BOOT_ID_RE.fullmatch(raw):
        raise ValueError("Invalid kernel boot_id")
    return raw


def _lease_canonical(lease: dict[str, Any]) -> bytes:
    fields = {
        "uid": lease["uid"],
        "action": lease["action"],
        "boot_id": lease["boot_id"],
        "issued_boot_ns": lease["issued_boot_ns"],
        "expires_boot_ns": lease["expires_boot_ns"],
        "nonce": lease["nonce"],
    }
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("ascii")


def issue_maintenance_lease(
    *,
    uid: int,
    action: str,
    now_boot_ns: int,
    ttl_s: int,
    secret_key: bytes,
    boot_id: str | None = None,
) -> dict[str, Any]:
    """Issue a boot_id-bound HMAC-SHA256 CLOCK_BOOTTIME maintenance lease (<= 120s, strict types)."""
    if action not in ("update", "uninstall", "purge"):
        raise ValueError("Unsupported maintenance lease action")
    if not (_is_strict_int(uid) and 0 <= uid <= 65534):
        raise ValueError("Invalid lease UID")
    if not (_is_strict_int(ttl_s) and 1 <= ttl_s <= 120):
        raise ValueError("Invalid lease TTL")
    if not (_is_strict_int(now_boot_ns) and now_boot_ns >= 0):
        raise ValueError("Invalid CLOCK_BOOTTIME value")
    if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) < 16:
        raise ValueError("Invalid lease secret key")
    bid = _current_boot_id() if boot_id is None else boot_id
    if not isinstance(bid, str) or not _BOOT_ID_RE.fullmatch(bid):
        raise ValueError("Invalid lease boot_id")
    lease: dict[str, Any] = {
        "uid": uid,
        "action": action,
        "boot_id": bid,
        "issued_boot_ns": now_boot_ns,
        "expires_boot_ns": now_boot_ns + ttl_s * 1_000_000_000,
        "nonce": secrets.token_hex(16),
    }
    lease["mac"] = hmac.new(bytes(secret_key), _lease_canonical(lease), hashlib.sha256).hexdigest()
    return lease


def validate_maintenance_lease(
    lease: dict[str, Any],
    *,
    uid: int,
    action: str,
    now_boot_ns: int,
    secret_key: bytes,
    consumed_nonces: set[str] | None = None,
    current_boot_id: str | None = None,
) -> bool:
    """Validate boot_id-bound CLOCK_BOOTTIME maintenance lease fail-closed against cross-reboot & same-boot replay."""
    try:
        if not isinstance(lease, dict) or not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) < 16:
            return False
        if not (_is_strict_int(uid) and 0 <= uid <= 65534):
            return False
        if not (_is_strict_int(now_boot_ns) and now_boot_ns >= 0):
            return False
        expected_bid = _current_boot_id() if current_boot_id is None else current_boot_id
        if not isinstance(expected_bid, str) or not _BOOT_ID_RE.fullmatch(expected_bid):
            return False
        l_uid = lease["uid"]
        l_action = lease["action"]
        l_bid = lease.get("boot_id", "")
        issued = lease["issued_boot_ns"]
        expires = lease["expires_boot_ns"]
        nonce = lease["nonce"]
        mac = lease.get("mac", "")
        if not (_is_strict_int(l_uid) and _is_strict_int(issued) and _is_strict_int(expires)):
            return False
        if l_uid != uid or not isinstance(l_action, str) or l_action != action:
            return False
        if not isinstance(l_bid, str) or not _BOOT_ID_RE.fullmatch(l_bid) or not hmac.compare_digest(l_bid, expected_bid):
            return False
        if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
            return False
        if consumed_nonces is not None and nonce in consumed_nonces:
            return False
        if issued < 0 or expires <= issued or (expires - issued) > _MAX_LEASE_TTL_NS:
            return False
        if now_boot_ns < issued or now_boot_ns >= expires:
            return False
        if not isinstance(mac, str) or not _SHA256_RE.fullmatch(mac):
            return False
        expected = hmac.new(bytes(secret_key), _lease_canonical(lease), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, expected):
            return False
        if consumed_nonces is not None:
            consumed_nonces.add(nonce)
        return True
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        return False


_MAX_ACTIVE_NONCES = 4096


def consume_maintenance_lease_locked(
    lease: dict[str, Any],
    *,
    uid: int,
    action: str,
    secret_key: bytes,
    nonce_store_path: Path,
    now_boot_ns: int | None = None,
    expected_store_uid: int | None = None,
    current_boot_id: str | None = None,
) -> bool:
    """Validate and single-use consume a lease under an exclusive flock with expiry-only pruning."""
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME) if now_boot_ns is None else now_boot_ns
    owner_uid = os.getuid() if expected_store_uid is None else expected_store_uid
    store = Path(nonce_store_path)
    lock_path = store.with_name(store.name + ".lock")
    lock_flags = os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR | os.O_CLOEXEC
    try:
        lock_fd = os.open(lock_path, lock_flags, 0o600)
    except OSError:
        return False
    try:
        lst = os.fstat(lock_fd)
        if not stat.S_ISREG(lst.st_mode) or lst.st_uid != owner_uid or (lst.st_mode & 0o077) != 0:
            return False
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        active: dict[str, int] = {}
        try:
            nfd = os.open(store, _OPEN_RO)
            try:
                nraw = _read_regular_fd_bounded(
                    nfd, expected_uid=owner_uid, allow_group_read=False, min_bytes=0, max_bytes=512 * 1024
                )
            finally:
                os.close(nfd)
            if nraw is None:
                return False
            for ln in nraw.decode("ascii", errors="strict").splitlines():
                tok = ln.strip()
                if not tok:
                    continue
                parts = tok.split()
                if len(parts) == 2 and parts[0].isascii() and parts[0].isdigit() and _NONCE_RE.fullmatch(parts[1]):
                    exp_ns = int(parts[0])
                    if exp_ns > now_ns:
                        active[parts[1]] = max(active.get(parts[1], 0), exp_ns)
                elif len(parts) == 1 and _NONCE_RE.fullmatch(parts[0]):
                    # Legacy bare nonce without expiry: retain conservatively so it is never evicted early.
                    active[parts[0]] = max(active.get(parts[0], 0), now_ns + _MAX_LEASE_TTL_NS)
        except FileNotFoundError:
            pass
        except (OSError, UnicodeError):
            return False

        if len(active) >= _MAX_ACTIVE_NONCES:
            # Fail closed when active unexpired window is saturated; NEVER evict unexpired nonces.
            return False
        consumed = set(active.keys())
        if not validate_maintenance_lease(
            lease,
            uid=uid,
            action=action,
            now_boot_ns=now_ns,
            secret_key=secret_key,
            consumed_nonces=consumed,
            current_boot_id=current_boot_id,
        ):
            return False
        active[lease["nonce"]] = int(lease["expires_boot_ns"])
        ordered = sorted(active.items(), key=lambda kv: (kv[1], kv[0]))
        payload = "".join(f"{exp} {nc}\n" for nc, exp in ordered).encode("ascii")
        atomic_write_durable(store, payload, mode=0o600)
        return True
    except OSError:
        return False
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(lock_fd)


def _validate_abs_path_list(raw: Any) -> bool:
    if not isinstance(raw, list):
        return False
    for item in raw:
        if not isinstance(item, str) or not item.startswith("/") or "\x00" in item:
            return False
        parts = Path(item).parts
        if ".." in parts:
            return False
    return True


def build_generation_receipt(
    *,
    generation: int,
    uid: int,
    protection_tier: int,
    app_files: list[Path],
    state_paths: list[Path],
    purge_only_paths: list[Path],
) -> dict[str, Any]:
    """Build deterministic, hash-bound installation receipt driving zero-orphan uninstall & purge."""
    body = {
        "schema_version": 1,
        "generation": int(generation),
        "uid": int(uid),
        "protection_tier": max(0, min(5, int(protection_tier))),
        "app_files": sorted(str(p) for p in app_files),
        "state_paths": sorted(str(p) for p in state_paths),
        "purge_only_paths": sorted(str(p) for p in purge_only_paths),
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body["receipt_sha256"] = hashlib.sha256(canonical).hexdigest()
    return body


def verify_generation_receipt(
    receipt: dict[str, Any],
    *,
    expected_receipt_sha256: str | None = None,
) -> bool:
    """Verify receipt structural integrity, strict types/ranges, and optional root-seal digest binding."""
    if not isinstance(receipt, dict):
        return False
    if not _is_strict_int(receipt.get("schema_version")) or receipt["schema_version"] != 1:
        return False
    gen = receipt.get("generation")
    uid = receipt.get("uid")
    tier = receipt.get("protection_tier")
    if not (_is_strict_int(gen) and gen >= 1):
        return False
    if not (_is_strict_int(uid) and 0 <= uid <= 65534):
        return False
    if not (_is_strict_int(tier) and 0 <= tier <= 5):
        return False
    for key in ("app_files", "state_paths", "purge_only_paths"):
        if not _validate_abs_path_list(receipt.get(key)):
            return False
    claimed = receipt.get("receipt_sha256", "")
    if not isinstance(claimed, str) or not _SHA256_RE.fullmatch(claimed):
        return False
    if expected_receipt_sha256 is not None:
        if not isinstance(expected_receipt_sha256, str) or not _SHA256_RE.fullmatch(expected_receipt_sha256):
            return False
        if not hmac.compare_digest(expected_receipt_sha256, claimed):
            return False
    body = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.compare_digest(hashlib.sha256(canonical).hexdigest(), claimed)


def _relative_parts_within_boundary(raw_path: str, boundary: Path) -> tuple[str, ...] | None:
    if not isinstance(raw_path, str) or not raw_path.startswith("/") or "\x00" in raw_path:
        return None
    p = Path(raw_path)
    if ".." in p.parts:
        return None
    try:
        b = boundary.resolve()
        rel = p.relative_to(b)
    except ValueError:
        return None
    parts = rel.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        return None
    return parts


def _purge_dir_fd_recursive(dir_fd: int, depth: int = 0) -> None:
    if depth > 16:
        raise OSError("Directory purge depth limit exceeded")
    for name in sorted(os.listdir(dir_fd)):
        st = os.lstat(name, dir_fd=dir_fd)
        if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
            sub_fd = os.open(name, _OPEN_DIR, dir_fd=dir_fd)
            try:
                _purge_dir_fd_recursive(sub_fd, depth + 1)
            finally:
                os.close(sub_fd)
            os.rmdir(name, dir_fd=dir_fd)
        else:
            os.unlink(name, dir_fd=dir_fd)


def _prefix_contains_symlink(pref: Path) -> bool:
    """True if any existing component of pref (from / down to pref) is a symlink."""
    cur = Path("/")
    for part in pref.parts[1:]:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return False
        except OSError:
            return True
        if stat.S_ISLNK(st.st_mode):
            return True
    return False


def _path_within_allowed_prefixes(raw_path: str, allowed_prefixes: tuple[Path, ...] | list[Path] | None) -> bool:
    """Defense-in-depth lexical + no-symlink prefix gate restricting receipt removal to HearthAV subtrees."""
    if allowed_prefixes is None:
        return True
    if len(allowed_prefixes) == 0:
        return False
    if not isinstance(raw_path, str) or not raw_path.startswith("/") or "\x00" in raw_path:
        return False
    p_raw = Path(raw_path)
    if ".." in p_raw.parts:
        return False
    p = Path(os.path.normpath(raw_path))
    for pref in allowed_prefixes:
        pref_str = str(pref)
        if not pref_str.startswith("/") or "\x00" in pref_str or ".." in Path(pref_str).parts:
            continue
        pref_lex = Path(os.path.normpath(pref_str))
        # Never resolve symlinks on allowed prefixes (RC-46): reject any symlinked prefix!
        if _prefix_contains_symlink(pref_lex):
            continue
        if p == pref_lex or p.is_relative_to(pref_lex):
            return True
    return False


def execute_receipt_removal(
    receipt: dict[str, Any],
    *,
    purge: bool,
    root_boundary: Path,
    expected_receipt_sha256: str | None = None,
    allowed_prefixes: tuple[Path, ...] | list[Path] | None = None,
) -> dict[str, Any]:
    """Deterministically remove receipt-tracked artifacts via O_NOFOLLOW openat/unlinkat dir_fd safety."""
    if not verify_generation_receipt(receipt, expected_receipt_sha256=expected_receipt_sha256):
        return {"ok": False, "removed": [], "errors": ["Invalid or tampered generation receipt"]}

    targets: list[str] = list(receipt["app_files"])
    if purge:
        targets.extend(receipt["state_paths"])
        targets.extend(receipt["purge_only_paths"])

    removed: list[str] = []
    errors: list[str] = []
    dirs: list[tuple[str, tuple[str, ...]]] = []

    try:
        root_fd = os.open(root_boundary.resolve(), _OPEN_DIR)
    except OSError as exc:
        return {"ok": False, "removed": [], "errors": [f"Cannot open root boundary: {exc}"]}

    try:
        for raw in sorted(set(targets), key=lambda s: (-len(Path(s).parts), s)):
            if not _path_within_allowed_prefixes(raw, allowed_prefixes):
                errors.append(f"Refused non-HearthAV receipt path: {raw}")
                continue
            parts = _relative_parts_within_boundary(raw, root_boundary)
            if parts is None:
                errors.append(f"Refused out-of-boundary path: {raw}")
                continue
            try:
                parent_fd = _open_rel_dir_nofollow(root_fd, parts[:-1])
            except FileNotFoundError:
                continue
            except (OSError, PermissionError) as exc:
                errors.append(f"Refused unsafe parent for {raw}: {exc}")
                continue
            try:
                leaf = parts[-1]
                try:
                    st = os.lstat(leaf, dir_fd=parent_fd)
                except FileNotFoundError:
                    continue
                if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                    dirs.append((raw, parts))
                else:
                    os.unlink(leaf, dir_fd=parent_fd)
                    removed.append(raw)
            except OSError as exc:
                errors.append(f"{raw}: {exc}")
            finally:
                os.close(parent_fd)

        for raw, parts in sorted(dirs, key=lambda item: (-len(item[1]), item[0])):
            try:
                parent_fd = _open_rel_dir_nofollow(root_fd, parts[:-1])
            except FileNotFoundError:
                continue
            except (OSError, PermissionError) as exc:
                errors.append(f"Refused unsafe dir parent for {raw}: {exc}")
                continue
            try:
                leaf = parts[-1]
                if purge:
                    sub_fd = os.open(leaf, _OPEN_DIR, dir_fd=parent_fd)
                    try:
                        _purge_dir_fd_recursive(sub_fd)
                    finally:
                        os.close(sub_fd)
                os.rmdir(leaf, dir_fd=parent_fd)
                removed.append(raw)
            except FileNotFoundError:
                pass
            except OSError:
                if purge:
                    errors.append(f"Directory not empty after purge: {raw}")
            finally:
                os.close(parent_fd)
    finally:
        os.close(root_fd)

    return {"ok": len(errors) == 0, "removed": removed, "errors": errors}


def plan_authorized_purge_sequence(
    *,
    armed_tier: int,
    has_bpf_guard: bool,
    has_verity: bool = False,
) -> list[dict[str, str]]:
    """Return ordered crash-safe phase plan that cleanly releases P3/P4 locks before owner purge."""
    seq: list[dict[str, str]] = [
        {"phase": "authorize_owner", "detail": f"Verify dual-gate owner consent (armed P{armed_tier})"},
    ]
    if has_bpf_guard or armed_tier >= 3:
        seq.append({"phase": "acquire_maintenance_lease", "detail": "Request bounded CLOCK_BOOTTIME transition window (<= 120s) to unlock protected_disk"})
    seq.append({"phase": "disarm_and_stop_services", "detail": "Stop desktop monitor, Bash inspector, hearthd, hearth-gate & remove avfw table"})
    if has_verity:
        seq.append({"phase": "release_immutable_and_verity", "detail": "Clear immutable attributes / unlink fs-verity targets inside maintenance lease"})
    seq.append({"phase": "receipt_purge_files", "detail": "Walk verified generation receipt + clean ESP, Polkit, units, seals, quarantine & caches"})
    seq.append({"phase": "revert_bootloader", "detail": "Surgically revert HearthAV lsm= entry and fsync parent directory"})
    seq.append({"phase": "verify_zero_orphans", "detail": "Confirm zero residual units, seals, tables, or tracked files"})
    return seq


@contextmanager
def acquire_installer_lock(lock_path: Path) -> Iterator[int]:
    """Acquire non-blocking exclusive flock on an O_NOFOLLOW | O_NONBLOCK private lockfile."""
    lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    dir_fd = os.open(lock_path.parent, _OPEN_DIR)
    fd = -1
    try:
        pst = os.fstat(dir_fd)
        if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != os.getuid() or (pst.st_mode & 0o022) != 0:
            raise PermissionError(f"Unsafe installer lock directory: {lock_path.parent}")
        fd = os.open(
            lock_path.name,
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.getuid()
            or st.st_nlink != 1
            or (st.st_mode & 0o077) != 0
        ):
            raise PermissionError(f"Unsafe installer lockfile: {lock_path}")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("Another HearthAV install, update, or uninstall is already running.") from exc
        yield fd
    finally:
        if fd >= 0:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)
        os.close(dir_fd)


def verify_bootstrap_script(script_bytes: bytes, *, expected_sha256: str | None = None) -> bool:
    """Validate fetched toolchain bootstrap script before local execution (no NUL/empty/oversize)."""
    if not isinstance(script_bytes, (bytes, bytearray)):
        return False
    if not (64 <= len(script_bytes) <= 2 * 1024 * 1024):
        return False
    if b"\x00" in script_bytes or not script_bytes.startswith(b"#!"):
        return False
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or not _SHA256_RE.fullmatch(expected_sha256):
            return False
        return hmac.compare_digest(hashlib.sha256(script_bytes).hexdigest(), expected_sha256)
    return True


def verify_bootstrap_file(
    script_path: Path,
    *,
    expected_sha256: str | None = None,
    max_bytes: int = 2 * 1024 * 1024,
) -> bool:
    """FIFO-safe, O_NOFOLLOW, size-bounded file verification for fetched bootstrap scripts."""
    try:
        fd = os.open(script_path, _OPEN_RO)
    except OSError:
        return False
    try:
        data = _read_regular_fd_bounded(
            fd,
            expected_uid=None,
            allow_group_read=True,
            min_bytes=64,
            max_bytes=max_bytes,
        )
        if data is None:
            return False
        return verify_bootstrap_script(data, expected_sha256=expected_sha256)
    except OSError:
        return False
    finally:
        os.close(fd)


def memoized_tree_digest(root: Path, subpaths: tuple[str, ...]) -> str:
    """Compute a single-pass deterministic SHA-256 over selected source subtrees (O_NOFOLLOW|O_NONBLOCK)."""
    h = hashlib.sha256()
    prune = {"target", "__pycache__", ".git", "node_modules"}
    for rel_sub in sorted(subpaths):
        target = root / rel_sub
        if target.is_symlink():
            continue
        if target.is_file():
            try:
                fd = os.open(target, _OPEN_RO)
            except OSError:
                continue
            try:
                data = _read_regular_fd_bounded(fd, expected_uid=None, allow_group_read=True, min_bytes=0)
                if data is not None:
                    h.update(rel_sub.encode("utf-8") + b"\0" + data + b"\0")
            finally:
                os.close(fd)
            continue
        if not target.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(target, topdown=True, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in prune)
            for fname in sorted(filenames):
                p = Path(dirpath) / fname
                if p.is_symlink() or not p.is_file():
                    continue
                try:
                    fd = os.open(p, _OPEN_RO)
                except OSError:
                    continue
                try:
                    data = _read_regular_fd_bounded(fd, expected_uid=None, allow_group_read=True, min_bytes=0)
                    if data is not None:
                        rel = p.relative_to(root).as_posix().encode("utf-8")
                        h.update(rel + b"\0" + data + b"\0")
                finally:
                    os.close(fd)
    return h.hexdigest()


def emit_integrity_tamper_signal(
    target_kind: str,
    detail_code: str,
    *,
    now_ns: int | None = None,
) -> dict[str, Any]:
    """Build zero-PII HearthMesh Plane::Integrity tamper observation (never leaks paths/contents)."""
    safe_kind = re.sub(r"[^a-z0-9_.-]", "", str(target_kind).lower())[:32] or "unknown"
    safe_code = re.sub(r"[^a-z0-9_.-]", "", str(detail_code).lower())[:48] or "tamper"
    cause_digest = hashlib.sha256(f"self_tamper:{safe_kind}:{safe_code}".encode("ascii")).hexdigest()[:16]
    return {
        "rule": "protect.self_tamper",
        "plane": "Integrity",
        "tactic": "DefenseEvasion",
        "e_value": 15.0,
        "hard_invariant": True,
        "freeze_learners": True,
        "target_kind": safe_kind,
        "detail_code": safe_code,
        "cause_key": int(cause_digest, 16),
        "ts_ns": time.monotonic_ns() if now_ns is None else int(now_ns),
    }


def _collect_manifest_files(app: Path) -> list[Path]:
    collected: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(app, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for fname in sorted(filenames):
            if fname.endswith((".pyc", ".pyo")):
                continue
            fp = Path(dirpath) / fname
            if not fp.is_symlink() and fp.is_file():
                collected.append(fp)
    return collected


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthSetup self-protection CLI helper.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_auth = sub.add_parser("authorize-destructive")
    p_auth.add_argument("--action", choices=("uninstall", "purge"), required=True)
    p_auth.add_argument("--auto-yes", action="store_true")
    p_auth.add_argument("--interactive", action="store_true")
    p_auth.add_argument("--tier", type=int, default=0)
    p_auth.add_argument("--challenge", default="")
    p_auth.add_argument("--response", default="")
    p_auth.add_argument("--seal-file", default="")

    p_va = sub.add_parser("verify-activator")
    p_va.add_argument("--script", type=Path, required=True)
    p_va.add_argument("--seal", type=Path, required=True)

    p_ea = sub.add_parser("exec-verified-activator")
    p_ea.add_argument("--script", type=Path, required=True)
    p_ea.add_argument("--seal", type=Path, required=True)

    p_vb = sub.add_parser("verify-bootstrap")
    p_vb.add_argument("--script", type=Path, required=True)
    p_vb.add_argument("--expected-sha256", default=None)

    p_hl = sub.add_parser("hold-lock")
    p_hl.add_argument("--lock", type=Path, required=True)

    p_bm = sub.add_parser("build-manifest")
    p_bm.add_argument("--app-dir", type=Path, required=True)
    p_bm.add_argument("--out", type=Path, required=True)

    p_vm = sub.add_parser("verify-manifest")
    p_vm.add_argument("--app-dir", type=Path, required=True)
    p_vm.add_argument("--manifest", type=Path, required=True)
    p_vm.add_argument("--seal", type=Path, default=None)

    p_wr = sub.add_parser("write-receipt")
    p_wr.add_argument("--out", type=Path, required=True)
    p_wr.add_argument("--app-dir", type=Path, required=True)
    p_wr.add_argument("--tier", type=int, default=2)
    p_wr.add_argument("--state-path", action="append", default=[])
    p_wr.add_argument("--purge-path", action="append", default=[])

    p_rr = sub.add_parser("remove-receipt")
    p_rr.add_argument("--receipt", type=Path, required=True)
    p_rr.add_argument("--root", type=Path, required=True)
    p_rr.add_argument("--purge", action="store_true")
    p_rr.add_argument("--seal", type=Path, default=None)
    p_rr.add_argument("--allowed-prefix", action="append", default=[])

    p_il = sub.add_parser("issue-lease")
    p_il.add_argument("--action", choices=("update", "uninstall", "purge"), required=True)
    p_il.add_argument("--ttl", type=int, default=90)
    p_il.add_argument("--out", type=Path, required=True)
    p_il.add_argument("--key-file", type=Path, required=True)

    p_vl = sub.add_parser("validate-lease")
    p_vl.add_argument("--lease", type=Path, required=True)
    p_vl.add_argument("--action", choices=("update", "uninstall", "purge"), required=True)
    p_vl.add_argument("--key-file", type=Path, required=True)
    p_vl.add_argument("--nonce-store", type=Path, default=None)

    sub.add_parser("challenge")
    args = parser.parse_args(argv)

    if args.cmd == "challenge":
        print(generate_ephemeral_challenge())
        return 0
    if args.cmd == "verify-activator":
        return 0 if verify_post_reboot_activator(args.script, args.seal, expect_root=True) else 1
    if args.cmd == "exec-verified-activator":
        return exec_verified_activator(args.script, args.seal, expect_root=True)
    if args.cmd == "verify-bootstrap":
        return 0 if verify_bootstrap_file(args.script, expected_sha256=args.expected_sha256) else 1
    if args.cmd == "hold-lock":
        # Atomic zero-TOCTOU lock holder for shell coprocesses: acquires flock once on
        # an O_NOFOLLOW|O_NONBLOCK verified inode, prints OK, and blocks until stdin EOF.
        try:
            with acquire_installer_lock(args.lock):
                sys.stdout.write("OK\n")
                sys.stdout.flush()
                try:
                    sys.stdin.buffer.read(1)
                except OSError:
                    pass
                return 0
        except RuntimeError:
            sys.stdout.write("BUSY\n")
            sys.stdout.flush()
            return 10
        except (OSError, PermissionError):
            sys.stdout.write("UNSAFE\n")
            sys.stdout.flush()
            return 11
    if args.cmd == "build-manifest":
        app = args.app_dir.resolve()
        collected = _collect_manifest_files(app)
        manifest = build_protected_runtime_manifest(app, collected)
        atomic_write_durable(args.out, (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
        print(manifest["manifest_sha256"])
        return 0
    if args.cmd == "verify-manifest":
        try:
            fd = os.open(args.manifest, _OPEN_RO)
            try:
                raw = _read_regular_fd_bounded(fd, expected_uid=os.getuid(), allow_group_read=True, max_bytes=4 * 1024 * 1024)
            finally:
                os.close(fd)
            if raw is None:
                return 1
            manifest = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError):
            return 1
        exp_sha = None
        if args.seal is not None:
            entries = _read_seal_entries(args.seal, expect_root=True)
            if not entries or "desktop_manifest" not in entries:
                return 1
            exp_sha = entries["desktop_manifest"]
        return 0 if verify_runtime_manifest(args.app_dir, manifest, expected_manifest_sha256=exp_sha) else 1
    if args.cmd == "write-receipt":
        app = args.app_dir.resolve()
        app_files: list[Path] = []
        if app.is_dir():
            for dirpath, dirnames, filenames in os.walk(app, topdown=True, followlinks=False):
                dirnames[:] = sorted(dirnames)
                for fname in sorted(filenames):
                    fp = Path(dirpath) / fname
                    if not fp.is_symlink():
                        app_files.append(fp)
        rcpt = build_generation_receipt(
            generation=1,
            uid=os.getuid(),
            protection_tier=max(0, min(5, args.tier)),
            app_files=app_files,
            state_paths=[Path(p) for p in args.state_path],
            purge_only_paths=[Path(p) for p in args.purge_path],
        )
        atomic_write_durable(args.out, (json.dumps(rcpt, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
        print(rcpt["receipt_sha256"])
        return 0
    if args.cmd == "remove-receipt":
        try:
            fd = os.open(args.receipt, _OPEN_RO)
            try:
                raw = _read_regular_fd_bounded(fd, expected_uid=os.getuid(), allow_group_read=True, max_bytes=4 * 1024 * 1024)
            finally:
                os.close(fd)
            if raw is None:
                return 1
            rcpt = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError):
            return 1
        exp_sha = None
        if args.seal is not None:
            entries = _read_seal_entries(args.seal, expect_root=True)
            if not entries or "generation_receipt" not in entries:
                return 1
            exp_sha = entries["generation_receipt"]
        prefixes = [Path(p) for p in args.allowed_prefix] if args.allowed_prefix else None
        res = execute_receipt_removal(
            rcpt,
            purge=args.purge,
            root_boundary=args.root,
            expected_receipt_sha256=exp_sha,
            allowed_prefixes=prefixes,
        )
        print(json.dumps(res))
        return 0 if res.get("ok") else 1
    if args.cmd == "issue-lease":
        key_fd = os.open(args.key_file, _OPEN_RO)
        try:
            key = _read_regular_fd_bounded(key_fd, expected_uid=os.getuid(), allow_group_read=False, min_bytes=16, max_bytes=4096)
        finally:
            os.close(key_fd)
        if key is None:
            return 1
        now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        lease = issue_maintenance_lease(uid=os.getuid(), action=args.action, now_boot_ns=now_ns, ttl_s=args.ttl, secret_key=key)
        atomic_write_durable(args.out, (json.dumps(lease, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
        return 0
    if args.cmd == "validate-lease":
        try:
            kfd = os.open(args.key_file, _OPEN_RO)
            try:
                key = _read_regular_fd_bounded(kfd, expected_uid=os.getuid(), allow_group_read=False, min_bytes=16, max_bytes=4096)
            finally:
                os.close(kfd)
            lfd = os.open(args.lease, _OPEN_RO)
            try:
                raw = _read_regular_fd_bounded(lfd, expected_uid=os.getuid(), allow_group_read=False, max_bytes=8192)
            finally:
                os.close(lfd)
            if key is None or raw is None:
                return 1
            lease = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError):
            return 1
        now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        if args.nonce_store is not None:
            ok = consume_maintenance_lease_locked(
                lease,
                uid=os.getuid(),
                action=args.action,
                secret_key=key,
                nonce_store_path=args.nonce_store,
                now_boot_ns=now_ns,
                expected_store_uid=os.getuid(),
            )
        else:
            ok = validate_maintenance_lease(
                lease,
                uid=os.getuid(),
                action=args.action,
                now_boot_ns=now_ns,
                secret_key=key,
            )
        return 0 if ok else 1
    if args.cmd == "authorize-destructive":
        exp_sha = ""
        if args.seal_file:
            entries = _read_seal_entries(Path(args.seal_file), expect_root=True)
            if entries:
                exp_sha = entries.get("owner_auth_token", "")
        dec = authorize_destructive_lifecycle(
            action=args.action,
            auto_yes=args.auto_yes,
            interactive_tty=args.interactive,
            env=dict(os.environ),
            armed_tier=args.tier,
            challenge_token=args.challenge,
            challenge_response=args.response,
            expected_token_sha256=exp_sha,
        )
        print(json.dumps({"allowed": dec.allowed, "method": dec.method, "reason": dec.reason}))
        return 0 if dec.allowed else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(_main())
