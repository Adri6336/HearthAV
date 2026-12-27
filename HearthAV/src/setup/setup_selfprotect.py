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
_HOSTILE_ENV_KEYS = frozenset({
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG", "LD_ORIGIN_PATH",
    "BASH_ENV", "ENV", "PROMPT_COMMAND", "CDPATH", "IFS", "SHELLOPTS", "BASHOPTS", "PS4",
    "PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "PYTHONINSPECT", "PYTHONUSERBASE",
    "SUDO_ASKPASS", "SSH_ASKPASS", "GCONV_PATH", "LOCPATH", "HOSTALIASES",
    "RESOLV_HOST_CONF", "ZDOTDIR", "PERL5OPT", "RUBYOPT", "NODE_OPTIONS",
})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SEAL_KEY_RE = re.compile(r"^(?:setup_bundle|rescue_deb|activator_script|desktop_manifest|owner_auth_token)$")
_MAX_LEASE_TTL_NS = 120 * 1_000_000_000  # Mirrors hearth-bpf transition_until 120s hard cap.

TIER_LABELS = {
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


def assess_protection_tier(
    *,
    env_sanitized: bool = False,
    root_sealed: bool = False,
    unit_confined: bool = False,
    bpf_guarded: bool = False,
    mesh_integrity: bool = False,
    offline_rescue: bool = False,
) -> ProtectionAssessment:
    """Compute highest contiguous verified self-protection tier P0..P5 (monotonic ladder)."""
    checks = (
        (0, "bootstrap_env_quarantine", env_sanitized, "Sanitize PATH/LD_PRELOAD/BASH_ENV and use root-owned python3 -IB"),
        (1, "root_sealed_staging_and_receipt", root_sealed, "Root-seal staged bundle, activator script & generation receipt"),
        (2, "confinement_and_dual_gate_auth", unit_confined, "Enable hardened systemd/Landlock confinement and dual-gate disarm guard"),
        (3, "kernel_bpf_lsm_guarded", bpf_guarded, "Enable BPF LSM guarded mode (512-slot protected_disk + sibling signal/ptrace guard)"),
        (4, "hearthmesh_integrity_and_immune", mesh_integrity, "Bridge SELF_DEFENSE tamper signals to HearthMesh Plane::Integrity + HearthImmune"),
        (5, "boot_and_offline_rescue_root", offline_rescue, "Install verified Debian Live Offline Rescue & boot-time verification"),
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
            # Higher layer present without lower foundation: still report missing prerequisite.
            break
    if tier < 0:
        tier = 0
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
    prev_i = max(0, min(5, int(prev_tier)))
    next_i = max(0, min(5, int(next_tier)))
    if next_i >= prev_i:
        return RatchetDecision(True, prev_i, next_i, "monotonic-upgrade-or-equal")
    if explicit_downgrade_auth:
        return RatchetDecision(True, prev_i, next_i, "owner-authorized-downgrade")
    return RatchetDecision(
        False, prev_i, next_i,
        f"Refused silent protection downgrade from P{prev_i} to P{next_i} without explicit owner authorization.",
    )


def sanitize_environment(env: dict[str, Any]) -> dict[str, str]:
    """Quarantine hostile shell/loader/Python/sudo env vars and strip untrusted PATH entries."""
    out: dict[str, str] = {}
    if not isinstance(env, dict):
        return {"PATH": TRUSTED_SYSTEM_PATH}
    for raw_k, raw_v in env.items():
        if not isinstance(raw_k, str) or not isinstance(raw_v, str):
            continue
        k = raw_k.strip()
        if not k or "\x00" in k or "\x00" in raw_v:
            continue
        if k in _HOSTILE_ENV_KEYS or k.startswith(("BASH_FUNC_", "LD_", "PYTHON")):
            continue
        if k == "PATH":
            continue
        out[k] = raw_v[:4096]

    # Never keep user-writable PATH dirs ($HOME/.cargo/bin, /tmp, relative '.') in installer PATH.
    raw_path = str(env.get("PATH", "")) if isinstance(env.get("PATH"), str) else ""
    kept: list[str] = []
    for seg in raw_path.split(":"):
        norm = seg.rstrip("/")
        if norm in _TRUSTED_PATH_DIRS and norm not in kept:
            kept.append(norm)
    for req in ("/usr/sbin", "/usr/bin", "/sbin", "/bin"):
        if req not in kept:
            kept.append(req)
    out["PATH"] = ":".join(kept)
    return out


def verify_regular_private_file(
    path: Path,
    *,
    expected_uid: int | None = None,
    allow_group_read: bool = False,
    max_bytes: int = 64 * 1024 * 1024,
) -> bool:
    """TOCTOU-safe descriptor verification: O_NOFOLLOW + fstat + regular + nlink==1 + strict mode."""
    uid = os.getuid() if expected_uid is None else expected_uid
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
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
    flags = os.O_RDONLY | os.O_CLOEXEC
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
        pst = os.lstat(seal_path.parent)
        if not stat.S_ISDIR(pst.st_mode) or (pst.st_mode & 0o022) != 0:
            return None
        if expect_root and pst.st_uid != 0:
            return None
        fd = os.open(seal_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or (expect_root and st.st_uid != 0)
            or st.st_nlink != 1
            or (st.st_mode & 0o022) != 0
            or not (0 < st.st_size <= 8192)
        ):
            return None
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            raw = stream.read(8193).decode("ascii", errors="strict")
    except (OSError, UnicodeError):
        return None
    finally:
        if fd >= 0:
            os.close(fd)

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


def _sha256_open_private(path: Path, *, expected_uid: int | None = None, allow_group_read: bool = False) -> str | None:
    uid = os.getuid() if expected_uid is None else expected_uid
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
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
            or st.st_size <= 0
        ):
            return None
        h = hashlib.sha256()
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            while chunk := stream.read(1024 * 1024):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def verify_post_reboot_activator(
    script_path: Path,
    seal_path: Path,
    *,
    expect_root: bool = True,
) -> bool:
    """Verify post-reboot activate-bpf-lsm.sh against its root-owned seal digest."""
    entries = _read_seal_entries(seal_path, expect_root=expect_root)
    if not entries or "activator_script" not in entries:
        return False
    actual = _sha256_open_private(script_path, expected_uid=os.getuid(), allow_group_read=False)
    if actual is None:
        return False
    return hmac.compare_digest(actual, entries["activator_script"])


def verify_user_unit_and_launcher(path: Path, *, expected_sha256: str) -> bool:
    """Verify a user systemd unit or CLI launcher file against an anchored SHA-256 digest."""
    if not _SHA256_RE.fullmatch(expected_sha256 or ""):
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


def verify_runtime_manifest(app_dir: Path, manifest: dict[str, Any]) -> bool:
    """Verify every file in a desktop runtime manifest via O_NOFOLLOW without silent skips."""
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        return False
    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        return False
    canonical = json.dumps(files, sort_keys=True, separators=(",", ":")).encode("ascii")
    if not hmac.compare_digest(hashlib.sha256(canonical).hexdigest(), str(manifest.get("manifest_sha256", ""))):
        return False
    for rel, expected in files.items():
        if not isinstance(rel, str) or rel.startswith("/") or ".." in Path(rel).parts or not _SHA256_RE.fullmatch(str(expected)):
            return False
        actual = _sha256_open_private(app_dir / rel, expected_uid=os.getuid(), allow_group_read=True)
        if actual is None or not hmac.compare_digest(actual, str(expected)):
            return False
    return True


def generate_ephemeral_challenge() -> str:
    """Generate a short human-readable ephemeral confirmation token resisting TIOCSTI/scripted disarm."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    code = "".join(secrets.choice(alphabet) for _ in range(4))
    return f"HEARTH-{code}"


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
    tier = max(0, min(5, int(armed_tier)))

    # Path 1: Out-of-band headless owner token (never stored plaintext on disk; verified via SHA-256).
    raw_tok = str(env.get("HEARTH_OWNER_AUTH_TOKEN", "")) if isinstance(env, dict) else ""
    if raw_tok:
        if not (16 <= len(raw_tok) <= 256) or not _SHA256_RE.fullmatch(expected_token_sha256 or ""):
            return LifecycleAuthDecision(False, "token", "Invalid or unconfigured HEARTH_OWNER_AUTH_TOKEN.")
        actual = hashlib.sha256(raw_tok.encode("utf-8", errors="strict")).hexdigest()
        if hmac.compare_digest(actual, expected_token_sha256):
            return LifecycleAuthDecision(True, "owner-token", "Authorized via verified out-of-band owner token.")
        return LifecycleAuthDecision(False, "token", "HEARTH_OWNER_AUTH_TOKEN digest mismatch.")

    # Path 2: Non-interactive -y is DENIED when self-protection >= P2 is armed (blocks AI-APT disarm!).
    if auto_yes or not interactive_tty:
        if tier >= 2:
            return LifecycleAuthDecision(
                False, "blocked-noninteractive",
                f"Blocked non-interactive --{action} -y while P{tier} self-protection is armed. "
                "Run interactively in a terminal or supply a verified HEARTH_OWNER_AUTH_TOKEN.",
            )
        return LifecycleAuthDecision(True, "unarmed-cli", "Allowed at pre-hardening tier (< P2).")

    # Path 3: Interactive TTY human-presence challenge.
    resp = challenge_response.strip().upper()
    if action == "purge":
        expected = f"PURGE {challenge_token.strip().upper()}" if challenge_token else "PURGE"
        if challenge_token and hmac.compare_digest(resp, expected):
            return LifecycleAuthDecision(True, "tty-challenge", "Authorized via interactive human-presence purge challenge.")
        if not challenge_token and tier < 2 and resp == "PURGE":
            return LifecycleAuthDecision(True, "tty-confirm", "Authorized via interactive PURGE confirmation.")
        return LifecycleAuthDecision(False, "tty-challenge", f"Purge confirmation mismatch (expected '{expected}').")

    # Standard uninstall
    if tier >= 2 and challenge_token:
        expected = f"UNINSTALL {challenge_token.strip().upper()}"
        if hmac.compare_digest(resp, expected):
            return LifecycleAuthDecision(True, "tty-challenge", "Authorized via interactive uninstall challenge.")
        return LifecycleAuthDecision(False, "tty-challenge", f"Uninstall confirmation mismatch (expected '{expected}').")
    if resp in ("Y", "YES"):
        return LifecycleAuthDecision(True, "tty-confirm", "Authorized via interactive confirmation.")
    return LifecycleAuthDecision(False, "tty-confirm", "Uninstall cancelled by user.")


def _lease_canonical(lease: dict[str, Any]) -> bytes:
    fields = {
        "uid": int(lease["uid"]),
        "action": str(lease["action"]),
        "issued_boot_ns": int(lease["issued_boot_ns"]),
        "expires_boot_ns": int(lease["expires_boot_ns"]),
        "nonce": str(lease["nonce"]),
    }
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("ascii")


def issue_maintenance_lease(
    *,
    uid: int,
    action: str,
    now_boot_ns: int,
    ttl_s: int,
    secret_key: bytes,
) -> dict[str, Any]:
    """Issue an HMAC-SHA256 signed CLOCK_BOOTTIME maintenance lease (<= 120s)."""
    if action not in ("update", "uninstall", "purge"):
        raise ValueError("Unsupported maintenance lease action")
    if not (1 <= int(ttl_s) <= 120) or int(now_boot_ns) < 0 or len(secret_key) < 16:
        raise ValueError("Invalid lease bounds or secret")
    lease: dict[str, Any] = {
        "uid": int(uid),
        "action": action,
        "issued_boot_ns": int(now_boot_ns),
        "expires_boot_ns": int(now_boot_ns) + int(ttl_s) * 1_000_000_000,
        "nonce": secrets.token_hex(16),
    }
    lease["mac"] = hmac.new(secret_key, _lease_canonical(lease), hashlib.sha256).hexdigest()
    return lease


def validate_maintenance_lease(
    lease: dict[str, Any],
    *,
    uid: int,
    action: str,
    now_boot_ns: int,
    secret_key: bytes,
) -> bool:
    """Validate CLOCK_BOOTTIME maintenance lease fail-closed against replay, skew, and overflow."""
    try:
        if not isinstance(lease, dict) or len(secret_key) < 16:
            return False
        if int(lease["uid"]) != int(uid) or str(lease["action"]) != action:
            return False
        issued = int(lease["issued_boot_ns"])
        expires = int(lease["expires_boot_ns"])
        now_i = int(now_boot_ns)
        if issued < 0 or expires <= issued or (expires - issued) > _MAX_LEASE_TTL_NS:
            return False
        if now_i < issued or now_i >= expires:
            return False
        mac = str(lease.get("mac", ""))
        if not _SHA256_RE.fullmatch(mac):
            return False
        expected = hmac.new(secret_key, _lease_canonical(lease), hashlib.sha256).hexdigest()
        return hmac.compare_digest(mac, expected)
    except (KeyError, TypeError, ValueError):
        return False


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


def verify_generation_receipt(receipt: dict[str, Any]) -> bool:
    """Verify receipt structural integrity before executing rollback or purge."""
    if not isinstance(receipt, dict) or receipt.get("schema_version") != 1:
        return False
    claimed = str(receipt.get("receipt_sha256", ""))
    if not _SHA256_RE.fullmatch(claimed):
        return False
    body = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.compare_digest(hashlib.sha256(canonical).hexdigest(), claimed)


def _safe_within_boundary(target: Path, boundary: Path) -> bool:
    try:
        b = boundary.resolve()
        # Check parent resolution without following a hostile final symlink!
        parent_res = target.parent.resolve()
        return (parent_res == b or b in parent_res.parents) and target.name not in ("", ".", "..")
    except OSError:
        return False


def execute_receipt_removal(
    receipt: dict[str, Any],
    *,
    purge: bool,
    root_boundary: Path,
) -> dict[str, Any]:
    """Deterministically remove all receipt-tracked artifacts with O_NOFOLLOW boundary safety."""
    if not verify_generation_receipt(receipt):
        return {"ok": False, "removed": [], "errors": ["Invalid or tampered generation receipt"]}

    targets: list[str] = list(receipt.get("app_files", []))
    if purge:
        targets.extend(receipt.get("state_paths", []))
        targets.extend(receipt.get("purge_only_paths", []))

    removed: list[str] = []
    errors: list[str] = []
    dirs: list[Path] = []

    # Remove deepest paths first so directories empty cleanly and retries are idempotent.
    for raw in sorted(set(targets), key=lambda s: (-len(Path(s).parts), s)):
        p = Path(raw)
        if not _safe_within_boundary(p, root_boundary):
            errors.append(f"Refused out-of-boundary path: {raw}")
            continue
        if not os.path.lexists(p):
            continue
        try:
            st = p.lstat()
            if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                dirs.append(p)
            else:
                p.unlink()
                removed.append(str(p))
        except OSError as exc:
            errors.append(f"{raw}: {exc}")

    for d in sorted(dirs, key=lambda x: -len(x.parts)):
        if not os.path.lexists(d):
            continue
        try:
            if purge:
                for sub in sorted(d.rglob("*"), key=lambda x: -len(x.parts)):
                    if not _safe_within_boundary(sub, root_boundary):
                        continue
                    sst = sub.lstat()
                    if stat.S_ISDIR(sst.st_mode) and not stat.S_ISLNK(sst.st_mode):
                        sub.rmdir()
                    else:
                        sub.unlink()
            d.rmdir()
            removed.append(str(d))
        except OSError:
            # Leave non-empty directories untouched on standard uninstall.
            if purge:
                errors.append(f"Directory not empty after purge: {d}")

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
    """Acquire non-blocking exclusive flock on an O_NOFOLLOW private lockfile."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
            raise PermissionError(f"Unsafe installer lockfile: {lock_path}")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("Another HearthAV install, update, or uninstall is already running.") from exc
        yield fd
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def verify_bootstrap_script(script_bytes: bytes, *, expected_sha256: str | None = None) -> bool:
    """Validate fetched toolchain bootstrap script before local execution (no NUL/empty/oversize)."""
    if not (64 <= len(script_bytes) <= 2 * 1024 * 1024):
        return False
    if b"\x00" in script_bytes or not script_bytes.startswith(b"#!"):
        return False
    if expected_sha256 is not None:
        if not _SHA256_RE.fullmatch(expected_sha256):
            return False
        return hmac.compare_digest(hashlib.sha256(script_bytes).hexdigest(), expected_sha256)
    return True


def memoized_tree_digest(root: Path, subpaths: tuple[str, ...]) -> str:
    """Compute a single-pass deterministic SHA-256 over selected source subtrees."""
    h = hashlib.sha256()
    prune = {"target", "__pycache__", ".git", "node_modules"}
    for rel_sub in sorted(subpaths):
        target = root / rel_sub
        if target.is_symlink():
            continue
        if target.is_file():
            h.update(rel_sub.encode("utf-8") + b"\0" + target.read_bytes() + b"\0")
            continue
        if not target.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(target, topdown=True, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in prune)
            for fname in sorted(filenames):
                p = Path(dirpath) / fname
                if p.is_symlink() or not p.is_file():
                    continue
                rel = p.relative_to(root).as_posix().encode("utf-8")
                h.update(rel + b"\0" + p.read_bytes() + b"\0")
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

    p_vb = sub.add_parser("verify-bootstrap")
    p_vb.add_argument("--script", type=Path, required=True)

    p_ch = sub.add_parser("challenge")
    args = parser.parse_args(argv)

    if args.cmd == "challenge":
        print(generate_ephemeral_challenge())
        return 0
    if args.cmd == "verify-activator":
        return 0 if verify_post_reboot_activator(args.script, args.seal, expect_root=True) else 1
    if args.cmd == "verify-bootstrap":
        try:
            data = args.script.read_bytes()
        except OSError:
            return 1
        return 0 if verify_bootstrap_script(data) else 1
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
