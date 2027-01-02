# SPDX-License-Identifier: GPL-2.0-only
"""Decoy-safe guided ~/.ssh -> ed25519-sk migration engine and `hearthav authority` CLI.

Pure GTK-free module. Filters every `~/.ssh` candidate through `self_identity`
decoy path and inode/predicate checks BEFORE calling `open()`, so HearthAV's
managed SSH decoys are never opened and never trigger `deception.major`.
Never overwrites or auto-deletes legacy keys; offers explicit `0700` `fsync`-safe
permission-preserving archival into `~/.ssh/legacy-backup-<ts>/`.
"""
from __future__ import annotations

import argparse
from contextlib import suppress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
from typing import Any, Callable, Sequence

import authority_gate
import self_identity

MIN_OPENSSH_VERSION = (8, 2)
SSH_BIN = Path("/usr/bin/ssh")
SSH_KEYGEN_BIN = Path("/usr/bin/ssh-keygen")
SK_HELPER_CANDIDATES: tuple[Path, ...] = (
    Path("/usr/lib/openssh/ssh-sk-helper"),
    Path("/usr/libexec/openssh/ssh-sk-helper"),
    Path("/usr/libexec/ssh-sk-helper"),
)
_OPENSSH_VER_RE = re.compile(r"OpenSSH_(\d+)\.(\d+)")
_SAFE_KEY_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SAFE_APPLICATION_RE = re.compile(r"^ssh:[A-Za-z0-9._-]{1,64}$")
_SKIP_SSH_NAMES = frozenset({
    "authorized_keys",
    "authorized_keys2",
    "config",
    "environment",
    "known_hosts",
    "known_hosts.old",
    "rc",
})
_LEGACY_KEY_TYPES = ("ssh-rsa", "ssh-dss", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-ed25519")
_SK_KEY_TYPES = ("sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
_MAX_KEY_FILE_BYTES = 65536


def _default_ssh_dir() -> Path:
    home = self_identity._user_home_dir()
    return (home if home is not None else Path.home()) / ".ssh"


def _default_state_dir() -> Path:
    return self_identity.state_directories()[0]


def _clean_ssh_env() -> dict[str, str]:
    """Minimal environment for ssh/ssh-keygen excluding SSH_SK_PROVIDER/LD_* hijacks."""
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
    for key in ("HOME", "USER", "LOGNAME", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "SSH_AUTH_SOCK"):
        val = os.environ.get(key)
        if val:
            env[key] = val
    return env


def _read_pubkey_file(path: Path) -> str:
    """Safely read a bounded non-symlink, non-decoy OpenSSH .pub file."""
    if self_identity.is_managed_decoy_path(path):
        raise ValueError("Refusing to read a HearthAV managed decoy path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not (0 < st.st_size <= 4096):
            raise ValueError("Public key must be a regular file <= 4096 bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 4097 - total)
            if not chunk:
                break
            total += len(chunk)
            if total > 4096:
                raise ValueError("Public key exceeds size limit")
            chunks.append(chunk)
        return b"".join(chunks).decode("ascii").strip()
    finally:
        os.close(fd)


def _is_safe_key_name(name: Any) -> bool:
    return (
        isinstance(name, str)
        and bool(_SAFE_KEY_NAME_RE.fullmatch(name))
        and not name.startswith(".")
        and not name.endswith(".pub")
    )


def _is_verified_root_exe(path: Path) -> bool:
    try:
        st = path.stat()
    except OSError:
        return False
    return (
        stat.S_ISREG(st.st_mode)
        and st.st_uid in self_identity._system_root_uids()
        and not (st.st_mode & 0o022)
        and bool(st.st_mode & 0o111)
    )


def _is_decoy_candidate(
    path: Path,
    st: os.stat_result | None,
    decoy_records: dict[tuple[int, int], int | None],
) -> bool:
    """Fail-closed decoy filter called strictly BEFORE opening any candidate file."""
    if self_identity.is_managed_decoy_path(path):
        return True
    if st is not None and decoy_records:
        if self_identity.is_managed_decoy_stat(st, decoy_records, path=path):
            return True
        if self_identity.is_managed_decoy_stat(st, decoy_records):
            return True
    return False


def _read_bounded_head(path: Path, limit: int = 512) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_nlink != 1
            or st.st_uid != os.getuid()
            or st.st_size > _MAX_KEY_FILE_BYTES
        ):
            return None
        return os.read(fd, limit)
    except OSError:
        return None
    finally:
        os.close(fd)


def _classify_key_header(head: bytes, pub_head: bytes | None) -> str | None:
    if pub_head:
        try:
            first = pub_head.decode("ascii", errors="ignore").strip().split(None, 1)[0]
        except IndexError:
            first = ""
        if first in _SK_KEY_TYPES:
            return first
        if first in _LEGACY_KEY_TYPES:
            return first
    if b"BEGIN OPENSSH PRIVATE KEY" in head:
        if b"sk-ssh-ed25519@openssh.com" in head or b"sk-ecdsa-sha2-nistp256@openssh.com" in head:
            return "sk-key"
        return "openssh-private"
    if b"BEGIN RSA PRIVATE KEY" in head:
        return "rsa-pem"
    if b"BEGIN EC PRIVATE KEY" in head:
        return "ecdsa-pem"
    if b"BEGIN DSA PRIVATE KEY" in head:
        return "dsa-pem"
    if b"BEGIN PRIVATE KEY" in head or b"BEGIN ENCRYPTED PRIVATE KEY" in head:
        return "pkcs8-private"
    return None


def scan_ssh_keys(
    ssh_dir: Path | None = None,
    *,
    state_dirs: tuple[Path, ...] | None = None,
) -> dict[str, Any]:
    """Inventory SSH keys while strictly skipping HearthAV managed decoys BEFORE `open()`."""
    root = _default_ssh_dir() if ssh_dir is None else Path(ssh_dir)
    if not root.exists() or root.is_symlink() or not root.is_dir():
        return {
            "ssh_dir_exists": False,
            "legacy_keys": [],
            "sk_keys": [],
            "skipped_decoys": 0,
        }

    decoy_records = self_identity.managed_decoy_records(state_dirs)
    legacy: list[dict[str, Any]] = []
    sk_keys: list[dict[str, Any]] = []
    skipped_decoys = 0

    try:
        entries = sorted(os.scandir(root), key=lambda e: e.name)
    except OSError:
        return {
            "ssh_dir_exists": True,
            "legacy_keys": [],
            "sk_keys": [],
            "skipped_decoys": 0,
        }

    for entry in entries:
        name = entry.name
        if (
            name in _SKIP_SSH_NAMES
            or name.endswith(".pub")
            or name.startswith((".", "legacy-backup-"))
        ):
            continue
        path = root / name
        # Step 1: deterministic decoy path check BEFORE even stat/open!
        if self_identity.is_managed_decoy_path(path):
            skipped_decoys += 1
            continue
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_nlink != 1
            or st.st_uid != os.getuid()
            or st.st_size > _MAX_KEY_FILE_BYTES
        ):
            continue
        # Step 2: HMAC-verified / predicate-socket decoy inode check BEFORE open()!
        if _is_decoy_candidate(path, st, decoy_records):
            skipped_decoys += 1
            continue

        head = _read_bounded_head(path, 512)
        if head is None:
            continue
        pub_path = root / f"{name}.pub"
        pub_head: bytes | None = None
        if not self_identity.is_managed_decoy_path(pub_path):
            with suppress(OSError):
                pst = os.lstat(pub_path)
                if (
                    stat.S_ISREG(pst.st_mode)
                    and pst.st_nlink == 1
                    and not _is_decoy_candidate(pub_path, pst, decoy_records)
                ):
                    pub_head = _read_bounded_head(pub_path, 512)

        kind = _classify_key_header(head, pub_head)
        if kind is None:
            continue
        info = {
            "name": name,
            "type": kind,
            "mode": oct(stat.S_IMODE(st.st_mode)),
            "has_pub": pub_head is not None,
        }
        if kind in _SK_KEY_TYPES or kind == "sk-key":
            sk_keys.append(info)
        else:
            legacy.append(info)

    return {
        "ssh_dir_exists": True,
        "legacy_keys": legacy,
        "sk_keys": sk_keys,
        "skipped_decoys": skipped_decoys,
    }


def parse_openssh_version(text: str) -> tuple[int, int] | None:
    m = _OPENSSH_VER_RE.search(text or "")
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)))


def preflight(
    ssh_dir: Path | None = None,
    *,
    runner: Callable[..., Any] | None = None,
    sysfs_hidraw: Path = Path("/sys/class/hidraw"),
    state_dirs: tuple[Path, ...] | None = None,
    sk_helper_candidates: Sequence[Path] = SK_HELPER_CANDIDATES,
) -> dict[str, Any]:
    """Preflight OpenSSH >= 8.2, SK key support, ssh-sk-helper, FIDO2 HID, and ~/.ssh keys."""
    exec_fn = subprocess.run if runner is None else runner
    extra_kw: dict[str, Any] = {"env": _clean_ssh_env(), "cwd": "/"} if runner is None else {}

    ver_tuple: tuple[int, int] | None = None
    ver_raw = ""
    if runner is not None or _is_verified_root_exe(SSH_BIN):
        try:
            res = exec_fn(
                [str(SSH_BIN), "-V"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
                **extra_kw,
            )
            ver_raw = ((res.stderr or "") + " " + (res.stdout or "")).strip()
            ver_tuple = parse_openssh_version(ver_raw)
        except (OSError, subprocess.SubprocessError):
            pass

    sk_supported = False
    if runner is not None or _is_verified_root_exe(SSH_BIN):
        try:
            qres = exec_fn(
                [str(SSH_BIN), "-Q", "key"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
                **extra_kw,
            )
            if getattr(qres, "returncode", 1) == 0:
                sk_supported = authority_gate.SK_ED25519_KEY_TYPE in (qres.stdout or "").splitlines()
        except (OSError, subprocess.SubprocessError):
            pass

    helper_path: str | None = None
    for cand in sk_helper_candidates:
        if _is_verified_root_exe(Path(cand)):
            helper_path = str(cand)
            break

    devices = authority_gate.detect_fido2_devices(sysfs_hidraw)
    inventory = scan_ssh_keys(ssh_dir, state_dirs=state_dirs)
    version_ok = ver_tuple is not None and ver_tuple >= MIN_OPENSSH_VERSION
    ready = bool(version_ok and sk_supported and helper_path and devices)

    return {
        "ready": ready,
        "openssh_version": f"{ver_tuple[0]}.{ver_tuple[1]}" if ver_tuple else None,
        "openssh_version_ok": version_ok,
        "sk_ed25519_supported": sk_supported,
        "ssh_sk_helper": helper_path,
        "fido2_devices": devices,
        "inventory": inventory,
    }


def _ensure_private_ssh_dir(ssh_dir: Path) -> Path:
    root = Path(ssh_dir)
    if os.path.lexists(root):
        st = root.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o077):
            raise ValueError("~/.ssh must be a private 0700 directory owned by the user")
    else:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
    return root


def _verify_generated_sk_roundtrip(
    key_path: Path,
    parsed_pub: authority_gate.SkPublicKey,
    *,
    runner: Callable[..., Any],
    ssh_keygen_path: Path,
    extra_kw: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Sign a fresh challenge with the generated SK key and verify UP + Ed25519 SSHSIG."""
    ch = authority_gate.build_challenge(
        "ssh_migrate",
        "roundtrip_verify",
        authority_gate.target_digest("ssh_migrate", parsed_pub.sha256_hex),
        ttl_seconds=60,
    )
    run_kw = {} if extra_kw is None else extra_kw
    with tempfile.TemporaryDirectory(prefix="hearth-sk-rt-") as td:
        msg_path = Path(td) / "challenge.txt"
        msg_path.write_bytes(ch.wire_bytes)
        res = runner(
            [
                str(ssh_keygen_path),
                "-Y",
                "sign",
                "-f",
                str(key_path),
                "-n",
                authority_gate.SSHSIG_NAMESPACE,
                str(msg_path),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            **run_kw,
        )
        if getattr(res, "returncode", 1) != 0:
            raise RuntimeError(f"Live SSHSIG round-trip signing failed: {(res.stderr or '').strip()[:200]}")
        sig_path = Path(f"{msg_path}.sig")
        if not sig_path.is_file():
            raise RuntimeError("ssh-keygen -Y sign did not produce a .sig file")
        sig_pem = sig_path.read_text(encoding="ascii")

    parsed_sig = authority_gate.parse_sshsig(sig_pem)
    ok, reason = authority_gate.verify_sshsig_crypto(ch.wire_bytes, parsed_sig, parsed_pub)
    if not ok:
        raise RuntimeError(f"Live SSHSIG round-trip verification failed: {reason}")
    return {
        "verified": True,
        "flags": parsed_sig.flags,
        "user_presence": bool(parsed_sig.flags & authority_gate.FIDO_FLAG_UP),
        "user_verification": bool(parsed_sig.flags & authority_gate.FIDO_FLAG_UV),
        "counter": parsed_sig.counter,
    }


def validate_sk_application(application: str) -> bool:
    """Validate an OpenSSH FIDO2 `-O application=` value without option-injection chars."""
    return isinstance(application, str) and bool(_SAFE_APPLICATION_RE.fullmatch(application))


def _safe_fchmod_regular(path: Path, mode: int, *, read_limit: int = 0) -> bytes:
    """Open regular user-owned file with O_NOFOLLOW, verify inode safety, fchmod, and optionally read."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_nlink != 1
            or st.st_uid != os.getuid()
            or st.st_size > _MAX_KEY_FILE_BYTES
        ):
            raise RuntimeError(f"Refusing unsafe generated key file: {path.name}")
        os.fchmod(fd, mode)
        if read_limit > 0:
            data = os.read(fd, read_limit + 1)
            if len(data) > read_limit:
                raise RuntimeError(f"Generated key file exceeds size limit: {path.name}")
            return data
        return b""
    finally:
        os.close(fd)


def generate_sk_key(
    ssh_dir: Path | None = None,
    *,
    key_name: str = "id_ed25519_sk",
    resident: bool = True,
    verify_required: bool = True,
    application: str | None = None,
    comment: str = "hearthav-fido2",
    runner: Callable[..., Any] | None = None,
    ssh_keygen_path: Path = SSH_KEYGEN_BIN,
    verify_roundtrip: bool = True,
) -> dict[str, Any]:
    """Generate a new `ed25519-sk` key (never overwriting existing keys) with CTAP1 fallback."""
    if not _is_safe_key_name(key_name):
        raise ValueError("Invalid SSH key filename")
    if application is not None and not validate_sk_application(application):
        return {
            "ok": False,
            "error": "invalid_application",
            "detail": "SSH-SK application must match ^ssh:[A-Za-z0-9._-]{1,64}$",
        }
    if runner is None and not _is_verified_root_exe(ssh_keygen_path):
        raise RuntimeError("ssh-keygen binary is missing or not root-owned")
    root = _ensure_private_ssh_dir(_default_ssh_dir() if ssh_dir is None else Path(ssh_dir))
    dest = root / key_name
    pub_dest = root / f"{key_name}.pub"
    if self_identity.is_managed_decoy_path(dest):
        raise ValueError("Refusing to write to a managed decoy path")
    if os.path.lexists(dest) or os.path.lexists(pub_dest):
        raise FileExistsError(f"SSH key already exists and will not be overwritten: {dest.name}")

    exec_fn = subprocess.run if runner is None else runner
    extra_kw: dict[str, Any] = {"env": _clean_ssh_env(), "cwd": "/"} if runner is None else {}

    def _build_cmd(use_resident: bool) -> list[str]:
        cmd = [str(ssh_keygen_path), "-t", "ed25519-sk"]
        if use_resident:
            cmd.extend(["-O", "resident"])
        if verify_required:
            cmd.extend(["-O", "verify-required"])
        if application:
            cmd.extend(["-O", f"application={application}"])
        cmd.extend(["-f", str(dest), "-N", "", "-C", str(comment)[:64]])
        return cmd

    used_resident = bool(resident)
    ctap1_fallback = False
    res = exec_fn(
        _build_cmd(used_resident),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        **extra_kw,
    )
    if getattr(res, "returncode", 1) != 0 and used_resident:
        err_low = ((res.stderr or "") + " " + (res.stdout or "")).lower()
        if any(tok in err_low for tok in ("resident", "ctap1", "fido_err_unsupported", "not supported", "rk")):
            for p in (dest, pub_dest):
                with suppress(OSError):
                    if p.exists() and not p.is_symlink():
                        p.unlink()
            used_resident = False
            ctap1_fallback = True
            res = exec_fn(
                _build_cmd(False),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
                **extra_kw,
            )
    if getattr(res, "returncode", 1) != 0:
        raise RuntimeError(f"ssh-keygen failed: {(res.stderr or res.stdout or '').strip()[:240]}")

    if not os.path.lexists(dest) or not os.path.lexists(pub_dest):
        raise RuntimeError("ssh-keygen succeeded but expected key files were not created")
    _safe_fchmod_regular(dest, 0o600)
    pub_raw = _safe_fchmod_regular(pub_dest, 0o644, read_limit=_MAX_KEY_FILE_BYTES)
    pub_line = pub_raw.decode("ascii").strip()
    parsed_pub = authority_gate.parse_sk_pubkey(pub_line, verify_required=verify_required)

    roundtrip = None
    if verify_roundtrip:
        roundtrip = _verify_generated_sk_roundtrip(
            dest, parsed_pub, runner=exec_fn, ssh_keygen_path=ssh_keygen_path, extra_kw=extra_kw
        )

    return {
        "ok": True,
        "key_path": str(dest),
        "pub_path": str(pub_dest),
        "pubkey_sha256": parsed_pub.sha256_hex,
        "application": parsed_pub.application,
        "resident": used_resident,
        "ctap1_fallback": ctap1_fallback,
        "verify_required": verify_required,
        "roundtrip": roundtrip,
    }


def _copy_fsync_preserving_mode(
    src_dfd: int,
    src_name: str,
    dst_dfd: int,
    dst_name: str,
    *,
    expected_id: tuple[int, int],
    src_path: Path,
    decoy_records: dict[tuple[int, int], int | None],
) -> int:
    fd_in = os.open(src_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=src_dfd)
    try:
        st = os.fstat(fd_in)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_nlink != 1
            or st.st_uid != os.getuid()
            or st.st_size > _MAX_KEY_FILE_BYTES
            or (st.st_dev, st.st_ino) != expected_id
            or _is_decoy_candidate(src_path, st, decoy_records)
        ):
            raise ValueError(f"Refusing to archive unsafe or replaced file: {src_name}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd_in, min(65536, _MAX_KEY_FILE_BYTES + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_KEY_FILE_BYTES:
                raise ValueError(f"Key file too large: {src_name}")
            chunks.append(chunk)
        data = b"".join(chunks)
        mode = stat.S_IMODE(st.st_mode)
    finally:
        os.close(fd_in)

    fd_out = os.open(dst_name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dst_dfd)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd_out, view[written:])
            if n <= 0:
                raise OSError(f"Short write archiving {src_name}")
            written += n
        os.fchmod(fd_out, mode)
        os.fsync(fd_out)
    finally:
        os.close(fd_out)
    return mode


def _fsync_dir(path: Path) -> None:
    dfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _safe_unlink_verified(
    dfd: int,
    name: str,
    expected_dev: int,
    expected_ino: int,
    decoy_records: dict[tuple[int, int], int | None],
) -> None:
    """Verify `(dev, ino)` via pinned directory fd before unlinking to prevent symlink/decoy TOCTOU."""
    st = os.lstat(name, dir_fd=dfd)
    if (
        not stat.S_ISREG(st.st_mode)
        or st.st_nlink != 1
        or st.st_uid != os.getuid()
        or st.st_dev != expected_dev
        or st.st_ino != expected_ino
        or self_identity.is_managed_decoy_stat(st, decoy_records)
    ):
        raise RuntimeError(f"Refusing to unlink modified or replaced key file: {name}")
    os.unlink(name, dir_fd=dfd)


def archive_legacy_keys(
    ssh_dir: Path | None,
    key_names: Sequence[str],
    *,
    state_dirs: tuple[Path, ...] | None = None,
    confirm: bool = False,
    move: bool = False,
    dry_run: bool = False,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Explicitly archive confirmed legacy keys into a 0700 fsync-safe backup dir (never touches decoys)."""
    if not confirm and not dry_run:
        raise ValueError("Legacy key archival requires explicit confirmation (confirm=True)")
    if not key_names:
        raise ValueError("Specify at least one legacy key name to archive")
    root = _ensure_private_ssh_dir(_default_ssh_dir() if ssh_dir is None else Path(ssh_dir))
    decoy_records = self_identity.managed_decoy_records(state_dirs)

    root_dfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        validated: list[tuple[Path, tuple[int, int], tuple[Path, tuple[int, int]] | None]] = []
        seen_names: set[str] = set()
        for raw_name in key_names:
            if not _is_safe_key_name(raw_name):
                raise ValueError(f"Invalid key name: {raw_name!r}")
            if raw_name in seen_names:
                continue
            seen_names.add(raw_name)
            src = root / raw_name
            if self_identity.is_managed_decoy_path(src):
                raise ValueError("Refusing to touch a HearthAV managed SSH decoy")
            st = os.lstat(raw_name, dir_fd=root_dfd)
            if _is_decoy_candidate(src, st, decoy_records):
                raise ValueError("Refusing to touch a HearthAV managed SSH decoy")
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid():
                raise ValueError(f"Unsafe legacy key file: {raw_name}")
            pub_name = f"{raw_name}.pub"
            pub = root / pub_name
            pub_valid: tuple[Path, tuple[int, int]] | None = None
            if not self_identity.is_managed_decoy_path(pub):
                try:
                    pst = os.lstat(pub_name, dir_fd=root_dfd)
                except FileNotFoundError:
                    pst = None
                if (
                    pst is not None
                    and stat.S_ISREG(pst.st_mode)
                    and pst.st_nlink == 1
                    and pst.st_uid == os.getuid()
                    and not _is_decoy_candidate(pub, pst, decoy_records)
                ):
                    pub_valid = (pub, (pst.st_dev, pst.st_ino))
            validated.append((src, (st.st_dev, st.st_ino), pub_valid))

        ts = int(time.time()) if now_ts is None else int(now_ts)
        backup_name = f"legacy-backup-{ts}"
        suffix = 0
        while os.path.lexists(root / backup_name):
            suffix += 1
            backup_name = f"legacy-backup-{ts}-{suffix}"
        backup_dir = root / backup_name
        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "backup_dir": str(backup_dir),
                "moved": False,
                "archived": [
                    {"name": src.name, "pub_archived": pub_info is not None}
                    for src, _id, pub_info in validated
                ],
            }
        os.mkdir(backup_name, 0o700, dir_fd=root_dfd)
        bdfd = os.open(backup_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_dfd)
        try:
            os.fchmod(bdfd, 0o700)
            archived: list[dict[str, Any]] = []
            for src, src_id, pub_info in validated:
                mode = _copy_fsync_preserving_mode(
                    root_dfd, src.name, bdfd, src.name,
                    expected_id=src_id, src_path=src, decoy_records=decoy_records,
                )
                pub_archived = False
                if pub_info is not None:
                    pub, pub_id = pub_info
                    _copy_fsync_preserving_mode(
                        root_dfd, pub.name, bdfd, pub.name,
                        expected_id=pub_id, src_path=pub, decoy_records=decoy_records,
                    )
                    pub_archived = True
                archived.append({"name": src.name, "mode": oct(mode), "pub_archived": pub_archived})
            os.fsync(bdfd)
        finally:
            os.close(bdfd)
        if move:
            for src, (src_dev, src_ino), pub_info in validated:
                _safe_unlink_verified(root_dfd, src.name, src_dev, src_ino, decoy_records)
                if pub_info is not None:
                    pub, (pub_dev, pub_ino) = pub_info
                    _safe_unlink_verified(root_dfd, pub.name, pub_dev, pub_ino, decoy_records)
        os.fsync(root_dfd)
    finally:
        os.close(root_dfd)

    return {
        "ok": True,
        "backup_dir": str(backup_dir),
        "moved": bool(move),
        "archived": archived,
    }


def _handle_enroll(
    args: argparse.Namespace,
    sdir: Path,
    *,
    require_auth: bool,
    authority_verifier: Callable[..., Any] | None,
    prompt_signer: Callable[..., Any] | None,
) -> int:
    pub_line = _read_pubkey_file(Path(args.pubkey))
    verify_req = not args.no_verify_required
    parsed_pub = authority_gate.parse_sk_pubkey(pub_line, verify_required=verify_req)
    gate = authority_gate.AuthorityGate(sdir)
    has_existing = False
    if require_auth:
        has_existing = gate.has_enrolled_file()
        action_name = "rotate_fido2" if has_existing else "enroll_fido2"
        digest = authority_gate.target_digest("cli", "enroll_fido2", parsed_pub.sha256_hex)
        proof = authority_gate.parse_touch_proof_json(args.touch_proof)
        if authority_verifier is not None:
            auth_res = authority_verifier(action_name, digest, proof)
        else:
            signer = prompt_signer or (authority_gate.interactive_prompt_signer if has_existing else None)
            auth_res = gate.authorize(
                "cli",
                action_name,
                digest,
                proof=proof,
                prompt_signer=signer,
                allow_polkit_fallback=not has_existing,
            )
        if not getattr(auth_res, "ok", False):
            err_out = {
                "ok": False,
                "error": "authorization_required",
                "reason": str(getattr(auth_res, "reason", "denied")),
                "action": action_name,
            }
            if args.json:
                print(json.dumps(err_out, sort_keys=True, indent=2))
            else:
                print(f"FIDO2 enrollment denied · {err_out['reason']}")
            return 2
    cfg = gate.enroll_fido2(pub_line, verify_required=verify_req, allow_rotate=has_existing)
    if args.json:
        print(json.dumps(cfg, sort_keys=True, indent=2))
    else:
        print(f"Enrolled FIDO2 authority key · SHA256:{cfg['pubkey_sha256'][:16]}… (verify_required={cfg['verify_required']})")
    return 0


def cli(
    argv: list[str],
    *,
    require_auth: bool = True,
    authority_verifier: Callable[..., Any] | None = None,
    prompt_signer: Callable[..., Any] | None = None,
) -> int:
    """CLI entrypoint for `hearthav authority {status,enroll,migrate-ssh}`."""
    parser = argparse.ArgumentParser(
        prog="hearthav authority",
        description="HearthAV physical-touch authority gates (FIDO2 + Polkit fallback + SSH-SK migration)",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    st_p = sub.add_parser("status", help="show FIDO2 enrollment, hardware tokens, Polkit fallback, and SSH-SK readiness")
    st_p.add_argument("--state-dir", type=Path, default=None, help=argparse.SUPPRESS)
    st_p.add_argument("--ssh-dir", type=Path, default=None, help=argparse.SUPPRESS)
    st_p.add_argument("--json", action="store_true", help="output machine-readable JSON")

    en_p = sub.add_parser("enroll", help="enroll an OpenSSH sk-ssh-ed25519@openssh.com public key")
    en_p.add_argument("pubkey", type=Path, help="path to .pub file (sk-ssh-ed25519@openssh.com)")
    en_p.add_argument("--state-dir", type=Path, default=None, help=argparse.SUPPRESS)
    en_p.add_argument("--touch-proof", default=None, help="JSON FIDO2 SSHSIG challenge+signature proof")
    en_p.add_argument("--no-verify-required", action="store_true", help="allow User Presence without User Verification (PIN)")
    en_p.add_argument("--json", action="store_true", help="output machine-readable JSON")

    mig_p = sub.add_parser("migrate-ssh", help="decoy-safe guided ~/.ssh -> ed25519-sk migration assistant")
    mig_p.add_argument("--ssh-dir", type=Path, default=None, help=argparse.SUPPRESS)
    mig_p.add_argument("--generate", action="store_true", help="generate ~/.ssh/id_ed25519_sk and verify live SSHSIG")
    mig_p.add_argument("--key-name", default="id_ed25519_sk", help="filename for generated SK key inside ~/.ssh")
    mig_p.add_argument("--no-resident", action="store_true", help="skip -O resident (CTAP1/non-resident key)")
    mig_p.add_argument("--no-verify-required", action="store_true", help="skip -O verify-required")
    mig_p.add_argument("--archive", nargs="+", default=None, help="explicit legacy key names to archive to 0700 backup dir")
    mig_p.add_argument("--confirm", action="store_true", help="confirm archival of legacy keys")
    mig_p.add_argument("--move", action="store_true", help="move archived keys out of ~/.ssh after fsync-verified copy")
    mig_p.add_argument("--dry-run", action="store_true", help="preview legacy key archival without modifying ~/.ssh")
    mig_p.add_argument("--json", action="store_true", help="output machine-readable JSON")

    args = parser.parse_args(argv)
    sdir = _default_state_dir() if getattr(args, "state_dir", None) is None else Path(args.state_dir)

    if args.subcommand == "status":
        gate = authority_gate.AuthorityGate(sdir)
        out = {
            "authority": gate.status(probe_hardware=True),
            "ssh_sk": preflight(args.ssh_dir),
        }
        if args.json:
            print(json.dumps(out, sort_keys=True, indent=2))
        else:
            auth = out["authority"]
            ssh_info = out["ssh_sk"]
            print(f"Authority mode · {auth['mode']}")
            print(f"FIDO2 tokens detected · {len(auth['fido2_devices'])}")
            print(f"Polkit policy installed · {auth['polkit_policy_installed']}")
            print(f"OpenSSH · {ssh_info['openssh_version'] or 'unavailable'} · SK ready: {ssh_info['ready']}")
            inv = ssh_info["inventory"]
            print(f"SSH keys · {len(inv['sk_keys'])} hardware-backed · {len(inv['legacy_keys'])} legacy")
        return 0

    if args.subcommand == "enroll":
        return _handle_enroll(
            args,
            sdir,
            require_auth=require_auth,
            authority_verifier=authority_verifier,
            prompt_signer=prompt_signer,
        )

    if args.subcommand == "migrate-ssh":
        report: dict[str, Any] = {"preflight": preflight(args.ssh_dir)}
        if args.generate:
            report["generated"] = generate_sk_key(
                args.ssh_dir,
                key_name=args.key_name,
                resident=not args.no_resident,
                verify_required=not args.no_verify_required,
            )
        if args.archive:
            report["archived"] = archive_legacy_keys(
                args.ssh_dir,
                args.archive,
                confirm=bool(args.confirm),
                move=bool(args.move),
                dry_run=bool(args.dry_run),
            )
        if args.json:
            print(json.dumps(report, sort_keys=True, indent=2))
        else:
            pf = report["preflight"]
            print(f"SSH-SK preflight · ready={pf['ready']} · OpenSSH {pf['openssh_version']}")
            if "generated" in report:
                if report["generated"].get("ok"):
                    print(f"Generated hardware key · {report['generated']['key_path']}")
                else:
                    print(f"Key generation failed · {report['generated'].get('error', 'unknown')}")
            if "archived" in report:
                print(f"Archived {len(report['archived']['archived'])} legacy key(s) -> {report['archived']['backup_dir']}")
        if "generated" in report and not report["generated"].get("ok"):
            return 2
        return 0

    return 2
