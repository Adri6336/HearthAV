# SPDX-License-Identifier: GPL-2.0-only
"""Organic decoy file provisioning, HMAC manifest/inode-index storage, and cleanup."""
from contextlib import ExitStack, contextmanager, suppress
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import stat
import struct
import tempfile
import time

from deception_evidence import PILLAR_CANARY_MUTATION, PILLAR_CREDENTIAL

STATE_FILE = "deception.json"
KEY_FILE = "deception.key"
MAX_STATE_BYTES = 262144

# ---------------------------------------------------------------------------
# Minimal Realistic Organic Decoy Content Generators (No Static Templates!)
# ---------------------------------------------------------------------------
def _derive(secret_key: bytes, label: str, nbytes: int = 16) -> bytes:
    return hmac.new(secret_key, label.encode("utf-8"), hashlib.sha256).digest()[:nbytes]


def _derive_hex(secret_key: bytes, label: str, chars: int = 8) -> str:
    return _derive(secret_key, label, (chars + 1) // 2).hex()[:chars]


def _ssh_decoy_content(secret_key: bytes, endpoint: str) -> bytes:
    """Syntactically realistic OpenSSH private key block (never valid anywhere)."""
    # Deterministic per-host pseudo-random base64 payload (valid PEM envelope, ~1.8 KiB)
    import base64
    chunks = [hmac.new(secret_key, f"ssh-body-{i}".encode(), hashlib.sha256).digest() for i in range(42)]
    raw = b"openssh-key-v1\x00" + b"".join(chunks)
    b64 = base64.b64encode(raw).decode("ascii")
    lines = [b64[i:i + 70] for i in range(0, len(b64), 70)]
    tag = _derive_hex(secret_key, "ssh-comment", 6)
    header = f"# legacy jump key - sync endpoint {endpoint} (ref-{tag})\n"
    body = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END OPENSSH PRIVATE KEY-----\n"
    return (header + body).encode("ascii")


def _cred_config_content(secret_key: bytes, tcp_port: int, unix_sock: str) -> bytes:
    """Realistic credential/service config embedding per-host active local traps."""
    tok1 = _derive_hex(secret_key, "tok1", 32)
    tok2 = _derive_hex(secret_key, "tok2", 24)
    profile = _derive_hex(secret_key, "profile", 6)
    text = (
        f"[ops_{profile}]\n"
        f"service_endpoint = http://127.0.0.1:{tcp_port}/v1/session\n"
        f"agent_socket = {unix_sock}\n"
        f"api_token = hrt_{tok1}\n"
        f"backup_secret = {tok2}\n"
        f"# Rotation note: verify endpoint health before rotating archived keys.\n"
    )
    return text.encode("utf-8")


def _pdf_decoy_content(secret_key: bytes) -> bytes:
    """Valid minimal PDF-1.7 document (~18 KiB, realistic moderate entropy)."""
    title_id = _derive_hex(secret_key, "pdf-title", 8)
    # Build varied readable text stream so entropy sits in realistic 4.2-5.4 range
    words = ("summary", "quarter", "archive", "record", "review", "ledger", "invoice",
             "schedule", "notes", "account", "report", "balance", "reference", "project")
    body_lines = [f"BT /F1 11 Tf 48 760 Td (Document Reference {title_id}) Tj"]
    seed = _derive(secret_key, "pdf-seed", 32)
    for row in range(280):
        h = hashlib.sha256(seed + struct.pack("<I", row)).digest()
        line = " ".join(words[b % len(words)] for b in h[:8]) + f" {int.from_bytes(h[8:10], 'little'):04d}"
        body_lines.append(f"0 -14 Td ({line}) Tj")
    body_lines.append("ET\n")
    stream = "\n".join(body_lines).encode("ascii")
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n",
        (f"4 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
         + stream + b"endstream\nendobj\n"),
    ]
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def _sample_organic_doc_name(docs_dir: Path, secret_key: bytes) -> str:
    """Derive a plausible filename blending with the host's Documents directory.

    Never uses static words like 'canary', 'honeypot', or 'bait'.
    """
    tag = _derive_hex(secret_key, "doc-name", 6)
    year = time.localtime().tm_year
    stems = []
    try:
        with os.scandir(docs_dir) as it:
            for entry in it:
                if entry.name.startswith(".") or not entry.is_file(follow_symlinks=False):
                    continue
                p = Path(entry.name)
                if p.suffix.lower() in (".pdf", ".docx", ".xlsx", ".txt", ".md") and 3 <= len(p.stem) <= 32:
                    stems.append(p.stem)
                if len(stems) >= 32:
                    break
    except OSError:
        pass
    if stems:
        # Match user's separator style (underscore, hyphen, or space)
        sample = stems[int(tag[:2], 16) % len(stems)]
        sep = "-" if "-" in sample else "_" if "_" in sample else " "
        return f"archive{sep}{year}{sep}{tag[:4]}.pdf"
    return f"notes_{year}_{tag[:4]}.pdf"


# ---------------------------------------------------------------------------
# Private Key & Manifest Persistence (0600, O_NOFOLLOW, HMAC-Verified)
# ---------------------------------------------------------------------------
@contextmanager
def _new_file(fd: int, name: str, data: bytes, mode: int, *, parent=None):
    """Own an exclusively created descriptor until its contents are published."""
    written = 0
    try:
        os.fchmod(fd, mode)
        written = os.write(fd, data)
        if written != len(data):
            raise OSError("Incomplete decoy write")
        st = os.fstat(fd)
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (st.st_nlink != 1 or not os.path.samestat(st, current)
                or st.st_ctime_ns != current.st_ctime_ns or st.st_size != len(data)
                or stat.S_IMODE(st.st_mode) != mode or os.pread(fd, len(data) + 1, 0) != data):
            raise OSError("Decoy file changed during publication")
        yield st
    except BaseException:
        # The original descriptor stays open through cleanup. An edit or a
        # different object at this name must survive even on a failed write.
        with suppress(OSError):
            st = os.fstat(fd)
            if (st.st_nlink == 1 and st.st_size == written
                    and os.pread(fd, len(data) + 1, 0) == data[:written]):
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if os.path.samestat(st, current) and st.st_ctime_ns == current.st_ctime_ns:
                    os.unlink(name, dir_fd=parent)
        raise
    finally:
        os.close(fd)


def _safe_write_private(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent)
    with _new_file(fd, name, data, mode):
        os.fsync(fd)
        os.replace(name, path)


def _safe_read_private(path: Path, limit: int = MAX_STATE_BYTES) -> bytes:
    import guard
    mode = stat.S_IMODE(path.lstat().st_mode)
    if mode & 0o077:
        raise ValueError("Unsafe private deception state file")
    return guard.read_file(path, limit, os.getuid(), mode)


def _stored_key(state_dir: Path) -> bytes | None:
    try:
        raw = _safe_read_private(state_dir / KEY_FILE, 128)
    except FileNotFoundError:
        if os.path.lexists(state_dir / STATE_FILE):
            raise ValueError("The existing intrusion trap inventory is missing its verification key.") from None
        return None
    if len(raw) != 32:
        raise ValueError("The intrusion trap verification key needs review.")
    return raw


def _ensure_host_key(state_dir: Path) -> bytes:
    existing = _stored_key(state_dir)
    if existing is not None:
        return existing
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = state_dir / KEY_FILE
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    with _new_file(fd, str(path), key, 0o600):
        os.fsync(fd)
    return key


INODE_INDEX_FILE = "decoy-inodes.json"
INODE_INDEX_KEY_FILE = "decoy-inodes.key"


def _ensure_inode_index_key(state_dir: Path) -> bytes:
    """Return an unwatched 32-byte HMAC key for the pathless decoy inode index."""
    path = state_dir / INODE_INDEX_KEY_FILE
    try:
        raw = _safe_read_private(path, 128)
        if len(raw) == 32:
            return raw
    except (FileNotFoundError, OSError, ValueError):
        pass
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    _safe_write_private(path, key, 0o600)
    return key


def _save_inode_index(state_dir: Path, payload: dict) -> None:
    """Publish an unwatched, pathless HMAC-signed (dev, ino, ctime_ns) index for scanners.

    Cross-process scans (hearthav scan ~) consult this index instead of opening the
    inotify-watched deception.json / deception.key tripwire files, preventing false
    deception.meta_recon alarms while exposing zero decoy paths.
    """
    entries = []
    for group in ("decoys", "zombies"):
        for item in payload.get(group, ()):
            if not isinstance(item, dict):
                continue
            dev, ino = item.get("dev"), item.get("ino")
            ctime_ns = item.get("ctime_ns")
            if type(dev) is int and type(ino) is int:
                entries.append([dev, ino, ctime_ns if type(ctime_ns) is int else None])
            if len(entries) >= 64:
                break
        if len(entries) >= 64:
            break
    key = _ensure_inode_index_key(state_dir)
    body = json.dumps({"entries": entries}, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    mac = hmac.new(key, body, hashlib.sha256).hexdigest()
    envelope = json.dumps({"v": 1, "mac": mac, "data": {"entries": entries}}, ensure_ascii=True, sort_keys=True).encode("ascii")
    path = state_dir / INODE_INDEX_FILE
    with suppress(FileNotFoundError):
        if _safe_read_private(path) == envelope:
            return
    _safe_write_private(path, envelope, 0o600)


def _save_manifest(state_dir: Path, key: bytes, payload: dict) -> None:
    body = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    mac = hmac.new(key, body, hashlib.sha256).hexdigest()
    envelope = json.dumps({"v": 1, "mac": mac, "data": payload}, ensure_ascii=True, sort_keys=True).encode("ascii")
    if len(envelope) > MAX_STATE_BYTES:
        raise ValueError("The intrusion trap inventory is too large.")
    path = state_dir / STATE_FILE
    unchanged = False
    with suppress(FileNotFoundError):
        if _safe_read_private(path) == envelope:
            unchanged = True
    if not unchanged:
        _safe_write_private(path, envelope, 0o600)
    with suppress(OSError, ValueError):
        _save_inode_index(state_dir, payload)


def _load_manifest(state_dir: Path, key: bytes) -> dict | None:
    try:
        raw = _safe_read_private(state_dir / STATE_FILE)
        env = json.loads(raw.decode("ascii"))
        if not isinstance(env, dict) or env.get("v") != 1 or not isinstance(env.get("data"), dict):
            raise ValueError
        body = json.dumps(env["data"], ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        expected = hmac.new(key, body, hashlib.sha256).hexdigest()
        mac = env.get("mac")
        if not isinstance(mac, str) or not mac.isascii() or not hmac.compare_digest(mac, expected):
            raise ValueError
        return env["data"]
    except FileNotFoundError:
        return None
    except (ValueError, RecursionError):
        raise ValueError("The intrusion trap inventory could not be verified. Review the saved state.") from None


@contextmanager
def _decoy_parent(home: Path, path: Path):
    """Prepare only real directories beneath the selected home."""
    import scanner as _sc
    relative = path.parent.relative_to(home)
    if ".." in relative.parts:
        raise ValueError("Unexpected decoy directory")
    with ExitStack() as stack:
        parent = _sc.pinned(home)
        stack.callback(os.close, parent)
        for name in relative.parts:
            flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            try:
                child = os.open(name, flags, dir_fd=parent)
            except FileNotFoundError:
                with suppress(FileExistsError):
                    os.mkdir(name, 0o700, dir_fd=parent)
                child = os.open(name, flags, dir_fd=parent)
            parent = child
            stack.callback(os.close, parent)
        yield parent


def _filesystem_id(fd: int) -> int:
    """Record the pinned filesystem when available. Zero never permits rebinding."""
    try:
        return os.fstatvfs(fd).f_fsid
    except (OSError, AttributeError):
        return 0


def _create_exclusive(home: Path, path: Path, content: bytes, mode: int) -> tuple[int, int, int, int] | None:
    """Create a decoy file exclusively (O_CREAT|O_EXCL|O_NOFOLLOW). Never overwrite."""
    with ExitStack() as stack:
        try:
            parent = stack.enter_context(_decoy_parent(home, path))
            flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(path.name, flags, mode, dir_fd=parent)
        except OSError:
            return None
        with _new_file(fd, path.name, content, mode, parent=parent) as st:
            return st.st_dev, st.st_ino, st.st_ctime_ns, _filesystem_id(fd)


def _record_matches(item: dict, st: os.stat_result, *, fsid: int | None = None) -> bool:
    # Btrfs can assign a different device number to a subvolume on reboot.
    # Only the managed-file path supplies a pinned fsid and verifies the digest.
    if fsid is not None and item.get("fsid") and item["fsid"] != fsid:
        return False
    if item.get("dev") != st.st_dev:
        if (not fsid or item.get("fsid") != fsid or type(item.get("dev")) is not int
                or type(item.get("ctime_ns")) is not int or item.get("managed") is not True):
            return False
    # Older manifests recorded only the device and inode. Also bind new
    # entries to ctime so that inode reuse and permission changes retire them.
    return (stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
            and st.st_ino == item.get("ino")
            and item.get("ctime_ns", st.st_ctime_ns) == st.st_ctime_ns)


def _current_record(item: dict) -> bool:
    try:
        return _record_matches(item, Path(item["path"]).lstat())
    except OSError:
        return False


@contextmanager
def _managed_file(item: dict, *, update: bool = False):
    """Check one bounded, single-link file before any update or removal."""
    import scanner as _sc
    if item.get("managed") is not True or item.get("role") not in ("ssh_cred", "config_cred", "doc_ransom"):
        raise ValueError("Not a managed decoy")
    path = Path(item["path"])
    with ExitStack() as stack:
        parent = _sc.pinned(path.parent)
        stack.callback(os.close, parent)
        pin = os.open(path.name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        stack.callback(os.close, pin)
        st = os.fstat(pin)
        fsid = _filesystem_id(pin)
        if not _record_matches(item, st, fsid=fsid) or st.st_size > 65536:
            raise ValueError("Decoy identity changed")
        flags = os.O_RDWR if update else os.O_RDONLY
        fd = os.open(f"/proc/self/fd/{pin}", flags | os.O_CLOEXEC | os.O_NONBLOCK)
        stack.callback(os.close, fd)
        raw = os.pread(fd, st.st_size + 1, 0)
        if (len(raw) != st.st_size or hashlib.sha256(raw).hexdigest() != item.get("sha256")
                or _sc.stamp(os.fstat(fd)) != _sc.stamp(st)
                or _sc.stamp(path.lstat()) != _sc.stamp(st)
                or _sc.stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)) != _sc.stamp(st)):
            raise ValueError("Decoy changed")
        # Migrate legacy records and refresh the live device only after all
        # checks succeed. Provisioning persists the authenticated manifest.
        item.update(dev=st.st_dev, ctime_ns=st.st_ctime_ns, fsid=fsid)
        yield fd, parent


def _untouched(item: dict) -> bool:
    try:
        with _managed_file(item):
            return True
    except (OSError, ValueError):
        return False


# ---------------------------------------------------------------------------
# Standard Installation Provisioner & Clean Uninstaller
# ---------------------------------------------------------------------------
class MonitorActive(ValueError):
    """Another process is using the same account's monitored inventory."""


@contextmanager
def _maintenance(state_dir: Path, *, create: bool = True, readonly: bool = False):
    """Coordinate maintenance with the existing exclusive lock in monitor.serve."""
    path = state_dir / "monitor.lock"
    if create:
        state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        pin = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        if not create:
            yield
            return
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    else:
        try:
            info = os.fstat(pin)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                    or info.st_mode & 0o077):
                raise ValueError("Review the HearthAV monitor lock before continuing.")
            fd = os.open(f"/proc/self/fd/{pin}", (os.O_RDONLY if readonly else os.O_RDWR) | os.O_CLOEXEC)
        finally:
            os.close(pin)
    try:
        try:
            fcntl.flock(fd, (fcntl.LOCK_SH if readonly else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        except BlockingIOError:
            raise MonitorActive("The monitor is active. Change trap settings only while it is stopped.") from None
        if not os.path.samestat(os.fstat(fd), path.lstat()):
            raise ValueError("The HearthAV monitor lock changed.")
        yield
    finally:
        os.close(fd)


def inventory_busy(state_dir: Path) -> bool:
    """Preview maintenance eligibility without creating or reading watched files."""
    try:
        with _maintenance(state_dir, create=False, readonly=True):
            return False
    except MonitorActive:
        return True


def provision(home: Path | None = None, state_dir: Path | None = None, *, created: set | None = None,
              boot_service: bool = False) -> dict:
    """Provision per-host traps without overwriting existing user files."""
    import scanner as _sc
    home = Path(home) if home is not None else _sc.HOME
    state_dir = Path(state_dir) if state_dir is not None else _sc.STATE
    with _maintenance(state_dir):
        return _provision(home, state_dir, created=created, boot_service=boot_service)


def _provision(home: Path, state_dir: Path, *, created: set | None = None, boot_service: bool = False) -> dict:
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = _ensure_host_key(state_dir)
    manifest = _load_manifest(state_dir, key) or {
        "created_at": int(time.time()),
        "decoys": [],
        "zombies": [],
        "cold_real": [],
        "unix_socket": "",
        "tcp_port": 0,
    }

    # The packaged boot unit permits writes only inside its private state.
    # Keep existing desktop and portable listener locations unchanged.
    original = manifest.get("unix_socket", "")
    socket_dir = state_dir if boot_service else home/".cache"
    if not original or (boot_service and Path(original).parent == home/".cache"):
        sock_tag = _derive_hex(key, "unix-sock", 10)
        sock_path = socket_dir / f".session-sync-{sock_tag}.sock"
        try:
            with _decoy_parent(home, sock_path):
                manifest["unix_socket"] = str(sock_path)
        except OSError:
            manifest["unix_socket"] = original

    # Reserve a random high loopback port hint (re-bound dynamically at monitor startup)
    if not manifest.get("tcp_port"):
        port_seed = int.from_bytes(_derive(key, "tcp-port", 2), "big")
        manifest["tcp_port"] = 35000 + (port_seed % 24000)

    # Never adopt an unrelated replacement or an edited file as another trap.
    decoys = [item for item in manifest.get("decoys", []) if _untouched(item)]
    retained = len(decoys)
    existing_roles = {item["role"] for item in decoys}
    manifest["zombies"] = [item for item in manifest.get("zombies", []) if _current_record(item)]

    ssh_tag = _derive_hex(key, "ssh-key-name", 6)
    cfg_tag = _derive_hex(key, "cfg-dir", 6)
    endpoint = f"127.0.0.1:{manifest['tcp_port']}"

    replaced = None
    with ExitStack() as rollback:
        def add(role, pillar, path, content, mode):
            ident = _create_exclusive(home, path, content, mode)
            if ident is None:
                return False
            dev, ino, ctime_ns, fsid = ident
            item = {
                "role": role, "pillar": pillar, "path": str(path), "managed": True,
                "dev": dev, "ino": ino, "ctime_ns": ctime_ns, "fsid": fsid,
                "sha256": hashlib.sha256(content).hexdigest(),
            }
            rollback.callback(_remove_untouched, item)
            decoys.append(item)
            return True

        if "ssh_cred" not in existing_roles:
            add("ssh_cred", PILLAR_CREDENTIAL, home/".ssh"/f"id_ed25519_{ssh_tag}",
                _ssh_decoy_content(key, endpoint), 0o600)
        if "config_cred" not in existing_roles:
            add("config_cred", PILLAR_CREDENTIAL, home/".local/share"/f".sync-profile-{cfg_tag}"/"credentials.conf",
                _cred_config_content(key, manifest["tcp_port"], manifest["unix_socket"]), 0o600)
        elif boot_service and original != manifest["unix_socket"]:
            # Migrate an untouched legacy config through a separate file. Keep
            # the old one until the new inventory has been published.
            old = next(item for item in decoys if item["role"] == "config_cred")
            tag = _derive_hex(key, "cfg-dir-state", 6)
            if add("config_cred", PILLAR_CREDENTIAL, home/".local/share"/f".sync-profile-{tag}"/"credentials.conf",
                   _cred_config_content(key, manifest["tcp_port"], manifest["unix_socket"]), 0o600):
                decoys.remove(old)
                retained -= 1
                replaced = old
            else:
                manifest["unix_socket"] = original
        docs = home/"Documents"
        if "doc_ransom" not in existing_roles and docs.is_dir() and not docs.is_symlink():
            add("doc_ransom", PILLAR_CANARY_MUTATION, docs/_sample_organic_doc_name(docs, key),
                _pdf_decoy_content(key), 0o644)

        manifest["decoys"] = decoys
        _save_manifest(state_dir, key, manifest)
        rollback.pop_all()
    if replaced is not None:
        _remove_untouched(replaced)
    if created is not None:
        created.update((item["path"], item["dev"], item["ino"]) for item in decoys[retained:])
    return manifest


def _remove_untouched(item: dict) -> bool:
    try:
        with _managed_file(item) as (_, parent):
            os.unlink(Path(item["path"]).name, dir_fd=parent)
    except (OSError, ValueError):
        return False
    return True


def cleanup(state_dir: Path | None = None, *, only: set | None = None) -> int:
    """Remove untouched decoys, optionally restricted to one install's creations."""
    import scanner as _sc
    state_dir = Path(state_dir) if state_dir is not None else _sc.STATE
    try:
        with _maintenance(state_dir, create=False):
            return _cleanup(state_dir, only)
    except (OSError, ValueError):
        return 0


def _cleanup(state_dir: Path, only: set | None) -> int:
    key = _stored_key(state_dir)
    manifest = _load_manifest(state_dir, key) if key is not None else None
    if not manifest:
        return 0
    removed = 0
    for item in manifest.get("decoys", []):
        if only is not None and (item["path"], item["dev"], item["ino"]) not in only:
            continue
        if _remove_untouched(item):
            removed += 1
    return removed


def retire_credential(path: Path, state_dir: Path | None = None) -> dict:
    """Arm an existing real retired/revoked user credential as a Pillar-2 zombie trap."""
    import scanner as _sc
    state_dir = Path(state_dir) if state_dir is not None else _sc.STATE
    target = Path(path).expanduser().resolve(strict=True)
    st = target.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
        raise ValueError("Retired credential trap must be one unshared regular file owned by your account.")
    with _maintenance(state_dir):
        return _retire_credential(target, st, state_dir)


def _retire_credential(target: Path, st: os.stat_result, state_dir: Path) -> dict:
    key = _ensure_host_key(state_dir)
    manifest = _load_manifest(state_dir, key) or {"created_at": int(time.time()), "decoys": []}
    zombies = [z for z in manifest.get("zombies", []) if z.get("path") != str(target)]
    entry = {
        "role": "zombie_cred",
        "pillar": PILLAR_CREDENTIAL,
        "path": str(target),
        "dev": st.st_dev,
        "ino": st.st_ino,
        "ctime_ns": st.st_ctime_ns,
        "managed": False,
    }
    zombies.append(entry)
    manifest["zombies"] = zombies[-32:]
    _save_manifest(state_dir, key, manifest)
    return entry
