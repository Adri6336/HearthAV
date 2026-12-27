"""HearthImmune 16-Vector Canonical Linux Persistence Surface Manager & Surgical Reverter."""
from __future__ import annotations

import base64
import difflib
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import threading
import time
from pathlib import Path
from typing import Any, Iterable, Sequence

try:
    from .hi_bindings import (
        HI_COPY_FSYNC,
        HI_COPY_REJECT_HARDLINK,
        HI_MAX_FILE_BYTES,
        HI_REPLACE_FSYNC_DIR,
        HI_REPLACE_REJECT_HARDLINK,
        AuditLedgerProtocol,
        HICore,
        HIErr,
        HIError,
        PersistHealReport,
        PersistenceVector,
        RestoreProof,
        canonical_json,
        compute_proof_binding,
        ensure_private_dir,
        get_core,
        proof_to_dict,
        verify_proof_binding,
    )
except ImportError:
    from hi_bindings import (
        HI_COPY_FSYNC,
        HI_COPY_REJECT_HARDLINK,
        HI_MAX_FILE_BYTES,
        HI_REPLACE_FSYNC_DIR,
        HI_REPLACE_REJECT_HARDLINK,
        AuditLedgerProtocol,
        HICore,
        HIErr,
        HIError,
        PersistHealReport,
        PersistenceVector,
        RestoreProof,
        canonical_json,
        compute_proof_binding,
        ensure_private_dir,
        get_core,
        proof_to_dict,
        verify_proof_binding,
    )

_FS_IMMUTABLE_FL = 0x00000010
_FS_APPEND_FL = 0x00000020
_MAX_BASELINE_FILE_BYTES = 256 * 1024  # 256 KiB per config file
_MAX_MANIFEST_BYTES = 16 * 1024 * 1024  # 16 MiB cap for baseline manifest JSON
MAX_WALK_DEPTH = 16
MAX_ENUM_FILES = 4096
_STAT_FASTPATH_MIN_AGE_NS = 50_000_000  # 50 ms guard against coarse kernel tick races

# Vectors that represent shared user/system config files suitable for hunk-level 3-way merge
_MERGEABLE_VECTORS: frozenset[PersistenceVector] = frozenset(
    {
        PersistenceVector.SHELL_PROFILE,
        PersistenceVector.SSH_AUTH_KEYS,
        PersistenceVector.SSH_CONFIG,
        PersistenceVector.PYTHON_PTH,
        PersistenceVector.GIT_HOOKS_DEV,
        PersistenceVector.CRON_AT,
        PersistenceVector.LD_PRELOAD,
        PersistenceVector.PAM_NSS,
    }
)

# Structural persistence / suspicious line patterns used as fallback when no pre-taint snapshot exists
_MALICIOUS_LINE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)(?:proxycommand[ \t]+\S[^\n]{0,1024}"
        r"|proxycommand=[ \t]*\S[^\n]{0,1024}"
        r"|localcommand|match[ \t]+exec)"
    ),
    re.compile(r"(?i)(ld_preload|pam_exec\.so|dpkg::post-invoke|apt::update::post-invoke)"),
    re.compile(r"(?i)(run\+=|core\.hookspath|core\.fsmonitor)"),
    re.compile(r"(?i)(curl|wget|nc\s+-e|ncat|bash\s+-i|/dev/tcp/|/dev/shm/|/tmp/[.\w-]+)"),
    re.compile(r"(?i)(base64\s+-d|eval\s+\$\(|python3?\s+-c\s+['\"]import)"),
    re.compile(r"(?i)(hearth_synth|synth_implant|redteam|evil|backdoor|malware|rogue|attacker)"),
    re.compile(r"(?i)^\s*import\s+os\s*;[^\n]{0,1024}(?:system|popen|exec)"),
    re.compile(r"(?i)command\s*=\s*\""),  # SSH authorized_keys forced command=
)


def _line_looks_malicious(line: str, extra_markers: Sequence[str] = ()) -> bool:
    for marker in extra_markers:
        if marker and marker in line:
            return True
    stripped = line.strip()
    if not stripped:
        return False
    for pat in _MALICIOUS_LINE_PATTERNS:
        if pat.search(stripped):
            return True
    return False


class PersistenceHealer:
    """Monitors, diffs, and surgically heals all 16 canonical Linux persistence vectors."""

    def __init__(
        self,
        home_root: Path,
        sys_root: Path,
        baseline_dir: Path,
        vault_dir: Path,
        repo_roots: Sequence[Path] = (),
        mountinfo_path: Path = Path("/proc/self/mountinfo"),
        core: HICore | None = None,
        sign_key: bytes | None = None,
    ) -> None:
        self._core = core or get_core()
        self.home_root = Path(home_root).resolve()
        self.sys_root = Path(sys_root).resolve()
        self.baseline_dir = ensure_private_dir(Path(baseline_dir))
        self.vault_dir = ensure_private_dir(Path(vault_dir))
        self.undo_dir = ensure_private_dir(self.vault_dir / "undo")
        self.proofs_dir = ensure_private_dir(self.vault_dir / "proofs")
        self.repo_roots: tuple[Path, ...] = tuple(Path(r).resolve() for r in repo_roots)
        self.mountinfo_path = Path(mountinfo_path)

        self._lock = threading.RLock()
        self._manifest_path = self.baseline_dir / "baseline_manifest.json"
        self._sig_path = self.baseline_dir / "baseline_manifest.json.sig"
        self._anchor_path = self.vault_dir / "baseline_anchor.json"
        self._sign_key: bytes | None = bytes(sign_key) if sign_key is not None else None
        self._expected_digest: str | None = None
        self._expected_raw_digest: str | None = None
        self._expected_raw_size: int | None = None
        self._baseline_loaded: bool = False
        self._baseline_files: dict[str, dict[str, Any]] = {}
        self._baseline_mounts: set[str] = set()
        # (st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns, st_mode) clean-state cache
        self._stat_cache: dict[str, tuple[int, int, int, int, int, int]] = {}

        # Pre-taint snapshots & benign edit attribution for 3-way surgical merge
        self._pre_taint_snapshots: dict[str, str] = {}
        self._benign_added_lines: dict[str, list[str]] = {}
        self._benign_created_files: set[str] = set()

    @property
    def baseline_loaded(self) -> bool:
        """True only after capture_baseline() or verified load_baseline() succeeds."""
        with self._lock:
            return self._baseline_loaded

    # ------------------------------------------------------------------
    # Canonical 16-Vector Enumeration (strictly symlink-safe, no follow)
    # ------------------------------------------------------------------
    def _vector_roots(self) -> dict[PersistenceVector, list[Path]]:
        h = self.home_root
        s = self.sys_root

        # Discover python site-packages dirs safely without following symlinks
        py_sp_dirs: list[Path] = []
        local_lib = h / ".local" / "lib"
        if local_lib.is_dir() and not local_lib.is_symlink():
            try:
                for ent in os.scandir(local_lib):
                    if ent.name.startswith("python") and ent.is_dir(follow_symlinks=False):
                        sp = Path(ent.path) / "site-packages"
                        if sp.is_dir() and not sp.is_symlink():
                            py_sp_dirs.append(sp)
            except OSError:
                pass

        git_hook_dirs = [r / ".git" / "hooks" for r in self.repo_roots]

        return {
            PersistenceVector.XDG_AUTOSTART: [
                h / ".config" / "autostart",
                h / ".local" / "share" / "applications",
                h / ".config" / "mimeapps.list",
                h / ".local" / "share" / "flatpak" / "overrides",
                h / ".local" / "share" / "gnome-shell" / "extensions",
                h / ".config" / "dconf",
                s / "etc" / "xdg" / "autostart",
            ],
            PersistenceVector.SYSTEMD_USER: [
                h / ".config" / "systemd" / "user",
                h / ".config" / "systemd" / "user-generators",
                h / ".local" / "share" / "systemd" / "user",
                h / ".local" / "share" / "systemd" / "user-generators",
                h / ".config" / "containers" / "systemd",
            ],
            PersistenceVector.DBUS_USER: [h / ".local" / "share" / "dbus-1" / "services"],
            PersistenceVector.SHELL_PROFILE: [
                h / ".bashrc",
                h / ".bash_profile",
                h / ".bash_login",
                h / ".profile",
                h / ".zshrc",
                h / ".zshenv",
                h / ".zprofile",
                h / ".zlogin",
                h / ".xprofile",
                h / ".xinitrc",
                h / ".gdbinit",
                h / ".inputrc",
                h / ".config" / "fish" / "config.fish",
                h / ".config" / "fish" / "conf.d",
                h / ".config" / "fish" / "functions",
                h / ".local" / "bin",
                s / "etc" / "profile.d",
            ],
            PersistenceVector.SSH_AUTH_KEYS: [
                h / ".ssh" / "authorized_keys",
                h / ".ssh" / "rc",
            ],
            PersistenceVector.SSH_CONFIG: [
                h / ".ssh" / "config",
                h / ".ssh" / "config.d",
            ],
            PersistenceVector.PYTHON_PTH: py_sp_dirs,
            PersistenceVector.GIT_HOOKS_DEV: [
                h / ".gitconfig",
                h / ".config" / "git" / "config",
                h / ".cargo" / "config.toml",
                h / ".cargo" / "config",
                h / ".config" / "pip" / "pip.conf",
                h / ".pip" / "pip.conf",
                h / ".config" / "uv" / "uv.toml",
                h / ".yarnrc.yml",
                h / ".mcp.json",
                h / ".claude" / "settings.json",
                h / ".config" / "Code" / "User" / "tasks.json",
                h / ".config" / "Code" / "User" / "settings.json",
                h / ".config" / "Code" / "User" / "mcp.json",
                h / ".cursor" / "mcp.json",
                *git_hook_dirs,
            ],
            PersistenceVector.BROWSER_NMH: [
                h / ".mozilla" / "native-messaging-hosts",
                h / ".librewolf" / "native-messaging-hosts",
                h / ".config" / "google-chrome" / "NativeMessagingHosts",
                h / ".config" / "chromium" / "NativeMessagingHosts",
                h / ".config" / "BraveSoftware" / "Brave-Browser" / "NativeMessagingHosts",
                h / ".config" / "vivaldi" / "NativeMessagingHosts",
                h / ".config" / "microsoft-edge" / "NativeMessagingHosts",
                h / "snap" / "firefox" / "common" / ".mozilla" / "native-messaging-hosts",
                h / "snap" / "chromium" / "common" / "chromium" / "NativeMessagingHosts",
            ],
            PersistenceVector.CRON_AT: [
                s / "var" / "spool" / "cron",
                s / "var" / "spool" / "cron" / "crontabs",
                s / "var" / "spool" / "cron" / "atjobs",
                s / "var" / "spool" / "at",
                s / "var" / "spool" / "atjobs",
                s / "etc" / "crontab",
                s / "etc" / "cron.d",
                s / "etc" / "cron.hourly",
                s / "etc" / "cron.daily",
                s / "etc" / "cron.weekly",
                s / "etc" / "cron.monthly",
            ],
            PersistenceVector.SYSTEMD_SYSTEM: [
                s / "etc" / "systemd" / "system",
                s / "etc" / "systemd" / "system-generators",
            ],
            PersistenceVector.LD_PRELOAD: [
                h / ".config" / "environment.d",
                s / "etc" / "ld.so.preload",
                s / "etc" / "ld.so.conf.d",
                s / "etc" / "environment",
            ],
            PersistenceVector.PAM_NSS: [
                s / "etc" / "pam.d",
                s / "etc" / "nsswitch.conf",
            ],
            PersistenceVector.UDEV_RULES: [s / "etc" / "udev" / "rules.d"],
            PersistenceVector.PKG_HOOKS: [
                s / "etc" / "apt" / "apt.conf.d",
                s / "etc" / "dnf" / "plugins",
                s / "etc" / "pacman.d" / "hooks",
                s / "etc" / "polkit-1" / "rules.d",
            ],
            # V16 covers all V01-V15 surfaces for immutable/perm traps & bind-mount cloaks
            PersistenceVector.IMMUTABLE_CLOAK: [],
        }

    def _canonical_path(self, p: Path) -> str:
        try:
            return str(p.parent.resolve() / p.name)
        except OSError:
            return os.path.abspath(str(p))

    def _enumerate_vector_files(self) -> dict[str, PersistenceVector]:
        """Enumerate all currently existing persistence artifacts across V01-V15."""
        found: dict[str, PersistenceVector] = {}
        roots_map = self._vector_roots()

        for vec, targets in roots_map.items():
            if vec == PersistenceVector.IMMUTABLE_CLOAK:
                continue
            for t in targets:
                try:
                    st = os.lstat(t)
                except OSError:
                    continue

                if stat.S_ISLNK(st.st_mode):
                    # Direct symlink at a persistence path (record it without following!)
                    found[self._canonical_path(t)] = vec
                    continue

                if stat.S_ISREG(st.st_mode):
                    found[self._canonical_path(t)] = vec
                    continue

                if stat.S_ISDIR(st.st_mode):
                    # Temporarily inspect even if dir is chmod 0555 (readable) or flag trap
                    recursive = vec in (
                        PersistenceVector.SYSTEMD_USER,
                        PersistenceVector.SYSTEMD_SYSTEM,
                    ) or t in (
                        self.home_root / ".local" / "share" / "applications",
                        self.home_root / ".local" / "share" / "gnome-shell" / "extensions",
                        self.home_root / ".ssh" / "config.d",
                        self.home_root / ".local" / "share" / "flatpak" / "overrides",
                    )
                    self._walk_dir_safe(t, vec, found, recursive=recursive)

        return found

    @staticmethod
    def _stat_sig(st: os.stat_result) -> tuple[int, int, int, int, int, int]:
        return (
            st.st_dev,
            st.st_ino,
            st.st_size,
            st.st_mtime_ns,
            st.st_ctime_ns,
            stat.S_IMODE(st.st_mode),
        )

    def _walk_dir_safe(
        self,
        root_dir: Path,
        vec: PersistenceVector,
        found: dict[str, PersistenceVector],
        *,
        recursive: bool,
        max_depth: int = MAX_WALK_DEPTH,
        max_files: int = MAX_ENUM_FILES,
    ) -> None:
        my_uid = os.getuid()
        stack: list[tuple[Path, int]] = [(root_dir, 0)]
        while stack and len(found) < max_files:
            cur, depth = stack.pop()
            try:
                entries = list(os.scandir(cur))
            except PermissionError:
                # Distinguish expected non-user-owned dirs (e.g., /var/spool/cron/crontabs)
                # from user-owned chmod traps (e.g., chmod 0000 ~/.config/autostart).
                try:
                    cst = os.lstat(cur)
                    if cst.st_uid != my_uid:
                        found[self._canonical_path(cur)] = vec
                    else:
                        found[self._canonical_path(cur)] = PersistenceVector.IMMUTABLE_CLOAK
                except OSError:
                    found[self._canonical_path(cur)] = PersistenceVector.IMMUTABLE_CLOAK
                continue
            except OSError:
                continue

            for ent in entries:
                if len(found) >= max_files:
                    break
                ep = Path(ent.path)
                try:
                    st = os.lstat(ep)
                except OSError:
                    continue

                if stat.S_ISLNK(st.st_mode):
                    found[self._canonical_path(ep)] = vec
                elif stat.S_ISDIR(st.st_mode):
                    if recursive and depth < max_depth:
                        stack.append((ep, depth + 1))
                elif stat.S_ISREG(st.st_mode):
                    if vec == PersistenceVector.PYTHON_PTH:
                        if not (
                            ep.name.endswith(".pth")
                            or ep.name in ("sitecustomize.py", "usercustomize.py")
                        ):
                            continue
                    found[self._canonical_path(ep)] = vec

    @staticmethod
    def _parse_mountinfo_entry(line: str) -> tuple[str, str, str, str] | None:
        stripped = line.strip()
        if not stripped:
            return None
        left_part, sep, right_part = stripped.partition(" - ")
        parts = left_part.split()
        if len(parts) < 5:
            return None
        mount_root = parts[3].replace("\\040", " ")
        mount_point = parts[4].replace("\\040", " ").rstrip("/") or "/"
        fs_parts = right_part.split() if sep else []
        fstype = fs_parts[0] if len(fs_parts) >= 1 else ""
        mount_source = fs_parts[1] if len(fs_parts) >= 2 else ""
        return mount_point, fstype, mount_root, mount_source

    @staticmethod
    def _mount_sig(mount_point: str, fstype: str, mount_root: str) -> str:
        return f"{mount_point}\t{fstype}\t{mount_root}"

    def _scan_bind_mounts(self) -> list[str]:
        """Unconditionally audit mountinfo_path for suspicious/overlapping mounts on all 16 vectors."""
        flagged: list[str] = []
        if not self.mountinfo_path.exists():
            return flagged

        home_str = str(self.home_root).rstrip("/") or "/"
        sys_str = str(self.sys_root).rstrip("/") or "/"
        repo_strs = tuple(str(r).rstrip("/") or "/" for r in self.repo_roots)

        monitored_targets: set[str] = set()
        for vec, targets in self._vector_roots().items():
            if vec == PersistenceVector.IMMUTABLE_CLOAK:
                continue
            for t in targets:
                ct = self._canonical_path(t).rstrip("/") or "/"
                monitored_targets.add(ct)
                cp = self._canonical_path(t.parent).rstrip("/") or "/"
                # Include intermediate persistence parent dirs (e.g. ~/.ssh, ~/.config)
                # strictly beneath home_root/sys_root, never root or home_root itself here.
                if cp not in ("/", home_str, sys_str) and (
                    cp.startswith(home_str + "/")
                    or cp.startswith(sys_str + "/")
                    or any(cp.startswith(rs + "/") for rs in repo_strs)
                ):
                    monitored_targets.add(cp)

        try:
            lines = self.mountinfo_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return flagged

        def _is_under_any_root(mp: str) -> bool:
            return (
                (home_str != "/" and mp.startswith(home_str + "/"))
                or (sys_str != "/" and mp.startswith(sys_str + "/"))
                or any(rs != "/" and mp.startswith(rs + "/") for rs in repo_strs)
            )

        for line in lines:
            parsed = self._parse_mountinfo_entry(line)
            if parsed is None:
                continue
            mount_point, fstype, mount_root, mount_source = parsed
            if mount_point == "/":
                continue
            if self._mount_sig(mount_point, fstype, mount_root) in self._baseline_mounts:
                continue

            suspicious_fs_or_src = (
                fstype in ("tmpfs", "ramfs", "overlay")
                or mount_root.startswith(("/tmp", "/dev/shm", "/var/tmp"))
                or mount_source.startswith(("/tmp", "/dev/shm", "/var/tmp"))
            )

            matched = False
            for mt in monitored_targets:
                if mount_point == mt:
                    matched = True
                    break
                if mount_point.startswith(mt + "/"):
                    matched = True
                    break
                if mt.startswith(mount_point + "/") and _is_under_any_root(mount_point):
                    matched = True
                    break

            if not matched and mount_point in (home_str, sys_str) and suspicious_fs_or_src:
                matched = True

            if matched and mount_point not in flagged:
                flagged.append(mount_point)

        return flagged

    def _safe_read_bytes(
        self, path: Path, max_bytes: int = _MAX_BASELINE_FILE_BYTES
    ) -> tuple[bytes | None, str | None]:
        """Read regular file bytes safely without following symlinks or blocking on FIFOs.
        Returns (bytes_or_none, error_reason_or_none)."""
        try:
            fd = self._core.open_nosymlink(path, os.O_RDONLY | os.O_NONBLOCK)
        except HIError as exc:
            return None, str(exc)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                os.close(fd)
                return None, "not_regular_file"
            with os.fdopen(fd, "rb") as f:
                data = f.read(max_bytes + 1)
            if len(data) > max_bytes:
                return None, "exceeds_baseline_limit"
            return data, None
        except OSError as exc:
            return None, str(exc)

    def _compute_raw_digest(self, raw_bytes: bytes) -> str:
        if self._sign_key is not None:
            return hmac.new(self._sign_key, raw_bytes, hashlib.sha256).hexdigest()
        return hashlib.sha256(raw_bytes).hexdigest()

    def _compute_manifest_digest(self, body: dict[str, Any]) -> str:
        raw = canonical_json(body).encode("ascii")
        return self._compute_raw_digest(raw)

    # ------------------------------------------------------------------
    # Baseline Capture & Anti-Poisoning Verification (W2-7)
    # ------------------------------------------------------------------
    def capture_baseline(
        self, label: str = "clean", sign_key: bytes | None = None
    ) -> dict[str, Any]:
        """Snapshots all 16 canonical persistence surfaces (< 2 MiB) into a hash-bound manifest."""
        with self._lock:
            if sign_key is not None:
                self._sign_key = bytes(sign_key)
            files_map = self._enumerate_vector_files()
            entries: dict[str, dict[str, Any]] = {}
            new_stat_cache: dict[str, tuple[int, int, int, int, int, int]] = {}

            for fpath_str, vec in sorted(files_map.items()):
                p = Path(fpath_str)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    try:
                        link_tgt = os.readlink(p)
                    except OSError:
                        link_tgt = ""
                    entries[fpath_str] = {
                        "vector": vec.value,
                        "is_symlink": True,
                        "symlink_target": link_tgt,
                        "uid": st.st_uid,
                        "ino": st.st_ino,
                        "mode": stat.S_IMODE(st.st_mode),
                        "sha256": hashlib.sha256(link_tgt.encode("utf-8", errors="replace")).hexdigest(),
                        "content": None,
                    }
                    continue

                if stat.S_ISDIR(st.st_mode):
                    # Unreadable directory encountered at baseline (e.g., /var/spool/cron/crontabs)
                    entries[fpath_str] = {
                        "vector": vec.value,
                        "is_symlink": False,
                        "is_dir": True,
                        "unreadable_baseline": True,
                        "uid": st.st_uid,
                        "ino": st.st_ino,
                        "mode": stat.S_IMODE(st.st_mode),
                        "sha256": None,
                        "content": None,
                    }
                    continue

                data, err = self._safe_read_bytes(p)
                if data is None:
                    if err == "exceeds_baseline_limit":
                        try:
                            big_sha, _fid = self._core.sha256_path(p)
                        except HIError:
                            big_sha = None
                        if big_sha is not None:
                            entries[fpath_str] = {
                                "vector": vec.value,
                                "is_symlink": False,
                                "oversized": True,
                                "uid": st.st_uid,
                                "ino": st.st_ino,
                                "mode": stat.S_IMODE(st.st_mode),
                                "sha256": big_sha,
                                "size": st.st_size,
                                "content": None,
                            }
                            try:
                                if not (self._core.get_file_flags(p) & (_FS_IMMUTABLE_FL | _FS_APPEND_FL)):
                                    new_stat_cache[fpath_str] = self._stat_sig(st)
                            except HIError:
                                new_stat_cache[fpath_str] = self._stat_sig(st)
                            continue
                    # Record unreadable baseline file metadata-only so it is never treated as rogue_new
                    entries[fpath_str] = {
                        "vector": vec.value,
                        "is_symlink": False,
                        "unreadable_baseline": True,
                        "oversized": err == "exceeds_baseline_limit",
                        "uid": st.st_uid,
                        "ino": st.st_ino,
                        "mode": stat.S_IMODE(st.st_mode),
                        "size": st.st_size,
                        "sha256": None,
                        "content": None,
                    }
                    continue

                sha = hashlib.sha256(data).hexdigest()
                content_b64: str | None = None
                try:
                    text_content: str | None = data.decode("utf-8")
                except UnicodeDecodeError:
                    text_content = None
                    content_b64 = base64.b64encode(data).decode("ascii")
                entry: dict[str, Any] = {
                    "vector": vec.value,
                    "is_symlink": False,
                    "uid": st.st_uid,
                    "ino": st.st_ino,
                    "mode": stat.S_IMODE(st.st_mode),
                    "sha256": sha,
                    "size": len(data),
                    "content": text_content,
                }
                if content_b64 is not None:
                    entry["content_b64"] = content_b64
                entries[fpath_str] = entry
                try:
                    if not (self._core.get_file_flags(p) & (_FS_IMMUTABLE_FL | _FS_APPEND_FL)):
                        new_stat_cache[fpath_str] = self._stat_sig(st)
                except HIError:
                    new_stat_cache[fpath_str] = self._stat_sig(st)

            # Snapshot current mount signatures as clean baseline mounts
            base_mounts: set[str] = set()
            if self.mountinfo_path.exists():
                try:
                    for line in self.mountinfo_path.read_text(encoding="utf-8", errors="replace").splitlines():
                        parsed = self._parse_mountinfo_entry(line)
                        if parsed is not None:
                            mp, fstype, mroot, _msrc = parsed
                            base_mounts.add(self._mount_sig(mp, fstype, mroot))
                except OSError:
                    pass
            self._baseline_mounts = base_mounts

            body = {
                "schema_version": 1,
                "label": label,
                "captured_at": int(time.time()),
                "home_root": str(self.home_root),
                "sys_root": str(self.sys_root),
                "baseline_mounts": sorted(base_mounts),
                "files": entries,
            }
            digest = self._compute_manifest_digest(body)
            manifest = dict(body)
            manifest["manifest_digest"] = digest

            payload = canonical_json(manifest).encode("ascii")
            raw_digest = self._compute_raw_digest(payload)
            raw_size = len(payload)
            self._core.atomic_replace_file(
                self._manifest_path,
                payload,
                mode=0o600,
                flags=HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
            )

            sig_obj = {
                "schema_version": 1,
                "raw_file_digest": raw_digest,
                "raw_file_size": raw_size,
                "manifest_digest": digest,
                "hmac_enabled": self._sign_key is not None,
            }
            self._core.atomic_replace_file(
                self._sig_path,
                canonical_json(sig_obj).encode("ascii"),
                mode=0o600,
                flags=HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
            )

            anchor = {
                "schema_version": 1,
                "label": label,
                "manifest_digest": digest,
                "raw_file_digest": raw_digest,
                "raw_file_size": raw_size,
                "hmac_enabled": self._sign_key is not None,
            }
            self._core.atomic_replace_file(
                self._anchor_path,
                canonical_json(anchor).encode("ascii"),
                mode=0o600,
                flags=HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
            )

            self._expected_digest = digest
            self._expected_raw_digest = raw_digest
            self._expected_raw_size = raw_size
            self._baseline_files = entries
            self._baseline_loaded = True
            self._stat_cache = new_stat_cache
            self._pre_taint_snapshots.clear()
            self._benign_added_lines.clear()
            self._benign_created_files.clear()
            return manifest

    def verify_baseline_integrity(self) -> bool:
        """Detects ANY byte-level or semantic baseline tampering / poisoning (W2-7)."""
        with self._lock:
            if (
                not self._manifest_path.exists()
                or not self._anchor_path.exists()
                or not self._sig_path.exists()
            ):
                return False

            # Check no unexpected extra .json files were injected in baseline_dir
            try:
                json_files = {
                    ent.name
                    for ent in os.scandir(self.baseline_dir)
                    if ent.name.endswith(".json")
                }
                if json_files != {self._manifest_path.name}:
                    return False
            except OSError:
                return False

            data, err = self._safe_read_bytes(self._manifest_path, max_bytes=_MAX_MANIFEST_BYTES)
            if data is None or err is not None:
                return False
            anchor_data, aerr = self._safe_read_bytes(self._anchor_path, max_bytes=_MAX_MANIFEST_BYTES)
            if anchor_data is None or aerr is not None:
                return False
            sig_data, serr = self._safe_read_bytes(self._sig_path, max_bytes=_MAX_MANIFEST_BYTES)
            if sig_data is None or serr is not None:
                return False

            try:
                anchor = json.loads(anchor_data.decode("ascii"))
                sig_obj = json.loads(sig_data.decode("ascii"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return False

            # Layer 1: Exact raw-byte cryptographic digest & exact byte length verification
            recomputed_raw = self._compute_raw_digest(data)
            anchor_raw = anchor.get("raw_file_digest")
            sig_raw = sig_obj.get("raw_file_digest")
            if not isinstance(anchor_raw, str) or not isinstance(sig_raw, str):
                return False
            if not hmac.compare_digest(recomputed_raw, anchor_raw):
                return False
            if not hmac.compare_digest(recomputed_raw, sig_raw):
                return False
            if len(data) != anchor.get("raw_file_size") or len(data) != sig_obj.get("raw_file_size"):
                return False
            if self._expected_raw_digest is not None and not hmac.compare_digest(
                self._expected_raw_digest, recomputed_raw
            ):
                return False
            if self._expected_raw_size is not None and len(data) != self._expected_raw_size:
                return False

            # Layer 2: Canonical JSON semantic digest verification
            try:
                manifest = json.loads(data.decode("ascii"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return False

            stored_digest = manifest.pop("manifest_digest", None)
            if not isinstance(stored_digest, str):
                return False
            recomputed = self._compute_manifest_digest(manifest)
            if not hmac.compare_digest(recomputed, stored_digest):
                return False
            if anchor.get("manifest_digest") != stored_digest:
                return False
            if self._expected_digest is not None and not hmac.compare_digest(
                self._expected_digest, stored_digest
            ):
                return False
            return True

    def load_baseline(self) -> bool:
        """Load and cryptographically verify an existing baseline manifest from disk."""
        with self._lock:
            self._baseline_loaded = False
            if not self._manifest_path.exists():
                return False
            if not self.verify_baseline_integrity():
                # Mark sentinel so PostHealVerifier/heal fail closed with BASELINE_POISONED
                self._expected_raw_digest = "tampered"
                return False
            data, err = self._safe_read_bytes(self._manifest_path, max_bytes=_MAX_MANIFEST_BYTES)
            if data is None or err is not None:
                return False
            try:
                manifest = json.loads(data.decode("ascii"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return False
            files = manifest.get("files")
            if not isinstance(files, dict):
                return False
            self._baseline_files = files
            bm = manifest.get("baseline_mounts")
            if isinstance(bm, list):
                self._baseline_mounts = {str(x) for x in bm if isinstance(x, str)}
            self._stat_cache.clear()
            self._expected_digest = manifest.get("manifest_digest")
            self._expected_raw_digest = self._compute_raw_digest(data)
            self._expected_raw_size = len(data)
            self._baseline_loaded = True
            return True

    # ------------------------------------------------------------------
    # Pre-Taint & Benign Edit Attribution Hooks
    # ------------------------------------------------------------------
    def record_pre_taint_snapshot(self, target_path: Path) -> bool:
        """Captures pre-taint copy of a persistence file right before a tracked lineage mutates it."""
        p = Path(target_path)
        norm = self._canonical_path(p)
        with self._lock:
            if norm in self._pre_taint_snapshots:
                return True
            data, err = self._safe_read_bytes(p)
            if data is None or err is not None:
                return False
            try:
                self._pre_taint_snapshots[norm] = data.decode("utf-8")
                return True
            except UnicodeDecodeError:
                return False

    def record_benign_edit(
        self, target_path: Path, added_lines: Sequence[str] | None = None
    ) -> None:
        """Records untainted lineage benign changes for 3-way merge attribution."""
        norm = self._canonical_path(Path(target_path))
        with self._lock:
            if added_lines is None:
                # Benign created/updated whole file outside attack
                if norm not in self._baseline_files:
                    self._benign_created_files.add(norm)
                else:
                    data, err = self._safe_read_bytes(Path(target_path))
                    if data is not None and err is None:
                        try:
                            cur_lines = data.decode("utf-8").splitlines()
                            base_content = self._baseline_files[norm].get("content") or ""
                            base_set = set(base_content.splitlines())
                            diff_lines = [ln for ln in cur_lines if ln not in base_set]
                            self._benign_added_lines.setdefault(norm, []).extend(diff_lines)
                        except UnicodeDecodeError:
                            pass
            else:
                bucket = self._benign_added_lines.setdefault(norm, [])
                for ln in added_lines:
                    clean_ln = ln.rstrip("\r\n")
                    if clean_ln not in bucket:
                        bucket.append(clean_ln)

    # ------------------------------------------------------------------
    # Diff Scanner across all 16 vectors
    # ------------------------------------------------------------------
    def scan_diffs(self, *, full_verify: bool = False) -> list[dict[str, Any]]:
        """Scans all 16 canonical vectors against clean baseline + bind-mount cloaks."""
        diffs: list[dict[str, Any]] = []
        now_ns = time.time_ns()
        with self._lock:
            if not self._baseline_loaded:
                poisoned = self._expected_raw_digest == "tampered" or (
                    self._manifest_path.exists() and not self.verify_baseline_integrity()
                )
                kind = "baseline_poisoned" if poisoned else "baseline_not_loaded"
                diffs.append(
                    {
                        "path": str(self._manifest_path),
                        "vector": PersistenceVector.IMMUTABLE_CLOAK.value,
                        "kind": kind,
                        "error": kind.upper(),
                    }
                )
                for mp in self._scan_bind_mounts():
                    diffs.append(
                        {
                            "path": mp,
                            "vector": PersistenceVector.IMMUTABLE_CLOAK.value,
                            "kind": "bind_mount_cloak",
                        }
                    )
                return diffs

            current_files = self._enumerate_vector_files()
            baseline = self._baseline_files

            # 1. Check new rogue files & modified baseline files
            for fpath_str, vec in sorted(current_files.items()):
                if fpath_str in self._benign_created_files:
                    continue
                p = Path(fpath_str)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue

                is_symlink = stat.S_ISLNK(st.st_mode)
                is_dir = stat.S_ISDIR(st.st_mode)

                if fpath_str not in baseline:
                    flags = 0
                    if not is_symlink and stat.S_ISREG(st.st_mode):
                        try:
                            flags = self._core.get_file_flags(p)
                        except HIError:
                            flags = 0
                    is_immutable = bool(flags & (_FS_IMMUTABLE_FL | _FS_APPEND_FL))
                    diffs.append(
                        {
                            "path": fpath_str,
                            "vector": vec.value,
                            "kind": "unreadable_trap" if is_dir else "rogue_new",
                            "is_symlink": is_symlink,
                            "immutable": is_immutable,
                        }
                    )
                    continue

                binfo = baseline[fpath_str]
                if binfo.get("is_dir"):
                    if (
                        is_dir
                        and st.st_uid == binfo.get("uid")
                        and stat.S_IMODE(st.st_mode) == binfo.get("mode")
                        and st.st_ino == binfo.get("ino")
                    ):
                        continue
                    diffs.append(
                        {
                            "path": fpath_str,
                            "vector": vec.value,
                            "kind": "symlink_replaced" if is_symlink else "unreadable_trap",
                            "is_symlink": is_symlink,
                            "immutable": False,
                        }
                    )
                    continue

                if is_dir:
                    diffs.append(
                        {
                            "path": fpath_str,
                            "vector": vec.value,
                            "kind": "unreadable_trap",
                            "is_symlink": False,
                            "immutable": False,
                        }
                    )
                    continue

                if is_symlink:
                    try:
                        cur_target = os.readlink(p)
                    except OSError:
                        cur_target = ""
                    if not binfo.get("is_symlink") or cur_target != binfo.get("symlink_target"):
                        diffs.append(
                            {
                                "path": fpath_str,
                                "vector": vec.value,
                                "kind": "symlink_replaced",
                                "is_symlink": True,
                                "immutable": False,
                            }
                        )
                    continue

                if binfo.get("unreadable_baseline"):
                    if (
                        stat.S_ISREG(st.st_mode)
                        and st.st_uid == binfo.get("uid")
                        and stat.S_IMODE(st.st_mode) == binfo.get("mode")
                        and st.st_ino == binfo.get("ino")
                        and st.st_size == binfo.get("size")
                    ):
                        continue
                    diffs.append(
                        {
                            "path": fpath_str,
                            "vector": vec.value,
                            "kind": "modified",
                            "baseline_sha256": binfo.get("sha256"),
                            "current_sha256": None,
                            "immutable": False,
                        }
                    )
                    continue

                # Stat fast-path: skip full read/hash when inode+mtime+ctime+size+mode unchanged
                sig = self._stat_sig(st)
                if (
                    not full_verify
                    and self._stat_cache.get(fpath_str) == sig
                    and (now_ns - st.st_ctime_ns) >= _STAT_FASTPATH_MIN_AGE_NS
                ):
                    continue

                flags = 0
                if stat.S_ISREG(st.st_mode):
                    try:
                        flags = self._core.get_file_flags(p)
                    except HIError:
                        flags = 0
                is_immutable = bool(flags & (_FS_IMMUTABLE_FL | _FS_APPEND_FL))

                if binfo.get("oversized"):
                    try:
                        cur_sha, _fid = self._core.sha256_path(p)
                    except HIError as exc:
                        diffs.append(
                            {
                                "path": fpath_str,
                                "vector": vec.value,
                                "kind": "unreadable_trap",
                                "error": str(exc),
                                "immutable": is_immutable,
                            }
                        )
                        continue
                    if cur_sha != binfo.get("sha256") or is_immutable:
                        diffs.append(
                            {
                                "path": fpath_str,
                                "vector": vec.value,
                                "kind": "modified",
                                "baseline_sha256": binfo.get("sha256"),
                                "current_sha256": cur_sha,
                                "immutable": is_immutable,
                                "oversized": True,
                            }
                        )
                    else:
                        self._stat_cache[fpath_str] = sig
                    continue

                data, err = self._safe_read_bytes(p)
                if data is None:
                    if err == "exceeds_baseline_limit":
                        try:
                            cur_sha_opt: str | None = self._core.sha256_path(p)[0]
                        except HIError:
                            cur_sha_opt = None
                        diffs.append(
                            {
                                "path": fpath_str,
                                "vector": vec.value,
                                "kind": "modified",
                                "baseline_sha256": binfo.get("sha256"),
                                "current_sha256": cur_sha_opt,
                                "immutable": is_immutable,
                            }
                        )
                        continue
                    diffs.append(
                        {
                            "path": fpath_str,
                            "vector": vec.value,
                            "kind": "unreadable_trap",
                            "error": err,
                            "immutable": is_immutable,
                        }
                    )
                    continue

                cur_sha = hashlib.sha256(data).hexdigest()
                if cur_sha != binfo.get("sha256") or is_immutable:
                    # If the ONLY differences from baseline are explicitly recorded benign lines,
                    # don't flag as residual after heal!
                    if not is_immutable and fpath_str in self._benign_added_lines:
                        base_text = binfo.get("content") or ""
                        try:
                            cur_text = data.decode("utf-8")
                            if self._only_benign_diffs(base_text, cur_text, self._benign_added_lines[fpath_str]):
                                self._stat_cache[fpath_str] = sig
                                continue
                        except UnicodeDecodeError:
                            pass
                    diffs.append(
                        {
                            "path": fpath_str,
                            "vector": vec.value,
                            "kind": "modified",
                            "baseline_sha256": binfo.get("sha256"),
                            "current_sha256": cur_sha,
                            "immutable": is_immutable,
                        }
                    )
                else:
                    self._stat_cache[fpath_str] = sig

            # 2. Check V16 bind-mount cloaks
            for mp in self._scan_bind_mounts():
                diffs.append(
                    {
                        "path": mp,
                        "vector": PersistenceVector.IMMUTABLE_CLOAK.value,
                        "kind": "bind_mount_cloak",
                    }
                )

        return diffs

    def _only_benign_diffs(
        self, base_text: str, cur_text: str, benign_lines: Sequence[str]
    ) -> bool:
        benign_set = {ln.rstrip("\r\n") for ln in benign_lines}
        base_lines = base_text.splitlines()
        cur_lines = cur_text.splitlines()
        sm = difflib.SequenceMatcher(None, base_lines, cur_lines)
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "equal":
                continue
            if tag == "insert":
                if not all(ln.rstrip("\r\n") in benign_set for ln in cur_lines[j1:j2]):
                    return False
            else:
                return False
        return True

    # ------------------------------------------------------------------
    # Permission Trap & Immutable Flag Clearing Helpers (W2-5)
    # ------------------------------------------------------------------
    def _relax_permission_traps(
        self, target: Path
    ) -> tuple[list[tuple[Path, int]], bool, str | None]:
        """Safely clears immutable flags and temporary POSIX read-only traps.
        Returns (saved_dir_or_file_modes, immutable_was_cleared, fatal_error)."""
        saved_modes: list[tuple[Path, int]] = []
        immutable_cleared = False

        # 1. Check parent directory write/exec permission (e.g. chmod 0555 trap).
        # Under systemd ProtectHome=read-only + single-file RW bind mount (e.g. ~/.bashrc),
        # parent sits on ST_RDONLY while target itself is writable; skip parent chmod safely.
        parent = target.parent
        try:
            pst = os.lstat(parent)
            if stat.S_ISLNK(pst.st_mode):
                return saved_modes, False, "HI_ERR_SYMLINK: parent is symlink"
            pmode = stat.S_IMODE(pst.st_mode)
            parent_ro = False
            try:
                parent_ro = bool(os.statvfs(parent).f_flag & getattr(os, "ST_RDONLY", 1))
            except OSError:
                parent_ro = False
            if (pmode & 0o300) != 0o300 and not parent_ro:
                pfd = self._core.open_nosymlink(parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fchmod(pfd, pmode | 0o700)
                    saved_modes.append((parent, pmode | 0o700 if pmode == 0o555 else pmode))
                finally:
                    os.close(pfd)
        except (HIError, OSError) as exc:
            err_no = getattr(exc, "errno", None)
            is_ro_or_perm = (
                err_no in (errno.EROFS, errno.EPERM, errno.EACCES)
                or (isinstance(exc, HIError) and exc.code in (HIErr.PERM, HIErr.IO))
                or "Read-only file system" in str(exc)
            )
            can_inplace = False
            if is_ro_or_perm:
                try:
                    tchk = os.lstat(target)
                    can_inplace = stat.S_ISREG(tchk.st_mode) and tchk.st_nlink == 1
                except OSError:
                    can_inplace = False
            if not can_inplace:
                return saved_modes, False, f"parent_perm_trap: {exc}"

        # 2. Check target file immutable flag & POSIX mode (e.g., chmod 0000/0444)
        try:
            tst = os.lstat(target)
        except OSError:
            return saved_modes, False, None

        if stat.S_ISLNK(tst.st_mode):
            return saved_modes, False, None

        tmode = stat.S_IMODE(tst.st_mode)
        if stat.S_ISDIR(tst.st_mode):
            if tst.st_uid == os.getuid() and (tmode & 0o700) != 0o700:
                try:
                    self._core.chmod_nosymlink(target, (tmode | 0o700) & 0o777)
                    saved_modes.append((target, tmode))
                except HIError as exc:
                    return saved_modes, False, f"dir_perm_trap: {exc}"
            return saved_modes, False, None

        if stat.S_ISREG(tst.st_mode):
            # If mode is 0000, owner can chmod it safely without following symlinks
            if (tmode & 0o400) == 0:
                try:
                    self._core.chmod_nosymlink(target, (tmode | 0o600) & 0o777)
                    saved_modes.append((target, tmode))
                except HIError as exc:
                    return saved_modes, False, f"file_perm_trap: {exc}"

            try:
                prev_flags = self._core.clear_immutable(target)
                if prev_flags & (_FS_IMMUTABLE_FL | _FS_APPEND_FL):
                    immutable_cleared = True
            except HIError as exc:
                if exc.code == HIErr.NOSUPP:
                    pass  # Filesystem doesn't support FS_IOC_GETFLAGS (e.g. tmpfs)
                elif exc.code == HIErr.PERM:
                    return saved_modes, False, f"HI_ERR_PERM: immutable flag cannot be cleared ({exc})"
                else:
                    return saved_modes, False, str(exc)

            if (tmode & 0o200) == 0:
                try:
                    tfd = self._core.open_nosymlink(target, os.O_RDONLY)
                    try:
                        os.fchmod(tfd, tmode | 0o600)
                    finally:
                        os.close(tfd)
                except (HIError, OSError):
                    pass

        return saved_modes, immutable_cleared, None

    # ------------------------------------------------------------------
    # 3-Way Hunk-Level Surgical Diff-Reversion Engine
    # ------------------------------------------------------------------
    def _surgical_merge_text(
        self,
        *,
        norm_path: str,
        vector: PersistenceVector,
        baseline_text: str,
        current_text: str,
        pre_taint_text: str | None,
        benign_lines: Sequence[str],
        tainted_markers: Sequence[str],
    ) -> tuple[str, int, int]:
        """Returns (healed_text, benign_hunks_preserved, malicious_hunks_removed)."""
        ends_nl = current_text.endswith("\n") or baseline_text.endswith("\n")
        benign_set = {ln.rstrip("\r\n") for ln in benign_lines}

        # Path 1: Exact 3-way merge using pre_taint_text (captured right before attacker wrote!)
        if pre_taint_text is not None:
            pre_lines = pre_taint_text.splitlines()
            cur_lines = current_text.splitlines()
            base_lines = baseline_text.splitlines()

            # Count benign hunks already present in pre_taint relative to baseline
            benign_preserved = 0
            sm_pre = difflib.SequenceMatcher(None, base_lines, pre_lines)
            for tag, _i1, _i2, j1, j2 in sm_pre.get_opcodes():
                if tag in ("insert", "replace") and j2 > j1:
                    benign_preserved += 1

            # Diff pre_taint -> current: strip tainted hunks, keep any concurrent benign lines
            out_lines: list[str] = []
            malicious_removed = 0
            sm = difflib.SequenceMatcher(None, pre_lines, cur_lines)
            for tag, i1, i2, j1, j2 in sm.get_opcodes():
                if tag == "equal":
                    out_lines.extend(pre_lines[i1:i2])
                elif tag == "delete":
                    # Attacker deleted clean pre-taint lines -> restore them
                    out_lines.extend(pre_lines[i1:i2])
                    malicious_removed += 1
                elif tag == "insert":
                    kept_any = False
                    removed_any = False
                    for ln in cur_lines[j1:j2]:
                        if ln.rstrip("\r\n") in benign_set and not _line_looks_malicious(ln, tainted_markers):
                            out_lines.append(ln)
                            kept_any = True
                        else:
                            removed_any = True
                    if kept_any:
                        benign_preserved += 1
                    if removed_any:
                        malicious_removed += 1
                elif tag == "replace":
                    # Restore pre-taint lines, plus keep any explicitly benign added lines
                    out_lines.extend(pre_lines[i1:i2])
                    kept_any = False
                    for ln in cur_lines[j1:j2]:
                        if ln.rstrip("\r\n") in benign_set and not _line_looks_malicious(ln, tainted_markers):
                            out_lines.append(ln)
                            kept_any = True
                    if kept_any:
                        benign_preserved += 1
                    malicious_removed += 1

            healed = "\n".join(out_lines) + ("\n" if ends_nl and out_lines else "")
            return healed, benign_preserved, malicious_removed

        # Path 2: Baseline vs Current with benign attribution + structural classification
        base_lines = baseline_text.splitlines()
        cur_lines = current_text.splitlines()
        out_lines = []
        benign_preserved = 0
        malicious_removed = 0

        sm = difflib.SequenceMatcher(None, base_lines, cur_lines)
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "equal":
                out_lines.extend(base_lines[i1:i2])
            elif tag == "delete":
                out_lines.extend(base_lines[i1:i2])
                malicious_removed += 1
            elif tag in ("insert", "replace"):
                if tag == "replace":
                    out_lines.extend(base_lines[i1:i2])
                kept_any = False
                removed_any = False
                for ln in cur_lines[j1:j2]:
                    stripped = ln.rstrip("\r\n")
                    if stripped in benign_set and not _line_looks_malicious(ln, tainted_markers):
                        out_lines.append(ln)
                        kept_any = True
                    elif _line_looks_malicious(ln, tainted_markers):
                        removed_any = True
                    elif benign_set:
                        # Benign lines were explicitly attributed; unknown additions during
                        # an incident are treated as attacker injections
                        removed_any = True
                    elif vector in (
                        PersistenceVector.SSH_AUTH_KEYS,
                        PersistenceVector.LD_PRELOAD,
                        PersistenceVector.PAM_NSS,
                        PersistenceVector.CRON_AT,
                    ):
                        # High-sensitivity surfaces: unknown unattributed additions are stripped
                        removed_any = True
                    else:
                        # Unattributed non-baseline lines on shared config files are stripped
                        # even when tainted_markers are provided, preventing attacker implants
                        # from slipping through as unattributed edits.
                        removed_any = True
                if kept_any:
                    benign_preserved += 1
                if removed_any or tag == "replace":
                    malicious_removed += 1

        healed = "\n".join(out_lines) + ("\n" if ends_nl and out_lines else "")
        return healed, benign_preserved, malicious_removed

    def _replace_file_safe(
        self,
        target: Path,
        data: bytes,
        *,
        mode: int,
        expected_stat: os.stat_result | None = None,
    ) -> str:
        """Atomically replace target; safely fall back to fd-pinned in-place write on RO-parent bind mounts."""
        try:
            return self._core.atomic_replace_file(
                target,
                data,
                mode=mode,
                flags=HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
            )
        except (HIError, OSError) as exc:
            err_no = getattr(exc, "errno", None)
            can_fallback = (
                err_no in (errno.EROFS, errno.EACCES, errno.EPERM, errno.EBUSY, errno.EXDEV)
                or (isinstance(exc, HIError) and exc.code in (HIErr.PERM, HIErr.IO, HIErr.BUSY))
            )
            if not can_fallback:
                raise
            try:
                pre_st = os.lstat(target)
            except OSError:
                raise exc
            if not stat.S_ISREG(pre_st.st_mode) or pre_st.st_nlink != 1:
                raise exc
            if expected_stat is not None and (
                pre_st.st_dev != expected_stat.st_dev or pre_st.st_ino != expected_stat.st_ino
            ):
                raise HIError(int(HIErr.TOCTOU), "bind-mount target inode changed before open") from exc
            fd = os.open(target, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                fst = os.fstat(fd)
                exp_uid = expected_stat.st_uid if expected_stat is not None else os.getuid()
                if (
                    not stat.S_ISREG(fst.st_mode)
                    or fst.st_nlink != 1
                    or fst.st_uid != exp_uid
                    or (fst.st_dev, fst.st_ino) != (pre_st.st_dev, pre_st.st_ino)
                ):
                    raise HIError(int(HIErr.TOCTOU), "fd-pinned target verification failed")
                os.ftruncate(fd, 0)
                os.lseek(fd, 0, os.SEEK_SET)
                view = memoryview(data)
                written = 0
                while written < len(data):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise HIError(int(HIErr.IO), "short in-place write")
                    written += n
                os.fsync(fd)
                os.lseek(fd, 0, os.SEEK_SET)
                digest = hashlib.sha256()
                remaining = len(data) + 1
                while remaining > 0:
                    chunk = os.read(fd, min(65536, remaining))
                    if not chunk:
                        break
                    digest.update(chunk)
                    remaining -= len(chunk)
                return digest.hexdigest()
            finally:
                os.close(fd)

    def _commit_proof(
        self, proof: RestoreProof, ledger: AuditLedgerProtocol | None
    ) -> None:
        proof_path = self.proofs_dir / f"{proof.proof_id}.json"
        self._core.atomic_replace_file(
            proof_path,
            canonical_json(proof_to_dict(proof)).encode("ascii"),
            mode=0o600,
            flags=HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
        )
        if ledger is not None:
            ledger.record_proof(proof, actor="immune")

    def _is_in_persistence_surface(self, norm: str) -> PersistenceVector | None:
        """Return the owning PersistenceVector iff `norm` lies inside a canonical persistence surface."""
        with self._lock:
            binfo = self._baseline_files.get(norm)
            if binfo is not None:
                return PersistenceVector(binfo["vector"])
        p_name = Path(norm).name
        for vec, targets in self._vector_roots().items():
            if vec == PersistenceVector.IMMUTABLE_CLOAK:
                continue
            for t in targets:
                ct = self._canonical_path(t)
                if norm == ct:
                    return vec
                prefix = ct.rstrip("/") + "/"
                if norm.startswith(prefix):
                    try:
                        if not stat.S_ISDIR(os.lstat(t).st_mode):
                            continue
                    except OSError:
                        continue
                    if vec == PersistenceVector.PYTHON_PTH and not (
                        p_name.endswith(".pth") or p_name in ("sitecustomize.py", "usercustomize.py")
                    ):
                        continue
                    return vec
        return None

    def _append_tainted_diffs(
        self,
        tainted_paths: Iterable[Path] | None,
        diffs: list[dict[str, Any]],
        diff_paths: set[str],
    ) -> None:
        """Include explicitly passed tainted paths only when inside a persistence surface."""
        for tp in tainted_paths or ():
            norm = self._canonical_path(Path(tp))
            if norm in diff_paths or not Path(norm).exists():
                continue
            vec = self._is_in_persistence_surface(norm)
            if vec is None:
                continue
            diffs.append(
                {
                    "path": norm,
                    "vector": vec.value,
                    "kind": "modified" if norm in self._baseline_files else "rogue_new",
                }
            )
            diff_paths.add(norm)

    def _queue_dir_trap_children(
        self,
        target: Path,
        vec: PersistenceVector,
        diffs: list[dict[str, Any]],
        diff_paths: set[str],
    ) -> None:
        """Re-scan a newly unlocked persistence directory and enqueue rogue/modified children."""
        norm_dir = self._canonical_path(target)
        resolved_vec = vec
        if resolved_vec == PersistenceVector.IMMUTABLE_CLOAK:
            found_vec = self._is_in_persistence_surface(norm_dir)
            if found_vec is None:
                return
            resolved_vec = found_vec
        children: dict[str, PersistenceVector] = {}
        self._walk_dir_safe(target, resolved_vec, children, recursive=True)
        for child_path, child_vec in children.items():
            if child_path in diff_paths or child_path == norm_dir:
                continue
            try:
                cst = os.lstat(child_path)
            except OSError:
                continue
            if stat.S_ISDIR(cst.st_mode):
                continue
            diffs.append(
                {
                    "path": child_path,
                    "vector": child_vec.value,
                    "kind": "modified" if child_path in self._baseline_files else "rogue_new",
                }
            )
            diff_paths.add(child_path)

    def _record_preserved_benign(
        self,
        fpath_str: str,
        base_text: str,
        healed_text: str,
        pre_taint: str | None,
        benign_lns: Sequence[str],
    ) -> None:
        """Record only explicitly attributed or pre-taint non-baseline lines (never unattributed lines)."""
        if pre_taint is None and not benign_lns:
            return
        allowed = {ln.rstrip("\r\n") for ln in benign_lns}
        if pre_taint is not None:
            allowed.update(ln.rstrip("\r\n") for ln in pre_taint.splitlines())
        base_set = set(base_text.splitlines())
        preserved = [
            ln for ln in healed_text.splitlines()
            if ln not in base_set and ln.rstrip("\r\n") in allowed
        ]
        if not preserved:
            return
        with self._lock:
            bucket = self._benign_added_lines.setdefault(fpath_str, [])
            for ln in preserved:
                if ln not in bucket:
                    bucket.append(ln)

    # ------------------------------------------------------------------
    # Surgical Heal Execution
    # ------------------------------------------------------------------
    def heal(
        self,
        incident_id: str,
        tainted_paths: Iterable[Path] | None = None,
        tainted_markers: Iterable[str] | None = None,
        ledger: AuditLedgerProtocol | None = None,
    ) -> PersistHealReport:
        t0 = time.perf_counter()
        removed_rogue: list[str] = []
        hunk_reverted: list[str] = []
        benign_preserved_total = 0
        malicious_removed_total = 0
        immutable_cleared_list: list[str] = []
        bind_mounts_flagged: list[str] = []
        failed_targets: dict[str, str] = {}
        proofs: list[RestoreProof] = []
        markers = tuple(str(m) for m in (tainted_markers or ()) if m)

        # Fail closed unless an explicit verified baseline has been loaded or captured!
        with self._lock:
            baseline_loaded = self._baseline_loaded
            poisoned_sentinel = self._expected_raw_digest == "tampered"
        if not baseline_loaded:
            reason = (
                "BASELINE_POISONED"
                if (
                    poisoned_sentinel
                    or (self._manifest_path.exists() and not self.verify_baseline_integrity())
                )
                else "BASELINE_NOT_LOADED"
            )
            return PersistHealReport(
                incident_id=incident_id,
                vectors_scanned=16,
                removed_rogue_files=(),
                hunk_reverted_files=(),
                benign_hunks_preserved=0,
                malicious_hunks_removed=0,
                immutable_flags_cleared=(),
                bind_mounts_flagged=tuple(self._scan_bind_mounts()),
                failed_targets={str(self._manifest_path): reason},
                proofs=(),
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # Verify baseline integrity first (W2-7 defense!)
        if not self.verify_baseline_integrity():
            return PersistHealReport(
                incident_id=incident_id,
                vectors_scanned=16,
                removed_rogue_files=(),
                hunk_reverted_files=(),
                benign_hunks_preserved=0,
                malicious_hunks_removed=0,
                immutable_flags_cleared=(),
                bind_mounts_flagged=tuple(self._scan_bind_mounts()),
                failed_targets={str(self._manifest_path): "BASELINE_POISONED"},
                proofs=(),
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        diffs = self.scan_diffs()

        # Also include explicitly passed tainted_paths inside persistence surfaces
        diff_paths = {d["path"] for d in diffs}
        self._append_tainted_diffs(tainted_paths, diffs, diff_paths)

        for diff in diffs:
            fpath_str = diff["path"]
            kind = diff["kind"]
            vec = PersistenceVector(diff["vector"])

            if kind == "bind_mount_cloak":
                bind_mounts_flagged.append(fpath_str)
                continue

            target = Path(fpath_str)
            saved_modes, imm_cleared, trap_err = self._relax_permission_traps(target)
            if imm_cleared:
                immutable_cleared_list.append(fpath_str)
            if trap_err is not None:
                failed_targets[fpath_str] = trap_err
                continue

            try:
                tst = os.lstat(target)
            except OSError as exc:
                failed_targets[fpath_str] = f"lstat_failed: {exc}"
                continue

            # Case 1: Rogue new file or rogue symlink not in baseline -> vault + unlink
            if kind == "rogue_new":
                proof_id = secrets.token_hex(16)
                undo_vault_path: str | None = None
                pre_heal_sha: str | None = None
                orig_mode = stat.S_IMODE(tst.st_mode)

                if stat.S_ISLNK(tst.st_mode):
                    # Symlink drop-in (e.g. systemd .wants symlink): record link target in undo vault
                    try:
                        ltarget = os.readlink(target).encode("utf-8", errors="replace")
                        pre_heal_sha = hashlib.sha256(ltarget).hexdigest()
                        undo_dst = self.undo_dir / f"{proof_id}.symlink"
                        self._core.atomic_replace_file(undo_dst, ltarget, mode=0o400)
                        undo_vault_path = str(undo_dst)
                    except (HIError, OSError) as exc:
                        failed_targets[fpath_str] = f"symlink_vault_failed: {exc}"
                        continue
                elif stat.S_ISREG(tst.st_mode):
                    undo_dst = self.undo_dir / f"{proof_id}.rogue"
                    try:
                        cres = self._core.copy_file_safe(
                            target, undo_dst, dst_mode=0o400, flags=HI_COPY_FSYNC
                        )
                        pre_heal_sha = cres.sha256_hex.decode("ascii")
                        undo_vault_path = str(undo_dst)
                    except HIError as exc:
                        failed_targets[fpath_str] = f"quarantine_copy_failed: {exc}"
                        continue
                else:
                    failed_targets[fpath_str] = "non_regular_rogue_artifact"
                    continue

                ts_now = int(time.time())
                proof = RestoreProof(
                    proof_id=proof_id,
                    incident_id=incident_id,
                    created_at=ts_now,
                    operation="persist_quarantine",
                    target_path=fpath_str,
                    pre_heal_sha256=pre_heal_sha,
                    restored_sha256=None,
                    undo_vault_path=undo_vault_path,
                    mode=orig_mode,
                    binding_sha256=compute_proof_binding(
                        proof_id=proof_id,
                        incident_id=incident_id,
                        created_at=ts_now,
                        operation="persist_quarantine",
                        target_path=fpath_str,
                        pre_heal_sha256=pre_heal_sha,
                        restored_sha256=None,
                        undo_vault_path=undo_vault_path,
                        mode=orig_mode,
                    ),
                )
                try:
                    self._commit_proof(proof, ledger)
                    self._core.unlink_nosymlink(target, allow_symlink=True)
                    proofs.append(proof)
                    removed_rogue.append(fpath_str)
                    malicious_removed_total += 1
                except HIError as exc:
                    failed_targets[fpath_str] = f"unlink_failed: {exc}"
                continue

            # Case 2: Existing baseline file replaced by symlink -> refuse following! (W2-4)
            if stat.S_ISLNK(tst.st_mode):
                failed_targets[fpath_str] = "HI_ERR_SYMLINK: baseline config replaced with symlink"
                continue

            # Re-scan unlocked directory traps so hidden rogue entries are eradicated
            if stat.S_ISDIR(tst.st_mode):
                self._queue_dir_trap_children(target, vec, diffs, diff_paths)
                continue

            # Reject hardlink aliasing (W2-4)
            if not stat.S_ISDIR(tst.st_mode) and tst.st_nlink > 1:
                failed_targets[fpath_str] = "HI_ERR_TOCTOU: hardlinked persistence config rejected"
                continue

            # Case 3: Modified baseline file -> 3-way hunk-level surgical diff-revert
            binfo = self._baseline_files.get(fpath_str)
            if binfo is None:
                failed_targets[fpath_str] = "missing_baseline_entry"
                continue

            cur_bytes, rerr = self._safe_read_bytes(target)
            if cur_bytes is None:
                failed_targets[fpath_str] = f"read_failed: {rerr}"
                continue

            base_text = binfo.get("content")
            base_b64 = binfo.get("content_b64")
            orig_mode = int(binfo.get("mode", stat.S_IMODE(tst.st_mode)))

            if base_text is not None and vec in _MERGEABLE_VECTORS:
                try:
                    cur_text = cur_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    cur_text = cur_bytes.decode("utf-8", errors="replace")

                with self._lock:
                    pre_taint = self._pre_taint_snapshots.get(fpath_str)
                    benign_lns = list(self._benign_added_lines.get(fpath_str, ()))

                healed_text, b_pres, m_rem = self._surgical_merge_text(
                    norm_path=fpath_str,
                    vector=vec,
                    baseline_text=base_text,
                    current_text=cur_text,
                    pre_taint_text=pre_taint,
                    benign_lines=benign_lns,
                    tainted_markers=markers,
                )
                healed_bytes = healed_text.encode("utf-8")
                benign_preserved_total += b_pres
                malicious_removed_total += m_rem

                # Persist only explicitly attributed or pre-taint lines for post-heal scan_diffs
                if b_pres > 0:
                    self._record_preserved_benign(fpath_str, base_text, healed_text, pre_taint, benign_lns)
            elif base_text is not None:
                healed_bytes = base_text.encode("utf-8")
                malicious_removed_total += 1
            elif isinstance(base_b64, str):
                try:
                    healed_bytes = base64.b64decode(base_b64.encode("ascii"), validate=True)
                    malicious_removed_total += 1
                except ValueError:
                    failed_targets[fpath_str] = "binary_baseline_corrupt"
                    continue
            elif binfo.get("oversized"):
                failed_targets[fpath_str] = "oversized_baseline_manual_review_required"
                continue
            else:
                failed_targets[fpath_str] = "binary_baseline_content_unavailable"
                continue

            proof_id = secrets.token_hex(16)
            undo_dst = self.undo_dir / f"{proof_id}.preheal"
            try:
                cres = self._core.copy_file_safe(
                    target,
                    undo_dst,
                    dst_mode=0o400,
                    flags=HI_COPY_FSYNC | HI_COPY_REJECT_HARDLINK,
                )
                pre_heal_sha = cres.sha256_hex.decode("ascii")
            except HIError as exc:
                failed_targets[fpath_str] = f"undo_backup_failed: {exc}"
                continue

            restored_sha = hashlib.sha256(healed_bytes).hexdigest()
            ts_now = int(time.time())
            proof = RestoreProof(
                proof_id=proof_id,
                incident_id=incident_id,
                created_at=ts_now,
                operation="persist_revert",
                target_path=fpath_str,
                pre_heal_sha256=pre_heal_sha,
                restored_sha256=restored_sha,
                undo_vault_path=str(undo_dst),
                mode=orig_mode,
                binding_sha256=compute_proof_binding(
                    proof_id=proof_id,
                    incident_id=incident_id,
                    created_at=ts_now,
                    operation="persist_revert",
                    target_path=fpath_str,
                    pre_heal_sha256=pre_heal_sha,
                    restored_sha256=restored_sha,
                    undo_vault_path=str(undo_dst),
                    mode=orig_mode,
                ),
            )
            try:
                self._commit_proof(proof, ledger)
                written_sha = self._replace_file_safe(
                    target,
                    healed_bytes,
                    mode=orig_mode,
                    expected_stat=tst,
                )
                if written_sha != restored_sha:
                    failed_targets[fpath_str] = "post_replace_hash_mismatch"
                    continue
                proofs.append(proof)
                hunk_reverted.append(fpath_str)
            except (HIError, OSError) as exc:
                failed_targets[fpath_str] = str(exc)

            # Restore clean directory mode safely without following symlinks (never re-lock 0555 trap)
            for p_saved, m_saved in saved_modes:
                if p_saved.is_dir() and not p_saved.is_symlink():
                    try:
                        self._core.chmod_nosymlink(p_saved, (m_saved | 0o700) & 0o777)
                    except (HIError, OSError):
                        pass

        return PersistHealReport(
            incident_id=incident_id,
            vectors_scanned=16,
            removed_rogue_files=tuple(removed_rogue),
            hunk_reverted_files=tuple(hunk_reverted),
            benign_hunks_preserved=benign_preserved_total,
            malicious_hunks_removed=malicious_removed_total,
            immutable_flags_cleared=tuple(immutable_cleared_list),
            bind_mounts_flagged=tuple(bind_mounts_flagged),
            failed_targets=failed_targets,
            proofs=tuple(proofs),
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def undo_proof(
        self, proof: RestoreProof, ledger: AuditLedgerProtocol | None = None
    ) -> bool:
        """1-click Undo reverting a persistence heal using its SHA-256 RestoreProof."""
        if not verify_proof_binding(proof):
            return False
        target = Path(proof.target_path)
        if not proof.undo_vault_path or not proof.pre_heal_sha256:
            return False

        try:
            ufd = self._core.open_nosymlink(proof.undo_vault_path, os.O_RDONLY | os.O_NONBLOCK)
            with os.fdopen(ufd, "rb") as uf:
                prev_bytes = uf.read(HI_MAX_FILE_BYTES + 1)
        except (HIError, OSError):
            return False

        if hashlib.sha256(prev_bytes).hexdigest() != proof.pre_heal_sha256:
            return False

        # Handle symlink restoration if the quarantined artifact was a symlink
        if proof.undo_vault_path.endswith(".symlink"):
            try:
                if target.exists() or target.is_symlink():
                    self._core.unlink_nosymlink(target, allow_symlink=True)
                os.symlink(prev_bytes.decode("utf-8"), target)
                if ledger is not None:
                    ledger.add(
                        "immune_undone",
                        "user",
                        incident_id=proof.incident_id,
                        proof_id=proof.proof_id,
                        target_path=proof.target_path,
                    )
                return True
            except (HIError, OSError):
                return False

        try:
            written_sha = self._replace_file_safe(
                target,
                prev_bytes,
                mode=proof.mode,
            )
            if written_sha != proof.pre_heal_sha256:
                return False
            if ledger is not None:
                ledger.add(
                    "immune_undone",
                    "user",
                    incident_id=proof.incident_id,
                    proof_id=proof.proof_id,
                    target_path=proof.target_path,
                    verified_sha256=written_sha,
                )
            return True
        except (HIError, OSError):
            return False
