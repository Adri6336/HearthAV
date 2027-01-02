# SPDX-License-Identifier: GPL-2.0-only
"""Local file and endpoint monitoring with heuristic alerts.

The monitor can observe selected dormant documents, protected decoys,
local listener connections and some activity involving monitoring data.
Available sources depend on the host, permissions and service policy.

Signals can share causes. A backup or search may touch several monitored
files. The thresholds prioritize review, with immediate alerts for some
events. Neither scores nor timing establish compromise, actor identity or
a false alarm rate. Keep raw contents and private watch paths out of
alerts, status output and redacted audit exports.
"""
from collections import OrderedDict, deque
from contextlib import ExitStack, contextmanager, suppress

ATTRIBUTED_PID_TTL_S = 30.0


def _read_proc_start_ticks(pid: int) -> int:
    """Read kernel starttime (field 22 of /proc/<pid>/stat) safely via bounded O_NOFOLLOW."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return 0
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(f"/proc/{pid}/stat", flags)
    except OSError:
        return 0
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return 0
        raw = os.read(fd, 1024).decode("ascii", errors="ignore")
    except OSError:
        return 0
    finally:
        os.close(fd)
    rparen = raw.rfind(")")
    if rparen < 0:
        return 0
    fields = raw[rparen + 2:].split()
    if len(fields) <= 19:
        return 0
    return int(fields[19]) if fields[19].isdigit() else 0
import ctypes
import errno
import fcntl
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import secrets
import socket
import stat
import struct
import tempfile
import time

import self_identity
from trap_alerts import (
    ACTIVE_TRAP, CANARY_MUTATION, COLD_SWEEP, CREDENTIAL_READ, EVENT_LOSS,
    HOME_SCAN_NOTICE, MAJOR_ALERT, MAJOR_GUIDANCE, MAJOR_NOTICE, META_RECON,
    SIGNALS, WATCH_GAP,
)
import deception_attribution
import deception_decoys
import deception_evidence
from deception_evidence import (
    BACKGROUND_COLD_RATE_PER_HR, DECAY_TAU_SECONDS, EvidenceEngine,
    FAST_WINDOW_SECONDS, MAJOR_COOLDOWN_SECONDS, PILLAR_ACTIVE_TRAP,
    PILLAR_CANARY_MUTATION, PILLAR_COLD_REAL, PILLAR_CREDENTIAL,
    PILLAR_META_RECON, PRIOR_INTRUSION, SCORE_LABELS, THRESHOLDS, VOVK_EPSILON,
    bayesian_posterior, fisher_combined_p, hypergeometric_tail_p,
    poisson_upper_tail_p, react_cadence_llr,
)
from deception_decoys import (
    DECOY_PREDICATE_SOCK, DecoyPredicateServer, INODE_INDEX_FILE,
    INODE_INDEX_KEY_FILE, KEY_FILE, MAX_PREDICATE_BATCH, MAX_STATE_BYTES,
    MonitorActive, STATE_FILE, _cleanup, _create_exclusive, _cred_config_content,
    _current_record, _decoy_parent, _derive, _derive_hex, _ensure_host_key,
    _ensure_inode_index_key, _filesystem_id, _load_manifest, _maintenance,
    _managed_file, _new_file, _pdf_decoy_content, _provision, _record_matches,
    _remove_untouched, _retire_credential, _safe_read_private,
    _safe_write_private, _sample_organic_doc_name, _save_inode_index,
    _save_manifest, _ssh_decoy_content, _stored_key, _untouched, cleanup,
    inventory_busy, provision, query_decoy_predicate, retire_credential,
)
from deception_attribution import (
    ATTRIBUTION_SECONDS, BENIGN_READER_NAMES, INTERACTIVE_GUI_NAMES,
    TIMESHIFT_CACHE_TTL_SECONDS, _AttributionExpired, _HEARTH_EXE_DIR,
    _HEARTH_READER_NAMES, _HERE, _INTERPRETER_BASES,
    _INTERPRETER_WRAPPER_SCRIPTS, _KNOWN_WRAPPER_EXES, _TIMESHIFT_CACHE,
    _TRUSTED_EXE_PREFIXES, _attribute_loopback_peer, _attribute_open_path,
    _check_attribution_time, _gui_session_active, _has_root_bwrap_ancestor,
    _in_flatpak_cgroup, _is_genuine_flatpak_app_root, _is_hearthav_process,
    _is_interpreter_base, _is_verified_appimage_mount, _is_verified_flatpak,
    _mountinfo_entries, _mountinfo_entries_full, _seat_recently_active,
    _stat_proc_exe, _verify_interpreter_wrapper, _verify_proc_exe_matches_comm,
)

# Linux inotify constants (x86_64/arm64/riscv64/ppc64le UAPI)
IN_ACCESS = 0x00000001
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_OPEN = 0x00000020
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_DONT_FOLLOW = 0x02000000
IN_ISDIR = 0x40000000

MUTATION_MASK = IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF
READ_MASK = IN_OPEN | IN_ACCESS
CRED_WATCH_MASK = READ_MASK | MUTATION_MASK | IN_ATTRIB | IN_DONT_FOLLOW
RANSOM_WATCH_MASK = MUTATION_MASK | IN_ATTRIB | IN_DONT_FOLLOW
COLD_WATCH_MASK = READ_MASK | MUTATION_MASK | IN_DONT_FOLLOW
META_WATCH_MASK = READ_MASK | MUTATION_MASK | IN_ATTRIB | IN_DONT_FOLLOW
_VERIFIED_HEARTHD_EXES = frozenset({"/usr/lib/hearthav-core/hearthd", "/usr/libexec/hearthd"})


def _is_verified_root_hearthd(pid: int | None) -> bool:
    """Return True iff pid resolves to a root-owned non-writable hearthd binary."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return False
    proc_dir = Path(f"/proc/{pid}")
    try:
        if proc_dir.lstat().st_uid != 0:
            return False
        exe = os.readlink(proc_dir / "exe")
        if exe not in _VERIFIED_HEARTHD_EXES:
            return False
        est = os.lstat(exe)
        if not stat.S_ISREG(est.st_mode) or est.st_uid != 0 or (est.st_mode & 0o022):
            return False
        return os.path.samestat(os.stat(proc_dir / "exe"), est)
    except OSError:
        return False

_INOTIFY_HDR = struct.Struct("iIII")
_libc = ctypes.CDLL(None, use_errno=True)
_libc.inotify_init1.argtypes = (ctypes.c_int,)
_libc.inotify_init1.restype = ctypes.c_int
_libc.inotify_add_watch.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)
_libc.inotify_add_watch.restype = ctypes.c_int
_libc.inotify_rm_watch.argtypes = (ctypes.c_int, ctypes.c_int)
_libc.inotify_rm_watch.restype = ctypes.c_int


# One batch per readiness check. Unread records stay queued for select().
INOTIFY_BATCH_BYTES = 32 * _INOTIFY_HDR.size
ACCEPTS_PER_LISTENER = 8
COLD_AGE_SECONDS = 30 * 86400
MAX_COLD_REAL = 48
MAX_CANDIDATES = 4096
MAX_DISARMED_COLD = 4096
RECON_CYCLE_SECONDS = 10.0
RECON_ECONOMY_CYCLE_SECONDS = 30.0
RECON_BATCH_SIZE = 24
RECON_ECONOMY_BATCH_SIZE = 12
RECON_TIME_BUDGET_SECONDS = 0.012

# Legitimate system monitors excluded from /proc scraping false alarms (still checked on AV targets)
_SYSTEM_MONITOR_NAMES = frozenset({
    "htop", "btop", "top", "ps", "pgrep", "pkill", "lsof", "gnome-system-mo",
    "systemd-cgtop", "ksysguard", "plasma-systemmo", "missioncenter", "resources",
})
RECON_BINARIES = frozenset({
    "bpftool", "filefrag", "lsattr", "debugfs", "linpeas", "linpeas.sh", "pspy", "pspy64",
})
RECON_TARGETS = (
    "/sys/kernel/security/lsm",
    "/proc/kallsyms",
    "/etc/hearthd",
    "/var/lib/hearthd",
    "/run/hearthd",
)
CRED_DIR_MARKERS = ("/.ssh/", "/.aws/", "/.kube/", "/.gnupg/", "/.mozilla/", "/.config/gcloud/", "/.docker/")


def _timeshift_backup_active(deadline: float | None = None) -> bool:
    return deception_attribution._timeshift_backup_active(deadline, path_cls=Path)


# ---------------------------------------------------------------------------
# Continuous Low-Overhead Deception Manager (Integrated Into monitor.py)
# ---------------------------------------------------------------------------
def _socket_identity(path: Path) -> tuple[int, int, int]:
    st = path.lstat()
    if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
        raise OSError("Unexpected local socket")
    return st.st_dev, st.st_ino, st.st_ctime_ns


def _remove_socket(path: Path, identity: tuple[int, int, int] | None) -> None:
    with suppress(OSError):
        if identity is not None and _socket_identity(path) == identity:
            path.unlink()


class DeceptionManager:
    """Integrate trap watches and available listeners into the monitor loop.

    The monitor selects on these descriptors without a dedicated polling
    thread. It also performs periodic work when no trap events arrive.
    """

    def __init__(
        self,
        emit,
        *,
        home: Path | None = None,
        state_dir: Path | None = None,
        sensitivity: str = "balanced",
        active_sockets: bool = True,
    ):
        import scanner as _sc
        self.emit = emit
        self.home = Path(home) if home is not None else _sc.HOME
        self.state_dir = Path(state_dir) if state_dir is not None else _sc.STATE
        self.engine = EvidenceEngine(sensitivity=sensitivity)
        self.boot_service = (os.environ.get("HEARTHAV_BOOT") == "1"
                             and self.state_dir == self.home/".local/state/hearthav")
        self.key = _ensure_host_key(self.state_dir)
        # monitor.serve already holds the exclusive monitor lock until shutdown.
        self.manifest = _provision(self.home, self.state_dir, boot_service=self.boot_service)

        self.inotify_fd = _libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.inotify_fd < 0:
            self.inotify_fd = None

        self.wd_map: dict[int, dict] = {}
        self.watch_gap = False
        self.event_overflows = 0
        self.attribution_timeouts = 0
        self.last_attributed_pid: int | None = None
        self._attributed_proc: tuple[int, int, float] | None = None
        self.major_pending = False
        self.cold_candidates: OrderedDict[str, tuple[int, int, float]] = OrderedDict()
        self.armed_cold: dict[str, dict] = {}
        self.disarmed_cold: OrderedDict[str, None] = OrderedDict()
        self.last_cold_rearm = 0.0
        self.last_recon_check = 0.0
        self.recon_reported: dict[tuple[int, str], float] = {}
        self._recon_queue: list[tuple[int, str]] = []

        self.tcp_sock: socket.socket | None = None
        self.unix_sock: socket.socket | None = None
        self.tcp_port = 0
        self.unix_path = ""
        self._unix_identity = None
        self._tcp_unsupported = False
        self.predicate_server: DecoyPredicateServer | None = DecoyPredicateServer(
            self.state_dir,
            managed_inodes=self._managed_inode_map(),
            on_unauthorized=self._on_predicate_unauthorized,
        )

        # Finish writing endpoints and metadata before installing watches.
        # Monitor our final files without treating setup as a mutation.
        self.listeners_requested = bool(active_sockets)
        self.listener_config_current = True
        try:
            if active_sockets:
                self._start_active_listeners()
            with suppress(OSError, ValueError):
                _save_inode_index(self.state_dir, self.manifest)
            self.predicate_server.update_inodes(self._managed_inode_map())
            self.predicate_server.start()
            self._arm_manifest_watches()
            meta_expected = self._arm_meta_watches()
            if len(self.wd_map) < len(self.manifest["decoys"]) + len(self.manifest["zombies"]) + max(2, meta_expected):
                self._report_watch_gap()
        except BaseException:
            self.close()
            raise

    def _managed_inode_map(self) -> dict[tuple[int, int], int | None]:
        out: dict[tuple[int, int], int | None] = {}
        for item in self.manifest.get("decoys", []) + self.manifest.get("zombies", []):
            dev, ino = item.get("dev"), item.get("ino")
            ctime_ns = item.get("ctime_ns")
            if type(dev) is int and type(ino) is int:
                out[(dev, ino)] = ctime_ns if type(ctime_ns) is int else None
        return out

    def _on_predicate_unauthorized(self, peer_pid: int, reason: str) -> None:
        now = time.monotonic()
        decision = self.engine.record(
            PILLAR_META_RECON,
            now,
            target_id=f"pred:{reason}:{peer_pid}",
            dir_id="meta:predicate",
            interactive_human=False,
            tainted=True,
        )
        self._emit_signal(
            "deception.meta_recon",
            META_RECON,
            "Trap integrity monitor",
            decision,
            peer_pid if peer_pid > 0 else None,
        )

    def handle_predicate_request(self, req: dict, *, peer_verified: bool, peer_pid: int) -> dict:
        """Evaluate a decoy-membership predicate request and alarm on unverified peers."""
        srv = self.predicate_server
        if srv is None:
            srv = DecoyPredicateServer(
                self.state_dir,
                managed_inodes=self._managed_inode_map(),
                on_unauthorized=self._on_predicate_unauthorized,
            )
            self.predicate_server = srv
        return srv.handle_request(req, peer_verified=peer_verified, peer_pid=peer_pid)

    def _disarm_cold_path(self, key: str) -> None:
        if isinstance(self.disarmed_cold, OrderedDict):
            self.disarmed_cold[key] = None
            self.disarmed_cold.move_to_end(key)
            while len(self.disarmed_cold) > MAX_DISARMED_COLD:
                self.disarmed_cold.popitem(last=False)
        else:
            self.disarmed_cold.add(key)

    def _report_watch_gap(self) -> None:
        if not self.watch_gap:
            self.watch_gap = True
            self.emit("error", "Intrusion traps", WATCH_GAP, rule_id=SIGNALS[WATCH_GAP])

    def set_sensitivity(self, sensitivity: str) -> None:
        self.engine.set_sensitivity(sensitivity)

    def _add_watch(self, path: Path, mask: int, meta: dict) -> int | None:
        if self.inotify_fd is None:
            return None
        try:
            wd = _libc.inotify_add_watch(self.inotify_fd, os.fsencode(path), mask)
            if wd >= 0:
                self.wd_map[wd] = meta
                return wd
        except OSError:
            pass
        return None

    def _arm_manifest_watches(self) -> None:
        for item in self.manifest.get("decoys", []) + self.manifest.get("zombies", []):
            p = Path(item["path"])
            if not _current_record(item):
                continue
            pillar = item.get("pillar", PILLAR_CREDENTIAL)
            mask = RANSOM_WATCH_MASK if pillar == PILLAR_CANARY_MUTATION else CRED_WATCH_MASK
            self._add_watch(p, mask, {
                "path": p,
                "pillar": pillar,
                "role": item.get("role", "decoy"),
                "dev": item.get("dev"),
                "ino": item.get("ino"),
                "target_id": hashlib.sha256(os.fsencode(p)).hexdigest()[:16],
                "dir_id": hashlib.sha256(os.fsencode(p.parent)).hexdigest()[:16],
            })

    def _arm_meta_watches(self) -> int:
        expected = 0
        for fname in (STATE_FILE, KEY_FILE, INODE_INDEX_FILE, INODE_INDEX_KEY_FILE):
            p = self.state_dir / fname
            if p.exists():
                expected += 1
                dev = ino = None
                with suppress(OSError):
                    st = p.lstat()
                    dev, ino = st.st_dev, st.st_ino
                self._add_watch(p, META_WATCH_MASK, {
                    "path": p,
                    "pillar": PILLAR_META_RECON,
                    "role": "meta_state",
                    "dev": dev,
                    "ino": ino,
                    "target_id": f"meta:{fname}",
                    "dir_id": "meta:state",
                })
        return expected

    def _start_tcp_listener(self) -> bool:
        """Return whether binding selected a new loopback port."""
        s = None
        self._tcp_unsupported = False
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setblocking(False)
            preferred = int(self.manifest.get("tcp_port") or 0)
            try:
                s.bind(("127.0.0.1", preferred))
            except OSError as exc:
                if exc.errno in (errno.EPERM, errno.EACCES, errno.EAFNOSUPPORT):
                    raise
                s.bind(("127.0.0.1", 0))
            s.listen(8)
            self.tcp_port = s.getsockname()[1]
            self.tcp_sock = s
            if self.tcp_port != preferred:
                self.manifest["tcp_port"] = self.tcp_port
                return True
        except OSError as exc:
            if self.boot_service and (
                isinstance(exc, PermissionError)
                or exc.errno in (errno.EPERM, errno.EACCES, errno.EAFNOSUPPORT)
            ):
                self._tcp_unsupported = True
            if s is not None:
                with suppress(OSError):
                    s.close()
        return False

    def _start_active_listeners(self) -> None:
        # Attempt loopback TCP listener even under boot_service (gracefully degrading if EPERM/EAFNOSUPPORT).
        changed = self._start_tcp_listener()
        sock_path = self.manifest.get("unix_socket")
        if sock_path:
            p = Path(sock_path)
            u = identity = None
            try:
                # An existing endpoint might belong to another running process.
                if os.path.lexists(p):
                    p = p.with_name(f".session-sync-{secrets.token_hex(5)}.sock")
                with _decoy_parent(self.home, p):
                    u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    u.setblocking(False)
                    u.bind(str(p))
                identity = _socket_identity(p)
                os.chmod(p, 0o600, follow_symlinks=False)
                secured = _socket_identity(p)
                if secured[:2] != identity[:2]:
                    raise OSError("Local socket changed")
                identity = secured
                u.listen(8)
                self.unix_sock = u
                self.unix_path = str(p)
                self._unix_identity = identity
                if self.unix_path != sock_path:
                    self.manifest["unix_socket"] = self.unix_path
                    changed = True
            except (OSError, ValueError, NotImplementedError):
                if u is not None:
                    with suppress(OSError):
                        u.close()
                _remove_socket(p, identity)
        # A previous endpoint change can have succeeded for only one file.
        # Check saved digests even if this bind selected the preferred port.
        self._sync_endpoint_in_cred_decoy(changed)

    def _sync_endpoint_in_cred_decoy(self, changed: bool = True) -> None:
        port = self.manifest["tcp_port"]
        self.listener_config_current = True
        written = False
        for item in self.manifest.get("decoys", []):
            if item.get("role") == "config_cred":
                content = _cred_config_content(self.key, port, self.manifest.get("unix_socket", ""))
            elif item.get("role") == "ssh_cred":
                content = _ssh_decoy_content(self.key, f"127.0.0.1:{port}")
            else:
                continue
            digest = hashlib.sha256(content).hexdigest()
            if item.get("sha256") == digest:
                continue
            try:
                # Write only through the checked descriptor, never replace
                # the current pathname with an unconditional rename.
                with _managed_file(item, update=True) as (fd, _):
                    if os.pwrite(fd, content, 0) != len(content):
                        raise OSError("Incomplete endpoint update")
                    os.ftruncate(fd, len(content))
                    item["ctime_ns"] = os.fstat(fd).st_ctime_ns
                    item["sha256"] = digest
                    written = True
            except (OSError, ValueError):
                self.listener_config_current = False
        # Preserve the previous endpoint when no updates could be made.
        # Persist successful partial writes so they remain verifiable.
        if written or (changed and self.listener_config_current):
            try:
                _save_manifest(self.state_dir, self.key, self.manifest)
            except (OSError, ValueError):
                self.listener_config_current = False

    def select_fds(self) -> list[int]:
        """Return non-blocking kernel FDs to include in monitor.py's select() loop."""
        fds = []
        if self.inotify_fd is not None:
            fds.append(self.inotify_fd)
        if self.tcp_sock is not None:
            fds.append(self.tcp_sock.fileno())
        if self.unix_sock is not None:
            fds.append(self.unix_sock.fileno())
        if self.predicate_server is not None:
            pred_fd = self.predicate_server.fileno()
            if pred_fd is not None:
                fds.append(pred_fd)
        return fds

    def observe_candidate(self, path: Path, info: os.stat_result) -> None:
        """Passively catalog organic cold user files strictly inside Documents or Pictures."""
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            return
        if not (1024 <= info.st_size <= 64 * 1024 * 1024):
            return
        # Never arm cold traps inside active scan roots (Downloads, Desktop, .local/bin)
        # or hidden dot-directories / git repositories.
        allowed_roots = (self.home / "Documents", self.home / "Pictures")
        if not any(path.is_relative_to(r) for r in allowed_roots):
            return
        try:
            rel_parts = path.relative_to(self.home).parts
        except ValueError:
            return
        if any(part.startswith(".") for part in rel_parts):
            return
        key_str = str(path)
        if key_str in self.disarmed_cold:
            return
        # Skip managed synthetic decoys so cold pool stays 100% real user files
        if any(item.get("path") == key_str for item in self.manifest.get("decoys", [])):
            return
        now = time.time()
        age = min(now - info.st_mtime, now - info.st_atime)
        if age < COLD_AGE_SECONDS:
            return
        self.cold_candidates[key_str] = (info.st_dev, info.st_ino, info.st_mtime)
        if len(self.cold_candidates) > MAX_CANDIDATES:
            self.cold_candidates.popitem(last=False)

    def _scan_cold_dir(self, folder: Path, dfd: int, depth: int, seen: int, limit: int, queue: deque) -> int:
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            with os.scandir(dfd) as it:
                for entry in it:
                    if seen >= limit:
                        break
                    if entry.name.startswith("."):
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    seen += 1
                    p = folder / entry.name
                    if stat.S_ISDIR(st.st_mode) and depth < 2:
                        try:
                            queue.append((p, os.open(entry.name, dir_flags, dir_fd=dfd), depth + 1))
                        except OSError:
                            continue
                    elif stat.S_ISREG(st.st_mode):
                        self.observe_candidate(p, st)
        except OSError:
            pass
        finally:
            os.close(dfd)
        return seen

    def scan_cold_roots(self, roots, limit: int = 512) -> None:
        """Bounded metadata-only scan (stat only, zero file reads) to discover cold real files."""
        seen = 0
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        for root in roots:
            root_path = Path(root)
            try:
                root_fd = os.open(root_path, dir_flags)
            except OSError:
                continue
            queue = deque([(root_path, root_fd, 0)])
            while queue and seen < limit:
                folder, dfd, depth = queue.popleft()
                seen = self._scan_cold_dir(folder, dfd, depth, seen, limit, queue)
            while queue:
                _, rem_fd, _ = queue.popleft()
                os.close(rem_fd)

    def refresh_cold_pool(self, now: float, force: bool = False) -> int:
        """Secretly arm up to MAX_COLD_REAL organic cold user files using host HMAC."""
        if not force and (now - self.last_cold_rearm) < 60.0:
            return len(self.armed_cold)
        self.last_cold_rearm = now
        slots = MAX_COLD_REAL - len(self.armed_cold)
        if self.inotify_fd is None or slots <= 0:
            return len(self.armed_cold)
        if len(self.cold_candidates) < MAX_COLD_REAL:
            self.scan_cold_roots((self.home / "Documents", self.home / "Pictures"))
        if not self.cold_candidates:
            return len(self.armed_cold)

        # Rank the candidate files using the per-host key.
        scored = []
        for path_str, (dev, ino, _mtime) in list(self.cold_candidates.items()):
            if path_str in self.disarmed_cold or path_str in self.armed_cold:
                continue
            rank = hmac.new(self.key, f"cold:{dev}:{ino}".encode(), hashlib.sha256).digest()
            scored.append((rank, path_str))
        scored.sort(key=lambda pair: pair[0])

        for _rank, path_str in scored[:slots]:
            p = Path(path_str)
            dev, ino, mtime = self.cold_candidates[path_str]
            try:
                st = p.lstat()
            except OSError:
                self.cold_candidates.pop(path_str, None)
                continue
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                    or (st.st_dev, st.st_ino, st.st_mtime) != (dev, ino, mtime)
                    or time.time() - max(st.st_mtime, st.st_atime) < COLD_AGE_SECONDS):
                self.cold_candidates.pop(path_str, None)
                continue
            meta = {
                "path": p,
                "pillar": PILLAR_COLD_REAL,
                "role": "cold_real",
                "dev": dev,
                "ino": ino,
                "target_id": hashlib.sha256(os.fsencode(p)).hexdigest()[:16],
                "dir_id": hashlib.sha256(os.fsencode(p.parent)).hexdigest()[:16],
            }
            wd = self._add_watch(p, COLD_WATCH_MASK, meta)
            if wd is not None:
                meta["wd"] = wd
                self.armed_cold[path_str] = meta
        return len(self.armed_cold)

    def recent_attributed_proc(self, now: float | None = None) -> tuple[int, int] | None:
        """Return a recent individual trap observation eligible for response checks."""
        rec = getattr(self, "_attributed_proc", None)
        if not isinstance(rec, tuple) or len(rec) != 3:
            return None
        pid, start_ticks, ts = rec
        cur = time.monotonic() if now is None else float(now)
        if (
            not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1
            or cur < ts or (cur - ts) > ATTRIBUTED_PID_TTL_S
        ):
            self._attributed_proc = None
            return None
        return (pid, start_ticks)

    def _emit_signal(self, rule_id: str, reason: str, subject: str, decision: dict,
                     pid: int | None = None, *, expected_start: int | None = None) -> None:
        # A monitor callback may drain more trap events before this review's
        # major alert. Do not let a nested alert supply the outer event's PID.
        nested = getattr(self, "_emitting", False)
        previous = getattr(self, "last_attributed_pid", None), getattr(self, "_attributed_proc", None)
        prior_major = getattr(self, "major_pending", False)
        # Session scores span different people, programs and times. A last
        # opener or a process discovered during a review is a diagnostic hint.
        # Only the Unix listener supplies a kernel peer identity and start
        # tick. A file notification never identifies a writer.
        eligible = rule_id == "deception.active_trap" and type(expected_start) is int and expected_start > 0
        ticks = _read_proc_start_ticks(pid) if eligible and type(pid) is int and pid > 1 else 0
        if (rule_id == "deception.canary_mutation"
                or (expected_start is not None and (not ticks or ticks != expected_start))):
            pid = None
        self.last_attributed_pid = pid
        self._attributed_proc = (pid, ticks, time.monotonic()) if pid and ticks else None
        self._emitting = True
        self.major_pending = bool(decision.get("emit_major"))
        try:
            suffix = f" (PID {pid})" if pid else ""
            self.emit("review", subject, reason + suffix, rule_id=rule_id)
            if decision.get("emit_major"):
                self.emit("match", "HearthAV Deception", MAJOR_ALERT, rule_id="deception.major")
        finally:
            self._emitting = nested
            self.major_pending = prior_major
            if nested:
                self.last_attributed_pid, self._attributed_proc = previous

    def _handle_inotify_event(self, wd: int, mask: int, now: float, deadline: float | None = None) -> None:
        meta = self.wd_map.get(wd)
        if not meta:
            return
        if mask & IN_IGNORED:
            self.wd_map.pop(wd, None)
            if meta["pillar"] == PILLAR_COLD_REAL:
                self.armed_cold.pop(str(meta["path"]), None)
                self.cold_candidates.pop(str(meta["path"]), None)
            else:
                self._report_watch_gap()
            return
        pillar = meta["pillar"]
        path: Path = meta["path"]

        is_mutation = bool(mask & MUTATION_MASK)
        is_read = bool(mask & READ_MASK)

        # Layer 1 Operation Gating: Ransomware canaries NEVER alert on read-only!
        if pillar == PILLAR_CANARY_MUTATION and not is_mutation:
            return
        if not is_mutation and not is_read and not (mask & IN_ATTRIB):
            return

        # In-process self-read suppression (defeats async inotify /proc/fd close races).
        if not is_mutation:
            dev, ino, ctime_ns = meta.get("dev"), meta.get("ino"), meta.get("ctime_ns")
            if dev is None or ino is None or ctime_ns is None:
                with suppress(OSError):
                    st = path.lstat()
                    dev, ino, ctime_ns = st.st_dev, st.st_ino, st.st_ctime_ns
            if (dev is not None and ino is not None
                    and self_identity.is_recent_self_read(dev, ino, ctime_ns)):
                return

        # An idle editor can be the only remaining writable opener by the
        # time a change arrives. Preserve the alert without naming a writer.
        pid, comm, tainted = None, "", False
        attribution_timed_out = False
        if not is_mutation:
            try:
                pid, comm, tainted = _attribute_open_path(path, deadline)
            except _AttributionExpired:
                self.attribution_timeouts += 1
                attribution_timed_out = True
            if pid is not None and (pid == os.getpid() or self_identity.is_hearthav_process(pid)):
                return
        # Cross-process verified HearthAV scan lease (hearthav scan ~ / preserve)
        # suppresses read-only cold-file races without ever allowing mutations or meta-recon.
        if (
            not is_mutation
            and not tainted
            and not comm
            and pillar == PILLAR_COLD_REAL
            and self_identity.has_active_scan_lease(getattr(self, "state_dir", None), allow_grace=True)
        ):
            return
        # Never exempt BENIGN_READER_NAMES on PILLAR_CREDENTIAL or PILLAR_META_RECON decoys.
        if (
            pillar == PILLAR_COLD_REAL
            and comm in BENIGN_READER_NAMES
            and not is_mutation
            and not tainted
        ):
            return
        if (
            pillar == PILLAR_CREDENTIAL
            and not comm
            and not is_mutation
            and not tainted
            and not attribution_timed_out
            and _timeshift_backup_active(deadline)
        ):
            return

        # Require an attributed, exe-verified interactive GUI viewer; never treat
        # unattributed or timed-out accesses (`not comm`) as interactive human reads.
        interactive_human = (
            (not tainted)
            and (not attribution_timed_out)
            and bool(comm)
            and (comm in INTERACTIVE_GUI_NAMES)
            and (_seat_recently_active() or _gui_session_active())
        )
        cli_dev_read = (
            (not is_mutation)
            and (not tainted)
            and (not attribution_timed_out)
            and bool(comm)
            and (comm in ("rg", "grep", "git", "tar", "rsync", "vim", "find"))
        )

        # Pillar 1: Cold real-asset interactive human auto-disarm on single benign GUI read
        if pillar == PILLAR_COLD_REAL and not is_mutation:
            decision = self.engine.record(
                PILLAR_COLD_REAL,
                now,
                target_id=meta["target_id"],
                dir_id=meta["dir_id"],
                interactive_human=interactive_human,
                tainted=tainted,
                total_cold=max(len(self.cold_candidates), len(self.armed_cold) * 10, 200),
                armed_cold=max(1, len(self.armed_cold)),
                cli_dev_read=cli_dev_read,
            )
            if interactive_human and not decision["major"]:
                # Normal human opened 1 old file at the desk -> silently disarm & rotate!
                self._disarm_cold_path(str(path))
                self.armed_cold.pop(str(path), None)
                if self.inotify_fd is not None:
                    _libc.inotify_rm_watch(self.inotify_fd, wd)
                self.wd_map.pop(wd, None)
                return
            self._emit_signal("deception.cold_sweep", COLD_SWEEP, "Dormant file trap", decision, pid)
            return

        # Mutation on a real user dormant file: NEVER tier_zero on a single file edit/rename!
        # Route through PILLAR_COLD_REAL so multi-file or multi-pillar corroboration is required.
        if is_mutation and pillar == PILLAR_COLD_REAL:
            decision = self.engine.record(
                PILLAR_COLD_REAL,
                now,
                target_id=meta["target_id"],
                dir_id=meta["dir_id"],
                interactive_human=interactive_human,
                tainted=tainted,
                total_cold=max(len(self.cold_candidates), len(self.armed_cold) * 10, 200),
                armed_cold=max(1, len(self.armed_cold)),
            )
            self._emit_signal("deception.canary_mutation", CANARY_MUTATION, "Dormant file trap", decision, pid)
            return

        # Mutation on synthetic managed ransomware canary -> tier_zero immediate major alert
        if is_mutation and pillar == PILLAR_CANARY_MUTATION:
            decision = self.engine.record(
                PILLAR_CANARY_MUTATION,
                now,
                target_id=meta["target_id"],
                dir_id=meta["dir_id"],
                interactive_human=False,
                tainted=tainted,
            )
            self._emit_signal("deception.canary_mutation", CANARY_MUTATION, "Decoy file trap", decision)
            return

        # Pillar 2: Credential decoy / zombie key read or tamper
        if pillar == PILLAR_CREDENTIAL:
            self._credential_event(meta, now, is_mutation, interactive_human, tainted, pid)
            return

        # Pillar 4: Anti-AV / private state probe
        if pillar == PILLAR_META_RECON:
            if (not is_mutation and not (mask & IN_ATTRIB) and not tainted
                    and path.name in (STATE_FILE, KEY_FILE) and _is_verified_root_hearthd(pid)):
                return
            decision = self.engine.record(
                PILLAR_META_RECON,
                now,
                target_id=meta["target_id"],
                dir_id=meta["dir_id"],
                interactive_human=False,
                tainted=tainted,
            )
            self._emit_signal("deception.meta_recon", META_RECON, "Trap integrity monitor", decision, pid)

    def _credential_event(self, meta, now, is_mutation, interactive_human, tainted, pid):
        is_managed_decoy = meta.get("role") in ("ssh_cred", "config_cred")
        eff_pillar = (
            PILLAR_CANARY_MUTATION
            if (is_mutation and is_managed_decoy)
            else PILLAR_CREDENTIAL
        )
        decision = self.engine.record(
            eff_pillar,
            now,
            target_id=meta["target_id"],
            dir_id=meta["dir_id"],
            interactive_human=interactive_human and not is_mutation,
            tainted=tainted,
        )
        rule = "deception.canary_mutation" if is_mutation else "deception.credential_read"
        msg = CANARY_MUTATION if is_mutation else CREDENTIAL_READ
        self._emit_signal(rule, msg, "Credential trap", decision, pid)

    def _poll_inotify(self, now: float, deadline: float | None = None) -> None:
        if self.inotify_fd is None:
            return
        try:
            buf = os.read(self.inotify_fd, INOTIFY_BATCH_BYTES)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            buf = b""
        if not buf:
            self._close_watches()
            self._report_watch_gap()
            return
        pos = 0
        while pos + _INOTIFY_HDR.size <= len(buf):
            wd, mask, _cookie, length = _INOTIFY_HDR.unpack_from(buf, pos)
            pos += _INOTIFY_HDR.size + length
            if mask & IN_Q_OVERFLOW:
                self.event_overflows += 1
                if self.event_overflows == 1:
                    self.emit("error", "Intrusion traps", EVENT_LOSS, rule_id=SIGNALS[EVENT_LOSS])
                continue
            self._handle_inotify_event(wd, mask, now, deadline)

    def _poll_active_sockets(self, now: float, deadline: float | None = None) -> None:
        # 1. Loopback TCP canary connections
        if self.tcp_sock is not None:
            for _ in range(ACCEPTS_PER_LISTENER):
                try:
                    conn, addr = self.tcp_sock.accept()
                except OSError:
                    break
                peer_port = addr[1] if isinstance(addr, tuple) and len(addr) >= 2 else 0
                pid = None
                try:
                    with suppress(OSError):
                        pid, _comm = _attribute_loopback_peer(self.tcp_port, peer_port, deadline)
                except _AttributionExpired:
                    self.attribution_timeouts += 1
                finally:
                    with suppress(OSError):
                        conn.close()
                decision = self.engine.record(
                    PILLAR_ACTIVE_TRAP,
                    now,
                    target_id=f"tcp:{self.tcp_port}:{pid or 0}",
                    dir_id="net:loopback",
                    interactive_human=False,
                    tainted=True,
                )
                self._emit_signal("deception.active_trap", ACTIVE_TRAP, "Active network trap", decision, pid)

        # 2. Hidden Unix domain canary socket connections (exact SO_PEERCRED PID!)
        if self.unix_sock is not None:
            for _ in range(ACCEPTS_PER_LISTENER):
                try:
                    conn, _ = self.unix_sock.accept()
                except OSError:
                    break
                pid, start = None, None
                try:
                    with suppress(OSError, struct.error):
                        creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
                        peer_pid, peer_uid, _ = struct.unpack("iII", creds)
                        if peer_uid == os.getuid() and peer_pid > 1:
                            pid, start = peer_pid, _read_proc_start_ticks(peer_pid)
                finally:
                    with suppress(OSError):
                        conn.close()
                decision = self.engine.record(
                    PILLAR_ACTIVE_TRAP,
                    now,
                    target_id=f"unix:{pid or 0}",
                    dir_id="net:unix",
                    interactive_human=False,
                    tainted=True,
                )
                self._emit_signal("deception.active_trap", ACTIVE_TRAP, "Active socket trap", decision,
                                  pid, expected_start=start)

    def inspect_process_recon(
        self, now: float, *, economy: bool = False, max_pids: int | None = None
    ) -> None:
        """Detect anti-AV/forensic recon and multi-store credential sweeping in /proc.

        Paces /proc fd inspection in bounded batches per tick to avoid main-loop stalls.
        """
        queue = getattr(self, "_recon_queue", None)
        if queue is None:
            queue = []
            self._recon_queue = queue
        uid = os.getuid()
        my_pid = os.getpid()
        interval = RECON_ECONOMY_CYCLE_SECONDS if economy else RECON_CYCLE_SECONDS
        if not queue:
            if (now - self.last_recon_check) < interval:
                return
            self.last_recon_check = now
            # Prune old dedup entries
            for k in [k for k, ts in self.recon_reported.items() if now - ts > 300.0]:
                del self.recon_reported[k]
            try:
                with os.scandir("/proc") as proc_it:
                    for entry in proc_it:
                        if not entry.name.isdecimal():
                            continue
                        pid = int(entry.name)
                        if pid == my_pid:
                            continue
                        try:
                            if entry.stat().st_uid != uid:
                                continue
                        except OSError:
                            continue
                        queue.append((pid, entry.path))
            except OSError:
                return

        batch_limit = (
            max(1, int(max_pids))
            if max_pids is not None
            else (RECON_ECONOMY_BATCH_SIZE if economy else RECON_BATCH_SIZE)
        )
        deadline = time.monotonic() + RECON_TIME_BUDGET_SECONDS
        inspected = 0
        while queue and inspected < batch_limit:
            if inspected > 0 and time.monotonic() >= deadline:
                break
            pid, proc_path = queue.pop(0)
            inspected += 1
            proc_dir = Path(proc_path)
            try:
                if proc_dir.stat().st_uid != uid:
                    continue
                if _is_hearthav_process(proc_dir):
                    continue
                start_ticks = deception_attribution._read_proc_start_ticks(proc_dir)
                comm = (proc_dir / "comm").read_text(errors="ignore").strip()
            except OSError:
                continue
            exe_base = ""
            if comm in BENIGN_READER_NAMES:
                verified, exe_base = _verify_proc_exe_matches_comm(proc_dir, comm)
                # Never skip CRED_DIR_MARKERS / RECON_TARGETS checks for interpreter processes
                # verified purely from /proc/<pid>/cmdline.
                if verified and not _is_interpreter_base(exe_base):
                    continue
            else:
                try:
                    exe_base = Path(os.readlink(proc_dir / "exe")).name
                except OSError:
                    exe_base = ""

            # 1. Known forensic/BPF anti-honeypot binary check (bpftool, filefrag, lsattr, linpeas, pspy)
            recon_name = comm if comm in RECON_BINARIES else (exe_base if exe_base in RECON_BINARIES else "")
            if recon_name:
                key = (pid, start_ticks, "recon_bin")
                if key not in self.recon_reported:
                    self.recon_reported[key] = now
                    dec = self.engine.record(
                        PILLAR_META_RECON,
                        now,
                        target_id=f"bin:{recon_name}:{pid}",
                        dir_id="meta:binary",
                        interactive_human=False,
                        tainted=True,
                    )
                    self._emit_signal("deception.meta_recon", META_RECON, "Trap integrity monitor", dec, pid)
                continue

            # 2. Inspect open FDs for anti-AV targets, multi-PID /proc scraping, or multi-store cred sweep
            proc_scrapes = set()
            cred_stores = set()
            hit_av_target = False
            try:
                with os.scandir(proc_dir / "fd") as fd_it:
                    for idx, fd_ent in enumerate(fd_it):
                        if idx >= 128:
                            break
                        try:
                            target = os.readlink(fd_ent.path)
                        except OSError:
                            continue
                        if any(target.startswith(prefix) for prefix in RECON_TARGETS):
                            hit_av_target = True
                        if target.startswith("/proc/") and target.endswith(("/environ", "/maps", "/cmdline")):
                            parts = target.split("/")
                            if len(parts) >= 4 and parts[2].isdecimal() and int(parts[2]) != pid:
                                proc_scrapes.add(parts[2])
                        for marker in CRED_DIR_MARKERS:
                            if marker in target:
                                cred_stores.add(marker)
            except OSError:
                continue

            verified_sysmon = False
            if comm in _SYSTEM_MONITOR_NAMES:
                verified_sysmon, _ = _verify_proc_exe_matches_comm(proc_dir, comm)
            if hit_av_target or (len(proc_scrapes) >= 8 and not verified_sysmon):
                key = (pid, start_ticks, "meta_fd")
                if key not in self.recon_reported:
                    self.recon_reported[key] = now
                    dec = self.engine.record(
                        PILLAR_META_RECON,
                        now,
                        target_id=f"fd:{pid}:{int(hit_av_target)}:{len(proc_scrapes)}",
                        dir_id="meta:proc",
                        interactive_human=False,
                        tainted=True,
                    )
                    self._emit_signal("deception.meta_recon", META_RECON, "Trap integrity monitor", dec, pid)

            if len(cred_stores) >= 3:
                key = (pid, start_ticks, "cred_sweep")
                if key not in self.recon_reported:
                    self.recon_reported[key] = now
                    dec = self.engine.record(
                        PILLAR_CREDENTIAL,
                        now,
                        target_id=f"sweep:{pid}:{len(cred_stores)}",
                        dir_id="cred:multi",
                        interactive_human=False,
                        tainted=True,
                    )
                    self._emit_signal("deception.credential_read", CREDENTIAL_READ, "Credential trap", dec, pid)

    def poll(self, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        deadline = time.monotonic() + ATTRIBUTION_SECONDS
        self._poll_inotify(now, deadline)
        self._poll_active_sockets(now, deadline)
        if self.predicate_server is not None:
            self.predicate_server.poll(now=now)
        self.refresh_cold_pool(now)

    def _listener_status(self) -> dict:
        protocols = {"tcp": "disabled", "unix": "disabled"}
        if self.listeners_requested:
            if self.tcp_sock is not None:
                protocols["tcp"] = "active"
            elif self.boot_service and self._tcp_unsupported:
                protocols["tcp"] = "unsupported"
            else:
                protocols["tcp"] = "unavailable"
            protocols["unix"] = "active" if self.unix_sock is not None else "unavailable"
        return protocols

    @property
    def coverage_incomplete(self) -> bool:
        """Do not require unsupported boot listeners or count missing optional attribution as loss."""
        return (self.watch_gap or bool(self.event_overflows) or not self.listener_config_current
                or "unavailable" in self._listener_status().values())

    def public_summary(self) -> dict:
        """Coarse user-facing status summary omitting all internal scoring/oracle fields."""
        dec = self.engine.last_decision
        protocols = self._listener_status()
        listeners = sum(state == "active" for state in protocols.values())
        roles = [meta["role"] for meta in self.wd_map.values()]
        return {
            "active": bool(self.wd_map or listeners),
            "coverage_incomplete": self.coverage_incomplete,
            "event_overflows": self.event_overflows,
            "attribution_timeouts": self.attribution_timeouts,
            "configured_decoys": len(self.manifest["decoys"]),
            "configured_zombie_credentials": len(self.manifest["zombies"]),
            "configured_listeners": int(bool(self.manifest.get("tcp_port"))) + int(bool(self.manifest.get("unix_socket"))),
            "requested_listeners": sum(state in ("active", "unavailable") for state in protocols.values()),
            "listener_status": protocols,
            "listener_config_current": self.listener_config_current,
            "managed_decoys": sum(role in ("ssh_cred", "config_cred", "doc_ransom") for role in roles),
            "zombie_credentials": roles.count("zombie_cred"),
            "active_listeners": listeners,
            "sensitivity": self.engine.sensitivity,
            "major_alert": bool(dec["major"]),
            "major_count": self.engine.major_count,
        }

    def summary(self) -> dict:
        """Privacy-safe status summary for status.json, CLI, and GUI (zero paths/secrets)."""
        dec = self.engine.last_decision
        protocols = self._listener_status()
        listeners = sum(state == "active" for state in protocols.values())
        roles = [meta["role"] for meta in self.wd_map.values()]
        return {
            "active": bool(self.wd_map or listeners),
            "coverage_incomplete": self.coverage_incomplete,
            "event_overflows": self.event_overflows,
            "attribution_timeouts": self.attribution_timeouts,
            "configured_decoys": len(self.manifest["decoys"]),
            "configured_zombie_credentials": len(self.manifest["zombies"]),
            "configured_listeners": int(bool(self.manifest.get("tcp_port"))) + int(bool(self.manifest.get("unix_socket"))),
            "requested_listeners": sum(state in ("active", "unavailable") for state in protocols.values()),
            "listener_status": protocols,
            "listener_config_current": self.listener_config_current,
            "managed_decoys": sum(role in ("ssh_cred", "config_cred", "doc_ransom") for role in roles),
            "zombie_credentials": roles.count("zombie_cred"),
            "armed_cold_files": len(self.armed_cold),
            "active_listeners": listeners,
            **SCORE_LABELS,
            "sensitivity": self.engine.sensitivity,
            "threshold": self.engine.threshold,
            "last_decision_threshold": dec["threshold"] if self.engine.total_signals else None,
            "last_decision_sensitivity": dec["sensitivity"] if self.engine.total_signals else None,
            "last_decision_score": dec["score"] if self.engine.total_signals else None,
            "last_decision_emitted_major": dec["emit_major"] if self.engine.total_signals else None,
            "sprt_llr": dec["sprt_llr"],
            "martingale_log": dec["martingale_log"],
            "fisher_neg_log_p": dec["fisher_neg_log_p"],
            "posterior": dec["posterior"],
            "active_pillars": list(dec["active_pillars"]),
            "major_alert": bool(dec["major"]),
            "major_count": self.engine.major_count,
            "total_signals": self.engine.total_signals,
        }

    def _close_watches(self) -> None:
        if self.inotify_fd is not None:
            try:
                os.close(self.inotify_fd)
            except OSError:
                pass
            self.inotify_fd = None
        self.wd_map.clear()
        self.armed_cold.clear()

    def close(self) -> None:
        self._close_watches()
        self.listeners_requested = False
        if self.predicate_server is not None:
            self.predicate_server.close()
        for attr in ("tcp_sock", "unix_sock"):
            sock = getattr(self, attr, None)
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
                setattr(self, attr, None)
        if self.unix_path:
            _remove_socket(Path(self.unix_path), self._unix_identity)
            self.unix_path = ""
            self._unix_identity = None


# ---------------------------------------------------------------------------
# CLI Entrypoint (`hearthav decoy status | retire <path> | provision`)
# ---------------------------------------------------------------------------
def cli(argv: list[str]) -> int:
    import argparse
    import events as _events
    parser = argparse.ArgumentParser(prog="hearthav decoy", description="Inspect or manage local intrusion traps")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("status", help="show trap coverage and uncalibrated alert scores")
    sub.add_parser("provision", help="ensure standard per-host traps are initialized")
    retire = sub.add_parser("retire", help="register an existing retired credential file as a zombie trap")
    retire.add_argument("path", help="path to a retired credential file owned by your account")
    args = parser.parse_args(argv)
    if args.action == "provision":
        manifest = provision()
        print(json.dumps({
            "managed_decoys": len(manifest.get("decoys", [])),
            "zombie_credentials": len(manifest.get("zombies", [])),
            "active_listeners_configured": int(bool(manifest.get("tcp_port"))) + int(bool(manifest.get("unix_socket"))),
        }, indent=2, sort_keys=True))
        return 0
    if args.action == "retire":
        retire_credential(Path(args.path))
        print("Saved retired credential trap. Start or restart the monitor to activate it.")
        return 0
    report = _events.status()
    if report.get("active") is True:
        # Reading the private inventory during live monitoring can itself generate a signal.
        status = report.get("deception")
        if not isinstance(status, dict) or not status:
            status = {"active": False, "note": "The running monitor has no intrusion trap report."}
        elif "posterior" in status and "score_model" not in status:
            # Older monitor still running after an update.
            status = {**status, **SCORE_LABELS}
    else:
        try:
            with _maintenance(_events.STATE, create=False, readonly=True):
                key = _stored_key(_events.STATE)
                manifest = (_load_manifest(_events.STATE, key) if key else None) or {}
        except MonitorActive:
            print(json.dumps({"active": False, "note": "The monitor is busy. No current trap report is available."}))
            return 0
        status = {
            "active": False,
            "managed_decoys": 0,
            "zombie_credentials": 0,
            "configured_decoys": len(manifest.get("decoys", [])),
            "configured_zombie_credentials": len(manifest.get("zombies", [])),
            "note": "No live report. Start the HearthAV monitor to activate trap watching.",
        }
    print(json.dumps(status, indent=2, sort_keys=True))
    return 0
