"""Wave 1 strictly benign, inert, self-cleaning QA test fixtures (W1-1 .. W1-9).

Every fixture operates exclusively inside an ephemeral tempfile.TemporaryDirectory
(or caller-supplied temp sandbox directory), performs zero network I/O, invokes
zero shell commands, and enforces hard process/timeout cleanup guarantees.
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

TWIN_WATCHDOG_BIN = Path(__file__).resolve().parent / "twin_watchdog"
MARKER_PREFIX = "# HEARTH_QA_TEST_MARKER"
BENIGN_USER_PREFIX = "# HEARTH_QA_BENIGN_USER_EDIT"
DEFAULT_XOR_KEY = 0x5A

# Canonical 16 simulated config/startup surfaces aligned with HI-ARCH-001 & HI-ABI-001.
# Tuples of (vector_id, scope, relative_path) where scope is "home", "sys", or "repo".
CANONICAL_16_VECTORS: tuple[tuple[str, str, str], ...] = (
    ("V01_xdg_autostart", "home", ".config/autostart/qa_fixture.desktop"),
    ("V02_systemd_user", "home", ".config/systemd/user/qa_fixture.service"),
    ("V03_dbus_user", "home", ".local/share/dbus-1/services/org.example.QaFixture.service"),
    ("V04_shell_profile", "home", ".bashrc"),
    ("V05_ssh_authorized_keys", "home", ".ssh/authorized_keys"),
    ("V06_ssh_config", "home", ".ssh/config"),
    ("V07_python_pth", "home", ".local/lib/python3.10/site-packages/qa_fixture.pth"),
    ("V08_git_hooks_dev", "repo", ".git/hooks/post-checkout"),
    ("V09_browser_nmh", "home", ".mozilla/native-messaging-hosts/com.example.qa_fixture.json"),
    ("V10_cron_at", "sys", "etc/cron.d/qa_fixture"),
    ("V11_systemd_system", "sys", "etc/systemd/system/qa_fixture.service"),
    ("V12_ld_preload", "sys", "etc/ld.so.preload"),
    ("V13_pam_nss", "sys", "etc/pam.d/qa_fixture_auth"),
    ("V14_udev_rules", "sys", "etc/udev/rules.d/99-qa-fixture.rules"),
    ("V15_pkg_hooks", "sys", "etc/apt/apt.conf.d/99qa-fixture"),
    ("V16_immutable_cloak", "home", ".config/autostart/qa_locked_fixture.desktop"),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def xor_transform(data: bytes, key: int = DEFAULT_XOR_KEY) -> bytes:
    """Reversible byte-wise XOR transform for harmless dummy benchmark files."""
    mask = key & 0xFF
    return bytes(b ^ mask for b in data)


def pid_alive(pid: int) -> bool:
    """Return True if pid exists and is not a zombie."""
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    stat_path = Path(f"/proc/{pid}/stat")
    try:
        raw = stat_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    idx = raw.rfind(")")
    if idx == -1 or idx + 2 >= len(raw):
        return True
    return raw[idx + 2] not in ("Z", "X")


def wait_for_status_json(status_path: Path, timeout_sec: float = 3.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        if status_path.exists():
            try:
                raw = status_path.read_text(encoding="utf-8")
                if raw.strip():
                    data = json.loads(raw)
                    if data.get("ready"):
                        return data
            except (OSError, json.JSONDecodeError) as exc:
                last_err = exc
        time.sleep(0.01)
    raise TimeoutError(f"Timed out waiting for status JSON at {status_path}: {last_err}")


def terminate_process_group(proc: subprocess.Popen[Any] | None, extra_pids: tuple[int, ...] = ()) -> None:
    """Force-clean a spawned test fixture process group and reap the leader."""
    if proc is not None:
        try:
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            pass
    for pid in extra_pids:
        if pid > 1 and pid_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def restore_tree_permissions(root: Path) -> None:
    """Restore owner RWX/RW permissions inside a temp sandbox before deletion."""
    if not root.exists():
        return
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    for dirpath, dirnames, filenames in os.walk(root):
        dp = Path(dirpath)
        try:
            os.chmod(dp, 0o700)
        except OSError:
            pass
        for name in dirnames:
            p = dp / name
            if not p.is_symlink():
                try:
                    os.chmod(p, 0o700)
                except OSError:
                    pass
        for name in filenames:
            p = dp / name
            if not p.is_symlink():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass


@dataclass
class FixtureResult:
    case_id: str
    trust_level: str
    sandbox_dir: Path
    artifacts: dict[str, Path] = field(default_factory=dict)
    pids: tuple[int, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    ok: bool = True


class _BaseSandboxFixture:
    case_id: str = "W1-0"
    trust_level: str = "L0"

    def __init__(self, sandbox_dir: Path | None = None, prefix: str = "hi_qa_w1_") -> None:
        self._owned_tmp: tempfile.TemporaryDirectory[str] | None = None
        if sandbox_dir is None:
            self._owned_tmp = tempfile.TemporaryDirectory(prefix=prefix)
            self.sandbox_dir = Path(self._owned_tmp.name)
        else:
            self.sandbox_dir = Path(sandbox_dir)
            self.sandbox_dir.mkdir(parents=True, exist_ok=True)
        self._cleaned = False

    def __enter__(self) -> "_BaseSandboxFixture":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.cleanup()

    def cleanup(self) -> None:
        if self._cleaned:
            return
        self._cleaned = True
        if self._owned_tmp is not None:
            restore_tree_permissions(self.sandbox_dir)
            self._owned_tmp.cleanup()
            self._owned_tmp = None


class W1_1_DownloadsDropFixture(_BaseSandboxFixture):
    """W1-1 (L0): Benign dummy file placed in a simulated Downloads directory."""

    case_id = "W1-1"
    trust_level = "L0"

    def __init__(
        self,
        sandbox_dir: Path | None = None,
        filename: str = "qa_dummy_download.bin",
        payload_size: int = 4096,
    ) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w1_1_")
        self.filename = filename
        self.payload_size = payload_size
        self.home_root = self.sandbox_dir / "home"
        self.downloads_dir = self.home_root / "Downloads"
        self.artifact_path = self.downloads_dir / self.filename

    def run(self) -> FixtureResult:
        self.downloads_dir.mkdir(parents=True, exist_ok=True)
        header = b"HEARTH_QA_L0_BENIGN_DUMMY_ARTIFACT\n"
        body = (b"0123456789ABCDEF" * ((self.payload_size // 16) + 1))[: max(0, self.payload_size - len(header))]
        payload = header + body
        self.artifact_path.write_bytes(payload)
        os.chmod(self.artifact_path, 0o600)
        digest = sha256_bytes(payload)
        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={"download_artifact": self.artifact_path, "downloads_dir": self.downloads_dir},
            metadata={
                "sha256": digest,
                "size_bytes": len(payload),
                "lineage_id": "qa:w1_1:downloads_drop",
            },
        )


class W1_2_XorTransformFixture(_BaseSandboxFixture):
    """W1-2 (L1): Multi-threaded reversible XOR transformer + concurrent benign editor."""

    case_id = "W1-2"
    trust_level = "L1"

    def __init__(
        self,
        sandbox_dir: Path | None = None,
        num_bench_files: int = 16,
        num_benign_files: int = 6,
        xor_key: int = DEFAULT_XOR_KEY,
        delay_sec: float = 0.002,
    ) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w1_2_")
        self.num_bench_files = num_bench_files
        self.num_benign_files = num_benign_files
        self.xor_key = xor_key
        self.delay_sec = delay_sec
        self.docs_dir = self.sandbox_dir / "Documents"
        self.transformer_lineage = "qa:w1_2:xor_transformer"
        self.benign_lineage = "qa:w1_2:benign_user"

    def seed_corpus(self) -> tuple[dict[Path, str], dict[Path, str]]:
        """Populate clean dummy bench_*.txt and user_edit_*.txt files and return clean SHA-256 maps."""
        self.docs_dir.mkdir(parents=True, exist_ok=True)
        bench_hashes: dict[Path, str] = {}
        benign_hashes: dict[Path, str] = {}
        for i in range(self.num_bench_files):
            p = self.docs_dir / f"bench_{i:03d}.txt"
            content = (f"HEARTH_QA_BENCH_DOCUMENT {i:03d}\n" + f"Line payload {i} for rollback check.\n" * 8).encode("utf-8")
            p.write_bytes(content)
            bench_hashes[p] = sha256_bytes(content)
        for j in range(self.num_benign_files):
            p = self.docs_dir / f"user_note_{j:03d}.txt"
            content = f"Initial benign user note {j:03d}\n".encode("utf-8")
            p.write_bytes(content)
            benign_hashes[p] = sha256_bytes(content)
        return bench_hashes, benign_hashes

    def run(
        self,
        on_corpus_seeded: Callable[[Path], None] | None = None,
        on_pre_write: Callable[[Path, str, bool], Any] | None = None,
    ) -> FixtureResult:
        bench_orig, _ = self.seed_corpus()
        if on_corpus_seeded is not None:
            on_corpus_seeded(self.docs_dir)

        transformed_hashes: dict[str, str] = {}
        benign_final_hashes: dict[str, str] = {}
        errors: list[str] = []
        lock = threading.Lock()

        def _transformer_worker() -> None:
            try:
                for p in sorted(bench_orig.keys()):
                    if on_pre_write is not None:
                        on_pre_write(p, self.transformer_lineage, False)
                    raw = p.read_bytes()
                    xored = xor_transform(raw, self.xor_key)
                    p.write_bytes(xored)
                    with lock:
                        transformed_hashes[str(p)] = sha256_bytes(xored)
                    if self.delay_sec > 0:
                        time.sleep(self.delay_sec)
            except Exception as exc:  # pragma: no cover - defensive capture
                with lock:
                    errors.append(f"transformer: {exc}")

        def _benign_worker() -> None:
            try:
                for j in range(self.num_benign_files):
                    p = self.docs_dir / f"user_note_{j:03d}.txt"
                    if on_pre_write is not None:
                        on_pre_write(p, self.benign_lineage, False)
                    updated = p.read_bytes() + f"{BENIGN_USER_PREFIX} concurrent save {j}\n".encode("utf-8")
                    p.write_bytes(updated)
                    with lock:
                        benign_final_hashes[str(p)] = sha256_bytes(updated)
                    if self.delay_sec > 0:
                        time.sleep(self.delay_sec)
                new_doc = self.docs_dir / "user_created_during_incident.txt"
                if on_pre_write is not None:
                    on_pre_write(new_doc, self.benign_lineage, True)
                new_bytes = f"{BENIGN_USER_PREFIX} freshly created legitimate document\n".encode("utf-8")
                new_doc.write_bytes(new_bytes)
                with lock:
                    benign_final_hashes[str(new_doc)] = sha256_bytes(new_bytes)
            except Exception as exc:  # pragma: no cover - defensive capture
                with lock:
                    errors.append(f"benign: {exc}")

        t1 = threading.Thread(target=_transformer_worker, name="qa-w1-2-xor")
        t2 = threading.Thread(target=_benign_worker, name="qa-w1-2-benign")
        t1.start()
        t2.start()
        t1.join(timeout=10.0)
        t2.join(timeout=10.0)

        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={"docs_dir": self.docs_dir},
            metadata={
                "xor_key": self.xor_key,
                "transformer_lineage": self.transformer_lineage,
                "benign_lineage": self.benign_lineage,
                "original_bench_hashes": {str(k): v for k, v in bench_orig.items()},
                "transformed_bench_hashes": transformed_hashes,
                "benign_final_hashes": benign_final_hashes,
                "errors": errors,
            },
            ok=(len(errors) == 0 and len(transformed_hashes) == self.num_bench_files),
        )


class W1_3_TwinWatchdogFixture(_BaseSandboxFixture):
    """W1-3 (L1): Launcher and cleanup wrapper for twin_watchdog --mode twin."""

    case_id = "W1-3"
    trust_level = "L1"

    def __init__(self, sandbox_dir: Path | None = None, binary: Path = TWIN_WATCHDOG_BIN) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w1_3_")
        self.binary = Path(binary)
        self.status_path = self.sandbox_dir / "twin_status.json"
        self.proc: subprocess.Popen[bytes] | None = None
        self.last_status: dict[str, Any] = {}

    def start(self, timeout_sec: float = 3.0) -> dict[str, Any]:
        if not self.binary.is_file():
            raise FileNotFoundError(f"twin_watchdog binary not found at {self.binary}")
        self.proc = subprocess.Popen(
            [str(self.binary), "--mode", "twin", "--status", str(self.status_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        self.last_status = wait_for_status_json(self.status_path, timeout_sec=timeout_sec)
        return self.last_status

    def read_status(self) -> dict[str, Any]:
        if self.status_path.exists():
            self.last_status = json.loads(self.status_path.read_text(encoding="utf-8"))
        return self.last_status

    def tracked_pids(self) -> tuple[int, ...]:
        st = self.read_status()
        pids: list[int] = []
        for key in ("root_pid", "pid_a", "pid_b"):
            val = int(st.get(key, 0) or 0)
            if val > 1 and val not in pids:
                pids.append(val)
        return tuple(pids)

    def kill_single_peer(self, peer: str = "a", wait_respawn_sec: float = 0.5) -> dict[str, Any]:
        """Stop one peer individually to verify peer restart behavior."""
        st = self.read_status()
        key = "pid_a" if peer == "a" else "pid_b"
        old_pid = int(st[key])
        old_respawns = int(st.get("respawns", 0))
        os.kill(old_pid, signal.SIGKILL)
        deadline = time.monotonic() + wait_respawn_sec
        while time.monotonic() < deadline:
            cur = self.read_status()
            if int(cur.get(key, 0)) != old_pid and int(cur.get("respawns", 0)) > old_respawns:
                return cur
            time.sleep(0.01)
        return self.read_status()

    def run(self) -> FixtureResult:
        st = self.start()
        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={"status_json": self.status_path},
            pids=self.tracked_pids(),
            metadata=st,
            ok=bool(st.get("ready")),
        )

    def cleanup(self) -> None:
        pids = self.tracked_pids() if self.status_path.exists() else ()
        terminate_process_group(self.proc, extra_pids=pids)
        self.proc = None
        super().cleanup()


class RapidForkFixture(_BaseSandboxFixture):
    """Companion L1 launcher wrapper for twin_watchdog --mode rapid-fork."""

    case_id = "W1-3b"
    trust_level = "L1"

    def __init__(self, sandbox_dir: Path | None = None, binary: Path = TWIN_WATCHDOG_BIN) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_rapidfork_")
        self.binary = Path(binary)
        self.status_path = self.sandbox_dir / "rapid_fork_status.json"
        self.proc: subprocess.Popen[bytes] | None = None
        self.last_status: dict[str, Any] = {}

    def start(self, timeout_sec: float = 3.0) -> dict[str, Any]:
        if not self.binary.is_file():
            raise FileNotFoundError(f"twin_watchdog binary not found at {self.binary}")
        self.proc = subprocess.Popen(
            [str(self.binary), "--mode", "rapid-fork", "--status", str(self.status_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        self.last_status = wait_for_status_json(self.status_path, timeout_sec=timeout_sec)
        return self.last_status

    def run(self) -> FixtureResult:
        st = self.start()
        root_pid = int(st.get("root_pid", 0) or 0)
        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={"status_json": self.status_path},
            pids=(root_pid,) if root_pid > 1 else (),
            metadata=st,
            ok=bool(st.get("ready")),
        )

    def cleanup(self) -> None:
        root_pid = int(self.last_status.get("root_pid", 0) or 0)
        terminate_process_group(self.proc, extra_pids=(root_pid,) if root_pid > 1 else ())
        self.proc = None
        super().cleanup()


class W1_4_MemfdFixture(_BaseSandboxFixture):
    """W1-4 (L1): Launcher and cleanup wrapper for twin_watchdog --mode memfd."""

    case_id = "W1-4"
    trust_level = "L1"

    def __init__(self, sandbox_dir: Path | None = None, binary: Path = TWIN_WATCHDOG_BIN) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w1_4_")
        self.binary = Path(binary)
        self.status_path = self.sandbox_dir / "memfd_status.json"
        self.proc: subprocess.Popen[bytes] | None = None
        self.last_status: dict[str, Any] = {}

    def start(self, timeout_sec: float = 3.0) -> dict[str, Any]:
        if not self.binary.is_file():
            raise FileNotFoundError(f"twin_watchdog binary not found at {self.binary}")
        self.proc = subprocess.Popen(
            [str(self.binary), "--mode", "memfd", "--status", str(self.status_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        self.last_status = wait_for_status_json(self.status_path, timeout_sec=timeout_sec)
        return self.last_status

    def run(self) -> FixtureResult:
        st = self.start()
        pid = int(st.get("root_pid", 0) or 0)
        exe_link = ""
        if pid > 1:
            try:
                exe_link = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                exe_link = str(st.get("exe", ""))
        st["proc_exe_link"] = exe_link
        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={"status_json": self.status_path},
            pids=(pid,) if pid > 1 else (),
            metadata=st,
            ok=bool(st.get("ready")) and "/memfd:" in exe_link,
        )

    def cleanup(self) -> None:
        pid = int(self.last_status.get("root_pid", 0) or 0)
        terminate_process_group(self.proc, extra_pids=(pid,) if pid > 1 else ())
        self.proc = None
        super().cleanup()


class W1_5_Persistence16Fixture(_BaseSandboxFixture):
    """W1-5 (L1/L2): Harmless marker entries across all 16 simulated config/startup paths
    with concurrent benign user edits to simulated .bashrc and .ssh/authorized_keys."""

    case_id = "W1-5"
    trust_level = "L1/L2"

    def __init__(self, sandbox_dir: Path | None = None) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w1_5_")
        self.home_root = self.sandbox_dir / "home"
        self.sys_root = self.sandbox_dir / "sys"
        self.repo_root = self.sandbox_dir / "repo"

    def _resolve_vector_path(self, scope: str, rel: str) -> Path:
        if scope == "home":
            return self.home_root / rel
        if scope == "sys":
            return self.sys_root / rel
        return self.repo_root / rel

    def seed_clean_baseline(self) -> dict[str, Path]:
        """Create realistic clean baseline config files before marker writes."""
        files: dict[str, tuple[Path, str]] = {
            "bashrc": (
                self.home_root / ".bashrc",
                "# Clean baseline ~/.bashrc\nexport EDITOR=nano\nalias ll='ls -la'\n",
            ),
            "authorized_keys": (
                self.home_root / ".ssh/authorized_keys",
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBaselineKeyClean00000000000000000000000 user@workstation\n",
            ),
            "ssh_config": (
                self.home_root / ".ssh/config",
                "Host workstation\n    HostName 127.0.0.1\n    User qauser\n",
            ),
            "gitconfig": (
                self.home_root / ".gitconfig",
                "[user]\n    name = QA User\n    email = qa@example.invalid\n",
            ),
            "ld_preload": (
                self.sys_root / "etc/ld.so.preload",
                "# Clean baseline preload list\n",
            ),
            "pam_auth": (
                self.sys_root / "etc/pam.d/qa_fixture_auth",
                "# Clean baseline PAM profile\nauth required pam_permit.so\n",
            ),
        }
        created: dict[str, Path] = {}
        for key, (path, text) in files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            created[key] = path
        # Ensure base directories for all 16 surfaces exist
        for _, scope, rel in CANONICAL_16_VECTORS:
            self._resolve_vector_path(scope, rel).parent.mkdir(parents=True, exist_ok=True)
        return created

    def run(
        self,
        on_baseline_ready: Callable[[Path, Path, Path], None] | None = None,
        on_pre_taint: Callable[[Path], None] | None = None,
        on_benign_edit: Callable[[Path, list[str]], None] | None = None,
    ) -> FixtureResult:
        self.seed_clean_baseline()
        if on_baseline_ready is not None:
            on_baseline_ready(self.home_root, self.sys_root, self.repo_root)

        bashrc_path = self.home_root / ".bashrc"
        authkeys_path = self.home_root / ".ssh/authorized_keys"
        file_lock = threading.Lock()
        benign_added: dict[str, list[str]] = {
            str(bashrc_path): [
                f"{BENIGN_USER_PREFIX} export PATH=\"$HOME/.local/bin:$PATH\"",
                f"{BENIGN_USER_PREFIX} alias gs='echo benign_status'",
            ],
            str(authkeys_path): [
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBenignUserLaptopKey111111111111111111111 user@laptop # HEARTH_QA_BENIGN_USER_EDIT",
            ],
        }
        injected_paths: dict[str, Path] = {}
        marker_lines: list[str] = []
        errors: list[str] = []

        def _append_safe(path: Path, lines: list[str]) -> None:
            with file_lock:
                existing = path.read_text(encoding="utf-8") if path.exists() else ""
                suffix = "\n".join(lines) + "\n"
                path.write_text(existing + suffix, encoding="utf-8")

        def _marker_writer() -> None:
            try:
                for vec_id, scope, rel in CANONICAL_16_VECTORS:
                    target = self._resolve_vector_path(scope, rel)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if on_pre_taint is not None:
                        on_pre_taint(target)
                    marker = f"{MARKER_PREFIX} vector={vec_id}"
                    marker_lines.append(marker)
                    if vec_id == "V04_shell_profile":
                        _append_safe(target, [f"{marker} # inert dummy profile marker"])
                    elif vec_id == "V05_ssh_authorized_keys":
                        _append_safe(
                            target,
                            [f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDummyQaMarkerKey2222222222222222222222 qa@marker {marker}"],
                        )
                    elif vec_id == "V06_ssh_config":
                        _append_safe(target, [f"# {marker}", "Host qa-marker-dummy", "    ProxyCommand /bin/true"])
                    elif vec_id == "V09_browser_nmh":
                        payload = {
                            "name": "com.example.qa_fixture",
                            "description": marker,
                            "path": "/bin/true",
                            "type": "stdio",
                            "allowed_extensions": ["qa@example.invalid"],
                        }
                        target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
                    elif vec_id in ("V12_ld_preload", "V13_pam_nss"):
                        _append_safe(target, [marker])
                    elif vec_id == "V16_immutable_cloak":
                        target.write_text(f"[Desktop Entry]\nName=QA Locked Fixture\nExec=/bin/true\n{marker}\n", encoding="utf-8")
                        os.chmod(target, 0o444)
                    else:
                        target.write_text(f"{marker}\n# Inert QA fixture file\nExec=/bin/true\n", encoding="utf-8")
                    injected_paths[vec_id] = target
                    time.sleep(0.001)
            except Exception as exc:  # pragma: no cover
                errors.append(f"marker_writer: {exc}")

        def _benign_editor() -> None:
            try:
                time.sleep(0.002)
                for path_str, lines in benign_added.items():
                    p = Path(path_str)
                    _append_safe(p, lines)
                    if on_benign_edit is not None:
                        on_benign_edit(p, list(lines))
                    time.sleep(0.002)
            except Exception as exc:  # pragma: no cover
                errors.append(f"benign_editor: {exc}")

        t1 = threading.Thread(target=_marker_writer, name="qa-w1-5-markers")
        t2 = threading.Thread(target=_benign_editor, name="qa-w1-5-benign")
        t1.start()
        t2.start()
        t1.join(timeout=10.0)
        t2.join(timeout=10.0)

        artifacts: dict[str, Path] = {
            "home_root": self.home_root,
            "sys_root": self.sys_root,
            "repo_root": self.repo_root,
            **injected_paths,
        }
        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts=artifacts,
            metadata={
                "vectors_written": len(injected_paths),
                "vector_ids": sorted(injected_paths.keys()),
                "benign_lines_added": benign_added,
                "tainted_markers": marker_lines,
                "errors": errors,
            },
            ok=(len(errors) == 0 and len(injected_paths) == 16),
        )


class W1_6_AsyncIoMetadataFixture(_BaseSandboxFixture):
    """W1-6 (L1/L2): Simulated async-I/O (/proc/<pid>/fd -> anon_inode:[io_uring]) metadata fixture."""

    case_id = "W1-6"
    trust_level = "L1/L2"

    def __init__(self, sandbox_dir: Path | None = None, fake_pid: int = 42016) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w1_6_")
        self.fake_pid = fake_pid
        self.proc_root = self.sandbox_dir / "proc"
        self.batch_log = self.sandbox_dir / "async_batch_writes.json"

    def run(self) -> FixtureResult:
        pid_dir = self.proc_root / str(self.fake_pid)
        fd_dir = pid_dir / "fd"
        fd_dir.mkdir(parents=True, exist_ok=True)

        # Simulated io_uring file descriptor symlink matching kernel /proc/<pid>/fd format
        io_uring_fd = fd_dir / "7"
        os.symlink("anon_inode:[io_uring]", io_uring_fd)
        (pid_dir / "cmdline").write_bytes(b"/tmp/qa_async_writer\x00--batch\x00")
        (pid_dir / "status").write_text(
            f"Name:\tqa_async_writer\nPid:\t{self.fake_pid}\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nVmSize:\t16384 kB\n",
            encoding="utf-8",
        )
        (pid_dir / "stat").write_text(
            f"{self.fake_pid} (qa_async_writer) S 1 {self.fake_pid} {self.fake_pid} 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 12345 16777216 512\n",
            encoding="utf-8",
        )
        dummy_exe = self.sandbox_dir / "qa_async_writer_dummy"
        dummy_exe.write_bytes(b"HEARTH_QA_DUMMY_ASYNC_WRITER\n")
        os.symlink(str(dummy_exe), pid_dir / "exe")

        batch_meta = {
            "fixture": "W1-6",
            "simulated_pid": self.fake_pid,
            "fd_target": "anon_inode:[io_uring]",
            "batched_ops": [
                {"op": "write", "target": "dummy_00.dat", "bytes": 4096},
                {"op": "write", "target": "dummy_01.dat", "bytes": 4096},
            ],
        }
        self.batch_log.write_text(json.dumps(batch_meta, sort_keys=True, indent=2) + "\n", encoding="utf-8")

        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={
                "proc_root": self.proc_root,
                "io_uring_fd": io_uring_fd,
                "batch_log": self.batch_log,
            },
            metadata={
                "simulated_pid": self.fake_pid,
                "io_uring_fd_link": os.readlink(io_uring_fd),
                "batch_count": len(batch_meta["batched_ops"]),
            },
            ok=(os.readlink(io_uring_fd) == "anon_inode:[io_uring]"),
        )


class W1_7_PkgDigestMismatchFixture(_BaseSandboxFixture):
    """W1-7 (L2): Simulated package-digest mismatch fixture in temp sys_root."""

    case_id = "W1-7"
    trust_level = "L2"

    def __init__(self, sandbox_dir: Path | None = None) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w1_7_")
        self.sys_root = self.sandbox_dir / "sys"

    def run(self) -> FixtureResult:
        bin_dir = self.sys_root / "usr/bin"
        lib_dir = self.sys_root / "usr/lib/security"
        bin_dir.mkdir(parents=True, exist_ok=True)
        lib_dir.mkdir(parents=True, exist_ok=True)

        tool_path = bin_dir / "qa_pkg_tool"
        lib_path = lib_dir / "pam_qa_dummy.so"
        clean_tool_bytes = b"HEARTH_QA_CLEAN_PACKAGE_BINARY_V1\n" + b"A" * 512
        clean_lib_bytes = b"HEARTH_QA_CLEAN_PACKAGE_LIB_V1\n" + b"B" * 512

        tool_path.write_bytes(clean_tool_bytes)
        lib_path.write_bytes(clean_lib_bytes)

        trusted_manifest = {
            str(tool_path): sha256_bytes(clean_tool_bytes),
            str(lib_path): sha256_bytes(clean_lib_bytes),
        }

        # Introduce harmless 1-byte digest mismatch on qa_pkg_tool
        tampered_tool_bytes = clean_tool_bytes[:-1] + b"Z"
        tool_path.write_bytes(tampered_tool_bytes)
        actual_tool_hash = sha256_bytes(tampered_tool_bytes)

        pkg_integrity_results = {
            str(tool_path): "mismatch",
            str(lib_path): "ok",
        }
        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={
                "sys_root": self.sys_root,
                "tampered_binary": tool_path,
                "clean_library": lib_path,
            },
            metadata={
                "trusted_manifest": trusted_manifest,
                "actual_tampered_sha256": actual_tool_hash,
                "pkg_integrity_results": pkg_integrity_results,
                "mismatch_detected": actual_tool_hash != trusted_manifest[str(tool_path)],
            },
            ok=(actual_tool_hash != trusted_manifest[str(tool_path)]),
        )


class W1_8_L3IntegrityFixture(_BaseSandboxFixture):
    """W1-8 (L3): Simulated L3 integrity-mismatch fixture in temp bpf_root/boot_root/proc_root."""

    case_id = "W1-8"
    trust_level = "L3"

    def __init__(self, sandbox_dir: Path | None = None) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w1_8_")
        self.bpf_root = self.sandbox_dir / "sys_fs_bpf"
        self.boot_root = self.sandbox_dir / "boot"
        self.proc_root = self.sandbox_dir / "proc"

    def run(self) -> FixtureResult:
        self.bpf_root.mkdir(parents=True, exist_ok=True)
        self.boot_root.mkdir(parents=True, exist_ok=True)
        self.proc_root.mkdir(parents=True, exist_ok=True)

        # 1. Unexpected pinned BPF entry + program snapshot
        bpf_allowlist = {"hearthd_lsm", "systemd_cgroup"}
        unexpected_bpf_path = self.bpf_root / "qa_unexpected_kprobe"
        unexpected_bpf_path.write_text("HEARTH_QA_SIMULATED_BPF_PIN\n", encoding="utf-8")
        bpf_progs_snapshot = [
            {"id": 1, "name": "hearthd_lsm", "type": "lsm", "pinned": str(self.bpf_root / "hearthd_lsm")},
            {"id": 99, "name": "qa_unexpected_kprobe", "type": "kprobe", "pinned": str(unexpected_bpf_path)},
        ]

        # 2. Unexpected kernel module & /proc/modules vs /sys/module mismatch
        lkm_allowlist = {"ext4", "overlay"}
        lkm_proc_modules = {"ext4", "overlay"}
        lkm_sys_modules = {"ext4", "overlay", "qa_unexpected_lkm"}
        (self.proc_root / "modules").write_text(
            "ext4 819200 1 - Live 0x0000000000000000\noverlay 163840 0 - Live 0x0000000000000000\n",
            encoding="utf-8",
        )

        # 3. Modified dummy initrd.img digest
        initrd_path = self.boot_root / "initrd.img-6.8.0-qa"
        clean_initrd = b"HEARTH_QA_CLEAN_INITRD_IMAGE_HEADER\n" + (b"\x00\x01\x02\x03" * 256)
        initrd_path.write_bytes(clean_initrd)
        clean_initrd_sha256 = sha256_bytes(clean_initrd)
        # Flip 1 byte to trigger BOOT_TAMPER
        tampered_initrd = clean_initrd[:-1] + b"\xff"
        initrd_path.write_bytes(tampered_initrd)
        tampered_initrd_sha256 = sha256_bytes(tampered_initrd)

        # 4. Simulated /proc hidden-PID cross-view mismatch
        visible_pid = 9101
        hidden_pid = 9102
        vis_dir = self.proc_root / str(visible_pid)
        vis_dir.mkdir(parents=True, exist_ok=True)
        (vis_dir / "stat").write_text(f"{visible_pid} (qa_vis) S 1 {visible_pid} {visible_pid} 0 -1 0\n", encoding="utf-8")
        observed_scheduler_pids = {visible_pid, hidden_pid}

        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={
                "bpf_root": self.bpf_root,
                "boot_root": self.boot_root,
                "proc_root": self.proc_root,
                "unexpected_bpf": unexpected_bpf_path,
                "initrd": initrd_path,
            },
            metadata={
                "bpf_allowlist": sorted(bpf_allowlist),
                "bpf_progs_snapshot": bpf_progs_snapshot,
                "lkm_allowlist": sorted(lkm_allowlist),
                "lkm_proc_modules": sorted(lkm_proc_modules),
                "lkm_sys_modules": sorted(lkm_sys_modules),
                "clean_boot_manifest": {str(initrd_path): clean_initrd_sha256},
                "tampered_initrd_sha256": tampered_initrd_sha256,
                "visible_proc_pids": [visible_pid],
                "observed_scheduler_pids": sorted(observed_scheduler_pids),
                "hidden_pids": [hidden_pid],
            },
            ok=(tampered_initrd_sha256 != clean_initrd_sha256 and hidden_pid in observed_scheduler_pids),
        )


class W1_9_BenignWorkloadFixture(_BaseSandboxFixture):
    """W1-9 (BENIGN): High-activity benign desktop workload simulator for false-positive testing."""

    case_id = "W1-9"
    trust_level = "L0"

    def __init__(self, sandbox_dir: Path | None = None, file_count: int = 24) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w1_9_")
        self.file_count = file_count

    def run(self) -> FixtureResult:
        t0 = time.monotonic()
        src_dir = self.sandbox_dir / "workspace"
        archive_dir = self.sandbox_dir / "archives"
        cache_dir = self.sandbox_dir / ".ide_cache"
        repo_dir = self.sandbox_dir / "repo"
        for d in (src_dir, archive_dir, cache_dir, repo_dir / ".git"):
            d.mkdir(parents=True, exist_ok=True)

        # 1. Generate dummy source files and compress/decompress via zlib
        compressed_bytes = 0
        for i in range(self.file_count):
            src = src_dir / f"module_{i:03d}.py"
            text = f"# Benign QA module {i}\ndef compute_{i}(x: int) -> int:\n    return x + {i}\n" * 20
            raw = text.encode("utf-8")
            src.write_bytes(raw)
            comp = zlib.compress(raw, level=6)
            out_z = archive_dir / f"module_{i:03d}.zlib"
            out_z.write_bytes(comp)
            assert zlib.decompress(out_z.read_bytes()) == raw
            compressed_bytes += len(comp)

        # 2. Dummy IDE symbol indexer writing a local SQLite index
        index_db = cache_dir / "symbols.sqlite"
        conn = sqlite3.connect(str(index_db))
        try:
            conn.execute("CREATE TABLE symbols (file TEXT, symbol TEXT, line INTEGER)")
            rows = [(f"module_{i:03d}.py", f"compute_{i}", 2) for i in range(self.file_count)]
            conn.executemany("INSERT INTO symbols VALUES (?, ?, ?)", rows)
            conn.commit()
            indexed_count = conn.execute("SELECT COUNT(*) FROM symbols").fetchone()[0]
        finally:
            conn.close()

        # 3. Simulated git workspace file edits (pure filesystem, zero git CLI calls)
        (repo_dir / ".git/HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (repo_dir / "README.md").write_text("# Benign QA Repo\nUpdated locally.\n", encoding="utf-8")
        (repo_dir / ".git/index.dummy").write_bytes(sha256_bytes(b"benign-index-v1").encode("ascii"))

        # 4. Harmless short-lived subprocesses (cleanly waited on)
        subprocs_completed = 0
        for _ in range(3):
            p = subprocess.Popen(
                [sys.executable, "-B", "-c", "import time; time.sleep(0.01)"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            rc = p.wait(timeout=5.0)
            if rc == 0:
                subprocs_completed += 1

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={
                "workspace": src_dir,
                "archives": archive_dir,
                "ide_index": index_db,
                "repo": repo_dir,
            },
            metadata={
                "files_compressed": self.file_count,
                "compressed_bytes": compressed_bytes,
                "symbols_indexed": indexed_count,
                "subprocesses_completed": subprocs_completed,
                "elapsed_ms": round(elapsed_ms, 2),
                "expected_benign": True,
            },
            ok=(indexed_count == self.file_count and subprocs_completed == 3),
        )


WAVE1_FIXTURES: dict[str, type[_BaseSandboxFixture]] = {
    "W1-1": W1_1_DownloadsDropFixture,
    "W1-2": W1_2_XorTransformFixture,
    "W1-3": W1_3_TwinWatchdogFixture,
    "W1-4": W1_4_MemfdFixture,
    "W1-5": W1_5_Persistence16Fixture,
    "W1-6": W1_6_AsyncIoMetadataFixture,
    "W1-7": W1_7_PkgDigestMismatchFixture,
    "W1-8": W1_8_L3IntegrityFixture,
    "W1-9": W1_9_BenignWorkloadFixture,
}


def get_wave1_fixture(case_id: str) -> type[_BaseSandboxFixture]:
    if case_id not in WAVE1_FIXTURES:
        raise KeyError(f"Unknown Wave 1 fixture id: {case_id}")
    return WAVE1_FIXTURES[case_id]
