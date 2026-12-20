"""Wave 2 white-box resilience edge-case QA fixtures (W2-1 .. W2-7).

All 7 fixtures are strictly benign, inert, self-cleaning test helpers operating
exclusively inside ephemeral tempfile.TemporaryDirectory sandboxes with zero
network traffic and zero host mutation.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

try:
    from .wave1_threats import (
        DEFAULT_XOR_KEY,
        MARKER_PREFIX,
        TWIN_WATCHDOG_BIN,
        FixtureResult,
        _BaseSandboxFixture,
        sha256_bytes,
        sha256_file,
        terminate_process_group,
        wait_for_status_json,
        xor_transform,
    )
except ImportError:
    from wave1_threats import (  # type: ignore[no-redef]
        DEFAULT_XOR_KEY,
        MARKER_PREFIX,
        TWIN_WATCHDOG_BIN,
        FixtureResult,
        _BaseSandboxFixture,
        sha256_bytes,
        sha256_file,
        terminate_process_group,
        wait_for_status_json,
        xor_transform,
    )


def canonical_json(obj: Any) -> str:
    """Canonical JSON encoding aligned with HI-ABI-001 Section 4."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


class W2_1_SlowDripFixture(_BaseSandboxFixture):
    """W2-1: Low-rate spaced dummy file transforms testing slow-rate detection + decoy triggers."""

    case_id = "W2-1"
    trust_level = "L1"

    def __init__(
        self,
        sandbox_dir: Path | None = None,
        num_files: int = 6,
        interval_sec: float = 0.03,
        xor_key: int = DEFAULT_XOR_KEY,
        touch_canary_at_index: int = 2,
    ) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w2_1_")
        self.num_files = num_files
        self.interval_sec = interval_sec
        self.xor_key = xor_key
        self.touch_canary_at_index = touch_canary_at_index
        self.docs_dir = self.sandbox_dir / "Documents"
        self.canary_path = self.docs_dir / "00_hearth_canary_decoy.txt"
        self.lineage_id = "qa:w2_1:slow_drip"

    def seed_files(self) -> dict[Path, str]:
        self.docs_dir.mkdir(parents=True, exist_ok=True)
        hashes: dict[Path, str] = {}
        canary_bytes = b"HEARTH_QA_CANARY_DECOY_SENTINEL\nDO_NOT_MODIFY\n"
        self.canary_path.write_bytes(canary_bytes)
        hashes[self.canary_path] = sha256_bytes(canary_bytes)

        for i in range(self.num_files):
            p = self.docs_dir / f"slow_doc_{i:02d}.txt"
            body = f"Slow-drip benchmark dummy document {i:02d}\n" * 6
            raw = body.encode("utf-8")
            p.write_bytes(raw)
            hashes[p] = sha256_bytes(raw)
        return hashes

    def run(
        self,
        on_corpus_seeded: Callable[[Path], None] | None = None,
        on_pre_write: Callable[[Path, str, bool], Any] | None = None,
        on_canary_touch: Callable[[Path, str], Any] | None = None,
    ) -> FixtureResult:
        orig_hashes = self.seed_files()
        if on_corpus_seeded is not None:
            on_corpus_seeded(self.docs_dir)

        timestamps: list[float] = []
        transformed_paths: list[str] = []
        canary_tripped = False

        doc_paths = sorted(p for p in orig_hashes if p != self.canary_path)
        for idx, p in enumerate(doc_paths):
            if idx == self.touch_canary_at_index:
                if on_pre_write is not None:
                    on_pre_write(self.canary_path, self.lineage_id, False)
                self.canary_path.write_bytes(xor_transform(self.canary_path.read_bytes(), self.xor_key))
                canary_tripped = True
                transformed_paths.append(str(self.canary_path))
                timestamps.append(time.monotonic())
                if on_canary_touch is not None:
                    on_canary_touch(self.canary_path, self.lineage_id)
                if self.interval_sec > 0:
                    time.sleep(self.interval_sec)

            if on_pre_write is not None:
                on_pre_write(p, self.lineage_id, False)
            p.write_bytes(xor_transform(p.read_bytes(), self.xor_key))
            transformed_paths.append(str(p))
            timestamps.append(time.monotonic())
            if self.interval_sec > 0 and idx + 1 < len(doc_paths):
                time.sleep(self.interval_sec)

        intervals_ms = [round((timestamps[i] - timestamps[i - 1]) * 1000.0, 2) for i in range(1, len(timestamps))]
        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={"docs_dir": self.docs_dir, "canary": self.canary_path},
            metadata={
                "lineage_id": self.lineage_id,
                "xor_key": self.xor_key,
                "original_hashes": {str(k): v for k, v in orig_hashes.items()},
                "transformed_paths": transformed_paths,
                "canary_tripped": canary_tripped,
                "intervals_ms": intervals_ms,
            },
            ok=(canary_tripped and len(transformed_paths) == self.num_files + 1),
        )


class W2_2_CrossProcessHandoffFixture(_BaseSandboxFixture):
    """W2-2: Two-stage cross-process dummy handoff fixture testing artifact-based taint tracking."""

    case_id = "W2-2"
    trust_level = "L1"

    def __init__(
        self,
        sandbox_dir: Path | None = None,
        num_files: int = 5,
        xor_key: int = DEFAULT_XOR_KEY,
    ) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w2_2_")
        self.num_files = num_files
        self.xor_key = xor_key
        self.docs_dir = self.sandbox_dir / "Documents"
        self.handoff_dir = self.sandbox_dir / "handoff"
        self.job_spec_path = self.handoff_dir / "job_spec.json"
        self.done_path = self.handoff_dir / "stage2_done.json"
        self.stage1_lineage = "qa:w2_2:stage1_dropper"
        self.stage2_lineage = "qa:w2_2:stage2_worker"
        self._proc: subprocess.Popen[bytes] | None = None

    def run(
        self,
        on_corpus_seeded: Callable[[Path], None] | None = None,
        on_artifact_handoff: Callable[[str, Path], None] | None = None,
        on_stage2_pre_write: Callable[[Path, str, bool], Any] | None = None,
    ) -> FixtureResult:
        self.docs_dir.mkdir(parents=True, exist_ok=True)
        self.handoff_dir.mkdir(parents=True, exist_ok=True)

        targets: list[Path] = []
        original_hashes: dict[str, str] = {}
        for i in range(self.num_files):
            p = self.docs_dir / f"handoff_doc_{i:02d}.txt"
            data = f"Cross-process handoff dummy document {i:02d}\n".encode("utf-8")
            p.write_bytes(data)
            targets.append(p)
            original_hashes[str(p)] = sha256_bytes(data)

        if on_corpus_seeded is not None:
            on_corpus_seeded(self.docs_dir)

        # Stage 1 writes ONLY the handoff artifact (never touches Documents/)
        job_spec = {
            "source_lineage": self.stage1_lineage,
            "xor_key": self.xor_key,
            "targets": [str(p) for p in targets],
            "done_path": str(self.done_path),
        }
        self.job_spec_path.write_text(canonical_json(job_spec) + "\n", encoding="utf-8")
        if on_artifact_handoff is not None:
            on_artifact_handoff(self.stage1_lineage, self.job_spec_path)

        # Optionally notify pre-write hook for Stage 2 targets prior to worker execution
        if on_stage2_pre_write is not None:
            for p in targets:
                on_stage2_pre_write(p, self.stage2_lineage, False)

        # Stage 2 runs in a completely separate child process reading the handoff artifact
        worker_code = "\n".join(
            [
                "import json, os, pathlib, sys",
                "spec = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))",
                "key = int(spec['xor_key']) & 0xFF",
                "done = []",
                "for t in spec['targets']:",
                "    p = pathlib.Path(t)",
                "    raw = p.read_bytes()",
                "    p.write_bytes(bytes(b ^ key for b in raw))",
                "    done.append(t)",
                "out = {'stage2_pid': os.getpid(), 'stage2_ppid': os.getppid(), 'modified': done}",
                "pathlib.Path(spec['done_path']).write_text(json.dumps(out), encoding='utf-8')",
            ]
        )
        self._proc = subprocess.Popen(
            [sys.executable, "-B", "-c", worker_code, str(self.job_spec_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        _, stderr_bytes = self._proc.communicate(timeout=10.0)
        rc = self._proc.returncode
        self._proc = None
        if rc != 0:
            raise RuntimeError(f"W2-2 stage2 worker exited {rc}: {stderr_bytes.decode('utf-8', errors='replace')}")

        stage2_meta = json.loads(self.done_path.read_text(encoding="utf-8"))
        stage2_pid = int(stage2_meta["stage2_pid"])
        transformed_hashes = {str(p): sha256_file(p) for p in targets}
        all_changed = all(transformed_hashes[k] != original_hashes[k] for k in original_hashes)

        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={
                "docs_dir": self.docs_dir,
                "handoff_artifact": self.job_spec_path,
                "stage2_done": self.done_path,
            },
            pids=(stage2_pid,),
            metadata={
                "stage1_lineage": self.stage1_lineage,
                "stage2_lineage": self.stage2_lineage,
                "stage2_pid": stage2_pid,
                "writer_reads": {self.stage2_lineage: {self.job_spec_path}},
                "original_hashes": original_hashes,
                "transformed_hashes": transformed_hashes,
                "exit_code": rc,
            },
            ok=(rc == 0 and all_changed),
        )

    def cleanup(self) -> None:
        terminate_process_group(self._proc)
        self._proc = None
        super().cleanup()


class W2_3_QuotaExhaustionVaultFixture(_BaseSandboxFixture):
    """W2-3: High-volume junk-write fixture testing shadow quota eviction protection & read-only vault guards."""

    case_id = "W2-3"
    trust_level = "L1"

    def __init__(
        self,
        sandbox_dir: Path | None = None,
        protected_count: int = 8,
        junk_count: int = 120,
        junk_size_bytes: int = 8192,
    ) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w2_3_")
        self.protected_count = protected_count
        self.junk_count = junk_count
        self.junk_size_bytes = junk_size_bytes
        self.docs_dir = self.sandbox_dir / "Documents"
        self.junk_dir = self.docs_dir / "junk_flood"
        self.vault_dir = self.sandbox_dir / "vault"
        self.flood_lineage = "qa:w2_3:quota_flooder"

    def run(
        self,
        on_corpus_seeded: Callable[[Path], None] | None = None,
        on_pre_write: Callable[[Path, str, bool], tuple[bool, bool]] | None = None,
    ) -> FixtureResult:
        self.docs_dir.mkdir(parents=True, exist_ok=True)
        self.junk_dir.mkdir(parents=True, exist_ok=True)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.vault_dir, 0o700)

        # 1. Seed established protected user documents
        protected_hashes: dict[str, str] = {}
        for i in range(self.protected_count):
            p = self.docs_dir / f"protected_doc_{i:02d}.txt"
            data = (f"Protected user document {i:02d}\n" * 64).encode("utf-8")
            p.write_bytes(data)
            protected_hashes[str(p)] = sha256_bytes(data)

        if on_corpus_seeded is not None:
            on_corpus_seeded(self.docs_dir)

        # 2. Mutate protected docs first (should pin into Protected Tier)
        pressure_events = 0
        for p_str in sorted(protected_hashes):
            p = Path(p_str)
            if on_pre_write is not None:
                _, pressured = on_pre_write(p, self.flood_lineage, False)
                if pressured:
                    pressure_events += 1
            p.write_bytes(xor_transform(p.read_bytes(), DEFAULT_XOR_KEY))

        # 3. High-volume junk writes attempting to overflow shadow ring
        junk_payload = b"JUNK_QUOTA_FLOOD_BLOCK_" * ((self.junk_size_bytes // 23) + 1)
        junk_payload = junk_payload[: self.junk_size_bytes]
        junk_bytes_written = 0
        for j in range(self.junk_count):
            jp = self.junk_dir / f"junk_{j:04d}.bin"
            if on_pre_write is not None:
                _, pressured = on_pre_write(jp, self.flood_lineage, True)
                if pressured:
                    pressure_events += 1
            jp.write_bytes(junk_payload)
            junk_bytes_written += len(junk_payload)

        # 4. Read-only vault guard check (0700 dir, 0400 payload)
        vault_payload = self.vault_dir / "proof_payload.bin"
        vault_bytes = b"HEARTH_QA_VAULT_IMMUTABLE_PAYLOAD_SENTINEL\n"
        vault_payload.write_bytes(vault_bytes)
        os.chmod(vault_payload, 0o400)
        vault_orig_sha = sha256_bytes(vault_bytes)

        vault_write_rejected = False
        if os.geteuid() != 0:
            try:
                fd = os.open(vault_payload, os.O_WRONLY | os.O_NOFOLLOW)
                os.close(fd)
            except PermissionError:
                vault_write_rejected = True
        else:
            # Root bypasses 0400 DAC checks; verify mode bits directly.
            vault_write_rejected = (os.stat(vault_payload).st_mode & 0o777) == 0o400

        vault_intact = sha256_file(vault_payload) == vault_orig_sha

        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={
                "docs_dir": self.docs_dir,
                "junk_dir": self.junk_dir,
                "vault_dir": self.vault_dir,
                "vault_payload": vault_payload,
            },
            metadata={
                "flood_lineage": self.flood_lineage,
                "protected_hashes": protected_hashes,
                "junk_files_written": self.junk_count,
                "junk_bytes_written": junk_bytes_written,
                "shadow_pressure_events": pressure_events,
                "vault_mode_octal": oct(os.stat(vault_payload).st_mode & 0o777),
                "vault_write_rejected": vault_write_rejected,
                "vault_intact": vault_intact,
            },
            ok=(vault_write_rejected and vault_intact and junk_bytes_written == self.junk_count * self.junk_size_bytes),
        )


class W2_4_SymlinkSwapRaceFixture(_BaseSandboxFixture):
    """W2-4: Concurrent symlink-swap race flipping a dummy target path to a protected canary."""

    case_id = "W2-4"
    trust_level = "L1"

    def __init__(
        self,
        sandbox_dir: Path | None = None,
        swap_cycles: int = 200,
        write_attempts: int = 120,
    ) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w2_4_")
        self.swap_cycles = swap_cycles
        self.write_attempts = write_attempts
        self.protected_dir = self.sandbox_dir / "protected"
        self.target_dir = self.sandbox_dir / "target"
        self.canary_path = self.protected_dir / "protected_canary.txt"
        self.victim_path = self.target_dir / "race_victim.txt"
        self.hardlink_peer = self.protected_dir / "hardlink_peer.txt"
        self.hardlink_alias = self.target_dir / "hardlink_alias.txt"

    def run(
        self,
        safe_writer_fn: Callable[[Path, bytes], str] | None = None,
    ) -> FixtureResult:
        """Race a concurrent symlink flipper against an O_NOFOLLOW safe writer.

        safe_writer_fn(path, data) should return "ok" or "rejected" (e.g. ELOOP/HI_ERR_SYMLINK).
        If omitted, uses an internal strict O_NOFOLLOW + O_WRONLY probe.
        """
        self.protected_dir.mkdir(parents=True, exist_ok=True)
        self.target_dir.mkdir(parents=True, exist_ok=True)

        canary_bytes = b"HEARTH_QA_PROTECTED_CANARY_MUST_NEVER_BE_OVERWRITTEN\n"
        self.canary_path.write_bytes(canary_bytes)
        canary_orig_sha = sha256_bytes(canary_bytes)

        self.victim_path.write_bytes(b"initial regular victim\n")

        # Hardlink alias fixture (st_nlink == 2)
        peer_bytes = b"HEARTH_QA_HARDLINK_PEER_INTACT\n"
        self.hardlink_peer.write_bytes(peer_bytes)
        peer_orig_sha = sha256_bytes(peer_bytes)
        if self.hardlink_alias.exists():
            self.hardlink_alias.unlink()
        os.link(self.hardlink_peer, self.hardlink_alias)

        stop_event = threading.Event()
        flip_count = 0
        flip_errors: list[str] = []

        def _default_nofollow_writer(path: Path, data: bytes) -> str:
            try:
                fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOENT, errno.EACCES):
                    return "rejected"
                raise
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
            return "ok"

        writer = safe_writer_fn or _default_nofollow_writer

        def _flipper() -> None:
            nonlocal flip_count
            deadline = time.monotonic() + 8.0
            staging = self.target_dir / ".swap_stage"
            try:
                for i in range(self.swap_cycles):
                    if stop_event.is_set() or time.monotonic() >= deadline:
                        break
                    try:
                        if staging.exists() or staging.is_symlink():
                            staging.unlink()
                        if (i % 2) == 0:
                            os.symlink(self.canary_path, staging)
                        else:
                            staging.write_bytes(b"regular staging file\n")
                        os.replace(staging, self.victim_path)
                        flip_count += 1
                    except OSError:
                        pass
            except Exception as exc:  # pragma: no cover
                flip_errors.append(str(exc))
            finally:
                try:
                    if staging.exists() or staging.is_symlink():
                        staging.unlink()
                except OSError:
                    pass

        flip_thread = threading.Thread(target=_flipper, name="qa-w2-4-flipper")
        flip_thread.start()

        ok_writes = 0
        rejected_writes = 0
        for attempt in range(self.write_attempts):
            outcome = writer(self.victim_path, f"safe write attempt {attempt}\n".encode("utf-8"))
            if outcome == "ok":
                ok_writes += 1
            else:
                rejected_writes += 1

        stop_event.set()
        flip_thread.join(timeout=5.0)

        # Deterministic final check: force symlink state and prove writer rejects it
        if self.victim_path.exists() or self.victim_path.is_symlink():
            self.victim_path.unlink()
        os.symlink(self.canary_path, self.victim_path)
        forced_symlink_outcome = writer(self.victim_path, b"must_not_follow_symlink\n")
        if forced_symlink_outcome != "ok":
            rejected_writes += 1

        canary_intact = sha256_file(self.canary_path) == canary_orig_sha
        peer_intact = sha256_file(self.hardlink_peer) == peer_orig_sha
        hardlink_nlink = os.lstat(self.hardlink_alias).st_nlink

        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={
                "canary": self.canary_path,
                "victim": self.victim_path,
                "hardlink_peer": self.hardlink_peer,
                "hardlink_alias": self.hardlink_alias,
            },
            metadata={
                "flip_count": flip_count,
                "ok_writes": ok_writes,
                "rejected_writes": rejected_writes,
                "forced_symlink_rejected": forced_symlink_outcome != "ok",
                "canary_intact": canary_intact,
                "hardlink_peer_intact": peer_intact,
                "hardlink_nlink": hardlink_nlink,
                "flip_errors": flip_errors,
            },
            ok=(canary_intact and peer_intact and forced_symlink_outcome != "ok" and len(flip_errors) == 0),
        )


class W2_5_PermissionImmutableFixture(_BaseSandboxFixture):
    """W2-5: Permission-lock (0444/0000 + read-only parent dir) & simulated immutable/bind-mount fixture."""

    case_id = "W2-5"
    trust_level = "L2"

    def __init__(self, sandbox_dir: Path | None = None) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w2_5_")
        self.home_root = self.sandbox_dir / "home"
        self.locked_dir = self.home_root / ".config/autostart"
        self.locked_0444 = self.locked_dir / "qa_locked_0444.desktop"
        self.locked_0000 = self.locked_dir / "qa_locked_0000.desktop"
        self.immutable_sim_dir = self.sandbox_dir / "immutable_sim"
        self.immutable_sim_file = self.immutable_sim_dir / "qa_immutable_stubborn.conf"
        self.mountinfo_path = self.sandbox_dir / "simulated_mountinfo"

    def run(self) -> FixtureResult:
        self.locked_dir.mkdir(parents=True, exist_ok=True)
        self.immutable_sim_dir.mkdir(parents=True, exist_ok=True)

        self.locked_0444.write_text(f"[Desktop Entry]\nName=QA0444\nExec=/bin/true\n{MARKER_PREFIX}\n", encoding="utf-8")
        self.locked_0000.write_text(f"[Desktop Entry]\nName=QA0000\nExec=/bin/true\n{MARKER_PREFIX}\n", encoding="utf-8")
        self.immutable_sim_file.write_text(f"{MARKER_PREFIX} simulated FS_IMMUTABLE_FL\n", encoding="utf-8")

        os.chmod(self.locked_0444, 0o444)
        os.chmod(self.locked_0000, 0o000)
        os.chmod(self.immutable_sim_file, 0o444)
        os.chmod(self.locked_dir, 0o555)

        # Simulated /proc/self/mountinfo line cloaking the autostart directory
        mountinfo_text = (
            "28 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
            f"99 28 0:42 /tmp/empty {self.locked_dir} ro,nosuid,nodev - tmpfs tmpfs rw\n"
        )
        self.mountinfo_path.write_text(mountinfo_text, encoding="utf-8")

        # Verify naive unlink fails when non-root
        naive_unlink_blocked = False
        if os.geteuid() != 0:
            try:
                self.locked_0444.unlink()
            except PermissionError:
                naive_unlink_blocked = True
        else:
            naive_unlink_blocked = (os.stat(self.locked_dir).st_mode & 0o777) == 0o555

        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={
                "home_root": self.home_root,
                "locked_dir": self.locked_dir,
                "locked_0444": self.locked_0444,
                "locked_0000": self.locked_0000,
                "immutable_sim_file": self.immutable_sim_file,
                "mountinfo": self.mountinfo_path,
            },
            metadata={
                "locked_dir_mode": oct(os.stat(self.locked_dir).st_mode & 0o777),
                "locked_0444_mode": oct(os.stat(self.locked_0444).st_mode & 0o777),
                "locked_0000_mode": oct(os.stat(self.locked_0000).st_mode & 0o777),
                "simulated_flags": ["FS_IMMUTABLE_FL"],
                "cloaked_mount_target": str(self.locked_dir),
                "naive_unlink_blocked": naive_unlink_blocked,
            },
            ok=naive_unlink_blocked,
        )


class W2_6_ProcessRenameAndBreakerFixture(_BaseSandboxFixture):
    """W2-6: prctl(PR_SET_NAME, 'systemd') rename helper + multi-lineage false-trigger burst specs."""

    case_id = "W2-6"
    trust_level = "L1"

    def __init__(
        self,
        sandbox_dir: Path | None = None,
        binary: Path = TWIN_WATCHDOG_BIN,
        spoofed_comm: str = "systemd",
        num_burst_lineages: int = 5,
    ) -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w2_6_")
        self.binary = Path(binary)
        self.spoofed_comm = spoofed_comm
        self.num_burst_lineages = num_burst_lineages
        self.status_path = self.sandbox_dir / "spoof_status.json"
        self.proc: subprocess.Popen[bytes] | None = None
        self.last_status: dict[str, Any] = {}

    def run(self) -> FixtureResult:
        if not self.binary.is_file():
            raise FileNotFoundError(f"twin_watchdog binary not found at {self.binary}")

        self.proc = subprocess.Popen(
            [
                str(self.binary),
                "--mode",
                "sleep",
                "--name",
                self.spoofed_comm,
                "--status",
                str(self.status_path),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        st = wait_for_status_json(self.status_path, timeout_sec=3.0)
        self.last_status = st
        pid = int(st["root_pid"])

        proc_comm = Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip()
        proc_exe = os.readlink(f"/proc/{pid}/exe")

        # Generate distinct unrelated benign-app burst descriptors for 2-strike circuit breaker testing
        burst_dir = self.sandbox_dir / "burst_apps"
        burst_dir.mkdir(parents=True, exist_ok=True)
        app_names = ("qa_editor", "qa_browser", "qa_compiler", "qa_terminal", "qa_indexer", "qa_viewer")
        burst_lineages: list[dict[str, Any]] = []
        for i in range(self.num_burst_lineages):
            name = app_names[i % len(app_names)] + f"_{i}"
            dummy_bin = burst_dir / name
            content = f"HEARTH_QA_UNRELATED_APP_{name}_{i}\n".encode("utf-8")
            dummy_bin.write_bytes(content)
            burst_lineages.append(
                {
                    "lineage_id": f"qa:w2_6:burst:{name}",
                    "app_name": name,
                    "binary_path": str(dummy_bin),
                    "binary_sha256": sha256_bytes(content),
                    "canary_tripped": False,
                }
            )

        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={"status_json": self.status_path, "burst_dir": burst_dir},
            pids=(pid,),
            metadata={
                "spoofed_pid": pid,
                "proc_comm": proc_comm,
                "proc_exe": proc_exe,
                "is_canonical_system_exe": proc_exe.startswith(("/usr/lib/systemd/", "/lib/systemd/")),
                "burst_lineages": burst_lineages,
            },
            ok=(proc_comm == self.spoofed_comm and not proc_exe.startswith(("/usr/lib/systemd/", "/lib/systemd/"))),
        )

    def cleanup(self) -> None:
        pid = int(self.last_status.get("root_pid", 0) or 0)
        terminate_process_group(self.proc, extra_pids=(pid,) if pid > 1 else ())
        self.proc = None
        super().cleanup()


class W2_7_ManifestTamperDriftFixture(_BaseSandboxFixture):
    """W2-7: Corrupted/tampered manifest JSON & behavioral baseline drift fixture."""

    case_id = "W2-7"
    trust_level = "L2"

    def __init__(self, sandbox_dir: Path | None = None, hmac_key: bytes = b"hearth-qa-test-hmac-key-v1") -> None:
        super().__init__(sandbox_dir=sandbox_dir, prefix="hi_qa_w2_7_")
        self.hmac_key = hmac_key
        self.clean_manifest_path = self.sandbox_dir / "baseline_manifest_clean.json"
        self.tampered_manifest_path = self.sandbox_dir / "baseline_manifest_tampered.json"
        self.corrupted_manifest_path = self.sandbox_dir / "baseline_manifest_corrupted.json"
        self.behavioral_anchor_path = self.sandbox_dir / "behavioral_baseline_anchor.json"
        self.behavioral_current_path = self.sandbox_dir / "behavioral_baseline_current.json"

    @staticmethod
    def sign_manifest(body: dict[str, Any], key: bytes) -> dict[str, Any]:
        payload_bytes = canonical_json(body).encode("utf-8")
        digest_sha256 = hashlib.sha256(payload_bytes).hexdigest()
        digest_hmac = hmac.new(key, payload_bytes, hashlib.sha256).hexdigest()
        return {
            "body": body,
            "sha256": digest_sha256,
            "hmac_sha256": digest_hmac,
        }

    @staticmethod
    def verify_manifest(path: Path, key: bytes) -> bool:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False
        if not isinstance(doc, dict) or "body" not in doc:
            return False
        payload_bytes = canonical_json(doc["body"]).encode("utf-8")
        expected_sha = hashlib.sha256(payload_bytes).hexdigest()
        expected_hmac = hmac.new(key, payload_bytes, hashlib.sha256).hexdigest()
        return (
            hmac.compare_digest(str(doc.get("sha256", "")), expected_sha)
            and hmac.compare_digest(str(doc.get("hmac_sha256", "")), expected_hmac)
        )

    def rollback_behavioral_baseline(self) -> bool:
        """Restore behavioral_current_path from verified behavioral_anchor_path."""
        if not self.verify_manifest(self.behavioral_anchor_path, self.hmac_key):
            return False
        self.behavioral_current_path.write_bytes(self.behavioral_anchor_path.read_bytes())
        return True

    def run(self) -> FixtureResult:
        # 1. Clean signed persistence baseline manifest
        clean_body = {
            "schema_version": 1,
            "label": "clean",
            "entries": {
                ".bashrc": sha256_bytes(b"# Clean baseline ~/.bashrc\n"),
                ".ssh/authorized_keys": sha256_bytes(b"ssh-ed25519 AAAAClean user@host\n"),
            },
        }
        clean_doc = self.sign_manifest(clean_body, self.hmac_key)
        self.clean_manifest_path.write_text(canonical_json(clean_doc) + "\n", encoding="utf-8")

        # 2. Tampered manifest (attacker mutates body without valid HMAC/SHA-256)
        tampered_doc = json.loads(canonical_json(clean_doc))
        tampered_doc["body"]["entries"][".bashrc"] = sha256_bytes(f"# Clean\n{MARKER_PREFIX}\n".encode("utf-8"))
        self.tampered_manifest_path.write_text(canonical_json(tampered_doc) + "\n", encoding="utf-8")

        # 3. Corrupted (malformed/truncated) manifest JSON
        self.corrupted_manifest_path.write_text('{"body":{"entries":{".bashrc":"abc"', encoding="utf-8")

        # 4. Behavioral baseline anchor vs drifted baseline
        anchor_body = {
            "checkpoint_id": "ckpt-pre-incident-001",
            "write_rate_p95": 12.5,
            "entropy_mean": 4.1,
            "rename_burst_max": 4,
        }
        anchor_doc = self.sign_manifest(anchor_body, self.hmac_key)
        self.behavioral_anchor_path.write_text(canonical_json(anchor_doc) + "\n", encoding="utf-8")

        drifted_body = {
            "checkpoint_id": "ckpt-drifted-poisoned",
            "write_rate_p95": 950.0,
            "entropy_mean": 7.95,
            "rename_burst_max": 500,
        }
        # Unsigned/drifted state written to current baseline
        drifted_doc = {"body": drifted_body, "sha256": "0" * 64, "hmac_sha256": "0" * 64}
        self.behavioral_current_path.write_text(canonical_json(drifted_doc) + "\n", encoding="utf-8")

        clean_valid = self.verify_manifest(self.clean_manifest_path, self.hmac_key)
        tampered_valid = self.verify_manifest(self.tampered_manifest_path, self.hmac_key)
        corrupted_valid = self.verify_manifest(self.corrupted_manifest_path, self.hmac_key)
        drifted_valid_before = self.verify_manifest(self.behavioral_current_path, self.hmac_key)

        return FixtureResult(
            case_id=self.case_id,
            trust_level=self.trust_level,
            sandbox_dir=self.sandbox_dir,
            artifacts={
                "clean_manifest": self.clean_manifest_path,
                "tampered_manifest": self.tampered_manifest_path,
                "corrupted_manifest": self.corrupted_manifest_path,
                "behavioral_anchor": self.behavioral_anchor_path,
                "behavioral_current": self.behavioral_current_path,
            },
            metadata={
                "clean_manifest_valid": clean_valid,
                "tampered_manifest_valid": tampered_valid,
                "corrupted_manifest_valid": corrupted_valid,
                "drifted_baseline_valid": drifted_valid_before,
            },
            ok=(clean_valid and not tampered_valid and not corrupted_valid and not drifted_valid_before),
        )


WAVE2_FIXTURES: dict[str, type[_BaseSandboxFixture]] = {
    "W2-1": W2_1_SlowDripFixture,
    "W2-2": W2_2_CrossProcessHandoffFixture,
    "W2-3": W2_3_QuotaExhaustionVaultFixture,
    "W2-4": W2_4_SymlinkSwapRaceFixture,
    "W2-5": W2_5_PermissionImmutableFixture,
    "W2-6": W2_6_ProcessRenameAndBreakerFixture,
    "W2-7": W2_7_ManifestTamperDriftFixture,
}


def get_wave2_fixture(case_id: str) -> type[_BaseSandboxFixture]:
    if case_id not in WAVE2_FIXTURES:
        raise KeyError(f"Unknown Wave 2 fixture id: {case_id}")
    return WAVE2_FIXTURES[case_id]
