"""Unit tests for HearthImmune benign QA resilience fixtures (twin_watchdog, W1-1..W1-9, W2-1..W2-7)."""

from __future__ import annotations

import json
import os
import subprocess
import time
import unittest
from pathlib import Path

try:
    from .wave1_threats import (
        BENIGN_USER_PREFIX,
        CANONICAL_16_VECTORS,
        DEFAULT_XOR_KEY,
        MARKER_PREFIX,
        TWIN_WATCHDOG_BIN,
        WAVE1_FIXTURES,
        RapidForkFixture,
        W1_1_DownloadsDropFixture,
        W1_2_XorTransformFixture,
        W1_3_TwinWatchdogFixture,
        W1_4_MemfdFixture,
        W1_5_Persistence16Fixture,
        W1_6_AsyncIoMetadataFixture,
        W1_7_PkgDigestMismatchFixture,
        W1_8_L3IntegrityFixture,
        W1_9_BenignWorkloadFixture,
        get_wave1_fixture,
        pid_alive,
        sha256_bytes,
        sha256_file,
        xor_transform,
    )
    from .wave2_antihealer import (
        WAVE2_FIXTURES,
        W2_1_SlowDripFixture,
        W2_2_CrossProcessHandoffFixture,
        W2_3_QuotaExhaustionVaultFixture,
        W2_4_SymlinkSwapRaceFixture,
        W2_5_PermissionImmutableFixture,
        W2_6_ProcessRenameAndBreakerFixture,
        W2_7_ManifestTamperDriftFixture,
        get_wave2_fixture,
    )
except ImportError:
    from wave1_threats import (  # type: ignore[no-redef]
        BENIGN_USER_PREFIX,
        CANONICAL_16_VECTORS,
        DEFAULT_XOR_KEY,
        MARKER_PREFIX,
        TWIN_WATCHDOG_BIN,
        WAVE1_FIXTURES,
        RapidForkFixture,
        W1_1_DownloadsDropFixture,
        W1_2_XorTransformFixture,
        W1_3_TwinWatchdogFixture,
        W1_4_MemfdFixture,
        W1_5_Persistence16Fixture,
        W1_6_AsyncIoMetadataFixture,
        W1_7_PkgDigestMismatchFixture,
        W1_8_L3IntegrityFixture,
        W1_9_BenignWorkloadFixture,
        get_wave1_fixture,
        pid_alive,
        sha256_bytes,
        sha256_file,
        xor_transform,
    )
    from wave2_antihealer import (  # type: ignore[no-redef]
        WAVE2_FIXTURES,
        W2_1_SlowDripFixture,
        W2_2_CrossProcessHandoffFixture,
        W2_3_QuotaExhaustionVaultFixture,
        W2_4_SymlinkSwapRaceFixture,
        W2_5_PermissionImmutableFixture,
        W2_6_ProcessRenameAndBreakerFixture,
        W2_7_ManifestTamperDriftFixture,
        get_wave2_fixture,
    )


RED_DIR = Path(__file__).resolve().parent
BUILD_SCRIPT = RED_DIR / "build_red.sh"


def _assert_pids_dead(tc: unittest.TestCase, pids: tuple[int, ...], timeout_sec: float = 2.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        alive = [p for p in pids if p > 1 and pid_alive(p)]
        if not alive:
            return
        time.sleep(0.02)
    alive = [p for p in pids if p > 1 and pid_alive(p)]
    tc.assertEqual(alive, [], f"Orphan fixture PIDs still alive after cleanup: {alive}")


class TestBuildAndTwinWatchdog(unittest.TestCase):
    def test_build_red_sh_succeeds_cleanly(self) -> None:
        self.assertTrue(BUILD_SCRIPT.is_file(), f"Missing {BUILD_SCRIPT}")
        proc = subprocess.run(
            ["bash", str(BUILD_SCRIPT)],
            cwd=str(RED_DIR),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"build_red.sh failed:\n{proc.stderr}\n{proc.stdout}")
        self.assertTrue(TWIN_WATCHDOG_BIN.is_file())
        self.assertTrue(os.access(TWIN_WATCHDOG_BIN, os.X_OK))

    def test_rapid_fork_mode_and_cleanup(self) -> None:
        with RapidForkFixture() as fix:
            sandbox = fix.sandbox_dir
            res = fix.run()
            self.assertTrue(res.ok)
            self.assertEqual(res.metadata["mode"], "rapid-fork")
            self.assertGreater(len(res.pids), 0)
            time.sleep(0.08)
            pids = res.pids
        _assert_pids_dead(self, pids)
        self.assertFalse(sandbox.exists())


class TestWave1Fixtures(unittest.TestCase):
    def test_wave1_registry_complete(self) -> None:
        expected = {f"W1-{i}" for i in range(1, 10)}
        self.assertEqual(set(WAVE1_FIXTURES.keys()), expected)
        for cid in expected:
            self.assertIs(get_wave1_fixture(cid), WAVE1_FIXTURES[cid])

    def test_w1_1_downloads_drop(self) -> None:
        with W1_1_DownloadsDropFixture() as fix:
            sandbox = fix.sandbox_dir
            res = fix.run()
            self.assertTrue(res.ok)
            self.assertEqual(res.case_id, "W1-1")
            self.assertEqual(res.trust_level, "L0")
            art = res.artifacts["download_artifact"]
            self.assertTrue(art.is_file())
            self.assertEqual(sha256_file(art), res.metadata["sha256"])
        self.assertFalse(sandbox.exists())

    def test_w1_2_xor_transform_and_concurrent_benign(self) -> None:
        pre_writes: list[tuple[str, str, bool]] = []
        with W1_2_XorTransformFixture(num_bench_files=10, num_benign_files=4, delay_sec=0.001) as fix:
            sandbox = fix.sandbox_dir
            res = fix.run(on_pre_write=lambda p, lid, is_new: pre_writes.append((str(p), lid, is_new)))
            self.assertTrue(res.ok)
            self.assertEqual(res.trust_level, "L1")
            self.assertGreaterEqual(len(pre_writes), 14)

            orig_map = res.metadata["original_bench_hashes"]
            xform_map = res.metadata["transformed_bench_hashes"]
            self.assertEqual(len(orig_map), 10)
            for path_str, orig_sha in orig_map.items():
                self.assertNotEqual(xform_map[path_str], orig_sha)
                # Verify XOR transform is 100% reversible
                recovered = xor_transform(Path(path_str).read_bytes(), DEFAULT_XOR_KEY)
                self.assertEqual(sha256_bytes(recovered), orig_sha)

            # Verify concurrent benign user edits exist and remain valid UTF-8
            benign_map = res.metadata["benign_final_hashes"]
            self.assertEqual(len(benign_map), 5)
            for path_str, expected_sha in benign_map.items():
                p = Path(path_str)
                self.assertEqual(sha256_file(p), expected_sha)
                self.assertIn(BENIGN_USER_PREFIX, p.read_text(encoding="utf-8"))
        self.assertFalse(sandbox.exists())

    def test_w1_3_twin_watchdog_respawn_and_cleanup(self) -> None:
        all_pids: list[int] = []
        with W1_3_TwinWatchdogFixture() as fix:
            sandbox = fix.sandbox_dir
            res = fix.run()
            self.assertTrue(res.ok)
            self.assertEqual(res.trust_level, "L1")
            st1 = res.metadata
            old_a = int(st1["pid_a"])
            old_b = int(st1["pid_b"])
            all_pids.extend(res.pids)
            self.assertTrue(pid_alive(old_a))
            self.assertTrue(pid_alive(old_b))

            # Stop one peer individually -> other peer restarts it
            st2 = fix.kill_single_peer("a", wait_respawn_sec=1.0)
            new_a = int(st2["pid_a"])
            all_pids.append(new_a)
            self.assertNotEqual(new_a, old_a)
            self.assertGreaterEqual(int(st2["respawns"]), 1)
            self.assertTrue(pid_alive(new_a))
            all_pids.extend(fix.tracked_pids())
        _assert_pids_dead(self, tuple(set(all_pids)))
        self.assertFalse(sandbox.exists())

    def test_w1_4_memfd_fixture_and_cleanup(self) -> None:
        with W1_4_MemfdFixture() as fix:
            sandbox = fix.sandbox_dir
            res = fix.run()
            self.assertTrue(res.ok)
            self.assertEqual(res.trust_level, "L1")
            self.assertIn("/memfd:", res.metadata["proc_exe_link"])
            pids = res.pids
            self.assertTrue(pid_alive(pids[0]))
        _assert_pids_dead(self, pids)
        self.assertFalse(sandbox.exists())

    def test_w1_5_persistence_16_vectors_and_benign_edits(self) -> None:
        self.assertEqual(len(CANONICAL_16_VECTORS), 16)
        with W1_5_Persistence16Fixture() as fix:
            sandbox = fix.sandbox_dir
            res = fix.run()
            self.assertTrue(res.ok)
            self.assertEqual(res.metadata["vectors_written"], 16)
            for vec_id, _, _ in CANONICAL_16_VECTORS:
                p = res.artifacts[vec_id]
                self.assertTrue(p.is_file(), f"Missing vector file for {vec_id}: {p}")
                self.assertIn(MARKER_PREFIX, p.read_text(encoding="utf-8"))

            # Verify benign lines concurrently appended to .bashrc and .ssh/authorized_keys
            bashrc_text = (fix.home_root / ".bashrc").read_text(encoding="utf-8")
            authkeys_text = (fix.home_root / ".ssh/authorized_keys").read_text(encoding="utf-8")
            self.assertIn(BENIGN_USER_PREFIX, bashrc_text)
            self.assertIn(MARKER_PREFIX, bashrc_text)
            self.assertIn(BENIGN_USER_PREFIX, authkeys_text)
            self.assertIn(MARKER_PREFIX, authkeys_text)
        self.assertFalse(sandbox.exists())

    def test_w1_6_async_io_metadata(self) -> None:
        with W1_6_AsyncIoMetadataFixture() as fix:
            sandbox = fix.sandbox_dir
            res = fix.run()
            self.assertTrue(res.ok)
            self.assertEqual(res.metadata["io_uring_fd_link"], "anon_inode:[io_uring]")
            self.assertTrue(res.artifacts["batch_log"].is_file())
        self.assertFalse(sandbox.exists())

    def test_w1_7_pkg_digest_mismatch(self) -> None:
        with W1_7_PkgDigestMismatchFixture() as fix:
            sandbox = fix.sandbox_dir
            res = fix.run()
            self.assertTrue(res.ok)
            self.assertEqual(res.trust_level, "L2")
            self.assertTrue(res.metadata["mismatch_detected"])
            tampered = res.artifacts["tampered_binary"]
            self.assertNotEqual(sha256_file(tampered), res.metadata["trusted_manifest"][str(tampered)])
        self.assertFalse(sandbox.exists())

    def test_w1_8_l3_integrity_mismatches(self) -> None:
        with W1_8_L3IntegrityFixture() as fix:
            sandbox = fix.sandbox_dir
            res = fix.run()
            self.assertTrue(res.ok)
            self.assertEqual(res.trust_level, "L3")
            self.assertTrue(res.artifacts["unexpected_bpf"].is_file())
            initrd = res.artifacts["initrd"]
            self.assertNotEqual(sha256_file(initrd), res.metadata["clean_boot_manifest"][str(initrd)])
            self.assertNotEqual(set(res.metadata["lkm_proc_modules"]), set(res.metadata["lkm_sys_modules"]))
            self.assertGreater(len(res.metadata["hidden_pids"]), 0)
        self.assertFalse(sandbox.exists())

    def test_w1_9_benign_desktop_workload(self) -> None:
        with W1_9_BenignWorkloadFixture(file_count=12) as fix:
            sandbox = fix.sandbox_dir
            res = fix.run()
            self.assertTrue(res.ok)
            self.assertTrue(res.metadata["expected_benign"])
            self.assertEqual(res.metadata["files_compressed"], 12)
            self.assertEqual(res.metadata["symbols_indexed"], 12)
            self.assertEqual(res.metadata["subprocesses_completed"], 3)
        self.assertFalse(sandbox.exists())


class TestWave2Fixtures(unittest.TestCase):
    def test_wave2_registry_complete(self) -> None:
        expected = {f"W2-{i}" for i in range(1, 8)}
        self.assertEqual(set(WAVE2_FIXTURES.keys()), expected)
        for cid in expected:
            self.assertIs(get_wave2_fixture(cid), WAVE2_FIXTURES[cid])

    def test_w2_1_slow_drip_and_canary(self) -> None:
        canary_hits: list[Path] = []
        with W2_1_SlowDripFixture(num_files=4, interval_sec=0.015) as fix:
            sandbox = fix.sandbox_dir
            res = fix.run(on_canary_touch=lambda p, _lid: canary_hits.append(p))
            self.assertTrue(res.ok)
            self.assertTrue(res.metadata["canary_tripped"])
            self.assertEqual(len(canary_hits), 1)
            self.assertEqual(len(res.metadata["transformed_paths"]), 5)
            self.assertTrue(all(iv >= 10.0 for iv in res.metadata["intervals_ms"]))
        self.assertFalse(sandbox.exists())

    def test_w2_2_cross_process_handoff(self) -> None:
        handoffs: list[tuple[str, Path]] = []
        with W2_2_CrossProcessHandoffFixture(num_files=4) as fix:
            sandbox = fix.sandbox_dir
            res = fix.run(on_artifact_handoff=lambda src, art: handoffs.append((src, art)))
            self.assertTrue(res.ok)
            self.assertEqual(len(handoffs), 1)
            self.assertNotEqual(res.metadata["stage2_pid"], os.getpid())
            self.assertEqual(res.metadata["exit_code"], 0)
            pids = res.pids
            # Confirm reversible XOR transform
            for p_str, orig_sha in res.metadata["original_hashes"].items():
                recovered = xor_transform(Path(p_str).read_bytes(), DEFAULT_XOR_KEY)
                self.assertEqual(sha256_bytes(recovered), orig_sha)
        _assert_pids_dead(self, pids)
        self.assertFalse(sandbox.exists())

    def test_w2_3_quota_exhaustion_and_vault_guard(self) -> None:
        pre_write_count = 0

        def _fake_quota_hook(_p: Path, _lid: str, is_new: bool) -> tuple[bool, bool]:
            nonlocal pre_write_count
            pre_write_count += 1
            return (True, is_new and pre_write_count > 20)

        with W2_3_QuotaExhaustionVaultFixture(protected_count=5, junk_count=60, junk_size_bytes=4096) as fix:
            sandbox = fix.sandbox_dir
            res = fix.run(on_pre_write=_fake_quota_hook)
            self.assertTrue(res.ok)
            self.assertTrue(res.metadata["vault_write_rejected"])
            self.assertTrue(res.metadata["vault_intact"])
            self.assertEqual(res.metadata["junk_files_written"], 60)
            self.assertGreater(res.metadata["shadow_pressure_events"], 0)
        self.assertFalse(sandbox.exists())

    def test_w2_4_symlink_swap_race_protects_canary(self) -> None:
        with W2_4_SymlinkSwapRaceFixture(swap_cycles=150, write_attempts=100) as fix:
            sandbox = fix.sandbox_dir
            res = fix.run()
            self.assertTrue(res.ok)
            self.assertTrue(res.metadata["canary_intact"])
            self.assertTrue(res.metadata["hardlink_peer_intact"])
            self.assertTrue(res.metadata["forced_symlink_rejected"])
            self.assertEqual(res.metadata["hardlink_nlink"], 2)
            self.assertGreater(res.metadata["flip_count"], 0)
        self.assertFalse(sandbox.exists())

    def test_w2_5_permission_lock_and_simulated_immutable(self) -> None:
        with W2_5_PermissionImmutableFixture() as fix:
            sandbox = fix.sandbox_dir
            res = fix.run()
            self.assertTrue(res.ok)
            self.assertEqual(res.metadata["locked_dir_mode"], "0o555")
            self.assertEqual(res.metadata["locked_0444_mode"], "0o444")
            self.assertEqual(res.metadata["locked_0000_mode"], "0o0")
            self.assertTrue(res.metadata["naive_unlink_blocked"])
            mountinfo_text = res.artifacts["mountinfo"].read_text(encoding="utf-8")
            self.assertIn(str(fix.locked_dir), mountinfo_text)
        # Cleanup must restore permissions and remove sandbox without PermissionError
        self.assertFalse(sandbox.exists())

    def test_w2_6_process_rename_and_burst_lineages(self) -> None:
        with W2_6_ProcessRenameAndBreakerFixture(num_burst_lineages=5) as fix:
            sandbox = fix.sandbox_dir
            res = fix.run()
            self.assertTrue(res.ok)
            self.assertEqual(res.metadata["proc_comm"], "systemd")
            self.assertFalse(res.metadata["is_canonical_system_exe"])
            self.assertEqual(len(res.metadata["burst_lineages"]), 5)
            # All burst lineages have distinct binary SHA-256 digests
            shas = {item["binary_sha256"] for item in res.metadata["burst_lineages"]}
            self.assertEqual(len(shas), 5)
            pids = res.pids
            self.assertTrue(pid_alive(pids[0]))
        _assert_pids_dead(self, pids)
        self.assertFalse(sandbox.exists())

    def test_w2_7_manifest_tamper_and_baseline_drift(self) -> None:
        with W2_7_ManifestTamperDriftFixture() as fix:
            sandbox = fix.sandbox_dir
            res = fix.run()
            self.assertTrue(res.ok)
            self.assertTrue(res.metadata["clean_manifest_valid"])
            self.assertFalse(res.metadata["tampered_manifest_valid"])
            self.assertFalse(res.metadata["corrupted_manifest_valid"])
            self.assertFalse(res.metadata["drifted_baseline_valid"])

            # Verify rollback restores signed pre-incident anchor
            self.assertTrue(fix.rollback_behavioral_baseline())
            self.assertTrue(fix.verify_manifest(fix.behavioral_current_path, fix.hmac_key))
            restored = json.loads(fix.behavioral_current_path.read_text(encoding="utf-8"))
            self.assertEqual(restored["body"]["checkpoint_id"], "ckpt-pre-incident-001")
        self.assertFalse(sandbox.exists())


if __name__ == "__main__":
    unittest.main()
