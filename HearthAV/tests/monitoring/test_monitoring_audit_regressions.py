#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Empirical regression tests for Worker 4 monitoring & response audit fixes (H16-H22, M-Mon1..M-Mon4)."""

from __future__ import annotations

import errno
import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401

import behavior as bh
import deception
import events
import guard
import hearth_mesh
import hearth_mesh_bridge as bridge
import hearth_mesh_rules as rules
import mem_inspector
import mem_inspector_rules as mem_rules
import monitor
import preferences
import preservation
import proc_inspect as pi
import proc_inspect_rules as pir
import proc_inspect_vocab as piv
import response
import scanner
import vault


class TestAuditRegressions(unittest.TestCase):
    def test_h16_process_review_rule_id_reaches_mesh_ingest(self) -> None:
        ingested: list[rules.MeshObservation] = []

        class _FakeMesh:
            learning_frozen = False

            def ingest(self, obs: rules.MeshObservation) -> rules.MeshVerdict:
                ingested.append(obs)
                return rules.MeshVerdict(
                    response_level=1,
                    log_e_total=1.0,
                    active_planes=(obs.plane,),
                    tactic_count=1,
                    rule_id="mesh.observed",
                    cues=(),
                    learning_frozen=False,
                )

        mon = SimpleNamespace(mesh=_FakeMesh())

        def _emit(level, subject, reason, **kw):
            bridge.dispatch_monitor_signal(
                mon, level, subject, reason, kw.get("rule_id"), context=kw.get("context")
            )

        procs = bh.Processes(_emit, downloads=())
        with patch.object(bh, "_process_exe_context", return_value=""):
            procs._emit_process_review(
                "/proc/4242", "/usr/bin/python3", "4242",
                "Reflective ELF detected", "mem.reflective_elf",
            )
            procs._emit_process_review(
                "/proc/4243", "/usr/bin/nc", "4243",
                "Remote stdio redirection", "process.remote_stdio",
            )
        self.assertEqual(len(ingested), 2)

        # Fallback to context["rule_id"] when explicit rule_id kwarg is omitted/None.
        bridge.dispatch_monitor_signal(
            mon, "review", "/usr/bin/python3", "Reflective ELF (PID 4244)",
            None, context={"rule_id": "mem.reflective_elf", "pid": 4244},
        )
        self.assertEqual(len(ingested), 3)
        self.assertEqual(ingested[2].plane, rules.PLANE_MEMORY)

    def test_h17_csprng_checkpoint_key_rejects_forged_uid_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            k1 = bridge.load_or_create_checkpoint_key(state)
            self.assertEqual(len(k1), 32)
            key_path = state / "hearth_mesh_v2.key"
            self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)
            k2 = bridge.load_or_create_checkpoint_key(state)
            self.assertEqual(k1, k2)

            uid_key = hashlib.sha256(f"hmesh-v2:{os.getuid()}".encode("ascii")).digest()
            self.assertNotEqual(k1, uid_key)

            src = hearth_mesh.HearthMeshEngine(mode="adaptive")
            src.ingest(rules.MeshObservation(
                ts_ns=rules.mesh_boottime_ns(),
                plane=rules.PLANE_KERNEL,
                tactic=rules.TAC_CREDENTIAL,
                e_value=4.5,
                pid=9911,
                start_ns=9911,
                lineage_id=9911,
                cause_key=77001,
            ))
            ckpt = state / "hearth_mesh_v2.ckpt"
            self.assertTrue(src.save_checkpoint_file(ckpt, uid_key))

            dst = hearth_mesh.HearthMeshEngine(mode="adaptive")
            self.assertFalse(bridge.load_monitor_checkpoint(dst, ckpt, k1))

            # Tampered permissions (group-readable) must not be trusted.
            key_path.chmod(0o644)
            k_bad = bridge.load_or_create_checkpoint_key(state)
            self.assertNotEqual(k_bad, k1)
            self.assertEqual(len(k_bad), 32)

    def test_h18_drain_propagates_definitions_changed_without_claiming(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            state = home / ".local/state/hearthav"
            target = home / "Downloads" / "sample.bin"
            target.parent.mkdir(parents=True)
            target.write_bytes(b"inert")
            target.chmod(0o600)
            cfg = preferences.DEFAULTS | {"auto_quarantine": True}
            with (
                patch.object(events, "STATE", state),
                patch.object(scanner, "STATE", state),
                patch.object(preferences, "STATE", state),
                patch.object(vault, "STATE", state),
                patch.object(vault, "VAULT", state / "quarantine"),
                patch.object(vault, "HOME", home),
                patch.object(scanner, "HOME", home),
                patch.object(guard, "health", return_value={"healthy": True, "unit_checks_pending": False}),
            ):
                log = events.Log()
                try:
                    preferences.save(cfg, log)
                    sha = hashlib.sha256(b"inert").hexdigest()
                    log.emit("match", target, "ClamAV · Test.Inert", sha)
                    ev_id = log.db.execute("SELECT id FROM events WHERE level='match' LIMIT 1").fetchone()[0]
                    now = int(time.time())
                    with log.db as db:
                        db.execute("CREATE TABLE IF NOT EXISTS responses (event_id INTEGER PRIMARY KEY, created INTEGER, claimed INTEGER)")
                        db.execute("INSERT INTO responses(event_id, created, claimed) VALUES (?, ?, 0)", (ev_id, now))
                    eng = SimpleNamespace(info={"db_time": now})
                    with patch.object(response, "handle", side_effect=response.DefinitionsChanged("db updated")):
                        with self.assertRaises(response.DefinitionsChanged):
                            response.drain(log, eng, [ev_id])
                    claimed = log.db.execute("SELECT claimed FROM responses WHERE event_id=?", (ev_id,)).fetchone()[0]
                    self.assertEqual(claimed, 0)
                finally:
                    log.close()

    def test_h19_deception_credential_read_is_verified_trap(self) -> None:
        obs = bridge.observation_from_alert(
            "deception.credential_read",
            "A decoy credential was read (PID 5123)",
            ts_ns=100 * 1_000_000_000,
        )
        self.assertIsNotNone(obs)
        assert obs is not None
        self.assertEqual(obs.e_value, 8.5)
        self.assertTrue(obs.verified_trap)

    def test_h20_deception_attribution_pid_reuse_and_ttl(self) -> None:
        mgr = object.__new__(deception.DeceptionManager)
        mgr.emit = lambda *a, **kw: None
        mgr.last_attributed_pid = None
        mgr._attributed_proc = None

        with (
            patch.object(deception, "_read_proc_start_ticks", return_value=11111),
            patch.object(deception.time, "monotonic", return_value=100.0),
        ):
            mgr._emit_signal("deception.active_trap", "peer", "Active socket trap", {},
                             pid=7777, expected_start=11111)

        # Within 30s TTL: returns (pid, starttime_ticks).
        self.assertEqual(mgr.recent_attributed_proc(120.0), (7777, 11111))
        self.assertEqual(mgr.last_attributed_pid, 7777)
        with patch.object(bridge, "read_proc_start_ticks", return_value=11111):
            self.assertEqual(bridge.recent_attributed_proc(mgr, 120.0), (7777, 11111))
        with patch.object(bridge, "read_proc_start_ticks", return_value=22222):
            self.assertIsNone(bridge.recent_attributed_proc(mgr, 120.0))

        # After 30s TTL: expired -> None and no fallback in dispatch_monitor_signal.
        self.assertIsNone(mgr.recent_attributed_proc(131.0))
        seen_pids: list[int] = []

        class _Mesh:
            def ingest(self, obs):
                seen_pids.append(obs.pid)
                return rules.MeshVerdict(response_level=0, rule_id="mesh.ok")

        mon = SimpleNamespace(mesh=_Mesh(), deception=mgr)
        with patch.object(deception.time, "monotonic", return_value=200.0):
            bridge.dispatch_monitor_signal(mon, "review", "Trap", "read (PID 7777)", "deception.credential_read")
        self.assertEqual(seen_pids, [0])

        # PID-reuse check in Processes._dispatch_immune_observation.
        observed: list[list[float]] = []
        procs = bh.Processes(lambda *a, **kw: None, downloads=())
        procs.immune_observer = lambda _ident, _lin, vec16, _dt, _clean: observed.append(vec16)
        areas = SimpleNamespace(count=1, wx=False, anonymous=False)
        procs.immune_context = lambda: (0.0, 0.0, (7777, 11111), False)
        procs._pending_immune_obs[("7777", b"22222", "/usr/bin/app")] = ([0.0] * 12, 1.0, True, False, 0)
        procs._dispatch_immune_observation(("7777", b"22222", "/usr/bin/app"), "/proc/7777", "/usr/bin/app", "7777", areas, set(), {})
        self.assertEqual(observed[-1][15], 0.0)  # mismatch starttime -> NOT attributed

        procs._pending_immune_obs[("7777", b"11111", "/usr/bin/app")] = ([0.0] * 12, 1.0, True, False, 0)
        procs._dispatch_immune_observation(("7777", b"11111", "/usr/bin/app"), "/proc/7777", "/usr/bin/app", "7777", areas, set(), {})
        self.assertGreaterEqual(observed[-1][15], 0.90)  # matching starttime -> attributed

    @staticmethod
    def _trap_monitor():
        """Observe both response paths with inert callbacks and a synthetic PID."""
        mon = monitor.Monitor.__new__(monitor.Monitor)
        mon.log = Mock()
        mon.lost_evidence = Mock()
        mon.immune = SimpleNamespace(
            shadow=Mock(), handle_signal=Mock(return_value=SimpleNamespace(status=None)),
        )
        mon.mesh = SimpleNamespace(
            mode="adaptive",
            ingest=Mock(return_value=rules.MeshVerdict(response_level=3, rule_id="mesh.r3_corroborated")),
        )
        mon.deception = SimpleNamespace(
            last_attributed_pid=7777, recent_attributed_proc=Mock(return_value=(7777, 333)),
        )
        return mon

    def test_trap_retains_alert_without_a_verified_live_process(self):
        for pair in (None, (), (7777,), (7777, 0), (7777, True), (7777, 332), (True, 333), ("7777", 333)):
            with self.subTest(pair=pair), patch.object(bridge, "read_proc_start_ticks", return_value=333):
                mon = self._trap_monitor()
                mon.deception.recent_attributed_proc.return_value = pair
                mon.emit("match", "Trap", "Major change (PID 7777)", rule_id="deception.major", context={"pid": 7777})
                mon.log.emit.assert_called_once()
                mon.lost_evidence.assert_called_once_with()
                obs = mon.mesh.ingest.call_args.args[0]
                self.assertEqual((obs.pid, obs.start_ns), (0, 0))
                self.assertTrue(obs.verified_trap)
                mon.immune.shadow.bind_baseline_paths.assert_not_called()
                mon.immune.handle_signal.assert_not_called()
        mon = self._trap_monitor()
        del mon.deception.recent_attributed_proc
        mon.emit("match", "Trap", "Major change (PID 7777)", rule_id="deception.major")
        self.assertEqual(mon.mesh.ingest.call_args.args[0].pid, 0)
        mon.immune.handle_signal.assert_not_called()

    def test_deduplicated_major_still_pauses_learning_without_a_second_response(self):
        mon = self._trap_monitor()
        mon.log.emit.return_value = False
        mon.emit("match", "Trap", "Major change", rule_id="deception.major")
        mon.lost_evidence.assert_called_once_with()
        mon.immune.handle_signal.assert_not_called()

    def test_one_trap_review_and_major_yield_one_observation_and_one_response(self):
        for rule, ticks, eligible in (
            ("deception.canary_mutation", None, False),
            ("deception.canary_mutation", 333, False),
            ("deception.active_trap", 333, True),
        ):
            mon = self._trap_monitor()
            mon.reviews = Mock()
            mon.deception = object.__new__(deception.DeceptionManager)
            mon.deception.emit = mon.emit
            with (
                self.subTest(rule=rule, ticks=ticks),
                patch.object(deception, "_read_proc_start_ticks", return_value=333),
                patch.object(bridge, "read_proc_start_ticks", return_value=333),
                patch.object(monitor.self_identity, "is_hearthav_process", return_value=False),
            ):
                mon.deception._emit_signal(
                    rule, "change", "trap", {"emit_major": True}, pid=7777, expected_start=ticks,
                )
            self.assertEqual(mon.log.emit.call_count, 2)
            mon.mesh.ingest.assert_called_once()
            obs = mon.mesh.ingest.call_args.args[0]
            self.assertEqual((obs.pid, obs.start_ns), (7777, 333) if eligible else (0, 0))
            self.assertEqual(mon.immune.handle_signal.call_count, int(eligible))
            if eligible:
                sig = mon.immune.handle_signal.call_args.args[0]
                self.assertEqual(sig.detector_sources, ("deception.major",))
                self.assertEqual(sig.tainted_paths, ())
                self.assertFalse(sig.corroborated or sig.canary_tripped)
                mon.immune.shadow.release_baseline_bindings.assert_called_once_with(sig.lineage_id)

    def test_peer_needs_multiple_bound_changes_and_a_deletion_to_authorize_eviction(self):
        first, second = Path("one.txt"), Path("two.md")
        version = Path(__file__).stat()
        for candidates, bound, strong in (
            ({first: None}, (first, first), False),
            ({first: None, second: version}, (first,), False),
            ({first: version, second: version}, (first, second), False),
            ({first: None, second: version}, (first, second), True),
            ({first: None, second: None}, (first, second), True),
        ):
            mon = self._trap_monitor()
            mon.burst = Mock()
            mon.processes = SimpleNamespace(recovery_paths=Mock(return_value=candidates))
            mon.immune.shadow.bind_baseline_paths.return_value = bound
            with (
                self.subTest(bound=bound, strong=strong),
                patch.object(bridge, "read_proc_start_ticks", return_value=333),
                patch.object(monitor.self_identity, "is_hearthav_process", return_value=False),
            ):
                mon._dispatch_immune_major()
                sig = mon.immune.handle_signal.call_args.args[0]
                self.assertIs(sig.corroborated, strong)
                self.assertIs(sig.canary_tripped, strong)
                mon.immune.shadow.release_baseline_bindings.assert_called_once_with(sig.lineage_id)

    def test_writer_window_must_survive_reading_the_earlier_copies(self):
        first, second = Path("one.txt"), Path("two.md")
        both = {first: None, second: Path(__file__).stat()}
        for later in ({}, {first: None}, {first: None, second: Path(__file__).stat()}):
            mon = self._trap_monitor()
            mon.burst = Mock()
            mon.processes = SimpleNamespace(recovery_paths=Mock(side_effect=[both, later]))
            mon.immune.shadow.bind_baseline_paths.return_value = tuple(both)
            with (
                self.subTest(available=len(later)),
                patch.object(bridge, "read_proc_start_ticks", return_value=333),
                patch.object(monitor.self_identity, "is_hearthav_process", return_value=False),
            ):
                mon._dispatch_immune_major()
            sig = mon.immune.handle_signal.call_args.args[0]
            self.assertFalse(sig.corroborated or sig.canary_tripped)
            mon.immune.shadow.release_baseline_bindings.assert_called_once_with(sig.lineage_id)

    def test_trap_rechecks_identity_before_each_response(self):
        for latest in (0, 334, 333):
            mon = self._trap_monitor()
            with (
                self.subTest(latest=latest),
                patch.object(bridge, "read_proc_start_ticks", side_effect=[333, latest]),
                patch.object(monitor.self_identity, "is_hearthav_process", return_value=False),
            ):
                bridge.dispatch_monitor_signal(mon, "match", "Trap", "Major change", "deception.major")
            obs = mon.mesh.ingest.call_args.args[0]
            self.assertEqual((obs.pid, obs.start_ns), (7777, 333))
            self.assertEqual(mon.immune.handle_signal.call_count, int(latest == 333))

        for ticks in ([333, 334], [333, 333, 334], [333, 333, 333]):
            mon = self._trap_monitor()
            with (
                self.subTest(ticks=ticks),
                patch.object(bridge, "read_proc_start_ticks", side_effect=ticks),
                patch.object(monitor.self_identity, "is_hearthav_process", return_value=False),
            ):
                mon._dispatch_immune_major()
            self.assertEqual(mon.immune.shadow.bind_baseline_paths.call_count, int(ticks[1] == 333))
            self.assertEqual(mon.immune.handle_signal.call_count, int(ticks[-1] == 333))

    def test_h21_proc_inspect_mem_mode_rule_id_and_memfd_scan_bytes(self) -> None:
        inspector = pi.ProcessInspector(oracle=piv.ProcessVocabOracle())
        self.assertTrue(hasattr(inspector, "_mem_lock"))

        # Validate direct FD read + hearthprobe.scan_bytes() signal dict parsing.
        with tempfile.TemporaryDirectory() as td:
            fake_exe = Path(td) / "dropper.bin"
            fake_exe.write_bytes(b"\x7fELFfake-payload")
            orig_open = os.open

            def _fake_open(path, flags, *args):
                if path == "/proc/9999/exe":
                    return orig_open(str(fake_exe), flags, *args)
                return orig_open(path, flags, *args)

            with (
                patch.object(os, "open", side_effect=_fake_open),
                patch.object(
                    pi.hearthprobe,
                    "scan_bytes",
                    return_value={"tier": "T4", "signals": [{"code": "elf.memfd_loader", "severity": 8.0}]},
                ) as sb,
            ):
                sha, hits, nbytes = inspector._scan_unique_exe(9999, "/memfd:stage2 (deleted)", "dev:ino:1")
            self.assertTrue(sha)
            self.assertEqual(nbytes, len(b"\x7fELFfake-payload"))
            sb.assert_called_once()
            self.assertEqual(hits, [{"tier": "T4", "code": "elf.memfd_loader"}])

        # Validate stream_deep_scan reads mem_read_mode, rule_id, and serializes _mem.
        active = 0
        max_active = 0
        cnt_lock = threading.Lock()

        def _fake_inspect_pid(pid: int):
            nonlocal active, max_active
            with cnt_lock:
                active += 1
                max_active = max(max_active, active)
            time.sleep(0.02)
            with cnt_lock:
                active -= 1
            return mem_rules.InspectionReport(
                pid=pid,
                exe="/usr/bin/python3",
                mem_read_mode="tier1_vm_readv",
                findings=[
                    mem_rules.MemFinding("mem.reflective_elf", "T1055", "high", "Reflective ELF", {})
                ],
            )

        me = os.getpid()
        stat_raw = Path(f"/proc/{me}/stat").read_text(encoding="utf-8", errors="replace")
        _, _, _, my_start = pi._parse_stat(stat_raw)
        n1 = pir.ProcessNode(
            pid=me, ppid=1, comm="python3", exe_path="/usr/bin/python3",
            state="S", kthread_flag=0, starttime_ticks=my_start, exe_dev_ino="k1",
        )
        n2 = pir.ProcessNode(
            pid=me, ppid=1, comm="python3", exe_path="/usr/bin/python3",
            state="S", kthread_flag=0, starttime_ticks=my_start, exe_dev_ino="k2",
        )
        snap = pi.SnapshotResult(nodes={1: n1, 2: n2}, children={}, ttft_ms=0.1, ptrace_limited=False, hearthd_present=False)
        with (
            patch.object(inspector, "_scan_unique_exe", return_value=("a" * 64, [], 10)),
            patch.object(inspector._mem, "inspect_pid", side_effect=_fake_inspect_pid),
        ):
            inspector.stream_deep_scan(snap, max_workers=2)
        self.assertEqual(max_active, 1)
        self.assertEqual(n1.mem_mode, "tier1_vm_readv")
        self.assertTrue(any(f.code == "mem.reflective_elf" for f in n1.findings))

    def test_h22_mem_inspector_fifo_nonblocking(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fifo = Path(td) / "no_writer.fifo"
            os.mkfifo(fifo, 0o600)
            ins = mem_inspector.LiveMemoryInspector()

            t0 = time.monotonic()
            findings, dyn = ins._scan_elf_fd_cached(str(fifo), str(fifo), is_volatile_image=False)
            self.assertEqual(findings, [])
            self.assertEqual(dyn, {})
            self.assertLess(time.monotonic() - t0, 1.0)

            # _inspect_interpreter_ram must not hang on a FIFO discovered in /proc/<pid>/fd.
            base = Path(td) / "proc"
            fd_dir = base / "fd"
            fd_dir.mkdir(parents=True)
            fake_link = fd_dir / "9"
            os.symlink(str(fifo), str(fake_link))
            orig_readlink = os.readlink

            def _fake_readlink(path):
                if str(path) == str(fake_link):
                    return "/memfd:sneaky"
                return orig_readlink(path)

            t1 = time.monotonic()
            with patch.object(os, "readlink", side_effect=_fake_readlink):
                ai_f, used = ins._inspect_interpreter_ram(os.getpid(), str(base), "/usr/bin/python3", [], -1)
            self.assertEqual(ai_f, [])
            self.assertFalse(used)
            self.assertLess(time.monotonic() - t1, 1.0)

            # _inspect_cow_text_vmas must not block if ref_path is a FIFO.
            vma = mem_rules.VmaEntry(0x1000, 0x2000, "r-xp", 0, "00:01", 99, str(fifo))
            t2 = time.monotonic()
            with (
                patch.object(mem_inspector, "_scan_pagemap_cow_contiguous", return_value=[0x1000]),
                patch.object(mem_inspector, "_vm_readv_pages", return_value=({0x1000: b"A" * 4096}, 0)),
            ):
                cow_f, _, diff_total, _, used_r = ins._inspect_cow_text_vmas(
                    os.getpid(), str(base), "/usr/bin/other", [vma], 3, False
                )
            self.assertTrue(used_r)
            self.assertEqual(diff_total, 0)
            self.assertEqual(len(cow_f), 1)
            self.assertLess(time.monotonic() - t2, 1.0)

    def test_m_mon1_preservation_mid_transfer_failure_leaves_no_partial(self) -> None:
        with tempfile.TemporaryDirectory(dir="/tmp") as td:
            base = Path(td)
            home = base / "home"
            docs = home / "Documents"
            out = base / "media"
            for d in (home, docs, out):
                d.mkdir(mode=0o700)
            (docs / "good.txt").write_bytes(b"good-data")
            (docs / "good.txt").chmod(0o600)
            (docs / "bad.txt").write_bytes(b"will-fail-mid-copy")
            (docs / "bad.txt").chmod(0o600)

            orig_transfer = preservation.transfer

            def _flaky_transfer(src, size, dst=None):
                if dst is not None and size == len(b"will-fail-mid-copy"):
                    os.write(dst, b"partial")
                    raise OSError(errno.EIO, "simulated mid-transfer failure")
                return orig_transfer(src, size, dst)

            with (
                patch.object(preservation, "account_home", return_value=home),
                patch.object(preservation, "trusted_parent", return_value=True),
                patch.object(preservation, "separate", return_value=None),
                patch.object(preservation, "transfer", side_effect=_flaky_transfer),
            ):
                row = preservation.create(out)
                snap = Path(row["snapshot"])
                self.assertEqual(row["gaps"], 1)
                self.assertFalse(row["complete"])
                self.assertEqual(row["files"], 1)
                self.assertEqual(row["bytes"], len(b"good-data"))
                self.assertFalse((snap / "Documents" / "bad.txt").exists())
                checked = preservation.verify(snap, row["manifest_sha256"])
                self.assertEqual(checked["files"], 1)
                self.assertEqual(checked["bytes"], len(b"good-data"))

    def test_m_mon2_mem_inspector_partial_readv_and_shared_rwx_digest(self) -> None:
        ins = mem_inspector.LiveMemoryInspector()
        addrs = [0x10000 + i * mem_rules.PAGE_SIZE for i in range(20)]
        page_map = {va: bytes([i + 1]) * mem_rules.PAGE_SIZE for i, va in enumerate(addrs)}
        vma = mem_rules.VmaEntry(addrs[0], addrs[-1] + mem_rules.PAGE_SIZE, "rwxp", 0, "00:00", 0, "")

        # Non-empty pdata with EFAULT from a later batch must still be hashed/processed.
        partial = {va: page_map[va] for va in addrs[:4]}
        with (
            patch.object(mem_inspector, "_collect_resident_pages", return_value=addrs),
            patch.object(mem_inspector, "_vm_readv_pages", return_value=(partial, errno.EFAULT)),
        ):
            digest = ins._compute_rwx_content_digest(os.getpid(), 3, [(vma.start, vma.end)])
        self.assertIsNotNone(digest)
        assert digest is not None
        self.assertEqual(len(digest), 16)

        with (
            patch.object(mem_inspector, "_collect_resident_pages", return_value=addrs),
            patch.object(mem_inspector, "_vm_readv_pages", return_value=(partial, errno.EFAULT)),
        ):
            _f, _has, _rwx, anon_dig, used_r = ins._inspect_anon_exec_vmas(os.getpid(), [vma], 3)
        self.assertTrue(used_r)
        self.assertTrue(anon_dig)

        # Full readable 20-page RWX VMA: both paths must produce identical stratified digests!
        with (
            patch.object(mem_inspector, "_collect_resident_pages", return_value=addrs),
            patch.object(mem_inspector, "_vm_readv_pages", side_effect=lambda _pid, req, _c, max_pages=256: ({va: page_map[va] for va in req}, 0)),
        ):
            d1 = ins._compute_rwx_content_digest(os.getpid(), 3, [(vma.start, vma.end)])
            _f2, _has2, _rwx2, d2, _u2 = ins._inspect_anon_exec_vmas(os.getpid(), [vma], 3)
        self.assertEqual(d1, d2)

    def test_m_mon3_proc_inspect_toctou_and_bounded_structural_read(self) -> None:
        # 1) Empty stat_raw2 at end of snapshot_tree loop rejects the PID.
        me = os.getpid()
        real_stat = Path(f"/proc/{me}/stat").read_bytes()
        calls = {"n": 0}
        orig_read_bounded = pi._read_bounded

        def _flaky_read_bounded(path, max_bytes=16384):
            if str(path) == f"/proc/{me}/stat":
                calls["n"] += 1
                return real_stat if calls["n"] == 1 else b""
            return orig_read_bounded(path, max_bytes)

        ins = pi.ProcessInspector(oracle=piv.ProcessVocabOracle())
        orig_scandir = os.scandir

        def _fake_scandir(path="."):
            if str(path) == "/proc":
                return [SimpleNamespace(name=str(me))]
            return orig_scandir(path)

        with (
            patch.object(os, "scandir", side_effect=_fake_scandir),
            patch.object(pi, "_read_bounded", side_effect=_flaky_read_bounded),
        ):
            snap = ins.snapshot_tree()
        self.assertNotIn(me, snap.nodes)

        # 2) stream_deep_scan skips a node whose starttime_ticks changed (PID reuse).
        node = pir.ProcessNode(
            pid=me, ppid=1, comm="python3", exe_path="/usr/bin/python3",
            state="S", kthread_flag=0, starttime_ticks=1, exe_dev_ino="reuse",
        )
        snap2 = pi.SnapshotResult(nodes={me: node}, children={}, ttft_ms=0.1, ptrace_limited=False, hearthd_present=False)
        with patch.object(ins, "_scan_unique_exe") as scan_mock:
            ins.stream_deep_scan(snap2, max_workers=1)
        scan_mock.assert_not_called()
        self.assertEqual(node.mem_mode, "gone")

        # 3) synthesize_structural_entry rejects symlink via O_NOFOLLOW.
        with tempfile.TemporaryDirectory() as td:
            real_f = Path(td) / "real.sh"
            real_f.write_bytes(b"#!/bin/sh\necho hi\n")
            sym = Path(td) / "sym.sh"
            os.symlink(str(real_f), str(sym))
            entry = piv.synthesize_structural_entry(str(sym))
            self.assertEqual(entry.tier, "E4")

    def test_m_mon4_deep_probe_immune_lock_concurrency(self) -> None:
        closed = threading.Event()
        races: list[str] = []

        class _FakeImmune:
            def __init__(self) -> None:
                self.preferences = {}

            def handle_signal(self, _sig):
                if closed.is_set():
                    races.append("called_after_close")
                time.sleep(0.002)
                return SimpleNamespace(status=None)

            def close(self) -> None:
                closed.set()

        fake_mesh = SimpleNamespace(mode="adaptive")
        mon = SimpleNamespace(immune=_FakeImmune(), mesh=fake_mesh)
        verdict = rules.MeshVerdict(
            response_level=3, log_e_total=4.0,
            active_planes=(rules.PLANE_KERNEL, rules.PLANE_MEMORY),
            tactic_count=2, rule_id="mesh.r3_corroborated", cues=(), learning_frozen=False,
        )
        obs = rules.MeshObservation(
            ts_ns=rules.mesh_boottime_ns(), plane=rules.PLANE_MEMORY,
            tactic=rules.TAC_EXECUTION, e_value=4.5, pid=os.getpid(), start_ns=1,
        )

        errors: list[BaseException] = []

        def _worker() -> None:
            try:
                for _ in range(25):
                    bridge.dispatch_mesh_immune_response(mon, verdict, obs)
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        def _toggler() -> None:
            try:
                for _ in range(15):
                    bridge.immune_set_prefs(mon, {"immune_heal": True})
                    time.sleep(0.001)
                bridge.immune_close(mon)
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        t1 = threading.Thread(target=_worker)
        t2 = threading.Thread(target=_toggler)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)
        self.assertEqual(errors, [])
        self.assertEqual(races, [])
        self.assertIsNone(mon.immune)


if __name__ == "__main__":
    unittest.main()
