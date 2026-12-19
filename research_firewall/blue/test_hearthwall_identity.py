#!/usr/bin/env python3
"""
Comprehensive Unit Test Suite for HearthWall Pillar B (H3 & H4):
Process-Lineage Cryptographic Socket Identity & Dual-Plane Cross-View Engine.
"""

from __future__ import annotations

import ctypes
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from hearthwall_identity import (
    Action,
    BpfProgType,
    CapClass,
    DaemonCap,
    ExecFlag,
    ExecInfo,
    Family,
    HW_SK_MAGIC,
    IdentityEngine,
    NetlinkProto,
    Proto,
    ProvTier,
    Reason,
    SensitiveFdKind,
    SockCreateFlag,
    SockFlag,
    SockType,
    Taint,
    UringOp,
    _HwSockIdentityC,
    sha256_prefix,
)


class TestABIAndMemoryBudget(unittest.TestCase):
    def test_128_byte_sock_identity_abi_and_12mib_slab(self) -> None:
        self.assertEqual(ctypes.sizeof(_HwSockIdentityC), 128)
        with IdentityEngine(seed_lo=1, seed_hi=2) as eng:
            self.assertEqual(eng.sock_identity_bytes, 128)
            self.assertLessEqual(eng.slab_bytes, 12 * 1024 * 1024)
            self.assertGreater(eng.slab_bytes, 0)

    def test_socket_magic_and_identity_fields(self) -> None:
        with IdentityEngine(seed_lo=42, seed_hi=99) as eng:
            sha = sha256_prefix("/usr/bin/curl")
            self.assertEqual(
                eng.register_task(
                    ExecInfo(
                        pid=2001,
                        start_time_ns=555_000,
                        uid=1000,
                        cgroup_id=88,
                        dev=7,
                        ino=12345,
                        binary_sha256_prefix=sha,
                        provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                        cap_class=CapClass.DEV_TOOL,
                    )
                ),
                0,
            )
            v = eng.check_socket_create(2001, 555_000, 0x1001, Family.AF_INET, SockType.SOCK_STREAM, Proto.TCP)
            self.assertTrue(v.allowed)
            sid = eng.get_sock_identity(0x1001)
            self.assertIsNotNone(sid)
            assert sid is not None
            self.assertEqual(sid.magic, HW_SK_MAGIC)
            self.assertEqual(sid.sock_cookie, 0x1001)
            self.assertEqual(sid.owner_pid, 2001)
            self.assertEqual(sid.owner_start_ns, 555_000)
            self.assertEqual(sid.cgroup_id, 88)
            self.assertEqual(sid.dev, 7)
            self.assertEqual(sid.ino, 12345)
            self.assertEqual(sid.binary_sha256_prefix, sha)
            self.assertEqual(sid.sock_gen_epoch, 1)
            self.assertEqual(sid.last_checked_epoch, 1)


class TestPIDReuseAndSystemDaemons(unittest.TestCase):
    def test_pid_reuse_race_immunity(self) -> None:
        with IdentityEngine(seed_lo=10, seed_hi=20) as eng:
            # Original legitimate process pid=5000, start_ns=1000
            eng.register_task(
                ExecInfo(
                    pid=5000,
                    start_time_ns=1000,
                    uid=1000,
                    cgroup_id=50,
                    ino=101,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/firefox"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            self.assertTrue(eng.check_socket_create(5000, 1000, 0xA001).allowed)
            self.assertTrue(eng.check_connect(5000, 1000, 50, 0xA001, "93.184.216.34", 443).allowed)
            v_ok = eng.check_sendmsg(5000, 1000, 50, 0xA001, False, 128)
            self.assertTrue(v_ok.allowed)
            self.assertTrue(v_ok.fast_path)

            # Original process exits; attacker reuses exact same PID=5000 with new start_ns=2000
            eng.on_exit(5000, 1000)
            eng.register_task(
                ExecInfo(
                    pid=5000,
                    start_time_ns=2000,
                    uid=1000,
                    cgroup_id=50,
                    ino=101,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/firefox"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            v_hijack = eng.check_sendmsg(5000, 2000, 50, 0xA001, False, 128)
            self.assertEqual(v_hijack.action, Action.SEVER_FLOW)
            self.assertEqual(v_hijack.reason, Reason.PID_REUSE_MISMATCH)

    def test_full_uid_coverage_including_system_daemons_and_root(self) -> None:
        with IdentityEngine(seed_lo=11, seed_hi=22) as eng:
            # uid=33 (www-data / nginx) compromised via memfd -> MUST BE BLOCKED (closes uid<1000 blind spot)
            eng.register_task(
                ExecInfo(
                    pid=330,
                    start_time_ns=100,
                    uid=33,
                    cgroup_id=33,
                    ino=333,
                    binary_sha256_prefix=sha256_prefix("memfd:payload"),
                    provenance_tier=ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD,
                    exec_flags=ExecFlag.MEMFD,
                )
            )
            self.assertTrue(eng.check_socket_create(330, 100, 0x3301).allowed)
            v_www = eng.check_connect(330, 100, 33, 0x3301, "198.51.100.10", 443)
            self.assertEqual(v_www.action, Action.DENY)
            self.assertEqual(v_www.reason, Reason.TAINT_MEMFD)

            # uid=104 (postgres) compromised post-connect via anon RWX mmap -> MUST BE SEVERED
            eng.register_task(
                ExecInfo(
                    pid=1040,
                    start_time_ns=200,
                    uid=104,
                    cgroup_id=104,
                    ino=444,
                    binary_sha256_prefix=sha256_prefix("/usr/lib/postgresql/postgres"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.SYSTEM_DAEMON,
                )
            )
            self.assertTrue(eng.check_socket_create(1040, 200, 0x1041).allowed)
            self.assertTrue(eng.check_connect(1040, 200, 104, 0x1041, "10.0.0.50", 5432).allowed)
            self.assertTrue(eng.check_sendmsg(1040, 200, 104, 0x1041, False, 64).allowed)
            eng.on_anon_exec_mmap(1040, 200)
            v_pg = eng.check_sendmsg(1040, 200, 104, 0x1041, False, 64)
            self.assertEqual(v_pg.action, Action.SEVER_FLOW)
            self.assertEqual(v_pg.reason, Reason.TAINT_ANON_EXEC_MMAP)

            # Clean untainted uid=0 sshd -> ALLOWED (0% benign breakage)
            eng.register_task(
                ExecInfo(
                    pid=800,
                    start_time_ns=300,
                    uid=0,
                    cgroup_id=80,
                    ino=800,
                    binary_sha256_prefix=sha256_prefix("/usr/sbin/sshd"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.SYSTEM_DAEMON,
                )
            )
            self.assertTrue(eng.check_socket_create(800, 300, 0x8001).allowed)
            self.assertTrue(eng.check_connect(800, 300, 80, 0x8001, "192.0.2.15", 22).allowed)
            self.assertTrue(eng.check_sendmsg(800, 300, 80, 0x8001, False, 512).allowed)


class TestLineageLaunderingAndInterpreters(unittest.TestCase):
    def test_lineage_laundering_browser_bash_env_curl(self) -> None:
        """browser (tainted) -> bash -> env -> /usr/bin/curl (Tier-0) MUST retain ancestor taint."""
        with IdentityEngine(seed_lo=101, seed_hi=202) as eng:
            # Step 1: Browser acquires Downloads/exploit taint
            eng.register_task(
                ExecInfo(
                    pid=1001,
                    start_time_ns=10_000,
                    uid=1000,
                    cgroup_id=10,
                    ino=100,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/firefox"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.WEB_BROWSER,
                )
            )
            eng.on_taint_add(1001, 10_000, Taint.DOWNLOADS)
            st1 = eng.get_task_state(1001, 10_000)
            assert st1 is not None

            # Step 2: fork -> exec /bin/bash -c ...
            self.assertEqual(eng.on_fork(1001, 10_000, 1002, 20_000), 0)
            bash_flags = eng.classify_interpreter_env("/bin/bash", "-c", "")
            eng.on_exec(
                ExecInfo(
                    pid=1002,
                    start_time_ns=20_000,
                    uid=1000,
                    cgroup_id=10,
                    ino=200,
                    binary_sha256_prefix=sha256_prefix("/bin/bash"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    exec_flags=bash_flags,
                )
            )
            st2 = eng.get_task_state(1002, 20_000)
            assert st2 is not None
            self.assertNotEqual(st2["lineage_hash"], st1["lineage_hash"])
            self.assertEqual(st2["gen_epoch"], 2)
            self.assertIn(Taint.DOWNLOADS, st2["ancestor_taint"])
            self.assertIn(Taint.UNVERIFIED_SCRIPT, st2["taint_mask"])

            # Step 3: fork -> exec /usr/bin/env
            self.assertEqual(eng.on_fork(1002, 20_000, 1003, 30_000), 0)
            eng.on_exec(
                ExecInfo(
                    pid=1003,
                    start_time_ns=30_000,
                    uid=1000,
                    cgroup_id=10,
                    ino=300,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/env"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            st3 = eng.get_task_state(1003, 30_000)
            assert st3 is not None
            self.assertNotEqual(st3["lineage_hash"], st2["lineage_hash"])

            # Step 4: exec /usr/bin/curl (clean Tier-0 binary attempting to launder taint!)
            eng.on_exec(
                ExecInfo(
                    pid=1003,
                    start_time_ns=30_000,
                    uid=1000,
                    cgroup_id=10,
                    ino=400,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/curl"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.DEV_TOOL,
                )
            )
            st4 = eng.get_task_state(1003, 30_000)
            assert st4 is not None
            self.assertEqual(st4["gen_epoch"], 3)
            self.assertNotEqual(st4["lineage_hash"], st3["lineage_hash"])
            self.assertIn(Taint.DOWNLOADS, st4["ancestor_taint"])
            self.assertIn(Taint.UNVERIFIED_SCRIPT, st4["ancestor_taint"])

            # Curl tries external egress -> MUST FAIL with LINEAGE_TAINTED!
            self.assertTrue(eng.check_socket_create(1003, 30_000, 0xC001).allowed)
            v = eng.check_connect(1003, 30_000, 10, 0xC001, "203.0.113.5", 443)
            self.assertEqual(v.action, Action.DENY)
            self.assertEqual(v.reason, Reason.LINEAGE_TAINTED)
            self.assertIn(Taint.DOWNLOADS, v.effective_taint)
            self.assertIn(Taint.UNVERIFIED_SCRIPT, v.effective_taint)

    def test_20_hop_exec_laundering_chain(self) -> None:
        with IdentityEngine(seed_lo=303, seed_hi=404) as eng:
            eng.register_task(
                ExecInfo(
                    pid=7000,
                    start_time_ns=1000,
                    uid=1000,
                    cgroup_id=70,
                    ino=70,
                    binary_sha256_prefix=sha256_prefix("/tmp/dropper"),
                    provenance_tier=ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD,
                    exec_flags=ExecFlag.TMP_OR_SHM_PATH,
                )
            )
            prev_hash = eng.get_task_state(7000, 1000)["lineage_hash"]
            for hop in range(1, 21):
                eng.on_exec(
                    ExecInfo(
                        pid=7000,
                        start_time_ns=1000,
                        uid=1000,
                        cgroup_id=70,
                        ino=1000 + hop,
                        binary_sha256_prefix=sha256_prefix(f"/usr/bin/helper_{hop}"),
                        provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    )
                )
                st = eng.get_task_state(7000, 1000)
                assert st is not None
                self.assertEqual(st["gen_epoch"], 1 + hop)
                self.assertNotEqual(st["lineage_hash"], prev_hash)
                prev_hash = st["lineage_hash"]

            self.assertTrue(eng.check_socket_create(7000, 1000, 0x7001).allowed)
            v = eng.check_connect(7000, 1000, 70, 0x7001, "198.51.100.99", 443)
            self.assertEqual(v.action, Action.DENY)
            self.assertEqual(v.reason, Reason.LINEAGE_TAINTED)

    def test_interpreters_and_env_inject_all_7_languages(self) -> None:
        cases = [
            ("/usr/bin/python3", "-c", "", Taint.UNVERIFIED_SCRIPT, True),
            ("/bin/bash", "/dev/stdin", "", Taint.UNVERIFIED_SCRIPT, True),
            ("/bin/sh", "/tmp/evil.sh", "", Taint.UNVERIFIED_SCRIPT | Taint.DOWNLOADS, False),
            ("/usr/bin/node", "/home/u/Downloads/x.js", "", Taint.UNVERIFIED_SCRIPT | Taint.DOWNLOADS, False),
            ("/usr/bin/perl", "", "PERL5OPT=-MNet::HTTP", Taint.ENV_INJECT, True),
            ("/usr/bin/ruby", "", "LD_PRELOAD=/tmp/h.so", Taint.LD_PRELOAD, True),
            ("/usr/bin/php", "", "PHP_INI_SCAN_DIR=/tmp/ini", Taint.ENV_INJECT, True),
            ("/usr/bin/python3", "/opt/app/run.py", "PYTHONPATH=/tmp/evil", Taint.ENV_INJECT, True),
            ("/usr/bin/node", "/opt/app/s.js", "NODE_OPTIONS=--require=/tmp/x.js", Taint.ENV_INJECT, True),
            ("/bin/bash", "/opt/app/s.sh", "BASH_ENV=/tmp/inject.sh", Taint.ENV_INJECT, True),
        ]
        with IdentityEngine(seed_lo=505, seed_hi=606) as eng:
            for idx, (binary, script, env_csv, expected_taint, lo_ok) in enumerate(cases, start=1):
                pid = 6000 + idx
                flags = eng.classify_interpreter_env(binary, script, env_csv)
                eng.register_task(
                    ExecInfo(
                        pid=pid,
                        start_time_ns=idx * 1000,
                        uid=1000,
                        cgroup_id=60,
                        ino=600 + idx,
                        binary_sha256_prefix=sha256_prefix(binary),
                        provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                        exec_flags=flags,
                    )
                )
                st = eng.get_task_state(pid, idx * 1000)
                assert st is not None
                self.assertEqual(st["taint_mask"] & expected_taint, expected_taint, msg=f"case {binary} {script} {env_csv}")

                # External egress MUST FAIL
                c_ext = 0x6000 + idx * 2
                self.assertTrue(eng.check_socket_create(pid, idx * 1000, c_ext).allowed)
                v_ext = eng.check_connect(pid, idx * 1000, 60, c_ext, "93.184.216.34", 443)
                self.assertEqual(v_ext.action, Action.DENY, msg=f"external must fail for {binary}")

                # Loopback-only check (allowed for inline/env dev scripts without Downloads taint)
                c_lo = 0x6000 + idx * 2 + 1
                self.assertTrue(eng.check_socket_create(pid, idx * 1000, c_lo).allowed)
                v_lo = eng.check_connect(pid, idx * 1000, 60, c_lo, "127.0.0.1", 8080)
                if lo_ok:
                    self.assertTrue(v_lo.allowed, msg=f"loopback should be exempt for {binary}")
                else:
                    self.assertEqual(v_lo.action, Action.DENY)

            # Benign verified script in developer repo -> ALLOWED on external egress (0% breakage)
            clean_flags = eng.classify_interpreter_env("/usr/bin/python3", "/home/dev/project/client.py", "HOME=/home/dev,PATH=/usr/bin")
            eng.register_task(
                ExecInfo(
                    pid=6999,
                    start_time_ns=999_000,
                    uid=1000,
                    cgroup_id=60,
                    ino=6999,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/python3"),
                    interpreter_script_hash=0xABCDEF1234567890,
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.DEV_TOOL,
                    exec_flags=clean_flags,
                )
            )
            self.assertTrue(eng.check_socket_create(6999, 999_000, 0x6999).allowed)
            v_clean = eng.check_connect(6999, 999_000, 60, 0x6999, "140.82.121.4", 443)
            self.assertTrue(v_clean.allowed)


class TestContinuousEpochReevalAndDebugExemption(unittest.TestCase):
    def test_post_connect_events_sever_sendmsg_recvmsg_splice(self) -> None:
        events = [
            ("ptrace", Reason.TAINT_PTRACE),
            ("priv_esc", Reason.TAINT_PRIV_ESC),
            ("anon_exec_mmap", Reason.TAINT_ANON_EXEC_MMAP),
            ("taint_add_deleted", Reason.TAINT_DELETED_EXE),
            ("stdin_is_sock", Reason.TAINT_STDIN_IS_SOCK),
            ("sensitive_splice", Reason.SENSITIVE_SPLICE),
        ]
        for idx, (ev_name, expected_reason) in enumerate(events, start=1):
            with IdentityEngine(seed_lo=idx, seed_hi=idx + 100) as eng:
                pid = 3000 + idx
                ts = 10_000 * idx
                cg = 30
                cookie = 0x3000 + idx
                eng.register_task(
                    ExecInfo(
                        pid=pid,
                        start_time_ns=ts,
                        uid=1000,
                        cgroup_id=cg,
                        ino=300 + idx,
                        binary_sha256_prefix=sha256_prefix("/usr/bin/firefox"),
                        provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    )
                )
                self.assertTrue(eng.check_socket_create(pid, ts, cookie).allowed)
                self.assertTrue(eng.check_connect(pid, ts, cg, cookie, "93.184.216.34", 443).allowed)
                v_pre = eng.check_sendmsg(pid, ts, cg, cookie, False, 512)
                self.assertTrue(v_pre.allowed)
                self.assertTrue(v_pre.fast_path)

                if ev_name == "ptrace":
                    eng.on_ptrace(9999, 1, pid, ts)
                elif ev_name == "priv_esc":
                    eng.on_priv_esc(pid, ts, new_uid=0, new_euid=0, via_verified_setuid_exec=False)
                elif ev_name == "anon_exec_mmap":
                    eng.on_anon_exec_mmap(pid, ts)
                elif ev_name == "taint_add_deleted":
                    eng.on_taint_add(pid, ts, Taint.DELETED_EXE)
                elif ev_name == "stdin_is_sock":
                    eng.on_stdin_is_sock(pid, ts, cookie)
                elif ev_name == "sensitive_splice":
                    v_sp = eng.on_splice_from_sensitive_fd(pid, ts, cookie, SensitiveFdKind.SSH_KEY)
                    self.assertEqual(v_sp.action, Action.SEVER_FLOW)
                    self.assertEqual(v_sp.reason, Reason.SENSITIVE_SPLICE)

                # VERY NEXT sendmsg, recvmsg, and splice MUST immediately emit SEVER_FLOW!
                v_send = eng.check_sendmsg(pid, ts, cg, cookie, False, 512)
                self.assertEqual(v_send.action, Action.SEVER_FLOW, msg=ev_name)
                self.assertEqual(v_send.reason, expected_reason, msg=ev_name)
                self.assertFalse(v_send.fast_path)

                v_recv = eng.check_recvmsg(pid, ts, cg, cookie, False, 512)
                self.assertEqual(v_recv.action, Action.SEVER_FLOW, msg=ev_name)

                v_spl = eng.check_splice(pid, ts, cg, cookie, False, 4096)
                self.assertEqual(v_spl.action, Action.SEVER_FLOW, msg=ev_name)

    def test_loopback_spoof_rejected_after_external_connect(self) -> None:
        with IdentityEngine(seed_lo=77, seed_hi=88) as eng:
            eng.register_task(ExecInfo(pid=3100, start_time_ns=100, uid=1000, cgroup_id=31))
            eng.check_socket_create(3100, 100, 0x3101)
            eng.check_connect(3100, 100, 31, 0x3101, "93.184.216.34", 443)
            eng.on_ptrace(9999, 1, 3100, 100)
            # Attacker lies dst_is_loopback=True on an externally connected socket -> MUST SEVER!
            v = eng.check_sendmsg(3100, 100, 31, 0x3101, dst_is_loopback=True, nbytes=64)
            self.assertEqual(v.action, Action.SEVER_FLOW)
            self.assertEqual(v.reason, Reason.TAINT_PTRACE)

    def test_gdb_strace_loopback_debug_exemption_and_external_sever(self) -> None:
        with IdentityEngine(seed_lo=55, seed_hi=66) as eng:
            eng.register_task(
                ExecInfo(
                    pid=4400,
                    start_time_ns=500,
                    uid=1000,
                    cgroup_id=44,
                    ino=440,
                    binary_sha256_prefix=sha256_prefix("/home/dev/myserver"),
                    provenance_tier=ProvTier.TIER2_USER_TRUSTED,
                    cap_class=CapClass.DEV_TOOL,
                )
            )
            eng.on_ptrace(4401, 400, 4400, 500)  # gdb attaches!

            # IPv4 loopback (127.0.0.1 and 127.0.0.42) -> ALLOWED
            eng.check_socket_create(4400, 500, 0x4401, Family.AF_INET)
            v4 = eng.check_connect(4400, 500, 44, 0x4401, "127.0.0.42", 8080)
            self.assertTrue(v4.allowed)
            self.assertEqual(v4.reason, Reason.LOOPBACK_DEBUG_EXEMPT)
            self.assertTrue(eng.check_sendmsg(4400, 500, 44, 0x4401, dst_is_loopback=True).allowed)

            # IPv6 loopback (::1) -> ALLOWED
            eng.check_socket_create(4400, 500, 0x4402, Family.AF_INET6)
            v6 = eng.check_connect(4400, 500, 44, 0x4402, "::1", 8080)
            self.assertTrue(v6.allowed)
            self.assertEqual(v6.reason, Reason.LOOPBACK_DEBUG_EXEMPT)

            # External IPv4 -> IMMEDIATELY DENIED
            eng.check_socket_create(4400, 500, 0x4403, Family.AF_INET)
            vext = eng.check_connect(4400, 500, 44, 0x4403, "1.1.1.1", 443)
            self.assertEqual(vext.action, Action.DENY)
            self.assertEqual(vext.reason, Reason.TAINT_PTRACE)

            # External IPv6 -> IMMEDIATELY DENIED
            eng.check_socket_create(4400, 500, 0x4404, Family.AF_INET6)
            vext6 = eng.check_connect(4400, 500, 44, 0x4404, "2606:4700:4700::1111", 443)
            self.assertEqual(vext6.action, Action.DENY)
            self.assertEqual(vext6.reason, Reason.TAINT_PTRACE)

    def test_offline_app_unconnected_udp_blocked_external_allowed_loopback(self) -> None:
        with IdentityEngine(seed_lo=91, seed_hi=92) as eng:
            eng.register_task(
                ExecInfo(
                    pid=4500,
                    start_time_ns=500,
                    uid=1000,
                    cgroup_id=45,
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.OFFLINE_APP,
                )
            )
            eng.check_socket_create(4500, 500, 0x4501, Family.AF_INET, SockType.SOCK_DGRAM, Proto.UDP)
            # Loopback sendmsg allowed
            self.assertTrue(eng.check_sendmsg(4500, 500, 45, 0x4501, dst_is_loopback=True).allowed)
            # Unconnected external UDP sendmsg MUST be severed
            v = eng.check_sendmsg(4500, 500, 45, 0x4501, dst_is_loopback=False)
            self.assertEqual(v.action, Action.SEVER_FLOW)
            self.assertEqual(v.reason, Reason.OFFLINE_CAP_VIOLATION)


class TestSCMRightsAndReusePort(unittest.TestCase):
    def test_scm_rights_systemd_activation_allowed(self) -> None:
        with IdentityEngine(seed_lo=12, seed_hi=34) as eng:
            # PID 1 verified systemd
            eng.register_task(
                ExecInfo(
                    pid=1,
                    start_time_ns=1,
                    uid=0,
                    cgroup_id=1,
                    ino=1,
                    binary_sha256_prefix=sha256_prefix("/lib/systemd/systemd"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.SYSTEMD,
                    daemon_caps=DaemonCap.SYSTEMD_INIT,
                )
            )
            # Target Tier-0 service (different UID & cgroup)
            eng.register_task(
                ExecInfo(
                    pid=500,
                    start_time_ns=5000,
                    uid=33,
                    cgroup_id=50,
                    ino=500,
                    binary_sha256_prefix=sha256_prefix("/usr/sbin/nginx"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.SYSTEM_DAEMON,
                )
            )
            eng.check_socket_create(1, 1, 0x5150, Family.AF_INET, SockType.SOCK_STREAM, Proto.TCP, SockCreateFlag.LISTENING)
            eng.check_bind(1, 1, 0x5150, Family.AF_INET, Proto.TCP, 80, "0.0.0.0", is_reuseport=False)
            v = eng.on_scm_rights_recv(1, 1, 500, 5000, 0x5150)
            self.assertTrue(v.allowed)
            self.assertEqual(v.reason, Reason.SCM_RIGHTS_ALLOWED_SYSTEMD)
            # Receiver nginx can now use socket seamlessly on fast path!
            v_use = eng.check_sendmsg(500, 5000, 50, 0x5150, False, 128)
            self.assertTrue(v_use.allowed)
            self.assertTrue(v_use.fast_path)

    def test_scm_rights_chrome_multiprocess_family_allowed(self) -> None:
        with IdentityEngine(seed_lo=13, seed_hi=35) as eng:
            eng.register_task(
                ExecInfo(
                    pid=2001,
                    start_time_ns=100,
                    uid=1000,
                    cgroup_id=200,
                    ino=2001,
                    binary_sha256_prefix=sha256_prefix("/opt/google/chrome/chrome"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.WEB_BROWSER,
                    prov_family_id=7,
                )
            )
            eng.register_task(
                ExecInfo(
                    pid=2002,
                    start_time_ns=200,
                    uid=1000,
                    cgroup_id=200,
                    ino=2002,
                    binary_sha256_prefix=sha256_prefix("/opt/google/chrome/chrome-net"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.WEB_BROWSER,
                    prov_family_id=7,
                )
            )
            eng.check_socket_create(2001, 100, 0xC100)
            eng.check_connect(2001, 100, 200, 0xC100, "93.184.216.34", 443)
            v = eng.on_scm_rights_recv(2001, 100, 2002, 200, 0xC100)
            self.assertTrue(v.allowed)
            self.assertEqual(v.reason, Reason.SCM_RIGHTS_ALLOWED_FAMILY)
            self.assertTrue(eng.check_sendmsg(2002, 200, 200, 0xC100, False, 1024).allowed)

    def test_scm_rights_untrusted_tainted_or_mismatched_severed(self) -> None:
        with IdentityEngine(seed_lo=14, seed_hi=36) as eng:
            # Clean browser sender
            eng.register_task(
                ExecInfo(
                    pid=2100,
                    start_time_ns=100,
                    uid=1000,
                    cgroup_id=210,
                    ino=2100,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/firefox"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    prov_family_id=2,
                )
            )
            # Untrusted implant receiver (different family, Tier-3)
            eng.register_task(
                ExecInfo(
                    pid=2101,
                    start_time_ns=200,
                    uid=1000,
                    cgroup_id=210,
                    ino=9999,
                    binary_sha256_prefix=sha256_prefix("/tmp/implant"),
                    provenance_tier=ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD,
                    prov_family_id=0,
                )
            )
            eng.check_socket_create(2100, 100, 0xF100)
            eng.check_connect(2100, 100, 210, 0xF100, "93.184.216.34", 443)

            v = eng.on_scm_rights_recv(2100, 100, 2101, 200, 0xF100)
            self.assertEqual(v.action, Action.SEVER_FLOW)
            self.assertEqual(v.reason, Reason.SCM_RIGHTS_UNTRUSTED)

            # Both socket AND receiver MUST now carry TAINT_SCM_RIGHTS_UNTRUSTED
            sid = eng.get_sock_identity(0xF100)
            assert sid is not None
            self.assertIn(Taint.SCM_RIGHTS_UNTRUSTED, sid.taint_bitmask)
            self.assertIn(SockFlag.REVOKED, sid.flags)

            rst = eng.get_task_state(2101, 200)
            assert rst is not None
            self.assertIn(Taint.SCM_RIGHTS_UNTRUSTED, rst["taint_mask"])

            # Subsequent sendmsg by receiver immediately SEVER_FLOW
            v2 = eng.check_sendmsg(2101, 200, 210, 0xF100, False, 64)
            self.assertEqual(v2.action, Action.SEVER_FLOW)

            # Also verify same-family transfer fails if receiver has ANY taint bit!
            eng.register_task(
                ExecInfo(
                    pid=2102,
                    start_time_ns=300,
                    uid=1000,
                    cgroup_id=210,
                    ino=2100,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/firefox"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    prov_family_id=2,
                )
            )
            eng.on_ptrace(9999, 1, 2102, 300)
            eng.check_socket_create(2100, 100, 0xF101)
            v3 = eng.on_scm_rights_recv(2100, 100, 2102, 300, 0xF101)
            self.assertEqual(v3.action, Action.SEVER_FLOW)
            self.assertEqual(v3.reason, Reason.SCM_RIGHTS_UNTRUSTED)

    def test_so_reuseport_nginx_pool_allowed_and_hijack_blocked(self) -> None:
        with IdentityEngine(seed_lo=15, seed_hi=37) as eng:
            nginx_sha = sha256_prefix("/usr/sbin/nginx")
            # Worker 1 & Worker 2: exact same (dev, ino, sha256, uid), untainted
            for pid, ts in ((8001, 100), (8002, 200)):
                eng.register_task(
                    ExecInfo(
                        pid=pid,
                        start_time_ns=ts,
                        uid=33,
                        cgroup_id=80,
                        dev=2,
                        ino=8888,
                        binary_sha256_prefix=nginx_sha,
                        provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    )
                )
            eng.check_socket_create(8001, 100, 0x8001)
            eng.check_socket_create(8002, 200, 0x8002)
            v1 = eng.check_bind(8001, 100, 0x8001, Family.AF_INET, Proto.TCP, 443, "0.0.0.0", is_reuseport=True)
            v2 = eng.check_bind(8002, 200, 0x8002, Family.AF_INET, Proto.TCP, 443, "0.0.0.0", is_reuseport=True)
            self.assertTrue(v1.allowed)
            self.assertTrue(v2.allowed)
            self.assertEqual(v2.reason, Reason.REUSEPORT_ALLOWED)

            # Hijacker 1: different binary sha256 (even same UID=33) -> BLOCKED!
            eng.register_task(
                ExecInfo(
                    pid=8003,
                    start_time_ns=300,
                    uid=33,
                    cgroup_id=80,
                    dev=2,
                    ino=8889,
                    binary_sha256_prefix=sha256_prefix("/tmp/fake_nginx"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            eng.check_socket_create(8003, 300, 0x8003)
            vh1 = eng.check_bind(8003, 300, 0x8003, Family.AF_INET, Proto.TCP, 443, "0.0.0.0", is_reuseport=True)
            self.assertEqual(vh1.action, Action.DENY)
            self.assertEqual(vh1.reason, Reason.REUSEPORT_HIJACK)

            # Hijacker 2: specific IP shadowing wildcard 0.0.0.0:443 -> BLOCKED!
            vh2 = eng.check_bind(8003, 300, 0x8003, Family.AF_INET, Proto.TCP, 443, "192.168.1.5", is_reuseport=True)
            self.assertEqual(vh2.action, Action.DENY)
            self.assertEqual(vh2.reason, Reason.REUSEPORT_HIJACK)

            # Hijacker 3: exact same binary/uid/dev/ino but TAINTED -> BLOCKED!
            eng.register_task(
                ExecInfo(
                    pid=8004,
                    start_time_ns=400,
                    uid=33,
                    cgroup_id=80,
                    dev=2,
                    ino=8888,
                    binary_sha256_prefix=nginx_sha,
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            eng.on_ptrace(9999, 1, 8004, 400)
            eng.check_socket_create(8004, 400, 0x8004)
            vh3 = eng.check_bind(8004, 400, 0x8004, Family.AF_INET, Proto.TCP, 443, "0.0.0.0", is_reuseport=True)
            self.assertEqual(vh3.action, Action.DENY)
            self.assertEqual(vh3.reason, Reason.REUSEPORT_HIJACK)


class TestH4NonIPEncapIoUringAndCrossView(unittest.TestCase):
    def test_io_uring_full_parity(self) -> None:
        with IdentityEngine(seed_lo=21, seed_hi=22) as eng:
            # 1. Clean Tier-0 app using io_uring -> ALLOWED (0% breakage)
            eng.register_task(
                ExecInfo(
                    pid=9001,
                    start_time_ns=100,
                    uid=1000,
                    cgroup_id=90,
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            self.assertTrue(eng.check_io_uring_net(9001, 100, 90, 0x9001, UringOp.SOCKET).allowed)
            self.assertTrue(
                eng.check_io_uring_net(
                    9001, 100, 90, 0x9001, UringOp.CONNECT, dst_ip="93.184.216.34", dst_port=443
                ).allowed
            )
            v_send = eng.check_io_uring_net(9001, 100, 90, 0x9001, UringOp.SENDMSG, nbytes=256)
            self.assertTrue(v_send.allowed)
            self.assertIn(Taint.IO_URING_NET, v_send.effective_taint)
            sid = eng.get_sock_identity(0x9001)
            assert sid is not None
            self.assertTrue(sid.io_uring_bound)

            # Post-connect ptrace -> io_uring sendmsg immediately SEVERED!
            eng.on_ptrace(9999, 1, 9001, 100)
            v_sev = eng.check_io_uring_net(9001, 100, 90, 0x9001, UringOp.SENDMSG, nbytes=256)
            self.assertEqual(v_sev.action, Action.SEVER_FLOW)
            self.assertEqual(v_sev.reason, Reason.TAINT_PTRACE)

            # 2. Fileless memfd implant attempting io_uring bypass -> DENIED!
            eng.register_task(
                ExecInfo(
                    pid=9002,
                    start_time_ns=200,
                    uid=1000,
                    cgroup_id=90,
                    provenance_tier=ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD,
                    exec_flags=ExecFlag.MEMFD,
                )
            )
            self.assertTrue(eng.check_io_uring_net(9002, 200, 90, 0x9002, UringOp.SOCKET).allowed)
            v_mem = eng.check_io_uring_net(
                9002, 200, 90, 0x9002, UringOp.CONNECT, dst_ip="198.51.100.7", dst_port=443
            )
            self.assertEqual(v_mem.action, Action.DENY)
            self.assertEqual(v_mem.reason, Reason.TAINT_MEMFD)

            # 3. io_uring AF_PACKET raw socket bypass -> DENIED!
            v_raw = eng.check_io_uring_net(
                9002, 200, 90, 0x9003, UringOp.SOCKET, family=Family.AF_PACKET, sock_type=SockType.SOCK_RAW
            )
            self.assertEqual(v_raw.action, Action.DENY)
            self.assertEqual(v_raw.reason, Reason.NONIP_AF_PACKET_DENIED)

    def test_nonip_sockets_and_encap_gating(self) -> None:
        with IdentityEngine(seed_lo=31, seed_hi=32) as eng:
            # Compromised / generic uid==0 root binary (NO daemon caps)
            eng.register_task(
                ExecInfo(
                    pid=100,
                    start_time_ns=10,
                    uid=0,
                    cgroup_id=1,
                    provenance_tier=ProvTier.TIER1_SYSTEM_LOCAL,
                    daemon_caps=DaemonCap.NONE,
                )
            )
            # Verified Tier-0 daemons
            eng.register_task(
                ExecInfo(
                    pid=101,
                    start_time_ns=11,
                    uid=0,
                    cgroup_id=2,
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    daemon_caps=DaemonCap.DHCP_PACKET,
                )
            )
            eng.register_task(
                ExecInfo(
                    pid=102,
                    start_time_ns=12,
                    uid=0,
                    cgroup_id=3,
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    daemon_caps=DaemonCap.TUNNEL_ENCAP,
                    cap_class=CapClass.VPN_TUNNEL,
                )
            )
            eng.register_task(
                ExecInfo(
                    pid=103,
                    start_time_ns=13,
                    uid=1000,
                    cgroup_id=4,
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    daemon_caps=DaemonCap.RAW_PING,
                )
            )
            eng.register_task(
                ExecInfo(
                    pid=104,
                    start_time_ns=14,
                    uid=0,
                    cgroup_id=5,
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    daemon_caps=DaemonCap.VSOCK_HYPERVISOR,
                )
            )
            eng.register_task(
                ExecInfo(
                    pid=105,
                    start_time_ns=15,
                    uid=0,
                    cgroup_id=6,
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    daemon_caps=DaemonCap.BLUETOOTH,
                )
            )
            hearthd_sha = sha256_prefix("/usr/sbin/hearthd")
            eng.register_task(
                ExecInfo(
                    pid=106,
                    start_time_ns=16,
                    uid=0,
                    cgroup_id=7,
                    dev=1,
                    ino=106,
                    binary_sha256_prefix=hearthd_sha,
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    daemon_caps=DaemonCap.NETFILTER_ADMIN | DaemonCap.XDP_ADMIN | DaemonCap.BPF_ADMIN,
                    cap_class=CapClass.HEARTHD,
                )
            )
            eng.set_hearthd_identity(106, 16, 0, 1, 106, hearthd_sha)

            # Rogue uid==0 denied across ALL non-IP families & NETLINK_NETFILTER write!
            self.assertEqual(
                eng.check_socket_create(100, 10, 0x101, Family.AF_PACKET, SockType.SOCK_RAW, 0).reason,
                Reason.NONIP_AF_PACKET_DENIED,
            )
            # Reset root task to test remaining non-IP checks without prior taint masking
            eng.register_task(ExecInfo(pid=107, start_time_ns=17, uid=0, provenance_tier=ProvTier.TIER1_SYSTEM_LOCAL))
            self.assertEqual(
                eng.check_socket_create(107, 17, 0x102, Family.AF_XDP, SockType.SOCK_RAW, 0).reason,
                Reason.NONIP_AF_XDP_DENIED,
            )
            eng.register_task(ExecInfo(pid=108, start_time_ns=18, uid=0, provenance_tier=ProvTier.TIER1_SYSTEM_LOCAL))
            self.assertEqual(
                eng.check_socket_create(108, 18, 0x103, Family.AF_INET, SockType.SOCK_RAW, Proto.RAW).reason,
                Reason.NONIP_SOCK_RAW_DENIED,
            )
            eng.register_task(ExecInfo(pid=109, start_time_ns=19, uid=0, provenance_tier=ProvTier.TIER1_SYSTEM_LOCAL))
            self.assertEqual(
                eng.check_socket_create(109, 19, 0x104, Family.AF_VSOCK, SockType.SOCK_STREAM, 0).reason,
                Reason.NONIP_AF_VSOCK_DENIED,
            )
            self.assertEqual(
                eng.check_socket_create(109, 19, 0x105, Family.AF_BLUETOOTH, SockType.SOCK_STREAM, 0).reason,
                Reason.NONIP_AF_BLUETOOTH_DENIED,
            )
            self.assertEqual(
                eng.check_socket_create(
                    109, 19, 0x106, Family.AF_NETLINK, SockType.SOCK_RAW, NetlinkProto.NETFILTER,
                    SockCreateFlag.NETLINK_WRITE,
                ).reason,
                Reason.NETLINK_NETFILTER_DENIED,
            )

            # Authorized Tier-0 daemons ALLOWED (0% breakage)
            self.assertTrue(eng.check_socket_create(101, 11, 0x201, Family.AF_PACKET, SockType.SOCK_RAW, 0).allowed)
            self.assertTrue(eng.check_socket_create(106, 16, 0x202, Family.AF_XDP, SockType.SOCK_RAW, 0).allowed)
            self.assertTrue(
                eng.check_socket_create(
                    106, 16, 0x203, Family.AF_NETLINK, SockType.SOCK_RAW, NetlinkProto.NETFILTER,
                    SockCreateFlag.NETLINK_WRITE,
                ).allowed
            )
            self.assertTrue(eng.check_socket_create(103, 13, 0x204, Family.AF_INET, SockType.SOCK_RAW, Proto.ICMP).allowed)
            # Ping with IP_HDRINCL MUST be denied!
            self.assertEqual(
                eng.check_socket_create(
                    103, 13, 0x205, Family.AF_INET, SockType.SOCK_RAW, Proto.ICMP, SockCreateFlag.IP_HDRINCL
                ).reason,
                Reason.NONIP_SOCK_RAW_DENIED,
            )
            self.assertTrue(eng.check_socket_create(104, 14, 0x206, Family.AF_VSOCK, SockType.SOCK_STREAM, 0).allowed)
            self.assertTrue(eng.check_socket_create(105, 15, 0x207, Family.AF_BLUETOOTH, SockType.SOCK_STREAM, 0).allowed)

            # Encapsulation checks: IPIP(4), SIT(41), GRE(47), VXLAN(4789), Geneve(6081)
            for ip_proto, udp_port in ((Proto.IPIP, 0), (Proto.IPV6_SIT, 0), (Proto.GRE, 0), (Proto.UDP, 4789), (Proto.UDP, 6081)):
                # Tunnel daemon (dockerd/wireguard/tailscaled) -> ALLOWED
                self.assertTrue(eng.check_encap(102, 12, 0, ip_proto, udp_port).allowed)
                # Generic root (108/109) -> DENIED
                v_den = eng.check_encap(101, 11, 0, ip_proto, udp_port)
                self.assertEqual(v_den.action, Action.DENY)
                self.assertEqual(v_den.reason, Reason.ENCAP_DENIED)

            # Normal UDP 443 allowed for non-tunnel daemon
            self.assertTrue(eng.check_encap(101, 11, 0, Proto.UDP, 443).allowed)

    def test_crossview_ghost_lsm_unhook_xdp_detach_bpf_and_nft(self) -> None:
        with IdentityEngine(seed_lo=41, seed_hi=42) as eng:
            # 1. Healthy paired LSM + XDP flow -> OK
            self.assertTrue(eng.lsm_observe_flow("10.0.0.5", "93.184.216.34", 51000, 443, 0x1, Proto.TCP).allowed)
            self.assertTrue(eng.xdp_observe_flow("10.0.0.5", "93.184.216.34", 51000, 443, Proto.TCP).allowed)
            # Loopback XDP traffic without LSM -> allowed (no false positive)
            self.assertTrue(eng.xdp_observe_flow("127.0.0.1", "127.0.0.1", 52000, 8080, Proto.TCP).allowed)
            rep_ok = eng.audit_crossview()
            self.assertEqual(rep_ok.action, Action.ALLOW)
            self.assertEqual(rep_ok.reason, Reason.OK)
            self.assertEqual(rep_ok.ghost_flow_count, 0)

            # 2. Ghost/Rootkit wire flow (XDP sees external flow with NO LSM authorization!)
            v_ghost = eng.xdp_observe_flow("10.0.0.5", "198.51.100.77", 44444, 443, Proto.TCP)
            self.assertEqual(v_ghost.action, Action.ALERT_LOCKDOWN)
            self.assertEqual(v_ghost.reason, Reason.CROSSVIEW_GHOST_FLOW)
            rep_ghost = eng.audit_crossview()
            self.assertEqual(rep_ghost.action, Action.ALERT_LOCKDOWN)
            self.assertEqual(rep_ghost.reason, Reason.CROSSVIEW_GHOST_FLOW)
            self.assertEqual(rep_ghost.ghost_flow_count, 1)

            # 3. LSM Unhook Split-View (LSM == 0 while XDP observes active external flows)
            eng.reset_crossview()
            eng.xdp_observe_flow("10.0.0.5", "203.0.113.10", 40001, 443, Proto.TCP)
            rep_lsm = eng.audit_crossview()
            self.assertTrue(rep_lsm.lsm_unhook_detected)
            self.assertEqual(rep_lsm.reason, Reason.CROSSVIEW_LSM_UNHOOK)

            # 4. XDP/TC Packet-Plane Detachment (LSM sees external flows while XDP == 0)
            eng.reset_crossview()
            eng.lsm_observe_flow("10.0.0.5", "203.0.113.11", 40002, 443, 0x2, Proto.TCP)
            eng.lsm_observe_flow("10.0.0.5", "203.0.113.12", 40003, 443, 0x3, Proto.TCP)
            rep_xdp = eng.audit_crossview()
            self.assertTrue(rep_xdp.xdp_detach_detected)
            self.assertEqual(rep_xdp.reason, Reason.CROSSVIEW_XDP_DETACH)

            # 5. BPF_PROG_LOAD & nftables tamper (EVEN uid==0 root denied unless pinned untainted hearthd!)
            eng.reset_crossview()
            hsha = sha256_prefix("/usr/sbin/hearthd")
            eng.register_task(
                ExecInfo(
                    pid=99,
                    start_time_ns=999,
                    uid=0,
                    dev=1,
                    ino=99,
                    binary_sha256_prefix=hsha,
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.HEARTHD,
                )
            )
            eng.set_hearthd_identity(99, 999, 0, 1, 99, hsha)

            # Rogue uid==0 root process
            eng.register_task(
                ExecInfo(
                    pid=666,
                    start_time_ns=666,
                    uid=0,
                    dev=1,
                    ino=666,
                    binary_sha256_prefix=sha256_prefix("/usr/sbin/bpftool"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            for ptype in (
                BpfProgType.XDP,
                BpfProgType.SCHED_CLS,
                BpfProgType.CGROUP_SKB,
                BpfProgType.SOCK_OPS,
                BpfProgType.SK_MSG,
                BpfProgType.NETFILTER,
                BpfProgType.LSM,
                BpfProgType.KPROBE,
            ):
                self.assertTrue(eng.check_bpf_load(99, 999, ptype).allowed)
                v_rogue = eng.check_bpf_load(666, 666, ptype)
                self.assertEqual(v_rogue.action, Action.DENY)
                self.assertEqual(v_rogue.reason, Reason.BPF_PROG_LOAD_DENIED)
                self.assertIn(Taint.BPF_TAMPER, v_rogue.effective_taint)

            # nftables tamper checks
            self.assertTrue(eng.check_nft_table(99, 999, "inet", "avfw", -20, False).allowed)
            # Rogue root registering priority -300 bypass table -> DENIED!
            v_nft1 = eng.check_nft_table(666, 666, "inet", "rootkit_bypass", -300, False)
            self.assertEqual(v_nft1.action, Action.DENY)
            self.assertEqual(v_nft1.reason, Reason.NFT_TABLE_TAMPER)
            # Rogue root registering priority -20 table -> DENIED!
            v_nft2 = eng.check_nft_table(666, 666, "inet", "shadow", -20, False)
            self.assertEqual(v_nft2.action, Action.DENY)
            self.assertEqual(v_nft2.reason, Reason.NFT_TABLE_TAMPER)
            # Rogue root flushing inet avfw -> DENIED!
            v_nft3 = eng.check_nft_table(666, 666, "inet", "avfw", 10, True)
            self.assertEqual(v_nft3.action, Action.DENY)
            self.assertEqual(v_nft3.reason, Reason.NFT_TABLE_TAMPER)

            # Verified untainted dockerd creating normal NAT table at priority 100 -> ALLOWED!
            eng.register_task(
                ExecInfo(
                    pid=777,
                    start_time_ns=777,
                    uid=0,
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    daemon_caps=DaemonCap.TUNNEL_ENCAP,
                )
            )
            self.assertTrue(eng.check_nft_table(777, 777, "ip", "docker_nat", 100, False).allowed)

            # If hearthd itself is ptrace-injected, it immediately loses BPF_PROG_LOAD & nftables authority!
            eng.on_ptrace(666, 666, 99, 999)
            self.assertEqual(
                eng.check_bpf_load(99, 999, BpfProgType.XDP).reason,
                Reason.BPF_PROG_LOAD_DENIED,
            )


class TestCycle3RedTeamBypassesDefeated(unittest.TestCase):
    """Dedicated regression tests for all 8 Cycle 3 white-box red-team bypasses (BYP-C3-01..08)."""

    def test_byp_c3_01_scm_rights_unowned_systemd_nonlisten_cross_script_and_cap_laundering(self) -> None:
        with IdentityEngine(seed_lo=301, seed_hi=302) as eng:
            # 1. Unowned socket laundering via clean same-family pair (ATK_ID_15)
            eng.register_task(
                ExecInfo(
                    pid=100, start_time_ns=100, uid=0, cgroup_id=10, dev=1, ino=100,
                    binary_sha256_prefix=sha256_prefix("/usr/sbin/sshd"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            self.assertTrue(eng.check_socket_create(100, 100, 0xA150).allowed)
            self.assertTrue(eng.check_connect(100, 100, 10, 0xA150, "93.184.216.34", 443).allowed)

            peer_sha = sha256_prefix("/usr/bin/firefox")
            for pid, ts in ((201, 200), (202, 300)):
                eng.register_task(
                    ExecInfo(
                        pid=pid, start_time_ns=ts, uid=1000, cgroup_id=20, dev=1, ino=200,
                        binary_sha256_prefix=peer_sha,
                        provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                        cap_class=CapClass.WEB_BROWSER, prov_family_id=9,
                    )
                )
            v_launder = eng.on_scm_rights_recv(201, 200, 202, 300, 0xA150)
            self.assertEqual(v_launder.action, Action.SEVER_FLOW)
            self.assertEqual(v_launder.reason, Reason.SCM_RIGHTS_UNTRUSTED)
            # Both sender and receiver must be tainted
            self.assertIn(Taint.SCM_RIGHTS_UNTRUSTED, eng.get_task_state(201, 200)["taint_mask"])
            self.assertIn(Taint.SCM_RIGHTS_UNTRUSTED, eng.get_task_state(202, 300)["taint_mask"])

            # 2. PID-1 systemd passing non-listening unconnected UDP socket -> SEVER_FLOW
            eng.register_task(
                ExecInfo(
                    pid=1, start_time_ns=1, uid=0, cgroup_id=1, dev=1, ino=1,
                    binary_sha256_prefix=sha256_prefix("/lib/systemd/systemd"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.SYSTEMD, daemon_caps=DaemonCap.SYSTEMD_INIT,
                )
            )
            eng.register_task(
                ExecInfo(
                    pid=301, start_time_ns=301, uid=33, cgroup_id=30, dev=1, ino=301,
                    binary_sha256_prefix=sha256_prefix("/usr/sbin/nginx"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            self.assertTrue(eng.check_socket_create(1, 1, 0xA151, Family.AF_INET, SockType.SOCK_DGRAM, Proto.UDP).allowed)
            v_nonlisten = eng.on_scm_rights_recv(1, 1, 301, 301, 0xA151)
            self.assertEqual(v_nonlisten.action, Action.SEVER_FLOW)
            self.assertEqual(v_nonlisten.reason, Reason.SCM_RIGHTS_UNTRUSTED)

            # 3. Cross-script python3 same-binary FD smuggling -> SEVER_FLOW
            py_sha = sha256_prefix("/usr/bin/python3")
            eng.register_task(
                ExecInfo(
                    pid=401, start_time_ns=401, uid=1000, cgroup_id=40, dev=1, ino=400,
                    binary_sha256_prefix=py_sha, interpreter_script_hash=0x1111,
                    exec_flags=ExecFlag.INTERPRETER, provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            eng.register_task(
                ExecInfo(
                    pid=402, start_time_ns=402, uid=1000, cgroup_id=40, dev=1, ino=400,
                    binary_sha256_prefix=py_sha, interpreter_script_hash=0x2222,
                    exec_flags=ExecFlag.INTERPRETER, provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            self.assertTrue(eng.check_socket_create(401, 401, 0xA152).allowed)
            self.assertTrue(eng.check_connect(401, 401, 40, 0xA152, "93.184.216.34", 443).allowed)
            v_xscript = eng.on_scm_rights_recv(401, 401, 402, 402, 0xA152)
            self.assertEqual(v_xscript.action, Action.SEVER_FLOW)
            self.assertEqual(v_xscript.reason, Reason.SCM_RIGHTS_UNTRUSTED)

            # 4. OFFLINE_APP -> DEFAULT capability laundering via same family -> SEVER_FLOW
            eng.register_task(
                ExecInfo(
                    pid=501, start_time_ns=501, uid=1000, cgroup_id=50, dev=1, ino=501,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/offline_app"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.OFFLINE_APP, prov_family_id=12,
                )
            )
            eng.register_task(
                ExecInfo(
                    pid=502, start_time_ns=502, uid=1000, cgroup_id=50, dev=1, ino=502,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/helper_app"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.DEFAULT, prov_family_id=12,
                )
            )
            self.assertTrue(eng.check_socket_create(501, 501, 0xA153).allowed)
            v_cap = eng.on_scm_rights_recv(501, 501, 502, 502, 0xA153)
            self.assertEqual(v_cap.action, Action.SEVER_FLOW)
            self.assertEqual(v_cap.reason, Reason.SCM_RIGHTS_UNTRUSTED)

    def test_byp_c3_02_dualstack_reuseport_shadowing_cgroup_and_tainted_bind(self) -> None:
        with IdentityEngine(seed_lo=303, seed_hi=304) as eng:
            ng_sha = sha256_prefix("/usr/sbin/nginx")
            eng.register_task(
                ExecInfo(
                    pid=601, start_time_ns=601, uid=33, cgroup_id=60, dev=2, ino=600,
                    binary_sha256_prefix=ng_sha, provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            self.assertTrue(eng.check_socket_create(601, 601, 0xB101, Family.AF_INET).allowed)
            self.assertTrue(
                eng.check_bind(601, 601, 0xB101, Family.AF_INET, Proto.TCP, 443, "0.0.0.0", is_reuseport=True).allowed
            )

            # 1. Dual-stack AF_INET6 [::]:443 SO_REUSEPORT shadow -> REUSEPORT_HIJACK
            eng.register_task(
                ExecInfo(
                    pid=602, start_time_ns=602, uid=1000, cgroup_id=61, dev=2, ino=602,
                    binary_sha256_prefix=sha256_prefix("/home/u/Downloads/ds"),
                    provenance_tier=ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD,
                    exec_flags=ExecFlag.DOWNLOADS_PATH,
                )
            )
            self.assertTrue(eng.check_socket_create(602, 602, 0xB102, Family.AF_INET6).allowed)
            v_ds = eng.check_bind(602, 602, 0xB102, Family.AF_INET6, Proto.TCP, 443, "::", is_reuseport=True)
            self.assertEqual(v_ds.action, Action.DENY)
            self.assertEqual(v_ds.reason, Reason.REUSEPORT_HIJACK)

            # 2. Same binary & UID in DIFFERENT cgroup attempting SO_REUSEPORT -> REUSEPORT_HIJACK
            eng.register_task(
                ExecInfo(
                    pid=603, start_time_ns=603, uid=33, cgroup_id=99, dev=2, ino=600,
                    binary_sha256_prefix=ng_sha, provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            self.assertTrue(eng.check_socket_create(603, 603, 0xB103, Family.AF_INET).allowed)
            v_cg = eng.check_bind(603, 603, 0xB103, Family.AF_INET, Proto.TCP, 443, "0.0.0.0", is_reuseport=True)
            self.assertEqual(v_cg.action, Action.DENY)
            self.assertEqual(v_cg.reason, Reason.REUSEPORT_HIJACK)

            # 3. Tainted Downloads binary binding brand-new external wildcard port -> DENIED
            self.assertTrue(eng.check_socket_create(602, 602, 0xB104, Family.AF_INET).allowed)
            v_bd = eng.check_bind(602, 602, 0xB104, Family.AF_INET, Proto.TCP, 8443, "0.0.0.0", is_reuseport=False)
            self.assertEqual(v_bd.action, Action.DENY)
            self.assertEqual(v_bd.reason, Reason.TAINT_DOWNLOADS)

    def test_byp_c3_03_interpreter_proc_pid_fd_compact_flags_and_env_inject(self) -> None:
        with IdentityEngine(seed_lo=305, seed_hi=306) as eng:
            # /proc/<pid>/fd/3 & /proc/thread-self/fd/4
            f1 = eng.classify_interpreter_env("/usr/bin/python3", "/proc/4123/fd/3", "")
            self.assertIn(ExecFlag.SCRIPT_INLINE_STDIN, f1)
            f2 = eng.classify_interpreter_env("/usr/bin/bash", "/proc/thread-self/fd/4", "")
            self.assertIn(ExecFlag.SCRIPT_INLINE_STDIN, f2)
            # Compact -cimport... & --eval=...
            f3 = eng.classify_interpreter_env("/usr/bin/python3", "-cimport socket", "")
            self.assertIn(ExecFlag.SCRIPT_INLINE_STDIN, f3)
            f4 = eng.classify_interpreter_env("/usr/bin/node", "--eval=require('net')", "")
            self.assertIn(ExecFlag.SCRIPT_INLINE_STDIN, f4)
            # Expanded env injection & path normalization
            f5 = eng.classify_interpreter_env("/usr/bin/python3", "/opt/a.py", "LD_LIBRARY_PATH=/tmp/x")
            self.assertIn(ExecFlag.LD_PRELOAD, f5)
            f6 = eng.classify_interpreter_env("/usr/bin/python3", "/opt/a.py", "PYTHONUSERBASE=/tmp/u")
            self.assertIn(ExecFlag.ENV_INJECT, f6)
            f7 = eng.classify_interpreter_env("/usr/bin/bash", "/opt/a.sh", "PROMPT_COMMAND=id,BASH_FUNC_x%%=() { :; }")
            self.assertIn(ExecFlag.ENV_INJECT, f7)
            f8 = eng.classify_interpreter_env("//tmp/drop", "/run/shm/s.py", "GCONV_PATH=/tmp/g")
            self.assertIn(ExecFlag.TMP_OR_SHM_PATH, f8)
            self.assertIn(ExecFlag.ENV_INJECT, f8)

    def test_byp_c3_04_post_connect_execve_swap_and_pipe_chained_sensitive_splice(self) -> None:
        with IdentityEngine(seed_lo=307, seed_hi=308) as eng:
            # 1. Post-connect execve() binary swap reusing inherited connected socket (ATK_ID_18)
            eng.register_task(
                ExecInfo(
                    pid=701, start_time_ns=701, uid=1000, cgroup_id=70, dev=1, ino=701,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/firefox"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            self.assertTrue(eng.check_socket_create(701, 701, 0xC101).allowed)
            self.assertTrue(eng.check_connect(701, 701, 70, 0xC101, "93.184.216.34", 443).allowed)
            self.assertTrue(eng.check_sendmsg(701, 701, 70, 0xC101, False, 64).fast_path)

            # Same (pid, start_time_ns) execs into /usr/bin/bash
            eng.on_exec(
                ExecInfo(
                    pid=701, start_time_ns=701, uid=1000, cgroup_id=70, dev=1, ino=702,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/bash"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            v_swap = eng.check_sendmsg(701, 701, 70, 0xC101, False, 512)
            self.assertEqual(v_swap.action, Action.SEVER_FLOW)
            self.assertEqual(v_swap.reason, Reason.EPOCH_STALE_REVOKED)

            # 2. Pipe-chained splice (sensitive_fd -> pipe, sock_cookie=0) -> taints task & forks!
            eng.register_task(
                ExecInfo(
                    pid=702, start_time_ns=702, uid=1000, cgroup_id=71, dev=1, ino=703,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/curl"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            self.assertTrue(eng.check_socket_create(702, 702, 0xC102).allowed)
            self.assertTrue(eng.check_connect(702, 702, 71, 0xC102, "93.184.216.34", 443).allowed)
            v_pipe = eng.on_splice_from_sensitive_fd(702, 702, 0, SensitiveFdKind.SHADOW_PASSWD)
            self.assertEqual(v_pipe.action, Action.SEVER_FLOW)
            self.assertEqual(v_pipe.reason, Reason.SENSITIVE_SPLICE)
            # Subsequent sendmsg on the pre-existing clean socket MUST immediately sever!
            v_after = eng.check_sendmsg(702, 702, 71, 0xC102, False, 256)
            self.assertEqual(v_after.action, Action.SEVER_FLOW)
            self.assertEqual(v_after.reason, Reason.SENSITIVE_SPLICE)

    def test_byp_c3_05_crossview_partial_unhook_post_attach_xdp_detach_and_eviction_immunity(self) -> None:
        with IdentityEngine(seed_lo=309, seed_hi=310) as eng:
            # 1. Post-attach XDP detach after 1 benign flow (ATK_XV_11)
            self.assertTrue(eng.lsm_observe_flow("10.0.0.5", "93.184.216.34", 40001, 443, 0x1, Proto.TCP, now_ns=100).allowed)
            self.assertTrue(eng.xdp_observe_flow("10.0.0.5", "93.184.216.34", 40001, 443, Proto.TCP, now_ns=110).allowed)
            for i in range(4):
                self.assertTrue(
                    eng.lsm_observe_flow("10.0.0.5", f"198.51.100.{10 + i}", 41000 + i, 443, 0x10 + i, Proto.TCP, now_ns=200 + i).allowed
                )
            rep_xdp = eng.audit_crossview(now_ns=500)
            self.assertTrue(rep_xdp.xdp_detach_detected)
            self.assertEqual(rep_xdp.action, Action.ALERT_LOCKDOWN)
            self.assertEqual(rep_xdp.reason, Reason.CROSSVIEW_XDP_DETACH)

            # 2. Partial LSM unhook after 1 benign flow + 3 ghost flows + loopback flood eviction attempt!
            eng.reset_crossview()
            self.assertTrue(eng.lsm_observe_flow("10.0.0.5", "93.184.216.34", 42001, 443, 0x2, Proto.TCP, now_ns=100).allowed)
            self.assertTrue(eng.xdp_observe_flow("10.0.0.5", "93.184.216.34", 42001, 443, Proto.TCP, now_ns=110).allowed)
            for i in range(3):
                v_g = eng.xdp_observe_flow("10.0.0.5", f"203.0.113.{20 + i}", 43000 + i, 443, Proto.TCP, now_ns=200 + i)
                self.assertEqual(v_g.action, Action.ALERT_LOCKDOWN)
            # Flood with 500 loopback flows trying to evict ghost entries
            for i in range(500):
                eng.xdp_observe_flow("127.0.0.1", "127.0.0.1", 10000 + i, 8080, Proto.TCP, is_loopback=True, now_ns=300 + i)
            rep_lsm = eng.audit_crossview(now_ns=1000)
            self.assertTrue(rep_lsm.lsm_unhook_detected)
            self.assertEqual(rep_lsm.action, Action.ALERT_LOCKDOWN)
            self.assertEqual(rep_lsm.reason, Reason.CROSSVIEW_LSM_UNHOOK)
            self.assertGreaterEqual(rep_lsm.ghost_flow_count, 3)

    def test_byp_c3_06_bpf_default_deny_all_types_hearthd_pid_reuse_and_nft_neg_priority(self) -> None:
        with IdentityEngine(seed_lo=311, seed_hi=312) as eng:
            hsha = sha256_prefix("/usr/sbin/hearthd")
            eng.register_task(
                ExecInfo(
                    pid=50, start_time_ns=5000, uid=0, dev=1, ino=50,
                    binary_sha256_prefix=hsha, provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.HEARTHD,
                )
            )
            eng.set_hearthd_identity(50, 5000, 0, 1, 50, hsha)

            # 1. Rogue clean Tier-0 root /usr/sbin/bpftool loading TRACING/EXT/SK_LOOKUP/CGROUP_SOCK_ADDR (ATK_XV_12)
            eng.register_task(
                ExecInfo(
                    pid=51, start_time_ns=5001, uid=0, dev=1, ino=51,
                    binary_sha256_prefix=sha256_prefix("/usr/sbin/bpftool"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            for pt in (
                BpfProgType.TRACING, BpfProgType.EXT, BpfProgType.SK_LOOKUP,
                BpfProgType.CGROUP_SOCK_ADDR, BpfProgType.STRUCT_OPS, BpfProgType.SK_SKB,
                BpfProgType.RAW_TRACEPOINT, BpfProgType.CGROUP_SOCKOPT, BpfProgType.SYSCALL,
                BpfProgType.UNSPEC,
            ):
                v = eng.check_bpf_load(51, 5001, pt)
                self.assertEqual(v.action, Action.DENY, msg=f"BPF type {pt} must be denied")
                self.assertEqual(v.reason, Reason.BPF_PROG_LOAD_DENIED)

            # 2. PID reuse masquerading as hearthd PID=50 with new start_time_ns -> DENIED!
            eng.on_exit(50, 5000)
            eng.register_task(
                ExecInfo(
                    pid=50, start_time_ns=9999, uid=0, dev=1, ino=50,
                    binary_sha256_prefix=hsha, provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            v_reuse = eng.check_bpf_load(50, 9999, BpfProgType.XDP)
            self.assertEqual(v_reuse.action, Action.DENY)
            self.assertEqual(v_reuse.reason, Reason.BPF_PROG_LOAD_DENIED)

            # 3. Verified dockerd attempting negative priority -10 nftables bypass -> DENIED!
            eng.register_task(
                ExecInfo(
                    pid=52, start_time_ns=5002, uid=0, dev=1, ino=52,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/dockerd"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    daemon_caps=DaemonCap.TUNNEL_ENCAP,
                )
            )
            v_nft = eng.check_nft_table(52, 5002, "inet", "pre_filter", -10, False)
            self.assertEqual(v_nft.action, Action.DENY)
            self.assertEqual(v_nft.reason, Reason.NFT_TABLE_TAMPER)

    def test_byp_c3_07_08_io_uring_encap_exotic_nonip_netlink_ro_and_dhclient_raw(self) -> None:
        with IdentityEngine(seed_lo=313, seed_hi=314) as eng:
            # 1. Clean Tier-0 binary without TUNNEL_ENCAP: unconnected io_uring UDP VXLAN/Geneve + AF_TIPC (ATK_XV_13)
            eng.register_task(
                ExecInfo(
                    pid=801, start_time_ns=801, uid=1000, cgroup_id=80, dev=1, ino=801,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/curl"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            self.assertTrue(
                eng.check_io_uring_net(801, 801, 80, 0xD101, UringOp.SOCKET, Family.AF_INET, SockType.SOCK_DGRAM, Proto.UDP).allowed
            )
            v_vx = eng.check_io_uring_net(
                801, 801, 80, 0xD101, UringOp.SENDMSG, Family.AF_INET, SockType.SOCK_DGRAM, Proto.UDP,
                dst_ip="93.184.216.34", dst_port=4789, is_loopback=False,
            )
            self.assertEqual(v_vx.action, Action.DENY)
            self.assertEqual(v_vx.reason, Reason.ENCAP_DENIED)

            v_tipc = eng.check_socket_create(801, 801, 0xD102, 30, SockType.SOCK_STREAM, 0)
            self.assertEqual(v_tipc.action, Action.DENY)
            self.assertEqual(v_tipc.reason, Reason.NONIP_OTHER_DENIED)

            # 2. Unauthorized Tier-0 root opening NETLINK_NETFILTER with SockCreateFlag.NONE (ATK_XV_14)
            eng.register_task(
                ExecInfo(
                    pid=802, start_time_ns=802, uid=0, cgroup_id=81, dev=1, ino=802,
                    binary_sha256_prefix=sha256_prefix("/usr/sbin/nft"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            v_nl = eng.check_socket_create(
                802, 802, 0xD103, Family.AF_NETLINK, SockType.SOCK_RAW, NetlinkProto.NETFILTER, SockCreateFlag.NONE
            )
            self.assertEqual(v_nl.action, Action.DENY)
            self.assertEqual(v_nl.reason, Reason.NETLINK_NETFILTER_DENIED)

            # 3. Allowlisted dhclient (DHCP_PACKET) abusing SOCK_RAW/IPPROTO_RAW -> DENIED (ATK_XV_14)
            eng.register_task(
                ExecInfo(
                    pid=803, start_time_ns=803, uid=0, cgroup_id=82, dev=1, ino=803,
                    binary_sha256_prefix=sha256_prefix("/usr/sbin/dhclient"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    daemon_caps=DaemonCap.DHCP_PACKET,
                )
            )
            v_raw = eng.check_socket_create(803, 803, 0xD104, Family.AF_INET, SockType.SOCK_RAW, Proto.RAW)
            self.assertEqual(v_raw.action, Action.DENY)
            self.assertEqual(v_raw.reason, Reason.NONIP_SOCK_RAW_DENIED)

            # 4. Ptrace-tainted dhclient attempting loopback debug exemption on AF_PACKET -> SEVER_FLOW
            eng.register_task(
                ExecInfo(
                    pid=804, start_time_ns=804, uid=0, cgroup_id=83, dev=1, ino=804,
                    binary_sha256_prefix=sha256_prefix("/usr/sbin/dhclient"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    daemon_caps=DaemonCap.DHCP_PACKET,
                )
            )
            self.assertTrue(eng.check_socket_create(804, 804, 0xD105, Family.AF_PACKET, SockType.SOCK_RAW, 3).allowed)
            eng.on_ptrace(9999, 1, 804, 804)
            v_pkt_lo = eng.check_sendmsg(804, 804, 83, 0xD105, dst_is_loopback=True, nbytes=128)
            self.assertEqual(v_pkt_lo.action, Action.SEVER_FLOW)
            self.assertEqual(v_pkt_lo.reason, Reason.TAINT_PTRACE)


class TestHotPathBenchmarkSLA(unittest.TestCase):
    def test_sendmsg_hotpath_under_200ns_p99(self) -> None:
        with IdentityEngine(seed_lo=0xAAAABBBB, seed_hi=0xCCCCDDDD) as eng:
            eng.register_task(
                ExecInfo(
                    pid=1234,
                    start_time_ns=1_000_000,
                    uid=1000,
                    cgroup_id=42,
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                )
            )
            self.assertTrue(eng.check_socket_create(1234, 1_000_000, 0xBEEF0001).allowed)
            self.assertTrue(eng.check_connect(1234, 1_000_000, 42, 0xBEEF0001, "93.184.216.34", 443).allowed)
            res = eng.bench_sendmsg(1234, 1_000_000, 42, 0xBEEF0001, iterations=200_000)
            self.assertGreater(res.ops_per_sec, 2_000_000.0)
            self.assertLess(res.p99_ns, 200, msg=f"p99={res.p99_ns} ns exceeded 200 ns SLA")


if __name__ == "__main__":
    unittest.main(verbosity=2)
