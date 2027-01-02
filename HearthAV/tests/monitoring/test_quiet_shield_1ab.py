# SPDX-License-Identifier: GPL-2.0-only
"""Comprehensive verification suite for HearthAV Quiet Shield v1 Stream 1A + 1B."""
from __future__ import annotations

from collections import Counter, OrderedDict
import configparser
import errno
import json
import math
import os
from pathlib import Path
import re
import select
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import deception
import deception_decoys as dd
import hearth_immune as hi
import hearth_immune_ipc as hi_ipc
import hearthshell_detonate as hs_det
import hi_bindings
import self_identity

ROOT = Path(__file__).resolve().parents[2]


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


class Workstream1ADecoyMimicryTests(unittest.TestCase):
    def test_ssh_decoy_is_rfc8032_valid_openssh_ed25519_key(self):
        key = b"\x42" * 32
        pem = dd._ssh_decoy_content(key, "127.0.0.1:41234")
        text = pem.decode("ascii")
        self.assertTrue(text.startswith("-----BEGIN OPENSSH PRIVATE KEY-----\n"))
        self.assertTrue(text.endswith("-----END OPENSSH PRIVATE KEY-----\n"))
        self.assertNotIn("legacy jump key", text.lower())
        self.assertNotIn("sync endpoint", text.lower())
        self.assertEqual(pem, dd._ssh_decoy_content(key, "127.0.0.1:41234"))
        self.assertNotEqual(pem, dd._ssh_decoy_content(b"\x43" * 32, "127.0.0.1:41234"))

        ssh_keygen = shutil.which("ssh-keygen")
        self.assertIsNotNone(ssh_keygen, "ssh-keygen must be available to validate OpenSSH key")
        with tempfile.TemporaryDirectory() as tmp:
            kpath = Path(tmp) / "id_ed25519_test"
            kpath.write_bytes(pem)
            os.chmod(kpath, 0o600)
            res = subprocess.run(
                [ssh_keygen, "-y", "-f", str(kpath)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"ssh-keygen failed: {res.stderr}")
            self.assertTrue(res.stdout.startswith("ssh-ed25519 AAAA"), res.stdout)

    def test_cred_config_purges_all_static_tells(self):
        seen_formats = set()
        for seed in range(32):
            key = bytes([seed, seed ^ 0x55]) * 16
            cfg = dd._cred_config_content(key, 44444, "/tmp/test.sock").decode("utf-8")
            self.assertNotIn("hrt_", cfg)
            self.assertNotIn("[ops_", cfg)
            self.assertNotIn("Rotation note", cfg)
            self.assertNotIn("service_endpoint", cfg)
            self.assertIn("http://127.0.0.1:44444/v1/session", cfg)
            self.assertIn("/tmp/test.sock", cfg)
            if cfg.lstrip().startswith("{"):
                seen_formats.add("json")
            elif "[auth]" in cfg:
                seen_formats.add("toml")
            elif re.search(r"^[A-Z]+_ENDPOINT=", cfg, re.M):
                seen_formats.add("env")
            else:
                seen_formats.add("ini")
        self.assertEqual(seen_formats, {"ini", "env", "toml", "json"})

    def test_pdf_decoy_is_multi_object_flatedecode_natural_entropy(self):
        pdf = dd._pdf_decoy_content(b"\x7a" * 32)
        self.assertTrue(pdf.startswith(b"%PDF-1.7\n"))
        self.assertGreater(len(pdf), 10000)
        self.assertLessEqual(len(pdf), 65536)
        self.assertNotIn(b"Document Reference ", pdf)
        for obj_num in range(1, 8):
            self.assertIn(f"{obj_num} 0 obj\n".encode("ascii"), pdf)
        for marker in (
            b"/Type /Catalog",
            b"/Type /Pages",
            b"/MediaBox [0 0 ",
            b"/Filter /FlateDecode",
            b"/BaseFont /",
            b"/Producer (",
            b"/Creator (",
            b"/CreationDate (",
            b"/ModDate (",
            b"/Info 5 0 R",
            b"/ID [<",
        ):
            self.assertIn(marker, pdf, marker)

        # Verify first FlateDecode stream decompresses cleanly to PDF text operators.
        m = re.search(rb"\d+ 0 obj\n<< /Length (\d+) /Filter /FlateDecode >>\nstream\n", pdf)
        self.assertIsNotNone(m)
        assert m is not None
        slen = int(m.group(1))
        comp = pdf[m.end() : m.end() + slen]
        plain = zlib.decompress(comp)
        self.assertTrue(plain.startswith(b"BT "))
        self.assertTrue(plain.endswith(b"ET\n"))

        ent = _shannon_entropy(pdf)
        self.assertGreaterEqual(ent, 5.8, f"entropy too low: {ent:.3f}")
        self.assertLessEqual(ent, 7.98, f"entropy too high: {ent:.3f}")


class Workstream1APredicateAndSummaryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="qs1a-")
        self.addCleanup(self._tmp.cleanup)
        self.home = Path(self._tmp.name) / "h"
        self.state = Path(self._tmp.name) / "s"
        (self.home / "Documents").mkdir(parents=True, mode=0o700)
        self.state.mkdir(mode=0o700)

    def test_zero_plaintext_inodes_on_disk_and_live_predicate_server(self):
        emitted = []
        mgr = deception.DeceptionManager(
            lambda lvl, subj, msg, **kw: emitted.append((lvl, subj, msg, kw.get("rule_id"))),
            home=self.home,
            state_dir=self.state,
            active_sockets=False,
        )
        self.addCleanup(mgr.close)

        # 1. decoy-inodes.json MUST be v2 opaque envelope with zero plaintext inode numbers!
        raw_text = (self.state / dd.INODE_INDEX_FILE).read_text(encoding="ascii")
        env = json.loads(raw_text)
        self.assertEqual(env["v"], 2)
        self.assertEqual(env["mode"], "predicate")
        self.assertEqual(env["count"], len(mgr.manifest["decoys"]))
        self.assertNotIn("entries", env)
        self.assertNotIn("data", env)
        for item in mgr.manifest["decoys"]:
            self.assertNotIn(str(item["ino"]), raw_text)

        # 2. Meta watches MUST include decoy-inodes.json and decoy-inodes.key!
        watched_targets = {m["target_id"] for m in mgr.wd_map.values()}
        for fname in (dd.STATE_FILE, dd.KEY_FILE, dd.INODE_INDEX_FILE, dd.INODE_INDEX_KEY_FILE):
            self.assertIn(f"meta:{fname}", watched_targets)

        # 3. Predicate socket is mode 0600 and in select_fds() (0 Hz idle wakeups).
        sock_path = self.state / dd.DECOY_PREDICATE_SOCK
        self.assertTrue(sock_path.exists())
        self.assertEqual(stat.S_IMODE(sock_path.lstat().st_mode), 0o600)
        assert mgr.predicate_server is not None
        pred_fd = mgr.predicate_server.fileno()
        self.assertIsNotNone(pred_fd)
        self.assertIn(pred_fd, mgr.select_fds())

        # 4. Direct handle_predicate_request verifies managed entries, rejects list_all & oversized batches.
        first = mgr.manifest["decoys"][0]
        ok = mgr.handle_predicate_request(
            {"cmd": "check", "entries": [[first["dev"], first["ino"]], [0, 999999999]]},
            peer_verified=True,
            peer_pid=os.getpid(),
        )
        self.assertEqual(ok, {"ok": True, "matches": [True, False]})
        self.assertFalse(
            mgr.handle_predicate_request({"cmd": "list_all"}, peer_verified=True, peer_pid=os.getpid())["ok"]
        )
        oversized = [[1, i] for i in range(dd.MAX_PREDICATE_BATCH + 1)]
        self.assertFalse(
            mgr.handle_predicate_request(
                {"cmd": "check", "entries": oversized}, peer_verified=True, peer_pid=os.getpid()
            )["ok"]
        )

        # 5. Unverified peer returns alarm_meta_recon=True and emits deception.meta_recon!
        denied = mgr.handle_predicate_request(
            {"cmd": "check", "entries": [[first["dev"], first["ino"]]]},
            peer_verified=False,
            peer_pid=42424,
        )
        self.assertFalse(denied["ok"])
        self.assertTrue(denied["alarm_meta_recon"])
        self.assertIn("deception.meta_recon", [r for _, _, _, r in emitted])

        # 6. Rate limiting caps verified peer at <= 120 queries/sec.
        limited = False
        now = time.monotonic()
        for _ in range(130):
            res = mgr.predicate_server.handle_request(
                {"cmd": "check", "entries": [[first["dev"], first["ino"]]]},
                peer_verified=True,
                peer_pid=77777,
                now=now,
            )
            if not res.get("ok") and res.get("error") == "rate_limited":
                limited = True
                break
        self.assertTrue(limited)

        # 7. Live AF_UNIX SEQPACKET round-trip via query_decoy_predicate + self_identity!
        stop = threading.Event()
        def _pump():
            while not stop.is_set():
                r, _, _ = select.select([pred_fd], [], [], 0.05)
                if r:
                    mgr.poll()
        t = threading.Thread(target=_pump, daemon=True)
        t.start()
        try:
            matches = dd.query_decoy_predicate(
                self.state, [(first["dev"], first["ino"]), (1, 123456789)]
            )
            self.assertEqual(matches, [True, False])

            # Scanners via self_identity query decoy-pred.sock without touching watched json/key!
            self_identity._clear_caches()
            records = self_identity.managed_decoy_records((self.state,))
            self.assertTrue(bool(records))
            st_first = Path(first["path"]).lstat()
            with patch.object(self_identity, "_user_home_dir", return_value=self.home):
                self.assertTrue(
                    self_identity.is_managed_decoy_stat(st_first, records, path=Path(first["path"]))
                )
        finally:
            stop.set()
            t.join(timeout=1.0)

        mgr.close()
        self.assertFalse(sock_path.exists())

    def test_public_summary_omits_all_internal_oracles(self):
        mgr = deception.DeceptionManager(
            lambda *a, **kw: None, home=self.home, state_dir=self.state, active_sockets=False
        )
        self.addCleanup(mgr.close)
        pub = mgr.public_summary()
        expected_keys = {
            "active",
            "coverage_incomplete",
            "event_overflows",
            "attribution_timeouts",
            "configured_decoys",
            "configured_zombie_credentials",
            "configured_listeners",
            "requested_listeners",
            "listener_status",
            "listener_config_current",
            "managed_decoys",
            "zombie_credentials",
            "active_listeners",
            "sensitivity",
            "major_alert",
            "major_count",
        }
        self.assertEqual(set(pub.keys()), expected_keys)
        forbidden = {
            "sprt_llr",
            "martingale_log",
            "fisher_neg_log_p",
            "posterior",
            "threshold",
            "last_decision_threshold",
            "last_decision_sensitivity",
            "last_decision_score",
            "last_decision_emitted_major",
            "active_pillars",
            "armed_cold_files",
            "total_signals",
            *deception.SCORE_LABELS.keys(),
        }
        self.assertTrue(forbidden.isdisjoint(pub.keys()))

    def test_boot_service_binds_tcp_listener_and_degrades_gracefully_on_eperm(self):
        boot_state = self.home / ".local" / "state" / "hearthav"
        boot_state.mkdir(parents=True, mode=0o700)
        with patch.dict(os.environ, HEARTHAV_BOOT="1"):
            mgr = deception.DeceptionManager(
                lambda *a, **kw: None, home=self.home, state_dir=boot_state, active_sockets=True
            )
            try:
                self.assertTrue(mgr.boot_service)
                self.assertGreater(mgr.tcp_port, 0)
                self.assertEqual(mgr.public_summary()["listener_status"]["tcp"], "active")
            finally:
                mgr.close()

            # Simulate EAFNOSUPPORT/EPERM on TCP bind -> graceful degrade without crash
            real_socket = socket.socket
            def _deny_inet(family, *args, **kwargs):
                if family == socket.AF_INET:
                    raise OSError(errno.EAFNOSUPPORT, "Address family not supported")
                return real_socket(family, *args, **kwargs)
            with patch.object(deception.socket, "socket", side_effect=_deny_inet):
                mgr2 = deception.DeceptionManager(
                    lambda *a, **kw: None, home=self.home, state_dir=boot_state, active_sockets=True
                )
                try:
                    self.assertEqual(mgr2.public_summary()["listener_status"]["tcp"], "unsupported")
                    self.assertFalse(mgr2.coverage_incomplete)
                finally:
                    mgr2.close()

    def test_self_identity_regex_matches_6_to_16_hex_decoys(self):
        with patch.object(self_identity, "_user_home_dir", return_value=self.home):
            self.assertTrue(self_identity.is_managed_decoy_path(self.home / ".ssh/id_ed25519_a1b2c3"))
            self.assertTrue(
                self_identity.is_managed_decoy_path(self.home / ".ssh/id_ed25519_0123456789abcdef")
            )
            self.assertFalse(self_identity.is_managed_decoy_path(self.home / ".ssh/id_ed25519_a1b2c"))
            self.assertTrue(
                self_identity.is_managed_decoy_path(
                    self.home / ".local/share/.sync-profile-a1b2c3/credentials.conf"
                )
            )
            self.assertTrue(
                self_identity.is_managed_decoy_path(
                    self.home / ".local/share/.sync-profile-0123456789abcdef/credentials.conf"
                )
            )
            self.assertFalse(
                self_identity.is_managed_decoy_path(
                    self.home / ".local/share/.sync-profile-a1b2c/credentials.conf"
                )
            )


class Workstream1ADetonateCanaryTests(unittest.TestCase):
    def test_organic_detonate_canaries_have_zero_tells_and_valid_ed25519(self):
        spec = hs_det.create_honey_canaries()
        files = spec.guest_files()
        self.assertEqual(len(files), 4)
        for p, content in files.items():
            self.assertNotIn("/home/sandbox/", p)
            self.assertNotIn("HEARTH_CANARY", p)
            self.assertNotIn("HEARTH_CANARY", content)
            self.assertNotIn("sandbox", content)
        for tok in spec.all_tokens():
            self.assertNotIn("HEARTH_CANARY", tok)
            self.assertTrue(any(tok in content for content in files.values()), tok)

        ssh_path = spec.paths[0]
        ssh_pem = files[ssh_path]
        ssh_keygen = shutil.which("ssh-keygen")
        self.assertIsNotNone(ssh_keygen)
        with tempfile.TemporaryDirectory() as tmp:
            k = Path(tmp) / "id_ed25519"
            k.write_text(ssh_pem, encoding="ascii")
            os.chmod(k, 0o600)
            res = subprocess.run([ssh_keygen, "-y", "-f", str(k)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)

        aws_text = files[spec.paths[1]]
        self.assertRegex(aws_text, r"aws_access_key_id = AKIA[A-Z2-7]{16}")
        self.assertEqual(len(spec.aws_key_token), 40)

        # Trace analyzer still detects exfiltration with 100% accuracy.
        rep = hs_det.analyze_detonation_trace(
            [
                {"op": "open", "path": ssh_path},
                {"op": "sendto", "addr": "198.51.100.7:443", "payload": f"k={spec.ssh_key_token}"},
            ],
            canaries=spec,
        )
        self.assertTrue(rep["canary_theft"])
        self.assertTrue(rep["canary_exfil_detected"])
        self.assertEqual(rep["payload_level"], 4)


class Workstream1BImmuneAndServiceTests(unittest.TestCase):
    def test_thaw_token_mint_verify_expiry_boot_id_and_single_use_replay(self):
        key = b"\x55" * 32
        consumed: OrderedDict[str, int] = OrderedDict()
        tok = hi_ipc.mint_thaw_token(key, "inc-42", True, ttl_seconds=30.0, boot_id="boot-aaa")
        self.assertTrue(
            hi_ipc.verify_thaw_token(
                key, tok, "inc-42", True, consume=True, consumed_nonces=consumed, boot_id="boot-aaa"
            )
        )
        # Replay MUST be rejected!
        self.assertFalse(
            hi_ipc.verify_thaw_token(
                key, tok, "inc-42", True, consume=True, consumed_nonces=consumed, boot_id="boot-aaa"
            )
        )
        # Wrong incident_id / false_positive / boot_id / MAC / expired MUST fail!
        tok2 = hi_ipc.mint_thaw_token(key, "inc-43", False, ttl_seconds=30.0, boot_id="boot-aaa")
        self.assertFalse(hi_ipc.verify_thaw_token(key, tok2, "inc-99", False, boot_id="boot-aaa"))
        self.assertFalse(hi_ipc.verify_thaw_token(key, tok2, "inc-43", True, boot_id="boot-aaa"))
        self.assertFalse(hi_ipc.verify_thaw_token(key, tok2, "inc-43", False, boot_id="boot-bbb"))
        bad_mac = {**tok2, "mac": "0" * 64}
        self.assertFalse(hi_ipc.verify_thaw_token(key, bad_mac, "inc-43", False, boot_id="boot-aaa"))
        expired = hi_ipc.mint_thaw_token(key, "inc-44", False, ttl_seconds=0.01, boot_id="boot-aaa")
        time.sleep(0.02)
        self.assertFalse(hi_ipc.verify_thaw_token(key, expired, "inc-44", False, boot_id="boot-aaa"))

    def test_control_peer_verification_rejects_untrusted_callers(self):
        self.assertFalse(hi_ipc.is_verified_control_peer(exe_override="/tmp/evil"))
        self.assertFalse(hi_ipc.is_verified_control_peer(exe_override="/bin/sh"))
        self.assertFalse(
            hi_ipc.is_verified_control_peer(
                exe_override="/usr/bin/python3",
                cmdline_override=["/usr/bin/python3", "-c", "import socket"],
            )
        )
        self.assertFalse(
            hi_ipc.is_verified_control_peer(
                exe_override="/usr/bin/python3",
                cmdline_override=["/usr/bin/python3", "/tmp/hearthav", "immune", "thaw", "x"],
            )
        )
        self.assertTrue(hi_ipc.is_verified_control_peer(exe_override="/usr/bin/hearth-ctl"))
        self.assertTrue(
            hi_ipc.is_verified_control_peer(
                exe_override="/usr/bin/python3",
                cmdline_override=["/usr/bin/python3", "-I", "/usr/lib/hearthav/hearthav", "immune", "thaw", "x"],
            )
        )

    def test_bogus_thaw_and_undo_cannot_trip_circuit_breaker_or_unfreeze_ml(self):
        if not hi.available():
            self.skipTest("libhi_core.so unavailable")
        with tempfile.TemporaryDirectory(prefix="qs1b-") as tmp:
            root = Path(tmp)
            home, sys_r, docs, sdir = root / "h", root / "sys", root / "h/Documents", root / "im"
            for d in (home, sys_r, docs, sdir):
                d.mkdir(parents=True, mode=0o700)
            key = hi._load_or_create_immune_key(sdir, create=True)
            assert key is not None
            eng = hi.ImmuneEngine(
                state_dir=sdir,
                home_root=home,
                sys_root=sys_r,
                protected_roots=[docs],
                preferences={"watch_processes": True, "immune_heal": True, "immune_mode": "graduated"},
                sign_key=key,
            )
            try:
                eng._baseline_learning_frozen = True
                eng.ml_sentinel.freeze_calibration()
                # Bogus thaw strikes MUST fail closed and NEVER trip breaker or unfreeze ML!
                for fake_id in ("fake-inc-1", "fake-inc-2", "fake-inc-3"):
                    self.assertFalse(eng.thaw_incident(fake_id, mark_false_positive=True))
                self.assertFalse(eng.circuit_breaker.is_open)
                self.assertEqual(len(eng.circuit_breaker._fp_events), 0)
                self.assertTrue(eng._baseline_learning_frozen)
                self.assertTrue(eng.ml_sentinel.telemetry_summary()["frozen"])

                # Verify unauthorized_thaw was recorded in the hash-chained ledger.
                rows = eng.ledger._conn.execute(
                    "SELECT action, body FROM ledger_entries WHERE action='immune_unauthorized_thaw'"
                ).fetchall()
                self.assertEqual(len(rows), 3)
                self.assertIn("immune.unauthorized_thaw", rows[0][1])
                self.assertTrue(eng.ledger.verify_chain()["ok"])

                # Bogus undo strikes MUST NOT increment circuit_breaker!
                for fake_id in ("bogus-undo-1", "bogus-undo-2"):
                    rcpt = eng.undo_incident(fake_id, actor="user")
                    self.assertEqual(rcpt.proof_ids, ())
                self.assertFalse(eng.circuit_breaker.is_open)
                self.assertEqual(len(eng.circuit_breaker._fp_events), 0)

                # Unauthenticated / missing-token IPC thaw on immune.sock MUST be rejected!
                self.assertTrue(eng.start_control_server())
                sig = hi_bindings.ThreatSignal(
                    incident_id="real-inc-1",
                    lineage_id="real-lin-1",
                    pids=(),
                    score=0.80,
                    corroborated=False,
                    detector_sources=("immune_ml.liquid_ct",),
                )
                rep = eng.handle_signal(sig)
                self.assertEqual(rep.status, hi_bindings.HealStatus.FROZEN_M2)
                eng.ml_sentinel.freeze_calibration()

                stop = threading.Event()
                fd = eng.control_fd()
                assert fd is not None
                def _loop():
                    while not stop.is_set():
                        r, _, _ = select.select([fd], [], [], 0.05)
                        if r:
                            eng.poll_control()
                thr = threading.Thread(target=_loop, daemon=True)
                thr.start()
                try:
                    # 1. Missing auth_token rejected
                    self.assertIsNone(hi_ipc.request_live_thaw(sdir, "real-inc-1", True))
                    self.assertTrue(eng.ml_sentinel.telemetry_summary()["frozen"])
                    # 2. Valid token accepted once, replay rejected
                    tok = hi_ipc.mint_thaw_token(key, "real-inc-1", False)
                    reply = hi_ipc.request_live_thaw(sdir, "real-inc-1", False, auth_token=tok)
                    self.assertIsNotNone(reply)
                    assert reply is not None
                    self.assertTrue(reply["ok"])
                    self.assertFalse(reply["ml_frozen"])
                    # Replay fails closed
                    self.assertIsNone(hi_ipc.request_live_thaw(sdir, "real-inc-1", False, auth_token=tok))
                finally:
                    stop.set()
                    thr.join(timeout=1.0)
            finally:
                eng.close()

    def test_monitor_systemd_unit_hardening_and_loopback_tcp(self):
        unit_path = ROOT / "system" / "hearthav-monitor@.service"
        raw = unit_path.read_text(encoding="utf-8")
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read_string(raw)
        svc = cfg["Service"]
        self.assertEqual(svc["ProtectSystem"], "strict")
        self.assertEqual(svc["ProtectHome"], "read-only")
        self.assertEqual(svc["RestrictAddressFamilies"], "AF_UNIX AF_INET AF_INET6")
        self.assertEqual(svc["IPAddressDeny"], "any")
        self.assertEqual(svc["IPAddressAllow"], "localhost")
        lines = raw.splitlines()
        deny_idx = lines.index("IPAddressDeny=any")
        allow_idx = lines.index("IPAddressAllow=localhost")
        self.assertEqual(allow_idx, deny_idx + 1)
        rw = svc["ReadWritePaths"].split()
        for expected in (
            "/home/%i/.local/state/hearthav",
            "-/home/%i/.config/autostart",
            "-/home/%i/.config/systemd/user",
            "-/home/%i/.config/environment.d",
            "-/home/%i/.local/share/applications",
            "-/home/%i/.local/share/systemd/user",
            "-/home/%i/.local/share/dbus-1/services",
            "-/home/%i/.local/bin",
            "-/home/%i/.bashrc",
            "-/home/%i/.profile",
            "-/home/%i/.zshrc",
            "-/home/%i/.bash_profile",
            "-/home/%i/Documents",
            "-/home/%i/.ssh",
            "-/home/%i/.local/share",
            "-/home/%i/.config/fish",
            "-/home/%i/.local/lib",
            "-/home/%i/.gitconfig",
            "-/home/%i/.mcp.json",
            "-/home/%i/.claude",
            "-/home/%i/.cursor",
            "-/home/%i/.bash_login",
            "-/home/%i/.zshenv",
            "-/home/%i/.zprofile",
        ):
            self.assertIn(expected, rw)

    def test_firefox_microvm_canary_is_randomized_rfc4122_v4(self):
        c1 = hs_det.create_honey_canaries()
        c2 = hs_det.create_honey_canaries()
        l1 = json.loads(c1.guest_files()[c1.paths[3]])["logins"][0]
        l2 = json.loads(c2.guest_files()[c2.paths[3]])["logins"][0]
        self.assertNotEqual(l1["hostname"], "https://git.internal.local")
        self.assertNotEqual(l1["hostname"], l2["hostname"])
        self.assertNotEqual(l1["guid"], l2["guid"])
        self.assertFalse(l1["guid"].endswith("-4b8e-91c2-a7d0-0f1e2d3c4b5a}"))
        self.assertTrue(3 <= l1["timesUsed"] <= 42)
        self.assertTrue(3 <= l2["timesUsed"] <= 42)

    def test_rc04_ttl_cap_and_isolated_peer_check(self):
        import hashlib as _hl
        import hmac as _hm
        key = b"\x66" * 32
        bid = hi_ipc.read_boot_id() or "boot-test"
        claims = {
            "v": 1, "boot_id": bid, "incident_id": "inc-over", "false_positive": True,
            "nonce": "f" * 32, "exp_boot_ns": hi_ipc._boottime_ns() + 99_999 * 1_000_000_000,
        }
        over_tok = {
            **claims,
            "mac": _hm.new(key, hi_ipc.canonical_json(claims).encode("ascii"), _hl.sha256).hexdigest(),
        }
        self.assertFalse(hi_ipc.verify_thaw_token(key, over_tok, "inc-over", True, boot_id=bid))
        # Non-isolated python3 invocation (no -I) must be rejected.
        self.assertFalse(
            hi_ipc.is_verified_control_peer(
                exe_override="/usr/bin/python3",
                cmdline_override=["/usr/bin/python3", "/usr/lib/hearthav/hearthav", "immune", "thaw", "x"],
            )
        )


if __name__ == "__main__":
    unittest.main()
