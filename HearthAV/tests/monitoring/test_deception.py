# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic scoring examples and local Linux trap integration checks.

These controls verify configured decisions. They cannot establish detection
accuracy or estimate a false alarm rate on operational devices.
"""
import math
import os
from pathlib import Path
import select
import socket
import stat
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import alert_rules
import audit
import deception
import decisions
import events
import guard
import investigation
import notify
import portable


class StatisticalEngineTests(unittest.TestCase):
    def test_scoring_formula_examples(self):
        # Hypergeometric: N=10, K=3, n=4, P(X>=3) = C(3,3)*C(7,1)/C(10,4) = 7/210 = 1/30
        p_hyp = deception.hypergeometric_tail_p(10, 3, 4, 3)
        self.assertAlmostEqual(p_hyp, 7.0 / 210.0, places=9)
        self.assertEqual(deception.hypergeometric_tail_p(100, 10, 5, 0), 1.0)

        # Poisson upper tail: lambda=1.0, P(X>=2) = 1 - e^-1 * (1 + 1) = 1 - 2/e
        p_pois = deception.poisson_upper_tail_p(1.0, 2)
        self.assertAlmostEqual(p_pois, 1.0 - 2.0 * math.exp(-1.0), places=9)
        # Extreme upper tail remains numerically stable and tiny
        self.assertLess(deception.poisson_upper_tail_p(0.05, 5), 1e-8)

        # Fisher combined p for d=2 with p1=p2=e^-3 -> x/2 = 6 -> e^-6 * (1 + 6)
        p_fish = deception.fisher_combined_p([math.exp(-3.0), math.exp(-3.0)])
        self.assertAlmostEqual(p_fish, 7.0 * math.exp(-6.0), places=9)

        # The display transform increases with its input.
        p_low = deception.bayesian_posterior(0.0)
        p_mid = deception.bayesian_posterior(5.0)
        p_high = deception.bayesian_posterior(10.0)
        self.assertAlmostEqual(p_low, deception.PRIOR_INTRUSION, places=6)
        self.assertLess(p_low, p_mid)
        self.assertGreater(p_high, 0.99)

        # Regular and irregular timing fixtures have different configured bonuses.
        fast_bonus, _ = deception.react_cadence_llr([100.0, 100.4, 100.8, 101.1])
        react_bonus, _ = deception.react_cadence_llr([100.0, 105.0, 110.2, 115.1, 120.0])
        human_bonus, _ = deception.react_cadence_llr([100.0, 102.0, 148.0, 151.0])
        self.assertGreater(fast_bonus, 1.5)
        self.assertGreater(react_bonus, 1.0)
        self.assertEqual(human_bonus, 0.0)

    def test_ten_daily_interactive_lookups_remain_below_threshold(self):
        eng = deception.EvidenceEngine(sensitivity="balanced")
        t = 1000.0
        # 10 separate normal interactive human reads of single old documents over days
        for i in range(10):
            dec = eng.record(
                deception.PILLAR_COLD_REAL,
                t + i * 86400.0,
                target_id=f"doc-{i}",
                dir_id="dir-0",
                interactive_human=True,
                tainted=False,
            )
            self.assertFalse(dec["major"], dec)
            self.assertFalse(dec["emit_major"], dec)
        # The running term stays at its floor in this sparse control.
        self.assertEqual(eng.martingale_log, 0.0)

    def test_single_accidental_interactive_cred_read_is_advisory_only(self):
        eng = deception.EvidenceEngine(sensitivity="balanced")
        dec = eng.record(
            deception.PILLAR_CREDENTIAL,
            1000.0,
            target_id="ssh-1",
            dir_id="ssh",
            interactive_human=True,
            tainted=False,
        )
        self.assertFalse(dec["major"])
        self.assertFalse(dec["emit_major"])
        # Rapid duplicate opens of the same file within 30s must not inflate evidence
        for dt in (1.0, 2.0, 5.0, 10.0):
            rep = eng.record(
                deception.PILLAR_CREDENTIAL,
                1000.0 + dt,
                target_id="ssh-1",
                dir_id="ssh",
                interactive_human=True,
                tainted=False,
            )
            self.assertFalse(rep["major"])

    def test_two_signal_categories_four_hours_apart_trigger_major_alert(self):
        eng = deception.EvidenceEngine(sensitivity="balanced")
        # Stage 1: Untainted credential decoy read at t=0 (sub-threshold alone)
        d1 = eng.record(
            deception.PILLAR_CREDENTIAL,
            1000.0,
            target_id="cred-1",
            dir_id="ssh",
            interactive_human=True,
            tainted=False,
        )
        self.assertFalse(d1["major"])
        # The second synthetic category arrives four hours later.
        d2 = eng.record(
            deception.PILLAR_META_RECON,
            1000.0 + 4 * 3600.0,
            target_id="meta:bpftool",
            dir_id="meta",
            interactive_human=False,
            tainted=True,
        )
        self.assertTrue(d2["major"], d2)
        self.assertTrue(d2["emit_major"], d2)
        self.assertGreater(d2["posterior"], 0.99)
        self.assertEqual(len(d2["active_pillars"]), 2)

    def test_headless_cold_file_sweep_triggers_major_alert(self):
        eng = deception.EvidenceEngine(sensitivity="balanced")
        # 1st idle cold read: high suspicion but below 10.0 alone
        d1 = eng.record(
            deception.PILLAR_COLD_REAL,
            2000.0,
            target_id="cold-1",
            dir_id="dir-a",
            interactive_human=False,
            tainted=False,
            total_cold=600,
            armed_cold=48,
        )
        self.assertFalse(d1["major"])
        # 2nd distinct armed cold file in a second directory 12 seconds later -> MAJOR!
        d2 = eng.record(
            deception.PILLAR_COLD_REAL,
            2012.0,
            target_id="cold-2",
            dir_id="dir-b",
            interactive_human=False,
            tainted=False,
            total_cold=600,
            armed_cold=48,
        )
        self.assertTrue(d2["major"], d2)
        self.assertTrue(d2["emit_major"], d2)

    def test_tier_zero_invariants_and_sensitivity_ordering(self):
        self.assertLess(deception.THRESHOLDS["sensitive"], deception.THRESHOLDS["balanced"])
        self.assertLess(deception.THRESHOLDS["balanced"], deception.THRESHOLDS["cautious"])
        for pillar in (deception.PILLAR_CANARY_MUTATION, deception.PILLAR_ACTIVE_TRAP):
            eng = deception.EvidenceEngine(sensitivity="cautious")
            dec = eng.record(pillar, 100.0, target_id="t1", dir_id="d1")
            self.assertTrue(dec["major"], (pillar, dec))
            self.assertTrue(dec["emit_major"], (pillar, dec))
            self.assertEqual(dec["reason_code"], "tier_zero_invariant")


class LiveTrapAndPackagingTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="hearthav-decoy-")
        self.addCleanup(self._tmp.cleanup)
        self.home = Path(self._tmp.name) / "home"
        self.state = Path(self._tmp.name) / "state"
        self.home.mkdir(mode=0o700)
        (self.home / "Documents").mkdir(mode=0o700)
        self.state.mkdir(mode=0o700)

    def test_packaging_signals_guidance_and_mcp_restriction(self):
        self.assertIn(f"{guard.LIB}/deception.py", guard.SOURCES)
        self.assertIn("deception.py", portable.sources())
        for msg, rule in deception.SIGNALS.items():
            self.assertIn(msg, alert_rules.SIGNALS)
            self.assertEqual(alert_rules.SIGNALS[msg], rule)
            self.assertIn(rule, alert_rules.DESCRIPTIONS)
            # AI/MCP agents must NEVER be able to mark deception alerts safe!
            self.assertTrue(decisions.mcp_restricted("review", rule), rule)
            self.assertTrue(decisions.mcp_restricted("match", rule), rule)
        guidance = audit.kernel_guidance("deception.major")
        for phrase in ("disconnect", "full", "offline scan"):
            self.assertIn(phrase, guidance.lower())
            self.assertIn(phrase, deception.MAJOR_ALERT.lower())
        for phrase in ("clean device", "can trigger", "identify the reader", "confirm compromise"):
            self.assertIn(phrase, guidance.lower())

    def test_document_guidance_separates_observed_access_from_attribution(self):
        guidance = audit.kernel_guidance("deception.cold_sweep")
        for phrase in ("indexing", "backup", "scan", "disconnect", "offline scan", "major alert"):
            self.assertIn(phrase, guidance.lower())
        for phrase in ("identify the reader", "confirm compromise"):
            self.assertIn(phrase, guidance.lower())
        self.assertNotEqual(guidance, audit.kernel_guidance("deception.canary_mutation"))

    def test_critical_notice_keeps_the_precautions_and_names_ordinary_bulk_reads(self):
        for phrase in ("major alert threshold", "network", "activity", "indexing", "backups",
                       "keep flagged files closed", "full scan", "offline scan", "trusted recovery media"):
            self.assertIn(phrase, deception.MAJOR_NOTICE.lower())

    def test_provision_anti_fingerprinting_and_cleanup(self):
        # Create an existing user document to test organic naming + non-overwrite
        existing = self.home / "Documents" / "project-2026-notes.pdf"
        existing.write_bytes(b"real user content")
        manifest = deception.provision(self.home, self.state)
        self.assertEqual(len(manifest["decoys"]), 3)
        for item in manifest["decoys"]:
            p = Path(item["path"])
            self.assertTrue(p.is_file())
            # No obvious static decoy words in filenames
            low = p.name.lower()
            for banned in ("canary", "honeypot", "bait", "trap", "hearthav"):
                self.assertNotIn(banned, low)
            st = p.lstat()
            if item["role"] in ("ssh_cred", "config_cred"):
                self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
            if item["role"] == "doc_ransom":
                data = p.read_bytes()
                self.assertTrue(data.startswith(b"%PDF-1.7"))
                self.assertGreater(len(data), 10000)
        # Existing user file untouched
        self.assertEqual(existing.read_bytes(), b"real user content")
        # Idempotent second call creates no duplicates
        manifest2 = deception.provision(self.home, self.state)
        self.assertEqual(len(manifest2["decoys"]), 3)
        # Cleanup removes only untouched HearthAV decoys and keeps real user file
        removed = deception.cleanup(self.state)
        self.assertEqual(removed, 3)
        self.assertTrue(existing.exists())

    def test_live_ransomware_canary_ignores_reads_and_fires_major_on_write(self):
        emitted = []
        mgr = deception.DeceptionManager(
            lambda level, path, reason, **kw: emitted.append((level, path, reason, kw.get("rule_id"))),
            home=self.home,
            state_dir=self.state,
        )
        self.addCleanup(mgr.close)
        doc_item = next(d for d in mgr.manifest["decoys"] if d["role"] == "doc_ransom")
        doc_path = Path(doc_item["path"])

        # Reading the ransomware canary must NOT trigger any alert (0 indexer/user FPs)
        _ = doc_path.read_bytes()
        mgr.poll(time.monotonic())
        self.assertEqual(emitted, [])

        # Modifying the ransomware canary MUST trigger canary_mutation + deception.major!
        with doc_path.open("ab") as f:
            f.write(b"ENCRYPTED")
        mgr.poll(time.monotonic())
        rules = [r for _, _, _, r in emitted]
        self.assertIn("deception.canary_mutation", rules)
        self.assertIn("deception.major", rules)
        self.assertTrue(mgr.summary()["major_alert"])
        major_ev = next(e for e in emitted if e[3] == "deception.major")
        self.assertEqual(major_ev[0], "match")
        self.assertIn("Disconnect", major_ev[2])
        self.assertIn("full scan", major_ev[2])
        self.assertIn("offline scan", major_ev[2])

    def test_live_active_tcp_and_unix_canary_sockets(self):
        emitted = []
        mgr = deception.DeceptionManager(
            lambda level, path, reason, **kw: emitted.append((level, path, reason, kw.get("rule_id"))),
            home=self.home,
            state_dir=self.state,
        )
        self.addCleanup(mgr.close)
        self.assertGreater(mgr.tcp_port, 0)
        self.assertTrue(Path(mgr.unix_path).exists())

        # Connect to the secret loopback TCP canary listener
        with socket.create_connection(("127.0.0.1", mgr.tcp_port), timeout=2):
            readable, _, _ = select.select(mgr.select_fds(), [], [], 1.0)
            self.assertTrue(readable)
            mgr.poll(time.monotonic())
        rules = [r for _, _, _, r in emitted]
        self.assertIn("deception.active_trap", rules)
        self.assertIn("deception.major", rules)

        # Connect to the secret Unix domain canary socket
        emitted.clear()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect(mgr.unix_path)
            mgr.poll(time.monotonic())
        self.assertIn("deception.active_trap", [r for _, _, _, r in emitted])

    def manager(self):
        manager = deception.DeceptionManager(lambda *a, **kw: None, home=self.home,
                                            state_dir=self.state, active_sockets=False)
        self.addCleanup(manager.close)
        return manager

    def test_cold_names_use_filesystem_bytes_including_legacy_encodings(self):
        paths = []
        old = time.time() - 60 * 86400
        for name in (os.fsdecode(b"notes-\xE9"), "notes-é"):
            path = self.home / "Documents" / name / (name + ".txt")
            path.parent.mkdir()
            path.write_bytes(b"ordinary document\n" * 80)
            os.utime(path, (old, old))
            paths.append(str(path))
        mgr = self.manager()
        self.assertEqual(mgr.refresh_cold_pool(time.monotonic(), force=True), 2)
        self.assertEqual(set(mgr.armed_cold), set(paths))
        for field in ("target_id", "dir_id"):
            self.assertEqual(len({meta[field] for meta in mgr.armed_cold.values()}), 2)
        self.assertNotIn("notes-", str(mgr.summary()))

    def test_registered_legacy_name_remains_watched(self):
        marker = self.home / os.fsdecode(b"retired-\xE9")
        marker.write_bytes(b"inert retired record")
        marker.chmod(0o600)
        deception.retire_credential(marker, state_dir=self.state)
        mgr = self.manager()
        self.assertEqual(mgr.summary()["zombie_credentials"], 1)
        self.assertNotIn("retired-", str(mgr.summary()))

    def test_full_pool_skips_ranking_but_fills_a_later_vacancy(self):
        mgr = self.manager()
        old = time.time() - 60 * 86400
        for n in range(deception.MAX_COLD_REAL + 1):
            path = self.home / "Documents" / f"record-{n}.txt"
            path.write_bytes(b"ordinary document\n" * 80)
            os.utime(path, (old, old))
        now = time.monotonic()
        self.assertEqual(mgr.refresh_cold_pool(now, force=True), deception.MAX_COLD_REAL)
        spare, = set(mgr.cold_candidates) - set(mgr.armed_cold)
        with patch.object(deception.hmac, "new", wraps=deception.hmac.new) as rank:
            self.assertEqual(mgr.refresh_cold_pool(now + 61), deception.MAX_COLD_REAL)
            self.assertEqual(rank.call_count, 0)
        self.assertEqual(mgr.last_cold_rearm, now + 61)
        old_path, old_meta = next(iter(mgr.armed_cold.items()))
        mgr._handle_inotify_event(old_meta["wd"], deception.IN_IGNORED, now + 62)
        self.assertNotIn(old_path, mgr.armed_cold)
        self.assertEqual(mgr.refresh_cold_pool(now + 122), deception.MAX_COLD_REAL)
        self.assertIn(spare, mgr.armed_cold)

    def test_cold_real_file_dark_space_arming_and_retire_zombie_key(self):
        # Create organic real files aged 60 days in two separate subdirectories
        old_ts = time.time() - 60 * 86400
        d1 = self.home / "Documents" / "taxes"
        d2 = self.home / "Documents" / "archive"
        d1.mkdir()
        d2.mkdir()
        f1 = d1 / "return_2024.pdf"
        f2 = d2 / "contract_old.pdf"
        for f in (f1, f2):
            f.write_bytes(b"real organic content " * 120)
            os.utime(f, (old_ts, old_ts))

        # Retire a real key as a Pillar-2 zombie credential
        old_key = self.home / ".ssh" / "id_rsa_2022_retired"
        old_key.parent.mkdir(mode=0o700, exist_ok=True)
        old_key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nretired\n")
        os.chmod(old_key, 0o600)
        deception.retire_credential(old_key, state_dir=self.state)

        emitted = []
        mgr = deception.DeceptionManager(
            lambda level, path, reason, **kw: emitted.append((level, path, reason, kw.get("rule_id"))),
            home=self.home,
            state_dir=self.state,
            active_sockets=False,
        )
        self.addCleanup(mgr.close)
        armed = mgr.refresh_cold_pool(time.monotonic(), force=True)
        self.assertEqual(armed, 2)
        self.assertEqual(mgr.summary()["zombie_credentials"], 1)

        # Read both selected documents with the interactive seat marked idle.
        with patch.object(deception, "_seat_recently_active", return_value=False), \
             patch.object(deception, "_attribute_open_path", return_value=(99999, "python3", True)):
            _ = f1.read_bytes()
            mgr.poll(time.monotonic())
            _ = f2.read_bytes()
            mgr.poll(time.monotonic() + 2.0)
        rules = [r for _, _, _, r in emitted]
        self.assertIn("deception.cold_sweep", rules)
        self.assertIn("deception.major", rules)

    def test_events_and_notify_send_critical_major_intrusion_alert(self):
        with patch.object(events, "STATE", self.state), \
             patch.object(events, "safe_state_path", return_value=True), \
             patch.object(notify, "STATE", self.state), \
             patch.object(events.subprocess, "run") as desktop_notify, \
             patch.object(notify, "send", return_value=True) as relay_send:
            log = events.Log(desktop=True)
            self.addCleanup(log.close)
            log.emit("match", "HearthAV Deception", deception.MAJOR_ALERT, rule_id="deception.major")
            # Direct desktop notification includes disconnect + full scan + offline scan
            if Path("/usr/bin/notify-send").exists():
                self.assertTrue(desktop_notify.called)
                argv = desktop_notify.call_args.args[0]
                self.assertIn("critical", argv)
                self.assertIn("HearthAV — Major intrusion alert", argv)
                self.assertIn("offline scan", argv[-1].lower())
            # Relay notification fires critical Major intrusion alert
            cursor = {"event_id": 0}
            notify.findings(cursor, verified=True)
            relay_send.assert_called_once()
            crit, title, body = relay_send.call_args.args
            self.assertTrue(crit)
            self.assertEqual(title, "Major intrusion alert")
            self.assertIn("disconnect", body.lower())
            self.assertIn("full scan", body.lower())
            self.assertIn("offline scan", body.lower())

            # Investigation triage ranks deception.major at highest urgency
            with patch.object(audit, "STATE", self.state), \
                 patch.object(audit, "HOME", self.home), \
                 audit.history() as db:
                snap = investigation.snapshot(db, {"limit": 10})
            self.assertEqual(snap["groups"][0]["focus"]["rule_id"], "deception.major")
            self.assertIn("offline scan", snap["groups"][0]["guidance"].lower())

    def test_unattributed_read_does_not_disarm_cold_watch_and_spoofed_comm_fails_exe_check(self):
        emitted = []
        mgr = object.__new__(deception.DeceptionManager)
        cold = dict(path=Path("/home/u/Documents/old.pdf"), role="cold_real",
                    pillar=deception.PILLAR_COLD_REAL, dir_id="d1", target_id="t1")
        meta = dict(path=Path("/home/u/.local/state/hearthav/deception.key"), role="meta",
                    pillar=deception.PILLAR_META_RECON, dir_id="meta", target_id="meta:key")
        mgr.__dict__.update(
            manifest={"decoys": [], "zombies": []},
            armed_cold={str(cold["path"]): cold},
            disarmed_cold=set(),
            wd_map={1: cold, 2: meta},
            cold_candidates={},
            inotify_fd=None,
            attribution_timeouts=0,
            last_attributed_pid=None,
            emit=lambda lvl, subj, msg, **kw: emitted.append((lvl, kw.get("rule_id"))),
            engine=deception.EvidenceEngine(sensitivity="balanced"),
        )
        # Unattributed fast reader (comm=="") with active seat must NOT disarm PILLAR_COLD_REAL.
        with patch.object(deception, "_attribute_open_path", return_value=(None, "", False)), \
             patch.object(deception, "_seat_recently_active", return_value=True), \
             patch.object(deception, "_gui_session_active", return_value=True):
            mgr._handle_inotify_event(1, deception.IN_OPEN, 100.0)
        self.assertNotIn(str(cold["path"]), mgr.disarmed_cold)
        self.assertIn(("review", "deception.cold_sweep"), emitted)

        # Even a real BENIGN_READER_NAMES comm must NEVER exempt PILLAR_META_RECON reads.
        with patch.object(deception, "_attribute_open_path", return_value=(4242, "tracker-extract", False)), \
             patch.object(deception, "_seat_recently_active", return_value=True):
            mgr._handle_inotify_event(2, deception.IN_OPEN, 105.0)
        self.assertIn(("review", "deception.meta_recon"), emitted)

        # Exe verification rejects PR_SET_NAME comm spoofing (/usr/bin/python3 claiming tracker-extract).
        verified, exe_base = deception._verify_proc_exe_matches_comm(
            Path("/proc/self"), "tracker-extract", exe="/usr/bin/python3"
        )
        self.assertFalse(verified)
        self.assertEqual(exe_base, "python3")

    def test_decoy_generators_vary_ssh_config_and_pdf_fingerprints(self):
        import base64
        import re
        import struct
        import zlib
        import deception_decoys as dd

        def _ssh_comment(pem: bytes) -> bytes:
            b64 = "".join(pem.decode("ascii").splitlines()[1:-1])
            raw = base64.b64decode(b64)
            idx = len(b"openssh-key-v1\x00")
            for _ in range(3):
                n = struct.unpack(">I", raw[idx:idx + 4])[0]
                idx += 4 + n
            idx += 4  # nkeys
            n = struct.unpack(">I", raw[idx:idx + 4])[0]
            idx += 4 + n  # pubkey
            plen = struct.unpack(">I", raw[idx:idx + 4])[0]
            priv = raw[idx + 4:idx + 4 + plen]
            pidx = 8  # checkints
            for _ in range(3):
                n = struct.unpack(">I", priv[pidx:pidx + 4])[0]
                pidx += 4 + n
            clen = struct.unpack(">I", priv[pidx:pidx + 4])[0]
            return priv[pidx + 4:pidx + 4 + clen]

        comments, shapes, pdf_pages, pdf_fonts, pdf_boxes = set(), set(), set(), set(), set()
        for i in range(48):
            key = bytes([i, (i * 7 + 3) & 0xFF]) * 16
            ep = f"127.0.0.1:{41000 + i}"
            pem = dd._ssh_decoy_content(key, ep)
            self.assertEqual(pem, dd._ssh_decoy_content(key, ep))
            comments.add(_ssh_comment(pem))

            cfg = dd._cred_config_content(key, 44000 + i, f"/tmp/s-{i}.sock").decode("utf-8")
            self.assertIn(f"127.0.0.1:{44000 + i}", cfg)
            self.assertIn(f"/tmp/s-{i}.sock", cfg)
            for banned in ("hrt_", "[ops_", "Rotation note", "service_endpoint"):
                self.assertNotIn(banned, cfg)
            stripped = cfg.lstrip()
            if stripped.startswith("{"):
                shapes.add("json")
            elif "[auth]" in cfg:
                shapes.add("toml")
            elif any(k in cfg for k in ("APP_", "SYNC_", "SVC_", "CLIENT_", "API_", "REMOTE_")):
                shapes.add("env")
            else:
                shapes.add("ini")

            pdf = dd._pdf_decoy_content(key)
            self.assertTrue(pdf.startswith(b"%PDF-1.7\n"))
            self.assertGreater(len(pdf), 10000)
            self.assertLessEqual(len(pdf), 65536)
            m_cnt = re.search(rb"/Count (\d+)", pdf)
            self.assertIsNotNone(m_cnt)
            assert m_cnt is not None
            pdf_pages.add(int(m_cnt.group(1)))
            m_font = re.search(rb"/BaseFont /(Helvetica|Times-Roman|Courier)", pdf)
            self.assertIsNotNone(m_font)
            assert m_font is not None
            pdf_fonts.add(m_font.group(1))
            m_box = re.search(rb"/MediaBox (\[\d+ \d+ \d+ \d+\])", pdf)
            self.assertIsNotNone(m_box)
            assert m_box is not None
            pdf_boxes.add(m_box.group(1))
            m_stream = re.search(rb"/Length (\d+) /Filter /FlateDecode >>\nstream\n", pdf)
            self.assertIsNotNone(m_stream)
            assert m_stream is not None
            slen = int(m_stream.group(1))
            plain = zlib.decompress(pdf[m_stream.end():m_stream.end() + slen])
            self.assertTrue(plain.startswith(b"BT "))
            self.assertTrue(plain.endswith(b"ET\n"))

        self.assertGreaterEqual(len(comments), 10)
        self.assertEqual(shapes, {"ini", "env", "toml", "json"})
        self.assertGreaterEqual(len(pdf_pages), 3)
        self.assertEqual(pdf_fonts, {b"Helvetica", b"Times-Roman", b"Courier"})
        self.assertEqual(pdf_boxes, {b"[0 0 612 792]", b"[0 0 595 842]"})

    def test_verified_root_hearthd_meta_read_exemption(self):
        import stat
        emitted = []
        mgr = object.__new__(deception.DeceptionManager)
        meta_json = dict(path=Path("/home/u/.local/state/hearthav/deception.json"), role="meta_state",
                         pillar=deception.PILLAR_META_RECON, dir_id="meta:state", target_id="meta:deception.json")
        meta_key = dict(path=Path("/home/u/.local/state/hearthav/deception.key"), role="meta_state",
                        pillar=deception.PILLAR_META_RECON, dir_id="meta:state", target_id="meta:deception.key")
        meta_idx = dict(path=Path("/home/u/.local/state/hearthav/decoy-inodes.json"), role="meta_state",
                        pillar=deception.PILLAR_META_RECON, dir_id="meta:state", target_id="meta:decoy-inodes.json")
        mgr.__dict__.update(
            manifest={"decoys": [], "zombies": []},
            armed_cold={},
            disarmed_cold=set(),
            wd_map={1: meta_json, 2: meta_key, 3: meta_idx},
            cold_candidates={},
            inotify_fd=None,
            attribution_timeouts=0,
            last_attributed_pid=None,
            emit=lambda lvl, subj, msg, **kw: emitted.append((lvl, kw.get("rule_id"))),
            engine=deception.EvidenceEngine(sensitivity="balanced"),
        )
        root_dir_st = os.stat_result((stat.S_IFDIR | 0o555, 10, 1, 1, 0, 0, 0, 0, 0, 0))
        root_bin_st = os.stat_result((stat.S_IFREG | 0o755, 20, 1, 1, 0, 0, 4096, 0, 0, 0))
        writable_bin_st = os.stat_result((stat.S_IFREG | 0o777, 20, 1, 1, 0, 0, 4096, 0, 0, 0))
        user_dir_st = os.stat_result((stat.S_IFDIR | 0o555, 10, 1, 1, 1000, 1000, 0, 0, 0, 0))

        def _check(wd, mask, *, exe, dir_st, bin_st):
            emitted.clear()
            with patch.object(deception, "_attribute_open_path", return_value=(4321, "hearthd", False)), \
                 patch.object(deception.self_identity, "is_hearthav_process", return_value=False), \
                 patch.object(Path, "lstat", return_value=dir_st), \
                 patch.object(deception.os, "readlink", return_value=exe), \
                 patch.object(deception.os, "lstat", return_value=bin_st), \
                 patch.object(deception.os, "stat", return_value=bin_st):
                mgr._handle_inotify_event(wd, mask, 200.0)
            return list(emitted)

        for exe in ("/usr/lib/hearthav-core/hearthd", "/usr/libexec/hearthd"):
            for wd in (1, 2):
                self.assertEqual(_check(wd, deception.IN_OPEN, exe=exe, dir_st=root_dir_st, bin_st=root_bin_st), [])
        # Must NOT exempt mutations, IN_ATTRIB, decoy-inodes.json, non-root PID, writable binary, or spoofed path.
        self.assertIn(("review", "deception.meta_recon"),
                      _check(1, deception.IN_MODIFY, exe="/usr/lib/hearthav-core/hearthd",
                             dir_st=root_dir_st, bin_st=root_bin_st))
        self.assertIn(("review", "deception.meta_recon"),
                      _check(1, deception.IN_ATTRIB, exe="/usr/lib/hearthav-core/hearthd",
                             dir_st=root_dir_st, bin_st=root_bin_st))
        self.assertIn(("review", "deception.meta_recon"),
                      _check(3, deception.IN_OPEN, exe="/usr/lib/hearthav-core/hearthd",
                             dir_st=root_dir_st, bin_st=root_bin_st))
        self.assertIn(("review", "deception.meta_recon"),
                      _check(1, deception.IN_OPEN, exe="/usr/lib/hearthav-core/hearthd",
                             dir_st=user_dir_st, bin_st=root_bin_st))
        self.assertIn(("review", "deception.meta_recon"),
                      _check(1, deception.IN_OPEN, exe="/usr/lib/hearthav-core/hearthd",
                             dir_st=root_dir_st, bin_st=writable_bin_st))
        self.assertIn(("review", "deception.meta_recon"),
                      _check(1, deception.IN_OPEN, exe="/tmp/hearthd",
                             dir_st=root_dir_st, bin_st=root_bin_st))


if __name__ == "__main__":
    unittest.main()
