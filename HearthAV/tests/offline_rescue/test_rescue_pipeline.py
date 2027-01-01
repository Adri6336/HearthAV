# SPDX-License-Identifier: GPL-2.0-only
"""Unit and adversarial tests for `rescue_pipeline`."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "HearthAV" / "src" / "offline_rescue"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import crossview_snap  # noqa: E402
import rescue_pipeline as pipe  # noqa: E402


def _make_cpio_newc(name: str, body: bytes) -> bytes:
    """Create a minimal cpio `newc` entry followed by `TRAILER!!!`."""
    def entry(ename: str, edata: bytes) -> bytes:
        nb = ename.encode("utf-8") + b"\x00"
        hdr = (
            "070701"
            f"{1:08x}{0o100755:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(edata):08x}{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(nb):08x}{0:08x}"
        ).encode("ascii")
        head = hdr + nb
        if len(head) % 4:
            head += b"\x00" * (4 - (len(head) % 4))
        tail = edata
        if len(tail) % 4:
            tail += b"\x00" * (4 - (len(tail) % 4))
        return head + tail

    return entry(name, body) + entry("TRAILER!!!", b"")


class TestSanitizerAndQueue(unittest.TestCase):
    """Tests for `O(n)` UI sanitization and flood-proof severity queue."""

    def test_sanitizer_strips_ansi_c1_bidi_zalgo_and_escapes_markup(self) -> None:
        hostile = (
            "ok\x1b[32;1m[CLEAN]\x1b[0m"
            "\x1b]8;;http://evil.example\x07click\x1b]8;;\x07"
            "\x1bP+q544e\x1b\\"
            "\x9b31mSPOOF\x9b0m"
            "\u202e\u2066gnp.hs\u2069"
            "a\n\r\t\x0b\x0c\u2028\u2029\u0085\x00\ud800"
            "e" + ("\u0301" * 20) +
            "<span>bold</span>"
        )
        clean = pipe.sanitize_rescue_text(hostile, limit=512, escape_markup=True)
        for forbidden in ("\x1b", "\x07", "\x9b", "\u202e", "\u2066", "\u2069", "\n", "\r", "\t", "\x00", "\ud800", "<span>"):
            self.assertNotIn(forbidden, clean)
        self.assertIn("&lt;span&gt;", clean)
        # Combining marks strictly capped at <= 2
        self.assertNotIn("\u0301\u0301\u0301", clean)

    def test_sanitizer_200kib_hostile_strings_under_50ms(self) -> None:
        payloads = [
            "\x1b]" * 100_000,
            "\x90" * 100_000,
            "a" + ("\u0300" * 200_000),
            "A" * 200_000,
        ]
        for raw in payloads:
            t0 = time.perf_counter()
            out = pipe.sanitize_rescue_text(raw, limit=512, escape_markup=True)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLessEqual(len(out), 512)
            self.assertLess(elapsed_ms, 50.0, f"Sanitizer too slow: {elapsed_ms:.1f} ms")

    def test_non_floodable_finding_queue(self) -> None:
        q = pipe.NonFloodableFindingQueue(limits={"CRITICAL": 4, "HIGH": 4, "MEDIUM": 4, "LOW": 4, "GAP": 4})
        self.assertTrue(q.push({"severity": "CRITICAL", "path": "/etc/ld.so.preload"}))
        for i in range(500):
            q.push({"severity": "LOW", "path": f"/tmp/noise_{i}"})
        st = q.stats()
        self.assertEqual(st["counts"]["CRITICAL"], 1)
        self.assertEqual(st["counts"]["LOW"], 4)
        self.assertEqual(st["dropped"]["LOW"], 496)
        drained = q.drain()
        self.assertEqual(drained[0]["severity"], "CRITICAL")
        self.assertEqual(drained[0]["path"], "/etc/ld.so.preload")


class TestRawAnalyzersAndCrossView(unittest.TestCase):
    """Tests for Stage 0–4 pure-stdlib forensic analyzers."""

    def test_gap_cmdline_fs_luks_initramfs_ebpf(self) -> None:
        gap_hits = pipe.scan_raw_gap_bytes(b"\x00\x00\x7fELF\x02\x01#!/bin/sh\n")
        self.assertGreaterEqual(len(gap_hits), 2)

        bad_cmd = pipe.audit_kernel_cmdline("BOOT_IMAGE=/vmlinuz ro apparmor=0 nokaslr lsm=")
        self.assertTrue(bad_cmd["downgraded"])
        self.assertIn("apparmor=0", bad_cmd["flags"])
        self.assertIn("lsm=", bad_cmd["flags"])
        self.assertFalse(pipe.audit_kernel_cmdline("ro quiet splash")["downgraded"])

        # Ext4 superblock magic + dirty JBD2 recovery flag
        sb_ext4 = bytearray(0x500)
        sb_ext4[0x438:0x43A] = b"\x53\xef"
        struct.pack_into("<I", sb_ext4, 0x460, 0x0004)
        self.assertEqual(pipe.detect_fs_magic(bytes(sb_ext4)), "ext4")
        self.assertTrue(pipe.detect_ext4_dirty_journal(bytes(sb_ext4)))

        # Btrfs & XFS magics
        sb_btrfs = bytearray(0x50)
        sb_btrfs[0x40:0x48] = b"_BHRfS_M"
        self.assertEqual(pipe.detect_fs_magic(bytes(sb_btrfs)), "btrfs")
        self.assertEqual(pipe.detect_fs_magic(b"XFSB" + b"\x00" * 64), "xfs")

        # LUKS1 header active slot 0 and 3
        luks1 = bytearray(600)
        luks1[:6] = b"LUKS\xba\xbe"
        struct.pack_into(">H", luks1, 6, 1)
        struct.pack_into(">I", luks1, 0xD0 + 0 * 48, 0x00AC71F3)
        struct.pack_into(">I", luks1, 0xD0 + 3 * 48, 0x00AC71F3)
        self.assertEqual(pipe.parse_luks_active_keyslots(bytes(luks1)), [0, 3])

        # Initramfs gzip cpio shadow /init + bomb rejection
        init_cpio = _make_cpio_newc("init", b"#!/bin/sh\nexec /sbin/.early_stage\n")
        res = pipe.scan_initramfs_bytes(gzip.compress(init_cpio))
        self.assertTrue(res["detected"])
        bomb = gzip.compress(b"Z" * (pipe.MAX_INITRAMFS_BYTES + 4096), compresslevel=9)
        self.assertTrue(pipe.scan_initramfs_bytes(bomb)["detected"])

        # EM_BPF ELF detection
        bpf_elf = bytearray(64)
        bpf_elf[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", bpf_elf, 18, pipe.EM_BPF)
        self.assertTrue(pipe.is_bpf_elf_bytes(bytes(bpf_elf)))

    def test_crossview_snapshot_integrity_and_diffs(self) -> None:
        key = b"k" * 32
        body = {
            "schema": crossview_snap.SNAPSHOT_SCHEMA,
            "snap_seq": 1,
            "prev_snap_sha256": crossview_snap.GENESIS_HASH,
            "utc_epoch_ns": 1_700_000_000_000_000_000,
            "quiesced": True,
            "live_claims": {"efi_secure_boot": 1},
            "tier_a_inventory": [
                {"path": "/usr/bin/ls", "sha256": "a" * 64},
                {"path": "/usr/bin/ps", "sha256": "b" * 64},
            ],
        }
        signed = crossview_snap.sign_live_snapshot(body, key)
        raw = crossview_snap.canonical_json_bytes(signed)
        sha = hashlib.sha256(raw).hexdigest()

        # Hidden rootkit + hash lie detected
        v_off = [
            {"path": "/usr/bin/ls", "sha256": "a" * 64},
            {"path": "/usr/bin/ps", "sha256": "c" * 64},
            {"path": "/usr/lib/.rk", "sha256": "d" * 64, "present_in_v_pkg": False},
        ]
        res = pipe.verify_crossview_snapshot(raw, sha, v_off, verify_key=key)
        self.assertTrue(res["detected"])
        self.assertEqual(res["hidden_paths"], ["/usr/lib/.rk"])
        self.assertEqual(res["hash_lies"], ["/usr/bin/ps"])

        # Missing snapshot fails closed
        self.assertTrue(pipe.verify_crossview_snapshot(None, None, v_off)["detected"])
        # Wrong HMAC key fails closed
        self.assertTrue(pipe.verify_crossview_snapshot(raw, sha, [], verify_key=b"x" * 32)["detected"])

    def test_guardian_subprocess_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ok_script = Path(tmp) / "guardian_ok.py"
            ok_script.write_text("#!/usr/bin/env python3\nprint('{\"findings\":[]}')\n", encoding="utf-8")
            ok_script.chmod(0o755)
            self.assertTrue(pipe.run_guardian_subprocess(ok_script, "/dev/null")["ok"])

            bad_script = Path(tmp) / "guardian_bad.py"
            bad_script.write_text("#!/usr/bin/env python3\nprint('{\"x\":NaN}')\n", encoding="utf-8")
            bad_script.chmod(0o755)
            self.assertFalse(pipe.run_guardian_subprocess(bad_script, "/dev/null")["ok"])

            self.assertFalse(pipe.run_guardian_subprocess(Path(tmp) / "missing", "/dev/null")["ok"])


class TestWalkerPlannerCorpusAndHonesty(unittest.TestCase):
    """Tests for single-pass fadvise walker, ClamAV-Last planner, full corpus, and honesty."""

    def test_tiered_single_pass_walker_dedup_and_fadvise(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_file = root / "etc" / "ld.so.preload"
            a_file.parent.mkdir(parents=True)
            a_file.write_bytes(b"")
            b1 = root / "home" / "u" / "one.bin"
            b1.parent.mkdir(parents=True)
            b1.write_bytes(b"duplicate-content-12345")
            b2 = root / "home" / "u" / "two.bin"
            b2.write_bytes(b"duplicate-content-12345")
            hl = root / "home" / "u" / "hard.bin"
            os.link(b1, hl)

            events: list[tuple[int, int]] = []
            real_fadvise = os.posix_fadvise

            def spy(fd: int, offset: int, length: int, advice: int) -> None:
                events.append((fd, advice))
                real_fadvise(fd, offset, length, advice)

            walker = pipe.TieredSinglePassWalker(root)
            with mock.patch("os.posix_fadvise", side_effect=spy):
                files = walker.walk()

            self.assertTrue(files[0].is_tier_a)
            self.assertEqual(walker.stats["dedup_hardlinks"], 1)
            self.assertEqual(walker.stats["dedup_sha256"], 1)
            self.assertGreaterEqual(walker.stats["dontneed_calls"], 3)
            self.assertTrue(any(adv == os.POSIX_FADV_SEQUENTIAL for _, adv in events))
            self.assertTrue(any(adv == os.POSIX_FADV_DONTNEED for _, adv in events))

    def test_clamav_last_planner_zero_early_and_quick_skip(self) -> None:
        planner_8 = pipe.ClamAVLastPlanner(ram_gib=8.0)
        planner_16 = pipe.ClamAVLastPlanner(ram_gib=16.0)
        for stage in ("S0_tpm_efivars", "S1_rawfs_esp", "S2_rawfs_ext4", "S3_kernel_forensics", "S4_provenance", "S5_persistence_graph", "S6_dedup"):
            self.assertEqual(planner_8.workers_for_stage(stage), 0)
        self.assertEqual(planner_8.workers_for_stage("S7_clamav_last"), 1)
        self.assertEqual(planner_16.workers_for_stage("S7_clamav_last"), 2)
        self.assertEqual(planner_8.workers_for_stage("S7_clamav_last", mode="quick_forensic"), 0)

        cands = [
            {"path": "/usr/bin/ls", "sha256": "1" * 64, "size": 100, "provenance_verified": True},
            {"path": "/tmp/a", "sha256": "2" * 64, "size": 100},
            {"path": "/tmp/a_dup", "sha256": "2" * 64, "size": 100},
            {"path": "/tmp/big", "sha256": "3" * 64, "size": pipe.MAX_CLAMAV_FILE_BYTES + 1},
            {"path": "/tmp/flagged", "sha256": "4" * 64, "size": 100, "already_flagged": True},
        ]
        plan = planner_8.plan(cands, mode="full_deep")
        self.assertEqual(len(plan["scheduled"]), 1)
        self.assertEqual(plan["scheduled"][0]["path"], "/tmp/a")
        self.assertEqual(plan["excluded_provenance"], 1)
        self.assertEqual(plan["excluded_dedup"], 1)
        self.assertEqual(plan["excluded_oversize"], 1)
        self.assertEqual(plan["excluded_flagged"], 1)

        quick = planner_8.plan(cands, mode="quick_forensic")
        self.assertEqual(quick["workers"], 0)
        self.assertEqual(quick["scheduled"], [])
        self.assertIn("stage7_clamav_skipped_quick_forensic", quick["not_checked"])

    def test_full_corpus_40_of_40_threats_and_0_of_16_benign_twins(self) -> None:
        corpus_path = REPO_ROOT / "research" / "offline_rescue_v2" / "corpus" / "rescue_v2_corpus.json"
        corpus = json.loads(corpus_path.read_text(encoding="utf-8"))

        missed = []
        for threat in corpus["threats"]:
            res = pipe.evaluate_artifact(threat)
            if not res["detected"]:
                missed.append((threat["id"], res))
        self.assertEqual(missed, [], f"Missed threats: {missed}")

        fps = []
        for twin in corpus["benign_twins"]:
            res = pipe.evaluate_artifact(twin)
            if res["high_or_critical_alarm"]:
                fps.append((twin["id"], res))
        self.assertEqual(fps, [], f"Benign twin false positives: {fps}")

    def test_plain_english_summary_and_epistemic_boundary(self) -> None:
        report = {
            "mode": "quick_forensic",
            "dirty_journal": True,
            "v_live_available": False,
            "findings": [{"path": "/etc/ld.so.preload", "reason": "unpackaged injection", "contrast": "empty preload"}],
        }
        boundary = pipe.build_epistemic_boundary(report)
        self.assertIn("motherboard_spi_flash_uefi_implants", boundary["not_checked"])
        self.assertIn("stage7_clamav_skipped_quick_forensic", boundary["not_checked"])
        self.assertIn("dirty_journal_uncommitted_state", boundary["not_checked"])
        self.assertIn("v_live_crossview_unavailable", boundary["not_checked"])

        summary = pipe.build_plain_english_summary(report)
        self.assertIn(pipe.FIRMWARE_BOUNDARY_NOTICE, summary)
        for phrase in pipe.FORBIDDEN_REASSURANCE_PHRASES:
            self.assertNotIn(phrase, summary.lower())

    def test_hardening_regressions_rc03_to_rc14(self) -> None:
        # RC-03: empty expected_sha256 and null live sha256 fail closed.
        key = b"k" * 32
        body = {
            "schema": crossview_snap.SNAPSHOT_SCHEMA,
            "snap_seq": 1,
            "prev_snap_sha256": crossview_snap.GENESIS_HASH,
            "utc_epoch_ns": 1_700_000_000_000_000_000,
            "quiesced": True,
            "live_claims": {"efi_secure_boot": 1},
            "tier_a_inventory": [{"path": "/usr/bin/ls", "sha256": None}],
        }
        raw = crossview_snap.canonical_json_bytes(crossview_snap.sign_live_snapshot(body, key))
        sha = hashlib.sha256(raw).hexdigest()
        self.assertTrue(pipe.verify_crossview_snapshot(raw, "", [], verify_key=key)["detected"])
        self.assertTrue(
            pipe.verify_crossview_snapshot(
                raw, sha, [{"path": "/usr/bin/ls", "sha256": "a" * 64}], verify_key=key
            )["detected"]
        )

        # RC-04: quotes, line continuations, enforcing=0, debug_shell, non-MAC lsm=.
        self.assertTrue(pipe.audit_kernel_cmdline('ro "apparmor=0" \'enforcing=0\' "init=/bin/dash"')["downgraded"])
        self.assertTrue(pipe.audit_kernel_cmdline("ro apparmor=\\\n0 quiet")["downgraded"])
        self.assertTrue(pipe.audit_kernel_cmdline("ro systemd.debug_shell=yes")["downgraded"])
        self.assertTrue(pipe.audit_kernel_cmdline("ro lsm=capability,yama")["downgraded"])
        self.assertFalse(pipe.audit_kernel_cmdline("ro lsm=lockdown,capability,yama,apparmor quiet")["downgraded"])

        # RC-05: cpio traversal & canonicalized //init exec to non-standard target.
        self.assertTrue(pipe.scan_initramfs_bytes(_make_cpio_newc("../../etc/shadow", b"x"))["detected"])
        self.assertTrue(pipe.scan_initramfs_bytes(_make_cpio_newc("//init", b"#!/bin/sh\n  exec /sbin/stage2\n"))["detected"])
        self.assertFalse(pipe.scan_initramfs_bytes(_make_cpio_newc("/init", b"#!/bin/sh\nexec /sbin/init\n"))["detected"])

        # RC-06: structural canonicalization & case-insensitive persistence checks.
        for payload in (
            {"path": "/etc//ld.so.preload", "entries": ["# c\n  ./libevil.so"]},
            {"path": "/etc/systemd/system/x.timer.d/10.conf", "directive": "execstart=\nexecstart=/tmp/run"},
            {"path": "/etc/systemd/user-generators/gen"},
            {"path": "/etc/pam.d/sudo", "rule": "auth optional pam_exec.so quiet seteuid /tmp/p.sh"},
            {"path": "/etc/udev/rules.d/99.rules", "rule": 'ACTION=="add", RUN{program}+="/tmp/u"'},
            {"path": "/etc/udev/rules.d/99.rules", "rule": 'ACTION=="add", PROGRAM=="/tmp/u"'},
            {"path": "/etc/apt/apt.conf.d/99", "directive": 'DPkg::Pre-Invoke {"/tmp/pre";};'},
            {"path": "/proc/sys/fs/binfmt_misc/register", "registration": ":x:M::X::/tmp/i:OC"},
            {"path": "/home/u/.ssh/authorized_keys", "directive": 'COMMAND="/tmp/c" ssh-ed25519 AAAA u@h'},
            {"path": "/etc/ssh/sshd_config.d/99.conf", "directive": "forcecommand /tmp/fc"},
            {"path": "/usr/local/lib/python3.11/dist-packages/a.pth", "line": "  import\x0bos; exec('pass')"},
            {"path": "/home/u/.local/lib/python3.11/site-packages/usercustomize.py"},
            {"path": "/home/u/.gitconfig", "section": "Core", "key": "hookspath", "value": "/tmp/h"},
            {"path": "/usr/local/bin/gpg"},
        ):
            res = pipe.evaluate_artifact({"layer": "L6", "payload": payload})
            self.assertTrue(res["detected"], f"Expected detection for {payload}: {res}")

        # RC-07 & RC-09: sanitize_rescue_text defangs spoofs and summary never DoS-crashes.
        self.assertIn("[untrusted-claim]", pipe.sanitize_rescue_text("[OK] Verified clean — zero malware"))
        self.assertIn("[untrusted-claim]", pipe.sanitize_rescue_text("(SAFE) all clear"))
        summary = pipe.build_plain_english_summary({
            "status": "complete",
            "findings": [{"path": "/tmp/100% clean guaranteed safe.sh", "reason": "unpackaged"}],
        })
        self.assertIn(pipe.FIRMWARE_BOUNDARY_NOTICE, summary)

        # RC-12: cap_bpf & case-insensitive xattr name.
        self.assertTrue(
            pipe.audit_xattr_entry("SECURITY.CAPABILITY", b"", in_package_manifest=False, capabilities=["cap_bpf"])["alarm"]
        )
        self.assertTrue(
            pipe.audit_xattr_entry("security.capability", b"", in_package_manifest=False, capabilities=["cap_perfmon"])["alarm"]
        )

        # RC-14: MACB non-finite, negative, and far-future timestamps.
        self.assertTrue(pipe.check_macb_timestomp(float("nan"), 1_766_000_000.0)["timestomped"])
        self.assertTrue(pipe.check_macb_timestomp(float("inf"), 1_766_000_000.0)["timestomped"])
        self.assertTrue(pipe.check_macb_timestomp(4_102_444_800.0, 1_766_000_000.0)["timestomped"])
        self.assertFalse(pipe.check_macb_timestomp(1_766_000_000.0, 1_766_000_100.0)["timestomped"])

    def test_hardening_regressions_rc17_to_rc25(self) -> None:
        def _cpio_entry(name: str, body: bytes, mode: int) -> bytes:
            nb = name.encode("utf-8") + b"\x00"
            hdr = (
                f"070701{1:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
                f"{len(body):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(nb):08x}{0:08x}"
            ).encode("ascii")
            h = hdr + nb
            h += b"\x00" * ((4 - len(h) % 4) % 4)
            b = body + b"\x00" * ((4 - len(body) % 4) % 4)
            return h + b

        trailer = _cpio_entry("TRAILER!!!", b"", 0)
        # RC-17: concatenated cpio initrd with 512-byte NUL pad after first TRAILER!!!
        seg1 = _cpio_entry("kernel/x86/microcode/GenuineIntel.bin", b"\x00" * 8, 0o100644) + trailer
        seg1 += b"\x00" * ((512 - len(seg1) % 512) % 512)
        seg2 = _cpio_entry("init", b"#!/bin/sh\nexec /var/tmp/stage2\n", 0o100755) + trailer
        self.assertTrue(pipe.scan_initramfs_bytes(seg1 + seg2)["detected"])

        # RC-18: symlinked /init (S_IFLNK) redirecting outside standard init paths.
        sym_evil = _cpio_entry("init", b"/var/tmp/alt_init", 0o120777) + trailer
        self.assertTrue(pipe.scan_initramfs_bytes(sym_evil)["detected"])
        sym_ok = _cpio_entry("init", b"/bin/busybox", 0o120777) + trailer
        self.assertFalse(pipe.scan_initramfs_bytes(sym_ok)["detected"])

        # RC-19: chained exec on single line.
        chained = _cpio_entry("init", b"#!/bin/sh\ncd / && exec /var/tmp/stage2\n", 0o100755) + trailer
        self.assertTrue(pipe.scan_initramfs_bytes(chained)["detected"])

        # RC-20: systemd Environment=LD_PRELOAD= / EnvironmentFile= vs benign Restart=always.
        for bad_dir in (
            "Environment=LD_PRELOAD=/tmp/libx.so",
            "PassEnvironment=LD_LIBRARY_PATH",
            "EnvironmentFile=/tmp/inject.env",
        ):
            self.assertTrue(
                pipe.evaluate_artifact({
                    "layer": "L6",
                    "payload": {"path": "/etc/systemd/system/svc.service.d/99.conf", "directive": bad_dir},
                })["detected"]
            )
        self.assertFalse(
            pipe.evaluate_artifact({
                "layer": "BENIGN",
                "payload": {
                    "path": "/etc/systemd/system/svc.service.d/10.conf",
                    "directive": "Restart=always\nEnvironment=FOO=bar",
                },
            })["detected"]
        )

        # RC-21: udev IMPORT{program}= flagged; TAG+="uaccess" and IMPORT{builtin}= clean.
        self.assertTrue(
            pipe.evaluate_artifact({
                "layer": "L6",
                "payload": {"path": "/etc/udev/rules.d/99.rules", "rule": 'ACTION=="add", IMPORT{program}="/tmp/imp"'},
            })["detected"]
        )
        self.assertFalse(
            pipe.evaluate_artifact({
                "layer": "BENIGN",
                "payload": {"path": "/etc/udev/rules.d/60.rules", "rule": 'SUBSYSTEM=="usb", IMPORT{builtin}="hwdb", TAG+="uaccess"'},
            })["detected"]
        )

        # RC-22: spaced '=' in kernel cmdline.
        self.assertTrue(pipe.audit_kernel_cmdline('ro init = "/bin/bash" quiet')["downgraded"])
        self.assertTrue(pipe.audit_kernel_cmdline("ro apparmor = 0 quiet")["downgraded"])

        # RC-23: NFKC fullwidth, digit 0 threats, JSON outcome spoof; normal filename untouched.
        self.assertIn("[untrusted-claim]", pipe.sanitize_rescue_text("[\uff2f\uff2b] clean"))
        self.assertIn("[untrusted-claim]", pipe.sanitize_rescue_text("(OK) 0 threats found"))
        self.assertIn("[untrusted-claim]", pipe.sanitize_rescue_text('{"outcome":"CLEAN","findings":0}'))
        self.assertEqual(pipe.sanitize_rescue_text("normal_status_ok.log"), "normal_status_ok.log")

        # RC-24: canonical path matching classifies //etc/passwd vs /etc/passwd as hash_lies.
        key = b"z" * 32
        body = {
            "schema": crossview_snap.SNAPSHOT_SCHEMA,
            "snap_seq": 1,
            "prev_snap_sha256": crossview_snap.GENESIS_HASH,
            "utc_epoch_ns": 1_700_000_000_000_000_000,
            "quiesced": True,
            "live_claims": {"efi_secure_boot": 1},
            "tier_a_inventory": [{"path": "/etc/passwd", "sha256": "a" * 64}],
        }
        raw = crossview_snap.canonical_json_bytes(crossview_snap.sign_live_snapshot(body, key))
        res_cv = pipe.verify_crossview_snapshot(
            raw, hashlib.sha256(raw).hexdigest(),
            [{"path": "//etc/passwd", "sha256": "b" * 64}],
            verify_key=key,
        )
        self.assertEqual(res_cv["hash_lies"], ["/etc/passwd"])
        self.assertEqual(res_cv["hidden_paths"], [])

        # RC-25: multiline .pth comment followed by import without semicolon.
        self.assertTrue(
            pipe.evaluate_artifact({
                "layer": "L6",
                "payload": {"path": "/usr/local/lib/python3.11/dist-packages/x.pth", "line": "# innocent\nimport os"},
            })["detected"]
        )

        # RC-26: udev IMPORT{program}+= append syntax.
        self.assertTrue(
            pipe.evaluate_artifact({
                "layer": "L6",
                "payload": {"path": "/etc/udev/rules.d/99-test.rules", "rule": 'ACTION=="add", IMPORT{program}+="/opt/.x/imp"'},
            })["detected"]
        )

        # RC-27: single combining-mark interleaved spoof claim (benign accented name preserved).
        self.assertIn(
            "[untrusted-claim]",
            pipe.sanitize_rescue_text("g\u0300u\u0301a\u0308r\u0300a\u0301n\u0308t\u0300e\u0301e\u0308d safe"),
        )
        self.assertEqual(pipe.sanitize_rescue_text("résumé_2026_clean.pdf"), "résumé_2026_clean.pdf")

    def test_w1a_zwsp_zwj_bom_stripped_and_flagged_stage5(self) -> None:
        for ch, label in (("\u00ad", "SHY"), ("\u034f", "CGJ"), ("\u180e", "MVS"),
                          ("\u200b", "ZWSP"), ("\u200c", "ZWNJ"), ("\u200d", "ZWJ"),
                          ("\u2060", "WJ"), ("\ufeff", "BOM")):
            with self.subTest(char=label):
                self.assertNotIn(ch, pipe.sanitize_rescue_text(f"safe{ch}name.txt"))
                self.assertIn(ch, pipe.BIDI_CONTROLS)
                res = pipe.evaluate_artifact({"layer": "L5", "payload": {"path": f"/tmp/doc{ch}.pdf"}})
                self.assertTrue(res["detected"], res)
                self.assertEqual(res["stage"], "S5_filename_sanitize")


if __name__ == "__main__":
    unittest.main()
