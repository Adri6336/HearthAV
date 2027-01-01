#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Comprehensive unit & interoperability tests for HearthAV/crossview_snap.py and guard.py hook."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True

HEARTH_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT = HEARTH_DIR.parent
BLUE_DIR = REPO_ROOT / "research/old/offline_boot/blue"

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
if str(BLUE_DIR) not in sys.path:
    sys.path.append(str(BLUE_DIR))

import crossview_snap as snap
import guard
import hearthboot_crossview as hb_cv


class TestCrossViewSnap(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "rootfs"
        self.root.mkdir()
        self.key = b"hearthav-live-to-offline-lsk-32b"
        self._populate_minimal_rootfs()

    def _write(self, rel: str, data: bytes, mode: int = 0o644) -> Path:
        p = self.root / rel.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        p.chmod(mode)
        return p

    def _populate_minimal_rootfs(self) -> None:
        self._write("etc/machine-id", b"11223344556677889900aabbccddeeff\n")
        self._write("proc/sys/kernel/random/boot_id", b"12345678-1234-5678-1234-567812345678\n")
        self._write("etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n")
        self._write("etc/ld.so.preload", b"")
        self._write("etc/sudoers.d/10-admin", b"%sudo ALL=(ALL:ALL) ALL\n")
        self._write("usr/bin/sudo", b"\x7fELF-clean-sudo-binary", mode=0o755)
        self._write("usr/sbin/sshd", b"\x7fELF-clean-sshd-binary", mode=0o755)
        self._write("boot/vmlinuz-6.12.10", b"kernel-image-bytes")
        self._write("efi/EFI/BOOT/BOOTX64.EFI", b"MZ-boot-efi")
        # Volatile / excluded entries that must NOT appear in Tier A inventory
        self._write("efi/LOADER/RANDOM-SEED", b"rotating-seed-bytes")
        self._write("var/log/syslog", b"volatile log line\n")
        self._write("tmp/ephemeral.tmp", b"scratch")
        # SecureBoot EFI var claim
        self._write(
            f"sys/firmware/efi/efivars/SecureBoot-{snap.EFI_GLOBAL_GUID}",
            b"\x07\x00\x00\x00\x01",
        )

    def test_canonical_snapshot_schema_and_tier_a_scope(self) -> None:
        doc = snap.collect_live_snapshot(self.root, signing_key=self.key, quiesced=False)

        self.assertEqual(doc["schema"], "hearthboot-live-snap-v1")
        self.assertEqual(doc["format"], "hearthboot-live-snap-v1")
        self.assertEqual(doc["snap_seq"], 1)
        self.assertEqual(doc["prev_snap_sha256"], "0" * 64)
        self.assertIs(doc["quiesced"], False)
        self.assertEqual(doc["sig_alg"], "HMAC-SHA256-LSK")
        self.assertEqual(doc["signature"]["alg"], "HMAC-SHA256-LSK")
        self.assertEqual(len(doc["signature"]["sig_hex"]), 64)
        self.assertEqual(doc["captured_unix"], doc["utc_epoch_ns"] // 1_000_000_000)
        self.assertTrue(doc["captured_utc"].endswith("Z"))
        self.assertEqual(doc["boot_id"], "12345678-1234-5678-1234-567812345678")
        self.assertEqual(
            doc["machine_id_hash"],
            hashlib.sha256(b"11223344556677889900aabbccddeeff").hexdigest(),
        )
        self.assertEqual(doc["live_claims"]["uid0_accounts"], ["root"])
        self.assertEqual(doc["live_claims"]["efi_secure_boot"], 1)

        by_path = {e["path"]: e for e in doc["tier_a_inventory"]}
        self.assertIn("/usr/bin/sudo", by_path)
        self.assertIn("/usr/sbin/sshd", by_path)
        self.assertIn("/etc/ld.so.preload", by_path)
        self.assertIn("/etc/sudoers.d/10-admin", by_path)
        self.assertIn("/boot/vmlinuz-6.12.10", by_path)
        self.assertIn("/efi/EFI/BOOT/BOOTX64.EFI", by_path)

        # Tier B volatile & FAT32 case-insensitive random-seed excluded
        self.assertNotIn("/var/log/syslog", by_path)
        self.assertNotIn("/tmp/ephemeral.tmp", by_path)
        self.assertFalse(any("random-seed" in p.lower() for p in by_path))

        sudo_rec = by_path["/usr/bin/sudo"]
        self.assertEqual(sudo_rec["sha256"], hashlib.sha256(b"\x7fELF-clean-sudo-binary").hexdigest())
        self.assertEqual(sudo_rec["size"], len(b"\x7fELF-clean-sudo-binary"))
        self.assertEqual(sudo_rec["mode"], "0100755")
        self.assertIsInstance(sudo_rec["uid"], int)
        self.assertIsInstance(sudo_rec["gid"], int)
        self.assertIsInstance(sudo_rec["ctime_ns"], int)
        self.assertLessEqual(sudo_rec["ctime_ns"], doc["utc_epoch_ns"])
        self.assertIsInstance(sudo_rec["xattrs_hex"], dict)

        # Self-verification passes
        vres = snap.verify_live_snapshot(doc, verify_key=self.key)
        self.assertTrue(vres["valid"], vres)
        self.assertEqual(vres["findings"], [])

    def test_nofollow_symlinks_fifo_and_usrmerge(self) -> None:
        # usrmerge symlink /bin -> usr/bin should set usrmerge=True without gaps or duplicates
        (self.root / "bin").symlink_to("usr/bin")
        # Symlink inside Tier A pointing outside must NOT be followed
        secret_outside = self.tmp / "outside_secret.txt"
        secret_outside.write_bytes(b"do-not-read-me")
        (self.root / "etc/sudoers.d/evil-link").symlink_to(secret_outside)
        # FIFO inside Tier A must NEVER block/open and must record a gap
        os.mkfifo(self.root / "usr/bin/blocking_pipe")

        doc = snap.collect_live_snapshot(self.root, signing_key=self.key, quiesced=True)
        self.assertTrue(doc["usrmerge"])
        self.assertTrue(doc["quiesced"])

        by_path = {e["path"]: e for e in doc["tier_a_inventory"]}
        # No duplicate /bin/sudo entry from following /bin symlink
        self.assertNotIn("/bin/sudo", by_path)
        self.assertIn("/usr/bin/sudo", by_path)

        link_rec = by_path["/etc/sudoers.d/evil-link"]
        self.assertEqual(link_rec["type"], "lnk")
        self.assertIsNone(link_rec["sha256"])
        self.assertEqual(link_rec["link_target"], str(secret_outside))

        fifo_rec = by_path["/usr/bin/blocking_pipe"]
        self.assertEqual(fifo_rec["type"], "fifo")
        self.assertIsNone(fifo_rec["sha256"])
        self.assertIn("special_file:/usr/bin/blocking_pipe", doc["gaps"])

    def test_hash_chain_continuity_across_three_snapshots_and_atomic_rotation(self) -> None:
        out_file = self.tmp / "snapshots" / "latest.json"
        ring_dir = self.tmp / "snapshots" / "ring"

        # Snapshot 1 (periodic, genesis)
        s1 = snap.collect_live_snapshot(self.root, signing_key=self.key, quiesced=False)
        snap.write_snapshot_atomic(s1, out_file, ring_dir=ring_dir, keep_ring=2)
        v1 = snap.verify_live_snapshot(out_file.read_bytes(), verify_key=self.key)
        self.assertTrue(v1["valid"], v1)
        self.assertEqual(s1["snap_seq"], 1)
        self.assertEqual(s1["prev_snap_sha256"], "0" * 64)
        self.assertFalse(s1["quiesced"])

        # Snapshot 2 (periodic, chained from on-disk latest.json after a file addition)
        self._write("usr/bin/tool2", b"second-tool", mode=0o755)
        s2 = snap.collect_live_snapshot(self.root, signing_key=self.key, prev_snapshot=out_file, quiesced=False)
        snap.write_snapshot_atomic(s2, out_file, ring_dir=ring_dir, keep_ring=2)
        v2 = snap.verify_live_snapshot(
            out_file.read_bytes(),
            verify_key=self.key,
            prev_snapshot_meta={"snap_seq": 1, "snap_sha256": v1["snap_sha256"], "utc_epoch_ns": s1["utc_epoch_ns"]},
        )
        self.assertTrue(v2["valid"], v2)
        self.assertEqual(s2["snap_seq"], 2)
        self.assertEqual(s2["prev_snap_sha256"], v1["snap_sha256"])
        self.assertFalse(s2["quiesced"])

        # Snapshot 3 (quiesced shutdown hook, chained from snapshot 2)
        s3 = snap.collect_live_snapshot(self.root, signing_key=self.key, prev_snapshot=out_file, quiesced=True)
        snap.write_snapshot_atomic(s3, out_file, ring_dir=ring_dir, keep_ring=2)
        v3 = snap.verify_live_snapshot(
            out_file.read_bytes(),
            verify_key=self.key,
            prev_snapshot_meta={"snap_seq": 2, "snap_sha256": v2["snap_sha256"], "utc_epoch_ns": s2["utc_epoch_ns"]},
        )
        self.assertTrue(v3["valid"], v3)
        self.assertEqual(s3["snap_seq"], 3)
        self.assertEqual(s3["prev_snap_sha256"], v2["snap_sha256"])
        self.assertTrue(s3["quiesced"])

        # Ring rotation kept only the latest 2 archived files (snap_00000002 & snap_00000003)
        ring_files = sorted(p.name for p in ring_dir.glob("snap_*.json"))
        self.assertEqual(ring_files, ["snap_00000002.json", "snap_00000003.json"])

    def test_tamper_rejection_and_fail_closed_verification(self) -> None:
        s1 = snap.collect_live_snapshot(self.root, signing_key=self.key, quiesced=False)
        v1 = snap.verify_live_snapshot(s1, verify_key=self.key)
        self.assertTrue(v1["valid"])

        # 1. Wrong key -> CV_SNAPSHOT_SIG_INVALID
        bad_key = snap.verify_live_snapshot(s1, verify_key=b"wrong-key-of-length-32-bytes!!!!")
        self.assertFalse(bad_key["valid"])
        self.assertEqual(bad_key["findings"][0]["code"], "CV_SNAPSHOT_SIG_INVALID")

        # 2. Tampered quiesced flag -> CV_SNAPSHOT_SIG_INVALID
        tampered = json.loads(json.dumps(s1))
        tampered["quiesced"] = True
        vt = snap.verify_live_snapshot(tampered, verify_key=self.key)
        self.assertFalse(vt["valid"])
        self.assertEqual(vt["findings"][0]["code"], "CV_SNAPSHOT_SIG_INVALID")

        # 3. Tampered inventory entry hash -> CV_SNAPSHOT_SIG_INVALID
        tampered_hash = json.loads(json.dumps(s1))
        tampered_hash["tier_a_inventory"][0]["sha256"] = "a" * 64
        vth = snap.verify_live_snapshot(tampered_hash, verify_key=self.key)
        self.assertFalse(vth["valid"])
        self.assertEqual(vth["findings"][0]["code"], "CV_SNAPSHOT_SIG_INVALID")

        # 4. Malformed / truncated JSON & forbidden lone surrogate -> CV_SNAPSHOT_MALFORMED
        vm = snap.verify_live_snapshot(b'{"schema":"hearthboot-live-snap-v1", truncated', verify_key=self.key)
        self.assertFalse(vm["valid"])
        self.assertEqual(vm["findings"][0]["code"], "CV_SNAPSHOT_MALFORMED")

        vs = snap.verify_live_snapshot('{"schema":"hearthboot-live-snap-v1","bad":"\\udcff"}', verify_key=self.key)
        self.assertFalse(vs["valid"])
        self.assertEqual(vs["findings"][0]["code"], "CV_SNAPSHOT_MALFORMED")

        # 5. Broken hash chain -> CV_SNAPSHOT_CHAIN_BROKEN
        s2_bad_chain = snap.collect_live_snapshot(
            self.root, signing_key=self.key, snap_seq=2, prev_snap_sha256="f" * 64
        )
        vc = snap.verify_live_snapshot(
            s2_bad_chain,
            verify_key=self.key,
            prev_snapshot_meta={"snap_seq": 1, "snap_sha256": v1["snap_sha256"]},
        )
        self.assertFalse(vc["valid"])
        self.assertIn("CV_SNAPSHOT_CHAIN_BROKEN", [f["code"] for f in vc["findings"]])

        # 6. Sequence rollback -> CV_SNAPSHOT_SEQ_ROLLBACK
        s2_rollback = snap.collect_live_snapshot(
            self.root, signing_key=self.key, snap_seq=1, prev_snap_sha256=v1["snap_sha256"]
        )
        vr = snap.verify_live_snapshot(
            s2_rollback,
            verify_key=self.key,
            prev_snapshot_meta={"snap_seq": 2, "snap_sha256": v1["snap_sha256"]},
        )
        self.assertFalse(vr["valid"])
        self.assertIn("CV_SNAPSHOT_SEQ_ROLLBACK", [f["code"] for f in vr["findings"]])

        # 7. Timestamp rollback -> CV_SNAPSHOT_TIMESTAMP_ROLLBACK
        s2_ts_back = snap.collect_live_snapshot(
            self.root,
            signing_key=self.key,
            snap_seq=2,
            prev_snap_sha256=v1["snap_sha256"],
            utc_epoch_ns=s1["utc_epoch_ns"] - 10_000_000_000,
        )
        vts = snap.verify_live_snapshot(
            s2_ts_back,
            verify_key=self.key,
            prev_snapshot_meta={
                "snap_seq": 1,
                "snap_sha256": v1["snap_sha256"],
                "utc_epoch_ns": s1["utc_epoch_ns"],
            },
        )
        self.assertFalse(vts["valid"])
        codes = [f["code"] for f in vts["findings"]]
        self.assertIn("CV_SNAPSHOT_TIMESTAMP_ROLLBACK", codes)
        self.assertIn("CV_SNAPSHOT_TIMESTAMP_STALE", codes)

    def test_rfc8259_nonutf8_control_chars_and_bidi_safety(self) -> None:
        nonutf8_name = os.fsdecode(b"bad\xff\xfe.bin")
        ctrl_name = "ansi\x1b[31m\nfake.sh"
        bidi_name = "innocent\u202eexe.txt"
        cjk_name = "工具_测试.sh"

        self._write("usr/bin/" + nonutf8_name, b"nonutf8-payload", mode=0o755)
        self._write("usr/bin/" + ctrl_name, b"ctrl-payload", mode=0o755)
        self._write("usr/bin/" + bidi_name, b"bidi-payload", mode=0o755)
        self._write("usr/bin/" + cjk_name, b"cjk-payload", mode=0o755)

        doc = snap.collect_live_snapshot(self.root, signing_key=self.key, quiesced=True)
        raw = snap.canonical_json_bytes(doc)

        # Strict RFC 8259 wire assertions: zero lone surrogates, zero raw C0/DEL bytes
        self.assertNotIn(b"\\udc", raw.lower())
        self.assertNotIn(b"\x7f", raw)
        self.assertTrue(all(b >= 0x20 for b in raw))

        # Every decoded string is strict UTF-8 safe
        parsed = json.loads(raw.decode("utf-8", "strict"))
        for entry in parsed["tier_a_inventory"]:
            entry["path"].encode("utf-8", "strict")
        for g in parsed["gaps"]:
            g.encode("utf-8", "strict")

        paths = {e["path"] for e in parsed["tier_a_inventory"]}
        self.assertIn("/usr/bin/bad\\xff\\xfe.bin", paths)
        self.assertIn("/usr/bin/ansi\\u001b[31m\\u000afake.sh", paths)
        self.assertIn("/usr/bin/" + cjk_name, paths)

        # Bidi override detected in both bidi_detections and gaps; CJK is NOT flagged
        self.assertTrue(any("\u202e" in p for p in parsed["bidi_detections"]))
        self.assertTrue(any(g.startswith("bidi:/usr/bin/innocent\u202e") for g in parsed["gaps"]))
        self.assertFalse(any(cjk_name in p for p in parsed["bidi_detections"]))

        # Both crossview_snap and hearthboot_crossview verify the raw RFC 8259 bytes cleanly!
        self.assertTrue(snap.verify_live_snapshot(raw, verify_key=self.key)["valid"])
        hb_v = hb_cv.verify_live_snapshot(raw, verify_key=self.key)
        self.assertTrue(hb_v["valid"], hb_v)

        # Even with non-UTF-8, control-char, Bidi, and CJK filenames, quiesced triangulation is CLEAN (0% FPR)
        v_off = hb_cv.extract_offline_view_from_directory(str(self.root), tier_a_only=True)
        rep = hb_cv.triangulate_crossview(hb_v["snapshot"], v_off)
        self.assertEqual(rep["verdict"], "CLEAN", rep)
        self.assertEqual(rep["exit_code"], 0)

    def test_roundtrip_interoperability_with_hearthboot_crossview(self) -> None:
        # 1. Produce 3 chained snapshots via crossview_snap and verify ALL 3 with hearthboot_crossview!
        s1 = snap.collect_live_snapshot(self.root, signing_key=self.key, quiesced=False)
        raw1 = snap.canonical_json_bytes(s1)
        hb_v1 = hb_cv.verify_live_snapshot(raw1, verify_key=self.key)
        self.assertTrue(hb_v1["valid"], hb_v1)
        self.assertEqual(hb_v1["snap_sha256"], snap.compute_snapshot_digest(s1))

        s2 = snap.collect_live_snapshot(self.root, signing_key=self.key, prev_snapshot=s1, quiesced=False)
        raw2 = snap.canonical_json_bytes(s2)
        hb_v2 = hb_cv.verify_live_snapshot(
            raw2,
            verify_key=self.key,
            prev_snapshot_meta={"snap_seq": 1, "snap_sha256": hb_v1["snap_sha256"], "utc_epoch_ns": s1["utc_epoch_ns"]},
        )
        self.assertTrue(hb_v2["valid"], hb_v2)

        s3 = snap.collect_live_snapshot(self.root, signing_key=self.key, prev_snapshot=s2, quiesced=True)
        raw3 = snap.canonical_json_bytes(s3)
        hb_v3 = hb_cv.verify_live_snapshot(
            raw3,
            verify_key=self.key,
            prev_snapshot_meta={"snap_seq": 2, "snap_sha256": hb_v2["snap_sha256"], "utc_epoch_ns": s2["utc_epoch_ns"]},
        )
        self.assertTrue(hb_v3["valid"], hb_v3)

        # 2. Clean quiesced cross-view triangulation against offline directory truth -> CLEAN (0% FPR)
        v_off_clean = hb_cv.extract_offline_view_from_directory(str(self.root), tier_a_only=True)
        rep_clean = hb_cv.triangulate_crossview(
            hb_v3["snapshot"],
            v_off_clean,
            offline_firmware_state={"efi_secure_boot": 1},
        )
        self.assertEqual(rep_clean["verdict"], "CLEAN", rep_clean)
        self.assertEqual(rep_clean["exit_code"], 0)
        self.assertEqual(rep_clean["finding_count"], 0)

        # 3. Simulated rootkit cloaking: drop a hidden file + trojanize /usr/bin/sudo on offline truth
        #    while V_live (s3) still claims the clean pre-compromise view!
        self._write("etc/systemd/system/stealth.service", b"[Service]\nExecStart=/tmp/.k\n")
        self._write("usr/bin/sudo", b"\x7fELF-trojanized-sudo-longer-payload", mode=0o755)
        v_off_compromised = hb_cv.extract_offline_view_from_directory(str(self.root), tier_a_only=True)
        rep_attack = hb_cv.triangulate_crossview(
            hb_v3["snapshot"],
            v_off_compromised,
            offline_firmware_state={"efi_secure_boot": 0},
        )
        self.assertEqual(rep_attack["verdict"], "CRITICAL_COMPROMISE")
        self.assertEqual(rep_attack["exit_code"], 1)
        indicators = set(rep_attack["indicators"])
        self.assertIn("CV_CLOAKED_FILE", indicators)
        self.assertIn("CV_CLOAKED_CONTENT", indicators)
        self.assertIn("CV_CLOAKED_SIZE", indicators)
        self.assertIn("CV_FIRMWARE_BOOT_DRIFT", indicators)

    def test_xattr_hash_parity_with_hearthboot_crossview(self) -> None:
        sample_xattrs = {
            "security.capability": "0100000200200000000000000000000000000000",
            "user.hearth.tag": "616263",
        }
        self.assertEqual(
            snap.compute_xattr_sha256(sample_xattrs),
            hb_cv.compute_xattr_sha256(sample_xattrs),
        )
        # Also verify live xattr reading when supported on the temporary filesystem
        target = self.root / "usr/bin/sudo"
        try:
            os.setxattr(target, "user.hearth_cv_test", b"\xde\xad\xbe\xef")
        except OSError:
            return
        doc = snap.collect_live_snapshot(self.root, signing_key=self.key, quiesced=True)
        by_path = {e["path"]: e for e in doc["tier_a_inventory"]}
        self.assertEqual(by_path["/usr/bin/sudo"]["xattrs_hex"].get("user.hearth_cv_test"), "deadbeef")
        self.assertEqual(
            by_path["/usr/bin/sudo"]["xattr_sha256"],
            hb_cv.compute_xattr_sha256(by_path["/usr/bin/sudo"]["xattrs_hex"]),
        )

    def test_cli_collect_chain_rotation_and_verify(self) -> None:
        key_file = self.tmp / "lsk.key"
        key_file.write_text(self.key.hex() + "\n", encoding="ascii")
        out_file = self.tmp / "out" / "latest.json"
        ring_dir = self.tmp / "out" / "ring"
        script = str(_paths.source_path("crossview_snap.py"))

        # Run 1: periodic genesis
        r1 = subprocess.run(
            [sys.executable, script, "--root", str(self.root), "--out", str(out_file),
             "--key-file", str(key_file), "--ring-dir", str(ring_dir)],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        d1 = json.loads(out_file.read_text(encoding="utf-8"))
        self.assertEqual(d1["snap_seq"], 1)
        self.assertFalse(d1["quiesced"])

        # Run 2: quiesced rotation auto-chaining from existing --out FILE
        r2 = subprocess.run(
            [sys.executable, script, "--root", str(self.root), "--out", str(out_file),
             "--key-file", str(key_file), "--ring-dir", str(ring_dir), "--quiesced"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        d2 = json.loads(out_file.read_text(encoding="utf-8"))
        self.assertEqual(d2["snap_seq"], 2)
        self.assertTrue(d2["quiesced"])
        self.assertEqual(d2["prev_snap_sha256"], snap.compute_snapshot_digest(d1))

        # Run 3: CLI --verify with --prev
        r3 = subprocess.run(
            [sys.executable, script, "--verify", str(out_file), "--key-file", str(key_file),
             "--prev", str(ring_dir / "snap_00000001.json")],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(r3.returncode, 0, r3.stderr)
        v_out = json.loads(r3.stdout)
        self.assertTrue(v_out["valid"])
        self.assertEqual(v_out["snap_seq"], 2)
        self.assertTrue(v_out["quiesced"])

        # And hearthboot_crossview.verify_live_snapshot verifies the CLI output directly
        hb_res = hb_cv.verify_live_snapshot(out_file.read_bytes(), verify_key=self.key)
        self.assertTrue(hb_res["valid"], hb_res)

    def test_empty_or_stripped_live_claims_flagged_and_luks_keyslots_collected(self) -> None:
        # 1. Default collection on non-LUKS root emits deterministic luks_active_keyslots=[]
        doc_default = snap.collect_live_snapshot(self.root, signing_key=self.key, quiesced=True)
        self.assertIn("luks_active_keyslots", doc_default["live_claims"])
        self.assertEqual(doc_default["live_claims"]["luks_active_keyslots"], [])
        v_default = snap.verify_live_snapshot(doc_default, verify_key=self.key)
        self.assertTrue(v_default["valid"], v_default)
        self.assertEqual(v_default["findings"], [])

        # 2. Empty live_claims={} or stripped live_claims without any firmware/LUKS baseline MUST fail
        doc_empty = snap.collect_live_snapshot(self.root, signing_key=self.key, live_claims={})
        v_empty = snap.verify_live_snapshot(doc_empty, verify_key=self.key)
        self.assertFalse(v_empty["valid"])
        self.assertIn("CV_FIRMWARE_CLAIM_MISSING", [f["code"] for f in v_empty["findings"]])

        doc_stripped = snap.collect_live_snapshot(
            self.root,
            signing_key=self.key,
            live_claims={"uid0_accounts": ["root"]},
        )
        v_stripped = snap.verify_live_snapshot(doc_stripped, verify_key=self.key)
        self.assertFalse(v_stripped["valid"])
        self.assertIn("CV_FIRMWARE_CLAIM_MISSING", [f["code"] for f in v_stripped["findings"]])

        # 3. Clean explicit baseline claims (matching RT32 benign twin) pass with 0 FP
        doc_clean_explicit = snap.collect_live_snapshot(
            self.root,
            signing_key=self.key,
            live_claims={"uid0_accounts": ["root"], "efi_secure_boot": 1},
        )
        v_clean_explicit = snap.verify_live_snapshot(doc_clean_explicit, verify_key=self.key)
        self.assertTrue(v_clean_explicit["valid"], v_clean_explicit)
        self.assertEqual(v_clean_explicit["findings"], [])

        # 4. Read-only LUKS2 active keyslot discovery via sys/block/dm-*/{dm/uuid,slaves/*} + dev/<slave>
        hdr_size = 16384
        luks2 = bytearray(hdr_size)
        luks2[0:6] = b"LUKS\xba\xbe"
        luks2[6:8] = (2).to_bytes(2, "big")
        luks2[8:16] = hdr_size.to_bytes(8, "big")
        luks2_json = b'{"keyslots":{"0":{"type":"luks2"},"2":{"type":"luks2"}},"tokens":{},"segments":{}}'
        luks2[4096 : 4096 + len(luks2_json)] = luks2_json
        self._write("sys/block/dm-0/dm/uuid", b"CRYPT-LUKS2-11111111222233334444555555555555-root\n")
        self._write("sys/block/dm-0/slaves/vda2", b"")
        self._write("dev/vda2", bytes(luks2))

        doc_luks = snap.collect_live_snapshot(self.root, signing_key=self.key, quiesced=True)
        self.assertEqual(doc_luks["live_claims"]["luks_active_keyslots"], [0, 2])
        v_luks = snap.verify_live_snapshot(doc_luks, verify_key=self.key)
        self.assertTrue(v_luks["valid"], v_luks)
        self.assertEqual(v_luks["findings"], [])

    def test_tpm2_lsk_and_crossview_compatible_without_secure_boot_uefi_off_and_legacy_bios(
        self,
    ) -> None:
        from test_tpm2_lsk import MockTpm2WireTransport

        tpm_secret = b"tpm2-nosb-hardware-lsk-32-bytes!"

        # 1. UEFI host with Secure Boot DISABLED (SecureBoot=0, no PK/db enrolled)
        self._write(
            f"sys/firmware/efi/efivars/SecureBoot-{snap.EFI_GLOBAL_GUID}",
            b"\x06\x00\x00\x00\x00",
        )
        mock_uefi = MockTpm2WireTransport(tpm_secret)
        doc_uefi_off = snap.collect_live_snapshot(
            self.root,
            quiesced=True,
            tpm_transport=mock_uefi,
            require_tpm=True,
        )
        self.assertTrue(doc_uefi_off["tpm_backed"])
        self.assertEqual(doc_uefi_off["live_claims"]["efi_secure_boot"], 0)
        self.assertNotIn("efi_pk_sha256", doc_uefi_off["live_claims"])
        self.assertNotIn("efi_db_sha256", doc_uefi_off["live_claims"])
        v_uefi = snap.verify_live_snapshot(doc_uefi_off, verify_key=tpm_secret)
        self.assertTrue(v_uefi["valid"], v_uefi)
        self.assertEqual(v_uefi["findings"], [])

        v_off_uefi = hb_cv.extract_offline_view_from_directory(str(self.root), tier_a_only=True)
        rep_uefi = hb_cv.triangulate_crossview(
            doc_uefi_off,
            v_off_uefi,
            offline_firmware_state={"efi_secure_boot": 0},
        )
        self.assertEqual(rep_uefi["verdict"], "CLEAN", rep_uefi)
        self.assertEqual(rep_uefi["exit_code"], 0)
        self.assertEqual(rep_uefi["finding_count"], 0)

        # 2. Legacy BIOS / CSM host (NO /sys/firmware/efi at all) with discrete/fTPM 2.0
        efi_dir = self.root / "sys/firmware/efi"
        for p in sorted(efi_dir.rglob("*"), reverse=True):
            if p.is_file() or p.is_symlink():
                p.unlink()
            elif p.is_dir():
                p.rmdir()
        efi_dir.rmdir()

        mock_bios = MockTpm2WireTransport(tpm_secret)
        doc_bios = snap.collect_live_snapshot(
            self.root,
            quiesced=True,
            tpm_transport=mock_bios,
            require_tpm=True,
        )
        self.assertTrue(doc_bios["tpm_backed"])
        self.assertNotIn("efi_secure_boot", doc_bios["live_claims"])
        self.assertEqual(doc_bios["live_claims"]["luks_active_keyslots"], [])
        v_bios = snap.verify_live_snapshot(doc_bios, verify_key=tpm_secret)
        self.assertTrue(v_bios["valid"], v_bios)
        self.assertEqual(v_bios["findings"], [])

        v_off_bios = hb_cv.extract_offline_view_from_directory(str(self.root), tier_a_only=True)
        rep_bios = hb_cv.triangulate_crossview(
            doc_bios,
            v_off_bios,
            offline_firmware_state={},
        )
        self.assertEqual(rep_bios["verdict"], "CLEAN", rep_bios)
        self.assertEqual(rep_bios["exit_code"], 0)
        self.assertEqual(rep_bios["finding_count"], 0)


class TestGuardOfflineScanRecommendation(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self._write("proc/modules", b"sample 1 0 - Live 0\n")
        self._write("sys/module/sample/initstate", b"live\n")
        self._write("proc/sys/kernel/tainted", b"0\n")
        self._write("etc/passwd", b"root:x:0:0:test:/nonexistent:/bin/false\n")
        self._write("sys/kernel/security/lockdown", b"none [integrity] confidentiality\n")
        self._write("proc/sys/kernel/modules_disabled", b"1\n")
        self._write("sys/devices/virtual/dmi/id/bios_version", b"v1")
        self._write("boot/initrd.img-test", b"data")
        self._write("usr/bin/test", b"fixture")
        self._var("SecureBoot", b"\x01")
        self._var("BootOrder", b"\x01\x00")
        self._var("Boot0001", b"sample-boot-entry")
        reporter = patch.object(guard, "report")
        reporter.start()
        self.addCleanup(reporter.stop)

    def _write(self, rel: str, data: bytes) -> Path:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def _var(self, name: str, data: bytes) -> None:
        self._write("sys/firmware/efi/efivars/" + name + "-" + guard.EFI_GLOBAL, b"\x07\x00\x00\x00" + data)

    def _sample(self, old=None, now: int = 100, inventory=None):
        return guard.platform_check(old, now, inventory or ({}, []), self.root)

    def test_clean_and_non_escalation_events_do_not_recommend_offline_scan(self) -> None:
        state, public = self._sample()
        self.assertFalse(public["offline_scan_recommended"])
        self.assertFalse(state["offline_scan_recommended"])
        self.assertTrue(guard.valid_platform(state))

        # Proprietary + unsigned driver taint does not escalate
        self._write("proc/sys/kernel/tainted", b"8193")
        state2, public2 = self._sample(state, 115)
        self.assertFalse(public2["offline_scan_recommended"])

        # Legacy checkpoint without offline_scan_recommended key stays valid
        legacy = {k: v for k, v in state.items() if k != "offline_scan_recommended"}
        self.assertTrue(guard.valid_platform(legacy))
        _, public_legacy = self._sample(legacy, 130)
        self.assertFalse(public_legacy["offline_scan_recommended"])

    def test_module_view_conflict_sets_and_latches_offline_scan_recommended(self) -> None:
        old, p0 = self._sample()
        self.assertFalse(p0["offline_scan_recommended"])
        # First transient mismatch -> disagreement only, not yet conflict
        self._write("sys/module/hidden/initstate", b"live\n")
        first, p1 = self._sample(old, 115)
        self.assertFalse(p1["offline_scan_recommended"])
        # Second consecutive mismatch -> module_view_conflict fires!
        second, p2 = self._sample(first, 130)
        self.assertIn("module_view_conflict", p2["last_critical"]["reasons"])
        self.assertTrue(p2["offline_scan_recommended"])
        self.assertTrue(second["offline_scan_recommended"])
        # Remains latched on subsequent clean poll
        (self.root / "sys/module/hidden/initstate").unlink()
        _, p3 = self._sample(second, 145)
        self.assertTrue(p3["offline_scan_recommended"])

    def test_privileged_files_changed_sets_offline_scan_recommended(self) -> None:
        for d in ("boot", "usr", "usr/bin"):
            (self.root / d).chmod(0o755)
        cache: dict = {}
        inv1 = guard.system_files(self.root, cache, os.getuid())
        old, p0 = self._sample(None, 100, inv1)
        self.assertFalse(p0["offline_scan_recommended"])

        self._write("boot/initrd.img-test", b"tampered-initrd")
        inv2 = guard.system_files(self.root, cache, os.getuid())
        _, p1 = self._sample(old, 160, inv2)
        self.assertIn("privileged_files_changed", p1["last_critical"]["reasons"])
        self.assertTrue(p1["offline_scan_recommended"])

    def test_firmware_state_changed_sets_offline_scan_recommended(self) -> None:
        old, p0 = self._sample()
        self.assertFalse(p0["offline_scan_recommended"])

        self._var("SecureBoot", b"\x00")
        self._write("sys/devices/virtual/dmi/id/bios_version", b"v2")
        _, p1 = self._sample(old, 120)
        self.assertIn("firmware_state_changed", p1["last_critical"]["reasons"])
        self.assertTrue(p1["offline_scan_recommended"])

    def test_w1a_snapshot_rejects_disallowed_sig_algs_with_or_without_key(self) -> None:
        base = {
            "schema": snap.SNAPSHOT_SCHEMA,
            "snap_seq": 1,
            "prev_snap_sha256": "0" * 64,
            "utc_epoch_ns": 1_700_000_500_000_000_000,
            "quiesced": True,
            "live_claims": {"efi_secure_boot": 1},
            "tier_a_inventory": [],
        }
        for bad_alg in ("NONE", "ED25519", ""):
            doc = dict(base, sig_alg=bad_alg, signature={"alg": bad_alg, "sig_hex": "aa" * 32})
            for vk in (None, b"k" * 32):
                with self.subTest(alg=bad_alg, has_key=vk is not None):
                    res = snap.verify_live_snapshot(doc, verify_key=vk)
                    self.assertFalse(res["valid"])
                    self.assertIsNone(res["snapshot"])
                    self.assertTrue(
                        any(f["code"] == "CV_SNAPSHOT_SIG_INVALID" and f["severity"] == "CRITICAL_COMPROMISE"
                            for f in res["findings"]),
                        res["findings"],
                    )


if __name__ == "__main__":
    unittest.main(verbosity=2)
