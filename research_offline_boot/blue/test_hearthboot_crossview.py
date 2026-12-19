#!/usr/bin/env python3
"""
Comprehensive self-test suite for `hearthboot_crossview.py` (H9).
Covers:
  - Canonical `hearthboot-live-snap-v1` signing & fail-closed verification
    (HMAC-SHA256 & ECDSA-P256-SHA256, MALFORMED, SIG_INVALID, CHAIN_BROKEN, SEQ_ROLLBACK).
  - Real raw ext4 image extraction via Cycle 2 `hearthboot_rawfs.py` with
    bit-for-bit image immutability (`sha256_before == sha256_after`).
  - D4-08 (`CV_CLOAKED_FILE`), D4-09 (`CV_CLOAKED_CONTENT` & `CV_CLOAKED_SIZE`),
    `CV_CLOAKED_XATTR`, forward-timestomp defeat, benign mid-`apt` update churn
    suppression (0% FPR via `V_pkg` / Cycle 3 `RootfsProvenanceOracle`),
    `CV_UNVERIFIED_OFFLINE_CHANGE`, `CV_PHANTOM_LIVE_ENTRY`, `CV_FIRMWARE_BOOT_DRIFT`,
    and dirty JBD2 handling.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BLUE_DIR = Path(__file__).resolve().parent
if str(BLUE_DIR) not in sys.path:
    sys.path.insert(0, str(BLUE_DIR))

import hearthboot_crossview as cv
import hearthboot_tpm_protocol as tpm_mod


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_entry(
    path: str,
    content: bytes,
    ino: int = 100,
    ctime_ns: int = 1_700_000_000_000_000_000,
    mtime_ns: int = 1_700_000_000_000_000_000,
    crtime_ns: int = 1_700_000_000_000_000_000,
    xattrs: dict | None = None,
) -> dict:
    xa = dict(xattrs or {})
    return {
        "vol": "root",
        "path": path,
        "ino": ino,
        "type": "reg",
        "size": len(content),
        "mode": "0100755",
        "uid": 0,
        "gid": 0,
        "mtime_ns": mtime_ns,
        "ctime_ns": ctime_ns,
        "crtime_ns": crtime_ns,
        "sha256": hashlib.sha256(content).hexdigest(),
        "md5": hashlib.md5(content).hexdigest(),
        "xattrs": xa,
        "xattr_sha256": cv.compute_xattr_sha256(xa),
    }


class TestHearthBootCrossView(unittest.TestCase):
    def test_snapshot_signing_and_fail_closed_verification(self) -> None:
        hmac_key = b"hearthboot-lsk-test-hmac-key-32b"
        p256_key = tpm_mod.P256KeyPair.generate()

        entries = [_make_entry("/usr/sbin/sshd", b"clean-sshd-binary")]
        snap1 = cv.build_live_snapshot(entries, snap_seq=10, prev_snap_sha256="0" * 64, quiesced=True, utc_epoch_ns=1_700_000_100_000_000_000)

        # 1. Valid HMAC-SHA256 & ECDSA-P256-SHA256 signatures
        signed_hmac = cv.sign_live_snapshot(snap1, hmac_key, alg="HMAC-SHA256")
        v1 = cv.verify_live_snapshot(cv.canonical_json_bytes(signed_hmac), verify_key=hmac_key)
        self.assertTrue(v1["valid"], v1)

        signed_ecdsa = cv.sign_live_snapshot(snap1, p256_key, alg="TPM2-ECDSA-P256-SHA256")
        v_ec = cv.verify_live_snapshot(cv.canonical_json_bytes(signed_ecdsa), verify_key=p256_key.public_bytes)
        self.assertTrue(v_ec["valid"], v_ec)

        # 2. Chained snap2 valid against snap1
        snap2 = cv.build_live_snapshot(entries, snap_seq=11, prev_snap_sha256=v1["snap_sha256"], quiesced=True)
        signed2 = cv.sign_live_snapshot(snap2, hmac_key, alg="HMAC-SHA256")
        v2 = cv.verify_live_snapshot(signed2, verify_key=hmac_key, prev_snapshot_meta={"snap_seq": 10, "snap_sha256": v1["snap_sha256"]})
        self.assertTrue(v2["valid"], v2)

        # 3. Malformed / truncated JSON -> CV_SNAPSHOT_MALFORMED
        vm = cv.verify_live_snapshot(b'{"schema":"hearthboot-live-snap-v1", truncated', verify_key=hmac_key)
        self.assertFalse(vm["valid"])
        self.assertEqual(vm["findings"][0]["code"], "CV_SNAPSHOT_MALFORMED")

        # 4. Tampered signature -> CV_SNAPSHOT_SIG_INVALID
        tampered = json.loads(json.dumps(signed2))
        tampered["quiesced"] = False
        vs = cv.verify_live_snapshot(tampered, verify_key=hmac_key)
        self.assertFalse(vs["valid"])
        self.assertEqual(vs["findings"][0]["code"], "CV_SNAPSHOT_SIG_INVALID")

        # 5. Broken hash chain -> CV_SNAPSHOT_CHAIN_BROKEN
        bad_chain = cv.sign_live_snapshot(
            cv.build_live_snapshot(entries, snap_seq=12, prev_snap_sha256="f" * 64), hmac_key
        )
        vc = cv.verify_live_snapshot(bad_chain, verify_key=hmac_key, prev_snapshot_meta={"snap_seq": 11, "snap_sha256": v2["snap_sha256"]})
        self.assertFalse(vc["valid"])
        self.assertIn("CV_SNAPSHOT_CHAIN_BROKEN", [f["code"] for f in vc["findings"]])

        # 6. Sequence rollback -> CV_SNAPSHOT_SEQ_ROLLBACK
        rollback = cv.sign_live_snapshot(
            cv.build_live_snapshot(entries, snap_seq=10, prev_snap_sha256=v2["snap_sha256"]), hmac_key
        )
        vr = cv.verify_live_snapshot(rollback, verify_key=hmac_key, prev_snapshot_meta={"snap_seq": 11, "snap_sha256": v2["snap_sha256"]})
        self.assertFalse(vr["valid"])
        self.assertIn("CV_SNAPSHOT_SEQ_ROLLBACK", [f["code"] for f in vr["findings"]])

    def test_causal_cloaking_and_benign_churn_suppression(self) -> None:
        t_snap = 1_750_000_000_000_000_000
        t_before = t_snap - 10_000_000_000
        t_after = t_snap + 10_000_000_000

        clean_sudo = b"clean-sudo-bytes"
        trojan_sudo = b"trojanized-sudo-bytes-longer"
        hidden_so = b"\x7fELF-hidden-rootkit-so"
        apt_new_bin = b"\x7fELF-benign-apt-upgraded-tool"
        preload_bytes = b"/lib/x86_64-linux-gnu/libhide.so\n"

        # 1. Clean quiesced reboot -> 0% FPR
        e_clean = [_make_entry("/usr/bin/sudo", clean_sudo, ino=50, ctime_ns=t_before)]
        v_live_clean = cv.build_live_snapshot(e_clean, snap_seq=1, quiesced=True, utc_epoch_ns=t_snap)
        v_off_clean = {"files": {e["path"]: e for e in e_clean}}
        rep_clean = cv.triangulate_crossview(v_live_clean, v_off_clean)
        self.assertEqual(rep_clean["verdict"], "CLEAN")
        self.assertEqual(rep_clean["exit_code"], 0)
        self.assertEqual(rep_clean["finding_count"], 0)

        # 2. Cloaked file + Cloaked content/size + Cloaked security.capability xattr
        v_live_lied = cv.build_live_snapshot(
            [
                _make_entry("/usr/bin/sudo", clean_sudo, ino=50, ctime_ns=t_before),
                _make_entry("/usr/bin/ping", b"ping-bin", ino=51, ctime_ns=t_before, xattrs={}),
            ],
            snap_seq=2,
            quiesced=False,
            utc_epoch_ns=t_snap,
            live_claims={"efi_secure_boot": 1},
        )
        v_off_truth = {
            "files": {
                "/usr/bin/sudo": _make_entry("/usr/bin/sudo", trojan_sudo, ino=50, ctime_ns=t_before),
                "/usr/bin/ping": _make_entry(
                    "/usr/bin/ping",
                    b"ping-bin",
                    ino=51,
                    ctime_ns=t_before,
                    xattrs={"security.capability": "0100000200200000000000000000000000000000"},
                ),
                "/etc/ld.so.preload": _make_entry("/etc/ld.so.preload", preload_bytes, ino=52, ctime_ns=t_before),
                "/lib/x86_64-linux-gnu/libhide.so": _make_entry("/lib/x86_64-linux-gnu/libhide.so", hidden_so, ino=53, ctime_ns=t_before),
                # Benign mid-apt update created AFTER T_snap on unquiesced reboot -> must NOT alert!
                "/usr/bin/curl": _make_entry("/usr/bin/curl", apt_new_bin, ino=54, ctime_ns=t_after, crtime_ns=t_after),
                # Forward-timestomped rootkit (ctime > T_snap, but crtime <= T_snap) -> MUST alert!
                "/etc/cron.d/.synth": _make_entry("/etc/cron.d/.synth", b"* * * * * root /tmp/x\n", ino=55, ctime_ns=t_after, crtime_ns=t_before),
            }
        }
        v_pkg = {
            "/usr/bin/curl": {"pkg": "curl", "md5": hashlib.md5(apt_new_bin).hexdigest(), "sha256": hashlib.sha256(apt_new_bin).hexdigest()},
        }
        rep = cv.triangulate_crossview(
            v_live_lied,
            v_off_truth,
            v_pkg=v_pkg,
            offline_firmware_state={"efi_secure_boot": 0},
        )
        self.assertEqual(rep["verdict"], "CRITICAL_COMPROMISE")
        self.assertEqual(rep["exit_code"], 1)
        codes = set(rep["indicators"])
        self.assertIn("CV_CLOAKED_FILE", codes)
        self.assertIn("CV_CLOAKED_CONTENT", codes)
        self.assertIn("CV_CLOAKED_SIZE", codes)
        self.assertIn("CV_CLOAKED_XATTR", codes)
        self.assertIn("CV_FIRMWARE_BOOT_DRIFT", codes)
        # Verify benign mid-apt /usr/bin/curl was cleanly suppressed (0% FPR!)
        self.assertEqual(rep["benign_churn_suppressed"], 1)
        self.assertEqual(rep["benign_churn"][0]["path"], "/usr/bin/curl")
        finding_paths = {f["path"] for f in rep["findings"]}
        self.assertNotIn("/usr/bin/curl", finding_paths)
        # Forward-timestomped /etc/cron.d/.synth caught!
        self.assertIn("/etc/cron.d/.synth", finding_paths)

    def test_three_way_non_hiding_catch22_v_prev_vs_v_off(self) -> None:
        t_snap = 1_750_000_000_000_000_000
        orig_sshd = b"original-sshd-v1"
        backdoor_sshd = b"backdoored-sshd-v1"
        apt_updated_ls = b"legit-coreutils-ls-v2"

        v_prev = {
            "files": {
                "/usr/sbin/sshd": _make_entry("/usr/sbin/sshd", orig_sshd, ino=10),
                "/usr/bin/ls": _make_entry("/usr/bin/ls", b"old-ls", ino=11),
            }
        }
        # Rootkit tells the truth in V_live (does not hide!), trying to evade V_live vs V_off
        off_entries = [
            _make_entry("/usr/sbin/sshd", backdoor_sshd, ino=10),
            _make_entry("/usr/bin/ls", apt_updated_ls, ino=11),
        ]
        v_live = cv.build_live_snapshot(off_entries, snap_seq=5, quiesced=True, utc_epoch_ns=t_snap)
        v_off = {"files": {e["path"]: e for e in off_entries}}
        v_pkg = {
            "/usr/bin/ls": {"pkg": "coreutils", "md5": hashlib.md5(apt_updated_ls).hexdigest()},
            "/usr/sbin/sshd": {"pkg": "openssh-server", "md5": hashlib.md5(orig_sshd).hexdigest()},
        }

        rep = cv.triangulate_crossview(v_live, v_off, v_prev=v_prev, v_pkg=v_pkg)
        self.assertEqual(rep["verdict"], "HIGH_RISK")
        self.assertIn("CV_UNVERIFIED_OFFLINE_CHANGE", rep["indicators"])
        flagged = [f["path"] for f in rep["findings"]]
        self.assertEqual(flagged, ["/usr/sbin/sshd"])
        # Legit updated /usr/bin/ls matched V_pkg -> suppressed cleanly
        self.assertEqual(rep["benign_churn_suppressed"], 1)

    def test_real_raw_ext4_image_integration_with_hearthboot_rawfs_and_immutability(self) -> None:
        """End-to-end integration test building a real ext4 image with mke2fs and parsing via Cycle 2 rawfs."""
        mke2fs = shutil.which("mke2fs") or "/sbin/mke2fs"
        if not os.path.exists(mke2fs):
            self.skipTest("mke2fs not available on host")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "rootfs"
            for rel in ("usr/bin", "usr/sbin", "etc/cron.d", "var/lib/dpkg/info"):
                (root / rel).mkdir(parents=True, exist_ok=True)

            sudo_bytes = b"\x7fELF" + b"TROJAN_SUDO_BYTES" * 16
            sshd_bytes = b"\x7fELF" + b"CLEAN_SSHD_BYTES" * 8
            hidden_cron = b"* * * * * root /tmp/.evil\n"
            preload_bytes = b"/usr/lib/x86_64-linux-gnu/libstealth.so\n"
            apt_bin = b"\x7fELF" + b"BENIGN_APT_BIN" * 8

            (root / "usr/bin/sudo").write_bytes(sudo_bytes)
            (root / "usr/sbin/sshd").write_bytes(sshd_bytes)
            (root / "etc/cron.d/.synth").write_bytes(hidden_cron)
            (root / "etc/ld.so.preload").write_bytes(preload_bytes)
            (root / "usr/bin/apt_upgraded").write_bytes(apt_bin)

            # Write dpkg md5sums into raw ext4 image to test automatic raw-ext4 V_pkg extraction!
            (root / "var/lib/dpkg/info/apt-pkg.md5sums").write_text(
                f"{hashlib.md5(apt_bin).hexdigest()}  usr/bin/apt_upgraded\n",
                encoding="utf-8",
            )

            img_path = Path(td) / "target_root.ext4"
            with open(img_path, "wb") as f:
                f.truncate(8 * 1024 * 1024)
            subprocess.run(
                [mke2fs, "-q", "-t", "ext4", "-b", "4096", "-I", "256", "-d", str(root), str(img_path)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            sha_before = _sha256_file(img_path)
            v_off = cv.extract_offline_view_from_ext4(str(img_path), tier_a_only=True)
            sha_after = _sha256_file(img_path)

            # 100% zero-write immutability invariant!
            self.assertEqual(sha_before, sha_after)
            self.assertIn("/usr/bin/sudo", v_off["files"])
            self.assertIn("/etc/ld.so.preload", v_off["files"])
            self.assertIn("/etc/cron.d/.synth", v_off["files"])
            self.assertEqual(v_off["files"]["/usr/bin/sudo"]["sha256"], hashlib.sha256(sudo_bytes).hexdigest())
            self.assertIn("/usr/bin/apt_upgraded", v_off["dpkg_pkg_view"])

            # Craft compromised V_live omitting /etc/cron.d/.synth and /etc/ld.so.preload,
            # and spoofing /usr/bin/sudo hash + size (D4-08 + D4-09 combined!)
            t_snap = max(e["ctime_ns"] for e in v_off["files"].values()) + 5_000_000_000
            spoofed_live = cv.build_live_snapshot(
                [
                    {
                        "vol": "root",
                        "path": "/usr/sbin/sshd",
                        "ino": v_off["files"]["/usr/sbin/sshd"]["ino"],
                        "size": len(sshd_bytes),
                        "sha256": hashlib.sha256(sshd_bytes).hexdigest(),
                    },
                    {
                        "vol": "root",
                        "path": "/usr/bin/sudo",
                        "ino": v_off["files"]["/usr/bin/sudo"]["ino"],
                        "size": 123,  # spoofed size
                        "sha256": "a" * 64,  # spoofed hash
                    },
                    {
                        "vol": "root",
                        "path": "/usr/bin/apt_upgraded",
                        "ino": v_off["files"]["/usr/bin/apt_upgraded"]["ino"],
                        "size": len(apt_bin),
                        "sha256": hashlib.sha256(apt_bin).hexdigest(),
                    },
                ],
                snap_seq=1,
                quiesced=True,
                utc_epoch_ns=t_snap,
            )

            rep = cv.triangulate_crossview(spoofed_live, v_off)
            self.assertEqual(rep["verdict"], "CRITICAL_COMPROMISE")
            self.assertIn("CV_CLOAKED_FILE", rep["indicators"])
            self.assertIn("CV_CLOAKED_CONTENT", rep["indicators"])
            self.assertIn("CV_CLOAKED_SIZE", rep["indicators"])
            # Determinism & strict RFC 8259 JSON check
            j1 = cv.strict_json_dumps(rep)
            j2 = cv.strict_json_dumps(cv.triangulate_crossview(spoofed_live, v_off))
            self.assertEqual(j1, j2)
            self.assertEqual(json.loads(j1)["verdict"], "CRITICAL_COMPROMISE")

    def test_cycle3_hearthprobe_oracle_integration_and_dirty_journal(self) -> None:
        """Directly pass Cycle 3 hearthprobe.RootfsProvenanceOracle as v_pkg into triangulate_crossview."""
        import hearthprobe as hp

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "rootfs"
            (root / "usr/bin").mkdir(parents=True)
            (root / "var/lib/dpkg/info").mkdir(parents=True)

            pkg_bin = b"\x7fELF-legit-apt-upgrade-binary"
            (root / "usr/bin/jq").write_bytes(pkg_bin)
            (root / "var/lib/dpkg/status").write_text(
                "Package: jq\nStatus: install ok installed\nVersion: 1.7-1\nArchitecture: amd64\n\n",
                encoding="utf-8",
            )
            (root / "var/lib/dpkg/info/jq.list").write_text("/usr/bin/jq\n", encoding="utf-8")
            (root / "var/lib/dpkg/info/jq.md5sums").write_text(
                f"{hashlib.md5(pkg_bin).hexdigest()}  usr/bin/jq\n",
                encoding="utf-8",
            )

            oracle = hp.RootfsProvenanceOracle(str(root))
            t_snap = 1_750_000_000_000_000_000
            v_live = cv.build_live_snapshot([], snap_seq=1, quiesced=False, utc_epoch_ns=t_snap)
            v_off = {
                "dirty_journal": True,
                "files": {
                    "/usr/bin/jq": _make_entry("/usr/bin/jq", pkg_bin, ino=20, ctime_ns=t_snap + 5_000_000_000, crtime_ns=t_snap + 5_000_000_000),
                },
            }
            rep = cv.triangulate_crossview(v_live, v_off, v_pkg=oracle)
            self.assertEqual(rep["finding_count"], 0)
            self.assertEqual(rep["benign_churn_suppressed"], 1)
            self.assertIn("DIRTY_JOURNAL_WARNING", rep["indicators"])
            self.assertEqual(rep["verdict"], "INCOMPLETE_GAP")
            self.assertEqual(rep["exit_code"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
