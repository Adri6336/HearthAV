# SPDX-License-Identifier: GPL-2.0-only
"""Verification suite for decoy-safe `~/.ssh -> ed25519-sk` migration and `hearthav authority` CLI."""
from __future__ import annotations

import builtins
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import authority_gate as ag
import deception
import deception_decoys as dd
import self_identity
import ssh_sk_migrate as mig
from test_authority_gate import make_sk_keypair_and_sig


class SshSkMigrationDecoySafetyTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="ssh-sk-mig-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.home = self.base / "home"
        self.ssh_dir = self.home / ".ssh"
        self.state = self.base / "state"
        (self.home / "Documents").mkdir(parents=True, mode=0o700)
        self.ssh_dir.mkdir(parents=True, mode=0o700)
        self.state.mkdir(parents=True, mode=0o700)
        self_identity._clear_caches()
        self.addCleanup(self_identity._clear_caches)

    def test_scan_and_archive_never_open_managed_ssh_decoys_or_trigger_deception_major(self):
        # 1. Provision real DeceptionManager decoys (including SSH decoy + live decoy-pred.sock!).
        emitted = []
        mgr = deception.DeceptionManager(
            lambda lvl, subj, msg, **kw: emitted.append((lvl, subj, msg, kw.get("rule_id"))),
            home=self.home,
            state_dir=self.state,
            active_sockets=False,
        )
        self.addCleanup(mgr.close)

        # Also create an extra real legacy key + an extra renamed decoy registered by inode in v1 index.
        legacy_key = self.ssh_dir / "id_ed25519"
        legacy_pub = self.ssh_dir / "id_ed25519.pub"
        legacy_key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nlegacy\n-----END OPENSSH PRIVATE KEY-----\n", encoding="ascii")
        legacy_pub.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestLegacy user@host\n", encoding="ascii")
        os.chmod(legacy_key, 0o600)
        os.chmod(legacy_pub, 0o644)

        ssh_decoys = [
            Path(item["path"])
            for item in mgr.manifest["decoys"]
            if Path(item["path"]).parent == self.ssh_dir
        ]
        self.assertGreaterEqual(len(ssh_decoys), 1, "expected provisioned SSH decoy")
        decoy_paths = {str(p) for p in ssh_decoys}

        opened_paths: list[str] = []
        real_os_open = os.open
        real_open = builtins.open

        def spy_os_open(path, *args, **kwargs):
            opened_paths.append(str(path))
            return real_os_open(path, *args, **kwargs)

        def spy_open(path, *args, **kwargs):
            opened_paths.append(str(path))
            return real_open(path, *args, **kwargs)

        with patch.object(self_identity, "_user_home_dir", return_value=self.home), \
                patch.object(os, "open", side_effect=spy_os_open), \
                patch.object(builtins, "open", side_effect=spy_open):
            inv = mig.scan_ssh_keys(self.ssh_dir, state_dirs=(self.state,))

        # ZERO managed SSH decoys may EVER be opened!
        for dp in decoy_paths:
            self.assertNotIn(dp, opened_paths, f"DECOY WAS OPENED: {dp}")
        self.assertGreaterEqual(inv["skipped_decoys"], len(ssh_decoys))
        self.assertEqual([k["name"] for k in inv["legacy_keys"]], ["id_ed25519"])
        for k in inv["legacy_keys"] + inv["sk_keys"]:
            self.assertNotIn(str(self.ssh_dir / k["name"]), decoy_paths)

        # Archiving a decoy name explicitly MUST fail closed without opening it!
        decoy_name = ssh_decoys[0].name
        with patch.object(self_identity, "_user_home_dir", return_value=self.home):
            with self.assertRaises(ValueError):
                mig.archive_legacy_keys(self.ssh_dir, [decoy_name], state_dirs=(self.state,), confirm=True)

        # Poll live DeceptionManager: ZERO deception.major alerts!
        mgr.poll()
        self.assertNotIn("deception.major", [r for _, _, _, r in emitted])

    def test_decoy_stat_filter_blocks_even_nonstandard_decoy_name(self):
        # Register a decoy with a non-matching filename via HMAC-signed decoy-inodes.json (v1).
        custom_decoy = self.ssh_dir / "id_custom_trap"
        custom_decoy.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\ntrap\n-----END OPENSSH PRIVATE KEY-----\n", encoding="ascii")
        os.chmod(custom_decoy, 0o600)
        st = custom_decoy.lstat()

        key = b"\x33" * 32
        (self.state / "decoy-inodes.key").write_bytes(key)
        os.chmod(self.state / "decoy-inodes.key", 0o600)
        data = {"entries": [[st.st_dev, st.st_ino, st.st_ctime_ns]]}
        body = json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        env = {"v": 1, "data": data, "mac": hmac.new(key, body, hashlib.sha256).hexdigest()}
        (self.state / "decoy-inodes.json").write_text(json.dumps(env), encoding="ascii")
        os.chmod(self.state / "decoy-inodes.json", 0o600)

        opened: list[str] = []
        real_os_open = os.open
        with patch.object(self_identity, "_user_home_dir", return_value=self.home), \
                patch.object(os, "open", side_effect=lambda p, *a, **k: (opened.append(str(p)), real_os_open(p, *a, **k))[1]):
            inv = mig.scan_ssh_keys(self.ssh_dir, state_dirs=(self.state,))

        self.assertNotIn(str(custom_decoy), opened)
        self.assertEqual(inv["legacy_keys"], [])
        self.assertEqual(inv["skipped_decoys"], 1)

    def test_preflight_checks_openssh_version_sk_support_helper_and_hid(self):
        fake_sys = self.base / "hidraw"
        (fake_sys / "hidraw0" / "device").mkdir(parents=True)
        (fake_sys / "hidraw0" / "device" / "report_descriptor").write_bytes(b"\x06\xd0\xf1\x09\x01")
        (fake_sys / "hidraw0" / "device" / "uevent").write_text("HID_NAME=SoloKey FIDO2\n", encoding="utf-8")

        def fake_runner(cmd, **kw):
            if "-V" in cmd:
                return SimpleNamespace(returncode=0, stdout="", stderr="OpenSSH_9.6p1 Ubuntu-3, OpenSSL 3.0.13\n")
            if "-Q" in cmd:
                return SimpleNamespace(returncode=0, stdout="ssh-ed25519\nsk-ssh-ed25519@openssh.com\n", stderr="")
            return SimpleNamespace(returncode=1, stdout="", stderr="")

        with patch.object(mig, "_is_verified_root_exe", return_value=True):
            pf = mig.preflight(
                self.ssh_dir,
                runner=fake_runner,
                sysfs_hidraw=fake_sys,
                state_dirs=(self.state,),
                sk_helper_candidates=(Path("/usr/lib/openssh/ssh-sk-helper"),),
            )
        self.assertTrue(pf["ready"])
        self.assertEqual(pf["openssh_version"], "9.6")
        self.assertTrue(pf["sk_ed25519_supported"])
        self.assertEqual(len(pf["fido2_devices"]), 1)

        # Older OpenSSH 7.9 fails preflight cleanly.
        pf_old = mig.preflight(
            self.ssh_dir,
            runner=lambda cmd, **kw: SimpleNamespace(returncode=0, stdout="", stderr="OpenSSH_7.9p1\n"),
            sysfs_hidraw=fake_sys,
            state_dirs=(self.state,),
        )
        self.assertFalse(pf_old["ready"])
        self.assertFalse(pf_old["openssh_version_ok"])

    def test_generate_sk_key_ctap1_fallback_roundtrip_and_never_overwrites(self):
        seed = b"\x55" * 32
        calls: list[list[str]] = []

        def fake_keygen(cmd, **kw):
            calls.append(list(cmd))
            if "-Y" in cmd and "sign" in cmd:
                msg_path = Path(cmd[-1])
                msg = msg_path.read_bytes()
                _, pem = make_sk_keypair_and_sig(seed, msg, app="ssh:", flags=ag.FIDO_FLAG_UP | ag.FIDO_FLAG_UV, counter=1)
                Path(f"{msg_path}.sig").write_text(pem, encoding="ascii")
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if "resident" in cmd:
                return SimpleNamespace(returncode=1, stdout="", stderr="Key enrollment failed: resident key not supported (CTAP1)\n")
            f_idx = cmd.index("-f")
            dest = Path(cmd[f_idx + 1])
            pub_line, _ = make_sk_keypair_and_sig(seed, b"dummy", app="ssh:", counter=1)
            dest.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nsk-handle\n-----END OPENSSH PRIVATE KEY-----\n", encoding="ascii")
            Path(f"{dest}.pub").write_text(pub_line + "\n", encoding="ascii")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        res = mig.generate_sk_key(self.ssh_dir, runner=fake_keygen)
        self.assertTrue(res["ok"])
        self.assertTrue(res["ctap1_fallback"])
        self.assertFalse(res["resident"])
        self.assertTrue(res["roundtrip"]["verified"])
        self.assertTrue(res["roundtrip"]["user_presence"])
        self.assertEqual(len(calls), 3)  # resident attempt -> CTAP1 fallback -> -Y sign roundtrip

        # Never overwrites existing key!
        with self.assertRaises(FileExistsError):
            mig.generate_sk_key(self.ssh_dir, runner=fake_keygen)

        # Reject -O application= option injection before invoking ssh-keygen (RC-15b)!
        invoked_bad: list[list[str]] = []
        for bad_app in (
            "ssh:hearth,no-touch-required",
            "ssh:bad space",
            "notssh:foo",
            "ssh:",
            "ssh:a/b",
        ):
            res_bad = mig.generate_sk_key(
                self.ssh_dir,
                key_name="id_ed25519_sk_bad",
                application=bad_app,
                runner=lambda cmd, **kw: (invoked_bad.append(cmd), SimpleNamespace(returncode=0, stdout="", stderr=""))[1],
                verify_roundtrip=False,
            )
            self.assertFalse(res_bad["ok"], bad_app)
            self.assertEqual(res_bad["error"], "invalid_application")
        self.assertEqual(invoked_bad, [])

        # Symlink target created by compromised helper is rejected by O_NOFOLLOW fchmod!
        target_outside = self.base / "victim.txt"
        target_outside.write_text("do-not-chmod", encoding="ascii")
        os.chmod(target_outside, 0o644)

        def symlink_keygen(cmd, **kw):
            dest = Path(cmd[cmd.index("-f") + 1])
            dest.symlink_to(target_outside)
            Path(f"{dest}.pub").write_text("dummy\n", encoding="ascii")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with self.assertRaises((OSError, RuntimeError)):
            mig.generate_sk_key(
                self.ssh_dir,
                key_name="id_ed25519_sk_sym",
                application="ssh:hearthav.valid-1",
                runner=symlink_keygen,
                verify_roundtrip=False,
            )
        self.assertEqual(stat.S_IMODE(target_outside.lstat().st_mode), 0o644)

    def test_archive_legacy_keys_requires_confirm_preserves_perms_and_never_auto_deletes(self):
        legacy = self.ssh_dir / "id_rsa"
        legacy_pub = self.ssh_dir / "id_rsa.pub"
        legacy.write_text("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n", encoding="ascii")
        legacy_pub.write_text("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQTest user@host\n", encoding="ascii")
        os.chmod(legacy, 0o600)
        os.chmod(legacy_pub, 0o644)

        with self.assertRaises(ValueError):
            mig.archive_legacy_keys(self.ssh_dir, ["id_rsa"], state_dirs=(self.state,), confirm=False)

        out = mig.archive_legacy_keys(
            self.ssh_dir, ["id_rsa"], state_dirs=(self.state,), confirm=True, move=False, now_ts=1700000000
        )
        self.assertTrue(out["ok"])
        bdir = Path(out["backup_dir"])
        self.assertEqual(bdir.name, "legacy-backup-1700000000")
        self.assertEqual(stat.S_IMODE(bdir.lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((bdir / "id_rsa").lstat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((bdir / "id_rsa.pub").lstat().st_mode), 0o644)
        # Originals remain intact when move=False (never auto-deletes legacy keys!).
        self.assertTrue(legacy.is_file())
        self.assertTrue(legacy_pub.is_file())

        # move=True uses dir_fd (dev, ino)-verified unlink and removes original safely!
        out_move = mig.archive_legacy_keys(
            self.ssh_dir, ["id_rsa"], state_dirs=(self.state,), confirm=True, move=True, now_ts=1700000001
        )
        self.assertTrue(out_move["ok"])
        self.assertTrue(out_move["moved"])
        self.assertFalse(legacy.exists())
        self.assertFalse(legacy_pub.exists())
        self.assertTrue((Path(out_move["backup_dir"]) / "id_rsa").is_file())

    def test_cli_registration_and_authority_subcommands(self):
        self.assertIn("authority", self_identity._HEARTHAV_CLI_SUBCOMMANDS)
        seed = b"\x66" * 32
        pub_line, _ = make_sk_keypair_and_sig(seed, b"x", counter=1)
        pub_file = self.base / "key.pub"
        pub_file.write_text(pub_line + "\n", encoding="ascii")

        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = mig.cli(
                ["enroll", str(pub_file), "--state-dir", str(self.state), "--json"],
                authority_verifier=lambda _a, _d, _p: ag.GateResult(True, "fido2", "authorized", "cli", _a),
            )
        self.assertEqual(rc, 0)
        enrolled = json.loads(buf.getvalue())
        self.assertTrue(enrolled["enrolled"])

        # Re-enrolling without authorization fails closed!
        buf_deny = io.StringIO()
        with patch("sys.stdout", buf_deny), patch.object(ag, "interactive_prompt_signer", return_value=None):
            rc_deny = mig.cli(["enroll", str(pub_file), "--state-dir", str(self.state), "--json"])
        self.assertEqual(rc_deny, 2)
        self.assertEqual(json.loads(buf_deny.getvalue())["error"], "authorization_required")

        buf2 = io.StringIO()
        with patch("sys.stdout", buf2):
            rc2 = mig.cli(["status", "--state-dir", str(self.state), "--ssh-dir", str(self.ssh_dir), "--json"])
        self.assertEqual(rc2, 0)
        status = json.loads(buf2.getvalue())
        self.assertEqual(status["authority"]["mode"], "fido2")
        self.assertEqual(status["authority"]["pubkey_sha256"], enrolled["pubkey_sha256"])


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
