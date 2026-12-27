# SPDX-License-Identifier: GPL-2.0-only
"""Empirical regression tests for audit_policy fixes (H23, H27, H28, M-Imm2, L2)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import audit_mcp
import authority_gate as ag
import self_identity
import ssh_sk_migrate

ROOT = Path(__file__).resolve().parents[2]


def _make_sk_pub(seed32: bytes, app: str = "ssh:hearthav") -> str:
    def _scalarmult(s: int, pt=ag._BASE):
        q = ag._IDENTITY
        while s > 0:
            if s & 1:
                q = ag._ed_add(q, pt)
            pt = ag._ed_double(pt)
            s >>= 1
        return q

    def _enc(pt) -> bytes:
        zinv = pow(pt[2], ag._P - 2, ag._P)
        return ((pt[1] * zinv) % ag._P | (((pt[0] * zinv) % ag._P & 1) << 255)).to_bytes(32, "little")

    h = hashlib.sha512(seed32).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    pub32 = _enc(_scalarmult(a))
    pub_blob = ag._ssh_str(ag.SK_ED25519_KEY_TYPE.encode("ascii")) + ag._ssh_str(pub32) + ag._ssh_str(app.encode("ascii"))
    return f"{ag.SK_ED25519_KEY_TYPE} {base64.b64encode(pub_blob).decode('ascii')} test@hearthav"


class TestAuditPolicyRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hav_ap_reg_")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self_identity._clear_caches()
        self.addCleanup(self_identity._clear_caches)

    def test_h23_cgroup_system_units_strictly_anchored(self) -> None:
        pdir = self.root / "proc" / "9001"
        pdir.mkdir(parents=True)

        for good in (
            "0::/system.slice/hearthav-monitor@1000.service\n",
            "0::/system.slice/hearthav-verify@alice.service\n",
            "0::/system.slice/hearthav-guard.service\n",
            "0::/system.slice/hearthav-offline.service\n",
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/hearthav-notify.service\n",
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/hearthav-bash-inspector.service\n",
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/hearthav-desktop.service\n",
        ):
            (pdir / "cgroup").write_text(good, encoding="utf-8")
            self.assertTrue(self_identity._in_verified_hearthav_cgroup(pdir), good)

        for bad in (
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/hearthav-monitor@1000.service\n",
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/hearthav-guard.service\n",
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/hearthav-offline.service\n",
            "0::/user.slice/user-1000.slice/user@1000.service/system.slice/hearthav-monitor@1000.service\n",
            "0::/system.slice/sub/hearthav-monitor@1000.service\n",
            "0::/system.slice/../user.slice/hearthav-guard.service\n",
            "0::/system.slice//hearthav-guard.service\n",
            "0::/system.slice/hearthav-notify.service\n",
        ):
            (pdir / "cgroup").write_text(bad, encoding="utf-8")
            self.assertFalse(self_identity._in_verified_hearthav_cgroup(pdir), bad)

    def test_h27_enroll_fido2_preserves_counter_and_nonces_for_same_key_and_boot(self) -> None:
        gate = ag.AuthorityGate(
            self.root / "auth",
            boot_id_provider=lambda: "boot-same",
            clock_ns_provider=lambda: 1000,
        )
        pub_a = _make_sk_pub(b"\x12" * 32)
        pub_b = _make_sk_pub(b"\x34" * 32)
        cfg = gate.enroll_fido2(pub_a, initial_counter=5)
        state = {
            "v": 1,
            "boot_id": "boot-same",
            "pubkey_sha256": cfg["pubkey_sha256"],
            "last_counter": 42,
            "consumed_nonces": {"live-nonce": 5000, "expired-nonce": 500},
        }
        ag._write_private_json(gate.state_path, state)

        # Re-enrolling same key in same boot MUST preserve max(42, 10) and unexpired nonces
        gate.enroll_fido2(pub_a, initial_counter=10)
        reloaded = ag._read_private_json(gate.state_path)
        self.assertEqual(reloaded["last_counter"], 42)
        self.assertEqual(reloaded["consumed_nonces"], {"live-nonce": 5000})

        # Enrolling a different key resets state cleanly
        gate.enroll_fido2(pub_b, initial_counter=0)
        reset_st = ag._read_private_json(gate.state_path)
        self.assertEqual(reset_st["last_counter"], 0)
        self.assertEqual(reset_st["consumed_nonces"], {})

    def test_h28_hearthav_ssh_env_audit_cli_and_mcp_touch_proof(self) -> None:
        src = (ROOT / "hearthav").read_text(encoding="utf-8")
        for var in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"):
            self.assertIn(var, src)

        # audit.cli forwards parsed --touch-proof to invoke()
        captured: dict = {}

        def fake_invoke(tool, arguments, details=False, **kw):
            captured["tool"] = tool
            captured["arguments"] = arguments
            captured.update(kw)
            return {"ok": True}

        proof = {"challenge": "ch-abc", "signature": "sig-xyz"}
        out = io.StringIO()
        with patch.object(audit, "invoke", side_effect=fake_invoke), patch("sys.stdout", out):
            rc = audit.cli([
                "mark-safe", "7",
                "--review-token", "a" * 64,
                "--touch-proof", json.dumps(proof),
            ])
        self.assertEqual(rc, 0)
        self.assertEqual(captured["touch_proof"], proof)
        self.assertEqual(captured["arguments"], {"id": 7, "review_token": "a" * 64})

        # audit.cli rejects malformed --touch-proof and read-only --touch-proof
        for bad_argv in (
            ["mark-safe", "7", "--review-token", "a" * 64, "--touch-proof", "{bad"],
            ["summary", "--touch-proof", json.dumps(proof)],
        ):
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                self.assertEqual(audit.cli(bad_argv), 2)

        # audit_mcp.Server extracts validated touch_proof and forwards prompt_signer
        mcp_seen: dict = {}

        def fake_mcp_invoke(tool, arguments, details=False, **kw):
            mcp_seen["arguments"] = arguments
            mcp_seen.update(kw)
            return {"api_version": audit.VERSION, "id": 7}

        signer = lambda _ch: "sig"
        srv = audit_mcp.Server(allow_decisions=True, prompt_signer=signer)
        with patch.object(audit_mcp, "invoke", side_effect=fake_mcp_invoke):
            srv.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
            resp = srv.handle({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "hearthav_mark_safe",
                    "arguments": {"id": 7, "review_token": "b" * 64, "touch_proof": proof},
                },
            })
        self.assertFalse(resp["result"]["isError"])
        self.assertEqual(mcp_seen["arguments"], {"id": 7, "review_token": "b" * 64})
        self.assertEqual(mcp_seen["touch_proof"], proof)
        self.assertIs(mcp_seen["prompt_signer"], signer)

        # Non-TTY interactive_prompt_signer returns None
        ch = ag.build_challenge(
            "cli", "hearthav_mark_safe", "c" * 64,
            boot_id="11111111-2222-3333-4444-555555555555", now_boot_ns=1,
        )
        with patch("sys.stdin.isatty", return_value=False):
            self.assertIsNone(ag.interactive_prompt_signer(ch))

    def test_m_imm2_stale_predicate_socket_falls_back_to_static_records(self) -> None:
        sdir = self.root / "state"
        home = self.root / "home"
        ssh_dir = home / ".ssh"
        sdir.mkdir(mode=0o700)
        ssh_dir.mkdir(parents=True, mode=0o700)
        decoy = ssh_dir / "id_ed25519_aabbcc"
        decoy.write_text("fake decoy", encoding="utf-8")
        st = decoy.lstat()

        # Write valid HMAC-signed v1 decoy-inodes.json
        key = b"\x77" * 32
        (sdir / "decoy-inodes.key").write_bytes(key)
        os.chmod(sdir / "decoy-inodes.key", 0o600)
        data = {"entries": [[st.st_dev, st.st_ino, st.st_ctime_ns]]}
        body = json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        mac = hmac.new(key, body, hashlib.sha256).hexdigest()
        (sdir / "decoy-inodes.json").write_text(json.dumps({"v": 1, "data": data, "mac": mac}), encoding="ascii")
        os.chmod(sdir / "decoy-inodes.json", 0o600)

        # Create a stale unbound AF_UNIX socket file at decoy-pred.sock (ECONNREFUSED)
        sock_path = sdir / "decoy-pred.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        srv.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        srv.close()  # Leaves stale socket file on disk with no listener!

        records = self_identity.managed_decoy_records((sdir,))
        with patch.object(self_identity, "_user_home_dir", return_value=home):
            self.assertTrue(self_identity.is_managed_decoy_stat(st, records, path=decoy))

    def test_l2_copy_fsync_preserving_mode_handles_short_reads_and_writes(self) -> None:
        src = self.root / "src_key"
        dst = self.root / "dst_key"
        payload = b"0123456789abcdefghijklmnopqrstuvwxyz" * 5
        src.write_bytes(payload)
        os.chmod(src, 0o600)

        real_read = os.read
        real_write = os.write

        def short_read(fd: int, n: int) -> bytes:
            return real_read(fd, min(n, 7))

        def short_write(fd: int, buf) -> int:
            return real_write(fd, bytes(buf[:5]))

        with patch.object(ssh_sk_migrate.os, "read", side_effect=short_read), \
             patch.object(ssh_sk_migrate.os, "write", side_effect=short_write):
            mode = ssh_sk_migrate._copy_fsync_preserving_mode(src, dst)
        self.assertEqual(mode, 0o600)
        self.assertEqual(dst.read_bytes(), payload)


if __name__ == "__main__":
    unittest.main()
