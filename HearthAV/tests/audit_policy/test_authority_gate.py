# SPDX-License-Identifier: GPL-2.0-only
"""Comprehensive verification suite for Workstream 2C: Physical-Touch Authority Gates."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import audit_mcp
import authority_gate as ag
import events
import hearth_immune as hi
import hearth_immune_ipc as hi_ipc
import scanner

ROOT = Path(__file__).resolve().parents[2]


def _ed_scalarmult(s: int, pt=ag._BASE):
    q = ag._IDENTITY
    while s > 0:
        if s & 1:
            q = ag._ed_add(q, pt)
        pt = ag._ed_double(pt)
        s >>= 1
    return q


def _ed_encode(pt) -> bytes:
    zinv = pow(pt[2], ag._P - 2, ag._P)
    x = (pt[0] * zinv) % ag._P
    y = (pt[1] * zinv) % ag._P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_sign(seed32: bytes, msg: bytes) -> tuple[bytes, bytes]:
    h = hashlib.sha512(seed32).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    pub = _ed_encode(_ed_scalarmult(a))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % ag._L
    r_bytes = _ed_encode(_ed_scalarmult(r))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + msg).digest(), "little") % ag._L
    s_val = (r + k * a) % ag._L
    return pub, r_bytes + s_val.to_bytes(32, "little")


def make_sk_keypair_and_sig(
    seed32: bytes,
    challenge: ag.AuthorityChallenge | bytes,
    *,
    app: str = "ssh:hearthav",
    namespace: str = ag.SSHSIG_NAMESPACE,
    flags: int = ag.FIDO_FLAG_UP | ag.FIDO_FLAG_UV,
    counter: int = 1,
) -> tuple[str, str]:
    msg = challenge.wire_bytes if isinstance(challenge, ag.AuthorityChallenge) else bytes(challenge)
    signed_data = ag.build_sshsig_signed_data(msg, namespace)
    auth_msg = ag.build_sk_auth_message(app, flags, counter, signed_data)
    pub32, raw_sig = _ed_sign(seed32, auth_msg)

    pub_blob = ag._ssh_str(ag.SK_ED25519_KEY_TYPE.encode("ascii")) + ag._ssh_str(pub32) + ag._ssh_str(app.encode("ascii"))
    sig_blob = (
        ag._ssh_str(ag.SK_ED25519_KEY_TYPE.encode("ascii"))
        + ag._ssh_str(raw_sig)
        + bytes([flags & 0xFF])
        + struct.pack(">I", counter & 0xFFFFFFFF)
    )
    sshsig_bin = (
        b"SSHSIG"
        + struct.pack(">I", 1)
        + ag._ssh_str(pub_blob)
        + ag._ssh_str(namespace.encode("ascii"))
        + ag._ssh_str(b"")
        + ag._ssh_str(b"sha512")
        + ag._ssh_str(sig_blob)
    )
    b64 = base64.b64encode(sshsig_bin).decode("ascii")
    lines = [b64[i : i + 70] for i in range(0, len(b64), 70)]
    pem = "-----BEGIN SSH SIGNATURE-----\n" + "\n".join(lines) + "\n-----END SSH SIGNATURE-----\n"
    pub_line = f"{ag.SK_ED25519_KEY_TYPE} {base64.b64encode(pub_blob).decode('ascii')} test@hearthav"
    return pub_line, pem


class AuthorityGateCryptoAndStateTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="auth-gate-")
        self.addCleanup(self._tmp.cleanup)
        self.state = Path(self._tmp.name) / "state"
        self.state.mkdir(mode=0o700)
        self.seed = b"\x41" * 32
        self.boot_id = "11111111-2222-3333-4444-555555555555"
        self.now_ns = 100 * 1_000_000_000
        self.gate = ag.AuthorityGate(
            self.state,
            boot_id_provider=lambda: self.boot_id,
            clock_ns_provider=lambda: self.now_ns,
        )

    def test_sk_sshsig_roundtrip_matches_live_openssh_and_enforces_up_uv_counter_nonce(self):
        digest = ag.target_digest("mcp", "hearthav_mark_safe", 1)
        ch = self.gate.create_challenge("mcp", "hearthav_mark_safe", digest, ttl_seconds=60)
        pub_line, sig_pem = make_sk_keypair_and_sig(
            self.seed, ch, flags=ag.FIDO_FLAG_UP | ag.FIDO_FLAG_UV, counter=10
        )
        self.gate.enroll_fido2(pub_line, verify_required=True)

        # Cross-verify wire format against real /usr/bin/ssh-keygen -Y verify when available.
        ssh_keygen = shutil.which("ssh-keygen")
        if ssh_keygen:
            td = Path(self._tmp.name) / "ssh-verify"
            td.mkdir()
            (td / "allowed").write_text(f"hearth@local {pub_line}\n", encoding="ascii")
            (td / "sig").write_text(sig_pem, encoding="ascii")
            proc = subprocess.run(
                [ssh_keygen, "-Y", "verify", "-f", str(td / "allowed"), "-I", "hearth@local",
                 "-n", ag.SSHSIG_NAMESPACE, "-s", str(td / "sig")],
                input=ch.wire_bytes,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))

        # Valid assertion passes and advances counter to 10.
        res = self.gate.verify_fido2_proof(
            ch, sig_pem, expected_domain="mcp", expected_action="hearthav_mark_safe", expected_target_digest=digest
        )
        self.assertTrue(res.ok, res)
        self.assertEqual(res.method, "fido2")
        self.assertEqual(res.counter, 10)

        # Exact replay rejected (both counter and nonce).
        replay = self.gate.verify_fido2_proof(
            ch, sig_pem, expected_domain="mcp", expected_action="hearthav_mark_safe", expected_target_digest=digest
        )
        self.assertFalse(replay.ok)
        self.assertEqual(replay.reason, "counter_rollback_or_replay")

        # Counter rollback (counter=9 < 10) with fresh nonce rejected!
        ch2 = self.gate.create_challenge("mcp", "hearthav_mark_safe", digest, ttl_seconds=60)
        _, rollback_sig = make_sk_keypair_and_sig(self.seed, ch2, counter=9)
        rb = self.gate.verify_fido2_proof(
            ch2, rollback_sig, expected_domain="mcp", expected_action="hearthav_mark_safe", expected_target_digest=digest
        )
        self.assertFalse(rb.ok)
        self.assertEqual(rb.reason, "counter_rollback_or_replay")

        # Missing UP (physical touch!) rejected even with higher counter.
        ch3 = self.gate.create_challenge("mcp", "hearthav_mark_safe", digest, ttl_seconds=60)
        _, no_up = make_sk_keypair_and_sig(self.seed, ch3, flags=ag.FIDO_FLAG_UV, counter=11)
        res_no_up = self.gate.verify_fido2_proof(
            ch3, no_up, expected_domain="mcp", expected_action="hearthav_mark_safe", expected_target_digest=digest
        )
        self.assertFalse(res_no_up.ok)
        self.assertEqual(res_no_up.reason, "user_presence_missing")

        # Missing UV rejected when enrolled verify_required=True.
        _, no_uv = make_sk_keypair_and_sig(self.seed, ch3, flags=ag.FIDO_FLAG_UP, counter=12)
        res_no_uv = self.gate.verify_fido2_proof(
            ch3, no_uv, expected_domain="mcp", expected_action="hearthav_mark_safe", expected_target_digest=digest
        )
        self.assertFalse(res_no_uv.ok)
        self.assertEqual(res_no_uv.reason, "user_verification_missing")

        # Higher counter + fresh nonce + UP|UV succeeds!
        _, sig_ok2 = make_sk_keypair_and_sig(self.seed, ch3, flags=ag.FIDO_FLAG_UP | ag.FIDO_FLAG_UV, counter=13)
        res_ok2 = self.gate.verify_fido2_proof(
            ch3, sig_ok2, expected_domain="mcp", expected_action="hearthav_mark_safe", expected_target_digest=digest
        )
        self.assertTrue(res_ok2.ok)
        self.assertEqual(res_ok2.counter, 13)

        # Same nonce replayed even with higher counter (14) rejected!
        _, same_nonce_sig = make_sk_keypair_and_sig(self.seed, ch3, flags=ag.FIDO_FLAG_UP | ag.FIDO_FLAG_UV, counter=14)
        res_dup_nonce = self.gate.verify_fido2_proof(
            ch3, same_nonce_sig, expected_domain="mcp", expected_action="hearthav_mark_safe", expected_target_digest=digest
        )
        self.assertFalse(res_dup_nonce.ok)
        self.assertEqual(res_dup_nonce.reason, "nonce_replayed")

    def test_no_polkit_downgrade_once_fido2_enrolled_or_config_tampered(self):
        ch = self.gate.create_challenge("mcp", "hearthav_mark_safe", "a" * 64)
        pub_line, _ = make_sk_keypair_and_sig(self.seed, ch, counter=1)
        self.gate.enroll_fido2(pub_line, verify_required=True)

        pk_called = []
        gate_with_pk = ag.AuthorityGate(
            self.state,
            pkcheck_runner=lambda *a, **kw: (pk_called.append(a), SimpleNamespace(returncode=0))[1],
            env={"WAYLAND_DISPLAY": "wayland-0"},
            boot_id_provider=lambda: self.boot_id,
            clock_ns_provider=lambda: self.now_ns,
        )
        # Missing proof MUST fail closed without ever calling Polkit!
        res = gate_with_pk.authorize("mcp", "hearthav_mark_safe", "a" * 64)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, "physical_touch_required")
        self.assertEqual(pk_called, [])

        # Tampered authority.json MUST fail closed without downgrading to Polkit!
        self.gate.config_path.write_text("{corrupt", encoding="ascii")
        res_corrupt = gate_with_pk.authorize("mcp", "hearthav_mark_safe", "a" * 64)
        self.assertFalse(res_corrupt.ok)
        self.assertEqual(res_corrupt.reason, "authority_config_corrupt")
        self.assertEqual(pk_called, [])

    def test_w2b_deleted_or_renamed_authority_json_fails_closed_no_polkit_downgrade(self):
        # Non-enrolled state continues to use Polkit fallback cleanly.
        pk_called = []
        gate_pk = ag.AuthorityGate(
            self.state,
            pkcheck_runner=lambda *a, **kw: (pk_called.append(a), SimpleNamespace(returncode=0))[1],
            env={"WAYLAND_DISPLAY": "wayland-0"},
            boot_id_provider=lambda: self.boot_id,
            clock_ns_provider=lambda: self.now_ns,
        )
        self.assertFalse(gate_pk.has_enrolled_file())
        st_pre = gate_pk.status(probe_hardware=False)
        self.assertEqual(st_pre["mode"], "polkit_fallback")
        self.assertEqual(st_pre["status"], "polkit_fallback")
        self.assertTrue(gate_pk.authorize("mcp", "hearthav_mark_safe", "a" * 64).ok)
        self.assertEqual(len(pk_called), 1)
        pk_called.clear()

        # Enroll FIDO2 and verify sentinel + state are written with 0600 mode.
        digest = ag.target_digest("mcp", "hearthav_mark_safe", 7)
        ch = self.gate.create_challenge("mcp", "hearthav_mark_safe", digest)
        pub_line, sig_pem = make_sk_keypair_and_sig(self.seed, ch, counter=2)
        self.gate.enroll_fido2(pub_line, verify_required=True)
        self.assertTrue(self.gate.sentinel_path.is_file())
        self.assertEqual(stat.S_IMODE(self.gate.sentinel_path.lstat().st_mode), 0o600)

        # Case 1: rename authority.json away (leaving sentinel + state).
        backup = self.state / "authority.json.bak"
        self.gate.config_path.rename(backup)
        for label in ("renamed_both_markers", "deleted_sentinel_only_state", "deleted_state_only_sentinel", "symlink_sentinel"):
            if label == "deleted_sentinel_only_state":
                self.gate.sentinel_path.unlink()
            elif label == "deleted_state_only_sentinel":
                backup.replace(self.gate.config_path)
                self.gate.enroll_fido2(pub_line, verify_required=True)
                self.gate.config_path.unlink()
                self.gate.state_path.unlink()
            elif label == "symlink_sentinel":
                self.gate.sentinel_path.unlink()
                self.gate.sentinel_path.symlink_to(self.state / "missing-target")
            with self.subTest(case=label):
                self.assertTrue(gate_pk.has_enrolled_file())
                st = gate_pk.status(probe_hardware=False)
                self.assertFalse(st["enrolled"])
                self.assertEqual(st["mode"], "fail_closed")
                self.assertEqual(st["status"], "missing_after_enrollment")
                self.assertEqual(st["config_error"], "missing_after_enrollment")
                res = gate_pk.authorize("mcp", "hearthav_mark_safe", digest, allow_polkit_fallback=True)
                self.assertFalse(res.ok)
                self.assertEqual(res.reason, "missing_after_enrollment")
                v_res = gate_pk.verify_fido2_proof(
                    ch, sig_pem, expected_domain="mcp",
                    expected_action="hearthav_mark_safe", expected_target_digest=digest,
                )
                self.assertFalse(v_res.ok)
                self.assertEqual(v_res.reason, "missing_after_enrollment")
                self.assertEqual(pk_called, [])

    def test_state_unlink_fails_closed_and_root_anchor_pins_key(self):
        digest = ag.target_digest("mcp", "hearthav_mark_safe", 99)
        ch = self.gate.create_challenge("mcp", "hearthav_mark_safe", digest)
        pub_line, sig_pem = make_sk_keypair_and_sig(self.seed, ch, counter=5)
        self.gate.enroll_fido2(pub_line, verify_required=True)

        # First proof consumes counter 5 and stores pubkey_sha256 in state.
        r1 = self.gate.authorize("mcp", "hearthav_mark_safe", digest, proof={"challenge": ch.text, "signature": sig_pem})
        self.assertTrue(r1.ok)
        st_doc = json.loads(self.gate.state_path.read_text(encoding="ascii"))
        self.assertEqual(st_doc["last_counter"], 5)
        self.assertIn("pubkey_sha256", st_doc)

        # Unlinking authority-state.json MUST fail closed (never reset counter to 0!).
        self.gate.state_path.unlink()
        r_unlink = self.gate.authorize("mcp", "hearthav_mark_safe", digest, proof={"challenge": ch.text, "signature": sig_pem})
        self.assertFalse(r_unlink.ok)
        self.assertEqual(r_unlink.reason, "authority_state_missing")

        # State with mismatched pubkey_sha256 MUST fail closed!
        st_doc["pubkey_sha256"] = "0" * 64
        st_doc["last_counter"] = 0
        self.gate.state_path.write_text(json.dumps(st_doc), encoding="ascii")
        os.chmod(self.gate.state_path, 0o600)
        ch2 = self.gate.create_challenge("mcp", "hearthav_mark_safe", digest)
        _, sig2 = make_sk_keypair_and_sig(self.seed, ch2, counter=6)
        r_mismatch = self.gate.authorize("mcp", "hearthav_mark_safe", digest, proof={"challenge": ch2.text, "signature": sig2})
        self.assertFalse(r_mismatch.ok)
        self.assertEqual(r_mismatch.reason, "authority_state_key_mismatch")

        # Root-owned /etc/hearthd/authority.pub pins enrolled key and rejects same-UID override!
        anchor = Path(self._tmp.name) / "authority.pub"
        anchor.write_text(pub_line + "\n", encoding="ascii")
        os.chmod(anchor, 0o644)
        real_fstat = os.fstat

        def fake_root_fstat(fd):
            st = real_fstat(fd)
            return SimpleNamespace(
                st_mode=st.st_mode, st_nlink=st.st_nlink, st_uid=0, st_size=st.st_size
            )

        anchored_gate = ag.AuthorityGate(
            self.state,
            boot_id_provider=lambda: self.boot_id,
            clock_ns_provider=lambda: self.now_ns,
            system_anchor_path=anchor,
        )
        other_pub, _ = make_sk_keypair_and_sig(b"\x99" * 32, ch2, counter=1)
        with patch.object(os, "fstat", side_effect=fake_root_fstat):
            self.assertTrue(anchored_gate.has_system_anchor())
            loaded = anchored_gate.load_enrolled_key()
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.openssh_line, ag.parse_sk_pubkey(pub_line).openssh_line)
            with self.assertRaises(PermissionError):
                anchored_gate.enroll_fido2(other_pub)

        # Without root anchor, overwriting authority.json or authority.enrolled without allow_rotate fails closed,
        # and load_enrolled_key() cross-checks authority.enrolled pubkey_sha256.
        plain_gate = ag.AuthorityGate(
            self.state,
            boot_id_provider=lambda: self.boot_id,
            clock_ns_provider=lambda: self.now_ns,
            system_anchor_path=None,
        )
        with self.assertRaises(PermissionError):
            plain_gate.enroll_fido2(other_pub)
        sentinel_doc = json.loads(plain_gate.sentinel_path.read_text(encoding="ascii"))
        sentinel_doc["pubkey_sha256"] = "f" * 64
        ag._write_private_json(plain_gate.sentinel_path, sentinel_doc)
        with self.assertRaisesRegex(ValueError, "sentinel"):
            plain_gate.load_enrolled_key()

    def test_polkit_fallback_policy_xml_and_3tuple_console_checks(self):
        policy_path = ROOT / "system" / "org.hearthav.authority.policy"
        self.assertTrue(policy_path.is_file())
        tree = ET.parse(policy_path)
        expected = {
            "org.hearthav.authority.decision": "auth_self",
            "org.hearthav.authority.immune": "auth_self",
            "org.hearthav.authority.unlock": "auth_admin",
        }
        for action_id, active_req in expected.items():
            el = tree.find(f".//action[@id='{action_id}']")
            self.assertIsNotNone(el, action_id)
            self.assertEqual(el.findtext("defaults/allow_any"), "no")
            self.assertEqual(el.findtext("defaults/allow_inactive"), "no")
            self.assertEqual(el.findtext("defaults/allow_active"), active_req)

        # Remote SSH session denied before invoking pkcheck.
        invoked = []
        r_ssh = ag.verify_polkit_local_console(
            "org.hearthav.authority.decision",
            env={"DISPLAY": ":0", "SSH_CONNECTION": "1.2.3.4 22 5.6.7.8 54321"},
            runner=lambda *a, **kw: (invoked.append(a), SimpleNamespace(returncode=0))[1],
        )
        self.assertFalse(r_ssh.ok)
        self.assertEqual(r_ssh.reason, "remote_session_denied")
        self.assertEqual(invoked, [])

        # Headless non-console session denied.
        r_headless = ag.verify_polkit_local_console(
            "org.hearthav.authority.decision",
            env={},
            runner=lambda *a, **kw: (invoked.append(a), SimpleNamespace(returncode=0))[1],
        )
        self.assertFalse(r_headless.ok)
        self.assertEqual(invoked, [])

        # Local interactive session passes exact 3-tuple pid,start_ticks,uid to pkcheck.
        r_ok = ag.verify_polkit_local_console(
            "org.hearthav.authority.decision",
            env={"WAYLAND_DISPLAY": "wayland-0"},
            runner=lambda cmd, **kw: (invoked.append(cmd), SimpleNamespace(returncode=0))[1],
        )
        self.assertTrue(r_ok.ok)
        self.assertEqual(len(invoked), 1)
        cmd = invoked[0]
        self.assertIn("--action-id", cmd)
        self.assertIn("org.hearthav.authority.decision", cmd)
        proc_idx = cmd.index("--process")
        parts = cmd[proc_idx + 1].split(",")
        self.assertEqual(len(parts), 3)
        self.assertEqual(int(parts[0]), os.getpid())
        self.assertEqual(int(parts[2]), os.getuid())

    def test_on_demand_hid_fido2_probe(self):
        fake_sys = Path(self._tmp.name) / "hidraw"
        (fake_sys / "hidraw0" / "device").mkdir(parents=True)
        (fake_sys / "hidraw0" / "device" / "report_descriptor").write_bytes(b"\x05\x01\x09\x06\xa1\x01")
        (fake_sys / "hidraw1" / "device").mkdir(parents=True)
        (fake_sys / "hidraw1" / "device" / "report_descriptor").write_bytes(b"\x06\xd0\xf1\x09\x01\xa1\x01")
        (fake_sys / "hidraw1" / "device" / "uevent").write_text("HID_NAME=Yubico YubiKey FIDO\n", encoding="utf-8")
        found = ag.detect_fido2_devices(fake_sys)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["hidraw"], "hidraw1")
        self.assertEqual(found[0]["product"], "Yubico YubiKey FIDO")
        self.assertTrue(found[0]["fido_usage_page"])


class McpIndirectPromptInjectionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="mcp-auth-")
        self.addCleanup(self._tmp.cleanup)
        self.home = Path(self._tmp.name) / "home"
        self.state = self.home / ".local" / "state" / "hearthav"
        self.home.mkdir(mode=0o700)
        self.state.mkdir(parents=True, mode=0o700)
        self.sample = self.home / "script.sh"
        self.sample.write_text("#!/bin/sh\necho benign\n", encoding="utf-8")
        self.p1 = patch.object(scanner, "HOME", self.home)
        self.p2 = patch.object(scanner, "STATE", self.state)
        self.p3 = patch.object(events, "STATE", self.state)
        self.p4 = patch.object(audit, "HOME", self.home)
        self.p5 = patch.object(audit, "STATE", self.state)
        for p in (self.p1, self.p2, self.p3, self.p4, self.p5):
            p.start()
            self.addCleanup(p.stop)
        self.log = events.Log()
        self.addCleanup(self.log.close)
        self.log.emit("review", self.sample, "Heuristic review", rule_id="fw.feed")

    def test_mcp_serve_blocks_automated_indirect_prompt_injection_and_allows_human_touch(self):
        # 1. Automated attacker over MCP stdio (audit_mcp.serve defaults to require_physical_touch=True):
        #    reads review_token from hearthav_get_event and attempts hearthav_mark_safe without human touch.
        init_req = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}
        get_req = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "hearthav_get_event", "arguments": {"id": 1}}}
        stream_in = io.BytesIO((json.dumps(init_req) + "\n" + json.dumps(get_req) + "\n").encode("utf-8"))
        out1 = io.StringIO()
        with patch.dict(os.environ, {}, clear=True):
            rc = audit_mcp.serve(False, stream=stream_in, output=out1, allow_decisions=True)
        self.assertEqual(rc, 0)
        replies1 = [json.loads(line) for line in out1.getvalue().splitlines()]
        token = replies1[1]["result"]["structuredContent"]["decision"]["review_token"]
        self.assertEqual(len(token), 64)

        # Verify schema NEVER exposes approval_token (preserving test_audit.py:422!).
        srv = audit_mcp.Server(allow_decisions=True, require_physical_touch=True)
        self.assertNotIn("approval_token", srv.tools["hearthav_mark_safe"]["inputSchema"]["properties"])

        # Automated indirect prompt injection calling hearthav_mark_safe via serve() fails closed!
        mark_req = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "hearthav_mark_safe", "arguments": {"id": 1, "review_token": token}},
        }
        stream_attack = io.BytesIO((json.dumps(init_req) + "\n" + json.dumps(mark_req) + "\n").encode("utf-8"))
        out2 = io.StringIO()
        with patch.dict(os.environ, {}, clear=True):
            audit_mcp.serve(False, stream=stream_attack, output=out2, allow_decisions=True)
        replies2 = [json.loads(line) for line in out2.getvalue().splitlines()]
        mark_res = replies2[1]["result"]
        self.assertTrue(mark_res["isError"])
        self.assertEqual(mark_res["structuredContent"]["error"]["code"], "authorization_required")
        # Ledger / approvals MUST remain completely unmutated!
        self.assertFalse(audit.invoke("hearthav_get_event", {"id": 1})["decision"]["marked_safe"])

        # 2. With out-of-band physical-touch FIDO2 proof accepted by verifier, mark_safe commits cleanly!
        approved_digests = []
        def _human_verifier(tool, arguments, digest):
            approved_digests.append((tool, digest))
            return ag.GateResult(True, "fido2", "authorized", "mcp", tool, counter=1, flags=ag.FIDO_FLAG_UP)

        stream_ok = io.BytesIO((json.dumps(init_req) + "\n" + json.dumps(mark_req) + "\n").encode("utf-8"))
        out3 = io.StringIO()
        audit_mcp.serve(
            False,
            stream=stream_ok,
            output=out3,
            allow_decisions=True,
            authority_verifier=_human_verifier,
        )
        replies3 = [json.loads(line) for line in out3.getvalue().splitlines()]
        self.assertFalse(replies3[1]["result"]["isError"])
        self.assertTrue(replies3[1]["result"]["structuredContent"]["decision"]["marked_safe"])
        self.assertEqual(len(approved_digests), 1)

    def test_cli_mark_safe_and_undo_safe_enforce_enrolled_fido2(self):
        # Enrolling FIDO2 in STATE MUST force audit.cli mark-safe / undo-safe to fail closed!
        seed = b"\x52" * 32
        gate = ag.AuthorityGate(self.state)
        pub_line, _ = make_sk_keypair_and_sig(seed, b"x", counter=1)
        gate.enroll_fido2(pub_line, verify_required=True)

        token = audit.invoke("hearthav_get_event", {"id": 1})["decision"]["review_token"]
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = audit.cli(["mark-safe", "1", "--review-token", token])
        self.assertEqual(rc, 2)
        err = json.loads(buf.getvalue())
        self.assertEqual(err["error"]["code"], "authorization_required")
        self.assertFalse(audit.invoke("hearthav_get_event", {"id": 1})["decision"]["marked_safe"])

        buf_undo = io.StringIO()
        with patch("sys.stdout", buf_undo):
            rc_u = audit.cli(["undo-safe", "1", "--review-token", token])
        self.assertEqual(rc_u, 2)
        self.assertEqual(json.loads(buf_undo.getvalue())["error"]["code"], "authorization_required")


@unittest.skipUnless(hi.available(), "HearthImmune native library unavailable")
class ImmuneAuthorityAndBreakerResetTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="imm-auth-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.home = self.base / "home"
        self.sys_root = self.base / "sys"
        self.state = self.base / "state" / "immune"
        self.home.mkdir(mode=0o700)
        self.sys_root.mkdir(mode=0o700)
        (self.base / "state").mkdir(mode=0o700)
        self.state.mkdir(mode=0o700)
        self.key = b"\x5a" * 32
        self.eng = hi.ImmuneEngine(
            state_dir=self.state,
            home_root=self.home,
            sys_root=self.sys_root,
            protected_roots=[self.home],
            sign_key=self.key,
        )
        self.addCleanup(self.eng.close)

    def test_authenticated_circuit_breaker_reset_and_fido2_gate_on_immune(self):
        # Trip the circuit breaker via 2 false-positive strikes.
        self.eng.circuit_breaker.record_false_positive_undo("lin-1")
        self.eng.circuit_breaker.record_false_positive_undo("lin-2")
        self.assertTrue(self.eng.circuit_breaker.is_open)

        # Unauthenticated reset fails closed and leaves breaker OPEN.
        self.assertFalse(self.eng.reset_circuit_breaker(auth_token=None, require_auth=True))
        self.assertTrue(self.eng.circuit_breaker.is_open)

        # Wrong action token ("thaw" instead of "reset_breaker") fails closed.
        bad_tok = hi_ipc.mint_thaw_token(self.key, "circuit-breaker", False, action="thaw")
        self.assertFalse(self.eng.reset_circuit_breaker(auth_token=bad_tok, require_auth=True))
        self.assertTrue(self.eng.circuit_breaker.is_open)

        # Valid single-use HMAC reset_breaker token succeeds and writes circuit_breaker_reset ledger row.
        good_tok = hi_ipc.mint_thaw_token(self.key, "circuit-breaker", False, action="reset_breaker")
        self.assertTrue(self.eng.reset_circuit_breaker(auth_token=good_tok, reason="verified_admin_reset"))
        self.assertFalse(self.eng.circuit_breaker.is_open)
        rows = self.eng.ledger._conn.execute(
            "SELECT action FROM ledger_entries WHERE action = 'circuit_breaker_reset'"
        ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertTrue(self.eng.ledger.verify_chain()["ok"])

        # Replaying the exact same single-use HMAC token is rejected via SQLite consumed_thaw_nonces!
        self.eng.circuit_breaker.record_false_positive_undo("lin-3")
        self.eng.circuit_breaker.record_false_positive_undo("lin-4")
        self.assertTrue(self.eng.circuit_breaker.is_open)
        self.assertFalse(self.eng.reset_circuit_breaker(auth_token=good_tok, reason="replay_attempt"))
        self.assertTrue(self.eng.circuit_breaker.is_open)

        # Enrolling FIDO2 in state_dir.parent requires valid FIDO2 proof for reset_breaker!
        auth_dir = self.state.parent
        seed = b"\x77" * 32
        gate = ag.AuthorityGate(auth_dir)
        digest = ag.target_digest("immune", "reset_breaker", "circuit-breaker")
        ch = gate.create_challenge("immune", "reset_breaker", digest)
        pub_line, sig_pem = make_sk_keypair_and_sig(seed, ch, counter=3)
        gate.enroll_fido2(pub_line, verify_required=True)

        # Without touch_proof, even a fresh HMAC token is blocked when FIDO2 is enrolled!
        tok2 = hi_ipc.mint_thaw_token(self.key, "circuit-breaker", False, action="reset_breaker")
        self.assertFalse(self.eng.reset_circuit_breaker(auth_token=tok2, touch_proof=None))
        self.assertTrue(self.eng.circuit_breaker.is_open)

        # With valid FIDO2 touch_proof + fresh HMAC token, reset succeeds!
        tok3 = hi_ipc.mint_thaw_token(self.key, "circuit-breaker", False, action="reset_breaker")
        self.assertTrue(
            self.eng.reset_circuit_breaker(
                auth_token=tok3,
                touch_proof={"challenge": ch.text, "signature": sig_pem},
                reason="fido2_verified_reset",
            )
        )
        self.assertFalse(self.eng.circuit_breaker.is_open)

    def test_live_ipc_reset_breaker_roundtrip(self):
        import threading
        import time

        self.eng.circuit_breaker.record_false_positive_undo("lin-a")
        self.eng.circuit_breaker.record_false_positive_undo("lin-b")
        self.assertTrue(self.eng.circuit_breaker.is_open)
        self.assertTrue(self.eng.start_control_server())

        # 1. Without FIDO2 or local Polkit approval, live IPC reset_breaker MUST fail closed (RC-06)!
        tok_no_touch = hi_ipc.mint_thaw_token(self.key, "circuit-breaker", False, action="reset_breaker")
        denied_replies: list[dict | None] = []
        with patch.dict(os.environ, {}, clear=True):
            t0 = threading.Thread(
                target=lambda: denied_replies.append(
                    hi_ipc.request_live_reset_breaker(self.state, reason="ipc_no_touch", auth_token=tok_no_touch)
                )
            )
            t0.start()
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline and t0.is_alive():
                self.eng.poll_control()
                time.sleep(0.01)
            t0.join(timeout=2.0)
        self.assertEqual(len(denied_replies), 1)
        self.assertIsNotNone(denied_replies[0])
        self.assertFalse(denied_replies[0]["reset"])
        self.assertTrue(self.eng.circuit_breaker.is_open)

        # 2. With enrolled FIDO2 + valid touch_proof + HMAC token, live IPC reset_breaker succeeds!
        auth_dir = self.state.parent
        seed = b"\x88" * 32
        gate = ag.AuthorityGate(auth_dir)
        digest = ag.target_digest("immune", "reset_breaker", "circuit-breaker")
        ch = gate.create_challenge("immune", "reset_breaker", digest)
        pub_line, sig_pem = make_sk_keypair_and_sig(seed, ch, counter=4)
        gate.enroll_fido2(pub_line, verify_required=True)

        tok = hi_ipc.mint_thaw_token(self.key, "circuit-breaker", False, action="reset_breaker")
        replies = []
        t = threading.Thread(
            target=lambda: replies.append(
                hi_ipc.request_live_reset_breaker(
                    self.state,
                    reason="ipc_reset",
                    auth_token=tok,
                    touch_proof={"challenge": ch.text, "signature": sig_pem},
                )
            )
        )
        t.start()
        deadline = time.monotonic() + 2.0
        handled = []
        while time.monotonic() < deadline and not handled:
            handled = self.eng.poll_control()
            time.sleep(0.01)
        t.join(timeout=2.0)

        self.assertEqual(len(handled), 1)
        self.assertTrue(handled[0]["reset"])
        self.assertEqual(len(replies), 1)
        self.assertIsNotNone(replies[0])
        self.assertTrue(replies[0]["reset"])
        self.assertFalse(self.eng.circuit_breaker.is_open)

        # 3. Cross-action replay: action="thaw" token MUST be rejected by undo_incident (RC-06)!
        thaw_tok = hi_ipc.mint_thaw_token(self.key, "inc-cross", False, action="thaw")
        undo_ch = gate.create_challenge("immune", "undo", ag.target_digest("immune", "undo", "inc-cross"))
        _, undo_sig = make_sk_keypair_and_sig(seed, undo_ch, counter=5)
        rcpt = self.eng.undo_incident(
            "inc-cross",
            actor="user",
            auth_token=thaw_tok,
            require_auth=True,
            touch_proof={"challenge": undo_ch.text, "signature": undo_sig},
        )
        self.assertEqual(rcpt.failed.get("auth"), "invalid_auth_token")
        self.assertEqual(rcpt.restored_count, 0)


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
