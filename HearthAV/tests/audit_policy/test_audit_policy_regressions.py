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

        # Overwriting an existing enrolled key without allow_rotate fails closed
        with self.assertRaises(PermissionError):
            gate.enroll_fido2(pub_b, initial_counter=0)

        # Explicitly authorized rotation resets state cleanly
        gate.enroll_fido2(pub_b, initial_counter=0, allow_rotate=True)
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

        src_st = os.stat(src)
        src_dfd = os.open(src.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        dst_dfd = os.open(dst.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            with patch.object(ssh_sk_migrate.os, "read", side_effect=short_read), \
                 patch.object(ssh_sk_migrate.os, "write", side_effect=short_write):
                mode = ssh_sk_migrate._copy_fsync_preserving_mode(
                    src_dfd,
                    src.name,
                    dst_dfd,
                    dst.name,
                    expected_id=(src_st.st_dev, src_st.st_ino),
                    src_path=src,
                    decoy_records={},
                )
        finally:
            os.close(src_dfd)
            os.close(dst_dfd)
        self.assertEqual(mode, 0o600)
        self.assertEqual(dst.read_bytes(), payload)

    def test_w1a_cli_always_requires_touch_and_missing_state_pubkey_fails_closed(self) -> None:
        # Even without SSH_* env vars and without enrolled FIDO2 key, audit.cli mark-safe/undo-safe
        # MUST pass require_physical_touch=True (closing `env -u SSH_*` bypass).
        captured: list[dict] = []

        def fake_invoke(_tool, _args, _details=False, **kw):
            captured.append(kw)
            return {"ok": True}

        with patch.dict(os.environ, {}, clear=True), \
                patch.object(audit, "STATE", self.root / "empty_state"), \
                patch.object(audit, "invoke", side_effect=fake_invoke), \
                patch("sys.stdout", io.StringIO()):
            self.assertEqual(audit.cli(["mark-safe", "1", "--review-token", "a" * 64]), 0)
            self.assertEqual(audit.cli(["undo-safe", "1", "--review-token", "a" * 64]), 0)
        self.assertEqual(len(captured), 2)
        self.assertTrue(all(c["require_physical_touch"] is True for c in captured))

        # authority_gate must fail closed when pubkey_sha256 is absent from authority-state.json.
        import struct
        seed = b"\x61" * 32
        pub_line = _make_sk_pub(seed)
        gate = ag.AuthorityGate(
            self.root / "auth_w1a",
            boot_id_provider=lambda: "boot-w1a",
            clock_ns_provider=lambda: 1000,
        )
        gate.enroll_fido2(pub_line, verify_required=True)
        digest = ag.target_digest("mcp", "hearthav_mark_safe", 1)
        ch = gate.create_challenge("mcp", "hearthav_mark_safe", digest)

        # Build a valid sk-ed25519 SSHSIG over ch.wire_bytes using seed.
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

        h = hashlib.sha512(seed).digest()
        a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
        pub32 = _enc(_scalarmult(a))
        signed_data = (
            b"SSHSIG" + ag._ssh_str(ag.SSHSIG_NAMESPACE.encode()) + ag._ssh_str(b"")
            + ag._ssh_str(b"sha512") + ag._ssh_str(hashlib.sha512(ch.wire_bytes).digest())
        )
        sk_msg = hashlib.sha256(b"ssh:hearthav").digest() + bytes([ag.FIDO_FLAG_UP | ag.FIDO_FLAG_UV]) + struct.pack(">I", 5) + hashlib.sha256(signed_data).digest()
        r = int.from_bytes(hashlib.sha512(h[32:] + sk_msg).digest(), "little") % ag._L
        r_enc = _enc(_scalarmult(r))
        k = int.from_bytes(hashlib.sha512(r_enc + pub32 + sk_msg).digest(), "little") % ag._L
        s_enc = ((r + k * a) % ag._L).to_bytes(32, "little")
        sig_blob = (
            ag._ssh_str(ag.SK_ED25519_KEY_TYPE.encode()) + ag._ssh_str(r_enc + s_enc)
            + bytes([ag.FIDO_FLAG_UP | ag.FIDO_FLAG_UV]) + struct.pack(">I", 5)
        )
        pub_blob = ag._ssh_str(ag.SK_ED25519_KEY_TYPE.encode()) + ag._ssh_str(pub32) + ag._ssh_str(b"ssh:hearthav")
        sshsig_raw = (
            b"SSHSIG" + struct.pack(">I", 1) + ag._ssh_str(pub_blob)
            + ag._ssh_str(ag.SSHSIG_NAMESPACE.encode()) + ag._ssh_str(b"")
            + ag._ssh_str(b"sha512") + ag._ssh_str(sig_blob)
        )
        armored = (
            "-----BEGIN SSH SIGNATURE-----\n"
            + base64.b64encode(sshsig_raw).decode("ascii")
            + "\n-----END SSH SIGNATURE-----\n"
        )
        # Drop pubkey_sha256 from authority-state.json.
        ag._write_private_json(gate.state_path, {"v": 1, "boot_id": "boot-w1a", "last_counter": 0, "consumed_nonces": {}})
        res = gate.verify_fido2_proof(
            ch, armored, expected_domain="mcp", expected_action="hearthav_mark_safe", expected_target_digest=digest,
        )
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, "authority_state_key_mismatch")

    def test_w1a_local_console_session_verifies_systemd_session_file(self) -> None:
        sdir = self.root / "sessions"
        sdir.mkdir()
        (sdir / "10").write_text("REMOTE=yes\nSTATE=active\n", encoding="utf-8")
        (sdir / "11").write_text("REMOTE=no\nSTATE=closing\n", encoding="utf-8")
        (sdir / "12").write_text("REMOTE=no\nSTATE=active\n", encoding="utf-8")
        real_read_text = Path.read_text

        def with_proc_sid(sid_text: str):
            def _reader(path_self: Path, *args, **kwargs):
                if str(path_self) == "/proc/self/sessionid":
                    return f"{sid_text}\n"
                return real_read_text(path_self, *args, **kwargs)
            return patch.object(Path, "read_text", _reader)

        with with_proc_sid("10"):
            self.assertEqual(ag._has_local_console_session({"XDG_SESSION_ID": "10", "DISPLAY": ":0"}, _sessions_dir=sdir), (False, "remote_session_denied"))
        with with_proc_sid("11"):
            self.assertEqual(ag._has_local_console_session({"XDG_SESSION_ID": "11"}, _sessions_dir=sdir), (False, "inactive_session_denied"))
        with with_proc_sid("12"):
            self.assertEqual(ag._has_local_console_session({"XDG_SESSION_ID": "12"}, _sessions_dir=sdir), (True, "ok"))
        with with_proc_sid("999"):
            self.assertEqual(ag._has_local_console_session({"XDG_SESSION_ID": "999"}, _sessions_dir=sdir), (False, "unverified_systemd_session"))
        with with_proc_sid("12"):
            self.assertEqual(ag._has_local_console_session({"XDG_SESSION_ID": "../12"}, _sessions_dir=sdir), (False, "remote_session_denied"))
        # Non-root-owned file in production _SYSTEMD_SESSIONS_DIR path must fail closed.
        with patch.object(ag, "_SYSTEMD_SESSIONS_DIR", sdir), with_proc_sid("12"):
            self.assertEqual(ag._has_local_console_session({"XDG_SESSION_ID": "12"}), (False, "unverified_systemd_session"))

    def test_w1b_systemd_host_fails_closed_against_env_var_spoofing(self) -> None:
        sdir = self.root / "systemd_sessions"
        sdir.mkdir()
        (sdir / "42").write_text("REMOTE=no\nSTATE=active\n", encoding="utf-8")
        spoofed_env = {"DISPLAY": ":0", "WAYLAND_DISPLAY": "wayland-0", "XDG_SEAT": "seat0"}

        real_read_text = Path.read_text

        def fake_sessionid(path_self: Path, *args, **kwargs):
            if str(path_self) == "/proc/self/sessionid":
                return "4294967295\n"
            return real_read_text(path_self, *args, **kwargs)

        # Unset XDG_SESSION_ID + 4294967295 /proc/self/sessionid must fail closed on systemd host.
        with patch.object(Path, "read_text", fake_sessionid):
            self.assertEqual(
                ag._has_local_console_session(spoofed_env, _sessions_dir=sdir),
                (False, "unverified_systemd_session"),
            )

        # Unmapped /proc/self/sessionid (missing session file) must also fail closed.
        def fake_missing_sessionid(path_self: Path, *args, **kwargs):
            if str(path_self) == "/proc/self/sessionid":
                return "777\n"
            return real_read_text(path_self, *args, **kwargs)

        with patch.object(Path, "read_text", fake_missing_sessionid):
            self.assertEqual(
                ag._has_local_console_session(spoofed_env, _sessions_dir=sdir),
                (False, "unverified_systemd_session"),
            )

        # Valid REMOTE=no, STATE=active session file succeeds via /proc/self/sessionid or XDG_SESSION_ID.
        def fake_valid_sessionid(path_self: Path, *args, **kwargs):
            if str(path_self) == "/proc/self/sessionid":
                return "42\n"
            return real_read_text(path_self, *args, **kwargs)

        with patch.object(Path, "read_text", fake_valid_sessionid):
            self.assertEqual(ag._has_local_console_session(spoofed_env, _sessions_dir=sdir), (True, "ok"))
            self.assertEqual(ag._has_local_console_session({"XDG_SESSION_ID": "42"}, _sessions_dir=sdir), (True, "ok"))
            self.assertEqual(ag._has_local_console_session({"XDG_SESSION_ID": "99"}, _sessions_dir=sdir), (False, "remote_session_denied"))
        with patch.object(Path, "read_text", fake_sessionid):
            self.assertEqual(ag._has_local_console_session({"XDG_SESSION_ID": "42"}, _sessions_dir=sdir), (True, "ok"))

    def test_w1a_mcp_advisories_narrowed_and_touch_proof_in_specs(self) -> None:
        import decisions
        removed = (
            "script.reverse_shell", "script.recursive_encryption", "script.credentials_transfer",
            "developer.agent_hijack", "file.memory_execution", "file.secret_stores",
            "sensor.credential_egress", "sensor.persistence_write", "fusion.major",
            "process.remote_credentials", "agent.denied",
        )
        for rid in removed:
            with self.subTest(rule_id=rid):
                self.assertNotIn(rid, decisions.MCP_ADVISORIES)
                self.assertTrue(decisions.mcp_restricted("review", rid))
        for tool_name in ("hearthav_mark_safe", "hearthav_undo_safe"):
            props = audit.SPECS[tool_name]["inputSchema"]["properties"]
            self.assertIn("touch_proof", props)
            self.assertEqual(props["touch_proof"]["required"], ["challenge", "signature"])
        # Extra unexpected key in touch_proof is rejected by Server.handle.
        srv = audit_mcp.Server(allow_decisions=True, authority_verifier=lambda *_a: True)
        srv.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
        resp = srv.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "hearthav_mark_safe", "arguments": {
                "id": 1, "review_token": "b" * 64, "touch_proof": {"challenge": "c", "signature": "s", "extra": "x"},
            }},
        })
        self.assertTrue(resp["result"]["isError"])

    def test_w1a_guard_gaps_unhealthy_and_passwd_line_by_line(self) -> None:
        import guard
        check = {"ok": True, "manifest": "a" * 64, "failures": []}
        current = {"entries": {}, "gaps": ["/etc/systemd/system:budget_exhausted"]}
        with patch.object(guard, "report"):
            _st, pub = guard.advance({}, check, [], current, 100)
        self.assertFalse(pub["healthy"])
        self.assertIn("startup_coverage_gaps", pub["problems"])

        fake_root = self.root / "sysroot"
        (fake_root / "etc").mkdir(parents=True)
        (fake_root / "etc" / "passwd").write_bytes(
            b"root:x:0:0:root:/root:/bin/sh\n"
            b"CORRUPT_LINE_NO_COLONS\n"
            b"evil:x:0:0:evil:/root:/bin/sh\n"
        )
        _vals, missing, flags, _diffs = guard.kernel_view(fake_root)
        self.assertNotIn("uid_zero_accounts", missing)
        self.assertIn("malformed_passwd_line", flags)
        self.assertIn("unexpected_uid_zero", flags)

    def test_w1a_events_runtime_alerts_keep_pid_distinct_and_60s_window(self) -> None:
        import events
        import time as _time
        sdir = self.root / "ev_state"
        with patch.object(events, "STATE", sdir):
            log = events.Log()
            self.addCleanup(log.close)
            t0 = int(_time.time())
            with patch.object(events.time, "time", return_value=t0):
                log.emit("review", "/usr/bin/bash", "Remote shell activity (PID 101)", "")
                log.emit("review", "/usr/bin/bash", "Remote shell activity (PID 202)", "")
                # Same PID within 60s coalesces.
                log.emit("review", "/usr/bin/bash", "Remote shell activity (PID 101)", "")
            rows_t0 = log.db.execute("SELECT reason FROM events ORDER BY id").fetchall()
            self.assertEqual([r[0] for r in rows_t0], [
                "Remote shell activity (PID 101)",
                "Remote shell activity (PID 202)",
            ])
            # After > 60s, same PID emits again (window capped at 60s instead of 86400s).
            with patch.object(events.time, "time", return_value=t0 + 61):
                log.emit("review", "/usr/bin/bash", "Remote shell activity (PID 101)", "")
            self.assertEqual(log.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 3)

    def test_tier_b4_pkcheck_and_ssh_env_sanitized(self) -> None:
        from types import SimpleNamespace
        import subprocess as _sp

        captured: list[dict] = []

        def fake_run(cmd, **kw):
            captured.append(kw)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch.dict(os.environ, {
            "DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/tmp/evil-bus",
            "LD_PRELOAD": "/tmp/evil.so",
            "GIO_EXTRA_MODULES": "/tmp/evil-gio",
            "WAYLAND_DISPLAY": "wayland-0",
        }, clear=True), \
                patch.object(ag, "_is_verified_system_binary", return_value=True), \
                patch.object(ag, "_has_local_console_session", return_value=(True, "ok")), \
                patch.object(_sp, "run", side_effect=fake_run):
            res = ag.verify_polkit_local_console("org.hearthav.authority.decision")
        self.assertTrue(res.ok)
        self.assertEqual(len(captured), 1)
        env = captured[0].get("env", {})
        self.assertNotIn("DBUS_SYSTEM_BUS_ADDRESS", env)
        self.assertNotIn("LD_PRELOAD", env)
        self.assertNotIn("GIO_EXTRA_MODULES", env)
        self.assertEqual(captured[0].get("cwd"), "/")

        # B4-07: SSH_SK_PROVIDER & LD_PRELOAD stripped for ssh-keygen/ssh.
        with patch.dict(os.environ, {
            "SSH_SK_PROVIDER": "/tmp/fake_sk.so",
            "LD_PRELOAD": "/tmp/evil.so",
            "HOME": str(self.root),
        }, clear=True):
            ssh_env = ssh_sk_migrate._clean_ssh_env()
        self.assertNotIn("SSH_SK_PROVIDER", ssh_env)
        self.assertNotIn("LD_PRELOAD", ssh_env)
        self.assertEqual(ssh_env["PATH"], "/usr/bin:/bin")

    def test_tier_b4_session_id_and_cgroup_unit_binding(self) -> None:
        # B4-04: XDG_SESSION_ID cannot override kernel /proc/<pid>/sessionid or spoof UID/CLASS.
        sdir = self.root / "sessions"
        sdir.mkdir()
        (sdir / "10").write_text(f"UID={os.getuid()}\nREMOTE=no\nSTATE=active\nCLASS=user\n", encoding="ascii")
        (sdir / "20").write_text(f"UID={os.getuid()}\nREMOTE=yes\nSTATE=active\nCLASS=user\n", encoding="ascii")
        (sdir / "30").write_text(f"UID={os.getuid() + 1}\nREMOTE=no\nSTATE=active\nCLASS=user\n", encoding="ascii")
        (sdir / "40").write_text(f"UID={os.getuid()}\nREMOTE=no\nSTATE=active\nCLASS=greeter\n", encoding="ascii")
        real_read_text = Path.read_text

        def fake_sid(self, *a, **kw):
            if str(self).endswith("/sessionid"):
                return "20\n"
            return real_read_text(self, *a, **kw)

        with patch.object(Path, "read_text", fake_sid):
            ok, reason = ag._has_local_console_session(
                {"XDG_SESSION_ID": "10"}, _sessions_dir=sdir, target_pid=os.getpid(), target_uid=os.getuid()
            )
        self.assertFalse(ok)
        self.assertEqual(reason, "remote_session_denied")
        self.assertEqual(ag._verify_systemd_session("30", sdir, target_uid=os.getuid())[1], "session_uid_mismatch")
        self.assertEqual(ag._verify_systemd_session("40", sdir, target_uid=os.getuid())[1], "non_user_session_denied")

        # B4-03: user-slice unit denied for scan leases and mismatched scripts/UIDs.
        pdir = self.root / "proc" / "9002"
        pdir.mkdir(parents=True)
        (pdir / "cgroup").write_text(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/hearthav-desktop.service\n",
            encoding="utf-8",
        )
        self.assertFalse(self_identity._in_verified_hearthav_cgroup(pdir, uid=1000, script_name="hearthav", allow_user_units=False))
        self.assertTrue(self_identity._in_verified_hearthav_cgroup(pdir, uid=1000, script_name="hearthav", allow_user_units=True))
        self.assertFalse(self_identity._in_verified_hearthav_cgroup(pdir, uid=1000, script_name="notify.py", allow_user_units=True))
        self.assertFalse(self_identity._in_verified_hearthav_cgroup(pdir, uid=1001, script_name="desktop.py", allow_user_units=True))
        self.assertTrue(self_identity._in_verified_hearthav_cgroup(pdir, uid=1000, script_name="desktop.py", allow_user_units=True))

    def test_tier_b4_counter_preserved_across_reboot_and_guard_hardening(self) -> None:
        import guard
        import hearth_mesh_rules
        import state_fs

        # B4-08: last_counter survives reboot when re-enrolling same key.
        cur_boot = ["boot-1"]
        gate = ag.AuthorityGate(
            self.root / "auth_rb",
            boot_id_provider=lambda: cur_boot[0],
            clock_ns_provider=lambda: 1000,
        )
        pub_a = _make_sk_pub(b"\x56" * 32)
        cfg = gate.enroll_fido2(pub_a, initial_counter=1)
        ag._write_private_json(gate.state_path, {
            "v": 1, "boot_id": "boot-1", "pubkey_sha256": cfg["pubkey_sha256"],
            "last_counter": 77, "consumed_nonces": {"old-n": 9999},
        })
        cur_boot[0] = "boot-2"
        gate.enroll_fido2(pub_a, initial_counter=0)
        st = ag._read_private_json(gate.state_path)
        self.assertEqual(st["last_counter"], 77)
        self.assertEqual(st["consumed_nonces"], {})

        # B4-06 & B4-11: guard.kernel_view catches ValueError; _checkpoint rejects missing checksum.
        fake_root = self.root / "sysroot_b4"
        (fake_root / "etc").mkdir(parents=True)
        (fake_root / "etc" / "passwd").symlink_to("/nonexistent")
        _v, missing, _f, _d = guard.kernel_view(fake_root)
        self.assertIn("uid_zero_accounts", missing)

        cp = self.root / "cp.json"
        cp.write_text(json.dumps({
            "version": guard.RELEASE, "snapshot": {"entries": {}, "gaps": [], "roots": []}, "problems": [],
        }), encoding="ascii")
        os.chmod(cp, 0o600)
        with self.assertRaises(ValueError):
            guard._checkpoint(cp)

        # B4-05: mount/user namespace mismatch rejects read_verified_proc_exe.
        with patch.object(hearth_mesh_rules.os, "readlink", side_effect=lambda p: "ns-other" if "1234/ns/" in p else "ns-host"):
            self.assertEqual(hearth_mesh_rules.read_verified_proc_exe(1234), "")

        # B4-09: state_fs.ensure_state_dir refuses to traverse symlinks before mkdir.
        home = self.root / "home_sym"
        target = self.root / "sym_target"
        (home / ".local").mkdir(parents=True)
        target.mkdir()
        (home / ".local" / "state").symlink_to(target)
        with self.assertRaises(RuntimeError):
            state_fs.ensure_state_dir(home / ".local" / "state" / "hearthav", home=home)
        self.assertFalse((target / "hearthav").exists())

        # B4-14: audit.check_args rejects malformed touch_proof.
        with self.assertRaises(audit.AuditError):
            audit.check_args("hearthav_mark_safe", {
                "id": 1, "review_token": "a" * 64, "touch_proof": {"challenge": "c", "signature": ""},
            })

    def test_hdrap_s1_real_systemd_units_and_user_slice_uid_pair(self) -> None:
        pdir = self.root / "proc" / "9501"
        pdir.mkdir(parents=True)
        for good in (
            "0::/system.slice/hearth-managed.service\n",
            "0::/system.slice/hearth-managed-early.service\n",
            "0::/system.slice/hearth-gate.service\n",
            "0::/system.slice/hearth-recovery.service\n",
            "0::/system.slice/hearth-feedd.service\n",
            "0::/system.slice/hearthav-exec-gate.service\n",
            "0::/system.slice/hearthav-lsm@1000.service\n",
        ):
            (pdir / "cgroup").write_text(good, encoding="utf-8")
            self.assertTrue(self_identity._in_verified_hearthav_cgroup(pdir), good)

        (pdir / "cgroup").write_text("0::/system.slice/hearth-managed.service\n", encoding="utf-8")
        self.assertTrue(self_identity._in_verified_hearthav_cgroup(pdir, script_name="managed.py"))
        self.assertFalse(self_identity._in_verified_hearthav_cgroup(pdir, script_name="desktop.py"))
        self.assertIn("managed.py", self_identity.PYTHON_ENTRYPOINTS)

        # Mismatched user-slice UID pair must always fail even when uid=None.
        (pdir / "cgroup").write_text(
            "0::/user.slice/user-1000.slice/user@1001.service/app.slice/hearthav-desktop.service\n",
            encoding="utf-8",
        )
        self.assertFalse(self_identity._in_verified_hearthav_cgroup(pdir, uid=None))
        self.assertFalse(self_identity._in_verified_hearthav_cgroup(pdir, uid=1000))

        # Allowed scripts for user units include hearthav (validated by _SCAN_LEASE_SUBCOMMANDS).
        for unit in ("hearthav-desktop.service", "hearthav-notify.service", "hearthav-bash-inspector.service"):
            (pdir / "cgroup").write_text(
                f"0::/user.slice/user-1000.slice/user@1000.service/app.slice/{unit}\n",
                encoding="utf-8",
            )
            self.assertTrue(self_identity._in_verified_hearthav_cgroup(pdir, uid=1000, script_name="hearthav"), unit)

    def test_hdrap_s1_state_fs_multiarch_dirs(self) -> None:
        import state_fs
        import types

        for expected in (
            "/usr/lib/x86_64-linux-gnu",
            "/usr/lib/aarch64-linux-gnu",
            "/usr/lib/powerpc64le-linux-gnu",
            "/usr/lib/riscv64-linux-gnu",
            "/lib/x86_64-linux-gnu",
            "/lib/aarch64-linux-gnu",
            "/lib/powerpc64le-linux-gnu",
            "/lib/riscv64-linux-gnu",
        ):
            self.assertIn(expected, state_fs._TRUSTED_SYSTEM_LIB_DIRS)

        fake_impl = types.SimpleNamespace(_multiarch="s390x-linux-gnu")
        with patch.object(state_fs.sys, "implementation", fake_impl):
            dirs = state_fs._build_trusted_system_lib_dirs()
        self.assertEqual(dirs[0], "/usr/lib/s390x-linux-gnu")
        self.assertIn("/lib/s390x-linux-gnu", dirs)

        bad_impl = types.SimpleNamespace(_multiarch="../evil-linux-gnu")
        with patch.object(state_fs.sys, "implementation", bad_impl):
            dirs = state_fs._build_trusted_system_lib_dirs()
        self.assertFalse(any(".." in d for d in dirs))

    def test_hdrap_s1_enroll_fido2_honors_legacy_system_anchor(self) -> None:
        sk_pub = self.root / "authority.sk.pub"
        legacy_pub = self.root / "authority.pub"
        pub_a = _make_sk_pub(b"\x71" * 32)
        pub_b = _make_sk_pub(b"\x72" * 32)
        legacy_pub.write_text(pub_a + "\n", encoding="ascii")
        os.chmod(legacy_pub, 0o644)

        gate = ag.AuthorityGate(self.root / "auth_leg", system_anchor_path=sk_pub)

        def _test_anchor(p):
            if p is None or not os.path.lexists(p):
                return None
            return ag.parse_sk_pubkey(Path(p).read_text(encoding="ascii").strip(), verify_required=True)

        with patch.object(ag.AuthorityGate, "_anchor_candidates", return_value=(sk_pub, legacy_pub)), \
                patch.object(ag, "_read_root_anchor_key", side_effect=_test_anchor):
            with self.assertRaises(PermissionError):
                gate.enroll_fido2(pub_b)
            cfg = gate.enroll_fido2(pub_a)
            self.assertTrue(cfg["enrolled"])
            # Conflicting dual anchors must fail closed.
            sk_pub.write_text(pub_b + "\n", encoding="ascii")
            os.chmod(sk_pub, 0o644)
            with self.assertRaises(PermissionError):
                gate.enroll_fido2(pub_a)

    def test_hdrap_s1_ssh_sk_migrate_skips_hardlinked_files(self) -> None:
        import ssh_sk_migrate
        import self_identity

        ssh_dir = self.root / "ssh_hl"
        ssh_dir.mkdir(mode=0o700)
        outside = self.root / "outside_key"
        outside.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n", encoding="ascii")
        os.chmod(outside, 0o600)
        hl = ssh_dir / "id_hardlink"
        os.link(outside, hl)
        self.assertEqual(os.lstat(hl).st_nlink, 2)
        with patch.object(self_identity, "managed_decoy_records", return_value={}), \
                patch.object(ssh_sk_migrate, "_read_bounded_head", wraps=ssh_sk_migrate._read_bounded_head) as spy:
            inv = ssh_sk_migrate.scan_ssh_keys(ssh_dir)
        self.assertEqual(inv["legacy_keys"], [])
        self.assertEqual(inv["sk_keys"], [])
        spy.assert_not_called()

    def test_hdrap_s1_readonly_log_rolls_back_on_history_replace(self) -> None:
        import preferences_store
        import sqlite3

        sdir = self.root / "ro_state"
        sdir.mkdir(mode=0o700)
        dbp = sdir / "history.sqlite"
        conn = sqlite3.connect(dbp)
        conn.execute("CREATE TABLE t(x INT)")
        conn.commit()
        conn.close()
        os.chmod(dbp, 0o600)
        ro = preferences_store._ReadOnlyLog(sdir)
        self.addCleanup(ro.close)
        with patch.object(preferences_store.ledger, "verify", return_value={"valid": True}), \
                patch.object(ro, "history_current", return_value=False):
            res = ro.begin_verified()
        self.assertEqual(res, {"valid": False, "issue": "history_replaced"})
        self.assertFalse(ro.db.in_transaction)

    def test_templated_system_slice_parity_with_hearthd(self) -> None:
        pdir = self.root / "proc" / "9502"
        pdir.mkdir(parents=True)
        cgroup = pdir / "cgroup"

        # Positive templated systemd slice paths matching hearthd/src/defenses.rs.
        for script_name in (None, "monitor.py", "hearthav", "guard.py"):
            cgroup.write_text(
                "0::/system.slice/system-hearthav\\x2dmonitor.slice/hearthav-monitor@alice.service\n",
                encoding="utf-8",
            )
            self.assertTrue(
                self_identity._in_verified_hearthav_cgroup(pdir, script_name=script_name),
                script_name,
            )
        for script_name in (None, "response.py", "hearthav", "guard.py"):
            cgroup.write_text(
                "1:name=systemd:/system.slice/system-hearthav\\x2dverify.slice/hearthav-verify@alice.service\n",
                encoding="utf-8",
            )
            self.assertTrue(
                self_identity._in_verified_hearthav_cgroup(pdir, script_name=script_name),
                script_name,
            )
        for direct_or_lsm in (
            "0::/system.slice/system-hearthav\\x2dlsm.slice/hearthav-lsm@1000.service\n",
            "0::/system.slice/hearthav-monitor@alice.service\n",
        ):
            cgroup.write_text(direct_or_lsm, encoding="utf-8")
            self.assertTrue(self_identity._in_verified_hearthav_cgroup(pdir), direct_or_lsm)

        # Fail-closed rejections: cross-stem, non-templated in slice, unescaped hyphen,
        # arbitrary slice, extra depth, and removed nonexistent unit names.
        for bad in (
            "0::/system.slice/system-hearthav\\x2dmonitor.slice/hearthav-verify@alice.service\n",
            "0::/system.slice/system-hearthav\\x2dmonitor.slice/hearthav-guard.service\n",
            "0::/system.slice/system-hearthav\\x2dmonitor.slice/hearth-managed.service\n",
            "0::/system.slice/system-hearthav-monitor.slice/hearthav-monitor@alice.service\n",
            "0::/system.slice/evil.slice/hearthav-monitor@alice.service\n",
            "0::/system.slice/system-hearthav\\x2dmonitor.slice/sub/hearthav-monitor@alice.service\n",
            "0::/system.slice/hearthav-managed.service\n",
            "0::/system.slice/hearthav-managed-early.service\n",
        ):
            cgroup.write_text(bad, encoding="utf-8")
            self.assertFalse(self_identity._in_verified_hearthav_cgroup(pdir), bad)

        # Unauthorized scripts inside a valid templated slice must fail closed.
        cgroup.write_text(
            "0::/system.slice/system-hearthav\\x2dmonitor.slice/hearthav-monitor@alice.service\n",
            encoding="utf-8",
        )
        for bad_script in ("desktop.py", "bash_inspector.py"):
            self.assertFalse(
                self_identity._in_verified_hearthav_cgroup(pdir, script_name=bad_script),
                bad_script,
            )

    def test_w4_mcp_advisories_block_persistence_and_hook_suppression(self) -> None:
        import decisions
        import events
        import monitor
        import scanner

        removed = (
            "developer.agent_command",
            "developer.install_hook",
            "developer.python_startup",
            "browser.native_messaging",
            "startup.added",
            "startup.changed",
            "startup.removed",
        )
        state_dir = self.root / "w4_state"
        patches = [patch.object(m, "STATE", state_dir) for m in (audit, events, monitor, scanner)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        log = events.Log()
        self.addCleanup(log.close)

        sample = self.root / "hook.py"
        sample.write_text("print('hook')\n", encoding="utf-8")
        sha = hashlib.sha256(sample.read_bytes()).hexdigest()

        srv = audit_mcp.Server(allow_decisions=True, authority_verifier=lambda *_a: True)
        srv.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})

        for ident, rid in enumerate(removed, 1):
            with self.subTest(rule_id=rid):
                self.assertNotIn(rid, decisions.MCP_ADVISORIES)
                level = "change" if rid.startswith("startup.") else "review"
                self.assertTrue(decisions.mcp_restricted(level, rid))
                log.emit(level, sample, f"Test finding for {rid}", sha, rule_id=rid)
                detail = audit.invoke("hearthav_get_event", {"id": ident})
                self.assertFalse(detail["decision"]["mcp_mark_eligible"])
                token = detail["decision"]["review_token"]

                # MCP hearthav_mark_safe must be rejected even with allow_decisions=True
                resp = srv.handle({
                    "jsonrpc": "2.0",
                    "id": 100 + ident,
                    "method": "tools/call",
                    "params": {
                        "name": "hearthav_mark_safe",
                        "arguments": {"id": ident, "review_token": token},
                    },
                })
                self.assertTrue(resp["result"]["isError"])

                # Local CLI mark-safe succeeds
                local = audit.invoke("hearthav_mark_safe", {"id": ident, "review_token": token}, writer="cli")
                self.assertTrue(local["decision"]["marked_safe"])

                # MCP hearthav_undo_safe must also be rejected for ineligible findings
                undo_resp = srv.handle({
                    "jsonrpc": "2.0",
                    "id": 200 + ident,
                    "method": "tools/call",
                    "params": {
                        "name": "hearthav_undo_safe",
                        "arguments": {"id": ident, "review_token": local["decision"]["review_token"]},
                    },
                })
                self.assertTrue(undo_resp["result"]["isError"])
                self.assertTrue(audit.invoke("hearthav_get_event", {"id": ident})["decision"]["marked_safe"])

                # Local CLI undo-safe succeeds
                cli_undo = audit.invoke(
                    "hearthav_undo_safe",
                    {"id": ident, "review_token": local["decision"]["review_token"]},
                    writer="cli",
                )
                self.assertFalse(cli_undo["decision"]["marked_safe"])
                after = audit.invoke("hearthav_get_event", {"id": ident})
                self.assertFalse(after["decision"]["marked_safe"])


if __name__ == "__main__":
    unittest.main()
