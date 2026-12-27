# SPDX-License-Identifier: GPL-2.0-only
"""Empirical regression tests for HearthImmune audit fixes (H23-H30, M-Imm3, M-Imm4)."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import authority_gate as ag
import hearth_immune as hi
import hearth_immune_ipc as hi_ipc
import hearth_immune_ml as hi_ml
import hearth_immune_persist as hi_persist
import hearth_immune_reflex as hi_reflex
import hearth_immune_shadow as hi_shadow
import hi_bindings
import self_identity


def _make_key_and_sig(seed32: bytes, ch: ag.AuthorityChallenge, counter: int = 1) -> tuple[str, str]:
    import base64
    import struct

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

    app = "ssh:hearthav"
    flags = ag.FIDO_FLAG_UP | ag.FIDO_FLAG_UV
    h = hashlib.sha512(seed32).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    pub32 = _enc(_scalarmult(a))
    auth_msg = ag.build_sk_auth_message(
        app, flags, counter, ag.build_sshsig_signed_data(ch.wire_bytes, ag.SSHSIG_NAMESPACE)
    )
    r = int.from_bytes(hashlib.sha512(h[32:] + auth_msg).digest(), "little") % ag._L
    r_bytes = _enc(_scalarmult(r))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub32 + auth_msg).digest(), "little") % ag._L
    raw_sig = r_bytes + ((r + k * a) % ag._L).to_bytes(32, "little")
    pub_blob = ag._ssh_str(ag.SK_ED25519_KEY_TYPE.encode("ascii")) + ag._ssh_str(pub32) + ag._ssh_str(app.encode("ascii"))
    sig_blob = (
        ag._ssh_str(ag.SK_ED25519_KEY_TYPE.encode("ascii"))
        + ag._ssh_str(raw_sig)
        + bytes([flags])
        + struct.pack(">I", counter)
    )
    sshsig = (
        b"SSHSIG" + struct.pack(">I", 1) + ag._ssh_str(pub_blob)
        + ag._ssh_str(ag.SSHSIG_NAMESPACE.encode("ascii")) + ag._ssh_str(b"")
        + ag._ssh_str(b"sha512") + ag._ssh_str(sig_blob)
    )
    b64 = base64.b64encode(sshsig).decode("ascii")
    pem = "-----BEGIN SSH SIGNATURE-----\n" + "\n".join(b64[i:i + 70] for i in range(0, len(b64), 70)) + "\n-----END SSH SIGNATURE-----\n"
    pub_line = f"{ag.SK_ED25519_KEY_TYPE} {base64.b64encode(pub_blob).decode('ascii')} test@hearthav"
    return pub_line, pem


class TestImmuneAuditRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hav_imm_reg_")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.sys_root = self.root / "sys"
        self.state = self.root / "state" / "immune"
        self.home.mkdir(parents=True, mode=0o700)
        self.sys_root.mkdir(parents=True, mode=0o700)
        self.state.mkdir(parents=True, mode=0o700)
        os.chmod(self.state.parent, 0o700)
        self.core = hi_bindings.get_core()

    def _make_healer(self) -> hi_persist.PersistenceHealer:
        return hi_persist.PersistenceHealer(
            home_root=self.home,
            sys_root=self.sys_root,
            baseline_dir=self.state / "baseline",
            vault_dir=self.state,
            core=self.core,
        )

    def test_h23_reset_breaker_cli_unauthorized_live_falls_back_with_fido2(self) -> None:
        key = hi._load_or_create_immune_key(self.state, create=True)
        docs = self.home / "Documents"
        docs.mkdir(exist_ok=True)
        eng = hi.ImmuneEngine(
            state_dir=self.state,
            home_root=self.home,
            sys_root=self.sys_root,
            protected_roots=[docs],
            sign_key=key,
        )
        try:
            eng.circuit_breaker.record_false_positive_undo("lin-1")
            eng.circuit_breaker.record_false_positive_undo("lin-2")
            self.assertTrue(eng.circuit_breaker.is_open)
        finally:
            eng.close(save_checkpoint=False)

        auth_dir = self.state.parent
        gate = ag.AuthorityGate(auth_dir)
        digest = ag.target_digest("immune", "reset_breaker", "circuit-breaker")
        ch = gate.create_challenge("immune", "reset_breaker", digest)
        pub_line, sig_pem = _make_key_and_sig(b"\x33" * 32, ch, counter=7)
        gate.enroll_fido2(pub_line, verify_required=True)

        fake_unauth = {
            "ok": False,
            "cmd": "reset_breaker",
            "reset": False,
            "error": "unauthorized",
            "handled_by": "live_monitor",
        }
        buf = io.StringIO()
        with patch.object(hi, "_request_live_reset_breaker", return_value=fake_unauth), \
             patch("sys.stdout", buf):
            rc_denied = hi.cli([
                "--state-dir", str(self.state), "--home-root", str(self.home),
                "--sys-root", str(self.sys_root), "reset-breaker", "--reason", "no_proof",
            ])
        self.assertEqual(rc_denied, 2)

        proof_json = json.dumps({"challenge": ch.text, "signature": sig_pem})
        buf2 = io.StringIO()
        with patch.object(hi, "_request_live_reset_breaker", return_value=fake_unauth), \
             patch("sys.stdout", buf2):
            rc_ok = hi.cli([
                "--state-dir", str(self.state), "--home-root", str(self.home),
                "--sys-root", str(self.sys_root), "reset-breaker",
                "--reason", "admin_fido2", "--touch-proof", proof_json,
            ])
        self.assertEqual(rc_ok, 0, buf2.getvalue())
        self.assertTrue(json.loads(buf2.getvalue())["reset"])

    def test_h23_ipc_rejects_system_unit_in_user_slice(self) -> None:
        fake_proc = self.root / "proc" / "4242"
        fake_proc.mkdir(parents=True)
        (fake_proc / "cgroup").write_text(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/hearthav-monitor@1000.service\n",
            encoding="utf-8",
        )
        self.assertFalse(self_identity._in_verified_hearthav_cgroup(fake_proc))
        self.assertFalse(hi_ipc.is_verified_control_peer(None, peer_pid=4242))

    def test_h24_heal_filters_non_persistence_tainted_paths(self) -> None:
        docs = self.home / "Documents"
        docs.mkdir()
        tax_pdf = docs / "tax.pdf"
        tax_pdf.write_bytes(b"%PDF-1.4 important")
        autostart = self.home / ".config" / "autostart"
        autostart.mkdir(parents=True)

        healer = self._make_healer()
        healer.capture_baseline(sign_key=b"\x11" * 32)
        rogue = autostart / "evil.desktop"
        rogue.write_text("[Desktop Entry]\nExec=/tmp/evil\n", encoding="utf-8")

        report = healer.heal("inc-h24", tainted_paths=[tax_pdf, rogue])
        self.assertTrue(tax_pdf.exists())
        self.assertNotIn(str(tax_pdf), report.removed_rogue_files)
        self.assertFalse(rogue.exists())
        self.assertIn(str(rogue), report.removed_rogue_files)

    def test_h25_surgical_merge_never_preserves_or_whitelists_unattributed_lines(self) -> None:
        bashrc = self.home / ".bashrc"
        bashrc.write_text("export PATH=$HOME/.local/bin:$PATH\n", encoding="utf-8")

        healer = self._make_healer()
        healer.capture_baseline(sign_key=b"\x22" * 32)
        benign_line = "alias ll='ls -la'"
        stealth_line = "~/.local/share/updater &"
        healer._benign_added_lines[str(bashrc)] = [benign_line]
        bashrc.write_text(
            f"export PATH=$HOME/.local/bin:$PATH\n{benign_line}\n{stealth_line}\n",
            encoding="utf-8",
        )

        # Even with unrelated tainted_markers set, unattributed stealth_line MUST be reverted.
        healer.heal("inc-h25", tainted_markers=["unrelated_evil_marker.sh"])
        content = bashrc.read_text(encoding="utf-8")
        self.assertIn(benign_line, content)
        self.assertNotIn(stealth_line, content)
        self.assertNotIn(stealth_line, healer._benign_added_lines.get(str(bashrc), []))

        # Also test direct _surgical_merge_text Path 2 with empty benign_set and non-empty tainted_markers
        healed, b_pres, m_rem = healer._surgical_merge_text(
            norm_path=str(bashrc),
            vector=hi_bindings.PersistenceVector.SHELL_PROFILE,
            baseline_text="export A=1\n",
            current_text=f"export A=1\n{stealth_line}\n",
            pre_taint_text=None,
            benign_lines=(),
            tainted_markers=["other_marker"],
        )
        self.assertNotIn(stealth_line, healed)
        self.assertEqual(b_pres, 0)
        self.assertGreaterEqual(m_rem, 1)

    def test_h26_kill_group_fails_closed_when_proc_root_unreadable(self) -> None:
        missing_proc = str(self.root / "does_not_exist_proc")
        with self.assertRaises(hi_bindings.HIError) as ctx:
            self.core.kill_group_antirespawn([os.getpid()], proc_root=missing_proc)
        self.assertEqual(ctx.exception.code, hi_bindings.HIErr.IO)

        # Also verify real child termination works cleanly
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            start_new_session=True,
        )
        try:
            res = self.core.kill_group_antirespawn([proc.pid])
            self.assertEqual(res.survivor_count, 0)
            self.assertGreaterEqual(res.killed_count, 1)
            proc.wait(timeout=3)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)

    def test_h29_heal_unlocks_chmod_0000_dir_trap_and_removes_hidden_rogue(self) -> None:
        autostart = self.home / ".config" / "autostart"
        autostart.mkdir(parents=True)
        (autostart / "clean.desktop").write_text("[Desktop Entry]\nName=Clean\n", encoding="utf-8")

        healer = self._make_healer()
        healer.capture_baseline(sign_key=b"\x44" * 32)

        rogue = autostart / "hidden_evil.desktop"
        rogue.write_text("[Desktop Entry]\nExec=/tmp/dropper\n", encoding="utf-8")
        os.chmod(autostart, 0o000)
        self.addCleanup(lambda: autostart.exists() and os.chmod(autostart, 0o700))

        report = healer.heal("inc-h29")
        self.assertNotIn("hardlinked", str(report.failed_targets))
        self.assertTrue(stat.S_IMODE(os.lstat(autostart).st_mode) & 0o700)
        self.assertFalse(rogue.exists())
        self.assertIn(str(rogue), report.removed_rogue_files)
        self.assertTrue((autostart / "clean.desktop").exists())

    def test_h30_concurrent_dual_connection_audit_ledger(self) -> None:
        db_path = self.state / "ledger.sqlite"
        l1 = hi.AuditLedger(db_path)
        l2 = hi.AuditLedger(db_path)
        errors: list[Exception] = []

        def writer(ldg: hi.AuditLedger, tag: str) -> None:
            try:
                for i in range(40):
                    ldg.add("immune_verified", tag, idx=i)
            except Exception as exc:
                errors.append(exc)

        t1 = threading.Thread(target=writer, args=(l1, "w1"))
        t2 = threading.Thread(target=writer, args=(l2, "w2"))
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertEqual(errors, [])
        res = l1.verify_chain()
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["count"], 80)

    def test_m_imm3_shadow_refresh_no_overshoot_and_no_double_close(self) -> None:
        docs = self.home / "Documents"
        docs.mkdir()
        target = docs / "note.txt"
        target.write_bytes(b"A" * 1500)

        sj = hi_shadow.ShadowJournal(
            shadow_dir=self.state / "shadow",
            vault_dir=self.state,
            protected_roots=[docs],
            max_total_bytes=4096,
            protected_tier_ratio=0.50,  # protected_cap_bytes = 2048
            core=self.core,
        )
        self.assertTrue(sj.preserve_clean_file(target))
        self.assertEqual(sj._protected_bytes, 1500)

        # Modify target (same size 1500B) and observe _protected_bytes during copy_file_safe
        target.write_bytes(b"B" * 1500)
        os.utime(target, ns=(time.time_ns() + 1_000_000, time.time_ns() + 1_000_000))
        observed_during_copy: list[int] = []
        real_copy = self.core.copy_file_safe

        def spy_copy(*a, **kw):
            observed_during_copy.append(sj._protected_bytes)
            return real_copy(*a, **kw)

        with patch.object(self.core, "copy_file_safe", side_effect=spy_copy):
            self.assertTrue(sj.preserve_clean_file(target))
        self.assertEqual(len(observed_during_copy), 1)
        self.assertLessEqual(observed_during_copy[0], sj.protected_cap_bytes)
        self.assertEqual(sj._protected_bytes, 1500)

        # Verify ShadowJournal rollback does not double-close FD on read error
        ok, _ = sj.record_pre_write(target, "lin-dc", os.getpid(), is_new_file=False)
        self.assertTrue(ok)
        closed_fds: list[int] = []
        real_close = os.close

        def spy_close(fd: int) -> None:
            closed_fds.append(fd)
            real_close(fd)

        real_fdopen = os.fdopen

        class _BoomFile:
            def __init__(self, real_f):
                self._f = real_f

            def read(self, *_a):
                raise OSError("boom read")

            def close(self):
                self._f.close()

        with patch("os.fdopen", side_effect=lambda fd, mode: _BoomFile(real_fdopen(fd, mode))), \
             patch("os.close", side_effect=spy_close):
            rb = sj.rollback_lineage("inc-dc", "lin-dc")
        self.assertIn(str(target), rb.failed_files)
        self.assertEqual(len(closed_fds), len(set(closed_fds)))

        # Verify LiquidImmuneSentinel.save_state does not double-close FD on os.replace failure
        ml_dir = self.state / "ml"
        ml_dir.mkdir(mode=0o700)
        sent = hi_ml.LiquidImmuneSentinel(state_dir=ml_dir, sign_key=b"\x55" * 32)
        closed_ml: list[int] = []

        def spy_close_ml(fd: int) -> None:
            closed_ml.append(fd)
            real_close(fd)

        with patch("os.replace", side_effect=OSError("replace boom")), \
             patch("os.close", side_effect=spy_close_ml):
            with self.assertRaises(OSError):
                sent.checkpoint_state()
        self.assertEqual(len(closed_ml), len(set(closed_ml)))

    def test_m_imm4_cgroup_boundary_enforcement(self) -> None:
        fake_cg = self.root / "fake_cg"
        fake_cg.mkdir()
        with self.assertRaises(hi_bindings.HIBoundaryError):
            self.core.cgroup_throttle(str(fake_cg), 5000, 100000)
        with self.assertRaises(hi_bindings.HIBoundaryError):
            self.core.cgroup_freeze(str(fake_cg), True)

        cg_root = self.root / "cg_root"
        child = cg_root / "app.scope"
        child.mkdir(parents=True)
        outside = self.root / "outside_cg"
        outside.mkdir()
        reflex = hi_reflex.HomeostaticReflex(
            vault_dir=self.state / "reflex",
            cgroup_root=cg_root,
            core=self.core,
        )
        self.assertIsNone(reflex._usable_cgroup(outside))
        self.assertIsNone(reflex._usable_cgroup(cg_root))
        self.assertEqual(reflex._usable_cgroup(child), child.resolve())


if __name__ == "__main__":
    unittest.main()
