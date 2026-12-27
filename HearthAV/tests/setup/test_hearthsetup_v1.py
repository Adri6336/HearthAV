# SPDX-License-Identifier: GPL-2.0-only
"""Permanent offline regression tests for HearthSetup v1 (Session 8)."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401

import installer_tui  # noqa: E402
import installer_tui_term as term  # noqa: E402
import setup_bootloader  # noqa: E402
import setup_platform  # noqa: E402
import setup_selfprotect as sp  # noqa: E402


class TestHearthSetupSelfProtect(unittest.TestCase):
    def test_progressive_tier_monotonicity_and_ratchet(self):
        tiers = [
            sp.assess_protection_tier(env_sanitized=True).tier,
            sp.assess_protection_tier(env_sanitized=True, root_sealed=True).tier,
            sp.assess_protection_tier(env_sanitized=True, root_sealed=True, unit_confined=True).tier,
            sp.assess_protection_tier(env_sanitized=True, root_sealed=True, unit_confined=True, bpf_guarded=True).tier,
            sp.assess_protection_tier(env_sanitized=True, root_sealed=True, unit_confined=True, bpf_guarded=True, mesh_integrity=True).tier,
            sp.assess_protection_tier(env_sanitized=True, root_sealed=True, unit_confined=True, bpf_guarded=True, mesh_integrity=True, offline_rescue=True).tier,
        ]
        self.assertEqual(tiers, [0, 1, 2, 3, 4, 5])
        self.assertFalse(sp.check_monotonic_ratchet(prev_tier=3, next_tier=1).allowed)
        self.assertTrue(sp.check_monotonic_ratchet(prev_tier=3, next_tier=1, explicit_downgrade_auth=True).allowed)
        self.assertTrue(sp.check_monotonic_ratchet(prev_tier=2, next_tier=4).allowed)

    def test_environment_quarantine_strips_cargo_and_preload(self):
        clean = sp.sanitize_environment({
            "PATH": "/home/alex/.cargo/bin:/tmp:.:/usr/bin:/bin",
            "LD_PRELOAD": "/tmp/evil.so",
            "BASH_ENV": "/tmp/evil.sh",
            "PYTHONSTARTUP": "/tmp/p.py",
            "SUDO_ASKPASS": "/tmp/ask",
            "BASH_FUNC_sudo%%": "() { evil; }",
            "HOME": "/home/alex",
        })
        self.assertEqual(clean["PATH"], "/usr/bin:/bin:/usr/sbin:/sbin")
        for bad in ("LD_PRELOAD", "BASH_ENV", "PYTHONSTARTUP", "SUDO_ASKPASS", "BASH_FUNC_sudo%%"):
            self.assertNotIn(bad, clean)
        self.assertEqual(clean["HOME"], "/home/alex")

    def test_dual_gate_anti_apt_disarm_and_owner_override(self):
        # AI APT trying --purge -y non-interactively while P3 is armed -> BLOCKED
        d_apt = sp.authorize_destructive_lifecycle(
            action="purge", auto_yes=True, interactive_tty=False, env={}, armed_tier=3
        )
        self.assertFalse(d_apt.allowed)
        # Headless owner with verified out-of-band token -> ALLOWED
        tok = "owner-verified-secret-token-2026"
        d_tok = sp.authorize_destructive_lifecycle(
            action="purge", auto_yes=True, interactive_tty=False,
            env={"HEARTH_OWNER_AUTH_TOKEN": tok},
            expected_token_sha256=hashlib.sha256(tok.encode()).hexdigest(),
            armed_tier=3,
        )
        self.assertTrue(d_tok.allowed)
        # Interactive human with exact ephemeral challenge -> ALLOWED
        ch = sp.generate_ephemeral_challenge()
        d_tty = sp.authorize_destructive_lifecycle(
            action="purge", auto_yes=False, interactive_tty=True, env={},
            armed_tier=3, challenge_token=ch, challenge_response=f"PURGE {ch}",
        )
        self.assertTrue(d_tty.allowed)

    def test_maintenance_lease_bounds_and_replay_rejection(self):
        key = b"k" * 32
        now = 500_000_000_000
        lease = sp.issue_maintenance_lease(uid=1000, action="purge", now_boot_ns=now, ttl_s=60, secret_key=key)
        self.assertTrue(sp.validate_maintenance_lease(lease, uid=1000, action="purge", now_boot_ns=now + 10_000_000_000, secret_key=key))
        self.assertFalse(sp.validate_maintenance_lease(lease, uid=1000, action="purge", now_boot_ns=now + 61_000_000_000, secret_key=key))
        self.assertFalse(sp.validate_maintenance_lease(lease, uid=1000, action="update", now_boot_ns=now + 10_000_000_000, secret_key=key))
        self.assertFalse(sp.validate_maintenance_lease(lease, uid=1001, action="purge", now_boot_ns=now + 10_000_000_000, secret_key=key))

    def test_crash_safe_write_and_receipt_zero_orphan_purge(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "seal.json"
            sp.atomic_write_durable(target, b'{"gen":1}\n')
            with self.assertRaises(RuntimeError):
                sp.atomic_write_durable(target, b'{"gen":2}\n', _inject_crash_before_replace=True)
            self.assertEqual(target.read_bytes(), b'{"gen":1}\n')
            self.assertEqual([p.name for p in root.iterdir()], ["seal.json"])

            app_f = root / "app" / "hearthav"
            hist_f = root / "state" / "history.db"
            app_f.parent.mkdir()
            hist_f.parent.mkdir()
            app_f.write_bytes(b"bin")
            hist_f.write_bytes(b"db")
            rcpt = sp.build_generation_receipt(
                generation=1, uid=1000, protection_tier=3,
                app_files=[app_f], state_paths=[hist_f], purge_only_paths=[root / "state", root / "app"],
            )
            r_un = sp.execute_receipt_removal(rcpt, purge=False, root_boundary=root)
            self.assertTrue(r_un["ok"])
            self.assertFalse(app_f.exists())
            self.assertTrue(hist_f.exists())
            r_pg = sp.execute_receipt_removal(rcpt, purge=True, root_boundary=root)
            self.assertTrue(r_pg["ok"])
            self.assertFalse(hist_f.exists())


class TestHearthSetupTerminalAndPlatform(unittest.TestCase):
    def test_terminal_tiers_and_c1_bidi_sanitization(self):
        c_tc = term.detect_terminal_caps({"TERM": "xterm-256color", "COLORTERM": "truecolor", "LANG": "en_US.UTF-8"}, is_tty=True)
        c_256 = term.detect_terminal_caps({"TERM": "xterm-256color", "LANG": "en_US.UTF-8"}, is_tty=True)
        c_16 = term.detect_terminal_caps({"TERM": "xterm", "LANG": "en_US.UTF-8"}, is_tty=True)
        c_vt = term.detect_terminal_caps({"TERM": "linux", "LANG": "en_US.UTF-8"}, is_tty=True)
        c_no = term.detect_terminal_caps({"TERM": "xterm-256color", "COLORTERM": "truecolor", "NO_COLOR": "1"}, is_tty=True)
        c_c = term.detect_terminal_caps({"TERM": "xterm-256color", "LC_ALL": "C"}, is_tty=True)
        self.assertEqual((c_tc.color_tier, c_256.color_tier, c_16.color_tier, c_vt.color_tier, c_no.color_tier), ("truecolor", "256color", "16color", "16color", "none"))
        self.assertFalse(c_vt.unicode_ok)
        self.assertFalse(c_c.unicode_ok)

        hostile = "ok\x9b31mEVIL\x9d0;pwn\x9c\x1bP+q544e\x1b\\\x1b]52;c;cHdu\x07\u202ebidi\u202c\U000e0041done"
        cleaned = installer_tui._clean(hostile, True)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\x9b", cleaned)
        self.assertNotIn("\u202e", cleaned)
        self.assertNotIn("+q544e", cleaned)
        self.assertNotIn("cHdu", cleaned)
        self.assertNotIn("pwn", cleaned)

        # Ensure 256color & 16color rendering emit zero 24-bit TrueColor escapes
        st = {"mode": "install", "version": "4.1", "user": "u", "host": "h", "percent": 50, "steps": [{"title": "Step", "status": "ok"}], "activity": []}
        out_256 = "\n".join(installer_tui.render_dashboard(st, color=True, color_tier="256color", width=100, height=30))
        out_16 = "\n".join(installer_tui.render_dashboard(st, color=True, color_tier="16color", width=100, height=30))
        self.assertIsNone(re.search(r"\x1b\[(?:38|48);2;", out_256))
        self.assertIsNone(re.search(r"\x1b\[(?:38|48);[25];", out_16))

    def test_cross_distro_matrix_bls_and_battery_governor(self):
        self.assertEqual(setup_platform.detect_platform({"ID": "arch"}).package_family, "pacman")
        self.assertEqual(setup_platform.detect_platform({"ID": "endeavouros", "ID_LIKE": "arch"}).package_family, "pacman")
        self.assertEqual(setup_platform.detect_platform({"ID": "opensuse-tumbleweed"}).package_family, "zypper")
        self.assertEqual(setup_platform.detect_platform({"ID": "fedora", "VARIANT_ID": "silverblue"}, ostree_booted=True).graceful_mode, "portable-readonly")
        self.assertEqual(setup_platform.detect_platform({"ID": "nixos"}).graceful_mode, "portable-readonly")
        self.assertEqual(setup_platform.detect_platform({"ID": "debian"}, available_priv_tools=["run0"]).privilege_tool, "run0")

        pol_low = setup_platform.battery_build_policy(on_ac=False, capacity_pct=18, nproc=8)
        self.assertLessEqual(pol_low["cargo_jobs"], 2)
        self.assertGreaterEqual(pol_low["nice"], 15)

        orig = "title Arch Linux\nlinux /vmlinuz-linux\noptions root=UUID=1234 rw quiet\n"
        status, upd, state, _ = setup_bootloader._edit_bls_entry_bpf_lsm(orig, "landlock,lockdown,yama,bpf")
        self.assertEqual(status, "UPDATED")
        self.assertIn("lsm=landlock,lockdown,yama,bpf", upd)
        ch, rev = setup_bootloader._revert_bls_entry_bpf_lsm(upd, state)
        self.assertTrue(ch)
        self.assertEqual(rev, orig)

    def test_h9_redteam_regressions_rc03_to_rc16(self):
        # RC-03: strict allowlist blocks Cargo/compiler/TLS/proxy/glibc/TMPDIR hijack vars
        clean = sp.sanitize_environment({
            "RUSTC_WRAPPER": "/tmp/evil",
            "CARGO_HOME": "/tmp/cargo",
            "CC": "/tmp/cc",
            "CURL_CA_BUNDLE": "/tmp/ca.pem",
            "HTTPS_PROXY": "http://127.0.0.1:8888",
            "GLIBC_TUNABLES": "x=1",
            "TMPDIR": "/tmp/attacker",
            "LANG": "en_US.UTF-8",
        })
        for bad in ("RUSTC_WRAPPER", "CARGO_HOME", "CC", "CURL_CA_BUNDLE", "HTTPS_PROXY", "GLIBC_TUNABLES", "TMPDIR"):
            self.assertNotIn(bad, clean)
        self.assertEqual(clean["LANG"], "en_US.UTF-8")

        # RC-04 & RC-16: unprotected tier is -1; P3 uninstall fails closed on empty challenge
        self.assertEqual(sp.assess_protection_tier().tier, -1)
        self.assertFalse(sp.authorize_destructive_lifecycle(
            action="uninstall", auto_yes=False, interactive_tty=True, env={},
            armed_tier=3, challenge_token="", challenge_response="Y",
        ).allowed)
        self.assertFalse(sp.authorize_destructive_lifecycle(
            action="purge", auto_yes=True, interactive_tty=False, env={}, armed_tier=1,
        ).allowed)

        # RC-11: lease rejects float('inf'), bool, str, empty nonce, and replays
        key = b"k" * 32
        now = 10_000_000_000
        lease = sp.issue_maintenance_lease(uid=1000, action="purge", now_boot_ns=now, ttl_s=60, secret_key=key)
        self.assertFalse(sp.validate_maintenance_lease(dict(lease, expires_boot_ns=float("inf")), uid=1000, action="purge", now_boot_ns=now, secret_key=key))
        self.assertFalse(sp.validate_maintenance_lease(dict(lease, uid=True), uid=1, action="purge", now_boot_ns=now, secret_key=key))
        self.assertFalse(sp.validate_maintenance_lease(dict(lease, nonce=""), uid=1000, action="purge", now_boot_ns=now, secret_key=key))
        consumed: set[str] = set()
        self.assertTrue(sp.validate_maintenance_lease(lease, uid=1000, action="purge", now_boot_ns=now + 1000, secret_key=key, consumed_nonces=consumed))
        self.assertFalse(sp.validate_maintenance_lease(lease, uid=1000, action="purge", now_boot_ns=now + 2000, secret_key=key, consumed_nonces=consumed))

        # RC-07: O_NONBLOCK prevents FIFO hang & manifest catches extra files + parent symlinks
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fifo = root / "trap.fifo"
            os.mkfifo(fifo)
            self.assertFalse(sp.verify_regular_private_file(fifo))
            self.assertFalse(sp.verify_bootstrap_file(fifo))

            app = root / "app"
            app.mkdir(mode=0o700)
            f1 = app / "hearthav"
            f1.write_bytes(b"#!/bin/sh\necho ok\n")
            f1.chmod(0o600)
            man = sp.build_protected_runtime_manifest(app, [f1])
            self.assertTrue(sp.verify_runtime_manifest(app, man))
            # Dropped unmanifested file must fail verification
            (app / "sitecustomize.py").write_bytes(b"import os\n")
            self.assertFalse(sp.verify_runtime_manifest(app, man))

        # RC-12 & RC-15: Zalgo combining marks capped, Fp ESC stripped, Hangul filler stripped, mono/unknown TERM safe
        zalgo = "A" + ("\u0301" * 2000) + "\u3164\x1b7mid\x1b8"
        cleaned = term.sanitize_terminal_text(zalgo)
        self.assertLessEqual(len(cleaned), 10)
        self.assertNotIn("\u3164", cleaned)
        self.assertNotIn("7", cleaned)
        for mono_term in ("vt320", "vt420", "vt100-am", "unknown", "adm3a"):
            caps = term.detect_terminal_caps({"TERM": mono_term, "LANG": "en_US.UTF-8"}, is_tty=True)
            self.assertEqual(caps.color_tier, "mono")
            self.assertFalse(caps.unicode_ok)

        # RC-13: quote-aware BLS & GRUB editing preserves quoted args & strips trailing commas
        bls_q = 'title Arch\noptions root=UUID=1 foo="bar lsm=fake" lsm=landlock,yama,\n'
        st_b, upd_b, state_b, tok_b = setup_bootloader._edit_bls_entry_bpf_lsm(bls_q, "landlock,yama,bpf")
        self.assertEqual(st_b, "UPDATED")
        self.assertEqual(tok_b, "lsm=landlock,yama,bpf")
        self.assertIn('foo="bar lsm=fake"', upd_b)
        self.assertNotIn(",,", upd_b)
        # Revert still succeeds even if user appended another LSM after bpf
        mutated = upd_b.replace("lsm=landlock,yama,bpf", "lsm=landlock,yama,bpf,apparmor")
        ch_b, rev_b = setup_bootloader._revert_bls_entry_bpf_lsm(mutated, state_b)
        self.assertTrue(ch_b)
        self.assertIn("lsm=landlock,yama,apparmor", rev_b)

        # RC-14: wireless mouse (scope=Device) does not throttle desktop; USB-C PD recognized as AC; immutable distros
        with tempfile.TemporaryDirectory() as td:
            ps = Path(td)
            mouse = ps / "hidpp_battery_0"
            mouse.mkdir()
            (mouse / "type").write_text("Battery\n")
            (mouse / "scope").write_text("Device\n")
            (mouse / "status").write_text("Discharging\n")
            (mouse / "capacity").write_text("10\n")
            pwr_desk = setup_platform.read_power_supply_state(ps)
            self.assertTrue(pwr_desk["on_ac"])
            self.assertFalse(pwr_desk["has_battery"])

            usb_pd = ps / "ucsi-source-psy-0"
            usb_pd.mkdir()
            (usb_pd / "type").write_text("USB_PD\n")
            (usb_pd / "online").write_text("1\n")
            bat = ps / "BAT0"
            bat.mkdir()
            (bat / "type").write_text("Battery\n")
            (bat / "scope").write_text("System\n")
            (bat / "status").write_text("Charging\n")
            (bat / "capacity").write_text("15\n")
            pwr_pd = setup_platform.read_power_supply_state(ps)
            self.assertTrue(pwr_pd["on_ac"])

        for imm_id in ("opensuse-microos", "opensuse-aeon", "opensuse-kalpa", "bazzite", "ubuntu-core"):
            self.assertEqual(setup_platform.detect_platform({"ID": imm_id}).package_family, "atomic")
        parsed_c = setup_platform.parse_os_release_text('ID="ubuntu" # LTS\nVERSION_ID="24.04"\n')
        self.assertEqual(parsed_c["ID"], "ubuntu")
        self.assertFalse(setup_platform.detect_platform({"ID": "rhel", "VERSION_ID": "not-a-number"}).supported)
        self.assertEqual(setup_platform.select_privilege_tool(["pkexec"], prefer_graphical=False, has_display=False), "none")


if __name__ == "__main__":
    unittest.main()
