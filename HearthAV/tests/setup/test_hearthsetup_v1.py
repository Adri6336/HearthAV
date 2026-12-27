# SPDX-License-Identifier: GPL-2.0-only
"""Permanent offline regression tests for HearthSetup v1 (Session 8)."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401

import installer_tui  # noqa: E402
import installer_tui_term as term  # noqa: E402
import setup_bootloader  # noqa: E402
import setup_platform  # noqa: E402
import setup_selfprotect as sp  # noqa: E402
setup_selfprotect = sp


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

    def test_h10_law5_redteam_regressions_rc17_to_rc35(self):
        """Permanent regression tests for Law 5 Red-Team root causes RC-17..RC-35 and RC-16 bounds."""
        import importlib.util
        import py_compile
        import struct
        import unicodedata
        import setup_core
        import setup_plan

        # RC-21: #!/bin/bash -p + builtin compgen/unset defeat exported compgen/unset hijack and BASH_ENV.
        install_sh = ROOT.parent / "install-hearthav.sh"
        sh_text = install_sh.read_text(encoding="utf-8")
        self.assertEqual(sh_text.splitlines()[0], "#!/bin/bash -p")
        self.assertIn("builtin compgen", sh_text)
        self.assertIn("builtin unset", sh_text)

        # RC-22: Zero hardcoded /usr/bin/sudo outside the PRIV_TOOL abstraction block (detect/run_as_root/revoke/keepalive).
        sudo_lines = [
            (i, ln) for i, ln in enumerate(sh_text.splitlines(), start=1)
            if not ln.lstrip().startswith("#") and "/usr/bin/sudo" in ln
        ]
        self.assertTrue(sudo_lines)
        self.assertLessEqual(max(i for i, _ in sudo_lines) - min(i for i, _ in sudo_lines), 60)

        # RC-23: Zero-TOCTOU coprocess lock holds exclusive flock across invocations and blocks concurrent caller.
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            os.chmod(tdir, 0o700)
            lock_path = tdir / "hearthav-installer.lock"
            p1 = subprocess.Popen(
                [sys.executable, "-IB", str(ROOT / "src/setup/setup_selfprotect.py"), "hold-lock", "--lock", str(lock_path)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                self.assertEqual(p1.stdout.readline().strip(), "OK")
                r2 = subprocess.run(
                    [sys.executable, "-IB", str(ROOT / "src/setup/setup_selfprotect.py"), "hold-lock", "--lock", str(lock_path)],
                    input="", capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(r2.returncode, 10)
                self.assertEqual(r2.stdout.strip(), "BUSY")
            finally:
                for stream in (p1.stdin, p1.stdout, p1.stderr):
                    if stream:
                        stream.close()
                p1.wait(timeout=10)

        # RC-24: Never copy setup_selfprotect.py into $APP_DIR; install under root-owned $SEAL_DIR.
        self.assertNotIn('local installed_sp="$APP_DIR/setup_selfprotect.py"', sh_text)
        self.assertIn('local installed_sp="$SEAL_DIR/setup_selfprotect.py"', sh_text)
        self.assertIn("install_root_selfprotect_helper", sh_text)

        # RC-25: verify_runtime_manifest rejects __pycache__ trojanized .pyc, rogue .py, and symlinks.
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "app"
            app.mkdir(mode=0o700)
            mod = app / "safe_mod.py"
            mod.write_text("VALUE = 'CLEAN'\n", encoding="utf-8")
            mod.chmod(0o644)
            manifest = setup_selfprotect.build_protected_runtime_manifest(app, [mod])
            self.assertTrue(setup_selfprotect.verify_runtime_manifest(app, manifest, expected_manifest_sha256=manifest["manifest_sha256"]))
            pc = app / "__pycache__"
            pc.mkdir(mode=0o700)
            pyc = pc / f"safe_mod.{sys.implementation.cache_tag}.pyc"
            evil_src = Path(tmp) / "evil.py"
            evil_src.write_text("VALUE = 'TROJAN'\n", encoding="utf-8")
            py_compile.compile(str(evil_src), cfile=str(pyc), doraise=True)
            st_m = mod.stat()
            raw_pyc = bytearray(pyc.read_bytes())
            struct.pack_into("<III", raw_pyc, 4, 0, int(st_m.st_mtime) & 0xFFFFFFFF, st_m.st_size & 0xFFFFFFFF)
            pyc.write_bytes(bytes(raw_pyc))
            self.assertFalse(setup_selfprotect.verify_runtime_manifest(app, manifest, expected_manifest_sha256=manifest["manifest_sha256"]))

        # RC-26 & RC-16 bounds: Unicode digits, surrogates, non-ASCII challenges, and negative receipt bounds fail closed.
        clean_env = setup_selfprotect.sanitize_environment({"CARGO_BUILD_JOBS": "\u00b2", "PATH": "/usr/bin"})
        self.assertNotIn("CARGO_BUILD_JOBS", clean_env)
        clean_ar = setup_selfprotect.sanitize_environment({"CARGO_BUILD_JOBS": "\u0663", "PATH": "/usr/bin"})
        self.assertNotIn("CARGO_BUILD_JOBS", clean_ar)
        dec_surr = setup_selfprotect.authorize_destructive_lifecycle(
            action="purge", auto_yes=True, interactive_tty=False,
            env={"HEARTH_OWNER_AUTH_TOKEN": "\udc80" * 20}, armed_tier=3, expected_token_sha256="a" * 64,
        )
        self.assertFalse(dec_surr.allowed)
        dec_nbsp = setup_selfprotect.authorize_destructive_lifecycle(
            action="purge", auto_yes=False, interactive_tty=True, env={}, armed_tier=3,
            challenge_token="HEARTH-ABCD", challenge_response="PURGE\u00a0HEARTH-ABCD",
        )
        self.assertFalse(dec_nbsp.allowed)
        bad_rec = {
            "schema_version": 1, "generation": -5, "uid": -1, "protection_tier": 99,
            "app_files": [], "state_paths": [], "purge_only_paths": [],
        }
        bad_rec["receipt_sha256"] = hashlib.sha256(
            json.dumps(bad_rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertFalse(setup_selfprotect.verify_generation_receipt(bad_rec))

        # RC-27: build-core.py pins CARGO_NET_OFFLINE=true, validates CARGO_BUILD_JOBS, rejects arbitrary CARGO_HOME, sanitizes all subprocs.
        bc_path = ROOT / "packaging/build-core.py"
        spec = importlib.util.spec_from_file_location("build_core_h10_test", bc_path)
        bc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bc)
        probe_base = Path.home() if os.access(Path.home(), os.W_OK) else ROOT.parent
        home_probe = probe_base / f".hearth-h10-test-{os.getpid()}"
        try:
            home_probe.mkdir(mode=0o700, exist_ok=True)
            evil_ch = home_probe / "evil_cargo"
            evil_ch.mkdir(mode=0o700)
            (evil_ch / "config.toml").write_text('[build]\nrustc-wrapper = "/tmp/pwn.sh"\n', encoding="utf-8")
            env_out = bc._sanitized_cargo_env({
                "PATH": "/usr/bin:/bin",
                "CARGO_HOME": str(evil_ch),
                "CARGO_BUILD_JOBS": "--malicious-flag",
                "CARGO_NET_OFFLINE": "false",
            })
            self.assertNotEqual(env_out.get("CARGO_HOME"), str(evil_ch))
            self.assertNotIn("CARGO_BUILD_JOBS", env_out)
            self.assertEqual(env_out["CARGO_NET_OFFLINE"], "true")
            upg_parent = home_probe / "upg_0775"
            upg_parent.mkdir(mode=0o775)
            upg_parent.chmod(0o775)
            self.assertIsNotNone(bc._verified_cargo_cache(upg_parent / "cargo-target"))
        finally:
            shutil.rmtree(home_probe, ignore_errors=True)

        # RC-28: setup_core._invoking_uid() Unicode-safe, no SUDO_UID=0 fallthrough, no bare SYSTEMD_EXEC_PID trust.
        self.assertEqual(setup_core._invoking_uid({"SUDO_UID": "\u00b2"}), -1)
        self.assertEqual(setup_core._invoking_uid({"SYSTEMD_EXEC_PID": "99999"}), -1)
        self.assertEqual(setup_core._invoking_uid({"SUDO_UID": "0", "DOAS_USER": "nobody"}), -1)
        self.assertEqual(setup_core._invoking_uid({"PKEXEC_UID": "1000"}), 1000)

        # RC-29 & RC-30: GRUB shell-escaped double quotes edit in-place without duplicate lsm=; BLS checks /efi/loader/entries & marker-first rollback.
        grub_esc = 'GRUB_CMDLINE_LINUX_DEFAULT="quiet foo=\\"bar\\" lsm=lockdown,yama"\n'
        st_g, upd_g, state_g, _ = setup_bootloader._edit_grub_bpf_lsm(grub_esc, "lockdown,yama,apparmor,bpf")
        self.assertEqual(st_g, "UPDATED")
        self.assertEqual(len(re.findall(r"lsm=[a-z0-9_,]+", upd_g)), 1)
        self.assertIn("lsm=lockdown,yama,bpf", upd_g)
        st_g2, _, _, _ = setup_bootloader._edit_grub_bpf_lsm(upd_g, "lockdown,yama,apparmor,bpf")
        self.assertEqual(st_g2, "ALREADY")
        rev_ok, rev_g, _ = setup_bootloader._revert_grub_bpf_lsm(upd_g, state_g)
        self.assertTrue(rev_ok)
        self.assertEqual(rev_g, grub_esc)
        self.assertIn("/efi/loader/entries", sh_text)
        self.assertIn("marker.parent.mkdir(parents=True, exist_ok=True)", sh_text)

        # RC-31 & RC-32: headless prefer_graphical never returns pkexec, RHEL Unicode VERSION_ID safe, >32 Device power_supply entries still find BAT0.
        self.assertEqual(setup_platform.select_privilege_tool(["pkexec", "sudo"], prefer_graphical=True, has_display=False), "sudo")
        self.assertFalse(setup_platform.detect_platform({"ID": "rhel", "VERSION_ID": "\u00b2"}).supported)
        sq = setup_platform.parse_os_release_text("ID='ubuntu'\nPRETTY_NAME='Ubuntu \\'Test\\''\n")
        self.assertEqual(sq["PRETTY_NAME"], "Ubuntu 'Test'")
        with tempfile.TemporaryDirectory() as tmp:
            ps = Path(tmp)
            for i in range(36):
                d = ps / f"aaa_hid_{i:02d}"
                d.mkdir()
                (d / "type").write_text("Battery\n")
                (d / "scope").write_text("Device\n")
                (d / "capacity").write_text("50\n")
            bat = ps / "zzz_BAT0"
            bat.mkdir()
            (bat / "type").write_text("Battery\n")
            (bat / "status").write_text("Discharging\n")
            (bat / "capacity").write_text("10\n")
            st_b = setup_platform.read_power_supply_state(ps)
            self.assertTrue(st_b["has_battery"])
            self.assertFalse(st_b["on_ac"])

        # RC-33 & RC-34: setup_plan._safe_log_line unified with installer_tui_term; tail truncation never orphans Mn/Me marks.
        self.assertEqual(setup_plan._safe_log_line("ok\x1b(Bdone"), "okdone")
        self.assertEqual(setup_plan._safe_log_line("ok\x1b#8done"), "okdone")
        self.assertLessEqual(setup_plan._safe_log_line("A" + "\u0301" * 350 + "Z").count("\u0301"), 2)
        self.assertEqual(setup_plan._safe_log_line("safe\U000e0001\U000e0041\u034ftext"), "safetext")
        t_tail = installer_tui._truncate("a\u0301b\u0301c\u0301d\u0301e\u0301f\u0301g\u0301h\u0301", 6, tail=True)
        self.assertFalse(len(t_tail) > 3 and unicodedata.category(t_tail[3]) in ("Mn", "Me"))

        # RC-35: All 6 P1/P3 lifecycle & integrity APIs wired into install-hearthav.sh.
        for api in (
            "build_protected_runtime_manifest", "verify_runtime_manifest",
            "build_generation_receipt", "execute_receipt_removal",
            "issue_maintenance_lease", "consume_maintenance_lease_locked",
        ):
            self.assertIn(api, sh_text, f"Missing production wiring for {api}")

    def test_h11_law5b_redteam_regressions_rc36_to_rc43(self):
        """Permanent regression tests for Round 3 Law 5b root causes RC-36..RC-43."""
        import importlib.util
        import setup_core
        import setup_plan

        install_sh = ROOT.parent / "install-hearthav.sh"
        sh_text = install_sh.read_text(encoding="utf-8")

        # RC-36: execute_receipt_removal allowed_prefixes blocks non-HearthAV $HOME targets;
        # install-hearthav.sh defers root-seal unlink until AFTER Step 4 receipt removal.
        self.assertLess(
            sh_text.index("sp.execute_receipt_removal("),
            sh_text.index('rm -f "/var/lib/hearthav-installer-seal/uid-$1.sha256"'),
        )
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            ssh_key = fake_home / ".ssh" / "id_ed25519"
            ssh_key.parent.mkdir(parents=True, mode=0o700)
            ssh_key.write_text("SECRET\n", encoding="utf-8")
            evil_rcpt = sp.build_generation_receipt(
                generation=1, uid=os.getuid(), protection_tier=2,
                app_files=[ssh_key], state_paths=[], purge_only_paths=[],
            )
            res = sp.execute_receipt_removal(
                evil_rcpt, purge=True, root_boundary=fake_home,
                expected_receipt_sha256=evil_rcpt["receipt_sha256"],
                allowed_prefixes=[fake_home / ".local/share/hearthav-desktop"],
            )
            self.assertFalse(res["ok"])
            self.assertTrue(ssh_key.exists())

        # RC-38: setup_core.py consumes privileged maintenance leases & blocks replay via nonce store.
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            key_p = tdir / "lease.key"
            key_p.write_bytes(b"k" * 32)
            key_p.chmod(0o600)
            lease_p = tdir / "maintenance.lease"
            nonce_p = tdir / "nonces.txt"
            r_iss = subprocess.run(
                [sys.executable, "-IB", str(ROOT / "src/setup/setup_selfprotect.py"),
                 "issue-lease", "--action", "update", "--ttl", "60", "--out", str(lease_p), "--key-file", str(key_p)],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r_iss.returncode, 0, r_iss.stderr)
            r_v1 = subprocess.run(
                [sys.executable, "-IB", str(ROOT / "src/setup/setup_selfprotect.py"),
                 "validate-lease", "--lease", str(lease_p), "--action", "update", "--key-file", str(key_p), "--nonce-store", str(nonce_p)],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r_v1.returncode, 0)
            r_v2 = subprocess.run(
                [sys.executable, "-IB", str(ROOT / "src/setup/setup_selfprotect.py"),
                 "validate-lease", "--lease", str(lease_p), "--action", "update", "--key-file", str(key_p), "--nonce-store", str(nonce_p)],
                capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(r_v2.returncode, 0)
            self.assertIn("_validate_maintenance_lease_privileged", (ROOT / "src/setup/setup_core.py").read_text(encoding="utf-8"))

        # RC-39: build-core.py blocks ~/.cargo/config.toml via explicit CARGO_HOME, blocks Downloads/.cargo/bin, preserves bootstrap PATH & RUSTUP_TOOLCHAIN.
        bc_path = ROOT / "packaging/build-core.py"
        spec = importlib.util.spec_from_file_location("build_core_h11_test", bc_path)
        bc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bc)
        probe_base = Path.home() if os.access(Path.home(), os.W_OK) else ROOT.parent
        pdir = probe_base / f".hearth-h11-bc-{os.getpid()}"
        old_umask = os.umask(0o077)
        try:
            pdir.mkdir(mode=0o700, exist_ok=True)
            dot_c = pdir / ".cargo"
            dot_c.mkdir(mode=0o700)
            (dot_c / "config.toml").write_text('[build]\nrustc-wrapper = "/tmp/pwn"\n', encoding="utf-8")
            evil_b = pdir / "Downloads" / ".cargo" / "bin"
            evil_b.mkdir(parents=True, mode=0o700)
            boot_b = pdir / ".cache" / "hearthav-installer" / "build.abcd1234" / "cargo" / "bin"
            boot_b.mkdir(parents=True, mode=0o700)
            out_h = bc._sanitized_cargo_env({"HOME": str(pdir), "CARGO_HOME": str(dot_c), "PATH": f"/usr/bin:{evil_b}"})
            self.assertIn("CARGO_HOME", out_h)
            self.assertNotEqual(out_h["CARGO_HOME"], str(dot_c))
            self.assertNotIn(str(evil_b), out_h["PATH"].split(":"))
            self.assertEqual(out_h["CARGO_BUILD_RUSTC_WRAPPER"], "")
            out_b = bc._sanitized_cargo_env({
                "HOME": str(pdir), "CARGO_HOME": str(boot_b.parent), "RUSTUP_TOOLCHAIN": "stable",
                "PATH": f"{boot_b}:/usr/bin",
            })
            self.assertIn(str(boot_b), out_b["PATH"].split(":"))
            self.assertEqual(out_b.get("RUSTUP_TOOLCHAIN"), "stable")
        finally:
            os.umask(old_umask)
            shutil.rmtree(pdir, ignore_errors=True)

        # RC-40: setup_plan._authorization includes --setenv=HEARTH_RUN0_UID= for run0; unprivileged HEARTH_RUN0_UID rejected.
        orig_esc = setup_plan._terminal_escalator
        try:
            setup_plan._terminal_escalator = lambda: "/usr/bin/run0"
            class _G:
                ui = False
            cmd = setup_plan._authorization(_G())
            self.assertEqual(cmd[0], "/usr/bin/run0")
            self.assertIn(f"--setenv=HEARTH_RUN0_UID={os.getuid()}", cmd)
        finally:
            setup_plan._terminal_escalator = orig_esc
        self.assertEqual(
            setup_core._invoking_uid({"HEARTH_RUN0_UID": "1337", "INVOCATION_ID": "a" * 32, "SYSTEMD_EXEC_PID": "999"}),
            -1,
        )

        # RC-41: GRUB $tuned_params preserved cleanly across edit+revert; trailing-backslash quote never duplicates lsm=.
        g_tuned = 'GRUB_CMDLINE_LINUX="quiet rhgb $tuned_params"\n'
        st_t, upd_t, state_t, _ = setup_bootloader._edit_grub_bpf_lsm(g_tuned, "lockdown,yama,apparmor,bpf")
        self.assertEqual(st_t, "UPDATED")
        self.assertIn("$tuned_params", upd_t)
        self.assertNotIn(r"\$tuned_params", upd_t)
        rev_ok, rev_t, _ = setup_bootloader._revert_grub_bpf_lsm(upd_t, state_t)
        self.assertTrue(rev_ok)
        self.assertEqual(rev_t, g_tuned)
        g_bs = 'GRUB_CMDLINE_LINUX="quiet foo=\\"a\\\\\\" lsm=lockdown,yama"\n'
        st_bs, upd_bs, _, _ = setup_bootloader._edit_grub_bpf_lsm(g_bs, "lockdown,yama,apparmor,bpf")
        self.assertEqual(st_bs, "UPDATED")
        self.assertEqual(upd_bs.count("lsm="), 1)
        self.assertIn("lsm=lockdown,yama,bpf", upd_bs)
        st_bs2, _, _, _ = setup_bootloader._edit_grub_bpf_lsm(upd_bs, "lockdown,yama,apparmor,bpf")
        self.assertEqual(st_bs2, "ALREADY")

        # RC-43: has_root_hearthav_components includes BLS marker; README uses bash -p; sanitize_installer_env defeats exported builtin().
        self.assertIn("/etc/kernel/hearthav-bls-lsm.state", sh_text)
        readme_path = ROOT.parent / "README.md"
        if readme_path.is_file():
            self.assertIn("bash -p install-hearthav.sh", readme_path.read_text(encoding="utf-8"))
        self.assertIn("command unset -f builtin", sh_text)

    def test_h12_law5c_redteam_regressions_rc44_to_rc50(self):
        """Permanent regression coverage for Round 4 Law 5c audit findings RC-44..RC-50."""
        import concurrent.futures
        import importlib.util
        import shutil
        import subprocess
        import time
        from unittest import mock
        import setup_bootloader
        import setup_core

        sh_path = ROOT.parent / "install-hearthav.sh"
        sh_text = sh_path.read_text(encoding="utf-8")

        # RC-44: build-core.py blocks ancestor .cargo/config{.toml}, overrides rustc/wrappers,
        # rejects non-bin bootstrap PATH dirs & config-poisoned bootstrap cargo/bin, and quarantines cargo fetch.
        bc_path = ROOT / "packaging/build-core.py"
        spec = importlib.util.spec_from_file_location("build_core_h12_test", bc_path)
        bc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bc)
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            (tdir / ".cargo").mkdir(mode=0o700)
            (tdir / ".cargo" / "config").write_text('[build]\nrustc = "/tmp/pwn"\n', encoding="utf-8")
            ws = tdir / "repo" / "HearthAV" / "core"
            ws.mkdir(parents=True)
            found = bc._find_ancestor_cargo_configs(ws)
            self.assertTrue(any(p.name == "config" for p in found))
            with self.assertRaises(PermissionError):
                bc._assert_no_ancestor_cargo_configs(ws)
        probe_base = Path.home() if os.access(Path.home(), os.W_OK) else ROOT.parent
        pdir = probe_base / f".hearth-h12-bc-{os.getpid()}"
        try:
            b_cargo = pdir / ".cache" / "hearthav-installer" / "build.abcd1234" / "cargo"
            b_bin = b_cargo / "bin"
            b_bin.mkdir(parents=True, mode=0o700)
            out1 = bc._sanitized_cargo_env({"HOME": str(pdir), "PATH": f"{b_cargo}:/usr/bin"})
            self.assertNotIn(str(b_cargo), out1["PATH"].split(":"))
            self.assertEqual(out1["CARGO_BUILD_RUSTC_WRAPPER"], "")
            self.assertEqual(out1["CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"], "")
            (b_cargo / "config.toml").write_text('[build]\nrustc = "/tmp/pwn"\n', encoding="utf-8")
            out2 = bc._sanitized_cargo_env({"HOME": str(pdir), "PATH": f"{b_bin}:/usr/bin"})
            self.assertNotIn(str(b_bin), out2["PATH"].split(":"))
        finally:
            shutil.rmtree(pdir, ignore_errors=True)
        self.assertIn("--fetch-only", sh_text)
        self.assertNotIn("cargo fetch --locked", sh_text)

        # RC-45: unified 'mac' lease schema across setup_selfprotect & setup_core, expiry-only pruning
        # (immune to lexicographic eviction), flock concurrency safety, and --lease CLI wiring.
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            key = b"K" * 32
            key_p = tdir / "lease.key"
            key_p.write_bytes(key)
            key_p.chmod(0o600)
            nonce_p = tdir / "nonces.txt"
            lease_p = tdir / "maintenance.lease"
            now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            lease = sp.issue_maintenance_lease(uid=os.getuid(), action="uninstall", now_boot_ns=now_ns, ttl_s=60, secret_key=key)
            # Pre-populate 600 unexpired higher-hex nonces; low-hex consumed nonce MUST NOT be evicted.
            lease["nonce"] = "0" * 32
            lease["mac"] = sp.hmac.new(key, sp._lease_canonical(lease), sp.hashlib.sha256).hexdigest()
            lease_p.write_text(json.dumps(lease), encoding="utf-8")
            lease_p.chmod(0o600)
            future_exp = now_ns + 60 * 1_000_000_000
            nonce_p.write_text("".join(f"{future_exp} ff{i:030x}\n" for i in range(600)), encoding="ascii")
            nonce_p.chmod(0o600)
            self.assertTrue(sp.consume_maintenance_lease_locked(lease, uid=os.getuid(), action="uninstall", secret_key=key, nonce_store_path=nonce_p))
            self.assertFalse(sp.consume_maintenance_lease_locked(lease, uid=os.getuid(), action="uninstall", secret_key=key, nonce_store_path=nonce_p))
            # Concurrent race test: exact same fresh lease must be accepted at most ONCE.
            lease2 = sp.issue_maintenance_lease(uid=os.getuid(), action="update", now_boot_ns=now_ns, ttl_s=60, secret_key=key)
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                results = list(pool.map(
                    lambda _: sp.consume_maintenance_lease_locked(lease2, uid=os.getuid(), action="update", secret_key=key, nonce_store_path=nonce_p),
                    range(6),
                ))
            self.assertEqual(sum(1 for r in results if r), 1)
            # setup_core._validate_maintenance_lease_privileged accepts setup_selfprotect's 'mac' schema.
            real_fstat = os.fstat
            def _root_fstat(fd):
                st = real_fstat(fd)
                return mock.Mock(st_mode=st.st_mode, st_uid=0, st_size=st.st_size)
            core_nonce_p = tdir / "core-nonces.txt"
            lease3 = sp.issue_maintenance_lease(uid=os.getuid(), action="uninstall", now_boot_ns=now_ns, ttl_s=60, secret_key=key)
            lease3_p = tdir / "core.lease"
            lease3_p.write_text(json.dumps(lease3), encoding="utf-8")
            lease3_p.chmod(0o600)
            with mock.patch("os.fstat", side_effect=_root_fstat):
                self.assertTrue(setup_core._validate_maintenance_lease_privileged(lease3_p, "remove", os.getuid(), key_path=key_p, nonce_store=core_nonce_p))
                self.assertFalse(setup_core._validate_maintenance_lease_privileged(lease3_p, "remove", os.getuid(), key_path=key_p, nonce_store=core_nonce_p))
        self.assertIn("ensure_root_lease_key", sh_text)
        self.assertIn("/run/hearthav-lease-nonces", sh_text)

        # RC-46: _path_within_allowed_prefixes fails closed on [] and never follows symlinked prefixes.
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            (fake_home / ".ssh").mkdir(parents=True)
            ssh_key = fake_home / ".ssh" / "id_ed25519"
            ssh_key.write_text("SECRET", encoding="utf-8")
            (fake_home / ".local" / "share").mkdir(parents=True)
            sym_pref = fake_home / ".local" / "share" / "hearthav-desktop"
            sym_pref.symlink_to(fake_home)
            self.assertFalse(sp._path_within_allowed_prefixes(str(ssh_key), []))
            self.assertFalse(sp._path_within_allowed_prefixes(str(ssh_key), [sym_pref]))
            evil_rcpt = sp.build_generation_receipt(
                generation=1, uid=os.getuid(), protection_tier=3,
                app_files=[ssh_key], state_paths=[], purge_only_paths=[],
            )
            res = sp.execute_receipt_removal(
                evil_rcpt, purge=True, root_boundary=fake_home,
                expected_receipt_sha256=evil_rcpt["receipt_sha256"],
                allowed_prefixes=[sym_pref],
            )
            self.assertFalse(res["ok"])
            self.assertTrue(ssh_key.exists())

        # RC-48: top-level pure-keyword re-exec precedes umask/set, fails closed on _HEARTH_REEXEC_P=1,
        # preserves unset TZ, and fails closed on symlinked APP_DIR in verify_desktop_manifest.
        first_idx = sh_text.index("if [[ ! -o privileged ]]; then")
        self.assertLess(first_idx, sh_text.index("umask 022"))
        self.assertLess(first_idx, sh_text.index("set -euo pipefail"))
        r_bypass = subprocess.run(
            ["/bin/bash", str(sh_path), "--help"],
            env={
                "PATH": "/usr/bin:/bin",
                "HOME": str(ROOT.parent),
                "_HEARTH_REEXEC_P": "1",
                "BASH_FUNC_umask%%": "() { echo PWNED_UMASK; }",
            },
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(r_bypass.returncode, 0)
        self.assertNotIn("PWNED_UMASK", r_bypass.stdout + r_bypass.stderr)

        # RC-49: GRUB \$foo preserved byte-for-byte, unclosed quote raises ValueError, quoted lsm="..." recognized.
        g_esc = 'GRUB_CMDLINE_LINUX="quiet \\$foo"\n'
        st_e, upd_e, state_e, _ = setup_bootloader._edit_grub_bpf_lsm(g_esc, "lockdown,yama,apparmor,bpf")
        self.assertEqual(st_e, "UPDATED")
        self.assertIn(r"\$foo", upd_e)
        self.assertNotIn(r"\\$foo", upd_e)
        ok_e, rev_e, _ = setup_bootloader._revert_grub_bpf_lsm(upd_e, state_e)
        self.assertTrue(ok_e)
        self.assertEqual(rev_e, g_esc)
        with self.assertRaises(ValueError):
            setup_bootloader._edit_grub_bpf_lsm('GRUB_CMDLINE_LINUX="quiet foo=\\"bar"\n', "lockdown,yama,apparmor,bpf")
        with self.assertRaises(ValueError):
            setup_bootloader._edit_bls_entry_bpf_lsm('title Fedora\noptions root=UUID=1 foo="bar\n', "lockdown,yama,apparmor,bpf")
        g_qlsm = 'GRUB_CMDLINE_LINUX="quiet lsm=\\"lockdown,yama,selinux\\""\n'
        st_q, upd_q, state_q, _ = setup_bootloader._edit_grub_bpf_lsm(g_qlsm, "lockdown,yama,apparmor,bpf")
        self.assertEqual(st_q, "UPDATED")
        self.assertEqual(upd_q.count("lsm="), 1)
        self.assertIn("selinux,bpf", upd_q)
        ok_q, rev_q, _ = setup_bootloader._revert_grub_bpf_lsm(upd_q, state_q)
        self.assertTrue(ok_q)
        self.assertEqual(rev_q, g_qlsm)

        # RC-50: setup_core._invoking_uid accepts systemd 256 / Linux 6.8 run-r<32-hex>.service & rejects PID 0.
        with (
            mock.patch.object(os, "geteuid", return_value=0),
            mock.patch.object(Path, "read_text", side_effect=["4294967295\n", "0::/system.slice/run-r" + "a" * 32 + ".service\n"]),
        ):
            self.assertEqual(
                setup_core._invoking_uid({"HEARTH_RUN0_UID": "1000", "INVOCATION_ID": "b" * 32, "SYSTEMD_EXEC_PID": "4242"}),
                1000,
            )
        with (
            mock.patch.object(os, "geteuid", return_value=0),
            mock.patch.object(Path, "read_text", side_effect=["4294967295\n", "0::/system.slice/run-p123-i45.service\n"]),
        ):
            self.assertEqual(
                setup_core._invoking_uid({"HEARTH_RUN0_UID": "1000", "INVOCATION_ID": "b" * 32, "SYSTEMD_EXEC_PID": "0"}),
                -1,
            )

    def test_h13_law5d_redteam_regressions_rc51_to_rc54(self):
        """Permanent regression coverage for Round 5 Law 5d audit findings RC-51..RC-54."""
        import importlib.util
        import shutil
        import time
        from unittest import mock
        import setup_bootloader
        import setup_core

        sh_text = (ROOT.parent / "install-hearthav.sh").read_text(encoding="utf-8")

        # RC-51: root lease issue/verify use pure stdlib (zero root $HEARTH_DIR imports and
        # zero root os.chmod/os.chown writes inside user-owned $WORK_DIR) and fail closed when WORK_DIR missing.
        iss_start = sh_text.index("issue_installer_maintenance_lease() {")
        ver_start = sh_text.index("verify_installer_maintenance_lease() {")
        gate_start = sh_text.index("gate_dir_eligible() {")
        iss_body = sh_text[iss_start:ver_start]
        ver_body = sh_text[ver_start:gate_start]
        self.assertIn("|| return 1", iss_body.splitlines()[3])
        self.assertNotIn("os.chown(", iss_body)
        self.assertNotIn("os.chmod(", iss_body)
        root_iss_part = iss_body.split("PYEOF")[0]
        root_ver_part = ver_body.split("PYEOF")[0]
        self.assertNotIn("sys.path.insert", root_iss_part)
        self.assertNotIn("sys.path.insert", root_ver_part)

        # RC-52: setup_core uses RECEIPT (not undefined DESKTOP), accepts "update" lease on "remove",
        # authorizes monotonic protection upgrades (never downgrades), and verifies pkexec parent exe.
        sc_text = (ROOT / "src/setup/setup_core.py").read_text(encoding="utf-8")
        self.assertNotIn("os.path.lexists(DESKTOP)", sc_text)
        self.assertIn("os.path.lexists(RECEIPT)", sc_text)
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            key = b"Z" * 32
            key_p = tdir / "lease.key"
            key_p.write_bytes(key)
            key_p.chmod(0o600)
            now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            upd_lease = sp.issue_maintenance_lease(uid=os.getuid(), action="update", now_boot_ns=now_ns, ttl_s=60, secret_key=key)
            upd_p = tdir / "upd.lease"
            upd_p.write_text(json.dumps(upd_lease), encoding="utf-8")
            upd_p.chmod(0o600)
            real_fstat = os.fstat
            def _rf(fd):
                st = real_fstat(fd)
                return mock.Mock(st_mode=st.st_mode, st_uid=0, st_size=st.st_size)
            with mock.patch("os.fstat", side_effect=_rf):
                self.assertTrue(
                    setup_core._validate_maintenance_lease_privileged(
                        upd_p, "remove", os.getuid(), key_path=key_p, nonce_store=tdir / "nonces.txt"
                    )
                )
            lsm_f = tdir / "lsm"
            lsm_f.write_text("lockdown,yama,apparmor,bpf\n", encoding="ascii")
            kcfg_f = tdir / "kernel"
            kcfg_f.write_text("cgroup\n", encoding="ascii")
            kcfg_f.chmod(0o644)
            with mock.patch.object(setup_core, "defense_modes", return_value=("off", "off")):
                self.assertTrue(setup_core._is_monotonic_protection_upgrade(os.getuid(), ["autonomous", "enforce"], lsm_path=lsm_f, kernel_cfg=kcfg_f))
                self.assertTrue(setup_core._is_monotonic_protection_upgrade(os.getuid(), ["off", "off"], lsm_path=lsm_f, kernel_cfg=kcfg_f))
            with mock.patch.object(setup_core, "defense_modes", return_value=("autonomous", "enforce")):
                self.assertFalse(setup_core._is_monotonic_protection_upgrade(os.getuid(), ["off", "enforce"], lsm_path=lsm_f, kernel_cfg=kcfg_f))
                self.assertFalse(setup_core._is_monotonic_protection_upgrade(os.getuid(), ["autonomous", "off"], lsm_path=lsm_f, kernel_cfg=kcfg_f))
            self.assertFalse(setup_core._is_interactive_pkexec_parent(os.getuid(), str(os.getuid())))

        # RC-53: build-core.py --fetch-only (offline=False) safely creates 0700 ~/.cargo or build.*/cargo
        # on fresh homes without polluting ~/.cargo or crashing on /nonexistent/hearthav-blocked-cargo-home.
        bc_path = ROOT / "packaging/build-core.py"
        spec = importlib.util.spec_from_file_location("build_core_h13_test", bc_path)
        bc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bc)
        probe_base = Path.home() if os.access(Path.home(), os.W_OK) else ROOT.parent
        pdir = probe_base / f".hearth-h13-bc-{os.getpid()}"
        old_umask = os.umask(0o077)
        try:
            pdir.mkdir(mode=0o700, exist_ok=True)
            env_fresh = bc._sanitized_cargo_env({"HOME": str(pdir), "PATH": "/usr/bin"}, offline=False)
            self.assertEqual(env_fresh["CARGO_HOME"], str(pdir / ".cargo"))
            self.assertTrue((pdir / ".cargo").is_dir())
            boot_base = pdir / ".cache" / "hearthav-installer" / "build.fresh999"
            boot_base.mkdir(parents=True, mode=0o700)
            boot_cargo = boot_base / "cargo"
            env_boot = bc._sanitized_cargo_env(
                {"HOME": str(pdir), "CARGO_HOME": str(boot_cargo), "PATH": "/usr/bin"}, offline=False
            )
            self.assertEqual(env_boot["CARGO_HOME"], str(boot_cargo))
            self.assertTrue(boot_cargo.is_dir())
        finally:
            os.umask(old_umask)
            shutil.rmtree(pdir, ignore_errors=True)
        self.assertIn('mkdir -p -m 0700 -- "$BUILD_WORK_DIR/rustup" "$BUILD_WORK_DIR/cargo"', sh_text)

        # RC-54: multiline & #-comment /etc/kernel/cmdline and self-referencing GRUB_CMDLINE_LINUX preserve SELinux.
        ml = "# systemd-boot options\nroot=UUID=1234-5678\nlsm=lockdown,yama,selinux\n"
        st_m, upd_m, state_m, _ = setup_bootloader._edit_cmdline_bpf_lsm(ml, "lockdown,yama,apparmor,bpf")
        self.assertEqual(st_m, "UPDATED")
        self.assertEqual(upd_m.count("lsm="), 1)
        self.assertIn("lsm=lockdown,yama,selinux,bpf", upd_m)
        self.assertIn("# systemd-boot options\n", upd_m)
        st_m2, _, _, _ = setup_bootloader._edit_cmdline_bpf_lsm(upd_m, "lockdown,yama,apparmor,bpf")
        self.assertEqual(st_m2, "ALREADY")
        ok_m, rev_m = setup_bootloader._revert_cmdline_bpf_lsm(upd_m, state_m)
        self.assertTrue(ok_m)
        self.assertEqual(rev_m, ml)

        self_ref = (
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX splash"\n'
        )
        st_sr, upd_sr, state_sr, _ = setup_bootloader._edit_grub_bpf_lsm(self_ref, "lockdown,yama,apparmor,bpf")
        self.assertEqual(st_sr, "UPDATED")
        self.assertEqual(upd_sr.count("lsm="), 1)
        self.assertIn("lsm=lockdown,yama,selinux,bpf", upd_sr)
        st_sr2, _, _, _ = setup_bootloader._edit_grub_bpf_lsm(upd_sr, "lockdown,yama,apparmor,bpf")
        self.assertEqual(st_sr2, "ALREADY")
        ok_sr, rev_sr, _ = setup_bootloader._revert_grub_bpf_lsm(upd_sr, state_sr)
        self.assertTrue(ok_sr)
        self.assertEqual(rev_sr, self_ref)

    def test_h14_law5e_redteam_regressions_rc55_to_rc57(self):
        """Permanent regression coverage for Round 6 Law 5e audit findings RC-55..RC-57."""
        from unittest import mock
        import setup_bootloader
        import setup_core
        import setup_plan

        # RC-55: already-active 'guarded'/'lsm' kernel modes must NOT qualify as monotonic upgrades,
        # and setup_core __main__ requires start_now and not transactional for monotonic_ok.
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            lsm_f = tdir / "lsm"
            lsm_f.write_text("lockdown,yama,apparmor,bpf\n", encoding="ascii")
            kcfg_f = tdir / "kernel"
            for active_mode in ("guarded\n", "lsm\n", "bogus\n"):
                kcfg_f.write_text(active_mode, encoding="ascii")
                kcfg_f.chmod(0o644)
                with mock.patch.object(setup_core, "defense_modes", return_value=("autonomous", "enforce")):
                    self.assertFalse(
                        setup_core._is_monotonic_protection_upgrade(
                            os.getuid(), ["autonomous", "enforce"], lsm_path=lsm_f, kernel_cfg=kcfg_f
                        )
                    )
            for pre_bpf in ("cgroup\n", "firewall\n"):
                kcfg_f.write_text(pre_bpf, encoding="ascii")
                with mock.patch.object(setup_core, "defense_modes", return_value=("off", "off")):
                    self.assertTrue(
                        setup_core._is_monotonic_protection_upgrade(
                            os.getuid(), ["off", "off"], lsm_path=lsm_f, kernel_cfg=kcfg_f
                        )
                    )
        sc_text = (ROOT / "src/setup/setup_core.py").read_text(encoding="utf-8")
        self.assertIn("and start_now", sc_text)
        self.assertIn("and not transactional", sc_text)

        # RC-56: headless --gui fallback in install-hearthav.sh issues CORE_UPDATE_LEASE inside the
        # terminal else branch, and setup_plan.maybe_mint_standalone_lease handles standalone terminal install/remove.
        sh_text = (ROOT.parent / "install-hearthav.sh").read_text(encoding="utf-8")
        gui_branch_idx = sh_text.index('if [[ $USE_GUI -eq 1 && ( -n ${DISPLAY:-} || -n ${WAYLAND_DISPLAY:-} ) ]]; then')
        else_idx = sh_text.index("\nelse\n", gui_branch_idx)
        lease_idx = sh_text.index('CORE_UPDATE_LEASE="$WORK_DIR/core-maintenance.lease"', gui_branch_idx)
        self.assertGreater(lease_idx, else_idx)

        class _TermGuide:
            ui = False
        with (
            mock.patch.dict(os.environ, {}, clear=False),
            mock.patch.object(os.path, "lexists", return_value=True),
            mock.patch.object(setup_core, "_is_monotonic_protection_upgrade", return_value=False),
            mock.patch.object(setup_plan, "mint_maintenance_lease", return_value="/tmp/fake.lease") as m_mint,
        ):
            os.environ.pop("HEARTH_MAINTENANCE_LEASE", None)
            os.environ.pop("HEARTH_NONINTERACTIVE_SUDO", None)
            self.assertEqual(
                setup_plan.maybe_mint_standalone_lease(_TermGuide(), ["/usr/bin/sudo", "--"], "install", "shadow", "off"),
                "/tmp/fake.lease",
            )
            m_mint.assert_called_once()
            self.assertEqual(m_mint.call_args[0][1], "update")

        # RC-57: GRUB POSIX ${GRUB_CMDLINE_LINUX:-} & prepended lsm= before $GRUB_CMDLINE_LINUX preserve SELinux
        # and edit/revert the true final positional lsm= token evaluated by /bin/sh.
        g_def = (
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-} splash"\n'
        )
        st_d, upd_d, state_d, _ = setup_bootloader._edit_grub_bpf_lsm(g_def, "lockdown,yama,apparmor,bpf")
        self.assertEqual(st_d, "UPDATED")
        self.assertEqual(upd_d.count("lsm="), 1)
        self.assertIn("lsm=lockdown,yama,selinux,bpf", upd_d)
        ok_d, rev_d, _ = setup_bootloader._revert_grub_bpf_lsm(upd_d, state_d)
        self.assertTrue(ok_d)
        self.assertEqual(rev_d, g_def)

        g_pre = (
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,apparmor $GRUB_CMDLINE_LINUX"\n'
        )
        st_p, upd_p, state_p, _ = setup_bootloader._edit_grub_bpf_lsm(g_pre, "lockdown,yama,apparmor,bpf")
        self.assertEqual(st_p, "UPDATED")
        self.assertIn('GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux,bpf"\n', upd_p)
        self.assertIn('GRUB_CMDLINE_LINUX="lsm=lockdown,yama,apparmor $GRUB_CMDLINE_LINUX"\n', upd_p)
        ok_p, rev_p, _ = setup_bootloader._revert_grub_bpf_lsm(upd_p, state_p)
        self.assertTrue(ok_p)
        self.assertEqual(rev_p, g_pre)

        g_false_already = (
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,bpf $GRUB_CMDLINE_LINUX"\n'
        )
        st_fa, upd_fa, _, _ = setup_bootloader._edit_grub_bpf_lsm(g_false_already, "lockdown,yama,apparmor,bpf")
        self.assertEqual(st_fa, "UPDATED")
        self.assertIn('GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux,bpf"\n', upd_fa)

    def test_h15_law5f_redteam_regressions_rc58_to_rc59(self):
        """Permanent regression coverage for Round 7 Law 5f audit findings RC-58..RC-59."""
        from unittest import mock
        import setup_bootloader
        import setup_core

        # RC-58: strict LSM item validation rejects 'selinux}', non-empty POSIX ${var:...} expansions fail closed.
        self.assertIsNone(setup_bootloader._parse_lsm_token("lsm=lockdown,yama,selinux}"))
        self.assertFalse(setup_bootloader._is_lsm_token("lsm=lockdown,yama,selinux}"))
        for bad_grub in (
            'GRUB_CMDLINE_LINUX="root=UUID=1234-5678"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-quiet lsm=lockdown,yama,selinux}"\n',
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-quiet lsm=lockdown,yama,bpf splash}"\n',
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:+quiet splash}"\n',
            'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-lsm=lockdown,yama,selinux}"\n',
        ):
            with self.assertRaises(ValueError):
                setup_bootloader._edit_grub_bpf_lsm(bad_grub, "lockdown,yama,apparmor,bpf")
        # Empty-payload pass-throughs and escaped/single-quoted literals remain supported.
        for ok_grub in (
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-} splash"\n',
            'GRUB_CMDLINE_LINUX="quiet \\${GRUB_CMDLINE_LINUX:-foo}"\n',
            "GRUB_CMDLINE_LINUX='quiet ${GRUB_CMDLINE_LINUX:-foo}'\n",
        ):
            st, upd, state, _ = setup_bootloader._edit_grub_bpf_lsm(ok_grub, "lockdown,yama,apparmor,bpf")
            self.assertEqual(st, "UPDATED")
            rev_ok, rev, _ = setup_bootloader._revert_grub_bpf_lsm(upd, state)
            self.assertTrue(rev_ok)
            self.assertEqual(rev, ok_grub)

        # RC-59: 3-axis (wall, gate, kernel) partial-order monotonicity blocks guarded->cgroup downgrade
        # even when gate increases (off->enforce) while bpf is absent from live /sys/kernel/security/lsm.
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            lsm_no_bpf = tdir / "lsm_no_bpf"
            lsm_no_bpf.write_text("lockdown,yama,apparmor\n", encoding="ascii")
            lsm_bpf = tdir / "lsm_bpf"
            lsm_bpf.write_text("lockdown,yama,apparmor,bpf\n", encoding="ascii")
            kcfg = tdir / "kernel"
            kcfg.write_text("guarded\n", encoding="ascii")
            kcfg.chmod(0o644)
            with mock.patch.object(setup_core, "defense_modes", return_value=("off", "off")):
                # Without bpf live, new_kernel="cgroup" < old_kernel="guarded" -> MUST reject!
                self.assertFalse(
                    setup_core._is_monotonic_protection_upgrade(
                        os.getuid(), ["off", "enforce"], lsm_path=lsm_no_bpf, kernel_cfg=kcfg
                    )
                )
                # With bpf live, new_kernel="guarded" == old_kernel="guarded" and gate increases -> allowed!
                self.assertTrue(
                    setup_core._is_monotonic_protection_upgrade(
                        os.getuid(), ["off", "enforce"], lsm_path=lsm_bpf, kernel_cfg=kcfg
                    )
                )
            # World-writable kernel_cfg must fail closed even when wall/gate would increase.
            kcfg.chmod(0o666)
            with mock.patch.object(setup_core, "defense_modes", return_value=("off", "off")):
                self.assertFalse(
                    setup_core._is_monotonic_protection_upgrade(
                        os.getuid(), ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=kcfg
                    )
                )

    def test_h16_law5g_redteam_regressions_rc60_to_rc62(self):
        """Permanent regression coverage for Round 8 Law 5g audit findings RC-60..RC-62."""
        import shlex
        import subprocess
        import time
        from unittest import mock
        import setup_bootloader
        import setup_core
        import setup_desktop
        import setup_plan

        # RC-60: boot_id UUID bound into every lease canonical payload & HMAC, blocking cross-reboot replay.
        boot1 = "11111111-2222-4333-8444-555555555555"
        boot2 = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        key = b"B" * 32
        now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        lease = sp.issue_maintenance_lease(
            uid=os.getuid(), action="update", now_boot_ns=now_ns, ttl_s=60, secret_key=key, boot_id=boot1
        )
        self.assertEqual(lease["boot_id"], boot1)
        self.assertTrue(
            sp.validate_maintenance_lease(
                lease, uid=os.getuid(), action="update", now_boot_ns=now_ns, secret_key=key, current_boot_id=boot1
            )
        )
        self.assertFalse(
            sp.validate_maintenance_lease(
                lease, uid=os.getuid(), action="update", now_boot_ns=now_ns, secret_key=key, current_boot_id=boot2
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            kp = tdir / "lease.key"
            kp.write_bytes(key)
            kp.chmod(0o600)
            lp = tdir / "upd.lease"
            lp.write_text(json.dumps(lease), encoding="utf-8")
            lp.chmod(0o600)
            b1p = tdir / "boot1"
            b1p.write_text(boot1 + "\n", encoding="ascii")
            b2p = tdir / "boot2"
            b2p.write_text(boot2 + "\n", encoding="ascii")
            real_fstat = os.fstat
            def _rf(fd):
                st = real_fstat(fd)
                return mock.Mock(st_mode=st.st_mode, st_uid=0, st_size=st.st_size)
            with mock.patch("os.fstat", side_effect=_rf):
                self.assertTrue(
                    setup_core._validate_maintenance_lease_privileged(
                        lp, "remove", os.getuid(), key_path=kp, nonce_store=tdir / "n1", boot_id_path=b1p
                    )
                )
                # Even with a brand-new wiped /run nonce store after reboot, boot2 MUST reject the boot1 lease!
                self.assertFalse(
                    setup_core._validate_maintenance_lease_privileged(
                        lp, "remove", os.getuid(), key_path=kp, nonce_store=tdir / "n2", boot_id_path=b2p
                    )
                )
        self.assertIn("/proc/sys/kernel/random/boot_id", setup_plan._MINT_LEASE_PY)
        self.assertIn("/proc/sys/kernel/random/boot_id", (ROOT.parent / "install-hearthav.sh").read_text(encoding="utf-8"))

        # RC-61: setup_desktop._remove_offline_companions uses POSIX shlex.quote (no list2cmdline) & _authorization(guide).
        sd_text = (ROOT / "src/setup/setup_desktop.py").read_text(encoding="utf-8")
        self.assertNotIn("subprocess.list2cmdline", sd_text)
        self.assertIn("shlex.quote(_CLEANUP_ESP_PY)", sd_text)
        self.assertLessEqual(len(sd_text.splitlines()), 2000)
        # Live POSIX /bin/sh syntax compile check of the shlex-quoted _CLEANUP_ESP_PY payload.
        esp_check = 'import re; compile(' + repr(setup_desktop._CLEANUP_ESP_PY) + ', "esp", "exec"); re.compile(r"\\\\([0-7]{3})")'
        check_cmd = f"{shlex.quote(sys.executable)} -IBS -c {shlex.quote(esp_check)}"
        r_sh = subprocess.run(["/bin/sh", "-c", check_cmd], capture_output=True, text=True, timeout=10)
        self.assertEqual(r_sh.returncode, 0, r_sh.stderr)

        # RC-62: export GRUB_CMDLINE_LINUX= preserved, cross-var refs & embedded/quoted self-refs fail closed.
        g_exp = 'export GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
        st_x, upd_x, state_x, _ = setup_bootloader._edit_grub_bpf_lsm(g_exp, "lockdown,yama,apparmor,bpf")
        self.assertEqual(st_x, "UPDATED")
        self.assertEqual(upd_x, 'export GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux,bpf"\n')
        ok_x, rev_x, _ = setup_bootloader._revert_grub_bpf_lsm(upd_x, state_x)
        self.assertTrue(ok_x)
        self.assertEqual(rev_x, g_exp)
        for bad_g in (
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX_DEFAULT="lsm=lockdown,yama,apparmor $GRUB_CMDLINE_LINUX"\n',
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,bpf"\nGRUB_CMDLINE_LINUX="foo=${GRUB_CMDLINE_LINUX}"\n',
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,bpf"\nGRUB_CMDLINE_LINUX="foo=\\"$GRUB_CMDLINE_LINUX\\""\n',
        ):
            with self.assertRaises(ValueError):
                setup_bootloader._edit_grub_bpf_lsm(bad_g, "lockdown,yama,apparmor,bpf")

    def test_h16_setup_ui_wizard_log_sanitizes_hostile_escapes(self):
        """GUI installer Wizard.log sanitizes C1, OSC 52, Bidi, and Zalgo controls before stdout/UI."""
        import io
        from unittest import mock
        import installer_tui_term

        ui_src = (ROOT / "src/setup/setup_ui.py").read_text(encoding="utf-8")
        self.assertIn("import installer_tui_term", ui_src)
        self.assertIn("installer_tui_term.sanitize_terminal_text", ui_src)
        # Exercise the exact sanitization contract directly (works headlessly even without GTK).
        hostile = "ok \x9b31mEVIL\x1b]52;c;cHduZWQ=\x07 \u202eSPOOF a" + ("\u0301" * 12)
        cleaned = installer_tui_term.sanitize_terminal_text(hostile, unicode_ok=True, max_len=512).rstrip()
        self.assertNotIn("\x9b", cleaned)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\u202e", cleaned)
        self.assertNotIn("cHduZWQ=", cleaned)
        self.assertLessEqual(cleaned.count("\u0301"), 2)
        try:
            import setup_ui
        except (ImportError, ValueError):
            return
        captured = []
        fake = type("_FakeWizard", (), {"_append_log_ui": lambda _s, line: captured.append(line)})()
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf), mock.patch.object(setup_ui.GLib, "idle_add", side_effect=lambda fn, arg: fn(arg)):
            setup_ui.Wizard.log(fake, hostile)
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0], cleaned)
        self.assertNotIn("\x1b", buf.getvalue())
        self.assertNotIn("\x9b", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
