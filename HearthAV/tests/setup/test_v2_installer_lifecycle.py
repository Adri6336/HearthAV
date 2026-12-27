#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Offline regression and adversarial tests for Pre-Release Audit V2-001 through V2-018."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import resource
import runpy
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

ROOT = Path(__file__).resolve().parents[2]
REPO = ROOT.parent
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401

import freshclam_status as freshclam
import installer_tui
import package
import portable
import recovery
import setup_core
import setup_desktop as setup


def _ar_entry(name, payload):
    header = (
        f"{name:<16}"
        f"{0:<12}"
        f"{0:<6}"
        f"{0:<6}"
        f"{'100644':<8}"
        f"{len(payload):<10}"
        f"`\n"
    ).encode("ascii")
    assert len(header) == 60
    pad = b"\n" if len(payload) % 2 else b""
    return header + payload + pad


def _build_tar(entries, mode="w:gz"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        for item in entries:
            name = item["name"]
            info = tarfile.TarInfo(name=name)
            kind = item.get("type", "file")
            info.uid = item.get("uid", 0)
            info.gid = item.get("gid", 0)
            info.uname = "root"
            info.gname = "root"
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                info.mode = item.get("mode", 0o755)
                tf.addfile(info)
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = item["linkname"]
                info.mode = 0o777
                tf.addfile(info)
            else:
                data = item.get("data", b"ok\n")
                info.type = tarfile.REGTYPE
                info.mode = item.get("mode", 0o644)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _make_deb(path, pkg="hearthav-offline", arch="amd64", *,
              extra_control=(), data_entries=None, data_mode="w:gz"):
    control_txt = (
        f"Package: {pkg}\n"
        f"Version: 1.0.0\n"
        f"Architecture: {arch}\n"
        f"Maintainer: Test <test@example.invalid>\n"
        f"Description: Test package\n"
    ).encode("utf-8")
    control_items = [{"name": "./control", "data": control_txt}]
    control_items.extend(extra_control)
    if data_entries is None:
        if pkg == "hearthav-offline":
            data_entries = [
                {"name": "./usr/lib/hearthav-offline/host.py", "data": b"# ok\n", "mode": 0o644},
                {"name": "./usr/lib/systemd/system/hearthav-offline.service", "data": b"[Unit]\n", "mode": 0o644},
            ]
        else:
            data_entries = [
                {"name": "./usr/lib/hearthav-rescue-image/vmlinuz", "data": b"kernel", "mode": 0o644},
                {"name": "./usr/lib/hearthav-rescue-image/initrd.img", "data": b"initrd", "mode": 0o644},
            ]
    control_tar = _build_tar(control_items)
    data_suffix = {"w:": "", "w:gz": ".gz", "w:xz": ".xz", "w:bz2": ".bz2"}[data_mode]
    data_tar = _build_tar(data_entries, mode=data_mode)
    blob = (
        b"!<arch>\n"
        + _ar_entry("debian-binary", b"2.0\n")
        + _ar_entry("control.tar.gz", control_tar)
        + _ar_entry(f"data.tar{data_suffix}", data_tar)
    )
    path.write_bytes(blob)
    os.chmod(path, 0o600)
    return len(blob), hashlib.sha256(blob).hexdigest()


class TestV2001DebAndCacheVerification(unittest.TestCase):
    def test_verified_deb_accepts_valid_script_free_packages(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            off = root / "hearthav-offline.deb"
            pin = _make_deb(off, pkg="hearthav-offline", arch="amd64", data_mode="w:xz")
            self.assertEqual(setup._verified_deb(off, "hearthav-offline", pin=pin), off)
            self.assertEqual(setup._verified_deb(off, "hearthav-offline"), off)

            rsc = root / "hearthav-rescue.deb"
            rpin = _make_deb(rsc, pkg="hearthav-rescue", arch="amd64", data_mode="w:")
            self.assertEqual(setup._verified_deb(rsc, "hearthav-rescue", pin=rpin), rsc)

            # Missing required initrd.img in hearthav-rescue must be rejected.
            rsc_incomplete = root / "hearthav-rescue-incomplete.deb"
            _make_deb(
                rsc_incomplete,
                pkg="hearthav-rescue",
                data_entries=[{"name": "./usr/lib/hearthav-rescue-image/vmlinuz", "data": b"kernel"}],
            )
            self.assertIsNone(setup._verified_deb(rsc_incomplete, "hearthav-rescue"))

            # Verify .zst streaming handles padded tar streams cleanly when /usr/bin/zstd is installed.
            if setup.executable("/usr/bin/zstd"):
                raw_tar = _build_tar(
                    [{"name": "./usr/lib/hearthav-offline/host.py", "data": b"# ok\n", "mode": 0o644}],
                    mode="w:",
                ) + b"\x00" * (128 * 1024)
                zst_blob = subprocess.check_output(["/usr/bin/zstd", "-c"], input=raw_tar)
                setup._inspect_tar_member(
                    io.BytesIO(zst_blob), 0, len(zst_blob), ".zst",
                    lambda tf: setup._validate_data_tar(tf, "hearthav-offline"),
                )

    def test_verified_deb_rejects_maintainer_scripts_even_when_pinned(self):
        for script in ("postinst", "preinst", "prerm", "postrm", "triggers", "config"):
            with self.subTest(script=script), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                os.chmod(root, 0o700)
                deb = root / f"evil-{script}.deb"
                pin = _make_deb(
                    deb,
                    pkg="hearthav-rescue",
                    extra_control=[{"name": f"./{script}", "data": b"#!/bin/sh\nid\n", "mode": 0o755}],
                )
                self.assertIsNone(setup._verified_deb(deb, "hearthav-rescue", pin=pin))
                with deb.open("rb") as fh, self.assertRaises(ValueError):
                    setup._inspect_deb_archive(fh, pin[0], "hearthav-rescue")

    def test_verified_deb_rejects_escape_paths_symlinks_setuid_and_wrong_pkg(self):
        cases = [
            ("outside_prefix", [{"name": "./etc/cron.d/pwn", "data": b"* * * * * root id\n"}]),
            ("traversal", [{"name": "./usr/lib/hearthav-offline/../../etc/pwn", "data": b"x"}]),
            ("setuid", [{"name": "./usr/lib/hearthav-offline/suid", "data": b"x", "mode": 0o4755}]),
            ("bad_symlink", [{"name": "./usr/lib/hearthav-offline/link", "type": "symlink", "linkname": "/etc/shadow"}]),
            ("empty_payload", []),
        ]
        for label, data_entries in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                os.chmod(root, 0o700)
                deb = root / f"{label}.deb"
                size, _ = _make_deb(deb, pkg="hearthav-offline", data_entries=data_entries)
                self.assertIsNone(setup._verified_deb(deb, "hearthav-offline"))
                with deb.open("rb") as fh, self.assertRaises(ValueError):
                    setup._inspect_deb_archive(fh, size, "hearthav-offline")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            wrong = root / "wrong.deb"
            size, _ = _make_deb(wrong, pkg="totally-other-pkg")
            self.assertIsNone(setup._verified_deb(wrong, "hearthav-offline"))
            with wrong.open("rb") as fh, self.assertRaises(ValueError):
                setup._inspect_deb_archive(fh, size, "hearthav-offline")

    def test_offline_sources_ignores_unpinned_adjacent_deb_in_bundle_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            _make_deb(root / "HearthAV-Rescue-amd64.deb", pkg="hearthav-rescue")
            _make_deb(root / "HearthAV-Offline-amd64.deb", pkg="hearthav-offline")
            archive = root / "HearthAV-Setup.run"
            archive.write_bytes(b"bundle")
            with patch.dict(os.environ, {
                "HEARTHAV_BUNDLE_ARCHIVE": str(archive),
                "HEARTHAV_BUNDLE_DIR": str(root),
            }, clear=False), patch.object(setup, "offline_capable", return_value=True), \
                    patch.object(setup, "OFFLINE_PIN", ()), \
                    patch.object(setup, "RESCUE_PIN", ()), \
                    patch.object(setup, "_embedded_rescue_available", return_value=False):
                info = setup.offline_sources("apt")
            self.assertIsNotNone(info)
            self.assertIsNone(info["offline_deb"])
            self.assertIsNone(info["rescue_deb"])
            self.assertFalse(info["rescue_embedded"])

    def test_build_setup_check_source_rejects_tampered_preamble_and_member(self):
        build_setup = runpy.run_path(str(ROOT / "packaging/build-setup.py"))
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "HearthAV-Setup.run"
            os.chmod(tmp, 0o700)
            build_setup["build"](bundle)
            # Untampered bundle verifies without raising.
            build_setup["check_source"](bundle)

            # Tamper preamble while preserving trailing ZIP and comment.
            raw = bundle.read_bytes()
            tampered_pre = Path(tmp) / "tampered-pre.run"
            tampered_pre.write_bytes(raw.replace(b"#!/bin/sh", b"#!/bin/sh\n# evil", 1))
            with self.assertRaisesRegex(SystemExit, "does not match these desktop sources"):
                build_setup["check_source"](tampered_pre)

            # Tamper setup_desktop.py inside ZIP while preserving exact comment & ENTRY.
            tampered_zip = Path(tmp) / "tampered-zip.run"
            zip_start = raw.index(b"PK\x03\x04")
            buf = io.BytesIO()
            with zipfile.ZipFile(io.BytesIO(raw[zip_start:]), "r") as zin:
                comment = zin.comment
                with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
                    zout.comment = comment
                    for info in zin.infolist():
                        data = zin.read(info.filename)
                        if info.filename == "setup_desktop.py":
                            data += b"\n# backdoor\n"
                        zout.writestr(info, data)
            tampered_zip.write_bytes(raw[:zip_start] + buf.getvalue())
            with self.assertRaisesRegex(SystemExit, "does not match these desktop sources"):
                build_setup["check_source"](tampered_zip)


class TestV2002AndV2006BootloaderAndPostReboot(unittest.TestCase):
    def test_grub_parser_handles_quotes_comments_missing_newline_and_precedence(self):
        # 1. Missing trailing newline + quoted '#' comment
        orig = 'GRUB_CMDLINE_LINUX_DEFAULT="quiet splash # keep"\nGRUB_TIMEOUT=5'
        status, edited, state, tok = setup._edit_grub_bpf_lsm(orig, "landlock,lockdown,yama,integrity,apparmor,bpf")
        self.assertEqual(status, "UPDATED")
        self.assertEqual(state["action"], "added_token")
        self.assertEqual(state["key"], "GRUB_CMDLINE_LINUX_DEFAULT")
        self.assertEqual(tok, "lsm=landlock,lockdown,yama,integrity,apparmor,bpf")
        self.assertIn(tok, edited)
        self.assertIn("# keep", edited)
        self.assertIn("GRUB_TIMEOUT=5", edited)

        # Simulate post-install user editing GRUB to add LUKS/resume/GPU params before purge!
        post_user = edited.replace(
            f'GRUB_CMDLINE_LINUX_DEFAULT="quiet splash # keep {tok}"',
            f'GRUB_CMDLINE_LINUX_DEFAULT="quiet splash # keep resume=UUID=abc nvidia-drm.modeset=1 {tok}"',
        )
        changed, reverted, grubby_info = setup._revert_grub_bpf_lsm(post_user, state)
        self.assertTrue(changed)
        self.assertEqual(grubby_info[0], "remove")
        self.assertNotIn("lsm=", reverted)
        self.assertIn("resume=UUID=abc", reverted)
        self.assertIn("nvidia-drm.modeset=1", reverted)

        # 2. Last-assignment precedence when two lines define GRUB_CMDLINE_LINUX_DEFAULT
        dup = (
            'GRUB_CMDLINE_LINUX_DEFAULT="quiet"\n'
            'GRUB_CMDLINE_LINUX_DEFAULT="quiet lsm=lockdown,yama,apparmor"\n'
        )
        status2, edited2, state2, _ = setup._edit_grub_bpf_lsm(dup, "lockdown,yama,apparmor,bpf")
        self.assertEqual(status2, "UPDATED")
        self.assertEqual(state2["action"], "appended_bpf")
        lines = edited2.splitlines()
        self.assertEqual(lines[0], 'GRUB_CMDLINE_LINUX_DEFAULT="quiet"')
        self.assertIn("lsm=lockdown,yama,apparmor,bpf", lines[1])
        changed2, reverted2, _ = setup._revert_grub_bpf_lsm(edited2, state2)
        self.assertTrue(changed2)
        self.assertIn("lsm=lockdown,yama,apparmor", reverted2.splitlines()[1])
        self.assertNotIn("bpf", reverted2.splitlines()[1])

        # 3. Existing lsm= in GRUB_CMDLINE_LINUX (not _DEFAULT)
        fedora = (
            'GRUB_CMDLINE_LINUX="rhgb quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX_DEFAULT="quiet"\n'
        )
        status3, edited3, state3, _ = setup._edit_grub_bpf_lsm(fedora, "lockdown,yama,selinux,bpf")
        self.assertEqual(status3, "UPDATED")
        self.assertEqual(state3["key"], "GRUB_CMDLINE_LINUX")
        self.assertIn("lsm=lockdown,yama,selinux,bpf", edited3.splitlines()[0])
        self.assertEqual(edited3.splitlines()[1], 'GRUB_CMDLINE_LINUX_DEFAULT="quiet"')

        # 4. Preexisting bpf -> no-op edit and no-op revert
        pre = 'GRUB_CMDLINE_LINUX_DEFAULT="quiet lsm=landlock,apparmor,bpf"\n'
        status4, edited4, state4, _ = setup._edit_grub_bpf_lsm(pre, "landlock,apparmor,bpf")
        self.assertEqual(status4, "ALREADY")
        self.assertEqual(state4["action"], "preexisting")
        self.assertEqual(edited4, pre)
        changed4, reverted4, _ = setup._revert_grub_bpf_lsm(pre, state4)
        self.assertFalse(changed4)
        self.assertEqual(reverted4, pre)

    def test_systemd_boot_cmdline_surgical_edit_and_revert(self):
        orig = "root=UUID=deadbeef rw quiet"
        status, edited, state, tok = setup._edit_cmdline_bpf_lsm(orig, "landlock,yama,apparmor,bpf")
        self.assertEqual(status, "UPDATED")
        self.assertEqual(state["action"], "added_token")
        self.assertIn(tok, edited)
        # User appends GPU option later
        edited_user = edited.strip() + " nvidia-drm.modeset=1\n"
        changed, reverted = setup._revert_cmdline_bpf_lsm(edited_user, state)
        self.assertTrue(changed)
        self.assertNotIn("lsm=", reverted)
        self.assertIn("root=UUID=deadbeef", reverted)
        self.assertIn("nvidia-drm.modeset=1", reverted)

        # Preexisting bpf
        pre = "root=UUID=deadbeef lsm=landlock,bpf quiet\n"
        st_status, ed_pre, st_pre, _ = setup._edit_cmdline_bpf_lsm(pre, "landlock,bpf")
        self.assertEqual(st_status, "ALREADY")
        self.assertEqual(st_pre["action"], "preexisting")
        ch_pre, rev_pre = setup._revert_cmdline_bpf_lsm(ed_pre, st_pre)
        self.assertFalse(ch_pre)
        self.assertEqual(rev_pre, ed_pre)

    def test_install_script_boot_deferral_and_post_reboot_flags(self):
        script = (REPO / "install-hearthav.sh").read_text(encoding="utf-8")
        # Core build runs before enable_bpf_lsm_boot in installation flow
        self.assertIn("CORE_BUILT=1", script)
        self.assertIn("run_as_root test -f /boot/grub2/grub.cfg", script)
        self.assertIn("--update-bls-cmdline", script)
        self.assertIn("PREEXISTING", script)
        self.assertIn("/etc/kernel/cmdline", script)
        self.assertNotIn("cp /etc/default/grub.hearthav.bak /etc/default/grub", script)
        # Post-reboot activation carries OPT_WATCH, EFFECTIVE_GATE, skips Rescue reinstall,
        # unlinks $FINISH/$SELF ONLY after activation succeeds under set -euo pipefail,
        # and prints manual completion command for headless/WM users.
        self.assertIn("--no-autostart", script)
        self.assertIn("--no-offline --no-rescue", script)
        self.assertIn("EFFECTIVE_GATE", script)
        self.assertIn('# Remove the one-shot trigger ONLY after activation succeeds cleanly.', script)
        self.assertIn('rm -f -- "\\$FINISH" "\\$SELF"', script)
        self.assertIn('bash \\"$AUTOSTART_SCRIPT\\"', script)
        # Active BPF LSM still populates TARGET_LSM and verifies/re-persists bootloader config
        # (prevents --purge without reboot -> reinstall -> reboot from dropping lsm=...,bpf).
        self.assertIn("ENSURE_BPF_LSM_PERSISTED=1", script)
        self.assertIn('TARGET_LSM="$LIVE_LSMS"', script)
        self.assertIn("_kernelstub_esp_has_bpf", script)
        self.assertIn("os.sync()", script)
        res = subprocess.run(["/bin/bash", "-n", str(REPO / "install-hearthav.sh")], capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr.decode(errors="replace"))

    def test_kernelstub_bpf_lsm_persistence_verifies_esp_sync_and_fails_closed_on_noop(self):
        script = (REPO / "install-hearthav.sh").read_text(encoding="utf-8")
        m = re.search(
            r'_change_bpf_lsm_boot\(\) \{.*?<<\'PYEOF\'\n(.*?)\nPYEOF',
            script,
            re.DOTALL,
        )
        self.assertIsNotNone(m)
        py_body = m.group(1)
        lsm_list = "lockdown,capability,landlock,yama,apparmor,ima,evm,bpf"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kdir = root / "kernelstub"
            kdir.mkdir(mode=0o755)
            esp = root / "efi"
            entries = esp / "loader" / "entries"
            entries.mkdir(parents=True, mode=0o755)
            cfg_path = kdir / "configuration"
            marker_path = kdir / "hearthav-lsm.prev"
            entry_path = entries / "Pop_OS-current.conf"

            # Redirect hardcoded /etc/kernelstub/* paths in extracted helper to temp dir.
            adapted = py_body.replace(
                'Path("/etc/kernelstub/configuration")', repr(str(cfg_path)).join(("Path(", ")"))
            ).replace(
                'Path("/etc/kernelstub/hearthav-lsm.prev")', repr(str(marker_path)).join(("Path(", ")"))
            )
            helper_py = root / "helper.py"
            helper_py.write_text(adapted, encoding="utf-8")

            def write_state(opts, entry_opts):
                cfg_path.write_text(json.dumps({
                    "user": {
                        "kernel_options": opts,
                        "esp_path": str(esp),
                        "setup_loader": True,
                    }
                }), encoding="utf-8")
                cfg_path.chmod(0o644)
                entry_path.write_text(
                    f"title Pop!_OS\nlinux /EFI/Pop/vmlinuz.efi\ninitrd /EFI/Pop/initrd.img\noptions {entry_opts}\n",
                    encoding="utf-8",
                )
                entry_path.chmod(0o644)

            def run_helper(action, fake_mode="normal"):
                # Stub kernelstub binary inside a private bin dir.
                bin_dir = root / "bin"
                bin_dir.mkdir(exist_ok=True)
                ks = bin_dir / "kernelstub"
                ks.write_text(
                    f"#!{sys.executable}\n"
                    "import json, pathlib, sys\n"
                    f"cfg = pathlib.Path({str(cfg_path)!r})\n"
                    f"entry = pathlib.Path({str(entry_path)!r})\n"
                    f"mode = {fake_mode!r}\n"
                    "args = sys.argv[1:]\n"
                    "data = json.loads(cfg.read_text())\n"
                    "opts = list(data['user']['kernel_options'])\n"
                    "if mode == 'noop':\n"
                    "    sys.exit(0)\n"
                    "if len(args) == 2 and args[0] == '-d':\n"
                    "    opts = [o for o in opts if o != args[1]]\n"
                    "elif len(args) == 2 and args[0] == '-a':\n"
                    "    if args[1] not in opts:\n"
                    "        opts.append(args[1])\n"
                    "data['user']['kernel_options'] = opts\n"
                    "cfg.write_text(json.dumps(data))\n"
                    "if mode != 'skip_esp':\n"
                    "    entry.write_text('title Pop\\noptions root=UUID=1 ro ' + ' '.join(opts) + '\\n')\n",
                    encoding="utf-8",
                )
                ks.chmod(0o755)
                # Inject fake bin_dir onto PATH inside the helper by wrapping os.environ['PATH'].
                runner = (
                    "import os, runpy, sys\n"
                    "orig_setitem = os.environ.__class__.__setitem__\n"
                    "real_run = __import__('subprocess').run\n"
                    f"KS = {str(ks)!r}\n"
                    "def patched_run(argv, *a, **kw):\n"
                    "    argv = list(argv)\n"
                    "    if argv and argv[0] == 'kernelstub':\n"
                    "        argv[0] = KS\n"
                    "    return real_run(argv, *a, **kw)\n"
                    "__import__('subprocess').run = patched_run\n"
                    f"sys.argv = ['helper.py', {str(ROOT)!r}, 'kernelstub', {lsm_list!r}, '6.12.0', '', {action!r}]\n"
                    f"runpy.run_path({str(helper_py)!r}, run_name='__main__')\n"
                )
                return subprocess.run([sys.executable, "-IB", "-c", runner], capture_output=True, text=True)

            # 1. Re-persists lsm=...,bpf when active in live kernel but absent from kernelstub (e.g. post --purge).
            write_state(["quiet", "splash"], "root=UUID=1 ro quiet splash")
            res = run_helper("enable")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(res.stdout.startswith("UPDATED\tlsm=" + lsm_list))
            self.assertTrue(marker_path.is_file())
            self.assertIn(f"lsm={lsm_list}", entry_path.read_text(encoding="utf-8"))

            # 2. Already configured and ESP entry synced -> ALREADY no-op.
            res2 = run_helper("enable")
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertEqual(res2.stdout.strip(), "ALREADY")

            # 3. Configuration has bpf, but ESP entry is stale -> regenerates ESP and reports UPDATED.
            entry_path.write_text("title Pop\noptions root=UUID=1 ro quiet splash\n", encoding="utf-8")
            res3 = run_helper("enable")
            self.assertEqual(res3.returncode, 0, res3.stderr)
            self.assertTrue(res3.stdout.startswith("UPDATED\tlsm=" + lsm_list))
            self.assertIn(f"lsm={lsm_list}", entry_path.read_text(encoding="utf-8"))

            # 4. Revert (--purge) cleanly removes lsm=...,bpf and marker.
            res4 = run_helper("revert")
            self.assertEqual(res4.returncode, 0, res4.stderr)
            self.assertFalse(marker_path.exists())
            self.assertNotIn("bpf", entry_path.read_text(encoding="utf-8"))

            # 5. Silent kernelstub exit(0) no-op fails closed and cleans up the newly created marker.
            write_state(["quiet", "splash"], "root=UUID=1 ro quiet splash")
            res5 = run_helper("enable", fake_mode="noop")
            self.assertNotEqual(res5.returncode, 0)
            self.assertFalse(marker_path.exists())

            # 6. Conflicting pre-existing undo marker is never overwritten.
            marker_path.write_text("ADD\nlsm=other,bpf\n", encoding="utf-8")
            marker_path.chmod(0o644)
            res6 = run_helper("enable")
            self.assertNotEqual(res6.returncode, 0)
            self.assertEqual(marker_path.read_text(encoding="utf-8"), "ADD\nlsm=other,bpf\n")

    def test_install_script_gate_dir_eligible_upg_warnings_and_shadow_preservation(self):
        script = (REPO / "install-hearthav.sh").read_text(encoding="utf-8")
        # Verify visible warnings and shadow-mode handoff are wired in install-hearthav.sh.
        self.assertIn("GATE_SKIPPED_WARNING=", script)
        self.assertIn('post_install_warning "$GATE_SKIPPED_WARNING"', script)
        self.assertIn("grep -qxE '[01]( [01]){8} [012]'", script)
        self.assertIn("2) EFFECTIVE_GATE=shadow ;;", script)

        m = re.search(r'(gate_dir_eligible\(\) \{.*?\n\})', script, re.DOTALL)
        self.assertIsNotNone(m)
        fn_src = m.group(1)

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir(mode=0o755)
            home.chmod(0o755)

            def run_check(*args):
                env = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
                cmd = (
                    "set -euo pipefail\n"
                    f"PY_BIN={sys.executable!r}\n"
                    f"HEARTH_DIR={str(ROOT)!r}\n"
                    f"{fn_src}\n"
                    f"gate_dir_eligible {' '.join(args)}\n"
                )
                return subprocess.run(["/bin/bash", "-c", cmd], env=env, capture_output=True, text=True)

            # Missing ~/Downloads: fails strict check, passes preview check (--allow-missing-downloads).
            self.assertNotEqual(run_check().returncode, 0)
            self.assertEqual(run_check("--allow-missing-downloads").returncode, 0)

            # Symlink ~/Downloads fails both checks (including dangling symlink).
            dl = home / "Downloads"
            dl.symlink_to(home / "missing")
            self.assertNotEqual(run_check().returncode, 0)
            self.assertNotEqual(run_check("--allow-missing-downloads").returncode, 0)
            dl.unlink()

            # Real 0755 ~/Downloads passes.
            dl.mkdir(mode=0o755)
            dl.chmod(0o755)
            self.assertEqual(run_check().returncode, 0)

            # 0775 ~/Downloads matches guard.personal_group(dl.gid) (passes on UPG systems).
            dl.chmod(0o775)
            import guard as hearth_guard
            expected_upg = hearth_guard.personal_group(dl.lstat().st_gid)
            self.assertEqual(run_check().returncode == 0, expected_upg)

            # World-writable 0777 ~/Downloads is always rejected.
            dl.chmod(0o777)
            self.assertNotEqual(run_check().returncode, 0)
            self.assertNotEqual(run_check("--allow-missing-downloads").returncode, 0)

    def test_shared_gate_predicate_parity_across_pure_desktop_and_shell(self):
        import gate_eligibility
        import setup_desktop

        uid = 1000
        ok_home = gate_eligibility.DirObservation(exists=True, readable=True, is_dir=True, uid=uid, mode=0o40755, gid=uid)
        ok_dl = gate_eligibility.DirObservation(exists=True, readable=True, is_dir=True, uid=uid, mode=0o40755, gid=uid)
        upg_dl = gate_eligibility.DirObservation(exists=True, readable=True, is_dir=True, uid=uid, mode=0o40775, gid=uid, personal_group=True)
        shared_dl = gate_eligibility.DirObservation(exists=True, readable=True, is_dir=True, uid=uid, mode=0o40775, gid=100, personal_group=False)
        missing_dl = gate_eligibility.DirObservation(exists=False, readable=True)
        unreadable_dl = gate_eligibility.DirObservation(exists=True, readable=False)
        wrong_owner = gate_eligibility.DirObservation(exists=True, readable=True, is_dir=True, uid=0, mode=0o40755, gid=0)
        symlink_dl = gate_eligibility.DirObservation(exists=True, readable=True, is_dir=False, uid=uid, mode=0o120777, gid=uid)

        # Pure table assertions (preview vs strict).
        matrix = (
            (ok_home, ok_dl, True, True),
            (ok_home, upg_dl, True, True),
            (ok_home, missing_dl, True, False),
            (ok_home, shared_dl, False, False),
            (ok_home, unreadable_dl, False, False),
            (ok_home, wrong_owner, False, False),
            (ok_home, symlink_dl, False, False),
            (wrong_owner, ok_dl, False, False),
            (missing_dl, ok_dl, False, False),
        )
        for home_obs, dl_obs, exp_preview, exp_strict in matrix:
            ev = gate_eligibility.GateDirEvidence(uid=uid, home=home_obs, downloads=dl_obs)
            self.assertEqual(gate_eligibility.evaluate_gate_dir(ev, allow_missing_downloads=True), exp_preview)
            self.assertEqual(gate_eligibility.evaluate_gate_dir(ev, allow_missing_downloads=False), exp_strict)

        # Filesystem parity between setup_desktop.gate_dir_eligible and install-hearthav.sh gate_dir_eligible.
        script = (REPO / "install-hearthav.sh").read_text(encoding="utf-8")
        m = re.search(r'(gate_dir_eligible\(\) \{.*?\n\})', script, re.DOTALL)
        self.assertIsNotNone(m)
        fn_src = m.group(1)

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir(mode=0o755)
            home.chmod(0o755)
            dl = home / "Downloads"

            def shell_ok(preview: bool) -> bool:
                arg = "--allow-missing-downloads" if preview else ""
                cmd = f"set -euo pipefail\nPY_BIN={sys.executable!r}\nHEARTH_DIR={str(ROOT)!r}\n{fn_src}\ngate_dir_eligible {arg}\n"
                return subprocess.run(["/bin/bash", "-c", cmd], env={"HOME": str(home), "PATH": "/usr/bin:/bin"}, capture_output=True).returncode == 0

            def assert_parity(case_name: str):
                for preview in (False, True):
                    with self.subTest(case=case_name, preview=preview):
                        self.assertEqual(
                            setup_desktop.gate_dir_eligible(home, allow_missing_downloads=preview),
                            shell_ok(preview),
                        )

            assert_parity("missing_downloads")
            dl.symlink_to(home / "dangling")
            assert_parity("dangling_symlink")
            dl.unlink()
            dl.mkdir(mode=0o755)
            dl.chmod(0o755)
            assert_parity("real_0755")
            dl.chmod(0o775)
            assert_parity("group_write_0775")
            dl.chmod(0o777)
            assert_parity("world_write_0777")

    def test_post_reboot_helper_uses_finish_activation_and_preserves_trigger_on_cancel(self):
        script = (REPO / "install-hearthav.sh").read_text(encoding="utf-8")
        self.assertIn('--terminal --finish-activation --unified --wall "\\$wall_mode"', script)
        self.assertIn('--finish-activation --unified --wall "\\$wall_mode"', script)
        self.assertIn('DESKTOP_JSON=/etc/hearthd/desktop.json', script)
        self.assertIn('if [[ ! -d "\\$APP_DIR" || ! -f "\\$DESKTOP_JSON" ]]; then', script)

        # Exercise the exact post-reboot script body generated by schedule_post_reboot_hearthwall().
        m = re.search(
            r'schedule_post_reboot_hearthwall\(\) \{.*?cat > "\$script_tmp" <<EOF[^\n]*\n(.*?)\nEOF\n',
            script,
            re.DOTALL,
        )
        self.assertIsNotNone(m)
        template = m.group(1)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_dir = root / "app"
            app_dir.mkdir()
            desktop_json = root / "desktop.json"
            desktop_json.write_text("{}\n", encoding="utf-8")
            seal_dir = root / "seal"
            seal_dir.mkdir(mode=0o755)
            seal_file = seal_dir / f"uid-{os.getuid()}.sha256"
            finish = root / "hearthav-activate-bpf-lsm.desktop"
            self_script = root / "activate-bpf-lsm.sh"
            bundle = root / "HearthAV-Setup.run"
            args_log = root / "args.txt"
            mode_file = root / "exit_code"
            bundle.write_text(
                "#!/bin/sh\n"
                f'printf "%s\\n" "$@" > {str(args_log)!r}\n'
                f'exit $(cat {str(mode_file)!r})\n',
                encoding="utf-8",
            )
            bundle.chmod(0o700)
            sha = hashlib.sha256(bundle.read_bytes()).hexdigest()
            seal_file.write_text(f"setup_bundle {sha}\n", encoding="ascii")
            seal_file.chmod(0o644)

            base_rendered = (
                template
                .replace(r"\$", "$")
                .replace("FINISH=$q_finish", f"FINISH={str(finish)!r}")
                .replace("SELF=$q_script", f"SELF={str(self_script)!r}")
                .replace("BUNDLE=$q_bundle", f"BUNDLE={str(bundle)!r}")
                .replace("APP_DIR=$q_app", f"APP_DIR={str(app_dir)!r}")
                .replace("PY_BIN=$q_py", f"PY_BIN={sys.executable!r}")
                .replace("SEAL_FILE=$q_seal", f"SEAL_FILE={str(seal_file)!r}")
                .replace("DESKTOP_JSON=/etc/hearthd/desktop.json", f"DESKTOP_JSON={str(desktop_json)!r}")
                .replace('EXPECTED_SHA="$bundle_sha"', f'EXPECTED_SHA="{sha}"')
                .replace("OPT_IMMUNE=$OPT_IMMUNE", "OPT_IMMUNE=0")
                .replace("EXTRA_ARGS=($quoted_args)", "EXTRA_ARGS=(--gate enforce --no-offline --no-rescue)")
                # Simulate active BPF LSM in the test environment.
                .replace("$(tr -d '\\n' < /sys/kernel/security/lsm 2>/dev/null || true)", '"lockdown,landlock,apparmor,bpf"')
            )

            # 0. Real root-seal check must reject a non-root-owned seal when running unprivileged.
            if os.getuid() != 0:
                self_script.write_text(base_rendered, encoding="utf-8")
                self_script.chmod(0o700)
                finish.write_text("[Desktop Entry]\n", encoding="utf-8")
                res_spoof = subprocess.run(
                    ["/bin/bash", str(self_script)],
                    env={"PATH": "/usr/bin:/bin", "DISPLAY": ":0"},
                    capture_output=True, text=True,
                )
                self.assertEqual(res_spoof.returncode, 1)
                self.assertFalse(args_log.exists())

            # For unprivileged behavioral tests below, allow the test user's seal directory/file.
            rendered = base_rendered.replace("st_uid != 0", "st_uid != uid")
            self_script.write_text(rendered, encoding="utf-8")
            self_script.chmod(0o700)
            finish.write_text("[Desktop Entry]\n", encoding="utf-8")

            # 1. Cancel (exit 130) must NOT delete the autostart trigger or helper script.
            mode_file.write_text("130\n", encoding="utf-8")
            res_cancel = subprocess.run(
                ["/bin/bash", str(self_script)],
                env={"PATH": "/usr/bin:/bin", "DISPLAY": ":0"},
                capture_output=True, text=True,
            )
            self.assertEqual(res_cancel.returncode, 130, res_cancel.stderr)
            self.assertTrue(finish.exists())
            self.assertTrue(self_script.exists())
            recorded = args_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("--finish-activation", recorded)
            self.assertIn("--gate", recorded)
            self.assertIn("enforce", recorded)

            # 2. Missing /etc/hearthd/desktop.json (even if APP_DIR remains) self-cleans cleanly (M4).
            desktop_json.unlink()
            res_missing_core = subprocess.run(
                ["/bin/bash", str(self_script)],
                env={"PATH": "/usr/bin:/bin", "DISPLAY": ":0"},
                capture_output=True, text=True,
            )
            self.assertEqual(res_missing_core.returncode, 0, res_missing_core.stderr)
            self.assertFalse(finish.exists())
            self.assertFalse(self_script.exists())

            # 3. Success (exit 0) removes both the autostart trigger and helper script cleanly.
            desktop_json.write_text("{}\n", encoding="utf-8")
            self_script.write_text(rendered, encoding="utf-8")
            self_script.chmod(0o700)
            finish.write_text("[Desktop Entry]\n", encoding="utf-8")
            mode_file.write_text("0\n", encoding="utf-8")
            res_ok = subprocess.run(
                ["/bin/bash", str(self_script)],
                env={"PATH": "/usr/bin:/bin", "DISPLAY": ":0"},
                capture_output=True, text=True,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertFalse(finish.exists())
            self.assertFalse(self_script.exists())


class TestV2003ToV2005AndV2012ToV2013LifecycleAndTui(unittest.TestCase):
    def test_offline_service_readwritepaths_and_mounts(self):
        svc = (ROOT / "boot_rescue" / "offline_boot" / "hearthav-offline.service").read_text(encoding="utf-8")
        self.assertIn("RequiresMountsFor=/var/lib", svc)
        self.assertIn("ReadWritePaths=/var/lib/hearthav-offline -/boot/efi -/efi -/boot", svc)

    def test_rescue_build_supports_deb_only_and_checks_disk_space(self):
        assemble = (ROOT / "boot_rescue" / "rescue" / "assemble.sh").read_text(encoding="utf-8")
        build_rescue = (ROOT / "packaging/build-rescue.py").read_text(encoding="utf-8")
        self.assertIn("--deb-only", assemble)
        self.assertIn("--deb-only", build_rescue)
        self.assertIn("disk_usage", build_rescue)

    def test_tui_cmd_run_low_cpu_on_early_eof_and_private_log_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_file = root / "state.json"
            state_file.write_text(json.dumps({
                "title": "Test",
                "steps": [{"title": "Wait", "status": "pending", "detail": ""}],
            }), encoding="utf-8")
            xdg_state = root / "xdg_state"
            args = SimpleNamespace(
                state=str(state_file),
                step=0,
                headline="Running",
                detail="eof-test",
                pct_start=10,
                pct_end=50,
                verbose=False,
                force_color=False,
                ascii=True,
                command=[
                    sys.executable, "-c",
                    "import os, time; os.close(1); os.close(2); time.sleep(0.55)",
                ],
            )
            with patch.dict(os.environ, {"XDG_STATE_HOME": str(xdg_state)}, clear=False), \
                    patch.object(sys, "stdout", io.StringIO()):
                cpu_before = (
                    resource.getrusage(resource.RUSAGE_SELF).ru_utime
                    + resource.getrusage(resource.RUSAGE_SELF).ru_stime
                )
                t0 = time.monotonic()
                rc = installer_tui.cmd_run(args)
                wall = time.monotonic() - t0
                cpu_used = (
                    resource.getrusage(resource.RUSAGE_SELF).ru_utime
                    + resource.getrusage(resource.RUSAGE_SELF).ru_stime
                ) - cpu_before
            self.assertEqual(rc, 0)
            self.assertGreaterEqual(wall, 0.45)
            # Pre-fix busy-spin burned ~0.55s (100%) CPU; fixed wait() uses < 0.15s CPU.
            self.assertLess(cpu_used, 0.15)
            priv_log = xdg_state / "hearthav-desktop" / "install.log"
            self.assertTrue(priv_log.is_file())
            self.assertEqual(stat.S_IMODE(priv_log.lstat().st_mode), 0o600)

    def test_tui_cmd_run_sigterm_reaps_child_process_group(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_file = root / "state.json"
            pid_file = root / "child.pid"
            log_file = root / "tui.log"
            state_file.write_text(json.dumps({
                "title": "Test",
                "log_path": str(log_file),
                "steps": [{"title": "Sleep", "status": "pending", "detail": ""}],
            }), encoding="utf-8")
            proc = subprocess.Popen(
                [
                    sys.executable, "-B", str(_paths.source_path("installer_tui.py")), "run",
                    "--state", str(state_file), "--step", "0", "--ascii", "--",
                    sys.executable, "-c",
                    f"import os, pathlib, time; pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid())); time.sleep(30)",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            deadline = time.monotonic() + 5.0
            while not pid_file.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(pid_file.exists(), "Child did not start in time")
            child_pid = int(pid_file.read_text().strip())
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=5)
            time.sleep(0.2)
            alive = True
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                alive = False
            self.assertFalse(alive, f"Child process {child_pid} orphaned after SIGTERM")

    def test_cleanup_user_bpf_autostart_and_cross_version_remove(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "xdg_cfg"
            cache = Path(tmp) / "xdg_cache"
            desk = cfg / "autostart" / "hearthav-activate-bpf-lsm.desktop"
            sh = cache / "hearthav-installer" / "activate-bpf-lsm.sh"
            desk.parent.mkdir(parents=True)
            sh.parent.mkdir(parents=True)
            desk.write_text("[Desktop Entry]\n")
            sh.write_text("#!/bin/sh\n")
            with patch.dict(os.environ, {
                "XDG_CONFIG_HOME": str(cfg),
                "XDG_CACHE_HOME": str(cache),
            }, clear=False), patch.object(Path, "home", return_value=Path(tmp)):
                setup._cleanup_user_bpf_autostart()
            self.assertFalse(desk.exists())
            self.assertFalse(sh.exists())

        inst_src = (ROOT / "packaging/installer.py").read_text(encoding="utf-8")
        self.assertIn("require(installed is not None and not args.sha256", inst_src)
        self.assertNotIn("installed == guard.RELEASE", inst_src)
        script = (REPO / "install-hearthav.sh").read_text(encoding="utf-8")
        self.assertIn("BUILD_WORK_DIR", script)
        self.assertIn("rescue_tree_hash", script)
        self.assertIn("has_root_hearthav_components", script)
        self.assertIn("sudo -k", script)


class TestV2007ToV2009AndV2011AndV2015AndV2016MultiDistro(unittest.TestCase):
    def test_all_c11_build_scripts_and_check_source_undef_fortify_source(self):
        targets = (
            "packaging/build.sh", "packaging/build-hearthshell.sh", "packaging/build-immune.sh", "confinement/lsm/build-desk.sh",
            "confinement/sandbox/build.sh", "packaging/build-shield.sh", "packaging/build-bpf.sh", "confinement/exec-gate/build.sh",
            "confinement/python-policy/build.sh", "confinement/python-policy/build-site.sh",
            "packaging/build-offline-reader.sh", "packaging/check-source.py",
        )
        for rel in targets:
            text = (ROOT / rel).read_text(encoding="utf-8")
            with self.subTest(file=rel):
                self.assertIn("-U_FORTIFY_SOURCE", text)
                self.assertIn("-D_FORTIFY_SOURCE=2", text)
                self.assertLess(text.index("-U_FORTIFY_SOURCE"), text.index("-D_FORTIFY_SOURCE=2"))

    def test_landlock_abi_1_and_2_accepted_across_portable_recovery_and_c_sources(self):
        base_info = dict(
            machine="x86_64", architecture="amd64", python="3.12.0",
            python_compatible=True, sqlite="3.45.0", sqlite_compatible=True,
        )
        for abi in (1, 2, 3, 5):
            with self.subTest(abi=abi):
                self.assertIsNone(portable.platform_problem({**base_info, "landlock_abi": abi}))
        for bad_abi in (0, None):
            with self.subTest(bad_abi=bad_abi):
                problem = portable.platform_problem({**base_info, "landlock_abi": bad_abi})
                self.assertIsNotNone(problem)
                self.assertIn("Landlock", problem)

        sandbox_c = (ROOT / "confinement" / "sandbox" / "sandbox.c").read_text(encoding="utf-8")
        shield_c = (ROOT / "native/shield/shield.c").read_text(encoding="utf-8")
        self.assertIn("abi < 1", sandbox_c)
        self.assertIn("abi >= 2", sandbox_c)
        self.assertIn("abi >= 3", sandbox_c)
        self.assertIn("abi<1", shield_c)
        self.assertIn("abi>=2", shield_c)
        self.assertIn("abi>=3", shield_c)

    def test_lsm_desk_and_build_core_and_install_script_multi_distro(self):
        desk_c = (ROOT / "confinement" / "lsm" / "desk.c").read_text(encoding="utf-8")
        build_desk = (ROOT / "confinement" / "lsm" / "build-desk.sh").read_text(encoding="utf-8")
        self.assertIn("HEARTH_PY_STDLIB", desk_c)
        self.assertIn("HEARTH_PY_DYNLOAD", desk_c)
        self.assertIn("HEARTH_PY_SITE", desk_c)
        self.assertIn("trusted_dir_chain", desk_c)
        self.assertIn("sysconfig.get_path", build_desk)
        self.assertIn("/usr/lib64/", build_desk)

        build_core = (ROOT / "packaging/build-core.py").read_text(encoding="utf-8")
        self.assertIn("aarch64", build_core)
        self.assertIn("arm64", build_core)

        script = (REPO / "install-hearthav.sh").read_text(encoding="utf-8")
        for token in (
            "/run/ostree-booted",
            "python3.12-devel",
            "IS_RHEL_FAMILY",
            "rpm -q --whatprovides curl",
            'RUST_TARGET="${ARCH}-unknown-linux-gnu"',
            'ARCH != "x86_64" && $ARCH != "aarch64"',
        ):
            self.assertIn(token, script)

    def test_setup_core_lib64_and_selinux_semanage_fcontext(self):
        # 1. Non-symlink /usr/lib64 included in build_package_index() default deep_roots
        sc_src = _paths.source_path("setup_core.py").read_text(encoding="utf-8")
        self.assertIn('not os.path.islink("/usr/lib64") and dir_trusted("/usr/lib64")', sc_src)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o755)
            lib64 = root / "lib64"
            lib64.mkdir(mode=0o755)
            os.chmod(lib64, 0o755)
            elf = lib64 / "helper-bin"
            elf.write_bytes(b"\x7fELF" + b"\x00" * 60)
            os.chmod(elf, 0o755)
            so_lib = lib64 / "libdemo.so"
            so_lib.write_bytes(b"\x7fELF" + b"\x00" * 60)
            os.chmod(so_lib, 0o755)
            idx = setup_core.build_package_index(
                roots=((), (str(lib64),)),
                owner_uid=os.getuid(),
            ).decode("utf-8")
            self.assertIn(str(elf), idx)
            self.assertNotIn(str(so_lib), idx)

        # 2. SELinux install registers persistent semanage fcontext before restorecon -RF,
        # and uninstall deletes the fcontext rule.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            cfg_dir = root / "cfg"
            bin_dir.mkdir()
            cfg_dir.mkdir()
            staged = bin_dir / "tmpbin"
            staged.write_bytes(b"bin")
            dest = bin_dir / "hearth-core"
            cmds = []
            def fake_cmd(*args, **kwargs):
                cmds.append(args)
                return Mock(returncode=0)
            def fake_which(name, path=None):
                return f"/usr/sbin/{name}" if name in ("semanage", "restorecon") else None
            with patch.object(setup_core, "BIN", bin_dir), \
                    patch.object(setup_core, "CONFIG", cfg_dir), \
                    patch.object(setup_core, "FILES", ()), \
                    patch.object(setup_core, "SETTINGS", ()), \
                    patch.object(setup_core, "RECEIPT", root / "receipt"), \
                    patch.object(setup_core, "package_index_path", return_value=root / "package.index"), \
                    patch.object(setup_core, "command", side_effect=fake_cmd), \
                    patch.object(setup_core, "system"), \
                    patch.object(setup_core.shutil, "which", side_effect=fake_which), \
                    patch.object(Path, "is_file", return_value=True):
                setup_core.publish_ready({dest: staged})
                self.assertTrue(any(c[:4] == ("/usr/sbin/semanage", "fcontext", "-a", "-t") for c in cmds))
                self.assertTrue(any(c[:2] == ("/usr/sbin/restorecon", "-RF") for c in cmds))
                cmds.clear()
                dest.unlink()
                setup_core.publish_ready({})
                self.assertTrue(any(c[:3] == ("/usr/sbin/semanage", "fcontext", "-d") for c in cmds))

    def test_v2016_session_package_hook_and_rescue_service(self):
        # 1. apparmor/hearthav-session accepts CPython 3.10..3.14 and rejects 3.9 / mismatched minor
        sess = runpy.run_path(str(ROOT / "confinement" / "apparmor" / "hearthav-session"))
        sess_globals = sess["command_path"].__globals__
        for minor in (10, 12, 13, 14):
            fake_sys = SimpleNamespace(implementation=SimpleNamespace(cache_tag=f"cpython-3{minor}"))
            with patch.dict(sess_globals, sys=fake_sys):
                self.assertEqual(sess["command_path"]("/usr/bin/python3"), "/usr/lib/hearthav-session/bin/python3")
                self.assertEqual(sess["command_path"](f"/usr/bin/python3.{minor}"), "/usr/lib/hearthav-session/bin/python3")
                wrong = f"/usr/bin/python3.{minor + 1}"
                with patch("shutil.which", return_value=wrong), patch("os.path.samefile", return_value=False), \
                        self.assertRaisesRegex(ValueError, "unsupported system Python"):
                    sess["command_path"](wrong)
        old_sys = SimpleNamespace(implementation=SimpleNamespace(cache_tag="cpython-39"))
        with patch.dict(sess_globals, sys=old_sys), self.assertRaisesRegex(ValueError, "3.10"):
            sess["command_path"]("/usr/bin/python3")

        # 2. package.py accepts Python >= 3.10 without 3.13 cap and resolves libclamav* dynamically
        self.assertEqual(package.MIN_PYTHON, (3, 10))
        self.assertEqual(package.python_bounds((3, 14, 0)), ("3.14", "3.15"))
        with patch.object(package.Path, "is_file", return_value=True), \
                patch.object(package.subprocess, "check_output", return_value="libclamav11t64\tinstalled\n"):
            self.assertEqual(package.clamav_runtime_package(), "libclamav11t64")

        # 3. offline_boot/hook picks newest when both .cvd and .cld exist (runs real embedded hook code!)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "clamav"
            out_dir = root / "out"
            db.mkdir()
            out_dir.mkdir()
            # daily: .cld newer than .cvd -> .cld selected
            (db / "daily.cvd").write_bytes(b"old-cvd")
            (db / "daily.cld").write_bytes(b"new-cld")
            os.utime(db / "daily.cvd", (1000, 1000))
            os.utime(db / "daily.cld", (2000, 2000))
            # main: .cvd newer than .cld -> .cvd selected
            (db / "main.cvd").write_bytes(b"new-main-cvd")
            (db / "main.cld").write_bytes(b"old-main-cld")
            os.utime(db / "main.cvd", (3000, 3000))
            os.utime(db / "main.cld", (1500, 1500))
            # bytecode: equal mtime -> .cld tiebreaker wins
            (db / "bytecode.cvd").write_bytes(b"eq-cvd")
            (db / "bytecode.cld").write_bytes(b"eq-cld")
            os.utime(db / "bytecode.cvd", (4000, 4000))
            os.utime(db / "bytecode.cld", (4000, 4000))

            hook_src = (ROOT / "boot_rescue" / "offline_boot" / "hook").read_text(encoding="utf-8")
            self.assertIn("max(matches)[2]", hook_src)
            marker = '/usr/bin/python3 -IBS - "$DESTDIR/var/lib/clamav" <<\'PY\'\n'
            self.assertIn(marker, hook_src)
            py_block = hook_src.split(marker, 1)[1].split("\nPY\n", 1)[0]
            py_test = py_block.replace('pathlib.Path("/var/lib/clamav")', f"pathlib.Path({str(db)!r})")
            subprocess.run([sys.executable, "-IBS", "-c", py_test, str(out_dir)], check=True)
            copied = sorted(p.name for p in out_dir.iterdir())
            self.assertEqual(copied, ["bytecode.cld", "daily.cld", "main.cvd"])

        # 4. rescue/hearth-rescue.service sets PrivateNetwork=yes
        rescue_svc = (ROOT / "boot_rescue" / "rescue" / "hearth-rescue.service").read_text(encoding="utf-8")
        self.assertIn("PrivateNetwork=yes", rescue_svc)


class TestV2010AndV2014AndV2017FreshclamUnlockTimeshift(unittest.TestCase):
    def test_v2010_opensuse_unit_names_and_debian13_timer_only_fresh_host(self):
        # 1. openSUSE read_units() populates actual unit name on Unit.name and update_plan() uses it
        not_found = "\n\n".join(
            f"Id={u}\nLoadState=not-found\nUnitFileState=\nActiveState=inactive"
            for u in freshclam.UNITS
        )
        suse_disabled = (
            f"Id={freshclam.SUSE_UPDATER}\nLoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\n\n"
            f"Id={freshclam.SUSE_TIMER}\nLoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\n"
        )
        def fake_run(cmd, **_kwargs):
            if freshclam.SUSE_UPDATER in cmd:
                return Mock(returncode=0, stdout=suse_disabled)
            return Mock(returncode=0, stdout=not_found)

        with patch.object(freshclam.platform, "freedesktop_os_release", return_value={"ID": "opensuse-tumbleweed"}), \
                patch.object(freshclam.subprocess, "run", side_effect=fake_run):
            units = freshclam.read_units()
        self.assertEqual(units[freshclam.UPDATER].name, "freshclam.service")
        self.assertEqual(units[freshclam.TIMER].name, "freshclam.timer")
        with patch.object(setup, "read_units", return_value=units):
            self.assertEqual(setup.update_plan(), [[setup.SYSTEMCTL, "enable", "--now", "freshclam.service"]])

        # 2. Debian 13 timer-only fresh host (missing DBs) triggers ONCE instead of raising ValueError
        deb13_timer = {
            freshclam.UPDATER: freshclam.Unit(False, False, available=True, name=freshclam.UPDATER),
            freshclam.TIMER: freshclam.Unit(True, True, available=True, name=freshclam.TIMER),
            freshclam.ONCE: freshclam.Unit(False, False, available=True, name=freshclam.ONCE),
        }
        with patch.object(setup, "read_units", return_value=deb13_timer), \
                patch.object(setup.guard, "definitions", return_value=["daily_database_missing", "main_database_missing"]):
            self.assertEqual(setup.update_plan(), [[setup.SYSTEMCTL, "start", freshclam.ONCE]])

        # Stale DB (not missing) under timer-only still raises ValueError for review
        with patch.object(setup, "read_units", return_value=deb13_timer), \
                patch.object(setup.guard, "definitions", return_value=["daily_database_age"]), \
                self.assertRaisesRegex(ValueError, "scheduled"):
            setup.update_plan()

    def test_v2014_unlock_ui_monitor_geometry_and_map_focus(self):
        from boot_rescue.rescue import unlock_ui
        geo = SimpleNamespace(x=10, y=20, width=1920, height=1080)
        mon = Mock(get_geometry=Mock(return_value=geo))
        display = Mock(get_primary_monitor=Mock(return_value=mon))
        self.assertEqual(unlock_ui._monitor_geometry(display, None), (10, 20, 1920, 1080))
        # Fallback when primary monitor is None -> monitor 0
        display_fallback = Mock(
            get_primary_monitor=Mock(return_value=None),
            get_n_monitors=Mock(return_value=1),
            get_monitor=Mock(return_value=mon),
        )
        self.assertEqual(unlock_ui._monitor_geometry(display_fallback, None), (10, 20, 1920, 1080))
        # Screen fallback & default fallback
        screen = Mock(get_width=Mock(return_value=1366), get_height=Mock(return_value=768))
        self.assertEqual(unlock_ui._monitor_geometry(None, screen), (0, 0, 1366, 768))
        self.assertEqual(unlock_ui._monitor_geometry(None, None), (0, 0, 1280, 720))

        # Verify UnlockDialog connects map-event and performs explicit resize/move + seat grab
        src = (ROOT / "boot_rescue" / "rescue" / "unlock_ui.py").read_text(encoding="utf-8")
        self.assertIn('connect("map-event", self._on_map)', src)
        self.assertIn("self.win.resize(width, height)", src)
        self.assertIn("self.win.move(x, y)", src)
        self.assertIn("SeatCapabilities.KEYBOARD", src)

    def test_v2017_timeshift_skip_records_explicit_gap_and_opt_in_scans_snapshots(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snap_dir = root / "timeshift" / "snapshots"
            snap_dir.mkdir(parents=True)
            hidden = snap_dir / "payload.bin"
            hidden.write_bytes(b"hidden-in-snapshot")
            normal = root / "etc" / "good.conf"
            normal.parent.mkdir(parents=True)
            normal.write_bytes(b"normal-file")

            # Simulate root-owned canonical Timeshift directory even in unprivileged test
            orig_check = recovery.is_timeshift_snapshot_key
            def fake_ts(key, st):
                return key in recovery.TIMESHIFT_SNAPSHOT_KEYS and stat.S_ISDIR(st.st_mode)

            seen_default = []
            def scan_default(_fd, key):
                seen_default.append(key)
                return ("a" * 64, [])

            fd = os.open(root, recovery.DIR)
            try:
                dev = os.fstat(fd).st_dev
                with patch.object(recovery, "is_timeshift_snapshot_key", side_effect=fake_ts):
                    w_default = recovery.Walk(scan_default)
                    w_default.walk(fd, "root", dev)
            finally:
                os.close(fd)

            self.assertEqual(w_default.skipped_snapshots, 1)
            self.assertEqual(w_default.skipped_snapshot_paths, ["root/timeshift/snapshots"])
            self.assertEqual(w_default.d["gaps"], 1)
            self.assertEqual(w_default.d["first_gaps"][0]["path"], "root/timeshift/snapshots")
            self.assertIn("Skipped Timeshift snapshot", w_default.d["first_gaps"][0]["reason"])
            self.assertNotIn("root/timeshift/snapshots/payload.bin", seen_default)

            # With opt-in (skip_timeshift_snapshots=False), snapshots are inspected in full!
            seen_full = []
            def scan_full(_fd, key):
                seen_full.append(key)
                return ("b" * 64, [])

            fd2 = os.open(root, recovery.DIR)
            try:
                dev2 = os.fstat(fd2).st_dev
                with patch.object(recovery, "is_timeshift_snapshot_key", side_effect=fake_ts):
                    w_full = recovery.Walk(scan_full, skip_timeshift_snapshots=False)
                    w_full.walk(fd2, "root", dev2)
            finally:
                os.close(fd2)

            self.assertEqual(w_full.skipped_snapshots, 0)
            self.assertEqual(w_full.skipped_snapshot_paths, [])
            self.assertEqual(w_full.d["gaps"], 0)
            self.assertIn("root/timeshift/snapshots/payload.bin", seen_full)

            # CLI flag parses cleanly
            parsed = recovery.parse(["--device", "/dev/sda1", "--include-timeshift-snapshots"])
            self.assertTrue(parsed.include_timeshift_snapshots)
            self.assertEqual(orig_check("root/usr/bin", os.stat(root)), False)


class TestInstallScriptAuditFixes(unittest.TestCase):
    """Offline regression tests covering C1-C4, H1-H6, M1-M10, and L1 from install_script_audit.md."""

    def test_c1_uninstall_dpkg_query_quoting_and_ast_esp_extraction(self):
        script = (REPO / "install-hearthav.sh").read_text(encoding="utf-8")
        # Must NOT contain broken double-quoted ${Status} inside single-quoted bash -c
        self.assertNotIn('dpkg-query -W -f="${Status}\\n"', script)
        # Step 3 passes literal '${Status}\n' as $4 and extracts _CLEANUP_ESP_PY via ast without root import
        self.assertIn("'${Status}\\n'", script)
        self.assertIn("ast.literal_eval", script)
        self.assertNotIn("import setup_desktop; exec(setup_desktop._CLEANUP_ESP_PY", script)

        # Dynamically verify the exact Step 3 dpkg-query matching logic (installed vs config-files).
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "bin"
            fake_bin.mkdir()
            fake_dpkg = fake_bin / "dpkg-query"
            fake_dpkg.write_text(
                "#!/bin/sh\n"
                'fmt=""\n'
                'for a in "$@"; do\n'
                '    case "$a" in\n'
                '        -f=*) fmt="${a#-f=}" ;;\n'
                '    esac\n'
                'done\n'
                'pkg="$3"\n'
                '[ "$fmt" = \'${Status}\\n\' ] || exit 99\n'
                'case "$pkg" in\n'
                '    hearthav-rescue) printf "install ok installed\\n" ;;\n'
                '    hearthav-offline) printf "deinstall ok config-files\\n" ;;\n'
                '    *) exit 1 ;;\n'
                'esac\n',
                encoding="utf-8",
            )
            fake_dpkg.chmod(0o755)

            snippet = (
                'dpkg_bin="$1"; purge_mode="$2"; dpkg_fmt="$3"; pkgs=()\n'
                'for p in hearthav-rescue hearthav-offline hearthav; do\n'
                '    st=$("$dpkg_bin" -W -f="$dpkg_fmt" "$p" 2>/dev/null || true)\n'
                '    if printf "%s\\n" "$st" | grep -q "installed"; then\n'
                '        pkgs+=("$p")\n'
                '    elif [ "$purge_mode" = "1" ] && printf "%s\\n" "$st" | grep -q "config-files"; then\n'
                '        pkgs+=("$p")\n'
                '    fi\n'
                'done\n'
                'printf "%s\\n" "${pkgs[*]}"\n'
            )
            res_uninst = subprocess.run(
                ["/bin/bash", "-c", snippet, "_", str(fake_dpkg), "0", r"${Status}\n"],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(res_uninst.stdout.strip(), "hearthav-rescue")

            res_purge = subprocess.run(
                ["/bin/bash", "-c", snippet, "_", str(fake_dpkg), "1", r"${Status}\n"],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(res_purge.stdout.strip(), "hearthav-rescue hearthav-offline")

        # Verify AST extraction produces the exact _CLEANUP_ESP_PY payload.
        import ast
        tree = ast.parse(_paths.source_path("setup_desktop.py").read_text(encoding="utf-8"))
        extracted = None
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "_CLEANUP_ESP_PY" for t in node.targets
            ):
                extracted = ast.literal_eval(node.value)
        import setup_desktop
        self.assertEqual(extracted, setup_desktop._CLEANUP_ESP_PY)

    def test_c2_build_setup_pins_and_verifies_aarch64_core_arch(self):
        import runpy, struct
        build_setup = runpy.run_path(str(ROOT / "packaging/build-setup.py"))

        def make_elf(e_machine):
            elf = bytearray(64)
            elf[0:4] = b"\x7fELF"
            elf[4], elf[5], elf[6] = 2, 1, 1
            struct.pack_into("<HHI", elf, 16, 2, e_machine, 1)
            struct.pack_into("<H", elf, 52, 64)
            return bytes(elf)

        self.assertEqual(build_setup["_elf_arch"](make_elf(62)), "x86_64")
        self.assertEqual(build_setup["_elf_arch"](make_elf(183)), "aarch64")
        self.assertIsNone(build_setup["_elf_arch"](make_elf(243)))

        import setup_core as core
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage = root / "stage"
            for rel_path in core.FILES:
                dst = stage / rel_path.relative_to("/")
                dst.parent.mkdir(parents=True, exist_ok=True)
                if rel_path in core.PROGRAMS:
                    dst.write_bytes(make_elf(183))
                    dst.chmod(0o755)
                elif rel_path == core.USERS:
                    dst.write_bytes((ROOT / "core/system/hearthd.conf").read_bytes())
                else:
                    dst.write_bytes((ROOT / "core/system" / rel_path.name).read_bytes())
            out_run = root / "HearthAV-Setup-arm64.run"
            with patch.object(build_setup["portable"].guard, "verify_core",
                              return_value={"unified": True, "failures": []}):
                build_setup["build"](out_run, stage=stage)
            # check_source must accept the matching aarch64 bundle and pin CORE_ARCH = "aarch64".
            build_setup["check_source"](out_run)
            import zipfile
            with zipfile.ZipFile(out_run) as zf:
                sc = zf.read("setup_core.py").decode("utf-8")
            self.assertIn('CORE_ARCH = "aarch64"', sc)

            # Mixed x86_64 + aarch64 stage must be rejected at build time.
            (stage / core.PROGRAMS[0].relative_to("/")).write_bytes(make_elf(62))
            with patch.object(build_setup["portable"].guard, "verify_core",
                              return_value={"unified": True, "failures": []}):
                with self.assertRaisesRegex(ValueError, "architecture"):
                    build_setup["build"](root / "mixed.run", stage=stage)

    def test_c4_conflicting_flags_rejected_and_no_unsealed_dist_autodiscovery(self):
        script = (REPO / "install-hearthav.sh").read_text(encoding="utf-8")
        self.assertNotIn("dist-all-in-one/HearthAV-Rescue-amd64.deb", script)
        self.assertIn("--rescue-deb", script)

        for argv in (
            ["--install-rescue", "--no-rescue"],
            ["--rescue-deb", "/tmp/foo.deb", "--no-rescue"],
        ):
            res = subprocess.run(
                ["/bin/bash", str(REPO / "install-hearthav.sh"), *argv],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(res.returncode, 2, (argv, res.stdout, res.stderr))

    def test_h1_no_bare_sudo_or_unisolated_python_and_trusted_docker_only(self):
        script = (REPO / "install-hearthav.sh").read_text(encoding="utf-8")
        for lineno, line in enumerate(script.splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            # Ensure no bare sudo invocations outside user-facing error/help strings.
            if re.search(r'(^|[^/])\bsudo\b', line):
                allowed = any(tok in line for tok in (
                    "BPF_LSM_UNDO_CMD", "do NOT use sudo", "without sudo",
                    "requires '/usr/bin/sudo'", "Install sudo", "Check 'sudo",
                    "sudo dnf install", "sudo -k",
                ))
                self.assertTrue(allowed, f"Bare sudo on line {lineno}: {line}")
            if '"$PY_BIN"' in line:
                allowed_py = any(tok in line for tok in ("-IB", "-IBS", "PY_BIN=", "--version", "printf '%q'", "' _ "))
                self.assertTrue(allowed_py, f"Unisolated $PY_BIN on line {lineno}: {line}")
        # Ensure _trusted_docker_bin ignores user-owned fake docker in PATH.
        m = re.search(r'_trusted_docker_bin\(\) \{\n(.*?)\n\}', script, re.DOTALL)
        self.assertIsNotNone(m)
        self.assertIn('("/usr/bin/docker", "/usr/local/bin/docker", "/snap/bin/docker")', m.group(1))
        self.assertIn("st.st_uid == 0", m.group(1))

    def test_h2_tree_hashes_cover_sensor_and_rescue_runtime_sources(self):
        script = (REPO / "install-hearthav.sh").read_text(encoding="utf-8")
        core_fn = script[script.index("core_tree_hash() {"):script.index("rescue_tree_hash() {")]
        rescue_fn = script[script.index("rescue_tree_hash() {"):script.index("cached_rescue_is_fresh() {")]

        with tempfile.TemporaryDirectory() as tmp:
            copy_dir = Path(tmp) / "HearthAV"
            copy_dir.mkdir()
            # Copy minimal files needed for both hash functions.
            for sub in ("confinement/sensor", "core", "boot_rescue/rescue", "boot_rescue/offline_boot"):
                (copy_dir / sub).mkdir(parents=True)
            (copy_dir / "confinement/sensor" / "probe.h").write_text("int a = 1;\n", encoding="utf-8")
            (copy_dir / "portable.py").write_text(
                "def sources(): return {'scanner.py', 'hearthprobe.py'}\n", encoding="utf-8"
            )
            (copy_dir / "recovery.py").write_text(
                "RUNTIME = ('recovery.py', 'scanner.py')\n", encoding="utf-8"
            )
            (copy_dir / "scanner.py").write_text("# v1\n", encoding="utf-8")
            (copy_dir / "hearthprobe.py").write_text("# v1\n", encoding="utf-8")

            def run_fn(fn_src, fn_name):
                cmd = (
                    f"set -euo pipefail\n"
                    f"PY_BIN={sys.executable!r}\n"
                    f"HEARTH_DIR={str(copy_dir)!r}\n"
                    f"ARCH=x86_64 OS_ID=ubuntu OS_VERSION_ID=24.04\n"
                    f"{fn_src}\n{fn_name}\n"
                )
                return subprocess.run(
                    ["/bin/bash", "-c", cmd], capture_output=True, text=True, check=True,
                ).stdout.strip()

            c1 = run_fn(core_fn, "core_tree_hash")
            (copy_dir / "confinement/sensor" / "probe.h").write_text("int a = 2;\n", encoding="utf-8")
            c2 = run_fn(core_fn, "core_tree_hash")
            self.assertNotEqual(c1, c2, "core_tree_hash must change when sensor/ changes")

            r1 = run_fn(rescue_fn, "rescue_tree_hash")
            (copy_dir / "hearthprobe.py").write_text("# v2\n", encoding="utf-8")
            r2 = run_fn(rescue_fn, "rescue_tree_hash")
            self.assertNotEqual(r1, r2, "rescue_tree_hash must change when portable.sources() changes")

    def test_h4_h5_h6_m3_m6_m8_m9_m10_static_invariants(self):
        script = (REPO / "install-hearthav.sh").read_text(encoding="utf-8")
        # H4: notify service, --plain list-units, private guard dir, root nullglob, guarded boot revert
        self.assertIn("hearthav-notify.service", script)
        self.assertIn("--no-pager --no-legend --full --plain list-units", script)
        self.assertIn("/var/lib/private/hearthav-guard", script)
        self.assertIn("shopt -s nullglob", script)
        self.assertIn("if ! revert_bpf_lsm_boot; then", script)
        # H5: 2000 MiB core disk budget and TMPDIR isolation for build-core.py
        self.assertIn("local_need_mib=$((local_need_mib + 2000))", script)
        self.assertIn('env TMPDIR="$BUILD_TMP"', script)
        # H6: Debian 13 clamav-freshclam-once.service support
        self.assertIn("clamav-freshclam-once.service", script)
        # M3: --no-bpf-lsm only disables bootloader edits, preserving HearthWall when BPF LSM active
        self.assertIn("ENABLE_BPF_LSM=0", script)
        self.assertIn('if [[ $BPF_LSM_STATE == "active" ]]; then', script)
        # M6: python3.14 support, rpm --whatprovides, EL9-safe GUI launch
        self.assertIn("/usr/bin/python3.14", script)
        self.assertIn('rpm -q --whatprovides "$pkg"', script)
        self.assertIn('nohup "$PY_BIN" -IB "$APP_BIN" gui </dev/null >/dev/null 2>&1 &', script)
        # M8: SteamOS delegation precedes WORK_DIR creation
        self.assertLess(
            script.index('if [[ $PKG_FAMILY == "steam" ]]; then'),
            script.index("WORK_DIR=$(make_private_workdir)"),
        )
        # M9: Rescue .deb staged/verified before begin_install
        self.assertLess(
            script.index("stage_verified_rescue_deb"),
            script.index("begin_install --docker"),
        )
        # M10: rustup-init downloaded to file, not curl | sh
        self.assertNotIn("sh.rustup.rs | sh", script)
        self.assertIn("rustup-init.sh", script)
        # C3: Step 5 passes --no-unified when CORE_BUILT=0 and OPT_WATCH=1, and --autostart when OPT_WATCH=1
        self.assertIn("SETUP_ARGS+=(--no-unified)", script)
        self.assertIn("SETUP_ARGS+=(--autostart)", script)
        # L1: no eval in menu parser
        self.assertNotIn('eval "$("$PY_BIN"', script)


if __name__ == "__main__":
    unittest.main()
