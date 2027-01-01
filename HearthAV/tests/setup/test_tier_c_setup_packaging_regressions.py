# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for Tier C setup, .deb validation, bootloader, and packaging fixes."""
from __future__ import annotations

import hashlib
import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import setup_bootloader
import setup_deb
import setup_platform
import setup_selfprotect


def _build_ar(members: list[tuple[str, bytes]]) -> bytes:
    buf = bytearray(b"!<arch>\n")
    for name, payload in members:
        hdr = f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(payload):<10}`\n".encode("ascii")
        buf.extend(hdr)
        buf.extend(payload)
        if len(payload) % 2:
            buf.extend(b"\n")
    return bytes(buf)


def _tar_bytes(files: list[tuple[str, bytes, int]], mode: str = "w:xz") -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode=mode) as tf:
        for name, data, fmode in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = fmode
            tf.addfile(info, io.BytesIO(data))
    return raw.getvalue()


class TestTierCSetupPackagingRegressions(unittest.TestCase):
    """Offline deterministic regressions covering Tier C4/C5 setup and packaging hardening."""

    def test_setup_deb_rejects_bad_ar_digits_disallowed_control_and_xz_trailer_tamper(self) -> None:
        bad_ar = b"!<arch>\n" + f"{'debian-binary':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{'+4':<10}`\n".encode("ascii") + b"2.0\n"
        with self.assertRaises(ValueError):
            setup_deb._parse_ar_members(io.BytesIO(bad_ar), len(bad_ar))

        with self.assertRaises(ValueError):
            setup_deb._parse_control_fields(b"Package: hearthav-offline\nArchitecture: amd64\nPre-Depends: bash\n")

        ctrl = _tar_bytes([("./control", b"Package: hearthav-offline\nArchitecture: amd64\n", 0o644)])
        data = _tar_bytes([
            ("./usr/lib/hearthav-offline/host.py", b"# ok\n", 0o644),
            ("./usr/lib/hearthav-offline/host.py", b"# dup\n", 0o644),
        ])
        dup_deb = _build_ar([("debian-binary", b"2.0\n"), ("control.tar.xz", ctrl), ("data.tar.xz", data)])
        with self.assertRaises(ValueError):
            setup_deb._inspect_deb_archive(io.BytesIO(dup_deb), len(dup_deb), "hearthav-offline")

        ww_data = _tar_bytes([("./usr/lib/hearthav-offline/host.py", b"# ww\n", 0o666)])
        ww_deb = _build_ar([("debian-binary", b"2.0\n"), ("control.tar.xz", ctrl), ("data.tar.xz", ww_data)])
        with self.assertRaises(ValueError):
            setup_deb._inspect_deb_archive(io.BytesIO(ww_deb), len(ww_deb), "hearthav-offline")

        good_data = bytearray(_tar_bytes([("./usr/lib/hearthav-offline/host.py", b"# ok\n", 0o644)]))
        good_deb = _build_ar([("debian-binary", b"2.0\n"), ("control.tar.xz", ctrl), ("data.tar.xz", bytes(good_data))])
        setup_deb._inspect_deb_archive(io.BytesIO(good_deb), len(good_deb), "hearthav-offline")
        good_data[-1] ^= 0xFF
        bad_deb = _build_ar([("debian-binary", b"2.0\n"), ("control.tar.xz", ctrl), ("data.tar.xz", bytes(good_data))])
        with self.assertRaises(ValueError):
            setup_deb._inspect_deb_archive(io.BytesIO(bad_deb), len(bad_deb), "hearthav-offline")

    def test_bootloader_rejects_append_and_unquoted_shell_metacharacters(self) -> None:
        with self.assertRaises(ValueError):
            setup_bootloader._grub_effective_assigns(['GRUB_CMDLINE_LINUX+=" quiet"\n'])
        with self.assertRaises(ValueError):
            setup_bootloader._parse_grub_assignment("GRUB_CMDLINE_LINUX=quiet splash\n")
        with self.assertRaises(ValueError):
            setup_bootloader._parse_grub_assignment("GRUB_CMDLINE_LINUX=quiet|evil\n")

    def test_selfprotect_verifies_scrypt_owner_auth_token(self) -> None:
        token = "owner-secret-token-123456"
        salt = bytes.fromhex("00112233445566778899aabbccddeeff")
        dk = hashlib.scrypt(token.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32).hex()
        verifier = f"scrypt${salt.hex()}${dk}"
        ok = setup_selfprotect.authorize_destructive_lifecycle(
            action="purge", auto_yes=True, interactive_tty=False,
            env={"HEARTH_OWNER_AUTH_TOKEN": token}, armed_tier=3,
            expected_token_sha256=verifier,
        )
        self.assertTrue(ok.allowed)
        bad = setup_selfprotect.authorize_destructive_lifecycle(
            action="purge", auto_yes=True, interactive_tty=False,
            env={"HEARTH_OWNER_AUTH_TOKEN": "wrong-secret-token-123456"}, armed_tier=3,
            expected_token_sha256=verifier,
        )
        self.assertFalse(bad.allowed)

    def test_packaging_inventory_and_trusted_python(self) -> None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("release_sign", _paths.HEARTH_ROOT / "packaging" / "release-sign.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        inv = set(mod.inventory())
        for req in (
            "HearthAV/packaging/build-setup.py",
            "HearthAV/packaging/portable.py",
            "HearthAV/src/desktop_ui/voices.py",
            "HearthAV/src/desktop_ui/desktop_choices.py",
            "HearthAV/src/desktop_ui/steam.py",
            "HearthAV/src/scanning/freshclam_status.py",
            "HearthAV/src/monitoring/deception.py",
            "HearthAV/src/setup/setup_ui.py",
        ):
            self.assertIn(req, inv)
        with tempfile.TemporaryDirectory() as td:
            link = Path(td) / "SUMS"
            link.symlink_to(Path(__file__))
            with self.assertRaises((OSError, ValueError)):
                mod._read_regular_nofollow(link)
        self.assertTrue(setup_platform.trusted_system_python().startswith("/"))


if __name__ == "__main__":
    unittest.main()
