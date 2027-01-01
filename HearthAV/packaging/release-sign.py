#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Sign or verify this release's SHA256SUMS using OpenSSL 3 and an independent public-key pin."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parents[1] if _HERE.name == "packaging" else _HERE.parent
OPENSSL = "/usr/bin/openssl"
PUB = ROOT/"HearthAV-release.pem"
SIG = ROOT/"SHA256SUMS.sig"
SUMS = ROOT/"SHA256SUMS"


def _read_regular_nofollow(path, max_bytes=2 * 1024 * 1024 * 1024):
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > max_bytes:
            raise ValueError(f"Untrusted release artifact path: {path}")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Release artifact exceeds size bound: {path}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _atomic_write_bytes(path, data, mode=0o644):
    if path.is_symlink() or (path.exists() and path.lstat().st_nlink != 1):
        raise ValueError(f"Untrusted output path: {path}")
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fchmod(fh.fileno(), mode)
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def inventory():
    # Read the package version without executing any unverified application code.
    guard_path = ROOT / "HearthAV/src/audit_policy/guard.py"
    if not guard_path.is_file():
        guard_path = ROOT / "HearthAV/guard.py"
    versions = re.findall(rb'^RELEASE = "([0-9][0-9a-z.+~-]*)"$',
                          _read_regular_nofollow(guard_path, 1024 * 1024), re.M)
    if len(versions) != 1:
        raise ValueError("Expected one desktop release version in guard.py")
    return ("HearthAV-Setup.run", "HearthAV-linux-x86_64.tar.gz",
            f"HearthAV/prebuilt/hearthav_{versions[0].decode('ascii')}_amd64.deb",
            "HearthAV-Offline-amd64.deb", "HearthAV-offline-tools-x86_64.iso",
            "HearthAV/install.sh", "HearthAV/packaging/installer.py", "HearthAV/packaging/package.py",
            "HearthAV/packaging/build-setup.py", "HearthAV/packaging/portable.py",
            "HearthAV/packaging/release-sign.py", "HearthAV/src/setup/setup_desktop.py", "HearthAV/src/setup/setup_apt.py", "HearthAV/src/setup/setup_rollback.py",
            "HearthAV/src/setup/setup_bootloader.py", "HearthAV/src/setup/setup_deb.py", "HearthAV/src/setup/setup_plan.py",
            "HearthAV/src/setup/setup_platform.py", "HearthAV/src/setup/setup_selfprotect.py",
            "HearthAV/src/setup/setup_stage.py", "HearthAV/src/setup/setup_ui.py",
            "HearthAV/src/desktop_ui/voices.py", "HearthAV/src/desktop_ui/desktop_choices.py",
            "HearthAV/src/desktop_ui/steam.py",
            "HearthAV/src/desktop_ui/installer_tui_term.py",
            "HearthAV/src/desktop_ui/installer_tui_luna.py",
            "HearthAV/src/desktop_ui/installer_tui_compositor.py",
            "HearthAV/src/desktop_ui/installer_tui_wm.py",
            "HearthAV/src/desktop_ui/installer_tui_session.py",
            "HearthAV/src/desktop_ui/installer_tui.py",
            "HearthAV/src/setup/gate_eligibility.py", "HearthAV/src/setup/setup_core.py",
            "HearthAV/system/90-hearthav-quiet-shield.conf",
            "HearthAV/system/org.hearthav.authority.policy",
            "HearthAV/system/org.hearthav.control.policy",
            "HearthAV/src/audit_policy/guard.py", "HearthAV/src/audit_policy/shipping_manifest.json",
            "HearthAV/src/audit_policy/state_fs.py",
            "HearthAV/hearthav", "HearthAV/prebuilt/hearth-engine",
            "HearthAV/prebuilt/hearth-shield", "HearthAV/prebuilt/hs_sandbox_launcher",
            "HearthAV/prebuilt/libhs_confinement.so", "HearthAV/prebuilt/libhs_lex_core.so",
            "HearthAV/prebuilt/libhs_atlas.so", "HearthAV/prebuilt/hs_atlas.bin",
            "HearthAV/prebuilt/libhi_core.so", "HearthAV/prebuilt/hearthav-offline-reader", "HearthAV/src/offline_rescue/offline.py",
            "HearthAV/src/offline_rescue/recovery.py", "HearthAV/src/offline_rescue/crossview_snap.py",
            "HearthAV/src/offline_rescue/tpm2_lsk.py", "HearthAV/src/offline_rescue/rescue_power_therm.py",
            "HearthAV/src/offline_rescue/rescue_provenance.py", "HearthAV/src/offline_rescue/rescue_pipeline.py",
            "HearthAV/src/scanning/scanner.py", "HearthAV/src/scanning/inspection.py",
            "HearthAV/src/scanning/scan_files.py", "HearthAV/src/scanning/scan_preflight.py",
            "HearthAV/src/scanning/freshclam_status.py",
            "HearthAV/src/scanning/hearthprobe_deep_rules.py",
            "HearthAV/src/scanning/hearthprobe_deep_stream.py",
            "HearthAV/src/scanning/hearthprobe_deep.py",
            "HearthAV/src/monitoring/deception.py",
            "HearthAV/src/monitoring/hearth_mesh_rules.py",
            "HearthAV/src/monitoring/hearth_mesh_bridge.py",
            "HearthAV/src/monitoring/hearth_mesh.py")


def checksums():
    return "".join(f"{sha(_read_regular_nofollow(ROOT/name))}  {name}\n" for name in inventory()).encode()


def openssl(*args, payload=None):
    return subprocess.run([OPENSSL, *args], cwd=ROOT, check=True, input=payload,
                          stdout=subprocess.PIPE, env={"PATH":"/usr/bin:/bin","LANG":"C"}).stdout


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify(pin):
    if not re.fullmatch("[0-9a-f]{64}", pin):
        raise ValueError("Incorrect independent public-key fingerprint")
    pub_bytes = _read_regular_nofollow(PUB, 65536)
    if sha(pub_bytes) != pin:
        raise ValueError("Incorrect independent public-key fingerprint")
    sums_bytes = _read_regular_nofollow(SUMS, 4 * 1024 * 1024)
    sig_bytes = _read_regular_nofollow(SIG, 65536)
    with tempfile.TemporaryDirectory(prefix="hearthav-verify-") as tmp:
        td = Path(tmp)
        tp, ts, tg = td / "pub.pem", td / "SHA256SUMS", td / "SHA256SUMS.sig"
        tp.write_bytes(pub_bytes)
        ts.write_bytes(sums_bytes)
        tg.write_bytes(sig_bytes)
        openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(tp),
                "-in", str(ts), "-sigfile", str(tg))
    if checksums() != sums_bytes:
        raise ValueError("Artifact or inventory mismatch")
    print("Signature and all listed files verified")


def sign(source):
    # Only for the release manager in a trusted build tree. Never persist ephemeral secrets.
    for path in (PUB,SIG,SUMS):
        if path.is_symlink() or (path.exists() and path.lstat().st_nlink != 1):
            raise ValueError("Untrusted output path")
    if source == "ephemeral":
        payload = openssl("genpkey","-algorithm","ED25519")
        key = "/dev/stdin"
    else:
        key = Path(source).resolve(strict=True)
        if key.is_relative_to(ROOT):
            raise ValueError("Keep the signing key outside the checkout")
        payload = None
    pub = openssl("pkey","-in",str(key),"-pubout",payload=payload)
    sums_bytes = checksums()
    with tempfile.TemporaryDirectory(prefix="hearthav-sign-") as tmp:
        ts = Path(tmp) / "SHA256SUMS"
        ts.write_bytes(sums_bytes)
        signature = openssl("pkeyutl","-sign","-rawin","-inkey",str(key),"-in",str(ts),payload=payload)
    _atomic_write_bytes(SUMS, sums_bytes)
    _atomic_write_bytes(PUB, pub)
    _atomic_write_bytes(SIG, signature)
    verify(sha(pub))
    print("Public key PEM SHA-256",sha(pub))


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    op=parser.add_mutually_exclusive_group(required=True)
    op.add_argument("--verify",metavar="TRUSTED_PUBLIC_KEY_SHA256")
    op.add_argument("--sign",metavar="ED25519_KEY_OR_ephemeral")
    args=parser.parse_args()
    try:
        if os.geteuid()==0:
            raise ValueError("Use a regular account")
        if args.verify is not None:
            verify(args.verify)
        else:
            sign(args.sign)
    except (ValueError,OSError,subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
