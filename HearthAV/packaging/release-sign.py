#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Sign or verify this release's SHA256SUMS using OpenSSL 3 and an independent public-key pin."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parents[1] if _HERE.name == "packaging" else _HERE.parent
OPENSSL = "/usr/bin/openssl"
PUB = ROOT/"HearthAV-release.pem"
SIG = ROOT/"SHA256SUMS.sig"
SUMS = ROOT/"SHA256SUMS"


def inventory():
    # Read the package version without executing any unverified application code.
    guard_path = ROOT / "HearthAV/src/audit_policy/guard.py"
    if not guard_path.is_file():
        guard_path = ROOT / "HearthAV/guard.py"
    versions = re.findall(rb'^RELEASE = "([0-9][0-9a-z.+~-]*)"$',
                          guard_path.read_bytes(), re.M)
    if len(versions) != 1:
        raise ValueError("Expected one desktop release version in guard.py")
    return ("HearthAV-Setup.run", "HearthAV-linux-x86_64.tar.gz",
            f"HearthAV/prebuilt/hearthav_{versions[0].decode('ascii')}_amd64.deb",
            "HearthAV-Offline-amd64.deb", "HearthAV-offline-tools-x86_64.iso",
            "HearthAV/install.sh", "HearthAV/packaging/installer.py", "HearthAV/packaging/package.py",
            "HearthAV/packaging/release-sign.py", "HearthAV/src/setup/setup_desktop.py", "HearthAV/src/setup/setup_apt.py", "HearthAV/src/setup/setup_rollback.py",
            "HearthAV/src/setup/setup_bootloader.py", "HearthAV/src/setup/setup_deb.py", "HearthAV/src/setup/setup_plan.py",
            "HearthAV/src/setup/setup_platform.py", "HearthAV/src/setup/setup_selfprotect.py",
            "HearthAV/src/setup/setup_stage.py",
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
            "HearthAV/src/scanning/hearthprobe_deep_rules.py",
            "HearthAV/src/scanning/hearthprobe_deep_stream.py",
            "HearthAV/src/scanning/hearthprobe_deep.py",
            "HearthAV/src/monitoring/hearth_mesh_rules.py",
            "HearthAV/src/monitoring/hearth_mesh_bridge.py",
            "HearthAV/src/monitoring/hearth_mesh.py")


def checksums():
    return "".join(f"{sha((ROOT/name).read_bytes())}  {name}\n" for name in inventory()).encode()


def openssl(*args, payload=None):
    return subprocess.run([OPENSSL, *args], cwd=ROOT, check=True, input=payload,
                          stdout=subprocess.PIPE, env={"PATH":"/usr/bin:/bin","LANG":"C"}).stdout


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify(pin):
    if not re.fullmatch("[0-9a-f]{64}", pin) or sha(PUB.read_bytes()) != pin:
        raise ValueError("Incorrect independent public-key fingerprint")
    openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(PUB),
            "-in", str(SUMS), "-sigfile", str(SIG))
    if checksums() != SUMS.read_bytes():
        raise ValueError("Artifact or inventory mismatch")
    print("Signature and all listed files verified")


def sign(source):
    # Only for the release manager in a trusted build tree. Never persist ephemeral secrets.
    for path in (PUB,SIG,SUMS):
        if path.is_symlink() or (path.exists() and path.stat().st_nlink != 1):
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
    SUMS.write_bytes(checksums())
    signature = openssl("pkeyutl","-sign","-rawin","-inkey",str(key),"-in",str(SUMS),payload=payload)
    PUB.write_bytes(pub)
    SIG.write_bytes(signature)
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
