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

ROOT = Path(__file__).resolve().parent.parent
OPENSSL = "/usr/bin/openssl"
PUB = ROOT/"HearthAV-release.pem"
SIG = ROOT/"SHA256SUMS.sig"
SUMS = ROOT/"SHA256SUMS"
FILES = ("HearthAV-linux-x86_64.tar.gz", "HearthAV/hearthav_4.0.0_amd64.deb",
         "HearthAV-offline-tools-x86_64.iso", "HearthAV/hearthav-offline-reader",
         "HearthAV/offline.py", "HearthAV/hearth-engine", "HearthAV/hearth-shield",
         "HearthAV/recovery.py", "HearthAV/scanner.py", "HearthAV/inspection.py")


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
    expected = "".join(f"{sha((ROOT/name).read_bytes())}  {name}\n" for name in FILES)
    if expected.encode() != SUMS.read_bytes():
        raise ValueError("Artifact or inventory mismatch")
    print("Signature and all ten artifacts verified")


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
    sums = "".join(f"{sha((ROOT/name).read_bytes())}  {name}\n" for name in FILES)
    SUMS.write_bytes(sums.encode())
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
