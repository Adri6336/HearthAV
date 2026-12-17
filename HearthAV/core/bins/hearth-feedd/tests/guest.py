#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the confined fetcher against a synthetic HTTPS mirror only in QEMU."""
import argparse
import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

INIT = r"""#!/bin/sh
/bin/busybox --install -s /bin
set -eu
trap 'poweroff -f' EXIT
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /run
ip link set lo up
mkdir -m 711 /run/hearthd
chown 980:980 /run/hearthd
unprivileged() {
    uid=$1
    shift
    /bin/setpriv --reuid "$uid" --regid "$uid" --clear-groups --nnp --bounding-set=-all "$@"
}
chown 982:982 /key.pem
chmod 600 /key.pem
cd /mirror
unprivileged 982 /bin/openssl s_server -accept 127.0.0.1:9443 -HTTP -http_server_binmode -quiet -cert /cert.pem -key /key.pem >/run/mirror.log 2>&1 &
server=$!
sleep 1
kill -0 "$server" || { cat /run/mirror.log; exit 1; }
cd /
sender() {
    FIXTURE="$1"
    export FIXTURE
    cp "/config/$FIXTURE" /etc/hearthd/feed
    unprivileged 981 /verify --ignored --exact guest::sender --nocapture --test-threads=1
}
for case in untrusted wrong-name redirect unsigned tamper expired source private prefix4 prefix6; do
    sender "$case"
done
unprivileged 980 /verify --ignored --exact guest::receiver --nocapture --test-threads=1 &
receiver=$!
for i in $(seq 1 30); do
    test -S /run/hearthd/feed && break
    sleep 0.1
done
test -S /run/hearthd/feed
sender valid
wait "$receiver"
kill "$server"
echo HEARTH-FEED-HTTPS-PASS
"""


def fixtures(root):
    """New issuer, leaf and Ed25519 signing key for each isolated run."""
    issuer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Ephemeral guest CA")])

    def certificate(key, subject, ca):
        builder = (x509.CertificateBuilder()
                   .subject_name(subject)
                   .issuer_name(name)
                   .public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(hours=1))
                   .not_valid_after(now + datetime.timedelta(hours=1))
                   .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
        if not ca:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName("mirror.invalid")]), critical=False)
        return builder.sign(issuer, hashes.SHA256())

    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "mirror.invalid")])
    (root/"ca.der").write_bytes(certificate(issuer, name, True).public_bytes(serialization.Encoding.DER))
    (root/"cert.pem").write_bytes(certificate(leaf, subject, False).public_bytes(serialization.Encoding.PEM))
    (root/"key.pem").write_bytes(leaf.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    signing = ed25519.Ed25519PrivateKey.generate()
    public = signing.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    def payload(*peers):
        body = bytearray(b"HAF1")
        for peer in peers:
            network = ipaddress.ip_network(peer)
            body.extend((network.version, network.prefixlen))
            body.extend(int(network.network_address).to_bytes(16, "big"))
        return bytes(body)

    baseline = payload("203.0.113.9", "2001:db8:113::a")
    current = int(time.time())

    def signed(body, source="feodo", end=current + 1800):
        message = f"hearth-feed-v1 {source}\n".encode() + end.to_bytes(8, "big") + body
        return signing.sign(message) + message

    valid = signed(baseline)
    cases = {
        "valid": valid, "untrusted": valid, "wrong-name": valid, "redirect": b"",
        "tamper": valid[:-1] + bytes([valid[-1] ^ 1]), "unsigned": baseline,
        "expired": signed(baseline, end=current-60), "source": signed(baseline, "sslbl"),
        "private": signed(payload("10.0.0.1")),
        "prefix4": signed(payload("203.0.113.0/24")),
        "prefix6": signed(payload("2001:db8:113::/64")),
    }
    for case, body in cases.items():
        host = "other.invalid" if case == "wrong-name" else "mirror.invalid"
        url = f"https://{host}:9443/{case}"
        (root/"config"/case).write_text(f"feodo mirror {url} {public}\n")
        status = "200 OK"
        if case == "redirect":
            status = "302 Found\r\nLocation: https://mirror.invalid:9443/valid"
        headers = (f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\n"
                   "Content-Type: application/octet-stream\r\nConnection: close\r\n\r\n")
        (root/"mirror"/case).write_bytes(headers.encode() + body)


def main():
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit("Run unprivileged.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--bios")
    parser.add_argument("--firmware")
    parser.add_argument("--lib-path")
    args = parser.parse_args()
    build = subprocess.check_output([
        "cargo", "test", "--locked", "--no-run", "-p", "hearth-feedd",
        "--bin", "hearth-feedd", "--message-format=json"], cwd=Path(__file__).parent, text=True)
    binary, = [record["executable"] for line in build.splitlines()
               if (record := json.loads(line)).get("executable")]
    with tempfile.TemporaryDirectory(prefix="hearth-https-") as tmp:
        root = Path(tmp)/"fs"
        for directory in ("dev", "proc", "sys", "etc/hearthd", "run", "bin", "mirror", "config"):
            (root/directory).mkdir(mode=0o755, parents=True, exist_ok=True)
        (root/"etc/hosts").write_text("127.0.0.1 localhost mirror.invalid other.invalid\n")
        (root/"etc/nsswitch.conf").write_text("passwd: files\ngroup: files\nhosts: files\n")
        (root/"etc/passwd").write_text(
            "root:x:0:0:root:/:/bin/sh\nhearthd:x:980:980:receiver:/:/bin/false\n"
            "hearth-feedd:x:981:981:worker:/:/bin/false\nmirror:x:982:982:mirror:/:/bin/false\n")
        (root/"etc/group").write_text("root:x:0:\n")
        fixtures(root)
        shutil.copy("/usr/bin/busybox", root/"bin")
        (root/"bin/sh").symlink_to("busybox")
        for source, name in [(binary, "verify"), ("/usr/bin/openssl", "bin/openssl"),
                             ("/usr/bin/setpriv", "bin/setpriv")]:
            shutil.copy(source, root/name)
            deps = subprocess.check_output(["ldd", source], text=True)
            if "not found" in deps:
                raise SystemExit(deps)
            for path in re.findall(r"\s(/[^\s]+) \(0x", deps):
                dest = root/path.lstrip("/")
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(path, dest)
        (root/"init").write_text(INIT)
        (root/"init").chmod(0o755)
        image = Path(tmp)/"feed.cpio"
        with image.open("wb") as out:
            subprocess.run(["cpio", "--quiet", "-o", "-H", "newc", "--owner=0:0"], cwd=root,
                           input="".join(f"{p.relative_to(root)}\n" for p in root.rglob("*")).encode(),
                           stdout=out, check=True)
        cmd = [args.qemu, "-nodefaults", "-no-user-config", "-nic", "none", "-no-reboot",
               "-display", "none", "-monitor", "none", "-serial", "stdio", "-accel", "tcg",
               "-cpu", "max", "-m", "1536M", "-kernel", args.kernel, "-initrd", image,
               "-append", "console=ttyS0 loglevel=3 panic=-1 lsm=landlock,yama hearth_feed_guest"]
        if args.bios:
            cmd += ["-bios", args.bios]
        if args.firmware:
            cmd += ["-L", args.firmware]
        env = dict(os.environ, TMPDIR=tmp)
        if args.lib_path:
            env["LD_LIBRARY_PATH"] = args.lib_path
            env["QEMU_MODULE_DIR"] = str(Path(args.lib_path)/"qemu")
        output = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, timeout=120, text=True, env=env)
        print(output.stdout)
        if output.returncode or "HEARTH-FEED-HTTPS-PASS" not in output.stdout.splitlines() or \
                output.stdout.count("1 passed") != 12:
            raise SystemExit("HTTPS mirror guest verification failed.")


if __name__ == "__main__":
    main()
