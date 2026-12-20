#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Offline checks for a trusted local build of the desktop and Unified core packages."""
from pathlib import Path
import array
import bz2
import gzip
import io
import json
import lzma
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import generation
import guard
from test_managed import POLICY


def test_bundle(packages, work):
    """Exercise the real pair with a disposable key. The ISO fixture is inert."""
    key = work/"test.key"
    generation.openssl("genpkey", "-algorithm", "ED25519", "-out", key)
    public = generation.openssl("pkey", "-in", key, "-pubout", "-outform", "DER")
    keys = {"release": [public[12:].hex()], "minimum": 24}
    folder = work/"release"
    store = work/"store"
    folder.mkdir()
    store.mkdir()
    for path, name in zip(packages, ("desktop.deb", "core.deb"), strict=True):
        shutil.copyfile(path, folder/name)
    (folder/"policy.json").write_bytes(generation.encode(POLICY))
    (folder/"recovery.iso").write_bytes(b"test fixture only")
    generation.sign(folder, key, 24, 1)
    identity, info = generation.stage(folder, store, keys, time.time())
    (folder/"recovery.iso").write_bytes(b"changed")
    try:
        generation.stage(folder, store, keys, time.time())
    except ValueError as exc:
        assert "Changed payload recovery.iso" in str(exc)
    else:
        raise AssertionError("accepted a changed payload")
    assert generation.manifest(store/identity, keys, time.time()) == (identity, info)
    print("PASS disposable bundle signing, staging and tamper rejection")


def worker_test(program, work):
    def tarred(data):
        with io.BytesIO() as buf:
            with tarfile.open(fileobj=buf, mode="w") as archive:
                info = tarfile.TarInfo("report.txt")
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            return buf.getvalue()

    def stored(data):
        with io.BytesIO() as buf:
            with zipfile.ZipFile(buf, "w") as archive:
                archive.writestr("report.txt", data)
            return buf.getvalue()

    def with_zip_flag(data, offset, value):
        # Change both headers in an inert local copy. No key or real data.
        sample = bytearray(data)
        sample[offset] = sample[sample.index(b"PK\x01\x02") + offset + 2] = value
        return sample

    with tempfile.TemporaryFile() as file:
        client, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with client, child, subprocess.Popen([program], stdin=child, env={"RAYON_NUM_THREADS": "1"}) as process:
            child.close()
            client.settimeout(5)
            def scan(handle, result):
                fds = array.array("i", [handle.fileno()])
                client.sendmsg([b"scan"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, fds)])
                actual = client.recv(64)
                assert actual == result, (actual, result)
            try:
                scan(file, b"incomplete")  # writable
                sample = work/"sample"
                ordinary = stored(b"hello")
                compressed = gzip.compress(b"hello", mtime=0)
                capped = b"0" * (512 * 1024 + 1)
                xz = lzma.compress(b"hello")
                bz = bz2.compress(b"hello")
                for data, verdict in [(b"plain text", b"no-match"),
                                      (b"\x7fELF", b"incomplete"),
                                      (ordinary, b"no-match"),
                                      (stored(b""), b"no-match"),
                                      (with_zip_flag(ordinary, 6, 1), b"incomplete"),
                                      (with_zip_flag(ordinary, 8, 99), b"incomplete"),
                                      (stored(capped), b"incomplete"),
                                      (tarred(b"hello"), b"no-match"),
                                      (tarred(capped), b"incomplete"),
                                      (compressed, b"no-match"),
                                      (compressed[:-4], b"incomplete"),
                                      (compressed[:12], b"incomplete"),
                                      (gzip.compress(b"", mtime=0), b"no-match"),
                                      (compressed * 2, b"no-match"),
                                      (compressed + compressed[:-3], b"incomplete"),
                                      (bz, b"no-match"),
                                      (bz2.compress(b""), b"no-match"),
                                      (bz[:18], b"incomplete"),
                                      (bz[:-1], b"incomplete"),
                                      (xz, b"no-match"),
                                      (lzma.compress(b""), b"no-match"),
                                      (xz[:16], b"incomplete"),
                                      (xz[:-1], b"incomplete"),
                                      (b"\x28\xb5\x2f\xfd\x20\x00\x01\0\0", b"no-match"),
                                      (b"\x28\xb5\x2f\xfd\x20\x01\x09\0\0", b"incomplete"),
                                      (b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!", b"review"),
                                      (b"plain text", b"no-match")]:
                    sample.write_bytes(data)
                    with sample.open("rb") as inp:
                        scan(inp, verdict)
                with sample.open("wb") as out:
                    out.truncate(16*1024**2+1)
                with sample.open("rb") as inp:
                    scan(inp, b"incomplete")
                lines = Path(f"/proc/{process.pid}/status").read_text().splitlines()
                info = dict(row.split(":", 1) for row in lines)
                for key in ("CapEff", "CapAmb", "CapPrm"):
                    assert int(info[key], 16) == 0
                assert int(info["NoNewPrivs"]) == 1 and int(info["Seccomp"]) == 2
            finally:
                process.terminate()
                process.wait(timeout=5)


def feed_boundaries(ctl):
    """Exercise the installed publisher at the full limit without loading a firewall."""
    deadline = int(time.time())+3600
    cmd = [ctl, "prepare-feed", "feodo", "mirror", str(deadline)]
    raw = ("203.0.113.19\n"+"".join(f"2001:db8:{i >> 16:x}::{i & 65535:x}\n" for i in range(249999))).encode()
    payload = subprocess.check_output(cmd, input=raw, timeout=30)
    prefix = b"hearth-feed-v1 feodo\n"+deadline.to_bytes(8,"big")+b"HAF1"
    assert payload.startswith(prefix) and len(payload) == len(prefix)+250000*18
    assert payload[len(prefix):len(prefix)+2] == bytes([4,32])
    assert payload[-18:-16] == bytes([6,128])
    for bad in (raw+b"203.0.113.21\n", b"203.0.113.0/24\n", b"192.168.0.1\n"):
        result = subprocess.run(cmd, input=bad, capture_output=True, timeout=30)
        assert result.returncode and not result.stdout
    print("PASS offline 250,000-host conversion, overflow, reserved and host-only rejection")


def vpn_drafts(ctl):
    """Exercise the same offline command as the GTK editor, from the extracted package."""
    def render(doc, kind, ip, port):
        return subprocess.run([ctl, "vpn-draft"], input=json.dumps([doc, kind, ip, port]),
                              capture_output=True, text=True, timeout=3)
    doc = 'profile = "strict"\n'
    for kind, ip, port in (("wireguard", "2001:db8::5", 51820),
                           ("openvpn-tcp", "198.51.100.5", 8443),
                           ("dns", "10.5.0.1", 53)):
        result = render(doc, kind, ip, port)
        assert result.returncode == 0 and not result.stderr
        doc = result.stdout
        assert render(doc, kind, ip, port).stdout == doc
    assert "[[endpoints]]" not in doc and "protected" not in doc
    rules = json.loads(subprocess.check_output([ctl, "rules"], input=doc, text=True, timeout=3))
    assert len(rules) == 4
    assert all((r["direction"], r["action"]) == ("out", "allow") for r in rules)
    assert {(r["protocol"], r["cidr"], r["port"]) for r in rules} == {
        ("udp", "2001:db8::5/128", 51820), ("tcp", "198.51.100.5/32", 8443),
        ("tcp", "10.5.0.1/32", 53), ("udp", "10.5.0.1/32", 53)}
    for invalid in (render(doc, "wireguard", "0.0.0.0/0", 443),
                    render(doc.replace('action = "allow"', 'action = "deny"'), "dns", "10.5.0.1", 53)):
        assert invalid.returncode and not invalid.stdout
    print("PASS exact VPN client and dual-protocol DNS rules, duplicate handling and conflict rejection")


def check(directory, work):
    tree = work/"root"
    packages = []
    for mask in ["hearthav_*.deb", "hearthav-core_*.deb"]:
        package, = directory.glob(mask)
        packages.append(package)
        meta = subprocess.check_output(["dpkg-deb", "--ctrl-tarfile", package])
        with tarfile.open(fileobj=io.BytesIO(meta)) as archive:
            assert set(archive.getnames()) <= {".", "./control", "./md5sums"}
        subprocess.run(["dpkg-deb", "-x", package, tree], check=True)
    for verify in guard.verify, guard.verify_core:
        report = verify(tree, os.getuid())
        assert report["manifest"] and not report["failures"], report
    units = tree/"usr/lib/systemd/system"
    sources = Path(__file__).resolve().parents[1]/"system"
    for source in sources.iterdir():
        if source.suffix in {".service", ".socket", ".slice", ".timer"}:
            assert (units/source.name).read_bytes() == source.read_bytes(), f"Outdated unit: {source.name}"
    for name in sorted(guard.UNIFIED_COMMANDS):
        text = subprocess.check_output(["readelf", "-hlWd", tree/name], text=True, env={"LC_ALL": "C", "PATH": "/usr/bin"})
        stack = next(row for row in text.splitlines() if "GNU_STACK" in row)
        assert "DYN (Position-Independent Executable file)" in text and " RW " in stack, name
        assert "GNU_RELRO" in text and "BIND_NOW" in text, name
    ctl = tree/"usr/bin/hearth-ctl"
    for draft, success in [('profile = "balanced"', True), ('profile = "unknown"', False),
                           ('inbound = ["0.0.0.0/0"]', False)]:
        result = subprocess.run([ctl, "diff", "-"], capture_output=True, input=draft, text=True, timeout=3)
        assert (result.returncode == 0) == success
        assert ("table inet avfw" in result.stdout) == success
    feed_boundaries(ctl)
    vpn_drafts(ctl)
    worker_test(tree/guard.CORE_LIB/"hearth-scan-worker", work)
    print("PASS package inventories, binary protections, offline policy checks and sandboxed YARA-X worker")
    test_bundle(packages, work)


if __name__ == "__main__":
    if not __debug__ or not os.getuid() or len(sys.argv) != 2:
        raise SystemExit("Run as an ordinary user with a trusted package directory and assertions enabled.")
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(sys.argv[1]), Path(tmp))
