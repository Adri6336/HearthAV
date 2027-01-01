#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Offline Ed25519 release bundles. No package scripts, downloads or live installation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

_HERE = Path(__file__).resolve().parent
_APP_ROOT = _HERE.parents[1] if _HERE.parent.name == "src" and (_HERE.parents[1] / "hearthav").is_file() else _HERE
if __name__ == "__main__":
    sys.path.insert(0, str(_HERE))
    if (_APP_ROOT / "src").is_dir():
        for _sub in sorted((_APP_ROOT / "src").iterdir()):
            if _sub.is_dir():
                sys.path.insert(0, str(_sub))
import guard

PUBLIC_PREFIX = bytes.fromhex("302a300506032b6570032100")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "OPENSSL_CONF": "/dev/null"}
# Only these names may cross the staging boundary. The Debian packages include
# the native worker, embedded BPF objects, units and installed inventories.
PAYLOAD = {"desktop.deb": 16 << 20, "core.deb": 128 << 20, "recovery.iso": 2 << 30,
           "policy.json": 256 << 10}
BUNDLE = {**PAYLOAD, "manifest.json": 4096, "manifest.sig": 64}
HEX = re.compile("[0-9a-f]{64}")
STATE = Path("/var/lib/hearth-managed")
TRUST = Path("/etc/hearthav-trust/keys.json")
RESERVE = 256 << 20


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def encode(obj):
    return (guard.canonical(obj)+"\n").encode("ascii")


def decode(raw, keys):
    obj = json.loads(raw)
    require(isinstance(obj, dict) and obj.keys() == set(keys) and encode(obj) == raw,
            "Invalid fields or noncanonical JSON")
    return obj


def digest(value):
    return type(value) is str and bool(HEX.fullmatch(value))


def number(n):
    return type(n) is int and 0 < n < 2**63


def openssl(*args):
    return subprocess.run(["/usr/bin/openssl", *args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10,
                          env=ENV, cwd="/", check=True).stdout


def verify_signature(public_der, data, signature):
    require(type(public_der) is bytes and len(public_der) == 44 and public_der.startswith(PUBLIC_PREFIX)
            and public_der[12:] not in (bytes(32), b"\x01"+bytes(31))
            and type(data) is bytes and 0 < len(data) <= 16 << 20
            and type(signature) is bytes and len(signature) == 64, "Invalid Ed25519 input")
    # OpenSSL's Ed25519 one-shot verifier needs a seekable message.
    with tempfile.TemporaryDirectory() as folder:
        key, message, sig = [Path(folder)/name for name in ("public", "message", "signature")]
        key.write_bytes(public_der)
        message.write_bytes(data)
        sig.write_bytes(signature)
        try:
            openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", key,
                    "-in", message, "-sigfile", sig)
        except subprocess.CalledProcessError:
            raise ValueError("Ed25519 signature rejected") from None


def trust():
    guard.trusted_parent(Path("/"), str(TRUST)[1:], 0)
    raw = guard.read_file(TRUST, 4096, 0, 0o644)
    keys = decode(raw, ("release", "emergency", "minimum"))
    release = keys["release"]
    require(type(release) is list and 1 <= len(release) <= 8 and all(map(digest, release))
            and len(set(release)) == len(release) and digest(keys["emergency"])
            and keys["emergency"] not in release and number(keys["minimum"]),
            "Provision independent release and emergency keys and a minimum generation")
    return keys


def transfer(source, limit, destination=None, *, denied_reader=False):
    """Stream once from a pinned regular file, without activating special files."""
    fd = os.open(source, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit and
                (st.st_nlink == 1 or denied_reader and destination is None and st.st_nlink > 1),
                "Unexpected file type, link count or size for "+source.name)
        h = hashlib.sha256()
        remaining = st.st_size
        with open(f"/proc/self/fd/{fd}", "rb") as inp:
            while remaining:
                part = inp.read(min(remaining, 1 << 20))
                require(part, "Truncated payload")
                h.update(part)
                if destination is not None:
                    destination.write(part)
                remaining -= len(part)
        require(os.fstat(fd).st_ctime_ns == st.st_ctime_ns and os.path.samestat(source.lstat(), st),
                "Payload changed during verification")
        return h.hexdigest()
    finally:
        os.close(fd)


def inventory(folder, expected):
    require(stat.S_ISDIR(folder.lstat().st_mode), "Use a real release directory")
    missing = set(expected)
    with os.scandir(folder) as entries:
        for entry in entries:
            require(entry.name in missing, "Unexpected release inventory")
            missing.remove(entry.name)
    require(not missing, "Incomplete release inventory")


def manifest(folder, keys, now, *, full=True):
    inventory(folder, BUNDLE)
    raw = guard.read_file(folder/"manifest.json", 4096)
    m = decode(raw, ("format", "serial", "issued", "expires", "key", "files", "desktop", "core"))
    require(m["format"] == "hearth-managed-v1" and digest(m["key"]) and m["key"] in keys["release"],
            "Release key is not trusted")
    verify_signature(PUBLIC_PREFIX + bytes.fromhex(m["key"]), raw, guard.read_file(folder/"manifest.sig", 64))
    require(number(m["serial"]) and m["serial"] >= keys["minimum"] and number(m["issued"])
            and number(m["expires"]) and m["issued"] <= now < m["expires"] <= m["issued"]+90*86400,
            "Release expired, issued in the future or below the minimum version")
    require(digest(m["desktop"]) and digest(m["core"]) and type(m["files"]) is dict
            and m["files"].keys() == PAYLOAD.keys() and all(map(digest, m["files"].values())),
            "Incomplete signed release inventory")
    for name, limit in PAYLOAD.items():
        if full or name == "policy.json":
            require(transfer(folder/name, limit) == m["files"][name], "Changed payload "+name)
    return guard.sha(raw), m


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_new(path, data, mode=0o600):
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fchmod(f.fileno(), mode)
        os.fsync(f.fileno())


def stage(source, store, keys, now):
    """Only the verified copy becomes visible. Leave the previous generation intact."""
    inventory(source, BUNDLE)
    with tempfile.TemporaryDirectory(dir=store) as tmp:
        candidate = Path(tmp)/"bundle"
        candidate.mkdir(mode=0o700)
        for name, limit in BUNDLE.items():
            size = (source/name).lstat().st_size
            require(0 < size <= limit and shutil.disk_usage(store).free >= RESERVE + size,
                    "Check payload size and leave 256 MiB free for recovery")
            with (candidate/name).open("xb") as dest:
                transfer(source/name, size, dest)
                dest.flush()
                os.fchmod(dest.fileno(), 0o600)
                os.fsync(dest.fileno())
        identity, info = manifest(candidate, keys, now)
        sync_dir(candidate)
        target = store/identity
        if os.path.lexists(target):
            require(manifest(target, keys, now) == (identity, info), "Damaged staged release")
        else:
            candidate.rename(target)
            sync_dir(store)
        return identity, info


def checkpoint():
    try:
        if STATE.is_absolute():
            guard.trusted_parent(Path("/"), str(STATE/"checkpoint")[1:], 0)
        raw = guard.read_file(STATE/"checkpoint", 1024, 0, 0o600)
    except FileNotFoundError:
        return None
    record = decode(raw, ("active", "previous", "high", "epoch"))
    require(digest(record["active"]) and (record["previous"] is None or digest(record["previous"]))
            and number(record["high"]) and number(record["epoch"]), "Invalid release checkpoint")
    return record


def transition(old, identity, info, keys, now, permit=None):
    """Emergency reversion never decreases the high-water mark or reuses a permit."""
    require(digest(identity) and number(info["serial"]), "Invalid generation")
    high = old["high"] if old else 0
    if old and old["active"] == identity:
        require(permit is None, "Rollback must change the generation")
        return old
    if info["serial"] <= high:
        require(old and identity == old["previous"] and permit is not None,
                "Replay rejected. Rollback requires separate authorization for the previous release")
        raw, signature = permit
        verify_signature(PUBLIC_PREFIX+bytes.fromhex(keys["emergency"]), raw, signature)
        auth = decode(raw, ("format", "from", "to", "epoch", "issued", "expires"))
        require(auth["format"] == "hearth-rollback-v1" and auth["from"] == old["active"]
                and auth["to"] == identity and number(auth["epoch"]) and auth["epoch"] == old["epoch"]
                and number(auth["issued"]) and number(auth["expires"])
                and auth["issued"] <= now < auth["expires"] <= auth["issued"]+3600,
                "Rollback approval does not match this transition or has expired")
    else:
        require(permit is None, "Emergency approval is only for rollback")
    return {"active": identity, "previous": old["active"] if old else None,
            "high": max(high, info["serial"]), "epoch": old["epoch"]+1 if old else 1}


def commit(record):
    # The caller holds the root-only transaction lock through all live probes.
    with tempfile.TemporaryDirectory(dir=STATE) as tmp:
        path = Path(tmp)/"checkpoint"
        write_new(path, encode(record))
        os.replace(path, STATE/"checkpoint")
        sync_dir(STATE)


def sign(folder, key, serial, lifetime):
    """Publisher only. Input packages must be trusted local builds."""
    require(os.getuid() and os.getuid() == os.geteuid() and 1 <= lifetime <= 90 and number(serial),
            "Use a regular build account, a positive version and 1 to 90 days")
    key = key.resolve(strict=True)
    require(not key.is_relative_to(folder.resolve()) and not key.is_relative_to(_APP_ROOT)
            and not key.stat().st_mode & 0o077, "Keep the private key outside the source and bundle, mode 0600")
    inventory(folder, PAYLOAD)
    public = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")
    require(public.startswith(PUBLIC_PREFIX) and len(public) == 44, "Use an Ed25519 key")
    issued = int(time.time())
    files = {name: transfer(folder/name, limit) for name, limit in PAYLOAD.items()}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for package in ("desktop.deb", "core.deb"):
            subprocess.run(["/usr/bin/dpkg-deb", "-x", "--", folder/package, root], env=ENV, check=True, timeout=60)
        desk, core = guard.verify(root, os.getuid()), guard.verify_core(root, os.getuid())
        require(desk["ok"] and core.get("unified") and not core["failures"], "Rebuild both package inventories")
    data = dict(format="hearth-managed-v1", serial=serial, issued=issued, expires=issued+lifetime*86400,
                key=public[12:].hex(), files=files, desktop=desk["manifest"], core=core["manifest"])
    raw = encode(data)
    write_new(folder/"manifest.json", raw, 0o644)
    signature = openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", (folder/"manifest.json").absolute())
    write_new(folder/"manifest.sig", signature, 0o644)
    manifest(folder, {"release": [data["key"]], "minimum": serial}, issued)
    print("Generation", guard.sha(raw), "Ed25519 public key", data["key"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--sign", type=Path, metavar="PRIVATE_KEY")
    parser.add_argument("--serial", type=int)
    parser.add_argument("--days", type=int, default=30)
    args = parser.parse_args()
    try:
        if args.sign:
            sign(args.bundle, args.sign, args.serial, args.days)
        else:
            print("Verified generation", manifest(args.bundle, trust(), time.time())[0])
    except (OSError, ValueError, subprocess.SubprocessError, RecursionError) as exc:
        sys.exit(str(exc))
