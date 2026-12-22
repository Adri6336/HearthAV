#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Store the ISO boot layout once and recreate verified USB media during setup."""
import argparse
from contextlib import contextmanager
import fcntl
import gzip
import hashlib
import mmap
import os
from pathlib import Path
import stat
import struct
import tempfile
import zlib


IMAGE_ROOT = Path("/usr/lib/hearthav-rescue-image")
ISO = "HearthAV-Rescue-amd64.iso"
LAYOUT = "iso-layout.gz"
# mcopy writes initrd.img, then vmlinuz. Preserve the surrounding bytes,
# including partition tables, bootloader, FAT cluster padding and ISO metadata.
HEADER = struct.Struct("<8sIII32s")
MAGIC = b"HAVISO01"
MAX_LAYOUT = 8 * 1024**2
MAX_IMAGE = 1024**3
CHUNK = 1024**2


@contextmanager
def _input(path, limit, *, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(fd)
        owners = (os.getuid(),) if private else (0, os.getuid())
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid not in owners
                or st.st_mode & 0o022 or not 0 < st.st_size <= limit):
            raise ValueError(f"Unsafe or invalid Rescue file {path}")
        yield stream


def pack(directory, image):
    """Keep only the bytes missing from the one-boot package. Fail on fragmentation."""
    with _input(image, MAX_IMAGE) as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data:
        pieces = []
        pos = 0
        for name in ("initrd.img", "vmlinuz"):
            with _input(directory / name, MAX_IMAGE) as payload:
                block = payload.read(CHUNK)
                start = data.find(block, pos)
                if start < 0 or start - pos > MAX_LAYOUT:
                    raise ValueError(f"Cannot locate {name} in the Rescue ISO")
                pieces.append(data[pos:start])
                pos = start
                while block:
                    if data[pos:pos+len(block)] != block:
                        raise ValueError(f"Non-contiguous {name} in the Rescue ISO")
                    pos += len(block)
                    block = payload.read(CHUNK)
        if len(data) - pos + sum(map(len, pieces)) > MAX_LAYOUT:
            raise ValueError("Unexpected Rescue ISO layout size")
        pieces.append(data[pos:])
        with gzip.open(directory / LAYOUT, "xb", compresslevel=6) as output:
            output.write(HEADER.pack(MAGIC, *map(len, pieces), hashlib.sha256(data).digest()))
            output.writelines(pieces)
        (directory / LAYOUT).chmod(0o644)


def _layout():
    try:
        with _input(IMAGE_ROOT / LAYOUT, MAX_LAYOUT + CHUNK) as source, gzip.GzipFile(fileobj=source) as gz:
            data = gz.read(HEADER.size + MAX_LAYOUT + 1)
    except FileNotFoundError as exc:
        raise ValueError("Rescue package lacks the ISO layout. Rebuild with ./install-hearthav.sh --rebuild.") from exc
    except (gzip.BadGzipFile, EOFError, zlib.error) as exc:
        raise ValueError("Damaged Rescue ISO layout") from exc
    if not HEADER.size <= len(data) <= HEADER.size + MAX_LAYOUT:
        raise ValueError("Invalid Rescue ISO layout length")
    magic, a, b, c, digest = HEADER.unpack_from(data)
    if magic != MAGIC or HEADER.size + a + b + c != len(data):
        raise ValueError("Invalid Rescue ISO layout")
    body = data[HEADER.size:]
    return digest.hex(), (body[:a], body[a:a+b], body[a+b:])


def _stream(source):
    digest = hashlib.sha256()
    size = 0
    for block in iter(lambda: source.read(CHUNK), b""):
        size += len(block)
        if size > MAX_IMAGE:
            raise ValueError("Oversized Rescue image")
        digest.update(block)
    return digest.hexdigest()


def _assemble(output, pieces, expected):
    for prefix, name in zip(pieces, ("initrd.img", "vmlinuz", None), strict=True):
        output.write(prefix)
        if name:
            with _input(IMAGE_ROOT / name, MAX_IMAGE - output.tell()) as source:
                for block in iter(lambda: source.read(CHUNK), b""):
                    if output.tell() + len(block) > MAX_IMAGE:
                        raise ValueError("Oversized Rescue image")
                    output.write(block)
    output.flush()
    os.fsync(output.fileno())
    output.seek(0)
    if _stream(output) != expected:
        raise ValueError("Rescue ISO failed SHA-256 verification. Reinstall the matching Rescue package.")


def _read_existing(path, *, checksum=False):
    try:
        with _input(path, 128 if checksum else MAX_IMAGE, private=True) as stream:
            return stream.read(129) if checksum else _stream(stream)
    except FileNotFoundError:
        return None


def export(*, verify_only=False, expected_sha=None):
    """Publish a verified ISO and checksum as the desktop user. Preserve unrelated files."""
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError("Create the Rescue ISO as the desktop user.")
    expected, pieces = _layout()
    if expected_sha is not None and expected != expected_sha:
        raise ValueError("Installed Rescue image differs from the selected package.")
    folder = Path.home() / "HearthAV-Rescue"
    target = folder / ISO
    checksum = folder / (ISO + ".sha256")
    if not verify_only:
        folder.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.getuid() or st.st_mode & 0o022:
            raise ValueError(f"Use a directory owned and writable only by you at {folder}")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = _read_existing(target)
        saved = _read_existing(checksum, checksum=True)
        line = f"{expected}  {ISO}\n".encode("ascii")
        if current == expected and saved == line:
            return target
        if verify_only:
            raise ValueError(f"Missing or mismatched Rescue ISO or checksum in {folder}")
        if current and current != expected and saved != f"{current}  {ISO}\n".encode("ascii"):
            raise ValueError(f"Move the existing unverified {target} aside before retrying.")
        if saved and (len(saved) != len(line) or saved[64:] != line[64:]
                      or any(c not in b"0123456789abcdef" for c in saved[:64])):
            raise ValueError(f"Move the unrecognized checksum {checksum} aside before retrying.")
        with tempfile.TemporaryDirectory(dir=folder, prefix=".build-") as work:
            sha = Path(work) / checksum.name
            sha.write_bytes(line)
            sha.chmod(0o600)
            if current != expected:
                tmp = Path(work) / ISO
                with tmp.open("x+b") as output:
                    os.fchmod(output.fileno(), 0o600)
                    _assemble(output, pieces, expected)
                tmp.replace(target)
            sha.replace(checksum)
        return target
    finally:
        os.close(fd)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--pack", nargs=2, type=Path, metavar=("DIRECTORY", "ISO"))
    mode.add_argument("--verify", action="store_true", help="check the installed ISO without writing")
    parser.add_argument("--expect", help="SHA-256 from the selected Rescue package")
    args = parser.parse_args()
    try:
        if args.pack:
            pack(*args.pack)
        else:
            print(export(verify_only=args.verify, expected_sha=args.expect))
    except (OSError, ValueError) as error:
        parser.exit(1, f"Could not prepare the Rescue ISO. {error}\n")
