#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Store the ISO boot layout once and recreate verified USB media during setup."""
import argparse
from contextlib import ExitStack, contextmanager, suppress
from contextvars import ContextVar
import fcntl
import gzip
import hashlib
import mmap
import os
from pathlib import Path
import stat
import struct
import sys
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
_publication = ContextVar("rescue_publication", default=None)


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


def _identity(st):
    return st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size


def _identity_at(path):
    try:
        return _identity(path.lstat())
    except FileNotFoundError:
        return None


def _read_existing(path, *, checksum=False):
    try:
        with _input(path, 128 if checksum else MAX_IMAGE, private=True) as stream:
            before = _identity(os.fstat(stream.fileno()))
            value = stream.read(129) if checksum else _stream(stream)
            if _identity(os.fstat(stream.fileno())) != before:
                raise ValueError(f"Rescue file changed while reading {path}")
            return value, before
    except FileNotFoundError:
        return None, None


@contextmanager
def publication():
    """Keep successful exports reversible until the surrounding setup commits."""
    parent = _publication.get()
    with ExitStack() as changes:
        token = _publication.set(changes)
        try:
            yield changes
        finally:
            _publication.reset(token)
        if parent is not None:
            parent.enter_context(changes.pop_all())


@contextmanager
def _publish_pair(folder, directory, files):
    # Rename existing files on the same filesystem. Never copy a large ISO or
    # put the only surviving original in an auto-deleted temporary directory.
    backup = Path(tempfile.mkdtemp(dir=folder, prefix=".previous-"))
    private = backup.lstat()
    originals = {}
    published = {}

    def unchanged_dirs():
        return os.path.samestat(folder.lstat(), directory) and os.path.samestat(backup.lstat(), private)

    try:
        for source, target, before in files:
            if not unchanged_dirs() or _identity_at(target) != before:
                raise ValueError(f"Rescue destination changed during setup: {target}")
            # An interrupt can arrive as rename returns. Record which moves
            # actually happened, even when the call raises.
            if before is not None:
                old = backup / target.name
                try:
                    target.rename(old)
                finally:
                    moved = _identity_at(old)
                    if moved and moved[:2] == before[:2]:
                        originals[target] = moved
                        published[target] = None
                if target not in originals:
                    raise ValueError(f"Rescue backup changed during setup: {old}")
            staged = source.lstat()
            try:
                source.replace(target)
            finally:
                moved = _identity_at(target)
                if moved and moved[:2] == (staged.st_dev, staged.st_ino):
                    published[target] = moved
            if not published.get(target):
                raise ValueError(f"Rescue destination changed during setup: {target}")
        yield
    except BaseException:
        for target, installed in reversed(published.items()):
            old = backup / target.name
            try:
                if not unchanged_dirs() or _identity_at(target) != installed:
                    raise ValueError(f"Rescue destination changed after setup: {target}")
                if target in originals:
                    if _identity_at(old) != originals[target]:
                        raise ValueError(f"Rescue backup changed after setup: {old}")
                    old.rename(target)
                else:
                    target.unlink()
            except (OSError, ValueError) as exc:
                location = f" Previous file: {old}" if target in originals else ""
                with suppress(OSError):
                    print(f"Could not restore {target}: {exc}.{location}", file=sys.stderr)
        raise
    else:
        for target, before in originals.items():
            old = backup / target.name
            with suppress(OSError):
                if unchanged_dirs() and _identity_at(old) == before:
                    old.unlink()
    finally:
        with suppress(OSError):
            if unchanged_dirs():
                backup.rmdir()


def export(*, verify_only=False, expected_sha=None):
    """Publish a verified ISO and checksum as the desktop user. Preserve unrelated files."""
    with publication() as changes:
        return _export(changes, verify_only, expected_sha)


def _export(changes, verify_only, expected_sha):
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError("Create the Rescue ISO as the desktop user.")
    expected, pieces = _layout()
    if expected_sha is not None and expected != expected_sha:
        raise ValueError("Installed Rescue image differs from the selected package.")
    folder = Path.home() / "HearthAV-Rescue"
    target = folder / ISO
    checksum = folder / (ISO + ".sha256")
    if not verify_only:
        try:
            folder.mkdir(mode=0o700)
        except FileExistsError:
            pass
        else:
            created = folder.lstat()

            def remove_empty(error, *_):
                if error:
                    with suppress(OSError):
                        if os.path.samestat(folder.lstat(), created):
                            folder.rmdir()

            changes.push(remove_empty)
    fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.getuid() or st.st_mode & 0o022:
            raise ValueError(f"Use a directory owned and writable only by you at {folder}")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current, image_id = _read_existing(target)
        saved, checksum_id = _read_existing(checksum, checksum=True)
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
            files = []
            sha = Path(work) / checksum.name
            sha.write_bytes(line)
            sha.chmod(0o600)
            if current != expected:
                tmp = Path(work) / ISO
                with tmp.open("x+b") as output:
                    os.fchmod(output.fileno(), 0o600)
                    _assemble(output, pieces, expected)
                files.append((tmp, target, image_id))
            files.append((sha, checksum, checksum_id))
            changes.enter_context(_publish_pair(folder, st, files))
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
