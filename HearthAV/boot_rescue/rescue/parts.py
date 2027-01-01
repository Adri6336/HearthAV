#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Split Rescue artifacts for GitHub uploads and verify them during reassembly."""
import argparse
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile


PART_SIZE = 24 * 1024 * 1024  # Leave room below GitHub's 25 MiB browser limit.
MANIFEST = "manifest.txt"
MAX_SIZE = 2 * 1024**3  # Bound work even for an untrusted manifest.


@contextmanager
def _regular(path, directory=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"Expected a regular file at {path}")
        yield stream


def _layout(size):
    if not 0 < size <= MAX_SIZE:
        raise ValueError("Expected a nonempty artifact up to 2 GiB")
    for number, offset in enumerate(range(0, size, PART_SIZE), 1):
        yield f"part-{number:04d}.bin", min(PART_SIZE, size - offset)


def _copy(source, dest, size, whole):
    part = hashlib.sha256()
    while size:
        block = source.read(min(size, 1024 * 1024))
        if not block:
            raise ValueError("Unexpected end of input")
        dest.write(block)
        part.update(block)
        whole.update(block)
        size -= len(block)
    return part.hexdigest()


def split(source, folder):
    """Write the manifest last so incomplete uploads cannot be joined."""
    whole = hashlib.sha256()
    checks = []
    with _regular(source) as stream:
        before = os.fstat(stream.fileno())
        layout = list(_layout(before.st_size))
        folder.mkdir()
        for name, size in layout:
            with (folder / name).open("xb") as dest:
                digest = _copy(stream, dest, size, whole)
            checks.append(f"{digest}  {name}\n")
        if os.fstat(stream.fileno()).st_ctime_ns != before.st_ctime_ns:
            raise ValueError("Source changed during the split")
    with (folder / MANIFEST).open("x", encoding="ascii") as manifest:
        manifest.write(f"HearthAV-v1 {before.st_size} {whole.hexdigest()}\n")
        manifest.writelines(checks)
    return whole.hexdigest()


def join(folder, output, expect_sha256=None):
    """Use only generated part names and publish the verified file without replacing anything."""
    if expect_sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", expect_sha256):
        raise ValueError("Invalid expected SHA-256 digest")
    directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with _regular(MANIFEST, directory) as manifest:
            data = manifest.read(8193)
        header, *checks = data.decode("ascii").splitlines() or [""]
        match = re.fullmatch(r"HearthAV-v1 ([1-9][0-9]{0,9}) ([0-9a-f]{64})", header)
        if not match or len(data) > 8192:
            raise ValueError("Invalid parts manifest")
        layout = list(_layout(int(match[1])))
        if len(layout) != len(checks):
            raise ValueError("Incorrect number of parts in manifest")
        whole = hashlib.sha256()
        with tempfile.NamedTemporaryFile(dir=output.parent) as dest:
            for (name, size), check in zip(layout, checks):
                with _regular(name, directory) as part:
                    if os.fstat(part.fileno()).st_size != size:
                        raise ValueError(f"Incorrect size for {name}")
                    digest = _copy(part, dest, size, whole)
                if check != f"{digest}  {name}":
                    raise ValueError(f"Invalid name or SHA-256 for {name}")
            if whole.hexdigest() != match[2] or (expect_sha256 is not None and whole.hexdigest() != expect_sha256):
                raise ValueError("Reassembled file failed SHA-256 verification")
            dest.flush()
            os.link(dest.name, output)
        return whole.hexdigest()
    finally:
        os.close(directory)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    for action, source, dest in ((split, "FILE", "NEW_DIR"), (join, "PARTS_DIR", "OUTPUT")):
        command = commands.add_parser(action.__name__)
        command.set_defaults(action=action)
        command.add_argument("source", metavar=source, type=Path)
        command.add_argument("dest", metavar=dest, type=Path)
        if action is join:
            command.add_argument("--expect-sha256", dest="expect_sha256", default=None)
    args = parser.parse_args()
    try:
        res = (args.action(args.source, args.dest, args.expect_sha256)
               if args.action is join else args.action(args.source, args.dest))
        print("SHA-256", res)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
