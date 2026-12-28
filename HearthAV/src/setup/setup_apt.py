#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Select a distribution-only APT command for the source and bundled installers."""
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys

APT = "/usr/bin/apt-get"
_UBUNTU = ("ubuntu.com", "canonical.com")
SOURCES = {
    "pop": ("system.sources", ("pop-os.org", *_UBUNTU)),
    "ubuntu": ("ubuntu.sources", _UBUNTU),
    "debian": ("debian.sources", ("debian.org",)),
    "linuxmint": ("official-package-repositories.list", ("linuxmint.com", *_UBUNTU, "debian.org")),
    "elementary": (("elementary.list", "ubuntu.sources"), ("elementary.io", *_UBUNTU)),
    "zorin": (("zorin.list", "ubuntu.sources"), ("zorinos.com", *_UBUNTU)),
    "kali": (("kali.list",), ("kali.org",)),
    "mx": (("mx.list", "debian.sources"), ("mxrepo.com", "debian.org")),
}
# Match a strict RFC-style archive hostname (no leading/trailing/consecutive dots or label hyphens).
_HOSTNAME = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*"
_ARCHIVE = re.compile(rf"^'https?://({_HOSTNAME})(?::[0-9]+)?/[^'\s]*' ", re.ASCII | re.IGNORECASE)
# Debian cloud images use root-owned deb822 mirror+file lists under /etc/apt/mirrors/.
_MIRROR_FILE = re.compile(
    r"^'mirror\+file:(/etc/apt/mirrors/[A-Za-z0-9._-]+)/dists/[^'\s]*' ",
    re.ASCII,
)
_MIRROR_URL = re.compile(rf"^https?://({_HOSTNAME})(?::[0-9]+)?(?:/[^\s]*)?$", re.ASCII | re.IGNORECASE)
_MIRRORS_DIR = Path("/etc/apt/mirrors")


def _domain_allowed(host, domains):
    lowered = host.lower()
    return any(("." + lowered).endswith("." + d) for d in domains)


def _trusted_root_dir(path, root_uid):
    try:
        meta = path.lstat()
    except OSError:
        return False
    return (
        stat.S_ISDIR(meta.st_mode)
        and meta.st_uid == root_uid
        and meta.st_uid != os.getuid()
        and not (meta.st_mode & 0o022)
    )


def _trusted_root_parents(path, root_uid):
    parents = []
    cur = path.parent
    while cur != cur.parent:
        parents.append(cur)
        cur = cur.parent
    return bool(parents) and all(_trusted_root_dir(parent, root_uid) for parent in reversed(parents))


def _trusted_root_file(path, *, max_bytes):
    try:
        meta = path.lstat()
    except OSError:
        return False
    root_uid = os.stat(APT).st_uid
    return (
        stat.S_ISREG(meta.st_mode)
        and meta.st_uid == root_uid
        and meta.st_uid != os.getuid()
        and not (meta.st_mode & 0o022)
        and 0 < meta.st_size <= max_bytes
    )


def _read_trusted_root_file(path, *, max_bytes):
    root_uid = os.stat(APT).st_uid
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        meta = os.fstat(fd)
        if (
            not stat.S_ISREG(meta.st_mode)
            or meta.st_uid != root_uid
            or meta.st_uid == os.getuid()
            or (meta.st_mode & 0o022)
            or not 0 < meta.st_size <= max_bytes
        ):
            return None
        chunks = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total == 0 or total > max_bytes:
            return None
        return b"".join(chunks).decode("utf-8", errors="strict")
    finally:
        os.close(fd)


def _mirror_list_allowed(mirror_path, domains, cache):
    if mirror_path in cache:
        return cache[mirror_path]
    ok = False
    try:
        root_uid = os.stat(APT).st_uid
        path = Path(mirror_path)
        if (
            _trusted_root_parents(path, root_uid)
            and _trusted_root_dir(_MIRRORS_DIR, root_uid)
            and _trusted_root_file(path, max_bytes=64 * 1024)
        ):
            content = _read_trusted_root_file(path, max_bytes=64 * 1024)
            urls = []
            if content is not None:
                for raw in content.splitlines():
                    stripped = raw.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    first = stripped.split()[0]
                    match = _MIRROR_URL.match(first)
                    if not match or not _domain_allowed(match[1], domains):
                        urls = []
                        break
                    urls.append(first)
            ok = bool(urls)
    except (OSError, UnicodeError):
        ok = False
    cache[mirror_path] = ok
    return ok


def _distribution_only(args, domains):
    # Ask APT itself to expand .list and deb822 entries without downloading.
    # Reject mixed lists before requesting approval or starting an update.
    try:
        result = subprocess.run([*args, "--print-uris", "update"], cwd="/", timeout=15,
                                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True)
    except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
        raise ValueError("Could not inspect APT sources. Check the distribution package list.") from exc
    lines = result.stdout.splitlines()
    mirror_cache = {}
    for line in lines:
        match = _ARCHIVE.match(line)
        if match:
            if not _domain_allowed(match[1], domains):
                return False
            continue
        mirror = _MIRROR_FILE.match(line)
        if mirror:
            if not _mirror_list_allowed(mirror[1], domains, mirror_cache):
                return False
            continue
        return False
    return bool(lines)


def command():
    """Return argv for refresh and install. Never fall back to all enabled repositories."""
    info = platform.freedesktop_os_release()
    names = (info.get("ID", "").lower(), *info.get("ID_LIKE", "").lower().split())
    distro = next((name for name in names if name in SOURCES), None)
    if not distro:
        raise ValueError("Could not identify this distribution's APT archive.")
    filenames, domains = SOURCES[distro]
    if isinstance(filenames, str):
        filenames = (filenames,)
    candidates = (*(Path("/etc/apt/sources.list.d") / name for name in filenames), Path("/etc/apt/sources.list"))
    root_uid = os.stat(APT).st_uid
    for path in candidates:
        if not _trusted_root_parents(path, root_uid) or not _trusted_root_file(path, max_bytes=256 * 1024):
            continue
        # Keep the original Signed-By settings. Do not delete other lists or
        # read/write a binary package cache shared with the full system plan.
        args = [APT, "-o", f"Dir::Etc::sourcelist={path}", "-o", "Dir::Etc::sourceparts=-",
                "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=",
                "-o", "APT::Get::List-Cleanup=false", "-o", "APT::Update::Error-Mode=any",
                "-o", "Acquire::Retries=2"]
        if _distribution_only(args, domains):
            return args
    raise ValueError("No supported distribution-only APT list found. Check the OS archive in "
                     + " or ".join(map(str, candidates))
                     + ". Keep third-party repositories in separate files.")


if __name__ == "__main__":
    try:
        # The wrapper reads these fixed arguments with mapfile, without shell parsing.
        print("\n".join(command()))
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
