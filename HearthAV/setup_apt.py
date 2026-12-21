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
}
# Match a complete archive hostname, including regional Ubuntu/Debian mirrors.
_ARCHIVE = re.compile(r"^'https?://([a-z0-9.-]+)(?::[0-9]+)?/[^'\s]*' ", re.ASCII | re.IGNORECASE)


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
    for line in lines:
        match = _ARCHIVE.match(line)
        if not match or not any(("." + match[1].lower()).endswith("." + d) for d in domains):
            return False
    return bool(lines)


def command():
    """Return argv for refresh and install. Never fall back to all enabled repositories."""
    info = platform.freedesktop_os_release()
    names = (info.get("ID", "").lower(), *info.get("ID_LIKE", "").lower().split())
    distro = next((name for name in names if name in SOURCES), None)
    if not distro:
        raise ValueError("Could not identify this distribution's APT archive.")
    filename, domains = SOURCES[distro]
    candidates = (Path("/etc/apt/sources.list.d") / filename, Path("/etc/apt/sources.list"))
    for path in candidates:
        try:
            meta = path.lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.stat(APT).st_uid
                or meta.st_uid == os.getuid() or meta.st_mode & 0o022 or not 0 < meta.st_size <= 256 * 1024):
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
