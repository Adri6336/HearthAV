# SPDX-License-Identifier: GPL-2.0-only
"""Shared source-staging, platform compatibility, and runtime-probe helpers.

Extracted from ``packaging/portable.py`` so ``setup_desktop.py`` (``desktop_ux``,
stratum 3) and ``portable.py`` (``build_release_qa``, stratum 3) share one
canonical implementation with a strictly one-way ``build_release_qa -> desktop_ux``
dependency edge.
"""
import os
from pathlib import Path
import platform
import re
import shutil
import sys

import guard

_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parents[1] if _HERE.parent.name == "src" and (_HERE.parents[1] / "hearthav").is_file() else _HERE

UNCONFIRMED_ABI = (
    "Couldn’t confirm Landlock ABI 1 or later. Check the running kernel and its security policy. "
    "Keep security features enabled."
)

_SOURCE_SUBDIRS = (
    "docs/guides",
    "native/scanner",
    "native/shield",
    "native/offline",
    "native/immune",
    "native/hearthshell",
    "packaging",
    "prebuilt",
    "boot_rescue",
)

_PORTABLE_EXTRA_FILES = {
    "shipping_manifest.json",
    "system/hearthav.svg", "system/voices.zip", "system/alloy.svg", "build.sh", "engine.c",
    "portable.py", "LICENSE", "AUDIT.md", "PORTABLE.md",
    "system/scene-classic.jpg", "system/scene-aero.jpg", "system/scene-y2k.jpg",
    "system/scene-desk98.jpg", "system/scene-tangerine.jpg", "system/scene-hifi.jpg",
    "system/scene-xp.jpg",
    "system/voices-dew.zip", "system/voices-flash.zip", "system/voices-dial.zip",
    "system/voices-jelly.zip", "system/voices-disc.zip", "system/voices-daybreak.zip",
    "build-hearthshell.sh", "hs_lex_core.c", "hs_lex_core.h", "system/bash-extension.js",
    "system/90-hearthav-quiet-shield.conf",
    "system/org.hearthav.authority.policy",
    "system/org.hearthav.control.policy",
    "hs_confinement.c", "hs_confinement.h", "hs_atlas.c", "hs_atlas.h", "hs_atlas.bin",
    "hs_sandbox_launcher.c",
    "build-immune.sh", "hi_core.c", "hi_core.h",
}


def _probe_landlock_abi():
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        syscall = libc.syscall
        syscall.argtypes = (ctypes.c_long, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32)
        syscall.restype = ctypes.c_long
        # landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
        version = syscall(444, 0, 0, 1)
        return version if version > 0 else None
    except (ImportError, AttributeError, OSError):
        return None


def scanner_platform():
    """Observe the caller only. The worker still has to install and test its sandbox."""
    machine = platform.machine()
    architecture = (
        sys.platform == "linux"
        and sys.byteorder == "little"
        and sys.maxsize > 2**32
        and machine in ("x86_64", "aarch64", "ppc64le", "riscv64")
    )
    abi = _probe_landlock_abi() if architecture else None
    try:
        import sqlite3

        sqlite = sqlite3.sqlite_version_info
    except ImportError:
        sqlite = None
    return dict(
        machine=machine,
        architecture=architecture,
        python=platform.python_version(),
        python_compatible=sys.version_info >= (3, 10),
        sqlite=".".join(map(str, sqlite)) if sqlite else None,
        sqlite_compatible=bool(sqlite and sqlite >= (3, 35)),
        landlock_abi=abi,
    )


def platform_problem(info, *, require_probe=True):
    """Return a human-readable incompatibility message, or None when supported."""
    if not info["architecture"]:
        return "The scanner needs 64-bit Linux on x86-64, arm64, ppc64le or riscv64."
    if not info["python_compatible"]:
        return "The scanner needs Python 3.10 or newer."
    if not info["sqlite_compatible"]:
        return "The scanner needs Python with SQLite 3.35 or newer. Check your Linux Python packages."
    abi = info["landlock_abi"]
    if abi is None:
        return UNCONFIRMED_ABI if require_probe else None
    if abi < 1:
        return (
            f"The running kernel reports Landlock ABI {abi}. The scanner needs ABI 1 or later. "
            "Choose a supported kernel update from your Linux distributor and restart."
        )
    return None


def seccomp_mode():
    """A process status hint only. Even mode 2 cannot prove that more filters are allowed."""
    try:
        fields = [
            line.split()
            for line in Path("/proc/self/status").read_text().splitlines()
            if line.startswith("Seccomp:")
        ]
        if len(fields) == 1 and len(fields[0]) == 2 and fields[0][1] in ("0", "1", "2"):
            return int(fields[0][1])
    except (OSError, ValueError):
        pass
    return None


def _available_ram_mib():
    try:
        rows = [
            row.split()
            for row in Path("/proc/meminfo").read_text().splitlines()
            if row.startswith("MemAvailable:")
        ]
        if (
            len(rows) == 1
            and len(rows[0]) == 3
            and rows[0][2] == "kB"
            and re.fullmatch("[0-9]{1,20}", rows[0][1])
        ):
            return int(rows[0][1]) // 1024
    except (OSError, ValueError):
        pass
    return None


def _cgroup_memory_ceiling_mib():
    ceiling = None
    try:
        groups = [
            line[3:]
            for line in Path("/proc/self/cgroup").read_text().splitlines()
            if line.startswith("0::/")
        ]
        if len(groups) != 1:
            return None
        relative = Path(groups[0]).relative_to("/")
        if ".." in relative.parts or len(relative.parts) > 64:
            return None
        for part in (relative, *relative.parents):
            try:
                value = (Path("/sys/fs/cgroup") / part / "memory.max").read_text().strip()
            except (OSError, ValueError):
                continue
            if re.fullmatch("[0-9]{1,20}", value):
                mib = int(value) // 1024**2
                ceiling = mib if ceiling is None else min(ceiling, mib)
    except (OSError, ValueError):
        pass
    return ceiling


def memory_snapshot():
    """Observe available RAM and visible v2 ceilings separately. Neither reserves memory."""
    return {
        "available_mib": _available_ram_mib(),
        "visible_cgroup_max_mib": _cgroup_memory_ceiling_mib(),
    }


def memory_advice(snapshot):
    """Return an advisory note for constrained systems, or None."""
    ceiling = snapshot["visible_cgroup_max_mib"]
    available = snapshot["available_mib"]
    if ceiling is not None and ceiling <= 1024:
        observed = f"This process shares a memory limit of about {ceiling} MiB."
    elif available is None:
        return "Available RAM is unknown. Check memory and process limits before loading signatures."
    elif available <= 1024:
        observed = f"Linux reports about {available} MiB of RAM available."
    else:
        return None
    return observed + " Loading signatures may run out of memory. Close other apps or test with more RAM."


def directory_observation(path):
    """Return whether *path* is an accessible directory, or None on OSError."""
    try:
        return Path(path).is_dir()
    except OSError:
        return None


def runtime_snapshot():
    """Capture procfs, seccomp hint, and visible memory observations for the caller."""
    return dict(
        proc_self_fd=directory_observation("/proc/self/fd"),
        seccomp_mode=seccomp_mode(),
        memory=memory_snapshot(),
    )


def runtime_advice(info):
    """Return plain-English advisory strings derived from ``runtime_snapshot()``."""
    notes = []
    if not info["proc_self_fd"] or info["seccomp_mode"] is None:
        notes.append("Couldn’t confirm procfs or read the process seccomp mode. Check Linux sandbox support.")
    if advice := memory_advice(info["memory"]):
        notes.append(advice)
    return notes


def sources():
    """Return the exact desktop/portable staging file set from the verified shipping manifest."""
    return set(guard._SHIPPING_MANIFEST["portable_py"]) | _PORTABLE_EXTRA_FILES


def source_path(name):
    """Locate a staged file in a flat runtime tree or the organized source checkout."""
    direct = ROOT / name
    if os.path.isfile(direct):
        return direct
    for subdir in _SOURCE_SUBDIRS:
        candidate = ROOT / subdir / name
        if os.path.isfile(candidate):
            return candidate
    src_dir = ROOT / "src"
    if os.path.isdir(src_dir):
        for sub in sorted(src_dir.iterdir()):
            candidate = sub / name
            if os.path.isdir(sub) and os.path.isfile(candidate):
                return candidate
    return direct


def stage(folder):
    """Copy and syntax-compile all portable desktop sources into *folder*."""
    (folder / "system").mkdir(parents=True)
    for name in sorted(sources()):
        dest = folder / name
        shutil.copyfile(source_path(name), dest)
        if name.endswith(".py") or name == "hearthav":
            compile(dest.read_bytes(), name, "exec")
        dest.chmod(0o755 if name in ("hearthav", "portable.py", "build.sh") else 0o644)
