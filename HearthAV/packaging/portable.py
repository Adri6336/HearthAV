#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Build an unprivileged Linux directory for the current distro. No installer or startup edits."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parent if _HERE.name == "packaging" and (_HERE.parent / "hearthav").is_file() else _HERE
sys.dont_write_bytecode = True
for _p in (ROOT, _HERE):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
if (ROOT / "src").is_dir():
    for _sub in sorted((ROOT / "src").iterdir()):
        if _sub.is_dir() and str(_sub) not in sys.path:
            sys.path.insert(0, str(_sub))
import guard

UNCONFIRMED_ABI = ("Couldn’t confirm Landlock ABI 1 or later. Check the running kernel and its security policy. "
                   "Keep security features enabled.")


def scanner_platform():
    """Observe the caller only. The worker still has to install and test its sandbox."""
    machine = platform.machine()
    architecture = (sys.platform == "linux" and sys.byteorder == "little" and sys.maxsize > 2**32
                    and machine in ("x86_64", "aarch64", "ppc64le", "riscv64"))
    abi = None
    if architecture:
        try:
            import ctypes

            libc = ctypes.CDLL(None, use_errno=True)
            syscall = libc.syscall
            syscall.argtypes = (ctypes.c_long, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32)
            syscall.restype = ctypes.c_long
            # landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
            version = syscall(444, 0, 0, 1)
            if version > 0:
                abi = version
        except (ImportError, AttributeError, OSError):
            pass
    try:
        import sqlite3

        sqlite = sqlite3.sqlite_version_info
    except ImportError:
        sqlite = None
    return dict(machine=machine, architecture=architecture, python=platform.python_version(),
                python_compatible=sys.version_info >= (3, 10),
                sqlite=".".join(map(str, sqlite)) if sqlite else None,
                sqlite_compatible=bool(sqlite and sqlite >= (3, 35)), landlock_abi=abi)


def platform_problem(info, *, require_probe=True):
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
        return (f"The running kernel reports Landlock ABI {abi}. The scanner needs ABI 1 or later. "
                "Choose a supported kernel update from your Linux distributor and restart.")
    return None


def seccomp_mode():
    """A process status hint only. Even mode 2 cannot prove that more filters are allowed."""
    try:
        fields = [line.split() for line in Path("/proc/self/status").read_text().splitlines()
                  if line.startswith("Seccomp:")]
        if len(fields) == 1 and len(fields[0]) == 2 and fields[0][1] in ("0", "1", "2"):
            return int(fields[0][1])
    except (OSError, ValueError):
        pass
    return None


def memory_snapshot():
    """Observe available RAM and visible v2 ceilings separately. Neither reserves memory."""
    available = ceiling = None
    try:
        rows = [row.split() for row in Path("/proc/meminfo").read_text().splitlines()
                if row.startswith("MemAvailable:")]
        if (len(rows) == 1 and len(rows[0]) == 3 and rows[0][2] == "kB"
                and re.fullmatch("[0-9]{1,20}", rows[0][1])):
            available = int(rows[0][1]) // 1024
    except (OSError, ValueError):
        pass
    try:
        groups = [line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines()
                  if line.startswith("0::/")]
        if len(groups) == 1:
            relative = Path(groups[0]).relative_to("/")
            if ".." not in relative.parts and len(relative.parts) <= 64:
                # The root may itself be inside a namespace. Missing or
                # unreadable levels cannot establish an unlimited allowance.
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
    return {"available_mib": available, "visible_cgroup_max_mib": ceiling}


def memory_advice(snapshot):
    # An advisory threshold for small systems. Neither a minimum nor a promise
    # that the worker, desktop or service will have the caller's allowance.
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
    try:
        return Path(path).is_dir()
    except OSError:
        return None


def runtime_snapshot():
    return dict(proc_self_fd=directory_observation("/proc/self/fd"), seccomp_mode=seccomp_mode(),
                memory=memory_snapshot())


def runtime_advice(info):
    notes = []
    if not info["proc_self_fd"] or info["seccomp_mode"] is None:
        notes.append("Couldn’t confirm procfs or read the process seccomp mode. Check Linux sandbox support.")
    if advice := memory_advice(info["memory"]):
        notes.append(advice)
    return notes


def clamav_metadata():
    tool = shutil.which("pkg-config")
    if tool:
        try:
            result = subprocess.run([tool, "--modversion", "libclamav"], stdin=subprocess.DEVNULL,
                                    timeout=5, capture_output=True, text=True)
            version = result.stdout.strip()
            if (result.returncode == 0 and len(version) <= 80
                    and re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)*(?:[-+~][\w.+~-]+)?", version, re.ASCII)):
                return version
        except (OSError, subprocess.SubprocessError, UnicodeError):
            pass
    return None


def report():
    info = scanner_platform()
    guidance = []
    if problem := platform_problem(info):
        guidance.append(problem)
    info.update(
        kernel=platform.release(),
        compiler=shutil.which("cc"),
        clamav_pkg_config=clamav_metadata(),
        systemd=directory_observation("/run/systemd/system"),
        gtk=False,
        svg_icon=False,
        signature_directory=None,
        guidance=guidance,
    )
    info.update(runtime_snapshot())
    guidance.extend(runtime_advice(info))
    if not info["compiler"]:
        guidance.append("Building locally requires a C compiler available as cc.")
    version = info["clamav_pkg_config"]
    if not version:
        guidance.append("No usable libclamav metadata from the optional pkg-config tool. "
                        "Check for ClamAV 1.4 or 1.5 development headers and library.")
    elif not re.match(r"1\.[45](?:\D|$)", version):
        guidance.append("Reported libclamav version differs from the 1.4 and 1.5 release families targeted here. "
                        "Check your distribution’s development packages.")
    guidance.append("Run ./hearthav self-test after building to check the actual worker sandbox and signatures.")
    try:
        import gi

        gi.require_version("Gtk", "3.0")
        from gi.repository import Gtk

        info["gtk"] = Gtk.get_major_version() == 3
        gi.require_version("GdkPixbuf", "2.0")
        from gi.repository import GdkPixbuf, GLib

        try:
            GdkPixbuf.Pixbuf.new_from_file_at_scale(str(ROOT / "system/hearthav.svg"), 32, -1, True)
            info["svg_icon"] = True
        except GLib.Error:
            pass
    except (ImportError, ValueError, OSError, RuntimeError):
        pass
    return info


def database_report(info):
    """Keep worker launch errors separate from errors inspecting the signature directory."""
    try:
        import scanner

        info["signature_directory"] = str(scanner.database_directory())
    except (ImportError, OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        info["worker"] = "Couldn’t query the local worker. Check its runtime libraries and rebuild for this system."
        return
    try:
        stamps = scanner.database_stamp()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        info["guidance"].append("Couldn’t read signature file information. Check directory and file permissions.")
        return
    info["databases"] = [name for name, _ in stamps]
    missing = scanner.missing_definitions(stamps)
    if missing:
        info["guidance"].append("Check FreshClam for missing or unusable signature files (" + ", ".join(missing) + ").")


def sources():
    # Only the desktop sources. Optional system policies and release binaries
    # belong to separate installers and must never enter the portable build.
    return {name for path, name in guard.SOURCES.items()
            if path.startswith(guard.LIB + "/") and (name.endswith(".py") or name == "hearthav")} | {
        "system/hearthav.svg", "system/voices.zip", "system/alloy.svg", "build.sh", "engine.c", "portable.py", "LICENSE", "AUDIT.md", "PORTABLE.md",
        "system/scene-classic.jpg", "system/scene-aero.jpg", "system/scene-y2k.jpg",
        "system/scene-desk98.jpg", "system/scene-tangerine.jpg", "system/scene-hifi.jpg", "system/scene-xp.jpg",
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


def source_path(name):
    """Locate a staged file in a flat runtime tree or the organized source checkout."""
    direct = ROOT / name
    if os.path.isfile(direct):
        return direct
    for subdir in (
        "docs/guides",
        "native/scanner",
        "native/shield",
        "native/offline",
        "native/immune",
        "native/hearthshell",
        "packaging",
        "prebuilt",
        "boot_rescue",
    ):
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
    (folder / "system").mkdir(parents=True)
    for name in sorted(sources()):
        dest = folder / name
        shutil.copyfile(source_path(name), dest)
        if name.endswith(".py") or name == "hearthav":
            compile(dest.read_bytes(), name, "exec")
        dest.chmod(0o755 if name in ("hearthav", "portable.py", "build.sh") else 0o644)


def build(dest):
    target = dest.absolute()
    if not target.parent.is_dir() or os.path.lexists(target):
        raise ValueError("Choose a new directory in an existing private build workspace")
    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        folder = Path(temp) / "HearthAV"
        stage(folder)
        subprocess.run([str(folder / "build.sh")], cwd=folder, check=True)
        manifest = []
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                manifest.append(
                    hashlib.sha256(path.read_bytes()).hexdigest() + "  " + str(path.relative_to(folder))
                )
        (folder / "SHA256SUMS").write_text("\n".join(manifest) + "\n")
        folder.rename(target)
    print("Built", target)
    print("Run ./hearthav self-test from the output directory with fresh distribution signatures.")


def main():
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        raise SystemExit("Use a regular Linux account")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, help="compile and stage the current distro's worker")
    args = parser.parse_args()
    if args.build:
        build(args.build)
    else:
        info = report()
        try:
            if source_path("hearth-engine").is_file():
                database_report(info)
        except OSError:
            info["worker"] = "Couldn’t inspect the local worker. Check file and directory permissions."
        print(json.dumps(info, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(str(exc))
