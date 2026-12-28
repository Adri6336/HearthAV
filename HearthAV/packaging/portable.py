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
import setup_stage
from setup_stage import (
    UNCONFIRMED_ABI,
    directory_observation,
    memory_advice,
    memory_snapshot,
    platform_problem,
    runtime_advice,
    runtime_snapshot,
    scanner_platform,
    seccomp_mode,
    source_path,
    sources,
    stage,
)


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
