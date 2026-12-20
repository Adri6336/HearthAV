#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Build an unprivileged Linux directory for the current distro. No installer or startup edits."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
import guard


def report():
    info = dict(
        machine=platform.machine(),
        kernel=platform.release(),
        python=platform.python_version(),
        architecture=platform.machine() in ("x86_64", "aarch64", "ppc64le", "riscv64"),
        compiler=shutil.which("cc"),
        systemd=Path("/run/systemd/system").is_dir(),
        gtk=False,
        svg_icon=False,
        signature_directory=None,
    )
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
    except (ImportError, ValueError):
        pass
    if shutil.which("pkg-config"):
        p = subprocess.run(
            ["pkg-config", "--modversion", "libclamav"], timeout=5, capture_output=True, text=True
        )
        if p.returncode == 0:
            info["clamav_pkg_config"] = p.stdout.strip()
    return info


def sources():
    # Only the desktop sources. Optional system policies and release binaries
    # belong to separate installers and must never enter the portable build.
    return {name for path, name in guard.SOURCES.items()
            if path.startswith(guard.LIB + "/") and (name.endswith(".py") or name == "hearthav")} | {
        "system/hearthav.svg", "system/voices.zip", "system/alloy.svg", "build.sh", "engine.c", "portable.py", "LICENSE", "AUDIT.md", "PORTABLE.md",
        "build-hearthshell.sh", "hs_lex_core.c", "hs_lex_core.h", "system/bash-extension.js",
        "hs_confinement.c", "hs_confinement.h", "hs_sandbox_launcher.c",
    }


def stage(folder):
    (folder / "system").mkdir(parents=True)
    for name in sorted(sources()):
        dest = folder / name
        shutil.copyfile(ROOT / name, dest)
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
        if (ROOT / "hearth-engine").is_file():
            try:
                import scanner

                info["signature_directory"] = str(scanner.database_directory())
                info["databases"] = [name for name, _ in scanner.database_stamp()]
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                info["worker"] = "Rebuild locally for the native ABI"
        print(json.dumps(info, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(str(exc))
