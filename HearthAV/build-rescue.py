#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Build Debian Live Rescue in an unprivileged container, without handling a disk."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
LIVE = ROOT/"rescue"
BASE = "hearthav-debian-live:local"


def stage(target, definitions, core=None):
    spec = spec_from_file_location("companion", ROOT/"build-offline.py")
    companion = module_from_spec(spec)
    spec.loader.exec_module(companion)
    app = target/"app"
    for folder in (app, target/"assets", target/"db"):
        folder.mkdir()
    for name in (*companion.RUNTIME, "offline_report.py", "alloy.py", "voices.py"):
        shutil.copyfile(ROOT/name, app/name)
    for name in ("premount.py", "reference.json"):
        shutil.copyfile(ROOT/"offline_boot"/name, app/name)
    for name in ("app.py", "controller.py", "unlock_ui.py"):
        shutil.copyfile(LIVE/name, app/name)
    (app/"sources.json").write_text(json.dumps(companion.source_index(core), sort_keys=True))
    for name in ("hearthav.svg", "alloy.svg", "voices.zip"):
        shutil.copyfile(ROOT/"system"/name, target/"assets"/name)
    for name in ("build.sh", "engine.c"):
        shutil.copyfile(ROOT/name, target/name)
    for name in ("session", "hearth-rescue.service", "assemble.sh"):
        shutil.copyfile(LIVE/name, target/name)
    shutil.copyfile(ROOT/"offline_boot/rescue-options", target/"cmdline")
    for stem in ("main", "daily", "bytecode"):
        files = [definitions/(stem+ext) for ext in (".cld", ".cvd")]
        matches = [p for p in files if p.is_file() and not p.is_symlink() and p.stat().st_size > 0]
        if not matches:
            raise ValueError(f"Choose a trusted FreshClam directory with a {stem} database.")
        # If both .cld and .cvd exist during a FreshClam update cycle, pick the newest (ClamAV prefers .cld).
        chosen = max(matches, key=lambda p: (p.stat().st_mtime_ns, p.suffix == ".cld"))
        shutil.copyfile(chosen, target/"db"/chosen.name)


def build(dest, definitions, refresh=False, core=None):
    if not os.getuid() or os.getuid() != os.geteuid():
        raise ValueError("Use a regular account with Docker access.")
    dest.mkdir(parents=True, exist_ok=True)
    if any(dest.iterdir()):
        raise ValueError("Choose a new output directory.")
    with tempfile.TemporaryDirectory() as tmp:
        distro, kit = Path(tmp)/"distro", Path(tmp)/"kit"
        distro.mkdir()
        kit.mkdir()
        stage(kit, definitions, core)
        for name in ("Dockerfile", "medium", "base.sh"):
            shutil.copyfile(LIVE/name, distro/name)
        subprocess.run(["docker", "build", *(["--pull", "--no-cache"] if refresh else []),
                        "-t", BASE, str(distro)], check=True)
        subprocess.run(["docker", "run", "--rm", "--network=none",
                        "-v", f"{kit}:/input:ro", "-v", f"{dest.resolve()}:/out", BASE,
                        str(os.getuid()), str(os.getgid())], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--definitions", type=Path, default=Path("/var/lib/clamav"))
    parser.add_argument("--core", type=Path, help="verified unified core build directory used by setup")
    parser.add_argument("--refresh", action="store_true", help="Rebuild the Debian base and refresh packages")
    args = parser.parse_args()
    build(args.directory, args.definitions, args.refresh, args.core)
