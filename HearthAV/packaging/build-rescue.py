#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Build Debian Live Rescue in an unprivileged container, without handling a disk."""
import argparse
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time

_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parent if _HERE.name == "packaging" and (_HERE.parent / "hearthav").is_file() else _HERE
LIVE = ROOT / "boot_rescue/rescue" if (ROOT / "boot_rescue/rescue").is_dir() else ROOT / "rescue"
BASE = "hearthav-debian-live:compact"
BASE_LABEL = "org.hearthav.distro_sha256"
CLAMAV_CERT = Path("/etc/clamav/certs/clamav.crt")


def _distro_digest(distro: Path) -> str:
    h = hashlib.sha256()
    for name in ("Dockerfile", "medium", "base.sh"):
        data = (distro / name).read_bytes()
        h.update(f"{name}\0{len(data)}\0".encode("ascii"))
        h.update(data)
    return h.hexdigest()


def _base_image_matches(digest: str) -> bool:
    try:
        res = subprocess.run(
            ["docker", "image", "inspect", "-f", f'{{{{index .Config.Labels "{BASE_LABEL}"}}}}', BASE],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return False
    return res.returncode == 0 and res.stdout.strip() == digest


def _ensure_base_image(distro: Path, refresh: bool) -> None:
    digest = _distro_digest(distro)
    if not refresh and _base_image_matches(digest):
        return
    cmd = [
        "docker",
        "build",
        *(["--pull", "--no-cache"] if refresh else []),
        "--label",
        f"{BASE_LABEL}={digest}",
        "-t",
        BASE,
        str(distro),
    ]
    for attempt in range(2):
        res = subprocess.run(cmd, check=False)
        if res.returncode == 0:
            return
        if attempt == 0:
            time.sleep(2)
            continue
        raise subprocess.CalledProcessError(res.returncode, cmd)


def _staging_parent():
    """Place build staging under XDG_CACHE_HOME/$HOME/.cache so Snap Docker can bind-mount it."""
    cache_home = os.environ.get("XDG_CACHE_HOME", "").strip()
    base = Path(cache_home) if cache_home and Path(cache_home).is_absolute() else Path.home() / ".cache"
    parent = base / "hearthav-rescue-build"
    try:
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o002):
            return None
        return parent
    except OSError:
        return None


def _source_path(name):
    direct = ROOT / name
    if direct.is_file():
        return direct
    for sub in ("packaging", "native/scanner"):
        cand = ROOT / sub / name
        if cand.is_file():
            return cand
    if (ROOT / "src").is_dir():
        for sub in sorted((ROOT / "src").iterdir()):
            cand = sub / name
            if sub.is_dir() and cand.is_file():
                return cand
    return direct


def stage(target, definitions, core=None):
    offline_script = _HERE / "build-offline.py" if (_HERE / "build-offline.py").is_file() else ROOT / "build-offline.py"
    spec = spec_from_file_location("companion", offline_script)
    companion = module_from_spec(spec)
    spec.loader.exec_module(companion)
    app = target / "app"
    for folder in (app, target / "assets", target / "db"):
        folder.mkdir()
    for name in (*companion.RUNTIME, "offline_report.py", "crossview_snap.py", "tpm2_lsk.py",
                 "alloy.py", "voices.py", "desktop_choices.py"):
        shutil.copyfile(_source_path(name), app / name)
    shutil.copyfile(_source_path("shipping_manifest.json"), app / "shipping_manifest.json")
    if core:
        for bin_name in ("hearthboot-guardian", "hearth-scan-worker"):
            for cand in (Path(core) / "usr/lib/hearthav-core" / bin_name,
                         Path(core) / "bin" / bin_name,
                         Path(core) / bin_name):
                if cand.is_file() and not cand.is_symlink():
                    bin_dir = target / "bin"
                    bin_dir.mkdir(exist_ok=True)
                    shutil.copyfile(cand, bin_dir / bin_name)
                    (bin_dir / bin_name).chmod(0o755)
                    break
    boot = ROOT / "boot_rescue/offline_boot" if (ROOT / "boot_rescue/offline_boot").is_dir() else ROOT / "offline_boot"
    for name in ("premount.py", "reference.json"):
        shutil.copyfile(boot / name, app / name)
    for name in ("app.py", "controller.py", "unlock_ui.py"):
        shutil.copyfile(LIVE / name, app / name)
    (app / "sources.json").write_text(json.dumps(companion.source_index(core), sort_keys=True))
    for name in ("hearthav.svg", "alloy.svg", "voices.zip"):
        shutil.copyfile(ROOT / "system" / name, target / "assets" / name)
    for name in ("build.sh", "engine.c", "rescue_iso.py"):
        shutil.copyfile(_source_path(name), target / name)
    for name in ("session", "hearth-rescue.service", "assemble.sh"):
        shutil.copyfile(LIVE / name, target / name)
    shutil.copyfile(boot / "rescue-options", target / "cmdline")
    for stem in ("main", "daily", "bytecode"):
        files = [definitions / (stem + ext) for ext in (".cld", ".cvd")]
        matches = [p for p in files if p.is_file() and not p.is_symlink() and p.stat().st_size > 0]
        if not matches:
            raise ValueError(f"Choose a trusted FreshClam directory with a {stem} database.")
        # If both .cld and .cvd exist during a FreshClam update cycle, pick the newest (ClamAV prefers .cld).
        chosen = max(matches, key=lambda p: (p.stat().st_mtime_ns, p.suffix == ".cld"))
        shutil.copyfile(chosen, target / "db" / chosen.name)
    if CLAMAV_CERT.is_file() and not CLAMAV_CERT.is_symlink() and CLAMAV_CERT.stat().st_size > 0:
        certs = target / "certs"
        certs.mkdir(exist_ok=True)
        shutil.copyfile(CLAMAV_CERT, certs / "clamav.crt")


def build(dest, definitions, refresh=False, core=None, github_parts=False, deb_only=False):
    if github_parts and deb_only:
        raise ValueError("Cannot combine --github-parts with --deb-only.")
    if not os.getuid() or os.getuid() != os.geteuid():
        raise ValueError("Use a regular account with Docker access.")
    dest.mkdir(parents=True, exist_ok=True)
    if any(dest.iterdir()):
        raise ValueError("Choose a new output directory.")
    min_free_mib = 1200 if deb_only else 2000
    free_mib = shutil.disk_usage(dest.resolve()).free // (1024 * 1024)
    if free_mib < min_free_mib:
        raise ValueError(
            f"Not enough free space at {dest.resolve()} for Rescue build "
            f"(need at least {min_free_mib} MiB, only {free_mib} MiB available)."
        )
    staging_parent = _staging_parent()
    with tempfile.TemporaryDirectory(prefix="stage-", dir=staging_parent) as tmp:
        tmp_path = Path(tmp)
        os.chmod(tmp_path, 0o755)
        distro, kit = tmp_path / "distro", tmp_path / "kit"
        distro.mkdir(mode=0o755)
        kit.mkdir(mode=0o755)
        os.chmod(distro, 0o755)
        os.chmod(kit, 0o755)
        stage(kit, definitions, core)
        for name in ("Dockerfile", "medium", "base.sh"):
            shutil.copyfile(LIVE / name, distro / name)
        _ensure_base_image(distro, refresh)
        run_args = [str(os.getuid()), str(os.getgid())]
        if deb_only:
            run_args.append("--deb-only")
        subprocess.run(["docker", "run", "--rm", "--network=none",
                        "-v", f"{kit}:/input:ro", "-v", f"{dest.resolve()}:/out", BASE,
                        *run_args], check=True)
    if deb_only:
        deb = dest / "HearthAV-Rescue-amd64.deb"
        print(f"Rescue DEB: {deb.stat().st_size / 1024**2:.1f} MiB ({deb})", flush=True)
        return
    iso = dest / "HearthAV-Rescue-amd64.iso"
    print(f"Rescue ISO: {iso.stat().st_size / 1024**2:.1f} MiB ({iso})", flush=True)
    if github_parts:
        folder = dest / "github"
        subprocess.run([sys.executable, "-IB", LIVE / "parts.py", "split", iso, folder],
                       check=True)
        digest = (folder / "manifest.txt").read_text(encoding="ascii").splitlines()[0].split()[2]
        with (folder / "README.txt").open("x", encoding="ascii") as readme:
            readme.write(f"""HearthAV Rescue for x86-64 UEFI

Download this entire folder. Only the reassembled ISO is bootable.
From this folder on Linux, use a new output path and a trusted copy of HearthAV.

    python3 -IB /path/to/HearthAV/boot_rescue/rescue/parts.py join . {iso.name}

If you have only this folder, run these commands in Bash instead.

    (set -C && cat part-*.bin > {iso.name}) &&
        echo '{digest}  {iso.name}' | sha256sum -c -

Stop on any error. Compare the ISO hash with a separately trusted checksum.
Write the complete verified ISO to a spare USB drive using a raw image writer.
This unsigned build requires Secure Boot off.
""")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--definitions", type=Path, default=Path("/var/lib/clamav"))
    parser.add_argument("--core", type=Path, help="verified unified core build directory used by setup")
    parser.add_argument("--refresh", action="store_true", help="Rebuild the Debian base and refresh packages")
    parser.add_argument("--github-parts", action="store_true",
                        help="Also split the ISO into verified 24 MiB parts under DIRECTORY/github")
    parser.add_argument("--deb-only", action="store_true",
                        help="Emit only HearthAV-Rescue-amd64.deb (with embedded ISO layout) without copying the standalone USB ISO to DIRECTORY")
    args = parser.parse_args()
    build(args.directory, args.definitions, args.refresh, args.core,
          github_parts=args.github_parts, deb_only=args.deb_only)
