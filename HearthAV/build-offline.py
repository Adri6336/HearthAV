#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Build an optional root-owned Debian companion. Never install or edit the active boot loader."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
BOOT = ROOT/"offline_boot"
sys.path.insert(0, str(ROOT))
from recovery import RUNTIME
UNIT = "hearthav-offline.service"
EPOCH = 1700000000


def source_index(core=None):
    """Pin exact static indicators from this build and an optional verified core stage."""
    import portable
    import scanner
    from offline_report import CORE_PROGRAMS, SOURCE_LIMIT

    sources = {"desktop": {}, "runtime": {}}
    names = portable.sources()
    for name in sorted(names | set(RUNTIME)):
        if not name.endswith(".py") and name != "engine.c":
            continue
        with (ROOT/name).open("rb") as stream:
            fd = stream.fileno()
            st = os.fstat(fd)
            findings = scanner.inspect_static(Path(name), fd, st, offline=True)
            if not findings or any(kind != "review" for kind, _ in findings):
                continue
            item = [scanner.digest(fd, st.st_size), sorted(reason for _, reason in findings)]
            if name in names:
                sources["desktop"][name] = item
            if name in RUNTIME:
                sources["runtime"][name] = item
    if core:
        report = portable.guard.verify_core(core, os.getuid())
        if not report.get("unified") or report["failures"]:
            raise ValueError("Use the same clean unified core stage as build-setup.py.")
        sources["core"] = {}
        for name in CORE_PROGRAMS:
            relative = Path("usr/lib/hearthav-core")/name
            with (core/relative).open("rb") as stream:
                fd = stream.fileno()
                st = os.fstat(fd)
                findings = scanner.inspect_static(Path("root")/relative, fd, st, offline=True)
                if findings and all(kind == "review" for kind, _ in findings):
                    sources["core"][name] = [scanner.digest(fd, st.st_size),
                                              sorted(reason for _, reason in findings)]
    if sum(len(v[1]) for group in sources.values() for v in group.values()) > SOURCE_LIMIT:
        raise ValueError("Too many source indicators")
    return sources


def tools_iso(dest, scanner):
    """Use the same offline scanner as the companion on the supplemental data disc."""
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work)
        for name in (*RUNTIME, "hearth-engine"):
            shutil.copy(scanner/name, folder/name)
        for name in ("offline.py", "hearthav-offline-reader"):
            shutil.copy(ROOT/name, folder/name)
        sums = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                       for p in sorted(folder.iterdir()))
        (folder/"checksums").write_text(sums, encoding="ascii")
        # Use the same epoch for the volume, directory records and Rock Ridge
        # timestamps. SOURCE_DATE_EPOCH alone still preserves source mtimes.
        stamp = time.strftime("%Y%m%d%H%M%S00", time.gmtime(EPOCH))
        subprocess.run(["xorriso", "-no_rc", "-as", "mkisofs", "-quiet", "-r",
                        "--set_all_file_dates", stamp, "-V", "HEARTHAV", "-o", dest, folder],
                       check=True, env={**os.environ, "SOURCE_DATE_EPOCH": str(EPOCH), "TZ": "UTC"})


def _clamav_runtime_dep(engine_bin):
    """Detect the exact Debian libclamav runtime package linked by hearth-engine."""
    try:
        ldd = subprocess.check_output(["ldd", str(engine_bin)], text=True, stderr=subprocess.DEVNULL)
        for line in ldd.splitlines():
            if "libclamav.so." in line and "=>" in line:
                lib_path = line.split("=>", 1)[1].strip().split()[0]
                pkg = subprocess.check_output(["dpkg-query", "-S", lib_path], text=True,
                                              stderr=subprocess.DEVNULL).split(":", 1)[0].strip()
                if pkg.startswith("libclamav"):
                    return pkg
    except (OSError, subprocess.SubprocessError):
        pass
    return "libclamav12"


def build(dest, headers=None, core=None, iso=None):
    if not os.getuid() or os.geteuid() != os.getuid():
        raise ValueError("Build as an ordinary user.")
    if os.path.lexists(dest) or (iso and (os.path.lexists(iso) or iso.resolve() == dest.resolve())):
        raise ValueError("Choose a new output file.")
    arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
    if arch != "amd64":
        raise ValueError("The offline companion currently supports Debian-family x86-64 systems.")
    with tempfile.TemporaryDirectory() as work:
        stage = Path(work)/"package"
        lib = stage/"usr/lib/hearthav-offline"
        scanner = lib/"runtime"
        units = stage/"usr/lib/systemd/system"
        wants = units/"multi-user.target.wants"
        for target in (scanner, wants, stage/"DEBIAN"):
            target.mkdir(parents=True, mode=0o755)
        for name in ("build.sh", "engine.c"):
            shutil.copy(ROOT/name, work)
        subprocess.run(["sh", str(Path(work)/"build.sh"), *([str(headers.resolve())] if headers else [])],
                       check=True, env={**os.environ, "HEARTH_OFFLINE_BUILD": "1"})
        shutil.copyfile(Path(work)/"hearth-engine", scanner/"hearth-engine")
        (scanner/"hearth-engine").chmod(0o755)
        for name in RUNTIME:
            shutil.copyfile(ROOT/name, scanner/name)
        shutil.copyfile(BOOT/"premount.py", scanner/"premount.py")
        shutil.copyfile(BOOT/"reference.json", scanner/"reference.json")
        (lib/"sources.json").write_text(json.dumps(source_index(core), sort_keys=True))
        shutil.copyfile(ROOT/"offline_report.py", lib/"offline_report.py")
        for name in ("hook", "premount", "unlock-banner", "host.py", "rescue-options"):
            shutil.copyfile(BOOT/name, lib/name)
        for source in lib.rglob("*.py"):
            compile(source.read_bytes(), str(source), "exec")
        shutil.copyfile(BOOT/UNIT, units/UNIT)
        (wants/UNIT).symlink_to("../"+UNIT)
        clamav_dep = _clamav_runtime_dep(scanner/"hearth-engine")
        (stage/"DEBIAN/control").write_text(f"""Package: hearthav-offline
Version: 4.1.0~preview7-4
Architecture: {arch}
Maintainer: HearthAV contributors <hearthav@localhost>
Priority: optional
Section: admin
Depends: python3 (>= 3.10), {clamav_dep}, clamav-freshclam, initramfs-tools, systemd (>= 249), util-linux, dmsetup, mount, policykit-1 | pkexec, openssl (>= 3)
Description: HearthAV one-time boot scan for systemd-boot
 Scans the resolved ext4 system volume before it is mounted by the
 normal OS. The desktop requests preparation and restart separately.
""")
        # rglob skips the package root, which dpkg also stores in data.tar.
        stage.chmod(0o755)
        for path in stage.rglob("*"):
            if not path.is_symlink():
                path.chmod(0o755 if path.is_dir() or path.name == "hearth-engine" else 0o644)
        if iso:
            tools_iso(iso, scanner)
        subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "--build", str(stage), str(dest)],
                       check=True, env={**os.environ, "SOURCE_DATE_EPOCH": str(EPOCH)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dest", type=Path)
    parser.add_argument("--headers", type=Path, help="unpacked libclamav-dev directory")
    parser.add_argument("--core", type=Path, help="verified unified core build directory used by setup")
    parser.add_argument("--tools-iso", type=Path, help="also build the non-bootable offline tools ISO")
    opts = parser.parse_args()
    build(opts.dest, opts.headers, opts.core, opts.tools_iso)
