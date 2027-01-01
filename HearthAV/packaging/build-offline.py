#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Build the root-owned Debian Live Rescue host companion. Never edit the active boot loader."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parent if _HERE.name == "packaging" and (_HERE.parent / "hearthav").is_file() else _HERE
BOOT = ROOT / "boot_rescue/offline_boot" if (ROOT / "boot_rescue/offline_boot").is_dir() else ROOT / "offline_boot"
for _p in (ROOT, _HERE):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
if (ROOT / "src").is_dir():
    for _sub in sorted((ROOT / "src").iterdir()):
        if _sub.is_dir() and str(_sub) not in sys.path:
            sys.path.insert(0, str(_sub))
from recovery import RUNTIME
UNIT = "hearthav-offline.service"
EPOCH = 1700000000


def _source_path(name):
    direct = ROOT / name
    if direct.is_file():
        return direct
    for sub in ("packaging", "native/scanner", "prebuilt"):
        cand = ROOT / sub / name
        if cand.is_file():
            return cand
    if (ROOT / "src").is_dir():
        for sub in sorted((ROOT / "src").iterdir()):
            cand = sub / name
            if sub.is_dir() and cand.is_file():
                return cand
    return direct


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
        with portable.source_path(name).open("rb") as stream:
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
            detail = ", ".join(f"{f.get('path')}:{f.get('cause')}" for f in report["failures"]) or "not unified"
            raise ValueError(f"Use the same clean unified core stage as build-setup.py. ({detail})")
        sources["core"] = {}
        for name in CORE_PROGRAMS:
            relative = Path("usr/lib/hearthav-core") / name
            with (core / relative).open("rb") as stream:
                fd = stream.fileno()
                st = os.fstat(fd)
                findings = scanner.inspect_static(Path("root") / relative, fd, st, offline=True)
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
        for name in (*RUNTIME, "shipping_manifest.json", "hearth-engine"):
            shutil.copy(scanner / name, folder / name)
        for name in ("offline.py", "hearthav-offline-reader"):
            shutil.copy(_source_path(name), folder / name)
        sums = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                       for p in sorted(folder.iterdir()))
        (folder / "checksums").write_text(sums, encoding="ascii")
        # Use the same epoch for the volume, directory records and Rock Ridge
        # timestamps. SOURCE_DATE_EPOCH alone still preserves source mtimes.
        stamp = time.strftime("%Y%m%d%H%M%S00", time.gmtime(EPOCH))
        subprocess.run(["/usr/bin/xorriso", "-no_rc", "-as", "mkisofs", "-quiet", "-r",
                        "--set_all_file_dates", stamp, "-V", "HEARTHAV", "-o", dest, folder],
                       check=True, env={**os.environ, "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "SOURCE_DATE_EPOCH": str(EPOCH), "TZ": "UTC"})


def build(dest, headers=None, core=None, iso=None):
    if not os.getuid() or os.geteuid() != os.getuid():
        raise ValueError("Build as an ordinary user.")
    if os.path.lexists(dest) or (iso and (os.path.lexists(iso) or iso.resolve() == dest.resolve())):
        raise ValueError("Choose a new output file.")
    arch = subprocess.check_output(["/usr/bin/dpkg", "--print-architecture"], text=True,
                                   env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}).strip()
    if arch != "amd64":
        raise ValueError("The offline companion currently supports Debian-family x86-64 systems.")
    with tempfile.TemporaryDirectory() as work:
        stage = Path(work) / "package"
        lib = stage / "usr/lib/hearthav-offline"
        units = stage / "usr/lib/systemd/system"
        wants = units / "multi-user.target.wants"
        for target in (lib, wants, stage / "DEBIAN"):
            target.mkdir(parents=True, mode=0o755)

        scanner = None
        if iso or headers:
            scanner = lib / "runtime"
            scanner.mkdir(parents=True, mode=0o755)
            for name in ("build.sh", "engine.c"):
                shutil.copy(_source_path(name), Path(work) / name)
            subprocess.run(["sh", str(Path(work) / "build.sh"), *([str(headers.resolve())] if headers else [])],
                           check=True, env={**os.environ, "HEARTH_OFFLINE_BUILD": "1"})
            shutil.copyfile(Path(work) / "hearth-engine", scanner / "hearth-engine")
            (scanner / "hearth-engine").chmod(0o755)
            for name in RUNTIME:
                shutil.copyfile(_source_path(name), scanner / name)
            shutil.copyfile(_source_path("shipping_manifest.json"), scanner / "shipping_manifest.json")
            shutil.copyfile(BOOT / "premount.py", scanner / "premount.py")
            shutil.copyfile(BOOT / "reference.json", scanner / "reference.json")

        for name in ("offline_report.py", "crossview_snap.py", "tpm2_lsk.py"):
            shutil.copyfile(_source_path(name), lib / name)
        for name in ("host.py", "rescue-options"):
            shutil.copyfile(BOOT / name, lib / name)
        for source in lib.rglob("*.py"):
            compile(source.read_bytes(), str(source), "exec")
        shutil.copyfile(BOOT / UNIT, units / UNIT)
        (wants / UNIT).symlink_to("../" + UNIT)
        (stage / "DEBIAN/control").write_text(f"""Package: hearthav-offline
Version: 4.1.0~preview7-5
Architecture: {arch}
Maintainer: HearthAV contributors <hearthav@localhost>
Priority: optional
Section: admin
Depends: python3 (>= 3.10), systemd (>= 249), util-linux, mount, policykit-1 | pkexec, openssl (>= 3)
Description: HearthAV Debian Live Rescue host companion for systemd-boot
 Stages the HearthAV Debian Live Rescue image as a temporary one-time
 UEFI boot entry and collects encrypted offline scan reports on return.
""")
        md5_lines = []
        for path in sorted(stage.rglob("*")):
            if not path.is_symlink() and path.is_file() and not path.is_relative_to(stage / "DEBIAN"):
                rel = path.relative_to(stage).as_posix()
                md5_lines.append(f"{hashlib.md5(path.read_bytes()).hexdigest()}  {rel}\n")
        (stage / "DEBIAN/md5sums").write_text("".join(md5_lines), encoding="ascii")
        # rglob skips the package root, which dpkg also stores in data.tar.
        stage.chmod(0o755)
        for path in stage.rglob("*"):
            if not path.is_symlink():
                path.chmod(0o755 if path.is_dir() or path.name == "hearth-engine" else 0o644)
        if iso:
            tools_iso(iso, scanner)
        subprocess.run(["/usr/bin/dpkg-deb", "--root-owner-group", "-Zxz", "--build", str(stage), str(dest)],
                       check=True, env={**os.environ, "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "SOURCE_DATE_EPOCH": str(EPOCH)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dest", type=Path)
    parser.add_argument("--headers", type=Path, help="unpacked libclamav-dev directory")
    parser.add_argument("--core", type=Path, help="verified unified core build directory used by setup")
    parser.add_argument("--tools-iso", type=Path, help="also build the non-bootable offline tools ISO")
    opts = parser.parse_args()
    build(opts.dest, opts.headers, opts.core, opts.tools_iso)
