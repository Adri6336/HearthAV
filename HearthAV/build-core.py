#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Stage the independent, opt-in core without installing or enabling any service."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
VERSION = "0.1.0~rc1"
DEB = f"hearthav-core_{VERSION}_amd64.deb"


def stage(dest, tools=None, libbpf=None):
    lib = dest/"usr/lib/hearthav-core"
    units = dest/"usr/lib/systemd/system"
    commands = dest/"usr/bin"
    for folder in (lib, units, commands):
        folder.mkdir(parents=True)
    options = []
    if tools or libbpf:
        options.append(str(tools.resolve(strict=True)) if tools else "")
    if libbpf:
        options.append(str(libbpf.resolve(strict=True)))
    subprocess.run([ROOT/"sensor/build.sh", lib/"hearth-sensor", *options], check=True)
    subprocess.run([ROOT/"lsm/build.sh", "--core", lib/"hearth-gate", *options], check=True)
    subprocess.run([ROOT/"sandbox/build.sh", commands/"hearth-sandbox"], check=True)
    for name in ("core.py", "correlation.py"):
        data = (ROOT/name).read_bytes()
        compile(data, name, "exec")
        (lib/name).write_bytes(data)
    for role in ("sensor", "protect", "job"):
        name = f"hearthav-{role}@.service"
        shutil.copyfile(ROOT/"system"/name, units/name)
    doc = dest/"usr/share/doc/hearthav-core"
    doc.mkdir(parents=True)
    shutil.copyfile(ROOT/"LICENSE", doc/"copyright")
    shutil.copyfile(ROOT/"system/core-readme", doc/"README")
    lines = []
    for path in sorted(dest.rglob("*")):
        if path.is_dir():
            path.chmod(0o755)
            continue
        path.chmod(0o755 if path.name.startswith("hearth-") else 0o644)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.relative_to(dest)}\n")
    (doc/"SHA256SUMS").write_text("".join(lines), encoding="ascii")
    (doc/"SHA256SUMS").chmod(0o644)


def package(root):
    """Build a script-free experimental package with host-derived library dependencies."""
    debian = root.parent
    (debian/"control").write_text("Source: hearthav-core\nSection: utils\n\n"
                                  "Package: hearthav-core\nArchitecture: amd64\n")
    control = root/"DEBIAN"
    control.mkdir()
    control.chmod(0o755)
    programs = sorted(str(p.relative_to(debian.parent)) for p in root.rglob("hearth-*") if p.is_file())
    deps = subprocess.check_output(["dpkg-shlibdeps", "-O", *programs], cwd=debian.parent,
                                   text=True).strip()
    if not deps.startswith("shlibs:Depends=") or "\n" in deps:
        raise ValueError("Unexpected shared library dependencies")
    (control/"control").write_text(f"""Package: hearthav-core
Version: {VERSION}
Architecture: amd64
Section: utils
Priority: optional
Maintainer: HearthAV maintainers <noreply@users.noreply.github.com>
Depends: python3 (>= 3.10), systemd (>= 249), {deps.split("=", 1)[1]}
Description: Experimental HearthAV kernel sensor and offline project sandbox
 Per-UID tracing, advisory correlation, optional BPF LSM policy and job controls.
 Services require separate administrator configuration.
""")
    (control/"control").chmod(0o644)
    root.chmod(0o755)
    subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "--build", root, debian/DEB],
                   env=dict(os.environ, SOURCE_DATE_EPOCH="1700000000"), check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="a new staging directory")
    parser.add_argument("--tools", type=Path, help="unpacked compiler tree")
    parser.add_argument("--libbpf", type=Path, help="directory with libbpf.a and include/bpf")
    parser.add_argument("--deb", action="store_true", help="also build a script-free development .deb")
    args = parser.parse_args()
    if not os.getuid() or os.getuid() != os.geteuid() or sys.version_info < (3, 10):
        parser.error("Use an unprivileged build account with Python 3.10 or newer")
    out = args.output.absolute()
    if os.path.lexists(out):
        parser.error("Choose a new output directory")
    with tempfile.TemporaryDirectory(dir=out.parent, prefix=".hearth-core-") as tmp:
        work = Path(tmp)/"debian/hearthav-core"
        stage(work, args.tools, args.libbpf)
        if args.deb:
            package(work)
        out.mkdir(mode=0o700)
        (work/"usr").rename(out/"usr")
        if args.deb:
            (work.parent/DEB).rename(out/DEB)
    print(f"Staged HearthAV core in {out}. No services were installed or enabled.")


if __name__ == "__main__":
    main()
