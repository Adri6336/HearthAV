#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Stage the independent, opt-in core without installing or enabling any service."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parent if _HERE.name == "packaging" and (_HERE.parent / "hearthav").is_file() else _HERE
DEB_ARCH = {"x86_64": "amd64", "aarch64": "arm64", "ppc64le": "ppc64el", "riscv64": "riscv64"}.get(
    platform.machine(), "amd64"
)
VERSION = "0.1.0~rc1"
DEB = f"hearthav-core_{VERSION}_{DEB_ARCH}.deb"
UNIFIED_VERSION = "0.2.0~dev6.4"
UNIFIED_DEB = f"hearthav-core_{UNIFIED_VERSION}_{DEB_ARCH}.deb"


def _verified_cargo_cache(raw_path):
    """Verify an owner-only private incremental Cargo cache directory safely (O_NOFOLLOW)."""
    if not raw_path:
        return None
    p = Path(raw_path)
    try:
        p.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = p.lstat()
    except OSError:
        return None
    if not os.path.isdir(p) or p.is_symlink() or st.st_uid != os.getuid() or (st.st_mode & 0o077) != 0:
        return None
    return p


def unified_stage(dest, lib, units, commands, *, cargo_cache=None):
    workspace = ROOT/"core"
    # Pin the scanner to fixed entry points, separate from the general
    # interpreter that the managed policy denies access to intake folders.
    subprocess.run([ROOT/"confinement/lsm/build-desk.sh", "--unified", lib/"hearth-desk"], check=True)
    env = dict(os.environ, SOURCE_DATE_EPOCH="1700000000")
    cache_dir = _verified_cargo_cache(cargo_cache or os.environ.get("HEARTH_CARGO_CACHE"))
    tmp_ctx = None if cache_dir is not None else tempfile.TemporaryDirectory(prefix="hearth-cargo-")
    try:
        target = str(cache_dir) if cache_dir is not None else tmp_ctx.name
        # A dedicated private target directory prevents unverified debug artifacts from being staged.
        env["CARGO_TARGET_DIR"] = target
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join((
            "-Crelocation-model=pic", "-Clink-arg=-Wl,-z,relro,-z,now,-z,noexecstack",
            f"--remap-path-prefix={workspace}=/src/hearthav/core",
            f"--remap-path-prefix={target}=/src/target",
            f"--remap-path-prefix={env.get('CARGO_HOME', Path.home()/'.cargo')}=/src/cargo"))
        subprocess.run(["cargo", "build", "--workspace", "--release", "--locked",
                        "--offline", "--features", "hearthd/live"], cwd=workspace, env=env, check=True)
        for name in ("hearthd", "hearth-ctl", "hearth-recovery", "hearth-scan-worker", "hearth-feedd"):
            shutil.copyfile(Path(target)/"release"/name, (commands if name == "hearth-ctl" else lib)/name)
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()
    users = dest/"usr/lib/sysusers.d"
    users.mkdir(parents=True)
    shutil.copyfile(workspace/"system/hearthd.conf", users/"hearthd.conf")
    for name in ("hearthd.service", "hearth-recovery.service", "hearth-gate.service", "hearth-feedd.service",
                 "hearth-feedd.timer", "hearth-agent.slice", "hearth-journal.socket", "hearth-journal@.service", "hearth-online@.service"):
        shutil.copyfile(workspace/"system"/name, units/name)
    shutil.copyfile(ROOT/"system/hearthav-job@.service", units/"hearthav-job@.service")


def stage(dest, tools=None, libbpf=None, unified=False):
    lib = dest/"usr/lib/hearthav-core"
    units = dest/"usr/lib/systemd/system"
    commands = dest/"usr/bin"
    for folder in (lib, units, commands):
        folder.mkdir(parents=True)
    if unified:
        unified_stage(dest, lib, units, commands)
    else:
        options = []
        if tools or libbpf:
            options.append(str(tools.resolve(strict=True)) if tools else "")
        if libbpf:
            options.append(str(libbpf.resolve(strict=True)))
        subprocess.run([ROOT/"confinement/sensor/build.sh", lib/"hearth-sensor", *options], check=True)
        subprocess.run([ROOT/"confinement/lsm/build.sh", "--core", lib/"hearth-gate", *options], check=True)
        for name in ("core.py", "correlation.py"):
            src_py = ROOT / "src/unified_core" / name if (ROOT / "src/unified_core" / name).is_file() else ROOT / name
            data = src_py.read_bytes()
            compile(data, name, "exec")
            (lib/name).write_bytes(data)
        for role in ("sensor", "protect", "job"):
            name = f"hearthav-{role}@.service"
            shutil.copyfile(ROOT/"system"/name, units/name)
    subprocess.run([ROOT/"confinement/sandbox/build.sh", commands/"hearth-sandbox"], check=True)
    doc = dest/"usr/share/doc/hearthav-core"
    doc.mkdir(parents=True)
    shutil.copyfile(ROOT/"LICENSE", doc/"copyright")
    shutil.copyfile((ROOT/"core/system/README" if unified else ROOT/"system/core-readme"), doc/"README")
    lines = []
    for path in sorted(dest.rglob("*")):
        if path.is_dir():
            path.chmod(0o755)
            continue
        path.chmod(0o755 if path.parent in (commands, lib) and path.suffix != ".py" else 0o644)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.relative_to(dest)}\n")
    (doc/"SHA256SUMS").write_text("".join(lines), encoding="ascii")
    (doc/"SHA256SUMS").chmod(0o644)


def package(root, unified=False):
    """Build a script-free development package with host-derived library dependencies."""
    debian = root.parent
    (debian/"control").write_text("Source: hearthav-core\nSection: utils\n\n"
                                  f"Package: hearthav-core\nArchitecture: {DEB_ARCH}\n")
    control = root/"DEBIAN"
    control.mkdir()
    control.chmod(0o755)
    programs = sorted(str(p.relative_to(debian.parent)) for p in root.rglob("*") if p.is_file() and p.stat().st_mode & 0o111)
    deps = subprocess.check_output(["dpkg-shlibdeps", "-O", *programs], cwd=debian.parent,
                                   text=True).strip()
    if not deps.startswith("shlibs:Depends=") or "\n" in deps:
        raise ValueError("Unexpected shared library dependencies")
    (control/"control").write_text(f"""Package: hearthav-core
Version: {UNIFIED_VERSION if unified else VERSION}
Architecture: {DEB_ARCH}
Section: utils
Priority: optional
Maintainer: HearthAV maintainers <noreply@users.noreply.github.com>
Depends: python3 (>= 3.10), {"openssl (>= 3.0), " if unified else ""}systemd (>= 249), {deps.split("=", 1)[1]}
Description: Novel defense core for HearthAV
 Unified defense core for HearthAV.
 Optional network and file controls, advisory detection and job isolation.
 Services require separate administrator configuration.
""")
    (control/"control").chmod(0o644)
    root.chmod(0o755)
    subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "--build", root, debian/(UNIFIED_DEB if unified else DEB)],
                   env=dict(os.environ, SOURCE_DATE_EPOCH="1700000000"), check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="a new staging directory")
    parser.add_argument("--tools", type=Path, help="unpacked compiler tree")
    parser.add_argument("--libbpf", type=Path, help="directory with libbpf.a and include/bpf")
    parser.add_argument("--unified", action="store_true", help="stage the unified Rust build of the novel defense core")
    parser.add_argument("--deb", action="store_true", help="also build a script-free development .deb")
    args = parser.parse_args()
    if not os.getuid() or os.getuid() != os.geteuid() or sys.version_info < (3, 10):
        parser.error("Use an unprivileged build account with Python 3.10 or newer")
    out = args.output.absolute()
    if os.path.lexists(out):
        parser.error("Choose a new output directory")
    with tempfile.TemporaryDirectory(dir=out.parent, prefix=".hearth-core-") as tmp:
        work = Path(tmp)/"debian/hearthav-core"
        stage(work, args.tools, args.libbpf, args.unified)
        if args.deb:
            package(work, args.unified)
        out.mkdir(mode=0o700)
        (work/"usr").rename(out/"usr")
        if args.deb:
            deb = UNIFIED_DEB if args.unified else DEB
            (work.parent/deb).rename(out/deb)
    print(f"Staged HearthAV core in {out}. No services were installed or enabled.")


if __name__ == "__main__":
    main()
