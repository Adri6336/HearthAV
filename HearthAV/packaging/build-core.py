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


import stat as _stat


_CARGO_BUILD_ENV_ALLOWLIST = frozenset({
    "HOME", "USER", "LOGNAME", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ",
    "SOURCE_DATE_EPOCH",
})
_TRUSTED_PATH_DIRS = ("/usr/sbin", "/usr/bin", "/sbin", "/bin")


def _trusted_cargo_home(raw_val, key):
    """Allow only root-owned /opt/rust* or clean default/installer cargo/rustup dirs without hostile config.toml."""
    if not isinstance(raw_val, str) or not raw_val.startswith("/") or "\x00" in raw_val:
        return None
    p = Path(raw_val)
    if ".." in p.parts:
        return None
    # 1. Root-owned system Rust installation under /opt/rust* or /usr/local/rust*
    if raw_val.startswith(("/opt/rust", "/usr/local/rust")):
        if _verified_safe_dir_ancestors(p, allow_root_owner=True) is not None:
            try:
                if os.lstat(p).st_uid == 0:
                    return raw_val
            except OSError:
                return None
        return None
    # 2. User-owned cargo/rustup ONLY when it is the canonical ~/.cargo (~/.rustup)
    #    or our private installer build workdir, verified safe, AND contains NO config.toml/config!
    home = Path.home()
    expected_default = home / (".cargo" if key == "CARGO_HOME" else ".rustup")
    installer_cache = home / ".cache" / "hearthav-installer"
    is_default = (p == expected_default)
    is_installer_work = (
        len(p.parts) >= len(installer_cache.parts) + 2
        and p.parent.parent == installer_cache
        and p.parent.name.startswith("build.")
        and p.name in ("cargo", "rustup")
    )
    if not (is_default or is_installer_work):
        return None
    if _verified_safe_dir_ancestors(p, allow_root_owner=False, allow_upg_group=True) is None:
        return None
    if key == "CARGO_HOME":
        # Never permit user config.toml / config to re-inject rustc-wrapper or custom linker!
        for cfg in ("config.toml", "config"):
            if os.path.lexists(p / cfg):
                return None
    return raw_val


def _sanitized_cargo_env(raw_env):
    """Build an allowlisted environment for cargo and native C/deb builds (strips RUSTC_WRAPPER, CC, proxies, etc.)."""
    out = {}
    uid = os.getuid()
    for k, v in raw_env.items():
        if not isinstance(k, str) or not isinstance(v, str) or "\x00" in k or "\x00" in v:
            continue
        if k in ("CARGO_HOME", "RUSTUP_HOME"):
            trusted = _trusted_cargo_home(v, k)
            if trusted is not None:
                out[k] = trusted
            continue
        if k == "CARGO_BUILD_JOBS":
            s = v.strip()
            if s.isascii() and s.isdigit() and 1 <= int(s) <= 256:
                out[k] = s
            continue
        if k == "CLANG":
            if v in ("clang", "clang-18", "clang-17", "clang-16", "clang-15", "clang-14") or (
                v.startswith("/usr/bin/clang") and ".." not in v
            ):
                out[k] = v
            continue
        if k in _CARGO_BUILD_ENV_ALLOWLIST:
            out[k] = v[:4096]
    raw_path = raw_env.get("PATH", "")
    kept = []
    for seg in raw_path.split(":"):
        norm = seg.rstrip("/")
        if norm in _TRUSTED_PATH_DIRS and norm not in kept:
            kept.append(norm)
    for req in _TRUSTED_PATH_DIRS:
        if req not in kept:
            kept.append(req)
    # Also permit root-verified /opt/rust/bin or owner-verified private rustup dir ONLY if already in PATH and safe.
    for seg in raw_path.split(":"):
        norm = seg.rstrip("/")
        if norm in kept or not norm.startswith("/"):
            continue
        if norm == "/opt/rust/bin" or (
            norm.endswith("/.cargo/bin")
            and _verified_safe_dir_ancestors(Path(norm), allow_root_owner=False, allow_upg_group=True) is not None
        ):
            try:
                st = os.lstat(norm)
                if _stat.S_ISDIR(st.st_mode) and st.st_uid in (0, uid) and (st.st_mode & 0o002) == 0:
                    if st.st_uid == 0 and (st.st_mode & 0o020) != 0:
                        continue
                    kept.append(norm)
            except OSError:
                pass
    out["PATH"] = ":".join(kept)
    out["SOURCE_DATE_EPOCH"] = "1700000000"
    out["CARGO_NET_OFFLINE"] = "true"
    return out


def _verified_safe_dir_ancestors(path, *, allow_root_owner=False, allow_upg_group=False):
    """Verify absolute path and every ancestor has no symlinks, safe owner, and no unsafe group/world write."""
    if not path.is_absolute() or ".." in path.parts or "\x00" in str(path):
        return None
    uid = os.getuid()
    gid = os.getgid()

    def _mode_safe(st):
        if (st.st_mode & 0o002) != 0:
            return False
        if (st.st_mode & 0o020) == 0:
            return True
        # Allow Ubuntu/Fedora UPG (umask 0002 -> 0775) on user-owned directories when requested.
        return allow_upg_group and st.st_uid == uid and st.st_gid == gid

    cur = Path("/")
    for part in path.parts[1:]:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except OSError:
            return None
        if _stat.S_ISLNK(st.st_mode) or not _stat.S_ISDIR(st.st_mode):
            return None
        if st.st_uid not in (0, uid) or not _mode_safe(st):
            return None
    try:
        leaf_st = os.lstat(path)
    except OSError:
        return None
    allowed_uids = (0, uid) if allow_root_owner else (uid,)
    if _stat.S_ISLNK(leaf_st.st_mode) or not _stat.S_ISDIR(leaf_st.st_mode):
        return None
    if leaf_st.st_uid not in allowed_uids or not _mode_safe(leaf_st):
        return None
    return path


def _verified_cargo_cache(raw_path):
    """Verify an absolute owner-only private Cargo cache with ancestor O_NOFOLLOW & 0700 checks."""
    if not raw_path or not isinstance(raw_path, (str, Path)):
        return None
    p = Path(raw_path)
    if not p.is_absolute() or ".." in p.parts or "\x00" in str(p):
        return None
    # Verify existing ancestors BEFORE creating the leaf directory so we never create under 0777 or symlinks.
    parent = p.parent
    if not parent.exists():
        return None
    if _verified_safe_dir_ancestors(parent, allow_root_owner=True, allow_upg_group=True) is None:
        return None
    try:
        if not os.path.lexists(p):
            os.mkdir(p, 0o700)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        if hasattr(os, "O_DIRECTORY"):
            flags |= os.O_DIRECTORY
        fd = os.open(p, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not _stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o077) != 0:
            return None
        return p
    finally:
        os.close(fd)


def _copy_regular_nofollow(src, dst):
    """Copy a built ELF binary strictly via O_NOFOLLOW|O_NONBLOCK + fstat S_ISREG check."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(src, flags)
    try:
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
            raise PermissionError(f"Refused non-regular or symlinked build artifact: {src}")
        with os.fdopen(fd, "rb") as src_stream:
            fd = -1
            with open(dst, "wb") as dst_stream:
                shutil.copyfileobj(src_stream, dst_stream)
    finally:
        if fd >= 0:
            os.close(fd)


def unified_stage(dest, lib, units, commands, *, cargo_cache=None):
    workspace = ROOT/"core"
    env = _sanitized_cargo_env(os.environ)
    # Pin the scanner to fixed entry points, separate from the general
    # interpreter that the managed policy denies access to intake folders.
    subprocess.run([ROOT/"confinement/lsm/build-desk.sh", "--unified", lib/"hearth-desk"], env=env, check=True)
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
            _copy_regular_nofollow(Path(target)/"release"/name, (commands if name == "hearth-ctl" else lib)/name)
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
    env = _sanitized_cargo_env(os.environ)
    if unified:
        unified_stage(dest, lib, units, commands)
    else:
        options = []
        if tools or libbpf:
            options.append(str(tools.resolve(strict=True)) if tools else "")
        if libbpf:
            options.append(str(libbpf.resolve(strict=True)))
        subprocess.run([ROOT/"confinement/sensor/build.sh", lib/"hearth-sensor", *options], env=env, check=True)
        subprocess.run([ROOT/"confinement/lsm/build.sh", "--core", lib/"hearth-gate", *options], env=env, check=True)
        for name in ("core.py", "correlation.py"):
            src_py = ROOT / "src/unified_core" / name if (ROOT / "src/unified_core" / name).is_file() else ROOT / name
            data = src_py.read_bytes()
            compile(data, name, "exec")
            (lib/name).write_bytes(data)
        for role in ("sensor", "protect", "job"):
            name = f"hearthav-{role}@.service"
            shutil.copyfile(ROOT/"system"/name, units/name)
    subprocess.run([ROOT/"confinement/sandbox/build.sh", commands/"hearth-sandbox"], env=env, check=True)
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
    env = _sanitized_cargo_env(os.environ)
    programs = sorted(str(p.relative_to(debian.parent)) for p in root.rglob("*") if p.is_file() and p.stat().st_mode & 0o111)
    deps = subprocess.check_output(["dpkg-shlibdeps", "-O", *programs], cwd=debian.parent,
                                   env=env, text=True).strip()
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
    deb_out = debian/(UNIFIED_DEB if unified else DEB)
    subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "--build", root, deb_out], env=env, check=True)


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
