#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Build an unprivileged, script-free Debian package for one audited inventory."""
import hashlib
import io
import os
import platform
import re
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parent if _HERE.name == "packaging" and (_HERE.parent / "hearthav").is_file() else _HERE
sys.dont_write_bytecode = True
if __name__ == "__main__":
    if os.geteuid() == 0:
        raise SystemExit("Build as a normal user")
    for _p in (ROOT, _HERE):
        if str(_p) not in sys.path:
            sys.path.insert(0, str(_p))
    if (ROOT / "src").is_dir():
        for _sub in sorted((ROOT / "src").iterdir()):
            if _sub.is_dir() and str(_sub) not in sys.path:
                sys.path.insert(0, str(_sub))
import guard

ARCH = {"x86_64":"amd64", "aarch64":"arm64", "riscv64":"riscv64", "ppc64le":"ppc64el"}.get(platform.machine())
if not ARCH:
    raise RuntimeError("Unsupported build architecture")
MIN_PYTHON = (3, 10)
PY_MINOR = f"{sys.version_info.major}.{sys.version_info.minor}"
LIBPYTHON = f"libpython{PY_MINOR}" if sys.version_info >= MIN_PYTHON else "libpython3"


def clamav_runtime_package(allow_subprocess=True):
    """Derive the installed libclamav runtime package name dynamically (e.g., libclamav12/libclamav11)."""
    multiarch = getattr(sys.implementation, "_multiarch", f"{platform.machine()}-linux-gnu")
    lib_candidates = []
    for base in (Path(f"/usr/lib/{multiarch}"), Path("/usr/lib64"), Path("/usr/lib")):
        if base.is_dir():
            lib_candidates.extend(sorted(base.glob("libclamav.so.[0-9]*")))
    if allow_subprocess and Path("/usr/bin/dpkg-query").is_file():
        for lib in lib_candidates:
            try:
                out = subprocess.check_output(
                    ["/usr/bin/dpkg-query", "-S", str(lib)],
                    stderr=subprocess.DEVNULL, text=True, timeout=5,
                )
                for line in out.splitlines():
                    pkg = line.split(":", 1)[0].strip()
                    if re.fullmatch(r"libclamav[0-9]+(?:t64)?", pkg):
                        return pkg
            except (OSError, subprocess.SubprocessError):
                continue
        try:
            out = subprocess.check_output(
                ["/usr/bin/dpkg-query", "-W", "-f=${Package}\t${db:Status-Status}\n", "libclamav[0-9]*"],
                stderr=subprocess.DEVNULL, text=True, timeout=5,
            )
            found = []
            for line in out.splitlines():
                pkg, _, st = line.partition("\t")
                if st == "installed" and re.fullmatch(r"libclamav[0-9]+(?:t64)?", pkg):
                    found.append(pkg)
            if found:
                return sorted(found)[-1]
        except (OSError, subprocess.SubprocessError):
            pass
    dpkg_info = Path("/var/lib/dpkg/info")
    if dpkg_info.is_dir():
        found = []
        for entry in sorted(dpkg_info.glob("libclamav[0-9]*.list")):
            pkg = entry.name.split(":", 1)[0].removesuffix(".list")
            if re.fullmatch(r"libclamav[0-9]+(?:t64)?", pkg):
                found.append(pkg)
        if found:
            return sorted(found)[-1]
    for lib in lib_candidates:
        match = re.match(r"libclamav\.so\.([0-9]+)$", lib.name)
        if match:
            return f"libclamav{match.group(1)}"
    return "libclamav12"


def clamav_floor(version=None):
    """Derive the minimum ClamAV major.minor version from the build environment."""
    if version is None:
        multiarch = getattr(sys.implementation, "_multiarch", "x86_64-linux-gnu")
        pc_dirs = [Path(p) for p in os.environ.get("PKG_CONFIG_PATH", "").split(":") if p]
        pc_dirs.extend((
            Path(f"/usr/lib/{multiarch}/pkgconfig"),
            Path("/usr/lib64/pkgconfig"),
            Path("/usr/lib/pkgconfig"),
            Path("/usr/share/pkgconfig"),
        ))
        for folder in pc_dirs:
            try:
                text = (folder / "libclamav.pc").read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            match = re.search(r"^Version:\s*([0-9]+\.[0-9]+)", text, re.MULTILINE)
            if match:
                version = match.group(1)
                break
        if version is None:
            try:
                header = Path("/usr/include/clamav-version.h").read_text(encoding="utf-8", errors="replace")
                match = re.search(r'"(?:clamav-)?([0-9]+\.[0-9]+)', header)
                if match:
                    version = match.group(1)
            except OSError:
                pass
    if version:
        match = re.match(r"([0-9]+)\.([0-9]+)", str(version))
        if match:
            major, minor = int(match.group(1)), int(match.group(2))
            if (major, minor) == (1, 4):
                return "1.4"
            if (major, minor) >= (1, 5):
                return f"{major}.{minor}"
    return "1.4"


def python_bounds(version_info=None):
    maj, minor = (version_info or sys.version_info)[:2]
    return f"{maj}.{minor}", f"{maj}.{minor + 1}"


def package_alternates(name):
    if name == "libelf1":
        return ("libelf1t64", "libelf1")
    if name.startswith("libpython3.") and not name.endswith("t64"):
        return (f"{name}t64", name)
    return (name,)


def format_depends(dependencies, *, bytecode=False, version_info=None):
    deps = dict(dependencies)
    py_high = None
    if bytecode:
        # Optional launchers and checked bytecode target the build's CPython minor ABI.
        py_low, py_high = python_bounds(version_info)
        deps["python3"] = py_low
    parts = []
    for name, version in deps.items():
        suffix = f" (>= {version})" if version else ""
        parts.append(" | ".join(alt + suffix for alt in package_alternates(name)))
    if py_high is not None:
        parts.append(f"python3 (<< {py_high})")
    return ", ".join(parts)


CLAMAV_MIN = clamav_floor()
CLAMAV_PKG = clamav_runtime_package(allow_subprocess=False)
PACKAGE = (ROOT / "prebuilt" if (ROOT / "prebuilt").is_dir() else ROOT) / f"hearthav_{guard.RELEASE}_{ARCH}.deb"
# Total compressed .deb including the desktop sound banks and stills. Each
# installed file retains the independent (smaller) guard.MAX limit.
MAX_PACKAGE_BYTES = 12 * 1024**2
DEPENDENCIES = {"python3":"3.10", "python3-gi":"", "gir1.2-gtk-3.0":"", "librsvg2-common":"", "systemd":"249",
                CLAMAV_PKG:CLAMAV_MIN, "clamav":CLAMAV_MIN, "clamav-freshclam":CLAMAV_MIN, "libnotify-bin":""}
if guard.LSM:
    DEPENDENCIES.update({"libelf1":"", "zlib1g":"", LIBPYTHON:""})
if guard.SESSION:
    DEPENDENCIES.update({"apparmor":"3.0", LIBPYTHON:""})
DEPS = format_depends(DEPENDENCIES, bytecode=bool(guard.BYTECODE))
CONTROL = f"""Package: hearthav
Version: {guard.RELEASE}
Architecture: {ARCH}
Section: utils
Priority: optional
Maintainer: HearthAV maintainers <noreply@users.noreply.github.com>
Depends: {DEPS}
Recommends: gir1.2-gtklayershell-0.1
Homepage: https://github.com/Adri6336/HearthAV
Description: User-level ClamAV scanner with a boot integrity guard
 Local desktop monitoring and auditing. Enable with the reviewed installer.
""".encode()
EPOCH = "1700000000"


def session_account(profile):
    """Only the reviewed, unattached template may accompany this interpreter."""
    match = re.search(rb"^profile hearthav-session-([a-z_][a-z0-9_-]{0,30}) ", profile, re.M)
    template_path = ROOT / "confinement/apparmor/hearthav-session-alex"
    if not template_path.is_file():
        template_path = ROOT / "apparmor/hearthav-session-alex"
    template = template_path.read_bytes()
    if not match or match[1] in (b"root", b"nobody") or template.replace(b"alex", match[1]) != profile:
        raise ValueError("Invalid HearthAV session profile")
    return match[1].decode("ascii")


def _resolve_source_file(src):
    candidate = ROOT / src
    if not candidate.is_file():
        flat = ROOT / Path(src).name
        if flat.is_file():
            candidate = flat
        elif (ROOT / "src").is_dir():
            for _sub in sorted((ROOT / "src").iterdir()):
                cand = _sub / src
                if _sub.is_dir() and cand.is_file():
                    candidate = cand
                    break
    if src == "LICENSE" and candidate.is_symlink() and os.readlink(candidate) == "../LICENSE":
        candidate = ROOT.parent / "LICENSE"
    return candidate


def files():
    if (os.path.lexists(ROOT/"hearth-exec-gate") != guard.SYSTEM
            or os.path.lexists(ROOT/guard.SITE_SO) != guard.SYSTEM_PYTHON
            or (guard.SYSTEM_PYTHON and not guard.SYSTEM)
            or (guard.SYSTEM and (guard.SESSION or guard.LSM))):
        raise ValueError("Invalid system execution gate edition")
    profile = ROOT / guard.SESSION_PROFILE
    if os.path.lexists(profile) != guard.SESSION or (guard.SESSION and guard.LSM):
        raise ValueError("Session and BPF LSM are separate optional builds")
    marker = ROOT / guard.LSM_FLAG
    if os.path.lexists(marker) != guard.LSM:
        raise ValueError("LSM package selection changed during the build")
    if guard.BYTECODE:
        tag = sys.implementation.cache_tag
        if (sys.version_info < MIN_PYTHON or not tag or not re.fullmatch(r"cpython-3[0-9]+", tag)
                or any(not name.endswith(f".{tag}.pyc") for name in guard.BYTECODE)):
            raise ValueError(f"The optional launchers and cache paths require CPython {PY_MINOR}")
    data = {}
    for path, src in guard.SOURCES.items():
        if path in guard.BYTECODE:
            continue
        if path in (guard.EXEC_UNIT, guard.SITE_FILE, guard.LIB+"/hearth-exec-gate", guard.LIB+"/"+guard.SITE_SO):
            item = ROOT/src
            if item.lstat().st_nlink != 1:
                raise ValueError("Unexpected link in system gate package")
            data[path] = guard.read_file(item, guard.MAX)
            # A .pth file runs at interpreter startup. Reject any change to
            # the reviewed bootstrap, including an extra search path.
            if (path == guard.SITE_FILE and guard.sha(data[path]) !=
                    "98fecf364338fbfa484cb5902f1808a2937d19adc5ee5903d4b21b869700e910"):
                raise ValueError("Unexpected Python site bootstrap")
        elif src == guard.SESSION_PROFILE:
            if profile.lstat().st_nlink != 1:
                raise ValueError("Unexpected session profile link")
            contents = guard.read_file(profile, 4096)
            session_account(contents)
            data[path] = contents
        elif src == guard.LSM_FLAG:
            # Reject links, pipes and unknown versions before incorporating
            # this exact marker into the package inventory.
            if marker.lstat().st_nlink != 1:
                raise ValueError("Unexpected LSM build marker link")
            contents = guard.read_file(marker, len(guard.LSM_MARKER))
            if contents != guard.LSM_MARKER:
                raise ValueError("Unsupported LSM build marker")
            data[path] = contents
        else:
            data[path] = guard.read_file(_resolve_source_file(src), MAX_PACKAGE_BYTES)
    # Check the exact payload, including the extensionless launcher, before any sudo step.
    for path, contents in data.items():
        if path.endswith(".py") or path in (guard.LIB+"/hearthav", guard.SESSION_COMMAND):
            try:
                compile(contents, path, "exec", dont_inherit=True)
            except (SyntaxError, ValueError) as exc:
                raise ValueError("Invalid Python syntax in "+path) from exc
    if guard.BYTECODE:
        import py_compile
        # Generate deterministic checked-hash entries from these exact bytes.
        # Never accept bytecode from the source tree or the user's cache.
        with tempfile.TemporaryDirectory(prefix="hearthav-compile-") as tmp:
            source, output = Path(tmp)/"source.py", Path(tmp)/"output.pyc"
            for dest, path in guard.BYTECODE.items():
                source.write_bytes(data[path])
                py_compile.compile(str(source), cfile=str(output), dfile="/"+path,
                                   doraise=True, optimize=0,
                                   invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
                data[dest] = output.read_bytes()
    machine = {"amd64":62, "arm64":183, "riscv64":243, "ppc64el":21}[ARCH]
    helpers = guard.EXEC - {guard.LIB+"/hearthav", guard.SESSION_COMMAND}
    if guard.SYSTEM_PYTHON:
        helpers.add(guard.LIB+"/"+guard.SITE_SO)
    for helper in helpers:
        engine = data.get(helper, b"")
        if engine[:6]!=b"\x7fELF\x02\x01" or int.from_bytes(engine[18:20],"little") != machine:
            raise ValueError("Build a matching native "+helper+" before packaging")
    manifest = {"version":guard.RELEASE, "links":guard.LINKS,
                "sha256":{path:guard.sha(blob) for path, blob in data.items()}}
    data[guard.MANIFEST] = (guard.canonical(manifest)+"\n").encode()
    # dpkg's supplemental verification format. Security checks use SHA-256.
    lines = [hashlib.md5(data[k], usedforsecurity=False).hexdigest()+"  "+k+"\n" for k in sorted(data)]
    return data, {"control":CONTROL, "md5sums":"".join(lines).encode()}


def stage(root):
    data, metadata = files()
    for name, blob in {**data, **{"DEBIAN/"+k:v for k,v in metadata.items()}}.items():
        path = root/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(blob)
        path.chmod(0o755 if name in guard.EXEC else 0o644)
    for name, target in guard.LINKS.items():
        path = root/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(target)
    for path in [root, *root.rglob("*")]:
        if not path.is_symlink() and path.is_dir():
            path.chmod(0o755)
        os.utime(path, (int(EPOCH), int(EPOCH)), follow_symlinks=False)
    if not guard.verify(root, os.getuid())["ok"]:
        raise ValueError("Installation tree verification failed")


def validate_tar(blob, data, links):
    expected = set(data) | set(links)
    dirs = {str(d) for key in expected for d in Path(key).parents}
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:xz") as archive:
        for entry in archive:
            key = entry.name.removeprefix("./")
            if key in seen or entry.uid or entry.gid or entry.pax_headers:
                raise ValueError("Unexpected package metadata")
            seen.add(key)
            if key in dirs and entry.isdir() and entry.mode == 0o755:
                continue
            if key in links and entry.issym() and entry.linkname == links[key] and entry.mode == 0o777:
                continue
            if (key not in data or not entry.isreg() or entry.size != len(data[key])
                    or entry.mode != (0o755 if key in guard.EXEC else 0o644)
                    or archive.extractfile(entry).read() != data[key]):
                raise ValueError("Unexpected package entry or different source files")
    if seen != expected | dirs:
        raise ValueError("Incomplete package")


def validate(blob):
    """Inspect the exact in-memory package. Never unpack a member from input onto disk."""
    stream = io.BytesIO(blob)
    if stream.read(8) != b"!<arch>\n":
        raise ValueError("Expected Debian archive")
    data, metadata = files()
    for member in ("debian-binary", "control.tar.xz", "data.tar.xz"):
        header = stream.read(60)
        if header[:16].strip() != member.encode() or header[58:] != b"\x60\n":
            raise ValueError("Invalid package layout")
        size = int(header[48:58])
        if size <= 0 or size > len(blob):
            raise ValueError("Invalid archive bounds")
        payload = stream.read(size)
        if len(payload) != size or (size % 2 and stream.read(1) != b"\n"):
            raise ValueError("Invalid archive member")
        if member == "debian-binary":
            if payload != b"2.0\n":
                raise ValueError("Invalid package version")
        elif member.startswith("control"):
            validate_tar(payload, metadata, {})
        else:
            validate_tar(payload, data, guard.LINKS)
    if stream.read(1):
        raise ValueError("Additional archive members")


def build(destination=PACKAGE):
    with tempfile.TemporaryDirectory(prefix="hearthav-build-") as temp:
        root = Path(temp)/"root"
        stage(root)
        out = Path(temp)/"release.deb"
        subprocess.run(["/usr/bin/dpkg-deb", "--root-owner-group", "-Zxz", "-z6",
                        "--build", root, out], check=True,
                       env={"PATH":"/usr/bin:/bin", "LC_ALL":"C", "SOURCE_DATE_EPOCH":EPOCH})
        blob = guard.read_file(out, MAX_PACKAGE_BYTES)
        validate(blob)
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as temp_file:
            tmp_path = temp_file.name
            try:
                temp_file.write(blob)
                temp_file.flush()
                os.fchmod(temp_file.fileno(), 0o644)
                os.fsync(temp_file.fileno())
            except BaseException:
                os.unlink(tmp_path)
                raise
        try:
            os.replace(tmp_path, destination)
        except BaseException:
            if os.path.lexists(tmp_path):
                os.unlink(tmp_path)
            raise
        print(guard.sha(blob), destination.name)


if __name__ == "__main__":
    build()
