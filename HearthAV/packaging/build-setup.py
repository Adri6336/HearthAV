#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Build the single-file installer from the desktop and a verified unified core stage."""
import argparse
import ast
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import zipfile

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent if _HERE.name == "packaging" and (_HERE.parent / "hearthav").is_file() else _HERE
for _p in (_ROOT, _HERE):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
if (_ROOT / "src").is_dir():
    for _sub in sorted((_ROOT / "src").iterdir()):
        if _sub.is_dir() and str(_sub) not in sys.path:
            sys.path.insert(0, str(_sub))
import portable
import setup_core as core
import setup_deb


def _replace_pin_once(blob, old, new, label):
    if blob.count(old) != 1:
        raise ValueError(f"Expected exactly one {label} placeholder")
    return blob.replace(old, new, 1)


def _verify_embedded_rescue_deb(archive, rpin):
    import tempfile as _tf
    with _tf.TemporaryFile() as rtmp:
        with archive.open("rescue.deb", "r") as rsrc:
            rsize = 0
            while rchunk := rsrc.read(1024 * 1024):
                rsize += len(rchunk)
                if rsize > rpin[0]:
                    raise ValueError("rescue.deb exceeds pinned size")
                rtmp.write(rchunk)
        rtmp.seek(0)
        setup_deb._inspect_deb_archive(rtmp, rsize, "hearthav-rescue")

# exec before the binary payload. Keep stdin for terminal prompts and authorization.
ENTRY = b"""#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
stat_uid() {
    if [ -x /usr/bin/stat ]; then
        /usr/bin/stat -L -c '%u' -- "$1" 2>/dev/null || printf ''
    elif [ -x /bin/stat ]; then
        /bin/stat -L -c '%u' -- "$1" 2>/dev/null || printf ''
    else
        stat -L -c '%u' -- "$1" 2>/dev/null || printf ''
    fi
}
find_python() {
    root_uid=$(stat_uid /usr/bin)
    case "$root_uid" in
        0|65534) ;;
        *) root_uid=0 ;;
    esac
    for py in /usr/bin/python3 /usr/bin/python3.14 /usr/bin/python3.13 /usr/bin/python3.12 /usr/bin/python3.11 /usr/bin/python3.10; do
        [ -x "$py" ] || continue
        uid=$(stat_uid "$py")
        [ "$uid" = "0" ] || [ "$uid" = "$root_uid" ] || continue
        if "$py" -I -B -S -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
            printf '%s\n' "$py"
            return 0
        fi
    done
    return 1
}
if ! PY=$(find_python); then
    echo "HearthAV needs Python 3.10 or newer. Install Python 3 from your software center first." >&2
    exit 1
fi
exec "$PY" -IB -c '
import os, pathlib, signal, stat, subprocess, sys, tempfile, zipfile
cancelled = False
def stop(signum, frame):
    global cancelled
    cancelled = True
for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
    signal.signal(signum, stop)
bundle = str(pathlib.Path(sys.argv[1]).resolve())
env = dict(os.environ, HEARTHAV_BUNDLE_DIR=str(pathlib.Path(bundle).parent), HEARTHAV_BUNDLE_ARCHIVE=bundle)
base = None
candidates = []
runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
if runtime_dir and runtime_dir.startswith("/"):
    candidates.append(pathlib.Path(runtime_dir))
cache_home = os.environ.get("XDG_CACHE_HOME")
cache_base = pathlib.Path(cache_home) if (cache_home and cache_home.startswith("/")) else (pathlib.Path.home() / ".cache")
candidates.append(cache_base / "hearthav-installer")
for cand in candidates:
    try:
        cand.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = cand.lstat()
        if (stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid()
                and not (st.st_mode & 0o022) and os.access(cand, os.W_OK | os.X_OK)):
            base = str(cand)
            break
    except OSError:
        continue
prefix = "hearthav-setup-" if base != str(candidates[-1]) else "setup-"
with tempfile.TemporaryDirectory(prefix=prefix, dir=base) as work:
    os.chmod(work, 0o700)
    with zipfile.ZipFile(bundle) as archive:
        for info in archive.infolist():
            if cancelled:
                sys.exit(130)
            if info.filename == "rescue.deb":
                continue
            archive.extract(info, work)
    # Keep the extracted setup files available until the child has unwound
    # the installation, even when its whole process group receives a signal.
    with subprocess.Popen([sys.executable, "-IB", work + "/setup_desktop.py", *sys.argv[2:]], env=env) as child:
        while not cancelled:
            try:
                sys.exit(child.wait(timeout=0.25))
            except subprocess.TimeoutExpired:
                pass
        child.terminate()
        sys.exit(child.wait())
' "$0" "$@"
"""


OFFLINE_BUILD_FILES = tuple(portable.guard._SHIPPING_MANIFEST["offline_build_files"])


def desktop_sources():
    manifest = portable.guard._SHIPPING_MANIFEST
    files = portable.sources() | set(manifest["setup_extra_py"]) | {"system/orbit.wav"}
    if all(portable.source_path(name).is_file() for name in OFFLINE_BUILD_FILES):
        files |= set(OFFLINE_BUILD_FILES)
    return {name: portable.source_path(name).read_bytes() for name in files}


def source_id(contents):
    """Identify the desktop inputs before injecting the separately built core.

    This is a stale-build check. Only the separate signed manifest covers the
    distribution artifact and native payload.
    """
    digest = hashlib.sha256(ENTRY)
    for name, body in sorted(contents.items()):
        digest.update(name.encode() + b"\0" + hashlib.sha256(body).digest())
    return b"HearthAV-desktop-v1 " + digest.hexdigest().encode()


def _extract_pin_literal(source_bytes, var_name):
    match = re.search(rf"^{var_name} = ([^\n#]+)".encode("ascii"), source_bytes, re.MULTILINE)
    if not match:
        return None
    try:
        return ast.literal_eval(match.group(1).strip().decode("ascii"))
    except (SyntaxError, ValueError, UnicodeDecodeError):
        return None


def _hash_zip_member(archive, name):
    h = hashlib.sha256()
    size = 0
    with archive.open(name, "r") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            h.update(chunk)
    return (size, h.hexdigest())


_ELF_ARCH = {62: "x86_64", 183: "aarch64"}


def _elf_arch(data):
    """Return the supported 64-bit little-endian ELF machine name, or None."""
    if len(data) < 20 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    machine = int.from_bytes(data[18:20], "little")
    return _ELF_ARCH.get(machine)


def _verify_core_bin_contents(decoded, expected_arch=None):
    """Verify core.bin units, sysusers config, and ELF binaries against repository sources."""
    for path, data in decoded.items():
        if path.parent == core.SYSTEM:
            src = portable.ROOT / "core/system" / path.name
            if not src.is_file() and path.name == "hearthav-job@.service":
                src = portable.ROOT / "system" / path.name
            if not src.is_file() or data != src.read_bytes():
                raise ValueError(f"core.bin systemd unit {path.name} differs from source")
        elif path == core.USERS:
            users_src = portable.ROOT / "core/system/hearthd.conf"
            if not users_src.is_file():
                raise ValueError("Missing source core/system/hearthd.conf")
            expected_users = b"".join(
                line for line in users_src.read_bytes().splitlines(True)
                if line.startswith((b"u hearthd ", b"u hearth-gate "))
            )
            if data != expected_users:
                raise ValueError("core.bin sysusers config differs from source")
        elif path in core.PROGRAMS:
            if not data.startswith(b"\x7fELF"):
                raise ValueError(f"core.bin program {path.name} is not an ELF binary")
            if expected_arch is not None and _elf_arch(data) != expected_arch:
                raise ValueError(f"core.bin program {path.name} architecture does not match {expected_arch}")


def _verify_offline_deb_contents(offline_bytes):
    """Verify embedded offline.deb structure and script/unit payloads byte-for-byte against source."""
    import setup_desktop

    if not 0 < len(offline_bytes) <= 32 * 1024 * 1024:
        raise ValueError("offline.deb size out of bounds")
    stream = io.BytesIO(offline_bytes)
    setup_desktop._inspect_deb_archive(stream, len(offline_bytes), "hearthav-offline")

    boot = (portable.ROOT / "boot_rescue/offline_boot"
            if (portable.ROOT / "boot_rescue/offline_boot").is_dir() else portable.ROOT / "offline_boot")
    expected_files = {
        "/usr/lib/hearthav-offline/host.py": boot / "host.py",
        "/usr/lib/systemd/system/hearthav-offline.service": boot / "hearthav-offline.service",
        "/usr/lib/hearthav-offline/rescue-options": boot / "rescue-options",
        "/usr/lib/hearthav-offline/offline_report.py": portable.source_path("offline_report.py"),
        "/usr/lib/hearthav-offline/crossview_snap.py": portable.source_path("crossview_snap.py"),
        "/usr/lib/hearthav-offline/tpm2_lsk.py": portable.source_path("tpm2_lsk.py"),
        "/usr/lib/hearthav-offline/hook": boot / "hook",
        "/usr/lib/hearthav-offline/premount": boot / "premount",
        "/usr/lib/hearthav-offline/unlock-banner": boot / "unlock-banner",
        "/usr/lib/hearthav-offline/premount.py": boot / "premount.py",
        "/usr/lib/hearthav-offline/runtime/premount.py": boot / "premount.py",
        "/usr/lib/hearthav-offline/runtime/reference.json": boot / "reference.json",
        "/usr/lib/hearthav-offline/runtime/shipping_manifest.json": portable.source_path("shipping_manifest.json"),
    }
    try:
        import recovery
        for rname in recovery.RUNTIME:
            expected_files[f"/usr/lib/hearthav-offline/runtime/{rname}"] = portable.source_path(rname)
    except ImportError:
        pass

    stream.seek(0)
    members = setup_desktop._parse_ar_members(stream, len(offline_bytes))
    _, _, (m2, o2, s2) = members
    data_suffix = m2.removeprefix("data.tar")
    seen_files = set()

    def _check_data(tar_stream):
        for entry in tar_stream:
            if not entry.isreg():
                continue
            norm = setup_desktop._normalize_deb_data_path(entry.name)
            extracted = tar_stream.extractfile(entry)
            if extracted is None:
                raise ValueError(f"unreadable offline.deb entry {norm}")
            actual = extracted.read()
            if norm == "/usr/lib/hearthav-offline/runtime/hearth-engine":
                if not actual.startswith(b"\x7fELF"):
                    raise ValueError("offline.deb hearth-engine is not an ELF binary")
            elif norm in expected_files:
                src_path = expected_files[norm]
                if not src_path.is_file() or actual != src_path.read_bytes():
                    raise ValueError(f"offline.deb member {norm} differs from source")
            else:
                raise ValueError(f"unexpected regular file in offline.deb: {norm}")
            seen_files.add(norm)

    setup_desktop._inspect_tar_member(stream, o2, s2, data_suffix, _check_data)
    required = {
        "/usr/lib/hearthav-offline/host.py",
        "/usr/lib/systemd/system/hearthav-offline.service",
    }
    if not required.issubset(seen_files):
        raise ValueError("offline.deb missing required host.py or hearthav-offline.service")


def check_source(bundle):
    try:
        bundle_path = Path(bundle)
        st = bundle_path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("Bundle is not a regular single-link file")
        contents = desktop_sources()
        expected_comment = source_id(contents)
        with bundle_path.open("rb") as raw:
            preamble = raw.read(len(ENTRY))
            if preamble != ENTRY:
                raise ValueError("Bundle shell preamble mismatch")
            raw.seek(0)
            with zipfile.ZipFile(raw) as archive:
                if archive.comment != expected_comment:
                    raise ValueError("Bundle comment mismatch")
                infos = archive.infolist()
                if not infos or min(i.header_offset for i in infos) != len(ENTRY):
                    raise ValueError("Unexpected data between preamble and ZIP archive")
                names = set(archive.namelist())
                if len(names) != len(infos):
                    raise ValueError("Duplicate ZIP entries in bundle")
                allowed_extra = {"core.bin", "offline.deb", "rescue.deb"}
                if not set(contents).issubset(names) or not (names - set(contents)).issubset(allowed_extra):
                    raise ValueError("Unexpected ZIP member set in bundle")
                # Check desktop source files byte-for-byte, accounting only for pinned literals.
                for name, expected_body in contents.items():
                    actual_body = archive.read(name)
                    if name == "setup_core.py" and "core.bin" in names:
                        pins = _extract_pin_literal(actual_body, "PINS")
                        if not isinstance(pins, tuple) or len(pins) != len(core.FILES):
                            raise ValueError("Invalid core pins in bundle")
                        core_arch = _extract_pin_literal(actual_body, "CORE_ARCH")
                        if core_arch not in ("x86_64", "aarch64"):
                            raise ValueError("Invalid core architecture pin in bundle")
                        rebuilt = expected_body.replace(b"PINS = ()", b"PINS = " + repr(pins).encode("ascii"), 1)
                        rebuilt = rebuilt.replace(
                            b'CORE_ARCH = "x86_64"', f'CORE_ARCH = "{core_arch}"'.encode("ascii"), 1)
                        if actual_body != rebuilt:
                            raise ValueError("setup_core.py tampered in bundle")
                        with archive.open("core.bin", "r") as cstream:
                            decoded = core.decode(cstream, pins)
                        _verify_core_bin_contents(decoded, expected_arch=core_arch)
                    elif name == "setup_desktop.py" and ("offline.deb" in names or "rescue.deb" in names):
                        rebuilt = expected_body
                        if "offline.deb" in names:
                            opin = _extract_pin_literal(actual_body, "OFFLINE_PIN")
                            if opin != _hash_zip_member(archive, "offline.deb"):
                                raise ValueError("offline.deb pin mismatch in bundle")
                            _verify_offline_deb_contents(archive.read("offline.deb"))
                            rebuilt = _replace_pin_once(
                                rebuilt, b"OFFLINE_PIN = ()", b"OFFLINE_PIN = " + repr(opin).encode("ascii"), "OFFLINE_PIN")
                        if "rescue.deb" in names:
                            rpin = _extract_pin_literal(actual_body, "RESCUE_PIN")
                            if rpin != _hash_zip_member(archive, "rescue.deb"):
                                raise ValueError("rescue.deb pin mismatch in bundle")
                            _verify_embedded_rescue_deb(archive, rpin)
                            rebuilt = _replace_pin_once(
                                rebuilt, b"RESCUE_PIN = ()", b"RESCUE_PIN = " + repr(rpin).encode("ascii"), "RESCUE_PIN")
                        if actual_body != rebuilt:
                            raise ValueError("setup_desktop.py tampered in bundle")
                    else:
                        if actual_body != expected_body:
                            raise ValueError(f"{name} tampered in bundle")
                return
    except (OSError, ValueError, zipfile.BadZipFile, tarfile.TarError, UnicodeError):
        pass
    raise SystemExit("The adjacent installer does not match these desktop sources. "
                     "Use a fresh build from build-release.sh. See HearthAV/docs/guides/VERIFY.md.")


def _file_pin(path, max_bytes):
    size = path.stat().st_size
    if not 0 < size <= max_bytes:
        raise ValueError(f"Package size out of bounds for {path.name}")
    h = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            h.update(chunk)
    return (size, h.hexdigest())


def build(output, stage=None, offline_deb=None, rescue_deb=None):
    contents = desktop_sources()
    desktop_id = source_id(contents)
    if stage:
        report = portable.guard.verify_core(stage, os.getuid())
        if not report.get("unified") or report["failures"]:
            detail = ", ".join(f"{f.get('path')}:{f.get('cause')}" for f in report["failures"]) or "not unified"
            raise ValueError(f"Build a clean unified core with build-core.py --unified first ({detail})")
        pieces = [(stage/path.relative_to("/")).read_bytes() for path in core.FILES]
        for path, data in zip(core.FILES, pieces, strict=True):
            if path.parent == core.SYSTEM and data != (portable.ROOT/"core/system"/path.name).read_bytes():
                raise ValueError(f"Staged {path.name} differs from source. Rebuild the unified core.")
        # No feed endpoint or privileged feed account in this edition.
        if pieces[-1] != (portable.ROOT/"core/system/hearthd.conf").read_bytes():
            raise ValueError("Staged service accounts differ from the unified core")
        pieces[-1] = b"".join(line for line in pieces[-1].splitlines(True)
                              if line.startswith((b"u hearthd ", b"u hearth-gate ")))
        arches = {_elf_arch(data) for path, data in zip(core.FILES, pieces, strict=True) if path in core.PROGRAMS}
        if len(arches) != 1 or None in arches:
            raise ValueError("Core binaries must all match a single supported ELF architecture (x86_64 or aarch64)")
        core_arch = arches.pop()
        pins = tuple((len(data), core.digest(data)) for data in pieces)
        contents["setup_core.py"] = _replace_pin_once(
            _replace_pin_once(contents["setup_core.py"], b"PINS = ()", b"PINS = " + repr(pins).encode(), "PINS"),
            b'CORE_ARCH = "x86_64"', f'CORE_ARCH = "{core_arch}"'.encode("ascii"), "CORE_ARCH")
        contents["core.bin"] = b"".join(pieces)
    if offline_deb:
        pin = _file_pin(offline_deb, 32 * 1024 * 1024)
        contents["setup_desktop.py"] = _replace_pin_once(
            contents["setup_desktop.py"], b"OFFLINE_PIN = ()", b"OFFLINE_PIN = " + repr(pin).encode(), "OFFLINE_PIN")
        contents["offline.deb"] = offline_deb.read_bytes()
    if rescue_deb:
        rpin = _file_pin(rescue_deb, 1024 * 1024 * 1024)
        contents["setup_desktop.py"] = _replace_pin_once(
            contents["setup_desktop.py"], b"RESCUE_PIN = ()", b"RESCUE_PIN = " + repr(rpin).encode(), "RESCUE_PIN")
    with output.open("xb") as stream:
        try:
            stream.write(ENTRY)
            with zipfile.ZipFile(stream, "w", allowZip64=True) as package:
                package.comment = desktop_id
                for name, body in sorted(contents.items()):
                    package.writestr(zipfile.ZipInfo(name), body, zipfile.ZIP_DEFLATED)
                if rescue_deb:
                    # Rescue is already compressed SquashFS/initrd; store uncompressed for fast on-demand streaming.
                    zinfo = zipfile.ZipInfo("rescue.deb")
                    with rescue_deb.open("rb") as src, package.open(zinfo, "w", force_zip64=True) as dst:
                        while chunk := src.read(1024 * 1024):
                            dst.write(chunk)
        except BaseException:
            output.unlink(missing_ok=True)
            raise
    output.chmod(0o755)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--core", type=Path, help="include the unified core from this staging directory")
    mode.add_argument("--check-source", action="store_true", help="compare an existing bundle's desktop source ID")
    parser.add_argument("--offline", type=Path, help="embed the matching HearthAV-Offline-amd64.deb companion")
    parser.add_argument("--rescue", type=Path, help="embed the matching HearthAV-Rescue-amd64.deb Debian Live image")
    args = parser.parse_args()
    if args.check_source:
        check_source(args.output)
    else:
        build(args.output, args.core, args.offline, args.rescue)
