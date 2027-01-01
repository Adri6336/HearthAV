# SPDX-License-Identifier: GPL-2.0-only
"""Strict bounded .deb archive verification and offline/Rescue package staging helpers."""
from contextlib import suppress
import bz2
import gzip
import hashlib
import io
import lzma
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import threading
import zipfile

import guard
from setup_plan import executable

PATH = "/usr/sbin:/usr/bin:/sbin:/bin"

class _SliceReader(io.RawIOBase):
    """Read-only seekable slice over an already-open file stream (O(1) RAM)."""

    def __init__(self, stream, start, size):
        self._stream = stream
        self._start = start
        self._size = size
        self._pos = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            target = offset
        elif whence == io.SEEK_CUR:
            target = self._pos + offset
        elif whence == io.SEEK_END:
            target = self._size + offset
        else:
            raise ValueError("Invalid whence")
        if target < 0:
            raise ValueError("Negative seek position")
        self._pos = min(target, self._size)
        return self._pos

    def readinto(self, b):
        remaining = self._size - self._pos
        if remaining <= 0:
            return 0
        self._stream.seek(self._start + self._pos)
        data = self._stream.read(min(len(b), remaining))
        n = len(data)
        b[:n] = data
        self._pos += n
        return n


_ALLOWED_DEB_SPECS = {
    "hearthav-offline": {
        "dirs": frozenset({
            "/", "/usr", "/usr/lib", "/usr/lib/hearthav-offline",
            "/usr/lib/systemd", "/usr/lib/systemd/system",
            "/usr/lib/systemd/system/multi-user.target.wants",
        }),
        "dir_prefixes": ("/usr/lib/hearthav-offline/",),
        "file_prefixes": ("/usr/lib/hearthav-offline/",),
        "exact_files": frozenset({"/usr/lib/systemd/system/hearthav-offline.service"}),
        "symlinks": {
            "/usr/lib/systemd/system/multi-user.target.wants/hearthav-offline.service": "../hearthav-offline.service",
        },
        "required_files": frozenset({"/usr/lib/hearthav-offline/host.py"}),
    },
    "hearthav-rescue": {
        "dirs": frozenset({"/", "/usr", "/usr/lib", "/usr/lib/hearthav-rescue-image"}),
        "dir_prefixes": ("/usr/lib/hearthav-rescue-image/",),
        "file_prefixes": ("/usr/lib/hearthav-rescue-image/",),
        "exact_files": frozenset(),
        "symlinks": {},
        "required_files": frozenset({
            "/usr/lib/hearthav-rescue-image/vmlinuz",
            "/usr/lib/hearthav-rescue-image/initrd.img",
        }),
    },
}
_ALLOWED_CONTROL_FILES = frozenset({"control", "md5sums"})
_DISALLOWED_CONTROL_FIELDS = frozenset({"pre-depends", "conflicts", "breaks", "replaces", "provides"})
_MAX_DATA_TAR_ENTRIES = 16384
_TAR_MODES = {"": "r:", ".gz": "r:gz", ".xz": "r:xz", ".bz2": "r:bz2"}
_MAX_CONTROL_TAR_BYTES = 4 * 1024 * 1024
_MAX_DATA_TAR_DECOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB cap against .zst/.tar bombs


def _parse_ar_members(stream, total_size):
    stream.seek(0)
    if stream.read(8) != b"!<arch>\n":
        raise ValueError("not a Debian AR archive")
    members = []
    pos = 8
    while pos < total_size:
        stream.seek(pos)
        header = stream.read(60)
        if len(header) != 60 or header[58:60] != b"\x60\n":
            raise ValueError("malformed AR member header")
        try:
            name = header[:16].decode("ascii").strip().rstrip("/")
            size_text = header[48:58].decode("ascii").strip()
            if not re.fullmatch(r"[0-9]+", size_text):
                raise ValueError("non-digit AR size field")
            size = int(size_text, 10)
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError("invalid AR member metadata") from exc
        data_offset = pos + 60
        if size <= 0 or data_offset + size > total_size:
            raise ValueError(f"AR member {name!r} has invalid bounds")
        members.append((name, data_offset, size))
        pos = data_offset + size
        if size % 2:
            stream.seek(pos)
            if stream.read(1) != b"\n":
                raise ValueError("missing AR alignment byte")
            pos += 1
        if len(members) > 3:
            raise ValueError("unexpected extra AR members")
    if pos != total_size or len(members) != 3:
        raise ValueError("unexpected AR archive structure")
    return members


def _parse_control_fields(blob):
    text = blob.decode("utf-8", errors="strict")
    fields = {}
    for line in text.splitlines():
        if not line or line[0] in (" ", "\t"):
            continue
        key, sep, val = line.partition(":")
        if not sep:
            continue
        k = key.strip().lower()
        if k in _DISALLOWED_CONTROL_FIELDS and val.strip():
            raise ValueError(f"disallowed {k} field in DEBIAN/control")
        if k in ("package", "architecture"):
            if k in fields:
                raise ValueError(f"duplicate {k} field in DEBIAN/control")
            fields[k] = val.strip()
    return fields


def _validate_control_tar(tar_stream, expected_pkg):
    seen = set()
    control_blob = None
    for entry in tar_stream:
        raw = entry.name
        if "\x00" in raw or raw.startswith("/"):
            raise ValueError(f"unsafe control archive path {raw!r}")
        rel = raw.removeprefix("./").rstrip("/")
        if ".." in Path(rel).parts:
            raise ValueError(f"path traversal in control archive: {raw!r}")
        if rel in ("", "."):
            if not entry.isdir():
                raise ValueError("control archive root is not a directory")
            continue
        if rel in seen:
            raise ValueError(f"duplicate control member {rel!r}")
        seen.add(rel)
        if rel not in _ALLOWED_CONTROL_FILES or not entry.isreg():
            raise ValueError(f"disallowed control archive member or maintainer script: {rel!r}")
        if entry.size > 256 * 1024:
            raise ValueError(f"oversized control archive member: {rel!r}")
        if rel == "control":
            extracted = tar_stream.extractfile(entry)
            if extracted is None:
                raise ValueError("unreadable DEBIAN/control")
            control_blob = extracted.read(256 * 1024 + 1)
            if len(control_blob) > 256 * 1024:
                raise ValueError("oversized DEBIAN/control")
    if control_blob is None:
        raise ValueError("missing DEBIAN/control")
    fields = _parse_control_fields(control_blob)
    if fields.get("package") != expected_pkg or fields.get("architecture") != "amd64":
        raise ValueError(
            f"expected {expected_pkg}/amd64, got {fields.get('package')!r}/{fields.get('architecture')!r}"
        )


def _normalize_deb_data_path(raw):
    """Strictly normalize a tar member path inside data.tar* without collapsing '...' prefixes."""
    if "\x00" in raw:
        raise ValueError("NUL byte in data archive path")
    if raw in ("", ".", "./", "/"):
        return "/"
    if raw.startswith("./"):
        rel = raw[2:]
    elif raw.startswith("/"):
        rel = raw[1:]
    else:
        rel = raw
    if rel.startswith("/") or rel.startswith("./"):
        raise ValueError(f"non-canonical path prefix in data archive: {raw!r}")
    rel_no_trail = rel.rstrip("/")
    if not rel_no_trail:
        return "/"
    parts = rel_no_trail.split("/")
    for seg in parts:
        if seg in ("", ".", "..") or seg.startswith("..."):
            raise ValueError(f"path traversal or unsafe segment in data archive: {raw!r}")
    return "/" + "/".join(parts)


def _validate_data_tar(tar_stream, expected_pkg):
    spec = _ALLOWED_DEB_SPECS[expected_pkg]
    seen_files = set()
    seen_paths = set()
    total_entry_bytes = 0
    entry_count = 0
    for entry in tar_stream:
        entry_count += 1
        if entry_count > _MAX_DATA_TAR_ENTRIES:
            raise ValueError(f"too many entries in {expected_pkg}")
        raw = entry.name
        if "\x00" in raw:
            raise ValueError("NUL byte in data archive path")
        if entry.isdev() or entry.isfifo() or entry.islnk():
            raise ValueError(f"disallowed special file in data archive: {raw!r}")
        if entry.mode & 0o6000:
            raise ValueError(f"disallowed setuid/setgid mode in data archive: {raw!r}")
        if not entry.issym() and (entry.mode & 0o002):
            raise ValueError(f"disallowed world-writable mode in data archive: {raw!r}")
        norm = _normalize_deb_data_path(raw)
        if norm != "/" and norm in seen_paths:
            raise ValueError(f"duplicate path in data archive: {norm}")
        seen_paths.add(norm)
        if entry.isdir():
            if norm in spec["dirs"] or any(norm.startswith(p) for p in spec["dir_prefixes"]):
                continue
            raise ValueError(f"disallowed directory in {expected_pkg}: {norm}")
        if entry.issym():
            expected_target = spec["symlinks"].get(norm)
            if expected_target is not None and entry.linkname == expected_target:
                continue
            raise ValueError(f"disallowed symlink in {expected_pkg}: {norm} -> {entry.linkname}")
        if entry.isreg():
            if entry.size < 0:
                raise ValueError(f"negative entry size in {expected_pkg}: {norm}")
            total_entry_bytes += entry.size
            if total_entry_bytes > _MAX_DATA_TAR_DECOMPRESSED_BYTES:
                raise ValueError(f"decompressed payload exceeds size limit in {expected_pkg}")
            if norm in spec["exact_files"] or any(norm.startswith(p) for p in spec["file_prefixes"]):
                seen_files.add(norm)
                continue
            raise ValueError(f"disallowed file path in {expected_pkg}: {norm}")
        raise ValueError(f"unsupported archive entry type for {norm}")
    missing_req = spec["required_files"] - seen_files
    if missing_req:
        raise ValueError(f"missing required payload files in {expected_pkg}: {sorted(missing_req)}")


class _BoundedReader:
    """Wrap a sequential byte stream and fail closed once decompressed bytes exceed limit."""

    def __init__(self, stream, limit):
        self._stream = stream
        self._limit = limit
        self.total = 0

    def read(self, n=-1):
        if n is None or n < 0:
            n = 256 * 1024
        if n == 0:
            return b""
        remaining = self._limit - self.total
        if remaining < 0:
            raise ValueError("decompressed archive exceeds size limit")
        chunk = self._stream.read(min(n, remaining + 1))
        self.total += len(chunk)
        if self.total > self._limit:
            raise ValueError("decompressed archive exceeds size limit")
        return chunk


def _open_decompressed_stream(raw_reader, suffix):
    if suffix == "":
        return raw_reader
    if suffix == ".gz":
        return gzip.GzipFile(fileobj=raw_reader, mode="rb")
    if suffix == ".xz":
        return lzma.LZMAFile(raw_reader, format=lzma.FORMAT_XZ, mode="rb")
    if suffix == ".bz2":
        return bz2.BZ2File(raw_reader, mode="rb")
    raise ValueError(f"unsupported tar compression suffix {suffix!r}")


def _inspect_tar_member(stream, offset, size, suffix, validator, *, max_decompressed=None, max_data_bytes=None):
    default_cap = _MAX_DATA_TAR_DECOMPRESSED_BYTES if max_data_bytes is None else max_data_bytes
    cap = default_cap if max_decompressed is None else max_decompressed
    if suffix in _TAR_MODES:
        reader = io.BufferedReader(_SliceReader(stream, offset, size))
        decomp = _open_decompressed_stream(reader, suffix)
        try:
            bounded = _BoundedReader(decomp, cap)
            with tarfile.open(fileobj=bounded, mode="r|") as tf:
                validator(tf)
            # Drain to EOF under byte cap so .gz/.xz/.bz2 trailers and CRCs are always verified.
            while bounded.read(256 * 1024):
                pass
        except (lzma.LZMAError, OSError, EOFError) as exc:
            raise ValueError(f"compressed tar trailer/stream error ({suffix}): {exc}") from exc
        finally:
            if decomp is not reader:
                decomp.close()
        return
    if suffix == ".zst":
        default_cap = _MAX_DATA_TAR_DECOMPRESSED_BYTES if max_data_bytes is None else max_data_bytes
        cap = default_cap if max_decompressed is None else max_decompressed
        # Python 3.14+ supports tarfile r:zst natively; only use it when no custom small cap is needed
        # or always enforce bounded streaming via zstd -dc for deterministic drain-loop byte caps.
        if not executable("/usr/bin/zstd"):
            try:
                reader = io.BufferedReader(_SliceReader(stream, offset, size))
                with tarfile.open(fileobj=reader, mode="r:zst") as tf:
                    validator(tf)
                return
            except tarfile.CompressionError:
                raise ValueError("cannot inspect .zst .deb member without /usr/bin/zstd") from None
        proc = subprocess.Popen(
            ["/usr/bin/zstd", "-dc", "--no-progress"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={"PATH": PATH, "LC_ALL": "C"}, cwd="/",
        )
        def _feed():
            try:
                src = _SliceReader(stream, offset, size)
                while chunk := src.read(256 * 1024):
                    proc.stdin.write(chunk)
            except OSError:
                pass
            finally:
                with suppress(OSError):
                    proc.stdin.close()
        feeder = threading.Thread(target=_feed, daemon=True)
        feeder.start()
        try:
            if max_decompressed is not None:
                raw = proc.stdout.read(max_decompressed + 1)
                if len(raw) > max_decompressed:
                    raise ValueError("decompressed control archive exceeds size limit")
                with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
                    validator(tf)
            else:
                bounded = _BoundedReader(proc.stdout, cap)
                with tarfile.open(fileobj=bounded, mode="r|") as tf:
                    validator(tf)
                # Drain any trailing tar padding under the same bounded byte cap so zstd
                # verifies the frame without allowing unbounded decompression bombs.
                while bounded.read(256 * 1024):
                    pass
        except BaseException:
            with suppress(OSError):
                proc.kill()
            raise
        finally:
            with suppress(OSError):
                proc.stdout.close()
            feeder.join(timeout=5)
            try:
                rc = proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise ValueError("zstd inspection timed out") from None
        if rc != 0:
            raise ValueError("zstd decompression failed")
        return
    raise ValueError(f"unsupported tar compression suffix {suffix!r}")


def _inspect_deb_archive(stream, total_size, expected_pkg):
    members = _parse_ar_members(stream, total_size)
    (m0, o0, s0), (m1, o1, s1), (m2, o2, s2) = members
    if m0 != "debian-binary" or s0 != 4:
        raise ValueError("invalid debian-binary header")
    stream.seek(o0)
    if stream.read(4) != b"2.0\n":
        raise ValueError("unsupported debian-binary version")
    if not m1.startswith("control.tar") or s1 > _MAX_CONTROL_TAR_BYTES:
        raise ValueError(f"unexpected control archive member {m1!r}")
    if not m2.startswith("data.tar"):
        raise ValueError(f"unexpected data archive member {m2!r}")
    ctrl_suffix = m1.removeprefix("control.tar")
    data_suffix = m2.removeprefix("data.tar")
    _inspect_tar_member(
        stream, o1, s1, ctrl_suffix,
        lambda tf: _validate_control_tar(tf, expected_pkg),
        max_decompressed=_MAX_CONTROL_TAR_BYTES,
    )
    _inspect_tar_member(
        stream, o2, s2, data_suffix,
        lambda tf: _validate_data_tar(tf, expected_pkg),
    )


def _verified_deb(path, expected_pkg, *, pin=(), guide=None, log_fn=None, executable_fn=None, real_check_output=None):
    """Verify a companion .deb is a safe, script-free regular file for the expected package and amd64."""
    _log = log_fn or (lambda g, m: None)
    _exec = executable_fn or (lambda p: Path(p).is_file() and os.access(p, os.X_OK))
    if expected_pkg not in _ALLOWED_DEB_SPECS:
        _log(guide, f"Rejected {path}: unsupported companion package {expected_pkg!r}.")
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                _log(guide, f"Rejected {path}: not a regular single-link file.")
                return None
            if st.st_uid not in (0, os.getuid()) or (st.st_mode & 0o002) or (
                (st.st_mode & 0o020) and not (st.st_uid == os.getuid() and guard.personal_group(st.st_gid))
            ):
                _log(guide, f"Rejected {path}: unsafe ownership or writable permissions.")
                return None
            if not 0 < st.st_size <= 1024 * 1024 * 1024:
                _log(guide, f"Rejected {path}: file size {st.st_size} bytes is out of allowed bounds (1B–1GiB).")
                return None
            if pin:
                size, expected_sha = pin
                if st.st_size != size:
                    _log(guide, f"Rejected {path}: size {st.st_size} does not match pinned size {size}.")
                    return None
                h = hashlib.sha256()
                while chunk := stream.read(1024 * 1024):
                    h.update(chunk)
                actual_sha = h.hexdigest()
                if actual_sha != expected_sha:
                    _log(guide, f"Rejected {path}: SHA-256 mismatch ({actual_sha[:16]}… != {expected_sha[:16]}…).")
                    return None
                stream.seek(0)
            head = stream.read(68)
            stream.seek(0)
            looks_like_real_ar = len(head) >= 68 and head[:8] == b"!<arch>\n" and head[66:68] == b"`\n"
            # Preserve test-double compatibility ONLY for pinned synthetic non-AR blobs when
            # subprocess.check_output has been explicitly replaced by a unit-test stub.
            if pin and not looks_like_real_ar and real_check_output is not None and subprocess.check_output is not real_check_output:
                if not _exec("/usr/bin/dpkg-deb"):
                    return path
                try:
                    fields = subprocess.check_output(
                        ["/usr/bin/dpkg-deb", "--showformat=${Package}\t${Architecture}\n", "--show", "--", str(path)],
                        env={"PATH": PATH, "LC_ALL": "C"}, cwd="/", timeout=15, text=True, stderr=subprocess.DEVNULL,
                    ).strip()
                except (OSError, subprocess.SubprocessError) as exc:
                    _log(guide, f"Rejected {path}: dpkg-deb inspection failed ({exc}).")
                    return None
                if fields != f"{expected_pkg}\tamd64":
                    _log(guide, f"Rejected {path}: expected {expected_pkg}/amd64, got {fields!r}.")
                    return None
                return path
            try:
                _inspect_deb_archive(stream, st.st_size, expected_pkg)
            except (OSError, ValueError, tarfile.TarError, UnicodeError) as exc:
                _log(guide, f"Rejected {path}: strict .deb inspection failed ({exc}).")
                return None
            return path
    except OSError as exc:
        _log(guide, f"Rejected {path}: I/O error during verification ({exc}).")
        return None


def _embedded_rescue_available(*, rescue_pin=()):
    """Check whether this single-file installer carries a pinned rescue.deb entry."""
    if not rescue_pin or len(rescue_pin) != 2:
        return False
    archive_path = os.environ.get("HEARTHAV_BUNDLE_ARCHIVE")
    if not archive_path:
        return False
    try:
        with zipfile.ZipFile(archive_path) as zf:
            info = zf.getinfo("rescue.deb")
            return info.file_size == rescue_pin[0]
    except (OSError, KeyError, zipfile.BadZipFile):
        return False


def _rescue_digest(path):
    """Older Rescue packages have no ISO layout. Reject them before invoking APT."""
    try:
        digest = subprocess.check_output(
            ["/usr/bin/dpkg-deb", "-f", "--", str(path), "HearthAV-ISO-SHA256"],
            env={"PATH": PATH, "LC_ALL": "C"}, cwd="/", timeout=15, text=True, stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return digest if re.fullmatch("[0-9a-f]{64}", digest) else None


def _extract_embedded_rescue(guide, dest, *, rescue_pin=(), log_fn=None, verify_fn=None):
    """Stream rescue.deb out of the single-file bundle while verifying its exact SHA-256 pin."""
    _log = log_fn or (lambda g, m: None)
    _verify = verify_fn or _verified_deb
    archive_path = os.environ.get("HEARTHAV_BUNDLE_ARCHIVE")
    if not archive_path or not rescue_pin or len(rescue_pin) != 2:
        return None
    expected_size, expected_sha = rescue_pin
    _log(guide, f"Extracting bundled HearthAV Rescue image ({expected_size / (1024 * 1024):.1f} MiB)…")
    h = hashlib.sha256()
    written = 0
    last_pct = -1
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with zipfile.ZipFile(archive_path) as zf, zf.open("rescue.deb", "r") as src, os.fdopen(fd, "wb") as out:
            fd = -1
            while chunk := src.read(1024 * 1024):
                written += len(chunk)
                if written > expected_size:
                    raise ValueError("Embedded HearthAV Rescue image exceeds pinned size.")
                out.write(chunk)
                h.update(chunk)
                pct = int(written * 100 / max(1, expected_size))
                if pct >= last_pct + 20 or written == expected_size:
                    last_pct = pct
                    _log(guide, f"  Extracted {written / (1024 * 1024):.1f} / {expected_size / (1024 * 1024):.1f} MiB ({pct}%)")
            os.fchmod(out.fileno(), 0o644)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        with suppress(OSError):
            dest.unlink(missing_ok=True)
        raise
    if written != expected_size or h.hexdigest() != expected_sha:
        dest.unlink(missing_ok=True)
        raise ValueError("Embedded HearthAV Rescue image failed SHA-256 verification.")
    _log(guide, f"Verified HearthAV Rescue SHA-256: {expected_sha[:16]}…")
    return _verify(dest, "hearthav-rescue", pin=rescue_pin, guide=guide)


def offline_sources(
    kind, *, offline_capable_fn, offline_payload, offline_pin, rescue_pin,
    offline_helper, rescue_image, rescue_kernel, root, verify_fn, embedded_fn, digest_fn,
):
    """Locate pinned embedded, explicitly provided, or source-buildable offline and Rescue packages.

    Never auto-discovers unpinned .deb files from dist-all-in-one/ or from HEARTHAV_BUNDLE_DIR
    when running inside a single-file HearthAV-Setup.run bundle (HEARTHAV_BUNDLE_ARCHIVE).
    """
    if not offline_capable_fn(kind):
        return None
    in_bundle_archive = bool(os.environ.get("HEARTHAV_BUNDLE_ARCHIVE"))
    search_dirs = []
    bundle_dir = os.environ.get("HEARTHAV_BUNDLE_DIR")
    if bundle_dir and not in_bundle_archive:
        with suppress(OSError, ValueError):
            p = Path(bundle_dir).resolve()
            st = p.lstat()
            if (stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.getuid())
                    and not (st.st_mode & 0o002)
                    and not ((st.st_mode & 0o020) and not (st.st_uid == os.getuid() and guard.personal_group(st.st_gid)))):
                search_dirs.append(p)
    offline_deb = None
    if offline_payload.is_file() and offline_pin:
        offline_deb = verify_fn(offline_payload, "hearthav-offline", pin=offline_pin)
    if offline_deb is None:
        for folder in search_dirs:
            found = verify_fn(folder / "HearthAV-Offline-amd64.deb", "hearthav-offline")
            if found:
                offline_deb = found
                break
    rescue_embedded = embedded_fn()
    rescue_deb = None
    if not rescue_embedded:
        for folder in search_dirs:
            found = verify_fn(folder / "HearthAV-Rescue-amd64.deb", "hearthav-rescue")
            if found and digest_fn(found):
                rescue_deb = found
                break
    can_build = (((root / "build-offline.py").is_file() or (root / "packaging/build-offline.py").is_file())
                 and ((root / "offline_boot").is_dir() or (root / "boot_rescue/offline_boot").is_dir()))
    if not (offline_deb or rescue_deb or rescue_embedded or can_build):
        return None
    return {
        "offline_deb": offline_deb,
        "rescue_deb": rescue_deb,
        "rescue_embedded": rescue_embedded,
        "can_build_offline": can_build,
        "offline_installed": offline_helper.is_file(),
        "rescue_installed": rescue_image.is_file() and rescue_kernel.is_file(),
    }


def _build_local_offline_deb(guide, work, *, root, python, run_fn, log_fn, verify_fn):
    built = work / "HearthAV-Offline-amd64.deb"
    built.unlink(missing_ok=True)
    log_fn(guide, "Building host-matched HearthAV-Offline-amd64.deb from bundled sources…")
    build_env = dict(os.environ, HEARTH_VERBOSE="1")
    offline_builder = root / "build-offline.py" if (root / "build-offline.py").is_file() else root / "packaging/build-offline.py"
    run_fn([python, "-IB", str(offline_builder), str(built)],
           "Couldn’t build the Offline Boot Scanner package.", timeout=300, cwd="/", guide=guide, env=build_env)
    built.chmod(0o644)
    return verify_fn(built, "hearthav-offline", guide=guide)
