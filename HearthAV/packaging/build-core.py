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


import pwd
import re
import stat as _stat


_CARGO_BUILD_ENV_ALLOWLIST = frozenset({
    "USER", "LOGNAME", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ",
    "SOURCE_DATE_EPOCH",
})
_TRUSTED_PATH_DIRS = ("/usr/sbin", "/usr/bin", "/sbin", "/bin")
_SAFE_TOOLCHAIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_BUILD_DIR_RE = re.compile(r"^build\.[A-Za-z0-9._-]{4,32}$")
_BLOCKED_CARGO_HOME = "/nonexistent/hearthav-blocked-cargo-home"


def _effective_user_home(raw_env):
    """Resolve user home via passwd, accepting raw HOME only when strictly inside pw_dir with safe ancestors."""
    pw_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    raw_home = raw_env.get("HOME")
    if isinstance(raw_home, str) and raw_home.startswith("/") and "\x00" not in raw_home:
        cand = Path(raw_home)
        if ".." not in cand.parts and (cand == pw_home or cand.is_relative_to(pw_home)):
            if _verified_safe_dir_ancestors(cand, allow_root_owner=True, allow_upg_group=True) is not None:
                return cand
    return pw_home


def _is_installer_bootstrap_dir(name):
    return name == "rust-toolchain" or bool(_SAFE_BUILD_DIR_RE.fullmatch(name))


def _is_installer_bootstrap_rust_home(p, eff_home):
    """True only for install-hearthav.sh's private ~/.cache/hearthav-installer/{build.*,rust-toolchain}/cargo|rustup homes."""
    if ".." in p.parts:
        return False
    cache_root = eff_home / ".cache" / "hearthav-installer"
    if not p.is_relative_to(cache_root):
        return False
    rel = p.relative_to(cache_root).parts
    return len(rel) == 2 and _is_installer_bootstrap_dir(rel[0]) and rel[1] in ("cargo", "rustup")


def _is_installer_bootstrap_rust_bin(p, eff_home):
    """True only for install-hearthav.sh's private bootstrap .../bin toolchain directories (never bare cargo/)."""
    if ".." in p.parts:
        return False
    cache_root = eff_home / ".cache" / "hearthav-installer"
    if not p.is_relative_to(cache_root):
        return False
    rel = p.relative_to(cache_root).parts
    if not rel or not _is_installer_bootstrap_dir(rel[0]):
        return False
    if len(rel) == 3 and rel[1:] == ("cargo", "bin"):
        return not _has_cargo_config(p.parent)
    if (
        len(rel) == 5
        and rel[1] == "rustup"
        and rel[2] == "toolchains"
        and _SAFE_TOOLCHAIN_RE.fullmatch(rel[3])
        and rel[4] == "bin"
    ):
        return True
    return False


def _is_private_0700_dir(path, uid):
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return _stat.S_ISDIR(st.st_mode) and st.st_uid == uid and (st.st_mode & 0o077) == 0


def _has_private_bootstrap_homes(p, eff_home, *, require_home_exists=True):
    """Verify bootstrap root ({build.*,rust-toolchain}) and cargo|rustup dir are owner-only 0700 non-symlinks."""
    if ".." in p.parts:
        return False
    cache_root = eff_home / ".cache" / "hearthav-installer"
    if not p.is_relative_to(cache_root):
        return False
    rel = p.relative_to(cache_root).parts
    if len(rel) < 2 or not _is_installer_bootstrap_dir(rel[0]) or rel[1] not in ("cargo", "rustup"):
        return False
    uid = os.getuid()
    boot_root = cache_root / rel[0]
    boot_home = boot_root / rel[1]
    if not _is_private_0700_dir(boot_root, uid):
        return False
    if require_home_exists or os.path.lexists(boot_home):
        return _is_private_0700_dir(boot_home, uid)
    return True


def _has_cargo_config(cargo_dir):
    return any(os.path.lexists(cargo_dir / cfg) for cfg in ("config.toml", "config"))


def _find_ancestor_cargo_configs(workspace):
    """Return any .cargo/config.toml or .cargo/config in strict ancestor directories above workspace."""
    found = []
    ws = Path(workspace).resolve()
    if os.path.islink(ws / ".cargo") or os.path.lexists(ws / ".cargo" / "config"):
        found.append(ws / ".cargo")
    for anc in ws.parents:
        cdir = anc / ".cargo"
        for name in ("config.toml", "config"):
            cand = cdir / name
            if os.path.lexists(cand):
                found.append(cand)
    return found


def _assert_no_ancestor_cargo_configs(workspace):
    """Fail closed if any ancestor directory above workspace contains a Cargo config that Cargo would auto-load."""
    found = _find_ancestor_cargo_configs(workspace)
    if found:
        raise PermissionError(
            f"Refused Cargo execution: untrusted ancestor Cargo config detected at {found[0]}. "
            "Move or remove external .cargo/config{.toml} above the HearthAV workspace."
        )


def _uid_is_host_root(st_uid):
    """True for uid 0, or kernel overflowuid (65534) ONLY inside a userns where 0 and 65534 are unmapped."""
    if st_uid == 0:
        return True
    if st_uid != 65534:
        return False
    try:
        uid_map = Path("/proc/self/uid_map").read_text(encoding="ascii")
    except OSError:
        return False
    for line in uid_map.splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        try:
            ns_start, _host_start, length = int(parts[0]), int(parts[1]), int(parts[2])
        except ValueError:
            continue
        if ns_start <= 0 < ns_start + length or ns_start <= 65534 < ns_start + length:
            return False
    return True


def _read_root_table(path):
    """Read a root-owned system table (/etc/passwd, /etc/group) safely with O_NOFOLLOW + size cap."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode) or not _uid_is_host_root(st.st_uid) or (st.st_mode & 0o022) != 0 or st.st_size > 4 * 1024 * 1024:
            return None
        chunks = []
        total = 0
        while total <= 4 * 1024 * 1024:
            buf = os.read(fd, 65536)
            if not buf:
                break
            chunks.append(buf)
            total += len(buf)
        if total > 4 * 1024 * 1024:
            return None
        return b"".join(chunks).decode("utf-8", errors="ignore")
    except OSError:
        return None
    finally:
        os.close(fd)


def _is_private_upg_gid(uid, gid, *, passwd_text=None, group_text=None):
    """True only when gid >= 1000 is a verified single-user User Private Group (matching anchors.rs)."""
    if gid < 1000:
        return False
    pw = _read_root_table("/etc/passwd") if passwd_text is None else passwd_text
    gr = _read_root_table("/etc/group") if group_text is None else group_text
    if not pw or not gr:
        return False
    username = None
    for row in pw.splitlines():
        parts = row.split(":")
        if len(parts) < 4:
            continue
        try:
            r_uid = int(parts[2])
            r_gid = int(parts[3])
        except ValueError:
            continue
        if r_uid == uid:
            if username is not None or not parts[0]:
                return False
            username = parts[0]
        elif r_gid == gid:
            return False
    if not username:
        return False
    matched = False
    for row in gr.splitlines():
        parts = row.split(":")
        if len(parts) < 3:
            continue
        try:
            r_gid = int(parts[2])
        except ValueError:
            continue
        if r_gid != gid:
            continue
        matched = True
        if parts[0] != username:
            return False
        members = parts[3] if len(parts) > 3 else ""
        if any(m and m != username for m in members.split(",")):
            return False
    return matched


def _ensure_private_cargo_home(p):
    """Safely create a missing private 0700 Cargo/Rustup home dir under a verified safe parent (RC-53)."""
    if os.path.lexists(p):
        return True
    if _verified_safe_dir_ancestors(p.parent, allow_root_owner=True, allow_upg_group=True) is None:
        return False
    try:
        os.mkdir(p, 0o700)
    except FileExistsError:
        pass
    except OSError:
        return False
    return True


def _trusted_cargo_home(raw_val, key, eff_home, *, allow_create=False):
    """Allow only root-owned /opt/rust* or clean default/installer cargo/rustup dirs without hostile config."""
    if not isinstance(raw_val, str) or not raw_val.startswith("/") or "\x00" in raw_val:
        return None
    p = Path(raw_val)
    if ".." in p.parts:
        return None
    if raw_val.startswith(("/opt/rust", "/usr/local/rust")):
        if _verified_safe_dir_ancestors(p, allow_root_owner=True) is not None:
            try:
                if os.lstat(p).st_uid == 0:
                    return raw_val
            except OSError:
                return None
        return None
    expected_default = eff_home / (".cargo" if key == "CARGO_HOME" else ".rustup")
    is_default = (p == expected_default)
    is_installer_work = _is_installer_bootstrap_rust_home(p, eff_home) and p.name == ("cargo" if key == "CARGO_HOME" else "rustup")
    if not (is_default or is_installer_work):
        return None
    if is_installer_work and not _has_private_bootstrap_homes(p, eff_home, require_home_exists=not allow_create):
        return None
    if allow_create and not os.path.lexists(p):
        if not _ensure_private_cargo_home(p):
            return None
    if _verified_safe_dir_ancestors(p, allow_root_owner=False, allow_upg_group=True) is None:
        return None
    if is_installer_work and not _has_private_bootstrap_homes(p, eff_home, require_home_exists=True):
        return None
    if key == "CARGO_HOME" and _has_cargo_config(p):
        return None
    return raw_val


def _sanitized_cargo_env(raw_env, *, offline=True):
    """Build an allowlisted environment for cargo and native C/deb builds (strips RUSTC_WRAPPER, CC, proxies, etc.)."""
    out = {}
    uid = os.getuid()
    eff_home = _effective_user_home(raw_env)
    allow_create = not offline
    out["HOME"] = str(eff_home)
    for k, v in raw_env.items():
        if not isinstance(k, str) or not isinstance(v, str) or "\x00" in k or "\x00" in v:
            continue
        if k in ("CARGO_HOME", "RUSTUP_HOME"):
            trusted = _trusted_cargo_home(v, k, eff_home, allow_create=allow_create)
            if trusted is not None:
                out[k] = trusted
            continue
        if k == "RUSTUP_TOOLCHAIN":
            if _SAFE_TOOLCHAIN_RE.fullmatch(v.strip()):
                out[k] = v.strip()
            continue
        if k == "CARGO_BUILD_JOBS":
            s = v.strip()
            if s.isascii() and s.isdigit() and 1 <= int(s) <= 256:
                out[k] = s
            continue
        if k == "CLANG":
            if v in (
                "clang", "clang-20", "clang-19", "clang-18",
                "clang-17", "clang-16", "clang-15", "clang-14",
            ) or re.fullmatch(r"/usr/bin/clang(?:-[0-9]{1,2})?", v):
                out[k] = v
            continue
        if k in _CARGO_BUILD_ENV_ALLOWLIST:
            out[k] = v[:4096]
    # Never leave CARGO_HOME unset when HOME is set (otherwise Cargo silently falls back
    # to $HOME/.cargo and loads any hostile $HOME/.cargo/config.toml!). During online
    # --fetch-only on a fresh home without ~/.cargo, safely create 0700 ~/.cargo (RC-53).
    if "CARGO_HOME" not in out:
        default_cargo = eff_home / ".cargo"
        if allow_create and not os.path.lexists(default_cargo):
            _ensure_private_cargo_home(default_cargo)
        if (
            _verified_safe_dir_ancestors(default_cargo, allow_root_owner=False, allow_upg_group=True) is not None
            and not _has_cargo_config(default_cargo)
        ):
            out["CARGO_HOME"] = str(default_cargo)
        else:
            out["CARGO_HOME"] = _BLOCKED_CARGO_HOME
    raw_path = raw_env.get("PATH", "")
    kept = []
    # Permit exact canonical Rust bin dirs ONLY: /opt/rust/bin, clean <eff_home>/.cargo/bin,
    # or install-hearthav.sh's private bootstrap {build.*,rust-toolchain}/cargo/bin & rustup/toolchains/*/bin.
    default_cargo_bin = eff_home / ".cargo" / "bin"
    default_cargo_clean = not _has_cargo_config(eff_home / ".cargo")
    rust_bins = []
    for seg in raw_path.split(":"):
        norm = seg.rstrip("/")
        if not norm.startswith("/") or norm in _TRUSTED_PATH_DIRS or norm in rust_bins:
            continue
        p = Path(norm)
        if ".." in p.parts:
            continue
        if norm == "/opt/rust/bin":
            if _verified_safe_dir_ancestors(p, allow_root_owner=True) is not None:
                try:
                    st = os.lstat(p)
                    if _stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and (st.st_mode & 0o022) == 0:
                        rust_bins.append(norm)
                except OSError:
                    pass
        elif (
            (p == default_cargo_bin and default_cargo_clean)
            or (
                _is_installer_bootstrap_rust_bin(p, eff_home)
                and _has_private_bootstrap_homes(p, eff_home, require_home_exists=True)
            )
        ):
            if _verified_safe_dir_ancestors(p, allow_root_owner=False, allow_upg_group=True) is not None:
                try:
                    st = os.lstat(p)
                    if _stat.S_ISDIR(st.st_mode) and st.st_uid == uid and (st.st_mode & 0o002) == 0:
                        rust_bins.append(norm)
                except OSError:
                    pass
    for seg in raw_path.split(":"):
        norm = seg.rstrip("/")
        if norm in _TRUSTED_PATH_DIRS and norm not in kept:
            kept.append(norm)
    for req in _TRUSTED_PATH_DIRS:
        if req not in kept:
            kept.append(req)
    # Keep system dirs first, except prepend verified private installer bootstrap toolchain bin dirs
    # (which are only created when system rustc is absent or < 1.85).
    bootstrap_bins = [b for b in rust_bins if b != "/opt/rust/bin" and Path(b) != default_cargo_bin]
    other_rust_bins = [b for b in rust_bins if b not in bootstrap_bins]
    out["PATH"] = ":".join([*bootstrap_bins, *kept, *other_rust_bins])
    out["SOURCE_DATE_EPOCH"] = "1700000000"
    if offline:
        out["CARGO_NET_OFFLINE"] = "true"
    out["CARGO_NET_GIT_FETCH_WITH_CLI"] = "false"
    out["CARGO_BUILD_RUSTC_WRAPPER"] = ""
    out["CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"] = ""
    trusted_rustc = shutil.which("rustc", path=out["PATH"])
    out["CARGO_BUILD_RUSTC"] = trusted_rustc or "rustc"
    return out


def _verified_safe_dir_ancestors(path, *, allow_root_owner=False, allow_upg_group=False):
    """Verify absolute path and every ancestor has no symlinks, safe owner, and no unsafe group/world write."""
    if not path.is_absolute() or ".." in path.parts or "\x00" in str(path):
        return None
    uid = os.getuid()
    gid = os.getgid()
    upg_ok = allow_upg_group and _is_private_upg_gid(uid, gid)

    def _mode_safe(st):
        if (st.st_mode & 0o002) != 0:
            return False
        if (st.st_mode & 0o020) == 0:
            return True
        # Allow Ubuntu/Fedora UPG (umask 0002 -> 0775) ONLY when gid is a verified single-user private group.
        return upg_ok and st.st_uid == uid and st.st_gid == gid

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


def _find_matching_hardlink_in_tree(root_dir, st, uid, name_pattern, *, max_depth, max_entries=16384):
    """Bounded, non-symlink tree walk matching a verified same-inode sibling hard link."""
    try:
        root_st = os.lstat(root_dir)
    except OSError:
        return False
    if (
        _stat.S_ISLNK(root_st.st_mode)
        or not _stat.S_ISDIR(root_st.st_mode)
        or root_st.st_uid != uid
        or (root_st.st_mode & 0o022) != 0
    ):
        return False
    queue = [(root_dir, 0)]
    seen = 0
    while queue:
        cur_dir, depth = queue.pop(0)
        try:
            with os.scandir(cur_dir) as entries:
                for entry in entries:
                    seen += 1
                    if seen > max_entries:
                        return False
                    try:
                        ent_st = os.lstat(entry.path)
                    except OSError:
                        continue
                    if _stat.S_ISLNK(ent_st.st_mode):
                        continue
                    if _stat.S_ISDIR(ent_st.st_mode):
                        if (
                            depth < max_depth
                            and ent_st.st_uid == uid
                            and (ent_st.st_mode & 0o022) == 0
                        ):
                            queue.append((entry.path, depth + 1))
                        continue
                    if (
                        _stat.S_ISREG(ent_st.st_mode)
                        and name_pattern.fullmatch(entry.name)
                        and ent_st.st_uid == uid
                        and (ent_st.st_mode & 0o022) == 0
                        and (ent_st.st_dev, ent_st.st_ino) == (st.st_dev, st.st_ino)
                    ):
                        return True
        except OSError:
            continue
    return False


def _is_cargo_deps_hardlink(src_path, st):
    """True only when a 2-link release binary matches its Cargo Layout v1 deps/ or v2 build/ sibling."""
    if st.st_nlink != 2:
        return False
    uid = os.getuid()
    crate = src_path.name.replace("-", "_")
    v1_pattern = re.compile(rf"{re.escape(crate)}-[0-9a-f]+")
    if _find_matching_hardlink_in_tree(
        src_path.parent / "deps", st, uid, v1_pattern, max_depth=0
    ):
        return True
    v2_pattern = re.compile(
        rf"(?:{re.escape(src_path.name)}|{re.escape(crate)})(?:-[0-9a-f]+)?"
    )
    for build_root in (src_path.parent / "build", src_path.parent.parent / "build"):
        if _find_matching_hardlink_in_tree(
            build_root, st, uid, v2_pattern, max_depth=6
        ):
            return True
    return False


def _copy_regular_nofollow(src, dst):
    """Copy a built ELF binary strictly via O_NOFOLLOW|O_NONBLOCK + fstat S_ISREG check."""
    src_path = Path(src)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(src_path, flags)
    try:
        st = os.fstat(fd)
        if (
            not _stat.S_ISREG(st.st_mode)
            or st.st_uid != os.getuid()
            or (st.st_mode & 0o022) != 0
            or not (st.st_nlink == 1 or _is_cargo_deps_hardlink(src_path, st))
        ):
            raise PermissionError(
                f"Refused non-regular or symlinked build artifact: {src} "
                f"(mode={oct(st.st_mode)}, uid={st.st_uid}, nlink={st.st_nlink})"
            )
        with os.fdopen(fd, "rb") as src_stream:
            fd = -1
            with open(dst, "wb") as dst_stream:
                shutil.copyfileobj(src_stream, dst_stream)
    finally:
        if fd >= 0:
            os.close(fd)


def fetch_workspace(target_triple=None):
    """Run cargo fetch --locked under full ancestor-config and env quarantine."""
    workspace = ROOT / "core"
    _assert_no_ancestor_cargo_configs(workspace)
    env = _sanitized_cargo_env(os.environ, offline=False)
    cmd = ["cargo", "fetch", "--locked"]
    if target_triple:
        if not _SAFE_TOOLCHAIN_RE.fullmatch(target_triple):
            raise ValueError(f"Invalid Rust target triple: {target_triple}")
        cmd.extend(["--target", target_triple])
    subprocess.run(cmd, cwd=workspace, env=env, check=True)


_CLANG_CANDIDATES = (
    "clang",
    "clang-20",
    "clang-19",
    "clang-18",
    "clang-17",
    "clang-16",
    "clang-15",
    "clang-14",
)


def _system_first_env(env):
    """Return env with trusted system PATH directories ahead of any Rust bootstrap bin directories."""
    parts = [seg for seg in env.get("PATH", "").split(":") if seg]
    sys_parts = [p for p in parts if p in _TRUSTED_PATH_DIRS]
    other_parts = [p for p in parts if p not in _TRUSTED_PATH_DIRS]
    if parts[:len(sys_parts)] == sys_parts:
        return env
    out = dict(env)
    out["PATH"] = ":".join([*sys_parts, *other_parts])
    return out


def _preflight_unified_toolchain(env):
    """Fail fast before cargo build if cargo, rustc, cmake, or BPF-capable clang is missing."""
    search_path = env.get("PATH", "")
    sys_env = _system_first_env(env)
    sys_path = sys_env.get("PATH", "")
    missing = [tool for tool in ("cargo", "rustc", "cmake") if shutil.which(tool, path=sys_path if tool == "cmake" else search_path) is None]
    if missing:
        raise RuntimeError(
            f"Setup stopped: missing required build tool(s): {', '.join(missing)}. "
            "Install them and re-run ./install-hearthav.sh."
        )
    explicit = env.get("CLANG")
    candidates = (explicit,) if explicit else _CLANG_CANDIDATES
    clang_bin = None
    for cand in candidates:
        if not cand:
            continue
        found = cand if os.path.isabs(cand) and os.access(cand, os.X_OK) else shutil.which(cand, path=sys_path)
        if found:
            clang_bin = found
            break
    if not clang_bin:
        raise RuntimeError(
            f"Setup stopped: no clang compiler found (probed: {', '.join(c for c in candidates if c)}). "
            "Install clang (14+) or set CLANG=/usr/bin/clang-<ver>."
        )
    probe = b"int hearth_bpf_preflight(void) { return 0; }\n"
    try:
        proc = subprocess.run(
            [clang_bin, "-target", "bpf", "-O2", "-c", "-x", "c", "-", "-o", "/dev/null"],
            input=probe,
            env=sys_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(
            f"Setup stopped: clang BPF preflight failed using {clang_bin}: {exc}"
        ) from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        msg = detail[0] if detail else f"exit {proc.returncode}"
        raise RuntimeError(
            f"Setup stopped: {clang_bin} cannot compile eBPF (-target bpf): {msg}. "
            "Install a clang package with LLVM BPF target support."
        )
    return clang_bin


def unified_stage(dest, lib, units, commands, *, cargo_cache=None):
    workspace = ROOT/"core"
    _assert_no_ancestor_cargo_configs(workspace)
    env = _sanitized_cargo_env(os.environ)
    _preflight_unified_toolchain(env)
    sys_env = _system_first_env(env)
    # Pin the scanner to fixed entry points, separate from the general
    # interpreter that the managed policy denies access to intake folders.
    subprocess.run([ROOT/"confinement/lsm/build-desk.sh", "--unified", lib/"hearth-desk"], env=sys_env, check=True)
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
        for name in ("hearthd", "hearth-ctl", "hearth-recovery", "hearth-scan-worker", "hearth-feedd", "hearthboot-guardian"):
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
    polkit_dir = dest/"usr/share/polkit-1/actions"
    polkit_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT/"system/org.hearthav.control.policy", polkit_dir/"org.hearthav.control.policy")
    os.chmod(polkit_dir/"org.hearthav.control.policy", 0o644)


def stage(dest, tools=None, libbpf=None, unified=False):
    lib = dest/"usr/lib/hearthav-core"
    units = dest/"usr/lib/systemd/system"
    commands = dest/"usr/bin"
    for folder in (lib, units, commands):
        folder.mkdir(parents=True)
    env = _sanitized_cargo_env(os.environ)
    sys_env = _system_first_env(env)
    if unified:
        unified_stage(dest, lib, units, commands)
    else:
        options = []
        if tools or libbpf:
            options.append(str(tools.resolve(strict=True)) if tools else "")
        if libbpf:
            options.append(str(libbpf.resolve(strict=True)))
        subprocess.run([ROOT/"confinement/sensor/build.sh", lib/"hearth-sensor", *options], env=sys_env, check=True)
        subprocess.run([ROOT/"confinement/lsm/build.sh", "--core", lib/"hearth-gate", *options], env=sys_env, check=True)
        for name in ("core.py", "correlation.py"):
            src_py = ROOT / "src/unified_core" / name if (ROOT / "src/unified_core" / name).is_file() else ROOT / name
            data = src_py.read_bytes()
            compile(data, name, "exec")
            (lib/name).write_bytes(data)
        for role in ("sensor", "protect", "job"):
            name = f"hearthav-{role}@.service"
            shutil.copyfile(ROOT/"system"/name, units/name)
    subprocess.run([ROOT/"confinement/sandbox/build.sh", commands/"hearth-sandbox"], env=sys_env, check=True)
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
    env = _system_first_env(_sanitized_cargo_env(os.environ))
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
    parser.add_argument("output", nargs="?", type=Path, help="a new staging directory")
    parser.add_argument("--tools", type=Path, help="unpacked compiler tree")
    parser.add_argument("--libbpf", type=Path, help="directory with libbpf.a and include/bpf")
    parser.add_argument("--unified", action="store_true", help="stage the unified Rust build of the novel defense core")
    parser.add_argument("--deb", action="store_true", help="also build a script-free development .deb")
    parser.add_argument("--fetch-only", action="store_true", help="run quarantined cargo fetch --locked and exit")
    parser.add_argument("--target", help="optional Rust target triple for --fetch-only")
    args = parser.parse_args()
    if not os.getuid() or os.getuid() != os.geteuid() or sys.version_info < (3, 10):
        parser.error("Use an unprivileged build account with Python 3.10 or newer")
    os.umask(0o022)
    if args.fetch_only:
        fetch_workspace(args.target)
        return
    if args.output is None:
        parser.error("the following arguments are required: output")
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
    try:
        main()
    except subprocess.CalledProcessError as exc:
        cmd_str = " ".join(str(x) for x in exc.cmd) if isinstance(exc.cmd, (list, tuple)) else str(exc.cmd)
        print(f"error: build command failed (exit {exc.returncode}): {cmd_str}", file=sys.stderr)
        sys.exit(exc.returncode or 1)
    except (RuntimeError, PermissionError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
