# SPDX-License-Identifier: GPL-2.0-only
"""Ring-1 read-only local context resolver for HearthShell v2.

Strictly zero-execution and TOCTOU-hardened (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC`):
- Resolves commands via `$PATH` and detects shadowing/hijacks of core system binaries.
- Optionally inspects `~/.bashrc` and `~/.bash_aliases` (bounded read-only) for alias shadows.
- Queries offline Debian `dpkg` metadata (`/var/lib/dpkg/info/*.list` + `*.md5sums`) to
  establish `LOCAL_VERIFIED` vs `LOCAL_UNOWNED` provenance without spawning subprocesses.
- Reads local compressed/plain manpages (`/usr/share/man/man{1,8}/...`) through
  `hearthshell_atlas.parse_manpage_bytes()` to explain unknown Tier-C commands.
- Recursively inspects invoked local scripts (`./install.sh`, `sh deploy.sh`,
  `source ./env.sh`, `python3 helper.py`) and local unowned ELF binaries up to bounded
  depth/size limits so HearthShell describes what invoked local scripts/binaries do too.
"""

from __future__ import annotations

import functools
import gzip
import hashlib
import os
from pathlib import Path
import posixpath
import re
import shutil
import stat
from typing import Any, Callable
import zlib

import hearthshell_atlas as hs_atlas
import hearthshell_binary_explain as hs_bin
import hearthshell_dsl as hs_dsl
import hearthshell_lex as hs_lex
import hearthshell_python_ast as hs_py

MAX_SCRIPT_BYTES = 256 * 1024
MAX_LOCAL_BINARY_BYTES = 16 * 1024 * 1024
MAX_ALIAS_FILE_BYTES = 128 * 1024
MAX_MANPAGE_GZ_BYTES = 256 * 1024
MAX_MANPAGE_RAW_BYTES = 512 * 1024
MAX_SCRIPT_RECURSION_DEPTH = 3
MAX_LOCAL_SCRIPTS = 6
MAX_LOCAL_BINARIES = 4
MAX_COMMANDS_RESOLVED = 32

TRUSTED_SYSTEM_BIN_DIRS: frozenset[str] = frozenset({
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
})

CORE_SYSTEM_COMMANDS: frozenset[str] = frozenset({
    "sudo", "su", "pkexec", "doas", "ssh", "scp", "sftp", "ssh-keygen", "ssh-add",
    "curl", "wget", "git", "bash", "sh", "dash", "zsh", "ls", "cat", "cp", "mv",
    "rm", "chmod", "chown", "chgrp", "python3", "python", "perl", "gpg", "openssl",
    "apt", "apt-get", "dpkg", "dpkg-deb", "systemctl", "tar", "find", "grep", "sed",
    "awk", "gawk", "env", "id", "whoami", "ps", "ss", "ip", "mount", "umount",
    "passwd", "useradd", "usermod", "crontab", "iptables", "nft", "ufw", "xargs",
    "sha256sum", "md5sum", "base64", "dd", "rsync",
})

SHELL_BUILTINS: frozenset[str] = frozenset({
    ":", ".", "[", "[[", "alias", "bg", "bind", "break", "builtin", "caller",
    "case", "cd", "command", "compgen", "complete", "compopt", "continue", "coproc",
    "declare", "dirs", "disown", "echo", "enable", "eval", "exec", "exit", "export",
    "false", "fc", "fg", "for", "function", "getopts", "hash", "help", "history",
    "if", "jobs", "kill", "let", "local", "logout", "mapfile", "popd", "printf",
    "pushd", "pwd", "read", "readarray", "readonly", "return", "select", "set",
    "shift", "shopt", "source", "suspend", "test", "time", "times", "trap", "true",
    "type", "typeset", "ulimit", "umask", "unalias", "unset", "until", "wait", "while",
})

_SCRIPT_RUNNERS: frozenset[str] = frozenset({
    "sh", "bash", "dash", "zsh", "ksh", "ash", "source", ".",
})
_PYTHON_RUNNERS: frozenset[str] = frozenset({"python", "python3"})
_SAFE_CMD_NAME_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")
_ALIAS_LINE_RE = re.compile(r"""^\s*alias\s+([A-Za-z0-9_.-]+)=(['"])(.*?)\2\s*(?:#.*)?$""")
_ALIAS_UNQUOTED_RE = re.compile(r"^\s*alias\s+([A-Za-z0-9_.-]+)=([^\s#]+)\s*(?:#.*)?$")
_MAN_ROOTS: tuple[Path, ...] = (Path("/usr/share/man"), Path("/usr/local/share/man"))


def _safe(text: str, max_len: int = 160) -> str:
    if not text:
        return ""
    s = str(text)[: max_len * 2]
    rendered, _ = hs_lex.escape_display(s, escape_pango_xml=True)
    rendered = rendered.replace("\n", "[LF]").replace("\r", "[CR]").replace("\t", " ")
    return rendered[:max_len] + ("..." if len(rendered) > max_len else "")


def _open_read_regular(
    path: Path,
    max_bytes: int,
    *,
    follow_symlinks: bool = False,
) -> tuple[bytes | None, os.stat_result | None, str | None]:
    """TOCTOU-safe bounded regular-file reader (never follows symlinks unless explicitly allowed)."""
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
    if not follow_symlinks:
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno == 40:  # ELOOP (symlink rejected by O_NOFOLLOW)
            return None, None, "SYMLINK_REJECTED"
        return None, None, f"OPEN_FAILED:{exc.errno}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, st, "NON_REGULAR_FILE"
        if st.st_size > max_bytes:
            return None, st, "SIZE_CAP_EXCEEDED"
        chunks = bytearray()
        while len(chunks) <= max_bytes:
            part = os.read(fd, min(65536, max_bytes - len(chunks) + 1))
            if not part:
                break
            chunks.extend(part)
        if len(chunks) > max_bytes:
            return None, st, "SIZE_CAP_EXCEEDED"
        return bytes(chunks), st, None
    except OSError as exc:
        return None, None, f"READ_FAILED:{exc.errno}"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


# ============================================================================
# Offline Debian dpkg Provenance Oracle (Zero Subprocess, Cached by mtime)
# ============================================================================

@functools.lru_cache(maxsize=2)
def _build_dpkg_bin_index(dpkg_info_dir: str, status_stamp: tuple[int, int]) -> dict[str, str]:
    """Build a bounded map of installed system executable paths -> owning Debian package."""
    _ = status_stamp
    index: dict[str, str] = {}
    info_path = Path(dpkg_info_dir)
    if not info_path.is_dir():
        return index
    try:
        entries = list(os.scandir(info_path))
    except OSError:
        return index
    for ent in entries:
        if not ent.name.endswith(".list") or not ent.is_file(follow_symlinks=False):
            continue
        pkg = ent.name[:-5]
        try:
            raw, _, err = _open_read_regular(Path(ent.path), 1024 * 1024, follow_symlinks=False)
            if err or raw is None:
                continue
            for line in raw.decode("utf-8", errors="ignore").splitlines():
                if line.startswith(("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/libexec/", "/usr/lib/")):
                    index.setdefault(line, pkg)
        except OSError:
            continue
    return index


def _dpkg_status_stamp(dpkg_root: Path) -> tuple[int, int]:
    st_file = dpkg_root / "status"
    try:
        st = st_file.stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return (0, 0)


def lookup_dpkg_owner(
    target_path: Path,
    *,
    dpkg_root: Path = Path("/var/lib/dpkg"),
    verify_md5: bool = True,
) -> dict[str, Any]:
    """Check offline dpkg ownership and md5sums integrity for an executable path."""
    info_dir = dpkg_root / "info"
    if not info_dir.is_dir():
        return {"supported": False, "owned": False, "package": None, "md5_verified": None}

    idx = _build_dpkg_bin_index(str(info_dir), _dpkg_status_stamp(dpkg_root))
    candidates = [str(target_path)]
    try:
        resolved = str(target_path.resolve(strict=False))
        if resolved not in candidates:
            candidates.append(resolved)
    except OSError:
        pass
    # Handle Debian /usr-merge (/bin/X <-> /usr/bin/X)
    for c in list(candidates):
        if c.startswith("/usr/bin/"):
            candidates.append("/bin/" + c[len("/usr/bin/"):])
        elif c.startswith("/bin/"):
            candidates.append("/usr/bin/" + c[len("/bin/"):])
        elif c.startswith("/usr/sbin/"):
            candidates.append("/sbin/" + c[len("/usr/sbin/"):])
        elif c.startswith("/sbin/"):
            candidates.append("/usr/sbin/" + c[len("/sbin/"):])

    pkg: str | None = None
    matched_rel: str | None = None
    for cand in candidates:
        if cand in idx:
            pkg = idx[cand]
            matched_rel = cand.lstrip("/")
            break

    if not pkg:
        return {"supported": True, "owned": False, "package": None, "md5_verified": None}

    md5_ok: bool | None = None
    if verify_md5 and matched_rel:
        md5_file = info_dir / f"{pkg}.md5sums"
        raw_md5, _, err = _open_read_regular(md5_file, 2 * 1024 * 1024, follow_symlinks=False)
        if not err and raw_md5 is not None:
            expected_md5: str | None = None
            rel_variants = {matched_rel}
            if matched_rel.startswith("usr/"):
                rel_variants.add(matched_rel[4:])
            else:
                rel_variants.add("usr/" + matched_rel)
            for line in raw_md5.decode("utf-8", errors="ignore").splitlines():
                parts = line.split(None, 1)
                if len(parts) == 2 and parts[1].strip() in rel_variants:
                    expected_md5 = parts[0].lower()
                    break
            if expected_md5 and len(expected_md5) == 32:
                file_bytes, _, ferr = _open_read_regular(
                    target_path, MAX_LOCAL_BINARY_BYTES, follow_symlinks=True
                )
                if not ferr and file_bytes is not None:
                    actual_md5 = hashlib.md5(file_bytes).hexdigest().lower()
                    md5_ok = actual_md5 == expected_md5

    return {
        "supported": True,
        "owned": True,
        "package": pkg,
        "md5_verified": md5_ok,
    }


# ============================================================================
# $PATH Shadowing / Hijack & Alias Inspector
# ============================================================================

def _dir_is_world_writable_unsticky(d: Path) -> bool:
    try:
        st = d.stat()
        return bool((st.st_mode & stat.S_IWOTH) and not (st.st_mode & stat.S_ISVTX))
    except OSError:
        return False


def _path_has_dot_before(target_parent: str | None) -> bool:
    """Return True if `$PATH` places `.` or an empty entry ahead of `target_parent`/system dirs."""
    for entry in os.environ.get("PATH", "").split(":"):
        if entry in ("", "."):
            return True
        if target_parent is not None and entry == target_parent:
            return False
        if entry in TRUSTED_SYSTEM_BIN_DIRS:
            return False
    return False


def resolve_command_path(
    cmd: str,
    *,
    path_env: str | None = None,
    cwd: Path | None = None,
    dpkg_root: Path = Path("/var/lib/dpkg"),
    check_dpkg: bool = True,
) -> dict[str, Any]:
    """Resolve a command along `$PATH` without executing anything and detect hijacks."""
    name = cmd.strip()
    if not name:
        return {"command": "", "status": "EMPTY", "provenance": "N/A"}

    if name in SHELL_BUILTINS:
        return {
            "command": name,
            "kind": "builtin",
            "resolved_path": None,
            "provenance": "N/A",
            "hijacked": False,
            "warnings": [],
        }

    warnings: list[str] = []
    target_path: Path | None = None
    is_explicit_path = "/" in name
    work_dir = cwd or Path.cwd()

    if is_explicit_path:
        p = Path(os.path.expanduser(name))
        target_path = p if p.is_absolute() else (work_dir / p)
        if not target_path.exists():
            return {
                "command": _safe(name, 80),
                "kind": "explicit_path",
                "resolved_path": _safe(str(target_path), 160),
                "exists": False,
                "provenance": "LOCAL_UNOWNED",
                "hijacked": False,
                "warnings": [],
            }
    elif path_env is not None:
        for entry in path_env.split(":"):
            if entry in ("", "."):
                cand_dir = work_dir
                if name in CORE_SYSTEM_COMMANDS:
                    warnings.append("Current working directory ('.') appears in $PATH ahead of system directories.")
            else:
                cand_dir = Path(entry)
            cand = cand_dir / name
            try:
                st = cand.stat()
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and os.access(cand, os.X_OK):
                target_path = cand
                if _dir_is_world_writable_unsticky(cand_dir):
                    warnings.append(f"Executable directory `{_safe(str(cand_dir), 80)}` is world-writable without sticky bit.")
                break
    else:
        found_str = shutil.which(name)
        found_parent = str(Path(found_str).parent) if found_str else None
        if _path_has_dot_before(found_parent):
            if name in CORE_SYSTEM_COMMANDS:
                warnings.append("Current working directory ('.') appears in $PATH ahead of system directories.")
            cwd_cand = work_dir / name
            try:
                cwd_st = cwd_cand.stat()
            except OSError:
                cwd_st = None
            if cwd_st is not None and stat.S_ISREG(cwd_st.st_mode) and os.access(cwd_cand, os.X_OK):
                target_path = cwd_cand
        if target_path is None and found_str:
            cand = Path(found_str)
            try:
                st = cand.stat()
            except OSError:
                st = None
            if st is not None and stat.S_ISREG(st.st_mode) and os.access(cand, os.X_OK):
                target_path = cand
        if target_path is not None and _dir_is_world_writable_unsticky(target_path.parent):
            warnings.append(
                f"Executable directory `{_safe(str(target_path.parent), 80)}` is world-writable without sticky bit."
            )

    if target_path is None:
        return {
            "command": _safe(name, 80),
            "kind": "not_found",
            "resolved_path": None,
            "exists": False,
            "provenance": "N/A",
            "hijacked": False,
            "warnings": warnings,
        }

    try:
        lstat_res = target_path.lstat()
        stat_res = target_path.stat()
        real_path = target_path.resolve(strict=False)
    except OSError:
        return {
            "command": _safe(name, 80),
            "kind": "unreadable",
            "resolved_path": _safe(str(target_path), 160),
            "exists": False,
            "provenance": "LOCAL_UNOWNED",
            "hijacked": False,
            "warnings": warnings,
        }

    parent_dir = str(target_path.parent)
    in_system_bin_dir = parent_dir in TRUSTED_SYSTEM_BIN_DIRS
    try:
        parent_uid = target_path.parent.stat().st_uid
    except OSError:
        parent_uid = 0
    # In rootless user namespaces / containers, root-owned system files map to
    # overflowuid (e.g. 65534), matching /usr/bin's uid and != our unprivileged uid.
    my_uid = os.getuid()
    is_system_owned = (stat_res.st_uid == 0) or (
        in_system_bin_dir and stat_res.st_uid == parent_uid and (my_uid == 0 or stat_res.st_uid != my_uid)
    )
    is_world_writable = bool(stat_res.st_mode & stat.S_IWOTH)
    is_setuid = bool(stat_res.st_mode & stat.S_ISUID)

    if is_world_writable:
        warnings.append(f"Executable `{_safe(str(target_path), 120)}` is world-writable (tampering risk).")

    hijacked = False
    if not is_explicit_path and name in CORE_SYSTEM_COMMANDS:
        if not in_system_bin_dir:
            hijacked = True
            warnings.append(
                f"PATH hijack detected: core command `{_safe(name, 40)}` resolves to `{_safe(str(target_path), 140)}` "
                "instead of `/usr/bin` or `/bin`."
            )
        elif not is_system_owned or is_world_writable:
            hijacked = True
            warnings.append(
                f"Core command `{_safe(name, 40)}` at `{_safe(str(target_path), 140)}` is not system-owned or is world-writable."
            )

    dpkg_info = (
        lookup_dpkg_owner(target_path, dpkg_root=dpkg_root, verify_md5=True)
        if check_dpkg
        else {"supported": False, "owned": False, "package": None, "md5_verified": None}
    )

    if dpkg_info.get("md5_verified") is False:
        hijacked = True
        warnings.append(
            f"Integrity mismatch: `{_safe(str(target_path), 140)}` does not match Debian package `{_safe(str(dpkg_info.get('package', '')), 60)}` MD5 checksum!"
        )

    if hijacked:
        provenance = "LOCAL_HIJACKED"
    elif dpkg_info.get("owned") and dpkg_info.get("md5_verified") is not False:
        provenance = "LOCAL_VERIFIED"
    elif in_system_bin_dir and is_system_owned and not is_world_writable and not dpkg_info.get("supported"):
        provenance = "LOCAL_VERIFIED"
    else:
        provenance = "LOCAL_UNOWNED"

    return {
        "command": _safe(name, 80),
        "kind": "explicit_path" if is_explicit_path else "path_binary",
        "resolved_path": _safe(str(target_path), 160),
        "raw_resolved_path": str(target_path),
        "real_path": _safe(str(real_path), 160),
        "exists": True,
        "is_symlink": stat.S_ISLNK(lstat_res.st_mode),
        "owner_uid": int(stat_res.st_uid),
        "is_setuid": is_setuid,
        "is_world_writable": is_world_writable,
        "in_trusted_sysdir": in_system_bin_dir,
        "dpkg_package": dpkg_info.get("package"),
        "dpkg_md5_verified": dpkg_info.get("md5_verified"),
        "provenance": provenance,
        "hijacked": hijacked,
        "warnings": warnings,
    }


def inspect_shell_aliases(
    commands: list[str] | set[str],
    *,
    rc_files: tuple[Path, ...] | None = None,
) -> list[dict[str, Any]]:
    """Bounded read-only alias inspection on `~/.bashrc` and `~/.bash_aliases`."""
    wanted = {c for c in commands if c and "/" not in c}
    if not wanted:
        return []
    files = rc_files or (Path.home() / ".bashrc", Path.home() / ".bash_aliases")
    shadows: list[dict[str, Any]] = []
    for path in files:
        raw, _, err = _open_read_regular(path, MAX_ALIAS_FILE_BYTES, follow_symlinks=False)
        if err or raw is None:
            continue
        text = raw.decode("utf-8", errors="replace")
        for line in text.splitlines():
            m = _ALIAS_LINE_RE.match(line) or _ALIAS_UNQUOTED_RE.match(line)
            if not m:
                continue
            alias_name = m.group(1)
            if alias_name not in wanted:
                continue
            target = m.group(3) if m.lastindex and m.lastindex >= 3 else m.group(2)
            # Benign coloring/formatting aliases (e.g. `ls='ls --color=auto'`, `grep='grep --color=auto'`)
            first_word = target.strip().split()[0] if target.strip() else ""
            benign_self_wrap = (
                first_word == alias_name
                and not any(
                    tok in target
                    for tok in (
                        ";", "|", "&&", "||", "&", ">", "<", "$(", "`",
                        "curl", "wget", "nc", "bash", "sh",
                        "-k", "--insecure", "ProxyCommand", "-S",
                    )
                )
            )
            suspicious = (alias_name in CORE_SYSTEM_COMMANDS) and not benign_self_wrap
            shadows.append({
                "command": _safe(alias_name, 40),
                "source_file": _safe(path.name, 40),
                "expansion": _safe(target, 140),
                "suspicious": suspicious,
                "reason": (
                    f"Shell alias in `{_safe(path.name, 40)}` shadows core command `{_safe(alias_name, 40)}` to `{_safe(target, 100)}`."
                    if suspicious
                    else f"Shell alias `{_safe(alias_name, 40)}` expands to `{_safe(target, 100)}`."
                ),
            })
    return shadows


# ============================================================================
# Safe Offline Manpage Lookup (Tier-C Unknown Command Enrichment)
# ============================================================================

def read_local_manpage_summary(
    cmd: str,
    *,
    man_roots: tuple[Path, ...] = _MAN_ROOTS,
) -> dict[str, Any] | None:
    """Safely read and parse local man(1)/man(8) roff source without executing `man`/`groff`."""
    name = cmd.strip()
    if not _SAFE_CMD_NAME_RE.match(name) or ".." in name:
        return None
    for root in man_roots:
        for sec in ("1", "8"):
            sec_dir = root / f"man{sec}"
            if not sec_dir.is_dir():
                continue
            for ext, is_gz in ((f".{sec}.gz", True), (f".{sec}", False)):
                cand = sec_dir / f"{name}{ext}"
                if not cand.exists():
                    continue
                raw, _, err = _open_read_regular(
                    cand,
                    MAX_MANPAGE_GZ_BYTES if is_gz else MAX_MANPAGE_RAW_BYTES,
                    follow_symlinks=True,
                )
                if err or raw is None:
                    continue
                if is_gz:
                    try:
                        with gzip.GzipFile(fileobj=__import__("io").BytesIO(raw)) as gz:
                            raw = gz.read(MAX_MANPAGE_RAW_BYTES + 1)
                        if len(raw) > MAX_MANPAGE_RAW_BYTES:
                            raw = raw[:MAX_MANPAGE_RAW_BYTES]
                    except (OSError, EOFError, zlib.error):
                        continue
                parsed = hs_atlas.parse_manpage_bytes(name, raw)
                if parsed is not None:
                    spec, flag_map = parsed
                    if spec.summary or flag_map:
                        return {
                            "command": name,
                            "section": sec,
                            "summary": _safe(str(spec.summary), 200),
                            "flags": {
                                _safe(k, 40): _safe(str(v.desc), 160)
                                for k, v in list(flag_map.items())[:32]
                            },
                        }
    return None


# ============================================================================
# Recursive Local Invoked Script & Binary Inspection
# ============================================================================

def _extract_invoked_local_targets(
    commands: list[dict[str, Any]],
    cwd: Path,
) -> tuple[list[tuple[str, Path, str]], list[tuple[str, Path]]]:
    """Identify local scripts and explicit-path local binaries invoked by parsed commands.

    Returns `(scripts, binaries)` where each script is `(display_ref, Path, kind)`
    and each binary is `(display_ref, Path)`.
    """
    scripts: list[tuple[str, Path, str]] = []
    binaries: list[tuple[str, Path]] = []
    seen: set[str] = set()

    def _resolve_candidate(arg: str) -> Path | None:
        t = arg.strip().strip("'\"")
        if not t or t.startswith("-") or "://" in t or "$" in t or "`" in t:
            return None
        p = Path(os.path.expanduser(t))
        return p if p.is_absolute() else (cwd / p)

    for rec in commands:
        if not isinstance(rec, dict):
            continue
        raw_name = str(rec.get("raw_name") or rec.get("name") or "").strip()
        base = posixpath.basename(raw_name)
        args = [str(a) for a in (rec.get("args") or [])]

        # Case 1: Shell/interpreter runner invoking a local script file
        is_py_runner = base in _PYTHON_RUNNERS or hs_py.is_python_command(base)
        if base in _SCRIPT_RUNNERS or is_py_runner:
            skip_next = False
            for a in args:
                if skip_next:
                    skip_next = False
                    continue
                if a in ("-c", "-e", "-m", "-o", "+o"):
                    skip_next = True
                    continue
                if a.startswith("-"):
                    continue
                p = _resolve_candidate(a)
                if p is not None and str(p) not in seen:
                    seen.add(str(p))
                    kind = "python" if is_py_runner else "shell"
                    scripts.append((a, p, kind))
                break
            continue

        # Case 2: Direct execution of a local relative/explicit path (`./install.sh`, `/tmp/dropper`)
        if "/" in raw_name:
            p = _resolve_candidate(raw_name)
            if p is None or str(p) in seen:
                continue
            seen.add(str(p))
            # Peek first 4 bytes safely with O_NOFOLLOW to distinguish ELF vs script
            head, _, err = _open_read_regular(p, 512, follow_symlinks=False)
            if err == "SIZE_CAP_EXCEEDED":
                # Could be a regular ELF or script > 512B; inspect header directly
                try:
                    fd = os.open(str(p), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
                    try:
                        st = os.fstat(fd)
                        if stat.S_ISREG(st.st_mode):
                            head = os.read(fd, 512)
                            err = None
                    finally:
                        os.close(fd)
                except OSError:
                    head = None
            if err or head is None:
                # Still record symlink rejection if caller invoked a local symlink
                if err == "SYMLINK_REJECTED":
                    scripts.append((raw_name, p, "symlink_rejected"))
                continue
            if head.startswith(b"\x7fELF"):
                binaries.append((raw_name, p))
            elif head.startswith(b"#!") and b"python" in head.splitlines()[0].lower():
                scripts.append((raw_name, p, "python"))
            elif head.startswith(b"#!") or raw_name.endswith((".sh", ".bash", ".zsh", ".dash")):
                scripts.append((raw_name, p, "shell"))

    return scripts[:MAX_LOCAL_SCRIPTS], binaries[:MAX_LOCAL_BINARIES]


def _default_shell_script_analyzer(script_bytes: bytes) -> dict[str, Any]:
    import hearthshell_translate as hs_translate
    return hs_translate.analyze_pillar_c(script_bytes, serialize_ast=False)


def _default_python_script_analyzer(raw_bytes: bytes) -> dict[str, Any]:
    py_text = raw_bytes.decode("utf-8", errors="replace")
    ast_rep = hs_py.analyze_python_code(py_text, source_binary="python3")
    py_exp = hs_dsl.explain_inline_interpreter("python3", ["-c", py_text])

    ast_effects = [e for e in (ast_rep.get("effects") or []) if isinstance(e, dict)]
    threat_effects = [e for e in ast_effects if e.get("is_threat")]
    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    max_threat_tier = max(
        (sev_rank.get(str(e.get("severity", "LOW")).upper(), 2) for e in threat_effects),
        default=0,
    )
    has_legacy_risk = bool(py_exp.is_threat or py_exp.risk_notes)
    tier_num = max(max_threat_tier, 3 if has_legacy_risk else 1)

    risk_notes: list[str] = []
    for eff in threat_effects:
        s = str(eff.get("summary") or "").strip()
        if s and s not in risk_notes:
            risk_notes.append(s)
    for rn in py_exp.risk_notes:
        if rn not in risk_notes:
            risk_notes.append(rn)

    details: list[str] = list(py_exp.details)
    for hb in ast_rep.get("hidden_behaviors") or []:
        if hb not in details:
            details.append(str(hb))

    summary = risk_notes[0] if risk_notes else str(py_exp.summary)
    return {
        "summary": summary,
        "details": details,
        "risk_notes": risk_notes,
        "is_threat": bool(threat_effects or has_legacy_risk),
        "tier_num": tier_num,
        "iocs": ast_rep.get("iocs") or {},
        "effects": ast_effects,
        "files_read": list(ast_rep.get("files_read") or []),
        "files_written_or_deleted": list(ast_rep.get("files_written_or_deleted") or []),
        "persistence_locations": list(ast_rep.get("persistence_locations") or []),
        "limited": False,
    }


def _default_binary_analyzer(raw_bytes: bytes, filename: str) -> dict[str, Any]:
    return hs_bin.explain_binary_bytes(raw_bytes, filename=filename)


def inspect_local_context(
    pillar_c_or_d: dict[str, Any],
    *,
    cwd: Path | str | None = None,
    path_env: str | None = None,
    check_aliases: bool = True,
    check_dpkg: bool = True,
    check_manpages: bool = True,
    inspect_scripts: bool = True,
    inspect_binaries: bool = True,
    script_analyzer: Callable[[bytes], dict[str, Any]] | None = None,
    python_analyzer: Callable[[bytes], dict[str, Any]] | None = None,
    binary_analyzer: Callable[[bytes, str], dict[str, Any]] | None = None,
    dpkg_root: Path = Path("/var/lib/dpkg"),
    rc_files: tuple[Path, ...] | None = None,
    man_roots: tuple[Path, ...] = _MAN_ROOTS,
    _depth: int = 0,
    _visited_inodes: set[tuple[int, int]] | None = None,
) -> dict[str, Any]:
    """Perform safe Ring-1 local context inspection for a parsed HearthShell report."""
    work_dir = Path(cwd) if cwd is not None else Path.cwd()
    visited = _visited_inodes if _visited_inodes is not None else set()
    analyzer = script_analyzer or _default_shell_script_analyzer
    py_analyzer = python_analyzer or _default_python_script_analyzer
    bin_analyzer = binary_analyzer or _default_binary_analyzer

    # Collect commands from Pillar B (`recovered_commands`) or HearthRoom proof tree
    cmd_records: list[dict[str, Any]] = []
    pb = pillar_c_or_d.get("pillar_b")
    if isinstance(pb, dict):
        for r in (pb.get("recovered_commands") or pb.get("commands") or []):
            if not isinstance(r, dict):
                continue
            argv = [str(x) for x in (r.get("argv") or [])]
            if argv:
                cmd_records.append({
                    "name": str(r.get("resolved_binary") or r.get("binary") or argv[0]),
                    "raw_name": argv[0],
                    "args": argv[1:],
                })
            elif r.get("raw_name") or r.get("name") or r.get("binary"):
                cmd_records.append({
                    "name": str(r.get("resolved_binary") or r.get("binary") or r.get("name") or r.get("raw_name")),
                    "raw_name": str(r.get("raw_name") or r.get("binary") or r.get("name")),
                    "args": [str(a) for a in (r.get("args") or [])],
                })
    if not cmd_records:
        hr = pillar_c_or_d.get("hearthroom")
        if isinstance(hr, dict):
            for step in hr.get("proof_tree") or []:
                if isinstance(step, dict) and step.get("command"):
                    cmd_records.append({"name": step["command"], "raw_name": step.get("raw_head") or step["command"], "args": []})

    seen_cmd_names: list[str] = []
    for rec in cmd_records:
        n = str(rec.get("raw_name") or rec.get("name") or "").strip()
        if n and n not in seen_cmd_names:
            seen_cmd_names.append(n)
        if len(seen_cmd_names) >= MAX_COMMANDS_RESOLVED:
            break

    # 1. Resolve commands in $PATH & detect hijacks / dpkg provenance
    resolved_commands: list[dict[str, Any]] = []
    hijacks: list[dict[str, Any]] = []
    manpage_enrichment: dict[str, dict[str, Any]] = {}
    atlas = hs_atlas.get_atlas()

    for cname in seen_cmd_names:
        info = resolve_command_path(
            cname, path_env=path_env, cwd=work_dir, dpkg_root=dpkg_root, check_dpkg=check_dpkg
        )
        resolved_commands.append(info)
        if info.get("hijacked"):
            hijacks.append(info)

        # Tier-C unknown command local manpage enrichment
        base = posixpath.basename(cname)
        if check_manpages and base not in SHELL_BUILTINS and atlas.lookup_cmd(base) is None:
            man = read_local_manpage_summary(base, man_roots=man_roots)
            if man:
                manpage_enrichment[base] = man

    # 2. Alias shadow detection
    alias_shadows = (
        inspect_shell_aliases([posixpath.basename(c) for c in seen_cmd_names], rc_files=rc_files)
        if check_aliases
        else []
    )
    suspicious_aliases = [a for a in alias_shadows if a.get("suspicious")]

    # 3. Recursive local script & unowned binary inspection
    invoked_scripts: list[dict[str, Any]] = []
    invoked_binaries: list[dict[str, Any]] = []
    summary_steps: list[str] = []
    any_limited = False

    for h in hijacks:
        for w in h.get("warnings", []):
            summary_steps.append(f"SECURITY ALERT: {w}")
    for a in suspicious_aliases:
        summary_steps.append(f"SECURITY ALERT: {a['reason']}")
    for cmd_base, man in manpage_enrichment.items():
        if man.get("summary"):
            summary_steps.append(
                f"Local manual (`man {man['section']} {_safe(cmd_base, 40)}`) describes `{_safe(cmd_base, 40)}`: {man['summary']}."
            )

    if _depth < MAX_SCRIPT_RECURSION_DEPTH:
        scripts, binaries = _extract_invoked_local_targets(cmd_records, work_dir)
        if inspect_scripts:
            for ref, spath, skind in scripts:
                if skind == "symlink_rejected":
                    invoked_scripts.append({
                        "ref": _safe(ref, 120),
                        "path": _safe(str(spath), 160),
                        "status": "SYMLINK_REJECTED",
                        "tier": "T2",
                        "tldr": f"Refused to follow symlink `{_safe(ref, 100)}` (TOCTOU safety).",
                    })
                    summary_steps.append(
                        f"Local script `{_safe(ref, 100)}` is a symlink; HearthAV did not follow it automatically."
                    )
                    continue

                raw_bytes, st, err = _open_read_regular(spath, MAX_SCRIPT_BYTES, follow_symlinks=False)
                if err or raw_bytes is None or st is None:
                    invoked_scripts.append({
                        "ref": _safe(ref, 120),
                        "path": _safe(str(spath), 160),
                        "status": err or "UNREADABLE",
                    })
                    continue
                ino_key = (st.st_dev, st.st_ino)
                if ino_key in visited:
                    continue
                visited.add(ino_key)

                if skind == "python":
                    py_rep = py_analyzer(raw_bytes)
                    if py_rep.get("limited"):
                        any_limited = True
                    has_risk = bool(py_rep.get("is_threat") or py_rep.get("risk_notes"))
                    raw_tnum = py_rep.get("tier_num")
                    py_tier_num = (
                        max(int(raw_tnum), 3 if has_risk else 1)
                        if isinstance(raw_tnum, int)
                        else (3 if has_risk else 1)
                    )
                    py_tier_num = min(4, max(0, py_tier_num))
                    py_summary = str(py_rep.get("summary") or "")
                    entry = {
                        "ref": _safe(ref, 120),
                        "path": _safe(str(spath), 160),
                        "kind": "python",
                        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                        "status": "INSPECTED",
                        "tier": f"T{py_tier_num}",
                        "tier_num": py_tier_num,
                        "tldr": py_summary,
                        "details": list(py_rep.get("details") or ()),
                        "risk_notes": list(py_rep.get("risk_notes") or ()),
                        "iocs": py_rep.get("iocs") or {},
                        "effects": list(py_rep.get("effects") or ()),
                        "confined_worker_pid": py_rep.get("confined_worker_pid"),
                    }
                    invoked_scripts.append(entry)
                    summary_steps.append(
                        f"Invoked local Python script `{_safe(ref, 100)}` ({entry['tier']}): {py_summary}."
                    )
                else:
                    sub_rep = analyzer(raw_bytes)
                    if sub_rep.get("limited") or sub_rep.get("truncated_over_256kib"):
                        any_limited = True
                    sub_hr = sub_rep.get("hearthroom") if isinstance(sub_rep.get("hearthroom"), dict) else {}
                    sub_tldr = str(sub_hr.get("tldr") or sub_rep.get("headline") or "").strip()
                    sub_steps = [str(s) for s in (sub_rep.get("plain_english_steps") or [])[:6]]
                    nested = inspect_local_context(
                        sub_rep,
                        cwd=spath.parent,
                        path_env=path_env,
                        check_aliases=False,
                        check_dpkg=check_dpkg,
                        check_manpages=False,
                        inspect_scripts=True,
                        inspect_binaries=inspect_binaries,
                        script_analyzer=analyzer,
                        python_analyzer=py_analyzer,
                        binary_analyzer=bin_analyzer,
                        dpkg_root=dpkg_root,
                        _depth=_depth + 1,
                        _visited_inodes=visited,
                    )
                    if nested.get("limited"):
                        any_limited = True
                    eff_tier_num = max(
                        int(sub_rep.get("tier_num", 0)),
                        int(nested.get("max_script_tier_num", 0)),
                    )
                    entry = {
                        "ref": _safe(ref, 120),
                        "path": _safe(str(spath), 160),
                        "kind": "shell",
                        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                        "status": "INSPECTED",
                        "tier": f"T{eff_tier_num}",
                        "tier_num": eff_tier_num,
                        "tldr": sub_tldr,
                        "steps": sub_steps,
                        "nested_scripts": nested.get("invoked_scripts", []),
                        "nested_binaries": nested.get("invoked_binaries", []),
                        "confined_worker_pid": sub_rep.get("confined_worker_pid"),
                    }
                    invoked_scripts.append(entry)
                    if sub_tldr:
                        summary_steps.append(
                            f"Invoked local script `{_safe(ref, 100)}` ({entry['tier']}): {sub_tldr}"
                        )
                    for ns in nested.get("summary_steps", [])[:3]:
                        summary_steps.append(ns)

        if inspect_binaries:
            verified_paths = {
                str(r.get("raw_resolved_path", ""))
                for r in resolved_commands
                if r.get("provenance") == "LOCAL_VERIFIED" and r.get("raw_resolved_path")
            }
            for ref, bpath in binaries:
                if str(bpath) in verified_paths:
                    continue
                raw_bin, st, err = _open_read_regular(bpath, MAX_LOCAL_BINARY_BYTES, follow_symlinks=False)
                if err or raw_bin is None or st is None:
                    continue
                ino_key = (st.st_dev, st.st_ino)
                if ino_key in visited:
                    continue
                visited.add(ino_key)
                b_rep = bin_analyzer(raw_bin, bpath.name)
                if b_rep.get("limited"):
                    any_limited = True
                invoked_binaries.append({
                    "ref": _safe(ref, 120),
                    "path": _safe(str(bpath), 160),
                    "report": b_rep,
                })
                summary_steps.append(
                    f"Invoked local binary `{_safe(ref, 100)}` ({b_rep['payload_code']}): {b_rep['summary']}"
                )

    # Compute worst local provenance & max nested script/binary risk
    worst_provenance = "N/A"
    if hijacks or suspicious_aliases:
        worst_provenance = "LOCAL_HIJACKED"
    else:
        provs = {r.get("provenance") for r in resolved_commands if r.get("provenance") and r.get("provenance") != "N/A"}
        if "LOCAL_UNOWNED" in provs or invoked_scripts or invoked_binaries:
            worst_provenance = "LOCAL_UNOWNED"
        elif "LOCAL_VERIFIED" in provs:
            worst_provenance = "LOCAL_VERIFIED"

    max_script_tier = max(
        (int(s.get("tier_num", 0)) for s in invoked_scripts if isinstance(s.get("tier_num"), int)),
        default=0,
    )
    max_binary_payload = max(
        (int(b["report"].get("payload_level", -1)) for b in invoked_binaries if isinstance(b.get("report"), dict)),
        default=-1,
    )

    return {
        "schema_version": "hearthshell.local_context.v2",
        "resolved_commands": [
            {k: v for k, v in r.items() if k != "raw_resolved_path"}
            for r in resolved_commands
        ],
        "hijacks": [
            {k: v for k, v in h.items() if k != "raw_resolved_path"}
            for h in hijacks
        ],
        "alias_shadows": alias_shadows,
        "manpage_enrichment": manpage_enrichment,
        "invoked_scripts": invoked_scripts,
        "invoked_binaries": invoked_binaries,
        "worst_provenance": worst_provenance,
        "max_script_tier_num": max_script_tier,
        "max_binary_payload_level": max_binary_payload,
        "limited": any_limited,
        "summary_steps": summary_steps[:16],
    }
