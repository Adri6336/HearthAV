# SPDX-License-Identifier: GPL-2.0-only
"""Stratified 5-tier offline process vocabulary & mtime-cached local OS oracle.

Combines:
  - Tier 0 (O4): Parametric kernel-thread & subprocess-role grammars.
  - Tier 1 (E0): Curated offline process atlas (HP_CURATED_VOCAB) + C11 mmap
    hs_atlas.bin (hearthshell_atlas).
  - Tier 2 (E1/E2): Read-only local OS metadata oracles (systemd units, D-Bus
    services, XDG .desktop files, man1/man8 pages, dpkg, pacman, Flatpak)
    backed by an owner-only (0600) O_NOFOLLOW mtime-keyed SQLite cache.
  - Tier 3 (E3): Zero-execution structural capability synthesis via
    hearthshell_binary_explain.explain_binary_bytes() for unseen binaries.
  - Tier 4 (E4): Honest fallback when exe is unreadable/vanished.

All metadata strings are passed through sanitize_single_line() BEFORE caching
or returning to neutralize hostile .desktop/systemd/dpkg markup & log forging.
"""

from __future__ import annotations

import errno
import gzip
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat
import tempfile
from typing import Any

import hearthshell_atlas as hs_atlas
import hearthshell_binary_explain as hs_bin
from proc_inspect_rules import (
    VocabEntry,
    explain_kthread,
    explain_subprocess_role,
    sanitize_single_line,
)

CACHE_VERSION = "hearthproc-vocab-v1"
DEFAULT_CACHE_PATH = Path.home() / ".cache" / "hearthav" / "proc_vocab_v1.sqlite"
_MAX_STRUCTURAL_BYTES = 16 * 1024 * 1024
_MAX_META_READ_BYTES = 128 * 1024
_MAX_MAN_SCAN = 2500

HP_CURATED_VOCAB: dict[str, str] = {
    "systemd": "Main Linux system manager that starts and watches background services.",
    "systemd-journald": "System log collector saving error and status records on disk.",
    "systemd-networkd": "Network manager setting up Ethernet and wireless links.",
    "systemd-udevd": "Device watcher that notices plugged-in USB, disk, and display gear.",
    "systemd-logind": "Login helper managing user sessions, lock screens, and power buttons.",
    "systemd-resolved": "Address lookup helper turning website names into numeric addresses.",
    "systemd-timesyncd": "Clock helper keeping system time accurate with trusted servers.",
    "systemd-oomd": "Memory safety watcher stopping runaway apps before the desktop freezes.",
    "dbus-daemon": "Desktop message hub helping apps talk to each other safely.",
    "dbus-broker": "Fast desktop message hub routing messages between local apps.",
    "polkitd": "Permission helper deciding when an action needs your password.",
    "NetworkManager": "Desktop network service managing Wi-Fi, wired links, and VPN tunnels.",
    "wpa_supplicant": "Wi-Fi helper handling encrypted wireless network sign-in.",
    "pipewire": "Audio and video hub routing sound, microphones, and screen shares.",
    "pipewire-pulse": "Sound helper letting older apps play audio through PipeWire.",
    "wireplumber": "Sound policy helper choosing your speakers, headphones, and volume.",
    "gnome-shell": "Main desktop interface drawing the top bar, dock, and app windows.",
    "Xwayland": "Helper letting older X11 desktop apps run on a modern Wayland screen.",
    "gdm3": "Login screen service starting your desktop after you sign in.",
    "sshd": "Remote shell service accepting encrypted administrator logins.",
    "cron": "Scheduler running saved automatic tasks at set times.",
    "cupsd": "Printing service sending documents to local or network printers.",
    "bluetoothd": "Bluetooth service managing wireless mice, keyboards, and headsets.",
    "udisksd": "Disk helper mounting USB drives and reporting drive health.",
    "upowerd": "Battery helper reporting charge level and power profile.",
    "flatpak-session-helper": "App helper passing safe files and settings to boxed Flatpak apps.",
    "xdg-desktop-portal": "Gatekeeper asking you before boxed apps access files or cameras.",
    "xdg-desktop-portal-gtk": "Window helper showing open-file and permission prompts for boxed apps.",
    "hearthd": "HearthAV protection service enforcing kernel and firewall guardrails.",
    "postgres": "Database service storing structured app records on disk.",
    "nginx": "Web server answering browser requests for hosted sites or apps.",
    "dockerd": "Container engine managing isolated app packages and virtual networks.",
    "containerd": "Container runtime starting and stopping isolated app environments.",
    "python3": "Python script runner executing software programs written in Python.",
    "node": "JavaScript runner executing scripts, build tools, or local web servers.",
    "bash": "Command shell running terminal commands and setup scripts.",
    "sh": "Standard command shell running basic system scripts.",
    "dash": "Lightweight system command shell used for fast startup scripts.",
    "ssh": "Secure remote login tool connecting to another computer over an encrypted link.",
    "git": "Version control tool tracking changes in software projects.",
    "cargo": "Rust build tool downloading libraries and compiling programs.",
    "google-chrome": "Web browser displaying websites and running web apps.",
    "firefox": "Web browser displaying websites and protecting your browsing session.",
}

_DESKTOP_DESC_RE = re.compile(r"^(?:Comment|GenericName|Name)=(.+)$", re.MULTILINE)
_UNIT_DESC_RE = re.compile(r"^Description=(.+)$", re.MULTILINE)
_DBUS_EXEC_RE = re.compile(r"^Exec=(.+)$", re.MULTILINE)
_DBUS_NAME_RE = re.compile(r"^Name=(.+)$", re.MULTILINE)
_EXEC_FIELD_RE = re.compile(r"^Exec=(.+)$", re.MULTILINE)
_MAN_NAME_RE = re.compile(r"\.SH\s+\"?NAME\"?\s*\n([^\n]+)", re.IGNORECASE)


def _safe_read_text(path: Path, max_bytes: int = _MAX_META_READ_BYTES) -> str:
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return ""
        chunks: list[bytes] = []
        total = 0
        while total < max_bytes:
            buf = os.read(fd, min(16384, max_bytes - total))
            if not buf:
                break
            chunks.append(buf)
            total += len(buf)
        return b"".join(chunks).decode("utf-8", errors="replace")
    except OSError:
        return ""
    finally:
        os.close(fd)


def _fingerprint_sources() -> str:
    parts: list[str] = [CACHE_VERSION]
    candidates = (
        "/var/lib/dpkg/status",
        "/var/lib/pacman/local",
        "/lib/systemd/system",
        "/usr/lib/systemd/system",
        "/usr/share/applications",
    )
    for c in candidates:
        try:
            st = os.stat(c)
            parts.append(f"{c}:{st.st_mtime_ns}:{st.st_size}")
        except OSError:
            parts.append(f"{c}:absent")
    return "|".join(parts)


def _open_cache_nofollow(cache_path: Path) -> sqlite3.Connection | None:
    """Open or create an owner-only (0600) SQLite cache rejecting symlinks."""
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if cache_path.is_symlink():
            return None
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(cache_path), flags, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        finally:
            os.close(fd)
        conn = sqlite3.connect(str(cache_path), timeout=2.0)
        conn.execute("PRAGMA journal_mode=DELETE;")
        return conn
    except (OSError, sqlite3.Error):
        return None


def _parse_dpkg_index() -> tuple[dict[str, tuple[str, str]], dict[str, str]]:
    """Read /var/lib/dpkg/status + info/*.list returning (path->(pkg,desc), name->(pkg,desc))."""
    status_path = Path("/var/lib/dpkg/status")
    info_dir = Path("/var/lib/dpkg/info")
    if not status_path.is_file():
        return {}, {}
    pkg_desc: dict[str, str] = {}
    raw = _safe_read_text(status_path, max_bytes=8 * 1024 * 1024)
    cur_pkg = ""
    for line in raw.splitlines():
        if not line:
            cur_pkg = ""
        elif line.startswith("Package: "):
            cur_pkg = sanitize_single_line(line[9:].strip(), escape_pango_xml=False, max_len=64)
        elif line.startswith("Description: ") and cur_pkg:
            pkg_desc[cur_pkg] = sanitize_single_line(line[13:].strip(), escape_pango_xml=False, max_len=160)

    by_path: dict[str, tuple[str, str]] = {}
    if info_dir.is_dir():
        for lst in sorted(info_dir.glob("*.list")):
            pkg = lst.name.split(":", 1)[0].split(".list", 1)[0]
            desc = pkg_desc.get(pkg, f"Installed software package {pkg}.")
            text = _safe_read_text(lst, max_bytes=256 * 1024)
            for p in text.splitlines():
                if p.startswith(("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/")):
                    by_path[p] = (pkg, desc)
    return by_path, pkg_desc


def _parse_pacman_index() -> dict[str, tuple[str, str]]:
    """Read-only Arch pacman local database adapter."""
    root = Path("/var/lib/pacman/local")
    if not root.is_dir():
        return {}
    by_path: dict[str, tuple[str, str]] = {}
    for entry in sorted(root.iterdir()):
        if not entry.is_dir():
            continue
        desc_txt = _safe_read_text(entry / "desc", max_bytes=32 * 1024)
        name = ""
        summary = ""
        lines = desc_txt.splitlines()
        for idx, ln in enumerate(lines):
            if ln == "%NAME%" and idx + 1 < len(lines):
                name = sanitize_single_line(lines[idx + 1], escape_pango_xml=False, max_len=64)
            elif ln == "%DESC%" and idx + 1 < len(lines):
                summary = sanitize_single_line(lines[idx + 1], escape_pango_xml=False, max_len=160)
        if not name:
            continue
        files_txt = _safe_read_text(entry / "files", max_bytes=128 * 1024)
        for p in files_txt.splitlines():
            if p.startswith(("usr/bin/", "usr/sbin/", "usr/lib/")):
                by_path["/" + p] = (name, summary or f"Installed package {name}.")
    return by_path


def _parse_service_and_desktop_index() -> dict[str, tuple[str, str]]:
    """Read systemd units, D-Bus services, and XDG .desktop files."""
    out: dict[str, tuple[str, str]] = {}
    for udir in ("/lib/systemd/system", "/usr/lib/systemd/system", "/etc/systemd/system"):
        dp = Path(udir)
        if not dp.is_dir():
            continue
        for f in sorted(dp.glob("*.service"))[:600]:
            txt = _safe_read_text(f, max_bytes=16 * 1024)
            dm = _UNIT_DESC_RE.search(txt)
            em = _EXEC_FIELD_RE.search(txt)
            if dm and em:
                exe = em.group(1).strip().lstrip("-+@!").split(" ", 1)[0]
                desc = sanitize_single_line(dm.group(1), escape_pango_xml=False, max_len=160)
                if exe.startswith("/"):
                    out[exe] = (f.stem, desc)
                    out[PurePosixPath(exe).name] = (f.stem, desc)

    for ddir in ("/usr/share/dbus-1/services", "/usr/share/dbus-1/system-services"):
        dp = Path(ddir)
        if not dp.is_dir():
            continue
        for f in sorted(dp.glob("*.service"))[:400]:
            txt = _safe_read_text(f, max_bytes=8 * 1024)
            nm = _DBUS_NAME_RE.search(txt)
            em = _DBUS_EXEC_RE.search(txt)
            if nm and em:
                exe = em.group(1).strip().split(" ", 1)[0]
                label = sanitize_single_line(nm.group(1).split(".")[-1], escape_pango_xml=False, max_len=64)
                desc = f"Desktop message bus service for {label}."
                if exe.startswith("/"):
                    out.setdefault(exe, (label, desc))
                    out.setdefault(PurePosixPath(exe).name, (label, desc))

    for adir in ("/usr/share/applications",):
        dp = Path(adir)
        if not dp.is_dir():
            continue
        for f in sorted(dp.glob("*.desktop"))[:500]:
            txt = _safe_read_text(f, max_bytes=16 * 1024)
            em = _EXEC_FIELD_RE.search(txt)
            dm = _DESKTOP_DESC_RE.search(txt)
            if em and dm:
                exe = em.group(1).strip().strip('"').split(" ", 1)[0]
                desc = sanitize_single_line(dm.group(1), escape_pango_xml=False, max_len=160)
                if exe:
                    out.setdefault(PurePosixPath(exe).name, (f.stem, desc))
    return out


def _parse_manpage_index() -> dict[str, str]:
    """Extract concise NAME summaries from local man1/man8 pages with bounded gzip streaming (RC-10)."""
    out: dict[str, str] = {}
    count = 0
    for mdir in ("/usr/share/man/man1", "/usr/share/man/man8"):
        dp = Path(mdir)
        if not dp.is_dir():
            continue
        for f in sorted(dp.iterdir()):
            if count >= _MAX_MAN_SCAN:
                return out
            name = f.name.split(".", 1)[0]
            if not name or name in out:
                continue
            try:
                fd = os.open(str(f), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            except OSError:
                continue
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size > 256 * 1024:
                    continue
                with os.fdopen(fd, "rb", closefd=False) as fh:
                    if f.suffix == ".gz":
                        # Stream-read at most 8 KiB so gzip bombs cannot amplify RAM (RC-10).
                        with gzip.GzipFile(fileobj=fh, mode="rb") as gzf:
                            data = gzf.read(8192)
                    else:
                        data = fh.read(8192)
            except Exception:
                continue
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass
            summary = ""
            try:
                parsed = hs_atlas.parse_manpage_bytes(data, name) if hasattr(hs_atlas, "parse_manpage_bytes") else None
                if isinstance(parsed, dict) and parsed.get("summary"):
                    summary = str(parsed["summary"])
            except Exception:
                summary = ""
            if not summary:
                m = _MAN_NAME_RE.search(data.decode("utf-8", errors="replace"))
                if m and "\\-" in m.group(1):
                    summary = m.group(1).split("\\-", 1)[1].strip()
                elif m and " - " in m.group(1):
                    summary = m.group(1).split(" - ", 1)[1].strip()
            if summary:
                out[name] = sanitize_single_line(summary, escape_pango_xml=False, max_len=150)
                count += 1
    return out


def build_external_pkg_entry(pkg: str, summary: str, distro: str, exe_path: str) -> VocabEntry:
    """Create a sanitized E2 vocabulary entry from external RPM/pacman/Flatpak metadata."""
    clean_pkg = sanitize_single_line(pkg, escape_pango_xml=False, max_len=64)
    clean_sum = sanitize_single_line(summary, escape_pango_xml=False, max_len=160)
    return VocabEntry(
        name=PurePosixPath(exe_path).name or clean_pkg,
        summary=clean_sum or f"Installed software from {distro} package {clean_pkg}.",
        tier="E2",
        source=f"T2c_{distro}",
        package=clean_pkg,
        category="package",
    )


def synthesize_structural_entry(exe_path: str) -> VocabEntry:
    """Tier-3 zero-execution structural capability fallback for unseen binaries (E3/E4)."""
    name = PurePosixPath(exe_path.split(" (deleted)", 1)[0]).name or "unknown"
    raw_path = exe_path.split(" (deleted)", 1)[0]
    if not raw_path or raw_path.startswith("/memfd:") or not os.path.isfile(raw_path):
        return VocabEntry(
            name=name,
            summary="Could not read this program file because it moved, exited, or is in memory only.",
            tier="E4",
            source="T4_unreadable",
            category="unknown",
        )
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(raw_path, flags)
    except OSError:
        return VocabEntry(
            name=name,
            summary="Could not read this program file due to permission limits.",
            tier="E4",
            source="T4_perm",
            category="unknown",
        )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return VocabEntry(
                name=name,
                summary="Could not read this program file because it is not a regular file.",
                tier="E4",
                source="T4_unreadable",
                category="unknown",
            )
        if st.st_size > _MAX_STRUCTURAL_BYTES:
            return VocabEntry(
                name=name,
                summary="Large unindexed program file not listed in local package records.",
                tier="E3",
                source="T3_large_file",
                category="binary",
            )
        chunks: list[bytes] = []
        total = 0
        while total <= _MAX_STRUCTURAL_BYTES:
            part = os.read(fd, min(65536, _MAX_STRUCTURAL_BYTES + 1 - total))
            if not part:
                break
            chunks.append(part)
            total += len(part)
        if total > _MAX_STRUCTURAL_BYTES:
            return VocabEntry(
                name=name,
                summary="Large unindexed program file not listed in local package records.",
                tier="E3",
                source="T3_large_file",
                category="binary",
            )
        data = b"".join(chunks)
    except OSError:
        return VocabEntry(
            name=name,
            summary="Could not read this program file due to permission limits.",
            tier="E4",
            source="T4_perm",
            category="unknown",
        )
    finally:
        os.close(fd)

    if data.startswith(b"#!"):
        shebang = data.split(b"\n", 1)[0].decode("utf-8", errors="replace")[2:].strip()
        interp = PurePosixPath(shebang.split(" ", 1)[0]).name or "script"
        return VocabEntry(
            name=name,
            summary=f"Unindexed text script run by {sanitize_single_line(interp, escape_pango_xml=False, max_len=32)}.",
            tier="E3",
            source="T3_shebang",
            category="script",
        )

    if data.startswith(b"\x7fELF"):
        try:
            info = hs_bin.explain_binary_bytes(data, filename=name)
            pkg_meta = info.get("package_metadata") if isinstance(info, dict) else None
            if isinstance(pkg_meta, dict) and pkg_meta.get("name"):
                pkg = sanitize_single_line(str(pkg_meta["name"]), escape_pango_xml=False, max_len=64)
                return VocabEntry(
                    name=name,
                    summary=f"Compiled Linux program belonging to package {pkg}.",
                    tier="E2",
                    source="T2_fdo_note",
                    package=pkg,
                    category="binary",
                )
            caps = info.get("capabilities") if isinstance(info, dict) else None
            if isinstance(caps, list) and caps:
                top_caps = ", ".join(sanitize_single_line(str(c), escape_pango_xml=False, max_len=24) for c in caps[:3])
                return VocabEntry(
                    name=name,
                    summary=f"Unindexed Linux program with capabilities: {top_caps}.",
                    tier="E3",
                    source="T3_elf_caps",
                    category="binary",
                )
        except Exception:
            pass
        return VocabEntry(
            name=name,
            summary="Unindexed Linux program file not matched in local package records.",
            tier="E3",
            source="T3_elf_generic",
            category="binary",
        )

    return VocabEntry(
        name=name,
        summary="Unindexed program file whose format could not be confirmed locally.",
        tier="E4",
        source="T4_opaque",
        category="unknown",
    )


class ProcessVocabOracle:
    """Thread-safe 5-tier offline process vocabulary oracle with mtime SQLite cache."""

    def __init__(self, cache_path: Path | None = None) -> None:
        self.cache_path = cache_path or DEFAULT_CACHE_PATH
        self._svc_index: dict[str, tuple[str, str]] = {}
        self._man_index: dict[str, str] = {}
        self._pkg_by_path: dict[str, tuple[str, str]] = {}
        self._struct_cache: dict[str, VocabEntry] = {}
        self._atlas: Any = None
        try:
            self._atlas = hs_atlas.get_atlas()
        except Exception:
            self._atlas = None

    def warm_or_build(self, *, force_rebuild: bool = False) -> str:
        """Load cached oracle in <20 ms when fresh; rebuild atomically otherwise."""
        fp = _fingerprint_sources()
        if not force_rebuild and self._load_cache(fp):
            return "warm"
        self._svc_index = _parse_service_and_desktop_index()
        self._man_index = _parse_manpage_index()
        dpkg_paths, _ = _parse_dpkg_index()
        if dpkg_paths:
            self._pkg_by_path = dpkg_paths
        else:
            self._pkg_by_path = _parse_pacman_index()
        self._save_cache(fp)
        return "cold_built"

    def _load_cache(self, expected_fp: str) -> bool:
        if not self.cache_path.is_file() or self.cache_path.is_symlink():
            return False
        conn = _open_cache_nofollow(self.cache_path)
        if conn is None:
            return False
        try:
            row = conn.execute("SELECT value FROM meta WHERE key='fingerprint'").fetchone()
            if not row or row[0] != expected_fp:
                return False
            self._svc_index = {
                k: (p, d) for k, p, d in conn.execute("SELECT key, pkg, desc FROM svc_index")
            }
            self._man_index = {
                k: d for k, d in conn.execute("SELECT key, desc FROM man_index")
            }
            self._pkg_by_path = {
                k: (p, d) for k, p, d in conn.execute("SELECT path, pkg, desc FROM pkg_index")
            }
            return True
        except sqlite3.Error:
            # Self-heal corrupt SQLite caches by unlinking before rebuild (RC-14).
            try:
                if not self.cache_path.is_symlink():
                    self.cache_path.unlink(missing_ok=True)
            except OSError:
                pass
            return False
        finally:
            conn.close()

    def _save_cache(self, fp: str) -> None:
        """Atomically write cache via 0600 temp file + os.replace() (eliminates TOCTOU/journal symlink, RC-14)."""
        if self.cache_path.is_symlink():
            return
        tmp_path: Path | None = None
        dir_fd = -1
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            dir_fd = os.open(
                self.cache_path.parent,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
            )
            dst_st = os.fstat(dir_fd)
            if not stat.S_ISDIR(dst_st.st_mode) or dst_st.st_uid != os.getuid():
                return
            fd, tmp_name = tempfile.mkstemp(prefix=".vocab-", suffix=".sqlite", dir=f"/proc/self/fd/{dir_fd}")
            os.fchmod(fd, 0o600)
            os.close(fd)
            tmp_path = self.cache_path.parent / os.path.basename(tmp_name)
            conn = sqlite3.connect(str(tmp_path), timeout=2.0)
            try:
                conn.execute("PRAGMA journal_mode=MEMORY;")
                with conn:
                    conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
                    conn.execute("CREATE TABLE svc_index (key TEXT PRIMARY KEY, pkg TEXT, desc TEXT)")
                    conn.execute("CREATE TABLE man_index (key TEXT PRIMARY KEY, desc TEXT)")
                    conn.execute("CREATE TABLE pkg_index (path TEXT PRIMARY KEY, pkg TEXT, desc TEXT)")
                    conn.execute("INSERT INTO meta (key, value) VALUES ('fingerprint', ?)", (fp,))
                    conn.executemany(
                        "INSERT OR REPLACE INTO svc_index (key, pkg, desc) VALUES (?, ?, ?)",
                        [(k, v[0], v[1]) for k, v in self._svc_index.items()],
                    )
                    conn.executemany(
                        "INSERT OR REPLACE INTO man_index (key, desc) VALUES (?, ?)",
                        list(self._man_index.items()),
                    )
                    conn.executemany(
                        "INSERT OR REPLACE INTO pkg_index (path, pkg, desc) VALUES (?, ?, ?)",
                        [(k, v[0], v[1]) for k, v in self._pkg_by_path.items()],
                    )
            finally:
                conn.close()
            os.chmod(tmp_path.name, 0o600, dir_fd=dir_fd, follow_symlinks=False)
            os.replace(tmp_path.name, self.cache_path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            tmp_path = None
        except (sqlite3.Error, OSError):
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
        finally:
            if dir_fd >= 0:
                os.close(dir_fd)

    def lookup_package(self, exe_path: str) -> str | None:
        if not exe_path:
            return None
        raw = exe_path.split(" (deleted)", 1)[0]
        rec = self._pkg_by_path.get(raw)
        if rec:
            return rec[0]
        real = os.path.realpath(raw) if raw.startswith("/") else ""
        if real and real in self._pkg_by_path:
            return self._pkg_by_path[real][0]
        return None

    def lookup(
        self,
        *,
        exe_path: str,
        comm: str,
        argv: list[str] | tuple[str, ...] = (),
        kthread_flag: int = 0,
    ) -> VocabEntry:
        """Resolve process explanation via stratified T0 -> T1 -> T2 -> T3 -> T4 cascade."""
        if kthread_flag == 1:
            kt = explain_kthread(comm)
            if kt:
                return kt
            return VocabEntry(comm, "Linux kernel background helper thread.", "E0", "O4_kthread_generic", category="kernel")

        # T0 subprocess role grammar
        sub = explain_subprocess_role(comm, argv)
        if sub:
            pkg = self.lookup_package(exe_path) or ""
            return VocabEntry(sub.name, sub.summary, sub.tier, sub.source, package=pkg, category=sub.category)

        raw_exe = exe_path.split(" (deleted)", 1)[0] if exe_path else ""
        name = PurePosixPath(raw_exe).name if raw_exe else (comm or "unknown")
        pkg_hit = self._pkg_by_path.get(raw_exe) or (
            self._pkg_by_path.get(os.path.realpath(raw_exe)) if raw_exe.startswith("/") else None
        )
        pkg_name = pkg_hit[0] if pkg_hit else ""

        # T1 curated process dictionary
        cur = HP_CURATED_VOCAB.get(name) or HP_CURATED_VOCAB.get(comm)
        if cur:
            return VocabEntry(name, cur, "E0", "T1_hp_curated", package=pkg_name, category="curated")

        # T1 hs_atlas.bin C11 mmap
        if self._atlas is not None:
            try:
                spec = self._atlas.lookup_cmd(name)
                if spec is not None and getattr(spec, "summary", ""):
                    return VocabEntry(
                        name,
                        sanitize_single_line(spec.summary, escape_pango_xml=False, max_len=160),
                        "E0" if pkg_name else "E1",
                        "T1_hs_atlas",
                        package=pkg_name,
                        category="atlas",
                    )
            except Exception:
                pass

        # T2a systemd / D-Bus / XDG .desktop — never treat basename-only service match as package ownership
        svc = self._svc_index.get(raw_exe) or self._svc_index.get(name)
        if svc:
            return VocabEntry(name, svc[1], "E1", "T2a_svc_desktop", package=pkg_name, category="service")

        # T2b local man1/man8 NAME summary
        man = self._man_index.get(name)
        if man:
            return VocabEntry(name, man, "E1", "T2b_manpage", package=pkg_name, category="manpage")

        # T2c distro package description
        if pkg_hit:
            return VocabEntry(
                name,
                pkg_hit[1] or f"Part of installed package {pkg_hit[0]}.",
                "E2",
                "T2c_pkg",
                package=pkg_hit[0],
                category="package",
            )

        # T3 zero-execution structural synthesis (cached per path in memory)
        cached = self._struct_cache.get(raw_exe)
        if cached is not None:
            return cached
        ent = synthesize_structural_entry(exe_path)
        if len(self._struct_cache) < 512:
            self._struct_cache[raw_exe] = ent
        return ent
