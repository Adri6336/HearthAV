"""HearthImmune post-repair verification and offline recovery findings."""
from __future__ import annotations

import hashlib
import os
import stat
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Sequence

try:
    from .hearth_immune_inventory import HOST_MOUNTINFO, InventoryIncomplete, mount_records
    from .hi_bindings import (
        HICore,
        HIError,
        TrustLevel,
        VerificationReport,
        VerifyFinding,
        VerifyVerdict,
        get_core,
    )
    from .hearth_immune_reflex import _read_proc_stat_fields
except ImportError:
    from hearth_immune_inventory import HOST_MOUNTINFO, InventoryIncomplete, mount_records
    from hi_bindings import (
        HICore,
        HIError,
        TrustLevel,
        VerificationReport,
        VerifyFinding,
        VerifyVerdict,
        get_core,
    )
    from hearth_immune_reflex import _read_proc_stat_fields

if TYPE_CHECKING:
    try:
        from .hearth_immune_persist import PersistenceHealer
    except ImportError:
        from hearth_immune_persist import PersistenceHealer

_DEFAULT_BPF_ALLOWLIST: frozenset[str] = frozenset({
    "systemd", "hearthd", "hearth_lsm", "hearth_probe", "cgroup_skb", "sd_devices",
    "cilium", "docker", "podman", "tailscale", "wireguard", "bpffs", "tc", "xdp",
})

_CLEAN_PKG_STATUSES: frozenset[str] = frozenset(
    {"ok", "clean", "verified", "unchanged", ""}
)

_CRITICAL_CORE_BINARY_PATTERNS: tuple[str, ...] = (
    "/usr/bin/sudo",
    "/bin/login",
    "/usr/bin/login",
    "/usr/sbin/sshd",
    "/usr/bin/pkexec",
    "/usr/lib/polkit-1/polkitd",
    "/usr/libexec/polkit-1/polkitd",
    "/usr/lib/sudo/sudoers.so",
    "/usr/libexec/sudo/sudoers.so",
    "/lib/x86_64-linux-gnu/ld-linux",
    "/usr/lib/x86_64-linux-gnu/ld-linux",
    "/lib/aarch64-linux-gnu/ld-linux",
    "/usr/lib/aarch64-linux-gnu/ld-linux",
    "/lib64/ld-linux",
    "/usr/lib64/ld-linux",
    "/lib/ld-linux-aarch64",
    "/usr/lib/ld-linux-aarch64",
    "/lib/ld-musl-",
    "/usr/lib/ld-musl-",
    "/lib/x86_64-linux-gnu/libc.so",
    "/usr/lib/x86_64-linux-gnu/libc.so",
    "/lib/aarch64-linux-gnu/libc.so",
    "/usr/lib/aarch64-linux-gnu/libc.so",
    "/lib64/libc.so",
    "/usr/lib64/libc.so",
    "/lib/libc.so",
    "/usr/lib/libc.so",
    "/lib/libc.musl-",
    "/usr/lib/libc.musl-",
)

_CANONICAL_PERSIST_MOUNT_SUFFIXES: tuple[str, ...] = (
    "/.config/autostart",
    "/etc/xdg/autostart",
    "/.local/share/applications",
    "/.local/share/flatpak/overrides",
    "/.local/share/gnome-shell/extensions",
    "/.config/dconf",
    "/.config/systemd/user",
    "/.config/systemd/user-generators",
    "/.local/share/systemd/user",
    "/.local/share/systemd/user-generators",
    "/.config/containers/systemd",
    "/.config/environment.d",
    "/.config/fish/conf.d",
    "/.config/fish/functions",
    "/.config/git/config",
    "/.cargo/config.toml",
    "/.cargo/config",
    "/.config/pip/pip.conf",
    "/.pip/pip.conf",
    "/.config/uv/uv.toml",
    "/.local/bin",
    "/.local/share/dbus-1/services",
    "/.ssh",
    "/.ssh/config.d",
    "/.mozilla/native-messaging-hosts",
    "/.librewolf/native-messaging-hosts",
    "/.config/google-chrome/NativeMessagingHosts",
    "/.config/chromium/NativeMessagingHosts",
    "/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
    "/.config/vivaldi/NativeMessagingHosts",
    "/.config/microsoft-edge/NativeMessagingHosts",
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/var/spool/cron",
    "/var/spool/cron/crontabs",
    "/var/spool/cron/atjobs",
    "/var/spool/at",
    "/var/spool/atjobs",
    "/etc/systemd/system",
    "/etc/systemd/system-generators",
    "/etc/ld.so.preload",
    "/etc/ld.so.conf.d",
    "/etc/profile.d",
    "/etc/pam.d",
    "/etc/udev/rules.d",
    "/etc/apt/apt.conf.d",
    "/etc/dnf/plugins",
    "/etc/pacman.d/hooks",
    "/etc/polkit-1/rules.d",
)


def _is_critical_core_binary(bin_path: str) -> bool:
    for pat in _CRITICAL_CORE_BINARY_PATTERNS:
        if bin_path == pat or bin_path.startswith(pat):
            return True
    return False


class PostHealVerifier:
    """Run six checks and surface incomplete evidence for manual review."""

    def __init__(
        self,
        proc_root: Path = Path("/proc"),
        cgroup_root: Path = Path("/sys/fs/cgroup"),
        boot_root: Path = Path("/boot"),
        bpf_root: Path = Path("/sys/fs/bpf"),
        mountinfo_path: Path = Path("/proc/self/mountinfo"),
        persist_healer: PersistenceHealer | None = None,
        trusted_manifest: dict[str, str] | None = None,
        bpf_allowlist: set[str] | None = None,
        lkm_allowlist: set[str] | None = None,
        core: HICore | None = None,
    ) -> None:
        self._core = core or get_core()
        self.proc_root = Path(proc_root)
        self.cgroup_root = Path(cgroup_root)
        self.boot_root = Path(boot_root)
        self.bpf_root = Path(bpf_root)
        self.mountinfo_path = Path(mountinfo_path)
        self.persist_healer = persist_healer
        self.trusted_manifest: dict[str, str] = dict(trusted_manifest or {})
        self.bpf_allowlist: set[str] = (
            set(bpf_allowlist) if bpf_allowlist is not None else set(_DEFAULT_BPF_ALLOWLIST)
        )
        self.lkm_allowlist: set[str] | None = (
            set(lkm_allowlist) if lkm_allowlist is not None else None
        )

        self._boot_hashes: dict[str, str] = {}
        self._baseline_bpf_pinned: set[str] = set()
        self._baseline_lkms: set[str] = set()
        self._baseline_host_mounts: set[str] = set()
        self._attestation_captured = False

    def _hash_file_safe(self, path: Path) -> str | None:
        try:
            sha, _fid = self._core.sha256_path(path)
            return sha
        except HIError:
            # Fail closed on symlinks, TOCTOU, or unreadable targets — never follow symlinks
            return None

    def _scan_boot_hashes(self) -> dict[str, str]:
        hashes: dict[str, str] = {}
        if not self.boot_root.is_dir() or self.boot_root.is_symlink():
            return hashes
        for dirpath, dirnames, filenames in os.walk(self.boot_root, followlinks=False):
            dirnames[:] = [d for d in dirnames if not Path(dirpath, d).is_symlink()]
            for fn in filenames:
                fp = Path(dirpath) / fn
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    h = self._hash_file_safe(fp)
                    if h is not None:
                        hashes[str(fp.resolve())] = h
        return hashes

    def _scan_bpf_pinned(self) -> set[str]:
        pinned: set[str] = set()
        if not self.bpf_root.is_dir() or self.bpf_root.is_symlink():
            return pinned
        try:
            for dirpath, dirnames, filenames in os.walk(self.bpf_root, followlinks=False):
                dirnames[:] = [d for d in dirnames if not Path(dirpath, d).is_symlink()]
                for fn in filenames:
                    pinned.add(str(Path(dirpath) / fn))
        except OSError:
            pass
        return pinned

    def _read_proc_modules(self) -> set[str] | None:
        mp = self.proc_root / "modules"
        if not mp.is_file():
            return None
        mods: set[str] = set()
        try:
            for line in mp.read_text(encoding="ascii", errors="ignore").splitlines():
                parts = line.split()
                if parts:
                    mods.add(parts[0])
            return mods
        except OSError:
            return None

    def _scan_direct_bind_mounts(self) -> list[str]:
        """Check a distinct mount table without altering the healer's live state."""
        if self.persist_healer is not None:
            return self.persist_healer._scan_bind_mounts(mountinfo_path=self.mountinfo_path)

        custom = self.mountinfo_path != HOST_MOUNTINFO
        if not custom and self.proc_root != Path("/proc"):
            return []

        flagged: dict[str, None] = {}
        for point, fs, root, source in mount_records(self.mountinfo_path):
            if point == "/" or (not custom and point in self._baseline_host_mounts):
                continue
            matched = any(
                point.endswith(sfx) or (sfx + "/") in point for sfx in _CANONICAL_PERSIST_MOUNT_SUFFIXES
            )
            if not matched and custom and point.endswith("/.config"):
                matched = (
                    fs in ("tmpfs", "ramfs", "overlay")
                    or root.startswith(("/tmp", "/dev/shm", "/var/tmp"))
                    or source.startswith(("/tmp", "/dev/shm", "/var/tmp"))
                )
            if matched:
                flagged[point] = None
        return list(flagged)

    def _check_persistence(
        self,
        findings: list[VerifyFinding],
        residuals: list[str],
        *,
        tainted_paths: Sequence[Path] | None = None,
    ) -> None:
        """Keep incomplete evidence distinct from positive findings and clean scans."""
        healer = self.persist_healer
        scoped = {os.path.realpath(str(p)) for p in tainted_paths} if tainted_paths is not None else None
        tainted_hits: list[tuple[str, dict[str, Any]]] = []
        other_hits: list[tuple[str, dict[str, Any]]] = []
        seen: set[str] = set()
        direct = healer is None or self.mountinfo_path != healer.mountinfo_path
        if healer is not None:
            for diff in healer.scan_diffs(full_verify=True):
                path, kind = diff["path"], diff["kind"]
                norm_path = os.path.realpath(path)
                if kind == "inventory_incomplete":
                    findings.append(self._incomplete_finding(diff["error"]))
                    direct = direct or not diff["error"].startswith("MOUNTINFO_")
                elif kind in ("baseline_not_loaded", "baseline_poisoned"):
                    findings.append(VerifyFinding(
                        code=kind.upper(),
                        severity=TrustLevel.L3 if kind == "baseline_poisoned" else TrustLevel.L2,
                        detail=f"Persistence baseline unavailable ({kind}).",
                        artifact=path,
                    ))
                elif kind == "bind_mount_cloak":
                    seen.add(norm_path)
                elif scoped is not None and norm_path in scoped:
                    tainted_hits.append((norm_path, diff))
                else:
                    other_hits.append((norm_path, diff))
        for norm_path, diff in tainted_hits:
            path, kind = diff["path"], diff["kind"]
            residuals.append(norm_path)
            findings.append(VerifyFinding(
                code="PERSISTENCE_RESIDUAL",
                severity=TrustLevel.L2 if healer.is_system_path(path) else TrustLevel.L1,
                detail=f"Persistence residual ({kind}) in {diff['vector']}: {path}",
                artifact=norm_path,
            ))
        for norm_path, diff in other_hits:
            path, kind = diff["path"], diff["kind"]
            if scoped is None:
                residuals.append(norm_path)
                findings.append(VerifyFinding(
                    code="PERSISTENCE_RESIDUAL",
                    severity=TrustLevel.L2 if healer.is_system_path(path) else TrustLevel.L1,
                    detail=f"Persistence residual ({kind}) in {diff['vector']}: {path}",
                    artifact=norm_path,
                ))
            else:
                # Surface unrelated inventory drift as a calm advisory without forcing M5.
                findings.append(VerifyFinding(
                    code="UNATTRIBUTED_PERSISTENCE_DRIFT",
                    severity=TrustLevel.L0,
                    detail=f"Unattributed persistence drift ({kind}) in {diff['vector']}: {path}",
                    artifact=norm_path,
                ))
        if direct:
            try:
                seen.update(self._scan_direct_bind_mounts())
            except InventoryIncomplete as exc:
                finding = self._incomplete_finding(exc.code)
                if finding not in findings:
                    findings.append(finding)
        for path in sorted(seen):
            residuals.append(path)
            findings.append(VerifyFinding(
                code="BIND_MOUNT_CLOAK",
                severity=TrustLevel.L3,
                detail=f"Unexpected mount over a persistence location: {path}",
                artifact=path,
            ))

    @staticmethod
    def _incomplete_finding(reason: str) -> VerifyFinding:
        return VerifyFinding(
            code="PERSISTENCE_INCOMPLETE",
            severity=TrustLevel.L2,
            detail=f"Could not verify the complete persistence inventory ({reason}).",
        )

    def capture_clean_attestation(self) -> dict[str, Any]:
        """Records reference /boot hashes, loaded LKM set, BPF set, and package hashes."""
        self._boot_hashes = self._scan_boot_hashes()
        self._baseline_bpf_pinned = self._scan_bpf_pinned()
        proc_mods = self._read_proc_modules()
        if proc_mods is not None:
            self._baseline_lkms = set(proc_mods)
            if self.lkm_allowlist is None:
                self.lkm_allowlist = set(proc_mods)
        if self.mountinfo_path == HOST_MOUNTINFO:
            self._baseline_host_mounts = {point for point, *_ in mount_records(self.mountinfo_path)}
        self._attestation_captured = True
        return {
            "boot_hashes": dict(self._boot_hashes),
            "bpf_pinned": sorted(self._baseline_bpf_pinned),
            "lkms": sorted(self._baseline_lkms),
            "trusted_manifest_count": len(self.trusted_manifest),
        }

    def _is_verified_upgrade_exe(self, exe_link: Path, exe_tgt: str) -> bool:
        exe_clean = exe_tgt.removesuffix(" (deleted)")
        prefixes = ("/usr/", "/lib/", "/lib64/", "/opt/")
        if not exe_clean.startswith(prefixes) or ".." in exe_clean or "//" in exe_clean or "\x00" in exe_clean or os.path.normpath(exe_clean) != exe_clean:
            return False
        try:
            cur_st, fd_st = os.lstat(exe_clean), os.stat(exe_link)
        except OSError:
            return False
        return (
            stat.S_ISREG(cur_st.st_mode) and cur_st.st_uid == 0 and (cur_st.st_mode & 0o022) == 0
            and stat.S_ISREG(fd_st.st_mode) and fd_st.st_uid == 0 and (fd_st.st_mode & 0o022) == 0
            and fd_st.st_dev == cur_st.st_dev and fd_st.st_ino != cur_st.st_ino
            and os.path.realpath(exe_clean).startswith(prefixes)
        )

    def _is_allowlisted_bpf_path(self, bp: str) -> bool:
        if not bp or "\x00" in bp or ".." in Path(bp).parts or os.path.normpath(bp) != bp:
            return False
        root = os.path.normpath(str(self.bpf_root))
        if not bp.startswith(root + "/"):
            return False
        for entry in self.bpf_allowlist:
            if "/" in entry:
                norm_e = os.path.normpath(entry)
                if bp == norm_e or bp.startswith(norm_e + "/"):
                    return True
        rel_head = os.path.relpath(bp, root).split("/", 1)[0]
        return rel_head in self.bpf_allowlist

    def _check_bpf_snapshots(
        self, findings: list[VerifyFinding], bpf_progs_snapshot: Sequence[dict[str, Any]] | None
    ) -> None:
        if bpf_progs_snapshot is not None:
            for prog in bpf_progs_snapshot:
                pname = str(prog.get("name", ""))
                powner = str(prog.get("owner", ""))
                pinned = str(prog.get("pinned_path", ""))
                pinned_ok = (not pinned) or self._is_allowlisted_bpf_path(pinned)
                if not pinned_ok or (pname not in self.bpf_allowlist and powner not in self.bpf_allowlist):
                    findings.append(
                        VerifyFinding(
                            code="UNAUTHORIZED_BPF",
                            severity=TrustLevel.L3,
                            detail=f"Unallowlisted eBPF program detected: name={pname!r} type={prog.get('type', 'unknown')}",
                            artifact=pinned or pname,
                        )
                    )
        for bp in sorted(self._scan_bpf_pinned()):
            if bp in self._baseline_bpf_pinned or self._is_allowlisted_bpf_path(bp):
                continue
            findings.append(
                VerifyFinding(
                    code="UNAUTHORIZED_BPF",
                    severity=TrustLevel.L3,
                    detail=f"Unallowlisted pinned BPF object detected: {bp}",
                    artifact=bp,
                )
            )

    def _check_live_fds(
        self, findings: list[VerifyFinding], survivor_pids: Sequence[int], visible_pids: set[int],
    ) -> None:
        sweep_pids = set(survivor_pids)
        if self.proc_root != Path("/proc"):
            # In sandboxed proc_root, sweep all visible synthetic PIDs
            sweep_pids.update(visible_pids)

        for pid in sorted(sweep_pids):
            pdir = self.proc_root / str(pid)
            exe_link = pdir / "exe"
            try:
                exe_tgt = os.readlink(exe_link)
                is_memfd = exe_tgt.startswith("/memfd:") or exe_tgt.startswith("memfd:")
                is_deleted = exe_tgt.endswith(" (deleted)") and not is_memfd
                if is_memfd or (is_deleted and not self._is_verified_upgrade_exe(exe_link, exe_tgt)):
                    findings.append(
                        VerifyFinding(
                            code="FILELESS_RESIDUAL",
                            severity=TrustLevel.L1,
                            detail=f"Live fileless executable on PID {pid}: {exe_tgt}",
                            artifact=exe_tgt,
                        )
                    )
            except OSError:
                pass

            fd_dir = pdir / "fd"
            try:
                for ent in os.scandir(fd_dir):
                    try:
                        ltgt = os.readlink(ent.path)
                    except OSError:
                        continue
                    if "anon_inode:[io_uring]" in ltgt:
                        findings.append(
                            VerifyFinding(
                                code="IO_URING_RESIDUAL",
                                severity=TrustLevel.L1,
                                detail=f"Live io_uring descriptor on PID {pid} fd {ent.name}",
                                artifact=f"{pid}:{ent.name}",
                            )
                        )
            except OSError:
                pass

    def _check_packages(
        self, findings: list[VerifyFinding], pkg_integrity_results: dict[str, str] | None,
        verifier_db_ok: bool,
    ) -> None:
        if not verifier_db_ok:
            findings.append(
                VerifyFinding(
                    code="VERIFIER_DB_TAMPER",
                    severity=TrustLevel.L3,
                    detail="Package verifier database failed cryptographic integrity attestation",
                    artifact="verifier_db",
                )
            )

        if pkg_integrity_results:
            for bin_path, status_or_hash in sorted(pkg_integrity_results.items()):
                norm_val = str(status_or_hash).strip().lower()
                exp_hash = self.trusted_manifest.get(bin_path)
                if exp_hash is not None:
                    is_clean = (norm_val == exp_hash.lower()) or (
                        norm_val in _CLEAN_PKG_STATUSES
                    )
                else:
                    is_clean = norm_val in _CLEAN_PKG_STATUSES
                if not is_clean:
                    sev = (
                        TrustLevel.L3
                        if (not verifier_db_ok or _is_critical_core_binary(bin_path))
                        else TrustLevel.L2
                    )
                    findings.append(
                        VerifyFinding(
                            code="PKG_BINARY_TAMPER",
                            severity=sev,
                            detail=f"System package binary integrity failure: {bin_path} ({status_or_hash})",
                            artifact=bin_path,
                        )
                    )

        # Also directly verify files listed in trusted_manifest on disk
        for mpath, expected_sha in sorted(self.trusted_manifest.items()):
            mp = Path(mpath)
            sev = TrustLevel.L3 if _is_critical_core_binary(mpath) else TrustLevel.L2
            if not mp.exists():
                findings.append(
                    VerifyFinding(
                        code="PKG_BINARY_TAMPER",
                        severity=sev,
                        detail=f"Trusted manifest file missing: {mpath}",
                        artifact=mpath,
                    )
                )
                continue
            got_sha = self._hash_file_safe(mp)
            if got_sha is None or got_sha.lower() != expected_sha.lower():
                findings.append(
                    VerifyFinding(
                        code="PKG_BINARY_TAMPER",
                        severity=sev,
                        detail=f"Trusted manifest digest mismatch: {mpath}",
                        artifact=mpath,
                    )
                )

    def _read_cgroup_procs_safe(self, cgroup_path: Path) -> list[int] | None:
        procs_f = cgroup_path / "cgroup.procs"
        try:
            fd = self._core.open_nosymlink(procs_f, os.O_RDONLY | os.O_NONBLOCK)
        except (HIError, OSError):
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None
            chunks: list[bytes] = []
            total = 0
            while total < 256 * 1024:
                chunk = os.read(fd, min(65536, 256 * 1024 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            text = b"".join(chunks).decode("ascii", errors="ignore")
        except OSError:
            return None
        finally:
            os.close(fd)
        return [int(ln.strip()) for ln in text.splitlines() if ln.strip().isdigit()]

    @staticmethod
    def _has_blocking_findings(findings: Sequence[VerifyFinding]) -> bool:
        return any(f.code != "UNATTRIBUTED_PERSISTENCE_DRIFT" for f in findings)

    def verify(
        self,
        incident_id: str,
        expected_dead_pids: Sequence[int] = (),
        cgroup_path: Path | None = None,
        observed_scheduler_pids: set[int] | None = None,
        bpf_progs_snapshot: Sequence[dict[str, Any]] | None = None,
        lkm_proc_modules: set[str] | None = None,
        lkm_sys_modules: set[str] | None = None,
        pkg_integrity_results: dict[str, str] | None = None,
        verifier_db_ok: bool = True,
        tainted_paths: Sequence[Path] | None = None,
        expected_dead_starts: dict[int, int] | None = None,
    ) -> VerificationReport:
        """Report observed residuals and any required offline recovery."""
        t0 = time.perf_counter()
        findings: list[VerifyFinding] = []
        survivor_pids: list[int] = []
        persistence_residuals: list[str] = []
        cgroup_empty = True

        # ------------------------------------------------------------------
        # Check 1: Cgroup & Process-Tree Emptiness
        # ------------------------------------------------------------------
        if cgroup_path is not None:
            cg = Path(cgroup_path)
            if cg.is_dir():
                try:
                    if not self._core.cgroup_is_empty(cg):
                        cgroup_empty = False
                        findings.append(
                            VerifyFinding(
                                code="CGROUP_NOT_EMPTY",
                                severity=TrustLevel.L1,
                                detail=f"Target cgroup {cg} still reports populated != 0",
                                artifact=str(cg),
                            )
                        )
                except HIError:
                    # Fallback: inspect cgroup.procs safely if cgroup.events absent
                    rem = self._read_cgroup_procs_safe(cg)
                    if rem:
                        cgroup_empty = False
                        findings.append(
                            VerifyFinding(
                                code="CGROUP_NOT_EMPTY",
                                severity=TrustLevel.L1,
                                detail=f"Target cgroup {cg} still lists PIDs: {rem}",
                                artifact=str(cg),
                            )
                        )

        visible_pids: set[int] = set()
        try:
            for ent in os.scandir(self.proc_root):
                if ent.name.isdigit():
                    visible_pids.add(int(ent.name))
        except OSError:
            pass

        for raw_pid in expected_dead_pids:
            pid = int(raw_pid)
            if pid <= 0:
                continue
            info = _read_proc_stat_fields(self.proc_root, pid)
            if info is not None and info[0] not in ("Z", "X", "x"):
                if expected_dead_starts is not None and pid in expected_dead_starts:
                    if info[3] != expected_dead_starts[pid]:
                        continue
                if pid not in survivor_pids:
                    survivor_pids.append(pid)
                findings.append(
                    VerifyFinding(
                        code="SURVIVOR_PID",
                        severity=TrustLevel.L1,
                        detail=f"Expected dead PID {pid} is still alive (state={info[0]})",
                        artifact=str(self.proc_root / str(pid)),
                    )
                )
                # Hidden PID check: direct stat succeeded while readdir hid it!
                if pid not in visible_pids:
                    findings.append(
                        VerifyFinding(
                            code="HIDDEN_PID_CROSSVIEW",
                            severity=TrustLevel.L3,
                            detail=f"PID {pid} exists via direct stat but hidden from {self.proc_root} readdir",
                            artifact=str(self.proc_root / str(pid)),
                        )
                    )

        # ------------------------------------------------------------------
        # Check 2: Process Cross-View Check (L3 Rootkit Detector)
        # ------------------------------------------------------------------
        if observed_scheduler_pids is not None:
            hidden = sorted(int(p) for p in observed_scheduler_pids if int(p) not in visible_pids)
            for hp in hidden:
                findings.append(
                    VerifyFinding(
                        code="HIDDEN_PID_CROSSVIEW",
                        severity=TrustLevel.L3,
                        detail=f"Scheduler-observed PID {hp} missing from {self.proc_root} directory listing",
                        artifact=str(hp),
                    )
                )

        if cgroup_path is not None:
            rem_pids = self._read_cgroup_procs_safe(Path(cgroup_path))
            if rem_pids:
                for cpid in rem_pids:
                    if cpid not in visible_pids:
                        findings.append(
                            VerifyFinding(
                                code="HIDDEN_PID_CROSSVIEW",
                                severity=TrustLevel.L3,
                                detail=f"cgroup.procs PID {cpid} missing from {self.proc_root} listing",
                                artifact=str(cpid),
                            )
                        )

        self._check_live_fds(findings, survivor_pids, visible_pids)
        self._check_persistence(findings, persistence_residuals, tainted_paths=tainted_paths)

        # ------------------------------------------------------------------
        # Check 5: Kernel / eBPF / LKM / Boot L3 & L4 Trust-Boundary Audit
        # ------------------------------------------------------------------
        self._check_bpf_snapshots(findings, bpf_progs_snapshot)

        # 5c. LKM cross-view (/proc/modules vs /sys/module) & allowlist audit
        if lkm_proc_modules is not None and lkm_sys_modules is not None:
            mismatch = (set(lkm_proc_modules) ^ set(lkm_sys_modules))
            for m in sorted(mismatch):
                findings.append(
                    VerifyFinding(
                        code="UNAUTHORIZED_LKM",
                        severity=TrustLevel.L3,
                        detail=f"LKM cross-view mismatch between /proc/modules and /sys/module: {m}",
                        artifact=m,
                    )
                )

        all_lkms: set[str] = set()
        if lkm_proc_modules is not None:
            all_lkms.update(lkm_proc_modules)
        if lkm_sys_modules is not None:
            all_lkms.update(lkm_sys_modules)
        if not all_lkms and self._attestation_captured:
            pm = self._read_proc_modules()
            if pm is not None:
                all_lkms.update(pm)

        if all_lkms and self.lkm_allowlist is not None:
            for m in sorted(all_lkms - self.lkm_allowlist):
                findings.append(
                    VerifyFinding(
                        code="UNAUTHORIZED_LKM",
                        severity=TrustLevel.L3,
                        detail=f"Unauthorized kernel module loaded: {m}",
                        artifact=m,
                    )
                )

        # 5d. /boot & /boot/efi integrity audit
        if self._boot_hashes:
            cur_boot = self._scan_boot_hashes()
            efi_prefix = str((self.boot_root / "efi").resolve())
            all_boot_paths = set(self._boot_hashes.keys()) | set(cur_boot.keys())
            for bp in sorted(all_boot_paths):
                exp_h = self._boot_hashes.get(bp)
                got_h = cur_boot.get(bp)
                if exp_h != got_h:
                    is_efi = bp == efi_prefix or bp.startswith(efi_prefix + "/")
                    findings.append(
                        VerifyFinding(
                            code="BOOT_EFI_TAMPER" if is_efi else "BOOT_TAMPER",
                            severity=TrustLevel.L4 if is_efi else TrustLevel.L3,
                            detail=f"Boot artifact integrity mismatch: {bp} (expected={exp_h}, got={got_h})",
                            artifact=bp,
                        )
                    )

        self._check_packages(findings, pkg_integrity_results, verifier_db_ok)

        effective_trust = TrustLevel.L0
        for f in findings:
            if f.severity > effective_trust:
                effective_trust = f.severity

        if effective_trust >= TrustLevel.L3:
            verdict = VerifyVerdict.ESCALATE_M5
        elif (
            not cgroup_empty
            or len(survivor_pids) > 0
            or len(persistence_residuals) > 0
            or self._has_blocking_findings(findings)
        ):
            verdict = VerifyVerdict.RESIDUAL_DETECTED
        else:
            verdict = VerifyVerdict.VERIFIED_CLEAN

        return VerificationReport(
            incident_id=incident_id,
            verdict=verdict,
            effective_trust_level=effective_trust,
            cgroup_empty=cgroup_empty,
            survivor_pids=tuple(survivor_pids),
            persistence_residuals=tuple(persistence_residuals),
            findings=tuple(findings),
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )
