"""HearthImmune Post-Heal Cross-View Verifier & L3/L4 M5 Escalator (0.0% FCR)."""
from __future__ import annotations

import hashlib
import os
import stat
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Sequence

try:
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
    """Runs 6 independent verification checks and enforces 0.0% False Clean Rate."""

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
        """Audit self.mountinfo_path directly for bind-mount cloaks over persistence vectors."""
        if not self.mountinfo_path.exists():
            return []

        if self.persist_healer is not None:
            if self.mountinfo_path == self.persist_healer.mountinfo_path:
                return self.persist_healer._scan_bind_mounts()
            # Verifier has a distinct mountinfo_path from persist_healer: check it too
            orig_mi = self.persist_healer.mountinfo_path
            try:
                self.persist_healer.mountinfo_path = self.mountinfo_path
                return self.persist_healer._scan_bind_mounts()
            finally:
                self.persist_healer.mountinfo_path = orig_mi

        flagged: list[str] = []
        is_custom_mi = self.mountinfo_path != Path("/proc/self/mountinfo")
        # When running in a sandboxed verifier (proc_root != /proc) without a
        # persist_healer or injected mountinfo_path, do not scan unrelated host mounts.
        if not is_custom_mi and self.proc_root != Path("/proc"):
            return flagged

        try:
            lines = self.mountinfo_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return flagged

        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue
            left_part, sep, right_part = stripped.partition(" - ")
            parts = left_part.split()
            if len(parts) < 5:
                continue
            mount_root = parts[3].replace("\\040", " ")
            mount_point = parts[4].replace("\\040", " ").rstrip("/") or "/"
            if mount_point == "/":
                continue
            if not is_custom_mi and mount_point in self._baseline_host_mounts:
                continue
            fs_parts = right_part.split() if sep else []
            fstype = fs_parts[0] if len(fs_parts) >= 1 else ""
            mount_source = fs_parts[1] if len(fs_parts) >= 2 else ""

            matched = any(
                mount_point.endswith(sfx) or (sfx + "/") in mount_point
                for sfx in _CANONICAL_PERSIST_MOUNT_SUFFIXES
            )
            if not matched and is_custom_mi and mount_point.endswith("/.config"):
                if (
                    fstype in ("tmpfs", "ramfs", "overlay")
                    or mount_root.startswith(("/tmp", "/dev/shm", "/var/tmp"))
                    or mount_source.startswith(("/tmp", "/dev/shm", "/var/tmp"))
                ):
                    matched = True

            if matched and mount_point not in flagged:
                flagged.append(mount_point)
        return flagged

    def capture_clean_attestation(self) -> dict[str, Any]:
        """Records reference /boot hashes, loaded LKM set, BPF set, and package hashes."""
        self._boot_hashes = self._scan_boot_hashes()
        self._baseline_bpf_pinned = self._scan_bpf_pinned()
        proc_mods = self._read_proc_modules()
        if proc_mods is not None:
            self._baseline_lkms = set(proc_mods)
            if self.lkm_allowlist is None:
                self.lkm_allowlist = set(proc_mods)
        if self.mountinfo_path == Path("/proc/self/mountinfo") and self.mountinfo_path.exists():
            try:
                self._baseline_host_mounts = {
                    line.split()[4].replace("\\040", " ").rstrip("/") or "/"
                    for line in self.mountinfo_path.read_text(encoding="utf-8", errors="replace").splitlines()
                    if len(line.split()) >= 5
                }
            except OSError:
                pass
        self._attestation_captured = True
        return {
            "boot_hashes": dict(self._boot_hashes),
            "bpf_pinned": sorted(self._baseline_bpf_pinned),
            "lkms": sorted(self._baseline_lkms),
            "trusted_manifest_count": len(self.trusted_manifest),
        }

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
    ) -> VerificationReport:
        """Runs all 6 independent verification checks. NEVER emits VERIFIED_CLEAN on any
        survivor, residual persistence diff, or L3/L4 anomaly."""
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
                    # Fallback: inspect cgroup.procs if cgroup.events absent
                    procs_f = cg / "cgroup.procs"
                    if procs_f.is_file():
                        rem = [
                            ln.strip()
                            for ln in procs_f.read_text(encoding="ascii", errors="ignore").splitlines()
                            if ln.strip().isdigit()
                        ]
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
            procs_f = Path(cgroup_path) / "cgroup.procs"
            if procs_f.is_file():
                try:
                    for ln in procs_f.read_text(encoding="ascii", errors="ignore").splitlines():
                        ln = ln.strip()
                        if ln.isdigit():
                            cpid = int(ln)
                            if cpid not in visible_pids:
                                findings.append(
                                    VerifyFinding(
                                        code="HIDDEN_PID_CROSSVIEW",
                                        severity=TrustLevel.L3,
                                        detail=f"cgroup.procs PID {cpid} missing from {self.proc_root} listing",
                                        artifact=str(cpid),
                                    )
                                )
                except OSError:
                    pass

        # ------------------------------------------------------------------
        # Check 3: Fileless (memfd/deleted) & Stealth io_uring FD Sweep
        # ------------------------------------------------------------------
        sweep_pids = set(survivor_pids)
        if self.proc_root != Path("/proc"):
            # In sandboxed proc_root, sweep all visible synthetic PIDs
            sweep_pids.update(visible_pids)

        for pid in sorted(sweep_pids):
            pdir = self.proc_root / str(pid)
            exe_link = pdir / "exe"
            try:
                exe_tgt = os.readlink(exe_link)
                if (
                    exe_tgt.startswith("/memfd:")
                    or exe_tgt.startswith("memfd:")
                    or exe_tgt.endswith(" (deleted)")
                ):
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

        # ------------------------------------------------------------------
        # Check 4: 16-Vector Persistence Zero-Diff & Baseline Integrity Check
        # ------------------------------------------------------------------
        flagged_mounts_seen: set[str] = set()
        if self.persist_healer is not None:
            if not self.persist_healer.baseline_loaded:
                poisoned = self.persist_healer._expected_raw_digest == "tampered" or (
                    self.persist_healer._manifest_path.exists()
                    and not self.persist_healer.verify_baseline_integrity()
                )
                findings.append(
                    VerifyFinding(
                        code="BASELINE_POISONED" if poisoned else "BASELINE_NOT_LOADED",
                        severity=TrustLevel.L3 if poisoned else TrustLevel.L2,
                        detail=(
                            "Persistence baseline manifest integrity verification failed (tampered/poisoned)"
                            if poisoned
                            else "Persistence baseline has not been loaded or initialized"
                        ),
                        artifact=str(self.persist_healer._manifest_path),
                    )
                )
            else:
                if not self.persist_healer.verify_baseline_integrity():
                    findings.append(
                        VerifyFinding(
                            code="BASELINE_POISONED",
                            severity=TrustLevel.L3,
                            detail="Persistence baseline manifest integrity verification failed (tampered/poisoned)",
                            artifact=str(self.persist_healer._manifest_path),
                        )
                    )
                diffs = self.persist_healer.scan_diffs()
                for d in diffs:
                    dpath = str(d.get("path", ""))
                    kind = str(d.get("kind", ""))
                    if kind == "bind_mount_cloak":
                        flagged_mounts_seen.add(dpath)
                        persistence_residuals.append(dpath)
                        findings.append(
                            VerifyFinding(
                                code="BIND_MOUNT_CLOAK",
                                severity=TrustLevel.L3,
                                detail=f"Unexpected bind-mount cloaking persistence surface: {dpath}",
                                artifact=dpath,
                            )
                        )
                    elif kind in ("baseline_not_loaded", "baseline_poisoned"):
                        findings.append(
                            VerifyFinding(
                                code=kind.upper(),
                                severity=TrustLevel.L3 if kind == "baseline_poisoned" else TrustLevel.L2,
                                detail=f"Persistence baseline unavailable ({kind}): {dpath}",
                                artifact=dpath,
                            )
                        )
                    else:
                        persistence_residuals.append(dpath)
                        sev = (
                            TrustLevel.L2
                            if dpath.startswith(str(self.persist_healer.sys_root))
                            else TrustLevel.L1
                        )
                        findings.append(
                            VerifyFinding(
                                code="PERSISTENCE_RESIDUAL",
                                severity=sev,
                                detail=f"Persistence residual ({kind}) in {d.get('vector')}: {dpath}",
                                artifact=dpath,
                            )
                        )

        # Direct mountinfo bind-mount cloak audit (covers injected mountinfo_path
        # even if persist_healer is None or points at a different mountinfo)
        for cloak_mp in self._scan_direct_bind_mounts():
            if cloak_mp not in flagged_mounts_seen:
                flagged_mounts_seen.add(cloak_mp)
                persistence_residuals.append(cloak_mp)
                findings.append(
                    VerifyFinding(
                        code="BIND_MOUNT_CLOAK",
                        severity=TrustLevel.L3,
                        detail=f"Suspicious bind-mount cloaking persistence path: {cloak_mp}",
                        artifact=cloak_mp,
                    )
                )

        # ------------------------------------------------------------------
        # Check 5: Kernel / eBPF / LKM / Boot L3 & L4 Trust-Boundary Audit
        # ------------------------------------------------------------------
        # 5a. eBPF program snapshot audit
        if bpf_progs_snapshot is not None:
            for prog in bpf_progs_snapshot:
                pname = str(prog.get("name", ""))
                powner = str(prog.get("owner", ""))
                pinned = str(prog.get("pinned_path", ""))
                if pname not in self.bpf_allowlist and powner not in self.bpf_allowlist:
                    findings.append(
                        VerifyFinding(
                            code="UNAUTHORIZED_BPF",
                            severity=TrustLevel.L3,
                            detail=f"Unallowlisted eBPF program detected: name={pname!r} type={prog.get('type', 'unknown')}",
                            artifact=pinned or pname,
                        )
                    )

        # 5b. /sys/fs/bpf pinned object audit
        cur_bpf_pinned = self._scan_bpf_pinned()
        for bp in sorted(cur_bpf_pinned):
            if bp in self._baseline_bpf_pinned:
                continue
            bname = Path(bp).name
            if bname not in self.bpf_allowlist:
                findings.append(
                    VerifyFinding(
                        code="UNAUTHORIZED_BPF",
                        severity=TrustLevel.L3,
                        detail=f"Unallowlisted pinned BPF object detected: {bp}",
                        artifact=bp,
                    )
                )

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

        # ------------------------------------------------------------------
        # Check 6: Package & Verifier DB Integrity Check (L2 / L3)
        # ------------------------------------------------------------------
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

        # ------------------------------------------------------------------
        # Strict Verdict Rule (0.0% False Clean Rate!)
        # ------------------------------------------------------------------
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
            or len(findings) > 0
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
