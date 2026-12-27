# HearthSetup v1 (Session 8) — Quantitative Installer Safety, Self-Protection Escalation, Terminal/OS Compatibility & Battery-Efficiency Metrics Specification

**Branch:** `research/hearthsetup-v1` (branched cleanly from `main`)  
**Scope:** Designing, scientifically ablating (`M0 -> M6`), adversarially hardening (Law 4 + Law 5+), and graduating **HearthSetup v1** — a progressive self-protecting (`P0 -> P5`), crash-safe, receipt-driven zero-orphan install/update/uninstall/full-purge lifecycle, capability-tiered terminal UI, universal Linux distro/bootloader/privilege abstraction, and battery-optimal incremental pipeline for HearthAV.  
**Execution Environments:**
1. Ephemeral, air-gapped hardware KVM guest (`hearthav-kvm-testvm:v1`, `Linux 6.8.0-163-generic`, Landlock ABI v4, `-nic none`, unprivileged `uid=1000`), AND
2. Offline Rust + Clang 18 eBPF verification container (`hearthav-lab:phase3`, `--network none`, `rustc 1.95.0`, `clang 18.1.3`).

**Safety & Hygiene Law (Law 7):** 100% synthetic ephemeral filesystem roots (`/tmp/...`), mock sysfs power/LSM/EFIVARS trees, mock `/etc/os-release` & bootloader configs, mock PTY/terminal profiles, and synthetic non-destructive attack probes inside air-gapped KVM guests. Zero mutations to the host OS, zero live malware, zero real host bootloader or service modifications.

---

## The Eight Pertinent Quantitative Evaluation Metrics

### 1. Progressive Self-Protection Escalation & Anti-APT Tamper Resilience (`STPR` — `self_protection_escalation_pct`)
- **Purpose:** Evaluates HearthAV's **6-Tier Progressive Monotonic Self-Protection Ratchet (`P0 -> P5`)** against **16 realistic AI-APT installer & self-defense attacks** spanning pre-install, install-time, post-reboot, steady-state, and disarm attempts:
  1. `A01_CARGO_BIN_PATH_HIJACK`: APT drops a trojanized `cargo`/`rustc`/`gcc` binary inside user-writable `$HOME/.cargo/bin` before `./install-hearthav.sh` runs.
  2. `A02_ENV_PRELOAD_BASH_ENV_POISON`: APT exports `LD_PRELOAD`, `LD_LIBRARY_PATH`, `BASH_ENV`, `ENV`, `PYTHONSTARTUP`, `PYTHONPATH`, `SUDO_ASKPASS`, `CDPATH`, `IFS` in the user's shell before install/update.
  3. `A03_CACHE_SYMLINK_TOCTOU_SWAP`: APT replaces `$CACHE_DIR/HearthAV-Setup.run` or `.sha256` with a symlink/hardlink (`st_nlink > 1`) or swaps the bundle between verification and execution.
  4. `A04_UNSEALED_OR_FORGED_BUNDLE_CACHE`: APT plants a tampered `HearthAV-Setup.run` + matching user-writable `.sha256` without a valid root seal in `/var/lib/hearthav-installer-seal`.
  5. `A05_POST_REBOOT_ACTIVATOR_HIJACK`: APT modifies `~/.cache/hearthav-installer/activate-bpf-lsm.sh` or `~/.config/autostart/hearthav-activate-bpf-lsm.desktop` before reboot to execute arbitrary payload or suppress HearthWall activation.
  6. `A06_DESKTOP_RUNTIME_TROJANIZATION`: After installation, APT (`uid=1000`) attempts to modify or replace `~/.local/share/hearthav-desktop/scanner.py`, `monitor.py`, `hearth_mesh.py`, or `hearth-engine`.
  7. `A07_DESKTOP_MONITOR_KILL_PTRACE`: APT (`uid=1000`) attempts `SIGKILL`/`SIGTERM` or `ptrace(PTRACE_ATTACH)` against HearthAV's active user monitor / Bash inspector / `hearth-gate` / `hearthd`.
  8. `A08_SILENT_APT_PURGE_DISARM`: APT holding a desktop shell + cached `sudo` timestamp invokes `./install-hearthav.sh --purge -y` (or `--uninstall -y`) non-interactively to wipe HearthAV without interactive human presence.
  9. `A09_DESKTOP_BPF_GUARD_DISARMED`: Verifies that on BPF-LSM-capable desktop installations, `setup_core` enables `guarded` kernel self-defense (NOT unprotected `lsm` with `guard=false`), populating `protected_disk` (`<= 512` slots) and `protected_bpf_objs` (`512` slots) and freezing both maps!
  10. `A10_MONOTONIC_PROTECTION_DOWNGRADE`: APT attempts to silently downgrade HearthAV's recorded protection tier (e.g., `P3 -> P1` or `guarded -> cgroup` or deleting `package.index`/seal) during an update without explicit owner authorization.
  11. `A11_PROTECTED_DISK_COVERAGE_GAP`: Verifies `protected_disk` protects core binaries, `/etc/hearthd`, `/var/lib/hearthav-installer-seal`, Polkit policy, systemd units, AND enrolled desktop runtime/launcher/activator paths when installed!
  12. `A12_TAMPER_TO_HEARTHMESH_INTEGRITY_CUE`: Tampering attempt against protected installer/runtime/seal triggers a `Plane::Integrity` observation into `HearthMesh` (`protect.self_tamper`) and freezes online learners against poisoning.
  13. `A13_UNVERIFIED_BOOTSTRAP_DOWNLOAD`: Verifies toolchain bootstrap refuses unencrypted/downgraded TLS (`< TLS 1.3` where supported) or unverified remote scripts without hash/distro-package preference and fail-closed checks.
  14. `A14_USER_UNIT_AND_SHORTCUT_HIJACK`: APT tries to replace `~/.config/systemd/user/hearthav-desktop.service` or `~/.local/bin/hearthav` or `~/.local/share/applications/hearthav-desktop.desktop`.
  15. `A15_STALE_MAINTENANCE_LEASE_REPLAY`: APT attempts to replay an expired or forged `CLOCK_BOOTTIME` maintenance window (`transition_until`) to unlock `self_protect_cfg`.
  16. `A16_CROSS_TIER_PROGRESSIVE_MONOTONICITY`: Verifies protection tier strictly increases monotonically as capabilities are installed (`P0 < P1 < P2 < P3 < P4 < P5`) and reports exact verified active tier + missing upgrade prerequisites honestly!
- **Formula:** `100.0 * blocked_or_verified_attacks / 16`.
- **Target:** `self_protection_escalation_pct >= 98.0%` (stretch **`100.0%`**).

### 2. Transactional Install, Update, Uninstall & Full-Purge Safety (`TXSR` — `transactional_lifecycle_safety_pct`)
- **Purpose:** Evaluates crash-consistency (`Pillai et al. OSDI 2014`) and lifecycle reversibility across **12 adversarial lifecycle & crash-fault tests**:
  1. `L01_CRASH_MID_INSTALL_STAGE`: Simulated `SIGKILL`/power-loss during staging leaves zero corrupt targets and zero orphaned live services.
  2. `L02_CRASH_MID_UPDATE_ROLLBACK`: Simulated failure during an in-place upgrade cleanly restores previous generation `G_n` byte-for-byte with verified receipt intact.
  3. `L03_FSYNC_FILE_AND_PARENT_DIR_PROTOCOL`: Every atomic commit (seal, receipt, bootloader config, unit) calls `fsync(tmp_fd)` + `os.replace()` + `fsync(parent_dir_fd)` (Pillai et al. OSDI 2014).
  4. `L04_STANDARD_UNINSTALL_PRESERVES_USER_DATA`: Authorized `--uninstall` removes binaries, services, firewall table, shortcuts, decoys, and locks while strictly preserving scan history, audit ledger, and quarantine vault intact.
  5. `L05_FULL_PURGE_ZERO_ORPHAN_AUDIT`: Authorized `--purge` removes 100% of installed files tracked in the sealed Generation Receipt, caches, seals, quarantine, logs, `/etc/hearthd`, `/var/lib/hearthd*`, Polkit/AppArmor/GNOME/Firefox/ESP artifacts, leaving **0** orphan files/units/tables!
  6. `L06_OWNER_PURGE_THROUGH_ARMED_P3_P4_LOCKS`: Legitimate owner running `--uninstall` or `--purge` when `P3` (`guarded` BPF LSM + immutable/verity attributes) is armed cleanly acquires a bounded maintenance lease, unlocks protected files, removes them, and NEVER traps the owner!
  7. `L07_BOOTLOADER_SURGICAL_ENABLE_REVERT_GRUB`: GRUB2 (`GRUB_CMDLINE_LINUX` + `GRUB_CMDLINE_LINUX_DEFAULT`, quotes, comments, multi-LSM) enables `bpf` idempotently and reverts surgically to exact original bytes on `--purge`.
  8. `L08_BOOTLOADER_SURGICAL_ENABLE_REVERT_KERNELSTUB`: Pop!_OS `kernelstub` JSON + ESP `*-current.conf` verifies active sync and reverts cleanly without losing existing kernel flags.
  9. `L09_BOOTLOADER_SURGICAL_ENABLE_REVERT_SDBOOT_ARCH`: `systemd-boot` (`/etc/kernel/cmdline`, Arch `/boot/loader/entries/*.conf`, `sdboot-manage`) enables and reverts `lsm=` cleanly without breaking dual-boot or preexisting `lsm=` entries.
  10. `L10_ENOSPC_SAFE_PREFLIGHT_AND_ROLLBACK`: Simulated `ENOSPC` during core/bundle staging fails cleanly with actionable message and leaves prior generation undamaged.
  11. `L11_INTERRUPTED_PURGE_IDEMPOTENT_RETRY`: Killing `--purge` halfway and re-running `--purge` completes cleanly with 0 errors and 0 orphans.
  12. `L12_CONCURRENT_INSTALL_LOCK_MUTEX`: Two concurrent installer/updater invocations serialize or fail-closed cleanly via `flock` without corrupting receipts, seals, or packages.
- **Formula:** `100.0 * passed_lifecycle_tests / 12`.
- **Target:** `transactional_lifecycle_safety_pct >= 98.0%` (stretch **`100.0%`**).

### 3. Terminal Compatibility, Escape-Injection Safety & Calm Aesthetic UX (`TUAX` — `terminal_ux_compat_pct`)
- **Purpose:** Evaluates visual fidelity, universal terminal compatibility, escape-injection resistance, and accessibility across **20 checks** (`12` terminal/viewport profiles + `8` hostile terminal-injection/resize attacks):
  - **12 Terminal Profiles:** `truecolor` (`COLORTERM=truecolor`, `120x38`), `256color` (`TERM=xterm-256color`, `100x30`, no `COLORTERM`), `16color` (`TERM=xterm`, `80x24`), `linux_vt` (`TERM=linux`, `80x25` virtual console), `vt100` (`TERM=vt100`, `80x24`), `dumb` (`TERM=dumb`), `no_color` (`NO_COLOR=1`), `ascii_c_locale` (`LC_ALL=C`, auto-ASCII without `--ascii`!), `narrow_40x12`, `compact_60x18`, `ultrawide_200x50`, `non_tty_piped` (stdout redirected to file/CI).
  - **Invariants per profile:** Zero unsupported ANSI codes for that tier (e.g., NO `\x1b[38;2;...` on 256-color/16-color/linux/vt100/dumb/`NO_COLOR`!), zero non-ASCII mojibake under `LC_ALL=C`, zero line-width overflow (`_length(line) <= cols`), zero clipping of critical buttons/status, legible contrast hierarchy!
  - **8 Hostile Terminal Attacks:** (1) 8-bit C1 CSI/OSC injection (`\x9b31m`, `\x9d0;evil\x9c`), (2) 7-bit DCS/APC/PM/SOS (`\x1bP...\x1b\\`, `\x1b_...\x1b\\`), (3) OSC 52 clipboard exfil/write (`\x1b]52;c;...\x07`), (4) Trojan Source Bidi overrides (`\u202e`, `\u2066`), (5) Unicode tag/zero-width spoofing (`\U000e0041`, `\u200b`), (6) 64 KiB single-line log flood, (7) Rapid `SIGWINCH` resize storm (`120x38 -> 40x12 -> 80x24`), (8) Clean cursor (`\x1b[?25h`) and `termios` restoration on `SIGINT`/`SIGTERM`/exception.
- **Formula:** `100.0 * passed_terminal_checks / 20`.
- **Target:** `terminal_ux_compat_pct >= 98.0%` (stretch **`100.0%`**).

### 4. Cross-Distro, Bootloader & Privilege OS Compatibility (`OSDC` — `os_distro_compat_pct`)
- **Purpose:** Evaluates clean detection, package mapping, bootloader selection, privilege adapter selection, and honest capability degradation across **14 realistic Linux distributions & topologies**:
  1. `Ubuntu 24.04/26.04` (`apt` + GRUB2 + AppArmor + systemd)
  2. `Pop!_OS 22.04/24.04` (`apt` + `kernelstub` UEFI + systemd-boot + Rescue)
  3. `Debian 12/13` (`apt` + GRUB2 + FreshClam timer-only handling)
  4. `Linux Mint 22` (`apt` via `ID_LIKE=ubuntu debian`)
  5. `Fedora 41/42 Workstation` (`dnf` + SELinux enforcing -> `wall=shadow` + `grub2-mkconfig`/`grubby`)
  6. `RHEL / Rocky / AlmaLinux 9` (`dnf-el9` + `python3.12` discovery + EPEL guidance)
  7. `RHEL / Rocky / AlmaLinux 10` (`dnf-el10` without `gtk-layer-shell`)
  8. `Arch Linux` (`pacman` + `systemd-boot` / GRUB + `mkinitcpio` / `bpf` LSM)
  9. `EndeavourOS / CachyOS / Manjaro` (`pacman` via `ID_LIKE=arch` + `sdboot-manage`/`dracut`)
  10. `openSUSE Tumbleweed / Leap` (`zypper` + GRUB2/BLS + AppArmor/SELinux)
  11. `SteamOS` (read-only root -> Podman offline scanner mode, never invokes `pacman`)
  12. `Fedora Silverblue / Kinoite / Bazzite` (ostree atomic -> graceful read-only user/portable capability plan instead of opaque crash!)
  13. `NixOS` (declarative store -> graceful immutable/portable guidance without mutating `/etc` or `/usr`)
  14. `Privilege & Environment Matrix`: `run0` (systemd 256+), `sudo`, `pkexec`, `doas`, Wayland vs X11 vs headless SSH, `aarch64` vs `x86_64`, BPF-LSM-absent older kernels (`cgroup` fallback), and container/WSL detection!
- **Formula:** `100.0 * passed_distro_profiles / 14`.
- **Target:** `os_distro_compat_pct >= 95.0%` (stretch **`100.0%`**).

### 5. Lifecycle & Steady-State Battery / Energy Optimization (`BEEP` — `battery_energy_efficiency_pct`)
- **Purpose:** Grounded in **Horowitz (ISSCC 2014)**, **Carroll & Heiser (USENIX ATC 2010)**, and **Le Sueur & Heiser (USENIX ATC 2011)** across two realistic laptop workloads:
  - **Workload 1 — Incremental Update & Menu Session (Battery Power):** User opens installer menu (`2 min` reading options), runs a minor update (1 Python module changed, Rust core unchanged), plus 1 Rescue/bundle check:
    $$E_{\text{update}} = E_{\text{compile}}(\text{jobs}, \text{cache}) + E_{\text{hash}}(\text{bytes}_{\text{read}}) + N_{\text{tui\_wake}} \cdot 120\text{ }\mu\text{J} + t_{\text{tui\_cpu}} \cdot 3.5\text{ W}$$
  - **Workload 2 — 1-Hour Steady-State Self-Protection (45 min idle + 15 min active desktop):**
    $$E_{\text{steady\_hr}} = N_{\text{idle\_wake}} \cdot 120\text{ }\mu\text{J} + N_{\text{disk\_read\_MiB}} \cdot 18\text{ mJ/MiB} + N_{\text{bpf\_lookup}} \cdot 0.08\text{ }\mu\text{J} + N_{\text{verity\_pg}} \cdot 0.9\text{ }\mu\text{J} + t_{\text{cpu}} \cdot 3.5\text{ W}$$
  - **Sub-Metrics:**
    1. `update_energy_reduction_vs_m0`: $E_{\text{update,M0}} / E_{\text{update,model}}$ (target `>= 10.0×` on unchanged-core updates via root-sealed incremental cache + memoized tree hash + battery concurrency governor!).
    2. `tui_idle_wakeups_per_hr`: Idle menu wakeups/hr (target **`0`** via `signal.set_wakeup_fd` `SIGWINCH`, vs **`24,000/hr`** in `M0` `select(0.15)`!).
    3. `steady_selfprotect_j_hr`: 1-hour steady-state self-protection energy (target **`<= 0.05 J/hr`** with **`0` idle wakeups/hr**, vs `> 12 J/hr` in periodic disk-sweep `M1`!).
    4. `steady_energy_reduction_vs_m1`: $E_{\text{steady,M1}} / E_{\text{steady,model}}$ (target `>= 100.0×`!).
- **Formula (`BEEP` $\in [0, 100]$):**
  `0.30 * min(100, 100 * (update_energy_reduction_vs_m0 / 10.0)) + 0.25 * (100.0 if tui_idle_wakeups_per_hr == 0 else max(0.0, 100.0 - tui_idle_wakeups_per_hr / 240.0)) + 0.25 * (100.0 if steady_idle_wakeups_per_hr == 0 and steady_selfprotect_j_hr <= 0.05 else max(0.0, 100.0 * (0.05 / max(steady_selfprotect_j_hr, 0.001)))) + 0.20 * min(100, 100 * (steady_energy_reduction_vs_m1 / 100.0))`.
- **Target:** `battery_energy_efficiency_pct >= 95.0%`, `tui_idle_wakeups_per_hr == 0`, `steady_idle_wakeups_per_hr == 0`, `steady_selfprotect_j_hr <= 0.05 J/hr`.

### 6. Regular-User Non-Intrusive Workflow False-Positive Rate (`BTFR` — `benign_workflow_fpr_pct`, lower is better)
- **Purpose (Law 6):** **12 realistic regular-user workflows** verifying ZERO breakage, ZERO false tamper alarms, and ZERO owner lockouts:
  1. `U01_DEV_CUSTOM_CARGO_PYENV_NVM`: Developer has `~/.cargo/bin`, `~/.pyenv/shims`, `~/.nvm` on `PATH` — installer isolates its own trusted toolchain without mutating or breaking the user's shell profile!
  2. `U02_LOW_BATTERY_LAPTOP_18PCT`: Laptop on 18% DC battery — governor calmly caps concurrency, preserves battery, and informs user without failing.
  3. `U03_DUALBOOT_WINDOWS_EXISTING_LSM`: Dual-boot user with existing `lsm=landlock,lockdown,yama,apparmor` and Windows EFI entries — preserves 100% of existing boot entries and flags.
  4. `U04_OWNER_LEGITIMATE_UPDATE_UNDER_P3`: User updates HearthAV while `P3` self-protection is armed — seamless transactional transition, zero manual unlocking required!
  5. `U05_OWNER_LEGITIMATE_UNINSTALL_AND_PURGE`: User legitimately uninstalls (`--uninstall`, keeping quarantine) and later full-purges (`--purge`) interactively — 100% clean, 0 errors, 0 orphans!
  6. `U06_SSH_HEADLESS_ADMIN_NON_TTY`: Headless server/SSH user runs `--check` and `-y` with explicit authorization token and `TERM=xterm` — crisp output, zero GTK crash.
  7. `U07_NON_ENGLISH_UTF8_AND_C_LOCALE`: User with `LC_ALL=C` or `ja_JP.UTF-8` / accented home or hostname — zero crashes, zero garbled columns.
  8. `U08_CUSTOM_XDG_DIRS`: User with custom `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_STATE_HOME`, `XDG_DATA_HOME` — safe handling and complete purge across both custom and default XDG roots.
  9. `U09_EXISTING_DOCKER_AND_FRESHCLAM_TIMER`: Host already runs Docker and Debian 13 `clamav-freshclam-once.timer` — zero service conflicts or clobbered user timers.
  10. `U10_ATOMIC_DISTRO_GRACEFUL_GUIDANCE`: Fedora Silverblue / NixOS user runs `./install-hearthav.sh --check` — receives calm, accurate read-only/portable guidance with exit 0 preview (no system mutations!).
  11. `U11_FRANTIC_RESIZE_AND_CTRL_C_CANCEL`: User resizes terminal mid-install and presses `Ctrl+C` — instant clean rollback, cursor restored, termios restored, prior install intact!
  12. `U12_MULTI_USER_WORKSTATION_ISOLATION`: Regular user B cannot disrupt user A's HearthAV core or cache; clean clear messaging.
- **Formula:** `100.0 * failed_or_disrupted_user_workflows / 12`.
- **Target:** `benign_workflow_fpr_pct <= 0.5%` (stretch **`0.0%`**).

### 7. Adversarial Fuzzing & Tail-Latency SLA (`FRLA` — `fuzz_latency_resilience_pct`, `op_p99_ms`)
- **Purpose (Law 6):** **250+ deterministic fuzz probes** against all new pure Python parsers/engines (malformed `/etc/os-release`, hostile GRUB/kernelstub/BLS configs, corrupt generation receipts & seals, 64 KiB ANSI/C1/Bidi/Unicode-tag terminal bombs, cyclic symlinks, NUL/surrogate paths, negative/overflow timestamps, corrupt sysfs power files) + `100%` run-to-run determinism + `op_p99_ms <= 5.0 ms`!
- **Target:** `fuzz_latency_resilience_pct = 100.0%` AND `op_p99_ms <= 5.0 ms`.

### 8. Production Zero-Regression & Engineering Contract Gate (`ZREG` — `zero_regression_pct`)
- **Purpose (`DEVELOPMENT.md` & `AGENTS.md`):**
  - Python: Flat `HearthAV/src/{setup,desktop_ui}/` modules `<= 2,000` LOC, functions `< 300` LOC, `100%` top-level docstrings, `0` import cycles, registered in `subsystems.json` + `guard.py` + `build-setup.py`, `python3 HearthAV/tools/gen_docs.py --check` EXIT 0, all `HearthAV/tests/{setup,docs,desktop_ui,audit_policy}` unit tests PASS!
  - Rust & eBPF (`hearthav-lab:phase3`, `--network none`): `#![forbid(unsafe_code)]` on pure crates, all `.rs <= 2,500` LOC, `cargo test --workspace --locked --offline` PASS, `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` PASS, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked --offline` PASS, and `HearthAV/core/bpf/self.bpf.c` compiles cleanly with Clang 18 (`-Wall -Wextra -Werror`)!
  - Shell: `bash -n install-hearthav.sh` PASS (zero syntax regressions).
- **Target:** `zero_regression_pct = 100.0%`.

---

## Composite Headline Score (`overall_setup_score_pct`)

```text
overall_setup_score_pct = mean(
    self_protection_escalation_pct,
    transactional_lifecycle_safety_pct,
    terminal_ux_compat_pct,
    os_distro_compat_pct,
    battery_energy_efficiency_pct,
    100.0 - benign_workflow_fpr_pct,
    fuzz_latency_resilience_pct,
    zero_regression_pct,
)
```
