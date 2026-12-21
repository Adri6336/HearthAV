# HearthAV 1.0 Final Pre-Release Scientific Audit Journal (v2)

**Audit Baseline Commit:** `7b053ff` (`main`, covering +15,754 / -2,152 LOC across 174 files added since `audit/pre-release-v1` merge `6b97f48`, plus deep second-order white-box APT auditing of the entire ~180k LOC polyglot codebase)
**Audit Umbrella Branch:** `audit/pre-release-v2`
**Baseline Verification Results on `7b053ff`:**
- `python3 HearthAV/tools/gen_docs.py --check`: **PASS** (0 drift, 0 unclassified, 1,378 links verified)
- `cargo test --workspace --locked` (Rust 1.95.0): **PASS** (all workspace unit tests passing)
- `cd HearthAV && umask 0022 && python3 -B -m unittest discover -p 'test*.py'`: **FAILED — 67 failures, 1 error out of 1,672 tests** across 5 suites (`test_decoy_safety` [1 error], `test_core_space` [33 failures], `test_defense_setup` [1 failure], `test_guided_recovery` [11 failures], `test_setup_desktop` [22 failures]) — exposing real post-v1 regressions tracked below.

**Audit Architecture:** 7 parallel white-box Red Team & Blue Team auditors (4 Red Teams + 3 Blue Teams) executing live empirical PoCs, kernel/Rust/C harnesses, and micro-benchmarks across all 10 subsystems, `install-hearthav.sh`, `installer_tui.py`, `self_identity.py`, hardware TPM 2.0, eBPF, Rust core, and multi-distro targets.

---

## Executive Summary

| Severity | Deduplicated Findings | Primary Axes Impacted |
| :--- | :---: | :--- |
| **CRITICAL** | **15** | Efficacy (11), Safety (6), Efficiency (2), Multi-Distro (1), Install/Uninstall (1) |
| **HIGH** | **30** | Efficacy (19), Safety (13), Multi-Distro (13), Install/Uninstall (9), Efficiency (5) |
| **MEDIUM** | **16** | Multi-Distro (8), Efficacy (8), Safety (7), Efficiency (6), Install/Uninstall (5) |
| **LOW** | **4** | Multi-Distro (3), Efficiency (1), Safety (1), Install/Uninstall (1) |
| **Total** | **65** | `V2-001`–`V2-065`, cross-corroborated across 7 independent audit teams |

### Independent Multi-Team Corroborations
Ten high-impact defects were independently discovered and empirically reproduced by multiple Red/Blue teams:
1. **`V2-004` (HIGH, 3 teams: `B1-02`, `R1-04`, `B2-05`):** `hearthav-offline.service` hardcodes `ReadWritePaths=-/boot/efi`, permanently breaking offline Rescue report collection & ESP cleanup on `/efi` and `/boot` ESP mounts.
2. **`V2-012` (MEDIUM, 4 teams: `B1-10`, `R1-08`, `R1-10`, `B3-13`):** `installer_tui.py cmd_run` 100% CPU busy-spin on early stdout EOF + child orphaning on `SIGINT`/`SIGTERM` + predictable `/tmp/hearthav-purge-<uid>.log` race/DoS.
3. **`V2-054` (HIGH, 3 teams: `B1-01`, `B3-06`, `R4-05`):** `monitor.py` HearthImmune integration has 3 silently swallowed runtime bugs (`record_pre_write` `TypeError`, `reflex.esys` vs `esys_guard`, `hi_bindings.ImmuneState` vs `HealStatus`).
4. **`V2-025` (HIGH, 3 teams: `B1-08`, `R2-06`, `R4-02`):** Unauthenticated `scan-lease-*.json` (`"state": "grace"` and self-PID `"active"`) enables permanent suppression of `deception.py` traps.
5. **`V2-021` (CRITICAL, 2 teams: `R2-01`, `R4-02`):** `self_identity.is_hearthav_process()` spoofable via mutable `/proc/<pid>/cmdline`, non-isolated `PYTHONUSERBASE`/`PYTHONPATH`, and unverified `~/.local/share/hearthav-desktop/`.
6. **`V2-022` (CRITICAL, 2 teams: `R2-02`, `R4-03`):** Unwatched `decoy-inodes.{key,json}` enables silent decoy enumeration, cloaking up to 128 arbitrary files from `scanner.walk()` (including direct single-file scans), and silent backup omission in `preservation.py`.
7. **`V2-049` (HIGH, 2 teams: `R3-05`, `R2-09`):** `hearth-scan-worker` YARA-X self-exclusion literals (`"HearthAV"`, `"MangoHud"`, `"Security Audit"`) allow 8-byte evasion of ELF rootkit/stealer rules.
8. **`V2-042` (HIGH, 2 teams: `B3-07`, `R3-10`):** Unprivileged `rb_telemetry` ring-buffer flood (2-port UDP / `mprotect` / `open`) resets 120s `WALL_RECOVERY_WINDOW`, permanently downgrading HearthWall to Shadow mode host-wide.
9. **`V2-002` / `V2-011` (HIGH, 2 teams: `R1-02`, `R1-07`, `B2-09`):** `install-hearthav.sh` GRUB/BLS/kernelstub/EL9/EL10/ostree/Snap-Docker multi-distro defects.
10. **`V2-055` (HIGH, 2 teams: `R2-06`, `R4-02`, plus `B1-03`):** `deception.py` `duplicity`/`timeshift-launc` `#!` wrapper bypass + Flatpak/AppImage false-positive `spoofed:<app>` major alerts.

---

## Multi-Branch Remediation Architecture (Zero File-Ownership Overlap)

Every branch runs in an isolated git worktree (`Workspace: "share"`) making small, focused, atomic commits with unit/adversarial tests. Generated docs (`HearthAV/docs/generated/*`) are regenerated centrally after all 6 branches merge into `audit/pre-release-v2`.

| Branch | Owned Scope | Assigned Findings |
| :--- | :--- | :--- |
| `fix/v2-installer-lifecycle` | `install-hearthav.sh`, `installer_tui.py`, `setup_desktop.py`, `setup_core.py`, `installer.py`, `uninstall.sh`, `build-*.py`, `package.py`, `portable.py`, `build*.sh`, `lsm/{build-desk.sh,desk.c}`, `sandbox/*`, `shield.c`, `exec-gate/build.sh`, `python-policy/*`, `check-source.py`, `offline_boot/*`, `rescue/*`, `recovery.py`, `apparmor/hearthav-session`, `freshclam_status.py` | `V2-001`–`V2-018` |
| `fix/v2-static-shell-self` | `self_identity.py`, `scanner.py`, `inspection.py`, `hearthprobe*.py`, `bash_inspector.py`, `bash_drawer.py`, `hearthshell_*.py`, `hs_confinement.c`, `preservation.py` | `V2-019`–`V2-034` |
| `fix/v2-kernel-bpf-net-wall` | `core/bpf/*`, `core/system/*`, `core/crates/{hearth-bpf,hearth-wall,hearth-policy,hearth-netlink,hearth-fusion,hearth-dns,hearth-ipc,hearth-ledger}`, `core/bins/{hearthd,hearth-ctl}`, `lsm/{gate.bpf.c,policy.h,config.c,guest.py}`, `system/{hearth-managed-early.service,hearthav-job@.service}`, `exec-gate/hearthav-exec-gate.service` | `V2-035`–`V2-046` |
| `fix/v2-rust-probe-boot-tpm` | `core/crates/{hearth-probe,hearth-tpm-attest,hearth-rawfs,hearth-kernel-forensics}`, `core/bins/{hearth-scan-worker,hearthboot-guardian}` | `V2-047`–`V2-052` |
| `fix/v2-runtime-immune` | `monitor.py`, `deception.py`, `behavior.py`, `browser.py`, `hearth_immune*.py`, `hi_core.c`, `preferences.py`, `decisions.py`, `events.py`, `ledger.py`, `notify.py`, `system/hearthav-monitor@.service` | `V2-053`–`V2-060` |
| `fix/v2-ux-guard-docs` | `desktop.py`, `offline_ui.py`, `hearthav`, `guard.py`, `tools/gen_docs.py` | `V2-061`–`V2-065` |

---

## Detailed Findings Ledger

### Branch 1: `fix/v2-installer-lifecycle` (`V2-001`–`V2-018`)

- **`V2-001` [CRITICAL] (`R1-01`) — Local-to-Root Privilege Escalation via Unauthenticated Cached `HearthAV-Setup.run` & Unverified Companion `.deb` Maintainer Scripts**
  - *Locations:* `install-hearthav.sh:434-445, 539-561, 1350-1387, 1511, 1719`, `HearthAV/build-setup.py:120-128`, `HearthAV/setup_desktop.py:978-1022, 1067-1102`
  - *Status:* `OPEN`
  - *Summary:* `cached_bundle_is_valid()` never hashes the cached `HearthAV-Setup.run` (checking only plaintext ZIP comment before running with warm `sudo -v`), and `_verified_deb()` / `install-hearthav.sh --install-rescue` accept unpinned `.deb` files containing `DEBIAN/postinst` maintainer scripts (including auto-discovery from `HEARTHAV_BUNDLE_DIR`/`dist-all-in-one`, which also causes 22 baseline failures in `test_setup_desktop.py`).
  - *Fix:* Enforce `0700` owner-verified `CACHE_DIR` + full SHA-256 verification of cached `HearthAV-Setup.run` & `HearthAV-Rescue-amd64.deb`; harden `_verified_deb()` to reject any `.deb` containing maintainer scripts (`preinst`/`postinst`/`prerm`/`postrm`/`triggers`/`config`) or unexpected file paths; call strict verification from `install-hearthav.sh`; isolate unpinned auto-discovery.

- **`V2-002` [HIGH] (`R1-02`, `B2-09`) — Bootloader Corruption, Silent Fedora/RHEL BLS No-Op, and Destructive `--purge` Rollback in `install-hearthav.sh`**
  - *Locations:* `install-hearthav.sh:274-278, 756-930, 1550-1553, 1588-1613, 1760-1768`
  - *Status:* `OPEN`
  - *Summary:* Greedy GRUB quote regex corrupts comments; missing trailing newline concatenates onto `GRUB_TIMEOUT=5`; selects first instead of last `GRUB_CMDLINE_LINUX_DEFAULT` & ignores `GRUB_CMDLINE_LINUX`; unprivileged `[[ -f /boot/grub2/grub.cfg ]]` silently fails on `0700 /boot/grub2` and omits `--update-bls-cmdline`/`grubby`; `--purge` overwrites `/etc/default/grub` with stale `.bak` (wiping LUKS/resume/GPU edits); `kernelstub` `--purge` strips pre-existing user `bpf`; bootloader edited before Core build succeeds; pure `systemd-boot` undetected.
  - *Fix:* Defer bootloader modification until Core build succeeds; write quote/comment-aware parser handling trailing newline + last assignment + both `GRUB_CMDLINE_LINUX*`; check `sudo -n test -f /boot/grub2/grub.cfg` and use `grubby`/`--update-bls-cmdline` on Fedora/RHEL; record `"PREEXISTING"` marker & targeted surgical removal on `--purge` instead of full-file `.bak` restore; detect pure `systemd-boot`.

- **`V2-003` [HIGH] (`R1-03`, `B2-09`) — `$XDG_RUNTIME_DIR` Tmpfs Exhaustion (`ENOSPC`, ~1.44 GiB) & Snap Docker `/out` Bind-Mount Failure**
  - *Locations:* `install-hearthav.sh:330-345, 1344-1365, 1602-1668`, `HearthAV/build-rescue.py:19-28, 72-88`, `HearthAV/rescue/assemble.sh:46, 71`
  - *Status:* `OPEN`
  - *Summary:* Stages ~1.44 GiB of Rescue `.deb` (448M), unused `.iso` (489M), and `HearthAV-Setup.run` (461M) in `/run/user/$UID` (`tmpfs` capped at 10% RAM), crashing on 4–16 GiB RAM machines and breaking Ubuntu Snap Docker bind mounts.
  - *Fix:* Stage large build artifacts in a private `0700` temp dir under `$CACHE_DIR` (disk-backed `$HOME`, Snap-Docker compatible), check free space upfront, and add `--deb-only` to `build-rescue.py`/`assemble.sh`.

- **`V2-004` [HIGH] (`B1-02`, `R1-04`, `B2-05`) — `hearthav-offline.service` Hardcodes `ReadWritePaths=-/boot/efi`, Breaking Rescue Collection & Cleanup on `/efi` and `/boot` ESPs**
  - *Locations:* `HearthAV/offline_boot/hearthav-offline.service:4, 17-18`
  - *Status:* `OPEN`
  - *Fix:* Change line 4 to `RequiresMountsFor=/var/lib` and line 18 to `ReadWritePaths=/var/lib/hearthav-offline -/boot/efi -/efi -/boot`.

- **`V2-005` [HIGH] (`R1-05`) — Uninstall & `--purge` Leave ~450 MiB Staged UEFI Rescue Files & Boot Entry Orphaned on ESP**
  - *Locations:* `install-hearthav.sh:1060-1176`, `HearthAV/setup_desktop.py:1687-1763`
  - *Status:* `OPEN`
  - *Fix:* Clean staged ESP Rescue artifacts (`host.py` cleanup + verified exact-filename fallback) before removing `hearthav-offline`/`/var/lib/hearthav-offline`; have `setup_desktop.py:remove()` also remove `hearthav-rescue`, `hearthav-offline`, and `activate-bpf-lsm` autostart files.

- **`V2-006` [HIGH] (`R1-06`, `B2-09`) — Post-Reboot `schedule_post_reboot_hearthwall()` Silently Re-Enables Disabled Monitor, Fails on `0775` Downloads, Self-Deletes Before Running & Triggers Full Reinstall**
  - *Locations:* `install-hearthav.sh:933-1010, 1689-1699, 1723-1725`, `HearthAV/setup_desktop.py:1840-1869, 1952-1961`
  - *Status:* `OPEN`
  - *Fix:* Pass `--no-autostart` when `OPT_WATCH=0`, carry `EFFECTIVE_GATE`, skip full Rescue reinstall (`--no-offline --no-rescue`), only unlink `$FINISH`/`$SELF` after exit `0`, and print a manual completion command for headless/tiling-WM sessions.

- **`V2-007` [HIGH] (`B2-02`) — `-Werror -D_FORTIFY_SOURCE=2` Without `-U_FORTIFY_SOURCE` Breaks All 12 C11 Build Scripts on Ubuntu 24.04/26.04 & Pop!_OS 24.04**
  - *Locations:* `HearthAV/{build.sh,build-hearthshell.sh,build-immune.sh,build-shield.sh,build-bpf.sh,build-offline-reader.sh}`, `HearthAV/lsm/build-desk.sh`, `HearthAV/sandbox/build.sh`, `HearthAV/exec-gate/build.sh`, `HearthAV/python-policy/{build.sh,build-site.sh}`, `HearthAV/check-source.py`
  - *Status:* `OPEN`
  - *Fix:* Pass `-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2` (or preserve compiler `_FORTIFY_SOURCE >= 2`) across all 12 C11 build scripts and test harnesses.

- **`V2-008` [HIGH] (`B2-06`) — Residual Landlock `ABI >= 3` Gates in `portable.py`, `recovery.py`, `sandbox.c` & `shield.c` Block Debian 12 (6.1 LTS) and Ubuntu 22.04 GA (5.15 LTS)**
  - *Locations:* `HearthAV/portable.py:67`, `HearthAV/recovery.py:653`, `HearthAV/sandbox/sandbox.c:105`, `HearthAV/shield.c:466`
  - *Status:* `OPEN`
  - *Fix:* Lower floor to `abi >= 1` and dynamically mask `LANDLOCK_ACCESS_FS_REFER` (ABI 2) and `LANDLOCK_ACCESS_FS_TRUNCATE` (ABI 3) in `sandbox.c` and `shield.c` (matching `engine.c` & `hs_confinement.c`).

- **`V2-009` [HIGH] (`B2-07`) — `lsm/desk.c` (`hearth-desk`) & `lsm/build-desk.sh` Hardcode Debian-Only Python Paths (100% Failure on Fedora/RHEL/openSUSE/Arch)**
  - *Locations:* `HearthAV/lsm/desk.c:22-23, 81-90, 119-120, 151-153`, `HearthAV/lsm/build-desk.sh:20-21`
  - *Status:* `OPEN`
  - *Fix:* Probe active Python >= 3.10 `python3*-config` and `sysconfig` stdlib/platstdlib/site-packages/dist-packages under root-owned `/usr/lib` or `/usr/lib64` at build time and inject via `-DHEARTH_*` macros.

- **`V2-010` [HIGH] (`B2-08` installer/freshclam half) — `freshclam_status.py` & `setup_desktop.py` Break on Debian 13 Timer-Only & openSUSE FreshClam Units**
  - *Locations:* `HearthAV/freshclam_status.py:83-98`, `HearthAV/setup_desktop.py:591-608`
  - *Status:* `OPEN`
  - *Fix:* Carry actual unit `name` on `freshclam_status.Unit` (so openSUSE enables `freshclam.service`) and trigger `ONCE` (`clamav-freshclam-once.service`) instead of raising `ValueError` when timer is active on fresh host with missing DBs.

- **`V2-011` [HIGH] (`R1-07`, `B2-09`) — `install-hearthav.sh` Multi-Distro Pre-Flight, EL9/EL10, Ostree, `curl-minimal`, `sudo`, SteamOS & `aarch64` Defects**
  - *Locations:* `install-hearthav.sh:201-237, 319, 365-377, 459-484, 508, 548, 1482, 1506, 1606`, `HearthAV/build-core.py:15, 17, 91, 102`
  - *Status:* `OPEN`
  - *Fix:* Probe active `python3 >= 3.10` (`python3.12` on EL9); skip `gtk-layer-shell` on all EL10 derivatives (`rhel|rocky|almalinux|centos`); check `command -v curl` / `rpm -q --whatprovides curl`; fail fast on `/run/ostree-booted`, RHEL < 9, existing `/usr/lib/hearthav`, missing `sudo`; delegate SteamOS before menu; support `aarch64` target triple & dynamic Debian arch in `build-core.py`.

- **`V2-012` [MEDIUM] (`B1-10`, `R1-08`, `R1-10`, `B3-13`) — `installer_tui.py` 100% CPU Busy-Spin & Child Orphaning + `/tmp` Purge Log DoS & Uninstall Completeness**
  - *Locations:* `HearthAV/installer_tui.py:663, 686-771`, `install-hearthav.sh:156-184, 1019-1176`, `HearthAV/installer.py:562`
  - *Status:* `OPEN`
  - *Fix:* Unregister EOF fd + `proc.wait(timeout=0.14)` + `start_new_session=True` + `SIGTERM` handler + process-group termination in `installer_tui.py`; secure `mktemp` (`0600`) for purge log; stop/disable `.deb` `hearthav-*` units before `apt-get purge`; honor `XDG_*`; clean `/var/lib/hearthav-removed-*`, `hearthav-rescue-build`, `/var/lib/hearthav-guard`, `~/.local/state/hearthav`, `activate-bpf-lsm.sh`; skip `sudo` when unprivileged-only and call `sudo -k` in `cleanup()`; allow `installer.py remove` across versions.

- **`V2-013` [MEDIUM] (`R1-09`, `B3-14`) — Stale Cached Rescue `.deb` Reuse, 48.8x Slow Unpruned `core_tree_hash`, and Daily Rust Cache Invalidation**
  - *Locations:* `install-hearthav.sh:434-445, 507-535, 1350-1369, 1628-1669`
  - *Status:* `OPEN`
  - *Fix:* Replace `rglob("*")` with pruned `os.walk`; split `core-tree.sha256` (source only) from `rescue-tree.sha256` (Rescue source + ClamAV DBs + `.deb` digest); pass `--core` when available on `--install-rescue`.

- **`V2-014` [MEDIUM] (`R1-11`) — Rescue LUKS `unlock_ui.py` Runs on Bare Xorg `:1` Without WM (`fullscreen()` No-Op & Focus Hazard)**
  - *Locations:* `HearthAV/recovery.py:173-218`, `HearthAV/rescue/unlock_ui.py:139-144, 241-244`
  - *Status:* `OPEN`
  - *Fix:* Explicitly move/resize `unlock_ui.py` to monitor geometry + grab keyboard focus on `map-event` (and/or start `openbox --sm-disable` on `:1`).

- **`V2-015` [MEDIUM] (`B2-11` setup_core half, `B2-12`) — `/usr/lib64` Missing From `setup_core.build_package_index()` & Ephemeral SELinux `chcon` Without `semanage fcontext`**
  - *Locations:* `HearthAV/setup_core.py:179, 391-401`
  - *Status:* `OPEN`
  - *Fix:* Include non-symlink `/usr/lib64` in `deep_roots`; register persistent `semanage fcontext -a/-m -t bin_t '/usr/lib/hearthav-core(/.*)?'` before `restorecon -RF` (cleaning up on uninstall).

- **`V2-016` [MEDIUM] (`B1-11`, `B1-12` rescue, `B2-15`, `R1-12`) — CPython 3.10 Hardcode in `apparmor/hearthav-session`, `package.py` Hardcoded `libclamav12`/3.13 Cap, `offline_boot/hook` Dual-DB Crash & `hearth-rescue.service` `PrivateNetwork=yes`**
  - *Locations:* `HearthAV/apparmor/hearthav-session:90-94`, `HearthAV/package.py:26, 100-105`, `HearthAV/offline_boot/hook:79-81`, `HearthAV/rescue/hearth-rescue.service:7-19`
  - *Status:* `OPEN`
  - *Fix:* Accept Python >= 3.10 dynamically in `hearthav-session` and `package.py`; derive `libclamav*` package dynamically via `dpkg-query`/`dpkg-shlibdeps`; pick newest `.cld`/`.cvd` in `offline_boot/hook`; add `PrivateNetwork=yes` to `hearth-rescue.service`.

- **`V2-017` [HIGH] (`R4-07` offline half) — Silent Unrecorded Offline Scan Blind Spot via `/timeshift/snapshots*` & `/run/timeshift` in `recovery.py`**
  - *Locations:* `HearthAV/recovery.py:61-73, 758, 892-894, 960-1040`
  - *Status:* `OPEN`
  - *Fix:* Record an explicit coverage note / `skipped_snapshots` in `session()` JSON and do not silently skip unverified `/timeshift/snapshots*` or `/run/timeshift` without recording coverage impact (require explicit opt-in or report gap cleanly).

- **`V2-018` [HIGH] (Baseline Regressions) — `setup_core.py` Staging Rollback Leak (`test_core_space`, 33 Failures), `test_defense_setup` Inventory Mismatch (1 Failure) & `setup_desktop.py` Failed-Disable Unit Recovery Regression (`test_guided_recovery`, 11 Failures)**
  - *Locations:* `HearthAV/setup_core.py`, `HearthAV/setup_desktop.py`, `HearthAV/test_core_space.py`, `HearthAV/test_defense_setup.py`, `HearthAV/test_guided_recovery.py`
  - *Status:* `OPEN`
  - *Fix:* Ensure `package.index` participates cleanly in atomic staging/rollback (`SETTINGS` / staging cleanup) in `setup_core.py`, fix `setup_desktop.py`'s failed-disable unit re-enable rollback path, and verify all 45+ baseline tests pass 100%.

---

### Branch 2: `fix/v2-static-shell-self` (`V2-019`–`V2-034`)

- **`V2-019` [CRITICAL] (`B3-01`) — Super-Exponential $O(2.618^N)$ ReDoS in Unconfined `bash_inspector.py:51`**
  - *Locations:* `HearthAV/bash_inspector.py:48-54`
  - *Status:* `OPEN`
  - *Fix:* Replace ambiguous `/?` glob loop with linear `r"|/(?:[^/\s*?\[\]]*[*?\[][^/\s]*)(?:/[^/\s]*)*(?=\s|$|[<>;|&])"`.

- **`V2-020` [CRITICAL] (`B3-02`) — Arbitrary $O(2^N)$ ReDoS & $O(2^K)$ 256 MiB–2 GiB Memory Bomb in `hearthshell_deobf.py:_emulate_sed()`**
  - *Locations:* `HearthAV/hearthshell_deobf.py:1992-2067, 2112-2127`
  - *Status:* `OPEN`
  - *Fix:* Reject nested/unbounded quantifiers & backreferences in untrusted `sed` regexes, cap `ops <= 16` & `len(ln) <= 8192`, enforce running `MAX_STR_LEN` inside `_make_rep()`, after each `op`, and in `_emulate_awk()`.

- **`V2-021` [CRITICAL] (`R2-01`, `R4-02`) — `self_identity.is_hearthav_process()` Spoofing via Mutable `/proc/<pid>/cmdline`, Non-Isolated Python Injection & Unverified `~/.local/share/hearthav-desktop/`**
  - *Locations:* `HearthAV/self_identity.py:168-202, 285-318, 321-433`
  - *Status:* `OPEN`
  - *Fix:* Require `-I` (isolated mode) + inspect `/proc/<pid>/environ` to reject any `PYTHON*`/`LD_PRELOAD`/`LD_AUDIT` overrides; verify `~/.local/share/hearthav-desktop` against a verified manifest/installation marker (rejecting unverified dirs on system `/usr/lib/hearthav` installs); never trust arbitrary non-sibling `/proc/<pid>/cmdline` alone for high-privilege self-suppression (support explicit tracked-child registration + authenticated sibling verification).

- **`V2-022` [CRITICAL] (`R2-02`, `R4-03`) — Silent Arbitrary File Exclusion From `scanner.walk()` (Including Direct Single-File Scans) & `preservation.py` via Unwatched `decoy-inodes.{key,json}` & `hearthav_skip_roots()`**
  - *Locations:* `HearthAV/self_identity.py:525-654`, `HearthAV/scanner.py:247-298`, `HearthAV/preservation.py:178, 205-208`
  - *Status:* `OPEN`
  - *Fix:* Never skip direct single-file scans (`path == root`); restrict decoy-inode skipping to verified deterministic decoy paths/names (never arbitrary `~/Downloads/*` or arbitrary user `~/Documents/*`); skip only exact quarantine/state subpaths (not all of `~/.local/state/hearthav*`); verify `~/.local/share/hearthav-desktop` install manifest rather than 0-byte marker existence.

- **`V2-023` [CRITICAL] (`R2-04` Python half) — Stage 1 Binary-Magic Short-Circuit (`ID3=1\n`, `OggS=1\n`, `#   ftyp\n`) Disables Deobfuscation & Silently Truncates >256 KiB Scripts**
  - *Locations:* `HearthAV/hearthprobe_deobfuscate.py:227-260, 1564-1571`
  - *Status:* `OPEN`
  - *Fix:* Require structural binary format validation (box size / ID3v2 synchsafe / RIFF 4CC) AND low ASCII printability (`< 0.85`) before classifying as binary non-script.

- **`V2-024` [CRITICAL] (`R2-05` Python half) — Stage 2 `is_std_manual_doc` Globally Suppresses All 8 Core ACG Threat Classes on Executable Scripts**
  - *Locations:* `HearthAV/hearthprobe_acg.py:1005-1033, 1688-1706`
  - *Status:* `OPEN`
  - *Fix:* Restrict `is_std_manual_doc` strictly to genuine man/help extensions (`.1`..`.9`, `.man`, `.txt`, `.mdoc`) and reject suppression whenever executable code syntax (`import `, `ctypes`, `syscall`, `systemd-run`, `ProxyCommand`, `LD_PRELOAD`, `subprocess`, `os.walk`) is present.

- **`V2-025` [HIGH] (`B1-08`, `R2-06`, `R4-02`, `B3-14`) — Unauthenticated `scan-lease-*.json` Forgery (`"grace"` & Self-PID `"active"`) & Orphan Lease Accumulation**
  - *Locations:* `HearthAV/self_identity.py:660-756`
  - *Status:* `OPEN`
  - *Fix:* Reject `pid == os.getpid()`, require verified active HearthAV scan-command PIDs (not `monitor.py`/`desktop.py`), remove unauthenticated disk-based `"state": "grace"` trust (let monitor maintain in-memory grace after observing a verified active scan lease), and prune expired `scan-lease-*.json` files on `scan_lease()` entry.

- **`V2-026` [HIGH] (`B3-03`, `B3-04`) — Live ReDoS Patterns in `hearthprobe_acg.py`, `hearthprobe_deobfuscate.py`, `hearthshell_deobf.py`, and `hearthshell_translate.py`**
  - *Locations:* `HearthAV/hearthprobe_acg.py:444-447`, `HearthAV/hearthprobe_deobfuscate.py:173`, `HearthAV/hearthshell_deobf.py:2094, 2104, 2730, 2736, 2743`, `HearthAV/hearthshell_translate.py:4778`
  - *Status:* `OPEN`
  - *Fix:* Eliminate overlapping whitespace/optional-punctuation quantifiers across all 7 patterns so worst-case matching is strictly linear $O(N)$.

- **`V2-027` [HIGH] (`B3-05`, `B3-09`) — Quadratic $O(M^2)$ Cliff & `_READ_LOCK` Contention in `self_identity.suppress_self_read()` + Uncached `is_hearthav_process()` / `_system_root_uids()`**
  - *Locations:* `HearthAV/self_identity.py:459-472`
  - *Status:* `OPEN`
  - *Fix:* Switch `_RECENT_SELF_READS` to `OrderedDict` with amortized $O(1)$ front-expiry + hard cap (`4096`); cache `_system_root_uids()` and bounded `(pid, starttime)` checks.

- **`V2-028` [HIGH] (`R2-07` Python half) — Fake 96-Byte SquashFS Superblock (`hsqs`, `bytes_used=96`) Disables ELF Polyglot & Overlay Carving**
  - *Locations:* `HearthAV/hearthprobe_containers.py:187-210, 2248-2249, 2435-2436`
  - *Status:* `OPEN`
  - *Fix:* Verify `overlay_len - bytes_used <= 4096`, `inodes > 0`, `bytes_used >= 4096`, and valid SquashFS table pointers `< bytes_used` (carving any trailing tail beyond `bytes_used + 4096`).

- **`V2-029` [HIGH] (`R2-08`) — `.deb` AR Archive Zstd (`control.tar.zst` / `data.tar.zst`) Silent Fail-Open on Python < 3.14**
  - *Locations:* `HearthAV/hearthprobe_containers.py:2681-2692`
  - *Status:* `OPEN`
  - *Fix:* Restore `state.add_limit("archive:unsupported_codec:zstd")` (never swallow on `!ar:`), and add optional bounded in-memory `libzstd` decompression if available.

- **`V2-030` [HIGH] (`R2-10`) — `bash_inspector.looks_like_bash()` Front-Door Gate Bypassed by 26/27 Executable Shell Constructs**
  - *Locations:* `HearthAV/bash_inspector.py:24-59, 157-243`
  - *Status:* `OPEN`
  - *Fix:* Trigger on `$(`, `<(`, `>(`, backticks anywhere in line (including `>2048 B`), detect `{a,b}` command-position brace expansion, match versioned interpreters (`python3.X`, `lua*`, `ruby*`, `php*`), expand `COMMANDS` (`:`, `true`, `false`, `[`, `test`, `let`, `typeset`, `coproc`, `busybox`, `setsid`, `systemd-run`, `nsenter`, `bwrap`, `gawk`, `taskset`, `chrt`, `flock`, `strace`, `deno`, `pwsh`, `expect`, `tclsh`), and remove fixed 4-iteration unwrap cap.

- **`V2-031` [HIGH] (`R2-11`) — HearthShell Confined Worker Rates Real RCE/Reverse-Shell/Persistence/Destructive Commands as `T1` (INFO)**
  - *Locations:* `HearthAV/hearthshell_deobf.py:156-173, 4927-4928`, `HearthAV/hearthshell_translate.py:113-124, 2517-2519, 3511-3540`
  - *Status:* `OPEN`
  - *Fix:* Unwrap `busybox`, `coproc`, `taskset`, `chrt`, `numactl`, `nsenter`, `systemd-run`; track `exec N< <(...)` FD taint into `<&N`; recognize Zsh `=(...)`; track `aria2c`/`axel` downloaded artifacts; run persistence/credential checks in `_lower_dd()`.

- **`V2-032` [HIGH] (`R4-07` scanner half, `B1-13`, `B3-09`, `B3-10`, `B3-12`) — `scanner.py` Timeshift Exclusion Gaps, `dir_fd` Walk Speedup, Redundant Setup & Duplicate `_identity_error()`**
  - *Locations:* `HearthAV/scanner.py:148-162, 227-314, 1291-1319`
  - *Status:* `OPEN`
  - *Fix:* Add `/run/media/<user>/<drive>/timeshift/snapshots*`; emit coverage limit when Timeshift paths are skipped and verify `/run/timeshift` is an active mount; step `walk()` from open parent `dir_fd` ($O(N)$ vs $O(N \cdot D)$); cache `_virtual_fs_mountpoints()` & `managed_decoy_records()` briefly; skip duplicate `_identity_error()`.

- **`V2-033` [MEDIUM] (`R2-12`, `R2-13`, `B3-12`) — Silent Truncation Gaps (>1 MiB PNG/PDF, >512 KiB Bytecode, Anchor Window Flooding) & 256 KiB 4-View Overlap Slowdown**
  - *Locations:* `HearthAV/scanner.py:1011-1028`, `HearthAV/hearthprobe.py:596-600`, `HearthAV/hearthprobe_binary.py:40, 3682-4201`, `HearthAV/hearthprobe_deobfuscate.py:331-379, 1577-1587`, `HearthAV/hearthprobe_acg.py:1021-1035`
  - *Status:* `OPEN`
  - *Fix:* Emit sampling limit whenever `len(content) < st.st_size` in `inspect_fd()`; emit `bytecode:size_capped` (and raise cap / tail-scan) for `>512 KiB` bytecode; restore `stage1:truncated` on anchor flooding & ignore comment-only anchor hits; avoid redundant 4-view `_DOC_PROSE_DEFENSIVE_RE` scanning.

- **`V2-034` [MEDIUM] (`B2-13`, `R2-14`) — `bash_inspector.py` Wayland `GtkLayerShell` Preload Ordering & `hs_confinement.c` `riscv64`/`ppc64le` Arch Support**
  - *Locations:* `HearthAV/bash_inspector.py:890-895`, `HearthAV/hs_confinement.c:48-56`
  - *Status:* `OPEN`
  - *Fix:* Preload `libgtk-layer-shell.so.0` (`RTLD_GLOBAL`) before importing `Gtk` on Wayland; add `AUDIT_ARCH_RISCV64`/`AUDIT_ARCH_PPC64LE` in `hs_confinement.c` and rebuild `libhs_confinement.so`.

---

### Branch 3A: `fix/v2-kernel-bpf-net-wall` (`V2-035`–`V2-046`)

- **`V2-035` [CRITICAL] (`B2-01`) — Btrfs `stat.st_dev` (`root->anon_dev`) vs Kernel `inode->i_sb->s_dev` Mismatch Breaks All eBPF Self-Defense, Telemetry Classification & Grants on Btrfs**
  - *Locations:* `HearthAV/core/bpf/{self,sensor,gate}.bpf.c`, `HearthAV/lsm/gate.bpf.c`, `HearthAV/core/crates/hearth-bpf/src/{live,anchors}.rs`
  - *Status:* `OPEN`
  - *Fix:* Add CO-RE Btrfs-aware device resolution helper (`inode_dev_id(struct inode *inode)` reading `BTRFS_I(inode)->root->anon_dev` when `sb->s_magic == BTRFS_SUPER_MAGIC`, falling back cleanly to `i_sb->s_dev` on non-Btrfs filesystems) across `self.bpf.c`, `sensor.bpf.c`, `gate.bpf.c`, and `lsm/gate.bpf.c` (preserving full verifier compatibility across Linux 5.15–7.2).

- **`V2-036` [CRITICAL] (`R3-01`) — Unprivileged `unshare(CLONE_NEWUSER|CLONE_NEWNS)` + `mount --bind` Completely Bypasses `gate.bpf.c` & `lsm/gate.bpf.c`**
  - *Locations:* `HearthAV/core/bpf/gate.bpf.c:97-127, 362-396, 448-497`, `HearthAV/lsm/gate.bpf.c:307-410`, `HearthAV/lsm/policy.h`
  - *Status:* `OPEN`
  - *Fix:* Add `lsm/sb_mount` and `lsm/move_mount` hooks blocking non-init-userns mounts by enrolled core users; when `scope == OTHER` and a task is in a non-init mount namespace or accesses a subtree bind mount (`mnt_root != s_root`), unconditionally walk full-scope `ancestry()` for `EXEC`, `READ`, and `WRITE` across all scopes regardless of interpreter identity.

- **`V2-037` [CRITICAL] (`R3-02`) — HearthWall `Throttle`/`Sever`/`Freeze` Disabled by `SCM_RIGHTS` Self-Poisoning, `fork()`, or `io_uring`**
  - *Locations:* `HearthAV/core/bpf/wall_identity.bpf.c:47-58, 68, 132-145`, `HearthAV/core/bpf/wall_packets.bpf.c:211-225`, `HearthAV/core/crates/hearth-wall/src/{identity,policy}.rs`
  - *Status:* `OPEN`
  - *Fix:* Track `HW_FD_RECEIVED` per-socket (not permanently on task `hw_taints`), never let `WALL_FD_RECEIVED`/`WALL_IO_WORKER` downgrade enforcement on high-risk tainted actors (`MEMFD`/`AGENT`/`DOWNLOAD`), preserve `image`/`image_since`/`exec_cgroup` across same-UID/same-cgroup `Kind::Fork`, and keep emitting samples for same-lineage `id->shared` sockets.

- **`V2-038` [CRITICAL] (`R3-03`) — Inbound Threat Feeds Dead Code on Open Ports, `cidr="0.0.0.0/0"` Wipes BPF C2 Blocklist & Three-Way Outbound Split-Brain**
  - *Locations:* `HearthAV/core/crates/hearth-netlink/src/compile.rs:326-370`, `HearthAV/core/crates/hearth-policy/src/lib.rs:264-274, 352-365, 416-434`, `HearthAV/core/crates/hearth-bpf/src/outgoing.rs:53-62`
  - *Status:* `OPEN`
  - *Fix:* Emit CIDR-less inbound port allows *after* `@c2_*`/`@inbound*` in `compile.rs` & `Policy::decide()`; reject prefix-0 (`0.0.0.0/0`, `::/0`) in `validate_rules()`; preserve strict first-match rule precedence across `Policy::decide()`, `compile.rs`, and `outgoing.rs`; only carve portless CIDR-scoped outbound allows from `bpf_outbound()`.

- **`V2-039` [CRITICAL] (`R3-04` hearthd half) — HearthGate Pre-Exec Enforcement Bypassed by 5-File Burst Cap, `chmod`/`utimensat` TOCTOU, >16 MiB Padding & 1-Level Subdirectory Execution**
  - *Locations:* `HearthAV/core/bins/hearthd/src/gate/{policy,watch,scope}.rs`
  - *Status:* `OPEN`
  - *Fix:* Never downgrade positive verdicts (`Evidence::High`/`TestSignature`) on post-scan `ctime`/`mtime` changes (only invalidate `Evidence::Clear`/caching); keep `deny: true` on `Evidence::High` even past burst cap & bound `pending` per-UID LRU rather than host-wide 24h fail-open; scan head+tail for `>16 MiB` rather than skipping with `FAN_ALLOW`; support bounded recursive subdirectory fanotify marks in `scope.rs`.

- **`V2-040` [HIGH] (`R3-06`) — Unprivileged Local User Permanently Disables `hearth-gate.service` Host-Wide (`StartLimitBurst=5`)**
  - *Locations:* `HearthAV/core/bins/hearthd/src/gate/scope.rs:218-332`, `HearthAV/core/system/hearth-gate.service`
  - *Status:* `OPEN`
  - *Fix:* Isolate per-UID scope errors (mark offending UID degraded/alert without terminating `hearth-gate` for other users), handle `IN_Q_OVERFLOW` by re-verifying pinned fds in-place, and re-arm moved/recreated dirs without crashing.

- **`V2-041` [HIGH] (`R3-07`) — `hearthd` `GATE_RECOVERY_WINDOW` Post-Recovery JSON Breaks `hearth-ctl status` & `hearth-ctl gate-status`**
  - *Locations:* `HearthAV/core/bins/hearthd/src/gate.rs:284-294, 465-477`, `HearthAV/core/bins/hearth-ctl/src/defenses.rs:155-169, 210, 422-425`
  - *Status:* `OPEN`
  - *Fix:* Update `defenses.rs:168, 210` to accept `healthy == true` with cumulative historical `incomplete`/`overflows` after recovery and add a cross-format contract test.

- **`V2-042` [HIGH] (`R3-08`, `B3-07`, `R3-10`) — 1s `SENDMSG` Dedup Credential-Exfil Bypass & Unprivileged `rb_telemetry` Ring-Buffer Flood Downgrading HearthWall Host-Wide**
  - *Locations:* `HearthAV/core/bpf/{sensor,net_lsm}.bpf.c`, `HearthAV/core/bpf/include/hearth_abi.h`, `HearthAV/core/bins/hearthd/src/wall.rs`
  - *Status:* `OPEN`
  - *Fix:* Track `cred_epoch` + `tgid` in `send_rate_val`/`sk_policy_cache` so the first `SENDMSG` after `OPEN CREDENTIAL` or task switch is never deduplicated; add per-socket/per-task rate caps for multi-peer `SENDMSG` and high-frequency `MPROTECT`/`ANON_EXEC`/`OPEN`/`TRUNCATE`; isolate `ring_drops` telemetry degradation per-UID in `wall.rs`.

- **`V2-043` [HIGH] (`R3-09`) — `hearth-netlink` `ENOBUFS` Tamper Verification Blind to Flushed Chains, Emptied Sets & Injected `accept` Rules**
  - *Locations:* `HearthAV/core/crates/hearth-netlink/src/runtime.rs:190-245, 330-340, 451-457`
  - *Status:* `OPEN`
  - *Fix:* Track `last_owned_genid` from `NFT_MSG_NEWGEN` (or query `NFT_MSG_GETGEN` + `NFT_MSG_GETRULE` counts) on `ENOBUFS` so any external rule/set modification triggers tamper detection & re-apply.

- **`V2-044` [HIGH] (`R3-11`) — Fragmented IPv4/IPv6 UDP Datagrams Blind HearthWall Sampling, Bypass `HW_THROTTLE` Egress & Bypass `HW_DENY` Ingress**
  - *Locations:* `HearthAV/core/bpf/wall_packets.bpf.c:13-37, 190-208, 236-240`
  - *Status:* `OPEN`
  - *Fix:* Parse UDP on IPv4 first fragments (`offset == 0 && MF == 1`), and enforce `hw_policy()` (`HW_DENY`/`HW_THROTTLE`) + byte accounting on trailing IPv4/IPv6 fragments via `skb->sk` destination/cookie metadata.

- **`V2-045` [HIGH] (`B2-03`, `B2-04`) — `hearthd.service` Breaks Non-`systemd-resolved` Zone DNS + `ipv6.disable=1`; Linux 5.15 LTS `bpf_strncmp` / `bpf_loop` Compatibility**
  - *Locations:* `HearthAV/core/system/hearthd.service:63-64`, `HearthAV/core/crates/hearth-dns/src/lib.rs:488-500`, `HearthAV/lsm/policy.h:5-6`, `HearthAV/core/bpf/gate.bpf.c:258`, `HearthAV/core/crates/hearth-bpf/src/live.rs`
  - *Status:* `OPEN`
  - *Fix:* Allow IPv4-only zone DNS binding when kernel IPv6 is disabled (`hearth-dns`) and permit upstream DNS egress without breaking `hearthd.service` hardening; replace `bpf_strncmp` in `lsm/policy.h` with a bounded inline byte comparator and gate/guard `bpf_loop` on Linux < 5.17 cleanly.

- **`V2-046` [MEDIUM] (`R3-12`, `R3-13`, `B3-08`, `B3-11`, `B2-11`, `B2-14`, `B2-16`, `B1-12`, `B1-13`) — XDP NDP, Kernel ABI/Self-Defense, eBPF/Daemon Efficiency, Multi-Distro & Core Unit Hardening Bundle**
  - *Locations:* `core/bpf/{wall_xdp,sensor,self,gate,wall_identity}.bpf.c`, `core/bpf/include/isolation.h`, `core/crates/{hearth-bpf,hearth-fusion,hearth-ipc,hearth-ledger}`, `core/bins/hearthd/src/service.rs`, `lsm/{config.c,policy.h,guest.py}`, `core/system/hearth-recovery.service`, `system/{hearth-managed-early,hearthav-job@}.service`, `exec-gate/hearthav-exec-gate.service`
  - *Status:* `OPEN`
  - *Fix:* XDP NS(135)/Redirect(137) + >6 ext hdr `HW_INVALID` + `ip_end` & 16 options; cast `(__u32)` for `BPF_PROG_LOAD`; protect XDP links; native `EM_*` in `lsm/config.c`; fix `O_NOFOLLOW` in `hearth-ledger`; add shell startup dotfiles to `names` & protect `~/.local/state/hearthav/{decoy-inodes.*,deception.*,baseline-v1.*}` in `lsm/policy.h`; `armed()` before `protected_path()` in `self.bpf.c`; `zones_active` fast-path in `isolation.h`; guard `__sync_fetch_and_or` in `wall_identity.bpf.c`; deduplicate + TTL-cache `package.index` check per `EXEC` and remove 50 Hz zone idle polling in `service.rs`; add `/usr/lib64` to `hearth-fusion/src/packages.rs`; NSS fallback in `anchors.rs`; `riscv64`/`ppc64le` in `hearth-ipc`/`hearth-bpf`; `lsm/guest.py` `restype`; harden the 4 systemd units.

---

### Branch 3B: `fix/v2-rust-probe-boot-tpm` (`V2-047`–`V2-052`)

- **`V2-047` [CRITICAL] (`R2-03`, `R3-04` worker half) — `hearth-scan-worker --gate` Downgrades Confirmed `Evidence::High` to `Incomplete` (`FAN_ALLOW`) via `e_shnum > 512`, `ctime`/`mtime` TOCTOU, or `> 16 MiB` Padding**
  - *Locations:* `HearthAV/core/bins/hearth-scan-worker/src/{gate.rs,main.rs}`
  - *Status:* `OPEN`
  - *Fix:* Evaluate positive findings (`Evidence::High`, `Evidence::Review`) strictly before `verdict.incomplete`; don't let `elf:shnum_capped`/`elf:malformed_header` force `incomplete`; never downgrade positive verdicts on `ctime`/`mtime` change; inspect head+tail windows for `> 16 MiB` files.

- **`V2-048` [CRITICAL] (`R2-04`, `R2-05`, `R2-07`, `R2-12`, `R2-13` Rust half) — Rust `hearth-probe` Stage 0/1/2/3 Evasions (Binary Magic `ID3=1`, Doc Prose Empty-Path `# Security Audit`, Fake 96B SquashFS, Bytecode Cap & Anchor Flooding)**
  - *Locations:* `HearthAV/core/crates/hearth-probe/src/{stage0.rs,stage1.rs,stage2.rs,stage3.rs}`
  - *Status:* `OPEN`
  - *Fix:* Mirror all hardened checks in Rust `hearth-probe` for 100% Python↔Rust parity: structural binary + printability check in `stage1.rs`, `stage1:truncated` on anchor flooding, code-syntax & extension guards on `is_defensive_doc_prose()` in `stage2.rs`, strict SquashFS bounds/tables in `stage0.rs`, and `bytecode:size_capped` / higher cap in `stage3.rs`.

- **`V2-049` [HIGH] (`R3-05`, `R2-09`) — `hearth-scan-worker` YARA-X Self-Exclusion Literals (`"HearthAV"`, `"MangoHud"`, `"Security Audit"`) & 256-Byte EICAR Cap**
  - *Locations:* `HearthAV/core/bins/hearth-scan-worker/src/main.rs:17-22, 58-122, 184-202, 262-288`
  - *Status:* `OPEN`
  - *Fix:* Remove attacker-forgeable string exclusions from YARA-X rules (rely on trusted package/inode identity in supervisor) and remove the 256-byte cap on `test_signature`.

- **`V2-050` [HIGH] (`R4-04`) — Hardware TPM 2.0 Stage 0 (`hw.rs` & `stage0.rs`) Performs Zero Cryptographic Attestation/PCR/Quote/NV Verification Yet Declares `CLEAN` & Allows LUKS Unlock**
  - *Locations:* `HearthAV/core/crates/hearth-tpm-attest/src/hw.rs:59-340`, `HearthAV/core/bins/hearthboot-guardian/src/stage0.rs:56-86`
  - *Status:* `OPEN`
  - *Fix:* Enforce `S_ISCHR` + root ownership in `open_device()`; verify `nonce.len() == 16`, all requested PCRs present, and `pcr11_after == SHA256(pcr11_before || phase0_latch_digest())`; surface NV read errors explicitly; emit `HW_PROBED_UNVERIFIED` + `TPM_BASELINE_NOT_ENROLLED` gap (`proof_seed_zeroized: false`, `verdict: None`) unless an enrolled cryptographic baseline/quote is verified.

- **`V2-051` [HIGH] (`R4-08`) — Four Zero-Alert GPT Forensics Bypasses & 4Kn Disk Gap in `hearth-rawfs/src/gpt.rs`**
  - *Locations:* `HearthAV/core/crates/hearth-rawfs/src/gpt.rs:57-1007`
  - *Status:* `OPEN`
  - *Fix:* Always scan `[92..sector_size)` regardless of `header_size`; scan `[128..entry_size)` on active GPT entries; inspect/carve BIOS Boot partitions and emit explicit coverage gaps on uninspected Swap/unknown partitions (not silent skip on two 4 KiB probes); scan post-GPT gaps even when `active_parts.is_empty()`; probe 4096-byte 4Kn LBA 1.

- **`V2-052` [HIGH] (`R4-09`) — Structural-Only PKCS#7 LKM Validation in `hearth-kernel-forensics/src/lkm.rs` Suppresses Rootkit Findings Without Crypto Verification**
  - *Locations:* `HearthAV/core/crates/hearth-kernel-forensics/src/lkm.rs:272-521, 911-944, 1168-1379`
  - *Status:* `OPEN`
  - *Fix:* Never set `trusted_intree_benign` or suppress `LKM_UNSIGNED_MODULE`/`LKM_NETFILTER_HOOK`/`prepare_kernel_cred`/`kobject_del`/`tcp4_seq_show` solely on structural ASN.1 DER parsing; emit `LKM_SIGNATURE_NOT_CRYPTO_VERIFIED` when no cryptographic keyring or verified package digest corroboration occurred.

---

### Branch 4: `fix/v2-runtime-immune` (`V2-053`–`V2-060`)

- **`V2-053` [CRITICAL] (`R4-01`) — `HearthImmune` Empty-Baseline Mass Deletion of All User Persistence Configs**
  - *Locations:* `HearthAV/hearth_immune_persist.py:1311-1428`, `HearthAV/monitor.py:983-1018`, `HearthAV/preferences.py:333, 418-468`
  - *Status:* `OPEN`
  - *Fix:* Fail closed in `PersistenceHealer.heal()`/`scan_diffs()` unless explicit `_baseline_loaded` is True from a verified baseline; auto-initialize baseline when enabling `immune_heal` via `preferences.save()`/`monitor._sync_immune()`.

- **`V2-054` [HIGH] (`B1-01`, `B1-05`, `B3-06`, `R4-05`) — `monitor.py` HearthImmune Integration Has 3 Silent Runtime Mismatches + `ProtectHome=read-only` Conflict on `.deb` Installs**
  - *Locations:* `HearthAV/monitor.py:983-1053, 1280-1295`, `HearthAV/system/hearthav-monitor@.service:32-34`
  - *Status:* `OPEN`
  - *Fix:* Fix `reflex.esys_guard` and `receipt.status == HealStatus.ESCALATED_M5`; remove broken post-write inotify `record_pre_write()` call & silent `AttributeError`/`TypeError` suppression (add clean async/pre-incident baseline handling and explicit error logging); detect read-only home confinement in `_sync_immune()` and emit an honest coverage notice when `immune_heal` cannot write home files.

- **`V2-055` [HIGH] (`B1-03`, `R2-06`, `R4-02`, `B3-14`, Baseline `test_decoy_safety` ERROR) — `deception.py` Flatpak/AppImage False Positives, `duplicity`/`timeshift-launc` Wrapper Bypass, Unchecked `_SYSTEM_MONITOR_NAMES`, `_timeshift_backup_active()` Deadline Bug & Unbounded `disarmed_cold`**
  - *Locations:* `HearthAV/deception.py:163-170, 784-831, 1259-1415, 1537, 1886-1947, 2173-2176`
  - *Status:* `OPEN`
  - *Fix:* Stat `proc_dir / "exe"` directly for Flatpak `/app/...` (verifying `.flatpak-info`/non-writable inode) & verify RO FUSE mount for `/tmp/.mount_*` AppImages; verify exact root-owned script path in cmdline for `_KNOWN_WRAPPER_EXES` & never exempt `BENIGN_READER_NAMES` on `PILLAR_CREDENTIAL` decoys; verify `_SYSTEM_MONITOR_NAMES` via `_verify_proc_exe_matches_comm()`; fix `_timeshift_backup_active()` so it caches briefly and respects the shared attribution deadline (fixing `test_decoy_safety` ERROR); cap `disarmed_cold` with `OrderedDict(4096)`.

- **`V2-056` [HIGH] (`B1-04`) — `behavior.py` Bypasses `_suspicious_temp()` in `risky_origin()` & `dynamic()` (False Alarms on AppImages, `go run`, `pip`, `pytest`)**
  - *Locations:* `HearthAV/behavior.py:224-231, 481-485, 675`
  - *Status:* `OPEN`
  - *Fix:* Use `_suspicious_temp(exe)` in `risky_origin()` and `dynamic()`, and add `/tmp/pip-build-env-` & `/tmp/go-build` to `_BENIGN_TEMP_MAP_PREFIXES`.

- **`V2-057` [HIGH] (`R4-06`) — Unchained `dismissed_events` Table Allows Retroactive & Proactive Silent Alert Suppression Without Breaking `ledger.verify()`**
  - *Locations:* `HearthAV/events.py:419-421, 580-791`, `HearthAV/ledger.py:18-19, 58-70, 170-217`, `HearthAV/notify.py:372-375`
  - *Status:* `OPEN`
  - *Fix:* Hash `dismissed_events` inside `ledger.policy(db)`, record `"dismissed"` in `ledger.POLICY_CHANGES`, and ignore unverified or pre-inserted (`at < events.at`) dismissals in `events.py` & `notify.py`.

- **`V2-058` [HIGH] (`B3-04` immune half, `R4-10`, `R4-11`) — `hearth_immune_persist.py` `ProxyCommand` ReDoS, `capture_baseline()` Key Clobber & Missed Vectors; `hi_core.c` Peer-Kill & Missing COSMIC/Wayland Compositors**
  - *Locations:* `HearthAV/hearth_immune_persist.py:89-92, 177-296, 494-502`, `HearthAV/hi_core.c:1633-1653, 2038-2078`
  - *Status:* `OPEN`
  - *Fix:* Linearize `ProxyCommand` regex; preserve existing `self._sign_key` when `sign_key is None`; add recursive `.local/share/applications` + 7 user persistence vectors; restrict `hi_kill_group_antirespawn()` to descendants unless process-group leader; add `cosmic-comp`, `cosmic-greeter`, `cosmic-session`, `labwc`, `river`, `niri`, `xfwm4`, `marco`, `cinnamon`, `openbox` to `E_sys` and rebuild `libhi_core.so`.

- **`V2-059` [MEDIUM] (`B1-06`) — Wire `browser.py` & `behavior.py` Contexts Into `decisions.py` `"browser"` & `"process"` Scopes**
  - *Locations:* `HearthAV/browser.py:288-295`, `HearthAV/behavior.py:733, 744, 763, 834`
  - *Status:* `OPEN`
  - *Fix:* Emit canonical `(extension_id, permissions_digest)` from `browser.py` and bounded `(exe_sha256, rule_id)` from `behavior.py`.

- **`V2-060` [MEDIUM] (`B3-09`, `B3-10`, `B3-12`, `B3-14`) — Runtime Efficiency: Idle `/proc` Cost, `inotify` Watch Budget, Duplicate Live Python Scans & `Log.dashboard_snapshot()`**
  - *Locations:* `HearthAV/monitor.py`, `HearthAV/behavior.py`, `HearthAV/deception.py`, `HearthAV/events.py`
  - *Status:* `OPEN`
  - *Fix:* Check UID/`seen` before `is_hearthav_process()`; pace `inspect_process_recon()` and share `/proc` metadata; cap `inotify` watch budget against `max_user_watches`, prune `.git`/`node_modules`/`target`/`__pycache__` in `bulk` `dirs_only`, backoff on `ENOSPC`; avoid re-running Python `hearthprobe` in `Scans` for identical `stamp` just scanned by `EarlyReview`; add `Log.dashboard_snapshot()`.

---

### Branch 5: `fix/v2-ux-guard-docs` (`V2-061`–`V2-065`)

- **`V2-061` [HIGH] (`B2-08` guard half, `B2-10`) — `guard.py` FreshClam Timer-Only/openSUSE Regression & Non-Debian `/boot/initramfs-*` Blind Spot**
  - *Locations:* `HearthAV/guard.py:1142, 1193-1203, 1493, 1543`
  - *Status:* `OPEN`
  - *Fix:* Delegate `updates` unit health in `guard.units()` to `freshclam_status.read_units()` (without breaking `guard.py` zero-import isolation — read the exact 3/5 unit names via `systemctl` directly in `guard.py` per `DEVELOPMENT.md` §3B.2!); expand `/boot` tracking to `("vmlinuz", "vmlinux", "Image", "initrd.img", "initrd-", "initramfs-", "config-", "System.map-")` plus `systemd-bootaa64.efi`/`systemd-bootriscv64.efi`.

- **`V2-062` [MEDIUM] (`B1-07`) — Honest Unified Rescue Readiness Across `desktop.py`, `hearthav status` & `offline_ui.py`**
  - *Locations:* `HearthAV/desktop.py:2665-2687`, `HearthAV/hearthav:47-79`, `HearthAV/offline_ui.py:125-147, 325-327`
  - *Status:* `OPEN`
  - *Fix:* Remove disabled `"Early-Boot Console Scan is ready"` claims; verify `systemd-boot` + `vmlinuz` + `initrd.img` + `host.py` consistently and surface Btrfs/XFS root filesystem limits honestly instead of showing green Ready.

- **`V2-063` [MEDIUM] (`B1-08` GUI/CLI, `R4-01` GUI, `B3-14` GUI) — Fail-Closed `desktop.py` Dismissal Ack, Synced `hearthav status`, Baseline Init on `immune_heal` Toggle & `dashboard_snapshot()`**
  - *Locations:* `HearthAV/desktop.py:2571-2610, 2699-2713, 3286-3328`, `HearthAV/hearthav:177-184, 325-326`
  - *Status:* `OPEN`
  - *Fix:* Require `isinstance(count, int)` in `_deception_acknowledged()`; check verified dismissal state in `hearthav status`; initialize HearthImmune baseline when `immune_heal` is toggled on in `desktop.py:save_settings()`; call `Log.dashboard_snapshot()` when available.

- **`V2-064` [MEDIUM] (`B1-09`) — `offline_ui.py` Safe Cancel Handling for Setuid `pkexec` Rescue Staging**
  - *Locations:* `HearthAV/offline_ui.py:610-620, 679-688, 722-732`
  - *Status:* `OPEN`
  - *Fix:* Detect `PermissionError` (`EPERM`) on `proc.terminate()`/`kill()` and keep the UI in a waiting/finishing state rather than falsely claiming cancellation while root `host.py` continues writing to the ESP.

- **`V2-065` [LOW] (`B1-13` `gen_docs.py` half) — Fix `gen_docs.py` AST-Based `ctypes` FFI Detection**
  - *Locations:* `HearthAV/tools/gen_docs.py:136`
  - *Status:* `OPEN`
  - *Fix:* Detect `ctypes` FFI modules via Python AST `Import`/`ImportFrom` instead of substring matching so `hearthprobe_acg.py` and `hearthshell_translate.py` are not misclassified.

---

## Verification & Remediation Log

- **[2026-12-21] Phase 1 (7-Team Parallel Red & Blue Team Audit):** Completed full scientific white-box audit across all 10 subsystems + +15,754 LOC post-v1 additions. Logged 65 deduplicated findings (`V2-001`–`V2-065`: 15 CRITICAL, 30 HIGH, 16 MEDIUM, 4 LOW) plus 5 baseline regression suites (67 failures, 1 error on `7b053ff`).
- **[2026-12-21] Phase 2 (Parallel 6-Branch Atomic Remediation):** *In progress...*
