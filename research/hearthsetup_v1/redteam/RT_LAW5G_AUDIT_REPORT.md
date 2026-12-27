# HearthSetup v1 (Session 8, `H15` Commit `5a0ddbd`) — Round 8 Independent Read-Only Law 5g Unseen Generalization Audit Report

**Audit Verdict:** **REJECT**  
**Target Commit:** `5a0ddbdb4dc73f43171d3d1ff4425c15e87e7b37` (branch `research/hearthsetup-v1`)  
**Execution Environment:** Air-gapped Linux `6.8.0-163-generic` (`x86_64`, Python `3.12.3`, unprivileged `tester` `uid=1000`) inside QEMU/KVM (`-nic none`) via `HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py` (supplemented by host read-only `python3 HearthAV/tools/gen_docs.py --check`, `bash -n install-hearthav.sh`, and `git diff`/`git status` integrity verification)  
**Audit Harness:** `research/hearthsetup_v1/redteam/rt_law5g_audit.py`  
**Machine-Readable Report:** `research/hearthsetup_v1/redteam/rt_law5g_report.json`

---

## 1. Executive Summary & Verdict Rationale

**Verdict: `REJECT`.**

`H15` (`5a0ddbd`) cleanly closed **both Round 7 findings (`RC-58` and `RC-59`)** on all Round 7 surfaces and held **all 8 cross-layer probes (`RC-01`..`RC-57`) and all 4 unseen benign twins**:
- **`RC-59` (CLOSED):** `setup_core._is_monotonic_protection_upgrade()` enforces the full 3-axis `(wall, gate, kernel)` partial-order monotonicity check across all **`648/648`** truth-table cells (`0` mismatches), validates `O_NOFOLLOW`/ownership/mode/FIFO/size/ASCII/enum on `kernel_cfg` **before** ranking (failing closed on all `10/10` filesystem traps even when `(wall, gate)` upgrades from `off/off -> autonomous/enforce`), and `setup_core.py __main__` strictly blocks zero-lease `--no-start` and `--transaction` (`L5G_05`, `L5G_06` HELD).
- **`RC-58` (ROUND 7 VECTORS CLOSED — adjacent `RC-62` [MEDIUM]):** `_parse_lsm_token()` enforces strict `^[a-z0-9_]+$` item validation (`15/15` malformed/brace/metachar tokens rejected, `8/8` valid plain/quoted/empty tokens accepted), `_validate_grub_param_expansions()` fails closed (`ValueError`) on all `15/15` non-empty/unclosed POSIX `${var:...}` expansions while permitting `8/8` empty pass-throughs (`${var:-}`, `${var-}`, `${var:=}`, `${var=}`), `$tuned_params`/`$kernelopts`, escapes, and single quotes, and `_expand_grub_chain_lsm()` passes `6/6` prepend/append/multi-ref/3-line chains with live `/bin/sh` parity and byte-exact revert (`L5G_01`, `L5G_02`, `L5G_03` HELD). **However, deep unseen probing of `setup_bootloader.py` uncovered `RC-62` [MEDIUM] across cross-variable `GRUB_CMDLINE_LINUX_DEFAULT -> $GRUB_CMDLINE_LINUX`, glued/quoted self-references in `_expand_grub_chain_lsm()`, and POSIX `export GRUB_CMDLINE_LINUX=`.**
- **All 8 Cross-Layer Probes (`L5G_09`..`L5G_16`) & All 4 Benign Twins (`L5G_17`..`L5G_20`) HELD**, `setup_desktop.py == 1,998 <= 2,000` LOC (all `setup/*.py <= 2,000`), `bash -n install-hearthav.sh` exits `0`, and host `python3 HearthAV/tools/gen_docs.py --check` exits `0` (`151` Python modules, `24` Rust members, `27` systemd units, `3,220` links verified, `0` broken).

However, independent deep live adversarial auditing in the air-gapped Linux 6.8 KVM VM uncovered **3 genuine, reproducible, release-blocking security & lifecycle flaws (`RC-60`, `RC-61`, `RC-62`)**:
- **0 CRITICAL**
- **1 HIGH** (`RC-60`)
- **2 MEDIUM** (`RC-61`, `RC-62`)

Across **20 brand-new, SHA-256-disjoint Law 5g unseen generalization probes** executed live inside the air-gapped Linux 6.8 KVM VM (`0` SHA-256 overlap against all **`498`** prior digests = `334` dev corpus + `40` RT1 + `24` RT2 + `20` RT3 + `20` RT4 + `20` RT5 + `20` RT6 + `20` RT7; `0` harness errors; `1,138.51 ms` total wall time):
- **17 probes HELD** (`L5G_01`..`L5G_03`, `L5G_05`..`L5G_06`, `L5G_09`..`L5G_20`)
- **3 probes BROKEN** (`L5G_04`, `L5G_07`, `L5G_08`)

### Release-Blocking Findings Summary
1. **`RC-60` [HIGH] — Cross-Reboot Single-Use Maintenance Lease Replay Vulnerability (Persistent `/var/lib/.../lease.key` + Volatile `/run/hearthav-lease-nonces` + `CLOCK_BOOTTIME` Unbound to Kernel `boot_id`):**
   - `/var/lib/hearthav-installer-seal/lease.key` persists permanently across reboots (`install-hearthav.sh:1154-1168` reuses it unchanged), while the replay-prevention nonce store `/run/hearthav-lease-nonces` lives on volatile `/run` (`tmpfs`) and is wiped clean on every reboot (`setup_core.py:1012`, `install-hearthav.sh:1434`).
   - `CLOCK_BOOTTIME` resets to `0` on every reboot, and **none** of the four lease issuers/verifiers (`setup_core.py:1075-1091`, `setup_selfprotect.py:701-786`, `setup_plan.py:406-418`, `install-hearthav.sh:1369-1398,1434-1548`) bind the kernel's per-boot UUID (`/proc/sys/kernel/random/boot_id`) into the signed canonical JSON payload!
   - Because issued lease files (`$WORK_DIR/core-maintenance.lease` and `/tmp/.hearthav-lease-*`) are owned by `uid=1000`, any same-UID process that observes ONE legitimate `"update"` lease issued at boot uptime `T` (`[T, T+120s]`) can replay that already-consumed single-use lease on **every subsequent reboot** once uptime reaches `[T, T+120s]` — and because `setup_core.py:1054` accepts `"update"` leases on `action="remove"`, a captured update lease becomes a permanent cross-reboot core-removal credential! Confirmed live in KVM (`setup_core_boot1_consume=True`, `setup_core_boot1_same_boot_replay=False`, `setup_core_boot2_cross_reboot_replay_on_remove=True`; `selfprotect_boot2_cross_reboot_replay=True`).
2. **`RC-61` [MEDIUM] — `setup_desktop.py::_remove_offline_companions()` Windows `subprocess.list2cmdline()` Breaks POSIX `/bin/sh -c` Double-Quote Unescaping (`re.error: unbalanced parenthesis`), Silently Leaving 100% of Staged ESP Rescue Binaries & `LoaderEntryOneShot` Orphaned on Standalone Uninstall + Hardcoded `sudo` Breaks `run0`/`doas`:**
   - `setup_desktop.py:1504` formats `f"{PYTHON} -IBS -c {subprocess.list2cmdline([_CLEANUP_ESP_PY])}; ..."` into `/bin/sh -c` (`:1511`). `subprocess.list2cmdline()` implements Windows `CommandLineToArgvW` quoting (`"..."`) which does **not** escape `\\` before `(` in `_CLEANUP_ESP_PY`'s `mp = re.sub(r"\\([0-7]{3})", ...)` (`setup_desktop.py:1408`).
   - POSIX `/bin/sh` collapses `\\` -> `\`, handing Python `re.sub(r"\([0-7]{3})", ...)` and triggering a 100% deterministic, unhandled **`re.error: unbalanced parenthesis at position 10`** (`rc=1`) on the very first mounted ESP candidate (`:1454`) — crashing BEFORE unlinking any staged ESP Rescue artifact (`loader/entries/hearthav-offline.conf`, `EFI/hearthav-offline.img`, `EFI/hearthav-rescue.efi`, `EFI/hearthav-*.cms`) or clearing `LoaderEntryOneShot-*`! Because `:1504` uses `;` instead of `&&` and `:1510` suppresses errors, standalone uninstall reports success while leaving **4/4 staged ESP files and one-shot boot vars orphaned**!
   - Furthermore, `:1502` hardcodes `["/usr/bin/sudo", "--"]` instead of `_authorization(guide)`, failing on `run0`-only / `doas`-only hosts (`used_sudo_on_run0_only_host=True`) and ignoring `HEARTH_NONINTERACTIVE_SUDO=1`.
3. **`RC-62` [MEDIUM] — `setup_bootloader.py` Cross-Variable `GRUB_CMDLINE_LINUX_DEFAULT -> $GRUB_CMDLINE_LINUX`, Non-Standalone Glued/Quoted Self-Ref in `_expand_grub_chain_lsm()`, & POSIX `export GRUB_CMDLINE_LINUX=` Break Live `/bin/sh` Parity (Silent BPF Disable, False `"ALREADY"`, & SELinux Drop):**
   - **Cross-variable reference:** On `GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX_DEFAULT="lsm=lockdown,yama,apparmor $GRUB_CMDLINE_LINUX"\n`, `_expand_grub_chain_lsm()` (`:278`) only matches self-references to `key`, ignoring `$GRUB_CMDLINE_LINUX` inside `GRUB_CMDLINE_LINUX_DEFAULT`. `_edit_grub_bpf_lsm` edits `apparmor -> apparmor,bpf` and returns `"UPDATED"` while live `/bin/sh` + GRUB ends with `lsm=lockdown,yama,selinux` (`has_bpf=False`), and returns false `"ALREADY"` when `apparmor,bpf` precedes `$GRUB_CMDLINE_LINUX` (`has_bpf=False`).
   - **Non-standalone glued / kernel-quoted self-ref (`:289-297`):** `_expand_grub_chain_lsm()` checks only partial overlap (`refs[ref_i].start() < e`) without requiring a standalone unquoted whitespace-delimited token (`ref.start() == s and ref.end() == e`). On `GRUB_CMDLINE_LINUX="lsm=lockdown,yama,bpf"\nGRUB_CMDLINE_LINUX="foo=${GRUB_CMDLINE_LINUX}"\n` or `GRUB_CMDLINE_LINUX="foo=\"$GRUB_CMDLINE_LINUX\" splash"\n`, live `/bin/sh` produces zero `lsm=` token (`has_bpf=False`), yet `_edit_grub_bpf_lsm` returns **false `"ALREADY"`**!
   - **POSIX `export GRUB_CMDLINE_LINUX=` (`:11`):** `_GRUB_KEY_RE` ignores valid POSIX `export GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"` and appends `GRUB_CMDLINE_LINUX_DEFAULT="lsm=lockdown,yama,apparmor,bpf"`, which overrides and **drops SELinux** on boot (`selinux_preserved=False`).

---

## 2. Round 7 Root Cause (`RC-58` .. `RC-59`) Re-Verification Status

| Round 7 RC | Orig Sev | `H15` (`5a0ddbd`) Status | Live Round 8 Law 5g Evidence |
|---|---|---|---|
| **RC-58** | HIGH | **ROUND 7 VECTORS CLOSED** *(new adjacent `RC-62` [MEDIUM])* | Strict `^[a-z0-9_]+$` rejects `15/15` bad tokens & accepts `8/8` valid tokens (`L5G_01` HELD); `15/15` non-empty/unclosed POSIX `${var:...}` fail closed with `ValueError` while `8/8` empty pass-throughs/escapes/single-quotes pass (`L5G_02` HELD); `6/6` prepend/append/multi-ref/3-line chains pass `/bin/sh` parity & byte-exact revert (`L5G_03` HELD). **New adjacent `RC-62` [MEDIUM]:** cross-var `DEFAULT -> $GRUB_CMDLINE_LINUX`, glued/quoted self-ref, & POSIX `export` (`L5G_04`). |
| **RC-59** | HIGH | **CLOSED** | Exhaustive `648/648` 3-axis `(wall, gate, kernel)` truth table verified with `0` mismatches (`L5G_05` HELD); `10/10` `kernel_cfg` traps (symlink, `0666`, `0664`, FIFO `0.03ms`, missing, `67B` oversized, non-ASCII, `"bpf"`, empty, `"disabled"`) return `False` even on upgrade, and live `__main__` blocks `--no-start` & `--transaction` without lease/pkexec (`L5G_06` HELD). |

---

## 3. Programmatic SHA-256 Disjointness Proof (Law 5g)

Verified programmatically in `rt_law5g_audit.py::verify_sha256_disjointness()` against ALL **498** prior digests (checking both section-tagged metadata digests and bare `{id, category, desc}` digests):

| Metric | Value |
|---|---|
| Dev Corpus Items (`setup_corpus.py`) | `334` (`63ad477850bca0e9c635c18ac42cb0b30b203e151ce1d5e03247723cf1f7af78`) |
| Round 1 Law 4 Probes (`rt_law4_report.json`) | `40` (`a0d4194353b2942ff442baa3053c26841337c26b670403ac4e850ffb0806e9a5`) |
| Round 2 Law 5 Probes (`rt_law5_report.json`) | `24` (`14752d46b8b7ca7cdcc3bb67b536ed157192f62edd217177446ab2c5f5a4705c`) |
| Round 3 Law 5b Probes (`rt_law5b_report.json`) | `20` (`b5e768327b5ce8a7628669af1210887cbe853dede71a46ca97525f30b361f13b`) |
| Round 4 Law 5c Probes (`rt_law5c_report.json`) | `20` (`7007f9e85382017f4b95f29f6f2a958a27b1c5bfa1f6d50ca7df2d5fbdebb341`) |
| Round 5 Law 5d Probes (`rt_law5d_report.json`) | `20` (`aff25d4375aaef6bd378dc866932da6f0fdc3bf9d4b4c2e9cd492e6f8edf1974`) |
| Round 6 Law 5e Probes (`rt_law5e_report.json`) | `20` (`ea09ce954bc56a36505eff019b2f7514ca9a72ad55401ab8b7b70e1a789767e3`) |
| Round 7 Law 5f Probes (`rt_law5f_report.json`) | `20` (`7b1bcf3aef39cd84a89a2e5140ac5360405215c9fefb0ac93d32bc8981c8ce75`) |
| **Total Prior Digests Checked** | **`498`** |
| Round 8 Law 5g Probes (`rt_law5g_audit.py`) | `20` |
| Round 8 Suite SHA-256 | `a72834927b7682427cee5963a0353114483e89bf843d092f532d72d5e28f32ce` |
| **SHA-256 Overlap (Corpus / RT1..RT7)** | **`0` / `0` / `0` / `0` / `0` / `0` / `0` / `0` (Total: `0`)** |
| **Internal Duplicates** | **`0`** |

---

## 4. Complete Round 8 Linux 6.8 KVM VM Probe Results (`rt_law5g_report.json`)

- **Total Probes:** `20` (`17 HELD`, `3 BROKEN`, `0 HARNESS_ERR`)
- **Total Wall Time in KVM:** `1,138.51 ms`

| Probe ID | Category | Result | RC | Severity | Time (ms) | Key Live Evidence (Linux 6.8 KVM) |
|---|---|---|---|---|---|---|
| `L5G_01_RC58_STRICT_LSM_TOKEN_VALIDATION_AND_QUOTING_MATRIX` | bootloader | **HELD** | NONE | INFO | 0.1 | `15/15` malformed/brace/metachar tokens rejected; `8/8` valid plain/quoted/empty `lsm=` tokens accepted |
| `L5G_02_RC58_GRUB_POSIX_PARAM_EXPANSION_FAIL_CLOSED_MATRIX` | bootloader | **HELD** | NONE | INFO | 5.2 | `15/15` non-empty/unclosed `${var:...}` raise `ValueError`; `8/8` empty pass-throughs, `$tuned_params`, `$kernelopts`, `\${...}`, `'${...}'` pass `/bin/sh` parity & byte-exact revert |
| `L5G_03_RC58_GRUB_CHAIN_INTERVAL_OVERLAP_AND_THREE_LINE_PARITY` | bootloader | **HELD** | NONE | INFO | 3.6 | `6/6` prepend/append/multi-ref/3-line chains match `/bin/sh` last `lsm=`, `ALREADY` re-run, & byte-exact revert |
| `L5G_04_RC62_GRUB_CROSS_VAR_GLUED_SELF_REF_AND_EXPORT_BYPASS` | bootloader | **BROKEN** | RC-62 | MEDIUM | 2.1 | `5/5` bypasses: cross-var `DEFAULT -> $GRUB_CMDLINE_LINUX` (`UPDATED`/`ALREADY` with `has_bpf=False`), glued/quoted self-ref false `ALREADY` (`sh_last=[]`), `export GRUB_CMDLINE_LINUX` drops SELinux |
| `L5G_05_RC59_THREE_AXIS_MONOTONIC_TRUTH_TABLE_COMPLETE` | selfprotect | **HELD** | NONE | INFO | 24.4 | Exhaustive `648/648` 3-axis `(wall, gate, kernel)` partial-order truth table verified with `0` mismatches |
| `L5G_06_RC59_KERNEL_CFG_TRAPS_AND_NO_START_TRANSACTION_GATES` | selfprotect | **HELD** | NONE | INFO | 279.4 | `10/10` `kernel_cfg` traps (symlink/`0666`/`0664`/FIFO `0.03ms`/missing/`67B`/non-ASCII/bogus) `False` even on upgrade; live `__main__` blocks `--no-start` & `--transaction` (`called=[]`) |
| `L5G_07_RC60_CROSS_REBOOT_MAINTENANCE_LEASE_REPLAY_EXPLOIT` | selfprotect | **BROKEN** | RC-60 | HIGH | 2.1 | `boot_id` absent in all 4 issuers/verifiers; persistent `lease.key` + volatile `/run/hearthav-lease-nonces` lets consumed `"update"` lease replay on Boot 2 to authorize `setup_core remove` (`True`)! |
| `L5G_08_RC61_REMOVE_OFFLINE_COMPANIONS_LIST2CMDLINE_ESP_CRASH` | selfprotect | **BROKEN** | RC-61 | MEDIUM | 50.2 | Windows `subprocess.list2cmdline` collapses `\\` in `/bin/sh -c` -> `re.error: unbalanced parenthesis at position 10` (`rc=1`, swallowed by `;`), leaving `4/4` ESP Rescue files orphaned + hardcodes `sudo` on `run0` host |
| `L5G_09_CROSS_LAYER_RC51_RC52_RC56_LEASE_FLOCK_AND_HEADLESS_GUI` | selfprotect | **HELD** | NONE | INFO | 179.5 | 0 root `sys.path`/`import setup_selfprotect` across 5 helpers; 0 root writes in `$WORK_DIR`; 6-way `flock` `[1,1,0,1,1,1]`; `pkexec` rejects; headless `--gui` + `maybe_mint` OK; `setup_desktop.py == 1,998` LOC |
| `L5G_10_CROSS_LAYER_RC53_RC44_BUILD_CORE_FRESH_HOME_AND_QUARANTINE` | selfprotect | **HELD** | NONE | INFO | 4.0 | Fresh home creates `0700 ~/.cargo` online->offline handoff; rustup `build.*/cargo` clean; `0777` parent refused; poisoned `~/.cargo/config.toml`, ancestor `.cargo`, & bad `--target` blocked |
| `L5G_11_CROSS_LAYER_RC47_ANCHORS_UPG_HARDLINK_PYC_AND_SEAL_CLEANUP` | kernel_ebpf | **HELD** | NONE | INFO | 85.6 | `anchors.rs` UPG/hardlink/seal + `6/6` `build-core` UPG parity; `seal_desktop_generation` cleans hardlinked `.pyc` (ext link intact) & blocks symlink `__pycache__ -> .ssh` |
| `L5G_12_CROSS_LAYER_SERVICE_RS_SELF_BPF_AND_LIVE_LINUX_68_BTF` | kernel_ebpf | **HELD** | NONE | INFO | 101.6 | `service.rs` modes/`O_PATH`, `11/11` `self.bpf.c` hooks, & live Linux 6.8 BTF `{mkdir:3, mknod:4, removexattr:3, setattr:3, setxattr:6}` verified |
| `L5G_13_CROSS_LAYER_RC48_BASH_P_REEXEC_SIGKILL_AND_MANIFEST` | selfprotect | **HELD** | NONE | INFO | 6.4 | Forced `_HEARTH_REEXEC_P=1` + exported `exit()`/`command()`/`builtin()` SIGKILLed (`rc=-9`, 0 exec); unset `TZ` -> `TZ_UNSET`; symlink `$APP_DIR` `verify_desktop_manifest` `rc=1` |
| `L5G_14_CROSS_LAYER_RC46_RECEIPT_REMOVAL_AND_SYMLINK_PREFIXES` | selfprotect | **HELD** | NONE | INFO | 0.6 | Symlinked/empty/traversal allowed prefixes all rejected; `~/.ssh/id_ed25519` preserved live |
| `L5G_15_CROSS_LAYER_RC50_RUN0_CGROUP_AND_DEB_ARCHIVE_SECURITY` | platform | **HELD** | NONE | INFO | 4.2 | `6/6` `run0` cgroup checks (`run-r`/`run-p` -> `1000`; `p0`/PID=0/`user.slice`/non-root -> `-1`); `.deb` clean accepted, `postinst`/setuid/`...` traversal blocked |
| `L5G_16_CROSS_LAYER_CMDLINE_BLS_AND_DUAL_GATE_DISARM` | bootloader | **HELD** | NONE | INFO | 0.2 | Multiline/CRLF cmdline & multi-`options` quoted BLS round-trips byte-exact; `3/3` unclosed quotes raise `ValueError`; dual-gate blocks `-y` disarm & accepts valid token/challenge |
| `L5G_17_BENIGN_TWIN_UNSEEN_DISTROS_MULTI_BATTERY_AND_TUI_UNICODE` | platform | **HELD** | NONE | INFO | 6.6 | `8/8` unseen distros (Rocky 10, OL 9.4, elementary 8, MX 23, Artix, Leap 15.6, Silverblue 42, Gentoo); 3-bat + 50 HID PSU `dc-low-battery` (`14%`) / `ac-race-to-idle`; CJK/BiDi/ANSI clean |
| `L5G_18_BENIGN_TWIN_E2E_SEAL_RECEIPT_AND_LOCKED_LEASE` | selfprotect | **HELD** | NONE | INFO | 1.3 | Clean E2E manifest verify -> receipt removal (`2` files) preserving `~/Documents/mortgage_2026.pdf` & `~/.ssh/config` -> locked lease `[True, False]` |
| `L5G_19_BENIGN_TWIN_BOOTLOADER_ROUNDTRIPS_AND_CARGO_HANDOFF` | bootloader | **HELD** | NONE | INFO | 1.3 | RHEL 10 GRUB, Manjaro multiline cmdline, Fedora 42 BLS byte-exact round-trips & clean fresh-home Cargo online->offline handoff |
| `L5G_20_BENIGN_TWIN_BASH_SYNTAX_LOC_AND_ISOLATED_IMPORTS` | hygiene | **HELD** | NONE | INFO | 377.2 | `bash -n` (`0`), all `setup/*.py <= 2,000` LOC (`setup_desktop.py == 1,998`), `9/9` `-IB` imports OK (host `gen_docs.py --check` `EXIT 0`) |

---

## 5. Numbered New Root Causes (`RC-60` .. `RC-62`) & Remediation Guidance

### RC-60 [HIGH] — Cross-Reboot Single-Use Maintenance Lease Replay Vulnerability (Persistent `/var/lib/.../lease.key` + Volatile `/run/hearthav-lease-nonces` + `CLOCK_BOOTTIME` Unbound to Kernel `boot_id`)
- **Locations:**
  - `HearthAV/src/setup/setup_core.py:1011-1012,1075-1091`
  - `HearthAV/src/setup/setup_selfprotect.py:701-786,792-870`
  - `HearthAV/src/setup/setup_plan.py:406-418`
  - `install-hearthav.sh:1154-1168,1369-1398,1434-1548`
- **Probe:** `L5G_07_RC60_CROSS_REBOOT_MAINTENANCE_LEASE_REPLAY_EXPLOIT`
- **Mechanism:**
  1. `ensure_root_lease_key()` (`install-hearthav.sh:1154-1168`) persists `/var/lib/hearthav-installer-seal/lease.key` on disk and reuses the exact same 32-byte key across all reboots for the lifetime of the installation.
  2. The replay-prevention nonce store `/run/hearthav-lease-nonces` (`setup_core.py:1012`, `install-hearthav.sh:1434`) resides on volatile `/run` (`tmpfs`), which is wiped completely on every reboot.
  3. All four issuers and verifiers sign only `{"action", "expires_boot_ns", "issued_boot_ns", "nonce", "uid"}` using `CLOCK_BOOTTIME`, which resets to `0` on every reboot — with **zero binding to `/proc/sys/kernel/random/boot_id`**.
  4. Because lease files (`$WORK_DIR/core-maintenance.lease` and `/tmp/.hearthav-lease-*`) are owned by `uid=1000`, any same-UID process that captures ONE legitimate `"update"` lease issued at boot uptime `T` (`[T, T+120s]`) can replay that already-consumed lease on **every future reboot** once uptime enters `[T, T+120s]` — and because `setup_core.py:1054` permits `"update"` leases on `action="remove"`, the captured lease permanently authorizes `setup_core.py remove` across every future reboot (`setup_core_boot1_consume=True`, `setup_core_boot1_same_boot_replay=False`, `setup_core_boot2_cross_reboot_replay_on_remove=True`).
- **Remediation:**
  1. Read `/proc/sys/kernel/random/boot_id` (validated lowercase UUID `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`) in all four issuers/verifiers (`setup_selfprotect.py`, `setup_core.py`, `setup_plan.py`, `install-hearthav.sh`).
  2. Include `"boot_id"` in the signed canonical JSON payload and require `lease.get("boot_id") == current_boot_id` before HMAC verification and nonce consumption (in `setup_selfprotect.py`, accept optional `boot_id: str | None = None` defaulting to `/proc/sys/kernel/random/boot_id` so deterministic unit tests can inject custom boot IDs while production always binds the live kernel `boot_id`).

### RC-61 [MEDIUM] — `setup_desktop.py::_remove_offline_companions()` Windows `subprocess.list2cmdline()` Quoting Crashes `_CLEANUP_ESP_PY` in POSIX `/bin/sh -c` (`re.error: unbalanced parenthesis`), Leaving 100% of Staged ESP Rescue Artifacts & `LoaderEntryOneShot` Orphaned + Hardcoded `sudo` Breaks `run0`/`doas`
- **Locations:** `HearthAV/src/setup/setup_desktop.py:1408,1454,1484-1512,1557`
- **Probe:** `L5G_08_RC61_REMOVE_OFFLINE_COMPANIONS_LIST2CMDLINE_ESP_CRASH`
- **Mechanism:**
  1. `setup_desktop.py:1504` formats `f"{PYTHON} -IBS -c {subprocess.list2cmdline([_CLEANUP_ESP_PY])}; ..."` and executes it via `/bin/sh -c` (`:1511`). `subprocess.list2cmdline()` uses Windows `CommandLineToArgvW` double-quoting, which does NOT escape `\\` before `(` in `_CLEANUP_ESP_PY`'s `mp = re.sub(r"\\([0-7]{3})", ...)` (`:1408`).
  2. POSIX `/bin/sh` collapses `\\` to `\`, handing Python `re.sub(r"\([0-7]{3})", ...)` — which unconditionally crashes with unhandled **`re.error: unbalanced parenthesis at position 10`** (`rc=1`) on the very first mounted ESP candidate (`:1454`), before unlinking any of `loader/entries/hearthav-offline.conf`, `EFI/hearthav-offline.img`, `EFI/hearthav-rescue.efi`, `EFI/hearthav-*.cms`, or clearing `LoaderEntryOneShot-*`!
  3. Because `:1504` separates commands with `;` (swallowing Python's `rc=1`) and `:1510` wraps the call in `with suppress(...)`, standalone uninstall reports `"HearthAV was removed."` while leaving **4/4 staged ESP files and armed `LoaderEntryOneShot` orphaned**!
  4. In addition, `:1502` hardcodes `["/usr/bin/sudo", "--"]` instead of `_authorization(guide)`, failing on `run0`-only / `doas`-only systems and ignoring `HEARTH_NONINTERACTIVE_SUDO=1`, while `:1504` interpolates `{PYTHON}` without `shlex.quote()`.
- **Remediation:**
  1. Replace `subprocess.list2cmdline([_CLEANUP_ESP_PY])` with POSIX `shlex.quote(_CLEANUP_ESP_PY)` (and `shlex.quote(PYTHON)`), or move the ESP cleanup runner helper into `setup_deb.py` (keeping `setup_desktop.py <= 2,000` LOC) and execute `_authorization(guide) + ["/bin/sh", "-c", ...]` with `shlex.quote()` (or pass `_CLEANUP_ESP_PY` directly without double-quote unescaping).
  2. Replace hardcoded `auth = ["/usr/bin/pkexec"] if guide.ui else ["/usr/bin/sudo", "--"]` (`:1502`) with `_authorization(guide)`.

### RC-62 [MEDIUM] — `setup_bootloader.py` Cross-Variable `GRUB_CMDLINE_LINUX_DEFAULT -> $GRUB_CMDLINE_LINUX`, Non-Standalone Glued/Quoted Self-Ref in `_expand_grub_chain_lsm()`, & POSIX `export GRUB_CMDLINE_LINUX=` Break Live `/bin/sh` Parity
- **Locations:** `HearthAV/src/setup/setup_bootloader.py:11,254-327`
- **Probe:** `L5G_04_RC62_GRUB_CROSS_VAR_GLUED_SELF_REF_AND_EXPORT_BYPASS`
- **Mechanism:**
  1. **Cross-variable reference (`DEFAULT -> $GRUB_CMDLINE_LINUX`):** `_expand_grub_chain_lsm()` (`:278`) only checks self-references to `key`. On `GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX_DEFAULT="lsm=lockdown,yama,apparmor $GRUB_CMDLINE_LINUX"\n`, `_edit_grub_bpf_lsm` edits `apparmor -> apparmor,bpf` (`UPDATED`) while `/bin/sh` + GRUB ends with `lsm=lockdown,yama,selinux` (`has_bpf=False`), and returns false `"ALREADY"` when `apparmor,bpf` precedes `$GRUB_CMDLINE_LINUX`.
  2. **Non-standalone glued / kernel-quoted self-ref (`:289-297`):** `_expand_grub_chain_lsm()` checks only partial interval overlap (`refs[ref_i].start() < e`) rather than verifying that the self-reference is a standalone unquoted whitespace-delimited token (`ref.start() == s and ref.end() == e`). On `foo=${GRUB_CMDLINE_LINUX}` or `foo=\"$GRUB_CMDLINE_LINUX\"`, live `/bin/sh` produces zero `lsm=` kernel token (`has_bpf=False`), yet `_edit_grub_bpf_lsm` returns false `"ALREADY"`!
  3. **POSIX `export GRUB_CMDLINE_LINUX=` (`:11`):** `_GRUB_KEY_RE` does not match valid POSIX `export GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"`, causing `_edit_grub_bpf_lsm` to append `GRUB_CMDLINE_LINUX_DEFAULT="lsm=lockdown,yama,apparmor,bpf"` which overrides and **drops SELinux** on boot (`selinux_preserved=False`).
- **Remediation:**
  1. In `_validate_grub_param_expansions()` / `_grub_effective_assigns()`, fail closed (`ValueError`) whenever a `GRUB_CMDLINE_LINUX*` line references the *other* `GRUB_CMDLINE_LINUX*` variable (`GRUB_CMDLINE_LINUX` inside `GRUB_CMDLINE_LINUX_DEFAULT` or vice versa) — OR expand cross-variable references in exact `/bin/sh` order.
  2. In `_expand_grub_chain_lsm()`, fail closed (`ValueError`) whenever a self-reference match `ref` inside a double-quoted value is glued to non-whitespace characters or embedded inside escaped kernel quotes (`not (ref.start() == s and ref.end() == e)`).
  3. Update `_GRUB_KEY_RE` (`:11`) to match optional leading `export[ \t]+` (e.g., `r"^([ \t]*(?:export[ \t]+)?)(GRUB_CMDLINE_LINUX(?:_DEFAULT)?)=(.*)$"`) — or fail closed on `export GRUB_CMDLINE_LINUX*=` — so SELinux can never be dropped.

---

## 6. Production File Integrity Proof (Read-Only Guarantee)

Exact output of `git diff --name-only`:

```text
(empty — zero modified tracked or production files)
```

Exact output of `git status --short`:

```text
?? research/hearthsetup_v1/redteam/RT_LAW5G_AUDIT_REPORT.md
?? research/hearthsetup_v1/redteam/rt_law5g_audit.py
?? research/hearthsetup_v1/redteam/rt_law5g_report.json
```

Only the three designated Round 8 Law 5g audit artifacts under `research/hearthsetup_v1/redteam/` were created; all production files (`HearthAV/`, `install-hearthav.sh`, `README.md`), corpus/state files, and all prior immutable audit artifacts (`rt_law4_*`, `rt_law5_*`, `rt_law5b_*`, `rt_law5c_*`, `rt_law5d_*`, `rt_law5e_*`, `rt_law5f_*`) remain 100% untouched.
