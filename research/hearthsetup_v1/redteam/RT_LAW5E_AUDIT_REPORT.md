# HearthSetup v1 (Session 8, `H13` Commit `87d0bc1`) — Round 6 Independent Read-Only Law 5e Unseen Generalization Audit Report

**Audit Verdict:** **REJECT**  
**Target Commit:** `87d0bc122e13897015f912ef80d3f767202b7593` (branch `research/hearthsetup-v1`)  
**Execution Environment:** Air-gapped Linux `6.8.0-163-generic` (`x86_64`, Python `3.12.3`, unprivileged `tester` `uid=1000`) inside QEMU/KVM (`-nic none`) via `HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py` (supplemented by host read-only `python3 HearthAV/tools/gen_docs.py --check` and `git diff`/`git status` integrity verification)  
**Audit Harness:** `research/hearthsetup_v1/redteam/rt_law5e_audit.py`  
**Machine-Readable Report:** `research/hearthsetup_v1/redteam/rt_law5e_report.json`

---

## 1. Executive Summary & Verdict Rationale

**Verdict: `REJECT`.**

`H13` (`87d0bc1`) achieved strong, verified closure of **2 full Round 5 findings (`RC-51`, `RC-53`)** and major portions of `RC-52` and `RC-54`, while preserving all prior cross-layer eBPF/Rust/shell/platform invariants and all 4 benign twins:
- **`RC-51` (CLOSED):** `install-hearthav.sh::issue_installer_maintenance_lease()` and `verify_installer_maintenance_lease()` now execute pure Python stdlib as root emitting JSON on stdout — **zero** root file writes/`os.chmod`/`os.chown`/`mkstemp`/`os.replace` inside user-owned `$WORK_DIR`, **zero** root `sys.path.insert` / `$HEARTH_DIR` imports across all 5 root helpers (`issue_installer_maintenance_lease`, `verify_installer_maintenance_lease`, `write_root_seal`, `ensure_root_lease_key`, `install_root_selfprotect_helper`), fail-closed `return 1` on missing/empty/symlink `$WORK_DIR`, symlink-safe unprivileged `atomic_write_durable(..., mode=0o600)`, malformed JSON stdout rejection, and cross-verifier replay prevention under `flock` (`L5E_01`, `L5E_02`, `L5E_15` HELD).
- **`RC-53` (CLOSED):** `build-core.py::_ensure_private_cargo_home()` safely creates `0700` `~/.cargo` or `build.*/cargo` under verified safe parents during `offline=False` (`--fetch-only`), hands off cleanly to `offline=True`, avoids polluting `~/.cargo` during `rustup` bootstraps (alongside `install-hearthav.sh:3814` `mkdir -p -m 0700`), and strictly rejects `0777`/symlinked parents, `config.toml`/legacy `config`, dangling symlink `~/.cargo`, and arbitrary paths (`L5E_08`, `L5E_09`, `L5E_19` HELD).
- **`RC-52` (PARTIALLY CLOSED — new `RC-55` [HIGH] & `RC-56` [MEDIUM]):** `setup_core.py` now references `RECEIPT` (never undefined `DESKTOP`), accepts `"update"` leases on `"remove"`, rejects `"uninstall"`/`"purge"` leases on `"install"`, rejects explicit bad `--lease` BEFORE bypasses, verifies `/proc/<ppid>/exe` root-owned `pkexec` across all adversarial parent matrices, and `setup_plan.mint_maintenance_lease()` + GUI no-preissue + standalone terminal `remove` all work cleanly (`L5E_03`, `L5E_04`, `L5E_05` HELD). **However, two genuine defects remain (`RC-55` [HIGH], `RC-56` [MEDIUM]).**
- **`RC-54` (MOSTLY CLOSED — new `RC-57` [MEDIUM]):** Multiline, `#`-comment, blank-line, CRLF `/etc/kernel/cmdline` editing/reverting and standard `$GRUB_CMDLINE_LINUX` / `${GRUB_CMDLINE_LINUX}` 2-line and 3-line chains, overwrites, escaped `\$var`, single quotes, and double-backslashes all pass with live `/bin/sh` parity (`L5E_10`, `L5E_11` HELD). **However, two genuine GRUB self-reference edge bugs remain (`RC-57` [MEDIUM]).**
- **All 4 Cross-Layer Probes (`L5E_13`..`L5E_16`) & All 4 Benign Twins (`L5E_17`..`L5E_20`) HELD**, `setup_desktop.py` stays within budget (`1,996 <= 2,000` LOC), and host `python3 HearthAV/tools/gen_docs.py --check` exits `0` (`151` Python modules, `24` Rust members, `27` systemd units, `3,220` links verified, `0` broken).

However, live adversarial verification in the air-gapped Linux 6.8 KVM VM uncovered **3 genuine, reproducible release-blocking flaws (`RC-55` .. `RC-57`)**:
- **0 CRITICAL**
- **1 HIGH** (`RC-55`)
- **2 MEDIUM** (`RC-56`, `RC-57`)

Across **20 brand-new, SHA-256-disjoint Law 5e unseen generalization probes** executed live inside the air-gapped Linux 6.8 KVM VM (`0` SHA-256 overlap against all `458` prior digests = `334` dev corpus + `40` RT1 + `24` RT2 + `20` RT3 + `20` RT4 + `20` RT5; `0` harness errors; `1,485.40 ms` total wall time):
- **17 probes HELD** (`L5E_01`..`L5E_05`, `L5E_08`..`L5E_11`, `L5E_13`..`L5E_20`)
- **3 probes BROKEN** (`L5E_06`, `L5E_07`, `L5E_12`)

### Release-Blocking Findings Summary
1. **`RC-55` [HIGH] — `setup_core.py::_is_monotonic_protection_upgrade()` Permanent Lease Bypass on 100% of Real BPF-LSM Systems (`old_kernel != "bpf"` vs Real `"guarded"`/`"lsm"`) + Zero-Lease Live Daemon Kill via `--no-start` / `--transaction`:**
   - `setup_core.py:1241-1243` tests `if "bpf" in live_lsms and old_kernel != "bpf": return True`, yet `setup_core.py:847` ALWAYS writes `b"guarded\n"` (never `"bpf"`), `service.rs:1184-1192` ONLY accepts `"lsm" | "guarded" | "cgroup" | "firewall"` and rejects `"bpf"` as `"invalid kernel mode"`, `setup_plan.py:722` checks `(b"lsm\n", b"guarded\n")`, and `install-hearthav.sh:2845` checks `guarded|lsm`. Because every real BPF-LSM installation has `/etc/hearthd/kernel == "guarded\n"` (or legacy `"lsm\n"`), `old_kernel != "bpf"` is **permanently `True`**, bypassing maintenance-lease enforcement on EVERY same-mode `install` (`autonomous/enforce -> autonomous/enforce`, `off/off -> off/off`)!
   - Worse, `setup_core.py:1311` (`monotonic_ok = action == "install" and _is_monotonic_protection_upgrade(uid, cli_args)`) NEVER verifies `start_now and not transactional`. Passing `--no-start` (`start_now=False`) with **zero** `--lease` and **zero** `pkexec` bypasses the armed root installer seal (`lease.key`), executes `switch()` -> `systemctl disable --now hearthd.service` + `systemctl stop hearth-gate.service` + `systemctl stop hearth-recovery.service`, and exits `0` without ever calling `systemctl start` — **permanently stopping live kernel/AV protection without a lease**! Passing `--transaction` likewise stops both daemons and holds them dead for up to 3,600 seconds.
2. **`RC-56` [MEDIUM] — Two Remaining Maintenance-Lease Lifecycle Breakages (`install-hearthav.sh:3985` Headless `--gui` Terminal Fallback & `setup_desktop.py:853` Standalone `--terminal` Update/Mode-Downgrade):**
   - `install-hearthav.sh:3985` gates `CORE_UPDATE_LEASE` issuance on `$USE_GUI -eq 0`, while line `:3992` gates GUI launch on `$USE_GUI -eq 1 && ( -n ${DISPLAY:-} || -n ${WAYLAND_DISPLAY:-} )`. When `./install-hearthav.sh --gui` runs over SSH/headless TTY, line `:3985` skips `CORE_UPDATE_LEASE`, line `:3992` falls into the `else` terminal branch with `HEARTH_NONINTERACTIVE_SUDO=1 --terminal --yes`, `setup_desktop.py:853` skips `mint_maintenance_lease`, and `setup_core.py` hard-aborts.
   - `setup_desktop.py:853` only mints a lease when `action == "remove"`, never when `action == "install"` on an existing install (`os.path.lexists(core.RECEIPT)`). Consequently, standalone `HearthAV-Setup.run --terminal` mode downgrades (`autonomous -> shadow`, `enforce -> shadow`), `cgroup`-kernel updates, and same-mode reinstalls (once `RC-55` is fixed) hard-abort in `setup_core.py` despite interactive `sudo`/`run0`/`doas` authentication.
3. **`RC-57` [MEDIUM] — `setup_bootloader.py` GRUB POSIX `${GRUB_CMDLINE_LINUX:-}` Drops SELinux & Prepending `lsm=` Before `$GRUB_CMDLINE_LINUX` Silently Leaves `bpf` Disabled / Returns False `ALREADY`:**
   - `_references_grub_var()` (`setup_bootloader.py:221`) only matches `$var` and `${var}`, missing standard POSIX `set -u`-safe `${GRUB_CMDLINE_LINUX:-}` / `${GRUB_CMDLINE_LINUX-}`. Live `/bin/sh` evaluation confirms `_edit_grub_bpf_lsm` drops line 1 and emits a duplicate `lsm=lockdown,yama,apparmor,bpf` that overrides and drops SELinux (`quiet lsm=lockdown,yama,selinux splash lsm=lockdown,yama,apparmor,bpf`).
   - `_edit_grub_bpf_lsm()` (`setup_bootloader.py:257-266`) iterates `chains[k]` in source-line order instead of effective shell expansion order. When line 2 prepends `lsm=` before `$GRUB_CMDLINE_LINUX` (`GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="lsm=lockdown,yama,apparmor $GRUB_CMDLINE_LINUX"\n`), line 2 is edited instead of line 1; live `/bin/sh` evaluates to `lsm=lockdown,yama,apparmor,bpf quiet lsm=lockdown,yama,selinux`, leaving the effective last `lsm=` **without `bpf`** (and falsely returning `"ALREADY"` when line 2 already contains `bpf` ahead of `$GRUB_CMDLINE_LINUX`).

---

## 2. Round 5 Root Cause (`RC-51` .. `RC-54`) Re-Verification Status

| Round 5 RC | Orig Sev | `H13` (`87d0bc1`) Status | Live Round 6 Law 5e Evidence |
|---|---|---|---|
| **RC-51** | HIGH | **CLOSED** | Pure-stdlib root lease issuer/verifier: zero root writes/`chmod`/`chown`/`mkstemp`/`os.replace` in `$WORK_DIR`, zero root `sys.path` imports across all 5 root helpers, fail-closed `rc=1` on missing/empty/symlink `$WORK_DIR`, symlink `$out_lease` trap preserves victim `0644`, malformed JSON stdout rejected, shared-store cross-verifier replay rejected, 6-way concurrent `flock` race `1/6` accepts (`L5E_01`, `L5E_02`, `L5E_15` HELD). |
| **RC-52** | HIGH | **PARTIALLY CLOSED** *(new `RC-55`, `RC-56`)* | `RECEIPT` fix, `"update"` lease on `"remove"`, explicit bad `--lease` precedence, `/proc/<ppid>/exe` `pkexec` matrix, `setup_plan.mint_maintenance_lease()` (`0600`, `atexit`, bad action/JSON rejected), GUI no-preissue, and standalone terminal `remove` all verified (`L5E_03`..`L5E_05` HELD). **Two new flaws:** `RC-55` [HIGH] (`old_kernel != "bpf"` permanent lease bypass on real `"guarded"`/`"lsm"` + zero-lease `--no-start` live AV kill, `L5E_06`) and `RC-56` [MEDIUM] (headless `--gui` fallback skips lease + standalone terminal update/downgrade aborts, `L5E_07`). |
| **RC-53** | HIGH | **CLOSED** | Fresh home without `~/.cargo` creates `0700 ~/.cargo` on `offline=False` and hands off cleanly to `offline=True`; uncreated `build.*/cargo` & `build.*/rustup` created `0700` without polluting `~/.cargo`; `install-hearthav.sh:3814` creates `0700` dirs; `0777`/symlink parents, `config.toml`/legacy `config`, dangling symlink `~/.cargo`, and arbitrary paths strictly refused (`L5E_08`, `L5E_09`, `L5E_19` HELD). |
| **RC-54** | MEDIUM | **MOSTLY CLOSED** *(new `RC-57`)* | Multiline, `#`-comment, blank-line, CRLF `/etc/kernel/cmdline` + standard `$var`/`${var}` 2/3-line GRUB chains, overwrites, `\$var`, single quotes & `\\$var` all pass with live `/bin/sh` parity and byte-exact revert (`L5E_10`, `L5E_11` HELD). **New edge (`RC-57` [MEDIUM]):** POSIX `${GRUB_CMDLINE_LINUX:-}` drops SELinux & prepending `lsm=` before `$GRUB_CMDLINE_LINUX` leaves effective last `lsm=` without `bpf` or returns false `ALREADY` (`L5E_12`). |

---

## 3. Programmatic SHA-256 Disjointness Proof (Law 5e)

Verified programmatically in `rt_law5e_audit.py::verify_sha256_disjointness()` against ALL **458** prior digests (checking both section-tagged metadata digests and bare `{id, category, desc}` digests):

| Metric | Value |
|---|---|
| Dev Corpus Items (`setup_corpus.py`) | `334` (`63ad477850bca0e9c635c18ac42cb0b30b203e151ce1d5e03247723cf1f7af78`) |
| Round 1 Law 4 Probes (`rt_law4_report.json`) | `40` (`a0d4194353b2942ff442baa3053c26841337c26b670403ac4e850ffb0806e9a5`) |
| Round 2 Law 5 Probes (`rt_law5_report.json`) | `24` (`14752d46b8b7ca7cdcc3bb67b536ed157192f62edd217177446ab2c5f5a4705c`) |
| Round 3 Law 5b Probes (`rt_law5b_report.json`) | `20` (`b5e768327b5ce8a7628669af1210887cbe853dede71a46ca97525f30b361f13b`) |
| Round 4 Law 5c Probes (`rt_law5c_report.json`) | `20` (`7007f9e85382017f4b95f29f6f2a958a27b1c5bfa1f6d50ca7df2d5fbdebb341`) |
| Round 5 Law 5d Probes (`rt_law5d_report.json`) | `20` (`aff25d4375aaef6bd378dc866932da6f0fdc3bf9d4b4c2e9cd492e6f8edf1974`) |
| **Total Prior Digests Checked** | **`458`** |
| Round 6 Law 5e Probes (`rt_law5e_audit.py`) | `20` |
| Round 6 Suite SHA-256 | `ea09ce954bc56a36505eff019b2f7514ca9a72ad55401ab8b7b70e1a789767e3` |
| **SHA-256 Overlap (Corpus / RT1 / RT2 / RT3 / RT4 / RT5)** | **`0` / `0` / `0` / `0` / `0` / `0` (Total: `0`)** |
| **Internal Duplicates** | **`0`** |

---

## 4. Complete Round 6 Linux 6.8 KVM VM Probe Results (`rt_law5e_report.json`)

- **Total Probes:** `20` (`17 HELD`, `3 BROKEN`, `0 HARNESS_ERR`)
- **Total Wall Time in KVM:** `1,485.40 ms`

| Probe ID | Category | Result | RC | Severity | Time (ms) | Key Live Evidence (Linux 6.8 KVM) |
|---|---|---|---|---|---|---|
| `L5E_01_RC51_ROOT_LEASE_STDOUT_AND_ZERO_WORK_DIR_WRITES_REVERIFY` | selfprotect | **HELD** | NONE | INFO | 6.3 | 0 root write/chmod/chown ops in `WORK_DIR`; 0 root `sys.path` imports across all 5 root helpers; missing/empty/symlink `WORK_DIR` all `rc=1` |
| `L5E_02_RC51_LEASE_ROUNDTRIP_SYMLINK_TRAP_MALFORMED_AND_REPLAY` | selfprotect | **HELD** | NONE | INFO | 483.8 | Pure-stdlib JSON -> `0600` atomic write -> verifier `[0,0,'0o600',0,1,False]` & `setup_core` `[0,0,True,False,1]`; symlink trap preserves victim `0644`; 5/5 malformed JSON rejected |
| `L5E_03_RC52_SETUP_CORE_RECEIPT_ACTIONS_AND_EXPLICIT_LEASE_GATE` | selfprotect | **HELD** | NONE | INFO | 2.6 | `RECEIPT` (not `DESKTOP`); `"update"` accepted on `"remove"` & replay rejected; `"uninstall"`/`"purge"` rejected on `"install"`; expired/forged rejected before bypasses |
| `L5E_04_RC52_PKEXEC_PARENT_VERIFICATION_MATRIX` | selfprotect | **HELD** | NONE | INFO | 32.0 | Live self/bash forged `PKEXEC_UID` `False`; `ppid<=1` & mismatched UIDs `False`; 7/7 fake/non-root/group-writable/symlink/deleted pkexec `False`; 3/3 root `0755`/`4755` `True` |
| `L5E_05_RC52_MINT_MAINTENANCE_LEASE_AND_GUI_NO_PREISSUE_REVERIFY` | selfprotect | **HELD** | NONE | INFO | 24.2 | Pure-stdlib `_MINT_LEASE_PY` -> `0600` valid lease + replay rejected + `atexit` cleanup; bad actions/auth/JSON rejected; standalone `remove` wired; GUI no-preissue vs terminal lease |
| `L5E_06_RC55_MONOTONIC_UPGRADE_GUARDED_KERNEL_BYPASS_AND_NO_START_KILL` | selfprotect | **BROKEN** | RC-55 | HIGH | 3.2 | Real kernel modes `"guarded"`/`"lsm"` (never `"bpf"`) ALWAYS return `True` on same-mode `autonomous/enforce` & `off/off`; `--no-start` unchecked -> `disable --now hearthd` + `stop hearth-gate` with zero `start`! |
| `L5E_07_RC56_HEADLESS_GUI_FALLBACK_AND_STANDALONE_TERMINAL_UPDATE_BREAKAGE` | selfprotect | **BROKEN** | RC-56 | MEDIUM | 3.3 | Headless `--gui` (`DISPLAY=""`) skips `CORE_UPDATE_LEASE` & enters terminal branch with `HEARTH_NONINTERACTIVE_SUDO=1`; standalone `--terminal` `install` (`autonomous->shadow`) emits 0 `--lease` & aborts |
| `L5E_08_RC53_FRESH_HOME_AND_RUSTUP_BOOTSTRAP_CARGO_HOME_REVERIFY` | selfprotect | **HELD** | NONE | INFO | 3.0 | Fresh home creates `0700 ~/.cargo` (`offline=False`) accepted by `offline=True`; `build.*/cargo` & `build.*/rustup` created `0700` without polluting `~/.cargo`; installer has `mkdir -p -m 0700` |
| `L5E_09_RC53_ENSURE_PRIVATE_CARGO_HOME_SECURITY_BOUNDARY` | selfprotect | **HELD** | NONE | INFO | 2.3 | `0777` & symlink parents refused (0 dirs created); `config.toml` & legacy `config` blocked; dangling symlink `~/.cargo` blocked untouched; 4/4 arbitrary paths never created |
| `L5E_10_RC54_CMDLINE_MULTILINE_COMMENTS_CRLF_AND_REVERT_REVERIFY` | bootloader | **HELD** | NONE | INFO | 0.2 | 4/4 multiline/`#`-comment/CRLF/comments-only cases preserve SELinux, `ALREADY` on re-run, & byte-exact revert; preexisting `ALREADY`; unclosed quote raises `ValueError` |
| `L5E_11_RC54_GRUB_SELF_REF_CHAINS_OVERWRITE_AND_ESCAPING_REVERIFY` | bootloader | **HELD** | NONE | INFO | 3.9 | 7/7 GRUB `$var`/`${var}` 2/3-line chains, overwrite, `\$var`, `'...'`, `\\$var` pass live `/bin/sh` parity, `ALREADY` & byte-exact revert |
| `L5E_12_RC57_GRUB_POSIX_DEFAULT_EXPANSION_AND_PREPEND_ORDER_BUG` | bootloader | **BROKEN** | RC-57 | MEDIUM | 1.3 | `${GRUB_CMDLINE_LINUX:-}` drops SELinux in `/bin/sh`; `lsm=apparmor $GRUB_CMDLINE_LINUX` leaves effective last `lsm=` missing `bpf` (and returns false `ALREADY` when line 2 has `bpf`) |
| `L5E_13_CROSS_LAYER_ANCHORS_SERVICE_BPF_AND_LINUX_68_BTF` | kernel_ebpf | **HELD** | NONE | INFO | 131.1 | `anchors.rs` UPG/hardlink/seal pinning + `service.rs` allowlist + `self.bpf.c` + live Linux 6.8 BTF `{mkdir:3, mknod:4, removexattr:3, setattr:2, setxattr:6}` verified |
| `L5E_14_CROSS_LAYER_P0_REEXEC_MANIFEST_SEAL_AND_RECEIPT_REMOVAL` | selfprotect | **HELD** | NONE | INFO | 51.0 | Unset `TZ` preserved; forced `_HEARTH_REEXEC_P=1` + exported `exit()`/`command()` killed (`rc=-9`, 0 exec); symlink `APP_DIR`/`__pycache__`/receipt prefix all blocked preserving `.ssh` |
| `L5E_15_CROSS_LAYER_RUN0_AND_NONCE_CONCURRENCY_REVERIFY` | platform | **HELD** | NONE | INFO | 88.8 | 6/6 `run0` cgroup checks (`run-r`/`run-p` accepted; `p0`/PID=0/`user.slice`/non-root rejected); 6-way concurrent `flock` race on new pure-stdlib verifier: `[1,0,1,1,1,1]` (`1/6` accepts) |
| `L5E_16_CROSS_LAYER_BUILD_CORE_ANCESTOR_AND_TARGET_QUARANTINE` | selfprotect | **HELD** | NONE | INFO | 2.9 | Ancestor `.cargo/config{.toml}` & symlink `ws/.cargo` blocked; hostile env vars stripped; 0 raw `cargo fetch`; bad `--target` rejected |
| `L5E_17_BENIGN_TWIN_UNSEEN_DISTRO_BATTERY_AND_TUI_MATRIX` | platform | **HELD** | NONE | INFO | 3.8 | 7/7 unseen distros (Rocky 9.5 `dnf-el9`, Garuda `pacman`, Nobara 41 `dnf`, Mint 22.1 `apt`, Silverblue/NixOS `atomic`, Slackware `unsupported`); 2-bat+30 HID PSU `dc-low-battery` (`15%`); CJK/BiDi/ANSI clean |
| `L5E_18_BENIGN_TWIN_CLEAN_E2E_PURE_STDLIB_LEASE_AND_SEAL_CYCLE` | selfprotect | **HELD** | NONE | INFO | 274.5 | Clean E2E seal (`0`) -> verify (`0`) -> pure-stdlib lease (`0,0,0`) -> `update`-on-`remove` (`True,False`) -> receipt removal (`2` files) preserving `~/Documents/2026-budget.csv` & `~/.ssh/config` |
| `L5E_19_BENIGN_TWIN_FRESH_HOME_FETCH_THEN_OFFLINE_AND_BOOTLOADER_ROUNDTRIP` | bootloader | **HELD** | NONE | INFO | 1.6 | Fresh home online->offline `0700 ~/.cargo` handoff + Fedora 41 GRUB / Arch multiline cmdline / BLS entry byte-exact round-trips |
| `L5E_20_BENIGN_TWIN_SYNTAX_LOC_BUDGET_GENDOCS_AND_ISOLATED_IMPORTS` | hygiene | **HELD** | NONE | INFO | 363.8 | `bash -n` (`0`), `bash`/`bash -p` re-exec hygiene OK, `setup_desktop.py == 1,996 <= 2,000` LOC (all `setup/*.py <= 2,000`), 8/8 `-IB` imports OK (host `gen_docs.py --check` also `EXIT 0`) |

---

## 5. Numbered New Root Causes (`RC-55` .. `RC-57`) & Remediation Guidance

### RC-55 [HIGH] — `setup_core.py::_is_monotonic_protection_upgrade()` Permanent Lease Bypass on ALL Real BPF-LSM Installations (`old_kernel != "bpf"` vs Real `"guarded"`/`"lsm"`) + Zero-Lease Live Daemon Kill via `--no-start` / `--transaction`
- **Locations:** `HearthAV/src/setup/setup_core.py:847,941-944,1216-1246,1285-1288,1310-1317` (cross-referenced with `HearthAV/core/bins/hearthd/src/service.rs:1184-1192`, `HearthAV/src/setup/setup_plan.py:722`, `install-hearthav.sh:2845`)
- **Probe:** `L5E_06_RC55_MONOTONIC_UPGRADE_GUARDED_KERNEL_BYPASS_AND_NO_START_KILL`
- **Mechanism:**
  1. **Permanent same-mode lease bypass on every real BPF-LSM host:** `setup_core.py:847` writes `files[CONFIG/"kernel"] = b"guarded\n" if "bpf" in modes else b"cgroup\n"`, `service.rs:1184-1192` ONLY accepts `"lsm" | "guarded"`, `"cgroup"`, `"firewall"` (rejecting `"bpf"` with `Err("invalid kernel mode")`), `setup_plan.py:722` checks `(b"lsm\n", b"guarded\n")`, and `install-hearthav.sh:2845` greps `guarded|lsm`. Yet `setup_core.py:1241-1243` checks `if "bpf" in live_lsms and old_kernel != "bpf": return True`! Because no real installation ever writes `"bpf"` to `/etc/hearthd/kernel`, `old_kernel` is `"guarded"` (or legacy `"lsm"`), so `_is_monotonic_protection_upgrade()` returns **`True`** for EVERY same-mode `install` (`autonomous/enforce -> autonomous/enforce`, `off/off -> off/off`) on 100% of BPF-LSM systems — defeating maintenance-lease enforcement!
  2. **Zero-lease live AV disarm via `--no-start` (and `--transaction`):** `setup_core.py:1311` computes `monotonic_ok = action == "install" and _is_monotonic_protection_upgrade(uid, cli_args)` without checking `start_now and not transactional`. When called with `--no-start` (`start_now=False`) and **zero** `--lease` / **zero** `pkexec`, `change(..., start=False)` skips line `:868` (`if start and files == previous ...`), enters `switch()`, executes `systemctl disable --now hearthd.service` (`:941`) and `systemctl stop hearth-gate.service` (`:943`), and then calls `publish_ready(..., active=False)` (`:900`), leaving both `hearthd.service` and `hearth-gate.service` **stopped** (live KVM trace confirmed `["disable", "--now", "hearthd.service"]`, `["stop", "hearth-gate.service"]`, `["stop", "hearth-recovery.service"]`, `["enable", "hearthd.service"]` — zero `start` calls!). Similarly, `--transaction` sets `start=False` (`:867`), stops both daemons, and holds them dead for up to 3,600 seconds (`:758`).
- **Remediation:**
  1. In `_is_monotonic_protection_upgrade()` (`setup_core.py:1241-1243`), open `kernel_cfg` safely (`O_NOFOLLOW`) and treat `"guarded"` as already at maximum BPF LSM protection (i.e., `if "bpf" in live_lsms and old_kernel not in ("guarded",):` — or `not in ("lsm", "guarded")` if legacy `lsm -> guarded` should require a lease; strictly reject `"guarded"` as `False` on same-mode calls, and update `test_hearthsetup_v1.py` to test real `"guarded\n"`, `"lsm\n"`, and `"cgroup\n"` values!).
  2. In `setup_core.py:1311`, gate `monotonic_ok` strictly on live immediate activation:
     ```python
     monotonic_ok = (
         action == "install"
         and start_now
         and not transactional
         and _is_monotonic_protection_upgrade(uid, cli_args)
     )
     ```
     (Post-reboot `--finish-activation` in `setup_desktop.py:1669` calls `admin_core(guide, True, options.wall, options.gate)` with `start=True, transactional=False`, so it continues working cleanly while `--no-start` and `--transaction` can never stop live protection without a lease or `pkexec`!)

### RC-56 [MEDIUM] — Two Remaining Maintenance-Lease Lifecycle Breakages (`install-hearthav.sh:3985` Headless `--gui` Fallback & `setup_desktop.py:853` Standalone `--terminal` Update/Mode-Downgrade)
- **Locations:** `install-hearthav.sh:3985-3999`, `HearthAV/src/setup/setup_desktop.py:852-856`
- **Probe:** `L5E_07_RC56_HEADLESS_GUI_FALLBACK_AND_STANDALONE_TERMINAL_UPDATE_BREAKAGE`
- **Mechanism:**
  1. **Headless `--gui` fallback skips lease (`install-hearthav.sh:3985-3999`):** Line `:3985` issues `CORE_UPDATE_LEASE` only when `$USE_GUI -eq 0`, whereas line `:3992` launches GUI mode only when `$USE_GUI -eq 1 && ( -n ${DISPLAY:-} || -n ${WAYLAND_DISPLAY:-} )`. Running `./install-hearthav.sh --gui` on a headless TTY/SSH session (`DISPLAY=""`, `WAYLAND_DISPLAY=""`) skips `CORE_UPDATE_LEASE` and falls into the `else` terminal branch (`:3996-3998`) with `HEARTH_NONINTERACTIVE_SUDO=1 --terminal --yes` (which also disables `setup_desktop.py:853`'s `mint_maintenance_lease`), causing `setup_core.py` to hard-abort on core-disable updates or non-upgrade installs.
  2. **Standalone `HearthAV-Setup.run --terminal` updates/mode-downgrades abort (`setup_desktop.py:853`):** `admin_core()` only calls `setup_plan.mint_maintenance_lease()` when `action == "remove"`, never when `action == "install"` on an existing install (`os.path.lexists(core.RECEIPT)`). Running standalone `HearthAV-Setup.run --terminal --unified --wall shadow` (e.g., dialing back `autonomous -> shadow`), updating on a `cgroup` kernel, or reinstalling same-mode (once `RC-55` is closed) passes zero `--lease` to `setup_core.py` under `sudo`/`run0`/`doas` (`pkexec_verified=False`, `monotonic_ok=False`), causing an unconditional abort (`"Maintenance lease required while root installer seal is armed."`).
- **Remediation:**
  1. In `install-hearthav.sh:3985-3999`, move the `CORE_UPDATE_LEASE` issuance block **inside** the `else` (terminal execution) branch so it fires whenever terminal mode actually runs (including headless `--gui` fallback), while GUI sessions with `DISPLAY`/`WAYLAND_DISPLAY` still never pre-issue a stale 120s lease.
  2. In `setup_desktop.py:853`, mint an `"uninstall"` lease for `action == "remove"` AND an `"update"` lease for `action == "install"` when `os.path.lexists(core.RECEIPT)` (still gated on `not lease_env and not guide.ui and os.path.lexists("/var/lib/hearthav-installer-seal/lease.key") and subprocess.run is _REAL_SUBPROCESS_RUN and os.environ.get("HEARTH_NONINTERACTIVE_SUDO") != "1"` — and skip minting during `finish_post_reboot_activation` if desired or allow clean single-auth upgrade; also unlink `minted_lease` cleanly if `core.begin_transaction` raises!). Note: `setup_desktop.py` is currently at `1,996` LOC (`4` lines below the `2,000` LOC budget), so keep the helper logic in `setup_plan.py`!

### RC-57 [MEDIUM] — `setup_bootloader.py` GRUB POSIX `${GRUB_CMDLINE_LINUX:-}` Drops SELinux & Prepending `lsm=` Before `$GRUB_CMDLINE_LINUX` Silently Leaves `bpf` Disabled / Returns False `ALREADY`
- **Locations:** `HearthAV/src/setup/setup_bootloader.py:217-229,257-274`
- **Probe:** `L5E_12_RC57_GRUB_POSIX_DEFAULT_EXPANSION_AND_PREPEND_ORDER_BUG`
- **Mechanism:**
  1. **POSIX `${GRUB_CMDLINE_LINUX:-}` / `${GRUB_CMDLINE_LINUX-}` missed (`setup_bootloader.py:221`):** `_references_grub_var()` only matches exact `$var` or `${var}`, missing POSIX default/alternate forms like `${GRUB_CMDLINE_LINUX:-}` and `${GRUB_CMDLINE_LINUX-}` commonly used under `set -u`. `_grub_effective_assigns()` discards line 1 and appends a second `lsm=lockdown,yama,apparmor,bpf` to line 2; live `/bin/sh` evaluates to `quiet lsm=lockdown,yama,selinux splash lsm=lockdown,yama,apparmor,bpf`, dropping SELinux.
  2. **Prepend-before-self-reference ordering inversion (`setup_bootloader.py:257-266`):** `_edit_grub_bpf_lsm()` iterates `chains[k]` in source-line order `[line1, line2]` rather than effective shell-expanded token order. When line 2 places `$GRUB_CMDLINE_LINUX` *after* its own `lsm=` token (`GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="lsm=lockdown,yama,apparmor $GRUB_CMDLINE_LINUX"\n`), live `/bin/sh` expands line 1's `lsm=lockdown,yama,selinux` **last**, yet `_edit_grub_bpf_lsm` edits line 2 (`lsm=lockdown,yama,apparmor,bpf $GRUB_CMDLINE_LINUX`), leaving the effective last `lsm=` **without `bpf`**! Likewise, if line 2 already has `lsm=lockdown,yama,apparmor,bpf $GRUB_CMDLINE_LINUX`, `_edit_grub_bpf_lsm` falsely returns `"ALREADY"` even though Linux boots without `bpf`.
- **Remediation:**
  1. Extend `_references_grub_var()` (`:221`) to recognize POSIX parameter expansion suffixes on `var_name` (e.g., `\$\{var_name(?::?[-+?][^}]*)?\}` — or match `\$\{var_name(?::?[-+][^}]*)?\}` for default/alternate expansion while failing closed on destructive stripping forms `#`/`%`).
  2. When expanding a self-referencing chain `chains[k]` in `_edit_grub_bpf_lsm()`, recursively substitute each unescaped `$k`/`${k...}` span with the prior entry's expanded token list in actual positional order (or compute effective token order by splitting each line's spans around its `$k` reference position: `before_ref_tokens + prev_expanded_tokens + after_ref_tokens`) so `combined_lsm[-1]` ALWAYS identifies the exact last effective `lsm=` token evaluated by POSIX `/bin/sh`!

---

## 6. Production File Integrity Proof (Read-Only Guarantee)

Exact output of `git diff --name-only`:

```text
(empty — zero modified tracked or production files)
```

Exact output of `git status --short`:

```text
?? research/hearthsetup_v1/redteam/RT_LAW5E_AUDIT_REPORT.md
?? research/hearthsetup_v1/redteam/rt_law5e_audit.py
?? research/hearthsetup_v1/redteam/rt_law5e_report.json
```

Only the three designated Round 6 Law 5e audit artifacts under `research/hearthsetup_v1/redteam/` were created; all production files (`HearthAV/`, `install-hearthav.sh`, `README.md`), corpus/state files, and all prior immutable audit artifacts (`rt_law4_*`, `rt_law5_*`, `rt_law5b_*`, `rt_law5c_*`, `rt_law5d_*`) remain 100% untouched.
