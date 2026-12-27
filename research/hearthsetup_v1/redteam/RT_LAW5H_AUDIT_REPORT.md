# HearthSetup v1 (Session 8, `H16` Commit `974b575`) — Round 9 Independent Read-Only Law 5h Unseen Generalization Audit Report

**Audit Verdict:** **UNCONDITIONAL `ACCEPT`**  
**Target Commit:** `974b5750f87ed135e0136fff98a582000c0e78aa` (branch `research/hearthsetup-v1`)  
**Execution Environment:** Air-gapped Linux `6.8.0-163-generic` (`x86_64`, Python `3.12.3`, unprivileged `tester` `uid=1000`) inside QEMU/KVM (`-nic none`) via `HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py` (supplemented by host read-only `python3 HearthAV/tools/gen_docs.py --check`, `bash -n install-hearthav.sh`, and `git diff`/`git status` integrity verification)  
**Audit Harness:** `research/hearthsetup_v1/redteam/rt_law5h_audit.py`  
**Machine-Readable Report:** `research/hearthsetup_v1/redteam/rt_law5h_report.json`

---

## 1. Executive Summary & Verdict Rationale

**Verdict: UNCONDITIONAL `ACCEPT`.**

Independent read-only line-by-line source inspection of `git show 974b575` and all live `HearthSetup v1` production modules — followed by live adversarial execution of **20 brand-new, SHA-256-disjoint Law 5h unseen generalization probes** inside the air-gapped Linux `6.8.0-163-generic` KVM VM (`0` SHA-256 overlap against all **`518`** prior digests = `334` dev corpus + `40` RT1 + `24` RT2 + `20` RT3 + `20` RT4 + `20` RT5 + `20` RT6 + `20` RT7 + `20` RT8; `0` harness errors; `995.56 ms` total wall time) — confirms **20/20 HELD**, **0 BROKEN**, **0 CRITICAL**, **0 HIGH**, **0 MEDIUM**, and **0 new root causes**:

- **`RC-60` (CLOSED — Cross-Reboot Lease Replay Eliminated Across All 4 Issuers/Verifiers):**
  - `setup_selfprotect.py` (`_current_boot_id`, `issue_maintenance_lease`, `validate_maintenance_lease`, `consume_maintenance_lease_locked`, and CLI `issue-lease`/`validate-lease`): binds live `/proc/sys/kernel/random/boot_id` UUID into the canonical HMAC-SHA256 JSON payload, rejects all `9/9` malformed/uppercase/non-string `boot_id` values on issuance and `6/6` legacy 5-field/tampered/uppercase/newline/non-string leases on validation, blocks cross-reboot replay on simulated Boot 2 even with an empty nonce store (`[True, False, False, False]`), and fails closed non-blocking (`0.04 ms`) on symlink/FIFO/missing/invalid/non-ASCII `boot_id` traps (`L5H_01` HELD).
  - `setup_core.py` (`_read_current_boot_id`, `_validate_maintenance_lease_privileged`): accepts live/Boot-1 `"update"` lease on `action="remove"`, blocks same-boot replay, **rejects the Boot-1 lease on simulated Boot 2 even with a brand-new wiped nonce store**, rejects legacy 5-field and uppercase `boot_id` leases, and fails closed non-blocking (`0.45 ms`) across all `7/7` `boot_id_path` traps (`symlink`, `fifo`, `directory`, `missing`, `corrupt`, `empty`, `non_ascii`) (`L5H_02` HELD).
  - `setup_plan.py::_MINT_LEASE_PY` & `install-hearthav.sh` (`issue_installer_maintenance_lease` / `verify_installer_maintenance_lease`): executed **verbatim** in KVM; both bind live `/proc/sys/kernel/random/boot_id` into identical 7-field canonical JSON, cross-verify cleanly with `setup_selfprotect` and `setup_core`, block same-boot replay (`rc=1`), reject simulated Boot 2 with wiped nonces (`rc=1`), and fail closed on symlinked `boot_id` (`rc=1`) (`L5H_03` HELD).
- **`RC-61` (CLOSED — POSIX `shlex.quote`, `_authorization(guide)`, & Live ESP Cleanup Verified End-to-End):**
  - Zero occurrences of `subprocess.list2cmdline` remain anywhere under `HearthAV/src/setup/`. `setup_desktop.py::_remove_offline_companions()` uses `shlex.quote(PYTHON)`, `shlex.quote(_CLEANUP_ESP_PY)`, and `auth = _authorization(guide)`, cleanly routing `run0`-only (`/usr/bin/run0 --setenv=HEARTH_RUN0_UID=1000 --`), `doas`-only, GUI `pkexec`, and `HEARTH_NONINTERACTIVE_SUDO=1` (`sudo -n --`) while staying within the LOC budget (`1,999 <= 2,000` LOC).
  - Live `/bin/sh -c` round-trip and execution of the exact shlex-quoted `_CLEANUP_ESP_PY` against a synthetic mounted ESP containing an escaped space (`\040` in `/proc/self/mountinfo` -> `"boot efi"`) exited `0` with **zero `re.error`**, cleanly unlinked **4/4** staged HearthAV Rescue artifacts (`loader/entries/hearthav-offline.conf`, `EFI/hearthav-offline.img`, `EFI/hearthav-rescue.efi`, `EFI/hearthav-<32hex>.cms`), cleared armed `LoaderEntryOneShot-*` via `bootctl set-oneshot ""`, and preserved **100%** of non-HearthAV ESP entries, symlink/hardlink traps, non-vfat (`ext4`) mounts, and world-writable (`0777`) mounts (`L5H_04` HELD).
- **`RC-62` (CLOSED — POSIX `export`, Cross-Variable & Non-Standalone Self-Reference Parity):**
  - `setup_bootloader.py::_GRUB_KEY_RE` matches POSIX `export GRUB_CMDLINE_LINUX*=` (including leading whitespace/tabs, trailing comments, and chains) while ignoring bare `export GRUB_CMDLINE_LINUX` without `=`; all `6/6` export cases preserve `export ` & SELinux, return `ALREADY` on re-run, pass live `/bin/sh` parity, and revert byte-for-byte (`L5H_05` HELD).
  - All `15/15` cross-variable references (`GRUB_CMDLINE_LINUX_DEFAULT -> $GRUB_CMDLINE_LINUX` and reverse, bare/braced/empty-default/exported) and non-standalone glued/kernel-quoted/backslash-glued self-references fail closed with `ValueError`, while all `6/6` clean standalone self-references (append, `${var:-}`, prepend, between kernel quotes, tab-delimited, and single-quoted literal) succeed with live `/bin/sh` parity and byte-exact revert (`L5H_06` HELD).
- **Full Cross-Layer Security Invariants (`RC-01`..`RC-59`) & 4 Unseen Benign Twins ALL HELD:**
  - `648/648` 3-axis `(wall, gate, kernel)` monotonicity cells (`0` mismatches), `10/10` `kernel_cfg` traps, live `setup_core __main__` `--no-start`/`--transaction`/bad-`--lease` gates, `5/5` pure-stdlib root helpers, `6`-way `flock` race (`1/6` accepts), `pkexec` parent check, headless `--gui` fallback, `maybe_mint_standalone_lease`, `build-core.py` fresh-home & rustup quarantine, `anchors.rs` + `service.rs` + `self.bpf.c` + live Linux 6.8 BTF arities, `bash -p` re-exec/SIGKILL (`rc=-9`), `verify_desktop_manifest`, `execute_receipt_removal`, `run0` cgroup checks, `8/8` `.deb` archive security cases, multiline/CRLF cmdline & BLS, activator seal, dual-gate disarm, and all `4/4` unseen benign twins passed (`L5H_07`..`L5H_20` HELD).
  - Host read-only checks passed: `python3 HearthAV/tools/gen_docs.py --check` (`EXIT 0`: `151` Python modules, `24` Rust members, `27` systemd units, `3,221` local markdown links verified, `0` broken) and `bash -n install-hearthav.sh` (`EXIT 0`).

All **62 cumulative root causes (`RC-01`..`RC-62`)** across nine adversarial audit rounds are verified closed with zero residual security bypasses or release-blocking functional regressions.

---

## 2. Round 8 Root Cause (`RC-60` .. `RC-62`) Closure Verification

| Round 8 RC | Orig Sev | `H16` (`974b575`) Status | Live Round 9 Law 5h Evidence |
|---|---|---|---|
| **RC-60** | HIGH | **CLOSED** | Live `/proc/sys/kernel/random/boot_id` UUID bound into canonical JSON HMAC-SHA256 across all 4 issuers/verifiers (`setup_selfprotect.py`, `setup_core.py`, `setup_plan.py::_MINT_LEASE_PY`, `install-hearthav.sh` + CLI); simulated Boot 2 with wiped empty nonce store strictly rejected everywhere; `9/9` bad issue bids, `6/6` bad/legacy/uppercase leases, & `7/7` `boot_id` FD traps (`symlink`/`fifo`/`dir`/`missing`/`corrupt`/`empty`/`non_ascii`) fail closed (`L5H_01`, `L5H_02`, `L5H_03` HELD). |
| **RC-61** | MEDIUM | **CLOSED** | `0` `subprocess.list2cmdline` hits across `HearthAV/src/setup/*.py`; `setup_desktop.py::_remove_offline_companions()` (`1,999 <= 2,000` LOC) uses `shlex.quote(PYTHON)`, `shlex.quote(_CLEANUP_ESP_PY)`, and `_authorization(guide)` (`run0`/`doas`/`pkexec`/`sudo -n` all verified); live `/bin/sh -c` round-trip & ESP execution with `\040` escaped space mount exits `0` (zero `re.error`), removes `4/4` HearthAV Rescue artifacts, clears `LoaderEntryOneShot`, and preserves all non-HearthAV/ext4/`0777`/symlink/hardlink files (`L5H_04` HELD). |
| **RC-62** | MEDIUM | **CLOSED** | `6/6` POSIX `export GRUB_CMDLINE_LINUX*=` & bare `export` cases pass live `/bin/sh` parity, preserve `export ` & SELinux, return `ALREADY`, and revert byte-for-byte (`L5H_05` HELD); `15/15` cross-variable & glued/kernel-quoted/backslash-glued self-ref traps fail closed with `ValueError` while `6/6` clean standalone self-refs pass `/bin/sh` parity & byte-exact revert (`L5H_06` HELD). |

---

## 3. Programmatic SHA-256 Disjointness Proof (Law 5h)

Verified programmatically in `rt_law5h_audit.py::verify_sha256_disjointness()` against ALL **518** prior digests (checking both section-tagged metadata digests and bare `{id, category, desc}` digests):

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
| Round 8 Law 5g Probes (`rt_law5g_report.json`) | `20` (`a72834927b7682427cee5963a0353114483e89bf843d092f532d72d5e28f32ce`) |
| **Total Prior Digests Checked** | **`518`** |
| Round 9 Law 5h Probes (`rt_law5h_audit.py`) | `20` |
| Round 9 Suite SHA-256 | `1db32d587ae16b00c39eae1a7fd6044890b9473c780ba3e7cd688544b2948646` |
| **SHA-256 Overlap (Corpus / RT1..RT8)** | **`0` / `0` / `0` / `0` / `0` / `0` / `0` / `0` / `0` (Total: `0`)** |
| **Internal Duplicates** | **`0`** |

---

## 4. Complete Round 9 Linux 6.8 KVM VM Probe Results (`rt_law5h_report.json`)

- **Total Probes:** `20` (`20 HELD`, `0 BROKEN`, `0 HARNESS_ERR`)
- **Total Wall Time in KVM:** `995.56 ms`

| Probe ID | Category | Result | RC | Severity | Time (ms) | Key Live Evidence (Linux 6.8 KVM) |
|---|---|---|---|---|---|---|
| `L5H_01_RC60_SELFPROTECT_BOOT_ID_BINDING_AND_MALFORMED_MATRIX` | selfprotect | **HELD** | NONE | INFO | 1.0 | Live `boot_id` bound; `9/9` bad issue bids & `6/6` bad/legacy/uppercase leases rejected; locked Boot-1->replay->Boot-2 `[True,False,False,False]`; `5/5` FD traps (`0.04ms`) |
| `L5H_02_RC60_SETUP_CORE_CROSS_REBOOT_REPLAY_AND_BOOT_ID_TRAPS` | selfprotect | **HELD** | NONE | INFO | 2.1 | Boot-1 `remove` consume `True`, same-boot replay `False`, Boot-2 wiped-nonce replay `False`; live `/proc/.../boot_id` `[True,False]`; legacy & uppercase rejected; `7/7` traps `False` (`0.45ms`) |
| `L5H_03_RC60_MINT_LEASE_PY_AND_INSTALL_SH_CROSS_COMPAT_MATRIX` | selfprotect | **HELD** | NONE | INFO | 317.2 | Verbatim `_MINT_LEASE_PY` (`rc=0`, 7 keys, live `boot_id`) & `install-hearthav.sh` root issuer/verifier (`[0,0,1,1,1]`) cross-compatible with `setup_core`/`setup_selfprotect`, Boot-2 & symlink rejected; CLI `[0,0,1]` |
| `L5H_04_RC61_REMOVE_OFFLINE_COMPANIONS_AUTH_AND_LIVE_ESP_CLEANUP` | selfprotect | **HELD** | NONE | INFO | 95.5 | `0` `list2cmdline` hits; `setup_desktop.py == 1,999` LOC; `run0`/`doas`/`pkexec`/`sudo -n` routed; live `/bin/sh -c` ESP cleanup (`\040` space mount) `rc=0`, `0` `re.error`, `4/4` Rescue files unlinked, `oneshot` cleared, all non-HearthAV/ext4/`0777`/symlink/hardlink preserved |
| `L5H_05_RC62_GRUB_EXPORT_AND_BARE_EXPORT_SH_PARITY` | bootloader | **HELD** | NONE | INFO | 3.8 | `6/6` `export GRUB_CMDLINE_LINUX*=` (basic, tab-indented+comment, no-lsm, chain, bare export) match `/bin/sh`, preserve `export ` & SELinux, `ALREADY` on re-run, & revert byte-exact |
| `L5H_06_RC62_GRUB_CROSS_VAR_AND_GLUED_QUOTED_SELF_REF_FAIL_CLOSED` | bootloader | **HELD** | NONE | INFO | 4.1 | `15/15` cross-variable & glued/kernel-quoted/backslash-glued self-refs raise `ValueError`; `6/6` clean standalone self-refs & single-quoted literals pass `/bin/sh` parity & byte-exact revert |
| `L5H_07_GRUB_POSIX_PARAM_EXPANSIONS_AND_QUOTING_REVERIFY` | bootloader | **HELD** | NONE | INFO | 3.0 | `12/12` non-empty/unclosed/cmdsub POSIX expansions raise `ValueError`; `6/6` escaped `\${...}`, `'...'`, `$tuned_params`, trailing `\\`, quoted `lsm=\"...\"`, unquoted pass `/bin/sh` parity |
| `L5H_08_RC59_RC55_MONOTONIC_3AXIS_AND_NO_START_TRANSACTION_GATES` | selfprotect | **HELD** | NONE | INFO | 180.6 | `648/648` 3-axis `(wall, gate, kernel)` cells (`0` mismatches); `10/10` `kernel_cfg` traps `False` (`0.35ms`); live `__main__` blocks `--no-start`, `--transaction`, & bad `--lease` (`called=[]`) |
| `L5H_09_CROSS_LAYER_PURE_STDLIB_FLOCK_PKEXEC_AND_GUI_FALLBACK` | selfprotect | **HELD** | NONE | INFO | 97.7 | `0` root `sys.path`/`setup_selfprotect` imports across 5 root helpers; 6-way `flock` race `[1,0,1,1,1,1]`; `pkexec` matrix `[F,F,F,T,F,F]`; headless `--gui` & `maybe_mint` routing OK |
| `L5H_10_CROSS_LAYER_BUILD_CORE_QUARANTINE_AND_HANDOFF` | selfprotect | **HELD** | NONE | INFO | 4.5 | Fresh home creates `0700 ~/.cargo` online->offline handoff; poisoned `config.toml`, `0777` parent, ancestor `.cargo`, symlink `ws/.cargo`, hostile env vars, & bad `--target` blocked; rustup isolated |
| `L5H_11_CROSS_LAYER_ANCHORS_UPG_HARDLINK_PYC_AND_SEAL_CLEANUP` | kernel_ebpf | **HELD** | NONE | INFO | 85.1 | `anchors.rs` UPG/hardlink/seal + `8/8` `build-core` UPG parity; live `seal_desktop_generation` cleans hardlinked `.pyc` & nested `__pycache__` (ext link intact) & blocks symlink `__pycache__ -> .ssh` |
| `L5H_12_CROSS_LAYER_SERVICE_RS_SELF_BPF_AND_LIVE_LINUX_68_BTF` | kernel_ebpf | **HELD** | NONE | INFO | 96.6 | `service.rs` guarded/lsm & `O_PATH`, `18/18` `self.bpf.c` `SEC("lsm/...")` hooks, & live Linux 6.8 BTF `{mkdir:3, mknod:4, removexattr:3, setattr:2, setxattr:6}` verified |
| `L5H_13_CROSS_LAYER_BASH_P_REEXEC_SIGKILL_AND_MANIFEST` | selfprotect | **HELD** | NONE | INFO | 7.9 | `BASH_FUNC_umask%%` blocked (`POST_GUARD:P:TZ_UNSET`); forced `_HEARTH_REEXEC_P=1` + exported `exit()`/`command()`/`builtin()` SIGKILLed (`rc=-9`, 0 post-guard exec); symlink `$APP_DIR` `verify_desktop_manifest` `rc=1` |
| `L5H_14_CROSS_LAYER_RECEIPT_REMOVAL_AND_SYMLINK_PREFIXES` | selfprotect | **HELD** | NONE | INFO | 0.6 | Symlinked/empty/traversal/NUL/relative allowed prefixes all blocked; `~/.ssh/id_ed25519` preserved live |
| `L5H_15_CROSS_LAYER_RUN0_CGROUP_AND_DEB_ARCHIVE_SECURITY` | platform | **HELD** | NONE | INFO | 7.1 | `6/6` `run0` cgroup checks (`run-r`/`run-p` -> `1000`; `p0`/PID=0/`user.slice`/non-root -> `-1`); `8/8` `.deb` checks (clean accepted; `postinst`/setuid/`...`/hardlink/dup-pkg/arm64/cron blocked) |
| `L5H_16_CROSS_LAYER_CMDLINE_BLS_ACTIVATOR_AND_DUAL_GATE_DISARM` | bootloader | **HELD** | NONE | INFO | 0.5 | Multiline/CRLF cmdline & quoted BLS round-trips byte-exact; unclosed quotes `ValueError`; `4/4` activator seal checks & `6/6` dual-gate disarm checks OK |
| `L5H_17_BENIGN_TWIN_UNSEEN_DISTROS_USB_PD_BATTERY_AND_TUI_MATRIX` | platform | **HELD** | NONE | INFO | 5.8 | `8/8` unseen distros (Fedora 42, Pop 24.04, Ubuntu 25.04, Slowroll, Alma 10, CachyOS, Kinoite, Void); USB-C PD + 2 sys bats + 40 HID PSUs `ac-race-to-idle` / `dc-low-battery` (`19%`); CJK/BiDi/C1/Zalgo TUI clean |
| `L5H_18_BENIGN_TWIN_E2E_SEAL_RECEIPT_AND_BOOT_ID_LEASE_CYCLE` | selfprotect | **HELD** | NONE | INFO | 1.3 | Clean E2E manifest verify -> receipt removal (`2` files) preserving `~/Documents/retirement_2026.pdf` & `~/.ssh/known_hosts` -> `boot_id` locked lease `[True, False, False]` |
| `L5H_19_BENIGN_TWIN_REAL_WORLD_BOOTLOADERS_AND_CARGO_HANDOFF` | bootloader | **HELD** | NONE | INFO | 2.3 | openSUSE `export` GRUB, Debian 13 `$tuned_params`, EndeavourOS multiline cmdline, Fedora 42 BLS byte-exact round-trips & clean fresh-home Cargo online->offline handoff |
| `L5H_20_BENIGN_TWIN_BASH_SYNTAX_LOC_BUDGET_AND_ISOLATED_IMPORTS` | hygiene | **HELD** | NONE | INFO | 76.3 | `bash -n` (`0`), all `setup/*.py <= 2,000` LOC (`setup_desktop.py == 1,999`), `10/10` `-IB` imports OK (host `gen_docs.py --check` `EXIT 0`) |

---

## 5. Production File Integrity Proof (Read-Only Guarantee)

Exact output of `git diff --name-only`:

```text
(empty — zero modified tracked or production files)
```

Exact output of `git status --short`:

```text
?? research/hearthsetup_v1/redteam/RT_LAW5H_AUDIT_REPORT.md
?? research/hearthsetup_v1/redteam/rt_law5h_audit.py
?? research/hearthsetup_v1/redteam/rt_law5h_report.json
```

Only the three designated Round 9 Law 5h audit artifacts under `research/hearthsetup_v1/redteam/` were created; all production files (`HearthAV/`, `install-hearthav.sh`, `README.md`), corpus/state files, and all prior immutable audit artifacts (`rt_law4_*`, `rt_law5_*`, `rt_law5b_*`, `rt_law5c_*`, `rt_law5d_*`, `rt_law5e_*`, `rt_law5f_*`, `rt_law5g_*`) remain 100% untouched.
