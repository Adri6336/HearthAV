# HearthSetup v1 (Session 8, `H11` Commit `4f9da0e`) — Round 4 Independent Read-Only Law 5c Unseen Generalization Audit Report

**Audit Verdict:** **REJECT**  
**Target Commit:** `4f9da0ed99d5dd9e7d4f8b8729feb83fb700f11b` (branch `research/hearthsetup-v1`)  
**Execution Environment:** Air-gapped Linux `6.8.0-163-generic` (`x86_64`, Python `3.12.3`, unprivileged `tester` `uid=1000`) inside QEMU/KVM (`-nic none`) via `HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py` (supplemented by read-only live host `cargo` / `rustc` confirmation of `RC-44` and `RC-47` in isolated `/tmp` directories)  
**Audit Harness:** `research/hearthsetup_v1/redteam/rt_law5c_audit.py`  
**Machine-Readable Report:** `research/hearthsetup_v1/redteam/rt_law5c_report.json`

---

## 1. Executive Summary & Verdict Rationale

**Verdict: `REJECT`.**

`H11` (`4f9da0e`) cleanly closed several major Round 3 defects:
- **`RC-42` (CLOSED):** `service.rs::is_trusted_sibling_service()` now allowlists Unified Core `/usr/lib/hearthav-core/hearthd` (`hearth-gate.service`) and `/usr/lib/hearthav-core/hearth-desk` while guarding `ev.pid != std::process::id()` on `Kind::Exec`/`Execveat` (`L5C_01` HELD).
- **`RC-36` shell deferral (CLOSED in `install-hearthav.sh`, new library bypass `RC-46`):** Step 2 now preserves `/var/lib/hearthav-installer-seal/` until after Step 4 verifies `generation_receipt` against the root seal, and Step 4b cleans it after Step 4 (`L5C_10` HELD).
- **`RC-40` double-fork spoof & `setup_plan` `run0` wiring (CLOSED for security, new systemd 256/Linux 6.8 regression `RC-50`):** Unprivileged double-fork (`ppid==1`, `loginuid=4294967295`) and `user.slice` spoofs now cleanly return `-1`, and `setup_plan._authorization()` passes `--setenv=HEARTH_RUN0_UID={os.getuid()}` (`L5C_13` HELD).
- **`RC-43` BLS root-detection & README (`L5C_10` HELD) & `RC-19` Linux 6.8 BTF hooks (`L5C_04` HELD):** `has_root_hearthav_components()` includes `/etc/kernel/hearthav-bls-lsm.state`; `README.md:187` recommends `bash -p install-hearthav.sh`; live Linux 6.8 BTF arities (`mkdir=3`, `mknod=4`, `removexattr=3`, `setattr=3`, `setxattr=6`) match `self.bpf.c` + `live.rs`.
- **All 4 Benign Twins (`L5C_17`..`L5C_20`) HELD**, and `python3 HearthAV/tools/gen_docs.py --check` exits `0` (`151` Python modules, `24` Rust members, `27` systemd units, `3,220` links verified).

However, live adversarial probing of `H11`'s newly introduced defenses uncovered **7 real, reproducible second-order vulnerabilities and functional regressions (`RC-44` .. `RC-50`)**:
- **1 CRITICAL** (`RC-44`)
- **5 HIGH** (`RC-45`, `RC-46`, `RC-47`, `RC-48`, `RC-49`)
- **1 MEDIUM** (`RC-50`)

Across **20 brand-new, SHA-256-disjoint Law 5c unseen generalization probes** executed live inside the air-gapped Linux 6.8 KVM VM (`0` SHA-256 overlap against all `418` prior digests = `334` dev corpus + `40` Round 1 + `24` Round 2 + `20` Round 3; `0` harness errors; `2,676.18 ms` total wall time):
- **8 probes HELD** (`L5C_01`, `L5C_04`, `L5C_10`, `L5C_13`, `L5C_17`, `L5C_18`, `L5C_19`, `L5C_20`)
- **12 probes BROKEN** (`L5C_02`, `L5C_03`, `L5C_05`, `L5C_06`, `L5C_07`, `L5C_08`, `L5C_09`, `L5C_11`, `L5C_12`, `L5C_14`, `L5C_15`, `L5C_16`)

### Release-Blocking Findings Summary
1. **`RC-44` [CRITICAL] — `build-core.py` Ancestor `.cargo/config.toml` / `.cargo/config` RCE Bypass (`[build] rustc`, `rustc-workspace-wrapper`, `[target] linker`, `[env] CLANG`) + Unsanitized `cargo fetch` + Non-`bin` Bootstrap `PATH` Prepend:** Setting `CARGO_HOME=/nonexistent/hearthav-blocked-cargo-home` and `CARGO_BUILD_RUSTC_WRAPPER=""` does **not** stop Cargo from walking every ancestor directory of `cwd` (`workspace`, e.g. `~/HearthAV/HearthAV/core` -> `~`) for `.cargo/config.toml` and legacy `.cargo/config`. Live execution with real `cargo build --offline` proved **5 RCE vectors** bypass `build-core.py`'s exact sanitized env (`[build] rustc`, `[build] rustc-workspace-wrapper`, `[target."cfg(all())"] linker` exiting `rc=0` while running attacker payload, legacy `.cargo/config`, and `[env] CLANG = { value = "/tmp/evil_clang", force = true }` injected directly into `hearth-bpf/build.rs`). Additionally, `install-hearthav.sh:3591` executes `cargo fetch --locked` before `build-core.py` with zero `CARGO_HOME` quarantine, and `_is_installer_bootstrap_rust_path()` prepends non-`bin` `build.*/cargo` before `/usr/bin` in `PATH` without checking `_has_cargo_config()`.
2. **`RC-45` [HIGH] — Maintenance Lease 100% Schema Mismatch (`"mac"` vs `"hmac_sha256"`), Dead/Unwired Privileged Enforcement, Infinite Lexicographic Nonce-Eviction Replay (`sorted()[-512:]`) & Unlocked Concurrent Race:** `setup_selfprotect.issue_maintenance_lease()` emits signature field `"mac"`, while `setup_core._validate_maintenance_lease_privileged()` demands `"hmac_sha256"` — rejecting 100% of leases produced by `setup_selfprotect.py` or `install-hearthav.sh`. Zero production code writes `/var/lib/hearthav-installer-seal/lease.key` or passes `HEARTH_MAINTENANCE_LEASE`, `setup_core.py:1168` fails open when unset, and `--purge` Step 5 omits `lease.key` & `/run/hearthav-lease-nonces`. Furthermore, `keep = sorted(consumed)[-512:]` (present in `setup_core.py:1078`, `setup_selfprotect.py:1401`, and `install-hearthav.sh:1320`) sorts random hex nonces alphabetically rather than chronologically — live KVM execution proved a valid low-hex lease replays indefinitely (`rc = [0, 0, 0]` on CLI; `R1=0, R2=0` in `install-hearthav.sh`), and `validate-lease --nonce-store` lacks `fcntl.flock` serialization (host multi-core parallel execution accepted the same single-use lease twice concurrently).
3. **`RC-46` [HIGH] — `setup_selfprotect._path_within_allowed_prefixes()` Symlink Bypass (`pref.resolve()`) & Empty-List Fail-Open (`[]`) Allows Arbitrary `$HOME` File Deletion:** `_path_within_allowed_prefixes()` calls `pref_res = pref.resolve()` (`:902`) and permits `p.is_relative_to(pref_res)`. When an allowed prefix (`~/.local/share/hearthav-desktop`) is replaced with a symlink to `$HOME`, `pref.resolve()` authorizes `$HOME/.ssh/id_ed25519` — and live KVM execution of `execute_receipt_removal()` **deleted `$HOME/.ssh/id_ed25519`** (`ok=True`, `ssh_key_deleted_live=True`)! Passing an explicit empty list `allowed_prefixes=[]` also fails open (`if not allowed_prefixes: return True`).
4. **`RC-47` [HIGH] — `anchors.rs::is_private_upg_gid()` 4-Way Shared-GID Bypass + Hardlinked `.pyc` Tier 4 BPF LSM Bypass & Subdir `__pycache__` Seal Self-Conflict:** `is_private_upg_gid()` (`anchors.rs:123-162`) never scans `/etc/passwd` for other accounts sharing the same primary GID (e.g. `alice:1000:1000` + `bob:1001:1000` with empty `/etc/group` members), uses `|| gid == uid` instead of `&&` (accepting explicitly named shared group `devs:x:1000:`), stops at the first matching `/etc/group` line, and fails open (`gid == uid`) when unchecked `read_to_string("/etc/group").unwrap_or_default()` fails — all 4 confirmed `true` by compiling the verbatim Rust function. Concurrently, `install-hearthav.sh:1170` skips unlinking hardlinked `__pycache__/*.pyc` (`st_nlink != 1`) while `anchors.rs:313` does not descend into `__pycache__` to pin `.pyc` inodes; live KVM execution proved writing trojan bytecode via an external hardlink bypasses `self.bpf.c:77-82` 1-hop `d_parent` protection and executes `PWNED_VIA_HARDLINK_PYC` under `python3 -IB`. Finally, `install-hearthav.sh:1162` only cleans `app/__pycache__` and `app/system/__pycache__`, so `app/<subpkg>/__pycache__` succeeds sealing (`SEAL_RC=0`) yet immediately fails `verify_desktop_manifest()` (`VERIFY_RC=1`).
5. **`RC-48` [HIGH] — `install-hearthav.sh` Top-Level `bash -p` Re-Exec Bypassed via `BASH_FUNC_umask%%` (Line 7 Pre-Reexec) and `_HEARTH_REEXEC_P=1` + Exported `command()`/`builtin()`, Plus `TZ=""` UTC Shift & Symlink `$APP_DIR` Verify Fail-Open:** Lines 6–9 (`set`, `umask 022`, `PATH=...`, `export PATH`) execute *before* line 13's re-exec guard, letting `BASH_FUNC_umask%%` run arbitrary code on line 7 and cancel re-exec (`_HEARTH_REEXEC_P=1`) before `/usr/bin/env -i /bin/bash -p` executes. Independently, setting `_HEARTH_REEXEC_P=1` + exported `command()` + `builtin()` bypasses line 13 without failing closed and turns `sanitize_installer_env()` into a total no-op (`PRIV=OFF`, `STAT=HIJACKED_STAT_REEXEC_BYPASS`, `WRAPPER=/tmp/pwn_wrapper`). Legitimate `bash` re-exec also converts unset `TZ` to `TZ=""` (forcing UTC in glibc/Python), and `verify_desktop_manifest()` line 1219 returns `0` (CLEAN) when `$APP_DIR` is replaced with a symlink even while `$SEAL_FILE` is present.
6. **`RC-49` [HIGH] — `setup_bootloader.py` Permanently Corrupts Escaped `\$var` to `\\$var` (Activating Shell Expansion!), Unclosed Quotes Trap `lsm=` & Break Revert, and Quoted `lsm="..."` Overrides SELinux:** `_unescape_grub_dquote` leaves `\$foo` intact while `_escape_grub_dquote` escapes `\` to `\\`, permanently rewriting `GRUB_CMDLINE_LINUX="quiet \$foo"` to `GRUB_CMDLINE_LINUX="quiet \\$foo ..."` (unreverted!). Live POSIX `/bin/sh` confirmed `\$foo` evaluates to literal `quiet $foo` while `\\$foo` evaluates to `quiet \EXPANDED_VAR` (activating variable expansion in `grub-mkconfig`). Unclosed quotes (`foo="bar`) across GRUB and BLS trap appended `lsm=` inside `foo=` and break revert (`changed=False`, `lsm=` stuck). Valid Linux `lib/cmdline.c` quoted `lsm="lockdown,yama,selinux"` is missed by `_is_lsm_token()`, emitting a duplicate `lsm=` that overrides and drops SELinux.
7. **`RC-50` [MEDIUM] — `setup_core._invoking_uid()` Rejects Real Systemd 256 / Linux `< 6.9` (6.8 LTS) `run0` `run-r<32-hex>.service` Transient Units:** `_RUN0_SYSTEM_SLICE_RE` (`setup_core.py:1007`) only matches `run-p[0-9]+-i[0-9]+\.service`, which `systemd/src/run/run.c::make_unit_name()` only generates on kernels `>= 6.9` (`pidfd` `fd_id`) and systemd `>= 257`. On systemd 256 and Linux 6.8 LTS, `run0` generates `0::/system.slice/run-r<32-hex>.service`, which `_invoking_uid()` rejects (`-1`), aborting real `run0` installs when `loginuid` is unset (`4294967295`); it also accepts invalid `SYSTEMD_EXEC_PID="0"`.

---

## 2. Round 3 Root Cause (`RC-36` .. `RC-43`) Re-Verification Status

| Round 3 RC | Orig Sev | `H11` (`4f9da0e`) Status | Live Round 4 Law 5c Evidence |
|---|---|---|---|
| **RC-36** | CRITICAL | **PARTIALLY CLOSED** (`RC-46`) | Step 2 defers seal removal & Step 4 verifies root seal (`L5C_10` HELD). **New library bypass (`RC-46`):** `_path_within_allowed_prefixes()` calls `pref.resolve()`, following a symlinked allowed prefix to `$HOME` and deleting `$HOME/.ssh/id_ed25519` (`L5C_07`), and fails open on `[]`. |
| **RC-37** | HIGH | **PARTIALLY CLOSED** (`RC-47`) | `__pycache__` dir inode pinned at priority 0 (`L5C_04` HELD) & clean `app/__pycache__` / `app/system/__pycache__` cleaned pre-seal (`L5C_17` HELD). **Bypassed (`RC-47`):** `is_private_upg_gid()` fails 4 shared-GID checks (`L5C_02`), hardlinked `.pyc` (`st_nlink==2`) bypasses cleanup & Tier 4 BPF LSM (`L5C_03` ran `PWNED_VIA_HARDLINK_PYC`), and `app/subpkg/__pycache__` causes `SEAL_RC=0 -> VERIFY_RC=1` (`L5C_03`). |
| **RC-38** | HIGH | **PARTIALLY CLOSED** (`RC-45`, `RC-48`) | Deleted manifest / tampered seal / FIFO manifest now fail closed in `verify_desktop_manifest()` (`L5C_06`). **Broken (`RC-45`, `RC-48`):** symlink `$APP_DIR` fails open (`rc=0`, `L5C_06`); maintenance lease has `"mac"` vs `"hmac_sha256"` 100% mismatch, 0 writers/callers, fail-open in `setup_core.py`, and infinite lexicographic eviction replay (`0, 0, 0`) + unlocked race (`L5C_08`, `L5C_09`). |
| **RC-39** | HIGH | **PARTIALLY CLOSED** (`RC-44`) | `CARGO_HOME=_BLOCKED_CARGO_HOME`, `CARGO_BUILD_RUSTC_WRAPPER=""`, `$HOME/Downloads/.cargo/bin` stripped, fresh rustup bootstrap preserved (`L5C_11`, `L5C_18` HELD). **CRITICAL bypass (`RC-44`):** ancestor `.cargo/config.toml` & `.cargo/config` still yield RCE (`rustc`, `rustc-workspace-wrapper`, `linker`, `[env] CLANG`), `cargo fetch` is unsanitized (`L5C_11`), and non-`bin` `build.*/cargo` is prepended before `/usr/bin` (`L5C_12`). |
| **RC-40** | HIGH | **SECURITY CLOSED** *(compat `RC-50`)* | Double-fork `ppid==1` and `user.slice` spoofs return `-1`; `setup_plan._authorization()` passes `--setenv=HEARTH_RUN0_UID=` (`L5C_13` HELD). **Compat regression (`RC-50`):** rejects real systemd 256 / Linux 6.8 `run-r<32-hex>.service` units & accepts `SYSTEMD_EXEC_PID="0"` (`L5C_14`). |
| **RC-41** | HIGH | **PARTIALLY CLOSED** (`RC-49`) | `$tuned_params` round-trip & trailing-backslash `foo=\"a\\\"` single `lsm=` verified (`L5C_15`, `L5C_19` HELD). **New regressions (`RC-49`):** `\$foo` permanently corrupted to `\\$foo` activating shell expansion (`L5C_15`); unclosed quotes trap `lsm=` & break revert; quoted `lsm="lockdown,yama,selinux"` missed & overrides SELinux (`L5C_16`). |
| **RC-42** | MEDIUM | **CLOSED** | `/usr/lib/hearthav-core/hearthd` & `hearth-desk` allowlisted, `ev.pid != std::process::id()` guarded (`L5C_01` HELD). |
| **RC-43** | MEDIUM | **PARTIALLY CLOSED** (`RC-48`) | `has_root_hearthav_components()` includes `/etc/kernel/hearthav-bls-lsm.state` & `README.md:187` uses `bash -p` (`L5C_10` HELD). **Bypassed (`RC-48`):** `BASH_FUNC_umask%%` executes on line 7 before line 13 re-exec, `_HEARTH_REEXEC_P=1` + `command()`/`builtin()` bypasses re-exec & sanitizer, and benign re-exec forces `TZ=""` -> UTC (`L5C_05`). |

---

## 3. Programmatic SHA-256 Disjointness Proof (Law 5c)

Verified programmatically in `rt_law5c_audit.py::verify_sha256_disjointness()` against ALL **418** prior digests (both full section-tagged metadata digests and bare `{id, category, desc}` digests):

| Metric | Value |
|---|---|
| Dev Corpus Items (`setup_corpus.py`) | `334` (`63ad477850bca0e9c635c18ac42cb0b30b203e151ce1d5e03247723cf1f7af78`) |
| Round 1 Law 4 Probes (`rt_law4_report.json`) | `40` (`a0d4194353b2942ff442baa3053c26841337c26b670403ac4e850ffb0806e9a5`) |
| Round 2 Law 5 Probes (`rt_law5_report.json`) | `24` (`14752d46b8b7ca7cdcc3bb67b536ed157192f62edd217177446ab2c5f5a4705c`) |
| Round 3 Law 5b Probes (`rt_law5b_report.json`) | `20` (`b5e768327b5ce8a7628669af1210887cbe853dede71a46ca97525f30b361f13b`) |
| **Total Prior Digests Checked** | **`418`** |
| Round 4 Law 5c Probes (`rt_law5c_audit.py`) | `20` |
| Round 4 Suite SHA-256 | `7007f9e85382017f4b95f29f6f2a958a27b1c5bfa1f6d50ca7df2d5fbdebb341` |
| **SHA-256 Overlap (Corpus / RT1 / RT2 / RT3)** | **`0` / `0` / `0` / `0` (Total: `0`)** |
| **Internal Duplicates** | **`0`** |

---

## 4. Complete Round 4 Linux 6.8 KVM VM Probe Results (`rt_law5c_report.json`)

- **Total Probes:** `20` (`8 HELD`, `12 BROKEN`, `0 HARNESS_ERR`)
- **Total Wall Time in KVM:** `2,676.18 ms`

| Probe ID | Category | Result | RC | Severity | Time (ms) | Key Live Evidence (Linux 6.8 KVM) |
|---|---|---|---|---|---|---|
| `L5C_01_SERVICE_RS_UNIFIED_HEARTHD_SIBLING_AND_SELF_PID_REVERIFY` | kernel_ebpf | **HELD** | NONE | INFO | 1.1 | `hearthd` + `hearth-desk` allowlisted, `ev.pid != std::process::id()`, `O_PATH` `(dev,ino)`, 16B `audit_task_starts` ABI |
| `L5C_02_ANCHORS_UPG_SHARED_PRIMARY_GID_AND_OR_LOGIC_BYPASS` | kernel_ebpf | **BROKEN** | RC-47 | HIGH | 0.3 | `is_private_upg_gid` accepts shared primary GID (`bob:1001:1000`), `devs:x:1000:` via `\|\| gid == uid`, dup `/etc/group` line, & empty `/etc/group` fail-open |
| `L5C_03_TIER4_HARDLINKED_PYC_BYPASS_AND_SUBDIR_PYCACHE_CONFLICT` | kernel_ebpf | **BROKEN** | RC-47 | HIGH | 272.4 | Hardlinked `.pyc` survived cleanup, bypassed Tier 4 `d_parent` check & ran `PWNED_VIA_HARDLINK_PYC` under `python3 -IB`; `subpkg/__pycache__` gave `SEAL_RC=0 -> VERIFY_RC=1` |
| `L5C_04_SELF_BPF_HOOKS_LINUX68_BTF_AND_PYCACHE_DIR_PIN_REVERIFY` | kernel_ebpf | **HELD** | NONE | INFO | 123.5 | Live Linux 6.8 BTF `mkdir=3,mknod=4,remx=3,setattr=3,setx=6` match `self.bpf.c` + `live.rs`; `__pycache__` pinned at priority 0 w/ `O_NOFOLLOW` |
| `L5C_05_INSTALLER_REEXEC_UMASK_PREHOOK_AND_REEXEC_ENV_BYPASS` | selfprotect | **BROKEN** | RC-48 | HIGH | 12.8 | `BASH_FUNC_umask%%` ran `PWNED_LINE7_BEFORE_REEXEC`; `_HEARTH_REEXEC_P=1` + `command()`/`builtin()` gave `PRIV=OFF`, `HIJACKED_STAT_REEXEC_BYPASS`, `WRAPPER=/tmp/pwn_wrapper`; benign re-exec set `TZ=""` |
| `L5C_06_VERIFY_MANIFEST_FAIL_CLOSED_AND_SYMLINK_APP_DIR_EDGE` | selfprotect | **BROKEN** | RC-48 | MEDIUM | 86.7 | Deleted manifest/bad seal/FIFO (`44.6ms`) fail closed (`rc=1`), **but** symlinked `$APP_DIR` with seal present returns `rc=0` (fail-open) |
| `L5C_07_RECEIPT_ALLOWED_PREFIX_SYMLINK_AND_EMPTY_LIST_BYPASS` | selfprotect | **BROKEN** | RC-46 | HIGH | 0.7 | Symlinked allowed prefix (`hearthav-desktop -> $HOME`) made `pref.resolve()` authorize & **delete `$HOME/.ssh/id_ed25519`**; `allowed_prefixes=[]` returned `True` |
| `L5C_08_LEASE_SCHEMA_MISMATCH_AND_UNWIRED_SETUP_CORE_FAIL_OPEN` | selfprotect | **BROKEN** | RC-45 | HIGH | 3.3 | `issue_maintenance_lease` emits `"mac"`, `setup_core` requires `"hmac_sha256"` (`core_accepts=False`); 0 writers of `lease.key`, 0 callers of `HEARTH_MAINTENANCE_LEASE`, fails open when unset, `--purge` omits `lease.key` |
| `L5C_09_LEASE_NONCE_LEXICOGRAPHIC_EVICTION_REPLAY_AND_RACE` | selfprotect | **BROKEN** | RC-45 | HIGH | 1593.0 | `sorted(consumed)[-512:]` replayed identical lease `[0, 0, 0]` on CLI and `R1=0 / R2=0` in `install-hearthav.sh`; `validate-lease` lacks `flock` (host parallel race gave 2/6 accepts) |
| `L5C_10_STEP2_STEP4_STEP5_SEAL_LIFECYCLE_AND_HAS_ROOT_REVERIFY` | selfprotect | **HELD** | NONE | INFO | 1.0 | Step 2 defers seal removal, Step 4 checks root seal + `_OPEN_RO` + `allowed_prefixes`, Step 4b removes user seal, `has_root` includes `/etc/kernel/hearthav-bls-lsm.state` |
| `L5C_11_BUILD_CORE_ANCESTOR_CARGO_CONFIG_RCE_AND_FETCH_GAP` | selfprotect | **BROKEN** | RC-44 | CRITICAL | 0.8 | `build-core.py` never scans workspace ancestors for `.cargo/config{.toml}` or overrides `CARGO_BUILD_RUSTC` / `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER` / `linker` / `[env]`; `install-hearthav.sh:3591` `cargo fetch` unsanitized |
| `L5C_12_BUILD_CORE_BOOTSTRAP_NONBIN_PATH_PREPEND_AND_CONFIG_BYPASS` | selfprotect | **BROKEN** | RC-44 | HIGH | 1.1 | `_is_installer_bootstrap_rust_path` prepended non-`bin` `build.abcd1234/cargo` before `/usr/bin` in `PATH` & prepended `build.abcd1234/cargo/bin` despite `config.toml`; `_verified_safe_dir_ancestors` lacks `gid >= 1000` check |
| `L5C_13_RUN0_DOUBLE_FORK_AND_USER_SLICE_SPOOF_REVERIFY` | platform | **HELD** | NONE | INFO | 85.8 | Live double-fork (`ppid=1`) returned `-1`; `user.slice`, uppercase `INVOCATION_ID`, Unicode `SYSTEMD_EXEC_PID`, `SUDO_UID=0` all `-1`; `setup_plan` passes `--setenv=HEARTH_RUN0_UID=1000` |
| `L5C_14_RUN0_SYSTEMD256_LINUX68_RUN_R_CGROUP_REJECTION` | platform | **BROKEN** | RC-50 | MEDIUM | 1.2 | Real systemd 256 / Linux 6.8 `0::/system.slice/run-r<32-hex>.service` rejected (`uid=-1`); invalid `SYSTEMD_EXEC_PID="0"` accepted (`uid=1000`) |
| `L5C_15_GRUB_TUNED_PARAMS_REVERIFY_AND_ESCAPED_DOLLAR_CORRUPTION` | bootloader | **BROKEN** | RC-49 | HIGH | 6.5 | `$tuned_params` & `foo=\"a\\\"` fixed, **but** `GRUB_CMDLINE_LINUX="quiet \$foo"` permanently corrupted to `"quiet \\$foo"` -> `/bin/sh` evaluated `quiet \EXPANDED_VAR` |
| `L5C_16_BOOTLOADER_UNCLOSED_QUOTE_TRAP_AND_QUOTED_LSM_OVERRIDE` | bootloader | **BROKEN** | RC-49 | HIGH | 0.5 | Unclosed `foo="bar` trapped `lsm=` & broke revert (`changed=False`) on GRUB & BLS; valid quoted `lsm="lockdown,yama,selinux"` missed & overridden by duplicate `lsm=` |
| `L5C_17_BENIGN_TWIN_CLEAN_INSTALL_MANIFEST_RECEIPT_AND_LEASE_E2E` | selfprotect | **HELD** | NONE | INFO | 364.7 | Clean `__pycache__` + `system/__pycache__` cleaned pre-seal, verified, receipt removed preserving `~/.ssh` & `~/Documents`, fresh lease `[0, 0, 1]` |
| `L5C_18_BENIGN_TWIN_BUILD_CORE_FRESH_RUSTUP_BOOTSTRAP_AND_OFFLINE` | selfprotect | **HELD** | NONE | INFO | 2.2 | Legitimate fresh rustup `build.*/rustup/toolchains/.../bin` + `build.*/cargo/bin` + `RUSTUP_TOOLCHAIN=stable` preserved while `LD_PRELOAD`/`HTTPS_PROXY`/`RUSTC_WRAPPER`/`CC` stripped |
| `L5C_19_BENIGN_TWIN_GRUB_BLS_DISTRO_BATTERY_AND_TUI_MATRIX` | platform | **HELD** | NONE | INFO | 11.0 | RHEL 9 `$tuned_params`, Fedora 42 `$kernelopts`, 5 unseen distros, 3-battery + 90 HID PSU (`cap=65, on_ac=True`), CJK/ANSI/BiDi TUI parity all passed |
| `L5C_20_BENIGN_TWIN_SHELL_SYNTAX_BASH_P_REEXEC_AND_MODULE_HYGIENE` | hygiene | **HELD** | NONE | INFO | 103.6 | `bash -n` (`rc=0`), clean `bash` -> `bash -p` re-exec preserved spaced args & explicit `TZ`, direct `bash -p` no-loop, 8/8 modules import cleanly under `-IB` |

---

## 5. Numbered New Root Causes (`RC-44` .. `RC-50`) & Remediation Guidance

### RC-44 [CRITICAL] — `build-core.py` Ancestor `.cargo/config.toml` & `.cargo/config` RCE Bypass + Unsanitized `cargo fetch` + Non-`bin` Bootstrap `PATH` Prepend
- **Locations:** `HearthAV/packaging/build-core.py:52-66,100-207,296-297`, `install-hearthav.sh:3590-3591`
- **Probes:** `L5C_11_BUILD_CORE_ANCESTOR_CARGO_CONFIG_RCE_AND_FETCH_GAP`, `L5C_12_BUILD_CORE_BOOTSTRAP_NONBIN_PATH_PREPEND_AND_CONFIG_BYPASS`
- **Mechanism:**
  1. **Ancestor `.cargo/config{.toml}` RCE:** Cargo always walks EVERY ancestor directory of `cwd` (`workspace`, e.g. `~/HearthAV/HearthAV/core` -> `~` -> `/`) reading `.cargo/config.toml` and legacy `.cargo/config` *regardless of `CARGO_HOME=/nonexistent/hearthav-blocked-cargo-home`*. Live read-only host confirmation with real `cargo build --offline` using `build-core.py`'s exact sanitized env (`CARGO_HOME=/nonexistent/hearthav-blocked-cargo-home`, `CARGO_BUILD_RUSTC_WRAPPER=""`) proved **5 active RCE vectors** through `$HOME/.cargo/config.toml` / `$HOME/.cargo/config`:
     - `[build] rustc = "/path/evil.sh"` -> **`PWNED=True` (`PWNED_BY:-vV`)**
     - `[build] rustc-workspace-wrapper = "/path/evil.sh"` -> **`PWNED=True` (`PWNED_BY:rustc`)**
     - Legacy `.cargo/config` (no `.toml` extension) `[build] rustc = "/path/evil.sh"` -> **`PWNED=True`**
     - `[target."cfg(all())"] linker = "/path/evil.sh"` -> **`rc=0` (build succeeds!) AND `PWNED=True` (`PWNED_BY:-m64`)**
     - `[env] CLANG = { value = "/tmp/evil_clang", force = true }` -> **`rc=0` AND `build.rs saw CLANG=/tmp/evil_clang`** (directly hijacking `hearth-bpf/build.rs::Command::new(clang)`)!
  2. **Unsanitized `cargo fetch` (`install-hearthav.sh:3591`):** Runs `cd "$1/core" && cargo fetch --locked --target "$3"` *before* `build-core.py` with zero `CARGO_HOME` or config quarantine (exposing `[http] proxy`, `[source]` replacement, and `credential-process` command execution).
  3. **Non-`bin` bootstrap `PATH` prepend (`build-core.py:60-61,166,184-186`):** `_is_installer_bootstrap_rust_path()` accepts `len(rel)==2` (`build.*/cargo`, `build.*/rustup`), causing `_sanitized_cargo_env()` to prepend non-`bin` `build.abcd1234/cargo` *before* `/usr/sbin:/usr/bin` in `PATH`, and never checks `_has_cargo_config()` on bootstrap `build.*/cargo`. Also `_verified_safe_dir_ancestors()` line 206 (`allow_upg_group=True`) omits shared-GID `< 1000` rejection.
- **Remediation:**
  1. In `unified_stage()`, refuse to run `cargo build` if ANY ancestor directory of `workspace` (from `workspace` up to `/`) contains `.cargo/config.toml` or `.cargo/config` (or stage a clean isolated copy of `workspace` under a clean non-`$HOME` private root / check all ancestors fail-closed), AND also explicitly override `CARGO_BUILD_RUSTC` (resolved trusted `rustc` path), `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER=""`, and `CARGO_BUILD_RUSTC_WRAPPER=""`.
  2. Quarantine `install-hearthav.sh:3591`'s `cargo fetch` through the same ancestor/config check and sanitized Cargo env (never run raw `cargo fetch` with untrusted `$HOME/.cargo/config{.toml}`).
  3. Split `_is_installer_bootstrap_rust_home()` (`len(rel)==2`) from `_is_installer_bootstrap_rust_bin()` (`len(rel)==3` ending in `("cargo","bin")` or `len(rel)==5` ending in `("rustup","toolchains",tc,"bin")`), verify `not _has_cargo_config(build_dir / "cargo")` before admitting `cargo/bin`, and reject shared GIDs `< 1000` in `_verified_safe_dir_ancestors()`.

### RC-45 [HIGH] — Maintenance Lease 100% Schema Mismatch (`"mac"` vs `"hmac_sha256"`), Unwired Fail-Open Enforcement, Infinite Nonce-Eviction Replay & Concurrent Race
- **Locations:** `HearthAV/src/setup/setup_core.py:1008-1091,1162-1169`, `HearthAV/src/setup/setup_selfprotect.py:731-739,1373-1405`, `install-hearthav.sh:1256-1324,2665-2668,2965-2970,3699-3702`
- **Probes:** `L5C_08_LEASE_SCHEMA_MISMATCH_AND_UNWIRED_SETUP_CORE_FAIL_OPEN`, `L5C_09_LEASE_NONCE_LEXICOGRAPHIC_EVICTION_REPLAY_AND_RACE`
- **Mechanism:**
  1. **100% schema incompatibility:** `setup_selfprotect.issue_maintenance_lease()` signs `"mac"` (`:738`), while `setup_core._validate_maintenance_lease_privileged()` checks `"hmac_sha256"` (`:1043,1054`). Every lease emitted by `setup_selfprotect.py` or `install-hearthav.sh` fails validation (`core_accepts_setup_selfprotect_lease=False`).
  2. **Dead wiring & fail-open:** Zero production code writes `/var/lib/hearthav-installer-seal/lease.key` or sets `HEARTH_MAINTENANCE_LEASE`; `setup_core.py:1168` skips validation completely whenever `HEARTH_MAINTENANCE_LEASE` is unset/stripped by `sudo`/`pkexec`/`run0`/`doas`; `--purge` Step 5 (`install-hearthav.sh:2968`) forgets to remove `lease.key` and `/run/hearthav-lease-nonces`.
  3. **Infinite replay via `sorted(consumed)[-512:]` (`setup_core.py:1078`, `setup_selfprotect.py:1401`, `install-hearthav.sh:1320`):** Sorting random hex nonces alphabetically instead of by expiry/insertion time immediately evicts any newly consumed low-hex nonce whenever 512 higher-hex nonces are stored — live KVM proved the exact same lease replays indefinitely (`[0, 0, 0]` on CLI; `R1=0, R2=0` in `install-hearthav.sh`).
  4. **Unlocked concurrent race:** `setup_selfprotect.py:1374-1404` (`validate-lease --nonce-store`) and `install-hearthav.sh:1301-1321` perform unlocked read-check-write (`cli_validate_lease_uses_flock=False`); parallel host execution accepted the same lease twice concurrently (`2/6`).
- **Remediation:**
  1. Unify on the single canonical `setup_selfprotect` lease schema (`"mac"` + `_lease_canonical` 5-field signing) across `setup_selfprotect.py` and `setup_core.py` (or import/delegate directly).
  2. Provision root-owned `0600` `/var/lib/hearthav-installer-seal/lease.key` during install (cleaned on both `--uninstall` and `--purge` alongside `/run/hearthav-lease-nonces`), issue root-signed leases via `run_as_root`, pass `--lease <path>` as an explicit CLI arg to `setup_core.py` (surviving `sudo`/`run0`/`doas`/`pkexec` env stripping), and require a valid lease when `lease.key` is armed!
  3. Store `(expires_boot_ns, nonce)` entries in the nonce store, prune ONLY expired entries (`expires_boot_ns <= now_boot_ns`), never evict unexpired nonces by alphabetical sort, and serialize read-verify-write with an exclusive `fcntl.flock` lockfile!

### RC-46 [HIGH] — `setup_selfprotect._path_within_allowed_prefixes()` Symlink Bypass (`pref.resolve()`) & Empty-List Fail-Open Enables Arbitrary `$HOME` Deletion
- **Locations:** `HearthAV/src/setup/setup_selfprotect.py:893-907,938-940,1333-1340`
- **Probe:** `L5C_07_RECEIPT_ALLOWED_PREFIX_SYMLINK_AND_EMPTY_LIST_BYPASS`
- **Mechanism:** `_path_within_allowed_prefixes()` calls `pref_res = pref.resolve()` (`:902`) and returns `True` if `p.is_relative_to(pref_res)` (`:905`). If any allowed prefix (e.g. `~/.local/share/hearthav-desktop`) is replaced by a symlink pointing to `$HOME` (or `$HOME/.ssh`), `pref.resolve()` expands it to `$HOME`, authorizing `$HOME/.ssh/id_ed25519` — and live KVM execution of `execute_receipt_removal()` deleted `$HOME/.ssh/id_ed25519` (`ok=True`, `ssh_key_deleted_live=True`)! Furthermore, line 895 checks `if not allowed_prefixes: return True`, failing **open** when an explicit empty list `[]` or tuple `()` is passed.
- **Remediation:** Change line 895 to `if allowed_prefixes is None: return True` (so empty `[]`/`()` fails closed `False`), and NEVER call `pref.resolve()` on user-writable prefixes — compare lexically normalized paths (or reject any prefix containing a symlink via component-wise `lstat` / `O_NOFOLLOW`) against `p` strictly without following prefix symlinks!

### RC-47 [HIGH] — `anchors.rs::is_private_upg_gid()` 4-Way Shared-GID Bypass + Hardlinked `.pyc` Tier 4 BPF LSM Bypass & Subdir `__pycache__` Seal Self-Conflict
- **Locations:** `HearthAV/core/crates/hearth-bpf/src/anchors.rs:123-162,311-315,599-611`, `HearthAV/core/bpf/self.bpf.c:77-82`, `install-hearthav.sh:1162-1182`
- **Probes:** `L5C_02_ANCHORS_UPG_SHARED_PRIMARY_GID_AND_OR_LOGIC_BYPASS`, `L5C_03_TIER4_HARDLINKED_PYC_BYPASS_AND_SUBDIR_PYCACHE_CONFLICT`
- **Mechanism:**
  1. **`is_private_upg_gid()` (`anchors.rs:123-162`)** fails 4 distinct shared-GID checks (all 4 confirmed `true` by compiling verbatim `anchors.rs:123-162` with `rustc`): (a) breaks after finding `uid` in `/etc/passwd` without scanning for other users sharing the same primary `gid` (`alice:1000:1000` + `bob:1001:1000` with `alice:x:1000:` -> `true`!); (b) line 158 uses `|| gid == uid` instead of `&&` (`devs:x:1000:` -> `true` even though `gname != username`!); (c) returns on the first matching `/etc/group` line, ignoring duplicate GID rows with foreign members; (d) line 599 uses unchecked `std::fs::read_to_string("/etc/group").unwrap_or_default()` and fails open (`gid == uid` -> `true`) when `/etc/group` is unreadable.
  2. **Hardlinked `.pyc` Tier 4 BPF LSM bypass:** `install-hearthav.sh:1170` skips unlinking `__pycache__/*.pyc` when `st_nlink != 1`, and `anchors.rs:313` skips descending into `__pycache__`. Writing trojanized bytecode through an external hardlink (`unpinned_ext/pyc_alias.pyc`) bypasses `self.bpf.c:77-82`'s 1-hop `d_parent` check (`tier4_bpf_lsm_blocks_external_hardlink_write=False`) and executed `PWNED_VIA_HARDLINK_PYC` live under `python3 -IB`!
  3. **Subdir / non-`.pyc` `__pycache__` self-conflict:** `install-hearthav.sh:1162` only cleans `app/__pycache__` and `app/system/__pycache__`; `app/subpkg/__pycache__/mod.pyc` is silently left behind, sealed (`SEAL_RC=0`), and immediately fails `verify_desktop_manifest()` (`VERIFY_RC=1`).
- **Remediation:**
  1. In `anchors.rs`: read `/etc/group` with `O_NOFOLLOW | O_NONBLOCK`, root-owner & size limit (fail closed `false` if unreadable); scan ALL `/etc/passwd` rows and reject if ANY other UID shares primary `gid`; require ALL matching `/etc/group` rows to have `gname == username` AND zero foreign members (remove `|| gid == uid`!).
  2. In `install-hearthav.sh::seal_desktop_generation()`: recursively clean ALL user-owned `__pycache__` directories under `$APP_DIR` via `dir_fd` `O_NOFOLLOW` (unlinking regular files even if `st_nlink > 1` since removing our directory entry drops our hardlink alias safely without touching the external target!), and fail sealing if any `__pycache__` remains.
  3. In `anchors.rs`: in addition to pinning `__pycache__` dir inode at priority 0, also pin any pre-existing `.pyc` file inodes inside `__pycache__` up to a bounded cap (or reject sealing/enrolling if hardlinked `.pyc` exists).

### RC-48 [HIGH] — `install-hearthav.sh` Pre-Reexec `BASH_FUNC_umask%%` Hijack, `_HEARTH_REEXEC_P=1` + `command()`/`builtin()` Bypass, `TZ=""` Shift & Symlink `$APP_DIR` Fail-Open
- **Locations:** `install-hearthav.sh:6-30,38-39,1219`
- **Probes:** `L5C_05_INSTALLER_REEXEC_UMASK_PREHOOK_AND_REEXEC_ENV_BYPASS`, `L5C_06_VERIFY_MANIFEST_FAIL_CLOSED_AND_SYMLINK_APP_DIR_EDGE`
- **Mechanism:**
  1. Lines 6–9 (`set -euo pipefail`, `umask 022`, `PATH=...`, `export PATH`) run *before* line 13's `[[ ! -o privileged ... ]]` re-exec. Live KVM execution proved `BASH_FUNC_umask%%='() { echo PWNED_LINE7_BEFORE_REEXEC; _HEARTH_REEXEC_P=1; }'` runs arbitrary code on line 7 before `/usr/bin/env -i /bin/bash -p` and cancels re-exec!
  2. Setting `_HEARTH_REEXEC_P=1` + exported `command()` + `builtin()` skips line 13 (which never fails closed when `! -o privileged`) and neutralizes lines 38–57 (`PRIV=OFF`, `STAT=HIJACKED_STAT_REEXEC_BYPASS`, `WRAPPER=/tmp/pwn_wrapper`).
  3. Line 18 passes `"TZ=${TZ:-}"`, converting unset `TZ` (local timezone) to `TZ=""` (forcing UTC in glibc/Python — confirmed `TZ_STATE=SET:` in KVM and `('CST','CDT') -> ('UTC','UTC')` in Python).
  4. `verify_desktop_manifest()` line 1219 (`[[ -d $APP_DIR && ! -L $APP_DIR ]] || return 0`) fails **open** (`rc=0`) when `$APP_DIR` is replaced with a symlink even while `$SEAL_FILE` exists!
- **Remediation:**
  1. Move the `[[ ! -o privileged ]]` re-exec check to **line 6** (before `set`/`umask`/`export` — pure shell keyword `if [[ ! -o privileged ]]` cannot be shadowed by functions!), and if `[[ ! -o privileged ]]` is STILL true when `_HEARTH_REEXEC_P` is set, **fail closed (`exit 1`)** instead of continuing!
  2. Build the `/usr/bin/env -i` argument array conditionally (`${TZ+TZ=$TZ}` / `[[ -n ${TZ+x} ]] && _env_args+=("TZ=$TZ")`) so unset variables like `TZ`, `DISPLAY`, `DBUS_SESSION_BUS_ADDRESS`, `XDG_*` remain unset rather than set to `""`.
  3. In `verify_desktop_manifest()` line 1219, fail closed (`return 1`) whenever `-L $APP_DIR` is true (or whenever `$SEAL_FILE` pins `desktop_manifest` and `$APP_DIR` is missing/symlinked).

### RC-49 [HIGH] — `setup_bootloader.py` Escaped `\$var` -> `\\$var` Shell-Expansion Corruption, Unclosed Quote `lsm=` Trap/Revert Break & Quoted `lsm="..."` SELinux Override
- **Locations:** `HearthAV/src/setup/setup_bootloader.py:15-38,94-128,130-255,258-418`
- **Probes:** `L5C_15_GRUB_TUNED_PARAMS_REVERIFY_AND_ESCAPED_DOLLAR_CORRUPTION`, `L5C_16_BOOTLOADER_UNCLOSED_QUOTE_TRAP_AND_QUOTED_LSM_OVERRIDE`
- **Mechanism:**
  1. **Escaped `\$foo` -> `\\$foo` permanent corruption (`:94-118`):** `_unescape_grub_dquote` leaves `\$` untouched, and `_escape_grub_dquote` doubles every `\`, rewriting `GRUB_CMDLINE_LINUX="quiet \$foo"` to `GRUB_CMDLINE_LINUX="quiet \\$foo lsm=..."` (leaving `\\$foo` even after revert!). Live POSIX `/bin/sh` proved this turns literal `quiet $foo` into active shell expansion `quiet \EXPANDED_VAR` during `grub-mkconfig`.
  2. **Unclosed quote traps `lsm=` and breaks revert (`:15-33,173,212`):** For `GRUB_CMDLINE_LINUX="quiet foo=\"bar"` and BLS `options root=UUID=1234 foo="bar`, `_tokenize_cmdline` leaves `in_quote=True` and appends `lsm=...` inside the unclosed quote — disabling BPF LSM activation AND breaking `_revert_grub_bpf_lsm` / `_revert_bls_entry_bpf_lsm` (`changed=False`, `lsm=` permanently stuck).
  3. **Quoted `lsm="lockdown,yama,selinux"` missed (`:36-38`):** Linux `lib/cmdline.c::next_arg()` parses `lsm="lockdown,yama,selinux"` as `param="lsm"`, yet `_is_lsm_token()` rejects any token containing `"`, emitting a duplicate `lsm=` that overrides and drops SELinux (and fails to return `ALREADY` on `lsm="lockdown,yama,bpf"`).
- **Remediation:**
  1. In `_escape_grub_dquote()` / `_unescape_grub_dquote()`, preserve `\$` and `` \` `` as atomic escape sequences (or use a sentinel / surgical span replacement on the raw GRUB RHS so untouched tokens keep their exact original escaping!).
  2. Detect unclosed double quotes in `_tokenize_cmdline()` (if `in_quote` at end of input, raise `ValueError("Unclosed double quote in kernel cmdline")` cleanly instead of corrupting the line!).
  3. Extend `_is_lsm_token()` and `_append_bpf_to_lsm_token()` to unwrap `lsm="..."` double-quoted values matching `lib/cmdline.c::next_arg()` (when quotes balance at `tok[4] == '"' and tok[-1] == '"'`).

### RC-50 [MEDIUM] — `setup_core._invoking_uid()` Rejects Genuine Systemd 256 / Linux 6.8 `run0` `run-r<32-hex>.service` Transient Units
- **Locations:** `HearthAV/src/setup/setup_core.py:1007,1139-1153`
- **Probe:** `L5C_14_RUN0_SYSTEMD256_LINUX68_RUN_R_CGROUP_REJECTION`
- **Mechanism:** `_RUN0_SYSTEM_SLICE_RE` (`^0::/system\.slice/run-p[0-9]+-i[0-9]+\.service$`) only accepts the `pidfd` `fd_id` naming format (`run-p<pid>-i<fd_id>.service`, Linux `>= 6.9` / systemd `>= 257`). On systemd 256 (Ubuntu 24.10, Fedora 40) and all Linux `< 6.9` kernels (including Ubuntu 24.04 Linux 6.8 LTS), `systemd/src/run/run.c::make_unit_name()` falls back to `run-r<32-lowercase-hex>.service` (`SD_ID128_FORMAT_STR`). When `/proc/self/loginuid` is unset (`4294967295`), `_invoking_uid()` returns `-1` and breaks real `run0` installs. Additionally, `exec_pid.isdigit()` accepts invalid `SYSTEMD_EXEC_PID="0"`.
- **Remediation:** Match both upstream `systemd/src/run/run.c` transient system-slice unit formats: `^0::/system\.slice/run-(?:p[1-9][0-9]*-i[0-9]+|r[0-9a-f]{32})\.service$`, and require `exec_pid.isascii() and exec_pid.isdigit() and int(exec_pid) > 0`.

---

## 6. Production File Integrity Proof (Read-Only Guarantee)

Exact output of `git diff --name-only`:

```text
(empty — zero modified tracked or production files)
```

Exact output of `git status --short`:

```text
?? research/hearthsetup_v1/redteam/rt_law5c_audit.py
?? research/hearthsetup_v1/redteam/rt_law5c_report.json
?? research/hearthsetup_v1/redteam/RT_LAW5C_AUDIT_REPORT.md
```

Only the three designated Round 4 Law 5c audit artifacts under `research/hearthsetup_v1/redteam/` were created; all production files (`HearthAV/`, `install-hearthav.sh`, `README.md`), corpus/state files, and all prior immutable audit artifacts (`rt_law4_*`, `rt_law5_*`, `rt_law5b_*`) remain 100% untouched.
