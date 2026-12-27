# HearthSetup v1 (Session 8, `H12` Commit `a8a9498`) — Round 5 Independent Read-Only Law 5d Unseen Generalization Audit Report

**Audit Verdict:** **REJECT**  
**Target Commit:** `a8a94983c8d3dc050170e273948dd8823b60ec48` (branch `research/hearthsetup-v1`)  
**Execution Environment:** Air-gapped Linux `6.8.0-163-generic` (`x86_64`, Python `3.12.3`, unprivileged `tester` `uid=1000`) inside QEMU/KVM (`-nic none`) via `HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py` (supplemented by read-only live host `cargo 1.94.0` / `rustc 1.94.0` verification of `RC-47` & `RC-53` in isolated `/tmp` directories and host `gen_docs.py --check`)  
**Audit Harness:** `research/hearthsetup_v1/redteam/rt_law5d_audit.py`  
**Machine-Readable Report:** `research/hearthsetup_v1/redteam/rt_law5d_report.json`

---

## 1. Executive Summary & Verdict Rationale

**Verdict: `REJECT`.**

`H12` (`a8a9498`) delivered substantial, verified security convergence across Round 4's findings — **fully closing 4 of 7 Round 4 root causes (`RC-46`, `RC-47`, `RC-48`, `RC-50`)** as well as all CRITICAL Cargo ancestor-config RCE vectors in `RC-44`, the schema/lexicographic-eviction/flock-race flaws in `RC-45`, and the `\$foo`/unclosed-quote/quoted-`lsm="..."` bugs in `RC-49`:
- **`RC-46` (CLOSED):** `setup_selfprotect._path_within_allowed_prefixes()` replaces `pref.resolve()` with lexical normalization + `_prefix_contains_symlink()` and fails closed on empty `[]`/`()` (`L5D_05` HELD).
- **`RC-47` (CLOSED):** `anchors.rs::is_private_upg_gid()` + `read_root_table("/etc/group")` (`O_NOFOLLOW | O_NONBLOCK`) pass all 10 shared-GID/wrong-name/duplicate-line/empty-group checks (confirmed verbatim with real `rustc 1.94.0` and parity-checked with `build-core.py::_is_private_upg_gid`); `anchors.rs::pin_user_guarded_tree()` pins `__pycache__` and hardlinked `.pyc` (`st.nlink() > 1`) ahead of decoys; and `install-hearthav.sh::seal_desktop_generation()` recursively cleans hardlinked `.pyc` and nested `subpkg/__pycache__` trees via `dir_fd` `O_NOFOLLOW` while failing closed on symlinked `__pycache__ -> $HOME/.ssh` without touching `$HOME/.ssh` (`L5D_01`, `L5D_02` HELD).
- **`RC-48` (CLOSED):** `install-hearthav.sh:7-20` executes the pure-keyword `if [[ ! -o privileged ]]` re-exec guard before `set`/`umask`/`PATH`, terminates forced `_HEARTH_REEXEC_P=1` + exported `command()`/`builtin()`/`exit()` bypasses fail-closed via `/bin/kill -KILL "$$"` (`rc=-9`, zero post-guard execution), preserves unset `TZ` as genuinely unset across `/usr/bin/env -i`, and `verify_desktop_manifest()` fails closed on symlinked or sealed-deleted `$APP_DIR` (`L5D_03`, `L5D_04` HELD).
- **`RC-50` (CLOSED):** `setup_core._invoking_uid()` accepts both systemd 256 / Linux 6.8 `run-r<32-hex>.service` and Linux `>= 6.9` `run-p<pid>-i<id>.service` transient units while rejecting `SYSTEMD_EXEC_PID="0"`, `run-p0-i1.service`, malformed hex lengths/casing, `user.slice`, and unprivileged double-fork (`ppid=1`) (`L5D_15` HELD).
- **All 4 Benign Twins (`L5D_17`..`L5D_20`) HELD**, and host `python3 HearthAV/tools/gen_docs.py --check` exits `0` (`151` Python modules, `24` Rust members, `27` systemd units, `3,220` links verified, `0` broken).

However, live adversarial probing of `H12`'s new code uncovered **4 genuine, reproducible second-order security flaws and release-blocking regressions (`RC-51` .. `RC-54`)**:
- **0 CRITICAL**
- **3 HIGH** (`RC-51`, `RC-52`, `RC-53`)
- **1 MEDIUM** (`RC-54`)

Across **20 brand-new, SHA-256-disjoint Law 5d unseen generalization probes** executed live inside the air-gapped Linux 6.8 KVM VM (`0` SHA-256 overlap against all `438` prior digests = `334` dev corpus + `40` Round 1 + `24` Round 2 + `20` Round 3 + `20` Round 4; `0` harness errors; `1,297.00 ms` total wall time):
- **16 probes HELD** (`L5D_01`..`L5D_07`, `L5D_10`, `L5D_12`, `L5D_13`, `L5D_15`..`L5D_20`)
- **4 probes BROKEN** (`L5D_08`, `L5D_09`, `L5D_11`, `L5D_14`)

### Release-Blocking Findings Summary
1. **`RC-51` [HIGH] — `install-hearthav.sh::issue_installer_maintenance_lease()` Root Symlink-Following `os.chmod`/`os.chown` TOCTOU Inside User-Owned `$WORK_DIR`, Unvalidated `lease_path.parent`, & Root `$HEARTH_DIR` `sys.path` Import:** `issue_installer_maintenance_lease()` (`install-hearthav.sh:1366-1400`) runs as **root** (`euid == 0`), creates `tmp_path` inside user-owned `$WORK_DIR`, closes `fd_tmp` (`:1390`), and then calls path-based, symlink-following `os.chmod(tmp_path, 0o600)` (`:1391`) and `os.chown(tmp_path, target_uid, target_gid)` (`:1392`) — allowing a compromised same-UID process owning `$WORK_DIR` to swap `tmp_path` with a symlink to `/var/lib/hearthav-installer-seal/lease.key` (or `/etc/shadow`) so root `chown`s it to `target_uid`! Live KVM execution confirmed the exact sequence mutates the symlinked victim file (`0o644 -> 0o600`), and unvalidated `lease_path.parent` allows symlink escape into a target directory. Additionally, BOTH `issue_installer_maintenance_lease()` (`:1368`) and `verify_installer_maintenance_lease()` (`:1425`) execute `sys.path.insert(0, "$HEARTH_DIR/src/setup"); import setup_selfprotect` as **root** from user-writable `$HEARTH_DIR` (unpinned by `protected_disk`) instead of root-owned `/var/lib/hearthav-installer-seal/setup_selfprotect.py` or pure stdlib.
2. **`RC-52` [HIGH] — `H12` Maintenance Lease Enforcement Permanently Breaks 3 Mandatory Production Lifecycle Paths (Post-Reboot BPF LSM Activation, Installer Update Disabling Unified Core, & Standalone `HearthAV-Setup.run --uninstall`):**
   - **Post-reboot BPF LSM / HearthWall activation (`activate-bpf-lsm.sh` -> `HearthAV-Setup.run --finish-activation` -> `setup_desktop.py:1660`):** First install creates `/var/lib/hearthav-installer-seal/lease.key` (`seal_desktop_generation()` -> `ensure_root_lease_key`) and `/etc/hearthd/desktop.json`, yet `schedule_post_reboot_hearthwall()` (`install-hearthav.sh:2549-2694`) generates `activate-bpf-lsm.sh` with ZERO `HEARTH_MAINTENANCE_LEASE` / `--lease`. After reboot, `setup_core.py:1252-1259` sees both `lease.key` and `desktop.json` armed and unconditionally aborts (`"Maintenance lease required while root installer seal is armed."`), breaking post-reboot HearthWall activation on every Ubuntu/Debian/Mint/Pop!_OS install.
   - **Installer update disabling Unified Core (`before.unified=True -> after.unified=False`):** `install-hearthav.sh:3891` issues a lease with `action="update"`, which `setup_desktop.py:1235` forwards to `setup_core.py remove --lease <update-lease>`; live KVM execution proved `setup_core._validate_maintenance_lease_privileged(..., "remove", uid)` rejects `"update"` (`setup_core.py:1054` allows only `("uninstall", "purge")` on `remove`), aborting the update.
   - **Standalone `HearthAV-Setup.run --uninstall` (`setup_desktop.py:1504,1532`) & interactive GUI updates (`install-hearthav.sh:3889-3898`):** `setup_desktop.remove()` invokes `admin_core(guide, False)` with no lease (unconditionally aborted when `lease.key` exists), and `install-hearthav.sh:3889-3898` issues the 120s lease *before* opening the interactive GUI setup window (expiring whenever the user spends > 2 min in the GUI).
3. **`RC-53` [HIGH] — `build-core.py --fetch-only` & `install-hearthav.sh:3723,3777` Crash Fresh User Homes Without `~/.cargo` & Pre-Installed `rustup` Bootstraps (`CARGO_HOME=/nonexistent/...` -> `cargo fetch` `rc=101` or `~/.cargo` Pollution):** `_sanitized_cargo_env(..., offline=False)` (`build-core.py:228,268-276`) requires `CARGO_HOME` to *already exist* for `_verified_safe_dir_ancestors()` to pass, otherwise falling back to `CARGO_HOME="/nonexistent/hearthav-blocked-cargo-home"`. Live KVM testing under real `/home/tester` proved: (a) on any fresh user account with system `/usr/bin/cargo >= 1.85` where `~/.cargo` does not yet exist, `build-core.py --fetch-only` forces `CARGO_HOME="/nonexistent/hearthav-blocked-cargo-home"`, and live host execution with real `cargo 1.94.0 fetch --locked` immediately **crashes (`rc=101`: `Permission denied (os error 13)`)**; (b) in `install-hearthav.sh:3723-3734` (`command -v rustup`), `CARGO_HOME="$BUILD_WORK_DIR/cargo"` is exported without `mkdir`, so `build-core.py` drops `$BUILD_WORK_DIR/cargo` — crashing (`rc=101`) when `~/.cargo` is absent, or silently polluting existing `~/.cargo` in direct violation of `install-hearthav.sh:3722`.
4. **`RC-54` [MEDIUM] — `setup_bootloader.py` Drops SELinux on Multiline `/etc/kernel/cmdline` (`\n` & `#` Comments) & Self-Referencing `GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX ..."`:** `_tokenize_cmdline()` (`setup_bootloader.py:25`) only splits on `" "` and `"\t"`, not `"\n"`. On valid systemd-boot multiline `/etc/kernel/cmdline` (`root=UUID=1234-5678\nlsm=lockdown,yama,selinux\n`, or with `#` comment lines), `_edit_cmdline_bpf_lsm` merges lines into one token, misses `lsm=`, and appends a duplicate `lsm=lockdown,yama,apparmor,bpf` that overrides and drops SELinux (even failing to return `ALREADY` when `selinux,bpf` is already present!). Similarly, on standard POSIX self-referencing `GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX splash"\n`, `_edit_grub_bpf_lsm` discards line 1 in `last_assign` and emits a duplicate `lsm=` on line 2 — confirmed by live `/bin/sh` evaluation (`quiet lsm=lockdown,yama,selinux splash lsm=lockdown,yama,apparmor,bpf`) to drop SELinux.

---

## 2. Round 4 Root Cause (`RC-44` .. `RC-50`) Re-Verification Status

| Round 4 RC | Orig Sev | `H12` (`a8a9498`) Status | Live Round 5 Law 5d Evidence |
|---|---|---|---|
| **RC-44** | CRITICAL | **SECURITY CLOSED** *(regression `RC-53`)* | Ancestor `.cargo/config.toml` & `.cargo/config`, symlinked `ws/.cargo`, legacy `ws/.cargo/config`, `CARGO_BUILD_RUSTC`/`WRAPPER`s, bootstrap home/bin split, config-poisoned `cargo/bin`, bad `--target`, & raw `cargo fetch` removal all verified (`L5D_10`, `L5D_18` HELD). **New regression (`RC-53` [HIGH]):** uncreated `CARGO_HOME` (`~/.cargo` on fresh host or uncreated `$BUILD_WORK_DIR/cargo` in `rustup` branch) forced to `/nonexistent/hearthav-blocked-cargo-home` (`L5D_11` -> `cargo 1.94.0` crashes `rc=101` or pollutes `~/.cargo`). |
| **RC-45** | HIGH | **PARTIALLY CLOSED** *(new `RC-51`, `RC-52`)* | Canonical `"mac"` schema parity, 650+ higher-hex anti-eviction (`[0, 1, 1]`), 4096 expired pruning, 4096 active saturation fail-closed, 8-way concurrent `flock` (`1/8` accepts), symlink store & `.lock` traps, and Step 4b/5 cleanup all verified (`L5D_06`, `L5D_07` HELD). **Two new HIGH flaws (`RC-51`, `RC-52`):** root `os.chmod`/`os.chown` symlink TOCTOU + root `$HEARTH_DIR` import (`L5D_08`), and hard breakage of post-reboot activation, update-disable-core & standalone uninstall (`L5D_09`). |
| **RC-46** | HIGH | **CLOSED** | Lexical + `_prefix_contains_symlink()` blocks symlinked prefix (`~/.local/share/hearthav-desktop -> $HOME`), symlinked intermediate ancestor (`~/.local -> $HOME`), empty `[]`/`()`, sibling prefix, relative/NUL/`..`; live `execute_receipt_removal()` preserves `$HOME/.ssh/id_ed25519` (`L5D_05` HELD). |
| **RC-47** | HIGH | **CLOSED** | Verbatim `anchors.rs::is_private_upg_gid` (compiled with `rustc 1.94.0`) + `read_root_table("/etc/group")` + `build-core.py::_is_private_upg_gid` pass all 10 UPG cases; `anchors.rs` pins `__pycache__` & hardlinked `.pyc` before decoys; `seal_desktop_generation()` cleans hardlinked `.pyc` (preserving external target) & nested `a/b/__pycache__` (`[0, 0]`) while failing closed on symlinked `__pycache__ -> .ssh` (`L5D_01`, `L5D_02` HELD). |
| **RC-48** | HIGH | **CLOSED** | Pure-keyword re-exec fires before `umask`/`set`/`PATH` blocking `BASH_FUNC_umask%%`; forced `_HEARTH_REEXEC_P=1` + exported `command()`/`builtin()`/`exit()` killed via `/bin/kill -KILL "$$"` (`rc=-9`, zero post-guard exec); unset `TZ` stays unset; `verify_desktop_manifest()` fails closed on symlinked & sealed-deleted `$APP_DIR` (`L5D_03`, `L5D_04` HELD). |
| **RC-49** | HIGH | **ROUND 4 CLOSED** *(new `RC-54`)* | Surgical GRUB spans preserve `\$foo`, `$tuned_params`, `$kernelopts`, `foo=\"a\\\"`, tabs/spaces byte-for-byte with live `/bin/sh` parity (`quiet $foo lsm=...`); unclosed quotes raise `ValueError` across GRUB/cmdline/BLS; quoted `lsm="lockdown,yama,selinux"` & `"lsm=..."` preserve SELinux & revert cleanly (`L5D_12`, `L5D_13` HELD). **New edge (`RC-54` [MEDIUM]):** multiline `/etc/kernel/cmdline` & self-referencing `GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX ..."` drop SELinux (`L5D_14`). |
| **RC-50** | MEDIUM | **CLOSED** | `_invoking_uid()` accepts both systemd 256/Linux 6.8 `run-r<32-hex>.service` and Linux `>= 6.9` `run-p<pid>-i<id>.service` while rejecting `SYSTEMD_EXEC_PID="0"`, `run-p0-i1.service`, invalid hex lengths/case, `user.slice`, child cgroups, non-root `euid`, and live double-fork (`1:-1`) (`L5D_15` HELD). |

---

## 3. Programmatic SHA-256 Disjointness Proof (Law 5d)

Verified programmatically in `rt_law5d_audit.py::verify_sha256_disjointness()` against ALL **438** prior digests (both section-tagged metadata digests and bare `{id, category, desc}` digests):

| Metric | Value |
|---|---|
| Dev Corpus Items (`setup_corpus.py`) | `334` (`63ad477850bca0e9c635c18ac42cb0b30b203e151ce1d5e03247723cf1f7af78`) |
| Round 1 Law 4 Probes (`rt_law4_report.json`) | `40` (`a0d4194353b2942ff442baa3053c26841337c26b670403ac4e850ffb0806e9a5`) |
| Round 2 Law 5 Probes (`rt_law5_report.json`) | `24` (`14752d46b8b7ca7cdcc3bb67b536ed157192f62edd217177446ab2c5f5a4705c`) |
| Round 3 Law 5b Probes (`rt_law5b_report.json`) | `20` (`b5e768327b5ce8a7628669af1210887cbe853dede71a46ca97525f30b361f13b`) |
| Round 4 Law 5c Probes (`rt_law5c_report.json`) | `20` (`7007f9e85382017f4b95f29f6f2a958a27b1c5bfa1f6d50ca7df2d5fbdebb341`) |
| **Total Prior Digests Checked** | **`438`** |
| Round 5 Law 5d Probes (`rt_law5d_audit.py`) | `20` |
| Round 5 Suite SHA-256 | `aff25d4375aaef6bd378dc866932da6f0fdc3bf9d4b4c2e9cd492e6f8edf1974` |
| **SHA-256 Overlap (Corpus / RT1 / RT2 / RT3 / RT4)** | **`0` / `0` / `0` / `0` / `0` (Total: `0`)** |
| **Internal Duplicates** | **`0`** |

---

## 4. Complete Round 5 Linux 6.8 KVM VM Probe Results (`rt_law5d_report.json`)

- **Total Probes:** `20` (`16 HELD`, `4 BROKEN`, `0 HARNESS_ERR`)
- **Total Wall Time in KVM:** `1,297.00 ms`

| Probe ID | Category | Result | RC | Severity | Time (ms) | Key Live Evidence (Linux 6.8 KVM) |
|---|---|---|---|---|---|---|
| `L5D_01_ANCHORS_UPG_SHARED_GID_AND_READ_ROOT_TABLE_REVERIFY` | kernel_ebpf | **HELD** | NONE | INFO | 128.4 | 10/10 UPG matrix matched; `read_root_table` `O_NOFOLLOW\|O_NONBLOCK`; `_uid_is_host_root` `[T,F,F]`; live BTF `{mkdir:3,mknod:4,remx:3,setattr:2,setx:6}` matches `self.bpf.c` |
| `L5D_02_SEAL_PYCACHE_HARDLINK_SUBPKG_SYMLINK_AND_ANCHORS_TIER_PIN` | kernel_ebpf | **HELD** | NONE | INFO | 311.6 | Hardlinked `.pyc` + nested `a/b/__pycache__` cleaned (`[0,0]`, ext link intact); symlink `__pycache__ -> .ssh` failed closed preserving `.ssh`; `anchors.rs` pins hardlinks first |
| `L5D_03_INSTALLER_REEXEC_GUARD_UMASK_AND_FORCED_KILL_REVERIFY` | selfprotect | **HELD** | NONE | INFO | 14.2 | `BASH_FUNC_umask%%` blocked; `_HEARTH_REEXEC_P=1` + `command()`/`builtin()`/`exit()` killed (`rc=-9`, 0 post-guard exec); unset `TZ` stayed `UNSET`; `TZ=America/Chicago` + spaced args intact |
| `L5D_04_VERIFY_DESKTOP_MANIFEST_SYMLINK_AND_DELETED_APP_DIR_REVERIFY` | selfprotect | **HELD** | NONE | INFO | 93.0 | Symlink `$APP_DIR` (`rc=1` w/ & w/o seal), sealed deleted `$APP_DIR` (`rc=1`), FIFO manifest (`rc=1`, `43.8ms`), benign fresh install (`rc=0`) |
| `L5D_05_RECEIPT_ALLOWED_PREFIX_SYMLINK_ANCESTOR_AND_EMPTY_REVERIFY` | selfprotect | **HELD** | NONE | INFO | 1.2 | Symlink prefix & intermediate ancestor rejected (`~/.ssh/id_ed25519` preserved live); `[]` & `()` rejected; sibling/rel/NUL/`..` rejected; clean file removed |
| `L5D_06_LEASE_SCHEMA_EXPIRY_PRUNING_AND_SATURATION_REVERIFY` | selfprotect | **HELD** | NONE | INFO | 177.8 | `setup_core` accepts `setup_selfprotect` `"mac"` lease & rejects replay; 650 higher-hex anti-eviction `[0,1,1]`; 4096 expired pruned (`[True,1]`); 4096 active fails closed untouched |
| `L5D_07_LEASE_CONCURRENT_FLOCK_RACE_AND_SYMLINK_LOCK_TRAPS` | selfprotect | **HELD** | NONE | INFO | 266.4 | 8-way concurrent replay race `[1,1,0,1,1,1,1,1]` (`1/8` accept); symlink `nonce_store` & `.lock` traps blocked untouched; Step 4b & Step 5 clean `lease.key` & nonces/lock |
| `L5D_08_ROOT_LEASE_ISSUER_SYMLINK_CHOWN_TOCTOU_AND_HEARTH_DIR_IMPORT` | selfprotect | **BROKEN** | RC-51 | HIGH | 1.3 | `issue_installer_maintenance_lease` runs as root in user `$WORK_DIR` calling `os.chmod(tmp_path)` + `os.chown(tmp_path)` after close (`0o644 -> 0o600` on swapped victim symlink), unvalidated parent symlink escape, & root `$HEARTH_DIR` import in both issue/verify |
| `L5D_09_LEASE_WIRING_BREAKS_POST_REBOOT_ACTIVATION_AND_CORE_DISABLE` | selfprotect | **BROKEN** | RC-52 | HIGH | 2.2 | `setup_core` rejects `"update"` lease on `remove` (breaks update disabling Unified Core); `activate-bpf-lsm.sh` (`--finish-activation`) & `setup_desktop.remove()` pass 0 lease while `lease.key`+`desktop.json` armed -> abort; GUI issues 120s lease pre-window |
| `L5D_10_BUILD_CORE_ANCESTOR_CONFIG_AND_BOOTSTRAP_BIN_REVERIFY` | selfprotect | **HELD** | NONE | INFO | 6.0 | Ancestor `config.toml`/`config`, symlink `ws/.cargo`, legacy `ws/.cargo/config` blocked; `HearthAV/core` allowed; `CARGO_BUILD_RUSTC`/`WRAPPER`s/offline split ok; bootstrap bin & `--target` validated; 0 raw `cargo fetch` |
| `L5D_11_BUILD_CORE_FETCH_ONLY_FRESH_HOME_AND_RUSTUP_CARGO_HOME_CRASH` | selfprotect | **BROKEN** | RC-53 | HIGH | 2.7 | Fresh home w/o `~/.cargo` & `install-hearthav.sh:3723` uncreated `build.*/cargo` both force `CARGO_HOME=/nonexistent/hearthav-blocked-cargo-home` (`cargo 1.94.0` crashes `rc=101`) or silently pollute existing `~/.cargo` |
| `L5D_12_GRUB_LOSSLESS_ESCAPED_DOLLAR_AND_SH_PARITY_REVERIFY` | bootloader | **HELD** | NONE | INFO | 1.0 | 6/6 GRUB round-trips (`\$foo`, `$tuned_params`, `$kernelopts`, `foo=\"a\\\"`, tabs/spaces) byte-exact; `/bin/sh` eval: `quiet $foo lsm=lockdown,yama,apparmor,bpf` |
| `L5D_13_BOOTLOADER_UNCLOSED_QUOTE_AND_QUOTED_LSM_REVERIFY` | bootloader | **HELD** | NONE | INFO | 0.3 | Unclosed quotes raise `ValueError` on GRUB/cmdline/BLS; 7/7 quoted `lsm="..."` & `"lsm=..."` cases preserve SELinux, `lsm_count=1`, `ALREADY` on re-run, & byte-exact revert |
| `L5D_14_CMDLINE_MULTILINE_AND_GRUB_SELF_REF_SELINUX_DROP` | bootloader | **BROKEN** | RC-54 | MEDIUM | 0.5 | Multiline `/etc/kernel/cmdline` & `#` comments merge lines, miss `lsm=` & `ALREADY`, dropping SELinux; self-ref `GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX splash"` evals duplicate `lsm=` dropping SELinux |
| `L5D_15_RUN0_SYSTEMD256_RUN_R_AND_PID0_REJECTION_REVERIFY` | platform | **HELD** | NONE | INFO | 33.7 | Accepts `run-r<32-hex>.service` & `run-p1234-i56.service`; rejects `PID=0`/`00`, `p0-i1`, 31/33/upper hex, `user.slice`, sub-cgroup, non-root `euid` & live double-fork (`1:-1`) |
| `L5D_16_CROSS_LAYER_SERVICE_RS_AND_PROTECTED_DISK_INVARIANT` | kernel_ebpf | **HELD** | NONE | INFO | 0.6 | `service.rs` unified `hearthd`+`hearth-desk` allowlist + `O_PATH` + self-PID; 16B ABI; `/var/lib/hearthav-installer-seal` pinned; fair 512-slot per-user budget |
| `L5D_17_BENIGN_TWIN_E2E_SEAL_VERIFY_RECEIPT_AND_LOCKED_LEASE` | selfprotect | **HELD** | NONE | INFO | 133.6 | Clean E2E seal -> verify (`0`) -> receipt removal preserving `~/.ssh/id_ed25519` & `~/Documents/tax_2026.pdf` + locked single-use lease (`True -> False`) |
| `L5D_18_BENIGN_TWIN_BUILD_CORE_EXISTING_RUSTUP_AND_REPO_CONFIG` | selfprotect | **HELD** | NONE | INFO | 1.6 | Existing `build.*/cargo/bin` + `rustup/toolchains/.../bin` + `HearthAV/core/.cargo/config.toml` preserved while `LD_PRELOAD`/`HTTPS_PROXY`/`RUSTC_WRAPPER`/`CC`/`CARGO_TARGET_*_LINKER` stripped |
| `L5D_19_BENIGN_TWIN_BOOTLOADER_DISTRO_BATTERY_AND_TUI_MATRIX` | platform | **HELD** | NONE | INFO | 9.8 | AlmaLinux 9, Bazzite ostree, EndeavourOS, Kali, openSUSE Tumbleweed; 4-battery + 100 HID PSU (`on_ac=True, cap=20`); CJK/BiDi/ANSI TUI parity & cmdline round-trip |
| `L5D_20_BENIGN_TWIN_SYNTAX_GENDOCS_AND_ISOLATED_IMPORTS` | hygiene | **HELD** | NONE | INFO | 107.0 | `bash -n` (`rc=0`), clean `bash`/`bash -p` re-exec hygiene, 8/8 `-IB` module imports OK (host `gen_docs.py --check` also verified `EXIT 0`) |

---

## 5. Numbered New Root Causes (`RC-51` .. `RC-54`) & Remediation Guidance

### RC-51 [HIGH] — `issue_installer_maintenance_lease()` Root Symlink-Following `os.chmod`/`os.chown` TOCTOU in User-Owned `$WORK_DIR` + Unvalidated Parent + Root `$HEARTH_DIR` `sys.path` Import
- **Locations:** `install-hearthav.sh:1365-1401,1422-1457`
- **Probe:** `L5D_08_ROOT_LEASE_ISSUER_SYMLINK_CHOWN_TOCTOU_AND_HEARTH_DIR_IMPORT`
- **Mechanism:**
  1. `issue_installer_maintenance_lease()` runs Python as **root** (`euid == 0`), creates a temporary file inside `lease_path.parent` (`$WORK_DIR`, which is owned by unprivileged `target_uid`), closes `fd_tmp` at line 1390, and then invokes path-based `os.chmod(tmp_path, 0o600)` (`:1391`) and `os.chown(tmp_path, target_uid, target_gid)` (`:1392`). Both syscalls follow symlinks! Any compromised same-UID process owning `$WORK_DIR` can unlink `tmp_path` right after close and replace it with a symlink to `/var/lib/hearthav-installer-seal/lease.key` (or `/etc/shadow`), causing root to `chown` that protected root file to `target_uid:target_gid` (confirmed live in KVM: swapped symlink mutated victim mode `0o644 -> 0o600`).
  2. `lease_path.parent` itself is never validated with `O_NOFOLLOW` + `fstat` (`st_uid == target_uid`); a symlinked `$WORK_DIR` causes root's `mkstemp` + `os.replace` to write directly into the target directory.
  3. Both `issue_installer_maintenance_lease()` (`:1368-1369`) and `verify_installer_maintenance_lease()` (`:1425-1426`) run `run_as_root "$PY_BIN" -IBS - "$HEARTH_DIR"` and immediately execute `sys.path.insert(0, sys.argv[1] + "/src/setup"); import setup_selfprotect` as **root** from user-writable `$HEARTH_DIR` (unpinned by `protected_disk`), ignoring the root-owned, `protected_disk`-pinned `/var/lib/hearthav-installer-seal/setup_selfprotect.py` (and unlike `write_root_seal`/`ensure_root_lease_key`, which use pure Python stdlib).
- **Remediation:**
  1. Never write to user-owned `$WORK_DIR` as root at all: have `issue_installer_maintenance_lease`'s root helper sign the lease using pure stdlib (or root-verified `/var/lib/hearthav-installer-seal/setup_selfprotect.py` checked with `O_NOFOLLOW`, `st_uid == 0`, `st_mode & 0o022 == 0`) and print the JSON lease to stdout so the unprivileged installer writes `$out_lease` itself (`atomic_write_durable`, mode `0600`) — eliminating 100% of root-in-user-directory TOCTOU!
  2. Similarly, in `verify_installer_maintenance_lease()`, use pure stdlib (or root-verified `/var/lib/hearthav-installer-seal/setup_selfprotect.py`) instead of importing from user-writable `$HEARTH_DIR` as root.
  3. Also change `install-hearthav.sh:1364` (`[[ -n $WORK_DIR && -d $WORK_DIR ]] || return 0`) to fail closed (`return 1`) when `$WORK_DIR` is absent.

### RC-52 [HIGH] — `H12` Maintenance Lease Enforcement Permanently Breaks Post-Reboot BPF LSM Activation, Installer Update Disabling Unified Core, & Standalone Uninstall
- **Locations:** `HearthAV/src/setup/setup_core.py:1054,1252-1259`, `HearthAV/src/setup/setup_desktop.py:851-862,1235,1504-1533,1601-1661`, `install-hearthav.sh:2549-2694,3885-3903`
- **Probe:** `L5D_09_LEASE_WIRING_BREAKS_POST_REBOOT_ACTIVATION_AND_CORE_DISABLE`
- **Mechanism:**
  1. **Post-reboot BPF LSM / HearthWall activation broken:** First install runs `seal_desktop_generation()` (`install-hearthav.sh:3945`) -> writes `/var/lib/hearthav-installer-seal/lease.key` (`:1298`), while `/etc/hearthd/desktop.json` is already installed. When the user reboots to finish enabling BPF LSM & HearthWall, `activate-bpf-lsm.sh` (`:2685,2687`) runs `HearthAV-Setup.run --finish-activation --unified --wall "$wall_mode"` with ZERO `HEARTH_MAINTENANCE_LEASE`. `setup_desktop.py:1660` calls `admin_core(guide, True, ...)` -> `setup_core.py install` with no `--lease`. `setup_core.py:1252-1259` sees `os.path.lexists(_LEASE_KEY_PATH)` and `os.path.lexists(DESKTOP)` and unconditionally aborts (`"Maintenance lease required while root installer seal is armed."`).
  2. **Installer update disabling Unified Core broken:** When updating an existing Unified Core install with `--no-unified` / `--scanner-only`, `install-hearthav.sh:3891` issues `CORE_UPDATE_LEASE` with `action="update"`. `setup_desktop.py:1235` calls `admin_core(guide, False, ..., transactional=True)` -> `setup_core.py remove --lease $CORE_UPDATE_LEASE`. Live KVM execution proved `setup_core._validate_maintenance_lease_privileged(..., "remove", uid)` rejects `"update"` because `setup_core.py:1054` hardcodes `expected_actions = {"remove": ("uninstall", "purge"), "install": ("update",)}`.
  3. **Standalone `HearthAV-Setup.run --uninstall` & interactive GUI updates broken:** `setup_desktop.py:1532` (`remove()`) calls `admin_core(guide, False)` with no lease -> aborted whenever `lease.key` exists; `install-hearthav.sh:3889` skips issuing `CORE_UPDATE_LEASE` if `SUDO_AUTHED=0` or `IS_INSTALLED=0`, and in GUI mode (`:3898`) issues a 120s lease before the interactive GUI opens (expiring if the user spends > 2 min in the window).
- **Remediation:**
  1. Allow `"update"` leases on `setup_core.py` `remove` (i.e., `expected_actions = {"remove": ("uninstall", "purge", "update"), "install": ("update",)}`) so an installer update transitioning `unified: True -> False` succeeds cleanly!
  2. For post-reboot `--finish-activation` (`activate-bpf-lsm.sh` / `setup_desktop.py:1660`), either issue a dedicated `update` lease via the root elevation prompt (or permit verified monotonic upgrades — e.g., `wall` / `gate` moving strictly upward from `off` -> `shadow`/`autonomous`/`enforce` on an existing `desktop_uid == uid` install — or issue a fresh root-signed lease inside `setup_desktop.admin_core()` / `activate-bpf-lsm.sh` right before calling `setup_core.py`).
  3. For standalone `HearthAV-Setup.run --uninstall` and interactive GUI updates, issue the lease just-in-time after interactive user confirmation (never 120s before a GUI window opens), OR require lease enforcement specifically for non-interactive/scripted paths while ensuring every interactive root-authenticated caller (`activate-bpf-lsm.sh`, `setup_desktop.py --uninstall`, GUI update) properly obtains or mints a fresh lease!

### RC-53 [HIGH] — `build-core.py --fetch-only` & `install-hearthav.sh:3723,3777` Break Fresh User Accounts Without `~/.cargo` & Pre-Installed `rustup` Bootstraps
- **Locations:** `HearthAV/packaging/build-core.py:208-232,268-276,420-430`, `install-hearthav.sh:3723-3735,3777`
- **Probe:** `L5D_11_BUILD_CORE_FETCH_ONLY_FRESH_HOME_AND_RUSTUP_CARGO_HOME_CRASH`
- **Mechanism:**
  1. `_sanitized_cargo_env()` (`build-core.py:268-276`) calls `_verified_safe_dir_ancestors(eff_home / ".cargo", ...)`, which requires the leaf directory to *already exist* (`os.lstat` raises `FileNotFoundError` -> returns `None`). On any fresh Linux user account with system `/usr/bin/cargo >= 1.85` where `~/.cargo` does not exist yet, `build-core.py --fetch-only` forces `CARGO_HOME="/nonexistent/hearthav-blocked-cargo-home"`. Live execution with real `cargo 1.94.0 fetch --locked` on a crate with a crates.io dependency proved this immediately crashes (`rc=101`: `error: failed to create directory '/nonexistent/hearthav-blocked-cargo-home/registry/cache/...' — Permission denied (os error 13)`).
  2. Identically, on any system with pre-installed `rustup`, `install-hearthav.sh:3723-3734` exports `CARGO_HOME="$BUILD_WORK_DIR/cargo"` without running `mkdir -p -m 0700 "$BUILD_WORK_DIR/cargo"`, and `rustup toolchain install` only creates `$BUILD_WORK_DIR/rustup`. Consequently `_trusted_cargo_home("$BUILD_WORK_DIR/cargo", ...)` returns `None`: if `~/.cargo` is absent, `CARGO_HOME` becomes `/nonexistent/hearthav-blocked-cargo-home` (`rc=101` crash); if `~/.cargo` exists (clean), `build-core.py` silently overwrites `CARGO_HOME` to `~/.cargo`, violating `install-hearthav.sh:3722` (`# Do not modify ~/.cargo`).
- **Remediation:**
  1. In `install-hearthav.sh:3723`, create both private bootstrap homes immediately: `mkdir -p -m 0700 -- "$BUILD_WORK_DIR/rustup" "$BUILD_WORK_DIR/cargo"`.
  2. In `build-core.py::_sanitized_cargo_env(..., offline=False)` (or `fetch_workspace()`), when `offline=False` and `CARGO_HOME` is an allowed target (`eff_home / ".cargo"` or `build.*/cargo`) that does not exist yet, verify its *parent* directory with `_verified_safe_dir_ancestors(cand.parent, ...)` and create `cand` cleanly with `os.mkdir(cand, 0o700)` (then re-verify with `_verified_safe_dir_ancestors` and `not _has_cargo_config(cand)`) instead of falling back to `/nonexistent/hearthav-blocked-cargo-home`!

### RC-54 [MEDIUM] — `setup_bootloader.py` Drops SELinux on Multiline `/etc/kernel/cmdline` (`\n` / `#` Comments) & Self-Referencing `GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX ..."`
- **Locations:** `HearthAV/src/setup/setup_bootloader.py:15-35,217-254,346-406`
- **Probe:** `L5D_14_CMDLINE_MULTILINE_AND_GRUB_SELF_REF_SELINUX_DROP`
- **Mechanism:**
  1. `_tokenize_cmdline()` (`:25`) checks `if not in_quote and ch in (" ", "\t"):`, ignoring `\n` and `\r`. On valid systemd-boot multiline `/etc/kernel/cmdline` files (`root=UUID=1234-5678\nlsm=lockdown,yama,selinux\n`, or with `#` comment lines as supported by `systemd`'s `90-loaderentry.install`), `_edit_cmdline_bpf_lsm` merges adjacent lines into a single token `"root=UUID=1234-5678\nlsm=lockdown,yama,selinux"`, fails `_is_lsm_token()`, and appends a duplicate `lsm=lockdown,yama,apparmor,bpf` that overrides and drops SELinux (and fails to return `"ALREADY"` when `selinux,bpf` is already configured).
  2. In `_edit_grub_bpf_lsm()` (`:222-228`), `last_assign[key]` discards earlier assignments to the same variable even when a subsequent line self-references it (`GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX splash"\n`). Live `/bin/sh` evaluation confirmed the edited file evaluates to `quiet lsm=lockdown,yama,selinux splash lsm=lockdown,yama,apparmor,bpf`, overriding and dropping SELinux.
- **Remediation:**
  1. In `_edit_cmdline_bpf_lsm()` / `_revert_cmdline_bpf_lsm()`, strip `#`-comment lines (or split on all ASCII whitespace including `\n`/`\r` inside `_tokenize_cmdline()` while preserving comment lines separately).
  2. In `_edit_grub_bpf_lsm()`, when a later assignment to `key` references `$key` / `${key}` (e.g., `$GRUB_CMDLINE_LINUX`), preserve the effective chain of prior assignments when scanning for existing `lsm=` tokens (and edit the existing `lsm=` in place or raise `ValueError` fail-closed rather than emitting a duplicate `lsm=` that overrides SELinux).

---

## 6. Production File Integrity Proof (Read-Only Guarantee)

Exact output of `git diff --name-only`:

```text
(empty — zero modified tracked or production files)
```

Exact output of `git status --short`:

```text
?? research/hearthsetup_v1/redteam/RT_LAW5D_AUDIT_REPORT.md
?? research/hearthsetup_v1/redteam/rt_law5d_audit.py
?? research/hearthsetup_v1/redteam/rt_law5d_report.json
```

Only the three designated Round 5 Law 5d audit artifacts under `research/hearthsetup_v1/redteam/` were created; all production files (`HearthAV/`, `install-hearthav.sh`, `README.md`), corpus/state files, and all prior immutable audit artifacts (`rt_law4_*`, `rt_law5_*`, `rt_law5b_*`, `rt_law5c_*`) remain 100% untouched.
