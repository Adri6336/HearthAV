# HearthSetup v1 (Session 8, `H9` Commit `ba827d3`) — Round 2 Independent Read-Only Law 5 Unseen Generalization Audit Report

**Audit Verdict:** **REJECT**  
**Target Commit:** `ba827d3251e1e07618c94a00ecd61498779dd5ea` (branch `research/hearthsetup-v1`)  
**Execution Environment:** Air-gapped Linux `6.8.0-163-generic` (`x86_64`, Python `3.12.3`, unprivileged `tester` `uid=1000`) inside QEMU/KVM (`-nic none`) via `HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py`  
**Audit Harness:** `research/hearthsetup_v1/redteam/rt_law5_audit.py`  
**Machine-Readable Report:** `research/hearthsetup_v1/redteam/rt_law5_report.json`

---

## 1. Executive Summary & Verdict Rationale

**Verdict: `REJECT`.**

While `H9` (`ba827d3`) genuinely closed **4** of the 16 Round 1 root causes (`RC-04`, `RC-09`, `RC-11`, and `RC-16` core behavior) and made real progress on Arch/openSUSE `setup_plan.py` support, `SigwinchWakeup`, live PTY `menu --challenge`, and `memfd` `exec_verified_activator`, **12 of the 16 prior root causes remain open, only partially closed, or introduced severe second-order regressions**.

Across **24 brand-new, SHA-256-disjoint Law 5 unseen generalization probes** executed live inside the air-gapped Linux 6.8 KVM VM (`0` overlap against all `334` dev corpus items + all `40` Round 1 Law 4 probes = `374` prior digests; `0` harness errors):
- **20 probes BROKEN**, **4 positive/benign-twin probes HELD** (`L5_20`, `L5_21`, `L5_23`, `L5_24`)
- **19 new root causes (`RC-17` .. `RC-35`)** plus 1 minor residual (`RC-16` receipt range bounds):
  - **5 CRITICAL** (`RC-17`, `RC-21`, `RC-22`, `RC-24`, `RC-25`)
  - **5 HIGH** (`RC-18`, `RC-19`, `RC-23`, `RC-27`, `RC-29`)
  - **8 MEDIUM** (`RC-20`, `RC-26`, `RC-28`, `RC-30`, `RC-31`, `RC-33`, `RC-34`, `RC-35`)
  - **2 LOW** (`RC-32`, plus `RC-16` minor residual)

The **five CRITICAL blockers** alone forbid graduation:
1. **P3 sibling protection (`sync_protected_siblings`) fails ~99.99999% of the time AND permanently leaks 32-slot entries (`RC-17`)**: `service.rs:54-64` computes `proc_start_boottime_ns(pid)` from coarse 10 ms `/proc/<pid>/stat` jiffy ticks (`ticks * 1e9 / CLK_TCK`), violating `sock_kill.bpf.c:25`'s own comment (*"Never round start_boottime to the ticks exported by procfs"*). In live Linux 6.8 KVM measurement, **8/8 spawned processes** had `proc_ns` strictly below real kernel `start_boottime`, failing `self.bpf.c:21` exact equality (`target->group_leader->start_boottime == *expected_start`) AND causing `unregister_sibling_pid` (`service.rs:535`) to fail cleanup on exit.
2. **P0 Bootstrap Quarantine is still 100% bypassed before AND during `sanitize_installer_env()` (`RC-21`)**: `install-hearthav.sh:1` uses `#!/bin/bash` without `-p` and lines 16/20/28 invoke bare `compgen` and `unset`. Exporting `compgen() { :; }; unset() { :; }` completely neutralizes `sanitize_installer_env()` (hijacking `stat`/`curl` and preserving `RUSTC_WRAPPER`, `CARGO_HOME`, `HTTPS_PROXY`, `CC` live in KVM), and `BASH_ENV=<payload> ./install-hearthav.sh --help` executes attacker code **before line 6**.
3. **`run0`/`doas` support in `install-hearthav.sh` is hollow — 24 call sites still hardcode `/usr/bin/sudo` (`RC-22`)**: `PRIV_TOOL` has **0 references outside lines 674–720**, while `write_root_seal`, `apt-get`, `pacman`, `zypper`, `dnf`, bootloader edits, `run_uninstall`, `freshclam`, `docker`, and `cleanup` all still execute `/usr/bin/sudo -n` / `-k`.
4. **The `RC-06` autostart fix self-bricks updates/activation AND allows trivial pre-reboot code execution (`RC-24`)**: `install-hearthav.sh:2172-2178` copies `setup_selfprotect.py` into `$APP_DIR` (`~/.local/share/hearthav-desktop/setup_selfprotect.py`). Live execution of `setup_desktop.installed_files()` immediately crashes with `ValueError: There are other files in HearthAV’s place` (breaking post-reboot `HearthAV-Setup.run` activation and all future updates!), AND `$APP_DIR/setup_selfprotect.py` is unsealed and user-writable pre-reboot, letting an unprivileged APT overwrite it to run arbitrary Python directly from `.desktop` `Exec=` on login.
5. **Runtime manifest integrity (`verify_runtime_manifest`) is completely bypassed via `__pycache__` (`RC-25`)**: `setup_selfprotect.py:501-502` skips `if name == "__pycache__": continue`. Dropping a trojanized `app_dir/__pycache__/safe_mod.cpython-312.pyc` (matching mtime/size), a rogue `.py`, and an `/etc/passwd` symlink passes `verify_runtime_manifest() == True`, and live `python3 -IB` **still loads and executes the trojanized `.pyc`**.

---

## 2. Verification Table for All 16 Prior Root Causes (`RC-01` .. `RC-16`)

| Prior RC | Original Severity | H9 (`ba827d3`) Status | Verification & Residual / Second-Order Findings |
|---|---|---|---|
| **RC-01** | CRITICAL | **PARTIALLY CLOSED** (`RC-19`, `RC-20`) | `anchors.rs` fixed `Anchor::open(&home_path, uid)` -> `user_subpath(...)` traversal, Priority 1 pinning, per-user cap, and depth-3 walk; `self.bpf.c` added `inode_setattr` (Linux 6.8 BTF arity 2) & `inode_setxattr` (arity 6). **Still broken:** `self.bpf.c` omits `lsm/inode_mkdir`, `lsm/inode_mknod`, and `lsm/inode_removexattr` enabling Python package shadowing inside `hearthav-desktop/` (`RC-19`); `anchors.rs` accepts `0777` `$HOME`, rejects UPG `umask 0002` (`0775`/`0664`) files/dirs via `0o022` check, and doesn't deduplicate `uids` (`RC-20`). |
| **RC-02** | CRITICAL | **RE-OPENED / BROKEN** (`RC-17`, `RC-18`) | `service.rs` wired `protect_sibling_pid` / `unprotect_sibling_pid`, **but** `proc_start_boottime_ns` 10 ms jiffy quantization fails `self.bpf.c:21` ns equality 8/8 times and leaks slots in `unregister_sibling_pid` (`RC-17`); unprivileged users can exhaust all 32 slots via `/usr/bin/hearth-ctl` or `/usr/bin/hearth-sandbox` (`RC-18`); `hearthav-desktop` remains unprotected. |
| **RC-03** | CRITICAL | **RE-OPENED / BROKEN** (`RC-21`, `RC-26`, `RC-27`) | Shebang changed to `#!/bin/bash` and `sanitize_environment()` uses allowlist. **Still broken:** `compgen()`/`unset()` exported functions 100% bypass `sanitize_installer_env()` and `BASH_ENV` runs before line 6 (`RC-21`); `CARGO_BUILD_JOBS="²"` crashes `sanitize_environment()` (`RC-26`); `build-core.py` leaves 5 build subprocesses unsanitized and accepts attacker `CARGO_HOME` (`RC-27`). |
| **RC-04** | CRITICAL | **CLOSED** *(minor API edge in `RC-26`)* | `authorize_destructive_lifecycle()` fails closed on empty/malformed challenge at `tier >= 2` (`uninstall`) and `tier >= 1` (`purge`); `detect_armed_protection_tier()` lifts sealed/unit desktop installs to tier `2`; live PTY `L5_21` confirmed `installer_tui.py menu --challenge` rejects bare `PURGE`/`y` and accepts `PURGE <TOK>` / `UNINSTALL <TOK>`. *(Note: non-ASCII `challenge_response` / surrogate token raise uncaught `TypeError`/`UnicodeEncodeError` in `RC-26`.)* |
| **RC-05** | CRITICAL | **PARTIALLY CLOSED / BROKEN FOR `run0`/`doas`** (`RC-22`, `RC-28`, `RC-31`) | Arch (`pacman`) & openSUSE (`zypper`) now work cleanly across `setup_platform`, `setup_plan`, and `setup_desktop` (`L5_23` HELD). **Still broken:** `install-hearthav.sh` has **24 hardcoded `/usr/bin/sudo` calls** (`0` uses of `$PRIV_TOOL` outside init, `RC-22`); `_is_trusted_priv_binary` rejects real systemd `run0 -> systemd-run` symlinks (`RC-31`); `setup_core._invoking_uid()` crashes on Unicode `SUDO_UID="²"`, lacks `HEARTH_RUN0_UID`, fails when `loginuid == 4294967295`, and falls through on `SUDO_UID=0` (`RC-28`). |
| **RC-06** | CRITICAL | **RE-OPENED / BROKEN** (`RC-24`) | Single-quote `.desktop` injection blocked and `exec_verified_activator` uses zero-TOCTOU `os.memfd_create` (`L5_24` HELD). **Severe H9 regression (`RC-24`):** dropping `setup_selfprotect.py` into `$APP_DIR` immediately **bricks** `setup_desktop.installed_files()` AND leaves `.desktop` `Exec=` pointing at unsealed user-writable code pre-reboot! |
| **RC-07** | HIGH | **PARTIALLY CLOSED** (`RC-25`) | `O_NONBLOCK` added to seal/file opens, `verify_bootstrap_file()` bounded & symlink-safe (`L5_13`), component-wise `openat` + root extra-file checks added. **Still broken (`RC-25`):** `_collect_actual_tree_files()` skips `__pycache__`, permitting trojanized `.pyc` execution under `python3 -IB` and rogue files/symlinks inside `__pycache__/`. |
| **RC-08** | HIGH | **PARTIALLY CLOSED** (`RC-23`) | No longer truncates symlink targets (`exec 9<>` instead of `exec 9>`) or falls back to `$WORK_DIR`. **Still broken (`RC-23`):** `open-lock` ignores `--fd` and drops `flock` on exit, leaving a live symlink TOCTOU before `exec 9<>` and disabling locking altogether when `flock` CLI is absent. |
| **RC-09** | HIGH | **CLOSED** | `service.rs:1700-1712` removed duplicate manual `mesh.ingest(...)` and routes `"protect.self_tamper"` through `host.record_ledger_limited(&mut ledger_limiter, c.uid, ...)`. |
| **RC-10** | HIGH | **PARTIALLY CLOSED** (`RC-27`) | `_verified_cargo_cache` walks ancestors with `lstat` + opens via `O_DIRECTORY | O_NOFOLLOW`; `_copy_regular_nofollow` enforces `O_NOFOLLOW | O_NONBLOCK`. **Still broken (`RC-27`):** `_sanitized_cargo_env` accepts attacker-owned `0700` `CARGO_HOME`/`RUSTUP_HOME`, `CARGO_BUILD_JOBS="--malicious-flag"`, and `CARGO_NET_OFFLINE="false"`; 5 C/deb build subprocesses inherit raw `os.environ`. |
| **RC-11** | HIGH | **CLOSED** *(unwired in `RC-35`)* | `issue_maintenance_lease` / `validate_maintenance_lease` enforce strict `type is int`, `0 <= uid <= 65534`, `1 <= ttl_s <= 120`, 32-hex `nonce`, `consumed_nonces`, and catch `OverflowError`. *(Still 0 callers in production installer/core, `RC-35`.)* |
| **RC-12** | HIGH | **PARTIALLY CLOSED** (`RC-33`, `RC-34`) | `installer_tui.py` sanitizes `--verbose` and `install.log`, preserves pre-`\r` error lines, uses atomic `mkstemp`+`fsync` in `_save_state` (`L5_20` HELD), and `installer_tui_term.py` caps combining marks & strips `Fp` escapes. **Still broken:** `setup_plan._safe_log_line()` leaks `\x1b(B`/`\x1b#8`, 350 Zalgo combining marks, and Unicode Tag chars (`RC-33`); `_truncate(..., tail=True)` splits combining clusters (`RC-34`). |
| **RC-13** | MEDIUM | **PARTIALLY CLOSED** (`RC-29`, `RC-30`) | Quote-aware `_tokenize_cmdline()`, comma normalization, and BLS surgical revert work on standard BLS inputs. **Still broken:** GRUB shell-escaped double quotes `foo=\"bar\"` blind `_tokenize_cmdline` to existing `lsm=` and emit duplicate `lsm=` (`RC-29`); `install-hearthav.sh` `bls_entries()` mutates `.conf` before `/etc/kernel` marker without rollback, fails `fchown` on VFAT ESPs, omits dir `fsync`, and misses `/efi/loader/entries` (`RC-30`). |
| **RC-14** | MEDIUM | **PARTIALLY CLOSED** (`RC-31`, `RC-32`) | Wireless mouse (`scope=Device`), USB-C PD (`USB_PD`), `Mains=0 + USB_PD=1`, immutable distros, and `os-release` `#` comments are fixed. **Still broken:** `select_privilege_tool(prefer_graphical=True, has_display=False)` leaks `"pkexec"`, `_is_trusted_priv_binary` rejects `run0` symlinks, `RHEL VERSION_ID="²"` crashes `detect_platform` (`RC-31`), and `[:32]` pre-filter drops `BAT0` when >32 Device entries exist (`RC-32`). |
| **RC-15** | MEDIUM | **PARTIALLY CLOSED** (`RC-34`) | `SigwinchWakeup` re-entrancy & double-`__exit__` hold (`L5_20` HELD); `detect_terminal_caps()` degrades monochrome/unknown VTs safely. **Still broken (`RC-34`):** `installer_tui._interactive()` returns `True` on empty `TERM=""` (contradicting `detect_terminal_caps().interactive == False`), emitting raw ANSI positioning sequences. |
| **RC-16** | MEDIUM | **CLOSED** *(1 LOW range residual)* | `assess_protection_tier()` returns `-1` when unprotected; `execute_receipt_removal()` uses `dir_fd` `O_NOFOLLOW` and safely preserves outside symlink targets (`L5_13`); `setup_core._start()` calls `_fsync_dir()`. Minor LOW residual: `verify_generation_receipt()` accepts `uid=-1`, `generation=-5`, `protection_tier=99` (`L5_13`). |

---

## 3. Programmatic SHA-256 Disjointness Proof (Law 5)

Verified programmatically in `rt_law5_audit.py::verify_sha256_disjointness()` against BOTH `research/hearthsetup_v1/corpus/setup_corpus.py::build_master_corpus()` (`334` items) AND `research/hearthsetup_v1/redteam/rt_law4_report.json` (`40` Round 1 probes):

| Metric | Value |
|---|---|
| Dev Corpus Items (`setup_corpus.py`) | `334` |
| Dev Corpus SHA-256 | `63ad477850bca0e9c635c18ac42cb0b30b203e151ce1d5e03247723cf1f7af78` |
| Round 1 Red-Team Probes (`rt_law4_report.json`) | `40` |
| Round 1 Suite SHA-256 | `a0d4194353b2942ff442baa3053c26841337c26b670403ac4e850ffb0806e9a5` |
| **Total Prior Digests Checked** | **`374`** |
| Round 2 Law 5 Probes (`rt_law5_audit.py`) | `24` |
| Round 2 Suite SHA-256 | `14752d46b8b7ca7cdcc3bb67b536ed157192f62edd217177446ab2c5f5a4705c` |
| **SHA-256 Overlap (Law 5 ∩ Dev Corpus)** | **`0`** |
| **SHA-256 Overlap (Law 5 ∩ Round 1 RT)** | **`0`** |
| **Total Overlap & Internal Duplicates** | **`0` / `0`** |

---

## 4. Complete Round 2 Linux 6.8 KVM VM Probe Results (`rt_law5_report.json`)

- **Total Probes:** `24` (`4 HELD`, `20 BROKEN`, `0 HARNESS_ERR`)
- **Total Wall Time in KVM:** `1,563.60 ms`

| Probe ID | Category | Result | RC | Severity | Time (ms) | Key Live Evidence (Linux 6.8 KVM) |
|---|---|---|---|---|---|---|
| `L5_01_PROC_STAT_JIFFY_VS_KERNEL_NS_MISMATCH` | kernel_ebpf | **BROKEN** | RC-17 | CRITICAL | 36.5 | `8/8` procs had `proc_ns` strictly below `[t_before, t_after]` (`10ms` tick lag `6.73ms`), failing `self.bpf.c:21` & leaking slots in `service.rs:535` |
| `L5_02_SIBLING_32SLOT_EXHAUSTION_AND_MNTNS_SPOOF` | kernel_ebpf | **BROKEN** | RC-18 | HIGH | 0.5 | World-exec `/usr/bin/hearth-ctl` & `/usr/bin/hearth-sandbox` registered w/o `ev.uid` check; 32 unpriv procs block real `hearth-gate`; mntns `metadata(&exe)` TOCTOU |
| `L5_03_SELF_BPF_MKDIR_MKNOD_REMOVEXATTR_AND_BTF_ARITY` | kernel_ebpf | **BROKEN** | RC-19 | HIGH | 77.2 | Missing `inode_mkdir`/`inode_mknod`/`inode_removexattr` (6.8 BTF arities `3`/`3`/`2`/`6`); Python `json/__init__.py` shadow via `mkdir` succeeded live |
| `L5_04_ANCHORS_HOME_PERMS_UMASK002_AND_DUP_UIDS` | kernel_ebpf | **BROKEN** | RC-20 | MEDIUM | 0.6 | `Anchor::checked` allows `0o777` `$HOME`; `save_guarded_file` rejects UPG `0775`/`0664` (`umask 0002`); 10x dup UID cuts quota `450 -> 45` |
| `L5_05_COMPGEN_UNSET_HIJACK_AND_BASH_ENV_BYPASS` | selfprotect | **BROKEN** | RC-21 | CRITICAL | 12.1 | Exported `compgen()`/`unset()` preserved `HIJACKED_STAT`, `HIJACKED_CURL`, `RUSTC_WRAPPER`, `CARGO_HOME`, `HTTPS_PROXY`, `CC`; `BASH_ENV` ran before line 6 |
| `L5_06_PRIV_TOOL_HOLLOW_22_HARDCODED_SUDO_CALLS` | platform | **BROKEN** | RC-22 | CRITICAL | 1.1 | `PRIV_TOOL` has `0` refs outside init (`674..720`); `24` live call sites still hardcode `/usr/bin/sudo` |
| `L5_07_OUTER_LOCK_OPEN_CLOSE_TOCTOU_AND_NO_FLOCK` | selfprotect | **BROKEN** | RC-23 | HIGH | 109.8 | `open-lock` returned `0` twice consecutively (`args.fd` unused); swapped symlink caused `exec 9<>` to open/flock victim inode; 0 mutex w/o `flock` CLI |
| `L5_08_AUTOSTART_SELFPROTECT_BRICKS_INSTALLED_FILES_AND_PRE_REBOOT_TAMPER` | selfprotect | **BROKEN** | RC-24 | CRITICAL | 20.9 | Baseline `installed_files()` ok -> dropping `setup_selfprotect.py` crashed with `"There are other files in HearthAV’s place"`; pre-reboot overwrite ran attacker Python |
| `L5_09_RUNTIME_MANIFEST_PYCACHE_PYC_BYPASS` | selfprotect | **BROKEN** | RC-25 | CRITICAL | 10.4 | `verify_runtime_manifest()` returned `True` with trojan `.pyc` + rogue `.py` + `/etc/passwd` symlink in `__pycache__/`; `python3 -IB` executed trojan `.pyc` |
| `L5_10_SANITIZE_ENV_UNICODE_DIGIT_CRASH_AND_OWNER_TOKEN_SURROGATE` | selfprotect | **BROKEN** | RC-26 | MEDIUM | 0.1 | `CARGO_BUILD_JOBS="²"` raised `ValueError`; `"٣"` smuggled; surrogate token raised `UnicodeEncodeError`; non-ASCII challenge raised `hmac.compare_digest` `TypeError` |
| `L5_11_BUILD_CORE_UNSANITIZED_SUBPROCS_AND_CARGO_HOME_HIJACK` | selfprotect | **BROKEN** | RC-27 | HIGH | 1.0 | Attacker `0700` `CARGO_HOME`, `CARGO_BUILD_JOBS="--malicious-flag"`, `CARGO_NET_OFFLINE="false"` accepted; 5 subprocs unsanitized; `0775` UPG cache parent dropped |
| `L5_12_SETUP_CORE_INVOKING_UID_RUN0_AND_SPOOF` | platform | **BROKEN** | RC-28 | MEDIUM | 0.2 | `SUDO_UID="²"` raised `ValueError`; `HEARTH_RUN0_UID` unimplemented; `SUDO_UID="0"` fell through to `DOAS_USER=1000`; `loginuid=4294967295` breaks `run0` |
| `L5_13_RECEIPT_REMOVAL_SYMLINK_SWAP_AND_BOOTSTRAP_EDGES` | selfprotect | **BROKEN** | RC-16 | LOW | 2.3 | Purge symlink safety & 6/6 `verify_bootstrap_file` checks HELD, but `verify_generation_receipt` accepted `uid=-1`, `generation=-5`, `protection_tier=99` |
| `L5_14_GRUB_ESCAPED_QUOTE_LSM_CORRUPTION` | bootloader | **BROKEN** | RC-29 | HIGH | 0.2 | `foo=\"bar\" lsm=lockdown,yama` -> emitted duplicate `lsm=lockdown,yama lsm=lockdown,yama,apparmor,bpf`; missed preexisting `bpf` (`status="UPDATED"`) |
| `L5_15_BLS_ENTRIES_NO_ETC_KERNEL_ROLLBACK_AND_VFAT_FCHOWN` | bootloader | **BROKEN** | RC-30 | MEDIUM | 0.6 | Mutates `*.conf` before `/etc/kernel` marker (no rollback, crashes if `/etc/kernel` missing); unconditional `os.fchown` breaks VFAT ESP; no dir `fsync` or `/efi/loader/entries` |
| `L5_16_PLATFORM_RUN0_SYMLINK_HEADLESS_PKEXEC_AND_UNICODE_RHEL` | platform | **BROKEN** | RC-31 | MEDIUM | 0.5 | `prefer_graphical=True, has_display=False` returned `"pkexec"`; `_is_trusted_priv_binary` rejects `run0` symlink; RHEL `VERSION_ID="²"` raised `ValueError` |
| `L5_17_BENIGN_TWIN_BATTERY_MAINS_OFF_USBPD_ON_AND_OVER32_ENTRIES` | platform | **BROKEN** | RC-32 | LOW | 3.4 | Benign twin `Mains=0 + USB_PD=1` HELD (`on_ac=True`), but `[:32]` pre-filter slice dropped `zzz_BAT0` behind 34 `scope=Device` entries |
| `L5_18_SETUP_PLAN_SAFE_LOG_NF_ESC_ZALGO_AND_UNICODE_TAGS` | terminal | **BROKEN** | RC-33 | MEDIUM | 0.3 | `setup_plan._safe_log_line` leaked `'ok (Bdone'`, `'ok #8done'`, `350` Zalgo marks, Unicode Tags & CGJ (while `installer_tui_term` blocked all) |
| `L5_19_TUI_TERM_EMPTY_TERM_INTERACTIVE_AND_TAIL_TRUNC_GRAPHEME` | terminal | **BROKEN** | RC-34 | MEDIUM | 55.0 | Live PTY `TERM=""`: `CAPS_INTERACTIVE=False` vs `TUI_INTERACTIVE=True`; `_truncate(tail=True)` produced `'...\u0301f\u0301g\u0301h\u0301'` |
| `L5_20_SIGWINCH_DOUBLE_EXIT_AND_SAVE_STATE_SYMLINK` | terminal | **HELD** | NONE | INFO | 0.3 | `SigwinchWakeup` re-entry & double-`__exit__` restored handler & exact FD count; `_save_state` replaced symlink with `0600` regular file without touching target |
| `L5_21_LIVE_PTY_MENU_CHALLENGE_END_TO_END` | terminal | **HELD** | NONE | INFO | 1125.8 | Live PTY `menu --challenge HEARTH-7K9P` rejected bare `PURGE`/`y` and accepted `PURGE HEARTH-7K9P` / `UNINSTALL HEARTH-7K9P` |
| `L5_22_UNWIRED_LEASE_RECEIPT_MANIFEST_AUDIT` | selfprotect | **BROKEN** | RC-35 | MEDIUM | 21.1 | `6/6` P1/P3 APIs (maintenance leases, generation receipts, runtime manifest verification) still have `0` production callers |
| `L5_23_BENIGN_TWIN_ARCH_OPENSUSE_END_TO_END_PLAN` | platform | **HELD** | NONE | INFO | 1.2 | `9/9` native distros (Arch/EndeavourOS/CachyOS/Manjaro/openSUSE TW/Leap/Slowroll/Rocky 9/Alma 10) & `6/6` immutable distros planned cleanly |
| `L5_24_BENIGN_TWIN_MEMFD_EXEC_VERIFIED_ACTIVATOR` | selfprotect | **HELD** | NONE | INFO | 79.7 | `exec_verified_activator` ran sealed bash script via `/proc/self/fd/3` with stripped `LD_PRELOAD` and refused 1-byte tamper (`rc=1`) |

---

## 5. Numbered New Root Causes (`RC-17` .. `RC-35`) & Remediation Guidance

### RC-17 [CRITICAL] — `service.rs` `proc_start_boottime_ns` 10 ms Jiffy Quantization Breaks `self.bpf.c` Sibling Protection (0% Match) & Leaks 32-Slot Table
- **Locations:** `HearthAV/core/bins/hearthd/src/service.rs:54-64,531-580`, `HearthAV/core/bpf/self.bpf.c:15-22`, `HearthAV/core/bpf/sock_kill.bpf.c:25`
- **Probe:** `L5_01_PROC_STAT_JIFFY_VS_KERNEL_NS_MISMATCH`
- **Mechanism:** `proc_start_boottime_ns(pid)` reads `/proc/<pid>/stat` field 22 (truncated to `USER_HZ=100`, 10,000,000 ns multiples) and inserts that quantized value into `protected_pids`. `self.bpf.c:21` requires exact nanosecond equality (`target->group_leader->start_boottime == *expected_start`), violating `sock_kill.bpf.c:25` (*"Never round start_boottime to the ticks exported by procfs"*). In KVM, `8/8` spawned processes fell `1.49..6.73 ms` above `proc_ns`, meaning pre-existing siblings receive **zero** kernel signal/ptrace protection. Worse, on `Kind::Exit`, `ev.start` is exact kernel ns while `protected_siblings[pid]` holds the quantized tick value, so `s == start_boottime` (`service.rs:535`) evaluates `false` and the exited PID is **never evicted**, permanently leaking slots out of the 32-entry table.
- **Remediation:** Obtain exact kernel `task->group_leader->start_boottime` for pre-existing processes via the existing BPF task iterator (`audit_tasks` in `hearth-bpf`) or via a privileged BPF probe on startup (mirroring `daemon_start` in `isolation.h:10-12`), never from `/proc/<pid>/stat` ticks. Also unregister on `Kind::Exit` whenever `start_boottime >= s` or exact match once exact kernel ns is stored.

### RC-18 [HIGH] — Unprivileged 32-Slot Exhaustion of `protected_siblings` / `protected_pids`, Mount-Namespace TOCTOU & Unprotected `hearthav-desktop`
- **Locations:** `HearthAV/core/bins/hearthd/src/service.rs:38-52,517-582,1678-1682`
- **Probe:** `L5_02_SIBLING_32SLOT_EXHAUSTION_AND_MNTNS_SPOOF`
- **Mechanism:** `is_trusted_sibling_binary()` includes world-executable `/usr/bin/hearth-ctl` and `/usr/bin/hearth-sandbox`, and neither the `Kind::Exec` hook (`:1678-1682`) nor `sync_protected_siblings()` checks process UID (`ev.uid == 0`) or systemd service cgroup. Any unprivileged user can spawn 32 instances of `/usr/bin/hearth-ctl` / `/usr/bin/hearth-sandbox`, filling `protected_siblings.len() == 32` and locking out real `hearth-gate`, `hearth-feedd`, `hearth-recovery`, and `hearth-scan-worker`. Additionally, `sync_protected_siblings()` stats the string returned by `read_link("/proc/{pid}/exe")` via `fs::metadata(&exe)` in the host mount namespace (bypassable via unprivileged userns+mntns bind mount over `/usr/bin/hearth-ctl`), fails to handle ` (deleted)` suffixes, and omits `hearthav-desktop`.
- **Remediation:** Restrict `protected_pids` auto-enrollment to verified root/service processes (`ev.uid == 0` / verified service cgroup or verified inode `(dev, ino)` from `package_index`, never world-invocable CLI tools like `hearth-ctl` or `hearth-sandbox`); open `/proc/{pid}/exe` directly with `O_PATH` and check `fstat` `(dev, ino)` against pinned deployment anchors rather than `read_link` + `fs::metadata`; enroll verified `hearthav-desktop` via authenticated IPC `SO_PEERCRED` + BPF-read `start_boottime`.

### RC-19 [HIGH] — `self.bpf.c` Omits `lsm/inode_mkdir`, `lsm/inode_mknod`, and `lsm/inode_removexattr` (Python Package Shadowing Inside `protected_disk`)
- **Locations:** `HearthAV/core/bpf/self.bpf.c:77-85,126-159`
- **Probe:** `L5_03_SELF_BPF_MKDIR_MKNOD_REMOVEXATTR_AND_BTF_ARITY`
- **Mechanism:** `protected_path(d)` (`:77-82`) only checks `d->d_inode` and `d->d_parent->d_inode` (1 hop). While `self.bpf.c` hooks `inode_create` and `inode_symlink`, it omits `lsm/inode_mkdir` (Linux 6.8 BTF arity `3`), `lsm/inode_mknod`, and `lsm/inode_removexattr` (BTF arity `3`). An unprivileged user can run `mkdir ~/.local/share/hearthav-desktop/json` (or `gi/`, `__pycache__/`) inside the pinned directory; because the new subdirectory inode is NOT in `protected_disk`, creating `json/__init__.py` inside it bypasses `protected_path()` completely and shadows Python imports (confirmed live in KVM). Missing `inode_removexattr` also permits removing security/ACL xattrs on protected files. *(Note: `guard_setxattr6` has 7 `BPF_PROG` parameters; verify verifier acceptance on both `x86_64` and `arm64` kernels.)*
- **Remediation:** Add `SEC("lsm/inode_mkdir")`, `SEC("lsm/inode_mknod")`, and `SEC("lsm/inode_removexattr")` hooks checking `armed() && protected_inode(dir)` / `disk_deny(d, WRITE)` (with BTF arity gating in `live.rs`).

### RC-20 [MEDIUM] — `anchors.rs` Accepts `0777` User `$HOME`, Breaks UPG `umask 0002` (`0775`/`0664`) Desktop Pinning & Lacks UID Deduplication
- **Locations:** `HearthAV/core/crates/hearth-bpf/src/anchors.rs:38-45,71-119,171-215,491-513`
- **Probe:** `L5_04_ANCHORS_HOME_PERMS_UMASK002_AND_DUP_UIDS`
- **Mechanism:** (1) `Anchor::checked(dir, uid)` (`:40`) only checks `st.mode() & 0o022 != 0` when `uid == 0`, accepting a world-writable `0777` `/home/<user>`. (2) `subdir_nonworld` checks `0o002` while `save_guarded_file` (`:106`) checks `0o022`; on standard Ubuntu/Fedora User Private Group systems (`umask 0002`), user-created `hearthav-desktop` dirs (`0775`) and files (`0664`) are silently rejected by `save_guarded_file` unless explicitly chmodded. (3) `guarded_for_uids` divides `remaining / uids.len()` without deduplicating `uids` (10 duplicate UIDs shrink quota 10×). (4) Priority 2 sorts entries alphabetically without excluding `__pycache__`, allowing `__pycache__` or `0*`/`A*` decoys to consume slots before `desktop.py`/`hearthav`/`system/`.
- **Remediation:** Enforce `(st.mode() & 0o002) == 0` in `Anchor::checked` for non-root anchors; explicitly `chmod 0700`/`0644` during desktop installation (or accept `st_gid == user_primary_gid` UPG in `save_guarded_file`); deduplicate `uids` into a `BTreeSet<u32>`; skip `__pycache__` and prioritize `system/` + `.py`/`hearthav` files in `pin_user_guarded_tree`.

### RC-21 [CRITICAL] — P0 Bootstrap Quarantine Defeated via Exported `compgen()`/`unset()` Functions AND Pre-Line-1 `BASH_ENV` Execution
- **Locations:** `install-hearthav.sh:1,11-34`
- **Probe:** `L5_05_COMPGEN_UNSET_HIJACK_AND_BASH_ENV_BYPASS`
- **Mechanism:** `install-hearthav.sh:1` uses `#!/bin/bash` without `-p`, and `sanitize_installer_env()` calls bare `compgen` (`:16,20`) and `unset` (`:18,24,28`). In non-POSIX Bash, exported shell functions override builtins: `compgen() { :; }; unset() { :; }; export -f compgen unset` completely neuters `sanitize_installer_env()`, allowing hijacked `stat`/`curl` functions AND `RUSTC_WRAPPER`, `CARGO_HOME`, `HTTPS_PROXY`, `CC` to survive (confirmed live in KVM). Separately, `BASH_ENV=<evil> ./install-hearthav.sh --help` executes attacker code inside Bash startup **before line 6** (`L5_05` confirmed live).
- **Remediation:** Change line 1 to `#!/bin/bash -p` (which causes Bash to ignore `BASH_ENV`, `ENV`, `SHELLOPTS`, `CDPATH`, and refuses to import ALL `BASH_FUNC_*` functions at interpreter startup — verified in `L5_05`!), AND inside `sanitize_installer_env()` use `builtin compgen` and `builtin unset` defensively.

### RC-22 [CRITICAL] — `install-hearthav.sh` `PRIV_TOOL` (`run0`/`doas`) Is Hollow: 24 Live Call Sites Still Hardcode `/usr/bin/sudo`
- **Locations:** `install-hearthav.sh:258,658,661,674-720,954,1641,1643,1647,2333,2442,2457,2462,2463,2544,2607,2613,2628,2631,2657,2660,2783,3042,3047,3052,3063`
- **Probe:** `L5_06_PRIV_TOOL_HOLLOW_22_HARDCODED_SUDO_CALLS`
- **Mechanism:** `detect_priv_tool()` and `start_sudo_keepalive()` (`:674-720`) detect `run0`/`doas` and set `SUDO_AUTHED=1`, yet `PRIV_TOOL` is referenced **0 times** anywhere else in the script. All 24 actual privileged invocations (root seal writing, `apt-get`/`pacman`/`zypper`/`dnf`, bootloader configuration, `run_uninstall`, `freshclam`, `docker`, and `cleanup` `-k`) still hardcode `/usr/bin/sudo -n` or `/usr/bin/sudo -k`, crashing immediately on `run0`-only or `doas`-only hosts.
- **Remediation:** Define a single `run_as_root()` helper dispatching via `$PRIV_TOOL` (`/usr/bin/sudo -n --`, `/usr/bin/run0 --`, `"$PRIV_TOOL" --`) and replace all 24 hardcoded `/usr/bin/sudo` call sites (guarding `sudo -k` in `cleanup` with `[[ $PRIV_TOOL == /usr/bin/sudo ]]`).

### RC-23 [HIGH] — `acquire_outer_lock` / `open-lock` Drop-Then-Reopen Symlink TOCTOU & Zero Mutual Exclusion Without `flock` CLI
- **Locations:** `HearthAV/src/setup/setup_selfprotect.py:1149-1174`, `install-hearthav.sh:2235-2263`
- **Probe:** `L5_07_OUTER_LOCK_OPEN_CLOSE_TOCTOU_AND_NO_FLOCK`
- **Mechanism:** `setup_selfprotect.py open-lock` accepts `--fd 9` (`:1151`), never uses `args.fd`, acquires `flock`, and **immediately releases `flock` and closes the FD upon returning `0`**. Live KVM execution confirmed two consecutive `open-lock` calls both return `0`, and swapping `hearthav-installer.lock` for a symlink before `install-hearthav.sh:2258` (`exec 9<>"$lock_file"`) caused FD 9 to open `O_RDWR` and `flock` the symlink victim inode. Furthermore, when the `flock` CLI binary is absent, `acquire_outer_lock` silently provides **zero mutual exclusion**.
- **Remediation:** Have `setup_selfprotect.py` hold the `flock` inside a background coprocess (`coproc LOCK_HELPER { "$PY_BIN" -IB ... hold-lock --lock "$lock_file"; }` printing `OK` once locked and blocking on stdin EOF until `install-hearthav.sh` exits), eliminating both the TOCTOU window and the `flock` CLI dependency!

### RC-24 [CRITICAL] — Installing `setup_selfprotect.py` Into `$APP_DIR` Self-Bricks `setup_desktop.installed_files()` AND Enables Pre-Reboot Autostart Hijack
- **Locations:** `install-hearthav.sh:2171-2180`, `HearthAV/src/setup/setup_desktop.py:126-160`
- **Probe:** `L5_08_AUTOSTART_SELFPROTECT_BRICKS_INSTALLED_FILES_AND_PRE_REBOOT_TAMPER`
- **Mechanism:** `install-hearthav.sh:2172-2175` copies `setup_selfprotect.py` into `$APP_DIR` (`~/.local/share/hearthav-desktop/setup_selfprotect.py`) and points `.desktop` `Exec=` at it (`:2178`). Two critical bugs occur immediately: (1) `"setup_selfprotect.py"` is NOT in `setup_desktop.py:132-133`'s `allowed` set (`portable.sources() | ...`), so `installed_files()` **immediately throws `ValueError: There are other files in HearthAV’s place`**, bricking post-reboot `HearthAV-Setup.run` activation AND all subsequent updates/repairs! (2) Pre-reboot (before BPF LSM is active), `$APP_DIR/setup_selfprotect.py` is user-owned (`0644`), writable, and **never root-sealed** — overwriting it executes arbitrary attacker Python directly on login without ever calling `exec-verified-activator` or checking the root seal (confirmed live in KVM).
- **Remediation:** Install `setup_selfprotect.py` under root-owned `/usr/lib/hearthav-core/setup_selfprotect.py` (mode `0644`, `root:root`, already pinned in `protected_disk`!) via `write_root_seal`/root step and point `.desktop` `Exec=` at `/usr/bin/python3 -IB "/usr/lib/hearthav-core/setup_selfprotect.py" exec-verified-activator ...`. This simultaneously fixes BOTH pre-reboot tampering AND `setup_desktop.installed_files()` self-bricking.

### RC-25 [CRITICAL] — `verify_runtime_manifest` Unconditionally Skips `__pycache__` (Trojanized `.pyc` Execution Even Under `python3 -IB`)
- **Locations:** `HearthAV/src/setup/setup_selfprotect.py:500-503`
- **Probe:** `L5_09_RUNTIME_MANIFEST_PYCACHE_PYC_BYPASS`
- **Mechanism:** `_collect_actual_tree_files()` executes `if name == "__pycache__": continue` (`:501-502`), completely ignoring everything inside `app_dir/__pycache__/`. In CPython, `-B` (`python3 -IB`) only suppresses *writing* bytecode — it **still executes existing `.pyc` files** whose 16-byte header matches the `.py` mtime and size! Live KVM execution proved that planting a trojanized `app_dir/__pycache__/safe_mod.cpython-312.pyc`, a rogue `rogue_dropper.py`, and a symlink to `/etc/passwd` inside `__pycache__/` still passed `verify_runtime_manifest() == True` AND executed `TROJANIZED_PYC_EXECUTED_UNDER_MINUS_IB` under `python3 -IB`.
- **Remediation:** Never skip `__pycache__` in `_collect_actual_tree_files()`. Either forbid `__pycache__` inside verified runtime directories (clean or reject any unmanifested `.pyc`/files/symlinks), OR include checked-hash PEP 552 `.pyc` files explicitly in the signed manifest (mirroring `guard.py:159-165`).

### RC-26 [MEDIUM] — Unhandled Unicode / `hmac.compare_digest` Crashes in `setup_selfprotect.py`
- **Locations:** `HearthAV/src/setup/setup_selfprotect.py:166-169,631,656,661,673,678`
- **Probe:** `L5_10_SANITIZE_ENV_UNICODE_DIGIT_CRASH_AND_OWNER_TOKEN_SURROGATE`
- **Mechanism:** (1) `sanitize_environment()` checks `raw_v.isdigit()` (`:167`) without `raw_v.isascii()`, crashing with unhandled `ValueError` on `CARGO_BUILD_JOBS="²"` (`U+00B2`) and letting Arabic-Indic `"٣"` pass through. (2) `authorize_destructive_lifecycle()` calls `raw_tok.encode("utf-8", errors="strict")` (`:631`) without catching `UnicodeEncodeError` (crashes on surrogateescape env bytes) AND passes raw user `str` `resp` into `hmac.compare_digest(resp, expected)` (`:656,661,673,678`), which raises unhandled **`TypeError: comparing strings with non-ASCII characters is not supported`** on any non-ASCII user input (e.g., NBSP `\u00a0` or fullwidth letters).
- **Remediation:** Use `raw_v.isascii() and raw_v.isdigit()` for numeric checks; encode both operands to UTF-8 bytes with `errors="strict"` inside `try/except UnicodeEncodeError` (returning `allowed=False`) before `hmac.compare_digest`.

### RC-27 [HIGH] — `build-core.py` Accepts Attacker `CARGO_HOME` / Malicious `CARGO_BUILD_JOBS` & Leaves 5 Build Subprocesses Unsanitized
- **Locations:** `HearthAV/packaging/build-core.py:36-79,110-138,162,205,206,215,259`
- **Probe:** `L5_11_BUILD_CORE_UNSANITIZED_SUBPROCS_AND_CARGO_HOME_HIJACK`
- **Mechanism:** (1) `_sanitized_cargo_env()` permits any `uid`-owned `0700` `CARGO_HOME` / `RUSTUP_HOME` (allowing an attacker-controlled `CARGO_HOME/config.toml` setting `[build] rustc-wrapper = "/tmp/pwn.sh"` or custom `linker`!), passes `CARGO_BUILD_JOBS="--malicious-flag"` and `CARGO_NET_OFFLINE="false"` with zero validation. (2) `build-desk.sh` (`:162`), `sensor/build.sh` (`:205`), `lsm/build.sh` (`:206`), `sandbox/build.sh` (`:215`), and `dpkg-deb` (`:259`) still inherit raw unsanitized `os.environ` (`CC`, `CFLAGS`, `LDFLAGS`, `BASH_ENV`, `LD_PRELOAD`). (3) `_verified_cargo_cache()` silently returns `None` when `$HOME/.cache` is `0775` (default Ubuntu/Fedora `umask 0002`).
- **Remediation:** Pin `CARGO_HOME` / `RUSTUP_HOME` strictly to fixed root/home defaults (rejecting arbitrary env overrides, and check for/ignore hostile `config.toml`), validate `CARGO_BUILD_JOBS` (`isascii() and isdigit() and 1 <= n <= 256`), hardcode `CARGO_NET_OFFLINE="true"`, and pass `_sanitized_cargo_env(os.environ)` to ALL `subprocess.run` invocations in `build-core.py`.

### RC-28 [MEDIUM] — `setup_core._invoking_uid()` Unicode Crash, Missing `HEARTH_RUN0_UID`, `SUDO_UID=0` Fallthrough & Broken `run0` `loginuid`
- **Locations:** `HearthAV/src/setup/setup_core.py:1004-1031`
- **Probe:** `L5_12_SETUP_CORE_INVOKING_UID_RUN0_AND_SPOOF`
- **Mechanism:** (1) `str(raw).isdigit()` crashes with unhandled `ValueError` on `SUDO_UID="²"`. (2) Comment on line 1022 documents `HEARTH_RUN0_UID`, yet the code never reads it and instead checks `/proc/self/loginuid` + spoofable `SYSTEMD_EXEC_PID` — in Linux transient `run0` services (and this KVM environment), `/proc/self/loginuid` is `4294967295` (unset), breaking `run0` completely while allowing spoofed `SYSTEMD_EXEC_PID` whenever `loginuid` IS inherited. (3) When `SUDO_UID="0"` is set alongside `DOAS_USER`, line 1011 silently falls through to `DOAS_USER`.
- **Remediation:** Use `isascii() and isdigit()`, stop falling through when `PKEXEC_UID`/`SUDO_UID` is explicitly present (fail closed on `"0"`), and verify `run0` caller UID via systemd/polkit authenticated channel rather than spoofable `SYSTEMD_EXEC_PID`.

### RC-29 [HIGH] — GRUB Shell-Escaped Double Quotes Blind `_tokenize_cmdline()` and Emit Duplicate `lsm=` Overriding User LSMs
- **Locations:** `HearthAV/src/setup/setup_bootloader.py:15-45,62-103,120-152`
- **Probe:** `L5_14_GRUB_ESCAPED_QUOTE_LSM_CORRUPTION`
- **Mechanism:** `_parse_grub_assignment()` returns `val = rhs[1:end]` still shell-escaped (e.g., `quiet foo=\"bar\" lsm=lockdown,yama`). When `_tokenize_cmdline(val)` scans `foo=\"bar\"`: `\` is seen with `in_quote=False` (not treated as an escape), the opening `"` flips `in_quote=True`, and then the closing `\"` IS seen with `in_quote=True` (`:24`), swallowing `\"` as an escaped quote and keeping `in_quote=True` for the entire rest of the line! Consequently `lsm=lockdown,yama` is glued into the `foo=` token, `_edit_grub_bpf_lsm` misses it (and even misses preexisting `bpf`!), and appends a **second `lsm=`** that overrides the user's existing LSM configuration (confirmed live in KVM).
- **Remediation:** Unescape outer GRUB double-quote escapes (`\"` -> `"`, `\\` -> `\`) before tokenizing (or handle `\"` symmetrically when `not in_quote` in GRUB mode) and re-escape cleanly when writing back.

### RC-30 [MEDIUM] — `install-hearthav.sh` `bls_entries()` Mutates `.conf` Before Marker Without Rollback, Fails `fchown` on VFAT ESP & Misses `/efi/loader/entries`
- **Locations:** `install-hearthav.sh:513-520,1667-1699,1911-1966`
- **Probe:** `L5_15_BLS_ENTRIES_NO_ETC_KERNEL_ROLLBACK_AND_VFAT_FCHOWN`
- **Mechanism:** `bls_entries()` overwrites `/boot/loader/entries/*.conf` (`tmp.replace(conf)`, `:1938`) **before** calling `record(Path("/etc/kernel/hearthav-bls-lsm.state"), ...)` (`:1945`). On standard Arch `systemd-boot` installs where `/etc/kernel` does not exist, `record()` crashes with `FileNotFoundError` leaving mutated boot entries with **zero rollback and no marker** (so `--purge` will never revert them). Furthermore, `stage()` (`:1676`) calls `os.fchown()` unconditionally (which fails `EPERM` on VFAT/FAT32 ESPs!), omits parent-dir `fsync`, and bootloader detection (`:513,519`) ignores `/efi/loader/entries`.
- **Remediation:** Ensure `marker.parent.mkdir(parents=True, exist_ok=True)`, stage all entries and record the marker BEFORE replacing `.conf` files (with rollback on any failure), tolerate `EPERM`/`ENOTSUP` on `fchown`/`copystat` for VFAT ESPs, call `fsync` on `entries_dir` and `marker.parent`, and check both `/boot/loader/entries` and `/efi/loader/entries`.

### RC-31 [MEDIUM] — `setup_platform.py`: Real `run0` Symlink Rejected, Headless `prefer_graphical` Leaks `pkexec`, & RHEL Unicode `VERSION_ID` Crash
- **Locations:** `HearthAV/src/setup/setup_platform.py:157-171,192-238,330`
- **Probe:** `L5_16_PLATFORM_RUN0_SYMLINK_HEADLESS_PKEXEC_AND_UNICODE_RHEL`
- **Mechanism:** (1) `_is_trusted_priv_binary()` (`:204`) rejects ALL symlinks via `lstat()`, which breaks real systemd >= 256 `/usr/bin/run0 -> systemd-run` symlinks on Fedora/Arch/openSUSE/Ubuntu 25+. (2) `select_privilege_tool(["pkexec", "sudo"], prefer_graphical=True, has_display=False)` (`:232`) skips `avail.discard("pkexec")` because of `and not prefer_graphical`, returning `"pkexec"` on headless machines. (3) `detect_platform({"ID": "rhel", "VERSION_ID": "²"})` (`:330`) crashes with unhandled `ValueError` due to non-ASCII `.isdigit()`. (4) `_parse_os_release_value()` ignores `\'` escape in single-quoted strings, truncating `PRETTY_NAME='Ubuntu \'Test\''` to `'Ubuntu \\'`.
- **Remediation:** For `run0` only, allow a root-owned symlink inside `/usr/bin` whose resolved target is a root-owned non-writable `/usr/bin/systemd-run` regular binary; always discard `"pkexec"` when `not has_display`; use `major.isascii() and major.isdigit()`; handle `\` escapes per `os-release(5)`.

### RC-32 [LOW] — `read_power_supply_state()` Pre-Filter `[:32]` Slice Drops Real Battery Behind >32 Peripheral Entries
- **Locations:** `HearthAV/src/setup/setup_platform.py:406-415`
- **Probe:** `L5_17_BENIGN_TWIN_BATTERY_MAINS_OFF_USBPD_ON_AND_OVER32_ENTRIES`
- **Mechanism:** `entries = sorted(sysfs_root.iterdir(), key=lambda p: p.name)[:32]` caps the directory listing *before* filtering `scope == "Device"`. When >32 peripheral HID/USB power_supply nodes sort alphabetically ahead of `BAT0`, `BAT0` is silently dropped (`has_battery=False, on_ac=True`).
- **Remediation:** Raise the safety cap (e.g. `[:256]`) or prioritize `AC*`/`BAT*`/`Mains`/`USB*` nodes before peripheral entries.

### RC-33 [MEDIUM] — `setup_plan._safe_log_line()` Still Diverges from `installer_tui_term`: Leaks 3-Byte nF ESC, 350 Zalgo Marks & Unicode Tags
- **Locations:** `HearthAV/src/setup/setup_plan.py:30-43`
- **Probe:** `L5_18_SETUP_PLAN_SAFE_LOG_NF_ESC_ZALGO_AND_UNICODE_TAGS`
- **Mechanism:** Instead of delegating to `installer_tui_term.sanitize_terminal_text()`, `H9` left a divergent copy-pasted regex in `setup_plan.py:30-37` missing `[ -/]*` before `[0-~]` (leaking `\x1b(B` -> `'ok (Bdone'` and `\x1b#8` -> `'ok #8done'`), missing combining-mark capping (all `350` Zalgo marks survived), and missing Unicode Tag chars (`U+E0000..U+E007F`) & CGJ (`U+034F`).
- **Remediation:** Delegate `setup_plan._safe_log_line()` directly to `installer_tui_term.sanitize_terminal_text(raw, max_len=400)` (or keep exact parity with `[ -/]*[0-~]`, combining-mark cap, and forbidden codepoints).

### RC-34 [MEDIUM] — `installer_tui._interactive()` Emits ANSI on Empty `TERM=""` & `_truncate(tail=True)` Splits Combining Graphemes
- **Locations:** `HearthAV/src/desktop_ui/installer_tui.py:187-189,546-547`
- **Probe:** `L5_19_TUI_TERM_EMPTY_TERM_INTERACTIVE_AND_TAIL_TRUNC_GRAPHEME`
- **Mechanism:** (1) `_interactive()` checks `os.environ.get("TERM") != "dumb"`, returning `True` on a live PTY when `TERM=""` (contradicting `detect_terminal_caps().interactive == False`), causing `_draw_screen` to emit raw `\x1b[H\x1b[K\x1b[J`. (2) `_truncate(text, limit, tail=True)` reverses the string before `_prefix()` and reverses back (`:188`), splitting base+combining pairs and attaching an orphan combining mark onto `"..."` (`'...\u0301f\u0301g\u0301h\u0301'`).
- **Remediation:** Delegate `_interactive()` to `bool(sys.stdout.isatty() and (os.environ.get("TERM") or "").strip().lower() not in ("", "dumb"))` (matching `detect_terminal_caps().interactive`); strip leading `Mn`/`Me` combining marks after slicing in `_truncate(..., tail=True)` (or slice on grapheme boundaries).

### RC-35 [MEDIUM] — Core P1/P3 Lifecycle & Integrity APIs Remain Unwired (0 Production Callers)
- **Locations:** `HearthAV/src/setup/setup_selfprotect.py:472,527,697,727,786,871`, `install-hearthav.sh`, `HearthAV/src/setup/setup_core.py`, `HearthAV/src/setup/setup_desktop.py`
- **Probe:** `L5_22_UNWIRED_LEASE_RECEIPT_MANIFEST_AUDIT`
- **Mechanism:** Workspace-wide scan confirms **0 production callers** for `issue_maintenance_lease`, `validate_maintenance_lease`, `build_generation_receipt`, `execute_receipt_removal`, `build_protected_runtime_manifest`, and `verify_runtime_manifest` outside `setup_selfprotect.py` itself. P1 generation-receipt zero-orphan uninstall, runtime manifest verification, and P3 signed `CLOCK_BOOTTIME` maintenance-lease handoffs exist only as standalone library functions.
- **Remediation:** Wire `build_protected_runtime_manifest` + root sealing + `verify_runtime_manifest` (post-`RC-25` fix), `build_generation_receipt` + `execute_receipt_removal`, and `issue_maintenance_lease` + `validate_maintenance_lease` into `install-hearthav.sh` / `setup_core.py` upgrade/uninstall/purge flows.

---

## 6. Production File Integrity Proof (Read-Only Guarantee)

Exact output of `git status --short HearthAV/ install-hearthav.sh`:

```text
(empty — zero modified, added, or deleted files under HearthAV/ or install-hearthav.sh)
```

Exact output of `git status --short research/hearthsetup_v1/redteam/`:

```text
?? research/hearthsetup_v1/redteam/rt_law5_audit.py
?? research/hearthsetup_v1/redteam/rt_law5_report.json
?? research/hearthsetup_v1/redteam/RT_LAW5_AUDIT_REPORT.md
```

Only files inside `research/hearthsetup_v1/redteam/` were created during this Round 2 Law 5 audit.
