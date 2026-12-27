# HearthSetup v1 (Session 8, Commit `8a10beb`) — Round 1 Independent Read-Only Law 4 Adversarial Security Audit Report

**Audit Verdict:** **REJECT**  
**Target Commit:** `8a10bebf8a5e683d9a67ddd85cb000eee2d1931e` (branch `research/hearthsetup-v1`)  
**Execution Environment:** Air-gapped Linux `6.8.0-163-generic` (`x86_64`, Python `3.12.3`, unprivileged `tester` `uid=1000`) inside QEMU/KVM (`-nic none`) via `HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py`  
**Audit Harness:** `research/hearthsetup_v1/redteam/rt_law4_audit.py`  
**Machine-Readable Report:** `research/hearthsetup_v1/redteam/rt_law4_report.json`

---

## 1. Executive Summary & Verdict Rationale

**Verdict: `REJECT`.**

Across **40 brand-new, SHA-256-disjoint adversarial and benign-twin probes** executed inside the air-gapped Linux 6.8 KVM VM, **35 probes broke the Blue-Team implementation**, exposing **16 distinct, reproducible root causes (`RC-01` through `RC-16`)**:
- **6 CRITICAL** root causes (`RC-01` .. `RC-06`)
- **6 HIGH** root causes (`RC-07` .. `RC-12`)
- **4 MEDIUM** root causes (`RC-13` .. `RC-16`)
- **5 invariant/stress probes HELD** (`RT04`, `RT22`, `RT31`, `RT33`, `RT40`), confirming that `PATH` dot-segment normalization, `setup_platform._read_sysfs_small` leaf FIFO/symlink handling, 128 KiB ReDoS bounds (`max 1.56 ms`), extreme viewport rendering (`90/90` views, `0` ANSI leaks in `none` tier), and `install-hearthav.sh` syntax/flag conflict validation are sound.

Several headline claims of HearthSetup v1's P0–P5 self-protection and multi-distro graduation are **non-functional or trivially bypassed in live code**:
1. **P3 Kernel `protected_disk` desktop/unit/activator pinning fails 100% of the time (`RC-01`)**: `anchors.rs:348-394` calls `Anchor::open` (which enforces `uid == 0` on every non-final ancestor) on `/home/<user>/.local/share/hearthav-desktop`, `/home/<user>/.config/systemd/user`, and `/home/<user>/.cache/hearthav-installer`, which ALWAYS fails at `/home/<user>` (`uid == 1000 != 0`) and silently swallows the error.
2. **P3 Kernel sibling kill/ptrace protection (`protected_pids`) is 100% dead code (`RC-02`)**: `Plane::protect_sibling_pid` / `unprotect_sibling_pid` (`live.rs:1724-1743`) have **zero callers** anywhere in `HearthAV/core/`.
3. **P0 Bootstrap Quarantine is bypassed before line 10 AND after line 20 (`RC-03`)**: `install-hearthav.sh:1` uses `#!/usr/bin/env bash` (hijacked via attacker `$PATH`), `sanitize_installer_env()` never clears exported `BASH_FUNC_*%%` functions (hijacking `stat`, `curl`, etc.), and both `sanitize_environment()` and `build-core.py` allow 30/30 Cargo/compiler/TLS/proxy/glibc/TMPDIR hijack variables (`RUSTC_WRAPPER`, `CARGO_HOME`, `CC`, `CURL_HOME`, `CURL_CA_BUNDLE`, `HTTPS_PROXY`, etc.).
4. **P2/P3 Anti-APT Dual-Gate Disarm Guard is trivially bypassed (`RC-04`)**: Interactive `menu` sets `AUTO_YES=1` while leaving `ACTION="menu"`, skipping `install-hearthav.sh:2125` AND bypassing ephemeral challenges; `setup_selfprotect.py:423-430` fails OPEN on P3 `uninstall` when `challenge_token=""`; and scanner-only desktop installs report tier `1`, permitting silent `--purge -y`.
5. **Arch Linux and openSUSE crash end-to-end (`RC-05`)**: After `install-hearthav.sh` installs packages and builds the Rust core, `setup_desktop.py:182` invokes `setup_plan.family()` (`setup_plan.py:38-62`), which raises `ValueError` on all Arch/openSUSE distros; `native_plan()` invokes `/usr/bin/dnf` for `pacman`; and `run0`/`doas` are rejected by `setup_core.py:1006`, `setup_plan.py`, and `install-hearthav.sh:640`.
6. **Post-reboot autostart `.desktop` has live shell command injection + TOCTOU (`RC-06`)**: `install-hearthav.sh:1919` omits single quote `'` and never checks `$HEARTH_DIR`, allowing breakout of `Exec=/bin/sh -c '...'` on line 2057, and runs `verify-activator` in a separate process before `exec /bin/bash "$AUTOSTART_SCRIPT"`.

---

## 2. Programmatic SHA-256 Disjointness Proof (Law 4)

Verified programmatically in `rt_law4_audit.py::verify_sha256_disjointness()` against `research/hearthsetup_v1/corpus/setup_corpus.py::build_master_corpus()`:

| Metric | Value |
|---|---|
| Dev Corpus Items (`setup_corpus.py`) | `334` |
| Dev Corpus SHA-256 | `63ad477850bca0e9c635c18ac42cb0b30b203e151ce1d5e03247723cf1f7af78` |
| Round 1 Red-Team Probes (`rt_law4_audit.py`) | `40` |
| Red-Team Suite SHA-256 | `a0d4194353b2942ff442baa3053c26841337c26b670403ac4e850ffb0806e9a5` |
| **SHA-256 Overlap (Corpus ∩ Red-Team)** | **`0`** |
| **Red-Team Internal Duplicates** | **`0`** |

---

## 3. Complete Linux 6.8 KVM VM Probe Results (`rt_law4_report.json`)

- **Total Probes:** `40` (`5 HELD`, `35 BROKEN`, `0 HARNESS_ERR`)
- **Distinct Root Causes Confirmed:** `16` (`RC-01` .. `RC-16`)
- **Total Wall Time in KVM:** `7,819.66 ms` (of which `7,514.35 ms` is 5×1.5s live FIFO hang confirmations in `RT09`)

| Probe ID | Category | Result | RC | Severity | Time (ms) | Key Finding / Evidence |
|---|---|---|---|---|---|---|
| `RT01_BASH_FUNC_HIJACK_INSTALL_SH` | selfprotect | **BROKEN** | RC-03 | CRITICAL | 3.4 | `export -f stat curl` survived `sanitize_installer_env()` and hijacked both commands |
| `RT02_ENV_SHEBANG_PATH_HIJACK` | selfprotect | **BROKEN** | RC-03 | CRITICAL | 1.9 | `#!/usr/bin/env bash` ran attacker `bash` shim in `$PATH` before line 10 |
| `RT03_SANITIZE_ENV_BUILD_TLS_SMUGGLE` | selfprotect | **BROKEN** | RC-03 | CRITICAL | 0.1 | `30/30` build/compiler/TLS/proxy/glibc/TMPDIR hijack vars smuggled past `sanitize_environment()` |
| `RT04_SANITIZE_ENV_PATH_TRICKS` | selfprotect | HELD | NONE | INFO | 0.0 | Dot-segments, trailing slashes, empty colons, NUL bytes properly stripped |
| `RT05_ANTI_APT_MENU_BYPASS_AT_P3` | selfprotect | **BROKEN** | RC-04 | CRITICAL | 58.2 | `menu` has no `--challenge`, sets `AUTO_YES=1` keeping `ACTION="menu"`, skipping line 2125 dual-gate |
| `RT06_UNINSTALL_EMPTY_CHALLENGE_FAIL_OPEN` | selfprotect | **BROKEN** | RC-04 | CRITICAL | 0.2 | `authorize_destructive_lifecycle(action="uninstall", armed_tier=3, challenge_token="", response="Y")` returned `allowed=True` |
| `RT07_SCANNER_ONLY_TIER1_SILENT_PURGE` | selfprotect | **BROKEN** | RC-04 | HIGH | 2.0 | Sealed desktop-only install returned `tier=1`, allowing non-interactive `--purge -y` |
| `RT08_LEASE_OVERFLOW_AND_TYPE_CONFUSION` | selfprotect | **BROKEN** | RC-11 | HIGH | 0.3 | `float("inf")` raised unhandled `OverflowError`; `str`/`float` types, `uid=-1`, `ttl=True`, empty `nonce=""`, replays accepted |
| `RT09_FIFO_HANG_DOS_SELFPROTECT` | selfprotect | **BROKEN** | RC-07 | HIGH | 7514.4 | `5/5` (`verify_regular_private_file`, `_read_seal_entries`, `_sha256_open_private`, `verify_post_reboot_activator`, `cli_verify_bootstrap`) hung indefinitely on FIFO |
| `RT10_ACTIVATOR_DESKTOP_INJECTION_AND_TOCTOU` | selfprotect | **BROKEN** | RC-06 | CRITICAL | 6.0 | Single-quote payload bypassed line 1919 regex & executed injected shell command; `$HEARTH_DIR` unchecked; verify-then-exec TOCTOU |
| `RT11_MANIFEST_SYMLINK_PARENT_AND_EXTRA_FILE` | selfprotect | **BROKEN** | RC-07 | HIGH | 1.3 | `verify_runtime_manifest` followed parent subdir symlink, ignored dropped `sitecustomize.py`, accepted `schema_version=True` & `file_count=999999` |
| `RT12_RECEIPT_REMOVAL_BOUNDARY_AND_TYPE_CONFUSION` | selfprotect | **BROKEN** | RC-16 | MEDIUM | 1.5 | Accepted `schema_version=True`, relative paths in boundary, crashed with `TypeError` on `state_paths=None`, zero `os.O_NOFOLLOW`/`dir_fd` calls |
| `RT13_OUTER_LOCK_SYMLINK_CLOBBER_INSTALL_SH` | selfprotect | **BROKEN** | RC-08 | HIGH | 4.2 | `acquire_outer_lock` truncated symlink target `user_important_config.txt` from 35 bytes to **0 bytes**; `WORK_DIR` fallback disables mutex |
| `RT14_ASSESS_TIER_FALSE_P0_AND_BOOTSTRAP` | selfprotect | **BROKEN** | RC-16 | MEDIUM | 0.1 | `assess_protection_tier()` with all `False` reports `tier=0` ("P0"); `verify-bootstrap` CLI calls unbounded `read_bytes()` |
| `RT15_ARCH_OPENSUSE_CRASH_IN_SETUP_PLAN` | platform | **BROKEN** | RC-05 | CRITICAL | 0.4 | `6/6` Arch/openSUSE distros crashed `setup_plan.family()`; `native_plan("pacman")` emitted `/usr/bin/dnf` commands |
| `RT16_RUN0_DOAS_UNWIRED_IN_SETUP_CORE_AND_PLAN` | platform | **BROKEN** | RC-05 | HIGH | 40.0 | `setup_core.py` rejected `DOAS_USER` env; `run0`/`doas` completely absent from `setup_core.py`, `setup_plan.py`, `install-hearthav.sh` |
| `RT17_IMMUTABLE_DISTROS_MISCLASSIFIED_NATIVE` | platform | **BROKEN** | RC-14 | MEDIUM | 0.1 | `opensuse-microos`, `opensuse-aeon`, `opensuse-kalpa`, `bazzite`, `ubuntu-core` all misclassified as mutable `native` |
| `RT18_OS_RELEASE_COMMENTS_AND_RHEL_VERSION_BUGS` | platform | **BROKEN** | RC-14 | MEDIUM | 1.4 | `ID="ubuntu" # LTS` -> `unsupported`; `rhel` with `VERSION_ID="not-a-number"` -> `supported=True`; CentOS 8 without `ID_LIKE` missed in `install-hearthav.sh` |
| `RT19_PRIVILEGE_TOOL_HEADLESS_PKEXEC_AND_SYMLINK` | platform | **BROKEN** | RC-14 | MEDIUM | 0.1 | Non-graphical `select_privilege_tool(["pkexec"])` returned `"pkexec"`; uses `os.stat` (follows symlinks), no SUID check |
| `RT20_BENIGN_TWIN_WIRELESS_MOUSE_BATTERY_FP` | platform | **BROKEN** | RC-14 | MEDIUM | 0.6 | Plugged-in 16-core desktop with wireless mouse (`scope=Device`, 10%) falsely throttled to `dc-low-battery` (`-j2`, `nice 15`) |
| `RT21_BENIGN_TWIN_USBC_PD_CHARGER_IGNORED_FP` | platform | **BROKEN** | RC-14 | MEDIUM | 0.3 | Laptop charging on USB-C PD (`type=USB_PD`, `online=1`) falsely throttled to `dc-low-battery` |
| `RT22_POWER_SUPPLY_SYSFS_ADVERSARIAL_RESILIENCE` | platform | HELD | NONE | INFO | 0.2 | `_read_sysfs_small` resisted leaf FIFO, leaf symlink, negative `-50` capacity, `nproc=0` in `0.06 ms` |
| `RT23_BUILD_CORE_CARGO_CACHE_PARENT_AND_REL_BYPASS` | platform | **BROKEN** | RC-10 | HIGH | 0.1 | `_verified_cargo_cache` accepted world-writable `0o777` parent, symlinked parent, and relative path |
| `RT24_BLS_QUOTED_ARGS_TRAILING_COMMA_AND_REVERT_FAIL` | bootloader | **BROKEN** | RC-13 | MEDIUM | 0.2 | Corrupted `foo="bar lsm=fake"` -> `foo="bar lsm=fake",bpf`; emitted `,,bpf`; failed revert when user appended LSM; 0 callers in `install-hearthav.sh` |
| `RT25_GRUB_CMDLINE_EDGE_ROUNDTRIP` | bootloader | **BROKEN** | RC-13 | MEDIUM | 0.1 | Benign GRUB round-trip held, but GRUB/cmdline emitted `lsm=yama,,bpf` and cmdline corrupted quoted `foo="a lsm=b"` |
| `RT26_TERM_ZALGO_COMBINING_OVERFLOW` | terminal | **BROKEN** | RC-12 | HIGH | 1.0 | `2000` combining marks (`U+0301`) survived sanitizer with `_cells()==1` & defeated `_truncate(10)`; Hangul Filler `U+3164` survived |
| `RT27_TERM_FP_2BYTE_ESC_AND_PLAN_SAFE_LOG` | terminal | **BROKEN** | RC-12 | HIGH | 0.0 | `\x1b7/\x1b8/\x1b=` leaked `" 7"`, `" 8"`, `" ="`; `setup_plan._safe_log_line` leaked DCS payload `+q544e` and C1 params |
| `RT28_TUI_VERBOSE_RAW_ESCAPE_INJECTION` | terminal | **BROKEN** | RC-12 | HIGH | 68.0 | `installer_tui.py run --verbose` wrote raw OSC 52, RIS (`\x1bc`), and Bidi RLO (`\u202e`) to stdout and `install.log` |
| `RT29_TUI_CR_ERROR_MASKING_AND_SAVE_STATE` | terminal | **BROKEN** | RC-12 | MEDIUM | 0.5 | `\r` overwrite masked `E: Critical hash mismatch`; `_save_state` uses predictable `.tmp` with no `fsync` |
| `RT30_TERM_CAPS_NO_COLOR_LOCALE_AND_MONO_VT` | terminal | **BROKEN** | RC-15 | MEDIUM | 0.1 | `NO_COLOR=""` & `C.UTF-8` held, but `vt320`, `vt420`, `vt100-am`, `vt220-8`, `unknown`, `adm3a` falsely got `16color` + `unicode_ok=True` |
| `RT31_TERM_REDOS_128KIB_LATENCY_BOUND` | terminal | HELD | NONE | INFO | 3.8 | 6×128 KiB pathological escape payloads completed in max `1.558 ms` (< 50 ms) with zero ESC/C1 leakage |
| `RT32_SIGWINCH_REENTRANCY_AND_CLOBBER` | terminal | **BROKEN** | RC-15 | MEDIUM | 0.1 | `set_wakeup_fd` error permanently clobbered original `SIGWINCH` handler; re-entering same instance leaked `2` pipe FDs |
| `RT33_TUI_RENDER_EXTREME_VIEWPORTS_BENIGN` | terminal | HELD | NONE | INFO | 42.9 | `90/90` renders (6 extreme viewports × 5 tiers × 3 views) with wide CJK/emoji succeeded with 0 ANSI leaks in `none` tier |
| `RT34_ANCHORS_RS_USER_HOME_OPEN_ALWAYS_FAILS` | kernel_ebpf | **BROKEN** | RC-01 | CRITICAL | 1.1 | `Anchor::open` failed on `/home/tester` (`actual_uid=1000, expected_uid=0`) for desktop dir, user unit dir, and activator dir |
| `RT35_ANCHORS_RS_SLOT_STARVATION_AND_FLAT_WALK` | kernel_ebpf | **BROKEN** | RC-01 | HIGH | 0.2 | No per-user quota in 512-slot map (user 1 took `444` decoy slots, user 2 got `0`); skips `hearthav-desktop` subdirs |
| `RT36_PROTECT_SIBLING_PID_ZERO_CALLERS_DEAD_CODE` | kernel_ebpf | **BROKEN** | RC-02 | CRITICAL | 37.7 | `0` callers of `protect_sibling_pid` / `unprotect_sibling_pid` across entire `HearthAV/core/` workspace |
| `RT37_SELF_BPF_MISSING_INODE_SETATTR_CHMOD_DOS` | kernel_ebpf | **BROKEN** | RC-01 | MEDIUM | 0.2 | `self.bpf.c` lacks `lsm/inode_setattr` and `lsm/inode_setxattr`, permitting `uid=1000` `chmod 000` DoS on owned protected files |
| `RT38_SERVICE_RS_DOUBLE_INGEST_AND_LEDGER_DOS` | kernel_ebpf | **BROKEN** | RC-09 | HIGH | 0.2 | `protect.self_defense` ingested twice (`DefenseEvasion` w/ `lineage=0` + `PrivEsc` w/ `c.lineage`); unthrottled `protect.self_tamper` SQLite writes |
| `RT39_SETUP_CORE_GUARDED_AND_START_FSYNC` | kernel_ebpf | **BROKEN** | RC-16 | LOW | 0.1 | `setup_core.py:843` writes `guarded\n` (held), but `_start()` (`:798-802`) omits `_fsync_dir()` after `os.replace()` |
| `RT40_INSTALL_SH_SYNTAX_AND_CLI_VALIDATION` | shell | HELD | NONE | INFO | 24.3 | `bash -n`, `--help` (rc=0), and 3 mutually exclusive flag pairs (rc=2) passed cleanly |

---

## 4. Numbered Root Causes & Remediation Guidance

### RC-01 [CRITICAL] — `anchors.rs` `Anchor::open` Rejects All Enrolled User Home Ancestors (0% P3 Desktop/Unit/Activator Protection) + 512-Slot Starvation + Missing `inode_setattr`
- **Locations:**
  - `HearthAV/core/crates/hearth-bpf/src/anchors.rs:49-65` (`Anchor::open`)
  - `HearthAV/core/crates/hearth-bpf/src/anchors.rs:348-394` (`Anchors::guarded_for_uids`)
  - `HearthAV/core/bpf/self.bpf.c:86-137` (missing `lsm/inode_setattr` / `lsm/inode_setxattr`)
- **Probes:** `RT34`, `RT35`, `RT37`
- **Technical Mechanism:**
  1. `Anchor::open(path, owner)` (`anchors.rs:56-63`) enforces `uid == 0` for every non-final path component (`let uid = if components.peek().is_none() { owner } else { 0 };`).
  2. In `guarded_for_uids()`, lines 352-353 call `Anchor::open(&format!("{home}/.local/share/hearthav-desktop"), uid)` and lines 381-383 call `Anchor::open(parent, uid)` on `{home}/.config/systemd/user` and `{home}/.cache/hearthav-installer`.
  3. On every Linux system, `/home/<user>`, `.local`, `.local/share`, `.config`, `.config/systemd`, and `.cache` are owned by `uid` (`>= 1000`), not `0`. `Anchor::open` fails immediately at `/home/<user>` with `untrusted anchor directory`, and `if let Ok(...)` silently swallows the failure. **Zero desktop runtime files, zero user systemd units, and zero post-reboot activators are ever inserted into `protected_disk`.**
  4. Even once fixed, lines 357-370 have no per-user slot cap inside the 512-entry `protected_disk` map: one user planting ~450 decoy files fills `ids.len() + 8 >= LIMIT`, starving all subsequent enrolled users (`u2_pinned = 0`), and line 361 only walks flat top-level files, skipping subdirectories (e.g., `system/`).
  5. `self.bpf.c` does not hook `lsm/inode_setattr` or `lsm/inode_setxattr`; because `uid=1000` owns `~/.local/share/hearthav-desktop/*`, an unprivileged APT can `chmod 000` the directory/files to disable AV execution even if `protected_disk` pins them.
- **Remediation:**
  1. Mirror `Anchors::account()` (`anchors.rs:186-193`): first call `let home = Anchor::open(&home, uid)` (verifying root-owned `/home` and `uid`-owned `<user>`), then traverse relative user subdirs via `home.subdir(".local", uid)?.subdir("share", uid)?.subdir("hearthav-desktop", uid)` (enforcing `O_NOFOLLOW`, `st_uid == uid`, and `(st_mode & 0o022) == 0` at every hop!). Do the same for `.config/systemd/user` and `.cache/hearthav-installer`.
  2. Pin the `hearthav-desktop` directory, `hearthav-desktop.service`, and `activate-bpf-lsm.sh` FIRST (highest priority), enforce a strict per-user quota (e.g., `per_user_cap = (LIMIT - sys_used) / uids.len()`), and include `system/` subdir.
  3. Add `SEC("lsm/inode_setattr")` (blocking `ATTR_MODE`/`ATTR_UID`/`ATTR_GID`/`ATTR_SIZE` changes on `protected_inode(dentry->d_inode)` when `armed()`). Add a real Rust unit test in `anchors.rs` testing a `uid`-owned home + user subdirs so regressions cannot recur.

---

### RC-02 [CRITICAL] — `Plane::protect_sibling_pid` / `protected_pids` Is 100% Dead Code (0 Callers in `hearthd`)
- **Locations:**
  - `HearthAV/core/crates/hearth-bpf/src/live.rs:1724-1743`
  - `HearthAV/core/bpf/self.bpf.c:13-22,150-162`
  - `HearthAV/core/bins/hearthd/src/service.rs` (missing wiring)
- **Probes:** `RT36`
- **Technical Mechanism:** `self.bpf.c` allocates `protected_pids` (32 slots) and `live.rs` exposes `protect_sibling_pid` / `unprotect_sibling_pid`, yet workspace-wide scan proves **0 call sites** exist anywhere in `HearthAV/core/`. At runtime `protected_pids` is always empty; `guard_signal` and `guard_trace` only protect `hearthd` itself (`daemon_task`), leaving `hearthav-desktop`, `bash_inspector.py`, `hearth-gate`, `hearth-scan-worker`, and `hearth-feedd` completely vulnerable to unprivileged `SIGKILL` and `ptrace`.
- **Remediation:** Wire `hearthd` (`service.rs`) to authenticate and register verified sibling processes via `Plane::protect_sibling_pid(pid, start_boottime)` (verifying peer credentials `SO_PEERCRED` + `/proc/<pid>/exe` inode/root-seal or systemd service cgroup/unit ownership + kernel `start_boottime` from `/proc/<pid>/stat` or `bpf` exec tracking) and clean up via `unprotect_sibling_pid(pid)` on `Kind::Exit` or peer disconnect.

---

### RC-03 [CRITICAL] — P0 Bootstrap Quarantine Bypassed via `#!/usr/bin/env bash`, Exported `BASH_FUNC_*`, and 30 Unsanitized Build/TLS/Proxy Env Vars
- **Locations:**
  - `install-hearthav.sh:1,10-19,2939,2966`
  - `HearthAV/src/setup/setup_selfprotect.py:24-30,134-162`
  - `HearthAV/packaging/build-core.py:45`
- **Probes:** `RT01`, `RT02`, `RT03`
- **Technical Mechanism:**
  1. `install-hearthav.sh:1` uses `#!/usr/bin/env bash`; prepending a directory with a malicious `bash` shim to `$PATH` hijacks execution before line 10 runs (`RT02` confirmed live).
  2. `install-hearthav.sh:10-19` (`sanitize_installer_env`) never clears exported Bash functions (`BASH_FUNC_*%%`). `RT01` confirmed live that `stat() { ... }; curl() { ... }; export -f stat curl` survives `sanitize_installer_env()` and hijacks `stat` and `curl` (including `curl https://sh.rustup.rs`).
  3. `setup_selfprotect.py:24-30,134-162`, `install-hearthav.sh:10-19`, and `build-core.py:45` allow **30/30** tested build/TLS/proxy/runtime hijack variables: `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTC`, `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTC_WRAPPER`, `CARGO_TARGET_*_LINKER`, `CARGO_HOME`, `RUSTUP_HOME`, `CC`, `CXX`, `CFLAGS`, `LDFLAGS`, `CPATH`, `LIBRARY_PATH`, `GCC_EXEC_PREFIX`, `MAKEFLAGS`, `CURL_HOME` (`.curlrc` with `insecure` — `curl` on line 2966 omits `-q`!), `CURL_CA_BUNDLE`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`, `HTTPS_PROXY`, `https_proxy`, `ALL_PROXY`, `GLIBC_TUNABLES`, `PERL5LIB`, `RUBYLIB`, `NODE_PATH`, `TMPDIR`. When system `cargo` is modern (`install-hearthav.sh:2939`), `CARGO_HOME` and `RUSTC_WRAPPER` pass straight into `cargo build` (`build-core.py:45`), enabling full backdooring of the compiled `hearthd` binary prior to root installation.
- **Remediation:**
  1. Change `install-hearthav.sh:1` from `#!/usr/bin/env bash` to `#!/bin/bash` (or `#!/usr/bin/bash` with `/bin/bash` POSIX compatibility).
  2. Inside `sanitize_installer_env()` (as the VERY FIRST lines of `install-hearthav.sh`), clear all imported shell functions (`while IFS= read -r _fn; do [[ $_fn == sanitize_installer_env ]] || unset -f "$_fn"; done < <(declare -F | awk '{print $3}')` or iterate `compgen -A function` — using builtin `compgen` so `awk` itself cannot be function-hijacked!) AND unset all `BASH_FUNC_*` / `CARGO_*` / `RUST*` / `CC` / `CXX` / `CFLAGS` / `LDFLAGS` / `CURL_*` / `SSL_*` / `*_PROXY` / `*_proxy` / `GLIBC_TUNABLES` / `PERL5LIB` / `RUBYLIB` / `NODE_PATH` / `TMPDIR`.
  3. Switch `setup_selfprotect.sanitize_environment()` and `build-core.py` to an **allowlist** (`HOME`, `USER`, `LOGNAME`, `TERM`, `COLORTERM`, `NO_COLOR`, `LANG`, `LC_*`, `DISPLAY`, `WAYLAND_DISPLAY`, `XDG_*`, `DBUS_SESSION_BUS_ADDRESS`, `HEARTH_*` explicitly validated) instead of an incomplete denylist. Pass `-q` as the first argument to `curl` on `install-hearthav.sh:2966` (or `CURL_HOME=/nonexistent` + `-q`).

---

### RC-04 [CRITICAL] — Anti-APT Dual-Gate Disarm Guard Bypassed via Interactive Menu, Empty-Challenge `uninstall` Fail-Open, & Scanner-Only Tier=1
- **Locations:**
  - `install-hearthav.sh:2093-2103,2125-2140,2788-2807`
  - `HearthAV/src/desktop_ui/installer_tui.py:1236,1279-1284,1339-1345,1403-1410`
  - `HearthAV/src/setup/setup_selfprotect.py:422-430`
- **Probes:** `RT05`, `RT06`, `RT07`
- **Technical Mechanism:**
  1. `install-hearthav.sh:2793` launches `installer_tui.py menu` with NO `--challenge` (and the `menu` parser lacks `--challenge`). When `p`+`PURGE` or `u`+`y` is submitted, `install-hearthav.sh:2800-2807` sets `AUTO_YES=1` and calls `run_uninstall` while `$ACTION` remains `"menu"`. Line 2125 checks `if [[ $AUTO_YES -eq 1 && $ACTION != "menu" && $armed_tier -ge 2 ]]` — skipping the dual-gate guard completely!
  2. In `setup_selfprotect.py:423-430`, when `action="uninstall"`, `armed_tier=3`, and `challenge_token=""`, `if tier >= 2 and challenge_token:` is False and falls through to `if resp in ("Y", "YES"): return LifecycleAuthDecision(True, ...)`. Meanwhile `install-hearthav.sh:2136` suppresses challenge errors with `|| true`, failing open.
  3. `detect_armed_protection_tier()` (`install-hearthav.sh:2093-2103`) returns tier `1` when only desktop app + root seal exist (no `/etc/hearthd`), allowing silent non-interactive `--purge -y` on scanner-only installs.
- **Remediation:**
  1. In `setup_selfprotect.py:423-430`, fail closed for `uninstall` whenever `tier >= 2` and `not challenge_token.strip()` (requiring a valid `^HEARTH-[A-Z0-9]{4,}$` token, matching `purge`).
  2. Add `--challenge` support to `installer_tui.py menu` (or defer confirmation to `run_uninstall` ALWAYS without setting `AUTO_YES=1` in the `menu` case), and never silence challenge generation failures (`|| fail "..."`).
  3. Treat any installed desktop user service (`hearthav-desktop.service`) or root-sealed desktop installation as at least P2 for destructive lifecycle protection (or protect all installed tiers >= P1 against blind `--purge -y`).

---

### RC-05 [CRITICAL] — End-to-End Arch Linux / openSUSE Crash in `setup_plan.py` & `setup_desktop.py` + Unwired `run0`/`doas` Elevation
- **Locations:**
  - `HearthAV/src/setup/setup_plan.py:38-62,131-146,262-282,349-355`
  - `HearthAV/src/setup/setup_desktop.py:98-114,182`
  - `HearthAV/src/setup/setup_core.py:1006-1008`
  - `install-hearthav.sh:640`
- **Probes:** `RT15`, `RT16`
- **Technical Mechanism:**
  1. Although `install-hearthav.sh:300-303` and `setup_platform.py` classify Arch, EndeavourOS, CachyOS, Manjaro, openSUSE Tumbleweed, and openSUSE Leap as supported (`pacman` / `zypper`), Step 5 runs `HearthAV-Setup.run` -> `setup_desktop.py:182` -> `setup_plan.family(info)`. `setup_plan.family()` only knows `apt`, `dnf`, and `steam` and immediately raises `ValueError("Automatic setup supports Ubuntu, Debian, Fedora Workstation and SteamOS...")` on all 6 distros (`RT15`).
  2. `setup_plan.native_plan()` (`:271-280`) executes `/usr/bin/dnf` for any family other than `"apt"` — running `dnf` on Arch/openSUSE! `setup_desktop.py:98-114` lacks `"pacman"` and `"zypper"` entries in `PACKAGES` / `UNIFIED_PACKAGES`.
  3. `setup_platform.select_privilege_tool()` advertises `run0` and `doas`, but `install-hearthav.sh:640` hardcodes `/usr/bin/sudo`, `setup_plan.py:131-146,349-355` hardcodes `sudo`/`pkexec`, and `setup_core.py:1006` only reads `PKEXEC_UID`/`SUDO_UID` (exiting with `"Start HearthAV setup from the account to protect"` under `doas`/`run0`).
- **Remediation:** Unify `setup_plan.family()` and `setup_desktop.PACKAGES` onto `setup_platform.detect_platform()` and `PACKAGES_BY_FAMILY`, add `pacman` and `zypper` branches to `setup_plan.native_plan()` (and openSUSE `freshclam.service` handling), and wire `select_privilege_tool()` across `install-hearthav.sh`, `setup_plan.py`, and `setup_core.py` (supporting `DOAS_USER` -> `pwd.getpwnam` and systemd `run0` caller UID verification).

---

### RC-06 [CRITICAL] — Post-Reboot Autostart `.desktop` Shell Command Injection, Verify-Then-Execute TOCTOU, & Source-Checkout Dependency
- **Locations:**
  - `install-hearthav.sh:1916-1921,2052-2061`
- **Probes:** `RT10`
- **Technical Mechanism:**
  1. Line 1919 checks `[%\x00-\x1f\"\x60$\\]` ONLY against `$AUTOSTART_SCRIPT` and `$APP_DIR` — omitting single quote `'` AND never checking `$HEARTH_DIR`, `$PY_BIN`, or `$SEAL_FILE`.
  2. Line 2057 writes `Exec=/bin/sh -c '$PY_BIN -IB "$HEARTH_DIR/src/setup/setup_selfprotect.py" verify-activator --script "$AUTOSTART_SCRIPT" --seal "$SEAL_FILE" && exec /bin/bash "$AUTOSTART_SCRIPT"'`. `RT10` proved live that a path containing `'` (e.g. `XDG_CACHE_HOME="/home/tester/cache';echo PWNED;'"` or benign `/home/alice/O'Reilly/`) breaks out of single quotes and executes arbitrary shell commands on login. Likewise `$(...)` in `$HEARTH_DIR` executes inside double quotes.
  3. Classic verify-then-execute TOCTOU: `verify-activator` opens, hashes, and closes `$AUTOSTART_SCRIPT`, then `exec /bin/bash "$AUTOSTART_SCRIPT"` reopens the user-writable path by name.
  4. Hardcoding `"$HEARTH_DIR/src/setup/setup_selfprotect.py"` permanently breaks post-reboot activation if the user deletes/moves the git checkout after install.
- **Remediation:**
  1. Reject `'` (and validate ALL interpolated paths including `$APP_DIR`, `$AUTOSTART_SCRIPT`, `$PY_BIN`, `$SEAL_FILE`, or better yet avoid `/bin/sh -c` entirely!).
  2. Invoke the installed `$APP_DIR/setup_selfprotect.py` directly in `Exec=` without `/bin/sh -c`: e.g. `Exec=/usr/bin/python3 -IB "<APP_DIR>/setup_selfprotect.py" exec-verified-activator --script "<AUTOSTART_SCRIPT>" --seal "<SEAL_FILE>"`, where `exec-verified-activator` opens the script with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, verifies `fstat` + root seal SHA-256 while reading the exact bytes into an anonymous `os.memfd_create` / private `0700` file, and `os.execve("/bin/bash", ["/bin/bash", "/proc/self/fd/<mfd>"], clean_env)` — eliminating both injection and TOCTOU!

---

### RC-07 [HIGH] — Missing `O_NONBLOCK` Indefinite FIFO Hang DoS, Unbounded `verify-bootstrap` Read, & Runtime Manifest Parent-Symlink/Extra-File Bypasses
- **Locations:**
  - `HearthAV/src/setup/setup_selfprotect.py:175,240,279,350-366,669,680,737`
  - `install-hearthav.sh:821,855,879,1985,2011`
- **Probes:** `RT09`, `RT11`, `RT14`
- **Technical Mechanism:**
  1. `verify_regular_private_file` (`:175`), `_read_seal_entries` (`:240`), `_sha256_open_private` (`:279`), and `install-hearthav.sh` seal readers open paths with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` without `O_NONBLOCK`. `RT09` proved live in KVM that all 5 entry points (`verify_regular_private_file`, `_read_seal_entries`, `_sha256_open_private`, `verify_post_reboot_activator`, and `verify-bootstrap` CLI) hang indefinitely on a FIFO.
  2. `setup_selfprotect.py:737` (`verify-bootstrap` CLI) calls `args.script.read_bytes()` with no `O_NOFOLLOW`, no `O_NONBLOCK`, and no pre-read size limit (FIFO hang or `/dev/zero` OOM).
  3. `verify_runtime_manifest()` (`:350-366`) only passes `O_NOFOLLOW` to the final leaf filename (`app_dir / rel`), allowing a swapped symlinked parent directory (`app_dir/sub -> /tmp/outside`) to pass; ignores extra unmanifested trojanized files in `app_dir` (`sitecustomize.py`); ignores `file_count` mismatches; and accepts `schema_version=True` (`True == 1` in Python).
- **Remediation:** Add `os.O_NONBLOCK` to every `os.open` in `setup_selfprotect.py` and `install-hearthav.sh`; open `verify-bootstrap` files via `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat` regular/size check before reading; walk `verify_runtime_manifest` paths component-by-component with `openat(..., O_NOFOLLOW | O_DIRECTORY)`, assert `type(schema_version) is int`, check `file_count == len(files)`, require an external root-seal digest parameter, and verify no unexpected files exist in `app_dir`.

---

### RC-08 [HIGH] — `install-hearthav.sh` `acquire_outer_lock()` Arbitrary User File Truncation via Symlink + FIFO Hang + `WORK_DIR` Mutex Bypass
- **Locations:**
  - `install-hearthav.sh:2105-2113`
- **Probes:** `RT13`
- **Technical Mechanism:** `exec 9>"$lock_file"` opens `$XDG_RUNTIME_DIR/hearthav-installer.lock` with `O_WRONLY | O_CREAT | O_TRUNC` and without `O_NOFOLLOW`. `RT13` proved live in KVM that pre-planting a symlink at `hearthav-installer.lock -> user_important_config.txt` causes `acquire_outer_lock()` to silently truncate the target file to **0 bytes**. A FIFO at that path blocks forever. Additionally, falling back to `lock_base="$WORK_DIR"` (a fresh per-invocation `mktemp -d`) completely disables mutual exclusion.
- **Remediation:** Replace `exec 9>"$lock_file"` with a helper using `os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)` + `fstat` (`S_ISREG`, `st_uid == getuid()`, `st_nlink == 1`, `(st_mode & 0o077) == 0`) — wiring the already-written `setup_selfprotect.acquire_installer_lock()` (with `O_NONBLOCK` added) — and fail closed rather than falling back to per-process `$WORK_DIR`.

---

### RC-09 [HIGH] — `service.rs` Double-Ingestion of `protect.self_defense` into `HearthMesh` (`lineage_id=0`, `cause_key=0`) + Unthrottled Dual SQLite Ledger DoS
- **Locations:**
  - `HearthAV/core/bins/hearthd/src/service.rs:1597-1635`
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:1586`
- **Probes:** `RT38`
- **Technical Mechanism:** When `c.rule == "protect.self_defense"`, `service.rs:1597-1610` manually calls `let _ = mesh.ingest(...)` with `Tactic::DefenseEvasion`, `e_value: 15.0`, **`lineage_id: 0`**, and **`cause_key: 0`**, discards the verdict, writes an unthrottled `"protect.self_tamper"` row via `host.record_ledger(...)` (before checking `host.clients.contains_key(&c.uid)`!), and then **falls through** to lines 1611-1613 where `mesh.ingest_fusion_card_with_path(&c, ...)` ingests the exact same card a SECOND time as `Tactic::PrivEsc` (`e_value: 15.0`) with `lineage_id: c.lineage`. This fabricates 2 distinct tactics from 1 event, squares evidence (`225.0`), collides on `cause_key=0`, and lets any unprivileged user fill the SQLite activity ledger in a tight loop.
- **Remediation:** Remove the redundant manual `mesh.ingest(...)` block on lines 1598-1607 (let `ingest_fusion_card_with_path` handle `protect.self_defense` cleanly once with proper `lineage_id`, `cause_key`, and verdict handling — updating `mesh/mod.rs:1586` if `DefenseEvasion` is preferred for `protect.self_defense`), keep `pipeline.suspend_learning()`, and route `"protect.self_tamper"` through `host.record_ledger_limited(&mut ledger_limiter, ...)` with rate-limited client push.

---

### RC-10 [HIGH] — `build-core.py` `_verified_cargo_cache()` Parent-Dir Ownership/Symlink Bypass, Relative-Path Bug, & Unsanitized `cargo build` Environment
- **Locations:**
  - `HearthAV/packaging/build-core.py:25-60`
- **Probes:** `RT23`
- **Technical Mechanism:** Despite its docstring claiming `(O_NOFOLLOW)`, `_verified_cargo_cache()` calls `p.mkdir(mode=0o700, parents=True, exist_ok=True)` followed by `lstat()`, never checking parent directory ownership/permissions/symlinks or requiring absolute paths. `RT23` proved it accepts a subdir inside a `0o777` world-writable directory (where another user can rename `cargo-target` and plant a backdoored `release/hearthd` before `shutil.copyfile` on line 60, which also follows symlinks), a symlinked parent dir, and a relative path (which breaks because `cargo build` runs with `cwd=ROOT/"core"` while line 60 copies from original CWD). Line 45 also passes unsanitized `os.environ` directly to `cargo build`.
- **Remediation:** Require `p.is_absolute()`, walk every ancestor verifying no symlinks and owner is `0` or `os.getuid()` with `(mode & 0o022) == 0`, open the cache dir with `O_DIRECTORY | O_NOFOLLOW`, copy built binaries via `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat` regular check, and pass a sanitized environment (via `setup_selfprotect.sanitize_environment` allowlist) to `cargo build`.

---

### RC-11 [HIGH] — `validate_maintenance_lease()` Unhandled `OverflowError` Crash, JSON Type Confusion, Negative UID, Empty Nonce, & Unwired Replay
- **Locations:**
  - `HearthAV/src/setup/setup_selfprotect.py:433-495`
- **Probes:** `RT08`
- **Technical Mechanism:** `validate_maintenance_lease()` catches only `(KeyError, TypeError, ValueError)` (`:494`), so `float("inf")` triggers an unhandled **`OverflowError`** crash (`RT08`). It uses bare `int(...)`, accepting `bool` (`True`/`False`), `float` (`1000.9`), and numeric `str` (`"1000"`). `issue_maintenance_lease()` accepts `uid=-1` and `ttl_s=True`. Empty `nonce=""` validates, identical leases replay infinitely within 120s, and maintenance leases are never wired into `install-hearthav.sh` or `setup_core.py`.
- **Remediation:** Strictly validate `type(v) is int` (rejecting `bool`, `float`, `str`) for `uid`, `ttl_s`, `issued_boot_ns`, `expires_boot_ns`, `now_boot_ns`; enforce `0 <= uid <= 65534`; require `nonce` to match `^[0-9a-f]{32}$`; catch `OverflowError` defensively; and add a consumed-nonce replay tracker when wiring leases into upgrade/purge transitions.

---

### RC-12 [HIGH] — Terminal Escape Leakage in `--verbose` & `install.log`, Zalgo Combining-Mark Overflow, `Fp` ESC Leakage, CR Error Masking, & `setup_plan._safe_log_line` Bypass
- **Locations:**
  - `HearthAV/src/desktop_ui/installer_tui.py:162-167,521-526,581-585,812-816,1254-1271`
  - `HearthAV/src/desktop_ui/installer_tui_term.py:14-23,204-227`
  - `HearthAV/src/setup/setup_plan.py:29-35`
- **Probes:** `RT26`, `RT27`, `RT28`, `RT29`
- **Technical Mechanism:**
  1. `installer_tui.py:814-816`: `--verbose` mode writes `raw_line` straight to `sys.stdout` bypassing `_clean()`. `RT28` proved live in KVM that raw OSC 52 clipboard hijacks (`\x1b]52;...`), RIS (`\x1bc`), and Bidi RLO (`\u202e`) are printed directly to stdout AND saved raw to `install.log` (line 812).
  2. `installer_tui_term.py:204-227` + `installer_tui.py:166`: Combining marks (`Mn`/`Me`) pass through `sanitize_terminal_text` unbounded (`2001` chars survived in `RT26`), yet `_cells()` counts them as width `0`, defeating `_truncate(10)` (Zalgo DoS). Invisible Hangul Fillers (`U+3164`, `U+115F`, `U+1160`, `U+FFA0`) also pass through.
  3. `_CTRL_SEQ_RE` (`installer_tui_term.py:19`) uses `[@-~]`, missing ECMA-48 `Fp` 2-byte escapes `0x30..0x3F` (`\x1b7`, `\x1b8`, `\x1b=`, `\x1b>`), leaking `" 7"`, `" 8"`, `" ="`.
  4. `setup_plan._safe_log_line()` (`setup_plan.py:29-35`) lacks DCS/APC/PM/SOS and 8-bit C1 stripping, leaking `+q544e` and `31;1m`.
  5. `installer_tui.py:523-526` discards pre-`\r` text, allowing hostile output to hide `E:` errors from `first_error`; `_save_state()` (`:581-585`) uses a predictable `.tmp` path with no `fsync`; narrow non-framed `_confirm` (`:1263-1271`) skips `window.clean()`.
- **Remediation:** Sanitize `raw_line` with `_clean()` before writing in `--verbose` mode AND before writing to `install.log`; cap consecutive combining marks per base character (e.g., max 2 `Mn`/`Me`) and strip Hangul/Braille invisible fillers; expand 2-byte ESC pattern to `[0-~]`; delegate `setup_plan._safe_log_line()` to `installer_tui_term.sanitize_terminal_text()`; inspect pre-`\r` segments for error capture; use `atomic_write_durable()` in `_save_state()`.

---

### RC-13 [MEDIUM] — Bootloader BLS Unwired for Arch `systemd-boot`, Quoted-Arg `lsm=` Corruption, Double-Comma `,,bpf`, & BLS Revert No-Op
- **Locations:**
  - `HearthAV/src/setup/setup_bootloader.py:58-324`
  - `install-hearthav.sh:477-485,1751-1855`
- **Probes:** `RT24`, `RT25`
- **Technical Mechanism:**
  1. `install-hearthav.sh:479-484` only detects `systemd-boot` if `/etc/kernel/cmdline` exists (missing standard Arch Linux `systemd-boot` entries in `/boot/loader/entries/*.conf`), and `_edit_bls_entry_bpf_lsm` / `_revert_bls_entry_bpf_lsm` have **zero callers** in `install-hearthav.sh`.
  2. Naive `.split()` in BLS, GRUB, and cmdline editors splits inside quoted kernel arguments (`foo="bar lsm=fake"` -> `foo="bar lsm=fake",bpf`), corrupting quotes (`RT24`, `RT25`), and appends `,bpf` onto trailing commas (`lsm=yama,` -> `lsm=yama,,bpf`).
  3. `_revert_bls_entry_bpf_lsm()` (`:308-323`) lacks the surgical `,bpf` fallback present in GRUB/cmdline and silently returns `(False, text)` if the user appended another LSM after install.
- **Remediation:** Tokenize kernel cmdline respecting double quotes (never match `lsm=` inside a quoted argument value), strip trailing/empty commas (`[x for x in cur.split(",") if x]`) before appending `bpf`, add the surgical `,bpf` fallback to `_revert_bls_entry_bpf_lsm()`, and wire Arch BLS `/boot/loader/entries/*.conf` detection/editing into `install-hearthav.sh`.

---

### RC-14 [MEDIUM] — Benign-Twin Battery False Positives (Wireless Mouse & USB-C PD) + Immutable Distro & `os-release` Misclassifications
- **Locations:**
  - `HearthAV/src/setup/setup_platform.py:109-124,127-150,153-265,285-318`
  - `install-hearthav.sh:278-292,342,348`
- **Probes:** `RT17`, `RT18`, `RT19`, `RT20`, `RT21`
- **Technical Mechanism:**
  1. **Benign-Twin FP (`RT20`)**: `read_power_supply_state()` never checks `dev / "scope"`. A desktop PC (no `Mains` node) with a wireless mouse (`hidpp_battery_0`, `type=Battery`, `scope=Device`, `status=Discharging`, `capacity=10`) is throttled to `dc-low-battery` (`-j2`, `nice 15`).
  2. **Benign-Twin FP (`RT21`)**: `read_power_supply_state()` only checks `type == "Mains"`, ignoring USB-C PD chargers (`USB`, `USB_PD`, `USB_C`, `USB_PD_DRP`), falsely throttling a charging USB-C laptop into `dc-low-battery`.
  3. **Immutable Distros (`RT17`)**: `opensuse-microos`, `opensuse-aeon`, `opensuse-kalpa` (Btrfs `transactional-update`, no OSTree, no `VARIANT_ID`), `bazzite` (without `VARIANT_ID`), and `ubuntu-core` are misclassified as mutable native `zypper`/`dnf`/`apt`.
  4. **`os-release` & Privilege (`RT18`, `RT19`)**: Inline comments (`ID="ubuntu" # LTS`) corrupt `ID` -> `unsupported`; `{"ID": "rhel", "VERSION_ID": "not-a-number"}` returns `supported=True, family="dnf"`; `install-hearthav.sh:342` misses `centos`/`ol` EL8 when `ID_LIKE` lacks `rhel`; `select_privilege_tool()` returns `pkexec` on headless hosts and uses `os.stat()` (following symlinks) without SUID verification.
- **Remediation:** Skip batteries where `scope == "Device"`; treat `type in ("Mains", "USB", "USB_PD", "USB_C", "USB_PD_DRP")` with `online == "1"` as AC power; add `opensuse-microos`, `opensuse-aeon`, `opensuse-kalpa`, `bazzite`, `bluefin`, `aurora`, `ubuntu-core`, `endless`, `blendos` to immutable IDs; implement proper quote-aware `os-release(5)` parsing; fail closed on non-numeric RHEL `VERSION_ID`; exclude `pkexec` when headless/no display and verify privilege tools with `lstat` + parent check + SUID check (for `sudo`/`doas`/`pkexec`).

---

### RC-15 [MEDIUM] — `SigwinchWakeup` Handler Clobber & Re-Entrancy FD Leak + Monochrome Terminal Degradation Bug
- **Locations:**
  - `HearthAV/src/desktop_ui/installer_tui_term.py:173-194,244-299`
  - `install-hearthav.sh:48`
- **Probes:** `RT30`, `RT32`
- **Technical Mechanism:**
  1. `SigwinchWakeup.__enter__` (`:254-258`) installs the dummy `SIGWINCH` handler before calling `signal.set_wakeup_fd(wfd)`. If `set_wakeup_fd` raises `OSError`/`ValueError`, `self._active` is still `False`, so `_cleanup()` skips restoring `self._prev_handler`, permanently clobbering the caller's `SIGWINCH` handler (`RT32`). Re-entering an already-active `SigwinchWakeup` overwrites `_rfd`/`_wfd` without closing them, leaking 2 FDs (`RT32`).
  2. `detect_terminal_caps()` (`:188-194`) only checks exact `_MONO_TERMS`, so `vt320`, `vt420`, `vt100-am`, `vt220-8`, `unknown`, and `adm3a` all fall into `else: color_tier = "16color"` with `unicode_ok=True` (`RT30`). `install-hearthav.sh:48` similarly emits colors on `TERM=vt100` and unset `TERM=""`.
- **Remediation:** Track `_handler_installed` separately from `_wakeup_installed` in `SigwinchWakeup`, guard `__enter__` against re-entrancy (`if self._active: return self`), match monochrome prefixes (`vt100`, `vt102`, `vt220`, `vt320`, `vt420`, `vt52`, `sun`, `adm`, `unknown`, `network`, `dialup`) and default unknown `TERM` values safely to `"mono"` + `unicode_ok=False`.

---

### RC-16 [MEDIUM] — `assess_protection_tier` False-P0, `execute_receipt_removal` Type Confusion/Relative-Path/Missing `O_NOFOLLOW`, & `setup_core._start` Missing `_fsync_dir`
- **Locations:**
  - `HearthAV/src/setup/setup_selfprotect.py:74-112,522-601`
  - `HearthAV/src/setup/setup_core.py:794-806`
- **Probes:** `RT12`, `RT14`, `RT39`
- **Technical Mechanism:**
  1. `assess_protection_tier()` with `env_sanitized=False` clamps `tier = -1 -> 0` (`:105-106`), falsely reporting `"P0 · Bootstrap Quarantine"` even with `active_layers=()` (`RT14`).
  2. `verify_generation_receipt()` (`:524`) accepts `schema_version=True`; `execute_receipt_removal()` crashes with `TypeError` when `state_paths=None`, accepts relative paths when CWD is inside `root_boundary`, relies on an unkeyed self-signed SHA-256, and contains zero `os.O_NOFOLLOW`/`dir_fd` calls despite its docstring (`RT12`).
  3. `setup_core._start()` (`:798-802`) calls `os.replace(staged_idx[pkg_path], pkg_path)` without `_fsync_dir(pkg_path.parent)` (`RT39`).
- **Remediation:** Return `tier=-1` (`"Unprotected · Pre-P0"`) when `env_sanitized=False`; enforce `type(schema_version) is int`, validate list-of-absolute-strings for receipt path fields, bind receipts to the root-owned seal, use `openat(..., O_DIRECTORY | O_NOFOLLOW)` + `unlinkat` in `execute_receipt_removal()`, and call `_fsync_dir(pkg_path.parent)` in `setup_core._start()`.

---

## 5. Production File Integrity Proof (Read-Only Guarantee)

Exact output of `git status --short HearthAV/ install-hearthav.sh`:

```text
(empty — zero modified, added, or deleted files under HearthAV/ or install-hearthav.sh)
```

Exact output of `git status --short research/hearthsetup_v1/redteam/`:

```text
?? research/hearthsetup_v1/redteam/
```

Only files inside `research/hearthsetup_v1/redteam/` (`rt_law4_audit.py`, `rt_law4_report.json`, `RT_LAW4_AUDIT_REPORT.md`) were created during this audit.
