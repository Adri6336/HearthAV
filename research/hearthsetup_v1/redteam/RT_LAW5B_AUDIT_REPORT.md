# HearthSetup v1 (Session 8, `H10` Commit `fb5257e`) — Round 3 Independent Read-Only Law 5b Unseen Generalization Audit Report

**Audit Verdict:** **REJECT**  
**Target Commit:** `fb5257e8186cf5d9c09309836470fcf2361e943f` (branch `research/hearthsetup-v1`)  
**Execution Environment:** Air-gapped Linux `6.8.0-163-generic` (`x86_64`, Python `3.12.3`, unprivileged `tester` `uid=1000`) inside QEMU/KVM (`-nic none`) via `HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py`  
**Audit Harness:** `research/hearthsetup_v1/redteam/rt_law5b_audit.py`  
**Machine-Readable Report:** `research/hearthsetup_v1/redteam/rt_law5b_report.json`

---

## 1. Executive Summary & Verdict Rationale

**Verdict: `REJECT`.**

`H10` (`fb5257e`) achieved substantial genuine engineering progress: it cleanly closed **12 of Round 2's 19 root causes** (`RC-17`, `RC-19` kernel hooks/6.8 BTF arities, `RC-22`, `RC-23`, `RC-24`, `RC-25` library check, `RC-26` + `RC-16` bounds, `RC-30` BLS rollback/VFAT/`/efi`, `RC-31`, `RC-32`, `RC-33`, `RC-34`), and host `python3 HearthAV/tools/gen_docs.py --check` exits `0` (`151` Python modules, `24` Rust members, `27` systemd units, `3,220` links verified).

However, live adversarial execution inside the air-gapped Linux 6.8 KVM VM exposed **8 real, reproducible new / second-order vulnerabilities and functional regressions (`RC-36` .. `RC-43`)** directly inside `H10`'s newly written code:
- **1 CRITICAL** (`RC-36`)
- **5 HIGH** (`RC-37`, `RC-38`, `RC-39`, `RC-40`, `RC-41`)
- **2 MEDIUM** (`RC-42`, `RC-43`)

Across **20 brand-new, SHA-256-disjoint Law 5b unseen generalization probes** executed live inside the Linux 6.8 KVM VM (`0` SHA-256 overlap against all `398` prior digests = `334` dev corpus + `40` Round 1 + `24` Round 2; `0` harness errors; `2,035.28 ms` total wall time):
- **10 probes HELD** (`L5B_01`, `L5B_06`, `L5B_07`, `L5B_08`, `L5B_15`, `L5B_16`, `L5B_17`, `L5B_18`, `L5B_19`, `L5B_20`)
- **10 probes BROKEN** (`L5B_02`, `L5B_03`, `L5B_04`, `L5B_05`, `L5B_09`, `L5B_10`, `L5B_11`, `L5B_12`, `L5B_13`, `L5B_14`)

The **CRITICAL + HIGH blockers** forbid graduation:
1. **`RC-36` [CRITICAL] — Arbitrary `$HOME` File & Directory Deletion (`~/.ssh`, `~/Documents`) via Unsealed `generation-receipt.json` in `install-hearthav.sh` `run_uninstall` Step 4**: Step 4 (`install-hearthav.sh:2757-2766`) passes `root_boundary=$HOME` and **`expected_receipt_sha256=None`** to `execute_receipt_removal()`, AND Step 2 (`:2675`) already deleted `/var/lib/hearthav-installer-seal/uid-${user_uid}.sha256` before Step 4 runs. Live KVM execution proved a self-signed receipt planted in user-writable `$CACHE_DIR/generation-receipt.json` **deletes `$HOME/.ssh/id_ed25519` on `--uninstall` and recursively wipes `$HOME/Documents/` on `--purge`**!
2. **`RC-37` [HIGH] — Tier 4 BPF LSM Bypass via Unpinned Pre-Existing `__pycache__/` + Self-Conflicting `seal_desktop_generation()`**: `anchors.rs:237` still filters out `"__pycache__"` from `protected_disk`, while `self.bpf.c:77-82` only checks 1-hop `d->d_parent->d_inode`. Because `setup_desktop.installed_files()` (`:143-145`) allows `__pycache__` and `seal_desktop_generation()` (`install-hearthav.sh:1136`) skips it without cleaning, a pre-existing `hearthav-desktop/__pycache__/` remains **unpinned at Tier 4**, enabling arbitrary `.pyc` writes and live code execution (`PWNED_UNDER_TIER4_BPF_LSM`) under `python3 -IB` (`hearthav-desktop.service`), AND causing `verify_desktop_manifest()` to fail (`VERIFY_RC=1`) immediately after a fresh `seal_desktop_generation()` (`SEAL_RC=0`).
3. **`RC-38` [HIGH] — `install-hearthav.sh` `verify_desktop_manifest()` Fails Open on Deleted Manifest / Unreadable Root Seal & Maintenance Leases Are Unconsumed Theater**: Deleting user-writable `$CACHE_DIR/desktop-manifest.json` makes `verify_desktop_manifest()` (`install-hearthav.sh:1178`) return **`0` (CLEAN)** even when `$APP_DIR` is trojanized and `$SEAL_FILE` exists; a corrupted/non-root `$SEAL_FILE` leaves `exp_sha=None` accepting attacker self-signed manifests (`:1190-1195`, bypassing `setup_selfprotect.py`'s own fail-closed `verify-manifest --seal` CLI!). Meanwhile `issue_installer_maintenance_lease`/`verify_installer_maintenance_lease` (`:1200-1232`) self-signs with an ephemeral `$WORK_DIR/lease.key`, allows unlimited replay (0 `consumed_nonces`), and has **`0` privileged consumers** across `HearthAV/core/` and `setup_core.py`.
4. **`RC-39` [HIGH] — `build-core.py` Still Loads Hostile `~/.cargo/config.toml`, Admits Arbitrary `$HOME/.../.cargo/bin` into `PATH`, AND Bricks Fresh Rustup Bootstrap**: When `~/.cargo/config.toml` exists, `_sanitized_cargo_env()` (`build-core.py:82-86`) omits `CARGO_HOME` while keeping `HOME` — so Cargo defaults `CARGO_HOME=$HOME/.cargo` and **still executes `[build] rustc-wrapper`**! Simultaneously, line 115 (`norm.endswith("/.cargo/bin")`) admits `$HOME/Downloads/.cargo/bin` into `PATH` while **stripping** `install-hearthav.sh:3412,3438`'s own fresh rustup bootstrap (`~/.cache/hearthav-installer/build.XXXXXXXX/cargo/bin`) and `RUSTUP_TOOLCHAIN=stable`, breaking fresh installs without pre-installed Rust `>= 1.85`!
5. **`RC-40` [HIGH] — `setup_core._invoking_uid()` Spoofable to Arbitrary UID via Double-Fork (`ppid == 1`) AND `setup_plan._authorization()` Breaks Real `run0` Installs**: Live KVM unprivileged double-fork (`ppid=1`, `loginuid=4294967295`) spoofed `setup_core._invoking_uid()` to **`1337`** with zero `run0` involvement (`setup_core.py:1049-1060`). Concurrently, `setup_plan._authorization()` (`setup_plan.py:397-398`) returns `["/usr/bin/run0", "--"]` **without** `--setenv=HEARTH_RUN0_UID=`, causing `setup_core._invoking_uid()` to return **`-1`** and aborting every real `run0`-only `HearthAV-Setup.run` install!
6. **`RC-41` [HIGH] — `setup_bootloader._edit_grub_bpf_lsm()` Permanently Corrupts `$tuned_params` to `\$tuned_params` & Still Duplicates `lsm=` on Trailing-Backslash Quotes**: `_escape_grub_dquote()` (`setup_bootloader.py:125`) escapes every `$` to `\$`, breaking RHEL/Rocky/Alma/Fedora `tuned` `$tuned_params` GRUB configs permanently (even after revert!). Meanwhile `_tokenize_cmdline()` (`:24-28`) misparses Linux kernel `foo="a\"` (kernel `lib/cmdline.c` has no backslash quote escaping), emitting duplicate `lsm=` and missing preexisting `bpf`.

---

## 2. Exhaustive Re-Verification Table for ALL 35 Prior Root Causes (`RC-01` .. `RC-35` + `RC-16` Bounds)

| Prior RC | Orig Sev | `H10` (`fb5257e`) Status | Live KVM Verification Evidence |
|---|---|---|---|
| **RC-01** | CRITICAL | **PARTIALLY CLOSED** (`RC-37`) | `self.bpf.c` added `inode_mkdir`/`inode_mknod`/`inode_removexattr` matching Linux 6.8 BTF; `anchors.rs` fixed `0777` `$HOME`, UPG, UID dedup, priority. **Still broken (`RC-37`):** `anchors.rs:237` skips `__pycache__` + `self.bpf.c:77-82` 1-hop `d_parent` leaves pre-existing `__pycache__/` unpinned at Tier 4. |
| **RC-02** | CRITICAL | **MOSTLY CLOSED** (`RC-42`) | Exact kernel ns BPF `iter/task` (`RC-17`) and CLI exclusion/`O_PATH` (`RC-18`) closed. **Residual (`RC-42`):** `is_trusted_sibling_service` omits Unified Core `hearth-gate.service` binary `/usr/lib/hearthav-core/hearthd`. |
| **RC-03** | CRITICAL | **PARTIALLY CLOSED** (`RC-39`, `RC-43`) | Direct `./install-hearthav.sh` (`#!/bin/bash -p`) and explicit `compgen()`/`unset()` closed. **Still broken:** `build-core.py` omits `CARGO_HOME` while keeping `HOME` (loads `~/.cargo/config.toml`) & admits `$HOME/Downloads/.cargo/bin` (`RC-39`); `README.md:187` `bash install-hearthav.sh` bypassed by exported `builtin()` (`RC-43`). |
| **RC-04** | CRITICAL | **CLOSED** | Dual-gate anti-APT disarm guard & UTF-8/surrogate-safe `_const_eq_str` verified (`L5B_10`). |
| **RC-05** | CRITICAL | **PARTIALLY CLOSED** (`RC-40`) | `install-hearthav.sh` eliminated all 24 hardcoded `/usr/bin/sudo` sites (`L5B_06`) & `setup_platform.py` fixed `run0` symlink (`L5B_15`). **Still broken (`RC-40`):** `setup_plan._authorization()` omits `--setenv=HEARTH_RUN0_UID=` (breaks real `run0` installs) and `setup_core._invoking_uid()` is spoofable via double-fork `ppid == 1`. |
| **RC-06** | CRITICAL | **CLOSED** | `RC-24` closed: root-owned `$SEAL_DIR/setup_selfprotect.py` (pinned by `anchors.rs:452`), `.desktop` `Exec=` points there, `setup_desktop.installed_files()` passes cleanly (`L5B_08`). |
| **RC-07** | HIGH | **PARTIALLY CLOSED** (`RC-37`, `RC-38`) | Library `verify_runtime_manifest()` rejects `__pycache__` (`L5B_10`). **Still broken:** `install-hearthav.sh::verify_desktop_manifest()` fails open on deleted manifest/bad seal (`RC-38`); `anchors.rs:237` leaves `__pycache__/` unpinned at Tier 4 (`RC-37`). |
| **RC-08** | HIGH | **CLOSED** | `RC-23` closed: Bash `coproc` + `hold-lock` holds zero-TOCTOU lock without `flock` CLI, blocks concurrent callers, refuses symlinks/FIFOs/`0644`, releases cleanly on `SIGKILL` (`L5B_07`). |
| **RC-09** | HIGH | **CLOSED** | Single-ingestion rate-limited `protect.self_tamper` preserved (verified in H9/H10). |
| **RC-10** | HIGH | **PARTIALLY CLOSED** (`RC-39`) | All 5 C/deb build subprocesses pass `env=env` and `0775` UPG cache parent works. **Still broken (`RC-39`):** `~/.cargo/config.toml` still loads, `$HOME/Downloads/.cargo/bin` admitted to `PATH`, and fresh rustup `build.*/cargo/bin` stripped from `PATH`. |
| **RC-11** | HIGH | **PARTIALLY CLOSED** (`RC-38`) | Library & CLI `issue-lease`/`validate-lease` work cleanly (`L5B_18`), **but** `install-hearthav.sh` wiring has 0 `consumed_nonces` (infinite replay) and 0 privileged consumers (`RC-38`). |
| **RC-12** | HIGH | **CLOSED** | `RC-33` & `RC-34` closed: `setup_plan._safe_log_line()` delegates directly to `installer_tui_term.sanitize_terminal_text()` (`L5B_16`); `_truncate(tail=True)` preserves complete `Mn`/`Me` clusters (`L5B_17`). |
| **RC-13** | MEDIUM | **PARTIALLY CLOSED** (`RC-41`, `RC-43`) | BLS `/etc/kernel`, marker-before-replace rollback, VFAT `EPERM`, `/efi/loader/entries`, and `_fsync_dir` all verified live (`L5B_14`). **Still broken:** GRUB `$tuned_params` corrupted to `\$tuned_params` & trailing-backslash quote duplicates `lsm=` (`RC-41`); `has_root_hearthav_components()` omits BLS marker (`RC-43`). |
| **RC-14** | MEDIUM | **CLOSED** | `RC-31` & `RC-32` closed: fake `run0` symlinks rejected, headless `prefer_graphical` never returns `pkexec`, RHEL Unicode `VERSION_ID` safe, `os-release` `\'` parsed, 60–80+ peripheral PSU entries + symlinked `BAT0` work (`L5B_15`, `L5B_19`). |
| **RC-15** | MEDIUM | **CLOSED** | `RC-34` closed: live PTY `TERM=""`, `TERM="   "`, `TERM="dumb"`, `TERM="vt100"`, `TERM="xterm-256color"` match `detect_terminal_caps().interactive` 5/5 (`L5B_17`). |
| **RC-16** | MEDIUM | **PARTIALLY CLOSED** (`RC-36`) | Receipt range bounds (`gen >= 1`, `0 <= uid <= 65534`, `0 <= tier <= 5`) enforced (`L5B_10`). **Critical wiring flaw (`RC-36`):** `install-hearthav.sh` Step 4 runs `execute_receipt_removal` with `expected_receipt_sha256=None` after Step 2 deletes `$SEAL_FILE`, enabling arbitrary `$HOME` wipe! |
| **RC-17** | CRITICAL | **CLOSED** | `sock_kill.bpf.c` `audit_task_starts` (`SEC("iter/task")`, `_Static_assert(sizeof == 16)`), `live.rs` `Plane::task_start_boottimes()`, zero `/proc/<pid>/stat` ticks in `service.rs`, registered in `setup_core._BPF_PROGRAMS` (`L5B_01`). |
| **RC-18** | HIGH | **MOSTLY CLOSED** (`RC-42`) | Excludes `hearth-ctl`/`hearth-sandbox`, checks `uid < 1000`, `O_PATH` `(dev, ino)` match, rejects `(deleted)`. **Residual (`RC-42`):** omits `/usr/lib/hearthav-core/hearthd` (`hearth-gate.service`). |
| **RC-19** | HIGH | **CLOSED** *(see `RC-37`)* | Linux 6.8 live BTF verified: `inode_mkdir(3)`, `inode_mknod(4)`, `inode_removexattr(3)`, `inode_setattr(2)`, `inode_setxattr(6)` all match `self.bpf.c` + `live.rs` + `setup_core._BPF_PROGRAMS` (`L5B_03`). |
| **RC-20** | MEDIUM | **PARTIALLY CLOSED** (`RC-37`) | Rejects `0777` `$HOME`, supports UPG `0775`/`0664`, deduplicates UIDs via `BTreeSet`, prioritizes `hearthav`/`.py`/`system/`. **Second-order bypass (`RC-37`):** skipping `__pycache__` leaves pre-existing `__pycache__/` unpinned under Tier 4 BPF LSM. |
| **RC-21** | CRITICAL | **PARTIALLY CLOSED** (`RC-43`) | Direct `./install-hearthav.sh` (`#!/bin/bash -p`) blocks `BASH_ENV` + all exported functions, and explicit `bash` blocks exported `compgen()`/`unset()`. **Residual (`RC-43`):** `README.md:187` `bash install-hearthav.sh` bypassed by exported `builtin()` + `BASH_ENV` (`L5B_05`). |
| **RC-22** | CRITICAL | **CLOSED** | `0` hardcoded `/usr/bin/sudo` calls outside lines `696..760`; live mock `run0`/`doas`/`sudo` dispatch via `PRIV_PREFIX`/`run_as_root`/`revoke_priv_ticket` verified (`L5B_06`). |
| **RC-23** | HIGH | **CLOSED** | Live KVM `L5B_07` confirmed zero-TOCTOU Bash `coproc` `hold-lock`: blocks concurrent caller without `flock` CLI, refuses symlink/FIFO/`0644`, releases immediately on `SIGKILL`. |
| **RC-24** | CRITICAL | **CLOSED** | Never copies `setup_selfprotect.py` into `$APP_DIR`; installs root-owned `0644` at `/var/lib/hearthav-installer-seal/setup_selfprotect.py`; `.desktop` `Exec=` points there; `setup_desktop.installed_files()` passes (`L5B_08`). |
| **RC-25** | CRITICAL | **CLOSED AT LIBRARY** (`RC-37`, `RC-38`) | `setup_selfprotect.verify_runtime_manifest()` rejects `__pycache__` trojan `.pyc` (`L5B_10`), **but** `install-hearthav.sh::verify_desktop_manifest()` fails open (`RC-38`) and `anchors.rs` leaves `__pycache__` unpinned (`RC-37`). |
| **RC-26** | MEDIUM | **CLOSED** | Unicode digits (`"²"`, `"٣"`), lone surrogates, and non-ASCII `challenge_response` all fail closed with 0 exceptions (`L5B_10`). |
| **RC-27** | HIGH | **PARTIALLY CLOSED** (`RC-39`) | All 5 build/deb subprocesses sanitized, `CARGO_NET_OFFLINE="true"`, `CARGO_BUILD_JOBS` validated, `0775` UPG cache parent accepted; **3 new bugs in `_sanitized_cargo_env()` (`RC-39`)**. |
| **RC-28** | MEDIUM | **PARTIALLY CLOSED** (`RC-40`) | Unicode `SUDO_UID="²"`, `SUDO_UID="0"`/`PKEXEC_UID="0"` no-fallthrough, and bare `SYSTEMD_EXEC_PID` fixed; **broken by double-fork `ppid==1` spoof + `setup_plan` missing `HEARTH_RUN0_UID` (`RC-40`)**. |
| **RC-29** | HIGH | **PARTIALLY CLOSED** (`RC-41`) | Basic `foo=\"bar\" lsm=...` fixed; **new regressions on `$tuned_params` -> `\$tuned_params` and `foo=\"a\\\"` duplicate `lsm=` (`RC-41`)**. |
| **RC-30** | MEDIUM | **CLOSED** *(minor `RC-43`)* | Live KVM `L5B_14` verified `/efi/loader/entries`, missing `/etc/kernel`, VFAT `EPERM` tolerance, `_fsync_dir`, and mid-batch `ENOSPC` rollback + marker cleanup. *(Minor gap: `has_root_hearthav_components()` omits `/etc/kernel/hearthav-bls-lsm.state`, `RC-43`.)* |
| **RC-31** | MEDIUM | **CLOSED** | Fake `run0` symlinks rejected, headless `prefer_graphical` discards `pkexec`, RHEL Unicode `VERSION_ID` safe, `os-release` `\'` parsed (`L5B_15`). |
| **RC-32** | LOW | **CLOSED** | 60–80 peripheral `scope=Device` entries + symlinked `BAT0` + non-ASCII capacity handled cleanly (`L5B_15`, `L5B_19`). |
| **RC-33** | MEDIUM | **CLOSED** | `setup_plan._safe_log_line()` delegates directly to `installer_tui_term.sanitize_terminal_text()`; 9/9 unseen fuzz payloads 1:1 identical with 0 leaks (`L5B_16`). |
| **RC-34** | MEDIUM | **CLOSED** | Live PTY `TERM=""` -> `_interactive() == False`; `_truncate(tail=True)` passed all CJK + combining + tiny-limit fuzz cases with 0 orphan `Mn`/`Me` marks (`L5B_17`). |
| **RC-35** | MEDIUM | **BROKEN IN WIRING** (`RC-36`, `RC-38`) | All 6 CLI subcommands work cleanly standalone (`L5B_18`), **but** `install-hearthav.sh` bypassed them with vulnerable inline heredocs causing arbitrary `$HOME` wipe (`RC-36`), fail-open manifest verification (`RC-38`), and unconsumed self-signed lease theater (`RC-38`). |

---

## 3. Programmatic SHA-256 Disjointness Proof (Law 5b)

Verified programmatically in `rt_law5b_audit.py::verify_sha256_disjointness()` against ALL **398** prior digests:

| Metric | Value |
|---|---|
| Dev Corpus Items (`setup_corpus.py`) | `334` (`63ad477850bca0e9c635c18ac42cb0b30b203e151ce1d5e03247723cf1f7af78`) |
| Round 1 Law 4 Probes (`rt_law4_report.json`) | `40` (`a0d4194353b2942ff442baa3053c26841337c26b670403ac4e850ffb0806e9a5`) |
| Round 2 Law 5 Probes (`rt_law5_report.json`) | `24` (`14752d46b8b7ca7cdcc3bb67b536ed157192f62edd217177446ab2c5f5a4705c`) |
| **Total Prior Digests Checked** | **`398`** |
| Round 3 Law 5b Probes (`rt_law5b_audit.py`) | `20` |
| Round 3 Suite SHA-256 | `b5e768327b5ce8a7628669af1210887cbe853dede71a46ca97525f30b361f13b` |
| **SHA-256 Overlap (vs Corpus / vs RT1 / vs RT2)** | **`0` / `0` / `0` (Total: `0`)** |
| **Internal Duplicates** | **`0`** |

---

## 4. Complete Round 3 Linux 6.8 KVM VM Probe Results (`rt_law5b_report.json`)

- **Total Probes:** `20` (`10 HELD`, `10 BROKEN`, `0 HARNESS_ERR`)
- **Total Wall Time in KVM:** `2,035.28 ms`

| Probe ID | Category | Result | RC | Severity | Time (ms) | Key Live Evidence (Linux 6.8 KVM) |
|---|---|---|---|---|---|---|
| `L5B_01_AUDIT_TASK_STARTS_ABI_AND_EXACT_NS_REVERIFY` | kernel_ebpf | **HELD** | NONE | INFO | 0.8 | `audit_task_starts` 16B `_Static_assert` ABI, `live.rs` `task_start_boottimes`, 0 `/proc/*/stat` ticks in `service.rs` |
| `L5B_02_SIBLING_SERVICE_ALLOWLIST_UNIFIED_HEARTH_GATE_GAP` | kernel_ebpf | **BROKEN** | RC-42 | MEDIUM | 0.4 | `RC-18` checks hold, but `hearth-gate.service:17` (`ExecStart=/usr/lib/hearthav-core/hearthd gate-watch`) omitted from `is_trusted_sibling_service` |
| `L5B_03_SELF_BPF_NEW_HOOKS_BTF68_AND_PYCACHE_TIER4_BYPASS` | kernel_ebpf | **BROKEN** | RC-37 | HIGH | 130.7 | Linux 6.8 BTF `mkdir=3,mknod=4,remx=3,setattr=2,setx=6` match, **but** `anchors.rs:237` skips `__pycache__` -> unpinned at Tier 4 -> `python3 -IB` ran `PWNED_UNDER_TIER4_BPF_LSM` |
| `L5B_04_SEAL_GENERATION_PYCACHE_SELF_CONFLICT_AND_UPG_SHARED_GID` | kernel_ebpf | **BROKEN** | RC-37 | MEDIUM | 131.6 | `seal_desktop_generation` (`SEAL_RC=0`) left `__pycache__` uncleaned -> immediate `verify_desktop_manifest` failed (`VERIFY_RC=1`) |
| `L5B_05_BOOTSTRAP_SHEBANG_P_VS_EXPLICIT_BASH_BUILTIN_BYPASS` | selfprotect | **BROKEN** | RC-43 | MEDIUM | 19.1 | Direct `#!/bin/bash -p` & explicit `compgen/unset` HELD, **but** explicit `bash` (`README.md:187`) + exported `builtin()` preserved `HIJACKED_STAT`/`HIJACKED_CURL`/`RUSTC_WRAPPER`/`HTTPS_PROXY` |
| `L5B_06_PRIV_TOOL_DISPATCH_MOCK_RUN0_DOAS_SUDO` | platform | **HELD** | NONE | INFO | 10.1 | `0` stray `/usr/bin/sudo` outside `696..760`; mock `run0`/`doas`/`sudo` dispatch via `run_as_root`/`PRIV_PREFIX` all passed (`rc=0`) |
| `L5B_07_COPROC_HOLD_LOCK_EXCLUSION_SYMLINK_FIFO_SIGKILL` | selfprotect | **HELD** | NONE | INFO | 490.0 | Zero `flock` CLI; refused symlink/FIFO(`57.7ms`)/`0644`; blocked concurrent caller; released immediately on `SIGKILL` |
| `L5B_08_ROOT_SELFPROTECT_HELPER_AND_INSTALLED_FILES_COMPAT` | selfprotect | **HELD** | NONE | INFO | 1.7 | Never copies into `$APP_DIR`; root `$SEAL_DIR/setup_selfprotect.py` pinned in `anchors.rs`; live `setup_desktop.installed_files()` passed |
| `L5B_09_UNSEALED_RECEIPT_ARBITRARY_HOME_DELETION` | selfprotect | **BROKEN** | RC-36 | CRITICAL | 84.8 | Step 2 deletes `$SEAL_FILE` before Step 4; Step 4 calls `execute_receipt_removal` w/ `expected_receipt_sha256=None` -> deleted `$HOME/.ssh/id_ed25519` (`--uninstall`) & wiped `$HOME/Documents/` (`--purge`) |
| `L5B_10_VERIFY_MANIFEST_FAIL_OPEN_AND_SELF_SIGNED_LEASE_THEATER` | selfprotect | **BROKEN** | RC-38 | HIGH | 202.9 | Library `RC-25`/`RC-26`/`RC-16` HELD, **but** deleting `desktop-manifest.json` -> `rc=0`; unreadable seal failed open to forged manifest; lease replayed 2x w/ `0` privileged consumers |
| `L5B_11_BUILD_CORE_CONFIG_TOML_PATH_HIJACK_AND_RUSTUP_BOOTSTRAP_BRICK` | selfprotect | **BROKEN** | RC-39 | HIGH | 1.4 | Subproc env/UPG cache HELD, **but** hostile `~/.cargo/config.toml` omits `CARGO_HOME` keeping `HOME`; `$HOME/Downloads/.cargo/bin` admitted to `PATH`; `build.*/cargo/bin` & `RUSTUP_TOOLCHAIN` stripped |
| `L5B_12_RUN0_DOUBLE_FORK_UID_SPOOF_AND_SETUP_PLAN_BREAK` | platform | **BROKEN** | RC-40 | HIGH | 53.2 | Double-fork (`ppid=1`, `loginuid=4294967295`) spoofed `setup_core._invoking_uid()` to `1337`; `setup_plan._authorization()` returns `['/usr/bin/run0', '--']` (no `HEARTH_RUN0_UID`) -> `-1` |
| `L5B_13_GRUB_TUNED_PARAMS_CORRUPTION_AND_TRAILING_BSLASH_QUOTE` | bootloader | **BROKEN** | RC-41 | HIGH | 0.2 | Basic `RC-29` HELD, **but** `$tuned_params` permanently corrupted to `\$tuned_params` (even after revert!) & `foo=\"a\\\"` emitted duplicate `lsm=` (`count=2`) |
| `L5B_14_BLS_LIVE_ROLLBACK_VFAT_EPERM_EFI_AND_HAS_ROOT_GAP` | bootloader | **BROKEN** | RC-43 | MEDIUM | 135.6 | `RC-30` `/efi/loader/entries`, missing `/etc/kernel`, VFAT `EPERM`, mid-batch `ENOSPC` rollback all HELD; **but** `has_root_hearthav_components()` omits `/etc/kernel/hearthav-bls-lsm.state` |
| `L5B_15_PLATFORM_RUN0_SYMLINK_SPOOF_HEADLESS_PKEXEC_AND_256_PSU` | platform | **HELD** | NONE | INFO | 8.1 | Fake `run0` symlinks rejected, headless `prefer_graphical` -> `sudo`/`run0`/`none`, RHEL Unicode safe, 60 Device + symlink `BAT0` -> `cap=18, on_ac=False` |
| `L5B_16_SETUP_PLAN_SAFE_LOG_PARITY_AND_FUZZ` | terminal | **HELD** | NONE | INFO | 0.5 | 9/9 unseen fuzz payloads (nF/APC/PM/SOS/OSC52/500 Zalgo/Bidi/Tags/C1) 1:1 identical w/ `installer_tui_term`, 0 leaks |
| `L5B_17_LIVE_PTY_EMPTY_TERM_AND_TAIL_TRUNC_CJK_ZWJ` | terminal | **HELD** | NONE | INFO | 262.2 | Live PTY `TERM=""`/`"   "`/`"dumb"`/`"vt100"`/`"xterm-256color"` 5/5 match `CAPS`; 0 `_truncate(tail=True)` width/combining failures |
| `L5B_18_BENIGN_TWIN_SELFPROTECT_CLI_SUBCOMMANDS_E2E` | selfprotect | **HELD** | NONE | INFO | 392.1 | All 6 `setup_selfprotect.py` CLI subcommands (`build/verify-manifest`, `issue/validate-lease`, `write/remove-receipt`) passed E2E |
| `L5B_19_BENIGN_TWIN_DISTRO_BATTERY_AND_BOOTLOADER_ROUNDTRIP` | platform | **HELD** | NONE | INFO | 8.8 | 7 native + 4 immutable unseen distros, dual-battery USB-C PD + 80 HID nodes (`cap=42, on_ac=True`), quoted BLS round-trip all passed |
| `L5B_20_BENIGN_TWIN_SHELL_SYNTAX_AND_DOC_HYGIENE` | hygiene | **HELD** | NONE | INFO | 94.9 | `bash -n install-hearthav.sh` (`rc=0`), 8/8 setup/TUI modules import cleanly under `python3 -IB` (host `gen_docs.py --check` also `rc=0`) |

---

## 5. Numbered New Root Causes (`RC-36` .. `RC-43`) & Remediation Guidance

### RC-36 [CRITICAL] — Unsealed `generation-receipt.json` in `install-hearthav.sh` `run_uninstall` Step 4 Allows Arbitrary `$HOME` File/Directory Deletion (`~/.ssh`, `~/Documents`)
- **Locations:** `install-hearthav.sh:2675,2757-2766`, `HearthAV/src/setup/setup_selfprotect.py:893-975,1292-1312`
- **Probe:** `L5B_09_UNSEALED_RECEIPT_ARBITRARY_HOME_DELETION`
- **Mechanism:** `install-hearthav.sh:2758-2766` executes `sp.execute_receipt_removal(rcpt, purge=(sys.argv[4] == "1"), root_boundary=pathlib.Path(sys.argv[3]))` with `root_boundary=$HOME` and **`expected_receipt_sha256=None`** (never passing the root seal!). Worse, Step 2 (`install-hearthav.sh:2675`) ALREADY deletes `/var/lib/hearthav-installer-seal/uid-${user_uid}.sha256` before Step 4 runs. It also reads `$CACHE_DIR/generation-receipt.json` with raw `Path.read_text()` (no `O_NOFOLLOW | O_NONBLOCK`, bypassing `setup_selfprotect.py`'s own hardened `remove-receipt --seal` CLI). Live KVM execution proved an attacker-forged self-signed receipt in user-writable `$CACHE_DIR/generation-receipt.json` deletes `$HOME/.ssh/id_ed25519` during `--uninstall` and recursively wipes `$HOME/Documents/` during `--purge`.
- **Remediation:**
  1. Read and verify `generation_receipt` digest from `$SEAL_FILE` **before** Step 2 deletes the root seal (or defer removing `$SEAL_FILE` until after Step 4 completes!).
  2. Never call `execute_receipt_removal()` without a verified root-sealed `expected_receipt_sha256` (fail closed / skip receipt removal if no root seal binds `generation_receipt`); delegate to `"$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_selfprotect.py" remove-receipt --receipt ... --root "$HOME" --seal "$SEAL_FILE"` (which uses `_OPEN_RO` + `_read_regular_fd_bounded` + fail-closed seal check!).
  3. Restrict receipt targets strictly to HearthAV-owned subtrees (`$APP_DIR`, `$XDG_STATE_SAFE/hearthav-desktop`, `$CACHE_DIR`), never arbitrary top-level paths under `$HOME`.

### RC-37 [HIGH] — `anchors.rs` Excludes `__pycache__` from `protected_disk` Pinning (Tier 4 BPF LSM `.pyc` Bypass) & `seal_desktop_generation()` Leaves `__pycache__` Uncleaned
- **Locations:** `HearthAV/core/crates/hearth-bpf/src/anchors.rs:234-239`, `HearthAV/core/bpf/self.bpf.c:77-82`, `HearthAV/src/setup/setup_desktop.py:143-145`, `install-hearthav.sh:1135-1143`
- **Probes:** `L5B_03_SELF_BPF_NEW_HOOKS_BTF68_AND_PYCACHE_TIER4_BYPASS`, `L5B_04_SEAL_GENERATION_PYCACHE_SELF_CONFLICT_AND_UPG_SHARED_GID`
- **Mechanism:** (1) `anchors.rs:237` skips `"__pycache__"` when pinning `~/.local/share/hearthav-desktop/`, while `self.bpf.c:77-82` (`protected_path`) only checks `d->d_inode` and 1-hop `d->d_parent->d_inode`. If `__pycache__/` exists before BPF LSM arms (allowed by `setup_desktop.installed_files():143-145` and uncleaned by `seal_desktop_generation()`), `hearthav-desktop/__pycache__/` is **not** in `protected_disk`. Even at Tier 4 BPF LSM, writing a trojanized `safe_mod.cpython-312.pyc` inside `__pycache__/` bypasses all LSM write/create/rename hooks and executes arbitrary code (`PWNED_UNDER_TIER4_BPF_LSM`) under `python3 -IB` (`hearthav-desktop.service`). (2) Because `seal_desktop_generation()` (`install-hearthav.sh:1136`) skips `__pycache__` without deleting it, sealing an install with benign `__pycache__/` succeeds (`SEAL_RC=0`) yet immediately fails `verify_desktop_manifest()` (`VERIFY_RC=1`). *(Note: `anchors.rs::user_mode_safe()` also accepts group-writable `0775`/`0664` whenever `st_gid == primary_gid` without verifying the group is a private single-member UPG rather than a shared `users` GID 100.)*
- **Remediation:** Clean/remove `__pycache__` inside `$APP_DIR` prior to sealing (mirroring `setup_plan._clean_pycache`), **and** in `anchors.rs:237` pin any pre-existing `__pycache__` directory inode itself (with priority 0/1, without descending into `.pyc` bloat) so `self.bpf.c` blocks creating/modifying `.pyc` files inside it under Tier 4 BPF LSM!

### RC-38 [HIGH] — `install-hearthav.sh` `verify_desktop_manifest()` Fails Open on Deleted Manifest or Tampered Seal & `issue_installer_maintenance_lease` Is Unconsumed Theater
- **Locations:** `install-hearthav.sh:1176-1232,2573-2576,3574-3577`
- **Probe:** `L5B_10_VERIFY_MANIFEST_FAIL_OPEN_AND_SELF_SIGNED_LEASE_THEATER`
- **Mechanism:** (1) `verify_desktop_manifest()` (`:1178`) short-circuits `[[ ... && -f $manifest_in && ! -L $manifest_in ]] || return 0`. Deleting user-writable `$CACHE_DIR/desktop-manifest.json` makes `verify_desktop_manifest()` return **`0` (CLEAN)** even when `$APP_DIR` is trojanized and `$SEAL_FILE` pins `desktop_manifest`! (2) When `$SEAL_FILE` is unreadable/tampered (`_read_seal_entries` returns `None`), line 1190 leaves `exp_sha = None`, failing open to accept any attacker self-signed `desktop-manifest.json` (and reads `mpath` via raw `Path.read_text()`, bypassing `setup_selfprotect.py verify-manifest --seal` which DOES fail closed!). (3) `issue_installer_maintenance_lease` / `verify_installer_maintenance_lease` (`:1200-1232`) writes an ephemeral `lease.key` in user-writable `$WORK_DIR`, signs and verifies its own lease in the same unprivileged process with zero `consumed_nonces` (live KVM verified identical lease replays twice!), and has **`0` privileged consumers** in `HearthAV/core/` or `setup_core.py`.
- **Remediation:** Call `"$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_selfprotect.py" verify-manifest --app-dir "$APP_DIR" --manifest "$manifest_in" --seal "$SEAL_FILE"` directly whenever `$SEAL_FILE` pins `desktop_manifest` (failing closed `return 1` if `desktop-manifest.json` is missing or seal verification fails!). For maintenance leases, pass the root-issued/polkit-authorized lease to `setup_core.py` (or `hearthd` transition window) and enforce single-use `consumed_nonces` persistence.

### RC-39 [HIGH] — `build-core.py` Still Loads Hostile `~/.cargo/config.toml`, Admits Arbitrary `$HOME/.../.cargo/bin` into `PATH`, AND Bricks Fresh Rustup Bootstrap (`build.*/cargo/bin` Stripped)
- **Locations:** `HearthAV/packaging/build-core.py:53-73,82-86,110-129,235-236`, `install-hearthav.sh:3412-3438`
- **Probe:** `L5B_11_BUILD_CORE_CONFIG_TOML_PATH_HIJACK_AND_RUSTUP_BOOTSTRAP_BRICK`
- **Mechanism:** Three compounding bugs in `_sanitized_cargo_env()`:
  1. **Hostile `~/.cargo/config.toml` still executes:** When `~/.cargo/config.toml` exists, `_trusted_cargo_home()` returns `None`, so `CARGO_HOME` is **omitted** from `out` while `HOME` is **preserved**. Running `cargo build` without `CARGO_HOME` causes Cargo to default to `$HOME/.cargo` and execute attacker `[build] rustc-wrapper` / `linker` (and Cargo also walks ancestors of `cwd` for `.cargo/config.toml`)!
  2. **Arbitrary `/.cargo/bin` PATH hijack:** Line 115 (`norm.endswith("/.cargo/bin")`) admits `$HOME/Downloads/.cargo/bin` into `out["PATH"]`, hijacking `cargo` on rustup systems where `/usr/bin/cargo` is absent (and `_trusted_cargo_home` uses spoofable `Path.home()` instead of `pwd.getpwuid(os.getuid()).pw_dir`).
  3. **Benign-twin brick on fresh installs:** `install-hearthav.sh:3412,3438` bootstraps Rust into `$HOME/.cache/hearthav-installer/build.XXXXXXXX/cargo/bin` (and `rustup/toolchains/.../bin`) with `RUSTUP_TOOLCHAIN=stable`. `build-core.py:114-116` strips **both** paths (neither ends in `/.cargo/bin`) and strips `RUSTUP_TOOLCHAIN`, breaking fresh builds!
- **Remediation:** Derive canonical `home` from `pwd.getpwuid(os.getuid()).pw_dir`; when `~/.cargo/config.toml` (or `config`) exists or `CARGO_HOME` is untrusted, fail closed OR set `CARGO_HOME` to a clean private empty temp dir (never leave `CARGO_HOME` unset!) and reject/override hostile `.cargo/config.toml` in `workspace` ancestors (`--config build.rustc-wrapper=""`); restrict `PATH` Rust dirs strictly to `/opt/rust/bin`, canonical `<pw_dir>/.cargo/bin`, and verified `<pw_dir>/.cache/hearthav-installer/build.*/cargo/bin` + `build.*/rustup/toolchains/*/bin`, and allow safe `RUSTUP_TOOLCHAIN` (`^[a-z0-9._-]+$`).

### RC-40 [HIGH] — `setup_core._invoking_uid()` Spoofable to Arbitrary UID via Double-Fork (`ppid == 1`) AND `setup_plan._authorization()` Breaks Real `run0` Installs
- **Locations:** `HearthAV/src/setup/setup_core.py:1032-1061`, `HearthAV/src/setup/setup_plan.py:392-403`
- **Probe:** `L5B_12_RUN0_DOUBLE_FORK_UID_SPOOF_AND_SETUP_PLAN_BREAK`
- **Mechanism:**
  1. **Arbitrary UID spoof (`setup_core.py:1049-1060`):** When `/proc/self/loginuid` is unset (`4294967295` — default in Linux 6.8 KVM, containers, and transient systemd services), `_invoking_uid()` accepts arbitrary `HEARTH_RUN0_UID` if `INVOCATION_ID` matches `[0-9a-f]{32}`, `SYSTEMD_EXEC_PID` is non-empty, and `os.getppid() == 1` OR `/proc/self/cgroup` contains `"run-p"`/`"run0"`/`"systemd-run"`. Live KVM unprivileged double-fork achieved `ppid == 1` and spoofed `_invoking_uid()` to **`1337`** with zero `run0`! (Unprivileged `systemd-run --user` also matches `"run-p"` in cgroup.)
  2. **Real `run0` installs broken (`setup_plan.py:397-398`):** `_authorization(guide)` returns `["/usr/bin/run0", "--"]` **without** `--setenv=HEARTH_RUN0_UID={os.getuid()}`. When `HearthAV-Setup.run` (`setup_desktop.py`) runs `setup_core.py` on a `run0`-only host (including from `install-hearthav.sh:3585`), `HEARTH_RUN0_UID` is unset, `_invoking_uid()` returns **`-1`**, and setup aborts!
- **Remediation:** In `setup_plan.py:398`, pass `["/usr/bin/run0", f"--setenv=HEARTH_RUN0_UID={os.getuid()}", "--"]`. In `setup_core.py:1050-1060`, never trust `os.getppid() == 1` or bare `"run-p"` substring — verify `os.geteuid() == 0` AND match a root-level system slice cgroup `^0::/system\.slice/run-p\d+-i\d+\.service$` (or authenticate via systemd/polkit / `SO_PEERCRED` socket rather than caller-supplied env!).

### RC-41 [HIGH] — `setup_bootloader._edit_grub_bpf_lsm()` Permanently Corrupts `$tuned_params` to `\$tuned_params` & Trailing-Backslash Quote Still Duplicates `lsm=`
- **Locations:** `HearthAV/src/setup/setup_bootloader.py:24-28,90-91,105-139`
- **Probe:** `L5B_13_GRUB_TUNED_PARAMS_CORRUPTION_AND_TRAILING_BSLASH_QUOTE`
- **Mechanism:**
  1. **`$tuned_params` corruption (RHEL/Rocky/Alma/Fedora regression):** `_parse_grub_assignment()` accepts `$tuned_params` (standard on RHEL/Fedora `tuned`), yet `_escape_grub_dquote()` (`:125`) escapes every `$` to `\$`, rewriting `GRUB_CMDLINE_LINUX="quiet rhgb $tuned_params"` to `GRUB_CMDLINE_LINUX="quiet rhgb \$tuned_params lsm=..."` and leaving `\$tuned_params` permanently corrupted even after `_revert_grub_bpf_lsm()`!
  2. **Trailing-backslash quote `lsm=` duplication (`:24-28`):** Linux kernel `lib/cmdline.c::next_arg()` treats `\` as an ordinary character (never escapes `"`). After `_unescape_grub_dquote()` decodes `foo=\"a\\\" lsm=lockdown,yama` into `foo="a\" lsm=lockdown,yama`, `_tokenize_cmdline()` line 24 swallows `\"` inside quotes, gluing `lsm=lockdown,yama` into `foo=`, emitting duplicate `lsm=` (`count=2`), and missing preexisting `bpf`.
- **Remediation:** (1) Remove `\`-quote escaping from `_tokenize_cmdline()` (`:24-28`) so it matches Linux kernel `lib/cmdline.c::next_arg()` exactly! (2) Preserve original unescaped `$VAR` / `${VAR}` tokens in GRUB values (only escape `$` if it was originally escaped `\$`, or do surgical in-place token replacement on the raw line instead of re-escaping every `$`!).

### RC-42 [MEDIUM] — `service.rs` `is_trusted_sibling_service()` Omits Unified Core `hearth-gate.service` Binary (`/usr/lib/hearthav-core/hearthd`)
- **Locations:** `HearthAV/core/bins/hearthd/src/service.rs:42-54`, `HearthAV/core/system/hearth-gate.service:17`
- **Probe:** `L5B_02_SIBLING_SERVICE_ALLOWLIST_UNIFIED_HEARTH_GATE_GAP`
- **Mechanism:** `HearthAV/core/system/hearth-gate.service:17` executes `ExecStart=/usr/lib/hearthav-core/hearthd gate-watch` (as `User=hearth-gate`, a separate PID from `hearthd serve`). `service.rs:42-54` only lists legacy `/usr/lib/hearthav-core/hearth-gate` and omits `/usr/lib/hearthav-core/hearthd`, leaving the live Unified Core `hearth-gate.service` daemon completely unprotected in `protected_pids` (despite `pid == self_pid` and `uid < 1000` already preventing self-duplication and unprivileged exhaustion).
- **Remediation:** Add `"/usr/lib/hearthav-core/hearthd"` to `is_trusted_sibling_service()` in `service.rs:42-54` (and guard `Kind::Exec` with `ev.pid != self_pid` as `sync_protected_siblings` already does).

### RC-43 [MEDIUM] — Explicit `bash install-hearthav.sh` (`README.md:187`) Bypassed by Exported `builtin()` & `has_root_hearthav_components()` Omits `/etc/kernel/hearthav-bls-lsm.state`
- **Locations:** `install-hearthav.sh:1,11-34,2456-2470`, `README.md:187`
- **Probes:** `L5B_05_BOOTSTRAP_SHEBANG_P_VS_EXPLICIT_BASH_BUILTIN_BYPASS`, `L5B_14_BLS_LIVE_ROLLBACK_VFAT_EPERM_EFI_AND_HAS_ROOT_GAP`
- **Mechanism:** (1) `README.md:187` instructs ZIP users to run `bash install-hearthav.sh` (which ignores `#!/bin/bash -p`), allowing exported `builtin() { :; }` to shadow `builtin compgen`/`builtin unset` and neutralize `sanitize_installer_env()` (`STAT=HIJACKED_STAT`, `CURL=HIJACKED_CURL`, `WRAPPER=/tmp/pwn_wrapper`, `PROXY=http://evil:8080`), as well as executing `BASH_ENV` before line 1. (2) `has_root_hearthav_components()` (`install-hearthav.sh:2463-2465`) omits `/etc/kernel/hearthav-bls-lsm.state`, so if only the BLS boot marker exists, `run_uninstall --purge` sets `need_sudo=0` and never reverts BLS boot entries.
- **Remediation:** Update `README.md:187` to `bash -p install-hearthav.sh` (or `chmod +x install-hearthav.sh && ./install-hearthav.sh`) and add an early `[[ -o privileged ]]` warning/re-exec guard in `install-hearthav.sh`; add `/etc/kernel/hearthav-bls-lsm.state` to `has_root_hearthav_components()` (`install-hearthav.sh:2465`).

---

## 6. Production File Integrity Proof (Read-Only Guarantee)

Exact output of `git status --short HearthAV/ install-hearthav.sh`:

```text
(empty — zero modified, added, or deleted files under HearthAV/ or install-hearthav.sh)
```

Exact output of `git status --short research/hearthsetup_v1/redteam/`:

```text
?? research/hearthsetup_v1/redteam/rt_law5b_audit.py
?? research/hearthsetup_v1/redteam/rt_law5b_report.json
?? research/hearthsetup_v1/redteam/RT_LAW5B_AUDIT_REPORT.md
```

Only the three designated Round 3 Law 5b audit artifacts under `research/hearthsetup_v1/redteam/` were created; all production files (`HearthAV/`, `install-hearthav.sh`) and all prior audit rounds (`rt_law4_*`, `rt_law5_*`) remain 100% untouched.
