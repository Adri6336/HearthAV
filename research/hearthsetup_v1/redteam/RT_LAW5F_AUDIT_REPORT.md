# HearthSetup v1 (Session 8, `H14` Commit `b0dcbac`) — Round 7 Independent Read-Only Law 5f Unseen Generalization Audit Report

**Audit Verdict:** **REJECT**  
**Target Commit:** `b0dcbac329deb0568474cfced158c7cc9b275766` (branch `research/hearthsetup-v1`)  
**Execution Environment:** Air-gapped Linux `6.8.0-163-generic` (`x86_64`, Python `3.12.3`, unprivileged `tester` `uid=1000`) inside QEMU/KVM (`-nic none`) via `HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py` (supplemented by host read-only `python3 HearthAV/tools/gen_docs.py --check`, `bash -n install-hearthav.sh`, and `git diff`/`git status` integrity verification)  
**Audit Harness:** `research/hearthsetup_v1/redteam/rt_law5f_audit.py`  
**Machine-Readable Report:** `research/hearthsetup_v1/redteam/rt_law5f_report.json`

---

## 1. Executive Summary & Verdict Rationale

**Verdict: `REJECT`.**

`H14` (`b0dcbac`) fully closed **Round 6 finding `RC-56`** and closed the direct same-mode `"guarded"`/`"lsm"` bypass and `--no-start`/`--transaction` daemon-kill flaws in `RC-55`, as well as empty-word `${var:-}`/`${var-}` and prepended-`lsm=` positional ordering in `RC-57`, while holding **all 7 cross-layer invariants (`RC-01`..`RC-54`) and all 4 unseen benign twins**:
- **`RC-56` (CLOSED):** `install-hearthav.sh:3986-4000` moves `CORE_UPDATE_LEASE` issuance cleanly inside the terminal `else` branch (covering headless `--gui` fallback with unset `DISPLAY`/`WAYLAND_DISPLAY`, normal terminal runs, and never pre-issuing a stale 120s lease in active X11/Wayland GUI sessions); `setup_plan.maybe_mint_standalone_lease()` passes all 11 env/UI/key/receipt/action/start/transactional/monotonic combinations; `setup_desktop.admin_core()` wires it, unlinks `minted_lease` in `finally` (and uses `atexit` for `transactional=True`), and keeps `setup_desktop.py` within budget at `1,998 <= 2,000` LOC (`L5F_04`, `L5F_05`, `L5F_06` HELD).
- **`RC-55` (MOSTLY CLOSED — new `RC-59` [HIGH]):** `_is_monotonic_protection_upgrade()` rejects `"guarded"`, `"lsm"`, `"bpf"`, `""`, missing, symlink, `0666`/`0664`, FIFO, oversized `65B`, and non-ASCII `kernel_cfg` on same-mode calls, and `setup_core.py __main__` strictly enforces `start_now and not transactional` blocking zero-lease `--no-start` and `--transaction` (`L5F_01`, `L5F_02` HELD). **However, an ordering flaw at `setup_core.py:1237-1238` introduces a new HIGH zero-lease persistent kernel downgrade bypass (`RC-59`).**
- **`RC-57` (PARTIALLY CLOSED — new `RC-58` [HIGH]):** Empty-word `${GRUB_CMDLINE_LINUX:-}` / `${GRUB_CMDLINE_LINUX-}`, prefix isolation (`$GRUB_CMDLINE_LINUX_DEFAULT`), escaped `\${...}`, single-quoted `'${...}'`, prepended `lsm=` before `$var`/`${var:-}`, both prepended+appended `lsm=`, and multiple self-references all pass with live `/bin/sh` parity and byte-exact revert (`L5F_07`, `L5F_08` HELD). **However, H14's non-empty POSIX `${var:-...}` / `${var:+...}` expansion handling introduces a severe HIGH bootloader corruption bug (`root=UUID=1234-5678,bpf`), false `"ALREADY"` (silent BPF disable), inverted `${var:+alt}` semantics, and active-default SELinux drop (`RC-58`).**
- **All 7 Cross-Layer Probes (`L5F_10`..`L5F_16`) & All 4 Benign Twins (`L5F_17`..`L5F_20`) HELD**, `setup_desktop.py == 1,998 <= 2,000` LOC, `bash -n install-hearthav.sh` exits `0`, and host `python3 HearthAV/tools/gen_docs.py --check` exits `0` (`151` Python modules, `24` Rust members, `27` systemd units, `3,220` links verified, `0` broken).

Live adversarial execution in the air-gapped Linux 6.8 KVM VM uncovered **2 genuine, reproducible, release-blocking HIGH flaws (`RC-58`, `RC-59`)**:
- **0 CRITICAL**
- **2 HIGH** (`RC-58`, `RC-59`)
- **0 MEDIUM**

Across **20 brand-new, SHA-256-disjoint Law 5f unseen generalization probes** executed live inside the air-gapped Linux 6.8 KVM VM (`0` SHA-256 overlap against all `478` prior digests = `334` dev corpus + `40` RT1 + `24` RT2 + `20` RT3 + `20` RT4 + `20` RT5 + `20` RT6; `0` harness errors; `1,246.48 ms` total wall time):
- **18 probes HELD** (`L5F_01`, `L5F_02`, `L5F_04`..`L5F_08`, `L5F_10`..`L5F_20`)
- **2 probes BROKEN** (`L5F_03`, `L5F_09`)

### Release-Blocking Findings Summary
1. **`RC-58` [HIGH] — `setup_bootloader.py` H14 POSIX `${var:-...}` / `${var:+...}` Span-Overlap Leak & Unvalidated `_parse_lsm_token()` Corrupts `root=UUID=...` Into `root=UUID=...,bpf` (Unbootable System), Returns False `"ALREADY"`, Inverts `${var:+alt}`, & Drops SELinux:**
   - **Boot-bricking `root=` corruption:** On valid POSIX fallback GRUB syntax `GRUB_CMDLINE_LINUX="root=UUID=1234-5678"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-quiet lsm=lockdown,yama,selinux}"\n`, `_expand_grub_chain_lsm()` (`:264`) takes `if not expanded or not refs:` when line 1 had no `lsm=`, splits `${...:-...}` into tokens ending with `"lsm=lockdown,yama,selinux}"`, and `_parse_lsm_token()` (`:50`) fails to reject `}` or validate `[a-z0-9_]+`. `_edit_grub_bpf_lsm` rewrites line 2 to `GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-quiet lsm=lockdown,yama,selinux},bpf"` (and passes bogus `lsm=lockdown,yama,selinux},bpf` to `grubby --args=`). Live `/bin/sh` evaluates the updated config to **`root=UUID=1234-5678,bpf`** — corrupting `root=` (rendering the host unbootable) while leaving zero `lsm=` and zero `bpf`!
   - **Multi-word span-overlap leak (`ref_i` forgets `s < ref.end()`):** Even when `expanded` is non-empty, `_expand_grub_chain_lsm()` (`:274-280`) only checks `refs[ref_i].start() < e` and advances `ref_i += 1`, leaking subsequent tokens inside `${GRUB_CMDLINE_LINUX:-quiet lsm=lockdown,yama,bpf splash}` as live top-level tokens — returning **false `"ALREADY"`** (or editing the dead fallback branch) while live `/bin/sh` still evaluates `quiet lsm=lockdown,yama,selinux` with **zero `bpf`**!
   - **Inverted `${var:+alt}` alternate-value semantics & active-default SELinux drop:** `_grub_var_ref_matches()` (`:218,222`) treats `${GRUB_CMDLINE_LINUX:+quiet splash}` as expanding `$GRUB_CMDLINE_LINUX`, whereas POSIX `/bin/sh` *discards* `$GRUB_CMDLINE_LINUX` and substitutes `quiet splash`. Thus line 1 with `lsm=...,bpf` returns **false `"ALREADY"`** (and line 1 without `bpf` edits discarded line 1) while `/bin/sh` outputs `quiet splash` with zero `bpf`. Conversely, active defaults (`GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-lsm=lockdown,yama,selinux}"`) are missed and overridden by a duplicate `lsm=lockdown,yama,apparmor,bpf`, dropping SELinux.
2. **`RC-59` [HIGH] — `setup_core.py::_is_monotonic_protection_upgrade()` Early-Return Before `kernel_cfg`/`lsm_path` Validation Enables Zero-Lease Persistent Kernel Self-Protection Downgrade (`guarded`/`lsm` -> `cgroup`) & Skips `O_NOFOLLOW`/`0666` Hardening:**
   - `setup_core.py:1237-1238` returns `True` immediately when `w_rank[new_wall] > w_rank[old_wall] or g_rank[new_gate] > g_rank[old_gate]` — **before ever reading or validating `kernel_cfg` or `lsm_path`** (`:1240-1257`).
   - On an armed P3 install (`kernel == "guarded\n"` or `"lsm\n"`, `wall == "off"`, `gate == "off"`) temporarily booted without `"bpf"` in `/sys/kernel/security/lsm`, invoking `setup_core.py install <uid> off shadow` (or `off enforce`) with **zero `--lease`** and **zero `pkexec`** passes `monotonic_ok = True` and executes `setup_core.py:847` (`files[CONFIG/"kernel"] = b"guarded\n" if "bpf" in modes else b"cgroup\n"`), **silently overwriting `/etc/hearthd/kernel` from `"guarded"` to `"cgroup"`** (confirmed live in KVM: `live_change_previous_kernel="guarded"` -> `live_change_staged_kernel_written="cgroup"`), persistently disarming P3 BPF LSM self-protection across subsequent boots! It also completely bypasses `O_NOFOLLOW` / `0666` symlink and permission checks on `kernel_cfg` whenever `wall` or `gate` increases.

---

## 2. Round 6 Root Cause (`RC-55` .. `RC-57`) Re-Verification Status

| Round 6 RC | Orig Sev | `H14` (`b0dcbac`) Status | Live Round 7 Law 5f Evidence |
|---|---|---|---|
| **RC-55** | HIGH | **MOSTLY CLOSED** *(new `RC-59` [HIGH])* | Same-mode `"guarded"`/`"lsm"`/`"bpf"`/`""`/missing/symlink/`0666`/`0664`/FIFO/oversized/non-ASCII all return `False`; `--no-start` & `--transaction` strictly blocked without lease/`pkexec` (`L5F_01`, `L5F_02` HELD). **New HIGH bypass (`RC-59`):** early `return True` at `setup_core.py:1237-1238` before reading `kernel_cfg`/`lsm_path` allows zero-lease persistent `guarded`/`lsm` -> `cgroup` kernel downgrade via gate upgrade & skips `kernel_cfg` `O_NOFOLLOW`/`0666` checks (`L5F_03`). |
| **RC-56** | MEDIUM | **CLOSED** | `install-hearthav.sh:3986-4000` issues `CORE_UPDATE_LEASE` strictly in terminal `else` branch (headless `--gui` fallback + terminal = `True`; active X11/Wayland GUI = `False`; zero pre-block leak); `setup_plan.maybe_mint_standalone_lease()` passes 11/11 combinations; `setup_desktop.admin_core()` wires it with `finally` unlink & `atexit` (`setup_desktop.py == 1,998 <= 2,000` LOC) (`L5F_04`, `L5F_05`, `L5F_06` HELD). |
| **RC-57** | MEDIUM | **PARTIALLY CLOSED** *(new `RC-58` [HIGH])* | Empty `${GRUB_CMDLINE_LINUX:-}` / `${GRUB_CMDLINE_LINUX-}`, prefix isolation `$GRUB_CMDLINE_LINUX_DEFAULT`, `\${...}`, `'${...}'`, prepended `lsm=` before `$var`/`${var:-}`, both prepended+appended, and multi-self-ref all pass live `/bin/sh` parity & byte-exact revert (`L5F_07`, `L5F_08` HELD). **New HIGH flaw (`RC-58`):** non-empty `${var:-...}`/`${var:+...}` span leak + unvalidated `_parse_lsm_token()` corrupts `root=UUID=1234-5678` into `root=UUID=1234-5678,bpf`, returns false `"ALREADY"`, inverts `${var:+alt}`, & drops SELinux on active defaults (`L5F_09`). |

---

## 3. Programmatic SHA-256 Disjointness Proof (Law 5f)

Verified programmatically in `rt_law5f_audit.py::verify_sha256_disjointness()` against ALL **478** prior digests (checking both section-tagged metadata digests and bare `{id, category, desc}` digests):

| Metric | Value |
|---|---|
| Dev Corpus Items (`setup_corpus.py`) | `334` (`63ad477850bca0e9c635c18ac42cb0b30b203e151ce1d5e03247723cf1f7af78`) |
| Round 1 Law 4 Probes (`rt_law4_report.json`) | `40` (`a0d4194353b2942ff442baa3053c26841337c26b670403ac4e850ffb0806e9a5`) |
| Round 2 Law 5 Probes (`rt_law5_report.json`) | `24` (`14752d46b8b7ca7cdcc3bb67b536ed157192f62edd217177446ab2c5f5a4705c`) |
| Round 3 Law 5b Probes (`rt_law5b_report.json`) | `20` (`b5e768327b5ce8a7628669af1210887cbe853dede71a46ca97525f30b361f13b`) |
| Round 4 Law 5c Probes (`rt_law5c_report.json`) | `20` (`7007f9e85382017f4b95f29f6f2a958a27b1c5bfa1f6d50ca7df2d5fbdebb341`) |
| Round 5 Law 5d Probes (`rt_law5d_report.json`) | `20` (`aff25d4375aaef6bd378dc866932da6f0fdc3bf9d4b4c2e9cd492e6f8edf1974`) |
| Round 6 Law 5e Probes (`rt_law5e_report.json`) | `20` (`ea09ce954bc56a36505eff019b2f7514ca9a72ad55401ab8b7b70e1a789767e3`) |
| **Total Prior Digests Checked** | **`478`** |
| Round 7 Law 5f Probes (`rt_law5f_audit.py`) | `20` |
| Round 7 Suite SHA-256 | `7b1bcf3aef39cd84a89a2e5140ac5360405215c9fefb0ac93d32bc8981c8ce75` |
| **SHA-256 Overlap (Corpus / RT1 / RT2 / RT3 / RT4 / RT5 / RT6)** | **`0` / `0` / `0` / `0` / `0` / `0` / `0` (Total: `0`)** |
| **Internal Duplicates** | **`0`** |

---

## 4. Complete Round 7 Linux 6.8 KVM VM Probe Results (`rt_law5f_report.json`)

- **Total Probes:** `20` (`18 HELD`, `2 BROKEN`, `0 HARNESS_ERR`)
- **Total Wall Time in KVM:** `1,246.48 ms`

| Probe ID | Category | Result | RC | Severity | Time (ms) | Key Live Evidence (Linux 6.8 KVM) |
|---|---|---|---|---|---|---|
| `L5F_01_RC55_MONOTONIC_KERNEL_MODES_AND_O_NOFOLLOW_MATRIX` | selfprotect | **HELD** | NONE | INFO | 3.7 | 13/13 kernel-mode/trap checks (`guarded`/`lsm`/`bpf`/empty/non-ASCII/oversized/missing/symlink/`0666`/`0664`/FIFO `0.12ms` -> `False`; `cgroup`/`firewall` -> `True`); 10/10 wall/gate matrix OK |
| `L5F_02_RC55_NO_START_AND_TRANSACTION_LEASE_ENFORCEMENT` | selfprotect | **HELD** | NONE | INFO | 454.1 | Live `__main__` execution blocks `--no-start` & `--transaction` without lease/pkexec (`called=[]`), allows live monotonic `start=True` & verified `pkexec --transaction` |
| `L5F_03_RC59_GUARDED_TO_CGROUP_PERSISTENT_KERNEL_DOWNGRADE_BYPASS` | selfprotect | **BROKEN** | RC-59 | HIGH | 2.3 | `guarded`/`lsm` + non-BPF `lsm_path` returns `True` on `off->shadow`/`off->enforce` without lease, skips symlink/`0666` `kernel_cfg` checks, & `change()` writes `CONFIG/kernel = "cgroup"`! |
| `L5F_04_RC56_INSTALLER_HEADLESS_GUI_AND_TERMINAL_LEASE_ROUTING` | selfprotect | **HELD** | NONE | INFO | 7.1 | 0 pre-block leaks; verbatim bash dispatch issues lease on terminal & headless `--gui` fallback (`DISPLAY=""`), skips on X11 (`:0`) & Wayland (`wayland-0`) GUI & fresh install |
| `L5F_05_RC56_MAYBE_MINT_STANDALONE_LEASE_FULL_MATRIX` | selfprotect | **HELD** | NONE | INFO | 4.1 | 11/11 `maybe_mint_standalone_lease` cases exact: `None` on pre-set env/UI/noninteractive/no-key/fresh/monotonic-live; mints `uninstall` on `remove`, `update` on downgrade/same-mode/`no-start`/`tx` |
| `L5F_06_RC56_ADMIN_CORE_WIRING_UNLINK_ATEXIT_AND_LOC_BUDGET` | selfprotect | **HELD** | NONE | INFO | 99.5 | `admin_core` passes `--lease`, unlinks `minted_lease` in `finally` on direct calls, keeps live through `begin_transaction` (`atexit`), `setup_desktop.py == 1,998 <= 2,000` LOC |
| `L5F_07_RC57_GRUB_POSIX_EMPTY_DEFAULTS_PREFIX_AND_ESCAPES` | bootloader | **HELD** | NONE | INFO | 2.9 | 5/5 cases (`${var:-}`, `${var-}`, `$GRUB_CMDLINE_LINUX_DEFAULT` non-match, `\${...}`, `'${...}'`) pass live `/bin/sh` parity, `ALREADY` re-run & byte-exact revert |
| `L5F_08_RC57_GRUB_PREPEND_BOTH_AND_MULTI_SELF_REF_ORDERING` | bootloader | **HELD** | NONE | INFO | 2.2 | 4/4 cases (prepend before `$var` & `${var:-}` with line 2 `bpf` -> `UPDATED`, both prepend+append -> edits last, double self-ref) pass `/bin/sh` parity & byte-exact revert |
| `L5F_09_RC58_GRUB_POSIX_NONEMPTY_EXPANSION_ROOT_CORRUPTION_AND_FALSE_ALREADY` | bootloader | **BROKEN** | RC-58 | HIGH | 2.6 | `c1` corrupts `root=UUID=1234-5678` -> `root=UUID=1234-5678,bpf` (`tok='lsm=...,selinux},bpf'`); `c2`/`c4` return false `ALREADY` (`has_bpf=False`); `c3`/`c5` edit dead branch (`has_bpf=False`); `c6` drops SELinux |
| `L5F_10_CROSS_LAYER_RC51_PURE_STDLIB_LEASE_AND_FLOCK_RACE` | selfprotect | **HELD** | NONE | INFO | 98.2 | 0 root `sys.path`/`setup_selfprotect` imports across all 5 root helpers; 0 root writes in `$WORK_DIR`; symlink `$WORK_DIR` `rc=1`; 6-way concurrent `flock` race `[1,1,0,1,1,1]` (`1/6` accept) |
| `L5F_11_CROSS_LAYER_RC52_LEASE_ACTIONS_PKEXEC_AND_MINT_GUARD` | selfprotect | **HELD** | NONE | INFO | 1.1 | `update`-on-`remove` `[True, False]`; `uninstall`/`purge`-on-`install` `[False, False]`; `pkexec` self/pid1/mismatch `[False, False, False]`; bad mint action raises `ValueError` |
| `L5F_12_CROSS_LAYER_RC53_BUILD_CORE_FRESH_HOME_AND_ANCESTOR_QUARANTINE` | selfprotect | **HELD** | NONE | INFO | 2.7 | Fresh home creates `0700 ~/.cargo` online->offline handoff; rustup `build.*/cargo` no `~/.cargo` pollution; `0777` parent refused; ancestor `.cargo/config.toml` & bad `--target` blocked |
| `L5F_13_CROSS_LAYER_KERNEL_EBPF_ANCHORS_SERVICE_AND_LINUX_68_BTF` | kernel_ebpf | **HELD** | NONE | INFO | 141.3 | `anchors.rs` UPG/hardlink/seal, `service.rs` modes & `O_PATH`, `self.bpf.c` guarded hooks, & live Linux 6.8 BTF `{mkdir:3, mknod:4, removexattr:3, setattr:3, setxattr:6}` verified |
| `L5F_14_CROSS_LAYER_P0_REEXEC_SIGKILL_MANIFEST_AND_RECEIPT_SAFETY` | selfprotect | **HELD** | NONE | INFO | 7.1 | Forced `_HEARTH_REEXEC_P=1` + exported `exit()`/`command()`/`builtin()` SIGKILLed (`rc=-9`, 0 exec); unset `TZ` -> `TZ_UNSET`; symlink/empty receipt prefix & symlink `APP_DIR` blocked preserving `.ssh` |
| `L5F_15_CROSS_LAYER_RUN0_CGROUP_AND_DEB_ARCHIVE_VERIFICATION` | platform | **HELD** | NONE | INFO | 1.3 | 6/6 `run0` cgroup checks (`run-r`/`run-p` -> `1000`; `p0`/PID=0/`user.slice`/non-root -> `-1`); `.deb` `postinst`/setuid/traversal all blocked |
| `L5F_16_CROSS_LAYER_CMDLINE_AND_BLS_EDGE_CASES` | bootloader | **HELD** | NONE | INFO | 0.1 | Multiline/`#`-comment/CRLF cmdline & quoted BLS round-trips byte-exact with `ALREADY` re-run; 3/3 unclosed quotes raise `ValueError` |
| `L5F_17_BENIGN_TWIN_UNSEEN_DISTROS_MULTI_BATTERY_HID_AND_TUI` | platform | **HELD** | NONE | INFO | 5.4 | 7/7 unseen distros (AlmaLinux 10, CachyOS, Zorin 17.2, Slowroll, Kinoite, SteamOS 3.6, Alpine 3.20); 3-bat + 40 HID PSU `dc-low-battery` (`18%`); CJK+BiDi+ANSI clean |
| `L5F_18_BENIGN_TWIN_E2E_SEAL_LEASE_AND_RECEIPT_CYCLE` | selfprotect | **HELD** | NONE | INFO | 1.3 | Clean E2E manifest verify -> single-use locked lease `[True, False]` -> receipt removal (`2` files) preserving `~/Documents/payroll_2026.xlsx` & `~/.ssh/known_hosts` |
| `L5F_19_BENIGN_TWIN_BOOTLOADER_ROUNDTRIPS_AND_CARGO_HANDOFF` | bootloader | **HELD** | NONE | INFO | 1.5 | openSUSE Tumbleweed GRUB, EndeavourOS cmdline, Fedora 42 BLS byte-exact round-trips & fresh-home Cargo online->offline handoff |
| `L5F_20_BENIGN_TWIN_BASH_SYNTAX_LOC_GENDOCS_AND_ISOLATED_IMPORTS` | hygiene | **HELD** | NONE | INFO | 405.2 | `bash -n` (`0`), `bash`/`bash -p` re-exec OK, `setup_desktop.py == 1,998 <= 2,000` LOC (all `setup/*.py <= 2,000`), 8/8 `-IB` imports OK (host `gen_docs.py --check` `EXIT 0`) |

---

## 5. Numbered New Root Causes (`RC-58` .. `RC-59`) & Remediation Guidance

### RC-58 [HIGH] — `setup_bootloader.py` H14 POSIX `${var:-...}` / `${var:+...}` Span-Overlap Leak & Unvalidated `_parse_lsm_token()` Corrupts `root=UUID=...` Into `root=UUID=...,bpf`, Returns False `"ALREADY"`, Inverts `${var:+alt}`, & Drops SELinux
- **Locations:** `HearthAV/src/setup/setup_bootloader.py:38-53,217-286` (and `install-hearthav.sh:2424-2426` `grubby --args=` consumer)
- **Probe:** `L5F_09_RC58_GRUB_POSIX_NONEMPTY_EXPANSION_ROOT_CORRUPTION_AND_FALSE_ALREADY`
- **Mechanism:**
  1. **Boot-bricking `root=` corruption (`},bpf` suffix injection):** `_parse_lsm_token()` (`:50`) accepts any non-quote string starting with `lsm=` without validating that items match `^[a-z0-9_]+$` (allowing trailing `}`). In `_expand_grub_chain_lsm()` (`:264`), `if not expanded or not refs:` skips ref-overlap filtering whenever prior lines lacked `lsm=`. On valid POSIX fallback GRUB syntax:
     ```sh
     GRUB_CMDLINE_LINUX="root=UUID=1234-5678"
     GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-quiet lsm=lockdown,yama,selinux}"
     ```
     `_tokenize_grub_spans()` splits line 2 into `["${GRUB_CMDLINE_LINUX:-quiet", "lsm=lockdown,yama,selinux}"]`, `_is_lsm_token("lsm=lockdown,yama,selinux}")` returns `True`, and `_edit_grub_bpf_lsm` rewrites line 2 to `GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-quiet lsm=lockdown,yama,selinux},bpf"` (returning bogus `token='lsm=lockdown,yama,selinux},bpf'` to `grubby`). Live `/bin/sh` evaluates the "updated" `/etc/default/grub` to **`root=UUID=1234-5678,bpf`** — corrupting `root=` (breaking boot!) while leaving zero `lsm=` and zero `bpf`!
  2. **Multi-word `${var:-...}` span-overlap leak (`ref_i` advances past span 0 without checking `s < ref.end()`):** Even when `expanded` is non-empty (line 1 has `lsm=lockdown,yama,selinux`), `_expand_grub_chain_lsm()` (`:274-280`) only tests `refs[ref_i].start() < e` and increments `ref_i += 1`. For any multi-word expansion `${GRUB_CMDLINE_LINUX:-quiet lsm=lockdown,yama,bpf splash}`, span 1 (`lsm=lockdown,yama,bpf`) falls strictly inside `[refs[0].start(), refs[0].end())` yet sees `ref_i == len(refs)` -> `overlapped = False` and leaks as a live token! Live `/bin/sh` proves:
     - `GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-quiet lsm=lockdown,yama,bpf splash}"\n` returns **false `"ALREADY"`** while `/bin/sh` evaluates `quiet lsm=lockdown,yama,selinux` (zero `bpf`).
     - With `apparmor` instead of `bpf` in the dead `:-` branch, `_edit_grub_bpf_lsm` edits the dead branch and returns `"UPDATED"` while `/bin/sh` still evaluates `quiet lsm=lockdown,yama,selinux` (zero `bpf`).
  3. **Inverted `${var:+alt}` semantics & active-default SELinux drop:** `_grub_var_ref_matches()` (`:218,222`) treats `${GRUB_CMDLINE_LINUX:+quiet splash}` as expanding `$GRUB_CMDLINE_LINUX`, whereas POSIX `/bin/sh` *discards* `$GRUB_CMDLINE_LINUX` and substitutes `quiet splash`. Thus line 1 with `lsm=lockdown,yama,bpf` returns **false `"ALREADY"`** (`sh_after="quiet splash"`, zero `bpf`), and line 1 with `lsm=lockdown,yama,selinux` edits discarded line 1 (`sh_after="quiet splash"`, zero `bpf`). Conversely, when `GRUB_CMDLINE_LINUX` is unset/empty (`GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-lsm=lockdown,yama,selinux}"`), `/bin/sh` activates the fallback `lsm=lockdown,yama,selinux`, yet `_edit_grub_bpf_lsm` misses it and appends a duplicate `lsm=lockdown,yama,apparmor,bpf`, dropping SELinux.
- **Remediation:**
  1. Tighten `_parse_lsm_token()` (`setup_bootloader.py:38-53`) so every non-empty comma-separated item MUST match `^[a-z0-9_]+$` (rejecting `}`, `{`, `$`, spaces, and shell metacharacters — never mutating `}` into `},bpf`).
  2. In `_grub_var_ref_matches()` / `_expand_grub_chain_lsm()` / `_parse_grub_assignment()`:
     - Restrict pure pass-through self-reference expansion to empty-payload POSIX forms (`$var`, `${var}`, `${var:-}`, `${var-}`, `${var:=}`, `${var=}`).
     - Fail closed (`raise ValueError("Unsupported conditional POSIX parameter expansion in ...")`) on any non-empty conditional/alternate parameter expansion (`${var:-nonempty}`, `${var-nonempty}`, `${var:+...}`, `${var+...}`, `${var:=nonempty}`, `${var=...}`, `${var:?...}`, `${var?...}`, `${var#...}`, `${var%...}`) — OR track exact POSIX unset/empty/non-empty variable state AND evaluate full `[ref.start(), ref.end())` span overlap (`ref.start() < e and s < ref.end()`) regardless of whether `expanded` is empty, failing closed whenever an active fallback/alternate branch would need mutation inside `${...}`. Failing closed on non-empty `${var:...}` forms guarantees zero `root=` corruption, zero false `"ALREADY"`, and zero SELinux drops!

### RC-59 [HIGH] — `setup_core.py::_is_monotonic_protection_upgrade()` Early-Return Before `kernel_cfg`/`lsm_path` Validation Allows Zero-Lease Persistent `guarded`/`lsm` -> `cgroup` Kernel Downgrade & Skips `O_NOFOLLOW`/`0666` Checks
- **Locations:** `HearthAV/src/setup/setup_core.py:847,1216-1260,1324-1327`
- **Probe:** `L5F_03_RC59_GUARDED_TO_CGROUP_PERSISTENT_KERNEL_DOWNGRADE_BYPASS`
- **Mechanism:**
  1. `_is_monotonic_protection_upgrade()` (`:1235-1238`) evaluates `if w_rank[new_wall] > w_rank[old_wall] or g_rank[new_gate] > g_rank[old_gate]: return True` **before** opening `kernel_cfg` (`:1241`) or reading `lsm_path` (`:1240`).
  2. Meanwhile, `setup_core.py::change()` (`:847`) unconditionally writes `files[CONFIG/"kernel"] = b"guarded\n" if "bpf" in modes else b"cgroup\n"`, and `:856` only requires `"bpf" in modes` when `wall != "off"`.
  3. Therefore, on an armed P3 install (`kernel == "guarded\n"` or `"lsm\n"`, `wall == "off"`, `gate == "off"`) booted on a fallback/recovery kernel without `"bpf"` in `/sys/kernel/security/lsm`, calling `setup_core.py install <uid> off shadow` (or `off enforce`) with **zero `--lease`** and **zero `pkexec`** bypasses the armed root `lease.key` seal (`monotonic_ok == True`) and overwrites `/etc/hearthd/kernel` from `b"guarded\n"` to `b"cgroup\n"` — persistently disarming P3 eBPF LSM self-protection across future reboots into the BPF-LSM kernel!
  4. Additionally, returning early at `:1238` skips ALL `O_NOFOLLOW`, `S_ISREG`, `st_uid`, `(st_mode & 0o022) == 0`, size, and ASCII validation of `kernel_cfg` whenever `wall` or `gate` increases (`symlink_kernel_cfg_skipped_on_upgrade == True`, `world_writable_0666_kernel_cfg_skipped_on_upgrade == True`).
- **Remediation:**
  1. Move the safe `lsm_path` and `O_NOFOLLOW` `kernel_cfg` read/validation block **above** the `w_rank`/`g_rank` comparison in `_is_monotonic_protection_upgrade()` (`setup_core.py:1233-1260`), failing closed (`return False`) on any invalid/unreadable/symlinked/writable `kernel_cfg` or unknown `old_kernel` value (`not in ("firewall", "cgroup", "lsm", "guarded")`).
  2. Compute `new_kernel = "guarded" if "bpf" in live_lsms else "cgroup"` and rank `k_rank = {"firewall": 0, "cgroup": 1, "lsm": 2, "guarded": 2}` (keeping `"lsm"` and `"guarded"` equal at rank 2 so same-mode `"lsm"` -> `"guarded"` still requires a lease per `RC-55`).
  3. Reject (`return False`) if **any** of the three axes decreases (`w_rank[new_wall] < w_rank[old_wall] or g_rank[new_gate] < g_rank[old_gate] or k_rank[new_kernel] < k_rank[old_kernel]`), and return `True` ONLY when at least one axis strictly increases (`w_rank[new_wall] > w_rank[old_wall] or g_rank[new_gate] > g_rank[old_gate] or k_rank[new_kernel] > k_rank[old_kernel]`).

---

## 6. Production File Integrity Proof (Read-Only Guarantee)

Exact output of `git diff --name-only`:

```text
(empty — zero modified tracked or production files)
```

Exact output of `git status --short`:

```text
?? research/hearthsetup_v1/redteam/RT_LAW5F_AUDIT_REPORT.md
?? research/hearthsetup_v1/redteam/rt_law5f_audit.py
?? research/hearthsetup_v1/redteam/rt_law5f_report.json
```

Only the three designated Round 7 Law 5f audit artifacts under `research/hearthsetup_v1/redteam/` were created; all production files (`HearthAV/`, `install-hearthav.sh`, `README.md`), corpus/state files, and all prior immutable audit artifacts (`rt_law4_*`, `rt_law5_*`, `rt_law5b_*`, `rt_law5c_*`, `rt_law5d_*`, `rt_law5e_*`) remain 100% untouched.
