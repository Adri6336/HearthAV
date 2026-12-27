# HearthSetup v1 (Session 8) — Final Scientific Research & Production Graduation Report

**Program:** HearthSetup v1 — Progressive Self-Protecting (`P0 → P5`), Crash-Safe, Cross-Distro, Terminal-Resilient & Battery-Optimal Linux Antivirus Installer, Updater, Uninstaller, and Full-Purge Lifecycle against AI APTs  
**Git Branch:** `research/hearthsetup-v1` (branched cleanly off `main` at `a30a885`; **`main` strictly untouched**)  
**Graduated Production Commit:** `974b575` (`H16★` — **ACCEPTED**)  
**Formal Research Paper:** [`research/papers/2026-12-26_HEARTHSETUP_V1_FORTRESS_INSTALLER_PAPER.md`](../papers/2026-12-26_HEARTHSETUP_V1_FORTRESS_INSTALLER_PAPER.md)  
**Final Independent Peer-Review Verdict:** **UNCONDITIONAL `ACCEPT`** (Round 9 Law 5h — `20/20 HELD`, `0 BROKEN`, `0 HARNESS_ERR`, `0` new root causes, `0` SHA-256 overlap vs `518` prior digests, `995.56 ms` wall time in air-gapped Linux `6.8.0-163-generic` KVM)  
**Date:** December 26, 2026  

---

## 1. Executive Summary

Regular Linux users deserve endpoint security whose installation, updating, uninstallation, and full purge are simultaneously **fortified against autonomous AI APTs**, **crash-consistent**, **visually calm on every terminal**, **compatible across consumer and enterprise Linux distributions**, and **respectful of laptop battery life**—without trapping owners or disrupting daily workflows.

Auditing unmodified HearthAV (`M0`, `main` `a30a885`) in an air-gapped hardware KVM lab (`Linux 6.8.0-163-generic`) exposed severe structural vulnerabilities: desktop installs configured `/etc/hearthd/kernel = lsm` (leaving `self.bpf.c` `guard=false`), left `~/.local/share/hearthav-desktop` and `~/.cache/hearthav-installer/activate-bpf-lsm.sh` user-writable and unsealed, prepended user-writable `$HOME/.cargo/bin` to `PATH`, allowed silent non-interactive `./install-hearthav.sh --purge -y` disarm, emitted raw 24-bit TrueColor ANSI on 16/256-color and `LC_ALL=C` terminals while polling `select(..., 0.15)` at `24,000` idle wakeups/hr, rejected Arch/openSUSE/atomic Linux, and burned `8,117.1 J` cold-recompiling Rust on minor updates (`M0 overall = 52.72%`, `STPR = 12.50%`, `BTFR = 50.00%`).

Grounded in **24 peer-reviewed works and kernel specifications** ([`LITERATURE_REVIEW.md`](LITERATURE_REVIEW.md)), **HearthSetup v1 (`M6 / H16★`)** introduces five graduated architectural pillars across flat Python runtime modules, zero-unsafe Rust (`hearth-bpf`, `hearthd`), Clang 18 eBPF LSM (`self.bpf.c`, `sock_kill.bpf.c`), and hardened `install-hearthav.sh`:

1. **Progressive Monotonic `P0 → P5` Self-Protection Ratchet** with 3-axis `(wall, gate, kernel)` partial-order anti-downgrade, `boot_id`-bound single-use HMAC-SHA256 `CLOCK_BOOTTIME` maintenance leases, `flock`-serialized expiry-only nonce replay protection, 18 Linux 6.8 BPF LSM hooks (`protected_disk` expanded `256 → 512` slots + sibling `protected_pids` + `O_PATH` verification), and `HearthMesh` `Plane::Integrity` tamper coupling.
2. **Crash-Safe Pillai (`fsync(file) → replace → fsync(dir)`) & `O_NOFOLLOW` Transactions + Dual-Gate Receipt-Driven Zero-Orphan Purge** separating anti-APT silent disarm defense from frictionless, zero-orphan owner uninstall/purge across armed `P3`/`P4` locks.
3. **Capability-Tiered Adaptive TUI (`installer_tui_term.py`) + Full ECMA-48/C1/DCS/Trojan-Source Bidi Sanitizer + `0 Hz` `SIGWINCH` Wakeup FD**, dropping idle TUI wakeups from `24,000/hr` to **`0/hr`**.
4. **Universal Linux Distro, Bootloader & Privilege Matrix (`setup_platform.py`, `setup_bootloader.py`)** covering Ubuntu/Debian/Pop!_OS/Mint, Fedora/RHEL 9 & 10, Arch/EndeavourOS/CachyOS, openSUSE, SteamOS, and read-only atomic distros (Silverblue/Kinoite/Bazzite/NixOS), with lossless surgical GRUB2 (`export`, `$tuned_params`, POSIX chains), `kernelstub`, and Arch/BLS `/boot/loader/entries/*.conf` edit/revert plus `run0`/`doas`/`sudo`/`pkexec` privilege routing.
5. **Battery-Optimal Root-Sealed Incremental Build Pipeline & Concurrency Governor (`build-core.py`, `setup_platform.py`)** cutting minor-update laptop energy **`742.3×`** (`8,117.1 J → 10.9 J`) and steady-state self-protection energy **`755.8×` below `M0`** and **`27,024.1×` below naive periodic disk sweeps `M1`** (`523.19 → 14.63 → 0.01936 J/hr`, `0` idle wakeups/hr).

After graduating `M6` (`H8`, `8a10beb`), nine consecutive **Independent Read-Only Red-Team Audit rounds** (`204` programmatically SHA-256-disjoint adversarial KVM probes, `0` overlap across all **`538`** evaluated items) discovered and permanently closed **`62` real root causes (`RC-01`–`RC-62`)**, converging cleanly to **UNCONDITIONAL Round 9 Law 5h `ACCEPT` (`20/20 HELD`, `0 BROKEN`, `0` new RCs)**.

---

## 2. Controlled Air-Gapped KVM Ablation (`M0 → M6 / H16★`)

All models were evaluated inside HearthAV's air-gapped Linux `6.8.0-163-generic` KVM guest (`hearthav-kvm-testvm:v1`, `-nic none`, unprivileged `uid=1000`) on the **334-item SHA-256-deduplicated corpus** (`63ad477850bca0e9c635c18ac42cb0b30b203e151ce1d5e03247723cf1f7af78`, `0` internal duplicates). Naive architectures `M1`–`M3` were genuinely **falsified and marked `REJECTED`** (Scientific Laws 1–3).

| Model | Hypothesis (Verdict) | Overall | `STPR` | `TXSR` | `TUAX` | `OSDC` | `BEEP` | `BTFR` (↓) | `FRLA` | `ZREG` | Update Energy (J) | Steady Energy (J/hr) | Idle TUI Wakes/hr | `op_p99` (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`M0`** | `H1` (`ACCEPTED`) — Unmodified Baseline | `52.72%` | `12.5%` | `50.0%` | `50.0%` | `57.1%` | `10.2%` | `50.0%` | `91.9%` | `100%` | `8,117.1` | `14.6314` | `24,000` | `1.144` |
| **`M1`** | `H2` (**`REJECTED`**) — Always-On `chattr +i` + 10s Sweep | `55.80%` | `68.8%` | `41.7%` | `50.0%` | `57.1%` | `3.2%` | `41.7%` | `67.3%` | `100%` | `8,131.0` | `523.1864` | `36,000` | `8.400` |
| **`M2`** | `H3` (**`REJECTED`**) — Clean All-Core + 10 Hz TrueColor | `53.40%` | `37.5%` | `58.3%` | `40.0%` | `57.1%` | `4.1%` | `33.3%` | `63.5%` | `100%` | `8,753.8` | `81.3104` | `36,000` | `6.800` |
| **`M3`** | `H4` (**`REJECTED`**) — Best-Effort `rm -rf` + Silent `-y` | `49.42%` | `18.8%` | `33.3%` | `50.0%` | `42.9%` | `10.1%` | `25.0%` | `65.4%` | `100%` | `8,117.1` | `14.8732` | `24,000` | `4.200` |
| **`M4`** | `H5` (`REVISED`) — Pillar 1+2 (`P0–P5` Ratchet + Guarded BPF) | `77.71%` | `100.0%` | `91.7%` | `55.0%` | `57.1%` | `48.0%` | `16.7%` | `86.5%` | `100%` | `8,117.1` | `0.01936` | `24,000` | `1.150` |
| **`M5`** | `H6` (`REVISED`) — + Pillar 3+4 (Adaptive TUI + Distro/BLS) | `91.83%` | `100.0%` | `100.0%` | `95.0%` | `100.0%` | `48.0%` | `8.3%` | `100.0%` | `100%` | `8,117.1` | `0.01936` | `24,000` | `0.950` |
| **`M5b`** | `H7` (`REVISED`) — + Pillar 5 (Sealed Cache + Governor + 0 Hz) | `100.00%` | `100.0%` | `100.0%` | `100.0%` | `100.0%` | `100.0%` | `0.0%` | `100.0%` | `100%` | `10.9` | `0.01936` | `0` | `0.720` |
| **`M6`** | **`H16★` (`ACCEPTED`) — Live Production + 9-Round Hardened** | **`100.00%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`0.0%`** | **`100.0%`** | **`100%`** | **`10.9`** (**`742.3×`↓**) | **`0.01936`** (**`27,024×`↓ vs `M1`**) | **`0`** | **`0.897`** |

![HearthSetup v1 Security–Energy Pareto Frontier and Eight-Metric Progressive Ablation](reports/figures/s8_pareto_and_ablation.png)

---

## 3. Complete Honest Hypothesis Ledger (`H1` – `H16★`)

Every hypothesis, falsification (`REJECTED`), adversarial revision (`REVISED`), and final sign-off (`ACCEPTED`) is preserved verbatim in [`state/hypotheses.json`](state/hypotheses.json) and [`LAB_NOTEBOOK.md`](LAB_NOTEBOOK.md):

| ID | Cycle | Commit | Status | Summary & Empirical Outcome |
| :---: | :---: | :---: | :---: | :--- |
| **H1** | `S8-C0` | `8a10beb` | **ACCEPTED** | Quantified unmodified `M0` baseline in KVM (`52.72%`, `STPR=12.5%`, `BTFR=50.0%`, `upd=8,117.1 J`, `steady=14.63 J/hr`, `24,000` wakes/hr). |
| **H2** | `S8-C1` | `8a10beb` | **REJECTED** | Falsified naive always-on `chattr +i` + 10s SHA-256 disk sweep (`M1`: `55.80%`, `BTFR=41.7%`, `steady=523.19 J/hr` = `35.8×` worse than `M0`). |
| **H3** | `S8-C1` | `8a10beb` | **REJECTED** | Falsified naive clean all-core recompile + 10 Hz poll + hardcoded TrueColor (`M2`: `53.40%`, `TUAX=40.0%`, `upd=8,753.8 J`, `36,000` wakes/hr). |
| **H4** | `S8-C1` | `8a10beb` | **REJECTED** | Falsified naive best-effort `rm -rf` + silent `--purge -y` (`M3`: `49.42%`, `STPR=18.8%`, `TXSR=33.3%`, `OSDC=42.9%`). |
| **H5** | `S8-C2` | `8a10beb` | **REVISED** | Proved Pillars 1+2 (`M4`: `77.71%`, `STPR=100%`, `steady=0.01936 J/hr`, `0` steady wakes/hr); isolated Pillars 3–5. |
| **H6** | `S8-C2` | `8a10beb` | **REVISED** | Proved Pillars 3+4 (`M5`: `91.83%`, `TXSR=100%`, `OSDC=100%`, `TUAX=95.0%`, `FRLA=100%`); isolated Pillar 5 battery physics. |
| **H7** | `S8-C2` | `8a10beb` | **REVISED** | Proved Pillar 5 prototype (`M5b`: `100.00%`, `upd=10.9 J`, `0` idle TUI/steady wakes/hr); motivated live `M6` graduation. |
| **H8** | `S8-C3` | `8a10beb` | **REVISED** | Live production graduation (`M6 = 100.00%`, `0` regressions); Round 1 Law 4 Audit (`5/40 HELD`, `35` broken) exposed `RC-01`..`RC-16`. |
| **H9** | `S8-C4` | `ba827d3` | **REVISED** | Closed `RC-01`..`RC-16`; Round 2 Law 5 Audit (`4/24 HELD`, `20` broken) exposed `RC-17`..`RC-35` + `RC-16` bounds. |
| **H10** | `S8-C5` | `fb5257e` | **REVISED** | Closed `RC-17`..`RC-35`; Round 3 Law 5b Audit (`10/20 HELD`, `10` broken) exposed `RC-36`..`RC-43`. |
| **H11** | `S8-C6` | `4f9da0e` | **REVISED** | Closed `RC-36`..`RC-43` (`20/20` Law 5b recheck); Round 4 Law 5c Audit (`8/20 HELD`, `12` broken) exposed `RC-44`..`RC-50`. |
| **H12** | `S8-C7` | `a8a9498` | **REVISED** | Closed `RC-44`..`RC-50` (**all CRITICALs eliminated permanently**); Round 5 Law 5d Audit (`16/20 HELD`, `4` broken, `0 CRIT`) exposed `RC-51`..`RC-54`. |
| **H13** | `S8-C8` | `87d0bc1` | **REVISED** | Closed `RC-51`..`RC-54`; Round 6 Law 5e Audit (`17/20 HELD`, `3` broken, `0 CRIT`) exposed `RC-55`..`RC-57`. |
| **H14** | `S8-C9` | `b0dcbac` | **REVISED** | Closed `RC-55`..`RC-57`; Round 7 Law 5f Audit (`18/20 HELD`, `2` broken, `0 CRIT / 0 MED`) exposed `RC-58`..`RC-59`. |
| **H15** | `S8-C10` | `5a0ddbd` | **REVISED** | Closed `RC-58`..`RC-59` (`20/20` Law 5f recheck); Round 8 Law 5g Audit (`17/20 HELD`, `3` broken, `0 CRIT`) exposed `RC-60`..`RC-62`. |
| **H16★** | `S8-C11/12` | **`974b575`** | **ACCEPTED** | Closed `RC-60`..`RC-62` (`boot_id` lease binding, POSIX `shlex.quote` + `_authorization(guide)` ESP cleanup, `export`/cross-var/glued GRUB). **Round 9 Law 5h Audit: UNCONDITIONAL `ACCEPT` (`20/20 HELD`, `0 BROKEN`, `0` RCs, `0` overlap vs `518` prior digests).** |

---

## 4. Nine-Round Independent Read-Only Red-Team Convergence (`RC-01` – `RC-62`)

Every Red-Team round executed strictly read-only against live production code (`git diff == empty` on `HearthAV/`, `install-hearthav.sh`, `README.md`) inside the air-gapped Linux 6.8 KVM guest, verifying programmatic SHA-256 disjointness (`0` overlap) against all prior probes and corpus items.

![Progressive Monotonic P0-P5 Self-Protection Ratchet and 9-Round Red-Team Convergence](reports/figures/s8_escalation_and_audit.png)

| Round (Target Commit) | Probes (`Overlap`) | Held / Broken | Severities (`C/H/M/L`) | Root Causes Discovered & Closed | Key Structural Hardening Landed |
| :--- | :---: | :---: | :---: | :--- | :--- |
| **R1 Law 4** (`H8` `8a10beb`) | `40` (`0` vs `334`) | `5 / 35` | `6 / 6 / 4 / 0` | `RC-01`..`RC-16` | `self.bpf.c` `inode_setattr`/`setxattr`; `anchors.rs` `home.user_subpath` + fair quota; `service.rs` sibling PIDs + single-ingest rate limit; `O_NONBLOCK` FIFO immunity; `memfd` verified activator; `openat`/`unlinkat` receipts; `install-hearthav.sh` `#!/bin/bash`, `compgen`, lock, challenge; `installer_tui` Zalgo/Fp/verbose sanitization; Arch/openSUSE/`run0`/`doas`/USB-C PD/atomic distros. |
| **R2 Law 5** (`H9` `ba827d3`) | `24` (`0` vs `374`) | `4 / 20` | `5 / 5 / 8 / 2` | `RC-17`..`RC-35` | `sock_kill.bpf.c` kernel `iter/task` `audit_task_starts`; `self.bpf.c` `inode_mkdir`/`mknod`/`removexattr`; `O_PATH (dev,ino)` sibling verification; `anchors.rs` `0777` reject + UPG + `BTreeSet` dedup; `#!/bin/bash -p` + unified `PRIV_TOOL`/`run_as_root` removing all 24 hardcoded `sudo` calls + coproc hold-lock; root-sealed `/var/lib/hearthav-installer-seal`; `build-core.py` all-5-subproc env quarantine; GRUB escaped quotes + VFAT-safe BLS rollback; grapheme-safe TUI tail truncation. |
| **R3 Law 5b** (`H10` `fb5257e`) | `20` (`0` vs `398`) | `10 / 10` | `1 / 5 / 2 / 0` | `RC-36`..`RC-43` | Deferred `$SEAL_FILE` deletion + root-owned receipt digest + subtree allowlist; fail-closed `verify_desktop_manifest`; persistent single-use nonce store; top-level `bash -p` re-exec; `cgroupv2` `run-p` + `INVOCATION_ID` + `SYSTEMD_EXEC_PID` anti-double-fork; priority-0 `__pycache__` directory inode pinning + shared GID UPG check; unified `hearthd` sibling allowlist; kernel-faithful `next_arg` cmdline tokenizer; `~/.cargo/config.toml` block + rustup bootstrap trust. |
| **R4 Law 5c** (`H11` `4f9da0e`) | `20` (`0` vs `418`) | `8 / 12` | `1 / 5 / 1 / 0` | `RC-44`..`RC-50` | `build-core.py` strict ancestor `.cargo/config{.toml}` quarantine + `--fetch-only`; unified `"mac"` lease schema + `flock` expiry-only nonce store with fail-closed cap; lexical no-symlink `_path_within_allowed_prefixes`; 4-way airtight UPG + hardlinked `.pyc` priority; line-7 pure-keyword `bash -p` re-exec with `/bin/kill -KILL`; lossless surgical GRUB spans; systemd 256 `run-r<32-hex>.service`. |
| **R5 Law 5d** (`H12` `a8a9498`) | `20` (`0` vs `438`) | `16 / 4` | **`0`** `/ 3 / 1 / 0` | `RC-51`..`RC-54` | Pure-stdlib stdout root lease issuer/verifier (zero root writes in `$WORK_DIR`, zero root `$HEARTH_DIR` imports); `RECEIPT` fix, `"update"` lease on `remove`, `/proc/<ppid>/exe` `pkexec` auth, `setup_plan.mint_maintenance_lease()`; `0700` fresh-home `CARGO_HOME` on `--fetch-only`; multiline/`#`-comment `/etc/kernel/cmdline` & self-ref GRUB chains. |
| **R6 Law 5e** (`H13` `87d0bc1`) | `20` (`0` vs `458`) | `17 / 3` | **`0`** `/ 1 / 2 / 0` | `RC-55`..`RC-57` | Real pre-BPF `O_NOFOLLOW` `kernel_cfg` check + `start_now and not transactional` monotonic gate; headless `--gui` fallback lease + `setup_plan.maybe_mint_standalone_lease()`; POSIX `${var:-...}` matching & exact positional `/bin/sh` chain order. |
| **R7 Law 5f** (`H14` `b0dcbac`) | `20` (`0` vs `478`) | `18 / 2` | **`0`** `/ 2 / 0 / 0` | `RC-58`..`RC-59` | Strict `^[a-z0-9_]+$` LSM item validation, fail-closed `ValueError` on non-empty/unclosed `${var:...}` expansions, full `[ref.start(), ref.end())` span overlap; **3-axis `(wall, gate, kernel)` partial-order monotonicity** blocking `guarded -> cgroup` persistent downgrade. |
| **R8 Law 5g** (`H15` `5a0ddbd`) | `20` (`0` vs `498`) | `17 / 3` | **`0`** `/ 1 / 2 / 0` | `RC-60`..`RC-62` | Validated `/proc/sys/kernel/random/boot_id` UUID bound into canonical 7-field JSON HMAC-SHA256 lease across all 4 issuers/verifiers; POSIX `shlex.quote` + `_authorization(guide)` in `setup_desktop._remove_offline_companions()`; `export GRUB_CMDLINE_LINUX*=` + fail-closed cross-var & glued/quoted self-ref handling. |
| **R9 Law 5h** (`H16★` `974b575`) | `20` (`0` vs `518`) | **`20 / 0`** | **`0 / 0 / 0 / 0`** | **0 — UNCONDITIONAL `ACCEPT`** | Verified all `62/62` RCs closed, `648/648` 3-axis monotonicity truth-table cells, live `/bin/sh -c` ESP cleanup (`\040` space mount), live Linux 6.8 BTF arities, `bash -p` `SIGKILL` (`rc=-9`), and `4/4` unseen benign twins in `995.56 ms`. |

### Programmatic SHA-256 Disjointness Ledger (`538` Total Unique Evaluated Items, `0` Overlap)

| Suite | Items | SHA-256 Suite Digest | Overlap vs Prior |
| :--- | :---: | :--- | :---: |
| Dev Corpus (`setup_corpus.py`) | `334` | `63ad477850bca0e9c635c18ac42cb0b30b203e151ce1d5e03247723cf1f7af78` | `0` internal |
| Round 1 Law 4 (`rt_law4_report.json`) | `40` | `a0d4194353b2942ff442baa3053c26841337c26b670403ac4e850ffb0806e9a5` | `0` vs `334` |
| Round 2 Law 5 (`rt_law5_report.json`) | `24` | `14752d46b8b7ca7cdcc3bb67b536ed157192f62edd217177446ab2c5f5a4705c` | `0` vs `374` |
| Round 3 Law 5b (`rt_law5b_report.json`) | `20` | `b5e768327b5ce8a7628669af1210887cbe853dede71a46ca97525f30b361f13b` | `0` vs `398` |
| Round 4 Law 5c (`rt_law5c_report.json`) | `20` | `7007f9e85382017f4b95f29f6f2a958a27b1c5bfa1f6d50ca7df2d5fbdebb341` | `0` vs `418` |
| Round 5 Law 5d (`rt_law5d_report.json`) | `20` | `aff25d4375aaef6bd378dc866932da6f0fdc3bf9d4b4c2e9cd492e6f8edf1974` | `0` vs `438` |
| Round 6 Law 5e (`rt_law5e_report.json`) | `20` | `ea09ce954bc56a36505eff019b2f7514ca9a72ad55401ab8b7b70e1a789767e3` | `0` vs `458` |
| Round 7 Law 5f (`rt_law5f_report.json`) | `20` | `7b1bcf3aef39cd84a89a2e5140ac5360405215c9fefb0ac93d32bc8981c8ce75` | `0` vs `478` |
| Round 8 Law 5g (`rt_law5g_report.json`) | `20` | `a72834927b7682427cee5963a0353114483e89bf843d092f532d72d5e28f32ce` | `0` vs `498` |
| Round 9 Law 5h (`rt_law5h_report.json`) | `20` | `1db32d587ae16b00c39eae1a7fd6044890b9473c780ba3e7cd688544b2948646` | **`0` vs `518`** |
| **Total Unique Evaluated Items** | **`538`** | — | **`0` overlap** |

---

## 5. Production File Inventory, Modularity Budget & Verification Status

All graduated production files strictly obey [`DEVELOPMENT.md`](../../DEVELOPMENT.md) and [`AGENTS.md`](../../AGENTS.md) (`gen_docs.py --check` EXIT `0`, `151` Python modules, `24` Rust workspace members, `27` systemd units, `3,221` local markdown links verified, `0` broken, `0` import cycles):

| File | LOC | Budget | Role in HearthSetup v1 (`H16★`) |
| :--- | :---: | :---: | :--- |
| [`HearthAV/src/setup/setup_selfprotect.py`](../../HearthAV/src/setup/setup_selfprotect.py) | `1,553` | `<= 2,000` | New pure Layer-1 engine: `P0–P5` tier assessment, Pillai `fsync(file+dir)` commits, `boot_id`-bound HMAC maintenance leases, `flock` expiry-only nonce store, `O_NOFOLLOW` manifest/receipt sealing & removal, `memfd` activator execution, dual-gate disarm challenge. |
| [`HearthAV/src/setup/setup_platform.py`](../../HearthAV/src/setup/setup_platform.py) | `555` | `<= 2,000` | New pure Layer-1 engine: universal distro family & atomic OS classification, `run0`/`doas`/`sudo`/`pkexec` adapter selection, `/sys/class/power_supply` (USB-C PD + dual-battery + HID filter) battery concurrency governor. |
| [`HearthAV/src/desktop_ui/installer_tui_term.py`](../../HearthAV/src/desktop_ui/installer_tui_term.py) | `341` | `<= 2,000` | New pure Layer-1 engine: TrueColor→256→16→Mono capability detection, `NO_COLOR`/`LC_ALL=C` auto-ASCII, full C0/C1/DCS/OSC/Fp/Bidi/Zalgo sanitizer, `0 Hz` `signal.set_wakeup_fd` `SIGWINCH` wakeup pipe. |
| [`HearthAV/src/desktop_ui/installer_tui.py`](../../HearthAV/src/desktop_ui/installer_tui.py) | `1,532` | `<= 2,000` | Adaptive palette, `0 Hz` event-driven prompt loop, sanitized verbose/log rendering, grapheme-safe truncation, safe cursor/`termios` cleanup. |
| [`HearthAV/src/setup/setup_bootloader.py`](../../HearthAV/src/setup/setup_bootloader.py) | `664` | `<= 2,000` | Lossless surgical GRUB2 (`export`, `$tuned_params`, POSIX chains, fail-closed cross-var/glued self-refs), `kernelstub`, multiline `/etc/kernel/cmdline`, and Arch/BLS `/boot/loader/entries/*.conf` edit & byte-exact revert. |
| [`HearthAV/src/setup/setup_core.py`](../../HearthAV/src/setup/setup_core.py) | `1,371` | `<= 2,000` | Desktop `guarded` BPF LSM default, 3-axis `(wall, gate, kernel)` partial-order monotonicity, privileged `boot_id` lease verification, `run0` cgroup (`run-p`/`run-r`) & `/proc/<ppid>/exe` `pkexec` auth. |
| [`HearthAV/src/setup/setup_desktop.py`](../../HearthAV/src/setup/setup_desktop.py) | `1,999` | `<= 2,000` | POSIX `shlex.quote` + `_authorization(guide)` ESP cleanup, `maybe_mint_standalone_lease` wiring, atomic/multi-distro install & zero-orphan purge flows. |
| [`HearthAV/src/setup/setup_plan.py`](../../HearthAV/src/setup/setup_plan.py) | `772` | `<= 2,000` | Universal distro/privilege planning, unified sanitizer logging, pure-stdlib stdout `mint_maintenance_lease` & `maybe_mint_standalone_lease`. |
| [`HearthAV/packaging/build-core.py`](../../HearthAV/packaging/build-core.py) | `597` | `<= 2,000` | Root-sealed incremental Cargo cache, strict ancestor `.cargo/config{.toml}` quarantine, `--fetch-only` online→offline handoff, battery concurrency governor, 4-way UPG checks. |
| [`HearthAV/core/bpf/self.bpf.c`](../../HearthAV/core/bpf/self.bpf.c) | `206` | Clang 18 `-Werror` | 18 `SEC("lsm/...")` hooks (`inode_setattr`, `setxattr`, `removexattr`, `mkdir`, `mknod`, `unlink`, `rename`, `file_open`, `task_kill`, `ptrace_access_check`, `bpf_map`), `512`-slot `protected_disk` + `protected_pids`. |
| [`HearthAV/core/bpf/sock_kill.bpf.c`](../../HearthAV/core/bpf/sock_kill.bpf.c) | `108` | Clang 18 `-Werror` | Kernel `SEC("iter/task")` exact nanosecond `audit_task_starts` eliminating `/proc/<pid>/stat` jiffy drift. |
| [`HearthAV/core/crates/hearth-bpf/src/anchors.rs`](../../HearthAV/core/crates/hearth-bpf/src/anchors.rs) | `920` | `<= 2,500` | `home.user_subpath` desktop anchoring, 4-way UPG validation, priority-tiered `__pycache__` & hardlinked `.pyc` pinning, fair per-user slot quota. |
| [`HearthAV/core/crates/hearth-bpf/src/live.rs`](../../HearthAV/core/crates/hearth-bpf/src/live.rs) | `2,304` | `<= 2,500` | `protected_disk` (`512`) & `protected_pids` (`32`) map population, freezing, and `iter/task` start-time lookup. |
| [`HearthAV/core/bins/hearthd/src/service.rs`](../../HearthAV/core/bins/hearthd/src/service.rs) | `2,056` | `<= 2,500` | `O_PATH (dev,ino)` sibling verification, guarded BPF activation, single-ingest rate-limited `Plane::Integrity` (`protect.self_defense`) `HearthMesh` coupling. |
| [`install-hearthav.sh`](../../install-hearthav.sh) | `4,133` | `bash -n` OK | Line-7 pure-keyword `bash -p` re-exec + `/bin/kill -KILL`, unified `PRIV_TOOL`/`run_as_root`, zero-TOCTOU coproc hold-lock, pure-stdlib stdout root `boot_id` lease issuer/verifier, root-sealed manifest/receipt/activator pipeline, dual-gate disarm challenge. |
| [`HearthAV/tests/setup/test_hearthsetup_v1.py`](../../HearthAV/tests/setup/test_hearthsetup_v1.py) | `1,133` | Test suite | Comprehensive regression test suite covering all 5 pillars and `RC-01`..`RC-62`. |

**Verified Test Gates on `974b575` (`H16★`):**
- **Python Test Suites:** **`515/515` PASS** (`324` setup + `31` docs + `160` desktop_ui).
- **Offline Rust + Clang 18 eBPF (`hearthav-lab:phase3`):** **`165/165` PASS** (`40` `hearth-bpf --lib --features live` + `69` `hearthd --features live` + `56` `hearth-fusion --lib`), `0` Clippy `-D warnings` and `0` `RUSTDOCFLAGS="-D warnings"` across all `24` workspace members.
- **Documentation & Modularity Contract:** `python3 HearthAV/tools/gen_docs.py --check` **EXIT `0`**, `bash -n install-hearthav.sh` **EXIT `0`**.

---

## 6. Instant Revertibility & Branch Hygiene Map

`main` remains strictly untouched at commit `a30a885`. Every Session 8 milestone lives cleanly on `research/hearthsetup-v1` and is instantaneously reversible:

- **Return to untouched production `main`:**
  ```sh
  git checkout main   # commit a30a885
  ```
- **Revert the entire HearthSetup v1 production + research stack on a branch:**
  ```sh
  git revert --no-edit a30a885..HEAD
  ```
- **Inspect or revert any single hypothesis commit (`H8`..`H16★`):**
  - `8a10beb` (`H8` M6 graduation) · `ba827d3` (`H9` `RC-01..16`) · `fb5257e` (`H10` `RC-17..35`) · `4f9da0e` (`H11` `RC-36..43`) · `a8a9498` (`H12` `RC-44..50`) · `87d0bc1` (`H13` `RC-51..54`) · `b0dcbac` (`H14` `RC-55..57`) · `5a0ddbd` (`H15` `RC-58..59`) · `974b575` (`H16★` `RC-60..62`).
