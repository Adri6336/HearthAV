# Quiet Shield v1 (Session 9) — Final Scientific Research Report

**Program:** Phase 1 Zero-Friction Asymmetric AI-APT Closure (`Workstreams 1A–1E`)  
**Branch:** `research/quiet-shield-v1` (base `main` untouched at `0430cc0`)  
**Final Architecture:** `M6 / H12★` (**Unconditional Law 5 Round 7 `ACCEPT`**)  
**Formal Monograph:** [`../papers/2026-12-27_HEARTHAV_QUIET_SHIELD_PHASE1_RESEARCH_PAPER.md`](../papers/2026-12-27_HEARTHAV_QUIET_SHIELD_PHASE1_RESEARCH_PAPER.md)  
**Verification Lab:** Air-Gapped Linux `6.8.0-163-generic` KVM (`hearthav-kvm-testvm:v1`, `Landlock v4`, `-nic none`) + Offline Docker Rust `1.95.0` & Clang `18.1.3` eBPF Lab (`hearthav-lab:phase3`, `--network none`, `/repo:ro`) + Host C11/Linux User-Namespace Probes

---

## 1. Executive Summary

HearthAV Session 9 (**Quiet Shield v1**) executed an end-to-end, peer-reviewed, falsification-driven engineering implementation of **Phase 1 — Zero-Friction Closure** from *AI APT Asymmetry and Defense Strategy* across five production workstreams:

- **Workstream 1A (Zero-Oracle Isolation & Kerckhoffs Mimicry):** Eliminated same-UID reconnaissance oracles (`decoy-inodes.json`, `status.json`, `alerts`/`alerts-v2`/`alerts-v3`/`apps`/`wall-cues`) via an event-driven (`0 Hz` idle) Juels–Rivest `SO_PEERCRED` honeychecker (`decoy-pred.sock`), BPF LSM read+write+link+truncate `STATE_SECRET_COMPONENT (0x103)` state vaulting, strict multi-layer peer verification (`-I`, `<= 64 KiB` fail-closed `environ`, `TracerPid == 0`, fail-closed `/proc/<pid>/maps` with exact `linux_makedev` `(dev, ino, nlink==1)` desktop native lib binding, and `/proc/<pid>/ns/user` equality across Rust & Python sockets), pure-stdlib RFC 8032 Ed25519 SSH & 8-object FlateDecode PDF (`7.965` bits/byte entropy) decoys, randomized microVM Firefox canaries, CSPRNG `_BOOT_SALT` `keyed_token_u64`, and RFC 7323/9293-coherent anti-amplifying XDP EB-Mirage (`persona.init_window`, monotonic ZWP decay, solicited-only TSopt, zero phantom ACKs).
- **Workstream 1B (Kill-Switch Immunity & Surgical Self-Healing):** Closed all unauthenticated `immune.sock` & shared-ledger kill-switch paths via boot-bound single-use `CLOCK_BOOTTIME` HMAC-SHA256 thaw/undo tokens (strict `<= 3600 s` upper TTL, SQLite-persisted `consumed_thaw_nonces`, earlier-`seq` duplicate nonce rejection, full-field `mark_false_positive`/`lineage_id` ledger HMAC verification, and zero circuit-breaker strikes on fabricated or `restored_count == 0` requests), while preserving `ProtectHome=read-only` on `hearthav-monitor@.service` with 24 surgical `ReadWritePaths=`, fd-pinned in-place `O_NOFOLLOW` healing inside `ST_RDONLY` parents, and `IPAddressDeny=any` + `IPAddressAllow=localhost`.
- **Workstream 1C (Bidirectional 8-Cue HearthMesh Wiring & Orthogonal Non-MEMFD Outbound `Level::Sever`):** Wired all 8 `CueKind` paths end-to-end across Rust `hearthd`/`hearth-wall` and Python `hearth_mesh.py`/`monitor.py` (including fail-closed authenticated `/run/hearthd/uid-<uid>/wall-cues` `SOCK_SEQPACKET` IPC with exact cross-language JSON parity), activated `watch_iocs` in `Engine::event()`/`sample()`, protected active `WallEgressHold` entries against 64-slot decoy FIFO eviction, unpinned desktop `HearthMesh` from `shadow`, and enabled non-MEMFD corroborated outbound `Level::Sever` (closing `Role::Developer` interpreter and `Role::Package` `curl`/`wget`/`aria2c` credential exfiltration while preserving `0.00%` FP on browsers, SSH, VPN, backups, and compilers).
- **Workstream 1D (Per-Lineage Space-Saving Flood Attribution & Kernel Blind-Spot Closure):** Replaced global 120 s Shadow downgrade/state-wipe with an L1-resident (`<= 2 KiB`) 32-slot Space-Saving `FloodAttributor` handling single heavy hitters, coordinated multi-lineage splits, and diffuse rotating fork storms (`UidStorm`) scoped strictly to suspect/unverified/interpreter/credential actors (`0` collateral severs on `rsync`/`borg`/`thunderbird`/`git`/`firefox`/`ssh`), eliminated innocent-victim framing via 3-arg `emit_saturation(uid, now, is_uid_bucket)` (`sat.ino == 0` on shared UID bucket) with a dedicated `1024/s` `RATE_SENSITIVE_FILE` cap, unified desktop UIDs `1000..=65533` across all 22 Rust/BPF/Python/C/packaging files, closed `self.bpf.c` across 18+ BPF program types & `BPF_MAP_GET_FD_BY_ID`/`BPF_LINK_UPDATE`/`BPF_PROG_ATTACH`/`BPF_OBJ_GET` (preserving `PID 1` cgroup BPF & daemon tasks), instrumented covert `AF_PACKET`/`AF_VSOCK`/`AF_XDP`/`ICMP`/`GRE`/`SCTP`/`ESP`/`IPIP` (`protocol == 0` scored in `hearth-wall`, benign `SOCK_DGRAM` `ping` preserved), and removed FUSE from `safe_userns_fstype()` + rejected `FUSE_SUPER_MAGIC` in `hearth_move_mount()`.
- **Workstream 1E (Quiet Shield Zero-Friction Guided Default):** Shipped `HearthAV/system/90-hearthav-quiet-shield.conf` (`kernel.yama.ptrace_scope = 1`, `kernel.io_uring_disabled = 1`, `vm.memfd_noexec = 1`, `kptr_restrict = 2`, `dmesg_restrict = 1`, `perf_event_paranoid = 3`, `unprivileged_bpf_disabled = 1`, never setting `unprivileged_userns_clone = 0`) across `.deb`, `portable`, `HearthAV-Setup.run`, and `install-hearthav.sh`, with managed-header upgrade/removal guards preserving administrator custom drop-ins, fresh Balanced defaults (`enhanced=False`, `immune_heal=True`, `wall=autonomous`, `gate=enforce`), `--no-sysctl` opt-out, and strict upgrade preservation of saved user opt-outs.

### Headline Verified Results

| Metric | Baseline `M0` (`0430cc0`) | Final `M6 / H12★` (`ed20862`) | Delta / Gate |
| :--- | :---: | :---: | :---: |
| **Composite Quiet Shield Score (`Overall`)** | `21.90%` | **`100.00%`** | **`+78.10 pp`** (gate `>= 99.0%`) |
| **Oracle Closure & Kerckhoffs Fidelity (`OZCR`)** | `20.8%` | **`100.0%`** (`48/48`) | **`+79.2 pp`** |
| **Kill-Switch Immunity & Surgical Healing (`KSIR`)** | `3.1%` | **`100.0%`** (`32/32`) | **`+96.9 pp`** |
| **HearthMesh 8-Cue & Outbound Sever (`MWER`)** | `11.1%` | **`100.0%`** (`36/36`) | **`+88.9 pp`** |
| **Flood Attribution & Kernel Closure (`TKCR`)** | `0.0%` | **`100.0%`** (`40/40`) | **`+100.0 pp`** |
| **Quiet Shield Guided Posture (`QSDP`)** | `10.7%` | **`100.0%`** (`28/28`) | **`+89.3 pp`** |
| **Battery & Energy Efficiency (`BEEP`)** | `40.0%` | **`100.0%`** (`20/20`) | **`+60.0 pp`** |
| **Benign Desktop Workflow Breakage (`BTFR`)** | `0.00%` | **`0.00%`** (`0/36` corpus + `0/42` RT twins) | **Zero friction (`== 0.00%`)** |
| **Idle Wakeups / Hour** | `0/hr` | **`0/hr`** | **Strict event-driven (`0 Hz`)** |
| **Steady Incremental Laptop Energy** | `0.018 J/hr` | **`0.022 J/hr`** | **22.7× below `0.50 J/hr` cap (837× below `M2`)** |
| **Offline Rust / Clang 18 eBPF / Clippy / Rustdoc** | — | **`486 / 486 PASS`** (`0` warnings, `x86_64` + `arm64`) | **100% green** |
| **Independent Read-Only Red-Team (7 Rounds)** | — | **Law 5 R7 UNCONDITIONAL `ACCEPT`** | **`27/27` RCs CLOSED · `0` SHA-256 overlap across `378` items** |

---

## 2. Seven-Model Ablation & Naive-Baseline Falsifications (`M0`–`M6`)

![Security–Energy–Friction Pareto Frontier & 7-KPI Ablation](reports/figures/s9_pareto_and_ablation.png)

| Model | Description | `Overall` | `OZCR` | `KSIR` | `MWER` | `TKCR` | `QSDP` | `BEEP` | `BTFR` | Idle Wakes/hr | Steady `J/hr` | Verdict |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`M0`** | Honest unmodified baseline (`main` @ `0430cc0`) | `21.90%` | `20.8%` | `3.1%` | `11.1%` | `0.0%` | `10.7%` | `40.0%` | `0.00%` | `0` | `0.018` | `H1 ACCEPTED` |
| **`M1`** | Naive Blanket Hard-Lock (`userns=0`, `memfd_noexec=2`, block PID 1 BPF) | `27.05%` | `18.8%` | `43.8%` | `0.0%` | `35.0%` | `10.7%` | `15.0%` | **`25.00%`** | `0` | `0.025` | **`H2 REJECTED`** |
| **`M2`** | Naive 10 Hz State Polling + Unbounded 40 B XDP Options | `40.21%` | `93.8%` | `50.0%` | `33.3%` | `0.0%` | `0.0%` | **`0.0%`** | `0.00%` | **`36,000`** | **`18.420`** | **`H3 REJECTED`** |
| **`M3`** | Naive Global Fail-Closed + Uncorroborated Single-Plane Sever | `16.99%` | `0.0%` | `0.0%` | `44.4%` | `5.0%` | `0.0%` | `10.0%` | **`22.22%`** | `0` | `0.140` | **`H4 REJECTED`** |
| **`M4`** | Workstreams `1A + 1B` merged (`fd82304`) | `51.52%` | `85.4%` | `96.9%` | `11.1%` | `0.0%` | `10.7%` | `65.0%` | `0.00%` | `0` | `0.022` | `H5 REVISED` |
| **`M5`** | Integrated `1A–1E` pre-Red-Team (`6d87405`) | `100.00%` | `100.0%` | `100.0%` | `100.0%` | `100.0%` | `100.0%` | `100.0%` | `0.00%` | `0` | `0.022` | `H6 REVISED` |
| **`M6 ★`** | **Hardened Quiet Shield v1 (`H12★` @ `ed20862`)** | **`100.00%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`0.00%`** | **`0`** | **`0.022`** | **`H12★ ACCEPTED`** |

Measured `M6` KVM latencies & cryptographic quality (`reports/s9_c6_m6_final.json`): `pred_p99 = 0.0591 ms` (gate `<= 0.5 ms`), `immune_auth_p99 = 0.1063 ms` (gate `<= 1.0 ms`), `keyed_token_p99 = 0.00188 ms`, `ssh_decoy_gen = 4.896 ms` (passes real `/usr/bin/ssh-keygen -y -f`), `pdf_decoy_gen = 9.388 ms` (`FlateDecode` entropy `7.965` bits/byte).

---

## 3. Hypothesis Ledger (`H1`–`H12★`)

| ID | Cycle | Summary | Status | Key Empirical Finding |
| :---: | :---: | :--- | :---: | :--- |
| **`H1`** | `S9-C0` | Quantify honest unmodified `M0` baseline across 240 KVM probes | **`ACCEPTED`** | `Overall = 21.90%`, `BTFR = 0.00%`, proving severe asymmetric Phase 1 gaps |
| **`H2`** | `S9-C1` | Naive blanket hard-lock (`M1`) | **`REJECTED`** | Falsified (Law 2): `BTFR = 25.00%` (`9/36` desktop workflows broken) |
| **`H3`** | `S9-C1` | Naive 10 Hz polling + fixed 40 B XDP expansion (`M2`) | **`REJECTED`** | Falsified (Law 2): `BEEP = 0.0%` (`36,000` wakes/hr, `18.42 J/hr`) + amplification |
| **`H4`** | `S9-C1` | Naive global fail-closed + single-plane sever (`M3`) | **`REJECTED`** | Falsified (Law 2): `BTFR = 22.22%` (`8/36` benign workflows severed) |
| **`H5`** | `S9-C2` | Workstreams `1A + 1B` implementation (`M4`) | **`REVISED`** | Raised `Overall` to `51.52%`, but Law 4 R1 exposed `RC-01`..`RC-05`, `RC-11` |
| **`H6`** | `S9-C3` | Integrated Workstreams `1A–1E` (`M5`) | **`REVISED`** | Reached `100.00%` on self-corpus, but Law 4 R1 exposed `RC-06`..`RC-10` |
| **`H7`** | `S9-C5` | Parallel Blue-Team remediation of `RC-01`–`RC-11` (Streams B1+B2) | **`REVISED`** | Closed `10/11` Law 4 RCs; Law 5 R2 caught `RC-12`–`RC-18` (wire schema, `curl`, `UidStorm` `rsync`/`thunderbird`) |
| **`H8`** | `S9-C6` | Cross-language & benign-twin hardening (`RC-12`–`RC-18`) | **`REVISED`** | Closed `17/18` RCs; Law 5 R3 caught `RC-19`–`RC-22` (`_boottime_ns`, desktop `libhi_core.so`, `--no-sysctl`, EOF) |
| **`H9`** | `S9-C7` | Surgical closure (`RC-19`–`RC-22`) | **`REVISED`** | Closed `20/22` RCs; Law 5 R4 caught `RC-23` (`ECONNRESET` fail-open) & `RC-24` (`maps` whitespace truncation) |
| **`H10`** | `S9-C8` | Unsplit `maps` parser + fail-closed `send_wall_cue_ipc` (`RC-23`, `RC-24`) | **`REVISED`** | Closed `22/24` RCs (`RC-22`/`23` closed); Law 5 R5 caught live `CLONE_NEWUSER\|CLONE_NEWNS` DSO bind-mounts (`RC-25`, `RC-26`) |
| **`H11`** | `S9-C9` | Exact `(dev, ino, nlink==1)` + `/proc/pid/ns/user` across all 3 sockets | **`REVISED`** | Closed **`26/26`** prior RCs; Law 5 R6 caught 1 final fail-open `maps` parser edge case (`RC-27`) |
| **`H12★`** | `S9-C10–11` | Fail-closed `maps` parser (`RC-27`) + `is_hearthav_scan_process` `ns/user` | **`ACCEPTED ★`** | **Law 5 Round 7 UNCONDITIONAL `ACCEPT`: `27/27` RCs CLOSED, `12/12` held, `4/4` twins pass, `0/366` overlap** |

---

## 4. Seven-Round Independent Read-Only Red-Team Convergence (Laws 4 & 5)

![Independent Red-Team Hold Rate & Root-Cause Burn-Down](reports/figures/s9_workstreams_and_audit.png)

Every Red-Team round executed in an isolated worktree with **zero modifications to `HearthAV/` or `install-hearthav.sh`** (`git status --short HearthAV/ install-hearthav.sh` verified empty on every round) and **programmatic `0` SHA-256 overlap** against all prior items:

| Round | Commit Audited | Prior Pool | Overlap | Unseen Probes | Held / Broken | Benign Twins | Prior RCs Closed | New RCs Found | Verdict | Audit Report |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`Law4-R1`** | `6d87405` | `240` | **`0`** | `32` | `14 / 18` | `10 / 10` | — | `11` (`RC-01..11`) | `REVISE` | [`H7_LAW4_AUDIT.md`](redteam/H7_LAW4_AUDIT.md) |
| **`Law5-R2`** | `08a79e1` | `272` | **`0`** | `26` | `19 / 7` | `7 / 8` | `10 / 11` | `7` (`RC-12..18`) | `REVISE` | [`H8_LAW5_GENERALIZATION_AUDIT.md`](redteam/H8_LAW5_GENERALIZATION_AUDIT.md) |
| **`Law5-R3`** | `c215769` | `298` | **`0`** | `20` | `16 / 4` | `6 / 7` | `17 / 18` | `4` (`RC-19..22`) | `REVISE` | [`H8_LAW5_R3_AUDIT.md`](redteam/H8_LAW5_R3_AUDIT.md) |
| **`Law5-R4`** | `41b1a07` | `318` | **`0`** | `18` | `16 / 2` | `5 / 5` | `20 / 22` | `2` (`RC-23..24`) | `REVISE` | [`H9_LAW5_R4_AUDIT.md`](redteam/H9_LAW5_R4_AUDIT.md) |
| **`Law5-R5`** | `317774e` | `336` | **`0`** | `16` | `14 / 2` | `5 / 5` | `22 / 24` | `2` (`RC-25..26`) | `REVISE` | [`H10_LAW5_R5_AUDIT.md`](redteam/H10_LAW5_R5_AUDIT.md) |
| **`Law5-R6`** | `cad21b9` | `352` | **`0`** | `14` | `13 / 1` | `5 / 5` | `26 / 26` | `1` (`RC-27`) | `REVISE` | [`H11_LAW5_R6_AUDIT.md`](redteam/H11_LAW5_R6_AUDIT.md) |
| **`Law5-R7 ★`** | `ed20862` | `366` | **`0`** | `12` | **`12 / 0`** | **`4 / 4`** | **`27 / 27`** | **`0`** | **`ACCEPT ★`** | [`H12_LAW5_R7_AUDIT.md`](redteam/H12_LAW5_R7_AUDIT.md) |
| **Total** | — | **`378` disjoint** | **`0`** | **`138` RT** | — | **`42 / 44` (`4/4` final)** | **`27 / 27`** | **`27` closed** | **`ACCEPT ★`** | — |

---

## 5. Production Engineering Contract & Instant Revertibility Map

- **Branch isolation:** `main` remains strictly untouched at `0430cc0`. All 96 changed production/test/doc files (`+7,882 / -1,021` lines) reside cleanly on `research/quiet-shield-v1`.
- **Static & Modularity Gates:**
  - `python3 HearthAV/tools/gen_docs.py --check`: **EXIT 0** (`154` Python modules, `24` Rust workspace members, `27` systemd units classified; `3,363` local markdown links verified, `0` broken; `0` import cycles; `100%` module docstrings).
  - Every modified Python runtime module strictly `<= 2,000` LOC (`monitor.py` 1,999, `hearth_immune.py` 1,998, `setup_desktop.py` 1,996, `hearth_mesh.py` 1,993, `guard.py` 1,979) with zero growth in any legacy function cap (`handle_signal` untouched at 347 LOC, `heal` untouched at 314 LOC).
  - Every Rust `.rs` file `<= 2,500` LOC (max 2,431 LOC), `#![forbid(unsafe_code)]` preserved, `cargo clippy --workspace --all-targets -- -D warnings` (`0` warnings), `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` (`0` warnings), Clang 18 BPF `x86_64` & `arm64` `-Werror -Wframe-larger-than=512` (`0` warnings), all `hearth_abi.h` / `wall.h` `_Static_assert` wire contracts preserved.
- **Instant Revertibility:** Every Phase 1 subsystem is independently revertible or opt-out without breaking existing installs:
  - Quiet Shield sysctl drop-in: `--no-sysctl` or `setup_core.remove_quiet_shield_sysctl()` (managed-header guarded, preserves custom admin files).
  - Quiet Shield guided posture: `--wall off` / `--gate off` / `--no-immune-heal` (preserved across upgrades).
  - Full branch revert: `git checkout main` (returns cleanly to `0430cc0`).
