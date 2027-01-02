# ADR-0030: Project Aegis Homefront — Autonomous AI-Adversary Defense, Stage 4B v2, Real-ISO/KVM Verification & Red-Team Closure

- **Status:** Accepted
- **Date:** 2027-01-02
- **Scope / Triggers:** CIRS Tier 3 (`>= 3` subsystems spanning Strata 0–3; `core/bpf/`, `hearthd`, `hearth-wall`, `hearth-fusion`, `hearth-probe`, `hearth-provenance`, `hearth-rawfs`, `hearth-kernel-forensics`, `monitoring_response`, `hearth_immune`, `audit_policy`, `bash_inspector`, `setup_desktop`, `_governance.json` one-way ratchets, and `shipping_manifest.json`)
- **Related ADRs:** [0001](0001-hearthscale-12-unit-4-stratum-dag.md), [0002](0002-polyglot-three-regime-parity-and-tcb-freeze.md), [0003](0003-decentralized-manifests-and-abi-contracts.md), [0004](0004-hearthaudit-v1-epistemic-auditing.md), [0005](0005-static-fp-parity-latency-and-deep-calibration.md), [0016](0016-evidence-for-live-response-and-recovery.md), [0017](0017-desktop-observation-wire-contract.md), [0026](0026-cross-cutting-seams-security-and-parity-audit.md), [0027](0027-hdrap-v1-systemwide-deep-repairing-audit.md), [0028](0028-package-headroom-and-templated-slice-identity-parity.md), [0029](0029-homefront-ai-defense-parity-and-zero-fp-closure.md)

## Context

Autonomous malicious AI adversaries operating at machine speed invalidate signature-only endpoint defense: they synthesize polymorphic loaders, abuse legitimate developer/IDE/MCP tooling, chain cross-file or multi-stage encodings, attack container inner streams while preserving outer magic headers, probe credential agents via worker threads and same-UID memory APIs, and hide inside ordinary desktop workloads. At the same time, ordinary users must continue normal work, software development, and gaming without disruptive false positives.

Project **Aegis Homefront** executed a zero-trust, multi-wave hardening and empirical validation campaign on branch `feat/aegis-homefront-adr-0030` (from `4fa14c50`), inspecting live code rather than trusting prose, testing against real benign and red-team OS ISOs (`debian-13.8.0`, `linuxmint-27`, `pop-os-26.04`, `ubuntu-26.04.1`, `kali-linux-2026.4`, `Parrot-security-7.5` pool), defanged ML/telemetry corpora (`scan-data` `1,515,403` rows, `ambient-data` `281,268` rows), and an air-gapped hardware QEMU/KVM guest (`hearthav-kvm-testvm:v1`, kernel `6.8.0-163-generic`, Landlock ABI `v4`), followed by three independent Law 4/5 Red-Team audits.

Frozen legacy BPF sources (`confinement/lsm/gate.bpf.c`, `confinement/sensor/sensor.bpf.c`), `HearthAV/tools/proof_gate/*`, `HearthAV/prebuilt/*`, signed release binaries, and top-level `research*/` trees remained strictly untouched.

## Summary of Decisions & Multi-Wave Changes

### Wave 0 (`a994b6eb`) — TCB Headroom Reclamation
- Compacted `hearthd/src/service.rs`, `hearth-provenance/src/apt_anchor.rs`, `hearth-tpm-attest/src/hw/tests.rs`, and `hearth-netlink/src/tests.rs`, reclaiming `1,956` LOC of privileged-kernel TCB headroom and lowering caps in `_governance.json`.

### Wave 1 (`350d2a9a`) — Kernel Honey-Inodes, Wall Lineage Taint, Memory Hardening, Mesh VoI & Immune Breaker
- **Honey-inodes & `hearthd` (`mesh_orch.rs`, `service.rs`, `deception_decoys.py`):** HMAC-verified `deception.json` enrollment (`O_PATH | O_NOFOLLOW`, skipping `doc_ransom`), inherited root lineage resolution, boot-bound HMAC-SHA256 `MeshRuntime` checkpoint, and varied host-salted decoys.
- **eBPF (`core/bpf/sensor.bpf.c`, `core/bpf/gate.bpf.c`, `labels.rs`, `sensor.c`, `policy.h`):** Monotonic `WATCH` honey-taint latch, IPv6 `AF_UNSPEC` fallback, `process_vm_readv`/`pidfd_getfd`/`memfd_secret` tracking, x32 `__NR_process_vm_writev` (`539 -> 540`) fix, same-UID `ptrace` denial against credential agents (`ssh-agent`, `gpg-agent`, `gnome-keyring-d`, `kwalletd5`, `kwalletd6`, `keepassxc`, later extended with `ksecretd` and `group_leader->comm` in Wave 6). Label maps at `127/128` slots.
- **HearthWall (`hearth-wall/src/{identity,policy,scope}.rs`):** 60s lineage-inherited taint across `fork`/`execve`, data-carrying `FIN`/`FIN+PSH` preservation, `Role::Media`, and revoked `Developer`/`Media` exemptions under taint.
- **HearthMem (`mem_inspector.py`, `mem_inspector_rules.py`):** Canonical root-owned system prefix validation, `libffi.so*` check, per-VMA `DT_TEXTREL` handling, running-upgrade FP suppression, and `deno`/`bun`/`.credentials.json` coverage.
- **Mesh VoI & Immune (`voi.rs`, `hearth_mesh.py`, `hearth_immune*.py`):** Emergency token isolation, breaker pre-check and post-eviction M3 strike, `canary_events` persistence, `UNATTRIBUTED_PERSISTENCE_DRIFT` L0 scoping, and `CLOCK_BOOTTIME` accounting.

### Wave 2 (`5ce28554`) — Browser, MCP/FIDO2, HearthShell & Persistence Inventory
- **Browser & Electron (`browser.py`, NEW `browser_runtime_rules.py`, `behavior.py`, `desktop_settings.py`):** Aligned `browser.permissions`/`native_messaging`/`extension_change` contracts, added Opera/Flatpak/Snap/LibreWolf/Waterfox/Floorp/Zen paths and DNR `.json` coverage, and added runtime rules for debug/extension-load flags, disabled web security, temp profiles, and Electron `app.asar` tampering.
- **MCP/FIDO2 lockdown (`decisions.py`, `audit.py`, `authority_gate.py`, `events.py`):** Removed 20 severe rules from `MCP_ADVISORIES`, rejected legacy wildcard `exe:<sha>:<rule_id>`, gated MCP undo, added `authority.enrolled` sentinel, and enforced FIDO2 `"gui"` auth without Polkit fallback.
- **HearthShell (`hearthshell_*.py`):** Normalize-first shadow view, loop-blinding fixes, `_has_real_zsh_procsubst()`, redirect-downgrade fix, POSIX `sh` pinned commands, 22 multi-tenant/paste/AI hosts, and `jq`/`git`/`pip`/`uv`/`npm`/`cargo`/`make` rules. Expanded `hearth_immune_inventory.py` by +11 persistence paths.

### Wave 3 (`1f012dee`) — Signed Package Transitions, Identity Anchors & Offline Forensics
- **`guard.py` (`<= 2,000` LOC, zero local imports):** Ed25519 signed package transitions, FreshClam unit audit, fail-closed dual-missing checkpoint handling, and fair-share 4,096-entry snapshot quota.
- **`self_identity.py` & `state_fs.py`:** Removed `proc_uid == 0` bypass, rejected UID `65534`, and anchored `HOME` to `pwd.getpwuid()`.
- **Forensics (`apt_anchor.rs`, `btrfs.rs`):** Reused `hearth-kernel-forensics::stream_decompress_segment()` for `.deb` `control.tar.zst`/`.xz`, and added zero-unsafe `xxhash64()` with `BTRFS_COMPRESSED_EXTENT_UNSUPPORTED` gaps.

### Wave 4 (`e503fd49`, `+0` TCB LOC) — `O(n)` Dataflow, Micro-CFG, Universal Re-Entry & ML Parsers
- **Dual-impl intra-procedural dataflow:** NEW `hearthprobe_dataflow.py` ↔ `hearth-probe/src/stage2/dataflow.rs` emitting `acg.dataflow_cred_exfil`, `acg.dataflow_ransomware_loop`, and `acg.dataflow_staged_exec` across Python/JS/TS/Bash/Go/Rust; tightened `TRUSTED_API_HOSTS`, bulk env dumps, extended ransomware walk/crypto, MCP remote/relative, devcontainer, and PEP 517 `backend-path` rules.
- **Cross-file taint (`hearthprobe_cross_file.py` ↔ `stage2/cross_file.rs`):** Stage-1 decoded views passed into cross-file analysis, deferred `tests/`/`fixtures/`/`examples/` promotion when imported by production code, `cross_file:member_cap` gap, `MAX_BFS_DEPTH = 6`, `importlib`/sibling edges, and receiver-gated `_RECV_EGRESS_RE`.
- **Micro-CFG (`stage3/micro_cfg.rs`, `stage3/slicers.rs` ↔ `hearthprobe_binary_cpu.py`):** Bounded 64-block forward-jump micro-CFG register propagation across x86-64/ARM64/RISC-V.
- **Universal 4 MiB Stage-1 re-entry & schema-complete ML parsers:** CBC-XOR and ADD+ROT codec parity; content-sniffed ONNX, strict Keras safe-layer allowlist, GGUF (`kv_limit_exceeded`, fixed `< 64 B` tail SSTI), strict SafeTensors JSON + tail scan, and aligned Pickle (`50_000`/`4_096`) limits. Split `deep/` files to keep every file `<= 500` LOC. Closed Regime-3 divergences (`if !s2_hit`, `stage4_ml.rs`, APT RFC-822/Texinfo/doc-prose guards, `w_ben`-invariant scoring, `.nupkg`/`.jar`/`.zap` ceilings) and expanded `test_py_rust_differential_parity.py` to 101+ vectors.

### Wave 5 (`a54f2ea2`, `+0` TCB LOC) — Stage 4B v2 Monotonic GBDT, Container Physics & Immune Calibration
- **Stage 4B v2 (`Aegis-Stage4B-v2-64x5`):** Retrained a 64×5 pure-monotonic GBDT (`HistGradientBoostingClassifier(monotonic_cst=[1]*31, max_iter=64, max_depth=5, max_leaf_nodes=17)`) strictly on `scan-data` `train`/`val`, replacing all 6 dead features (`f[9]=h_even`, `f[11]=h_odd`, `f[12]=high_byte_ratio`, `f[16]=high_ent_ident_count`, `f[17]=hex_obf_ident_count`, `f[18]=num_array_count`). Exported bit-exact 2,112 nodes (`max diff = 8.404e-09`, `BASE_LOGIT = -1.7351008411286701`, `ALPHA_5E4 = 0.6451980010868904`, `ALPHA_1E4 = 0.72`) into `hearthprobe_ml_trees.py` and `stage4_ml_trees.rs` (confirmed 100% node-identical by Red-Team #3).
- **Container inner-integrity physics (`document_changes.py`):** ZIP/OOXML LFH + deflate probe, PDF `xref` verification, SQLite header physics, and 9-offset keyed jitter sampling (5 fixed + 4 keyed jitters, preserving `profile[0..9]`).
- **Immune ML (`hearth_immune_ml.py`):** Bounded Conformal PID adaptation inside `[0.31, 0.40]`, swarm storm threshold `12 -> 6` families/60s, and smooth monotone `ren_eff` floor eliminating a `gzip`/`gpg`/`ffmpeg` hard-benign FP (`0.9031` M2 -> `0.01089` M0).

### Wave 6 — KVM/ISO Evaluation, Independent Law 4/5 Red-Team Audits & Remediation
Three fresh `pro` read-only Red-Team auditors audited `main..HEAD` with zero prior wave context, alongside live hardware-KVM and 854-file real-ISO evaluations. All confirmed high-severity defects were fixed and verified:
- **Red-Team #1 (Kernel/Runtime/Guard/Forensics — 0 P0, 4 P1, 8 P2):** Added `group_leader->comm` + `"ksecretd"` in `gate.bpf.c`; fixed `sensor.bpf.c` `was_watching` always-1 bug on first touch (removed `| WATCH` from `init.flags`); added fair-share per-user `honey_inodes` quota, `handle_honey_trap` -> `apply_mesh_verdict`, `MeshQuarantines` saturation guard, and startup `mesh_mode_for(host.policy())` in `hearthd`; added `"git-remote-{https,http,ftp}"` to `Role::Developer` and stopped clearing taint on same-UID cgroup migration in `hearth-wall`; added `saw_footer` + exact-size checks in `xz.rs`; added `samestat` / `st_dev` bind-mount checks, tightened `b"c2."`/`b"beacon."` regex, and suppressed `diff_bytes == 0` `mem.cow_text_patch` in `mem_inspector*.py`; fixed standalone `AutonomyCircuitBreaker(ledger=...)` canary persistence + `boot_id` tagging; clamped `dt_f = 0.0` on non-monotonic `obs_ts` and added bounded `ent_write_acc` slow/in-place ransomware accumulator in `hearth_immune_ml.py`; tightened BPF allowlist path-prefix matching and deleted-upgrade checks in `hearth_immune_verify.py`; aligned 4-arch `can_inspect` in `setup_{desktop,ui}.py`.
- **Red-Team #2 (Browser/MCP/FIDO2/HearthShell/Docs — 0 P0, 6 P1, 6 P2):** Upgraded `document_changes.py` to sample up to 8 bounded CDH entries, fail closed on non-ZIP64 `0xFFFFFFFF`/OOB LFH/`cd_comp_size == 0`, detect encryption-bit `False -> True` flips via `_FormatProfile(tuple)`, validate PDF `xref` whitespace/header or `/Type /XRef`, check SQLite header bytes `24..100` + page-1 B-tree type, and unify 4 KiB tail reads; parsed `manifest.json` `declarative_net_request.rule_resources[].path` regardless of `_locales`/filename in `browser.py`; split `browser.policy_change` and `browser.extension_review` out of `browser.extension_change` (`MCP_ADVISORIES` / `_ROUTINE_CHANGE_RULES`) and registered all 5 `browser_runtime_rules.py` IDs across `behavior.py`, `alert_rules.py`, `audit_records.py`, and `hearth_mesh_bridge.py`; narrowed `is_ai_ide_config_target` and removed `is_system_electron_asar` raw-path fallback; removed ambiguous inotify root `hearthd` exemption in `deception.py`; enforced strict `DIGEST.fullmatch(args_digest)` in `decisions.py` and wired `/proc/<pid>/cmdline` SHA-256 `args_digest` in `behavior.py:954`; prevented `enroll_fido2()` overwrite without `allow_rotate=True` (wired in `ssh_sk_migrate.py:786`), cross-checked `authority.enrolled` digest in `load_enrolled_key()`, and added `ledger.verify(db)` precheck in `audit.py`; fixed `bunx`/`bun x`/`cargo-binstall`, dropped `prefix_env` (`MAKEFLAGS`/`PIP_INDEX_URL`), `jq`/`git`/`pip`/`uv`/`npm`/`npx`/`make`, inline-subst loop blinding, zsh `=(...)`, MD table skip, chained wrappers, same-origin redirect downgrade, and `len < 7` generic typosquat floor (with non-443 HTTPS downgrade) in `hearthshell_*.py`.
- **KVM-caught P1 bug (`hearthshell_sandbox_worker.py`):** Preloaded `import heapq` before Phase-2 Landlock+seccomp (`Counter.most_common(4)` in `hearthprobe_deobf_codecs.py` lazily imports `heapq` and crashed `test_pillar_d_and_sandbox_handle_embedded_gzip_and_elf_base64_without_crash` in real hardware KVM).
- **Red-Team #3 (Static/Dataflow/Micro-CFG/ML Parity — 3 P0, 10 P1):**
  - **P0-1 (ONNX):** Restricted `parse_string_entry_proto` during tree walk to actual map-entry fields so `GraphProto`/`NodeProto <= 8192 B` are never swallowed (Py + Rs); hardened `is_unsafe_onnx_location` and raised step cap `16 -> 64`.
  - **P0-2 (GGUF):** Preserved `orig_pos` on read/parse failure and scanned skipped oversized/overflow string-array elements with bounded `scan_malformed_gguf_tail` (Py + Rs).
  - **P0-3 (Dataflow `TRUSTED_API_HOSTS`):** Required delimiter after closing quote and rejected `+`, `.replace(`, `.format(`, `%` in `is_direct_url_literal` / `line_has_trusted_only_egress` (Py + Rs).
  - **P1s:** Keras duplicate `config.json` union scan (up to 8), encrypted/entry-limit gaps, 512-token marshal cap, and Rust byte-level `dangerous_mod` fallback in `ml_pickle_head.rs`; cross-file Python index-0 falsy bug, `pyproject.toml` scan past `MAX_MEMBERS`, multi-line `backend-path`, `docs/` promotion; `stat.unknown_custom_cipher_rewrite` case-insensitive `0xFF` + file-commit/non-`.py` FP guard; `acg.dataflow_ransomware_loop` `str.replace`/backup FP guard + shell `api.openai.com` trusted egress; dataflow import aliases, `.request(`, quote-aware `/*`, Rust lifetime `'a`, bounded multi-line `(...)` folding, JSON regex `\s{0,32}`, removed bare JSON/substring `ENC_TRANSFORM_NEEDLES`; SafeTensors `deep/mod.rs` header sniff gate + Python NUL-skipping >4 MiB tail + schema parity; ARM64/RISC-V micro-CFG `MOVK`/`SP`/`x8 <= 512`/ASR/`path_dead` fixes; Stage-1 `reentry_views` deduplication + `decoded_out` filtering; `stage4_ml.rs` `is_benign_apt_doc_or_manual` script-ext guard + `f[16]`/`f[19..27]` boundary parity; and exact lossless acceleration of Python `_cryptanalyze_raw_*` (`5–7 ms / 16 KiB` + UTF-8 printable pre-check).
- **Real-ISO benign FP fixes:** Added exact GNU Gettext rev-1 `.mo` `sysdep_segments`/`sysdep_string` validation (`_mo_rev1_sysdep_end` / `mo_rev1_sysdep_end`, verified `max_end == len(data) == 153,110` on Debian `hr/LC_MESSAGES/libc.mo`) and stripped virtual `!gzip`/`!xz`/`!bz2`/`!zst` suffixes in `stage2/mod.rs:strip_doc_comp_suffix`.

## Honest Empirical Results

### 1. `scan-data` Stage 4B v2 (`Aegis-Stage4B-v2-64x5`, package-grouped split, zero re-tuning on `test`)

| Split | Model | AUC (all) | Triggered Offensive Recall (95% CP CI) | Triggered Benign FPR (95% CP CI) | All Benign FPR |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `val` (`n=30,447`) | v1 | `0.67757` | `548/2,804` (`19.54%`) | `7/925` (`0.76%`) | `9/4,794` (`0.19%`) |
| `val` (`n=30,447`) | **v2** | **`0.74810`** | **`756/2,804` (`26.96%`, McNemar `p=3.89e-38`)** | **`0/925` (`0.00%`)** | **`0/4,794` (`0.00%`)** |
| **Frozen `test`** (`n=41,957`) | v1 | `0.88031` | `3/159` (`1.89%`, `[0.39%, 5.41%]`) | `10/703` (`1.42%`, `[0.68%, 2.60%]`) | `10/3,258` (`0.31%`) |
| **Frozen `test`** (`n=41,957`) | **v2** | **`0.83193`** | **`4/159` (`2.52%`, `[0.69%, 6.32%]`, `p=1.0`)** | **`8/703` (`1.14%`, `[0.49%, 2.23%]`, `p=0.5`)** | **`8/3,258` (`0.25%`)** |

> **Honest caveat:** On the one-shot frozen `test` split, v2 reduced triggered benign FPs (`10 -> 8`, zero new FPs) and raised triggered recall slightly (`3 -> 4`), while global `AUC` shifted down (`0.88031 -> 0.83193`). No post-hoc re-tuning was performed on `test`.

### 2. `ambient-data` & Hard-Benign Stress (`hearth_immune_ml.py`, post-Wave 6 `ent_write_acc`)

- **`ambient-data` (4 × 1h captures, `281,268` rows):** **`0/281,268`** M1/M2 alerts (`189,495` / `67.37%` skipped, `max_score = 0.0317`, `max_raw = 0.0317`, `max_e = 1.0`, `final_q_m1 = 0.35`).
- **Synthetic attacks:** `fast_ransomware = L2`, `slow_drip_25x5m = L2`, `cred_exfil = L2`, `fileless_rwx = L2` (`4/4` Level 2), plus sustained `ren=0.0/0.011, ent=1.0` escalation verified in unit tests with `120`-tick `gzip`/`gpg`/`ffmpeg` staying M0.
- **Honest corpus limitation:** **13 of 16 channels in `ambient-data/data/immune_16ch` are identically `0.0`** (only `download`, `executable_maps` max `0.0625`, and `rename_unlink_rate` are non-zero). Zero alerts on `ambient-data` alone does not validate the 13 inactive channels; hard-benign desktop stress tests partially compensate.

### 3. 854-File Real-ISO Static, Parity & Latency Eval (All 6 Real ISOs, release `probe_cli`)

| Metric | Python (`hearthprobe`) | Rust (`probe_cli --release`) |
| :--- | :---: | :---: |
| Benign FPR (all `577` files) | **`0/577` (`0.00%`, CI `[0.00%, 0.64%]`)** | **`5/577` (`0.87%`, CI `[0.28%, 2.01%]`)** |
| `linuxmint-27` / `pop-os-26.04` / `ubuntu-26.04.1` / `parrot-pool` | `0/120`, `0/110`, `0/132`, `0/40` | `0/120`, `0/110`, `0/132`, `0/40` |
| `debian-13.8.0` | `0/175` | `5/175` (3 bash changelogs + 2 `.deb`s) |
| `.a` static archives / APT `Packages` / `.gz` | `0/30`, `0/8`, `0/136` | `0/30`, `0/8`, `3/136` |
| Kali 2026.4 offensive recall (`277` files, 14 `.deb`s) | `34/277` (`12.27%`, CI `[8.65%, 16.73%]`) | `42/277` (`15.16%`, CI `[11.15%, 19.94%]`) |
| Per-stratum recall (`post_ex` / `exploit` / `c2` / `webshells` / `cred`) | `19/73`, `5/24`, `3/34`, `5/74`, `2/72` | `23/73`, `5/24`, `5/34`, `7/74`, `2/72` |
| Latency (`p50` / `p95` / `p99`, total wall) | `36.0 ms` / `424.6 ms` / `1587.9 ms` (`103.8 s`, 7 timeouts @ 3s, 0 errors) | **`0.858 ms` / `57.31 ms` / `267.83 ms` (`21.58 s`)** |
| Py↔Rs verdict parity (`n=847` non-timeout) | **`837/847` (`98.82%`), Cohen's `κ = 0.8623` (`10` disagreements)** | |

> **Honest notes:** (1) All 5 Rust benign FPs are strictly Debian `bash`/`bash-completion` upstream changelogs (`usr/share/doc/bash/CHANGES.gz`, `changelog.gz`, `bash-completion/changelog.gz` mentioning `/dev/tcp/host/port` and `curl`/`wget`/`nslookup` completion notes, plus the 2 `.deb`s containing them); `has_active_attack_syntax` was intentionally kept strict on `"/dev/tcp/"`. (2) `Parrot-security-7.5_amd64.iso` offensive packages live inside its 7.46 GB `live/filesystem.squashfs`, so only its 40 base-pool files were sampled. (3) Kali offensive `.deb` packages contain many benign helper libraries/modules alongside active payloads, explaining why single-file static recall is `15.2%` overall (`31.5%` on `post_ex`).

### 4. Air-Gapped Hardware KVM Evaluation (`hearthav-kvm-testvm:v1`, kernel `6.8.0-163-generic`, Landlock ABI `v4`)
- **All 17 HearthShell sandbox-worker tests PASSED** inside hardware KVM (including `test_pillar_d_and_sandbox_handle_embedded_gzip_and_elf_base64_without_crash` after preloading `heapq`). Remaining 5 errors / 1 failure out of 304 tests in KVM were headless-image missing `gi` (4 tests) and a 1 GiB LZMA dict `MemoryError` inside 4 GB guest RAM.
- Live `mem_inspector` `/proc/self/maps`: `0` findings. Live `self_identity` UID `1000`: `/home/tester`. URL policy checks verified (`run.sh`/`do.dev` -> `P1`, `go.dve`/`bun.hs` -> `P0`, `sh.rustup.rs:8443` -> `P1`).

## Governance Telemetry & One-Way Ratchets Drained

- Baseline (`4fa14c50`) -> Post-Wave 6:
  - `TCB`: `147,438 / 147,463` -> **`147,021 / 147,463`** (`442` LOC headroom; within freeze)
  - `PC_sub`: `37.5%` / `37.5%` (`max_SCC = 1`, `upward = 0`, `AHI_DRH = 66.32`, `Q = 0.4409`)
  - `unsafe`: `164 / 165`, `unwrap`: `280 / 280`
  - `ABI`: `33/33` active core (`33/39` overall, `known_divergences = 0`, `c_verified = True`)
  - `RC-*` invariant compiler: `12/12` enforced, `0` failed
  - `HearthAudit S0`: `veto_failures = 0`, `schema_errors = 0`
  - Final suites: Rust workspace `36/36` binaries (`509` passed, `0` failed, `7` ignored) + `hearthd --features live` (`92` passed, `0` failed, `1` ignored) + `plane.bpf.c` `clang -target bpf -Werror` clean + `test_bpf_portability.py` & `test_behavior_immunity.py` (`19/19` OK) + full Python suite (`3,364` tests run; `3,338` passed, `6` skipped, `17` nested-seccomp container errors proven `17/17` PASS in hardware KVM, `2` real regressions fixed in `gate.bpf.c` and `test_behavior_immunity.py`, `1` parallel-load jitter test passing solo, `3` UID-`65534` sandbox-only `self_identity` checks, `3` pre-existing `tests/docs/` failures)
- Drained/removed legacy caps in `_governance.json` during Wave 6:
  - `hearth_immune_verify.py:PostHealVerifier.verify`: `102 -> 89`
  - `hearthshell_gate.py:_line_matches_bash`: `97 -> 96`
  - `hearthshell_translate_commands.py:_CommandsLoweringMixin._lower_benign_or_fallback_command`: `51 -> removed`
  - `hearthshell_translate_tools.py:_ToolsAndExecMixin._lower_git`: `64 -> removed`
  - `hearthshell_translate_tools.py:_ToolsAndExecMixin._lower_interpreter`: `111 -> 110`
  - `hearthd/src/service.rs:run`: `654 -> 653`
  - `hearth-probe/src/stage1/mod.rs:deobfuscate_views`: `466 -> 460`
  - Plus Wave 5 `hearthprobe_ml.py:score_unknown_script_obfuscation`: `103 -> 99` and Wave 4 cap drains.

## Residual Threats & Limitations

- **Unprivileged enrollment trust boundary:** Without root-owned `/etc/hearthd/authority.sk.pub`, same-UID malware can delete user-owned `authority.json`/`authority-state.json`/`authority.enrolled` simultaneously.
- **Label map headroom:** `confinement/sensor/sensor.c` and `hearth-bpf/src/labels.rs` hold `127 / 128` slots (`1` slot remaining).
- **Stage 1 Python raw MB-XOR / magic-anchor parity & large-file timeouts:** Python `_cryptanalyze_raw_buffer` lacks Rust's Steps 5–6 (IoC MB-XOR / magic-anchor recovery) and hit 3s timeouts on 7/854 large (`1.5–1.8 MB`) `.deb`/`linpeas.sh`/`.xpi` files where Rust `--release` scanned cleanly.
- **Debian `bash` changelog FPs in Rust:** 3 compressed changelogs (`+2` `.deb`s) remain flagged because `has_active_attack_syntax` intentionally forbids suppressing `"/dev/tcp/"`.
- **ParrotSec offensive squashfs:** `Parrot-security-7.5_amd64.iso` offensive tools reside inside its 7.46 GB `live/filesystem.squashfs` and were not extracted in this pass.
- **Same-UID `ambient-data` coverage:** 13/16 channels in the captured ambient dataset are zero; ongoing real-desktop telemetry collection is required for full empirical calibration.
- **Outer-container limitations:** `hearthshell_sandbox_worker.py` tests require clean nested seccomp (verified **17/17 PASS** in hardware KVM); host `rustdoc` lacks `libLLVM.so.22.1-rust-1.95.0-stable` (doctests skipped; all `--lib --bins --tests` executed); `hearth-bpf` `anchors::tests::*` fail only inside the UID-mapped sandbox (`anchors.rs` untouched).
