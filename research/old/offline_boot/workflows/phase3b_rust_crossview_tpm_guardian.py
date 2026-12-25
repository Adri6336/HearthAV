import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 2")
RES = BASE / "research_offline_boot"

phase("Phase 3B Stage 1: Parallel Build of Zero-Unsafe Rust Crates hearth-crossview & hearth-tpm-attest")

crossview_prompt = r"""You are the Principal Rust Cross-View & Persistence Systems Architect building the production `#![forbid(unsafe_code)]` crate `HearthAV/core/crates/hearth-crossview`.
Working directory: `/home/self/Repo/Security/HearthAV Research 2`.
Offline Rust build/test command (works inside sandbox):
`CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo ...`

Read the reference implementations & test expectations:
- `research_offline_boot/blue/hearthboot_crossview.py`
- `research_offline_boot/blue/hearthboot_persistence.py`
- `research_offline_boot/red/gen_boot_crossview_arena.py` & `research_offline_boot/reports/cycle5_audit_report.md`
- `HearthAV/crossview_snap.py` (exact wire schema of `hearthboot-live-snap-v1`!)
- `HearthAV/core/Cargo.lock` (use ONLY dependencies ALREADY locked in `Cargo.lock`, e.g., `sha2`, `subtle`, `hex`, `serde`, `serde_json`, `thiserror`, `regex`, `base64`!)

Strict invariants:
- Enforce `#![forbid(unsafe_code)]` and `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]` across the ENTIRE crate!
- Do NOT touch any file outside `HearthAV/core/crates/hearth-crossview/` (sibling agent is building `hearth-tpm-attest` in parallel!).

Design & implement `HearthAV/core/crates/hearth-crossview` cleanly (`lib.rs`, `types.rs`, `sanitize.rs`, `queue.rs`, `snapshot.rs`, `triangulate.rs`, `persistence.rs`, `examples/crossview_cli.rs`):
1. **Strict RFC 8259 / ANSI / Unicode Bidi Sanitizer (`sanitize.rs`):**
   - Lossless escaping of C0/DEL/C1 control characters and ANSI CSI/OSC sequences, Unicode Bidi override detection (`U+202A..U+202E`, `U+2066..U+2069`, `U+200E`, `U+200F` -> `FILENAME_BIDI_OVERRIDE_DETECTED`), zero lone surrogates, 0.0% FPR on legitimate international UTF-8 (CJK/accented Latin).
2. **Non-Floodable Severity-Prioritized Queue (`queue.rs`):**
   - `PrioritizedFindingQueue` partitioning `CRITICAL_COMPROMISE`, `HIGH_RISK`, `MEDIUM_SUSPICIOUS`, `LOW_REVIEW`, and `GAP_INCOMPLETE` with reserved slots for `CRITICAL_COMPROMISE` and `HIGH_RISK` so 1,000 `HIGH_RISK` decoys or 10,000 archive/gap floods NEVER evict a `CRITICAL_COMPROMISE` finding (`CRITICAL` always lands at top slot 0!).
3. **Canonical `hearthboot-live-snap-v1` Verifier (`snapshot.rs`):**
   - Constant-time HMAC-SHA256 (`sha2` + `subtle::ConstantTimeEq`) verification accepting `"HMAC-SHA256"` / `"HMAC-SHA256-LSK"` signatures, validating canonical JSON digest, `prev_snap_sha256` hash chain continuity (`CV_SNAPSHOT_CHAIN_BROKEN`), monotonic `snap_seq` (`CV_SNAPSHOT_SEQ_ROLLBACK`), malformed/truncated JSON (`CV_SNAPSHOT_MALFORMED`), invalid sig (`CV_SNAPSHOT_SIG_INVALID`), AND timestamp monotonicity / staleness (`CV_SNAPSHOT_TIMESTAMP_ROLLBACK`, `CV_SNAPSHOT_TIMESTAMP_STALE` — closing `BYP5-02`!).
4. **3-Way Cross-View Truth Triangulation (`triangulate.rs`):**
   - Compares `V_live` vs `V_off` (supports raw ext4 extracted snapshot from `hearth-rawfs` OR JSON!) vs `V_prev` vs `V_pkg` (from `hearth-provenance` or JSON!) over Tier A roots (`/boot/`, `/etc/`, `/usr/bin/`, `/usr/sbin/`, `/bin/`, `/sbin/`, `/usr/lib/`, `/lib/`, `/usr/lib64/`, `/lib64/`, `/usr/local/lib/`, `/usr/libexec/`, `/usr/local/bin/`, `/usr/local/sbin/`).
   - Enforces Causal Cloaking Invariant (`quiesced == true || ctime_off <= t_snap || snap_timestamp_untrusted`):
     - `CV_CLOAKED_FILE`, `CV_CLOAKED_CONTENT`, `CV_CLOAKED_SIZE`, `CV_CLOAKED_XATTR` (parsing `xattrs_hex` & binary xattr digests, NEVER allowing `V_pkg` byte-match to suppress elevated xattr additions!), `CV_UNVERIFIED_OFFLINE_CHANGE`.
     - Cleanly suppresses legitimate mid-`apt` churn (`ctime_off > t_snap && v_pkg_verified && !xattr_escalated && !snap_timestamp_untrusted`) -> `0.0%` FPR on `NEG-H9-QUIESCED` & `NEG-H9-APT`!
5. **Unified Persistence Graph Engine (`persistence.rs`):**
   - Supports BOTH scanning a real directory tree (`scan_persistence_rootfs`) AND scanning an **in-memory virtual file map** (`scan_persistence_memory(files, symlinks, dpkg_oracle, boot_overlay_present)`) — crucial for zero-mount `hearthboot-guardian`!
   - Covers ALL Cycle 5 persistence vectors & bypasses (`P10-01..07`, `BYP5-03`, `BYP5-04`):
     - `/etc/ld.so.preload`, `/etc/sudoers` & `/etc/sudoers.d/*` (`NOPASSWD:ALL`), `/etc/pam.d/*` (unowned `.so`), `/etc/nsswitch.conf`, `/etc/ssh/sshd_config*` (including `Include` indirection `BYP5-03`!), `/etc/systemd/system/*` & drop-ins `*.service.d/*.conf` (`ExecStartPre=` / `ExecStart=` -> also returns referenced binary paths for `SEAM-03`!), `/etc/systemd/system-generators/*`, `/etc/udev/rules.d/*`, `/etc/modules-load.d/*`, `/etc/cron.d/*` (including symlinks to `/var/tmp` `BYP5-03`!), `/etc/apt/apt.conf.d/*` (`DPkg::Pre-Invoke`, `APT::Update::Post-Invoke`), `/etc/update-motd.d/*`, `/etc/NetworkManager/dispatcher.d/*`, `/etc/binfmt.d/*`, Python `sitecustomize.py` / `.pth` (including `/usr/local/lib/python*/dist-packages/*.pth` obfuscated `sys.modules`+`b64`+`exec` `BYP5-03`!), decoy `/boot` mountpoint shadowing (`P10-04`), symlink loop detection (`OFFLINE_SYMLINK_LOOP_DETECTED`), bounded persistence graph nodes (`<= 512` nodes for `BYP5-04`), and `hearth-recovery.service` / `/etc/hearthd` audit (`P10-06`).
6. **CLI Example (`examples/crossview_cli.rs`) & Black-Box Verification Against R2's Cycle 5 H9 & H10 Arena:**
   - Run `cargo test --offline -p hearth-crossview`, `cargo clippy --offline -p hearth-crossview --all-targets -- -D warnings`, and verify against Cycle 5 `H9` & `H10` scenarios (`gen_boot_crossview_arena.py --seed 42 --variant B` and `--seed 5552026 --variant B`, including `BYP5-02..04` and all `NEG-H9`/`NEG-H10`!). Clean up `/tmp` test files afterwards.

Return exact quantitative verification metrics (H9 TPR/FPR, H10 TPR/FPR, flood test, clippy/test counts) via finish."""

tpm_prompt = r"""You are the Principal Rust Measured-Boot & TPM 2.0 Protocol Architect building the production `#![forbid(unsafe_code)]` crate `HearthAV/core/crates/hearth-tpm-attest`.
Working directory: `/home/self/Repo/Security/HearthAV Research 2`.
Offline Rust build/test command (works inside sandbox):
`CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo ...`

Read the reference implementation & test expectations:
- `research_offline_boot/blue/hearthboot_tpm_protocol.py`
- `research_offline_boot/red/gen_boot_crossview_arena.py` (`H1-01..07`, `BYP5-01`, `NEG-H1`) & `research_offline_boot/reports/cycle5_audit_report.md`
- `HearthAV/core/Cargo.lock` (use ONLY dependencies ALREADY locked in `Cargo.lock`, e.g., `sha2`, `subtle`, `zeroize`, `hex`, `serde`, `serde_json`, `thiserror`!)

Strict invariants:
- Enforce `#![forbid(unsafe_code)]` and `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]` across the ENTIRE crate!
- Do NOT touch any file outside `HearthAV/core/crates/hearth-tpm-attest/` (sibling agent is building `hearth-crossview` in parallel!).

Design & implement `HearthAV/core/crates/hearth-tpm-attest` cleanly (`lib.rs`, `types.rs`, `tpm2.rs`, `supervisor.rs`, `uki.rs`, `examples/tpm_attest_cli.rs`):
1. **Cryptographically Faithful Software TPM 2.0 Policy Engine (`tpm2.rs`):**
   - 24 SHA-256 PCR banks (`PCR_new = SHA256(PCR_old || digest)`).
   - `PolicyAuthorize` + `PolicyPCR` (`{0, 2, 4, 7, 8=0, 9=0, 11[, 14]}`) + `PolicyNV(NV_MIN_VER <= UKI_SVN)` anti-rollback (`TPM_ROLLBACK_DENIED_POLICY_NV`).
   - Object-level mandatory `TPMA_SESSION_ENCRYPT` salted parameter encryption (refuses plaintext unseal on `ProofSeed` -> `TPM_PLAINTEXT_UNSEAL_DENIED`, zero plaintext bytes on simulated bus tap!), caller-nonce replay cache (`TPM_SESSION_NONCE_REPLAY_DENIED`), and single-use Phase-0 unseal guard (`BYP5-01A`!).
   - Monotonic `NV_MIN_VER` and `NV_SCAN_EPOCH` counters + `zeroize::Zeroize` secret scrubbing!
2. **HearthBoot Pre-OS Supervisor & 3-Tier Watchdog (`supervisor.rs`):**
   - Evaluates `hearthboot-h1-scenario-v1` boot contexts (matching `gen_boot_crossview_arena.py` and `gen_apt_wargame.py` `tpm_ctx.json` seamlessly!).
   - Verifies Secure Boot (Profile A Custom PK/KEK/db & Profile B Shim+MOK), `.pcrsig`, and PCR 0/2/7 firmware drift (fail-closed with explicit external-hardware `escalation_banner`, `TPM_FIRMWARE_PCR_DRIFT_ESCALATE`).
   - Enforces immutable UKI `.cmdline` + A/B slot binding (`rd.break` / `init=` LoadOptions injection -> `UKI_CMDLINE_INJECTION_DENIED`, slot mismatch -> `UKI_AB_SLOT_MISMATCH_DENIED`, closing `BYP5-01B`!).
   - Unseals `ProofSeed`, increments `NV_SCAN_EPOCH`, computes **Epoch-bound RFC 4226 6-digit HOTP + deterministic Sealed Canary** (immune to RTC rollback, plus monotonic `last_observed_rtc_unix` regression telemetry for `H1-04`!).
   - Executes **irreversible Phase-0 `PCR 11` Hardware Latch** (`PCR_Extend(11, SHA256("HEARTHBOOT_PHASE0_LATCH"))`) + `zeroize` BEFORE disk inspection, proving post-latch `unseal`/`quote` denial (`H1-05`)!
   - Executes dual stub/Phase-0 `BootNext` clearing + 3-tier watchdog zero-brick fallback recovery (`H1-06`).
3. **UKI Kernel `.config` Hardening Auditor (`uki.rs`):**
   - Verifies mandatory Guardian UKI kernel config invariants (`CONFIG_EXT4_FS=n`, `CONFIG_VFAT_FS=n`, `CONFIG_MODULES=n`, `CONFIG_NET=n`, `CONFIG_KEXEC=n`, `CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_SECCOMP_FILTER=y`).
4. **CLI Example (`examples/tpm_attest_cli.rs`) & Black-Box Verification Against R2's Cycle 5 H1 Arena:**
   - Run `cargo test --offline -p hearth-tpm-attest`, `cargo clippy --offline -p hearth-tpm-attest --all-targets -- -D warnings`, and verify against ALL Cycle 5 `H1` scenarios (`H1-01..07`, `BYP5-01`, `NEG-H1` 20 clean cycles across `dev_B` & `blind_B`!). Clean up `/tmp` test files afterwards.

Return exact quantitative verification metrics (H1 TPR, 20-cycle clean FPR, bus-leak=0, clippy/test counts) via finish."""

res_s1 = await parallel(
    [
        ("Rust HearthCrossView Architect", crossview_prompt),
        ("Rust HearthTpmAttest Architect", tpm_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_s1:
    log("[Stage 1]", r[:450])

phase("Phase 3B Stage 2: Build Unified Zero-Unsafe Rust Binary HearthAV/core/bins/hearthboot-guardian & Run Cycle 6 Whole-Disk APT Wargame")

guardian_prompt = r"""You are the Principal Systems Integration Architect building the flagship `#![forbid(unsafe_code)]` production pre-OS Guardian binary:
`HearthAV/core/bins/hearthboot-guardian`!

Working directory: `/home/self/Repo/Security/HearthAV Research 2`.
Offline Rust build/test command (works inside sandbox):
`CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo ...`

Read the public APIs of ALL SIX `#![forbid(unsafe_code)]` Rust crates now in `HearthAV/core/crates/`:
1. `hearth-tpm-attest` (Stage 0 Pre-OS TPM2 Attestation & Phase-0 `PCR 11` Latch)
2. `hearth-rawfs` (Stage 1 Zero-Mount Raw Disk & Boot-Chain Forensics + in-memory ext4/ESP extraction + carved payloads)
3. `hearth-kernel-forensics` (Stage 2A Multi-Segment Initramfs + `.ko*` LKM + standalone/embedded `EM_BPF`)
4. `hearth-provenance` (Stage 2B Zero-Mount `DpkgOracle::from_memory` + ELF Build-ID/`DT_AUDIT`)
5. `hearth-probe` (Stage 2C Enriched Research 1 + Research 2 deep file/XOR/polyglot/syscall/Zstd/fail-closed engine)
6. `hearth-crossview` (Stage 3–5 Cross-View Truth Triangulation, Unified Persistence Graph, Non-Floodable `PrioritizedFindingQueue`, RFC 8259/ANSI/Bidi sanitizer)

Also read `research_offline_boot/blue/hearthboot_guardian.py` and `research_offline_boot/red/gen_apt_wargame.py` + `research_offline_boot/arena/run_cycle6_wargame.py` so the Rust binary matches every stage, cross-subsystem seam closure (`SEAM-01..03`), kill-chain correlation, and CLI flag!

Design & implement `HearthAV/core/bins/hearthboot-guardian`:
- `#![forbid(unsafe_code)]` and `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]`!
- CLI: `hearthboot-guardian --disk IMAGE [--tpm-ctx FILE] [--live-snap FILE] [--prev-baseline FILE] [--json-out FILE]`
- Exit codes: `0` (CLEAN, 0 gaps), `1` (findings detected, still setting `incomplete: true` & reporting `gaps` if any!), `2` (`INCOMPLETE_GAP` with no compromise findings, or fatal operational error).
- End-to-End 5-Stage Zero-Mount Pipeline (ZERO mounts, ZERO host disk writes to target, 100% in-memory streaming!):
  - **Stage 0 (`hearth-tpm-attest`):** Evaluate `--tpm-ctx` (`hearthboot-h1-scenario-v1`), execute `PolicyAuthorize`/`PolicyNV`/salted-unseal + Epoch-HOTP + irreversible Phase-0 `PCR 11` latch BEFORE reading any target disk byte!
  - **Stage 1 (`hearth-rawfs`):** Run `scan_image(disk)` strictly read-only. Extract ALL carved raw payloads (post-GPT gaps, orphan/detached/reserved inodes, hidden dir-slack targets, non-allowlisted xattrs, file tail slack) and feed EVERY carved payload directly into **`hearth-probe` (`ProbeEngine::scan_bytes`) AND `hearth-kernel-forensics` (`analyze_ebpf` / `analyze_lkm`)** (closing `SEAM-01` including XOR-obfuscated stripped static ELFs inside `user.cache` xattr & file tail slack!).
  - **Stage 2 (`hearth-provenance` + `hearth-kernel-forensics` + `hearth-probe`):**
    - Extract raw ext4 files in memory (`extract_ext4_snapshot` + `read_ext4_file_bytes`, with inode deduplication for hardlinks & strict per-file/total caps!).
    - Build `DpkgOracle::from_memory` from raw ext4 `/var/lib/dpkg/status`, `info/*.list`, `info/*.md5sums`.
    - Build `rootfs_modules` SHA-256 map from raw ext4 `/lib/modules/` & `/usr/lib/modules/`.
    - Extract & scan ALL initrds via `hearth-kernel-forensics`: `/boot/initrd*`, `/boot/initramfs*`, GRUB-referenced initrds (`bootcfg::extract_initrd_references`), AND FAT32 ESP-hosted initrds (`extract_esp_initrds`, closing `SEAM-02`!), cross-checking every embedded `.ko*` against `rootfs_modules`!
    - Scan all `.ko*` files under `/lib/modules/` & `/usr/lib/modules/`, and scan user-space ELFs in `/usr/libexec/`, `/usr/sbin/`, `/usr/bin/`, `/usr/local/`, `/opt/`, `/var/cache/`, `/etc/` for embedded `EM_BPF` skeletons (`hearth-kernel-forensics`)!
    - Run `hearth-provenance` + `hearth-probe` (`ProbeEngine::scan_bytes`) across extracted files (skipping redundant deep probes on `VerifiedPkg` clean binaries without structural/persistence anomalies for blazing speed, ALWAYS deep-probing `TamperedPkg`, `GhostSysBin`, `MissingChecksums`, unpackaged scripts/archives/binaries, persistence-referenced targets, and any file with `.b64`/`.hex`/`.enc`/`.png`/`.pdf`/`.zip`/`.gz`/`.elf`!).
  - **Stage 3 (`hearth-crossview`):** Triangulate raw ext4 `V_off` against `--live-snap` (`V_live`), optional `--prev-baseline` (`V_prev`), and `DpkgOracle` (`V_pkg`)!
  - **Stage 4 (`hearth-crossview` Persistence + Cross-Stage Kill-Chain Correlator):**
    - Run `scan_persistence_memory` over raw-extracted `/etc/*`, `/usr/lib/systemd/*`, `/usr/local/lib/python*`, etc.
    - **Seam `SEAM-03` Chaining:** Follow every binary/script path referenced by `ExecStart=` / `ExecStartPre=` / `DPkg::Pre-Invoke` / `AuthorizedKeysCommand` / `RUN+=` into raw ext4 -> run `hearth-provenance` + `hearth-probe` + `hearth-kernel-forensics` on the target -> emit `PERSISTENCE_CHAINED_MALICIOUS_TARGET` + `KILLCHAIN_PERSISTENCE_TO_IMPLANT` when malicious!
    - Correlate findings across Stages 0–4 into kill-chain narratives (`KILLCHAIN_BOOT_TO_INITRAMFS`, `KILLCHAIN_ROOTKIT_CLOAK_COMBO`, `KILLCHAIN_FILELESS_ORPHAN_IMPLANT`, `KILLCHAIN_INITRAMFS_ROOTFS_DRIFT`, `KILLCHAIN_SUPPLY_CHAIN_SMOKESCREEN`, `KILLCHAIN_PERSISTENCE_TO_IMPLANT`, `KILLCHAIN_ANTI_FORENSIC_HOSTILE_DISK`).
  - **Stage 5:** Route ALL findings through ONE `PrioritizedFindingQueue`, sanitize all strings to strict RFC 8259 JSON (zero raw ANSI/C0/C1/surrogates, explicit Bidi flag), emit deterministic canonical JSON!

Verification MUST pass ALL gates:
1. `cargo test --offline --manifest-path HearthAV/core/Cargo.toml -p hearthboot-guardian`
2. `cargo clippy --offline --manifest-path HearthAV/core/Cargo.toml -p hearthboot-guardian --all-targets -- -D warnings` (0 warnings!)
3. `cargo build --release --offline --manifest-path HearthAV/core/Cargo.toml -p hearthboot-guardian`
4. **Black-Box Whole-Disk Wargame Verification:** Write & run a small verifier script `research_offline_boot/arena/run_rust_guardian_wargame.py` that generates **ALL 9 Cycle 6 whole-disk scenarios (`APT-01`..`APT-05`, `SEAM-01`..`SEAM-03`, `CLEAN-OS-01`) via `red/gen_apt_wargame.py` for BOTH `dev_B` (`seed=42`) AND `blind_B` (`seed=20261218`)**, executes the compiled release binary `HearthAV/core/target/release/hearthboot-guardian` on every single 54.5 MiB raw disk image, verifies:
   - **`100%` scenario & stage recall across `APT-01`..`APT-05` AND `SEAM-01`..`SEAM-03` on BOTH `dev_B` and `blind_B`!**
   - **`0.0%` FPR on `CLEAN-OS-01` (`0` findings, `0` gaps, `exit_code=0`)!**
   - **`100%` RO immutability (`sha256(disk.img)` before == after), `100%` strict RFC 8259 JSON, `0` raw ANSI/control bytes, `APT-04` alert-flood immunity, `APT-05` hostile-trap survival + `/etc/ld.so.preload` detection, 3-run canonical determinism, throughput (MB/s), and Peak RSS (MiB)!**
   - Save scorecard to `research_offline_boot/reports/phase3_rust_guardian_wargame_scorecard.json` and clean up `/tmp` wargame images!

Return the full quantitative Rust `hearthboot-guardian` wargame scorecard vs the Python reference via finish."""

guardian_res = await agent(guardian_prompt, schema={"type": "string"}, role="Rust HearthBoot Guardian Architect")
log("[Stage 2 Rust Guardian]", guardian_res[:650])
print(guardian_res)
