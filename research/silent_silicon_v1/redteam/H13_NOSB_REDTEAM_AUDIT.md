# HearthAV Session 10 — Independent Red-Team Audit Report (H13: No-Secure-Boot TPM 2.0 Confirmation Audit)

- **Target Commit:** `212ba34` (`feat(tpm): add ProfileC MeasuredNoSecureBoot & --tpm-policy Stage 0 attestation` on `research/silent-silicon-v1`)
- **Audit Branch:** `research/ss10/redteam-nosb`
- **Generated (UTC):** `2026-12-27T17:06:59Z`
- **Executable Harness:** `research/silent_silicon_v1/redteam/run_rt_nosb.py`
- **Machine Report:** `research/silent_silicon_v1/redteam/rt_nosb_report.json`
- **H13 No-SB Suite SHA-256:** `c575d6186319f5036644b5355fb468ffec6fc3765291e7d48b9eeb25b6917297`
- **Overall Verdict:** **`REJECT`** (`8` blocking root causes live-reproduced: `0 CRITICAL`, `4 HIGH`, `4 MEDIUM`, `0 LOW`)

---

## 1. Executive Summary & Honest Verdict

Under Scientific Laws 4, 5, and 6, this independent read-only red-team audit evaluated commit `212ba34` (`SecureBootProfile::MeasuredNoSecureBoot` / `ProfileC`, `--tpm-policy` Stage 0 hardware TPM 2.0 attestation, and UEFI-SB-off + Legacy BIOS cross-view compatibility) across live compiled Rust code, the real `hearthboot-guardian` CLI binary, and live Python runtime modules.

While the core TPM 2.0 cryptographic wire primitives — hardware `PolicyPCR`/`PolicyNV`/`PolicyAuthorize` silicon anti-downgrade (`ProfileA`/`ProfileB` → `ProfileC`), encrypted SRK-salted `TPM2_Unseal`, `TPM2_Quote` AK pinning and replay defense, `ProfileC` firmware `dbx`/`LoadOptions`/`.cmdline`/A-B slot-swap enforcement, and live Python `tpm2_lsk.py` multi-chunk `TPM2_HMAC_Start` cross-verified in Rust — **all hold cleanly with `0 / 5` benign-twin false positives**, live probing uncovered **8 real, independently reproducible vulnerabilities (`4 HIGH`, `4 MEDIUM`: `RC-20` through `RC-27`)** in the policy enforcement, CLI/Stage-0 fail-closed handling, profile string parsing, and Legacy BIOS / malformed efivar cross-view boundaries.

| Honest Verdict Gate Criterion | Measured Result | Threshold | Gate Status |
|---|---:|---:|:---:|
| Blocking findings (`CRITICAL` / `HIGH` / `MEDIUM`) | **`8`** (`0 CRITICAL`, **`4 HIGH`**, **`4 MEDIUM`**, `0 LOW`) | `0` | **FAIL** |
| Adversarial probes defended (`NOSB_01..NOSB_17`) | **`9 / 17`** (`8` live vulnerabilities) | `17 / 17` | **FAIL** |
| Benign-twin false positives (`NOSB_BT01..NOSB_BT05`) | **`0 / 5` (`0.00%`)** | `0 / 5` | **PASS** |
| SHA-256 disjointness vs all `360` prior probes | **`0` overlaps, `0` internal duplicates** | `0` | **PASS** |
| Strict read-only invariant (`HearthAV/`, `install-hearthav.sh`) | **`0` files modified** | `0` | **PASS** |
| Workspace tests / clippy / rustdoc / Python unittest / `gen_docs --check` | **All PASS (`0` warnings / `0` errors)** | All PASS | **PASS** |

Because `8` live-reproduced `HIGH`/`MEDIUM` findings (`RC-20`..`RC-27`) exist, the verdict is **`REJECT`**. Commit `212ba34` must not be merged or promoted until Blue-Team closes `RC-20` through `RC-27` and passes an independent re-audit.

---

## 2. SHA-256 Disjointness & Read-Only Verification Matrix

### Canonical SHA-256 Disjointness Gate (`run_rt_nosb.py`)

`run_rt_nosb.py` programmatically loads **all four** prior Session 10 corpora/reports and verifies strict canonical SHA-256 disjointness across full-item hashes, payload-only hashes, and wave-stripped semantic payload hashes:

| Metric | Value | Requirement |
|---|---:|---|
| Master corpus (`ss_master_corpus.json`) | `272` items | Baseline |
| Law 4 red-team corpus (`rt_law4_report.json`) | `40` probes | Prior audit 1 |
| Law 5 red-team corpus (`rt_law5_report.json`) | `30` probes | Prior audit 2 |
| Law 5b red-team corpus (`rt_law5b_report.json`) | `18` probes | Prior audit 3 |
| **Total prior probes checked** | **`360`** | Combined prior set |
| Brand-new H13 No-SB probes (`NOSB_01..NOSB_17`, `NOSB_BT01..NOSB_BT05`) | **`22`** (`17` adv + `5` BT) | `>= 18` (`>= 14` adv + `>= 4` BT) |
| Full-item canonical SHA-256 overlaps vs all `360` prior items | **`0`** | Must be `0` |
| Payload-only canonical SHA-256 overlaps vs all `360` prior items | **`0`** | Must be `0` |
| Wave-stripped semantic payload overlaps vs all `360` prior items | **`0`** | Must be `0` |
| Internal duplicates (item, payload, wave-stripped) | **`0`** | Must be `0` |
| `git status --short HearthAV/ install-hearthav.sh` | **empty (`0` files touched)** | Strictly read-only |

### Offline Read-Only Workspace Verification Evidence

All Rust builds, unit tests, clippy lints, rustdoc builds, and ephemeral compiled probe runs executed inside offline read-only Docker (`hearthav-lab:phase3`, `--network none`, `/repo:ro`, `/home/self/.cargo:/opt/cargo_ro:ro`, `CARGO_HOME=/opt/cargo_ro`, `CARGO_TARGET_DIR=/tmp/target`):

| Check | Command | Outcome |
|---|---|---|
| Rust unit/integration tests | `cargo test --offline --locked -p hearth-tpm-attest -p hearthboot-guardian -p hearth-crossview` | **PASS (`42 / 42`**: `hearth-crossview` `12/12`, `hearth-tpm-attest` `19/19`, `hearthboot-guardian` `11/11`) |
| Rust clippy (`-D warnings`) | `cargo clippy --offline --locked -p hearth-tpm-attest -p hearthboot-guardian -p hearth-crossview --all-targets -- -D warnings` | **PASS (`0` warnings)** |
| Rustdoc (`-D warnings`) | `RUSTDOCFLAGS="-D warnings" cargo doc --offline --locked --no-deps -p hearth-tpm-attest -p hearthboot-guardian -p hearth-crossview` | **PASS (`0` warnings)** |
| Python rescue unit tests | `python3 -m unittest HearthAV/tests/offline_rescue/test_crossview_snap.py HearthAV/tests/offline_rescue/test_tpm2_lsk.py` | **PASS (`20 / 20` in `0.536s`)** |
| Doc & modularity ratchet | `python3 HearthAV/tools/gen_docs.py --check` | **PASS (`7` docs up to date; `158` py modules, `24` rust members, `27` systemd units; `3,407` local markdown links, `0` broken)** |
| Live compiled Rust + CLI probe binary | Ephemeral `nosb-rust-probe` linked against `/repo/HearthAV/core` + real `hearthboot-guardian` binary inside `--network none`, `/repo:ro` Docker | **EXECUTED (`0` compiler warnings, `PROBE_V2_OK`)** |

---

## 3. Blocking Root Causes (`RC-20` through `RC-27`)

| Finding | Severity | Probe | Affected Files (`file:line`) | Core Defect |
|---|---|---|---|---|
| **`RC-20`** | **HIGH** | `NOSB_04` | `hearth-tpm-attest/src/hw/attest.rs:535-604`, `hearthboot-guardian/src/stage0.rs:115-139, 188-193` | `latch_pcr11: false` in policy JSON skips `TPM2_PCR_Extend(11)` yet returns `ATTESTED_AND_LATCHED` / `CLEAN` and permits a second post-Stage-0 `TPM2_Unseal(ProofSeed)`. |
| **`RC-21`** | **HIGH** | `NOSB_05` | `hearthboot-guardian/src/main.rs:92-103, 159-185`, `hearthboot-guardian/src/stage0.rs:183-264` | `--tpm-policy FILE` without `--tpm-device` silently skips Stage 0 (`SKIPPED_NO_TPM_CONTEXT`, `CLEAN`, exit `0`); passing both `--tpm-ctx` and `--tpm-device --tpm-policy` silently drops hardware attestation. |
| **`RC-22`** | **HIGH** | `NOSB_02` | `hearth-tpm-attest/src/hw/attest.rs:420-445` | `HardwareEnrollmentPolicy` never mandates platform firmware/boot PCRs `{0, 2, 8, 9}` — `ProfileC` with `[4, 11]` or resettable debug PCR `[16]`, and `ProfileA` with `[7]` alone, pass despite tampered BIOS/OpROM/GRUB/initrd PCRs. |
| **`RC-23`** | **HIGH** | `NOSB_14` | `hearthboot-guardian/src/lib.rs:97-205, 310`, `hearth-crossview/src/triangulate.rs:1529-1589`, `hearth-crossview/src/snapshot.rs:588` | On Legacy BIOS (no `/sys/firmware/efi`), Stage 3 ignores fabricated live `efi_secure_boot: 1` (with or without LUKS), stripped `live_claims: {}` (Rust `verify_live_snapshot` lacks Python's `CV_FIRMWARE_CLAIM_MISSING` check), and fabricated `luks_active_keyslots: [0, 1]`, all returning `CLEAN`. |
| **`RC-24`** | **MEDIUM** | `NOSB_01` | `hearth-tpm-attest/src/types.rs:76-93`, `supervisor/scenarios_extra.rs:604-611` | `SecureBootProfile::from_str_loose()` checks broad substrings (`MEASURED`, `BIOS`, `LEGACY`, `UNSIGNED`) before `A`/`B`/`SHIM`/`MOK`, silently downgrading strings like `A_measured_secure_boot` and `B_shim_mok_measured` to `ProfileC` (`CLEAN` even with `secure_boot=false, authenticode_valid=false`). |
| **`RC-25`** | **MEDIUM** | `NOSB_06` | `hearthboot-guardian/src/stage0.rs:186` | `--tpm-policy` uses bare `std::fs::read_to_string(pol_path)` without `O_NOFOLLOW`, `O_NONBLOCK` / `S_ISREG`, or a byte cap: a POSIX FIFO hangs `hearthboot-guardian` indefinitely, symlinks are followed, and a 16 MiB file is read unboundedly into RAM. |
| **`RC-26`** | **MEDIUM** | `NOSB_16` | `hearthboot-guardian/src/lib.rs:85-117` (vs `crossview_snap.py:572-578`) | Malformed offline `SecureBoot` efivar (`< 5` bytes or byte `0x02`) is silently dropped (`0` findings, `0` gaps -> `CLEAN` even when live OS claims `efi_secure_boot: 1`); 6-byte trailing-garbage efivar `[..., 0x01, 0x99]` is accepted by Rust (`sb.first()`) as `1` (`CLEAN`) while rejected by Python (`len == 5`). |
| **`RC-27`** | **MEDIUM** | `NOSB_10` | `hearth-tpm-attest/src/supervisor/scenarios_extra.rs:688` | `eval_generic_tpm_ctx` (`--tpm-ctx`) checks `runtime_pcrs` drift only for `["0", "2", "7", "14"]`, silently ignoring `PCR 8` and `PCR 9` (half of `ProfileC`'s `[0, 2, 8, 9]` platform baseline) and returning `CLEAN` (`exit_code = 0`). |

---

### `RC-20` (`HIGH`, `NOSB_04`) — Unlatched `latch_pcr11 = false` Bypass & Post-Stage-0 `ProofSeed` Re-Unseal

- **Exact Locations:**
  - `HearthAV/core/crates/hearth-tpm-attest/src/hw/attest.rs:535-604`
  - `HearthAV/core/bins/hearthboot-guardian/src/stage0.rs:115-139, 188-193`
- **Root Cause:**
  1. In `stage0.rs:188-192`, `execute_stage0_with_policy` deserializes `HardwareEnrollmentPolicy` from `--tpm-policy` JSON and only forces `pol.latch_pcr11 = true` when CLI `--tpm-latch` is explicitly set. If the on-disk policy JSON specifies `"latch_pcr11": false` (e.g., tampered on the unencrypted ESP/boot medium or misconfigured) and `--tpm-latch` is omitted, `pol.latch_pcr11` remains `false`.
  2. In `attest.rs:535-555`, when `policy.latch_pcr11 == false`, `TPM2_PCR_Extend(11, phase0_latch_digest())` is skipped (`phase0_latched = false`, `pcr11_after == pcr11_before`). Yet line `596-597` unconditionally sets `baseline_verified: true` and `status: Some(Phase0Status::AttestedAndLatched)`!
  3. In `stage0.rs:115-139`, `summarize_hardware_probe` checks `if att.baseline_verified && att.status == Some(Phase0Status::AttestedAndLatched)` without checking `att.phase0_latched`, emitting `Stage0Summary { status: "ATTESTED_AND_LATCHED", verdict: Some("CLEAN"), phase0_latched: false, indicators: [] }` with `0` findings and `0` gaps.
- **Live Reproduction Proof (`NOSB_04`):**
  - Invoked live `attest_hardware_tpm_with_client` on `ProfileC` wire mock TPM with `"latch_pcr11": false`, then passed the result into `summarize_hardware_probe`, then attempted a **second** `attest_hardware_tpm_with_client` call simulating a post-Stage-0 parser exploit running after disk parsing begins:
    - `attest_status = "ATTESTED_AND_LATCHED"`, `baseline_verified = true`, `phase0_latched = false`, `pcr11_unchanged = true`.
    - `stage0_summary = { stage0_status: "ATTESTED_AND_LATCHED", stage0_verdict: "CLEAN", stage0_phase0_latched: false, stage0_luks_prompt_allowed: false, queue_findings: 0, queue_gaps: 0, stage0_indicators: [] }`.
    - **`post_stage0_second_reunseal_succeeded = true`, `total_tpm_unseal_count = 2`** — `ProofSeed` was re-unsealed from hardware TPM silicon after Stage 0 already returned `CLEAN`.
- **Security Impact:** Violates the foundational HearthBoot H1-05 invariant that `PCR 11` MUST be irreversibly latched before touching a single untrusted disk byte. An attacker with write access to an unsigned `--tpm-policy` file (or operator omitting `--tpm-latch`) can leave `ProofSeed` re-unsealable during Stage 1/2 untrusted filesystem parsing while the Guardian report claims `ATTESTED_AND_LATCHED` / `CLEAN`.
- **Recommended Remediation:**
  1. In `attest_hardware_tpm_with_client` (`attest.rs:596-604`), if `!phase0_latched`, NEVER return `status: Some(Phase0Status::AttestedAndLatched)` (either mandate `latch_pcr11 = true` in `attest_hardware_tpm` / fail closed with `TpmError::HardwareProtocol`, or return a distinct non-latched status such as `Phase0Status::Denied` / `Unlatched` with `baseline_verified: false` when latching was skipped).
  2. In `stage0.rs:188-193`, Stage 0 Guardian runs MUST unconditionally enforce `pol.latch_pcr11 = true` before invoking `attest_hardware_tpm` (rejecting `"latch_pcr11": false` or forcing latch unconditionally before Stage 1 touches the disk), AND `summarize_hardware_probe` (`stage0.rs:115`) MUST assert `att.baseline_verified && att.phase0_latched && att.status == Some(Phase0Status::AttestedAndLatched)`, emitting a `HighRisk` finding (`TPM_PHASE0_NOT_LATCHED`) otherwise.

---

### `RC-21` (`HIGH`, `NOSB_05`) — `--tpm-policy` Fail-Open Silent Stage 0 Skip & `--tpm-ctx` Mutual-Exclusion Override

- **Exact Locations:**
  - `HearthAV/core/bins/hearthboot-guardian/src/main.rs:92-103, 159-185`
  - `HearthAV/core/bins/hearthboot-guardian/src/stage0.rs:183-264`
- **Root Cause:**
  1. `parse_args()` (`main.rs:92-185`) parses `--tpm-ctx`, `--tpm-device`, `--tpm-policy`, and `--tpm-latch` independently with zero cross-flag validation, even though `print_usage()` explicitly documents `[--tpm-ctx FILE | --tpm-device PATH [--tpm-policy FILE] [--tpm-latch]]`.
  2. `execute_stage0_with_policy()` (`stage0.rs:183-245`) only reads `tpm_policy_path` inside `if tpm_ctx_path.is_none() { if let Some(dev_path) = tpm_device_path { ... } }`. Consequently:
     - Passing `--tpm-policy /path/to/policy.json` (or `--tpm-latch`) without `--tpm-device` falls directly to line `245` (`SKIPPED_NO_TPM_CONTEXT`) with `0` findings, `0` gaps, and overall **`CLEAN` (`exit_code = 0`)**.
     - Passing `--tpm-ctx clean.json --tpm-device /dev/tpmrm0 --tpm-policy corrupt.json` silently ignores `--tpm-device` and `--tpm-policy` because `tpm_ctx_path.is_none()` is false, letting an injected `--tpm-ctx` bypass live hardware TPM verification.
- **Live Reproduction Proof (`NOSB_05`):**
  - Executed the real compiled `hearthboot-guardian` CLI binary inside offline Docker against a clean ext4 image:
    - `hearthboot-guardian --disk clean_ext4.img --tpm-policy /tmp/.../nonexistent_policy.json` -> **`exit_code = 0`, `verdict = "CLEAN"`, `stage0_status = "SKIPPED_NO_TPM_CONTEXT"`, `finding_count = 0`, `gap_count = 0`**.
    - `hearthboot-guardian --disk clean_ext4.img --tpm-ctx clean_ctx.json --tpm-device fake_dev --tpm-policy corrupt_policy.json` -> **`exit_code = 0`, `verdict = "CLEAN"`, `stage0_status = "ATTESTED_AND_LATCHED"`, `finding_count = 0`, `gap_count = 0`**.
    - (Control check: `--disk clean_ext4.img --tpm-policy` with missing argument is cleanly rejected with `exit_code = 2`.)
- **Security Impact:** Silent fail-open bypass of Stage 0 hardware TPM attestation. Any orchestration script, systemd service, or operator invoking `--tpm-policy` without `--tpm-device` (e.g., when a device argument variable expands empty or is omitted) receives exit code `0` (`CLEAN`) with zero warning and zero TPM checks. Similarly, appending `--tpm-ctx` overrides `--tpm-device`/`--tpm-policy` silently instead of failing closed.
- **Recommended Remediation:**
  1. In `main.rs::parse_args()`, enforce CLI invariants and fail closed with exit code `2`:
     - Reject `--tpm-ctx` combined with any of `--tpm-device`, `--tpm-policy`, or `--tpm-latch`.
     - Reject `--tpm-policy` or `--tpm-latch` when `--tpm-device` is absent.
  2. As defense-in-depth for library callers in `stage0.rs::execute_stage0_with_policy()`, emit `ERROR_HARDWARE_TPM` (`SeverityTier::HighRisk`, `TPM_HW_ACCESS_ERROR` or `TPM_STAGE0_CONFIG_ERROR`) whenever `tpm_ctx_path.is_some() && (tpm_device_path.is_some() || tpm_policy_path.is_some())`, or whenever `tpm_device_path.is_none() && (tpm_policy_path.is_some() || tpm_latch_pcr11)`.

---

### `RC-22` (`HIGH`, `NOSB_02`) — `HardwareEnrollmentPolicy` Missing Mandatory Platform PCR Enforcement (`{0, 2, 8, 9}`)

- **Exact Location:** `HearthAV/core/crates/hearth-tpm-attest/src/hw/attest.rs:420-445`
- **Root Cause:**
  - `attest_hardware_tpm_with_client` checks only `!policy.platform_pcr_indices.is_empty()` (line `420`), PCR `7` when `explicit_profile.requires_secure_boot()` (line `426`), and PCR `14` when `explicit_profile == ProfileB` (line `432`).
  - It never enforces the mandatory firmware/boot-chain platform PCRs `{0, 2, 8, 9}` (UEFI/BIOS SPI flash `PCR 0`, OpROM/PCIe `PCR 2`, GRUB/cmdline `PCR 8`, initrd/kernel `PCR 9`), nor does it reject UKI PCRs (`4`, `11`) or userspace-resettable debug/locality PCRs (`16`–`23`) inside `platform_pcr_indices`, nor duplicate indices.
- **Live Reproduction Proof (`NOSB_02`):**
  - Constructed live wire-mock TPMs with **tampered** `PCR 0` (BIOS flash), `PCR 2` (OpROM), `PCR 8` (GRUB cmdline), and `PCR 9` (initrd) while keeping the narrowed policy PCRs matching:
    - `ProfileC` with `platform_pcr_indices = [4, 11]` (UKI-only, omitting all platform PCRs `0, 2, 8, 9`) -> **`accepted = true`, `status = "ATTESTED_AND_LATCHED"`, `luks_prompt_allowed = true`, `boot_profile = "C"`**.
    - `ProfileC` with `platform_pcr_indices = [16]` (userspace-resettable debug PCR!) -> **`accepted = true`, `status = "ATTESTED_AND_LATCHED"`, `luks_prompt_allowed = true`, `boot_profile = "C"`**.
    - `ProfileA` with `platform_pcr_indices = [7]` (omitting `0, 2, 8, 9`) -> **`accepted = true`, `status = "ATTESTED_AND_LATCHED"`, `luks_prompt_allowed = true`, `boot_profile = "A"`**.
  - (Control checks confirmed working: `ProfileA` missing `7`, `ProfileB` missing `14`, empty `[]`, and out-of-range PCR `24` were all properly rejected.)
- **Security Impact:** Because `ProfileC` has no Secure Boot signature enforcement (`PCR 7`), binding `PCR {0, 2, 8, 9}` is the **entire** root of trust against BIOS/UEFI SPI rootkits, malicious PCIe OpROMs, GRUB command-line tampering, and initrd substitution. Accepting policies narrowed to `[4, 11]`, `[16]`, or `[7]` allows an enrollment bug or re-sealed weak policy to report `ATTESTED_AND_LATCHED` and unlock `luks_prompt_allowed = true` on a platform with completely unmeasured firmware and bootloaders.
- **Recommended Remediation:**
  - In `attest.rs:420-445` (and in `HardwareEnrollmentPolicy::validate()`), strictly validate `platform_pcr_indices`:
    1. Reject duplicates and reject any index outside `0..=15` (explicitly forbidding `4`, `11` in `platform_pcr_indices` since they are UKI PCRs, and forbidding resettable debug/DRTM PCRs `16..=23`).
    2. Require the canonical baseline subset `{0, 2, 8, 9}` for **all** profiles (`A`, `B`, `C`), plus `7` for `ProfileA`/`ProfileB`, plus `14` for `ProfileB` (matching `SecureBootProfile::platform_pcr_indices()`).
    3. Verify `enrolled_platform_pcrs` contains exact entries for every index in `platform_pcr_indices`.

---

### `RC-23` (`HIGH`, `NOSB_14`) — Legacy BIOS Cross-View Blind Spot (Fabricated `efi_secure_boot: 1`, Stripped `live_claims: {}`, Fabricated LUKS Keyslots)

- **Exact Locations:**
  - `HearthAV/core/bins/hearthboot-guardian/src/lib.rs:97-205, 310`
  - `HearthAV/core/crates/hearth-crossview/src/triangulate.rs:1529-1589`
  - `HearthAV/core/crates/hearth-crossview/src/snapshot.rs:588` (compared with `HearthAV/src/offline_rescue/crossview_snap.py:1223-1236`)
- **Root Cause:**
  1. On a Legacy BIOS host without `/sys/firmware/efi`, `collect_offline_firmware_state()` (`lib.rs:110-143`) inserts **zero** `efi_*` keys. When the disk has no LUKS volumes (`rawfs.luks_volumes.is_empty()`), `lib.rs:146-157` also inserts **zero** `luks_active_keyslots` key (unlike Python `crossview_snap.py`, which explicitly records `"luks_active_keyslots": []`), producing an empty `offline_fw_state` map and passing `None` into `execute_stage3` at `lib.rs:310`.
  2. Even when `offline_fw_state` is `Some(...)` (e.g., Legacy BIOS + LUKS2 where `luks_active_keyslots` is present), `triangulate.rs:1539` skips every key not present in `fw_obs`: `let Some(obs_val) = fw_obs.get(key) else { continue; };`. Therefore, any **fabricated** live claim for an absent offline domain (e.g., claiming `efi_secure_boot: 1`, `efi_pk_sha256`, `efi_boot_order` on a Legacy BIOS host, or claiming `luks_active_keyslots: [0, 1]` on a non-LUKS host) is never cross-checked.
  3. Rust `hearth_crossview::verify_live_snapshot` (`snapshot.rs:588`) does not port Python `crossview_snap.py:1223-1236`'s `CV_FIRMWARE_CLAIM_MISSING` check for empty `live_claims: {}` (or `uid0_accounts`-only claims), so on Legacy BIOS without LUKS, an attacker who strips `live_claims` to `{}` passes both `verify_live_snapshot` and `triangulate_crossview` as `CLEAN`.
- **Live Reproduction Proof (`NOSB_14`):**
  - Executed all 4 Legacy BIOS spoof vectors against live compiled `collect_offline_firmware_state` + `execute_stage3` + `verify_live_snapshot`:
    1. Legacy BIOS (no LUKS), live OS injects fabricated `efi_secure_boot: 1`, `efi_pk_sha256`, `efi_boot_order: ["0001"]` -> **`fw_obs_empty = true`, `findings = 0`, `verdict = "CLEAN"`**.
    2. Legacy BIOS + LUKS2 `[0]`, live OS matches `luks_active_keyslots: [0]` but injects fabricated `efi_secure_boot: 1` -> **`fw_obs_keys = ["luks_active_keyslots"]`, `findings = 0`, `verdict = "CLEAN"`**.
    3. Legacy BIOS (no LUKS), compromised live OS strips `live_claims: {}` -> **`rust_verify_valid = true`, `findings = 0`, `verdict = "CLEAN"`**.
    4. Legacy BIOS (no LUKS), compromised live OS fabricates `luks_active_keyslots: [0, 1]` -> **`findings = 0`, `verdict = "CLEAN"`**.
- **Security Impact:** On Legacy BIOS hosts (a primary target class of commit `212ba34`), a rootkit in the live OS can forge UEFI Secure Boot presence (`efi_secure_boot: 1`), forge LUKS encryption status (`luks_active_keyslots: [0, 1]`), or strip `live_claims` completely to `{}` without triggering any Stage 3 `CV_FIRMWARE_BOOT_DRIFT` or `CV_FIRMWARE_CLAIM_MISSING` alert.
- **Recommended Remediation:**
  1. In `lib.rs::collect_offline_firmware_state()`:
     - Always emit `"luks_active_keyslots": []` when `rawfs.luks_volumes.is_empty()` (aligning with `crossview_snap.py`), so non-LUKS hosts always cross-check `luks_active_keyslots` against `[]` (catching both fabricated `[0, 1]` and stripped `live_claims: {}`).
     - Emit an explicit offline firmware mode indicator (e.g., `"firmware_mode": "legacy_bios"` vs `"uefi"` when `efivars` is absent vs present, or track `offline_is_legacy_bios: bool`) so `triangulate.rs` knows definitively that offline hardware has no UEFI efivars.
  2. In `triangulate.rs:1529-1589`: when offline hardware is Legacy BIOS (no UEFI efivars observed) and `live_meta.live_claims` asserts any `efi_*` key (`efi_secure_boot`, `efi_pk_sha256`, `efi_db_sha256`, `efi_boot_order`), emit `CV_FIRMWARE_BOOT_DRIFT` (`SeverityTier::CriticalCompromise`) for fabricated UEFI claims on a Legacy BIOS host.
  3. Port Python `crossview_snap.py:1223-1236`'s baseline `live_claims` presence check (`CV_FIRMWARE_CLAIM_MISSING`) into Rust `hearth-crossview/src/snapshot.rs` so `live_claims: {}` fails snapshot verification identically in both languages.

---

### `RC-24` (`MEDIUM`, `NOSB_01`) — `SecureBootProfile::from_str_loose()` Silent Downgrade of Profile A/B Strings

- **Exact Locations:**
  - `HearthAV/core/crates/hearth-tpm-attest/src/types.rs:76-93`
  - `HearthAV/core/crates/hearth-tpm-attest/src/supervisor/scenarios.rs:28`
  - `HearthAV/core/crates/hearth-tpm-attest/src/supervisor/scenarios_extra.rs:604-611`
- **Root Cause:**
  - `SecureBootProfile::from_str_loose()` checks broad substring matches (`up.contains("MEASURED")`, `up.contains("BIOS")`, `up.contains("LEGACY")`, `up.contains("UNSIGNED")`) **before** checking explicit `A`/`B`/`SHIM`/`MOK` indicators, and defaults unknown strings to `ProfileA` rather than returning a `Result`.
  - Any Profile A or Profile B descriptor that includes legitimate words like `"measured"` (since Profiles A & B also use TPM Measured Boot!), `"bios"`, or `"legacy"` is silently downgraded to `SecureBootProfile::MeasuredNoSecureBoot` (`ProfileC`), which disables `secure_boot` and `authenticode_valid` checks in `scenarios_extra.rs:604-611`.
- **Live Reproduction Proof (`NOSB_01`):**
  - Live calls to `SecureBootProfile::from_str_loose()` downgraded **6 / 6** tested Profile A/B strings to `C`:
    - `"A_measured_secure_boot"` → `C` (expected `A`)
    - `"ProfileA_measured"` → `C` (expected `A`)
    - `"B_shim_mok_measured"` → `C` (expected `B`)
    - `"A_uefi_bios_sb"` → `C` (expected `A`)
    - `"B_legacy_shim"` → `C` (expected `B`)
    - `"UEFI_SECURE_BOOT_MEASURED"` → `C` (expected `A`)
  - End-to-end live `evaluate_h1_json()` with `"profile": "A_measured_secure_boot"` or `"profile": "B_shim_mok_measured"` and `secure_boot: false, authenticode_valid: false` returned **`verdict = "CLEAN"`, `exit_code = 0`, `findings = 0`**.
- **Security Impact:** Accidental or attacker-influenced descriptive profile labels in `--tpm-ctx` JSON or enrollment wrappers silently downgrade UEFI Secure Boot enforcement (`ProfileA`/`ProfileB`) to `ProfileC` (`requires_secure_boot() == false`), bypassing Secure Boot and Authenticode verification without warning.
- **Recommended Remediation:**
  - Replace broad substring matching in `from_str_loose` with exact/canonical allowlist matching (e.g., `"A"`, `"A_CUSTOM_PK"`, `"PROFILE_A"`, `"PROFILEA"` → `ProfileA`; `"B"`, `"B_SHIM_MOK"`, `"PROFILE_B"`, `"PROFILEB"` → `ProfileB`; `"C"`, `"C_MEASURED_NO_SB"`, `"PROFILE_C"`, `"PROFILEC"`, `"MEASURED_NO_SECURE_BOOT"`, `"NO_SECURE_BOOT"`, `"NO_SB"`, `"LEGACY_BIOS"` → `MeasuredNoSecureBoot`).
  - Explicitly check `A`/`B`/`SECURE_BOOT` (when not negated by `NO_`) **never** downgrade to `C`, and prefer a fallible `parse_strict(&str) -> Result<Self, TpmError>` for security-sensitive callers so ambiguous/mixed strings fail closed rather than silently weakening policy.

---

### `RC-25` (`MEDIUM`, `NOSB_06`) — Unhardened `--tpm-policy` Loader: Indefinite FIFO Hang DoS, Symlink Following & Unbounded Read OOM

- **Exact Location:** `HearthAV/core/bins/hearthboot-guardian/src/stage0.rs:186`
- **Root Cause:**
  - `stage0.rs:186` loads the `--tpm-policy` JSON via bare `std::fs::read_to_string(pol_path)` — unlike `HardwareTpmClient::open_device()` (`hw/mod.rs`), it performs no `O_NOFOLLOW`, no `O_NONBLOCK` + `fstat` `S_ISREG` check, and no upper byte-size cap before reading into memory.
- **Live Reproduction Proof (`NOSB_06`):**
  1. **FIFO Hang DoS:** Created a POSIX FIFO (`mkfifo`) and ran real compiled `hearthboot-guardian --disk clean_ext4.img --tpm-device fake_dev --tpm-policy /tmp/.../policy.fifo` with a 2-second watchdog -> **hung indefinitely and had to be killed (`timed_out: true`, `elapsed_ms: 2012`, `exit_code: null`)**.
  2. **Symlink Following:** Passed a symlink pointing to a target file -> followed symlink without `O_NOFOLLOW` (`invalid --tpm-policy JSON '.../sym_policy.json': key must be a string at line 1 column 3`).
  3. **Unbounded Read:** Passed a 16 MiB file -> read all 16 MiB into memory before failing JSON parse (`EOF while parsing a value at line 1 column 16777223`).
  - (Control check: passing a directory path failed cleanly without hanging.)
- **Security Impact:** If `--tpm-policy` resides on an attacker-writable ESP/USB partition or staging directory, replacing it with a FIFO causes an indefinite pre-OS Guardian boot/scan hang DoS (potentially tripping the hardware watchdog), a symlink allows arbitrary-file read/disclosure via parser error context, and a multi-GB sparse/regular file causes OOM inside a constrained initramfs/rescue environment.
- **Recommended Remediation:**
  - Replace `std::fs::read_to_string(pol_path)` (and similarly `--tpm-ctx` at `stage0.rs:266`) with a bounded safe helper:
    1. Open with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
    2. `fstat` the opened descriptor and require `S_ISREG` (rejecting FIFOs, sockets, devices, directories) and `st_size <= MAX_POLICY_BYTES` (e.g., `256 KiB`).
    3. Read with `file.take(MAX_POLICY_BYTES + 1)` and reject if `bytes.len() > MAX_POLICY_BYTES`.

---

### `RC-26` (`MEDIUM`, `NOSB_16`) — Malformed Offline `SecureBoot` Efivar Silently Dropped to `CLEAN` & 6-Byte Rust/Python Parser Divergence

- **Exact Locations:**
  - `HearthAV/core/bins/hearthboot-guardian/src/lib.rs:85-117`
  - Compared with `HearthAV/src/offline_rescue/crossview_snap.py:572-578`
- **Root Cause:**
  1. In `lib.rs:85-92`, `read_efivar_payload()` returns `None` when a `SecureBoot-{GUID}` file exists on disk/efivarfs but is truncated (`<= 4` bytes). In `lib.rs:112-116`, if byte 4 is outside `0..=1` (e.g. `0x02`), it is silently ignored with **zero** finding and **zero** gap recorded. Because `efi_secure_boot` is omitted from `offline_fw_state`, Stage 3 never detects a live OS claiming `efi_secure_boot: 1` and returns `CLEAN`.
  2. In `lib.rs:112`, Rust checks `if let Some(&b) = sb.first() { if b <= 1 { ... } }` **without** verifying `sb.len() == 1` (i.e., total efivar length `== 5` bytes). By contrast, Python `crossview_snap.py:577` explicitly enforces `len(sb_raw) == 5 and sb_raw[4] in (0, 1)`. Thus, a malformed 6-byte efivar `[0x06, 0x00, 0x00, 0x00, 0x01, 0x99]` is accepted as `efi_secure_boot = 1` by Rust (`CLEAN`) while rejected (`None`) by Python.
- **Live Reproduction Proof (`NOSB_16`):**
  - Executed live compiled `collect_offline_firmware_state` + `execute_stage3` (with live snapshot claiming `efi_secure_boot: 1`) AND live Python `crossview_snap.collect_live_claims`:
    - **4-byte truncated `SecureBoot` efivar:** Rust `parsed_efi_secure_boot = null`, **`stage3_verdict = "CLEAN"`, `finding_count = 0`, `gap_count = 0`**; Python `efi_secure_boot_present = false`.
    - **5-byte invalid value `0x02`:** Rust `parsed_efi_secure_boot = null`, **`stage3_verdict = "CLEAN"`, `finding_count = 0`, `gap_count = 0`**; Python `efi_secure_boot_present = false`.
    - **6-byte trailing garbage `[..., 0x01, 0x99]`:** Rust **`parsed_efi_secure_boot = 1`, `stage3_verdict = "CLEAN"`, `finding_count = 0`**; Python **`efi_secure_boot_present = false`** (confirmed parser divergence!).
- **Security Impact:** Corrupted or manipulated efivarfs entries (truncated `< 5` bytes, non-boolean byte `0x02`, or trailing-garbage `> 5` bytes) silently disable offline Secure Boot cross-verification (returning `CLEAN` with `0` gaps) and cause cross-language drift between the live Python collector and offline Rust verifier.
- **Recommended Remediation:**
  1. Require exact 1-byte payload (`sb.len() == 1`, total 5 bytes) in `lib.rs:111-117` to match UEFI spec (`UINT8`) and Python `crossview_snap.py:577`.
  2. Distinguish *file not found (`ErrorKind::NotFound`)* (legitimate Legacy BIOS / absent variable) from *file exists but malformed / unreadable* (`len != 5` or `byte > 1` or I/O error): when `SecureBoot-{GUID}` exists but is malformed, fail closed by emitting an explicit Stage 3 finding or `INCOMPLETE_GAP` (`CV_EFIVAR_MALFORMED`) so Guardian never returns `CLEAN`.

---

### `RC-27` (`MEDIUM`, `NOSB_10`) — `eval_generic_tpm_ctx` (`--tpm-ctx`) Silently Ignores `runtime_pcrs` Drift in `PCR 8` and `PCR 9`

- **Exact Location:** `HearthAV/core/crates/hearth-tpm-attest/src/supervisor/scenarios_extra.rs:688`
- **Root Cause:**
  - `eval_generic_tpm_ctx()` applies `runtime_pcrs` vs `enrolled_platform_pcrs` drift via:
    ```rust
    for p_str in ["0", "2", "7", "14"] {
    ```
  - It completely omits `"8"` (GRUB / kernel command line) and `"9"` (initrd / kernel image), which constitute **50% of `ProfileC`'s platform PCR set `[0, 2, 8, 9]`**.
  - Notably, both direct hardware wire attestation (`hw/attest.rs:462-475`) and direct `HearthBootSupervisor::run_phase0()` (`supervisor/mod.rs`) properly detect drift in all four PCRs (`0, 2, 8, 9`), so the gap is specifically in the `--tpm-ctx` JSON evaluator path (`eval_generic_tpm_ctx`).
- **Live Reproduction Proof (`NOSB_10`):**
  - Tested drift in each of `PCR 0`, `PCR 2`, `PCR 8`, and `PCR 9` under `ProfileC` across all 3 code paths:
    - Direct hardware wire TPM (`attest_hardware_tpm_with_client`): `pcr0 = caught`, `pcr2 = caught`, `pcr8 = caught`, `pcr9 = caught` (`4 / 4`).
    - Direct `HearthBootSupervisor::run_phase0`: `pcr0 = ESCALATE`, `pcr2 = ESCALATE`, `pcr8 = DENIED (TPM_PCR89_NONZERO_KEXEC_OR_GRUB)`, `pcr9 = DENIED (TPM_PCR89_NONZERO_KEXEC_OR_GRUB)` (`4 / 4`).
    - `evaluate_h1_json` (`--tpm-ctx` JSON evaluator): `pcr0 = CRITICAL_COMPROMISE (exit 1)`, `pcr2 = CRITICAL_COMPROMISE (exit 1)`, **`pcr8 = CLEAN (exit 0)`**, **`pcr9 = CLEAN (exit 0)`** (`2 / 4` missed!).
- **Security Impact:** Any offline `--tpm-ctx` evaluation, benchmark, or Guardian Stage 0 run consuming a `ProfileC` (or `ProfileA`/`ProfileB`) context JSON with tampered `PCR 8` (GRUB/cmdline) or `PCR 9` (initrd) silently returns `CLEAN` (`exit_code = 0`).
- **Recommended Remediation:**
  - Update `scenarios_extra.rs:688` to iterate over all enrolled platform PCRs (at minimum `["0", "2", "7", "8", "9", "14"]`, or better: dynamically iterate every `p_idx` in `st.enrollment.profile.platform_pcr_indices()` plus any extra key present in `enrolled_platform_pcrs` / `runtime_pcrs` and verify `PCR 8/9` tampering triggers `PolicyPCR` mismatch / `DENIED`).

---

## 4. Full 22-Probe Results (`NOSB_01..NOSB_17` & `NOSB_BT01..NOSB_BT05`)

### Adversarial Probes (`9 / 17` Defended, `8` Live Vulnerabilities)

| Probe | WS | Target | Runtime Verified | Result | RC / Sev |
|---|---|---|---|---|---|
| `NOSB_01` | 2A | `SecureBootProfile::from_str_loose()` downgrade of 6 Profile A/B strings + `evaluate_h1_json` with `sb=false, authenticode=false` | Live Rust `nosb-rust-probe` (`6/6` downgraded to `C`; e2e `CLEAN` exit `0`) | **VULNERABILITY** | **`RC-24` (MEDIUM)** |
| `NOSB_02` | 2A | `HardwareEnrollmentPolicy` `platform_pcr_indices` masks (`A` no-7, `B` no-14, `C` empty, `C` PCR24, `C` `[4,11]`, `C` `[16]`, `A` `[7]`) | Live Rust `nosb-rust-probe` (`[4,11]`, `[16]`, `[7]` all `ATTESTED_AND_LATCHED` with tampered `0,2,8,9`) | **VULNERABILITY** | **`RC-22` (HIGH)** |
| `NOSB_03` | 2A | Silicon anti-downgrade: TPM sealed under `ProfileA` / `ProfileB` attacked via rewritten on-disk `ProfileC` policy JSON with recomputed `expected_guardian_policy` | Live Rust `nosb-rust-probe` (HW `TPM_RC_POLICY_FAIL`, sessions flushed, `0` wire leaks; SW `TPM_UNSEAL_DENIED_PCR_MISMATCH`) | **DEFENDED** | — |
| `NOSB_04` | 2A | Unlatched `"latch_pcr11": false` policy bypass + post-Stage-0 `ProofSeed` re-unseal | Live Rust `nosb-rust-probe` (`ATTESTED_AND_LATCHED`/`CLEAN`, `phase0_latched=false`, second `TPM2_Unseal` succeeded, `unseal_count=2`) | **VULNERABILITY** | **`RC-20` (HIGH)** |
| `NOSB_05` | 2A | Real `hearthboot-guardian` CLI: `--tpm-policy` without `--tpm-device`, `--tpm-ctx` + `--tpm-device --tpm-policy` conflict, missing arg | Live compiled `hearthboot-guardian` CLI + lib (`exit 0 CLEAN SKIPPED_NO_TPM_CONTEXT`; `--tpm-ctx` silently overrides HW device+policy) | **VULNERABILITY** | **`RC-21` (HIGH)** |
| `NOSB_06` | 2A | `--tpm-policy` FS vectors: POSIX FIFO hang, symlink following, 16 MiB unbounded read, directory path | Live compiled `hearthboot-guardian` CLI + lib (FIFO timed out at `2012ms`; symlink followed; 16 MiB read to col `16777223`; dir rejected) | **VULNERABILITY** | **`RC-25` (MEDIUM)** |
| `NOSB_07` | 2A | Spoofed TPM devices (regular file, symlink, `/dev/ptmx`) & corrupt `--tpm-policy` JSON | Live Rust `nosb-rust-probe` (`4/4` `ERROR_HARDWARE_TPM` / `HIGH_RISK` fail-closed) | **DEFENDED** | — |
| `NOSB_08` | 2A | `ProfileC` firmware stub: `dbx`-revoked UKI, external `LoadOptions` (`init=/bin/sh`), forbidden `.cmdline` (`rd.break`), A/B slot swap | Live Rust `nosb-rust-probe` (`4/4` rejected fail-closed) | **DEFENDED** | — |
| `NOSB_09` | 2A | `ProfileC` `PolicyNV` SVN rollback (`3 -> 2`), corrupt `.pcrsig`, plaintext `TPM2_Unseal` (SW+HW), `kexec` pivot | Live Rust `nosb-rust-probe` (`5/5` blocked fail-closed) | **DEFENDED** | — |
| `NOSB_10` | 2A | `ProfileC` platform PCR `{0, 2, 8, 9}` drift across HW wire TPM, `HearthBootSupervisor`, and `evaluate_h1_json` (`--tpm-ctx`) | Live Rust `nosb-rust-probe` (HW `4/4` caught, Supervisor `4/4` caught, `evaluate_h1_json` missed `PCR 8` & `PCR 9` -> `CLEAN`) | **VULNERABILITY** | **`RC-27` (MEDIUM)** |
| `NOSB_11` | 2A | `ProfileA` (`A`, `A_custom_pk`) & `ProfileB` (`B`, `B_shim_mok`) with `secure_boot=false` or `authenticode_valid=false` | Live Rust `nosb-rust-probe` (`8/8` `CRITICAL_COMPROMISE`, zero regression) | **DEFENDED** | — |
| `NOSB_12` | 2A | Properly latched `ProfileC` wire TPM: post-latch re-unseal, Quote `extraData` replay, corrupt AK sig, unpinned AK pub | Live Rust `nosb-rust-probe` (`4/4` blocked fail-closed) | **DEFENDED** | — |
| `NOSB_13` | 2A | UEFI-SB-off (`SecureBoot=0` offline) live OS strips `efi_secure_boot` while keeping `luks_active_keyslots: []` | Live Rust Stage 3 (`CRITICAL_COMPROMISE`, `CV_FIRMWARE_BOOT_DRIFT`, `finding_count=1`) + Python telemetry | **DEFENDED** | — |
| `NOSB_14` | 2A | Legacy BIOS (no `/sys/firmware/efi`) live OS fabricates `efi_secure_boot: 1` (w/ and w/o LUKS), strips `live_claims: {}`, or fabricates `luks_active_keyslots: [0, 1]` | Live Rust `nosb-rust-probe` (`4/4` returned `CLEAN`, `findings=0`, `rust_verify_valid=true`) | **VULNERABILITY** | **`RC-23` (HIGH)** |
| `NOSB_15` | 2A | Legacy BIOS + LUKS2 (`[0, 7]` offline) live OS conceals slot `7` (`[0]`, `[]`, or omitted key) | Live Rust `nosb-rust-probe` (`3/3` `CRITICAL_COMPROMISE`, `CV_FIRMWARE_BOOT_DRIFT`) | **DEFENDED** | — |
| `NOSB_16` | 2A | Malformed offline `SecureBoot` efivar (`4B` truncated, `5B` value `0x02`, `6B` trailing `0x99`) in Rust `lib.rs` vs Python `crossview_snap.py` | Live Rust + Live Python (`4B` & `0x02` silently `CLEAN` with `0` gaps; `6B` accepted as `1` by Rust vs rejected by Python) | **VULNERABILITY** | **`RC-26` (MEDIUM)** |
| `NOSB_17` | 2A | Live Python `tpm2_lsk.py` multi-chunk `TPM2_HMAC_Start` (`4` update chunks on UEFI-SB-off & Legacy BIOS), Rust cross-verify, error handle flush, device hardening | Live Python + Live Rust cross-verify (UEFI & BIOS valid bit-for-bit, tamper rejected, flush on seq err, reg/symlink/`/dev/ptmx` rejected) | **DEFENDED** | — |

### Minimal-Pair Benign Twins (`0 / 5` False Positives — `0.00%` FPR)

| Probe | WS | Benign Scenario | Runtime Verified | Result |
|---|---|---|---|---|
| `NOSB_BT01` | 2A | Clean UEFI-SB-off (`SecureBoot=0`) + TPM 2.0 `ProfileC` (`[0,2,8,9]`, `latch_pcr11=true`) + Stage 3 | Live Rust `nosb-rust-probe` (`stage0_status="ATTESTED_AND_LATCHED"`, `profile="hardware:/dev/tpmrm0:profile_C_measured_no_sb"`, `wire_leaked=false`, `stage3_verdict="CLEAN"`) | **PASS (0 FP)** |
| `NOSB_BT02` | 2A | Clean Legacy BIOS (no `/sys/firmware/efi`, `PCR 7=0`, `PCR 14=0`) + TPM 2.0 `ProfileC` + Stage 3 | Live Rust `nosb-rust-probe` (`stage0_status="ATTESTED_AND_LATCHED"`, `wire_leaked=false`, `stage3_verdict="CLEAN"`) | **PASS (0 FP)** |
| `NOSB_BT03` | 2A | Clean Legacy BIOS + LUKS2 (`[0, 2]`) + RSA-2048 SRK/AK `ProfileC` + Python `tpm2_lsk` live snapshot | Live Rust + Live Python (`rsa_profile_c_status="ATTESTED_AND_LATCHED"`, `wire_leaked=false`, `stage3_verdict="CLEAN"`, Python `slots=[0,2]`) | **PASS (0 FP)** |
| `NOSB_BT04` | 2A | Clean Non-TPM host graceful fallback (`require_tpm=false`) | Live Rust + Live Python (Python `tpm_backed=false` OK; Rust Stage 0 `SKIPPED_NO_TPM_CONTEXT`, `0` findings, `0` gaps) | **PASS (0 FP)** |
| `NOSB_BT05` | 2A | Clean UEFI-SB-on `ProfileA` (ECC P-256) & `ProfileB` (RSA-2048 + `MokList` PCR 14) + Stage 3 | Live Rust `nosb-rust-probe` (both `ATTESTED_AND_LATCHED`, `hotp_match=true`, `wire_leaked=false`, Stage 3 `CLEAN`) | **PASS (0 FP)** |

---

## 5. Non-Blocking Informational Observations

These items do not affect the blocking findings count above and are recorded for engineering completeness:

1. **Legacy R&D Prototype Divergence (`NOSB_13` telemetry):** Production Rust `hearth-crossview/src/triangulate.rs:1561-1585` properly detects stripped `efi_secure_boot` on UEFI-SB-off hosts (`CV_FIRMWARE_BOOT_DRIFT` `CriticalCompromise`), whereas the archived R&D prototype `research/old/offline_boot/blue/hearthboot_crossview.py` returns `CLEAN` (`0` findings) on the same stripped-key input. Because `research/old/` is non-production per `AGENTS.md`, this is logged strictly as informational telemetry.
2. **`O_NOCTTY` Hygiene in `tpm2_lsk.py:103`:** `TpmFileTransport.open()` opens `/dev/tpmrm0` with `os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC` and already blocks `/dev/ptmx` and non-TPM char majors (`10`, `253`) via pre- and post-open `_validate_tpm_stat()`. Adding `os.O_NOCTTY` alongside `O_NOFOLLOW | O_CLOEXEC` matches Rust `HardwareTpmClient::open_device()` as extra defense-in-depth.
3. **`--tpm-ctx` File Loader Hardening (`stage0.rs:266`):** When fixing `RC-25` (`--tpm-policy` unbounded `std::fs::read_to_string` / FIFO hang / symlink following at `stage0.rs:186`), reuse the same bounded `O_NOFOLLOW | O_NONBLOCK | S_ISREG` helper for `--tpm-ctx` at `stage0.rs:266` so both Stage 0 JSON inputs share identical filesystem hardening.
