# HearthAV Session 10 — Independent Red-Team Audit Report (H15 / Law 5b: No-Secure-Boot Confirmation & Unseen Generalization Re-Audit)

- **Target Commit:** `751de7b` (`ss10(h14): close RC-20..RC-27 across ProfileC, --tpm-policy, Stage 0/3 & Legacy BIOS cross-view` on `research/silent-silicon-v1`)
- **Audit Branch:** `research/ss10/redteam-nosb-law5b`
- **Generated (UTC):** `2026-12-27T17:33:45Z`
- **Executable Harness:** `research/silent_silicon_v1/redteam/run_rt_nosb_law5b.py`
- **Machine Report:** `research/silent_silicon_v1/redteam/rt_nosb_law5b_report.json`
- **H15 Law 5b Suite SHA-256:** `f996b5839f969c73f673b0e6fca02b0e522de1d653e530dde201e379e391db80`
- **Overall Verdict:** **`REJECT`** (`8 / 8` H13 findings `RC-20..RC-27` independently verified **CLOSED** in Part A; **`3` brand-new live-reproduced `MEDIUM` second-order findings `RC-28`, `RC-29`, `RC-30`** discovered in Part B unseen generalization probing)

---

## 1. Executive Summary & Honest Verdict

Under Scientific Laws 4, 5, and 6, this independent read-only Law 5b confirmation and unseen-generalization re-audit evaluated Blue-Team commit `751de7b` (`H14`) across live compiled Rust crates (`hearth-tpm-attest`, `hearthboot-guardian`, `hearth-crossview`), the real compiled `hearthboot-guardian` CLI binary (inside offline read-only Docker `hearthav-lab:phase3`, `--network none`, `/repo:ro`), and live Python modules (`crossview_snap.py`, `tpm2_lsk.py`).

- **Part A (Independent Live Closure Verification of `RC-20`..`RC-27`):** All **`8 / 8`** original H13 attack vectors (`RC-20` through `RC-27`) are independently verified **CLOSED** on compiled `751de7b`, all **`43 / 43`** Rust crate unit tests pass with **`0`** clippy/rustdoc warnings, **`20 / 20`** Python rescue unit tests pass, `gen_docs.py --check` passes (`0` broken links), and H13 informational item `tpm2_lsk.py:103` `O_NOCTTY` is confirmed landed.
- **Part B (20 Brand-New Unseen Generalization Probes — `15` Adversarial + `5` Benign Twins):** While **`12 / 15`** unseen adversarial probes are cleanly defended (including all `RC-20`, `RC-21`, `RC-22`, `RC-23`, and `RC-27` second-order generalizations!) and **`0 / 5` (`0.00%`)** benign twins suffer false positives, live probing uncovered **3 real, independently reproducible `MEDIUM` second-order bypasses (`RC-28`, `RC-29`, `RC-30`)** in `H14`'s fixes for `RC-25`, `RC-26`, and `RC-24`:
  1. **`RC-28` (`MEDIUM`, `NOSB2_09`) — Stage 3 `--tpm-ctx` Unhardened Re-Read (`hearthboot-guardian/src/lib.rs:197`):** Although Stage 0 (`stage0.rs:407`) now uses `read_bounded_stage0_json` for `--tpm-ctx`, `run_guardian_scan` continues after a Stage 0 error and `collect_offline_firmware_state()` re-reads `--tpm-ctx` via bare `std::fs::read(tp)`! Running the real compiled `hearthboot-guardian --disk clean_ext4.img --tpm-ctx ctx.fifo` **still hangs indefinitely** (`timed_out: true` at `2506ms`, killed), and `collect_offline_firmware_state()` still follows `--tpm-ctx` symlinks and reads 300 KiB files unboundedly into `offline_fw_state`.
  2. **`RC-29` (`MEDIUM`, `NOSB2_11`) — Baseline-Only Stage 3 Short-Circuit Silently Drops `CV_EFIVAR_MALFORMED` (`hearthboot-guardian/src/stage3.rs:158-174`):** Although `triangulate.rs:1532` checks `efi_secure_boot_malformed` outside `if v_live.is_some()`, `execute_stage3()` short-circuits at line `158` whenever `v_live = None`, `v_prev = None`, and `!require_live_snapshot`, never invoking `triangulate_crossview()`. Running `hearthboot-guardian --disk clean_ext4.img --efivars-dir malformed/` with `0B`, `3B`, `5B (0xFF)`, or `7B` trailing-zero `SecureBoot` efivars returns **`verdict = "CLEAN"`, `exit_code = 0`, `finding_count = 0`, `gap_count = 0`**!
  3. **`RC-30` (`MEDIUM`, `NOSB2_07`) — Mixed/Whitespace Profile String Downgrade to `ProfileC` (`hearth-tpm-attest/src/types.rs:119-148`, `supervisor/scenarios.rs:28`):** `SecureBootProfile::from_str_loose()` normalizes `'-'` but not whitespace `' '` and uses `starts_with("PROFILE_A")` / `starts_with("PROFILE_B")` instead of `contains(...)` / token checks, while `setup_platform_from_enrolled()` (`scenarios.rs:28`) still calls `from_str_loose` instead of `parse_strict`. Consequently, `"C_profile_a"`, `"C_profile_b"`, `"A no_secure_boot"`, and `"Profile A no_sb"` (all rejected by `parse_strict`) silently downgrade to `ProfileC` (`MeasuredNoSecureBoot`) and return **`verdict = "CLEAN"`, `exit_code = 0`** in `evaluate_h1_json()` with `secure_boot=false, authenticode_valid=false`!

| Honest Verdict Gate Criterion | Measured Result | Threshold | Gate Status |
|---|---:|---:|:---:|
| Part A: H13 `RC-20..RC-27` independently verified **CLOSED** | **`8 / 8`** | `8 / 8` | **PASS** |
| Part B: New `CRITICAL` / `HIGH` / `MEDIUM` findings (`NOSB2_01..NOSB2_15`) | **`3`** (`0 CRITICAL`, `0 HIGH`, **`3 MEDIUM`**, `0 LOW`) | `0` | **FAIL** |
| Part B: Benign-twin false positives (`NOSB2_BT01..NOSB2_BT05`) | **`0 / 5` (`0.00%`)** | `0 / 5` | **PASS** |
| SHA-256 disjointness vs ALL `5` prior suites (`382` prior probes) | **`0` overlaps, `0` internal duplicates** | `0` | **PASS** |
| Strict read-only invariant (`HearthAV/`, `install-hearthav.sh`) | **`0` files modified** | `0` | **PASS** |
| Workspace tests / clippy / rustdoc / Python unittest / `gen_docs --check` | **All PASS (`0` warnings / `0` errors)** | All PASS | **PASS** |

Because **`3` live-reproduced `MEDIUM` second-order findings (`RC-28`, `RC-29`, `RC-30`)** remain in `751de7b`, the honest verdict is **`REJECT`**. All three fixes are small, surgical, and clear (documented below); once closed, a rapid confirmation re-audit will achieve clean convergence.

---

## 2. SHA-256 Disjointness & Offline Verification Matrix

### Programmatic SHA-256 Disjointness Gate (`run_rt_nosb_law5b.py`)

`run_rt_nosb_law5b.py` programmatically loads **all five** prior Session 10 corpora/reports (`382` prior probes) and asserts strict canonical SHA-256 disjointness across full-item hashes, payload-only hashes, and wave-stripped semantic payload hashes:

| Metric | Value | Requirement |
|---|---:|---|
| Master corpus (`ss_master_corpus.json`) | `272` items | Baseline |
| Law 4 red-team corpus (`rt_law4_report.json`) | `40` probes | Prior audit 1 |
| Law 5 red-team corpus (`rt_law5_report.json`) | `30` probes | Prior audit 2 |
| Law 5b red-team corpus (`rt_law5b_report.json`) | `18` probes | Prior audit 3 |
| H13 No-SB red-team corpus (`rt_nosb_report.json`) | `22` probes | Prior audit 4 |
| **Total prior probes checked** | **`382`** | Combined prior set |
| Brand-new H15 Law 5b probes (`NOSB2_01..NOSB2_15`, `NOSB2_BT01..NOSB2_BT05`) | **`20`** (`15` adv + `5` BT) | `>= 16` (`>= 12` adv + `>= 4` BT) |
| Full-item canonical SHA-256 overlaps vs all `382` prior items | **`0`** | Must be `0` |
| Payload-only canonical SHA-256 overlaps vs all `382` prior items | **`0`** | Must be `0` |
| Wave-stripped semantic payload overlaps vs all `382` prior items | **`0`** | Must be `0` |
| Internal duplicates (item, payload, wave-stripped) | **`0`** | Must be `0` |
| `git status --short HearthAV/ install-hearthav.sh` | **empty (`0` files touched)** | Strictly read-only |

### Offline Read-Only Workspace Verification Evidence

All Rust tests, clippy lints, rustdoc builds, compiled `hearthboot-guardian` CLI runs, and ephemeral live probe runs executed inside offline read-only Docker (`hearthav-lab:phase3`, `--network none`, `/repo:ro`, `/home/self/.cargo:/opt/cargo_ro:ro`, `CARGO_HOME=/opt/cargo_ro`, `CARGO_TARGET_DIR=/tmp/target`):

| Check | Command | Outcome |
|---|---|---|
| Rust unit/integration tests | `cargo test --offline --locked -p hearth-tpm-attest -p hearthboot-guardian -p hearth-crossview` | **PASS (`43 / 43`**: `hearth-crossview` `12/12`, `hearth-tpm-attest` `19/19`, `hearthboot-guardian` `12/12`) |
| Rust clippy (`-D warnings`) | `cargo clippy --offline --locked -p hearth-tpm-attest -p hearthboot-guardian -p hearth-crossview --all-targets -- -D warnings` | **PASS (`0` warnings)** |
| Rustdoc (`-D warnings`) | `RUSTDOCFLAGS="-D warnings" cargo doc --offline --locked --no-deps -p hearth-tpm-attest -p hearthboot-guardian -p hearth-crossview` | **PASS (`0` warnings)** |
| Python rescue unit tests | `python3 -m unittest HearthAV/tests/offline_rescue/test_crossview_snap.py HearthAV/tests/offline_rescue/test_tpm2_lsk.py` | **PASS (`20 / 20` in `0.562s`)** |
| Doc & modularity ratchet | `python3 HearthAV/tools/gen_docs.py --check` | **PASS (`7` docs up to date; `158` py modules, `24` rust members, `27` systemd units; `3,407` local markdown links, `0` broken)** |
| Live compiled Rust + CLI probe binary | Ephemeral `nosb-law5b-rust-probe` linked against `/repo/HearthAV/core` + real `hearthboot-guardian` binary inside `--network none`, `/repo:ro` Docker | **EXECUTED (`0` compiler warnings, `H15_RUST_PROBE_OK`)** |

---

## 3. Part A — Independent Live Closure Verification of `RC-20`..`RC-27` (`8 / 8` CLOSED)

| RC | H13 Sev | Files Audited (`751de7b`) | Closure Status | Independent Live Verification Proof (`751de7b`) |
|---|---|---|---|---|
| **`RC-20`** | **HIGH** | `attest.rs:99-104,584-603`, `stage0.rs:180-217,334-345` | **CLOSED** | `attest_hardware_tpm_with_client` rejects `latch_pcr11=false` fail-closed before unseal (`unseal_count=0`, `"HardwareEnrollmentPolicy must set latch_pcr11=true"`); `summarize_hardware_probe` rejects `phase0_latched=false` with `DENIED_UNLATCHED` / `HIGH_RISK` / `TPM_PHASE0_NOT_LATCHED` (`luks_prompt_allowed=false`). Also holds across all `NOSB2_01` unseen tests. |
| **`RC-21`** | **HIGH** | `main.rs:163-173`, `stage0.rs:287-330` | **CLOSED** | Real compiled `hearthboot-guardian` exits `2` on `--tpm-policy` without `--tpm-device` and `--tpm-ctx` + `--tpm-device --tpm-policy`; library `execute_stage0_with_policy` returns `ERROR_HARDWARE_TPM` / `HIGH_RISK` / `TPM_STAGE0_CONFIG_ERROR`. Also holds across all `NOSB2_02` unseen combinations. |
| **`RC-22`** | **HIGH** | `attest.rs:71,98-152,488` | **CLOSED** | `HardwareEnrollmentPolicy::validate()` enforces mandatory `{0,2,8,9}` + profile PCRs `{7,14}` and rejects `[4,11]`, `[16]`, `[7]`-only, `ProfileA` no-`7`, `ProfileB` no-`14`, `[]`, and `24` (`7/7` rejected, `0` unseals). Also holds across all `NOSB2_03` and `NOSB2_04` unseen masks. |
| **`RC-23`** | **HIGH** | `lib.rs:184-193,245-250`, `snapshot.rs:588-663`, `triangulate.rs:1557-1588`, `stage3.rs:188-193,372-383` | **CLOSED** | Legacy BIOS emits `firmware_mode="legacy_bios"` and `luks_active_keyslots=[]`; all `4/4` original H13 Legacy BIOS spoof vectors return `CRITICAL_COMPROMISE` (`CV_FIRMWARE_BOOT_DRIFT` & `CV_FIRMWARE_CLAIM_MISSING`). Also holds across all `NOSB2_05` and `NOSB2_06` unseen vectors. |
| **`RC-24`** | **MEDIUM** | `types.rs:78-151` | **CLOSED** *(see `RC-30`)* | All `6/6` original H13 strings (`A_measured_secure_boot`, `ProfileA_measured`, `B_shim_mok_measured`, `A_uefi_bios_sb`, `B_legacy_shim`, `UEFI_SECURE_BOOT_MEASURED`) preserve `A`/`B` in `from_str_loose` and return `CRITICAL_COMPROMISE` (`exit_code=1`) in `evaluate_h1_json`. *(Part B unseen probing found mixed/whitespace second-order bypass `RC-30`.)* |
| **`RC-25`** | **MEDIUM** | `stage0.rs:19-78,335` | **CLOSED** *(see `RC-28`)* | `--tpm-policy` uses `read_bounded_stage0_json` (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `S_ISREG`, `256 KiB` cap): FIFO rejected in `467ms` (`timed_out=false`, exit `1`), symlink fails `ELOOP`, `16 MiB` & `300 KiB` rejected (`exceeds maximum size`), directory rejected, non-UTF-8 rejected (`NOSB2_08`). *(Part B unseen probing found Stage 3 `--tpm-ctx` re-read bypass `RC-28`.)* |
| **`RC-26`** | **MEDIUM** | `lib.rs:112-150`, `triangulate.rs:1532-1555` | **CLOSED** *(see `RC-29`)* | Malformed `4B`, `5B (0x02)`, and `6B (trailing 0x99)` `SecureBoot` efivars (plus `0B`, `3B`, `5B 0xFF`, `7B` zeros in `NOSB2_10`) set `efi_secure_boot_malformed=true`, omit `efi_secure_boot` (exact Rust/Python parity), and yield `CV_EFIVAR_MALFORMED` (`HIGH_RISK`) when `v_live=Some`. *(Part B unseen probing found baseline-only `v_live=None` short-circuit bypass `RC-29`.)* |
| **`RC-27`** | **MEDIUM** | `scenarios_extra.rs:689-706` | **CLOSED** | `ProfileC` PCR `{0,2,8,9}` drift caught `4/4` across hardware wire TPM, `HearthBootSupervisor::run_phase0`, and `evaluate_h1_json`. Also holds across all `NOSB2_12` (omitted enrolled `8`/`9` across `ProfileA`/`B`/`C`) and `NOSB2_13` unseen tests. |

---

## 4. New Blocking Second-Order Findings (`RC-28` through `RC-30`)

| Finding | Severity | Probe | Affected Files (`file:line`) | Core Second-Order Defect |
|---|---|---|---|---|
| **`RC-28`** | **MEDIUM** | `NOSB2_09` | `HearthAV/core/bins/hearthboot-guardian/src/lib.rs:196-197, 345-349` | Stage 3 `collect_offline_firmware_state()` re-reads `--tpm-ctx` via bare `std::fs::read(tp)` after Stage 0 already failed closed: real `hearthboot-guardian --disk clean.img --tpm-ctx ctx.fifo` **still hangs indefinitely**; symlinks are followed and 300 KiB files are read unboundedly into `offline_fw_state`. |
| **`RC-29`** | **MEDIUM** | `NOSB2_11` | `HearthAV/core/bins/hearthboot-guardian/src/stage3.rs:157-174` | Baseline-only `execute_stage3()` short-circuit (`raw_live_bytes.is_none() && v_prev_val.is_none() && !require_live_snapshot`) returns before `triangulate_crossview()`, silently dropping `efi_secure_boot_malformed=true` (`CV_EFIVAR_MALFORMED`) so `hearthboot-guardian --disk clean.img --efivars-dir malformed/` exits **`0` (`CLEAN`)**! |
| **`RC-30`** | **MEDIUM** | `NOSB2_07` | `HearthAV/core/crates/hearth-tpm-attest/src/types.rs:115-151`, `supervisor/scenarios.rs:28` | `SecureBootProfile::from_str_loose()` does not normalize whitespace (`' '`) and checks `starts_with("PROFILE_A"/"PROFILE_B")` instead of `contains(...)`, and `setup_platform_from_enrolled()` never calls `parse_strict()`: `"C_profile_a"`, `"C_profile_b"`, `"A no_secure_boot"`, and `"Profile A no_sb"` silently downgrade to `ProfileC` (`CLEAN`, exit `0` with `secure_boot=false, authenticode_valid=false`). |

---

### `RC-28` (`MEDIUM`, `NOSB2_09`) — Stage 3 `--tpm-ctx` Unhardened Re-Read (`lib.rs:197`) -> End-to-End CLI FIFO Hang DoS, Symlink Following & Unbounded Read

- **Exact Locations:**
  - `HearthAV/core/bins/hearthboot-guardian/src/lib.rs:196-197` (`collect_offline_firmware_state`)
  - `HearthAV/core/bins/hearthboot-guardian/src/lib.rs:272-350` (`run_guardian_scan`)
- **Root Cause:**
  1. In `H14`, Stage 0 hardened both `--tpm-policy` (`stage0.rs:335`) and `--tpm-ctx` (`stage0.rs:407`) using `read_bounded_stage0_json()` (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `S_ISREG`, `256 KiB` cap).
  2. However, `run_guardian_scan()` (`lib.rs:272-350`) continues executing Stages 1–3 after Stage 0 emits `ERROR_MALFORMED_CONTEXT` and invokes `collect_offline_firmware_state(cfg.efivars_dir.as_deref(), &rawfs_report, cfg.tpm_ctx_path.as_deref())` at `lib.rs:345-349`.
  3. At `lib.rs:196-197`, `collect_offline_firmware_state()` re-opens `tpm_ctx_path` via bare **`std::fs::read(tp)`** with zero `O_NOFOLLOW`, zero `O_NONBLOCK` / `S_ISREG`, and zero byte-size cap!
- **Live Reproduction Proof (`NOSB2_09`):**
  - Isolated `execute_stage0_with_policy()` properly returned `ERROR_MALFORMED_CONTEXT` on all three (`FIFO`, `symlink`, `300 KiB`).
  - **Full real compiled `hearthboot-guardian --disk clean_ext4.img --tpm-ctx /tmp/.../nosb2_09_ctx.fifo`** with a 2.5s watchdog:
    - **`timed_out: true, elapsed_ms: 2506, exit_code: null`** (hung indefinitely in `lib.rs:197` and had to be killed!).
  - **Direct `collect_offline_firmware_state(..., Some(&ctx_sym))`** on a symlink pointing to a JSON with `boot_state.uefi.secure_boot: true`:
    - **`lib_collect_fw_followed_symlink: true`**, returning `{"efi_pk_sha256": "aaa...", "efi_secure_boot": 1, "firmware_mode": "uefi", "luks_active_keyslots": []}`!
  - **Direct `collect_offline_firmware_state(..., Some(&ctx_300k))`** on a 300 KiB JSON file exceeding Stage 0's `256 KiB` ceiling:
    - **`lib_collect_fw_read_unbounded_300k: true`**, reading all 300 KiB into RAM and returning `{"efi_secure_boot": 1, "firmware_mode": "uefi", "luks_active_keyslots": []}`!
- **Recommended Remediation:**
  - Make `stage0::read_bounded_stage0_json` `pub(crate)` and replace `std::fs::read(tp)` at `lib.rs:197` with `crate::stage0::read_bounded_stage0_json(tp, "--tpm-ctx")` (enforcing the exact same `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `S_ISREG`, and `256 KiB` ceiling across both Stage 0 and Stage 3).

---

### `RC-29` (`MEDIUM`, `NOSB2_11`) — Baseline-Only Stage 3 Short-Circuit (`stage3.rs:158-174`) Silently Drops `CV_EFIVAR_MALFORMED` -> `CLEAN` (`exit_code = 0`)

- **Exact Locations:**
  - `HearthAV/core/bins/hearthboot-guardian/src/stage3.rs:157-174`
  - Interaction with `HearthAV/core/bins/hearthboot-guardian/src/lib.rs:112-150` and `HearthAV/core/crates/hearth-crossview/src/triangulate.rs:1532-1555`
- **Root Cause:**
  1. `H14` placed `efi_secure_boot_malformed == true` (`CV_EFIVAR_MALFORMED`, `SeverityTier::HighRisk`) in `triangulate.rs:1532-1555` *outside* `if v_live.is_some()` specifically so malformed offline efivarfs entries never attest `CLEAN` even without a live snapshot.
  2. However, `execute_stage3()` (`stage3.rs:158-174`) returns early whenever `raw_live_bytes.is_none() && v_prev_val.is_none() && !require_live_snapshot`, returning `Stage3Summary { status: "BASELINE_ONLY_NO_LIVE_SNAPSHOT", verdict: None, finding_count: 0, gap_count: 0 }` **before** calling `triangulate_crossview()` and **without** checking `offline_firmware_state["efi_secure_boot_malformed"]`!
  3. Because the default CLI invocation `hearthboot-guardian --disk IMAGE --efivars-dir PATH` (without `--live-snap`) enters this exact baseline-only branch, corrupted offline `SecureBoot` efivars produce `0` findings, `0` gaps, `verdict = "CLEAN"`, and `exit_code = 0`.
- **Live Reproduction Proof (`NOSB2_11`):**
  - Tested all 4 unseen malformed `SecureBoot` efivars (`0` bytes empty, `3` bytes truncated, `5` bytes invalid `0xFF`, `7` bytes trailing zeros `[0x06,0x00,0x00,0x00,0x01,0x00,0x00]`):
    - Direct `triangulate_crossview(None, ..., Some(&fw), true)`: **`4 / 4` caught (`HighRisk`, `CV_EFIVAR_MALFORMED`)**.
    - Live `execute_stage3(..., live_snap_path=None, prev=None, require_live=false, Some(&fw), ...)`: **`0 / 4` caught** (`status = "BASELINE_ONLY_NO_LIVE_SNAPSHOT"`, `verdict = null`, `finding_count = 0`, `queue_codes = []`).
    - Real compiled `hearthboot-guardian --disk clean_ext4.img --efivars-dir <malformed_dir>`: **`0 / 4` caught** — returned **`exit_code = 0`, `verdict = "CLEAN"`, `finding_count = 0`, `gap_count = 0`, `indicators = []`** on all 4!
- **Recommended Remediation:**
  - In `stage3.rs:157-174`, do NOT bypass malformed offline firmware validation (or external APT anchor validation): check `let fw_malformed = offline_firmware_state.is_some_and(|m| m.get("efi_secure_boot_malformed").and_then(Value::as_bool) == Some(true));` and either skip the short-circuit when `fw_malformed || apt_anchor_dir.is_some() || apt_keyring_path.is_some()` or explicitly emit `CV_EFIVAR_MALFORMED` (`SeverityTier::HighRisk`) with `verdict: Some("HIGH_RISK")` and `finding_count: 1` before returning.

---

### `RC-30` (`MEDIUM`, `NOSB2_07`) — `SecureBootProfile::from_str_loose()` (`types.rs:119-148`) & `scenarios.rs:28` Still Silently Downgrade Mixed/Whitespace Profile Strings to `ProfileC`

- **Exact Locations:**
  - `HearthAV/core/crates/hearth-tpm-attest/src/types.rs:115-151` (`SecureBootProfile::from_str_loose`)
  - `HearthAV/core/crates/hearth-tpm-attest/src/supervisor/scenarios.rs:28` (`setup_platform_from_enrolled`)
- **Root Cause:**
  1. `from_str_loose()` normalizes hyphens (`replace('-', "_")`) at `types.rs:119`, but does **not** normalize spaces (`' '`) or split into tokens, and checks `up.starts_with("PROFILE_A")` / `up.starts_with("PROFILE_B")` rather than `contains(...)` / token-level checks.
     - On `"C_profile_a"` / `"C_profile_b"`: `up = "C_PROFILE_A"` fails `starts_with("PROFILE_A")`, falls through to `up.starts_with("C_")` (line `146`), and silently returns **`MeasuredNoSecureBoot` (`ProfileC`)**!
     - On `"A no_secure_boot"` / `"Profile A no_sb"`: `up = "A NO_SECURE_BOOT"` / `"PROFILE A NO_SB"` (spaces not converted to `'_'`) fails `starts_with("A_")` and `starts_with("PROFILE_A")`, matches `negated_sb` (line `135`), and silently returns **`MeasuredNoSecureBoot` (`ProfileC`)**!
  2. Furthermore, `setup_platform_from_enrolled()` (`scenarios.rs:28`) still calls `SecureBootProfile::from_str_loose(&enrolled_cfg.profile)` — `parse_strict()` is never called by any production evaluator (`eval_generic_tpm_ctx` / `evaluate_h1_json`). Thus every contradictory string that `parse_strict()` properly rejects still reaches `from_str_loose()` and can silently downgrade `--tpm-ctx` evaluation to `ProfileC`.
- **Live Reproduction Proof (`NOSB2_07`):**
  - Executed `parse_strict`, `from_str_loose`, and live `evaluate_h1_json` (with `secure_boot: false, authenticode_valid: false`) on 9 unseen adversarial profile strings:
    - Properly defended (`5 / 9`): `"profile-a-measured"` (`A`, `CRITICAL_COMPROMISE`), `"b-mok-legacy"` (`B`, `CRITICAL_COMPROMISE`), `"secure-boot-bios"` (`A`, `CRITICAL_COMPROMISE`), `"A_no_secure_boot"` (`A`, `CRITICAL_COMPROMISE`), `"unknown_profile_xyz"` (`A`, `CRITICAL_COMPROMISE`).
    - **Silently downgraded & bypassed (`4 / 9`):**
      - `"C_profile_a"`: `parse_strict = Err`, **`from_str_loose = "C"`, `evaluate_h1_json = CLEAN (exit_code = 0, findings = 0)`**!
      - `"C_profile_b"`: `parse_strict = Err`, **`from_str_loose = "C"`, `evaluate_h1_json = CLEAN (exit_code = 0, findings = 0)`**!
      - `"A no_secure_boot"`: `parse_strict = Err`, **`from_str_loose = "C"`, `evaluate_h1_json = CLEAN (exit_code = 0, findings = 0)`**!
      - `"Profile A no_sb"`: `parse_strict = Err`, **`from_str_loose = "C"`, `evaluate_h1_json = CLEAN (exit_code = 0, findings = 0)`**!
- **Recommended Remediation:**
  1. In `types.rs:79, 119`, normalize all ASCII whitespace and hyphens into `_` (e.g., collapse sequences of `'-'`, `'_'`, and whitespace into single `'_'` tokens) and check token/substring presence for `A`/`PROFILE_A`/`PROFILEA`/`CUSTOM_PK` and `B`/`PROFILE_B`/`PROFILEB`/`SHIM`/`MOK` (e.g., `tokens.contains(&"A") || up.contains("PROFILE_A") || up.contains("PROFILEA")` and `tokens.contains(&"B") || up.contains("PROFILE_B") || up.contains("PROFILEB")`), guaranteeing NO string mentioning Profile A or Profile B can EVER resolve to `MeasuredNoSecureBoot`.
  2. In `scenarios.rs:28`, reject contradictory/ambiguous profile strings fail-closed (via `parse_strict` or an explicit ambiguity check whenever a string contains BOTH A/B tokens AND C/no-SB tokens) so `--tpm-ctx` JSON never silently weakens Secure Boot enforcement.

---

## 5. Part B — Full 20-Probe Unseen Generalization Results (`NOSB2_01..NOSB2_15`, `NOSB2_BT01..NOSB2_BT05`)

### Adversarial Unseen Probes (`12 / 15` Defended, `3` Live Second-Order Vulnerabilities)

| Probe | WS | RC Family | Target | Runtime Verified | Result | Finding / Sev |
|---|---|---|---|---|---|---|
| `NOSB2_01` | 2A | `RC-20` | Omitted `latch_pcr11` JSON defaults `true` & blocks 2nd unseal; `latch_pcr11=false` + `--tpm-latch` fails closed; direct `summarize_hardware_probe(phase0_latched=false, luks_prompt_allowed=true)` | Live Rust + CLI (`omitted_default_true=true`, `post_latch_reunseal_blocked=true`, `latch_false_unseal_count=0`, `DENIED_UNLATCHED`/`HIGH_RISK`) | **DEFENDED** | — |
| `NOSB2_02` | 2A | `RC-21` | Real CLI & lib flag matrix: `--tpm-latch` alone, `--tpm-ctx` + `--tpm-latch`, `--tpm-ctx` + `--tpm-policy`, `--tpm-ctx` + `--tpm-device` | Live compiled `hearthboot-guardian` CLI (`4/4` exit `2`) + lib (`4/4` `ERROR_HARDWARE_TPM`/`HIGH_RISK`) | **DEFENDED** | — |
| `NOSB2_03` | 2A | `RC-22` | Duplicate `[0,0,2,8,9]`, locality `[0,2,8,9,17]` / `[0,2,8,9,23]`, UKI `[0,2,4,8,9]` / `[0,2,8,9,11]` | Live Rust `validate()` + wire TPM (`5/5` rejected, `0` unseals) | **DEFENDED** | — |
| `NOSB2_04` | 2A | `RC-22` | `ProfileA` no-`2`, `ProfileB` no-`8`, `ProfileC` no-`9`, inferred `ProfileB` (`14` w/o `7`), missing `enrolled_platform_pcrs` entry (`8`) | Live Rust `validate()` + wire TPM (`5/5` rejected, `0` unseals) | **DEFENDED** | — |
| `NOSB2_05` | 2A | `RC-23` | Legacy BIOS with individually fabricated `efi_pk_sha256`, `efi_db_sha256`, `efi_boot_order`, `efi_secure_boot=0` | Live Rust `execute_stage3` (`4/4` `CRITICAL_COMPROMISE`, `CV_FIRMWARE_BOOT_DRIFT`) | **DEFENDED** | — |
| `NOSB2_06` | 2A | `RC-23` | Omitted `live_claims`, `uid0_accounts`-only, `efi_secure_boot: 2`, `luks_active_keyslots: ["0"]` in Rust `verify_live_snapshot` + `execute_stage3` (`fw_obs=None` & `Some`) + Python | Live Rust + Live Python (`4/4` `CV_FIRMWARE_CLAIM_MISSING`, `Stage3Summary.verdict` `HIGH_RISK`/`CRITICAL_COMPROMISE`, never `CLEAN`) | **DEFENDED** | — |
| `NOSB2_07` | 2A | `RC-24` | 9 mixed/hyphenated/whitespace profile strings (`profile-a-measured`, `b-mok-legacy`, `secure-boot-bios`, `A_no_secure_boot`, `C_profile_a`, `C_profile_b`, `A no_secure_boot`, `Profile A no_sb`, `unknown_profile_xyz`) | Live Rust (`4/9` downgraded to `C` and returned `CLEAN` exit `0` in `evaluate_h1_json`!) | **VULNERABILITY** | **`RC-30` (MEDIUM)** |
| `NOSB2_08` | 2A | `RC-25` | `--tpm-policy` 300 KiB regular file (`>256 KiB`), raw non-UTF-8 bytes, symlink, POSIX FIFO | Live compiled CLI + lib (`4/4` rejected immediately, `timed_out=false`, exit `1`) | **DEFENDED** | — |
| `NOSB2_09` | 2A | `RC-25` | `--tpm-ctx` POSIX FIFO, symlink, and 300 KiB regular file across Stage 0, `collect_offline_firmware_state`, and full `hearthboot-guardian` CLI | Live compiled CLI + lib (Stage 0 isolated rejected, **BUT full CLI FIFO hung at `2506ms` & `lib.rs:197` followed symlink + read 300 KiB!**) | **VULNERABILITY** | **`RC-28` (MEDIUM)** |
| `NOSB2_10` | 2A | `RC-26` | Malformed `SecureBoot` efivar `0B`, `3B`, `5B (0xFF)`, `7B` trailing zeros with `v_live=Some` in Rust + Python | Live Rust + Live Python (`4/4` `CV_EFIVAR_MALFORMED` `HIGH_RISK` + `4/4` Python omission parity) | **DEFENDED** | — |
| `NOSB2_11` | 2A | `RC-26` | Malformed `SecureBoot` efivar `0B`, `3B`, `5B (0xFF)`, `7B` trailing zeros in baseline-only Stage 3 (`v_live=None`) | Live Rust + compiled CLI (`triangulate_crossview(None)` caught `4/4`, **BUT `execute_stage3(None)` & CLI returned `CLEAN` exit `0` on `4/4`!**) | **VULNERABILITY** | **`RC-29` (MEDIUM)** |
| `NOSB2_12` | 2A | `RC-27` | `evaluate_h1_json` with drifted `runtime_pcrs["8"]` / `["9"]` when `enrolled_platform_pcrs` omits `"8"`/`"9"` across `ProfileA`, `ProfileB`, `ProfileC` | Live Rust (`6/6` `CRITICAL_COMPROMISE`, exit `1`, `TPM_PCR89_NONZERO_KEXEC_OR_GRUB`) | **DEFENDED** | — |
| `NOSB2_13` | 2A | `RC-27` | `evaluate_h1_json` platform PCR `{0,2,7}` (`A`), `{0,2,7,14}` (`B`), `{0,2}` (`C`) drift matrix | Live Rust (`9/9` `CRITICAL_COMPROMISE`, exit `1`, `TPM_FIRMWARE_PCR_DRIFT_ESCALATE`) | **DEFENDED** | — |
| `NOSB2_14` | 2A | `H13-INFO` | `tpm2_lsk.py:103` `O_NOCTTY | O_NOFOLLOW | O_CLOEXEC` live spy + FIFO/dir/reg/symlink/`/dev/ptmx` rejection + `stage0.rs` confirmation | Live Python (`O_NOCTTY` verified via `os.open` spy `0xaa102`, `5/5` bad devices rejected cleanly) | **DEFENDED** | — |
| `NOSB2_15` | 2A | `RC-23+26` | End-to-end Python `tpm2_lsk` (`TPM2_HMAC_Start`) -> Rust `verify_live_snapshot` + `execute_stage3` on Legacy BIOS forged `efi_boot_order`/`efi_pk_sha256` and `7B` malformed efivar | Live Python + Live Rust (`3/3` HMAC verified bit-for-bit, `CRITICAL_COMPROMISE`/`HIGH_RISK`) | **DEFENDED** | — |

### Minimal-Pair Benign Twins (`0 / 5` False Positives — `0.00%` FPR)

| Probe | WS | Benign Scenario | Runtime Verified | Result |
|---|---|---|---|---|
| `NOSB2_BT01` | 2A | Clean UEFI-SB-off + `ProfileC` with **omitted `latch_pcr11`** in policy JSON | Live Rust (`omitted_latch_defaulted_true=true`, `ATTESTED_AND_LATCHED`, `wire_leaked=false`, Stage 3 `CLEAN`) | **PASS (0 FP)** |
| `NOSB2_BT02` | 2A | Clean Legacy BIOS non-LUKS (`firmware_mode="legacy_bios"`, `luks_active_keyslots=[]`) end-to-end Python `tpm2_lsk` -> Rust Stage 3 | Live Python + Live Rust (`rust_verify_valid=true`, Stage 3 `CLEAN`, `0` findings, `0` gaps) | **PASS (0 FP)** |
| `NOSB2_BT03` | 2A | Clean Legacy BIOS + LUKS2 (`[0, 1]`) + `ProfileC` (ECC P-256 wire TPM + Python `tpm2_lsk` -> Rust Stage 3) | Live Python + Live Rust (`ATTESTED_AND_LATCHED`, `wire_leaked=false`, Stage 3 `CLEAN`, `0` findings, `0` gaps) | **PASS (0 FP)** |
| `NOSB2_BT04` | 2A | Clean UEFI-SB-on `"A_measured_secure_boot"` & `"B_shim_mok_measured"` (`evaluate_h1_json`) + canonical `ProfileA`/`ProfileB` wire TPM | Live Rust (both `CLEAN`, both wire TPMs `phase0_latched=true`, zero regression) | **PASS (0 FP)** |
| `NOSB2_BT05` | 2A | Clean valid `<256 KiB` `ProfileC` `--tpm-ctx` JSON on real compiled `hearthboot-guardian` CLI | Live compiled CLI (`exit_code=0`, `verdict="CLEAN"`, `stage0_status="ATTESTED_AND_LATCHED"`, `0` findings, `0` gaps) | **PASS (0 FP)** |

---

## 6. Non-Blocking Defense-in-Depth Observations (Informational Only)

1. **H13 Informational Items Confirmed Resolved (`NOSB2_14`):** `HearthAV/src/offline_rescue/tpm2_lsk.py:103` now passes `os.O_NOCTTY` alongside `O_RDWR | O_NOFOLLOW | O_CLOEXEC`, and `stage0.rs:407` uses `read_bounded_stage0_json` for `--tpm-ctx` in Stage 0 (just needing the identical helper reused at `lib.rs:197` to close `RC-28`).
2. **Additional CLI File-Input Helpers (`stage3.rs:78,135,212`, `stage4.rs:66-67`):** When exposing `read_bounded_stage0_json` as a crate-internal bounded regular-file reader to close `RC-28`, consider reusing a bounded `O_NOFOLLOW | O_NONBLOCK | S_ISREG` helper for `--live-snap`, `--prev-baseline`, `--apt-keyring`, and `--hearth-recovery-*` as well so no CLI file option can ever hang on a FIFO.
3. **Baseline-Only `--apt-anchor-dir` Guard (`stage3.rs:158`):** When updating `stage3.rs:158` to close `RC-29` (`efi_secure_boot_malformed` in baseline-only mode), also ensure supplying `--apt-anchor-dir` / `--apt-keyring` without `--live-snap` does not hit the baseline-only short-circuit and silently skip OpenPGP anchor verification.
