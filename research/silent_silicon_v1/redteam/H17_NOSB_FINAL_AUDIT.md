# HearthAV Session 10 — Independent Red-Team Final Confirmation Audit Report (H17 / Law 5c: No-Secure-Boot Convergence Audit)

- **Target Commit:** `35b872d` (`ss10(h16): close RC-28..RC-30 (bounded Stage 3 --tpm-ctx, baseline-only malformed efivar, tokenized profile precedence)` on `research/silent-silicon-v1`)
- **Audit Branch:** `research/ss10/redteam-nosb-h17`
- **Generated (UTC):** `2026-12-27T17:53:50Z`
- **Executable Harness:** `research/silent_silicon_v1/redteam/run_rt_nosb_h17.py`
- **Machine Report:** `research/silent_silicon_v1/redteam/rt_nosb_h17_report.json`
- **H17 Law 5c Suite SHA-256:** `c04f5b52da69c9313f0ed771feaf618cacee8c1d828249f9b62b9074dcb97011`
- **Overall Verdict:** **UNCONDITIONAL `ACCEPT`** (**`3 / 3`** H15 blocking findings `RC-28..RC-30` independently verified **CLOSED** live — **`11 / 11`** No-Secure-Boot `RC-20..RC-30` CLOSED, **`30 / 30`** cumulative Session 10 RCs CLOSED; **`12 / 12`** brand-new unseen adversarial probes **DEFENDED** with **`0`** new findings; **`0 / 4` (`0.00%`)** minimal-pair benign-twin false positives; **`0 / 402`** SHA-256 overlaps across all 6 prior suites; **`0`** files modified under `HearthAV/` or `install-hearthav.sh`)

---

## 1. Executive Summary & Honest Verdict

Under Scientific Laws 4, 5, and 6 (`research/SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md`), this independent read-only Law 5c final convergence audit verified Blue-Team commit `35b872d` (`H16`) live against compiled Rust crates (`hearth-tpm-attest`, `hearthboot-guardian`, `hearth-crossview`), the real compiled `hearthboot-guardian` CLI binary inside offline read-only Docker (`hearthav-lab:phase3`, `--network none`, `/repo:ro`), and live Python offline-rescue modules (`crossview_snap.py`, `tpm2_lsk.py`).

- **Part A (Independent Live Closure Verification of `RC-28`..`RC-30`):** All **`3 / 3`** H15 blocking findings (`RC-28`, `RC-29`, `RC-30`) are independently verified **CLOSED** live on compiled `35b872d`:
  1. **`RC-28` — CLOSED:** `collect_offline_firmware_state()` (`HearthAV/core/bins/hearthboot-guardian/src/lib.rs:197-200`) now reuses `pub(crate) crate::stage0::read_bounded_stage0_json()` (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `S_ISREG`, `256 KiB` cap). Running the real compiled `hearthboot-guardian --disk clean_ext4.img --tpm-ctx <FIFO>` completes in **`443ms`** (`timed_out: false`, `exit_code: 1`, `verdict: "HIGH_RISK"`, `stage0_status: "ERROR_MALFORMED_CONTEXT"`, `TPM_CONTEXT_MALFORMED`), and both Stage 0 and Stage 3 reject FIFOs, symlinks, `300 KiB` files, and directories cleanly.
  2. **`RC-29` — CLOSED:** `execute_stage3()` (`HearthAV/core/bins/hearthboot-guardian/src/stage3.rs:157-170`) now checks `has_malformed_efivar` and `has_external_anchor` before taking the baseline-only short-circuit. Running the real compiled baseline-only `hearthboot-guardian --disk clean_ext4.img --efivars-dir <malformed_dir>` (NO `--live-snap`) returns **`exit_code: 1`, `verdict: "HIGH_RISK"`, `stage3_status: "TRIANGULATED"`, `CV_EFIVAR_MALFORMED`** across all malformed `SecureBoot` efivars (`0B`, `3B`, `5B 0xFF`, `7B` trailing zeros).
  3. **`RC-30` — CLOSED:** `normalize_profile_tokens()` + `SecureBootProfile::{parse_strict, from_str_loose}` (`HearthAV/core/crates/hearth-tpm-attest/src/types.rs:73-167`) split on all non-ASCII-alphanumeric separators and enforce explicit token/label precedence for Profile B/A (`B`, `PROFILEB`, `SHIM`, `MOK`, `PROFILE_B`, `A`, `PROFILEA`, `PROFILE_A`, `CUSTOM_PK`) before Profile C/no-SB tokens. All **`9 / 9`** H15 strings (`"C_profile_a"`, `"C_profile_b"`, `"A no_secure_boot"`, `"Profile A no_sb"`, etc.) return `parse_strict = Err`, `from_str_loose != C`, and **`CRITICAL_COMPROMISE` (`exit_code = 1`, `TPM_SECURE_BOOT_VIOLATION`)** in live `evaluate_h1_json()`.
- **Part B (16 Brand-New Unseen Generalization Probes — `12` Adversarial + `4` Minimal-Pair Benign Twins):** All **`12 / 12`** unseen adversarial generalization probes (`NOSB3_01..NOSB3_12`) are cleanly **DEFENDED** (`0` new `CRITICAL`/`HIGH`/`MEDIUM`/`LOW` vulnerabilities), and all **`4 / 4`** minimal-pair benign twins (`NOSB3_BT01..NOSB3_BT04`) pass with **`0 / 4` (`0.00%`)** false positives — including real compiled CLI baseline-only Legacy BIOS, baseline-only UEFI-SB-off (`5B SecureBoot=0`), `ProfileC` + UEFI-SB-on label variants, and end-to-end 10-chunk (`11.5 KiB`) Python `tpm2_lsk.py` Legacy BIOS snapshot verification in the compiled `hearthboot-guardian` CLI (`--require-live-snap`).

| Honest Verdict Gate Criterion | Measured Result | Threshold | Gate Status |
|---|---:|---:|:---:|
| Part A: H15 `RC-28..RC-30` independently verified **CLOSED** | **`3 / 3`** (`11 / 11` No-SB; `30 / 30` Session 10) | `3 / 3` | **PASS** |
| Part B: New `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` findings (`NOSB3_01..NOSB3_12`) | **`0`** (`12 / 12` defended) | `0` | **PASS** |
| Part B: Benign-twin false positives (`NOSB3_BT01..NOSB3_BT04`) | **`0 / 4` (`0.00%`)** | `0 / 4` | **PASS** |
| 6-Suite SHA-256 disjointness vs ALL `402` prior probes | **`0` overlaps, `0` internal duplicates** | `0` | **PASS** |
| Strict read-only invariant (`HearthAV/`, `install-hearthav.sh`) | **`0` files modified** | `0` | **PASS** |
| Rust tests / clippy / rustdoc / Python unittest / `gen_docs --check` | **All PASS (`0` warnings / `0` errors)** | All PASS | **PASS** |

Every convergence gate passes without exception. The honest verdict is **UNCONDITIONAL `ACCEPT`**.

---

## 2. Programmatic 6-Suite SHA-256 Disjointness & Offline Verification Matrix

### Programmatic 6-Suite SHA-256 Disjointness Gate (`run_rt_nosb_h17.py`)

`run_rt_nosb_h17.py` programmatically loads **all six** prior Session 10 corpora/reports (**`402`** prior probes) and asserts strict canonical SHA-256 disjointness across full-item hashes, payload-only hashes, and wave-stripped semantic payload hashes:

| Metric | Value | Requirement |
|---|---:|---|
| 1. Master corpus (`ss_master_corpus.json`) | `272` items | Baseline |
| 2. Law 4 red-team corpus (`rt_law4_report.json`) | `40` probes | Prior audit 1 |
| 3. Law 5 red-team corpus (`rt_law5_report.json`) | `30` probes | Prior audit 2 |
| 4. Law 5b red-team corpus (`rt_law5b_report.json`) | `18` probes | Prior audit 3 |
| 5. H13 No-SB red-team corpus (`rt_nosb_report.json`) | `22` probes | Prior audit 4 |
| 6. H15 No-SB Law 5b red-team corpus (`rt_nosb_law5b_report.json`) | `20` probes | Prior audit 5 |
| **Total prior probes checked (6 suites)** | **`402`** | Combined prior set |
| Brand-new H17 Law 5c probes (`NOSB3_01..NOSB3_12`, `NOSB3_BT01..NOSB3_BT04`) | **`16`** (`12` adv + `4` BT) | `>= 12` (`>= 9` adv + `>= 3` BT) |
| Full-item canonical SHA-256 overlaps vs all `402` prior items | **`0`** | Must be `0` |
| Payload-only canonical SHA-256 overlaps vs all `402` prior items | **`0`** | Must be `0` |
| Wave-stripped semantic payload overlaps vs all `402` prior items | **`0`** | Must be `0` |
| Internal duplicates (item, payload, wave-stripped) | **`0`** | Must be `0` |
| `git status --short HearthAV/ install-hearthav.sh` | **empty (`0` files touched)** | Strictly read-only |

### Offline Read-Only Workspace Verification Evidence

All Rust tests, clippy lints, rustdoc builds, compiled `hearthboot-guardian` CLI runs, and ephemeral live probe runs executed inside offline read-only Docker (`hearthav-lab:phase3`, `--network none`, `/repo:ro`, `/home/self/.cargo:/opt/cargo_ro:ro`, `CARGO_HOME=/opt/cargo_ro`, `CARGO_TARGET_DIR=/tmp/target`):

| Check | Command | Outcome |
|---|---|---|
| Rust unit/integration tests | `cargo test --offline --locked -p hearth-tpm-attest -p hearthboot-guardian -p hearth-crossview` | **PASS (`43 / 43`**: `hearth-crossview` `12/12`, `hearth-tpm-attest` `19/19`, `hearthboot-guardian` `12/12`) |
| Rust clippy (`-D warnings`) | `cargo clippy --offline --locked -p hearth-tpm-attest -p hearthboot-guardian -p hearth-crossview --all-targets -- -D warnings` | **PASS (`0` warnings)** |
| Rustdoc (`-D warnings`) | `RUSTDOCFLAGS="-D warnings" cargo doc --offline --locked --no-deps -p hearth-tpm-attest -p hearthboot-guardian -p hearth-crossview` | **PASS (`0` warnings)** |
| Python rescue unit tests | `python3 -m unittest HearthAV/tests/offline_rescue/test_crossview_snap.py HearthAV/tests/offline_rescue/test_tpm2_lsk.py` | **PASS (`20 / 20` in `0.557s`)** |
| Doc & modularity ratchet | `python3 HearthAV/tools/gen_docs.py --check` | **PASS (`7` docs up to date; `158` py modules, `24` rust members, `27` systemd units; `3,407` local markdown links, `0` broken)** |
| Live compiled Rust + CLI probe binary | Ephemeral `h17-nosb-rust-probe` (`RUSTFLAGS="-D warnings"`) linked against `/repo/HearthAV/core` + real `hearthboot-guardian` CLI inside `--network none`, `/repo:ro` Docker | **PASS (`0` warnings, `H17_RUST_PROBE_OK`, `10` Python `TPM2_SequenceUpdate` chunks / `11,543` bytes)** |

---

## 3. Part A — Independent Live Closure Verification of `RC-28`..`RC-30` (`3 / 3` CLOSED)

| RC | H15 Sev | Files Audited (`35b872d`) | Closure Status | Independent Live Verification Proof (`35b872d`) |
|---|---|---|---|---|
| **`RC-28`** | **MEDIUM** | `HearthAV/core/bins/hearthboot-guardian/src/lib.rs:195-200`, `stage0.rs:40` | **CLOSED** | `collect_offline_firmware_state()` now reads `--tpm-ctx` through `pub(crate) stage0::read_bounded_stage0_json()` (`O_NOFOLLOW \| O_NONBLOCK \| O_CLOEXEC`, `S_ISREG`, `256 KiB` cap). Real compiled CLI on `--tpm-ctx <FIFO>` finished in **`443ms`** (`timed_out=false`, `exit_code=1`, `HIGH_RISK`, `ERROR_MALFORMED_CONTEXT`, `TPM_CONTEXT_MALFORMED`); symlink (`432ms`), `300 KiB` (`433ms`), and directory (`443ms`) all exited `1` `HIGH_RISK`; direct Stage 3 `collect_offline_firmware_state()` rejected all `4/4` (`efi_secure_boot=None`, `firmware_mode="legacy_bios"`). |
| **`RC-29`** | **MEDIUM** | `HearthAV/core/bins/hearthboot-guardian/src/stage3.rs:157-170` | **CLOSED** | `execute_stage3()` checks `has_malformed_efivar` and `has_external_anchor` before short-circuiting baseline-only scans. On all 4 H15 malformed `SecureBoot` blobs (`0B`, `3B`, `5B 0xFF`, `7B` trailing zeros), both direct `execute_stage3(live=None, prev=None, require_live=false)` AND real compiled baseline-only CLI (`hearthboot-guardian --disk clean_ext4.img --efivars-dir <dir>`) returned **`exit_code=1`, `verdict="HIGH_RISK"`, `stage3_status="TRIANGULATED"`, `CV_EFIVAR_MALFORMED`**. |
| **`RC-30`** | **MEDIUM** | `HearthAV/core/crates/hearth-tpm-attest/src/types.rs:73-167` | **CLOSED** | `normalize_profile_tokens()` splits on all non-ASCII-alphanumeric characters and `from_str_loose()` enforces explicit Profile B/A token/label precedence (`B`/`PROFILEB`/`SHIM`/`MOK`/`PROFILE_B`/`A`/`PROFILEA`/`PROFILE_A`/`CUSTOM_PK`) ahead of Profile C / negated-SB checks. All **`9 / 9`** H15 strings (`"C_profile_a"`, `"C_profile_b"`, `"A no_secure_boot"`, `"Profile A no_sb"`, `"profile-a-measured"`, `"b-mok-legacy"`, `"secure-boot-bios"`, `"A_no_secure_boot"`, `"unknown_profile_xyz"`) returned `parse_strict=Err`, `from_str_loose!=C`, and **`CRITICAL_COMPROMISE` (`exit_code=1`, `TPM_SECURE_BOOT_VIOLATION`)** in live `evaluate_h1_json()`. |

---

## 4. Part B — Full 16-Probe Unseen Generalization Results (`NOSB3_01..NOSB3_12`, `NOSB3_BT01..NOSB3_BT04`)

### Adversarial Unseen Probes (`12 / 12` Defended, `0` New Vulnerabilities)

| Probe | WS | RC Family | Target & Unseen Attack Vector | Live Runtime Verified (`35b872d`) | Result |
|---|---|---|---|---|---|
| `NOSB3_01` | 2A | `RC-28` | Real CLI + Stage 0 + Stage 3 `collect_offline_firmware_state` on `--tpm-ctx` FIFO, symlink, `300 KiB`, directory, `262,145 B` (`+1B`), and raw non-UTF-8 binary | Real compiled CLI (`6/6` fast `432-453ms`, `timed_out=false`, `exit_code=1`, `HIGH_RISK`, `TPM_CONTEXT_MALFORMED`) + Stage 0 & Stage 3 (`6/6` rejected) | **DEFENDED** |
| `NOSB3_02` | 2A | `RC-28+29` | Real CLI `--tpm-ctx <symlink->FIFO>` (double trap), `--tpm-ctx <dangling_symlink>`, and baseline-only `--efivars-dir` where `SecureBoot-<GUID>` is a subdirectory (`EISDIR`) | Real compiled CLI (`3/3` fast `432-453ms`, `timed_out=false`, `exit_code=1`, `HIGH_RISK`, `TPM_CONTEXT_MALFORMED` / `CV_EFIVAR_MALFORMED`) | **DEFENDED** |
| `NOSB3_03` | 2A | `RC-29` | Real compiled baseline-only CLI (no `--live-snap`) across all 6 malformed `SecureBoot` blobs (`0B`, `3B`, `5B 0x02`, `5B 0xFF`, `6B 0x99`, `7B 0x00`) + Python `crossview_snap.py` omission parity | Real compiled CLI (`6/6` `exit_code=1`, `HIGH_RISK`, `stage3_status=TRIANGULATED`, `CV_EFIVAR_MALFORMED`) + Python (`6/6` omitted) | **DEFENDED** |
| `NOSB3_04` | 2A | `RC-29` | Real compiled baseline-only CLI `--apt-anchor-dir` without keyring, `--apt-keyring` without dir, nonexistent keyring, and corrupt keyring bytes | Real compiled CLI (`4/4` `exit_code=1`, `CRITICAL_COMPROMISE`, `stage3_status=TRIANGULATED`, `CV_DPKG_FORGERY_DETECTED`) | **DEFENDED** |
| `NOSB3_05` | 2A | `RC-30` | 10 punctuation/tab/newline/slash/dot mixed profile strings (`C/profile/a`, `C.profile.b`, `profile\tB\tno_sb`, `A\nno_secure_boot`, `C-shim-mok`, `C_custom_pk`, `profile-b-bios`, `A_no_sb`, `C_profile_a`, `Profile A no_sb`) | Live Rust `parse_strict` (`10/10 Err`), `from_str_loose` (`10/10 A/B`, never `C`), `evaluate_h1_json` (`10/10 CRITICAL_COMPROMISE`, `exit_code=1`, `TPM_SECURE_BOOT_VIOLATION`) | **DEFENDED** |
| `NOSB3_06` | 2A | `RC-30` | 10 Unicode/delimiter/edge profile strings (`Profile\u00a0A\u00a0no_sb`, `A\u200bno_secure_boot`, `c:profile:b:legacy`, `no_sb;custom_pk`, `bios\|shim\|nosb`, `unsigned(profile_a)`, `C_secure_boot`, `C_uefi_sb`, `"   "`, `""`) | Live Rust `parse_strict` (`10/10 Err`), `from_str_loose` (`10/10 A/B`, never `C`), `evaluate_h1_json` (`10/10 CRITICAL_COMPROMISE`, `exit_code=1`, `TPM_SECURE_BOOT_VIOLATION`) | **DEFENDED** |
| `NOSB3_07` | 2A | Cross-Wire | Hardware wire TPM `ProfileC` `{0,2,8,9}` intact (Legacy BIOS `PCR7=0` & UEFI-SB-off) + post-latch 2nd unseal block + individual PCR `0`, `2`, `8`, `9` tamper | Live wire TPM (`2/2` intact `ATTESTED_AND_LATCHED`, `wire_leaked=false`, post-latch 2nd denied; `4/4` tamper rejected `PolicyMismatch`, `unseal_count=0`) | **DEFENDED** |
| `NOSB3_08` | 2A | Anti-Downgrade | Silicon anti-downgrade: on-disk `HardwareEnrollmentPolicy` rewrite (`ProfileA->C`, `ProfileB->C`, `ProfileB->A`) with recomputed `expected_guardian_policy` | Live wire TPM (`3/3` rejected in silicon `TPM_RC_POLICY_FAIL`, `unseal_count=0`, `wire_leaked=false`, `0` leaked sessions) | **DEFENDED** |
| `NOSB3_09` | 2A | Wire Invariants | `ProfileC` wire TPM `TPM2_PolicyNV` UKI SVN rollback (`NV_MIN_VER=4 > uki_svn=2`), corrupted `.pcrsig` ECDSA sig, and `latch_pcr11=false` | Live wire TPM (`3/3` denied fail-closed, `unseal_counts=[0, 0, 0]`, `wire_leaked=false`, `0` leaked sessions/handles) | **DEFENDED** |
| `NOSB3_10` | 2A | Cross-Lang LSK | Multi-chunk (`10` `TPM2_SequenceUpdate` chunks, `11,543 B`) Python `tpm2_lsk.py` Legacy BIOS snapshot -> Rust `verify_live_snapshot` + real CLI on 1-byte tamper & re-signed forged EFI | Live Python + Rust + compiled CLI (valid verified `true`; 1-byte tamper `CRITICAL_COMPROMISE` `CV_SNAPSHOT_SIG_INVALID`; forged EFI `CRITICAL_COMPROMISE` `CV_FIRMWARE_BOOT_DRIFT`) | **DEFENDED** |
| `NOSB3_11` | 2A | `RC-28+29` | Compound CLI failures: `--tpm-ctx <FIFO> --efivars-dir <5B_0xFF>` AND `--tpm-ctx <300KiB> --apt-anchor-dir <dir>` (no keyring) | Real compiled CLI (`442ms` & `432ms`, `timed_out=false`, BOTH `TPM_CONTEXT_MALFORMED` + `CV_EFIVAR_MALFORMED`/`CV_DPKG_FORGERY_DETECTED` emitted simultaneously) | **DEFENDED** |
| `NOSB3_12` | 2A | `RC-28` | Exact `MAX_STAGE0_JSON_BYTES` boundary on real compiled CLI: valid `ProfileC` `--tpm-ctx` at exact `262,144 B` vs `262,145 B` (`+1` byte) | Real compiled CLI (`262,144 B` -> `exit_code=0`, `CLEAN`, `ATTESTED_AND_LATCHED`; `262,145 B` -> `exit_code=1`, `HIGH_RISK`, `TPM_CONTEXT_MALFORMED`) | **DEFENDED** |

### Minimal-Pair Benign Twins (`0 / 4` False Positives — `0.00%` FPR)

| Probe | WS | Benign Scenario | Live Runtime Verified (`35b872d`) | Result |
|---|---|---|---|---|
| `NOSB3_BT01` | 2A | Clean baseline-only Legacy BIOS real compiled CLI (`--disk clean_ext4.img --efivars-dir empty/`) | Real compiled CLI (`exit_code=0`, `verdict="CLEAN"`, `finding_count=0`, `gap_count=0`, `stage3_status="BASELINE_ONLY_NO_LIVE_SNAPSHOT"`) | **PASS (0 FP)** |
| `NOSB3_BT02` | 2A | Clean baseline-only UEFI-SB-off (`SecureBoot=0`, valid `5B`) real compiled CLI (`--disk clean_ext4.img --efivars-dir sb_off/`) | Real compiled CLI (`exit_code=0`, `verdict="CLEAN"`, `finding_count=0`, `gap_count=0`, `stage3_status="BASELINE_ONLY_NO_LIVE_SNAPSHOT"`) | **PASS (0 FP)** |
| `NOSB3_BT03` | 2A | Clean `ProfileC` (`"MeasuredNoSecureBoot"`, `"  profile_c  "`) + clean UEFI-SB-on (`"A_measured_secure_boot"`, `"B_shim_mok_measured"`) | Live Rust `parse_strict` / `from_str_loose` / `evaluate_h1_json` (`4/4` `verdict="CLEAN"`, `exit_code=0`, `findings=0`, `phase0_latched=true`) | **PASS (0 FP)** |
| `NOSB3_BT04` | 2A | Clean Legacy BIOS multi-chunk (`10` `TPM2_SequenceUpdate` chunks, `11,543 B`) Python `tpm2_lsk.py` snapshot verified end-to-end by real compiled CLI (`--require-live-snap`) | Live Python + real compiled CLI (`exit_code=0`, `verdict="CLEAN"`, `finding_count=0`, `gap_count=0`, `stage3_status="TRIANGULATED"`, `stage3_verdict="CLEAN"`) | **PASS (0 FP)** |

---

## 5. Cumulative Session 10 Red-Team Convergence Ledger

| Audit Wave | Target | Disjoint Probes | Findings Discovered | Closure Verified | Verdict |
|---|---|---:|---|---|---|
| Master Corpus (`C7`) | Baseline | `272` | — | — | `100.0%` (`0.00%` FPR) |
| `H7` (Law 4) | Phase 2 core | `40` | `RC-01..RC-13` (`13`) | — | `REJECT` |
| `H9` (Law 5) | Post-`H8` | `30` | `RC-14..RC-19` (`6`) | `13 / 13` (`RC-01..RC-13`) | `REJECT` |
| `H11` (Law 5b) | Post-`H10` | `18` | `0` | `6 / 6` (`RC-14..RC-19`, `19 / 19`) | **`ACCEPT`** |
| `H13` (No-SB Law 4) | `H12` No-SB | `22` | `RC-20..RC-27` (`8`) | — | `REJECT` |
| `H15` (No-SB Law 5b) | `H14` (`751de7b`) | `20` | `RC-28..RC-30` (`3`) | `8 / 8` (`RC-20..RC-27`, `27 / 27`) | `REJECT` |
| **`H17` (No-SB Law 5c)** | **`H16` (`35b872d`)** | **`16`** | **`0`** | **`3 / 3` (`RC-28..RC-30`; `11 / 11` No-SB; `30 / 30` total)** | **UNCONDITIONAL `ACCEPT`** |
| **Cumulative Total** | — | **`418` unique probes (`0` overlaps)** | **`30` RCs total** | **`30 / 30` CLOSED (`100%`)** | **CONVERGED** |

---

## 6. Non-Blocking Defense-in-Depth Observations (Informational Only)

None of the items below represent a security bypass or false positive on any No-Secure-Boot workflow; they are recorded purely for future maintenance polish:

1. **Baseline-Only Telemetry Cleanliness (`stage3.rs:348-355` / `triangulate.rs:1022`):** When `execute_stage3()` bypasses the baseline-only short-circuit due to `has_malformed_efivar || has_external_anchor` with `v_live == None`, `triangulate_crossview()` unconditionally appends `CV_SNAPSHOT_CHAIN_BROKEN` alongside `CV_EFIVAR_MALFORMED` or `CV_DPKG_FORGERY_DETECTED`. While fail-closed on malformed efivars and broken APT anchors, passing an explicit `require_live_continuity: bool` into `triangulate_crossview()` in a future cleanup would avoid extra `CV_SNAPSHOT_CHAIN_BROKEN` noise on malformed-efivar baseline scans and enable future pure-offline baseline scans paired with a *valid* `--apt-anchor-dir` + `--apt-keyring` without `--live-snap`.
2. **Reuse Bounded Non-Blocking File Reader Across Remaining CLI Inputs (`stage3.rs:78,135,224`, `stage4.rs:66-67`):** `stage0::read_bounded_stage0_json` is now `pub(crate)` and protects both Stage 0 and Stage 3 reads of `--tpm-policy` and `--tpm-ctx`. Extending the same `O_NOFOLLOW | O_NONBLOCK | S_ISREG` bounded-reader pattern to `--live-snap`, `--prev-baseline`, `--apt-keyring`, and `--hearth-recovery-*` would ensure uniform FIFO/symlink defense across every CLI file argument.
