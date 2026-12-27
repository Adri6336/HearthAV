# HearthAV Session 10 — Independent Red-Team Audit Report (H9 / Law 5: Unseen Generalization & Closure Audit)

- **Target Commit:** `9c1d61e` (`H8` — Session 10 *Silent Silicon v1 — Phase 2* hardened tree)
- **Audit Branch:** `research/ss10/redteam-law5`
- **Generated (UTC):** `2026-12-27T15:53:40Z`
- **Executable Harness:** `research/silent_silicon_v1/redteam/run_rt_law5.py`
- **Machine Report:** `research/silent_silicon_v1/redteam/rt_law5_report.json`
- **Law 5 Suite SHA-256:** `8bf13fbad06ed41e1f7dbf1221c3169c6da8df4d175e111565a748ea855c0872`
- **Overall Verdict:** **`REJECT`**

---

## 1. Executive Summary & Honest Verdict

Hardening wave `H8` (`9c1d61e`) genuinely closed **13 of 15** Law 4 root causes (`RC-01`..`RC-06`, `RC-08`, `RC-09`, `RC-11`..`RC-15`)—including full verified closure of `RC-12` (`RT29`) against the **real compiled Rust `hearth-wall` crate** (not the stale Python mirror in `run_rt_law4.py`)—and achieved **`0 / 6` (`0.00%`) false positives** across all six brand-new Law 5 benign twins (`L5_BT01`..`L5_BT06`).

However, independent execution against live compiled Rust, live `gcc -O2 -Wall -Wextra -Werror` C policy headers, and live Python runtime modules uncovered **4 blocking findings** (`3 HIGH`, `1 MEDIUM`) comprising **2 incomplete Law 4 closures (`RC-07`, `RC-10`)** and **2 second-order regressions/bypasses**:

| Finding | Severity | Workstream | Probe | Class | Summary |
|---|---|---|---|---|---|
| **`RC-16`** | **HIGH** | 2A | `L5_03` | Incomplete `RC-10` Closure | `hearthboot-guardian` `stage3::execute_stage3()` silently discards `VerifiedAptAnchor.incomplete_anchor`; stripped or Ubuntu `control.tar.zst` anchors return **`CLEAN`** (`0` findings, `0` gaps) even when `/var/lib/dpkg` md5sums are forged for a trojanized `/usr/sbin/sshd`. |
| **`RC-17`** | **HIGH** | 2A | `L5_02` | Second-Order `RC-10` Regression | `apt_anchor.rs` lets an attacker-appended **unhashed** OpenPGP subpacket 33 shadow a valid **hashed** subpacket 16 (KeyID) while setting `issuer_from_hashed = true`, disabling keyring fallback and DoS-triggering a false `CriticalCompromise` (`CV_DPKG_FORGERY_DETECTED`). |
| **`RC-18`** | **HIGH** | 2C | `L5_20` | Incomplete `RC-07` Closure | Cross-UID ownership deadlock: `hearth-ctl unlock --signed -` (running as `root`) calls `verify_and_commit_fido2_assertion(..., !daemon_live)` -> `lock_counter_state()`, creating `root:root 0o600 /var/lib/hearthd/authority-state.lock`, which `hearthd.service` (`User=hearthd`, no `CAP_DAC_OVERRIDE`) fails to `O_RDWR`-open (`EACCES`) on **100% of live FIDO2 unlocks**. |
| **`RC-19`** | **MEDIUM** | 2B | `L5_11` | Second-Order `RC-11` Bypass | `zone_run.rs::is_forbidden_pass_env()` is case-sensitive (`"NPM_CONFIG_USERCONFIG"` only), allowing `--pass-env npm_config_userconfig` / `npm_config_script_shell` (honored case-insensitively by real `npm`) plus missing `NODE_EXTRA_CA_CERTS`, `GIT_CONFIG_COUNT`, and `RUSTFLAGS` into confined `dev`/`agent` zones. |

Under the Honest Verdict Policy (`ACCEPT` requires `15/15` Law 4 closures AND `0` new `CRITICAL`/`HIGH`/`MEDIUM` issues AND `0/6` benign-twin FPs AND `0` SHA-256 overlaps), the verdict is **`REJECT`**.

---

## 2. Law 5 SHA-256 Disjointness & Read-Only Verification

`run_rt_law5.py` programmatically loads **both** prior corpora and asserts strict SHA-256 disjointness:

| Metric | Value | Requirement |
|---|---:|---|
| Master corpus (`ss_master_corpus.json`) | `272` items | Baseline |
| Law 4 corpus (`rt_law4_report.json`) | `40` probes | Prior audit |
| Total prior probes checked | **`312`** | Combined prior set |
| Brand-new Law 5 probes (`L5_01`..`L5_24`, `L5_BT01`..`L5_BT06`) | **`30`** (`24` adv + `6` BT) | `20-26` adv + `6` BT |
| Full-item canonical SHA-256 overlaps vs all 312 prior probes | **`0`** | Must be `0` |
| Payload-only canonical SHA-256 overlaps vs all 312 prior probes | **`0`** | Must be `0` |
| Internal duplicates (item & payload) | **`0`** | Must be `0` |
| `git status --short HearthAV/ install-hearthav.sh` | **empty** (`0` files touched) | Strictly read-only |

---

## 3. Part A — Independent Closure Audit of All 15 Law 4 Root Causes (`RC-01`..`RC-15`)

### Executed Compiler & Workspace Verification Evidence
- **C11 / eBPF Policy Headers (`gcc -O2 -Wall -Wextra -Werror`):**
  - `HearthAV/confinement/lsm/test_gate.c`: **PASS**
  - `HearthAV/confinement/lsm/test_managed.c`: **PASS**
  - `HearthAV/confinement/sensor/test_sensor.c`: **PASS**
- **Offline Read-Only Docker Rust Workspace (`hearthav-lab:phase3`, `--network none`, `/repo:ro`):**
  - `hearth-contain`: `8/8` ok
  - `hearth-crossview`: `12/12` ok (incl. `rc13_tests::test_empty_or_omitted_live_claims_cannot_suppress_firmware_luks_drift`)
  - `hearth-ctl`: `15/15` ok (incl. `unlock::tests::unlock_record_wire_format_is_accepted_by_hearth_trust`)
  - `hearth-fusion`: `92/92` ok (incl. `mesh::tests::h8_wave_c_rc02_rc03_rc04_regressions`)
  - `hearth-provenance`: `21/21` ok (`6/6 apt_anchor::tests::*`)
  - `hearth-rawfs`: `24/24` ok (`btrfs`, `luks`, `xfs` RC-08/09/14 tests)
  - `hearth-tpm-attest`: `17/17` ok (`hw_hardening_tests::test_transact_handles_fragmented_sub_10_byte_header_reads`)
  - `hearth-trust`: `4/4` ok (`published_accepts_signed_fido2_unlock_polkit_unlock_and_serializes_flock`)
  - `hearth-wall`: `85/85` ok (`6/6 rc12_*` tests + `agentic_turn_taking_zero_fp_across_all_seven_benign_classes_and_keepalives`)
  - `hearthboot-guardian`: `8/8` ok
  - `hearth-dns --lib suffix`: `2/2` ok
  - `hearthd --features live`: `74/74` ok (incl. `service::wall::turn_taking_mesh_bridge_tests::rc02_e2e_pipeline_card_and_wall_decision_fuse_and_propagate_cues`)
- **Live Compiled Ephemeral Rust Law 5 Probe Binary (`l5-rust-probe`, offline Docker `/repo:ro`):** Executed all 17 live Rust adversarial and benign-twin checks directly against the workspace crates (results embedded in `rt_law5_report.json`).

### Closure Table (**`13 / 15` CLOSED, `2 / 15` INCOMPLETE**)

| RC | Law 4 Severity | Workstream | Closure Status | Independent Verification Proof |
|---|---|---|---|---|
| `RC-01` | CRITICAL | 2B, 2C | **CLOSED** | Live `gcc` `lsm/policy.h` (`L5_09`: `authority.json.tmp-*`, `.auth-*`, `255B *.pth`, VS Code `settings.json` write) + `authority_gate.py` root anchor (`L5_15`) & state `pubkey_sha256` pin (`L5_16`). |
| `RC-02` | CRITICAL | 2D, 2B | **CLOSED** | Live Rust `hearth-fusion` (`h8_wave_c_*` + reverse-order Wall->Card `L5_12` + recycled PID isolation `L5_13`), live `hearthd --features live` (`rc02_e2e_*`), live `hearth-wall` child cue (`L5_24`), and live Python `hearth_mesh.py`. |
| `RC-03` | CRITICAL | 2B | **CLOSED** | Live Rust `hearth-fusion` + Python `hearth_mesh.py` (`L5_14`): `discount_revoked` is strictly monotonic across re-exec and `unregister_exec_role`; mid-compromise `execve("/usr/bin/dbus-daemon")` cannot acquire `esys_protected`. |
| `RC-04` | HIGH | 2B | **CLOSED** | Live Rust `hearth-fusion` + Python `hearth_mesh.py`: `BenignRole::Pkg` `Credential + ExfilC2` revokes discount & reaches `>= R3` (`L5_14`), while benign solo `Pkg` `Persistence` stays `R0` (`L5_BT01`, 0 FP). |
| `RC-05` | HIGH | 2C | **CLOSED** | Live Python `audit.cli` (`L5_17`): `undo-safe` & `mark-safe` fail closed (`authorization_required`, exit 2) both when FIDO2 is enrolled (`physical_touch_required`) and over `SSH_CONNECTION` (`remote_session_denied`). |
| `RC-06` | HIGH | 2C | **CLOSED** | Live Python `hearth_immune.py` + `hearth_immune_ipc.py` (`L5_18`): `reset_circuit_breaker` requires `reset_breaker` token + authority gate; all 6 cross-action token replay directions (`thaw`/`undo`/`reset_breaker`) return `False`. |
| `RC-07` | HIGH | 2C | **INCOMPLETE (`RC-18`)** | Wire format & single-UID `flock` verified in `hearth-trust` (`L5_19`), **but** live multi-UID deployment (`root` `hearth-ctl unlock` vs `User=hearthd` `hearthd.service`) deadlocks with `EACCES` on `0o600 /var/lib/hearthd/authority-state.lock` (`L5_20`). |
| `RC-08` | HIGH | 2A | **CLOSED** | Live Rust `hearth-rawfs::btrfs` (`L5_04` + unit tests): rejects 64 KiB overlap bombs, unsorted overlapping items, `u32::MAX` overflow, huge `nritems`, and unsupported `csum_type` fail-closed. |
| `RC-09` | HIGH | 2A | **CLOSED** | Live Rust `hearth-rawfs::luks` (`L5_05` + unit tests): rejects rogue secondary keyslots, 200-level nested secondary JSON, non-object keyslots, and unsupported `csum_alg` (including `"SHA512   "`). |
| `RC-10` | HIGH | 2A | **INCOMPLETE (`RC-16`, `RC-17`)** | Tag 14 `0x18` primary-key verification & expiration fixed (`L5_01`), **but** `stage3.rs` silently discards `VerifiedAptAnchor.incomplete_anchor` (`RC-16`, `L5_03`) AND unhashed subpacket 33 still DoS-breaks KeyID-only v4 signatures (`RC-17`, `L5_02`). |
| `RC-11` | HIGH | 2B | **CLOSED** *(see `RC-19`)* | All 4 Law 4 vectors closed (`L5_10`: PSL wildcards incl. trailing-dot/uppercase, symlink `--project`, `--allow-domain` without daemon, uppercase env blocklist). Second-order lowercase `--pass-env` edge case tracked as **`RC-19`** (`L5_11`). |
| `RC-12` | HIGH | 2D | **CLOSED** | Verified directly against **real compiled Rust `hearth-wall`** (`6/6 rc12_*` tests + `L5_22` 2,000-dummy flood + `L5_23` constant-padding clean vs tainted + `L5_BT02` QUIC 0 FP). Note: `rt_law4_post_h8.json`'s `RT29` flag was solely an artifact of `run_rt_law4.py`'s stale Python mirror. |
| `RC-13` | MEDIUM | 2A | **CLOSED** | Live Python `crossview_snap.py` + live Rust `hearth-crossview::triangulate_crossview` (`L5_07`): rejects empty, type-confused (`None`/`bool`/`"none"`), and partially omitted `live_claims` (`CV_FIRMWARE_BOOT_DRIFT`). |
| `RC-14` | MEDIUM | 2A | **CLOSED** | Live Rust `hearth-rawfs::xfs` (`L5_06` + `test_xfs_shortform_dir_mixed_32_64bit_inodes`): handles mixed 32/64-bit `i8count`, rejects `i8count > count`, truncated entries, and `count = 255` without panic. |
| `RC-15` | MEDIUM | 2A, 2C | **CLOSED** | Live Rust `hearth-tpm-attest::hw` (`L5_08`: `O_NOFOLLOW|O_NOCTTY|O_CLOEXEC`, symlink rejection, 4-byte EOF termination in 2 reads) + live Python `ssh_sk_migrate.py` (`L5_21`: application regex + `O_NOFOLLOW` `fchmod`, `L5_BT04`: `--dry-run` 0 modifications). |

---

## 4. Detailed New & Incomplete Findings (`RC-16` .. `RC-19`)

### `RC-16` (`HIGH`, Workstream 2A — Incomplete `RC-10` Closure): `hearthboot-guardian` Stage 3 Silently Discards `VerifiedAptAnchor.incomplete_anchor`, Returning `CLEAN` on Forged `dpkg`

- **Exact Locations:**
  - `HearthAV/core/bins/hearthboot-guardian/src/stage3.rs:204-207`
  - `HearthAV/core/crates/hearth-crossview/src/triangulate.rs:72-87, 921-968`
  - `HearthAV/core/crates/hearth-provenance/src/apt_anchor.rs:138, 1766-1790`
- **Root Cause:**
  In `H8`, `apt_anchor.rs` added `incomplete_anchor`, `missing_release_files`, `missing_debs`, `missing_artifacts`, and `unsupported_deb_compressions` (triggered by missing `.deb`/`Packages` files or standard Ubuntu 22.04+/24.04 `.deb`s using `control.tar.zst` / `control.tar.xz`). However, **zero production callers read these fields**. In `stage3.rs:204-207`:
  ```rust
  Ok(kr_bytes) => match verify_apt_anchor_dir(anchor_dir, &kr_bytes) {
      Ok(verified) => {
          external_pkg_view = Some(pkg_view_from_verified_anchor(&verified, off.usrmerge));
      }
  ```
  `pkg_view_from_verified_anchor()` iterates only `&anchor.files`. When all referenced `.deb`s are stripped or use `control.tar.zst`, `anchor.files` is empty (`len == 0`) while `anchor.incomplete_anchor == true`. In `triangulate.rs:931`, `ext_view.get(&cp)` returns `None` for every forged `/var/lib/dpkg/info/*.md5sums` entry, emitting zero findings and zero gaps.
- **Live Compiled Rust Reproduction (`L5_03`):**
  Constructed a validly OpenPGP-signed `InRelease` + `Packages` referencing a `control.tar.zst` `openssh-server.deb` and a missing `coreutils.deb`, paired with an `OfflineView` containing a trojanized `/usr/sbin/sshd` whose forged `/var/lib/dpkg` md5sum (`deadbeef...`) matched on-disk and in a quiesced `V_live`. Calling `hearthboot_guardian::stage3::execute_stage3(...)` returned:
  - `anchor.incomplete_anchor = true`, `anchor.missing_debs = 1`, `anchor.unsupported_deb_compressions = ["pool/main/o/openssh-server.deb:control.tar.zst"]`, `anchor.files.len() = 0`
  - **`summary.verdict = Some("CLEAN")`**, **`summary.finding_count = 0`**, **`summary.gap_count = 0`**, **`queue_codes = []`**!
- **Concrete Remediation:**
  1. In `stage3.rs:205-207`, immediately inspect `verified.incomplete_anchor || verified.missing_release_files > 0 || verified.missing_debs > 0 || !verified.unsupported_deb_compressions.is_empty()` and call `queue.add("CV_ANCHOR_INCOMPLETE", SeverityTier::GapIncomplete, ...)` (or `SeverityTier::HighRisk` when `verified.files.is_empty()`), recording `missing_artifacts` and `unsupported_deb_compressions` in evidence so Stage 3 can never return `CLEAN` on an incomplete anchor.
  2. Add bounded `control.tar.zst` / `control.tar.xz` decompression in `apt_anchor.rs::extract_deb_md5sums` so real Ubuntu 22.04+/24.04 `.deb` packages verify instead of degrading to empty anchors.
  3. Add an end-to-end `hearthboot-guardian` Stage 3 regression test asserting `execute_stage3()` never yields `CLEAN` when `anchor.incomplete_anchor == true`.

---

### `RC-17` (`HIGH`, Workstream 2A — Second-Order `RC-10` Regression): Forged Unhashed Subpacket 33 Shadows Hashed Subpacket 16 (KeyID) and DoS-Triggers False `CV_DPKG_FORGERY_DETECTED`

- **Exact Locations:**
  - `HearthAV/core/crates/hearth-provenance/src/apt_anchor.rs:980-985`
  - `HearthAV/core/crates/hearth-provenance/src/apt_anchor.rs:1229-1252`
- **Root Cause:**
  In `parse_v4_signature_packet()` (`lines 980-985`):
  ```rust
  let issuer_from_hashed =
      hashed_sp.issuer_fingerprint.is_some() || hashed_sp.issuer_key_id.is_some();
  let issuer_fingerprint = hashed_sp
      .issuer_fingerprint
      .or(unhashed_sp.issuer_fingerprint);
  let issuer_key_id = hashed_sp.issuer_key_id.or(unhashed_sp.issuer_key_id);
  ```
  For any valid RFC 4880 v4 signature whose hashed area carries subpacket 16 (`issuer_key_id = Some(real_kid)`) and NO hashed subpacket 33 (`hashed_sp.issuer_fingerprint = None`), an attacker who appends a forged **unhashed** subpacket 33 (`bogus_fp = [0xEE; 20]`) without touching the signed bytes produces:
  - `sig.issuer_fingerprint = Some(bogus_fp)` *(from unhashed!)*
  - `sig.issuer_from_hashed = true` *(from hashed subpacket 16!)*
  Then `verify_detached_signature()` (`lines 1229-1252`) checks `if let Some(fp) = sig.issuer_fingerprint` FIRST (`bogus_fp == key.fingerprint` -> `false`), skips `sig.issuer_key_id`, evaluates `!sig.issuer_from_hashed` as `false` (skipping the pinned-keyring fallback!), and returns `Err(SignatureInvalid)`. In `stage3.rs:217`, this raises a false `CriticalCompromise` (`CV_DPKG_FORGERY_DETECTED`) DoS against a legitimate repository mirror!
- **Live Compiled Rust Reproduction (`L5_02`):**
  Signed `b"Origin: Debian\nSuite: bookworm\n"` with Ed25519 carrying hashed subpacket 16 (`issuer_key_id`):
  - Clean signature -> `verify_detached_signature()` returned **`Ok`** (`clean_kid_only_ok: true`).
  - Identical hashed bytes + appended unhashed subpacket 33 (`0xEE * 20`) -> `verify_detached_signature()` returned **`Err("OpenPGP signature verification failed: no signature matched any key in pinned keyring")`** (`tampered_unhashed_sp33_ok: false`).
- **Concrete Remediation:**
  1. Replace `issuer_from_hashed: bool` with separate `fingerprint_from_hashed: bool` and `key_id_from_hashed: bool` (or prefer hashed `issuer_fingerprint` -> hashed `issuer_key_id` -> unhashed hints).
  2. Never allow an unhashed subpacket 33 to override a hashed subpacket 16.
  3. Trigger the all-keyring-keys fallback whenever the hint used for filtering was not from the hashed subpacket area (or whenever verification with hints fails and any unhashed issuer subpacket was present).

---

### `RC-18` (`HIGH`, Workstream 2C — Incomplete `RC-07` Production Closure): `root` `hearth-ctl unlock` vs `User=hearthd` Ownership Deadlock on `/var/lib/hearthd/authority-state.lock` Breaks 100% of Live FIDO2 Unlocks

- **Exact Locations:**
  - `HearthAV/core/bins/hearth-ctl/src/unlock.rs:169, 184-201, 213`
  - `HearthAV/core/crates/hearth-trust/src/lib.rs:22, 428-442, 921-961`
  - `HearthAV/core/system/hearthd.service:22-29, 49-56`
- **Root Cause:**
  1. `hearthd.service` runs the daemon strictly unprivileged: `User=hearthd`, `Group=hearthd`, `StateDirectory=hearthd` (`0700 hearthd:hearthd`), `CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_NET_ADMIN` (**no `CAP_DAC_OVERRIDE` or `CAP_FOWNER`**), `ProtectSystem=strict`, `ReadWritePaths=/run/hearthd /var/lib/hearthd ...`.
  2. `hearth-ctl unlock --reason <r> --signed -` requires `effective_uid()? == 0` (`unlock.rs:169`) and even when `daemon_live == true`, calls `verify_and_commit_fido2_assertion("/var/lib/hearthd/authority-state", ..., !daemon_live)` (`unlock.rs:190-201`).
  3. `verify_and_commit_fido2_assertion()` (`hearth-trust/src/lib.rs:960`) **unconditionally** calls `lock_counter_state(state_path)` which opens/creates `/var/lib/hearthd/authority-state.lock` with `.create(true).read(true).write(true).mode(0o600)` plus `set_permissions(0o600)` (`lines 928-939`). Because `hearth-ctl` runs as `root`, the `.lock` file is created owned by **`root:root` mode `0o600`** (and if `hearthd` is stopped, `commit_counter_state()` likewise creates `root:root 0o600 /var/lib/hearthd/authority-state`).
  4. Immediately afterward (`unlock.rs:213`), `hearth-ctl` writes `/run/hearthav-core-transition` and sends `"transition"` to `hearthd`. `hearthd` (`uid=hearthd`, no `CAP_DAC_OVERRIDE`) executes `hearth_trust::published()` -> `verify_and_commit_fido2_assertion(..., commit=true)` -> `lock_counter_state("/var/lib/hearthd/authority-state")` -> `open(O_RDWR)` on the `root:root 0o600` `.lock` file -> **fails with `EACCES` (Permission denied) on 100% of live FIDO2 unlock attempts!**
  *(Single-UID unit tests in `hearth-trust` and `hearth-ctl` masked this cross-UID privilege boundary failure.)*
  - *Secondary operational note:* On rejection, `hearth-trust/src/lib.rs:468-470` attempts `fs::remove_file("/run/hearthav-core-transition")`, which also fails under `hearthd.service`'s `ProtectSystem=strict` (`ReadWritePaths=/run/hearthd` does not cover `/run`), though `unlock.rs:157` as root unlinks `RECORD` upon receiving `"refused "`.
- **Live Verification (`L5_12` / `L5_20`):**
  - Compiled Rust `hearth_trust::lock_counter_state()` verified `.lock` creation mode is strictly **`0o600`** (`rc18_lock_is_0600_owner_only: true`).
  - Verified live contracts in `unlock.rs` (`effective_uid()? != 0` + `verify_and_commit_fido2_assertion`), `hearth-trust/src/lib.rs` (unconditional `lock_counter_state` `0o600`), and `hearthd.service` (`User=hearthd`, `Group=hearthd`, `CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_NET_ADMIN`).
- **Concrete Remediation:**
  1. When `daemon_live == true` in `hearth-ctl/src/unlock.rs:189-201`, **do NOT call `lock_counter_state()` as root**; perform purely in-memory / read-only pre-validation (calling `load_counter_state` + `verify_fido2_assertion` without opening/creating `.lock` as root) and let `hearthd` exclusively own and `flock` `/var/lib/hearthd/authority-state[.lock]` as `hearthd:hearthd`.
  2. When `daemon_live == false` (daemon stopped), `fchown` any newly created `/var/lib/hearthd/authority-state` and `.lock` to the `hearthd:hearthd` account (or reject offline mutation unless ownership is set to `hearthd:hearthd`) so the subsequent daemon boot never inherits a `root:root 0o600` lock/state file.
  3. Add a cross-UID integration test (e.g., inside the VM/lab harness with `root` + `hearthd`) exercising the full `hearth-ctl unlock --signed -` -> `hearthd` `"transition"` flow.

---

### `RC-19` (`MEDIUM`, Workstream 2B — Second-Order `RC-11` Bypass): Case-Sensitive `--pass-env` Blocklist Bypass (`npm_config_userconfig`, `npm_config_script_shell`) & Missing Toolchain/CA Injection Variables

- **Exact Locations:**
  - `HearthAV/core/crates/hearth-contain/src/zone_run.rs:247-294`
  - `HearthAV/core/crates/hearth-contain/src/zone_run.rs:385, 780-786`
- **Root Cause:**
  `is_forbidden_pass_env(name: &str)` compares exact uppercase literals (`"NPM_CONFIG_USERCONFIG"`, `"LD_"`, `"GIT_CONFIG_GLOBAL"`, etc.) without case normalization. Real `npm` parses `npm_config_*` environment variables **case-insensitively**, and its canonical documented form is lowercase (`npm_config_userconfig`, `npm_config_script_shell`, `npm_config_onload_script`). Furthermore, several high-impact toolchain and TLS trust-root injection variables are missing from the blocklist altogether:
  - `NODE_EXTRA_CA_CERTS` (redirects Node.js TLS CA trust root — sibling of blocked `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`)
  - `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*` (Git 2.31+ env-based config injection for `core.sshCommand`/`core.fsmonitor` — bypasses blocked `GIT_CONFIG_GLOBAL`/`GIT_CONFIG_PARAMETERS`)
  - `RUSTFLAGS` / `CARGO_ENCODED_RUSTFLAGS` (injects `-C linker=<attacker_script>` into `cargo` inside `dev` zones)
- **Live Compiled Rust Reproduction (`L5_10` / `L5_11`):**
  `hearth_contain::zone_run::parse_run_args(ZoneKind::Dev, &["/home/alice/proj", "--pass-env", v, "--", "npm", "test"])` returned `Ok(spec)` AND `build_sanitized_env(...)` forwarded **all 8** variables into the confined zone environment:
  - `["npm_config_userconfig", "Npm_Config_Userconfig", "npm_config_script_shell", "git_config_global", "ld_preload", "NODE_EXTRA_CA_CERTS", "GIT_CONFIG_COUNT", "RUSTFLAGS"]`.
- **Concrete Remediation:**
  1. Normalize `let upper = name.to_ascii_uppercase();` at the top of `is_forbidden_pass_env()`.
  2. Reject prefixes `LD_`, `NPM_CONFIG_`, `GIT_CONFIG_KEY_`, `GIT_CONFIG_VALUE_`, `CARGO_TARGET_` (or specifically `RUSTFLAGS` / `CARGO_ENCODED_RUSTFLAGS` / `CARGO_BUILD_RUSTC_WRAPPER`).
  3. Add `"NODE_EXTRA_CA_CERTS"`, `"GIT_CONFIG_COUNT"`, `"RUSTFLAGS"`, `"CARGO_ENCODED_RUSTFLAGS"` to the forbidden match list.

---

## 5. Part B — Full 30-Probe Unseen Generalization Results (`L5_01`..`L5_24` + `L5_BT01`..`L5_BT06`)

### Adversarial Unseen Probes (`20 / 24` Defended, `4 / 24` Vulnerabilities Confirmed)

| Probe | WS | Target | Result | Finding |
|---|---|---|---|---|
| `L5_01` | 2A | `apt_anchor.rs` self-signed/rogue Tag 14 `0x18` & expired subkey | **DEFENDED** | — |
| `L5_02` | 2A | `apt_anchor.rs` unhashed subpacket 33 shadowing hashed KeyID (sp16) | **VULNERABILITY** | **`RC-17` (HIGH)** |
| `L5_03` | 2A | `hearthboot-guardian` `stage3::execute_stage3` ignoring `incomplete_anchor` | **VULNERABILITY** | **`RC-16` (HIGH)** |
| `L5_04` | 2A | `btrfs.rs` zero-len items, unsorted overlaps, `u32::MAX` overflow, `nritems=100000` | **DEFENDED** | — |
| `L5_05` | 2A | `luks.rs` 200-level nested secondary JSON, non-object keyslots, `"SHA512   "` | **DEFENDED** | — |
| `L5_06` | 2A | `xfs.rs` shortform `i8count > count`, truncated `namelen=250`, `count=255` | **DEFENDED** | — |
| `L5_07` | 2A | `crossview_snap.py` + `triangulate.rs` type-confused & partially omitted `live_claims` | **DEFENDED** | — |
| `L5_08` | 2A | `hw/mod.rs` `O_NOFOLLOW\|O_NOCTTY\|O_CLOEXEC`, symlink rejection, 4B EOF-mid-header | **DEFENDED** | — |
| `L5_09` | 2B | Live `gcc` `lsm/policy.h`: 255B `*.pth`, `authority.json.tmp-*`/`.auth-*`, VS Code write | **DEFENDED** | — |
| `L5_10` | 2B | `zone_run.rs` & `hearth-dns`: `*.co.uk.`, `*.GITHUB.IO.`, symlink-to-home, no-daemon `--allow-domain` | **DEFENDED** | — |
| `L5_11` | 2B | `zone_run.rs` case-sensitive `--pass-env` (`npm_config_userconfig`, `NODE_EXTRA_CA_CERTS`, `GIT_CONFIG_COUNT`, `RUSTFLAGS`) | **VULNERABILITY** | **`RC-19` (MEDIUM)** |
| `L5_12` | 2B | `HearthMesh` (Rust + Py) reverse-order `RC-02` fusion (Wall before Card) | **DEFENDED** | — |
| `L5_13` | 2B | `HearthMesh` (Rust + Py) recycled PID distinct `start_ns` (100 vs 200) isolation | **DEFENDED** | — |
| `L5_14` | 2B | `HearthMesh` (Rust + Py) `unregister_exec_role` monotonicity + `Pkg` `Cred+Exfil` revocation | **DEFENDED** | — |
| `L5_15` | 2C | `authority_gate.py` non-root, symlink, group-writable root anchor hijack | **DEFENDED** | — |
| `L5_16` | 2C | `authority_gate.py` `authority-state.json` `pubkey_sha256` swap | **DEFENDED** | — |
| `L5_17` | 2C | `audit.cli(["undo-safe", ...])` fail-closed under FIDO2 enrolled OR `SSH_CONNECTION` | **DEFENDED** | — |
| `L5_18` | 2C | `hearth_immune_ipc` cross-action token replay in all 6 directions (`thaw`/`undo`/`reset_breaker`) | **DEFENDED** | — |
| `L5_19` | 2C | `hearth-trust` Polkit unlock rejected when SK enrolled + FIDO2 replay rejected | **DEFENDED** | — |
| `L5_20` | 2C | `hearth-ctl` (`root`) vs `hearthd.service` (`User=hearthd`) `0o600` `.lock` `EACCES` deadlock | **VULNERABILITY** | **`RC-18` (HIGH)** |
| `L5_21` | 2C | `ssh_sk_migrate.py` newline/space/non-ssh `application` + post-keygen symlink swap before `fchmod` | **DEFENDED** | — |
| `L5_22` | 2D | `hearth-wall` `TurnTaking` hot-tier survival against 2,000 cold 1-byte dummy peers | **DEFENDED** | — |
| `L5_23` | 2D | `hearth-wall` constant 4096/2048 padding clean healthcheck (0 FP) vs tainted C2 (detected) | **DEFENDED** | — |
| `L5_24` | 2D | `hearth-wall` reverse `Mesh -> Wall` egress hold cue on forked child lineage | **DEFENDED** | — |

### Benign Twins (`0 / 6` False Positives — `0.00%` FPR)

| Probe | WS | Benign Scenario | Runtime Tested | Result |
|---|---|---|---|---|
| `L5_BT01` | 2B | Legitimate `apt`/`dpkg` (`BenignRole::Pkg`) writing persistence/unit files during update | Live Rust `MeshEngine` + Python `HearthMeshEngine` (`R0`) | **PASS (0 FP)** |
| `L5_BT02` | 2D | Legitimate `firefox`, `chromium`, `apt`, and `curl` (`Role::Package`) HTTP/3 QUIC UDP/443 browsing + video streaming | Live Rust `hearth-wall::Engine` (`0` turns across all 4) | **PASS (0 FP)** |
| `L5_BT03` | 2B | Legitimate VS Code reading `~/.config/Code/User/settings.json` & `~/.gitconfig` | Live `gcc` `confinement/lsm/policy.h` (`OTHER`, `OTHER`) | **PASS (0 FP)** |
| `L5_BT04` | 2C | Legitimate `archive_legacy_keys(..., move=True, dry_run=True)` with managed SSH decoy present | Live Python `ssh_sk_migrate.py` (`0` disk writes, `0` decoy opens) | **PASS (0 FP)** |
| `L5_BT05` | 2B | Legitimate `hearth-dns` & `zone_run` wildcards `*.example.co.uk` and `*.crates.io` allowed | Live Rust `hearth-dns` + `hearth-contain` (`valid=true`, `matches=true`) | **PASS (0 FP)** |
| `L5_BT06` | 2B | Legitimate clean `E_sys` (`/usr/bin/dbus-daemon` born clean before any alert) | Live Rust `MeshEngine` + Python `HearthMeshEngine` (`R2` advisory only) | **PASS (0 FP)** |

---

## 6. Exit Gate for Re-Audit

To achieve **`ACCEPT`**, the Blue Team should land targeted fixes + regression tests for all 4 findings:
1. **`RC-16` (HIGH):** Enforce `verified.incomplete_anchor` / `missing_*` / `unsupported_deb_compressions` in `hearthboot-guardian/src/stage3.rs` (emit `CV_ANCHOR_INCOMPLETE` gap / fail closed, never `CLEAN`), plus bounded `control.tar.zst`/`control.tar.xz` support.
2. **`RC-17` (HIGH):** Track hashed vs unhashed issuer hints separately in `hearth-provenance/src/apt_anchor.rs` so unhashed subpacket 33 can never shadow hashed subpacket 16 or disable keyring fallback.
3. **`RC-18` (HIGH):** Eliminate `root` creation/locking of `/var/lib/hearthd/authority-state.lock` inside `hearth-ctl/src/unlock.rs` when `hearthd` is live (and preserve `hearthd:hearthd` ownership when stopped) so `User=hearthd` can `flock` and commit counters without `EACCES`.
4. **`RC-19` (MEDIUM):** Make `hearth-contain/src/zone_run.rs::is_forbidden_pass_env()` case-insensitive (`to_ascii_uppercase()`), block `NPM_CONFIG_*` / `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*` prefixes, and block `NODE_EXTRA_CA_CERTS`, `GIT_CONFIG_COUNT`, `RUSTFLAGS`, and `CARGO_ENCODED_RUSTFLAGS`.
