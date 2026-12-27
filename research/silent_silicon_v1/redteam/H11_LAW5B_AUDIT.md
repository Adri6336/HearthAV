# HearthAV Session 10 — Independent Red-Team Audit Report (H11 / Law 5b: Final Convergence & Unseen Generalization Audit)

- **Target Commit:** `58e32c0` (`H10` — Session 10 *Silent Silicon v1 — Phase 2* final convergence tree)
- **Audit Branch:** `research/ss10/redteam-law5b`
- **Generated (UTC):** `2026-12-27T16:23:38Z`
- **Executable Harness:** `research/silent_silicon_v1/redteam/run_rt_law5b.py`
- **Machine Report:** `research/silent_silicon_v1/redteam/rt_law5b_report.json`
- **Law 5b Suite SHA-256:** `37c41627fe2896a8d1dbee3efe7a50c24d22c8c8286507f71b607ad3c30e865e`
- **Overall Verdict:** **UNCONDITIONAL `ACCEPT`**

---

## 1. Executive Summary & Honest Verdict

Hardening wave `H10` (`58e32c0`) cleanly and completely closes all **4 / 4** Law 5 blocking findings (`RC-16`, `RC-17`, `RC-18`, `RC-19`), bringing cumulative Session 10 (*Silent Silicon v1 — Phase 2*) root-cause closure to **19 / 19 (`100%`)** across Law 4 (`RC-01`..`RC-15`) and Law 5 (`RC-16`..`RC-19`).

Every claim was independently verified by executing:
1. Live offline read-only Docker Rust workspace tests across all 8 affected crates (`255` tests passed, `0` failed), plus `cargo clippy --all-targets -- -D warnings` (`0` warnings) and `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` (`0` warnings) across all 4 H10-modified crates (`hearthboot-guardian`, `hearth-provenance`, `hearth-trust`, `hearth-contain`).
2. An ephemeral live-compiled Rust Law 5b probe binary (`l5b-rust-probe`) linked directly against the read-only workspace crates inside offline Docker (`hearthav-lab:phase3`, `--network none`, `/repo:ro`), including a **real multi-UID `uid=0 -> parent_uid=65534 -> child_uid=65534` (`User=hearthd` model) cross-UID unlock handoff test** proving zero `EACCES`.
3. Live `gcc -O2 -Wall -Wextra -Werror` compilation and execution of `confinement/lsm/policy.h` plus all 3 C unit test suites (`test_gate.c`, `test_managed.c`, `test_sensor.c`).
4. Live Python execution against `crossview_snap.py`, `hearth_mesh.py`, `hearth_mesh_rules.py`, `audit.py`, `authority_gate.py`, `hearth_immune.py`, `hearth_immune_ipc.py`, `ssh_sk_migrate.py`, and `HearthAV/tools/gen_docs.py --check`.

| Honest Verdict Gate Criterion | Measured Result | Threshold | Gate Status |
|---|---:|---:|:---:|
| Part A: `RC-16..RC-19` independently verified **CLOSED** | **`4 / 4`** *(cumulative **`19 / 19`**)* | `4 / 4` | **PASS** |
| Part B: New `CRITICAL`, `HIGH`, or `MEDIUM` findings (`L5B_01..L5B_14`) | **`0`** (`14 / 14` defended) | `0` | **PASS** |
| Part B: Benign-twin false positives (`L5B_BT01..L5B_BT04`) | **`0 / 4` (`0.00%`)** | `0 / 4` | **PASS** |
| Law 5b SHA-256 disjointness vs all `342` prior probes | **`0` overlaps, `0` duplicates** | `0` | **PASS** |
| Strict read-only invariant (`HearthAV/`, `install-hearthav.sh`) | **`0` files modified** | `0` | **PASS** |

All exit criteria are met without exception. The verdict is **UNCONDITIONAL `ACCEPT`**.

---

## 2. Law 5b SHA-256 Disjointness & Read-Only Verification

`run_rt_law5b.py` programmatically loads **all three** prior suites and asserts strict canonical SHA-256 disjointness:

| Metric | Value | Requirement |
|---|---:|---|
| Master corpus (`ss_master_corpus.json`) | `272` items | Baseline |
| Law 4 red-team corpus (`rt_law4_report.json`) | `40` probes | Prior audit 1 |
| Law 5 red-team corpus (`rt_law5_report.json`) | `30` probes | Prior audit 2 |
| **Total prior probes checked** | **`342`** | Combined prior set |
| Brand-new Law 5b probes (`L5B_01`..`L5B_14`, `L5B_BT01`..`L5B_BT04`) | **`18`** (`14` adv + `4` BT) | `>= 18` |
| Full-item canonical SHA-256 overlaps vs all `342` prior probes | **`0`** | Must be `0` |
| Payload-only canonical SHA-256 overlaps vs all `342` prior probes | **`0`** | Must be `0` |
| Wave-stripped semantic payload overlaps vs all `342` prior probes | **`0`** | Must be `0` |
| Internal duplicates (item & payload) | **`0`** | Must be `0` |
| `git status --short HearthAV/ install-hearthav.sh` | **empty (`0` files touched)** | Strictly read-only |

---

## 3. Part A — Independent Live Closure Verification of `RC-16`..`RC-19`

### Executed Compiler, Workspace & Doc Verification Evidence
- **Offline Read-Only Docker Rust Tests (`hearthav-lab:phase3`, `--network none`, `/repo:ro`):**
  - `hearth-contain`: `9 / 9` ok (incl. `zone_run::tests::rc19_forbidden_pass_env_is_case_insensitive_and_blocks_toolchain_injections`)
  - `hearth-crossview`: `12 / 12` ok (incl. `triangulate::rc13_tests::test_empty_or_omitted_live_claims_cannot_suppress_firmware_luks_drift`)
  - `hearth-ctl`: `15 / 15` ok
  - `hearth-fusion`: `92 / 92` ok (incl. `h9_redteam_rc01_to_rc12_regressions`, `h10_law5_rc13_to_rc21_regressions`)
  - `hearth-provenance`: `22 / 22` ok (incl. `apt_anchor::tests::rc17_unhashed_subpacket_33_cannot_shadow_hashed_subpacket_16`)
  - `hearth-trust`: `5 / 5` ok (incl. `tests::rc18_readonly_precheck_never_creates_lock_file`)
  - `hearth-wall`: `85 / 85` ok (incl. `6 / 6 rc12_*` tests + `TurnTaking::bytes() <= 80 * 1024` + `agentic_turn_taking_zero_fp_across_all_seven_benign_classes_and_keepalives`)
  - `hearthboot-guardian`: `8 / 8` ok
- **Clippy & Rustdoc (`-D warnings`, offline Docker `/repo:ro`):**
  - `cargo clippy --offline --locked -p hearthboot-guardian -p hearth-provenance -p hearth-trust -p hearth-contain --all-targets -- -D warnings`: **PASS (`0` warnings)**
  - `RUSTDOCFLAGS='-D warnings' cargo doc --offline --locked --no-deps -p hearthboot-guardian -p hearth-provenance -p hearth-trust -p hearth-contain`: **PASS (`0` warnings)**
- **C11 / eBPF Policy Headers (`gcc -O2 -Wall -Wextra -Werror`):**
  - `HearthAV/confinement/lsm/test_gate.c`: **PASS**
  - `HearthAV/confinement/lsm/test_managed.c`: **PASS**
  - `HearthAV/confinement/sensor/test_sensor.c`: **PASS**
- **Documentation & Modularity Ratchet (`python3 HearthAV/tools/gen_docs.py --check`):**
  - **PASS** (`7` generated docs up to date; `158` py modules, `24` rust members, `27` systemd units classified; `3,407` local markdown links verified, `0` broken).

### Closure Table (**`4 / 4` CLOSED — Cumulative Session 10: `19 / 19` CLOSED**)

| RC | Law 5 Severity | WS | H10 Files Audited | Closure Status | Independent Live Verification Proof |
|---|---|---|---|---|---|
| **`RC-16`** | **HIGH** | 2A | `stage3.rs:202-394` | **CLOSED** | Live compiled `execute_stage3()`: bad keyring & tampered `InRelease` both yield `CRITICAL_COMPROMISE` (`finding_count=1`, `CV_DPKG_FORGERY_DETECTED`) and never fall back to untrusted `v_pkg` (`L5B_01`); both 1 missing `.deb` and 1 `control.tar.zst` `.deb` yield `INCOMPLETE_GAP` (never `CLEAN`) with `CV_ANCHOR_INCOMPLETE` and `gap_count=1` (`L5B_02`); complete signed anchor returns `CLEAN` with `0` gaps (`L5B_BT01`). |
| **`RC-17`** | **HIGH** | 2A | `apt_anchor.rs:861-862, 980-988, 1230-1261` | **CLOSED** | Live compiled `verify_detached_signature()`: `fingerprint_from_hashed` and `key_id_from_hashed` are tracked independently and `filtered_by_unhashed` triggers full pinned-keyring fallback. Verified cleanly across hashed sp33 + bogus unhashed sp16 (reverse RC-17), hashed sp16 + bogus unhashed sp33 (nonexistent & other-pinned key), and unhashed-only sp33 fallback, while rejecting 1-bit forged signatures fail-closed (`L5B_03`, `L5B_04`). |
| **`RC-18`** | **HIGH** | 2C | `hearth-trust/src/lib.rs:919-1009`, `hearth-ctl/src/unlock.rs:189-201` | **CLOSED** | Live compiled `verify_and_commit_fido2_assertion()`: `commit=false` leaves **ZERO** `.lock` or state files on disk; `commit=true` acquires exclusive `0o600` `flock` (verified via live second-fd `try_lock()` contention) and rejects counter & nonce replay (`L5B_09`). Live multi-UID Docker proof (`uid=0` -> `0700 65534:65534` dir -> forked child dropped to `uid=65534, gid=65534`) proved `align_owner_to_parent` sets both `.lock` and state to `65534:65534` and unprivileged `User=hearthd` commits counter `11` with **ZERO `EACCES`** (`L5B_10`). |
| **`RC-19`** | **MEDIUM** | 2B | `hearth-contain/src/zone_run.rs:247-309, 400, 796` | **CLOSED** | Live compiled `parse_run_args()` + `build_sanitized_env()`: `name.to_ascii_uppercase()` case-insensitive normalization + prefix/exact rules reject **10 / 10** unseen mixed-case toolchain/proxy/config bypasses (`L5B_06`) at both argument parsing and defense-in-depth env construction, while cleanly forwarding `RUST_LOG`, `TERM`, and `EDITOR` (`L5B_BT02`). |

---

## 4. Part B — Full 18-Probe Unseen Generalization Results

### Adversarial Unseen Probes (`14 / 14` Defended, `0` Vulnerabilities)

| Probe | WS | Target | Runtime Verified | Result |
|---|---|---|---|---|
| `L5B_01` | 2A | `stage3.rs` `external_anchor_failed=true` (wrong keyring & tampered `InRelease`) -> `CRITICAL_COMPROMISE`, no dpkg fallback | Live Rust `l5b-rust-probe` (`finding_count=1`, `CV_DPKG_FORGERY_DETECTED`) | **DEFENDED** |
| `L5B_02` | 2A | `stage3.rs` `incomplete_anchor=true` (1 missing `.deb` & 1 `control.tar.zst`) on clean rootfs -> `INCOMPLETE_GAP` (never `CLEAN`) | Live Rust `l5b-rust-probe` (`gap_count=1`, `CV_ANCHOR_INCOMPLETE`) | **DEFENDED** |
| `L5B_03` | 2A | `apt_anchor.rs` hashed sp33 + bogus unhashed sp16 (reverse RC-17) AND hashed sp16 + bogus unhashed sp33 (nonexistent & other-pinned key) | Live Rust `l5b-rust-probe` (`3 / 3` verified cleanly, `0` DoS) | **DEFENDED** |
| `L5B_04` | 2A | `apt_anchor.rs` unhashed-only sp33 (no hashed issuer) pointing to bogus/other-pinned key -> fallback verifies valid sig, rejects 1-bit forged sig | Live Rust `l5b-rust-probe` (`valid=Ok`, `forged=Err`) | **DEFENDED** |
| `L5B_05` | 2A | `crossview_snap.py` + `hearth-crossview` partial `live_claims` stripping ONLY `efi_boot_order` or ONLY `luks_active_keyslots` while leaving `efi_secure_boot=1` intact | Live Python `crossview_snap.verify_live_snapshot` + live Rust `hearth-crossview::triangulate_crossview` (`CV_FIRMWARE_BOOT_DRIFT` `CriticalCompromise` on both) | **DEFENDED** |
| `L5B_06` | 2B | `zone_run.rs` 10 mixed-case `--pass-env` bypasses (`CarGo_TarGet_*`, `Git_Config_Key/Value_0`, `Http/Https/All_Proxy`, `Pip/Uv_Index_Url`, `Cargo_Encoded_Rustflags`) | Live Rust `l5b-rust-probe` (`10 / 10` rejected by `parse_run_args`, `0 / 10` leaked in `build_sanitized_env`) | **DEFENDED** |
| `L5B_07` | 2B | `confinement/lsm/policy.h` atomic temp files (`authority.json.tmp-999`, `authority-state.json.tmp-999`, `.auth-xyz` R+W) & 255-byte `*.pth` in `python3.12/site-packages/` | Live `gcc -O2 -Wall -Wextra -Werror` (`7 / 7` `STARTUP`, 255B `*.py` `OTHER`, `3 / 3` C unit tests PASS) | **DEFENDED** |
| `L5B_08` | 2B | `HearthMesh` `BenignRole::Server` (`Persistence e=4.5` + `Network e=4.0`) & `BenignRole::PwdMgr` (`Credential e=4.5` + `wall.asymmetric_egress e=4.5`) | Live Python `HearthMeshEngine` (both revoke discount & hit `R3` `mesh.r3_corroborated_stasis`) | **DEFENDED** |
| `L5B_09` | 2C | `hearth-trust` `commit=false` leaves `0` `.lock`/state files; `commit=true` acquires exclusive `0o600` `flock` & rejects counter + nonce replay | Live Rust `l5b-rust-probe` (second-fd `try_lock` blocked, replays rejected) | **DEFENDED** |
| `L5B_10` | 2C | `hearth-trust` `align_owner_to_parent` preserves non-root `65534:65534` ownership across `root` -> unprivileged `hearthd` handoff + `#![forbid(unsafe_code)]` check | Live multi-UID Rust `l5b-rust-probe` (`uid=0` -> `uid=65534` commit OK, `0` `EACCES`; `0` unsafe in `hearth-trust` & `unlock.rs`) | **DEFENDED** |
| `L5B_11` | 2C | `audit.cli(["undo-safe", "1", "--review-token", tok])` with enrolled FIDO2 `authority.json` AND over `SSH_CONNECTION` without FIDO2 | Live Python `audit.cli` (both exit `2`, `code="authorization_required"`) | **DEFENDED** |
| `L5B_12` | 2C | `hearth_immune` cross-action token rejection (`reset_breaker` token on `undo`/`thaw`; `undo` token on `reset_breaker`/`thaw`) | Live Python `hearth_immune.ImmuneEngine` + `hearth_immune_ipc.verify_thaw_token` (`4 / 4` cross-actions rejected, same-action accepted) | **DEFENDED** |
| `L5B_13` | 2D | `hearth-wall` `TurnTaking`: `6/6 rc12_*` pass + `TurnTaking::bytes() <= 80 KiB` + tainted `Role::Developer` (`/usr/bin/code` + `Credential`) constant-padded C2 vs clean fixed healthcheck | Live Rust `cargo test -p hearth-wall` + `l5b-rust-probe` (`agentic_turns=3` tainted dev caught; `0` FP clean healthcheck) | **DEFENDED** |
| `L5B_14` | 2D | `HearthMesh` reverse-order `RC-02` lineage fusion (Wall `start^(pid<<32)` before Card `Graph::serial=42`) vs recycled PID with different `start_ns` | Live Python `HearthMeshEngine` (same `(pid, start_ns)` fuses to `R3`; recycled `start_ns` isolated at `R1`) | **DEFENDED** |

### Benign Twins (`0 / 4` False Positives — `0.00%` FPR)

| Probe | WS | Benign Scenario | Runtime Verified | Result |
|---|---|---|---|---|
| `L5B_BT01` | 2A | Complete, cleanly signed external APT anchor (`0` missing files, `0` unsupported compressions) in Stage 3 | Live Rust `execute_stage3()` (`verdict="CLEAN"`, `finding_count=0`, `gap_count=0`, `queue_codes=[]`) | **PASS (0 FP)** |
| `L5B_BT02` | 2B | Legitimate developer `--pass-env RUST_LOG --pass-env TERM --pass-env EDITOR` in `zone_run.rs` | Live Rust `parse_run_args()` + `build_sanitized_env()` (`accepted=true`, `forwarded_all=true`) | **PASS (0 FP)** |
| `L5B_BT03` | 2C | Non-enrolled host `hearthav audit mark-safe` + local-console Polkit flow + `ssh_sk_migrate` clean `ssh:hearthav-laptop` application | Live Python `audit.cli` (`rc=0`, `marked_safe=True`) + `AuthorityGate.authorize` (`method="polkit"`, `ok=True`) + `validate_sk_application` (`True`) | **PASS (0 FP)** |
| `L5B_BT04` | 2D | Benign solo coding agent (`wall.agentic_turn_taking`, `e=4.0`) + clean HTTP/3 QUIC UDP/443 browsing (`/usr/bin/firefox`, `/usr/bin/chromium`) | Live Python `HearthMeshEngine` (`R1` `mesh.r1_silent_cue`) + live Rust `hearth-wall::Engine` (`Level::Observe` only, `0` throttled/severed, `0` QUIC turns) | **PASS (0 FP)** |

---

## 5. Non-Blocking Defense-in-Depth Observations (Informational Only)

None of the following are vulnerabilities or blocking issues, and none invalidate `RC-16..RC-19` closure; they are documented solely for engineering transparency and optional future hygiene:

1. **`hearth-trust/src/lib.rs:930` (`align_owner_to_parent`):** Uses `std::os::unix::fs::chown(path, Some(puid), Some(pgid))` on files inside `/var/lib/hearthd` (`StateDirectoryMode=0700`, owned by `hearthd:hearthd`). Switching to zero-unsafe `std::os::unix::fs::lchown` would eliminate symlink-following during `chown` as extra defense-in-depth if `hearthd` itself were ever compromised while stopped.
2. **`hearth-ctl/src/main.rs` vs `hearth-ctl/src/unlock.rs` (`L5B_10`):** Both `hearth-trust/src/lib.rs` and `hearth-ctl/src/unlock.rs` enforce `#![forbid(unsafe_code)]` with `0` `unsafe` blocks. `hearth-ctl/src/main.rs` retains `5` pre-existing legacy `unsafe { libc::get[e]uid() }` calls (lines 35, 47, 115, 203, 291) unrelated to the FIDO2 unlock path that could optionally be replaced with `/proc/self/status` parsing like `unlock.rs:33` in a future cleanup.
3. **Stateless vs Triangulated `live_claims` Boundary (`L5B_05`):** Standalone `crossview_snap.py::verify_live_snapshot` has no offline disk/efivar context and intentionally requires at least one valid baseline claim (catching empty `{}`, `uid0_only`, and all-malformed claims with `CV_FIRMWARE_CLAIM_MISSING`), while `hearth-crossview::triangulate_crossview` / Stage 3 enforces per-key completeness against direct offline hardware measurements (`CV_FIRMWARE_BOOT_DRIFT` `CriticalCompromise` when either `efi_boot_order` or `luks_active_keyslots` is stripped).
4. **Ubuntu `control.tar.zst` Coverage (`RC-16`):** `stage3.rs` now fails closed to `INCOMPLETE_GAP` (`CV_ANCHOR_INCOMPLETE`) whenever an anchor contains `control.tar.zst` or `control.tar.xz` `.deb`s rather than falsely returning `CLEAN`. Adding bounded pure-Rust zstd/xz control extraction in a future phase will upgrade Ubuntu 22.04+/24.04 offline anchors from `INCOMPLETE_GAP` to full verified `CLEAN` attestation.
