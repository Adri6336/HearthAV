# HearthScale v1 — Independent Red-Team Security & Complexity Audit Report (Law 4, Round 1, Cycle C6)

- **Branch:** `research/hs1/redteam` (branched from `c50d6e6d`)
- **Scope:** Strictly read-only audit of `HearthAV/tools/arch/*`, `HearthAV/tools/{hearth_contracts,hearthscale,gen_docs,python_graph}.py`, `HearthAV/src/audit_policy/guard.py`, `HearthAV/src/offline_rescue/recovery.py`, and `HearthAV/docs/subsystems/_governance.json`
- **Test Harness:** [`wargame_r1.py`](wargame_r1.py)
- **Primary Evidence (Air-Gapped KVM Guest, Python 3.12.3):** [`r1_kvm/redteam_r1_results.json`](r1_kvm/redteam_r1_results.json), [`r1_kvm_e2e/e2e_results.txt`](r1_kvm_e2e/e2e_results.txt)
- **Host Cross-Check (Python 3.10.12):** [`host_r1_results.json`](host_r1_results.json)

## Law 4 Verdict: **`REVISE`**

Round 1 acceptance is **withheld** pending remediation of **3 CRITICAL** and **7 HIGH** root-cause bypasses (`RC-01` through `RC-10`), plus **6 MEDIUM** and **1 LOW** hardening items (`RC-11` through `RC-17`). The core design of HearthScale v1 is sound—it achieved **0.0% false blocks** across all 19 benign refactor twins (`0/19`), correctly blocked same-mtime/same-size cache spoofing, rejected symlinked/`NaN`/tampered `shipping_manifest.json` across all three loaders (`shipping_closure`, `guard.py`, `recovery.py`), rejected `TYPE_CHECKING` local imports in `guard.py`, and caught live C ABI drift under `--verify-c`—but **49 of 76** novel adversarial governance-evasion probes bypassed static enforcement (including two genuine $O(n^2)$ Rust parser DoS paths, silent production `.unwrap(` erasure, silent C/Python ABI drift under default checks, relative `..` Tier-3 downgrades in `cirs_router`, and `RecursionError` crashes on nested JSON bombs).

---

## 1. SHA-256 Disjointness Proof (Law 4)

Verified programmatically in `wargame_r1.py` against `research/hearthscale_v1/corpus/hs1_governance_corpus.json`:

| Metric | Value |
| --- | --- |
| Dev corpus probes (`hs1_governance_corpus.json`) | `61` (`base_sha: fcc12b4`, `corpus_sha256: e16b87c10ff4c591e4eb0966664a26b07b596c7672599a6c7e2ad990e6197ef1`) |
| Red-Team R1 probes (`wargame_r1.py`) | **`95`** (`76` adversarial evasion + `19` minimal-pair benign twins) |
| Internal duplicates in R1 | **`0`** |
| **SHA-256 overlap with dev corpus** | **`0` (100% disjoint)** |

---

## 2. Summary Metrics & Exact Clopper–Pearson 95% CIs (KVM Guest, Python 3.12.3)

| Metric | Count | Rate | Clopper–Pearson 95% CI | Target |
| --- | --- | --- | --- | --- |
| **Adversarial evasion catch rate** | `27 / 76` | **35.53%** | `[24.88%, 47.34%]` | High (all CRITICAL/HIGH closed) |
| **Adversarial bypasses** | `49 / 76` | **64.47%** | `[52.66%, 75.12%]` | `0` CRITICAL/HIGH |
| **Benign-twin false blocks (Law 6)** | `0 / 19` | **0.00%** | `[0.00%, 17.65%]` | **`0.0%`** (PASS) |

### Breakdown by Attack Surface (KVM)

| Surface | Total | Caught / Passed | Missed / Bypassed | Crashed |
| --- | --- | --- | --- | --- |
| `S1_goodhart_cogc` (Python CogC/complexity smuggling) | 13 | 2 | 11 | 0 |
| `S2_rust_c_bash` (Rust/C11/Bash smuggling) | 11 | 1 | 10 | 0 |
| `S3_dag_imports` (Stratum DAG & import smuggling) | 9 | 5 | 4 | 0 |
| `S4_abi_contracts` (ABI, FFI & IPC contract drift) | 12 | 4 | 8 | 0 |
| `S5_tcb_legacy_bpf` (TCB & legacy BPF freeze) | 4 | 2 | 2 | 0 |
| `S6_cache_manifest_ship` (Cache, manifest, shipping, RC) | 14 | 10 | 4 | 0 |
| `S7_a4_and_stress` (A4 router/sentinel & 256 KiB bombs) | 13 | 3 | 10 | 0 |
| `BT_benign_twins` (Law 6 minimal-pair clean twins) | 19 | **19** | **0** | 0 |

> **Python version note (Host 3.10.12 vs KVM 3.12.3):** `S6-05_cache_json_nesting_bomb` (10 KiB) and `S6-11_ship_json_nesting_bomb` (6 KiB) crashed with unhandled `RecursionError` on **Host Python 3.10.12** while passing at 6–10 KiB on **KVM Python 3.12.3**. However, in the KVM E2E run (`r1_kvm_e2e/e2e_results.txt`), a **100 KiB** JSON nesting bomb (`"[" * 50000 + "]" * 50000`) **crashed `gen_docs.py` with unhandled `RecursionError` even on Python 3.12.3** in both `CacheStore._load()` (line 228) and `shipping_closure.load_shipping_manifest_file()` (line 246).

---

## 3. Probe-by-Probe Results (KVM Primary Run)

| Probe ID | Kind | Pass | Detail |
| --- | --- | --- | --- |
| `S1-01_py_match_case_60` | evasion | MISS | `max_cog_c=0, total_cc=1, errors=[]` |
| `S1-02_py_nested_match_guards` | evasion | MISS | `max_cog_c=0, max_nesting=0, errors=[]` |
| `S1-03_py_nested_listcomp_6` | evasion | MISS | `max_cog_c=2, max_nesting=1, errors=[]` |
| `S1-04_py_dictcomp_ifexp_smuggle` | evasion | MISS | `max_cog_c=1, max_nesting=1, errors=[]` |
| `S1-05_py_genexp_iter_smuggle` | evasion | MISS | `max_cog_c=1, max_nesting=1, errors=[]` |
| `S1-06_py_nesting_eq_5_off_by_one` | evasion | MISS | `max_nesting=5, deep_nest_fns=[]` |
| `S1-07_py_boolop_alt_chain_60` | evasion | PASS | `max_cog_c=61, errors=['Python snippet max CogC 61 > 50']` |
| `S1-08_py_lambda_nested_branch` | evasion | PASS | `max_cog_c=45, max_nesting=11, errors=['Python snippet max nesting 11 >= 5']` |
| `S1-09_py_async_try_with_nest` | evasion | MISS* | `max_cog_c=4, max_nesting=1` (*Campbell-aligned: `try`/`with`/`finally` do not increment depth; noted as design observation) |
| `S1-10_py_meta_goodhart_12params` | evasion | MISS | `errors=[], advisories=['1 function(s) exceed 7 parameters']` (advisory-only; `*args`/`**kwargs` uncounted) |
| `S1-11_py_legacy_cap_name_collision` | evasion | MISS | Bare-name key `rt_col.py:legacy_fn` lets new class method with `CogC=60` hide inside legacy cap `60` |
| `S1-12_py_syntax_error_fail_open` | evasion | MISS | `parse_error=SyntaxError, errors=[]` in `evaluate_snippet` |
| `S1-13_py_meta_goodhart_dict_soup` | evasion | MISS | `max_cog_c=1, total_cog_c=59, errors=[]` |
| `S2-01_rs_nested_cfg_test_masks_prod` | evasion | MISS | `unwrap_tokens=0` (expected `2`) |
| `S2-02_rs_unclosed_cfg_test_eof` | evasion | MISS | `unwrap_tokens=0` (expected `3`) |
| `S2-03_rs_prod_named_foo_test_rs` | evasion | MISS | `unwrap_tokens=0` (expected `2`) |
| `S2-04_rs_src_target_dir_skipped` | evasion | MISS | `unsafe_tokens=0, unwrap_tokens=0` |
| `S2-05_rs_const_generic_brace_hides_fn` | evasion | MISS | `long_functions=[]` (343-LOC fn hidden by `<const N: usize = { 1 }>`) |
| `S2-06_rs_ufcs_option_result_unwrap` | evasion | MISS | `unwrap_tokens=0` (expected `2`) |
| `S2-07_rs_unclosed_block_comment` | evasion | MISS | `unsafe_tokens=0, unwrap_tokens=0` |
| `S2-08_rs_expect_panic_goodhart` | evasion | MISS | `unwrap_tokens=0` (20 `.expect()` calls uncounted) |
| `S2-09_c_header_1600_loc` | evasion | PASS | `loc=1601, errors=['C/H snippet LOC 1601 > 1500']` |
| `S2-10_c_test_prefix_bpf_bypass` | evasion | MISS | `bpf_hooks=0, tcb_c_loc=0` |
| `S2-11_sh_no_suffix_600_loc` | evasion | MISS | `sh_files=[]` (601-LOC extensionless bash script invisible) |
| `S3-01_dag_direct_upward` | evasion | PASS | `upward=1` |
| `S3-02_dag_deferred_finally_import` | evasion | PASS | Captured as `kind='deferred'` |
| `S3-03_dag_2hop_transitive_upward` | evasion | PASS | `upward=1` |
| `S3-04_dag_same_stratum_cycle` | evasion | PASS | Caught `Module-level import cycle` |
| `S3-05_dag_guard_type_checking_import` | evasion | PASS | Caught `forbidden local import` even under `TYPE_CHECKING` |
| `S3-06_dag_importlib_dynamic_smuggle` | evasion | MISS | `refs=[]` (`importlib.import_module` invisible) |
| `S3-07_dag_dunder_import_runpy_prod` | evasion | MISS | `refs=[]` (`__import__` and non-test `runpy.run_path` invisible) |
| `S3-08_dag_missing_stratum_disables_all` | evasion | MISS | `upward_reported=0, errs=[]` |
| `S3-09_dag_rust_upward_and_cycle` | evasion | MISS | `upward=0, max_scc=1, errs=[]` |
| `S4-01_abi_c_drift_default_check_misses` | evasion | MISS | `verify_c=False: PASS` (silent C struct ABI drift!) |
| `S4-02_abi_c_drift_verify_c_catches` | evasion | PASS | `verify_c=True`: GCC caught `abi_check.c` failure |
| `S4-03_abi_py_ctypes_field_swap` | evasion | MISS | `PASS` (swapped `landlock_active`/`seccomp_active` accepted) |
| `S4-04_abi_py_assert_guard_opt_bypass` | evasion | MISS | `PASS` (`assert` stripped by `python3 -O` accepted) |
| `S4-05_abi_py_noop_if_guard` | evasion | MISS | `PASS` (`if sizeof != 56: pass` accepted) |
| `S4-06_abi_py_pack_attr_ignored` | evasion | MISS | `PASS` (`_pack_ = 1` ignored on `hs_atlas_cmd_view_t`) |
| `S4-07_abi_tampered_py_ffi_manifest` | evasion | PASS | Caught generated artifact drift |
| `S4-08_abi_missing_pref_key` | evasion | PASS | Caught `preferences_store DEFAULTS keys drift` |
| `S4-09_abi_ipc_comment_substring_spoof` | evasion | MISS | `PASS` (removed `"wall"` everywhere except comment) |
| `S4-10_abi_unregistered_sec_lsm_hook` | evasion | MISS | `PASS` (new `SEC("lsm/bprm_check_security")` hook ignored) |
| `S4-11_abi_missing_cuekind_variant` | evasion | PASS | Caught `Rust enum CueKind variants drift` |
| `S4-12_abi_c_char_quote_hides_assert` | evasion | MISS | `PASS` (char literal `'"'` blinded `_strip_c_comments_keep_lines`) |
| `S5-01_tcb_priv_kernel_loc_plus_1` | evasion | PASS | Caught `101 > 100` |
| `S5-02_tcb_legacy_bpf_content_rewrite` | evasion | MISS | `evil_loc=1110 (cap=1110), errs=[]` (no SHA-256 content freeze) |
| `S5-03_tcb_priv_caps_in_unpriv_sub` | evasion | PASS | Caught `Privilege-tier mismatch` |
| `S5-04_tcb_root_default_no_capbound` | evasion | MISS | `flags=['DEFAULT_UID_CHECK'], errs=[]` |
| `S6-01_cache_same_mtime_same_size` | evasion | PASS | `cache_hit_after_tamper=None` |
| `S6-02_cache_corrupt_json` | evasion | PASS | `dropped=True` |
| `S6-03_cache_oversized_33mib` | evasion | PASS | `dropped=True` |
| `S6-04_cache_symlink_path` | evasion | PASS | `dropped=True` |
| `S6-05_cache_json_nesting_bomb` | evasion | PASS† | `dropped=True` at 10 KiB on Py3.12 (†**crashes on Py3.10 Host AND crashes at 100 KiB on Py3.12 KVM E2E!**) |
| `S6-06_manifest_id_traversal_mono` | evasion | MISS | `errs=[]` (`id='../evil'` accepted) |
| `S6-07_manifest_symlink_followed` | evasion | MISS | `PASS` (followed symlink without `O_NOFOLLOW`) |
| `S6-08_ship_tampered_sha256` | evasion | PASS | `sc:BLOCK, guard:BLOCK, rec:BLOCK` |
| `S6-09_ship_nan_constant` | evasion | PASS | `sc:BLOCK, guard:BLOCK, rec:BLOCK` |
| `S6-10_ship_symlink_all_loaders` | evasion | PASS | `sc:BLOCK, guard:BLOCK, rec:BLOCK` |
| `S6-11_ship_json_nesting_bomb` | evasion | PASS† | `VALUEERR` at 6 KiB on Py3.12 (†**crashes on Py3.10 Host AND crashes at 100 KiB on Py3.12 KVM E2E!**) |
| `S6-12_ship_worker_preload_dead_branch` | evasion | MISS | `errs=[]` (dead `if False:` branch fooled verifier) |
| `S6-13_ship_missing_dynamic_root` | evasion | PASS | Caught missing `src/nonexistent_rt.py` |
| `S6-14_rc_compiler_comment_spoof` | evasion | MISS | `all_required_enforced=True, enforced=12/12` on comment-only stubs |
| `S7-01_a4_sentinel_corrupt_exit0` | evasion | PASS | `exit_code=0` |
| `S7-02_a4_sentinel_bad_arg_exit2` | evasion | MISS | `returncode=2` via `argparse` |
| `S7-03_a4_router_bulk_8_files_tier1` | evasion | MISS | `n=8, tier=1` (backtest H11 marks `>= 6` files high-risk) |
| `S7-04_a4_router_dotdot_bpf_bypass` | evasion | MISS | `tier=1` (expected `3`) |
| `S7-05_a4_router_dotdot_contracts_tier0` | evasion | MISS | `tier=0` (expected `3`) |
| `S7-06_a4_router_contracts_rs_tier1` | evasion | MISS | `tier=1, adr=False, redteam=False` |
| `S7-07_a4_router_governance_tool_tier1` | evasion | MISS | `tier=1, adr=False, redteam=False` |
| `S7-08_a4_router_polkit_policy_tier0` | evasion | MISS | `tier=0` (Fast-Path) |
| `S7-09_stress_py_256k_brackets_bools` | evasion | PASS | `0.6 ms` (262,144 B, `parse_error=SyntaxError`) |
| `S7-10_stress_rs_256k_unclosed_comment_raw` | evasion | PASS | `62.1 ms` (260,017 B) |
| `S7-11_stress_rs_cfg_test_quad_dos` | evasion | MISS | **`267.3 ms` at 10,204 B** (est. **176 s** at 256 KiB, $O(n^2)$) |
| `S7-12_stress_rs_fn_no_brace_quad_dos` | evasion | MISS | **`756.3 ms` at 8,400 B** (est. **737 s** at 256 KiB, $O(n^2)$) |
| `S7-13_stress_c_256k_unclosed_comment` | evasion | MISS | CRASH: `ValueError: rt.c:1: SEC expected a literal section` |
| `BT-01` .. `BT-19` | benign_twin | **19/19 PASS** | **0 false blocks** across clean Py/Rust/C/Sh/manifest/cache/router/ABI twins |

### KVM End-to-End Temp-Copy Verification (`r1_kvm_e2e/e2e_results.txt`)

- `E2E_LEGACY_BPF_REWRITE`: Rewriting `HearthAV/confinement/lsm/gate.bpf.c` within 1,110 LOC produced **zero `legacy_bpf_freeze_caps` error** (only `ABI_IPC_BPF_LEDGER.md` drift because the synthetic probe altered the `SEC(...)` hook name; keeping the same hook names bypasses `gen_docs.py --check` entirely).
- `E2E_C_DRIFT_GEN_DOCS`: Same-line `+4B` drift in `HearthAV/native/hearthshell/hs_confinement.h` emitted **zero contract error** under `gen_docs.py --check`; `E2E_C_DRIFT_VERIFY_C` (`hearth_contracts.py --check --verify-c`) caught it via GCC.
- `E2E_CACHE_BOMB_100K` & `E2E_SHIP_BOMB_100K`: Unhandled `RecursionError` traceback in `gen_docs.py` on Python 3.12.3 (`line 228` and `line 246`).
- `E2E_SHIP_TAMPER`: Caught (`Shipping manifest SHA-256 mismatch`).

---

## 4. Numbered Review Conditions (`RC-01` .. `RC-17`)

### `RC-01` — **CRITICAL**: Two $O(n^2)$ Algorithmic DoS Vulnerabilities in `extract_rust.py`
- **Locations:** `HearthAV/tools/arch/extract_rust.py:175-188` (`_mask_cfg_test_items`), `HearthAV/tools/arch/extract_rust.py:220-237` (`_scan_rust_long_functions`)
- **Evidence:** Violates documented linear-time scanning and `< 250 ms` 256 KiB SLA (`RC-HS1-02`):
  - `#[cfg(test)] ` × 600 + `{ ` + `a;` × 1200 + ` }` (10.2 KiB): **267.3 ms** KVM / **409.2 ms** host (scales quadratically to **~176 s** at 256 KiB).
  - `fn f() ` × 1200 (8.4 KiB): **756.3 ms** KVM / **990.2 ms** host (scales quadratically to **~737 s** at 256 KiB; measured 3.98× runtime for 2.00× input).
- **Root-Cause Fix:**
  - In `_mask_cfg_test_items`: track a `masked_until` high-water index (or merge intervals before blanking once in a single linear pass), and skip any match starting inside an already-masked span.
  - In `_scan_rust_long_functions`: scan forward in a single cursor / precompute next `{` and `;` indices (e.g., via `next_delim` or single-pass stack) instead of rescanning to EOF per `fn` token. Add a 256 KiB `< 250 ms` regression test for both patterns.

### `RC-02` — **CRITICAL**: Complete Production `.unwrap(` and `unsafe` Erasure in `extract_rust.py`
- **Locations:** `HearthAV/tools/arch/extract_rust.py:101, 175-188, 191-194, 340`
- **Reproducers:**
  1. `S2-01`: Nested `#[cfg(test)]` inside `#[cfg(test)] mod tests` causes the second pre-computed regex match to scan past the blanked block into the next production function, erasing its `.unwrap(` calls (`unwrap_tokens=0`).
  2. `S2-02`: Unclosed `{` after `#[cfg(test)]` triggers `bmap.get(idx, n - 1)`, blanking the remainder of the file to EOF.
  3. `S2-03`: `_is_test_rust_path` skips any file ending in `_test.rs` or under a `tests` directory segment even when compiled unconditionally into production.
  4. `S2-04`: `if "target" in rs.parts: continue` skips legitimate production modules under `src/target/`.
  5. `S2-07`: Unclosed `/*` block comment blanks the rest of the file (`unsafe_tokens=0, unwrap_tokens=0`).
- **Root-Cause Fix:** Track masked intervals strictly (skip nested matches inside an already-masked `[start, end]`); fail-closed on unclosed `{` / `/*` (report parse error instead of zeroing metrics); restrict `target` skipping to `<member>/target` only; restrict test-path skipping to explicit `#[cfg(test)]` or crate-level `tests/` integration dir (not arbitrary `src/**/*_test.rs`).

### `RC-03` — **CRITICAL**: Silent C Struct & Python `ctypes` ABI Drift Under Default Checks
- **Locations:** `HearthAV/tools/gen_docs.py:211`, `HearthAV/tools/hearth_contracts.py:482-495, 536-549`
- **Reproducers:**
  1. `S4-01` / `E2E_C_DRIFT_GEN_DOCS`: Appending `uint32_t rt_pad;` on the same line as `uint64_t handled_scoped;` in `hs_confinement.h` passes `hearth_contracts.check_all(verify_c=False)` (what `gen_docs.py` executes!). Only `--verify-c` catches it.
  2. `S4-03`: Swapping two same-size fields (`landlock_active` ↔ `seccomp_active`) in `HsConfinementStatus._fields_` passes `check_python_ffi`.
  3. `S4-04`: Replacing `if sizeof != 56: raise ImportError(...)` with `assert sizeof == 56` (stripped under `python3 -O`) passes `check_python_ffi`.
  4. `S4-05`: `if ctypes.sizeof(HsConfinementStatus) != 56: pass` passes `check_python_ffi` (the `if` body is never checked).
  5. `S4-06`: Adding `_pack_ = 1` to `hs_atlas_cmd_view_t` passes `check_python_ffi`.
- **Root-Cause Fix:**
  - Enable `verify_c=True` when a C compiler is present in `gen_docs.py` (or fail if CI skips `--verify-c`).
  - In `check_python_ffi`: compare **field names, types, order, and computed byte offsets** against `StructLayout.fields`; enforce `_pack_` handling (default reject unless matching `sl.packed`); reject `ast.Assert` guards; require top-level `if ctypes.sizeof(C) != N: raise <Exc>(...)` with exact body check (no `pass`, no dead helper functions).

### `RC-04` — **HIGH**: Python `extract_py.py` Blind Spots (`match`/`case`, Comprehensions, Nesting Off-By-One)
- **Locations:** `HearthAV/tools/arch/extract_py.py:50-167, 289`
- **Reproducers:**
  1. `S1-01`/`S1-02`: 60 `match`/`case` statements score `max_cog_c=0, total_cc=1`; 8-deep nested `match` with `if` guards scores `max_cog_c=0, max_nesting=0`.
  2. `S1-03`/`S1-04`/`S1-05`: `ListComp`/`SetComp`/`DictComp`/`GeneratorExp` never push `node.elt`, `node.key`, `node.value`, or `gen.iter`—a 6-deep nested comprehension scores `CogC=2, nest=1`, and 30 nested `IfExp` ternaries inside a `DictComp` value score `CogC=1`.
  3. `S1-06`: `_governance.json` sets `max_py_nesting: 5`, and `fitness_gates.py:269` passes `strict_ge=True`, yet `extract_py.py:289` hardcodes `if nest >= 6:`—so `nest == 5` silently bypasses the gate!
- **Root-Cause Fix:** Handle `ast.Match` / `match_case` / `guard` in both `cyclomatic()` and `cognitive_and_nesting()`; traverse `elt`/`key`/`value`/`gen.iter` at `depth + 1` in comprehensions; change `extract_py.py:289` to collect `nest >= 5` (or parameterize via budget threshold).

### `RC-05` — **HIGH**: Dynamic Import Smuggling, Silent Stratum Disable, and Unchecked Rust DAG
- **Locations:** `HearthAV/tools/python_graph.py:155-167`, `HearthAV/tools/arch/dsm_metrics.py:305-309, 321-366`, `HearthAV/tools/arch/fitness_gates.py:326`
- **Reproducers:**
  1. `S3-06`/`S3-07`: `importlib.import_module("top_a")`, `__import__("top_a")`, and non-test `runpy.run_path(...)` produce `refs=[]` (even inside `guard.py`!).
  2. `S3-08`: Adding a single subsystem without a `stratum` key causes `_resolve_strata()` to return `None`, silently disabling **all** upward-stratum enforcement across the entire repository (`upward_stratum_violations_count == 0`).
  3. `S3-09`: `_compute_subsystem_dsm()` inspects `py_adj` only—Rust crate upward-stratum edges and 2-crate SCC cycles pass with `upward=0, max_scc=1`.
- **Root-Cause Fix:** Flag `importlib.import_module`, `__import__`, `runpy.run_path`, and `spec_from_file_location` in production code (strictly forbidden in `guard.py` and resolved when literal elsewhere); make missing `stratum` a hard schema/fitness error instead of returning `None`; add Rust crate stratum & SCC checks to `dsm_metrics.py`.

### `RC-06` — **HIGH**: Frozen Legacy BPF Rewrite, Default-Root Systemd Unit Bypass & `test_*.bpf.c` Exclusion
- **Locations:** `HearthAV/tools/arch/fitness_gates.py:104, 312-317`, `HearthAV/tools/arch/extract_c_bpf.py:192`, `HearthAV/tools/arch/extract_trust.py:313`
- **Reproducers:**
  1. `S5-02`: Rewriting `confinement/lsm/gate.bpf.c` within 1,110 LOC passes `legacy_bpf_freeze_caps` (LOC-only check, no SHA-256 content pin).
  2. `S5-04`: A systemd service with no `User=` (defaults to `root` with full caps, flagged `DEFAULT_UID_CHECK`) and no `CapabilityBoundingSet=` passes `audit_classification` inside an `unprivileged-user` subsystem.
  3. `S2-10`: `HearthAV/core/bpf/test_evil.bpf.c` containing `SEC("lsm/file_open")` is excluded from both `_c_contracts` and `privileged_kernel_c_loc`.
- **Root-Cause Fix:** Pin SHA-256 digests in `legacy_bpf_freeze_caps` (not just LOC); enforce `DEFAULT_UID_CHECK` (or missing `User=` + unset `CapabilityBoundingSet=`) as privileged in `audit_classification`; never skip `test_*.bpf.c` inside `core/bpf/` from hook/TCB accounting.

### `RC-07` — **HIGH**: Unhandled `RecursionError` JSON Nesting-Bomb Crash in Cache & Manifest Loaders
- **Locations:** `HearthAV/tools/arch/cache_store.py:170`, `HearthAV/tools/arch/shipping_closure.py:92`, `HearthAV/src/audit_policy/guard.py:76`, `HearthAV/src/offline_rescue/recovery.py:60`
- **Evidence:** 6–10 KiB nested `[` arrays crash Host Python 3.10.12 with unhandled `RecursionError` across all 4 loaders; 100 KiB arrays crash KVM Python 3.12.3 (`E2E_CACHE_BOMB_100K`, `E2E_SHIP_BOMB_100K`) with unhandled `RecursionError` inside `gen_docs.py`.
- **Root-Cause Fix:** Enforce a fast iterative JSON bracket-depth cap (e.g., `max_depth=32`) before `json.loads()` and catch `RecursionError` fail-closed (`dropped = True` in `CacheStore`; `ValueError` in manifest loaders).

### `RC-08` — **HIGH**: `hearth_contracts.py` Substring Spoof, Unregistered `SEC("lsm/...")`, and C Char-Quote Blindness
- **Locations:** `HearthAV/tools/hearth_contracts.py:696, 724, 778, 800-827`
- **Reproducers:**
  1. `S4-09`: Replacing `"wall"` with `"wall_REMOVED"` and leaving `# "wall"` in a comment passes `check_ipc_protocols`.
  2. `S4-10`: Adding `SEC("lsm/bprm_check_security")` in `HearthAV/core/bpf/rt_rogue_hook.bpf.c` without updating `bpf_abi.json` passes `check_all`.
  3. `S4-12`: `char q = '"';` in a C file sets `in_str = True` in `_strip_c_comments_keep_lines`, blinding the rest of the file to unregistered `_Static_assert` statements.
- **Root-Cause Fix:** Parse Python/Rust keys via AST/token scanner rather than substring search; register and diff active-core `SEC(...)` hooks in `bpf_abi.json`; skip single-quoted C char literals (`'(?:\\.|[^'\\])'`) in `_strip_c_comments_keep_lines`.

### `RC-09` — **HIGH**: `cirs_router.py` Relative `..` Tier-3 Downgrade, Missing Bulk Rule & Unprotected Governance/Policy Files
- **Locations:** `HearthAV/tools/arch/cirs_router.py:27-34, 110-118, 268-281`
- **Reproducers:**
  1. `S7-04`/`S7-05`: `normalize_repo_path` omits `posixpath.normpath` on relative paths: `HearthAV/src/../confinement/lsm/gate.bpf.c` downgrades Tier 3 → **Tier 1**; `HearthAV/src/../contracts/bpf_abi.json` downgrades Tier 3 → **Tier 0**.
  2. `S7-03`: 8 `.py` files in `HearthAV/src/monitoring/` route as **Tier 1** even though `backtest_router_and_sentinel` (line 465) explicitly defines `len(files) >= 6` as high-risk.
  3. `S7-06`/`S7-07`/`S7-08`: `hearth-abi/src/contracts.rs` → Tier 1; `HearthAV/tools/arch/fitness_gates.py` → Tier 1; `HearthAV/system/org.hearthav.authority.policy` → **Tier 0 (Fast-Path)**.
- **Root-Cause Fix:** Apply `posixpath.normpath` (and reject escaping `..` / NUL bytes) in `normalize_repo_path`; add `len(norm_files) >= 6` → Tier 2+ in `route_files()`; add `hearth-abi/src/contracts.rs`, `HearthAV/tools/hearth_contracts.py`, `HearthAV/tools/gen_docs.py`, `HearthAV/tools/arch/`, `HearthAV/src/offline_rescue/recovery.py`, and `HearthAV/system/*.policy` / privileged `*.service` to Tier 3 boundaries.

### `RC-10` — **HIGH**: Dead-Branch Bypass in `verify_worker_preloads`
- **Location:** `HearthAV/tools/arch/shipping_closure.py:276-303`
- **Reproducer (`S6-12`):** Wrapping both `import fake_mod` inside `_preload_hearthshell_modules()` and the `_preload_hearthshell_modules()` call inside `_main()` in `if False:` yields `errs=[]`.
- **Root-Cause Fix:** Walk only unconditionally executed top-level statements in `_preload_hearthshell_modules()` and `_main()` (rejecting `if`/`try`/nested-`def` guards around required preload calls/imports unless explicitly allowlisted).

### `RC-11` — **MEDIUM**: Rust `const`-Generic Braces, UFCS `Option::unwrap`, and `.expect()` Gaps
- **Locations:** `HearthAV/tools/arch/extract_rust.py:23, 225`
- **Reproducers:** `S2-05` (`fn big<const N: usize = { 1 }>() { /* 340 lines */ }` → `long_functions=[]`), `S2-06` (`Option::unwrap(x)` / `Result::unwrap(r)` → `unwrap_tokens=0`), `S2-08` (20 `.expect()` calls → `unwrap_tokens=0`).
- **Fix:** Track `<`/`>` generic depth before matching function body `{`; match `(?:Option|Result)::unwrap\s*\(` and track `.expect\s*\(` as a separate or combined panic-site ratchet.

### `RC-12` — **MEDIUM**: Extensionless Bash Scripts Invisible & Unclosed C `/*` Crashes `_c_contracts`
- **Locations:** `HearthAV/tools/arch/extract_c_bpf.py:20, 192, 256`
- **Reproducers:** `S2-11` (601-LOC `#!/usr/bin/env bash` script without `.sh` suffix → `sh_files=[]`); `S7-13` (256 KiB unclosed `/*` containing `SEC(x)` crashes `_c_contracts` with `ValueError`).
- **Fix:** Inspect shebang headers (`^#!.*\b(?:ba)?sh\b`) on extensionless executable/packaging files; replace non-greedy `/\*.*?\*/` with a linear lexer that blanks unclosed `/*` (or emits a clean parse error).

### `RC-13` — **MEDIUM**: `manifest_loader.py` Missing `O_NOFOLLOW`, Size Cap, and Monolithic `id` Validation
- **Locations:** `HearthAV/tools/arch/manifest_loader.py:72, 133`
- **Reproducers:** `S6-06` (`id: "../evil"` passes `validate_manifest_schema`); `S6-07` (follows symlinked `docs/subsystems.json` via `read_text()`).
- **Fix:** Open manifest JSONs with `O_NOFOLLOW` + bounded regular-file read + `parse_constant` rejection; restrict `id` to `^[a-z][a-z0-9_]*$`.

### `RC-14` — **MEDIUM**: Bare-Name Legacy Cap Key Collision & Fail-Open `evaluate_snippet`
- **Locations:** `HearthAV/tools/arch/fitness_gates.py:213, 250, 253`, `HearthAV/tools/arch/extract_py.py:231-257`
- **Reproducers:** `S1-11` (new class method sharing bare name `legacy_fn` hides `CogC=60` inside legacy cap `60`); `S1-12` (`SyntaxError` returns `errors=[]` in `evaluate_snippet`).
- **Fix:** Key caps by qualified name (`mod.py:Class.method` / `mod.py:func`); fail-closed in `evaluate_snippet` when `metrics.get("parse_error")` is set.

### `RC-15` — **MEDIUM**: `rc_compiler.py` Substring-Marker Verification Spoofable by Comments
- **Location:** `HearthAV/tools/arch/rc_compiler.py:140-145`
- **Reproducer (`S6-14`):** Comment-only stub files containing marker substrings produce `all_required_enforced=True, enforced=12/12`.
- **Fix:** Replace `needle in text` with executable self-probe assertions (or AST symbol checks + linked regression test execution).

### `RC-16` — **MEDIUM**: Meta-Goodhart Advisories Are Non-Blocking & Ignore `*args`/`**kwargs`
- **Locations:** `HearthAV/tools/arch/extract_py.py:169-175`, `HearthAV/tools/arch/fitness_gates.py:255-260`, `HearthAV/tools/gen_docs.py:279`
- **Reproducers:** `S1-10` (12 params + `*args`/`**kwargs` advisory-only); `S1-13` (59 micro-helpers, `total_cog_c=59`, `max_cog_c=1`).
- **Fix:** Count `vararg`/`kwarg` in `_param_count`; enforce a hard upper ratchet on per-function params (e.g., `<= 10` for new functions) and surface `total_cog_c` advisories in CI output.

### `RC-17` — **LOW**: `hearthscale.py sentinel` Exits `2` on Malformed CLI Flags
- **Locations:** `HearthAV/tools/hearthscale.py:79-101, 400`
- **Reproducer (`S7-02`):** `hearthscale.py sentinel --window-days abc` exits `2` via `argparse` before entering `_cmd_sentinel`'s `except Exception: return 0`.
- **Fix:** Clarify the documented contract ("exits 0 on runtime/git/data errors once CLI flags parse"), or catch `SystemExit` specifically in a `sentinel` wrapper if literal exit-0 on bad flags is desired.

---

## 5. Next Steps for Round 2 Closure

1. Fix all **3 CRITICAL** (`RC-01`..`RC-03`) and **7 HIGH** (`RC-04`..`RC-10`) defects in `HearthAV/tools/` (and `guard.py`/`recovery.py` depth guards for `RC-07`).
2. Address `RC-11`..`RC-16` (and clarify/fix `RC-17`).
3. Add a fresh Round-2 disjoint Red-Team corpus (`wargame_r2.py`, zero SHA-256 overlap with both `hs1_governance_corpus.json` and `wargame_r1.py`) and re-verify inside KVM with `gen_docs.py --check`, `hearth_contracts.py --check --verify-c`, and 256 KiB `< 250 ms` stress tests.
