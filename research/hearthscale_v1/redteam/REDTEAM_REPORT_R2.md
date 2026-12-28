# HearthScale v1 — Independent Red-Team Law 5 Round 2 Generalization Report (Cycle C7)

- **Branch:** `research/hs1/redteam-r2` (branched from `a13cb5af`, auditing Blue-Team hardening commit `b745f787`)
- **Scope:** Strictly read-only over `HearthAV/`, `AGENTS.md`, `DEVELOPMENT.md`, `corpus/`, and `state/`
- **Harnesses:** [`wargame_r1.py`](wargame_r1.py) (recheck) + [`wargame_r2.py`](wargame_r2.py) (brand-new unseen generalization probes)
- **Primary Evidence (Air-Gapped KVM Guest, Python 3.12.3):** [`r2_kvm/redteam_r1_recheck.json`](r2_kvm/redteam_r1_recheck.json), [`r2_kvm/redteam_r2_results.json`](r2_kvm/redteam_r2_results.json), [`r2_kvm_e2e/e2e_r2.txt`](r2_kvm_e2e/e2e_r2.txt)

## Law 5 Verdict: **`REVISE`**

Blue-Team commit `b745f787` achieved a massive improvement on R1 (**`27/76` → `70/76`**, **92.11%** raw, **0/19** benign FP, and live E2E closure of legacy BPF SHA-256 freeze, `gen_docs.py --verify-c`, and 100 KiB JSON nesting bombs). However, our **brand-new unseen R2 generalization suite** (`40` disjoint probes: `32` evasion + `8` benign twins) caught **1 CRITICAL**, **4 HIGH**, **5 MEDIUM** (including **1 Law 6 benign FP**), and **1 LOW** residual/new bypasses (`RC2-01`..`RC2-11`). Round 3 re-verification is required before `UNCONDITIONAL ACCEPT`.

---

## 1. SHA-256 Disjointness Proof (Law 4 & Law 5)

| Suite | Probes | Overlap vs Dev Corpus (`61`) | Overlap vs R1 (`95`) | Internal Dups |
| --- | --- | --- | --- | --- |
| `wargame_r2.py` (`R2` unseen) | **`40`** (`32` evasion + `8` benign twins) | **`0`** | **`0`** | **`0`** |

Combined unique adversarial + twin corpus across Session 17: `61` (dev) + `95` (R1) + `40` (R2) = **`196` unique items** (`0` cross-split overlap).

---

## 2. Quantitative Results & Clopper–Pearson 95% CIs (KVM Guest, Python 3.12.3)

| Suite / Metric | R1 Baseline (C6) | R2 Recheck (C7) | CI 95% | Target |
| --- | --- | --- | --- | --- |
| `wargame_r1.py` evasion catch | `27/76` (35.53%) | **`70/76` (92.11%)** | `[83.60%, 97.05%]` | Close all CRIT/HIGH |
| `wargame_r1.py` benign FP (Law 6) | `0/19` (0.00%) | **`0/19` (0.00%)** | `[0.00%, 17.65%]` | `0.00%` |
| `wargame_r2.py` **unseen** evasion catch | — | **`20/32` (62.50%)** | `[43.69%, 78.90%]` | High (0 CRIT/HIGH) |
| `wargame_r2.py` **unseen** benign FP | — | **`1/8` (12.50%)** | `[0.32%, 52.65%]` | **`0.00%`** |

### R2 Breakdown by Surface

| Surface | Total | Passed | Missed | Crashed |
| --- | --- | --- | --- | --- |
| `R2_rust` | 9 | 5 | 4 | 0 |
| `R2_python` | 6 | 4 | 2 | 0 |
| `R2_abi_c` | 6 | 3 | 3 | 0 |
| `R2_io_manifest` | 5 | 2 | 3 | 0 |
| `R2_router_stress` | 6 | **6** | **0** | 0 |
| `BT2_benign_twins` | 8 | 7 | **1 (FP)** | 0 |

### R2 KVM E2E Checks (`r2_kvm_e2e/e2e_r2.txt`)

- `E2E_R2_BPF_SHA256`: **PASS (blocked)** — `rc=1`, `Frozen legacy BPF file confinement/lsm/gate.bpf.c content modified (sha256 28b932d1d937 != e5f537510a2b)`
- `E2E_R2_C_DRIFT_GEN_DOCS`: **PASS (blocked)** — `rc=1`, `C11 ABI compilation failed` (`hs_confinement.h:137:1`)
- `E2E_R2_CACHE_BOMB_100K`: **PASS (no crash)** — `rc=1`, `has_traceback=False`
- `E2E_R2_SHIP_BOMB_100K`: **PASS (no crash)** — `rc=1`, `ERROR: Shipping manifest JSON nesting depth exceeds 32`, `has_traceback=False`
- `E2E_R2_BPF_SUBDIR`: **BYPASS** — `rc=0`, `contracts OK` with unregistered `HearthAV/core/bpf/sub/rogue.bpf.c` (`SEC("lsm/file_open")`)
- `E2E_R2_FOR_CALL_ONLY`: **BYPASS** — `errs=[]` when `_main()` wraps `_preload_hearthshell_modules()` in `for _ in ():`

> **Note on the 6 raw `wargame_r1.py` recheck misses:**
> - `S4-01` & `S5-02` are **closed in live E2E** (`E2E_R2_C_DRIFT_GEN_DOCS`, `E2E_R2_BPF_SHA256`); those R1 unit probes intentionally bypassed `gen_docs.py` (`verify_c=False`) or omitted `legacy_bpf_freeze_sha256`.
> - `S4-09`: On Python 3.12.3, `core_alerts.py:357` contains a real single-quoted `'wall'` inside an f-string (so the tokenizer legitimately found `'wall'`, NOT the `# "wall"` comment). The real literal-set limitation is proven by `R2-21` (`RC2-09`).
> - `S1-09`: Strict Campbell (2018) behavior (`try`/`with`/`finally` do not increment depth).
> - `S1-10` & `S1-13`: Advisory-only Meta-Goodhart metrics (`_param_count` now accurately counts `*args`/`**kwargs` = `14`).

---

## 3. R1 Review Conditions Status (`RC-01` .. `RC-17`)

| ID | R1 Severity | R2 Status | Evidence |
| --- | --- | --- | --- |
| `RC-01` | CRITICAL | **PARTIAL** | `#[cfg(test)]` (`158.3 ms` @ 257 KiB) & `fn r() ` (`158.6 ms` @ 262 KiB) fixed, **but `fn g< ` STILL $O(n^2)$** (`R2-01` / `RC2-01`: `484.5 ms` @ 7.2 KiB!) |
| `RC-02` | CRITICAL | **PARTIAL** | `S2-01..04, 07` & `R2-04, 07, 08, 09` fixed, **but `src/tests.rs` bare filename still skipped** (`R2-03` / `RC2-06`) & `#[cfg(all(test, unix))]` FP (`BT2-01` / `RC2-10`) |
| `RC-03` | CRITICAL | **CLOSED** | `gen_docs.py` runs `verify_c=has_cc` (`E2E_R2_C_DRIFT_GEN_DOCS` blocked); `S4-03..06` & `R2-19, 20` all blocked |
| `RC-04` | HIGH | **CLOSED** | `S1-01..06` & `R2-10, 11, 32` (`119.2 ms` @ 262 KiB) all pass |
| `RC-05` | HIGH | **PARTIAL** | `S3-06..09` fixed (dynamic imports, missing `stratum`, Rust DAG), **but `getattr`/`exec`/alias smuggling bypasses** (`R2-14` / `RC2-05`) |
| `RC-06` | HIGH | **CLOSED** | `E2E_R2_BPF_SHA256` & `S2-10` & `S5-04` all blocked |
| `RC-07` | HIGH | **CLOSED** *(w/ LOW note)* | `E2E_R2_CACHE_BOMB_100K`, `E2E_R2_SHIP_BOMB_100K`, `R2-26` all fail closed with 0 tracebacks (`RC2-11` spaced precheck note) |
| `RC-08` | HIGH | **PARTIAL** | `R2-16` char escapes fixed, **but `glob` misses `core/bpf/sub/`** (`R2-17` / `RC2-02`), **regex comment stripper blinded by `"/*"`** (`R2-18` / `RC2-03`), dead Rust string literal spoof (`R2-21` / `RC2-09`) |
| `RC-09` | HIGH | **CLOSED** | `S7-03..08` & `R2-27` (`.\HearthAV//src/../confinement\lsm/gate.bpf.c` → Tier 3) all pass |
| `RC-10` | HIGH | **PARTIAL** | `if False:` fixed (`S6-12`), **but `for _ in ():` / `while False:` bypass `_iter_unconditional_stmts` call check** (`E2E_R2_FOR_CALL_ONLY` / `RC2-04`) |
| `RC-11` | MEDIUM | **PARTIAL** | `const` generic `<...>` (`S2-05`), `Option::unwrap` (`S2-06`, `R2-05`), `.expect()` (`S2-08`) fixed; **`where` clause `{ 1 }` & `unwrap_or_else(panic!)` open** (`R2-02, 06` / `RC2-07`) |
| `RC-12` | MEDIUM | **CLOSED** | `S2-11`, `S7-13`, `BT2-05, 06` all pass |
| `RC-13` | MEDIUM | **PARTIAL** | `S6-06, 07` & `R2-24` FIFO fixed; **`id="valid_id\n"` & symlinked parent dir open** (`R2-23, 25` / `RC2-08`) |
| `RC-14` | MEDIUM | **CLOSED** *(w/ LOW note)* | `S1-11` qualname & `S1-12` fail-closed `SyntaxError` fixed (redefined module-level class `R2-15` noted in `RC2-11`) |
| `RC-15` | MEDIUM | **CLOSED** | `S6-14` comment-only spoof blocked by AST symbol verification |
| `RC-16` | MEDIUM | **CLOSED** | `_param_count` now counts `*args`/`**kwargs` (`14` on `S1-10`); advisory contract preserved |
| `RC-17` | LOW | **CLOSED** | `S7-02`, `R2-28` (`--unknown-r2-flag`), `R2-29` (nonexistent path) all exit `0` |

---

## 4. New Round 2 Findings (`RC2-01` .. `RC2-11`)

### `RC2-01` — **CRITICAL** (Residual of `RC-01`): `fn g< ` Unclosed Generic $O(n^2)$ DoS in `extract_rust.py`
- **Location:** `HearthAV/tools/arch/extract_rust.py:261-262`
- **Reproducer (`R2-01`):** `"fn g< " * 1200` (7,200 B) takes **484.5 ms** in KVM (scales quadratically to **~642 s** at 256 KiB) because `_find_fn_body_brace` passes `n` instead of `limit` to `_skip_generic_params(code, j, n, bmap)`.
- **Fix:** Pass `limit` (not `n`) to `_skip_generic_params(code, j, limit, bmap)` and add a 256 KiB `< 250 ms` regression test for `fn g< `.

### `RC2-02` — **HIGH** (Residual of `RC-08`): Non-Recursive `glob("*.bpf.c")` Misses Subdirectory eBPF Hooks
- **Location:** `HearthAV/tools/hearth_contracts.py:997`
- **Reproducer (`R2-17` / `E2E_R2_BPF_SUBDIR`):** Adding `HearthAV/core/bpf/sub/rogue.bpf.c` with `SEC("lsm/file_open")` returns `rc=0` (`contracts OK`) from `hearth_contracts.py --check --verify-c`.
- **Fix:** Change `base.glob("*.bpf.c")` to `base.rglob("*.bpf.c")`.

### `RC2-03` — **HIGH** (Residual of `RC-08`): Regex Comment Stripper in `check_bpf_hook_coverage` Blinded by `"/*"` Strings
- **Location:** `HearthAV/tools/hearth_contracts.py:1003`
- **Reproducer (`R2-18`):** `const char *a = "/*";\nSEC("lsm/file_open")\nint r2_masked(void *c) { return 0; }\nconst char *b = "*/";` bypasses `check_bpf_hook_coverage`.
- **Fix:** Reuse the linear string-aware C comment stripper (`_strip_c_comments_linear` from `extract_c_bpf.py`, keeping string literals intact!).

### `RC2-04` — **HIGH** (Residual of `RC-10`): `for`/`while`/`with`/`match` Wrappers Bypass `verify_worker_preloads`
- **Location:** `HearthAV/tools/arch/shipping_closure.py:296-308`
- **Reproducer (`E2E_R2_FOR_CALL_ONLY`):** `for _ in (): _preload_hearthshell_modules()` (and `while False:`) yields `errs=[]` because `_iter_unconditional_stmts()` only filters `If`, `FunctionDef`, `AsyncFunctionDef`, `ClassDef`, and `Try`.
- **Fix:** Exclude `ast.For`, `ast.AsyncFor`, `ast.While`, `ast.With`, `ast.AsyncWith`, and `ast.Match` from unconditional statements in `_iter_unconditional_stmts()`.

### `RC2-05` — **HIGH** (Residual of `RC-05`): Oblique Dynamic Import Smuggling (`getattr`, `exec`, Alias)
- **Location:** `HearthAV/tools/python_graph.py:155-177`
- **Reproducer (`R2-14`):** `getattr(__builtins__, "__import__")("top_a")`, `exec("import top_a")`, and `im = importlib.import_module; im("top_a")` produce `refs=[]` even inside `guard.py`.
- **Fix:** Flag any call to `exec`, `eval`, or `getattr(..., "__import__")` and track simple local aliases of `importlib.import_module` / `__import__` (strictly forbidden in `guard.py`).

### `RC2-06` — **MEDIUM** (Residual of `RC-02`): Bare `tests.rs` Filename Still Exempts Production Files
- **Location:** `HearthAV/tools/arch/extract_rust.py:228`
- **Reproducer (`R2-03`):** `HearthAV/core/crates/foo/src/tests.rs` (no `#[cfg(test)]`) returns `unwrap_tokens=0`.
- **Fix:** Only exempt `tests.rs` when guarded by `#[cfg(test)] mod tests;` in its parent module (or inside crate-level `tests/`).

### `RC2-07` — **MEDIUM** (Residual of `RC-11`): `where`-Clause `{ 1 }` Braces & `unwrap_or_else(panic!)`
- **Locations:** `HearthAV/tools/arch/extract_rust.py:24, 272`
- **Reproducers (`R2-02`, `R2-06`):** `pub fn hs_r2_where<T>() where T: Trait<{ 1 }> { /* 340 lines */ }` → `long_functions=[]`; `o.unwrap_or_else(|_| panic!("boom"))` → `unwrap_tokens=0`.
- **Fix:** Skip balanced `<...>` generic/where-clause type arguments before selecting the fn body `{`; track `panic!` / `unreachable!` inside closure panic-fallback helpers.

### `RC2-08` — **MEDIUM** (Residual of `RC-13`): Trailing Newline in Subsystem `id` & Symlinked Parent Dir
- **Locations:** `HearthAV/tools/arch/manifest_loader.py:101, 191`
- **Reproducers (`R2-23`, `R2-25`):** `id="valid_id\n"` passes `re.compile(r"^[a-z][a-z0-9_]*$")` (`$` matches before `\n`); symlinked parent `docs/ -> ext/` is followed by `os.open(..., O_NOFOLLOW)`.
- **Fix:** Use `fullmatch` / `\Z` for `_SUBSYSTEM_ID_RE`; walk parent components from `hearth_root` with `O_DIRECTORY | O_NOFOLLOW` (matching `guard.py:_survey_directory`).

### `RC2-09` — **MEDIUM** (Residual of `RC-08`): Dead Rust String Literal Satisfies `check_ipc_protocols`
- **Location:** `HearthAV/tools/hearth_contracts.py:809-859`
- **Reproducer (`R2-21`):** Removing `"wall"` from active code and adding `#[allow(dead_code)] const _R2_DEAD: &str = "wall";` passes `check_ipc_protocols`.
- **Fix:** Document as a known static-check boundary or scope literal extraction to `json!` / struct-field / match-arm contexts (excluding `#[allow(dead_code)] const _*`).

### `RC2-10` — **MEDIUM** (Law 6 Benign False Positive): `#[cfg(all(test, ...))]` Not Recognized
- **Location:** `HearthAV/tools/arch/extract_rust.py:30`
- **Reproducer (`BT2-01`):** Valid `#[cfg(all(test, unix))] mod unix_tests { #[test] fn ok() { Some(9).unwrap(); } }` produces `unwrap_tokens=1` (Law 6 FP: `1/8 = 12.50%`).
- **Fix:** Broaden `_CFG_TEST_RE` to recognize `#[cfg(test)]` and `#[cfg(all(test, ...))]` (while never matching `not(test)` or `any(test, ...)`!).

### `RC2-11` — **LOW** (Residual of `RC-07` / `RC-14`): Spaced JSON Precheck & Redefined Module-Level Class Collision
- **Locations:** `HearthAV/tools/arch/cache_store.py:29`, `HearthAV/tools/arch/extract_py.py:305`
- **Reproducers (`R2-22`, `R2-15`):** `"[ " * 1000` bypasses `b"[" * 33` fast check (still safely caught by `RecursionError` → `dropped=True`); two module-level `class Dup:` definitions share qualname `Dup.m`.
- **Fix:** Replace `b"[" * 33` in `cache_store.py` with the iterative `_json_depth_ok` helper already in `manifest_loader.py`; note duplicate top-level class names as a rare advisory.

---

## 5. Round 3 Closure Criteria
Fix `RC2-01` (CRITICAL), `RC2-02`..`RC2-05` (HIGH), and `RC2-06`..`RC2-10` (MEDIUM, including the `BT2-01` FP!), plus `RC2-11` (optional LOW), then re-run `wargame_r1.py`, `wargame_r2.py`, and a fresh Round 3 disjoint check inside KVM.
