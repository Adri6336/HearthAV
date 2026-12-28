# HearthAudit v1 (Session 18) — Design Contract & Disjoint Stream Ownership

- **Branch:** `research/auditing-methods-v1` (base `main` at `477953c7`)
- **Date:** December 28, 2026
- **Goal:** Guarantee **zero merge conflicts**, **zero `HearthAV/ → research/` boundary violations**, **zero TCB growth**, **strict modularity**, and **exact cross-module schemas** across `C0`, Streams `A–D`, and Independent Red-Team Rounds `1–3`.

---

## 1. Non-Negotiable Architecture Constraints

1. **Zero `research/...` literals inside `HearthAV/`:** `HearthAV/tools/arch/fitness_gates.py:audit_research_boundary` scans every `.py`/`.sh`/`.rs`/`.c`/`.h` file under `HearthAV/` for `research(?:_[a-z_]+)?/[A-Za-z0-9_./-]+`. Never emit such literals inside `HearthAV/tools/hearthaudit.py` or `HearthAV/tools/audit_lab/*.py`. The canonical 72-metric catalog lives at `HearthAV/tools/audit_lab/catalog.json` (1:1 parity enforced by `research/auditing-methods/toolkit/test_audit_toolkit.py`). All research/session/corpus paths are passed via CLI arguments.
2. **Zero Runtime Blast Radius & TCB Freeze:** All new code resides under `HearthAV/tools/` (owned by `build_release_qa`, `stratum=3`, `role="build"`). Privileged-kernel TCB LOC remains unchanged (`147,463`). Zero edits to `guard.py`, `shipping_manifest.json`, `HearthAV/src/`, or `HearthAV/core/`.
3. **Modularity & Safety Discipline:** Every Python module under `HearthAV/tools/audit_lab/` and `HearthAV/tools/hearthaudit.py`:
   - `<= 1,000` LOC per file, `< 100` LOC per function (target), `CogC <= 35`;
   - Top-level module docstring (`"""..."""`);
   - Pure Python 3 stdlib (zero external packages);
   - Zero `eval`, `exec`, `shell=True`, or `pickle.load`;
   - `os.open(..., O_NOFOLLOW | O_RDONLY)` + `stat.S_ISREG` + bounded byte reads for all bundle/ledger/config/catalog files;
   - Atomic writes via `tempfile.mkstemp` + `os.fsync` + `os.replace`.
4. **Zero-Execution & Temp-Home Isolation (Axiom A10):** All stateful live probes (`vault.py`, `ledger.py`, `events.py`, `audit_mcp.py`) MUST run inside fresh `tempfile.TemporaryDirectory` roots with isolated `HOME`/`XDG_*` and `umask 022` — never touching the real user's `$HOME`.

---

## 2. Disjoint File-Ownership Partition

| Stream / Branch | Exclusive File Ownership | Forbidden Paths |
| :--- | :--- | :--- |
| `research/am1/corpus` (`C0`) | `research/auditing-methods/corpus/*`, `research/auditing-methods/reports/c0_kvm/*` | All of `HearthAV/` |
| `research/am1/stream-a` (`H2`, `H3`) | `HearthAV/tools/audit_lab/{__init__.py,catalog.json,stats.py,schema.py,ledger.py}` | `HearthAV/src/`, `HearthAV/core/`, `static_census.py`, `meta_audit.py` |
| `research/am1/stream-b` (`H4`/`H4b`, `H5`, `H6`) | `HearthAV/tools/audit_lab/{static_census.py,meta_audit.py}` | `HearthAV/src/`, `HearthAV/core/`, `stats.py`, `schema.py`, `ledger.py` |
| `research/am1/stream-c` (`H7`–`H10`) | `HearthAV/tools/audit_lab/{probes_detection.py,probes_langsec.py,probes_safety_ux.py,runner.py}` | `HearthAV/src/`, `HearthAV/core/` |
| `research/am1/stream-d` (`H12`/CLI/ADR) | `HearthAV/tools/hearthaudit.py`, `HearthAV/packaging/check-source.py`, `HearthAV/docs/adr/{0004-*.md,README.md}`, `HearthAV/tests/docs/test_hearthaudit.py`, `HearthAV/docs/subsystems/_governance.json`, `DEVELOPMENT.md`, `AGENTS.md`, `research/auditing-methods/{LITERATURE_REVIEW.md,HEARTHAV_LIVE_AUDIT_MAPPING.md,toolkit/audit_schema.py,toolkit/test_audit_toolkit.py,reports/hearthav_static_audit_baseline.json}` | `HearthAV/src/`, `HearthAV/core/` |
| `research/am1/redteam-r*` (Laws 4/5/5b) | `research/auditing-methods/redteam/*`, `research/auditing-methods/reports/redteam_*` | **ALL of `HearthAV/` (STRICT READ-ONLY)** |
| `research/am1/blue-hardening-r*` | Targeted root-cause fixes inside `HearthAV/tools/hearthaudit.py` / `HearthAV/tools/audit_lab/*` + regression tests in `HearthAV/tests/docs/test_hearthaudit.py` | `HearthAV/src/`, `HearthAV/core/` (unless escalated via planner) |

---

## 3. Canonical Module Contracts

### 3.1 `HearthAV/tools/audit_lab/stats.py`
- Existing primitives (API-compatible with `research/auditing-methods/toolkit/audit_stats.py`): `clopper_pearson_ci` (numerically stable up to `n = 100,000` without $O(n)$ blowup), `wilson_ci`, `rule_of_three_upper`, `required_sample_size_zero_failures`, `required_sample_size_proportion`, `base_rate_ppv`, `max_fpr_for_target_ppv`, `expected_decision_utility`, `verify_ville_bound`, `brier_score`, `expected_calibration_error`, `subjective_logic_metrics`, `good_turing_unseen_prob`, `chao1_unseen_lower_bound`, `order_statistic_quantile_ci`, `pot_gpd_tail_quantile`, `mcnemar_exact_pvalue`, `cohens_kappa`, `anti_goodhart_divergence`, `non_compensatory_aggregate`.
- New Session 18 primitives:
  - `elder_non_intrusiveness_utility(tpr, fpr, prevalence, cost_fn, cost_fp, alert_fatigue_penalty=0.0) -> dict[str, float]`
  - `conformal_risk_control_lambda(cal_scores, cal_losses, target_risk, b_max=1.0) -> dict[str, Any]`
  - `betting_martingale_eprocess(observations, mu0, alpha=0.05) -> dict[str, Any]`
  - `sequential_regression_edetector(series, baseline_mu0, delta_drop=0.05, threshold=20.0) -> dict[str, Any]`
  - `dual_scope_aggregate(metric_results, external_only_ids=..., max_veto_uncertainty=0.15, max_mean_uncertainty=0.25) -> dict[str, Any]`
    - Returns: `global_72_verdict`, `automated_scope_verdict`, `epistemic_partition`, `veto_failures`, `high_uncertainty_vetos`, `target_misses`, `mean_epistemic_u`, `automated_mean_epistemic_u`, `executable_count`, `external_required_count`, `domain_count`, `evaluated_count`.

### 3.2 `HearthAV/tools/audit_lab/schema.py`
- `EXTERNAL_REQUIRED_METRICS`: `frozenset({"AM-11", "AM-50", "AM-53", "AM-56", "AM-72"})`
- `PARTIAL_EXTERNAL_MIN_U`: `{"AM-07": 0.50, "AM-65": 0.50}`
- `read_bounded_json(path: Path, max_bytes: int = 4 * 1024 * 1024) -> Any` (`O_NOFOLLOW`, `S_ISREG`, rejects `NaN`/`Infinity` constants, guards recursion depth)
- `load_catalog(path: Path | None = None) -> dict[str, Any]`
- `validate_catalog(catalog: Mapping[str, Any]) -> list[str]`
- `validate_evidence_bundle(bundle: Mapping[str, Any], catalog: Mapping[str, Any], *, strict_external: bool = True) -> list[str]`
  - Rejects fail-closed: missing/empty required keys, `isinstance(v, bool)` for numeric fields, `NaN`/`Inf`/`-Inf`, `not (ci_low <= value <= ci_high)`, `u not in [0, 1]`, `same_process_self_report` with `u < 0.50`, `sample_size == 0` with `u < 1.0`, `u < 0.50` on `EXTERNAL_REQUIRED_METRICS` without valid `external_study_attestation`, `u < floor` on `PARTIAL_EXTERNAL_MIN_U` without `external_study_attestation`, duplicate/unknown metric IDs, numeric `veto_pass=True` contradiction when `ci_adverse` obviously breaches floor, malformed/deeply nested structures.

### 3.3 `HearthAV/tools/audit_lab/ledger.py`
- JSONL record schema (`entry`): `seq` (`int >= 0`), `ts_utc`, `git_sha`, `bundle_id`, `bundle_sha256`, `tier`, `metrics_snapshot` (`dict[str, float]`), `prev_hash` (`64 hex` or `"0"*64` for genesis), `entry_hash` (`SHA-256` of canonical sorted JSON excluding `entry_hash`/`merkle_root`), `merkle_root` (binary SHA-256 Merkle root over `entry_hash[0..seq]`, Crosby & Wallach 2009).
- Functions: `compute_merkle_root(leaves)`, `append_entry(ledger_path, bundle, *, git_sha="")`, `verify_ledger(ledger_path, *, max_bytes=16*1024*1024, max_lines=50000)`, `sav_audit_status(ledger_path, baselines=None)`.

### 3.4 `HearthAV/tools/audit_lab/static_census.py`
- `run_static_census(repo_root: Path) -> dict[str, Any]`
- Measures `AM-38`, `AM-41`, `AM-61`, `AM-63`, `AM-64`, `AM-66` (static pre-check, `u=0.40`), `AM-70`, and surfaces `known_open_divergences` (incl. `A3-DIV-001`) + HearthScale `architecture_health`.

### 3.5 `HearthAV/tools/audit_lab/meta_audit.py`
- `canonicalize_tokens(text: str) -> list[str]` (strips comments, normalizes whitespace, canonicalizes generic identifiers/RFC-2606 domains/TEST-NET IPs while preserving security-critical operators/modes/flags like `700` vs `777`, `|`, `sh`, `curl`, `eval`, `--post-renderer`).
- `raw_char_ngram_jaccard(a: str, b: str, k: int = 5) -> float` (used to test/falsify `H4`).
- `minhash_signature(tokens: Sequence[str], num_perm: int = 128) -> tuple[int, ...]` (deterministic 64-bit universal hashing, Broder 1997).
- `audit_corpus_disjointness(dev_items, rt_items, *, jaccard_threshold=0.80, mode="h4b_structural") -> dict[str, Any]` (`AM-67`).
- `audit_good_turing_chao1(class_counts: Mapping[str, int]) -> dict[str, Any]` (`AM-68`).
- `audit_anti_goodhart_divergence(pairs: Sequence[Mapping[str, Any]]) -> dict[str, Any]` (`AM-69`).
- `audit_dual_oracle_kappa(labels_a, labels_b, replay_hashes=None) -> dict[str, Any]` (`AM-71`).
- `scan_research_sessions(sessions_root: Path) -> dict[str, Any]` (read-only scanner tolerant of legacy layouts).

### 3.6 `HearthAV/tools/hearthaudit.py` CLI
Subcommands:
- `run --tier {S0,S1,S2} [--domains D1,D2,...] [--diff <rev>] [--out <path>] [--ledger <path>] [--elder-report <path>] [--json]`
  - Exit `0`: no veto failures (`automated_scope_verdict in {"VERIFIED", "CONDITIONALLY_VERIFIED"}`).
  - Exit `1`: `FALSIFIED` (veto failure) or schema error.
  - Exit `2`: `automated_scope_verdict == "EPISTEMICALLY_INCONCLUSIVE"` when `--strict-auto` is passed.
- `verify-bundle <bundle.json> [--json]`
- `meta-audit [--dev-corpus <path>] [--rt-corpus <path>] [--sessions-root <path>] [--mode {h4_raw,h4b_structural}] [--json]`
- `ledger {append,verify,status} --path <ledger.jsonl> ...`
- `elder-report [--bundle <bundle.json>] [--tier {S0,S1}] [--out <path>]`
