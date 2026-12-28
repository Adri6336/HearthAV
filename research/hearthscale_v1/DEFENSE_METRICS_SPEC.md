# HearthScale v1 Defense & Complexity Metrics Specification (Session 17)

- **Program:** Session 17 — `HearthScale v1` (Implementing `research/proposals/hearthscale_complexity_v1/`)
- **Branch:** `research/hearthscale-v1` (branched from `main` at `fcc12b4`)
- **Date:** December 27, 2026
- **Authority:** Obeys HearthAV Laws 1–7 ([`SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md`](../SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md)) and Metrological Axioms `A1`–`A10` ([`auditing-methods/SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md`](../auditing-methods/SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md)).

---

## 1. Non-Compensatory Veto Aggregation Algebra

Per Metrological Axiom `A7` (non-compensatory safety aggregation), **no weighted average may mask a failing structural, security, or parity gate**. Let $\mathbf{m} = (m_1, \dots, m_{10})$ be the normalized KPI vector and $\mathcal{V} \subseteq \{1,\dots,10\}$ the veto set:

$$\text{Verdict}(\mathbf{m}) = \begin{cases} \texttt{REJECT} & \text{if } \exists i \in \mathcal{V} \text{ with } \text{veto\_pass}(m_i) = \text{False} \\ \texttt{ACCEPT} & \text{if } \forall i \in \{1,\dots,10\},\; \text{target\_pass}(m_i) = \text{True} \\ \texttt{CONDITIONAL\_REVISE} & \text{otherwise} \end{cases}$$

Uncertainty bounds use `research/auditing-methods/toolkit/audit_stats.py`:
- **Exact Clopper–Pearson 95% binomial CIs** (`clopper_pearson_ci(k, n, alpha=0.05)`) for all catch rates, false-block rates, ABI coverage fractions, and recall estimates.
- **Exact order-statistic distribution-free quantile bounds** (`quantile_ci` / empirical `p50`/`p95`/`p99`) for cold/warm fitness latency and 256 KiB parser-bomb stress runs.
- **Bit-exact SHA-256 reproducibility hash** across repeated runs (`deterministic_exact_match == True`).

---

## 2. Ten Quantitative KPIs & Pass Gates

| # | Key | Metric Name | Formula / Measurement Oracle | Target Gate | Veto? |
| :-: | :--- | :--- | :--- | :--- | :-: |
| 1 | `subsystem_pc_pct` | Subsystem Propagation Cost (`PC_sub`) | $\frac{1}{N^2}\sum_{i,j} V^*_{ij}$ on subsystem Python import DAG (MacCormack et al. 2006) | `<= 37.50%` | **YES** |
| 2 | `max_subsystem_scc` | Max Subsystem SCC Size | Largest Tarjan strongly connected component in subsystem DAG + upward stratum violations | `== 1` AND `0` upward edges | **YES** |
| 3 | `py_dl_drh` / `py_dl_undir` | Python Decoupling Level (`DL_DRH` & `DL_undir`) | **Both** (a) unmodified `exp1` undirected `V\DR` `DL_undir` (apples-to-apples comparison) and (b) true directed Mo et al. (ICSE 2016) / Wong et al. (2009) DRH `DL_DRH` | `DL_DRH >= 0.40` (report `DL_undir` honestly!) | Advisory (`DL_DRH` gate) |
| 4 | `new_cogc50_fnr_pct` | New `CogC > 50` Goodhart Blindness (`FNR`) | Fraction of planted & live new Python functions with Campbell (2018) `CogC > 50` missed by `A1` gate | `== 0.00%` | **YES** |
| 5 | `polyglot_ratchet_cov_pct` | Polyglot Ratchet Coverage | Fraction of required ratchets active & passing: Py (`LOC`, `CogC`, `nesting`, `docstrings`, `test orphans`), Rust (`file LOC`, `fn LOC`, `unsafe`, `unwrap`), C11 (`file LOC`, frozen legacy BPF), Bash (`file LOC`) | `== 100.0%` | **YES** |
| 6 | `manual_inventory_sites` | Manual Registration Fan-Out | Number of hand-edited files required to register a routine Python runtime module (was `11`) + 5-edition parity | `== 1` (`100%` 5-edition parity) | **YES** |
| 7 | `crosslang_abi_cov_pct` | Cross-Language ABI Contract Coverage | Fraction of C `_Static_assert` wire contracts matched by compile-checked Rust `size_of`/`offset_of!` or Python `ctypes.sizeof` assertions (overall `38`, active core `32`) | `>= 50.0%` overall (`100%` active core) | **YES** |
| 8 | `tcb_frozen_pass_pct` | TCB Freeze & Legacy BPF Compliance | `privileged-kernel` LOC `<= C0_baseline_loc`, `0` edits/growth in frozen legacy `confinement/{lsm,sensor}/`, `0` privilege-tier mismatches | `== 100.0%` | **YES** |
| 9 | `warm_fitness_p99_ms` | Warm Fitness Suite Latency & Determinism | Incremental content-SHA-256-cached `gen_docs.py --check` p99 latency + SHA-256 parity vs cold uncached run | `<= 500.0 ms` AND `100%` deterministic | **YES** |
| 10 | `adv_catch_pct` | Adversarial Governance Catch + Context + Router + ZREG | Evasion-probe catch rate (`0%` benign-twin false blocks), `CIRS hr_recall >= 90%`, `xlang_recall == 100%`, Context-Pack compression `>= 30×` at `100%` direct coverage, `ZREG == 100%` | `100%` catch, `0%` FP, `ZREG 100%` | **YES** |

---

## 3. Composite Reporting Index (`AHI` — Informational Only, Never Overrides Veto)

For continuity with `research/proposals/hearthscale_complexity_v1/SCIENTIFIC_REPORT_AND_PROPOSALS.md`, we also report the Architectural Health Index (`AHI` $\in [0, 100]$):

$$\text{AHI} = 100 \cdot \Big[0.20(1 - \text{PC}_{\text{sub}}) + 0.20\,\text{DL}_{\text{DRH}} + 0.15(1 - \text{FNR}_{\text{CogC50}}) + 0.15\,\text{ABI}_{\text{cov}} + 0.15(1 - \text{TCB}_{\text{excess}}) + 0.15\,\text{TestCov}_{\text{mod}}\Big]$$

Alongside `AHI_undir` computed with the unmodified `exp1` `DL_undir` for exact backward comparability with the proposal baseline.

---

## 4. Honest Epistemic Scope Rules (Law 7)

1. All synthetic adversarial governance probes live in ephemeral temporary directories — zero destructive mutations to live production files.
2. Live repo `C0_BASELINE` is re-measured directly from `HEAD` (`fcc12b4`) rather than copying stale proposal numbers from `e322e58` (notably, commit `b2be918` modularized `install-hearthav.sh` after the proposal was authored).
3. Static test-reference counts (`untested runtime modules`) measure *static test links*, not dynamic branch coverage; stated explicitly in every table.
4. Temporal-Coupling Sentinel (`hit@3`, `prec@3`) is evaluated chronologically (`70/30`, zero future leakage) and marked **advisory-only** unless precision clears the pre-registered blocking threshold (`>= 60%`).
5. Passing `HearthScale v1` complexity/governance gates guarantees *structural auditability and drift resistance*, NOT wild malware detection efficacy.
