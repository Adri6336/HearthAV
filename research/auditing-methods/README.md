# Scientific Auditing Methods for Linux AI-Era Security (`auditing-methods/`)

**Mission:** Linux users have historically relied on *"the Linux advantage"* without endpoint antivirus protection—a posture rendered obsolete by autonomous AI adversaries, polymorphic payloads, indirect prompt injection, confused-deputy agents, and machine-speed multi-process swarms. Protecting ordinary people ethically requires defense that actually works **and** auditing methods that withstand hostile scientific scrutiny rather than marketing claims.

**Status:** Complete research framework, 72-metric catalog, verified peer-reviewed literature review, live HearthAV static-audit mapping, and zero-dependency Python 3 metrology toolkit. **Zero production code inside `HearthAV/` was modified.**

---

## Navigation

| Document / Tool | Purpose |
| :--- | :--- |
| [`SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md`](SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md) | Why the Linux advantage collapsed, 7 AV benchmark failure modes, 10 Metrological Axioms (`A1`–`A10`), and 4 formal theorems (non-compensatory aggregation, base-rate PPV, Ville's inequality, finite-sample/Good–Turing blind-spot bounds). |
| [`CORE_METRICS_CATALOG.md`](CORE_METRICS_CATALOG.md) | All **72 empirical, disprovable, validatable metrics** (`AM-01`–`AM-72`) across **12 orthogonal domains** with exact formulas, independent oracles, $H_0$/falsifiers, CIs, Goodhart couplings, and HearthAV mappings. |
| [`metrics_catalog.json`](metrics_catalog.json) | Machine-readable JSON mirror of all 72 metrics (exact 1:1 parity enforced by unit tests). |
| [`STATISTICAL_VALIDATION_AND_FALSIFICATION_PROTOCOLS.md`](STATISTICAL_VALIDATION_AND_FALSIFICATION_PROTOCOLS.md) | Exact Clopper–Pearson & quantile power tables, continuous e-process auditing, 7 hardware-isolated lab protocols (`P1`–`P7`), and 4-valued Verdict Algebra. |
| [`LITERATURE_REVIEW.md`](LITERATURE_REVIEW.md) | 57 verified peer-reviewed citations across 8 scientific pillars. |
| [`HEARTHAV_LIVE_AUDIT_MAPPING.md`](HEARTHAV_LIVE_AUDIT_MAPPING.md) | Complete 72-metric mapping onto live HearthAV subsystems + honest 6-priority empirical gap register. |
| [`toolkit/audit_stats.py`](toolkit/audit_stats.py) | Zero-dependency Python 3 stdlib statistical metrology engine (exact Clopper–Pearson, Wilson, PPV, Ville, ECE/Brier, Subjective Logic, Good–Turing/Chao1, order-stat quantiles, POT-GPD, McNemar, Cohen's $\kappa$, veto-gated aggregation). |
| [`toolkit/audit_schema.py`](toolkit/audit_schema.py) | Catalog structural validator, Axiom `A1`–`A10` bundle enforcer, and read-only HearthAV static audit runner. |
| [`toolkit/test_audit_toolkit.py`](toolkit/test_audit_toolkit.py) | Complete `unittest` verification suite (statistical math, veto semantics, schema, live static audit, Markdown link integrity). |
| [`reports/hearthav_static_audit_baseline.json`](reports/hearthav_static_audit_baseline.json) | Generated reproducible static-audit snapshot over `HearthAV/docs/generated/codebase_graph.json` (honestly reporting `EPISTEMICALLY_INCONCLUSIVE` for runtime/HW/human gaps). |

---

## Quick Verification Commands

```sh
# 1. Regenerate & validate the read-only HearthAV static audit baseline
python3 research/auditing-methods/toolkit/audit_schema.py --generate-baseline

# 2. Run the full statistical metrology, schema, live audit & link-check test suite
python3 -B -m unittest discover -s research/auditing-methods/toolkit -p 'test_*.py' -v

# 3. Verify HearthAV repo docs & architecture drift gate remains clean
python3 HearthAV/tools/gen_docs.py --check
```

---

## Twelve Orthogonal Domains (`AM-01`–`AM-72`)

1. **`D1` (`AM-01`–`AM-06`)** — Telemetry Completeness, Kernel Observability & Cross-View Truth
2. **`D2` (`AM-07`–`AM-12`)** — Detection Efficacy Under Realistic Base Rates & Adaptive AI Adversaries
3. **`D3` (`AM-13`–`AM-18`)** — Statistical Calibration, Anytime-Valid Inference & Uncertainty Quantification
4. **`D4` (`AM-19`–`AM-24`)** — Static, Streaming, LangSec & AI/ML Supply-Chain Inspection
5. **`D5` (`AM-25`–`AM-30`)** — Live Memory, Process Identity & Execution-Time Containment
6. **`D6` (`AM-31`–`AM-36`)** — Network Defense, Encrypted Agentic C2 & Active Deception
7. **`D7` (`AM-37`–`AM-42`)** — Self-Protection, Confinement, Trust Boundaries & Cryptographic Integrity
8. **`D8` (`AM-43`–`AM-48`)** — Hardware Root-of-Trust, Offline Forensics & Active Recovery
9. **`D9` (`AM-49`–`AM-54`)** — Energy Physics, Silicon Efficiency, Latency & Thermal Governance
10. **`D10` (`AM-55`–`AM-60`)** — Human-Centered Explainability, Privacy & Anti-UI-Injection
11. **`D11` (`AM-61`–`AM-66`)** — Operational Governance, Maintainability & Structural Drift
12. **`D12` (`AM-67`–`AM-72`)** — Meta-Auditing & Scientific Validity of the Audit Itself
