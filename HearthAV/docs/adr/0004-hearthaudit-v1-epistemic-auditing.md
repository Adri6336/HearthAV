# 0004: HearthAudit v1 Epistemic Auditing, SAV-Audit Ledger & Zero-TCB Runner

- **Status:** Accepted
- **Date:** 2026-12-28
- **Pillars / Scope:** `D1–D12` / `H1–H12` — Offline epistemic verification, Merkle audit ledger, structural near-duplicate guarding, CIRS-coupled live probes, and CLI tooling
- **Trigger:** Cross-cutting audit infrastructure spanning `>= 3` subsystems, new [hearthaudit.py](../../tools/hearthaudit.py) gate in [check-source.py](../../packaging/check-source.py), and remediation of `AM-23` and `AM-57` defects caught by live probes

## Context

Prior to Session 18, HearthAV's 72-metric scientific auditing framework executed only `6/72` (`8.33%`) static census checks (`mean_u = 0.9201`), lacked automated defenses against subtle anti-cheat manipulations (`41.38%` catch rate), checked Red-Team corpus disjointness only by exact SHA-256 (missing `13/14` structural near-duplicates under `h4_raw`), had no tamper-evident longitudinal regression ledger, and offered no CIRS-coupled live probe runner. Meanwhile, privileged-kernel TCB LOC remained frozen at `147,463` LOC ([ARCHITECTURE_INDEX.md](../generated/ARCHITECTURE_INDEX.md)).

## Decision

1. **Zero-TCB `HearthAV/tools/` Placement:** Implement the entire auditing engine under `HearthAV/tools/audit_lab/` and its executable pure-stdlib CLI at [hearthaudit.py](../../tools/hearthaudit.py) — adding **`+0` LOC** to privileged-kernel TCB (`147,463` LOC preserved) and zero runtime imports from `HearthAV/src/` into offline research directories. Wire `hearthaudit.py run --tier S0 --json` as a fail-closed gate in [check-source.py](../../packaging/check-source.py) and stage `audit_lab/` alongside `hearthaudit.py`.
2. **Two-Layer Epistemic Verdict Algebra & Axiom A8 External Lock:** Separate `global_72_verdict` from `automated_scope_verdict` via `stats.dual_scope_aggregate` and enforce Axiom A1–A10 fail-closed in [schema.py](../../tools/audit_lab/schema.py):
   - Hard-lock wild/hardware/human metrics (`AM-11`, `AM-50`, `AM-53`, `AM-56`, `AM-72`) to `epistemic_u >= 0.50` (unmeasured default `u = 1.0`) unless backed by a valid SHA-256-bound `external_study_attestation`.
   - Hard-lock partial-external metrics (`AM-07`, `AM-65`) to `epistemic_u >= 0.50` without external attestation.
   - Reject `NaN`/`Infinity`, boolean-as-integer fields, inverted CIs, `same_process_self_report` with `u < 0.50`, `sample_size = 0` with `u < 1.0`, `veto_pass = False` hidden behind `u = 1.0`, veto-floor contradictions, symlinks (`O_NOFOLLOW`), deep nesting, and oversized JSON.
3. **RFC 6962 Domain-Separated Merkle SAV-Audit Ledger & Anytime-Valid E-Detectors:** Implement [ledger.py](../../tools/audit_lab/ledger.py) using `H(0x00 || utf8(leaf))` leaf digests and `H(0x01 || left || right)` internal nodes (duplicating odd trailing nodes), `O_NOFOLLOW` bounded reads, crash-safe atomic writes (`mkstemp` + `fsync` + `os.replace` + dir `fsync`), and nonparametric sequential regression e-detectors ([stats.py](../../tools/audit_lab/stats.py)) honoring Ville's inequality under optional stopping.
4. **Structural Token MinHash Near-Duplicate Guard (`AM-67`, `H4b`):** Replace `h4_raw` character n-gram Jaccard with `h4b_structural` ([meta_audit.py](../../tools/audit_lab/meta_audit.py)): NFKC + zero-width/homoglyph folding, comment stripping, alpha-renaming, URL/tmp-path canonicalization, deterministic 64-bit MinHash (`128` permutations), and a short-snippet minimal-pair security-diff guard preventing false positives on opposite-security twins (e.g., `chmod 700` vs `chmod 777`, `curl -o` vs `curl | sh`).
5. **CIRS-Coupled Selective Live Probes & Sanitized Elder Reporting:** Orchestrate Tier `S0`/`S1`/`S2` runs in [runner.py](../../tools/audit_lab/runner.py) across `D2`/`D3`/`D4`/`D7`/`D8`/`D9`/`D10`/`D11`/`D12`, routing changed files via HearthScale CIRS Tier `0–3` (failing closed on `../` escaping paths to full `S1`), computing live `AM-70` OICA, and rendering jargon-free Markdown via `render_elder_report` with ANSI/OSC, Bidi/zero-width, and HTML/Pango neutralization.

## Consequences

- **Measured Outcomes (KVM Linux 6.8 `C0` → `C2b`, `H1 = PASS` on `10/10` KPIs):**
  - Executable metric coverage: `8.33%` (`6/72`) → **`43.06%`** (`31/72`); mean epistemic uncertainty `u`: `0.9201` → **`0.6060`** (`automated_mean_u = 0.0848`). Both `global_72_verdict` and `automated_scope_verdict` honestly remain `EPISTEMICALLY_INCONCLUSIVE` until external physical/wild/human studies complete.
  - Anti-cheat schema rejection (`Suite A`): `41.38%` → **`100.0%`** (`19/19` adversarial caught, `0/8` valid FP).
  - Structural MinHash leakage guard (`Suite B`): `h4_raw` **falsified** at `7.14%` (`1/14`) → `h4b_structural` **`100.0%`** (`14/14` caught, **`0/10`** minimal-pair twin FP).
  - Merkle ledger & Ville e-detector (`Suite C`): **`10/10`** tamper vectors caught (`0/4` clean FP); `SAV` null alarm `1/100` (`CP95_U = 0.04656 <= 0.05`); `H1` power **`99/100`** (`99.0%`); 10k-trial MC betting/e-detector upper bounds `0.000474` and `0.004865`.
  - Elder benign-task false-alarm rate (`AM-08`): **`0/33`** (`0.0%`, `CP95_U = 0.0868`).
  - CIRS-coupled selective execution (`Suite F`): **`12/12`** (`100.0%`) regression recall, **`22.63×`** mean speedup (`5.27×` median) vs full `S1` (`4,870.2 ms`), warm `S0` `p99 = 15.13 ms` (gate `<= 1,000 ms`).
  - Live probe safety pass rate: `0.0%` → `91.67%` (`C2a`, `22/24`, catching 2 real bugs) → **`95.83%`** (`C2b`, `23/24`, `0` veto failures).
- **Real Defects Remediated During Session 18 (`+0` TCB LOC):**
  - **`AM-23` (LangSec DoS):** Fixed quadratic `O(n²)` brace/bracket scanning in [hearthshell_words.py](../../src/hearthshell/hearthshell_words.py).
  - **`AM-57` (Display Spoofing):** Closed zero-width format character (`ZWSP`/`ZWJ`) bypass in [offline_report.py](../../src/offline_rescue/offline_report.py).
- **Verification:** `python3 HearthAV/tools/hearthaudit.py run --tier S0 --json`, `python3 HearthAV/tools/gen_docs.py --check`, `python3 HearthAV/tools/hearth_contracts.py --check`, `python3 HearthAV/tools/hearthscale.py audit`, and `python3 -B -m unittest discover -s HearthAV/tests/docs -p 'test_*.py'`.
