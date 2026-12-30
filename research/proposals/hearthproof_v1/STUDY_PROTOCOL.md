# Study Protocol & Toolkit Integration Guide: `HearthProof v1`

**Operational Playbook for Integrating Formal Verification into HearthAV's Scientific Research Methodology (`Laws 1–7`, `HearthScale v1`, `HearthAudit v1`)**

- **Program:** `HearthProof v1` (`research/proposals/hearthproof_v1/`)
- **Date:** December 29, 2026
- **Baseline Revision:** `417518960b8bf2a3ec31dbdc8ebb2a855db59bb5`
- **H5 revision, 30 December 2026 UTC** — [H5a–H5c](#7-revised-h5-study) · [Related H8–H14 protocol](../unified_threat_detection_v1/STUDY_PROTOCOL.md)
- **Companions:** [`SCIENTIFIC_REPORT_AND_PROPOSALS.md`](SCIENTIFIC_REPORT_AND_PROPOSALS.md) · [`LITERATURE_REVIEW.md`](LITERATURE_REVIEW.md) · [`hypotheses.json`](hypotheses.json)

---

## 1. Purpose

This protocol specifies **exactly how to execute `HearthProof v1` inside HearthAV's existing 10-step Research Session Playbook** (`research/SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md`, Section 7) without disrupting existing VM workflows, breaking the `147,463`-LOC Privileged-Kernel TCB freeze (ADR-0002), or slowing down day-to-day CIRS Tier 0–1 development.

---

## 2. Proposed Directory Layout (Zero Runtime TCB Growth)

All formal specifications, proofs, model-checking harnesses, and verification scripts reside strictly in **Stratum 3 (`build_release_qa`)** and are **never** included in `HearthAV/src/audit_policy/shipping_manifest.json`:

```text
HearthAV/
├── proofs/                                   # Stratum 3 (build_release_qa), +0 runtime TCB LOC
│   ├── lean-toolchain                        # Pinned Lean 4 release (e.g., leanprover/lean4:v4.34.1)
│   ├── lakefile.toml                         # Minimal dependencies + per-target lean_libs
│   ├── lake-manifest.json                    # Pinned upstream Mathlib rev (cache-compatible)
│   ├── comparator/
│   │   ├── immune_ml.json                    # Challenge vs Solution config for Theorems 1, 2', 3
│   │   ├── policy_phase3.json                # Challenge vs Solution config for Phase 3 & hearth-policy
│   │   ├── ledger_rfc6962.json               # Challenge vs Solution config for SAV-Audit / hearth-ledger
│   │   └── conditional_evidence.json         # H5b model and H5c executable reference
│   ├── specs/                                # READ-ONLY for Blue-Team; owned by Red-Team / Spec Reviewer
│   │   ├── ImmuneML/Challenge.lean
│   │   ├── PolicyPhase3/Challenge.lean
│   │   ├── LedgerRFC6962/Challenge.lean
│   │   └── ConditionalEvidence/Challenge.lean
│   ├── solutions/                            # Blue-Team / Proof Agent writable workspace
│   │   ├── ImmuneML/Main.lean
│   │   ├── PolicyPhase3/Main.lean
│   │   ├── LedgerRFC6962/Main.lean
│   │   └── ConditionalEvidence/Main.lean
│   ├── cbmc/                                 # C11 / eBPF bit-precise harnesses
│   │   ├── policy_equiv_harness.c            # Dual-mode (#ifdef __bpf__ vs host) policy.h equivalence
│   │   ├── policy_invariants_harness.c       # unsafe_managed_image, quarantine, python-persist, classify
│   │   └── run_cbmc.sh
│   ├── kani/                                 # Safe Rust MIR bounded harnesses (feature-gated, zero prod code)
│   │   └── harnesses.md / crate-local #[cfg(kani)] modules
│   ├── prototypes/ConditionalEvidence/       # H5c offline implementations, excluded from shipping
│   │   ├── rust/
│   │   └── python/
│   └── diff_bridge/                          # Cedar-style 10^6-input differential fuzzers (Lean <-> Rust <-> Python)
│       ├── diff_immune_ml.py
│       ├── diff_policy.py
│       └── diff_evidence.py                  # H5c prototype traces, separate legacy score log
└── tools/
    └── hearthproof.py                        # Pure-stdlib CLI orchestrating CBMC/Kani/comparator/lean4lean + cert emission
```

### Standard `comparator.json` Template (Anti-Cheat Contract)
Every Lean 4 proof obligation uses a locked `comparator.json` configuration:

```json
{
  "challenge_module": "Specs.ImmuneML.Challenge",
  "solution_module": "Solutions.ImmuneML.Main",
  "theorem_names": [
    "HearthProof.ImmuneML.theorem1_dominance_envelope",
    "HearthProof.ImmuneML.theorem2_bateman_discretization_invariance",
    "HearthProof.ImmuneML.theorem2_bateman_strict_monotonicity",
    "HearthProof.ImmuneML.theorem3_zero_anchored_lyapunov_stability"
  ],
  "permitted_axioms": [
    "propext",
    "Classical.choice",
    "Quot.sound"
  ]
}
```

**Hard Rejection Rules:** Any proof containing `sorry`, `sorryAx`, `admit`, custom `axiom`, `Lean.ofReduceBool` / `native_decide`, `Lean.trustCompiler`, `unsafe`, `@[implemented_by]`, or type/universe mismatch against `Challenge.lean` fails closed with non-zero exit code.

---

## 3. Integrating `HearthProof v1` into HearthAV's 7 Scientific Laws

| Law | Existing Empirical Rule | `HearthProof v1` Formal Extension |
|---|---|---|
| **Law 1** (Falsifiable Hypotheses) | Record `problem`, `hypothesis`, `null_hypothesis`, numeric `acceptance_criteria` in `hypotheses.json`. | Add optional `verification_tier` (`V0`–`V3`) and `challenge_ref`. Mathematical & TCB safety claims must specify formal obligations or justify `V0`. |
| **Law 2** (`REJECTED`/`REVISED`) | Preserve falsified attempts as scientific evidence. | Record failed proof attempts, CBMC counterexample traces, and FPTaylor rounding counterexamples in `LAB_NOTEBOOK.md` (they expose real bugs!). |
| **Law 3** (Move the Goalpost) | Escalate benchmarks once accuracy saturates at `100%`. | Escalate assurance stratum: `V0` (100% corpus) $\to$ `V1` (bounded CBMC/Kani) $\to$ `V2` (Lean 4 spec + $10^6$ diff + `f64` envelope) $\to$ `V3` (direct code-to-spec proof). |
| **Law 4** (Independent Read-Only Red-Team) | Separate Red-Team branch with read-only access to `HearthAV/src/`, `tools/`, `tests/`. | **Structural Law 4:** Red-Team owns `HearthAV/proofs/specs/**/Challenge.lean` & `comparator/*.json`; Blue-Team owns `HearthAV/proofs/solutions/**` and is forbidden from modifying `specs/` or `comparator/`. |
| **Law 5** (Root-Cause Generalization) | 10–12 brand-new unseen generalization probes after Blue-Team fixes. | Every `RC-xx` root cause discovered in a verified subsystem must be encoded as a new theorem/assertion in `Challenge.lean` / CBMC / Kani (`hearthscale.py rc-compile` extension) so it can never regress. |
| **Law 6** (Benign Twins & Latency) | Pair threats with minimal-pair benign twins and enforce `p99` budgets. | Proof harnesses must assert **both** security rejection (unsafe denied) **and** liveness/benign preservation (e.g., `pip install --user` ordinary `.py`/`.so` never blocked by `is_python_site_persist`). Enforce CI verification latency budgets (`0 ms` Tier 0–1, $\le 90\text{ s}$ median Tier 2). |
| **Law 7** (Zero Regressions & Clean Docs) | Zero regressions on prior suites + `gen_docs.py --check EXIT 0`. | `hearthproof.py check --cirs` runs automatically alongside `gen_docs.py --check`, `hearth_contracts.py --check`, and `hearthaudit.py run --tier S0`. |

---

## 4. Branch & Multi-Agent Isolation Protocol (Law 4 Enforcement)

When executing a `HearthProof` research session (`Session N`):

1. **Session Integration Branch:** `research/hearthproof-v1` (branched from clean `main` at `41751896`).
2. **Spec / Red-Team Branch:** `research/hearthproof/specs-redteam`
   - **Exclusive write ownership:** `HearthAV/proofs/specs/**`, `HearthAV/proofs/comparator/**`, and adversarial smuggling/mutation suites (`research/hearthproof_v1/redteam/`).
   - **Read-only** on `HearthAV/src/`, `HearthAV/core/`, `HearthAV/confinement/`, `HearthAV/proofs/solutions/`.
3. **Blue-Team Proof & Harness Branches (parallel, disjoint file ownership):**
   - `research/hearthproof/cbmc-lsm` — owns `HearthAV/proofs/cbmc/`
   - `research/hearthproof/lean-immune` — owns `HearthAV/proofs/solutions/ImmuneML/` & `diff_bridge/diff_immune_ml.py`
   - `research/hearthproof/rust-policy-ledger` — owns `HearthAV/proofs/kani/` & `HearthAV/proofs/solutions/{PolicyPhase3,LedgerRFC6962}/`
   - `research/hearthproof/efuse-cirs` — owns `HearthAV/proofs/solutions/ConditionalEvidence/`, `HearthAV/tools/hearthproof.py`, and CIRS/HearthAudit wiring after `C0`–`C2` pass. The independent reviewer owns the earlier H5a replication.
4. **Automated Merge Guard:** `hearthscale.py hygiene` verifies that no Blue-Team commit modified `HearthAV/proofs/specs/` or `HearthAV/proofs/comparator/`.

---

## 5. CIRS Selective Routing & Caching Specification

Add a `proof_obligations` registry to `HearthAV/docs/subsystems/_governance.json` consumed by `HearthAV/tools/arch/cirs_router.py`:

```json
{
  "proof_obligations": [
    {
      "id": "PO-LSM-POLICY",
      "watch_paths": ["HearthAV/confinement/lsm/policy.h", "HearthAV/confinement/lsm/gate.h"],
      "cirs_tier": 3,
      "verifiers": ["cbmc:policy_equiv", "cbmc:policy_invariants"],
      "budget_seconds": 120
    },
    {
      "id": "PO-IMMUNE-ML",
      "watch_paths": ["HearthAV/src/immune/hearth_immune_ml.py"],
      "cirs_tier": 2,
      "verifiers": ["lean:immune_ml", "diff:immune_ml"],
      "budget_seconds": 90
    },
    {
      "id": "PO-POLICY-PHASE3",
      "watch_paths": ["HearthAV/src/audit_policy/decisions.py", "HearthAV/core/crates/hearth-policy/src/**"],
      "cirs_tier": 2,
      "verifiers": ["kani:hearth-policy", "lean:policy_phase3", "diff:policy"],
      "budget_seconds": 90
    },
    {
      "id": "PO-LEDGER-RFC6962",
      "watch_paths": ["HearthAV/core/crates/hearth-ledger/src/**", "HearthAV/tools/audit_lab/ledger.py"],
      "cirs_tier": 2,
      "verifiers": ["kani:hearth-ledger", "lean:ledger_rfc6962"],
      "budget_seconds": 90
    },
    {
      "id": "PO-H5-EVIDENCE",
      "watch_paths": [
        "HearthAV/core/crates/hearth-fusion/src/mesh/**",
        "HearthAV/src/monitoring/hearth_mesh.py",
        "HearthAV/src/monitoring/hearth_mesh_rules.py",
        "HearthAV/src/monitoring/hearth_mesh_bridge.py",
        "HearthAV/tests/monitoring/test_hearth_mesh*.py",
        "HearthAV/proofs/**/ConditionalEvidence/**",
        "HearthAV/proofs/comparator/conditional_evidence.json",
        "HearthAV/proofs/diff_bridge/diff_evidence.py"
      ],
      "cirs_tier": 3,
      "verifiers": ["baseline:efuse_v2", "kani:conditional_evidence", "lean:conditional_evidence", "diff:evidence"],
      "budget_seconds": 120
    }
  ]
}
```

**Routing Rules:**
- **No watched path touched (Tier 0–1):** `hearthproof.py check --files <diff>` exits `0` immediately (`0 ms` proof overhead).
- **Tier 2 watched path touched:** Run only matched `verifiers` using cached Mathlib `.olean` files; fail closed on any proof or differential mismatch.
- **Tier 3 path, `HearthAV/proofs/specs/**`, `HearthAV/contracts/**`, or escaping `../` path:** Fail closed to **full verification suite** including secondary `lean4lean` kernel replay.

---

## 6. Adversarial Evaluation Suites (`C0` Baseline & Law 4/5 Red-Team)

Before any production or toolkit integration graduates, `HearthProof v1` itself must pass three dedicated red-team suites:

1. **Suite P-A — Proof-Smuggling Adversarial Corpus (`>= 20` vectors, tests `H1`):**
   - Direct `sorry`, `admit`, `sorryAx`; custom `axiom`; `native_decide` / `ofReduceBool`; `unsafe` + `@[implemented_by]`; `@[extern]`; metaprogramming `addDecl`/`modifyEnv`; shadowing `_root_` definitions; weakening theorem types; universe specialization; stale `.olean` replay; mismatched `theorem_names`; modified `Challenge.lean` hash.
   - **Gate:** `100%` (`>= 20/20`) rejected, `0/10` valid proofs falsely rejected.
2. **Suite P-B — Seeded C/BPF Policy Mutations (`>= 12` vectors, tests `H2`):**
   - Off-by-one `home_len`, missing NUL terminator check, broken 8-byte unrolled chunk tail in `hearth_streq`, wrong octal mask in `unsafe_managed_image` (allowing group-writable or symlink/FIFO), prefix confusion (`/home/user2/.local/...` matching `/home/user/`), `is_python_site_persist` missing `.pth` or falsely blocking `.py` (`pip install --user`).
   - **Gate:** `100%` (`>= 12/12`) caught by CBMC with concrete counterexample trace.
3. **Suite P-C — Certificate Forgery & Axiom A8 Bypass Vectors (`>= 15` vectors, tests `H7`):**
   - Attempting to lower `u < 0.50` on `AM-07`, `AM-11`, `AM-50`, `AM-53`, `AM-56`, `AM-65`, `AM-72` using valid Lean certificates; mismatched `commit_sha` or `challenge_sha256`; disallowed axiom listed (`Lean.ofReduceBool`); missing `independent_checker` on `V3`; symlinked certificate file (`O_NOFOLLOW` test); `NaN` in `differential_trials`.
   - **Gate:** `100%` (`>= 15/15`) rejected by `audit_lab/schema.py`, `0/8` valid certificates falsely rejected.

---

## 7. Revised H5 study

H5 is a historical record. Run H5a at C0 and H5b → H5c at C3. Freeze the baseline, input generator, scoring equations, accepted domains, seeds, tools and trace digests before independent replication. Keep a separate record of the known discovery case. It cannot count as unseen evidence.

### H5a. Exact negative controls

Run this read-only example from the repository root at `41751896` or an identical version of the helper. It enumerates all inputs without random sampling. The independently written rational calculation specifies the pair order, coefficients and floor. Only the measured column calls production code.

```python
import itertools
import math
import sys
from fractions import Fraction as Q
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path("HearthAV/src/monitoring").resolve()))
import hearth_mesh_rules as rules

planes = "static kernel memory network deception intent immune integrity".split()
pairs = [(3, 1), (2, 3), (5, 1), (0, 3), (4, 1), (1, 6)]

def mix(xs):
    return (Q(2, 100) + Q(4, 100) * (Q(sum(xs), 8) +
            sum(xs[i] * xs[j] for i, j in pairs)) + Q(70, 100) * math.prod(xs))

xs = list(itertools.product((0, 2), repeat=8))
measured = [math.exp(rules.convex_mixture_log_e(dict(zip(planes, row)))) for row in xs]
floored = [mix([max(1, x) for x in row]) for row in xs]
raw = [mix(row) for row in xs]
assert max(abs(v - float(r)) for v, r in zip(measured, floored)) <= 1e-12
assert sum(v >= 20 for v in measured) == 93 and sum(floored)/256 == Q(237571, 12800)
assert sum(v >= 20 for v in raw) == 1 and sum(raw)/256 == 1
assert sum(mix([v] * 8) >= 20 for v in (0, 2)) == 1
assert sum(max(a, b) for a, b in itertools.product((0, 2), repeat=2)) / 4 == 1.5
```

Store each vector, its two exact scores and its measured value. A mismatch triggers baseline review. Do not tune expected counts to a new revision. The shared-input control isolates dependence even after removing the floor. The maximum control isolates selection bias. Neither result estimates deployment false positives.

### H5b. Conditional evidence

For minute $t$ of a UTC host-day, fix each binary predicate $X_{i,t}$ and a bound $q_{i,t}$ on its probability under **every** registered benign law conditional on the complete past. An example predicate is a fresh, attributable, independently recorded change with verified coverage. Model cue selection, observation loss and eligibility jointly. Treat many reports of one cause according to [H11](../unified_threat_detection_v1/SCIENTIFIC_REPORT_AND_PROPOSALS.md#h11-attribution-and-conservation-of-evidence). If no bound is justified before the bin, give that plane the neutral factor one. A frequency estimate from held-out data alone supplies no such guarantee.

For $0<q\le1$ choose $0\le\lambda\le1/q$ before observing the bin. Use $B=1+\lambda(X-q)$. The smallest factor is $1-\lambda q\ge0$ and its conditional mean is at most one. Apply the [weighted update](SCIENTIFIC_REPORT_AND_PROPOSALS.md#h5-revision-and-proof-obligations) with predictable weights. Preserve factors below one. No within-bin independence is assumed. A missing observation cannot be retroactively replaced by a favourable update. Halt and abstain for the rest of the day if a required premise or a trusted checkpoint is lost. Otherwise resume exactly once from the saved bin and state. No reset on process creation or mode changes.

- **Proofs.** Independently replay factor nonnegativity, the conditional step and the 1% bound on ever crossing 100 during the day. Record each assumption with a source, domain and reviewer. Separate assumptions proved for the generator from those still unverified in the field.
- **Nontrivial control.** Eight planes share a single independent Bernoulli draw each minute with $q=1/4$, $\lambda=2$ and weights $1/8$. Enumerate six minutes then use neutral factors. Only six consecutive hits cross 100. The first five give $(5/2)^5<100$. Weight the 64 leaves by their probabilities, yielding $1/4096$ for a crossing. The all-miss path stays below threshold.
- **Five invalid controls.** Require 5/5 failures of the appropriate premise or proof check for retrospective weight choice, flooring at one, multiplying simultaneous shared evidence, unbudgeted restart and an unsupported conditional bound. Include a valid control for each. Rejection of invalid inputs alone cannot establish the theorem.

### H5c. Differential and numerical checks

Use a locked Lean reference with exact rational arithmetic and an explicit finite-precision decision rule. Prototype the rule independently in Rust and Python under research isolation. Let $D=2^{40}$, $F_t=\sum_i w_{i,t}B_{i,t}$ and start both endpoints at one. Compute the following outward-rounded interval with exact intermediate ratios or checked arithmetic.

$$
L_t=\lfloor D L_{t-1}F_t\rfloor/D,\qquad
U_t=\lceil D U_{t-1}F_t\rceil/D.
$$

For nonnegative factors, induction gives $L_t\le M_t\le U_t$. Confirm a crossing only if $L_t\ge100$. If $L_t<100\le U_t$, report indeterminate and stop. Otherwise continue. Reject malformed or overflowing arithmetic and stop without an alarm. Compare both endpoints to the exact path up to stopping. Count suppressed crossings and abstentions separately. A crossing certified this way implies an exact crossing.

At freeze time specify the encoding and maximum numerator, denominator and intermediate widths, the eight-plane loop bound, the one-step input state and the checkpoint replay bound for Kani. Require a bounded check for every valid update and rejection branch, including equality at 100 and stale or repeated bin IDs. A one-step safety check cannot establish a full-day statistical guarantee. Use H5b for that obligation.

Freeze ≥100,000 distinct traces in each of five disjoint families and ≥1,000,000 total updates. Cover ordinary activity, shared causes and cue echoes, adaptive weighting and coverage loss, numeric boundaries including non-finite inputs, and checkpoint/restart transitions. Include all eight planes, both sides of 100 and exact equality. Record the first divergent prefix, decision, exact value, interval and reason. Require zero reference-decision differences, zero missed enclosures, zero unsafe numeric outcomes and zero bounded Kani failures. Report all abstentions and require both control outcomes. Give the legacy score its own column without requiring equality to the new statistic. A proof timeout or missing target is inconclusive. A valid counterexample is a failure.

## 8. Graduation & Verification Checklist (ADR-0005 Gate)

Before graduating `HearthProof v1` to `main`:

1. Author **ADR-0005** (`HearthAV/docs/adr/0005-hearthproof-v1-asymmetric-formal-verification.md`) documenting the `V0`–`V3` strata, `Challenge`/`Comparator` separation, and `+0` TCB LOC invariant.
2. Register `HearthAV/proofs/` and `HearthAV/tools/hearthproof.py` in `HearthAV/docs/subsystems/build_release_qa.json` (Stratum 3) and confirm zero presence in `HearthAV/src/audit_policy/shipping_manifest.json`.
3. Run the complete verification battery with **exit code 0**:
   ```sh
   python3 HearthAV/tools/hearthproof.py check --full --lean4lean
   python3 HearthAV/tools/gen_docs.py && python3 HearthAV/tools/gen_docs.py --check
   python3 HearthAV/tools/hearth_contracts.py --check
   python3 HearthAV/tools/hearthscale.py audit
   python3 HearthAV/tools/hearthaudit.py run --tier S0 --json
   python3 -B -m unittest discover -s HearthAV/tests/docs -p 'test_*.py'
   ```
4. Confirm Privileged-Kernel TCB LOC remains **`<= 147,463`** (`+0` growth) and `global_72_verdict` remains honestly `EPISTEMICALLY_INCONCLUSIVE` pending external physical/wild/human studies.
5. Obtain unconditional **`ACCEPT`** from Independent Red-Team across Suites P-A, P-B, P-C, H5a–H5c and 10+ unseen Law 5 generalization probes. Operational claims stay blocked wherever the benign law or conditional bounds lack independent support.
