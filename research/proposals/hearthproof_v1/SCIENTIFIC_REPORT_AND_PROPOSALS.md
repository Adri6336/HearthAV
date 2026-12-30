# Scientific Research Report & Proposal Paper: `HearthProof v1`

**Asymmetric Formal Verification, Proof-Carrying Specifications (`Challenge` / `Comparator`), and Zero-TCB-Growth Mathematical Assurance for HearthAV**

- **Program:** Pre-Session Scientific Feasibility Proposal (`research/proposals/hearthproof_v1/`)
- **Date:** December 29, 2026
- **Baseline Revision:** `417518960b8bf2a3ec31dbdc8ebb2a855db59bb5` (`Desktop 4.1.0~rc2~dev6.4.5`, `Unified Core 0.2.0`, Privileged-Kernel TCB frozen at `147,463` LOC)
- **Scope:** Read-only architectural & target readiness audit across HearthAV's confinement, pure policy, mathematical ML/e-fusion, and auditing surfaces (`20,160` LOC audited across core verification candidates). **Zero production files under `HearthAV/` were modified.**
- **Companion dossiers** — [Literature review](LITERATURE_REVIEW.md) · [Hypotheses](hypotheses.json) · [Study protocol](STUDY_PROTOCOL.md)
- **H5 revision, 30 December 2026 UTC** — The original H5 remains in the register as `REVISED`. H5a–H5c replace its acceptance criteria. Nine cards remain proposed. The [separate H8–H14 study](../unified_threat_detection_v1/SCIENTIFIC_REPORT_AND_PROPOSALS.md) defines what a sensor observation can support.

---

## 1. Abstract & Moral Mandate

HearthAV protects ordinary Linux users and older adults against autonomous AI-assisted malware, confused-deputy agents, and polymorphic implants without cloud telemetry or heavyweight local LLMs. Across Sessions 1–18, HearthAV built an unusually rigorous empirical engineering discipline: seven scientific laws (`Laws 1–7`), air-gapped KVM red-team wargames, strict TCB freezing (`147,463` LOC, ADR-0002), Phase 3 responsibility separation (`PHASE_3.md`), and the 72-metric epistemic auditing framework `HearthAudit v1` (ADR-0004).

Yet the late-2026 leap in formal reasoning and automated Lean 4 proof synthesis (demonstrated by multi-million-line, kernel-checked Lean 4 formalizations verified via `lake comparator` in minutes on commodity workstations) alters both sides of the security equation simultaneously:

1. **Offense gets formal reasoning:** An adversarial AI that can search source code systematically does not sample uniformly from a test corpus. It directly targets documented boundary conditions, `#ifdef __bpf__` vs. host-test divergences, floating-point cancellation regimes, and parser differentials outside any finite benchmark. As `HearthAudit v1` Theorem 4 (Good, 1953; Chao, 1984; Böhme & Falk, 2020) proves, $N$ passing tests only bound error on the tested distribution—never against an adversary that reads the code.
2. **Defense gains asymmetric verification:** Checking a formal proof against a compact specification (`Challenge` / `Comparator`) is orders of magnitude easier than finding an exploit or writing the proof. Unlike heuristic detectors, a machine-checked invariant enforced by a minimal trusted kernel cannot be socially engineered or adversarially perturbed—provided the specification faithfully models the runtime boundary.

This proposal introduces **`HearthProof v1`**: a zero-TCB-growth (`+0` runtime LOC), Stratum-3 (`build_release_qa`) formal verification workflow that plugs cleanly into HearthAV's existing scientific toolkit (`Laws 1–7`, `HearthScale v1` CIRS routing, and `HearthAudit v1` epistemic metrology). Rather than attempting to verify all `325,789` runtime LOC—which would cause crippling proof debt—`HearthProof v1` targets the **~5,800 LOC of highest-leverage pure math, policy, confinement, and ledger invariants** where HearthAV's own Law 5 red-team history proved empirical testing alone repeatedly missed subtle bugs.

---

## 2. Why HearthAV Is Uniquely Ready (Readiness Audit at `41751896`)

Most security projects cannot adopt formal methods without a multi-year rewrite because security logic is tangled into UI loops, global mutable state, and `unsafe` pointer arithmetic. HearthAV has **already paid most of that architectural cost**:

| Architectural Prerequisite | Already Present in HearthAV | Source of Truth |
|---|---|---|
| Pure decision extraction | Phase 3 explicitly separates **Analysis**, **Policy**, **Presentation**, and **System Operations** | `HearthAV/docs/PHASE_3.md`, `src/audit_policy/decisions.py` (`311` LOC) |
| Memory-safe, panic-free Rust core | `#![forbid(unsafe_code)]`, `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]` | `HearthAV/core/crates/hearth-policy/src/lib.rs` (`532` LOC) |
| Bounded C11 / eBPF policy surface | Fixed-bound loops (`HOME_SIZE`, `INTERPRETERS`, 256-byte leaf) & explicit `_Static_assert` ABI checks | `HearthAV/confinement/lsm/policy.h` (`425` LOC), `native/immune/hi_core.h` (`153` LOC) |
| Mathematical claims to audit | HearthImmune Theorems 1, 2′ and 3, the disputed OP-eFuse bound in H5a and HearthAudit ledger invariants | `src/immune/hearth_immune_ml.py` (`1,223` LOC), `core/crates/hearth-fusion/src/mesh/efuse.rs` |
| Strict TCB freeze & stratum isolation | 12-unit 4-stratum DAG + Stratum 3 `build_release_qa` + `O_NOFOLLOW` shipping closure | ADR-0001, ADR-0002, `docs/subsystems/_governance.json` |
| Selective diff-based risk routing | CIRS Tier `0–3` router + fail-closed escalation on escaping/TCB paths | `HearthAV/tools/arch/cirs_router.py` (`496` LOC), `tools/hearthscale.py` |
| Epistemic anti-cheat metrology | `HearthAudit v1` schema, Axiom A8 external locks, RFC 6962 `SAV-Audit` ledger | ADR-0004, `HearthAV/tools/audit_lab/{schema,ledger,stats}.py` |

### Empirical Evidence That Prose Proofs + Unit Tests Are Not Enough
HearthAV's own published lab notebooks demonstrate why machine-checked math-to-code verification has concrete, measurable ROI:
- In **`HearthImmune ML v2`** (`2026-12-25_HEARTHIMMUNE_ML_V2_LIQUID_BATTERY_PAPER.md`), Models `M8`–`M10e` passed internal benchmarks (`> 98.3%`), yet Law 5c–5g independent red-team rounds exposed **discrete-vs-continuous math breaks**: `15.9×` Bateman idle pumping (`L5E`), `+1.364` non-zero fast resting-bias drift while 100% idle (`L5F-RC2`), and missing `st.u_lat` in dormancy checks (`L5F-RC1`). Today, Theorems 1, 2′, and 3 in `M10f★` remain empirically spot-checked (`"verified to 1e-16"`, `"0 / 900 monotonicity drops"`, `"0 / 10,000"`).
- In **`HearthAV/confinement/lsm/policy.h`**, `hearth_streq` and `home_prefix_match` compile **two completely different implementations**: `#ifdef __bpf__` uses branchless 8/4/2/1-byte `memcpy` XOR accumulators and `volatile` `home_len` reloads to satisfy the kernel eBPF verifier, while `#else` uses a simple byte-by-byte loop executed by host unit tests (`test_gate.c`, `test_managed.c`). Host tests never execute the `#ifdef __bpf__` branchless logic!
- **HearthMesh** exposes a mathematical discrepancy even in exact arithmetic. [Python](../../../HearthAV/src/monitoring/hearth_mesh_rules.py#L909) floors input values at one. [Rust](../../../HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs#L708) floors log contributions at zero. Within a plane, [Python](../../../HearthAV/src/monitoring/hearth_mesh.py#L248) uses maxima and ordered products. An arithmetic-mean theorem alone cannot cover these operations. The [existing test](../../../HearthAV/tests/monitoring/test_hearth_mesh_v2.py#L352) counts live crossings but asserts bounds on a second expression without the floor.

### H5 revision and proof obligations

**H5a · Falsification.** Give each of eight planes an independent fair input of 0 or 2. Each has expectation one. For the current mixture the floor makes each input's mean $3/2$. Independence gives the exact fused expectation

$$0.02 + 0.04(3/2) + 0.24(3/2)^2 + 0.70(3/2)^8 = 237571/12800.$$

With five or more twos the product term alone reaches 22.4. With four or fewer the entire mixture is at most $0.02+0.08+0.96+11.2=12.26$. Exactly 93 of the 256 equally likely outcomes reach 20, above the 5% upper bound for a valid e-value. Local enumeration of the Python helper reproduced that count. This refutes its general input guarantee. It says nothing quantitative about the frequency of real user alerts. The independent replication and negative controls remain proposed.

**H5b · Replacement theorem.** Preserve OP-eFuse as a heuristic ranking baseline. The new test excludes its maxima, positive-only floors and continuous-time decay. For one benign host on one UTC day, track one distinct test over 1,440 fixed minutes. Let $\mathcal F_{t-1}$ contain the entire observable prefix, including cue decisions, missingness, past scores, configuration and restart state. For every law in a declared benign family, require nonnegative factors $B_{i,t}$ with $\mathbb E[B_{i,t}\mid\mathcal F_{t-1}]\le1$. Fix weights $w_{i,t}\ge0$ summing to one from that same past. Define

$$M_0=1,\qquad M_t=M_{t-1}\sum_{i=1}^8 w_{i,t} B_{i,t}.$$

Conditional linearity gives $\mathbb E[M_t\mid\mathcal F_{t-1}]\le M_{t-1}$, even when same-minute observations are dependent. Ville's inequality gives $\Pr(\max_{t\le1440}M_t\ge100)\le0.01$. This is a proof sketch for a candidate under assumptions. The [protocol](STUDY_PROTOCOL.md#h5b-conditional-evidence) specifies a factor construction and tests against vacuous success. No calibration of real sensors is assumed. Further days, hosts, parallel tests or separate policies need their own error accounting. The statistic measures evidence against the specified benign law. Estimating the probability of a threat requires a separate model.

**H5c · Implementation.** Compare the new reference and two offline prototypes on identical traces. Keep a second, separate record of differences from the legacy ranking score. Include decision thresholds, rounding, lost telemetry, duplicate causes, restarts and checkpoint continuity. The V2 target here applies only to the named research implementations. Production V2 would require its own numerical bounds and differential evidence. V3 requires a direct refinement argument. Record an unverified premise, changed baseline or timeout separately from a counterexample.

---

## 3. Mathematical & Epistemic Framework: Extending HearthAudit with Verification Strata (`V0`–`V3`)

A central danger of formal methods in security is **epistemic over-claiming**: proving a theorem about an abstract model and pretending it proves real-world immunity. `HearthProof v1` prevents this by introducing an **orthogonal Verification Stratum (`V0`–`V3`)** that strictly obeys `HearthAudit v1` Axioms `A1`–`A10`:

| Stratum | Verification Class | What It Guarantees | What It Does **NOT** Guarantee | Primary Tools |
|---|---|---|---|---|
| **`V0`** | Empirical / Statistical (current baseline) | Finite-sample confidence bounds (`Clopper–Pearson`, `e-detectors`, KVM red-team) | Absence of adversarial corner cases outside sampled corpus | `hearthaudit.py`, KVM lab |
| **`V1`** | Bit-Precise Bounded Model Checking | Exhaustive absence of UB, OOB, panics, overflow, and host-vs-BPF divergence up to explicit input/loop bounds | Unbounded inputs beyond unwinding bound; external OS/hardware bugs | **CBMC** (C11/BPF), **Kani** (Rust MIR) |
| **`V2`** | Deductive Spec + Differential Parity (*Cedar* model) | Machine-checked mathematical theorem over executable Lean 4 oracle + $\ge 10^6$-input differential parity + IEEE-754 error envelope against production Rust/Python | Unverified corner outside differential sampling on the production code itself (bounded by `V1` where paired) | **Lean 4** + **Mathlib** + **FPTaylor** + differential harness |
| **`V3`** | Machine-Checked Code-to-Spec Proof | Direct deductive proof linking extracted/annotated production Rust/C code to the Lean 4 / Verus specification, replayed by an independent kernel | Compiler/hardware/kernel-verifier bugs; real-world ecological prevalence (Axiom A8) | **Aeneas/Charon → Lean 4** or **Verus**, gated by **`lake comparator`** + **`lean4lean`** |

### Non-Negotiable Epistemic Invariant (Axiom A8 Preservation)
For every HearthAudit metric $m \in \{\text{AM-01}, \dots, \text{AM-72}\}$:
- Formal proof certificates (`V1`–`V3`) may reduce epistemic uncertainty $u_m$ **only for closed-world code, mathematical, and structural metrics** (e.g., `AM-10` monotonicity, `AM-19` LangSec non-ambiguity, `AM-42` ledger tamper soundness, Phase 3 policy non-collapse).
- **Axiom A8 External-Evidence Locks remain strictly inviolable:** Wild-malware, physical-hardware, and human-factors metrics (`AM-07`, `AM-11`, `AM-50`, `AM-53`, `AM-56`, `AM-65`, `AM-72`) **cannot** have $u_m$ lowered below `0.50` by any formal proof artifact. A theorem about code never substitutes for real-world measurement.

---

## 4. Four Architectural Pillars of `HearthProof v1`

### Pillar 1 (`P1`): `Challenge` / `Comparator` Anti-Cheat Proof Separation (Structural Law 4)
Inspired directly by Lean 4's `lake comparator` workflow (`challenge_module` vs. `solution_module`) and `lean4lean` independent kernel replay:
- **Physical Role Split:** Under `HearthAV/proofs/` (Stratum 3 `build_release_qa`, excluded from `shipping_manifest.json` -> **`+0` LOC runtime TCB**):
  - `HearthAV/proofs/specs/<domain>/Challenge.lean` — Owned strictly by the **Independent Red-Team / Specification Reviewer** (matching Law 4). Contains only clean, human-auditable definitions and `sorry`-stubbed target theorem statements.
  - `HearthAV/proofs/solutions/<domain>/` — Owned by the **Blue-Team / Proof Engineer (or AI Proof Agent)**. Contains all proof scripts, helper lemmas, and tactics. Blue-Team **cannot modify `Challenge.lean`**.
  - `HearthAV/proofs/comparator/<domain>.json` — Declares `challenge_module`, `solution_module`, exact `theorem_names`, and locks `permitted_axioms` strictly to `["propext", "Classical.choice", "Quot.sound"]`.
- **Two-Stage Anti-Cheat Gate:**
  1. `lake comparator <domain>.json` rejects any `sorry`, `admit`, custom `axiom`, `native_decide`, `unsafe`/`implemented_by`, definition shadowing, or universe/type weakening.
  2. On CIRS Tier 3 merges and release tags, **`lean4lean`** replays the compiled `.olean` environment with an independent Lean-in-Lean kernel checker, eliminating single-kernel trust risk.

### Pillar 2 (`P2`): Polyglot Verification Stack Matched to HearthAV's Three Regimes (ADR-0002)

Rather than forcing one tool across four languages, `HearthProof v1` maps each HearthAV language & parity regime to its highest-leverage verifier:

```mermaid
flowchart LR
    subgraph Spec["Trusted Spec Layer (Red-Team Owned, Stratum 3)"]
        CH["Challenge.lean + comparator.json\n(Permitted axioms: propext, choice, Quot.sound)"]
    end

    subgraph C_BPF["C11 & eBPF LSM"]
        POL["confinement/lsm/policy.h (425 LOC)\nexec-gate/gate.c (290 LOC)"]
        CBMC["CBMC Dual-Mode Harness\n(__bpf__ == host, 0 UB/OOB)"]
        POL --> CBMC
    end

    subgraph RUST["Safe Rust Core (#![forbid(unsafe_code)])"]
        CR["hearth-policy (532 LOC)\nhearth-ledger (377 LOC)\nhearth-fusion/mesh/efuse.rs"]
        KANI["Kani Bounded Proofs (CI, V1)\n0 panics, NaN/overflow-safe"]
        AEN["Aeneas/Charon -> Lean 4\nor Verus (Unbounded, V3)"]
        CR --> KANI
        CR --> AEN
    end

    subgraph MATH["Python Math & Pure Policy (Cedar Model, V2)"]
        PY["hearth_immune_ml.py (Theorems 1-3)\naudit_policy/decisions.py (311 LOC)\naudit_lab/ledger.py (605 LOC)"]
        LEAN["Executable Lean 4 Model + Mathlib\n+ FPTaylor f64 Error Envelopes"]
        DIFF["10^6-Input Differential Fuzzer\n(Lean 4 <-> Rust <-> Python)"]
        PY --> DIFF
        LEAN --> DIFF
    end

    AEN --> CH
    LEAN --> CH
    CH --> CMP["lake comparator + lean4lean"]
    CBMC --> CERT["SHA-256 Proof Certificate\n-> SAV-Audit Ledger (V1-V3)"]
    KANI --> CERT
    CMP --> CERT
```

#### Priority Target Queue (Ranked by Security ROI / LOC)

| Priority | Target Artifact(s) | LOC | Stratum | Concrete Formal Obligations |
|---|---|---|---|---|
| **T1** | `confinement/lsm/policy.h` | `425` | `V1` (CBMC) | 1. `#ifdef __bpf__` $\equiv$ `#else` for `hearth_streq` & `home_prefix_match` across all bounded lengths/buffers.<br>2. `unsafe_managed_image` rejects all non-regular, non-root, group/world-writable, or write-opened images.<br>3. `is_quarantine_path`, `is_hearth_state_secret`, `is_python_site_persist`, `classify_access`: zero OOB reads, zero prefix-confusion bypasses (`/home/user2` vs `/home/user/`). |
| **T2** | `src/immune/hearth_immune_ml.py` (`M10f★`) | `1,223` (core ~`250`) | `V2` (Lean 4 + FPTaylor) | 1. **Theorem 1** (partial-order dominance limit).<br>2. **Theorem 2′** (dual-scale Bateman exact discretization invariance & strict coordinate monotonicity $\forall \Delta t > 0$).<br>3. **Theorem 3** (zero-anchored Lyapunov resting equilibrium $h(0)=0 \implies$ zero idle upward drift).<br>4. IEEE-754 `f64` error envelope + $10^6$-input differential parity. |
| **T3** | `src/audit_policy/decisions.py` + `core/crates/hearth-policy/src/lib.rs` | `311` + `532` | `V1` (Kani) + `V2/V3` (Lean 4 / Aeneas) | 1. Phase 3 fail-closed non-collapse (incomplete/stale/malformed $\neq$ benign clearance; no auto-containment on partial coverage).<br>2. Panic-freedom, canonical TOML serialization round-trip, default-deny profile monotonicity (`Lockdown`/`Strict` $\ge$ `Balanced`). |
| **T4** | `core/crates/hearth-ledger/src/lib.rs` + `tools/audit_lab/ledger.py` | `377` + `605` | `V1` (Kani) + `V2` (Lean 4) | 1. RFC 6962 domain separation (`0x00` vs `0x01`) + odd-node handling eliminates CVE-2012-2459 second-preimage tree duplication.<br>2. Append-only prefix consistency & tamper detection soundness. |
| **T5** | `mesh/{efuse,mod,cluster,checkpoint,voi}.rs` and `hearth_mesh{,_rules,_bridge}.py` as baselines | Scope by transition | V0 baseline, V1 bounded checks, V2 target for the offline model only | H5a reproduces the counterexample. H5b proves the conditional bound for a separate model. H5c compares research implementations and checks numerical decisions. |
| **T6** | `contracts/{bpf_abi,ipc_protocols,native_ffi}.json` + binary pre-filters | `55 KiB` JSON | `V2` (EverParse-style canonical specs) | 1. Cross-language struct size/alignment/offset consistency.<br>2. Non-malleability of canonical header recognizers (closing LangSec `AM-19` classes beyond $N=300$). |

### Pillar 3 (`P3`): Native Integration into HearthAV's Scientific Toolkit (`Laws 1–7`, `HearthScale`, `HearthAudit`)

`HearthProof v1` is designed as a **drop-in extension** of HearthAV's existing tooling—not a parallel bureaucracy:

1. **Extending `Laws 1–7` (`SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md`):**
   - **Law 1 (`hypotheses.json`):** Add optional `verification_tier` (`V0`–`V3`) and `challenge_ref` fields. Any hypothesis claiming a mathematical invariant or TCB safety property *must* either declare a `Challenge` obligation or explicitly justify why `V0` empirical testing suffices.
   - **Law 4 (Independent Read-Only Red-Team):** Red-Team gains a dual superpower:
     1. Author/lock `Challenge.lean` (or CBMC/Kani assertion contracts) on the read-only spec branch so Blue-Team cannot move goalposts or weaken theorems.
     2. Focus human/AI adversarial effort on **what the proof did NOT prove** (assumption boundaries, OS/kernel TOCTOU, spec-to-runtime gaps, hardware side channels)—instead of wasting red-team cycles re-discovering arithmetic bugs that a verifier catches automatically!
   - **Law 5 (Root-Cause Generalization):** Whenever Red-Team discovers a root cause (`RC-xx`) in a verified subsystem, **the fix does not graduate until the corresponding invariant is added to `Challenge.lean` / CBMC / Kani**—turning every Law 5 root cause into a permanent, mathematically un-regressable ratchet (extending `hearthscale.py rc-compile`).

2. **CIRS-Coupled Selective Verification (`HearthScale v1` — `tools/arch/cirs_router.py`):**
   Add a declarative `proof_obligations` table to `HearthAV/docs/subsystems/_governance.json` mapping file globs to proof targets:
   - **CIRS Tier 0 / Tier 1** (docs, UI, non-verified helpers): **0 proof checks (`0 ms` overhead)**.
   - **CIRS Tier 2** (edits touching `hearth_immune_ml.py`, `decisions.py`, `hearth-policy`, `ledger.py`): run **only** the affected Kani/CBMC harness + cached `lake comparator` target ($\le 90\text{ s}$ target with content-addressed `.olean` cache). The proposed H5 watch list uses Tier 3.
   - **CIRS Tier 3** (edits touching `confinement/lsm/`, `contracts/*.json`, `Challenge.lean`, escaping `../` paths, or release tags): **fail-closed full suite** (`CBMC` + `Kani` + `lake comparator` + `lean4lean` + differential parity).

3. **Honest Epistemic Reporting (`HearthAudit v1` — `tools/audit_lab/`):**
   - Extend `audit_lab/schema.py` with an optional `formal_proof_attestation` object:
     ```json
     {
       "verification_stratum": "V2",
       "tool": "lean4-comparator+lean4lean+fptaylor",
       "toolchain": "leanprover/lean4:v4.34.1",
       "commit_sha": "<40-hex>",
       "challenge_sha256": "<64-hex>",
       "permitted_axioms": ["propext", "Classical.choice", "Quot.sound"],
       "independent_checker": "lean4lean",
       "differential_trials": 1000000,
       "differential_discrepancies": 0
     }
     ```
   - Bind every certificate into the RFC 6962 `SAV-Audit` ledger (`audit_lab/ledger.py`).
   - Enforce **hard Axiom A8 guardrails** in `schema.py`: reject any run attempting to use a `formal_proof_attestation` to lower `epistemic_u` below `0.50` on externally locked metrics (`AM-07`, `AM-11`, `AM-50`, `AM-53`, `AM-56`, `AM-65`, `AM-72`).
   - Update `render_elder_report` to keep plain-English honesty: *"Math and policy rules verified automatically on our code; real-world field testing still required."*

4. **Strict Compliance with `DEVELOPMENT.md` & `AGENTS.md`:**
   - All formal artifacts live under `HearthAV/proofs/` (registered in `HearthAV/docs/subsystems/build_release_qa.json`, Stratum 3).
   - Explicitly excluded from `shipping_manifest.json`, `/usr/lib/hearthav/`, `HearthAV-Setup.run`, and Debian Live Rescue bundles.
   - **Zero runtime dependencies** on Lean, CBMC, Kani, or Z3 for end users. **Zero LOC added to the `147,463`-LOC Privileged-Kernel TCB.**

### Pillar 4 (`P4`): Pre-Registered Phased Rollout (`C0`–`C4`) & Hypotheses (`H1`–`H7`)

| Cycle | Focus | Hypotheses | Key Deliverable & Numeric Gate |
|---|---|---|---|
| **`C0`** | Baseline & Mutation Benchmark | **H5a** | Freeze P-A (20), P-B (12), P-C (15) and the H5a independent enumeration, shared-input and maximum controls. Record baseline coverage. |
| **`C1`** | Infrastructure + Kernel LSM Gate | **`H1`, `H2`** | Stand up `HearthAV/proofs/` + `lake comparator` + `lean4lean` gate (`20/20` smuggling vectors rejected, `+0` TCB LOC) and CBMC dual-mode equivalence proofs for `confinement/lsm/policy.h` (`12/12` seeded C/BPF bugs caught, $\le 120\text{ s}$). |
| **`C2`** | Math Core + Phase 3 Policy/Ledger | **`H3`, `H4`** | Prove `HearthImmune` Theorems 1, 2′, 3 in Lean 4 + FPTaylor `f64` error bounds + $10^6$ differential trials (`0` discrepancies); verify `hearth-policy`, `hearth-ledger`, and `decisions.py` via Kani + Lean 4 (`0` panics, RFC 6962 & Phase 3 non-collapse proved). |
| **`C3`** | Evidence process and CIRS routing | **H5b, H5c, H6** | Prove the conditional model, then require ≥500,000 traces and ≥1,000,000 updates with zero decision or enclosure failures. H6 targets 12/12 seeded breaks, no proof runs at Tier 0–1 and ≤90 s median Tier 2. |
| **`C4`** | HearthAudit Integration + Red-Team | **`H7`** | Integrate `V0`–`V3` & `formal_proof_attestation` into `audit_lab/schema.py` & `SAV-Audit` ledger (`15/15` forgery/Axiom-A8 bypasses rejected); Independent Red-Team Law 4/5 audit & ADR-0005 graduation. |

---

## 5. Honest Limitations, Failure Modes & Proof-Debt Governance

Honoring Law 2 and HearthAudit's epistemic discipline, `HearthProof v1` explicitly tracks five failure modes that formal verification does **not** magically erase:

1. **The Specification Gap:** A machine-checked proof guarantees that code satisfies `Challenge.lean`, *not* that `Challenge.lean` captures the real-world threat. **Mitigation:** Independent Read-Team owns `Challenge.lean` (Law 4) and audits specifications explicitly against kernel semantics (`exec.c`, `binfmt_elf.c`, `apparmor/domain.c`) and user threat models.
2. **The Real-to-Float Gap (`V2`):** A Mathlib theorem over $\mathbb{R}$ can fail in IEEE-754 `f64` due to catastrophic cancellation, subnormal flushing, or `NaN` propagation. **Mitigation:** Require explicit FPTaylor/interval round-off bounds + Kani `NaN`-freedom checks + $\ge 10^6$-input differential testing (never declare `V2` on real-valued proofs alone).
3. **Proof Maintenance Debt (Brooks, 1987; He et al., 2025):** Verifying volatile code stalls velocity. **Mitigation:** Hard scope cap via HearthScale's `3:1` feature-to-consolidation thermostat—only stable, leaf/pure policy, confinement, ledger, and mathematical invariants may enter `HearthAV/proofs/`. Never formalize GTK UI, systemd orchestration, or rapidly churning heuristic vocabularies.
4. **Toolchain & Kernel Trust Assumptions:** CBMC/Kani trust SAT/SMT solvers and MIR/C lowering; Lean trusts its C++ kernel (`v4.34.1`); Linux eBPF trusts the host kernel verifier (Agni, 2023) and JIT (JITTERBUG, 2020). **Mitigation:** Dual-kernel checking (`lean4lean` alongside C++ Lean), dual-tool triangulation (Kani + Lean differential testing), and preserving HearthAV's defense-in-depth confinement + KVM behavioral probing.
5. **Compute & Build Budget:** Building Mathlib from scratch is heavy. **Mitigation:** Pin upstream Mathlib `.olean` caches (`lake exe cache get`), isolate small per-target Lean projects (avoid monolithic imports), and enforce CIRS Tier-based selective execution so day-to-day Tier 0–1 development pays `0 ms`.

---

## 6. Conclusion

The 2026 breakthrough in large-scale Lean 4 formalization does not give HearthAV new number-theoretic malware detectors—it gives HearthAV something far more durable: **proof that asymmetric, machine-checked verification of security-critical mathematics and policy invariants is now practical on consumer hardware.** Because HearthAV already enforces Phase 3 pure policy separation, `#![forbid(unsafe_code)]` Rust crates, bounded C11/eBPF confinement, CIRS diff routing, and Axiom-A8 epistemic auditing, `HearthProof v1` integrates cleanly as a zero-TCB-growth (`+0` LOC) Stratum-3 verification layer—turning HearthAV's mathematical theorems and Law 5 red-team lessons into permanent, kernel-checked ratchets.
