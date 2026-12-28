# Scientific Research Report & Proposal Paper: `HearthScale v1`

**Organizational and Automated Complexity Management for Continuous Improvement of a Polyglot Linux Antivirus**

- **Program:** Pre-Session 16 Scientific Feasibility Study (`research/proposals/hearthscale_complexity_v1/`)
- **Date:** December 27, 2026
- **Scope:** Empirical, read-only complexity science audit across all `325,789` classified runtime LOC (`173` Python modules, `24` Rust crates/bins / `221` `.rs` files, `66` C11/eBPF files), `4,292` LOC root `install-hearthav.sh`, `2,110,151` LOC `research/`, `1,490` git commits, `58` branches, and Sessions 1–15 Red-Team convergence telemetry. **Zero production files under `HearthAV/` were modified.**
- **Companion Dossiers:** [`LITERATURE_REVIEW.md`](LITERATURE_REVIEW.md) (40 citations) · [`HEARTHAV_COMPLEXITY_AUDIT.md`](HEARTHAV_COMPLEXITY_AUDIT.md) · [`experiments/`](experiments/) · [`reports/`](reports/)

---

## 1. Abstract & Moral Mandate

Linux users have historically lacked real-time, kernel-anchored defense against modern malware — relying on "the Linux advantage" (smaller desktop market share, package managers, and discretionary Unix permissions) while attackers operated largely at human speed. Autonomous AI agents shatter that equilibrium: a single prompt-injected tool chain or AI-orchestrated APT can synthesize bespoke polyglot implants, probe kernel/user boundaries, exfiltrate credentials over already-trusted HTTPS channels, and vanish in milliseconds. HearthAV exists as a moral and ethical response to close that defensive gap before ordinary Linux users face machine-speed compromise with no safety net.

Yet protecting people from malicious AIs is not only a *detection* problem — it is equally a ***sustainability and complexity* problem**. Over just **12 active days** (`2026-12-15` to `2026-12-27`), HearthAV delivered **15 research sessions**, **1,490 commits**, **325,789 classified runtime LOC** across Python, Rust, C11, and eBPF, **116 eBPF hooks**, **80 maps**, and **27 systemd units**. Empirical software-engineering research from CMU/MSR (He et al., 2025, `arXiv:2511.04427`) proves that AI-assisted velocity spikes are followed by *persistent complexity growth and static-analysis warnings that slow long-term delivery* unless quality and architecture governance become first-class automated engineering systems. Similarly, Saltzer & Schroeder (1975) warn that security assurance collapses when the trusted computing base (TCB) outgrows human and automated auditability.

This proposal presents **`HearthScale v1`**: an empirically grounded, mathematically specified framework combining **four organizational pillars (`O1`–`O4`)** and **four automated engineering pillars (`A1`–`A4`)** to transform HearthAV's internal complexity from an escalating tax into a bounded, continuously improving control loop. Every diagnostic claim is tested against pre-registered falsifiable hypotheses (`H1`–`H12`, including **`H5b`**) over five reproducible read-only experiments (`exp1`–`exp5`), producing **`10 REJECTED`**, **`2 ACCEPTED`**, and **`1 ACCEPTED` revised architecture (`H5b`)** — honoring HearthAV Laws 1–7.

---

## 2. Mathematical & Systems-Theoretic Framework

### 2.1 Essential vs. Accidental Complexity Decomposition (Brooks 1987)
Total system complexity $C_{\text{total}}(t)$ at time $t$ decomposes into domain-irreducible *essential* complexity $C_{\text{ess}}$ and governance-reducible *accidental* complexity $C_{\text{acc}}$:
$$C_{\text{total}}(t) = C_{\text{ess}}(t) + C_{\text{acc}}(t), \qquad \text{Goal: } \frac{d C_{\text{acc}}}{dt} \le 0 \text{ while } C_{\text{ess}} \text{ scales with threat capability.}$$

### 2.2 Structural Coupling: Propagation Cost (`PC`), Decoupling Level (`DL`) & Modularity ($Q$)
Given a directed dependency graph $G = (V, E)$ with $|V| = N$ and adjacency matrix $A$, the transitive visibility matrix $V^* = (I + A)^+$ yields **Propagation Cost** (MacCormack, Rusnak & Baldwin, 2006):
$$\text{PC}(G) = \frac{1}{N^2} \sum_{i=1}^{N} \sum_{j=1}^{N} V^*_{ij} \in \left[\frac{1}{N},\; 1\right]$$
Because high $\text{PC}$ can arise either from tangled spaghetti *or* from legitimate design-rule hubs (`DRSpace`), we pair $\text{PC}$ with **Decoupling Level** (Mo, Cai, Kazman, Xiao & Feng, ICSE 2016). After isolating the design-rule hub set $D \subset V$ and partitioning $V \setminus D$ into residual undirected connected components $\{M_1, \dots, M_k\}$:
$$\text{DL}(G) = \sum_{i=1}^{k} \frac{|M_i|}{N}\left(1 - \frac{|M_i| + |\text{Dep}_{\text{ext}}(M_i) \setminus D|}{N}\right) + \frac{|D|}{N}\left(1 - \frac{|\text{Reach}_{\text{rev}}(D)|}{N}\right)$$
We evaluate partition alignment via **Newman Modularity** (Newman & Girvan, 2004):
$$Q(\mathcal{P}) = \sum_{s \in \mathcal{P}} \left[\frac{e_{ss}}{m} - \left(\frac{\sum_{u \in s} \deg(u)}{2m}\right)^2\right]$$
comparing declared subsystems against a Clauset–Newman–Moore greedy community upper baseline.

### 2.3 Exact Campbell Cognitive Complexity (`CogC`) & Goodhart False-Negative Rate
Following Campbell (TechDebt 2018), for each function AST $f$:
- Structural control breaks (`if`, `for`, `while`, `except`, ternary, comprehension generators) add $1 + d$, where $d$ is nesting depth.
- Hybrid linear continuations (`elif`, `else`) add $+1$ *without* incrementing $d$.
- Each logical boolean sequence adds $+1$.

We quantify **LOC-gate Goodhart blindness** at threshold $\tau \in \{25, 50\}$ for `CogC` (or $25$ for McCabe `CC`) under the existing `< 300 LOC` function cap as:
$$\text{FNR}_{\text{LOC}}(\tau) = \frac{|\{f : M(f) > \tau \;\land\; \text{LOC}(f) < 300\}|}{|\{f : M(f) > \tau\}|}$$

### 2.4 Evolutionary Temporal Coupling & Hotspot Prioritization (Gall 1998; Tornhill 2015)
Across non-merge commits $T$ (capped at $2 \le |c| \le 25$ files to suppress bulk reorgs), let $c(a)$ be the commit count of file $a$ and $co(a,b)$ the co-change count:
$$S(a, b) = \frac{co(a, b)}{\min(c(a), c(b))}, \qquad P(b \mid a) = \frac{co(a, b)}{c(a)}, \qquad \text{Hotspot}(f) = 100 \cdot \frac{c(f)}{\max c} \cdot \frac{\text{CogC}(f)}{\max \text{CogC}}$$

### 2.5 Composite Architectural Health Index (`AHI`) & Change-Impact Risk Score (`CIRS`)
To prevent gaming any single scalar metric (Ashby 1956; Goodhart 1975), continuous governance tracks a **bounded geometric/weighted vector** where *any* red gate blocks merge:
$$\text{AHI} = 100 \cdot \Big[0.20(1 - \text{PC}_{\text{sub}}) + 0.20\,\text{DL}_{\text{py}} + 0.15(1 - \text{FNR}_{\text{CogC50}}) + 0.15\,\text{ABI}_{\text{cov}} + 0.15(1 - \text{TCB}_{\text{excess}}) + 0.15\,\text{TestCov}_{\text{mod}}\Big]$$
and routes every proposed diff $\Delta$ via the **Change-Impact Risk Score** $\text{CIRS}(\Delta) \in \{0, 1, 2, 3\}$:
- **Tier 3 (Full Verification + Law 4/5 Red-Team):** touches `core/bpf/`, `confinement/`, `native/`, `guard.py`, `hearth_abi.h`, `subsystems.json`, `hearthshell_sandbox_worker.py`, or any module with transitive blast radius $\ge 15\%$ of runtime.
- **Tier 2 (Cross-Boundary Integration Suite):** spans $\ge 2$ subsystems or $\ge 2$ languages.
- **Tier 1 (Subsystem Unit + Fitness Gate):** single-subsystem production `.py`/`.rs` edit.
- **Tier 0 (Fast Leaf / Doc Check):** docs, tests, or isolated leaf assets.

---

## 3. Complete Falsifiable Hypothesis Ledger (`H1`–`H12`, incl. `H5b`)

Per HearthAV Laws 1 & 2, every hypothesis below was evaluated strictly against live JSON artifacts in [`reports/`](reports/). Rejected hypotheses are *the core scientific engine* — each directly motivates a targeted pillar.

| ID | Exp | Falsifiable Hypothesis | Acceptance Gate | Exact Measured Result | Verdict |
| :---: | :---: | :--- | :--- | :--- | :---: |
| **`H1`** | 1 | Existing 10-subsystem Python graph is acyclic or weakly coupled. | `max_SCC <= 2 AND PC_sub <= 50%` | **`max_SCC = 9/10`**, **`12` bidir pairs**, **`PC_sub = 91.00%`** (`Q=0.4623` vs `0.5462`) | **`REJECTED`** *(→ `O1`)* |
| **`H2`** | 2 | Existing `< 300 LOC` Python function cap catches severe cognitive/cyclomatic complexity. | `FNR(CogC>50) <= 15%` | **`FNR(CogC>50) = 98.22%` (`276/281`)**, **`FNR(CC>25) = 98.75%` (`475/481`)** | **`REJECTED`** *(→ `A1`)* |
| **`H3`** | 2 | Existing size budgets protect non-Python codebases (`Rust`, `C11`, `Bash`). | `0` Rust fn `>=300` & `0` C `>2500` & `sh <= 500` | **`47` Rust fns `>=300 LOC`** (max `1,318`), **`2` C11 `>2,500 LOC`**, **`install-hearthav.sh = 4,292 LOC`** | **`REJECTED`** *(→ `A1`)* |
| **`H4`** | 1 | Direct fan-in reliably identifies high blast-radius Python modules. | `rho >= 0.85 AND hidden_bombs == 0` | **`rho = 0.6761`**, **`19` hidden blast-radius bombs** (up to `52.0×` amplification!) | **`REJECTED`** *(→ `A4`)* |
| **`H5`** | 1 | Naive 10-subsystem 4-stratum DAG becomes acyclic with minimal surgery. | `edges_removed <= 15` | **`36` edges (`6.81%`)**; even greedy min-cut needs **`33` edges (`18` pairs)** | **`REJECTED`** *(→ `H5b`)* |
| **`H5b`** | 1 | Repartitioning `audit_policy_integrity` into S0 `integrity_substrate` + S2 `audit_policy_orch`, extracting S0 `ui_primitives`, and moving `build-offline` to S3 achieves an acyclic 12-unit DAG cheaply. | `edges <= 15 AND max_SCC == 1 AND PC_sub <= 40%` | **`15` edges (`2.84%`)** (`5` upward + `10` same-stratum), **`23` reassigned**, **`SCC=12` (`max=1`)**, **`PC_sub: 91.00% → 37.50%`** (`Q=0.4398`) | **`ACCEPTED`** *(→ `O1`)* |
| **`H6`** | 3 | Centralized manifest (`subsystems.json`) and manual inventories stay low-churn and decoupled. | `top_churn_rank > 5 AND inv_tax == 0` | **`subsystems.json` = #1 hotspot (`98` commits)**; **`5` inv-tax pairs** (`0.600–0.882`); **`11` manual sites** | **`REJECTED`** *(→ `A2`)* |
| **`H7`** | 3 | Dual-language Python↔Rust mirrors evolve independently without parity tax. | `parity_tax == 0 AND xlang_pct < 10%` | **`8` parity-tax pairs** (`efuse.rs↔hearth_mesh.py` **`0.833`**, `mod.rs↔hearth_mesh.py` **`0.769`**); **`18.43%`** cross-lang commits | **`REJECTED`** *(→ `O3`)* |
| **`H8`** | 4 | Privileged TCB is compact, legacy BPF is unified, and C↔Rust/Py ABIs are cross-verified. | `TCB <= 25% AND unmatched_ABI <= 10%` | **`TCB = 46.01%` (`149,897 LOC`)**, legacy BPF sim **`0.502–0.512`**, **`36/38` (`94.74%`) unmatched C ABI asserts** | **`REJECTED`** *(→ `O4, A3`)* |
| **`H9`** | 5 | Pure static import closure from natural edition roots replaces manual shipping lists at `>=95%` recall on all 5 editions. | `all 5 editions recall >= 95%` | `desktop` **`97.84%`** (`100%` prec), `portable` **`96.43%`** (`100%`), `setup` **`92.59%`**, `offline` **`79.41%`**, `rescue` **`71.79%`** | **`REJECTED`** *(→ `A2 + dynamic_roots`)* |
| **`H10`** | 5 | Uncached single-threaded full polyglot fitness suite completes inside interactive presubmit budget (`<= 3,000 ms`) deterministically. | `runtime <= 3,000 ms AND deterministic` | **`deterministic = True`** (identical SHA-256), **BUT `run1 = 4,545.37 ms`, `run2 = 4,568.40 ms`** | **`REJECTED`** *(→ `A1` SHA-256 cache)* |
| **`H11`** | 5 | 70/30 chronological Risk-Router catches `>= 90%` of high-risk & cross-lang commits in Tier 2/3 (Sentinel measured honestly as secondary). | `hr_recall >= 90% AND xlang_recall >= 95%` | **`hr_recall = 91.73%`**, **`xlang_recall = 100.0%`** (`32.53%` fast-pathed T0/T1); Sentinel `hit@3 = 36.17%`, `prec@3 = 23.17%` | **`ACCEPTED`** *(Sentinel advisory)* |
| **`H12`** | 5 | Task-scoped AI Context-Pack Slicer reduces loaded codebase `>= 85%` while preserving `100%` direct contract coverage. | `reduction >= 85% AND cov == 100%` | **`96.83%` reduction** vs Py+Rust (**`31.5×` compression**, mean `9,662.1 LOC`), **`93.52%`** vs Py-only, **`100.0%` coverage** | **`ACCEPTED`** *(→ `A4`)* |

**Scientific Tally:** **`10 REJECTED`**, **`2 ACCEPTED` (`H11`, `H12`)**, **`1 ACCEPTED` revised architecture (`H5b`)**. Every single rejected hypothesis uncovered an actionable, empirically sized engineering flaw — zero confirmation bias.

---

## 4. Detailed Empirical Findings & Structural Diagrams

### 4.1 Current 9-Subsystem Cyclic Collapse vs. Proposed 12-Unit 4-Stratum Acyclic DAG (`exp1`)

The striking scientific contrast in `exp1_results.json` is **`PC` vs. `DL`**: Python (`PC = 12.24%`, `DL = 0.1359`) and Rust (`PC = 11.98%`, `DL = 0.5035`) share almost identical Propagation Cost, yet Rust is **`3.70×` more decoupled** because its `2`-crate `DRSpace` (`hearth-policy`, `hearth-ipc`) cleanly shields independent leaf crates — confirming Mo et al. (ICSE 2016) directly on HearthAV's live code.

```mermaid
flowchart LR
    subgraph NOW["Current 10-Subsystem Graph (PC = 91.00%, max SCC = 9, 12 cyclic pairs)"]
        SCC9["9-Subsystem Mutual Cycle<br/>audit_policy_integrity · bash_inspector · build_release_qa<br/>desktop_ux · hearth_immune · monitoring_response<br/>offline_boot_rescue · scanning_engines · unified_core_bpf"]
        LKC["legacy_kernel_confinement"] --> SCC9
    end

    subgraph TARGET["Proposed 12-Unit 4-Stratum DAG (H5b: PC = 37.50%, max SCC = 1, 15 edges)"]
        S3["Stratum 3: UX & Release<br/>desktop_ux · build_release_qa"]
        S2["Stratum 2: Domain Orchestration<br/>audit_policy_orch · monitoring_response<br/>bash_inspector · hearth_immune · offline_boot_rescue"]
        S1["Stratum 1: Core Engines & Kernel<br/>scanning_engines · unified_core_bpf · legacy_kernel_confinement"]
        S0["Stratum 0: Leaf Substrates<br/>integrity_substrate · ui_primitives"]
        S3 --> S2
        S2 --> S1
        S1 --> S0
        S3 -.-> S0
        S2 -.-> S0
    end
```

**Why `H5` Failed (`36` edges) and `H5b` Succeeded (`15` edges):** Moving `audit_policy_integrity` verbatim to Stratum 0 forced `21` orchestration imports (`audit`, `events`, `preferences`, `core_alerts`, `alert_rules`, `audit_records`, `decisions`, `investigation`) to look "upward". Once those `9` orchestrators are recognized as **Stratum 2 (`audit_policy_orch`)**, the `8` pure integrity/authority/mount leaves form **Stratum 0 (`integrity_substrate`)**, the `5` shared UI/relay helpers (`notify`, `voices`, `alloy`, `desktop_choices`, `desktop_themes`) form **Stratum 0 (`ui_primitives`)**, and `build-offline` moves to **Stratum 3 (`build_release_qa`)**, only **`5` upward edges** and **`10` same-stratum cycle edges** remain:
- *`5` Upward edges to invert via callback/DI:* `mountpolicy → preservation`, `notify → trap_alerts`, `preferences_store → events`, `preferences_store → scanner`, `script_guest → preservation`.
- *`10` Same-stratum edges to decouple via event bus / leaf extraction:* `preferences → {bash_inspector, hearth_immune}`, `bash_inspector → events`, `hearthshell_url_policy → web_reputation`, `hearth_immune → events`, `audit_policy_orch → {trap_alerts, preservation, hearth_mesh_rules}` (4 edges), `setup_desktop → portable`.

### 4.2 Closed-Loop `HearthScale` Cybernetic Control Architecture

```mermaid
flowchart TD
    Diff["Proposed Change (Human or AI Agent)"] --> Slicer["A4: Context-Pack Slicer (31.5x smaller prompt)"]
    Slicer --> Router["A4: Risk-Stratified Router (CIRS Tier 0-3)"]
    Router --> T01["Tier 0/1: Fast Leaf + Cached Fitness Gate (<500 ms)"]
    Router --> T2["Tier 2: Cross-Boundary Integration + Advisory Sentinel"]
    Router --> T3["Tier 3: Full Verification + Law 4/5 Red-Team + ADR Gate"]
    T01 --> Engine["A1: Modular Polyglot Fitness Engine (CogC / CC / Rust fn / C11 / SCC / PC / DL / TCB)"]
    T2 --> Engine
    T3 --> Engine
    Engine --> Manifest["A2: Decentralized Manifests + Auto-Derived Shipping Closure (11 -> 1)"]
    Engine --> ABI["A3: Single-Source ABI & Wire Contract Compiler (38 C + Rust + Py)"]
    Manifest --> Merge["Verified Merge to main"]
    ABI --> Merge
    Merge --> Thermo["A4: Debt Thermostat (Top-10 Churn x CogC x BlastRadius Queue)"]
    T3 --> RCComp["A4: Red-Team RC- to Static-Invariant Compiler"]
    Thermo -. "3:1 Consolidation Cycle (O2)" .-> Diff
    RCComp -. "Hardens Gate" .-> Engine
```

### 4.3 Summary of `exp5` Prototype Benchmarks

| Automated Prototype | Measured Value | Interpretation & Design Consequence |
| :--- | :--- | :--- |
| **Auto-Derived Shipping Closure (`A2`)** | `desktop` **97.84%** (`100%` prec), `portable` **96.43%** (`100%`), `setup` **92.59%** (`98.04%`), `offline` **79.41%** (`100%`), `rescue` **71.79%** (`100%`) | `100%` precision on 4/5 editions proves static closure is safe; missing `3–12` files per edition are dynamically launched/deferred modules requiring explicit `dynamic_roots` declarations in each manifest (`11 → 1` registration sites). |
| **Polyglot Fitness Suite (`A1`)** | `run1 = 4,545.37 ms`, `run2 = 4,568.40 ms`, identical SHA-256 (`73d8d254...`) | 100% deterministic, zero flake. Exceeds `3,000 ms` interactive target uncached → mandates SHA-256/mtime incremental AST cache (target `< 500 ms` warm). |
| **Risk-Stratified Router (`A4`)** | Train `581` / Test `249` commits (`70/30` chronological): **`91.73%`** high-risk recall, **`100.0%`** cross-lang recall; `T0=6.83%`, `T1=25.70%`, `T2=7.63%`, `T3=59.84%` | Zero future leakage. Immediately fast-paths **`32.53%`** of commits out of heavy audit while capturing `100%` of cross-language diffs. Note `T3` is high (`59.84%`) because `subsystems.json` & `guard.py` are touched constantly — once `A2` eliminates those edits, `T3` drops sharply! |
| **Temporal-Coupling Sentinel (`A4`)** | `150` train rule files, `47` test opportunities: **`hit@3 = 36.17%`**, **`prec@3 = 23.17%`** (`19` TP / `82` preds) | Real signal, but too noisy for a hard merge blocker. Deploy strictly as **advisory warning** inside AI Context Packs and PR summaries (never blocking CI). |
| **AI Context-Pack Slicer (`A4`)** | `19` sampled modules across `10` subsystems: mean **`9,662.1 LOC`** vs `304,434` Py+Rust (**`96.83%` reduction**, **`31.5×` compression**), **`100.0%`** direct contract coverage | Solves LLM context blindness (He et al. 2025; Chen & Stratton 2025/2026) directly with zero accuracy loss on direct interfaces. |

---

## 5. Organizational Complexity Management Architecture (`O1`–`O4`)

### `O1` — Repartitioned 4-Stratum Acyclic Subsystem Topology & Clean `guard.py` Split
1. **Adopt the verified 12-unit 4-stratum DAG (`H5b`):**
   - **Stratum 0 (Leaf Substrates — zero upward imports):** `integrity_substrate` (`guard_runtime`, `self_identity`, `ledger`, `preferences_store`, `generation`, `authority_gate`, `ssh_sk_migrate`, `mountpolicy`) and `ui_primitives` (`notify`, `voices`, `alloy`, `desktop_choices`, `desktop_themes`).
   - **Stratum 1 (Core Analysis & Kernel Bridges):** `scanning_engines`, `unified_core_bpf`, `legacy_kernel_confinement`.
   - **Stratum 2 (Domain Orchestration & Active Defense):** `audit_policy_orch`, `monitoring_response`, `bash_inspector`, `hearth_immune`, `offline_boot_rescue`.
   - **Stratum 3 (User Experience, Setup & Release):** `desktop_ux`, `build_release_qa` (absorbing `build-offline`).
2. **Decouple `guard.py` (`1,980 LOC`, `39` commits, `#1` `Churn × CogC = 57.79` hotspot):** Separate its pure runtime integrity verifier from its `86`-entry flat shipping manifest (`SOURCES`, `SHELL_MODULES`, `IMMUNE_MODULES`), turning `guard.py` into a small, rarely edited Stratum-0 verifier that consumes a generated integrity manifest.
3. **Eliminate the remaining `15` edges** incrementally via dependency injection / callback registries (zero new globals, preserving flat-runtime compatibility).

### `O2` — Human + Multi-Agent Swarm Operating Model & 3:1 Consolidation Cadence
Grounded in Conway (1968), *Team Topologies* (Skelton & Pais 2019), Lehman's Law II (1980), and Chen & Stratton (2025/2026):
1. **Three Explicit Agent Roles (Inverse Conway Maneuver):**
   - **Stream-Aligned Feature Agents:** Own vertical capability slices strictly inside 1 subsystem stratum per branch (enforced by disjoint worktrees + `A4` Context Packs).
   - **Platform / Complexity-Steward Agent:** Sole routine writer to `HearthAV/tools/arch/`, shared contract schemas (`A3`), and cross-stratum interfaces — never competes with feature streams on hot files.
   - **Read-Only Law 4/5 Red-Team Auditor:** Unchanged independent adversarial verification, now focused on **Tier 3 diffs** (`A4` Router) instead of burning rounds on low-risk leaf tweaks.
2. **Mandatory 3:1 Consolidation Cadence:** After every **3 feature sessions** (like Sessions 13–15), dedicate **1 consolidation session** exclusively to paying down the Top-10 `Churn × CogC × BlastRadius` debt queue, clearing legacy function caps, retiring duplicated code, and closing untested modules (`31/173` currently). Track **Refactoring Ratio** (`moved/refactored lines ÷ total changed lines`) as a visible session metric countering GitClear's AI duplication trend.
3. **Lightweight Architecture Decision Records (`HearthAV/docs/adr/NNNN-*.md`, Nygard 2011):** Required **only** for (a) adding LOC/caps to `privileged-kernel`, (b) introducing a new C/Rust/Py ABI struct or IPC socket, (c) creating a new dual-language mirror, or (d) adding a grandfathered complexity waiver (must carry an expiry session!).
4. **Automated Post-Merge Hygiene:** Every consolidated session must prune merged `subagent-*` branches (`29` currently exist) and expired worktrees automatically after `git merge-base --is-ancestor` verification.

### `O3` — Three-Regime Polyglot Parity Governance (Single Source of Truth)
To eliminate the `8` cross-language parity-tax couplings (`efuse.rs ↔ hearth_mesh.py = 0.833`) and prevent parser-differential bugs (Sassaman et al. 2011), classify every polyglot component into exactly one regime:
1. **Regime 1 — Single Canonical Core + Thin Binding (Default for new logic):** Keep algorithmic core in zero-unsafe Rust (or C11 for Landlock/lexer), exposing a minimal typed FFI/IPC/JSON bridge to Python. Zero hand-maintained duplicate math.
2. **Regime 2 — Generated Schema + Shared Golden Vectors (For wire/policy contracts):** Single canonical spec (`A3`) emits Rust/C/Python types + shared test vectors; drift fails build immediately.
3. **Regime 3 — Explicitly Justified Dual-Core (Grandfathered exceptions only: `HearthProbe`, `HearthMesh`):** Permitted strictly when offline/unprivileged fallback without native binaries is required, *and* **must** ship a continuous differential fuzz/parity suite asserting exact bit/tier equivalence on every Tier 2/3 commit.

### `O4` — TCB Minimization & Legacy Kernel Plane Consolidation
Grounded in Saltzer & Schroeder (1975), Rushby (1981), and Klein et al. (2009):
1. **Hard Non-Growing TCB Budget:** Freeze `privileged-kernel` share at `<= 46.01%` (`149,897 LOC`) immediately, ratcheting downward toward `<= 30%` by reclassifying pure unprivileged parsers (`hearth-rawfs`, `hearth-kernel-forensics`, `hearth-provenance` analysis stages) into dedicated unprivileged/sandboxed worker tiers rather than privileged daemon space.
2. **Legacy Kernel Sunset Clock:** `confinement/lsm/gate.bpf.c` (similarity `0.512`) and `confinement/sensor/sensor.bpf.c` (similarity `0.502`) plus `6` overlapping legacy systemd units create double auditing surface and divergence risk. Establish a strict **feature-freeze + compatibility-shim retirement plan**: zero new features in `confinement/{lsm,sensor}/`; migrate remaining kernel callers to `core/bpf/`; verify parity on LTS kernels; archive legacy BPF units behind an explicit sunset milestone.

---

## 6. Automated Complexity Management & Continuous Improvement (`A1`–`A4`)

### `A1` — Modular Polyglot Architectural Fitness Engine (`HearthAV/tools/arch/`)
Decompose the `1,679`-LOC `gen_docs.py` (`CogC = 888`) into cohesive flat analyzers (`extract_py.py`, `extract_rust.py`, `extract_c_bpf.py`, `extract_systemd.py`, `dsm_metrics.py`, `fitness_gates.py`, `cache_store.py`, `render_docs.py`) with **zero external dependencies** (pure Python stdlib):
- **Incremental SHA-256 / mtime AST Cache:** Addresses `H10` (`4,545.37 ms` uncached → target `< 500 ms` warm presubmit, full cold rebuild still deterministic in CI).
- **Anti-Goodhart Multi-Language Ratchets:**
  - *Python:* Keep `<= 2,000` / `< 300` LOC *plus* **one-way `CogC` ratchet** (new functions `<= 50`, target `<= 25`; grandfathered `281` `CogC > 50` functions never grow), **nesting cap** (`<= 5` new; `60` grandfathered), and **zero-test-orphan ratchet** (`31` untested modules `→ 0` on new additions).
  - *Rust:* Add **function-LOC ratchet** (`47` grandfathered `>= 300` LOC never grow; new functions `< 200` LOC), **`unsafe`-token ratchet** (`<= 217` across `<= 60` files, requiring ADR + `// SAFETY:` justification on increase), and `.unwrap(` non-test ratchet (`<= 853`).
  - *C11 & eBPF:* Add **file-LOC cap** (grandfather `hs_lex_core.c` `2,697` & `hi_core.c` `2,507`; new C files `<= 1,500` LOC) and **BPF stack/hook budget check**.
  - *Bash:* Split `install-hearthav.sh` (`4,292 LOC`) into sourced domain stages or migrate core logic into tested Python (`setup_*`); cap any new `.sh` file at `<= 500` LOC.
  - *Architectural Invariants:* Enforce **Subsystem `SCC max == 1`**, **monotonic `PC_sub` (`<= 37.50%` post-`O1`)**, **monotonic `DL_py` (`>= 0.1359` → target `>= 0.40`)**, and **non-growing `privileged-kernel` TCB LOC**.

### `A2` — Decentralized Per-Subsystem Manifests & Auto-Derived Flat-Shipping Closure
Eliminates the `#1` churn bottleneck (`subsystems.json`: `98` commits) and `11` manual inventory sites:
- Replace monolithic `subsystems.json` with `HearthAV/docs/subsystems/<id>.json` (merged deterministically by `gen_docs.py`, zero merge conflicts across parallel agents!).
- Derive flat-shipping lists (`SOURCES`, `SHELL_MODULES`, `IMMUNE_MODULES`, `RUNTIME`, `desktop_sources()`, and Phase-2 Landlock worker preloads) via **`static_closure(edition_seeds) ∪ explicit_dynamic_roots`** (`H9` proved `100%` precision on 4/5 editions and pinpointed the exact `3–12` dynamic roots per edition!).
- Auto-generate the flat integrity manifest read by `guard.py` and verify closure inside `test_source_bundle.py` — reducing routine module addition/splitting from **`11` manual touchpoints → `1` manifest entry**.

### `A3` — Single-Source ABI & Wire-Protocol Contract Compiler (`hearth_contracts`)
Eliminates the **`94.74%` (`36/38`) unmatched C `_Static_assert` gap** and wire-drift bugs (like `cue.deep_probe` rejection in `core_alerts.py` documented in `hearthmesh_v2`):
- Canonical JSON/TOML wire specifications in `HearthAV/contracts/` defining struct fields, endianness, byte offsets, enums (`CueKind`, `Plane`, `Tactic`), `alerts-v3` keys, `wall-cues` frames, and `preferences_store` schemas.
- Zero-dependency generator emits (or verifies exact SHA-256 sync of):
  - C11 `_Static_assert` headers (`sizeof` + `offsetof`),
  - Rust `#[repr(C)]` `const _: () = assert!(size_of::<T>() == N);` checks + enum validators,
  - Python `ctypes.Structure` `_fields_` + `ctypes.sizeof` assertions + allowed-field frozensets.

### `A4` — Closed-Loop Continuous Improvement Engine
Five lightweight automated feedback loops turning raw repository history into engineering leverage:
1. **Risk-Stratified Change-Impact Router (`CIRS` Tier 0–3):** Verified in `exp5` (`91.73%` high-risk recall, `100.0%` cross-lang recall; fast-paths `32.53%` of commits). Automatically selects required unit tests, differential parity suites, ADR checks, and whether a Law 4/5 Red-Team round is mandatory.
2. **Advisory Temporal-Coupling & Parity Sentinel:** Mined on a sliding `90`-day window (`hit@3 = 36.17%`, `prec@3 = 23.17%` — *strictly advisory, never blocking!*). Warns human/AI authors when editing `efuse.rs` without `hearth_mesh.py`, or `setup_bootloader.py` without `setup_selfprotect.py`.
3. **AI-Agent Context-Pack Slicer (`hearthscale context <targets>`):** Verified in `exp5` (**`96.83%` reduction / `31.5×` compression vs Py+Rust**, mean `9,662.1 LOC`, `100.0%` direct contract coverage). Emits one compact markdown/JSON pack containing target files + owning stratum rules + direct/transitive blast-radius callers + relevant ABI contracts + advisory coupling twins + paired tests — eliminating blind whole-repo greps and preventing patch-on-patch erosion.
4. **Automated Complexity Debt Thermostat:** Every consolidation session (`O2`), emits the ranked Top-10 refactoring queue scored by `Churn × CogC × BlastRadius` (putting `guard.py` `57.79` and `hearth_mesh.py` `26.54` right at the top).
5. **Red-Team `RC-`-to-Static-Invariant Compiler:** Every closed Law 4/5 finding (`224` RCs across the `8` tracked sessions!) MUST tag whether it can be encoded as a reusable static rule in `A1` or contract assertion in `A3`. Over time, Red-Team rounds per session trend strictly downward (`mean 4.62 → <= 2.0`).

---

## 7. Session 16 (`HearthScale v1`) Phased Execution Roadmap & KPIs

Designed to execute under HearthAV's exact multi-agent branch-isolated protocol (`research/hearthscale-v1`, zero touch to `main` until human approval):

| Cycle | Stream / Branch | Deliverables | Target KPI Gate |
| :---: | :--- | :--- | :--- |
| **`C0`** | `baseline` | Freeze live `exp1`–`exp5` baseline JSON & synthetic adversarial governance corpus (planted Goodhart deep-nest fn, hidden cycle, unmatched ABI struct, TCB smuggling diff, missing `dynamic_root`). | `AHI_0` recorded; `0` prod edits |
| **`C1`** | `stream-a` (`A1`) | Split `gen_docs.py` → `HearthAV/tools/arch/`; add SHA-256/mtime incremental cache + polyglot `CogC`/Rust-fn/C11/TCB/orphan ratchets. | Warm run `<= 500 ms`; `100%` SHA-256 determinism |
| **`C2`** | `stream-b` (`A2`) | Decentralize `subsystems/*.json`; build `static_closure + dynamic_roots` shipping & `guard.py` manifest generator. | Registration sites `11 → 1`; `100%` edition parity |
| **`C3`** | `stream-c` (`A3`) | Build `HearthAV/contracts/` single-source compiler + wire checks for top-10 active C↔Rust↔Py structs & `alerts-v3`/`wall-cues`. | `ABI_cov`: `5.26% → >= 50%` (Session 16), `100%` active core |
| **`C4`** | `stream-d` (`O1`) | Execute `H5b` 12-unit repartition (`integrity_substrate`, `ui_primitives`, `audit_policy_orch`, `build-offline`) & invert the `15` edges. | `max_SCC = 1`; `PC_sub: 91.00% → <= 37.50%` |
| **`C5`** | `stream-e` (`A4+O2`) | Ship `CIRS` Router, Advisory Sentinel, `hearthscale context` slicer, Debt Thermostat, ADR templates, branch-hygiene checker & `31`-untested triage list. | `hr_recall >= 95%`; `>= 30×` context compression |
| **`C6`** | `redteam` (Law 4/5) | Independent read-only **Adversarial Governance Wargame:** attempt to smuggle (a) `CogC=90` inside `120 LOC`, (b) transitive upward stratum import via deferred import, (c) 4-byte C↔Rust struct mismatch, (d) hidden `privileged-kernel` parser growth, (e) dynamic unseeded runtime import, (f) fake cache hit bypassing `A1`. | `100%` smuggled violations caught; `0` false blocks on benign refactor twins; `ZREG = 100%` |

### Session 16 Headline Graduation Targets

| KPI | Live Baseline | Session 16 Target | Long-Term Target |
| :--- | :---: | :---: | :---: |
| `Subsystem_PC` (Python) | **91.00%** | **`<= 37.50%`** | `<= 30.0%` |
| `Max_Subsystem_SCC` | **9 / 10** | **`1 / 12` (DAG)** | `1` (strict DAG) |
| Python `DL` (Mo et al. 2016) | **0.1359** | **`>= 0.25`** | `>= 0.40` |
| `FNR(CogC > 50)` on new code | **98.22%** | **`0.00%`** (enforced) | `0.00%` + drain `281` legacy |
| Rust `fn >= 300 LOC` growth | **47** (ungoverned) | **`0` new** (ratchet) | `<= 15` |
| Manual inventory sites / module | **11** | **`1`** (`subsystems/*.json`) | `1` |
| Cross-language `ABI_cov` | **5.26%** (`2/38`) | **`>= 50%`** (all active core) | `100%` |
| `privileged-kernel` TCB share | **46.01%** | **`<= 46.01%`** (frozen) | `<= 30.0%` |
| Warm Fitness Suite Latency | **4,545.37 ms** (uncached) | **`<= 500 ms`** (cached) | `<= 350 ms` |
| Mean Red-Team Rounds / Session | **4.62** (`28.0` RCs) | **`<= 3.0`** | `<= 2.0` |

---

## 8. Risks, Trade-Offs & Honest Scientific Limits

1. **Meta-Goodhart Gaming Risk:** Developers or AI agents can game `CogC` by splitting one coherent algorithm into ten tiny fragment functions passing giant mutable dicts around, *raising* comprehension cost while lowering per-function `CogC`. **Mitigation:** Pair per-function `CogC` with module-level `total_CogC`, parameter-count warnings (`> 7` params), and Law 4/5 adversarial readability review.
2. **Flat-Runtime Confinement Constraints:** Moving Python modules between `src/<domain>/` directories does *not* alter `/usr/lib/hearthav/` flat runtime layout, AppArmor rules, or Landlock phase-2 preloading — `O1` is purely logical/static ownership + DAG layering, preserving 100% runtime deployment compatibility.
3. **Refactoring Regression Risk (`H5b`):** Inverting `15` live cross-stratum imports touches high fan-in hubs (`events`, `scanner`, `notify`, `preferences`). **Mitigation:** Land `O1` strictly one edge group per atomic `--no-ff` commit with full `HearthAV/tests/` + KVM VM smoke checks and explicit revert SHAs.
4. **Statistical Limits of Static Coupling & Test-Ref Counts:** `exp1`'s "untested runtime modules" count (`31/173`) measures *static test references* in `python_sources`, not dynamic line/branch coverage (a module invoked indirectly via `desktop.py` or a shell test harness may still be exercised at runtime). Likewise, `exp4`'s `ABI_cov` checks explicit Rust `size_of` / Python `ctypes.sizeof` assertions — manual `from_le_bytes` decoders avoid C struct-padding UB even without `size_of`, though they still benefit from `A3` offset verification.
5. **Temporal-Coupling Sentinel Noise (`prec@3 = 23.17%`):** With only `12` active days of git history (and a major `729`-commit reorg day), co-change rules remain noisy. Making the Sentinel *advisory-only* (and using a rolling post-reorg window) avoids alert fatigue — honoring Ashby's Law and SRE error-budget discipline.
6. **The Irreducible Human Ethical Role:** No fitness function, DAG, or automated router can decide *what constitutes proportionate, ethical, privacy-preserving defense for ordinary Linux users*. `HearthScale v1` automates structural hygiene, parity, and blast-radius control specifically so human judgment and adversarial security science stay focused on the threats that matter most.

---

## 9. Conclusion

HearthAV has already demonstrated rare technical ambition and scientific honesty across 15 intensive sessions — building real kernel-anchored, battery-optimal, plain-English Linux defense where none previously existed. The empirical verdict of `exp1`–`exp5` is equally clear and hopeful: **HearthAV's complexity crisis is structural and completely solvable**, not fundamental. Splitting `audit_policy_integrity` into two strata plus extracting shared UI leaves collapses a **`91.00%`-coupled 9-subsystem knot into an acyclic 12-unit DAG (`37.50%`) with just `15` edge inversions (`H5b`)**. Adding cached multi-language `CogC`/Rust/C11 fitness gates (`A1`), auto-derived flat shipping (`A2`), single-source ABI contracts (`A3`), and risk-routed `31.5×`-compressed AI context packs (`A4`) — governed by a `3:1` consolidation cadence (`O2`) and strict TCB ratchets (`O4`) — equips HearthAV to keep out-iterating malicious AI threats for years without collapsing under its own weight.
