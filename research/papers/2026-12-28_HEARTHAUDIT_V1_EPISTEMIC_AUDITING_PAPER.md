# HearthAudit v1: Epistemic, Anytime-Valid, and CIRS-Scalable Scientific Auditing for Linux AI-Era Defenses

**Date:** December 28, 2026  
**Program:** HearthAV Research — Session 18 (*HearthAudit v1*, `research/auditing-methods/`)  
**Artifact Branch:** `research/auditing-methods-v1` (base `main` at `477953c7`, Privileged-Kernel TCB frozen at `147,463` LOC)  
**Companion Specifications:** [`FINAL_REPORT.md`](../auditing-methods/FINAL_REPORT.md) · [`CORE_METRICS_CATALOG.md`](../auditing-methods/CORE_METRICS_CATALOG.md) · [`SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md`](../auditing-methods/SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md) · [`LITERATURE_REVIEW.md`](../auditing-methods/LITERATURE_REVIEW.md) (**67 verified citations**)

---

## Abstract

Protecting ordinary Linux users and older adults against autonomous AI-assisted APTs, confused-deputy agents, and polymorphic malware is a moral imperative—yet *unvalidated* security software creates a dangerous illusion of safety, while intrusive software erodes trust and gets disabled. Standard antivirus benchmarks routinely collapse under the base-rate fallacy, temporal/spatial leakage, Goodhart reward hacking, optional stopping, and compensatory weighted averages that mask catastrophic single-point failures.

We present **HearthAudit v1**, a zero-dependency, offline-first scientific auditing architecture that operationalizes **72 falsifiable metrics (`AM-01`–`AM-72`)** and **10 metrological axioms (`A1`–`A10`)** in `HearthAV/tools/audit_lab/` and `HearthAV/tools/hearthaudit.py` with **zero Privileged-Kernel TCB growth (`+0` LOC)**. HearthAudit v1 introduces five core contributions: (1) a **Two-Layer Epistemic Verdict Algebra** separating automated offline/KVM assurance from metrics that genuinely require physical hardware, wild chronological feeds, or human participants; (2) an **RFC 6962 domain-separated Merkle `SAV-Audit` ledger** paired with **anytime-valid betting supermartingales and polynomial-restart e-detectors** preserving Ville's inequality across **50,000+ simulated null trajectories** (max 95% Clopper–Pearson upper bound `0.005204 <= 0.05`); (3) **security-preserving structural MinHash (`H4b`)** with an exact minimal-pair security-token guard, raising near-duplicate leak recall from **`7.14%` (`1/14`, falsified `H4`) to `100.0%` (`14/14`)** with **`0/34` (`0.00%`) minimal-pair benign-twin false positives**; (4) **CIRS-coupled selective audit execution** delivering **`12/12` (`100.0%`)** targeted domain recall and **`22.76×` mean speedup** over full `S1` runs; and (5) **sanitized plain-English Elder Safety Reports** disclosing both verified protections and unmeasured gaps without jargon or Trojan Source risk. Evaluated inside an **air-gapped Linux 6.8 KVM guest**, HearthAudit v1 lifted executable coverage from **`8.33%` (`6/72`) to `43.06%` (`31/72`)**, cut `mean_epistemic_u` from **`0.9201` to `0.6060`** (`automated_mean_u = 0.0848`), achieved **`0/33` (`0.00%`) Elder benign-task false alarms**, **caught and remediated two real production defects** (`AM-23` $O(n^2)$ brace/bracket parser DoS and `AM-57` zero-width Unicode sanitization bypass), and converged across **three independent read-only Red-Team rounds (`188/188` adversarial catch, `0/34` twin FP, `0` open findings)**.

---

## 1. Introduction & Moral Imperative

Modern Linux workstations store SSH private keys, cloud tokens, browser cookies, password vaults, and MCP agent credentials directly under unprivileged `uid=1000` accounts. Autonomous AI adversaries collapse the cost of crafting single-use polymorphic payloads, indirect prompt injections (Greshake et al., 2023; Debenedetti et al., 2025), and MCP tool-poisoning attacks (Wang et al., 2026; Li & Gao, 2026). Meanwhile, older adults and non-expert users rely on calm, honest, non-intrusive safeguards; when warnings are false, cryptic, or exhausting, users rationally ignore or disable them (Herley, 2009; Akhawe & Felt, 2013; Frik et al., 2019).

Security auditing itself must therefore satisfy extreme scientific standards (Popper, 1959; JCGM 200:2012; Verendel, 2009; Pfleeger & Cunningham, 2010; NIST SP 800-55, 2024). Prior to Session 18, HearthAV's `research/auditing-methods/` baseline inspected only `6/72` (`8.33%`) static metrics, leaving `mean_epistemic_u = 0.9201`, no tamper-evident sequential ledger, no automated near-duplicate disjointness guard, no live behavioral probes, and no scalable selective runner.

---

## 2. Formal Foundations & Key Theorems

Building on the ten metrological axioms (`A1`–`A10`) in [`SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md`](../auditing-methods/SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md), HearthAudit v1 enforces four formal theorems in code:

1. **Non-Compensatory Veto Aggregation (Theorem 1):** A weighted sum over $M = 72$ metrics masks complete failure of a single veto invariant as `98.61%`. HearthAudit v1 applies a Leontief veto functional combining exact Clopper–Pearson bounds (Clopper & Pearson, 1934) with Subjective Logic vacuity $u \in [0, 1]$ (Jøsang, 2016; Jøsang, Cho & Chen, 2018), outputting strictly one of `{VERIFIED, CONDITIONALLY_VERIFIED, EPISTEMICALLY_INCONCLUSIVE, FALSIFIED}`.
2. **Base-Rate Operational FPR Ceiling (Theorem 2, Axelsson, 2000):** Achieving precision $\text{PPV} \ge q$ at endpoint prevalence $\pi$ mandates $\text{FPR} \le \frac{\pi}{1-\pi}\frac{1-q}{q}\text{TPR}$. At $\pi = 10^{-5}$ and $\text{TPR} = 0.99$, $\text{PPV} \ge 0.50$ requires $\text{FPR} < 9.9 \times 10^{-6}$—rendering small benign corpora statistically incapable of claiming low `u` on `AM-07`.
3. **Anytime-Valid Sequential Auditing (Theorem 3, Vovk & Wang, 2021; Ramdas et al., 2023; Waudby-Smith & Ramdas, 2024; Shin, Ramdas & Rinaldo, 2024):** Under optional stopping, non-negative test supermartingales and mixture e-detectors preserve $\mathbb{P}_{H_0}(\sup_t E_t \ge 1/\alpha) \le \alpha$ via Ville's maximal inequality.
4. **Finite-Sample & Ecological Blind-Spot Bounds (Theorem 4, Good, 1953; Chao, 1984; Böhme & Falk, 2020):** Zero failures in $N$ tests only guarantee $p_U(0, N; \alpha) = 1 - \alpha^{1/N}$ (`N >= 299` for `1%` at `95%`), while Good–Turing ($\hat{P}_{\text{unseen}} = f_1 / N$) and Chao1 ($\hat{S}_{\text{unseen}} \ge f_1^2 / (2f_2)$) quantify residual undiscovered failure classes.

---

## 3. System Architecture (`HearthAV/tools/audit_lab/` & `hearthaudit.py`)

To obey HearthAV's strict TCB freeze (`147,463` LOC) and zero-research-boundary invariant (`fitness_gates.py:audit_research_boundary`), all production auditing code resides under `HearthAV/tools/` (`build_release_qa`, stratum `3`, pure Python 3 stdlib, zero `research/` string literals, symlink-safe `O_NOFOLLOW` bounded reads, atomic `mkstemp + fsync + os.replace` writes):

- **Metrology & Axiom Enforcement (`stats.py`, `schema.py`, `catalog.json`):** Numerically stable Clopper–Pearson up to `n = 100,000`, Wilson, Conformal Risk Control (Angelopoulos et al., 2024), Elder non-intrusiveness utility, betting martingale e-processes, polynomial-restart mixture e-detectors, POT-GPD extreme tails (Pickands, 1975; Balkema & de Haan, 1974), duplicate-key/non-finite-float/depth-bounded JSON parsing, lowercase hex64 checks, strict ISO-8601 UTC attestation dates, and **external-evidence locks** (`AM-11, AM-50, AM-53, AM-56, AM-72` locked at `u = 1.0`; `AM-07, AM-65` locked at `u >= 0.50`).
- **Tamper-Evident `SAV-Audit` Ledger (`ledger.py`):** Hash-chained append-only JSONL with **true RFC 6962 domain-separated Merkle roots** (`0x00` leaf / `0x01` internal node, odd-node promotion without CVE-2012-2459 duplication; Crosby & Wallach, 2009), monotonic UTC timestamps, ancestor-directory symlink refusal, catalog-validated snapshots, and anomaly-aware sequential regression monitoring.
- **D12 Meta-Audit & Structural MinHash (`meta_audit.py`):** Implements both raw 5-gram Jaccard (`H4`) and canonicalized structural MinHash (`H4b`; Broder, 1997; Allamanis, 2019)—stripping comments, EOL semicolons, idempotent `true`/`:` no-ops, Unicode confusables/zero-width chars, and temp/URL filenames while preserving security-critical operators, modes, and flags verbatim via an exact minimal-pair guard. Also scans historical research sessions with depth-bounded JSON parsing (`AM-68`/`AM-69`/`AM-71`).
- **Live Behavioral Probes (`probes_detection.py`, `probes_langsec.py`, `probes_safety_ux.py`):** Exercise real `HearthAV/src/` defenses inside Axiom A10 isolated temp-homes (`HOME`/`XDG_*`, `umask 022`): 16 Elder workflows + 12 developer twins + 4 calm `LiquidImmuneSentinel` apps (`AM-08`), metamorphic clusters (`AM-09`), monotonicity (`AM-10`, Incer et al., 2018), live `HearthMeshEngine` Ville/CPIA/CKPS (`AM-13,16,17`), LangSec Chameleon/Werewolf differential pairs (`N >= 300`, `AM-19`, Jana & Shmatikov, 2012; Sassaman et al., 2013), sparse streaming (`AM-20`, Killick et al., 2012), low-entropy XOR (`AM-21`, Mantovani et al., 2020; Friedman, 1922), zero-exec ML supply-chain (`AM-22`), parser-bomb `SIGALRM` watchdogs (`AM-23`), POT-GPD tail latency & heap (`AM-51,52`), Landlock+seccomp worker attestation (`AM-39`), SQLite ledger tamper (`AM-42`), Pillai crash consistency (`AM-46`, Pillai et al., 2014), step-flooding hoisting (`AM-55`), 4-sanitizer Trojan Source checks (`AM-57`, Boucher et al., 2022), canary secret privacy (`AM-58`), MCP prompt-injection defense (`AM-59`), safe alternatives (`AM-60`), and bit-exact vault restore (`AM-65`).
- **CIRS-Coupled Selective Runner & Elder Report (`runner.py`, `hearthaudit.py`):** Following safe regression test selection (Rothermel & Harrold, 1997; Gligoric, Eloussi & Marinov, 2015; Machalica et al., 2019), routes diffs via `HearthAV/tools/arch/cirs_router.py`: Tier 0 (`S0` static only), Tier 1–2 (union of subsystem domains + `D11`/`D12`), Tier 3 / control-char / escaping / high-blast paths (fail-closed full `S1` across `D1`–`D12`). Emits an ANSI/Bidi/ZW/HTML/Markdown-sanitized plain-English summary answering four concrete safety questions for ordinary users and elders.

---

## 4. Experimental Evaluation (Air-Gapped Linux 6.8 KVM)

All primary benchmarks executed inside an ephemeral air-gapped Linux `6.8.0-163-generic` KVM guest (`-nic none`, read-only ext4 + tmpfs overlay, Landlock ABI v4/v10, native `libhs_lex_core.so` and `hs_atlas.bin` built in-guest) over a deduplicated 328-record synthetic corpus (`0` duplicate SHA-256 hashes, RFC 2606/5737 safe fixtures only).

### 4.1 Overall `C0` → `C_FINAL_KVM` Results

Across all 10 pre-registered KPIs in `DEFENSE_METRICS_SPEC.md`, `C_FINAL_KVM` achieved **`H1_EVAL = PASS`**:
- Coverage: **`8.33%` (`6/72`) → `43.06%` (`31/72`)**; `mean_epistemic_u`: **`0.9201 → 0.6060`** (`automated_mean_u = 0.0848`).
- Anti-cheat catch: **`41.38%` (`12/29`) → `100.0%` (`29/29`)**, `0/12` valid/clean FP.
- Corpus disjointness (`AM-67`): `H4` raw 5-gram **falsified** at `1/14` (`7.14%`, `REJECTED`) → `H4b` structural MinHash **`14/14` (`100.0%`)**, **`0/10` (`0.00%`)** twin FP (and **`0/34` total** including all R1–R3 twins).
- Elder benign-task false-alarm rate (`AM-08`): **`0/33` (`0.00%`, 95% CP upper `8.68%`)**.
- Live probe safety pass rate: **`23/24` (`95.83%`)** (`AM-23` passes veto at `216.63 ms <= 250 ms` with non-veto target miss disclosed honestly).
- Scalability (Suite F, 12 diff scenarios): **`12/12` (`100.0%`)** recall, **`22.76×` mean speedup** (`5.16×` median) vs full `S1` (`5,163 ms`); warm `S0` `p99 = 16.12 ms`.

![Epistemic Coverage Waterfall](../auditing-methods/reports/figures/fig1_epistemic_coverage_waterfall.png)

![H4 vs H4b Structural MinHash](../auditing-methods/reports/figures/fig2_h4_vs_h4b_disjointness.png)

### 4.2 Real Production Defects Discovered & Remediated

On its very first live `S1` run (`C2a_PRE_FIX_KVM`), HearthAudit v1 returned **`FALSIFIED`**—uncovering two genuine production defects in `HearthAV/src/`:

1. **`AM-23` — Exact $O(n^2)$ Parser DoS (`HearthAV/src/hearthshell/hearthshell_words.py:803`):** For every nested `{` without `,` or `..`, `_try_parse_brace_expansion` scanned linearly to its matching `}` and returned `None`, causing `_decompose_word` to advance by `1` (`1,000` pairs: `251.9 ms`; `2,000` pairs: `1,009.7 ms`, `4.01×`; `4,000` pairs: **`TIMEOUT > 3,000 ms`**). Adding an $O(n)$ `_precompute_valid_braces` pre-pass, `_scan_brace_part`/`_scan_bracket_part` helpers, and `rbracket_exhausted` short-circuit dropped `128 KiB` (`64,000` nested braces) to **`216.63 ms <= 250 ms`** while **lowering** `_decompose_word` CogC from `302` to `300`.
2. **`AM-57` — Zero-Width Unicode Bypass (`HearthAV/src/offline_rescue/offline_report.py:38`):** `_BIDI_CONTROLS` omitted `U+00AD`, `U+034F`, `U+180E`, `U+200B`–`200D`, `U+2060`–`2064`, and `U+FEFF`, allowing raw ZWSP/ZWJ characters through `sanitize_untrusted_text`. Extending `_BIDI_CONTROLS` **in place (`+0` LOC delta)** preserved the exact `147,463`-LOC TCB freeze and achieved **`4/4` sanitizers passing with `0` leaks**.

### 4.3 Anytime-Valid Ville Calibration & CIRS Scalability

Across `52,500` total null trajectories (`10,000` Bernoulli in `C1`, `40,000` adversarial bimodal/alternating/skewed bounded `[0, 1]` in `R1`, `2,500` constant/extreme in `R2`), **every single test passed Ville's bound** (max 95% CP upper bound `0.005204 <= 0.05`).

![Ville Calibration](../auditing-methods/reports/figures/fig3_sav_ville_calibration.png)

![CIRS Scalability Speedup](../auditing-methods/reports/figures/fig4_cirs_scalability_speedup.png)

---

## 5. Multi-Round Independent Red-Team Convergence & Good–Turing Analysis

Under strict Law 4 read-only separation (`git diff -- HearthAV/` empty in every round) and verified SHA-256 + MinHash `< 0.80` disjointness across all prior corpora:

- **Round 1 (`bccb3ef9`, `REJECT`):** Caught `2 CRITICAL` (NUL-byte smuggling in `cirs_router.py`), `9 HIGH` KVM / `10 HIGH` host (duplicate JSON keys, `AM-13` missing veto floor, `not-a-date` attestation, `u=1.0` masking, `ts_utc` rollback, unbounded `json.loads` in `meta_audit.py`, `/etc/passwd` & `../../etc/shadow` Tier 0, `javascript:` Markdown links). Blue-Team R1 (`1dbe86a3`) closed all 25 findings (`91/91`, `0/22` FP, `ACCEPT`).
- **Round 2 (`93a62944`, `REJECT`):** Re-verified R1 `91/91`; caught `2 CRITICAL` (`\n` and `\r` control-char smuggling in `cirs_router.py`/`runner.py`), `0 HIGH`, `12 MEDIUM`, `6 LOW` (trailing whitespace, future `completed_date`, non-catalog `AM-99`, `append_entry` self-corruption on future clocks, Greek homoglyphs, `:`/`true` no-ops, `curl --silent --location`, `hearth-ipc` Tier 1, `--domains D99`). Blue-Team R2 (`321f85bb`) closed all 20 findings (`67/67`, `0` findings).
- **Round 3 (`3cc852ad`, `0 CRIT / 0 HIGH / 2 MED / 1 LOW`):** Re-verified R1 `91/91` & R2 `67/67` (independently confirming trailing `\n` → Tier 3 is correct fail-closed POSIX newline security); caught `RC3-06` (negative `AM-08`), `RC3-f3_l03` (inline `&& : nop &&`), and `RC3-13` (ancestor symlink check in `append_entry`). Final surgical commit `268bc63e` closed all 3 findings: **`188/188` (`100.00%`)**, **`0/34` (`0.00%`) minimal-pair benign twin FP**, **`0` open findings** in `C_FINAL_KVM`.

Cumulative Good–Turing telemetry across initial findings (`N = 48`, `35` unique classes, `f1 = 29`, `f2 = 5`) yields `P_unseen = 0.6042` and `Chao1 = 84.1`, honestly reflecting that bounded Red-Team campaigns reduce risk monotonically without pretending to prove absolute perfection (Böhme & Falk, 2020).

![Red-Team Convergence](../auditing-methods/reports/figures/fig5_redteam_goodturing_convergence.png)

---

## 6. Threats to Validity & Honest External Gaps

We explicitly reject extrapolating synthetic offline benchmarks into real-world detection guarantees. Five metrics remain strictly locked at `u = 1.0` (`AM-11` longitudinal wild `AUT_T`, `AM-50` physical RAPL/battery energy, `AM-53` physical thermal sweeps, `AM-56` blinded human comprehension `P7`, `AM-72` synthetic-to-wild transfer) and two remain locked at `u >= 0.50` (`AM-07` base-rate `PPV_pi` needing `N >= 29,957` real benign samples, `AM-65` longitudinal alert-fatigue override rate). Physical multi-vendor TPM 2.0 / FIDO2 (`AM-40`, `AM-43`), cross-distro bare-metal (`AM-62`), wild calibration (`AM-14`), and runtime packet-capture soak (`AM-66`) remain open future work.

---

## 7. Conclusion

HearthAudit v1 demonstrates that **epistemic honesty, mathematical rigor, scalability, and real-world bug discovery reinforce one another**. By enforcing non-compensatory vetoes, refusing to disguise unmeasured gaps as clean, coupling anytime-valid e-detectors with RFC 6962 Merkle logs, and routing continuous audits via CIRS tiers at `+0` TCB cost, HearthAV gains a permanent, tamper-evident scientific immune system worthy of protecting ordinary people.

## References

All 67 verified peer-reviewed citations grounding this paper are cataloged sequentially in [`research/auditing-methods/LITERATURE_REVIEW.md`](../auditing-methods/LITERATURE_REVIEW.md) (including Popper 1959; JCGM 200:2012; Clopper & Pearson 1934; Axelsson 2000; Good 1953; Chao 1984; Böhme & Falk ESEC/FSE 2020; Vovk & Wang AoS 2021; Ramdas et al. Stat. Sci. 2023; Waudby-Smith & Ramdas JRSS-B 2024; Shin, Ramdas & Rinaldo 2024; Angelopoulos et al. ICLR 2024; Jøsang 2016; Jøsang, Cho & Chen FUSION 2018; Crosby & Wallach USENIX Security 2009; Broder SEQUENCES 1997; Allamanis Onward! 2019; Rothermel & Harrold TOSEM 1997; Gligoric et al. ISSTA 2015; Machalica et al. ICSE-SEIP 2019; Pendlebury et al. USENIX Security 2019; Arp et al. USENIX Security 2022; Jana & Shmatikov S&P 2012; Sassaman et al. IEEE Syst. J. 2013; Pillai et al. OSDI 2014; Boucher et al. S&P 2022; Herley NSPW 2009; Akhawe & Felt USENIX Security 2013; Frik et al. SOUPS 2019; Greshake et al. AISec 2023; Debenedetti et al. 2025; Wang et al. AAAI 2026 *MCPTox*; and Li & Gao DSN 2026 *MCP Ecosystem Security*).
