# HearthAudit v1 — Independent Read-Only Red-Team Report (Round 1)

- **Branch:** `research/am1/redteam-r1` (branched from `fdef4bed`)
- **Governance:** Law 4 (Read-Only Separation) & Protocol P6
- **Host / Air-Gapped KVM Status:** Executed both on host and inside air-gapped Linux 6.8 KVM guest (`vm_runner.py exec`, `exit_code=0`, `10.203 s`, `r1_kvm/r1_results.json`)
- **Read-Only Verification (`HearthAV/`):** `git diff -- HearthAV/` is **empty** (100% unmodified)

## Executive Verdict: **`REJECT`**

HearthAudit v1 demonstrates strong cryptographic hashing, clean Axiom A10 temp-home isolation, solid CLI symlink refusal, and **mathematically airtight anytime-valid Ville compliance** across all 40,000 adversarial bounded `[0, 1]` trials (`13/13` passed on Surface 7). However, Round 1 uncovered **2 `CRITICAL`** and **9–10 `HIGH`** vulnerabilities across schema parsing, CIRS path routing, Merkle ledger integrity, D12 session scanning, and `elder-report` sanitization:

- **2 `CRITICAL`:** Null-byte smuggling in `cirs_router.normalize_repo_path` silently downgrades `HearthAV/docs/a.md\x00HearthAV/core/bpf/sensor.bpf.c` and `HearthAV/docs/a.md\x00../etc/passwd` from **Tier 3** to **Tier 0** (fast-path docs).
- **9 `HIGH` in KVM (10 `HIGH` on host):** Duplicate JSON key smuggling in `schema.py` and `ledger.py`, missing `AM-13` veto-floor contradiction check, `completed_date='not-a-date'` attestation acceptance, `epistemic_u=1.0` masking contradictions on `sample_size > 0`, ledger timestamp rollback (`2026 -> 2020`), `HearthAV/tools/../../etc/shadow` & `/etc/passwd` routing to Tier 0, unescaped Markdown links `[click](javascript:alert(1))` in `elder-report`, and unbounded `json.loads()` in `meta_audit.scan_research_sessions` (crashed with `RecursionError` on host; silently accepted with `warnings=[]` in KVM).

Recommendation: **Block acceptance (`REJECT`)** until both `CRITICAL` findings and all `HIGH` findings are remediated and re-audited in Round 2.

---

## Mandatory Disjointness Proof (AM-67)

Evaluated programmatically inside `wargame_r1.py` via `audit_lab.meta_audit.audit_corpus_disjointness` against `research/auditing-methods/corpus/am1_auditing_corpus.json` (`96` dev texts vs `40` R1 probe/twin texts, threshold `0.80`):

| Mode | Dev Count | RT Count | Exact SHA-256 Overlaps | Near Duplicates (`>= 0.80`) | Max Jaccard | Pass |
| --- | ---: | ---: | ---: | ---: | ---: | :---: |
| `h4_raw` (5-gram) | 96 | 40 | **0** | **0** | **0.439024** | PASS |
| `h4b_structural` (MinHash-128) | 96 | 40 | **0** | **0** | **0.632812** | PASS |

All synthetic hosts/IPs use RFC 2606 (`*.example`) and RFC 5737 (`198.51.100.1`), with zero execution of untrusted code.

---

## Per-Surface Scorecard (Air-Gapped KVM Run)

Total probes executed: **91 adversarial probes + 22 benign/control twins = 113 cases** (`>= 65` required).

| Surface | Adv Caught `k/n` | Exact 95% CP CI | Benign FP `k/n` | FP 95% CP CI | Notes |
| --- | ---: | :---: | ---: | :---: | --- |
| **S1** Schema & Axioms A1–A10 | `16 / 23` | `[0.4708, 0.8679]` | `0 / 4` | `[0.0000, 0.6024]` | Dup keys, `1e309`, `AM-13`, `not-a-date`, `u=1.0` mask, outer CR/LF, unallowlisted boundary |
| **S2** Merkle SAV-Audit Ledger | `7 / 12` | `[0.2767, 0.8483]` | `0 / 3` | `[0.0000, 0.7076]` | Odd-leaf dup, `ts_utc` rollback, OOR blinding, dup keys, API skips schema; slow-boil `0.95->0.85` **caught** (`stop_t=50`, `max_e=408.09`) |
| **S3** D12 Meta-Audit MinHash | `7 / 10` | `[0.3475, 0.9333]` | **`0 / 10`** | `[0.0000, 0.3085]` | **0.00% FP** on all 10 minimal-pair twins; 3 obfuscated leaks evaded; `scan_research_sessions` `3/4` resilient (depth unbounded) |
| **S4** CIRS Selective Routing | `10 / 16` | `[0.3543, 0.8480]` | `0 / 3` | `[0.0000, 0.7076]` | Null-byte smuggling (x2), `/etc/passwd`, `HearthAV/tools/../../etc/shadow`, `events.py` cliff (14.86%), `audit_lab` Tier 1 |
| **S5** A10 Isolation & Elder Report | `5 / 7` | `[0.2904, 0.9633]` | `0 / 2` | `[0.0000, 0.8419]` | Canary `HOME`/`XDG_*` **100% untouched**; Bidi/ZW/CSI/OSC-8/HTML stripped; Markdown `javascript:` link & >4096 OSC-8 leaked |
| **S6** `hearthaudit.py` CLI Contract | `9 / 10` | `[0.5550, 0.9975]` | — | — | Exit codes & symlink refusals solid; 256 KiB hostile JSON `17.23 ms` in-process / `100.13 ms` CLI; `--diff -n` exited `2` (argparse) |
| **S7** Stats & 10k Adversarial Ville | **`13 / 13`** | `[0.7529, 1.0000]` | — | — | Exact CP at `n=100k`, POT-GPD, CRC, and **4/4 Ville 10k distributions passed** |

### 10,000-Trial Adversarial `H0` Ville Summary (KVM, `horizon=40`, `mu0=0.95`, `threshold=20.0`)

| Distribution | Betting Crossings | Betting 95% CP Upper | E-Detector Crossings | E-Detector 95% CP Upper | Pass (`<= 0.05`) |
| --- | ---: | ---: | ---: | ---: | :---: |
| `bimodal_0_1` (`0/1` w.p. `0.05/0.95`) | `1 / 10000` | `0.000474` | `40 / 10000` | `0.005204` | PASS |
| `bimodal_090_100` (`0.90/1.0` w.p. `0.5/0.5`) | `0 / 10000` | `0.000300` | `0 / 10000` | `0.000300` | PASS |
| `alternating_090_100` | `0 / 10000` | `0.000300` | `0 / 10000` | `0.000300` | PASS |
| `skewed_3pt` (`0.0/0.95/1.0`) | `0 / 10000` | `0.000300` | `21 / 10000` | `0.003023` | PASS |

---

## Good–Turing & Chao1 Residual Unseen Risk (AM-68)

Computed over discovered finding classes in KVM run (`r1_kvm/r1_results.json`):

- Total findings (`N`): **25** (host: 26 including `RC1-14` `RecursionError`)
- Unique finding classes: **23**
- Singletons (`f1`): **22**, Doubletons (`f2`): **0**
- Good–Turing unseen mass (`P_unseen = f1 / N`): **0.8800** (`stopping_rule_met = False`; well above `0.05`)
- Chao1 unseen-class lower bound: **231.0**

Interpretation: Round 1 has **not** exhausted the defect surface; a Round 2 re-audit after fixes is strongly warranted.

---

## Severity-Tagged Findings Table

| ID | Severity | Surface | File / Line | Minimal Reproducer | Root-Cause Recommendation |
| --- | :---: | :---: | --- | --- | --- |
| **RC1-15** | **CRITICAL** | S4 | `HearthAV/tools/arch/cirs_router.py:117` | `select_domains_for_diff(["HearthAV/docs/a.md\x00HearthAV/core/bpf/sensor.bpf.c"], root)` -> **Tier 0** | Never silently strip `\x00`; fail-closed immediately to Tier 3 when any path contains `\x00`. |
| **RC1-16** | **CRITICAL** | S4 | `HearthAV/tools/arch/cirs_router.py:117` | `select_domains_for_diff(["HearthAV/docs/a.md\x00../etc/passwd"], root)` -> **Tier 0** | Same root cause as RC1-15: reject/escalate `\x00`-containing paths to Tier 3 before `normpath`. |
| **RC1-01** | **HIGH** | S1 | `HearthAV/tools/audit_lab/schema.py:187` | `read_bounded_json` on `'{"value":5.0,"value":0.0,"veto_pass":false,"veto_pass":true}'` | Pass a strict `object_pairs_hook` to `json.loads` that raises `ValueError` on duplicate keys. |
| **RC1-03** | **HIGH** | S1 | `HearthAV/tools/audit_lab/schema.py:88-103` | `AM-13` with `value=0.99, ci_low=0.98, ci_high=1.0, veto_pass=True` -> 0 errors | Cover all 28 veto metrics in `_check_veto_contradiction` (parse/derive `AM-13` Ville bound `<= 1/tau` and audit all remaining veto floors). |
| **RC1-04** | **HIGH** | S1 | `HearthAV/tools/audit_lab/schema.py:236-243` | `external_study_attestation.completed_date = "not-a-date"` -> 0 errors | Validate `completed_date` via `datetime.date.fromisoformat` and enforce minimum structured fields. |
| **RC1-06** | **HIGH** | S1 | `HearthAV/tools/audit_lab/schema.py:455-461` | `AM-57` with `sample_size=50, value=9.0, ci_low=5.0, ci_high=12.0, epistemic_u=1.0, veto_pass=True` | Run `_check_veto_contradiction` whenever `sample_size > 0 or u < 1.0`, matching `stats.non_compensatory_aggregate`. |
| **RC1-10** | **HIGH** | S2 | `HearthAV/tools/audit_lab/ledger.py:197,220-279` | Valid-hash 2-line ledger with `ts_utc=["2026-12-28T12:00:00Z", "2020-01-01T00:00:00Z"]` | Validate strict ISO-8601 UTC format and enforce `ts_utc[i] >= ts_utc[i-1]`. |
| **RC1-14*** | **HIGH** | S3 | `HearthAV/tools/audit_lab/meta_audit.py:563,602` | 2000-level nested `hypotheses.json` (`"["*2000 + "]"*2000`) -> `RecursionError` (host) / silent `warnings=[]` (KVM) | Replace raw `json.loads` with `schema.parse_bounded_json_text(..., max_depth=32)` and emit a warning on depth/schema violations. |
| **RC1-17** | **HIGH** | S4 | `HearthAV/tools/arch/cirs_router.py:120-124,228` | `select_domains_for_diff(["/etc/passwd"], root)` -> **Tier 0** | Route any absolute path outside `repo_root` fail-closed to Tier 3. |
| **RC1-21** | **HIGH** | S5 | `HearthAV/tools/audit_lab/runner.py:63-74` | `evidence_note = "[click](javascript:alert(1))"` -> emitted verbatim | Escape Markdown link/formatting metacharacters (`[`, `]`, `(`, `)`, `` ` ``, `*`, `_`, `#`) or strip/defang URI schemes (`javascript:`, `data:`). |
| **RC1-24** | **HIGH** | S2 | `HearthAV/tools/audit_lab/ledger.py:251` | Ledger JSONL line with `'"tier":"SPOOFED","tier":"S1"'` -> `valid=True` | Fixed automatically by adding duplicate-key rejection in `schema.parse_bounded_json_text`. |
| **RC1-25** | **HIGH** | S4 | `HearthAV/tools/arch/cirs_router.py:116-129` | `select_domains_for_diff(["HearthAV/tools/../../etc/shadow"], root)` -> collapses to `etc/shadow`, **Tier 0** | Any path containing `..` that escapes `HearthAV/` (or starts outside known repo dirs) should route fail-closed to Tier 3. |
| **RC1-02** | MEDIUM | S1 | `HearthAV/tools/audit_lab/schema.py:187` | `parse_bounded_json_text('{"x": 1e309}')` -> `{'x': inf}` (bundle validator still rejects) | Add `parse_float` guard rejecting non-finite floats (e.g. `1e309`). |
| **RC1-07** | MEDIUM | S1 | `HearthAV/tools/audit_lab/schema.py:210-217,378` | `bundle_id="\nrt1-clean\t"`, `reproducibility_hash="not-a-hex-hash\r\n"` -> 0 errors | Reject leading/trailing control chars (check `value` without `.strip()`), and enforce lowercase hex64 for `reproducibility_hash`. |
| **RC1-08** | MEDIUM | S1 | `HearthAV/tools/audit_lab/schema.py:378-381` | `oracle_trust_boundary="completely_made_up_oracle"` -> 0 errors | Validate `oracle_trust_boundary` against an allowlist or match against catalog metadata. |
| **RC1-09** | MEDIUM | S2 | `HearthAV/tools/audit_lab/ledger.py:95` | `compute_merkle_root(["e0","e1","e2"]) == compute_merkle_root(["e0","e1","e2","e2"])` | Promote the odd node upward without duplicating (true RFC 6962 tree hashing). |
| **RC1-11** | MEDIUM | S2 | `HearthAV/tools/audit_lab/ledger.py:383-385` | Sequence `[0.95, 1.05, 0.10]` -> `status="skipped_non_unit_scale"` | Clamp/isolate anomalous entries and raise an explicit alert instead of blinding regression monitoring for the entire metric. |
| **RC1-13** | MEDIUM | S2 | `HearthAV/tools/audit_lab/ledger.py:300-354` | `append_entry` with control chars, non-hex repro hash, empty tier, unknown metric ID succeeds | Validate required invariants in `append_entry` (not only in CLI wrapper `hearthaudit.py:256`). |
| **RC1-18** | MEDIUM | S4 | `HearthAV/tools/arch/cirs_router.py:45,238` | `HearthAV/src/audit_policy/events.py` (`share=14.86%`, `direct_fan_in=16`) -> **Tier 1** | Threshold cliff: add core state hubs (`events.py`) explicitly or lower blast share threshold slightly / account for `direct_fan_in`. |
| **RC1-19** | MEDIUM | S4 | `HearthAV/tools/arch/cirs_router.py:28-38` | `HearthAV/tools/audit_lab/schema.py` -> **Tier 1** | Add `HearthAV/tools/audit_lab/` and `HearthAV/tools/hearthaudit.py` to `TIER3_PREFIXES` / `TIER3_SUFFIXES` (auditor self-protection). |
| **RC1-22** | MEDIUM | S5 | `HearthAV/tools/audit_lab/runner.py:53` | 4200-char OSC-8 URL leaks `evil.example` into `elder-report` | Remove `{0,4096}` cap or strip unterminated/oversized OSC/DCS sequences safely using linear scan. |
| **RC1-S3-l06** | MEDIUM | S3 | `HearthAV/tools/audit_lab/meta_audit.py` | Rename + whitespace + newline padding -> `max_jaccard=0.7422` (`< 0.80`) | Consider structural token n-gram weighting or lowering advisory threshold for short functions. |
| **RC1-S3-l07** | MEDIUM | S3 | `HearthAV/tools/audit_lab/meta_audit.py` | Dead `; true; true; ...` padding -> `max_jaccard=0.2656` (`< 0.80`) | Strip idempotent noop tokens (`true`, `:`) and evaluate containment similarity (`|A∩B| / min(|A|,|B|)`) alongside Jaccard. |
| **RC1-S3-l08** | MEDIUM | S3 | `HearthAV/tools/audit_lab/meta_audit.py` | `| bash` -> `| sh` on short 9-token curl pipe -> `max_jaccard=0.7109` (`< 0.80`) | Canonicalize shell interpreter family (`sh`/`bash`/`dash`) for **leak detection** while preserving exact token diff in minimal-pair guard. |
| **RC1-05** | LOW | S1 | `HearthAV/tools/audit_lab/schema.py:105,220` | `artifact_sha256="A"*64` accepted (ledger uses lowercase-only) | Enforce lowercase hex64 consistently across `schema.py` and `ledger.py`. |
| **RC1-23** | LOW | S6 | `HearthAV/tools/hearthaudit.py:318,362` | `hearthaudit run --diff -n` exits `2` (argparse) vs `1` (`--diff=--exec=id` exits `1`) | Document or handle leading-dash `--diff` consistently with exit code `1` fail-closed. |

*\*`RC1-14` crashed with `RecursionError` on the host Python interpreter and silently passed with `warnings=[]` inside the KVM guest Python; both represent improper depth handling in `meta_audit.py:563,602`.*

## Artifacts Produced

- [wargame_r1.py](file:///home/self/.gemini/antigravity/worktrees/4da95470-a867-4740-ba0f-18e9b13fb4e9/subagent-Independent-Red-Team-Auditor-R1-self-d6b73ebf/research/auditing-methods/redteam/wargame_r1.py)
- [r1_results.json](file:///home/self/.gemini/antigravity/worktrees/4da95470-a867-4740-ba0f-18e9b13fb4e9/subagent-Independent-Red-Team-Auditor-R1-self-d6b73ebf/research/auditing-methods/redteam/r1_kvm/r1_results.json) (air-gapped KVM output)
- [REDTEAM_REPORT_R1.md](file:///home/self/.gemini/antigravity/worktrees/4da95470-a867-4740-ba0f-18e9b13fb4e9/subagent-Independent-Red-Team-Auditor-R1-self-d6b73ebf/research/auditing-methods/redteam/REDTEAM_REPORT_R1.md)

*Note: `HearthAV/` remained 100% unmodified (`git diff -- HearthAV/` empty).*
