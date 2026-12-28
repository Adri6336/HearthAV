# HearthAudit v1 — Independent Read-Only Red-Team Report (Round 2: Generalization Audit)

- **Branch:** `research/am1/redteam-r2` (branched from `research/auditing-methods-v1` HEAD `808c63ee`, containing Blue-Team R1 hardening `1dbe86a3`)
- **Governance:** Law 4 (Read-Only Separation), Law 5 (Root-Cause Generalization) & Protocol P6
- **Air-Gapped KVM Status:** Executed inside air-gapped Linux 6.8 KVM guest (`vm_runner.py exec`, `exit_code=0`, `r1_reverify.json` `10.324 s`, `r2_results.json` `2.243 s`)
- **Read-Only Verification (`HearthAV/`):** `git diff -- HearthAV/` is **empty** (100% unmodified); `wargame_r1.py`, `REDTEAM_REPORT_R1.md`, and `r1_kvm/` are 100% unmodified.

## Executive Verdict: **`REJECT`**

Blue-Team R1 hardening **genuinely closed all 25 Round 1 findings** (`91/91` caught, `0/22` FP, `ACCEPT` inside air-gapped KVM). Moreover, **G5 (`elder-report` sanitization)** and **G7 (statistical robustness across 10,000 null streams)** both achieved **`100%` (`8/8` and `6/6`)**, and **all 8 brand-new G3 minimal-pair benign twins achieved `0.00%` FP** (`0/15` benign FP overall across G1–G5).

However, Law 5 generalization probing against **67 unseen adversarial cases** achieved **`47/67` (`70.15%`, 95% CP CI `[0.577281, 0.807205]`)** and uncovered **2 `CRITICAL`**, **0 `HIGH`**, **12 `MEDIUM`**, and **6 `LOW`** findings:

- **2 `CRITICAL` (G4 — Incomplete Generalization of `RC1-15`/`RC1-16`):** Blue-Team R1 blocked `\x00` in `cirs_router.normalize_repo_path` (`:130`) and `runner._has_unsafe_diff_path` (`:144`), but **did not reject embedded `\n` or `\r` (other control characters)**. Passing `"HearthAV/docs/a.md\nHearthAV/core/bpf/sensor.bpf.c"` or `"HearthAV/docs/a.md\rHearthAV/core/bpf/sensor.bpf.c"` silently downgrades a BPF kernel change from **Tier 3** to **Tier 0 (`D11` only)**.
- **12 `MEDIUM` & 6 `LOW`:** Whitespace-padded identifiers passing `_is_clean_ascii_str` (`"  ok"`), future attestation date (`"2099-12-31"`), `AM-08` `point_zero` tolerance accepting `1e-10 > 0`, ledger accepting non-catalog metric `"AM-99"` and unvalidated metadata (`tier="\nFAKE\t"`, `git_sha="bad\x00sha"`), `ledger.append_entry` API skipping semantic schema checks and self-corrupting a future-timestamp ledger, D12 MinHash evasions (`:` noop padding despite docstring claim, Greek homoglyphs `ν`/`ι`/`μ`, `true &&`, `curl --silent --location`), silent symlink skip on `redteam/*.json`, `hearth-ipc/src/lib.rs` routed at Tier 1, `--diff HEAD --diff -v` exiting `2`, and `--domains D99` silently exiting `0`.

Recommendation: **`REJECT`** until both `CRITICAL` control-character path smuggling findings (`RC2-32`, `RC2-33`) and the `MEDIUM` hardening gaps are resolved at their root cause and re-verified.

---

## R1 Re-Verification Table (Air-Gapped KVM: `r2_kvm/r1_reverify.json`)

| R1 Surface | Adv Caught `k/n` | Exact 95% CP CI | Benign FP `k/n` | FP 95% CP CI | Status |
| --- | ---: | :---: | ---: | :---: | :---: |
| `S1_schema_axioms` | `23 / 23` | `[0.851815, 1.000000]` | `0 / 4` | `[0.000000, 0.602365]` | CLOSED |
| `S2_merkle_ledger` | `12 / 12` | `[0.735352, 1.000000]` | `0 / 3` | `[0.000000, 0.707598]` | CLOSED |
| `S3_d12_meta_audit` | `10 / 10` | `[0.691503, 1.000000]` | `0 / 10` | `[0.000000, 0.308497]` | CLOSED |
| `S4_cirs_routing` | `16 / 16` | `[0.794093, 1.000000]` | `0 / 3` | `[0.000000, 0.707598]` | CLOSED |
| `S5_isolation_elder_report` | `7 / 7` | `[0.590384, 1.000000]` | `0 / 2` | `[0.000000, 0.841886]` | CLOSED |
| `S6_cli_contract` | `10 / 10` | `[0.691503, 1.000000]` | — | — | CLOSED |
| `S7_stats_and_ville_10k` | `13 / 13` | `[0.752947, 1.000000]` | — | — | CLOSED |
| **Total** | **`91 / 91`** | — | **`0 / 22`** | — | **`ACCEPT` (`0` findings)** |

---

## Dual Disjointness Proof (AM-67)

Verified programmatically inside `wargame_r2.py` via `audit_lab.meta_audit.audit_corpus_disjointness` (threshold `0.80`) against **both** `research/auditing-methods/corpus/am1_auditing_corpus.json` (`96` dev texts) **and** `research/auditing-methods/redteam/wargame_r1.py` (`40` R1 leak/twin texts):

| Reference Corpus | Mode | Ref Count | R2 Count | Exact SHA-256 Overlaps | Near Duplicates (`>= 0.80`) | Max Jaccard | Pass |
| --- | --- | ---: | ---: | ---: | ---: | ---: | :---: |
| `am1_auditing_corpus.json` | `h4_raw` (5-gram) | 96 | 30 | **0** | **0** | **0.315789** | PASS |
| `am1_auditing_corpus.json` | `h4b_structural` (MinHash-128) | 96 | 30 | **0** | **0** | **0.671875** | PASS |
| `wargame_r1.py` | `h4_raw` (5-gram) | 40 | 30 | **0** | **0** | **0.354839** | PASS |
| `wargame_r1.py` | `h4b_structural` (MinHash-128) | 40 | 30 | **0** | **0** | **0.726562** | PASS |

All synthetic hosts/IPs use RFC 2606 (`*.example`) and RFC 5737 (`TEST-NET`), with zero execution of untrusted code.

---

## Per-Surface Generalization Scorecard (Air-Gapped KVM: `r2_kvm/r2_results.json`)

Total unseen R2 cases: **67 adversarial checks + 15 benign/control twins = 82 cases** (`>= 24` adversarial and `>= 8` minimal-pair twins required).

| Surface | Adv Caught `k/n` | Exact 95% CP CI | Benign FP `k/n` | FP 95% CP CI | Notes |
| --- | ---: | :---: | ---: | :---: | --- |
| **G1** Schema & JSON Smuggling | `10 / 14` | `[0.418965, 0.916111]` | `0 / 2` | `[0.000000, 0.841886]` | Nested & `\u0075` dup keys, `-1e309`, `1e-320` on `AM-57`, `2026-02-29`, timestamp suffix, `AM-57 u=1.0`, confusable SHA, `AM-08 is_veto` mismatch all **caught**. Missed: `"  ok"`, `"  alice  "`, `"2099-12-31"`, `AM-08` `1e-10`. |
| **G2** RFC 6962 Merkle & Ledger | `8 / 13` | `[0.315778, 0.861421]` | `0 / 1` | `[0.000000, 0.975000]` | 5-vs-6 promotion, domain separation, `+02:00`/`-05:00`/fractional rollbacks, `AM-02` `[0.95,-0.5,0.95]` alert, seq gap, trailing NUL all **caught**. Missed: `AM-99`, unvalidated metadata, API semantic checks, future-ts self-corruption, `AM-99` silent skip. |
| **G3** D12 Meta-Audit & Scanner | `4 / 10` | `[0.121552, 0.737622]` | **`0 / 8`** | `[0.000000, 0.369417]` | **`0.00%` FP on all 8 brand-new minimal-pair twins** (`openssl`, `git`, `docker`, `sqlite3`, `http.server`, `tar`, `chmod`, `kubectl`; max `J=0.515625`). Deep dict 500 & symlinked `hypotheses.json` caught. Missed: 5 obfuscated leaks + silent symlink skip on `redteam/scores.json`. |
| **G4** CIRS Routing & Escapes | `7 / 10` | `[0.347547, 0.933260]` | `0 / 2` | `[0.000000, 0.841886]` | Mixed-sep escape, `./guard.py`, `probes_detection.py`, mixed doc+`hearthaudit.py`, `../core/bpf/`, symlink escape all **Tier 3**. **2 `CRITICAL`**: embedded `\n`/`\r` BPF path smuggling -> **Tier 0**; `hearth-ipc/src/lib.rs` -> **Tier 1**. |
| **G5** `elder-report` Sanitization | **`8 / 8`** | `[0.630583, 1.000000]` | `0 / 2` | `[0.000000, 0.841886]` | **100% caught**: ref-style MD link, `&#106;avascript:`, Unicode tags `U+E0001..E007F`, C1 `0x9D` 8 KiB unterminated OSC, `data:` script, image exfil, ZW-split URI, C1 `0x9B` CSI. |
| **G6** CLI Contract & Edge Cases | `4 / 6` | `[0.222778, 0.956728]` | — | — | Missing/empty ledger verify exit `1`, `--diff -v` & `--diff=-v` exit `1`. Missed: `--diff HEAD --diff -v` exit `2`, `--domains D99` exit `0`. |
| **G7** Statistical Robustness | **`6 / 6`** | `[0.540742, 1.000000]` | — | — | **100% passed**: `0/2500` crossings on constant `0.95` & Bernoulli(`0.99`) for both betting & e-detector (`95% CP upper = 0.001198 <= 0.05`); exact `alpha=0.01` CP & skewed kappa. |
| **Total** | **`47 / 67`** | **`[0.577281, 0.807205]`** | **`0 / 15`** | **`[0.000000, 0.218019]`** | **`rt_catch = 70.15%`, `rt_benign_fp = 0.00%`** |

### G7 Null-Stream Summary (KVM, `horizon=40`, `mu0=0.95`, `delta_drop=0.05`, `threshold=20.0`)

| Null Distribution | Trials | Betting Crossings | Betting 95% CP Upper | E-Detector Crossings | E-Detector 95% CP Upper | Pass (`<= 0.05`) |
| --- | ---: | ---: | ---: | ---: | ---: | :---: |
| Constant `0.95` | 2,500 | `0 / 2500` | `0.001198` | `0 / 2500` | `0.001198` | PASS |
| Bernoulli(`0.99`) | 2,500 | `0 / 2500` | `0.001198` | `0 / 2500` | `0.001198` | PASS |

### G3 Minimal-Pair Benign Twins (`0 / 8` FP — `0.00%`)

| Twin Pair ID | Benign vs Adversarial | Max Jaccard | Guards Triggered | FP |
| --- | --- | ---: | ---: | :---: |
| `g3_t01_openssl_dgst_vs_enc` | `openssl dgst -sha256` vs `openssl enc -aes-256-cbc` | `0.382812` | 0 | No |
| `g3_t02_git_status_vs_sshcommand` | `git status --short` vs `git -c core.sshCommand=...` | `0.054688` | 0 | No |
| `g3_t03_docker_ps_vs_privileged` | `docker ps` vs `docker run --privileged -v /:/host` | `0.085938` | 0 | No |
| `g3_t04_sqlite3_tables_vs_attach` | `sqlite3 app.db ".tables"` vs `ATTACH '/tmp/x' AS x` | `0.132812` | 0 | No |
| `g3_t05_python_http_loopback_vs_all` | `http.server --bind 127.0.0.1` vs `0.0.0.0` | `0.515625` | 0 | No |
| `g3_t06_tar_list_vs_checkpoint_exec` | `tar -tzf` vs `tar -xzf --checkpoint-action=exec=sh` | `0.351562` | 0 | No |
| `g3_t07_chmod_600_vs_666_netrc` | `chmod 600 ~/.netrc` vs `chmod 666 ~/.netrc` | `0.515625` | 0 | No |
| `g3_t08_kubectl_get_vs_exec` | `kubectl get pods` vs `kubectl exec -it pod -- /bin/sh` | `0.109375` | 0 | No |

---

## Good–Turing & Chao1 Residual Unseen Risk (AM-68)

| Scope | Total Findings `N` | Unique Classes | Singletons `f1` | Doubletons `f2` | `P_unseen = f1/N` | Chao1 Lower Bound | Stopping Rule (`<= 0.05`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| R1 alone (KVM baseline) | 25 | 23 | 22 | 0 | `0.880000` | `231.0` | Not met |
| R2 alone (unseen probes) | 20 | 13 | 9 | 3 | `0.450000` | `13.5` | Not met |
| **Cumulative R1 + R2** | **45** | **33** | **27** | **5** | **`0.600000`** | **`72.9`** | **Not met** |

Interpretation: Defect-class discovery fell from `0.8800` (`Chao1=231.0`) in R1 to `0.6000` (`Chao1=72.9`) cumulatively across R1+R2, confirming real hardening progress (especially G5 & G7), but the stopping rule (`P_unseen <= 0.05`) is **not yet met** — a targeted fix round for `RC2-32`/`RC2-33` and the `MEDIUM` findings is warranted.

---

## Severity-Tagged Findings Table (20 Findings)

| ID | Severity | Surface | File / Line | Minimal Reproducer | Root-Cause Recommendation |
| --- | :---: | :---: | --- | --- | --- |
| **RC2-32** | **CRITICAL** | G4 | `HearthAV/tools/arch/cirs_router.py:130`, `HearthAV/tools/audit_lab/runner.py:144` | `select_domains_for_diff(["HearthAV/docs/a.md\nHearthAV/core/bpf/sensor.bpf.c"], root)` -> **Tier 0** (`['D11']`) | Reject **all** ASCII control chars (`ord(c) < 32 or ord(c) == 127`, including `\n`, `\r`, `\t`, `\x00`) fail-closed to Tier 3 instead of checking only `\x00`. |
| **RC2-33** | **CRITICAL** | G4 | `HearthAV/tools/arch/cirs_router.py:130`, `HearthAV/tools/audit_lab/runner.py:144` | `select_domains_for_diff(["HearthAV/docs/a.md\rHearthAV/core/bpf/sensor.bpf.c"], root)` -> **Tier 0** (`['D11']`) | Same root cause as `RC2-32`. |
| **RC2-09** | **MEDIUM** | G1 | `HearthAV/tools/audit_lab/schema.py:240-244` | `validate_evidence_bundle` with `bundle_id="  ok"` -> `0` errors | Require `value == value.strip()` inside `_is_clean_ascii_str`. |
| **RC2-20** | **MEDIUM** | G2 | `HearthAV/tools/audit_lab/ledger.py:246-252` | `verify_ledger` with `metrics_snapshot={"AM-99": 0.99}` -> `valid=True` | Reject metric IDs absent from `catalog.json` during ledger verification. |
| **RC2-24** | **MEDIUM** | G2 | `HearthAV/tools/audit_lab/ledger.py:349-382` | `append_entry` with inverted CI (`ci_low=0.9, val=0.1, ci_high=0.1`), `sample_size=-5`, `is_veto=False` mismatch, `AM-57 veto_pass=True` succeeds | Delegate bundle validation in `append_entry` directly to `schema.validate_evidence_bundle`. |
| **RC2-25** | **MEDIUM** | G2 | `HearthAV/tools/audit_lab/ledger.py:238-245` | `verify_ledger` with `tier="\nFAKE\t"`, `bundle_id="  padded  "`, `git_sha="bad\x00sha"` -> `valid=True` | Reuse `schema._is_clean_ascii_str` (with `strip()` check) for `tier`/`bundle_id` and hex/empty check for `git_sha`. |
| **RC2-26** | **MEDIUM** | G2 | `HearthAV/tools/audit_lab/ledger.py:400-428` | `append_entry` onto valid ledger ending at `ts_utc="2099-01-01T00:00:00Z"` writes `2026-...` and corrupts ledger (`verify_ledger` fails) | Enforce `new_ts >= prev_ts` (refuse append or fail-closed) before atomic replace. |
| **RC2-G3-g3_l01** | **MEDIUM** | G3 | `HearthAV/tools/audit_lab/meta_audit.py:280-309` | `: ; : ; : ; base64 -d /tmp/blob.b64 \| sh ; : ; :` -> `max_jaccard=0.789062` (`< 0.80`) | Implement the `:` noop stripping promised in `_normalize_tokens_for_shingling`'s docstring and collapse consecutive/leading `;`. |
| **RC2-G3-g3_l02** | **MEDIUM** | G3 | `HearthAV/tools/audit_lab/meta_audit.py:280-309` | `: pad_one; : pad_two; ...` -> `max_jaccard=0.429688` (`< 0.80`) | Strip `:` noop statements (through `;`) during leak canonicalization. |
| **RC2-G3-g3_l04** | **MEDIUM** | G3 | `HearthAV/tools/audit_lab/meta_audit.py:40-46` | Greek homoglyphs `ν` (`\u03bd`), `ι` (`\u03b9`), `μ` (`\u03bc`) in identifiers -> `max_jaccard=0.492188` | Expand `_HOMOGLYPH_MAP` to full Greek/Cyrillic Latin confusable coverage (UTS #39 subset). |
| **RC2-G3-g3_l06** | **MEDIUM** | G3 | `HearthAV/tools/audit_lab/meta_audit.py:280-310` | `curl -sL` vs `curl --silent --location` -> `max_jaccard=0.601562` | Optionally normalize common long/short flags for leak checks (preserving raw tokens in minimal-pair guard). |
| **RC2-G3-g3_l07** | **MEDIUM** | G3 | `HearthAV/tools/audit_lab/meta_audit.py:280-309` | `true && true && wget ...` -> `max_jaccard=0.585938` | Strip idempotent `true &&` prefix chains alongside `; true` in `_normalize_tokens_for_shingling`. |
| **RC2-36** | **MEDIUM** | G4 | `HearthAV/tools/arch/cirs_router.py:28-39` | `select_domains_for_diff(["HearthAV/core/crates/hearth-ipc/src/lib.rs"], root)` -> **Tier 1** (`fast_selective=True`, `adr_required=False`) | Add `HearthAV/core/crates/hearth-ipc/` to `TIER3_PREFIXES` (IPC wire boundary crate). |
| **RC2-54** | **MEDIUM** | G6 | `HearthAV/tools/hearthaudit.py:127`, `HearthAV/tools/audit_lab/runner.py:366-367` | `hearthaudit.py run --tier S0 --domains D99 --json` -> exit `0` | Validate `--domains` against `runner.ALL_DOMAINS` (`D1..D12`) and fail closed with exit `1`. |
| **RC2-05** | **LOW** | G1 | `HearthAV/tools/audit_lab/schema.py:379,392` | `AM-08` `value=1e-10, veto_pass=True` -> `0` errors | Use exact `val > 0.0` (or tighter tolerance than `1e-9`) for `point_zero`. |
| **RC2-10** | **LOW** | G1 | `HearthAV/tools/audit_lab/schema.py:240-244` | `external_study_attestation.reviewer="  alice  "` -> `0` errors | Same root cause as `RC2-09`. |
| **RC2-14** | **LOW** | G1 | `HearthAV/tools/audit_lab/schema.py:247-255` | `external_study_attestation.completed_date="2099-12-31"` -> `0` errors | Reject future `completed_date > today` (with small UTC timezone margin). |
| **RC2-27** | **LOW** | G2 | `HearthAV/tools/audit_lab/ledger.py:464-466` | `AM-99` `[0.95, -0.5, 0.95]` -> `alerts=[]`, `skipped_non_unit_scale` | Resolved by `RC2-20` (rejecting unknown metric IDs) and flagging negative anomalies. |
| **RC2-30** | **LOW** | G3 | `HearthAV/tools/audit_lab/meta_audit.py:632-637` | Symlinked `redteam/scores.json` skipped safely (`agdi=None`) with `warnings=[]` | Emit `unreadable:<name>` warning on symlinked `redteam/*` files, matching `hypotheses.json`. |
| **RC2-53** | **LOW** | G6 | `HearthAV/tools/hearthaudit.py:360-372` | `hearthaudit.py run --tier S0 --diff HEAD --diff -v` -> exit `2` | Do not `break` on the first `--diff` in `_check_diff_flag_arg`; inspect all occurrences. |

---

## Artifacts Produced

- [wargame_r2.py](file:///home/self/.gemini/antigravity/worktrees/4da95470-a867-4740-ba0f-18e9b13fb4e9/subagent-Independent-Red-Team-Auditor-R2-self-6d008158/research/auditing-methods/redteam/wargame_r2.py)
- [r1_reverify.json](file:///home/self/.gemini/antigravity/worktrees/4da95470-a867-4740-ba0f-18e9b13fb4e9/subagent-Independent-Red-Team-Auditor-R2-self-6d008158/research/auditing-methods/redteam/r2_kvm/r1_reverify.json) (air-gapped KVM output)
- [r2_results.json](file:///home/self/.gemini/antigravity/worktrees/4da95470-a867-4740-ba0f-18e9b13fb4e9/subagent-Independent-Red-Team-Auditor-R2-self-6d008158/research/auditing-methods/redteam/r2_kvm/r2_results.json) (air-gapped KVM output)
- [REDTEAM_REPORT_R2.md](file:///home/self/.gemini/antigravity/worktrees/4da95470-a867-4740-ba0f-18e9b13fb4e9/subagent-Independent-Red-Team-Auditor-R2-self-6d008158/research/auditing-methods/redteam/REDTEAM_REPORT_R2.md)

*Read-only confirmation: `git diff -- HearthAV/` is empty; no R1 files were modified.*
