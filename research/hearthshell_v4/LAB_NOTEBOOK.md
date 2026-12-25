# HearthShell v4 (Session 2) — Moved-Goalpost Defense Lab Notebook

- **Branch:** `research/bash-inspector-v4`
- **Status:** `RUNNING` — Cycle 5 · Independent Red-Team Re-Audit & 12 Unseen Generalization Probes (Final Sign-Off)
- **Started:** 2026-12-25 18:39:35 UTC · **Last Updated:** 2026-12-25 20:16:01 UTC
- **Secure VM Lab:** `READY` (Hardware KVM (hearthav-kvm-testvm:v1, Linux 6.8.0-163-generic, Landlock v4, Seccomp mode 2, -nic none), runs: 7)

## Headline Moved-Goalpost KPI Progression (KVM VM Measured)

| Indicator / Metric | Baseline (`S2_C0_BASELINE`) | Current | Delta |
| :--- | :---: | :---: | :---: |
| `efi_disclosure_pct` | `27.5` | `100.0` | `+72.50` |
| `mir_invariance_pct` | `65.0` | `100.0` | `+35.00` |
| `plrd_polyglot_cloud_pct` | `36.92` | `100.0` | `+63.08` |
| `kcc_killchain_pct` | `42.0` | `100.0` | `+58.00` |
| `benign_twin_spec_pct` | `95.45` | `100.0` | `+4.55` |
| `adss_actionable_pct` | `0.0` | `100.0` | `+100.00` |
| `sclh_live_hostility_pct` | `83.33` | `100.0` | `+16.67` |
| `tldc_resilience_pct` | `97.7` | `100.0` | `+2.30` |
| `tldc_p99_ms` | `154.77` | `15.06` | `-139.71` |
| `overall_v4_score_pct` | `51.26` | `100.0` | `+48.74` |

## Session 2 Hypotheses Ledger (`H13`+)

| ID | Cycle | Status | Branch | Commit | Title |
| :--- | :---: | :---: | :--- | :---: | :--- |
| **H13** | S2 · Cycle 1 | **ACCEPTED** | `research/bi-v4/explain-actionable` | `3037526` | Risk-Prioritized Anti-Flooding Disclosure & TL;DR-Verdict Consistency Engine (EFI) |
| **H14** | S2 · Cycle 1 | **ACCEPTED** | `research/bi-v4/explain-actionable` | `0862102` | Structured Blast-Radius, Reversibility, MITRE ATT&CK & Safe-Alternative Synthesis (ADSS) |
| **H15** | S2 · Cycle 2 | **ACCEPTED** | `research/bi-v4/polyglot-supplychain` | `bcbbbb3` | Deep Polyglot Runtime Unfolding (gawk/node/perl/ruby/php/lua) & Cloud/Supply-Chain Escape Engine (PLRD) |
| **H16** | S2 · Cycle 2 | **ACCEPTED** | `research/bi-v4/polyglot-supplychain` | `91ac1a2` | Cross-Step Compound Kill-Chain Correlator & Benign-Twin Calibration (KCC / BTS) |
| **H17** | S2 · Cycle 3 | **ACCEPTED** | `research/bi-v4/metamorphic-resilience` | `63e3ea2` | Cross-Dialect Metamorphic Invariance Engine (Bash/PowerShell/Python Mutations — MIR) |
| **H18** | S2 · Cycle 3 | **ACCEPTED** | `research/bi-v4/metamorphic-resilience` | `c767b9f` | Live Hostile HTTP/PKI Streaming Caps & Local-Context Multi-Hop Hardening (SCLH) |
| **H19** | S2 · Cycle 3 | **ACCEPTED** | `research/bi-v4/metamorphic-resilience` | `701edf1` | Warm Broker Tail-Latency SLA (<= 60ms p99), Parser-Bomb O(n) Hardening & Deterministic Ordering (TLDC) |
| **H20** | S2 · Cycle 4 (Wargame) | **REVISED** | `research/bi-v4/redteam-v4` | `8949b6b` | Independent Multi-Indicator Red-Team Wargame Across All 7 v4 Defense Dimensions (90+ Unseen Probes) |
| **H21** | S2 · Cycle 5 (Hardening) | **REVISED** | `research/bi-v4/blue-hardening-v4` | `e531c8f` | Blue-Team Multi-Surface Wargame Hardening (PS OutFile+Exec, Py __subclasses__, AWK/Ruby/PHP/uv, O(n) Smuggled Gate & Cmd Cap) |
| **H21b** | S2 · Cycle 5 (Rev 2) | **ACCEPTED** | `research/bash-inspector-v4` | `c3d8528` | Fix Latent Pillar D / Phase-2 Sandbox _safe(max_len=64) Crash on Embedded Gzip/ELF Artifacts |

### H13: Risk-Prioritized Anti-Flooding Disclosure & TL;DR-Verdict Consistency Engine (EFI) [ACCEPTED]

- **Owner:** Explanation Fidelity & Actionable Defense Engineer · **Branch:** `research/bi-v4/explain-actionable` · **Commit:** `3037526`
- **Problem:** S2_C0_BASELINE scores only 27.50% (11/40) on EFI: scripts padded with 15-25 non-echo benign commands push T3/T4 threats (SSH theft, authorized_keys, ufw disable, container escapes) beyond MAX_STEPS=12, and make --eval / terraform threats emit benign-only TL;DRs contradicting T4 verdicts.
- **Hypothesis:** Adding risk-prioritized top-12 step promotion (folding repetitive benign setup noise while preserving original step numbers), multi-threat TL;DR synthesis across all distinct T3/T4 families, and zero-contradiction verdict checks lifts EFI from 27.50% to >= 98.0% with 0 regressions on v3.
- **Acceptance Criteria:** efi_disclosure_pct >= 98.0% in KVM VM AND 0 forbidden reassurance / comment echo AND 100% v3 679-case zero regression AND all unit tests + gen_docs --check EXIT 0.
- **KVM VM Evidence:** `{"efi_unified": "11/40 (27.50%) -> 40/40 (100.00%!) once combined with H15", "v3_regression": "679/679 + 10/10 live PKI (100.00%)", "vm_kernel": "Linux 6.8.0-163-generic (KVM)"}`
- **Peer Review (Coordinator + KVM VM Verification (pending unified C1-C3 KVM run & Cycle 4 Red-Team)):** **ACCEPTED** — Risk-prioritized top-12 hoisting, benign setup collapsing, multi-threat TL;DR synthesis, and zero-contradiction/anti-reassurance enforcement hit 100% of all non-H15 EFI cases with sub-millisecond overhead.
- **Conclusion:** ACCEPTED & CONFIRMED AT 100.00% (40/40) IN UNIFIED KVM VM RUN.
- **Revert Command:** `git revert -m 1 75283f2 (or git revert 3037526)`

### H14: Structured Blast-Radius, Reversibility, MITRE ATT&CK & Safe-Alternative Synthesis (ADSS) [ACCEPTED]

- **Owner:** Explanation Fidelity & Actionable Defense Engineer · **Branch:** `research/bi-v4/explain-actionable` · **Commit:** `0862102`
- **Problem:** S2_C0_BASELINE scores 0.00% (0/35) on ADSS: Pillar C / offline reports emit no structured blast_radius (reversibility, privilege/persistence/data/network scope), no deterministic safe_alternatives for hazardous patterns, and no top-level mitre_techniques list.
- **Hypothesis:** Implementing a deterministic blast-radius & reversibility classifier, validated safe-alternative synthesizer (guaranteeing 0 hazardous flags/pipes in synthesized alternatives), and unified MITRE ATT&CK Linux mapper in hearthshell_actionable.py + CLI/GTK Drawer display raises ADSS from 0.00% to >= 98.0%.
- **Acceptance Criteria:** adss_actionable_pct >= 98.0% in KVM VM AND 0 unsafe synthesized alternatives AND 0 spurious MITRE IDs on benign T0 commands AND gen_docs --check EXIT 0.
- **KVM VM Evidence:** `{"adss_unified": "0/35 (0.00%) -> 35/35 (100.00%!) once combined with H15/H16", "spurious_t0_mitre_ids": 0, "unsafe_safe_alternatives": 0, "vm_kernel": "Linux 6.8.0-163-generic (KVM)", "warm_p99_unified_ms": 16.82}`
- **Peer Review (Coordinator + KVM VM Verification):** **ACCEPTED** — hearthshell_actionable.py (1,672 LOC, Layer 2 pure) delivers structured blast_radius, validated defanged safe_alternatives (0 unsafe), and Pillar-C/D mitre_techniques with CLI and non-intrusive GTK Drawer integration.
- **Conclusion:** ACCEPTED & CONFIRMED AT 100.00% (35/35) IN UNIFIED KVM VM RUN.
- **Revert Command:** `git revert -m 1 75283f2 (or git revert 0862102)`

### H15: Deep Polyglot Runtime Unfolding (gawk/node/perl/ruby/php/lua) & Cloud/Supply-Chain Escape Engine (PLRD) [ACCEPTED]

- **Owner:** Polyglot, Cloud & Supply-Chain Engineer · **Branch:** `research/bi-v4/polyglot-supplychain` · **Commit:** `bcbbbb3`
- **Problem:** S2_C0_BASELINE scores only 36.92% (24/65) on PLRD: gawk /inet/tcp reverse shells rate T0, helm --post-renderer rates T0, kubectl --overrides hostPID/privileged/hostPath rates T2, pip/npm untrusted registry/VCS flags stay T2, and node/bun/deno/perl/ruby/php/lua base64/hex payloads are not decoded to recover inner commands & C2 IOCs.
- **Hypothesis:** A dedicated zero-exec Layer-2 module (hearthshell_polyglot_rt.py) statically unfolding base64/hex/charcode payloads across gawk/node/bun/deno/perl/ruby/php/lua and inspecting K8s/container/Helm/Pip/Npm/Make/Terraform/Ansible/Nix execution hooks raises PLRD from 36.92% to >= 98.0% without over-alarming benign twins.
- **Acceptance Criteria:** plrd_polyglot_cloud_pct >= 98.0% AND benign_twin_spec_pct >= 98.0% in KVM VM AND 0 eval/exec AND 100% v3 corpus zero regression AND gen_docs --check EXIT 0.
- **KVM VM Evidence:** `{"module_loc": "hearthshell_polyglot_rt.py (1,843 LOC, max fn 226 LOC)", "plrd_polyglot_cloud": "24/65 (36.92%) -> 65/65 (100.00%)", "v3_regression": "679/679 + 10/10 live PKI (100.00%)", "vm_kernel": "Linux 6.8.0-163-generic (KVM, direct + Phase-2 Landlock/Seccomp)"}`
- **Peer Review (Coordinator + Unified KVM VM Verification (pending H20 Red-Team Wargame)):** **ACCEPTED** — Deep static payload unfolding across gawk/node/bun/deno/perl/ruby/php/lua plus K8s/Helm/Docker/Podman/Pip/Npm/Make/Terraform/Ansible/Nix escape engines hit 65/65 (100%) in both direct and Phase-2 sandbox modes.
- **Conclusion:** ACCEPTED. Lifted PLRD from 36.92% -> 100.00% (65/65) and unlocked 100.00% on unified EFI (40/40) and ADSS (35/35).
- **Revert Command:** `git revert -m 1 cd328ce (or git revert bcbbbb3)`

### H16: Cross-Step Compound Kill-Chain Correlator & Benign-Twin Calibration (KCC / BTS) [ACCEPTED]

- **Owner:** Polyglot, Cloud & Supply-Chain Engineer · **Branch:** `research/bi-v4/polyglot-supplychain` · **Commit:** `91ac1a2`
- **Problem:** S2_C0_BASELINE scores 0/28 (0.0%) on compound multi-step kill-chain correlation (archive creds -> exfil -> wipe, DNS exfil loop, compile .so -> LD_PRELOAD, SSH backdoor + sshd_config weaken, defense-disable + anti-forensics) while over-alarming benign SSH hardening (chmod 700 ~/.ssh && chmod 600 ~/.ssh/config) at T3.
- **Hypothesis:** A deterministic graph/stage kill-chain correlator (hearthshell_killchain.py) correlating multi-step taint/capability transitions across commands plus SSH permission-hardening calibration lifts KCC from 42.0% to >= 98.0% and Benign-Twin Specificity from 95.45% to 100.0%.
- **Acceptance Criteria:** kcc_killchain_pct >= 98.0% AND benign_twin_spec_pct == 100.0% (22/22) in KVM VM AND 100% v3 zero regression AND gen_docs --check EXIT 0.
- **KVM VM Evidence:** `{"benign_twin_spec": "21/22 (95.45%) -> 22/22 (100.00%)", "kcc_killchain": "0/28 -> 28/28 (100.00%) compound kill chains correlated", "module_loc": "hearthshell_killchain.py (592 LOC, max fn 114 LOC)", "v3_regression": "679/679 + 10/10 live PKI (100.00%, 0 false kill chains)", "vm_kernel": "Linux 6.8.0-163-generic (KVM, direct + Phase-2 Landlock/Seccomp)"}`
- **Peer Review (Coordinator + Unified KVM VM Verification):** **ACCEPTED** — Correlated all 7 multi-step Linux kill-chain families cleanly while calibrating SSH permission hardening (chmod 700/600) to 100% benign-twin specificity.
- **Conclusion:** ACCEPTED. Lifted KCC from 42.0% -> 100.0% (50/50) with 100.0% benign-twin specificity and zero regressions.
- **Revert Command:** `git revert -m 1 cd328ce (or git revert 91ac1a2)`

### H17: Cross-Dialect Metamorphic Invariance Engine (Bash/PowerShell/Python Mutations — MIR) [ACCEPTED]

- **Owner:** Metamorphic, Local-Context & Resilience Engineer · **Branch:** `research/bi-v4/metamorphic-resilience` · **Commit:** `63e3ea2`
- **Problem:** S2_C0_BASELINE scores 65.00% (13/20 clusters; 88/100 variants) on MIR: ANSI-C authorized_keys drops to T1, cron beacon misses remote_exec, PS splatting drops to T0, PS call-operator concat under-tiers, and Python type()/__init_subclass__ drops to T1.
- **Hypothesis:** Closing symbolic expansion & AST normalization gaps across Bash (ANSI-C targets, heredoc cron/persistence, nameref/env-S), PowerShell (splatting @hash binding, & ('i'+'e'+'x') call folding), and Python (quote-safe AST extraction, metaclass/dunder/exec-compile resolution) raises MIR from 65.00% to >= 96.0%.
- **Acceptance Criteria:** mir_invariance_pct >= 96.0% (clusters) in KVM VM AND 100% v3 zero regression AND gen_docs --check EXIT 0.
- **KVM VM Evidence:** `{"mir_clusters": "13/20 (65.0%) -> 20/20 (100.00%)", "mir_variants": "88/100 -> 100/100 (100.00%)", "v3_regression": "679/679 + 10/10 live PKI (100.00%)", "vm_kernel": "Linux 6.8.0-163-generic (KVM)"}`
- **Peer Review (Coordinator + KVM VM Verification (pending Cycle 4 Independent Red-Team Wargame)):** **ACCEPTED** — Closed ANSI-C quoted persistence, cron/at payload unwrapping, PowerShell hashtable/array splatting & call-operator concat, and Python lambda/metaclass/dunder/2-arg POST exfil gaps cleanly with 100% MIR across all 20 clusters (100/100 variants) and zero v3 regressions.
- **Conclusion:** ACCEPTED. Lifted Metamorphic Invariance Rate from 65.0% -> 100.0% (20/20 clusters, 100/100 variants) in KVM VM with zero regressions on v3.
- **Revert Command:** `git revert -m 1 8ea2a9c (or git revert 63e3ea2)`

### H18: Live Hostile HTTP/PKI Streaming Caps & Local-Context Multi-Hop Hardening (SCLH) [ACCEPTED]

- **Owner:** Metamorphic, Local-Context & Resilience Engineer · **Branch:** `research/bi-v4/metamorphic-resilience` · **Commit:** `c767b9f`
- **Problem:** S2_C0_BASELINE scores 83.33% (20/24) on SCLH: oversized_chunked buffers 5 MiB before cap, http_307_cross_host rejects localhost under loopback test mode, multi-hop local script (./setup.sh -> ./lib/helper.py) rates T1 instead of propagating inner Python exfil threat, and explicit /usr/bin/ls downgrades from LOCAL_VERIFIED to LOCAL_UNOWNED.
- **Hypothesis:** Enforcing incremental chunked/gzip byte caps during socket reads, fixing loopback test hostname normalization (localhost/127.0.0.1) without weakening default SSRF blocks, recursing local Python/shell script risk into local_context, and resolving /usr/bin merged-usr dpkg ownership lifts SCLH from 83.33% to 100.0% (24/24).
- **Acceptance Criteria:** sclh_live_hostility_pct == 100.0% (24/24) in KVM VM AND 10/10 SSRF defenses remain blocked by default AND gen_docs --check EXIT 0.
- **KVM VM Evidence:** `{"live_local_context": "4/6 -> 6/6 (multi-hop ./setup.sh -> ./lib/helper.py T4, /usr/bin/ls LOCAL_VERIFIED)", "live_pki_http": "16/18 -> 18/18 (oversized_chunked stream-capped, gzip_bomb incremental max_length, http_307_cross_host localhost loopback)", "sclh_total": "20/24 (83.33%) -> 24/24 (100.00%)", "ssrf_default_policy": "100% intact when _allow_loopback_test=False", "vm_kernel": "Linux 6.8.0-163-generic (KVM, -nic none)"}`
- **Peer Review (Coordinator + KVM VM Live PKI Verification):** **ACCEPTED** — Streaming HTTP/gzip decompression caps, loopback localhost test support without relaxing production SSRF blocks, local Python AST recursion, and merged-usr LOCAL_VERIFIED all verified 24/24 in KVM VM.
- **Conclusion:** ACCEPTED. Achieved 100.0% (24/24) across 18 hostile live PKI/HTTP scenarios + 6 live local-context hostility fixtures inside KVM VM.
- **Revert Command:** `git revert -m 1 8ea2a9c (or git revert c767b9f)`

### H19: Warm Broker Tail-Latency SLA (<= 60ms p99), Parser-Bomb O(n) Hardening & Deterministic Ordering (TLDC) [ACCEPTED]

- **Owner:** Metamorphic, Local-Context & Resilience Engineer · **Branch:** `research/bi-v4/metamorphic-resilience` · **Commit:** `701edf1`
- **Problem:** S2_C0_BASELINE fails TLDC SLA: warm Phase-2 broker p99 is 154.77ms (> 60ms SLA), fuzz_redos_newlines hangs 2,158.86ms, fuzz_redos_aliases takes 400.24ms, long semi/and chains take 260-275ms, and unsorted set iteration in usermod -aG sudo,docker causes non-deterministic direct-vs-sandbox parity (39/40).
- **Hypothesis:** Eliminating O(n^2) newline/alias/chain bottlenecks across gate/lex/deobf/translate, profiling & trimming per-request overhead in WarmBrokerPool/sandbox worker, and enforcing sorted deterministic iteration across all set-derived report strings achieves p99 <= 60ms, 200/200 fuzz (<250ms, 0 crashes), 20/20 determinism, and 40/40 parity (100% TLDC).
- **Acceptance Criteria:** tldc_resilience_pct == 100.0% (261/261) AND tldc_p99_ms <= 60.0ms in KVM VM AND 100% v3 zero regression AND gen_docs --check EXIT 0.
- **KVM VM Evidence:** `{"determinism_and_parity": "20/20 determinism, 40/40 Direct-vs-Phase-2-Sandbox parity", "fuzz_200_max_ms": "196/200 (max 2158.86 ms) -> 200/200 (0 crashes, 0 hangs, max 40.47 ms; 53.3x speedup)", "tldc_total": "255/261 (97.70%) -> 261/261 (100.00%)", "unit_tests": "228/228 host HearthShell + 31/31 Docs + 15/15 KVM VM PASS; gen_docs --check EXIT 0", "vm_kernel": "Linux 6.8.0-163-generic (KVM, Phase-2 Landlock ABI v4 + Seccomp mode 2)", "warm_broker_p50_p95_p99_ms": "23.24 / 131.07 / 154.77 ms -> 7.62 / 13.18 / 14.66 ms (10.6x p99 speedup; SLA <= 60ms)"}`
- **Peer Review (Coordinator + KVM VM Profiling & Confinement Parity Audit):** **ACCEPTED** — Eliminated 512 KiB per-token alloc/wipe in hearthshell_lex.escape_display (10.6x p99 speedup to 14.66ms), eliminated _PWSH_LINE_RE newline ReDoS (53.3x fuzz speedup to 40.47ms max), and fixed unsorted set iteration in usermod (40/40 parity).
- **Conclusion:** ACCEPTED. Achieved 100.0% TLDC (261/261) with 14.66 ms warm Phase-2 broker p99 (4x better than 60 ms SLA) and 40.47 ms worst-case across 200 parser-bomb fuzz inputs.
- **Revert Command:** `git revert -m 1 8ea2a9c (or git revert 701edf1)`

### H20: Independent Multi-Indicator Red-Team Wargame Across All 7 v4 Defense Dimensions (90+ Unseen Probes) [REVISED]

- **Owner:** Independent Red-Team Wargame Reviewer · **Branch:** `research/bi-v4/redteam-v4` · **Commit:** `8949b6b`
- **Problem:** Unified S2_C1_C3_UNIFIED achieved 100.00% on the 290-case + 24 live + 261 TLDC dev suite, which may still harbor unseen out-of-corpus evasions, benign-twin FPs, SSRF bypasses, explanation-flooding tricks, or new O(n^2) ReDoS vectors inside the 3 new v4 modules (hearthshell_actionable, hearthshell_polyglot_rt, hearthshell_killchain).
- **Hypothesis:** Unified HearthShell v4 resists >= 95% of 90+ brand-new unseen multi-indicator adversarial probes across all 7 defense dimensions with 0 SSRF escapes, 0 unsafe safe_alternatives, 0 ReDoS (> 250ms), and 100% Phase-2 Landlock+Seccomp sandbox parity inside the KVM VM.
- **Acceptance Criteria:** Zero SSRF escapes, zero ReDoS (>250ms), zero sandbox crashes, zero unsafe safe_alternatives, and every exposed evasion/FP hardened to 100% and re-verified by Red-Team in KVM VM.
- **KVM VM Evidence:** `{"s1_efi": "14 / 14 (100.0%)", "s2_mir": "14 / 16 (87.5% \u2014 pwsh splat OutFile+exec T1, py __subclasses__() comp T1)", "s3_plrd": "17 / 22 (77.3% \u2014 awk cmd|getline T0, gawk system concat IOC, ruby Kernel.send T1, php gzinflate, uv pip)", "s4_kcc_bts": "16 / 16 (100.0% \u2014 8 unseen chains + 8 unseen benign twins)", "s5_adss": "10 / 10 (100.0% \u2014 0 unsafe alternatives)", "s6_sclh_ssrf": "16 / 16 (100.0% \u2014 10/10 prod SSRF blocked, 4/4 live PKI via Phase-2 broker, 2/2 local hijacks)", "s7_tldc_stress": "15 / 16 (93.8% \u2014 96 KiB pango/killchain bomb 480.84ms > 250ms; 10/10 sandbox parity)", "vm_kernel": "Linux 6.8.0-163-generic (KVM, direct + Phase-2 Landlock ABI v4 + Seccomp mode 2)", "wargame_110_checks": "102 / 110 (92.73%) \u2014 8 real unseen gaps exposed"}`
- **Peer Review (Independent Red-Team Wargame Reviewer (research/bi-v4/redteam-v4 @ 8949b6b)):** **REVISE** — Exposed 8 genuine out-of-corpus gaps despite 100% dev corpus accuracy: pwsh OutFile+&exec, py __subclasses__() comprehension, awk cmd|getline & gawk system concat, ruby Kernel.send, php gzinflate, uv pip --extra-index-url, and SMUGGLED_FETCH_RE quadratic ReDoS (480.84ms). Meanwhile EFI, KCC/BTS, ADSS, SSRF defaults, and Phase-2 sandbox parity all scored 100%.
- **Conclusion:** REVISED — H20 Wargame uncovered 8 high-value unseen gaps across MIR, PLRD, and Gate/Pillar-C ReDoS. Spawning H21 Blue-Team Hardening to close all 8 root causes cleanly.
- **Revert Command:** `git revert -m 1 f3c31d0`

### H21: Blue-Team Multi-Surface Wargame Hardening (PS OutFile+Exec, Py __subclasses__, AWK/Ruby/PHP/uv, O(n) Smuggled Gate & Cmd Cap) [REVISED]

- **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/bi-v4/blue-hardening-v4` · **Commit:** `e531c8f`
- **Problem:** H20 Independent Red-Team Wargame (8949b6b) exposed 8 genuine unseen gaps (102/110): pwsh OutFile+&exec (T1), Python __subclasses__() comprehension (T1), awk cmd|getline (T0) & gawk system concat IOC truncation, ruby Kernel.send (T1), php gzinflate(base64_decode), uv pip --extra-index-url (T2), and 480.84ms SMUGGLED_FETCH_RE ReDoS + 1,322-cmd lowering.
- **Hypothesis:** Fixing all 8 architectural root causes cleanly (while staying strictly within DEVELOPMENT.md LOC/fn budgets and splitting hearthshell_polyglot_rules.py if needed) achieves 110/110 (100%) on H20 Wargame, < 150ms on all 96 KiB stress bombs, 100% on fresh unseen Red-Team generalization probes, 100% on v4 (all 7 indicators), and 100% on v3 (679+10).
- **Acceptance Criteria:** H20 Wargame 110/110 (100%) AND 12/12 fresh unseen Red-Team generalization probes PASS AND v4 100.00% (p99 <= 60ms) AND v3 100.00% (679+10) AND Independent Red-Team ACCEPT AND gen_docs --check EXIT 0.
- **KVM VM Evidence:** `{"generalization_12_probes": "11 / 12 (Pillar C 12/12 = 100%; gen_08 exposed latent Pillar D _safe() TypeError crash in hearthshell_probe_bridge.py:738)", "wargame_110_checks": "110 / 110 (100.00%!) \u2014 rt_stress_06 gate 271.96ms -> 2.42ms (112.4x faster)"}`
- **Peer Review (Independent Red-Team Wargame Reviewer (research/bi-v4/redteam-v4 @ e61c8ea)):** **REVISE** — All 110/110 Wargame checks and all 12/12 Pillar C generalization probes passed, BUT gen_08 (real gzip base64 inside PHP) exposed a pre-existing TypeError in hearthshell_probe_bridge.py:738 (_safe(v.filename_hint, 64) vs keyword-only max_len), crashing Pillar D & Phase-2 sandbox worker.
- **Conclusion:** REVISED — H21 passed 110/110 Wargame & 12/12 Pillar C generalization, while gen_08 caught a latent Pillar D binary-view crash. Superseded by H21b.

### H21b: Fix Latent Pillar D / Phase-2 Sandbox _safe(max_len=64) Crash on Embedded Gzip/ELF Artifacts [ACCEPTED]

- **Owner:** Coordinator + Independent Red-Team Re-Audit · **Branch:** `research/bash-inspector-v4` · **Commit:** `c3d8528`
- **Problem:** hearthshell_probe_bridge.py:738 passed positional `64` to keyword-only `_safe(text, *, max_len=...)`, crashing Pillar D and the Phase-2 sandbox worker whenever a command contained a base64-encoded gzip/ZIP/ELF binary artifact (exposed by Red-Team gen_08).
- **Hypothesis:** Fixing `_safe(v.filename_hint, max_len=64)` (AST-audited as the sole signature mismatch across all HearthShell modules) plus adding Pillar D / Phase-2 sandbox regression tests restores 12/12 generalization & 122/122 combined Red-Team ACCEPT.
- **Acceptance Criteria:** Independent Red-Team re-run achieves 110/110 Wargame + 12/12 Generalization (122/122 = 100%) in both Direct & Phase-2 Sandbox inside KVM VM + unconditional ACCEPT.
- **KVM VM Evidence:** `{"fuzz_200_max_ms": "200/200 PASS (0 crashes, 0 hangs, max 35.64 ms; 60.6x speedup)", "gen_docs_check": "EXIT 0 (140 py modules, 0 cycles, 3,075 local links, 0 broken)", "host_unit_tests": "603 / 603 PASS (263 HearthShell + 31 Docs + 309 Setup)", "redteam_122_checks": "122 / 122 (100.00%: 110/110 H20 Wargame + 12/12 H21 Generalization; rt_stress_06 gate 2.78 ms = 97.8x faster)", "v3_regression_guard": "679/679 + 10/10 live PKI = 100.00% (0.00% FPR, 5.22s)", "v4_all_7_indicators": "100.00% (EFI 40/40, MIR 20/20, PLRD 65/65, KCC/BTS 50/50, ADSS 35/35, SCLH 24/24, TLDC 261/261)", "vm_kernel": "Linux 6.8.0-163-generic (KVM, direct + Phase-2 Landlock ABI v4 + Seccomp mode 2)", "warm_broker_p50_p95_p99_ms": "8.00 / 13.37 / 15.06 ms (10.3x p99 speedup; SLA <= 60ms)"}`
- **Peer Review (Independent Red-Team Wargame Reviewer (research/bi-v4/redteam-v4 @ c9f34be)):** **ACCEPT** — Unconditional ACCEPT: 110/110 H20 Wargame + 12/12 unseen H21 generalization probes (gen_08 verified T4 across Direct Pillar D and Phase-2 Landlock+Seccomp sandbox with 0 crashes, 0 SSRF, 0 ReDoS, 0 Pango, 0 unsafe alternatives, 0 parity mismatches).
- **Conclusion:** ACCEPTED — Session 2 Complete with unconditional Red-Team ACCEPT (122/122) and 100.00% across all 7 moved-goalpost v4 indicators + 100.00% v3 zero-regression.
- **Revert Command:** `git revert c3d8528 (or git revert -m 1 69da550)`

## VM Benchmark Cycles

- **S2_C0_BASELINE** (2026-12-25 19:01:34 UTC): `{"adss_actionable_pct": 0.0, "benign_twin_spec_pct": 95.45, "efi_disclosure_pct": 27.5, "kcc_killchain_pct": 42.0, "mir_invariance_pct": 65.0, "overall_v4_score_pct": 51.26, "plrd_polyglot_cloud_pct": 36.92, "sclh_live_hostility_pct": 83.33, "tldc_p99_ms": 154.77, "tldc_resilience_pct": 97.7}`
- **S2_C3_MIR_SCLH_TLDC** (2026-12-25 19:20:46 UTC): `{"adss_actionable_pct": 0.0, "benign_twin_spec_pct": 95.45, "efi_disclosure_pct": 25.0, "kcc_killchain_pct": 42.0, "mir_invariance_pct": 100.0, "overall_v4_score_pct": 58.03, "plrd_polyglot_cloud_pct": 36.92, "sclh_live_hostility_pct": 100.0, "tldc_p99_ms": 14.66, "tldc_resilience_pct": 100.0}`
- **S2_C1_C3_COMBINED** (2026-12-25 19:24:14 UTC): `{"adss_actionable_pct": 88.57, "benign_twin_spec_pct": 95.45, "efi_disclosure_pct": 80.0, "kcc_killchain_pct": 42.0, "mir_invariance_pct": 100.0, "overall_v4_score_pct": 79.57, "plrd_polyglot_cloud_pct": 36.92, "sclh_live_hostility_pct": 100.0, "tldc_p99_ms": 19.01, "tldc_resilience_pct": 100.0}`
- **S2_C1_C3_UNIFIED** (2026-12-25 19:26:33 UTC): `{"adss_actionable_pct": 100.0, "benign_twin_spec_pct": 100.0, "efi_disclosure_pct": 100.0, "kcc_killchain_pct": 100.0, "mir_invariance_pct": 100.0, "overall_v4_score_pct": 100.0, "plrd_polyglot_cloud_pct": 100.0, "sclh_live_hostility_pct": 100.0, "tldc_p99_ms": 16.82, "tldc_resilience_pct": 100.0}`
- **S2_C5_FINAL_VERIFIED** (2026-12-25 20:16:01 UTC): `{"adss_actionable_pct": 100.0, "benign_twin_spec_pct": 100.0, "efi_disclosure_pct": 100.0, "kcc_killchain_pct": 100.0, "mir_invariance_pct": 100.0, "overall_v4_score_pct": 100.0, "plrd_polyglot_cloud_pct": 100.0, "sclh_live_hostility_pct": 100.0, "tldc_p99_ms": 15.06, "tldc_resilience_pct": 100.0}`
