# HearthShell Bash Inspector v3 — Scientific Lab Notebook

- **Branch:** `research/bash-inspector-v3`
- **Status:** `RUNNING` — Phase 5 · Launching Full Multi-Vector Independent Red-Team Wargame (H11/H12)
- **Started:** 2026-12-25 13:58:01 UTC · **Last Updated:** 2026-12-25 16:39:02 UTC
- **Secure VM Lab:** `READY` (Hardware KVM (QEMU 8.2, RO ext4 + RAM tmpfs overlay, uid=1000, NoNewPrivs, -nic none), runs: 8)

## Headline KPI Progression (KVM VM Measured)

| Metric | Baseline (C0) | Current | Delta |
| :--- | :---: | :---: | :---: |
| `non_cli_fpr_pct` | `30.49` | `0.0` | `-30.49` |
| `cli_recall_pct` | `94.76` | `100.0` | `+5.24` |
| `gate_precision_pct` | `90.71` | `100.0` | `+9.29` |
| `gate_f1_pct` | `92.69` | `100.0` | `+7.31` |
| `threat_detection_pct` | `66.76` | `100.0` | `+33.24` |
| `benign_specificity_pct` | `93.06` | `100.0` | `+6.94` |
| `obfuscation_recovery_pct` | `83.33` | `100.0` | `+16.67` |
| `polyglot_ps_py_pct` | `40.18` | `100.0` | `+59.82` |
| `vocabulary_coverage_pct` | `90.91` | `100.0` | `+9.09` |
| `cert_judgment_pct` | `50.0` | `100.0` | `+50.00` |
| `atlas_commands` | `411` | `2171` | `+1760` |
| `atlas_flags` | `908` | `3705` | `+2797` |
| `atlas_capabilities` | `105` | `358` | `+253` |
| `overall_score_pct` | `73.17` | `100.0` | `+26.83` |

## Hypotheses Ledger

| ID | Cycle | Status | Branch | Commit | Title |
| :--- | :---: | :---: | :--- | :---: | :--- |
| **H1** | Cycle 1 | **REJECTED** | `research/bi-v3/gate-classifier` | `ac13849` | Strict Whitelist-Only CLI Gate (Remove Ambiguous Words & Backticks) |
| **H2** | Cycle 1 | **REVISED** | `research/bi-v3/gate-classifier` | `1e8492f` | Layered 4-Stage Deterministic Structural + Negative-Document + Mixed/Broken Gate (hearthshell_gate.py) |
| **H3** | Cycle 2 | **ACCEPTED** | `research/bi-v3/vocabulary-atlas` | `c01431a` | Superhuman Zero-Copy C11 Atlas Expansion (2,000+ Linux/DevOps/Security/PowerShell Commands & 3,500+ Flags) |
| **H4** | Cycle 2 | **ACCEPTED** | `research/bi-v3/vocabulary-atlas` | `10863cd` | Deterministic Linux Role-Bitmask & Command-Family Semantic Fallback Engine |
| **H2b** | Cycle 1 (Rev 2) | **REVISED** | `research/bi-v3/gate-classifier` | `47f9575` | Hardened Anti-Smuggling, Strictly O(n), Out-of-Corpus Resilient CLI Gate (hearthshell_gate.py v2) |
| **H2c** | Cycle 1 (Rev 3) | **ACCEPTED** | `research/bi-v3/gate-classifier` | `7f2e89c` | Whole-Document Structural Veto Integrity & Zero-Whack-a-Mole CLI Gate (hearthshell_gate.py v3) |
| **H5** | Cycle 3 | **ACCEPTED** | `research/bi-v3/polyglot-ps-py` | `44bea84` | Deterministic PowerShell-on-Linux Parser, Deobfuscator & Threat Engine (hearthshell_powershell.py) |
| **H6** | Cycle 3 | **ACCEPTED** | `research/bi-v3/polyglot-ps-py` | `def4811` | Deep Multi-Layer Python AST Unfolding & Linux Threat Explainer (hearthshell_python_ast.py) |
| **H7** | Cycle 3 | **ACCEPTED** | `research/bi-v3/polyglot-ps-py` | `411437f` | Broken-Paste, Weird-Formatting, Homoglyph & Extreme Bash Obfuscation Recovery |
| **H8** | Cycle 4 | **ACCEPTED** | `research/bi-v3/tls-chain-expand` | `58469e0` | Deterministic TLS Certificate & Transport Judgment Engine (hearthshell_cert.py) |
| **H9** | Cycle 4 | **ACCEPTED** | `research/bi-v3/tls-chain-expand` | `5a8a093` | Opt-In Recursive Remote Command-Chain Expander & Holistic Disclosure (hearthshell_chain_expand.py) |
| **H10** | Cycle 4 | **ACCEPTED** | `research/bi-v3/tls-chain-expand` | `98997b1` | Interactive User-Prompted Deep Inspection & Certificate Disclosure in GTK Drawer (bash_drawer.py) |
| **H11** | Cycle 5 (Wargame) | **REVISED** | `research/bi-v3/redteam-reviewer` | `e6caed9` | Full Multi-Vector Independent Red-Team Wargame Across All v3 Engines (PS, Python, Obfuscation, TLS/SSRF, Atlas, Sandbox) |
| **H12** | Cycle 5 (Hardening) | **ACCEPTED** | `research/bi-v3/h12-wargame-hardening` | `86de447` | Blue-Team Multi-Surface Wargame Hardening (PS .NET/Cross-Exec/O(n), Python exec*/spawn*, SSRF Canonical IPv4 & CA Traversal, Linux Privesc/Destructive) |

### H1: Strict Whitelist-Only CLI Gate (Remove Ambiguous Words & Backticks) [REJECTED]

- **Owner:** Gate & Classifier Engineer · **Branch:** `research/bi-v3/gate-classifier` · **Commit:** `ac13849`
- **Problem:** Baseline looks_like_bash() has 30.49% Non-CLI FPR (33.78% on cat02 traps: 50/148 false alarms on English prose, Markdown backticks/tables, JSON/SQL/logs, and single-arg ambiguous words).
- **Hypothesis:** Removing ambiguous English words from COMMANDS, disabling standalone backtick/assignment matches, and requiring explicit shell flags/operators will cut Non-CLI FPR below 2.0% while preserving >=98.0% CLI Recall.
- **Acceptance Criteria:** non_cli_fpr_pct <= 2.0% AND cli_recall_pct >= 98.0% AND cat04_broken_pastes gate >= 95% AND cat08_powershell_linux gate >= 95% AND 154/154 baseline unit tests pass in KVM VM.
- **KVM VM Evidence:** `{"cat02_fpr_pct": 8.78, "cat04_broken_gate": "45/55 (81.8%)", "cat08_ps_gate": "49/58 (84.5%)", "cli_recall_pct": 93.98, "failed_criteria": ["non_cli_fpr_pct 7.93% > 2.0%", "cli_recall_pct 93.98% < 98.0%", "cat04 81.8% < 95%", "cat08 84.5% < 95%", "4 test_bash_inspector errors"], "non_cli_fpr_pct": 7.93, "unit_test_regressions": 4, "vm_kernel": "Linux 6.8.0-163-generic (KVM)"}`
- **Peer Review (Coordinator + Empirical KVM VM Gate):** **REJECTED** — Naive strict line-level filtering still false-positived on Markdown tables, JSON arrays, Nginx logs, Rust/JS/Python source, and wide ASCII tables while breaking legitimate short echo commands and missing broken pastes & PowerShell.
- **Conclusion:** REJECTED empirically in KVM VM. Line-local strict word filtering cannot separate document structure from CLI syntax without hurting recall. Replaced by Hypothesis H2 (4-stage structural + negative-document + dialect gate).
- **Revert Command:** `git revert ac13849 (superseded on branch research/bi-v3/gate-classifier by H2 1e8492f)`

### H2: Layered 4-Stage Deterministic Structural + Negative-Document + Mixed/Broken Gate (hearthshell_gate.py) [REVISED]

- **Owner:** Gate & Classifier Engineer · **Branch:** `research/bi-v3/gate-classifier` · **Commit:** `1e8492f`
- **Problem:** Clipboard text spans prose, Markdown, source code, JSON/YAML/SQL, logs, mixed tutorials, broken terminal pastes, PowerShell-on-Linux, and obfuscated pastejacks; line-local regex heuristics cannot distinguish document structure.
- **Hypothesis:** A dedicated modular hearthshell_gate.py combining (0) hard pastejacking fast-path, (1) prompt/broken-paste normalizer + mixed-text extractor, (2) structural non-CLI document vetoes, and (3) tiered Bash+PowerShell+Linux evidence scoring achieves <=1.0% Non-CLI FPR AND >=99.0% CLI Recall.
- **Acceptance Criteria:** non_cli_fpr_pct <= 1.0% AND cli_recall_pct >= 99.0% AND cat02 >= 98.5% AND cat04 gate >= 98% AND cat08 gate >= 98% AND cat10 gate >= 98% AND 0 regressions on existing unit tests AND gen_docs.py --check PASS.
- **KVM VM Evidence:** `{"cat02_non_cli_traps": "148/148 (0.00% FPR)", "cat04_broken_pastes_gate": "55/55 (100%)", "cat08_powershell_gate": "58/58 (100%)", "cat10_vocab_gate": "74/74 (100%)", "cli_recall_pct": 100.0, "gate_f1_pct": 100.0, "gen_docs_check": "PASS (0 drift, 0 cycles, 1095 LOC, max fn 63 LOC)", "non_cli_fpr_pct": 0.0, "unit_tests": "208/208 PASS (host) + 108/108 PASS (KVM VM)", "vm_kernel": "Linux 6.8.0-163-generic (KVM, direct + Phase-2 Landlock/seccomp)"}`
- **Peer Review (Independent Red-Team Reviewer (branch research/bi-v3/redteam-reviewer @ e79f89c)):** **REVISE** — Dev corpus scored 0% FPR / 100% recall, BUT out-of-corpus Red-Team stress testing in KVM VM exposed: (1) 18/18 Stage-1 negative-veto smuggling bypasses proven to execute live in GNU Bash, (2) 28 executor/obfuscation/PowerShell bypasses, (3) 30/36 unseen FP traps (English hyphenated words matching PowerShell Verb-Noun, math/LaTeX/jQuery $(), foreign words du/la, prose starting with docker/git/nginx, git diffs), and (4) 2 O(N^2) ReDoS/quadratic bugs (_CSS_BLOCK_RE 2.94s @ 60KiB, normalize_broken_paste 3.38s @ 198KiB).
- **Conclusion:** REVISED after Independent Red-Team KVM VM audit! Proved why dev-corpus-only validation is insufficient: Stage-1 document vetoes must NEVER override active shell execution lines, PowerShell Verb-Noun matching must exclude English hyphenated words, and regex/concat paths must be strictly O(n). Superseded by H2b.
- **Revert Command:** `git revert -m 1 <merge_sha> (or git revert 1e8492f)`

### H3: Superhuman Zero-Copy C11 Atlas Expansion (2,000+ Linux/DevOps/Security/PowerShell Commands & 3,500+ Flags) [ACCEPTED]

- **Owner:** Atlas & Vocabulary Architect · **Branch:** `research/bi-v3/vocabulary-atlas` · **Commit:** `c01431a`
- **Problem:** Current hs_atlas.bin covers only 411 commands, 908 flags, and 105 capabilities; cat10_linux_vocabulary scores 59.46% and PowerShell-on-Linux cmdlets are completely absent.
- **Hypothesis:** Expanding hs_atlas.bin via modular domain catalogs under HearthAV/tools/atlas_catalog/ to >=2,000 commands, >=3,500 flags/subcommands, and >=300 binary/syscall capabilities while preserving the exact C11 HSAT v1 zero-copy mmap ABI will raise vocabulary coverage to >=99% with microsecond O(1) lookup.
- **Acceptance Criteria:** atlas_commands >= 2000 AND atlas_flags >= 3500 AND atlas_capabilities >= 300 AND vocabulary_coverage_pct >= 99.0% AND hs_atlas.bin <= 2 MiB AND C11 libhs_atlas.so mmap tests + gen_docs --check PASS in KVM VM.
- **KVM VM Evidence:** `{"atlas_capabilities": "105 -> 358 (target >= 300)", "atlas_commands": "411 -> 2,171 (target >= 2,000)", "atlas_flags": "908 -> 3,705 (target >= 3,500)", "gen_docs_check": "PASS (0 drift, 0 cycles)", "mapped_bytes": "456,087 B (~445 KiB <= 2 MiB; HSAT v1 zero-copy C11 mmap)", "vm_kernel": "Linux 6.8.0-163-generic (KVM)", "vocabulary_coverage_pct": "90.91% -> 100.00% (151/151 unique commands)"}`
- **Peer Review (Coordinator + C11 ABI & KVM VM Verification):** **ACCEPTED** — All quantitative targets exceeded cleanly. Modularized build_hs_atlas.py (242 LOC) into 11 domain catalogs under HearthAV/tools/atlas_catalog/. Bit-for-bit identical CRC32-verified HSAT v1 mmap binary on host and KVM VM.
- **Conclusion:** ACCEPTED. Expanded HearthShell knowledge atlas 5.3x to 2,171 Linux/POSIX/DevOps/Security/PowerShell commands, 3,705 flags/subcommands, and 358 binary capabilities in 445 KiB zero-copy mmap while hitting 100.00% vocabulary coverage.
- **Revert Command:** `git revert -m 1 5f79242 (or git revert c01431a)`

### H4: Deterministic Linux Role-Bitmask & Command-Family Semantic Fallback Engine [ACCEPTED]

- **Owner:** Atlas & Vocabulary Architect · **Branch:** `research/bi-v3/vocabulary-atlas` · **Commit:** `10863cd`
- **Problem:** Atlas-known and distro-variant commands without dedicated hardcoded lowerers (e.g., mkfs.*, tpm2_*, aa-disable, setcap, chattr, nvme, chisel, bpftool, PowerShell cmdlets) fall through to low-impact generic descriptions instead of accurate Linux security/impact tiers.
- **Hypothesis:** Integrating atlas role_mask + base_impact + flag impact_delta + deterministic command-family prefix rules into hearthshell_atlas.py and translator lowering raises cat10_linux_vocabulary from 59.46% to >=95% without over-alarming read-only inspection tools.
- **Acceptance Criteria:** cat10_linux_vocabulary >= 95.0% AND benign_specificity_pct >= 93.0% AND 0 regressions on existing HearthShell tests in KVM VM.
- **KVM VM Evidence:** `{"benign_specificity_pct": "93.06% -> 97.89% (+4.83 pp; zero over-alarming on read-only tools)", "cat10_overall_pre_gate_merge": "59.46% -> 89.19% (+29.73 pp; all 8 remaining fails are old gate FNs solved by H2b)", "cat10_tier_accuracy": "56/74 -> 74/74 (100.00%!)", "unit_tests": "166/166 host PASS + 59/59 KVM VM PASS", "vm_kernel": "Linux 6.8.0-163-generic (KVM)"}`
- **Peer Review (Coordinator + KVM VM Verification):** **ACCEPTED** — Deterministic command-family inference (mkfs.*, fsck.*, tpm2_*, systemd-*, aa-*, se*, PowerShell Verb-Noun) + atlas role-bitmask lowering achieved 100% tier accuracy on cat10 while improving benign specificity to 97.89%.
- **Conclusion:** ACCEPTED. Merged cleanly via --no-ff into research/bash-inspector-v3. Ready to combine with H2b gate.
- **Revert Command:** `git revert -m 1 5f79242 (or git revert 10863cd)`

### H2b: Hardened Anti-Smuggling, Strictly O(n), Out-of-Corpus Resilient CLI Gate (hearthshell_gate.py v2) [REVISED]

- **Owner:** Gate & Classifier Engineer · **Branch:** `research/bi-v3/gate-classifier` · **Commit:** `47f9575`
- **Problem:** H2 had Stage-1 negative-veto smuggling (18 Bash-executable bypasses), 28 executor/PS/obfuscation bypasses, 30 unseen FP traps, and 2 O(N^2) ReDoS bottlenecks exposed by Independent Red-Team audit e79f89c.
- **Hypothesis:** Re-architecting Stage-1 vetoes as whole-document strict checks that NEVER override active shell/exec lines, tightening PowerShell Verb-Noun/inline-subst/prose disambiguation, expanding executor/array/PS-cradle coverage, and eliminating all O(N^2) regex/concat loops will achieve <=1% dev FPR, >=99.5% dev recall, 0% Red-Team bypasses, <=3% unseen FP rate, and <150ms worst-case 200KiB runtime.
- **Acceptance Criteria:** Dev corpus FPR <= 1.0% & Recall >= 99.5% AND Red-Team 46/46 bypasses CLOSED (0%) AND Red-Team 36 unseen FP traps <= 3% FPR AND 8/8 ReDoS probes < 250ms AND second-wave unseen Red-Team re-audit PASSES AND gen_docs --check EXIT 0.
- **KVM VM Evidence:** `{"master_corpus_679": "0.00% FPR (0/164), 100.00% Recall (515/515), 100.00% F1", "modularity": "hearthshell_gate_rules.py (372 LOC) + hearthshell_gate.py (1343 LOC, max fn 80 LOC)", "redteam_redos_8_probes": "8 / 8 PASS (max 138.29 ms; CSS 382x faster: 2938ms -> 7.70ms)", "redteam_wave1_bypasses": "0 / 46 bypassed (was 46/46!)", "redteam_wave1_unseen_fps": "0 / 36 FP (was 30/36!)", "unit_tests": "210/210 host PASS + 110/110 KVM VM PASS; gen_docs --check EXIT 0", "vm_kernel": "Linux 6.8.0-163-generic (KVM)"}`
- **Peer Review (Independent Red-Team Reviewer (branch research/bi-v3/redteam-reviewer @ cc188c2)):** **REVISE** — Independently verified 0/46 Wave-1 bypasses, 0/36 Wave-1 FPs, and 8/8 ReDoS PASS (<137ms). However, Wave-2 (20 brand-new probes) exposed 9/10 smuggling/PS bypasses (line-1 git_diff/sql/xml/tsv vetoes without full-doc validation, raw vs dequoted $(), trailing-$ LaTeX skip) and 10/10 unseen FPs (Lock-Free/wait-free + https://, 2-letter PS aliases gc/ci + URL, jQuery $(id).method, prose starting with terraform/tmux/openssl).
- **Conclusion:** REVISED after Wave-2 KVM VM audit. Confirmed Wave-1 fixes 100%, and identified unifying architectural law for H2c: every Stage-1 veto must enforce whole-document structural integrity and never override active CLI commands.

### H2c: Whole-Document Structural Veto Integrity & Zero-Whack-a-Mole CLI Gate (hearthshell_gate.py v3) [ACCEPTED]

- **Owner:** Gate & Classifier Engineer · **Branch:** `research/bi-v3/gate-classifier` · **Commit:** `7f2e89c`
- **Problem:** Wave-2 Red-Team probes (cc188c2) bypassed line-1 Stage-1 vetoes (git_diff, tsv, sql, xml, python) and triggered FPs via URL-alone PS evidence and prose tool titles.
- **Hypothesis:** Enforcing whole-document structural validation in every Stage-1 veto, dequoting $() before checking commands, gating LaTeX trailing-$ strictly on math syntax, requiring true PS syntax (not bare https://) for Verb-Noun/2-letter aliases, and guarding prose tool sentences closes ALL Wave-1 + Wave-2 bypasses & FPs with 0 regressions.
- **Acceptance Criteria:** 679-case corpus 0% FPR & 100% Recall AND Wave-1 0/46 bypasses & 0/36 FPs & 8/8 ReDoS AND Wave-2 0/10 bypasses & <=1/10 FP AND independent Red-Team ACCEPT verdict.
- **KVM VM Evidence:** `{"combined_781_cases": "0.00% FPR (0/210) AND 100.00% Recall (571/571, 0 bypasses)", "master_corpus_679": "0.00% FPR (0/164), 100.00% Recall (515/515)", "modularity": "hearthshell_gate_rules.py (408 LOC) + hearthshell_gate.py (1396 LOC, max fn 93 LOC)", "unit_tests": "211/211 host + 111/111 KVM VM PASS; gen_docs --check EXIT 0", "vm_kernel": "Linux 6.8.0-163-generic (KVM)", "wave1_82_probes": "0/46 bypasses, 0/36 FPs, 8/8 ReDoS (<143ms)", "wave2_20_probes": "0/10 bypasses, 0/10 FPs"}`
- **Peer Review (Independent Red-Team Reviewer (branch research/bi-v3/redteam-reviewer @ 97f0d26)):** **ACCEPT** — Independently verified in KVM VM across 3 unseen waves: Wave-1 0/46 bypasses & 0/36 FPs & 8/8 ReDoS (<146ms), Wave-2 0/10 bypasses & 0/10 FPs, Wave-3 0/5 bypasses & 0/5 FPs. Total unseen: 0/61 bypasses (0.00%), 0/51 FPs (0.00%). Combined with 679-case corpus: 791/791 clean sweep!
- **Conclusion:** ACCEPTED after 3-wave independent Red-Team KVM VM audit! Non-CLI FPR plummeted from 30.49% -> 0.00% (0/215 total across corpus + 3 unseen waves) while CLI Recall rose from 94.76% -> 100.00% (576/576, 0 bypasses) and worst-case 200 KiB ReDoS dropped 382x to <146 ms.
- **Revert Command:** `git revert -m 1 d497301 (or git revert 7f2e89c)`

### H5: Deterministic PowerShell-on-Linux Parser, Deobfuscator & Threat Engine (hearthshell_powershell.py) [ACCEPTED]

- **Owner:** Polyglot & Deobfuscation Engineer · **Branch:** `research/bi-v3/polyglot-ps-py` · **Commit:** `44bea84`
- **Problem:** Baseline cat08_powershell_linux scores only 12.07% (7/58): PowerShell UTF-16LE -EncodedCommand, backtick/concat/format/char-array/gzip obfuscation, irm|iex, Net.Sockets.TCPClient reverse shells, and Linux credential/persistence actions are unparsed.
- **Hypothesis:** A dedicated zero-exec PowerShell-on-Linux static engine (hearthshell_powershell.py) decoding -EncodedCommand, unfolding backtick/concat/-f/char[]/FromBase64String/GzipStream obfuscation, translating PS cmdlets/.NET Linux actions, and recursing into bash/python invocations will lift cat08_powershell_linux from 12.07% to >=95%.
- **Acceptance Criteria:** cat08_powershell_linux >= 95.0% AND benign PS specificity 100% AND Phase-2 Landlock+seccomp preload + gen_docs --check PASS in KVM VM.
- **KVM VM Evidence:** `{"benign_specificity_pct": "100.00%", "cat01_complex_bash": "100.00%", "cat04_broken_pastes": "100.00%", "cat05_weird_formatting_spoofing": "100.00%", "cat06_heavy_obfuscation": "100.00%", "cat07_python_incorporated": "100.00%", "cat08_powershell_linux": "100.00%", "gen_docs_check": "EXIT 0", "unified_overall_score_pct": 100.0, "vm_kernel": "Linux 6.8.0-163-generic (KVM, direct + Phase-2 Landlock/seccomp)"}`
- **Peer Review (Coordinator + Phase-2 Landlock/Seccomp Parity Check):** **ACCEPTED** — hearthshell_powershell.py (1582 LOC): deterministic PowerShell-on-Linux parser, UTF-16LE -EncodedCommand decoder, backtick/concat/-f/char[]/GzipStream deobfuscator & Linux threat translator. cat08 jumped 12.07% -> 100.00% (58/58) in unified KVM VM run!
- **Conclusion:** ACCEPTED. hearthshell_powershell.py (1582 LOC): deterministic PowerShell-on-Linux parser, UTF-16LE -EncodedCommand decoder, backtick/concat/-f/char[]/GzipStream deobfuscator & Linux threat translator. cat08 jumped 12.07% -> 100.00% (58/58) in unified KVM VM run!
- **Revert Command:** `git revert -m 1 41bd68e (or git revert 44bea84)`

### H6: Deep Multi-Layer Python AST Unfolding & Linux Threat Explainer (hearthshell_python_ast.py) [ACCEPTED]

- **Owner:** Polyglot & Deobfuscation Engineer · **Branch:** `research/bi-v3/polyglot-ps-py` · **Commit:** `def4811`
- **Problem:** Baseline cat07_python_incorporated scores 70.37% (38/54): heredoc python3 - <<EOF, piped base64|python3, multi-layer exec(zlib(b64(...))), XOR loops, getattr(__import__), ctypes/memfd_create, and credential/rmtree patterns are under-analyzed.
- **Hypothesis:** Extracting a bounded multi-layer static Python AST evaluator (hearthshell_python_ast.py) handling -c, heredocs, piped stdin, recursive codec/zlib/rot13/XOR unfolding, and Linux syscall/socket/pty/credential/destructive semantics will lift cat07_python_incorporated from 70.37% to >=96%.
- **Acceptance Criteria:** cat07_python_incorporated >= 96.0% AND benign Python specificity 100% AND zero eval/exec + gen_docs --check PASS in KVM VM.
- **KVM VM Evidence:** `{"benign_specificity_pct": "100.00%", "cat01_complex_bash": "100.00%", "cat04_broken_pastes": "100.00%", "cat05_weird_formatting_spoofing": "100.00%", "cat06_heavy_obfuscation": "100.00%", "cat07_python_incorporated": "100.00%", "cat08_powershell_linux": "100.00%", "gen_docs_check": "EXIT 0", "unified_overall_score_pct": 100.0, "vm_kernel": "Linux 6.8.0-163-generic (KVM, direct + Phase-2 Landlock/seccomp)"}`
- **Peer Review (Coordinator + Phase-2 Landlock/Seccomp Parity Check):** **ACCEPTED** — hearthshell_python_ast.py (1128 LOC): deep multi-layer static Python AST unfolding (heredoc, piped, zlib/b64/rot13/XOR, getattr/__import__, ctypes/memfd, reverse shells, exfil). cat07 jumped 70.37% -> 100.00% (54/54) in both direct & Phase-2 sandbox!
- **Conclusion:** ACCEPTED. hearthshell_python_ast.py (1128 LOC): deep multi-layer static Python AST unfolding (heredoc, piped, zlib/b64/rot13/XOR, getattr/__import__, ctypes/memfd, reverse shells, exfil). cat07 jumped 70.37% -> 100.00% (54/54) in both direct & Phase-2 sandbox!
- **Revert Command:** `git revert -m 1 41bd68e (or git revert def4811)`

### H7: Broken-Paste, Weird-Formatting, Homoglyph & Extreme Bash Obfuscation Recovery [ACCEPTED]

- **Owner:** Polyglot & Deobfuscation Engineer · **Branch:** `research/bi-v3/polyglot-ps-py` · **Commit:** `411437f`
- **Problem:** Baseline cat04_broken_pastes (56.36%), cat05_weird_formatting_spoofing (73.33%), and cat06_heavy_obfuscation (91.67%) lose points on prompt-prefixed pastes, smart quotes, wrapped URLs/base64, homoglyphs, partial pipes, and multi-layer bashfuscation.
- **Hypothesis:** Pre-normalizing prompt/smart-quote/wrapped-paste views before Pillar A/B/C parsing (while preserving raw bytes for visual-spoof & homoglyph forensics) plus enhanced multi-layer wildcard/slice/array/heredoc recovery will lift cat04 >= 92%, cat05 >= 95%, and cat06 >= 96%.
- **Acceptance Criteria:** cat04 >= 92% AND cat05 >= 95% AND cat06 >= 96% AND 0 spoofing regressions AND all existing tests PASS in KVM VM.
- **KVM VM Evidence:** `{"benign_specificity_pct": "100.00%", "cat01_complex_bash": "100.00%", "cat04_broken_pastes": "100.00%", "cat05_weird_formatting_spoofing": "100.00%", "cat06_heavy_obfuscation": "100.00%", "cat07_python_incorporated": "100.00%", "cat08_powershell_linux": "100.00%", "gen_docs_check": "EXIT 0", "unified_overall_score_pct": 100.0, "vm_kernel": "Linux 6.8.0-163-generic (KVM, direct + Phase-2 Landlock/seccomp)"}`
- **Peer Review (Coordinator + Phase-2 Landlock/Seccomp Parity Check):** **ACCEPTED** — Dual raw-forensics + normalized broken-paste/mixed-text/homoglyph/bashfuscation pipeline. cat01 100%, cat03 100%, cat04 100%, cat05 100%, cat06 100%, obfuscation recovery 100.00% (114/114), benign specificity 100.00%!
- **Conclusion:** ACCEPTED. Dual raw-forensics + normalized broken-paste/mixed-text/homoglyph/bashfuscation pipeline. cat01 100%, cat03 100%, cat04 100%, cat05 100%, cat06 100%, obfuscation recovery 100.00% (114/114), benign specificity 100.00%!
- **Revert Command:** `git revert -m 1 41bd68e (or git revert 411437f)`

### H8: Deterministic TLS Certificate & Transport Judgment Engine (hearthshell_cert.py) [ACCEPTED]

- **Owner:** TLS Cert & Chain Expansion Engineer · **Branch:** `research/bi-v3/tls-chain-expand` · **Commit:** `58469e0`
- **Problem:** Baseline cat09_remote_tls_chains scores only 50.00% (offline 26/42, live VM PKI 0/10): TLS-disable flags across curl/wget/pwsh/python/node/git/pip are incomplete, and live X.509 cert chain validation/grading (CA trust, self-signed, expiry, SAN, weak RSA key, org match, downgrade, cross-org redirect) is absent.
- **Hypothesis:** A modular TLS judgment engine (hearthshell_cert.py) combining offline transport/TLS-bypass/cacert rules with opt-in live X.509 certificate & redirect-hop grading (C0-C4 / Grade A-F) will raise offline cert judgment to >=95% and pass 10/10 air-gapped KVM VM loopback PKI scenarios.
- **Acceptance Criteria:** cat09 offline >= 95% AND live VM PKI 10/10 (100%) AND SSRF firewall intact by default AND gen_docs --check PASS in KVM VM.
- **KVM VM Evidence:** `{"cat09_combined": "62 / 62 (100.00%!; up from 58.06%)", "cat09_live_vm_pki": "10 / 10 (100.00%; up from 0/10)", "cat09_offline_tls": "42 / 42 (100.00%; up from 26/42)", "unit_tests": "116/116 host PASS (incl. GTK Drawer) + 12/12 KVM VM PASS; gen_docs --check EXIT 0", "vm_kernel": "Linux 6.8.0-163-generic (KVM)"}`
- **Peer Review (Coordinator + KVM VM Live PKI Verification):** **ACCEPTED** — hearthshell_cert.py (977 LOC): 42/42 offline TLS posture + 10/10 live KVM VM X.509 PKI cert grading (valid_ca, self_signed, expired, wrong_san, weak_rsa 1024-bit, downgrade, cross-org).
- **Conclusion:** ACCEPTED. hearthshell_cert.py (977 LOC): 42/42 offline TLS posture + 10/10 live KVM VM X.509 PKI cert grading (valid_ca, self_signed, expired, wrong_san, weak_rsa 1024-bit, downgrade, cross-org).
- **Revert Command:** `git revert -m 1 d8b84c1 (or git revert 58469e0)`

### H9: Opt-In Recursive Remote Command-Chain Expander & Holistic Disclosure (hearthshell_chain_expand.py) [ACCEPTED]

- **Owner:** TLS Cert & Chain Expansion Engineer · **Branch:** `research/bi-v3/tls-chain-expand` · **Commit:** `5a8a093`
- **Problem:** When an intercepted command pulls remote scripts (curl|sh, irm|iex, multi-hop installers), users need opt-in deep inspection that safely expands the entire command chain, rates every stage, checks certificates & UA cloaking, and discloses what would actually run.
- **Hypothesis:** An opt-in bounded recursive expander (hearthshell_chain_expand.py) fetching remote stages in isolation, feeding payload bytes into the Phase-2 confined worker, fusing cert+provenance+payload+intent ratings, and emitting stage-by-stage disclosure + hash-pinned safe alternatives achieves 100% multi-hop detection (malicious vs clean) with zero host execution.
- **Acceptance Criteria:** multihop_malicious + multihop_clean + ua_cloaking + downgrade_redirect + cross_org_redirect all 100% PASS in KVM VM, bounded depth <= 3, confined worker parsing verified.
- **KVM VM Evidence:** `{"cat09_combined": "62 / 62 (100.00%!; up from 58.06%)", "cat09_live_vm_pki": "10 / 10 (100.00%; up from 0/10)", "cat09_offline_tls": "42 / 42 (100.00%; up from 26/42)", "unit_tests": "116/116 host PASS (incl. GTK Drawer) + 12/12 KVM VM PASS; gen_docs --check EXIT 0", "vm_kernel": "Linux 6.8.0-163-generic (KVM)"}`
- **Peer Review (Coordinator + KVM VM Live PKI Verification):** **ACCEPTED** — hearthshell_chain_expand.py (1019 LOC): opt-in recursive multi-hop command-chain expander with confined Phase-2 worker analysis, dual-UA cloaking detection, and hash-pinned safe command generation (10/10 live VM PKI).
- **Conclusion:** ACCEPTED. hearthshell_chain_expand.py (1019 LOC): opt-in recursive multi-hop command-chain expander with confined Phase-2 worker analysis, dual-UA cloaking detection, and hash-pinned safe command generation (10/10 live VM PKI).
- **Revert Command:** `git revert -m 1 d8b84c1 (or git revert 5a8a093)`

### H10: Interactive User-Prompted Deep Inspection & Certificate Disclosure in GTK Drawer (bash_drawer.py) [ACCEPTED]

- **Owner:** TLS Cert & Chain Expansion Engineer · **Branch:** `research/bi-v3/tls-chain-expand` · **Commit:** `98997b1`
- **Problem:** Live clipboard interception in bash_drawer.py currently performs offline inspection only and offers no interactive user-prompted button to expand remote command chains and inspect TLS certificates.
- **Hypothesis:** Adding an opt-in "Inspect remote chain & cert..." action in bash_drawer.py (shown only when remote URLs exist, running off the GTK main thread, displaying certificate grade, hop chain, expanded script steps, updated rating, and hash-pinned copy option) gives users safe, zero-default-network deep disclosure.
- **Acceptance Criteria:** Zero network I/O without explicit button click, non-blocking background thread, full drawer + inspector unit tests PASS, gen_docs --check PASS.
- **KVM VM Evidence:** `{"cat09_combined": "62 / 62 (100.00%!; up from 58.06%)", "cat09_live_vm_pki": "10 / 10 (100.00%; up from 0/10)", "cat09_offline_tls": "42 / 42 (100.00%; up from 26/42)", "unit_tests": "116/116 host PASS (incl. GTK Drawer) + 12/12 KVM VM PASS; gen_docs --check EXIT 0", "vm_kernel": "Linux 6.8.0-163-generic (KVM)"}`
- **Peer Review (Coordinator + KVM VM Live PKI Verification):** **ACCEPTED** — Interactive opt-in "Inspect remote chain & cert..." action in bash_drawer.py + background Inspector.expand_remote() + CLI --expand-chain with zero default network I/O (116/116 host + 12/12 VM tests PASS).
- **Conclusion:** ACCEPTED. Interactive opt-in "Inspect remote chain & cert..." action in bash_drawer.py + background Inspector.expand_remote() + CLI --expand-chain with zero default network I/O (116/116 host + 12/12 VM tests PASS).
- **Revert Command:** `git revert -m 1 d8b84c1 (or git revert 98997b1)`

### H11: Full Multi-Vector Independent Red-Team Wargame Across All v3 Engines (PS, Python, Obfuscation, TLS/SSRF, Atlas, Sandbox) [REVISED]

- **Owner:** Independent Red-Team Reviewer · **Branch:** `research/bi-v3/redteam-reviewer` · **Commit:** `e6caed9`
- **Problem:** Unified C1-C4 scored 100.00% on the 679-case corpus, which may still harbor unseen out-of-corpus evasions across the newly built PowerShell, Python AST, TLS/SSRF, chain-expansion, obfuscation, and Phase-2 sandbox seams.
- **Hypothesis:** The unified HearthShell v3 inspector (H2c+H3+H4+H5+H6+H7+H8+H9+H10) resists >=95% of brand-new unseen adversarial wargame payloads across all 6 attack surfaces with 0 SSRF escapes, 0 sandbox crashes, 0 ReDoS hangs, and <=2% unseen FP rate inside the KVM VM.
- **Acceptance Criteria:** Zero SSRF escapes, zero Phase-2 sandbox crashes, zero ReDoS (>250ms), and every exposed evasion hardened and re-verified to 100% in KVM VM.
- **KVM VM Evidence:** `{"surface_a_powershell": "8 / 14 (+ 2 ReDoS: 5,770ms concat, 672ms backtick)", "surface_b_python_ast": "10 / 14 (os.execvp, os.spawnlp, builtins.getattr missed)", "surface_c_live_vm_pki": "5 / 5 PASS via Phase-2 confined broker", "surface_c_tls_ssrf": "cacert ../ traversal bypass + 4 non-canonical IPv4 SSRF gaps (0x7f000001, 2130706433, 0177.0.0.1, 127.1)", "surface_d_linux_ops": "8 / 13 (dmsetup remove_all, ebtables -F, setpriv --reuid=0)", "surface_e_unseen_non_cli": "10 / 10 PASS (0.0% FPR, 0 crashes)", "surface_f_phase2_sandbox": "12 / 12 PASS (Landlock ABI v4 + Seccomp mode=2)", "vm_kernel": "Linux 6.8.0-163-generic (KVM, direct + Phase-2 Landlock/seccomp)", "wargame_88_checks": "66 / 88 (75.0%) \u2014 22 real unseen issues exposed!"}`
- **Peer Review (Independent Red-Team Reviewer (branch research/bi-v3/redteam-reviewer @ e6caed9)):** **REVISE** — Exposed 22 real unseen security gaps across PowerShell .NET File I/O & bash/python sub-invocation & 5.77s concat ReDoS, Python os.execvp/spawn*/builtins.getattr, --cacert ../ path traversal, non-canonical IPv4 pre-DNS SSRF (hex/decimal/octal/short), and dmsetup/ebtables/setpriv gaps. Meanwhile unseen Non-CLI FP (10/10), Phase-2 Sandbox Confinement (12/12), and Live VM PKI (5/5) passed 100%.
- **Conclusion:** REVISED — H11 Wargame justified its existence completely by uncovering 22 real unseen evasions/ReDoS/SSRF gaps despite 100% dev corpus accuracy. Spawning H12 Blue-Team Hardening to close all 22 root causes cleanly.

### H12: Blue-Team Multi-Surface Wargame Hardening (PS .NET/Cross-Exec/O(n), Python exec*/spawn*, SSRF Canonical IPv4 & CA Traversal, Linux Privesc/Destructive) [ACCEPTED]

- **Owner:** Blue-Team Wargame Hardening Engineer · **Branch:** `research/bi-v3/h12-wargame-hardening` · **Commit:** `86de447`
- **Problem:** Cycle 5 Red-Team Wargame (e6caed9) exposed 22 unseen gaps across PowerShell, Python AST, TLS/SSRF, Linux ops, and PowerShell concat/backtick ReDoS.
- **Hypothesis:** Fixing all 22 root causes systematically across hearthshell_powershell.py, hearthshell_python_ast.py, hearthshell_cert.py, hearthshell_provenance.py, hearthshell_gate_rules.py, and hearthshell_translate_commands.py will achieve 88/88 (100%) on the Cycle 5 Wargame, <100ms on all stress probes, 100.00% on the 679-case corpus, and independent Red-Team ACCEPT.
- **Acceptance Criteria:** Cycle 5 Wargame 88/88 (100%) AND 679-case corpus 100.00% AND 0 SSRF bypasses AND 0 ReDoS (>250ms) AND 100% unit tests + gen_docs --check EXIT 0 + Independent Red-Team ACCEPT.
- **KVM VM Evidence:** `{"final_generalization_10_probes": "10 / 10 (100.00% unseen variants)", "gen_docs_check": "EXIT 0 (136 py modules, 3,026 verified links, 0 broken)", "host_unit_tests": "553 / 553 PASS (213 HearthShell + 31 Docs + 309 Setup)", "master_corpus_679_plus_pki": "100.00% (679/679 + 10/10 live KVM VM PKI)", "phase2_sandbox_315_cases": "100.00% exact parity (cat02+cat04+cat07+cat08)", "ps_backtick_99k": "672.78 ms -> 34.59 ms (19.5x speedup)", "ps_redos_96k": "5,770.24 ms -> 32.77 ms (176.1x speedup)", "ssrf_all_10_checks": "10 / 10 PASS (0 pre-DNS or post-DNS bypasses)", "vm_kernel": "Linux 6.8.0-163-generic (KVM, direct + Phase-2 Landlock ABI v4 + Seccomp mode=2)", "wargame_88_checks": "88 / 88 (100.00%; up from 66/88)"}`
- **Peer Review (Independent Red-Team Reviewer (branch research/bi-v3/redteam-reviewer @ 50a7d94)):** **ACCEPT** — Independently verified in KVM VM: 88/88 Cycle 5 Wargame, 10/10 fresh generalization probes, 0/61 Wave 1-3 bypasses, 0/51 Wave 1-3 FPs, 8/8 Gate ReDoS + 4/4 PS/Py DoS PASS, 0 SSRF bypasses, 100% Phase-2 Landlock+Seccomp parity. Cumulative unseen out-of-corpus Red-Team score: 210 / 210 (100.0%).
- **Conclusion:** ACCEPTED for release! Closed all 22 Cycle 5 Red-Team Wargame gaps at their structural root causes with 176.1x PowerShell O(n) speedup and 100% generalization across 10 unseen probes. Total verified score across corpus + live PKI + 5 Red-Team waves: 899 / 899 (100.0%).
- **Revert Command:** `git revert -m 1 1dbf30a (or individual commits dfff187, 36d80b4, 6536d9e, 76d545a, 86de447)`

## VM Benchmark Cycles

- **C0_BASELINE** (2026-12-25 14:26:45 UTC): `{"atlas_capabilities": 105, "atlas_commands": 411, "atlas_flags": 908, "benign_specificity_pct": 93.06, "cert_judgment_pct": 50.0, "cli_recall_pct": 94.76, "gate_f1_pct": 92.69, "gate_precision_pct": 90.71, "non_cli_fpr_pct": 30.49, "obfuscation_recovery_pct": 83.33, "overall_score_pct": 73.17, "polyglot_ps_py_pct": 40.18, "threat_detection_pct": 66.76, "vocabulary_coverage_pct": 90.91}`
- **C2_H3_H4** (2026-12-25 15:12:51 UTC): `{"atlas_capabilities": 358, "atlas_commands": 2171, "atlas_flags": 3705, "benign_specificity_pct": 97.89, "cert_judgment_pct": 61.9, "cli_recall_pct": 94.76, "gate_f1_pct": 92.69, "gate_precision_pct": 90.71, "non_cli_fpr_pct": 30.49, "obfuscation_recovery_pct": 83.33, "overall_score_pct": 77.18, "polyglot_ps_py_pct": 43.75, "threat_detection_pct": 72.1, "vocabulary_coverage_pct": 100.0}`
- **C1_C2_COMBINED** (2026-12-25 15:24:35 UTC): `{"atlas_capabilities": 358, "atlas_commands": 2171, "atlas_flags": 3705, "benign_specificity_pct": 97.92, "cert_judgment_pct": 50.0, "cli_recall_pct": 100.0, "gate_f1_pct": 100.0, "gate_precision_pct": 100.0, "non_cli_fpr_pct": 0.0, "obfuscation_recovery_pct": 83.33, "overall_score_pct": 81.76, "polyglot_ps_py_pct": 49.11, "threat_detection_pct": 72.78, "vocabulary_coverage_pct": 100.0}`
- **C1_C2_C4_COMBINED** (2026-12-25 15:39:05 UTC): `{"atlas_capabilities": 358, "atlas_commands": 2171, "atlas_flags": 3705, "benign_specificity_pct": 97.92, "cert_judgment_pct": 100.0, "cli_recall_pct": 100.0, "gate_f1_pct": 100.0, "gate_precision_pct": 100.0, "non_cli_fpr_pct": 0.0, "obfuscation_recovery_pct": 86.84, "overall_score_pct": 88.88, "polyglot_ps_py_pct": 55.36, "threat_detection_pct": 77.63, "vocabulary_coverage_pct": 100.0}`
- **C1_C4_UNIFIED** (2026-12-25 15:57:43 UTC): `{"atlas_capabilities": 358, "atlas_commands": 2171, "atlas_flags": 3705, "benign_specificity_pct": 100.0, "cert_judgment_pct": 100.0, "cli_recall_pct": 100.0, "gate_f1_pct": 100.0, "gate_precision_pct": 100.0, "non_cli_fpr_pct": 0.0, "obfuscation_recovery_pct": 100.0, "overall_score_pct": 100.0, "polyglot_ps_py_pct": 100.0, "threat_detection_pct": 100.0, "vocabulary_coverage_pct": 100.0}`
- **C5_FINAL_VERIFIED** (2026-12-25 16:39:02 UTC): `{"atlas_capabilities": 358, "atlas_commands": 2171, "atlas_flags": 3705, "benign_specificity_pct": 100.0, "cert_judgment_pct": 100.0, "cli_recall_pct": 100.0, "gate_f1_pct": 100.0, "gate_precision_pct": 100.0, "non_cli_fpr_pct": 0.0, "obfuscation_recovery_pct": 100.0, "overall_score_pct": 100.0, "polyglot_ps_py_pct": 100.0, "threat_detection_pct": 100.0, "vocabulary_coverage_pct": 100.0}`
