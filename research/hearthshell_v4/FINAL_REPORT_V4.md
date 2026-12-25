# HearthShell v4 (Session 2) — Moved-Goalpost Defense Indicators Final Report

**Integration Branch:** `research/bash-inspector-v4` (branched from `research/bash-inspector-v3` @ `0fbdc32`)  
**Testing Environment:** Hardware-isolated air-gapped QEMU/KVM VM (`hearthav-kvm-testvm:v1`, guest kernel `Linux 6.8.0-163-generic`, Landlock ABI v4, Seccomp-BPF mode 2, `-nic none`, immutable RO `ext4` + RAM `tmpfs` overlay, unprivileged `uid=1000`, `NoNewPrivs=1`)  
**Live GUI Research Viewer:** `research_bash_inspector_v4/gui/research_viewer_v4.py` (GTK 3 live auto-refreshing dashboard)  
**Final Status:** **COMPLETE — Independent Red-Team Release Sign-Off: `ACCEPT` (`122/122 = 100.00%`, commit `c9f34be`)**

---

## 1. Executive Moved-Goalpost Defense Progression (KVM VM Measured)

| Moved-Goalpost Defense Indicator | Baseline (`S2_C0_BASELINE`, v3) | Final (`S2_C5_FINAL_VERIFIED`, v4) | Delta |
| :--- | :---: | :---: | :---: |
| **Overall v4 Moved-Goalpost Composite** | 51.26% | **100.00%** | **+48.74 pp** |
| **1. Explanation Fidelity & Anti-Flooding (`EFI`, 40 cases)** | 27.50% (11/40) | **100.00% (40/40)** | **+72.50 pp** |
| **2. Metamorphic Invariance Rate (`MIR`, 20 clusters / 100 variants)** | 65.00% (13/20; 88/100) | **100.00% (20/20; 100/100)** | **+35.00 pp** |
| **3. Polyglot, Cloud & Supply-Chain Depth (`PLRD`, 65 cases)** | 36.92% (24/65) | **100.00% (65/65)** | **+63.08 pp** |
| **4. Kill-Chain Correlation & Benign Twins (`KCC/BTS`, 50 cases)** | 42.00% (0/28 chains; 21/22 twins) | **100.00% (28/28 chains; 22/22 twins)** | **+58.00 pp** |
| **5. Actionable Defense, Blast-Radius & Safe Alts (`ADSS`, 35 cases)** | 0.00% (0/35) | **100.00% (35/35; 0 unsafe alts)** | **+100.00 pp** |
| **6. Live PKI/HTTP & Local-Context Hostility (`SCLH`, 24 live VM)** | 83.33% (16/18 PKI; 4/6 local) | **100.00% (18/18 PKI; 6/6 local)** | **+16.67 pp** |
| **7. Warm Phase-2 Broker `p50 / p95 / p99` (`↓`, SLA `<= 60 ms`)** | `23.24 / 131.07 / 154.77 ms` | **`8.00 / 13.37 / 15.06 ms`** | **10.3× p99 faster** |
| **7b. 200 Parser-Bomb Fuzz (`0` crashes, `< 250 ms` cap)** | 196/200 (4 hangs, `max 2,158.86 ms`) | **200/200 (`max 35.64 ms`)** | **60.6× max faster** |
| **7c. Determinism & Direct-vs-Phase-2-Sandbox Parity** | 20/20 det · 39/40 parity | **20/20 det · 40/40 parity** | **100.0%** |
| **Independent Unseen Red-Team Wargame + Generalization (`H20`/`H21b`)** | N/A (`102/110` on initial audit) | **122 / 122 (100.00%, `ACCEPT`)** | **0 SSRF/ReDoS/crash** |
| **Session 1 v3 Regression Guard (`679` cases + `10` live PKI)** | 100.00% (`7.43 s`) | **100.00% (`5.22 s`; 0.00% FPR)** | **Zero regression + 30% faster** |
| **Host Automated Unit Tests (`hearthshell` + `docs` + `setup`)** | 553 tests | **603 / 603 PASS** (`263 + 31 + 309`) | **+50 new tests** |
| **`python3 HearthAV/tools/gen_docs.py --check`** | EXIT 0 (`136` py modules) | **EXIT 0 (`140` py modules, 0 cycles, 3,075 links, 0 broken)** | **Clean** |

---

## 2. Session 2 Hypothesis Ledger (`H13`–`H21b`: 8 ACCEPTED · 2 REVISED)

| ID | Cycle | Verdict | Owner Branch | Commit | Empirical Outcome |
| :---: | :---: | :---: | :--- | :---: | :--- |
| **H13** | S2 · Cycle 1 | **ACCEPTED** | `research/bi-v4/explain-actionable` | `3037526` | Risk-prioritized top-12 step hoisting, benign setup collapsing & multi-threat TL;DR synthesis: `EFI` `27.5% → 100.0%` (`40/40`). |
| **H14** | S2 · Cycle 1 | **ACCEPTED** | `research/bi-v4/explain-actionable` | `0862102` | `hearthshell_actionable.py` (`1,704 LOC`, `p99 = 0.5 ms`): structured `blast_radius`, validated `safe_alternatives` (`0` unsafe), Pillar-C/D `mitre_techniques` + CLI/Drawer display: `ADSS` `0.0% → 100.0%` (`35/35`). |
| **H15** | S2 · Cycle 2 | **ACCEPTED** | `research/bi-v4/polyglot-supplychain` | `bcbbbb3` | `hearthshell_polyglot_rt.py` (`1,792 LOC`): deep `gawk /inet/` + `node`/`bun`/`deno`/`perl`/`ruby`/`php`/`lua` unfolding + K8s/Helm/Docker/Podman/Pip/Npm/Make/Terraform/Ansible/Nix escapes: `PLRD` `36.9% → 100.0%` (`65/65`). |
| **H16** | S2 · Cycle 2 | **ACCEPTED** | `research/bi-v4/polyglot-supplychain` | `91ac1a2` | `hearthshell_killchain.py` (`592 LOC`): 7 multi-step Linux kill-chain families (`0/28 → 28/28`) + SSH hardening calibration (`21/22 → 22/22` benign twins = `100%`). |
| **H17** | S2 · Cycle 3 | **ACCEPTED** | `research/bi-v4/metamorphic-resilience` | `63e3ea2` | ANSI-C embedded escapes, cron/at payload unwrapping, PowerShell splatting/`${env:HOME}`/`& ('i'+'e'+'x')`, Python lambda/metaclass/2-arg POST: `MIR` `65.0% → 100.0%` (`20/20` clusters, `100/100` variants). |
| **H18** | S2 · Cycle 3 | **ACCEPTED** | `research/bi-v4/metamorphic-resilience` | `c767b9f` | Incremental chunked/gzip decompression caps, loopback `localhost` test support (zero prod SSRF weakening), local Python AST recursion, merged-usr `LOCAL_VERIFIED`: `SCLH` `83.3% → 100.0%` (`24/24`). |
| **H19** | S2 · Cycle 3 | **ACCEPTED** | `research/bi-v4/metamorphic-resilience` | `701edf1` | Fixed 512 KiB per-token alloc/wipe in `hearthshell_lex.escape_display`, `_PWSH_LINE_RE` newline ReDoS, and `usermod` set ordering: `p99` `154.77 ms → 15.06 ms` (**10.3×**), fuzz max `2,158.86 ms → 35.64 ms` (**60.6×**), parity `40/40`. |
| **H20** | S2 · Cycle 4 | **REVISED** | `research/bi-v4/redteam-v4` | `8949b6b` | 110-check unseen Red-Team Wargame (`102/110 = 92.7%`): confirmed `100%` on `EFI`, `KCC/BTS`, `ADSS`, `SSRF` (`10/10`), and exposed 8 real gaps (`pwsh OutFile+&exec`, Python `__subclasses__()` comp, `awk cmd|getline`, `gawk system` concat, Ruby `Kernel.send`, PHP `gzinflate`, `uv pip`, `480.8 ms` `SMUGGLED_FETCH_RE` ReDoS). |
| **H21** | S2 · Cycle 5 | **REVISED** | `research/bi-v4/blue-hardening-v4` | `e531c8f` | Closed all 8 H20 root causes (`110/110` Wargame, gate ReDoS `271.96 ms → 2.78 ms` [**97.8×**], split `hearthshell_polyglot_rules.py` `647 LOC`), while Red-Team's brand-new `gen_08` caught a latent Pillar D `_safe(v.filename_hint, 64)` `TypeError` crash on real gzip base64 blobs (`11/12`). |
| **H21b** | S2 · Cycle 5 (Rev 2) | **ACCEPTED** | `research/bash-inspector-v4` | `c3d8528` | Fixed `hearthshell_probe_bridge.py:738` `_safe(v.filename_hint, max_len=64)` (AST-verified sole mismatch across HearthShell) + gzip/ELF Pillar D & Phase-2 sandbox regression test. Red-Team signed off **`ACCEPT` (`122/122 = 100.00%`, `c9f34be`)**. |

---

## 3. New Modular Production Files (`DEVELOPMENT.md` Compliant)

All 4 new Session 2 production modules live flat inside `HearthAV/src/hearthshell/`, stay below `2,000` LOC / `300` LOC per function, carry 100% module docstrings, maintain `0` import cycles, and are registered in `HearthAV/docs/subsystems.json`, `HearthAV/src/audit_policy/guard.py` (`SHELL_MODULES`), and pre-imported BEFORE Phase-2 Landlock+Seccomp lockdown in `HearthAV/src/hearthshell/hearthshell_sandbox_worker.py`:

| Module | Layer | LOC (`<= 2,000`) | Responsibility |
| :--- | :---: | :---: | :--- |
| `HearthAV/src/hearthshell/hearthshell_actionable.py` | Layer 2 (Pure) | 1,704 | Risk-prioritized anti-flooding disclosure, multi-threat TL;DR, structured `blast_radius`, validated `safe_alternatives`, MITRE ATT&CK mapping |
| `HearthAV/src/hearthshell/hearthshell_polyglot_rules.py` | Layer 1 (Pure Leaf) | 647 | Polyglot runtime/cloud/supply-chain/AWK/Ruby/PHP/uv regex and rule tables |
| `HearthAV/src/hearthshell/hearthshell_polyglot_rt.py` | Layer 2 (Engine) | 1,792 | Zero-exec `gawk`/Node/Bun/Deno/Perl/Ruby/PHP/Lua unfolding & K8s/Helm/Container/Pip/Npm/uv/Make/Terraform/Ansible/Nix analyzers |
| `HearthAV/src/hearthshell/hearthshell_killchain.py` | Layer 2 (Engine) | 592 | Cross-step multi-command compound Linux kill-chain correlator (7 families) & benign-twin calibration |

---

## 4. Multi-Agent Branch Topology & Granular Revertibility Map

| Subagent Branch | Tip SHA | Merge Commit on `research/bash-inspector-v4` | Clean Revert Command |
| :--- | :---: | :---: | :--- |
| `research/bi-v4/corpus-v4-metrics` | `11111d8` | `de6d6a0` | `git revert -m 1 de6d6a0` |
| `research/bi-v4/metamorphic-resilience` (`H17`–`H19`) | `701edf1` | `8ea2a9c` | `git revert -m 1 8ea2a9c` |
| `research/bi-v4/explain-actionable` (`H13`, `H14`) | `0862102` | `75283f2` | `git revert -m 1 75283f2` |
| `research/bi-v4/polyglot-supplychain` (`H15`, `H16`) | `91ac1a2` | `cd328ce` | `git revert -m 1 cd328ce` |
| `research/bi-v4/redteam-v4` (`H20` Wargame) | `8949b6b` | `f3c31d0` | `git revert -m 1 f3c31d0` |
| `research/bi-v4/blue-hardening-v4` (`H21`) | `e531c8f` | `f55ad42` | `git revert -m 1 f55ad42` |
| `research/bi-v4/redteam-v4` (`H21` Generalization Audit) | `e61c8ea` | `bf187c1` | `git revert -m 1 bf187c1` |
| `research/bi-v4/redteam-v4` (`H21b` Final `ACCEPT`) | `c9f34be` | `69da550` | `git revert -m 1 69da550` |
