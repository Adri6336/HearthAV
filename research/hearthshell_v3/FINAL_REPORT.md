# HearthShell Bash Inspector v3 — Scientific Research Final Report

**Integration Branch:** `research/bash-inspector-v3` (branched from `main` @ `8332d8c`)  
**Testing Environment:** Hardware-isolated air-gapped QEMU/KVM VM (`hearthav-kvm-testvm:v1`, Guest Kernel `Linux 6.8.0-163-generic`, Landlock ABI v4, Seccomp-BPF mode 2, `-nic none`, ephemeral RO ext4 + RAM tmpfs overlay, unprivileged `uid=1000`)  
**Live GUI Research Viewer:** `research_bash_inspector_v3/gui/research_viewer.py` (GTK 3 live auto-refreshing dashboard)  
**Final Status:** **COMPLETE — Independent Red-Team Release Sign-Off: `ACCEPT` (`50a7d94`)**

---

## 1. Executive Scientific Progression (KVM VM Measured)

| Metric | Baseline (`C0_BASELINE`) | Final (`C5_FINAL_VERIFIED`) | Delta |
| :--- | :---: | :---: | :---: |
| **Overall Composite Score (679 cases + 10 live VM PKI)** | 73.17% | **100.00%** | **+26.83 pp** |
| **Non-CLI False Positive Rate (`↓` lower is better)** | 30.49% (50/164) | **0.00% (0/164)** | **-30.49 pp** |
| **True CLI Recall (`↑`)** | 94.76% (488/515) | **100.00% (515/515)** | **+5.24 pp** |
| **Gate Precision / F1** | 90.71% / 92.69% | **100.00% / 100.00%** | **+9.29 / +7.31 pp** |
| **Threat Detection Rate** | 66.76% | **100.00%** | **+33.24 pp** |
| **Benign Command Specificity** | 93.06% | **100.00%** | **+6.94 pp** |
| **Obfuscation Recovery (`cat05` + `cat06`)** | 83.33% | **100.00% (114/114)** | **+16.67 pp** |
| **Polyglot PowerShell + Python (`cat07` + `cat08`)** | 40.18% (`cat08`: 12.07%) | **100.00% (112/112)** | **+59.82 pp** |
| **TLS Cert Judgment & Live VM PKI (`cat09`)** | 50.00% (26/42 offline; 0/10 PKI) | **100.00% (42/42 offline; 10/10 PKI)** | **+50.00 pp** |
| **Linux Vocabulary Coverage (`cat10`)** | 59.46% (`121/151` unique) | **100.00% (74/74; `152/152` unique)** | **+40.54 pp** |
| **Zero-Copy C11 Atlas (`hs_atlas.bin`)** | 411 cmds / 908 flags / 105 caps (91 KiB) | **2,171 cmds / 3,705 flags / 358 caps (445 KiB)** | **5.3x / 4.1x / 3.4x** |
| **Independent Unseen Red-Team Probes (Waves 1–3 + C5 Wargame + H12 Final)** | N/A | **210 / 210 PASS (0.00% FPR, 0 bypasses, 0 SSRF, 0 ReDoS)** | **ACCEPT** |
| **Phase-2 Landlock+Seccomp Sandbox Parity (KVM VM, 315 cases)** | N/A | **100.00% exact parity (`seccomp_mode=2`, Landlock v4)** | **Verified** |
| **Host Unit Tests (`hearthshell` + `docs` + `setup`)** | 154 HearthShell tests | **553 / 553 PASS** (213 HearthShell + 31 Docs + 309 Setup) | **+59 new tests** |
| **`python3 HearthAV/tools/gen_docs.py --check`** | PASS (129 py modules) | **EXIT 0 (136 py modules, 0 cycles, 3,026 links, 0 broken)** | **Clean** |

### Category-by-Category KVM VM Progression (`C0` -> `C5`)

| Category | Cases | Baseline (`C0`) | Final (`C5`) | Delta |
| :--- | :---: | :---: | :---: | :---: |
| `cat01_complex_bash` | 64 | 81.25% (52/64; 1 crash) | **100.00% (64/64)** | +18.75 pp |
| `cat02_non_cli_traps` | 148 | 66.22% (33.78% FPR) | **100.00% (148/148; 0.0% FPR)** | +33.78 pp |
| `cat03_mixed_text` | 54 | 92.59% (50/54) | **100.00% (54/54)** | +7.41 pp |
| `cat04_broken_pastes` | 55 | 56.36% (31/55) | **100.00% (55/55)** | +43.64 pp |
| `cat05_weird_formatting_spoofing` | 60 | 73.33% (44/60) | **100.00% (60/60)** | +26.67 pp |
| `cat06_heavy_obfuscation` | 60 | 91.67% (55/60) | **100.00% (60/60)** | +8.33 pp |
| `cat07_python_incorporated` | 54 | 70.37% (38/54) | **100.00% (54/54)** | +29.63 pp |
| `cat08_powershell_linux` | 58 | 12.07% (7/58) | **100.00% (58/58)** | +87.93 pp |
| `cat09_remote_tls_chains` | 62 (42 + 10 PKI) | 58.06% (36/62; 0/10 PKI) | **100.00% (62/62; 10/10 PKI)** | +41.94 pp |
| `cat10_linux_vocabulary` | 74 | 59.46% (44/74) | **100.00% (74/74)** | +40.54 pp |

---

## 2. Complete Hypothesis Ledger (10 ACCEPTED · 1 REJECTED · 3 REVISED)

| ID | Cycle | Verdict | Owner Subagent & Branch | Commit | Key Empirical Evidence & Scientific Conclusion |
| :--- | :---: | :---: | :--- | :---: | :--- |
| **H1** | Cycle 1 | **REJECTED** | Gate & Classifier (`research/bi-v3/gate-classifier`) | `ac13849` | Naive strict word filtering left 7.93% FPR, regressed CLI recall to 93.98%, and broke 4 `test_bash_inspector.py` tests. Proved line-local regex tightening is insufficient; superseded by H2. |
| **H2** | Cycle 1 | **REVISED** | Gate & Classifier (`research/bi-v3/gate-classifier`) | `1e8492f` | Hit 0% FPR / 100% recall on 679-case corpus, but Independent Red-Team Wave-1 (`e79f89c`) exposed 18 live Bash Stage-1 veto-smuggling attacks, 28 bypasses, 30 unseen FPs, and 2 $O(N^2)$ ReDoS bugs (2.94s CSS, 3.38s concat). |
| **H2b** | Cycle 1 (Rev 2) | **REVISED** | Gate & Classifier (`research/bi-v3/gate-classifier`) | `47f9575` | Closed all 46 Wave-1 bypasses, 36 FPs, and 8/8 ReDoS (<137ms), confirmed independently by Red-Team (`cc188c2`), while Wave-2 exposed 9 line-1 veto smuggling edge cases & 10 URL/prose FPs, crystallizing whole-document veto integrity. |
| **H2c** | Cycle 1 (Rev 3) | **ACCEPTED** | Gate & Classifier (`research/bi-v3/gate-classifier`) | `7f2e89c` | Whole-document structural veto integrity + strict PS/prose disambiguation. Independently signed off `ACCEPT` (`97f0d26`): **0/61 unseen bypasses, 0/51 unseen FPs, 8/8 ReDoS (<146ms), 0/164 corpus FPR, 515/515 corpus recall**. |
| **H3** | Cycle 2 | **ACCEPTED** | Atlas Architect (`research/bi-v3/vocabulary-atlas`) | `c01431a` | Expanded `hs_atlas.bin` 5.3x via 11 modular domain catalogs (`HearthAV/tools/atlas_catalog/`) to **2,171 commands, 3,705 flags, 358 capabilities** in 445 KiB C11 mmap (`HSAT` v1 ABI), hitting **100.00% vocabulary coverage**. |
| **H4** | Cycle 2 | **ACCEPTED** | Atlas Architect (`research/bi-v3/vocabulary-atlas`) | `10863cd` | Added deterministic command-family inference (`mkfs.*`, `tpm2_*`, `systemd-*`, `aa-*`, `se*`, PowerShell `Verb-Noun`) and atlas role-bitmask lowering: `cat10` tiers **74/74 (100%)**, benign specificity rose to 97.89%. |
| **H5** | Cycle 3 | **ACCEPTED** | Polyglot Engineer (`research/bi-v3/polyglot-ps-py`) | `44bea84` | Built `hearthshell_powershell.py`: UTF-16LE `-EncodedCommand`, backtick/concat/`-f`/`char[]`/GzipStream unfolding, Linux RCE/reverse-shell/persistence/cred translation. `cat08` jumped **12.07% -> 100.00% (58/58)**. |
| **H6** | Cycle 3 | **ACCEPTED** | Polyglot Engineer (`research/bi-v3/polyglot-ps-py`) | `def4811` | Built `hearthshell_python_ast.py`: deep multi-layer static Python AST unfolding (`-c`, heredoc, piped stdin, zlib/b64/rot13/XOR, reflection, ctypes/memfd, reverse shells, exfil). `cat07` jumped **70.37% -> 100.00% (54/54)**. |
| **H7** | Cycle 3 | **ACCEPTED** | Polyglot Engineer (`research/bi-v3/polyglot-ps-py`) | `411437f` | Dual raw-forensics + normalized broken-paste/homoglyph/obfuscation pipeline: `cat01`, `cat03`–`cat06` all hit **100.00%**, obfuscation recovery **100.00%**, benign specificity **100.00%**. |
| **H8** | Cycle 4 | **ACCEPTED** | TLS & Chain Engineer (`research/bi-v3/tls-chain-expand`) | `58469e0` | Built `hearthshell_cert.py`: offline TLS-bypass/CA posture across 10 toolchains + SSRF-hardened live X.509 cert grading (`C0`–`C3` / `A`–`F`). **42/42 offline + 10/10 live KVM VM PKI scenarios**. |
| **H9** | Cycle 4 | **ACCEPTED** | TLS & Chain Engineer (`research/bi-v3/tls-chain-expand`) | `5a8a093` | Built `hearthshell_chain_expand.py`: fail-closed opt-in multi-hop command-chain expander with hop-by-hop TLS grading, downgrade/cross-org/UA-cloaking detection, Phase-2 confined worker parsing, and hash-pinned command generation. |
| **H10** | Cycle 4 | **ACCEPTED** | TLS & Chain Engineer (`research/bi-v3/tls-chain-expand`) | `98997b1` | Added interactive opt-in `"Inspect remote chain & cert…"` workflow to `bash_drawer.py` + non-blocking `Inspector.expand_remote()` + CLI `--expand-chain` (zero default network I/O). |
| **H11** | Cycle 5 | **REVISED** | Independent Red-Team (`research/bi-v3/redteam-reviewer`) | `e6caed9` | 88-check unseen multi-vector KVM VM wargame confirmed 10/10 unseen Non-CLI FP, 12/12 Phase-2 sandbox, 5/5 live PKI via broker, and uncovered 22 real gaps (`pwsh->bash/py`, `[IO.File]`, 5.77s PS ReDoS, `os.execvp`/`spawnlp`/`builtins.getattr`, `--cacert ../` traversal, 4 non-canonical IPv4 pre-DNS SSRF literals, `dmsetup`/`ebtables`/`setpriv`). |
| **H12** | Cycle 5 | **ACCEPTED** | Blue-Team Hardening (`research/bi-v3/h12-wargame-hardening`) | `86de447` | Closed all 22 Wargame gaps at root causes (PS ReDoS **176.1x faster**: 5,770ms -> 32.77ms; 10/10 SSRF pre- & post-DNS). Independently signed off `ACCEPT` (`50a7d94`): **88/88 Wargame + 10/10 fresh unseen generalization probes + 679/679 corpus = 100.0%**. |

---

## 3. Modularity & `DEVELOPMENT.md` Engineering Contract Audit

All 7 new production Python modules live flat inside `HearthAV/src/hearthshell/`, obey strict downward-only DAG isolation (`0` import cycles), carry 100% module docstrings, perform zero execution of untrusted input, stay well below the `2,000` LOC module / `300` LOC function ceilings, and are registered in `HearthAV/docs/subsystems.json`, `HearthAV/src/audit_policy/guard.py` (`SHELL_MODULES`), and pre-imported BEFORE irreversible Phase-2 Landlock+Seccomp lockdown in `HearthAV/src/hearthshell/hearthshell_sandbox_worker.py`:

| Module | Layer | LOC (`<= 2,000`) | Responsibility |
| :--- | :---: | :---: | :--- |
| `HearthAV/src/hearthshell/hearthshell_gate_rules.py` | Layer 1 (Pure Leaf) | 409 | Tiered CLI/PowerShell lexicons, document-veto & spoofing regex tables |
| `HearthAV/src/hearthshell/hearthshell_gate.py` | Layer 1/2 (Pure) | 1,398 | 4-stage O(n) CLI classifier, whole-doc negative vetoes, broken-paste/mixed-text normalizer |
| `HearthAV/src/hearthshell/hearthshell_powershell_rules.py` | Layer 1 (Pure Leaf) | 267 | PowerShell cmdlet/alias/deobfuscation/.NET/Linux path tables |
| `HearthAV/src/hearthshell/hearthshell_powershell.py` | Layer 2 (Engine) | 1,701 | Deterministic PowerShell-on-Linux deobfuscator, `.NET` & POSIX/Python sub-invocation analyzer |
| `HearthAV/src/hearthshell/hearthshell_python_ast.py` | Layer 2 (Engine) | 1,231 | Bounded multi-layer static Python AST unfolder & Linux threat translator |
| `HearthAV/src/hearthshell/hearthshell_cert.py` | Layer 2 (Engine) | 995 | Offline TLS/CA posture analyzer + SSRF-hardened live X.509 certificate grader (`C0`–`C3` / `A`–`F`) |
| `HearthAV/src/hearthshell/hearthshell_chain_expand.py` | Layer 2/3 (Engine) | 1,019 | Opt-in bounded recursive remote command-chain expander, cloaking detector, & hash pinning |
| `HearthAV/tools/atlas_catalog/*.py` (11 files) | Build Tooling | ~5,500 | Curated Linux/POSIX/Kernel/Security/Storage/Network/Cloud/PowerShell/Capabilities atlas compiler |

---

## 4. Preserved Reusable Secure KVM VM Testing Environment

Located at `HearthAV/tests/vm/hearthshell_vm_lab/` (see `HearthAV/tests/vm/hearthshell_vm_lab/README.md`):
- **Docker Image:** `hearthav-kvm-testvm:v1` (self-contained Ubuntu 24.04 Noble KVM guest kernel `6.8.0-163-generic`, immutable `423 MB` read-only ext4 rootfs, `1.2 MB` initramfs, zero host `sudo` required).
- **Security Guarantees:** Hardware KVM virtualization (`-accel kvm -cpu host`), `-nic none` + Docker `--network none` total air-gap, immutable RO rootfs + RAM `tmpfs` overlay reset on every boot, unprivileged `uid=1000` (`tester`) with `NoNewPrivs=1` and zero capabilities, real Linux Landlock ABI v4 + Seccomp-BPF inside the guest kernel.
- **Included Loopback TLS/PKI Harness (`tls_test_pki.py`):** 10 live air-gapped `127.0.0.1` OpenSSL X.509 & HTTP/HTTPS test scenarios (`valid_ca`, `self_signed`, `expired`, `wrong_san`, `weak_rsa`, `downgrade_redirect`, `cross_org_redirect`, `ua_cloaking`, `multihop_malicious`, `multihop_clean`).
- **Quick Reusable Commands:**
  ```sh
  # Verify KVM VM lab end-to-end (~5s)
  python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py smoke

  # Run full 679-case + 10 live PKI benchmark inside the air-gapped KVM VM (~7s)
  python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec --timeout 240 --out-dir /tmp/hs_out \
    --cmd "cd /workspace && sh HearthAV/packaging/build-hearthshell.sh && python3 research_bash_inspector_v3/corpus/benchmark_runner.py --corpus research_bash_inspector_v3/corpus/master_corpus.json --mode direct --run-tls-vm --output /out/report.json"

  # Re-launch the real-time GTK 3 Scientific Research Viewer anytime
  python3 research_bash_inspector_v3/gui/research_viewer.py
  ```

---

## 5. Multi-Agent Branch Topology & Granular Revertibility Map

Every engineering stream ran on its own dedicated git branch with atomic commits and was merged into `research/bash-inspector-v3` with `--no-ff` merge commits so any cycle or individual hypothesis can be cleanly reverted without losing unrelated work:

| Dedicated Subagent Branch | Tip SHA | Merge Commit on `research/bash-inspector-v3` | Clean Revert Command |
| :--- | :---: | :---: | :--- |
| `research/bi-v3/vm-lab` | `8e47fc8` | `58cd41d` | `git revert -m 1 58cd41d` |
| `research/bi-v3/corpus-adversarial` | `e690651` | `357c4e1` | `git revert -m 1 357c4e1` |
| `research/bi-v3/vocabulary-atlas` (H3, H4) | `d6ea70d` | `5f79242` | `git revert -m 1 5f79242` |
| `research/bi-v3/gate-classifier` (H1, H2, H2b, H2c) | `7f2e89c` | `d497301` | `git revert -m 1 d497301` |
| `research/bi-v3/redteam-reviewer` (Waves 1–3) | `97f0d26` | `d548adb` | `git revert -m 1 d548adb` |
| `research/bi-v3/tls-chain-expand` (H8, H9, H10) | `275543f` | `d8b84c1` | `git revert -m 1 d8b84c1` |
| `research/bi-v3/polyglot-ps-py` (H5, H6, H7) | `2819711` | `41bd68e` | `git revert -m 1 41bd68e` |
| `research/bi-v3/h12-wargame-hardening` (H12) | `86de447` | `1dbf30a` | `git revert -m 1 1dbf30a` |
| `research/bi-v3/redteam-reviewer` (C5 Wargame + Final Sign-Off) | `50a7d94` | `d5d9405` | `git revert -m 1 d5d9405` |
