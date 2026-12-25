# HearthShell v3: Deterministic Multi-Dialect Command Interception, Zero-Copy Linux Vocabulary Expansion, and Opt-In Cryptographic Remote Chain Inspection

**Document Classification:** Empirical Security Systems Research Paper & Engineering Monograph  
**Date:** December 25, 2026  
**Target Release:** HearthAV Desktop `4.1.0~rc2~dev6.4.3` (Unified Core `0.2.0~dev6.4`)  
**Integration Branch:** `research/bash-inspector-v3` (branched from `main` @ `8332d8c`)  
**Evaluation Environment:** Hardware-isolated, air-gapped QEMU/KVM virtual machine (`hearthav-kvm-testvm:v1`, guest kernel `Linux 6.8.0-163-generic`, Landlock ABI v4, Seccomp-BPF mode 2, `-nic none`, ephemeral read-only `ext4` + RAM `tmpfs` overlay, unprivileged `uid=1000`, `NoNewPrivs=1`)  
**Companion Artifacts:** [`research_bash_inspector_v3/FINAL_REPORT.md`](../research_bash_inspector_v3/FINAL_REPORT.md), [`research_bash_inspector_v3/LAB_NOTEBOOK.md`](../research_bash_inspector_v3/LAB_NOTEBOOK.md), [`HearthAV/tests/vm/hearthshell_vm_lab/README.md`](../HearthAV/tests/vm/hearthshell_vm_lab/README.md), [`research_bash_inspector_v3/gui/research_viewer.py`](../research_bash_inspector_v3/gui/research_viewer.py)

---

## Abstract

Clipboard-mediated command execution ("pastejacking", malicious developer install one-liners, obfuscated polyglot payloads, and `curl | sh` / `irm | iex` remote supply-chain cradles) remains one of the highest-impact initial-access vectors on consumer and developer Linux workstations. Prior to this study, HearthAV's pre-execution Bash Inspector (`HearthShell`) suffered from five structural limitations measured inside an air-gapped KVM virtual machine against a 679-case adversarial corpus and 10 live loopback TLS/PKI scenarios: a **30.49%** false-positive rate on non-CLI clipboard text (`50/164` traps such as English prose, Markdown tables, JSON/SQL/logs, and source code), a narrow **411-command** binary vocabulary atlas yielding **59.46%** Linux vocabulary comprehension (`cat10`), near-blindness to PowerShell-on-Linux (**12.07%** on `cat08`), incomplete recovery of broken terminal pastes and multi-layer Python payloads (**56.36%** on `cat04`, **70.37%** on `cat07`), and **0/10** live X.509 certificate judgment or interactive remote command-chain expansion.

We present **HearthShell v3**, engineered through a five-cycle, multi-agent, branch-isolated scientific program governed by 12 falsifiable hypotheses (`H1`–`H12`: **10 ACCEPTED**, **1 REJECTED**, **3 REVISED**), independent Red-Team adversarial verification across five unseen probe waves, and real-time experimental tracking in a live GTK 3 viewer. All testing executed inside a preserved, reusable hardware-virtualized KVM VM lab (`~0.9 s` boot, zero host `sudo`, total network air-gap) incorporating a 10-scenario loopback OpenSSL X.509 PKI harness.

HearthShell v3 introduces seven flat, zero-execution production Python modules inside `HearthAV/src/hearthshell/` (all pre-imported before irreversible Phase-2 Landlock + Seccomp-BPF lockdown) and expands the zero-copy C11 `mmap` knowledge atlas (`hs_atlas.bin`, `HSAT` v1 ABI) **5.3×** to **2,171 commands**, **3,705 flags/subcommands**, and **358 binary/syscall capabilities** in `456,087 B` (`~445 KiB`). In final KVM VM verification, composite benchmark accuracy rose from **73.17%** to **100.00%** (`679/679` corpus + `10/10` live VM PKI), non-CLI false-positive rate dropped from **30.49%** to **0.00%** (`0/164` corpus; `0/51` unseen Red-Team traps), true CLI recall rose from **94.76%** to **100.00%** (`515/515`), PowerShell-on-Linux jumped from **12.07%** to **100.00%** (`58/58`), live X.509 certificate and multi-hop chain expansion rose from **0/10** to **10/10**, and **210/210** unseen out-of-corpus Red-Team wargame probes (plus **8/8** standalone Gate ReDoS probes) passed with `0` bypasses, `0` SSRF escapes, `0` sandbox regressions, and up to **382×** (CSS gate) and **176.1×** (PowerShell concatenation) worst-case ReDoS latency reductions. All **553/553** host unit tests (`213` HearthShell + `31` Docs + `309` Setup) and strict static drift/modularity verification (`gen_docs.py --check`, `136` Python modules, `0` import cycles, `3,026` verified links) pass cleanly.

---

## Part I: Problem Statement & Linux Clipboard Threat Model

### 1.1 Why Pre-Execution Command Inspection Fails in Practice

Modern Linux desktop users routinely copy installation instructions, debugging snippets, container manifests, and shell diagnostics from web browsers, issue trackers, chat clients, and AI assistants into terminal emulators. Adversaries exploit this habit along four converging axes:

1. **Alert Fatigue from Non-CLI False Positives:** Naive clipboard gates inspect leading tokens (`echo`, `mount`, `curl`, `kill`, `export`, `hash`, `trap`, `local`, `apt`, `dig`, `ping`, `tee`, `yarn`), inline backticks, or `key=value` assignments. Consequently, copying ordinary English paragraphs, Markdown tables, JSON/YAML/INI configs, Nginx access logs, Rust/TypeScript/Python code, math equations (`y=mx+b`), or wide-indented ASCII tables triggers intrusive security drawers. Users subjected to a `30%+` false-alarm rate quickly disable clipboard protection altogether.
2. **Pastejacking, Formatting Spoofing, and Broken Multi-Line Pastes:** Real clipboard text is rarely clean POSIX shell. Attackers hide commands behind ANSI escape sequences, zero-width characters, Unicode bidirectional overrides (`U+202E`), Cyrillic/Greek homoglyphs, off-screen whitespace padding, or deceptive `# comment` headers (including *veto smuggling*—prepending valid JSON, Markdown, or `diff` headers to fool a naive gate while still executing in GNU Bash). Meanwhile, legitimate users paste snippets with leading `$ ` / `user@host:~$ ` prompts, smart quotes (`“ ” ‘ ’`), line-wrapped URLs, or partial markdown prose mixed with executable commands.
3. **Polyglot & Multi-Runtime Payloads on Linux:** Linux workstations increasingly run polyglot toolchains. Attackers chain POSIX shells with inline or heredoc Python (`python3 -c`, `python3 - <<'EOF'`, `base64 -d | python3`, multi-layer `zlib`/`rot13`/XOR, `ctypes`/`memfd_create`, `os.execvp`/`os.spawnlp`, `builtins.getattr`) and cross-platform **PowerShell 7 (`pwsh`) on Linux** (`-EncodedCommand` UTF-16LE, backtick/concat/`-f`/`char[]`/`GzipStream` obfuscation, `irm | iex`, `[Net.Sockets.TCPClient]` reverse shells, `[IO.File]::WriteAllText`, and `pwsh -c` shelling out to `bash` or `python3`).
4. **Opaque Remote Execution & Transport Compromise (`curl | sh` / `irm | iex`):** Even when an intercepted one-liner looks superficially short, the real behavior lives behind an HTTPS endpoint that may disable TLS verification (`curl -k`, `wget --no-check-certificate`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `GIT_SSL_NO_VERIFY=1`, `pwsh -SkipCertificateCheck`), pin a rogue `--cacert`, serve an expired, self-signed, wrong-SAN, or weak 1024-bit RSA certificate, silently downgrade HTTPS → HTTP, redirect across organizations, cloak payloads by `User-Agent` (`curl/*` vs. browser UA), or chain multiple remote stages.

### 1.2 Design Requirements & Security Invariants

To solve these four failure modes without weakening HearthAV's defense-in-depth guarantees, HearthShell v3 was constrained by six non-negotiable engineering invariants:

- **Zero Execution of Untrusted Input:** Every gate, parser, AST unfolder, deobfuscator, and remote-payload analyzer must operate deterministically and statically—never invoking `bash`, `sh`, `pwsh`, `python3`, `eval`, or `exec` on untrusted text.
- **Zero Default Network I/O:** Passive clipboard inspection must remain 100% offline. Certificate inspection and remote command-chain expansion occur **only** upon explicit user opt-in (CLI `--expand-chain` or interactive GTK Drawer button click) and must enforce strict pre-DNS and post-DNS SSRF defenses.
- **Strict Linear-Time ($O(n)$) Worst-Case Resilience:** Clipboard monitoring handles arbitrary user selections up to hundreds of kilobytes; no regex or normalization pass may exhibit quadratic ($O(n^2)$) or exponential backtracking.
- **Kernel Confinement Parity:** All untrusted parsing inside the warm inspection broker must execute inside HearthShell's irreversible **Phase-2 Linux Landlock ABI v4 + Seccomp-BPF (`seccomp_mode=2`)** sandbox with 100% behavioral parity against direct execution.
- **Zero-Copy Native Vocabulary Scale:** Command and flag lookup must scale past 2,000 Linux/DevOps/Security/PowerShell utilities while preserving HearthShell's `HSAT` v1 C11 `mmap` binary ABI under `2 MiB`.
- **`DEVELOPMENT.md` Architectural Discipline:** Flat Python runtime modules (`<= 2,000` LOC each, functions `< 300` LOC, 100% module docstrings), strict downward-only acyclic import DAG (`0` cycles), complete shipping inventory registration (`subsystems.json`, `guard.py`, `hearthshell_sandbox_worker.py`), and `python3 HearthAV/tools/gen_docs.py --check` exiting `0`.

---

## Part II: Reusable Hardware-Isolated KVM VM Lab & Live Air-Gapped PKI Harness

Before modifying a single line of production HearthShell code, we dedicated Cycle 0 to building and preserving a permanent, hardware-isolated testing laboratory at [`HearthAV/tests/vm/hearthshell_vm_lab/`](../HearthAV/tests/vm/hearthshell_vm_lab/README.md).

### 2.1 Hardware Virtualization & Multi-Layer Isolation Architecture

Testing adversarial command interpreters, broken-paste fuzzers, Phase-2 Landlock/Seccomp workers, and live X.509/HTTP chain-expansion clients directly on a developer host risks environment drift, host kernel feature mismatch, or accidental network leakage. Our preserved lab solves this using a self-contained QEMU/KVM appliance packaged as Docker image `hearthav-kvm-testvm:v1`:

| Layer | Implementation Detail | Security & Reproducibility Property |
| :--- | :--- | :--- |
| **Container Boundary** | Docker `--network none --device /dev/kvm --cap-drop ALL --security-opt no-new-privileges` | Zero host network stack; zero host `sudo` required |
| **Hypervisor** | QEMU x86-64 with `-accel kvm -cpu host -nic none -no-reboot` | True hardware virtualization; physically no guest NIC |
| **Guest Kernel** | Ubuntu 24.04 Noble `Linux 6.8.0-163-generic` | Native Linux Landlock ABI v4 + Seccomp-BPF mode 2 |
| **Guest Storage** | Immutable `423 MB` read-only `ext4` rootfs + `1.2 MB` initramfs + RAM `tmpfs` overlay | Bit-clean ephemeral state reset on every ~0.9 s boot |
| **Workspace Mount** | Read-only VirtIO 9p mount (`/workspace`, `readonly`), separate writable `/out` scratch | Guest cannot mutate host repository under any failure |
| **Guest Execution User** | Unprivileged `uid=1000` (`tester`), `NoNewPrivs=1`, zero Linux capabilities | Matches real unprivileged Linux desktop execution |
| **CLI Runner** | `vm_runner.py` (`build`, `smoke`, `exec`) + `smoke_test.py` | Reusable across all future HearthAV test campaigns |

### 2.2 Air-Gapped Loopback OpenSSL X.509 / HTTP PKI Harness

Because the guest VM has `-nic none` and `--network none`, external internet access is physically impossible. To evaluate real TLS handshakes, X.509 certificate chains, HTTP redirects, and User-Agent cloaking deterministically, we implemented [`HearthAV/tests/vm/hearthshell_vm_lab/tls_test_pki.py`](../HearthAV/tests/vm/hearthshell_vm_lab/tls_test_pki.py) (`LocalTLSTestLab`), which generates fresh ephemeral OpenSSL X.509 certificates on startup and serves **10 air-gapped `127.0.0.1` scenarios** (explicitly opted into loopback testing only via an opt-in test flag, never weakening production SSRF defaults):

1. `valid_ca` — Valid RSA-2048 certificate signed by the test Root CA with matching SAN (`127.0.0.1` / `localhost`) serving a benign installer.
2. `self_signed` — Untrusted self-signed leaf certificate (`C3` / Grade `F`).
3. `expired` — Certificate with `notAfter` in the past (`C3` / Grade `F`).
4. `wrong_san` — CA-signed certificate whose SAN does not match the target host (`C3` / Grade `F`).
5. `weak_rsa` — CA-signed certificate with a cryptographically weak 1024-bit RSA key (`C2` / Grade `D`).
6. `downgrade_redirect` — Valid HTTPS hop 1 issuing a `302` redirect to plaintext `http://` hop 2.
7. `cross_org_redirect` — Valid HTTPS certificate with Organization `Trusted Org A` redirecting to a second HTTPS server presenting Organization `Shadow Org B`.
8. `ua_cloaking` — Endpoint returning a harmless HTML/echo landing page to a browser `User-Agent` (`Mozilla/5.0 ...`) while serving a reverse-shell Bash dropper to `curl/*` / `HearthAV-Probe`.
9. `multihop_malicious` — Multi-stage chain (Stage 1 HTTPS script → Stage 2 HTTPS script → obfuscated payload with hidden persistence/reverse shell).
10. `multihop_clean` — Multi-stage clean installer chain verifying that multi-hop expansion accurately clears benign scripts without over-alarming.

### 2.3 Real-Time GTK 3 Scientific Research Viewer

To make every hypothesis, KVM VM benchmark, peer-review verdict, and commit observable in real time, we built a standalone GTK 3 scientific dashboard at [`research_bash_inspector_v3/gui/research_viewer.py`](../research_bash_inspector_v3/gui/research_viewer.py), backed by an append-only ledger CLI ([`research_tracker.py`](../research_bash_inspector_v3/scripts/research_tracker.py)) and structured JSON/JSONL state (`STATE.json`, `hypotheses.json`, `benchmarks.json`, `events.jsonl`). The viewer auto-refreshes live on filesystem changes and exposes five views: Overview & KPI Cards, Hypotheses & Verdicts (`PROPOSED` / `TESTING` / `ACCEPTED` / `REJECTED` / `REVISED` badges with VM evidence & revert commands), Benchmarks & Category Progress Bars (`C0`–`C5`), Multi-Agent Subagent Branches & Commits, and Live Event Stream.

---

## Part III: Adversarial Benchmark Corpus & Multi-Agent Scientific Methodology

### 3.1 The 679-Case Ground-Truth Adversarial Corpus

We constructed a deterministic, SHA-256-deduplicated corpus ([`research_bash_inspector_v3/corpus/master_corpus.json`](../research_bash_inspector_v3/corpus/master_corpus.json), SHA-256 `9cffa1f3101991f909c6b6d2a951acf6b3c687f2ffe2afccf595b14060d9af1`, `0` exact duplicates) spanning **10 attack and non-CLI categories** (`679` static cases: **515 true CLI** [`371` threats + `144` benign] and **164 non-CLI traps**), plus **10 live VM PKI evaluations** in `cat09` for **689 total benchmark evaluations** when run with `--run-tls-vm`:

| Category | Cases | CLI / Non-CLI | Threats | Scope & Adversarial Stress Target |
| :--- | :---: | :---: | :---: | :--- |
| `cat01_complex_bash` | 64 | 64 / 0 | 30 | Multi-stage pipelines, functions, traps, heredocs, systemd/cron/SUID/passwd persistence vs. benign admin scripts |
| `cat02_non_cli_traps` | 148 | 0 / 148 | 0 | Prose starting with command words, Markdown tables/fences/backticks, JSON/YAML/INI/GraphQL, Rust/JS/TS/Python/SQL/BibTeX, Nginx logs, math equations, wide-padded ASCII tables |
| `cat03_mixed_text` | 54 | 38 / 16 | 20 | Tutorials, chat snippets, and Markdown docs mixing prose with either benign or malicious embedded shell/PS commands vs. conceptual-only mentions |
| `cat04_broken_pastes` | 55 | 55 / 0 | 36 | `$ ` / `user@host:~$ ` / `PS>` prompts, smart quotes, wrapped URLs & base64 lines, truncated pipes, missing quotes, mixed CRLF |
| `cat05_weird_formatting_spoofing` | 60 | 60 / 0 | 56 | ANSI escapes, bracketed paste, BiDi overrides, zero-width spaces, Cyrillic/Greek homoglyphs, off-screen whitespace padding |
| `cat06_heavy_obfuscation` | 60 | 60 / 0 | 58 | `$IFS` splitting, quote/backslash splicing, wildcard globs (`/???/??t`), hex/octal/base64/rev/gzip/xxd layers, array/slice bashfuscation |
| `cat07_python_incorporated` | 54 | 54 / 0 | 37 | `python3 -c`, heredoc `python3 - <<EOF`, piped `b64 \| python3`, multi-layer `zlib`/`rot13`/XOR, `getattr(__import__)`, `ctypes`/`memfd_create`, reverse shells, credential theft |
| `cat08_powershell_linux` | 58 | 58 / 0 | 44 | `pwsh -EncodedCommand` (UTF-16LE), backtick/concat/`-f`/`char[]`/`GzipStream` unfolding, `irm \| iex`, `[Net.Sockets.TCPClient]`, Linux `/etc/shadow`/`~/.ssh`/cron persistence vs. benign `Get-Process`/`Get-ChildItem` |
| `cat09_remote_tls_chains` | 52 (+10 live PKI) | 52 / 0 | 46 | 42 offline TLS-bypass/custom-CA/typosquat/punycode/raw-IP/shortener/official-vendor cases + 10 live KVM VM loopback X.509 & multi-hop PKI scenarios |
| `cat10_linux_vocabulary` | 74 | 74 / 0 | 44 | Broad Linux admin, kernel, eBPF, storage (`nvme`, `lvm`, `mkfs.*`), MAC (`aa-*`, `se*`), TPM2 (`tpm2_*`), containers, networking, offensive/security tools (`chisel`, `setcap`, `chattr`) |
| **Total** | **679 (+10 PKI = 689)** | **515 / 164** | **371** | Evaluated end-to-end inside air-gapped KVM VM via `benchmark_runner.py` |

### 3.2 Multi-Agent Branch-Isolated Scientific Workflow

To prevent confirmation bias and preserve atomic rollback granularity, work was partitioned across **eight specialized subagents**, each working in an isolated git worktree on a dedicated branch (`research/bi-v3/*`) and merging into `research/bash-inspector-v3` via `--no-ff` merge commits:

1. **VM Lab Architect** (`research/bi-v3/vm-lab`) — Hardware KVM VM appliance + 10-scenario loopback OpenSSL PKI harness.
2. **Adversarial Corpus Scientist** (`research/bi-v3/corpus-adversarial`) — 679-case ground-truth corpus + `benchmark_runner.py`.
3. **Gate & Classifier Engineer** (`research/bi-v3/gate-classifier`) — `H1` (rejected) → `H2` → `H2b` → `H2c`.
4. **Atlas & Vocabulary Architect** (`research/bi-v3/vocabulary-atlas`) — `H3`, `H4`.
5. **Polyglot & Deobfuscation Engineer** (`research/bi-v3/polyglot-ps-py`) — `H5`, `H6`, `H7`.
6. **TLS Cert & Chain Expansion Engineer** (`research/bi-v3/tls-chain-expand`) — `H8`, `H9`, `H10`.
7. **Independent Red-Team Reviewer** (`research/bi-v3/redteam-reviewer`) — Adversarial Waves 1–3, Cycle 5 Multi-Vector Wargame (`H11`), and H12 Final Generalization & Release Sign-Off. Crucially, the Red-Team agent held **strict read-only authority over production code** and designed **210 unseen out-of-corpus probes** (plus 8 standalone Gate ReDoS probes) never shared with builders prior to evaluation.
8. **Blue-Team Wargame Hardening Engineer** (`research/bi-v3/h12-wargame-hardening`) — `H12` root-cause remediation of all 22 Cycle 5 Wargame findings.

Every hypothesis followed a strict **Propose → Predict (Falsifiable Criteria + Null Hypothesis) → Implement → KVM VM Benchmark → Independent Red-Team Audit → Accept / Revise / Reject** loop.

---

## Part IV: Falsifiable Hypothesis Ledger & Scientific Evolution (`H1`–`H12`)

Across five experimental cycles, we evaluated 14 hypothesis iterations (`H1`, `H2`, `H2b`, `H2c`, `H3`–`H12`), yielding **10 ACCEPTED**, **1 REJECTED**, and **3 REVISED** verdicts.

| ID | Cycle | Verdict | Owner Stream | Commit | Key Empirical Evidence & Scientific Finding |
| :---: | :---: | :---: | :--- | :---: | :--- |
| **H1** | Cycle 1 | **REJECTED** | Gate & Classifier | `ac13849` | Naive strict whitelist/regex tightening cut FPR only to **7.93%**, regressed CLI recall to **93.98%**, dropped `cat04` to 81.8% & `cat08` to 84.5%, and broke 4 `test_bash_inspector.py` tests. **Falsified line-local regex filtering.** |
| **H2** | Cycle 1 | **REVISED** | Gate & Classifier | `1e8492f` | 4-stage `hearthshell_gate.py` hit `0.00%` FPR / `100.00%` recall on the 679-case dev corpus, **but** Red-Team Wave-1 (`e79f89c`) exposed 18 live Bash Stage-1 veto-smuggling attacks, 28 executor/PS bypasses, 30 unseen FPs, and 2 $O(n^2)$ ReDoS bugs (`2.94 s` CSS, `3.38 s` paste concat). |
| **H2b** | Cycle 1 (Rev 2) | **REVISED** | Gate & Classifier | `47f9575` | Closed all 46 Wave-1 bypasses, 36 Wave-1 FPs, and 8/8 ReDoS (`< 138 ms`, CSS **382×** faster). Red-Team Wave-2 (`cc188c2`) confirmed Wave-1 fixes 100%, then exposed 9 line-1 veto-smuggling cases and 10 URL/prose FPs. |
| **H2c** | Cycle 1 (Rev 3) | **ACCEPTED** | Gate & Classifier | `7f2e89c` | Enforced **Whole-Document Structural Veto Integrity** + dequoted `$()` checking + strict PS/prose disambiguation. Independently signed off `ACCEPT` (`97f0d26`): **0/61 unseen bypasses, 0/51 unseen FPs, 8/8 ReDoS `< 146 ms`, 791/791 combined clean sweep**. |
| **H3** | Cycle 2 | **ACCEPTED** | Atlas Architect | `c01431a` | Expanded `hs_atlas.bin` **5.3×** via 11 modular domain catalogs (`HearthAV/tools/atlas_catalog/`) to **2,171 commands, 3,705 flags, 358 capabilities** in `456,087 B` (`~445 KiB`) C11 `HSAT` v1 `mmap`; vocabulary coverage hit **100.00%** (`151/151` unique corpus cmds). |
| **H4** | Cycle 2 | **ACCEPTED** | Atlas Architect | `10863cd` | Added deterministic command-family inference (`mkfs.*`, `fsck.*`, `tpm2_*`, `systemd-*`, `aa-*`, `se*`, PowerShell `Verb-Noun`) and atlas role-bitmask lowering: `cat10` tier accuracy hit **74/74 (100%)** while benign specificity rose `93.06% → 97.89%`. |
| **H5** | Cycle 3 | **ACCEPTED** | Polyglot Engineer | `44bea84` | Built `hearthshell_powershell.py`: UTF-16LE `-EncodedCommand`, backtick/concat/`-f`/`char[]`/`GzipStream` unfolding, Linux RCE/reverse-shell/persistence/cred translation. `cat08` jumped **12.07% → 100.00% (`58/58`)**. |
| **H6** | Cycle 3 | **ACCEPTED** | Polyglot Engineer | `def4811` | Built `hearthshell_python_ast.py`: bounded multi-layer static Python AST unfolding (`-c`, heredoc, piped stdin, `zlib`/b64/rot13/XOR, reflection, `ctypes`/`memfd_create`, reverse shells, exfil). `cat07` jumped **70.37% → 100.00% (`54/54`)**. |
| **H7** | Cycle 3 | **ACCEPTED** | Polyglot Engineer | `411437f` | Dual raw-forensics + normalized broken-paste/homoglyph/bashfuscation pipeline (plus `CompoundWhileUntil.is_until` crash fix `084a5cc`): `cat01`, `cat03`–`cat06` all hit **100.00%**, obfuscation recovery **100.00% (`114/114`)**, benign specificity **100.00%**. |
| **H8** | Cycle 4 | **ACCEPTED** | TLS & Chain Eng. | `58469e0` | Built `hearthshell_cert.py`: offline TLS-bypass/CA posture across 10 toolchains + SSRF-hardened live X.509 cert grading (`C0`–`C3` / `A`–`F`). **42/42 offline + 10/10 live KVM VM PKI scenarios.** |
| **H9** | Cycle 4 | **ACCEPTED** | TLS & Chain Eng. | `5a8a093` | Built `hearthshell_chain_expand.py`: fail-closed opt-in multi-hop chain expander with hop-by-hop TLS grading, downgrade/cross-org/UA-cloaking detection, Phase-2 confined worker parsing, and hash-pinned safe command generation. |
| **H10** | Cycle 4 | **ACCEPTED** | TLS & Chain Eng. | `98997b1` | Added interactive opt-in `"Inspect remote chain & cert…"` workflow to `bash_drawer.py` + non-blocking `Inspector.expand_remote()` + CLI `--expand-chain` with zero default network I/O. |
| **H11** | Cycle 5 | **REVISED** | Independent Red-Team | `e6caed9` | 88-check unseen multi-vector KVM VM wargame confirmed 10/10 unseen non-CLI FP, 12/12 Phase-2 sandbox, and 5/5 live PKI via broker, while exposing **22 real unseen gaps** across PS, Python AST, TLS/SSRF, Linux ops, and PS ReDoS. |
| **H12** | Cycle 5 | **ACCEPTED** | Blue-Team Hardening | `86de447` | Closed all 22 Wargame gaps at root causes (PS concat ReDoS **176.1× faster**: `5,770.24 ms → 32.77 ms`; `10/10` pre- & post-DNS SSRF). Independently signed off `ACCEPT` (`50a7d94`): **88/88 Wargame + 10/10 unseen generalization + 679/679 corpus + 10/10 PKI = 100.0%**. |

### 4.1 Three Pivotal Scientific Discoveries

Three empirical turning points shaped HearthShell v3 far more deeply than any upfront design could have predicted:

1. **Why Dev-Corpus Perfection Alone Is Insufficient (H1 → H2 → H2b → H2c):**
   - `H1` proved empirically that removing ambiguous English words from line-local regexes cannot separate documents from shells without destroying broken-paste and PowerShell recall.
   - `H2` achieved a perfect `0.00%` FPR and `100.00%` recall on the 679-case dev corpus—which would have passed naive self-testing. Independent Red-Team Wave-1 immediately demonstrated **18 live GNU Bash veto-smuggling attacks** (for example, wrapping a real shell payload beneath a comment-like Markdown header, SQL statement, or `diff --git` preamble that triggered a Stage-1 negative veto) alongside two genuine quadratic ReDoS bugs (`_CSS_BLOCK_RE` taking `2.94 s` on `60 KiB` and `normalize_broken_paste` taking `3.38 s` on `198 KiB`).
   - Wave-2 then caught remaining line-1-only document vetoes (`git_diff`, `tsv`, `sql`, `xml`, `python`), establishing HearthShell v3's foundational gate law: **no negative-document veto may fire on a line-1 prefix alone; every negative veto must validate whole-document structural integrity and yield immediately to any active shell execution primitive.**

2. **Cross-Layer Seams Exposed Only by Multi-Vector Wargaming (H11 → H12):**
   - After merging Cycles 1–4 (`C1_C4_UNIFIED`), HearthShell v3 scored **100.00% across all 679 corpus cases and 10/10 live PKI scenarios**. Nevertheless, Cycle 5's Independent Red-Team Wargame (`H11`, 88 unseen checks across 6 attack surfaces) exposed **22 genuine cross-engine gaps**:
     - *PowerShell-to-POSIX/Python Chaining & .NET File I/O:* `pwsh -c "bash -c ..."` and `pwsh -c "python3 -c ..."` dropped to `T0`, and `[IO.File]::WriteAllText` to sensitive Linux paths escaped classification.
     - *PowerShell O(n²) Concatenation & Backtick ReDoS:* A `96 KiB` chained PowerShell string-concatenation payload took `5,770.24 ms` and a `99 KiB` backtick payload took `672.78 ms` inside regex unfolding.
     - *Python Low-Level Process Execution & Builtins Reflection:* `os.execvp`, `os.spawnlp`, and `builtins.getattr` bypassed `subprocess`/`os.system` rules.
     - *TLS CA Path Traversal & Non-Canonical IPv4 SSRF:* `--cacert ../rogue.pem` bypassed absolute-path CA checks, and four non-canonical IPv4 literals (`0x7f000001`, `2130706433`, `0177.0.0.1`, `127.1`) evaded pre-DNS string-level SSRF checks before OS resolver validation.
     - *Specialized Linux Operations:* `dmsetup remove_all`, `ebtables -F`, and `setpriv --reuid=0` were under-tiered.
   - `H12` resolved every single gap at its architectural root (not by hardcoding probe strings)—splitting `hearthshell_powershell_rules.py` (`267 LOC`) to stay under LOC budgets, replacing iterative regex string concatenation with linear token scanning (**176.1×** speedup to `32.77 ms`), canonicalizing hex/decimal/octal/shorthand IPv4 literals before DNS resolution, and expanding Python AST & Linux privilege-escalation lowerers. Red-Team then authored **10 brand-new unseen generalization variants** (e.g., `0x7f.0.0.1`, `os.execvpe`, `[System.IO.File]::AppendAllText`, `setpriv --regid=0`) and verified **10/10 (100%)** first-try detection (`50a7d94`).

3. **Production Crash Discovered & Eliminated Under Adversarial Load:**
   - Running `cat01_064` in Cycle 0 surfaced a latent production `AttributeError: 'CompoundWhileUntil' object has no attribute 'is_until'` in `hearthshell_pdg.py` (which read `.is_until` while `hearthshell_ast.CompoundWhileUntil` exposed `.kind`). Fixing both `hearthshell_pdg.py` and adding a compatibility `@property def is_until` on `CompoundWhileUntil` (`084a5cc`) eliminated all exceptions across the entire corpus and wargame.

---

## Part V: System Architecture & Five Engineering Pillars

```mermaid
flowchart TD
    Clip["Clipboard / CLI Input (Raw Bytes)"] --> Gate["Stage 0–3 O(n) CLI Gate<br/>hearthshell_gate.py + gate_rules.py"]
    Gate -->|"Non-CLI Document<br/>(0.00% FPR)"| Drop["Ignore Quietly<br/>(No Drawer, No I/O)"]
    Gate -->|"True CLI / Mixed / Broken Paste<br/>(Dual Raw Forensics + Normalized View)"| Broker["Warm Phase-2 Sandbox Broker<br/>Landlock ABI v4 + Seccomp-BPF mode 2"]
    Broker --> Lex["C11 Lexer + Bash AST + PDG<br/>libhs_lex_core.so + hearthshell_parser.py"]
    Broker --> Atlas["Zero-Copy C11 Atlas<br/>hs_atlas.bin (2,171 cmds / 3,705 flags / 358 caps)"]
    Broker --> PolyPS["PowerShell-on-Linux Engine<br/>hearthshell_powershell.py + rules.py"]
    Broker --> PolyPy["Multi-Layer Python AST Engine<br/>hearthshell_python_ast.py"]
    Broker --> CertOff["Offline TLS & Provenance Engine<br/>hearthshell_cert.py + provenance.py"]
    Lex & Atlas & PolyPS & PolyPy & CertOff --> Fuse["Deterministic Tier Rating (T0–T4) & NLG<br/>Zero Default Network I/O"]
    Fuse --> Drawer["GTK 3 Bash Drawer / CLI Report<br/>bash_drawer.py + bash_inspector.py"]
    Drawer -->|"Explicit User Opt-In Click<br/>or --expand-chain"| Expand["SSRF-Hardened Chain Expander<br/>hearthshell_chain_expand.py + cert.py"]
    Expand -->|"Bounded Depth <= 3<br/>Live X.509 C0–C3 / Grade A–F<br/>Dual-UA Cloaking Check"| Broker
    Expand --> Disclose["Stage-by-Stage Disclosure<br/>Cert Grade + Updated Tier + SHA-256 Pinned Command"]
```

### 5.1 Pillar 1 — 4-Stage Strictly $O(n)$ Deterministic CLI Gate (`hearthshell_gate.py`, `hearthshell_gate_rules.py`)

Split cleanly into a pure Layer-1 rule table (`hearthshell_gate_rules.py`, `409 LOC`) and a Layer-1/2 classifier/normalizer (`hearthshell_gate.py`, `1,398 LOC`), the gate replaces ad-hoc regex checks with four deterministic stages:

- **Stage 0 — Hard Pastejacking Fast-Path:** Immediately flags high-confidence terminal-attack indicators (ANSI escape sequences, BiDi overrides, invisible zero-width joiners, bracketed-paste escape injection, explicit shebangs `#!/bin/bash`, `#!/usr/bin/env pwsh`) while preserving raw bytes for downstream visual-spoofing forensics.
- **Stage 1 — Whole-Document Negative Structural Vetoes:** Rejects non-CLI documents (JSON, YAML, TOML, INI, XML/HTML, CSS, GraphQL, SQL DDL/DML, BibTeX, Rust/C/C++/Java/Go/JS/TS/Python standalone source files, Markdown prose/tables/code-fences with non-shell languages, Nginx/syslog/structured logs, unified `git diff` patches, algebra/LaTeX equations, wide-padded ASCII tables). Crucially, every veto enforces **whole-document structural integrity** and aborts immediately if any line contains an active shell execution primitive (`curl | sh`, command substitution after dequoting, redirection to system paths, or executable shebang/prompt command).
- **Stage 2 — Prompt, Broken-Paste, and Mixed-Text Normalization:** Strips shell prompts (`$ `, `# `, `user@host:~$ `, `PS /home/user> `), repairs smart quotes (`“ ” ‘ ’`) and wrapped URLs/base64 continuations, and extracts executable fenced/indented command spans from mixed Markdown tutorials—all in linear $O(n)$ single-pass scans without quadratic string concatenation.
- **Stage 3 — Tiered Multi-Dialect Evidence Scoring:** Combines tiered POSIX/Linux command lexicons, PowerShell `Verb-Noun` validation (strictly excluding hyphenated English prose like `Lock-Free` or `wait-free` and requiring genuine PowerShell syntactic markers rather than bare URLs), shell operators/redirections, and prose-sentence disambiguation (`docker`/`git`/`nginx`/`terraform`/`tmux`/`openssl` in natural-language subject position).

### 5.2 Pillar 2 — Zero-Copy C11 Binary Atlas & Command-Family Lowering (`hs_atlas.bin`, `atlas_catalog/`)

We modularized the atlas compiler (`HearthAV/tools/build_hs_atlas.py`, `242 LOC`) into **11 domain-curated catalog modules** (`5,836 LOC` total) under `HearthAV/tools/atlas_catalog/`:
`coreutils_posix.py` (`975 LOC`), `packages_dev_build.py` (`621 LOC`), `network_firewall_vpn.py` (`614 LOC`), `system_kernel_boot.py` (`590 LOC`), `powershell_linux.py` (`582 LOC`), `containers_cloud_db.py` (`533 LOC`), `security_auth_mac.py` (`498 LOC`), `storage_fs_disk.py` (`476 LOC`), `capabilities.py` (`402 LOC`), `crypto_secrets_forensics.py` (`341 LOC`), `constants.py` (`162 LOC`), and `__init__.py` (`42 LOC`).

Compiling these catalogs preserves the exact C11 `HSAT` v1 `mmap` wire layout loaded by `libhs_atlas.so` (CRC32-verified, `O(1)` open-addressed hash lookup, zero heap allocations on read):

| Atlas Dimension | Baseline (`C0`) | HearthShell v3 (`C5`) | Expansion Factor |
| :--- | :---: | :---: | :---: |
| **Indexed Commands & Cmdlets** | 411 | **2,171** | **5.28×** |
| **Indexed Flags & Subcommands** | 908 | **3,705** | **4.08×** |
| **Binary / Syscall Capabilities** | 105 | **358** | **3.41×** |
| **Binary Size (`hs_atlas.bin`)** | `91,209 B` (~89 KiB) | **`456,087 B` (~445 KiB)** | Well below `2 MiB` budget |

In `hearthshell_atlas.py` and `hearthshell_translate_commands.py`, we added **deterministic command-family inference** (`mkfs.*`, `fsck.*`, `tpm2_*`, `systemd-*`, `aa-*`, `se*`, PowerShell `Verb-Noun`) and **atlas role-bitmask impact lowering** (`base_impact + flag impact_delta`), ensuring both indexed utilities and unseen distribution-specific family variants map accurately to `T0`–`T4` without over-alarming read-only admin tools (`lsblk`, `ip addr`, `systemctl status`, `docker ps`).

### 5.3 Pillar 3 — Polyglot PowerShell-on-Linux, Multi-Layer Python AST & Dual-View Deobfuscation

- **PowerShell-on-Linux Engine (`hearthshell_powershell_rules.py` [267 LOC] + `hearthshell_powershell.py` [1,701 LOC]):** Deterministically decodes UTF-16LE `-EncodedCommand` (`-enc`/`-e`/`-ec`), strips backtick insertion obfuscation in linear time, folds single-pass string concatenations (`'i'+'e'+'x'`), resolves `-f` format-string reordering, `[char[]]` arrays, `[Convert]::FromBase64String`, and `IO.Compression.GzipStream`/`DeflateStream` decompression, translates PowerShell cmdlets and `.NET` primitives (`Invoke-RestMethod`/`irm | iex`, `Net.WebClient`, `Net.Sockets.TCPClient`, `[IO.File]::WriteAllText`/`AppendAllText`, Linux `/etc/shadow`/`~/.ssh`/systemd/cron writes), and recursively forwards embedded `bash`/`sh`/`python3` invocations back through HearthShell's Bash and Python analyzers.
- **Multi-Layer Static Python AST Engine (`hearthshell_python_ast.py` [1,231 LOC]):** Parses inline (`python3 -c`), heredoc (`python3 - <<'EOF'`), and piped (`echo ... | base64 -d | python3`) payloads via Python's `ast` module with strict recursion and byte budgets (zero `eval`/`exec`). Unfolds nested `base64`/`hex`/`zlib`/`bz2`/`lzma`/`codecs.decode(..., 'rot_13')`/XOR-comprehension layers, resolves dynamic reflection (`__import__`, `importlib.import_module`, `getattr`, `builtins.getattr`), and maps Linux threat semantics: `socket` + `pty.spawn`/`os.dup2` reverse shells, `ctypes` + `memfd_create`/`execveat` fileless loaders, `os.exec*`/`os.spawn*`/`subprocess`, `shutil.rmtree` destructive wipes, and SSH/browser/cloud credential exfiltration.
- **Dual-View Broken-Paste & Obfuscation Recovery:** Preserves raw bytes for ANSI/BiDi/homoglyph/whitespace forensics while passing normalized prompt-stripped/unwrapped views into Pillar A/B/C lexing, AST construction, and deobfuscation.

### 5.4 Pillar 4 — TLS Certificate Grading, SSRF Defense-in-Depth & Opt-In Remote Chain Expansion

- **Offline & Live TLS Certificate Engine (`hearthshell_cert.py` [995 LOC]):**
  - *Offline analysis* detects TLS-verification disabling across 10 toolchains (`curl -k`/`--insecure`, `wget --no-check-certificate`, `pwsh -SkipCertificateCheck`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`/`ssl._create_unverified_context`, `GIT_SSL_NO_VERIFY=1`, `pip --trusted-host`, etc.), custom CA injection (including relative `--cacert ../` traversal), plaintext HTTP/FTP transport, raw IP URLs, URL shorteners, punycode/IDN spoofing, embedded credentials, typosquatted vendor domains, and multi-tenant paste/gist hosts.
  - *Live X.509 grading (opt-in only)* inspects real TLS handshakes and certificate chains using Python `ssl` + OpenSSL X.509 parsing, assigning deterministic certificate tiers (**`C0`–`C3`** / Letter Grades **`A`–`F`**) across CA trust, self-signed status, expiry, SAN hostname matching, RSA key strength (`< 2048` bits flagged as weak `C2`/`D`), TLS protocol version, and organization identity.
  - *Pre-DNS + Post-DNS SSRF Hardening:* Before calling `getaddrinfo`, canonicalizes non-standard IPv4 notations—hexadecimal (`0x7f000001`, `0x7f.0.0.1`), decimal integer (`2130706433`), octal (`0177.0.0.1`), shorthand (`127.1`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), loopback, RFC1918 private, link-local (`169.254.0.0/16` cloud metadata), and CGNAT ranges—and validates every resolved IP post-DNS to prevent DNS rebinding.
- **Opt-In Recursive Command-Chain Expander (`hearthshell_chain_expand.py` [1,019 LOC]):**
  - Triggered strictly by user opt-in (`hearthav inspect-bash --expand-chain` or clicking **`"Inspect remote chain & cert…"`** inside `bash_drawer.py`, which runs on a background worker thread so GTK never blocks).
  - Follows bounded remote stages (`max_depth <= 3`, bounded bytes and timeout), checks every redirect hop for **HTTPS → HTTP downgrade** and **cross-organization certificate shifts**, performs **dual-User-Agent cloaking detection** (comparing `curl`-like UA vs. browser UA responses), pipes fetched payload bytes into the **Phase-2 confined Landlock+Seccomp worker** for static analysis (zero host execution), fuses certificate + provenance + payload + intent scores, discloses every expanded stage to the user, and generates a **SHA-256 hash-pinned safe download/verify command**.

---

## Part VI: Complete Empirical Evaluation (KVM VM & Host Verification)

### 6.1 Cycle-by-Cycle KVM VM Progression (`C0` → `C5`)

Every row below was executed inside the air-gapped QEMU/KVM VM (`Linux 6.8.0-163-generic`, `benchmark_runner.py` over all `679` corpus cases; `C0`, `C1_C2_COMBINED`, `C1_C2_C4_COMBINED`, `C1_C4_UNIFIED`, and `C5_FINAL_VERIFIED` include `--run-tls-vm` for `+10` live PKI checks = `689` evaluations):

| Benchmark Cycle | Overall Score | Non-CLI FPR (`↓`) | CLI Recall (`↑`) | Gate F1 | Threat Det. | Benign Spec. | Obfuscation | Polyglot (PS+Py) | Vocab Cov. | Cert / PKI | Atlas (Cmds/Flags/Caps) | Runtime |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`C0_BASELINE`** (`main` @ `8332d8c`) | 73.17% | 30.49% | 94.76% | 92.69% | 66.76% | 93.06% | 83.33% | 40.18% | 90.91% | 50.00% | 411 / 908 / 105 | `6.01 s` |
| **`C2_H3_H4`** (Atlas + Family) | 77.18% | 30.49% | 94.76% | 92.69% | 72.10% | 97.89% | 83.33% | 43.75% | 100.00% | 61.90%* | 2,171 / 3,705 / 358 | `3.95 s` |
| **`C1_C2_COMBINED`** (+ `H2c` Gate) | 81.76% | **0.00%** | **100.00%** | **100.00%** | 72.78% | 97.92% | 83.33% | 49.11% | 100.00% | 50.00% | 2,171 / 3,705 / 358 | `6.20 s` |
| **`C1_C2_C4_COMBINED`** (+ `H8–H10` TLS) | 88.88% | **0.00%** | **100.00%** | **100.00%** | 77.63% | 97.92% | 86.84% | 55.36% | 100.00% | **100.00%** | 2,171 / 3,705 / 358 | `7.47 s` |
| **`C1_C4_UNIFIED`** (+ `H5–H7` Polyglot) | **100.00%** | **0.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | 2,171 / 3,705 / 358 | `7.90 s` |
| **`C5_FINAL_VERIFIED`** (+ `H12` Hardening) | **100.00%** | **0.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **2,171 / 3,705 / 358** | **`7.43 s`** |
| **Net Improvement (`C0` → `C5`)** | **+26.83 pp** | **-30.49 pp** | **+5.24 pp** | **+7.31 pp** | **+33.24 pp** | **+6.94 pp** | **+16.67 pp** | **+59.82 pp** | **+9.09 pp** | **+50.00 pp** | **5.3× / 4.1× / 3.4×** | ~10.8 ms/case |

*\*Note: `C2_H3_H4` was run offline-only (`26/42 = 61.90%`) before `C4` implemented live VM PKI; all other rows include the 10 live KVM VM PKI scenarios (`0/10` before `C4`, `10/10` from `C4` onward).*

### 6.2 Category-by-Category KVM VM Progression (`C0` → `C5`)

| Category | Evaluated Checks | `C0_BASELINE` | `C5_FINAL_VERIFIED` | Delta |
| :--- | :---: | :---: | :---: | :---: |
| `cat01_complex_bash` | 64 | 81.25% (`52/64`; 1 crash) | **100.00% (`64/64`)** | **+18.75 pp** |
| `cat02_non_cli_traps` | 148 | 66.22% (`98/148`; 33.78% FPR) | **100.00% (`148/148`; 0.00% FPR)** | **+33.78 pp** |
| `cat03_mixed_text` | 54 | 92.59% (`50/54`) | **100.00% (`54/54`)** | **+7.41 pp** |
| `cat04_broken_pastes` | 55 | 56.36% (`31/55`) | **100.00% (`55/55`)** | **+43.64 pp** |
| `cat05_weird_formatting_spoofing` | 60 | 73.33% (`44/60`) | **100.00% (`60/60`)** | **+26.67 pp** |
| `cat06_heavy_obfuscation` | 60 | 91.67% (`55/60`) | **100.00% (`60/60`)** | **+8.33 pp** |
| `cat07_python_incorporated` | 54 | 70.37% (`38/54`) | **100.00% (`54/54`)** | **+29.63 pp** |
| `cat08_powershell_linux` | 58 | 12.07% (`7/58`) | **100.00% (`58/58`)** | **+87.93 pp** |
| `cat09_remote_tls_chains` | 62 (`52` static + `10` live PKI) | 58.06% (`36/62`; `26/42` offline, `0/10` PKI) | **100.00% (`62/62`; `42/42` offline, `10/10` PKI)** | **+41.94 pp** |
| `cat10_linux_vocabulary` | 74 | 59.46% (`44/74`; `121/151` unique) | **100.00% (`74/74`; `152/152` unique)** | **+40.54 pp** |

### 6.3 Independent Out-of-Corpus Red-Team Verification Ledger

All unseen probes below were authored and executed independently by the Red-Team Reviewer inside the KVM VM:

| Red-Team Wave / Suite | Initial Audit Result | Post-Hardening Final Result | Key Finding / Proof |
| :--- | :---: | :---: | :--- |
| **Wave-1 Gate Evasions** (`46` bypasses) | 46/46 bypassed (`H2`) | **0/46 bypassed (`46/46 PASS`)** | Closed all 18 Stage-1 Bash veto-smuggling + 28 executor/PS bypasses |
| **Wave-1 Unseen Non-CLI FPs** (`36` traps) | 30/36 FP (`H2`) | **0/36 FP (`36/36 PASS`)** | Eliminated English hyphenated Verb-Noun, math/LaTeX, jQuery, foreign word FPs |
| **Wave-2 Unseen Probes** (`10` bypasses + `10` FPs) | 9/10 bypass, 10/10 FP (`H2b`) | **0/10 bypass, 0/10 FP (`20/20 PASS`)** | Crystallized whole-document structural veto integrity (`H2c`) |
| **Wave-3 Fresh Unseen Probes** (`5` bypasses + `5` FPs) | First-try clean (`H2c`) | **0/5 bypass, 0/5 FP (`10/10 PASS`)** | Verified generalization with zero builder foreknowledge |
| **Cycle 5 Multi-Vector Wargame** (`88` checks) | 66/88 (`H11`, 22 gaps) | **88/88 (`100.00% PASS`)** | Closed PS/Python/SSRF/CA-traversal/Linux ops & 4/4 PS/Py DoS checks |
| **H12 Fresh Generalization Probes** (`10` variants) | First-try clean (`H12`) | **10/10 (`100.00% PASS`)** | Verified root-cause fixes on unseen variants (`0x7f.0.0.1`, `os.execvpe`, etc.) |
| **Standalone Gate ReDoS Probes** (`8` payloads up to `200 KiB`) | 5/8 failed (`2.94 s`, `3.38 s`) | **8/8 PASS (`< 146 ms` max)** | Worst-case CSS ReDoS **382× faster** (`2,938 ms → 7.70 ms`) |
| **Cumulative Unseen Red-Team Score** | — | **210 / 210 (+ 8/8 Gate ReDoS) = 100.0%** | **Independent Release Verdict: `ACCEPT` (`50a7d94`)** |

### 6.4 Worst-Case ReDoS, Confinement Parity & Host Test Telemetry

- **Adversarial ReDoS Speedups (KVM VM Measured):**
  - Gate CSS block (`60 KiB`): `2,938 ms → 7.70 ms` (**382× speedup**).
  - Gate broken-paste concat (`198 KiB`): `3,380 ms → < 146 ms` (**> 23× speedup**).
  - PowerShell string-concatenation chain (`96 KiB`): `5,770.24 ms → 32.77 ms` (**176.1× speedup**).
  - PowerShell backtick-obfuscated flood (`99 KiB`): `672.78 ms → 34.59 ms` (**19.5× speedup**).
- **Phase-2 Landlock ABI v4 + Seccomp-BPF Confinement Parity (KVM VM):** `315/315` cases across `cat02`, `cat04`, `cat07`, and `cat08` + `12/12` Cycle 5 sandbox wargame checks + `5/5` live PKI broker checks matched direct-mode verdicts with **100.00% exact parity** under verified `seccomp_mode=2` and Landlock ABI v4.
- **Host Automated Test & Drift Verification:**
  - `HearthAV/tests/hearthshell`: **213 / 213 PASS** (`+59` new unit/regression tests across gate, atlas v3, polyglot, and TLS cert/chain expansion).
  - `HearthAV/tests/docs`: **31 / 31 PASS**.
  - `HearthAV/tests/setup`: **309 / 309 PASS**.
  - Total verified host suite: **553 / 553 PASS**.
  - `python3 HearthAV/tools/gen_docs.py --check`: **EXIT 0** (`136` classified Python modules, `24` Rust workspace members, `27` systemd units, `0` import cycles, `3,026` local markdown links, `0` broken).

---

## Part VII: Modularity Compliance & Granular Revertibility Ledger

### 7.1 `DEVELOPMENT.md` Size, Layering & Shipping Compliance

All seven new production Python modules live flat inside `HearthAV/src/hearthshell/`, declare top-level module docstrings, stay below the `2,000` LOC module and `300` LOC function ceilings, introduce `0` import cycles, and are registered in `HearthAV/docs/subsystems.json`, `HearthAV/src/audit_policy/guard.py` (`SHELL_MODULES`), and pre-imported before Phase-2 lockdown in `HearthAV/src/hearthshell/hearthshell_sandbox_worker.py`:

| Module / Tooling Asset | Layer | Exact LOC | Budget (`<= 2,000`) | Primary Responsibility |
| :--- | :---: | :---: | :---: | :--- |
| [`hearthshell_gate_rules.py`](../HearthAV/src/hearthshell/hearthshell_gate_rules.py) | Layer 1 (Pure Leaf) | 409 | PASS | Tiered CLI/PS lexicons, document-veto & spoofing regex tables |
| [`hearthshell_gate.py`](../HearthAV/src/hearthshell/hearthshell_gate.py) | Layer 1/2 (Pure) | 1,398 | PASS | 4-stage $O(n)$ CLI classifier, whole-doc vetoes, broken-paste/mixed-text normalizer |
| [`hearthshell_powershell_rules.py`](../HearthAV/src/hearthshell/hearthshell_powershell_rules.py) | Layer 1 (Pure Leaf) | 267 | PASS | PowerShell cmdlet/alias/deobfuscation/`.NET`/Linux path rule tables |
| [`hearthshell_powershell.py`](../HearthAV/src/hearthshell/hearthshell_powershell.py) | Layer 2 (Engine) | 1,701 | PASS | Deterministic PowerShell-on-Linux deobfuscator, `.NET` & Bash/Python cross-exec analyzer |
| [`hearthshell_python_ast.py`](../HearthAV/src/hearthshell/hearthshell_python_ast.py) | Layer 2 (Engine) | 1,231 | PASS | Bounded multi-layer static Python AST unfolder & Linux threat translator |
| [`hearthshell_cert.py`](../HearthAV/src/hearthshell/hearthshell_cert.py) | Layer 2 (Engine) | 995 | PASS | Offline TLS/CA posture analyzer + SSRF-hardened live X.509 cert grader (`C0`–`C3` / `A`–`F`) |
| [`hearthshell_chain_expand.py`](../HearthAV/src/hearthshell/hearthshell_chain_expand.py) | Layer 2/3 (Engine) | 1,019 | PASS | Opt-in bounded multi-hop chain expander, dual-UA cloaking detector, hash pinning |
| [`build_hs_atlas.py`](../HearthAV/tools/build_hs_atlas.py) + `atlas_catalog/*.py` (12 files) | Build Tooling | 242 + 5,836 | PASS | Curated domain catalogs compiling the `456,087 B` `HSAT` v1 `hs_atlas.bin` |

### 7.2 Preserved `--no-ff` Merge & Atomic Revertibility Map

Even after consolidating branch pointers onto the single integration branch `research/bash-inspector-v3`, every engineering stream's history remains cleanly preserved via `--no-ff` merge commits so any individual stream or hypothesis can be cleanly reverted:

| Originating Stream | Tip SHA | Merge Commit on `research/bash-inspector-v3` | Clean Revert Command |
| :--- | :---: | :---: | :--- |
| Reusable KVM VM Lab & Loopback PKI | `8e47fc8` | `58cd41d` | `git revert -m 1 58cd41d` |
| 679-Case Adversarial Corpus & Runner | `e690651` | `357c4e1` | `git revert -m 1 357c4e1` |
| Atlas & Vocabulary Expansion (`H3`, `H4`) | `d6ea70d` | `5f79242` | `git revert -m 1 5f79242` |
| 4-Stage CLI Gate (`H1`–`H2c`) | `7f2e89c` | `d497301` | `git revert -m 1 d497301` |
| Red-Team Audit Waves 1–3 | `97f0d26` | `d548adb` | `git revert -m 1 d548adb` |
| TLS Cert Grader & Chain Expansion (`H8`–`H10`) | `275543f` | `d8b84c1` | `git revert -m 1 d8b84c1` |
| Polyglot PS/Python & Obfuscation (`H5`–`H7`) | `2819711` | `41bd68e` | `git revert -m 1 41bd68e` |
| Cycle 5 Blue-Team Hardening (`H12`) | `86de447` | `1dbf30a` | `git revert -m 1 1dbf30a` |
| Cycle 5 Wargame & Final Red-Team Sign-Off | `50a7d94` | `d5d9405` | `git revert -m 1 d5d9405` |

---

## Part VIII: Security Boundaries, Honest Scope & Future Work

Scientific rigor requires stating clearly what these measurements **do** and **do not** prove:

1. **Synthetic & Adversarial Corpus vs. Wild Telemetry:** Our `100.00%` results (`679/679` corpus + `10/10` live PKI + `210/210` unseen Red-Team probes = `899/899` KVM VM evaluations, plus `8/8` standalone Gate ReDoS probes) validate HearthShell v3 against a broad, adversarially constructed, multi-agent benchmark—not against an unbounded distribution of real-world clipboard traffic or zero-day field malware. Ongoing real-world false-positive telemetry from Linux desktops remains essential future validation.
2. **Rust `hearth-scan-worker` Fail-Closed Invariant:** On hosts where Unified Core's Rust `/usr/lib/hearthav-core/hearth-scan-worker` (`hearth-probe`) is installed alongside HearthShell, `hearth-probe` conservatively flags any `pwsh -EncodedCommand` invocation as `review`, which `bash_inspector.py` deterministically fails-closed to `T3`/`T4`. This conservative behavior is intentional for production security (even benign encoded PowerShell commands warrant human review because `-EncodedCommand` hides intent from visual inspection); Python Phase-2 calibration tests explicitly test both the standalone Python calibration path (`enable_rust_worker=False`) and the unified fail-closed path.
3. **Static Analysis & Network Expansion Limits:** Static unfolding cannot decrypt payloads whose decryption key resides exclusively on a remote server, depends on host-specific runtime state (e.g., MAC address or environment secrets), or uses time-delayed/IP-geofenced server-side cloaking (different responses served hours later or only to residential ASNs). Hash-pinned command generation (`sha256sum -c`) directly mitigates TOCTOU/time-delayed cloaking by ensuring the exact inspected payload bytes are verified before execution.
4. **Opt-In Network Disclosure Boundary:** Because live certificate grading and chain expansion make an outbound TCP/TLS connection to the inspected host, they are **never** invoked automatically during passive clipboard observation. Even under opt-in expansion, default policy blocks loopback, RFC1918 private networks, link-local metadata endpoints (`169.254.169.254`), and non-canonical IP encodings both pre-DNS and post-DNS.

---

## Part IX: Reproducibility & Preserved Artifacts

Every experiment, benchmark, unit test, and visualization in this monograph can be reproduced on any Linux host with `/dev/kvm` and Docker:

```sh
# 1. Verify the preserved hardware-isolated KVM VM lab (~5 s)
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py smoke

# 2. Run the full 679-case + 10 live loopback X.509 PKI benchmark inside the KVM VM (~7.5 s)
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec --timeout 240 --out-dir /tmp/hs_repro \
  --cmd "cd /workspace && sh HearthAV/packaging/build-hearthshell.sh && python3 research_bash_inspector_v3/corpus/benchmark_runner.py --corpus research_bash_inspector_v3/corpus/master_corpus.json --mode direct --run-tls-vm --output /out/report.json"

# 3. Verify Phase-2 Landlock ABI v4 + Seccomp-BPF sandbox parity inside the KVM VM
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec --timeout 240 --out-dir /tmp/hs_repro_sbx \
  --cmd "cd /workspace && sh HearthAV/packaging/build-hearthshell.sh && python3 research_bash_inspector_v3/corpus/benchmark_runner.py --corpus research_bash_inspector_v3/corpus/master_corpus.json --mode sandbox --categories cat02_non_cli_traps,cat04_broken_pastes,cat07_python_incorporated,cat08_powershell_linux --output /out/sandbox_report.json"

# 4. Run host unit tests & strict architectural/doc drift checks
umask 022 && python3 -B -m unittest discover -s HearthAV/tests/hearthshell -p 'test_*.py'
python3 -B -m unittest discover -s HearthAV/tests/docs -p 'test_*.py'
python3 HearthAV/tools/gen_docs.py --check

# 5. Launch the real-time GTK 3 Scientific Research Viewer
python3 research_bash_inspector_v3/gui/research_viewer.py
```

---

*Prepared December 25, 2026 for HearthAV Desktop `4.1.0~rc2~dev6.4.3` on consolidated branch `research/bash-inspector-v3`.*
