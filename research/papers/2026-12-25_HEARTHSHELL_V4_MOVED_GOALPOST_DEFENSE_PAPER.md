# HearthShell v4: Moving the Goalpost to Real-World Indicators of Successful Command-Line Defense

**Document Classification:** Empirical Security Systems Research Paper & Engineering Monograph (Session 2)  
**Date:** December 25, 2026  
**Target Release:** HearthAV Desktop `4.1.0~rc2~dev6.4.4` (Unified Core `0.2.0~dev6.4`)  
**Integration Branch:** `research/bash-inspector-v4` (branched from `research/bash-inspector-v3` @ `0fbdc32`)  
**Evaluation Environment:** Hardware-isolated, air-gapped QEMU/KVM virtual machine (`hearthav-kvm-testvm:v1`, guest kernel `Linux 6.8.0-163-generic`, Landlock ABI v4, Seccomp-BPF mode 2, `-nic none`, immutable read-only `ext4` + RAM `tmpfs` overlay, unprivileged `uid=1000`, `NoNewPrivs=1`)  
**Companion Artifacts:** [`research/hearthshell_v4/DEFENSE_METRICS_SPEC.md`](../hearthshell_v4/DEFENSE_METRICS_SPEC.md), [`research/hearthshell_v4/FINAL_REPORT_V4.md`](../hearthshell_v4/FINAL_REPORT_V4.md), [`research/hearthshell_v4/LAB_NOTEBOOK.md`](../hearthshell_v4/LAB_NOTEBOOK.md), [`research/hearthshell_v4/redteam/H21_FINAL_SIGNOFF.md`](../hearthshell_v4/redteam/H21_FINAL_SIGNOFF.md), [`research/papers/2026-12-25_HEARTHSHELL_V3_BASH_INSPECTOR_RESEARCH_PAPER.md`](2026-12-25_HEARTHSHELL_V3_BASH_INSPECTOR_RESEARCH_PAPER.md)

---

## Abstract

Achieving `100.00%` classification accuracy on an initial adversarial benchmark is not the end of security engineering—it is a signal that the benchmark's goalpost must move to harder, qualitatively different indicators of real-world defense effectiveness. In Session 1 (`HearthShell v3`), HearthAV's pre-execution Bash Inspector reached `100.00%` across a 679-case adversarial corpus, 10 live loopback X.509 PKI scenarios, and 210 unseen Red-Team probes (`0.00%` non-CLI false-positive rate, `100.00%` CLI recall, `2,171`-command zero-copy C11 atlas). Yet when we probed that exact unmodified `v3` engine against **seven deeper, operational and human-centric indicators of real-world defense** inside our air-gapped KVM virtual machine, its composite score dropped immediately to **`51.26%`**:

1. **Explanation Fidelity & Anti-Flooding Disclosure (`EFI`):** `27.50%` (`11/40`) — benign 15–25-step setup floods pushed buried `T4` SSH theft, persistence, and firewall-disabling steps past the `MAX_STEPS = 12` UI window, while `make --eval` and `terraform` threats emitted benign-only TL;DR summaries contradicting `T4`.
2. **Metamorphic Invariance Rate (`MIR`):** `65.00%` (`13/20` clusters; `88/100` variants) — ANSI-C quoted paths, PowerShell hashtable splatting, and Python metaclass/lambda mutations broke semantic invariance.
3. **Polyglot, Cloud & Supply-Chain Depth (`PLRD`):** `36.92%` (`24/65`) — GNU `gawk` `/inet/tcp` reverse shells and `helm template --post-renderer` rated `T0 SAFE`, `kubectl --overrides` hostPID/privileged escapes rated `T2 CAUTION`, and encoded `node`/`bun`/`deno`/`perl`/`ruby`/`php`/`lua` payloads were not statically decoded to recover C2 IOCs.
4. **Cross-Step Compound Kill-Chain Correlation & Benign-Twin Specificity (`KCC`/`BTS`):** `42.00%` (`0/28` multi-step kill chains correlated; `21/22` benign twins — `chmod 700 ~/.ssh && chmod 600 ~/.ssh/config` over-alarmed at `T3`).
5. **Actionable Defense, Blast-Radius & Safe-Alternative Synthesis (`ADSS`):** `0.00%` (`0/35`) — no structured offline `blast_radius`, validated `safe_alternatives`, or Pillar-C `mitre_techniques`.
6. **Live Hostile PKI/HTTP & Local-Context Defense (`SCLH`):** `83.33%` (`20/24` across 18 extended loopback PKI/HTTP scenarios + 6 live local-context fixtures) — `oversized_chunked` buffered 5 MiB before capping, `http_307_cross_host` failed `localhost` loopback test handling, multi-hop local `./setup.sh → ./lib/helper.py` rated `T1`, and explicit `/usr/bin/ls` downgraded from `LOCAL_VERIFIED` to `LOCAL_UNOWNED`.
7. **Warm Broker Tail-Latency SLA, Parser-Bomb Fuzzing & Confinement Parity (`TLDC`):** `97.70%` (`255/261`) — warm Phase-2 Landlock+Seccomp broker `p99 = 154.77 ms` violated our `<= 60 ms` SLA, `fuzz_redos_newlines` hung **`2,158.86 ms`**, and unsorted `set` iteration in `usermod -aG sudo,docker` broke direct-vs-sandbox parity (`39/40`).

We present **HearthShell v4**, developed through a five-cycle, multi-agent, branch-isolated scientific program (`H13`–`H21b`: **8 ACCEPTED**, **2 REVISED**) monitored live in an upgraded GTK 3 research viewer. HearthShell v4 adds four flat, zero-execution production Python modules inside `HearthAV/src/hearthshell/` (`hearthshell_actionable.py`, `hearthshell_polyglot_rules.py`, `hearthshell_polyglot_rt.py`, `hearthshell_killchain.py`), eliminates a hidden `512 KiB`-per-token buffer allocation/wipe bottleneck inside `hearthshell_lex.py`, and survives a 110-check unseen Red-Team Wargame (`H20`, exposing 8 genuine gaps including a `480.84 ms` gate ReDoS) plus a 12-probe generalization audit (`H21` → `H21b`, exposing and fixing a pre-existing Pillar D `_safe()` crash on embedded gzip/ELF base64 blobs).

In final KVM VM verification (`S2_C5_FINAL_VERIFIED`), HearthShell v4 reaches **`100.00%`** across all seven moved-goalpost indicators (`40/40` EFI, `20/20` MIR clusters / `100/100` variants, `65/65` PLRD, `28/28` kill chains + `22/22` benign twins, `35/35` ADSS with `0` unsafe alternatives, `24/24` live PKI/local-context, `261/261` TLDC), slashes warm Phase-2 broker `p99` latency **10.3×** (`154.77 ms → 15.06 ms`), slashes worst-case 200-probe fuzz latency **60.6×** (`2,158.86 ms → 35.64 ms`), achieves **`122/122 (100.00%)`** unconditional Independent Red-Team `ACCEPT` (`c9f34be`), maintains **`100.00%` zero regression** on Session 1's 679-case + 10 live PKI suite (running **30% faster** at `5.22 s`), and passes **`603/603`** host unit tests with `gen_docs.py --check` exiting `0` (`140` Python modules, `0` cycles, `3,075` verified local links).

---

## Part I: Beyond Classification Accuracy — Why We Moved the Goalpost

Binary classification metrics (`FPR`, `Recall`, `F1`, and coarse risk tier `T0`–`T4`) measure only whether an alert fires—not whether a real Linux desktop defender actually **prevents compromise** under adversarial adaptation and human cognitive limits. Analysis of HearthShell v3 revealed seven concrete failure modes that classification accuracy alone cannot see:

| # | Moved-Goalpost Indicator | Operational Security Question Answered | `S2_C0_BASELINE` (v3) | Target |
| :-: | :--- | :--- | :---: | :---: |
| **1** | **Explanation Fidelity & Anti-Flooding (`EFI`)** | *If an attacker pads a 25-line script with 20 benign commands or fake `# safe` comments, do ALL buried threats and IOCs still appear in the top 12 drawer steps and TL;DR without contradicting the verdict?* | `27.50%` (`11/40`) | `>= 98%` |
| **2** | **Metamorphic Invariance (`MIR`)** | *If an attacker mutates a known Bash, PowerShell, or Python exploit across 5 semantically equivalent forms (ANSI-C, splatting, namerefs, lambdas, metaclasses), does the defender preserve tier, capability, and IOCs across ALL variants?* | `65.00%` (`13/20`) | `>= 96%` |
| **3** | **Polyglot, Cloud & Supply-Chain Depth (`PLRD`)** | *Does the defender decode inner payloads & IOCs across `gawk` `/inet/`, `node`/`bun`/`deno`/`perl`/`ruby`/`php`/`lua`, and catch K8s/container/Helm/Pip/Npm/uv/Make/Terraform escapes without over-alarming benign twins?* | `36.92%` (`24/65`) | `>= 98%` |
| **4** | **Kill-Chain Correlation & Benign Twins (`KCC`/`BTS`)** | *Does the defender correlate compound multi-step Linux kill chains (collect → archive → exfil → wipe; compile `.so` → `LD_PRELOAD`; SSH weaken; defense evasion) while keeping minimal-pair benign developer workflows low-tier?* | `42.00%` (`0/28` chains; `95.45%` twins) | `>= 98%` / `100%` |
| **5** | **Actionable Defense & Blast-Radius (`ADSS`)** | *Does the defender tell the human reversibility, privilege/persistence/data blast radius, MITRE ATT&CK Linux IDs, and strictly validated safe/defanged alternatives with `0` hazardous flags?* | `0.00%` (`0/35`) | `>= 98%` |
| **6** | **Live Hostile PKI/HTTP & Local Context (`SCLH`)** | *Does the defender withstand live decompression bombs, chunked floods, redirect loops, HTTP 307 cross-host shifts, weak SHA-1/future certs, remote PowerShell stages, `$PATH`/alias hijacks, and multi-hop local scripts inside an air-gapped KVM VM?* | `83.33%` (`20/24`) | `100%` (`24/24`) |
| **7** | **Tail-Latency SLA, Parser-Bomb Fuzz & Parity (`TLDC`)** | *Does the warm Phase-2 Landlock+Seccomp broker sustain `p99 <= 60 ms`, survive 200 parser-bomb/Unicode torture fuzz inputs `< 250 ms` with `0` crashes, and guarantee 100% determinism & direct-vs-sandbox parity?* | `97.70%` (`p99 = 154.77 ms`, `max = 2,158.9 ms`) | `100%` (`p99 <= 60 ms`) |

---

## Part II: Session 2 Benchmark Architecture & Extended Air-Gapped KVM VM Lab

All benchmarks ran inside our preserved hardware-virtualized QEMU/KVM lab ([`HearthAV/tests/vm/hearthshell_vm_lab/`](../../HearthAV/tests/vm/hearthshell_vm_lab/README.md), Docker image `hearthav-kvm-testvm:v1`, guest kernel `Linux 6.8.0-163-generic`, Landlock ABI v4, Seccomp-BPF mode 2, `-nic none`, `--network none`, `uid=1000`, `NoNewPrivs=1`).

### 2.1 The 575-Check Session 2 Moved-Goalpost Evaluation Suite

Built by the Defense Metrics & Suite Scientist (`research/bi-v4/corpus-v4-metrics`, merged at `de6d6a0`), the suite combines **290 SHA-256-deduplicated static cases** (`v4_defense_corpus.json`, SHA-256 `76ad6b8d2c63e731ddf17ae812d1d65b1a53b5b64ad9c3d9a3102570b0f048c0`, 100% synthetic RFC 2606 `*.example` & RFC 5737 TEST-NET), **24 live KVM VM hostility checks**, and **261 operational SLA/fuzz/parity checks**:

- **Static Indicators 1–5 (`290` cases: `242` threats + `48` benign/twins):**
  - `ind01_efi_explanation` (`40` cases): 15–25-step non-echo benign floods hiding 2–4 distinct threat families, deceptive `make --eval`/`terraform`/`cmake -P`/`ansible` commands, and fake reassurance comments.
  - `ind02_mir_metamorphic` (`100` cases = `20` clusters × `5` variants): 8 Bash, 6 PowerShell-on-Linux, and 6 Python seeds expanded into 4 semantic mutations each; a cluster passes **only if all 5 variants pass**.
  - `ind03_plrd_polyglot_cloud` (`65` cases): GNU `gawk` `/inet/tcp|udp` (literal, spliced, variable-host), `node`/`bun`/`deno`/`perl`/`ruby`/`php`/`lua` base64/hex/charcode payloads + benign printouts, K8s `--overrides` & DaemonSet escapes, Docker/Podman/nerdctl/ctr escapes, Helm `--post-renderer`, Pip/Npm/Cargo/Make/Terraform/Ansible/Nix supply-chain hooks.
  - `ind04_kcc_killchain_twins` (`50` cases): `28` multi-step Linux kill chains across 7 attack-chain families paired with `22` minimal-pair benign developer/admin twins.
  - `ind05_adss_actionable` (`35` cases): `25` hazardous commands + `10` clean `T0` commands validating `blast_radius`, non-hazardous `safe_alternatives`, and `mitre_techniques` precision/recall.
- **Live KVM Hostility Indicator 6 (`24` checks):**
  - Extended `HearthAV/tests/vm/hearthshell_vm_lab/tls_test_pki.py` from 10 to **18 live air-gapped loopback PKI/HTTP scenarios** (preserving all 10 v3 scenarios unchanged + adding `redirect_loop`, `gzip_bomb`, `oversized_chunked`, `html_polyglot_script`, `http_307_cross_host`, `weak_sha1_sig`, `not_yet_valid_cert`, `remote_powershell_stage`).
  - Added **6 isolated live local-context hostility fixtures** inside ephemeral guest temp workspaces (`$PATH` hijack shadowing `sudo`, `~/.bashrc` alias shadowing `curl`, symlinked local `./install.sh → /tmp/.evil.sh`, multi-hop `./setup.sh → ./lib/helper.py`, explicit `/usr/bin/ls` `LOCAL_VERIFIED`, and unowned local ELF binary).
- **Operational SLA & Fuzz Indicator 7 (`261` checks):**
  - `1` Warm Phase-2 `WarmBrokerPool` `p99 <= 60 ms` SLA over 50 representative payloads,
  - `200` deterministic structure-aware parser-bomb, deep-nesting, ReDoS, huge-heredoc, and Unicode torture fuzz inputs (`0` crashes, `0` hangs `> 250 ms`),
  - `20` run-to-run determinism checks (bit-identical normalized verdict/steps/MITRE),
  - `40` Direct-vs-Phase-2-Landlock+Seccomp sandbox parity checks across Indicators 1–5.

---

## Part III: Falsifiable Hypothesis Ledger & Three Pivotal Discoveries (`H13`–`H21b`)

Session 2 executed 10 formal hypothesis iterations (**8 ACCEPTED**, **2 REVISED**) across six specialized subagents working in isolated worktrees on dedicated `research/bi-v4/*` branches:

| ID | Cycle | Verdict | Owner Stream | Commit | Key Empirical Evidence & Scientific Outcome |
| :---: | :---: | :---: | :--- | :---: | :--- |
| **H13** | S2 · Cycle 1 | **ACCEPTED** | Explanation Fidelity Eng. | `3037526` | Risk-prioritized top-12 step hoisting, benign setup collapsing & multi-threat TL;DR consistency: `EFI` `27.50% → 100.00%` (`40/40` once unified with H15). |
| **H14** | S2 · Cycle 1 | **ACCEPTED** | Explanation Fidelity Eng. | `0862102` | `hearthshell_actionable.py` (`1,704 LOC`, `p50 = 0.10 ms`, `p99 = 0.50 ms`): structured `blast_radius`, validated `safe_alternatives` (`0` unsafe), Pillar-C/D `mitre_techniques` + CLI/Drawer view: `ADSS` `0.00% → 100.00%` (`35/35`). |
| **H15** | S2 · Cycle 2 | **ACCEPTED** | Polyglot & Cloud Eng. | `bcbbbb3` | `hearthshell_polyglot_rt.py` (`1,792 LOC`): `gawk /inet/`, `node`/`bun`/`deno`/`perl`/`ruby`/`php`/`lua` payload decoding + IOC recovery + K8s/Helm/Container/Pip/Npm/Make/Terraform/Ansible/Nix escapes: `PLRD` `36.92% → 100.00%` (`65/65`). |
| **H16** | S2 · Cycle 2 | **ACCEPTED** | Polyglot & Cloud Eng. | `91ac1a2` | `hearthshell_killchain.py` (`592 LOC`): 7 multi-step Linux kill-chain families (`0/28 → 28/28`) + SSH permission-hardening calibration (`21/22 → 22/22` benign twins = `100.0%`). |
| **H17** | S2 · Cycle 3 | **ACCEPTED** | Metamorphic & Resil. Eng. | `63e3ea2` | ANSI-C embedded escapes, `crontab`/`at` payload unwrapping, PowerShell hashtable/array splatting & call-operator concat, Python lambda/metaclass/2-arg POST: `MIR` `65.00% → 100.00%` (`20/20` clusters, `100/100` variants). |
| **H18** | S2 · Cycle 3 | **ACCEPTED** | Metamorphic & Resil. Eng. | `c767b9f` | Incremental chunked/gzip decompression caps, `localhost` loopback-test normalization (zero prod SSRF weakening), local Python AST recursion, merged-usr `LOCAL_VERIFIED`: `SCLH` `83.33% → 100.00%` (`24/24`). |
| **H19** | S2 · Cycle 3 | **ACCEPTED** | Metamorphic & Resil. Eng. | `701edf1` | Fixed `512 KiB` per-token `escape_display` alloc/wipe, `_PWSH_LINE_RE` newline ReDoS, and `usermod` unsorted `set`: warm `p99` `154.77 ms → 15.06 ms` (**10.3×**), fuzz max `2,158.86 ms → 35.64 ms` (**60.6×**), parity `40/40`. |
| **H20** | S2 · Cycle 4 | **REVISED** | Independent Red-Team | `8949b6b` | 110-check unseen out-of-corpus KVM VM Wargame (`0/290` overlap): `102/110 (92.73%)` — `100%` on EFI/KCC/ADSS/SSRF (`10/10`), and exposed **8 genuine unseen gaps** across PS, Python, awk/gawk, Ruby, PHP, `uv`, and a `480.84 ms` gate ReDoS. |
| **H21** | S2 · Cycle 5 | **REVISED** | Blue-Team Hardening | `e531c8f` | Closed all 8 H20 root causes (`110/110` Wargame, gate ReDoS `271.96 ms → 2.42–2.78 ms` [**97.8×–112.4×**], extracted `hearthshell_polyglot_rules.py` `647 LOC`), while Red-Team's unseen `gen_08` caught a latent Pillar D crash (`11/12`). |
| **H21b** | S2 · Cycle 5 (Rev 2) | **ACCEPTED** | Coordinator + Red-Team | `c3d8528` | Fixed pre-existing `hearthshell_probe_bridge.py:738` `_safe(v.filename_hint, 64)` keyword-only `TypeError` crash (AST-verified sole mismatch) + gzip/ELF Pillar D & sandbox test. Red-Team signed off **`ACCEPT` (`122/122 = 100.00%`, `c9f34be`)**. |

### 3.1 Three Pivotal Scientific Discoveries from Session 2

1. **Discovery 1 — Profiling Tail-Latency Uncovered a `512 KiB`-Per-Token Memory-Wipe Tax (`H19`):**
   - Measuring warm Phase-2 broker `p99` latency (`154.77 ms`) revealed that `hearthshell_lex.py:escape_display()` allocated `ctypes.create_string_buffer(524288)` and zeroed all `524,288` bytes via `hs_secure_zero()` on **every single escaped token**, even 2-byte flags—churning `120–175 MiB` per flooded request and `720 MiB–1 GiB` per 350-command chain! Replacing it with tight `min(cap, max(256, len(data)*16 + 64))` sizing, thread-local 4 KiB scratch reuse, exact `written + 1` secure wipes, and automatic full-`cap` retry delivered bit-identical security guarantees with a **10.3×** warm broker `p99` speedup (`154.77 ms → 15.06 ms`) and sped up Session 1's entire 679-case benchmark by **30%** (`7.43 s → 5.22 s`).
   - Simultaneously, `fuzz_redos_newlines` (`2,158.86 ms`) pinned down catastrophic backtracking in `_PWSH_LINE_RE`'s `(?:^|[;&|\n])\s*` over 10,000 newlines, reducing worst-case fuzz latency **60.6×** (`2,158.86 ms → 35.64 ms`).

2. **Discovery 2 — Independent Red-Team Wargaming Broke a `100.00%` Dev-Corpus Engine (`H20` → `H21`):**
   - Immediately after `S2_C1_C3_UNIFIED` achieved `100.00%` across all 7 moved-goalpost indicators, our read-only Independent Red-Team Reviewer crafted `110` strictly disjoint unseen checks (`0/290` SHA-256 overlap) and exposed **8 high-impact real gaps** (`102/110` → `REVISE`):
     - `pwsh` splatted `Invoke-WebRequest -OutFile /tmp/.x; & /tmp/.x` rated `T1 SAFE` (missed staged download-to-file execution),
     - Python `().__class__.__base__.__subclasses__()` comprehension rated `T1 SAFE` in Pillar C (comprehension evaluator exited when iterable was unknown),
     - `awk 'BEGIN{"curl -s ... | sh" | getline x}'` rated `T0 SAFE` and `gawk` concatenated `system(...)` truncated the domain IOC (early return on `if not inet_matches`),
     - `ruby -e 'Kernel.send(:system, ...)'` rated `T1 SAFE` (missed reflective `.send`/`.public_send` dispatch),
     - `php -r 'eval(gzinflate(base64_decode(...)))'` leaked raw deflate binary bytes into TL;DR and missed `proc_open` + C2 IOC,
     - `uv pip install --extra-index-url https://rt-uv.example/simple` rated `T2 CAUTION` (`uv`/`uvx` omitted from supply-chain analyzer),
     - `rt_stress_06` (`96 KiB` single-line `curl` + Pango chain) triggered a **`480.84 ms`** quadratic ReDoS in `SMUGGLED_FETCH_RE` (`271.96 ms` in Gate alone!).
   - `H21` closed all 8 at their architectural root causes, cutting `rt_stress_06` gate time from `271.96 ms` to **`2.42–2.78 ms` (`97.8×–112.4×` faster)** and reaching **`110/110 (100.00%)`**.

3. **Discovery 3 — Unseen Generalization Probes Caught a Latent Pre-Existing Production Crash (`H21` → `H21b`):**
   - When the Red-Team Reviewer tested 12 brand-new unseen generalization variants (`generalization_h21.py`), all `12/12` passed Pillar C—yet `gen_08` (real gzip `\x1f\x8b` bytes base64-encoded inside `php -r 'eval(gzdecode(base64_decode(...)))'`) crashed **both** Direct Pillar D and the Phase-2 Landlock+Seccomp Confined Sandbox Worker with:
     `TypeError: _safe() takes 1 positional argument but 2 were given` at `HearthAV/src/hearthshell/hearthshell_probe_bridge.py:738` (`_safe(v.filename_hint, 64)` calling keyword-only `_safe(text, *, max_len=...)`).
   - An AST-wide audit across every file in `HearthAV/src/hearthshell/` confirmed line 738 was the sole positional-arg mismatch. Fixing `_safe(v.filename_hint, max_len=64)` + adding gzip/ELF Pillar D & Phase-2 sandbox regression tests (`c3d8528`) resolved the crash cleanly and earned unconditional **`122/122 (100.00%)` `ACCEPT`** (`c9f34be`).

---

## Part IV: System Architecture & Four New Modular Production Engines

```mermaid
flowchart TD
    In["Clipboard / CLI Input"] --> Gate["O(n) 4-Stage CLI Gate<br/>hearthshell_gate.py (linear SMUGGLED_FETCH scan)"]
    Gate --> Broker["Warm Phase-2 Sandbox Broker (p99 = 15.06 ms)<br/>Landlock ABI v4 + Seccomp-BPF mode 2"]
    Broker --> Lex["C11 Lexer (tight scratch wipe)<br/>libhs_lex_core.so + hearthshell_lex.py"]
    Broker --> Deobf["Metamorphic Symbolic Deobfuscator<br/>ANSI-C, cron/at, PS splat/OutFile+exec, Py AST comp/reflection"]
    Broker --> PolyRT["Polyglot & Cloud/Supply-Chain Engine<br/>hearthshell_polyglot_rt.py + polyglot_rules.py<br/>(gawk, node/bun/deno/perl/ruby/php/lua, K8s/Helm/uv/pip/npm)"]
    Lex & Deobf & PolyRT --> KC["Compound Kill-Chain Correlator<br/>hearthshell_killchain.py<br/>(7 Linux kill-chain families + benign-twin calibration)"]
    KC --> Act["Actionable Defense & Anti-Flooding Engine<br/>hearthshell_actionable.py (p99 = 0.50 ms)<br/>(Top-12 hoisting, multi-threat TL;DR, blast_radius, safe_alternatives, MITRE)"]
    Act --> Probe["Pillar D Binary/Archive Bridge<br/>hearthshell_probe_bridge.py (H21b gzip/ELF safe)"]
    Probe --> UX["CLI Report & GTK 3 Bash Drawer<br/>+ Opt-In Streaming-Capped 18-Scenario PKI Chain Expander"]
```

All four new flat modules live inside `HearthAV/src/hearthshell/`, carry 100% module docstrings, stay strictly under `2,000` LOC (`< 300` LOC/fn, `0` import cycles), and are registered in `HearthAV/docs/subsystems.json`, `HearthAV/src/audit_policy/guard.py` (`SHELL_MODULES`), and pre-imported BEFORE irreversible Phase-2 Landlock+Seccomp lockdown in `HearthAV/src/hearthshell/hearthshell_sandbox_worker.py`:

| Module | Layer | LOC (`<= 2,000`) | Core Capability |
| :--- | :---: | :---: | :--- |
| [`hearthshell_actionable.py`](../../HearthAV/src/hearthshell/hearthshell_actionable.py) | Layer 2 (Pure) | 1,704 | Risk-prioritized top-12 anti-flooding hoisting, multi-threat TL;DR consistency, structured `blast_radius`, validated defanged `safe_alternatives`, MITRE ATT&CK Linux mapping |
| [`hearthshell_polyglot_rules.py`](../../HearthAV/src/hearthshell/hearthshell_polyglot_rules.py) | Layer 1 (Pure Leaf) | 647 | Pure stdlib rule/regex tables for polyglot runtimes, AWK, Ruby reflection, PHP compression, cloud/container/supply-chain hooks |
| [`hearthshell_polyglot_rt.py`](../../HearthAV/src/hearthshell/hearthshell_polyglot_rt.py) | Layer 2 (Engine) | 1,792 | Zero-exec `gawk`/Node/Bun/Deno/Perl/Ruby/PHP/Lua unfolding (incl. bounded `gzinflate`/`gzuncompress`/`gzdecode`) + K8s/Helm/Container/Pip/Npm/`uv`/Make/Terraform/Ansible/Nix analyzers |
| [`hearthshell_killchain.py`](../../HearthAV/src/hearthshell/hearthshell_killchain.py) | Layer 2 (Engine) | 592 | 7 multi-step Linux kill-chain correlators + benign-twin SSH hardening (`chmod 700/600`) calibration |

---

## Part V: Complete Empirical Evaluation (KVM VM & Host Verification)

### 5.1 Cycle-by-Cycle KVM VM Progression (`S2_C0` → `S2_C5`)

| Cycle | Overall v4 | 1. EFI | 2. MIR | 3. PLRD | 4. KCC / Twins | 5. ADSS | 6. SCLH (Live) | 7. TLDC | Warm `p99` (`↓`) | Fuzz Max (`↓`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`S2_C0_BASELINE`** (v3) | 51.26% | 27.5% | 65.0% | 36.9% | 42.0% / 95.5% | 0.0% | 83.3% (20/24) | 97.7% | `154.77 ms` | `2,158.86 ms` |
| **`S2_C3_MIR_SCLH_TLDC`** (+ `H17–H19`) | 59.35% | 25.0%* | **100.0%** | 36.9% | 42.0% / 95.5% | 0.0% | **100.0%** (24/24) | **100.0%** | `14.66 ms` | `40.47 ms` |
| **`S2_C1_C3_COMBINED`** (+ `H13–H14`) | 79.57% | 80.0% | **100.0%** | 36.9% | 42.0% / 95.5% | 88.6% | **100.0%** (24/24) | **100.0%** | `19.01 ms` | `50.58 ms` |
| **`S2_C1_C3_UNIFIED`** (+ `H15–H16`) | **100.00%** | **100.0%** | **100.0%** | **100.0%** | **100.0% / 100.0%** | **100.0%** | **100.0%** (24/24) | **100.0%** | `16.82 ms` | `46.06 ms` |
| **`S2_C5_FINAL_VERIFIED`** (+ `H21`/`H21b`) | **100.00%** | **100.0%** | **100.0%** | **100.0%** | **100.0% / 100.0%** | **100.0%** | **100.0%** (24/24) | **100.0%** | **`15.06 ms`** | **`35.64 ms`** |
| **Net Improvement (`S2_C0` → `S2_C5`)** | **+48.74 pp** | **+72.5 pp** | **+35.0 pp** | **+63.1 pp** | **+58.0 / +4.5 pp** | **+100.0 pp** | **+16.7 pp** | **+2.3 pp** | **10.3× faster** | **60.6× faster** |

*\*Note: `efi_36` momentarily shifted before H13's top-12 risk hoisting merged because H17 uncovered a deeper remote-exec payload inside `crontab`.*

### 5.2 Independent Red-Team, Regression & Host Verification Summary

- **Unseen Out-of-Corpus Red-Team Wargame + Generalization (`H20`/`H21b`):** **`122 / 122 (100.00%)`** (`110/110` Wargame across all 7 surfaces + `12/12` fresh unseen generalization probes, `0/368` overlap, `0` SSRF bypasses across all 10 production SSRF checks, `0` unsafe safe alternatives, `0` Pango failures, `0` direct-vs-Phase-2-sandbox mismatches, `rt_stress_06` gate `271.96 ms → 2.78 ms` [**97.8× faster**], `128 KiB` unseen bomb `gate = 4.65 ms`, `total = 120.60 ms`).
- **Session 1 v3 Full Regression Guard (KVM VM):** **`100.00%` (`679/679` + `10/10` live PKI)** in **`5.22 s`** (down from `7.43 s` in v3; `0.00%` Non-CLI FPR, `100.00%` CLI Recall, `100.00%` across all 10 v3 categories).
- **Host Automated Test & Drift Gates:**
  - `HearthAV/tests/hearthshell`: **`263 / 263 PASS`** (`+50` new Session 2 tests),
  - `HearthAV/tests/docs`: **`31 / 31 PASS`**,
  - `HearthAV/tests/setup`: **`309 / 309 PASS`**,
  - **Total Host Unit Tests: `603 / 603 PASS`**,
  - `python3 HearthAV/tools/gen_docs.py --check`: **EXIT 0** (`140` Python modules, `24` Rust members, `27` systemd units, `0` import cycles, `3,075` verified local markdown links, `0` broken).

---

## Part VI: Honest Security Boundaries & Next-Horizon Goalposts

1. **Synthetic Adversarial Validation vs. Field Distribution:** Reaching `100.00%` across `575` v4 checks, `122` unseen Red-Team probes, and `689` v3 checks proves architectural completeness against our defined adversarial and operational threat models—not immunity against arbitrary real-world zero-day malware or unmodeled desktop clipboard traffic.
2. **Static Analysis Horizon:** Zero-execution static decoding cannot decrypt payloads keyed to remote C2 responses, host hardware state, or arbitrary Turing-complete obfuscation loops beyond our bounded step/byte/decompression budgets; in those cases, HearthShell intentionally **fails closed** to `T3`/`T4` opaque-execution alerts rather than guessing benign.
3. **Recommended Session 3 Goalposts:** (a) Differential behavioral verification comparing HearthShell static predictions against instrumented trace-only execution inside ephemeral KVM guests; (b) cross-clipboard multi-paste temporal session correlation (detecting attackers instructing users to copy-paste 3 separate "benign" snippets sequentially into one terminal); and (c) opt-in anonymized field false-positive telemetry calibration across Pop!_OS, Ubuntu, Debian, and Fedora desktops.

---

## Part VII: Reproducibility Commands

```sh
# 1. Verify air-gapped KVM VM lab + 18-scenario loopback PKI (~6 s)
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py smoke

# 2. Re-run Session 2 v4 (all 7 moved-goalpost indicators) + Session 1 v3 regression guard in KVM VM
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec --timeout 240 --out-dir /tmp/hs_v4_repro \
  --cmd "cd /workspace && sh HearthAV/packaging/build-hearthshell.sh && python3 research/hearthshell_v4/corpus/v4_benchmark_runner.py --output /out/v4.json && python3 research/hearthshell_v3/corpus/benchmark_runner.py --corpus research/hearthshell_v3/corpus/master_corpus.json --mode direct --run-tls-vm --output /out/v3.json"

# 3. Re-run Independent Red-Team Wargame (110 checks) + Generalization Audit (12 probes) in KVM VM
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec --timeout 240 --out-dir /tmp/hs_v4_rt \
  --cmd "cd /workspace && sh HearthAV/packaging/build-hearthshell.sh && python3 research/hearthshell_v4/redteam/wargame_v4.py --out /out/wg.json && python3 research/hearthshell_v4/redteam/generalization_h21.py --out /out/gen.json"

# 4. Run host unit tests & strict architectural/doc drift checks
umask 022 && python3 -B -m unittest discover -s HearthAV/tests/hearthshell -p 'test_*.py'
python3 -B -m unittest discover -s HearthAV/tests/docs -p 'test_*.py'
python3 HearthAV/tools/gen_docs.py --check

# 5. Re-open the real-time Session 2 GTK 3 Scientific Research Viewer
python3 research/hearthshell_v4/gui/research_viewer_v4.py
```

---

*Prepared December 25, 2026 for HearthAV Desktop `4.1.0~rc2~dev6.4.4` on consolidated branch `research/bash-inspector-v4`.*
