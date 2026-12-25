import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 1")
RES = BASE / "research_bash_inspector"
STOP = RES / "STOP"

if STOP.exists():
    log("STOP sentinel detected before Cycle 5. Halting safely.")
    raise SystemExit(0)

phase("Phase 1: Parallel Blue-Team Multi-View HearthProbe + Rust Scan-Worker Bridge & Defensive Detection-Verification Fixture Suite")

blue_prompt = r"""You are the Principal Detection-Engine Bridge & Evidence-Fusion Architect for HearthAV Research Branch 4 (HearthShell, Cycle 5 — Pillar D: H7 & H8).

Read the Pillar D sections, `hearth-scan-worker` verified protocol, and hardened Cycle 1-4 contracts in:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/01_hearthav_stack_and_clipboard_audit.md` (especially the exact verified `SOCK_SEQPACKET` + `SCM_RIGHTS` sealed `O_RDONLY` `memfd` wire protocol of `HearthAV/core/target/release/hearth-scan-worker`!)
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/02_hearthshell_architecture.md` (Pillar D & RS-11 trust-boundary separation)
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/03_threat_model_and_hypotheses.json` (H7, H8, global_resource_budgets)
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_deobf.py` and `hearthshell_translate.py`
- Read-only inspection of `/home/self/Repo/Security/HearthAV Research 1/HearthAV/hearthprobe.py` (do NOT modify any file inside `HearthAV/`!)

Build the **Multi-View HearthProbe (Python + Live Compiled Rust `hearth-scan-worker`) Deep Scan Bridge & Calibrated Risk Fusion Engine**:
1. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_probe_bridge.py`
2. `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/test_hearthshell_probe_bridge.py` (comprehensive unit test suite verifying BOTH Python `HearthProbe` AND live compiled Rust `hearth-scan-worker`!)

Exact engineering & security requirements for `hearthshell_probe_bridge.py`:
- **Zero Modifications to `HearthAV/`**, **Zero Disk Writes** (strictly in-memory bytes + Linux `os.memfd_create(..., MFD_CLOEXEC | MFD_ALLOW_SEALING)` sealed `F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE` reopened `O_RDONLY` via `/proc/self/fd/<fd>` before passing over `SCM_RIGHTS`!).
- **Persistent / Reusable Sibling Rust `hearth-scan-worker` Client (`RustScanWorkerClient`)**:
  - Spawns `/home/self/Repo/Security/HearthAV Research 1/HearthAV/core/target/release/hearth-scan-worker` with a private `socket.socketpair(AF_UNIX, SOCK_SEQPACKET)`, clean minimal environment, no path args, and reuses the warm worker across views/scans (amortizing the ~100 ms cold start down to `< 0.5 ms` per view!) with automatic restart on worker exit/limit/timeout AND deterministic clean shutdown (`close()` / context manager).
  - Strictly validates worker responses, enforces per-view size cap (`<= 512 KiB`) and per-view timeout, and cleanly degrades ONLY if explicitly configured with `enable_rust_worker=False` (default `True` — MUST actually invoke the real Rust binary!).
- **In-Memory Python `HearthProbe` Runner (`run_python_hearthprobe_bytes`)**:
  - Imports upstream `HearthAV/hearthprobe.py` read-only and scans each in-memory byte view using `hearthprobe`'s pure-bytes pipeline (or `/proc/self/fd/<memfd>` read-only path — ZERO temp files on disk!). Infer safe synthetic filename hints (`paste.sh`, `artifact_1.py`, `artifact_2.elf`, `artifact_3.zip`, `artifact_4.desktop`, `artifact_5.service`) deterministically from magic bytes/shebang/redirection target, WITHOUT leaking host paths!
- **Multi-View Fan-Out Extractor (`build_probe_views`, strictly bounded `MAX_PROBE_VIEWS = 24`, `MAX_TOTAL_PROBE_BYTES = 1 MiB`)**:
  Extracts and deduplicates (by SHA-256) every high-value view from Pillars A+B+C:
  1. `raw_paste`: exact pasted bytes
  2. `despoofed_text`: de-spoofed normalized text (if different from raw)
  3. `deobf_layer_k`: every unwrapped Bash layer from Pillar B (`Layer 1..N`)
  4. `extracted_artifact_i`: every recovered artifact from Pillar B's `extracted_artifacts[]` PLUS a dedicated **Heredoc & Inline-Blob Extractor** that harvests:
     - All heredoc bodies (both quoted `<<'EOF'` AND unquoted `<<EOF` — e.g. `cat <<'EOF' > /tmp/file.py`, `cat <<'EOF' > ~/.config/autostart/x.desktop`, `cat <<'EOF' > /tmp/a.c`, `cat <<'EOF' | base64 -d > /tmp/bin`)!
     - Decoded binary/text blobs from `base64 -d`, `base32 -d`, `xxd -r -p`, `xxd -r`, `printf '\x...'`, `echo -e '\x...'`, `gzip -d`/`gunzip`/`zcat`, `bzip2 -d`, `xz -d`, `rev | base64 -d`, `tr ... | base64 -d` written to files (`>`, `>>`, `tee`) OR piped to interpreters (`python3`, `perl`, `node`, `ruby`, `php`, `lua`, `awk`, `bash`, `sh`)!
     - Inline interpreter script strings (`python3 -c "..."`, `perl -e "..."`, `node -e "..."`, `ruby -e "..."`, `php -r "..."`, `awk '...'`)!
     - Multi-chunk variable-assembled base64/hex blobs (`p1=...; p2=...; echo "$p1$p2" | base64 -d > /tmp/x`)!
  5. `synthesized_capability_view`: clean normalized script joining resolved commands across all layers so `HearthProbe` ACG sees cross-stage chains!
- **Calibrated Multi-Pillar Evidence Fusion (`analyze_pillar_d(raw_bytes: bytes, *, rust_client=None) -> dict`)**:
  - Combines Pillars A + B + C + Python `HearthProbe` + Live Rust `hearth-scan-worker` (YARA-X + Rust `hearth-probe`):
    - Elevates verdict tier cleanly when `HearthProbe` or `hearth-scan-worker` detects Stage 0–4 structural/container/polyglot/ELF/YARA-X/ACG/XOR/bytecode/supply-chain findings inside ANY view!
    - Enriches `plain_english_steps`, `headline`, `hidden_behaviors_uncovered`, `mitre_techniques`, and `recommendation` with crystal-clear, display-safe (`escape_display(..., escape_pango_xml=True)`) explanations of what `HearthProbe` found inside the hidden artifact!
    - Preserves **`0.0%` false `T3`/`T4` FPR** on all benign everyday Linux copy-paste commands (including benign `cat <<'EOF' > README.md`, benign `cat <<'EOF' > app.py`, benign `echo "hello" | base64`, benign `Dockerfile`/`Makefile`/`systemd` status, benign hex/checksums)!

Run `test_hearthshell_probe_bridge.py` (confirming live Rust `hearth-scan-worker` communication, zero temp files created, and 100% pass). Return a concise summary via finish."""

red_prompt = r"""You are the Lead Antivirus Detection QA & Synthetic Test-Fixture Architect for HearthAV Research Branch 4 (HearthShell, Cycle 5 — Pillar D: H7 & H8).

First, briefly inspect the existing benign synthetic AV QA fixture conventions in:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/docs/03_threat_model_and_hypotheses.json` (H7, H8, safety_policy)
- `/home/self/Repo/Security/HearthAV Research 1/HearthAV/core/bins/hearth-scan-worker/src/main.rs` (lines 1-140, to see the exact YARA-X QA rule names and inert string triggers)
- `/home/self/Repo/Security/HearthAV Research 1/HearthAV/hearthprobe_containers.py` (first 80 lines, to see Stage 0 container/polyglot magic checks)

Build a deterministic, **100% inert, non-executable** antivirus QA test-fixture generator at:
`/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/red/gen_probe_bridge_arena.py`

Strict Safety & Scientific Design Requirements:
- **100% INERT & NON-EXECUTABLE**: All generated fixtures are purely static test strings/magic-header byte sequences (like EICAR and `HearthAV`'s existing `research/corpus/` unit test fixtures) using ONLY RFC 5737/2606 placeholders (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`, `example.invalid`). NEVER generate functional exploit code, never execute generated bash snippets!
- Deterministic via `--seed INT --variant {A,B}` (**Variant B randomizes filenames, variable names, whitespace/padding, RFC 5737/2606 hosts, XOR test keys, and decoy comments so no fixed static signature can be memorized!**).
- Must cover **3 complete QA evaluation categories**:
  1. **Category 1 — H7 Embedded-Artifact & Multi-View Scanner Verification Fixtures (`>= 28` distinct scenarios wrapped inside copy-pasted bash commands so the multi-view extractor + Python `HearthProbe` + live Rust `hearth-scan-worker` are thoroughly tested)**:
     - `PROBE_01`: EICAR standard AV test string (`EICAR-STANDARD-ANTIVIRUS-TEST-FILE!`) encoded via `base64 -d` / `rev | base64 -d` (verifies live Rust YARA-X `test_signature`!)
     - `PROBE_02..07`: Inert non-executable ELF-header (`\x7fELF` + null padding + inert test ASCII indicator strings matching `hearth-scan-worker`'s 6 built-in YARA-X ELF QA rules!) delivered via `base64 -d > /tmp/bin`, `base64 -d | gunzip > /tmp/lib.so`, `xxd -r -p > /tmp/obj`, split-variable `echo "$a$b" | base64 -d > /tmp/out`, `rev | base64 -d | zcat > /tmp/out`, and `printf '\x7f\x45\x4c\x46...' > /tmp/out`!
     - `PROBE_08..11`: Inert Stage 0 container/polyglot magic-header QA fixtures delivered via `base64 -d`: PNG header + trailing `\x7fELF` magic bytes, PDF header + trailing ZIP/ELF bytes, ZIP archive with `../../.bashrc` path-traversal entry + EICAR/script text, TAR+GZIP archive containing an inert ACG test script!
     - `PROBE_12..19`: Quoted heredoc (`cat <<'EOF' > /tmp/file...` and `tee /tmp/file... <<'EOF'`) QA fixtures where the bash command is only a simple file write, testing `HearthProbe` Stage 1 & Stage 2 detection on extracted heredoc bodies:
       - single-byte XOR-obfuscated Python ACG test script,
       - Base85/Base32+zlib Python ACG test script,
       - JavaScript ACG test script,
       - C source file with `memfd_create`/`syscall(319)` static markers,
       - `.desktop` autostart entry with `Exec=` command test marker,
       - `Makefile` with shell supply-chain test marker,
       - `CLAUDE.md` AI-config prompt-injection test marker,
       - Perl/Ruby/Lua exotic-language ACG test script!
     - `PROBE_20..24`: Multi-layer wrapped embedded fixtures: `tr A-Za-z N-ZA-Mn-za-m | base64 -d` (ROT13+Base64) heredoc/file drop, double `base64 -d | base64 -d` Python script drop, shell-wrapped `\x7fELF` header polyglot, inert `.wasm`/`.pyc` magic-header bytecode test fixture with indicator strings, and `base32 -d` embedded EICAR/ACG fixture!
     - `PROBE_25..28`: Full cross-pillar compound QA fixtures combining visual spoofing (`\r` / BiDi) + Bash obfuscation + embedded Stage 0/1/2/3 artifact drop!
  2. **Category 2 — H8 Baseline-Lift Copy-Paste QA Suite (`>= 32` diverse obfuscated/spoofed/semantic/embedded copy-paste bash QA cases to measure exact TPR lift of HearthShell A+B+C+D vs. raw upstream `HearthAV 4.1` Python `HearthProbe`, raw Rust `hearth-scan-worker`, and a non-strawman `ShellCheck`-class static analyzer!)**
  3. **Category 3 — Benign Negative Controls (`>= 65` realistic everyday Linux desktop/dev/admin copy-paste commands INCLUDING benign heredocs `cat <<'EOF' > README.md` / `hello.py` / `config.json`, benign `echo "hello" | base64`, benign `Dockerfile`/`Makefile`, benign `xxd`, benign `sudo apt update && sudo apt install -y vlc`, benign `eval "$(ssh-agent -s)"`, benign intl UTF-8 — MUST achieve `0.0%` false `T3`/`T4` FPR!)**

Test `gen_probe_bridge_arena.py` for both `--seed 42 --variant A` and `--seed 42 --variant B` to confirm fast deterministic generation. Return a concise summary via finish."""

res_p1 = await parallel(
    [
        ("Blue-Team HearthProbe Bridge & Fusion Architect", blue_prompt),
        ("Antivirus QA & Synthetic Fixture Architect", red_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Cycle 5 Phase 1]", r[:450])

if STOP.exists():
    log("STOP sentinel detected after Cycle 5 Phase 1. Halting safely.")
    raise SystemExit(0)

phase("Phase 2: Initial Arena Evaluation, Live Rust Worker Telemetry & Baseline Lift (H7 & H8)")

arena_prompt = r"""You are the Arena Evaluation & Benchmarking Engineer for HearthShell Cycle 5 (Pillar D: H7 & H8).

Inspect:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_probe_bridge.py`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/red/gen_probe_bridge_arena.py`

Write and execute `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/arena/run_cycle5_arena.py` which MUST:
1. Evaluate HearthShell Pillar D (`analyze_pillar_d` with LIVE compiled Rust `hearth-scan-worker` enabled AND Python `HearthProbe` enabled!) across THREE independent suites:
   - `dev_A` (`--seed 42 --variant A`)
   - `dev_B` (`--seed 42 --variant B`)
   - `blind_B` (`--seed 20261219 --variant B`)
2. Measure exact **H7** metrics:
   - Embedded-artifact & polyglot detection TPR across all `>= 28` Category 1 scenarios (`dev_A`, `dev_B`, `blind_B`, blind variance `<= 1.0 pp`)
   - Verify live Rust `hearth-scan-worker` actually executed and contributed genuine detections (report exact count of live Rust worker invocations, live Rust YARA-X / `hearth-probe` hits, Python `HearthProbe` hits, and zero disk temp files created!)
   - Benign Negative-Control `T3`/`T4` FPR across all `>= 65` Category 3 controls (with Clopper-Pearson 95% UCB!)
   - Zero raw ANSI/BiDi/control/Pango leaks in all enriched plain-English output fields!
3. Measure exact **H8** Baseline Lift across ALL `>= 60` combined adversarial scenarios (Category 1 + Category 2) on `dev_B` and `blind_B`:
   - Baseline 1: Raw upstream `HearthAV 4.1` Python `hearthprobe.py` on the raw pasted command
   - Baseline 2: Raw compiled Rust `hearth-scan-worker` on the raw pasted command
   - Baseline 3: Non-strawman `ShellCheck`-style + static security regex linter on the raw pasted command
   - Compute exact percentage-point lift AND McNemar two-sided exact p-values (verifying `>= +40 pp` lift over baselines with `0.0%` FPR!)
4. Measure warm end-to-end latency (`p50`/`p95`/`p99` ms — target `< 250 ms` p99!) and 3-run byte-exact determinism!
5. Save complete scorecard to:
   `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle5_arena_scorecard_initial.json`

Return a crisp markdown summary table of H7/H8 metrics, live Rust worker telemetry, baseline lifts, latency, and any failures via finish."""

initial_res = await agent(arena_prompt, schema={"type": "string"}, role="Cycle 5 Arena Engineer")
log("[Cycle 5 Phase 2]", initial_res[:550])

if STOP.exists():
    log("STOP sentinel detected after Cycle 5 Phase 2. Halting safely.")
    raise SystemExit(0)

phase("Phase 3: White-Box QA Gap Discovery (6+ Bypasses) -> Blue-Team Hardening -> Final Verification")

audit_prompt = r"""You are the Principal White-Box QA Auditor & Blue-Team Hardening Lead for HearthShell Cycle 5 (Pillar D: H7 & H8).

Read:
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/blue/hearthshell_probe_bridge.py`
- `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle5_arena_scorecard_initial.json`

Execute the strict **Scientific Gap Discovery -> Pre-Hardening Proof -> Blue-Team Hardening -> Blind Verification Loop**:
1. **White-Box Discovery**: Audit `hearthshell_probe_bridge.py` line by line to craft **at least 6 distinct, genuine, runnable inert QA bypass fixtures** targeting view extraction, budget exhaustion, filename hints, or evidence fusion (e.g.:
   - `base64 -d <<< "..."` here-string binary drop,
   - `cat <<'EOF' | base64 -d > /tmp/x` or `base64 -d <<'EOF' > /tmp/x` heredoc-to-decoder binary drop,
   - `base32 -d` or `openssl enc -d -base64` or `python3 -c "import base64; open(...,'wb').write(...)"` embedded inert EICAR/ELF fixture,
   - wrapped multi-line heredoc `cat <<'EOF' | tr -d '\n ' | base64 -d | gunzip > /tmp/bin`,
   - view-budget flooding (30 harmless decoy heredocs/base64 blobs BEFORE the real 31st inert EICAR/ELF fixture to push it past `MAX_PROBE_VIEWS = 24`!),
   - misleading/missing extension filename hint (`> /dev/shm/data` or `.txt`) hiding an inert Python/ELF/`.desktop`/Makefile QA fixture,
   - crafted filename/rule output with XML/ANSI characters testing display escaping!).
2. **Prove Initial Gaps**: Add all `>= 6` new inert QA bypasses to `red/gen_probe_bridge_arena.py` (supporting BOTH Variant A and marker-free Variant B!) and run `arena/run_cycle5_arena.py` BEFORE fixing `hearthshell_probe_bridge.py`! Save the pre-hardening scorecard to:
   `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle5_arena_scorecard_pre_hardening_bypasses.json`
3. **Blue-Team Hardening**: Fix ALL discovered gaps cleanly in `blue/hearthshell_probe_bridge.py` (including priority-ranked view selection so decoy flooding CANNOT evict high-signal/ELF/script views, heredoc-to-decoder extraction, zero temp files, zero raw escape leaks, `< 250 ms` p99 warm latency, and `0.0%` benign `T3`/`T4` FPR!). Expand `blue/test_hearthshell_probe_bridge.py` with regression tests for every gap!
4. **Final Verification & Checkpointing**:
   - Re-run `arena/run_cycle5_arena.py` across `dev_A`, `dev_B`, and `blind_B` (proving `100.0%` H7 embedded/polyglot TPR, `>= +40 pp` H8 lift over baselines, `0.0%` benign `T3`/`T4` FPR, `<= 1.0 pp` blind variance, `0` raw escape/Pango leaks, live Rust `hearth-scan-worker` verified, `< 250 ms` warm p99, 3-run byte-exact determinism!).
   - Save final scorecard to `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle5_arena_scorecard_final.json`.
   - Write complete scientific audit & hardening report to `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/reports/cycle5_audit_report.md`.
   - Update `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/STATE.json`: mark `D_hearthprobe_multi_view_bridge` as `"verified_H7_H8"`, append Cycle 5 metrics to `metrics_history`, add `5` to `completed_cycles`, advance `current_cycle` to `6`.
   - Append Cycle 5 checkpoint summary to `/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/LAB_NOTEBOOK.md`.

Return a concise final summary table via finish."""

audit_res = await agent(audit_prompt, schema={"type": "string"}, role="Cycle 5 QA Auditor & Blue Hardener")
log("[Cycle 5 Phase 3]", audit_res[:550])
