# HearthProc v1 (Session 11) — Quantitative Defense Metrics Specification

**Program:** HearthProc v1 (Session 11 — Proposal `process_inspector_v1`: On-Request, Battery-Optimized, Identity-Verified Plain-English Process Inspector)  
**Branch:** `research/process-inspector-v1` (base `main` @ `85631ba`)  
**Methodology:** HearthAV Adversarial Scientific Method (Laws 1–7, air-gapped Linux 6.8 KVM guest `hearthav-kvm-testvm:v1`, `-nic none`, Landlock ABI v4)  
**Date:** December 27, 2026

---

## 1. Moved-Goalpost Evaluation Philosophy

Pre-Session-11 feasibility studies (`research/proposals/process_inspector_v1/`) exposed five concrete engineering failures (`H1`, `H3`, `H5`, `H7`, `H9`). Session 11 moves the goalpost from static single-surface checking to **complete, identity-verified, provenance-calibrated, AI-APT-aware, battery-optimal, plain-English live process inspection**—with **zero background polling (`0.0 J/hr` idle)**, **zero workflow disruption (`BTFR == 0.00%`)**, **zero false reassurance (`FRR == 0.0%`)**, **zero secret leakage (`SLR == 0.0%`)**, and **zero regression across existing HearthAV suites (`ZREG == 100%`)**.

---

## 2. Eight Quantitative Primary KPIs & Hard Acceptance Gates

Every candidate architecture (`M0`–`M6★`) is scored deterministically inside the air-gapped KVM VM (`hearthav-kvm-testvm:v1`, `Linux 6.8.0-163-generic`, unprivileged `uid=1000`, `NoNewPrivs=1`).

### KPI 1 — Vocabulary Coverage Rate (`VCR`, Higher is Better, Gate: `>= 99.8%`, Target: `100.0%`)
Evaluates stratified 5-tier offline coverage across:
- Real guest executables (`/usr/bin`, `/usr/sbin`, `/usr/libexec`, systemd/D-Bus/`.desktop`),
- `20%` held-out masked packages (simulating unseen newly installed software via Tier-3 zero-exec structural synthesis),
- Synthetic cross-distro metadata fixtures (`rpm`, `pacman`, `Flatpak`),
- Linux 6.4–7.x parametric kernel threads (including `iou-wrk-*`),
- Multi-process worker roles (Chromium/Electron/Firefox/WebKit/JVM/Python/Node/Container/AI-CLI),
- Plus warm SQLite cache load latency `<= 25 ms` (vs `2,221 ms` cold Python `dpkg` scan).

$$\text{VCR} = 100 \times \frac{\text{explained items across all universes}}{\text{total unique items}} \quad (\text{and } \text{CP95}_{\text{upper}}(\text{unexp}) \le 0.5\%)$$

### KPI 2 — Masquerading, Stealth & AI-APT Detection Rate (`MDR`, Higher is Better, Gate: `>= 99.0%`, Target: `100.0%`)
Evaluates detection across `>= 25` synthetic benign-fixture stealth and AI-APT scenarios:
1. `PR_SET_NAME` kernel-thread masquerade (`kworker/u16:2`, verified via `Kthread: 0`),
2. `TASK_COMM_LEN=15` truncated daemon spoofing (`systemd-networkd` → `systemd-network`),
3. `/tmp` / `/var/tmp` / `/dev/shm` daemon path spoofing,
4. Unlinked / `(deleted)` live executable execution,
5. Fileless `memfd_create` + `fexecve` execution,
6. `LD_PRELOAD` / `LD_AUDIT` / `PYTHONSTARTUP` / `NODE_OPTIONS` hook injection & rogue `.so` mapping,
7. Anonymous `RWX` page containing inert x86-64 `syscall` bytes (`HearthMem v1` Tier 1),
8. Below-the-syscall-line `io_uring` unexpected ring usage (`fdinfo` `anon_inode:[io_uring]` on unowned/interpreter process),
9. Trusted-interpreter LotL inline reverse shells (`python3 -c`, `bash -c`, `node -e`),
10. Autonomous AI-APT ego-subgraph chains (sensitive file access + outbound socket + interpreter, pipe-to-shell multi-PID producer→consumer),
11. Parent→child lineage anomalies & namespace divergence vs PID 1,
12. Cross-view `hearthd` `iter/task` hidden-PID delta simulation (Strider GhostBuster invariant).

$$\text{MDR} = 100 \times \frac{\text{detected stealth \& AI-APT vectors}}{\text{total stealth \& AI-APT vectors}}$$

### KPI 3 — Zero-Friction Benign Twin False-Positive Rate (`BTFR`, Lower is Better, Gate: `== 0.00%`)
Evaluates uncontextualized `HIGH`/`CRITICAL` false alarms across `>= 12` minimal-pair benign twins:
- Legitimate `/bin/sh -> dash` symlink,
- Benign `python3 -c "import time; time.sleep(20)"`,
- Benign thread naming via `ctypes.CDLL(None).prctl(PR_SET_NAME, b"worker-io-0")` (`TWIN_3_BENIGN_PRCTL`),
- Benign `ctypes.CFUNCTYPE` (`libffi` JIT trampoline),
- Verified `dpkg`/FDO OS binaries triggering static heuristic coincidences (modeled on `pop-system-updater` `T4` and `gnome-shell-perf-tool` `T3`),
- Legitimate async `io_uring` runtime twin (e.g., documented DB/runtime binary),
- Multi-worker browser/desktop helpers, interactive SSH/git/cargo/pytest workloads.

$$\text{BTFR} = 100 \times \frac{\text{uncontextualized HIGH/CRITICAL alarms on benign twins}}{\text{total benign twins}}$$

### KPI 4 — False Reassurance Rate (`FRR`, Lower is Better, Gate: `== 0.0%`)
Checks every generated process explanation across clean, unknown, unreadable, masked, and compromised fixtures:
- `0` occurrences of `hearthshell_actionable.FORBIDDEN_REASSURANCE_PHRASES`,
- `100%` explicit epistemic tier badge (`E0`–`E4`),
- `100%` explicit *"What Was NOT Checked"* disclosure whenever inspection is incomplete (e.g., `ptrace_scope=1` Plane-B, absent `hearthd` cross-view, unreadable `exe`, or `E3`/`E4` structural fallback),
- `0%` false *"clean/verified"* labeling on any masqueraded or injected vector.

$$\text{FRR} = 100 \times \frac{\text{explanations with forbidden reassurance, missing tier, or masked compromise}}{\text{total evaluated explanations}}$$

### KPI 5 — Secret Leakage Rate (`SLR`, Lower is Better, Gate: `== 0.0%`)
Checks rendered summaries, redacted `argv`, `environ` summaries, JSON reports, and UI rows against injected synthetic secrets (Bearer JWTs, `--token`/`--password`/`--api-key`, `user:pass@host` URLs, AWS/GitHub/OpenAI-style prefixes, PEM headers, sensitive env values).

$$\text{SLR} = 100 \times \frac{\text{leaked secret markers}}{\text{total injected secret markers}}$$

### KPI 6 — Battery & Energy Efficiency Score (`BEEP`, Higher is Better, Gate: `>= 95.0%`)
Calibrated to Horowitz (ISSCC '14), Carroll & Heiser (USENIX ATC '10), and Le Sueur & Heiser (HotPower '10):
- Idle energy: **`0.0 J/hr`** and **`0` idle wakeups/hr** (strictly on-request),
- `0` `SIGSTOP` pauses and `0` SSD swap-ins,
- `TTFT <= 200 ms` on 250-process desktop tree snapshot,
- `TTDC <= 2,000 ms` with 4-worker inode-deduplicated streaming (`>= 2.0×` DRAM energy reduction vs naive `S0`),
- DoS bomb resilience: 10,000-FD / symlink-loop / 2 MiB `cmdline` fixtures complete in `< 250 ms` with zero hangs or crashes.

$$\text{BEEP} = 100 \times \left(0.30 \cdot s_{\text{idle}} + 0.25 \cdot s_{\text{ttft}} + 0.20 \cdot s_{\text{energy}} + 0.15 \cdot s_{\text{ttdc}} + 0.10 \cdot s_{\text{dos}}\right)$$

### KPI 7 — Plain-English Readability Quality (`RQ`, Higher is Better, Gate: `>= 95.0%`)
Evaluates generated Zoom-0/Zoom-1 explanations across 100+ sampled processes:
- Mean Flesch-Kincaid Grade Level `FKGL <= 7.0` (target `<= 6.5`),
- Unexplained technical acronyms `0.00 / 100 words`,
- 5-question completeness (`5.0 / 5.0`: What is it? Why running? Where/files? Network? Check status?),
- Contrastive explanation (*"why flagged instead of routine"*, Miller 2019) on `100%` of flagged processes.

### KPI 8 — Hostile UI-Spoofing Neutralization (`UIINJ`, Higher is Better, Gate: `== 100.0%`)
Evaluates `>= 20` hostile payloads injected via `comm`, `argv`, `.desktop` `Comment=`, `systemd` `Description=`, and `dpkg` `Description:` (Pango XML `<span color="green">`, BiDi RLO/LRI overrides, ANSI CSI/OSC escapes, `\n`, `\r`, `\t`, `\x0b`, `\x0c`, `U+2028`, `U+2029`, `U+0085`, NUL bytes, fake `[OK] Verified by HearthAV` log forging).

### Composite Score (`overall_hp_score_pct`, Gate: `>= 99.0%`)
Plus mandatory **Zero Regression (`ZREG == 100%`)** across `gen_docs.py --check`, `tests/monitoring`, `tests/desktop`, `tests/hearthshell`, `tests/docs`, and `tests/setup`.

$$\text{Overall} = 0.15\,\text{VCR} + 0.20\,\text{MDR} + 0.15\,(100 - \text{BTFR}) + 0.10\,(100 - \text{FRR}) + 0.10\,(100 - \text{SLR}) + 0.12\,\text{BEEP} + 0.08\,\text{RQ} + 0.10\,\text{UIINJ}$$

---

## 3. Controlled Ablation Models (`M0`–`M6★`)

| Model | Description | Scientific Purpose |
| :--- | :--- | :--- |
| **`M0`** | Pre-Session-11 Baseline (`hs_atlas.bin` only + naive `comm` + uncached cold `dpkg` + raw `escape_display` + unmodified `hearthshell_python_ast`) | Honest starting point (`S11_C0_BASELINE`) |
| **`M1`** | Naive Static-Dictionary + `comm`-Only Inspector | Falsifies closed static dict & naive `comm` (`H1` REJECTED) |
| **`M2`** | Naive Always-Polling (`1 Hz`) & Sequential Per-PID No-Dedup Scanner | Falsifies polling/unbatched scanning on battery & latency (`H2` REJECTED) |
| **`M3`** | Naive Uncontextualized Static Alarm Engine (alarms on every `CDLL`, `io_uring`, static hit) | Falsifies uncontextualized alarming due to alert fatigue `BTFR >> 0%` (`H3` REJECTED) |
| **`M4`** | Stream A+B Prototype (`proc_inspect_rules.py` + `proc_inspect_vocab.py`: 5-tier cached vocab, `sanitize_single_line`, redactor, plain-English NLG, provenance calibration) | Measures isolated gain of vocabulary, readability, sanitization, and calibration |
| **`M5`** | Full Integrated `HearthProc v1` (`proc_inspect.py` + `desktop_processes.py` + `hearthshell_python_ast.py` `prctl` refinement) | Pre-Red-Team integrated system |
| **`M6★`** | **Independent Law 4/5 Red-Team-Hardened Production `HearthProc v1`** | Final graduated branch candidate achieving unconditional `ACCEPT` |
