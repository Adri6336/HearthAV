# HearthAV Scientific Research Methodology & Toolkit Guide

**Purpose:** A practical, permanent handbook explaining **how to conduct rigorous adversarial security research in HearthAV**, **how to operate every preserved tool** (hardware KVM VM lab, loopback PKI harness, live GTK 3 research viewer, atomic state tracker, corpus/Red-Team frameworks, and documentation/modularity gates), and **how to launch and graduate future research sessions (`Session N`)**.  
**Audience:** Security researchers, maintainers, and AI coding agents executing multi-agent R&D programs on HearthAV.  
**Last Updated:** December 25, 2026 (codifying lessons proven across HearthShell Sessions 1 & 2, `H1`–`H21b`).

---

## 1. The HearthAV Adversarial Scientific Method

Security engineering easily degrades into confirmation bias: writing a feature, testing it on examples you invented while writing it, and declaring victory. HearthAV's R&D methodology prevents that failure mode through **seven non-negotiable scientific laws**:

### Law 1 — Falsifiable Hypotheses Before Code (`H_n` + `H0`)
Never start editing production code with a vague goal like "improve detection." Every engineering intervention MUST first be recorded in `hypotheses.json` with:
- **Problem:** Concrete baseline failure with measured KVM VM numbers.
- **Hypothesis (`H_n`):** Specific mechanism and quantitative predicted improvement.
- **Null Hypothesis (`H0`):** Explicit failure mode that would falsify `H_n` (e.g., *"Strict line-local filtering will leave residual FPs on non-shell code or drop broken-paste recall"*).
- **Acceptance Criteria:** Exact numerical gates (e.g., `FPR <= 1.0% AND Recall >= 99.5% AND p99 <= 60 ms AND 0 regressions on prior suite AND gen_docs.py --check EXIT 0`).

### Law 2 — Embrace `REJECTED` and `REVISED` Verdicts
A research program with zero rejected or revised hypotheses is almost certainly testing weak hypotheses.
- **Example (`H1` REJECTED):** Tightening `looks_like_bash()` regexes empirically failed in the KVM VM (`7.93%` FPR, `93.98%` recall, 4 broken unit tests). Recording `REJECTED` preserved the proof of *why* a dedicated 4-stage structural gate (`H2`→`H2c`) was required.
- **Example (`H2`/`H2b`/`H11`/`H20`/`H21` REVISED):** Every time an Independent Red-Team audit exposed real unseen bypasses, ReDoS bugs, or production crashes, we marked the parent hypothesis `REVISED` and opened a dedicated root-cause successor (`H2b`, `H2c`, `H12`, `H21`, `H21b`).

### Law 3 — Move the Goalpost Once a Benchmark Saturates
When an engine hits `100.00%` on a benchmark, **stop optimizing that benchmark** and ask: *What qualitatively harder dimension of real-world defense have we NOT measured yet?*
- Session 1 (`v3`) mastered **static gate accuracy, vocabulary breadth, polyglot Bash/PS/Python decoding, and TLS/PKI judgment** (`73.17% → 100.00%`).
- Session 2 (`v4`) moved the goalpost to **Explanation Fidelity under step-flooding (`EFI`), Metamorphic Invariance (`MIR`), Polyglot/Cloud/Supply-Chain depth (`PLRD`), Compound Kill-Chains & Benign Twins (`KCC/BTS`), Actionable Blast-Radius & Safe Alternatives (`ADSS`), Hostile Live PKI/Local Context (`SCLH`), and Warm Broker `p99 <= 60 ms` + 200-probe Fuzzing (`TLDC`)**—where the exact same `100%` v3 engine dropped immediately to **`51.26%`**, revealing real production bottlenecks (`512 KiB`-per-token wipe, `2.16 s` newline ReDoS, `gawk /inet/` `T0` miss, buried threats past step 12).

### Law 4 — Strict Read-Only Independent Red-Team Separation
The agent (or engineer) writing production code **cannot** be the final judge of its security.
- Spawn a dedicated **Independent Red-Team Reviewer** on its own branch (`research/<prog>/redteam-*`) with **strict read-only authority over `HearthAV/src/`, `HearthAV/tools/`, and `HearthAV/tests/`**.
- Enforce programmatic **SHA-256 disjointness** (`0` overlap between Red-Team probes and dev corpora).
- Require an explicit **`ACCEPT` / `REVISE` / `REJECT`** verdict based on KVM VM execution across both Direct mode and Phase-2 Landlock+Seccomp confinement.

### Law 5 — Root-Cause Generalization Audits After Blue-Team Fixes
After Blue-Team fixes Red-Team findings (`110/110`), the Red-Team MUST NOT simply re-run the same checklist and sign off. It MUST author **10–12 brand-new unseen generalization variants** probing the same bug classes via different syntax/tools/encodings.
- *Why this law pays off:* In Session 2, `H21` hit `110/110` on the Wargame, yet Red-Team's brand-new `gen_08` (real gzip bytes base64-encoded inside PHP) uncovered a pre-existing production `TypeError` crash in `hearthshell_probe_bridge.py:738` that crashed BOTH Pillar D and the Phase-2 sandbox worker (`H21b`)!

### Law 6 — Minimal-Pair Benign Twins & ReDoS/Latency Budgets Are First-Class Security Metrics
Every new detection engine MUST be paired against **minimal-pair benign twins** (e.g., `chmod 700 ~/.ssh && chmod 600 ~/.ssh/config` vs. `chmod 777 ~/.ssh`; `helm template app ./chart` vs. `helm template --post-renderer /tmp/x`; `node -e` printing base64 `"hello"` vs. decoding `curl | sh`) AND **96–256 KiB adversarial parser-bomb stress tests** (`< 250 ms` hard ceiling).

### Law 7 — Honest Scope & Zero Execution
- All test corpora use **100% benign synthetic fixtures** (RFC 2606 `*.example` domains, RFC 5737 TEST-NET IPs `198.51.100.x`/`203.0.113.x`/`192.0.2.x`, mock keys).
- Never execute untrusted payloads on the host or inside analyzers.
- Never conflate synthetic/adversarial VM benchmark `100%` scores with real-world wild malware detection guarantees.

---

## 2. Multi-Agent Git Branch & Worktree Orchestration

Every research program uses a disciplined two-tier git topology so **any individual hypothesis or stream can be cleanly reverted** without losing unrelated work and **`main` is never touched until explicit human approval**:

```text
main (untouched)
 └── research/<program-name>                     # Integration branch (e.g., research/bash-inspector-v4)
      ├── research/<short>/corpus-metrics        # Subagent 1: Corpus, harness & C0 baseline
      ├── research/<short>/stream-a              # Subagent 2: Non-overlapping module ownership A
      ├── research/<short>/stream-b              # Subagent 3: Non-overlapping module ownership B
      ├── research/<short>/stream-c              # Subagent 4: Non-overlapping module ownership C
      ├── research/<short>/redteam               # Subagent 5: Read-only independent Red-Team audits
      └── research/<short>/blue-hardening        # Subagent 6: Root-cause remediation of Red-Team findings
```

### Operational Rules for Multi-Agent Branches
1. **Isolated Worktrees (`Workspace: "share"`):** Give every concurrent subagent its own shared git worktree so builds, edits, and tests never race on the working tree.
2. **Strict File-Ownership Partitioning:** Before launching parallel engineering subagents, assign disjoint module ownership (e.g., new pure Layer-1/2 files per subagent + minimal coordinator hooks). This resulted in **zero source-code merge conflicts** across 3 parallel subagents in Session 2.
3. **Atomic Commits Per Hypothesis:** Each subagent commits one hypothesis per commit (e.g., `H13` commit, then `H14` commit).
4. **Always Merge with `--no-ff`:** Merge subagent branches back into `research/<program>` using `git merge --no-ff <branch>`. Record the merge SHA in `FINAL_REPORT.md` so any stream can be cleanly reverted via `git revert -m 1 <merge_sha>`.
5. **Safe Single-Branch Consolidation (When Publishing):**
   - Verify strict ancestry for every branch before deleting: `git merge-base --is-ancestor <branch> HEAD`.
   - Remove only the session's temporary worktrees (`git worktree remove --force <path> && git worktree prune`).
   - Delete only verified merged pointers using safe `-d` (`git branch -d <branch>` — never `-D` blindly!).
   - Push ONLY the research branch (`git push -u origin research/<program>`) and confirm `origin/main` SHA is unchanged via `git ls-remote --heads origin`.

---

## 3. Using the Preserved Hardware-Isolated KVM VM Lab

Located at [`HearthAV/tests/vm/hearthshell_vm_lab/`](../HearthAV/tests/vm/hearthshell_vm_lab/README.md), this permanent lab runs all security experiments inside an **ephemeral, air-gapped Linux 6.8 KVM guest** with zero host `sudo` required.

### Security & Isolation Guarantees
- **Container:** Docker `--network none --device /dev/kvm --cap-drop ALL --security-opt no-new-privileges`.
- **Hypervisor:** QEMU x86-64 `-accel kvm -cpu host -nic none -no-reboot` (fails closed if `/dev/kvm` is unavailable—no silent software fallback).
- **Guest OS:** Ubuntu 24.04 Noble kernel `Linux 6.8.0-163-generic` with native **Landlock ABI v4** and **Seccomp-BPF mode 2**, running as unprivileged `uid=1000` (`tester`, `NoNewPrivs=1`).
- **Storage:** Immutable `423 MB` read-only `ext4` rootfs + RAM `tmpfs` overlay (wipes clean on every ~1.0 s boot). Host workspace subtrees listed in `DEFAULT_PACK_ROOTS` are packed into a read-only tarball extracted to `/workspace`; outputs written to `/out` are copied back to `--out-dir`.

### Core VM Lab Commands

```sh
# 1. Verify KVM isolation, Landlock v4, ephemeral reset, and all 18 loopback PKI scenarios (~6 s)
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py smoke

# 2. Rebuild the reusable Docker VM image (only needed if Dockerfile or base packages change)
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py build

# 3. Execute any command/benchmark inside a fresh ephemeral air-gapped KVM guest
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec \
  --timeout 240 \
  --out-dir /tmp/vm_out \
  --cmd "cd /workspace && sh HearthAV/packaging/build-hearthshell.sh && python3 <your_script.py> --output /out/result.json"
```

### Extending the VM Lab for Future Programs
1. **Packing New Research Folders:** Add `"research/<your_new_program>"` to `DEFAULT_PACK_ROOTS` in [`vm_runner.py`](../HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py) AND add an explicit entry to `allowlisted_research_refs` in [`HearthAV/docs/subsystems.json`](../HearthAV/docs/subsystems.json) (so `gen_docs.py --check` stays exit `0`).
2. **Adding New Live Loopback TLS/HTTP Scenarios:** Extend `LocalTLSTestLab` in [`HearthAV/tests/vm/hearthshell_vm_lab/tls_test_pki.py`](../HearthAV/tests/vm/hearthshell_vm_lab/tls_test_pki.py) (currently 18 scenarios). Always preserve existing scenarios 100% and verify `vm_runner.py smoke` passes afterward. Never weaken production SSRF defaults (`_allow_loopback_test=False`).

---

## 4. Using the Live Atomic Tracker & Real-Time GTK 3 Research Viewer

Every HearthAV scientific program includes a real-time GTK 3 dashboard so humans can watch hypotheses, KVM VM benchmarks, subagent branches, and `ACCEPTED` / `REJECTED` / `REVISED` verdicts live.

### State Architecture (`research/<program>/state/`)
Four JSON/JSONL files written atomically via `tempfile.mkstemp` + `os.fsync` + `os.replace` (so the 1.0 s GTK poll loop never reads partial writes):
- **`STATE.json`:** Program metadata, `status` (`RUNNING` / `COMPLETE`), `current_phase`, `vm_lab` run counter, `kpis` (`baseline` vs `current`), `agents` roster, and `git` branch/commit snapshot.
- **`hypotheses.json`:** Ordered list of hypothesis cards (`id`, `cycle`, `title`, `owner_agent`, `branch`, `status`, `problem`, `hypothesis`, `null_hypothesis`, `acceptance_criteria`, `mechanism`, `commit_sha`, `revert_cmd`, `vm_evidence`, `peer_review`, `conclusion`).
- **`benchmarks.json`:** Append/upsert list of KVM VM `cycles` (`cycle_id`, `description`, `vm_kernel`, `summary`, `categories`, `failing_cases`).
- **`events.jsonl`:** Append-only timestamped live research event stream.
- Auto-rendered **`LAB_NOTEBOOK.md`** rebuilt automatically on every state mutation.

### Launching & Updating the Viewer

```sh
# Launch the Session 2 (v4) viewer live on desktop display
DISPLAY="${DISPLAY:-:1}" python3 research/hearthshell_v4/gui/research_viewer_v4.py

# CLI quick updates (or import research_tracker_v4 in Python scripts)
python3 research/hearthshell_v4/scripts/research_tracker_v4.py phase "Cycle 2 · Testing H23"
python3 research/hearthshell_v4/scripts/research_tracker_v4.py event BENCHMARK_VM Coordinator "Completed S3_C1 in KVM VM"
python3 research/hearthshell_v4/scripts/research_tracker_v4.py sync-git
```

### Adapting the Viewer for Session 3+
1. Copy `research/hearthshell_v4/scripts/research_tracker_v4.py` and `research/hearthshell_v4/gui/research_viewer_v4.py` into `research/<new_program>/{scripts,gui}/`.
2. Update `RESEARCH_ROOT` and `kpi_defs` (the 8 KPI cards at the top of the window) plus `lower_is_better` (e.g., FPR, latency `*_ms`) to match your new program's metrics.
3. Run `python3 research/<new_program>/scripts/research_tracker_*.py init` BEFORE launching the GTK viewer so initial JSON state exists immediately.

---

## 5. Designing High-Signal Adversarial Corpora, Benchmarks & Fuzzers

Follow the proven blueprint in [`research/hearthshell_v4/corpus/`](hearthshell_v4/corpus/):

1. **Modular Builders + Canonical Deduplicated JSON:** Author category/indicator generators (`indicators/*.py` -> `build_*_corpus.py`) that enforce schema validation, RFC 2606/5737 hygiene, and SHA-256 deduplication (`0` duplicates) before writing the frozen corpus JSON.
2. **Test More Than Tier Labels:** Assert the *actual defense invariants*:
   - Top-K visible explanation disclosure (`display_report` / `plain_english_steps[:12]`),
   - Exact recovered IOC domains/IPs (catches truncated URLs and undecoded payloads),
   - Cluster-wide metamorphic invariance (`ALL` 5 variants in a cluster must pass),
   - Structured output schemas (`blast_radius`, `kill_chains`, `mitre_techniques`, validated non-hazardous `safe_alternatives`),
   - Minimal-pair benign twins (penalizes lazy over-broad regexes),
   - Warm Phase-2 broker `p50`/`p95`/`p99` latency + 200-probe parser-bomb/Unicode fuzzing (`< 250 ms`, `0` crashes) + 100% run-to-run determinism + 100% Direct-vs-Phase-2-Sandbox parity!
3. **Profile Slow Probes Directly:** Whenever any stress or latency check exceeds budget, profile with `python3 -m cProfile -s cumtime` inside the KVM VM before guessing optimizations. Every major speedup in Sessions 1 & 2 (`382×` CSS gate, `176.1×` PS concat, `112.4×` `SMUGGLED_FETCH_RE`, `60.6×` newline ReDoS, `10.3×` warm broker `p99`) came from exact profiling.

---

## 6. Enforcing `DEVELOPMENT.md` & `AGENTS.md` Graduation Gates

Before any R&D prototype graduates into `HearthAV/`, it MUST pass every engineering contract gate:

1. **Flat Runtime Layout:** Python modules in `HearthAV/src/<domain>/` MUST stay flat (no nested subpackages) because installed/portable/Rescue bundles are flat.
2. **Size & Docstring Ratchets:**
   - Python runtime modules: `<= 2,000` LOC (prefer `300–1,200` LOC); functions/methods `< 300` LOC (prefer `< 100` LOC); **100%** top-level module docstrings (`"""..."""`).
   - Rust `.rs` files (`HearthAV/core/{crates,bins}`): `<= 2,500` LOC; zero `unsafe` (`#![forbid(unsafe_code)]`), zero rustdoc warnings (`RUSTDOCFLAGS="-D warnings"`).
   - Strict downward-only DAG (`0` import cycles via `python_graph.py`): split pure Layer-1 leaf rule tables (`*_rules.py`) from Layer-2 domain engines and Layer-3 coordinators.
3. **Complete Shipping & Confinement Registration:** Register every new Python module in:
   - [`HearthAV/docs/subsystems.json`](../HearthAV/docs/subsystems.json) (under its owning subsystem),
   - [`HearthAV/src/audit_policy/guard.py`](../HearthAV/src/audit_policy/guard.py) (`SOURCES` / `SHELL_MODULES` / `IMMUNE_MODULES`),
   - [`HearthAV/src/hearthshell/hearthshell_sandbox_worker.py`](../HearthAV/src/hearthshell/hearthshell_sandbox_worker.py) (pre-imported BEFORE Phase-2 Landlock+Seccomp lockdown — confined workers cannot open new `.py` files after lockdown!),
   - [`HearthAV/src/offline_rescue/recovery.py`](../HearthAV/src/offline_rescue/recovery.py) (`RUNTIME`) and [`HearthAV/packaging/build-setup.py`](../HearthAV/packaging/build-setup.py) when applicable.
4. **Mandatory Verification Commands:**
   ```sh
   python3 HearthAV/tools/gen_docs.py
   python3 HearthAV/tools/gen_docs.py --check
   umask 022 && python3 -B -m unittest discover -s HearthAV/tests/hearthshell -p 'test_*.py'
   python3 -B -m unittest discover -s HearthAV/tests/docs -p 'test_*.py'
   umask 022 && python3 -B -m unittest discover -s HearthAV/tests/setup -p 'test_*.py'
   ```
5. **Version Iteration Checklist (When Bumping `4.1.0~rc2~dev6.4.N`):**
   - Update `RELEASE` in `HearthAV/src/audit_policy/guard.py`,
   - Append the prior version to the upgrade allowlist in `HearthAV/packaging/installer.py` and `HearthAV/tests/confinement/test_lsm_package.py`,
   - Update the pre-release badge in `README.md`,
   - Re-run `python3 HearthAV/tools/gen_docs.py && python3 HearthAV/tools/gen_docs.py --check` and run confinement/audit/setup/docs/subsystem unit tests.

---

## 7. Quick-Start Playbook for Launching a New Research Program (`Session N`)

Follow these 10 steps to spin up your next HearthAV research session cleanly in under 5 minutes:

1. **Branch cleanly:** `git checkout -b research/<new-program>` from latest stable branch (never develop directly on `main`).
2. **Verify VM lab:** `python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py smoke` (confirm Landlock v4 + `-nic none` + ephemeral reset).
3. **Define moved goalposts:** Create `research/<new-program>/DEFENSE_METRICS_SPEC.md` listing quantitative metrics, formulas, and pass thresholds.
4. **Scaffold tracker & live GUI:** Copy and adapt `research_tracker_v4.py` + `research_viewer_v4.py`, add `"research/<new-program>"` to `vm_runner.py` & `subsystems.json`, run `init`, and launch the GTK 3 viewer.
5. **Capture honest baseline (`C0_BASELINE`):** Spawn a Metrics/Corpus Scientist on `research/<short>/corpus` to build a deduplicated corpus + runner and measure current unmodified code inside the KVM VM. Merge `--no-ff` and record `C0_BASELINE`.
6. **Propose falsifiable hypotheses (`H_k`..`H_m`):** Register every hypothesis with `problem`, `hypothesis`, `null_hypothesis`, and numeric `acceptance_criteria` in `hypotheses.json`.
7. **Run parallel branch-isolated engineering cycles:** Assign disjoint file ownership to subagents (`research/<short>/<stream>`), verify each hypothesis in the KVM VM (including 100% zero regression on prior corpora!), and merge `--no-ff`.
8. **Run Independent Red-Team Wargame:** Spawn a read-only Red-Team Reviewer (`research/<short>/redteam`) with SHA-256 disjointness proof across all surfaces (including benign twins, SSRF, ReDoS bombs, and Phase-2 sandbox parity).
9. **Harden & Generalize:** If Red-Team returns `REVISE`/`REJECT`, fix every root cause on `research/<short>/blue-hardening`, then require Red-Team to verify BOTH the original Wargame AND 10–12 brand-new unseen generalization probes until unconditional `ACCEPT`.
10. **Publish & Consolidate:** Draft a dated paper under `research/papers/YYYY-MM-DD_<TITLE>.md`, register the program in `research/README.md` & `subsystems.json`, iterate the version if graduating production changes, verify `gen_docs.py --check` + KVM + host tests, verify ancestry & consolidate subagent pointers (`git branch -d`), and push ONLY `research/<new-program>` to `origin`.
