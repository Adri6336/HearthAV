import json
from pathlib import Path

ROOT = Path("/home/self/Repo/Security/HearthAV Research 1")
STOP_FILE = ROOT / "research" / "STOP"

def check_stop(stage):
    if STOP_FILE.exists():
        log(f"STOP sentinel detected before {stage}. Exiting cleanly.")
        raise SystemExit(0)

check_stop("Round 4 Phase 1: Parallel APT Intrusion, Fusion, Adaptive ML & Fire-and-Forget R&D")
phase("Round 4 Phase 1: Parallel Red-vs-Blue Intrusion, Fusion, Adaptive ML & Fire-and-Forget Hardening")

div_schema = {
    "type": "object",
    "properties": {
        "division": {"type": "string"},
        "files_created_or_modified": {"type": "array", "items": {"type": "string"}},
        "redteam_before": {"type": "object"},
        "blueteam_after": {"type": "object"},
        "regression_tests_passed": {"type": "boolean"},
        "hypotheses_tested": {"type": "array", "items": {"type": "string"}},
    },
    "required": [
        "division",
        "files_created_or_modified",
        "redteam_before",
        "blueteam_after",
        "regression_tests_passed",
        "hypotheses_tested",
    ],
}

round4_tasks = [
    {
        "role": "RedBlue-HearthFusion-APT",
        "prompt": f"""You are Division Lead for **APT Intrusion Detection & `hearth-fusion` Rust Hardening (H11–H13)**.
Workspace: {ROOT}

OFFLINE RUST TEST COMMAND (VERIFIED WORKING):
`CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo test --manifest-path "{ROOT}/HearthAV/core/Cargo.toml" -p hearth-fusion --offline`

Read:
- `{ROOT}/research/reports/audit_fusion_intrusion.md`
- `{ROOT}/HearthAV/core/crates/hearth-fusion/src/lib.rs`
- `{ROOT}/HearthAV/core/crates/hearth-fusion/src/graph.rs`
- `{ROOT}/HearthAV/core/crates/hearth-fusion/src/rules.rs`
- `{ROOT}/HearthAV/core/crates/hearth-fusion/src/scorer.rs`
- `{ROOT}/HearthAV/core/crates/hearth-fusion/tests/replay.rs`

STEP 1 — RED TEAM BASELINE PROOF (BEFORE ANY PATCH):
Create `{ROOT}/HearthAV/core/crates/hearth-fusion/tests/apt_redteam.rs` implementing 5 realistic, deterministic synthetic APT intrusion evasion scenarios against the UNMODIFIED `hearth-fusion` pipeline (using authentic `hearth_abi::Event` frames, ZERO fake mocks!):
1. **Scenario 1 (LRU Process/Artifact Eviction Flood)**: Process A reads sensitive credentials -> adversary spawns 17,000 short-lived benign dummy processes (exceeding `PROCESS_LIMIT=16384`) -> Process A connects to external IP -> measure whether baseline `hearth-fusion` evicted Process A's credential exposure!
2. **Scenario 2 (Slow-and-Low Credential-to-Egress Pacing)**: Process A (non-tainted or ordinary interpreter) reads sensitive credentials -> waits 90 seconds (> `CREDENTIAL_WINDOW=30s`) -> connects to external IP -> measure whether baseline misses the slow-and-low exfil!
3. **Scenario 3 (PID / Artifact-Mediated Lineage Laundering)**: Process A reads credentials and writes a staging file `(dev, ino)` -> Process A exits -> completely unrelated Process B (different lineage!) opens/reads that exact staging artifact `(dev, ino)` and immediately connects to an external IP -> measure whether baseline loses credential taint across the file handoff!
4. **Scenario 4 (Long-Horizon Multi-Tactic Kill-Chain Decay)**: Persistence write at `t=0`, memory execution (`memfd`) at `t=400s` (> `FUSION_WINDOW=300s`), egress at `t=800s` -> measure whether baseline drops the kill-chain synergy (`major=false`)!
5. **Scenario 5 (`HierarchicalMarkovScorer` Pruning/Poisoning Drift Attack)**: Feed repetitive benign-like + boundary transitions across multiple clean batches to test whether poisoning or `prune_half()` degrades anomaly surprisal on an attack transition!

Run `cargo test -p hearth-fusion --test apt_redteam --offline` on the BASELINE code first and record the EXACT `redteam_before` pass/evasion counts!

STEP 2 — BLUE TEAM HARDENING IN `HearthAV/core/crates/hearth-fusion/src/`:
Respect `#![forbid(unsafe_code)]` and `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]` AND ensure **100% compatibility with ALL existing `hearth-fusion` unit tests & the 128,000-event replay test** (zero extra false positives on developer activity!):
1. **Priority-Pinned / Risk-Weighted LRU Eviction (`graph.rs`)**:
   - When `processes` or `artifacts` reaches capacity, do NOT blindly evict a process/artifact that holds active credential exposure, elevated risk potential, or recent rule hits! Instead, scan a bounded eviction window (e.g. up to 64 oldest LRU entries) to evict the oldest *clean/unexposed* entry first (preserving O(1)-amortized speed & strict memory cap!).
2. **Artifact-Mediated Cross-Lineage Credential Taint Laundering Defense (`graph.rs` + `rules.rs`)**:
   - When a process with active credential exposure writes/creates an artifact `(dev, ino)` in user/temp space, mark that artifact as `cred_tainted` (with bounded TTL, e.g. 15 minutes)!
   - When ANY subsequent process (even a brand-new lineage after `systemd-run`/`cron`/PID laundering!) reads that `cred_tainted` artifact and performs remote egress within the window, propagate the credential exposure cleanly so `CredentialEgress` fires!
3. **Slow-and-Low APT Horizon & Multi-Tactic Correlation (`graph.rs` + `rules.rs` + `lib.rs`)**:
   - Extend credential-to-egress correlation for scripts/interpreters/unusual binaries with a tiered window (e.g. 30s standard, 180s for high-risk/untrusted/interpreter actors when no benign allowlist applies — verify 0 new alerts on the 55,296-event benign developer replay!) AND track long-horizon (e.g. 30-minute) multi-tactic kill-chain persistence (`Persistence` + `Memory` + `CredentialEgress`/`Interference`) in `fused()` so slow-and-low APTs spacing tactics 6 minutes apart still escalate to `major`!
4. **Anti-Poisoning Hardening in `HierarchicalMarkovScorer` (`scorer.rs`)**:
   - Add per-batch count-change clamping + drift-budget enforcement against the frozen baseline anchor during `commit_clean_batch` (if a batch causes excessive KL/surprisal drift or attempts repetitive flooding of a single rare context, cap its influence and preserve baseline sensitivity to novel anomalous transitions!).

STEP 3 — FULL VERIFICATION:
Run the ENTIRE `hearth-fusion` test suite (`cargo test --manifest-path "{ROOT}/HearthAV/core/Cargo.toml" -p hearth-fusion --offline`) including `replay` AND `apt_redteam`, plus `cargo clippy` if available! Verify **0 warnings, 0 unsafe, 100% existing replay & unit tests PASS, and 5/5 Red-Team APT intrusion scenarios now DETECTED**!
Save structured before/after metrics to `{ROOT}/research/benchmarks/round_04_fusion_apt.json`.
Call `finish` with exact before/after data.""",
    },
    {
        "role": "RedBlue-AdaptiveML-Poisoning",
        "prompt": f"""You are Division Lead for **Adaptive ML Anti-Poisoning & Saturation-Blinding Defense (H14–H15)** in `HearthAV/adaptive.py`.
Workspace: {ROOT}

Read:
- `{ROOT}/research/reports/audit_fusion_intrusion.md`
- `{ROOT}/HearthAV/adaptive.py`
- `{ROOT}/HearthAV/test_adaptive.py`

STEP 1 — RED TEAM EMPIRICAL PROOF (BEFORE ANY PATCH):
Create `{ROOT}/research/benchmarks/redteam_adaptive_ml.py` that tests the UNMODIFIED `HearthAV/adaptive.py` against 4 adversarial ML attacks:
1. **Attack 1 — Threshold Saturation Blinding**: Feed legitimate-looking high-variance benign traffic (or noisy feature vectors) into `adaptive.py` and demonstrate when `mean + k * std` exceeds the theoretical maximum bounded reconstruction MSE (e.g. > 1.0 or > max achievable error on `[0,1]^12`), driving anomaly TPR to **0.00%**!
2. **Attack 2 — Boiling-Frog Online Poisoning**: Slowly shift the autoencoder weights by injecting subtly corrupted "clean" feature vectors over time (simulating an APT conditioning the local model before launching a credential+egress anomaly) and measure the drop in anomaly detection score!
3. **Attack 3 — Variance-Inflation DoS**: Alternate extreme benign-like feature vectors to inflate `variance` (`std`) so the z-score threshold widens dramatically and blinds subsequent alerts!
4. **Attack 4 — Stealth Feature-Vector Evasion vs Benign Calibration**: Verify false positive rate on 500 realistic benign file/process feature vectors alongside 100 synthetic attack feature vectors!

Run `redteam_adaptive_ml.py --phase before` and record exact baseline attack success & TPR/FPR metrics!

STEP 2 — BLUE TEAM HARDENING IN `HearthAV/adaptive.py`:
Harden `HearthAV/adaptive.py` cleanly while keeping **100% backward compatibility with `HearthAV/test_adaptive.py`** and ALL 594 existing HearthAV Python tests!
Implement:
1. **Robust MAD / Trimmed-Variance + Upper-Capped Threshold Calibration**:
   - Track robust median / EWMA + Winsorized/trimmed variance (clamping per-sample residual contribution to `[0, 3 * current_scale]` during statistics update so variance-inflation spikes CANNOT blow up the threshold!).
   - Enforce a mathematically valid **hard ceiling on the alert threshold** (strictly bounded below the saturation region of `[0,1]^12` MSE, e.g., capped relative to calibrated quantile + absolute ceiling) so threshold saturation blinding is mathematically IMPOSSIBLE!
2. **Huber-Clamped Gradient Updates + Anchor Drift Guard (Anti-Poisoning)**:
   - Clip per-step autoencoder weight deltas (`max_step_norm`) and reject/downweight high-residual samples (e.g., `loss > 2.5 * robust_scale`) from ever updating weights (self-quarantining anomalous samples so boiling-frog poisoning cannot pull the manifold toward attack space!).
   - Maintain a frozen warm-up anchor snapshot (`anchor_weights` / `anchor_mean`) after warm-up; bound maximum L2 drift from the anchor per update window and expose drift telemetry!
3. **Preserve HMAC Integrity & Exact State Serialization**: Ensure `sign_state`/`verify_state` and all existing public APIs/signatures in `adaptive.py` remain 100% intact and pass `test_adaptive.py`!

STEP 3 — VERIFY:
- Run `python3 -IB "{ROOT}/HearthAV/test_adaptive.py"` AND `python3 -IB "{ROOT}/HearthAV/test_hardening.py"`!
- Re-run `redteam_adaptive_ml.py --phase after` and save complete before/after JSON metrics to `{ROOT}/research/benchmarks/round_04_adaptive_ml.json`!
Call `finish` with exact before/after metrics.""",
    },
    {
        "role": "RedBlue-Kernel-FireAndForget",
        "prompt": f"""You are Division Lead for **Kernel/Firewall Hardening & Fire-and-Forget Autonomous Defense Architecture (H9–H10, H16–H18)**.
Workspace: {ROOT}

Read:
- `{ROOT}/research/reports/audit_binary_runtime.md`
- `{ROOT}/research/reports/audit_fire_and_forget.md`
- `{ROOT}/HearthAV/core/bpf/sensor.bpf.c`
- `{ROOT}/HearthAV/core/bpf/net_lsm.bpf.c`
- `{ROOT}/HearthAV/core/system/hearthd.service`
- `{ROOT}/HearthAV/response.py`
- `{ROOT}/HearthAV/test_response.py`

PART A — SURGICAL HARDENING OF REAL HEARTHAV KERNEL / SERVICE / RESPONSE CODE:
Inspect each file carefully before editing, and apply ONLY clean, minimal, verifiable, zero-regression fixes:
1. **`HearthAV/core/bpf/sensor.bpf.c` (H9 — IA32 Compat Syscall Visibility)**:
   - Inspect how `sensor.bpf.c` filters `regs->cs != 0x33` (or compat syscalls) on x86-64.
   - Instead of silently dropping IA32 compat syscalls (`__USER32_CS` = `0x23`), map critical IA32 syscall numbers (`memfd_create`=356, `execveat`=358, `ptrace`=26, `process_vm_writev`=348, `bpf`=357, `init_module`=128, `finit_module`=350, `io_uring_setup`=425, `userfaultfd`=374) cleanly into the exact same canonical telemetry path (with clean `#if defined(__TARGET_ARCH_x86)` guards matching existing BPF style)! Check if `clang` is available to compile-check the BPF C file (if `clang` is not installed, verify syntax rigorously via `gcc -fsyntax-only` or careful static review + check existing Rust tests!).
2. **`HearthAV/core/bpf/net_lsm.bpf.c` (H10 — TCP Fast Open / `MSG_FASTOPEN` Strict Egress Bypass)**:
   - Inspect `net_lsm.bpf.c`'s `socket_connect` and `socket_sendmsg` hooks.
   - Ensure `socket_sendmsg` does NOT bypass Strict/Lockdown/Zone/Feed enforcement when `SOCK_STREAM` sends data with a destination address (`msg->msg_name != NULL`, which is exactly how TCP Fast Open `sendto(..., MSG_FASTOPEN, ...)` connects without invoking `socket_connect`!). Route `SOCK_STREAM` with explicit `msg_name` through the exact same egress policy check as `socket_connect`!
3. **`HearthAV/response.py` (H17 — Pause-Then-Resume Containment Defect)**:
   - Inspect the exact `SIGSTOP`/`SIGCONT` pause-then-resume issue identified in `audit_fire_and_forget.md` and `test_response.py`. Fix cleanly ONLY if it preserves 100% of `test_response.py` (and add a dedicated unit test verifying the fix!).
4. **`HearthAV/core/system/hearthd.service` (H18 — Crash Continuity)**:
   - Review `StartLimitBurst` / `Restart` / `FileDescriptorStoreMax` hardening options and document/apply safe continuity improvements without breaking any systemd/unit tests in `HearthAV/test_*.py`!

PART B — FIRE-AND-FORGET AUTONOMOUS DEFENSE SIMULATOR & VERIFIER (`H16–H18`):
Build `{ROOT}/research/prototypes/hearthgate_sim.py` — a rigorous, reproducible discrete-event simulation & Monte Carlo verification engine parameterized with **REAL empirical measurements from Round 3**:
- Uses ACTUAL `hearth-probe-rs v2` per-file latency distributions from `{ROOT}/research/benchmarks/round_03_hearthprobe_rs_v2.json` (p50=0.206 ms, p95=1.691 ms, p99=5.826 ms, 0/1,000 OS FPR!)
- Models the **HearthGate Fire-and-Forget 5-Tier Autonomous Policy Engine**:
  - Structural Zero-Lockout Exclusion Set ($\\mathcal{{E}}_{{\\text{{sys}}}}$: verified package-manager system binaries, PID 1, display/login/accessibility/recovery paths — NEVER blocked by heuristic tiers!)
  - Synchronous Pre-Exec Staging Gate (`5 ms` fast budget + `50 ms` extended budget for untrusted origin-tainted files from Downloads/browser/tmp/archives; clean-cache hit `< 0.05 ms` via `(dev, ino, ctime, policy_gen)`!)
  - Confidence-Tiered Autonomous Actions (`T0` Allow, `T1` Log, `T2` Alert+Review, `T3` Sandbox/Hold-Unattended + Reversible Vault for untrusted origin, `T4` Deterministic Block + Reversible Vault!)
  - 2-Strike Runtime Circuit Breaker (if a sudden distribution shift causes unexpected blocks on signed/known-good binaries, auto-degrades autonomous quarantine to Hold+Alert while keeping deterministic kernel LSM rules intact!)
- Simulate:
  1. **10,000 device-days** of realistic Linux desktop workloads (boot cycles, package upgrades, browser downloads, developer builds, document edits, archive extractions — using empirical Clopper-Pearson upper-bound FP stress injection!)
  2. **250 multi-stage synthetic APT kill-chains** (spanning all 4 Waves/Tiers: zero-day stripped ELF, polyglot archive, obfuscated script, slow-and-low credential exfil, PID laundering, kernel/eBPF tamper, ransomware burst, TFO firewall bypass!)
  3. **100 crash/restart/power-loss continuity cycles** comparing single-holder (`StartLimitBurst=3`) vs Dual-Holder Anchor (`hearth-anchor.service` + `BPF_LINK_UPDATE`)!

Run `hearthgate_sim.py`, verify ALL existing Python tests (`test_response.py`, `test_hardening.py`, `test_security.py`, `test_unified.py`) still pass, and save quantitative simulation results to `{ROOT}/research/benchmarks/round_04_hearthgate_sim.json`!
Call `finish` with exact before/after metrics and verified hypotheses.""",
    },
]

r4_res = await parallel(
    round4_tasks,
    lambda t: agent(t["prompt"], schema=div_schema, role=t["role"]),
)
for r in r4_res:
    log(f"Round 4 division done: {r['division']} (regression_passed={r['regression_tests_passed']})")

check_stop("Round 4 Phase 2: Full HearthAV Regression Check + Scientific Synthesis")
phase("Round 4 Phase 2: Full Regression Verification & Round 4 Scientific Checkpoint")

synth4_schema = {
    "type": "object",
    "properties": {
        "python_tests_passed": {"type": "boolean"},
        "rust_workspace_tests_passed": {"type": "boolean"},
        "round_report_path": {"type": "string"},
        "summary": {"type": "string"},
    },
    "required": [
        "python_tests_passed",
        "rust_workspace_tests_passed",
        "round_report_path",
        "summary",
    ],
}

synth4_res = await agent(
    f"""You are Chief Scientific Director & Quality Gatekeeper for Round 4.
Workspace: {ROOT}

1. Run FULL regression checks to guarantee we broke ZERO existing functionality in HearthAV:
   - Python full suite: `python3 -B -m unittest discover -s "{ROOT}/HearthAV" -p "test_*.py"`
   - Rust core tests (`hearth-fusion` + `hearth-scan-worker` + `hearth-dns` + `hearth-netlink` + `hearth-policy` + `hearth-ledger`):
     `CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo test --manifest-path "{ROOT}/HearthAV/core/Cargo.toml" -p hearth-fusion -p hearth-scan-worker -p hearth-dns -p hearth-netlink -p hearth-policy -p hearth-ledger --offline`
   If ANY regression appears, diagnose and fix it cleanly before proceeding!

2. Read:
   - `{ROOT}/research/benchmarks/round_04_fusion_apt.json`
   - `{ROOT}/research/benchmarks/round_04_adaptive_ml.json`
   - `{ROOT}/research/benchmarks/round_04_hearthgate_sim.json`
   - `{ROOT}/research/state.json`

3. Write `{ROOT}/research/reports/round_04_apt_fusion_fireandforget.md` detailing:
   - Exact Before vs After Red-Team APT intrusion results in `hearth-fusion` (LRU flood, slow-and-low pacing, artifact PID laundering, multi-tactic decay, Markov poisoning).
   - Exact Before vs After Adversarial ML results in `adaptive.py` (threshold saturation blinding, boiling-frog poisoning, variance-inflation DoS).
   - Surgical kernel/firewall/response fixes (`sensor.bpf.c` IA32 compat, `net_lsm.bpf.c` TCP Fast Open, `response.py`).
   - 10,000-device-day & 250-APT-chain HearthGate Fire-and-Forget simulation results (false lockout rate, Clopper-Pearson 95% UCB, pre-exec containment rate, crash continuity).
   - Complete status update for **ALL 18 Hypotheses (`H1–H18`)**!

4. Update `{ROOT}/research/RESEARCH_REPORT.md` and `{ROOT}/research/state.json` (mark Round 4 complete!).
Call `finish` with regression status and concise summary.""",
    schema=synth4_schema,
    role="Research-Director-Round4",
)
log(f"Round 4 complete! py_tests={synth4_res['python_tests_passed']}, rust_tests={synth4_res['rust_workspace_tests_passed']}")
print(json.dumps({
    "divisions": r4_res,
    "verification": synth4_res,
}, indent=2))
