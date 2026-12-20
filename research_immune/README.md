# HearthAV Research Program 5 — HearthImmune: Automated Linux Computer Immune System

## Mission
Design, implement, adversarially Red-Team vs. Blue-Team test, scientifically verify, and integrate **HearthImmune** — a cheap, zero-cloud, zero-telemetry, non-destructive Linux active defense and self-healing subsystem for **HearthAV** — treating verified detections actively like a biological immune system (anatomical barriers → innate homeostatic reflexes → adaptive provenance tainting → surgical tissue repair → post-heal verification & L3/L4 offline-rescue escalation).

## Multi-Agent Organizational Structure
1. **Research Director (Coordinator)**: Governs scientific rounds, branch/commit topology, hypothesis review & re-hypothesizing, threshold gate enforcement, and final HearthAV integration.
2. **Architecture & Threat Intelligence Division (`immune_architect`)**: Formalizes the `L0–L4` trust-boundary FSM, `M0–M5` homeostatic response ladder, C11/Python ABI contract, $\mathcal{E}_{\text{sys}}$ zero-lockout invariants, and falsifiable hypotheses `H19–H26`.
3. **Blue-Team Systems & Healing Engineering Division (`immune_blue_team`)**: Builds the hardened C11 native core (`hi_core.c` → `libhi_core.so`, compiled with `-std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2`) and zero-dependency Python 3.10+ stdlib subsystems (`hearth_immune_reflex.py`, `hearth_immune_shadow.py`, `hearth_immune_persist.py`, `hearth_immune_verify.py`, `hearth_immune.py`).
4. **Red-Team Adversarial Evasion & Anti-Healer Division (`immune_red_team`)**: Constructs strictly inert, local-only Wave 1 baseline threats and Wave 2 white-box anti-healer bypasses operating exclusively inside isolated temporary directories.
5. **Independent Scientific Verification, Fuzzing & Benchmarking Lab (`immune_verify_lab`)**: Runs Experiments `E1–E8`, computes exact statistical bounds (Clopper-Pearson 95% UCB/LCB, Poisson 95% UCB, Mann-Whitney U, Fisher exact), executes C11 ASan/UBSan fuzzing, measures overhead, and renders the formal Go/No-Go Integration Gate verdict.

## Safety Invariants
- **Zero live malware** and **zero outbound network traffic**. All threat emulations are strictly inert synthetic specimens executing inside ephemeral `tempfile.TemporaryDirectory` sandboxes.
- **Zero host mutation** during R&D rounds. Real `/etc`, `/home`, or user files are never modified by tests.
- **Hard Trust Boundary**: Any L3/L4 kernel, eBPF, LKM, `initramfs`, or core-binary integrity breach MUST escalate to `M5` (containment + offline rescue handoff) and NEVER emit a false "clean" certificate.
- **Reversible Healing & Zero Lockout**: Protected OS binaries/PIDs ($\mathcal{E}_{\text{sys}}$) are immutable exclusions; every surgical file or persistence heal commits a SHA-256 restore proof in a private `0700` vault before mutating the target.

## Falsifiable Hypotheses (`H19–H26`) & Integration Threshold Gates
| Gate | Hyp | Target Metric | Hard Integration Threshold |
| :-: | :-: | :--- | :--- |
| **G1** | `H19` | Homeostatic `M1→M2→M3` vs immediate `SIGKILL` | M2 latency p95 `<= 5.0 ms`; benign work loss `-90%+` ($p < 0.001$); resume `>= 99%` |
| **G2** | `H20` | Atomic `cgroup.freeze` + `cgroup.kill` / `pidfd` group eradication | `100.0%` zero survivors across mutually-respawning & fileless stress trials |
| **G3** | `H21` | 16-vector surgical persistence healing + config preservation | `100.0%` persistence eradication; `100.0%` concurrent benign edit preservation; MTTR p95 `<= 500 ms` |
| **G4** | `H22` | Dual-backend CoW / Ext4 Pre-Write Shadow Micro-Journal rollback | Recovery Completeness `>= 99.9%`; Legitimate Work Preserved `>= 99.5%`; strict bounded quota |
| **G5** | `H23` | Post-heal cross-view verification & L3 kernel escalation | **`0.0%` False Clean Rate**; **`100.0%` L3 escalation rate** |
| **G6** | `H24` | Efficiency & C11 memory safety (`hi_core.c`) | `< 1.5%` steady CPU; `< 32 MiB` incremental RSS; `0` ASan/UBSan crashes under fuzzing |
| **G7** | `H25` | 7-class Wave 2 Red-Team anti-healer resilience | `0` symlink escapes; `0` shadow-eviction data losses; `0` $\mathcal{E}_{\text{sys}}$ lockouts; `>= 95%` defense |
| **G8** | `H26` | 10,000 device-day longitudinal safety & one-click Undo | `0` OS lockouts; 95% Poisson UCB `< 1.0 / 1,000` device-days; `100.0%` undo fidelity |

## Branch Topology
- `immune/program` — Program integration branch
- `immune/charter-arch` — Round 0 architecture spec, threat model, and C11/Python ABI contracts
- `immune/blue-v1` — Round 1 Blue-Team v1 implementation (C11 `hi_core.c` + Python `hearth_immune_*`)
- `immune/red-adversarial` — Round 1–2 Red-Team Wave 1 + Wave 2 white-box anti-healer suites
- `immune/verify-arena` — Round 1–2 Independent Verification Lab (`E1–E8` arena + C11 ASan/UBSan fuzzer)
- `immune/blue-v2-hardened` — Round 3 Blue-Team v2 hardening + re-hypothesizing to clear `G1–G8`
- `immune/hearthav-integration` — Phase 4 HearthAV production integration & guided-installer default
