# HearthMesh v2 (Session 14) — Final Scientific Research & Graduation Report

- **Branch:** `research/hearthmesh-v2` (branched from `main` at `f077688`, `main` untouched)
- **Program:** Session 14 — Battery-Conscious Cross-Subsystem Orchestration Against Autonomous AI APTs, Confused-Deputy Agents & Novel Malware
- **Companion Paper:** [`2026-12-27_HEARTHMESH_V2_AUTONOMOUS_AI_APT_BATTERY_ORCHESTRATION_PAPER.md`](../papers/2026-12-27_HEARTHMESH_V2_AUTONOMOUS_AI_APT_BATTERY_ORCHESTRATION_PAPER.md)
- **Design Contract:** [`DESIGN_CONTRACT.md`](DESIGN_CONTRACT.md) · **Metrics Spec:** [`DEFENSE_METRICS_SPEC.md`](DEFENSE_METRICS_SPEC.md) · **Literature Review (34 cites):** [`LITERATURE_REVIEW.md`](LITERATURE_REVIEW.md)
- **Independent Red-Team Verdict:** **UNCONDITIONAL `ACCEPT`** ([`ROUND3_SIGNOFF.md`](redteam/ROUND3_SIGNOFF.md) — `74` total disjoint probes across 3 rounds + sign-off, `0` SHA-256 overlap, `0 CRIT · 0 HIGH · 0 MED · 0 LOW`, `HearthAV/` untouched)

---

## 1. Executive Summary

HearthMesh v2 transforms HearthAV's cross-subsystem fusion engine from a strong single-PID math core with 13 live wiring/battery gaps (`M0`: `34.37%`) into a formally bounded, battery-optimal, zero-unsafe Rust + bit-exact Python orchestrator (`M6★`: **`98.44%`** air-gapped KVM overall, **`100.00%`** Rust↔Python `EQ` parity across `42/42` corpus scenarios, `70/70` `EVSI-Cue v2` cells, and `74` Red-Team probes) while cutting idle wakeups **22.5×** (`5,400 → 240 wakes/hr`), cutting flash-and-vanish time-to-detect **12,019×** (`12,500 ms → 1.04 ms`), keeping benign-twin false positives at **`0.00%`**, and operating at **`0.732 J/hr` (KVM)** / **`1.142 J/hr` (compiled Rust)** — **35.25×** / **22.59×** below eager always-on polling EDR (`M1`: `25.806 J/hr`).

| Headline Metric | `M0` (v1 Live) | `M6★` (HearthMesh v2) | Delta / Factor |
| :--- | :---: | :---: | :--- |
| **Overall v2 Composite (KVM)** | `34.37%` | **`98.44%`** | **`+64.07 pp`** |
| **Swarm / Confused-Deputy Recall** | `4.17%` | **`95.83%`** (`23/24`) | **`23.0×`** (`T2_15` honest @ `R3=2.65`) |
| **Benign-Twin False Positive Rate (`BTFR`)** | `11.11%` | **`0.00%`** (`0/18`) | **Eliminated** |
| **Flash-and-Vanish TTD** | `12,500.0 ms` | **`1.04 ms`** | **`12,019×` faster** |
| **Idle System Wakeups / hr** | `5,400 / hr` | **`240 / hr`** | **`22.5×` fewer** |
| **Ville Type-I Validity (10,000 $H_0$ trials)** | `0.00%` ($\hat{\alpha}_{20}=0.9906$) | **`100.00%`** ($\hat{\alpha}_{20}=0.0051 \le 0.05$) | **Exact Ville restored** |
| **EVSI / DeepProbe Efficiency** | `0.00%` | **`88.52%`** (`100/100/100/54.08%`) | **Dead-zone closed** |
| **Cut-the-Fuse Orchestration (`R3/R4` + 6 bridges)** | `10.00%` | **`100.00%`** (`10/10` live invariants) | **`+90.00 pp`** |
| **Hourly Energy (`BEEP v2`)** | `7.472 J/hr` (`51.36%`) | **`0.732 J/hr` KVM / `1.142 J/hr` Rust (`100%`)** | **`35.25×` / `22.59×` below `M1`** |
| **Rust Latency (`--release`)** | `6.2 µs` (p99 est.) | **`p50 = 0.024 µs` · `p99 = 1.849 µs`** (`5k storm p99 = 3.34 µs`) | **Zero-unsafe, `<= 50 µs` gate** |
| **Rust Fixed Memory Budget** | `512.0 KiB` | **`603,392 B` (`589.25 KiB`)** | **`<= 640 KiB` gate (`+77 KiB` total)** |
| **Rust↔Python Exact `EQ` Parity** | `95.33%` (2 Rust fails) | **`100.00%`** (`42/42` corpus + `70/70` EVSI + `34/34` R1) | **Zero drift (`max |Δlog_e|=0.0000`)** |
| **Independent Red-Team Law 4/5 Audit** | Unaudited | **UNCONDITIONAL `ACCEPT`** (`74` probes, `23` RCs closed) | **`0 CRIT/HIGH/MED/LOW`** |

![Pareto frontier: wakeups vs. flash TTD and hourly energy](reports/figures/s14_pareto_wakeups_ttd.png)

---

## 2. Complete Ablation Table (`M0` → `M6★`, Air-Gapped KVM + Native Rust)

All measurements come directly from captured JSON reports under `reports/c0_kvm/`, `reports/c2_kvm/`, and `reports/m6_final/`:

| Architecture | Overall | Swarm/Dep R | `BTFR` | Flash TTD | Wakes/hr | Ville | EVSI | Orch | `BEEP v2` | Energy (J/hr) | Parity | `ZREG` | Adv |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`M0`: HearthMesh v1 Live** | `34.37%` | `4.17%` | `11.11%` | `12,500.0 ms` | `5,400` | `0.00%` | `0.00%` | `10.00%` | `51.36%` | `7.4721` | `95.33%` | `83.33%` | `7/10` |
| **`M1`: Eager Polling EDR** *(rejected)* | `45.56%` | `79.17%` | `22.22%` | `500.0 ms` | `9,000` | `0.00%` | `25.00%` | `50.00%` | `29.41%` | `25.8056` | `70.24%` | `100.00%` | `3/10` |
| **`M2`: Naive Additive Union** *(rejected)* | `52.76%` | `87.50%` | `27.78%` | `250.0 ms` | `1,900` | `0.00%` | `28.00%` | `60.00%` | `56.79%` | `4.3136` | `92.57%` | `83.33%` | `1/10` |
| **`V2_PY` Pre-Stream Baseline** | `40.81%` | `29.17%` | `5.56%` | `12,500.0 ms` | `5,400` | `0.00%` | `12.50%` | `10.00%` | `51.36%` | `7.4721` | `100.00%` | `100.00%` | `8/10` |
| **`C2` KVM `V2_PY_LIVE`** | `98.44%` | `95.83%` | `0.00%` | `1.03 ms` | `240` | `100.00%` | `88.52%` | `100.00%` | `100.00%` | `0.7322` | `100.00%` | `100.00%` | `10/10` |
| **`M6★` Final KVM `V2_PY_LIVE`** | **`98.44%`** | **`95.83%`** | **`0.00%`** | **`1.04 ms`** | **`240`** | **`100.00%`** | **`88.52%`** | **`100.00%`** | **`100.00%`** | **`0.7322`** | **`100.00%`** | **`100.00%`** | **`10/10`** |
| **`M6★` Final Rust `V2_RUST_PROD`** | — | `41/42`¹ | `0.00%` | — | `240` | **`100.00%`** | — | — | **`100.00%`** | **`1.1424`** | **`100.00%`** | — | Fuzz OK |

¹ Matches `V2_PY_LIVE` `42/42` (`100.00%` exact `EQ` parity; `T2_15` is the single expected miss under `R3=2.65`, documented in §7).

![10 moved-goalpost KPI ablation](reports/figures/s14_ablation_10kpis.png)

![OP-eFuse v2 Ville validity and EVSI-Cue v2 efficiency](reports/figures/s14_evsi_and_martingale.png)

---

## 3. Hypothesis Ledger (`H1`–`H14`)

| ID | Cycle | Hypothesis | Verdict | Empirical Evidence |
| :--- | :---: | :--- | :---: | :--- |
| `H1` | `S14-C0` | Live `M0` leaves ≥50% of v2 threat/battery surface uncovered | **ACCEPTED** | `M0` Overall=`34.37%`, SwarmR=`4.17%`, BTFR=`11.11%`, FlashTTD=`12,500 ms`, Wakes=`5,400/hr`, ZREG=`83.33%` (2 Rust fails). |
| `H2` | `S14-C0` | Eager always-on polling EDR (`M1`) violates battery/BTFR limits | **REJECTED** *(Law 2)* | `M1` Wakes=`9,000/hr`, `25.806 J/hr` (1.00× ref), BTFR=`22.22%`, Adv=`3/10`. Rejected as viable architecture. |
| `H3` | `S14-C0` | Naive additive cross-PID union (`M2`) breaks Ville & build-swarm FPR | **REJECTED** *(Law 2)* | `M2` BTFR=`27.78%`, Ville=`0%` ($\hat{\alpha}_{20}=0.9906$, $\bar{E}=13{,}315.6$), Adv=`1/10`. Rejected. |
| `H4` | `S14-C1` | Modular split + 5 live bug fixes restore clean builds & alerts-v3 | **ACCEPTED** | `hearth_mesh_bridge.py` (`1,254 LOC`), `core_alerts` accepts `cue.deep_probe` & `mesh.r3_cluster_swarm`, zero-echo, dynamic AC/Battery sync. |
| `H5` | `S14-C1` | `CTEG-2` `SessionCluster` (64+64, per-PID cap) detects AI-APT swarms @ 0% build FP | **ACCEPTED** | Fast swarms caught at `0.00%` build/IDE BTFR; `603,392 B <= 655,360 B`. |
| `H6` | `S14-C1` | `OP-eFuse v2` convex mixture + directional betting restores Ville & causal order | **ACCEPTED** | $\hat{\alpha}_{20}=0.0051 \le 0.05$, $\hat{\alpha}_{38.5}=0.0013 \le 0.026$, $\bar{E}=0.9908$, `fwd_gt_rev=1.0`, calibrator clamped `[0.85, 1.15]`. |
| `H7` | `S14-C1` | `EVSI-Cue v2` `(b,d,u)` closes Battery `DeepProbe` dead-zone & AC low-`u` waste | **ACCEPTED** | `100%` Battery DeepProbe recall, `100%` AC low-`u` skip, `100%` redundant skip, `54.08%` real active cue energy cut (`88.52%` composite). |
| `H8` | `S14-C1` | Push-wake + `BPF_RB_NO_WAKEUP` batching cut wakes >15× & TTD >400× | **ACCEPTED** | `5,400 → 240/hr` (**22.5×**), `12,500 → 1.04 ms` (**12,019×**), Clang 18 CO-RE `-Werror` clean. |
| `H9` | `S14-C1` | Pillar 5 `R3/R4` "Cut the Fuse" & 6 causal bridges work reversibly | **ACCEPTED** | `Cut-the-Fuse Orch = 100.00%` (`10/10` live invariants, zero `E_sys` lockout, Shadow/Off capped). |
| `H10` | `S14-C1` | Confused-Deputy capability-envelope revocation catches injected AI agents | **ACCEPTED** | `4/4` injected `Ide`/`Build`/`Browser`/`Container` caught at `0.00%` benign IDE/git twin disruption. |
| `H11` | `S14-C1` | `CLOCK_BOOTTIME` + ≤32 KiB zero-PII HMAC-SHA256 checkpoint survives reboot | **ACCEPTED** | RFC 4231 TC2 verified, tamper/wrong-key/truncation/symlink/future-ts/pid≤1/unbounded-`log_e` fail closed, 0 PII canaries. |
| `H12` | `S14-C2` | 100% Rust↔Python `EQ` parity, `p99 <= 10 µs`, zero Session 7 regression | **ACCEPTED** | `42/42` (`100.00%`) corpus parity, `70/70` EVSI (`0.000000` diff), `p50=0.024 µs`, `p99=1.849 µs`, `603,392 B`, `99/99` `hearth-fusion`. |
| `H13` | `S14-C3` | Read-only Law 4 Red-Team wargame (`36+` disjoint probes) | **ACCEPTED** | Round 1 (`46` probes, `0` overlap vs `68`, `REVISE`: `RC-01..14`) → hardened → re-verified `34/34` (`0.0000` drift) + `12/12` special PASS. |
| `H14` | `S14-C4` | Law 5 unseen generalization audit yields unconditional `ACCEPT` | **ACCEPTED** | Rounds 2–3b (`28` more unseen probes; `74` total, `0` overlap, `RC2-01..07` + `RC3-01..02` closed) → **UNCONDITIONAL `ACCEPT`**. |

---

## 4. Three-Round Independent Read-Only Red-Team Audit Trail (`Law 4` & `Law 5`)

Every audit ran on a strictly isolated branch with `git status --short HearthAV/` **100% empty** and **0 SHA-256 overlap** against all prior corpora. Historical audit JSONs/reports remain untouched for full provenance.

| Round | Branch / SHA | Probes (Overlap) | Findings (Dedup) | Verdict | Key Root Causes Closed |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Round 1** (`Law 4`) | `827ef0e` | `46` (`0/34` vs `68`) | `5 HIGH · 8 MED · 1 LOW` (`14`) | `REVISE` | `RC-01` Rust `out_of_envelope` fast-path bypass; `RC-02` `E_sys`/`pid≤1` cluster laundering; `RC-03` hot-tier eviction flood; `RC-04` cluster `convex_mixture` & verdict parity; `RC-05` Rust `Shadow` cue leak; `RC-06..14` `c0_piggyback`, `OP-eFuse` monotonic betting, `>=16B` HMAC key, `esys_protected` ckpt flag, schema/cap bounds, temp wraparound, `EVSI` MI/novelty/gain/`NaN`, `off` cluster clear, `TAINT_IO_URING` `>=1.5` floor + live calibrator wiring. |
| **Round 2** (`Law 5`) | `5f5b426` | `16` (`0/16` vs `102`) | `2 HIGH · 4 MED · 1 LOW` (`7`) | `REVISE` | `RC2-01` ckpt `pid=1` cluster injection (`Py` `L3` launder); `RC2-02` Rust ckpt unbounded `log_e=100.0`; `RC2-03` cold-entity ckpt export + zero-byte packed `primary_tactic` bits `12..16` + `pe_v >= 2.2` tactic restore; `RC2-04` `e >= 1.75` `primary_tactic` gate parity; `RC2-05` malformed static `cue.deep_probe`; `RC2-06` `60s` future `saved_bt` skew + `cl_count <= 128` + `store_with_thresh`; `RC2-07` Python Tier-0 fast-path `edge_kind in ("", "none")`. |
| **Round 3** (`Law 5`) | `ca4e687` | `12` (`0/12` vs `118`) | `0 CRIT · 0 HIGH · 1 MED · 1 LOW` (`2`) | `REVISE` | `RC3-01` Python ckpt `cause_slots` `[:8]` → `[:CAUSE_RING_SLOTS]` (`16`); `RC3-02` Python fail-closed `len(clusters) <= 128`. |
| **Round 3b** (`Sign-Off`) | `9cae771` | Re-ran `74` total | **`0 CRIT · 0 HIGH · 0 MED · 0 LOW`** | **UNCONDITIONAL `ACCEPT`** | `R1`: `34/34` (`0.0000`) + `12/12`; `R2`: `70/70` EVSI (`0.000000`); `R3`: `12/12` PASS; `0.00%` FPR; mixed 5k storm `p50=1.74 µs`, `p99=3.34 µs`, `RAM=603,392 B`. |

![Red-Team finding convergence and Rust p99 storm latency](reports/figures/s14_redteam_convergence.png)

---

## 5. Final Verification Gates (`HEAD` post `91a2b25`)

| Gate | Command / Environment | Result |
| :--- | :--- | :--- |
| **Generated Docs & Ratchets** | `python3 HearthAV/tools/gen_docs.py --check` | **EXIT 0** (`169 py, 24 rust, 27 systemd, 3,527 links, 0 broken`) |
| **Python `tests/monitoring`** | `unittest discover -s HearthAV/tests/monitoring` | **`598/598 OK`** (`52.47 s`) |
| **Python `tests/docs`** | `unittest discover -s HearthAV/tests/docs` | **`31/31 OK`** (`28.78 s`) |
| **Python `tests/setup`** | `umask 022 && unittest discover -s HearthAV/tests/setup` | **`346/346 OK`** (`344/346` initial sweep → fixed `_BOOT_SALT` re-export & `WatchdogSec=30s` assertion → `96/96 OK` on both files) |
| **Python `tests/hearthshell`** | `DISPLAY=:1 unittest discover -s HearthAV/tests/hearthshell` | **`262/263 OK`** (`1` pre-existing host timing assertion: `test_h2b_*` `156.8 ms` vs `150.0 ms` in untouched `hearthshell_gate.py`) |
| **Rust `hearth-fusion`** | `cargo test --offline -p hearth-fusion` (`hearthav-lab:phase3`) | **`99/99 OK`** (`66` lib + `5` apt_redteam + `1` calibration + `9` declarative + `1` pressure + `17` replay) |
| **Rust `hearthd` default** | `cargo test --offline -p hearthd` | **`5/5 OK`** |
| **Rust `hearthd --features live`** | `cargo test --offline -p hearthd --features live` | **`77/79 OK`**, `1` ignored, `2` pre-existing container `overlayfs` failures (`v2_039`, `v2_040`) |
| **Clippy (`-D warnings`)** | `hearth-fusion --lib`, `hearthd --bins`, `hearthd --features live --bins` | **EXIT 0 (0 warnings)** |
| **Rustdoc (`-D warnings`)** | `RUSTDOCFLAGS="-D warnings" cargo doc --offline --no-deps -p hearth-fusion -p hearthd` | **EXIT 0 (0 warnings)** |
| **Clang 18 CO-RE eBPF** | `hearth-bpf` `build.rs` compiling `plane.bpf.c` (includes `sensor.bpf.c`, `wall_packets.bpf.c`) with `-O2 -g -Wall -Wextra -Werror -Wframe-larger-than=512` | **EXIT 0 (0 warnings)** |
| **Air-Gapped KVM `M6★`** | `vm_runner.py exec` (`reports/m6_final/v2_py_m6_kvm.json`) | **`98.44%`**, `BTFR=0.00%`, `FlashTTD=1.04 ms`, `Wakes=240/hr`, `10/10` Adv |
| **Native Rust `--release` `M6★`** | `rust_bench_hm2.py` (`reports/m6_final/v2_rust_m6.json`) | **`p50=0.024 µs`**, **`p99=1.849 µs`**, **`603,392 B`**, **`42/42` (`100%`) Parity** |

---

## 6. Revertibility Map (`--no-ff` Merge SHAs on `research/hearthmesh-v2`)

Base commit `main` remains untouched at **`f077688`**. Every stream and audit is independently revertible:

| First-Parent SHA | Summary |
| :---: | :--- |
| `9edf57a` | Phase 0 toolkit bootup, 34-cite lit review, 10-KPI spec, design contract, live GTK viewer |
| `356aea5` | Merge `research/hm2/corpus` (`a3b06fb`): energy model v2, SHA-256-disjoint corpus, runners |
| `6a9e743` | Official KVM `S14_C0_BASELINE` (`M0=34.37%`, `M1=45.56%`, `M2=52.76%`, `V2_PY_pre=40.81%`) |
| `7e9be04` | Merge `research/hm2/stream-a` (`d5fb70f`): Rust `CTEG-2`, `OP-eFuse v2`, `EVSI-Cue v2`, HMAC ckpt, `hearthd/mesh_orch.rs`, eBPF coalescing |
| `1ada688` | Merge `research/hm2/stream-b` (`ab33597`): `hearth_mesh_bridge.py` split, Python v2 mirror, push-wake, `DeepProbeWorker`, `core_alerts` |
| `f28b0e8` | C2 convergence: `42/42` (100%) Rust↔Python `EQ` parity & `98.44%` KVM score (`R3=2.65`, 72h Deception, 24h Cluster) |
| `193e6c2` | Merge `research/hm2/redteam` (`827ef0e`): Round 1 Law 4 audit (`REVISE`, `RC-01..14`) |
| `5afb791` | Tracker: mark `H13` `REVISED` |
| `bad17f1` | Merge `research/hm2/blue-hardening` (`9bba7fa`): structural fixes for `RC-01..14` |
| `80e8a68` | Tracker: advance to Round 2 Law 5 audit |
| `efc1b61` | Merge `research/hm2/redteam-r2` (`5f5b426`): Round 2 Law 5 audit (`REVISE`, `RC2-01..07`) |
| `cf1f417` | Merge `research/hm2/blue-hardening-r2` (`70ec172`): fixes for `RC2-01..07` + live Tier-0 fast-path + cold ckpt export |
| `f47f653` | Tracker: advance to Round 3 Final audit |
| `f44046c` | Merge `research/hm2/redteam-r3` (`ca4e687`): Round 3 Law 5 audit (`REVISE`, `RC3-01..02`) |
| `574d015` | Close `RC3-01` (`[:CAUSE_RING_SLOTS]`) & `RC3-02` (`<= 128` cluster cap) + regression tests |
| `91a2b25` | Merge `research/hm2/redteam-r3b` (`9cae771`): **Round 3b UNCONDITIONAL `ACCEPT`** |
| `9dd9473` | Tracker: mark `H13` & `H14` `ACCEPTED` |

---

## 7. Honest Limitations & Pre-Existing Issues (`Law 7`)

1. **`T2_15` (16h 2-event slow swarm across reboot):** Remains at `R1` (`SwarmR = 95.83%`, `23/24`) because `R3_LOG_THRESH = 2.65` (`Strict: 2.30`) was deliberately preserved to maintain zero regression on Session 7 `RC-15` (preventing low-evidence 2-event false escalation).
2. **`EVSI-Cue v2` composite subscore (`88.52%`):** Achieves `100.00%` Battery DeepProbe recall, `100.00%` AC low-`u` skip, and `100.00%` redundant-cue skip; the remaining gap reflects the real measured `54.08%` active cue energy reduction versus a theoretical `100%` ceiling.
3. **Pure-Python vs. native-Rust storm latency:** Under 5,000-event mixed storms, pure Python runs `p99 ≈ 309–426 µs` (`RT2_44` / `RT2B_16`), whereas the production zero-unsafe Rust `hearthd` hot path runs **`p99 = 1.849 µs`** on corpus and **`3.34 µs`** on mixed 5,000-event storms (`<= 50 µs` gate).
4. **Pre-existing out-of-scope test failures (not caused by Session 14):**
   - `hearth-probe` `deep::tests::{end_to_end_deep_bytes_analysis_*, friedman_ioc_*, ml_artifact_scanners_*}` (3 failures, untouched).
   - `hearthd --features live` `v2_039_*` and `v2_040_*` (2 container `overlayfs` failures: `"gate requires a supported local filesystem"`).
   - `tests/audit_policy` FreshClam test (1 failure due to host clock `2026-12-27`).
   - `tests/hearthshell/test_hearthshell_gate.py` `test_h2b_*` (`156.8 ms` vs `150.0 ms` host timing assertion in untouched `hearthshell_gate.py`).
5. **Silicon Energy Model v2 vs. Physical Hardware Watt-Meters:** Hourly energy figures (`0.732 J/hr` KVM, `1.142 J/hr` Rust, `25.806 J/hr` `M1`) derive from our deterministic Le Sueur–Heiser / Horowitz silicon model calibrated for modern Linux laptops (`PC10→C0` wakeup + burst compute + IPC + NVMe sync + RAM leakage); physical RAPL / battery-discharge validation on real laptop hardware remains valuable future work.
