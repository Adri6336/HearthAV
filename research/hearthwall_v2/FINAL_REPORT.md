# HearthWall v2 (Session 6) — Final Research & Graduation Report

- **Branch:** `research/hearthwall-v2` (`main` untouched at `631c343`)
- **Date:** December 26, 2026
- **Final Graduated Architecture:** **`HearthWall v2` (`H11★`, commit `771fead`)** — Adaptive, Stateful, Battery-Optimized, Deceptive & Slow-Scan/AI-APT Inbound Linux Firewall combining:
  - **Tier-00 Inline Normalization & Nanosecond Fast-Path** (rejecting `::ffff:` IPv4-mapped IPv6, IPv6 RH0, `>6` ext headers, tiny fragments, and illegal RFC 9293 TCP flags ahead of `99.36%` established/outbound bypass),
  - **Tier-A0 Pre-SLRU `ShadowSketch` (`64 KiB`, `2×2048`) + Tier-A Dual-Scale Continuous-Time Anytime-Valid `e-TRW`** (`τ_fast = 60 s`, `τ_slow = 24 h`, 7-day soft reset, keyed `SipHash-2-4` port projection + exact 8-port ring, capped benign-credit anti-washing, 0.0 Hz idle polling),
  - **Tier-B Dual-Granularity Decaying `PrefixSketch`** (`4×512` fine `/24` & `/64` + `2×512` coarse `/20` & `/48`, 6-hour continuous-time decay, keyed port/source bitmaps),
  - **Tier-C Exposed Public-Service Guard** (conntrack `established=true` support, HTTP/1.1 keep-alive rotation & pipelining, RFC 9112 §2.2 leading-CRLF trimming, RFC 3986 §5.2.4 dot-segment & 3-pass `%XX`/inline-slash canonicalization, anchored doc-safe CVE matching, preview-truncation-safe & body-phase-aware Slowloris accounting, multi-packet `ssh -p 443` safety, RFC 4253 SSH preamble detection, and 60 s decaying pre-auth rate),
  - **Energy-Budgeted Stateless Cryptographic Mirage & Coherent MTD (`EB-Mirage`)** (full 64-bit epoch `SipHash-2-4` SYN-cookie ISN, 6 coherent phantom OS stack personalities at `2.507 bits` Shannon entropy, `18.0×` zero-window ZWP micro-tarpit, `54 B` IPv4 / `74 B` IPv6 L2 Ethernet anti-amplification, isolated ZWP token bucket, immutable `40 ms` anchored Battery radio wake window capping adversarial rotating-IP radio drain `102×` from `806.1 J/hr` to `<= 7.9 J/hr`, and enforced `512`-slot fixed-RAM 24-hour LRU verified quarantine),
  - **Hardened Clang 18 eBPF `wall_xdp.bpf.c`** (RFC 6980/7112 fragmented NDP -> `HW_CONFLICT` dropped in Autonomous+Strict, RFC 4302 IPv6 `AH(51)` walk, RFC 1858 `FO==1`/`MF=1` first-frag TCP validation, 40-byte TCP option walk, triple-VLAN `0x8100`/`0x88a8`/`0x9100`, IPv4 `tot_len==0` & truncated IPv4/IPv6 rejection, and atomic `M==0` IPv6 fragment UDP validation), and
  - **Fail-Closed Python Policy & Telemetry Bridge (`firewall_adaptive.py`)** (`O_NOFOLLOW`/`O_NONBLOCK` 64 B bounded sysfs power detection supporting barrel AC + USB-C PD + dual-battery ThinkPads while ignoring Bluetooth `scope=Device` peripherals, arbitrary-precision int-safe redaction, `100%` Rust↔Python rule catalog parity, and zero PII/canary leakage).
- **Independent Read-Only Red-Team Audit Verdict:** **UNCONDITIONAL `ACCEPT`** (Law 5c Final Sign-Off on `771fead` — **`52` unseen SHA-256 disjoint adversarial & benign-twin probes** across **4 independent read-only rounds** [`20` Law 4 + `12` Law 5 + `12` Law 5b + `8` Law 5c], **`0` SHA-256 overlap** against all prior digests at every round, **all `27` root causes `RC-01`–`RC-27` cleanly closed**, `0.0%` unseen benign FPR, `0` privacy canary leaks, `git status --short HearthAV/` verified empty after every round)
- **Formal Research Monograph:** [`../papers/2026-12-26_HEARTHWALL_V2_ADAPTIVE_DECEPTIVE_FIREWALL_PAPER.md`](../papers/2026-12-26_HEARTHWALL_V2_ADAPTIVE_DECEPTIVE_FIREWALL_PAPER.md)

---

## 1. Headline Air-Gapped KVM & Release Rust Results (`M0` → `M6 / H11★`)

| Metric | Production Baseline (`M0`, `H1` ACCEPTED) | Naive Userspace IPS (`M1`, `H2` REJECTED) | Static Limit + Stateful Tarpit (`M2`, `H3` REJECTED) | Python Optimized (`M5b`, `H7` REVISED) | Final Graduated Rust/eBPF (`M6 / H11★`, ACCEPTED) | Improvement vs. `M0` / `M1` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **8-Metric Composite Score** | `64.15%` | `57.75%` | `57.31%` | `92.30%` | **`100.00%`** | **`+35.85 pp` vs `M0`** |
| **APT & Slow-Scan Recall (`APDR`)** | `25.00%` (`3/12`) | `58.33%` (`7/12`) | `41.67%` (`5/12`) | `100.00%` (`12/12`) | **`100.00%` (`12/12`)** | **`+75.00 pp`** |
| **Benign-Twin FPR (`BTFR`, lower=better)** | `0.00%` (`0/10`) | `20.00%` (`2/10`) | `30.00%` (`3/10`) | `0.00%` (`0/10`) | **`0.00%` (`0/10`)** | **Zero disruption** |
| **Active Cyber Deception (`DCPE`)** | `0.00%` (`0/6`) | `0.00%` (`0/6`) | `0.00%` (`0/6`) | `100.00%` (`6/6`) | **`100.00%` (`6/6`)** | **`2.507 b` MTD, `18.0×` tarpit** |
| **Anti-Spoofing & Evasion (`SPOF`)** | `16.67%` (`1/6`) | `33.33%` (`2/6`) | `16.67%` (`1/6`) | `100.00%` (`6/6`) | **`100.00%` (`6/6`)** | **`+83.33 pp`** |
| **Battery & Wi-Fi Energy (`BEEP`)** | `71.54%` | `10.33%` | `50.15%` | `71.70%` | **`100.00%`** | **`+28.46 pp` vs `M0`** |
| **1-Hour Laptop Energy (Horowitz + Balasubramanian)** | `5.924 J/hr` | `14.918 J/hr` | `59.892 J/hr` | `5.363 J/hr` | **`0.2246 J/hr`** | **`26.4×` vs `M0`, `66.4×` vs `M1`, `266.7×` vs `M2`** |
| **Idle Polling Wakeups / hr** | `0` | `36,000` | `3,600` | `0` | **`0`** | **0.0 Hz polling** |
| **Per-Packet Latency (`p50` / `p99`)** | `—` / `10.29 µs` | `—` / `7.90 µs` | `—` / `9.43 µs` | `—` / `26.29 µs` | **`0.044 µs` / `0.349 µs`** | **`71.6×` under `25 µs` SLA** |
| **Fixed Pre-Allocated Memory** | `272.4 KiB` | `1,053.3 KiB` | `390.1 KiB` | `432.0 KiB` | **`493.0 KiB`** | **Strictly `<= 512 KiB` L2 cap** |
| **Privacy, Non-Lockout & Rollback (`PRVS`)** | `100.00%` | `80.00%` | `80.00%` | `100.00%` | **`100.00%`** | **`0` leaks, `0` lockouts** |
| **Zero-Regression Gate (`ZREG`)** | `100.00%` | `100.00%` | `100.00%` | `100.00%` | **`100.00%`** | **`64/64` Rust, `23/23` Py/doc, `gen_docs --check` EXIT 0** |

![Security–Energy Pareto Frontier & 8-Metric Breakdown](reports/figures/s6_pareto_and_ablation.png)

---

## 2. Complete Hypothesis & Scientific Falsification Ledger (`H1`–`H11`)

Every hypothesis declared a falsifiable null hypothesis (`H0`) before code was written and preserved honest `REJECTED` / `REVISED` verdicts (Law 1 & Law 2):

| ID | Cycle | Verdict | Verified Quantitative Evidence & Scientific Lesson |
| :--- | :---: | :---: | :--- |
| **`H1`** | `S6-C0` | **ACCEPTED** | Quantified HearthWall v1 (`M0`) baseline blindness in air-gapped Linux 6.8 KVM: `APDR=25.0%` (`3/12`), `DCPE=0.0%`, `SPOF=16.67%`, `Overall=64.15%`, `5.924 J/hr`. |
| **`H2`** | `S6-C1` | **REJECTED** | Naive userspace IPS (`M1`, 10 Hz polling + unbounded flow maps) failed battery (`14.918 J/hr`, `36,000` idle wakes/hr, `BEEP=10.33%`), RAM (`1,053.3 KiB`), and benign workflow (`BTFR=20.0%`). Established empirical `E_ref_naive`. |
| **`H3`** | `S6-C1` | **REJECTED** | Static rate-limit + naive stateful tarpit (`M2`) triggered catastrophic **Wi-Fi radio tail explosion (`59.892 J/hr` — `4.0×` worse than `M1`!)**, `30.0%` benign FPR, and forged-source gateway/DNS reflection-ban Self-DoS (`SPOF=16.67%`). |
| **`H4`** | `S6-C1` | **REVISED** | Single-scale fast TRW (`M3`, Jung et al. 2004) preserved `0.0%` FPR and `0` idle wakeups (`4.021 J/hr`), but missed slow, distributed, stealth, and service-layer APT probes (`APDR=25.0%`, `DCPE=0.0%`, `Overall=63.82%`). |
| **`H5`** | `S6-C2` | **REVISED** | Dual-scale `e-TRW-Sketch` + Tier-C (`M4`) jumped `APDR` to `91.67%` (`11/12`, `0%` FPR), but KVM exposed SLRU cold-start flood eviction (`SPOF=66.67%`) and Python hash latency (`p99=111.52 µs`, `7.82 J/hr`). |
| **`H6`** | `S6-C2` | **REVISED** | Initial `EB-Mirage` (`M5`) hit `100%` `APDR`, `0%` `BTFR`, and `100%` `DCPE` (`2.58 b` entropy, `18×` tarpit), but KVM falsified battery energy: prolonged scanning woke Wi-Fi `400×/hr` (`16.27 J/hr` radio tail -> `24.28 J/hr` total, `p99=142.17 µs`). |
| **`H7`** | `S6-C2` | **REVISED** | Finite-challenge backoff + `16 KiB` Pre-SLRU `ShadowSketch` + Kirsch-Mitzenmacher double-hashing (`M5b`) achieved `100%` `APDR`/`DCPE`/`SPOF`/`PRVS`, `0%` `BTFR`, and cut Wi-Fi tail `12×` (`16.27 -> 1.36 J/hr`), but CPython bytecode hit an irreducible `3.99 J/hr` CPU ceiling (`p99=26.29 µs`, `Overall=92.30%`), proving compiled zero-unsafe Rust + eBPF (`H8`) is mandatory. |
| **`H8`** | `S6-C3` | **REVISED** | Graduated `M6` into zero-unsafe Rust `hearth-wall::inbound`, Clang 18 `wall_xdp.bpf.c`, and `firewall_adaptive.py` (`718a2f4`): `100.00%` internal benchmark (`0.2026 J/hr`, `p99=0.259 µs`, `444.5 KiB`). Independent Read-Only **Law 4 Wargame** (`20` disjoint probes) returned **`REJECT`** (`0/14` offensive, `3/6` benign, `0/8` C XDP), exposing **`RC-01`–`RC-14`**. |
| **`H9`** | `S6-C4` | **REVISED** | Remediated `RC-01`–`RC-14` (`e46bae7`, `100.00%` `M6`, `0.2230 J/hr`, `493.0 KiB`). Independent **Law 5 Unseen Audit** verified **`20/20` PASS on Round 1**, but returned **`REJECT`** on `12` brand-new disjoint probes (`1/8` offensive, `1/4` benign, `0/7` C XDP), exposing **`RC-15`–`RC-24`** (incl. `180 ms` Wi-Fi radio-tail chaining DoS at `806.1 J/hr`, multi-packet `ssh -p 443` `KEXINIT` FP, and 8-conn browser `128 B`-preview Slowloris FP). |
| **`H10`** | `S6-C5` | **REVISED** | Remediated `RC-15`–`RC-24` (`1527282`, `100.00%` `M6`, `0.2221 J/hr`, `493.0 KiB`). Independent **Law 5b Audit** verified **`12/12` PASS on Law 5** and **`9/12` PASS on 12 new unseen probes** (`100%` PASS across `EB-Mirage` multi-spacing `3.3–7.9 J/hr`, `74 B` IPv6 4,097-IP quarantine LRU, live C `wall_xdp.bpf.c` `5/5+5/5`, Python `7/7`, and `100%` catalog parity), returning **`REVISE`** for 3 final surgical issues **`RC-25`–`RC-27`**. |
| **`H11★`** | `S6-C6` | **ACCEPTED** | **Closed `RC-25`–`RC-27` (`771fead`): `100.00%` `M6` (`0.2246 J/hr` = `66.4×` below `M1`, `p50=0.044 µs`, `p99=0.349 µs`, `493.0 KiB`), `64/64` Rust tests, `23/23` Python/doc/shipment tests, `0` Clippy/rustdoc/BPF warnings, `gen_docs --check` EXIT 0, and UNCONDITIONAL Law 5c `ACCEPT` (`12/12` Law 5b recheck + `8/8` brand-new unseen probes, `0` overlap vs all `66` prior digests, all `27` root causes `RC-01`–`RC-27` closed)!** |

![Packet Tail Latency p99 & Four-Round Independent Read-Only Audit Convergence](reports/figures/s6_redteam_and_latency.png)

---

## 3. Four-Round Independent Read-Only Red-Team Audit Summary (`52` Unseen Probes, `RC-01`–`RC-27`)

| Round | Audit Commit | Disjoint Probes (Overlap) | Prior-Round Recheck | New Unseen Offensive | New Unseen Benign Twins | Live C `wall_xdp.bpf.c` | Verdict & Root Causes Found | Audit Report |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Round 1 (Law 4)** | `718a2f4` (`H8`) | `20` (`0` vs `22`) | — | `0 / 14` (`0.0%`) | `3 / 6` (`50.0%` FPR) | `0 / 8` blocked | **`REJECT`** (`RC-01`–`RC-14`) | [`H8_REDTEAM_AUDIT.md`](redteam/H8_REDTEAM_AUDIT.md) |
| **Round 2 (Law 5)** | `e46bae7` (`H9`) | `12` (`0` vs `42`) | **`20 / 20` R1 PASS** | `1 / 8` (`12.5%`) | `1 / 4` (`75.0%` FPR) | `0 / 7` blocked | **`REJECT`** (`RC-15`–`RC-24`) | [`H9_LAW5_AUDIT.md`](redteam/H9_LAW5_AUDIT.md) |
| **Round 3 (Law 5b)** | `1527282` (`H10`) | `12` (`0` vs `54`) | **`12 / 12` L5 PASS** | `6 / 8` (`75.0%`) | `3 / 4` (`25.0%` FPR) | **`5/5` atk + `5/5` ben** | **`REVISE`** (`RC-25`–`RC-27`) | [`H10_LAW5B_AUDIT.md`](redteam/H10_LAW5B_AUDIT.md) |
| **Round 4 (Law 5c)** | `771fead` (`H11★`) | `8` (`0` vs `66`) | **`12 / 12` L5b PASS** | **`5 / 5` (`100.0%`)** | **`3 / 3` (`0.0%` FPR)** | **`2/2` atk + `2/2` ben** | **UNCONDITIONAL `ACCEPT`** (`0` open) | [`H11_LAW5C_AUDIT.md`](redteam/H11_LAW5C_AUDIT.md) |

---

## 4. Production Changes & Revertibility Map

All graduated production files comply strictly with `DEVELOPMENT.md` and `AGENTS.md` (`#![forbid(unsafe_code)]`, `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]`, Rust `.rs <= 2,500` LOC, Python `<= 2,000` LOC & functions `< 300` LOC & `100%` docstrings, zero import cycles, Clang 18 `-Wall -Wextra -Werror -Wframe-larger-than=512`, `gen_docs.py --check` EXIT 0):

| File | LOC | Role & Revertibility |
| :--- | :---: | :--- |
| [`HearthAV/core/crates/hearth-wall/src/inbound/mod.rs`](../../HearthAV/core/crates/hearth-wall/src/inbound/mod.rs) | `1,001` | `InboundSentinel` facade: inline normalization, enforced `512`-slot LRU quarantine, Maimon `ShadowSketch`+`PrefixSketch` handling, `24 h` dual-scale `e-TRW`, and `EB-Mirage` integration. Opt-in (`InboundMode::Shadow` default). |
| [`HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs`](../../HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs) | `701` | Tier-C exposed public-service guard (`conntrack established=true`, HTTP pipelining, RFC 9112 CRLF, RFC 3986 dot-segment & 3-pass `%XX`/inline-slash canonicalization, anchored doc-safe CVE matching, preview-safe & body-phase Slowloris, multi-packet `ssh -p 443` safety). |
| [`HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs`](../../HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs) | `473` | Full 64-bit epoch `SipHash-2-4` SYN-cookie `EB-Mirage`, 6 coherent MTD personas, `54 B` IPv4 / `74 B` IPv6 anti-amplification, isolated ZWP bucket, immutable `40 ms` Battery wake anchor (`RC-15`). |
| [`HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs`](../../HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs) | `346` | Zero-eviction `64 KiB` `2×2048` `ShadowSketch` (`24 h` decay, 7-day reset) + dual-granularity `4×512` (`/24`/`/64`) + `2×512` (`/20`/`/48`) `PrefixSketch` (`6 h` decay) with `MAX_VALID_TS_NS` guards. |
| [`HearthAV/core/crates/hearth-wall/src/inbound/siphash.rs`](../../HearthAV/core/crates/hearth-wall/src/inbound/siphash.rs) | `220` | Zero-unsafe `SipHash-2-4` PRF (verified against Aumasson–Bernstein test vector), constant-time `ct_eq_u32`, keyed port bit/fingerprint, `PrefixKey::of` & `coarse_of`, and `is_ipv4_mapped_v6`. |
| [`HearthAV/core/crates/hearth-wall/src/inbound/tests.rs`](../../HearthAV/core/crates/hearth-wall/src/inbound/tests.rs) | `666` | Permanent offline Rust regression suite covering `M6` invariants and `RC-01`–`RC-27` (`64/64` `hearth-wall` tests PASS). |
| [`HearthAV/core/bpf/wall_xdp.bpf.c`](../../HearthAV/core/bpf/wall_xdp.bpf.c) | `355` | Hardened Clang 18 eBPF XDP parser: RFC 6980/7112 fragmented NDP -> `HW_CONFLICT`, RFC 4302 `AH(51)` walk, RFC 1858 `FO==1`/`MF=1`, 40-byte TCP option walk, triple-VLAN (`0x8100`/`0x88a8`/`0x9100`), IPv4 `tot_len==0` & truncated frame rejection, atomic `M==0` IPv6 UDP validation. |
| [`HearthAV/src/unified_core/firewall_adaptive.py`](../../HearthAV/src/unified_core/firewall_adaptive.py) | `323` | Fail-closed Python configuration validator, `O_NOFOLLOW`/`O_NONBLOCK` 64 B bounded sysfs power detector (barrel AC + USB-C PD + dual-battery ThinkPad + Bluetooth peripheral exclusion), BigInt-safe telemetry redaction, and `100%` Rust↔Python rule catalog parity. Registered in `subsystems.json` and `guard.py` `SOURCES`. |
| [`HearthAV/tests/unified_core/test_firewall_adaptive.py`](../../HearthAV/tests/unified_core/test_firewall_adaptive.py) | `134` | Permanent offline Python regression tests covering fail-closed validation, sysfs safety, USB-C PD, BigInt bounds, and zero canary leaks. |

**Instant Revertibility:** `InboundMode::Shadow` (default) and `InboundMode::Off` disable all enforcement and Mirage transmission while clearing quarantines in O(1) without touching existing `hearth-wall` outbound or `hearth-netlink` firewall paths; reverting the `HearthAV/` diff cleanly restores `main` (`631c343`).

---

## 5. Research Artifact Inventory

- Peer-reviewed survey (25 verified citations): [`LITERATURE_REVIEW.md`](LITERATURE_REVIEW.md)
- Formal 8-metric specification: [`DEFENSE_METRICS_SPEC.md`](DEFENSE_METRICS_SPEC.md)
- Chronological lab notebook & live state: [`LAB_NOTEBOOK.md`](LAB_NOTEBOOK.md), [`state/STATE.json`](state/STATE.json), [`state/hypotheses.json`](state/hypotheses.json)
- KVM & native Rust corpora/runners: [`corpus/`](corpus/) (`energy_model.py`, `network_corpus.py`, `firewall_architectures.py`, `wall_benchmark_runner.py`, `rust_bench_m6.py`)
- Live GTK 3 Scientific Research Viewer: [`gui/research_viewer_wall.py`](gui/research_viewer_wall.py)
- All 4 immutable Independent Read-Only Red-Team audits & harnesses: [`redteam/`](redteam/) (`H8_REDTEAM_AUDIT.md`, `H9_LAW5_AUDIT.md`, `H10_LAW5B_AUDIT.md`, `H11_LAW5C_AUDIT.md`, plus all `.py` harnesses and `.json` reports)
- Captured benchmark JSONs & publication figures: [`reports/`](reports/), [`reports/figures/s6_pareto_and_ablation.png`](reports/figures/s6_pareto_and_ablation.png), [`reports/figures/s6_redteam_and_latency.png`](reports/figures/s6_redteam_and_latency.png)
- Formal dated research paper: [`../papers/2026-12-26_HEARTHWALL_V2_ADAPTIVE_DECEPTIVE_FIREWALL_PAPER.md`](../papers/2026-12-26_HEARTHWALL_V2_ADAPTIVE_DECEPTIVE_FIREWALL_PAPER.md)
