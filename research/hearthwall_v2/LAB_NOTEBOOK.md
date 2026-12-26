# HearthWall v2 (Session 6) — Scientific Lab Notebook

- **Branch:** `research/hearthwall-v2`
- **Status:** `RUNNING` — Phase 5c · S6-C6 H11 Remediated (100.00%, 0.2246 J/hr, 12/12 Law-5b) -> Law 5c Final Unseen Audit
- **Started:** 2026-12-26 14:38:29 UTC · **Last Updated:** 2026-12-26 16:00:45 UTC
- **Secure VM Lab:** `READY` (Hardware KVM (hearthav-kvm-testvm:v1, Linux 6.8.0-163-generic, Landlock v4, -nic none) + Offline Rust/eBPF Lab (hearthav-lab:phase3), runs: 9)

## Headline Adaptive Firewall, Deception & Battery KPI Progression (KVM + Offline Rust Lab)

| Indicator / Metric | Baseline (`S6_C0_BASELINE`) | Current | Delta |
| :--- | :---: | :---: | :---: |
| `apt_recon_detection_pct` | `25.0` | `100.0` | `+75.00` |
| `benign_workflow_fpr_pct` | `0.0` | `0.0` | `+0.00` |
| `deception_effectiveness_pct` | `0.0` | `100.0` | `+100.00` |
| `spoof_and_evasion_resilience_pct` | `16.67` | `100.0` | `+83.33` |
| `battery_energy_efficiency_pct` | `71.6` | `100.0` | `+28.40` |
| `fuzz_latency_resilience_pct` | `100.0` | `100.0` | `+0.00` |
| `pkt_p99_us` | `6.812` | `0.349` | `-6.46` |
| `privacy_safety_and_reversibility_pct` | `100.0` | `100.0` | `+0.00` |
| `zero_regression_pct` | `100.0` | `100.0` | `+0.00` |
| `overall_wall_score_pct` | `64.16` | `100.0` | `+35.84` |
| `total_energy_j_hr` | `5.5903` | `0.2246` | `-5.37` |
| `energy_reduction_vs_naive` | `2.66` | `66.43` | `+63.77` |
| `idle_timer_wakeups_per_hr` | `0` | `0` | `+0` |
| `fixed_memory_kib` | `272.44` | `493.0` | `+220.56` |
| `pkt_p50_us` | `—` | `0.044` | `—` |
| `fastpath_bypass_pct` | `—` | `99.36` | `—` |
| `wifi_tx_bursts_hr` | `—` | `4` | `—` |
| `wifi_tx_tail_j_hr` | `—` | `0.1808` | `—` |
| `cpu_compute_j_hr` | `—` | `0.0313` | `—` |
| `os_fp_entropy_bits` | `—` | `2.507` | `—` |
| `tarpit_delay_multiplier` | `—` | `18.0` | `—` |

## Session 6 Hypotheses Ledger (`H1`+)

| ID | Cycle | Status | Branch | Commit | Title |
| :--- | :---: | :---: | :--- | :---: | :--- |
| **H1** | S6-C0 | **ACCEPTED** | `research/hearthwall-v2` | `—` | Quantify HearthWall v1 / hearth-netlink Baseline Blindness on Slow, Distributed, Stealth & Deception Metrics |
| **H2** | S6-C1 | **REJECTED** | `research/hearthwall-v2` | `—` | Naive Userspace Deep-Packet IPS (M1) Fails Laptop Battery, Tail-Latency & Flood-Memory Budgets |
| **H3** | S6-C1 | **REJECTED** | `research/hearthwall-v2` | `—` | Aggressive Static Rate-Limiter + Naive Stateful Tarpit (M2) Suffers Self-DoS, Wi-Fi Radio Battery-Drain & Workflow FPs |
| **H4** | S6-C1 | **REVISED** | `research/hearthwall-v2` | `—` | Single-Scale Fast TRW (M3, Jung et al. 2004) Achieves Low FPR on Fast Scans but Misses Slow, Distributed & Public-Service APT Recon |
| **H5** | S6-C2 | **REVISED** | `research/hearthwall-v2` | `—` | Dual-Scale Continuous-Time e-TRW-Sketch + Public-Service Guard (M4) Solves Slow/Distributed/AI-APT Detection with Zero Idle Wakeups |
| **H6** | S6-C2 | **REVISED** | `research/hearthwall-v2` | `—` | HearthWall v2 Full Synthesis (M5): e-TRW-Sketch + Energy-Budgeted Stateless Cryptographic Mirage & Coherent MTD (EB-Mirage) |
| **H7** | S6-C2 | **REVISED** | `research/hearthwall-v2` | `—` | HearthWall v2-Opt (M5b): Finite-Challenge EB-Mirage + 16 KiB Pre-SLRU Shadow Sketch + Kirsch-Mitzenmacher Double-Hashing + Zero-Parse Fast-Path |
| **H8** | S6-C3 | **REVISED** | `research/hearthwall-v2` | `—` | Graduate HearthWall v2 (M6) into Zero-Unsafe Rust hearth-wall::inbound + Clang 18 eBPF wall_xdp.bpf.c + Python Policy Bridge |
| **H9** | S6-C4 | **REVISED** | `research/hearthwall-v2` | `—` | Blue-Team Root-Cause Remediation of Law 4 RC-01..RC-14 Across Rust inbound, C eBPF wall_xdp.bpf.c & Python firewall_adaptive.py |
| **H10** |  | **REVISED** | `` | `—` | Law 5 Generalization Hardening (RC-15..RC-24: Anchored Radio Window, Full RFC 4302/6980 XDP, Preview-Safe Tier-C) |
| **H11** |  | **ACCEPTED** | `` | `—` | Law 5c Final Generalization Hardening (RC-25..RC-27: RFC 3986 Dot-Segment Norm, Maimon ShadowSketch Integration, HTTP Body Phase) |

### H1 — Quantify HearthWall v1 / hearth-netlink Baseline Blindness on Slow, Distributed, Stealth & Deception Metrics (`ACCEPTED`)
- **Cycle:** S6-C0 · **Owner:** Network Corpus & Energy Scientist · **Branch:** `research/hearthwall-v2` · **Commit:** `pending`
- **Problem:** Production HearthAV firewall (hearth-netlink 10s @seen/@burst TCP-SYN counter + wall_xdp.bpf.c Strict-only malformed check + outbound-centric hearth-wall) has never been evaluated against ultra-slow APT scans, distributed /24 & /64 sweeps, stealth flag/OS fingerprinting, public-server pre-auth recon, forged-source Self-DoS, or active cyber deception.
- **Hypothesis:** Measuring unmodified M0 baseline across all 12 threat scenarios, 10 regular-user benign twins, 6 deception suites, 6 anti-spoofing suites, and the 1-hour laptop energy model inside air-gapped KVM will expose APDR <= 35%, DCPE = 0%, and SPOF <= 50%, establishing an honest C0 baseline.
- **Null Hypothesis (`H0`):** M0 baseline already achieves APDR >= 80% and SPOF >= 80% without architectural upgrades.
- **Acceptance Criteria:** Deterministic KVM execution of S6_C0_BASELINE across all 8 metrics with 0 SHA-256 duplicates and reproducible JSON artifact.
- **Conclusion:** ACCEPTED: M0 baseline confirmed severe direct-intrusion blindness in KVM (APDR=25.0% [3/12], DCPE=0.0%, SPOF=16.67%, Overall=64.16%).

### H2 — Naive Userspace Deep-Packet IPS (M1) Fails Laptop Battery, Tail-Latency & Flood-Memory Budgets (`REJECTED`)
- **Cycle:** S6-C1 · **Owner:** Adaptive Firewall & Deception Architect · **Branch:** `research/hearthwall-v2` · **Commit:** `pending`
- **Problem:** Traditional NIDS/IPS (Suricata/Zeek/Python-polling pattern) copy every packet to userspace, maintain unbounded per-IP flow tables, and poll timers at 10 Hz.
- **Hypothesis:** M1 will burn > 15 J/hr (BEEP < 30%), suffer > 2,000 KiB heap bloat under 50k-IP SYN floods, and incur workflow FPs on WebRTC/CGNAT/LAN traffic, empirically establishing E_ref_naive and proving why a kernel-split zero-polling architecture is required.
- **Null Hypothesis (`H0`):** M1 achieves BEEP >= 85% and fixed_memory_kib <= 512 KiB while matching high APDR.
- **Acceptance Criteria:** Empirically falsify M1 on BEEP / memory / latency in KVM and record honest REJECTED verdict (Law 2).
- **Conclusion:** REJECTED (Law 2): M1 naive userspace IPS scored BEEP=10.34% (14.50 J/hr, 36,000 idle wakeups/hr, 1,053 KiB RAM), BTFR=20.0% FPs, and Overall=57.75%. Establishes E_ref_naive=14.90 J/hr.

### H3 — Aggressive Static Rate-Limiter + Naive Stateful Tarpit (M2) Suffers Self-DoS, Wi-Fi Radio Battery-Drain & Workflow FPs (`REJECTED`)
- **Cycle:** S6-C1 · **Owner:** Adaptive Firewall & Deception Architect · **Branch:** `research/hearthwall-v2` · **Commit:** `pending`
- **Problem:** PortSentry/Fail2ban/LaBrea-style firewalls ban aggressively on unverified SYNs and reply statefully to every closed-port probe.
- **Hypothesis:** M2 will fail SPOF (< 50%) via forged-source reflection-ban Self-DoS against gateway/DNS/CDN, explode Wi-Fi radio tail energy (Balasubramanian IMC 2009) under a scan flood (> 30 J/hr), and disrupt regular-user CGNAT/restart workflows (BTFR >= 10%).
- **Null Hypothesis (`H0`):** M2 resists forged-source reflection-ban attacks and Wi-Fi TX battery drain while keeping BTFR <= 1%.
- **Acceptance Criteria:** Empirically falsify M2 on SPOF, BEEP, and BTFR in KVM and record REJECTED verdict (Law 2).
- **Conclusion:** REJECTED (Law 2): M2 static rate-limit + naive stateful tarpit suffered catastrophic Wi-Fi TX radio tail explosion (59.71 J/hr = 4.0x WORSE than M1!), 30.0% workflow FPR, and forged-source Self-DoS (SPOF=16.67%).

### H4 — Single-Scale Fast TRW (M3, Jung et al. 2004) Achieves Low FPR on Fast Scans but Misses Slow, Distributed & Public-Service APT Recon (`REVISED`)
- **Cycle:** S6-C1 · **Owner:** Adaptive Firewall & Deception Architect · **Branch:** `research/hearthwall-v2` · **Commit:** `pending`
- **Problem:** Classical TRW detects rapid vertical scans in 4-5 probes with low FPR, but uses a single short window and per-IP state without prefix sketches, public-service DPI, or deception.
- **Hypothesis:** M3 will keep BTFR = 0% and catch fast vertical scans, but drop APDR below 60% by missing 6-hour ultra-slow scans (T02), distributed /24 & /64 sweeps (T03), public-server pre-auth/CVE/Slowloris recon (T06/T09/T11), and yielding DCPE = 0%.
- **Null Hypothesis (`H0`):** Single-scale TRW achieves APDR >= 95% and DCPE >= 90% without multi-scale sketches or deception.
- **Acceptance Criteria:** Quantify exact M3 recall gaps and record REVISED verdict motivating M4.
- **Conclusion:** REVISED: M3 single-scale fast TRW preserved 0% FPR and 0 idle wakeups (3.69 J/hr), but missed slow, distributed, stealth, and service-layer APT probes (APDR=25.0%, DCPE=0.0%, Overall=63.84%).

### H5 — Dual-Scale Continuous-Time e-TRW-Sketch + Public-Service Guard (M4) Solves Slow/Distributed/AI-APT Detection with Zero Idle Wakeups (`REVISED`)
- **Cycle:** S6-C2 · **Owner:** Adaptive Firewall & Deception Architect · **Branch:** `research/hearthwall-v2` · **Commit:** `pending`
- **Problem:** Detecting ultra-slow (hours), distributed (/24 & /64), credit-washed AI-APT, and exposed-service recon in <= 512 KiB fixed RAM with 0 Hz idle polling and 0% workflow FPR.
- **Hypothesis:** Combining lazy Cohen-Strauss dual-scale continuous-time decay (tau_fast=60s, tau_slow=6h), anytime-valid Ville e-processes with capped benign-credit dampening, SPICE lateral-port rarity weights, a 4x1024 decaying Count-Min + HLL-lite /24 & /64 prefix sketch, Tier-00 established bypass, and Tier-C Public-Service Guard will raise APDR >= 91% and BEEP >= 94% with BTFR = 0% and 0 idle wakeups/hr (while still lacking active deception DCPE).
- **Null Hypothesis (`H0`):** Long-horizon 6h decay causes benign workflow drift (BTFR > 1%), or bounded sketch misses T02/T03/T10.
- **Acceptance Criteria:** APDR >= 91.0%, BTFR = 0.0%, BEEP >= 94.0%, idle_timer_wakeups_per_hr = 0, fixed_memory_kib <= 512 KiB.
- **Conclusion:** REVISED: M4 jumped APDR to 91.67% (11/12) with 0.0% FPR and 0 idle wakes, but KVM exposed two genuine flaws: (1) 10k-IP flood evicted probe #1 from 512-slot probation SLRU (SPOF=66.67%), (2) repeated ipaddress parsing & 6x SipHash caused p99=100.79 us & 7.42 J/hr CPU.

### H6 — HearthWall v2 Full Synthesis (M5): e-TRW-Sketch + Energy-Budgeted Stateless Cryptographic Mirage & Coherent MTD (EB-Mirage) (`REVISED`)
- **Cycle:** S6-C2 · **Owner:** Adaptive Firewall & Deception Architect · **Branch:** `research/hearthwall-v2` · **Commit:** `pending`
- **Problem:** Silent drop gives attackers free ground truth and cannot distinguish forged-source reflection-ban spoofing from real non-spoofed attackers; naive tarpits cause Wi-Fi radio battery-drain DoS and state exhaustion.
- **Hypothesis:** Adding EB-Mirage (SipHash-2-4 stateless SYN-cookie ISN encoding 0 B per-port state, coherent epoch-rotated OS stack personalities >= 2.0 bits entropy, win=16->0 ZWP micro-tarpit >= 10x attacker delay, cryptographic return-routability gate before active bans, dynamic open-port exclusion, strict <= 1.0x anti-amplification, and Wi-Fi-tail-aware global <= 8 pkt/s + per-peer TX token bucket) will achieve APDR = 100%, BTFR = 0%, DCPE = 100%, SPOF = 100%, BEEP >= 95%, FRLA = 100%, PRVS = 100%, and overall >= 98%.
- **Null Hypothesis (`H0`):** Adding active deception violates BEEP (< 92%), breaks anti-amplification, collides with open services, or fails forged-source / cookie-replay tests.
- **Acceptance Criteria:** overall_wall_score_pct >= 98.0%, APDR = 100%, BTFR = 0%, DCPE = 100%, SPOF = 100%, BEEP >= 95%, pkt_p99_us <= 25.0, PRVS = 100%.
- **Conclusion:** REVISED: M5 hit 100.0% APDR (12/12), 0.0% FPR, and 100.0% DCPE (2.58b entropy, 18x tarpit), but KVM falsified energy & latency gates: prolonged 3s-spaced scanner triggered 400 uncoalesced Wi-Fi TX tails (16.27 J/hr!), SLRU cold-start flood eviction failed (SPOF=83.33%), and p99=103.87 us. Opens H7.

### H7 — HearthWall v2-Opt (M5b): Finite-Challenge EB-Mirage + 16 KiB Pre-SLRU Shadow Sketch + Kirsch-Mitzenmacher Double-Hashing + Zero-Parse Fast-Path (`REVISED`)
- **Cycle:** S6-C2 · **Owner:** Adaptive Firewall & Deception Architect · **Branch:** `research/hearthwall-v2` · **Commit:** `pending`
- **Problem:** M5 (H6 REVISED) hit 100% APDR/DCPE and 0% FPR, but KVM revealed 3 root causes: (1) prolonged SYN-only scanner woke Wi-Fi TX radio 400x/hr (16.27 J/hr), (2) 10k-IP spoof flood evicted probe #1 from probation SLRU before probe #2 arrived, (3) redundant ipaddress parsing & 6x SipHash rounds caused p99=103.87 us and 7.45 J/hr CPU.
- **Hypothesis:** Adding (a) Finite-Challenge Mirage Backoff (K_challenge=3 stateless SYN-ACKs per peer per 10-min epoch, then 0-TX silent drop for unverified scanners — cutting Wi-Fi tail energy >50x), (b) a 16 KiB zero-eviction 2x2048 decaying Pre-SLRU Host Shadow Sketch promoting repeat slow scanners directly to protected SLRU despite arbitrary spoof floods, and (c) Zero-Parse Tier-00 fast-path + Kirsch-Mitzenmacher double-hashing (1 keyed hash instead of 6) will raise M5b to APDR=100%, BTFR=0%, DCPE=100%, SPOF=100%, BEEP>=92%, pkt_p99_us<=20 us, Overall>=98.5%.
- **Null Hypothesis (`H0`):** Finite-challenge backoff reduces DCPE (<100%), shadow sketch introduces false positives on benign twins (BTFR>0%), or Python p99 remains >25 us.
- **Acceptance Criteria:** Overall >= 98.5%, APDR = 100%, BTFR = 0%, DCPE = 100%, SPOF = 100%, BEEP >= 92%, pkt_p99_us <= 20.0, fixed_memory_kib <= 512 KiB.
- **Conclusion:** REVISED: M5b achieved 100% APDR, 0% BTFR, 100% DCPE, 100% SPOF (16 KiB shadow sketch defeated 10k-IP flood!), 100% PRVS, and slashed Wi-Fi tail 12x (16.27 -> 1.36 J/hr, Overall=92.30%), BUT CPython bytecode still burned 3.99 J/hr CPU (p99=26.29 us), proving native compiled zero-unsafe Rust + eBPF XDP (H8) is needed to achieve >50x energy reduction and sub-microsecond p99.

### H8 — Graduate HearthWall v2 (M6) into Zero-Unsafe Rust hearth-wall::inbound + Clang 18 eBPF wall_xdp.bpf.c + Python Policy Bridge (`REVISED`)
- **Cycle:** S6-C3 · **Owner:** Rust Core, eBPF & Python Integration Engineer · **Branch:** `research/hearthwall-v2` · **Commit:** `pending`
- **Problem:** Python M5b proved algorithmic optimality (100% APDR/DCPE/SPOF/PRVS, 0% BTFR) but CPython overhead burns 3.99 J/hr (p99=26.29 us) and K_challenge=3 uncoalesced replies trigger 3 Wi-Fi tails per scan wave.
- **Hypothesis:** Graduating HearthWall v2 into zero-unsafe, zero-allocation compiled Rust (hearth-wall::inbound) with Radio-Coalesced Finite-Challenge EB-Mirage (K=1 battery / <=200ms burst window), Clang 18 eBPF XDP stealth-probe telemetry (wall_xdp.bpf.c), and a flat Python policy/simulation bridge will achieve Overall >= 99.5%, APDR=100%, BTFR=0%, DCPE=100%, SPOF=100%, BEEP >= 96% (>50x energy reduction vs M1), pkt_p99_us <= 2.0 us, 0 clippy/rustdoc warnings, and gen_docs --check EXIT 0.
- **Null Hypothesis (`H0`):** Rust zero-unsafe implementation fails clippy/rustdoc/eBPF verification, exceeds 512 KiB budget, drops below 50x energy reduction, or introduces regressions in existing 96 Rust / Python suites.
- **Acceptance Criteria:** Overall >= 99.5%, APDR=100%, BTFR=0%, DCPE=100%, SPOF=100%, BEEP >= 96%, pkt_p99_us <= 2.0 us, cargo test/clippy/doc -D warnings PASS, Clang 18 BPF compile PASS, gen_docs --check EXIT 0.
- **Conclusion:** REVISED after Law 4 Independent Read-Only Red-Team Wargame (REJECT: 0/14 unseen offensive probes defended, 3/6 benign twins clean, 0/8 live C XDP evasions blocked, 14 real root causes RC-01..RC-14 exposed). Opened H9 Blue-Team root-cause remediation.

### H9 — Blue-Team Root-Cause Remediation of Law 4 RC-01..RC-14 Across Rust inbound, C eBPF wall_xdp.bpf.c & Python firewall_adaptive.py (`REVISED`)
- **Cycle:** S6-C4 · **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/hearthwall-v2` · **Commit:** `pending`
- **Problem:** Law 4 Read-Team Wargame exposed 14 real root causes: RC-01 unkeyed port_bit collisions, RC-02 Maimon FIN|ACK bypass, RC-03 established fastpath bypassing normalization & Tier-C split/Slowloris, RC-04 keep-alive buffer saturation/URL-encoded CVEs/33B Slowloris/port hardcoding, RC-05 Tier-C benign-twin FPs (docs URLs, non-decrementing Slowloris, non-decaying healthchecks), RC-06 ::ffff IPv4-mapped split, RC-07/RC-08 multi-scale decay ceilings & 12h cliff, RC-09 write-only exhaustible verified_quarantine, RC-10 5-bit epoch wraparound 32-min replay, RC-11 650.9 J/hr Wi-Fi tail drain & ZWP starvation & ts=0/u64::MAX edge cases, RC-12 IPv6 >=74B anti-amp & ECN-SYN, RC-13 wall_xdp.bpf.c live C evasions, RC-14 firewall_adaptive.py crashes/sysfs symlinks/device-battery bug.
- **Hypothesis:** Closing all 14 root causes architecturally (keyed SipHash port hashing + exact small port-set, Maimon FIN|ACK slow-channel tracking, normalization BEFORE fastpath + Tier-C flow-state tracking for established opening prefixes, URL-canonicalized path-boundary CVE detector + multi-request HTTP line parser + proper Slowloris completion decrement + healthcheck decay, canonical IPv4-mapped normalization, 3-tier 48h/6h/60s & /22+/56 aggregate prefix sketches, fixed-slot TTL-LRU enforced verified_quarantine inside 512 KiB budget, full 64-bit epoch in SipHash cookie MAC, separate reserved ZWP TX bucket + battery radio-tail cap <= 12 tails/hr + monotonic clock guards, IPv6 >=74B anti-amp & ECN-SYN mirage, hardened wall_xdp.bpf.c RFC 6980/1858/VLAN/NOP-loop checks, and O_NOFOLLOW bounded sysfs & strict Python validation) will pass 20/20 Law 4 Wargame + 100% M6 benchmark (<= 0.30 J/hr, p99 <= 2 us, <= 512 KiB) + 0 regressions.
- **Null Hypothesis (`H0`):** Hardening introduces benign-twin FPs (BTFR > 0%), breaches 512 KiB RAM / 0.30 J/hr energy / 2 us p99, breaks Clang 18 BPF -Wframe-larger-than=512, or leaves Law 4 / Law 5 residual bypasses.
- **Acceptance Criteria:** 20/20 Law 4 Wargame PASS (14/14 offensive + 6/6 benign twins + 8/8 live C XDP + Python hardened), M6 Overall = 100.0% (<= 0.30 J/hr, p99 <= 2.0 us, RAM <= 512 KiB), cargo test/clippy/doc -D warnings PASS, Clang 18 BPF PASS, gen_docs --check EXIT 0, ready for Law 5 Unseen Generalization Audit.
- **Conclusion:** Independent Read-Only Law 5 Audit on e46bae7 confirmed 20/20 PASS on Round 1 Law 4, but returned REJECT on 12 brand-new SHA-256 disjoint unseen probes (1/8 offensive, 1/4 benign twins, 0/7 C XDP): uncovered 10 deep root causes (RC-15..RC-24), including 180ms Wi-Fi radio-tail keep-alive chaining DoS (806.1 J/hr, 99% duty), distributed Maimon /24+/64 prefix bypass, HTTP pipelining/leading-CRLF/128-slash CVE smuggling, 257B Slowloris & RFC 4253 SSH preamble, IPv6 AH(51) & Adaptive fragmented-NDP & atomic-frag UDP XDP evasions, Python BigInt OverflowError & USB-C PD misclassification, and 3 critical benign-twin regressions (multi-packet ssh -p 443 KEXINIT drop, 8-conn browser 128B-preview Slowloris FP, deep docs URLs). Superseded by H10.

### H10 — Law 5 Generalization Hardening (RC-15..RC-24: Anchored Radio Window, Full RFC 4302/6980 XDP, Preview-Safe Tier-C) (`REVISED`)
- **Cycle:** — · **Owner:** — · **Branch:** `—` · **Commit:** `pending`
- **Problem:** —
- **Hypothesis:** —
- **Null Hypothesis (`H0`):** H0: Anchored 40ms Battery wake windows, distributed Maimon prefix accounting, pipelined/inline-collapsed CVE scanning, preview-complete Slowloris, clean SSH-on-443 banner tracking, AH(51)/HW_CONFLICT XDP hardening, and int-safe/USB-C-PD Python bridge still regress M6 latency/energy/FPR or fail unseen Law 5b generalization.
- **Acceptance Criteria:** —
- **Conclusion:** Independent Read-Only Law 5b Audit on 1527282 confirmed 12/12 PASS on Law 5 re-check and 9/12 PASS on 12 brand-new SHA-256 disjoint probes (100% PASS across EB-Mirage multi-spacing, 74B IPv6 quarantine LRU, live C wall_xdp.bpf.c 5/5+5/5, Python firewall_adaptive.py 7/7, and 100% catalog parity), returning REVISE for 3 final surgical root causes (RC-25 RFC 3986 dot-segment /. bypass of Docker API anchor; RC-26 single-IP Maimon eviction-flood bypass of ShadowSketch; RC-27 HTTP POST YAML body false-positive after \r\n\r\n). Superseded by H11.

### H11 — Law 5c Final Generalization Hardening (RC-25..RC-27: RFC 3986 Dot-Segment Norm, Maimon ShadowSketch Integration, HTTP Body Phase) (`ACCEPTED`)
- **Cycle:** — · **Owner:** — · **Branch:** `—` · **Commit:** `pending`
- **Problem:** —
- **Hypothesis:** —
- **Null Hypothesis (`H0`):** H0: Uniform RFC 3986 single-dot segment stripping, Maimon ShadowSketch queries, and in_http_body phase tracking regress M6/Law-5/Law-5b or fail unseen Law 5c generalization.
- **Acceptance Criteria:** —
- **Conclusion:** ACCEPTED (UNCONDITIONAL Law 5c ACCEPT on commit 771fead): Part A 12/12 PASS on Law 5b re-check; Part B 8/8 PASS on brand-new SHA-256 disjoint probes (0 overlap vs all 66 prior digests; 5/5 unseen offensive, 3/3 unseen benign twins at 0.0% FPR, 4/4 live C wall_xdp.bpf.c checks, 5/5 Python checks, 0 canary leaks). All 27 independent Red-Team root causes (RC-01..RC-27) cleanly remediated at architectural roots. Production HearthWall v2 achieves 100.00% overall score, 0.2246 J/hr (66.43x below M1 naive, 266.7x below M2), p50=0.044us / p99=0.349us, 493.0 KiB fixed RAM, 0 unsafe, 64/64 Rust tests, 23/23 Python/doc/shipment tests, 0 clippy/rustdoc/BPF warnings, gen_docs --check EXIT 0.

## Recorded Benchmark Cycles

- **`S6_C0_BASELINE`** (2026-12-26 14:45:17 UTC): Unmodified HearthWall v1 / hearth-netlink baseline (M0) in air-gapped KVM
  - Summary: `{"apt_recon_detection_pct": 25.0, "battery_energy_efficiency_pct": 71.6, "benign_workflow_fpr_pct": 0.0, "deception_effectiveness_pct": 0.0, "energy_reduction_vs_naive": 2.66, "fixed_memory_kib": 272.44, "fuzz_latency_resilience_pct": 100.0, "idle_timer_wakeups_per_hr": 0, "overall_wall_score_pct": 64.16, "pkt_p99_us": 6.812, "privacy_safety_and_reversibility_pct": 100.0, "spoof_and_evasion_resilience_pct": 16.67, "total_energy_j_hr": 5.5903, "zero_regression_pct": 100.0}`
- **`S6_C1_M5_INITIAL`** (2026-12-26 14:45:17 UTC): Controlled M0..M5 ablation in air-gapped KVM (exposes Wi-Fi TX tail & SLRU cold-start flood gaps)
  - Summary: `{"apt_recon_detection_pct": 100.0, "battery_energy_efficiency_pct": 70.38, "benign_workflow_fpr_pct": 0.0, "deception_effectiveness_pct": 100.0, "energy_reduction_vs_naive": 0.63, "fixed_memory_kib": 416.0, "fuzz_latency_resilience_pct": 66.67, "idle_timer_wakeups_per_hr": 0, "overall_wall_score_pct": 90.05, "pkt_p99_us": 103.871, "privacy_safety_and_reversibility_pct": 100.0, "spoof_and_evasion_resilience_pct": 83.33, "total_energy_j_hr": 23.7308, "zero_regression_pct": 100.0}`
- **`S6_C2_H7_M5B_PY`** (2026-12-26 14:47:20 UTC): H7 (M5b Python): Finite-Challenge EB-Mirage + 16 KiB Pre-SLRU Shadow Sketch + Double-Hashing in KVM
  - Summary: `{"apt_recon_detection_pct": 100.0, "battery_energy_efficiency_pct": 71.7, "benign_workflow_fpr_pct": 0.0, "deception_effectiveness_pct": 100.0, "energy_reduction_vs_naive": 2.83, "fixed_memory_kib": 432.0, "fuzz_latency_resilience_pct": 66.67, "idle_timer_wakeups_per_hr": 0, "overall_wall_score_pct": 92.3, "pkt_p99_us": 26.288, "privacy_safety_and_reversibility_pct": 100.0, "spoof_and_evasion_resilience_pct": 100.0, "total_energy_j_hr": 5.3625, "zero_regression_pct": 100.0}`
- **`S6_C3_H8_M6_RUST_PROD`** (2026-12-26 14:56:58 UTC): H8 (M6 Graduated Production Rust hearth-wall::inbound + Clang 18 eBPF wall_xdp.bpf.c + Python bridge)
  - Summary: `{"apt_recon_detection_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_workflow_fpr_pct": 0.0, "cpu_compute_j_hr": 0.0093, "deception_effectiveness_pct": 100.0, "energy_reduction_vs_naive": 73.64, "fastpath_bypass_pct": 99.36, "fixed_memory_kib": 444.5, "fuzz_latency_resilience_pct": 100.0, "idle_timer_wakeups_per_hr": 0, "os_fp_entropy_bits": 2.542, "overall_wall_score_pct": 100.0, "pkt_p50_us": 0.021, "pkt_p99_us": 0.259, "privacy_safety_and_reversibility_pct": 100.0, "spoof_and_evasion_resilience_pct": 100.0, "tarpit_delay_multiplier": 18.0, "total_energy_j_hr": 0.2026, "wifi_tx_bursts_hr": 4, "wifi_tx_tail_j_hr": 0.1808, "zero_regression_pct": 100.0}`
- **`S6_C4_H9_BLUE_REMEDIATION`** (2026-12-26 15:23:53 UTC): H9 Blue-Team Root-Cause Remediation (RC-01..RC-14 across Rust hearth-wall::inbound, C wall_xdp.bpf.c, Python firewall_adaptive.py)
  - Summary: `{"apt_recon_detection_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_workflow_fpr_pct": 0.0, "cpu_compute_j_hr": 0.0298, "deception_effectiveness_pct": 100.0, "energy_reduction_vs_naive": 66.88, "fastpath_bypass_pct": 99.36, "fixed_memory_kib": 493.0, "fuzz_latency_resilience_pct": 100.0, "idle_timer_wakeups_per_hr": 0, "os_fp_entropy_bits": 2.507, "overall_wall_score_pct": 100.0, "pkt_p50_us": 0.044, "pkt_p99_us": 0.352, "privacy_safety_and_reversibility_pct": 100.0, "spoof_and_evasion_resilience_pct": 100.0, "tarpit_delay_multiplier": 18.0, "total_energy_j_hr": 0.223, "wifi_tx_bursts_hr": 4, "wifi_tx_tail_j_hr": 0.1808, "zero_regression_pct": 100.0}`
- **`S6_C5_H10_LAW5_HARDENING`** (2026-12-26 15:42:08 UTC): H10 Law-5 Generalization Hardening (RC-15..RC-24: Anchored Radio Window, AH51/RFC6980 XDP, Pipelined/Preview-Safe Tier-C)
  - Summary: `{"apt_recon_detection_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_workflow_fpr_pct": 0.0, "cpu_compute_j_hr": 0.0289, "deception_effectiveness_pct": 100.0, "energy_reduction_vs_naive": 67.15, "fastpath_bypass_pct": 99.36, "fixed_memory_kib": 493.0, "fuzz_latency_resilience_pct": 100.0, "idle_timer_wakeups_per_hr": 0, "os_fp_entropy_bits": 2.507, "overall_wall_score_pct": 100.0, "pkt_p50_us": 0.044, "pkt_p99_us": 0.351, "privacy_safety_and_reversibility_pct": 100.0, "spoof_and_evasion_resilience_pct": 100.0, "tarpit_delay_multiplier": 18.0, "total_energy_j_hr": 0.2221, "wifi_tx_bursts_hr": 4, "wifi_tx_tail_j_hr": 0.1808, "zero_regression_pct": 100.0}`
- **`S6_C6_H11_FINAL_HARDENING`** (2026-12-26 15:54:35 UTC): H11 Final Law-5b Remediation (RC-25..RC-27: RFC 3986 Dot-Segment Norm, Maimon ShadowSketch, HTTP Body Phase)
  - Summary: `{"apt_recon_detection_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_workflow_fpr_pct": 0.0, "cpu_compute_j_hr": 0.0313, "deception_effectiveness_pct": 100.0, "energy_reduction_vs_naive": 66.43, "fastpath_bypass_pct": 99.36, "fixed_memory_kib": 493.0, "fuzz_latency_resilience_pct": 100.0, "idle_timer_wakeups_per_hr": 0, "os_fp_entropy_bits": 2.507, "overall_wall_score_pct": 100.0, "pkt_p50_us": 0.044, "pkt_p99_us": 0.349, "privacy_safety_and_reversibility_pct": 100.0, "spoof_and_evasion_resilience_pct": 100.0, "tarpit_delay_multiplier": 18.0, "total_energy_j_hr": 0.2246, "wifi_tx_bursts_hr": 4, "wifi_tx_tail_j_hr": 0.1808, "zero_regression_pct": 100.0}`
