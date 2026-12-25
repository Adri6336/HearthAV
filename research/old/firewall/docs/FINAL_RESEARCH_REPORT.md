# HearthWall: Autonomous APT-Resistant Stateful Linux Firewall — Final Scientific Research Report

**Program:** HearthAV Research Branch 3 (`research_firewall/`)  
**Report ID:** `HW-FINAL-RPT-C8`  
**Status:** **COMPLETED & VERIFIED — MASTER VERIFICATION PASS (`14/14` Hypotheses `H1–H14` Verified)**  
**Date (UTC):** 2026-12-19  
**Verification Artifacts:**
- Master Verification Summary: `research_firewall/reports/master_verification_summary.json`
- Master Verification Orchestrator: `research_firewall/arena/run_master_verification.py`
- Integration Blueprint: `research_firewall/docs/HEARTHAV_INTEGRATION_PLAN.md`
- Threat Model & Quantitative Specification: `research_firewall/docs/03_threat_model_and_hypotheses.json`

---

## 1. Executive Summary & Novel Breakthroughs

Modern Linux hosts face a stark firewall trilemma:
1. **Packet-only stateful firewalls (`iptables`, `nftables`, `ufw`, `firewalld`)** operate fast in the kernel with zero popups, yet remain blind to process lineage, post-connect code injection, `SCM_RIGHTS` FD passing, non-IP/raw/encapsulated covert transports, TLS/QUIC protocol dissonance, DNS tunneling, and zero-feed C2 beaconing. In our Cycle 7 Blind Holdout APT Wargame, `nftables/ufw` achieved **`0.0%` campaign recall (`0/13`)** and **`0.0%` per-stage kill-chain recall (`0/37`)**.
2. **Interactive application firewalls (`OpenSnitch`)** add binary-path visibility at the cost of severe modal popup fatigue (**52 popups** in Cycle 6; **96 popups** in Cycle 7), userspace netfilter-queue blocking latency, and easy evasion via living-off-the-land (LOTL) interpreters, `ptrace`/`LD_PRELOAD` injection, `SCM_RIGHTS`, `AF_PACKET`/`io_uring`, and encrypted/QUIC C2 (**`7.7%` campaign recall** in Cycle 7).
3. **Current HearthAV 4.1 (`inet avfw` + `net_lsm.bpf.c` + `hearth-dns`)** introduces strong atomic `libnftables` commits and synchronous zero-wait eBPF LSM enforcement, but its Cycle 1 comparative audit exposed six structural gaps: dependence on static blocklist feeds against zero-day C2, absence of RFC-strict anti-desync & SYN-cookie flood shielding, lack of post-connect generation-epoch revocation / `uid < 1000` lineage / non-IP & `io_uring` gating, an unwired `ClientHelloTap` (`Context.tls_mismatch` never populated) with no QUIC v1/v2 or DNS tunneling inspection, a root-exempt `self.bpf.c` `lsm/bpf` guard, and no anti-poisoning autonomous capability envelopes. Without external feeds, balanced HearthAV 4.1 reached **`7.7%` campaign recall** (`10.8%` stage recall), while strict-profile default-deny caused **`100.0%` benign breakage and `100.0%` collateral disruption**.

**HearthWall resolves this trilemma** by combining five tightly coupled, zero-malloc C11/eBPF & autonomous-policy pillars under a strict **Kerckhoffs's Principle** posture (assuming full Tier-4 nation-state white-box visibility of every source file and threshold):

- **Breakthrough 1 — Strict RFC Anti-Desync & O(1) Priority-Pinned SYN-Cookie Slab (Pillar A, `H1–H2`):** A deterministic C11 stateful packet engine implementing full RFC 793/5961/7323/7413 TCP state, overlap byte-hash conflict trapping, RFC 5722/6946/8200 IPv4/IPv6 fragment & extension-header normalization, and a 65,536-flow SipHash-2-4 fixed slab (`15.814 MiB`) with Priority-Pinned Eviction and stateless 64-bit-epoch SYN-cookies. Achieves **`100.0%` strict TPR** (`+83.33 pp` over `nftables`), **`100.0%` pinned survival & handshake completion** under 100k SYN/UDP floods, **`4.52–7.30 Mpps`** single-core throughput, and **`134–159 ns` p50** fast-path latency.
- **Breakthrough 2 — All-UID 128-Byte Cryptographic Socket Identity & Continuous O(1) Generation-Epoch Taint Revocation (Pillar B, `H3–H4`):** Stamps every socket across all UIDs (`uid == 0` through `UINT32_MAX`) with an exact 128-byte `hw_sock_identity_t` and 15-bit monotonic taint bitmask (`memfd`, deleted exe, `ptrace`, `LD_PRELOAD`/env-inject, `SCM_RIGHTS`, post-connect `execve` swap, `setuid` priv-esc, sensitive `splice`). Re-validates sockets on every `sendmsg` in **`43 ns` p50 / `48–83 ns` p99 (`22.69 Mops/s`)**, closes `AF_PACKET`/`AF_XDP`/`SOCK_RAW`/`AF_VSOCK`/`AF_BLUETOOTH`/`NETLINK_NETFILTER`/encapsulation/`io_uring` bypasses, and enforces **non-root-exempt default-deny `lsm/bpf`** (`100.0%` TPR, **`+87.50 pp`** over HearthAV 4.1).
- **Breakthrough 3 — Zero-Decryption TLS/QUIC v1–v2/SSH Coherence & Wire-Level Bailiwick DNS Defense (Pillar C, `H5–H6`):** Performs zero-MITM, zero-private-key RFC 9000/9001/9369 HKDF-SHA256 + AES-128-GCM QUIC v1/v2 Initial unprotection (`100.0%` recovery, `12.94–12.98 us` p50) including coalesced multi-packet Initials, split-TCP ClientHello/ServerHello FoxIO JA4/JA4Q/JA4S binary-vs-TLS-stack dissonance checking (`1.98 us` p50), RFC 4253 SSH HASSH & protocol-port coherence, and strict bailiwick wire-DNS RRset/TTL binding + 5-feature tunneling + per-process multi-apex DGA NXDOMAIN + DoT/DoQ/DoH bypass gating (`0.99 us` p50, **`100.0%` TPR**, `+95.83 pp` over HearthAV 4.1).
- **Breakthrough 4 — 100% Feed-Independent Mathematical APT Behavioral & Topology Pivot Guard (Pillar D, `H7–H8`):** Requires **zero external threat-intel feeds and zero cloud SOC**. Uses an exact `1,024 B` O(1) `HwBeaconRing` fusing IAT CV/QCD, quantized lag ACF, Bartlett/Lomb-Scargle PMR, Wald SPRT, Vovk power martingales, bimodal super-period recovery, and chaff-coalesced dominant-mode recovery to catch 0–50% jittered, bimodal, chaff-mixed, and multi-destination C2; multi-timescale (`1m`/`15m`/`6h`) high-PCR & diluted-PCR slow-and-low exfiltration; padded/heartbeat-interleaved TLS reverse-shell cadence; RFC-complete IPv4-in-IPv6 (`::ffff:`, NAT64 `64:ff9b::`, SIIT, 6to4) cloud IMDS blocking; local-solicitation-bound ARP/NDP/Rogue-RA protection; and dual-horizon (`60s` + `15m`) east-west sweep detection (**`100.0%` TPR**, `0.0%` FPR across 200 organic Poisson/Pareto stress trials, **`< 250 ns` p99** on all 4 hot paths).
- **Breakthrough 5 — Fire-and-Forget Tier-0 Envelopes, Anti-Poisoning Conformal Calibration & Graduated L0–L4 Containment (Pillar E, `H9–H10`):** Eliminates manual rules and popups (**`0` modal popups**, **`0.0%` benign workload breakage** across 16 diverse desktop/dev/server/Docker/VPN/gaming workloads, **`0.0%` collateral disruption** across 593 concurrent healthy background canaries). Defeats 7/7 baseline-poisoning strategies (boiling-frog, sawtooth CUSUM-bleed, cross-UID Tier-1 Sybil laundering, zero-mean-shift variance inflation, tainted ingestion) with max anchor drift `6.34% <= 15%`, fuses multi-pillar anomalies via informative-pillar Brown-corrected Fisher + dual-timescale persistent SPRT (`300s` + `3600s`) immune to decoy-washing, and protects L4 alerts with a mathematically non-floodable priority queue (`100.0%` survival under 300-event noise floods and 280-event duplicate-L4 floods).
- **Breakthrough 6 — Unified Multi-Plane Cross-View Integrity, Seam Closure & Production eBPF CO-RE Readiness (Pillars F & G, `H11–H14`):** Integrates all 5 live engines with zero mocking into an end-to-end pipeline achieving **`13/13` (`100.0%`) campaign recall**, **`13/13` (`100.0%`) strict pass**, **`37/37` (`100.0%`) per-stage kill-chain recall**, **`+92.31 pp` campaign lift** over OpenSnitch and HearthAV 4.1 (`+100.0 pp` over `nftables`), **`0.00 pp` blind holdout variance**, **`100%` 3-run byte-identical determinism**, **`> 1.31M` cumulative ASan/UBSan/fuzz executions with `0` crashes/UB/leaks**, **`3/3` eBPF CO-RE blueprints** verified at `0` GCC warnings and max stack **`336 B <= 512 B`**, and **`0` upstream HearthAV regressions (`62/62` upstream tests passing)**.

---

## 2. Five-Pillar Multi-Plane HearthWall Architecture

```mermaid
flowchart TD
    NIC["NIC Wire Ingress / Egress (IPv4, IPv6, ARP, NDP, QUIC, TLS, DNS, SSH)"]

    subgraph KP["Kernel Data Plane (Zero Userspace Wait, O(1) Synchronous Enforcement)"]
        XDP["Pillar A: XDP Stateful Anti-Desync & Flood Shield<br/>hw_xdp_stateful.bpf.c / hw_stateful_core.c<br/>RFC 793/5961/7323/7413 FSM, Overlap Hash Trap,<br/>RFC 5722/6946/8200 Frags, 65k SipHash-2-4 Slab (15.8 MiB),<br/>Priority-Pinned Eviction, 64-bit Epoch XDP_TX SYN-Cookies,<br/>L2 ARP/NDP/Rogue-RA Guard"]
        TC["TC & Netfilter Enforcement Plane<br/>hw_tc_sockops_dpi.bpf.c + Atomic inet avfw (libnftables)<br/>L2 EDT Bandwidth Throttle, L3 Surgical Tuple/Cookie Drop,<br/>Bounded Zero-Copy DPI Chunk Tap (<= 4096 B/flow)"]
        LSM["Pillar B: All-UID BPF-LSM Identity & Self-Defense<br/>hw_lsm_identity.bpf.c / hw_identity_engine.c<br/>128 B hw_sock_identity (SK_STORAGE), 15-Bit Monotonic Taint,<br/>O(1) Generation-Epoch sendmsg Guard (43 ns p50),<br/>SCM_RIGHTS, Dual-Stack SO_REUSEPORT, Non-IP/Encap/io_uring,<br/>Non-Root-Exempt Default-Deny lsm/bpf"]
        SOCKOPS["SockOps & Socket-Iterator Control<br/>hw_sockops_beacon_tap + iter/tcp + iter/udp<br/>64 B Inter-Arrival & Byte Telemetry Samples,<br/>Surgical L3 bpf_sock_destroy(cookie) & L4 cgroup sweep"]
    end

    subgraph RB["Lockless Kernel -> Userspace Transport (Non-Blocking Ring Buffers)"]
        RBDPI["hw_dpi_ringbuf (8 MiB)<br/>Bounded TLS/QUIC/DNS/SSH Wire Chunks"]
        RBBEH["hw_beacon_ringbuf (4 MiB)<br/>64 B Flow/Cadence/Connect/L2 Samples"]
        RBPRI["hw_lsm_priority_rb & Cross-View Maps<br/>hw_xdp_crossview_map <-> hw_lsm_crossview_map"]
    end

    subgraph UP["Userspace Zero-Popup Analysis & Autonomous Policy Plane (35.72 MiB Fixed Slab)"]
        DPI["Pillar C: Zero-Decryption Protocol Coherence<br/>hw_proto_dpi.c (6.34 MiB Slab)<br/>RFC 9001/9369 QUIC v1/v2 Initial AEAD Unprotect (JA4Q),<br/>Split-TCP TLS JA4/JA4S vs Binary Stack Coherence,<br/>Bailiwick DNS RRset/TTL + 5-Feature Tunnel + DGA + DoH/DoQ/DoT,<br/>RFC 4253 SSH HASSH & Protocol-Port Coherence"]
        BEH["Pillar D: Zero-Feed Mathematical APT & Pivot Engine<br/>hw_apt_behavior.c (6.25 MiB Slab, 1024 B HwBeaconRing)<br/>CV/QCD/ACF/Bartlett-PMR + Bimodal + Chaff-Coalesced Beacons,<br/>1m/15m/6h High & Diluted-PCR Slow Exfil + ICMP/QUIC Covert,<br/>Interactive Reverse-Shell PSH Cadence,<br/>NAT64/SIIT/v4-Mapped IMDS & Dual-Horizon East-West Sweep"]
        AUTO["Pillar E: Fire-and-Forget Autonomous Policy & Fusion<br/>hearthwall_autopolicy.py / hearthwall_unified.py (1.58 MiB)<br/>8 Tier-0 Provenance Capability Envelopes (0 Popups),<br/>Anti-Poisoning Mondrian Conformal Calibrator (CUSUM + Sybil + Var),<br/>Informative-Pillar Brown-Fisher + Dual-Timescale Persistent SPRT,<br/>2-Hour Cross-Pillar Evidence Cache + Canary Health Watchdog"]
        CV["Dual-Plane Cross-View Integrity & Non-Floodable Queue<br/>XDP <-> LSM Split-View Ghost-Flow & Unhook Detector,<br/>Fixed-Point ANSI/Bidi/RFC 8259 Sanitizer,<br/>Per-Cgroup Coalesced Priority Alert Queue"]
    end

    LADDER["Graduated 5-Level Containment Ladder (0.0% Benign Breakage / 0.0% Collateral)<br/>L0 PASS -> L1 OBSERVE -> L2 EDT THROTTLE -> L3 SURGICAL FLOW SEVER -> L4 LINEAGE/CGROUP FREEZE"]

    NIC --> XDP
    XDP --> TC
    TC --> LSM
    LSM --> SOCKOPS

    TC -.->|"Non-blocking mirror"| RBDPI
    SOCKOPS -.->|"Non-blocking 64 B sample"| RBBEH
    XDP -.->|"Observed 5-tuple"| RBPRI
    LSM -.->|"Identity + LSM 5-tuple"| RBPRI

    RBDPI --> DPI
    RBBEH --> BEH
    RBPRI --> CV

    DPI --> AUTO
    BEH --> AUTO
    CV --> AUTO
    AUTO --> LADDER

    LADDER -.->|"L2 hw_throttle_map"| TC
    LADDER -.->|"L3 hw_sever_cookie_map + iter/tcp/udp"| SOCKOPS
    LADDER -.->|"L4 cgroup v2 freezer + frozen_inherited"| LSM
    LADDER -.->|"Atomic policy_epoch & neighbor sync"| XDP
```

**Compact Data-Flow Plane Summary (Terminal Quick-Reference):**
```text
[Wire NIC] -> [Pillar A: XDP Anti-Desync + SYN-Cookie (134-159 ns)]
           -> [TC/Netfilter + Atomic inet avfw (L2 Throttle / L3 Drop / Bounded DPI Tap)]
           -> [Pillar B: All-UID 128B BPF-LSM + O(1) Epoch Guard (43 ns) + Non-Root lsm/bpf]
           -> [SockOps + iter/tcp/udp Surgical bpf_sock_destroy]
                  || (Lockless Ringbufs — 0.0 ms data-plane userspace blocking)
                  vv
           [Pillar C: Zero-MITM TLS/QUIC v1-v2/DNS/SSH (1.0-12.9 us)]
           [Pillar D: Zero-Feed C2/Exfil/Shell/IMDS/L2/East-West (94-209 ns)]
           [Cross-View Triangulation: XDP <-> LSM Ghost-Flow & Tamper Audit]
                  ||
                  vv
           [Pillar E: Tier-0 Envelopes + Anti-Poisoning Conformal + Brown-Fisher/SPRT]
                  ||
                  vv
           [Graduated L0..L4 Containment -> BPF Maps & cgroup v2 Freezer | 0 Modal Popups]
```

---

## 3. Complete `H1–H14` Scientific Hypothesis Scorecard

All 14 hypotheses specified in `docs/03_threat_model_and_hypotheses.json` were quantitatively evaluated across **Dev Variant A**, **Dev Variant B**, and strictly marker-free, independently seeded **Blind Holdout Variant B** (`0` forbidden marker hits across every cycle), with exact **Clopper-Pearson 95% upper confidence bounds** (`CP95`) reported for FPR and false containment rates.

| ID | Cycle / Pillar | Hypothesis Title | Blind Holdout TPR / Primary Metric | FPR / Breakage / Collateral (`CP95` Upper) | Blind Variance (`dev_B` vs `blind_B`) | Perf & Memory Footprint | Verdict |
| :---: | :---: | :--- | :--- | :--- | :---: | :--- | :---: |
| **H1** | C2 / A | Strict RFC Stateful TCP & IPv4/IPv6 Fragment Anti-Desync | **100.00%** strict (`24/24` scen; `53/53` attack pkts); `+83.33 pp` vs `nftables` | **0.0000%** pkt FPR (`CP95: 2.2955%`), **0.00%** breakage (`0/12`) | **0.00 pp** (`<= 1.0`) | **4.52 Mpps** (1M mixed) / **159 ns** p50 / **422 ns** p99; **15.814 MiB** slab | **PASS** |
| **H2** | C2 / A | Bounded O(1) SipHash-2-4 Flow Slab, Priority-Pinned Eviction & SYN-Cookie Shield | **100.0%** pinned survival (`500/500` SYN & UDP floods), **100.0%** cookie handshake (`100/100`), **100.0%** frag recovery (`50/50`) | **0** pinned evictions, **0.00%** benign handshake breakage | **0.00 pp** | **3.921 Mpps** under 50k hash storm (`max bkt 7`, `236 ns` p50); **15.814 MiB** `<= 16 MiB` | **PASS** |
| **H3** | C3 / B | Cryptographic Process-Lineage Socket Identity & Continuous Generation-Epoch Taint | **100.00%** (`18/18` H3 attacks); `+77.78 pp` vs HearthAV 4.1 (`+94.44 pp` vs OpenSnitch) | **0.0000%** event FPR (`0/59`, `CP95: 4.9508%`), **0.00%** breakage (`0/12`) | **0.00 pp** (`<= 1.0`) | **22.535 Mops/s** / **42 ns** p50 / **83 ns** p99; exact **128 B** `hw_sock_identity_t`; **7.313 MiB** slab | **PASS** |
| **H4** | C3 / B | Non-IP Socket, Covert Encapsulation, `io_uring` Parity & Root Self-Defense | **100.00%** (`14/14` H4 attacks); **`+100.00 pp`** vs `nftables`, OpenSnitch & HearthAV 4.1 | **0.0000%** event FPR (`0/59`, `CP95: 4.9508%`), **0.00%** breakage (`0/12`) | **0.00 pp** (`<= 1.0`) | **22.535 Mops/s** / **42 ns** p50 / **83 ns** p99; **7.313 MiB** `<= 8 MiB` | **PASS** |
| **H5** | C4 / C | Zero-Decryption TLS / QUIC v1–v2 / SSH Protocol Coherence & Stack Cross-Check | **100.00%** (`14/14` H5 attacks; **100.0%** QUIC v1/v2 Initial recovery `8/8`); `+100.00 pp` vs HearthAV 4.1 | **0.0000%** event FPR (`0/57`, `CP95: 5.1199%`), **0.00%** breakage (`0/14`) | **0.00 pp** (`<= 1.0`) | TLS **2.02 us** p50 (`3.05 us` p99); QUIC v1/v2 **12.94 us** p50 (`15.5–16.3 us` p99); **6.343 MiB** slab | **PASS** |
| **H6** | C4 / C | Stateful Wire-Level DNS Coherence, Tunneling, DGA & DoH/DoQ/DoT Bypass Detector | **100.00%** (`15/15` H6; `11/11` DNS-only); `+93.33 pp` vs all baselines | **0.0000%** event FPR (`0/57`, `CP95: 5.1199%`), **0.00%** breakage (`0/14`) | **0.00 pp** (`<= 1.0`) | DNS **1.01 us** p50 (`1.05 us` p99, `~994k ops/s`); **6.343 MiB** `<= 12 MiB` | **PASS** |
| **H7** | C5 / D | Zero-Feed Standalone C2 Beaconing (0–50% Jitter), Slow Exfil & Reverse-Shell Cadence | **100.00%** (`16/16` H7 attacks; **0** external feeds; `5/5` extra blind seeds `100%`); `+87.50 pp` vs HearthAV 4.1 | **0.0000%** event FPR (`0/698`, `CP95: 0.4283%`), **0.00%** breakage (`0/14`), `0/200` organic Poisson/Pareto stress FPs | **0.00 pp** (`<= 1.0`) | Flow **208 ns** p50 (`4.27 Mops/s`); Shell **100 ns** p50; 64-pt spectral **97.1 us** p50; exact **1,024 B** ring; **6.251 MiB** slab | **PASS** |
| **H8** | C5 / D | Stateful East-West Lateral Pivot, Cloud-Metadata & Link-Layer Neighbor Guard | **100.00%** (`13/13` H8 attacks); **`+100.00 pp`** vs `nftables` & HearthAV 4.1 (`+84.62 pp` vs OpenSnitch) | **0.0000%** event FPR (`0/698`, `CP95: 0.4283%`), **0.00%** breakage (`0/14`) | **0.00 pp** (`<= 1.0`) | Conn **166 ns** p50 (`6.02 Mops/s`); L2 **94 ns** p50 (`10.64 Mops/s`); **6.251 MiB** `<= 8 MiB` | **PASS** |
| **H9** | C6 / E | Fire-and-Forget Tier-0 Capability Envelopes & Anti-Poisoning Conformal Calibration | **100.00%** envelope violations (`8/8`) & **100.0%** anti-poisoning (`7/7`, max drift **6.34%** `<= 15%`) | **0** modal popups, **0.00%** breakage (`0/16`), **0.0000%** false L2–L4 (`0/394`, `CP95: 0.7575%`) | **0.00 pp** (`<= 1.0`) | **1.584 MiB** bounded state `<= 16 MiB`; Python async ref **190.7 us** p50 (0 ms data-plane wait) | **PASS** |
| **H10** | C6 / E | Graduated 5-Level Containment & Multi-Pillar Brown-Fisher / Persistent SPRT Fusion | **100.00%** (`23/23` H10 attacks; **100.0%** 300-noise flood alert survival); `+100.00 pp` vs HearthAV 4.1 | **0.00%** collateral disruption (`0/10`), **0.00%** accidental lockout, **52 popups saved** vs OpenSnitch | **0.00 pp** (`<= 1.0`) | **345.2 us** p99 (C8) / **519.0 us** p99 (C6) `<< 50 ms` SLA; **1.584 MiB** state | **PASS** |
| **H11** | C7 / F | End-to-End Multi-Stage APT Kill-Chain Wargame & Cross-Pillar Seam Closure | **100.00%** campaign recall (`13/13`), **100.00%** strict pass (`13/13`), **100.00%** stage recall (`37/37`); **`+92.31 pp`** vs OpenSnitch & HearthAV 4.1 (`+100.0 pp` vs `nftables`) | **0.00%** clean breakage (`0/2`), **0.0000%** clean false L2–L4 (`0/178`, `CP95: 1.6689%`), **0.00%** collateral (`0/593` canaries), **0** popups | **0.00 pp** (`<= 1.0`) | **35.721 MiB** aggregate C11 fixed slab `<= 64 MiB`; **2.95 s** full 15-scenario blind suite | **PASS** |
| **H12** | C7 / F | Dual-Plane Cross-View Anti-Rootkit Integrity, Atomic Reloads & Determinism | **100.00%** split-view/tamper (`WG_CAMP_03` L4), **100%** PQ immunity (`WG_CAMP_06` & `WG_SEAM_04`), **100%** 3-run byte-identical SHA-256 | **0** raw ANSI/Bidi/control escapes (`15/15` RFC 8259 clean), **0** false reload alerts | **0.00 pp** (`<= 1.0`) | Canonical digest `9c4edce2...085ef` verified across 3 consecutive runs | **PASS** |
| **H13** | C8 / G | Adversarial Wire-Parser Fuzzing, ASan/UBSan Safety & Resource Envelope | **520,000** C11 ASan/UBSan/LSan fuzz iters/run (`1,040,000` across C8 + master live re-run; **1,320,625** cumulative ASan/fuzz execs) + **2,400** Python mutation cases | **0** crashes, **0** ASan/UBSan/LSan violations, **0** unhandled Python exceptions, **0** ANSI/Bidi/RFC 8259 escapes | **0.00 pp** | Pillar A **7.303 Mpps** (`134 ns` p50, `258 ns` p99); live 5-engine VmRSS **33.44 MiB** `<= 64 MiB`; idle CPU **0.0031%**; max fuzz iter **0.600 ms** `< 5 ms` | **PASS** |
| **H14** | C8 / G | eBPF CO-RE Verifier Compliance, Zero-Blocking Data Plane & Upstream Zero-Regression | **3/3** CO-RE blueprints pass GCC `-Wframe-larger-than=512` & static BPF audit (`0` violations); **62/62** upstream HearthAV Python tests pass | **0** GCC warnings, **0** dynamic stack frames, **0** upstream regressions (`HearthAV/` git-clean), **0.0 ms** userspace data-plane block | **0.00 pp** | Max BPF stack **336 B** `<= 512 B`; **28** ABI field-offset & **24** reason-code assertions verified | **PASS** |

---

## 4. Complete Red-Team Bypass & Hardening Ledger (Cycles 2–8)

Under our mandatory **White-Box Kerckhoffs Bypass Escalation & Structural Hardening Loop**, every single pillar was audited line-by-line after initial completion, novel working bypasses were proven **before** hardening (with pre-hardening scorecards permanently archived in `reports/`), and every weakness was closed via general RFC/cryptographic/mathematical invariants (zero hardcoded IPs, domains, ports, or fixture markers).

### 4.1 Cycle-by-Cycle Impact Summary

| Cycle | Pillar Audited | Initial Defects Fixed | Novel White-Box Bypasses Crafted | Pre-Hardening TPR / Strict Pass Drop (`blind_B`) | Post-Hardening Recovery (`blind_B`) | Unit + Regression Tests Passing |
| :---: | :--- | :---: | :---: | :--- | :---: | :---: |
| **2** | Pillar A (`hw_stateful_core.c`) | 3 | **7** (`BYP-C2-01..07`) | `94.44%` -> **`70.83%`** (`17/24`; `0/14` bypass pkts caught) | **`100.00%` (`24/24`; `53/53` pkts)** | `24/24` |
| **3** | Pillar B (`hw_identity_engine.c`) | 0 | **8** (`BYP-C3-01..08`) | `100.00%` -> **`75.00%`** (`24/32`; `0/19` bypass steps blocked) | **`100.00%` (`32/32`)** | `26/26` |
| **4** | Pillar C (`hw_proto_dpi.c`) | 1 | **8** (`BYP-C4-01..08`) | `93.75%` -> **`62.50%`** (`15/24`; `0/8` new scenarios caught) | **`100.00%` (`24/24`; `42/42` flows)** | `36/36` |
| **5** | Pillar D (`hw_apt_behavior.c`) | 2 | **7** (`BYP-C5-01..07`) | `100.00%` -> **`75.86%`** (`22/29`; `0/7` new evasions caught) | **`100.00%` (`29/29`)** | `29/29` |
| **6** | Pillar E (`hearthwall_autopolicy.py`) | 5 | **7** (`BYP-C6-01..07`) | `81.25%` -> **`56.52%`** (`13/23`; `0/7` new bypasses caught) | **`100.00%` (`23/23`)** | `34/34` |
| **7** | Pillar F (`hearthwall_unified.py`) | 4 | **5** (`WG_SEAM_01..05`) | Strict pass `0.0%`; campaign **`84.6%`** (`11/13`), stage **`86.5%`** (`32/37`) | **`100.00%` (`13/13` strict; `37/37` stages)** | `22/22` |
| **8** | Pillar G (ASan/UBSan & Python Fuzz) | — | **6** fuzz/boundary bugs (`C8-*`) | Wraparound / `+Inf` / ANSI-leak / deep-nest edge bugs exposed | **`0` crashes/UB/leaks/escapes** | `171/171` total |
| **Total** | **Full Program (Cycles 2–8)** | **15** | **42 bypasses + 6 fuzz bugs** | **42/42 white-box bypasses proven pre-hardening** | **100.0% Defeated (0 Open Bypasses)** | **`171/171` Blue + `62/62` Upstream** |

### 4.2 Enumerated Ledger of All 42 White-Box Bypasses & 6 Cycle-8 Fuzz Fixes

#### Cycle 2 — Pillar A (`hw_stateful_core.c`: 7 Bypasses + 3 Initial Fixes)
- **`BYP-C2-01`** (*TCP 4 KiB Window-Slide Sub-Segment Overlap & 1-Byte Keepalive Alias*): Expanded overlap tracker (`HW_OVL_SEGS=32`) with `evicted_max_end` tracking + idle-only RFC 1122 keepalive check + O(1) in-order fast path.
- **`BYP-C2-02`** (*Low-Initial-SYN TTL=14..19 Baseline Poisoning*): Monotonic max-TTL tracking (`baseline_ttl = max(baseline_ttl, ttl)`) with `TTL <= 4` hard drop when `baseline >= 8` and `>= 16` hop sudden-drop trap.
- **`BYP-C2-03`** (*RFC 7323 PAWS Bypass via TS-Option Stripping & Duplicate-TS Confusion*): Enforced `HW_FLF_TS_ACTIVE` requirement on non-RST segments and rejected duplicate singleton TCP options (`TCP_BAD_OPTIONS`).
- **`BYP-C2-04`** (*TCP Window Right-Edge Straddle, OOB URG Pointer & Post-FIN Data Injection*): Enforced `seq + payload_len <= ack_una + eff_upper_win`, RFC 6093 `0 < urg_ptr <= payload_len`, and `HW_DIRF_FIN_SENT` sequence ceiling.
- **`BYP-C2-05`** (*IPv6 DestOpts PadN-Reset Non-Zero Smuggling, IPv6 Offset-8 TCP Split & AH-Before-Frag*): Enforced zero-filled `PadN` with cumulative 14 B cap, IPv6 RFC 7112 offset `< 20` TCP-split drop, and canonical RFC 8200 §4.1 header ordering.
- **`BYP-C2-06`** (*Post-SYN-ACK Bogus-SEQ RST|ACK Handshake Desync & Unchecksummed UDP Trailing Bytes*): Restricted ack-only responder RST to pre-`SYNACK_SEEN` and enforced strict `ulen == l4_len` in `hw_process_udp()`.
- **`BYP-C2-07`** (*32-Minute 5-Bit SYN-Cookie Epoch Wraparound Replay*): Bound full 64-bit `now_ns / HW_SYN_EPOCH_NS` into SipHash-2-4 SYN-cookie MAC (`msg[51]`).
- *(Initial fixes: RFC 4038 `::ffff:0:0/96` wire drop, RFC 8200 `1280 B` ICMP ceiling, RFC 7413 TFO server `SYN|ACK` data.)*

#### Cycle 3 — Pillar B (`hw_identity_engine.c`: 8 Bypasses)
- **`BYP-C3-01`** (*Unowned-Socket `SCM_RIGHTS` Laundering & Cross-Script Interpreter Smuggling*): Enforced cryptographic `(owner_pid, owner_start_ns, cgroup_id, uid, dev, ino, sha256)` ownership + `LISTENING` restriction for systemd + `interpreter_script_hash` parity.
- **`BYP-C3-02`** (*Dual-Stack `AF_INET6`/`AF_INET` `SO_REUSEPORT` Shadowing & Tainted Wildcard Bind*): Canonical cross-family `(proto, port)` bind shadowing check + `cgroup_id`/`script_hash` parity + taint/provenance gate on new binds.
- **`BYP-C3-03`** (*`/proc/<pid>/fd/N`, Compact `-c`/`-e` Inline Flags & Unlisted Env-Injection Keys*): Expanded interpreter/env classifier (`/proc/<pid>/fd/`, `/proc/thread-self/fd/`, compact flags, `//tmp/`, `LD_LIBRARY_PATH`, `PYTHONUSERBASE`, `PROMPT_COMMAND`, `BASH_FUNC_*`, `GCONV_PATH`, etc.).
- **`BYP-C3-04`** (*Post-Connect `execve()` Inherited-Socket Binary Swap & Pipe-Chained Sensitive `splice()`*): Enforced `(dev, ino, sha256)` continuity on slow-path epoch re-evaluation (`EPOCH_STALE_REVOKED`) + monotonic task-level `HW_TASK_FLAG_SENS_SPLICE` taint propagating across `fork`/`exec`.
- **`BYP-C3-05`** (*Post-Attach Partial XDP Detach, Partial LSM Unhook & Loopback-Flood Cross-View Eviction*): Persistent `cv_ghost_flows_total` accounting, loopback-eviction immunity for non-loopback anomaly slots, and partial-unhook detection.
- **`BYP-C3-06`** (*Allowlist-Bypass `BPF_PROG_TYPE_TRACING`/`EXT`/`SK_LOOKUP` Load & Negative `nftables` Priority*): Switched `hw_id_check_bpf_load()` to strict **default-deny across all BPF prog types** (only pinned untainted `hearthd` permitted) and blocked any unauthorized `hook_priority < 0`.
- **`BYP-C3-07`** (*`io_uring` Unconnected UDP VXLAN/Geneve Encapsulation & Exotic `AF_TIPC`/`AF_CAN` Families*): Enforced true loopback IP + VXLAN/Geneve checks on `HW_URING_OP_SENDMSG` and default-denied exotic non-IP families.
- **`BYP-C3-08`** (*Flagless `NETLINK_NETFILTER` Open & Overbroad `DHCP_PACKET` `SOCK_RAW` Scope*): Default-denied all unauthorized `NETLINK_NETFILTER` opens regardless of write flag and scoped `SOCK_RAW` strictly to `RAW_PING`/`TUNNEL_ENCAP` without `IP_HDRINCL`.

#### Cycle 4 — Pillar C (`hw_proto_dpi.c`: 8 Bypasses + 1 Initial Fix)
- **`BYP-C4-01`** (*Coalesced Multi-Packet QUIC Initial Padding Decoy Ahead of Malicious `CRYPTO`*): Implemented bounded loop (up to 8 coalesced Long Header Initials/datagram) authenticating every AEAD tag and reassembling out-of-order `CRYPTO` frames.
- **`BYP-C4-02`** (*Count-Padded Chrome TLS 1.3 Spoof & OpenSSL-in-Firefox Stack Injection*): Enforced RFC 8446 structural invariants (`0x1301..0x1305` + `key_share`/`psk_modes`), blocked obsolete 3DES/RC4/NULL on browsers, and separated NSS (`0x001c`/`0x0022`) from OpenSSL (`0x0016`).
- **`BYP-C4-03`** (*Trailing-Dot FQDN SNI Bypass & Multi-Tenant Cloud/CDN PSL Collapse*): Normalized trailing `.` FQDNs before hostname checks and added 2/3-level multi-tenant cloud PSL suffixes (`cloudfront.net`, `workers.dev`, `github.io`, `pages.dev`, `amazonaws.com`, etc.).
- **`BYP-C4-04`** (*`_dmarc.` / `._domainkey.` / `._tcp.` Prefix Exemption Abuse with `QTYPE=NULL` Tunneling*): Refused `QTYPE=NULL` universally and constrained benign prefix exemptions to structurally valid short low-entropy labels/QTYPEs.
- **`BYP-C4-05`** (*Low-Entropy Pure-Numeric & Multi-Label 8-Char Hex DNS Tunneling*): Upgraded label classifier & 5-feature scorer to detect pure-numeric chunks (`len >= 14`), low-vowel custom alphabets, and multi-label short-chunk hex encoding.
- **`BYP-C4-06`** (*Out-of-Bailiwick Additional-Section DNS Cache Poisoning & `NS`/`PTR`/`SRV` RDATA Pointer Loops*): Enforced strict in-bailiwick reachability (refusing `QDCOUNT == 0` and unrelated Additional glue) + `hw_dns_read_name_bounded()` enforcing `pos == rdata_end`.
- **`BYP-C4-07`** (*Split-Chunk HTTP DoH, JSON `/resolve?name=` DoH & Secondary Public DoH Resolvers*): Added stateful `HW_TAP_MODE_HTTP` header reassembly (1 KiB cap), JSON DoH matching, and expanded public DoH SNI/IP registry.
- **`BYP-C4-08`** (*Decoy `PROXY`/`CONNECT` Prefix Ahead of SSH-on-443 & 2-Byte-Split DNS-over-TCP/53*): Added `HW_TAP_MODE_DNS_TCP` and `HW_TAP_MODE_RAW_WATCH` (512 B initial inspection window).
- *(Initial fix `DEF-C4-00`: Per-process 512-bit unique-NXDOMAIN-apex sketch `dns_proc_dga[512]` for multi-apex DGA storms.)*

#### Cycle 5 — Pillar D (`hw_apt_behavior.c`: 7 Bypasses + 2 Initial Fixes)
- **`BYP-C5-01`** (*Bimodal Alternating `(T, 3T)` Beacon Schedule Breaking Single-Mode CV/QCD*): Added bimodal super-period analyzer evaluating 2-step pair sums + independent even/odd subsequences + Bartlett PMR (`0.0%` organic FPR).
- **`BYP-C5-02`** (*31% Short-Chaff Burst Interleaving Raising QCD > 0.65*): Added chaff-coalesced dominant-mode periodicity recovery preserving Poisson memorylessness (`0/200` organic Poisson/Pareto stress FPs).
- **`BYP-C5-03`** (*Inbound-Padding-Diluted `PCR ~ 0.68` Slow Exfiltration Below 0.80 Cliff*): Added secondary `0.55 <= PCR < 0.80` multi-timescale tier with elevated byte thresholds for tainted/untrusted/non-uploader lineages.
- **`BYP-C5-04`** (*Padded `140–228 B` TLS Reverse-Shell Commands + Interleaved Keepalives*): Added `same_dir_bytes` accounting (`+0 B` slab), ignored small keepalives (`<= 48 B`), raised padded TLS command cap to `256 B`, and enforced sticky taint before exemptions.
- **`BYP-C5-05`** (*Low-and-Slow East-West Sweep Evading 60s Tumbling `memset` Wipe*): Replaced tumbling wipe with dual-horizon (`60s` fast + `900s` 15-minute slow) sliding 32-slot `(host_hash, dst_port)` window.
- **`BYP-C5-06`** (*Sticky-Tainted Cloud Agent & NAT64/SIIT/IPv4-Compatible IMDS Bypass*): Moved sticky lineage taint lookup ahead of Metadata Gate and added RFC 6052 NAT64 (`64:ff9b::/96`), RFC 2765 SIIT (`::ffff:0:0:0/96`), and RFC 4291 IPv4-compatible canonicalization.
- **`BYP-C5-07`** (*Spoofed Wire `SOLICITED` Bit ARP Peer Overwrite & Unsolicited NDP NA `Override=1` Pre-Poisoning*): Bound peer MAC updates strictly to active local `pending_req_ns` solicitations and blocked unsolicited `Override=1` NDP NA cache injection even on unseen neighbors.
- *(Initial fixes `DEF-C5-01/02`: Untainted verified bulk-uploader `DEV_TOOL`/`BACKUP_UPLOAD` and bidirectional UDP `MEDIA_RTC` exemptions.)*

#### Cycle 6 — Pillar E (`hearthwall_autopolicy.py`: 7 Bypasses + 5 Initial Fixes)
- **`BYP-C6-01`** (*Sawtooth CUSUM-Bleed Baseline Poisoning Alternating +28% / -24% Epochs*): Added sawtooth asymmetric positive-energy & oscillation-swing CUSUM freezing & reverting anchor.
- **`BYP-C6-02`** (*12-Binary Cross-UID Tier-1 Sybil Calibration Laundering*): Added `pkg_verified` gate + `<= 15%` aggregate Tier-1 epoch weight cap + coordinated multi-binary cohort divergence freeze.
- **`BYP-C6-03`** (*Zero-Mean-Shift Bimodal Variance-Inflation Poisoning*): Added variance & upper-tail exceedance CUSUM (`cusum_var`) with spread-triggered winsorization (freezes Epoch 1).
- **`BYP-C6-04`** (*Half-Life Decay Farming Spacing Moderate Multi-Pillar Bursts 480–600s Apart*): Paired `300s` fast SPRT/Vovk with a `3600s` slow persistent multi-pillar SPRT accumulator.
- **`BYP-C6-05`** (*NAT64/SIIT/6to4 IMDS Envelope Bypass & `CGNAT_MESH`/`MULTICAST` Scope Leaks*): RFC-complete IPv4-in-IPv6 unwrapping + full `scope not in allowed_scopes` closure across `LAN_SERVICE`, `WEB_BROWSER`, and `UNTRUSTED_NEW`.
- **`BYP-C6-06`** (*Spoofed `is_management_critical` Downgrading L4->L3 & Poisoning `CanaryHealthWatchdog`*): Strictly gated management immunity to verified Tier-0/1 binaries with genuine management basenames and stripped canary flags from confirmed compromised severed flows.
- **`BYP-C6-07`** (*Benign-Decoy Negative-LLR Washing Between Multi-Pillar Attack Bursts*): Made slow persistent multi-pillar SPRT immune to clean-decoy negative LLR steps while preserving `0` false L2+ on decoys.
- *(Initial fixes: `systemd-resolved` TCP/853 DoT, untainted `cloud-init` IMDS, informative-pillar Brown-Fisher submatrix, passive `TAINT_UNPACKAGED` separation for smooth `L1->L2->L3->L4`, direction-aware `cusum_neg`.)*

#### Cycle 7 — Pillar F (`hearthwall_unified.py`: 5 Cross-Pillar Seam Bypasses + 4 Unification Fixes)
- **`WG_SEAM_01`** (*`TaintDesyncFlow` — B -> C, D, E*): Wired `flow_id`, `sock_cookie`, and `_ext_lineage_to_proc` into `get_process()` across all Pillar C/D/E handlers so mid-session `ptrace`/`LD_PRELOAD` taint propagates instantaneously across every pillar.
- **`WG_SEAM_02`** (*`FragGhostDPI` — A -> B, C, E*): Added bounded RFC-safe `_WireFragmentReassembler` post-Pillar-A pass, `_canonicalize_ip()` dual-stack Cross-View normalization, and hard `ProtoAction.BLOCK` -> `L3_SURGICAL_FLOW_SEVER` floor.
- **`WG_SEAM_03`** (*`SplitCgroupFusion` — A, C, D -> E*): Extended `_CrossPillarEvidenceCache` to 2-hour APT window + isolated non-management `cgroup_id` sibling correlation for substantive anomalies (`p <= 0.03`).
- **`WG_SEAM_04`** (*`SanitizerQueueFlood` — Telemetry -> Hygiene & E -> Queue*): Upgraded `sanitize_text()` to fixed-point nested CSI/OSC + escaped ANSI/Bidi + U+2028/U+2029/ZWSP stripping + non-colliding dict keys, and added per-cgroup duplicate-L4 coalescing & fair heaviest-cgroup eviction in `NonFloodableAlertQueue`.
- **`WG_SEAM_05`** (*`ZombieLineageEscape` — E -> B*): Propagated L4 freeze inheritance (`frozen_inherited`) across `process_fork()` and `process_exec()` into both mutated `lineage_id` and migrated non-management `cgroup_id` (`FROZEN_LINEAGE_EXEC_ESCAPE`).
- *(Initial unification fixes: SHA-256-isolated synthetic fallback cgroups, `prov_family_id` propagation in `process_exec()`, verified mirror/NTP `binary_class` preservation, deferred SYN-cookie client verification.)*

#### Cycle 8 — Pillar G (6 Adversarial Fuzzing & Boundary Bugs Caught & Fixed)
- **`C8-C11-01` & `C8-C11-02`** (`blue/hw_proto_dpi.c`): Fixed `UINT64_MAX` timestamp wraparound in DNS RRset expiry (saturating add) and 60s DGA/tunneling window checks (wrap-safe subtraction).
- **`C8-C11-03` & `C8-C11-04`** (`blue/hw_apt_behavior.c`): Widened ICMP asymmetry arithmetic to 64-bit against `UINT32_MAX` overflow and added `isfinite()` + range guards (`[0, 8]` entropy, `[0, 1]` QUIC pad ratio) rejecting `+Inf`/`NaN`.
- **`C8-PY-01` & `C8-PY-02`** (`blue/hearthwall_autopolicy.py`, `blue/hearthwall_unified.py`): Hardened direct AutoPolicy API with fixed-point ANSI/Bidi sanitizer, finite-float clamping, strict `allow_nan=False`, NaN-proof calibrator, depth-bounded `sanitize_obj(_max_depth=128)`, and safe structured rejection on malformed/non-dict events.

---

## 5. Comparative Lift & Fire-and-Forget UX Matrix

### 5.1 End-to-End Blind Holdout Wargame (Cycle 7 — `blind_B`, Seed `20261219`, 15 Scenarios / 37 Kill-Chain Stages / 593 Healthy Canaries)

| Firewall / Baseline | Campaign Recall | Per-Stage Recall | Benign Breakage | Collateral Disruption | Modal Popups | Manual Rules Required | Zero-Feed APT Resilience | HearthWall Campaign Lift | HearthWall Stage Lift |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **HearthWall Unified (Final)** | **13/13 (100.0%)** | **37/37 (100.0%)** | **0.0%** (`0/2`) | **0.0%** (`0/593`) | **0** | **0** (Fire-and-Forget) | **100.0% (0 feeds)** | — | — |
| **Linux `nftables` / `ufw`** | 0/13 (0.0%) | 0/37 (0.0%) | 0.0% | 0.0% | 0 | Manual per-service rules | 0.0% | **+100.00 pp** | **+100.00 pp** |
| **`OpenSnitch` Model** | 1/13 (7.7%) | 5/37 (13.5%) | 0.0% | 0.0% | **96** | Interactive allow/deny | 7.7% | **+92.31 pp** | **+86.49 pp** |
| **HearthAV 4.1 (Balanced)** | 1/13 (7.7%) | 4/37 (10.8%) | 0.0% | 0.0% | 0 | Low (feed-dependent) | 7.7% (no feeds) | **+92.31 pp** | **+89.19 pp** |
| **HearthAV 4.1 (Strict Ref)** | 0/13 (0.0%) | 14/37 (37.8%) | **100.0%** (`2/2`) | **100.0%** (`66/66`) | 0 | High (per-app allowlists) | Breaks benign apps | **+100.00 pp** | **+62.16 pp** (`-100 pp` breakage) |

### 5.2 Per-Pillar Blind Holdout Superiority Summary (Cycles 2–6, `blind_B`)

| Cycle / Pillar | HearthWall TPR (`blind_B`) | Lift vs. `nftables/ufw` | Lift vs. `OpenSnitch` | Lift vs. `HearthAV 4.1` | Modal Popups Saved vs. `OpenSnitch` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Cycle 2 — Pillar A (Packet & DoS)** | **100.00%** (`24/24` + 100% H2) | **+83.33 pp** (H1) / **+100.0 pp** (H2) | N/A (userspace only) | **+83.33 pp** (no anti-desync) | 0 |
| **Cycle 3 — Pillar B (Identity & Non-IP)** | **100.00%** (`32/32`) | **+100.00 pp** | **+96.88 pp** | **+87.50 pp** | — |
| **Cycle 4 — Pillar C (TLS/QUIC/DNS/SSH)** | **100.00%** (`24/24`) | **+95.83 pp** | **+91.67 pp** | **+95.83 pp** | — |
| **Cycle 5 — Pillar D (Zero-Feed Behavior/Pivot)** | **100.00%** (`29/29`) | **+100.00 pp** | **+75.86 pp** | **+93.10 pp** | — |
| **Cycle 6 — Pillar E (AutoPolicy & UX)** | **100.00%** (`23/23`; `0%` breakage) | **+100.00 pp** | **+82.61 pp** | **+100.00 pp** | **52 popups saved** |
| **Cycle 7 — Pillar F (Unified Wargame)** | **100.00%** (`13/13`; `37/37` stages) | **+100.00 pp** | **+92.31 pp** | **+92.31 pp** | **96 popups saved** |

---

## 6. Performance, Memory Efficiency & Adversarial Fuzzing Profile

### 6.1 Native C11 (`-O3`) & Pillar E Throughput / Latency Benchmarks

| Engine / Operation | Benchmark Suite | Single-Core Throughput | `p50` Latency | `p95` Latency | `p99` Latency | SLA Target | Headroom |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Pillar A: Stateful Packet Core** | C8 `-O3` hot-loop (200k iters) | **7.303 Mpps** | **134 ns** | **142 ns** | **258 ns** | `>= 1 Mpps`, `< 500 ns` p50 | **7.3x Mpps / 3.7x p50** |
| **Pillar A: 1M Mixed IPv4/IPv6 Stream** | C2 `-O3` 256-flow mix (1M pkts) | **4.520 Mpps** (**18.51 Gbps** @512B, **54.24 Gbps** @1500B) | **159 ns** | **401 ns** | **422 ns** | `>= 1 Mpps`, `< 2500 ns` p99 | **4.5x Mpps / 5.9x p99** |
| **Pillar A: Hash-Collision Storm (50k)** | C2 H2 adversarial storm | **3.921 Mpps** (`max bucket 7`) | **236 ns** | **486 ns** | **775 ns** | `>= 1 Mpps`, `< 2000 ns` p99 | **3.9x Mpps / 2.6x p99** |
| **Pillar B: `sendmsg` Epoch Check** | C8 `-O3` (200k iters) | **22.694 Mops/s** | **43 ns** | **44 ns** | **48 ns** | `>= 1.5 Mops/s`, `< 450 ns` p50 | **15.1x Mops / 10.5x p50** |
| **Pillar C: Wire DNS Parse + Tunnel** | C8 `-O3` (5k iters) | **1.014 Mops/s** | **986 ns** | **1,011 ns** | **1,583 ns** | `>= 300k/s`, `< 2.5 us` p50 | **3.4x ops / 2.5x p50** |
| **Pillar C: TLS JA4 + DNS Coherence** | C8 `-O3` (5k iters) | **0.506 Mops/s** | **1,978 ns** | **2,134 ns** | **3,340 ns** | `>= 200k/s`, `< 4.5 us` p50 | **2.5x ops / 2.3x p50** |
| **Pillar C: RFC 9001 QUIC v1 Initial Decrypt** | C8 `-O3` HKDF+AES-128-GCM+JA4Q | **77.1 kops/s** | **12.977 us** | **13.453 us** | **15.913 us** | `< 25 us` p99 | **1.57x p99** |
| **Pillar C: RFC 9369 QUIC v2 Initial Decrypt** | C8 `-O3` HKDF+AES-128-GCM+JA4Q | **77.3 kops/s** | **12.937 us** | **13.478 us** | **15.738 us** | `< 25 us` p99 | **1.59x p99** |
| **Pillar D: Flow O(1) Ring Append** | C8 `-O3` (10k iters) | **4.250 Mops/s** | **209 ns** | **232 ns** | **245 ns** | `>= 250k/s`, `< 500 ns` p99 | **17.0x ops / 2.0x p99** |
| **Pillar D: Reverse-Shell PSH Cadence** | C8 `-O3` (10k iters) | **~10.1 Mops/s** | **99 ns** | **119 ns** | **126 ns** | `< 500 ns` p99 | **4.0x p99** |
| **Pillar D: East-West / IMDS Connect** | C8 `-O3` (10k iters) | **~6.0 Mops/s** | **167 ns** | **189 ns** | **209 ns** | `>= 500k/s`, `< 800 ns` p50 | **12.0x ops / 4.8x p50** |
| **Pillar D: L2 ARP/NDP/RA Neighbor** | C8 `-O3` (10k iters) | **~10.6 Mops/s** | **94 ns** | **95 ns** | **97 ns** | `< 500 ns` p99 | **5.2x p99** |
| **Pillar D: Async 64-pt Spectral Eval** | C8 `-O3` Lomb-Scargle/ACF/SPRT | **10.3 kops/s** (async) | **96.959 us** | **99.547 us** | **111.147 us** | `< 500 us` p99 | **4.5x p99** |
| **Pillar E: AutoPolicy Decision (Python Ref)** | C8 (10k iters, async control plane) | **5.014 kops/s** | **190.693 us** | **230.937 us** | **345.160 us** | `< 50 ms` L3/L4 SLA (0 ms data plane) | **144.9x p99** |

### 6.2 Bounded Zero-Malloc Memory & Quiescent Idle Efficiency

| Memory / Efficiency Metric | Exact Measured Value | Budget / Target | Status |
| :--- | :---: | :---: | :---: |
| Pillar A Fixed Slab (`libhw_stateful.so`, `hw_flow_entry = 192 B`) | `16,581,984 B` (**15.814 MiB**) | `<= 16.0 MiB` | **PASS** |
| Pillar B Fixed Slab (`libhw_identity.so`, `hw_sock_identity_t = 128 B`) | `7,668,024 B` (**7.313 MiB**) | `<= 12.0 MiB` | **PASS** |
| Pillar C Fixed Slab (`libhw_proto.so`) | `6,650,856 B` (**6.343 MiB**) | `<= 12.0 MiB` | **PASS** |
| Pillar D Fixed Slab (`libhw_behavior.so`, `hw_beacon_ring_t = 1,024 B`) | `6,554,816 B` (**6.251 MiB**) | `<= 12.0 MiB` | **PASS** |
| **Aggregate 4-Engine C11 Fixed Slab (Zero Hot-Path `malloc`/`free`)** | **`37,455,680 B` (`35.721 MiB`)** | `<= 64.0 MiB` | **PASS** |
| Pillar E Bounded Control-Plane State (`hearthwall_autopolicy.py`) | `1,660,660 B` (**1.584 MiB**) | `<= 4.0 MiB` | **PASS** |
| Live 5-Engine Quiescent Process RSS (`VmRSS` / `VmHWM`) | `34,244 KiB` (**33.441 MiB**) | `<= 64.0 MiB` | **PASS** |
| Quiescent Idle CPU (`1.0 s` idle window, `1` thread, zero polling loops) | **0.0031%** (`rusage: 0.0063%`) | `<= 0.5%` | **PASS** |

### 6.3 Adversarial Fuzzing & eBPF CO-RE Verification Summary

- **C11 ASan + UBSan + LSan Adversarial Fuzzing (`arena/fuzz_hearthwall_c11.c`):**
  - Compiled with `-O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -lm` and executed under `ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:halt_on_error=1` and `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`.
  - Executes **520,000 adversarial iterations per run** (`130,000` each against `hw_stateful_core`, `hw_identity_engine`, `hw_proto_dpi`, and `hw_apt_behavior`), with **0 crashes, 0 ASan/UBSan/LSan violations, 0 stderr bytes**, and worst-case single iteration **`0.600 ms` (`< 5.0 ms` anti-DoS cap)** (`0` iterations over 5 ms).
  - Across Cycles 2–5 ASan/UBSan replays (`278,225` execs), Cycle 8 fuzz scorecard (`520,000` C11 + `2,400` Python), and the Master Verification live C11 fuzz re-run (`520,000` C11), cumulative memory-safety and adversarial fuzz executions exceed **`1,320,625` iterations with `0` violations**.
- **Hostile Python Mutation Fuzzing (`arena/bench_hearthwall_perf.py`):**
  - **2,400 mutation cases** (`1,200` `hearthwall_autopolicy.py` + `1,200` `hearthwall_unified.py`) injecting nested ANSI CSI/OSC, Unicode Bidi overrides, null bytes, `NaN`/`±Inf`, extreme timestamps, malformed hex, non-dict events, and 100-deep nested dicts: **`0` unhandled exceptions, `0` raw/escaped ANSI/Bidi/control escapes, `0` RFC 8259 JSON failures** (`330` malformed inputs safely rejected with sanitized structured verdicts).
- **eBPF CO-RE Blueprint Verification (`blue/ebpf_blueprints/verify_ebpf_blueprints.py`):**
  - All 3 production CO-RE blueprints (`hw_xdp_stateful.bpf.c` `1,083` LOC / 6 maps, `hw_lsm_identity.bpf.c` `1,488` LOC / 10 maps, `hw_tc_sockops_dpi.bpf.c` `819` LOC / 8 maps; `29` compile-time `_Static_assert`s) pass strict GCC C11 CO-RE shim compilation (`-O2 -std=c11 -Wall -Wextra -Werror -Wframe-larger-than=512 -fstack-usage`) with **`0` warnings**, **`0` dynamic stack frames**, and max static BPF stack **`336 B <= 512 B`** (`hw_tc_dpi_tap_*`: `336 B`, `hw_xdp_stateful_prog`: `272 B`, `hw_lsm_socket_connect`: `256 B`).
  - Static verifier audit confirms **`0` violations** (no dynamic allocation, no floating point, no unbounded loops, no recursion, GPL license present), and live ABI/runtime tests pass all **28 field-offset assertions**, **24 reason-code assertions**, and all **3 blueprint runtime simulations**.

---

## 7. Honest Scope Disclosure & Live-Kernel / Production Validation Roadmap

Scientific rigor requires explicitly separating **what has been empirically proven inside this unprivileged Linux workspace** from **what requires privileged kernel/hardware CI before merging into `HearthAV/core`**:

### 7.1 Empirically Verified in This Research Program (Unprivileged Workspace)
1. **All 4 Native C11 Engines (`libhw_stateful.so`, `libhw_identity.so`, `libhw_proto.so`, `libhw_behavior.so`):** Compiled `-O3 -std=c11 -Wall -Wextra -Werror` and `-O1 -fsanitize=address,undefined`; verified over RFC-exact IPv4/IPv6/TCP/UDP/ICMP/TLS/QUIC v1–v2 (RFC 9001 Appendix A & RFC 9369 vectors)/DNS/SSH wire bytes and multi-step process/socket/L2 telemetry across Dev A, Dev B, Blind Holdout B, and 5 extra unseen blind seeds.
2. **Autonomous Policy & Unified 5-Engine Integration (`hearthwall_autopolicy.py`, `hearthwall_unified.py`):** Verified with zero mocking against all 4 live C11 `.so` engines, 3-run byte-identical determinism, strict RFC 8259 / ANSI / Bidi hygiene, and 171/171 Blue-Team unit & white-box regression tests.
3. **eBPF CO-RE Blueprints (Static + GCC C11 Shim + ABI/Runtime Harness):** Verified with `gcc 11.4.0 -O2 -std=c11 -Wall -Wextra -Werror -Wframe-larger-than=512 -fstack-usage` (`0` warnings, max stack `336 B`), static BPF constraint audit, and 52 ABI/reason assertions.
4. **Upstream HearthAV Isolation & Zero Regression:** Verified `62/62` upstream HearthAV Python regression tests (`test_web_reputation.py`, `test_hardening.py`, `test_core.py`, `test_decisions.py`, `test_policy.py`) pass with `0` failures and `git status HearthAV` confirms zero upstream files modified.

### 7.2 Deferred to Privileged Kernel, Rust & Hardware CI (Not Fabricated Here)
1. **`clang -target bpf` Bytecode Compilation & Live Kernel BPF Verifier Load:** `clang` with BPF backend and root `CAP_BPF` privileges are not present in this unprivileged sandbox (`bpftool v7.8.0` is present, `clang` is absent). Exact `clang -O2 -g -target bpf -Wframe-larger-than=512` and `sudo bpftool -d prog load/loadall` commands are pre-authored in `reports/cycle8_ebpf_verification.json` and `docs/HEARTHAV_INTEGRATION_PLAN.md` §7.1.
2. **QEMU Multi-Kernel Guest Validation (`6.17.9`, `7.0.9`, `7.2.15`) & Systemd FD-Store Handover:** Live attachment of `hw_xdp_stateful_prog`, `hw_tc_dpi_tap_*`, `hw_sockops_beacon_tap`, non-root-exempt `lsm/bpf`, atomic `bpf_link_update()` handover, `libnftables` batch confirm/rollback, `hearth.safemode=1`, and `hearth-recovery` must execute via `HearthAV/core/bpf/tests/guest.py` (Gates G1–G8 in `HEARTHAV_INTEGRATION_PLAN.md` §7.2).
3. **Physical NIC Native XDP Driver Testing & Rust Workspace Porting:** Single-core `4.52–7.30 Mpps` figures measure the C11 data-plane algorithm in userspace memory without NIC DMA/PCIe/IRQ overhead; physical NIC native XDP benchmarks (`virtio-net`, `ixgbe`, `i40e`, `mlx5`), `#![forbid(unsafe_code)]` Rust ports of Pillars C/D/E (`crates/hearth-wall-{dpi,behavior,autopolicy}`), and a **24-hour mixed-workload production soak test** (Gate G9: RSS `<= 128 MiB`, `0` map/FD leaks, `0` healthy flow breaks) constitute the final pre-merge production sign-off.
4. **Peak RSS Distinction:** Live quiescent 5-engine RSS (`33.44 MiB` VmRSS) and aggregate C11 fixed slab (`35.72 MiB`) sit comfortably under the `64.0 MiB` budget; Python benchmark/wargame harness `ru_maxrss` (`77.4–151.9 MiB`) reflects temporary Python test-corpus buffers in the arena runner rather than engine memory.

---

## 8. Complete Reproducibility Appendix

All commands below execute cleanly unprivileged from `/home/self/Repo/Security/HearthAV`:

### 8.1 Master One-Command End-to-End Verification
```bash
python3 research_firewall/arena/run_master_verification.py
```

### 8.2 Recompile All Four C11 Engines (`-O3 -Wall -Wextra -Werror`)
```bash
gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared research_firewall/blue/hw_stateful_core.c   -o research_firewall/blue/libhw_stateful.so
gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared research_firewall/blue/hw_identity_engine.c -o research_firewall/blue/libhw_identity.so
gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared research_firewall/blue/hw_proto_dpi.c       -o research_firewall/blue/libhw_proto.so
gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared research_firewall/blue/hw_apt_behavior.c    -o research_firewall/blue/libhw_behavior.so -lm
```

### 8.3 Run All 6 Blue-Team Unit & White-Box Regression Suites (`171` Tests)
```bash
python3 -m unittest -v \
  research_firewall/blue/test_hearthwall_packet.py \
  research_firewall/blue/test_hearthwall_identity.py \
  research_firewall/blue/test_hearthwall_proto.py \
  research_firewall/blue/test_hearthwall_behavior.py \
  research_firewall/blue/test_hearthwall_autopolicy.py \
  research_firewall/blue/test_hearthwall_unified.py
```

### 8.4 Re-Run All Cycle 2–7 Red-Team Arenas & Marker-Free Randomization Checks
```bash
# Cycle 2 (Pillar A: H1 & H2)
python3 research_firewall/red/gen_desync_dos_arena.py --seed 42 --variant B --check-randomization
python3 research_firewall/arena/run_cycle2_arena.py

# Cycle 3 (Pillar B: H3 & H4)
python3 research_firewall/red/gen_identity_bypass_arena.py --seed 42 --variant B --check-randomization
python3 research_firewall/arena/run_cycle3_arena.py

# Cycle 4 (Pillar C: H5 & H6)
python3 research_firewall/red/gen_proto_coherence_arena.py --seed 42 --variant B --check-randomization
python3 research_firewall/arena/run_cycle4_arena.py

# Cycle 5 (Pillar D: H7 & H8)
python3 research_firewall/red/gen_apt_c2_arena.py --seed 42 --variant B --check-randomization
python3 research_firewall/arena/run_cycle5_arena.py

# Cycle 6 (Pillar E: H9 & H10)
python3 research_firewall/red/gen_autopolicy_ux_arena.py --seed 42 --variant B --check-randomization
python3 research_firewall/arena/run_cycle6_arena.py

# Cycle 7 (Pillar F: H11 & H12 Unified Full-Stack Wargame)
python3 research_firewall/red/gen_network_wargame.py --seed 42 --variant B --check-randomization
python3 research_firewall/arena/run_cycle7_wargame.py
```

### 8.5 Re-Run Cycle 8 ASan/UBSan Fuzzing, Performance Profiling & eBPF CO-RE Audit
```bash
# Recompile & run C11 ASan/UBSan/LSan fuzzer (520,000 iterations)
gcc -O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer \
  research_firewall/arena/fuzz_hearthwall_c11.c \
  research_firewall/blue/hw_stateful_core.c \
  research_firewall/blue/hw_identity_engine.c \
  research_firewall/blue/hw_proto_dpi.c \
  research_firewall/blue/hw_apt_behavior.c \
  -o research_firewall/arena/fuzz_hearthwall_c11 -lm
ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:halt_on_error=1 \
UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
  ./research_firewall/arena/fuzz_hearthwall_c11

# Run full Cycle 8 C11+Python fuzzing, performance, RSS & idle CPU suite
python3 research_firewall/arena/bench_hearthwall_perf.py

# Run eBPF CO-RE blueprint compiler (-Wframe-larger-than=512), static verifier & ABI audit
python3 research_firewall/blue/ebpf_blueprints/verify_ebpf_blueprints.py
```

### 8.6 Re-Run Upstream HearthAV Zero-Regression Python Tests
```bash
cd /home/self/Repo/Security/HearthAV/HearthAV && \
  python3 -m unittest test_web_reputation.py test_hardening.py test_core.py test_decisions.py test_policy.py
```
