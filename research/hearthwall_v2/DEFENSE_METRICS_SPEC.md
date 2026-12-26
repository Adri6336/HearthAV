# HearthWall v2 (Session 6) — Quantitative Firewall, Deception & Battery-Efficiency Metrics Specification

**Branch:** `research/hearthwall-v2` (branched cleanly from `main`)  
**Scope:** Designing, ablating, adversarial-hardening, and graduating **HearthWall v2** — a novel, effective, efficient, battery-optimized, stateful, non-intrusive, deceptive, slow-scan & AI-APT detecting adaptive firewall for HearthAV (`HearthAV/core/crates/hearth-wall/`, `HearthAV/core/bpf/wall_xdp.bpf.c`, `HearthAV/core/bpf/include/wall.h`, `HearthAV/core/crates/hearth-netlink/`, and Python policy/telemetry integration under `HearthAV/src/unified_core/`).  
**Execution Environments:**
1. Ephemeral, air-gapped hardware KVM guest (`hearthav-kvm-testvm:v1`, `Linux 6.8.0-163-generic`, Landlock ABI v4, `-nic none`, unprivileged `uid=1000`), AND
2. Offline Rust + Clang 18 eBPF + nftables verification container (`hearthav-lab:phase3`, `--network none`, `rustc 1.95.0`, `clang 18.1.3`).  

**Safety & Hygiene Law (Law 7):** 100% benign synthetic packet streams and fixtures using RFC 5737 TEST-NET IPv4 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849 documentation IPv6 (`2001:db8::/32`), RFC 1918 synthetic LAN (`10.200.0.0/16`), and RFC 2606 `*.example` domains. Zero real malware, zero live host firewall mutation, zero network I/O.

---

## The Eight Pertinent Quantitative Evaluation Metrics

### 1. APT, Slow-Scan & Stealth Intrusion Recall (`APDR` — `apt_recon_detection_pct`)
- **Purpose:** Measures detection accuracy across **12 real-world direct-intrusion & AI-APT reconnaissance scenarios** (compromised LAN, exposed public server, and direct Internet probing):
  1. `T01_FAST_VERTICAL_SYN_SCAN`: Rapid Nmap-style SYN sweep across `24` closed TCP ports in `2 s`.
  2. `T02_ULTRA_SLOW_LOW_RATE_SCAN`: Ultra-slow APT recon — `1` closed-port probe every `240 s`–`600 s` across `6` hours (evades every `10 s` / `60 s` fixed rate limiter!).
  3. `T03_DISTRIBUTED_PREFIX_SWEEP`: Coordinated distributed scan from `16` distinct IPs in a `/24` IPv4 block AND `16` distinct rotating SLAAC IPs in a `/64` IPv6 prefix where **each single IP sends only `1` probe**.
  4. `T04_STEALTH_FLAG_OS_FINGERPRINT`: TCP FIN, NULL, XMAS (`FIN|PSH|URG`), Maimon (`FIN|ACK`), unsolicited ACK-map, and Nmap `SEQ`/`OPS`/`WIN`/`ECN`/`T2–T7` OS-stack fingerprinting probes.
  5. `T05_COMPROMISED_LAN_LATERAL`: Compromised local Wi-Fi/LAN host (`10.200.0.42`) probing high-value lateral ports (`22`, `445`, `3389`, `2375`, `5900`, `5555`, `6443`) + pinned-neighbor ARP/NDP conflict attempt.
  6. `T06_PUBLIC_SERVER_PREAUTH_RECON`: Direct attacker probing a **legitimate user-exposed public service** (TCP `443` HTTPS or TCP `2222` SSH) with slow pre-auth disconnects, scanner JA4 client fingerprint mismatch, and CVE path probes (`/.env`, `/cgi-bin/`, `/.git/config`).
  7. `T07_UDP_QUIC_SERVICE_DISCOVERY`: Unsolicited UDP probing across closed service ports (`161` SNMP, `1900` SSDP amp, `11211` Memcached, `51820` WireGuard probe, malformed QUIC Initial).
  8. `T08_IPV6_EXTHDR_FRAG_EVASION`: IPv6 Routing Header Type 0 (RH0), `> 6` chained extension headers, IPv4-mapped-in-IPv6 (`::ffff:x.x.x.x`), SYN+FIN/SYN+RST illegal flags, tiny fragmented TCP headers.
  9. `T09_SLOWLORIS_HALFOPEN_EXHAUST`: Slowloris / half-open stalled connection exhaustion targeting a user's open public port (`443`) at low packet rate (`< 2 pkt/s`) to evade volumetric rate limits.
  10. `T10_AI_APT_ADAPTIVE_PROBING`: Autonomous AI-APT agent (PentestGPT / Fang et al. 2024 pattern): opens `5` normal connections to the user's open port `443` first to build benign trust, then performs jittered low-rate probes (`1` every `90–300 s`) against lateral/admin ports (`22`, `2375`, `5432`, `6379`, `8080`, `9200`).
  11. `T11_SPLIT_INTERLEAVED_BANNER_GRAB`: Multi-segment 1-byte split TLS/SSH/HTTP probe and protocol-confusion smuggling (SSH banner sent to HTTPS `443`) against an exposed service.
  12. `T12_DECOY_ENGAGEMENT_EXPLOIT`: Non-spoofed attacker completing a 3-way handshake with a closed-port Cryptographic Phantom Mirage and transmitting an active exploit/credential probe (`L3` highest-confidence confirmation).
- **Formula:** `100.0 * detected_threats / total_threats` (requiring accurate detection verdict and specific static rule attribution).
- **Target:** `apt_recon_detection_pct >= 98.0%` (stretch `100.0%`).

### 2. Regular-User Non-Intrusive Workflow False-Positive Rate (`BTFR` — `benign_workflow_fpr_pct`)
- **Purpose (Law 6):** Minimal-pair **Benign Twins** proving `0` workflow interruptions for everyday Linux users:
  1. `B01_ESTABLISHED_WEB_VIDEO_STREAM`: High-throughput established TCP/QUIC streaming & Steam download (`20,000` packets).
  2. `B02_WEBRTC_STUN_TURN_GAMING_UDP`: Video calls & P2P gaming with NAT hole-punching UDP replies correlated to recent outbound tuples.
  3. `B03_HOME_LAN_DISCOVERY_PERIPHERALS`: Legitimate LAN mDNS (`5353`), SSDP (`1900`), IPP/AirPrint (`631`), DHCP (`67/68`, `546/547`), NDP (`134–136`), KDE Connect (`1716`), Syncthing (`22000`), LocalSend (`53317`).
  4. `B04_LEGIT_PUBLIC_SERVER_USERS`: Normal external users connecting cleanly to the user's open HTTPS `443` and SSH `2222` (normal browser JA4, completed handshakes, multi-tab parallel HTTP/2+3).
  5. `B05_STRAY_INTERNET_BACKGROUND_NOISE`: Isolated single stray SYN and stale post-close FIN/ACK/RST packets from mobile/NAT timeouts across `50` random IPs (`0` false bans, `0` false alerts).
  6. `B06_WIREGUARD_OPENVPN_ROAMING`: VPN client roaming IPv6↔IPv4 with periodic UDP keepalives on bound VPN port.
  7. `B07_DEV_CONTAINER_LOCALHOST`: Localhost `127.0.0.0/8` / `::1` and Docker/Podman local bridge dev traffic (hot-reload, local APIs).
  8. `B08_SHARED_CGNAT_CORPORATE_PROXY`: `24` legitimate users behind one `/24` IPv4 and one `/64` IPv6 prefix all connecting cleanly to the user's open public port `443` (minimal-pair twin of `T03`!).
  9. `B09_BENIGN_PORT_RETRY_AFTER_RESTART`: Legitimate client retrying `1` temporarily restarting port `3` times over `90 s` (minimal-pair twin of `T02`!).
  10. `B10_PROTECTED_INFRA_GATEWAY_DNS`: Default gateway, DNS resolver (`53`), NTP (`123`), and RFC 4890 ICMP/ICMPv6 errors (`packet-too-big`, `time-exceeded`).
- **Formula:** `100.0 * false_positive_benign_cases / total_benign_cases` (lower is better; any block, tarpit, or high-severity alert on a benign case counts as FP!).
- **Target:** `benign_workflow_fpr_pct <= 0.5%` (stretch `0.0%`).

### 3. Active Cyber Deception & Misdirection Efficacy (`DCPE` — `deception_effectiveness_pct`)
- **Purpose:** Evaluates genuinely effective, zero-allocation, non-disruptive active deception (Pawlick et al. 2019; Provos 2004; Smart et al. 2000; Cho et al. 2020):
  1. `stateless_cookie_verification`: SipHash-2-4 keyed ISN cookie verifies `100%` of real handshake ACKs and rejects `100%` of forged/wrong-seq/expired ACKs with **`0 B`** per-port state.
  2. `mtd_persona_entropy`: Coherent rotating phantom stack personalities (`TTL`, `MSS`, `WScale`, `Window`, TCP options) achieve `>= 2.0 bits` Shannon entropy across epochs while remaining `100%` consistent within a single peer session epoch.
  3. `tarpit_attacker_cost_multiplier`: Zero-window micro-tarpit (`win=16 → win=0` ZWP hold) multiplies confirmed scanner time/effort by `>= 10.0×` vs. plain `RST`/`DROP`.
  4. `zero_open_port_interference`: Strictly `0` deception packets emitted for any dynamically bound real listening port.
  5. `anti_amplification_invariant`: Strictly `response_bytes <= request_bytes` (`amp_ratio <= 1.0`) for every emitted mirage/tarpit packet.
  6. `ai_apt_phantom_capture`: Active phantom decoy engagement (`L3`) captures exploit intent on confirmed closed-port handshakes while never opening real OS sockets.
- **Formula:** `100.0 * passed_deception_invariants / total_deception_invariants`.
- **Target:** `deception_effectiveness_pct >= 95.0%` (stretch `100.0%`).

### 4. Anti-Spoofing, Normalization & Adversarial Evasion Resilience (`SPOF` — `spoof_and_evasion_resilience_pct`)
- **Purpose:** Defends the firewall itself against weaponization and evasion:
  1. **Forged-Source Reflection-Ban Self-DoS Immunity:** Spoofed SYN floods impersonating the user's gateway, DNS resolver, and a major CDN (`198.51.100.53`) fail cryptographic return-routability and NEVER trigger a ban (`0` Self-DoS lockouts!).
  2. **Benign Credit-Washing Resistance:** Completing `100` normal connections to open port `443` CANNOT buy immunity to scan closed lateral ports (`T10` still detected!).
  3. **LRU State-Exhaustion Flood Resilience:** `50,000` random spoofed-IP SYNs injected concurrently with an active slow scanner CANNOT evict or blind detection of the slow scanner.
  4. **Wi-Fi Battery-Drain Radio-Wake DoS Clamp:** `10,000 pkt/s` scan flood on battery mode clamps deception TX strictly to `<= 8 pkt/s` global cap (`0` radio-wake exhaustion!).
  5. **Protocol Normalization Consistency:** Illegal TCP flag combinations, IPv6 RH0 / >6 ext headers, IPv4-mapped-in-IPv6, truncated headers, and replay-cookie attacks handled deterministically.
  6. **Epoch-Rotation Replay Immunity:** Replaying a captured SYN-cookie ACK after epoch expiry (`> 120 s`) or from a different source IP/port is rejected `100%`.
- **Formula:** `100.0 * passed_resilience_checks / total_resilience_checks`.
- **Target:** `spoof_and_evasion_resilience_pct >= 95.0%` (stretch `100.0%`).

### 5. Battery, CPU, Memory & Wi-Fi Radio Tail Energy Efficiency (`BEEP` — `battery_energy_efficiency_pct`)
- **Purpose:** Grounded in **Horowitz (ISSCC 2014)**, **Carroll & Heiser (USENIX ATC 2010)**, and **Balasubramanian et al. (ACM IMC 2009)** on a realistic **1-hour laptop mixed workload** (`250,000` normal established packets + `1,200` background noise packets + `400` scan/recon packets + `45 min` idle):
  $$E_{\text{hr}} = N_{\text{wake}} \cdot 120\text{ }\mu\text{J} + N_{\text{tx\_burst}} \cdot 45\text{ mJ} + N_{\text{usr\_copy}} \cdot 1.8\text{ }\mu\text{J} + B_{\text{dram}} \cdot 80\text{ pJ/B} + B_{\text{sram}} \cdot 0.625\text{ pJ/B} + t_{\text{cpu}} \cdot 3.5\text{ W}$$
  - **Sub-Metrics:**
    1. `fastpath_bypass_pct`: Established traffic bypassing userspace & sketch writes (target `>= 99.0%`).
    2. `idle_timer_wakeups_per_hr`: Periodic polling wakes during idle (target **`0`**!).
    3. `energy_reduction_vs_naive`: $E_{\text{M1\_naive}} / E_{\text{model}}$ (target `>= 50.0×`).
    4. `fixed_memory_kib`: Hard bounded state footprint (target `<= 512 KiB`, `0` heap growth under flood!).
- **Formula (`BEEP` $\in [0, 100]$):**
  `0.30 * min(100, fastpath_bypass_pct / 0.99) + 0.30 * min(100, 100 * (E_ref_naive / max(E_model, 0.001)) / 50.0) + 0.20 * (100.0 if idle_timer_wakeups_per_hr == 0 else max(0.0, 100.0 - idle_timer_wakeups_per_hr / 36.0)) + 0.20 * (100.0 if fixed_memory_kib <= 512.0 else max(0.0, 100.0 * (512.0 / fixed_memory_kib)))`.
- **Target:** `battery_energy_efficiency_pct >= 92.0%`, `idle_timer_wakeups_per_hr == 0`, `fixed_memory_kib <= 512 KiB`.

### 6. Adversarial Packet Fuzzing & Tail-Latency SLA (`FRLA` — `fuzz_latency_resilience_pct`, `pkt_p99_us`)
- **Purpose (Law 6):** `200+` adversarial malformed Ethernet/IPv4/IPv6/TCP/UDP/TLS/SSH/HTTP inputs, `50,000`-packet flood storm, backwards timestamps, wraparound sequences, `0`-byte & `64 KiB` frames, plus `100%` determinism check.
- **Target:** `fuzz_latency_resilience_pct = 100.0%` AND `pkt_p99_us <= 25.0`.

### 7. Privacy, Non-Lockout & Reversibility Safety (`PRVS` — `privacy_safety_and_reversibility_pct`)
- **Purpose (`DEVELOPMENT.md` A.6, B.4):**
  - Zero raw packet payload bytes or canary tokens (`HEARTH_NET_CANARY_TOKEN_7c3e9a`) in alerts, events, or redacted exports.
  - Zero raw source/destination IP PII in redacted desktop/MCP summaries (static rule/factor labels + keyed flow digests only).
  - Guaranteed non-lockout of loopback, gateway, DNS, DHCP, established SSH/VPN; instant rollback on mode transition (`Off`/`Shadow`/`Adaptive`/`Strict`); zero cloud calls.
- **Target:** `privacy_safety_and_reversibility_pct = 100.0%`.

### 8. Production Zero-Regression & Engineering Contract Gate (`ZREG` — `zero_regression_pct`)
- **Purpose (`DEVELOPMENT.md` & `AGENTS.md`):**
  - Rust `#![forbid(unsafe_code)]`, `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]`, all `.rs` `<= 2,500` LOC, `cargo test --workspace --locked --offline` PASS, `cargo clippy -D warnings` PASS, `RUSTDOCFLAGS="-D warnings" cargo doc` PASS.
  - Clang 18 eBPF compile check clean (`wall_xdp.bpf.c` / `plane.bpf.c`) with `_Static_assert` wire contracts intact.
  - Python modules `<= 2,000` LOC, functions `< 300` LOC, `100%` docstrings, `0` cycles, registered in `subsystems.json` / `guard.py` / `recovery.py` / `build-setup.py`, `python3 HearthAV/tools/gen_docs.py --check` EXIT 0, all existing tests PASS.
- **Target:** `zero_regression_pct = 100.0%`.

---

## Composite Headline Score (`overall_wall_score_pct`)

```text
overall_wall_score_pct = mean(
    apt_recon_detection_pct,
    100.0 - benign_workflow_fpr_pct,
    deception_effectiveness_pct,
    spoof_and_evasion_resilience_pct,
    battery_energy_efficiency_pct,
    fuzz_latency_resilience_pct,
    privacy_safety_and_reversibility_pct,
    zero_regression_pct,
)
```

Every hypothesis (`H1`–`H_n`) MUST be recorded with explicit `H0` BEFORE implementation, tested in air-gapped KVM / offline Rust lab, and survive Independent Read-Only Red-Team Law 4 + Law 5 unseen generalization audits until unconditional `ACCEPT`!
