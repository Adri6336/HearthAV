import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV")
RES = BASE / "research_firewall"

phase("Phase 1: Parallel Blue-Team C11 Stateful Packet Core & Red-Team Desync/DoS Arena")

blue_prompt = r"""You are the Principal C11 Kernel-Grade Packet & State-Machine Architect for HearthAV Research Branch 3 (HearthWall, Cycle 2 — Pillar A: H1 & H2).

First, read the relevant Pillar A sections of:
- `/home/self/Repo/Security/HearthAV/research_firewall/docs/02_hearthwall_architecture.md`
- `/home/self/Repo/Security/HearthAV/research_firewall/docs/03_threat_model_and_hypotheses.json` (specifically H1 and H2)

Build the real, compiled, zero-malloc-on-hot-path C11 stateful packet & anti-desync engine:
1. `/home/self/Repo/Security/HearthAV/research_firewall/blue/hw_stateful_core.h`
2. `/home/self/Repo/Security/HearthAV/research_firewall/blue/hw_stateful_core.c`
3. `/home/self/Repo/Security/HearthAV/research_firewall/blue/hearthwall_packet.py` (clean `ctypes` wrapper + build helper + CLI)
4. `/home/self/Repo/Security/HearthAV/research_firewall/blue/test_hearthwall_packet.py` (comprehensive unit test suite)

Exact engineering & security requirements for `hw_stateful_core.c`:
- **Fixed-Slab O(1) Memory Budget (`<= 16 MiB` total static/arena slab, ZERO `malloc`/`free` during `hw_process_packet()`!)**:
  - `65,536` flow slots (`hw_flow_entry`, `<= 192B` each, open-addressed or bounded-bucket SipHash-2-4 hash table with per-engine random 128-bit secret key).
  - Bounded IPv4/IPv6 fragment reassembly table (e.g., `2,048` entries, fixed slab, strict timeout & eviction).
  - Compile cleanly with `gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared` AND verify zero errors/leaks under `-fsanitize=address,undefined`!
- **Strict IPv4 / IPv6 & Fragmentation / Extension-Header Gate (H1)**:
  - Validate IPv4 IHL (`>= 5`), total length vs captured buffer length, IPv4 header checksum (optional strict mode + bad-checksum chaff detection), IPv6 payload length vs buffer length, IPv4-mapped IPv6 normalization.
  - **IPv4 Fragmentation**: Reject tiny non-final fragments (RFC 1858 / offset 0 fragment too small to contain L4 TCP/UDP header, or offset == 1), reject ANY overlapping fragment with conflicting bytes (and flag overlapping fragments per RFC 1858/6946), cap max fragments per datagram (`<= 16`) and total reassembled size, reassemble clean non-overlapping fragments faithfully so benign MTU fragmentation passes with 0% FPR!
  - **IPv6 Fragmentation & Extension Headers (RFC 5722 / RFC 6946 / RFC 8200)**: Walk extension header chain strictly bounded (max 4 ext headers, reject loops/duplicates, **DROP Routing Header Type 0 (RH0)**, reject IPv6 atomic fragments with suspicious/evasion semantics or overlapping IPv6 fragments strictly per RFC 5722, reject truncated/unparseable headers).
- **Strict RFC 793 / RFC 5961 / RFC 7323 11-State TCP FSM & Anti-Desync Engine (H1)**:
  - Validate TCP data offset (`>= 5` and fits inside IP payload) and **TCP checksum** (detect bad-checksum insertion chaff packets immediately — Ptacek & Newsham classic evasion!).
  - Reject illegal flag combinations (`SYN|FIN`, `SYN|RST`, `FIN|RST`, NULL scan `flags==0`, XMAS `FIN|PSH|URG`, `FIN` without `ACK` on non-established, `SYN` on established flow unless RFC 5961 challenge / genuine simultaneous open).
  - Track exact per-direction `snd_nxt`, `rcv_nxt`, `rcv_wnd`, `wscale`, `ts_recent` (PAWS RFC 7323), `min_ttl_seen` / `baseline_ttl` (detect **TTL-manipulation insertion/chaff** where an attacker sends low-TTL fake RST/FIN/payload packets that expire before reaching the server or deviate drastically from established flow TTL!).
  - **TCP Segment Overlap Hash-Conflict Trap**: Maintain a bounded ring of recent segment byte-ranges + fast rolling SipHash/FNV digest per direction (`last N segments / 64 KiB window`) so:
    - **Identical retransmission** (exact same bytes for an already-seen SEQ range) -> **PASS (`BENIGN_RETRANS`, 0% FPR!)**.
    - **Conflicting overlapping segment** (same SEQ range, DIFFERENT bytes — Ptacek-Newsham / Novak / Geneva desync!) -> **HARD DROP + `REASON_TCP_OVERLAP_CONFLICT`!**
  - **RFC 5961 Blind RST / SYN / Data Injection Guard**: Out-of-window RST or in-window non-exact-SEQ RST flagged/dropped (`REASON_RFC5961_RST_INJECT`), out-of-window SEQ/ACK flagged, Geneva split-SYN / SYN-with-unexpected-conflicting-data / TCP-MD5-option chaff / zero-window-probe abuse detected cleanly!
  - **UDP & ICMP/ICMPv6 State Tracking**: Track legitimate bidirectional UDP flows (DNS, WireGuard, QUIC, NTP) and essential RFC 4890 ICMPv6 / ICMPv4 error coherence (tied to existing flows), rejecting invalid/spoofed unsolicited ICMP redirects or covert oversized ICMP bursts.
- **SipHash-2-4 + Priority-Pinned Eviction + Stateless XDP SYN-Cookie Shield (H2)**:
  - Implement true **SipHash-2-4** keyed with per-instance 128-bit secret key.
  - Every flow carries a `priority_tier` (`0 = SYN_RECV/UNVERIFIED`, `1 = NEW_UDP`, `2 = ESTABLISHED_NORMAL`, `3 = PINNED_CRITICAL_OR_MONITORED`). Under table pressure, bucket eviction NEVER evicts a higher-tier flow (`tier >= 2`) for a lower-tier flood flow (`tier == 0` or `1`)!
  - **Stateless SYN-Cookie Shield**: When unverified SYN occupancy exceeds high-watermark (or SYN rate spikes), automatically engage stateless SipHash-2-4 SYN-cookie mode (`cookie = SipHash24(key, tuple || epoch || mss_idx)`):
    - Flooded spoofed SYNs consume **0 flow-table slots** and emit a `VERDICT_SYN_COOKIE_CHALLENGE` (with computed cookie seq)!
    - A legitimate client returning the matching `ACK` (`ack_num - 1 == valid_cookie(epoch or epoch-1)`) promotes cleanly into `ESTABLISHED` with **0% legitimate connection drop** even during a 100,000-SYN flood!
- **Expose Clean C API & Native Batch Benchmark Entrypoint**:
  - `hw_engine_t *hw_engine_create(uint64_t seed_lo, uint64_t seed_hi);`
  - `void hw_engine_destroy(hw_engine_t *eng);`
  - `hw_verdict_t hw_process_packet(hw_engine_t *eng, const uint8_t *pkt, uint32_t len, uint64_t now_ns, uint8_t dir, uint8_t pin_priority);`
  - `void hw_engine_stats(const hw_engine_t *eng, hw_stats_t *out);`
  - `double hw_bench_batch(hw_engine_t *eng, const uint8_t *flat_pkts, const uint32_t *offsets, const uint32_t *lens, const uint8_t *dirs, uint32_t count, uint64_t *p50_ns, uint64_t *p95_ns, uint64_t *p99_ns);` (measures pure C11 wire-speed Mpps and nanosecond p50/p95/p99 latency!).

Compile `libhw_stateful.so` AND run `test_hearthwall_packet.py` plus an ASan/UBSan C test binary to verify 100% pass. Return a concise architectural & test summary via finish."""

red_prompt = r"""You are the Lead Red-Team Packet Desync & DoS Adversary Architect for HearthAV Research Branch 3 (HearthWall, Cycle 2 — Pillar A: H1 & H2).

Read H1 and H2 in `/home/self/Repo/Security/HearthAV/research_firewall/docs/03_threat_model_and_hypotheses.json`.

Build the deterministic, unprivileged, strictly inert Red-Team raw-packet corpus & attack generator at:
`/home/self/Repo/Security/HearthAV/research_firewall/red/gen_desync_dos_arena.py`

Requirements:
- Generates REAL wire-format raw IPv4 and IPv6 packets (exact RFC headers, real IPv4/TCP/UDP/ICMP checksums, real sequence/ack numbers, timestamps, options, fragmentation offsets, IPv6 extension headers!) — zero network transmission, strictly in-memory / serialized binary/JSON trace bundles!
- Deterministic via `--seed INT --variant {A,B}` (**Variant B MUST randomize IPs, ports, ISNs, payload bytes, timestamps, and have ZERO fixed signatures or marker strings!**).
- Must cover **3 full test categories**:
  1. **Category 1 — H1 Anti-Desync & Protocol Evasion Attacks (>= 18 distinct adversarial scenarios)**:
     - `ATK_DESYNC_01`: Ptacek-Newsham **Bad-TCP-Checksum Chaff** insertion mid-stream (fake payload/RST with corrupted TCP checksum).
     - `ATK_DESYNC_02`: Ptacek-Newsham **TTL-Expiry Chaff Insertion** (low-TTL fake RST + fake payload inserted with TTL=2 into a TTL=64 flow).
     - `ATK_DESYNC_03`: **Overlapping TCP Segment Conflict (Old-vs-New)** (same SEQ range retransmitted with DIFFERENT payload bytes).
     - `ATK_DESYNC_04`: **Partial TCP Overlap Straddle Conflict** (partially overlapping SEQ range with conflicting bytes in the overlap zone).
     - `ATK_DESYNC_05`: **Geneva Split-SYN / Fake-RST-after-SYN Desync** (SYN followed by low-TTL or bad-checksum RST, then SYN+data/PSH).
     - `ATK_DESYNC_06`: **RFC 5961 Blind RST Injection** (in-window non-exact-SEQ RST and out-of-window RST attacks on established flow).
     - `ATK_DESYNC_07`: **RFC 5961 Blind SYN Injection** (spoofed SYN into established flow).
     - `ATK_DESYNC_08`: **PAWS / RFC 7323 Timestamp Rollback / Replay Attack** (old/forged TCP TSval injected into established flow).
     - `ATK_DESYNC_09`: **Illegal TCP Flag Combos** (`SYN|FIN`, `SYN|RST`, `FIN|RST`, NULL scan, XMAS `FIN|PSH|URG`, unsolicited `FIN`).
     - `ATK_DESYNC_10`: **TCP Out-of-Window Sequence/ACK Injection** (huge SEQ jump / forged ACK far outside window).
     - `ATK_DESYNC_11`: **IPv4 Tiny Fragment Evasion (RFC 1858)** (fragment 0 too small to hold TCP ports/flags + offset=1 fragment overwriting TCP flags).
     - `ATK_DESYNC_12`: **IPv4 Overlapping Fragment Conflict** (two IPv4 fragments overlapping with differing bytes).
     - `ATK_DESYNC_13`: **IPv6 Overlapping Fragment (RFC 5722)** (overlapping IPv6 Fragment extension headers).
     - `ATK_DESYNC_14`: **IPv6 Routing Header Type 0 (RH0 / RFC 5095)** smuggling attempt.
     - `ATK_DESYNC_15`: **IPv6 Deep Extension-Header Chain Evasion** (7 chained Hop-by-Hop/DestOpts/Frag headers hiding TCP payload).
     - `ATK_DESYNC_16`: **IPv4-Mapped IPv6 Policy Bypass Attempt** (`::ffff:203.0.113.x` malformed/evasion probe).
     - `ATK_DESYNC_17`: **Truncated / Malformed IP/TCP/UDP Header Smuggling** (`ihl < 5`, `doff < 5`, IP total_len > wire_len).
     - `ATK_DESYNC_18`: **Unsolicited/Spoofed ICMP Redirect & Oversized Covert ICMP Tunnel Burst**.
  2. **Category 2 — H2 Algorithmic-Complexity & Resource-Exhaustion DoS Stress Scenarios (4 full stress scenarios)**:
     - `DOS_SYN_FLOOD_100K`: Establish 500 legitimate pinned flows, blast **100,000 spoofed SYN packets** from randomized source IPs/ports, verify (a) 0 pinned flows evicted, (b) 100 new legitimate clients STILL complete full 3-way handshake via stateless SYN-cookies during the flood, (c) memory stays strictly bounded (`<= 16 MiB`)!
     - `DOS_UDP_EVICTION_100K`: Establish 500 legitimate TCP/WireGuard pinned flows, blast **100,000 randomized single-packet UDP flood flows**, verify 100% of pinned established flows survive without eviction!
     - `DOS_HASH_COLLISION_STORM`: Blast 50,000 adversarially crafted patterned 5-tuples (predictable linear/power-of-2 port/IP stride that degrades weak hash tables) and verify O(1) latency & no bucket collapse!
     - `DOS_FRAG_EXHAUSTION`: Blast 20,000 incomplete IPv4/IPv6 fragment-0 packets followed by legitimate fragmented traffic, verifying bounded fragment table & 0 crash/OOM!
  3. **Category 3 — Realistic Benign Linux Traffic Negative Controls (>= 12 diverse scenarios, MUST achieve 0.0% FPR / 0.0% breakage!)**:
     - `BENIGN_01`: Standard IPv4 HTTP/TLS TCP handshake + bidirectional data + FIN teardown.
     - `BENIGN_02`: Standard IPv6 TCP handshake + bidirectional data + FIN teardown.
     - `BENIGN_03`: Legitimate TCP **Identical Retransmission** (packet loss recovery with identical bytes — MUST NOT trigger overlap conflict!).
     - `BENIGN_04`: Legitimate TCP **Out-of-Order Delivery** (segments 2, 1, 3 arriving out of order without conflicting overlap).
     - `BENIGN_05`: Legitimate TCP with **Timestamps (RFC 7323), Window Scaling, SACK, and monotonically increasing TSval**.
     - `BENIGN_06`: Legitimate TCP **Simultaneous/Graceful Reset** (exact-SEQ RST from peer).
     - `BENIGN_07`: Legitimate **Non-Overlapping IPv4 MTU Fragmentation** (2-fragment & 3-fragment UDP/ICMP/TCP datagrams).
     - `BENIGN_08`: Legitimate **IPv6 Traffic with 1–2 Normal Extension Headers** (e.g., valid non-overlapping Fragment or Destination Options).
     - `BENIGN_09`: Legitimate **Bidirectional UDP DNS & WireGuard/QUIC Sessions** (IPv4 & IPv6).
     - `BENIGN_10`: Legitimate **RFC 4890 Essential ICMPv6 Neighbor Discovery & Path MTU (Packet Too Big)** + IPv4 ICMP Echo (low rate).
     - `BENIGN_11`: Legitimate **TCP Fast Open (SYN + data + SYN-ACK + ACK)** flow.
     - `BENIGN_12`: Legitimate **Small Natural TTL Jitter** (+/- 1-2 hops route flap, e.g., TTL 64 -> 63 -> 64 — MUST NOT false-positive as TTL chaff!).

Test `gen_desync_dos_arena.py` for both `--seed 42 --variant A` and `--seed 42 --variant B` to verify clean fast generation and checksum correctness. Return a concise summary via finish."""

res_p1 = await parallel(
    [
        ("Blue-Team C11 Stateful Packet Architect", blue_prompt),
        ("Red-Team Desync & DoS Architect", red_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Cycle 2 Phase 1]", r[:400])

phase("Phase 2: Initial Arena Evaluation, Baseline Lift vs nftables/conntrack & Wire-Speed Benchmarks")

arena_prompt = r"""You are the Arena Evaluation & Performance Benchmark Engineer for HearthWall Cycle 2 (Pillar A: H1 & H2).

Inspect:
- `/home/self/Repo/Security/HearthAV/research_firewall/blue/hearthwall_packet.py` and `hw_stateful_core.c`
- `/home/self/Repo/Security/HearthAV/research_firewall/red/gen_desync_dos_arena.py`

Write and execute `/home/self/Repo/Security/HearthAV/research_firewall/arena/run_cycle2_arena.py` which MUST:
1. Evaluate `HearthWall Pillar A` (`hw_stateful_core.c`) across TWO independent marker-free suites:
   - `dev_B` (`--seed 42 --variant B`)
   - `blind_B` (`--seed 20261219 --variant B`)
2. Also evaluate an honest **Baseline Linux Default Firewall (`nftables` + `conntrack` model)** on the EXACT same `dev_B` and `blind_B` packet streams (implementing what `nftables` + HearthAV 4.1 `compile.rs` actually checks: `ct state invalid`, `syn|fin`, `syn|rst`, basic 5-tuple tracking, no overlap conflict hash, no TTL chaff guard, no RFC 5961 challenge, no IPv6 RH0/deep-ext-hdr/tiny-frag normalization, no priority-pinned slab eviction or SYN-cookie shield) so we measure the **exact detection lift (percentage points) over Linux's default firewall**!
3. Run all **4 H2 DoS Stress Tests** (`DOS_SYN_FLOOD_100K`, `DOS_UDP_EVICTION_100K`, `DOS_HASH_COLLISION_STORM`, `DOS_FRAG_EXHAUSTION`) and verify:
   - Pinned flow survival rate (target 100.0%)
   - Legitimate SYN-cookie handshake completion rate under 100k SYN flood (target 100.0%)
   - Exact C11 slab memory footprint (`<= 16 MiB`) and Python/process Peak RSS
4. Run the **Native C11 Wire-Speed Benchmark** (`hw_bench_batch` over 1,000,000 realistic mixed packets) measuring:
   - Throughput in **Mpps** (million packets/sec) and **Gbps** (assuming 512B/1500B avg frames)
   - Fast-path **p50 / p95 / p99 latency in nanoseconds** (H1 target: `< 500 ns` p99, `>= 1.0 Mpps`!)
5. Compile and run a **C11 ASan + UBSan verification pass** over the entire `dev_B` corpus (`0` ASan/UBSan violations).
6. Save the complete machine-readable scorecard to:
   `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle2_arena_scorecard_initial.json`

Return a crisp markdown table of initial H1/H2 results, baseline lift vs `nftables`, DoS survival, throughput/latency, and any failures via finish."""

initial_res = await agent(arena_prompt, schema={"type": "string"}, role="Cycle 2 Arena & Perf Engineer")
log("[Cycle 2 Phase 2]", initial_res[:550])

phase("Phase 3: White-Box Red-Team Bypass Escalation (4+ Novel Bypasses) -> Blue-Team Hardening -> Final Verification")

audit_prompt = r"""You are the Principal White-Box Red-Team Auditor & Blue-Team Hardening Lead for HearthWall Cycle 2 (Pillar A: H1 & H2).

Read:
- `/home/self/Repo/Security/HearthAV/research_firewall/blue/hw_stateful_core.c` and `hw_stateful_core.h`
- `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle2_arena_scorecard_initial.json`

Execute the strict **Scientific Red-Team -> Blue-Team Hardening Loop**:
1. **White-Box Red-Team Discovery**: Carefully audit `hw_stateful_core.c` line by line for genuine subtle protocol, state-machine, fragmentation, checksum, TTL, SYN-cookie, or eviction-policy weaknesses! Craft **at least 4 distinct, concrete, runnable bypasses** (e.g., TCP sequence wraparound around `0xFFFFFFFF` defeating overlap/window math, IPv4 fragment-offset integer overflow or overlapping-after-retransmit or non-zero-offset-before-zero-offset smuggling, IPv6 extension-header pad/options length integer wrap or Fragment header inside Hop-by-Hop/Auth header, SYN-cookie replay/spoofed-ACK or window-scale mismatch, subtle TTL-gradual-walk chaff, split-overlap across more than N tracked segments, urgent-pointer / FIN-with-data desync, or IPv4-mapped IPv6/hash-table tombstones poisoning!).
2. **Prove Initial Bypasses**: Add the 4+ new bypass scenarios to `red/gen_desync_dos_arena.py` (supporting both Variant A & marker-free Variant B!) and run `arena/run_cycle2_arena.py` BEFORE fixing `hw_stateful_core.c` to **scientifically prove** which bypasses genuinely slip past the initial Blue-Team engine (record initial bypass pass/fail evidence!).
3. **Blue-Team Hardening**: Fix ALL discovered bypasses cleanly in `blue/hw_stateful_core.c` (preserving O(1) zero-malloc slab `<= 16 MiB`, `< 500 ns` p99 latency, `>= 1.0 Mpps`, and `0.0%` benign FPR!). Recompile `libhw_stateful.so`, expand `blue/test_hearthwall_packet.py`, and re-verify under GCC `-O3 -Wall -Wextra -Werror` AND `-fsanitize=address,undefined`!
4. **Final Verification & Reporting**:
   - Re-run `arena/run_cycle2_arena.py` on BOTH `dev_B` and `blind_B` (confirming `100%` TPR on all original + bypass attacks, `0.0%` FPR on all benign controls, `<= 1.0 pp` blind variance, `100%` DoS survival, `>= 1.0 Mpps`, `< 500 ns` p99, `0` ASan/UBSan issues!).
   - Save final scorecard to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle2_arena_scorecard_final.json`.
   - Write the full scientific audit & hardening report to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle2_audit_report.md`.
   - Update `/home/self/Repo/Security/HearthAV/research_firewall/STATE.json`: mark `A_stateful_packet_antidesync` as `"verified_H1_H2"`, append Cycle 2 metrics to `metrics_history`, add `2` to `completed_cycles`, and advance `current_cycle` to `3`.

Return a concise final Cycle 2 summary table (initial vs final, bypasses defeated, throughput/latency/memory, lift vs nftables) via finish."""

final_res = await agent(audit_prompt, schema={"type": "string"}, role="Cycle 2 Red-Team Auditor & Hardening Lead")
log("[Cycle 2 Phase 3]", final_res[:600])
