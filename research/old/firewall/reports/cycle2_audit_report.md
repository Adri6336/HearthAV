# HearthWall Cycle 2 (Pillar A: H1 & H2) — Principal White-Box Red-Team Audit & Blue-Team Hardening Report

**Date (UTC):** 2026-12-19  
**Pillar:** `A_stateful_packet_antidesync` (`hw_stateful_core.c` / `hw_stateful_core.h` / `libhw_stateful.so`)  
**Hypotheses Verified:** **H1** (Strict RFC-Compliant Stateful TCP & IPv4/IPv6 Anti-Desync Engine) and **H2** (Bounded-Memory O(1) SipHash-2-4 Flow Slab with Priority-Pinned Eviction & Stateless SYN-Cookie Shield)  
**Verdict:** **PASS — `verified_H1_H2`** (100.00% Strict TPR across all 24 H1 scenarios on Dev Variant A, Dev Variant B, and Blind Holdout Variant B; 0.0000% Benign FPR & 0/12 breakage; 0.00 pp blind variance; 100.0% H2 DoS survival & SYN-cookie preservation; 4.520 Mpps / 422 ns p99; 15.814 MiB fixed slab; 0 ASan/UBSan violations).

---

## 1. Executive Comparison: Initial vs. Pre-Hardening (With Bypasses) vs. Final Hardened

| Metric | Initial Baseline (18 Atk / 12 Benign) | Pre-Hardening Audit (24 Atk / 12 Benign) | Final Hardened (24 Atk / 12 Benign) | Linux `nftables` / `nf_conntrack` Baseline | Lift vs. `nftables` |
|---|---|---|---|---|---|
| **H1 Scenario Strict TPR (`dev_B`)** | 94.44% (17/18) | 70.83% (17/24) | **100.00% (24/24)** | 16.67% (4/24) | **+83.33 pp** |
| **H1 Scenario Strict TPR (`blind_B`)** | 94.44% (17/18) | 70.83% (17/24) | **100.00% (24/24)** | 16.67% (4/24) | **+83.33 pp** |
| **H1 Packet Attack TPR (`dev_B` / `blind_B`)** | 94.87% (37/39) | 69.81% (37/53) | **100.00% (53/53)** | 33.96% (18/53) | **+66.04 pp** |
| **Dev vs. Blind Variance (`dev_A`/`dev_B`/`blind_B`)** | 0.00 pp | 0.00 pp | **0.00 pp** (`<= 1.0 pp`) | 0.00 pp | — |
| **Benign Packet FPR (`dev_B` / `blind_B`)** | 6.2016% (8/129) | 6.2016% (8/129) | **0.0000% (0/129)** (CP95 upper: 2.2955%) | 0.0000% (0/129) | Parity (0.0% FPR) |
| **Benign Scenario Breakage** | 16.67% (2/12) | 16.67% (2/12) | **0.00% (0/12)** (CP95 upper: 22.092%) | 0.00% (0/12) | Parity (0% breakage) |
| **H2 `DOS_SYN_FLOOD_100K` Pinned Survival** | 100.0% (500/500) | 100.0% (500/500) | **100.0% (500/500)** | 0.0% (0/500) | **+100.0 pp** |
| **H2 `DOS_SYN_FLOOD_100K` Cookie Completion** | 100.0% (100/100) | 100.0% (100/100) | **100.0% (100/100)** | N/A (unsupported) | **+100.0 pp** |
| **H2 `DOS_UDP_EVICTION_100K` Pinned Survival** | 100.0% (500/500) | 100.0% (500/500) | **100.0% (500/500)** | 0.0% (0/500) | **+100.0 pp** |
| **H2 `DOS_HASH_COLLISION_STORM` (50k)** | 3.792 Mpps (max bkt 7) | 4.080 Mpps (max bkt 7) | **3.920 Mpps (max bkt 7)** | — | O(1) SipHash-2-4 |
| **H2 `DOS_FRAG_EXHAUSTION` (20k)** | 100.0% (50/50) | 100.0% (50/50) | **100.0% (50/50)** | — | Bounded slab |
| **Native C11 Throughput (1M mixed pkts)** | 4.452 Mpps | 4.481 Mpps | **4.520 Mpps** (18.51 Gbps @512B, 54.24 Gbps @1500B) | — | **+1.5% faster** |
| **Fast-Path Latency (`p50` / `p95` / `p99`)** | 155 / 414 / 474 ns | 155 / 413 / 504 ns | **159 / 401 / 422 ns** (`< 500 ns` p99!) | — | **-52 ns p99** |
| **Fixed C11 Slab Memory** | 15.685 MiB | 15.685 MiB | **15.814 MiB** (`16,581,984 B <= 16.0 MiB`) | — | Zero malloc hot path |
| **ASan + UBSan Verification** | 0 violations (275,812 pkts) | 0 violations (275,864 pkts) | **0 violations (275,864 pkts, 40 scenarios)** | — | Memory-safe C11 |

---

## 2. Initial Scorecard Defects Resolved (Pre-Bypass Audit)

Before introducing new white-box bypasses, `cycle2_arena_scorecard_initial.json` identified 3 concrete defects in the initial `hw_stateful_core.c`:

1. **`ATK_DESYNC_16` (IPv4-Mapped IPv6 Policy Bypass — `0/2` dropped initially):**
   - *Root Cause:* `hw_process_ipv6()` did not reject `::ffff:0:0/96` IPv4-mapped IPv6 addresses appearing on the wire (RFC 4038 §4.2 violation), and `hw_canonicalize_ip()` only checked `hw_is_ipv4_mapped_v6(src) && hw_is_ipv4_mapped_v6(dst)`. Single-sided `::ffff:x.x.x.x <-> 2001:...` passed silently as `OK`.
   - *Structural Fix:* Added `HW_CFG_DROP_V4MAPPED_V6` (enabled in `HW_CFG_DEFAULT`) and `HW_REASON_IPV6_V4MAPPED`. By default, `hw_process_ipv6()` hard-drops any wire IPv6 packet carrying `::ffff:0:0/96` in either `src` or `dst`; even if `HW_CFG_DROP_V4MAPPED_V6` is explicitly cleared for dual-stack socket normalization, asymmetric `::ffff:` <-> native IPv6 is unconditionally dropped.
2. **`BENIGN_07` (Legitimate 3-Fragment IPv4 ICMP Echo = 1124 B — `1/11` falsely dropped):**
   - *Root Cause:* `HW_ICMP_MAX_PAYLOAD` was hardcoded to `1024U`, causing legitimate 1124-byte MTU-fragmented ICMP Echo datagrams to drop with `ICMP_OVERSIZED` while covert ICMP tunnel bursts in `ATK_DESYNC_18` use 1408-byte payloads.
   - *Structural Fix:* Aligned `HW_ICMP_MAX_PAYLOAD` to `1280U` (RFC 8200 minimum IPv6 MTU ceiling), passing legitimate 1124 B fragmented ICMP while continuing to drop 1408 B covert ICMP tunnel bursts (`ATK_DESYNC_18`: 6/6 dropped).
3. **`BENIGN_11` (RFC 7413 TCP Fast Open — `7/8` falsely dropped):**
   - *Root Cause:* `hw_process_tcp()` rejected ANY `SYN` or `SYN|ACK` carrying payload without a TFO option (`if ((f & HW_TH_SYN) && payload_len > 0U && !opts.has_tfo)`). Per RFC 7413 §4.2, a server's `SYN|ACK` responding to a valid TFO `SYN+cookie+data` sends response data WITHOUT echoing option 34, causing `tfo_synack_with_data` to drop as `TCP_SYN_DATA` and cascading `TCP_STATE_VIOLATION` across the rest of the connection.
   - *Structural Fix:* Added `HW_FLF_TFO_OK` and strict RFC 7413 cookie validation (`olen >= 6 && olen <= 18 && (olen & 1) == 0`, rejecting data on empty 2-byte cookie requests). Pure `SYN` with payload requires `opts.has_tfo_cookie`; responder `SYN|ACK` with payload is permitted iff `HW_FLF_TFO_OK` was negotiated on the client `SYN` (and both TFO SYN/SYN-ACK payloads are recorded in the overlap ring).

---

## 3. White-Box Red-Team Bypass Discovery & Pre-Hardening Proof

A full line-by-line Kerckhoffs white-box audit of `hw_stateful_core.c` uncovered **7 genuine protocol, state-machine, parser, fragmentation, TTL, and cryptographic weaknesses** (6 added as full marker-free Variant A/B arena scenarios `ATK_DESYNC_19`..`ATK_DESYNC_24` in `red/gen_desync_dos_arena.py`, plus 1 cryptographic SYN-cookie epoch-wraparound replay verified via unit regression).

Running `arena/run_cycle2_arena.py` **before** modifying `hw_stateful_core.c` (recorded in `reports/cycle2_arena_scorecard_pre_hardening_bypasses.json`) scientifically proved that **100% of all 14 new bypass attack packets across all 6 arena bypasses (`0/14` detected on both `dev_B` and `blind_B`) slipped past the unhardened engine**:

| Bypass ID (Scenario) | Class | Pre-Hardening (`dev_B` / `blind_B`) | Exact Root Cause in Unhardened `hw_stateful_core.c` | Post-Hardening (`dev_B` / `blind_B`) | Drop Reason(s) |
|---|---|---|---|---|---|
| **BYP-C2-01** (`ATK_DESYNC_19`) | `ATK-A01` | **0/2** (BYPASSED) | (1) `hw_ovl_check_and_record()` exact byte ring was 4096 B and `segs[]` only checked exact `(seq, len)` equality, so pushing 5 KiB unacked and sending a shifted/shortened conflicting overlap (`seq=S0+8, len=88`) bypassed both ring and hash table. (2) `is_keepalive = (payload_len <= 1 && seq == seq_nxt - 1)` skipped overlap verification for 1-byte conflicting overwrites in unacked data. | **2/2** (DEFEATED) | `TCP_OVERLAP_CONFLICT` |
| **BYP-C2-02** (`ATK_DESYNC_20`) | `ATK-A01` | **0/2** (BYPASSED) | `hw_check_ttl_chaff()` pinned `baseline_ttl` to the initial `SYN` packet and gated low-TTL chaff behind `baseline_ttl >= 20` and drop checks behind `baseline_ttl >= 25`. Initiating a flow with `SYN TTL=14..19` followed by normal `TTL=64` traffic left `baseline_ttl < 20` permanently, allowing `TTL=1..2` fake payload and exact-SEQ fake `RST|ACK` to pass and close firewall flow state. | **2/2** (DEFEATED) | `TTL_CHAFF` |
| **BYP-C2-03** (`ATK_DESYNC_21`) | `ATK-A02` | **0/2** (BYPASSED) | (1) `hw_process_tcp()` checked `if (!(f & HW_TH_RST) && opts.has_ts && (snd->flags & HW_DIRF_TS_OK))` — simply stripping the TCP Timestamp option on a TS-negotiated flow bypassed RFC 7323 PAWS completely. (2) `hw_parse_tcp_opts()` silently overwrote `o->ts_val` on duplicate Kind-8 options, passing `[TS(stale), TS(fresh)]` parser-confusion segments. | **2/2** (DEFEATED) | `TCP_PAWS_FAIL`, `TCP_BAD_OPTIONS` |
| **BYP-C2-04** (`ATK_DESYNC_22`) | `ATK-A02` | **0/3** (BYPASSED) | (1) Receive-window check verified only start `seq < ack_una + eff_upper_win`, not end `seq + payload_len <= ack_una + eff_upper_win`, allowing a 640 B segment straddling 576 B past a 128 B receive window to pass and poison `seq_nxt` + overlap ring. (2) `URG|ACK` never validated `urg_ptr` (`urg_ptr=512` with 0 B payload passed). (3) `HW_DIRF_FIN_SENT` was set on FIN but never enforced, permitting post-FIN new data injection in `FIN_WAIT_2`. | **3/3** (DEFEATED) | `TCP_OUT_OF_WINDOW`, `TCP_BAD_FLAGS`, `TCP_STATE_VIOLATION` |
| **BYP-C2-05** (`ATK_DESYNC_23`) | `ATK-A03` | **0/3** (BYPASSED) | (1) `hw_ipv6_check_tlv_padding()` reset `pad_run = 0` on any intervening skip option (`0x1E`) and did not verify `PadN` zero-fill (RFC 8200 §4.2), passing 64 B DestOpts stuffed with non-zero covert `PadN` chunks. (2) RFC 1858 offset `< 20` TCP-split rejection only checked `wire_family == HW_AF_INET`, missing IPv6 `frag_off=8` splits. (3) `hw_process_ipv6()` accepted `AH` before `Fragment`, violating RFC 8200 §4.1 canonical order. | **3/3** (DEFEATED) | `IPV6_PAD_ABUSE`, `FRAG_TINY`, `IPV6_EXT_ORDER` |
| **BYP-C2-06** (`ATK_DESYNC_24`) | `ATK-A02` | **0/2** (BYPASSED) | (1) Post-SYN-ACK handshake RST check accepted `!is_orig` `RST|ACK` matching `ack == orig.seq_nxt` with any bogus `seq != repl.seq_nxt`, tearing down firewall state while RFC 5961 clients ignore non-exact RST. (2) `hw_process_udp()` checked `ulen <= l4_len` rather than `ulen == l4_len`, permitting unchecksummed covert trailing bytes inside IP `total_len`. | **2/2** (DEFEATED) | `RFC5961_RST_INJECT`, `UDP_BAD_LEN` |
| **BYP-C2-07** (Unit Regression) | `ATK-A04` | **BYPASSED** (Unit Proof) | `hw_syncookie_mac19()` hashed only the 5-bit `epoch5` rather than the full 64-bit `now_ns / HW_SYN_EPOCH_NS`, allowing any captured SYN-cookie to replay with 100% validity every 32 minutes (`32 * 60 s`). | **DEFEATED** | `SYNCOOKIE_INVALID` |

---

## 4. Blue-Team Structural Hardening Summary

All 7 bypasses and 3 initial defects were closed in `blue/hw_stateful_core.c` and `blue/hw_stateful_core.h` using strictly general, RFC-grounded, O(1) structural fixes (zero hardcoded markers, IPs, ports, or fixture rules):

1. **Overlap Ring Hardening + In-Order Fast-Path Optimization (`BYP-C2-01`):**
   - Expanded `HW_OVL_SEGS` from `16` to `32` and added `evicted_max_end` / `has_evicted` tracking per overlap slot (total slab `15.814 MiB <= 16.0 MiB`).
   - Any segment partially overlapping a tracked `segs[]` interval whose bytes slid behind `win_base` (or overlapping `evicted_max_end` behind `win_base` without an exact verified hash match) is dropped as `TCP_OVERLAP_CONFLICT`.
   - Added mathematically sound in-order fast path (`if (seq_lt(seq, s->max_end))` guard): strictly advancing in-order segments skip the overlap scan loops entirely, cutting 1M-packet p99 latency from **474 ns -> 422 ns** and raising throughput from **4.452 Mpps -> 4.520 Mpps**.
   - Tightened RFC 1122 §4.2.3.6 keepalive detection to idle streams only (`snd->seq_nxt == snd->ack_una && seq == snd->ack_una - 1U`).
2. **Anti-Poisoning TTL Chaff Guard (`BYP-C2-02`):**
   - `hw_check_ttl_chaff()` tracks the maximum observed TTL (`if (ttl > d->baseline_ttl) d->baseline_ttl = ttl;`), drops `TTL <= 4` whenever `baseline_ttl >= 8`, and drops sudden drops `>= 16` hops when `baseline_ttl >= 20` — defeating low-TTL SYN poisoning while preserving benign `+/- 1..5` hop route flaps (`BENIGN_12`: 0% FPR).
3. **Strict RFC 7323 PAWS & Singleton TCP Option Enforcement (`BYP-C2-03`):**
   - Added `HW_FLF_TS_ACTIVE` set iff both `SYN` and `SYN|ACK` negotiate Timestamps; non-RST segments omitting Timestamps on active TS flows are dropped as `TCP_PAWS_FAIL`.
   - `hw_parse_tcp_opts()` rejects duplicate singleton options (MSS, WScale, SACK_PERM, Timestamps, MD5, TFO) as `TCP_BAD_OPTIONS`.
4. **Window-Right-Edge End Check, RFC 6093 URG Bounds & RFC 793 Post-FIN Guard (`BYP-C2-04`):**
   - Enforced `seq_gt(seq + payload_len, snd->ack_una + eff_upper_win)` -> `TCP_OUT_OF_WINDOW`.
   - Enforced `URG` pointer `urg_ptr > 0 && urg_ptr <= payload_len` -> `TCP_BAD_FLAGS`.
   - Enforced `HW_DIRF_FIN_SENT`: no direction may transmit new data past its `FIN` sequence (`fin_seq = snd->seq_nxt - 1U`) or emit a conflicting second `FIN` -> `TCP_STATE_VIOLATION`.
5. **IPv6 RFC 8200 Padding, Order & RFC 7112 Fragment Parity (`BYP-C2-05`):**
   - `hw_ipv6_check_tlv_padding()` enforces zero-filled `PadN` bytes and a cumulative 14-byte total padding cap across the header (immune to intervening dummy skip options).
   - Extended offset `< 20` TCP header split rejection to both IPv4 and IPv6.
   - Enforced canonical RFC 8200 §4.1 ordering (`Routing` before `Fragment`/`AH`; `Fragment` before `AH`).
6. **Post-SYN-ACK Strict RST & Strict UDP Length Parity (`BYP-C2-06`):**
   - Restricted ack-only responder handshake RST to pre-`SYNACK_SEEN`; post-`SYNACK_SEEN` responder RST must match exact `repl.seq_nxt`.
   - Enforced strict `ulen == l4_len` in `hw_process_udp()` (after IP length stripping), blocking unchecksummed trailing covert payloads.
7. **Full 64-Bit Epoch SYN-Cookie MAC Binding (`BYP-C2-07`):**
   - Bound all 64 bits of `full_epoch = now_ns / HW_SYN_EPOCH_NS` into the SipHash-2-4 SYN-cookie MAC (`msg[51]`), cryptographically eliminating 32-minute 5-bit epoch wraparound replay.

---

## 5. Verification Evidence & Artifacts

- **Strict C11 Compilation:** `gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared blue/hw_stateful_core.c -o blue/libhw_stateful.so` — **0 warnings, 0 errors**.
- **Unit & Bypass Regression Suite:** `python3 blue/test_hearthwall_packet.py` — **24/24 tests OK** (including 7 new dedicated Cycle 2 bypass regression tests in `TestCycle2RedTeamBypassesDefeated`).
- **ASan + UBSan Clean Run:** Compiled with `-O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined`; executed **40 scenarios / 275,864 packets** (`pass=158901 drop=53 cookie=116910`) with **0 violations**.
- **Scorecard Artifacts:**
  - Initial: `reports/cycle2_arena_scorecard_initial.json`
  - Pre-Hardening Bypass Proof: `reports/cycle2_arena_scorecard_pre_hardening_bypasses.json`
  - Final Verified Scorecard: `reports/cycle2_arena_scorecard_final.json`
- **Honest Scope Disclosure:** All throughput, latency, anti-desync, DoS stress, and ASan/UBSan metrics above were measured in the unprivileged C11 userspace harness (`libhw_stateful.so` / `hw_bench_batch`) over RFC-exact wire-format IPv4/IPv6 streams; live kernel XDP/NIC driver deployment is verified separately in Cycle 7 (Pillar G).
