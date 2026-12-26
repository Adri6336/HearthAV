# HearthWall v2 — Law 4 / Law 5 Independent Read-Only Red-Team Security Audit (Round 1)

**Commit Audited:** `718a2f4` (`research/hearthwall-v2`)  
**Audit Harness:** [h8_redteam_wargame.py](file:///home/self/Repo/Security/HearthAV%20Research%201/research/hearthwall_v2/redteam/h8_redteam_wargame.py)  
**Machine-Readable Report:** [h8_wargame_report.json](file:///home/self/Repo/Security/HearthAV%20Research%201/research/hearthwall_v2/redteam/h8_wargame_report.json)  
**Execution Environment:** Offline `--network none` `hearthav-lab:phase3` (`rustc 1.95.0`, `clang 18.1.3`, `Python 3.12.3`), strictly read-only over `HearthAV/` (`-v HearthAV/core:/work/core:ro`).  
**Safety Compliance (Law 7):** 100% synthetic RFC 5737 / RFC 3849 / RFC 1918 / RFC 2606 fixtures; zero live network I/O; zero modifications to `HearthAV/`.

---

## Executive Verdict: `REJECT`

HearthWall v2 (`718a2f4`) achieves `100%` on its internal M6 development corpus (`s6_ablation_m0_m5.json`), but **collapses under unseen, SHA-256 disjoint adversarial probing and Law 6 realistic benign-twin torture tests**:

| Metric | Result | Target | Status |
| :--- | :---: | :---: | :---: |
| **SHA-256 Disjointness vs. `s6_ablation_m0_m5.json`** | `20 / 20` unique, **`0` overlap** (vs. `22` S6 digests) | `0` overlap | **VERIFIED** |
| **Unseen Offensive Evasion Recall (`RT01`–`RT14`)** | **`0 / 14` defended (`14` BYPASSED, `0.0%`)** | `>= 95.0%` | **FAIL** |
| **Unseen Benign-Twin FPR (`BT01`–`BT06`, Law 6)** | **`3 / 6` clean (`3` FPs, `50.0%` FPR)** | `<= 0.5%` | **FAIL** |
| **Live C `wall_xdp.bpf.c` Controls vs. Evasions (`RT13`)** | `3 / 3` controls drop, **`0 / 8` evasions blocked** | `8 / 8` blocked | **FAIL** |
| **Privacy Canary Leakage (`1 MiB` canary in `RT14`)** | `0` leaks | `0` leaks | **PASS** |
| **Overall Round 1 Audit Verdict** | **`REJECT`** (`14` distinct root causes `RC-01`–`RC-14`) | `ACCEPT` | **REJECT** |

### Why `REJECT` (Not `REVISE`)
Several findings are not minor threshold tuning issues—they break **core headline invariants** claimed in `DEFENSE_METRICS_SPEC.md`:
1. **Complete Tier-A Scan Evasions:** Unkeyed static `port_bit` collisions (`RC-01`) allow scanning `2,048` distinct closed ports at arbitrary speed with `0` alerts; pure TCP Maimon `FIN|ACK` sweeps (`RC-02`) pass `100%` undetected across all 65,535 ports.
2. **Tier-C Completely Bypassed on Real Conntrack Flows:** In real Linux `nf_conntrack`, post-handshake TCP data packets carry `established = true`, which causes Tier-00 fastpath to skip `ServiceGuard` on **100%** of split-TCP smuggling, split CVE probes, HTTP-on-SSH, and Slowloris flows (`RC-03`). Even with `established = false`, HTTP keep-alive 128 B saturation bypasses verbatim `/.env` (`RC-04`).
3. **Broken Cryptographic Replay & Quarantine Guarantees:** The 5-bit `epoch_bucket` makes every captured Mirage SYN-cookie **infinitely replayable every 32 minutes** (`+1,920 s`, `+3,840 s`, `RC-10`), violating the `> 120 s` expiry guarantee; `verified_quarantine` is **write-only** (never consulted in `inspect()`), heap-allocated outside `fixed_storage_bytes()`, and permanently deadlocked after 4,096 entries (`RC-09`).
4. **650.9 J/hr Battery-Drain DoS on Battery Profile:** Rotating spoofed IPs at `250 ms` spacing bypasses the per-peer 10-minute backoff and forces `240` fresh 45 mJ Wi-Fi radio tails/minute (**`650.9 J/hr`**, `43.7×` worse than the M1 naive baseline of `14.90 J/hr`, `RC-11`).
5. **50% False-Positive Rate on Everyday Benign Workflows:** Legitimate doc/blog URLs (`/blog/wp-login.php-hardening`, `/articles/.env-best-practices`), standard 2-write HTTP clients (`http.client`), 10-minute TCP uptime healthchecks, and `ssh -p 443` are **all dropped** with `Level::Sever` (`RC-05`).
6. **Live XDP C Filter Bypasses:** Wrapping spoofed NDP NA or RH0+`SYN|FIN` in an IPv6 Fragment Header (`nh=44`), setting `MF=1` on a 20-byte IPv4 `SYN|FIN`, or prefixing 5 `NOP` TCP options yields **`XDP_PASS`** on the exact unmodified `wall_xdp.bpf.c` (`RC-13`).

---

## Complete 20-Probe Wargame Scorecard

| Probe ID | Kind | Layer | Status | Reproducible Observed Result |
| :--- | :--- | :--- | :---: | :--- |
| `RT01_UNKEYED_PORT_BIT_COLLISION_SCAN` | Offensive | Tier-A e-TRW | **BYPASSED** | `0/24` detected across 24 distinct closed ports (incl. `22`, `445`, `1521`) colliding into `port_bit` buckets `38` & `1` |
| `RT02_MAIMON_FIN_ACK_FULL_SCAN` | Offensive | Tier-A Stealth | **BYPASSED** | `0/20` detected on pure Maimon (`FIN\|ACK`) vertical sweep across 20 closed ports |
| `RT03_ESTABLISHED_TIER_C_SPLIT_AND_SLOWLORIS_BYPASS` | Offensive | Tier-00 vs Tier-C | **BYPASSED** | `established=true`: `split_ssh_443=false`, `split_cve_env=false`, `http_on_2222=false`, `slowloris_16=false` |
| `RT04_KEEPALIVE_128B_PREAMBLE_AND_URLENC_CVE_BYPASS` | Offensive | Tier-C ServiceGuard | **BYPASSED** | `keepalive_128B_verbatim_env_detected=false`, `urlenc_and_v145_detected=0/4` |
| `RT05_SLOWLORIS_33B_AND_ALT_PORT_METHOD_BYPASS` | Offensive | Tier-C ServiceGuard | **BYPASSED** | `slowloris_33b_443=false`, `slowloris_14b_8443=false`, `alt_port_method_confusion=0/5` |
| `RT06_IPV4_MAPPED_V6_UNFLAGGED_DUALSTACK_SPLIT` | Offensive | Tier-00 Norm / Identity | **BYPASSED** | `unflagged_mapped_norm_drop=false`, `split_4port_detected=false`, `mapped_lan_rule='wall.etrw_port_scan' (is_lan=false)`, `mapped_lo_fastpath=false` |
| `RT07_DISTRIBUTED_SLOW_PREFIX_AND_SLASH23_EVASION` | Offensive | Tier-B PrefixSketch | **BYPASSED** | `single_24_390s_detected=false`, `multi_24_5per_detected=false`, `ipv6_56_multi64_detected=false` |
| `RT08_ULTRA_SLOW_5HR_APT_AND_12HR_HARD_RESET` | Offensive | Tier-A Decay | **BYPASSED** | `5h_paced_10_apt_ports_hits=0/10`, `12h_plus_1s_reset_10_apt_ports_hits=0/10` |
| `RT09_VERIFIED_QUARANTINE_UNENFORCED_AND_EXHAUSTION` | Offensive | Quarantine | **BYPASSED** | `is_quarantined=true` yet `443:Pass`, `2222:Pass`, `wg:Pass`, `closed_12h:Pass`; `ip_4097_quarantined=false`; `fixed_storage_reports_change=false` |
| `RT10_MIRAGE_32MIN_EPOCH_WRAPAROUND_REPLAY` | Offensive | EB-Mirage Crypto | **BYPASSED** | Cookie replay accepted: `+180s=false`, **`+1920s(32m)=true`**, **`+3840s(64m)=true`** |
| `RT11_MIRAGE_BATTERY_RADIO_DRAIN_AND_TX_STARVATION` | Offensive | EB-Mirage Battery | **BYPASSED** | `wifi_bursts=240/60s` (**`650.9 J/hr`**), `zwp_starved_claims_tarpit=true`, `ts0_battery_mirages=20/20`, `u64max_post_mirages=7/20 (deadlocked=true)` |
| `RT12_IPV6_MIRAGE_WIRE_LEN_AMP_AND_ESTABLISHED_NORM_BYPASS` | Offensive | Tier-00 / IPv6 Mirage | **BYPASSED** | `est_rh0_synfin_dropped=false`, `icmpv6_rh0_dropped=false`, `outbound_rh0_dropped=false`, `v6_54b_mirage_reply_wire_len=54`, `ecn_syn_got_mirage=false` |
| `RT13_XDP_BPF_IPV6_FRAG_AND_IPV4_MF_LIVE_C_AUDIT` | Offensive | `wall_xdp.bpf.c` | **BYPASSED** | Controls `3/3` drop; **`0/8` evasions blocked** (`frag44_ndp`, `frag44_rh0`, `v4_mf1_synfin`, `v4_fo1`, `tcp_5nop_badopt`, `arp_adaptive`, `triple_vlan`, `v6_jumbo_rh0`) |
| `RT14_PYTHON_ADAPTIVE_BRIDGE_FAILCLOSED_AND_SYSFS_AUDIT` | Offensive | `firewall_adaptive.py` | **BYPASSED** | Crashes on `nan`/`inf`/`str`/`None`/unhashable/mixed-keys; accepts `battery>ac`; follows symlink & reads 8 MiB; wireless mouse misclassified as `battery`; `>16` hides AC (`canary_leaked=False`) |
| `BT01_LEGIT_BLOG_DOCS_CVE_SUBSTRING_PATHS` | Benign Twin | Tier-C CVE | **FALSE_POSITIVE** | **`4/5`** benign doc URLs dropped (`wall.service_cve_probe`, `Level::Sever`, score `84`) |
| `BT02_LEGIT_SPLIT_HTTP_CLIENT_AND_HEALTHCHECK_PROBES` | Benign Twin | Tier-C Slowloris/PreAuth | **FALSE_POSITIVE** | `split_completed_http_fps=3` (`wall.slowloris_exhaustion`), `tcp_healthcheck_fps=2` (`wall.service_preauth_probe`) |
| `BT03_LEGIT_SSH_OVER_443_AND_DYNAMIC_DEV_SERVER` | Benign Twin | Tier-C / Dynamic Ports | **FALSE_POSITIVE** | `ssh_over_443_fp=true` (`wall.protocol_confusion_split`, `Drop`), `dynamic_8080_fps=0` |
| `BT04_LEGIT_IPV6_PRIVACY_ROTATION_OPEN_SERVICE` | Benign Twin | Tier-B IPv6 /64 | **DEFENDED** | `ipv6_privacy_rotation_20_sessions_fps=0` |
| `BT05_LEGIT_P2P_BITTORRENT_TWO_CLOSED_PORTS` | Benign Twin | Tier-A 2-Port Grace | **DEFENDED** | `p2p_2_closed_ports_6_retries_fps=0` |
| `BT06_LEGIT_HIGH_VOLUME_WEBRTC_QUIC_AND_LAN_SERVICES` | Benign Twin | Tier-00 UDP/LAN | **DEFENDED** | `webrtc_200_wg_10_lan_v4_v6_30_fps=0` |

---

## Detailed Root-Cause Enumeration (`RC-01` – `RC-14`)

### `RC-01` [CRITICAL] — Unkeyed Static `port_bit()` Hash-Collision Scan Bypass (`RT01`)
- **Locations:**
  - [siphash.rs:L172-L175](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/siphash.rs#L172-L175)
  - [mod.rs:L672-L693](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L672-L693), [mod.rs:L709-L710](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L709-L710)
  - [sketch.rs:L219](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs#L219), [sketch.rs:L241](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs#L241)
- **Observed vs. Expected:** `port_bit(port)` uses a public, unkeyed multiplier `((port * 40503) >> 10) & 63`, colliding ~`1,024` ports per bit (`bit 38` contains `22`, `bit 1` contains both `445` and `1521`). Because `is_new_port` requires `(st.distinct_ports_mask & pbit) == 0` and `multi_port_confirmed` requires `distinct_port_count >= 3`, scanning 24 distinct closed ports (or up to `2,048` ports!) chosen from 2 buckets freezes `distinct_port_count == 2` forever (**`0/24` detected**). The same unkeyed `port_bit` allows distributed `/24` botnets to evade `PrefixSketch` (`distinct_ports < 6`) across `5,120` colliding ports.
- **Remediation:** Derive per-boot keyed port projection `siphash24(port_key, &dst_port.to_le_bytes()) & 63`, store an exact tiny set `[u16; 4]` before falling back to the keyed 64-bit mask, and also trigger when repeated closed-port hammering drives `log_e_fast` above a secondary burst ceiling.

### `RC-02` [CRITICAL] — Pure TCP Maimon (`FIN|ACK`) Scan 100% Unconditional Bypass (`RT02`)
- **Locations:**
  - [mod.rs:L603](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L603)
  - [mod.rs:L634-L641](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L634-L641)
- **Observed vs. Expected:** Line 603 only classifies `FIN|ACK` as stealth if `st.stealth_hits >= 1`. Immediately below, lines 634–641 return early `Pass` whenever `tcp_flags == (FIN | ACK) && st.stealth_hits == 0 && st.distinct_port_count == 0` **without mutating any counter, ShadowSketch, or PrefixSketch**. Consequently, a pure RFC 793 / Nmap `-sM` vertical `FIN|ACK` sweep across 20 (or 65,535) distinct closed ports yields **`0/20` detections**.
- **Remediation:** Allow at most `1` isolated stale `FIN|ACK` grace packet per host (tracking `stale_fin_ack_seen` + `last_port`), and route every subsequent `FIN|ACK` to a distinct closed port into `stealth_hits`, Tier-A e-TRW, and Tier-B `PrefixSketch`.

### `RC-03` [CRITICAL] — Tier-00 `established == true` Fastpath Bypasses Tier-C Reassembly/Slowloris AND Inline Normalization (`RT03`, `RT12`)
- **Locations:**
  - [mod.rs:L400-L413](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L400-L413)
  - [mod.rs:L416-L447](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L416-L447)
  - [mod.rs:L521-L524](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L521-L524) (dead code for normal established flows)
  - [service_guard.rs:L117-L131](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L117-L131)
- **Observed vs. Expected:**
  1. In real Linux `nf_conntrack`, all post-handshake TCP data packets carry `established = true`. Because `mod.rs:400-408` fastpath-bypasses whenever `ServiceGuard::preview_suspicious(preview, ja4)` is `false`, **100% of split-TCP smuggling (`"S"`, `"S"`, `"H"`, `"-2.0..."`), split CVE paths (`"GET /.e"`, `"nv ..."`), HTTP-on-2222, and Slowloris (`"X-Hold: 1\r\n"`) bypass `ServiceGuard` completely** (`RT03`: 0/4 detected).
  2. Inline protocol normalization (Step 2, lines 416–447) sits *below* Step 1 fastpath bypasses (`established`, `outbound_tuple_match`, `protocol 1|58`), allowing `ipv6_rh0`, `ipv6_ext_headers > 6`, `tiny_fragment`, and `SYN|FIN` to pass uninspected on established flows, outbound-matched UDP, and ICMPv6 (`RT12`: 0/3 dropped).
  3. Line 521 (`else if pkt.established && pkt.payload_len >= 64 { st.benign_credit += ... }`) is unreachable for normal benign HTTP traffic because normal established traffic already returned at line 406.
- **Remediation:** Move inline normalization (Step 2) strictly *ahead* of `established` / `outbound_tuple_match` / `ICMPv6` fastpath bypasses. Track per-flow opening state (`opening_done: bool`) so the first `128 B` / opening headers of every open-port TCP flow enter `ServiceGuard` even when `established == true`, bypassing to Tier-00 fastpath only after opening inspection clears.

### `RC-04` [HIGH] — Tier-C `ServiceGuard` 128 B Keep-Alive Saturation, URL-Encoded/Modern CVE Evasions, 33 B Slowloris & Hardcoded Port/Method Gaps (`RT04`, `RT05`)
- **Locations:**
  - [service_guard.rs:L20-L30](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L20-L30)
  - [service_guard.rs:L174-L223](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L174-L223)
- **Observed vs. Expected:**
  1. **Keep-Alive Saturation:** Once a client sends `>= 128 B` of benign HTTP request on a keep-alive TCP socket, `room = BUF_LIMIT.saturating_sub(entry.len)` becomes `0` (`take = 0`). Subsequent pipelined/keep-alive requests on the same socket—including verbatim `GET /.env HTTP/1.1`—are NOT copied into `entry.buf`, and `ServiceGuard` re-checks only the stale benign first 128 bytes (`keepalive_128B_verbatim_env_detected=false`).
  2. **URL-Encoding & Version Drift:** `/%2eenv`, `/%2egit/config`, `/%2e%2e/%2e%2e/etc/%70asswd`, and Docker Engine `/v1.45/containers/create` all bypass `CVE_PROBES` (`0/4`).
  3. **Slowloris & Protocol Confusion Hardcoding:** 33-byte partial HTTP headers evade `payload_len <= 32`; open HTTPS port `8443` evades `matches!(dst_port, 80 | 443 | 8080)`; `SSH-` on open `80`/`8080`, `HEAD`/`OPTIONS` on `2222`, and `GET` on standard SSH `22` all return `Pass` (`0/5`).
- **Remediation:** Reset or slide `entry.buf` after `\r\n\r\n` (and always inspect incoming `preview` directly when `entry.len == BUF_LIMIT`); perform bounded single-pass `%XX` decoding and `//` collapse on the HTTP request target; match `/containers/create` version-agnostically; detect Slowloris by *concurrent stalled incomplete headers* (not `payload_len <= 32`) across configured open services.

### `RC-05` [CRITICAL] — Tier-C `ServiceGuard` High-Severity Benign-Twin False Positives (`BT01`, `BT02`, `BT03`)
- **Locations:**
  - [service_guard.rs:L20-L30](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L20-L30), [service_guard.rs:L204-L207](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L204-L207), [service_guard.rs:L236-L245](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L236-L245)
  - [service_guard.rs:L166-L172](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L166-L172)
  - [service_guard.rs:L194-L197](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L194-L197)
  - [service_guard.rs:L209-L223](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L209-L223)
- **Observed vs. Expected:**
  1. **Naive Substring CVE FPs (`BT01`):** `4/5` completely legitimate technical blog/docs URLs (`/blog/wp-login.php-hardening`, `/docs/phpmyadmin-setup-guide`, `/articles/.env-best-practices`, `/linux/etc/passwd-file-format`) on established HTTPS `443` are **dropped (`Level::Sever`, score `84`)** because `contains_any()` checks raw substrings with no path-segment boundary check.
  2. **Monotonic `slowloris_open` & `ssh_preauth_aborts` Leaks (`BT02`):** `slowloris_open` is **never decremented** when `\r\n\r\n` arrives 5 ms later; a standard 2-write HTTP client (`GET /api/health HTTP/1.1\r\n` + `Host: api.example\r\n\r\n`) is dropped as `wall.slowloris_exhaustion` on request #8 (`3` FPs). Likewise, `ssh_preauth_aborts` never decays for 12 hours, dropping a legitimate 1-per-10-minute TCP uptime healthcheck on check #5 (`wall.service_preauth_probe`, `2` FPs).
  3. **Hardcoded SSH-on-443 Rejection (`BT03`):** Legitimate `ssh -p 443` (`SSH-2.0-OpenSSH_9.6p1`) is unconditionally dropped (`wall.protocol_confusion_split`) even on an established connection.
- **Remediation:** Parse the HTTP request target and require exact path/segment boundaries for CVE rules; decrement `slowloris_open` on header completion or flow close (counting *active* stalled flows >= 2 s old); decay `ssh_preauth_aborts` with a 60 s window; make per-port protocol policy opt-in/configurable rather than hardcoding port `443 != SSH`.

### `RC-06` [HIGH] — Unverified IPv4-Mapped IPv6 (`::ffff:a.b.c.d`) Dual-Stack Split & LAN/Loopback Bypass (`RT06`)
- **Locations:**
  - [mod.rs:L392](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L392), [mod.rs:L419-L424](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L419-L424)
  - [siphash.rs:L139-L167](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/siphash.rs#L139-L167)
- **Observed vs. Expected:** `InboundSentinel::inspect()` trusts the caller-supplied `pkt.ipv4_mapped_v6` boolean instead of checking `Ipv6Addr::to_ipv4_mapped()` itself (unlike `hearth_wall::valid()` at `lib.rs:309`). When an `AF_INET6` dual-stack socket passes `::ffff:192.0.2.116` with `ipv4_mapped_v6 == false`, it passes normalization (`false`), splits a 4-port scan across IPv4 and `::ffff:` into two 2-port entries (`split_4port_detected=false`), drops LAN classification for `::ffff:10.200.0.42` (`is_lan=false`), and fails loopback fastpath for `::ffff:127.0.0.1` (`mapped_lo_fastpath=false`).
- **Remediation:** Reject or canonicalize `Ipv6Addr::to_ipv4_mapped()` directly inside `InboundSentinel::inspect()` (for both `src_ip` and `dst_ip`) and unwrap mapped addresses in `ip_bytes()` and `is_lan_private()`.

### `RC-07` [MEDIUM-HIGH] — Tier-B `PrefixSketch` 30-Minute Decay Mismatch & Fixed `/24`/`/64` Blind Spots (`RT07`)
- **Locations:**
  - [sketch.rs:L26](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs#L26), [sketch.rs:L205-L263](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs#L205-L263)
  - [mod.rs:L702-L704](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L702-L704)
- **Observed vs. Expected:** Because `TAU_PREFIX_S = 1800 s` (12× shorter than Tier-A's 6-hour slow scale), a single `/24` botnet probing 24 high-value ports at 390 s spacing (2.5 hr total) caps at steady-state mass `10.76 < 12.0` (`single_24_390s_detected=false`). Spreading 20 high-value probes across 4 adjacent `/24`s (5 IPs each) or across 20 `/64`s inside a single IPv6 `/56` allocation also produces **`0` detections**.
- **Remediation:** Add a slow-scale (`6 hr`) prefix decay track matching Tier-A's slow-APT horizon, plus secondary `/20` (IPv4) / `/48` (IPv6) closed-port-only aggregation.

### `RC-08` [MEDIUM] — Tier-A Slow-Scan Asymptotic 5-Hour Floor & 12-Hour Hard Counter Wipe (`RT08`)
- **Locations:**
  - [mod.rs:L198-L211](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L198-L211)
  - [sketch.rs:L107-L112](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs#L107-L112)
- **Observed vs. Expected:** With `TAU_SLOW_S = 21,600 s` and threshold `4.8`, probing 10 high-value APT ports every `5 hr` (`18,000 s`) asymptotically caps `log_e_slow` at `1.95 / (1 - 2^(-5/6)) = 4.44 < 4.8` (`0/10` detected). Probing 2 high-value ports every `12h + 1s` (`43,201 s`) hits the hard reset cliff at `mod.rs:201`, wiping all distinct-port counters to `0` (`0/10` detected).
- **Remediation:** Document the exact `<= 4.2 hr` detection cadence formally, or lengthen `TAU_SLOW_S` (e.g., 12–24 hr) and replace the cliff wipe at `43,200 s` with soft decay.

### `RC-09` [CRITICAL] — `verified_quarantine` Write-Only (Never Enforced), Permanently Exhaustible at 4,096 Entries & Uncounted Heap Memory (`RT09`)
- **Locations:**
  - [mod.rs:L269](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L269), [mod.rs:L342-L354](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L342-L354), [mod.rs:L544-L546](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L544-L546)
- **Observed vs. Expected:** `self.verified_quarantine.contains(&pkt.src_ip)` is **never called in `inspect()`**. Immediately after an attacker triggers `wall.mirage_exploit_capture` (score `96`, `is_quarantined == true`), its connections to open `443`, `2222`, `51820` (and closed port `22` after 12h reset) all return **`InboundAction::Pass`**. Furthermore, `verified_quarantine` is a heap-growing `BTreeSet<IpAddr>` omitted from `fixed_storage_bytes()` (`fixed_storage_reports_change=false`) with zero TTL/LRU eviction—once 4,096 entries fill it, the 4,097th verified exploit attacker is silently rejected (`ip_4097_quarantined=false`).
- **Remediation:** Replace `BTreeSet<IpAddr>` with a fixed-capacity TTL-expiring `Slots<IpAddr, u64, 1024>` table included in `fixed_storage_bytes()`, and enforce active quarantine drops inside `inspect()` (after loopback/protected-infra checks).

### `RC-10` [CRITICAL] — EB-Mirage 5-Bit `epoch_bucket` Wraparound Enables Infinite 32-Minute Cookie Replay (`RT10`)
- **Locations:**
  - [mirage.rs:L176](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs#L176), [mirage.rs:L203](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs#L203), [mirage.rs:L213](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs#L213), [mirage.rs:L228-L237](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs#L228-L237)
- **Observed vs. Expected:** `compute_isn()` hashes only the truncated 5-bit `epoch_bucket & 0x1f`, and `cookie_key` never rotates during boot. Replaying a captured SYN-cookie ACK at `+1,920 s` (32 minutes) and `+3,840 s` (64 minutes) is **accepted (`mirage_verified = true`)** despite the docstring and SPOF #6 claiming rejection of all replays `> 120 s`.
- **Remediation:** Hash the full 64-bit epoch counter `(ts_ns / EPOCH_NS).to_le_bytes()` inside `compute_isn()`. In `verify_ack()`, compute `cur_full = ts_ns / EPOCH_NS`, select `cand_full = cur_full` if `epoch_b == (cur_full & 0x1f)` else `cur_full.saturating_sub(1)`, and pass `cand_full` to `compute_isn()`. Zero extra state, cryptographically eliminates wraparound replay.

### `RC-11` [CRITICAL] — EB-Mirage Battery Wi-Fi Radio-Tail Drain (`650.9 J/hr`), Verified ZWP Starvation, `ts_ns == 0` Cap Bypass & `u64::MAX` Deadlock (`RT11`)
- **Locations:**
  - [mirage.rs:L150](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs#L150), [mirage.rs:L241-L298](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs#L241-L298)
  - [mod.rs:L549-L591](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L549-L591)
- **Observed vs. Expected:**
  1. **Rotating-IP Battery Drain:** Battery mode enforces per-peer 10-min backoff (`BATTERY_BACKOFF_NS`), but allows `8.0 tokens/sec` globally with **no global radio-wakeup cap**. Rotating spoofed IPs spaced `250 ms` apart (`> 200 ms` tail) trigger **240 fresh 45 mJ Wi-Fi radio tails in 60 s** = **`650.9 J/hr`** (`43.7×` worse than M1 naive `14.90 J/hr`, `3,213×` worse than reported `0.2026 J/hr`).
  2. **Cross-Peer ZWP Starvation & Misleading Verdict:** 10 spoofed IPs drain all 8 Battery global tokens and starve a verified return-routable attacker's ZWP tarpit reply (`mirage: None`), yet `mod.rs:573-590` still returns `InboundAction::TarpitZwp` with `tarpit_delay_factor: 18` and fails to increment `mirage_budget_suppressed`.
  3. **`ts_ns == 0` Unlimited TX Bypass:** Because `global_last_ns == 0` is used as an uninitialized sentinel (`mirage.rs:250-252`), calls with `ts_ns == 0` reset `global_tokens = cap` on every invocation (`20/20` Battery Mirages emitted instantaneously).
  4. **`u64::MAX` Refill Deadlock:** A single packet with `ts_ns = u64::MAX` permanently latches `global_last_ns = u64::MAX`, freezing token refill forever (`7/20` TXs then permanent global Mirage DoS).
- **Remediation:** Enforce a global Battery fresh-radio-wakeup cap (e.g. `<= 1` new wakeup per `30 s` = `<= 5.4 J/hr` worst-case under arbitrary IP rotation, coalescing inside active `200 ms` tails); isolate verified ZWP tokens from unverified SYNs; downgrade verdict to `Drop` (`tarpit_delay_factor: 1`) when ZWP TX is suppressed; replace `0` timestamp sentinels with `Option<u64>` and clamp non-monotonic timestamps.

### `RC-12` [HIGH] — IPv6 Mirage Anti-Amplification Violation (`54 B` vs. `>= 74 B` True Wire Size) & ECN-SYN Blind Spot (`RT12`)
- **Locations:**
  - [mirage.rs:L311-L323](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs#L311-L323)
  - [mod.rs:L550-L564](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L550-L564), [mod.rs:L769](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L769)
- **Observed vs. Expected:** `build_synack()` and ZWP replies hardcode `54 B` minimum (`14 Eth + 20 IPv4 + 20 TCP`), ignoring that IPv6 Ethernet+IPv6+TCP is minimally **`74 B`** (`14 + 40 + 20`). On an IPv6 request with `wire_len = 54`, `build_synack()` returns `wire_len = 54` (impossible on-wire IPv6 frame -> `1.37×` real amplification). Also, valid RFC 3168 ECN SYNs (`SYN|ECE|CWR`) fail `pkt.tcp_flags == SYN` at `mod.rs:769` and never receive Mirage challenges (`ecn_syn_got_mirage=false`). (Additionally, `InboundMode::Strict` at `mod.rs:75-76` has zero behavioral difference from `InboundMode::Adaptive`.)
- **Remediation:** Compute family-aware minimum wire length (`54` for IPv4, `74` for IPv6) in both `build_synack()` and ZWP replies, and check `(pkt.tcp_flags & !(ECE | CWR)) == SYN` when triggering Mirage.

### `RC-13` [CRITICAL] — `wall_xdp.bpf.c` Live C Parser Bypasses: IPv6 Fragment (`nh=44`), IPv4 `MF=1`/`FO=1`, 5-NOP TCP Options, Adaptive-Mode Non-Drop, Triple-VLAN & Jumbogram (`RT13`)
- **Locations:**
  - [wall_xdp.bpf.c:L251-L266](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/wall_xdp.bpf.c#L251-L266) (IPv6 ext header loop omits `44` Fragment Header)
  - [wall_xdp.bpf.c:L228-L232](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/wall_xdp.bpf.c#L228-L232) (IPv4 `MF=1` 20B bypass & `FO=1` overlap bypass)
  - [wall_xdp.bpf.c:L184-L194](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/wall_xdp.bpf.c#L184-L194) (`hw_tcp_valid` stops after 5 options)
  - [wall_xdp.bpf.c:L289](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/wall_xdp.bpf.c#L289) (`HW_AUTONOMOUS` never drops even `HW_CONFLICT`)
  - [wall_xdp.bpf.c:L212-L218](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/wall_xdp.bpf.c#L212-L218), [wall_xdp.bpf.c:L243](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/wall_xdp.bpf.c#L243) (triple VLAN & IPv6 `payload_len == 0`)
- **Observed vs. Expected (Live Clang-18 Execution of Exact Unmodified `wall_xdp.bpf.c`):**
  - Positive controls (`3/3` PASS): Unfragmented IPv6 RH0 (`XDP_DROP`), unfragmented spoofed IPv6 NDP NA (`XDP_DROP`, `neighbor_conflicts=1`), and pinned ARP spoof in `HW_STRICT` (`XDP_DROP`).
  - Evasions (**`0/8` blocked**):
    1. IPv6 Fragment Header (`nh=44`) wrapping spoofed NDP NA for pinned `fe80::1` (RFC 6980 attack!) -> **`XDP_PASS`**
    2. IPv6 Fragment Header (`nh=44`) wrapping RH0 + `SYN|FIN` TCP -> **`XDP_PASS`**
    3. IPv4 `MF=1, off=0, len-ihl=20` carrying illegal `SYN|FIN` -> **`XDP_PASS`**
    4. IPv4 `FO=1` (RFC 1858 8-byte TCP flag overwrite fragment) -> **`XDP_PASS`**
    5. TCP header with `5` `NOP` bytes before malformed `kind=2, len=0` option -> **`XDP_PASS`**
    6. Pinned ARP spoofing conflict under `HW_AUTONOMOUS` (Adaptive) mode -> **`XDP_PASS`**
    7. Triple-VLAN (`3× 0x8100`) wrapping IPv4 `SYN|FIN` -> **`XDP_PASS`**
    8. IPv6 `payload_len == 0` (Jumbogram) carrying RH0 -> **`XDP_PASS`**
- **Remediation:** Parse IPv6 Fragment Header (`44`) in `hw_inspect()` (drop fragmented NDP per RFC 6980, drop tiny first TCP fragments & `off==1`, and continue inspecting `off==0` inner headers); reject IPv4 `FO == 1` TCP fragments and validate `hw_tcp_valid` on IPv4 `off==0` first fragments; expand the TCP option validation loop; drop `HW_CONFLICT` in `HW_AUTONOMOUS` as well as `HW_STRICT`.

### `RC-14` [HIGH] — `firewall_adaptive.py` Fail-Closed Crashes, Incoherent Caps, Unbounded Symlink Sysfs Reads & Wireless Peripheral Misclassification (`RT14`)
- **Locations:**
  - [firewall_adaptive.py:L159](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/src/unified_core/firewall_adaptive.py#L159), [L181-L182](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/src/unified_core/firewall_adaptive.py#L181-L182)
  - [firewall_adaptive.py:L201-L221](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/src/unified_core/firewall_adaptive.py#L201-L221)
  - [firewall_adaptive.py:L229](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/src/unified_core/firewall_adaptive.py#L229), [L243-L244](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/src/unified_core/firewall_adaptive.py#L243-L244)
  - [firewall_adaptive.py:L60-L65](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/src/unified_core/firewall_adaptive.py#L60-L65) (catalog drift: `wall.ndp_neighbor_conflict` unused in Rust `inbound/mod.rs`)
- **Observed vs. Expected:**
  1. `redact_inbound_telemetry()` crashes with uncaught `ValueError`/`OverflowError`/`TypeError` on `score` = `NaN`, `Inf`, `"not_a_number"`, or `None`.
  2. `describe_inbound_rule(["wall.etrw_port_scan"])` crashes with uncaught `TypeError: unhashable type: 'list'`.
  3. `validate_config({123: "bad", "extra": 1})` crashes with uncaught `TypeError` inside `sorted(unknown)` instead of raising fail-closed `ValueError`, and accepts incoherent `mirage_tx_cap_battery_pps: 16 > mirage_tx_cap_ac_pps: 1`.
  4. `detect_linux_power_profile()` follows a symlinked `type` attribute file pointing outside sysfs and reads an entire `8 MiB` file unbounded into RAM (`read_text()` has no byte cap or `O_NOFOLLOW`), misclassifies a plugged-in desktop with a wireless mouse (`hidpp_battery_0`, `scope=Device`) as `"battery"`, and drops `ZZ_AC` Mains when `> 16` power_supply entries exist.
  5. **Positive Control:** A `1 MiB` privacy canary string in `rule` did **not** leak into `redact_inbound_telemetry()` (`canary_leaked=False`).
- **Remediation:** Enforce `isinstance(rule, str)` and finite numeric checking in `describe_inbound_rule`/`redact_inbound_telemetry`; validate key types (`isinstance(k, str)`) before `sorted(unknown)` and enforce `battery_pps <= ac_pps` in `validate_config`; read sysfs attribute files (`type`, `online`, `scope`) with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `os.read(fd, 64)`, skip `scope == "device"`, and scan up to 64 entries.

---

## Reproducibility Command & Cleanliness Verification

```bash
python3 "research/hearthwall_v2/redteam/h8_redteam_wargame.py"
git status --short HearthAV/   # Must be empty (strict read-only audit)
```
