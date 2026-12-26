# HearthWall v2 (H9 / `e46bae7`) — Law 5 Independent Read-Only Unseen Generalization Audit

**Commit Audited:** `e46bae7` (`research/hearthwall-v2`)  
**Part A Recheck Report:** [h8_wargame_report_e46bae7_recheck.json](file:///home/self/Repo/Security/HearthAV%20Research%201/research/hearthwall_v2/redteam/h8_wargame_report_e46bae7_recheck.json)  
**Part B Law 5 Harness:** [h9_law5_generalization.py](file:///home/self/Repo/Security/HearthAV%20Research%201/research/hearthwall_v2/redteam/h9_law5_generalization.py)  
**Part B Machine-Readable Report:** [h9_law5_report.json](file:///home/self/Repo/Security/HearthAV%20Research%201/research/hearthwall_v2/redteam/h9_law5_report.json)  
**Round 1 Artifacts Preserved (Bit-Identical):**
- `h8_wargame_report.json`: `048c06237366046c5ce3ce411ca65b049eb56d7e981b4e68f32a7f49b0023446`
- `H8_REDTEAM_AUDIT.md`: `1a07a49b3a4cc86b67de3a2160c411a96efda3aba500d167bb43ed70ea32df08`

**Execution Environment:** Offline `--network none` `hearthav-lab:phase3` (`rustc 1.95.0`, `clang 18.1.3`, `Python 3.12.3`), strictly read-only over `HearthAV/`.  
**Safety Compliance (Law 7):** 100% synthetic RFC 5737 / RFC 3849 / RFC 1918 / RFC 2606 fixtures; zero network I/O; zero modifications to `HearthAV/`.

---

## Executive Verdict: `REJECT`

Blue-Team's H9 patch (`e46bae7`) cleanly resolves all 20 Round 1 probes (**Part A: `20 / 20`, `100.0%` offensive recall, `0.0%` benign FPR**). However, under **Law 5 Unseen Generalization** (`12` brand-new probes disjoint from all `42` prior S6 + Round 1 digests), H9 **fails generalization with severe new/residual bypasses and high-severity benign-twin regressions**:

| Audit Phase | Result | Target | Status |
| :--- | :---: | :---: | :---: |
| **Part A — Round 1 Re-Verification (`h8_redteam_wargame.py`)** | **`20 / 20`** (`14/14` offensive, `6/6` benign twins) | `20 / 20` | **PASS** |
| **Part B — SHA-256 Disjointness vs. All `42` Prior Digests (`22` S6 + `20` R1)** | `12 / 12` unique, **`0` overlap** | `0` overlap | **VERIFIED** |
| **Part B — Unseen Offensive Generalization (`L5_01`–`L5_08`)** | **`1 / 8` defended (`7` BYPASSED, `12.5%`)** | `8 / 8` (`100%`) | **FAIL** |
| **Part B — Unseen Benign-Twin Torture (`L5_BT01`–`L5_BT04`, Law 6)** | **`1 / 4` clean (`3` FPs, `75.0%` FPR)** | `4 / 4` (`0%` FPR) | **FAIL** |
| **Part B — Live C `wall_xdp.bpf.c` Controls vs. Unseen Evasions (`L5_06`)** | `2 / 2` controls drop, **`0 / 7` evasions blocked** | `7 / 7` blocked | **FAIL** |
| **Part B — Privacy Canary Control (`1 MiB` canary in `L5_07`)** | `0` leaks (`fifo_safe=True`, `exotic_crashes={}`) | `0` leaks | **PASS** |
| **Final Law 5 Audit Verdict** | **`REJECT`** (`10` new root causes `RC-15`–`RC-24`) | `ACCEPT` | **REJECT** |

### Verified Generalization Strengths in H9 (Credit Where Earned)
Before enumerating failures, the following H9 fixes **genuinely generalized cleanly** under unseen Law 5 testing (`L5_08`, `L5_BT04`, `L5_07` controls):
- **Full 64-bit Epoch Cookie (`RC-10`):** Epoch `31 -> 0` boundary wraparound verifies valid `+20 s` ACKs (`true`) while rejecting `+32 min` replays (`true`).
- **Fixed-Slot Quarantine & Memory Budget (`RC-09`):** `fixed_storage_bytes() = 493.0 KiB <= 512 KiB`; 24-hour TTL keeps verified attackers dropped at `+23h 53m` and expires cleanly at `+24h 01m`.
- **`InboundMode::Strict` Differentiation (`RC-12`) & Keyed `port_bit` (`RC-01`):** `Strict` (`3.9`) vs. `Adaptive` (`4.8`) works as documented; keyed `port_bit` defeats Knuth `2654435761`-colliding port scans (`14/16` hits).
- **Coarse `/20` + `/48` Open-Service Safety (`L5_BT04`):** `0` FPs across 25 multi-subnet `/20`+`/48` open-service users, 8 single-port restarting retries, mobile roam stale `FIN|ACK`, and protected infrastructure.
- **Python FIFO & Exotic Type Safety (`L5_07`):** `O_NONBLOCK` + `S_ISREG` safely ignores FIFOs without blocking; `complex`, `Decimal("NaN")`, `bytes`, and `dict` inputs do not crash; `1 MiB` canary does not leak.

---

## Part B — Complete 12-Probe Law 5 Generalization Scorecard

| Probe ID | Kind | Layer | Status | Reproducible Observed Result |
| :--- | :--- | :--- | :---: | :--- |
| `L5_01_BATTERY_RADIO_TAIL_KEEPALIVE_CHAINING_DOS` | Offensive | EB-Mirage Battery | **BYPASSED** | `180ms` rotating IPs over 60s: **`mirage_tx=335`**, **`radio_active_duty=99.0%`**, **`extrap_wifi_tail_j_hr=806.1 J/hr`** |
| `L5_02_DISTRIBUTED_MAIMON_FIN_ACK_PREFIX_BYPASS` | Offensive | Tier-A/B Prefix | **BYPASSED** | 24-IP distributed Maimon (`FIN\|ACK`): **`v4_slash24_hits=0/24`**, **`v6_slash64_hits=0/24`** |
| `L5_03_HTTP_PIPELINING_CRLF_AND_SLASH_TRUNC_CVE` | Offensive | Tier-C CVE | **BYPASSED** | `1/4` caught: `pipelined_env=false`, `leading_crlf_env=false`, `slash128_env=false` (`deep132_traversal_passwd=true`) |
| `L5_04_SLOWLORIS_257B_CRLF_AND_RFC4253_SSH_PREAMBLE` | Offensive | Tier-C Slowloris/Proto | **BYPASSED** | `slowloris_257b=false`, `slowloris_leading_crlf=false`, `ssh_rfc4253_preamble_80=false`, `crlf_http_2222=false` |
| `L5_05_PREAUTH_CLOCK_POISON_RECONNECT_BLIND_AND_V6_60B` | Offensive | ServiceGuard / IPv6 | **BYPASSED** | `u64max_poisoned_preauth_decay=true`, `reuse_5tuple_preauth_caught=false`, `v6_60b_mirage_wire_len=60` |
| `L5_06_XDP_BPF_AH51_ADAPTIVE_FRAG_NDP_AND_TRUNC_LEN_LIVE_C` | Offensive | `wall_xdp.bpf.c` | **BYPASSED** | Controls `2/2` drop; **`0/7` evasions blocked** (`adaptive_frag44_ndp`, `ah51_ndp`, `ah51_rh0_synfin`, `v4_totlen0`, `v4_trunc`, `v6_trunc_ndp`, `v6_atomic_udp_len0`) |
| `L5_07_PYTHON_BIGINT_OVERFLOW_USBC_PD_AND_FIFO_AUDIT` | Offensive | `firewall_adaptive.py` | **BYPASSED** | **`OverflowError`** on `±10**400` in `math.isfinite()`; `usbc_pd_as_battery=True` (`fifo_safe=True`, `canary_leaked=False`) |
| `L5_08_CRYPTO_WRAP_STRICT_MODE_KEYED_PORTS_AND_MEM_BOUNDS` | Offensive | Cross-Layer Invariants | **DEFENDED** | `mem_kib=493.0`, `ep31_0_wrap_ok=true`, `replay32_rejected=true`, `quar_23h_drop=true`, `quar_24h_expire=true`, `strict_vs_adaptive_ok=true`, `knuth_port_hits=14/16` |
| `L5_BT01_REAL_MULTI_PACKET_SSH_OVER_443_SESSION` | Benign Twin | Tier-C SSH-on-443 | **FALSE_POSITIVE** | **`2` FPs** in 4-packet real `ssh -p 443` session: packet #2 (`SSH_MSG_KEXINIT`) **DROPPED** (`wall.protocol_confusion_split`) |
| `L5_BT02_BROWSER_8_KEEPALIVE_CONNS_128B_PREVIEW` | Benign Twin | Tier-C Slowloris | **FALSE_POSITIVE** | **`1/8` FP**: connection #8 of normal `210 B` browser keep-alive requests (`128 B` preview) **DROPPED** (`wall.slowloris_exhaustion`) |
| `L5_BT03_LEGIT_REST_API_AND_TECH_DOCS_PATHS` | Benign Twin | Tier-C Docs URLs | **FALSE_POSITIVE** | **`2/5` FPs** (`/docs/docker/containers/create/guide` and `/wiki/phpmyadmin/installation` **DROPPED** as `wall.service_cve_probe`) |
| `L5_BT04_LEGIT_MULTI_SUBNET_OPEN_AND_MOBILE_ROAM_CONTROL` | Benign Twin | Tier-B / Mobile Grace | **DEFENDED** | `multi_subnet_open_restart_mobile_infra_fps=0` |

---

## Detailed New Root Causes (`RC-15` – `RC-24`)

### `RC-15` [CRITICAL] — Battery Wi-Fi Radio-Tail Keep-Alive Chaining DoS (`806.1 J/hr`, `99.0%` Radio Duty) (`L5_01`)
- **Location:** [mirage.rs:L388-L444](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs#L388-L444)
- **Observed vs. Expected:** H9's `battery_wake_tokens` cap only charges a token when `is_fresh_radio_wake` is `true` (`ts_ns - self.last_tx_ns > 200 ms`), yet updates `self.last_tx_ns = Some(ts_ns)` on **every coalesced TX**. Simply changing Round 1's `250 ms` spacing to **`180 ms`** (`< 200 ms` coalesce window, `> 125 ms` `8 pkt/s` refill) chains the radio tail indefinitely: `is_fresh_radio_wake` is `false` on `334` consecutive TXs over 60 seconds, emitting **`335` Mirage TXs/min (`~20,100` TX/hr)**, pinning the Wi-Fi radio at **`99.0%` active duty** (`806.1 J/hr` — **`54.1×` worse than M1 naive `14.90 J/hr`** and worse than Round 1's `650.9 J/hr`!) while `battery_wake_tokens` stays full.
- **Remediation:** Anchor coalescing to a fixed `battery_tail_anchor_ns` (recorded ONLY when a fresh wakeup token is consumed, NOT slid forward on coalesced TXs!) and cap coalesced replies per wake window (`<= 2` packets strictly within `[anchor, anchor + 200 ms]`, after which any TX requires waiting for a new `battery_wake_token` after the tail closes).

### `RC-16` [CRITICAL] — Distributed `/24` & `/64` Maimon (`FIN|ACK`) Sweep Bypasses Tier-B `PrefixSketch` (`L5_02`)
- **Location:** [mod.rs:L696-L707](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L696-L707), [mod.rs:L795-L801](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L795-L801)
- **Observed vs. Expected:** The single-host `stale_fin_ack_seen` grace returns early `Pass` at line 706 **before** `self.prefix.record()` at line 795. A coordinated 24-IP `/24` IPv4 sweep and 24-IP `/64` IPv6 sweep sending 1 Maimon `FIN|ACK` per IP across 24 high-value ports produce **`0/24` IPv4 hits and `0/24` IPv6 hits**.
- **Remediation:** Record closed-port `FIN|ACK` packets into `self.prefix.record()` before returning single-host mobile-roam grace, and escalate on `prefix_est.is_sweep()` (isolated single-IP `B05` / `L5_BT04` noise across distinct prefixes stays `0` FP).

### `RC-17` [HIGH] — Tier-C HTTP/1.1 Pipelining, RFC 9112 §2.2 Leading CRLF & 128-Slash Truncation CVE Bypasses (`L5_03`)
- **Location:** [service_guard.rs:L365-L425](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L365-L425)
- **Observed vs. Expected:**
  1. Single-packet HTTP/1.1 pipelining (`GET / HTTP/1.1\r\nHost: srv.example\r\n\r\nGET /.env HTTP/1.1\r\n...`) returns `Pass` because `is_cve_http_request()` only inspects the first request line.
  2. RFC 9112 §2.2 leading CRLF (`\r\nGET /.env HTTP/1.1\r\n...`) returns `Pass` because `starts_with_http_method()` rejects leading `\r\n`.
  3. `GET ` + `128 × '/'` + `.env HTTP/1.1` (merged to `/.env` by Nginx `merge_slashes on` / Apache) returns `Pass` because `decode_url_once()` truncates at `BUF_LIMIT = 128` *before* `collapse_slashes()` collapses repeated slashes!
- **Remediation:** Strip leading `\r`/`\n` (RFC 9112 §2.2); iterate over every `\r\n\r\n`-delimited pipelined request in `preview`/`filled`; collapse repeated `/` inline *during* URL decoding so redundant slashes cannot push the real path past the 128-byte buffer.

### `RC-18` [HIGH] — Tier-C Slowloris `257 B` Cap, Leading-CRLF Slowloris & RFC 4253 SSH Preamble Evasions (`L5_04`)
- **Location:** [service_guard.rs:L212-L258](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L212-L258)
- **Observed vs. Expected:** 16 concurrent 257-byte partial HTTP requests (no `\r\n\r\n`) bypass `payload_len <= 256`; 16 concurrent 18-byte `\r\nGET / HTTP/1.1\r\n` requests bypass `starts_with_http_method`/`starts_with_header_line`; RFC 4253 §4.2 SSH preamble (`Welcome\r\n` + `SSH-2.0-OpenSSH_9.6\r\n`) on port `80` bypasses `filled.starts_with(b"SSH-")`; `\r\nGET /` on SSH port `2222` bypasses `starts_with_http_method`.
- **Remediation:** Trim leading `\r`/`\n` before HTTP method/header detection; detect Slowloris by *unterminated headers held across multiple sockets/time* without an arbitrary `<= 256` payload ceiling (while honoring `RC-23` preview-truncation safety); check for `\nSSH-` (as well as leading `SSH-`) for RFC 4253 preambles on plaintext HTTP ports.

### `RC-19` [HIGH] — Unbounded `u64::MAX` Timestamp Poisoning (`ServiceGuard`/Sketches), 5-Tuple Reconnect `PreAuthProbe` Blinding & IPv6 `60 B` L2 Wire-Len Gap (`L5_05`)
- **Locations:**
  - [service_guard.rs:L151-L170](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L151-L170)
  - [sketch.rs:L138](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs#L138), [sketch.rs:L309](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/sketch.rs#L309)
  - [mirage.rs:L119-L152](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs#L119-L152)
- **Observed vs. Expected:**
  1. `ServiceGuard`, `ShadowSketch`, and `PrefixSketch` omit the `MAX_VALID_TS_NS` guard added to `HostState` and `MirageEngine`: a single `ts_ns = u64::MAX` packet latches `preauth_last_ns = u64::MAX`, permanently disabling decay so 4 slow probes **20 minutes apart** falsely trigger `PreAuthProbe` (`u64max_poisoned_preauth_decay=true`).
  2. Receiving a new `SYN` at `service_guard.rs:153-156` sets `entry.syn_seen = true` without resetting `entry.data_seen`, `entry.len`, `entry.segments`, or `entry.incomplete_http` — reusing a 5-tuple after one normal connection permanently blinds `PreAuthProbe` across 10 rapid `SYN -> RST` probes (`reuse_5tuple_preauth_caught=false`).
  3. `mirage.rs:148` still emits `MirageReply { wire_len: 60 }` for IPv6 when `req_wire_len == 60` (`< 74 B` true Ethernet+IPv6+TCP frame = `1.23×` real L2 amplification).
- **Remediation:** Clamp/guard `ts_ns <= MAX_VALID_TS_NS` uniformly across `ServiceGuard`, `ShadowSketch`, and `PrefixSketch`; reset per-connection fields (`data_seen`, `len`, `segments`, `incomplete_http` with decrement) on fresh `SYN`; require `req_wire_len >= 74` for L2 Ethernet IPv6 Mirage (or take an explicit L2/L3 framing flag).

### `RC-20` [CRITICAL] — `wall_xdp.bpf.c` Live C Parser Evasions (`0 / 7` Blocked): Adaptive-Mode Fragmented NDP Bypass, IPv6 AH (`nh=51`), IPv4 `tot_len=0`, Truncated Packets & Atomic Frag UDP (`L5_06`)
- **Locations:**
  - [wall_xdp.bpf.c:L234](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/wall_xdp.bpf.c#L234) (IPv4 `!len || ip+len > end` returns `HW_PASS`)
  - [wall_xdp.bpf.c:L254](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/wall_xdp.bpf.c#L254) (IPv6 `ip+40+len > end` returns `HW_PASS`)
  - [wall_xdp.bpf.c:L272-L304](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/wall_xdp.bpf.c#L272-L304) (AH `nh=51` omitted; atomic `M=0` sets `is_first_frag=1` skipping UDP length check; fragmented NDP returns `HW_INVALID` instead of `HW_CONFLICT`)
  - [wall_xdp.bpf.c:L324-L336](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/wall_xdp.bpf.c#L324-L336) (`HW_AUTONOMOUS` passes `HW_INVALID`)
- **Observed vs. Expected (Live Clang-18 Execution of Exact Unmodified `wall_xdp.bpf.c`):**
  - Controls (`2/2` PASS): Unfragmented spoofed NDP NA drops in `HW_AUTONOMOUS`; fragmented spoofed NDP NA drops in `HW_STRICT`.
  - Unseen Evasions (**`0/7` blocked**):
    1. Fragmented spoofed NDP NA (`nh=44, foff=0, M=0`) for pinned `fe80::1` under **`HW_AUTONOMOUS` (Adaptive)** -> **`XDP_PASS`** (downgraded from `HW_CONFLICT` to `HW_INVALID`!).
    2. IPv6 AH (`nh=51`, RFC 4302 plaintext) wrapping spoofed NDP NA under `HW_STRICT` -> **`XDP_PASS`**.
    3. IPv6 AH (`nh=51`) wrapping RH0 + `SYN|FIN` under `HW_STRICT` -> **`XDP_PASS`**.
    4. IPv4 `tot_len == 0` carrying `SYN|FIN` under `HW_STRICT` -> **`XDP_PASS`**.
    5. IPv4 truncated (`tot_len = 60` on 54 B frame) carrying `SYN|FIN` under `HW_STRICT` -> **`XDP_PASS`**.
    6. IPv6 truncated (`payload_len = 100` on 78 B frame) carrying spoofed NDP NA under `HW_STRICT` -> **`XDP_PASS`**.
    7. Atomic IPv6 Fragment (`nh=44, foff=0, M=0`) wrapping malformed UDP (`udp_len = 0`) under `HW_STRICT` -> **`XDP_PASS`**.
- **Remediation:** Return `HW_CONFLICT` (or run `hw_ndp` first / treat RFC 6980 fragmented NDP as `HW_CONFLICT`) so `HW_AUTONOMOUS` drops fragmented NDP spoofing; walk IPv6 AH (`key.protocol == 51`, `ext = ((__u32)t[1] + 2) * 4`, checking `ext >= 12 && ext <= len`) in the extension-header loop; reject IPv4 `!len` and truncated `ip+len > end` / `ip+40+len > end` as `HW_INVALID`; set `is_first_frag = 1` for IPv6 Fragment Header ONLY when the `M` bit (`t[3] & 1`) is set (atomic `M == 0` fragments carry the complete UDP datagram and MUST pass UDP length validation).

### `RC-21` [HIGH] — `firewall_adaptive.py` BigInt `OverflowError` Crash & USB-C PD Laptop Misclassification (`L5_07`)
- **Locations:**
  - [firewall_adaptive.py:L289-L290](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/src/unified_core/firewall_adaptive.py#L289-L290)
  - [firewall_adaptive.py:L254-L258](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/src/unified_core/firewall_adaptive.py#L254-L258)
- **Observed vs. Expected:**
  1. `redact_inbound_telemetry("wall.etrw_port_scan", 10**400, "sever")` and `-10**400` raise **uncaught `OverflowError: int too large to convert to float`** inside `math.isfinite(score)`.
  2. Plugged-in USB-C PD laptops (`ucsi-source-psy-*` with `type = "USB_PD"`, `online = "1"`, `BAT0/status = "Charging"`) are misclassified as `"battery"` because only `kind == "mains"` is checked.
- **Remediation:** Split `int` and `float` checks (`if isinstance(score, int) and not isinstance(score, bool): bounded_score = max(0, min(100, score)) elif isinstance(score, float) and math.isfinite(score): ...`) so arbitrary-precision Python `int`s never touch `math.isfinite()`; recognize online USB-C/PD chargers (`kind in ("mains", "usb_pd", "usb_c", "usb_pd_drp", "usb_dcp", "usb_cdp")`, or `kind == "usb"` when system battery reports `status in ("charging", "full", "not charging")`).

### `RC-22` [CRITICAL — REGRESSION FP] — Real Multi-Packet `ssh -p 443` Session Dropped on Packet #2 (`SSH_MSG_KEXINIT`) (`L5_BT01`)
- **Location:** [service_guard.rs:L181-L219](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L181-L219)
- **Observed vs. Expected:** H9 fixed Round 1 `BT03` by checking `dst_port == 443 && entry.segments >= 2`, which only passes a 1-packet SSH banner. On packet #2 (`SSH_MSG_KEXINIT`) of every real `ssh -p 443` connection, `entry.segments` increments `1 -> 2` while `entry.buf` still begins with `b"SSH-"`, immediately **DROPPING the legitimate SSH session** (`wall.protocol_confusion_split`, `Level::Sever`, `2` FPs in a 4-packet handshake).
- **Remediation:** Track whether the `"SSH-"` prefix *itself* was fragmented across multiple TCP segments (`banner_split: bool` set ONLY when segment 1 had `len < 4` and `"SSH-"` completed on segment `>= 2`), NOT when a complete single-write `"SSH-2.0-...\r\n"` banner is followed by normal `SSH_MSG_KEXINIT` traffic!

### `RC-23` [CRITICAL — NEW FP] — Normal Browser 8 Parallel Keep-Alive Connections Dropped as Slowloris Under `128 B` Opening Previews (`L5_BT02`)
- **Location:** [service_guard.rs:L234-L258](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L234-L258)
- **Observed vs. Expected:** When a standard Firefox/Chrome browser opens 8 parallel keep-alive HTTP/1.1 connections sending normal `210 B` requests (`payload_len = 210 <= 256`) and the sensor supplies the `128 B` opening preview slice (per `mod.rs:22`), `\r\n\r\n` lies at byte `206` (outside the preview). `ServiceGuard` treats every completed `210 B` browser request as an incomplete Slowloris drip and **DROPS connection #8 (`wall.slowloris_exhaustion`, `Level::Sever`)**.
- **Remediation:** Never mark a packet as an incomplete Slowloris drip when `payload_len as usize > preview.len()` (the kernel truncated the preview, so `\r\n\r\n` may exist in the unread tail!). Only increment `slowloris_open` when the complete packet fit inside `preview` (`payload_len as usize <= preview.len()`) without `\r\n\r\n`, OR when multiple slow trickle segments arrive on the same socket across `>= 2 s` without completing headers.

### `RC-24` [MEDIUM-HIGH — NEW FP] — Deep Documentation URLs Still Dropped by Unanchored CVE Matching (`L5_BT03`)
- **Location:** [service_guard.rs:L433-L477](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L433-L477)
- **Observed vs. Expected:** Legitimate documentation URLs `GET /docs/docker/containers/create/guide` and `GET /wiki/phpmyadmin/installation` on open port `443` are **DROPPED** (`2/5` FPs, `wall.service_cve_probe`, `Level::Sever`) because `path_has_exact_segment`/`path_has_exact_subpath` match `phpmyadmin` and `/containers/create` even inside documentation subtrees (`/docs/...`, `/wiki/...`).
- **Remediation:** Anchor Docker `/containers/create` to root or versioned API prefix (`^/(v[0-9]+\.[0-9]+/)?containers/create$`, exact terminal path — never `/docs/.../guide`), and anchor `/phpmyadmin` / `/wp-login.php` / `/cgi-bin/` against obvious documentation/article parent segments (`/docs/`, `/wiki/`, `/blog/`, `/articles/`, `/guide/`) unless paired with traversal `..` or exploit query/POST patterns.

---

## Reproducibility & Hygiene Verification

```bash
python3 "research/hearthwall_v2/redteam/h9_law5_generalization.py"
git status --short HearthAV/   # Verified completely empty
sha256sum research/hearthwall_v2/redteam/h8_wargame_report.json research/hearthwall_v2/redteam/H8_REDTEAM_AUDIT.md
```
