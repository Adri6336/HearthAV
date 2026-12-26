# HearthWall v2 (H10 / `1527282`) — Law 5b Independent Read-Only Second-Round Unseen Generalization Audit

**Commit Audited:** `1527282` (`research/hearthwall-v2`)  
**Part A Recheck Report:** [h9_law5_report_1527282_recheck.json](file:///home/self/Repo/Security/HearthAV%20Research%201/research/hearthwall_v2/redteam/h9_law5_report_1527282_recheck.json)  
**Part B Law 5b Harness:** [h10_law5b_generalization.py](file:///home/self/Repo/Security/HearthAV%20Research%201/research/hearthwall_v2/redteam/h10_law5b_generalization.py)  
**Part B Machine-Readable Report:** [h10_law5b_report.json](file:///home/self/Repo/Security/HearthAV%20Research%201/research/hearthwall_v2/redteam/h10_law5b_report.json)  
**All Prior Audit Artifacts Preserved Bit-Identical:**
- `h8_wargame_report.json`: `048c06237366046c5ce3ce411ca65b049eb56d7e981b4e68f32a7f49b0023446`
- `H8_REDTEAM_AUDIT.md`: `1a07a49b3a4cc86b67de3a2160c411a96efda3aba500d167bb43ed70ea32df08`
- `h9_law5_report.json`: `2ab843e1b1643bc72e0dee60b7a405ab02556d42d6336cd5089785b639cb62ea`
- `H9_LAW5_AUDIT.md`: `2b7166a78948f02a28938a927de5fcff90c059bef3b5bbbbecb5381df41dbf74`

**Execution Environment:** Offline `--network none` `hearthav-lab:phase3` (`rustc 1.95.0`, `clang 18.1.3`, `Python 3.12.3`), strictly read-only over `HearthAV/`.  
**Safety Compliance (Law 7):** 100% synthetic RFC 5737 / RFC 3849 / RFC 1918 / RFC 2606 fixtures; zero network I/O; zero modifications to `HearthAV/`.

---

## Executive Verdict: `REVISE`

H10 (`1527282`) represents a **major leap in architectural soundness**:
- **Part A (Law 5 Re-Verification):** **`12 / 12` PASS** (`8/8` offensive, `4/4` benign twins, `0` FPs).
- **Part B (Law 5b Second-Round Unseen Generalization):** **`9 / 12` PASS** — `EB-Mirage` multi-spacing Battery tail protection (`3.3–7.9 J/hr` across `1ms`/`35ms`/`41ms`/`180ms`), `74 B` IPv6 4,097-IP quarantine LRU (`493.0 KiB` constant), live C `wall_xdp.bpf.c` (`5/5` unseen attacks dropped AND `5/5` benign controls passed), live Python `firewall_adaptive.py` (`7/7` checks + `100%` Rust↔Python rule catalog parity + zero canary leaks), multi-packet `ssh -p 443` + TLS 1.3 (`0` FPs), 16-connection browser `128 B` previews (`0` FPs), and deep documentation URLs (`0` FPs) ALL generalized cleanly!

However, **3 clean, localized, reproducible root causes (`RC-25`, `RC-26`, `RC-27`)** remain (`2` offensive bypasses + `1` realistic benign-twin FP), preventing unconditional `ACCEPT` and requiring a focused **`REVISE`** patch (~15 LOC total):

| Audit Phase | Result | Target | Status |
| :--- | :---: | :---: | :---: |
| **Part A — Law 5 Re-Verification (`h9_law5_generalization.py`)** | **`12 / 12`** (`8/8` offensive, `4/4` benign twins) | `12 / 12` | **PASS** |
| **Part B — SHA-256 Disjointness vs. All `54` Prior Digests (`22` S6 + `20` R1 + `12` L5)** | `12 / 12` unique, **`0` overlap** | `0` overlap | **VERIFIED** |
| **Part B — Unseen Offensive Generalization (`L5B_01`–`L5B_08`)** | **`6 / 8` defended (`2` BYPASSED, `75.0%`)** | `8 / 8` (`100%`) | **REVISE** |
| **Part B — Unseen Benign-Twin Torture (`L5B_BT01`–`L5B_BT04`, Law 6)** | **`3 / 4` clean (`1` FP, `25.0%` FPR)** | `4 / 4` (`0%` FPR) | **REVISE** |
| **Part B — Live C `wall_xdp.bpf.c` (`L5B_06`)** | **`5 / 5` attacks dropped, `5 / 5` benign passed** | `10 / 10` | **PASS** |
| **Part B — Live Python `firewall_adaptive.py` & Catalog Parity (`L5B_07`, `L5B_08`)** | **`7 / 7` Python checks, `100%` parity, `0` canary leaks** | `100%` | **PASS** |
| **Final Law 5b Audit Verdict** | **`REVISE`** (`3` surgical root causes `RC-25`–`RC-27`) | `ACCEPT` | **REVISE** |

---

## Part B — Complete 12-Probe Law 5b Generalization Scorecard

| Probe ID | Kind | Layer | Status | Reproducible Observed Result |
| :--- | :--- | :--- | :---: | :--- |
| `L5B_01_MULTI_SPACING_BATTERY_TAIL_SWEEP` | Offensive | EB-Mirage Battery | **DEFENDED** | `1ms:(tx=4,J/hr=3.3)`, `35ms:(tx=4,J/hr=4.2)`, `41ms:(tx=2,J/hr=3.3)`, `180ms:(tx=3,J/hr=7.9)` |
| `L5B_02_IPV6_74B_QUARANTINE_EXHAUSTION_AND_WIRE_BOUNDARY` | Offensive | Quarantine / Wire Bounds | **DEFENDED** | `verified_74b_v6=4097/4097`, `ip_4097_quar=true`, `drop_443=true`, `drop_2222=true`, `mem_kib=493.0 (const=true)`, `wire_bounds_ok=true` |
| `L5B_03_TRIPLE_URLENC_MATRIX_DEEP300_ABSURI_AND_DOTSEG_CVE` | Offensive | Tier-C CVE Matcher | **BYPASSED** | `4/7` caught (`triple_enc`, `matrix`, `deep300`, `abs_uri` PASS; **`dotseg_docker_v145=false`, `pctdot_docker_root=false`, `mid_dotseg_docker_v145=false`**) |
| `L5B_04_MAIMON_FIN_ACK_UNDER_SPOOF_LRU_EVICTION_FLOOD` | Offensive | Tier-A0 ShadowSketch | **BYPASSED** | **`maimon_8_apt_ports_under_3000ip_eviction_flood_hits=0/8`** |
| `L5B_05_SPLIT_KEEPALIVE_CVE_SPLIT_SSH_AND_500B_SLOWLORIS` | Offensive | Tier-C Split/Slowloris | **DEFENDED** | `split_ka_env=true`, `split_http_22=true`, `split_ss_443=true`, `slowloris_500b_8443=true` |
| `L5B_06_XDP_BPF_AH51_FRAG_NDP_CHAIN_AND_BENIGN_CONTROLS_LIVE_C` | Offensive | `wall_xdp.bpf.c` | **DEFENDED** | **`attacks_dropped=5/5, benign_passed=5/5`** (all 10 live C cases clean!) |
| `L5B_07_PYTHON_USBC_BRACKET_PD_DUAL_BAT_NONUTF8_AND_1E1000_AUDIT` | Offensive | `firewall_adaptive.py` | **DEFENDED** | All 7 checks clean (`usb_bracket_pd=ac`, `usb_plain_sdp=battery`, `dual_bat=battery`, `non_utf8=safe`, `1e1000=ok`, `canary_leaked=False`) |
| `L5B_08_SKETCH_CLOCK_GUARD_SHADOW_ROLLBACK_AND_CATALOG_PARITY` | Offensive | Cross-Layer Parity | **DEFENDED** | `sketch_u64max_decay_ok=true`, `shadow_cleared_quar=true`, `shadow_never_blocks=true`, `rule_catalog_parity=True` (`missing_py=[]`, `unused_rs=[]`) |
| `L5B_BT01_REAL_MULTI_PACKET_SSH_443_AND_TLS_RESUMPTION` | Benign Twin | Tier-C SSH-443 / TLS | **DEFENDED** | `ssh443_12pkt_plus_tls13_12pkt_fps=0` |
| `L5B_BT02_BROWSER_16_PARALLEL_KEEPALIVE_128B_PREVIEW` | Benign Twin | Tier-C Browser KeepAlive | **DEFENDED** | `browser_16_parallel_128b_plus_16_seq_keepalive_fps=0` |
| `L5B_BT03_LEGIT_POST_YAML_KEYVALUE_BODY_8_KEEPALIVE_CONNS` | Benign Twin | Tier-C POST Body | **FALSE_POSITIVE** | **`post_yaml_body_8_keepalive_fps=1/8 (rule='wall.slowloris_exhaustion')`** |
| `L5B_BT04_LEGIT_DEEP_DOCS_API_AND_IPV6_DUALSTACK_WORKFLOW` | Benign Twin | Tier-C Docs / IPv6 | **DEFENDED** | `deep_docs_5_plus_wg_roam_fps=0` |

---

## Remaining Surgical Root Causes (`RC-25` – `RC-27`)

### `RC-25` [HIGH] — RFC 3986 §5.2.4 Dot-Segment (`/.`) Bypass of Anchored Docker API Guard (`L5B_03`)
- **Location:** [service_guard.rs:L583-L597](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L583-L597) (`is_anchored_docker_containers_create`), [service_guard.rs:L559-L581](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L559-L581) (`has_doc_root_prefix`)
- **Observed vs. Expected:** `is_anchored_docker_containers_create()` splits on `'/'` and filters `!s.is_empty()` but does **not** filter RFC 3986 §5.2.4 single-dot segments (`"."`). Consequently, `POST /./v1.45/containers/create`, `POST /%2e/containers/create`, and `POST /v1.45/./containers/create` (all canonicalized by Docker Engine's Go `net/http` `path.Clean` to `/v1.45/containers/create` or `/containers/create`) return **`Pass`** (`0/3` caught).
- **Remediation:** Strip `core == b"."` segments in the iterator before anchoring in both `is_anchored_docker_containers_create()` and `has_doc_root_prefix()`:
  ```rust
  .map(|s| s.split(|&b| b == b';').next().unwrap_or(s))
  .filter(|s| !s.is_empty() && *s != b".")
  ```

### `RC-26` [HIGH] — Single-IP Maimon (`FIN|ACK`) Grace Bypasses Tier-A0 `ShadowSketch`, Allowing Probation Eviction Flood Evasion (`L5B_04`)
- **Location:** [mod.rs:L696-L743](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/mod.rs#L696-L743)
- **Observed vs. Expected:** H10 records Maimon `FIN|ACK` into Tier-B `PrefixSketch` (`RC-16`), but still returns early `Pass` at line 742 **without querying or updating Tier-A0 `ShadowSketch`**. When a single-IP Maimon scanner probes 8 distinct closed APT ports (`23, 445, 2375, 3389, 5432, 5900, 6379, 6443`) interleaved with a spoofed SYN flood (`3,000` random IPs/round evicting the 512-slot `probation_lru`), each probe creates a fresh `HostState` (`stale_fin_ack_seen == false`), yielding **`0/8` detections**.
- **Remediation:** Inside the `mod.rs:696` Maimon branch, call `self.shadow.query_and_update(src_ip, pkt.dst_port, pkt.ts_ns, 1.5)`. Only grant first-probe mobile-roam grace when `shadow_prior.hits == 0` (or `!shadow_prior.port_changed`); if `shadow_prior.hits >= 1 && shadow_prior.port_changed`, mark `st.stale_fin_ack_seen = true`, restore `shadow_prior` mass/hits, promote to `protected_lru`, and fall through to `maimon_repeat` / stealth detection! Isolated single-probe mobile roams (`B05`, `L5_BT04`) still have `shadow_prior.hits == 0` and remain `0` FP.

### `RC-27` [HIGH — BENIGN FP] — Legitimate HTTP/1.1 `POST` YAML/Key-Value Body After `\r\n\r\n` Triggers `wall.slowloris_exhaustion` (`L5B_BT03`)
- **Location:** [service_guard.rs:L276-L303](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-wall/src/inbound/service_guard.rs#L276-L303)
- **Observed vs. Expected:** When a legitimate Kubernetes/GitOps/REST client opens 8 parallel keep-alive HTTP/1.1 connections (`established = true`) sending complete `POST /api/manifests HTTP/1.1\r\n...\r\n\r\n` headers in segment 1 followed by a `31 B` YAML body (`apiVersion: v1\nkind: ConfigMap\n`) in segment 2, `header_completed` resets `entry.len = 0` on segment 1, and segment 2 matches `starts_with_header_line(b"apiVersion: v1...")` with `header_completed == false`, incrementing `slowloris_open` and **DROPPING connection #8 as `wall.slowloris_exhaustion` (`Level::Sever`, score `85`)**.
- **Remediation:** Add `in_http_body: bool` to `FlowPrefix` (cleared on fresh `SYN` and whenever `starts_with_http_method(trimmed_prev)` starts a new keep-alive request; set to `true` when `header_completed` fires), and gate `looks_partial_http` on `!entry.in_http_body`. Fresh Slowloris connections (`X-Keep-Open: 1`, `in_http_body == false`) remain 100% detected while all post-header `POST`/`PUT`/`PATCH` body chunks (YAML, key-value text, email, multipart headers) have `0` FPs.

---

## Reproducibility & Hygiene Verification

```bash
python3 "research/hearthwall_v2/redteam/h10_law5b_generalization.py"
git status --short HearthAV/   # Verified completely empty
```
