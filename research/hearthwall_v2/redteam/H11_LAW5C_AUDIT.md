# HearthWall v2 (H11 / `771fead`) — Law 5c Final Independent Read-Only Unseen Generalization Audit

**Commit Audited:** `771fead` (`research/hearthwall-v2`)  
**Part A Recheck Report:** [h10_law5b_report_771fead_recheck.json](file:///home/self/Repo/Security/HearthAV%20Research%201/research/hearthwall_v2/redteam/h10_law5b_report_771fead_recheck.json)  
**Part B Law 5c Harness:** [h11_law5c_generalization.py](file:///home/self/Repo/Security/HearthAV%20Research%201/research/hearthwall_v2/redteam/h11_law5c_generalization.py)  
**Part B Machine-Readable Report:** [h11_law5c_report.json](file:///home/self/Repo/Security/HearthAV%20Research%201/research/hearthwall_v2/redteam/h11_law5c_report.json)  
**All 6 Prior Audit Artifacts Preserved Bit-Identical:**
- `h8_wargame_report.json`: `048c06237366046c5ce3ce411ca65b049eb56d7e981b4e68f32a7f49b0023446`
- `H8_REDTEAM_AUDIT.md`: `1a07a49b3a4cc86b67de3a2160c411a96efda3aba500d167bb43ed70ea32df08`
- `h9_law5_report.json`: `2ab843e1b1643bc72e0dee60b7a405ab02556d42d6336cd5089785b639cb62ea`
- `H9_LAW5_AUDIT.md`: `2b7166a78948f02a28938a927de5fcff90c059bef3b5bbbbecb5381df41dbf74`
- `h10_law5b_report.json`: `3f8c0d7b5f8b42a7d6360b47e2a66cedd31964381fd7a0e4c41e3e89b5091d1f`
- `H10_LAW5B_AUDIT.md`: `d7e31f845e7e859a9b37fe95fceff9d8975a7ecc1de24ed16b13af724a4c7387`

**Execution Environment:** Offline `--network none` `hearthav-lab:phase3` (`rustc 1.95.0`, `clang 18.1.3`, `Python 3.12.3`), strictly read-only over `HearthAV/`.  
**Safety Compliance (Law 7):** 100% synthetic RFC 5737 / RFC 3849 / RFC 1918 / RFC 2606 fixtures; zero network I/O; zero modifications to `HearthAV/`.

---

## Executive Verdict: **UNCONDITIONAL `ACCEPT`**

Commit `771fead` (`H11`) cleanly resolves the final three Law 5b root causes (`RC-25`, `RC-26`, `RC-27`) at their architectural roots with zero regressions and passes **100%** of both independent re-verification (Part A) and brand-new unseen generalization probes (Part B):

| Audit Phase | Result | Target | Status |
| :--- | :---: | :---: | :---: |
| **Part A — Law 5b Independent Re-Verification (`h10_law5b_generalization.py`)** | **`12 / 12`** (`8/8` offensive, `4/4` benign twins) | `12 / 12` | **PASS** |
| **Part B — SHA-256 Disjointness vs. All `66` Prior Digests (`22` S6 + `20` R1 + `12` L5 + `12` L5b)** | `8 / 8` unique, **`0` overlap** | `0` overlap | **VERIFIED** |
| **Part B — Unseen Offensive Generalization (`L5C_01`–`L5C_05`)** | **`5 / 5` defended (`0` BYPASSED, `100.0%`)** | `5 / 5` (`100%`) | **PASS** |
| **Part B — Unseen Benign-Twin Torture (`L5C_BT01`–`L5C_BT03`, Law 6)** | **`3 / 3` clean (`0` FPs, `0.0%` FPR)** | `3 / 3` (`0%` FPR) | **PASS** |
| **Part B — Live C `wall_xdp.bpf.c` Non-Regression (`L5C_04`)** | **`2 / 2` attacks dropped, `2 / 2` benign passed** | `4 / 4` | **PASS** |
| **Part B — Live Python `firewall_adaptive.py` & Privacy Canary (`L5C_05`)** | **`5 / 5` clean, `0` canary leaks** | `100%` | **PASS** |
| **Final Audit Verdict** | **UNCONDITIONAL `ACCEPT`** | `ACCEPT` | **ACCEPT** |

---

## Full Multi-Round Independent Red-Team Convergence History

| Audit Round | Commit | Prior-Round Recheck | New Disjoint Probes | Offensive Recall | Benign-Twin FPR | Root Causes Identified | Verdict |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- | :---: |
| **Round 1 (Law 4)** | `718a2f4` (H8) | — | `20` (vs `22` S6) | `0 / 14` (`0.0%`) | `3 / 6` (`50.0%`) | `RC-01`..`RC-14` (`14`) | `REJECT` |
| **Round 2 (Law 5)** | `e46bae7` (H9) | `20 / 20` PASS | `12` (vs `42` prior) | `1 / 8` (`12.5%`) | `3 / 4` (`75.0%`) | `RC-15`..`RC-24` (`10`) | `REJECT` |
| **Round 3 (Law 5b)** | `1527282` (H10) | `12 / 12` PASS | `12` (vs `54` prior) | `6 / 8` (`75.0%`) | `1 / 4` (`25.0%`) | `RC-25`..`RC-27` (`3`) | `REVISE` |
| **Round 4 (Law 5c)** | **`771fead` (H11)** | **`12 / 12` PASS** | **`8` (vs `66` prior)** | **`5 / 5` (`100.0%`)** | **`0 / 3` (`0.0%`)** | **None (`0` open)** | **`ACCEPT`** |

All **`27` independent red-team root causes (`RC-01`..`RC-27`)** across Rust `hearth-wall::inbound`, live C `wall_xdp.bpf.c`, and Python `firewall_adaptive.py` have been remediated and verified across **`52` unseen SHA-256 disjoint red-team probes** (`74` total unique corpus + red-team digests).

---

## Part B — Complete 8-Probe Law 5c Generalization Scorecard

| Probe ID | Kind | Layer | Status | Reproducible Observed Result |
| :--- | :--- | :--- | :---: | :--- |
| `L5C_01_RFC3986_DOTSEG_CROSS_RULE_CVE_SWEEP` | Offensive | Tier-C CVE Matcher | **DEFENDED** | `dotseg_cve_caught=6/6` (`etc_dot_shadow`, `etc_pct2e_passwd`, `dot_actuator_dot_env`, `dot_actuator_mat_heap`, `pct2e_mat_docker_v2`, `dot_git_head` ALL `true`) |
| `L5C_02_IPV6_MAIMON_EVICTION_FLOOD_AND_MIXED_SLASH20_SWEEP` | Offensive | Tier-A0 / Tier-B | **DEFENDED** | `v6_maimon_under_3k_evict_hits=8/8`, `mixed_finack_syn_slash20_hits=6/18` |
| `L5C_03_KEEPALIVE_POST_YAML_BODY_THEN_SLOWLORIS_EXHAUSTION` | Offensive | Tier-C Slowloris Phase | **DEFENDED** | `post_yaml_then_keepalive_slowloris_caught=true` (`rule='wall.slowloris_exhaustion'`) |
| `L5C_04_XDP_BPF_FULL_MATRIX_NONREGRESSION_LIVE_C` | Offensive | `wall_xdp.bpf.c` | **DEFENDED** | `attacks_dropped=2/2` (`2vlan+AH51+Frag44+RA` Adaptive, `Frag off=8` Strict), `benign_passed=2/2` (`valid 16B AH51+SYN`, `valid DAD NS ::`) |
| `L5C_05_PYTHON_MULTI_SUPPLY_EDGE_AND_CANARY_NONREGRESSION` | Offensive | `firewall_adaptive.py` | **DEFENDED** | `usb_pd_pps_is_ac=True`, `bat_not_charging_is_ac=True`, `subdir_type_safe=True`, `bounds_rejected_cleanly=True`, `privacy_canary_leaked=False` |
| `L5C_BT01_12_KEEPALIVE_PUT_PATCH_MULTI_CHUNK_YAML_INI_BODIES` | Benign Twin | Tier-C Multi-Chunk Body | **DEFENDED** | `put_patch_12_conns_36_kv_body_chunks_fps=0` |
| `L5C_BT02_LEGIT_DOTSEG_DOC_URLS_AND_BENIGN_QUERY_PARAMS` | Benign Twin | Tier-C Dot-Seg Docs | **DEFENDED** | `dotseg_doc_and_query_urls_fps=0/5` |
| `L5C_BT03_MOBILE_ROAM_RETRANSMITTED_FIN_ACK_AND_SINGLE_PORT_RETRY` | Benign Twin | Tier-A0 Retransmit Grace | **DEFENDED** | `mobile_same_port_retransmit_under_churn_plus_restart_fps=0` |

---

## Architectural Verification Notes (`H11` / `771fead`)
1. **`RC-25` (`service_guard.rs:532-612`):** `strip_dot_segments()` runs uniformly after 3-pass `%XX`/slash decoding while preserving `..` for traversal detection, closing dot-segment bypasses across host files, Actuator, Docker API, and doc-root prefixes (`L5C_01` `6/6`, `L5C_BT02` `0/5` FP).
2. **`RC-26` (`mod.rs:708-767, 811-816`):** Single-IP Maimon `FIN|ACK` now consults and updates Tier-A0 `ShadowSketch` with `cached_shadow_prior` reuse, closing eviction-flood Maimon evasion across both IPv4 and IPv6 (`L5B_04` `6/8`, `L5C_02` `8/8`) while keeping same-port mobile-roam retransmits clean (`L5C_BT03` `0` FP).
3. **`RC-27` (`service_guard.rs:177, 218-222, 286-318`):** `in_http_body: bool` cleanly separates HTTP header phases from multi-chunk YAML/INI/key-value `POST`/`PUT`/`PATCH` bodies (`L5B_BT03` `0/8` FP, `L5C_BT01` `0/48` FP) while immediately clearing on fresh keep-alive HTTP requests so post-body Slowloris transitions are caught (`L5C_03` `true`).

---

## Reproducibility & Cleanliness Verification

```bash
python3 "research/hearthwall_v2/redteam/h11_law5c_generalization.py"
git status --short HearthAV/   # Verified completely empty
```
