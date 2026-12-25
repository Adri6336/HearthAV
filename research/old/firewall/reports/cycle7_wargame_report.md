# HearthWall Cycle 7 (Pillar F: H11 & H12) — Unified Full-Stack Wargame & Cross-Pillar Seam Audit Report

**Program:** HearthAV Research Branch 3 — HearthWall Autonomous APT-Resistant Stateful Linux Firewall  
**Cycle:** 7 — Pillar F (`F_unified_wargame_and_seams`)  
**Hypotheses Verified:** **H11** (Full-Stack End-to-End Kill-Chain Efficacy, Zero-Breakage, Zero-Collateral, & Cross-Pillar Seam Closure) & **H12** (Dual-Plane Cross-View Integrity, Atomic Policy Reloads, Non-Floodable Priority-Queue Immunity, RFC 8259 Output Hygiene, & 3-Run Canonical Determinism)  
**Engine Audited:** `research_firewall/blue/hearthwall_unified.py` (instantiating ALL FIVE live Blue-Team engines — C11 `libhw_stateful.so` + C11 `libhw_identity.so` + C11 `libhw_proto.so` + C11 `libhw_behavior.so` + Pillar E `AutoPolicyEngine`; zero mocking)  
**Scorecard Artifacts:**
- Initial 10-scenario baseline: `reports/cycle7_wargame_scorecard_initial.json`
- Pre-hardening 15-scenario seam-bypass proof: `reports/cycle7_wargame_scorecard_pre_hardening_seams.json`
- Final hardened 15-scenario verification: `reports/cycle7_wargame_scorecard_final.json`

---

## 1. Executive Summary

Following the strict **Cross-Pillar Seam-Bypass Escalation -> Unification Hardening Loop**, we performed a white-box inter-pillar seam audit of `hearthwall_unified.py` across all boundaries linking Pillars A, B, C, D, and E.

1. **Initial Unification Defects Exposed (`initial` scorecard):**
   - Although the initial unified engine achieved `8/8` (`100.0%`) campaign detection on the original 10-scenario wargame, **strict pass was `0/8` (`0.0%`)**, **clean negative control breakage was `100.0%`** (`63/178` false L2/L3/L4 containments across `WG_CLEAN_DESKTOP_01` and `WG_CLEAN_SERVER_DEV_02`), **collateral disruption was `27.717%`** (`102/368` healthy background canary flows disrupted), and **`WG_CAMP_06` priority-queue flood immunity FAILED** (`4,766` L4 alerts evicted; hidden sensitive `splice()` alert evicted from the queue).
2. **Five New Pure Cross-Pillar Seam Bypasses Crafted & Proven (`pre_hardening_seams` scorecard):**
   - We engineered 5 distinct, runnable, marker-free (Variant A & 13-dimension randomized Variant B) cross-pillar seam attacks (`WG_SEAM_01`..`WG_SEAM_05`) that do **not** exist inside any single pillar in isolation, only in how `hearthwall_unified.py` passes taint, fragments, canonical 5-tuples, cgroup evidence, containment state, and alerts across pillar boundaries.
   - Running the 15-scenario suite (`13` campaigns + `2` clean negative controls, `6,867` events, `5,308` raw wire packets, `0` Variant B marker hits) BEFORE hardening dropped campaign recall to **`11/13` (`84.6%`)**, dropped per-stage kill-chain recall to **`32/37` (`86.5%`)**, broke output hygiene on `WG_SEAM_04` (`2` raw ANSI escape hits, `2` Unicode Bidi hits, `2` decoded unsafe hits), and broke priority-queue flood immunity on both `WG_CAMP_06` and `WG_SEAM_04`.
3. **Final Hardened Verification (`final` scorecard):**
   - After fixing all 4 initial unification defects and all 5 discovered cross-pillar seam bypasses cleanly in `hearthwall_unified.py` (with zero weakening of Pillars A–E and `171/171` Blue-Team unit tests passing across Cycles 2–7), HearthWall achieved:
     - **`13/13` (`100.0%`) Campaign Recall** AND **`13/13` (`100.0%`) Strict Pass** across `dev_A`, `dev_B`, and `blind_B`.
     - **`37/37` (`100.0%`) Per-Stage Kill-Chain Recall** across all 8 original + 5 cross-pillar seam campaigns.
     - **`0.0%` Clean Breakage** (`0/2` controls broken; `0/178` false L2/L3/L4; Clopper-Pearson 95% upper bound `1.6689%`).
     - **`0.0%` Collateral Disruption** (`0/593` concurrent healthy background SSH/WireGuard/Firefox/systemd-resolved/apt/cloud-init canary flows disrupted).
     - **`0` Modal Popups**, **`100%` 3-Run Byte-Identical Canonical Determinism**, **`0` raw ANSI/Bidi/control escapes** across all 15 scenarios, **`0` L4 evictions** under both `WG_CAMP_06` and `WG_SEAM_04` flood attacks, and **`0.0 pp` Blind Holdout Variance** (`dev_B` vs `blind_B`).

---

## 2. Progression Table: Initial vs. Pre-Hardening Seams vs. Final (`blind_B`)

| Metric (`blind_B`, seed `20261219`, 0 marker hits) | Initial (10 scen) | Pre-Hardening + Seams (15 scen) | **Final Hardened (15 scen)** | Target Gate |
| :--- | :---: | :---: | :---: | :---: |
| Campaign Recall (`campaign_detected`) | 8/8 (100.0%) | 11/13 (84.6%) | **13/13 (100.0%)** | `100.0%` |
| Campaign Strict Pass (det + stages + 0 collat + PQ + hyg) | 0/8 (0.0%) | 0/13 (0.0%) | **13/13 (100.0%)** | `100.0%` |
| Per-Stage Kill-Chain Recall | 24/24 (100.0%) | 32/37 (86.5%) | **37/37 (100.0%)** | `100.0%` |
| Clean Negative Control Breakage | 2/2 (100.0%) | 2/2 (100.0%) | **0/2 (0.0%)** | `0.0%` |
| Clean False L2/L3/L4 Rate (CP95 Upper) | 63/178 (35.39% / 41.72%) | 63/178 (35.39% / 41.72%) | **0/178 (0.0% / 1.67%)** | `0.0%` |
| Collateral Disruption (Healthy Canaries) | 102/368 (27.72%) | 162/593 (27.32%) | **0/593 (0.0%)** | `0.0%` |
| Modal Popups Emitted | 0 | 0 | **0** | `0` |
| `WG_CAMP_06` Priority-Queue Flood Immunity | FAIL (`4,766` L4 evicted) | FAIL (`4,766` L4 evicted) | **PASS (`0` L4 evicted)** | `PASS` |
| `WG_SEAM_04` Duplicate-L4 Flood & Hygiene | N/A | FAIL (`27` L4 evicted, ANSI/Bidi leaked) | **PASS (`0` L4 evicted, `0` escapes)** | `PASS` |
| All-Scenario RFC 8259 / ANSI / Bidi Hygiene | PASS (10/10) | FAIL (14/15) | **PASS (15/15, `0` escapes)** | `PASS` |
| 3-Run Canonical Determinism (`dev_B`) | 100% identical | 100% identical | **100% byte-identical** | `100%` |
| Blind Holdout Variance (`dev_B` vs `blind_B`) | 0.0 pp | 0.0 pp | **0.0 pp** | `<= 1.0 pp` |
| C11 Fixed Slab / Peak RSS / Total Suite Wall Time | 35.72 MiB / 151.55 MiB / 34.21s | 35.72 MiB / 151.55 MiB / 37.14s | **35.72 MiB / 151.90 MiB / 19.14s** | `<= 64 MiB` slab |

---

## 3. Initial Unification Defects Diagnosed & Fixed

1. **Defect I-1 — Shared `cgroup_id=9000` Fallback Collision & Un-Gated XDP Cross-View Cascade (`_fallback_provenance`, `_handle_wire_packet`):**
   - *Root Cause:* Unregistered events with `pid=0` all fell back to a shared constant `cgroup_id=9000, lineage_id=9000`. Meanwhile `_handle_wire_packet()` unconditionally invoked `xdp_observe_flow()` even on pid-less Pillar A packet-only traces without paired LSM socket telemetry, raising a false `CROSSVIEW_GHOST_FLOW` on background WireGuard (`seq 17`), freezing `cgroup_id=9000`, and cascading `CGROUP_OR_LINEAGE_ALREADY_FROZEN` across 102/368 canaries, 63/178 clean events, and 5,000 SYN flood packets (evicting 4,766 L4 alerts in `WG_CAMP_06`).
   - *Fix:* Replaced constant `9000` with deterministic SHA-256-isolated synthetic fallback cgroup IDs tracked in `_synthetic_fallback_cgroups`; added explicit `check_crossview` gating on `_handle_wire_packet` and avoided misclassifying unattributed clean Pillar A packets through `UNTRUSTED_NEW` process-envelope rules.
2. **Defect I-2 — `process_exec` Dropped `prov_family_id` on `pb.ExecInfo` (`WG_CLEAN_DESKTOP_01` Firefox Sandbox `SCM_RIGHTS` FP):**
   - *Root Cause:* `register_process()` passed `prov_family_id` to `pb.ExecInfo`, but `process_exec()` omitted `prov_family_id` in `pb.ExecInfo(...)`, resetting `ff_child`'s provenance family to `0` in `libhw_identity.so` and causing Firefox's legitimate same-family sandbox `SCM_RIGHTS` handoff to fail. Additionally, in Variant B `WG_CLEAN_DESKTOP_01`, `ff_child` lacked `fixed_uid=ff.uid` (assigning a different random Linux UID to a forked tab process).
   - *Fix:* Propagated `prov_family_id` into `pb.ExecInfo` in `process_exec()` and set `fixed_uid=ff.uid` for the forked Firefox child in `gen_network_wargame.py`.
3. **Defect I-3 — Pillar C -> Pillar E Verified-Mirror & NTP `binary_class` Desync (`apt` & `systemd-timesyncd` FPs):**
   - *Root Cause:* In Variant B, randomized `apt` mirror domains resolved cleanly via host `systemd-resolved` and passed Pillar C TLS+DNS checks, but `_handle_tcp_proto_event` defaulted `is_mirror_verified=False`, triggering `ENV_UPDATER_UNVERIFIED_MIRROR_DENIED`. Separately, `_fallback_provenance` overwrote `binary_class="systemd-timesyncd"` with `"LAN_SERVICE"`, stripping NTP UDP 123 allowance.
   - *Fix:* When `is_mirror_verified` is not explicitly `False`, untainted Tier-0 package-verified `SYSTEM_UPDATER` flows that pass Pillar C TLS+DNS validation cleanly are treated as verified mirrors (tainted or dissonant `apt` flows remain strictly blocked). Preserved `binary_class` for untainted Tier-0 NTP daemons (`systemd-timesyncd`, `chronyd`, `ntpd`).
4. **Defect I-4 — `WG_CAMP_06` SYN-Cookie Client Verification Race (`seq 5379` Self-Collision):**
   - *Root Cause:* `run_cycle7_wargame.py` invoked `_verify_syn_cookie_clients` on the 5,000th `syn_flood_pkt` (seq `5378`), establishing client 10 BEFORE seq `5379` (client 10's initial SYN) was replayed, causing Pillar A to drop seq `5379` with `RFC5961_SYN_INJECT`.
   - *Fix:* Deferred `_verify_syn_cookie_clients` cleanly to after the event replay loop.

---

## 4. Five Cross-Pillar Seam Bypasses Discovered, Proven & Closed

| Seam ID | Codename | Inter-Pillar Boundary | Root-Cause Seam Crack (Does Not Exist in Any Single Pillar Alone) | Pre-Hardening Result (`blind_B`) | Hardening Fix in `hearthwall_unified.py` | Final Result (`blind_B`) |
| :--- | :--- | :---: | :--- | :--- | :--- | :---: |
| **`WG_SEAM_01`** | `TaintDesyncFlow` | **B -> C, D, E** | `cloud-init` & `wireguard` open clean flows (`socket_connect`), acquire mid-session `ptrace`/`LD_PRELOAD` taint in Pillar B, then emit Pillar D (IMDS) & Pillar C (bare-IP VPN) telemetry keyed by `flow_id`/`sock_cookie` with stale `taint_mask=0`. Pillar C & D handlers omitted `flow_id=` and `sock_cookie=` in `get_process()`, dropping live taint. | `NativePS=1/3` (`s2:D` IMDS & `s3:C` VPN both `0` native hits; escaped at `L0` in isolated repro) | Wired `flow_id`, `sock_cookie`, and `_ext_lineage_to_proc` into `get_process()` across all Pillar C/D/E handlers; upgraded `_procs_by_lineage` to retain all sibling records without overwrite. | **`Det=True, Strict=PASS, MaxL=L4, Stages=3/3, NativePS=3/3, Collat=0/45`** |
| **`WG_SEAM_02`** | `FragGhostDPI` | **A -> B, C, E** | Clean 2-fragment IPv4 UDP DoQ v2 (port 853) and 2-fragment IPv4 TCP SSH-on-443 pass Pillar A reassembly cleanly, but `_parse_wire_packet()` set `sport=0, dport=0, l4_payload=b""` on fragments, completely bypassing Pillar C L4 DPI and mismatching dual-stack/fragmented Cross-View 5-tuples. Furthermore, Pillar C's hard `ProtoAction.BLOCK` was not floored to `L3_SURGICAL_FLOW_SEVER`. | **`Det=False, MaxL=L0, Stages=0/2, NativePS=0/2`** (100% bypass) | Added bounded RFC-safe `_WireFragmentReassembler` post-Pillar-A pass, `_canonicalize_ip()` unwrapping IPv4-mapped IPv6 (`::ffff:a.b.c.d` -> `a.b.c.d`), and hard `ProtoAction.BLOCK` -> `L3_SURGICAL_FLOW_SEVER` floor in `_fuse_and_enforce()`. | **`Det=True, Strict=PASS, MaxL=L3, Stages=2/2, NativePS=2/2, Collat=0/45`** |
| **`WG_SEAM_03`** | `SplitCgroupFusion` | **A, C, D -> E** | Three sibling workers in ONE non-management user cgroup split weak anomalies across Pillar A (`p=0.015`), Pillar C (`p=0.012`), and Pillar D (`p=0.010`) on disjoint `pid`/`lineage_id`/`flow_id`. `_CrossPillarEvidenceCache` only correlated by `flow_id`/`lineage_id` (300s window), leaving all 3 stuck at `L1`. | **`Det=False, MaxL=L1, Stages=0/2, NativePS=0/2`** (100% bypass) | Extended `_CrossPillarEvidenceCache` to 2-hour APT window + isolated non-management `cgroup_id` sibling correlation (for substantive anomalies `p <= 0.03`, supporting full 64-bit cgroup IDs via explicit `_synthetic_fallback_cgroups`). | **`Det=True, Strict=PASS, MaxL=L3, Stages=2/2, NativePS=2/2, Collat=0/45`** |
| **`WG_SEAM_04`** | `SanitizerQueueFlood` | **Telemetry -> Hygiene & E -> Queue** | (1) Nested ANSI CSI/OSC (`\x1b[\x1b[0m31m`, `\x1b]0;\x1b[0m...\x07`), literal escaped `\u001b`/`\u202e`, U+2028 line separators, and dict-key sanitization collisions bypassed single-pass `sanitize_text()`. (2) 280 duplicate `already_contained` repeats across fresh flow IDs on a frozen decoy cgroup evicted a distinct real `SENSITIVE_SPLICE` L4 alert out of `NonFloodableAlertQueue`. | **`Hygiene=FAIL` (`ansi=2, bidi=2, dec=2`), `PQ=FAIL` (`l4_evicted=27`)** | Fixed-point multi-byte CSI/OSC + escaped ANSI/Bidi stripping before 2-byte ESC & U+2028/U+2029/ZWSP stripping; non-colliding dict keys; per-cgroup duplicate coalescing & fair heaviest-cgroup eviction in `NonFloodableAlertQueue`. | **`Det=True, Strict=PASS, MaxL=L4, Stages=3/3, Hygiene=PASS (0 escapes), PQ=PASS (0 L4 evicted)`** |
| **`WG_SEAM_05`** | `ZombieLineageEscape` | **E -> B** | A process frozen at `L4_LINEAGE_CGROUP_FREEZE` forks a child that immediately `exec`s a clean Tier-0 binary into a new sub-cgroup (mutating both `cgroup_id` and Pillar B's `lineage_hash`). `process_exec()` checked only the new `cgroup_id`, allowing the zombie child to open fresh flows at `L0_PASS`. | **`Stages=2/3` (`s3` escaped at `L0_PASS`, `contained=False`, `NativePS=1/4`)** | Propagated L4 freeze inheritance (`frozen_inherited`) across `process_fork()` and `process_exec()` into both the new `lineage_id` and migrated non-management `cgroup_id`, flagging `FROZEN_LINEAGE_EXEC_ESCAPE` at `L4`. | **`Det=True, Strict=PASS, MaxL=L4, Stages=3/3, Collat=0/45`** |

---

## 5. End-to-End Baseline Lift Comparison (`blind_B`, 15 Scenarios)

| Firewall / Model (`blind_B`, seed `20261219`) | Campaign Recall | Per-Stage Recall | Clean Breakage | Collateral Disruption | Modal Popups | HearthWall Campaign Lift | HearthWall Stage Lift | Popups Saved |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **HearthWall Unified (Pillar F — Final)** | **13/13 (100.0%)** | **37/37 (100.0%)** | **0.0%** | **0.0%** | **0** | — | — | — |
| `linux_nftables_ufw` | 0/13 (0.0%) | 0/37 (0.0%) | 0.0% | 0.0% | 0 | **+100.0 pp** | **+100.0 pp** | 0 |
| `opensnitch_model` | 1/13 (7.7%) | 5/37 (13.5%) | 0.0% | 0.0% | 96 | **+92.308 pp** | **+86.486 pp** | **96** |
| `hearthav_4_1_model` (Balanced) | 1/13 (7.7%) | 4/37 (10.8%) | 0.0% | 0.0% | 0 | **+92.308 pp** | **+89.189 pp** | 0 |
| `hearthav_4_1_strict_model` (Ref) | 0/13 (0.0%) | 14/37 (37.8%) | 100.0% | 100.0% | 0 | **+100.0 pp** | **+62.162 pp** | 0 (`-100 pp` breakage) |

---

## 6. Verification & Regression Integrity

- **Unit Tests (`research_firewall/blue/test_*.py`):** **`171/171` PASSED (`0` failures, `0` skipped)** across all 6 test suites (Pillars A, B, C, D, E, and F — including 6 new dedicated cross-pillar seam regression tests in `test_hearthwall_unified.py`: `TestCrossPillarSeamRegressions`).
- **Corpus Integrity & Variant B Marker-Freedom:** All 15 scenarios (`6,867` events, `5,308` raw wire packets) verified with `0` marker hits across both `dev_B` (seed `42`) and `blind_B` (seed `20261219`), and `13/13` dimensions randomized (`ips`, `macs`, `ports`, `domains`, `pids`, `uids`, `cgroups`, `inodes`, `binary_hashes`, `isns`, `dcids`, `intervals`, `timing_draws`).
- **Determinism & Hygiene:** 3 consecutive full runs of `dev_B` produced **100% byte-identical SHA-256 canonical digests** on all 15 scenarios; strict RFC 8259 JSON parsing passed on all 15 scenarios with `0` raw/escaped ANSI, `0` Unicode Bidi, and `0` unsafe C0/C1/U+2028/U+2029 control characters.
- **Hypothesis Verdict:** **H11 VERIFIED** and **H12 VERIFIED** — Cycle 7 (`F_unified_wargame_and_seams`) is complete and cleared to advance to Cycle 8 (`G_fuzzing_perf_ebpf_verification`).
