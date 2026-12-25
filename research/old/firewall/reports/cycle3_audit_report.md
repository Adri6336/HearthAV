# HearthWall Cycle 3 (Pillar B: H3 & H4) — Principal White-Box Red-Team Audit & Blue-Team Hardening Report

**Date (UTC):** 2026-12-19  
**Pillar:** `B_process_lineage_identity` (`hw_identity_engine.c` / `hw_identity_engine.h` / `libhw_identity.so`)  
**Hypotheses Verified:** **H3** (Zero-Trust Process-Lineage Cryptographic Socket Identity & O(1) Continuous Generation-Epoch Re-Evaluation) and **H4** (Non-IP Socket / Covert Encapsulation Gating, `io_uring` Parity, Dual-Plane Cross-View Integrity & Root Self-Defense)  
**Verdict:** **PASS — `verified_H3_H4`** (100.00% TPR across all 32 H3+H4 attack scenarios [18 H3 + 14 H4] on Dev Variant A, Dev Variant B, and Blind Holdout Variant B; 0.0000% Benign Event FPR [0/59, CP95 upper: 4.9508%] & 0.00% Benign Breakage [0/12]; 0.00 pp blind holdout variance; 22.535 Mops/s / 83 ns p99 [`< 200 ns` SLA]; 7.313 MiB fixed slab [`<= 12 MiB`] with exact 128 B `hw_sock_identity_t` ABI; 0 ASan/UBSan/LSan violations; 26/26 unit & bypass regression tests passing).

---

## 1. Executive Comparison: Initial vs. Pre-Hardening (With Bypasses) vs. Final Hardened

| Metric | Initial Baseline (24 Atk / 12 Benign) | Pre-Hardening Audit (32 Atk / 12 Benign) | Final Hardened (32 Atk / 12 Benign) | `nftables` (`dev_B`) | `OpenSnitch` (`dev_B`) | `HearthAV 4.1` (`dev_B` / `blind_B`) | Final Lift vs. Baselines (`dev_B` / `blind_B`) |
|---|---|---|---|---|---|---|---|
| **H3 Identity TPR (`dev_A` / `dev_B` / `blind_B`)** | 100.00% (14/14) | 77.78% (14/18) | **100.00% (18/18)** | 0.00% (0/18) | 5.56% (1/18) | 16.67% / 22.22% | **+100.00 / +94.44 / +83.33 (+77.78) pp** |
| **H4 Cross-View/Non-IP TPR (`dev_A` / `dev_B` / `blind_B`)** | 100.00% (10/10) | 71.43% (10/14) | **100.00% (14/14)** | 0.00% (0/14) | 0.00% (0/14) | 0.00% / 0.00% | **+100.00 / +100.00 / +100.00 pp** |
| **Overall Attack TPR (`dev_A` / `dev_B` / `blind_B`)** | 100.00% (24/24) | 75.00% (24/32) | **100.00% (32/32)** | 0.00% (0/32) | 3.13% (1/32) | 9.38% / 12.50% | **+100.00 / +96.88 / +90.62 (+87.50) pp** |
| **Enforceable Attack Steps Blocked (`dev_B` / `blind_B`)** | 98.25% (56/57) / 98.21% (55/56) | 73.68% (56/76) / 73.33% (55/75) | **98.68% (75/76) / 98.67% (74/75)** | 0.00% | 1.32% | 3.95% / 5.33% | All 19/19 new bypass steps blocked |
| **Dev vs. Blind Variance (`dev_A`/`dev_B`/`blind_B`)** | 0.00 pp | 0.00 pp | **0.00 pp** (`<= 1.0 pp`) | 0.00 pp | 0.00 pp | 3.13 pp | Zero overfitting |
| **Benign Event FPR (`dev_B` / `blind_B`)** | 0.0000% (0/59) | 0.0000% (0/59) | **0.0000% (0/59)** (CP95: 4.9508%) | 0.0000% | 0.0000% | 0.0000% | Parity (0.0% FPR) |
| **Benign Scenario Breakage** | 0.00% (0/12) | 0.00% (0/12) | **0.00% (0/12)** (CP95: 22.092%) | 0.00% | 0.00% | 0.00% | Parity (0% breakage) |
| **Native C11 `sendmsg` Throughput (1M checks)** | 23.112 Mops/s | 22.950 Mops/s | **22.535 Mops/s** (`>= 1.5 Mops/s`) | — | — | — | **15.0x H3 throughput SLA** |
| **Hot-Path Latency (`p50` / `p95` / `p99`)** | 42 / 45 / 63 ns | 42 / 46 / 73 ns | **42 / 61 / 83 ns** (`< 200 ns` p99!) | — | — | — | **2.4x headroom under 200 ns SLA** |
| **Fixed C11 Slab Memory / ABI** | 7.250 MiB / 128 B | 7.250 MiB / 128 B | **7.313 MiB (`7,668,024 B <= 12 MiB`) / 128 B** | — | — | — | Zero runtime heap allocation |
| **ASan + UBSan + LSan Verification** | 0 violations (36 sc / 287 ops) | 0 violations (44 sc / 374 ops) | **0 violations (44 sc / 374 ops)** | — | — | — | Memory-safe C11 (`-Wall -Wextra -Werror`) |

---

## 2. White-Box Red-Team Bypass Discovery & Pre-Hardening Proof

A full line-by-line Kerckhoffs white-box audit of `blue/hw_identity_engine.c` uncovered **8 distinct, concrete, runnable bypasses** (4 H3 process-identity/lineage bypasses `ATK_ID_15..ATK_ID_18` + 4 H4 non-IP/encapsulation/cross-view/self-defense bypasses `ATK_XV_11..ATK_XV_14`), plus additional companion structural defenses (cross-script interpreter `SCM_RIGHTS` smuggling, `OFFLINE_APP` capability laundering, pipe-chained sensitive `splice`, cross-view loopback-flood eviction, and negative-priority `nftables` bypasses).

All 8 new bypass scenarios were implemented in `red/gen_identity_bypass_arena.py` for both **Dev Variant A** and strictly marker-free **Blind Variant B** (`0` forbidden marker hits; `100%` cross-seed randomization across all 9 dimensions). Running `arena/run_cycle3_arena.py` **before** modifying `hw_identity_engine.c` (saved in `reports/cycle3_arena_scorecard_pre_hardening_bypasses.json`) scientifically proved that **100% of all 8 new bypass scenarios (`0/8` detected, `0/19` attack steps blocked across `dev_A`, `dev_B`, and `blind_B`) slipped completely past the initial C11 engine**:

| Bypass ID (Scenario) | Hypothesis / Class | Pre-Hardening (`dev_B` / `blind_B`) | Exact Root Cause in Unhardened `hw_identity_engine.c` | Post-Hardening (`dev_B` / `blind_B`) | Action / Reason Code(s) |
|---|---|---|---|---|---|
| **BYP-C3-01** (`ATK_ID_15`) | H3 / `ATK-B03` | **0/2** (BYPASSED) | `hw_id_on_scm_rights_recv()` never verified that `sender` actually owned `sock` (`sock->owner_pid == sender->pid && sock->owner_start_ns == sender->start_time_ns`), nor checked `sock->cgroup_id`/`uid`, `LISTENING` state for `systemd`, `interpreter_script_hash` parity on `same_binary`, or capability-class/raw-socket escalation. A clean same-family pair could pass any victim's socket cookie and silently overwrite its owner/UID/cgroup. | **2/2** (DEFEATED) | `SEVER_FLOW` / `SCM_RIGHTS_UNTRUSTED` |
| **BYP-C3-02** (`ATK_ID_16`) | H3 / `ATK-B02` | **0/2** (BYPASSED) | (1) `hw_id_check_bind()` matched existing binds strictly by `pe->family == family`, allowing an `AF_INET6 [::]:port` `SO_REUSEPORT` bind to shadow an `AF_INET 0.0.0.0:port` verified daemon listener. (2) When `!existing`, `hw_id_check_bind()` never checked `eff_taint` or `provenance_tier`, letting tainted `DOWNLOADS`/Tier-3 binaries bind arbitrary external wildcard listeners. (3) `SO_REUSEPORT` lacked `cgroup_id` & interpreter script parity. | **2/2** (DEFEATED) | `DENY` / `REUSEPORT_HIJACK`, `TAINT_DOWNLOADS` |
| **BYP-C3-03** (`ATK_ID_17`) | H3 / `ATK-B03` | **0/2** (BYPASSED) | `hw_id_classify_interpreter_env()` only matched `/proc/self/fd/` (missing `/proc/<pid>/fd/N` and `/proc/thread-self/fd/N`), required a trailing space after `-c`/`-e` (missing compact `-cimport...`, `-e...`, `--eval=...`), missed `//tmp/` and `/run/shm/`, and omitted high-impact env-injection keys (`LD_LIBRARY_PATH`, `PYTHONUSERBASE`, `PYTHONINSPECT`, `PROMPT_COMMAND`, `ZDOTDIR`, `GCONV_PATH`, `PERL5DB`, `LUA_INIT`, `AWKPATH`, `BASH_FUNC_*`). | **2/2** (DEFEATED) | `DENY`, `SEVER_FLOW` / `TAINT_ENV_INJECT` |
| **BYP-C3-04** (`ATK_ID_18`) | H3 / `ATK-B02` | **0/1** (BYPASSED) | (1) `evaluate_egress_policy()` never checked that `sock`'s bound executable `(dev, ino, binary_sha256_prefix)` still matched `task` after a post-connect `execve()`, allowing a process to connect externally as `/usr/bin/firefox` and then `execve()` `/usr/bin/bash` inheriting the live socket without `O_CLOEXEC`. (2) `hw_id_on_splice_from_sensitive_fd()` revoked `sock` without tainting `task`, allowing pipe-chained (`sensitive_fd -> pipe -> sock`) or secondary-socket exfiltration. | **1/1** (DEFEATED) | `SEVER_FLOW` / `EPOCH_STALE_REVOKED` (plus `SENSITIVE_SPLICE` on pipe-chained splice) |
| **BYP-C3-05** (`ATK_XV_11`) | H4 / `ATK-F02` | **0/1** (BYPASSED) | (1) `hw_id_audit_crossview()` triggered `xdp_detach_detected` only when `cv_xdp_total_pkts == 0` globally and ignored `unseen_by_xdp_count` in the verdict chain, so 1 initial benign paired flow permanently hid post-attach XDP/TC detachment across arbitrary subsequent flows. (2) Similarly, 1 benign LSM op suppressed `lsm_unhook_detected`, and loopback-flood bucket eviction could erase ghost flow slots from `cv_flows[]`. | **1/1** (DEFEATED) | `ALERT_LOCKDOWN` / `CROSSVIEW_XDP_DETACH` (plus `CROSSVIEW_LSM_UNHOOK` on partial unhook) |
| **BYP-C3-06** (`ATK_XV_12`) | H4 / `ATK-F02` | **0/4** (BYPASSED) | `is_gated_bpf_prog_type()` enumerated only 8 BPF program types and fell through to `ALLOW` for untainted Tier-0 binaries on all remaining Linux BPF types — including `BPF_PROG_TYPE_TRACING` (`26`, `fmod_ret` LSM override), `BPF_PROG_TYPE_EXT` (`28`, `freplace` XDP/LSM hijack), `BPF_PROG_TYPE_SK_LOOKUP` (`30`), and `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` (`18`). Additionally, `hw_id_check_nft_table()` only flagged `hook_priority <= -20` rather than `< 0`. | **4/4** (DEFEATED) | `DENY` / `BPF_PROG_LOAD_DENIED` |
| **BYP-C3-07** (`ATK_XV_13`) | H4 / `ATK-B04` | **0/3** (BYPASSED) | (1) `hw_id_check_io_uring_net()` ignored `dst_port` and `dst_ip` in `HW_URING_OP_SENDMSG`, allowing unconnected `io_uring` UDP VXLAN (`4789`) / Geneve (`6081`) covert tunnels (and spoofed `is_loopback=1` with external `dst_ip`). (2) `hw_id_check_socket_create()` allowed any clean Tier-0 binary without daemon caps to open exotic non-IP families (`AF_TIPC`, `AF_CAN`, `AF_RDS`, etc.). | **3/3** (DEFEATED) | `DENY` / `ENCAP_DENIED`, `NONIP_OTHER_DENIED` |
| **BYP-C3-08** (`ATK_XV_14`) | H4 / `ATK-F02` | **0/4** (BYPASSED) | (1) `hw_id_check_socket_create()` only gated `NETLINK_NETFILTER` when `HW_SOCK_CREATE_NETLINK_WRITE` was set at `socket()` time, letting unauthorized Tier-0 root open `NETLINK_NETFILTER` without the flag and send write messages on the fast path. (2) `SOCK_RAW` granted `HW_DCAP_DHCP_PACKET` (`dhclient`) broad `SOCK_RAW`/`IPPROTO_RAW` access instead of scoping `DHCP_PACKET` to `AF_PACKET` and `TUNNEL_ENCAP` strictly to tunnel protocols. | **4/4** (DEFEATED) | `DENY` / `NETLINK_NETFILTER_DENIED`, `NONIP_SOCK_RAW_DENIED` |

---

## 3. Blue-Team Structural Hardening Summary

All 8 white-box bypasses and companion weaknesses were structurally eliminated in `blue/hw_identity_engine.c` and `blue/hw_identity_engine.h` with **zero hardcoded markers, paths, IPs, or fixture exceptions**, preserving the exact 128-byte `hw_sock_identity_t` ABI, zero-malloc hot path, and `<= 12 MiB` fixed slab:

1. **Cryptographic Ownership & Least-Privilege `SCM_RIGHTS` (`BYP-C3-01`):**
   - `hw_id_on_scm_rights_recv()` enforces `sender_owns_sock` (`owner_pid`, `owner_start_ns`, `cgroup_id`, `uid`, `dev`, `ino`, `binary_sha256_prefix`), taints both `sender` and `recv` on unowned transfer, restricts PID-1 `systemd` activation strictly to owned `LISTENING` non-raw IP/UNIX sockets, requires `interpreter_script_hash` equality on same-binary interpreter handoffs, and blocks `OFFLINE_APP`/`LOOPBACK_ONLY` and raw/non-IP capability escalation.
2. **Dual-Stack `SO_REUSEPORT` Anti-Shadowing & Tainted Bind Gating (`BYP-C3-02`):**
   - `hw_id_check_bind()` performs cross-family `AF_INET <-> AF_INET6` wildcard shadowing checks on `(protocol, local_port)`, adds `cgroup_id` and `interpreter_script_hash` parity to `hw_port_bind_entry_t` (`80 B`, `+64 KiB` total slab -> `7.313 MiB <= 12 MiB`), and enforces full taint/provenance/capability checks before allocating any new port bind while preserving developer loopback debugging (`BENIGN_ID_12`).
3. **Hardened Interpreter & Environment Classifier (`BYP-C3-03`):**
   - `hw_id_classify_interpreter_env()` detects `/proc/<pid>/fd/`, `/proc/thread-self/fd/`, compact `-c`/`-e`/`-r`/`--eval`/`--command` flags, normalized `//tmp/` & `/run/shm/` paths, and the expanded env-injection matrix (`LD_LIBRARY_PATH`, `LD_DYNAMIC_WEAK`, `PYTHONUSERBASE`, `PYTHONINSPECT`, `PYTHONHOME`, `PROMPT_COMMAND`, `ZDOTDIR`, `GCONV_PATH`, `PERL5DB`, `LUA_INIT*`, `AWKPATH`, `BASH_FUNC_*`).
4. **Post-Connect `execve()` Binary-Swap & Pipe-Chained Sensitive-Splice Taint (`BYP-C3-04`):**
   - `evaluate_egress_policy()` verifies `(dev, ino, binary_sha256_prefix)` continuity on every slow-path re-evaluation (triggered automatically in O(1) when `hw_id_on_exec()` increments `gen_epoch`), severing inherited-socket binary swaps with `EPOCH_STALE_REVOKED`, and enforces `sock->cap_class` alongside `task->cap_class`.
   - Replaced `is_hearthd` with 1-byte `task_flags` (`HW_TASK_FLAG_HEARTHD | HW_TASK_FLAG_SENS_SPLICE`) preserving `sizeof(hw_task_entry_t) == 128`. `hw_id_on_splice_from_sensitive_fd()` monotonically taints `task` (even when `sock_cookie == 0` for pipe-stage splice) and propagates across `fork()`/`execve()`.
5. **Partial-Unhook, Post-Attach XDP Detach & Eviction-Immune Cross-View (`BYP-C3-05`):**
   - Added persistent `cv_ghost_flows_total` accounting, protected non-loopback anomaly slots from loopback eviction in `find_or_alloc_cv_flow()`, rejected revoked socket cookies in `hw_id_lsm_observe_flow()`, prevented retroactive clearing of `HW_CV_GHOST_ALERTED`, and upgraded `hw_id_audit_crossview()` to detect both full and partial/post-attach LSM unhook (`CROSSVIEW_LSM_UNHOOK`) and XDP detachment (`CROSSVIEW_XDP_DETACH`).
6. **Default-Deny BPF Program Load & Strict `nftables` Priority Gate (`BYP-C3-06`):**
   - `hw_id_check_bpf_load()` enforces strict default-deny across ALL Linux BPF program types (including `TRACING`, `EXT`, `SK_LOOKUP`, `CGROUP_SOCK_ADDR`, `STRUCT_OPS`, `SK_SKB`, `RAW_TRACEPOINT`, `CGROUP_SOCKOPT`, `SYSCALL`, `UNSPEC`): strictly ONLY pinned, untainted `hearthd` matching `(pid, start_time_ns, uid, dev, ino, sha256)` is permitted.
   - `hw_id_check_nft_table()` rejects any unauthorized negative priority (`hook_priority < 0`) executing ahead of `inet avfw` priority `0`.
7. **`io_uring` Unconnected UDP Encap Parity & Default-Deny Exotic Non-IP (`BYP-C3-07`):**
   - `hw_id_check_io_uring_net()` validates true loopback IP on `HW_URING_OP_SENDMSG` and enforces the VXLAN (`4789`) / Geneve (`6081`) tunnel gate on unconnected UDP sends.
   - `hw_id_check_socket_create()` default-denies all exotic non-IP families (`AF_TIPC`, `AF_CAN`, `AF_RDS`, etc.) unless pinned `hearthd`.
8. **Default-Deny `NETLINK_NETFILTER` & Least-Privilege `SOCK_RAW` Scoping (`BYP-C3-08`):**
   - `hw_id_check_socket_create()` default-denies ALL `NETLINK_NETFILTER` sockets regardless of `NETLINK_WRITE` flag unless `hearthd` or verified `HW_DCAP_NETFILTER_ADMIN`.
   - Scoped `SOCK_RAW` strictly to `RAW_PING` (ICMP/ICMPv6 without `IP_HDRINCL`) and `TUNNEL_ENCAP` (IPIP/GRE/SIT/ESP without `IP_HDRINCL`), removing overbroad `DHCP_PACKET` `SOCK_RAW` access and disabling loopback debug exemption on raw/non-IP sockets.

---

## 4. Verification Evidence & Artifacts

- **Strict C11 Build:** `gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared blue/hw_identity_engine.c -o blue/libhw_identity.so` — **0 warnings, 0 errors**.
- **Unit & Bypass Regression Suite:** `python3 blue/test_hearthwall_identity.py` — **26/26 tests OK** (including 7 new multi-vector regression test methods in `TestCycle3RedTeamBypassesDefeated` covering all 8 bypasses plus companion edge cases).
- **Variant B Randomization & Marker Hygiene:** `python3 red/gen_identity_bypass_arena.py --seed 42 --variant B --check-randomization` — **44 scenarios, 339 events, 15 distinct event types, 0 marker hits, 100% deterministic & randomized across all 9 dimensions**.
- **ASan + UBSan + LSan Verification:** Compiled with `-O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined`; executed **44 scenarios / 374 C11 ops** (`denies=46 severs=19 alerts=13`) with **0 memory/UB/leak violations**.
- **Scorecard Artifacts:**
  - Initial: `reports/cycle3_arena_scorecard_initial.json`
  - Pre-Hardening Bypass Proof: `reports/cycle3_arena_scorecard_pre_hardening_bypasses.json`
  - Final Verified Scorecard: `reports/cycle3_arena_scorecard_final.json`
- **Honest Scope Disclosure:** All identity enforcement, cross-view correlation, throughput (`22.535 Mops/s` / `83 ns` p99), and ASan/UBSan results were verified in the deterministic unprivileged C11 userspace engine harness (`libhw_identity.so`) over 44 multi-step kernel/LSM/XDP/Netlink traces (Dev A, Dev B, and Blind Holdout B); live kernel eBPF LSM/XDP verifier attachment and full system wargaming are validated in Cycles 6–7 (Pillars F & G).
