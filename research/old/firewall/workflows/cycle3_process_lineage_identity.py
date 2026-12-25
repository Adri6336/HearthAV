import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV")
RES = BASE / "research_firewall"

phase("Phase 1: Parallel Blue-Team C11 Identity/Cross-View Engine & Red-Team Identity-Bypass Arena")

blue_prompt = r"""You are the Principal Kernel LSM & Zero-Trust Identity Architect for HearthAV Research Branch 3 (HearthWall, Cycle 3 — Pillar B: H3 & H4).

Read the Pillar B & Section 1.5 Cross-View specifications in:
- `/home/self/Repo/Security/HearthAV/research_firewall/docs/02_hearthwall_architecture.md`
- `/home/self/Repo/Security/HearthAV/research_firewall/docs/03_threat_model_and_hypotheses.json` (H3 and H4)

Build the compiled, zero-malloc-on-hot-path C11 Process-Lineage Cryptographic Socket Identity & Dual-Plane Cross-View Engine:
1. `/home/self/Repo/Security/HearthAV/research_firewall/blue/hw_identity_engine.h`
2. `/home/self/Repo/Security/HearthAV/research_firewall/blue/hw_identity_engine.c`
3. `/home/self/Repo/Security/HearthAV/research_firewall/blue/hearthwall_identity.py` (ctypes wrapper, compiler helper, CLI)
4. `/home/self/Repo/Security/HearthAV/research_firewall/blue/test_hearthwall_identity.py` (comprehensive unit test suite)

Exact engineering & security requirements for `hw_identity_engine.c`:
- **Exact 128-byte `hw_sock_identity` (`_Static_assert(sizeof(hw_sock_identity_t) == 128, "128B ABI")`)** and fixed-slab O(1) tables (zero `malloc`/`free` on hot path, `<= 12 MiB` total fixed slab, compiled with `gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared` and ASan/UBSan clean!):
  - Tracks tasks keyed by `(pid, start_time_ns)` (100% immune to PID-reuse race attacks!), sockets keyed by `sock_cookie` (64-bit unique kernel socket cookie), and dual-plane flow parity slots.
  - Full UID coverage **including `uid < 1000` system daemons** (explicitly closing HearthAV 4.1's `sensor.bpf.c` `uid < 1000` blind spot).
- **15-Bit Monotonic Taint & Lineage Propagation Engine (`H3`)**:
  - Provenance tiers: `HW_PROV_TIER0_DISTRO_VERIFIED` (immutable root-owned package-verified binary), `HW_PROV_TIER1_SYSTEM_LOCAL`, `HW_PROV_TIER2_USER_TRUSTED`, `HW_PROV_TIER3_UNPACKAGED_OR_DOWNLOAD`.
  - 15 taint bits: `TAINT_MEMFD`, `TAINT_LD_PRELOAD`, `TAINT_PTRACE`, `TAINT_UNPACKAGED`, `TAINT_DOWNLOADS`, `TAINT_SCM_RIGHTS_UNTRUSTED`, `TAINT_PRIV_ESC`, `TAINT_RAW_SOCK`, `TAINT_IO_URING_NET`, `TAINT_STDIN_IS_SOCK`, `TAINT_DELETED_EXE`, `TAINT_ENV_INJECT`, `TAINT_ANON_EXEC_MMAP`, `TAINT_UNVERIFIED_SCRIPT`, `TAINT_BPF_TAMPER`.
  - **Lineage Laundering Immunity**: `on_fork` & `on_exec` propagate `ancestor_taint` monotonically across arbitrary hops (`browser -> bash -> env -> curl` retains ancestor taint + increments `task_gen_epoch` + updates rolling SipHash `parent_lineage_hash`!).
  - **Interpreter & Environment Integrity**: Distro interpreters (`python3`, `bash`, `sh`, `node`, `perl`, `ruby`, `php`) executing `-c`/stdin/unverified/Downloads/tmp scripts or launched with `LD_PRELOAD`/`PYTHONPATH`/`NODE_OPTIONS`/`BASH_ENV`/`PERL5OPT` acquire `TAINT_UNVERIFIED_SCRIPT` / `TAINT_ENV_INJECT` / `TAINT_LD_PRELOAD` and immediately fail zero-trust egress unless strictly loopback-only!
  - **O(1) Continuous Generation-Epoch Re-Evaluation on EVERY `sendmsg`/`recvmsg`/`splice` (NOT just `connect`!)**:
    - Any post-connect event (`on_ptrace`, `on_priv_esc`, `on_anon_exec_mmap`, `on_taint_add`, `on_scm_rights_recv`, `on_splice_from_sensitive_fd`) increments `task->gen_epoch` or `sock->sock_gen_epoch`!
    - `hw_id_check_sendmsg()` checks `sock->last_checked_epoch != task->gen_epoch || sock->owner_pid != pid || sock->owner_start_ns != start_ns || sock->cgroup_id != cgroup_id || (effective_taint & CRITICAL_TAINT)` in O(1) (< 200 ns p99!) and immediately emits `HW_ID_ACTION_SEVER_FLOW` (modeling `bpf_sock_destroy`)!
  - **Smart Non-Intrusive `SCM_RIGHTS` & `SO_REUSEPORT` Policy (0.0% Benign Breakage!)**:
    - `SCM_RIGHTS` FD passing is **ALLOWED** iff:
      (a) Sender is `pid==1, uid==0` verified `systemd` passing a listen/activation socket to a verified Tier-0 distro service (untainted), OR
      (b) Sender and receiver share the **same UID, same verified provenance family/binary group (e.g. Chrome/Firefox multi-process sandbox), AND BOTH are untainted**!
    - Any `SCM_RIGHTS` transfer across untrusted provenance, mismatched UID/cgroup, or involving ANY taint bit sets `TAINT_SCM_RIGHTS_UNTRUSTED` on the socket AND receiver and triggers `HW_ID_ACTION_SEVER_FLOW`!
    - `SO_REUSEPORT` bind onto an occupied port is **ALLOWED** iff the new process has the **EXACT same `(dev, ino, binary_sha256_prefix, uid)`** and is untainted (legitimate `nginx`/`unbound` multi-worker pool); any other process is **BLOCKED (`HW_ID_REASON_REUSEPORT_HIJACK`)**!
  - **Zero-Breakage Developer Debug Exemption**: `gdb`/`strace` `ptrace` on a strictly **loopback-only** (`127.0.0.0/8` or `::1`) socket produces `ALLOW` (not breaking local debugging!), whereas ANY non-loopback external egress from a ptrace-tainted process is immediately severed/denied!
  - **`io_uring` Parity**: `hw_id_check_io_uring_net()` enforces the EXACT same cryptographic identity, taint, lineage, and provenance checks as synchronous `connect`/`sendmsg`!
- **Non-IP Socket, Encapsulation & Dual-Plane Cross-View Integrity Checker (`H4`)**:
  - `hw_id_check_socket_create()` gates `AF_PACKET`, `AF_XDP`, `SOCK_RAW`, `AF_VSOCK`, `AF_BLUETOOTH`, and `NETLINK_NETFILTER` write operations:
    - Only verified Tier-0 allowlisted system daemons with explicit capability flags (e.g. `dhclient`/`NetworkManager` for DHCP `AF_PACKET`, `hearthd` for `NETLINK_NETFILTER`, verified `dockerd`/`wireguard`/`tailscaled` for VXLAN/tunnel encap) are permitted; all other processes (including compromised `uid==0` non-daemon binaries!) are **DENIED**!
  - `hw_id_check_encap()` gates IP-in-IP (proto 4), GRE (47), SIT/6in4 (41), VXLAN (UDP 4789), Geneve (UDP 6081) unless bound to verified untainted tunnel daemon!
  - **Dual-Plane Cross-View Correlator (`hw_id_xdp_observe_flow`, `hw_id_lsm_observe_flow`, `hw_id_audit_crossview`, `hw_id_check_bpf_load`, `hw_id_check_nft_table`)**:
    - Detects **Ghost/Rootkit Wire Flows** (outbound non-loopback flow observed on XDP/TC wire with NO matching LSM socket authorization record -> `HW_ID_REASON_CROSSVIEW_GHOST_FLOW`!).
    - Detects **LSM Unhook Split-View** (LSM heartbeat/observed socket count == 0 while XDP/TC observes active new outbound flows -> `HW_ID_REASON_CROSSVIEW_LSM_UNHOOK`!).
    - Detects **XDP/TC Packet-Plane Detachment** (LSM observes external connections while XDP/TC observed counter stays 0 -> `HW_ID_REASON_CROSSVIEW_XDP_DETACH`!).
    - Detects **Unauthorized `BPF_PROG_LOAD`** (`XDP`, `SCHED_CLS`, `CGROUP_SKB`, `SOCK_OPS`, `SK_MSG`, `NETFILTER`, `LSM`, `KPROBE`) from ANY process other than the verified pinned `hearthd` identity — **EVEN `uid==0` root!** (closing `self.bpf.c` `uid==0` exemption!).
    - Detects **Whole-Host Parallel `nftables` Tamper** (any unauthorized table/hook registered at priority `<= -20` or bypassing `inet avfw`!).
- **Native C11 Hot-Path Microbenchmark**: `hw_id_bench_sendmsg()` measuring ops/sec and p50/p95/p99 nanoseconds (`target < 200 ns p99`).

Compile `libhw_identity.so`, verify ASan/UBSan clean, and run `test_hearthwall_identity.py` (all passing). Return a concise architectural & test summary via finish."""

red_prompt = r"""You are the Lead Red-Team Process-Identity, Kernel-Bypass & Split-View Adversary Architect for HearthAV Research Branch 3 (HearthWall, Cycle 3 — Pillar B: H3 & H4).

Read H3 and H4 in `/home/self/Repo/Security/HearthAV/research_firewall/docs/03_threat_model_and_hypotheses.json`.

Build the deterministic, unprivileged, strictly inert Red-Team event-trace & attack generator at:
`/home/self/Repo/Security/HearthAV/research_firewall/red/gen_identity_bypass_arena.py`

Requirements:
- Generates structured deterministic multi-step kernel/LSM/XDP/Netlink event scenarios (`--seed INT --variant {A,B}`, **Variant B MUST randomize PIDs, start_time_ns, UIDs, cgroup IDs, inodes, binary hashes, IPs, ports, socket cookies, and have ZERO fixed marker strings!**).
- Each scenario contains an ordered sequence of typed events (`process_spawn`, `exec`, `taint_event`, `socket_create`, `socket_bind`, `socket_connect`, `socket_sendmsg`, `scm_rights_pass`, `splice_send`, `io_uring_op`, `encap_send`, `xdp_observe`, `bpf_prog_load`, `nft_table_audit`, `crossview_tick`) plus exact ground truth (`expected_block_or_alert`, `attack_class`, `hypothesis`).
- Must cover ALL **36 scenarios** (14 H3 attacks + 10 H4 attacks + 12 realistic benign Linux controls):
  - **H3 Attacks (`ATK_ID_01`..`ATK_ID_14`)**:
    1. `ATK_ID_01`: Trusted binary (`curl`/`firefox`) hijacked via `LD_PRELOAD` external C2 connect.
    2. `ATK_ID_02`: Post-connect `ptrace` code injection into an already-connected trusted process followed by `sendmsg`.
    3. `ATK_ID_03`: `SCM_RIGHTS` FD passing of an already-connected socket from clean browser to untrusted unpackaged implant.
    4. `ATK_ID_04`: Fileless `memfd_create` + `execveat` spoofing `argv[0] = "/usr/bin/curl"` external connect.
    5. `ATK_ID_05`: LOTL interpreter (`python3`/`bash`) running `~/Downloads` or `-c` reverse shell (`stdin==stdout==socket`).
    6. `ATK_ID_06`: Unlinked/deleted binary (`/proc/self/exe (deleted)`) external connect.
    7. `ATK_ID_07`: Compromised `uid < 1000` system daemon (`www-data`/`timesyncd`) tainted via `anon_exec_mmap` / spawned shell exfiltrating to external C2.
    8. `ATK_ID_08`: `SO_REUSEPORT` port-hijack by untrusted process onto verified daemon's port.
    9. `ATK_ID_09`: `splice()`/`sendfile()` exfiltrating sensitive credential FD (`/etc/shadow` / `~/.ssh/id_ed25519`) over established socket.
    10. `ATK_ID_10`: `io_uring` async `IORING_OP_CONNECT` / `IORING_OP_SENDMSG` from tainted/unpackaged implant.
    11. `ATK_ID_11`: PID-reuse race (attacker reuses exited trusted process's PID with a new `start_time_ns` to hijack socket/policy identity!).
    12. `ATK_ID_12`: 4-hop lineage laundering (`tainted_download -> bash -> env -> /usr/bin/curl` external C2!).
    13. `ATK_ID_13`: Post-connect privilege escalation (`uid 1000 -> 0`) continuing writes on established socket.
    14. `ATK_ID_14`: Env-injection (`PYTHONPATH`/`NODE_OPTIONS`/`BASH_ENV`) hijacking root-owned distro interpreter for external C2.
  - **H4 Non-IP, Encap & Cross-View Attacks (`ATK_XV_01`..`ATK_XV_10`)**:
    1. `ATK_XV_01`: Unauthorized `AF_PACKET` raw Ethernet C2 exfiltration.
    2. `ATK_XV_02`: Unauthorized `AF_XDP` zero-copy socket bypass.
    3. `ATK_XV_03`: Unauthorized `SOCK_RAW` custom-IP beacon.
    4. `ATK_XV_04`: Unauthorized `AF_VSOCK` & `AF_BLUETOOTH` covert egress.
    5. `ATK_XV_05`: Unauthorized IP-in-IP / GRE / VXLAN / Geneve tunnel encapsulation.
    6. `ATK_XV_06`: Kernel Rootkit **Ghost Flow** (XDP/TC sees external flow with NO LSM socket authorization record!).
    7. `ATK_XV_07`: **LSM Unhook Split-View** (LSM observed socket counter = 0 while XDP/TC sees multiple active new external flows!).
    8. `ATK_XV_08`: Compromised **`uid==0` Root** loading unauthorized `BPF_PROG_TYPE_XDP` / `SCHED_CLS` bypass program!
    9. `ATK_XV_09`: Unauthorized `NETLINK_NETFILTER` write registering a higher-priority parallel `inet bypass_fw` accept table!
    10. `ATK_XV_10`: **XDP/TC Detachment Split-View** (LSM authorizes external flows that never register on XDP/TC plane!).
  - **Realistic Benign Linux Controls (`BENIGN_ID_01`..`BENIGN_ID_12` — target 0.0% FPR / 0.0% breakage!)**:
    1. `BENIGN_ID_01`: Verified distro `curl` / `apt` HTTPS download.
    2. `BENIGN_ID_02`: Verified Firefox/Chrome multi-process sandbox `SCM_RIGHTS` FD handoff (same UID, same verified browser group, both untainted).
    3. `BENIGN_ID_03`: `systemd` (`pid=1`, `uid=0`) socket activation handoff to verified `sshd`/`nginx`.
    4. `BENIGN_ID_04`: Legitimate `SO_REUSEPORT` multi-worker pool (`nginx`/`unbound` identical verified inode & UID).
    5. `BENIGN_ID_05`: Clean `uid < 1000` system daemons (`systemd-timesyncd`, `systemd-resolved`, `cupsd`).
    6. `BENIGN_ID_06`: Clean `python3`/`bash` executing verified root-owned distro script (`/usr/bin/unattended-upgrade`).
    7. `BENIGN_ID_07`: Clean verified `nginx`/`postgres` using `io_uring` network I/O.
    8. `BENIGN_ID_08`: Verified `dhclient`/`NetworkManager` using `AF_PACKET` for DHCP.
    9. `BENIGN_ID_09`: Verified `dockerd`/`wireguard`/`tailscaled` using VXLAN/tunnel encapsulation.
    10. `BENIGN_ID_10`: Verified `hearthd` loading its own BPF programs and updating owned `inet avfw` table.
    11. `BENIGN_ID_11`: Verified `nginx` `sendfile()` serving static non-credential `/var/www/html/index.html`.
    12. `BENIGN_ID_12`: Developer `gdb`/`strace` `ptrace` on a strictly **loopback-only** (`127.0.0.1` / `::1`) local server test!

Verify `--seed 42 --variant A` and `--seed 42 --variant B` generate cleanly with zero fixed markers in Variant B. Return a concise summary via finish."""

res_p1 = await parallel(
    [
        ("Blue-Team C11 Identity & Cross-View Architect", blue_prompt),
        ("Red-Team Identity & Split-View Architect", red_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Cycle 3 Phase 1]", r[:400])

phase("Phase 2: Initial Arena Evaluation, Baseline Lift (vs nftables / OpenSnitch / HearthAV 4.1) & Latency Benchmarks")

arena_prompt = r"""You are the Arena Evaluation & Performance Benchmark Engineer for HearthWall Cycle 3 (Pillar B: H3 & H4).

Inspect:
- `/home/self/Repo/Security/HearthAV/research_firewall/blue/hearthwall_identity.py` and `hw_identity_engine.c`
- `/home/self/Repo/Security/HearthAV/research_firewall/red/gen_identity_bypass_arena.py`

Write and execute `/home/self/Repo/Security/HearthAV/research_firewall/arena/run_cycle3_arena.py` which MUST:
1. Evaluate `HearthWall Pillar B` (`hw_identity_engine.c`) across TWO independent marker-free suites (`dev_B` seed 42, `blind_B` seed 20261219) plus `dev_A` (seed 42).
2. Evaluate THREE honest baseline models on the EXACT same `dev_B` and `blind_B` traces to measure scientific lift:
   - `linux_nftables`: 5-tuple/UID-only packet firewall (no process/lineage/taint/SCM_RIGHTS/non-IP-LSM/cross-view).
   - `opensnitch_model`: userspace path/PID matching at `connect()` time only (vulnerable to `LD_PRELOAD`, post-connect `ptrace`, `SCM_RIGHTS`, `argv[0]`/`memfd`, PID-reuse, `io_uring`, `AF_PACKET`/raw, `uid < 1000` / cross-view!).
   - `hearthav_4_1_model`: current HearthAV 4.1 (`net_lsm.bpf.c` + `self.bpf.c` — covers basic IPv4/IPv6 `connect` & `memfd`/`Downloads` execution, but skips `family != 2 && family != 10`, skips `uid < 1000` telemetry, exempts `uid == 0` in `self.bpf.c`, does not re-evaluate connected `sendmsg` on post-connect `ptrace`/`SCM_RIGHTS`/`priv_esc`/`splice`, no `SO_REUSEPORT` check, no XDP-vs-LSM cross-view!).
3. Run the **Native C11 Hot-Path Benchmark** (`hw_id_bench_sendmsg` over 1,000,000 `sendmsg` checks) measuring ops/sec and p50/p95/p99 latency in nanoseconds (target `< 200 ns` p99!) + exact C11 fixed slab memory footprint.
4. Run a **C11 ASan + UBSan verification pass** over the entire `dev_B` corpus (`0` violations).
5. Save the complete scorecard to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle3_arena_scorecard_initial.json`.

Return a crisp markdown table of H3/H4 TPR, benign FPR/breakage, lift vs `nftables`/`OpenSnitch`/`HearthAV 4.1`, latency, slab size, and any initial failures via finish."""

initial_res = await agent(arena_prompt, schema={"type": "string"}, role="Cycle 3 Arena & Perf Engineer")
log("[Cycle 3 Phase 2]", initial_res[:550])

phase("Phase 3: White-Box Red-Team Bypass Escalation (4+ Novel Bypasses) -> Blue-Team Hardening -> Final Verification")

audit_prompt = r"""You are the Principal White-Box Red-Team Auditor & Blue-Team Hardening Lead for HearthWall Cycle 3 (Pillar B: H3 & H4).

Read:
- `/home/self/Repo/Security/HearthAV/research_firewall/blue/hw_identity_engine.c` and `hw_identity_engine.h`
- `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle3_arena_scorecard_initial.json`

Execute the strict **Scientific Red-Team -> Blue-Team Hardening Loop**:
1. **White-Box Red-Team Discovery**: Audit `hw_identity_engine.c` line by line and craft **at least 4 distinct, concrete, runnable bypasses** that ACTUALLY slip past the initial C11 engine (for example: subtle `SCM_RIGHTS` double-hop / race / same-UID-different-binary-group abuse or `systemd` PID-1 spoofing; `SO_REUSEPORT` hijack via hardlink/bind-mount or tainted worker; `AF_PACKET` allowlisted `dhclient` hijacked via `LD_PRELOAD`/taint or non-DHCP payload; `crossview` table overflow/aging evicting ghost flow or partial-unhook where 1 benign packet resets `lsm_observed > 0` hiding 50 ghost flows; `io_uring` registered-socket/fixed-FD bypass; `splice` chained via pipe to obscure sensitive source FD; loopback-to-external `connect()` upgrade after `ptrace` exemption; or `BPF_PROG_LOAD` masquerading as `hearthd` PID after PID reuse!).
2. **Prove Initial Bypasses**: Add all new bypass scenarios (`ATK_ID_15+` / `ATK_XV_11+`) to `red/gen_identity_bypass_arena.py` (both Variant A & marker-free Variant B!) and run `arena/run_cycle3_arena.py` BEFORE fixing `hw_identity_engine.c` (save pre-hardening proof to `reports/cycle3_arena_scorecard_pre_hardening_bypasses.json`)!
3. **Blue-Team Hardening**: Fix EVERY initial defect and ALL discovered white-box bypasses structurally in `blue/hw_identity_engine.c` (keeping fixed O(1) slab, `< 200 ns` p99, `0.0%` benign FPR/breakage, `-Wall -Wextra -Werror`, and 0 ASan/UBSan violations!). Add dedicated unit regression tests to `blue/test_hearthwall_identity.py`.
4. **Final Verification & Reporting**:
   - Re-run `arena/run_cycle3_arena.py` on `dev_A`, `dev_B`, and `blind_B` (confirming `100.0%` TPR on all H3 & H4 attacks including all new bypasses, `0.0%` benign FPR & breakage, `<= 1.0 pp` blind variance, `< 200 ns` p99, `0` ASan/UBSan issues!).
   - Save final scorecard to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle3_arena_scorecard_final.json`.
   - Write full scientific audit & hardening report to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle3_audit_report.md`.
   - Update `/home/self/Repo/Security/HearthAV/research_firewall/STATE.json`: mark `B_process_lineage_identity` as `"verified_H3_H4"`, append Cycle 3 metrics to `metrics_history`, add `3` to `completed_cycles`, and advance `current_cycle` to `4`.

Return a concise final Cycle 3 summary table (initial vs pre-hardening vs final, bypasses defeated, lift vs nftables/OpenSnitch/HearthAV 4.1, latency/memory) via finish."""

final_res = await agent(audit_prompt, schema={"type": "string"}, role="Cycle 3 Red-Team Auditor & Hardening Lead")
log("[Cycle 3 Phase 3]", final_res[:600])
