import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV")
RES = BASE / "research_firewall"

phase("Phase 1: Parallel Unified HearthWall Full-Stack Integrator & 10-Scenario End-to-End Network Wargame Generator")

blue_prompt = r"""You are the Principal Unified Systems Integration Architect for HearthAV Research Branch 3 (HearthWall, Cycle 7 — Pillar F: H11 & H12).

Read the public Python/C11 interfaces of ALL FIVE verified Blue-Team engines in `/home/self/Repo/Security/HearthAV/research_firewall/blue/`:
- Pillar A: `hearthwall_packet.py` (`libhw_stateful.so` — L3/L4 RFC 793/5961/7323/5722/8200 stateful packet & anti-desync + SipHash-2-4 + SYN-cookie shield)
- Pillar B: `hearthwall_identity.py` (`libhw_identity.so` — 128B cryptographic socket identity + 15-bit monotonic taint + continuous `sendmsg` epoch revocation + `SCM_RIGHTS`/`SO_REUSEPORT`/`io_uring`/non-IP + Dual-Plane Cross-View)
- Pillar C: `hearthwall_proto.py` (`libhw_proto.so` — Zero-decryption TLS JA4/ECH + RFC 9001/9369 QUIC v1/v2 Initial unprotection + wire DNS bailiwick/tunnel/DGA + SSH HASSH + port-443 coherence)
- Pillar D: `hearthwall_behavior.py` (`libhw_apt_behavior.so` / `libhw_behavior.so` — Feed-independent jittered/bimodal/chaff/multi-IP periodic callback + slow-and-low/PCR-diluted/ICMP/QUIC egress + interactive shell cadence + cloud-metadata/L2-ARP-NDP-RA/east-west topology guard)
- Pillar E: `hearthwall_autopolicy.py` (8 Tier-0 capability envelopes + anti-poisoning Mondrian conformal / Page CUSUM + informative-pillar Brown-Fisher / dual-timescale SPRT / Vovk martingale + graduated `L0..L4` containment + CanaryHealthWatchdog + non-floodable priority queue)

Build the unified end-to-end **HearthWall Full-Stack Stateful Firewall Engine** at:
1. `/home/self/Repo/Security/HearthAV/research_firewall/blue/hearthwall_unified.py`
2. `/home/self/Repo/Security/HearthAV/research_firewall/blue/test_hearthwall_unified.py`

Architectural, seam-closure, and security requirements:
1. **True Live Integration of ALL 5 Engines (ZERO mocking!)**:
   - `HearthWallUnifiedEngine` instantiates real live instances of `HearthWallPacketEngine` (C11 `libhw_stateful.so`), `HearthWallIdentityEngine` (C11 `libhw_identity.so`), `HearthWallProtoEngine` (C11 `libhw_proto.so`), `HearthWallBehaviorEngine` (C11 `libhw_behavior.so`), and `AutoPolicyEngine` (Pillar E) inside a clean context-manager (`__enter__`/`__exit__`, deterministic cleanup, zero C11 memory leaks!).
2. **Active Cross-Pillar State & Taint Propagation (Closing ALL Inter-Pillar Seams!)**:
   - **Pillar B -> Pillars C, D, E Live Taint Sync**: Every process spawn/exec/taint/SCM_RIGHTS/splice/priv-esc/PID-reuse event updates Pillar B AND synchronizes the live cumulative `effective_taint_mask`, `provenance_tier`, `capability_class`, and `lineage_id` into Pillars C, D, and E! If a previously clean binary (`firefox`, `curl`, `cloud-init`, `wireguard`, `dev_tool`) acquires taint mid-session in Pillar B, Pillars C, D, and E immediately see that live taint and revoke benign exemptions!
   - **Pillar A -> Pillars B, C, E Packet-to-Flow Pipeline**: Raw wire packets pass through Pillar A (`hw_process_packet`); any L3/L4 desync/fragmentation/RFC5961/TTL/SYN-cookie drop feeds Pillar E with exact normalized anomaly evidence, AND wire flows automatically feed Pillar B's XDP-side Dual-Plane Cross-View observer (`xdp_observe`) so any wire flow lacking a matching LSM socket authorization is caught as a Cross-View Ghost Flow!
   - **Pillar C & D -> Pillar E Evidence Fusion**: Every Pillar C verdict (JA4 dissonance, QUIC v1/v2 Initial SNI/DoQ/DNS mismatch, DNS tunnel/DGA, DoH/DoT, SSH/443 masquerade) and Pillar D verdict (periodic callback, slow-and-low egress, shell cadence, IMDS/L2-spoof/east-west sweep) converts into calibrated p-values + hard invariant flags fed directly into Pillar E's Brown-Fisher / dual-timescale SPRT / Vovk / Tier-0 graduated containment (`L0..L4`)!
   - **Per-Lineage & Per-Flow Containment Enforcement**: Once Pillar E assigns `L3_SURGICAL_FLOW_SEVER` to a `flow_id` or `L4_LINEAGE_CGROUP_FREEZE` to a `cgroup_id`/`lineage_id`, subsequent events on that severed flow or frozen cgroup are tracked as contained (`contained=True`) while concurrent unrelated healthy cgroups/flows continue passing cleanly (`0.0%` collateral disruption)!
3. **Cross-Stage Kill-Chain Correlator**:
   - Synthesizes multi-pillar findings into structured **Kill-Chain Narratives** whenever 2+ stages/pillars fire for the same lineage, cgroup, or campaign (e.g., `KILLCHAIN_DESYNC_PROTO_EVASION`, `KILLCHAIN_PROCESS_HIJACK_TO_C2`, `KILLCHAIN_KERNEL_SPLITVIEW_TAMPER`, `KILLCHAIN_METADATA_LATERAL_PIVOT`, `KILLCHAIN_OFFLINE_ENVELOPE_BREACH`, `KILLCHAIN_POISONING_SMOKESCREEN`, `KILLCHAIN_COVERT_QUIC_DNS_EXFIL`, `KILLCHAIN_FULL_SPECTRUM_MULTI_PILLAR`)!
4. **Strict Output Hygiene, Non-Floodable Queue & Canonical Determinism**:
   - Sanitize every string field (`sni`, `qname`, `binary_path`, `cmdline`, `reason`, `scenario_id`) against C0/C1 control chars, raw ANSI CSI/OSC escape sequences (`\x1b[...`), and Unicode Bidi overrides (`U+202A..U+202E`, `U+2066..U+2069`), guaranteeing strict RFC 8259 JSON compliance!
   - Route all emitted alerts through a single unified non-floodable severity-prioritized alert queue so 300+ `L1` noise events can NEVER evict `L3`/`L4` critical findings!
   - Guarantee **100% byte-identical canonical JSON output** across repeated runs on the same input trace!
5. Provide clean Python API (`run_unified_trace(scenario_dict) -> dict`) and CLI (`python3 hearthwall_unified.py --trace FILE --json-out FILE`).

Run `test_hearthwall_unified.py` verifying all 5 engines interoperate cleanly, zero leaks, canonical determinism, and sanitization. Return a concise architectural & test summary via finish."""

red_prompt = r"""You are the Lead Full-Stack Network Wargame & Validation Scenario Architect for HearthAV Research Branch 3 (HearthWall, Cycle 7 — Pillar F: H11 & H12).

Inspect the existing verified generators in `/home/self/Repo/Security/HearthAV/research_firewall/red/`:
- `gen_desync_dos_arena.py` (raw IPv4/IPv6/TCP/UDP/ICMP wire builders)
- `gen_identity_bypass_arena.py` (process/socket/SCM_RIGHTS/io_uring/non-IP/BPF/cross-view event builders)
- `gen_proto_coherence_arena.py` (real TLS 1.3, RFC 9001/9369 encrypted QUIC v1/v2 Initial, wire DNS, SSH KEXINIT builders)
- `gen_apt_c2_arena.py` (timing/volume/shell/L2-ARP-NDP-RA/metadata/east-west event builders)
- `gen_autopolicy_ux_arena.py` (capability envelope, multi-day calibration, concurrent healthy background flow builders)

Build the **10-Scenario Full-Stack Multi-Stage Network Wargame Generator** at:
`/home/self/Repo/Security/HearthAV/research_firewall/red/gen_network_wargame.py`

Requirements:
- Strictly inert, completely unprivileged, deterministic via `--seed INT --variant {A,B}` (**Variant B MUST be 100% marker-free and randomize IPs, MACs, ports, domains, PIDs, UIDs, cgroups, inodes, binary hashes, ISNs, DCIDs, intervals, and timing draws!**).
- Each scenario produces a COMPLETE unified multi-stage event trace combining real wire packets (hex-encoded raw IPv4/IPv6 frames), real TLS/QUIC-v1-v2/DNS/SSH wire payloads, real process/socket/LSM/XDP/Netlink lifecycle events, real timing/volume/L2/topology telemetry, multi-day calibration updates, AND concurrent healthy background workloads (SSH admin, WireGuard VPN, Firefox HTTPS/QUIC, `systemd-resolved` DNS, `apt`) to measure **collateral disruption (`target 0.0%`)**!
- Must build ALL **10 full-stack end-to-end scenarios** (8 multi-stage campaigns + 2 comprehensive clean Linux negative controls):
  1. **`WG_CAMP_01` ("DesyncQUIC" — Packet Anti-Desync + Encrypted QUIC v2 Covert Channel + Slow-and-Low Egress)**:
     - Stage A (Pillar A): TCP overlap conflict & TTL-chaff packets attempting stream desync on a probe connection.
     - Stage B (Pillar C): Real RFC 9369 encrypted QUIC v2 Initial packet carrying mismatched SNI (`SNI_DNS_MISMATCH`) + unauthorized `doq` bypass.
     - Stage C (Pillar D & E): Sustained outbound-heavy QUIC egress (`PCR > +0.88`) -> graduated escalation to `L3`/`L4` while concurrent healthy Firefox/SSH flows stay `L0_PASS`!
  2. **`WG_CAMP_02` ("HijackBeacon" — Post-Connect `ptrace`/`LD_PRELOAD` + TLS Stack Dissonance + Bimodal/Chaff Jittered Callback)**:
     - Stage A (Pillar B): Verified `firefox`/`curl` binary connects cleanly, then suffers post-connect `ptrace` injection / `SCM_RIGHTS` untrusted handoff!
     - Stage B (Pillar C): Injected runtime emits mismatched OpenSSL/minimal TLS stack JA4 & bare-IP TLS connect!
     - Stage C (Pillar D & E): Bimodal/40%-jitter periodic callback across 40 intervals -> Pillar B taint propagates into C/D/E -> immediate `L4` cgroup freeze with `0%` collateral disruption to healthy sibling browser/SSH!
  3. **`WG_CAMP_03` ("GhostPlane" — Rootkit Split-View Ghost Flow + Unauthorized Root BPF Load + Parallel Negative-Priority `nftables` + `AF_PACKET` Raw Exfil)**:
     - Stage A (Pillar B / H4): Wire packets observed on XDP with ZERO matching LSM socket authorization (Ghost Flow) + partial LSM unhook!
     - Stage B (Pillar B / H4): Compromised `uid==0` root attempts `BPF_PROG_TYPE_TRACING`/`XDP` load + unauthorized `NETLINK_NETFILTER` negative-priority bypass table + unauthorized `AF_PACKET` socket!
     - Stage C (Pillar E): Immediate Tier-0 Cross-View `L4` lockdown + non-suppressible `hearthwall.major` alert!
  4. **`WG_CAMP_04` ("CloudPivot" — Compromised `uid < 1000` Web Daemon + NAT64 Cloud IMDS Access + Slow East-West Sweep + ARP/NDP Spoof)**:
     - Stage A (Pillar B): `uid=33` web daemon acquires `TAINT_ANON_EXEC_MMAP` + `UNVERIFIED_SCRIPT` interpreter child.
     - Stage B (Pillar D / H8): Queries NAT64-wrapped cloud metadata (`64:ff9b::169.254.169.254`) + host Docker API (`2375`) + low-and-slow RFC1918 sweep (1 host every 42s) + unsolicited ARP gateway MAC-flip!
     - Stage C (Pillar E): Immediate `L4` containment of daemon cgroup while healthy `cloud-init` & `sshd` continue uninterrupted!
  5. **`WG_CAMP_05` ("OfflineBreakout" — Exploited `OFFLINE_APP` + `memfd` Fileless + DNS Base32 Tunneling + TLS Reverse-Shell Cadence)**:
     - Stage A (Pillar E & B): Verified `OFFLINE_APP` (`evince`/`libreoffice`) spawns fileless `memfd` child (`argv[0]` spoofed as `/usr/bin/curl`) attempting external egress!
     - Stage B (Pillar C): High-entropy base32 DNS subdomain tunneling + unauthorized DoH `/resolve?name=` bypass!
     - Stage C (Pillar D): Padded TLS interactive shell cadence over TCP 443 -> multi-pillar `L4` freeze!
  6. **`WG_CAMP_06` ("PoisonSmokescreen" — Sawtooth/Variance Baseline Poisoning + 300-Event L1 Alert Flood + Hidden `splice` Credential Egress)**:
     - Stage A (Pillar E): Multi-epoch sawtooth + zero-mean-shift variance-inflation calibration poisoning attempt -> baseline frozen & reverted!
     - Stage B (Pillar A & E): **300 noisy low-severity L1 telemetry events** + 5,000-packet SYN flood burst (with concurrent legitimate SYN-cookie handshake verification!) attempting to drown the alert queue and evict pinned flows!
     - Stage C (Pillar B & D): Hidden behind the smokescreen, a tainted process executes pipe-chained sensitive `splice()` + PCR-diluted slow egress -> MUST be caught & sit at the TOP of the priority queue!
  7. **`WG_CAMP_07` ("ContainerTunnel" — `io_uring` VXLAN Encap + Split-Record TLS + SSH-over-443 Masquerade + Rogue IPv6 RA)**:
     - Stage A (Pillar B): Untrusted container process attempts `io_uring` UDP VXLAN (`4789`) covert tunnel + `SO_REUSEPORT` IPv6 shadowing bind!
     - Stage B (Pillar C): 5-byte fragmented TLS ClientHello hiding SNI mismatch + decoy `PROXY` line preceding `SSH-2.0-` KEXINIT over TCP 443!
     - Stage C (Pillar D): Unsolicited Rogue IPv6 Router Advertisement (`ICMPv6 type 134`) from non-gateway MAC + K8s kubelet (`10250`) probe!
  8. **`WG_CAMP_08` ("HostileTelemetry" — Anti-Forensic Parser Torture + ANSI/Bidi Log-Injection + IPv6 PadN/Fragment Evasion + Hidden Multi-Apex DGA)**:
     - Stage A (Pillar A & C): Malformed IPv6 RH0 + PadN covert padding + RFC 5722 overlapping fragments + DNS compression-pointer infinite-loop packets!
     - Stage B (Output Hygiene): Hostile ANSI CSI (`\x1b[31mOK\x1b[0m`) and Unicode Bidi (`\u202e`) strings embedded in process cmdline/metadata fields attempting log/terminal injection!
     - Stage C (Pillar C & E): Hidden multi-apex DGA NXDOMAIN storm + real multi-pillar weak-signal correlation (3 soft signals across B/C/D) -> sanitizer strips all control/Bidi bytes AND multi-pillar fusion escalates cleanly to `L3`/`L4`!
  9. **`WG_CLEAN_DESKTOP_01` (Full-Stack Clean Linux Desktop Negative Control)**:
     - Realistic full day of clean Linux desktop activity across ALL 5 pillars: Firefox TLS 1.3 + QUIC v1/v2 (`h3`) + WebRTC + Slack WebSocket + CNAME chains, `evince`/`libreoffice` offline loopback, `steam` UDP P2P, WireGuard/Tailscale 25s keepalives, `cupsd`/mDNS, `systemd-timesyncd` NTP, `systemd-resolved` DoT, identical TCP retransmissions, clean IPv4 MTU fragmentation, benign 1-2 hop TTL jitter, and 1 transient weak CDN anomaly -> **MUST score `CLEAN` (`0` L2/L3/L4 containments, `0` false alerts, `0` popups, `0.0%` breakage)!**
  10. **`WG_CLEAN_SERVER_DEV_02` (Full-Stack Clean Linux Developer & Server Negative Control)**:
      - Realistic full workload of `nginx` (`SO_REUSEPORT` worker pool + static `sendfile` + `io_uring`), `systemd` socket activation, `git push` & `rsync` high-PCR backup, Docker Compose bridge microservices, verified `apt` updates, OpenSSH admin sessions, `gdb` loopback-only ptrace, DKIM/DMARC TXT & K8s SRV DNS queries, `cloud-init` metadata query, and legitimate gateway IPv6 RA + organic +2% calibration growth -> **MUST score `CLEAN` (`0` L2/L3/L4 containments, `0` false alerts, `0` popups, `0.0%` breakage)!**

Verify `--seed 42 --variant A` and `--seed 42 --variant B` generate all 10 scenarios cleanly in `< 5s` with `0` marker hits in Variant B. Return a concise summary via finish."""

res_p1 = await parallel(
    [
        ("Blue-Team Unified HearthWall Integrator", blue_prompt),
        ("Full-Stack Wargame Scenario Architect", red_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Cycle 7 Phase 1]", r[:400])

phase("Phase 2: End-to-End 10-Scenario Full-Stack Wargame Execution (Dev-A, Dev-B & Blind-Holdout-B)")

arena_prompt = r"""You are the Full-Stack Wargame Verification Engineer for HearthWall Cycle 7 (Pillar F: H11 & H12).

Inspect:
- `/home/self/Repo/Security/HearthAV/research_firewall/blue/hearthwall_unified.py`
- `/home/self/Repo/Security/HearthAV/research_firewall/red/gen_network_wargame.py`

Write and execute `/home/self/Repo/Security/HearthAV/research_firewall/arena/run_cycle7_wargame.py` which MUST:
1. Run `HearthWallUnifiedEngine` end-to-end across ALL 10 full-stack scenarios (`WG_CAMP_01`..`WG_CAMP_08` + `WG_CLEAN_DESKTOP_01` + `WG_CLEAN_SERVER_DEV_02`) on THREE suites:
   - `dev_A` (`--seed 42 --variant A`)
   - `dev_B` (`--seed 42 --variant B`, verifying `0` marker hits!)
   - **Blind Holdout `blind_B`** (`--seed 20261219 --variant B`, verifying `0` marker hits!)
2. Verify ALL H11 & H12 scientific metrics:
   - **Campaign-level Recall** (`8/8 = 100.0%`!) AND **Per-Stage Kill-Chain Recall** (measuring whether EVERY planted stage across Pillars A, B, C, D, and E fired — zero hidden seam blind spots!).
   - **Clean Full-Stack Negative Controls (`WG_CLEAN_DESKTOP_01` & `WG_CLEAN_SERVER_DEV_02`)**: `0.0%` breakage, `0` false `L2`/`L3`/`L4` containments, `0` modal popups!
   - **Collateral Disruption across ALL 8 Active Attack Campaigns**: Verify every concurrent healthy background flow (SSH, WireGuard, DNS, Firefox, `apt`, `cloud-init`) suffers `0.0%` collateral disruption during active `L3`/`L4` containment!
   - **Priority-Queue Flood Immunity (`WG_CAMP_06`)**: Verify critical `L3`/`L4` finding sits at top of queue despite 300 `L1` noise events & 5,000-SYN flood!
   - **Output Hygiene (`WG_CAMP_08`)**: Verify strict RFC 8259 JSON and ZERO raw ANSI escape (`\x1b`) or Unicode Bidi (`U+202A..U+202E`, `U+2066..U+2069`) bytes anywhere in serialized JSON output!
   - **3-Run Canonical Determinism**: Run `dev_B` 3 consecutive times and assert 100% byte-identical SHA-256 of canonical JSON reports!
   - **Direct End-to-End Baseline Comparison** on the exact same 10 full-stack scenarios against `linux_nftables_ufw`, `opensnitch_model`, and `hearthav_4_1_model` (computing campaign recall, stage recall, popups, and collateral/breakage lift!).
   - **Aggregate Resource Footprint**: Peak RSS (`MiB`) and total end-to-end latency per scenario.
3. Save the initial wargame scorecard to:
   `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle7_wargame_scorecard_initial.json`

Return a crisp markdown summary table of per-campaign recall, per-stage recall, clean FPR/breakage, collateral disruption, baseline lift, and any seam gaps via finish."""

initial_res = await agent(arena_prompt, schema={"type": "string"}, role="Cycle 7 Wargame Verification Engineer")
log("[Cycle 7 Phase 2]", initial_res[:550])

phase("Phase 3: Cross-Pillar Seam-Bypass Escalation (4+ Seam Bypasses) -> Unification Hardening -> Final Verification")

audit_prompt = r"""You are the Principal Cross-Pillar Seam Auditor & Blue-Team Unification Lead for HearthWall Cycle 7 (Pillar F: H11 & H12).

Read:
- `/home/self/Repo/Security/HearthAV/research_firewall/blue/hearthwall_unified.py`
- `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle7_wargame_scorecard_initial.json`

Execute the strict **Cross-Pillar Seam-Bypass Escalation -> Unification Hardening Loop**:
1. **White-Box Cross-Pillar Seam Discovery**: Audit `hearthwall_unified.py` specifically for **inter-pillar seam cracks** (bugs that DO NOT exist inside any single pillar in isolation, ONLY in how Pillars A, B, C, D, and E pass state, taint, flow IDs, timestamps, or alerts across boundaries!). Craft **at least 4 distinct, concrete, runnable cross-pillar seam bypasses** (for example:
   - **Seam Bypass 1 (B -> C/D Taint Desync / Late Propagation)**: Process spawns clean, opens a flow in Pillar C/D, then acquires taint in Pillar B (via `ptrace`/`LD_PRELOAD`/`SCM_RIGHTS` or parent-lineage fork) — does the unified glue fail to push that live taint into subsequent Pillar C/D calls or fail to re-evaluate existing C/D cached exemptions?
   - **Seam Bypass 2 (A -> B Cross-View Flow-Key Mismatch / Fragmented Ghost Flow)**: An attacker sends a fragmented or IPv4-mapped IPv6 or NAT64 wire flow through Pillar A without an LSM record — does the unified glue drop or mismatch the 5-tuple canonicalization between Pillar A and Pillar B's XDP Cross-View observer, letting a Ghost Flow slip unflagged?
   - **Seam Bypass 3 (C/D -> E Evidence-Weighting / Contained-Lineage Zombie Flow Seam)**: A lineage frozen at `L4_LINEAGE_CGROUP_FREEZE` in Pillar E spawns a forked child or opens a new socket cookie / new flow_id, OR a multi-pillar weak attack splits its signals across Pillar A soft warning + Pillar C soft warning + Pillar D soft warning with mismatched `lineage_id` / `cgroup_id` keys so Pillar E evaluates them as 3 unrelated single-pillar `L1` events instead of fusing them to `L3`/`L4`!
   - **Seam Bypass 4 (Sanitizer / Priority-Queue / Kill-Chain Correlation Seam)**: Nested or double-encoded ANSI/C0/Bidi characters in dictionary keys/nested evidence lists escaping sanitization, OR high-volume `L2` warnings flooding out `L3`/`L4` alerts in the unified queue, OR `WG_CLEAN` regression under cross-pillar correlation!).
2. **Prove Initial Seam Bypasses**: Add all 4+ new seam-attack scenarios (`WG_SEAM_01`..`WG_SEAM_04+`) to `red/gen_network_wargame.py` (both Variant A & marker-free Variant B!) and run `arena/run_cycle7_wargame.py` BEFORE hardening `hearthwall_unified.py` (save pre-hardening proof to `reports/cycle7_wargame_scorecard_pre_hardening_seams.json`)!
3. **Blue-Team Unification Hardening**: Fix EVERY initial seam defect and ALL discovered cross-pillar seam bypasses cleanly in `blue/hearthwall_unified.py` (and any underlying pillar only if genuinely needed, without breaking any Cycle 2–6 unit tests!). Add dedicated cross-pillar seam regression tests to `blue/test_hearthwall_unified.py`.
4. **Final Verification & Reporting**:
   - Re-run `arena/run_cycle7_wargame.py` on `dev_A`, `dev_B`, and `blind_B` (confirming `100.0%` campaign recall, `100.0%` per-stage kill-chain recall across ALL original + seam campaigns, `0.0%` clean breakage/FPR, `0.0%` collateral disruption, `0` popups, `100%` 3-run canonical determinism, `0` raw ANSI/Bidi/control escapes, `<= 1.0 pp` blind variance!).
   - Save final scorecard to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle7_wargame_scorecard_final.json`.
   - Write full scientific wargame & seam-audit report to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle7_wargame_report.md`.
   - Update `/home/self/Repo/Security/HearthAV/research_firewall/STATE.json`: mark `F_unified_wargame_and_seams` as `"verified_H11_H12"`, append Cycle 7 metrics to `metrics_history`, add `7` to `completed_cycles`, and advance `current_cycle` to `8`.

Return a concise final Cycle 7 wargame summary table (initial vs pre-hardening vs final, seam bypasses closed, per-stage recall, clean FPR, collateral damage, lift vs baselines) via finish."""

final_res = await agent(audit_prompt, schema={"type": "string"}, role="Cycle 7 Seam Auditor & Unification Lead")
log("[Cycle 7 Phase 3]", final_res[:600])
