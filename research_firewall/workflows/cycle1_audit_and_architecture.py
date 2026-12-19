import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV")
RES = BASE / "research_firewall"
for sub in ["docs", "blue", "red", "arena", "reports", "workflows", "blue/ebpf_blueprints"]:
    (RES / sub).mkdir(parents=True, exist_ok=True)

phase("Phase 1: Parallel Deep Codebase Audit & Comparative Linux Firewall Gap Analysis")

audit_prompt = r"""You are the Principal Linux Kernel & Firewall Security Auditor for HearthAV Research Branch 3 (HearthWall).
Thoroughly inspect HearthAV's EXISTING firewall and network enforcement codebase in `/home/self/Repo/Security/HearthAV/HearthAV/core/`:
- `bpf/net_lsm.bpf.c`
- `bpf/net_cgroup_fallback.bpf.c`
- `bpf/sock_kill.bpf.c`
- `bpf/include/hearth_maps.h`, `bpf/include/core_types.h`, `bpf/include/app_permissions.h`, `bpf/include/udp_reporting.h`, `bpf/include/isolation.h`
- `crates/hearth-netlink/src/compile.rs`, `runtime.rs`, `tls.rs`, `network.rs`, `apps.rs`, `diag.rs`
- `crates/hearth-policy/src/lib.rs`, `feed.rs`
- `crates/hearth-dns/src/lib.rs`, `wire.rs`
- `crates/hearth-fusion/src/lib.rs` (check how network events feed fusion)

Write a rigorous, evidence-backed comparative security audit to:
`/home/self/Repo/Security/HearthAV/research_firewall/docs/01_comparative_firewall_audit.md`

It MUST include:
1. **Exact Baseline Inventory of Current HearthAV Firewall (`inet avfw` + `net_lsm.bpf.c` + `hearth-dns` + `hearth-netlink::tls`)** citing exact files, line numbers, hooks, map capacities, and verified strengths (atomic libnftables transactions, rollback timer, protected-range carving, dual-stack, TFO hardening, DHCP hardening, cgroup zones).
2. **Concrete Security Gaps & Attack Surface in Current HearthAV AND Standard Linux Firewalls (`iptables`, `nftables`, `ufw`, `firewalld`, `OpenSnitch`, `Cilium`, `Suricata`)**:
   - Explicitly evaluate 12 concrete adversary & APT classes (Packet/Fragment/TCP-state desync; DoS/conntrack/hash exhaustion; LOTL & trusted-binary hijacking; `SCM_RIGHTS` FD-passing & connected-socket post-taint exfil; `AF_PACKET`/`SOCK_RAW`/`io_uring`/`AF_VSOCK`/tunneling bypass; TLS/JA4/SNI-DNS mismatch & QUIC/HTTP3 blind spot; DoH/DoQ/DNS-tunneling bypass; Zero-feed standalone C2 jittered beaconing & slow-and-low covert exfil; Interactive reverse-shell cadence; LAN/Cloud-metadata/ARP-NDP/Container-bridge lateral movement; Rootkit/eBPF-unhook/nftables split-view tampering; Fire-and-forget UX failure / prompt fatigue / baseline poisoning).
   - Provide a structured **Comparative Capability Matrix** (Markdown table) comparing `ufw/firewalld`, raw `nftables`, `OpenSnitch`, `Current HearthAV 4.1`, and `Target HearthWall` across all 12 axes + CPU/RAM/Latency/Zero-Config UX!
3. **Key Design Constraints for Standalone Linux (Zero Cloud / Zero Org Support)**:
   - Why signature/IP-feed reliance fails against APTs (ephemeral infra, compromised legitimate hosts, CDN/domain-fronting, zero-day C2), and how mathematical/stateful/structural/provenance invariants close that gap locally.

Return a concise 10-line executive summary of the top 6 architectural gaps via finish."""

arch_prompt = r"""You are the Chief Firewall Systems Architect for HearthAV Research Branch 3 (HearthWall).
Inspect `/home/self/Repo/Security/HearthAV/HearthAV/core/bpf/net_lsm.bpf.c`, `/home/self/Repo/Security/HearthAV/HearthAV/core/bpf/include/hearth_maps.h`, and `/home/self/Repo/Security/HearthAV/HearthAV/core/crates/hearth-netlink/src/compile.rs` so your design plugs cleanly into HearthAV's existing unified architecture.

Design the complete, novel, extremely advanced stateful Linux firewall architecture (**HearthWall**) and write the formal specification to:
`/home/self/Repo/Security/HearthAV/research_firewall/docs/02_hearthwall_architecture.md`

Your specification MUST cover all 6 architectural layers in deep engineering detail (exact data structures, memory budgets, state transitions, algorithmic complexity, concurrency model, and fail-safe guarantees):
1. **Multi-Plane Defense-in-Depth Topology (XDP -> TC/Netfilter -> eBPF LSM/sockops -> Lockless Ring -> Autonomous Policy Engine)**:
   - Exact packet-path vs socket-path split, zero-copy fast path (<500 ns per packet), zero userspace blocking on data plane, dual-plane Cross-View invariant checker (detects rootkit unhooking of either XDP/nftables or LSM).
2. **Pillar A — Deterministic Stateful Packet & Anti-Desync Engine (`hw_stateful_core`)**:
   - Full RFC 793 / RFC 5961 / RFC 7323 strict TCP state machine (11 states + PAWS + exact sequence/window bounds + RST challenge validation + TCP segment overlap normalization policy matching Linux host stack semantics!).
   - IPv4/IPv6 fragment reassembly state machine (RFC 5722 / RFC 6946 / RFC 8200 atomic/tiny-frag/overlap rejection + IPv6 extension-header chain depth/loop/routing-header-type-0 blocking).
   - SipHash-2-4 keyed fixed-slab flow table (O(1) bounded memory, e.g., 65,536 flows in <= 16 MiB) with **Priority-Pinned Eviction** (trusted established / high-risk monitored flows cannot be evicted by SYN/UDP floods) + XDP-compatible **Stateless SYN-Cookie** overflow shield!
3. **Pillar B — Zero-Trust Process-Lineage & Cryptographic Socket Identity Binding (`hw_identity_engine`)**:
   - Every socket/flow carries an immutable-while-clean **Cryptographic Identity Tuple**: `(uid, cgroup_id, dev, ino, provenance_tier, binary_sha256_prefix, parent_lineage_hash, interpreter_script_hash, taint_bitmask)`.
   - Taint bits: `TAINT_MEMFD`, `TAINT_LD_PRELOAD`, `TAINT_PTRACE`, `TAINT_UNPACKAGED`, `TAINT_DOWNLOADS_ORIGIN`, `TAINT_FD_PASSED_SCM_RIGHTS`, `TAINT_PRIV_ESC`, `TAINT_RAW_SOCK`, `TAINT_IO_URING_NET`.
   - Continuous stateful re-evaluation on `sendmsg`/`recvmsg` (not just `connect`!) using a per-task/per-socket generation epoch so post-connect injection, `SCM_RIGHTS` FD passing to an untrusted peer, or privilege escalation immediately revokes the flow!
   - Non-IP socket & covert transport coverage: `AF_PACKET`, `SOCK_RAW`, `AF_VSOCK`, `AF_NETLINK` audit, IP-in-IP/GRE/VXLAN/Geneve/SIT/6in4 encapsulation gate, `io_uring` socket-op hook parity.
4. **Pillar C — Zero-Decryption L4/L7 Protocol Coherence & Fingerprinting Engine (`hw_proto_dpi`)**:
   - **TLS ClientHello / ServerHello Stateful Tap**: Full JA4 + JA4S + ALPN + ECH + SNI extraction across split/reordered TCP segments, cross-checked against **(a) Process-Binary Expected TLS Stack Profile** (detecting injected Go/CobaltStrike/Sliver/Python stacks inside trusted binaries!) and **(b) Stateful Wire DNS RRset/TTL Cache** (detecting bare-IP / DNS-bypassing C2 and SNI-vs-DNS mismatch!).
   - **QUIC Initial Unprotection (RFC 9000/9001)**: Real HKDF-SHA256 + AES-128-GCM header & payload unprotection using RFC 9001 v1 (`0x38762cf7...`) and v2 (`0x0dede3de...`) public Initial salts -> extracts exact inner TLS ClientHello SNI/ALPN/JA4Q with **ZERO MITM, ZERO private keys**!
   - **Wire-Level DNS State Machine**: Parses DNS wire responses (A/AAAA/CNAME/HTTPS/SVCB/TXT/NULL), binds `(domain -> IP, TTL)` with strict expiry, detects DNS tunneling (Shannon entropy, label length distribution, NXDOMAIN burst, base32/hex label ratio, TXT/NULL/CNAME payload density), and detects unauthorized DoH/DoQ/DoT resolver bypass!
   - **SSH Banner & KEX (HASSH)** fingerprinting + protocol-on-nonstandard-port detection (e.g. SSH or raw cleartext shell over port 443!).
5. **Pillar D — Standalone Mathematical APT Behavioral C2 & Lateral-Pivot Engine (`hw_apt_behavior`)**:
   - Zero threat-intel feeds required! O(1) bounded circular timing/size ring per `(lineage, dst)` pair.
   - **Jittered C2 Beaconing Detector**: Robust against 0–50% uniform/Gaussian jitter via **Inter-Arrival Time (IAT) Coefficient-of-Variation + Quantized Autocorrelation + Lomb-Scargle / Periodogram Peak-to-Median Ratio + Wald SPRT**!
   - **Slow-and-Low Covert Exfiltration Detector**: Producer/Consumer Byte Ratio (PCR), cumulative upload-to-download asymmetry over sliding multi-timescale windows (1m / 15m / 6h), DNS/ICMP/QUIC-padding covert channel entropy & payload-rate tracking!
   - **Interactive Reverse-Shell Cadence Detector**: Alternating small outbound/inbound PSH frames (1–64B keystroke/echo cadence), TTY burst rhythm, fused with `stdin==stdout==socket` & interpreter lineage!
   - **Lateral Movement & Host-Pivot Guard**: Stateful RFC1918/ULA/link-local/Docker-bridge/Cloud-metadata (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`, `100.100.100.200`) guard, ARP/NDP spoof & Rogue Router Advertisement detector, internal east-west sweep & SMB/SSH/K8s/Docker-API pivot detector!
6. **Pillar E — Fire-and-Forget Autonomous Policy Synthesis & Graduated Non-Intrusive Containment (`hearthwall_autopolicy`)**:
   - Zero popups! **Tier-0 Distro Provenance Capability Envelopes** (automatically classifies installed binaries into 8 safe capability classes: `OFFLINE_APP`, `LOOPBACK_ONLY`, `LAN_SERVICE`, `SYSTEM_UPDATER`, `WEB_BROWSER`, `DEV_TOOL`, `VPN_TUNNEL`, `UNTRUSTED_NEW`).
   - **Anti-Poisoning Conformal Silent Calibration**: Uses Vovk conformal p-values + CUSUM drift caps + provenance gating (never learns baseline from tainted/unpackaged/post-download processes; caps per-epoch baseline drift so a "boiling frog" APT cannot slowly normalize C2!).
   - **Graduated 5-Level Stateful Response (`L0 PASS` -> `L1 TELEMETRY` -> `L2 THROTTLE/TARPIT/PIVOT_BLOCK` -> `L3 SURGICAL_FLOW_SEVER` -> `L4 LINEAGE_CGROUP_FREEZE`)**: Combines multi-pillar evidence via Fisher $\chi^2$ / Wald SPRT / Tier-0 hard invariants (e.g., `TAINT_MEMFD` + outbound C2 or `TAINT_FD_PASSED` + pivot -> immediate `L3`/`L4`, while single weak anomaly -> `L1`/`L2` non-intrusive inspect/throttle = **0.0% accidental user lockout!**).

Return a concise summary of the architecture and key novel innovations via finish."""

red_threat_prompt = r"""You are the Red-Team Director & Scientific Methodology Lead for HearthAV Research Branch 3 (HearthWall).
Define the complete, falsifiable **Adversary Threat Model, Red-Team Attack Taxonomy, and Quantitative Hypotheses Matrix (`H1–H14`)** and save it to:
`/home/self/Repo/Security/HearthAV/research_firewall/docs/03_threat_model_and_hypotheses.json`

The JSON must be clean, valid, deeply structured, and contain:
1. `adversary_tiers`: Tier 1 (opportunistic botnet/worm), Tier 2 (ransomware/e-crime/commodity stealer), Tier 3 (targeted human-operated intrusion / LOTL), Tier 4 (nation-state / AI-assisted APT with white-box knowledge of HearthWall under Kerckhoffs's Principle, zero-day implants, malleable C2, kernel/rootkit attempts, baseline poisoning, and evasion desync).
2. `scientific_methodology`:
   - Blind holdout protocol (Dev Variant A vs Marker-Free Blind Holdout Variant B with independent RNG seeds; <= 1.0 pp variance allowed).
   - Non-intrusiveness & fire-and-forget invariance guarantees (0.0% breakage on realistic benign Linux desktop/dev/server/Docker/WireGuard/Tailscale/Steam/browser/apt workloads; 0 modal popups; bounded CPU & RAM).
   - Red-Team bypass escalation & hardening loop rule (every cycle MUST include an active white-box Red-Team audit crafting >= 3-4 novel bypasses against the freshly built Blue-Team engine, followed by Blue-Team hardening and full regression re-verification).
3. `hypotheses`: Array of 14 formal hypotheses `H1` through `H14`, each with:
   - `id`, `cycle`, `pillar`, `statement`, `null_hypothesis`, `metrics` (exact numeric pass thresholds for TPR, FPR, Breakage Rate, Throughput, Latency, Peak RSS, Fuzz Execs), `red_team_attack_classes`, and `benign_control_workloads`.
4. `baseline_comparison_targets`: Explicit criteria for how HearthWall must demonstrably outperform `nftables`/`ufw`, `OpenSnitch`, and current HearthAV 4.1 across detection lift, evasion resistance, standalone APT resilience, UX friction, and performance.

Validate the JSON parses cleanly with Python `json.load`, and return a crisp summary table of `H1–H14` via finish."""

res_p1 = await parallel(
    [
        ("Principal Firewall Security Auditor", audit_prompt),
        ("Chief HearthWall Systems Architect", arch_prompt),
        ("Red-Team Director & Methodology Lead", red_threat_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Cycle 1 Phase 1]", r[:400])

phase("Phase 2: Cross-Review & Consistency Verification of Cycle 1 Blueprints")

review_prompt = r"""You are the Independent Technical Reviewer for Cycle 1 of HearthAV Research Branch 3 (HearthWall).
Read all three Cycle 1 artifacts in `/home/self/Repo/Security/HearthAV/research_firewall/docs/`:
- `01_comparative_firewall_audit.md`
- `02_hearthwall_architecture.md`
- `03_threat_model_and_hypotheses.json`

Verify:
1. Every architectural component in `02_hearthwall_architecture.md` maps directly to at least one falsifiable hypothesis `H1–H14` in `03_threat_model_and_hypotheses.json` and closes a concrete gap identified in `01_comparative_firewall_audit.md`.
2. All claims about current HearthAV 4.1 are accurate to the actual repo files (no fabricated files or hooks).
3. No unachievable or hand-wavy metrics — every hypothesis has concrete C11/Python/arena verification tests runnable unprivileged in this Linux environment.
4. If you spot any minor gap or mismatch in `03_threat_model_and_hypotheses.json` or `02_hearthwall_architecture.md`, fix it cleanly in place.
5. Write a concise Cycle 1 sign-off report to `/home/self/Repo/Security/HearthAV/research_firewall/reports/cycle1_architecture_review.json` with keys `verdict`, `hypotheses_count`, `gaps_mapped`, `readiness_for_cycle2`, and `notes`, and update `/home/self/Repo/Security/HearthAV/research_firewall/STATE.json` to mark Cycle 1 completed (`completed_cycles: [1]`, `current_cycle: 2`).

Return a concise sign-off summary via finish."""

review_res = await agent(review_prompt, schema={"type": "string"}, role="Independent Architecture Reviewer")
log("[Cycle 1 Phase 2]", review_res[:500])
