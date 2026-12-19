# HearthWall Formal Systems Architecture Specification

- **Document ID:** `HW-ARCH-002`
- **Program:** HearthAV Research Branch 3 — HearthWall: Autonomous APT-Resistant Stateful Linux Firewall
- **Target Kernel:** Linux $\ge$ 6.1 LTS (full feature parity on 6.6+ LTS with CO-RE BTF, `BPF_MAP_TYPE_TASK_STORAGE`, `BPF_MAP_TYPE_SK_STORAGE`, `bpf_sock_destroy`, `lsm/uring_*`)
- **Integration Anchor:** HearthAV Unified Single-ELF eBPF Plane (`plane.bpf.c`, `hearth_maps.h`, `hearth_abi.h`, `net_lsm.bpf.c`, `sock_kill.bpf.c`) and Atomic Netlink Firewall Compiler (`hearth-netlink/src/compile.rs`)
- **Design Mandate:** Deterministic RFC-strict statefulness, zero-trust cryptographic process-to-socket binding, zero-decryption L4/L7 protocol coherence, standalone feed-free APT behavioral detection, and fire-and-forget autonomous containment with **< 500 ns fast-path latency**, **zero userspace data-plane blocking**, and **0.0% accidental user lockout**.

---

## 0. Executive Summary & HearthAV Unified Integration

HearthAV's existing unified firewall v1 establishes a rigorous foundation: a single CO-RE eBPF ELF (`plane.bpf.c`) sharing one map namespace (`hearth_maps.h`), double-buffered lockless `ARRAY_OF_MAPS` policy slots (`active_slot_idx`, `blocklist_v4_outer`, `blocklist_v6_outer`, `outgoing_slots`), `sk_verdict_storage` socket caching (`net_lsm.bpf.c`), surgical `bpf_sock_destroy` iterators (`sock_kill.bpf.c`), and an atomic nftables table (`inet avfw` compiled by `hearth-netlink/src/compile.rs` with `Layout::recognized()` tamper verification and `recovery()`/`local_recovery()` boot safety).

However, stopping nation-state APTs, kernel/userspace evasion techniques, desync attacks, DNS-bypassing/QUIC C2 implants, covert FD-passing/injection chains, and slow-and-low lateral pivots requires elevating HearthAV from a socket-connect + L3/L4 rule filter into a **6-layer, multi-plane autonomous stateful firewall** (**HearthWall**).

### 0.1 HearthAV v1 $\rightarrow$ HearthWall v2 Integration Map

| Existing HearthAV Component | Role in HearthAV v1 | HearthWall v2 Upgrade (Backward-Compatible) |
|---|---|---|
| `core/bpf/plane.bpf.c` | Single ELF linking `sensor`, `gate`, `self`, `net_lsm`, `net_cgroup_fallback`, `sock_kill` | Adds `hw_xdp.bpf.c`, `hw_tc.bpf.c`, `hw_sockops.bpf.c`, `hw_identity.bpf.c` into the same single-ELF / single-map namespace |
| `core/bpf/include/hearth_abi.h` | `struct frame` (128B), `struct proc_lineage` (72B), `enum taints` (6 bits), `struct sk_policy_cache` | Extends `enum taints` to 16-bit bitmask (preserving bits 0–5), adds `struct hw_flow_entry` (192B), `struct hw_sock_identity` (128B), `struct hw_dpi_frame` |
| `core/bpf/include/hearth_maps.h` | `proc_lineage_map` (65,536), `sk_verdict_storage`, `rb_telemetry` (8 MiB), `rb_priority` (2 MiB), double-buffered `outgoing_slots`/`blocklist_*` | Adds `hw_flow_slab` (12 MiB), `hw_frag_slab` (1 MiB), `hw_task_id_storage` (`TASK_STORAGE`), `hw_dns_cache` (LRU), `hw_crossview`, `rb_hw_dpi` (4 MiB), `rb_hw_alert` (2 MiB) |
| `core/bpf/net_lsm.bpf.c` | `lsm/socket_connect`, `socket_sendmsg`, `socket_bind` for `AF_INET`/`AF_INET6` only | Adds `socket_create`, `socket_recvmsg`, `file_receive` (`SCM_RIGHTS`), `socket_setsockopt`, `uring_override_creds`; covers `AF_PACKET`, `SOCK_RAW`, `AF_VSOCK`, `AF_XDP`, `AF_BLUETOOTH`, `AF_NETLINK`; enforces O(1) continuous generation-epoch re-evaluation across all UIDs (including `uid < 1000`) |
| `core/bpf/self.bpf.c` | Protects enrolled BPF objects/daemon/config against `uid != 0`; audits 5 tracing/LSM `BPF_PROG_LOAD` types | Removes blanket `uid == 0` exemption in `armed()` (preserving PID 1 + authenticated daemon/signed break-glass only) and extends `guard_request()` to audit/gate network BPF prog types (`XDP`, `SCHED_CLS`, `CGROUP_SKB`, `SOCK_OPS`, `SK_MSG`, `NETFILTER`) |
| `core/bpf/sock_kill.bpf.c` | `iter/tcp`, `iter/udp` calling `bpf_sock_destroy`, plus `iter/task`, `iter/bpf_prog` | Wired directly into `L3 SURGICAL_FLOW_SEVER` (single 5-tuple/sk kill), `L4 LINEAGE_CGROUP_FREEZE` (cgroup sweep), and Dual-Plane Cross-View `audit_progs` |
| `core/crates/hearth-netlink/src/compile.rs` & `runtime.rs` | `inet avfw` (`HearthAV unified firewall v1`) with `early_threat_drop`, `host_input/output/forward`, `rate_guard`, `recovery`; `Changes::event()` watches `avfw` only | Upgrades marker to `HearthAV unified firewall v2 (HearthWall)`, preserves atomic `refresh()` & `Layout::recognized()`, extends watcher/audit to whole-host nftables tables/hooks (catching parallel higher-priority bypass tables), adds co-enforcement sets for `hw_l2_tarpit`, `hw_pivot_block`, and `NETLINK_NETFILTER` self-defense |

### 0.2 Master System Resource & Performance Budget

| Plane / Subsystem | Memory Budget (Hard Cap) | Time Complexity (Per Event) | Target Latency SLA | Blocking Policy |
|---|---|---|---|---|
| **Plane 0 (XDP)** — Parse, Frag/ExtHdr Pre-Filter, SYN-Cookie, L2 ARP/NDP Guard | 1.5 MiB (per-CPU + ARP/NDP + SYN-cookie state) | $O(1)$ bounded ($\le 6$ ext hdrs) | **120 – 220 ns** | Zero blocking |
| **Plane 1 (TC + `hw_stateful_core`)** — 65,536-flow SipHash-2-4 Slab, RFC 793/5961/7323 FSM, Overlap Hash Check, EDT Shaping | **13.5 MiB** (12.0 MiB flow slab + 1.0 MiB frag slab + 0.5 MiB aux) | $O(1)$ (4-way set-associative) | **190 – 340 ns** | Zero blocking |
| **Plane 2 (eBPF LSM + `sock_ops` + `hw_identity_engine`)** — Cryptographic Identity Binding & Continuous `sendmsg`/`recvmsg` Check | **4.0 MiB** (dynamic `SK_STORAGE` / `TASK_STORAGE` + lineage cache) | $O(1)$ (2 lookups, 4 cmp) | **35 – 95 ns** | Synchronous `-EPERM` only; zero userspace wait |
| **Plane 3 (Lockless Ring Transport)** — `rb_hw_dpi` (4 MiB) + `rb_hw_alert` (2 MiB) + existing `rb_telemetry`/`rb_priority` (10 MiB) | **6.0 MiB** incremental (16.0 MiB total rings) | $O(1)$ lockless MPSC reserve | **45 – 80 ns** | Drop-and-count on full; never stalls packet/socket |
| **Plane 4 (Userspace Rust Async Engine)** — `hw_proto_dpi` (TLS/QUIC/DNS/SSH) + `hw_apt_behavior` (8,192 beacon rings) + `hearthwall_autopolicy` | **48.0 MiB** RSS hard cap (8 MiB rings + 16 MiB DPI reasm + 12 MiB DNS/JA4 DB + 12 MiB policy/conformal) | $O(1)$ per packet tap; $O(N \log N)$ async window ($N=64$) | **12 – 180 $\mu$s** async | Strictly off data plane |
| **Total Kernel Footprint (Incremental)** | **25.0 MiB** (Flow+Frag $\le 15.0$ MiB) | **Strict $O(1)$ fast path** | **< 500 ns packet fast path** | **Zero userspace blocking** |

---

## 1. Multi-Plane Defense-in-Depth Topology

### 1.1 Architectural Overview

HearthWall strictly decouples **synchronous in-kernel enforcement** (Planes 0–2) from **asynchronous protocol analytics, behavioral inference, and autonomous policy synthesis** (Plane 4), bridged exclusively by lockless ring buffers (Plane 3) and atomic double-buffered kernel maps.

```mermaid
flowchart TD
    NIC["NIC / Virtual Interface"] --> P0

    subgraph KernelDataPlane["Synchronous In-Kernel Data Plane (< 500 ns Fast Path, Zero Userspace Wait)"]
        P0["Plane 0: XDP (SEC('xdp'))\nStateless Drops | Frag/IPv6 ExtHdr Gate | ARP/NDP/RA Guard\nStateless SipHash SYN-Cookie Shield | Metadata Stamp"]
        P1["Plane 1: TC Ingress/Egress (SEC('tc')) + nftables 'inet avfw'\nhw_stateful_core: 65,536-Flow 4-Way Slab | RFC 793/5961/7323 FSM\nLinux-Coherent Overlap Check | Encap Gate | L2 EDT Tarpit | Zero-Copy Tap"]
        P2["Plane 2: eBPF LSM + sock_ops + cgroup + iter/tcp|udp\nhw_identity_engine: Cryptographic Socket Identity | 9-Bit Taint Propagation\nContinuous sendmsg/recvmsg Gen-Epoch Check | Non-IP & io_uring Parity | bpf_sock_destroy"]
        P0 -- "XDP_PASS + hw_xdp_meta\n(bpf_xdp_adjust_meta)" --> P1
        P1 <-- "Flow <-> Socket Correlation\n(skb->sk / bpf_sk_lookup + sk_storage)" --> P2
    end

    CV["Dual-Plane Cross-View Invariant Checker\n(OBSERVED_* bitmask + Flow/Socket Parity + iter/bpf_prog + nft Layout::recognized)"]
    P0 -. "Counter + Heartbeat" .-> CV
    P1 -. "Counter + Heartbeat" .-> CV
    P2 -. "Counter + Heartbeat" .-> CV

    subgraph Plane3["Plane 3: Lockless MPSC Ring Transport"]
        R1["rb_hw_dpi (4 MiB)\nTLS/QUIC/DNS/SSH Header Tap"]
        R2["rb_hw_alert (2 MiB)\nTaint / Desync / Pivot / CrossView Alerts"]
    end

    P1 -- "Zero-Copy bpf_ringbuf_reserve" --> R1
    P1 -- "Hard Invariant Violation" --> R2
    P2 -- "Identity / Taint / Non-IP Events" --> R2

    subgraph Plane4["Plane 4: Userspace Rust Autonomous Engine (Async, Non-Blocking)"]
        DPI["Pillar C: hw_proto_dpi\nTLS JA4/JA4S/ECH | QUIC v1/v2 Initial Unprotect\nWire DNS RRset/TTL & Tunnel | SSH HASSH"]
        APT["Pillar D: hw_apt_behavior\n64-Slot Beacon Ring (CV/ACF/Lomb-Scargle/SPRT)\nPCR Exfil (1m/15m/6h) | Shell Cadence | Pivot Guard"]
        POL["Pillar E: hearthwall_autopolicy\nTier-0 Capability Envelopes | Conformal + CUSUM\nFisher Chi2 + SPRT + Tier-0 Invariants -> L0..L4"]
        DPI --> POL
        APT --> POL
        DPI -- "DNS RRset/TTL + SNI-Match" --> APT
    end

    R1 --> DPI
    R2 --> POL
    R2 --> APT
    CV --> POL

    POL -- "Atomic Double-Buffered ARRAY_OF_MAPS Flip\nglobal_policy_epoch++ | sk_storage Revoke\niter bpf_sock_destroy | cgroup.freeze | nft refresh()" --> KernelDataPlane
```

### 1.2 Exact Packet-Path vs. Socket-Path Split & Correlation

A fundamental weakness of legacy Linux firewalls is the **semantic gap**: packet filters (`nftables`/XDP/TC) see raw L2–L4 headers and fragmentation anomalies but lack reliable process lineage, while LSM hooks see process credentials and file descriptors but miss raw wire framing, TCP sequence evasion, IPv6 extension header abuse, ARP/NDP spoofing, and QUIC/TLS handshakes. HearthWall fuses both views deterministically:

1. **Packet Path (`XDP` $\rightarrow$ `TC Ingress/Egress` $\rightarrow$ `nftables inet avfw`):**
   - **XDP (`SEC("xdp")`)** owns line-rate wire hygiene before `sk_buff` allocation: Ethernet/VLAN/ARP/NDP/RA validation, IPv4/IPv6 fragment & extension header policing, stateless SYN-cookie generation/verification under flood pressure, and `bpf_xdp_adjust_meta(ctx, -sizeof(struct hw_xdp_meta))` to pass pre-parsed L3/L4 offsets, SipHash-2-4 5-tuple hash, and anomaly flags to TC without re-parsing.
   - **TC (`SEC("tc/ingress")` and `SEC("tc/egress")`)** owns the deterministic stateful flow table (`hw_flow_slab`), RFC 793/5961/7323 TCP sequence/window/PAWS validation, Linux-coherent overlap conflict detection, encapsulation gating, `L2` Earliest Departure Time (EDT) egress pacing (`skb->tstamp`), and zero-copy payload prefix tapping (`bpf_skb_load_bytes` into `rb_hw_dpi`, capped at the first 1,460 B per handshake packet and first 16 KiB per flow).
   - **Netfilter (`inet avfw`, `compile.rs` v2)** serves as an independent kernel co-enforcement layer (`early_threat_drop` at priority `-20`, `host_input`/`host_output`/`host_forward` at priority `10`) preserving HearthAV's atomic `refresh()`, boot-time `recovery()`/`local_recovery()`, and defense-in-depth if an interface lacks native XDP driver support.

2. **Socket Path (`eBPF LSM` + `sock_ops` + `cgroup/sock*`):**
   - **LSM Hooks** (`socket_create`, `socket_bind`, `socket_connect`, `socket_sendmsg`, `socket_recvmsg`, `file_receive`, `socket_setsockopt`, `task_fix_setuid`, `bprm_committed_creds`, `ptrace_access_check`, `uring_override_creds`) bind every `struct sock` to an immutable-while-clean `struct hw_sock_identity` in `BPF_MAP_TYPE_SK_STORAGE`.
   - **`sock_ops` (`SEC("sockops")`)** hooks `BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB`, `BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB`, `BPF_SOCK_OPS_STATE_CB`, and `BPF_SOCK_OPS_RETRANS_CB` to record exact kernel RTT (`srtt_us`), congestion/retransmit anomalies, and TCP state parity directly into `sk_storage` and the corresponding `hw_flow_entry`.

3. **Zero-Copy Bidirectional Correlation:**
   - **Egress (TC Egress):** `skb->sk` is directly available for locally generated traffic; TC reads `bpf_sk_storage_get(&hw_sk_id_storage, skb->sk, 0, 0)` in $O(1)$ and stamps `flow->lineage_hash`, `flow->cgroup_id`, `flow->taint_mask`, `flow->cap_class`, and `flow->resp_level` into the `hw_flow_entry`.
   - **Ingress (TC Ingress):** On initial SYN/UDP/QUIC delivery or unbound flow, TC uses `bpf_sk_lookup_tcp()` / `bpf_sk_lookup_udp()` (or matches the already-stamped 5-tuple in `hw_flow_slab`) to bind the inbound flow to the owning socket's `hw_sock_identity` without copying packet buffers.

### 1.3 Zero-Copy Fast-Path Latency Budget (< 500 ns per Packet)

For an established TCP/UDP/QUIC packet on the steady-state fast path (no new flow allocation, no DPI handshake tap needed):

| Stage | Operations | Cache Behavior | Latency (x86_64 3.5 GHz / ARM64) |
|---|---|---|---|
| 1. XDP Header Parse & Meta Write | Bounds-checked L2/L3/L4 parse, L2 ARP/NDP check, write 32B `hw_xdp_meta` | L1 hit (packet head) | 45 ns |
| 2. SipHash-2-4 5-Tuple Hash | Keyed SipHash-2-4 over canonicalized 40B 5-tuple (`v4` mapped to canonical form) | Registers only (no RAM) | 28 ns |
| 3. 4-Way Slab Bucket Lookup | Single 12-cacheline bucket fetch (4 × 192B), tag-compare 4 × 64-bit hashes | 1–2 L1/L2 lines | 42 ns |
| 4. RFC 793/5961/7323 FSM Update | Window/Seq/PAWS bounds check, state transition, atomic byte/pkt counters | Same L1 line as entry | 48 ns |
| 5. Policy Epoch & `resp_level` Check | Read `global_policy_epoch` (read-mostly L1) + `flow->resp_level` (`L0`–`L4`) | L1 hit | 22 ns |
| 6. Return Verdict (`XDP_PASS`/`TC_ACT_OK`) | Optional EDT `skb->tstamp` write if `L2`, else immediate return | Registers | 15 ns |
| **Total Steady-State Fast Path** | **Zero heap allocs, zero locks, zero userspace transitions** | **$\le 3$ cache lines** | **200 ns typical / 340 ns P99 (< 500 ns SLA)** |

### 1.4 Zero Userspace Blocking Invariant

HearthWall enforces a **hard real-time data-plane non-blocking invariant**:
- **Forbidden Mechanisms:** `NFQUEUE`, `NFNETLINK_QUEUE`, synchronous `fanotify`-style network upcalls, or blocking mutexes shared between kernel and userspace are **strictly prohibited**.
- **Enforcement Contract:** Every packet/socket verdict is decided synchronously in kernel space from in-kernel state (`hw_flow_slab`, `hw_sk_id_storage`, `blocklist_v4/v6_outer`, `outgoing_slots`, `quarantine_cgroup_map`, `quarantine_lineage_map`, `hw_dns_cache`).
- **Async Feedback Contract:** Plane 4 (Rust userspace) consumes `rb_hw_dpi` and `rb_hw_alert` asynchronously, updates shadow policy maps in the inactive slot (`1 - active_slot_idx`), atomically flips `active_slot_idx`, and increments `global_policy_epoch` with release semantics. If the userspace daemon stalls or crashes, the data plane continues enforcing the last consistent snapshot indefinitely at line rate.

### 1.5 Dual-Plane Cross-View Invariant Checker (Anti-Rootkit Unhook Detection)

Sophisticated kernel rootkits attempt to blind a firewall by detaching XDP/TC hooks, flushing `inet avfw` nftables chains, or detaching eBPF LSM trampolines while leaving the other plane untouched to avoid user-visible outages. HearthWall defeats single-plane unhooking via a **Cryptographic Cross-View Invariant Checker**:

```c
#define OBSERVED_SOCK     (1U << 2) /* Existing hearth_abi.h bit */
#define OBSERVED_XDP      (1U << 3)
#define OBSERVED_TC_IN    (1U << 4)
#define OBSERVED_TC_OUT   (1U << 5)
#define OBSERVED_SOCKOPS  (1U << 6)
#define OBSERVED_LSM_SEND (1U << 7)

struct hw_crossview_counters {
    __u64 xdp_rx_pkts;
    __u64 tc_rx_pkts;
    __u64 tc_tx_pkts;
    __u64 tc_tx_unstamped_local;   /* Local egress skb missing LSM hw_sock_identity! */
    __u64 lsm_connect_ok;
    __u64 lsm_sendmsg_ok;
    __u64 sockops_established;
    __u64 lsm_flows_unseen_at_tc;  /* Established LSM sockets with 0 TC packets */
    __u64 last_xdp_ns;
    __u64 last_tc_ns;
    __u64 last_lsm_ns;
}; /* Per-CPU ARRAY map: hw_crossview_cpu (1 entry/CPU, lockless increment) */
```

**Four Cross-View Invariants (verified every 2 seconds by Plane 4 + in-kernel fast flag):**
1. **LSM-Unhook Invariant (Packet Plane $\rightarrow$ Socket Plane):** On TC egress, every locally originated `skb->sk` (`AF_INET`/`AF_INET6`) MUST carry a valid `hw_sock_identity` with `magic == HW_SK_MAGIC` stamped by `lsm/socket_create` / `connect` / `sendmsg`. If `tc_tx_unstamped_local > 0` for non-kernel-internal sockets (excluding `sk_uid == 0` kernel-created NFS/RPC sockets explicitly tracked), **LSM unhooking is proved immediately**.
2. **TC/XDP-Unhook Invariant (Socket Plane $\rightarrow$ Packet Plane):** On `sock_ops` (`TCP_ESTABLISHED`) and `lsm/socket_sendmsg` for external (non-loopback) destinations, HearthWall checks `hw_flow_slab` for the matching 5-tuple's `tc_seen_epoch`. If $\ge 3$ distinct external flows complete `lsm_sendmsg_ok` and `sockops_established` while `tc_tx_pkts` and `xdp_rx_pkts` remain static (`delta == 0` over 2 s), **XDP/TC detachment is proved**.
3. **BPF Program Inventory & Non-Root-Exempt Self-Defense Invariant:** Plane 4 runs `sock_kill.bpf.c`'s `iter/bpf_prog` (`audit_progs`) every 2 s and asserts that every pinned HearthWall `prog_id` (XDP, TC ingress/egress, LSM hooks, `sock_ops`) is still loaded and attached (`bpf_link` FD + `prog_id` match) and that no unauthorized foreign `XDP`, `SCHED_CLS` (TC), `CGROUP_SKB`, `SOCK_OPS`, `SK_MSG`, or `NETFILTER` BPF program has been attached. In tandem, `self.bpf.c`'s `armed()` removes the blanket `uid == 0` exemption (retaining only PID 1, `matches_daemon()`, and signed break-glass recovery) while `guard_request()` audits/gates all network BPF program types.
4. **Whole-Host Netfilter Integrity Invariant:** Plane 4 audits `inet avfw` via netlink dump against `Layout::recognized()` (`compile.rs`) **and** enumerates all active nftables tables/base-chains across `inet`, `ip`, `ip6`, `bridge`, and `netdev` families (extending `runtime.rs::Changes::event()` beyond `avfw` alone) to detect higher-priority parallel bypass tables (e.g., `priority -300` `accept`/`notrack` chains), paired with `NETLINK_NETFILTER` write alerts from `hw_identity_engine`.

**Tamper Response:** Any Cross-View invariant violation emits a critical `HW_ALERT_ROOTKIT_UNHOOK` to `rb_hw_alert`, locks `self_protect_cfg` into fail-closed mode, forces atomic reload of `inet avfw` (`compile.rs`), and escalates to `L4` host-integrity lockdown alerting.

---

## 2. Pillar A — Deterministic Stateful Packet & Anti-Desync Engine (`hw_stateful_core`)

### 2.1 Strict RFC 793 / RFC 5961 / RFC 7323 TCP State Machine

`hw_stateful_core` implements an independent, deterministic 11-state TCP automaton (plus virtual `SYN_COOKIE_PENDING`) that refuses invalid flag combinations, enforces RFC 7323 window scaling and PAWS, mitigates RFC 5961 blind in-window attacks, and mirrors Linux's exact reassembly semantics.

#### 2.1.1 State Encoding & Transitions

```mermaid
stateDiagram-v2
    [*] --> CLOSED
    CLOSED --> SYN_SENT: Outbound SYN (capture wscale, TSval)
    CLOSED --> SYN_COOKIE_PENDING: Inbound SYN under flood (XDP_TX cookie)
    CLOSED --> SYN_RECEIVED: Inbound SYN (normal mode)
    SYN_COOKIE_PENDING --> ESTABLISHED: Validated Cookie ACK (alloc slab entry)
    SYN_SENT --> SYN_RECEIVED: Simultaneous SYN
    SYN_SENT --> ESTABLISHED: Valid SYN+ACK (seq/ack/wscale)
    SYN_RECEIVED --> ESTABLISHED: Valid ACK (ack == SND.NXT)
    ESTABLISHED --> FIN_WAIT_1: Local FIN
    ESTABLISHED --> CLOSE_WAIT: Remote FIN
    FIN_WAIT_1 --> FIN_WAIT_2: ACK of Local FIN
    FIN_WAIT_1 --> CLOSING: Remote FIN (simultaneous)
    FIN_WAIT_1 --> TIME_WAIT: Remote FIN+ACK
    FIN_WAIT_2 --> TIME_WAIT: Remote FIN
    CLOSING --> TIME_WAIT: ACK of Local FIN
    CLOSE_WAIT --> LAST_ACK: Local FIN
    LAST_ACK --> CLOSED: ACK of Local FIN
    TIME_WAIT --> CLOSED: 2*MSL (60s bounded timer)
    ESTABLISHED --> CLOSED: Exact-Match RST (RFC 5961: SEG.SEQ == RCV.NXT)
```

#### 2.1.2 Mandatory Flag, Sequence, Window, PAWS & RFC 5961 Rules

1. **Illegal Flag Drop Matrix (Stateless XDP + Stateful TC):**
   - Drop immediately: `flags == 0` (Null scan), `SYN|FIN`, `SYN|RST`, `FIN|RST`, `FIN` without `ACK`, `URG` without `ACK`, `PSH` without `ACK` (on non-SYN), `FIN|PSH|URG` without `ACK` (Xmas scan), and `SYN` with non-zero payload unless TFO (`TCP_FASTOPEN` option `kind=34`) is explicitly permitted for the capability class.
2. **RFC 7323 Window Scaling & PAWS:**
   - Capture `snd_wscale` / `rcv_wscale` ($\in [0, 14]$, clamped at 14 per RFC 7323 §2.3) **exclusively** on `SYN` and `SYN+ACK` packets. Ignore Window Scale options on all subsequent segments.
   - Maintain per-direction `ts_recent` (`__u32`) and `ts_last_seen_sec` (`__u32`). For every non-RST segment carrying a TCP Timestamp option (`kind=8, len=10`):
     - Verify `(__s32)(SEG.TSval - peer.ts_recent) >= 0` (modular 32-bit signed comparison).
     - Exception: if `(now_sec - peer.ts_last_seen_sec) > 24 * 86400` (24-day idle PAWS wraparound per RFC 7323 §5.5), refresh `ts_recent`.
     - Otherwise, drop stale-timestamp segments as wrapped/injected (`HW_DROP_PAWS_FAIL`).
3. **Exact Sequence & Receive Window Bounds:**
   - Effective receive window: $W_{\text{eff}} = \text{th->window} \ll \text{wscale}$.
   - Segment length: $\text{SEG.LEN} = \text{payload\_len} + (\text{SYN} ? 1 : 0) + (\text{FIN} ? 1 : 0)$.
   - Acceptability condition (RFC 793 §3.3):
     $$\text{seq\_geq}(\text{SEG.SEQ} + \max(0, \text{SEG.LEN}-1),\; \text{RCV.NXT}) \;\land\; \text{seq\_lt}(\text{SEG.SEQ},\; \text{RCV.NXT} + W_{\text{eff}})$$
     (Zero-length ACK probes with `SEG.SEQ == RCV.NXT` are permitted when $W_{\text{eff}} == 0$.)
4. **RFC 5961 Blind In-Window Attack Mitigation:**
   - **Blind RST (§3.2):**
     - If `SEG.SEQ == RCV.NXT`: valid RST $\rightarrow$ transition to `CLOSED` (reap flow after 2 s grace).
     - If `SEG.SEQ` is in-window (`RCV.NXT < SEG.SEQ < RCV.NXT + W_eff`): **DO NOT tear down flow!** Pass/trigger a rate-limited **Challenge ACK** (max 1 per flow per 100 ms, capped at 100/s host-wide) and increment `flow->challenge_ack_cnt`. Repeated in-window non-exact RSTs flag `HW_ALERT_BLIND_RST_ATTACK`.
     - If `SEG.SEQ` is out-of-window: silent drop.
   - **Blind SYN (§4.2):** An in-window `SYN` received in `ESTABLISHED` / `FIN_WAIT_*` / `CLOSE_WAIT` / `LAST_ACK` / `CLOSING` is **never** allowed to reset state; drop or emit Challenge ACK.
   - **Blind Data Injection (§5.2):** Enforce tight ACK acceptability window:
     $$\text{SND.UNA} - \text{MAX.SND.WND} \le \text{SEG.ACK} \le \text{SND.NXT}$$
     where $\text{MAX.SND.WND}$ is the maximum window ever advertised by the peer (bounded $\le 2^{30}-1$). Out-of-bounds ACKs fail validation and trigger Challenge ACK accounting.

#### 2.1.3 TCP Segment Overlap Normalization Policy (Linux Host Stack Parity)

Classic IDS/firewall evasion (Ptacek & Newsham, Novak, Shankar & Paxson) exploits ambiguities when an attacker sends two overlapping TCP segments with **different payloads** (e.g., benign SNI in segment 1, malicious C2 payload in overlapping segment 2) hoping the firewall picks "last-seen-wins" while the Linux kernel picks "first-seen-wins" (or vice versa).

**Exact Linux Host Stack Semantics (`net/ipv4/tcp_input.c`):**
- In Linux's `tcp_data_queue()` and `tcp_try_coalesce()`:
  1. **Already-ACKed / In-Order Prefix Overlap (`SEG.SEQ < RCV.NXT`):** Linux invokes `tcp_trim_head()`, discarding bytes in `[SEG.SEQ, RCV.NXT)` and keeping only new bytes starting at `RCV.NXT`. **First-received in-order data always wins.**
  2. **Out-of-Order Queue Overlap (`out_of_order_queue` RB-tree):** When an incoming out-of-order segment `[seq, end_seq)` overlaps an existing buffered segment `[old_seq, old_end_seq)`:
     - If `seq >= old_seq && end_seq <= old_end_seq` (subset): Linux drops the newly arrived duplicate completely.
     - If `seq < old_seq && end_seq > old_end_seq` (superset): Linux preserves existing segments or trims; specifically, bytes already present in earlier-queued `old` are retained when coalesced left/right.

**HearthWall Dual-Defense Overlap Policy (`hw_reasm_buf`):**
1. **Exact Linux-Coherent Reassembly Mirror:** For the first 16 KiB of every TCP stream (covering TLS/SSH/HTTP/DNS-over-TCP handshakes), `hw_stateful_core` / `hw_proto_dpi` implements **strict first-seen-wins** byte retention matching Linux `tcp_data_queue`.
2. **Active Cryptographic Overlap-Conflict Detection (Anti-Desync Trap):**
   - For every flow in handshake/inspection state (`bytes_inspected < 16384`), HearthWall tracks the last 4 segment intervals `(seq, len, siphash64_payload)` inside the flow's reassembly descriptor.
   - Whenever a retransmission or out-of-order segment overlaps a previously observed byte range $[s, e)$:
     - **Case 1 (Benign Retransmission):** $\text{SipHash}_{k}(\text{new}[s..e]) == \text{SipHash}_{k}(\text{old}[s..e])$. Segment is normal loss recovery $\rightarrow$ pass.
     - **Case 2 (Malicious Desync Evasion):** $\text{SipHash}_{k}(\text{new}[s..e]) \ne \text{SipHash}_{k}(\text{old}[s..e])$. Two segments claimed different bytes for the exact same TCP sequence numbers — impossible in RFC-compliant stacks! **Action:** Immediate packet `TC_ACT_SHOT` drop + set `HW_FLAG_DESYNC_EVASION` + emit high-priority `rb_hw_alert` (Tier-0 Hard Invariant $\rightarrow$ immediate `L2`/`L3` sever).

### 2.2 IPv4/IPv6 Fragment Reassembly & Extension-Header State Machine

#### 2.2.1 Strict RFC Compliance Matrix

| Attack Vector | RFC Standard | HearthWall Kernel Policy (XDP + TC) |
|---|---|---|
| Overlapping IPv6 fragments | **RFC 5722** | Unconditional `XDP_DROP` of the entire fragment train + invalidate `hw_frag_entry` |
| IPv6 Atomic Fragments (`frag_off == 0 && M == 0`) | **RFC 6946** | Process in complete isolation; **never** look up or insert into `hw_frag_slab` (prevents atomic-frag injection collision) |
| Incomplete L4 header in first fragment | **RFC 8200 §4.5 / RFC 7112** | First fragment (`offset == 0`) MUST contain entire IPv6 extension header chain + full L4 header ($\ge 20$B TCP / $8$B UDP / $8$B ICMPv6); otherwise `XDP_DROP` |
| Tiny fragments & IPv4 `offset == 1` (8-byte TCP flags overwrite) | **RFC 1858 / RFC 3128** | Reject IPv4 non-final fragments with payload $< 60$B (or total $< 68$B), reject IPv4 `frag_off == 1`, reject IPv6 non-final fragments with payload $< 1232$B (MTU 1280 floor) |
| Overlapping IPv4 fragments | **RFC 1858 / Linux `ip_frag`** | Drop **all** overlapping IPv4 fragments unconditionally (`start < prev_end`) rather than attempting ambiguous reassembly |
| IPv6 Routing Header Type 0 (RH0) | **RFC 5095** | Unconditional `XDP_DROP` on Routing Header `routing_type == 0` (and deprecated/unassigned types except explicitly authorized SRv6 if configured) |
| IPv6 Extension Header Chain Abuse / Loops | **RFC 8200 §4.1** | Verifier-bounded walk `MAX_EXT_HDRS = 6`. Enforce canonical order via `seen_mask` bitfield (Hop-by-Hop $\rightarrow$ DestOpt1 $\rightarrow$ Routing $\rightarrow$ Fragment $\rightarrow$ Auth/ESP $\rightarrow$ DestOpt2). Drop duplicate headers (except DestOpt once pre/post Routing), drop chain $> 6$, drop `Pad1`/`PadN` padding $> 7$ consecutive bytes (covert channel / CPU DoS) |

#### 2.2.2 Fixed-Slab Bounded Fragment Table (`hw_frag_slab`)

```c
#define HW_FRAG_SLOTS       4096U
#define HW_FRAG_TTL_NS      2000000000ULL /* Strict 2-second reassembly deadline */
#define HW_FRAG_MAX_PER_SRC 16U           /* Per-source quota vs Teardrop/Rose flood */

struct hw_frag_key {
    __u8  src_ip[16];
    __u8  dst_ip[16];
    __u32 frag_id;        /* 16-bit IPv4 ID zero-extended, or 32-bit IPv6 Frag ID */
    __u8  family;         /* AF_INET=2, AF_INET6=10 */
    __u8  l4_proto;
    __u16 pad;
}; /* 40 bytes */

struct hw_frag_entry {
    struct hw_frag_key key;
    __u64 first_seen_ns;
    __u32 total_len;      /* Known once M==0 final fragment arrives */
    __u32 bytes_rcvd;
    __u16 sport;          /* Cached from verified offset-0 first fragment */
    __u16 dport;
    __u16 frag_count;     /* Hard cap: max 32 fragments per datagram */
    __u8  state;          /* 0=EMPTY, 1=ACTIVE, 2=POISONED_OVERLAP */
    __u8  flags;          /* BIT0=HAS_FIRST, BIT1=HAS_LAST */
    /* Bitmap of received 8-byte blocks for first 1280B overlap detection (160B) */
    __u64 block_bitmap[20];
}; /* 224 bytes * 4096 = 896 KiB (< 0.9 MiB) */
_Static_assert(sizeof(struct hw_frag_entry) == 224, "hw_frag_entry ABI");
```

### 2.3 SipHash-2-4 Keyed Fixed-Slab Flow Table & Priority-Pinned Eviction

To defeat hash-flooding DoS attacks (algorithmic complexity attacks targeting predictable Jenkins/jhash tables) and flow-table eviction attacks (where an attacker floods SYNs or UDP packets to evict a monitored C2 session or legitimate user SSH connection), `hw_flow_slab` uses a **keyed SipHash-2-4 4-way set-associative fixed slab**.

#### 2.3.1 Exact Data Structure & Memory Budget ($\le 16$ MiB)

```c
#define HW_FLOW_BUCKETS     16384U
#define HW_FLOW_WAYS        4U
#define HW_FLOW_MAX         (HW_FLOW_BUCKETS * HW_FLOW_WAYS) /* 65,536 flows */

enum hw_flow_prio {
    HW_PRIO_P0_SYN_UNVERIFIED = 0, /* Half-open SYNs, unconfirmed inbound probes */
    HW_PRIO_P1_UDP_EPHEMERAL  = 1, /* Unconfirmed 1-way UDP / ICMP / short-lived */
    HW_PRIO_P2_ESTABLISHED    = 2, /* Normal 3-way established TCP / bidirectional QUIC */
    HW_PRIO_P3_PINNED         = 3, /* PIN-PROTECTED: Trusted Tier-0 established OR High-Risk Monitored APT */
};

struct hw_tcp_dir {
    __u32 seq_nxt;        /* RCV.NXT / SND.NXT */
    __u32 ack_una;        /* SND.UNA */
    __u32 max_win;        /* MAX.SND.WND (scaled) for RFC 5961 §5.2 */
    __u32 ts_recent;      /* RFC 7323 PAWS TSval */
    __u32 win_eff;        /* Current scaled window */
    __u8  wscale;         /* 0..14 */
    __u8  flags;          /* BIT0=TS_ENABLED, BIT1=SACK_OK, BIT2=TFO */
    __u16 pad;
}; /* 24 bytes */

struct hw_flow_entry {
    /* --- Cacheline 0 (64 bytes): Lookup Key & Hot Metadata --- */
    __u64 key_hash;       /* Full 64-bit SipHash-2-4 tag for fast 4-way match */
    __u64 last_seen_ns;   /* Monotonic boot ns (for LRU & idle timeout) */
    __u8  src_ip[16];     /* Canonicalized: IPv4-mapped IPv6 normalized to v4 in bytes [0..3] */
    __u8  dst_ip[16];
    __be16 sport;
    __be16 dport;
    __u8  family;         /* 2=IPv4, 10=IPv6 */
    __u8  l4_proto;       /* 6=TCP, 17=UDP, 1/58=ICMP, 47=GRE, etc. */
    __u8  tcp_state;      /* 0..11 RFC 793 + SYNCOOKIE_PENDING */
    __u8  prio;           /* enum hw_flow_prio (P0..P3) */
    __u8  resp_level;     /* L0=0, L1=1, L2=2, L3=3, L4=4 */
    __u8  flags;          /* BIT0=PINNED_MONITOR, BIT1=DESYNC, BIT2=DNS_VERIFIED, BIT3=DPI_DONE */
    __u16 pad0;
    __u32 seq_lock;       /* Odd = writer active (lockless seqlock for readers) */

    /* --- Cacheline 1 (64 bytes): RFC 793/5961/7323 Dual-Direction State --- */
    struct hw_tcp_dir orig;  /* 24B: Initiator -> Responder */
    struct hw_tcp_dir repl;  /* 24B: Responder -> Initiator */
    __u64 policy_epoch;      /* Bound global_policy_epoch */
    __u32 bytes_dpi_tapped;  /* Capped at 16,384 bytes */
    __u16 challenge_acks;    /* RFC 5961 Challenge ACK counter */
    __u16 overlap_conflicts; /* Anti-desync hash mismatch count */

    /* --- Cacheline 2 (64 bytes): Process Identity & Behavioral Telemetry --- */
    __u64 lineage_hash;      /* Bound from hw_sock_identity */
    __u64 cgroup_id;
    __u64 bytes_out;
    __u64 bytes_in;
    __u32 pkts_out;
    __u32 pkts_in;
    __u32 taint_mask;        /* Snapshot of 9-bit taint mask */
    __u32 edt_rate_bps;      /* L2 throttle ceiling (0 = unlimited) */
    __u64 edt_last_ns;       /* L2 EDT virtual departure clock */
    __u32 uid;
    __u16 cap_class;         /* Tier-0 capability class (0..7) */
    __u16 reserved;
};
_Static_assert(sizeof(struct hw_flow_entry) == 192, "3-cacheline flow slab ABI");
```

- **Memory Footprint Calculation:**
  - `hw_flow_slab`: $65,536 \times 192\text{ B} = 12,582,912\text{ B} = \mathbf{12.0\text{ MiB}}$.
  - `hw_frag_slab`: $4,096 \times 224\text{ B} = 0.875\text{ MiB}$.
  - `hw_syncookie_cfg` + per-CPU bucket stats + ARP/NDP guard table (4,096 × 64 B = 0.25 MiB) + IPv6/encap state = $0.5\text{ MiB}$.
  - **Total Pillar A Kernel Memory:** **$13.38\text{ MiB} \le 16.0\text{ MiB}$ hard ceiling** (100% preallocated `BPF_MAP_TYPE_ARRAY` — zero runtime kernel `kmalloc` / OOM risk!).

#### 2.3.2 SipHash-2-4 Keying & O(1) Lookup

At daemon startup (and optionally rotated across bucket epochs), a 128-bit CSPRNG key `(k0, k1)` from `getrandom(2)` is written into `STATE(hw_siphash_key, struct sip_key)`. Canonical bidirectional 5-tuple hashing guarantees both directions (`orig` and `repl`) map to the exact same bucket `idx = hash & 0x3FFF` (16,384 buckets):
- Sort endpoints lexicographically: `(A, port_A) <= (B, port_B)` before hashing `SipHash-2-4(k0, k1, A || B || port_A || port_B || family || proto)`.
- Probe all 4 ways (`way = 0..3`) in an unrolled loop (strictly **4 iterations**, $O(1)$ worst-case, trivial for the eBPF verifier).

#### 2.3.3 Priority-Pinned Eviction Algorithm

When inserting a new flow of priority $p_{\text{new}}$ into a full 4-way bucket:
1. **Pass 1 (Expired Reap):** Pick any way whose idle time exceeds its state TTL (`SYN_SENT`/`SYN_RECV`: 15 s; `UDP_EPHEMERAL`: 30 s; `ESTABLISHED`: 3,600 s; `TIME_WAIT`: 60 s; `CLOSED`: 2 s).
2. **Pass 2 (Strict Priority Victim Selection):** Find the way $w^*$ with minimal `prio` such that `way[w*].prio < HW_PRIO_P3_PINNED` AND `way[w*].prio <= p_new`; break ties by oldest `last_seen_ns` (LRU within class).
3. **Pin-Protection Guarantee:**
   - Flows with `prio == HW_PRIO_P3_PINNED` (Tier-0 trusted established connections **and** flows flagged `L1+` under active APT behavioral monitoring) **can NEVER be evicted by `P0` SYN floods or `P1` UDP floods**.
   - If all 4 ways in the bucket are `P3_PINNED` (or strictly higher priority than $p_{\text{new}}$):
     - If incoming packet is a `SYN` $\rightarrow$ immediately engage **XDP Stateless SYN-Cookie Overflow Shield** (0 bytes allocated!).
     - If incoming packet is `P1` UDP flood $\rightarrow$ drop/rate-limit unconfirmed flood packet without disturbing any `P2`/`P3` flow.

### 2.4 XDP-Compatible Stateless SYN-Cookie Overflow Shield

When global `P0_SYN_UNVERIFIED` occupancy exceeds 75% (or per-CPU SYN ingress exceeds `syn_flood_pps`, or a target bucket is full of `P2`/`P3` flows), XDP activates **Stateless SYN-Cookie Mode** automatically:

1. **Cookie Generation (on Inbound `SYN` in XDP, zero `sk_buff` allocation):**
   - Extract client `MSS` (quantized to 3-bit index `mss_idx` $\in \{536, 1220, 1300, 1400, 1440, 1460, 1480, 8960\}$), `wscale` (4-bit `ws_idx` $\in 0..14$, `15` = disabled), and `SACK_PERM` (1-bit).
   - Compute minute counter $t_5 = (\text{ktime\_sec} / 60) \bmod 32$ (5 bits; valid for current minute $t_5$ and previous minute $(t_5 - 1) \bmod 32$).
   - Compute 19-bit cryptographic MAC using boot-random SipHash-2-4 key `(k0, k1)`:
     $$\text{mac}_{19} = \text{SipHash}_{k}(\text{src\_ip} \| \text{dst\_ip} \| \text{sport} \| \text{dport} \| \text{client\_isn} \| t_5 \| \text{mss\_idx} \| \text{ws\_idx} \| \text{sack}) \ \& \ \text{0x7FFFF}$$
   - Construct 32-bit server ISN:
     $$\text{ISN}_{\text{cookie}} = (\text{mac}_{19} \ll 13) \mid (t_5 \ll 8) \mid (\text{sack} \ll 7) \mid (\text{ws\_idx} \ll 3) \mid \text{mss\_idx}$$
   - Swap L2/L3/L4 headers in-place inside the XDP frame, write `SYN+ACK` with `seq = ISN_cookie`, `ack = client_isn + 1`, recompute IP/TCP checksums via incremental `csum_diff`, and transmit directly at NIC line rate via **`XDP_TX`**.
2. **Cookie Validation (on Returning `ACK` in XDP):**
   - For an `ACK` matching no slab entry, extract `cookie = ntohl(th->ack_seq) - 1`, unpack `(mac_19, t_5, sack, ws_idx, mss_idx)`, verify $t_5 \in \{t_{\text{now}}, (t_{\text{now}} - 1) \bmod 32\}$, and recompute $\text{mac}_{19}$ with `client_isn = ntohl(th->seq) - 1`.
   - **Mismatch:** Immediate `XDP_DROP` (spoofed ACK flood neutralized at > 10 Mpps).
   - **Match:** Allocate a `HW_PRIO_P2_ESTABLISHED` entry in `hw_flow_slab` (bypassing `P0`!), populate `wscale`/`MSS`/`SACK`, and coordinate with Linux's native `tcp_syncookies` (`bpf_tcp_raw_check_syncookie_ipv4/6` kfunc/helper compatibility on kernel 6.1+) so the host TCP stack seamlessly materializes the established socket without state desync.

---

## 3. Pillar B — Zero-Trust Process-Lineage & Cryptographic Socket Identity Binding (`hw_identity_engine`)

### 3.1 Cryptographic Socket Identity Tuple

Every socket in Linux is bound at creation (`lsm/socket_create`) and re-verified on every state change to a **128-byte Cryptographic Identity Tuple** stored in `BPF_MAP_TYPE_SK_STORAGE` (`hw_sk_id_storage`, superseding/extending HearthAV's `sk_verdict_storage`). Crucially, unlike HearthAV v1's desktop-only `monitored()` filter (`sensor.bpf.c:11-16`, which skipped `uid < 1000 || uid >= 60000`), `hw_identity_engine` enforces identity binding, monotonic taint propagation (6 preserved v1 bits 0–5 + 9 new Pillar B bits 6–14 = 15-bit mask in `__u32 taint_bitmask`), and network telemetry across **all UIDs including root and system daemons (`uid < 1000`, e.g., `sshd`, `nginx`, `postgres`, `dockerd`)**, excluding only `hearthd` itself (`daemon_task()`) from recursive self-telemetry.

```c
/* Backward-compatible extension of hearth_abi.h enum taints (bits 0..5 preserved) */
enum hw_taint_bits {
    /* Existing HearthAV v1 bits (preserved identically) */
    HW_TAINT_AGENT_LINEAGE         = (1U << 0),  /* AGENT_LINEAGE = 1 */
    HW_TAINT_DOWNLOADS_ORIGIN      = (1U << 1),  /* DOWNLOAD_ORIGIN = 2 */
    HW_TAINT_MEMFD                 = (1U << 2),  /* MEMFD_ORIGIN = 4 */
    HW_TAINT_SCRIPT_HOST           = (1U << 3),  /* SCRIPT_HOST = 8 */
    HW_TAINT_WATCH                 = (1U << 4),  /* WATCH = 16 */
    HW_TAINT_ISOLATED              = (1U << 5),  /* ISOLATED = 32 */

    /* New HearthWall Pillar B Taint Bits */
    HW_TAINT_LD_PRELOAD            = (1U << 6),  /* LD_PRELOAD / LD_AUDIT / untrusted PROT_EXEC mmap */
    HW_TAINT_PTRACE                = (1U << 7),  /* Foreign ptrace attach / process_vm_writev target */
    HW_TAINT_UNPACKAGED            = (1U << 8),  /* Binary inode not in Tier-0 signed distro DB */
    HW_TAINT_FD_PASSED_SCM_RIGHTS  = (1U << 9),  /* Socket FD crossed lineage/cgroup via SCM_RIGHTS */
    HW_TAINT_PRIV_ESC              = (1U << 10), /* Non-exec UID/eUID/cap escalation */
    HW_TAINT_RAW_SOCK              = (1U << 11), /* Process opened SOCK_RAW or AF_PACKET */
    HW_TAINT_IO_URING_NET          = (1U << 12), /* Network op dispatched via io_uring / io-wq */
    HW_TAINT_STDIN_IS_SOCK         = (1U << 13), /* stdin/stdout duplicated to network socket (rev-shell) */
    HW_TAINT_DESYNC_EVASION        = (1U << 14), /* Flow exhibited TCP overlap hash conflict */
};

enum hw_prov_tier {
    HW_PROV_TIER0_SIGNED_DISTRO = 0, /* Verified RPM/DPKG/Pacman/OSTree/fs-verity binary */
    HW_PROV_TIER1_USER_LOCAL    = 1, /* Local compiled / user-installed trusted dev binary */
    HW_PROV_TIER2_UNPACKAGED    = 2, /* Unverified executable path (e.g. /opt, /home) */
    HW_PROV_TIER3_UNTRUSTED     = 3, /* /tmp, /dev/shm, ~/Downloads, memfd, deleted inode */
};

struct hw_sock_identity {
    /* Cryptographic Identity Tuple */
    __u32 uid;
    __u32 dev;
    __u64 cgroup_id;
    __u64 ino;
    __u8  binary_sha256_prefix[16]; /* First 128 bits of binary SHA-256 (from Tier-0 DB / IMA) */
    __u64 parent_lineage_hash;      /* SipHash chain: H(parent_hash || exe_sha || argv0_class) */
    __u64 interpreter_script_hash;  /* For SCRIPT_HOST (python/sh/node/perl): SHA256-64 of script inode/content */
    __u32 taint_bitmask;            /* enum hw_taint_bits (monotonic sticky) */
    __u8  provenance_tier;          /* enum hw_prov_tier */
    __u8  cap_class;                /* Pillar E 8-class capability envelope */
    __u8  resp_level;               /* Current L0..L4 enforcement level */
    __u8  flags;                    /* BIT0=MAGIC_VALID, BIT1=REVOKED, BIT2=NON_IP */

    /* Continuous Re-Evaluation Epoch & Accounting */
    __u64 bound_task_gen;           /* Snapshot of task->identity_gen at last verified verdict */
    __u64 bound_policy_epoch;       /* Snapshot of global_policy_epoch */
    __u64 creator_lineage_hash;     /* Immutable lineage hash of socket creator */
    __u64 bytes_out;
    __u64 bytes_in;
    __u32 zone;                     /* Preserved HearthAV agent zone ID */
    __u32 last_reason;              /* Preserved HearthAV enum reason */
    __u32 magic;                    /* 0x4857534B ('HWSK') for Cross-View anti-unhook check */
    __u32 reserved;
    __u64 last_eval_ns;             /* Monotonic timestamp of last policy evaluation */
};
_Static_assert(sizeof(struct hw_sock_identity) == 128, "hw_sock_identity ABI");
```

### 3.2 Taint Acquisition & Monotonic Propagation Rules

Taint bits live in `BPF_MAP_TYPE_TASK_STORAGE` (`hw_task_state`) and mirror into `proc_lineage_map`. **Propagation Algebra:** Taint is strictly monotonic (`child.taint |= parent.taint`) across `fork`/`clone`/`vfork`. Only a clean `execve` into a `HW_PROV_TIER0_SIGNED_DISTRO` binary *without* `LD_PRELOAD` and *without* active `ptrace` can reset non-lineage operational bits, whereas `HW_TAINT_PTRACE`, `HW_TAINT_PRIV_ESC`, and `HW_TAINT_ISOLATED` remain **sticky across the entire descendant tree**.

| Taint Bit | Kernel Acquisition Hook(s) | Trigger Condition |
|---|---|---|
| `TAINT_MEMFD` | `lsm/bprm_check_security`, `lsm/mmap_file`, `gate.bpf.c` | `exe_file->f_inode->i_sb->s_magic == TMPFS_MAGIC` with `d_name` prefix `"memfd:"`, `i_nlink == 0` (deleted-file exec), or `memfd_create` + `PROT_EXEC` |
| `TAINT_LD_PRELOAD` | `lsm/bprm_check_security`, `lsm/file_mprotect`, `lsm/mmap_file` | `LD_PRELOAD`/`LD_AUDIT` env var present at exec, `/etc/ld.so.preload` opened, or `PROT_EXEC` mmap of an inode with `prov_tier >= TIER2` into a `TIER0` process |
| `TAINT_PTRACE` | `lsm/ptrace_access_check`, `tracepoint/syscalls/sys_enter_process_vm_writev` | Foreign process (non-debugger or differing lineage) attaches via `PTRACE_ATTACH`/`SEIZE` or writes remote process memory; stamps **target** `hw_task_state` and increments target's `identity_gen`! |
| `TAINT_UNPACKAGED` | `lsm/bprm_committed_creds` | Lookup of `(dev, ino, i_generation)` in `hw_pkg_inode_map` misses |
| `TAINT_DOWNLOADS_ORIGIN` | `sensor.bpf.c` (`origins` map) + `lsm/bprm_committed_creds` | File created by `WEB_BROWSER`/mail/curl into `~/Downloads` or stamped with `user.xdg.origin.url` / HearthAV `origins` map entry |
| `TAINT_FD_PASSED_SCM_RIGHTS` | `lsm/file_receive` | Process receives a `struct file *` backed by `S_IFSOCK` over an `AF_UNIX` ancillary `SCM_RIGHTS` message whose `sk_id->creator_lineage_hash != current_task->lineage_hash` or differing `cgroup_id`/`provenance_tier` |
| `TAINT_PRIV_ESC` | `lsm/task_fix_setuid`, `lsm/cred_prepare` | Effective UID transitions to `0` (or capability set gains `CAP_NET_RAW`/`CAP_NET_ADMIN`/`CAP_SYS_ADMIN`) outside an `execve` of a verified Tier-0 setuid/polkit binary |
| `TAINT_RAW_SOCK` | `lsm/socket_create` | Process requests `SOCK_RAW` or `AF_PACKET` |
| `TAINT_IO_URING_NET` | `lsm/uring_override_creds`, `lsm/uring_sqpoll`, `lsm/socket_*` | Network operation executes under `PF_IO_WORKER` (`io-wq`) or registered `io_uring` ring |

### 3.3 Continuous Stateful Re-Evaluation on `sendmsg` / `recvmsg`

Evaluating policy only on `lsm/socket_connect` is trivially defeated by:
1. **Post-connect injection:** Benign process connects $\rightarrow$ attacker `ptrace`-injects shellcode or `mmap(PROT_EXEC)`s payload $\rightarrow$ uses already-connected FD to exfiltrate.
2. **`SCM_RIGHTS` FD Laundering:** Trusted process opens socket $\rightarrow$ passes FD over Unix socket to an untrusted/tainted implant $\rightarrow$ implant calls `sendmsg`/`recvmsg` without ever calling `connect`.
3. **Post-connect Privilege Escalation or Policy Revocation:** Flow was allowed at $t_0$, but at $t_1$ behavioral engine (Pillar D) detects beaconing and revokes the lineage.

**O(1) Continuous Generation-Epoch Guard (runs on EVERY `lsm/socket_sendmsg` and `lsm/socket_recvmsg`):**

```c
static __always_inline int hw_continuous_socket_guard(struct socket *s, int is_send) {
    struct sock *sk = s->sk;
    if (!sk) return 0;
    struct hw_sock_identity *sid = bpf_sk_storage_get(&hw_sk_id_storage, sk, 0, 0);
    struct hw_task_state *tsk = bpf_task_storage_get(&hw_task_storage,
                                                     bpf_get_current_task_btf(), 0, 0);
    __u32 zero = 0;
    __u64 *g_epoch = bpf_map_lookup_elem(&global_policy_epoch, &zero);
    if (!sid || !tsk || !g_epoch)
        return hw_slow_path_rebind_and_eval(s, is_send);

    /* Fast Path (~35 ns): 4 integer comparisons prove identity & policy are unchanged */
    if (__builtin_expect(
            sid->magic == HW_SK_MAGIC &&
            !(sid->flags & HW_SK_FLAG_REVOKED) &&
            sid->bound_task_gen == tsk->identity_gen &&
            sid->creator_lineage_hash == tsk->lineage_hash &&
            sid->bound_policy_epoch == *g_epoch &&
            (tsk->taint_mask & ~sid->taint_bitmask) == 0, 1)) {
        return sid->resp_level >= HW_RESP_L3_SEVER ? -EPERM : 0;
    }

    /* Slow Path: Generation mismatch, SCM_RIGHTS lineage crossover, new taint, or epoch bump */
    return hw_slow_path_reevaluate(s, sid, tsk, *g_epoch, is_send);
}
```

- **Trigger Latency:** When `lsm/ptrace_access_check` or `lsm/file_receive` fires, it atomically increments `tsk->identity_gen++` and ORs the new taint bit. The **very next `sendmsg` or `recvmsg` syscall** misses the fast-path guard, enters `hw_slow_path_reevaluate()`, synchronously returns `-EPERM`, sets `HW_SK_FLAG_REVOKED`, and notifies Plane 4 to sweep the socket via `sock_kill.bpf.c` (`bpf_sock_destroy`).
- **Reverse-Shell FD Topology Check:** On `lsm/socket_sendmsg` / `recvmsg` for `SCRIPT_HOST` or shell binaries (`sh`/`bash`/`zsh`/`dash`/`python`/`perl`/`nc`/`socat`), HearthWall inspects `current->files->fdt->fd[0]` and `fd[1]` via CO-RE; if `fd[0]->private_data == s || fd[1]->private_data == s` (`stdin == stdout == socket`), it sets `HW_TAINT_STDIN_IS_SOCK` and bumps `identity_gen` immediately!

### 3.4 Non-IP Socket, Encapsulation & `io_uring` Hook Parity

HearthAV v1's `net_lsm.bpf.c` returned `0` immediately when `skc_family != AF_INET && skc_family != AF_INET6`. HearthWall closes every covert transport blind spot:

1. **`AF_PACKET` (`family == 17`), `AF_XDP` (`family == 44`), `AF_BLUETOOTH` (`family == 31`) & `SOCK_RAW` (`type == 3`):**
   - Intercepted in `lsm/socket_create`, `lsm/socket_bind`, and `lsm/socket_sendmsg`.
   - Default Policy: **DENY (`-EPERM`)** unless process holds `HW_PROV_TIER0_SIGNED_DISTRO` AND explicit allow-list membership (`dhclient`/`systemd-networkd`/`NetworkManager`/`wpa_supplicant`/`bluetoothd` for `AF_BLUETOOTH`/`ping` ICMP-only `IPPROTO_ICMP` without `IP_HDRINCL`). All other non-IP address families (e.g., `AF_CAN`, `AF_TIPC`) are denied synchronously for quarantined, tainted, or `UNTRUSTED_NEW` lineages.
   - Any unauthorized attempt by `UNTRUSTED_NEW`, `WEB_BROWSER`, `DEV_TOOL`, or tainted lineage sets `HW_TAINT_RAW_SOCK`, denies synchronously, and emits `HW_ALERT_RAW_SOCK_ABUSE`.
2. **`AF_VSOCK` (`family == 40`):**
   - Intercepted in `lsm/socket_create`, `socket_bind`, `socket_connect`, `socket_sendmsg`.
   - Extracts `struct sockaddr_vm { svm_cid, svm_port }`; blocks covert VM-escape/host-guest C2 channels unless owning binary is a verified Tier-0 virtualization daemon (`qemu`, `libvirtd`, `firecracker`, `vmtoolsd`).
3. **`AF_NETLINK` (`family == 16`) Audit & Self-Defense:**
   - Intercepted in `lsm/socket_create` and `lsm/socket_sendmsg`.
   - Inspects `sk->sk_protocol`:
     - **`NETLINK_NETFILTER` (12):** **Write-locked** to HearthAV's authenticated daemon PID/start-time (`self_protect_cfg.daemon` + `daemon_start`) and authorized system firewall managers. Blocks rogue root processes from flushing `inet avfw` or inserting bypass chains!
     - **`NETLINK_ROUTE` (0):** Audited for unauthorized route/ARP/interface manipulation by non-network-manager lineages.
     - **`NETLINK_XFRM` (6) / `NETLINK_SOCK_DIAG` (4) / `NETLINK_AUDIT` (9):** Audited and denied for tainted/quarantined lineages.
4. **Encapsulation & Tunneling Gate (TC + LSM):**
   - TC ingress/egress inspects L3 `protocol` / `nexthdr` and L4 UDP destination ports for: **IP-in-IP (`proto 4`)**, **IPv6-in-IPv4 SIT/6in4 (`proto 41`)**, **GRE (`proto 47`)**, **ESP (`proto 50`)**, **VXLAN (`UDP 4789`)**, **Geneve (`UDP 6081`)**, **GUE (`UDP 6080`)**, and **WireGuard header magic (`type 1..4` on non-exempt UDP)**.
   - Policy: Unconditionally blocked (`TC_ACT_SHOT`) unless the owning socket/cgroup carries the **`VPN_TUNNEL`** Tier-0 capability envelope (or authorized container CNI bridge on `LAN_SERVICE`), preventing malware from wrapping C2 traffic inside GRE/SIT/VXLAN to bypass outer L4/L7 inspection!
5. **`io_uring` Socket-Op Hook Parity:**
   - Attackers increasingly use `io_uring` (`IORING_OP_SOCKET`, `IORING_OP_CONNECT`, `IORING_OP_SENDMSG`, `IORING_OP_RECVMSG`) to bypass syscall-based monitors and execute network ops inside kernel `io-wq` worker threads (`PF_IO_WORKER`).
   - Because HearthWall enforces at the **VFS/LSM socket layer** (`lsm/socket_*`), `io_uring` socket submissions **cannot bypass LSM hooks**.
   - **Attribution Parity:** HearthWall hooks `lsm/uring_override_creds` and `lsm/uring_sqpoll` to record the submitting task's `hw_task_state` (including `lineage_hash`, `taint_mask`, `identity_gen`) onto the `io-wq` worker's credentials/task storage (`current->mm` fallback if `PF_IO_WORKER` lacks direct storage) and sets `HW_TAINT_IO_URING_NET`. Thus an implant using `io_uring` receives the exact same lineage attribution and stricter scrutiny as direct syscalls.

---

## 4. Pillar C — Zero-Decryption L4/L7 Protocol Coherence & Fingerprinting Engine (`hw_proto_dpi`)

> **Zero-Decryption Architectural Contract:** HearthWall NEVER installs a trusted root CA, NEVER performs TLS/QUIC MITM termination, NEVER accesses server/client private keys, and NEVER modifies packet payloads. All L7 visibility is derived strictly from plaintext handshake metadata and RFC-standardized public Initial keys tapped zero-copy via `rb_hw_dpi`.

### 4.1 TLS ClientHello / ServerHello Stateful Tap & Dual Cross-Check

#### 4.1.1 Bounded Linux-Coherent Handshake Reassembly
- TC taps the initial TCP payload segments of every new flow into `rb_hw_dpi` up to `HW_DPI_MAX_BYTES = 16,384` bytes (or until `DPI_DONE` is set via a flow-flag update).
- Plane 4 reassembles split, tiny-MSS, or out-of-order TLS records (`0x16` Handshake record, `0x01` ClientHello, `0x02` ServerHello) using the **exact first-seen-wins Linux `tcp_data_queue` policy** (Section 2.1.3), preventing record-splitting or overlap evasion.
- Memory cap: Bounded slab of 1,024 concurrent in-flight handshake buffers $\times$ 16 KiB = **16.0 MiB** max; completed or timed-out (5 s) buffers are recycled immediately.

#### 4.1.2 Extracted Cryptographic & Protocol Signals
1. **JA4 Fingerprint:** `t<ver><sni_d|i><cipher_cnt:2><ext_cnt:2><alpn_fl>_<sha256_12(sorted_ciphers)>_<sha256_12(sorted_exts_and_sigalgs)>` with RFC 8701 GREASE values (`0x?a?a`) stripped prior to hashing.
2. **JA4S Fingerprint:** `t<ver><ext_cnt:2><alpn_fl>_<chosen_cipher:4>_<sha256_12(server_exts)>` extracted from ServerHello.
3. **SNI (`ext 0x0000`)**, **ALPN (`ext 0x0010`)**, **Supported Versions (`ext 0x002b`)**, and **ECH (`ext 0xfe0d` Encrypted Client Hello)**.
   - **ECH Coherence Rule:** ECH conceals the true inner SNI behind an outer public-name SNI. Legitimate `WEB_BROWSER` processes (Firefox/Chromium) are permitted to emit `0xfe0d`; non-browser or `UNTRUSTED_NEW`/`DEV_TOOL` processes emitting ECH to conceal SNI trigger an elevated protocol-concealment signal (`HW_SIG_UNAUTH_ECH`).

#### 4.1.3 Dual Cross-Check Matrix
Every parsed TLS ClientHello is cross-checked against two independent ground truths:

1. **(a) Process-Binary Expected TLS Stack Profile (Anti-Injection / Anti-Hollowing):**
   - Plane 4 maintains a compact, auto-derived **Binary $\rightarrow$ Expected TLS Library Profile** (derived statically from ELF `DT_NEEDED` dynamic dependencies `libssl.so`/`libnss3.so`/`libgnutls.so`/`libboringssl` + Go buildinfo/Rust symbols at package inventory time, zero external feed required!).
   - **Dissonance Detection:** If a process whose ELF links `libssl.so.3` (OpenSSL, e.g., `/usr/bin/curl` or `systemd-resolved`) or `libnss3.so` (Firefox) emits a JA4 characteristic of **Go `crypto/tls`** (Sliver/Merlin/Mythic), **Python `ssl`**, **Java/Cobalt Strike**, or a **minimal custom/implant cipher suite** (e.g., $\le 4$ ciphers, missing standard extensions like `status_request`/`extended_master_secret`), HearthWall raises **`HW_SIG_TLS_STACK_DISSONANCE`** ($p \le 10^{-4}$). Combined with any memory/injection taint (`TAINT_PTRACE` / `TAINT_LD_PRELOAD` / `TAINT_MEMFD`), this is a Tier-0 Hard Invariant $\rightarrow$ immediate `L4`!
2. **(b) Stateful Wire DNS RRset/TTL Cache (Anti-Bare-IP C2 & Anti-Domain-Fronting):**
   - Lookup `(dst_ip)` in the wire DNS RRset cache:
     - **Bare-IP / DNS-Bypassing C2:** Outbound TLS/QUIC/TCP to a public unicast IP with **zero** valid (non-expired) DNS resolution record (and not a permitted literal IP for `VPN_TUNNEL`/authorized infrastructure) raises **`HW_SIG_BARE_IP_EGRESS`**.
     - **SNI-vs-DNS Mismatch:** If `SNI` is present, verify `SNI` matches (exact or wildcard/CNAME chain) a domain that resolved to `dst_ip` within its TTL (+ 60 s grace for clock skew). Connecting to an IP resolved for `evil.example` while presenting `SNI: cdn.trusted.org` raises **`HW_SIG_SNI_DNS_MISMATCH`**.

### 4.2 QUIC Initial Unprotection (RFC 9000 / RFC 9001 / RFC 9369)

Modern C2 frameworks and browsers use QUIC (UDP/443), where the TLS 1.3 ClientHello is carried inside a QUIC `Initial` packet whose header and payload are obfuscated with **public, version-fixed RFC salts**. HearthWall unprotects QUIC Initial packets **with zero MITM and zero private keys** in ~14 $\mu$s inside Plane 4:

```
Pipeline: Wire UDP Packet (TC Tap -> rb_hw_dpi) -> hw_quic_unprotect()
```

1. **Long Header Validation:** Verify `first_byte & 0xC0 == 0xC0` (Form=1, Fixed=1). Read 32-bit `version`:
   - **QUIC v1 (`0x00000001`, RFC 9001 §5.2):**
     - Require `packet_type == 0x00` (`(first_byte & 0x30) >> 4 == 0`).
     - `salt_v1[20] = {0x38,0x76,0x2c,0xf7,0xf5,0x59,0x34,0xb3,0x4d,0x17,0x9a,0xe6,0xa4,0xc8,0x0c,0xad,0xcc,0xbb,0x7f,0x0a}`
     - Labels: `L_KEY = "quic key"`, `L_IV = "quic iv"`, `L_HP = "quic hp"`.
   - **QUIC v2 (`0x6b3343cf`, RFC 9369 §5.2):**
     - Require `packet_type == 0x01` (v2 swaps Initial type to `0b01`!).
     - `salt_v2[20] = {0x0d,0xed,0xe3,0xde,0xf7,0x00,0xa6,0xdb,0x81,0x93,0x81,0xbe,0x6e,0x26,0x9d,0xcb,0xf9,0xbd,0x2e,0xd9}`
     - Labels: `L_KEY = "quicv2 key"`, `L_IV = "quicv2 iv"`, `L_HP = "quicv2 hp"`.
2. **Parse Connection IDs & Variable-Length Integers (RFC 9000 §16):**
   - Extract `dcid` (`dcid_len <= 20`), `scid`, `token`, and `payload_len`. Locate `pn_offset` (start of protected Packet Number field).
3. **Key Derivation (HKDF-SHA256, RFC 5869 / RFC 8446 §7.1):**
   - `initial_secret = HKDF-Extract(salt, dcid)` (32 B)
   - `client_initial_secret = HKDF-Expand-Label(initial_secret, "client in", "", 32)`
   - `quic_key = HKDF-Expand-Label(client_initial_secret, L_KEY, "", 16)`
   - `quic_iv  = HKDF-Expand-Label(client_initial_secret, L_IV,  "", 12)`
   - `quic_hp  = HKDF-Expand-Label(client_initial_secret, L_HP,  "", 16)`
4. **Header Protection Removal (RFC 9001 §5.4):**
   - Extract 16-byte `sample = pkt[pn_offset + 4 .. pn_offset + 20]`.
   - Compute `mask = AES-128-ECB(quic_hp, sample)[0..5]`.
   - Unmask first byte: `unprotected_first = pkt[0] ^ (mask[0] & 0x0f)`.
   - Recover packet number length: `pn_len = (unprotected_first & 0x03) + 1` ($1..4$ bytes).
   - Unmask `pn_bytes[0..pn_len]` with `mask[1..1+pn_len]`, decode big-endian `pn`.
5. **AEAD Payload Unprotection:**
   - Construct 12-byte nonce: `nonce = quic_iv XOR left_zero_pad_12(pn)`.
   - `AAD = unprotected_header[0 .. pn_offset + pn_len]`.
   - `plaintext = AES-128-GCM-Open(quic_key, nonce, AAD, ciphertext, tag)`.
   - Discard immediately if authentication tag fails (malformed/spoofed UDP packet).
6. **`CRYPTO` Frame Reassembly & JA4Q Extraction:**
   - Parse QUIC frames inside `plaintext`; ignore `PADDING (0x00)` and `PING (0x01)` (while counting excessive `PADDING` ratios for Pillar D covert-channel detection!); extract `CRYPTO (0x06)` frames `(offset, length, data)` into a bounded 8 KiB stream buffer (handling multi-packet QUIC Initials for post-quantum ML-KEM768 ClientHellos!).
   - Feed reassembled TLS 1.3 ClientHello into the shared JA4 parser $\rightarrow$ outputs **`JA4Q`** (`q13...`), **SNI**, **ALPN** (`h3`, `doq`), and **ECH**, then runs the exact same Dual Cross-Check (TLS Stack Profile + Wire DNS RRset)!

### 4.3 Wire-Level DNS State Machine, Tunneling & DoH/DoQ/DoT Bypass Detector

1. **Wire DNS Parser (UDP/53 & TCP/53):**
   - Parses DNS headers, questions, and Answer/Additional RRsets with strict RFC 1035 compression-pointer safety (max 16 pointer hops, strictly backward pointer offsets `ptr < current_offset` to eliminate infinite-loop DoS!).
   - Extracts `A (1)`, `AAAA (28)`, `CNAME (5)`, `TXT (16)`, `NULL (10)`, `SVCB (64)`, and `HTTPS (65)` (including `SvcParamKey` `ipv4hint=4`, `ipv6hint=6`, `ech=5` so HTTP/3 SVCB/HTTPS resolutions populate the IP cache accurately with zero false positives!).
   - **Strict TTL Binding:** Stores `(qname_canonical, dst_ip) -> expiry_ns = now + clamp(ttl, 30s, 86400s)` in Plane 4's RRset cache AND mirrors authorized entries into kernel `hw_dns_cache` / HearthAV's existing `zone_dns_allow_map`. Flattens CNAME chains up to depth 8.
2. **Mathematical DNS Tunneling Detector (Per Base Domain `eTLD+1`):**
   Computes a 5-feature streaming vector over a 60-second sliding window:
   - **Label Shannon Entropy:** $H(L) = -\sum_{c} p(c)\log_2 p(c)$ over subdomain labels (excluding eTLD+1). Normal domains: $H \in [2.1, 3.3]$ bits/char; hex/base32/base64 tunnels: $H > 3.85$.
   - **Label Length & QNAME Distribution:** Mean label length $> 24$ B, max label $> 45$ B, or fraction of queries with total QNAME $> 90$ B exceeding $30\%$.
   - **Encoding Character Ratio:** Fraction of subdomain characters strictly matching base32 (`[a-z2-7]`) or hex (`[0-9a-f]`) across long labels ($\ge 20$ chars).
   - **NXDOMAIN Burst & Cardinality:** Unique subdomain count per minute (tracked via 64-byte HyperLogLog sketch) $> 40/\text{min}$ OR NXDOMAIN ratio $> 40\%$ with $\ge 15$ queries.
   - **TXT / NULL / CNAME Payload Density:** Cumulative downstream RR payload bytes/min exceeding 4 KiB/min for `TXT`/`NULL` or asymmetric response/query size ratio $> 6\times$ sustained over $\ge 10$ queries.
3. **Unauthorized DoH / DoQ / DoT Resolver Bypass Detector:**
   - **DoT (`TCP/853`):** Blocked for non-stub-resolver lineages (`systemd-resolved`, `unbound`, HearthAV `zone_stubs`); already aligned with `net_lsm.bpf.c` zone rule (`port == 853`).
   - **DoQ (`UDP/853` or QUIC ALPN `"doq"`):** Detected via QUIC Initial unprotection ALPN inspection even on non-standard ports!
   - **DoH (`HTTPS/HTTP3`):** Detected by combining (i) destination IP/SNI matching known public DoH resolvers (`dns.google`, `cloudflare-dns.com`, `dns.quad9.net`, `doh.opendns.com`, `1.1.1.1`, `8.8.8.8`, `9.9.9.9`) OR (ii) non-`WEB_BROWSER` process emitting DNS-cadence HTTPS bursts (small 80–300 B request/response frames) immediately preceding bare-IP TCP/QUIC connections that had no wire UDP/53 query! Policy: `WEB_BROWSER` may use user-configured DoH (while still audited by SNI/JA4); `UNTRUSTED_NEW`, `OFFLINE_APP`, `DEV_TOOL`, and tainted processes bypassing the host stub resolver raise **`HW_SIG_UNAUTH_DOH_BYPASS`**.

### 4.4 SSH Banner & KEX (HASSH) Fingerprinting + Protocol-Port Coherence Matrix

1. **SSH Banner & HASSH Extraction:**
   - On any TCP stream whose first payload begins with `SSH-2.0-` (regardless of port!), parse client/server version string and first `SSH_MSG_KEXINIT` (packet type `20`).
   - Compute **HASSH**: $\text{MD5}(\text{kex\_algs} \| \text{";"} \| \text{enc\_c2s} \| \text{";"} \| \text{mac\_c2s} \| \text{";"} \| \text{comp\_c2s})$ and **HASSH-Server** (`c2s` $\rightarrow$ `s2c`).
   - Cross-check against expected OpenSSH client/server HASSH profile for `/usr/bin/ssh` and `/usr/sbin/sshd`; detect embedded Go `x/crypto/ssh`, `paramiko`, or `libssh2` implants masquerading as system binaries or running reverse SSH tunnels (`-R`).
2. **Protocol-on-Nonstandard-Port Coherence Matrix:**
   A lightweight $O(1)$ 64-byte magic-prefix + byte-entropy classifier inspects the first bidirectional data frame of every new TCP/UDP stream:

| Observed Wire Protocol | Expected Ports | Non-Standard Port Anomaly (e.g., on 443 / 80 / 53) | Severity Signal |
|---|---|---|---|
| **SSH (`SSH-2.0-`)** | 22, explicit SSH endpoints | Observed on 443, 80, 53, 8080 | `HW_SIG_PROTO_PORT_MISMATCH` (High) |
| **Cleartext Shell / ASCII Prompt (`$ `, `# `, `sh-`, `uid=`)** | None (unencrypted remote shell) | Observed on 443, 80, 53, or any external port | `HW_SIG_CLEARTEXT_SHELL` (Critical $\rightarrow$ `L3`) |
| **SOCKS4/SOCKS5 (`0x05 0x01..0x03`, `0x04 0x01`)** | 1080 (loopback/authorized only) | Observed outbound on 443, 80, or from non-proxy lineage | `HW_SIG_COVERT_SOCKS_PROXY` (High) |
| **Non-TLS / Non-HTTP Raw High-Entropy Binary** | Custom protocols | Observed on TCP/443 without valid TLS ClientHello (`0x16 0x03`) or TCP/80 without HTTP verb | `HW_SIG_NON_TLS_ON_443` (High) |
| **TLS ClientHello (`0x16 0x03`)** | 443, 8443, 465, 993, 995, 853 | Observed on TCP/53 (DNS tunnel) or TCP/22 | `HW_SIG_TLS_ON_NON_TLS_PORT` (Medium/High) |

---

## 5. Pillar D — Standalone Mathematical APT Behavioral C2 & Lateral-Pivot Engine (`hw_apt_behavior`)

> **Zero Threat-Intel Feeds Required:** Pillar D operates with 100% mathematical self-sufficiency against zero-day C2 infrastructure, freshly registered domains, residential proxies, and custom implants.

### 5.1 O(1) Bounded Circular Timing & Size Ring

Every active `(lineage_hash, dst_key)` pair (where `dst_key` is canonical IPv4 `/32` or IPv6 `/64` prefix + port) is tracked in a fixed-size LRU table capped at **8,192 entries** (**8.0 MiB total RAM**):

```rust
// Plane 4 Rust representation (aligned to 1024 bytes exact -> 8,192 * 1 KiB = 8.0 MiB)
#[repr(C, align(64))]
pub struct HwBeaconRing {
    pub lineage_hash: u64,
    pub dst_key_hash: u64,
    pub first_ts_ms: u64,
    pub last_ts_ms: u64,
    pub count: u32,
    pub head: u16,            // Modulo 64 ring index
    pub cap_class: u8,
    pub flags: u8,
    pub sprt_llr: f32,        // Running Wald SPRT log-likelihood ratio
    pub cusum_exfil: f32,     // Slow-and-low exfil CUSUM accumulator
    // Multi-timescale sliding accumulators (1m, 15m, 6h)
    pub out_bytes_win: [u64; 3],
    pub in_bytes_win:  [u64; 3],
    pub win_last_ts:   [u64; 3],
    // 64-slot circular observation ring (64 * 12B = 768B)
    pub dt_ms:     [u32; 64], // Inter-arrival delta in milliseconds
    pub bytes_out: [u32; 64], // Request/check-in payload bytes
    pub bytes_in:  [u32; 64], // Response payload bytes
    pub _pad:      [u8; 136], // 888 + 136 = 1024 bytes exact
} // const _: () = assert!(core::mem::size_of::<HwBeaconRing>() == 1024);
```

- Insertion cost per flow/burst event: **$O(1)$** (single ring slot write + 3 EWMA/window updates).
- Spectral/statistical evaluation runs asynchronously every 8 new observations (once `count >= 12`), operating strictly over $N \le 64$ samples ($\le 15\;\mu\text{s}$ per evaluation).

### 5.2 Jittered C2 Beaconing Detector (Robust to 0–50% Uniform & Gaussian Jitter)

Modern APT beacons (Cobalt Strike, Sliver, Brute Ratel, Havoc) add $10\%\text{–}50\%$ uniform or Gaussian sleep jitter ($\Delta t_i \sim T \cdot (1 + U[-j, +j])$ or $\mathcal{N}(T, (jT)^2)$) to defeat naive constant-interval detectors. HearthWall fuses **four orthogonal statistical detectors**:

1. **Inter-Arrival Time (IAT) Dispersion ($CV$ & Robust $QCD$):**
   Let $\Delta t_1, \dots, \Delta t_n$ be observed check-in intervals ($n \in [12, 64]$, filtered to $\Delta t_i \ge 1\text{ s}$).
   - Coefficient of Variation: $CV = \frac{s_{\Delta t}}{\bar{\Delta t}}$.
   - Quartile Coefficient of Dispersion (outlier-resistant against occasional missed check-ins): $QCD = \frac{Q_3 - Q_1}{Q_3 + Q_1}$.
   - **Mathematical Separability:** Even at **50% uniform jitter** ($\Delta t \sim U[0.5T, 1.5T]$), $CV = \frac{1}{\sqrt{12}} \approx 0.289$ and $QCD = 0.250$. At 50% Gaussian jitter ($\sigma = 0.25T$ truncated at $2\sigma$), $CV \approx 0.25$. By contrast, organic human/Poisson/heavy-tailed web traffic exhibits $CV \ge 1.0$ (exponential inter-arrivals have $CV = 1.0$; Pareto browsing bursts have $CV \in [1.5, 4.0]$). Thus $CV < 0.42 \land QCD < 0.35$ cleanly separates jittered C2 from organic traffic!
2. **Quantized Impulse-Train Autocorrelation ($R_k$):**
   - Map event timestamps $\{t_i\}$ onto a binary/energy impulse train with adaptive bin width $b = \max\left(1\text{ s},\; 0.05 \cdot \text{median}(\Delta t)\right)$ over up to $M = 256$ bins.
   - Compute normalized autocorrelation $R(\tau) = \frac{\sum_u x[u] x[u+\tau]}{\sum_u x[u]^2}$.
   - Under uniform/Gaussian jitter around period $T$, $R(\tau)$ exhibits distinct broadened peaks at lags $\tau \approx T/b,\; 2T/b,\; 3T/b$ whose peak-to-background ratio exceeds $\theta_{\text{acf}} = 2.8$.
3. **Lomb-Scargle Non-Uniform Periodogram Peak-to-Median Ratio ($PMR$):**
   - Evaluates the Lomb-Scargle normalized periodogram $P_{\text{LS}}(\omega)$ directly on the unevenly spaced timestamp series $\{(t_i, y_i)\}$ (where $y_i$ combines check-in presence and log-payload-size deviation) across $K = 128$ log-spaced candidate frequencies $\omega_m \in [\frac{2\pi}{6\text{h}}, \frac{2\pi}{2\text{s}}]$:
     $$P_{\text{LS}}(\omega) = \frac{1}{2\sigma_y^2}\left[\frac{\left(\sum_i (y_i - \bar{y})\cos\omega(t_i - \tau)\right)^2}{\sum_i \cos^2\omega(t_i - \tau)} + \frac{\left(\sum_i (y_i - \bar{y})\sin\omega(t_i - \tau)\right)^2}{\sum_i \sin^2\omega(t_i - \tau)}\right]$$
     where $\tan(2\omega\tau) = \frac{\sum_i \sin(2\omega t_i)}{\sum_i \cos(2\omega t_i)}$.
   - Compute **Peak-to-Median Ratio** $PMR = \frac{\max_m P_{\text{LS}}(\omega_m)}{\text{median}_m P_{\text{LS}}(\omega_m)}$ and analytical Scargle false-alarm p-value $p_{\text{LS}} = 1 - (1 - e^{-z_{\max}})^{M_{\text{eff}}} \approx M_{\text{eff}} e^{-z_{\max}}$. Handles missed beacons and asymmetric sleep jitter natively!
4. **Payload-Size Consistency + Wald Sequential Probability Ratio Test (SPRT):**
   - Beacon "no-task" check-ins exhibit tightly clustered request/response sizes ($CV_{\text{size}} < 0.20$).
   - Each evaluation batch produces composite feature $x_k = (CV_{\Delta t}, QCD, PMR, CV_{\text{size}})$ updating the sequential log-likelihood ratio:
     $$\Lambda_k = \max\left(0,\; \Lambda_{k-1} + \ln\frac{p(x_k \mid H_1^{\text{C2}})}{p(x_k \mid H_0^{\text{benign}})}\right)$$
   - Decision boundaries: upper threshold $A = \ln\frac{1-\beta}{\alpha}$ ($\alpha = 10^{-5}, \beta = 0.01 \implies A \approx 11.50$), lower reset $B = 0$ (Page-modified reflecting barrier). Guarantees mathematically bounded false-positive rate $\le 10^{-5}$ while detecting 50%-jittered beacons within 16–24 check-ins!

### 5.3 Slow-and-Low Covert Exfiltration Detector

Designed to catch stealthy data theft (e.g., trickling 50 KiB/min over 6 hours = 18 MiB stolen without tripping bandwidth alarms):

1. **Producer/Consumer Byte Ratio (PCR):**
   $$\text{PCR}(W) = \frac{B_{\text{out}}(W) - B_{\text{in}}(W)}{B_{\text{out}}(W) + B_{\text{in}}(W) + 1} \in [-1, +1]$$
   - Normal client consumption (`WEB_BROWSER`, `SYSTEM_UPDATER`): $\text{PCR} \in [-0.95, -0.50]$.
   - Covert exfiltration: $\text{PCR} > +0.55$ sustained across outbound sessions.
2. **Sliding Multi-Timescale Windows (`1m`, `15m`, `6h`):**
   - Maintained simultaneously per `(lineage_hash, dst_key)` AND aggregated per `lineage_hash` across all external destinations (defeating multi-destination spray exfiltration!).
   - Uses dual-bucket exponential decay (`out_bytes_win[0..2]`, `in_bytes_win[0..2]`) so memory is strictly $O(1)$ (48 bytes) with zero timestamp arrays.
   - Triggers **`HW_SIG_SLOW_EXFIL`** when `(PCR_15m > 0.60 && B_out_15m > cap_threshold_15m)` OR `(PCR_6h > 0.50 && B_out_6h > cap_threshold_6h)` relative to the process's Tier-0 capability class conformal baseline (e.g., `OFFLINE_APP` threshold = 0 B; `DEV_TOOL` pushing to verified `git` host is baseline-allowed, while `UNTRUSTED_NEW` or tainted `WEB_BROWSER` uploading 10 MiB to a newly seen bare-IP triggers immediately).
3. **Covert Channel Entropy & Payload-Rate Trackers:**
   - **ICMP Covert Channel:** Tracks ICMP Echo Request (`type 8`/`128`) payload Shannon entropy ($H > 5.5$ bits/byte), non-standard payload length ($> 64$ B), and request-vs-reply payload asymmetry (`payload(req) != payload(reply)` $\implies$ deterministic covert tunnel!).
   - **DNS Covert Channel:** Feeds Pillar C's per-domain upstream query-label bytes/min and downstream TXT/NULL bytes/min directly into the `1m`/`15m`/`6h` exfil accumulators.
   - **QUIC Padding / Fixed-Frame Anomaly:** Tracks fraction of QUIC Initial/Short packets with excessive padding or constant-length outbound bursts uncorrelated with inbound ACKs.

### 5.4 Interactive Reverse-Shell Cadence Detector

Catches encrypted (TLS/SSH) AND cleartext interactive reverse shells without decrypting payloads by exploiting the physics of human typing over PTYs:

1. **Alternating Keystroke-Echo `PSH+ACK` Rhythm:**
   - Observed directly on TCP `PSH+ACK` packets in `hw_stateful_core` (tapped as compact 16-byte timing tuples when flow is in `ESTABLISHED` and packet payload $\le 512$ B):
     - **Attacker Keystroke:** Inbound packet (`dst -> src`) with $1 \le \text{len}_{\text{in}} \le 64$ B (1–8 B cleartext or 24–64 B TLS/SSH record overhead).
     - **Victim Echo / Prompt Response:** Outbound packet (`src -> dst`) arriving within $\Delta t_{\text{echo}} \in [2\text{ ms}, 150\text{ ms}]$ with $1 \le \text{len}_{\text{out}} \le 256$ B, followed periodically by command-output bursts ($\text{len}_{\text{out}} \in [128\text{ B}, 8\text{ KiB}]$) and idle human think-time pauses ($0.4\text{ s}\text{–}15\text{ s}$).
   - **Keystroke-Echo Alternation Score ($S_{\text{shell}}$):** Fraction of bidirectional packet pairs over the last 32 `PSH+ACK` frames satisfying the inbound-small $\rightarrow$ outbound-echo cadence, weighted by inter-keystroke variance matching human typing ($\text{median} \in [60\text{ ms}, 450\text{ ms}]$).
2. **Multi-Plane Kernel Fusion:**
   - Pure network cadence on a legitimate `ssh` client is benign (`cap_class == DEV_TOOL`, `dst_port == 22`, outbound keystrokes $\rightarrow$ inbound echo — **opposite direction!**).
   - Notice the **directional asymmetry**: in a legitimate outbound SSH client, *outbound* packets are keystrokes and *inbound* packets are echoes/stdout; in a **reverse shell**, *inbound* packets are keystrokes and *outbound* packets are echoes/stdout!
   - Fusing `S_shell > 0.65` (reverse directionality) + `HW_TAINT_STDIN_IS_SOCK` (or `SCRIPT_HOST`/`MEMFD`/`UNTRUSTED_NEW` lineage) yields $p < 10^{-6} \implies$ immediate `L3 SURGICAL_FLOW_SEVER` / `L4 LINEAGE_CGROUP_FREEZE`!

### 5.5 Lateral Movement & Host-Pivot Guard

1. **Stateful Destination Scope Classifier (In-Kernel LPM + Dynamic Interface Sync):**
   Every destination IP is classified at $O(1)$ into disjoint security scopes:
   - `SCOPE_LOOPBACK` (`127.0.0.0/8`, `::1/128`)
   - `SCOPE_CLOUD_METADATA` (**Hard Guard:** `169.254.169.254/32`, `169.254.170.2/32`, `168.63.129.16/32` [Azure WireServer/IMDS], `fd00:ec2::254/128`, `100.100.100.200/32`, `169.254.169.253/32`, `metadata.google.internal` resolved IPs)
   - `SCOPE_CONTAINER_BRIDGE` (dynamically populated from local `docker0`/`podman0`/`cni0`/`virbr0` netlink subnets)
   - `SCOPE_LINK_LOCAL` (`169.254.0.0/16`, `fe80::/10`)
   - `SCOPE_RFC1918_ULA` (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, `100.64.0.0/10`)
   - `SCOPE_PUBLIC_WAN` (all remaining global unicast)
   - **Cloud Metadata Hard Invariant:** Access to `SCOPE_CLOUD_METADATA` is **unconditionally blocked (`-EPERM` at LSM + `TC_ACT_SHOT`)** for `WEB_BROWSER`, `OFFLINE_APP`, `UNTRUSTED_NEW`, container cgroups, and ANY tainted process! Only verified Tier-0 `cloud-init`/`waagent`/`amazon-ssm-agent` (when present) may reach metadata endpoints.
2. **ARP / NDP Spoof & Rogue Router Advertisement Detector (XDP Plane 0):**
   - Maintains a fixed 4,096-slot kernel table `hw_l2_neighbor_map` mapping `(ifindex, ip) -> (mac[6], first_seen_ns, flap_count, is_gateway, pending_req_ns)`.
   - **ARP Spoof Guard:** Detects (i) unsolicited ARP Reply (`op == 2`) without a matching outbound ARP Request within the prior 5 seconds, (ii) Gratuitous ARP overwriting the pinned default-gateway MAC, and (iii) rapid MAC flapping ($\ge 3$ MAC changes in 30 s) $\rightarrow$ `XDP_DROP` + `HW_ALERT_ARP_SPOOF`.
   - **NDP & Rogue RA Guard:** Detects unsolicited IPv6 Neighbor Advertisements (`ICMPv6 type 136`, `Override=1`) altering the gateway link-layer address AND **Rogue Router Advertisements (`ICMPv6 type 134`)** from any source MAC/link-local address not matching the learned/pinned upstream router $\rightarrow$ `XDP_DROP` + `HW_ALERT_ROGUE_RA`.
3. **East-West Sweep & Service Pivot Detector:**
   - Tracks per-lineage unique `(dst_ip, dst_port)` fan-out inside `SCOPE_RFC1918_ULA` + `SCOPE_CONTAINER_BRIDGE` over 30 s and 5 m sliding windows (compact 32-slot Bloom/HLL sketch per active lineage).
   - **Horizontal Sweep Trigger:** $\ge 8$ distinct internal hosts on the same port within 30 s, OR $\ge 15$ distinct ports on a single internal host within 30 s by a non-scanner lineage $\rightarrow$ immediate `L2 PIVOT_BLOCK` (drops all further east-west new flows for that lineage).
   - **High-Value Pivot Port & Unix Socket Guard:** Strictly gates outbound internal connections to **SMB (`445`)**, **SSH (`22`)**, **WinRM (`5985`/`5986`)**, **RDP (`3389`)**, **Kubernetes API/Kubelet (`6443`/`10250`/`10255`)**, **Docker/containerd TCP (`2375`/`2376`)**, **etcd/Redis/Postgres (`2379`/`6379`/`5432`)**, and Unix socket connects (`lsm/socket_connect` on `AF_UNIX`) targeting `/var/run/docker.sock`, `/run/containerd/containerd.sock`, `/run/podman/podman.sock`, or `/run/systemd/private`. Unauthorized access by `WEB_BROWSER`, `OFFLINE_APP`, `UNTRUSTED_NEW`, or any tainted lineage (`TAINT_MEMFD`, `TAINT_DOWNLOADS_ORIGIN`, `TAINT_FD_PASSED_SCM_RIGHTS`) is **synchronously blocked** (`L2`/`L3`).

---

## 6. Pillar E — Fire-and-Forget Autonomous Policy Synthesis & Graduated Non-Intrusive Containment (`hearthwall_autopolicy`)

> **Zero-Popup Design Mandate:** Users must never be interrupted with cryptic "Allow python3 to connect to 142.250.x.x:443?" dialogs. Security must be autonomous, mathematically calibrated, self-healing, and incapable of causing accidental user lockout.

### 6.1 Tier-0 Distro Provenance Capability Envelopes

At boot and via `inotify`/package-hook sync (RPM SQLite DB, DPKG `/var/lib/dpkg/status` + `.md5sums`, Pacman local DB, OSTree/fs-verity, Flatpak manifest), Plane 4 builds a signed inode-to-capability table (`hw_pkg_inode_map`) mapping every installed binary `(dev, ino, i_generation, sha256_prefix)` into **8 safe capability envelopes**:

| # | Capability Class | Example Binaries | Permitted Scopes | Permitted Protocols / Ports | Hard Behavioral & Invariant Bounds |
|---|---|---|---|---|---|
| 0 | **`OFFLINE_APP`** | `evince`, `gimp`, `jq`, `grep`, `tar`, `ffmpeg`, `libreoffice` (offline) | None (Loopback IPC only) | Loopback only | Any WAN/LAN/Cloud-Metadata egress $\rightarrow$ immediate `L2` block + `L3` if tainted |
| 1 | **`LOOPBACK_ONLY`** | Local DB helpers, `pipewire`, `cups-browsed` local, `dbus` helpers | `SCOPE_LOOPBACK` only | TCP/UDP loopback | Zero non-loopback egress permitted |
| 2 | **`LAN_SERVICE`** | `avahi-daemon`, `cupsd`, `smbd`, `syncthing` (LAN mode) | `LOOPBACK`, `LAN` (`RFC1918`/`ULA`/`mDNS`) | Service-scoped LAN ports | Zero WAN exfiltration (`PCR_15m` capped), zero cloud metadata, zero raw sockets |
| 3 | **`SYSTEM_UPDATER`** | `apt`, `dnf`, `pacman`, `fwupd`, `flatpak`, `snapd` | `PUBLIC_WAN` (signed mirrors) | TCP 80/443 (HTTPS) | Strict DNS coherence, expected TLS stack, zero LAN pivot, zero inbound accept, zero reverse-shell cadence |
| 4 | **`WEB_BROWSER`** | `firefox`, `chromium`, `brave`, `epiphany` | `PUBLIC_WAN`, `LOOPBACK` (opt. LAN web UI) | TCP/UDP 80/443 (HTTP/TLS/QUIC), ECH & DoH allowed | **Hard Block:** Cloud metadata, LAN pivot ports (445/22/6443/2375), raw/AF_PACKET, `stdin==sock`, TLS-stack dissonance |
| 5 | **`DEV_TOOL`** | `git`, `cargo`, `npm`, `python3`, `node`, `ssh`, `curl`, `docker-cli` | `PUBLIC_WAN`, `LAN`, `LOOPBACK` | Scoped TCP/UDP; tracks `interpreter_script_hash` | Elevated scrutiny on `DOWNLOADS_ORIGIN`/`MEMFD`/`SCRIPT_HOST`; zero cloud metadata; reverse-shell & beacon SPRT active |
| 6 | **`VPN_TUNNEL`** | `wg-quick`/`wireguard`, `openvpn`, `tailscaled`, `charon` | `PUBLIC_WAN` + Tunnel | Explicit **Encapsulation Gate** exemption (GRE/ESP/WireGuard/UDP tunnel) | Strict binary SHA-256 & Tier-0 provenance check; inner tunnel traffic re-inspected on virtual interface |
| 7 | **`UNTRUSTED_NEW`** | Unpackaged binaries, `/tmp`, `/dev/shm`, `~/Downloads`, unsigned scripts | Scoped `PUBLIC_WAN` (starts in `L1` watch) | TCP/UDP 80/443 only with valid Wire DNS | **Hard Block:** Cloud metadata, LAN pivot ports, raw/AF_PACKET/AF_VSOCK, encap tunnels, unauthorized DoH/ECH; aggressive beacon/exfil/shell scoring |

### 6.2 Anti-Poisoning Conformal Silent Calibration

To adapt silently to each host's legitimate workloads without popups **and** without allowing an APT to poison the baseline during installation or via slow drift:

1. **Vovk Mondrian Conformal Prediction (Distribution-Free p-Values):**
   - For each capability class $c \in \{0..7\}$ and behavioral dimension $d \in \{\text{beacon}, \text{exfil}, \text{dns\_tunnel}, \text{proto\_coherence}, \text{pivot}\}$, Plane 4 maintains a bounded calibration multiset $\mathcal{D}_{\text{cal}}^{(c,d)}$ of size $M = 512$ nonconformity scores $A_j$ collected strictly from clean historical observations.
   - Given a new observation with nonconformity score $A_t$, its exact finite-sample conformal p-value is:
     $$p_t^{(d)} = \frac{\left|\{j \in \mathcal{D}_{\text{cal}}^{(c,d)} : A_j \ge A_t\}\right| + 1}{M + 1}$$
   - **Exchangeability Guarantee:** Under benign behavior $H_0$, $\Pr(p_t^{(d)} \le \epsilon) \le \epsilon$ holds for **any** underlying traffic distribution (heavy-tailed, bursty, bimodal) without assuming Gaussianity!
2. **Strict Provenance Gating (Zero-Day / Boot-Time Poisoning Immunity):**
   - A sample $A_t$ is **NEVER** admitted into $\mathcal{D}_{\text{cal}}^{(c,d)}$ if the originating flow/process carries ANY of:
     `TAINT_MEMFD | TAINT_LD_PRELOAD | TAINT_PTRACE | TAINT_UNPACKAGED | TAINT_DOWNLOADS_ORIGIN | TAINT_FD_PASSED_SCM_RIGHTS | TAINT_PRIV_ESC | TAINT_RAW_SOCK | TAINT_DESYNC_EVASION`
     or belongs to `UNTRUSTED_NEW`.
   - Even for clean Tier-0 binaries, new observations must survive a **24-hour quarantine delay** without generating any `L2+` alert before entering $\mathcal{D}_{\text{cal}}$.
3. **Page CUSUM Drift Caps (Anti-"Boiling Frog" Protection):**
   - An APT may attempt to gradually shift a host's baseline by increasing covert exfil or beacon regularity by 1–2% per epoch.
   - Each stratum $(c,d)$ retains an **immutable signed Tier-0 prior anchor** $(\mu_0, \sigma_0)$ shipped with HearthWall.
   - Calibration updates are capped to a maximum per-epoch centroid shift $|\mu_{e} - \mu_{e-1}| \le 0.05\sigma_0$, AND a two-sided Page CUSUM statistic tracks cumulative departure from the immutable anchor $\mu_0$:
     $$S_e^+ = \max\!\left(0,\; S_{e-1}^+ + \frac{\bar{A}_e - \mu_0}{\sigma_0} - k\right), \quad k = 0.5$$
   - If $S_e^+ > h$ ($h = 5.0$), HearthWall **freezes baseline adaptation** for stratum $(c,d)$, reverts the upper tail quantile to the Tier-0 prior, and emits `HW_ALERT_BASELINE_DRIFT_POISONING`!

### 6.3 Multi-Pillar Evidence Fusion & Graduated 5-Level Containment (`L0` $\rightarrow$ `L4`)

HearthWall never relies on a single brittle threshold. It combines independent signals across Pillars A–D using three mathematically layered decision rules:

1. **Tier-0 Hard Invariants (Deterministic, Zero False-Positive Structural Violations):**
   Bypass statistical waiting and act synchronously/immediately when an exploit-only structural invariant breaks:
   - `TAINT_MEMFD` + outbound external connection (non-exempt) $\rightarrow$ **`L3`** (or **`L4`** if combined with shell cadence / C2 / pivot).
   - `TAINT_FD_PASSED_SCM_RIGHTS` + lateral pivot or cloud metadata $\rightarrow$ **`L3` / `L4`**.
   - `TAINT_PTRACE` + `HW_SIG_TLS_STACK_DISSONANCE` (in-memory implant) $\rightarrow$ **`L4`**.
   - Cloud metadata access (`169.254.169.254`, `fd00:ec2::254`, etc.) from `WEB_BROWSER` / `UNTRUSTED_NEW` / container / tainted task $\rightarrow$ **`L3`**.
   - `HW_FLAG_DESYNC_EVASION` (TCP overlap payload hash mismatch) $\rightarrow$ immediate packet drop + **`L2`/`L3`**.
   - `HW_TAINT_STDIN_IS_SOCK` + reverse-shell cadence ($S_{\text{shell}} > 0.65$) $\rightarrow$ **`L3` / `L4`**.
   - Dual-Plane Cross-View rootkit unhook detected $\rightarrow$ **`L4`** fail-closed alert + `inet avfw` recovery.
2. **Brown-Corrected Fisher Combined Probability Test (Cross-Pillar Fusion):**
   For correlated conformal p-values $p_1, \dots, p_K$ across independent pillars (A: Packet/Desync, B: Identity/Taint, C: Proto/DNS/TLS, D: Beacon/Exfil/Pivot):
   $$X^2 = -2 \sum_{k=1}^{K} \ln p_k \;\approx\; c \cdot \chi^2_{f}$$
   where scaling factor $c = \frac{\text{Var}(X^2)}{2\mathbb{E}[X^2]}$ and effective degrees of freedom $f = \frac{2(\mathbb{E}[X^2])^2}{\text{Var}(X^2)}$ incorporate empirical inter-pillar covariance $\text{Cov}(-2\ln p_i, -2\ln p_j)$ (Kost & McDermott / Brown approximation), yielding a calibrated joint p-value $p_{\text{joint}}$.
3. **Temporal Wald SPRT Accumulation:**
   Integrates persistent weak/medium signals over time so a stealthy APT crossing multiple windows reliably crosses $A = \ln\frac{1-\beta}{\alpha}$ while transient benign spikes decay back to $0$.

#### 6.3.1 Graduated 5-Level Response Matrix & 0.0% Accidental Lockout Proof

| Level | State Name | Trigger Condition | Kernel / System Enforcement Action | User Impact |
|---|---|---|---|---|
| **`L0`** | **`PASS`** | $p_{\text{joint}} > 0.05$, no hard invariant | Zero-overhead fast path (< 500 ns) | None |
| **`L1`** | **`TELEMETRY`** | Single weak/medium anomaly ($p_{\text{joint}} \in (10^{-3}, 0.05]$) OR `UNTRUSTED_NEW` initial flow | Promote flow to `HW_PRIO_P3_PINNED` (anti-eviction), enable full 16 KiB `rb_hw_dpi` tap + beacon ring tracking | **Zero disruption** |
| **`L2`** | **`THROTTLE / TARPIT / PIVOT_BLOCK`** | Moderate multi-signal anomaly ($p_{\text{joint}} \in (10^{-5}, 10^{-3}]$) OR single-pillar high score (e.g. high upload from clean `DEV_TOOL`) | Non-intrusive containment: TC EDT pacing (`skb->tstamp` caps suspicious egress flow to 64 KiB/s), TCP receive-window clamp tarpit, and hard-block *only* secondary pivot/metadata/raw/DNS-tunnel actions | **Benign sessions continue smoothly; zero lockout** |
| **`L3`** | **`SURGICAL_FLOW_SEVER`** | **Two+ independent pillars** corroborate ($p_{\text{joint}} \le 10^{-5}$ with $\ge 2$ pillars active) OR Flow-level Tier-0 Hard Invariant | Mark `HW_SK_FLAG_REVOKED`, bump `global_policy_epoch`, drop 5-tuple in `hw_flow_slab` + TC `RST`, terminate exact socket via `sock_kill.bpf.c` (`bpf_sock_destroy`) | **Only offending flow severed; user desktop & SSH untouched** |
| **`L4`** | **`LINEAGE_CGROUP_FREEZE`** | Severe multi-pillar APT confirmation ($p_{\text{joint}} \le 10^{-7}$ + SPRT $\ge A$) OR Lineage-level Hard Invariant (`PTRACE`+TLS dissonance, `MEMFD`+rev-shell, rootkit unhook) | Insert `cgroup_id` into `quarantine_cgroup_map` & `lineage_hash` into `quarantine_lineage_map`, sweep all lineage sockets via `iter/tcp`+`iter/udp` `bpf_sock_destroy`, write `1` to `cgroup.freeze` (forensic freeze; never freezes PID 1, display manager, or active SSH management cgroup!) | **Compromised tree frozen cleanly; host stays accessible** |

**Formal Safety Bound (0.0% Accidental User Lockout Guarantee):**
- **Rule 1 (No Single-Signal Hard Sever):** No single statistical anomaly (from any one pillar alone) without a Tier-0 Hard Invariant can escalate past **`L2`**. Even if a single pillar's p-value reaches its floor $1/(M+1) \approx 1.95 \times 10^{-3}$, the single-pillar cap strictly bounds response to `L1`/`L2`.
- **Rule 2 (Management & Desktop Immunity):** `L4 LINEAGE_CGROUP_FREEZE` enforces an immutable kernel exclusion set (`pid == 1`, active `sshd` management cgroup, compositor/login session root cgroup, and `hearthd` itself); compromised child processes spawned inside a user session are isolated by sub-lineage (`quarantine_lineage_map`) or targeted `L3` flow sever without ever freezing the user's terminal or desktop!

---

## 7. Concurrency Model, eBPF Verifier Compliance & Fail-Safe Guarantees

### 7.1 Lockless Concurrency & Memory Ordering Model

- **Zero Global Locks on Data Plane:** `hw_flow_slab` never acquires a global lock. Steady-state updates to existing entries use per-entry atomic primitives (`__sync_fetch_and_add` for byte/packet counters) and a 32-bit **seqlock** (`entry->seq_lock`) for multi-field TCP state updates. Bucket insertion/eviction uses a per-bucket sharded lock array (`BPF_MAP_TYPE_ARRAY` of `struct bpf_spin_lock`, 1 lock per 16 buckets = 1,024 shards) held **only on cold flow creation/eviction** ($\approx 40\text{ ns}$).
- **Double-Buffered Atomic Policy Swaps:** Extends HearthAV's proven `SLOTS()` (`ARRAY_OF_MAPS`) pattern (`blocklist_v4_outer`, `blocklist_v6_outer`, `outgoing_slots`, plus new `hw_cap_policy_outer` and `hw_scope_lpm_outer`). Plane 4 writes all policy updates into inactive slot `1 - active`, issues a full memory barrier via `bpf_map_update_elem(&active_slot_idx, &zero, &next, BPF_ANY)`, and then atomically increments `global_policy_epoch` — guaranteeing readers never observe torn policy state.
- **Ring Buffer Concurrency:** `rb_hw_dpi` and `rb_hw_alert` use `BPF_MAP_TYPE_RINGBUF` (lockless kernel MPSC with `smp_store_release` / `smp_load_acquire`). On ring full, the kernel atomically increments `delivery_stats` drop counters and **never retries or sleeps**.

### 7.2 eBPF Verifier Compliance Engineering (Linux 6.1 LTS / 6.6+)

- **Strict Stack Budget:** Every BPF function keeps stack frames $\le 256$ B (hard limit 512 B) by placing scratch structs (e.g., SipHash state, parsed header cursor) in per-CPU `BPF_MAP_TYPE_PERCPU_ARRAY` scratchpads (`hw_scratch_cpu`).
- **Strictly Bounded Loops:** Every loop has a compile-time constant bound (`#pragma unroll` or `bpf_loop` with hard upper bound): 4-way slab probe (`4`), IPv6 ext header walk (`6`), DNS compression hops (done in userspace Rust, zero complex parsing in BPF!), overlap slot check (`4`).
- **Complexity Budgeting (< 1M verifier states):** Modularized via `static __noinline` global subprograms (BPF-to-BPF calls, independently verified by Linux $\ge 5.10$) and `BPF_MAP_TYPE_PROG_ARRAY` tail calls separating `XDP_PARSE` $\rightarrow$ `XDP_SYNCOOKIE` / `XDP_L2_GUARD` and `TC_STATEFUL` $\rightarrow$ `TC_DPI_TAP` / `TC_EDT_SHAPE`.
- **CO-RE Portability:** Follows `core_types.h` (`preserve_access_index` minimal BTF projections) with `bpf_ksym_exists()` weak-kfunc checks for `bpf_sock_destroy` and `bpf_tcp_raw_check_syncookie_*`.

### 7.3 Fail-Safe Degradation & Recovery Guarantees

| Failure Mode | Deterministic Fail-Safe Behavior |
|---|---|
| **Userspace Daemon (`hearthd`) Crash / OOM / Kill** | Kernel XDP/TC/LSM planes continue enforcing last valid double-buffered slot and `hw_flow_slab` at line rate; `inet avfw` remains loaded; systemd restarts `hearthd` and re-attaches without dropping active flows. |
| **Ring Buffer Overflow under Extreme Flood** | `bpf_ringbuf_reserve()` returns `NULL` $\rightarrow$ increment `delivery_stats.hw_dpi_dropped` / `hw_alert_dropped`, continue synchronous kernel enforcement with zero packet stall. |
| **SYN / UDP Flood Exhausting Flow Slab** | `P3_PINNED` flows are mathematically protected from eviction; `P0` saturation auto-engages XDP Stateless SYN-Cookie Shield at NIC line rate. |
| **Boot / Early Init Race or Corrupt Policy Checkpoint** | `compile.rs` loads `inet avfw` atomically in early boot; corrupt checkpoint triggers `compile.rs::recovery()` (preserving SSH port 22, DHCP, ICMP, established flows) or `local_recovery()` (loopback-only lock) rather than leaving the host unprotected or bricked. |
| **Kernel Rootkit Unhooks XDP, TC, LSM, or `inet avfw`** | Dual-Plane Cross-View Invariant Checker detects parity mismatch within $\le 2\text{ s}$, triggers atomic `inet avfw` reload, engages fail-closed posture, and raises immutable `HW_ALERT_ROOTKIT_UNHOOK`. |

### 7.4 Mapping to Research Branch 3 Verification Hypotheses (`STATE.json`)

| Pillar | Hypotheses | Verification Target in HearthWall Architecture |
|---|---|---|
| **A — Stateful Packet & Anti-Desync** | `H1`, `H2` | RFC 793/5961/7323 strictness, Linux-coherent TCP overlap hash-conflict drop, RFC 5722/6946/8200/5095 frag/ext-hdr rejection, 65,536-flow SipHash-2-4 slab ($\le 16$ MiB), Priority-Pinned Eviction, XDP SYN-Cookie shield |
| **B — Process Lineage & Identity** | `H3`, `H4` | 128B Cryptographic Socket Identity Tuple (all UIDs including `uid < 1000`), 15-bit monotonic taint propagation (6 v1 + 9 Pillar B bits), O(1) continuous `sendmsg`/`recvmsg` generation-epoch revocation (`ptrace`/`SCM_RIGHTS`/`priv_esc`), `AF_PACKET`/`SOCK_RAW`/`AF_VSOCK`/`AF_XDP`/`AF_BLUETOOTH`/`AF_NETLINK`/encap/`io_uring` parity |
| **C — Zero-Decryption Proto Coherence** | `H5`, `H6` | JA4/JA4S/ECH/SNI + TLS-stack-vs-process dissonance + DNS RRset/TTL cache, RFC 9001 v1/v2 QUIC Initial unprotection (`JA4Q`), DNS tunneling & DoH/DoQ/DoT bypass, SSH HASSH & protocol-port coherence |
| **D — Standalone APT Behavior & Pivot** | `H7`, `H8` | 64-slot O(1) beacon ring ($CV$/$QCD$/ACF/Lomb-Scargle/SPRT against 0–50% jitter), 1m/15m/6h PCR slow-and-low exfil + covert ICMP/DNS/QUIC, reverse-shell cadence + `stdin==sock`, Cloud-Metadata/ARP-NDP-RA/East-West pivot guard |
| **E — Fire-and-Forget Autopolicy** | `H9`, `H10` | 8 Tier-0 capability envelopes, Vovk Mondrian conformal p-values + provenance gating + CUSUM drift caps, Brown-corrected Fisher $\chi^2$ + SPRT + Hard Invariants $\rightarrow$ `L0`–`L4` with 0.0% accidental lockout |
| **F — Unified Wargame & Seams** | `H11`, `H12` | Dual-Plane Cross-View anti-unhook invariants, XDP$\leftrightarrow$TC$\leftrightarrow$LSM$\leftrightarrow$`inet avfw` seam closure, multi-stage APT kill-chain red-team exercises |
| **G — Fuzzing, Perf & eBPF Verification** | `H13`, `H14` | Fast-path $< 500\text{ ns}$, slab memory $\le 16\text{ MiB}$, zero verifier regressions across Linux 6.1/6.6+, differential fuzzing of TCP/Frag/DNS/TLS/QUIC parsers |
