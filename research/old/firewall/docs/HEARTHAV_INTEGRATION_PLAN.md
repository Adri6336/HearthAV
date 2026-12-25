# HearthWall -> HearthAV Core Integration Plan (Cycle 8 — Pillar G: H14)

**Program:** HearthAV Research Branch 3 — HearthWall Autonomous APT-Resistant Stateful Linux Firewall  
**Target Codebase:** `HearthAV/core` (Unified CO-RE eBPF Plane + Zero-Unsafe Rust Workspace)  
**Verified eBPF Blueprints:**
- `research_firewall/blue/ebpf_blueprints/hw_xdp_stateful.bpf.c` (Pillar A XDP fast-path, max stack `272 B`)
- `research_firewall/blue/ebpf_blueprints/hw_lsm_identity.bpf.c` (Pillar B BPF-LSM identity & self-defense, max stack `256 B`)
- `research_firewall/blue/ebpf_blueprints/hw_tc_sockops_dpi.bpf.c` (Pillars C/D TC + SockOps zero-blocking tap & L3/L4 `bpf_sock_destroy` iterators, max stack `336 B`)
- Static/ABI Verification Report: `research_firewall/reports/cycle8_ebpf_verification.json` (`100% PASS`, `0` warnings, `0` dynamic frames, max BPF stack `336 B <= 512 B`)

---

## 1. Architectural Invariants & Integration Philosophy

HearthAV's existing kernel plane (`HearthAV/core/bpf/plane.bpf.c`) establishes five non-negotiable engineering invariants that HearthWall preserves **100% intact**:

1. **One ELF, One Map Namespace, One Loader:** All XDP, TC, SockOps, BPF-LSM, cgroup, and socket-iterator programs compile into a single CO-RE object (`plane.o`) embedded in `hearthd` by `crates/hearth-bpf/build.rs` and loaded via `libbpf-rs`. No cross-loader map reuse and no `bpffs` pin files.
2. **Zero Userspace Wait on the Kernel Data Plane:** Every synchronous kernel verdict (XDP packet drop/SYN-cookie `XDP_TX`, LSM socket identity/taint/non-IP/BPF-load refusal, TC L3 `TC_ACT_SHOT`, L2 EDT pacing) executes in O(1) inside kernel context. Deep protocol parsing (TLS JA4, QUIC v1/v2 Initial unprotection, DNS RRset/DGA/tunneling, SSH HASSH) and statistical behavior analysis (`HwBeaconRing` spectral/SPRT/martingale) consume lockless `BPF_MAP_TYPE_RINGBUF` taps asynchronously.
3. **Zero-Unsafe Userspace Enforcement Logic:** Every new Rust crate (`hearth-wall-dpi`, `hearth-wall-behavior`, `hearth-wall-autopolicy`) enforces `#![forbid(unsafe_code)]` and `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]`, matching `hearth-abi`, `hearth-fusion`, and `hearth-crossview`. All FFI stays strictly isolated in `hearth-bpf` (`libbpf-rs`) and `hearth-netlink` (`libnftables.so.1`).
4. **Full All-UID Kernel Coverage Without Polluting Desktop Learning:** System daemons (`uid == 0` and `uid < 1000`) receive full 128-byte socket identity stamping, 15-bit monotonic taint propagation, non-IP/encapsulation gating, and non-root-exempt `lsm/bpf` enforcement — while strictly preserving HearthAV's `hearth_abi::Event::parse_privileged()` boundary so system-daemon telemetry never contaminates a desktop user's personal `hearth-fusion` learning graph.
5. **Bounded Fixed-Slab Memory & Zero Modal Popups:** Total kernel map + ringbuf footprint stays strictly bounded (`<= 48 MiB` kernel maps + `<= 36 MiB` userspace fixed slabs), and Pillar E autonomous policy emits **zero** blocking desktop popups.

---

## 2. Exact File-by-File Changes to `HearthAV/core/bpf/`

### 2.1 `HearthAV/core/bpf/plane.bpf.c`
Retain the single compilation unit and add the two new HearthWall modules alongside the existing includes (keeping a single `char LICENSE[] SEC("license") = "GPL";`):

```c
// Existing headers & includes
#include "include/core_types.h"
#include "include/hearth_maps.h"
#include "sensor.bpf.c"
#include "gate.bpf.c"
#include "self.bpf.c"
#include "net_lsm.bpf.c"
#include "net_cgroup_fallback.bpf.c"
#include "sock_kill.bpf.c"
// New HearthWall CO-RE modules (compiled into the same plane.o ELF)
#include "xdp_stateful.bpf.c"      // Adapted from hw_xdp_stateful.bpf.c
#include "tc_sockops_dpi.bpf.c"    // Adapted from hw_tc_sockops_dpi.bpf.c
```

Add `<linux/if_ether.h>`, `<linux/if_arp.h>`, `<linux/in.h>`, `<linux/ip.h>`, `<linux/ipv6.h>`, `<linux/tcp.h>`, `<linux/udp.h>`, `<linux/icmpv6.h>`, and `<linux/pkt_cls.h>` at the top of `plane.bpf.c` (all present in x86-64 Linux UAPI headers already passed via `-I/usr/include/x86_64-linux-gnu` in `hearth-bpf/build.rs`).

### 2.2 `HearthAV/core/bpf/include/core_types.h`
Extend the existing `preserve_access_index` CO-RE projections with the exact fields required by `hw_lsm_identity.bpf.c` and `hw_tc_sockops_dpi.bpf.c`:
- `struct file`: add `void *private_data;` (for `lsm/file_receive` `SCM_RIGHTS` socket inspection).
- `struct cred`: add `struct { unsigned int val; } euid;` (for `lsm/task_fix_setuid` non-exec privilege escalation detection).
- `struct task_struct`: add `unsigned int flags;` (for `PF_IO_WORKER` detection on `io_uring` worker threads).
- `struct sock_common`: add `unsigned char skc_reuseport;`, `__be32 skc_rcv_saddr;`, `struct { __u8 bytes[16]; } skc_v6_rcv_saddr;`, and `__u64 skc_cookie;` (for dual-stack `SO_REUSEPORT`, LSM Cross-View 5-tuple export, and L3 surgical `bpf_sock_destroy`).

### 2.3 `HearthAV/core/bpf/include/hearth_abi.h`
Preserve 100% wire compatibility with existing `V1_SIZE == 88` and `V2_SIZE == 128` (`struct frame`), and extend:
- **15-Bit Monotonic Taint Flags (`enum hw_taints`):** Expand the 6-bit `enum taints` bitspace cleanly with the 15-bit Pillar B taint mask (`HW_TAINT_MEMFD = 1<<0` .. `HW_TAINT_BPF_TAMPER = 1<<14`) stored in `hw_bpf_sock_identity.taint_bitmask` and `hw_task_state.taint_bitmask`, while maintaining backwards-compatible mapping into `frame.taint_flags`.
- **Exact 128-Byte `struct hw_bpf_sock_identity`:** Add `_Static_assert(sizeof(struct hw_bpf_sock_identity) == 128, "128B ABI")` matching `hw_identity_engine.h` across all 28 field-offset assertions.
- **Ringbuf Wire Headers:** Add `struct hw_lsm_alert_evt` (`64 B`), `struct hw_dpi_tap_hdr` (`72 B`), `struct hw_beacon_sample` (`64 B`), and `struct hw_sever_result` (`24 B`) — all 8-byte aligned with zero padding holes.
- **Reason Codes:** Append Pillar A/B/D reason codes (`HW_XDP_REASON_*`, `HW_LSM_REASON_*`, `HW_BEH_REASON_*`) in non-overlapping numeric bands (`100..499`) so existing `enum reason` (`0..10`) remains unchanged for legacy desktop consumers.

### 2.4 `HearthAV/core/bpf/include/hearth_maps.h`
Add the HearthWall CO-RE maps to the unified map namespace with explicit memory budgets:

| Map Name | BPF Map Type | Key -> Value | Max Entries | Est. Kernel RAM | Owner Module |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `hw_xdp_cfg_map` | `ARRAY` (`RDONLY_PROG`) | `u32` -> `hw_xdp_cfg` (32 B) | 1 | < 4 KiB | `xdp_stateful.bpf.c` |
| `hw_xdp_flow_lru` | `LRU_PERCPU_HASH` | `hw_xdp_flow_key` (40 B) -> `hw_xdp_flow_entry` (64 B) | 65,536 | ~6.8 MiB / core (tuned to 16,384 on <= 4 GiB hosts) | `xdp_stateful.bpf.c` |
| `hw_xdp_pinned_map` | `HASH` (`NO_PREALLOC`) | `hw_xdp_flow_key` (40 B) -> `hw_xdp_flow_entry` (64 B) | 16,384 | <= 2.0 MiB (on-demand) | `xdp_stateful.bpf.c` |
| `hw_xdp_neighbor_map` | `HASH` (`NO_PREALLOC`) | `hw_xdp_neighbor_key` (24 B) -> `hw_xdp_neighbor_val` (24 B) | 1,024 | <= 64 KiB | `xdp_stateful.bpf.c` |
| `hw_xdp_crossview_map` | `LRU_HASH` | `hw_xdp_flow_key` (40 B) -> `hw_xdp_crossview_val` (40 B) | 32,768 | ~3.0 MiB | `xdp_stateful.bpf.c` |
| `hw_xdp_stats_map` | `PERCPU_ARRAY` | `u32` -> `hw_xdp_stats` (96 B) | 1 | < 4 KiB | `xdp_stateful.bpf.c` |
| `hw_sk_identity_map` | `SK_STORAGE` (`NO_PREALLOC`) | `int` -> `hw_bpf_sock_identity` (128 B) | dynamic (per live sk) | ~256 KiB @ 2k sockets | `net_lsm.bpf.c` |
| `hw_task_lineage_map` | `LRU_HASH` | `hw_lsm_task_key` (16 B) -> `hw_lsm_task_state` (96 B) | 65,536 | ~8.0 MiB (replaces/unifies `proc_lineage_map`) | `sensor.bpf.c` + `net_lsm.bpf.c` |
| `hw_bin_provenance_map` | `HASH` (`RDONLY_PROG`) | `hw_lsm_bin_key` (16 B) -> `hw_lsm_bin_policy` (32 B) | 16,384 | ~1.0 MiB | `sensor.bpf.c` + `net_lsm.bpf.c` |
| `hw_port_owner_map` | `HASH` (`NO_PREALLOC`) | `hw_lsm_port_key` (8 B) -> `hw_lsm_port_owner` (32 B) | 8,192 | <= 512 KiB | `net_lsm.bpf.c` |
| `hw_lsm_crossview_map` | `LRU_HASH` | `hw_lsm_cv_key` (40 B) -> `hw_lsm_cv_val` (32 B) | 32,768 | ~2.6 MiB | `net_lsm.bpf.c` |
| `hw_dpi_ringbuf` | `RINGBUF` | lockless DPI tap records (`328 B` / `1544 B`) | 8 MiB | 8.0 MiB | `tc_sockops_dpi.bpf.c` |
| `hw_beacon_ringbuf` | `RINGBUF` | lockless `hw_beacon_sample` (`64 B`) | 4 MiB | 4.0 MiB | `tc_sockops_dpi.bpf.c` |
| `hw_dpi_tap_state_map` | `LRU_HASH` | `hw_dpi_flow_key` (40 B) -> `hw_dpi_tap_state` (24 B) | 32,768 | ~2.4 MiB | `tc_sockops_dpi.bpf.c` |
| `hw_sockops_acc_map` | `SK_STORAGE` (`NO_PREALLOC`) | `int` -> `hw_sockops_acc` (32 B) | dynamic | ~64 KiB @ 2k sockets | `tc_sockops_dpi.bpf.c` |
| `hw_sever_cookie_map` | `HASH` (`RDONLY_PROG`) | `u64` -> `u32` | 8,192 | ~256 KiB | `tc_sockops_dpi.bpf.c` + `sock_kill.bpf.c` |
| `hw_sever_tuple_map` | `HASH` (`RDONLY_PROG`) | `hw_dpi_flow_key` (40 B) -> `u32` | 8,192 | ~512 KiB | `tc_sockops_dpi.bpf.c` |
| `hw_throttle_map` | `HASH` | `u64` (`cgroup_id`) -> `hw_throttle_cfg` (24 B) | 4,096 | ~256 KiB | `tc_sockops_dpi.bpf.c` |
| `hw_sever_directive_map` | `ARRAY` (`RDONLY_PROG`) | `u32` -> `hw_sever_directive` (24 B) | 1 | < 4 KiB | `sock_kill.bpf.c` |

### 2.5 `HearthAV/core/bpf/net_lsm.bpf.c`
Integrate `hw_lsm_identity.bpf.c` directly into `net_lsm.bpf.c`:
1. **Replace/Extend `sk_verdict_storage` with 128-byte `hw_sk_identity_map`:** Preserve existing `denied_prefix()`, `zone_dns_allow_map`, `outgoing_slots`, `app_retry()`, `stub_owners`, and `zone_stubs` semantics while stamping `hw_bpf_sock_identity` (`magic = 'HWSK'`) on every IPv4/IPv6 `socket_connect()` across **all UIDs** (`uid == 0`..`UINT32_MAX`).
2. **O(1) Continuous Generation-Epoch `lsm/socket_sendmsg`:** Run the fast-path epoch check (`sk_id->owner_start_ns == start_boottime && sk_id->last_checked_epoch == ts->gen_epoch && sk_id->bound_policy_epoch == *policy_epoch && !ts->frozen_inherited && !(eff_taint & HW_LSM_TAINT_HARD_DENY_MASK)`) BEFORE falling back to full slow-path re-evaluation, immediately revoking sockets tainted mid-session (ptrace, priv-esc, `SCM_RIGHTS`, L4 freeze) in `< 200 ns` p99.
3. **Add `SEC("lsm/socket_create")`:** Gate `AF_PACKET`, `AF_XDP`, `SOCK_RAW` (preserving Tier-0 `HW_DCAP_RAW_PING` ICMP-only exemption), `AF_VSOCK`, `AF_BLUETOOTH`, `NETLINK_NETFILTER`, `NETLINK_XFRM`, and covert encapsulation (`IPPROTO_IPIP`/`IPV6`/`GRE`/`ESP`) via `hw_bin_provenance_map`.
4. **Upgrade `SEC("lsm/socket_bind")`:** Retain existing zone/isolation `OPEN` refusal and add canonical dual-stack `(protocol, port)` `SO_REUSEPORT` hijack protection (`hw_port_owner_map`) so IPv6 wildcard binds cannot hijack IPv4 listeners.
5. **Add `SEC("lsm/file_receive")` & `SEC("lsm/uring_sqpoll")`:** Close `AF_UNIX` `SCM_RIGHTS` FD handoff bypasses (with zero-breakage exemptions for PID-1 systemd socket activation and verified same-`prov_family_id` sandbox brokers such as Firefox/Chromium) and enforce `io_uring` `PF_IO_WORKER` parity across all socket hooks.
6. **Export LSM Cross-View Observations:** Stamp external 5-tuples into `hw_lsm_crossview_map` on `socket_connect` / unconnected `socket_sendmsg` for reconciliation against `hw_xdp_crossview_map`.

### 2.6 `HearthAV/core/bpf/self.bpf.c`
Upgrade `self.bpf.c` to close the root-exemption gap identified in Cycle 1 & Cycle 3 (H4):
1. **Non-Root-Exempt `SEC("lsm/bpf")` (`guard_bpf4` / `guard_bpf3`):** Remove the `(__u32)bpf_get_current_uid_gid() != 0` bypass for BPF enforcement. When `self_protect_cfg.mode == 1` (not safemode and not inside an active signed maintenance window `mode == 2`), **default-deny `BPF_PROG_LOAD` for ALL callers including `uid == 0`**, exempting ONLY the cryptographically authenticated `hearthd` task verified by `(tgid, start_boottime, exe_dev, exe_ino)`!
2. **Expand Protected Object Tamper Gate:** In addition to `BPF_LINK_GET_FD_BY_ID` and `BPF_PROG_GET_FD_BY_ID`, also deny `BPF_MAP_GET_FD_BY_ID` and `BPF_LINK_DETACH` on any enrolled ID in `protected_bpf_objs`.
3. **Upgrade `SEC("lsm/ptrace_access_check")`:** Retain `-EPERM` refusal when targeting `daemon_task(target)`; for all other targets with `PTRACE_MODE_ATTACH`, set `HW_TAINT_PTRACE` and increment `target->gen_epoch` in `hw_task_lineage_map` so all existing open sockets of the traced process are immediately revoked on the next `sendmsg`.

### 2.7 `HearthAV/core/bpf/sensor.bpf.c`
1. **Unify `proc_lineage_map` -> `hw_task_lineage_map`:** Propagate all 15 monotonic taint bits (`ancestor_taint |= parent->taint_bitmask | parent->ancestor_taint`) and `frozen_inherited` across `FORK` and `SEC("lsm/bprm_committed_creds")` (closing cross-pillar Seam `WG_SEAM_05`: frozen-lineage exec escape into a new sub-cgroup!).
2. **Add `SEC("lsm/task_fix_setuid")`:** Detect non-exec privilege escalation (`new_euid == 0 && old_uid != 0`), set `HW_TAINT_PRIV_ESC`, and bump `gen_epoch`.
3. **Remove `uid >= 1000` Exclusion from Lineage Tracking:** In `emit()`, update `hw_task_lineage_map` for ALL UIDs (`0..UINT32_MAX`), while continuing to gate `rb_telemetry` desktop learning frames strictly via `monitored()` (`1000 <= uid < 60000`) and routing system-daemon alerts to `rb_priority` with `HOST_AUDIT_DROPS` accounting.

### 2.8 `HearthAV/core/bpf/sock_kill.bpf.c`
Replace the single `STATE(sweep_target, __u64)` with `hw_sever_directive_map` (`struct hw_sever_directive`):
- `HW_SEVER_MODE_L3_COOKIE` (mode `1`): surgical single-socket termination matching `hw_sever_cookie_map` (`sk->skc_cookie`) -> `0.0%` collateral disruption to healthy sibling flows in the same process/cgroup!
- `HW_SEVER_MODE_L4_CGROUP` (mode `2`) / `HW_SEVER_MODE_L4_LINEAGE` (mode `3`): terminates all established TCP and connected UDP sockets belonging to a quarantined cgroup/lineage while keeping existing prefix-feed sweep compatibility.
- Emits structured 24-byte `struct hw_sever_result` records via `bpf_seq_write`.

---

## 3. New Zero-Unsafe Rust Crates & Existing Crate Wiring

Add three workspace members to `HearthAV/core/Cargo.toml` (automatically matched by `members = ["crates/*", "bins/*"]`), all compiling with `#![forbid(unsafe_code)]` and `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]`:

### 3.1 `crates/hearth-wall-dpi` (Pillar C — Zero-Decryption Protocol Coherence)
- **Wires Up Existing `hearth-netlink::tls::ClientHelloTap`:** Currently `HearthAV/core/crates/hearth-netlink/src/tls.rs` implements a zero-unsafe 4,096-byte `ClientHelloTap` + FoxIO `ja4()` parser that is completely unused in production `hearthd`. `hearth-wall-dpi` consumes `hw_dpi_ringbuf` TCP chunks (`proto_kind == HW_DPI_KIND_TLS`, keyed by `(sock_cookie, 5-tuple)`), feeds them directly into `ClientHelloTap::push()` (supporting 1-byte / 5-byte TCP record splits up to 4,096 wire bytes), and correlates the resulting `(sni, ech, alpn, ja4)` against the process's `BinaryStackProfile` (`Firefox`, `Chrome`, `curl`, `apt`, `Python`, `OpenSSH`, `Untrusted`) and active DNS RRset bindings.
- **Modules inside `crates/hearth-wall-dpi/src/`:**
  - `lib.rs`: Fixed-capacity slab dispatcher (`DpiEngine`, bounded `<= 12 MiB` heap cap via pre-sized `Vec` pools, zero unbounded `HashMap` growth).
  - `tls.rs`: Re-exports/wraps `hearth_netlink::tls::ClientHelloTap` + adds `ServerHello` JA4S parsing, GREASE stripping, ECH policy gate, and binary-vs-TLS stack dissonance scoring.
  - `quic.rs`: Pure safe Rust RFC 9000 / RFC 9001 / RFC 9369 QUIC v1 & v2 Initial packet header-protection removal & AES-128-GCM payload decryption (using workspace `sha2` + `aes`/`aes-gcm` or self-contained zero-unsafe RFC primitives matching `hw_proto_dpi.c`), coalesced Initial handling, multi-packet CRYPTO reassembly -> feeds directly into `ClientHelloTap` for `JA4Q` + SNI + ALPN (`h3`, `doq`). Zero private keys, zero MITM.
  - `dns.rs`: Wire-level RFC 1035 DNS parser with strict compression-pointer jump cap (`<= 16`), CNAME-aware RRset/TTL binding cache (`A`/`AAAA`/`CNAME`/`HTTPS`/`SVCB`), 5-feature Shannon-entropy/unique-subdomain/NXDOMAIN DGA & tunneling detector, and DoH/DoT/DoQ bypass gate (preserving authorized `systemd-resolved` and Firefox/Chrome browser DoH).
  - `ssh.rs`: RFC 4253 SSH version banner + `SSH_MSG_KEXINIT` HASSH fingerprint extraction and protocol-port coherence check (detecting SSH-on-443 or non-SSH on port 22).

### 3.2 `crates/hearth-wall-behavior` (Pillar D — Feed-Independent Statistical & Topology Engine)
- **Consumes `hw_beacon_ringbuf` (64B `hw_beacon_sample`) & `lsm/socket_connect` events:**
- **Modules inside `crates/hearth-wall-behavior/src/`:**
  - `beacon_ring.rs`: Exact 1,024-byte `#[repr(C)] pub struct HwBeaconRing` (`const _: () = assert!(size_of::<HwBeaconRing>() == 1024);`) in bounded 4-way set-associative pair (`4,096` slots) and per-lineage aggregate (`1,024` slots) slabs. Implements IAT CV/QCD, quantized lag ACF, Lomb-Scargle/Bartlett PMR, payload-size CV, exponentially decayed Wald SPRT, and Vovk conformal power martingale.
  - `exfil.rs`: Multi-timescale (`1m` / `15m` / `6h`) asymmetric egress PCR, sustained slow-and-low exfiltration, ICMP asymmetric payload entropy, and QUIC high-padding covert channel detection.
  - `shell.rs`: Stateful bidirectional TCP `PSH` interactive frame-cadence detector (cleartext & TLS reverse shells) with verified 0.0% FPR exemptions on OpenSSH, WebSocket chat, gaming UDP, and HTTP/2 multiplexing.
  - `topology.rs`: Cloud metadata endpoint gate (`169.254.169.254`, `fd00:ec2::254`, `::ffff:169.254.169.254`, Alibaba/GCP/Azure endpoints; untainted Tier-0 `cloud-init` exempt), bounded 1,024-slot L2/L3 ARP/NDP/Rogue-RA guard synced directly into `hw_xdp_neighbor_map`, and east-west RFC1918/ULA fan-out + Docker/Kubernetes control-plane guard.

### 3.3 `crates/hearth-wall-autopolicy` (Pillar E — Zero-Popup Autonomous Policy & Response)
- **Modules inside `crates/hearth-wall-autopolicy/src/`:**
  - `provenance.rs`: Builds the 4-tier provenance inventory (`Tier0DistroVerified` .. `Tier3Untrusted`) from `hearth-fusion::packages::PackageIndex` (`/var/lib/dpkg/status` / RPM DB + ELF SHA-256 prefix) and syncs `(ino, dev) -> hw_lsm_bin_policy` into `hw_bin_provenance_map`.
  - `envelope.rs`: Zero-configuration capability envelopes (`OfflineApp`, `LoopbackOnly`, `SystemUpdater`, `WebBrowser`, `DevTool`, `VpnTunnel`, `SystemDaemon`, `UntrustedNew`) with verified zero-breakage exemptions.
  - `fusion.rs`: 2-hour APT cross-pillar evidence cache keyed by `(flow_id, lineage_id, isolated_cgroup_id)` (incorporating Seam `WG_SEAM_01`..`WG_SEAM_05` fixes), Fisher-combined multi-pillar p-value escalation, and graduated `L0_PASS -> L1_OBSERVE -> L2_THROTTLE -> L3_SURGICAL_FLOW_SEVER -> L4_LINEAGE_CGROUP_FREEZE` ladder.
  - `queue.rs`: Non-Floodable Priority Queue (`L4`/`L3` slots mathematically immune to `L1`/`L2` floods AND per-cgroup duplicate `L4` coalescing + heaviest-cgroup fair eviction from Seam `WG_SEAM_04`) paired with multi-pass RFC 8259 / ANSI / Unicode Bidi sanitization delegating to `hearth-crossview::sanitize`.

### 3.4 Exact Wiring Into Existing `HearthAV/core` Crates & Binaries

| Existing Crate / File | Concrete Integration Change |
| :--- | :--- |
| `crates/hearth-abi/src/lib.rs` | Add 15-bit `HW_TAINT_*` constants, new `Reason` variants, and `#![forbid(unsafe_code)]` decoders `HwLsmAlert::decode(&[u8; 64])`, `HwDpiTapHeader::decode(&[u8; 72])`, `HwBeaconSample::decode(&[u8; 64])`, and `HwSeverResult::decode(&[u8; 24])`. |
| `crates/hearth-bpf/build.rs` | Add `../../bpf/xdp_stateful.bpf.c` and `../../bpf/tc_sockops_dpi.bpf.c` to `cargo:rerun-if-changed`; keep `-Wall -Wextra -Werror -target bpf -O2 -g -D__TARGET_ARCH_x86` and add `-Wframe-larger-than=512` to enforce stack safety on every build. |
| `crates/hearth-bpf/src/live.rs` | Attach `hw_xdp_stateful_prog` to non-loopback interfaces (native XDP driver mode first, automatic `XDP_FLAGS_SKB_MODE` fallback on veth/virtio/drivers without native XDP); attach `hw_tc_dpi_tap_egress`/`ingress` via `BPF_LINK_TYPE_TCX` (kernel >= 6.6) with `clsact` fallback; attach `hw_sockops_beacon_tap` to root cgroup v2; register new LSM links (`bprm_committed_creds`, `task_fix_setuid`, `file_receive`, `socket_create`, `uring_sqpoll`) and expose `sever_cookie(cookie)` / `sever_cgroup(cg)` / `poll_dpi_ring()` / `poll_beacon_ring()`. |
| `crates/hearth-crossview/src/net_crossview.rs` | New module reconciling `hw_xdp_crossview_map` vs `hw_lsm_crossview_map` on each 5-second audit cycle (normalizing IPv4-mapped IPv6, excluding loopback), raising `CrossViewGhostFlow` / `LsmUnhookSuspected` / `XdpDetachSuspected` into `PrioritizedFindingQueue`. |
| `crates/hearth-fusion/src/lib.rs` | Feed `DpiVerdict` (TLS stack dissonance, DoH/DoT/DoQ bypass, DNS tunneling) and `BehaviorVerdict` (beacon SPRT/martingale, interactive shell, east-west sweep) into `Context { tls_mismatch, network_burst, .. }` and `Pipeline` advisory cards for enrolled desktop accounts only (`1000 <= uid < 60000`). |
| `crates/hearth-netlink/src/{lib,tls,runtime}.rs` | Make `tls::ClientHelloTap` & `ClientHello` public (`pub mod tls`) for `hearth-wall-dpi`; retain atomic `libnftables.so.1` `NFNL_MSG_BATCH` commits for `inet avfw` and export `inet avfw` chain drop counters to `hearth-crossview`. |
| `crates/hearth-contain/src/lib.rs` | Wire Pillar E `L4_LINEAGE_CGROUP_FREEZE` into existing cgroup v2 freezer controller while preventing freeze of root/system management cgroups (`/`, `init.scope`, `system.slice`, `hearthd.service`). |
| `bins/hearthd/src/{service,analysis,delivery,managed,readiness}.rs` | Single-writer event loop drains `hw_lsm_priority_rb`, `hw_dpi_ringbuf`, and `hw_beacon_ringbuf` on non-blocking `epoll` timers; applies `AutoPolicy` `L2`/`L3`/`L4` actions to BPF maps; publishes redacted delivery metrics (`xdp_drops`, `syncookies_issued`, `dpi_mirrored`, `l3_severs`, `l4_freezes`, `crossview_ghosts`) and verifies all new links in `readiness.rs` & `managed.rs`. |
| `bins/hearth-ctl/src/main.rs` | Add root-only CLI commands: `hearth-ctl wall-status`, `hearth-ctl wall-crossview`, `hearth-ctl wall-rollout <shadow\|autonomous\|strict>`, `hearth-ctl wall-neighbors`, and `hearth-ctl wall-unsever <cookie\|cgroup>`. |

---

## 4. Zero-Breakage 3-Stage Rollout Path

To guarantee `0.0%` workstation/server breakage across heterogeneous Linux distributions, HearthWall activates via a monotonic, administrator-auditable 3-stage rollout stored in `hearth-policy`:

| Stage | Mode Name | Kernel & Userspace Behavior | Exit Gate to Next Stage |
| :---: | :--- | :--- | :--- |
| **Stage 0** | **Shadow / Preview** (`wall-rollout shadow`) | All XDP, LSM, TC, and SockOps probes attach and run full parsing/telemetry, `hw_xdp_cfg.flags` logs anomalies without dropping, `AutoPolicy` caps response at `L1_OBSERVE`, `hw_lsm_self_cfg.mode = 0` (audit-only BPF load). **Zero packets dropped, zero sockets denied, zero popups.** | 72-hour soak with `0` unexpected Tier-0/1 breaks in `hearth-ctl delivery`, `0` ringbuf drops, `0` Cross-View false ghost flows. |
| **Stage 1** | **Autonomous Fire-and-Forget Default** (`wall-rollout autonomous`) | **Default production mode.** Enables XDP anti-desync + SYN-cookie `XDP_TX` flood shield + L2 ARP/NDP/Rogue-RA guard; enables full all-UID 128B LSM identity, 15-bit monotonic taint, non-IP/encapsulation gate, `SO_REUSEPORT` hijack gate, `io_uring` parity, and non-root-exempt `lsm/bpf` default-deny; enables Pillar C/D/E autonomous graduated `L0..L4` response (`L2` EDT throttle, `L3` surgical `bpf_sock_destroy`, `L4` isolated cgroup freeze). **Zero modal popups; 0.0% breakage on verified desktop/server workloads.** | Verified clean in `hearth-ctl wall-status` and `hearth-ctl managed-trial <uids...>`. |
| **Stage 2** | **Managed Strict / Lockdown** (`wall-rollout strict` + `/etc/hearthd/managed`) | Integrates with HearthAV's existing managed activation workflow (`hearth-ctl managed-ready <SHA256> <uids...>`): default-deny external egress via `outgoing_slots` + `inet avfw` nftables, guarded interpreter reader roster (`/etc/hearthd/readers`), no live policy edits or trial app overrides, and hard `L4` enforcement on any Cross-View tamper. | Continuous attestation via `/run/hearth-managed/ready` refreshed every `<= 30 s`. |

---

## 5. Atomic `libnftables` & Systemd FD-Store Handover Compatibility

HearthWall preserves HearthAV's zero-gap restart and atomic policy reload guarantees (`HearthAV/core/bpf/README.md`):

1. **Systemd FD-Store Generation Handover (`hearth-bpf-v2-`):**
   - On startup, `hearthd` loads the new `plane.o` generation, populates `hw_bin_provenance_map`, `hw_xdp_cfg_map`, `hw_xdp_neighbor_map`, and `outgoing_slots`, verifies its probe hooks, and submits **one bounded `FDSTORE=1` batch** naming every BPF link descriptor under `hearth-bpf-v2-<hook>` (LSM links, XDP interface links, TCX links, cgroup `sock_ops` link, `iter/tcp` + `iter/udp` links) alongside anonymous `AF_UNIX` inode-pin carrier sockets (`<= 160` FDs/socket).
   - **XDP / TCX Link Overlap Rule:** Because Linux allows only one XDP link per `(ifindex, mode)` simultaneously, `hearthd` uses `bpf_link_update()` on the retained XDP link FD received from PID 1 (`NFileDescriptorStore`) to atomically swap the XDP program pointer in-place with **zero packet-drop window** and **zero detach gap** (preventing a false `XdpDetachSuspected` Cross-View alert during restart!). TCX links (`BPF_F_REPLACE`) similarly update atomically in-place.
   - Only after the systemd manager barrier and SHA-256 link-ID retention verification succeed does `hearthd` retire the prior generation's LSM/cgroup links and commit the private `coverage.handover` ledger entry.
2. **Atomic `libnftables` Batch Synchronization:**
   - `hearth-netlink::runtime::transact()` continues to submit every `inet avfw` policy update as a single `NFNL_MSG_BATCH` via `libnftables.so.1` with the 30-second confirmation/rollback window.
   - `hearthd` increments `global_policy_epoch` and flips `active_slot_idx` (`0 <-> 1`) **immediately after** `libnftables` returns success, ensuring BPF LSM, XDP Cross-View, and nftables never diverge across partial reloads. On rollback or confirmation expiry, both `inet avfw` and `active_slot_idx` revert atomically to the last confirmed checkpoint.

---

## 6. `hearth.safemode=1` & `hearth-recovery` Emergency Guarantees

Because HearthWall enforces **non-root-exempt** `lsm/bpf` default-deny and all-UID socket controls in normal operation, emergency administrator recovery is strictly guaranteed by design:

1. **Kernel Command-Line Safe Boot (`hearth.safemode=1` or `avfw.safemode=1`):**
   - `hearth_bpf::safemode(&cmdline)` (already implemented in `crates/hearth-bpf/src/lib.rs`) detects the boot parameter BEFORE loading `plane.o`.
   - `hearthd` submits **zero BPF generation** to PID 1, attaches zero XDP/TC/LSM/BPF-guard links, leaves `NFileDescriptorStore == 0`, and allows full unrestricted root console recovery (and in managed mode, pairs with `hearth-recovery --local-only` to hold loopback-only nftables without SSH exposure).
2. **Runtime Emergency Maintenance Window (`mode == 2`):**
   - A locally authenticated root administrator via `hearth-ctl` (over root-owned IPC socket with signed transition manifest) may open a time-bounded (`2..120 s`, verified by `transition_deadline()` in `hearthd/src/service.rs`) maintenance window setting `hw_lsm_self_cfg.mode = 2` and `maint_until_ns`. Once expired, enforcement resumes automatically without daemon restart.
3. **Crash / Start-Limit Fallback (`hearth-recovery`):**
   - If `hearthd.service` hits systemd's start limit (3 starts in 12 minutes), systemd releases `NFileDescriptorStore` (cleanly detaching all BPF programs including `lsm/bpf` so root is never locked out of a broken host) and invokes `hearth-recovery.service`, restoring the last confirmed `inet avfw` nftables firewall policy until the administrator repairs configuration and runs `systemctl reset-failed hearthd.service`.

---

## 7. QEMU Live-Kernel, NIC & 24-Hour Soak Validation Matrix

Before merging into `HearthAV/core` `main`, every release candidate must pass the following concrete 9-gate live-kernel verification matrix extending `HearthAV/core/bpf/tests/guest.py`:

### 7.1 CO-RE Compilation & Kernel Verifier Load Commands
```sh
# 1. Standalone blueprint CO-RE verification (requires clang with BPF backend + libbpf headers)
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Wextra -Werror -Wframe-larger-than=512 \
  -I/usr/include/x86_64-linux-gnu -I"$DEP_BPF_INCLUDE" \
  -c research_firewall/blue/ebpf_blueprints/hw_xdp_stateful.bpf.c -o /tmp/hw_xdp_stateful.bpf.o
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Wextra -Werror -Wframe-larger-than=512 \
  -I/usr/include/x86_64-linux-gnu -I"$DEP_BPF_INCLUDE" \
  -c research_firewall/blue/ebpf_blueprints/hw_lsm_identity.bpf.c -o /tmp/hw_lsm_identity.bpf.o
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Wextra -Werror -Wframe-larger-than=512 \
  -I/usr/include/x86_64-linux-gnu -I"$DEP_BPF_INCLUDE" \
  -c research_firewall/blue/ebpf_blueprints/hw_tc_sockops_dpi.bpf.c -o /tmp/hw_tc_sockops_dpi.bpf.o

# 2. Live kernel verifier dry-run load (inside QEMU guest with BTF + BPF LSM enabled)
bpftool -d prog load    /tmp/hw_xdp_stateful.bpf.o   /sys/fs/bpf/hw_xdp_stateful type xdp
bpftool -d prog loadall /tmp/hw_lsm_identity.bpf.o   /sys/fs/bpf/hw_lsm_identity
bpftool -d prog loadall /tmp/hw_tc_sockops_dpi.bpf.o /sys/fs/bpf/hw_tc_sockops_dpi

# 3. Unified HearthAV core build + offline unit tests
cd HearthAV/core
cargo test --locked --offline --workspace
cargo test --locked --offline -p hearth-bpf --features live
cargo build --locked --offline -p hearthd --features hearthd/live -p hearth-ctl -p hearth-recovery
```

### 7.2 Live-Kernel QEMU & Hardware Test Matrix

| Gate | Target / Environment | Test Scenario & Exact Command / Fixture | Pass Criteria |
| :---: | :--- | :--- | :--- |
| **G1** | **Multi-Kernel BTF Matrix** (`6.17.9`, `7.0.9`, `7.2.15` x86-64 QEMU guests) | `python3 -I bpf/tests/guest.py --kernel "$KERNEL" --probe target/debug/examples/plane-probe` (both LSM and `--no-bpf-lsm`) | All CO-RE relocations & verifier checks pass (`0` verifier rejects, `HEARTH_MPROTECT_PASS`, `0` stack > 512 B). |
| **G2** | **XDP Native (`virtio-net`) + Generic (`veth`)** | Synthetic 100k SYN-flood + IPv6 RH0/PadN/v4-mapped + ARP/Rogue-RA replay over dual-veth namespace & `virtio-net` | Valid client SYN-cookie `XDP_TX` -> ACK promotes to established; `0` pinned flow evictions; 100% RH0/PadN/ARP/RA dropped. |
| **G3** | **All-UID LSM Identity, Taint & `io_uring`** | Unprivileged + `uid == 0` processes testing `bprm_committed_creds` memfd, mid-session `ptrace`, `SCM_RIGHTS` (systemd + Firefox family allowed; untrusted denied), `SO_REUSEPORT` dual-stack hijack, `AF_PACKET`/`AF_XDP`, and `io_uring` `IORING_OP_CONNECT`/`SENDMSG` | 100% attacks return `-EPERM` + priority alert; 0% breakage on systemd socket activation & same-family sandbox handoff. |
| **G4** | **Non-Root-Exempt `lsm/bpf` Self-Defense** | Guest `uid == 0` process runs `bpftool prog load` & `BPF_LINK_DETACH` against enrolled HearthAV links while `mode == 1` | Every unauthorized root BPF load/detach returns `-EPERM` (`HW_LSM_REASON_BPF_PROG_LOAD_DENIED`); authenticated `hearthd` handover succeeds. |
| **G5** | **TC/SockOps DPI Tap & Surgical L3 `bpf_sock_destroy`** | 1-byte split TLS ClientHello, QUIC v1/v2 Initial, DNS RRset + tunnel, SSH-on-443, plus 2 concurrent TCP flows in the same process where 1 flow is severed at `L3` | `hw_dpi_ringbuf` mirrors bounded chunks with `0` data-plane stalls; targeted malicious cookie returns `ECONNRESET`/`ENOTCONN`, healthy sibling canary completes 100% intact (`0.0%` collateral). |
| **G6** | **Dual-Plane Cross-View Triangulation** | Compare `hw_xdp_crossview_map` vs `hw_lsm_crossview_map` under normal traffic, then inject synthetic raw/unseen XDP flow | `0` false ghost flows on clean traffic; synthetic LSM-bypass ghost flow detected within 1 audit cycle (`<= 5 s`). |
| **G7** | **Systemd Handover & Atomic `libnftables`** | `python3 -I bpf/tests/guest.py --kernel "$KERNEL" --daemon target/debug/hearthd --systemd --firewall "$MODULES" --handover --guarded --controls target/debug/hearth-ctl --barrier target/debug/hearth-recovery` | Zero dropped handover probes (20 ms sampling), atomic `bpf_link_update` on XDP/TCX, `BPF_NFTABLES_APPLY_CONFIRM_ROLLBACK_PASS`, `coverage.handover` written. |
| **G8** | **Cold Reboots, `hearth.safemode=1` & `hearth-recovery`** | `python3 -I bpf/tests/guest.py --kernel "$KERNEL" --daemon target/debug/hearthd --systemd --firewall "$MODULES" --reboots --recovery target/debug/hearth-recovery` | `COLD_REBOOTS_PASS`; safemode boot has `NFileDescriptorStore == 0` and full root console access; start-limit recovery restores confirmed nftables. |
| **G9** | **24-Hour Mixed-Workload Soak Test** | Continuous 24h replay (HTTPS/QUIC browsing, `apt` updates, SSH sessions, Docker builds, WireGuard mesh, periodic SYN bursts, 24 hourly `systemctl restart hearthd`) | Peak `hearthd` RSS `<= 128 MiB` (`0` monotonic RSS growth over hours 4..24), `0` BPF map/FD leaks, `0` ringbuf drops, `0` healthy flow disruptions, `< 2%` mean CPU overhead. |
