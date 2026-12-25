# HearthWall kernel integration

HearthWall uses the same embedded CO-RE object and daemon as the HearthAV file, process and network policies. An ordinary plane load omits the optional `wall_*` programs and `hw_*` maps. The daemon first loads an enabled plane in Shadow and applies its rollout policy after the other controls are ready. Enabling it from a generation that omitted those hooks requires a new generation. Kernel safe mode prevents the load.

| Effective mode | Socket controls | Ethernet ingress |
| --- | --- | --- |
| Off | No sampling or responses | Device links released |
| Shadow | Sample enrolled traffic | Count anomalies |
| Autonomous | Permit bounded, verified flow responses | Count anomalies |
| Strict | Also refuse selected raw, encapsulation and system networking sockets in administrator-bound job cgroups | Drop detected malformed traffic and conflicts with administrator-pinned neighbors |

The daemon limits Strict to a confirmed managed Strict or Lockdown firewall with retained coverage. **Strict Ethernet filtering is host-wide on attached interfaces**, including traffic for system services and forwarded traffic. XDP runs before socket assignment. It cannot establish the user or process. Existing LSM denials, nftables, conntrack and ordinary kernel transport handling remain in force in all modes.

For the [combined setup and administrator commands](../../docs/guides/HEARTH-DEFENSES.md), build the matching desktop and core. The [analysis engine](../crates/hearth-wall/README.md) describes how observations turn into recommendations.

## Attribution and privacy

* The LSM records the first observed client connect or eligible send in kernel socket storage. A TCP send on an unrecognized accepted connection does not establish ownership. The socket UID and enrolled account must match. The process key includes its leader's boot-time start, PID, executable device, inode and generation, and cgroup. Only a current binding of that cgroup establishes a supervised job.
* Cgroup ingress and egress resolve the socket cookie directly. Ingress sampling needs a preceding observed outbound tuple. SockOps counts client-side establishment and retransmissions. A process, account, executable or cgroup change detected on a send suppresses further packet attribution for that socket. A pre-existing exact send denial can still affect its verified original owner. Descriptor receipt, tracing, image provenance, worker context, credential changes, anonymous executable mappings and raw-socket attempts are advisory. A hook can observe an attempt before its final syscall result.
* A separate private 4 MiB ring carries a versioned 128-byte header and a variable prefix. TCP sampling checks for TLS, SSH or port 53 and uses a 4,096-byte budget per direction per tracked flow. UDP uses at most 1,536 bytes per sampled DNS datagram or candidate outbound QUIC v1/v2 Initial. The latter has an aggregate 4,096-byte budget. The protocol checks are heuristics. A matching prefix may contain sensitive data. Other traffic uses lengths and timing. Loopback destinations are excluded.
* The daemon consumes up to 32 samples per drain. An invalid private record or unexpected UID rejects the entire batch. The `rejected` counter records these failures separately from `malformed` network packets. Addresses, hostnames, packet bytes and executable identities belong to this private analysis path. The desktop event ABI stays unchanged. The flow and process caches hold at most 16,384 and 8,192 entries respectively. The first 64 payload packets in each direction and bounded TCP handshake fragments retain full timing resolution. Further bulk samples are spaced by at least 100 ms. Ring exhaustion increments a loss counter without blocking traffic.
* The parser leaves fragments, unsupported transports and long extension chains to the existing stack. Cache eviction, process changes, descriptor passing, traffic predating attachment, reordering and offload can interrupt visibility. Evidence can be incomplete. An observation or a recent tuple hit never grants firewall access.

## Response and recovery

A response requires a matching live-generation flow entry, enrolled UID, process start, socket cookie, protocol, remote IP and port. A different peer sharing the same UDP socket remains independent. Up to 4,096 rules can be installed, with at most one peer per cookie. Rules expire against the boot clock within five minutes. Throttle applies an approximate 256 KiB/s egress policer, allowing a first packet and capping the charge per packet at 250 ms. Deny refuses matching sends and drops matching data packets without closing the descriptor or killing its process. A throttle cannot displace an active denial. Release removes the rule. Every rollout change invalidates the previous revision atomically. The active count reports unexpired installed rules even if a socket has already closed.

Before escalating a Strict decision to whole-job isolation, the caller must separately verify the pinned, dedicated job leaf. `Plane::verify_wall_actor` checks its active, unheld zone binding, then verifies the enrolled leader's exact boot-time start in nanoseconds, current cgroup and real, effective, saved and filesystem UIDs. A pidfd guards against exit during the read. This is a snapshot to use immediately. It grants no continuing authority over a PID or cgroup.

The task check loads only a read-only iterator from the same embedded ELF, on demand in Strict. Its temporary link targets the single leader and closes after the read. Missing kernel support, a dead leader or incomplete evidence rules out this escalation. The ordinary plane and exact peer responses remain available.

The standard service-manager handover retains native LSM and cgroup links, including their maps. A replacement starts with separate maps and does not copy response rules or queued packet data. An unsuccessful candidate drops its own descriptors. A full service stop releases the manager's retained links. No file is pinned in bpffs.

## Ethernet limits

The loader tries native driver XDP, then generic SKB mode on unsupported devices. It checks up to 256 entries in the service network namespace and holds up to 32 Ethernet device links. It skips busy interfaces. A verifier that rejects the optional XDP program triggers a fresh load of the socket plane. Check `xdp_available`, `xdp_interfaces`, `xdp_generic` and `xdp_skipped` for actual coverage. Generic is a subset of attached interfaces. For each pinned interface, `Plane::wall_interface_covered` checks the owned link against its kernel-reported index. An existing third-party attachment does not count as coverage.

Single-slot device links live only with their owning daemon. Closing the owner or selecting Off releases them. Another generation never replaces a busy slot. It retries at the next interface refresh after the owner exits. **An XDP coverage gap is possible during restart.** The socket and managed firewall paths operate independently.

Inspection handles up to two VLAN tags, six IPv6 extension headers, the first five TCP options and eight neighbor discovery options. It checks header lengths, inconsistent TCP flags, deprecated routing header type zero with segments remaining, and selected ARP and IPv6 neighbor advertisements. A frozen, atomically replaced inventory can pin up to 1,024 unicast IP and MAC pairs by interface index. Unknown peers pass these pin checks. No observed peer becomes trusted automatically. An 8,192-entry recent outbound tuple cache supports a two-minute reply counter only. NAT and missing tuples are never reasons to drop a packet.

## Disconnected guest verification

Use the [guest prerequisites](README.md#build-and-verify) with a trusted BPF LSM kernel and built-in virtio-net. From `HearthAV/core`, run

```sh
cargo test --locked --offline -p hearth-abi -p hearth-bpf --features hearth-bpf/live --all-targets
cargo build --locked --offline -p hearth-bpf --features live --example wall-probe
python3 -I bpf/tests/guest.py --kernel "$KERNEL" --probe target/debug/examples/wall-probe --wall-ethernet
python3 -I bpf/tests/guest.py --kernel "$KERNEL" --probe target/debug/examples/wall-probe --wall-ethernet --wall-ipv6
```

The harness supplies a disposable disk, guest-only documentation address and unconnected Ethernet adapter. The second run repeats the TCP and UDP checks over IPv6 on `2001:db8::9` and requires guest IPv6 support. It never loads BPF on the build host. The guest exercises the real LSM, cgroup, SockOps and XDP links. Inert Ethernet byte arrays exercise XDP verdicts through `BPF_PROG_TEST_RUN`. The guest checks prior ownership, live coverage by interface index, reacquisition, mode changes, cleanup, split TLS, prefix limits, metadata-only traffic, descriptor sharing, process hints, wrong-target rejection, independent peers, expiry, release and a supervised socket refusal. The response check matches a real exec event with a live socket and its packet. It adds two synthetic risk flags to a test-only copy of the sample. The production analysis engine must return no actionable target in shadow, then choose the exact flow under autonomous policy. The guest checks that a write fails and that the same connection works after release. The Strict fixture rejects a different enrolled UID, a one-nanosecond start discrepancy, an incorrect cgroup or zone, a held scope and an exited actor. Success includes `HEARTH_WALL_XDP_PASS`, `HEARTH_WALL_ETHERNET_PASS`, `HEARTH_WALL_RESPONSE_PASS`, `HEARTH_WALL_ACTOR_PASS`, `HEARTH_WALL_PASS` and `HEARTH_PLANE_PASS`. The IPv6 run also requires `HEARTH_WALL_IPV6_PASS`. Omitting `--wall-ethernet` skips only the real adapter checks.

The expanded Ethernet fixture passed on the supplied x86-64 Linux 6.17.9, 7.0.9 and 7.2.15 guest kernels. The virtio driver used native XDP in each run. Two temporary 7.2.15 test builds also exercised failure handling. Skipping the native attempt verified actual generic XDP attachment and cleanup. Simulating a complete-plane load failure verified socket-only operation and refusal of nonempty neighbor pins. These checks do not measure physical-network throughput. Device support and verifier behavior can differ across builds of the same kernel release.
