# HearthWall analysis

`hearth-wall` runs in the HearthAV event loop. It consumes enrolled desktop
events and private packet samples, keeps bounded in-memory state and emits
recommendations. It runs without file, socket or kernel access.

## Integration

1. Use one single-writer `Engine` per live generation. The default is
   `Mode::Shadow`. Reject unenrolled inputs before calling the engine.
2. Submit decoded `hearth_abi::Event` records with `event`. For a trusted
   executable inventory match, call `exec_provenance` immediately before that
   exact exec event. Never infer a trusted role from the process name.
3. Submit decoded `WallSample` records with `sample`. Call `expire` from the
   idle checkpoint using monotonic nanoseconds. Packet input also runs expiry.
4. Immediately after a send event, `hints` can supply two weak HearthFusion
   features. They require the same account, process incarnation, exec,
   cgroup, zone, remote address, port and transport within ten seconds.
   Consume them once. An event lacks the socket cookie, so these features
   cannot identify a socket for enforcement.
5. Drain `pop` and check `Decision.level`. Recheck enrollment, freshness,
   current mode, job ownership and actuator scope in the daemon. A
   `Decision.target` stays private to the actuator. Publish only static rule
   and factor labels, levels and scores. `Stats` counts selections before
   coalescing. Record actual delivery and activation separately.
6. Call `telemetry_lost` on loss. The first call clears queued actions and
   analysis state, disables hints and steps down to shadow. A new generation
   or an explicit transition to an active mode can rearm the engine.

## Signals and limits

- TCP inspects a contiguous opening prefix up to 4,096 bytes per direction.
  It recognizes TLS ClientHello and JA4 through `hearth-netlink`, validates
  public ServerHello framing, and checks SSH banners and KEXINIT lists.
  A gap or partial overlap ends inspection. Idle prefixes expire after
  30 seconds. QUIC v1 and v2 classification uses public Initial headers
  only. Protected fields and application content remain opaque.
- `tls_profile_changes` compares client JA4 and server JA4S separately.
  `ssh_profile_changes` compares 128-bit SHA-256 prefixes over directional
  KEXINIT key exchange, encryption, MAC and compression lists. Comparisons
  require a different socket within ten minutes of a previous handshake,
  matching exec, cgroup, zone, remote address, port and direction. Only
  transient keyed digests remain in the 1,024-entry table. Changes can be
  ordinary and affect neither policy nor desktop hints.
- Passive DNS matches questions and replies on the same flow within ten
  seconds. It follows up to eight aliases and stores up to eight addresses
  per answer family and type, with TTL capped at one hour. The cache retains
  keyed name hashes. No reply grants access. Name bursts, suspected tunnels
  and DNS or TLS disagreement may have ordinary causes.
- Connection cadence, alternating TCP pushes, private-network fan-out,
  cloud metadata and control-plane access, and asymmetric egress across
  one-minute, 15-minute and six-hour windows contribute review signals.
  Samples may be incomplete or coalesced. Their byte totals are estimates.
- One strongest signal per class contributes to a fixed score from 0 to 100.
  This ranks reviews and has no probabilistic interpretation. A prior signal
  from a different class on the same flow, lineage or supervised job can
  raise review priority for two hours. It cannot raise the response level.

## Response limits

| Level | Selection |
| --- | --- |
| L0 Pass | No finding enters the queue. |
| L1 Observe | All event-only, shadow, unattributed and inbound findings. |
| L2 Throttle | A memory-backed origin, recent sensitive access and a corroborating direct flow signal. Strict mode also permits a downloaded origin plus sensitive access and sensitive topology. |
| L3 Sever | A memory-backed origin plus a sensitive endpoint or existing isolation, or recent sensitive access with both direct protocol and behavior signals. |
| L4 Freeze | Strict mode only, with a memory-backed origin, sensitive topology, recent sensitive access and an independently supervised agent job. |

These are ceilings. Higher levels require a matching exec image and cgroup,
an outbound socket cookie, and a current enrolled desktop identity. Verified
management, remote access, resolver, VPN and cloud service roles, changes in
effective credentials, worker senders and received descriptors are limited
to observation. Metadata address findings qualify for action only on TCP
ports 80, 443 and 8080. Private control-plane services qualify only over
TCP. Single heuristics and historical matches cannot authorize an
action. The four delivery lanes each hold 64 records. They protect higher
levels under pressure and coalesce repeated actions.

Run `cargo test --locked --offline -p hearth-wall` from `HearthAV/core`.
The tests use synthetic in-memory fixtures. `fixed_storage_budget` checks the
12 MiB inspection and 36 MiB overall table and prefix budgets, excluding
allocator overhead, stack space and caller-owned input batches.

## HearthWall v2 Adaptive Inbound Sentinel (`hearth_wall::inbound`)

`inbound::InboundSentinel` adds a fixed-memory (`<= 512 KiB`), zero-`unsafe`,
zero-polling-timer inbound defense & deception engine designed to protect
regular Linux desktop and personal-server users from AI-era APTs, slow scans,
compromised LAN peers, and direct Internet probing without workflow disruption:

- **Tier-00 Zero-Wake Fast-Path & Inline Normalization:** Bypasses established
  bulk flows, loopback, container bridges, outbound-correlated UDP replies
  (WebRTC/STUN/gaming), RFC 4890 ICMP/NDP, LAN local-discovery protocols
  (mDNS, SSDP, AirPrint, DHCP, KDE Connect, Syncthing, LocalSend), and
  protected infrastructure (gateway, DNS, NTP). Drops RFC 9293 illegal TCP
  flag probes, IPv6 RH0, `>6` chained extension headers, IPv4-mapped IPv6,
  tiny fragments, and pinned ARP/NDP conflicts inline.
- **Tier-A0 Pre-SLRU Shadow Sketch + Tier-A Dual-Scale `e-TRW` SLRU:** Pairs a
  `2 x 2048` zero-eviction decaying shadow sketch (`64 KiB`) with a segmented
  `1,024 + 512` SLRU using lazy continuous-time Cohen-Strauss decay
  (`tau_fast = 60s`, `tau_slow = 6h`, `0` idle timer wakeups), SPICE
  lateral-port rarity weighting, single-port restart grace, and capped
  anti-credit-washing benign dampening.
- **Tier-B Prefix Sweep Sketch (`128 KiB`):** `4 x 1024` decaying Count-Min +
  64-bit source/port cardinality sketch over `/24` IPv4 and `/64` IPv6 prefixes
  detecting 1-probe-per-IP coordinated sweeps while ignoring open-port CGNAT.
- **Tier-C Exposed Public-Service Guard (`~88 KiB`):** Bounded `128 B` opening
  stream reassembly catching 1-byte split protocol confusion, CVE path probes,
  scanner JA4s, SSH pre-auth sweeps, and Slowloris stalled-header exhaustion.
- **Energy-Budgeted Stateless Cryptographic Mirage (`EB-Mirage`):** Keyed
  `SipHash-2-4` SYN-cookie ISNs (`0 B` per-port state), 6 coherent rotating OS
  stack personalities (`2.585 bits` entropy), cryptographic return-routability
  proof before quarantine (blocking forged-source Self-DoS reflection bans),
  zero-window micro-tarpit (`win=16 -> win=0`), strict `<= 1.0x`
  anti-amplification, and Wi-Fi radio-tail TX budgeting (`PowerProfile::Battery`
  vs `PowerProfile::AcPower`).
