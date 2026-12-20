# Testing the unified firewall

**Use a disposable Linux guest with a local console.** The controller requires explicit enrollment. No host firewall changes are needed to run either test below.

From `HearthAV/core`, run the policy, parser and state tests without privileges.

```sh
cargo test --locked -p hearth-policy -p hearth-netlink
```

Run the live checks with QEMU, an ordinary user account, an x86-64 Linux kernel and its matching kernel module tree. The harness uses BusyBox (static), iproute2, setpriv, cpio, libnftables, WireGuard tools, OpenSSH client, key generator and server. For an extracted distribution package, pass the trusted binary path with `--sshd /path/to/usr/sbin/sshd`. No host SSH service is required. The test kernel needs initramfs, namespaces, veth and the Netfilter and diagnostic modules listed in [guest.py](guest.py).

```sh
python3 crates/hearth-netlink/guest.py --kernel /path/to/vmlinuz --modules /path/to/modules/kernel
```

Use one trusted module tree per guest kernel. The harness accepts plain `.ko` files and files compressed with gzip, XZ or Zstandard when the matching decompressor is installed on the build machine. It unpacks only selected modules into the guest staging directory.

The harness builds a temporary initramfs and boots it with software emulation, no persistent disks and no network card. Both ends of every veth pair live inside this guest. The guest generates ephemeral SSH and WireGuard keys in memory, pins its own SSH host key, and uses a restricted public-key-only test account. A guest-only command-line marker gates all live tests. The normal Cargo suite skips the five guest-only test functions, including the private LAN peer.

Append `--openvpn` to exercise OpenVPN over UDP and TCP. This option requires the distribution’s OpenVPN binary at `/usr/sbin/openvpn`, Python’s cryptography package and Linux TUN support. Each run creates its own temporary certificate authority and two short-lived certificates. The CA signing key stays in process memory. Only generated leaf keys, certificates and the test CA certificate enter the temporary guest image. No VPN profile, real certificate or private key is read from the host. The harness requires `HEARTH-OPENVPN-UDP-PASS`, `HEARTH-OPENVPN-TCP-PASS` and the combined `HEARTH-OPENVPN-PASS`.

For real Docker bridge coexistence append `--docker`. This copies the local Docker CLI, dockerd, containerd, runc and Ubuntu x86-64 iptables-nft tools and extensions into the guest. It creates and removes a private bridge there. No host Docker socket, image, configuration or credential is used. The guest needs 2 GiB of RAM in this mode. Look for both `HEARTH-DOCKER-COEXISTENCE-PASS` and `HEARTH-FIREWALL-PASS`.

For the separate release-mode capacity check append `--large-feed` alone. This mode requires 2 GiB of guest RAM and cgroup v2 memory accounting. It limits the test process to 512 MiB, checks refusal of a 250,000-host candidate before any kernel change, and measures a live install, rotation and rollback at the admission limit. It also checks a legacy oversized checkpoint through the independent recovery path. Look for `HEARTH-LARGE-FEED-PASS`. These measurements cover the policy controller and its notification watcher. The full daemon, feed transport, signature verification and BPF publication are separate.

## Previewing a policy

Save a TOML policy in the test guest. For example, this server policy permits SSH from one documentation subnet. Replace that subnet with your **guest** administration network before testing.

```toml
profile = "server"
protected = ["192.0.2.7"]
inbound = ["203.0.113.8"]
c2 = ["203.0.113.9"]

[[rules]]
direction = "in"
action = "allow"
protocol = "tcp"
port = 22
cidr = "192.0.2.0/24"
```

Use `hearth-ctl diff policy.toml` to inspect the deterministic proposed table offline. The preview does not read existing kernel rules. The enrolled guest checks live interfaces, DNS servers, peer exclusions and capacity at apply time.

With the unified service and firewall explicitly enabled in the guest, run `hearth-ctl apply policy.toml --confirm 30s` as the guest administrator. Keep the console open. Check DNS, SSH and any VPN reconnection. If they work, use `hearth-ctl confirm ID` with the returned revision ID within 30 seconds. For an immediate undo, use `hearth-ctl rollback ID`. Otherwise the running daemon reverts the pending change on its first poll at or after the deadline.

- Balanced, Public and Server deny unsolicited input and permit ordinary outbound traffic. The profiles use different SSH rate thresholds. Server opens no service until a rule permits it.
- Lockdown and Strict additionally restrict new outbound connections. Allow DNS over TCP **and** UDP when using a non-loopback resolver. The preflight refuses detectable loss of protected connectivity.
- Shadow counts would-be denials and accepts traffic in this table. It temporarily replaces HearthAV's existing enforcement, so start with Shadow before using a blocking profile. Confirmation starts a 24-hour window. Ending the preview, timeout or restart restores the previous confirmed revision. It never switches to Strict automatically.
- Rules use the first matching direction, peer CIDR, protocol and destination port. Specify a network, a port, or both. Supported directions are `in` and `out`, actions are `allow` and `deny`, and protocols are `tcp` and `udp`.
- Protected addresses are exempt from threat lists. On all enforcing profiles the SSH connection meter, closed-port tracker and local bans still apply to private LANs, connected networks and user-defined protected ranges. Only loopback traffic and individual gateway, DNS resolver and established SSH peers bypass those local checks. SSH detection uses port 22 and declared SSH endpoints. Host exceptions reflect connections at policy preparation. Socket diagnostics cannot establish whether a user has authenticated. Listing a protected address does not grant inbound service access. Inbound indicators stay inbound. High-confidence C2 ranges apply in both directions and to forwarded traffic. A service exception defers the corresponding IP-only BPF verdict to nftables.

## Protecting a custom SSH or VPN connection

An `[[endpoints]]` entry describes a management connection to preserve during a policy change. Set `peer` to one unicast IP and `port` to the destination port in `direction`. Specify `reply_port` when the reverse destination also has a fixed port. The supported kinds are `ssh`, `wireguard`, `openvpn-udp` and `openvpn-tcp`. Declaring a peer excludes its address from both threat tiers. Service rules still apply. Preflight rejects a policy that would prevent the described connection. The SSH meter also covers declared incoming SSH ports.

For example, append these entries to a Balanced or Public guest policy to keep an inbound management path through a fixed WireGuard tunnel. The UDP rule permits the remote peer to initiate a new handshake. Strict and Lockdown also require explicit outbound rules for WireGuard and DNS.

```toml
[[endpoints]]
kind = "wireguard"
direction = "out"
peer = "2001:db8:113::42"
port = 54321
reply_port = 54320

[[endpoints]]
kind = "ssh"
direction = "in"
peer = "fd42:111:45::2"
port = 23022

[[rules]]
direction = "in"
action = "allow"
protocol = "udp"
port = 54320
cidr = "2001:db8:113::42"

[[rules]]
direction = "in"
action = "allow"
protocol = "tcp"
port = 23022
cidr = "fd42:111:45::2"
```

### Roaming and split DNS

WireGuard uses an unconnected UDP socket. Ordinary socket diagnostics cannot identify its authenticated peer. The controller never dumps WireGuard keys or trusts an arbitrary new source address. Before roaming, check the alternate IPv4 or IPv6 address and port against your trusted VPN configuration. Review exact rules for each required address and port. A locally initiated client needs outbound permission. A peer that needs to initiate a new handshake also needs an inbound rule for its address and the local listening port. Only add an `[[endpoints]]` entry if you also intend to protect the whole address from threat lists. Earlier matching deny rules still apply.

Strict and Lockdown require TCP and UDP permissions to port 53 for each ordinary DNS server. The controller checks literal IPv4 and IPv6 nameservers in `/etc/resolv.conf`, `/run/systemd/resolve/resolv.conf` and NetworkManager's `/run/NetworkManager/no-stub-resolv.conf`. Files are limited to 64 KiB each and the combined list to 128 addresses. A writable directory or file accessible to untrusted users fails preflight. Resolver data must have trusted system ownership. The NetworkManager list can flag an incompatible proposed policy. It grants no new feed, rate, or service exception. The check does not discover DNS servers available solely through user-space APIs, encrypted DNS, or custom proxy configurations.

The controller coalesces route and address events and checks resolver file metadata every two seconds. If the route listener is unavailable or a conflict needs another check, the fallback interval is one minute. An ordinary route notification does not resample active connections. Individual gateway and local interface addresses follow route changes. Newly appearing public subnet ranges and new resolver addresses need another policy review before they can become exemptions. The controller never writes DNS, route or VPN settings.

During the 30-second confirmation window you may reconnect a VPN that already has the necessary rules. If the network change would alter the active exemptions or prevent DNS access, the controller rolls back and reports `fw.network_rollback`. Check your connection and review the policy again. After confirmation, `fw.network_review` warns that a new DNS or network configuration needs attention. The existing service rules stay in place. The controller sends `fw.network_refresh` when it has updated live address exclusions and the daemon needs to synchronize packet and application controls.

## Signed feeds and local settings

The manual `inbound` and `c2` lists survive signed feed changes, overlap, expiry, profile changes and rule edits. The controller stores each verified snapshot separately with its Unix expiry. The issuer and signature checks belong to the feed receiver. The policy library rechecks prefix bounds, protected ranges, emptiness and the 30% churn limit on updates. Within a tier, changed indicators must have a later expiry. An identical snapshot with the same expiry is harmless. A direct editor submission cannot introduce either snapshot through `with_settings`.

Expiry removes only the affected tier on the next controller poll. A pending revision that expires before confirmation rolls back. Restore and rollback check freshness again before reusing a checkpoint. This requires a functioning wall clock and controller. If the daemon stalls, a published set may remain in force until the next successful poll or recovery.

**Live capacity is 16,384 threat elements in total**, across both directions and IP families. A host occupies one element. If a family and tier contains any network prefix, all entries in that set count twice for interval boundaries. The controller budgets the largest of the manual list, signed snapshot and combined list in each tier. It checks the submitted policy and the live projection after carving local exclusions. A rejected change leaves the current table intact. A legacy oversized checkpoint or one larger than 4 MiB stops automatic restoration and preserves the current table and pending marker for administrator recovery.

The separate offline feed format accepts up to 250,000 prefixes. An earlier unrestricted install at that size exhausted memory in a disconnected 2 GiB guest. The controller now rejects oversized changes before installation. Reducing a signed list requires a smaller, freshly signed publication. No entries are silently truncated.

## Boundaries and recovery

The policy compiler supplies only fixed syntax, typed IP addresses, prefixes, numbers and enum values to the in-process libnftables frontend. libnftnl and libmnl submit one Netfilter transaction. No shell command runs. The controller checks the table family, name, ownership comment and handle. It recognizes a closed list of chain names and a versioned marker chain. A normal update atomically replaces those chains and static sets within the owned table, keeping the kernel’s timed sets. The marker chain must exist for the transaction to succeed. Unknown layouts and tamper recovery rebuild the marked table by its verified handle. It refuses to adopt an unmarked table named `inet avfw`. A privileged writer can forge the comment. The marker prevents accidental conflicts.

A per-directory lock serializes writers. The staged and confirmed TOML files are private, and confirmation uses an atomic rename. Normal restart and recovery discard pending changes. A DNS-only conflict on restart preserves the confirmed policy and prompts a review. The capacity failures above preserve the existing table. If the confirmed policy fails management-session preflight, recovery removes the verified HearthAV table and reports an error. Other tables remain in force. Merely stopping the daemon does **not** remove its nftables table. The deadline depends on the daemon loop and recovery service. The deadline uses Linux boot time including suspend. A stuck daemon can delay rollback until it runs or recovers.

Active socket diagnostics check standard SSH, DNS, RDP and common VPN ports, using route and resolver data to carve exclusions. The controller also checks a previous custom endpoint against active sessions when a proposed edit removes that endpoint. Preflight cannot prove remote access. Dynamic bans use bounded per-address sets and token buckets. Automatic bans, repeat history and their remaining kernel lifetimes survive normal policy changes, preview, rollback, feed expiry and an in-place daemon restart. A different SSH threshold clears only its rate bucket. Shadow leaves ban timers running without enforcing them. Boot, safe mode, schema migration, tamper recovery or fallback from damaged sets can reset runtime bans. Shadow counters do not learn app-specific grants. The nftables and BPF publications are separate operations.

Explicit boot recovery (`hearth.safemode=1` with firewall control enabled) installs a minimal marked table. It permits loopback, established or related traffic, ICMP including IPv6 neighbor discovery, DHCP, inbound TCP port 22 and outbound traffic. **Port 22 is open to all peers in this table during recovery.** A different firewall may still block it. The controller preserves the previous confirmed checkpoint and restores it on the next normal startup. First-boot recovery is also cleared on normal startup.

`hearth-ctl terminate IP` is a separate administrator action for a confirmed high-confidence outbound block. It refuses protected addresses and exceptions. It targets one address across the guest and may affect multiple applications. Established TCP and connected UDP sockets are selected with INET_DIAG and closed using socket cookies. Connectionless UDP keeps its socket, and subsequent datagrams are filtered by the installed policy. The daemon reports incomplete work on a failed purge or close. This path does not make a process-scoped containment claim.

## Verification record

The two Rust library crates and their integration tests deny unchecked indexing, slicing, unwrap and expect through Clippy. The locked tests cover IPv4 and IPv6 carving, rule ordering, malformed input, signed snapshot lifecycle, the 30% change limit, editing and private state files.

The no-NIC tests used Linux 7.0.9-76070009-generic, QEMU TCG and libnftables 1.0.2. They exercised the following cases.

- A real 30-second rollback and clean first-boot recovery under UID 980 with only CAP_NET_ADMIN. Further tests checked refusal of a conflicting table, repair after external deletion, restart during a pending change, preview rollback, and minimal recovery with a confirmed checkpoint.
- IPv4 and IPv6 service exceptions with return traffic, TCP and connected UDP termination, and denial of new datagrams on an unconnected UDP socket.
- OpenVPN 2.5.11 in point-to-point mode with mutual TLS, pinned peer certificate names, AES-256-GCM and custom UDP ports 34440 and 34441. The guest checked traffic through the TUN device under Public, refused Strict without a tunnel rule, and checked connectivity with the rule after the policy change and controller restart. It stopped both peers, started fresh TLS sessions under Strict and passed traffic again.
- OpenVPN over IPv4 TCP with the same certificate and cipher checks. Strict blocked the test client before authorization. One outbound TCP rule for `203.0.113.42` on port 34443 enabled the client while UDP to that port remained blocked. The policy included DNS rules and no inbound grant, endpoint declaration or address exclusion for the peer. The guest verified tunnel traffic across controller restart, then stopped both peers and established fresh TCP and TLS sessions using a different client source port.
- A kernel WireGuard tunnel carrying IPv4 and IPv6 over IPv6 on custom ports. Public-key OpenSSH over the tunnel survived a change to Strict and a controller restart, and reconnected successfully. Disruptive changes to the tunnel, return path and SSH service failed preflight.
- Authenticated WireGuard roaming from IPv6 to IPv4 with a port change. An unapproved source failed to move the peer. After explicit approval, the peer moved and still worked after restart. An IPv6 gateway change and withdrawal updated the live host exceptions. UDP and TCP DNS queries for a private fixture traversed both tunnel families. A writable resolver file, blocked replies and earlier explicit denies failed preflight.
- Automatic Public rate enforcement against one fixed, unauthenticated test socket per IP family. The guest used the actual burst threshold, then shortened only the first two ban timers to two seconds and observed kernel-created ban, repeat and serial records. There were no credential attempts or port scans. A single closed fixture port checked distinct-port tracking. The guest checked that both serial bans and both levels of history survived preview, rollback, profile replacement, feed expiry and controller restart.
- Real expiry during enforcement, while confirmation was pending and across restart. The test injects sanitized snapshots into the policy layer. Signature verification is tested separately.
- Real Docker bridge creation, inspection and removal with Docker 29.1.3 and iptables-nft. The guest compared the saved rules before and after all policy changes. It also kept an independent active filtering hook, synthetic Tailscale-style chains and working IPv4 and IPv6 table-52 routes over a private veth peer.

Strict application exceptions require a confirmed policy. The packet rule checks the socket’s UID, the dedicated cgroup, TCP and an exact IP and port. Explicit denials and C2 indicators run first. Shrinking or revoking the list deletes unused `app_uid0` through `app_uid31` sets in the transaction that replaces the rules. A policy change clears the app chain and removes every one of those sets, including old orphans. Only those 32 literal names in the owned `inet avfw` table are eligible. The guest verifies shrink, explicit revocation, profile change and rollback. The packet rule times out even if the daemon stalls. Existing connections use conntrack and may outlive the exception. The guest checked the packet-side gate under a separate UID and cgroup.

The [combined daemon test](../../bpf/README.md#combined-firewall-test) covers a separate integration path. The standalone guest does not run BPF, container workloads or a live Tailscale control plane. Its preview test checks the configured 24-hour duration and forces the deadline to exercise expiry immediately. The separate load guest verified 16,384 nonadjacent hosts and 8,192 disjoint network prefixes. It sampled denials during rotation and checked recovery from an oversized checkpoint. A full 24-hour soak, provider-managed roaming, OpenVPN over an IPv6 transport, a live Tailscale deployment and sustained production feed throughput still require validation.

## Local TLS metadata helper

[ClientHelloTap](src/tls.rs) accepts ordered, contiguous TLS-over-TCP bytes from the beginning of one stream. It handles a ClientHello split across records and arbitrary delivery fragments. Each instance stops after its first result, a framing error, or 4,096 wire bytes including record headers. A caller must bound the number and lifetime of simultaneous taps, and discard a stream on gaps.

The parser follows the [TLS handshake format](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.2), [server name format](https://www.rfc-editor.org/rfc/rfc6066.html#section-3) and [IANA extension assignments](https://www.iana.org/assignments/tls-extensiontype-values/). A visible outer name is unverified. The ECH flag only indicates extension presence, which can also be GREASE. The [TCP JA4 fingerprint](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md) uses the caller's SHA-256 implementation through `hello.ja4(|bytes| Sha256::digest(bytes).into())`. Supply SHA-256 to obtain comparable results.

This helper performs no packet capture, decryption, logging, desktop reporting or policy enforcement. It does not cover QUIC, DTLS, hidden SNI, other JA4+ methods or live eBPF stream handoff. Treat missing or malformed input as unavailable evidence. Even valid names and fingerprints are unsuitable for standalone enforcement.

The [offline tests](tests/tls.rs) use synthetic data for large and split records, binary ALPN, ECH, malformed input and the exact budget. An additional local check generated TLS 1.2 and 1.3 client hellos in memory with OpenSSL 3.0.2, then compared the Rust fingerprints with independently calculated SHA-256 inputs. Neither check sent network traffic.
