# Testing the unified firewall

**Use a disposable Linux guest with a local console.** The desktop and signed archive do not activate this experimental controller. No host firewall changes are needed to run either test below.

From `HearthAV/core`, run the policy, parser and state tests without privileges.

```sh
cargo test --locked -p hearth-policy -p hearth-netlink
```

Run the live checks with QEMU, an ordinary user account, an x86-64 Linux kernel and its matching uncompressed kernel module tree. The harness uses BusyBox (static), iproute2, setpriv, cpio and libnftables. The test kernel needs initramfs, namespaces, veth and the Netfilter and diagnostic modules listed in [guest.py](guest.py).

```sh
python3 crates/hearth-netlink/guest.py --kernel /path/to/vmlinuz --modules /path/to/modules/kernel
```

The harness builds a temporary initramfs and boots it with software emulation, no persistent disks and no network card. Both ends of the veth pair live inside this guest. A guest-only command-line marker gates all live tests. The normal Cargo suite skips those four guest-only test functions, including the private LAN peer.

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

Use `hearth-ctl diff policy.toml` to inspect the deterministic proposed table offline. Live interface, DNS and peer exclusions are calculated only on the enrolled guest during apply. The preview is a complete candidate and does not read existing kernel rules.

With the unified service and firewall explicitly enabled in the guest, run `hearth-ctl apply policy.toml --confirm 30s` as the guest administrator. Keep the console open. Check DNS, SSH and any VPN reconnection. If they work, use `hearth-ctl confirm ID` with the returned revision ID within 30 seconds. For an immediate undo, use `hearth-ctl rollback ID`. Otherwise the running daemon reverts the pending change on its first poll at or after the deadline.

- Balanced, Public and Server deny unsolicited input and permit ordinary outbound traffic. The profiles use different SSH rate thresholds. Server opens no service until a rule permits it.
- Lockdown and Strict additionally restrict new outbound connections. Allow DNS over TCP **and** UDP when using a non-loopback resolver. The preflight refuses detectable loss of protected connectivity.
- Shadow counts would-be denials and accepts traffic in this table. It temporarily replaces HearthAV's existing enforcement, so start with Shadow before using a blocking profile. Confirmation starts a 24-hour window. Ending the preview, timeout or restart restores the previous confirmed revision. It never switches to Strict automatically.
- Rules use the first matching direction, peer CIDR, protocol and destination port. Specify a network, a port, or both. Supported directions are `in` and `out`, actions are `allow` and `deny`, and protocols are `tcp` and `udp`.
- Protected addresses are exempt from threat lists. On all enforcing profiles the SSH connection meter, closed-port tracker and local bans still apply to private LANs, connected networks and user-defined protected ranges. Only loopback traffic and individual gateway, DNS resolver and established TCP port 22 peers bypass those local checks. Host exceptions are snapshots from policy preparation, not proof of SSH authentication. Listing a protected address does not grant inbound service access. Inbound indicators stay inbound. High-confidence C2 ranges apply in both directions and to forwarded traffic. A service exception defers the corresponding IP-only BPF verdict to nftables.

## Boundaries and recovery

The compiler supplies only fixed syntax, typed IP addresses, prefixes, numbers and enum values to the in-process libnftables frontend. libnftnl and libmnl submit one Netfilter transaction. No shell command runs. The controller verifies the table family, name and ownership comment and replaces only the verified table handle. It refuses to adopt an unmarked table named `inet avfw`. A privileged writer can forge the comment. The marker prevents accidental conflicts.

A per-directory lock serializes writers. The staged and confirmed TOML files are private, and confirmation uses an atomic rename. Restart and recovery discard any pending change. If a confirmed policy no longer passes preflight on restart, recovery removes the verified HearthAV table and reports an error. Other tables remain in force. Merely stopping the daemon does **not** remove its nftables table. The deadline depends on the daemon loop and recovery service. A suspended or stuck daemon can delay rollback.

Active socket diagnostics check standard SSH, DNS, RDP and common VPN ports, using route and resolver data to carve exclusions. Custom ports, future address changes, split DNS and unusual VPN configurations may need explicit rules. Preflight cannot prove remote access. Dynamic bans use bounded per-address sets and token buckets and reset on a table replacement. Shadow counters do not learn app-specific grants. The nftables and BPF publications are separate operations.

`hearth-ctl terminate IP` is a separate administrator action for a confirmed high-confidence outbound block. It refuses protected addresses and exceptions. It targets one address across the guest and may affect multiple applications. Established TCP and connected UDP sockets are selected with INET_DIAG and closed using socket cookies. Connectionless UDP keeps its socket, and subsequent datagrams are filtered by the installed policy. The daemon reports incomplete work on a failed purge or close. This path does not make a process-scoped containment claim.

## Verification record

Both Rust library crates and their integration tests deny unchecked indexing, slicing, unwrap and expect through Clippy. The locked workspace tests passed for policy parsing, exact IPv4/IPv6 carving, first-match rules, malformed feed and Netlink records, the 30% change threshold, shadow behavior and private state files. The no-NIC guest used Linux 7.0.9-76070009-generic, QEMU TCG and libnftables 1.0.2. It exercised a real 30-second first-install rollback under UID 980 with only CAP_NET_ADMIN, a live TCP session on port 22, DNS and SSH preflight refusals, preservation of an unrelated chain, refusal of a conflicting table, a service exception with return traffic, restart with a pending change, tamper repair from a separate process and Shadow restore. It also checked TCP, connected UDP and unconnected UDP using a private veth peer. In Public mode, a peer on a feed-protected RFC1918 subnet created an SSH meter entry and a closed-port tracking entry. A synthetic kernel ban then blocked a connection to the same explicitly allowed port. This checks ban enforcement without a scan or credential attempts.

The guest checks exercise this backend directly. A [separate combined test](../../bpf/README.md#combined-firewall-test) passed with the release daemon, actual systemd unit and both BPF configurations. Real Docker and Tailscale deployments, authenticated SSH/VPN sessions, live IPv6 peers, large feed throughput and a full 24-hour preview still require validation.

## Local TLS metadata helper

[ClientHelloTap](src/tls.rs) accepts ordered, contiguous TLS-over-TCP bytes from the beginning of one stream. It handles a ClientHello split across records and arbitrary delivery fragments. Each instance stops after its first result, a framing error, or 4,096 wire bytes including record headers. A caller must bound the number and lifetime of simultaneous taps, and discard a stream on gaps.

The parser follows the [TLS handshake format](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.2), [server name format](https://www.rfc-editor.org/rfc/rfc6066.html#section-3) and [IANA extension assignments](https://www.iana.org/assignments/tls-extensiontype-values/). A visible outer name is unverified. The ECH flag only indicates extension presence, which can also be GREASE. The [TCP JA4 fingerprint](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md) uses the caller's SHA-256 implementation through `hello.ja4(|bytes| Sha256::digest(bytes).into())`. Supply SHA-256 to obtain comparable results.

This helper performs no packet capture, decryption, logging, desktop reporting or policy enforcement. It does not cover QUIC, DTLS, hidden SNI, other JA4+ methods or live eBPF stream handoff. Treat missing or malformed input as unavailable evidence. Even valid names and fingerprints are unsuitable for standalone enforcement.

The [offline tests](tests/tls.rs) use synthetic data for large and split records, binary ALPN, ECH, malformed input and the exact budget. An additional local check generated TLS 1.2 and 1.3 client hellos in memory with OpenSSL 3.0.2, then compared the Rust fingerprints with independently calculated SHA-256 inputs. Neither check sent network traffic.
