# Unified protection · dev6.1 evaluation

**Use a disposable x86-64 Linux guest with a local console.** Desktop `4.1.0~rc2~dev6.4.1` and unified core `0.2.0~dev6.1` are preview builds. [Verify the current installer and packages](VERIFY.md) before use. See the [managed evaluation guide](docs/archive/legacy-core/MANAGED.md) for the signed bundle format, account coverage, boot requirements, restrictions and outstanding tests. The measurements and release comparison below describe the previous dev5.2 evaluation. The original 4.0.0 files and their key remain in [Git history](https://github.com/Adri6336/HearthAV/tree/399deee849f44ef786690f7dece060fd33aab982).

The [dev6.4.2 integration guide](HEARTH-DEFENSES.md) covers HearthWall and HearthGate in the updated sources. Build both components together. Existing signed installers and the historical measurements below predate the new checks. Use the individual reports to verify coverage.

### Checking file and network enforcement in the updated sources

See the [defensive audit and rollout plan](docs/archive/audits/DEFENSE-AUDIT.md) for changes since the dev5.2 package evaluation. Rebuild both components for these checks. As the enrolled account, use `hearth-ctl status` for a description or `hearth-ctl status --require-enforcement` for a read-only test. The latter exits successfully only when this account has a verified kernel file policy with an available home and the controller reports a blocking profile with no pending change. An older daemon, a missing account, Preview, safe mode and a pending trial cannot pass. Balanced passes the firewall check even though ordinary outbound traffic is allowed.

The loader freezes the file rules and reads them back before reporting readiness. **Active for this account** refers to that map in the current generation. It does not attest every path, check live packets, validate every grant or certify scan quality. The normal desktop and CLI consult the service directly when reporting unified protection alongside an active monitor. Older daemons can still supply alerts but cannot confirm file rules. This check cannot grant access or start services.

The [disconnected controls test](core/bpf/tests/controls.py) now includes two enrolled accounts, a permitted reader and a denied reader of an inert marker, a pending profile, and a check after restart with systemd. It also exercises the original alert socket. The separate [kernel guide](core/bpf/README.md#safety-boundaries) describes the versioned socket.

## What changes for someone using HearthAV

These controls describe an ordinary, unmarked guest. [Managed activation](docs/archive/legacy-core/MANAGED.md) requires full signatures, hides routine firewall changes and rejects Preview and new app exceptions at the daemon.

- **Overview** still opens first. A manual file, folder or quick scan uses ClamAV. The standard background scanner keeps its signature checks. The optional lightweight trial shows **Limited background scanning**.
- **Activity** shows fixed descriptions for blocked attempts, isolation and gaps in monitoring. A review notification can open Activity. It cannot grant access, restore a file or resume a job. A desktop without action support still has the history. **Investigate** gives advice on the selected warning. **Advanced** can show the three strongest signals for the most recent major alert still in the account's short history.
- **Network** shows the current profile, unavailable service or partial coverage. Choosing an item explains the effect. A change requires explicit confirmation and administrator authentication. **Try for 30 seconds** affects every account. Test connectivity, then choose **Keep settings** or **Undo changes**. The daemon owns the deadline. An unresponsive daemon or suspension can delay recovery.
- **Preview for 24 hours** temporarily replaces HearthAV firewall blocking with observation. It leaves other firewalls in place. Only use this in an isolated test environment. The count estimates the connections that could be affected for this account. Some UDP traffic may be missing. Open **Network** from Overview and choose **End preview** to restore the previous settings. The advanced editor stays collapsed.
- **Manage apps** shows only groups that an administrator registered for your account. In Strict mode, **Allow once** lets the app retry one connection within a minute. **Always allow** saves the decision for that exact registration. **Remove permission** affects new requests. **Pause** can interrupt an active transfer. **Resume** lets the group run again. Leave it paused if you are unsure about an alert.
- **Advanced · Firewall rules** opens the local editor. Choose **Load current rules**, then **Edit table** to add, remove, edit or reorder rules. **Check rules** previews a draft locally. **Try rules** requests approval for that checked draft. If the settings have changed since loading, reload them before editing again. The same countdown and automatic rollback apply.
- **Add VPN rule** is in the advanced editor. Load your rules and use the exact IP and port from your provider. Choose WireGuard, OpenVPN over UDP or TCP, or VPN DNS. DNS adds TCP and UDP port 53 together. The rule applies to all apps and may take priority over a threat list, so only add servers you trust. This step changes the draft only. Connect the VPN, check the rules and try a private site before keeping the settings. HearthAV never needs your VPN password or private key.

## Build and check without installing

Use an ordinary, unprivileged account. Start in the source directory containing this guide. The build needs Rust and Cargo 1.95, a C toolchain, Clang with BPF support, Linux UAPI headers, system Python development headers and `/usr/bin/python3-config` with embedding support, libelf, zlib and libnftables development files, pkg-config, make and dpkg-dev. Use a trusted registry to populate the Cargo cache once. Keep the lockfile. The [desktop checks](README.md#rebuild-from-source) also require ClamAV, current databases and native development headers.

```sh
work=$(mktemp -d)
(cd core && cargo fetch --locked --target x86_64-unknown-linux-gnu)
(cd core && cargo test --locked --offline --workspace --all-features --all-targets)
(cd core && cargo clippy --locked --offline --workspace --all-features --all-targets -- -D warnings)
(cd core && cargo fmt --all -- --check)
/usr/bin/python3 -IB check-source.py --core --session
/usr/bin/python3 -IB build-core.py "$work/unified" --unified --deb
(cd "$work/unified" && sha256sum -c usr/share/doc/hearthav-core/SHA256SUMS)
printf 'profile = "balanced"\n' | "$work/unified/usr/bin/hearth-ctl" diff -
```

Omitting `--unified` builds the legacy core. Both variants own the same package name. Keep one variant per guest. The unified builder uses a fresh Cargo output directory and an offline, locked release build. The release profile uses overflow checks, thin LTO, abort-on-panic and stripped symbols. The core package contains the systemd units and a sysusers file. It has no maintainer scripts and enables no service.

The following optional checks need PyGObject, GTK 3, Xvfb, D-Bus, binutils and a directory containing just one trusted local build of each package. The release test extracts the packages and checks the offline policy compiler, redacted HearthWall replay, both worker protocols and a temporary signed policy with both defenses. Run only on trusted binaries.

```sh
xvfb-run -a /usr/bin/python3 -IB core/tests/desktop.py
/usr/bin/python3 -IB core/tests/notifications.py
/usr/bin/python3 -IB core/tests/release.py "$PACKAGE_DIRECTORY"
```

For an optional upgrade rehearsal, set `OLD_RELEASE` to a separate copy of the original 4.0.0 release and follow its verification guide with the original independent key fingerprint. The current checksum list covers the new build. From the repository root, exercise unpacking, downgrading, upgrading again and restoring the standalone desktop. This uses a temporary dpkg database, disables triggers and refuses packages with maintainer scripts. It compares files, executable bits, symlinks and a local state fixture after each step. It skips dependency configuration, service activation and live database migration.

```sh
/usr/bin/python3 -IB HearthAV/core/tests/upgrade.py "$OLD_RELEASE/HearthAV/hearthav_4.0.0_amd64.deb" "$PREVIOUS_PACKAGES" "$PACKAGE_DIRECTORY"
```

See the [kernel test harness](core/bpf/README.md), [firewall harness](core/crates/hearth-netlink/README.md) and [replay tests](core/crates/hearth-fusion/README.md) for the separate isolation and measurement procedures. The live firewall tests need a disposable QEMU guest. The ordinary Cargo suite skips them.

## Configuration in a disposable guest

Use the following settings for an unmarked trial only. The [managed workflow](docs/archive/legacy-core/MANAGED.md) generates its own configuration from signed inputs and uses loopback-only safe boot.

Start with a snapshot and keep the console available. Avoid remote-only testing. The examples below refer to the **guest**. The development packages have no production upgrade or removal procedure. Revert the guest snapshot after testing.

The service runs as the static `hearthd` system account with CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN. Provision `hearthd`, `hearth-feedd` and `hearth-gate` from the packaged sysusers file, reload the guest service manager and stop legacy per-user loaders before starting `hearthd.service`. The runtime directory needs POSIX ACLs. Use root-owned configuration files under a root-owned `/etc/hearthd` with no group or other write permissions. Ordinary files are limited to 4 KiB unless a component states otherwise.

| File | Meaning and default |
| --- | --- |
| `enroll` | Required. List 1 to 64 distinct desktop UIDs from 1000 through 59999 separated by whitespace. Verify account ownership first. |
| `kernel` | Default `lsm` requires observed BPF LSM readiness. `cgroup` has reduced network coverage and no kernel file policy. `firewall` skips BPF and requires firewall control. `guarded` adds experimental self-protection to LSM. |
| `firewall` | Only `enabled` opens the controller. With no confirmed revision there is no initial HearthAV firewall policy. |
| `wall` | Off by default. Use `shadow` to observe, `autonomous` for verified flow responses or `strict` for [managed controls](HEARTH-DEFENSES.md#limit-or-reverse-a-response). Requires BPF LSM. |
| `wall-neighbors` | Optional [reviewed Ethernet pins](HEARTH-DEFENSES.md#administrator-settings-and-reports) with Wall enabled. Up to 96 KiB unmanaged or 4 KiB managed. |
| `gate` | Off by default. List the enrolled UID, `shadow` or `enforce`, and the full path of each [watched directory](HEARTHGATE.md). |
| `grants-UID` | Omit to leave file enforcement off. Each line names a scope and a trusted absolute executable path. Supported scopes are `ssh`, `gnupg`, `cloud`, `browser`, `documents`, `developer` and `startup`. Missing grants can block normal programs once enforcement is enabled. |
| `scan` | Only the exact line `on-demand` ending in a newline in a mode 0644 file selects YARA-X first for the managed background monitor. A negative fast check may skip signatures. Keep this off for full background checks. |
| `package.index` | Optional, separately bounded [package ownership evidence](core/crates/hearth-fusion/README.md#optional-package-context). Regenerate after changes. Ownership cannot authorize execution. |
| `zones` | Up to eight rows with a numeric zone ID, enrolled UID, scope name or `service` and 1 to 64 exact domains. Requires BPF LSM and dual-stack loopback. |
| `apps` | Up to 32 dedicated groups. Each row fixes one name, enrolled UID, IP address, TCP port and response mode. |
| `upgrade.pub` | Administrator's raw Ed25519 public key as 64 lowercase hexadecimal digits. Use mode 0644. |
| `detection.json` | Optional [bounded detection rules](core/crates/hearth-fusion/README.md#optional-detection-rules), up to 64 KiB. The parser accepts a structured subset of Sigma and EQL. |
| `learning.pub` | Optional [signed learning checkpoints](core/crates/hearth-fusion/README.md#optional-signed-learning-state). Provision a separate service credential and the documented exact drop-in. |
| `journal` | Optional `metadata` opt-in. Start the [restricted socket reader](core/crates/hearth-fusion/README.md#optional-journal-metadata) before hearthd. |
| `feed` | Optional signed mirror configuration, at most 2048 bytes. No default endpoint, key or automatic activation. |

Use `hearth-ctl status` as the enrolled account. The [firewall guide](core/crates/hearth-netlink/README.md#previewing-a-policy) explains policy syntax, exclusions and the differences between profiles. The preview renders a candidate table. It cannot test live connections or show all differences from an existing table. The controller checks live interfaces and peers during apply. It uses in-process libnftables and a separate BPF map publication. These two updates cannot be atomic together.

Guest administrators can use `hearth-ctl apply FILE --confirm 30s` or `hearth-ctl profile balanced --confirm 30s`. The response includes a pending revision ID. Use `hearth-ctl confirm ID` or `hearth-ctl rollback ID` within the window. `hearth-ctl end-preview` exits a confirmed preview. The CLI accepts at most about 64 KiB of draft text and the daemon caps normalized revisions at 96 KiB. The optional `terminate IP` operation closes eligible connections to one confirmed blocked address across the guest. It is irreversible and can affect several applications. It requires a separate administrator action.

## Connectivity, restart and recovery

The firewall maintains separate IPv4 and IPv6 meters. Repeated abuse escalates from a 15-minute ban to two hours and then 24 hours. Per-source history expires. The closed-port detector uses a ten-second distinct-port set and a token bucket. SSH metering includes declared inbound SSH ports. A connection attempt is not proof of a failed password. Loopback, active management peers and certain infrastructure peers have exemptions. A protected LAN is still metered.

The [endpoint guide](core/crates/hearth-netlink/README.md#protecting-a-custom-ssh-or-vpn-connection) shows how to declare a fixed VPN peer and a nonstandard SSH port. Check both directions and new connections before confirming Strict or Lockdown. Update endpoints before a network change. A VPN with a roaming peer or private DNS may need different settings. The controller preserves recognized kernel ban and history sets across ordinary updates. Reboots, incompatible table layouts and repair of untrusted mutations can clear them.

The [system service](core/bpf/README.md#service-restart-and-administrator-recovery) stores live BPF link descriptors and associated inode references with PID 1 during restart. The old generation remains attached while a replacement loads, probes its hooks and publishes policy. A successful handover releases the old generation. [HearthWall's Ethernet links](core/bpf/HEARTHWALL.md#ethernet-limits) and [HearthGate's permission checks](HEARTHGATE.md#interpret-a-decision) can have a coverage gap during a restart. Check both reports again after replacement. This implementation uses the systemd descriptor store instead of filesystem pins. It requires working manager support. A manual daemon process has no such retention.

An intentional full stop releases the kernel links and leaves the last active nftables table in place. The current daemon unit allows five starts in twelve minutes, including manual restarts. The separate Gate unit allows five starts in two minutes. Repeated startup failure releases the links and invokes recovery for the last confirmed firewall policy. An unconfirmed policy is discarded on restart. A normal boot reloads policy from disk after service startup. For guest recovery, `hearth.safemode=1` or `avfw.safemode=1` skips BPF. With HearthAV firewall control explicitly enabled, recovery installs a minimal input policy for loopback, established and related traffic, ICMP, DHCP and SSH on TCP 22. It can interrupt custom SSH ports and VPN access. Use the local console. The next normal boot rechecks the saved configuration.

### Signed maintenance window

Before enabling guarded mode, provision the independent administrator key. Keep its private part away from the monitored guest and separate from feed and learning keys. Verify the proposed package and its manifest independently. Never accept the proposed digest just because it came from a running installation.

1. On the guest, `hearth-ctl transition-request --next SHA256` writes an exact one-line request. Use the new manifest's SHA-256 digest or the literal `absent` for deliberate removal. Save the output with its final newline. It includes the boot ID, current manifest, intended successor and a 120-second boot-time interval.
2. On the trusted signer, verify all fields and sign those exact bytes. For example, `openssl pkeyutl -sign -rawin -inkey admin.pem -in request -out signature`. Return the request followed by the 64-byte signature encoded as one line of 128 lowercase hexadecimal digits with a final newline.
3. As guest administrator, submit the two-line record on standard input to `hearth-ctl unlock --reason upgrade --signed -`. Check daemon acknowledgement when running. The independent verifier checks the installed files and exact transition separately. Keep the verification key in place through removal. Confirm the guard enrolled the new digest before treating maintenance as complete.

The kernel uses the absolute signed deadline, including time spent suspended. A reissued request cannot extend an existing signature. The [guard boundaries](core/bpf/README.md#safety-boundaries) include privileged administrators, existing write handles and the set of protected paths. Test transitions used synthetic manifests. They do not confer a release signature on development packages.

## Data and containment boundaries

**Device history.** The per-account socket verifies credentials, bounds the packet, and exports fixed IDs, timestamps, PIDs, coverage, profile state, counts and restricted feature labels and scores. The desktop only reads status. The daemon pins trusted home directories at startup. A missing home identity shows as incomplete monitoring. The private service ledger retains up to 80,000 entries including normalized policy revisions. It chains SHA-256 commitments in a SQLite WAL and publishes a rolling proof of up to 8,192 commitments. The independent desktop guard checks the previous anchor. A missed proof window is a verification gap. The proof cannot establish the accuracy of the original events. Keep the database private.

**Scanning.** The worker runs three built-in YARA-X rules over a read-only descriptor with a 16 MiB limit. It warms the trusted rules, then applies Landlock and seccomp before reading file content. In the lightweight trial, other findings, failed checks and oversized files trigger ClamAV. These few rules provide limited coverage. The standard monitor can also use the worker for early review of new executable content when the unified service is reporting.

**Feeds.** The optional fetcher runs as the static `hearth-feedd` account. The daemon grants that account socket write access at startup and checks its peer UID on each connection. The fetcher accepts one administrator-selected HTTPS mirror and Ed25519 public key. Both worker and daemon verify the signed source, expiry and canonical network list. The worker passes a sealed file descriptor. The daemon rejects invalid prefixes, empty lists and excessive changes before publishing. An administrator must still use `hearth-ctl use-feed --confirm 30s`. Expired entries are pruned at application, while active, on rollback and during recovery. Manual rules are stored separately. If every controller is unavailable, the kernel can keep the last rules until service is restored. No live feed, license acceptance, API key or third-party dataset ships with this build.

The [feed parser](core/crates/hearth-feed/src/lib.rs) accepts four fields per configuration, in order, source, consent, HTTPS URL and a 64-digit hexadecimal public key. `mirror` accepts `feodo` or `sslbl` for both directions and `et-open` or `blocklist.de` for inbound only. The other named sources and `custom` require `license-accepted` and stay inbound. These names select policy tiers. A mirror must supply the [canonical feed format](core/crates/hearth-policy/src/feed.rs) with a 64-byte signature over the source-specific header, big-endian expiry and body. Use the [offline conversion tool](core/crates/hearth-feed/src/prepare.rs) as an unprivileged mirror operator. `hearth-ctl prepare-feed SOURCE CONSENT EXPIRY <export >payload` expects the same source and consent tokens and a Unix expiry within the next 24 hours. It emits an unsigned binary payload. Review it, sign its exact bytes independently and prefix the payload with the raw signature. Both recipients validate the result. The [disconnected mirror test](core/bins/hearth-feedd/README.md) uses a private issuer and synthetic evidence.

Host-only exports for Feodo, SSLBL, Blocklist.de and CINS require one address per line. Port-qualified rows are rejected. DShield ranges must have an aligned start, inclusive end and exact power-of-two address count. DROP rows require a CIDR and a semicolon followed by an SBL number. Other sources require network-only exports. These adapters do not fetch provider data, interpret arbitrary STIX or Snort documents, or grant license rights.

**App registration.** An administrator provisions a dedicated cgroup v2 leaf such as `/sys/fs/cgroup/hearth.slice/hearth-agent.slice/hearth-agent-editor.scope`. Keep membership controls and parent directories root-owned. Delegate only the leaf’s freeze control to hearthd. A matching example for `apps` is `editor 1000 198.51.100.2 4443 review`. Replace documentation addresses with a verified destination in the test guest. Never assign an entire desktop session. The trusted supervisor controls which processes join and must prevent migration or unrelated use. The group and its helpers share the decision. The registration does not attest the executable.

The `review` mode always requires a person to pause the app. An explicit `freeze` registration also allows a matching major alert to request containment. Strict network grants check account, pinned group identity, destination and TCP port. The BPF gate consumes the single attempt. Saved grants use renewable ten-minute windows. Explicit service rules and threat blocks take precedence. Failure to install a packet rule cancels the kernel grant. CLI users can inspect their own registrations with `hearth-ctl apps`. Administrator actions take the form `hearth-ctl app ACTION TOKEN`, with `once`, `always`, `block`, `pause` or `resume`. Refresh tokens after a restart.

**Agent jobs.** Keep the [offline launcher](sandbox/README.md) as the default. `hearth-ctl run --zone offline PROJECT -- PROGRAM` uses it as an ordinary user. For an explicitly enrolled online tool, follow the [dedicated service guide](core/crates/hearth-contain/README.md). Each service account has one fixed administrator-owned executable. The root preflight registers only the exact service leaf before the job runs. A fresh activation replaces the resolver and clears old grants. Loss of the supervisor or daemon triggers shutdown of the service group. Service jobs require working manager retention and LSM coverage.

**External supervisor.** Provide a dedicated administrator-controlled leaf under the same slice. Keep it empty and unfrozen before enrollment. Prevent migration, concurrent admission and replacement. Immediately before placing a task in that exact leaf, the trusted supervisor must use `hearth-ctl zone-ready ZONE_ID INODE` as root. Supply the cgroup directory inode from the supervisor's open handle. Require successful exit and the exact reply `ready`. This is a point-in-time check. Keep the handle, serialize admission with the service lifecycle and discard the result on any change. Service readiness alone covers the host. On daemon loss stop admission, terminate the supervised work and drain the group.

**A task on hold.** During restart an occupied or frozen external scope can stay blocked while monitoring resumes for the rest of the computer. The account sees a warning in Overview and Network. A missing leaf cannot take new work. The supervisor must stop its old tasks, verify the original group is empty, then clear its freeze request. Restore any missing or changed delegation and restart the daemon to pin it. An administrator can now use `hearth-ctl release ZONE_ID` and repeat the readiness check before a fresh start. Release never admits a new task by itself. A separate incident freeze still needs human review before release. Invalid permissions, unverifiable isolation or failed retention can still prevent startup. See the [kernel recovery guide](core/bpf/README.md).

The DNS stub rebuilds approved queries. A [confined worker](core/crates/hearth-dns/README.md) parses replies from the local resolver. The daemon checks the returned destinations and deadlines before granting temporary access. The updated resolver ages replies from the start of the upstream lookup, including time waiting in the queue and time suspended. It refuses expired answers and anchors the existing 30-second connection grace period to the original expiry. IPv4 and IPv6 clients can use UDP or TCP. A socket stays bound to the original resolver identity. Shared addresses, encrypted resolvers on an allowed destination and IPC relays limit domain isolation.

## Dev5.2 release checks

The [idle CPU comparison](core/bpf/RESOURCES.md) covers one and 64 accounts and a separate firewall run. The daemon waits for events and status requests together. It still checks short deadlines for firewall changes, jobs and partial requests. Administrator commands and the watchdog get a turn every 32 frames during a burst. Enrolled losses reset affected analysis before queued events. Dropped system-wide program load reports produce an aggregated Activity warning without assigning the event to a user.

The [detection replay](core/crates/hearth-fusion/README.md) exercises the optimized graph and score calculations. In a separate alternating run of four 60,000-event trials per version with GCC and Cargo compiling, median replay CPU time went from 94.1 to 62.1 ms over six seconds. This measures the replay process only. The emulated idle results and the replay measurements cannot be added to estimate desktop CPU use.

In the final release build, ten idle seconds without the firewall took 28.7 ms of service CPU for one enrolled account and 55.9 ms for 64. With the firewall enabled and no configured rules, the idle sample dropped from 188.6 to 56.8 ms of service CPU per ten seconds after adding Netfilter notifications to the wait. Voluntary switches fell from 518 to 45. A separate ten-second sample with confirmed Balanced rules used 76.3 ms, about 0.76% of a virtual CPU. Pending trials, Preview, signed feed expiry, incomplete messages, active zones and managed apps retain the short wait. These samples exclude work charged to other processes. Test the full system on physical machines before setting expectations.

**VPN changes.** The controller checks local routes, gateways and trusted resolver files. A compatible VPN change can keep its trial. If the candidate would change exemptions or break DNS, the service restores the previous settings and reports the reason. A conflicting resolver on an already confirmed profile raises a review notice. It never creates an allow rule for an unknown peer. For custom inbound ports, use the [endpoint instructions](core/crates/hearth-netlink/README.md#protecting-a-custom-ssh-or-vpn-connection) as well as the outbound rule editor.

**Feed capacity.** The live firewall accepts at most **16,384 weighted elements** across both directions and address families. In a family and direction containing ranges, each entry costs two elements. An all-host set costs one per address. Check manual rules, both feed tiers and the projected policy after exclusions. A 250,000-address trial exhausted memory in a disconnected guest. Oversized candidates are now rejected before installation. Before upgrading, check existing snapshots against the [live limits](core/crates/hearth-netlink/README.md). An over-limit checkpoint can prevent startup. The offline converter and standalone BPF map probe still support 250,000 addresses.

**Kernel support.** The [mapping tests](core/bpf/README.md#executable-mapping-compatibility) distinguish kernels that can resolve executable mappings by full path from those requiring a conservative ancestor check. The latter may block legitimate mappings through another mount. Use a local console to test each target kernel.

Two guarded crash runs, one before and one after the Netfilter wait change, exceeded the 120-second systemd start limit during concurrent builds and guest tests. The replacement became active on the second attempt in each case, which failed the single-restart check. Both unchanged binaries passed on retry under lower concurrent load with the same deadline. Recheck startup and recovery under load on target hardware. A denial sampled during the crash cannot prove uninterrupted coverage.

Run the following from `core` with the [guest tools](core/bpf/README.md) and your own build paths. The approval fixture needs the Ubuntu-style Polkit and PAM paths in [authorization.py](core/bpf/tests/authorization.py), the stock exec policy, dbus-daemon, dbus-send, pkttyagent, a static C toolchain and BusyBox with mkpasswd. It uses a random guest-only login. No host rules or credentials are copied. See the [resource checks](core/bpf/RESOURCES.md) for the CPU and queue tests.

```sh
cargo build --locked --offline -p hearth-bpf --features live --example plane-probe
python3 -IB bpf/tests/guest.py --probe target/debug/examples/plane-probe --kernel "$KERNEL" --feed-scale
python3 -IB bpf/tests/guest.py --daemon "$DAEMON" --kernel "$KERNEL" --systemd --firewall "$MODULES" --authorization "$CTL"
```

## Dev5.1 review changes

| Area | Behavior |
| --- | --- |
| Journal notices | Escaped strings are decoded. Byte arrays and repeated fields outside a rule's inputs no longer discard the row. Invalid required values and oversized records count toward a redacted coverage warning. Only an explicit unset login UID on a qualifying SSH failure can trigger the unattributed sign-in notice. |
| UDP | For bound clients the optional Linux packet observer checks the owned output chain, connection direction and decision. Packet filtering works independently. If the observer cannot attach, Activity warns about missing reports. |
| Kernel audit | Both LSM modes check the daemon's start time as well as its process ID. Administrator and PID 1 recovery remain available. |
| Custom rules | The private history keeps up to eight distinct process families per rule and account per minute. The desktop groups them into one notice. Matches still exclude the affected family from learning. |
| Saved learning | Verified data older than seven days moves to one of four private archive slots and learning restarts. A verification failure leaves the original in place and pauses saving. An administrator must preserve and clear old archives if all slots are occupied. See [learning recovery](core/crates/hearth-fusion/README.md#optional-signed-learning-state). |
| Strict permissions | Revocation, smaller grant lists and profile changes remove unused app sets in the same firewall update. |
| External jobs | The previous scope identity survives service handover. An occupied scope stays restricted pending supervisor cleanup. Readiness is checked separately per zone. |

The additional daemon integration test uses the real systemd socket and a synthetic metadata writer in an offline guest. It checks the account's notices, the archived bytes and a damaged copy after restart. From `core`, use the [kernel guest prerequisites](core/bpf/README.md) and a trusted local daemon. The fixture uses a public test seed. Never use it as a real credential.

```sh
work=$(mktemp -d)
cargo run --offline --locked -p hearth-fusion --features synthetic-validation --example expired_fixture > "$work/history"
python3 -IB bpf/tests/guest.py --daemon "$DAEMON" --kernel "$KERNEL" --systemd --providers "$work/history"
python3 -IB bpf/tests/guest.py --daemon "$DAEMON" --kernel "$KERNEL" --systemd --zones
```

## Security review fixes in dev4.1

The review covered three high, four medium and five lower-priority findings. The following changes apply to the optional unified build.

### Network access

- **DNS answers.** The [zone resolver](core/crates/hearth-dns/src/lib.rs) checks the complete address set before the first grant. A private, loopback, link-local, metadata, IPv4-mapped, known public resolver or other excluded address invalidates the whole answer. The kernel map writer retains its own address checks. Valid earlier grants may remain until expiry if a later map operation fails.
- **Aliases and alternate resolvers.** The [packet reader](core/crates/hearth-dns/src/wire.rs) follows at most eight in-order CNAME links and eight addresses in one 512-byte reply. It rejects cycles, unrelated owners, invalid compression, truncation and extra sections. Flattened replies use the shortest TTL capped at one hour. The address grant has 30 additional seconds of grace. Online test zones deny Unix socket connects and sends, including direct systemd resolver requests. This can break tools that need D-Bus or other local services.
- **Local network abuse.** [Firewall rules](core/crates/hearth-netlink/src/compile.rs) separate feed exclusions from SSH metering, closed-port tracking and bans. Local checks include private and user-protected networks. Exceptions are loopback traffic and individual gateways, DNS resolvers and active SSH peers identified at policy preparation. These are snapshots.
- **Strict, Lockdown and Preview.** The [ordered outbound rules](core/crates/hearth-bpf/src/outgoing.rs) use the first applicable TCP or UDP service rule. Strict and Lockdown return an immediate permission error on covered denials. With BPF LSM, the desktop receives a blocked-connection alert. Preview counts would-be denials and skips explicit allows. It requires BPF LSM. Cgroup fallback covers connects without desktop attribution. The [kernel guide](core/bpf/README.md#safety-boundaries) lists operations left to nftables.
- **DNS delivery.** Each poll handles up to eight ready replies per zone and counts delivery errors separately from refusals. The desktop gives different guidance for each. A failed send does not stop the rest of the batch. Upstream lookups are still serialized within each zone.

### Trust and reliability

- **Home identity.** The [loader](core/crates/hearth-bpf/src/anchors.rs) reads the root-controlled local account file once. It pins verified directories without following symlinks and freezes enrollment. It accepts no home identifiers from a desktop process. The service uses read-only home visibility without DAC bypass. It can pin a private home but may lack permission to enter it. Documents, Downloads and the dedicated inbox are pinned when reachable. Changes to these paths or mounts require a service restart.
- **Kernel program requests.** LSM loads, kprobes, raw tracepoints and tracing program requests from outside the daemon are audited even for root. The alert describes an attempt. It cannot establish a successful load or malicious intent. For accounts outside enrollment, attribution stays in the private ledger. The desktop receives at most one unattributed notice per minute.
- **Parsing and worker isolation.** Clippy denies indexing and slicing, unwrap and expect in hearthd, DNS, IPC, Netlink and policy crates. Tests include truncated, mutated and malformed inputs. That evaluation ran the DNS parser inside hearthd. Dev6.0 isolates upstream reply parsing in a worker. These checks reduce panic risk without guaranteeing continuous kernel coverage. The worker filter explicitly rejects executable mmap and mprotect requests. A confined subprocess verifies both denials and successful non-executable operations.
- **Priority events.** Separate ring consumers and bounded queues drain priority records first. Overload can still cause loss. The guest probe delivered a root audit event and zone denial while 2,100 opens were queued.
- **Upgrade timing.** The daemon rejects requests with less than two whole seconds remaining. The kernel loader rejects a zero-length transition.
- **Process visibility.** If another account's process directory is inaccessible or inspection fails, the service clears the comparison history and records an unavailable sample. A discrepancy must persist across comparable samples before it triggers a warning. Tests simulate restricted visibility and access errors.

## Verification record

These results describe local automated checks and an implementation review by the development agents. Independent security review and user testing are outstanding.

| Area | Evidence | Limits |
| --- | --- | --- |
| Desktop and legacy components | 508 Python tests plus 5 sandbox, 9 session and 15 launcher tests passed. ClamAV recognized standalone and zipped EICAR. The independent verifier rejected mismatched inventory, missing keys, forged approvals and extra service overrides. | A development environment with local definitions. |
| GTK and notifications | GTK ran under Xvfb with simulated status. Checks covered cancellation, countdown, stale drafts, rule editing, app requests, conflicting rules, recovery and reduced coverage. A private bus exercised notification actions. | GTK privilege requests were intercepted. A separate systemd guest exercised refusal with no agent, authenticated pkexec with a terminal agent and rollback. A graphical login and human usability remain untested. |
| Rust | 141 ordinary tests passed with all targets and features. The seven isolated guest test functions ran in their respective VMs. Formatting and Clippy with warnings denied passed. | Local x86-64 Linux build and the pinned registry snapshot below. |
| Packaging | Separate desktop builds produced the same package. All five release Rust binaries matched across separate build directories. Both script-free archives passed inventory, ELF hardening and confined scanner checks. Private dpkg unpack trials covered the original signed 4.0 desktop and the dev5.1 and dev5.2 pairs in both directions. | Unsigned builds for guest evaluation. |
| Kernel and recovery | Linux 7.0.9 and systemd 249 tests exercised standalone LSM and reduced fallback, guarded disk denials and hard-link aliases, upgrade, rearm, deliberate crashes and retained enforcement. Four boots of one temporary disk exercised an abandoned policy, rollback, safe mode and another normal boot. | During crash and restart trials all 3,972 guarded and 3,796 fallback connection probes were denied. Sampling cannot establish uninterrupted enforcement. PID reuse was simulated with different start times in the identity predicate. |
| Kernel compatibility | Guarded mapping and bind-alias checks passed on Linux 6.17.9, 7.0.9 and 7.2.15. Systemd guests on all three kernels also exercised the combined firewall and dedicated app controls. | A conservative mapping check can deny legitimate use on kernels missing the trust marker. |
| Network | [Private guest tests](core/crates/hearth-netlink/README.md#verification-record) exercised IPv4 and IPv6 service rules, connected and connectionless UDP, TCP, automatic escalation, SSH over WireGuard, authenticated peer roaming, split DNS over TCP and UDP, mutually authenticated OpenVPN over TCP and UDP, Docker, foreign hooks, route preservation, preview rollback, feed expiry and tamper recovery. | OpenVPN used IPv4. The Public threshold was real. The first two ban timers were shortened to observe repeat and serial escalation. Overlay routes and hooks were synthetic. |
| Application controls | A dedicated test app made a single approved attempt, was refused on reuse and from another group, kept a saved grant through daemon restart, paused and resumed. The daemon refused a nested freeze target, stale edits, an old app token and a conflicting service rule. | Requires a dedicated, administrator-controlled cgroup and enrollment. |
| Agent containment | An isolated scope exercised IPv6 UDP and TCP DNS restoration, IPv4 lookups, 16 synchronous grants, a forked child, freeze and release. The [online service](core/crates/hearth-contain/README.md) test covered repeated admission and cleanup on supervisor or daemon loss. The [external restart tests](core/bpf/README.md#external-scope-admission-and-restart) covered occupied, frozen, replaced and missing scopes, a healthy second zone and refusal of premature release. | A synthetic fixed ELF and local names in a disconnected guest. An external supervisor must coordinate admission and drain its own tasks. |
| Feeds | The [HTTPS test](core/bins/hearth-feedd/README.md) exercised twelve cases including valid sealed transfer, peer identity, wrong source, wrong host, redirects, expiry, tampering and correctly signed overbroad prefixes. The publisher converted 250,000 hosts and rejected an extra record. | A separate guest rotated 16,384 hosts with 112 sampled denials, installed 8,192 intervals and rejected 250,000 hosts. These are synthetic lists. Provider access and production throughput remain untested. |
| Detection and learning | The [validation report](core/crates/hearth-fusion/README.md#synthetic-validation) includes 18,432 matched reference alerts from 128,000 events, 250 additional cases, signed restart checks, drift, delayed exclusion of flagged samples and concurrent local GCC and Cargo builds. A disposable systemd guest verified delivery from the isolated metadata reader. | Synthetic workload and local test journal. Replay figures exclude the rest of the protection system. |

### Dependency review

The [19 December RustSec snapshot](https://github.com/RustSec/advisory-db/tree/c5d0516f42507460e57f18636b3dccc07e4344cb) matched three advisories on Wasmtime 48.0.11 in the previous lockfile. The source candidate pins 48.0.12 and uses the protocol modules distributed with YARA-X 1.25.0. They matched the 34 locally generated modules and their module list byte for byte. This removes a build-time dependency on [unmaintained chrono](https://rustsec.org/advisories/RUSTSEC-2026-0543.html). The revised check compared 249 registry package entries with 170 applicable version ranges and returned no matches. See the [dependency journal](../research/reports/hearth-audit.md#dependency-maintenance) for the build comparison and scope. Existing signed downloads retain their original dependencies.

Repeat the check with an up-to-date advisory database before release. The [local version check](core/tests/advisories.py) uses Python 3.11 or Python 3.10 with tomli, plus the locked semver crate. Run `python3 -B core/tests/advisories.py "$ADVISORY_DB"` from this directory with a trusted checkout of the database. Inspect the dependency path with `cargo tree --locked --offline -i wasmtime` inside `core`. The review covers the Cargo lockfile at one point in time. It does not cover host libraries, the OS kernel, optional Python training dependencies, unpublished vulnerabilities or malicious packages.

## What still blocks a production release

1. **Deployment and connectivity.** Validate a real signed distribution upgrade and rollback on each supported kernel and distribution. Test a real Tailscale account, provider-managed roaming, OpenVPN over IPv6, on-device split DNS, suspend and a full 24-hour preview. The simulated overlay tests cover routes and independent firewall hooks only. Retained hooks cannot guarantee zero packet loss, continuous event collection, or protection before the service first starts.
2. **Operational safety.** Run an authenticated graphical desktop and Polkit trial, exercise screen readers and observe first-time users. Test rotation with authorized provider data and validate upgrade handling for lists above the live limit. Review response thresholds against real workloads before enabling automatic freezes. Existing write handles, full io_uring attribution and live ClientHello capture remain outside the verified coverage.
3. **Performance and evidence.** Resolve the guarded restart timeout under load and verify whole-system CPU, memory, latency and event loss on physical hosts. Synthetic replay fell from 1.55–1.58% to 1.03–1.06% of one CPU in the paired runs. The 1.7% whole-system goal remains unverified. Long-duration poisoning resistance, an opt-in 30-day field trial and independent false-action and attribution measurements remain open. No personal traces were collected.
4. **Optional components.** JEPA remains an isolated [offline pilot](core/crates/hearth-fusion/experimental/README.md). The shipped detector uses statistical scoring and bounded rules. Production learned-model inference, a local language-model narrator and general-purpose online application launching remain outside this build.
