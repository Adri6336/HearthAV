# Unified protection · dev4.1 evaluation

**Use a disposable x86-64 Linux guest with a local console.** The desktop is `4.1.0~rc2~dev4.1` and the optional core is `0.2.0~dev4.1`. Both packages are unsigned. Development and validation took place on `codex/dev4-unified-core`. The original signed 4.0.0 files remain separate. The development build has open release blockers.

## What changes for someone using HearthAV

- **Overview** still opens first. A manual file, folder or quick scan uses ClamAV. The standard background scanner keeps its signature checks. The optional lightweight trial shows **Limited background scanning**.
- **Activity** shows fixed descriptions for blocked attempts, isolation and gaps in monitoring. A review notification can open Activity. It cannot grant access, restore a file or resume a job. A desktop without action support still has the history. **Investigate** gives advice on the selected warning. **Advanced** can show the three strongest signals for the most recent major alert still in the account's short history.
- **Network** shows the current profile, unavailable service or partial coverage. Choosing an item explains the effect. A change requires explicit confirmation and administrator authentication. **Try for 30 seconds** affects every account. Test connectivity, then choose **Keep settings** or **Undo changes**. The daemon owns the deadline. An unresponsive daemon or suspension can delay recovery.
- **Preview for 24 hours** temporarily replaces HearthAV firewall blocking with observation. It leaves other firewalls in place. Only use this in an isolated test environment. The count is the account's recorded alerts, so it can differ from the packet count. **End preview** restores the previous revision. The custom TOML editor is collapsed and can check a draft locally. It has no apply button.

## Build and check without installing

Use an ordinary, unprivileged account. Start in the source directory containing this guide. The build needs Rust and Cargo 1.95, a C toolchain, Clang with BPF support, Linux UAPI headers, libelf, zlib and libnftables development files, pkg-config, make and dpkg-dev. Use a trusted registry to populate the Cargo cache once. Keep the lockfile. The [desktop checks](README.md#rebuild-from-source) also require ClamAV, current databases and native development headers.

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

The following optional checks need PyGObject, GTK 3, Xvfb, D-Bus, binutils and a directory containing just one trusted local build of each package. The release test extracts the packages and executes their offline preview and scan worker. Run only on trusted binaries.

```sh
xvfb-run -a /usr/bin/python3 -IB core/tests/desktop.py
/usr/bin/python3 -IB core/tests/notifications.py
/usr/bin/python3 -IB core/tests/release.py "$PACKAGE_DIRECTORY"
```

See the [kernel test harness](core/bpf/README.md), [firewall harness](core/crates/hearth-netlink/README.md) and [replay tests](core/crates/hearth-fusion/README.md) for the separate isolation and measurement procedures. The live firewall tests need a disposable QEMU guest. The ordinary Cargo suite skips them.

## Configuration in a disposable guest

Start with a snapshot and keep the console available. Avoid remote-only testing. The examples below refer to the **guest**. The development packages have no production upgrade or removal procedure. Revert the guest snapshot after testing.

The service runs as the static `hearthd` system account with CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN. Provision the account from the packaged sysusers file, reload the guest service manager and stop legacy per-user loaders before starting `hearthd.service`. The runtime directory needs POSIX ACLs. Use root-owned configuration files under a root-owned `/etc/hearthd` with no group or other write permissions. Ordinary files are limited to 4 KiB unless a component states otherwise.

| File | Meaning and default |
| --- | --- |
| `enroll` | Required. List 1 to 64 distinct desktop UIDs from 1000 through 59999 separated by whitespace. Verify account ownership first. |
| `kernel` | Default `lsm` requires observed BPF LSM readiness. `cgroup` has reduced network coverage and no kernel file policy. `firewall` skips BPF and requires firewall control. `guarded` adds experimental self-protection to LSM. |
| `firewall` | Only `enabled` opens the controller. With no confirmed revision there is no initial HearthAV firewall policy. |
| `grants-UID` | Omit to leave file enforcement off. Each line names a scope and a trusted absolute executable path. Supported scopes are `ssh`, `gnupg`, `cloud`, `browser`, `documents`, `developer` and `startup`. Missing grants can block normal programs once enforcement is enabled. |
| `scan` | Only the exact line `on-demand` ending in a newline in a mode 0644 file selects YARA-X first for the managed background monitor. A negative fast check may skip signatures. Keep this off for full background checks. |
| `package.index` | Optional, separately bounded [package ownership evidence](core/crates/hearth-fusion/README.md#optional-package-context). Regenerate after changes. Ownership cannot authorize execution. |
| `zones` | Optional supervised test scopes. Each row contains a numeric zone ID, enrolled UID, short scope name and 1 to 64 exact domains. At most eight scopes. See the restrictions below. |
| `feed` | Optional signed mirror configuration, at most 2048 bytes. No default endpoint, key or automatic activation. |

Use `hearth-ctl status` as the enrolled account. The [firewall guide](core/crates/hearth-netlink/README.md#previewing-a-policy) explains policy syntax, exclusions and the differences between profiles. The preview renders a candidate table. It cannot test live connections or show all differences from an existing table. The controller checks live interfaces and peers during apply. It uses in-process libnftables and a separate BPF map publication. These two updates cannot be atomic together.

Guest administrators can use `hearth-ctl apply FILE --confirm 30s` or `hearth-ctl profile balanced --confirm 30s`. The response includes a pending revision ID. Use `hearth-ctl confirm ID` or `hearth-ctl rollback ID` within the window. `hearth-ctl end-preview` exits a confirmed preview. The CLI accepts at most about 64 KiB of draft text and the daemon caps normalized revisions at 96 KiB. The optional `terminate IP` operation closes eligible connections to one confirmed blocked address across the guest. It is irreversible and can affect several applications. It requires a separate administrator action.

**Recovery matters.** Stopping the daemon does not flush an active nftables table. Restart rechecks the last confirmed policy and discards pending state. The recovery unit can restore that policy after service failure. The boot parameters `hearth.safemode=1` and `avfw.safemode=1` bypass unified enforcement setup. They do not install a minimal replacement firewall. The guarded trial recognizes a root-owned, time-limited upgrade record with the current and next manifest SHA-256 hashes. The admin command is `hearth-ctl unlock --reason upgrade --ttl 120s --next SHA256`. The file uses boot time. The active kernel trial uses monotonic time and can extend across suspend. Existing handles, root, PID 1, persistent links and on-disk protection are outside the guard trial. No seamless upgrade guarantee has been established.

## Data and containment boundaries

**Device history.** The per-account socket verifies credentials, bounds the packet, and exports fixed IDs, timestamps, PIDs, coverage, profile state, counts and restricted feature labels and scores. The desktop only reads status. The daemon pins trusted home directories at startup. A missing home identity shows as incomplete monitoring. The private service ledger retains up to 80,000 entries including normalized policy revisions. It chains SHA-256 commitments in a SQLite WAL and publishes a rolling proof of up to 8,192 commitments. The independent desktop guard checks the previous anchor. A missed proof window is a verification gap. The proof cannot establish the accuracy of the original events. Keep the database private.

**Scanning.** The worker runs three built-in YARA-X rules over a read-only descriptor with a 16 MiB limit. It warms the trusted rules, then applies Landlock and seccomp before reading file content. In the lightweight trial, other findings, failed checks and oversized files trigger ClamAV. These few rules provide limited coverage. The standard monitor can also use the worker for early review of new executable content when the unified service is reporting.

**Feeds.** The optional DynamicUser fetcher accepts one administrator-selected HTTPS mirror and Ed25519 public key. Both worker and daemon verify the signed source, expiry and canonical network list. The worker passes a sealed file descriptor. The daemon rejects invalid prefixes, empty lists and excessive changes before publishing. An administrator must still use `hearth-ctl use-feed --confirm 30s`. Expiry is checked on intake and application. Active rules need explicit replacement. No live feed, license acceptance, API key or third-party dataset ships with this build.

The [feed parser](core/crates/hearth-feed/src/lib.rs) accepts four fields per configuration, in order, source, consent, HTTPS URL and a 64-digit hexadecimal public key. `mirror` accepts `feodo` or `sslbl` for both directions and `et-open` or `blocklist.de` for inbound only. The other named sources and `custom` require `license-accepted` and stay inbound. These names select policy tiers. A mirror must supply the [canonical feed format](core/crates/hearth-policy/src/feed.rs) with a 64-byte signature over the source-specific header, big-endian expiry and body. Provider-specific raw formats need conversion outside the daemon.

**Agent jobs.** Keep the [offline launcher](sandbox/README.md) as the default. `hearth-ctl run --zone offline PROJECT -- PROGRAM` uses it as an ordinary user. Online tests require a trusted external supervisor to provision an empty, unfrozen cgroup v2 leaf under `/sys/fs/cgroup/hearth.slice/hearth-agent.slice/hearth-agent-NAME.scope`, delegate only the required freeze control, admit jobs only after binding, prevent migration and tear them down on daemon loss. A matching major alert can quarantine and freeze that scope. The guest administrator uses `hearth-ctl release ZONE_ID` after review. Other desktop groups are ineligible.

The DNS stub rebuilds approved queries, checks the answer from the local resolver and grants a temporary address before replying. IPv4 DNS transport supports UDP and TCP. IPv6 DNS transport is denied. Shared addresses, encrypted resolvers on allowed destinations, IPC relays and jobs surviving daemon loss prevent a universal domain-isolation claim. No general online launcher ships.

## Security review fixes in dev4.1

The review covered three high, four medium and five lower-priority findings. The following changes apply to the optional unified build.

### Network access

- **DNS answers.** The [zone resolver](core/crates/hearth-dns/src/lib.rs) checks the complete address set before the first grant. A private, loopback, link-local, metadata, IPv4-mapped, known public resolver or other excluded address invalidates the whole answer. The kernel map writer retains its own address checks. Valid earlier grants may remain until expiry if a later map operation fails.
- **Aliases and alternate resolvers.** The [packet reader](core/crates/hearth-dns/src/wire.rs) follows at most eight in-order CNAME links and eight addresses in one 512-byte reply. It rejects cycles, unrelated owners, invalid compression, truncation and extra sections. Flattened replies use the shortest TTL capped at one hour. The address grant has 30 additional seconds of grace. Online test zones deny Unix socket connects and sends, including direct systemd resolver requests. This can break tools that need D-Bus or other local services.
- **Local network abuse.** [Firewall rules](core/crates/hearth-netlink/src/compile.rs) separate feed exclusions from SSH metering, closed-port tracking and bans. Local checks include private and user-protected networks. Exceptions are loopback traffic and individual gateways, DNS resolvers and active TCP port 22 peers identified at policy preparation. These are snapshots.
- **Strict, Lockdown and Preview.** The [ordered outbound rules](core/crates/hearth-bpf/src/outgoing.rs) use the first applicable TCP or UDP service rule. Strict and Lockdown return an immediate permission error on covered denials. With BPF LSM, the desktop receives a blocked-connection alert. Preview counts would-be denials and skips explicit allows. It requires BPF LSM. Cgroup fallback covers connects without desktop attribution. The [kernel guide](core/bpf/README.md#safety-boundaries) lists operations left to nftables.
- **DNS delivery.** Each poll handles up to eight ready replies per zone and counts delivery errors separately from refusals. The desktop gives different guidance for each. A failed send does not stop the rest of the batch. Upstream lookups are still serialized within each zone.

### Trust and reliability

- **Home identity.** The [loader](core/crates/hearth-bpf/src/anchors.rs) reads the root-controlled local account file once. It pins verified directories without following symlinks and freezes enrollment. It accepts no home identifiers from a desktop process. The service uses read-only home visibility without DAC bypass. It can pin a private home but may lack permission to enter it. Documents, Downloads and the dedicated inbox are pinned when reachable. Changes to these paths or mounts require a service restart.
- **Kernel program requests.** LSM loads, kprobes, raw tracepoints and tracing program requests from outside the daemon are audited even for root. The alert describes an attempt. It cannot establish a successful load or malicious intent. For accounts outside enrollment, attribution stays in the private ledger. The desktop receives at most one unattributed notice per minute.
- **Parsing and worker isolation.** Clippy denies indexing and slicing, unwrap and expect in hearthd, DNS, IPC, Netlink and policy crates. Tests include truncated, mutated and malformed inputs. DNS still runs inside hearthd. These checks reduce panic risk without guaranteeing continuous kernel coverage. The worker filter explicitly rejects executable mmap and mprotect requests. A confined subprocess verifies both denials and successful non-executable operations.
- **Priority events.** Separate ring consumers and bounded queues drain priority records first. Overload can still cause loss. The guest probe delivered a root audit event and zone denial while 2,100 opens were queued.
- **Upgrade timing.** The daemon rejects requests with less than two whole seconds remaining. The kernel loader rejects a zero-length transition.
- **Process visibility.** If another account's process directory is inaccessible or inspection fails, the service clears the comparison history and records an unavailable sample. A discrepancy must persist across comparable samples before it triggers a warning. Tests simulate restricted visibility and access errors.

## Verification record

These results describe local automated checks and an implementation review by the development agents. Independent security review and user testing are outstanding.

| Area | Evidence | Limits |
| --- | --- | --- |
| Desktop and legacy components | 503 Python tests, five sandbox tests, nine session tests and 15 launcher tests passed. The offline LSM policy test and ClamAV 1.5.5 self-tests passed for plain text, the harmless EICAR test, an archive and embedded review limits. | No system installation or full OS upgrade was performed. |
| GTK and notifications | The real GTK window ran under Xvfb with simulated status. Tests checked cancel, try, undo, keep, invalid confirmation tokens, hidden controls, missing coverage, preview counts, invalid evidence, oversize draft rejection and return to Overview. A private D-Bus service tested dismissal, invalid actions and the review action with process launch mocked. | No live Polkit dialog, desktop accessibility study or usability panel. |
| Rust | All 67 local tests passed on the updated lockfile with every feature and target enabled. Clippy with warnings denied and the formatting check passed. The tests include malformed input, protected CIDR carving, signed feed expiry and source substitution, sealed descriptors, ledger modification and delayed learning. | Four tests requiring a live firewall are handled separately in QEMU. |
| Packaging | Separate desktop builds produced identical packages. Two local Rust build directories produced identical release binaries for all five Rust programs. Both extracted inventories passed the independent guard. The six core executables passed checks for PIE, immediate binding, RELRO and a non-executable stack. The worker returned the expected verdicts for clean text, a test marker, writable descriptors and oversized files. It reported zero effective capabilities, NoNewPrivs and seccomp filtering. | Hashes do not authenticate a release. No cross-machine reproducibility, signing or installation test. |
| Combined enforcement | The rebuilt release daemon passed four guest runs with both nftables and BPF active. The actual systemd unit ran with LSM and with cgroup fallback. The three-capability harness ran ordinary and guarded LSM. Each rejected stale revision IDs and excessive IPv4 and IPv6 list ranges, preserved custom rules during profile changes, and independently exercised connect and output denials before and after confirm and rollback. Strict and Lockdown refused unmatched TCP and UDP connects. Full coverage reported a desktop alert and excluded the permitted service from Preview. Reduced coverage refused Preview. | The harness spoke to the root control socket directly. Full desktop-to-Polkit-to-daemon testing remains open. |
| Detector (dev4 baseline) | All 18,432 reference alerts matched by rule, process identity and time over 128,000 events. Another 250 sequences matched. The pressure fixture processed 295,938 synthetic events from 64 accounts with a detector-only peak of 36,484 KiB. | These measurements exclude the service, kernel maps and scanners. |
| Statistical calibration (dev4 baseline) | The synthetic rank test produced 782 values below 0.01 out of 100,000 observations. The [offline JEPA pilot](core/crates/hearth-fusion/experimental/README.md) passed four synthetic tests covering training, ONNX export and paired evaluation. | No field false-alarm estimate, real training data or model promotion. |
| Firewall backend | The four guest-only tests used a private veth pair. They exercised a real 30-second timeout, first revision rollback, live DNS and SSH safety refusals, service exceptions, table conflict handling, tamper repair, TCP and connected UDP termination, connectionless UDP filtering and conntrack purging. A private IPv4 peer entered the SSH meter and closed-port tracker. A synthetic ban blocked the explicitly allowed port. | Automatic ban escalation and live IPv6 traffic remain untested. A synthetic unrelated table and a port-22 connection cannot establish Docker, Tailscale or authenticated remote access compatibility. |
| Kernel and containment | Disconnected QEMU Linux 7.0.9 boots covered BPF LSM and reduced cgroup mode. The guest probe tested a guarded transition and rearm, socket denial, scoped termination and inventory. Each LSM scope test exercised 16 fresh DNS destinations denied before the question and allowed immediately after the approved reply. The test also denied an unapproved query. A forked child created a separate session. The harness observed both processes in the frozen scope and checked that the child heartbeat stopped and resumed after administrator release. | No external network, general encrypted DNS test, browser session or arbitrary desktop scope. |

### Dependency review

We compared the pinned registry versions locally with the [RustSec advisory database at revision 34c4348](https://github.com/RustSec/advisory-db/tree/34c4348eb368207fb6b5322181ae126a39881ce6). A first build was set aside after version matches for SQLite, curve25519-dalek and Wasmtime. The updated lockfile selects libsqlite3-sys 0.41.0, curve25519-dalek 5.1.0 and Wasmtime 48.0.11 through rusqlite 0.44, ed25519-dalek 3 and YARA-X 1.25. The local script compared Rust semver ranges for patched and unaffected versions and skipped withdrawn entries. It checked 267 registry package entries against 171 applicable package and advisory pairs. No vulnerability range remained matched. The [chrono maintenance advisory](https://github.com/RustSec/advisory-db/blob/34c4348eb368207fb6b5322181ae126a39881ce6/crates/chrono/RUSTSEC-2026-0543.md) remains. Cargo's inverse tree places it in YARA-X's protobuf build dependencies. The normal runtime dependency tree excludes it.

Repeat the check with an up-to-date advisory database before release. The [local version check](core/tests/advisories.py) uses Python 3.11 or Python 3.10 with tomli, plus the locked semver crate. Run `python3 -B core/tests/advisories.py "$ADVISORY_DB"` from this directory with a trusted checkout of the database. Inspect the dependency path with `cargo tree --locked --offline -i chrono` inside `core`. The review covers the Cargo lockfile at one point in time. It does not cover host libraries, the OS kernel, optional Python training dependencies, unpublished vulnerabilities or malicious packages.

## Release blockers by phase

1. **Daemon and firewall.** Validate real Docker, Tailscale, authenticated SSH, VPN, IPv6, nonstandard routes and transitions under load. Test full preview expiry, repeated crash recovery, upgrades and rollback across reboots. Persistent BPF links, zero-gap handover, signed transition records, full object and disk self-protection and the specified minimal safe-mode policy are incomplete. A supervisor failure can leave nftables active while BPF coverage is lost.
2. **Detection.** The graph, built-in correlation, statistical scorer, calibration and package context run in Rust. Legacy desktop checks remain. External Sigma/EQL compilation, journal ingestion, complete io_uring attribution, persistent signed learning checkpoints, automated package hooks and live false-action calibration remain open. Verify the complete system's CPU, steady memory, event loss and latency under real Cargo and GCC builds. The stated budgets have not been met by evidence.
3. **Feeds, agent tools and response.** Validate a real signed mirror and implement provider-specific clients, ongoing expiry handling and larger feed transactions. The [bounded ClientHello parser](core/crates/hearth-netlink/README.md#local-tls-metadata-helper) has synthetic tests but no live capture. Broader process, socket and program cross-checks remain open. Online job lifecycle control, narrowly authorized desktop freezes, per-app temporary and persistent allow decisions, and an editable live rule table remain unfinished. No automated ransomware hard block or arbitrary desktop kill is enabled.
4. **Field evidence and models.** The default is statistical v1. The model pilot is separate from the runtime. Real trace collection requires informed opt-in. No private developer traces were collected. The 30-day field trial, independently labeled attribution comparisons, longer poisoning and adversarial validation, production inference integration and optional local narrator remain outstanding. Synthetic fixtures cannot satisfy the trial.
