# HearthWall and HearthGate in HearthAV

The dev6.4.2 desktop source integrates both defenses into the unified engine. **Both start off.** Use a disposable x86-64 Linux guest with a snapshot and an independent local console. The older signed preview in this repository predates these controls. Keep each development installer with its matching desktop (`4.1.0~rc2~dev6.4.2`) and core (`0.2.0~dev6.4`) sources.

| Component | Shadow | Active response | Coverage limit |
| --- | --- | --- | --- |
| HearthWall | Observe enrolled connections and record recommendations | Autonomous can limit a corroborated flow. Managed Strict adds selected Ethernet and supervised job controls. | Needs BPF LSM. Ethernet coverage depends on owned XDP links. |
| HearthGate | Review direct launches from selected directories | Enforce can refuse one launch. The file stays in place. | Checks an enrolled user launching their own regular file directly inside a watched directory. |

The signed dev6.4.1 installer and its checksum list belong to the previous release. For a review of the combined system, record the Git revision and build from a clean checkout. The [release build guide](VERIFY.md#build-the-release-files) explains how to create a separate output directory. Run the installer from that directory. The source launcher checks for a mismatched adjacent installer and stops if it finds one.

HearthImmune keeps its separate desktop preference for active healing. Selecting a Wall or Gate mode does not change that preference. For a test limited to observation, also review the desktop’s automatic actions before installing.

## Try both in a guest

Use one installation method. Guided setup manages its own settings and receipt. The separate system packages are for administrators who manage the files themselves.

1. From the repository root, build a matching installer using the [build prerequisites](UNIFIED.md#build-and-check-without-installing) and the [desktop build guide](README.md#rebuild-from-source). Use an ordinary user and a new output directory.

   ```sh
   out=$(mktemp -d)
   /usr/bin/python3 -IB HearthAV/build-core.py --unified --deb "$out/core"
   /usr/bin/python3 -IB HearthAV/build-setup.py --core "$out/core" "$out/HearthAV-Setup.run"
   (cd "$out/core" && sha256sum -c usr/share/doc/hearthav-core/SHA256SUMS)
   ```

2. In the test guest, sign in as the intended account and check that its private `~/Downloads` directory exists. If readable, check `cat /sys/kernel/security/lsm` for a separate `bpf` entry. Without it, leave Wall off and try `--unified --wall off --gate shadow` for Gate alone. Guided setup leaves the boot configuration unchanged. With SELinux enforcing, guided setup leaves the firewall to Linux and permits at most observation for Wall. The administrator step rechecks the live kernel even if the unprivileged preview cannot read these settings.

   On a supported kernel, preview both defenses from the directory containing the new installer.

   ```sh
   sh HearthAV-Setup.run --check --unified --wall shadow --gate shadow
   ```

3. To install after review, omit `--check`. In graphical setup choose unified protection and observation for both components. The full desktop installation needs access to the distribution packages and scanner updates. For a disconnected engine test, use the guest harness below.
4. Run `hearth-ctl status` as the enrolled account. Look in **Advanced** for both modes and the account's activity counters. As root, check the reports below. Require `configured`, `active` and `healthy` to be true for each selected defense and confirm its effective `mode`. Compare Wall's `requested` mode with `mode` before assuming responses are enabled.
5. Review ordinary activity first. For an enforcement trial, rerun the installer with `--unified --wall autonomous --gate enforce`. In **Network**, test and confirm a blocking firewall profile from the local console. Autonomous stays in shadow during a trial or without a confirmed blocking profile. Use `--unified --wall off --gate off` to remove these checks while keeping the unified core.

`hearth-ctl status --require-enforcement` checks the account's existing kernel file policy and firewall. Its exit code does not certify these two optional components. If setup reports reduced coverage, check the individual reports, system journal and underlying kernel features before proceeding.

## Administrator settings and reports

For a separately installed [unified core](UNIFIED.md#configuration-in-a-disposable-guest), provision the packaged system accounts and enroll the intended UIDs. Use regular root-owned files in `/etc/hearthd` without group or other write access. Finish each line with LF. Example values below assume a real account with UID 1000 and home `/home/alex`. Substitute the reviewed account and network inventory.

| File | Example contents | Meaning |
| --- | --- | --- |
| `wall` | `shadow` | One mode for this generation. Omission selects off. |
| `gate` | `1000 shadow /home/alex/Downloads` | One row per directory. Omission or an empty file disables the gate. See [directory and scan requirements](HEARTHGATE.md). |
| `wall-neighbors` | `eth0 192.0.2.1 02:00:00:00:00:01` | Optional static interface, unicast IPv4 or IPv6 address and unicast MAC, separated by single spaces. Omit unless independently verified. Requires Wall. |

An unmanaged neighbor file permits up to 1,024 distinct interface and address pairs in 96 KiB. The [managed policy](docs/archive/legacy-core/MANAGED.md#signed-policy) caps each configuration value at 4 KiB. A learned address never becomes a pin. Renamed or missing interfaces and unowned links can suspend responses. Check coverage again after network or mount changes.

Apply a reviewed unmanaged configuration by restarting `hearthd.service` in a maintenance window. Systemd starts the separate `hearth-gate.service` when needed. The desktop cannot edit the root files. Use these read-only commands as the guest administrator.

```sh
hearth-ctl wall-status
hearth-ctl wall-crossview
hearth-ctl wall-neighbors
hearth-ctl gate-status
journalctl -u hearthd.service -u hearth-gate.service
```

- **Wall status** separates analysis selections from installed restrictions and kernel packet counters. Check `fault`, `kernel.dropped`, `kernel.rejected`, `kernel.xdp_interfaces` and `kernel.xdp_skipped`. A malformed packet is distinct from a rejected private record. If `more` is true, pass the last cookie to `hearth-ctl wall-status AFTER_COOKIE` to continue.
- **Cross-view** compares observed egress with process requests. Loss, timing and address translation can leave observations unmatched. `gate_reviews` counts eligible Gate reviews correlated with a successful execution of that file and a Wall finding for the same process lifetime. This association can inform a review. It cannot authorize a stronger response.
- **Neighbors** reports the number of configured pins, owned links covering pins, matches, conflicts and unresolved entries. No automatic enrollment occurs.
- **Gate status** shows per-account scope and decision counts, incomplete checks, timeouts, overflows, cache hits and recent reversible denials. Check the [tier and exception rules](HEARTHGATE.md#review-and-reverse) before allowing a retry.

## Limit or reverse a response

On an unmanaged host with Wall hooks already loaded, `hearth-ctl wall-rollout off`, `hearth-ctl wall-rollout shadow` and `hearth-ctl wall-rollout autonomous` change the running generation. Restarting reads the files again. A generation started without hooks needs a configured restart to enable them.

| Intervention | Effect | Recovery |
| --- | --- | --- |
| Throttle | Approximate 256 KiB/s egress limit for 30 seconds | Allow expiry or use `hearth-ctl wall-unsever COOKIE` on an unmanaged host. |
| Sever | Deny matching traffic on that socket and peer for 120 seconds | Same release command. The descriptor remains open. A failed application request may need a retry. |
| Strict job isolation | Freeze an independently supervised, dedicated job after checking the live task, scope and zone | Inspect the job with its supervisor. A separate `hearth-ctl release ZONE` is required to resume an isolated scope. |
| Gate heuristic refusal | Refuse a single direct execution | On an unmanaged host, `hearth-ctl gate-reverse ID` queues a scoped exception. Verify the result and retry. The deterministic test marker is excluded. |

Strict requires a reviewed [managed generation](docs/archive/legacy-core/MANAGED.md), retained links and a confirmed Strict or Lockdown firewall. During the pre-enrollment trial, a Strict request runs in shadow. **Strict Ethernet drops affect the entire attached interface**, including system and forwarded traffic. Only the pinned, verified supervised scope is eligible for job isolation. Managed policy rejects ad hoc Wall rollout, flow release and Gate exceptions. Follow its maintenance process to change policy.

On telemetry loss, Wall withdraws autonomous eligibility and Gate limits heuristic denials. Investigate and restore coverage before restarting. A timeout, missing worker or full queue can allow an unchecked launch. Directory marks do not cover nested directories, interpreter reads or executable mappings. Service restarts can interrupt monitoring. Kernel safe mode disables both components. See [recovery instructions](UNIFIED.md#connectivity-restart-and-recovery).

## Data handling and verification

Wall processes bounded packet prefixes, socket identity and timing in memory. Prefixes can contain sensitive bytes. TLS and SSH analysis uses visible handshake fields. QUIC analysis uses public Initial headers. Gate sends a read-only descriptor to a confined scanner. Account reports omit raw packet data, paths, peers, content hashes and other accounts' activity. The desktop consumes versioned, per-account notices and separate aggregates. See the [audit export](AUDIT.md), [analysis limits](core/crates/hearth-wall/README.md) and [kernel coverage](core/bpf/HEARTHWALL.md).

For offline analysis, `hearthd replay wall v2` accepts consecutive 128-byte v2 event records on stdin. `hearthd replay wall stream` accepts a one-byte tag (0 for an event, 1 for a private Wall sample), a two-byte little-endian record length and the record. Both emit JSON recommendations in shadow without opening the live plane. Use synthetic inputs and protect any local captures.

From `HearthAV/core`, follow the [guest prerequisites](core/bpf/README.md#build-and-verify). Set `KERNEL` to the trusted guest kernel and `MODULES` to its matching module tree ending in `/kernel`. The harness boots an isolated guest. Never run its inner scripts on a working host.

```sh
cargo test --locked --offline --workspace --all-features --all-targets
cargo build --locked --offline --release --workspace --features hearthd/live
python3 -I bpf/tests/guest.py --kernel "$KERNEL" --daemon target/release/hearthd \
    --systemd --firewall "$MODULES" --defenses target/release --instruction-clock
```

Expect `HEARTH_DEFENSES_PASS` and `HEARTH_DAEMON_PASS`. Repeat with `--no-bpf-lsm` for the fallback. Use `--handover` and `--reboots` in separate runs for process failure and recovery boots. Use `--recovery target/release/hearth-recovery` in a third run to exhaust the daemon’s start limit, verify release of Gate marks and test refusal to start without descriptor storage. Expect `HEARTH_DEFENSES_RELEASED_PASS`. The instruction clock makes functional guest checks repeatable. Use normal timing for the separate [Gate lifecycle](HEARTHGATE.md#developer-checks) and [Ethernet and socket](core/bpf/HEARTHWALL.md#disconnected-guest-verification) probes. These tests do not establish physical-machine latency, detection rates or performance under sustained load.

For a faster, offline check of account attribution and redaction, run `python3 -IB tests/wall_stream.py target/release/hearthd`. This streams a day of synthetic timestamps for 64 accounts, including DNS exchanges, split TLS handshakes, SSH greetings, public QUIC headers and known review events. It checks each account's observations against the input times and checks peak resident memory against a 128 MiB target after replay. It never opens a network connection. Expect `HEARTH_WALL_STREAM_PASS`.

### Check repeated activity and restarts

Use a separate LSM guest with both components in shadow. The command below covers one hourly restart. The harness accepts 1 to 1,440 minutes and excludes restart time from the observation window. Allow additional time for the kernel verifier.

```sh
python3 -I bpf/tests/guest.py --kernel "$KERNEL" --daemon target/release/hearthd \
    --systemd --firewall "$MODULES" --defenses target/release --defense-soak 61
```

Every minute the guest launches a clean file twice and a harmless client once. The client sends a greeting across a loopback connection. The harness checks the Gate counts, cache reuse, Wall attribution and correlation, service identity, kernel drops, retained links and open descriptors. It also samples resident memory and checks the 128 MiB daemon target. An unexpected restart, lost scan or missing sample fails the run. Look for `HEARTH_DEFENSE_SOAK_PASS`. These are periodic samples from one account. They do not capture transient peaks or a mixed production workload. Adding `--instruction-clock` accelerates guest time for functional testing only.

### Verify the packaged installer

For a locally built core stage and its matching installer, set `STAGE`, `BUNDLE` and `NFT` to absolute paths. Use a trusted x86-64 nft executable with its runtime libraries available to the harness. Optionally add `--upgrade-from "$PRIOR"` for an independently verified previous installer.

```sh
python3 -I bpf/tests/guest.py --kernel "$KERNEL" --systemd --firewall "$MODULES" \
    --daemon "$STAGE/usr/lib/hearthav-core/hearthd" --setup-bundle "$BUNDLE" \
    --nft "$NFT" --instruction-clock
```

Add `--no-bpf-lsm` to the installer test to check Gate separately. The transaction must refuse both unsupported Wall modes before changing the existing service or receipt. Look for `HEARTH_SETUP_FALLBACK_PASS` followed by the Gate checks.

The guest runs the packaged privileged core transaction. It checks default-off setup, rollback after a missing directory, repeated setup, activation, refusal of a harmless test marker and removal. It also checks the root-only `hearth-ctl firewall-handle` query. This queries table metadata directly when the daemon is stopped. The engine must recognize its own marker, distinguish an absent table and reject a same-name foreign table. Look for `HEARTH_SETUP_REMOVAL_PASS` and `HEARTH_SETUP_OWNERSHIP_PASS`. This test does not download scanner databases or automate a distribution’s package manager.
