# Daemon CPU and event coverage

The service waits on both BPF event lanes, the Netfilter notification socket, the administrator and feed sockets, and each account's status sockets in one bounded poll. Every wakeup drains both event lanes. Priority events keep their own 1,024-record budget and ordinary events keep another 1,024 slots. During a burst, the daemon still checks the firewall, administrator requests, watchdog and desktop requests every 32 frames. A repeated status or feed request cannot keep an otherwise quiet service continuously awake. The next such request shares the existing 20 ms service cadence. Administrator requests and both BPF lanes can always wake the daemon immediately.

With no dedicated zones or managed apps, a quiet service can sleep until its next scheduled analysis pass, at most 250 ms. An enabled firewall with no policy or stable rules can also wait for notifications. An incoming table mutation wakes the service. Consecutive notifications share the 20 ms limit with other local wakeups. The next planned network check also bounds this wait. Journal, checkpoint, watchdog and inventory deadlines limit the wait. Trials, Preview, signed feed expiries, queued notices, incomplete Netfilter transactions, managed apps, active zones, incomplete local messages and the first wait after a batch retain the 20 ms upper bound. A busy system can still incur scheduling and processing delays.

The kernel skips enrollment-map probes for UIDs outside the admitted desktop range. Host-level load auditing and policy decisions keep their separate rules. Every dropped enrolled frame increments the original cumulative per-UID count, then a shared change counter. The loader freezes the key set before attaching programs. It reads the change counter before scanning the individual totals. A loss concurrent with a scan triggers another scan, which reports only the unreported difference. The normal no-loss path uses one map lookup at any enrollment size. A dedicated counter records host audit losses separately from enrolled accounts. Known user gaps are reported ahead of both buffered lanes. The exact time of each gap within a batch is unknown.

## Repeat the checks

Use the [guest prerequisites](README.md#build-and-verify) and run from `HearthAV/core`. The resource fixture boots an isolated systemd guest without a network adapter, host mounts or a dedicated resolver job. Supply a matching uncompressed kernel module tree for the firewall run.

```sh
cargo build --locked --offline --release -p hearthd --features hearthd/live
python3 -I bpf/tests/guest.py --kernel "$KERNEL" --daemon target/release/hearthd --systemd --resources 1
python3 -I bpf/tests/guest.py --kernel "$KERNEL" --daemon target/release/hearthd --systemd --resources 64
python3 -I bpf/tests/guest.py --kernel "$KERNEL" --daemon target/release/hearthd --systemd --resources 1 --firewall "$MODULES"
cargo build --locked --offline -p hearth-bpf --features live --example loss-probe
python3 -I bpf/tests/guest.py --kernel "$KERNEL" --probe target/debug/examples/loss-probe
python3 -I bpf/tests/guest.py --kernel "$KERNEL" --probe target/debug/examples/loss-probe --no-bpf-lsm
```

The resource run samples the actual service cgroup's CPU time and main-thread voluntary context switches for ten seconds after a two-second settling interval. It reports the process RSS, kernel verifier work and 32 back-to-back authenticated desktop status round trips. It then checks rejection of a different UID, redacted delivery of a fresh privileged load notice, and home coverage. The combined firewall run checks packet decisions, confirmation and rollback after the measurement. It then measures ten more seconds under the confirmed Balanced policy, verifying both enforcement planes before and after. Extra enrolled accounts are inactive numeric slots. Only UID 1000 makes authenticated status requests.

The loss fixture holds its own test reader until one enrolled actor has opened the same inert file 65,536 times. It verifies that the 8 MiB ring overflows, every surviving frame belongs to the actor, exactly one loss report appears, and surviving events plus losses equal the requested number. A second enrolled UID must receive no loss attribution. In LSM mode, the fixture then fills the priority ring with 16,384 denied connections to a blocked address on the private loopback interface. A separate root attempt to load an inert program must produce one host loss, outside the account's own loss count. This test never pauses a running service.

## Initial comparison

One before-and-after pair per row measured the wait and counter changes before the separate host audit counter was added. The tests used release builds, QEMU TCG x86-64, systemd 249 and kernel 7.0.9-76070009-generic. The baseline was built from the working tree immediately before the wait and counter changes. Durations are rounded. The combined run enables the firewall service and begins without a configured policy.

| Idle service | CPU ms before | CPU ms after | Voluntary switches before / after | Status p95 ms before / after |
| --- | ---: | ---: | ---: | ---: |
| One UID, LSM | 511 | 34 | 470 / 45 | 29.05 / 23.28 |
| 64 UIDs, LSM | 2,495 | 60 | 367 / 45 | 30.16 / 23.17 |
| One UID, LSM and firewall | 807 | 219 | 452 / 518 | 29.18 / 25.67 |

This first firewall run used less CPU per pass while keeping the 20 ms timer active at all times. Its main thread switched out more often. TCG scheduling, host contention and periodic publication affect these samples. The service cgroup excludes kernel work charged to other processes. These figures describe the disconnected fixture only. Native power, startup time, active resolver workloads and busy desktop performance require separate measurements.

A repeat single-UID pair used 415 ms and 37 ms of service CPU. Both runs held 36 program descriptors. Aggregate verifier work was 1,586,928 instructions before and 1,587,036 after, a 0.007% increase. The LSM and reduced-coverage overflow guests each delivered 61,680 records and reported the remaining 3,856 in one loss notification for the correct account. The additional LSM priority test delivered 15,420 denials, counted 964 missing denials and reported the one independent host loss exactly once.

## Final firewall wait

A second pair used the daemon with host-wide loss reporting in both runs. The new wait watches Netfilter activity directly. Each row is a separate ten-second sample in the same disconnected guest configuration. The Balanced sample followed policy and recovery checks. It includes a manual threat block and a port-specific rule.

| Firewall service, one UID | CPU ms | Voluntary switches | RSS KiB |
| --- | ---: | ---: | ---: |
| Before Netfilter wake, no policy | 188.6 | 518 | 43,436 |
| After Netfilter wake, no policy | 56.8 | 45 | 43,496 |
| After Netfilter wake, Balanced | 76.3 | 54 | 44,768 |

The first two samples differ by roughly 70% in service CPU time and 91% in voluntary switches. The final status check after the first idle interval measured 26.7 ms at p95 for 32 requests. The separate network guest checks that an external table mutation makes the watched socket readable after idle and that the controller repairs it. Short emulated samples cannot establish native whole-system resource use.
