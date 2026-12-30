# H2 supplementary kernel regression

[Four boot records](receipt.json) exercise the C core services in fresh
x86-64 guests after the offline [CBMC study](../README.md). The policy and
loader are the baseline sources. Guest staging, the test input count, and
an explicit KVM option were updated in the [test harness](../../../../HearthAV/tests/vm/check-shield.py).
The [core guest](../../../../HearthAV/tests/vm/core_guest.py) prints a boot
UUID and runs the original [LSM guest checks](../../../../HearthAV/confinement/lsm/guest.py).
The two guest configurations alternate.

| Boot | Guest configuration | Expected policy result | Run time including build |
| --- | --- | --- | ---: |
| 1 | BPF LSM active | LSM and denial controls passed | 35.77 s |
| 2 | BPF LSM unavailable | Service refused unconfirmed protection | 30.71 s |
| 3 | BPF LSM active | LSM and denial controls passed | 36.19 s |
| 4 | BPF LSM unavailable | Service refused unconfirmed protection | 31.08 s |

All four boots also emitted the sensor, extended, job, watchdog and final
success markers, and returned zero. Each boot used the lab kernel
`6.8.0-163-generic`, 512 MiB of guest memory, no network adapter and a
new disposable disk. Guest-only grants and services do not touch the host.
These regression checks have their own durations, separate from the
120-second four-core solver budget.

## Regrade and replay

```sh
lab=research/hearthproof_v1/h2/kernel
python3 -IBS "$lab/test_replay.py"
python3 -IBS "$lab/replay.py" --verify "$lab/receipt.json"
```

The archived receipt binds the selected source tree at `ab51cb48`, run
driver, local build image, kernel, support files, boot UUIDs and ordered
markers. Regrading checks consistency. The actual guest logs stay in the
operator's private output directory. A log digest cannot attest a boot.

For another four boots use a trusted checkout, ordinary user access to
Docker and KVM, GNU tar, the existing pinned lab image and the local
`xxd`, D-Bus configuration and units listed in [replay.py](replay.py).
The image is never downloaded. The runner unpacks only the declared Git
inputs. It mounts them and the copied support files read-only in a
networkless, capability-free build container with temporary storage.

```sh
work=$(mktemp -d)
python3 -IBS "$lab/replay.py" --run "$work/kernel"
python3 -IBS "$lab/replay.py" --verify "$work/kernel/receipt.json"
```

Fresh boot IDs, local file digests and timings will vary. Compare the
ordered results and inspect failures where they occur. Do not substitute a
new run for an older archive.

## Pilots and limits

Before freezing the four-boot runner, the first staging attempt omitted
the root licence targeted by a link. One guest timed out without the
systemd executor. Later boots exposed missing flat runtime dependencies
and the missing shipping manifest. After those were supplied, the sensor
correctly produced two advisories where a stale fixture expected three.
The fixture exercised five distinct changes. The current
[correlator](../../../../HearthAV/src/unified_core/correlation.py) requires
twenty. The updated guest checks its independent fixture cardinality
against that threshold. The next pilot passed all assertions. No pilot
counts in the table. The pinned runner uses the updated tests directly
and preserves the denial, unavailable-hook and watchdog checks.

These observations cover one kernel build and one configuration of the C
services. They do not prove that a compiler, loader, kernel, other policy
configuration or deployed machine preserves the C model for every input.
