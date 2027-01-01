# Monitoring and recovery experiments

These probes separate four questions. Did a group of names change? Which
process could have written a particular file? Is the stored copy still
safe to use? Can the daemon interpret a desktop observation without
dispatching a new action? See [ADR 0016](../../HearthAV/docs/adr/0016-evidence-for-live-response-and-recovery.md)
and [ADR 0017](../../HearthAV/docs/adr/0017-desktop-observation-wire-contract.md).

See the [paired results and remaining limitations](../../HearthAV/docs/archive/vm-tests/VM-monitoring-evidence-2027-01-01.md)
for the 1 January 2027 experiment.

## Reproduce the paired measurements

Run in a disposable, offline Linux VM with a private writable filesystem,
an unprivileged user, a mounted `/proc`, Python 3.10 or later and the
project's native dependencies. Keep both source trees, all scratch files
and the optional data export inside the guest. Do not share the host
home directory or bind the installed daemon's sockets into the VM.
Use a clean checkout of the candidate and the same test drivers on both
sides. The following preparation assumes the guest has local Git history.

```sh
set -eu
before=$(mktemp -d)
mkdir -p "$before"/benchmarks "$before"/HearthAV/tests/monitoring
git archive e4a075b1 HearthAV/src HearthAV/prebuilt HearthAV/tests/_paths.py HearthAV/hearthav |
    tar -xf - -C "$before"
cp -R benchmarks/monitoring-evidence "$before"/benchmarks/
cp HearthAV/tests/monitoring/test_writer_attribution.py "$before"/HearthAV/tests/monitoring/
for tree in "$before" "$PWD"; do
    for driver in replay guest_writers inventory recovery refresh; do
        printf '%s %s\n' "$tree" "$driver"
        python3 -IB "$tree/benchmarks/monitoring-evidence/$driver.py"
    done
done
```

| Driver | What to compare |
| --- | --- |
| [replay.py](replay.py) | Repeated deterministic event sequences with varied order, timing, names and folders. Compare review **episodes** by rule, the injected game save control and the median process CPU time per event after one warm-up. The timing deliberately excludes disk reads. |
| [guest_writers.py](guest_writers.py) | Two or three real child processes, six batch files and one independent save. Each case runs 20 times with alternating order. Require complete inotify close, move and delete sets, prior open descriptors and real `wchar` deltas. Remaining model inputs are controlled. The driver counts model recommendations and eligible files without dispatching a pause, termination or repair. |
| [desktop_load.py](desktop_load.py) | Four private guest processes save SQLite data, replace a Markdown file, report console progress and optionally create ZIP backups. Sample real mappings, memory, descriptors, I/O and inotify events. Observe the model with adaptation and response disabled. Check every saved payload and the sample counts. |
| [inventory.py](inventory.py) | Create 4,095, 4,096 and 4,097 entries. Compare publication, previous signed bytes, full verification, memory use and elapsed time. At the limit the inventory must remain usable. Above the limit it must report incomplete coverage and retain the previous baseline. |
| [recovery.py](recovery.py) | Exercise separate status and verification clients between capture and repair, then edit the restored file before undo. The latest edit must survive. |
| [refresh.py](refresh.py) | Use a stable directory of 96 synthetic documents. Compare the actual bytes of each shadow with the original and with a second edited version after each of six passes limited to 16 files. |

The name-change trials are repeated scenarios. They do not estimate the
proportion of real users who would get warnings. Treat a nonzero feature,
a recommendation, a displayed review and a completed action as different
outcomes. Review both positive controls and nuisance cases before changing
a threshold. Keep the original report when a later run improves a tradeoff.

To run the overlapping desktop tasks at three-second intervals with
the code and workload orders reversed for the second pair, use the
same source trees prepared above. Allow about five minutes. The two
ordinary workloads use an interchangeable idle process in the fourth slot.

```sh
python3 -IB "$before/benchmarks/monitoring-evidence/desktop_load.py"
python3 -IB benchmarks/monitoring-evidence/desktop_load.py
python3 -IB benchmarks/monitoring-evidence/desktop_load.py --reverse
python3 -IB "$before/benchmarks/monitoring-evidence/desktop_load.py" --reverse
```

Each run uses 12 cycles per condition. Report the two trials individually
or combine counts. The time per monitor pass includes observation and
model evaluation for the four fixtures. It excludes other processes,
signature scans, repair, rendering and the delay between observations.

## Exercise the installed services

Use the [managed guest prerequisites](../../DEVELOPMENT.md), system Python
development files, local ClamAV definitions and an x86-64 kernel with
virtio and ext4 built in. Run as an ordinary account in an isolated build
environment. These commands boot disposable guests without network cards.
They need no network update or installed HearthAV service on the host.
Omit `--kvm` when hardware acceleration is unavailable. A slow emulator
can exceed the scanner's startup deadline.

```sh
python3 -IBS HearthAV/tests/vm/check-watchdog.py --kernel "$KERNEL" --kvm
python3 -IB HearthAV/tests/vm/check-managed.py --kernel "$KERNEL" --kvm --bind --desktop-workload
python3 -IB HearthAV/tests/vm/check-managed.py --kernel "$KERNEL" --kvm --bind --full-only
```

The first test uses stand-ins for the signature engine and kernel status.
The other two build the package and start the guard and scanner with
systemd. Add `--headers "$HEADERS"` to the managed commands when using
unpacked development headers. The [installed workload](../../HearthAV/tests/vm/monitored_desktop.py)
enables active healing **only in the test account**. It runs the same four
workers with backups for 12 cycles. It requires both document review rules
to fire, uninterrupted work, a verified baseline and ledger, no recorded
intervention and successful opt-out while process monitoring stays enabled.
The workload reports aggregate observation counts across the guest.
Worker times cover dispatch through the last acknowledgment for a cycle.
The full-scan test separately checks inert EICAR fixtures, shared-file
refusal, synthetic archive reviews, restoration and opt-out.

## Optional read-only inputs

Stage the existing `export_repo` with its `ambient-data` and optional
`scan-data` directories. The reader checks each selected compressed shard
against its local manifest and verifies the final 16 feature column names.
This detects accidental changes within the export. It does not authenticate
the labels or their source.

```sh
export_root="$PWD/research/iso_corpus_lab/export_repo"
python3 -IB benchmarks/monitoring-evidence/corpus_support.py "$export_root"
for tree in "$before" "$PWD"; do
    python3 -IB "$tree/benchmarks/monitoring-evidence/replay.py" "$export_root/ambient-data"
done
```

[corpus_support.py](corpus_support.py) checks within-timestamp variation,
actor visibility and repeated hashes across dataset partitions. The replay
uses only the three aggregate inotify rates, creating synthetic names and
one synthetic second per row. It adds a simulated game process, with and
without its own observed save. The export cannot establish a causal writer
for a real event. No weights, allowlists or training labels are produced.

For [distro_inventory.py](distro_inventory.py), mount a supplied benign OS
root **inside the guest** with `ro,nodev,nosuid,noexec`. For layered live
images, use the relevant read-only lower layers, newest first. Give each
mounted root as a separate argument. The script verifies mount flags,
reads system configuration, enrolls a synthetic user profile in temporary
storage and measures changes on an edit and a reversal. It never boots or
executes the inspected OS.

## Test the real IPC decoder

Provide the locked offline Cargo dependencies, a compatible Rust toolchain,
Clang with BPF support, libelf development headers, zlib, pkg-config and
the workspace build dependencies. Run from the checkout root in the VM.

```sh
python3 -IB benchmarks/monitoring-evidence/mesh_packets.py
(cd HearthAV/core && cargo test --locked --offline -p hearthd --features live)
```

[mesh_packets.py](mesh_packets.py) receives three real packets on a private
Unix sequenced-packet test listener. Only this listener bypasses installed
service ownership checks. A temporary copy of the Rust source includes
[one test module](mesh_packets.rs) next to the private parser. It must run
exactly one selected test. It checks decoded fields, ownership decisions,
repeat ingestion on AC and battery power, a targeted positive control, and
rejection of legacy and oversized frames. The `live` feature compiles the
receiver. The mixed control interleaves 32 synthetic tokens per process
with either 16 or 176 process observations. It checks the shared cold
capacity and compares the next process score, active evidence and response
level to a process-only reference. This test does not start a daemon,
attach a BPF program, exercise service cgroup membership or verify delivery
through an installed service.
