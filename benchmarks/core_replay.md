# Core event replay

Run [core_replay.py](core_replay.py) from the checkout as an ordinary user on
Linux with Python 3.10 or newer.

```sh
/usr/bin/python3 -IBS benchmarks/core_replay.py
```

The benchmark creates JSON lines in memory. It runs no installers, executes no
payloads, sends no traffic, and reads no user files. Each trial passes 1,024
cycles with distinct start times and reused PIDs through a new
[Stream](../HearthAV/core.py). It times feeding chunks up to 16 KiB, including
framing, decoding, validation, [correlation](../HearthAV/correlation.py) and
collecting results. Fixture construction and result comparison are outside the
timer. Each expected advisory must match the rule, PID, start time and event
timestamp. Duplicates count as extras.

## Local result

On x86-64 Linux with Python 3.10.12, all three trials gave identical advisory
counts. The table shows counts **per trial** and median replay throughput.
The whole benchmark process peaked at 15,116 KiB RSS, including the interpreter,
fixture batches and checks.

| Synthetic workload | Records | Expected | Missed | Extra | Events/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| Developer controls | 41,984 | 0 | 0 | 0 | 78,801 |
| Benign overlaps | 14,336 | 0 | 0 | 2,048 | 78,857 |
| Positive sequences | 21,504 | 4,096 | 0 | 0 | 75,464 |

- **Developer controls** include a Cargo build, browser access to a credential
  store and the network, a download, and an editor repeatedly saving one file.
- **Benign overlaps** produced two advisories per cycle. An SSH child of Cargo
  opened a credential file before connecting. A sync tool requested write access
  to five different documents in quick succession. These examples illustrate
  why the alerts need human review. The tool reports these extras separately
  and permits them in the exit status.
- **Positive sequences** produced one advisory each for credential access
  followed by network activity in a package tree, persistence following a
  download, a pair of memory and execution requests, and rapid document writes.

The benchmark fails on inconsistent counts across trials, unexpected advisories
in the developer or positive workloads, or missed expectations. It sets no
throughput threshold. These repeated synthetic traces establish regression
behavior only. They cannot estimate malware detection or false positives per
endpoint-day. Measurements exclude kernel hooks, ring and pipe pressure, system
service startup, desktop delivery and end-to-end latency.
