# Core event replay

Run [core_replay.py](core_replay.py) from the checkout as an ordinary user on
Linux with Python 3.10 or newer.

```sh
/usr/bin/python3 -IBS benchmarks/core_replay.py
```

The benchmark creates the same synthetic events in memory in two formats,
the service's fixed 88-byte frames and the JSON lines used for offline
replay. It runs no installers, executes no payloads, sends no traffic, and
reads no user files. Each trial passes 1,024 cycles with distinct start
times and reused PIDs through a new [stream reader](../HearthAV/core.py).
It times feeding chunks up to 16 KiB, including framing, decoding, validation,
[correlation](../HearthAV/correlation.py) and collecting results. Fixture
construction and result comparison are outside the timer. Each expected
advisory must match the rule, PID, start time and event timestamp. Duplicates
count as extras.

## Local result

On x86-64 Linux with Python 3.10.12, both formats gave identical advisory
counts for all three trials. The table shows counts **per format per trial**
and median replay throughput. The whole benchmark process peaked at 18,096 KiB
RSS, including the interpreter, fixture batches and checks.

| Synthetic workload | Records | Expected | Missed | Extra | JSONL events/s | Binary events/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Developer controls | 55,296 | 0 | 0 | 0 | 84,788 | 165,567 |
| Benign overlaps | 24,576 | 0 | 0 | 5,120 | 81,190 | 143,906 |
| Positive sequences | 48,128 | 13,312 | 0 | 0 | 77,549 | 143,240 |

- **Developer controls** include a Cargo build, browser access to a credential
  store and the network, a download, and an editor repeatedly saving one file.
  A shell invokes SSH and pip writes an ordinary startup file. Both stay
  quiet. This workload includes ordinary file events that kernel filtering
  can omit, and standalone memory and io_uring requests.
- **Benign overlaps** produced five advisories per cycle. An SSH child of
  Cargo opened a credential file before connecting. A sync tool requested
  write access to five documents in quick succession. An importer opened a
  download and a credential file before requesting local DNS. A scripted
  client opened credentials before connecting, and an editor replaced a
  sensitive startup or account access file. These examples illustrate
  legitimate actions that can trigger review. The tool reports these extras
  separately and permits them in the exit status.
- **Positive sequences** produced thirteen advisories per cycle, including one
  simulated loss report. A credential observation before the reported gap
  correlated with later requests to both local and remote DNS ports. The
  local request cannot establish forwarding. Other cases include a renamed
  process with a user-controlled image, startup file access after a download,
  memory-backed execution, an executable permission change, mixed document
  operations, tracing with a process memory write request, and paired user
  namespace and io_uring requests. In a separate interpreter sequence, the
  process name changes before credential access. Local DNS and a subsequent
  helper's remote connection both trigger review without a download record.
  A sensitive persistence change also triggers review on its own.

The interpreter class comes from the image at exec. For processes first
seen without an exec record and older traces, the initial task name is a
fallback hint. A new exec replaces interpreter status. A child can inherit
an already observed credential request for the remainder of its 30-second
window. The shell's future requests do not renew that child's window.
These traces do not distinguish inline code, piped input and scripts on disk.

The benchmark fails on inconsistent counts across trials or formats,
unexpected advisories in the developer or positive workloads, or missed
expectations. It sets no throughput threshold. These repeated synthetic traces
establish regression behavior only. They cannot estimate malware detection
or false positives per endpoint-day. Measurements exclude kernel hooks,
actual ring and pipe pressure, service startup, desktop delivery and
end-to-end latency. Retaining earlier evidence across a loss report cannot
recover missed events.
