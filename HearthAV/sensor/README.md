# Experimental kernel event sensor

The optional [systemd instance](../system/hearthav-sensor@.service) observes one
real UID from 1000 through 59999. The tracing programs only collect evidence.
The separate [LSM policy](../lsm/README.md) controls access. Desktop polling
continues to provide its existing signals.

## Build and check

From the HearthAV source directory, use an ordinary account and a new output
path. The native tests need only an x86-64 Linux C toolchain. They exercise
address and memory classification, task-name sanitization, all v1 event kinds
and loss encoding. The Python tests feed their JSON lines into the correlator.

```sh
work=$(mktemp -d)
cc -std=c11 -O2 -Wall -Wextra -Werror sensor/test_sensor.c -o "$work/test-sensor"
"$work/test-sensor" > "$work/fixtures.jsonl"
/usr/bin/python3 -IBS test_correlation.py
./sensor/build.sh "$work/hearth-sensor"
```

The last command also needs BPF-capable Clang, xxd, a recent static libbpf and
matching headers, libelf and zlib. The optional trailing arguments are an
unpacked tools tree and a directory containing `libbpf.a` and `include/bpf`.
The [core builder](../build-core.py) stages the complete service. For a
disposable systemd guest with kernel BTF and the policy prerequisites, use
[check-shield.py](../vm/check-shield.py) with `--core STAGING_TREE --kernel KERNEL`.
Its [sensor probe](../vm/sensor_guest.py) uses fabricated files and a guest with
no network adapter. The [replay benchmark](../../benchmarks/core_replay.md)
needs neither system services nor a guest.

## Runtime and trust boundary

The service runs `hearth-sensor --service UID` under a distinct dynamic identity.
It needs CAP_BPF and CAP_PERFMON during setup, native x86-64 Linux, readable
kernel BTF, ring buffers, BPF trampolines and all the tracing targets below.
A BPF LSM is optional for this sensor. A missing required hook or a rejected
program stops startup. Each instance adds its own set of system-wide hooks and
filters by the caller's real UID inside each program. Review instances when
accounts or UID assignments change.

The loader embeds the object, freezes target and category maps, attaches all
links, drops ambient, inheritable, permitted and effective capabilities and
disables dumps. Only then does it start [core.py](../core.py) with isolated
Python and a private input pipe. The child closes inherited descriptors above
stderr before exec. The loader sends one empty line on the private pipe after
an idle 500 ms poll so the consumer can check the native event loop. The child
notifies systemd of readiness and sends watchdog pulses.
Readiness indicates attachment and a connected consumer. It does not prove
that every hook has delivered an event. Worker exit terminates the parent.
The unpinned links go away on exit. Restarts leave observation gaps and reset
in-memory history.

For isolated diagnostics, `hearth-sensor UID` sends the event stream to stdout
under the same loader restrictions. **Treat this output as private.** Task
names, process IDs, timestamps, device/inode numbers and cgroups can identify
activity. The sensor omits argv, contents, paths, addresses and DNS names.
Service mode keeps the raw records out of the journal. The Python consumer
publishes advisory summaries. A task can choose its own name.

## V1 stream and limits

One JSON object per line carries `v`, `kind`, `ts` (monotonic nanoseconds) and
`uid`. Ordinary events add `pid`, `start`, `ppid`, `pstart`, `comm`, `cgroup`,
`dev`, `ino` and `class`. IDs are host thread group IDs. Start values use the
group leader's boot-time nanoseconds, a separate clock from `ts`. Names contain
up to 15 bytes, with characters outside `[A-Za-z0-9_+.-]` replaced by underscores.

| Tracing target | Meaning |
| --- | --- |
| `sched_process_fork` | New group leader and creating parent. UID, name and cgroup describe the caller. Threads within a group are skipped. |
| `sched_process_exec` | Executable identity at successful exec. For an interpreted file this can be the interpreter. |
| `sched_process_exit` | Exit when the signal group's live thread count has reached zero. |
| `security_file_open` | Regular-file open attempts. Read mode produces `open`. Write mode or truncation produces `write`. Both can occur for one open. |
| `security_socket_connect`, `security_socket_sendmsg` | IPv4 and IPv6 non-loopback attempts, including connected socket peers. `external=true` includes private and local non-loopback addresses. Stream and datagram socket types suggest TCP and UDP. Port 53 suggests DNS. |
| `sys_enter` | Selected native syscall attempts including memfd_create, execveat, executable mprotect/pkey_mprotect, anonymous executable or writable executable mappings, ptrace, process_vm_writev, io_uring_setup, unshare with CLONE_NEWUSER and module loads. |

An attempted operation may fail or be denied by policy. A write advisory does
not establish that bytes changed. A socket event cannot establish data transfer.
The file classifier checks the leaf and up to nine dentry ancestors against
[fixed component labels](sensor.c), with a leaf suffix check for `.pth`.
The nearest match wins. Matching names outside the home can raise alerts.
Deep paths, mount boundaries, aliases, alternate names, races, existing or
transferred descriptors and writes through mappings can escape classification.
There are no separate rename, unlink, entropy or program argument events.
Process relationships can be incomplete across UID changes, reparenting,
pre-existing tasks and asynchronous kernel work. The sensor does not establish
container identity, originating URLs or the identity of a remote destination.

A per-instance 4 MiB ring absorbs bursts. On submission failure the program
increments a counter. The loader samples that count in subsequent records and
through a read-only mapping when idle. A `loss` line carries a positive `count`
in place of the process fields. Continued losses are grouped for half a second.
[Correlation](../correlation.py) clears state at the report. CPU ordering,
backpressure and coalescing can delay a report relative to the gap. Stopped or
failed services, unobserved operations and shutdown before drainage can leave
gaps with no loss report. No automatic containment depends on this stream.
