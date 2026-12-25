# Experimental kernel event sensor

The optional [systemd instance](../../system/hearthav-sensor@.service) observes one
real UID from 1000 through 59999. The tracing programs only collect evidence.
The separate [LSM policy](../lsm/README.md) controls access. Desktop polling
continues to provide its existing signals.

## Build and check

From the HearthAV source directory, use an ordinary account and a new output
path. The native tests need only an x86-64 Linux C toolchain. They exercise
address, memory and file classification, task-name sanitization and record
encoding. The Python tests check parity between native binary and JSON events.

```sh
work=$(mktemp -d)
cc -std=c11 -O2 -Wall -Wextra -Werror confinement/sensor/test_sensor.c -o "$work/test-sensor"
"$work/test-sensor" > "$work/fixtures.jsonl"
"$work/test-sensor" --binary > "$work/fixtures.bin"
/usr/bin/python3 -IBS tests/unified_core/test_correlation.py
/usr/bin/python3 -IBS tests/unified_core/test_core.py
./confinement/sensor/build.sh "$work/hearth-sensor"
```

The last command also needs BPF-capable Clang, xxd, a recent static libbpf and
matching headers, libelf and zlib. The optional trailing arguments are an
unpacked tools tree and a directory containing `libbpf.a` and `include/bpf`.
The [core builder](../../packaging/build-core.py) stages the complete service. For a
disposable systemd guest with kernel BTF and the policy prerequisites, use
[check-shield.py](../../tests/vm/check-shield.py) with `--core STAGING_TREE --kernel KERNEL`.
Its [sensor probe](../../tests/vm/sensor_guest.py) uses fabricated files and a guest with
no network adapter. The [replay benchmark](../../../benchmarks/core_replay.md)
needs neither system services nor a guest.

## Runtime and trust boundary

The service runs `hearth-sensor --service UID` under a distinct dynamic identity.
It needs CAP_BPF and CAP_PERFMON during setup, native x86-64 Linux, readable
kernel BTF, ring buffers, BPF trampolines and the tracing targets below
or the listed alternatives for file changes.
A BPF LSM is optional for this sensor. A missing required hook or a rejected
program stops startup. Each instance adds its own set of system-wide hooks and
filters by the caller's real UID inside each program.

To classify paths, the loader pins the account's registered home with an
`O_PATH` directory descriptor. The home must belong to the UID, have an
absolute path without symlink components and be reachable through searchable
ancestors. The service uses `ProtectHome=read-only` with normal file permissions.
The loader requires no permission to list the home or read its contents. It
also pins root-owned `/etc` and `/usr`, and `/var/spool` when accessible.
It tries to pin user-owned `~/Documents`, `~/Downloads` and
`/srv/hearthav/UID/Downloads` when reachable. These additional anchors
recognize separate volumes and aliases of their roots. Restart after
replacing a pinned directory or changing mounts. Review instances when
accounts, home paths or UID assignments change.

The loader embeds the object, freezes target and category maps, attaches all
links, drops ambient, inheritable, permitted and effective capabilities and
disables dumps. Only then does it start [core.py](../../src/unified_core/core.py) with isolated
Python and a private input pipe. The child closes inherited descriptors above
stderr before exec. The loader sends one heartbeat frame on the private pipe after
an idle 500 ms poll so the consumer can check the native event loop. The child
notifies systemd of readiness and sends watchdog pulses.
Readiness indicates attachment and a connected consumer. It does not prove
that every hook has delivered an event. Worker exit terminates the parent.
The unpinned links go away on exit. Restarts leave observation gaps and reset
in-memory history.

For isolated diagnostics, `hearth-sensor UID` sends the JSONL stream to stdout
under the same loader restrictions. **Treat this output as private.** Task
names, process IDs, timestamps, device/inode numbers and cgroups can identify
activity. The sensor omits argv, contents, paths, addresses and DNS names.
Service mode keeps the raw records out of the journal. The Python consumer
publishes advisory summaries. A task can choose its own name.

## Internal frames and v1 diagnostics

Service mode sends one 88-byte record per pipe write using little-endian
`<6Q6I16s`. Update the [event layout](event.h), [encoder](wire.h) and
[Python decoder](../../src/unified_core/core.py) together. Fields in order are `ts`, `start`,
`pstart`, `cgroup`, `ino`, `count`, `pid`, `ppid`, `dev`, `kind`, category,
`uid` and NUL-padded `comm`. Counts are reserved for loss reports. Heartbeats
carry only their kind and UID. The Python consumer handles partial frames.

One JSON object per line carries `v`, `kind`, `ts` (monotonic nanoseconds) and
`uid`. Ordinary events add `pid`, `start`, `ppid`, `pstart`, `comm`, `cgroup`,
`dev`, `ino` and `class`. IDs are host thread group IDs. Start values use the
group leader's boot-time nanoseconds, a separate clock from `ts`. Names contain
up to 15 bytes, with characters outside `[A-Za-z0-9_+.-]` replaced by underscores.

| Tracing target | Meaning |
| --- | --- |
| `sched_process_fork` | New group leader and creating parent. UID, name and cgroup describe the caller. Threads within a group are skipped. |
| `sched_process_exec` | Executable identity at successful exec. For a script this can be the interpreter. `memfd` identifies a self-parented tmpfs or hugetlbfs dentry with the kernel's memfd prefix. Outside download context, non-root ownership or group/other write bits give `user_exec`. |
| `sched_process_exit` | Exit when the signal group's live thread count has reached zero. |
| `security_file_open` | Selected regular-file open attempts. Read mode produces `open`. Write mode or truncation produces `write`. Both can occur for one open. |
| `security_path_rename`, `security_path_unlink`, `security_path_truncate`, `security_file_truncate` | Changes at sensitive locations, including both rename endpoints and descriptor truncations that reach a hook. A single operation can yield several records. Document bursts count distinct device/inode pairs. |
| `security_socket_connect`, `security_socket_sendmsg` | IPv4 and IPv6 attempts, including connected socket peers. `external=true` includes private and local non-loopback addresses. Stream and datagram socket types suggest TCP and UDP. Loopback port 53, including 127.0.0.53 and ::1, produces `dns` with `external=false`. Other loopback requests are ignored. |
| `kernel_clone` | Requests for a new user namespace via clone or clone3, using the flags copied into the kernel. |
| `sys_enter` | Selected native syscall attempts including memfd_create, execveat, executable mprotect/pkey_mprotect, anonymous executable or writable executable mappings, ptrace, process_vm_writev, io_uring_setup, unshare with CLONE_NEWUSER and module loads. |

## Filtering and limits

An attempted operation may fail or be denied by policy. A write advisory does
not establish that bytes changed. Port 53 suggests DNS. A local resolver
request cannot establish forwarding or a transfer. IPC to a resolver over a
Unix socket is outside this coverage.

An exec with no stronger classification receives `interpreter` when the
kernel executable basename matches a selected shell, Python, Perl, Ruby or
JavaScript runtime. This includes common versioned names such as `python3.12`.
This context can accompany scripts supplied inline or by pipe. The sensor
does not inspect script input, distinguish invocation styles or establish
that the interpreter ran untrusted code. Renamed binaries and multi-call
executables can miss this label.

The classifier walks up to 256 dentry levels looking for a pinned directory's
device and inode. [Labels](sensor.c) and [position checks](policy.h) distinguish
`~/Documents/` from a project directory called Documents. The outer home
directory determines the category even under `~/Documents/Downloads/`.
Selected browser databases require a matching profile tree. Python `.pth`
files require a site-packages or dist-packages parent under the home or
`/usr`. System startup targets use the pinned system directories.

Credential locations include the `.ssh`, `.aws`, `.gnupg`, `.kube`, `.azure`,
`.config/gh` and `.config/gcloud` trees under the home and the specific files
`.git-credentials`, `.netrc`, `.npmrc`, `.pypirc` and `.docker/config.json`.
Read opens of `.ssh/authorized_keys` and `.ssh/authorized_keys2` are credential
events. Attempts to write, rename, truncate or unlink either file receive
`sensitive_persistence`, as do changes to `.claude/settings.json` or files in
`.config/autostart`, `.config/systemd`, `.local/share/systemd/user` or
`.local/share/dbus-1/services`.

Where a mount pointer is available, the classifier also checks the covering
mountpoint in the caller's namespace. A mount directly on Documents or
Downloads under the pinned home works even when a private home prevents
the loader from pinning those directories. This checks one boundary. A
mount deeper in a classified tree or a stack of overmounts can hide it.
For missing path hooks, the loader checks kernel BTF and logs a fallback to
`security_inode_rename`, `security_inode_unlink` or the size-change bit at
`security_inode_setattr`. These fallbacks lack mount context and depend on
inode anchors. A kernel without `security_file_truncate` can report descriptor
truncation only if it reaches another selected hook. A rejected load or
attachment stops startup.

Ordinary file opens stay out of the ring. A bounded kernel cache of 8,192
origin hints tracks device, inode and inode generation for up to 15 minutes.
It observes Downloads opens and renames and selected downloader writes.
An additional 4,096-entry cache uses PID and process start time to propagate
a recent input to output opens within ten seconds, including across fork.
Ordinary browser profile and cache writes do not qualify on a downloader
name alone. A later read can still carry `download` after a move, copy or
hard link. Credential read and sensitive write locations take precedence.
Hints can be evicted or stale. An open attempt does not prove a copy, and
executable ownership, task names and addresses never authorize access.

Deep paths, mount boundaries, aliases, alternate directory names, races,
existing or transferred descriptors and writes through mappings can escape
classification. Matching depends on the filesystem exposing the same device
and inode numbers through `fstat` and the kernel's inode and superblock fields.
Verify classification on the actual target filesystem, especially with
overlay mounts or subvolumes. The sensor does not measure file entropy.
Process relationships can be incomplete across UID changes, reparenting,
pre-existing tasks and asynchronous kernel work. The sensor does not establish
container identity, originating URLs or the identity of a remote destination.

A per-instance 4 MiB ring absorbs bursts. On submission failure the program
increments a counter. The loader samples that count in subsequent records and
through a read-only mapping when idle. A `loss` line carries a positive `count`
in place of the process fields. Continued losses are grouped for half a second.
[Correlation](../../src/unified_core/correlation.py) retains its bounded state and reports that
evidence may span a gap. CPU ordering, backpressure and coalescing can delay
a report relative to the gap. Stopped or failed services, unobserved
operations and shutdown before drainage can leave
gaps with no loss report. No automatic containment depends on this stream.
