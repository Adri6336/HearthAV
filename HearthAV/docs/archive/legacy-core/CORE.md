# HearthAV defense core 0.1 RC1

This guide covers the legacy build. For `0.2.0~dev6.1`, see the [unified guide and audit](../../guides/UNIFIED.md). The current desktop can verify either inventory. Keep only one core installed in each guest.

**Local and opt-in. Use a disposable guest.** The standalone core runs independently of the desktop scanner. Start with observation. Enabling the file policy without grants blocks ordinary applications, including browsers, SSH clients and document editors. Keep a separate administrator session available.

The unsigned `hearthav-core` package is version `0.1.0~rc1`. It carries the [reviewed dev3 implementation](../audits/AUDIT-FOLLOWUP.md#defense-core-review). For desktop reporting and integrity checks, pair it with a [rebuilt desktop](../../../README.md#rebuild-from-source). The signed desktop 4.0.0 predates this integration.

| Component | Purpose | Who controls it |
| --- | --- | --- |
| [Sensor](../../../confinement/sensor/README.md) | Collect process, file, socket and memory events and correlate related activity | Administrator starts `hearthav-sensor@UID.service` |
| [File policy](../../../confinement/lsm/README.md) | Restrict access to credentials, changes to Documents and selected startup files, and executable mappings and launches from Downloads | Administrator configures scoped grants and starts `hearthav-protect@UID.service` |
| [Offline launcher](../../../confinement/sandbox/README.md) | Run a build step or local agent in a disposable project copy with no socket creation | Ordinary user runs `hearth-sandbox` |
| [Offline job](../../../system/hearthav-job@.service) | Limit a sandboxed job and freeze or resume its cgroup as a unit | Administrator starts a single job for a desktop UID |

The sensor and policy each take a desktop UID from 1000 through 59999. Review enrollment when an account or UID changes. The sensor and policy run under distinct systemd dynamic accounts. Both clear their active capabilities after attaching their programs. The Python consumer starts only after this step. Both services require POSIX ACLs on `/run`. Upgrade the native sensor and its Python consumer together. The private pipe uses fixed 88-byte frames with additional event categories in dev3. Rebuild the desktop monitor and guard separately for the new denial categories and integrity checks. The installer for the signed desktop release does not manage these services or verify this separate build.

## Build and verify without installing

Use an ordinary account in the HearthAV source directory. The core targets x86-64 Linux and Python 3.10 or newer. It needs a C11 toolchain, Linux development headers, Clang with BPF support, xxd, a recent static libbpf with matching headers, libelf and zlib. It has no embedded Python, site hook, ClamAV or distribution identity check. Rebuild the static loaders after library updates.

```sh
work=$(mktemp -d)
/usr/bin/python3 -IBS build-core.py "$work/core"
(cd "$work/core" && sha256sum -c usr/share/doc/hearthav-core/SHA256SUMS)
/usr/bin/python3 -IBS test_core.py
/usr/bin/python3 -IBS test_core_guard.py
/usr/bin/python3 -IBS test_correlation.py
/usr/bin/python3 -IBS sandbox/test_sandbox.py
/usr/bin/python3 -IBS ../benchmarks/core_replay.py
```

The output contains a staging tree under `usr/`. On Debian-family systems add `--deb` to the builder command to also produce `$work/core/hearthav-core_0.1.0~rc1_amd64.deb` using dpkg-dev. The package has no maintainer scripts. The unkeyed checksums can check a local build for accidental changes. They do not authenticate a distributor.

Use `--tools /absolute/tree` for an unpacked compiler under `usr/bin` and `--libbpf /absolute/library` for a directory containing `libbpf.a` and `include/bpf/`. For a system compiler with a different name set `CLANG` to the executable's absolute path. The desktop's [isolated source check](../../../packaging/check-source.py) also accepts `--core` to include sandbox and simulated policy tests. It needs the normal desktop build dependencies and ClamAV database.

For recorded [v1 events](../../../confinement/sensor/README.md#internal-frames-and-v1-diagnostics), run `/usr/bin/python3 -IBS core.py --replay 1000 < events.jsonl` with the corresponding UID. This reads only the supplied stream and emits advisory JSON lines. Keep diagnostic recordings private. A malformed record, a UID mismatch or a truncated final record stops replay.

## Disposable VM checks

Run from the source directory on a Debian-family build machine with systemd, dbus-daemon, static BusyBox, setpriv, Python, a static C toolchain, mke2fs and QEMU. Use a trusted readable kernel with built-in virtio block, ext4, BTF, BPF tracing, BPF LSM, security path hooks, Landlock, seccomp and cgroup v2. The harness runs an emulated guest without a network adapter on a temporary ext4 image. It selects the security modules only in the guest boot arguments.

```sh
/usr/bin/python3 -IBS vm/check-shield.py --kernel /path/to/vmlinuz --core "$work/core"
/usr/bin/python3 -IBS vm/check-shield.py --kernel /path/to/vmlinuz --core "$work/core" --no-bpf-lsm
```

Both configurations passed locally on Linux 7.0.9 with systemd 249 and Python 3.10. The [guest](../../../tests/vm/core_guest.py) checks loader and consumer credentials, package verification, effective units, cross-account access controls, job freeze and thaw, and recovery from a stalled native reader. The [sensor controls](../../../tests/vm/sensor_guest.py) use a short-lived child, local and non-loopback UDP connection attempts with no payload, and five distinct changes using rename, unlink and truncate alone. The guest exercises a nested `Documents/Downloads` tree on a separate filesystem, a bind mount over Downloads and a second Downloads directory at the managed volume path. A project directory named Documents stays outside that scope. Additional checks cover inline and piped interpreter activity and a write request against an inert authorized_keys fixture.

The [policy controls](../../../confinement/lsm/guest.py) check execution, mappings and protection changes, hard links, ordinary and overlong paths, credential access, document mutations, three test-only grants and redacted denial delivery. Empty pages exercise the browser grant without executing their contents. The controls distinguish ordinary process metadata queries from attach-mode requests. Replacing an approved executable triggers an identity warning and denies access. The guard sees the warning. The second boot expects the policy to refuse readiness when the hooks never fire. Tracing still reports activity. These results cover the tested guest configuration.

## Observe and investigate

For a first installation, copy the verified package into a disposable Debian-family guest. Run these commands from the directory containing the package. Check that UID 1000 belongs to the intended account. For an existing installation, read the [upgrade procedure](#approving-a-core-upgrade-or-removal) first.

```sh
getent passwd 1000
sudo dpkg -i ./hearthav-core_0.1.0~rc1_amd64.deb
sudo systemctl daemon-reload
sudo systemctl start hearthav-sensor@1000.service
systemctl status hearthav-sensor@1000.service
sudo journalctl -u hearthav-sensor@1000.service --no-pager -n 30
```

The [sensor](../../../confinement/sensor/README.md#filtering-and-limits) filters ordinary opens before they reach the ring. It uses pinned directory inodes and, where available, mount context to identify covered locations. The managed Downloads path can also be tracked by its own inode. Restart the service if a pinned directory is replaced. [Correlation](../../../src/unified_core/correlation.py) tracks up to 8,192 processes by PID and start time, expiring inactive entries after five minutes. It retains up to 8,192 device and inode hints for 15 minutes. A user-owned or writable executable, a download, recent copy inputs, package and build tools or a combination of runtime signals can contribute evidence. Process names remain user-controlled. Hints can expire, be evicted or be wrong.

A recognized interpreter can supply context for credential access without a downloaded file. This covers scripts supplied through standard input or inline arguments without collecting the code or distinguishing how it arrived. Interpreter status follows the current image and a forked copy. Launching another image replaces that status. A credential observation can still follow a helper for the remainder of its 30-second window. Scripted API clients and legitimate deployment tools can trigger reviews.

| Advisory | Evidence |
| --- | --- |
| Credential access followed by network activity | A process tree with additional risk signals attempts to open a credential store and then attempts to reach a non-loopback address within 30 seconds |
| Credential access followed by local DNS | The same sequence reaches loopback port 53, including 127.0.0.53. Forwarding remains unknown. Resolver requests over Unix sockets are outside coverage |
| Document burst | A process or related tools request changes to five distinct Documents files in two seconds, including writable opens, renames, unlinks and truncations |
| Persistence | A requested change to a sensitive target such as SSH authorized keys or user service files. Other startup targets require download, recent credential or runtime evidence |
| Memory execution | Execution from a memory-backed image, a recent memfd request followed by execution, or corroborated executable memory requests including permission changes |
| Process interference | Tracing or a process memory write request accompanies another process access or origin signal |
| Kernel activity | User namespace, io_uring or kernel module requests coincide with other relevant requests or origin signals |

**An attempt can fail.** No rule proves data was read, transmitted or encrypted. The [synthetic benchmark](../../../../benchmarks/core_replay.md) shows both transport throughput and benign overlaps involving SSH, sync, scripted clients, intentional configuration changes and local DNS. Rules have a 60-second cooldown per tracked family. A ring loss generates a coverage warning. Retained observations can span the gap and still expire on schedule. Missing events cannot be reconstructed. Loss reporting and filtering reduce the impact of bursts. Sustained overload can still drop events.

The journal receives redacted advisories including rule, summary, UID, PID, process start value and event time. The file policy journals cumulative denial counts by scope, without process names, PIDs or paths. Journal access and retention follow local configuration.

### Desktop and guard integration

A rebuilt, managed desktop monitor polls both services independently about every two seconds. The sensor accepts up to eight clients per one-second window, checks kernel peer credentials and returns at most 32 recent records. The monitor checks the service identity and reads the policy's bounded counter snapshot. It emits a review for each scope that increased, subject to normal desktop deduplication. The journal retains more detail. Both service directories restrict traversal to their owner and the enrolled UID.

See **Activity** and **Advanced**, or `hearthav status`. Connected describes the data source. Check policy readiness separately. The desktop's process preference governs its existing polling. Administrator-controlled tracing is independent. Sensor reviews and denials never trigger automatic quarantine or suspension. The [audit reader](../../../src/audit_policy/audit.py) and MCP use stable `sensor.*`, `protect.*` and `coverage.*` rule IDs.

The rebuilt [guard](../../../src/audit_policy/guard.py) checks the optional core package against a fixed inventory and its root-owned SHA256SUMS. It pins the digest of the first complete, verified core inventory in the independent checkpoint. Replacing both a program and its checksum list, losing the manifest or removing the entire package raises a persistent `core_manifest_drift` alarm until the pinned inventory is restored or an administrator approves a specific transition. The separate desktop pre-start check remains available. The guard checks enabled sensor and policy instances and running instances with runtime directories. It inspects systemd identities, templates, watchdogs and readiness text. For a grant override, use a single root-owned mode 0644 per-instance file following the [documented format](../../../confinement/lsm/README.md#build-and-configure). Other overrides require review. A stopped, manually started instance without boot enablement can disappear without a unit alarm.

### Approving a core upgrade or removal

This section applies when the rebuilt desktop guard already has a core digest. Use an independently verified build to identify the intended new digest. The first observation establishes a local baseline. Checksums alone cannot authenticate the first installation or defend against a compromised administrator.

The guard pins the digest of `usr/share/doc/hearthav-core/SHA256SUMS`. A package version change alone requires no new approval if this digest stays identical. The local dev3 and RC1 builds produced identical inventories. Compare your own builds because compiler and library differences can change the result. Upgrading the desktop preserves the existing core pin.

1. Stop jobs and disable the sensor and policy instances for maintenance. Check the guard journal for any unresolved incident and compare the guard's `core_manifest` with the previous trusted build. `core_observed` is the currently observed digest and can differ during an alarm.
2. Before an intentional upgrade, write the exact old and new SHA256SUMS digests to a temporary administrator-owned record. In this example `$work/core` is the new staging directory built above. For intentional removal set `next=absent` in place of the line deriving the new digest. Do not obtain the replacement digest from a disputed installation.

```sh
set -eu
old=$(/usr/bin/python3 -IBS -c 'import json; print(json.load(open("/run/hearthav-guard/health.json"))["core_manifest"])')
next=$(sha256sum "$work/core/usr/share/doc/hearthav-core/SHA256SUMS" | cut -d" " -f1)
printf '%s %s\n' "$old" "$next" > "$work/core-transition"
sudo install -T -o root -g root -m 0644 "$work/core-transition" /run/hearthav-core-transition
```

3. Install or remove the intended package and reload systemd. The guard accepts the change only after the full inventory verifies or all package paths are absent for an approved removal. A partial installation can temporarily raise an alarm. Confirm the new `core_manifest` and the `core_manifest_enrolled` journal event before restarting services. Remove the temporary transition file after verification. It also expires on reboot. Leave the checkpoint and its backup in place.

## Enforce only after review

Read the [grant and coverage table](../../../confinement/lsm/README.md#coverage). Configure only necessary, individually reviewed executables in an administrator-owned drop-in before starting `hearthav-protect@1000.service`. Inspect `systemctl cat` and `systemctl status` for that instance. This is a separate policy decision. There is no automatic escalation from an alert. It covers the literal paths under the home recorded for the UID. Developer credentials and selected startup files have separate `--developer` and `--startup` grants. Read-only process metadata checks remain subject to normal OS permissions. The policy denies attach-mode checks against granted applications. See the [Linux access mode definitions](https://man7.org/linux/man-pages/man2/ptrace.2.html).

An executable with only a browser grant can switch anonymous pages from writable to read-execute. Simultaneous write-execute permission stays blocked. Adding another grant to that executable restores the stricter mapping rules. File-backed executable mappings still require trusted ownership and modes. This narrow exception does not establish compatibility with any specific browser, its wrappers or its sandbox. Existing descriptors, aliases outside the tree, other mount namespaces and approved programs acting on behalf of another process remain important limits.

## Run an offline job

For a single local command follow the [launcher guide](../../../confinement/sandbox/README.md). The optional job unit also places the launcher in a separate network namespace and cgroup with limits of 128 tasks, 1 GiB of memory and one CPU's worth of execution time. It starts `/bin/sh ./run.sh` under the named UID. The following harmless example is for the intended desktop account in the guest. Use a new, private directory and stop on any error.

```sh
set -eu
uid=$(id -u)
job="hearthav-job@$uid.service"
scratch="/tmp/hearthav-job-$uid"
mkdir -m 0700 "$scratch"
printf '%s\n' 'sleep 60 &' 'sleep 60 &' 'wait' > "$scratch/run.sh"
sudo systemctl start "$job"
sudo systemctl freeze "$job"
systemctl show "$job" -p FreezerState
sudo systemctl thaw "$job"
sudo systemctl stop "$job"
```

The [systemd freezer](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html#freeze) operates on the selected unit and requires the unified hierarchy. Wait for [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html#core-interface-files) to report the frozen state. This manual control covers jobs placed in the unit before launch. It does not discover or move unrelated desktop processes. The project and its logs remain untrusted, even after a successful job.

## Stop and roll back

Stop running jobs first. Stop and disable any activated policy and sensor instances, including instances for other enrolled UIDs, before upgrading or removing the package. Follow the [guard transition procedure](#approving-a-core-upgrade-or-removal) for an enrolled package. Detaching the policy immediately removes its denials. Restart a running desktop monitor after intentional decommissioning to clear its disconnected state.

```sh
sudo systemctl stop hearthav-job@1000.service
sudo systemctl disable --now hearthav-protect@1000.service hearthav-sensor@1000.service
sudo dpkg --remove hearthav-core
sudo systemctl daemon-reload
```

Review remaining administrator drop-ins and private scratch files separately. The package does not delete them or adjust mounts, boot settings or desktop preferences.

## Earlier deployments

The new build selects one kernel enforcement implementation. It excludes the old fanotify, root-mount, interpreter and site-based gates. Keep those older deployments separate. Where BPF LSM is unavailable, a reviewed [noexec mount](MOUNT-POLICY.md) or [AppArmor session](../../../confinement/apparmor/README.md) offers narrower execution controls. Neither supplies the same credential and document policy. No fallback activates silently.

The [legacy shield](SHIELD.md) now retires obsolete watch slots on deletion and subtree moves. The work budget renews each minute. A successful in-tree rename no longer leaves a permanent warning. The registration race remains. Existing [desktop LSM](DOWNLOADS-LSM.md), [system gate](../../../confinement/exec-gate/README.md), [Python policy](../../../confinement/python-policy/SYSTEM.md) and [input mount](INTERPRETERS.md) instructions remain for compatibility. The desktop scanner, independent verifier, signed release files and recovery reader retain their previous boundaries.
