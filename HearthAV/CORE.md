# HearthAV defense core

**Experimental, local and opt-in. Use a disposable guest.** The standalone core runs independently of the desktop scanner. Start with observation. Enabling the file policy without grants blocks ordinary applications, including browsers, SSH clients and document editors. Keep a separate administrator session available.

| Component | Purpose | Who controls it |
| --- | --- | --- |
| [Sensor](sensor/README.md) | Collect process, file, socket and memory events and correlate related activity | Administrator starts `hearthav-sensor@UID.service` |
| [File policy](lsm/README.md) | Restrict credential opens, changes to Documents, and execution and executable file mappings from Downloads | Administrator configures scoped grants and starts `hearthav-protect@UID.service` |
| [Offline launcher](sandbox/README.md) | Run a build step or local agent in a disposable project copy with no socket creation | Ordinary user runs `hearth-sandbox` |
| [Offline job](system/hearthav-job@.service) | Limit a sandboxed job and freeze or resume its cgroup as a unit | Administrator starts a single job for a desktop UID |

The sensor and policy each take a desktop UID from 1000 through 59999. Review enrollment when an account or UID changes. The sensor and policy run under distinct systemd dynamic accounts. Both clear their active capabilities after attaching their programs. The Python consumer starts only after this step. The installer for the signed desktop release does not manage these services or verify this separate build.

## Build and verify without installing

Use an ordinary account in the HearthAV source directory. The core targets x86-64 Linux and Python 3.10 or newer. It needs a C11 toolchain, Linux development headers, Clang with BPF support, xxd, a recent static libbpf with matching headers, libelf and zlib. It has no embedded Python, site hook, ClamAV or distribution identity check. Rebuild the static loaders after library updates.

```sh
work=$(mktemp -d)
/usr/bin/python3 -IBS build-core.py "$work/core"
(cd "$work/core" && sha256sum -c usr/share/doc/hearthav-core/SHA256SUMS)
/usr/bin/python3 -IBS test_core.py
/usr/bin/python3 -IBS test_correlation.py
/usr/bin/python3 -IBS sandbox/test_sandbox.py
/usr/bin/python3 -IBS ../benchmarks/core_replay.py
```

The output contains a staging tree under `usr/`. On Debian-family systems add `--deb` to the builder command to also produce `hearthav-core_0~dev1_amd64.deb` using dpkg-dev. The package has no maintainer scripts. The unkeyed checksums can check a local build for accidental changes. They do not authenticate a distributor.

Use `--tools /absolute/tree` for an unpacked compiler under `usr/bin` and `--libbpf /absolute/library` for a directory containing `libbpf.a` and `include/bpf/`. For a system compiler with a different name set `CLANG` to the executable's absolute path. The desktop's [isolated source check](check-source.py) also accepts `--core` to include sandbox and simulated policy tests. It needs the normal desktop build dependencies and ClamAV database.

For recorded [v1 events](sensor/README.md#v1-stream-and-limits), run `/usr/bin/python3 -IBS core.py --replay 1000 < events.jsonl` with the corresponding UID. This reads only the supplied stream and emits advisory JSON lines. Keep diagnostic recordings private. A malformed record, a UID mismatch or a truncated final record stops replay.

## Disposable VM checks

Run from the source directory on a Debian-family build machine with systemd, dbus-daemon, static BusyBox, setpriv, Python, a static C toolchain, mke2fs and QEMU. Use a trusted readable kernel with built-in virtio block, ext4, BTF, BPF tracing, BPF LSM, security path hooks, Landlock, seccomp and cgroup v2. The harness runs an emulated guest without a network adapter on a temporary ext4 image. It selects the security modules only in the guest boot arguments.

```sh
/usr/bin/python3 -IBS vm/check-shield.py --kernel /path/to/vmlinuz --core "$work/core"
/usr/bin/python3 -IBS vm/check-shield.py --kernel /path/to/vmlinuz --core "$work/core" --no-bpf-lsm
```

Both configurations passed locally on Linux 7.0.9 with systemd 249 and Python 3.10. The [guest](vm/core_guest.py) checks the loader and consumer credentials, a short-lived child, a non-loopback UDP connection attempt with no payload, five distinct writable opens, cross-account alert privacy, job freeze and thaw, and recovery from a stalled native reader. The [policy controls](lsm/guest.py) check direct execution and mapping, ordinary reads, credential access, document mutations and one test-only grant. Replacing the approved executable changes its inode, triggers a drift warning and denies access. The second boot expects the policy to refuse readiness when the hooks never fire. The tracing sensor still reports activity. These results do not establish coverage on other distributions.

## Observe and investigate

For a verified local build in a disposable Debian-family guest, install the development package there, reload systemd and start the sensor for the intended account. These examples use UID 1000. Check the account first.

```sh
getent passwd 1000
sudo dpkg -i ./hearthav-core_0~dev1_amd64.deb
sudo systemctl daemon-reload
sudo systemctl start hearthav-sensor@1000.service
systemctl status hearthav-sensor@1000.service
sudo journalctl -u hearthav-sensor@1000.service --no-pager -n 30
```

The sensor reads the kernel ring continuously. [Correlation](correlation.py) tracks up to 8,192 process identities using PID and start time, expiring inactive entries after five minutes. It also retains up to 8,192 short-lived device and inode hints for two minutes. Browser and downloader writes, Downloads, interpreter opens and recent copy or extraction inputs can add suspicion. Renames and hard links can retain inode identity. Hints are neither permanent origin marks nor trustworthy authorization. Process names can be chosen by an application.

| Advisory | Evidence |
| --- | --- |
| Credential access followed by network activity | A package or download-related process tree tries to open a credential store, followed within 30 seconds by a non-loopback connection or send attempt |
| Document burst | One process or a related high-risk family requests write access to five distinct files classified as Documents in two seconds |
| Persistence | A writable open of a startup or persistence file accompanies download, recent credential or unusual memory evidence |
| Memory execution | A memory-backed file request precedes an execveat attempt within ten seconds, or a download-related process requests writable executable memory |

**An attempt can fail.** No rule proves data was read, transmitted or encrypted. The [synthetic benchmark](../benchmarks/core_replay.md) reproduced benign alerts on a dependency fetch over SSH and a bulk sync. Rules have a 60-second cooldown per tracked family. A reported ring loss clears correlation state. The sensor keeps raw records in memory and sends only redacted advisories to the journal. Those include rule, summary, UID, PID, process start value and event time. Journal access and retention follow local configuration.

A rebuilt, managed desktop monitor checks the local alert socket about every two seconds. It checks directory ownership and kernel peer credentials. The service sends only the latest 32 rule records to clients of the enrolled UID. The monitor reconstructs summaries locally and reports skipped records or older history. See **Activity** and **Advanced**, or `hearthav status`. Connected means the alert stream responded. File policy readiness must be checked separately. The desktop's process preference governs its existing polling. Administrator-controlled tracing is independent. Sensor alerts never trigger automatic quarantine or suspension.

## Enforce only after review

Read the [grant and coverage table](lsm/README.md#coverage). Configure only necessary, individually reviewed executables in an administrator-owned drop-in before starting `hearthav-protect@1000.service`. Inspect `systemctl cat` and `systemctl status` for that instance. This is a separate policy decision. There is no automatic escalation from an alert. It covers the literal paths under the home recorded for the UID. Existing descriptors, aliases outside the tree, other mount namespaces and approved programs acting on behalf of another process remain important limits.

## Run an offline job

For a single local command follow the [launcher guide](sandbox/README.md). The optional job unit also places the launcher in a separate network namespace and cgroup with limits of 128 tasks, 1 GiB of memory and one CPU's worth of execution time. It starts `/bin/sh ./run.sh` under the named UID. The following harmless example is for the intended desktop account in the guest. Use a new, private directory and stop on any error.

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

Stop running jobs first. Stop and disable any activated policy and sensor instances, including instances for other enrolled UIDs, before upgrading or removing the package. Detaching the policy immediately removes its denials. Restart a running desktop monitor after intentional decommissioning to clear its disconnected state.

```sh
sudo systemctl stop hearthav-job@1000.service
sudo systemctl disable --now hearthav-protect@1000.service hearthav-sensor@1000.service
sudo dpkg --remove hearthav-core
sudo systemctl daemon-reload
```

Review remaining administrator drop-ins and private scratch files separately. The package does not delete them or adjust mounts, boot settings or desktop preferences.

## Earlier deployments

The new build selects one kernel enforcement implementation. It excludes the old fanotify, root-mount, interpreter and site-based gates. Keep those older deployments separate. Where BPF LSM is unavailable, a reviewed [noexec mount](MOUNT-POLICY.md) or [AppArmor session](apparmor/README.md) offers narrower execution controls. Neither supplies the same credential and document policy. No fallback activates silently.

The [legacy shield](SHIELD.md) now retires obsolete watch slots on deletion and subtree moves. The registration race and total work budget remain. Existing [desktop LSM](DOWNLOADS-LSM.md), [system gate](exec-gate/README.md), [Python policy](python-policy/SYSTEM.md) and [input mount](INTERPRETERS.md) instructions remain for compatibility. The desktop scanner, independent verifier, signed release files and recovery reader retain their previous boundaries.
