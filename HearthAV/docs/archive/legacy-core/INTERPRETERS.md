# Blocking interpreter opens on the Downloads mount

**Optional development feature for managed Linux installations.** An administrator can prevent selected interpreters from opening files through the [Downloads mount](MOUNT-POLICY.md). The mount can use a directory on existing storage. This service is independent of the desktop's alert and quarantine settings.

For ordinary system Python or a home Downloads folder on executable storage, see the separate [BPF LSM build](DOWNLOADS-LSM.md). It has different kernel requirements and side effects.

## What is denied

An explicit interpreter can read a file without asking the kernel to execute it. Linux [execution permission events](https://man7.org/linux/man-pages/man2/fanotify_mark.2.html) alone miss these reads. The new service uses a mount-wide `FAN_OPEN_PERM` mark. While it is ready, each covered file open waits for an immediate local decision. The decision uses the basename of the [kernel executable link](https://man7.org/linux/man-pages/man5/proc_pid_exe.5.html) for the opener. It looks at neither command-line arguments nor the downloaded file. It never waits for a scan.

The [current list](../../../native/shield/shield.c) includes Bash, Dash and other named shells, Node, Deno, Bun, Perl, Ruby, PHP, Lua, Tcl and PowerShell. Some versioned names are recognized. The [VM tests](../vm-tests/VM-INTAKE.md) exercised Bash and Dash. A name is a policy heuristic. It does not establish the identity, integrity or intent of a program.

- The restriction covers files in Downloads **and its sibling Quarantine**, including new directories and moved subtrees. It applies to regular data and write opens too. A shell's redirection or configuration read can fail. Neither file extensions nor safe-list decisions create exceptions.
- Regular Python is outside the list because HearthAV uses Python for monitoring, verification and restore. A separate [Landlock launcher](PYTHON-INTAKE.md) restricts one trusted Python session. It does not change other Python sessions.
- Reads through another application, streams, previously opened descriptors, other namespaces or mounts, embedded runtimes, unrecognized executable names and copies elsewhere may fall outside coverage. The service cannot confine a hostile account. Linux [fanotify limits](https://man7.org/linux/man-pages/man7/fanotify.7.html) apply.
- If the kernel executable link cannot be read, the service allows the open and increments `unknown`. Permission checks can fail for processes with other credentials or restricted procfs visibility. Queue overflow, interruption, service startup, outages and remounts can cause gaps. Direct execution still depends on the mount's `noexec` flag. The kernel releases pending permission requests if the listener disappears.

## Enable and verify

Use a verified build containing the [new unit](../../../system/hearthav-input@.service) and follow the [mount guide](MOUNT-POLICY.md) first. Keep the ordinary in-home shield disabled for this profile. Verify the mount and the account’s actual browser download folder. Check `hearthav audit security` for `downloads_policy.state` equal to `ready` from that desktop. Use a disposable environment first.

For the enrolled example account `alice`, an administrator can inspect and start the optional unit as follows. Review for unwanted overrides before enabling.

~~~sh
systemctl cat hearthav-input@alice.service
systemctl enable --now hearthav-input@alice.service
systemctl show hearthav-input@alice.service -p ActiveState -p StatusText -p MainPID
~~~

The status includes cumulative denial, unknown opener and queue overflow counts since service start. A healthy service reports `unknown=0 overflow=0`. **Advanced**, `hearthav status` and `hearthav audit security` reflect the independent guard's last observation of the enabled service. The guard polls about every 15 seconds after its initial startup checks. A zero counter cannot certify a browser's namespace or prove all opens passed the listener.

Before changing the mount, rolling back the profile or performing package maintenance, stop new downloads, close affected applications and disable the service as administrator.

~~~sh
systemctl disable --now hearthav-input@alice.service
~~~

## Privilege boundary

The locked service account receives `CAP_SYS_ADMIN` for fanotify setup and `CAP_SETUID` and `CAP_SETGID` for the enrolled account's effective filesystem identity. The helper uses a fixed numeric path under root-owned parents. It requires a different mount ID from the parent, a root-owned ext4 or XFS target with `noexec,nosuid,nodev` and private same-mount Downloads and Quarantine directories belonging to that account. It never marks the parent filesystem and never changes mount flags. The [application profile](../../../src/monitoring/mountpolicy.py) independently verifies the source layout and visible aliases before authorizing quarantine.

The helper retains the locked account's real and saved IDs, disables dumping, clears active capability sets, applies no-new-privileges and installs a syscall allowlist before answering opens. It reads only the permission queue and resolves executable links. It cannot open a file under that filter. It reports aggregate counters to systemd. A mount-ID check runs once per second to notice a removed or replaced target. Validate flags independently after any administrative changes. A six-second systemd watchdog limits a stalled service, subject to system scheduling.

The listener deliberately shares the desktop's mount namespace. A private copy would mark the wrong mount. This is a different isolation boundary from the in-home registration helper. Restrict deployment to trusted, reviewed installations.
