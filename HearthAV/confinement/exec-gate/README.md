# Direct execution protection for ordinary home Downloads folders

**Optional development build, disabled by default.** This system service
blocks direct launches below `/home/ACCOUNT/Downloads/` on the mount
containing `/home`. It applies to every account path matching
`[a-z_][a-z0-9_-]{0,30}`, regardless of who launches the file. Approved,
restored and legitimate files are blocked too. The rule is literal and
case-sensitive. It never consults a user's XDG settings, allowlist or scanner
verdict. No separate Downloads mount, BPF LSM or session wrapper is required.

**Every direct execution open on the marked mount waits for a local decision.**
When `/home` shares the root mount this can include shells, system utilities
and services. Review the availability impact in a disposable system before
considering deployment. Prefer a [restricted mount](../../docs/archive/legacy-core/MOUNT-POLICY.md)
where practical. That alternative can enforce its direct-execution policy
independently of the health of a user-space listener.

## How it works

[Linux fanotify mount marks](https://man7.org/linux/man-pages/man2/fanotify_mark.2.html)
cover the files beneath one mount. The [listener](gate.c) requests only
`FAN_OPEN_EXEC_PERM`. The kernel supplies a descriptor for the actual file
being opened for execution. The listener checks the beginning of that
descriptor's [procfs link](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html),
issues a [permission response](https://man7.org/linux/man-pages/man7/fanotify.7.html)
and closes the descriptor. A matching launch receives `EPERM`. This works
without a registration delay for a new directory, an incoming populated
directory or a newly replaced Downloads tree on that mount.

Ordinary opens, file contents and command lines are outside this policy.
The service never submits paths for scanning, records pathnames, resolves
account data during an event, or waits for a desktop prompt. A script
passed **as input** to a shell, Python or another interpreter remains data.
Executable mappings by an existing process, previously opened files, code
in memory, other locations and alternate hard links are outside its scope.
The [optional system CPython build](../python-policy/SYSTEM.md) checks
Python code separately. See the [guest coverage and timing](../../docs/archive/vm-tests/VM-SYSTEM.md).

An AppArmor profile attached only to downloaded programs cannot reliably
deny their initial execution. For an unconfined caller the kernel
[selects the new label before consulting an existing profile's execute rules](https://github.com/torvalds/linux/blob/v6.8/security/apparmor/domain.c#L624-L637).
Later [ELF mapping checks](https://github.com/torvalds/linux/blob/v6.8/fs/binfmt_elf.c#L932-L984)
can occur after the [point where execution errors are fatal](https://github.com/torvalds/linux/blob/v6.8/fs/exec.c#L1779-L1788).
The separate [AppArmor session](../apparmor/README.md) enters the profile
in the parent process and has a different deployment model.

## Deployment boundaries and failure behavior

- Use a trusted local executable ext4, XFS or Btrfs mount with a real,
  root-owned `/home` directory that excludes group and other writers.
  The service rejects visible separate account mounts and nested Downloads
  mounts at startup. It bounds the mount table check to fewer than 4,096
  records with lines shorter than 16 KiB. It checks the mount ID, directory
  inode, owner and basic permissions of `/home` every half second.
- The service runs with a private read-only root. The system manager
  supplies its own root as read-only standard input. The helper checks
  its mount ID against PID 1, opens the manager's `/home` and closes
  standard input before marking. It checks the manager's mount table.
  The [startup contract](../../docs/adr/0011-manager-mount-permission-gates.md)
  requires the new unit and binary together. A missing descriptor or
  inaccessible PID 1 mount table prevents startup.
- Copies of the mount in other namespaces, bind aliases and nested mounts can
  fall outside coverage. The service does not continuously enumerate submounts. Stop it
  before changing layout and recheck the actual browser location and mount
  namespace afterward. A concurrent rename can change the path observed
  between open, link lookup and reply. This is a path policy, with no
  guarantee against a hostile account controlling the filesystem layout.
- Startup uses the locked `hearthav-shield` identity and temporary
  `CAP_SYS_ADMIN` for [permission group setup](https://man7.org/linux/man-pages/man2/fanotify_init.2.html)
  and marking. Before readiness it clears ambient, permitted, effective
  and inheritable capabilities, verifies the cleared sets, disables dumping,
  sets no-new-privileges and installs a syscall allowlist. The bounding set
  retains the setup capability. After confinement it can read and answer
  only the event queue, with restricted metadata, polling, timer and status
  operations. It cannot read event file contents, execute tools or add marks.
- The group has a single owner, no child and no listener handoff. The
  process arms a terminating two-second timer before marking and refreshes
  it on progress. An independent [systemd watchdog](https://man7.org/linux/man-pages/man5/systemd.service.5.html)
  uses SIGKILL after a four-second timeout. Actual recovery time can be
  longer when kernel stalls or system overload delay signal delivery.
  The unit limits automatic restarts.
- Unknown descriptor paths are allowed to avoid blocking unrelated system
  programs. Queue overflow and listener failures can leave coverage gaps.
  Linux releases pending requests when the last group descriptor closes.
  A stopped service, a restart or an outage removes this protection.

## Build and verify

From the HearthAV source directory, use an ordinary build account and
an empty output location. The script refuses an existing destination.
The offline fixture simulates permission events and systemd status with
local socket pairs. It installs a filter only in a disposable test child.
It never creates a fanotify group, loads system policy or starts a service.

~~~sh
work=$(mktemp -d)
confinement/exec-gate/build.sh "$work/hearth-exec-gate"
cc -std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 \
   -fstack-protector-strong -Wl,-z,relro,-z,now,-z,noexecstack \
   -o "$work/test_gate" confinement/exec-gate/test_gate.c
"$work/test_gate"
~~~

In a separate clean build tree, `confinement/exec-gate/build.sh` without arguments
places `hearth-exec-gate` at the HearthAV checkout root, selecting this package edition.
The package includes the [unit](hearthav-exec-gate.service) and executable
in the integrity inventory. The standard, BPF LSM and supervised session
builds are separate. Never grant file capabilities to the helper or run
the desktop scanner as root.

For a verified, managed installation in a disposable guest, inspect the
effective unit, confirm no overrides, verify current guard health, and use
the [guest harness](../../tests/vm/check-managed.py) with
[harmless native controls](../../tests/vm/system_gate.py). Check both blocked and
allowed cases and that stopping the service restores ordinary execution.
Keep independent console access available. An administrator can opt in
after review with the following commands.

~~~sh
systemctl cat hearthav-exec-gate.service
systemctl enable --now hearthav-exec-gate.service
systemctl show hearthav-exec-gate.service -p ActiveState -p MainPID -p StatusText
~~~

Status includes cumulative `denied`, `allowed`, `unknown` and `overflow`
counts since the last start. Unreadable paths count toward both allowed
and unknown. A failed kernel event descriptor delivery can also increment
unknown. Investigate any nonzero unknown or overflow count. The guard
checks an enabled unit periodically. A clean counter cannot establish
that another namespace or a new submount is covered.

Before changing mounts, updating or removing the package, close affected
applications and stop new downloads. As administrator, disable and stop
the unit. This immediately reopens direct execution unless another policy
applies.

~~~sh
systemctl disable --now hearthav-exec-gate.service
~~~
