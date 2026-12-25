# Kernel execution protection

**Optional and off by default.** This policy denies every direct launch from the marked Downloads directories, even a legitimate application, an approved file or a program launched by an administrator. The kernel asks before execution, so the decision does not depend on a file signature, polling interval or neural score. This mode is most useful on computers where software is installed through a trusted software manager.

**Coverage can lag directory creation.** The development service registers new and incoming directories, including private folders, without a restart. A launch can occur before a mark is in place. The original signed 4.0.0 helper covers only a startup snapshot of the literal `~/Downloads` tree. Check **Advanced** for gaps. Use the [disposable VM harness](../vm-tests/VM-SHIELD.md) for a harmless test. Do not open an unfamiliar file to test protection.

## Folder selection

At startup the updated helper checks the [XDG user directory configuration](https://wiki.freedesktop.org/Software/xdg-user-dirs/) at `~/.config/user-dirs.dirs`. With no Downloads entry, it selects `~/Downloads`. It accepts one simple quoted setting such as `XDG_DOWNLOAD_DIR="$HOME/Téléchargements"` or a full absolute path below the enrolled home. The file must be a regular file owned by the enrolled user, at most 64 KiB, with one link and no group or other write bits. No hidden path components, substitutions, escaping, parent traversal or mapping to the whole home are supported. The helper uses the path as data. Never source this file as a command.

Before enabling or restarting the service, review the selected folder and all parents. The account controls this configuration and can influence which directory is blocked at the next start. An unreadable, unsafe or unsupported setting causes startup to fail. The helper uses the literal Downloads directory only when the configuration or Downloads entry is absent. It also refuses the [external Downloads mount](MOUNT-POLICY.md). Disable this service before switching profiles. Automatic response separately requires a verified opt-in for the selected path and refuses an invalid configuration. The scanner may inspect a wider set of folders.

A change to this configuration can cause a gap warning. The listener retains its existing marks until restart. After reviewing a change, restart the monitor and any enabled shield to pick up a new location. Review automatic actions under [Protection](../../guides/PROTECTION.md#if-hearthav-cannot-verify-settings).

## Administrator setup

Use a verified managed installation on a supported system. The desktop scanner, guard and MCP client cannot enable this feature. The installer leaves it disabled. The commands below are for the enrolled user after reviewing the release, inside a test system first.

1. Confirm a local ext4, XFS or Btrfs home under /home. The home, all components of the Downloads path and protected subdirectories must belong to the enrolled account and exclude group and other writers. The configured path can contain at most 13 components below home. Keep private directories private.
2. Check that the guard reports a verified package and that the effective template has no overrides. The development service requires [fanotify permission events](https://man7.org/linux/man-pages/man2/fanotify_init.2.html), [openat2](https://man7.org/linux/man-pages/man2/openat2.2.html), inotify, seccomp and [Landlock ABI 3 or newer](https://docs.kernel.org/userspace-api/landlock.html). Use the matching rebuilt unit and binary together. Run the following from the enrolled account.

~~~sh
/usr/bin/hearthav audit security
systemctl cat "hearthav-shield@$USER.service"
ls -ld "$HOME"
xdg-user-dir DOWNLOAD
~~~

3. After review, enable the optional system unit. Wait for **Active** in Advanced and check the directory and gap counts. The independent guard checks an enabled unit periodically.

~~~sh
sudo systemctl enable --now "hearthav-shield@$USER.service"
/usr/bin/hearthav status
journalctl -u "hearthav-shield@$USER.service" --no-pager -n 30
~~~

4. If the service is degraded, check the journal for missed events and review new or moved directories. To refresh the marks after checking the folder structure, use the first command below. Restarting briefly removes enforcement and resets the per-run counters. The second command shows the new coverage.

~~~sh
sudo systemctl restart "hearthav-shield@$USER.service"
/usr/bin/hearthav audit security
~~~

5. To turn off enforcement or before a managed upgrade or uninstall, run the following. Disabling an active unit reopens direct execution from Downloads. A stopped but enabled unit is an outage and can trigger an integrity incident.

~~~sh
sudo systemctl disable --now "hearthav-shield@$USER.service"
~~~

## Why this needs elevated access

The [development systemd template](../../../system/hearthav-shield@.service) starts a [native listener](../../../native/shield/shield.c) under the locked hearthav-shield account with three temporary [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html). CAP_SYS_ADMIN allows permission group creation. CAP_DAC_READ_SEARCH enables the initial protected system watches and home lookup. The new CAP_SETUID lets a child process [switch its effective and filesystem UID](https://man7.org/linux/man-pages/man2/setresuid.2.html) to the enrolled account so it can register private directories. This increases privilege during startup. Do not grant capabilities to the binary on disk or run the scanner as root.

Both processes clear and verify their ambient, inheritable, effective and permitted capability sets and set no-new-privileges before readiness. The bounding set still lists the three setup capabilities. The listener alone answers permission requests. It keeps the service identity and never has to wait for directory enumeration, a scan verdict or a user decision. It publishes changed counters in /run with a 100 ms minimum interval and an idle heartbeat every two seconds. The [monitor watches those publications](../design-notes/FAST-DETECTION.md).

The child keeps its real and saved IDs on the locked account. After reading the bounded configuration and pinning the root, it applies Landlock with directory read access beneath that root and a [seccomp allowlist](https://man7.org/linux/man-pages/man2/seccomp.2.html). New opens must use a fixed directory-only openat2 policy relative to the original root, without symlinks or mount crossings. The child can add permission marks but cannot read or answer permission requests, execute programs, or write the status file. It sends fixed-size counts through a private one-way pipe. A [parent-death signal](https://man7.org/linux/man-pages/man2/pr_set_pdeathsig.2const.html) limits the lifetime of the inherited permission descriptor.

Readiness requires initial registration. If the child exits later, the parent keeps serving existing marks and reports a gap until an administrator restarts it. A start timeout, watchdog, restart limits and resource caps limit failures. Pending launches may be delayed. Closing the final permission descriptor can release pending requests. There is no service enforcement during outages or before marks are established.

The same listener observes metadata changes at selected sensitive locations including sudo, PAM, systemd, cron, module configuration, root startup files and /boot. Watch coverage depends on which paths existed at startup. Review journal entries against known maintenance. The entries identify a fixed area, without logging the contents, filenames from directory events or passwords. Several kernel events may describe one change. Inotify does not authenticate a writer. The service cannot prevent root from disabling it, authenticate firmware or establish that a kernel is trustworthy.

## Limits of direct execution checks

[Linux distinguishes executing a file from reading it as data](https://man7.org/linux/man-pages/man2/fanotify_mark.2.html). Interpreter input, application plug-ins, in-memory code and files outside marked directories require other defenses. [Directory marks are nonrecursive](https://man7.org/linux/man-pages/man7/fanotify.7.html). The child uses [inotify](https://man7.org/linux/man-pages/man7/inotify.7.html) to detect new or incoming directories. It can register up to 256 simultaneous directory watches through depth 12, with a budget of 32,768 directory entries and new directory attempts per 60-second window. Deletion retires a watch. Moving a subtree retires its old watches and a move back into scope triggers fresh registration. The registrar pairs up to 64 pending directory moves by their inotify cookies. It allows one second for the destination event, including across separate reads. A successful in-tree rename can resume normal tracking. An unmatched move, a full move table or a failed enrollment reports a gap. The reported count covers tracked directory watches. Kernel permission marks may outlive a watch. A fresh work window allows new registrations. It never clears evidence of previously missed work.

When the directory queue overflows or the root or an ancestor moves, the child stops adding marks. Existing marks can follow a moved directory and affect launches in its new location. Changes to the folder configuration, missing read or search access, unsafe modes, failed registrations and exhausted budgets also warrant review. Shared folders, symlinks, separate mounts, late mounts, network volumes and namespace changes can leave gaps. Automatic action preferences and per-file safe decisions do not override this separate administrator policy.

For environments requiring direct execution protection from the first instant a folder exists, an administrator can provision a [restricted Downloads mount on existing storage or a separate volume](MOUNT-POLICY.md) with a sibling vault on the same mount. This independent profile works while the optional service is disabled. HearthAV never changes the mount policy. A separate [interpreter gate](INTERPRETERS.md) can cover script opens on that mount.
