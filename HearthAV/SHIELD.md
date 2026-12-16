# Kernel execution protection

**Optional and off by default.** This policy denies every direct launch from the marked Downloads directories, even a legitimate application, an approved file or a program launched by an administrator. The kernel asks before execution, so the decision does not depend on a file signature, polling interval or neural score. This mode is most useful on computers where software is installed through a trusted software manager.

**The directory list is a snapshot.** The service marks the literal `~/Downloads` and eligible subdirectories present at service startup. A directory created afterward has no launch barrier until a successful service restart. Watch **Advanced** for incomplete coverage. Browser downloads into another location are outside this policy. Do not open an unfamiliar file to test protection.

## Administrator setup

Use a verified managed installation on a supported system. The desktop scanner, guard and MCP client cannot enable this feature. The installer leaves it disabled. The commands below are for the enrolled user after reviewing the release, inside a test system first.

1. Confirm a local ext4, XFS or Btrfs home under /home. Check that the home, Downloads and the subdirectories you intend to protect belong to this account and are not group- or world-writable. Review any shared or linked folder instead of blindly changing permissions.
2. Check that the guard reports a verified package and that the effective template has no overrides. The distribution kernel needs [fanotify permission events](https://man7.org/linux/man-pages/man2/fanotify_init.2.html), [openat2](https://man7.org/linux/man-pages/man2/openat2.2.html) and inotify. Run the following from the enrolled account.

~~~sh
/usr/bin/hearthav audit security
systemctl cat "hearthav-shield@$USER.service"
ls -ld "$HOME" "$HOME/Downloads"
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

The [systemd template](system/hearthav-shield@.service) runs a [native listener](shield.c) under the locked hearthav-shield account with two temporary [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html). CAP_SYS_ADMIN allows permission event registration. CAP_DAC_READ_SEARCH allows traversal and watch registration in private directories. Both are powerful, especially during setup. Do not grant capabilities to the binary on disk or run the scanner as root.

Setup pins directory handles, forbids symlink traversal and filesystem crossings beneath the home, and bounds enumeration at 256 marked directories, 32,768 entries and depth 12. It clears ambient, inheritable, effective and permitted capabilities, verifies the drop and sets no-new-privileges before it reports ready. The systemd bounding set still lists the two setup capabilities. The listener does not parse files or wait on user-space scans. It responds to kernel events, logs bounded metadata and publishes numeric counts to /run. A start timeout, watchdog, restart limits and resource caps limit failures. Pending launches may be delayed. Closing the listener can release pending requests. There is no enforcement while the service is down or before marks are established.

The same listener observes metadata changes at selected sensitive locations including sudo, PAM, systemd, cron, module configuration, root startup files and /boot. Watch coverage depends on which paths existed at startup. Review journal entries against known maintenance. The entries identify a fixed area, without logging the contents, filenames from directory events or passwords. Several kernel events may describe one change. Inotify does not authenticate a writer. The service cannot prevent root from disabling it, authenticate firmware or establish that a kernel is trustworthy.

## Limits of direct execution checks

[Linux distinguishes executing a file from reading it as data](https://man7.org/linux/man-pages/man2/fanotify_mark.2.html). Interpreter input, application plug-ins, in-memory code and files outside marked directories require other defenses. [Directory marks are nonrecursive](https://man7.org/linux/man-pages/man7/fanotify.7.html). The service explicitly registers existing eligible subdirectories and signals a coverage gap when topology changes, coverage limits are reached or an event queue overflows. A moved directory can retain its old mark. Shared folders, symlinks, separate mounts, late mounts, network volumes, namespace changes and missed events can leave gaps. Automatic action preferences and per-file safe decisions do not override this separate administrator policy.
