# Checking the Downloads mount

Run `hearthav audit security` in the desktop session you want to check. Read `downloads_mount` in the JSON output. The read-only `hearthav_security` MCP tool reports the view of the MCP server process. Neither command changes a mount or enables [the execution barrier](SHIELD.md).

**The result describes only the selected Downloads directory in the caller’s mount namespace at the time of the check.** A browser sandbox, system service or other session can have a different view. [Linux mount flags](https://man7.org/linux/man-pages/man2/mount.2.html) apply per mount. The shield and guard have separate status reports.

| Field | Meaning |
| --- | --- |
| `state` | `observed` means the directory and flags were readable. `unknown` leaves all four booleans null. |
| `mountpoint` | The directory has a different mount ID from its parent. A bind mount can do this on the same filesystem. |
| `noexec` | The mount flag forbids direct execution through this mount. |
| `nosuid` | Executing programs here cannot grant privileges through set-user-ID, set-group-ID or file capabilities. |
| `nodev` | Device files on this mount cannot be used to access devices. |

The check uses the [strict in-home Downloads selection rules](SHIELD.md#folder-selection), with `~/Downloads` as the default, plus the [fixed external mount](MOUNT-POLICY.md). It pins each component with [O_PATH](https://man7.org/linux/man-pages/man2/open.2.html), compares [mount IDs](https://man7.org/linux/man-pages/man5/proc_pid_fdinfo.5.html) with the caller’s [mount table](https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html) and reads flags from a pinned directory on that mount. The output omits paths, device names and mount IDs. It does not read downloaded files.

Missing or changing paths, symlinks, shared writable folders in the home, unexpected ownership, unsupported mounts or unavailable kernel metadata can give `unknown`. The check accepts ext4, XFS, Btrfs and tmpfs. Each path is limited to 32 components and four mounts including the filesystem root. Mount tables above 1 MiB or 4,096 rows exceed the check’s limits.

The separate `downloads_policy.state` field describes the optional [administrator profile](MOUNT-POLICY.md).

| State | Meaning in the caller's namespace |
| --- | --- |
| `ready` | The fixed external XDG path, restrictive flags and private folder layout passed verification. The administrator can use an isolated directory on existing ext4/XFS storage or a separate volume. Downloads inherits its parent’s mount, so `mountpoint` is false. This can include a read-only service view. |
| `unavailable` | XDG selects the reserved external location but the path or volume checks failed. Automatic responses are unavailable there. |
| `unconfigured` | XDG selected an eligible home location. Its own flags may still prevent execution. |
| `unknown` | The selected location could not be determined safely. |

For a bind mount, HearthAV checks the exact source in the kernel mount table and requires that the original directory sits beneath a root-only parent. Additional visible mounts exposing the same tree, nested mounts, a searchable source parent or an unexpected origin prevent a `ready` result. This check cannot detect pre-existing hard links, inherited open descriptors or other mount namespaces.

[Linux checks direct launches](https://github.com/torvalds/linux/blob/master/fs/exec.c#L726-L747) even in newly created private directories on a noexec mount. Interpreter input, copied files, nested mounts and other paths to the same data require separate review. The check cannot establish administrator intent, ongoing coverage, write access, consent to automatic actions or whether a launch was stopped. Automatic and manual quarantine require the file and vault to be on the [same mount](https://man7.org/linux/man-pages/man2/rename.2.html), even for bind mounts.
