# Experimental per-user kernel policy

**Disabled by default. Test in a disposable guest first.** The [service](../../system/hearthav-protect@.service) applies all the restrictions below to the real UID specified by its instance. Without grants, even the user's ordinary browser, SSH client, editors and backup tools can be denied access. Keep a separate administrator session available to stop the unit. No scanner verdict, desktop approval or network connection is required.

## Coverage

All paths are relative to the home directory registered for the UID. The loader accepts decimal UIDs from 1000 through 59999, a home owned by that account, an absolute home path up to 126 bytes and no symlink components. It requires a separate service identity. Ordinary reads of files in Downloads are allowed in core mode, including from interpreters.

| Paths | Operations denied | Scoped executable grant |
| --- | --- | --- |
| `Downloads/` | Direct execution and executable file mappings, including changes to `PROT_EXEC` with `mprotect` | None |
| `.ssh/`, including `.ssh/authorized_keys` | Regular-file read and write opens and covered mutations | `--ssh` |
| `.gnupg/` | Same | `--gnupg` |
| `.aws/`, `.kube/`, `.azure/`, `.config/gcloud/` | Same | `--cloud` |
| `.git-credentials`, `.netrc`, `.npmrc`, `.pypirc`, `.docker/config.json`, `.config/gh/` | Same | `--developer` |
| `.mozilla/firefox/`, `.config/chromium/`, `.config/google-chrome/`, `.config/BraveSoftware/Brave-Browser/` | Same, across the **whole profile tree**, including database journals | `--browser` |
| `Documents/` | Writable or truncating regular-file opens and covered mutations. Ordinary reads remain available. | `--documents` |
| `.local/share/systemd/user/`, `.local/share/dbus-1/services/`, `.claude/settings.json` | Same write restrictions as Documents. Ordinary reads remain available. | `--startup` |

Covered mutations include path truncation, unlink, rmdir and both ends of a rename, including the named directory itself. Renaming or removing a parent directory requires the grants for all protected paths beneath it. For example, a move of `.config` requires browser, developer and cloud grants on the same executable. A move of `.local/share` requires the startup grant. Unrelated children remain available. Component boundaries distinguish `Documents-old` from `Documents`. The [hooks](gate.bpf.c) preserve earlier denials.

**Hard links.** A grant never authorizes creating a hard link from or into the covered trees, including Downloads. The kernel's [path_link hook](https://github.com/torvalds/linux/blob/v7.0/include/linux/lsm_hook_defs.h) supplies the source directory entry without the mount. The source check walks at most 128 entries, including the leaf, and conservatively denies matching components anywhere on the filesystem. For example, a developer tree with an unrelated directory named `Documents` can also trigger this check. The destination uses its resolved parent and the requested leaf. An incomplete check denies the operation. Ordinary links such as those between unrelated build files remain available.

**Long paths.** An overlong ordinary file path triggers a bounded ancestry check. It can still succeed if the walk reaches the caller's filesystem root on the same mount and no component matches the protected names for the requested operation. Other mounts, failed lookups, ambiguous matches and walks beyond 128 components can still produce a denial outside the intended trees. An unresolved hard-link destination is always denied. The protection-change hook uses the kernel's [BPF path function](https://github.com/torvalds/linux/blob/v7.0/fs/bpf_fs_kfuncs.c) when available. Kernels lacking that function use the conservative ancestry check for that hook.

## Build and configure

From the HearthAV source directory as an ordinary user, run the offline test and build a single service executable into a new, private location.

```sh
work=$(mktemp -d)
cc -std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 \
    confinement/lsm/test_gate.c -o "$work/test-gate"
"$work/test-gate"
./confinement/lsm/build.sh --core "$work/hearth-gate"
```

The offline test uses simulated kernel helpers. The standalone build uses x86-64 Linux, a C compiler, Clang with the BPF backend, xxd, recent static libbpf and matching headers, libelf and zlib. There is no Python runtime dependency for this service. Supply an absolute tools tree and a directory containing `libbpf.a` and `include/bpf` as optional trailing arguments. Use an empty tools argument for system Clang or set `CLANG` to the absolute path of a BPF-capable compiler. Rebuild after libbpf updates. The loader requires kernel BTF, an active BPF LSM, `CONFIG_SECURITY_PATH`, and kernel support for the helpers and hooks used by the object. See the kernel's [LSM BPF API](https://docs.kernel.org/bpf/prog_lsm.html) and [Linux 7.0 hook list](https://github.com/torvalds/linux/blob/v7.0/kernel/bpf/bpf_lsm.c).

The service expects a reviewed, root-owned `/usr/lib/hearthav-core/hearth-gate`. Enable only the instance for the intended UID. Confirm its status and review the service journal. For instance `hearthav-protect@1000.service`, an administrator may supply a root-owned systemd drop-in under `/etc/systemd/system/hearthav-protect@1000.service.d/`. This example grants one locally reviewed SSH executable access to the SSH tree.

```ini
[Service]
ExecStart=
ExecStart=/usr/lib/hearthav-core/hearth-gate --core %i --ssh /usr/bin/ssh
```

The [loader](config.c) accepts up to 16 pairs of a scope and a canonical, absolute executable path. It rejects symlinks, untrusted parent directories, non-root ownership, group or other write access, set-ID executables, hard-linked images, and files failing a native executable ELF header check. It pins the opened file description for the service lifetime. The kernel matches the running image's device and inode. A same-name replacement or separate copy does not inherit the grant. The check does not authenticate the publisher, hash the image or constrain its arguments. Granting any programmable tool can let other software use that tool to access the protected data. Avoid grants for general-purpose interpreters, shells and unrestricted file readers.

## Grants and denial reporting

All granted executables face two restrictions on both `mmap` and `mprotect`. They cannot request simultaneous write and execute permissions. Executable file mappings require regular files owned by UID 0 with no group or other write bit.

By default granted processes cannot map anonymous executable pages. An image granted **only** `--browser` may request anonymous read-execute pages, including a transition from read-write to read-execute. This permits some JIT runtimes to generate code and increases the trust placed in that image. A second distinct grant for the same device and inode restores strict handling, in either argument order. JITs that need writable executable pages or user-owned executable file mappings can still fail. Test the actual browser and its subprocesses before deployment.

The ptrace hook rejects `PTRACE_MODE_ATTACH` checks against a granted image running under the enrolled UID, including opening its `/proc/PID/mem`. Ordinary read-mode metadata checks such as `/proc/PID/exe` and `/proc/PID/maps` retain the system's existing permissions and do not generate policy denials. A traced task cannot use a grant for file access.

Grant decisions still depend on the executable inode. Start the service before the session. These checks do not revoke earlier mappings or tracing sessions, establish code integrity, authenticate libraries by hash or prevent a granted application from interpreting data as commands. A granted process can still act on another application's behalf. Verify these assumptions before configuring a grant.

Core mode atomically counts denials per scope. The [reporter](report.c) publishes an initial snapshot at `/run/hearthav-protect-UID/denials` and checks for changes once a second. Changes produce a replacement snapshot and at most one journal line per interval. Version 2 includes the enrolled UID, monotonic generation and sample times, and 12 cumulative counts. It adds `developer` and `startup` to the ten version 1 counters. A denied shared parent move counts once under the first missing grant. The record omits paths, command lines, process identifiers and file contents. Counts restart with the service. Operations denied by an earlier policy do not increment these counters. A stop before the next sample can lose recent counts.

The systemd runtime directory starts private. After dropping capabilities the loader grants the enrolled UID search-only access via a POSIX ACL. Startup fails if it cannot protect that directory or publish the initial snapshot. After startup, publication errors are logged and retried while enforcement remains attached. Files appear as mode 0644 inside the restricted directory. Other ordinary UIDs cannot traverse it.

## Readiness and limits

The native loader freezes the policy map, attaches the required links and clears its ambient, inheritable, permitted and effective capabilities. Before notifying systemd, it opens its own executable and maps a page read-only with execute permission. The file-open and mmap hooks must both record those probes, which never execute the mapped bytes. A watchdog rechecks configured identities. On drift the original links remain active and the service status changes. Review and restart in a maintenance window to update the policy. Stopping or restarting detaches the unpinned links, creating a gap. A failed service does not block login. The unit does not alter the active LSM list or enable a fallback automatically.

The policy checks kernel-resolved paths at specific operations. It does not track all aliases, mount namespaces, copies, previously opened or transferred descriptors, every metadata change, or alternate profile locations. Creating an empty directory entry can precede a denied file open. Pre-existing hard links, aliases made by another UID, remounts, and races with path changes can expose data. Downloads protection does not prevent copying a file elsewhere, executing anonymous code in an ungranted process or interpreting scripts as data. The per-CPU scratch buffer can retain a resolved path until reuse.

The [disposable guest test](guest.py) and [static control](guest-probe.c) check direct launches, mappings and protection changes, hard links in both directions, long paths, SSH and browser grants, a separately copied executable and file mutations. They check procfs metadata and a denied open of `/proc/PID/mem` without reading process memory, tracing a process or executing a mapped test page. All test grants are for the disposable guest only.

For compatibility, the original `confinement/lsm/build.sh OUTPUT_DIRECTORY` package workflow and `hearth-gate LOGIN` invocation remain available. That mode retains its Downloads interpreter read policy and checks executable mappings and protection changes. Core grants, hard-link controls and denial reporting are absent in this compatibility mode. Its separate desktop launcher still requires the matching CPython version. Avoid running both policies for the same account.
