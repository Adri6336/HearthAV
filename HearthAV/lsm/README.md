# Experimental per-user kernel policy

**Disabled by default. Test in a disposable guest first.** The [service](../system/hearthav-protect@.service) applies all the restrictions below to the real UID specified by its instance. Without grants, even the user's ordinary browser, SSH client, editors and backup tools can be denied access. Keep a separate administrator session available to stop the unit. No scanner verdict, desktop approval or network connection is required.

## Coverage

All paths are relative to the home directory registered for the UID. The loader accepts decimal UIDs from 1000 through 59999, a home owned by that account, an absolute home path up to 126 bytes and no symlink components. It requires a separate service identity. Ordinary reads of files in Downloads are allowed in core mode, including from interpreters.

| Paths | Operations denied | Scoped executable grant |
| --- | --- | --- |
| `Downloads/` | Direct execution and a file-backed mapping with effective `PROT_EXEC` | None |
| `.ssh/` | Regular-file read and write opens and covered mutations | `--ssh` |
| `.gnupg/` | Same | `--gnupg` |
| `.aws/`, `.kube/` | Same | `--cloud` |
| `.mozilla/firefox/`, `.config/chromium/`, `.config/google-chrome/`, `.config/BraveSoftware/Brave-Browser/` | Same, across the **whole profile tree**, including database journals | `--browser` |
| `Documents/` | Writable or truncating regular-file opens and covered mutations. Ordinary reads remain available. | `--documents` |

Covered mutations include path truncation, unlink, rmdir and both ends of a rename, including the named directory itself. Renaming or removing the exact browser parent directories `.config`, `.config/BraveSoftware` and `.mozilla` also requires a browser grant. Other children of those parents remain available. Component boundaries distinguish `Documents-old` from `Documents`. The [hooks](gate.bpf.c) preserve earlier denials and reject a failed kernel path lookup, which can affect unusually long paths anywhere on the system.

## Build and configure

From the HearthAV source directory as an ordinary user, run the offline test and build a single service executable into a new, private location.

```sh
work=$(mktemp -d)
cc -std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 \
    lsm/test_gate.c -o "$work/test-gate"
"$work/test-gate"
./lsm/build.sh --core "$work/hearth-gate"
```

The offline test uses simulated kernel helpers. The standalone build uses x86-64 Linux, a C compiler, Clang with the BPF backend, xxd, recent static libbpf and matching headers, libelf and zlib. There is no Python runtime dependency for this service. Supply an absolute tools tree and a directory containing `libbpf.a` and `include/bpf` as optional trailing arguments. Use an empty tools argument for system Clang or set `CLANG` to the absolute path of a BPF-capable compiler. Rebuild after libbpf updates. The loader requires kernel BTF, an active BPF LSM, `CONFIG_SECURITY_PATH`, and kernel support for the helpers and hooks used by the object. See the kernel's [LSM BPF API](https://docs.kernel.org/bpf/prog_lsm.html) and [Linux 7.0 hook list](https://github.com/torvalds/linux/blob/v7.0/kernel/bpf/bpf_lsm.c).

The service expects a reviewed, root-owned `/usr/lib/hearthav-core/hearth-gate`. Enable only the instance for the intended UID. Confirm its status and review the service journal. For instance `hearthav-protect@1000.service`, an administrator may supply a root-owned systemd drop-in under `/etc/systemd/system/hearthav-protect@1000.service.d/`. This example grants one locally reviewed SSH executable access to the SSH tree.

```ini
[Service]
ExecStart=
ExecStart=/usr/lib/hearthav-core/hearth-gate --core %i --ssh /usr/bin/ssh
```

The [loader](config.c) accepts up to 16 pairs of a scope and a canonical, absolute executable path. It rejects symlinks, untrusted parent directories, non-root ownership, group or other write access, set-ID executables, hard-linked images, and files failing a native executable ELF header check. It pins the opened file description for the service lifetime. The kernel matches the running image's device and inode. A same-name replacement or separate copy does not inherit the grant. The check does not authenticate the publisher, hash the image, constrain its arguments or validate any code it loads. Granting any programmable tool can let other software use that tool to access the protected data. Avoid grants for general-purpose interpreters, shells and unrestricted file readers.

## Readiness and limits

The native loader freezes the policy map, attaches the required links and clears its ambient, inheritable, permitted and effective capabilities. Before notifying systemd, it opens its own executable and maps a page read-only with execute permission. The file-open and mmap hooks must both record those probes, which never execute the mapped bytes. A watchdog rechecks configured identities. On drift the original links remain active and the service status changes. Review and restart in a maintenance window to update the policy. Stopping or restarting detaches the unpinned links, creating a gap. A failed service does not block login. The unit does not alter the active LSM list or enable a fallback automatically.

The policy checks kernel-resolved paths at specific operations. It does not track all aliases, mount namespaces, copies, previously opened or transferred descriptors, every metadata change, or alternate profile locations. Creating an empty directory entry can precede a denied file open. Renames in another UID's context, a hard link outside the protected tree, or a trusted application acting on another process's behalf can expose data. The mapping check does not cover subsequent protection changes, anonymous code or scripts interpreted from data. No block event is exported by the LSM. The per-CPU scratch buffer can retain a resolved path until reuse.

The [disposable guest test](guest.py) checks direct launches, executable and read-only mappings, credential reads, a grant and a copied tool, document reads, writes, truncations, unlinks and renames. Its general-purpose reader grant is only for that isolated test. Never deploy it as a policy recommendation.

For compatibility, the original `lsm/build.sh OUTPUT_DIRECTORY` package workflow and `hearth-gate LOGIN` invocation remain available. That mode retains its Downloads interpreter read policy and now checks executable mappings. Its separate desktop launcher still requires the matching CPython version. Avoid running both policies for the same account.
