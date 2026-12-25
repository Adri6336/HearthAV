# Protecting ordinary Downloads with Linux security hooks

**Experimental source build for a single x86-64 desktop account. Disabled by default.** This option works with an ordinary directory on executable storage. It requires an administrator, kernel BTF, active [BPF LSM support](https://docs.kernel.org/bpf/prog_lsm.html) and all four hooks below. For the new standalone policy, see the [core guide](CORE.md). It does not create a mount, replace the system interpreter, change boot parameters, or wait for a scanner verdict. See the [disposable guest tests](../vm-tests/VM-PLAIN.md).

For a supervised process tree on an AppArmor system without BPF LSM, see the separate [session build](../../../confinement/apparmor/README.md). It preserves ordinary reads and checks Python execution only in its selected interpreter. The optional builds are mutually exclusive.

## What the policy does

The [kernel program](../../../confinement/lsm/gate.bpf.c) checks the real UID of the requesting task and the current kernel-resolved file path. The only enrolled prefix is `/home/<login>/Downloads/`, including the final slash. The loader accepts a regular desktop account with a matching home. The policy is in force only after the links attach and until they detach.

* At `bprm_check_security`, deny a direct program launch under that prefix before the new program starts. This includes a newly populated subtree moved into place. No directory watch needs to catch up.
* At `mmap_file` and `file_mprotect`, deny a file-backed mapping with effective execute permission under that prefix, including later changes to execute permission. These hooks are in the development sources. The [ancestry fallback](../../../confinement/lsm/README.md#coverage) for protection changes can also refuse ambiguous paths.
* At `file_open`, deny regular-file read opens under that prefix by the system Python 3, Bash and Dash. The policy covers an ordinary `python3 script.py`, extensionless commands, imports from a file, and shell source operations. It matches the executable's device and inode or the canonical executable path captured at attachment. It does not trust a process title.
* Leave a prior security denial in force. Other applications can open files normally. No file contents, arguments, or path logs are sent to userspace by these hooks. A per-CPU kernel buffer holds resolved paths temporarily and can retain bytes until reused. A failed [path lookup](https://docs.ebpf.io/linux/helper-function/bpf_d_path/) fails closed for launches, executable mappings and registered interpreter reads, potentially affecting unusually long paths outside Downloads too.

**This deliberately blocks legitimate work.** The kernel sees a read request without a reliable description of why Python wants the data. A Python data tool opening a spreadsheet in Downloads will also receive a permission error. A shell input redirection can fail. The rule is independent of the automatic-quarantine preference, alert approvals and signature coverage. An approval does not override it. Only move a file into an execution-enabled location after establishing trust independently.

## Privilege and health

The [unit](../../../system/hearthav-lsm@.service) runs a fixed [native loader](../../../confinement/lsm/gate.c) under the locked shield identity. It receives CAP_BPF and CAP_PERFMON at startup. These are sensitive privileges. Review the loader, its binary dependencies and the embedded BPF object before enabling it. The legacy unit passes only the enrolled account name. The standalone core mode has separate scope and grant arguments. The loader freezes the policy map, attaches all four links and clears all effective, permitted, inheritable and ambient capabilities. The bounding set remains limited to the two setup capabilities. No-new-privileges is set.

Successful attachment alone was insufficient in a test kernel booted without BPF in the LSM list. After dropping capabilities the development loader opens its own executable and maps one page with read and execute permissions. Both the file-open and mapping hooks must confirm those probes for the loader's PID before it reports readiness. No mapped bytes are executed. A watchdog checks the service. A change in system interpreter identity marks coverage unconfirmed while keeping the existing links alive. A same-path replacement still matches. A different canonical target may be uncovered. Review the update and restart in a controlled maintenance window before relying on the policy again.

The guard checks package contents, service identity, readiness text, enablement and watchdog settings. The monitor checks whether the configured Downloads folder is the canonical supported directory owned by the account. Folder drift or an unconfirmed service can suspend automatic response. These checks are periodic. Verify `hearthav status` and the system journal. A stopped or failed service removes its unpinned links. Boot ordering does not prevent login on a failed start.

The [desktop launcher](../../../confinement/lsm/desk.c) keeps the scanner and responder able to read the protected folder. It embeds [isolated CPython](https://docs.python.org/3.10/c-api/init_config.html) with a fixed set of installed entry points, trusted directories, a minimal environment and no general Python command-line parser. It runs as the ordinary account with no capabilities. It accepts no Python program or expression to execute. It has no BPF exemption. The guest-only file writer is separate and never ships in the package.

## Limits

This closes the **directory-registration window** for the covered operations while active. It does not make downloaded bytes permanently non-executable. Paths are evaluated at the hook, without a persistent mark on the file. An alias outside the tree, a copy, a file moved out, another mount namespace or a concurrent change of path can give different coverage. A symlink pointing out of the directory resolves outside the policy. Localized, redirected and symlinked Downloads roots are unsupported.

The policy cannot mediate code supplied in memory, already open descriptors, data relayed by another application, every interpreter or every way of loading executable content. Other Python installations, copied runtimes and programs embedding Python can read the directory. It cannot contain an already compromised account, administrator or kernel. It offers a prevention boundary for specific operations even when no signature exists. It does not classify the file as malicious or establish protection against arbitrary new threats.

## Build and evaluate

Use a fresh private copy of the development sources. Keep the signed release and its files separate. The tested build used CPython 3.10 and matching development files, Clang 14 with its BPF backend, xxd, a C toolchain, compatible system Linux headers, elfutils, zlib and a recent static libbpf with matching headers. The older Ubuntu 22.04 libbpf 0.5 failed to parse the test kernel's BTF. The working build used libbpf 1.7 from a distribution kernel header package. The static library becomes part of the loader and requires rebuilding for security updates.

From the HearthAV source directory, run as an ordinary user. The first command creates a private directory. The second builds into a new subdirectory.

~~~sh
work=$(mktemp -d)
./lsm/build.sh "$work/lsm"
python3 -IB lsm/test_desk.py
python3 -IB vm/check-managed.py --kernel /path/to/vmlinuz --kvm --plain "$work/lsm" --race-only
~~~

The optional second build argument is an absolute tree containing `usr/bin/clang-14`. The optional third is a directory with `libbpf.a` and `include/bpf/`. Use an empty second argument for system Clang with a separate library. See [the full VM procedure](../vm-tests/VM-PLAIN.md) before attempting deployment. The harness integrates the three output files into a disposable copy of the package sources, rebuilds the native worker and shield, and validates the package.

For a reviewed experimental package, stage `hearth-desk`, `hearth-gate` and `hearth-lsm.enabled` beside `guard.py` in the private build copy before running the ordinary build and packaging scripts. The marker changes the expected inventory and adds the service template. The package includes [checked-hash bytecode](https://docs.python.org/3.10/library/py_compile.html) generated from selected installed modules to reduce cold compilation work. The package validator regenerates it from the exact source bytes. The guard checks both sets of files and rejects unexpected entries. This requires the matching system Python build. The installer leaves the service disabled and checks for running or enabled instances before package maintenance.

In an isolated evaluation system, check that the kernel's active list in `/sys/kernel/security/lsm` already contains `bpf`, the guest has readable `/sys/kernel/btf/vmlinux`, and the account's actual private Downloads path matches exactly. Preserve existing security modules. There is no automated bootloader change. After a trusted installation, the optional system unit is `hearthav-lsm@<login>.service`. Enable and start it through the system administrator, verify its state and exercise benign controls before use. Disable and stop it before maintenance or removal. Detachment immediately ends this protection. This development build retains the old version number and must not be mistaken for the signed release.
