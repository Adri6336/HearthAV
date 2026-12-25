# Opt-in AppArmor session

The session build adds an explicit launcher for **one normal account** using
the literal directory `/home/ACCOUNT/Downloads`. It needs neither a separate
Downloads mount nor BPF LSM. Only processes running under the session label
receive its AppArmor checks. Starting a session leaves other login sessions
and system interpreter paths alone.

## What it covers

* The named profile denies direct execution and executable file mappings
  below Downloads. The kernel checks the path at use time, including after
  a populated directory moves into the tree. Ordinary reads remain permitted.
  [AppArmor file and execution rules](https://manpages.debian.org/bookworm/apparmor/apparmor.d.5.en.html)
  describe the `m`, `x` and `pix` modes.
* Programs with their own AppArmor attachments take their normal transition
  through `pix`. Programs without one inherit the session. Coverage can end
  at a transition. A service launched by a different process, an already
  running browser or an external desktop portal may be outside the session.
* The packaged [Python launcher](../python-policy/launcher.c) adds checks at
  Python code-loading and execution boundaries while allowing normal data
  reads. The first command's `python3` and `python3.10` names, including
  `/bin` and `/usr/bin` forms, and aliases of the active system interpreter
  select that launcher. A distinct requested system Python 3 minor version
  is refused. Descendants inherit a PATH starting with the packaged
  interpreter. Absolute paths to other interpreters, a changed PATH, virtual
  environments and explicit shebangs can select a different interpreter.
* Bash, Dash and other interpreters can read scripts as data. **Explicit
  shell interpretation remains possible.** AppArmor file-read permissions
  cannot reliably distinguish shell commands from shell data. This profile
  avoids denying general reads or replacing existing shell profiles.

Use the session as a guard against accidental execution. It allows broad
ordinary file, network and IPC operations subject to the user's permissions.
It provides no general isolation for hostile code. Renames or copies outside
the protected path, alternative paths to an inode, namespace changes,
pre-existing descriptors, data fed to an interpreter through a pipe and
code synthesized in memory are outside its assurance. It does not scan
content, score intent or establish that a file is safe.

## Build and check offline

From the HearthAV source directory, these commands print the sample policy
and exercise the launcher with simulated transitions. They never load policy.

```sh
/usr/bin/python3 -IBS confinement/apparmor/profile.py alex
/usr/bin/python3 -IBS confinement/apparmor/test_session.py -v
```

The generator accepts `[a-z_][a-z0-9_-]{0,30}`, excluding `root` and
`nobody`. The session package uses its exact output as
`/usr/lib/hearthav/hearthav-session.profile`. The package inventory covers
the profile, launcher and Python helper. The optional parser test uses
`-Q -K -M /etc/apparmor.d/abi/3.0` to compile against the supplied ABI
without loading or caching the result. It skips if the local parser or ABI
is missing. [Parser options](https://manpages.debian.org/bookworm/apparmor/apparmor_parser.8.en.html)
explain offline compilation, add and replace modes.

## Building a guest package

Use a fresh, private copy of the development sources on the supported
CPython 3.10 system. Install the build dependencies listed in the
[guest instructions](../../docs/archive/vm-tests/VM-SESSION.md#reproduce) in the build environment.
The VM harness performs the following staging steps for the test account
automatically. For a separate build, run these commands from the private
HearthAV source directory. Use the actual account name in place of `alex`.

~~~sh
(
    set -euC
    test ! -e hearth-lsm.enabled
    ./packaging/build.sh
    ./packaging/build-shield.sh
    ./confinement/python-policy/build.sh "$PWD/hearth-python3"
    /usr/bin/python3 -IBS confinement/apparmor/profile.py alex > hearthav-session.profile
    /usr/bin/python3 -IB packaging/package.py
)
~~~

Use a directory without a release package or helper artifacts. The profile
file selects this edition. The builder rejects combining it with the BPF
edition. The generated package is unsigned and shares the development
version number with the existing release. The profile lives outside
`/etc/apparmor.d`. Installing the package alone adds no active protection.
The tests extract the package directly into a disposable image. They do
not test an installer upgrade.

## Supervised guest validation

A compatible guest needs an [enabled AppArmor LSM](https://docs.kernel.org/admin-guide/LSM/apparmor.html),
an AppArmor 3 parser with the 3.0 ABI, `aa-exec`, and the packaged session
edition. Check the guest kernel's AppArmor features in securityfs for
`exec` and `mmap_exec` under `features/file/mask` and `yes` under
`features/domain/change_profile`. Offline parser success alone cannot prove
kernel enforcement.

The disposable guest harness verifies the installed package before an
administrator loads its source **once** with
`/usr/sbin/apparmor_parser --config-file /dev/null -K -a /usr/lib/hearthav/hearthav-session.profile`.
An existing name is a conflict. Stop on an add error and leave the existing
profile untouched. The administrator must control the loaded policy for
the whole session. The launcher checks the installed bytes and the kernel
label, and cannot authenticate the rules of a separately loaded same-name
profile. Before upgrading or removing the package, end all supervised
sessions and unload only the policy the administrator previously added,
using the old verified source. Package maintenance does not unload it.
The launcher refuses a system interpreter other than CPython 3.10.
See [guest orchestration](../../tests/vm/check-managed.py) and
[guest controls](../../tests/vm/session.py).

As the ordinary account, launch a trusted command by name or absolute path.
For example, this prints the interpreter the session selected.

```sh
/usr/bin/hearthav-session python3 -IBS -c 'import sys; print(sys.executable)'
```

The launcher requires UID 1000 through 59999, matching real, effective and
saved IDs, a nonzero primary group, no active or inheritable capabilities,
the matching account home and an owned Downloads directory on the same
mount. Redirected paths and inconsistent desktop folder settings fail closed.
It checks the package locally without requiring a running guard service and
refuses a caller already in another profile. It passes a limited selection
of desktop and locale variables and fixes PATH to
`/usr/lib/hearthav-session/bin:/usr/bin:/bin`.

[aa-exec in immediate mode](https://manpages.debian.org/bookworm/apparmor/aa-exec.1.en.html)
enters the named profile before executing a second isolated check. The
requested command starts only after that check observes the exact enforcing
label. Neither stage loads or installs policy, changes privilege settings
or retries unconfined. Some applications need additional services, capabilities
or environment variables that this supervised session does not supply.
