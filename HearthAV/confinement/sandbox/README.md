# Offline project launcher

`hearth-sandbox` runs one noninteractive command in a private, disposable
project copy. It is opt-in and needs neither a daemon nor root. Use it for a
local build step, a package hook or an offline tool that can work with files
alone. Network-dependent agents and interactive MCP sessions will fail here.

## Run a local step

From this directory, build as a regular user with a C11 compiler and Linux
development headers. The running kernel must support Landlock ABI 3 or later,
seccomp filters, `openat2` and `close_range`. The included probes exercise
the actual kernel restrictions. They report failures on unsupported hosts.

```sh
tools=$(mktemp -d /tmp/hearth-tools.XXXXXXXX)
./build.sh "$tools/hearth-sandbox"
/usr/bin/python3 -IBS test_sandbox.py -v

project=$(mktemp -d /tmp/hearth-project.XXXXXXXX)
printf '%s\n' 'from pathlib import Path' 'Path("result").write_text("built")' > "$project/build.py"
"$tools/hearth-sandbox" "$project" -- /usr/bin/python3 -I build.py
```

Use an absolute command path. Commands in the project also require an
executable filesystem. The command starts in the project with a fresh
environment, `PATH=/usr/bin:/bin`, and both `HOME` and `TMPDIR` set to the
project. The launcher prints the location of a new private log, sends the
command's stdout and stderr there, and gives it empty input. It returns 125
on setup or launch failure. Successful exec preserves the program's own exit
status.

## Package workflows

Copy **only** the inputs needed, including local dependencies, into a fresh
project. Leave out personal configuration, repository credentials, tokens,
SSH keys and shared caches. The launcher sets offline defaults for npm, pip
and Cargo. For example, a system Node runtime can run a local build script
with `-- /usr/bin/node build.js`. A vendored Rust project can use
`-- /usr/bin/cargo build --offline` when the system toolchain and its build
steps work with the restrictions below.

The filter blocks pathname-based mode changes even in the project. Some
versions of pip use them while writing generated files. The optional
[`pip_offline.py`](pip_offline.py) adapter uses a writable file descriptor
and `fchmod` inside the confined pip process. It changes no system files or
Python startup hooks. For a local pure Python wheel already copied to
`$project`, run the following from this source directory.

```sh
cp pip_offline.py "$project/"
"$tools/hearth-sandbox" "$project" -- /usr/bin/python3 -I pip_offline.py \
    install --no-index --no-deps --target vendor ./example-1.0-py3-none-any.whl
```

The adapter alone provides no isolation. Native builds, nested package
installers, executable permission changes and some language runtimes may
fail. The tests include a generated local wheel and a Node file write when
those system tools are available.

## Boundaries

- Select a mode 0700 directory owned by your user directly under sticky
  `/tmp`. Its basename must start with a letter, digit, hyphen or underscore
  and contain only those characters or periods. Preflight rejects mount
  crossings, hard links, foreign entries, special files, more than 100,000
  entries and directory depths above 64. Symlinks inside are permitted and
  their targets remain subject to Landlock.
- Start from a trusted shell on a trusted host. The loader and the system
  runtime must be trustworthy. Keep the copy private and quiescent during
  validation and execution. Preflight cannot defend against another local
  process racing changes to the tree. Never use a live repository, a synced
  folder or a network-backed scratch directory.
- Landlock permits project reads, writes and execution. Runtime trees
  `/bin`, `/lib`, `/lib64`, `/usr/bin`, `/usr/lib`, `/usr/lib64`,
  `/usr/share` and `/usr/include` are readable and executable. The loader
  cache, OS release and MIME information, null, zero and randomness devices
  have narrow grants. The null device also accepts writes. Filesystem
  metadata such as path existence, link targets and stat data can remain
  visible outside these grants. Use only administrator-controlled runtime
  trees free of private data and user-owned files.
- Before exec, the launcher sets `no_new_privs`, disables core files,
  replaces standard streams and closes other inherited descriptors. A
  seccomp allowlist blocks socket creation including local sockets, IPC to
  host services, tracing, process memory access, signal delivery syscalls,
  io_uring, new namespaces, mounts and pathname metadata changes.
  Descendants inherit the restrictions. Normal threads and subprocesses
  are permitted.
- The project and logs remain fully under the command's control. Treat every
  output, including links and terminal escape sequences, as untrusted. Avoid
  opening the results in tools that execute plugins, startup files or hooks.
  Background children can outlive the main command. Use a disposable VM
  with independent resource limits for hostile code. This launcher provides
  no kernel isolation, resource containment or defense against covert
  channels and hostile host processes.
