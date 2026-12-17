# Restricting file input to one Python session

For automatic coverage of the system Python interpreter under ordinary Downloads, see the separate [BPF LSM policy](DOWNLOADS-LSM.md) and its broader read restrictions.

Use this optional launcher for a **trusted Python command or script** that should not read downloaded files. It gives the interpreter read access to the system Python standard library and, when selected, one private script. It leaves out the rest of the home directory, both the ordinary and configured Downloads locations, the private HearthAV state and the entire managed intake profile under `/srv/hearthav`. A blanket rule for Python could also block HearthAV's own scanning and recovery jobs.

This is a voluntary restriction on one invocation. The normal Python executable, shell, GUI file handlers, other interpreters and existing sessions remain unchanged. **Do not use it to run unfamiliar code.** It does not establish a general sandbox, isolate credentials already in memory, prevent all IPC or network activity, or limit CPU and memory. It cannot authenticate code supplied by the caller or stop another program from copying content elsewhere.

## Try it

Use the matching managed package and an ordinary desktop account. The following form runs a short command. Capture its output because an interactive terminal often supplies read-write descriptors, which the launcher rejects.

~~~sh
result=$(/usr/bin/python3 -IBS /usr/lib/hearthav/script_guest.py -c 'import json; print(json.dumps(73))' 2>&1)
printf '%s\n' "$result"
~~~

For a script, create a private directory and write a small program you trust. Use a new filename and preserve any existing file.

~~~sh
(
    set -euC
    umask 077
    dir="$HOME/.local/share/hearthav/python"
    mkdir -p "$dir"
    printf '%s\n' 'import sys; print(sys.argv[1])' > "$dir/hello.py"
    result=$(/usr/bin/python3 -IBS /usr/lib/hearthav/script_guest.py "$dir/hello.py" hello 2>&1)
    printf '%s\n' "$result"
)
~~~

The accepted inputs are `-c CODE [args...]` and one absolute `.py` pathname directly in this directory, optionally followed by arguments. Piped code, interactive input, module launch, virtual environments and arbitrary Python options are unsupported. Shell expansions, substitutions and redirections happen **before** the launcher starts. Never pass download contents as command text or arguments.

## Requirements and behavior

- The launcher needs a supported 64-bit Linux architecture, [Landlock ABI 3 or newer](https://docs.kernel.org/userspace-api/landlock.html), [close_range](https://man7.org/linux/man-pages/man2/close_range.2.html), procfs and the distribution's system Python. Invoke the installed file with `/usr/bin/python3 -IBS`. Use an already trusted installation, runtime and environment. The OS loader and Python startup happen before the launcher can apply restrictions.
- The account must have a real home directly under `/home`, the matching `HOME`, standard XDG configuration and a verifiable Downloads location. The script directory must be mode `0700`, the script mode `0600` and no larger than 1 MiB. Each directory from the home through the script directory must belong to the user and prohibit group and other writes. Symlinks, hard-linked scripts and crossings onto other mounts are refused.
- The launcher replaces stdin with `/dev/null`, closes inherited descriptors above 2, clears the environment and changes to `/`. Output and error streams must be write-only pipes, terminals or `/dev/null`. Direct output to a regular file is refused.
- [Landlock](https://docs.kernel.org/userspace-api/landlock.html) restricts new opens by the interpreter and its descendants. The launcher grants no file creation, writes or program execution. It checks an expected denial before reading the selected script. It also requests supported network and IPC restrictions. File metadata can still be visible. An allowed inode can retain access after a rename, so keep the selected file and its directory private and stable. Some standard-library features need additional system files or shared objects and may fail.
- Setup failure exits with code 2. A forbidden read inside Python normally raises `PermissionError`. There is no retry outside the policy. For disposable child-process tests from this source directory, run `/usr/bin/python3 -IBS test_script_guest.py`.
