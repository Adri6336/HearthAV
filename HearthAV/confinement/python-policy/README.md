# Python execution checks for an opt-in session

This launcher helps prevent accidentally running a freshly downloaded script. With it selected as `python3`, a command such as `python3 ~/Downloads/example.py` stops before the script starts. Ordinary `open()`, CSV and ZIP reads, and even reading a Python source file as text continue to work. No scan, quarantine or deletion occurs.

**Do not run untrusted code with this launcher.** It checks where CPython gets code. It cannot establish what that code does or contain a compromised session. The normal system interpreter and unrelated processes are unchanged.

For the separate opt-in integration with the distribution interpreter, see [system CPython checks](SYSTEM.md).

## Use

The optional HearthAV session package supplies `/usr/lib/hearthav-session/bin/python3`. The [session launcher](../apparmor/hearthav-session) puts that directory first on the session's command search path. The AppArmor profile has separate execution and mapping rules. These Python checks also work without a profile when the binary is explicitly selected.

To try a development build, use an ordinary account, a trusted source checkout and a local executable temporary directory. The build needs a C compiler and the matching system Python development package, including `/usr/bin/python3-config --embed`. From this folder run the following commands in a subshell.

~~~sh
(
    set -eu
    dir=$(mktemp -d)
    ./build.sh "$dir/hearth-python3"
    ln -s "$dir/hearth-python3" "$dir/python3"
    export PATH="$dir:/usr/bin:/bin"
    python3 -I -c 'import sys; print(sys.executable)'
)
~~~

The build accepts one new absolute output path and refuses to overwrite a file. Exiting the subshell leaves the original PATH intact. Remove the temporary build directory when finished. For the isolated fixture suite use `/usr/bin/python3 -IB test_launcher.py`. It builds a test-only launcher with a temporary account directory and inert scripts. The installed program has no test flag or home override. Do not replace `/usr/bin/python3`, install this program setuid, or add it to a global path for unattended jobs.

## What is checked

* The literal `Downloads` directory under the resolved home from the real account's password entry defines the policy. Changing `HOME` or XDG download settings does not change that location. A missing directory is allowed. A symlink or non-directory at that root causes refusal. The launcher requires Linux, procfs and an ordinary user without set-id credentials or process capabilities.
* The launcher links to system libpython and uses [CPython's normal argument parser](https://docs.python.org/3/c-api/init_config.html). It checks the parsed script, directory or ZIP application path before interpreter initialization. The kernel's executable path preserves the selected symlink in `sys.executable`. No other interpreter is looked up on PATH. Flags such as `-I`, `-S`, `-m`, `-c` and normal virtual-environment discovery remain available.
* Before startup, a [native audit hook](https://docs.python.org/3/c-api/sys.html#c.PySys_AddAuditHook) registers for [execution events](https://docs.python.org/3/library/audit_events.html). It checks script and startup filenames, redirected regular-file stdin used as code, explicit import paths, code-object filenames and explicit paths passed to `ctypes.dlopen`. The [code-opening hook](https://docs.python.org/3/c-api/file.html#c.PyFile_SetOpenCodeHook) checks import paths and the opened descriptor. Some older frozen Python loaders use ordinary file I/O for sourceless bytecode. An extra check covers opens by that specific import loader.
* Checks use canonical filenames, including existing symlink targets and the nearest existing parent for ZIP members or cached source names. A direct refusal exits with status 2. A denied runtime event raises `PermissionError`. A caller using an import loader or `io.open_code` for data can trigger a code check. A loader may catch the exception and report a missing module instead. Look for `HearthAV: blocked Python execution from Downloads` on stderr. Setup or path verification failure reports `HearthAV: cannot verify Python execution policy`.

## Limits

The filename checks apply to this interpreter only. Other Python binaries, existing environments, absolute shebangs and applications embedding a different runtime can bypass them. The optional managed session can redirect some explicit commands, but a PATH choice alone cannot enforce every invocation. Use a trusted environment and trusted interpreter libraries. Python startup, package and environment settings still follow ordinary CPython behavior.

A filename does not prove origin. Code supplied as command text, piped bytes or strings assembled from data, custom importers, synthetic code filenames, bare library names and native code can be outside these checks. A copy, hard link or alternate mount outside Downloads can have a different name. Path checks and the interpreter's later operations are not atomic. Concurrent renames, changed links and other same-account changes can defeat them. These hooks are [unsuitable as a sandbox](https://docs.python.org/3/library/sys.html#sys.addaudithook). For a stricter per-command read restriction, review the separate [Python intake policy](../../docs/archive/legacy-core/PYTHON-INTAKE.md).

The fixture suite ran on Linux with system CPython 3.10.12. Test against the exact distribution build before deployment because the audit events and frozen import implementation can vary.
