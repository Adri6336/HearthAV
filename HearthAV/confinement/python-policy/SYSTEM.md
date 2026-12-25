# Optional system CPython checks

The [system execution gate](../exec-gate/README.md) decides direct launches. In `/usr/bin/python3 ~/Downloads/sample.py`, the kernel launches Python. This additional build checks when the system interpreter subsequently treats the file as code. Users need no terminal wrapper or supervised login. See the [guest measurements](../../docs/archive/vm-tests/VM-SYSTEM.md).

**This option changes startup for system Python applications.** Installing the site-enabled package opts the machine into the site integration. It is absent from the standard package and the native-only gate. The integration runs independently of the service and scanner. Stopping the native gate leaves Python checks in place. An administrator must remove the site-enabled edition to withdraw the startup integration, and restart affected applications after changes. Existing processes can retain the hooks and the old library. A package change alone cannot update them in memory.

## Scope

- Tested on the Debian-family CPython 3.10 layout with the real executable at `/usr/bin/python3.10`. During normal [site initialization](https://docs.python.org/3.10/library/site.html), the fixed [startup file](hearthav-policy.pth) uses the runtime's frozen import machinery and an absolute native module path. This relies on implementation details specific to CPython 3.10. It introduces no module search path and leaves the interpreter files and `sitecustomize` alone.
- The bootstrap checks the CPython tag, ordinary UID range 1000–59999 and real and effective IDs. The [native extension](launcher.c) checks the executable, credentials and capabilities and uses a literal `Downloads` under the local account's canonical `/home/ACCOUNT`. Neither HOME nor a desktop folder setting changes this scope. Unsupported accounts are outside coverage.
- The extension registers [native audit events](https://docs.python.org/3.10/c-api/sys.html#c.PySys_AddAuditHook) and a [code-opening hook](https://docs.python.org/3.10/c-api/file.html#c.PyFile_SetOpenCodeHook) for subsequent operations. These use the same path checks as the [session interpreter](README.md). Ordinary data opens remain available. A caller using a code loader to read data can encounter a refusal. An existing code-opening hook takes precedence. The site integration checks absolute names and canonical paths without making unrelated imports depend on a Downloads folder remaining unchanged.
- The package builder pins the bootstrap digest, builds the library separately from the executable launcher, and inventories both site files. The guard verifies the installed files. `hearthav status` reports installation only. Kernel denial counters do not count Python refusals.

## Limits

A [Python audit hook cannot provide a sandbox](https://docs.python.org/3.10/library/sys.html#sys.addaudithook). The site integration starts after interpreter initialization. Earlier startup code, local site hooks and application-specific import behavior can interfere. An existing audit hook can prevent registration. Site startup can continue after a loading error. A missing, inaccessible or redirected scope can prevent coverage. Check the actual interpreter's behavior with benign files after installation.

Interpreters that skip site processing, virtual environments that omit the system site directory, alternate runtimes, or applications already running are outside this assurance. Directories, aliases, code constructed from data, file changes during lookup, and paths outside the checked location have the [same general limitations](README.md#limits) as the launcher. The guest suite explicitly verifies the `-S` limit. The site build does not enforce shell input or other languages.

## Build and test in isolation

From a private, clean development copy of the HearthAV directory, use a normal build account and matching system CPython 3.10 headers. The [gate build](../exec-gate/README.md#build-and-verify) selects native execution support. Only the additional site build selects the interpreter integration. The managed VM harness performs the selected build steps automatically.

~~~sh
./confinement/exec-gate/build.sh
./confinement/python-policy/build-site.sh "$PWD/_hearthav_policy.so"
~~~

Rebuild the engine and shield before packaging. Use a separate staging tree without existing release artifacts. The site-enabled test package contains `/usr/lib/python3/dist-packages/hearthav-policy.pth` and `/usr/lib/hearthav/_hearthav_policy.so`. The [VM test](../../tests/vm/check-managed.py) extracts that package into a fresh guest. Neither build script installs any startup file or runs the extension on the host.
