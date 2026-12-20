# HearthAV portable Linux build

For guided installation, see the [desktop preview](README.md#set-up-the-app) and build a current installer from a trusted checkout. It builds the same scanner and uses a separate history folder. The instructions below are for a manual build.

**Desktop 4.1 development source.** Test on a disposable account with its own home. Reading or saving settings may migrate a 4.0.0 journal to the new preference binding. Earlier versions cannot validate that binding. Keep the development profile separate from any existing installation. The self-test uses temporary fixture files and leaves the journal alone.

Use this version for a manual scan, local GTK application, foreground monitor, vault or stdio audit client outside the packaged Pop!_OS setup. It builds a private folder. It makes no startup changes. The separate kernel policy, service guard and automatic response require the managed desktop installation. Leave the automatic settings off in portable mode. Do not use a portable profile to manage a running system installation, since both use the same account history.

## Requirements

Use a trusted Linux installation, a normal local account, Python 3.10 or newer at /usr/bin/python3, SQLite 3.35+, an updated ClamAV 1.4 LTS or 1.5 development package, OpenSSL development headers, a C compiler, libc and Linux userspace headers. The native worker requires Landlock ABI 3+, seccomp and procfs. The desktop also needs PyGObject, GTK 3 and SVG support. The CLI works without GTK. Source targets are little-endian x86-64, arm64, riscv64 and ppc64le. Verify each combination locally.

| Distribution family | Suggested development packages to look for |
| --- | --- |
| Pop!_OS, Ubuntu, Debian, Mint | build-essential, linux-libc-dev, libclamav-dev, clamav-freshclam, libssl-dev, python3-gi, gir1.2-gtk-3.0, librsvg2-common |
| Fedora, Rocky Linux 10.3 | gcc, glibc-devel, kernel-headers, clamav-devel, clamav-freshclam, python3-gobject, gtk3, librsvg2. Let DNF select the matching OpenSSL headers. Rocky needed administrator-provided EPEL packages for ClamAV. |
| Arch, EndeavourOS, Manjaro | base-devel, linux-api-headers, clamav, openssl, python-gobject, gtk3, librsvg |
| Alpine Linux 3.25 | python3, gcc, musl-dev, linux-headers, clamav-dev, freshclam, openssl-dev, pkgconf. For the window add gtk+3.0, py3-gobject3, librsvg, adwaita-icon-theme and hicolor-icon-theme. |
| openSUSE Tumbleweed | gcc, glibc-devel, linux-glibc-devel, clamav, clamav-devel, libopenssl-devel, python313-gobject (match the system Python), typelib-1_0-Gtk-3_0, librsvg-2-2 |

Package availability and supported ClamAV versions differ by release. Use your distribution's signed repositories and official FreshClam service for definitions. Unsupported kernels or a missing sandbox stop the scanner. Do not disable security features to force it to run.

## Build and check

Work in a fresh verified source tree on the intended system. Run the following as a regular user. The first command reports local dependencies. It never requests administrative access.

~~~sh
./portable.py
./portable.py --build ../HearthAV-local
cd ../HearthAV-local
sha256sum -c SHA256SUMS
./portable.py
./hearthav --version
./hearthav self-test
./hearthav scan /path/to/review
~~~

### Read the preflight report

Start with `guidance`. A successful `./portable.py` command means the report ran. A `null` observation means the check did not obtain a value.

- Check `architecture`, `python_compatible` and `sqlite_compatible`. If `compiler` is missing, install a C compiler available as `cc`. The optional `clamav_pkg_config` value describes development metadata. Only a local build checks the actual headers and linker.
- Check that `landlock_abi` is at least 3. Use your distributor’s supported kernel updates and restart if needed. `proc_self_fd` reports visibility of the process file-descriptor directory. `seccomp_mode` describes the reporting process. Neither mode 0 nor mode 2 proves the scanner can install its filters. Keep security controls enabled.
- `memory.available_mib` estimates available system RAM. `visible_cgroup_max_mib` gives the smallest numeric cgroup v2 ceiling observed for this process. Other processes may share it. An unknown limit does not imply unlimited RAM. Setup warns at 1,024 MiB or less on either reading. This is an advisory threshold. Actual memory demand varies with signatures and workload, and a service or container may have different limits.
- `gtk` reports whether GTK 3 imports. `svg_icon` reports whether GdkPixbuf can decode HearthAV’s icon without opening a display. If either is false, check the optional desktop packages. You can still try the CLI.

The native worker reports its ClamAV library’s database directory. The listed filenames do not establish authenticity or freshness. Check FreshClam and run `./hearthav self-test` to exercise the actual sandbox, clean data and the harmless EICAR test in plain and compressed form. If it fails, review the library version, signature permissions and kernel support. Generated checksums detect later drift. They do not certify the build host.

### Run the desktop or monitor

The monitor loads one full signature database. For a second check alongside a slow scan, it needs at least 2 GiB of visible headroom before loading and 1 GiB before each additional check. These estimates include visible cgroup limits and can change. If the second check is unavailable, new files stay queued. This can delay a warning until a large file finishes. The extra channel serves new or changed files up to 512 KiB. Manual scans remain serial.

A manual scan or self-test starts a separate worker. When the same profile has a recent, live monitor report, a second launch needs an estimated 2 GiB available during startup or 1 GiB once monitoring. If a known estimate is lower, the request stops with exit code 2. Wait for startup to finish or free memory and try again. A manual scan records the interruption. The self-test leaves the journal alone.

This check uses available physical memory and visible cgroup v2 hard limits, allowing for potentially reclaimable file cache. Without cgroup v2 it can use physical memory alone. An unknown estimate, absent monitor or stale report does not block a request. These checks reserve no memory. Large files, hidden limits or simultaneous launches can still cause an interruption. Check the monitor status after an unexpected stop.

Quick scan and the foreground monitor read folder locations from `~/.config/user-dirs.dirs`. A different `XDG_CONFIG_HOME` does not redirect this lookup. Use **Scan a folder…** or `./hearthav scan /path/to/folder` for other locations. Check **Advanced** or `./hearthav status` for the actual monitor targets. After a folder change, review the new locations and restart the foreground monitor to pick them up.

Run `./hearthav monitor` in a terminal and `./hearthav gui` in another. The monitor can create decoy files in your home and listen locally on a Unix socket and IPv4 loopback. Use `./hearthav decoy status` to see the current coverage. Stop the monitor before provisioning decoys or registering an already retired credential file as a trap. Closing its terminal ends foreground protection. A read-only AI client can use the absolute path to this build's `hearthav` with the sole argument `mcp`. That interface uses standard input and output and needs no network listener.

Portable builds on x86-64 Arch and openSUSE Tumbleweed guests passed the sandboxed self-test, icon check and foreground monitor controls. The other CPU targets have emulation results only. Some emulated workers were too slow for the ordinary startup deadline. Verify on physical hardware before relying on them.

On Alpine 3.25.1 with OpenRC, use the portable build. The guided installer stops before making changes. The test guest passed the foreground monitor, GTK overview, manual scans and vault restore with ClamAV 1.4.7. Its monitor checked files serially because it could not confirm memory limits. GTK needs the icon themes even when the application SVG loads. Arrange regular FreshClam updates through your distribution.

See [guided test results and kernel requirements](README.md#tested-linux-systems) for the other images. The separate managed Debian package assumes the libclamav12 1.5 family. Historical reports describe [Pop!_OS 4.0 testing](docs/archive/vm-tests/VM-4.md) and a [3.0 Debian user-space test](docs/archive/vm-tests/VM-3.md).
