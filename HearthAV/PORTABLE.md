# HearthAV portable Linux build

For guided installation, see the [desktop preview](README.md#set-up-the-app) and build a current installer from a trusted checkout. It builds the same scanner and uses a separate history folder. The instructions below are for a manual build.

**Desktop 4.1 development source.** Test on a disposable account with its own home. Reading or saving settings may migrate a 4.0.0 journal to the new preference binding. Earlier versions cannot validate that binding. Keep the development profile separate from any existing installation. The self-test uses temporary fixture files and leaves the journal alone.

Use this version for a manual scan, local GTK application, foreground monitor, vault or stdio audit client outside the packaged Pop!_OS setup. It builds a private folder. It makes no startup changes. The separate kernel policy, service guard and automatic response require the managed desktop installation. Leave the automatic settings off in portable mode. Do not use a portable profile to manage a running system installation, since both use the same account history.

## Requirements

Use a trusted Linux installation, a normal local account, Python 3.10 or newer at /usr/bin/python3, SQLite 3.35+, an updated ClamAV 1.4 LTS or 1.5 development package, OpenSSL development headers, a C compiler, libc and Linux userspace headers. The native worker requires Landlock ABI 3+, seccomp and procfs. The desktop also needs PyGObject, GTK 3 and SVG support. The CLI works without GTK. Source targets are little-endian x86-64, arm64, riscv64 and ppc64le. Verify each combination locally.

| Distribution family | Suggested development packages to look for |
| --- | --- |
| Pop!_OS, Ubuntu, Debian, Mint | build-essential, linux-libc-dev, libclamav-dev, clamav-freshclam, libssl-dev, python3-gi, gir1.2-gtk-3.0, librsvg2-common |
| Fedora, RHEL derivatives | gcc, glibc-devel, kernel-headers, clamav-devel, clamav-freshclam, python3-gobject, gtk3, librsvg2. Let DNF select the matching OpenSSL headers. |
| Arch, EndeavourOS, Manjaro | base-devel, linux-api-headers, clamav, openssl, python-gobject, gtk3, librsvg |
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

`gtk` reports whether GTK 3 imports. `svg_icon` reports whether GdkPixbuf can decode HearthAV’s icon without opening a display. If either is false, check the optional desktop packages. You can still try the CLI. The native worker uses the compiled-in database directory reported by the distribution's ClamAV library. The self-test exercises the actual sandbox, clean data and the harmless EICAR test in plain and compressed form. If it fails, review the library version, signature permissions and kernel support. The generated checksums detect later drift. They do not certify the build host.

Run `./hearthav monitor` in a terminal and `./hearthav gui` in another. The monitor can create decoy files in your home and listen locally on a Unix socket and IPv4 loopback. Use `./hearthav decoy status` to see the current coverage. Stop the monitor before provisioning decoys or registering an already retired credential file as a trap. Closing its terminal ends foreground protection. A read-only AI client can use the absolute path to this build's `hearthav` with the sole argument `mcp`. That interface uses standard input and output and needs no network listener.

Full desktop installation and reboot testing on Pop!_OS covered [4.0](VM-4.md). The [3.0 report](VM-3.md) describes a narrower Debian user-space test. Portable builds on x86-64 Arch and openSUSE Tumbleweed guests passed the sandboxed self-test and icon check. This covers the tested snapshots only. Other CPU targets and full desktop sessions still need validation. The native Debian builder targets systems matching the managed service assumptions, including the libclamav12 1.5 family.
