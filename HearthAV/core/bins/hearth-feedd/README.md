# Checking the signed feed worker

The installed worker reads the administrator’s mirror configuration, uses WebPKI trust roots and HTTPS with redirects and proxies disabled, checks an Ed25519 signature and the snapshot’s source, lifetime and network ranges, then sends a sealed descriptor to the local daemon. The receiving service checks the sender UID and snapshot again. Staging does not apply firewall rules.

The package provisions a dedicated `hearth-feedd` identity through `hearthd.conf`. Run systemd-sysusers on the packaged file before starting the daemon, including during upgrades. The daemon needs POSIX ACL support on its runtime filesystem. The worker requires no membership in the daemon group.

## Isolated mirror test

From the workspace root under `HearthAV/core`, run the optional guest test with an ordinary user account.

```sh
python3 bins/hearth-feedd/tests/guest.py --kernel /path/to/vmlinuz
```

The harness needs QEMU x86-64, a kernel with initramfs, loopback, Landlock and seccomp support, static BusyBox, setpriv, cpio, OpenSSL 3 and Python’s cryptography package. It builds a test executable from the locked workspace. Neither a host daemon nor a connection to a real feed provider is needed.

Each run generates a temporary certificate issuer, a server certificate for `mirror.invalid`, and a separate Ed25519 signing key. The server binds only to the guest’s loopback address. No network card or persistent disk is attached. The host’s trust configuration and firewall are untouched. The fixture CA is available only to the test build. The production binary has no option to select it.

The test runs the worker and the receiving test process under different unprivileged UIDs. It checks that Landlock prevents the worker from rereading a previously accessible file and seccomp rejects a harmless disallowed syscall. The positive case requires peer credentials, a sealed memfd, independent signature and lifetime validation, exact IPv4 and IPv6 ranges and a staging acknowledgement. Negative cases cover an untrusted issuer, wrong host name, redirect, unsigned bytes, mutation, expiry, source mismatch, a private address and correctly signed IPv4 and IPv6 ranges in a host-only feed.

The test succeeds only with `HEARTH-FEED-HTTPS-PASS` and all twelve guest checks. It exercises the worker and IPC protocol. It does not launch systemd or a real feed service, change kernel rules or test provider availability, licensing or signing infrastructure.
