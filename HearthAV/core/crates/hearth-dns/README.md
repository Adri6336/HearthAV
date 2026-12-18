# DNS for supervised online jobs

An administrator must enroll a zone and its exact host names. The offline sandbox
does not start a resolver or inherit any grants. These checks cover supervised
zones only. A DNS result cannot establish which site is served at a shared address.

## Isolation

The [zone owner](../../bins/hearthd/src/zones.rs) in the live daemon reserves
the loopback TCP and UDP ports. It compares an incoming question against
precomputed A and AAAA templates for that zone. Only the transaction ID, ASCII
letter case and recursion-desired bit may vary. The daemon builds a fresh
question and supplies a new socket connected to the local resolver at
`127.0.0.53:53`. No job-supplied datagram is forwarded.

For each zone the daemon re-executes its own binary with a private Unix
datagram socket on stdin, an empty environment and no inherited policy or
service descriptors. The child runs under the service account after dropping
effective, permitted, inheritable and ambient capabilities and setting
`no_new_privs`. A parent-death signal terminates the worker on daemon loss.
The [worker](../../bins/hearthd/src/main.rs) checks the peer UID, applies
[Landlock and seccomp](../hearth-ipc/src/lib.rs) and then acknowledges startup.
The worker cannot open a file or create another socket. It reads and writes
the connected descriptor using ordinary file I/O. The systemd unit also
limits the service to local network access. A missing sandbox, refusal of
descriptor protection or failed handshake prevents zone setup. No in-process
parser is selected on failure.

The worker validates the upstream DNS packet, including the transaction,
owner chain, record types and shortest lifetime. Each request includes a fresh
16-byte nonce. A reply consists of that nonce, a family tag and at most eight
fixed-width records. Only the parent may install a kernel grant. It checks the
nonce, family, length, lifetime and all destination addresses independently
before the first grant. A bare nonce signals refusal. Responses beyond two
seconds of elapsed boot time are discarded. Time spent in the bounded reply
queue and suspend counts against the original lifetime. The existing
30-second connection grace remains anchored to the original request.

A dead worker prevents fresh grants and new external admissions. The desktop
gets a delivery warning, rate limited to once a minute. Existing connections
and earlier grants may still work. After an administrator investigates, a
fresh service activation rotates the worker. An external scope requires a
verified restart or the ordinary paused-scope recovery procedure. The worker
and OS resolver still have to report accurate answers. Address checks reduce
the impact of a bad answer but cannot prove DNS authenticity.

## Offline tests

From the core directory, run the ordinary parser and service tests. A separate
test needs local peer credentials, a loopback UDP port and the x86-64 worker
sandbox. It does not send any query to an external resolver.

```sh
cargo test --frozen -p hearth-dns -p hearthd --all-features
cargo test --frozen -p hearthd --all-features service::zones::tests::confined_dns_exchange -- --ignored --exact
```

The loopback fixture checks confinement, a malformed request and response,
a successful exchange and worker loss. Use the [guest harness](../../bpf/README.md)
for service activation, scope admission and restart tests on a matching kernel.
