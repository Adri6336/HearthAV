# Dedicated online jobs

This experimental system unit is for an administrator's fixed, noninteractive ELF service in a disposable guest. The desktop launcher stays offline by default. Keep real desktop accounts, sessions, unrelated programs and privileged jobs out of these groups.

## Provisioning in a test guest

1. Use the installed `hearthd.service`, `hearth-agent.slice`, `hearth-online@.service` and `hearth-ctl`. The daemon must have working BPF LSM coverage and verified descriptor retention. Safe mode, manual daemon launches and reduced coverage cannot authorize these jobs.
2. Reserve a local numeric UID from 1000 through 59999 exclusively for this service. Give it a private non-root primary group, no supplementary groups, no login and no other jobs or concurrent processes. Leave the cgroup hierarchy under PID 1's control. Never delegate its subtree.
3. Add that UID to the root-controlled `/etc/hearthd/enroll`. Add one line in `/etc/hearthd/zones` with a unique nonzero zone number, the UID, the literal `service` and the exact permitted hostnames. For example, the guest fixture uses `34 1200 service allowed.example`. The service account must have its own zone.
4. Place a reviewed ELF executable at `/usr/local/lib/hearthav/jobs/1200` for this example. Its path components and file must be owned by root, with no symbolic links, extra permission bits or group or world write access. Use mode 0755 for the directory and executable. Review the loader, libraries, data files and configuration used by the job. The operator is responsible for this separately provisioned program. The unit needs no caller-supplied command, arguments or shell.
5. After loading the configuration, use `systemctl start hearth-online@1200.service` and inspect `systemctl status hearth-online@1200.service` in the guest. Stop that job with `systemctl stop hearth-online@1200.service`. The daemon's restart does not authorize a new run. Administrator action is required for a new activation.

## Admission and shutdown

The short root preflight never opens or runs the application. It must be the only member of an unfrozen leaf service cgroup, started by PID 1. It hands the daemon write access only to the group's freeze switch. The daemon independently opens the fixed cgroup and verifies its identity before binding a fresh zone and resolver. A root-owned admission file under `/run` records the activation ID, cgroup inode, daemon PID and start time. Only a matching activation may consume it. The service's private runtime directory is separate. Stale admission records cannot start a new job.

The unprivileged unit monitor checks its own group membership, capabilities, no-new-privileges state, cgroup, activation and live daemon identity before executing the pinned image. The application starts in `/` with no arguments beyond its executable name, a minimal environment and null standard streams. Only its private runtime directory and temporary storage are available for ordinary writes. The monitor uses pidfds for daemon and job lifetime. PID 1 independently binds the unit lifetime to the daemon and kills the whole cgroup on stop or monitor death. No application is automatically migrated, unfrozen or restarted by this helper.

An online job can connect only to destinations the DNS policy has granted and other controls permit. A grant is an IP and lifetime, so it cannot distinguish virtual hosts on the same address. AF_UNIX connect and send operations are denied for the job, including direct system resolver requests. Applications depending on local sockets, extra groups, writable executable memory, user namespaces or background daemonization may fail. This mode neither confines arbitrary IPC nor makes a hostile program safe. Keep job identities unique and use trusted software.

## Disconnected integration test

Follow the [kernel-plane guest prerequisites](../../bpf/README.md) and run from `HearthAV/core`.

```sh
cargo build --locked --offline -p hearthd -p hearth-ctl --features hearthd/live
python3 -I bpf/tests/guest.py --kernel "$KERNEL" --daemon target/debug/hearthd --systemd --jobs target/debug/hearth-ctl
```

The harness uses a synthetic job and a child in a separate session. It checks refusal of root and unenrolled jobs, denial from the first socket, inability to edit the receipt or create descendant groups, cleanup after supervisor loss and a fresh admission on repeat runs. It checks daemon loss and explicit stop separately. A complete run emits `ONLINE_SERVICE_LIFECYCLE_PASS` and `HEARTH_DAEMON_PASS`.
