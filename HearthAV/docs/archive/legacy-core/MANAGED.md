# Managed protection in a disposable Linux guest

**Release on hold.** The dev6.4.2 desktop and dev6.4 core sources extend the dev6.1 implementation of parts of the [defensive audit](../audits/DEFENSE-AUDIT.md) with optional [HearthWall and HearthGate policies](../../guides/HEARTH-DEFENSES.md). Keep the guest disconnected, take a snapshot and test a separate administrator console and bootable recovery media first. Enrolling a machine can prevent login and block network access. Use inert files and test accounts. The script-free development packages enable no units by themselves.

## What counts as ready

| Check | What it covers |
| --- | --- |
| `hearth-ctl status --require-enforcement` | One caller, active LSM file rules and a confirmed blocking profile. Balanced can pass. |
| `hearth-ctl managed-trial UID ...` | Administrator check before enrollment. Requires guarded LSM, retained links, an exact roster with live file policy, verified executable identities and a confirmed Strict or Lockdown firewall. |
| `hearth-ctl managed-ready DIGEST UID ...` | Also requires the daemon and root configuration to agree on this generation. Checks the running kernel and firewall. |
| `managed.py check` | Rechecks the committed signed bundle, installed files, account and app inventory, loaded services, current guard, scanner checkpoints, timers, firewall settings, live kernel checks, per-user probes and independent watchdog approval. |
| `hearthav status` | Combines a fresh watchdog approval with the caller's scanner, integrity and live kernel status. Review individual warnings even when the managed checks pass. |

The [kernel guide](../../../core/bpf/README.md#managed-activation-checks) describes the checks and the limits of [delivery counters](../../../core/bpf/README.md#reconciling-denial-alerts). A published alert can still fail to reach a person. A per-user decision cannot attest the whole machine. The account's display and local history remain untrusted for granting access.

## Build and authorize a test generation

Build the [ordinary desktop](../../../README.md#rebuild-from-source) and [unified core](../../guides/UNIFIED.md#build-and-check-without-installing) together. The following procedure requires Python 3.10+, OpenSSL 3, dpkg, APT, iproute2, nftables and the packaged dependencies. Keep the signing system separate from the target.

1. Prepare a new private directory containing exactly `desktop.deb`, `core.deb`, `policy.json` and `recovery.iso`. Use trusted local builds and independently tested recovery media. Sizes are limited to 16 MiB, 128 MiB, 256 KiB and 2 GiB respectively. Use regular files with a single link.
2. As an unprivileged test publisher, run `/usr/bin/python3 -IBS generation.py BUNDLE --sign PRIVATE_KEY --serial 42 --days 30`. Use a disposable Ed25519 key outside the source and bundle with mode 0600. Choose a new positive serial for every release. Validity is at most 90 days. [The signer](../../../src/audit_policy/generation.py) extracts the two trusted packages without running scripts, checks both inventories and signs the hashes of the four payloads and installed manifests. The core includes the embedded BPF objects. The signature cannot confirm the usability of the ISO or the suitability of the grants.
3. Provision `/etc/hearthav-trust/keys.json` through an independent trusted channel. It must be a root-owned file of mode 0644 in protected directories. Use the following shape with actual 32-byte lowercase hex public keys. Never take the key embedded in the bundle as proof of publisher identity.

```json
{"emergency":"EMERGENCY_PUBLIC_KEY","minimum":42,"release":["RELEASE_PUBLIC_KEY"]}
```

4. Use an independently trusted copy of `generation.py` and its adjacent `guard.py` to verify the complete directory on the guest with `/usr/bin/python3 -IBS generation.py BUNDLE`. Use a protected, immutable copy throughout package installation. Recheck after transfer. Retain only the public keys in the guest.
5. For rotation, provision both release keys before the change, verify the new build, then retire old keys and raise the minimum serial after testing recovery. At most eight release keys can overlap. The emergency key must be separate. The clock, keys, root-owned checkpoint and local administrator are trusted. A full disk rollback or key compromise needs independent recovery evidence.

### Signed policy

Use canonical JSON for the policy, trust configuration and emergency approval. Encode with `generation.encode` from this tree, or Python's `json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)` plus one LF. [The schema validator](../../../src/unified_core/managed.py) rejects extra fields. [The test fixture](../../../tests/unified_core/test_managed.py) shows the structure using fictional apps and digests.

| Field | Required value |
| --- | --- |
| `format`, `kernel`, `distribution` | `hearth-policy-v1`, exact `uname -r`, and `ID-VERSION_ID` from the guest's os-release. |
| `firewall` | Lowercase SHA-256 of the canonical settings, excluding the first revision line. Capture a successful `hearth-ctl settings` from a trusted reference trial, inspect it and run `tail -n +2 SETTINGS_FILE \| sha256sum`. The digest binds settings. Separately retain the reviewed rules and confirmed firewall checkpoint. |
| `listeners` | Unique reviewed non-loopback TCP and UDP ports such as `tcp/22`, or an empty list. This approves an inventory and grants no network access. It cannot identify a process or validate its login settings. |
| `readers` | Up to eight objects with `path`, `package` and `sha256` for [supported native interpreters](../../../core/bpf/README.md#managed-activation-checks). Include every canonical image reported by `inventory` in `required_readers`. The installer checks the system shell, system Python, login shells and supported runtimes in `/usr/bin`. |
| `accounts` | One object per supported interactive local account containing numeric `uid`, `name` and `grants`. Each grant contains `path`, `package`, `sha256` and one `scope`. Supply 1 to 16 grants per user. |
| `configuration` | An object, empty by default. Optional keys are `upgrade.pub`, `apps`, `zones`, `feed`, `journal`, `wall`, `wall-neighbors` and `gate`. Each value holds at most 4 KiB of reviewed ASCII file contents including final LF. See the [configuration formats](../../guides/UNIFIED.md#configuration-in-a-disposable-guest). Use a separate maintenance key for planned upgrades. |

The dev6.4.2 desktop and dev6.4 core sources support [HearthWall and HearthGate](../../guides/HEARTH-DEFENSES.md). Omit their configuration keys to leave them off. Supply Gate paths under the enrolled account’s own `/home/NAME/` directory. A configured defense must be active, healthy and match its policy for admission. A `strict` Wall request runs in shadow for the pre-enrollment trial. It requires retained coverage and a confirmed Strict or Lockdown firewall for managed operation. Verify every pinned interface after network changes. Managed policy disables runtime rollout, flow release and Gate exceptions.

**Compatibility warning** — With a reader roster, the guarded trial restricts direct execution and file-backed executable mappings even before enrollment. Expect user-installed AppImages and native extensions in virtual environments to fail. Keep general interpreters out of grants. Test the packaged scanner, the login shell, accessibility software and every required application before enabling admission.

Choose dedicated distribution-owned native executables under `/usr/bin`, `/usr/lib` or `/usr/libexec`. Scope choices are `ssh`, `gnupg`, `cloud`, `browser`, `documents`, `developer` and `startup`. A grant trusts the program and what it loads. Review plugin, macro and helper behavior. Replacing a package requires a fresh review. No ready-made production grants, reputation provider, public keys or recovery image are supplied for this generation.

## Evaluate a fresh guest

Work as the **guest administrator at a local console**, before admitting ordinary users. Install the two independently verified packages in the snapshot, provision the packaged `hearthav.conf` and `hearthd.conf` sysusers entries and reload systemd. The previous one-account installer is separate. Keep the distribution's security updates and current ClamAV definitions available. Never clear another firewall to make this trial pass.

The administrator entry point is `/usr/bin/python3 -IBS /usr/lib/hearthav/managed.py`. In the commands below, `BUNDLE` is the verified local directory and `ID` is the **full manifest SHA-256** printed by staging. Stop on any failure.

```sh
manager=/usr/lib/hearthav/managed.py
/usr/bin/python3 -IBS "$manager" inventory
/usr/bin/python3 -IBS "$manager" stage BUNDLE
/usr/bin/python3 -IBS "$manager" preflight ID
/usr/bin/python3 -IBS "$manager" prepare ID
```

* **Inventory** reports exposed listener ports and cached distribution update counts and age. It does not contact a server, install patches or establish whether remote login is safe. Investigate stale or missing package metadata.
* **Stage** copies a bounded, fixed inventory to private storage under `/var/lib/hearth-managed`, verifies the copied bytes and publishes the directory by digest. It reserves 256 MiB of space for recovery. Keep the committed and previous copies and checkpoint protected.
* **Preflight** checks the target release, serial and expiry, x86-64 kernel, BPF LSM, BTF, unified cgroup v2, loaded systemd unit and descriptor store, console and rescue target, local mounts, app hashes and package owners, definitions and listeners. Live hook checks follow at daemon startup. The presence of a console alone cannot establish usable administrator access.
* **Prepare** checks the installed inventories, requires an absent `/etc/hearthd` and an empty nftables table list, creates per-user private state directories and writes the guarded trial configuration. Check for other controllers, including legacy packet filters, separately. This command leaves the managed marker absent.

Use local accounts with unique names and UIDs from 1000 through 59999, up to 64. The [account inventory](../../../src/audit_policy/guard.py) excludes root and recognized noninteractive shells. Network identities and nonstandard login systems are outside this trial. Each `/home/NAME` must be available before admission, owner-controlled and on ext4, XFS or Btrfs without nested mounts. Create literal `Downloads`, `Desktop` and `Documents` directories with the same owner. Unlock encrypted homes first. A changed account, nonstandard XDG location or missing home requires review.

1. Start `hearthd.service` in the guest. Use [the trial procedure](../../guides/UNIFIED.md#configuration-in-a-disposable-guest) to apply the reviewed Strict or Lockdown rules. Confirm the exact revision only after checking the local console, required network paths and apps, including accessibility and updates. Check new and established connections separately. Keep the rules as narrow as possible. No default remote recovery exception is added.
2. Run `/usr/bin/python3 -IBS "$manager" enroll ID`. This checks the live trial and signed settings, enables boot requirements, writes the generation marker, enables and restarts the daemon and starts the guard, updater, monitors and independent timers. **Keep the console open.** An interrupted enrollment can leave ordinary logins blocked. If the boot requirements exist but the marker is missing, startup refuses the unmarked configuration and recovery requests loopback only. Restore the snapshot if the initial enrollment cannot complete.
3. Wait for independent service checks, definitions and per-account activity checkpoints. Each monitor must report current coverage and the correct PID and generation to systemd. Each verifier timer must have completed a successful run. Run `/usr/bin/python3 -IBS "$manager" commit ID`. Each probe drops to the account, checks ordinary write access, creates private unnamed files in Downloads and Desktop, and requires the kernel to deny system Python a read of each. It also requires denial of the same write in Documents. A discretionary permission failure is insufficient. Commit rechecks the daemon instance, signed release and approval before replacing the checkpoint and starting admission. A failed watchdog start still requires repair even if the checkpoint was written.
4. Run `/usr/bin/python3 -IBS "$manager" check`, then check `hearthav status` from each enrolled account. Repeat after reboot. Reconcile `hearth-ctl delivery` with observed decisions in the guest. Any unexplained loss is a release blocker.

### Operation and recovery

The [early service](../../../system/hearth-managed-early.service) requests loopback-only networking before NetworkManager, systemd-networkd and the daemon on a fresh managed boot. It skips replacement when the daemon's control path already exists. The [independent watchdog](../../../system/hearth-managed.service) gates systemd user sessions and display manager startup. It verifies the full stored release on startup, checks live state about every five seconds, rechecks compatibility and loaded units about every five minutes and repeats user probes on observed daemon replacement. Its root-owned approval expires after 30 seconds. New supervised online jobs require matching approval and a live kernel check.

Failure withdraws approval and requests the [local recovery target](../../../system/hearth-managed-recovery.target). It conflicts with ordinary session admission and requests a console and firewall recovery. This does not terminate every existing session, close established connections, cover alternate network or login managers, or prevent network use from an initramfs. A full stop or terminal start failure can release BPF enforcement. Restore from a trusted local console or independent recovery OS. Do not rely on SSH.

* **Inspect offline** with `/usr/bin/python3 -IBS "$manager" recover`. It verifies the committed bundle without the desktop, daemon or network and prints its protected location. Preserve incident evidence. If verification fails, use separately trusted media.
* **Repair policy** from local rescue with ordinary sessions, watchdog and daemon stopped. Restore the verified matching packages and firewall checkpoint first. Run `/usr/bin/python3 -IBS "$manager" repair-policy ID`. This rechecks trust, preflight and installed files before exchanging the configuration, retaining the old tree under `/etc/.hearth-recovery-*`. Recheck all services and repeat the live commit procedure. The existing [signed maintenance workflow](../../guides/UNIFIED.md#signed-maintenance-window) still governs core inventory changes. A new release must have a serial above the stored maximum.
* **Emergency rollback** only accepts the previous generation, still trusted, unexpired and above or at the configured minimum. Add `--rollback FILE` to preflight, repair-policy and commit. A separate emergency authority signs the exact canonical JSON with `format` equal to `hearth-rollback-v1`, `from` and `to` equal to the active and previous digests, the current checkpoint's numeric `epoch` and Unix seconds `issued` and `expires` at most one hour apart. Put the raw 64-byte Ed25519 signature beside it as `FILE.sig`. A successful transition increments the epoch and preserves the highest serial. Expired or replayed approvals fail.

The tool does not run an unattended package downgrade, migrate a changed roster's audit history, or reconstruct firewall rules from a hash. Rehearse the complete procedure on the exact distribution before relying on it. Preserve a known-good guest snapshot as the independent fallback.

## Evaluation record

The following baseline results are from dev6.0, before the reader, reporting and watchdog changes. These were separate tests during development. They do not certify a single production image.

| Area | Observed result |
| --- | --- |
| Desktop and scanner | The [source harness](../../../packaging/check-source.py) passed 571 Python tests, 5 sandbox, 9 session and 15 launcher checks, native ClamAV self-tests and offline LSM checks. GTK and D-Bus fixtures passed separately. |
| Core | 156 distinct Cargo tests passed. The normal run skipped eight opt-in tests. The isolated DNS worker's loopback test passed separately. Formatting and Clippy with warnings denied passed. |
| Release tooling | The temporary development pair passed [package checks](../../../core/tests/release.py), including rejection of a changed recovery fixture. The final missing-marker change was built and tested separately in the guest. Rebuild both packages from current source for a new trial. |
| Linux 7.2.15 guest with systemd 249 | Two user probes, shell read and vault launch denials, restricted recovery, supervised zone restart and the four-boot test passed. Across a crash and a restart all 7,831 sampled connection attempts were denied. An administrative stop released BPF protection and retained the nftables denial. These are samples. |
| Browser and rollout | Seven [site list tests](../../../tests/monitoring/test_web_reputation.py) and eight [rollout checks](../../../../benchmarks/test_rollout.py) passed. A temporary Firefox 162.0 profile also passed local navigation, redirect, frame and form checks. All examples used synthetic data. |

## Remaining release work

* [File intake](INTAKE.md) is explicit. Enrolled kernel rules restrict direct launches and executable mappings to trusted system files. Registered interpreters also lose read access to intake directories. Scripts moved outside these directories, other interpreters, passed descriptors and streams still need separate coverage. Practice [restoring disconnected backups](../design-notes/PRESERVATION.md#practice-a-restore-in-the-development-build) on a clean device. The guest restored an older file from read-only tmpfs to ext4 without overwriting the current version.
* The [local Firefox trial](../../guides/WEB.md#firefox-integration-test) is optional. Local Firefox tests used synthetic addresses only. Test deployment with an independently licensed, maintained source. The [isolated DNS worker](../../../core/crates/hearth-dns/README.md) covers supervised zones. Neither check can authenticate a login page.
* Run [the guest cases](../../../core/bpf/README.md#restart-tests) and [the admission fixture](../../../tests/vm/check-admission.py) separately. The latter takes the same kernel, module tree, daemon, client and recovery executable via `--kernel`, `--firewall`, `--daemon`, `--ctl` and `--recovery`. Pass `--reader` with the staged unified `hearth-desk` to test the package binary. It tests early policy, loaded units, two user probes, interpreter and executable restrictions, reader access, rejection of ordinary permission failures and a roster change. [Watchdog checks](../../../tests/vm/check-watchdog.py) exercise systemd with inert account services. It omits a complete desktop login, signed package transaction and recovery drive boot.
* One busy guest missed an IPv6 Preview report. The dedicated rerun passed. Keep the assertion and measure delivery under load, including restart timeouts, before deployment. The [offline release test](../../../core/tests/release.py) uses a throwaway key and inert recovery fixture. It cannot certify a production release.
* Complete the [audit matrix](../audits/DEFENSE-AUDIT.md#release-gates-and-field-validation), including physical devices, accessibility, independently labeled holdouts, 100 transition cycles per combination and a voluntary pilot. Use the [aggregate evaluator](../../../../benchmarks/rollout.md) for stop conditions and staged human review. No field data is collected automatically.
