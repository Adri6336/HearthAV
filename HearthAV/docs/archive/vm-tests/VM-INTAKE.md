# Single-disk execution, script and quarantine tests

**16 December 2026 · Unreleased Linux x86-64 sources**

Four fresh single-disk KVM guests denied **160 of 160 immediate native launches** and **160 of 160 attempts to read command files with Bash or Dash**. The two cold trials used five new on-demand verifier processes each. All ten independently verified exact-hash quarantines completed within **775 ms** of committed detection. A separate full-engine control took **13.34–13.36 seconds**. The subsecond result applies to a small subset of signatures and does not measure unknown-threat detection.

## What ran

The [managed harness](../../../tests/vm/check-managed.py) stages a rebuilt package, synthetic account and systemd userspace on a temporary ext4 disk. With `--bind` the guest uses that same filesystem for the [restricted mount](../legacy-core/MOUNT-POLICY.md). There is no second disk. Only inside the fresh guest, before making the desktop directories available, it binds a new directory under the inaccessible administrator parent and applies `noexec,nosuid,nodev`. It checks the effective flags, backing device, mount profile and lack of user access to the original parent. The two private directories share one mount for atomic, no-overwrite quarantine and restoration.

Each guest used two vCPUs, 6 GiB RAM, QEMU 6.2.0 with KVM, Ubuntu kernel `6.8.0-149-generic`, systemd 249.11 and Landlock ABI 4. The deployed monitor, guard and relay used ClamAV 1.5.5 with daily 28213 and 3,628,208 signatures. See the [original harness description](VM-MANAGED.md) for the build and staged environment. There were no network interfaces, host shares or host mounts of guest storage. Each QEMU snapshot and temporary test disk was discarded.

## Execution and interpreter checks

| Boot | Storage | Native denials | Bash denials | Dash denials | Slowest native attempt |
| --- | --- | ---: | ---: | ---: | ---: |
| Cold A | Existing | 40 | 20 | 20 | 316 µs |
| Cold B | Existing | 40 | 20 | 20 | 491 µs |
| Warm | Existing | 40 | 20 | 20 | 241 µs |
| Mount failure checks | Existing | 40 | 20 | 20 | 347 µs |
| Separate-volume regression | Second disk | 40 | 20 | 20 | 297 µs |

The [native fixture](../../../tests/vm/race.py) first checks a known benign program outside Downloads. Before starting any scanner or listener, it attempts a direct launch immediately after file placement in 20 new private directories and 20 newly renamed subtrees. It requires `EACCES` each time and repeats the outside control. There is no registration wait. Timings include process creation overhead in guest monotonic time.

The [script fixture](../../../tests/vm/inputs.py) runs after the [input service](../legacy-core/INTERPRETERS.md) is ready. It writes an extensionless file containing only a benign echo command and immediately tests it after renaming its parent. Each shell performs ten invocations and ten source operations. The command must produce no output and the shell must return an error with a permission diagnostic. An outside command must work before and after. The slowest of the 160 single-disk attempts took 2.407 ms including interpreter startup. The service reported 40 denials, zero unknown openers and no overflows per guest. A normal application could still create and read a document.

The [Python launcher](../legacy-core/PYTHON-INTAKE.md) ran a private trusted script importing a standard module. It denied reads from the protected mount and the ordinary in-home Downloads directory. These checks were specific to that launcher. Unrestricted Python remains available. The main monitor and desktop response use it to inspect and move files.

Both policy-only guests rejected widened permissions, a second visible bind of the same tree, a nested mount and a missing target. The input service exited on mount loss and refused restart without the mount. The ordinary in-home service intentionally refused the external setting. An unrelated home launch still succeeded. A separate software-emulated [in-home service test](VM-SHIELD.md) denied all 100 timed launches in an already marked directory and passed its recovery checks.

## Quarantine timings

| Test | Detection to final activity commit, upper bounds in ms | Median upper bound | Longest close to observation |
| --- | --- | ---: | ---: |
| Cold A, official daily hash | 775, 723, 722, 763, 716 | 723 ms | 774.82 ms |
| Cold B, official daily hash | 730, 752, 730, 711, 756 | 730 ms | 755.87 ms |
| Warm, full definitions already loaded | 69, 110, 228, 109, 100 | 109 ms | 227.39 ms |
| Cold A, full-load control | 13,355 | One trial | 13,358.82 ms |

**Cold means the independent verifier starts on demand.** The primary monitor has already loaded the full database and the desktop relay has completed its login grace period. The [cold test](../../../tests/vm/cold.py) verifies that only the monitor's engine exists and no responder is present before writing each file. It observes a new response job and a separate native child in the intended mode, then requires both to exit. Cold A also cleared the guest page, directory and inode caches once after the monitor became ready, before starting the relay. Cache refill during setup is possible. The host page cache was untouched. Cold B used normal caching. No measurements include booting the OS or initial loading of the primary scanner.

All trials used separate non-executable copies of the inert [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/). The [observer](../../../tests/vm/quarantine.py) bounds commits between consecutive SQLite snapshots with a 4 ms inter-poll sleep. Each upper bound starts at the beginning of the last poll before the scanner detection was visible and ends at the observation of the final `response_quarantined` record. It rounds up to whole milliseconds. A separate measurement begins immediately after closing the input. The independent guard's later checkpoint is checked separately.

Each move required a complete ledger sequence, the correct file digest and original inode in the vault, mode `0400`, a valid restore proof and removal of the original path. Each guest rejected a group-writable control and checked the guard checkpoint. The [warm test](../../../tests/vm/quarantine.py) also verified opt-out, an alert-only detection and restoration. The three managed guests required the guard to report the same interpreter denials and checked that the service PID had not changed.

The [cold optimization](../design-notes/DAILY-HASH.md) requires a fresh, independent ClamAV verdict backed by an exact daily SHA-256, size and rule. Only 118 entries in this daily HSB table had an explicit size and a 64-digit hash. That count does not predict the percentage of detections eligible in the field. The full-load control enabled the separate pause preference to require the full database. Its inert text file could not trigger a native process pause. The one-second assertion checks eligible trials only. A full rescan, a busy system, startup or large files can take longer.

## Reproduce

Use an ordinary account with existing KVM access, trusted distribution inputs and the [managed build prerequisites](VM-MANAGED.md#reproduce), plus Bash and Dash. Run from the HearthAV source directory. Add the documented header or QEMU path arguments when working with unpacked distribution packages.

~~~sh
python3 -IB vm/check-managed.py --kernel /path/to/vmlinuz --kvm --bind --inputs --cold --drop-cache --full-control --require-subsecond
python3 -IB vm/check-managed.py --kernel /path/to/vmlinuz --kvm --bind --inputs --cold --require-subsecond
python3 -IB vm/check-managed.py --kernel /path/to/vmlinuz --kvm --bind --inputs --require-subsecond
python3 -IB vm/check-managed.py --kernel /path/to/vmlinuz --kvm --bind --inputs --race-only
python3 -IB vm/check-managed.py --kernel /path/to/vmlinuz --kvm --inputs --race-only
python3 -IB vm/check-shield.py --kernel /path/to/vmlinuz
~~~

All five managed boots used the same temporary package. Its SHA-256 was `8de98a9b2891cea5dbe2e727b7360346273fd748d03475a95f160e70aff535d3`. The verified inventory digest was `b7f59f6669e5c177cd6719489503d907372ef5962cfebe2cd890011289793d8e`. Two fixture builds in the 371-test suite matched the package digest. This development package is unsigned and retains the previous version number.

The test account launched the packaged relay directly. A headless substitute accepted notifications. FreshClam could not reach the network by design. The minimal guest lacks a full desktop, browser sandbox, UEFI inventory and installation or upgrade test. Only ext4 and one kernel version were exercised. These are functional tests with benign fixtures and no independent threat corpus.
