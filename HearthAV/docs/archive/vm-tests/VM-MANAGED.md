# Managed Downloads and quarantine in disposable Linux VMs

**16 December 2026 · Development build 8b781fb · Linux x86-64**

The [next set of guest tests](VM-INTAKE.md) covers existing storage, interpreter input and cold response. The measurements below refer to the earlier dedicated-volume implementation.

Three fresh KVM guests denied **120 of 120 first launches** on the dedicated volume before the monitor or desktop responder started. With independent verification ready, all **ten** automatic quarantines completed within **218 ms** of the first committed detection. The second result covers small, sequential test files on one machine. Cold starts and slower systems can exceed one second.

## Direct execution

The [test account](../../../tests/vm/race.py) attempted the first direct launch of a harmless [native program](../../../tests/vm/probe.c) immediately after placement. Each boot used 20 newly created private directories and 20 prepopulated subtrees renamed into place on the same ext4 volume. Each attempt had to return `EACCES` without retries or waiting for registration. An outside control had to run before and after. Timings include Python subprocess setup and error handling. The 95th percentile is the 38th of 40 ordered measurements in each boot.

| Guest | Direct launches denied | 95th percentile | Maximum |
| --- | ---: | ---: | ---: |
| Managed A | 40 | 207 µs | 322 µs |
| Managed B | 40 | 300 µs | 306 µs |
| Policy checks | 40 | 233 µs | 273 µs |

The [dedicated profile](../legacy-core/MOUNT-POLICY.md) uses Linux [per-mount execution restrictions](https://man7.org/linux/man-pages/man2/mount.2.html). This removes the [directory registration race](https://man7.org/linux/man-pages/man7/fanotify.7.html) for direct launches **through that mount while the flags hold**. It blocks legitimate programs as well. An interpreter can still read data, and files outside the mount, copies and different namespaces require separate assessment. These results do not extend to the ordinary in-home fanotify service.

The guest refused the profile after widening the Downloads permissions to `0750`. The policy-only guest also rejected a second visible mount of the same device, a nested tmpfs and the absence of the volume. The in-home service intentionally failed to start with this external XDG setting, leaving the in-home control executable. In a separate software-emulated [fanotify regression run](VM-SHIELD.md), the revised helper denied all 100 timed launches from an already marked directory. That test observed a 3.890 ms 95th percentile and a 12.484 ms maximum.

## Independent quarantine

The [guest test](../../../tests/vm/quarantine.py) waited for the managed monitor and guard, saved the opt-in through the verified settings path and started the desktop relay as the synthetic account. Each boot used two distinct, concurrent native scanner processes. The test checked their PIDs throughout the trials, the selected folder, verified package, current guard and readiness report. The relay took **24.34 and 23.34 seconds** to reach warm readiness after the monitor was ready. This includes its 10-second login grace period.

| Guest | Upper bounds for five committed detections to completed responses, ms | Median upper bound | Longest close to observation |
| --- | --- | ---: | ---: |
| Managed A | 60, 109, 216, 107, 96 | 107 ms | 215.94 ms |
| Managed B | 61, 110, 218, 101, 110 | 110 ms | 217.96 ms |

The workload wrote five separate 68-byte [EICAR test files](https://www.eicar.org/download-anti-malware-testfile/) without execute permissions. No test string ran. The start event is the committed scanner detection with matching path, signature and SHA-256. The end event is the committed `response_quarantined` after the vault transaction. This includes relay scheduling, independent rescanning, authorization, isolation and activity recording. Later guard checkpointing was checked separately.

A second SQLite reader sampled successive snapshots with a 4 ms sleep between polls. The upper bound runs from the start of the last poll before the detection was visible to the end of the poll that observed completion, rounded up to a millisecond. The close measurement runs from immediately after closing the file to observing completion. All elapsed times use the guest monotonic clock. No results were discarded from either run.

Each move required the expected claim and journal sequence, a missing original path, the original inode and digest in the private sibling vault, mode `0400`, private directories, metadata and a valid restore proof. The sixth input was group-writable. It had to remain unchanged and log a refusal, so an incomplete-response notification was expected. After opt-out, the second engine had to exit and a new detection had to remain alert-only. Manual restore returned the first file with the original inode, digest and permissions and consumed its proof. The independent guard advanced its checkpoint past the activity and the local chain verified.

Process pausing was off for all latency tests. In the policy-only guest, the pause primitive stopped a benign sleep process owned by the test. Its caller stayed busy until the independent rescue timer resumed the child after 6.008 seconds. This verifies one watchdog recovery path. It does not test a signature-triggered process pause or guarantee recovery if the timer also fails.

## Limits

- A [separate sequential cold test](../design-notes/RESPONSE-TIMING.md) took 12.92 seconds. The [preloaded worker](../design-notes/WARM-RESPONSE.md) needs spare memory. On-demand verification, startup, definition replacement, competing jobs, large files and a slow notification service can add delay.
- An earlier software-emulated QEMU run with the 500 ms relay interval took 197.79 seconds to warm and missed the target on all five files. Its median detection-to-completion upper estimate was 1.416 seconds and maximum 2.478 seconds. That experimental package extended two startup deadlines for emulation. The final KVM tests used the production deadlines and the 100 ms interval while the worker was active.
- The independent engines use the same ClamAV implementation and definitions. Repeating a scan checks the result and current file. It cannot compensate for a shared detection gap. Novel-threat heuristics remain advisory.
- This was a minimal guest with the rebuilt package extracted into the disk image, real systemd monitor, guard and FreshClam units, local definitions and a real user relay launched by the test. A headless `notify-send` substitute returned success. Network updates were expected to fail offline. The small system image reported platform visibility gaps, including unavailable UEFI data. There was no installer, graphical login, visible notification, browser sandbox, upgrade, full desktop or XFS test.

## Reproduce

From the HearthAV source directory use a normal build account with existing KVM access. Follow the [kernel and build prerequisites](VM-SHIELD.md#reproduce). The managed harness additionally needs the supported local Python and ClamAV installation, development headers, readable current official databases and trust certificate, D-Bus, FreshClam, dpkg-deb and 6 GiB of guest RAM. It stages the Debian-family paths used on the tested host. Supply `--headers /path/to/unpacked-headers` if required.

~~~sh
python3 -IB vm/check-managed.py --kernel /path/to/vmlinuz --kvm --race-only
python3 -IB vm/check-managed.py --kernel /path/to/vmlinuz --kvm --require-subsecond
python3 -IB vm/check-managed.py --kernel /path/to/vmlinuz --kvm --require-subsecond
python3 -IB vm/check-shield.py --kernel /path/to/vmlinuz
~~~

The [managed harness](../../../tests/vm/check-managed.py) rebuilds in temporary storage, stages a synthetic system and creates two ext4 images offline. QEMU uses snapshot disks, a sandbox, no NIC and no shared folders. It discards both disks on exit. The host never mounts them. Success requires both guest success markers and a clean QEMU exit. The timing option also fails if any warm upper bound reaches one second. Use the process exit code, even if the functional checks printed a pass. Omitting `--kvm` selects software emulation. `--long-startup` modifies the temporary package for slow emulation.

The three KVM boots used two virtual CPUs, QEMU 6.2.0, Ubuntu kernel `6.8.0-149-generic`, systemd 249.11, guest Landlock ABI 4 and ClamAV 1.5.5 with daily 28213 and 3,628,208 signatures. These SHA-256 values identify the test inputs. The temporary development package retains version 4.0.0 and is unsigned.

| Input | SHA-256 |
| --- | --- |
| Kernel | `f29d6eafc13229291e8307476c66b623685800b5a9ff402302ce9623bd8e0a9e` |
| Temporary Debian package | `89f6ec2057d423b7499b365c9a56844960b4ad310b7d02e79f3d79b7ee16a106` |
| Installed inventory | `e5e00c91f67171fa0b4bb9345b716ea77ed4cb7e025d687a2563ddfcf296a168` |
| shield.c | `7bd1240c54eef2fdb65b8a49bce90324c62d6118376f07bdf0589e32751aa5f5` |
