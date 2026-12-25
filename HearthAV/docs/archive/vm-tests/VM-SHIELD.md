# Kernel execution barrier in a disposable VM

**16 December 2026 · Linux x86-64 · Unreleased development sources**

These measurements cover the implementation in `b5f6df7`. See the [follow-up guest results](VM-MANAGED.md) for stricter XDG validation and the dedicated-volume option.

Three fresh guest boots passed. In each, the guest denied all 100 timed direct launches from a marked directory and allowed a control outside the selected tree. The program under test was a harmless [compiled fixture](../../../tests/vm/probe.c). The guest ran the [rebuilt helper](../../../native/shield/shield.c) with the [actual systemd template](../../../system/hearthav-shield@.service) and no unit overrides.

The key result was a correction to private folder coverage. Before the split, a new directory with mode `0700` produced a gap and the fixture still ran after a 2.2 second wait. The service account lacked access. The [registration child](../legacy-core/SHIELD.md#why-this-needs-elevated-access) now uses the enrolled account’s directory access. The same launch after observed registration returned `EPERM`. There remains a window between folder creation and registration. [Inode marks do not cover new descendants automatically](https://man7.org/linux/man-pages/man7/fanotify.7.html).

## Results

The first three columns of timings cover only the execution system call through the denial return. They use guest monotonic time, the lower median and the 95th ordered observation. Status timings use the guest uptime clock in 10 ms increments, with a separate 10 ms polling interval. They include test orchestration and status publication. They do not measure the exact instant the kernel installed the mark.

| Boot | Median | 95th | Maximum | Denial count visible¹ | New private folder visible | Moved tree visible |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0.651 ms | 2.531 ms | 8.844 ms | 90 ms | 120 ms | 110 ms |
| 2 | 0.566 ms | 2.105 ms | 11.557 ms | 110 ms | 110 ms | 110 ms |
| 3 | 0.552 ms | 2.004 ms | 10.566 ms | 110 ms | 110 ms | 100 ms |

¹ After the timed series, the test measured the interval from starting a separate private-subdirectory probe to seeing a total of 101 denials. Each folder trial waited for the expected registration count, then required the actual launch to fail for the correct reason. Every measured denial and each awaited counter change must finish within one second in this harness.

| Test | Observed on each boot |
| --- | --- |
| Identity and confinement | Listener UID 980. Registration child real and saved UID 980, effective and filesystem UID 1000. Both showed no-new-privileges, seccomp filtering, and zero effective, permitted, inheritable and ambient capabilities. Only the three setup bits remained in the bounding set. The registrar had one more filter. UID 1000 could not signal it. |
| Selection and controls | The private XDG folder `Téléchargements` and a preexisting private child were marked. A control in the literal `Downloads` directory ran. The fixture in the selected folder ran before startup and after stop. |
| Dynamic enrollment | The directory count rose from 2 to 3 after creation, then to 5 for a moved-in tree. Both new targets returned `EPERM`. Moving in a world-writable folder raised a gap and left the count at 5. |
| Actual kernel queue overflow | Only in the guest, the test reduced the inotify limit for the next service start, restored the limit, paused registration and generated ordinary file events. The listener still denied a marked launch. On resumption the overflow appeared. Further registration stopped. Restart found the later folder and its fixture was denied. This exercised inotify overflow only. |
| Settings and process failures | Moving the XDG configuration raised a gap. After a clean restart, loss of the registration child also raised a gap. Established denials and the out-of-scope control continued to work. |
| Separate kernel mount control | With the service stopped, a guest-only bind mount reported `noexec,nosuid,nodev`. The first direct launch under a fresh private subdirectory returned `EACCES`. This independent policy requires [mount and quarantine planning](../legacy-core/DOWNLOADS-MOUNT.md). |

## Reproduce

From the HearthAV source directory on an x86-64 Debian-family machine, use an ordinary build account and a readable kernel image from a trusted distribution. The harness needs Python 3, a C compiler with static libc, Linux headers, static BusyBox, systemd, journalctl, systemctl, util-linux setpriv, mke2fs, QEMU system x86 and SeaBIOS. Use a kernel with built-in virtio PCI and block, ext4, devtmpfs automount, cgroups, fanotify permission events, inotify, seccomp and Landlock ABI 3 or later. This minimal guest has no initramfs.

~~~sh
python3 -IB vm/check-shield.py --kernel /path/to/vmlinuz
~~~

The [harness](../../../tests/vm/check-shield.py) also accepts `--qemu`, `--lib-path`, `--bios` and `--firmware` for locally unpacked QEMU distribution packages. These paths select programs and libraries that execute on the host, so use trusted inputs. The script builds in temporary storage, stages a synthetic account database and a minimal systemd userspace from local distribution binaries, builds an ext4 image offline, and boots a [QEMU snapshot](https://www.qemu.org/docs/master/system/invocation.html) with software CPU emulation. It attaches no NIC or host directory. The host never mounts the image. A 100-second host timeout, absent success markers or a failing guest status make the check fail. The guest disk and snapshot are discarded after the run.

Test environment used Ubuntu kernel `6.8.0-149-generic`, systemd 249.11 from Pop!_OS 22.04, QEMU 6.2.0 TCG, SeaBIOS 1.15, one emulated CPU and 512 MiB RAM. SHA-256 identifies the inputs.

| Input | SHA-256 |
| --- | --- |
| Kernel | `f29d6eafc13229291e8307476c66b623685800b5a9ff402302ce9623bd8e0a9e` |
| shield.c | `195ff61f66278291c02e1f0c04af587f49f717e5183393eb2055f8b568af6425` |
| Unit | `bb87b23a50de42c5dc957db00316725020e44b48f20f429233a27efb57014f5a` |
| check-shield.py | `d7bb8c3e937fb99573cd9a65c8b50f73ea829093cfa9e4b6f80772ecd7c17a00` |
| probe.c | `195f9c751e672586475ef7717e5fccb084e0325c1314fd573c0afd02192c18bd` |

These are repeated benign functional tests on one kernel, filesystem and virtual hardware profile. They do not establish real-world latency bounds, novel-threat recall, false-positive rates or security of an entire managed desktop. The guest omitted the package installer, GUI, scanner and independent guard. [Monitor and relay experiments](../design-notes/FAST-DETECTION.md) and [quarantine timing](../design-notes/RESPONSE-TIMING.md) were separate. Test additional kernels, XFS and Btrfs, concurrent load, full upgrades, watchdog failure and the complete managed session before release.
