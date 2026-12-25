# HearthAV 3.0.0 validation

**16 December 2026 UTC.** The final Debian package SHA-256 was `1951d694b7dfdb3b28d29b9d966f10d337533c87855947e8aa41d1d8cf81a406`. The guest installed those bytes with the sudo wrapper. This is a developer test report. The VM used harmless fixtures. No live malware or physical firmware tests were involved.

## Setup

An offline QEMU/KVM preparation guest populated a 38 GiB virtual ext4 system from [System76 Pop!_OS 22.04 build 58](https://iso.pop-os.org/22.04/amd64/intel/58/pop-os_22.04_amd64_intel_58.iso), SHA-256 `4e1c5e391062c79dc611ce383c2a709fecac36798ebd81444a734fd41252608e`. It applied matching distro kernel and ClamAV packages. The test guests used separate disposable overlays with six virtual CPUs, 9 GiB RAM, kernel 7.2.15-76070215-generic, systemd, GDM, GNOME X11, GTK 3.24, Python 3.10 and ClamAV 1.5.5. QEMU booted the distribution kernel directly. No guest network, host mounts or physical disk passthrough were used. Input media were read-only. No HearthAV installation was performed on the host.

Database 28212 with 3,628,210 signatures was staged from existing official definitions. FreshClam was enabled and running. Online downloads were outside this run. See the [earlier online test](POP-VM-TESTS.md) and [earlier UEFI run](UEFI-VM-TESTS.md) for their separate scope.

## Findings

| Check | Result |
| --- | --- |
| Pop!_OS test suites | All 124 passed. The counts were 13 core, 12 audit, 10 decisions, 27 security, 15 resilience, 14 platform, 13 offline reader, 6 hardening, 7 adaptive and 7 response tests. |
| Sandboxed scanner | Clean text, EICAR and ZIP containing EICAR behaved as expected with Landlock ABI 10. The worker applies its memory and socket restrictions before signature loading. |
| Installation and reboot | The wrapper verified package integrity and returned success. A new guest boot ID, active monitor, guard, FreshClam and desktop relay, saved economy setting and surviving profile samples were verified. Guard health returned ready with no prior incident. |
| Live automatic quarantine | The monitored test download matched EICAR. An independent rescan moved just that file to the vault. A plain file and a .pth review fixture stayed in place. Restore returned the original SHA-256. The verified activity chain recorded the response. |
| Pause and crash recovery | Only a private copy of the guest's harmless sleep program was targeted. Its state changed from sleeping to stopped and back. When the test responder was killed during the pause, the timer resumed the child. The pause primitive was tested separately from the signature gate. No malicious executable was launched. |
| Tamper and outage | A deliberate system monitor stop triggered the relay and `monitor_inactive` in the guard. Changing root-owned preferences.py from 0644 to 0600 triggered a critical package alarm naming the file. After restoring its mode, verification and live health recovered. The incident remained in history. |
| Desktop | The installed GTK app opened all four views in GNOME. A settings change and reversal succeeded. The [overview](../../images/HearthAV-overview.png) and [advanced screen](../../images/HearthAV-advanced.png) are captured from the rendered guest window. A review in the screenshot came from the temporary Debian test environment. |
| Removal | The managed uninstaller returned 0. The launcher was gone and the uninstaller preserved user state and the FreshClam service. |
| Debian 13 user space | In a restricted test root inside the Pop!_OS VM, Python 3.13.5 and ClamAV 1.4.6 LTS passed the three scanner self-checks and all 14 adaptive and response tests. The runtime ran as UID 1000. Debian packages were checked against the authenticated trixie archive index using the [Debian 13 archive key](https://ftp-master.debian.org/keys.html). This was a user-space test on the Pop!_OS kernel. |
| Separate boot | Guest loop volumes presented ext4 root, ext4 boot and FAT EFI read-only. An initial minimal layout reported five gaps including inaccessible lost+found and missing directory prefixes. After recreating the fixture on guest disk with the missing directories and without an empty lost+found, collection hashed all six protected files, returned zero gaps and the unchanged comparison returned 0. Altering one copied System.map produced one named change and exit 1. No new sudo timestamp remained. A real inaccessible directory can still produce a gap. |

A preliminary tmpfs-backed loop fixture logged two loop write errors during unmount. The split-volume test was repeated from guest disk. The main guest operating system and test programs ran from separate storage. No physical machine was scanned as an offline target.

## Performance and learning

- The same active monitor used 0.52% versus 1.04% of one virtual CPU in two 25-second idle samples, economy then performance. Process mapping counts were 24 and 144. This measures the Python monitor's CPU ticks, excluding the separate scanner, guard, UI and updater. No watt-hour, battery-runtime or statistically significant speedup claim is justified. One idle native worker showed roughly 968 MiB resident with this database. A second scan can temporarily raise memory use.
- Two live numeric profiles totaled 6,246 bytes on disk before reboot. A deterministic guest smoke benchmark used 2,000 synthetic vectors and took 119.59 microseconds of process CPU time per update in one run. Mean reconstruction loss went from 0.09555 over the first 50 inputs to 0.00371 over the last 50. With simulated warm-up age, none of 250 similar synthetic inputs triggered and the chosen contrasting vector did. The real monitor remained in warm-up. This is a mechanism test with synthetic data, with no measured accuracy on unknown malware.
- Earlier candidates exposed an obsolete package in a test bundle, validation order breaking the malformed-launcher test, low-contrast header icons and a shutdown false alarm. The package validator rejected the mismatched bundle. Fixes were followed by rebuilding, testing a fresh overlay and repeating reboot. An early screenshot capture using a GDK readback hit a Cairo assertion. Rendering the GTK window to a Cairo image surface succeeded.

### Repeat the automated tests

Use an isolated disposable Linux account with suitable GTK, ClamAV and current official signatures. Run from the extracted source directory with the matching Debian artifact. No test suite needs sudo. Guest system integration, GUI, recovery and service interruption checks were performed separately.

~~~sh
for test in tests.py test_audit.py test_decisions.py test_security.py test_resilience.py \
    test_platform.py test_offline_reader.py test_hardening.py test_adaptive.py test_response.py
do
    /usr/bin/python3 -I -B "$test" || exit 1
done
./hearthav self-test
~~~

These results cannot establish how often HearthAV detects a novel threat. A compromised OS can falsify live sensor data. Preserve independent baselines, backups and logs.
