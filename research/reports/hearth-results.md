# HearthAV audit results

20 December 2026 · Baseline `259828d` · Integrated application tree `5811bf3`

**Keep this build in evaluation.** The audit improved file inspection, recovery, resource use and installation. It also found ordinary activity that reliably triggered urgent alerts. Keep automatic actions opt-in. These tests cannot establish a detection rate against advanced attackers or rank HearthAV against other antivirus products.

The [journal](hearth-audit.md) records the tests, failed hypotheses and remaining questions. Each experiment identifies its own code revision. The measurements below span multiple revisions. They do not represent a single test of the final binaries.

## What changed and how it was measured

| Area | Result | Limits |
| --- | --- | --- |
| Busy monitor | In the [large ZIP control](../benchmarks/hearth-queue.json), six small marker decisions took 11–20 ms with the extra worker channel, down from about 58 seconds. | The archive still needed about 60 seconds of worker CPU. Assistance depends on available memory. |
| Idle CPU | With 36 sleeping helpers, the [confirmation study](../benchmarks/hearth-idle-ic.json) measured 0.583% to 0.474% of one CPU on Arch and 0.696% to 0.574% on openSUSE. The inspection and publication counts stayed constant. | Measures monitor CPU on two guest systems. No battery or power estimate. |
| Limited RAM | On eight 1,536 MiB [paired intervention runs](../benchmarks/hearth-overlap.json), a second manual scan returned exit 2 with an explanation and the monitor survived. Each baseline counterpart lost its initial worker. | A deferred scan needs another attempt. Individual workloads and memory controllers differ. |
| Quarantine | [136 interrupted operations and 136 observation boots](../benchmarks/hearth-vault-cut.json) preserved exactly one intact note and a valid history each. All 56 requested recoveries succeeded. | Eight interruptions immediately after rename showed the prior location after reboot. Consult Activity before intervening. Virtual ext4 disks cannot establish physical power-loss durability. |
| Arrivals | [Four Fedora runs](../benchmarks/hearth-arrivals.json) preserved incomplete stop counts, covered 2,400 paths after restart, recovered a replaced watch and checked the final revisions after edits. | A check on an intermediate revision can still record an error. The scheduled walk timestamp does not track every live save. |
| Installed monitoring | [100 timed controls](../benchmarks/hearth-endurance.json) across five guests had a median of 50.877 ms and maximum of 79.222 ms to the signature record. All paired notes were quiet at two seconds. | Polling resolution was 25 ms. Two extra signatures lacked timing evidence. Testing stopped early to conserve compute. No 55-round series completed. |

## Efficacy and alert burden

The red team used generated inputs, inert [EICAR controls](https://www.eicar.org/download-anti-malware-testfile/) and ordinary vendor files. The blue team checked retention of evidence, interruptions, safe defaults and recovery. No live malware was used. A test marker confirms a particular scanning and reporting path. A review, a signature match and an incomplete check have different meanings and can overlap.

The [distribution comparison](../benchmarks/hearth-distribution.json) used the same frozen definitions and alternating scan order. Counts below refer to candidate `1d73fc3`. The partial Pop!_OS numbers cover four of eight partitions. No interrupted partition contributes.

| Image | Checked | Inaccessible | Signature hits | Reviews | Limits |
| --- | ---: | ---: | ---: | ---: | ---: |
| Mint 27 | 248,507 | 34 | 0 | 608 | 1,002 |
| Pop!_OS 26.04, partial | 73,247 | 14 | 0 | 265 | 240 |

The baseline had 1,015 Mint limits and the same 608 reviews. A later replay on two complete Mint partitions removed 128 standalone probe limits, preserving the other recorded findings there. The images do not have verified per-file malware labels. The study cannot estimate false positives or missed threats from these counts.

**Urgent alert burden remains a release concern.** In [40 controlled Fedora sessions](../benchmarks/hearth-notice-documents.json), all 24 catalog, indexing and archive tasks generated an urgent notification request. None of 16 metadata or lookup sessions did. Home scans also triggered trap alerts in the [journal](hearth-audit.md) under I36–I38. The revised explanations distinguish trap activity from a file signature. There is no blanket exception for backups, indexers or HearthAV. A file access event alone does not establish which process read the file.

## Compatibility boundaries

- Ubuntu 22.04 HWE, 24.04 and 26.04, Debian 13 and Fedora 45 supplied the five installed monitoring environments. Kernel hooks and coverage vary. Stock Ubuntu 22.04 with kernel 5.15 and Debian 12 with kernel 6.1 failed preflight because the running Landlock ABI was insufficient. The HWE and Debian upgrade paths passed.
- Mint Cinnamon and Pop!_OS COSMIC passed live desktop lifecycle checks. Rocky 10.3 passed installed upgrade, reboot and removal checks. Fedora Workstation exposed [storage and rollback issues](../benchmarks/hearth-setup-storage.json). Allow room for package transactions and definition updates.
- Arch, openSUSE and Alpine had portable checks. Alpine OpenRC coverage is distinct from the installed systemd service. [Emulated architecture checks](../benchmarks/hearth-cross-abi.json) used extended startup budgets. They do not establish performance on physical hardware.
- [SteamOS 3.8.14](../benchmarks/hearth-steam-reopen.json) provides manual home scans through Podman. Wayland and XWayland opened with a loopback-only scanner. The updater is separate. The new progress window passed a [private display test](hearth-steam-progress.md). Its real offline behavior and a reconnect with a missing list still need verification.

## Remaining limits

The [managed cold tests](../benchmarks/hearth-managed.json) include a 1,019.44 ms observation against a one-second target. [UDP reporting tests](../benchmarks/hearth-udp.json) passed on 12 hardware-accelerated trials. Two software-emulated Linux 7.2 trials had incomplete counts. Their results cannot establish enforcement behavior. Larger real-world benign workloads, native hardware measurements and independent labeled testing remain necessary before making broad protection claims.

This merge changes source and research records. It does not replace or re-sign the published release artifacts. Follow the [verification guide](../../HearthAV/VERIFY.md) before distributing a build.

The final staged check at `5811bf3` passed 1,458 main tests and 41 additional tests across four suites. Native scanner, policy, path, mount, descriptor and sandbox checks passed. The subsequent commits added research records only.
