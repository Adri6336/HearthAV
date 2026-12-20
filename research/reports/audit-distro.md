# Guided Linux installer audit

Baseline `25a79b0` on the Pop!_OS 22.04 workspace with Python 3.10.12. I used generated files under temporary homes, simulated package and service states, and mocked subprocesses. No host services, package managers, registries, or other machines participated. The 18 existing installer tests passed. The cases below extend those checks. [Earlier VM results](../../HearthAV/VM-SETUP.md) apply only to the build identified there.

## Findings recorded before fixes

| ID | Impact | Observation and countercheck |
| --- | --- | --- |
| D1 | Automatic threat list updates can compete | With fresh definitions, an enabled and active FreshClam daemon plus an enabled timer produced an empty plan if the boot service was disabled. The same happened with only the boot service alongside the daemon. The existing three-unit case correctly stopped both jobs. An active but disabled daemon alongside a timer was also accepted. |
| D2 | SteamOS failed to request repairs | With a current daily file and both main and bytecode missing, the launcher went directly to the desktop. The scanner requires all three lists. |
| D3 | The default install can fail after authorization | With a simulated x86-64 host, the required kernel files and payload, and a desktop account under `/srv/users`, setup offered Unified. The core transaction rejected the same account before installation because it requires `/home/<login>`. |
| D4 | Misleading background status | A recent status record with an engine string and matching service PID passed startup verification even when its phase was stopped. During a reload the monitor retains the previous engine details. |
| D5 | Upgrade rollback can lose the previous scanner | With the replacement watch failing to start and the subsequent disable request failing too, rollback exited before restoring the old app. After the temporary directory closed, only the new copy remained. |
| D6 | Upgrade or removal can leave the previous core disabled | With the desktop service successfully disabled, a simulated failure stopping the recovery unit returned before any attempt to restore service. No files had changed. |

The D1 service probe also treated a successful `is-enabled` query with output `static` as proof that the service starts independently. A regression fixture distinguishes this from `enabled`. D2 includes a current, unrelated `daily.cid` file so that a broad wildcard does not count as a real update. Each of the eight new test methods failed at least one assertion on the original implementation.

## Second pass

- **D1** — With the first fix in place I simulated all 32 combinations of daemon enabled/active, timer enabled/active and boot job enabled. Two plans still proposed changes before recognizing an active but disabled timer. Those combinations need review before changing any units.
- **D6** — Reviewing the later failure path also showed that replaying previous files always enabled and started the core. Recovery should preserve both choices independently, including an intentionally inactive service.
- **D7** — A simulated native profile carried over to SteamOS retained sign-in monitoring with terminal setup. This would invoke host service commands during a scanner-only update. A separate SteamOS-to-native transition updated the menu but left an enabled desktop icon pointing to the old launcher. In both checks the applications and home directories were fixtures.
- **D4** — After enforcing the phase check, a second sequence progressed from stopped to loading to monitoring with 72-hour-old signatures. Setup accepted that stale report before the healthy record. This requires the same freshness check as the scanner.
- **D7** — In a further transition test, replacing the desktop shortcut with a local edit after initial validation let the new launcher overwrite it. The publishing step must recheck that the shortcut still belongs to the installer.

## Source changes and verification

| ID | Fix | Regression evidence |
| --- | --- | --- |
| D1 | Distinguish persistent service enablement from static timer targets. If the daemon is enabled, remove only the enabled competing jobs. Ask for review on conflicting temporary schedules. Recheck the plan after authorization. | With complete definitions, the 32-state model produced 14 daemon-only outcomes and two timer-driven outcomes. Each accepted plan reached a stable state with no second change needed. The remaining 16 ambiguous or incomplete arrangements stopped for review. A separate stale timer case also stopped. |
| D2 | Check each required list by its exact filename, type and nonzero size before deciding to skip the separate online update. Keep the 24-hour SteamOS refresh interval. | Complete lists only launched the offline container. Omitting any one list triggered the updater first, as did a daily list 24 hours old or dated in the future. |
| D3 | Use the same account eligibility check before recommending Unified and again in the privileged transaction. | Standard accounts passed the simulated x86-64 offer. A custom home, unknown user, ARM64 and SteamOS did not receive it. |
| D4 | Read a bounded private status file and require a matching current PID, fresh heartbeat, monitoring phase, loaded signatures, database version and current definition timestamp. | Simulated stopped, loading, 72-hour-old and two-hours-ahead reports waited. Only the subsequent healthy report completed startup. |
| D5 | Restore the prior application and menu entry in a cleanup block even if stopping the replacement service fails. | The second failure remained visible and the previous application survived temporary directory cleanup. This tests file recovery. A failed systemd operation can still need administrator attention. |
| D6 | Track prior enablement and activity independently and restore those settings after either service preparation or file publication fails. | Four service states crossed with two simulated failure stages passed. No files were published in the stop-failure case. |
| D7 | Refuse an upgrade to SteamOS while an earlier native service is configured. Recheck the desktop shortcut before changes, update it when the launcher changes, and restore the original on rollback. | Mocked service profiles stopped before installation. A failed switch restored the original, then a successful switch installed the new launcher. Repeating the local edit test preserved both the edited shortcut and the old menu entry. |

From the repository root, the following command ran 29 tests successfully, including the original 18. The bundle test built a temporary scanner-only installer twice, compared the bytes and checked its help output. It did not run installation.

```sh
python3 -IB -W error::ResourceWarning -m unittest discover -s HearthAV -p test_setup_desktop.py -v
```

## Compatibility evidence and boundaries

- Ubuntu, Debian, Pop!_OS and Linux Mint fixtures selected APT. Fedora selected DNF. SteamOS selected Podman. Each fixture also rejected an absent manager and a simulated Landlock ABI below 3. Separate routing tests rejected unsupported and read-only Fedora cases.
- These checks exercise routing, planned commands, state transitions and disposable file operations. They cannot establish repository package availability, real service behavior, reboot persistence, SELinux policy compatibility, native code support on other CPUs or live desktop behavior. Repeat the lifecycle tests in [VM-SETUP.md](../../HearthAV/VM-SETUP.md) on newly built media before expanding platform claims. Test SteamOS Desktop Mode on installed hardware as well as a recovery environment.
- The source edits leave signed downloads unchanged. `HearthAV/install.sh` prefers an adjacent prebuilt setup bundle when present. A newly built bundle is required to validate these changes in the packaged installer.
