# Linux installation and removal audit

Source baseline `259828d` on Pop!_OS 22.04 x86-64, Linux 7.2.15, Python 3.10.12. The initial guided installer suite passed all 36 methods. A read-only host preview stopped at its existing-installation check. The portable report found GTK, a compiler and three database files. Neither observation establishes a successful installation.

## Experimental protocol

Exercise each installer as an ordinary user. Keep generated files in disposable homes. Substitute the package manager, registry, authentication, services and system directories. Assert exactly which commands the installer requests and which files survive each failure. Exercise normal transitions as controls and repeat the original suite. Keep new source results separate from the [earlier guest boots](vm-lifecycle.md) and from the unchanged signed release. Each entry below records the observed behavior and the acceptance check before the corresponding source edit.

## First observations

| ID | Impact and evidence | Acceptance check |
| --- | --- | --- |
| P1 | High. Rejecting the first simulated sudo request in the single-account installer left three newly generated decoys in an otherwise empty test home with Documents. The guided edition already cleans up rejected transactions. | No decoys on a rejected request, definition failure or staging failure. Retain earlier records. Provision before the system monitor starts because its home is read-only. Remove only confirmed untouched generated files on successful removal. |
| P2 | High. The single-account installer requested daemon enablement without checking for the competing FreshClam timer or one-shot service. Debian's [package inventory](https://packages.debian.org/trixie/amd64/clamav-freshclam/filelist) includes all three units. | Stop for review if an alternate updater is enabled, running or in transition. Preserve normal installs where the two alternate units are absent, static or dormant. |
| P3 | High. In guided setup a previously planned daemon enable was sent for authorization even though a valid enabled timer was now active. The no-package path replayed its old plan. Service probes also treated nonpersistent schedules and query failures like disabled units. | Refresh the plan immediately before service changes. Preserve a valid timer, detect ambiguous states, and keep the existing Debian conflict repair. |
| P4 | Medium. A distribution fixture with Fedora as its primary ID and Debian in ID_LIKE chose APT. A derivative with two competing package families also chose APT. | Follow [os-release](https://www.freedesktop.org/software/systemd/man/latest/os-release.html) by using the primary ID first. Stop on ambiguous derivative profiles and known immutable variants before scheduling packages. |
| P5 | High. The standard system installer checks the legacy home layout but does not check for the account’s guided preview or its separate system core. The reverse order is already refused by guided setup. | Reject conflicting guided components before system installation. Preserve the system removal path and separate core package workflow. |
| P6 | Medium. The optional Debian builder accepts CPython 3.11–3.13 for bytecode named with the 3.10 [cache tag](https://docs.python.org/3/library/sys.html#sys.implementation). The optional session launcher, site hook and compatibility LSM builder target 3.10. | Reject mismatched optional builds before publishing a package and express the required minor version in the optional package metadata. Preserve ordinary desktop builds on newer interpreters. |
| P7 | High. System removal stops the session relay but omits the installed Bash inspector service. The guided edition removes its startup entry but an active inspector observes only its preference file. | Stop the matching system-package session unit on removal. Confirm that an already-running preview listener stops after its application is removed. Preserve user settings and history. |

## Follow-up observations before further changes

- **P5 check.** A normal guided preview marker in a temporary home was ignored by `legacy_layout`. No commands were required to reproduce this.
- **P7 counterevidence.** The first review missed a separate source-inode poll in `bash_inspector.run`. It already requests shutdown within the next two-second timer callback on source removal. The narrower system-package gap is the absence of an explicit service stop before package changes. Test the existing self-stop as a second safeguard, including an in-place update. No real clipboard is needed.
- **P8, high.** In guided removal, adding a personal text file to the staged app and editing the menu shortcut from the simulated confirmation callback caused both to disappear. Revalidate the recognized inventory after prompts and service changes. Delete only verified entries. Preserve additions, replacements and independent edits.
- **P9, medium.** After preflight, editing a legacy v1 launcher caused the new contents to be moved to the disabled backup by the eventual system installation. Check the legacy layout again at migration before touching the previous service or launcher.
- **P10, medium.** Failure at the final replacement of a private decoy state file left one unrelated temporary filename. Returning zero from the decoy file writer left its target on disk. Track each new file through completion. On failure discard only the original unpublished file, preserving any independent replacement.
- **P11, high.** Interrupting manifest publication left two generated credential fixtures on disk without a usable manifest in a fresh test home. Roll back only newly created, unchanged fixtures. Preserve earlier records and local edits even when provisioning only partially succeeds.

### P12 — critical setup failure

The integration team observed a scanner-test failure on a new Ubuntu 24.04.5 guest with the baseline source-built installer whose SHA-256 starts with `1799d195`. Local inspection confirmed that `desktop.ICON` exists while `desktop.GdkPixbuf` does not. The shared GTK module imports the image loader. Both native and SteamOS use the same setup check, so this exception prevents both from reaching the scanner self-test. The previous 36 tests mocked the entire subprocess. Execute the actual check against a staged desktop without a display, load the actual SVG, require the current-definition engine test, and confirm failure if the SVG is missing.

### Changes while setup waits

- **P13, high.** Editing the user monitor unit at the removal confirmation left a unit in place but removed the application, without any service command. Require the expected file before stopping and again before unlinking it. On independent edits stop maintenance without replacing the local unit.
- **P14, high.** Editing the menu launcher while the final administrator operation was pending caused rollback to replace that local edit with stale bytes. Record which launcher was actually published, preserve independent changes, and restore the previous application and monitor on failure.

### Post-installation state and load checks

| ID | Evidence at baseline | Acceptance check |
| --- | --- | --- |
| P15 | High. In a temporary home a shortened private key was silently replaced and a second credential fixture appeared. A malformed manifest was silently replaced with an empty one. Private reads open the object before checking its type. | Require bounded, stable reads of private files. Distinguish absence from damage. Leave unverified state alone and report failure. |
| P16 | Medium. With an empty status report, `decoy status` created two decoys and a new state folder. With a stopped monitor and an old active subreport, it still printed active. | Keep the query read-only, report live status only from a current monitor, and label inactive counts as configured. |
| P17 | High. A simulated full watch allocation table left zero file watches and zero sockets but an active report with two managed decoys. A simulated kernel overflow emitted no coverage error. | Separate the number of configured traps from the number actually watched. Make unavailable watches and event loss visible without triggering a threat verdict. |
| P18 | Medium. A queue of 64 mocked, inert local connections was completely processed in a single monitor iteration. The loop had no bound. The file-event reader could perform eight 64 KiB drains before yielding. | Bound service per iteration, close accepted connections even when attribution is unavailable, and leave queued work for subsequent cycles. Report true kernel loss separately. |

P15 follow-up found that an unchanged repeat provision replaced the manifest inode. With synchronized writes this would add unnecessary I/O at each restart. Require byte-identical rechecks to leave the state file and its inode unchanged.

P16 follow-up found that `decoy retire` promises activation after a wait. The running monitor reads its trap inventory only during startup. The command must distinguish a saved configuration from active monitoring and explain when a restart is necessary.

**P19, medium.** A synthetic process tree with one process and 10,000 inert descriptors required 10,000 link lookups for a single notification with no matching owner. The TCP and file attribution paths have the same nested traversal. Bounding the number of notifications alone still permits lengthy stalls. Limit best-effort attribution time per monitor iteration, preserve the underlying event with unknown attribution when the budget expires and report budget exhaustion separately from notification loss. Use deterministic fake clocks and descriptor iterators.

### Package inventory and administrator recovery

- **P20, medium.** A failed package database query was interpreted as 12 missing APT dependencies or 11 missing DNF dependencies, with one process per package. The Pop!_OS guided APT probe took 392 ms in one local trial. One read-only batch with the same packages and one extra absent fixture took 32 ms. Verify one bounded batch per platform, preserve exactly the missing package list in plan order and stop before authorization on malformed responses or unavailable tools. Include native, foreign and architecture-independent packages. Follow [dpkg-query exit status and format](https://manpages.debian.org/trixie/dpkg/dpkg-query.1.en.html) and [RPM package query output](https://rpm.org/docs/6.0.x/man/rpm.8).
- **P21, medium.** A simulated system-owned desktop receipt containing a JSON array or null raised an uncaught AttributeError. A receipt with only a floating-point account number incorrectly indicated ownership. Stop with a controlled explanation unless the receipt has the original account and inventory format. Retain the existing verification of actual files at the administrator step.
- **P22, high.** A simulated failed core removal followed by a timeout in the first service cleanup bypassed all remaining rollback, including restoration of the former application files. Attempt each cleanup independently, restore the prior inventory and service settings and report that maintenance failed. Do not claim a running replacement after incomplete rollback.

### Packaging controls after the first combined rerun

- **P12, release follow-up.** The unchanged signed installer has SHA-256 `fb896721e3063be0a009a3ee0e74d15f83075a9bf62e903b57a1a9967c1b36b3`. Extracting only its Python files and SVG assets into a temporary home and running its exact check with a mock engine returned 1 with the same missing `desktop.GdkPixbuf` error. No installer transaction was run for this artifact. Its `--version` string is also the rebuilt branch’s version. The signed release requires a new build, validation and a separate release decision.
- **P23, medium.** The [single-account boot service](../../HearthAV/system/hearthav-monitor@.service) permits Unix sockets and writes under the private state directory. It denies TCP sockets and makes the rest of the home read-only. A simulated boot policy therefore rejected both attempted listeners, because the Unix path was in the cache directory. The guided user service has neither restriction. Preserve the sandbox, keep Unix monitoring where permitted, distinguish unavailable and intentionally unsupported capabilities, and retain the guided configuration and file watches.
- **P24, medium.** A collision at the Unix endpoint caused the monitor to choose a new path. An injected read-only filesystem error on updating the synthetic configuration left that file pointing to the old location. Both the initial and the next startup described the listener as fully covered. Preserve the unrelated file, report partial coverage, retry failed work on restart and keep the earlier saved endpoint if no changes can be applied.

## Results and scope

The corrections through `d9f5264` are local source changes. The [integration journal](hearth-audit.md) identifies the combined builds and final guest results. These controls demonstrate behavior under the conditions below. They do not estimate real-world detection rates or prove resistance to advanced intrusions.

### Compatibility evidence

| Platform | Kind of evidence | Result and limits |
| --- | --- | --- |
| Ubuntu 24.04.5, Debian 13 and Fedora 45 Cloud, x86-64 | Fresh KVM guests run by the integration team, [image identifiers](../../HearthAV/VM-SETUP.md) | Each failed the baseline installation at the GTK icon check. No core, user monitor or app remained. After retrying with the distribution build from `890ce21`, all three passed the [installed-state checks](../../HearthAV/vm/desktop_lifecycle.py). The background alert fired. A manual scan detected all three EICAR controls, including nested ZIP, and left the ordinary file unflagged. Quarantine and restore preserved its bytes and mode 0640. The retry used the dependencies installed by the baseline attempts. Fedora Cloud with a test desktop does not validate every Workstation configuration. |
| SteamOS recovery environment, x86-64 | KVM guest with rootless Podman run by the integration team | The `890ce21` installer completed the initial home-only setup. Scanner and updater container arguments were also checked in isolation. No claim of native system monitoring or physical Steam Deck testing. |
| Pop!_OS 22.04, x86-64 | Local, unprivileged, isolated files and live Linux APIs | Real package reads, GTK SVG decoding, temporary Debian archives, file watches, Unix sockets, localhost TCP and the staged scanner test passed. No replacement of the existing host installation. |
| Mint, Ubuntu/Pop!_OS derivatives, mixed ID_LIKE values, read-only Fedora variants | Simulated release and manager data | Primary IDs and unambiguous families route to APT or DNF. Ambiguous, unknown and known immutable profiles stop. SteamOS uses its separate container path. These are planning checks. |
| arm64, ppc64le, riscv64 | Modeled APT architecture names and code review | Native package records are distinguished from foreign-architecture packages. No native execution or CPU compatibility verdict. The guided core and Bash inspector native helpers target x86-64. Arch and openSUSE portable builds remain untested here. |

The unsigned baseline installer from `259828d` was `1799d195dc20cc2f8efc738a0660e5d3ddbd10a2cd4799614a1e1470e7f6e1e8`. The distribution-only installer from `890ce21` was `1625a15294f68937800810128137bf2146633793c24f039b16f8ff4e7f1bc28a`. The later local suite uses `d9f5264`. Do not extrapolate an earlier guest pass to later code or the signed download.

### Checks against the acceptance criteria

| IDs | Corrections and controls |
| --- | --- |
| P1, P5, P7, P9 | Simulated authorization, definition and package failures leave no new decoys. Initial provisioning follows package success and precedes service activation. Guided components block overlapping installation. A changed launcher stops migration. Removal explicitly stops both user units. The inspector timer detects replacement, removal and in-place edits. Only mocked clipboard data was used. |
| P2, P3 | A single [systemctl show](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html) snapshot distinguishes missing, disabled, static and active services. All three clean native guests returned status 0 with three not-found blocks. After package installation the daemon was enabled and active and both alternatives were disabled and inactive. Across 64 modeled enabled/active combinations with current definitions, five needed no work, 19 reached a consistent state after simulated repair and 40 stopped for administrator review. The single-account package requires the daemon alone. |
| P4, P6, P20 | Guided setup queries dependencies in one batch and refuses ambiguous records. A Fedora 45 guest RPM fixture returned exit 1 for one missing package and exit 2 for two, with both installed names and missing diagnostics in stdout. Modeled APT/DNF errors, missing tools and timeouts stop before authorization. Optional launcher bytecode must match CPython 3.10. The ordinary build keeps its broader interpreter compatibility. |
| P8, P13, P14, P21, P22 | Inventory checks repeat around confirmation and service changes. Removal unlinks recognized entries individually. Independent files and edited launchers survive the tested transitions. Malformed receipts stop with a controlled message. In the simulated rollback a timeout and a missing command did not skip restoring the previous files and settings. A real service manager outage can still prevent restart. |
| P10, P11, P15 | Short writes, failed publication and independent replacements preserve unrelated files. Failed initial publication rolls back new unchanged files. A missing or damaged key, corrupt inventory and special file fail safely. Repeated identical provisioning performs no state-file publication. |
| P12 | The isolated staged check uses the GTK image loader directly and fails when the SVG is removed. With the checkout’s existing native worker and a temporary home, the actual scanner check passed clean text, EICAR, compressed EICAR, embedded reviews, limits and signature precedence on ClamAV 1.5.5 with 3,628,218 signatures, daily 28217 and Landlock ABI 10. |
| P16, P17 | Status is read-only, uses a current top-level monitor report, and distinguishes saved enrollment from live watches. Denied registration gives zero live files. Injecting two [kernel queue overflow notifications](https://man7.org/linux/man-pages/man7/inotify.7.html) generated one coverage warning and a count of two notifications, with zero threat signals. The number of lost events is unknown. |
| P18, P19 | One poll reads at most 512 bytes of file notifications and accepts at most eight connections per listener. A synthetic 65-record queue delivered 32, 32 and one record in order. Two queues of 64 mocked clients each drained in eight cycles, with every client closed once. A shared 25 ms monotonic budget for optional PID searches preserved three unattributed observations when the fake clock expired. It is a cooperative budget, with no hard deadline on system calls. Sustained load can still overflow queues. |
| P23, P24 | The single-account installer selects a Unix endpoint in the private service state directory. Existing generated configuration moves only after successful replacement publication and revalidation. The boot profile reports unsupported TCP, while the guided profile requests both protocols. A real temporary Unix connection produced the expected trap signals and the socket was removed on shutdown. Separate mocks exercised denied listeners, a read-only home, name collisions, partial endpoint writes and restart recovery. The real socket check ran under a modeled profile outside systemd. |

### Reproduction and resource checks

Run the focused suite as an ordinary user from `HearthAV/` with the native helpers present and permission to use localhost and temporary Unix sockets. The combined rerun on `d9f5264` passed all 144 tests in 47.460 seconds. The sandbox initially denied live socket creation. Rerunning the same local integration tests with socket access passed. Package actions, authorization and service transitions remained simulated.

```sh
python3 -B -W error::ResourceWarning -m unittest \
  test_setup_desktop test_install_lifecycle test_bash_inspector.Watcher \
  test_lsm_package test_security.Packaging test_decoy_safety test_deception \
  test_resilience.Resilience.test_slow_initial_download \
  test_resilience.Resilience.test_system_updater_stops_for_review_before_any_conflict \
  test_resilience.Resilience.test_refreshes_sudo_after_wait_before_staging \
  test_resilience.Resilience.test_missing_signatures_timeout_and_stopped_updater
```

For P20, warm both implementations once, then alternate which runs first in 11 successive pairs. Measure wall time with `time.perf_counter()` for the 12-name unified APT list, including `nftables`. Compare the original per-package query from `259828d` with `setup_desktop.missing("apt", True)`. All 22 lists identified exactly `libclamav-dev`, `libssl-dev`, `gir1.2-gtklayershell-0.1` and `nftables`, in order.

| Local APT planning | Processes per probe | Median | Range |
| --- | ---: | ---: | ---: |
| Baseline | 12 | 439.4 ms | 411.2–491.2 ms |
| Batched | 1 | 38.3 ms | 32.9–47.1 ms |

This measures local package discovery only. It excludes downloading, compiling and scanning. Two temporary builds of the scanner-only setup bundle matched SHA-256 `363e13ed1874f5846de80660620e797638f2c016eb7bad2d4c4b7dbc78ee6784`, and both temporary Debian test packages matched `a0bef8b94d03b054208090fbb43d092d01c4dd463905bc5a78e7ed3118b90405`. The setup bundle included the new FreshClam helper byte-for-byte. The system installer imported it under isolated Python with site packages off. The [release builder](../../build-release.sh) includes tracked installer sources. No signed file or native release binary was replaced.

### Follow-up maintenance control

**P25, high.** Running ordinary trap provisioning while a manager watched the same temporary state generated ten signals and a major alert from real inotify events with simulated unavailable PID attribution and an idle seat. Repeating with the package endpoint migration yielded sixteen signals and a major alert. The guided service is suspended during normal upgrades, but a manual monitor, CLI configuration or an already-running package service can overlap. Coordinate maintenance using the existing monitor lock. Avoid opening watched data while another monitor owns that lock and preserve ordinary alerting on genuine file changes.

**Correction and repeatability.** Through `7714d73`, external maintenance coordinates with the exclusive lock already held by [monitor.serve](../../HearthAV/monitor.py). A second attempt to provision or retire a credential while the lock is occupied stops before reading private trap files. Cleanup leaves the inventory alone. A status query without a current heartbeat reports the busy state. The former manager observed zero maintenance signals with the real lock and file watches. Ordinary read and mutation controls still passed. A foreground monitor stopped simulated package installation before authorization and blocked guided update or removal, including a late start during setup. Read-only preview remained available.

The system installer retries a busy inventory at the verified service restart. The modeled previous service released the lock before migration. A stop failure, persistent busy lock and publication fault each retained the prior inventory and still requested the service restart. The last case also recorded an incomplete provisioning receipt. This is a service model, so restart success on a live machine still requires integration testing.

For the final branch run, add `test_input_service` to the focused command above. All **164 tests passed in 53.539 seconds**. Two matching temporary scanner-only setup bundles had SHA-256 `47845af5934d02c9bd2b080ec8b17d452e0cfc7b5831a1f32411d43c529b8879` and both temporary Debian fixtures had SHA-256 `844fb8577cbb7d5f95d436371533503373773959188785888d77664b4bb7d5ff`. The staged GTK and native scanner checks passed again with daily 28217. These are local unsigned controls. The [integration journal](hearth-audit.md) records the combined branch.

### Guest observation control

**P26, high for result validity.** The integration team observed one `deception.meta_recon` review during the Ubuntu and Debian lifecycle checks. The installed-state helper opened the watched manifest while the monitor was live. In an inert, temporary home, a real inotify manager emitted zero events before the helper, two raw metadata review callbacks for its manifest read and zero for metadata-only existence checks. This shows a source of observer-induced events. It does not prove attribution of each historical review. Require current live coverage, all three distinct managed files and the private state files without opening watched contents. Verify the observer stays quiet with a positive-control read afterwards. Preserve the independent post-removal checks against both the saved inventory and the previously empty guest locations.

At `e6d8a7d`, [the lifecycle helper](../../HearthAV/vm/desktop_lifecycle.py) requires complete live coverage of three configured and registered decoys. It uses only metadata for the key, inventory and exactly one unshared file in each guest location. Five consecutive checks produced zero callbacks. An intentional read afterwards still generated two raw metadata callbacks. The inactive removal test rejected registered and unregistered residuals independently. No other live guest validation script in this checkout opened the private trap files. The [four guest regressions](../../HearthAV/test_vm_desktop_lifecycle.py), decoy safety checks and installer lifecycle suite passed all 49 tests together. The new helper requires the current report fields.

The [source test builder](../../HearthAV/check-source.py) staged the top-level regression without its imported guest helper. A fresh temporary source copy reproduced `ModuleNotFoundError` for `vm`. Copying only `vm/desktop_lifecycle.py` alongside the top-level Python files let all four isolated tests run, with no guest commands.
