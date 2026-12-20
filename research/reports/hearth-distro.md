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
