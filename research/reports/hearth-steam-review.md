# SteamOS desktop launcher and recovery review

Source baseline `bcb1aac7c82b4d0178eb9e678bceb16facef7880`. These are ordinary user workflows in a private temporary home with inert files, synthetic local image IDs and mocked tool replies. No container engine, desktop, device, network, installation or service is involved. The separate [guest journal](vm-steamos.md) covers earlier KVM trials. This review cannot establish real package availability, display access, malware detection or physical Steam Deck behavior.

## Findings recorded before changes

**S1. An optional notice can stop the launcher or disappear.** With a required list absent and the KDialog file present, a simulated permission error escaped from the initial progress notice. Neither the update nor the GUI ran. The same path reports errors from the launcher. A nonzero KDialog exit also skipped both Zenity and stderr. The no-dialog control printed the notice on stderr and continued. Accept a successful notice, try the alternate tool after a failure, then retain text on stderr where possible. Failure to show progress must leave the updater and offline GUI usable. Bound a stalled passive notice without timing out someone reading an error dialog. Check both error and progress paths.

**S2. Update dispatch can precede a usable launch request.** With an empty display environment and a missing list the baseline announced an update, attempted FreshClam and only then rejected the display. With an empty image ID the progress notice appeared before the repair error. A missing Podman executable produced the same generic opening error as an application failure. Validate the existing display selection and image ID before starting a refresh. Guide repair of missing local components without stating that a connection failed. Retain the current mounts, display selection order, isolation and offline launch. Test valid Wayland and X11 requests, missing local components, retry and exit status. Display argument validation alone cannot establish that a compositor will accept a connection.

**S3. A zero updater exit can conceal incomplete local files.** Starting with only daily and bytecode present, the fake updater returned zero without restoring main. The only notice was “Updating the threat list before opening HearthAV…” and the offline app opened. A timeout did show a warning, but gave no indication that a required list was missing. A healthy three-file control opened once without an updater. Recheck the local files after an attempt, warn about missing lists and uncertain freshness where warranted, and preserve access to the offline app for history and recovery. Keep the one-day retry trigger distinct from the 72-hour scanner check. A filesystem timestamp cannot prove the age or validity of a loaded database. Test the three list families, unchanged and repaired files, retry, timeouts, ordinary offline errors and time boundaries.

## Other checks planned

Exercise the public guided route on synthetic SteamOS, including failed upgrade, repeat setup, removal and reinstall with retained settings and ordinary files. Compare the displayed scope to the launcher and the documented home-only contract. Check preview and missing component advice, actual requested tool arguments and the absence of host watcher operations. Report negative results and unknowns alongside confirmed failures.

## Guided setup findings recorded before changes

**S4. Incomplete build output was reported at the wrong step.** A modeled successful Podman build that left no `image.id` stopped setup with a temporary staging path and errno. An empty ID advanced to “Downloading the first list of known threats…” before stopping with a generic app repair message. Both attempts correctly retained the old launcher and image ID. This is a simulated handoff failure, with no measured frequency on Valve hardware. Require a usable local ID before announcing or preparing a download. Identify the failed Podman step, avoid touching the definitions folder in this case, preserve the prior app and user choices, and accept a normal retry.

**S5. The fallback plan omitted the home write scope.** A simulated SteamOS desktop with Arch ancestry, Landlock ABI 7 and Podman passed the public `--check` route with zero package or service calls. The plan only mentioned “a separate scanner for your home folder”. The wizard explicitly mentions home changes for quarantine and unavailable system monitoring. The real command builder requests a read-write home mount. Both the preview and the terminal confirmation should state what can change, explain the offline scanner and separate online updater, and say that system monitoring is unavailable. Keep the existing defaults and authorization. The missing-Podman control correctly refused with Desktop Mode advice and left app, menu, lists and service absent.

## Results through `a7a269f`

The following 17 tests passed in a disposable home twice, once with `C.UTF-8` and once with `LC_ALL=C`, UTF-8 mode and locale coercion disabled. These runs used Python 3.10 and the same mocked commands. Both locale conditions ran on the same machine. No session or display was inherited. From the [HearthAV source directory](../../HearthAV), run these checks as an ordinary user in a disposable home.

```sh
/usr/bin/python3 -B -m unittest \
  test_steam_review \
  test_setup_desktop.Plans.test_preflight_matrix_with_simulated_managers_and_kernel \
  test_setup_desktop.Plans.test_steam_app_has_no_network_and_updater_has_no_home \
  test_setup_desktop.Plans.test_steam_refreshes_incomplete_definitions_before_launch \
  test_setup_desktop.Install.test_steam_uses_only_rootless_podman \
  test_setup_desktop.Install.test_steam_does_not_reuse_native_services \
  test_guided_recovery.GuidedRecovery.test_failed_steam_build_and_updater_allow_repair_and_reinstall
```

| Finding | Revision | Observed outcome after the change |
| --- | --- | --- |
| S1 | `baed112` | Failed dialogs fell back to the next tool or stderr. A modeled permission failure followed by a timeout still allowed one refresh and one offline GUI request. Passive notices have a ten-second limit per helper. Error dialogs allow time for dismissal. |
| S2 | `b252792` | Missing display variables and missing or blank image IDs dispatched no updater. A missing or inaccessible Podman executable produced Podman guidance and status 1. A successful retry returned 0. The display selection preferred the modeled Wayland socket, then X11 with its individual authority file. |
| S3 | `77dd721` | Omitting or emptying each required list separately produced a warning even after updater status 0. A failed updater plus a missing list produced both facts in one error notice. A successful repair led to a quiet next open. The eight modeled daily ages matched the setup warning boundaries, including exactly 24 hours, exactly 72 hours and one hour in the future. |
| S4 | `24b5a5c` | Missing, empty and incomplete build IDs on both clean and upgrade paths stopped before list preparation. The old image ID, application and selected shortcuts survived. A normal retry succeeded. |
| S5 | `7b5e295` | Both preview and declined terminal setup disclosed home changes, separate network behavior and unavailable system monitoring. The unsupported unified request still failed. No modeled admin action, subprocess or startup unit followed these choices. |

[The launcher and guided tests](../../HearthAV/test_steam_review.py) also exercise the difference between installation and reopening. Setup with empty lists stopped before publication. After installing with complete fixtures, a failed update retained the earlier app, menu and local image reference. Reopening with a missing list warned before requesting the offline GUI. Repaired lists allowed a quiet launch. A subsequent upgrade, removal and reinstall preserved the fixture history, settings, quarantine and ordinary note. A separate scripted replay using both display command variants also exercised an 80-hour-old daily file, a second image ID and a successful repair after a simulated reconnection. These operations used the real Python file checks and simulated tool responses. No files were scanned.

## Limits

- The offline GUI command still requests `--network=none` and read-only container locations at `/opt/hearthav` and `/var/lib/clamav`. Its separate read-write home mount includes the original home paths. The updater receives only the definitions directory. Tests assert the argument lists. They do not establish the behavior of a running container.
- The launcher can check presence, type, size and date. It cannot prove the loaded signatures are current or complete. One day triggers a refresh. The 72-hour and clock-skew comparison is an advisory local file check. The scanner has its own check of loaded metadata. After an updater warning, exit 0 means the GUI command exited normally.
- A successful helper exit cannot confirm that a user saw a notice. With both dialog tools unavailable and stderr discarded by a graphical caller, there may be no visible diagnostic. Display command selection does not prove socket availability or successful authentication.
- No changes were made to the protection policy, updater grants, desktop session, service eligibility or app mounts. Verify actual dialogs, current packages, real offline operation and update recovery separately in a disposable guest before making a platform claim.
