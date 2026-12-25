# SteamOS startup progress during a list update

## Observation and hypothesis before changes

At `d7b298f165aa2a788b4f7b38fe0fcf8fd4b0aba7`, [I118](hearth-audit.md) describes a SteamOS 3.8.14 guest without a network adapter. The daily file appeared 48 hours old. The updater kept retrying with only the desktop visible for more than 70 seconds. The final KDE warning and the subsequent manual scanner window were both visible. Those guest observations belong to the integration run. The tests here use a separate private home, mocked updates and, if available, a private virtual display.

The launcher sends one passive progress notice before waiting for the updater. A short-lived popup cannot show whether that work continues. Test whether keeping a single pulsating progress window open for the lifetime of the same attempt makes the wait visible. The launcher should close the window before presenting a result or opening the scanner. Avoid a percentage or promise of a completed update.

## Scope and acceptance criteria

- Change only the optional progress presentation in `HearthAV/steam.py` and its focused tests. Keep the updater command, 600-second timeout, error handling, warning content and order, authorization and network separation intact. Keep current lists quiet. A due update should still run once.
- Use a bounded indicator without a cancellation control. A failed or dismissed display helper must neither cancel the updater nor leave a helper running after completion. Retain the existing passive fallback when a progress window cannot start.
- Test ordinary completion, updater failure, timeout, exception propagation, immediate helper failure, unavailable displays or tools, early window closure, unresponsive cleanup and a later retry. Keep existing tests independent of installed dialog utilities.
- Do not use a real updater, scanner, session, network or package transaction. Compare real local window visibility only on an isolated Xvfb display. A follow-up guest run must check the actual SteamOS desktop and distinguish that result from the modeled controls.

## Implementation and modeled checks

The [launcher](../../HearthAV/steam.py) at `53e89cd` starts one Zenity progress helper for a due refresh. The pipe stays open during the original synchronous update. The launcher spends at most 150 ms checking for an immediate helper exit before using the existing passive fallback if necessary. It gives the progress helper a separate 610-second lifetime limit. Closing the pipe requests a normal exit. The launcher waits up to one second, then forces a stuck helper to exit and waits up to one more second. A manually closed dialog cannot cancel the updater. Progress cleanup precedes any warning or scanner request.

The initial failing controls saw no persistent helper in the baseline and no pipe cleanup. After `48321d0`, `53e89cd` and `442cbd4`, all 25 focused tests passed under both `C.UTF-8` and the C locale with UTF-8 mode and locale coercion disabled. The [progress tests](../../HearthAV/test_steam_progress.py) cover a 48-hour-old daily list, a missing list, a fresh reopen, one update with the original timeout, warning order and the offline GUI request. They also exercise startup refusal, an early helper exit, failure to check the helper, a broken pipe, interruption during startup or update, timeout, forced cleanup, and an exit concurrent with cleanup. The older launch tests now explicitly simulate a missing progress helper so they cannot open a real desktop window.

Reproduce the mocked checks in a private home from the [HearthAV directory](../../HearthAV).

```sh
/usr/bin/python3 -B -m unittest test_steam_progress test_steam_review \
  test_setup_desktop.Plans.test_preflight_matrix_with_simulated_managers_and_kernel \
  test_setup_desktop.Plans.test_steam_app_has_no_network_and_updater_has_no_home \
  test_setup_desktop.Plans.test_steam_refreshes_incomplete_definitions_before_launch \
  test_setup_desktop.Install.test_steam_uses_only_rootless_podman \
  test_setup_desktop.Install.test_steam_does_not_reuse_native_services \
  test_guided_recovery.GuidedRecovery.test_failed_steam_build_and_updater_allow_repair_and_reinstall
```

## Private display control

The pilot used real Zenity 3.42.1 on a fresh authenticated Xvfb server with TCP disabled, a temporary home and no session bus. Only the [private display helper](../benchmarks/audit_clipboard.py) was used from the earlier desktop benchmark. All updates, warning callbacks and scanner requests were simulated. A private fixture contained an image ID, three inert one-byte lists and a daily timestamp 48 hours old. The harness called `steam.launch()`, checked the intended arguments, and queried the private server with `xwininfo` for exactly one HearthAV window with `Map State: IsViewable`.

A modeled offline attempt kept one progress window visible beyond six seconds. The helper exited with status 0 before the warning callback. Success, timeout and interruption also closed and reaped the helper. Forcing only the helper to exit during a simulated update left the GUI request intact. A fresh-list reopen created no progress helper. One initial tool-option probe had a malformed one-element Python tuple. The corrected probe confirmed that Zenity accepted the timeout and exited on pipe closure before the launcher trials.

A second private server held the mocked offline attempt for 91 seconds. One HearthAV progress window was viewable at all 11 samples, from 0.26 s through 91.01 s, including 70.05 s and 90.04 s. The helper exited 0 and the window disappeared before warning and scanner callbacks. A simulated successful retry showed one new progress window and reaped it. The following fresh reopen skipped progress.

## Remaining limits

These observations establish X11 window visibility at sampled times. They cannot prove that the bar animated on every frame, or establish actual SteamOS, KDE, Wayland, network or signature behavior. A helper that closes after the startup check is not relaunched over a user's dismissal. If no progress utility can start, the launcher preserves its existing passive notice and stderr fallback. The integrated guest run should check visibility at both early and late points of a disconnected update, confirm no overlap with the final KDE warning, then check the offline scanner and a fresh reopen. Follow guest results separately under [I118](hearth-audit.md).
