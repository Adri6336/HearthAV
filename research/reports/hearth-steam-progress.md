# SteamOS startup progress during a list update

## Observation and hypothesis before changes

At `d7b298f165aa2a788b4f7b38fe0fcf8fd4b0aba7`, [I118](hearth-audit.md) describes a SteamOS 3.8.14 guest without a network adapter. The daily file appeared 48 hours old. The updater kept retrying with only the desktop visible for more than 70 seconds. The final KDE warning and the subsequent manual scanner window were both visible. Those guest observations belong to the integration run. The tests here use a separate private home, mocked updates and, if available, a private virtual display.

The launcher sends one passive progress notice before waiting for the updater. A short-lived popup cannot show whether that work continues. Test whether keeping a single pulsating progress window open for the lifetime of the same attempt makes the wait visible. The launcher should close the window before presenting a result or opening the scanner. Avoid a percentage or promise of a completed update.

## Scope and acceptance criteria

- Change only the optional progress presentation in `HearthAV/steam.py` and its focused tests. Keep the updater command, 600-second timeout, error handling, warning content and order, authorization and network separation intact. Keep current lists quiet. A due update should still run once.
- Use a bounded indicator without a cancellation control. A failed or dismissed display helper must neither cancel the updater nor leave a helper running after completion. Retain the existing passive fallback when a progress window cannot start.
- Test ordinary completion, updater failure, timeout, exception propagation, immediate helper failure, unavailable displays or tools, early window closure, unresponsive cleanup and a later retry. Keep existing tests independent of installed dialog utilities.
- Do not use a real updater, scanner, session, network or package transaction. Compare real local window visibility only on an isolated Xvfb display. A follow-up guest run must check the actual SteamOS desktop and distinguish that result from the modeled controls.
