# Clipboard review and recovery journal

## Baseline and method

The controls below ran on `0646a20` before changes. The scope is desktop compatibility and recovery in the optional Bash inspector. The existing 23 selected tests passed. They cover drawer motion, data-control and GNOME fixtures and ten watcher cases. New fault controls then exercised missing capabilities, delayed callbacks and ordinary labels such as “Blue label”, `pwd` and `ls`. Workers and clipboard owners were doubles. The tests used temporary homes, empty desktop session variables, synthetic selection events, pipes and simulated GTK widgets. No desktop clipboard, user files, compositor, extension or real analyzer was involved.

The user contract in [Protection](../../HearthAV/PROTECTION.md#bash-inspector) and the [desktop guide](../../HearthAV/README.md) preserves exact text on **Close and Copy**, permits this during inspection and gives newer copies precedence. Discarding a review does not guarantee removal if the desktop refused to clear the clipboard. The existing loading test calls `finish(True)` and expects the original back. The guides do not specify Escape. Keep its existing mapping and explain it.

## Observations and acceptance criteria

| ID | Baseline observation | Required control |
| --- | --- | --- |
| C01 | The simulated Wayland handshake raised an attribute error while handling a socket error. The socket remained open. A partial optional GTK Layer Shell interface changed the window before failing on missing keyboard support. | Preserve the connection error for the foreground fallback, release the socket on startup failure, and use the ordinary window when required layer functions are missing. Cover both manager names. |
| C02 | A non-executable launcher still passed the availability check. An unidentified GNOME version produced an attribute error. | Check readable, runnable mandatory helpers independently from the optional scanner. Give actionable GNOME setup failures and do not try installation with an unknown version. |
| C03 | In the GTK ownerless notification path a private replacement received one text request before format checks. A missing target list also triggered one request. A private replacement during restoration produced neither a result nor an error. | Apply format checks before each text request, including echo and verification. Decline private or unavailable formats and finish outstanding restoration with a recoverable message. Keep newer data untouched. |
| C04 | A foreground-only watch retained the old review after a newer copy arrived while the window was inactive. | Invalidate stale work and check the new selection on return. Do not read while inactive. Keep a pending review when only our own confirmed clear occurred. |
| C05 | The loading drawer hid discard. Escape and window close requested restoration during loading, then discard after completion. Copy failure could claim failure even when the only evidence was missing confirmation. | Make both actions explicit throughout. Explain the close behavior and uncertainty, preserve early copy, and keep a retry available. Repeated clicks must not queue duplicate writes or override a newer copy. |
| C06 | Eight reads while a write awaited acknowledgment queued eight callbacks indefinitely on each bridge. A synthetic GNOME success delivered after cancellation invoked the change handler and requested another read. | Bound waiting for write confirmation, report uncertainty on expiry, and release pending work on replacement, timeout or shutdown. Ignore late cancellation callbacks and do not re-inspect a late echo as a fresh command. |
| C07 | A refused thread start left the inspector busy without a result. A long step was silently cut off with a low-risk verdict. A high-tier partial response omitted the limitation. | Show an incomplete review, release the busy state and permit later checks. Clearly signal incomplete or shortened results while preserving stronger warnings and complete ordinary results. Describe optional scanner coverage accurately. |

### Follow-up controls before transport changes

On `fe4f227` the 36 selected cases passed. Additional isolated controls produced the following observations.

| ID | Observation | Required control |
| --- | --- | --- |
| C06a | Two successive GNOME selections issued two asynchronous output requests before the first finished. | Keep one output in flight and at most the newest waiting request. Drop superseded, expired and cancelled work without resending it. |
| C08 | Explicit Ctrl+K requests on an empty or private selection produced no feedback. An injected GTK target request error escaped the callback. | Give manual checks a dismissible explanation without echoing the selection or writing to it. Keep automatic skips quiet. Bound unresponsive GTK callbacks and recover on the next request. |
| C06b | On `c58d1ba`, ten rejected Wayland send attempts retained ten unsent source values. A failed pipe allocation raised an error without completing the read. | Retain text only after submitting a source. Report a failed read, keep the connection available and check a later transfer. |
| C06c | After correcting allocation, a separate injected failure in nonblocking setup left the read descriptor open and the callback incomplete. | Release either end of a partially initialized transfer, including an installed watch if its deadline cannot be registered. Verify closure with descriptor checks. |
| C07a | On `eac2214`, injected failure of either the preference monitor or the verification thread left an enabled controller without a functioning consent check. | Stop the listener when consent monitoring cannot start. Exercise both failure paths without reading real settings or starting a desktop session. |
| C08a | With the GTK deadline in place, 64 Ctrl+K requests before the first reply still created 64 outstanding read callbacks. A delayed empty reply during restore could replace a newer label after the foreground-only window lost focus. | Coalesce repeated checks for the same selection while respecting a manual check requested during automatic detection. Recheck focus on callback, leave the newer selection untouched, and retire the previous review on return. |
| C08b | After checking activity at callback time, a second control switched out and back in before delivering the delayed reply. Both a stale first read and a stale restoration could still change the latest label. | Invalidate outstanding selection and restore decisions on a fresh focus event before requesting current data. Keep already running analysis for an unchanged selection. |
| C09 | On `7ca3975` the 60 focused cases passed in 16 randomized fresh homes. An additional ownerless notification between request and reply exposed two stale decisions. A pending restore could replace a new label and a pending manual read could clear it. | Revoke earlier reads before comparing an ownerless echo. Resume the user's explicit request only on a confirmed echo, and preserve unrelated text in either callback order. |

## Limits

These are controller and transport simulations. They cannot prove real display placement, clipboard ownership, GNOME compatibility across versions, desktop service availability, detection rates or prompt delivery under load. Host-level and native scanner testing belongs to the [integrated audit](hearth-audit.md).
