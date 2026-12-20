# Clipboard review and recovery journal

## Baseline and method

The initial controls ran on `0646a20` before changes. The scope is desktop compatibility and recovery in the optional Bash inspector. The existing 23 selected tests passed. They cover drawer motion, data-control and GNOME fixtures and ten watcher cases. New fault controls then exercised missing capabilities, delayed callbacks and ordinary labels such as “Blue label”, `pwd` and `ls`. Workers and clipboard owners were doubles. The tests used temporary homes, empty desktop session variables, synthetic selection events, pipes and simulated GTK widgets. No desktop clipboard, user files, compositor, extension or real analyzer was involved in this phase.

The user contract in [Protection](../../HearthAV/PROTECTION.md#bash-inspector) and the [desktop guide](../../HearthAV/README.md) preserves exact text on **Close and Copy**, permits this during inspection and gives newer copies precedence. Discarding a review does not guarantee removal if the desktop refused to clear the clipboard. The existing loading test calls `finish(True)` and expects the original back. The baseline guides did not specify Escape. The correction keeps its existing mapping and explains it.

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

### Additional controls during implementation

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

## Verification

The following outcomes use the branch through `f2b6074`. The controls use a private home and XDG directories, no desktop display or session bus, in-memory settings and Python 3.10.12. All seven changed Python files compiled. The branch passed `git diff --check` against `0646a20`.

| Issues | Changes | Observed result |
| --- | --- | --- |
| C01–C02 | `9c5bde1`, `d9c5ea7` | Failed connections preserve the original socket error and close resources. Missing optional layer support leaves an ordinary window. Unusable mandatory helpers disable the inspector. Missing GNOME setup tools and unknown versions produce a message. |
| C03–C05 | `8eebbca`, `fe4f227` | The private-format and absent-target fixtures issued no text requests. Eight repeated copy decisions issued one restore read. Discard before the reply prevented a write. A failed restoration kept the original for retry. Escape requests restoration during loading and dismisses after a result or copy failure. |
| C06 and C06a–c | `c58d1ba`, `317c813`, `eac2214` | The bridges kept only the latest waiting decision. A late acknowledgment produced no fresh inspection. Ten rejected sends retained zero values. Descriptor checks confirmed closure on both failed transfer paths. |
| C07 and C07a | `91a7481`, `5f15470` | A refused worker start displayed an incomplete check and a subsequent job succeeded. Consent monitoring failures stopped the listener. A shortened explanation, partial scanner output or skipped optional scan of embedded content prevented a low-risk verdict. High-risk warnings retained their severity. An ordinary complete raw-text result kept its tier without the optional worker. |
| C08 and C08a–b | `724d84e`, `7ca3975` | Manual skips displayed a message without an enabled copy path. Sixty-four repeated shortcuts shared one read. Replaying old callbacks after focus loss and return preserved the latest label. |
| C09 | `f2b6074` | Both callback orders preserved an unrelated label. A matching echo allowed an explicit copy or manual review to proceed. |

The final suite selected `test_bash_inspector.Watcher` except `test_clipboard_detection_and_privacy` (29 cases), `test_bash_inspector.Report` (4), `test_bash_drawer.DrawerMotion` (6), `test_bash_wayland.DataControl` (13) and `test_bash_wayland.Gnome` (10). The excluded mixed command samples and native sandbox class were outside the ordinary-label fixture scope. All 62 passed. In 16 additional fresh Python processes, the same cases ran in seeded, shuffled order with matching hash seeds 0–15, fatal GLib warnings and resource warnings promoted to errors. All 992 executions passed without stderr. These are repeated controls on one host.

After four warm-up cycles, a separate 256-cycle exercise alternated both Wayland manager names and rotated cancellation, successful confirmation, replacement and refused confirmation. The open descriptor count from `/proc/self/fd` stayed at five at each 32-cycle checkpoint and after cleanup. On one idle-loop trial with real GLib timers and simulated transports, the 2.5-second deadlines fired after 2.5008 seconds for GTK, 2.5008 for Wayland and 2.5011 for GNOME. Both waiting bridge reads received an unavailable result. A busy main loop can delay delivery.

## Limits of the simulations

These are controller and transport simulations. They cannot prove real display placement, clipboard ownership, GNOME compatibility across versions, desktop service availability, detection rates or prompt delivery under load. The GTK check and write are separate desktop operations. A new selection can still arrive between them. Dismissing a review cannot recall a write already submitted to the desktop. History managers can retain earlier text and a paste can precede a notification. See the [integrated audit](hearth-audit.md) for separate system-level evidence.

## Follow-up with an isolated X server

The next phase starts at integrated revision `e060d69`. Unlike the earlier controller fixtures, this phase uses real X11 selection transfer, two independent GTK clients, the actual review drawer, and GLib event loops. Analysis remains simulated. The server is a fresh authenticated Xvfb display with TCP disabled, an empty temporary home, no inherited display or session bus and synthetic selections only.

| ID | Observation before follow-up | Acceptance criterion |
| --- | --- | --- |
| C10 | The checks in `1724d72` passed once, including exact restoration of a 256 KiB UTF-8 selection and refusal of one extra byte. A repeat with new later cases exited with signal 11 after the paired privacy checks, before printing the boundary result. The phase and cause required isolation. | Supervise the clients outside GTK, collect a location without exposing clipboard text, compare against ordinary GTK transfers, repeat both boundary cases, and distinguish a harness fault from a product issue. |

### C10 control comparisons before the runtime correction

The GTK-only transfer control passed 10/10 fresh displays. The full drawer passed 2/5. Two inspector clients exited with signal 11 and one opened a review showing the previous sample or its identical prefix. With animations disabled, 4/8 passed. Three clients exited with signal 11 and one opened an unexpected review. With a simulated drawer, real ownership and text transfers, 7/8 passed and one manual skip timed out. Moving the initial read to an idle callback did not eliminate failures. The observations do not establish the underlying library cause.

The original extra-byte sample shared the previous prefix, so the revised control changes an early multibyte character while preserving the respective byte counts. A temporary comparison that explicitly requested the advertised UTF-8 target passed 6/6 default and 3/3 reduced-motion trials. The successful automatic read reported 262,145 bytes. The subsequent manual request reported an unavailable selection with a negative length. Require the inspector to check lengths before decoding, decline unavailable or oversized transfers without retrying another encoding, keep existing private-format checks, and retain support for older plain-text selections. Recheck the complete scenario without instrumentation.

### C10 outcome and C11 follow-up

`1875e69` requests the offered UTF-8 format directly, bounds the byte length before requesting the Python payload and keeps GTK conversion for older owners. The component suite passed 67/67. With benchmark `f5cd51e`, 33/34 fresh Xvfb displays passed using a seeded shuffle (101). The default and reduced-motion drawers passed 12/12 and 8/8. GTK alone passed 6/6. The simulated drawer passed 7/8 with one manual-notice timeout. No signal exits occurred. Twelve immediate repeats of the controller check with a more specific assertion passed.

| ID | Observation before follow-up | Acceptance criterion |
| --- | --- | --- |
| C11 | Four manual requests for the same oversized selection passed on 8/8 controller trials and 7/8 full-drawer trials. One second manual request received exactly the first 262,144 bytes of the 262,145-byte selection. The distinct early character identified the current selection. | Remember only that this X11 selection exceeded the budget. Repeated manual checks should give a notice without transferring its text. Invalidate on a new owner or disable. Verify new selections, re-enable, the untouched primary selection and unchanged Wayland handling. |

### C11 outcome and exceptional X11 control

At `e4e9966`, 69 component checks and all 34 shuffled fresh-display controls passed with the X11 selection flag and a stronger test. It now exercises four requests for one oversized copy, disabling and re-enabling after a new label arrives, another oversized copy and a normal later selection.

| ID | Observation before follow-up | Acceptance criterion |
| --- | --- | --- |
| C12 | A separate private Xvfb session with XFIXES disabled reported no selection notification support. Two GTK display connections reproduced a stale manual skip after the second client replaced the oversized selection with an ordinary label. The virtual server also reported an assertion during shutdown after this measurement. | Gate the flag on actual X11 selection-notification support. In its absence, manual checks must read the current selection again. Retest normal notifications and the focus-only path. Keep this exceptional test separate from normal display results. |

### C12 outcome and exact-boundary control

After `fe01518`, the no-XFIXES check skipped the oversized text and inspected the new manual label. The separate virtual-server shutdown failure also occurred with two empty GTK connections without loading HearthAV. The default server exited normally. Treat the no-XFIXES test as a limited functional observation. All 70 focused component checks passed. The next normal shuffled display matrix passed 33/34, with one reduced-motion timeout at the second oversized selection after re-enable. Ten reduced-motion and eight controller repeats passed with more specific diagnostics. The exact cause of that single timeout is unknown.

| ID | Observation before follow-up | Acceptance criterion |
| --- | --- | --- |
| C13 | C11 documented a real reply shortened to exactly 256 KiB. A separate simulated first reply of that length still caused one clear and started analysis before the longer original could be rechecked. Six paired controls with a genuine 256 KiB selection returned identical bytes on both requests. | For X11 selections at exactly 256 KiB, require matching replies before an automatic or manual review can change the clipboard. Keep the existing time limit and privacy check, cancel on new ownership and avoid a second transfer for smaller selections. |

## Final X11 verification

Runtime `97f5ab2` checks an exact-boundary UTF-8 selection twice within the original 2.5-second deadline. It checks the formats again before the second transfer, drops the first copy on cancellation and declines the review when bytes differ. The size flag stores no text and requires X11 ownership notifications. The GTK focus-only path, GNOME bridge and Wayland data-control path do not use that flag.

The [disposable display benchmark](../benchmarks/audit_clipboard.py) at `697732b` takes a trusted Xvfb executable as an explicit argument. From the repository root its invocation is `/usr/bin/python3 -IB research/benchmarks/audit_clipboard.py --xvfb /path/to/Xvfb`. The audit used a read-only staged X server and GTK 3.24.33. Each invocation started a new cookie-authenticated server and separate client processes. The supervisor checked exit status, stopped the server and removed the private home. No previous session or clipboard was used.

The mode list below was shuffled with Python seed 101. All 34 fresh displays passed, with no stderr or unexpected process exits. The exceptional no-XFIXES control is excluded. These are local repeatability observations on one machine.

| Mode | Passed | Evidence |
| --- | ---: | --- |
| Default | 12/12 | Real X11 transfers, rendered GTK drawer, automatic checks, buttons and synthetic events delivered to the desktop shortcut handler. |
| `--no-motion` | 8/8 | Same interactions with GTK animations disabled. |
| `--controller` | 8/8 | Real GTK clipboard and inspector controller with a simulated drawer. |
| `--reference` | 6/6 | Plain GTK clients retrieved, cleared and restored each boundary sample without importing HearthAV. |

The inspector runs restored spaces and a trailing newline exactly, kept the primary selection intact, checked identical content from a new owner and preserved a new label even with its ownership notification still queued. A matched UTF-8 provider served the ordinary selection. Advertising the private marker caused zero additional requests for its payload. Each run also exercised the legacy X11 STRING format, four explicit requests for the same oversized selection, a new copy while disabled, re-enabling, a fresh oversized selection, early Escape during delayed analysis, late completion, replacement and shutdown. The final component suite passed 72/72, plus 288/288 executions in four fresh processes with shuffled order, hash seeds 0–3 and fatal GLib warnings.

The exercise used only synthetic selections and simulated analysis. It did not measure detection efficacy or physical keyboard behavior. Matching replies cannot prove the source provided complete bytes twice, and X11 does not combine verification and replacement into one atomic action. The isolated X11 observations do not establish behavior on a Wayland compositor. See the [integrated audit](hearth-audit.md) for separate platform evidence.
