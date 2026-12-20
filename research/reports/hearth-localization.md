# Linux desktop folder compatibility

Baseline `87da0e3`. All paths below refer to fresh private temporary homes. Ordinary text files and user directory settings were synthetic. The tests used no host desktop, account lookup, package manager, clipboard, external services, scanner engine or startup changes. Monitor construction, preference refresh, enumeration and report production ran locally. The watch backend, power state, signature metadata, live service checks, sound and widgets were simulated.

## Findings and acceptance criteria before changes

| ID | Observed behavior | Acceptance criteria |
| --- | --- | --- |
| L1 | A running monitor retained the original content and bulk-change folders after the XDG preferences changed. Its status and redacted audit correctly reported the change. The ordinary CLI still returned 0. The GTK status view displayed ongoing checking and requested the activation sound. | Return a nonzero coverage status, identify the earlier targets, advise manual checks of the new folders and review before restarting. Preserve higher-priority alerts, suppress activation during the gap and recover on verified current reports. Do not move or widen any watches. |
| L2 | With only a configured `Bureau` folder the setup wizard did not offer a shortcut. With both `Bureau` and `~/Desktop`, the wizard offered a shortcut to “my desktop” but targeted `~/Desktop/HearthAV.desktop`. A symlink could appear eligible before the existing ownership checks rejected it. A Desktop mapped to the whole home was omitted from quick scans. | Name the fixed icon destination clearly and describe the actual quick scan scope. Preserve the exact shortcut location, options and authority checks. Do not move any existing file or create a localized directory. |
| L3 | Under `LC_ALL=C` with Python UTF-8 mode disabled and the UTF-8 home name `Château Pré`, the synthetic distribution label `Édition locale` stopped the preview. The progress ellipsis also raised a Unicode encoding error. Direct optional icon creation in the temporary home failed after creating a zero-byte file. The same test in UTF-8 mode completed. | Encode desktop entries as UTF-8 using the original filesystem bytes. Reject unrepresentable names before creating anything. Preserve byte-for-byte comparisons, guided ownership checks and exclusive creation. Keep terminal output usable, verify removal and retry after failure. |

## Scope controls

With a normal `~/.config/user-dirs.dirs`, the first file queue held one harmless file in each of `Téléchargements`, `Bureau` and `~/.local/bin`. The bulk-change list contained `Mes documents` and `Images`. Changing the three user preferences made a freshly constructed monitor select the new roots, and restoring the original settings cleared the old monitor’s mismatch. The live monitor kept its startup targets throughout.

The ordinary folder reader accepted a syntactically valid group-writable fixture and took the last of duplicate assignments. The strict Documents and Downloads readers refused both. An invalid UTF-8 file produced the existing read-only fallback and strict refusal. A mapping to the whole home omitted the corresponding desktop roots. A setting in an alternate `XDG_CONFIG_HOME` alone left the fixed configuration path and defaults unchanged. These are different scopes. None of these observations justifies granting action authority, adopting a new enrollment or changing the fallback.

### L4 · Recovery control before encoding changes

At `4d9aa5c`, a synthetic byte-exact Inspector autostart entry in a UTF-8 home could not be read back in ASCII mode. The cleanup helper raised `UnicodeDecodeError`, and the creation helper left an empty file after an encoding error. With print output already escaped, the mocked KDialog and Zenity argument and progress streams still rejected the localized label or a progress ellipsis under the same encoding. All four dialog cases and both entry operations passed in UTF-8 mode.

Require UTF-8 desktop entries that match the previous bytes exactly, no implicit normalization of edited entries, graceful refusal for an unrepresentable home and recovery across terminal encodings. Verify the wizard fallback’s argument and stream serialization without starting a dialog, inspector, clipboard or desktop service.

## Corrections and retest

| Change | Repeated observation |
| --- | --- |
| L1 · `e135c7d` | The default and localized layouts returned CLI 0. Changing Downloads, Desktop or Documents independently gave CLI 2. GTK showed “Folder locations changed” and suppressed the activation sound. The earlier content and bulk targets were still listed. Critical alerts took priority. Restoring preferences or creating a fresh simulated monitor cleared the warning. The newly selected folders need manual scanning until the monitor uses them. |
| L2 · `4d9aa5c` | The wizard offered “Add a shortcut in ~/Desktop” only for the eligible fixed directory. The preview explained the prerequisite when that directory was absent, a symlink or writable by others. A localized folder and its unrelated entry remained intact. Changing the XDG preference did not redirect removal. The quick scan guide now identifies the three candidate locations and the whole-home and filesystem-root exclusions. |
| L3 and L4 · `00f6253` | Real files in temporary homes matched independent legacy menu, icon and Inspector startup bytes. Each native and SteamOS fixture was created in ASCII and removed in UTF-8, then created in UTF-8 and removed in ASCII. Exact options survived both transitions. Edited CRLF entries were refused. A simulated administrator decline after native shortcut creation left no app, menu or icon and the subsequent retry succeeded. An invalid UTF-8 home name stopped setup before any home change. |
| L3 and L4 · `ea3a492` | The public `--check` entry point and the imported terminal guide handled the localized label in both modes. Zenity and KDialog argument and progress serialization passed. ASCII output escaped unrepresentable characters. UTF-8 retained the original spelling. No dialog process ran. |

At `ea3a492`, 82 scoped tests passed in 19.4 seconds, including the new folder and locale cases, filename portability, setup planning and installation fixtures, preflight, source bundle, Inspector startup and four desktop status checks. The system GTK bindings emitted two import fallback warnings. Separate replays of the original synthetic setup and monitor experiments agreed with these tests.

The locale tests used independent child processes with `LC_ALL=C` and Python `-X utf8=0` and `-X utf8=1`. They exercised the actual Linux filename codecs and setup publication and removal routines on inert staged files. Distribution identity, package availability, authorization and service actions were simulated. These checks do not establish desktop shell icon visibility, a working package installation, real inotify coverage or support for arbitrary locale encodings. Alternate configuration roots, managed-service eligibility, action authority and watch selection remain unchanged.
