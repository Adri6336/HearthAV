# Folder scope with a relocated XDG configuration directory

Baseline `1354478`. This follow-up checks the meaning of the folder names displayed by setup, Quick scan and the background monitor. All paths and file contents were private temporary fixtures. There was no desktop session, live installer, watch backend, scanner engine, service, package manager, user profile or network access. GTK controls, service context, scanner results and system facts were simulated.

## Before changes

The experiment populated both the ordinary and localized folders with one harmless timetable each. The alternate `XDG_CONFIG_HOME/user-dirs.dirs` selected `Téléchargements`, `Bureau`, `Mes documents` and `Images`. The three rows ran twice, once as a desktop client with the alternate variable and once with `HEARTHAV_BOOT=1` and no alternate variable in the monitor's environment. In both cases a desktop client read back the synthetic report. The monitor used the default folder arguments. The real folder reader, enumeration, report creation and CLI scan routing ran, with file inspection replaced by a recorder.

| Contents at `~/.config/user-dirs.dirs` | Quick scan and monitor content roots in the home | Bulk-change roots | Explicit scan of `Téléchargements` |
| --- | --- | --- | --- |
| Missing | Downloads, Desktop, .local/bin | Documents, Pictures | Selected its one file |
| Different localized settings | Arrivées, Escritorio, .local/bin | 文書, Photos | Selected its one file |
| Same settings as alternate file | Téléchargements, Bureau, .local/bin | Mes documents, Images | Selected its one file |

The process monitor selected the same Downloads path as Quick scan. Editing only the alternate file did not change `xdg_changed`. The CLI returned 0 for all six otherwise healthy reports and listed the expected earlier selection. The desktop launch helper retained the variable. Agreement in the last row did not prove that the alternate file was read. The fixed path alone explains all six observations.

## Issues and acceptance criteria

| ID | Finding | Acceptance criterion |
| --- | --- | --- |
| X1 | The Overview, accessible description and Quick guide named download and desktop folders. The user guide said configured XDG locations were used when available. The `scan --help` display gave no explanation of the optional paths. A user could expect their active desktop's alternate locations to be included. | Describe the fixed settings file and defaults, Quick scan candidates, whole-home and root exclusions and how to choose a folder explicitly. Avoid adding private path output to ordinary scans. Keep monitor status tied to reported targets. |
| X2 | The guided preview succeeded with a nondefault `XDG_CONFIG_HOME` and the wizard received no folder advice. The optional sign-in unit destination remained under `~/.config/systemd/user`. | Explain the fixed location in the existing guidance channel when the environment names another directory. Do not read it, disclose its value, infer a mismatch or promise that a specific service sees it. Preserve choices, approval, startup and default diagnostics. |

The goal is accurate scope reporting. No changes to folder selection, access, startup files, settings, external services or authorization are part of this follow-up.

## Retest

- **X1 · `d4cbd78`** The new help and accessible-label checks failed on the original text. The Overview now points to the Quick guide. The guide, `hearthav scan --help` and [desktop instructions](../../HearthAV/README.md#choose-what-to-check) explain the fixed file, usual defaults and explicit scans. All six folder and report combinations reproduced the original target lists and exit codes. An ordinary successful scan added no pathname output.
- **X2 · `6bbb434`** Before the change both native and SteamOS model plans lacked the guidance. Preview, terminal confirmation and wizard now agree for five cases on each platform. Unset, empty, default and default with a trailing slash add no message. A relocated value adds the fixed lookup and manual-scan advice without printing the value. Native setup identifies the optional sign-in service directory. The 768 MiB warning, approval and cancellation controls, option defaults and fixed unit path survived all cases. A separate replay of the wizard with mocked widgets confirmed the rendered text and unchanged buttons in all four combinations of platform and relocation.

In an isolated home, `python3 -B -m unittest test_localization test_preflight test_setup_locales test_filename_portability` passed 32 tests in 5.04 seconds from the `HearthAV` directory. The GTK bindings emitted two import fallback warnings. This is a component result. It does not establish live watch coverage, sign-in service discovery, active desktop preferences or scanner efficacy. The setup hint depends on the environment supplied to setup. The guide and CLI help also explain the fixed lookup when a launcher omits the variable.
