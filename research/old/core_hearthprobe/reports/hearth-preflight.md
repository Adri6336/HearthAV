# Desktop and portable preflight audit

Baseline `7b547e1` on the isolated distribution branch. These are read-only planning tests with temporary homes and synthetic machine, file, package and command replies. No host services, package transactions, real desktop or live scanner runs are part of this experiment. The separate [integrated audit](hearth-audit.md) covers guest trials.

## Findings recorded before correcting code

| ID | Baseline observation | Acceptance criterion |
| --- | --- | --- |
| F1 | With the package prerequisites simulated as installed, `installer.dependencies()` returned normally on modeled Landlock ABI 1. The guided installer stopped correctly, but reported an old kernel for both ABI 1 and a failed query. The portable report showed the release string alone. | Check the running ABI on supported Linux targets without using the kernel version as a proxy. Distinguish a known low ABI from an unavailable query. Stop unsupported installations before administrator changes. Keep removal independent and leave the real worker tests intact. |
| F2 | The portable report had no Python or SQLite compatibility decision, procfs or seccomp observations. A missing Python SQLite module prevents importing the guided entry point before its error handling. | Give a specific interpreter or SQLite diagnostic. Report procfs and seccomp observations as hints, never a guarantee that the worker can apply its sandbox. Avoid adding a requirement for tools or a desktop to CLI scans. |
| F3 | A simulated five-second `pkg-config` timeout aborted the entire portable report. A 1.2.0 development metadata reply appeared with no guidance. On a simulated successful worker directory query followed by a permission error reading signature metadata, the only advice was to rebuild the worker. | Preserve unrelated results despite failed optional tools. Distinguish missing metadata, older development versions, absent definitions, unreadable definitions and a failed worker query. Never imply that listing files verifies signatures or freshness. |
| F4 | With GCC missing, no authorization helpers, a modeled APT system and an otherwise successful plan, `--check` promised a Linux administrator prompt. The wizard then failed after asking to install. The check also accepted a non-executable file at the package manager path. | Include route-specific guidance when authorization is needed. Keep plans without administrator steps available, preserve graphical and terminal alternatives, and avoid live authorization probes. Check the executable that the selected path actually invokes. |
| F5 | With synthetic 768 MiB RAM, 566 MiB available and no swap, the preview, wizard and portable report gave no memory advice. Independent guest testing observed out-of-memory failures at 768 MiB without swap and some successes with 1 GiB. This is insufficient evidence for a universal minimum. | Give the same provisional warning before approval and in the portable report. Account for visible limits or explicitly state their uncertainty. An unreadable observation must never become a capacity claim. Do not impose a memory gate, relax confinement, or treat a successful preview as a passed scan. |

The observations used a mocked Ubuntu-like system, with kernel label 5.15.0 and ABI replies 1, −1 or 4 to separate version labels from behavior. The package and updater plan checks used fakes. Negative controls will vary the ABI independently of that label, disable optional desktop libraries, withdraw individual capabilities, exercise both authorization routes and omit or corrupt memory accounting.

## Follow-up before handling inaccessible optional components

**F6.** At `82d2653`, 66 tests passed. New fault injections found that a permission error during the procfs directory observation stopped both the report and guided preview. An unreadable systemd directory aborted portable reporting, and an unreadable pkexec path could prevent a working sudo route. A simulated GI loader raising an OS error also aborted the portable report and escaped from the wizard entry point before the terminal fallback. These were synthetic errors in separate Python processes. No desktop toolkit connected to a display.

Treat denied observations as unknown or unavailable and keep reporting. An unavailable optional helper must leave the other route usable. Retain strict requirements for actual administrator commands, the native systemd desktop and staged scanner self-test. Exercise the guided entry point with a failed GTK import and a known unsupported ABI so the fallback has a deterministic, harmless outcome.

## Corrections and verification

| Finding | Change | Result |
| --- | --- | --- |
| F1, F2 | `ce86be5` and `82d2653` share the scanner platform checks and read-only advice. | A 5.15 label with modeled ABI 4 passed. A 6.8 label with ABI 1 stopped. The existing guided refusal remains for an unavailable probe. The separate system package installer rejects a confirmed low ABI and warns on a failed query, since its boot service may run under different restrictions. Removal bypasses the installation checks. Seccomp status and procfs visibility remain hints. |
| F3 | `53dca03` separates optional development metadata, worker queries and database listing. | A timeout, failed command, malformed reply or absence of pkg-config preserves other observations. Fixtures covered 1.2.0, 1.4.6, 1.5.5-1 and 1.40.0. A simulated permission failure after the worker query preserved the database path. |
| F4 | `2f0e588` checks the executable used for each route. | No authorization tool is needed for a plan with no administrative actions. With such actions, previews identify a sole working route or stop when both helpers are unavailable. Presence alone never establishes that authorization will succeed. |
| F5 | `82d2653` presents the same advisory in portable JSON, the terminal, the GTK wizard and the package installer. | Observed available RAM of 0, 566, 768 and 1,024 MiB triggered advice. The 1,025 and 4,096 MiB controls did not. A modeled 768 MiB ancestor ceiling still triggered advice with 4,096 MiB available at host level. Missing or ambiguous data remained unknown. The first wizard test fixture lacked pkexec, so its expected approval failed. Supplying the simulated helper corrected that control. No memory estimate stopped installation. |
| F6 | `00fd558` tolerates inaccessible optional observations. | The original denied-path controls now retain diagnostics and alternate approval routes. The failed toolkit import reached the terminal fallback and returned the ABI 1 explanation. Inert widgets exercised the actual wizard page builder and showed the warning before the install button. |

### Reproduction

From `HearthAV/`, run `/usr/bin/python3 -B -m unittest test_preflight` under an ordinary account with a disposable home. The [public preview matrix](../../HearthAV/test_preflight.py) at `cf2d622` runs the guided entry function with `check=True`, the actual package and updater parsers, synthetic command transcripts and no writes to the modeled home.

| Dimension | Modeled values |
| --- | --- |
| Distribution ID | ubuntu, debian, pop, linuxmint, fedora, steamos, arch |
| Machine | x86_64, aarch64, ppc64le, riscv64 |
| Landlock query | Failed, ABI 1, ABI 3, ABI 4 |
| Packages | All present or missing GCC, the ClamAV development package and FreshClam |
| Available RAM | 566 MiB, 4,096 MiB |

All 448 combinations matched the expected route. The 160 accepted native plans each issued one simulated package query and one simulated systemd snapshot. The 32 SteamOS plans used neither. The 256 unsupported or inconclusive combinations stopped before either query. Repeated package states on routes that never consult the package manager are controls. These are modeled branches, not 448 different supported physical systems.

The final broader suite passed **70/70** tests in 15.787 seconds. It comprised `test_preflight`, `test_source_bundle`, the `Plans` and `Install` classes in `test_setup_desktop`, its standalone bundle help test, `test_install_lifecycle.Migration` and the early-failure package test. Four fresh Python processes shuffled `test_preflight`, `test_source_bundle.PortableReport` and `test_setup_desktop.Plans` with seeds and Python hash seeds 0 through 3. All **160/160** repeated tests passed with warnings treated as errors.

### Limits

The 1,024 MiB advisory is a conservative choice for this preview. The readings use whole MiB. Numeric cgroup v2 limits are shared ceilings, and only visible ancestors up to 64 levels are considered. The observations do not deduct cgroup usage or forecast reclamation, swap, concurrent work, service limits or signature growth. Unknown capacity remains possible even when no warning appears. No admission threshold or scanner isolation policy changed.

These checks exercise planning, diagnostics, source staging and simulated installation transitions. They cannot establish repository availability, matching headers, functioning approval agents, usable kernel filters, trusted signatures or runtime protection. The [portable guide](../../HearthAV/PORTABLE.md) explains how to interpret the observations and run the worker self-test.
