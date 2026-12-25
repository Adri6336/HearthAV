# HearthAV preview audit journal

**Follow-up.** The [VM lifecycle journal](vm-lifecycle.md) records new native guest boots, upgrades and fixes after this baseline. Separate results cover [SteamOS recovery](vm-steamos.md), [installer rollback](vm-review.md) and [release and offline media](vm-release.md). The decision to keep the preview in testing still applies.

Started 2026-12-19 (Chicago) on source `25a79b02f1b4e19dbda3d37e6be8350ad3e52b2a`. Independent workstreams log findings before fixes in the [scanner core](audit-core.md), [quarantine](audit-vault.md), [decoy](audit-decoys.md) and [distribution](audit-distro.md) journals.

**Decision — keep the preview in testing.** The corrected source reports more incomplete scans, preserves independent evidence during failures and improves rollback and restore handling. Four local package files prompted reviews and four had incomplete coverage. This is evidence about specific code paths on one host. Malware sensitivity, activity under real intrusion conditions and compatibility after reboot on each distribution remain unmeasured here.

**Release status.** The audit covered local dev6.1 builds. The fixes were integrated after the [dev6.2 release](https://github.com/Adri6336/HearthAV/commit/57d5bea6c7130b5c8a944a2b08d6b76fe7188d7b). The signed downloads still contain the original release. This source audit installed no host service, quarantined no user file and published no release. See [measurements](#measurements), [reproduction](#reproduction) and [release gates](#release-gates).

## Integration with dev6.2

The dev6.2 GTK test expected a firewall preview while its simulated scanner report omitted the phase. The combined desktop showed startup in that case. The updated test passed on a private virtual display. It checks startup, stopped and stale definitions separately, then verifies the firewall preview with a current report explicitly in the monitoring phase. The motion, Setup and Rescue checks also passed.

The full source suite passed 798 main and 41 additional tests on the combined tree. A local unsigned build produced setup SHA-256 `1799d195dc20cc2f8efc738a0660e5d3ddbd10a2cd4799614a1e1470e7f6e1e8`. The desktop and core package checks passed. The offline companion and ISO rebuilt byte for byte. A temporary dpkg root passed the 4.0 to dev6.1 to dev6.2 unpack sequence, rollback, re-upgrade and desktop-only restoration. These were local integration checks. The [full VM matrix](vm-lifecycle.md) applies to the dev6.1 candidates.

The original dev6.2 signature verified against the bundled release key. All 23 entries matched using the release archive for its original source files and helpers. That signature covers the released files only. A new build of the combined source requires its own release verification.

## Protocol and decision rules

Assume an observer knows the design, a downloaded file is untrusted, and services, storage or clocks can fail. The properties under test are independent evidence collection, explicit uncertainty, identity before action, data preservation and verifiable platform support. Use temporary files, simulated component failures and unprivileged local tests. No execution of scanned samples, host enrollment, firewall edits, live malware or production deployment.

1. Check the signed manifest before edits, then rebuild the unmodified source in a disposable directory. Re-run the same source checks after fixes. A valid local signature does not independently authenticate a publisher.
2. A bounded parser, partial I/O, failed worker or stale definition set must not turn into a successful full scan. Verify that useful warnings survive, coverage remains separate and automatic action is withheld on uncertainty. Check both positive and negative controls.
3. Compare the same deterministic set of installed package files before and after fixes, with 150 unique contents each from executables, Python modules and compressed documentation. Record reviews, matches, incomplete files, errors and elapsed times separately. Reject drift in the corpus fingerprint or loaded database for paired comparisons. Use EICAR, zipped EICAR and nested zipped EICAR as functional controls only. Do not infer real-world malware sensitivity from these.
4. Keep host results, simulated distro cases and historical VM reports separate. A platform earns a fresh lifecycle pass only from installation, update, reboot, removal and protection checks on that build.

## Observations before remediation

| ID | Priority | Evidence from baseline | Acceptance criterion |
| --- | --- | --- | --- |
| S1 | High | A 70,000-byte repeated-character gzip made HearthProbe report a ratio limit. The main Python scanner returned an empty list with a negative signature worker. A truncated gzip trailer was also unreported. Member and text clipping have paths with no recorded limit. | Bound decoder resources, propagate actual limits through desktop and offline scanning, retain independent evidence, and withhold automatic action. |
| S2 | High | Injected parser ValueError caused zero signature calls. The native ClamAV adapter can return a review with an incomplete suffix, but the Python incomplete check returned false for that outcome. | Always try the independent signature check on eligible pinned files after a recoverable parser error. Preserve the review alongside an explicit gap. |
| S3 | High | The Python fast client treated the documented incomplete reply as a protocol error, closed a functioning worker and entered cooldown. | Use the full scanner for that item, keep the next fast request operational, and retain transport error handling. |
| S4 | Medium | The standalone file API reported clean when a mocked read returned zero bytes for nonempty input. It opens a path before rejecting non-regular objects. | Verify file type before reading and record read or stability failures. |
| S5 | Medium | CLI scan returned 0 with a worker reporting a database two hours in the future. Status, heartbeat, self-test and monitor use different age bounds from intake and automatic response. | Require the same interval as action authorization, including both endpoints. |
| S6 | High | The initial unprivileged suite showed an unclosed Unix socket on denied bind. The same 12 trap tests passed with local socket access. Code review also found unconditional config replacement on port changes, and cleanup checks content without validating the recorded file identity. | Close failed listeners, leave unrelated sockets and user-edited files alone, keep valid decoys monitored. |
| R1 | Release gate | All 23 original manifest entries and the signature verified against the bundled key. The source rebuild produced the same desktop package hash. The installer SHA-256 in VM-SETUP.md differs from this release. | Preserve the signed artifacts, label historical evidence and distinguish source changes from distributed bytes. |
| S7 | Medium | The paired sample flagged two compressed documents because references to the curl manual or dependency were counted as command use. A tool with independent network and evaluation functions was described as chaining them. ZIP record constants in a packaged binary also generated spurious internal limits. | Distinguish prose references from commands, avoid claiming demonstrated data flow, and require evidence of a ZIP before registering directory limits. Test a disjoint second sample after changes. |
| S8 | Medium | Python decompression caps output but both XZ decoder sites omit the decoder memory limit. | Cap decoder working memory independently of output, report recognized container decoding failures, and test ordinary compressed streams. |
| S9 | Medium | Like the setup status probe, the CLI and desktop accepted a recent PID with old engine data even during reload. The status command checked only whether the phase string was nonempty. | Require the actual monitoring phase before describing the engine as ready. Preserve the limited background mode indication. |

### Second pass

- S1 also covers buffers clipped before the binary recovery pass and recognized ZIP files whose directory evidence is available but whose full contents exceed the prefix budget.
- S7 holdout reviews were `apt-key`, `ckbcomp` and `padsp`. No holdout detection threshold or rule exception was added. The decoded-content message overstated what static co-occurrence demonstrates, so its description was corrected. Two large documents also had a reported content limit.
- S6 includes deferring listener creation until monitor startup. Before that change the baseline full run with local sockets emitted eight unclosed-socket warnings from monitors constructed for diagnostics or tests without being run.
- **S10 (validation, medium).** The extracted offline companion passed plain, EICAR and ZIP controls, then failed the desktop `test_engine` budget check. The desktop expects a gap at 65 embedded layers. The offline helper deliberately allows 8,192 layers and 64 MiB of embedded samples. Check both sides of the actual offline limits without changing production budgets or accepting an arbitrary outcome.
- **S11 (high).** After the core follow-up, I retested the Python container reader with two compressed text streams. Only the first was returned, with no gap even when the second was interrupted. A ten-byte header also yielded no gap for gzip, bzip2 and XZ. Require bounded multi-stream decoding, a shared output cap and explicit uncertainty for short headers or unfinished streams.
- **S12 (high).** The reverse of S2 remained possible. If the signature connection raised a fatal error after the static pass, the CLI and monitor lost the earlier review along with the return value. Retain that evidence without an actionable digest or cache entry. Still abort the failed CLI scan or reload the failed monitor worker. Never reuse a failed connection.
- **S9 follow-up.** The updated stopped title still shared the healthy subtitle. The activation sound, verifier readiness hint and notifier could also rely on the previous engine during a phase change. Check these consumers together, preserving high-priority incident messages and ordinary startup behavior.

## Fixes and retests

| Findings | Revised behavior | Evidence |
| --- | --- | --- |
| S1, S8, S11 | Forward explicit static limits to the desktop and offline scanner. Check decoder completion and cap XZ dictionary memory. Combine up to eight consecutive gzip, bzip2 or XZ streams with one 512 KiB output budget. Retain the independent signature check. | Size, ratio, clipped secondary view, ZIP directory, decoder and partial read tests passed. Three new two-stream cases failed before S11 and passed afterward, including truncated and over-budget comparisons. An incomplete file with a signature match triggered neither automatic response nor clean training. |
| S2, S12 | Keep the useful evidence from either scanner. Report parser failures without member names. Record an incomplete native warning explicitly. If the signature connection dies, emit the existing review without an actionable digest and still abort the CLI run or reload the background worker. | Injected parser, read and communication faults with positive controls. The CLI and monitor preserved the review. The subsequent healthy scan passed. |
| S3 | The fast client's incomplete reply requests the full scanner for that file. | Two sequential requests used one full scan and kept the fast client available. A fast-only result still reports limited coverage. |
| S4 | The standalone reader pins a regular file, checks identity and reports short or unstable reads. | A mocked early EOF and a temporary FIFO both produced limited results. |
| S5, S9 | Accept definition ages from −3,600 seconds inclusive to 72 hours exclusive. Separate recent process activity from monitoring readiness. Keep the limited mode visible. | CLI, setup, verifier and headless desktop tests covered clock boundaries, reload and stopped status. The desktop announced activation only in the monitoring phase in the simulated transition. |
| S6 | Provision listeners only for a running monitor, clean up startup failures and check identity before updating or removing decoys. | Nine [lifecycle regressions](audit-decoys.md) and the original listener checks passed. The eight unclosed-socket warnings from the baseline run disappeared. |
| S7 | Distinguish dependency and manual references from commands. Describe co-occurring operations without asserting a connection between them. Preserve reviews of actual indicators. | Two documentation reviews cleared. Adding a command to the prose controls retained the review. No package or filename was allowlisted. |
| S10 | Run [separate offline checks](../benchmarks/audit_offline.py) with the boot worker's 205-second timeout and the offline build's real thresholds. | All six returned the expected result. A first attempt with the desktop's 80-second timeout failed. Processing 8,192 members took about 105 seconds on this host. The 8,193rd triggered a layer limit. Exactly 64 MiB passed and one further 64 KiB member triggered a byte limit. |
| R1 | Separate the checked source, signed release and historical VM evidence. | Local signature, artifact hashes, source rebuild, release checks and remaining publication work are recorded below. |

The [core journal](audit-core.md) covers C1–C9, including input validation before adding event history and live alert delivery during ledger errors. The [vault journal](audit-vault.md) covers V1–V3, including verification of applied permissions, directory persistence and accurate recovery messages. The [installer journal](audit-distro.md) covers D1–D7. The decoy journal uses its own D1–D4 numbering. S6 and the decoy journal overlap. The identifiers are work items, so adding them would double count findings.

## Measurements

This host ran Pop!_OS 22.04, x86-64, kernel `7.2.15-76070215-generic`, Python 3.10.12 and Rust 1.95.0. The native worker reported ClamAV 1.5.5, 3,628,218 signatures, daily 28216 and Landlock ABI 10. A reported ABI establishes availability only. Access restrictions depend on the rules applied to a process, as described in the [kernel Landlock documentation](https://docs.kernel.org/userspace-api/landlock.html).

The [aggregate observations](../benchmarks/preview-audit.json) include both corpus fingerprints, counters, single-run timings and the build hashes. The [package sampler](../benchmarks/audit_controls.py) orders candidates by SHA-256 of relative pathname. It excludes empty files and inputs over 512 KiB, checks the dpkg inventory and recorded MD5 for consistency, deduplicates by SHA-256 of content, rechecks file identity and rejects database changes. Each block has 150 files from /usr/bin, 150 Python files and 150 gzip documents. This favors small, locally installed software. Package metadata does not establish a clean ground truth. Raw package data and private files were excluded from the report.

| Scanner and block | Files | No findings | Heuristic review | Incomplete | Signature matches | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Python + ClamAV, original A | 450 | 447 | 3 | 0 | 0 | 0 |
| Python + ClamAV, revised A | 450 | 447 | 1 | 2 | 0 | 0 |
| Python + ClamAV, original B | 450 | 447 | 3 | 0 | 0 | 0 |
| Python + ClamAV, revised B | 450 | 445 | 3 | 2 | 0 | 0 |
| Rust worker, revised A | 450 | 447 | 1 | 2 | — | — |
| Rust worker, revised B | 450 | 446 | 2 | 2 | — | — |

These categories were disjoint in the observed samples. The Rust protocol only reports no match, review or incomplete. The two implementations saw the same files. Do not add their denominators together.

- Block A informed rule changes. Block B was disjoint and first examined after the rule change. It informed message wording. The original source was also run retrospectively on B. A final repeat of both blocks agreed with the earlier revised counts and corpus fingerprints. There was no reduction in reviews on B. The overall change from 6/900 to 4/900 reviews is descriptive. A lower field false-positive rate has not been established.
- The revised Python reviews were Neofetch, `apt-key`, `ckbcomp` and `padsp`. The Rust worker reviewed the first three. These may reflect unrelated operations in legitimate tools. Review them in context. The two GCC changelogs, a systemd changelog and an NVIDIA README exceeded inspection budgets. The four explicit limits reveal existing uncertainty. Increasing extraction limits would carry additional resource costs.
- All three [EICAR](https://www.eicar.org/download-anti-malware-testfile/) controls matched as plain text, ZIP and nested ZIP. The three ordinary text controls had no findings. The extracted offline runtime also passed these six checks. They exercise the same test marker under three wrappers. They cannot estimate sensitivity to malware families or AI-assisted campaigns. See [ClamAV scanning documentation](https://docs.clamav.net/manual/Usage/Scanning.html) for engine behavior.
- The full scan timings include mixed caches, build activity and changing CPU load. No throughput claim follows. The test does not cover very large files, sustained event pressure or a representative population of personal documents.

## Platform and package results

- **Native host.** The new setup file printed the preview version and produced a Pop!_OS unified plan under `--check`. Its seven staged x86-64 core executables reference glibc symbols up to `GLIBC_2.34` in this build. Verify the loader, libraries, supported ClamAV API and required kernel features on the actual target. A package manager detection alone cannot establish compatibility.
- **Modeled systems.** Pop!_OS, Ubuntu, Debian, Linux Mint, Fedora and SteamOS passed the corresponding routing fixtures. The [installer matrix](audit-distro.md) also covers 32 updater states, nonstandard accounts, missing lists, status checks, service failures and recovery. Sixteen unambiguous states converged, while sixteen conflicting or incomplete states stopped for review. SteamOS uses a home-only scanner in a container. The Fedora read-only variants under test were rejected.
- **Build checks.** The optimized unified core, desktop and offline companion built in temporary directories. The desktop package matched between the independent build and the source suite. The release tests checked package inventories, ELF protections, policy parsing, 250,000 host entries, DNS and VPN drafts, the confined YARA-X worker, and staging and tamper rejection with a throwaway test key. The offline helper used for the limit tests matched the final helper byte for byte. No production signature was made.
- **Test environments.** Restricted execution initially denied three local socket cases. They passed with local IPC and loopback access in a disposable home. The original source passed 736 main Python tests and 41 auxiliary tests. The final source passed 780 main Python tests and all 41 auxiliary tests, plus the native checks. The headless desktop test loaded GTK 3 and emitted one Python 3.10 ImportWarning about the dynamic importer falling back to load_module. The test passed. A live desktop session was not exercised. The [core journal](audit-core.md) reports 277 active Rust tests passed, eight ignored, and Clippy with warnings denied. All 29 worker controls also passed in the optimized release build.
- **Outside these runs.** There was no new guest installation, live BPF or LSM enforcement, firewall change, system boot, physical power failure, SELinux policy test, ClamAV 1.4 runtime test or non-x86 build. The [older VM results](../../HearthAV/VM-SETUP.md) refer to another artifact. Sealed memory and socket cases have narrower requirements than activating the service on a real host.

## Reproduction

Use a trusted snapshot on a disposable x86-64 test system as an ordinary user. Install the [build dependencies](../../HearthAV/README.md#rebuild-from-source) and [unified prerequisites](../../HearthAV/UNIFIED.md), with the locked Cargo cache and current ClamAV databases available. This run used unpacked matching development headers and local build tools. The example assumes installed headers. A private copy keeps newly generated binaries out of the signed tree.

```sh
set -eu
work=$(mktemp -d)
mkdir "$work/src" "$work/packages" "$work/home"
git ls-files -c -o --exclude-standard -z -- LICENSE HearthAV research/benchmarks research_offline_boot/blue/hearthboot_crossview.py |
  tar -cf - --null -T - | tar -xf - -C "$work/src"
cd "$work/src"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export HOME="$work/home"
python3 -IB HearthAV/check-source.py --core --session --system-gate
(cd HearthAV && ./build.sh && ./build-shield.sh && python3 -IB package.py)
python3 -IB research/benchmarks/audit_controls.py > "$work/A.json"
python3 -IB research/benchmarks/audit_controls.py --holdout > "$work/B.json"
python3 -IB HearthAV/build-core.py --unified --deb "$work/core"
cp HearthAV/hearthav_*.deb "$work/core"/hearthav-core_*.deb "$work/packages/"
python3 -IB HearthAV/core/tests/release.py "$work/packages"
python3 -IB HearthAV/core/tests/worker_controls.py "$work/core/usr/lib/hearthav-core/hearth-scan-worker"
python3 -IB HearthAV/build-setup.py --core "$work/core" "$work/setup.run"
sh "$work/setup.run" --check
python3 -IB HearthAV/build-offline.py "$work/offline.deb" --core "$work/core"
dpkg-deb -x "$work/offline.deb" "$work/offline"
python3 -IB research/benchmarks/audit_offline.py "$work/offline/usr/lib/hearthav-offline/runtime"
```

Keep the existing toolchain and dependency cache available when changing HOME. For a baseline comparison, export the original commit separately and use the same measurement script with `--source /path/to/original/HearthAV`. Compare corpus hashes and engine metadata before interpreting any difference. The sample is local to the dpkg inventory. Use an independent package inventory and report per-platform results on RPM and Arch systems.

## Release gates

1. **Artifact identity.** Before editing, the bundled public key verified the manifest signature and all 23 entries matched. The original desktop package rebuilt to the listed hash. The historical VM installer starts with `3d3d0ebf`, while the signed preview starts with `5b0d500b`. After the fixes, the old signature still verifies the old manifest. Seventeen listed files still match. The six expected differences are `setup_desktop.py`, `setup_core.py`, `hearthav`, `recovery.py`, `scanner.py` and `inspection.py`. Other modified sources were never individually listed. The original signature cannot attest to this working tree. Keep the old downloads separate, issue a distinct candidate version and [verify the new release](../../HearthAV/VERIFY.md) against an independently trusted key. The installer script may select an existing adjacent setup file.
2. **Lifecycle.** Run the same candidate hash through fresh install, upgrade, sign-in, reboot, threat-list update, recovery and uninstall on each target. Check enforcing SELinux on Fedora, AppArmor on Debian-family systems, a kernel with limited monitoring, and installed SteamOS hardware. Verify each actual protection indication, restoration of user data and removal of HearthAV services. Test the offline companion from trusted media on disposable storage. The tools ISO was not rebuilt here.
3. **Efficacy.** Freeze rules and thresholds before evaluating additional independent corpora. Record labels and denominators by format, platform, size and collection period, with a separate incomplete category. Measure reviews per device-day, successful prevention, missed evidence, time to alert and resource use under sustained benign workloads. Independent controlled evaluation is needed before estimating protection against current threats. Do not infer attack attribution or a probability of compromise from a score.
4. **Safety.** Keep recovery and alert-only controls available during evaluation. Verify failure recovery on representative filesystems, including interrupted writes, rollback after a service failure and a simulated full ledger. Filesystem moves and SQLite updates are separate operations. Local identity checks reduce races but cannot guarantee recovery from every concurrent edit or privileged host compromise.
