# HearthAV security audit follow-up

**16 December 2026 · Linux x86-64 · Desktop 4.1 RC1 and core 0.1 RC1**

## Defense core review

The independent follow-up on `hearthav-core` dev3 (`827bdec`) reported that all five findings below were resolved. The reviewer reported no remaining critical or high-severity bypasses in the mechanisms examined. This assessment covers the reviewed sensor, policy, local communications and guard behavior. It establishes neither a detection rate nor compatibility with every desktop or kernel.

| Finding | Change | Evidence and remaining limit |
| --- | --- | --- |
| Read-only process checks raised tracing alerts | Restrict the denial to attach-mode access checks | The guest could read executable and mapping metadata. Memory access requests remained blocked. |
| Browser grants blocked executable memory needed by JITs | A browser-only grant permits anonymous pages to switch from writable to executable. Simultaneous write and execute access stays blocked. | Empty-page controls passed. Browser wrappers, JIT engines and WebAssembly workloads still need application tests. |
| Inline scripts and sensitive changes escaped review | Correlate recognized interpreters with credential access and connection attempts. Cover additional developer, cloud and startup files. | Inline and piped fixtures triggered advisories, as did an authorized-keys write request. Legitimate administration can produce similar events. |
| Separate mounts obscured file events | Add directory anchors and follow one mount boundary where supported | The guest covered a separate Documents filesystem, a Downloads bind mount and the managed volume path. Nested mounts and fallback hooks can reduce coverage. |
| A replacement core could supply matching checksums | Keep the first verified inventory digest across guard restarts and desktop upgrades. Require explicit approval for a different digest or removal. | [Guard tests](../../../tests/unified_core/test_core_guard.py) cover replacement, checkpoint reload, approved changes and removal. Verify the initial installation independently. |

**Candidate validation.** The extracted files from the local `0.1.0~rc1` and `0~dev3` builds were byte-identical. The [disconnected Linux 7.0.9 guests](../legacy-core/CORE.md#disposable-vm-checks) passed with BPF LSM enabled and disabled. The latter confirmed the policy refuses readiness while the sensor continues to report. The [synthetic replay](../../../../benchmarks/core_replay.md) records both expected detections and benign sequences that trigger reviews.

**Deployment.** Build the [desktop candidate](../../../README.md#rebuild-from-source) and [optional core](../legacy-core/CORE.md#build-and-verify-without-installing) separately. Start with the sensor. Read the [grant rules](../../../confinement/lsm/README.md#coverage) before enforcement and the [guard procedure](../legacy-core/CORE.md#approving-a-core-upgrade-or-removal) before an upgrade or removal. Alerts remain advisory. Job freezing requires an explicitly launched offline job and manual action.

## Earlier desktop changes

The [system service](../../../confinement/exec-gate/README.md) checks direct launches across home accounts on the marked mount. An additional [CPython integration](../../../confinement/python-policy/SYSTEM.md) covers ordinary site-enabled scripts. [Guest tests](../vm-tests/VM-SYSTEM.md) time full independent verification after startup and a separate cold full control. [Archive reviews](../design-notes/ARCHIVE-STORES.md) inspect a bounded subset of ZIP metadata for unusual combinations without requiring a known hash.

The [supervised session](../../../confinement/apparmor/README.md) uses AppArmor for executable files and mappings and a [CPython launcher](../../../confinement/python-policy/README.md) for script execution. It leaves ordinary data reads available in the tested applications. [New guest runs](../vm-tests/VM-SESSION.md) exercise this mode with BPF LSM disabled and [reduce cold responder startup](../design-notes/COLD-START.md) while retaining independent checks. It covers only the selected session and Python runtime.

The [optional Linux security hooks](../legacy-core/DOWNLOADS-LSM.md) protect the ordinary Downloads path without a separate mount. They cover direct execution and file reads by the system Python 3, Bash and Dash while active. See the [VM results](../vm-tests/VM-PLAIN.md) and [independent cold pattern verification](../design-notes/DAILY-PATTERN.md) for new coverage and limits.

The highest priority is preventing harm before a signature is available. The [Downloads mount](../legacy-core/MOUNT-POLICY.md) blocks direct launches from first placement, including legitimate programs. A private directory on existing storage suffices. An optional [interpreter gate](../legacy-core/INTERPRETERS.md) blocks file opens from selected programs. The separate [in-home barrier](../legacy-core/SHIELD.md) needs time to register new folders. The other changes help a person spot and investigate unfamiliar activity sooner. A file score, a behavior sequence or a burst of writes cannot independently move files or stop processes.

**Release status.** The packaged executables, Debian package, tarball, ISO and signatures are still the original 4.0.0 artifacts. The original signed checksum list correctly reports mismatches for the two edited sources it covers, `scanner.py` and `inspection.py`. Use an intact release for release verification. The current sources require a new build. The updated shield ran only in disposable guests. No host service was installed, enabled or restarted.

## Independent review of the development sources

The review described the working tree after 2dde27b. These changes were checked against 664bb72. Automatic response remains off by default.

| Finding | Change and remaining limit |
| --- | --- |
| Startup files missed under load | The [guard](../../../src/audit_policy/guard.py) visits configured roots first and rotates between directory trees. It pins directories beneath the survey root. Gaps still report exhausted entry or byte budgets. |
| Ordinary downloads skipped | The [responder](../../../src/monitoring/response.py) accepts a group-writable file only after checking local private-group membership and excluding access ACLs. Shared and world-writable files remain ineligible. |
| Pause safety | The [watchdog](../../../src/monitoring/resume.py) runs in a fresh interpreter. Hashing and durable preparation precede the pause. Up to 16 matching processes share a window through the move and audit commit, with a 30-second rescue deadline. |
| Script decoding, archive and process coverage | Only printable decodes spend the twelve-result budget. Input bytes and attempts remain bounded. [Inspection](../../guides/INSPECTION.md) handles isolated NULs in embedded text, more upload and rewrite indicators, relative script arguments and more file extensions for burst alerts. [Learning](../design-notes/ADAPTIVE-RESEARCH.md) now considers binary strings and can learn selected single cues after warm-up. |
| Lost history and damaged checkpoints | Retention waits for the guard up to a bounded backlog. The guard syncs and checksums two copies. A disputed pin, exhausted backlog or loss of both copies still needs [manual recovery](../../guides/SECURITY.md#checkpoint-recovery). |
| Stalled responder | The [relay](../../../src/desktop_ui/notify.py) reuses its watch, validates private files and retires unresponsive jobs. Unconsumed IDs can be checked again after worker exit. An interrupted action needs manual review. |
| Database contention and suspend | The ledger normally verifies in a WAL reader snapshot and rechecks for concurrent changes under the writer lock. Full checks remain linear in retained history. Heartbeats use a boot identifier and a monotonic clock. |
| Cold verification | The [daily verifier](../design-notes/DAILY-HASH.md) accepts a single CLD or CVD with bounded decompression and independent native confirmation. Other layouts use the full verifier. |
| Interrupted vault operation | The [vault](../../../src/monitoring/vault.py) commits an inode-bound restore proof before renaming the file. The final transaction rechecks authorization. A failed final write can leave a recoverable item, so inspect the vault after an interrupted action. |
| Installation, audit and backup | The installer revalidates sudo after the updater wait. MCP preserves request IDs on internal failures and separates them from parse errors. Documents snapshots support a checked in-home XDG location. |

**Validation.** The isolated source build passed 443 Python tests, nine AppArmor tests, 15 Python launcher tests, native scanner and execution gate checks, and package builds. A separate local test retained a valid pin across 23,000 new activities. Two disposable programs paused and resumed together, and the watchdog resumed a stopped test process on pipe loss. The installed daily 28213 CLD passed the live exact-hash and pattern checks. CVD coverage used compressed fixtures. The new code has yet to run through a privileged installation or reboot in a managed guest.

The optional execution policies still have different coverage. Polling can miss short-lived processes and piped input. TCP sampling does not cover UDP. The monitor and responder still share the desktop account, and [on-demand verification](../design-notes/DAILY-HASH.md#using-the-on-demand-path) remains available to avoid an idle second engine. Managed platform requirements, the 256 MiB signature limit, private backup permissions and read-only recovery mounts remain in place.

## Measured latency by stage

| Measurement | Result | Scope |
| --- | --- | --- |
| [Cold file patterns](../vm-tests/VM-PLAIN.md) | 15 of 15 within 878 ms of file close | Three guests with Python standard-library bytecode. A minimal image without it reached 1,092 ms. One known test rule with different whole-file digests. |
| [First launch on existing storage](../vm-tests/VM-INTAKE.md) | **160 of 160 denied** | Four single-disk KVM guests. Direct execution through the restricted mount. |
| [Interpreter opens](../vm-tests/VM-INTAKE.md) | **160 of 160 denied** | Bash and Dash, invoking and sourcing files on the same four guests. Ordinary document reads passed. |
| [First launch after placement](../vm-tests/VM-MANAGED.md) | 120 of 120 denied on the dedicated volume | Three KVM boots. Half the launches followed a subtree rename. No registration wait. |
| [Direct launch to kernel denial](../vm-tests/VM-SHIELD.md) | All 300 timed attempts denied. Per-boot 95th percentile 2.004–2.531 ms | Three fresh guest boots on ext4. Mark already present. |
| [New and moved private folders](../vm-tests/VM-SHIELD.md) | Expected registration counts visible in 100–120 ms | Benign direct launches denied after the count changed. A launch can precede registration. |
| [File arrival to local warning](../design-notes/FAST-DETECTION.md) | 34.5–42.1 ms to commit, 500.1–502.7 ms to relay wake | 12 inert arrivals during a simulated busy scan. Excludes desktop display. |
| [Launch to process probe](../design-notes/BEHAVIOR-RESEARCH.md) | Median 199.77 ms for ten benign processes at staggered times | Probe timing only. A process can exit between samples. |
| [Cold on-demand quarantine](../vm-tests/VM-INTAKE.md) | **10 of 10 within 775 ms** for an eligible official SHA-256 signature. Full-load control took 13.35 seconds. | Two KVM guests with real monitor, guard and relay. Each file started a new verifier. Most signatures require a full engine. |
| [Historical sequential cold response](../design-notes/RESPONSE-TIMING.md) | **12.92 seconds** | One sequential EICAR trial with simulated guard readiness. Loading an independent scanner took 12.50 seconds. |
| [Warm automatic quarantine](../vm-tests/VM-MANAGED.md) | **10 of 10 within 218 ms**. Per-boot median upper bounds of 107 and 110 ms. | Committed detection to completed response, including relay and independent verification. Two KVM boots. |

These measure distinct stages under different workloads. None estimates protection against a frontier model. The launch barrier applies a location policy even when the executable is unfamiliar. Alerting can happen after code has run.

## Audit disposition

| Finding | Changes in the working sources | Remaining limit |
| --- | --- | --- |
| Preferences could silently disable protection | Fixed the ledger field collision that discarded the settings digest. The monitor and responder check a separate binding in the verified transaction. Unverified choices cause a warning and alert-only defaults. Reconstruct legacy settings only from a complete verified history. [Recovery and opt-ins](../../guides/PROTECTION.md#if-hearthav-cannot-verify-settings) | A process controlling the account can still use normal settings commands. A crash between file replacement and database commit can require a reset. |
| Empty boot inventory | The guard reports a gap unless it hashed at least one matching boot file. An interpreter entry or a symlink alone cannot satisfy the check. | Hashes establish a comparison point. They cannot validate an already compromised boot environment. |
| Inconsistent Downloads paths | Scanner, audit hints, responder and kernel policy support localized XDG folders. Automatic consent binds the chosen folder. The monitor warns about changes to the startup folder list. [Folder constraints](../legacy-core/SHIELD.md#folder-selection) | Enforcement uses a narrower path grammar than read-only scanning. Review folder changes before restarting services. |
| New subdirectories outside the barrier | A separate confined child can register new private and moved subtrees under a pinned root. The listener answers denial requests independently. Both clear active capability sets before readiness. [Kernel behavior and new setup privilege](../legacy-core/SHIELD.md) | Registration can lag creation. Lost directory events suspend new registration. The separate [Downloads mount](../legacy-core/MOUNT-POLICY.md) removes the registration window for direct execution through that mount. Unrecognized interpreters, copies outside the mount and in-memory execution remain risks. It requires administrator provisioning. |
| Static detection depth | Three layers of literal decoding share one budget. The 1.5 worker checks combinations inside nested text samples without exporting their contents. ClamAV verdicts keep priority. [Inspection rules](../../guides/INSPECTION.md#static-checks) | Official definitions only. Selected layers and byte windows can miss relevant content. Repeated archive scans may cost more CPU. |
| Process blind spots | Check up to 24 newly allocated PID numbers per rapid pass. Rotate 48 descriptor observations across up to 1,024 entries on scheduled passes. Revisit recent signals within the existing mapping budget. Live file warnings can trigger a rate-limited extra pass. [Process research and tests](../design-notes/BEHAVIOR-RESEARCH.md) | Snapshot sampling still misses short-lived activity, high descriptors, other accounts and network namespaces. There is no UDP or DNS inspection. |
| Learning and drift | Wider file sampling, a fixed threshold for paired danger signals, limits on repetitive training and a holdout for high-error observations after 128 updates. Only real updates consume training quotas. [File research and tests](../design-notes/ADAPTIVE-RESEARCH.md) | Similar workloads can take longer to learn. Sustained poisoning and a compromised initial profile remain possible. |
| Response latency and memory | Wake the monitor on committed warnings and shield status changes. Publish requests on the next pass. Wake the desktop relay on status replacement with a ten-second fallback. With opt-in, shorten relay coalescing to 100 ms and [preload an independent verifier](../design-notes/WARM-RESPONSE.md) when resources allow. [Exact daily signatures](../design-notes/DAILY-HASH.md) can use a fresh limited verifier. | A new worker still has a substantial startup cost. A pause targets five seconds with a separate rescue timer. Quarantine cannot stop an already running program. |
| Worker isolation | Expanded startup denials, added a default-deny scan phase and negotiated newer Landlock restrictions through ABI 10. [Sandbox details](../../guides/SECURITY.md#development-changes-after-the-40-audit) | Validate additional parser paths and architectures before release. The minimum remains ABI 3. |
| Platform and recovery scope | Kept the existing supported installer and offline reader boundaries. | The managed baseline is still one desktop account. The offline reader remains ext4-only with the documented LUKS and LVM limits. Additional filesystems require independent read-only recovery tests and mount semantics review. |

## Two immune-inspired experiments

**Short-term process evidence.** Keep per-signal timestamps for the same validated process, expire each cue independently and spend a bounded number of probes on follow-ups. An earlier credential-related file descriptor plus a later verified TCP socket can raise review even when the first descriptor has closed. In a synthetic replay with 180 processes and no competing urgent work, the next sample arrived at simulated second 3. Ordinary rotation would have returned at second 30. This tests the scheduler. A socket observation cannot establish what was transferred.

**Learning under uncertainty.** For the 12 features, compute the mean of the squared reconstruction errors. The normal threshold is `max(floor, mean + k × standard deviation)`. With a corroborated target and capability in script or executable text, use the configured floor. The test profile gave an unfamiliar combination 0.14317, below the usual 0.25296 but above the balanced floor of 0.085. Among 500 identical observations with distinct identities, only 16 changed the model in one training period. A score has no calibrated interpretation as an infection probability.

These experiments adapt ideas from [time-windowed immune detection](https://arxiv.org/abs/1006.1512), [NIST's adversarial learning taxonomy](https://csrc.nist.gov/pubs/ai/100/2/e2025/final) and [research on continual learning in security](https://www.usenix.org/conference/usenixsecurity26/presentation/he-yiling). The budgets, thresholds and rules are local choices. There is no measured detection rate against novel threats or evidence that authorship can be identified.

## Reproducing the checks

Use a disposable profile for any manual testing. Reading settings can migrate the journal and an older build cannot verify the new policy digest. The [portable build](../../guides/PORTABLE.md) supports manual scans and foreground monitoring. The kernel service and automated actions need a managed installation.

On a development machine with the [build dependencies](../../../README.md#installation-and-rebuild), a current official database and an unprivileged desktop account, run this from the HearthAV source directory.

~~~sh
/usr/bin/python3 -IB check-source.py --core --session --system-gate
/usr/bin/python3 -IBS lsm/test_desk.py
~~~

The optional first argument is a directory of unpacked development headers for the installed `libclamav.so.12`. The script copies sources into temporary storage, rebuilds the worker and shield, builds and validates the Debian package, runs the engine self-test and discovers `test*.py` with a disposable home. A test needs a local Unix datagram socket. The script removes its temporary build on exit. It leaves release files and system configuration alone.

The full candidate checks also need the [session](../../../confinement/apparmor/README.md), [system gate](../../../confinement/exec-gate/README.md) and [embedded launcher](../legacy-core/DOWNLOADS-LSM.md) build dependencies. The local x86-64 runs passed **532 Python tests** across the discovery, sandbox, AppArmor, Python launcher and embedded launcher suites (491, 5, 9, 15 and 12). ClamAV 1.5.5 loaded daily database 28213 with 3,628,208 signatures and reported Landlock ABI 10. Self-tests covered clean text, the inert EICAR antivirus test string, compressed EICAR, repeated embedded reviews, separated indicators, layer and byte limits, and signature precedence. Two test package builds were byte-identical.

The unprivileged fixture uses real inotify, directory handles and capability dropping with simulated permission events and marks. The separate [QEMU harness](../../../tests/vm/check-shield.py) exercises real permissions and denial across accounts. See the [fanotify report](../vm-tests/VM-SHIELD.md), [dedicated volume results](../vm-tests/VM-MANAGED.md) and [single-disk checks](../vm-tests/VM-INTAKE.md) for reproduction and limits. The guest separately tested the pause timer on a benign sleeping process. No full GTK session, signature-triggered process pause, real malware, held-out incident corpus or frontier model was used.

### Local timing sample

One worker startup took 11.63 seconds. Resident size after the checks was about 962 MiB. For each row, one warm worker inspected the same small temporary file 100 times through `scanner.inspect_file`. The table shows the median and the 95th ordered time. The inputs were inert text and a deflated ZIP of the same review fixture.

| Fixture | Median | 95th percentile |
| --- | ---: | ---: |
| Ordinary text | 9.35 ms | 10.02 ms |
| Script indicator pair | 9.39 ms | 10.20 ms |
| Embedded indicator pair | 12.40 ms | 13.00 ms |

These timings exclude queueing, live monitoring, desktop delivery and any subsequent independent action. A cold responder can take seconds even for tiny files. The desktop wake-up test verifies a replacement during a 500 ms coalescing window and the timed fallback separately.

## Before release

1. Extend the minimal ext4 guest results to a complete managed desktop, more kernel versions, XFS and Btrfs. Measure simultaneous load, fanotify pressure, watchdog recovery and startup gaps. Time actual desktop display and the managed quarantine path under sustained load and memory pressure.
2. Evaluate the new rules against opt-in, de-identified Linux activity traces with independent labels and benign workloads such as builds, syncing and backups. Keep later time periods, related applications and threat families out of calibration. [TESSERACT](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury) motivates time-aware evaluation and realistic prevalence. Compare cold and mature profiles, dropped events, recalls by family, false reviews per endpoint-day, peak resident memory and tail latency. Track false interventions separately from alerts. With zero false interventions in independent representative trials, the one-sided 95% upper bound is `1 − 0.05^(1/n)`. It takes 2,995 such trials to put that bound below 0.1%. Correlated fixture repetitions cannot support that inference.
3. Test a complete upgrade from the signed 4.0.0 desktop to the new desktop version in a managed guest, including retained settings, guard checkpoints and a reboot. The candidate installer recognizes 4.0.0 and the guard tests cover digest retention. Rebuild and sign the complete release through the publisher's release process.
