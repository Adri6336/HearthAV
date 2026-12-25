# HearthAV 4.1 defensive audit and kernel rollout plan

## Release decision

**Keep the unified build in isolated evaluation.** HearthAV can stop specific file operations and connections before they complete. A fresh installation does not yet give every person that protection. Someone can see kernel monitoring, have no file restrictions and still reach an unfamiliar site. This is the largest gap between the product and its intended audience.

| Decision | Recommendation |
| --- | --- |
| Default for supported systems | Require verified kernel file enforcement for every interactive account and a confirmed host firewall. Never silently fall back to scanning alone. |
| Default for an unsupported system | Leave existing protections in place. Explain the compatibility problem and offer a tested recovery path. Do not claim managed protection. |
| Automatic action | Prevent forbidden access at the point of use. Hold untrusted launches, verify specific detections independently and preserve a reversible copy. |
| Release today | Hold. The unified development artifacts are unsigned. Installation, account coverage, web protection, recovery under stress and false blocking need further work. |

### What changed in this review

The loader now freezes and checks the actual file policy map. The service reports coverage for the person asking. Scan failures preserve evidence without authorizing file moves. Repeat downloads can receive fresh verification. Browser inspection gaps remain visible. Delayed DNS replies lose elapsed time before they can authorize a connection.

The changed sources require a rebuild. The host configuration, signed 4.0 files, installed services and activation defaults are unchanged. The rollout below is a proposal.

**Key result.** The guest kept denying restricted connections through two service replacements. In a separate run one denial lacked its expected alert. The replay also produced 5,120 advisories on deliberately benign activity. These results argue for specific, reversible controls.

### Scope and confidence

Three specialist agents reviewed kernel controls, detection and response, and networking. The lead review checked integration, release materials, user experience and recovery. Tests used inert files, offline replay and disconnected guests. No live malware, hostile websites, personal traffic or real advanced persistent threats were used.

**Reviewed 17 December 2026** in Chicago. Desktop `4.1.0~rc2~dev5.2` and core `0.2.0~dev5.2` sources, plus this review's changes. Base commit `44981bf80367727a2b2c68e42d188d851ee8755f`. See the [build comparison](../../../../README.md) and [unified evaluation](../../guides/UNIFIED.md).

## Threat model and priorities

**Assume a patient attacker can adapt, act quickly, send plausible instructions and use legitimate applications.** Build the defense around what the computer must prevent even when the file is unfamiliar and the activity looks ordinary. The source gives no basis for identifying whether a human or an AI initiated an event.

### What the protected person could lose

| Objective | Current boundary and remaining exposure | Required outcome |
| --- | --- | --- |
| Obtain credentials or sessions | Rules can restrict selected credential stores. A permitted browser still has legitimate access to its own session. | Limit access per task. Support phishing-resistant sign-in and a clear session revocation path. |
| Run unfamiliar code | File detection is asynchronous. The kernel can deny some direct launches. | Hold high-risk launches through a verified decision, including supported interpreter workflows. |
| Destroy documents | Selected writes can be blocked. Burst detection may happen after changes. | Deny unapproved writes and prove recovery from isolated, versioned backups. |
| Persist or gain remote control | Selected startup files, login activity and network events are visible. Listening services and OS updates remain separate responsibilities. | Restrict new inbound traffic, protect startup paths, and check patch and remote access settings. |
| Export data | Ordinary outbound traffic can pass. Registered jobs have stronger isolation. | Limit new flows by workload and constrain which data an approved application can read. |
| Disrupt protection | Restart handover works in the tested guest. Terminal failure and complete stop have different behavior. | Detect loss independently, preserve local access and recover without asking for a risky override. |

### How to read the findings

**P0** blocks a supported default. **P1** needs closure before broad unattended use. Fixed items describe the working tree. Open items describe residual risk. Severity reflects potential impact on households, including loss of access to their own devices.

Trust currently rests on the OS kernel, the boot path, administrators, package authorities and selected applications. A compromised kernel or signing authority can undermine local evidence. A separate trusted device and recovery media remain necessary for high-confidence recovery. This review sampled critical paths and tests. Independent review and broader validation are still required.

## Kernel enforcement and continuity

**P0 open | Enrollment and actual file policy are separate.** The [package builder](../../../packaging/build-core.py) does not provision a protected installation. The [unit](../../../core/system/hearthd.service) requires an enrollment file. Once configured, [service startup](../../../core/bins/hearthd/src/service.rs#L560) defaults to Linux Security Module mode and requires that mode to load. File rules are installed only with nonempty per-account grants. Firewall control needs its own setting and a policy.

The daemon accepts up to 64 user IDs between 1000 and 59999. The [desktop installer](../../../packaging/installer.py#L219) manages one boot scanner and the [guard](../../../src/audit_policy/guard.py#L734) checks up to 18 unit entries. A family computer can therefore have different coverage for each login. Require one authoritative roster across the scanner, guard, policy, desktop and recovery tests.

### Which operations the kernel covers

**P0 open | Scope depends on location and caller.** The [kernel gate](../../../core/bpf/gate.bpf.c) checks the calling account. Its [path classifier](../../../confinement/lsm/policy.h#L9) recognizes literal Downloads execution, Documents writes and selected credential, browser and startup paths. The [loader](../../../core/crates/hearth-bpf/src/live.rs#L970) requires a supported local home and accepts at most 16 grant entries per user. It pins native executable identities. Replacing a package may require new grants.

Localized folders, alternate mounts, account changes, open handles, existing writable mappings and interpreted content need explicit coverage tests. Readiness probes cover selected operations. The kernel supports both observation and denial through [BPF LSM hooks](https://docs.kernel.org/bpf/prog_lsm.html). Check the [active security modules](https://docs.kernel.org/admin-guide/LSM/index.html) and exercise the intended decision on each supported build.

### Startup and recovery

**P0 open | Protection can be interrupted.** The unit is wanted by the multi-user target. It provides no explicit barrier before ordinary login or network use. Guarded self-protection is optional. The unit allows three starts in twelve minutes, a 120-second startup and a 15-second watchdog. Its [descriptor store](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) keeps links through restart jobs. A terminal failure, full stop or reboot can release them. The [recovery unit](../../../core/system/hearth-recovery.service) restores firewall state only. Test continuity separately from successful startup.

### Who can change protection

**P1 open | Self-protection is limited.** [Guarded mode](../../../core/bpf/self.bpf.c) restricts operations on selected service files and kernel objects. The administrator and PID 1 retain recovery access. The [maintenance window](../../guides/UNIFIED.md) binds a signed transition to the boot, old and new manifests and a deadline. Verify the new manifest independently. Treat old write handles and writable mappings as unresolved exposure. Never make a password prompt the sole barrier to disabling protection.

## Scanning, response and behavior

**P0 open | A scan can finish after a launch.** [Monitor setup](../../../src/monitoring/monitor.py#L519) schedules content scans for the configured Downloads and Desktop folders plus `~/.local/bin`. Documents and Pictures get bulk-change tracking. Startup entries, processes and selected browser files have separate checks. [Queueing after file events](../../../src/monitoring/monitor.py#L704) is useful for detection. It cannot establish that a file was inspected before its first use.

The [scanner](../../../src/scanning/scanner.py#L845) samples large inputs and limits full signature scanning to files up to 256 MiB. Unsupported formats, unreadable content, archives with incomplete inspection and queue gaps must keep an explicit unknown verdict. The optional [on-demand trial](../../../src/monitoring/monitor.py#L317) can skip signatures for an otherwise unflagged input up to 16 MiB after a negative result from [three fast rules](../../../core/bins/hearth-scan-worker/src/main.rs). Keep full signatures in the managed baseline.

### A match does not guarantee containment

**P1 open | Response still needs a live session.** [Defaults](../../../src/audit_policy/preferences.py#L11) enable review and learning. Automatic quarantine and temporary process pause start off. Even after opt-in, the [responder](../../../src/monitoring/response.py#L74) requires recent definitions, an eligible Downloads file, current evidence and a separate verifier. The vault and source need compatible storage. Several archive and image types are excluded. Moving the file cannot undo actions already taken.

Retain fresh identity checks and a recoverable vault. Implement a managed hold before launch, a session-independent verifier and a clear status for contents that could not be inspected. A deadline or rate limit must surface a pending decision and recovery route. Never turn a timeout into a clean verdict.

### Unknown activity and manipulation

**P1 open | Learning is evidence for review.** The [fusion pipeline](../../../core/crates/hearth-fusion/README.md) links seven stateful rules with process history and statistical context. Pending training waits at least 24 hours and is discarded on lost telemetry. Graph eviction, missing ancestry and unfamiliar workloads still affect confidence. Separate desktop learning has its own [warm-up and local settings](../../guides/PROTECTION.md).

Keep deterministic restrictions independent of learned history. Suspend learning when evidence is incomplete. Require held-out validation before promoting a rule to automatic containment. Never let a friendly-looking alert description authorize a security change.

After a suspected account takeover, guide the person to a clean device to revoke sessions, recover the account and review sign-in history. Show exactly which operations HearthAV stopped and which may have completed. Preserve local evidence for a trusted helper without exposing credentials or asking the person to interpret process IDs.

## Network, intrusions and hostile sites

**P0 open | A blocking firewall can permit ordinary outbound traffic.** The [packet rules](../../../core/crates/hearth-netlink/src/compile.rs#L249) allow unmatched outbound connections in Balanced, Public and Server. Strict and Lockdown restrict new flows, with exceptions including established traffic. Preview temporarily removes HearthAV blocking. Enabling the controller without a [confirmed checkpoint](../../../core/crates/hearth-netlink/src/lib.rs#L233) need not install a policy. Some recovery failures remove the owned table to prevent lockout.

The explicit [recovery profile](../../../core/crates/hearth-netlink/src/compile.rs#L362) permits outbound traffic and inbound TCP port 22. It does not start an SSH server. [Network discovery](../../../core/crates/hearth-netlink/src/diag.rs) uses infrastructure and management addresses to avoid losing access. Address exemptions need independent validation, narrow service scopes and expiration. Test both address families, VPN changes, remote management, captive portals and other firewall owners.

### What reaches a browser

**P0 open | Hostile-page protection is incomplete.** [Browser inspection](../../../src/monitoring/browser.py) watches selected extension files and native messaging registrations. The [TLS parser](../../../core/crates/hearth-netlink/src/tls.rs) has no verified live browser enforcement path. DNS permissions apply to supervised jobs. An approved IP can serve many sites. None of these controls establishes that a login page or redirect is trustworthy.

The [signed feed](../../../core/crates/hearth-feed/src/lib.rs) needs an administrator-selected source, trust key and activation. No production endpoint ships enabled. The firewall caps live sets at 16,384 weighted elements. The [previous evaluation](../../guides/UNIFIED.md) reports memory exhaustion during a 250,000-address guest trial. Preserve capacity checks, source licensing, expiry and rollback.

### Intrusion defense

**P1 open | Failed logins and behavior signals need context.** An inbound refusal can prevent access. A login alert records activity and can arrive after access. Have the managed installer inventory exposed services, detect unexpected remote access settings and report missing system updates. Leave OS patching with the distribution. Make remote access an explicit administrative enrollment with a tested recovery route.

For online tools, require a trusted supervisor and a dedicated process group under [service isolation](../../../core/crates/hearth-contain/README.md). Keep unfamiliar automation [offline by default](../../../confinement/sandbox/README.md). Avoid granting ambient browser credentials, home access or general networking to a job that needs a single document.

The separate [guarded zone test](../../../core/bpf/tests/zones.py) passed in this review. After restart, occupied groups stayed restricted while an unaffected group kept working. Premature admission was refused. This test used local fixtures. It did not assess the reliability of any public resolver or site reputation provider.

## Changes verified in the source

**These fixes narrow specific gaps.** Rebuild the desktop and core together. The original alert endpoint remains available for older clients.

### Prevention status and integrity

**High | Misleading coverage.** The [loader](../../../core/crates/hearth-bpf/src/live.rs#L917) freezes even an empty file rule map, checks its size and reads every enrolled entry or expected absence back against the intended bytes. A mismatch stops startup. The [daemon](../../../core/bins/hearthd/src/service.rs#L481) records active accounts privately and returns only the caller's flag on `alerts-v2`. Legacy reports cannot confirm enforcement.

The [desktop](../../../src/desktop_ui/desktop.py#L1389) and [CLI](../../../hearthav#L95) separate file monitoring, kernel rules and the firewall. A live query checks peer identity. A missing new socket allows legacy fallback. A malformed response does not. The [audit view](../../../src/audit_policy/audit.py#L187) suppresses stale protection fields. A recent heartbeat remains historical evidence. Integrity alerts take priority over a match, and a match over routine startup.

**Medium | Interrupted inventory.** A failed kernel inventory now clears the previous discrepancy sample and records unavailable counts. Only consecutive comparable samples can support a repeated discrepancy warning.

### Evidence and containment

**High | Lost or stale evidence.** [Scan rechecks](../../../src/scanning/scanner.py#L823) retain earlier findings through identity and extra-read failures while withholding the actionable digest and file stamp. [Repeat detection](../../../src/monitoring/response.py#L74) now separates 24-hour history coalescing from 180-second response eligibility. A fresh stable scan can create new evidence after expiry or after a consumed request for a different file identity. Exact approvals, verification, duplicate suppression and the eight-per-three-minute limit remain.

**Medium | Missing coverage warnings.** [Browser checks](../../../src/monitoring/browser.py#L149) remember failed permission parsing and oversize manifests across cached passes, continue eligible file scans, and isolate directory entry errors. Partial checks affect CLI status.

**High | Delayed address grants.** The [resolver](../../../core/crates/hearth-dns/src/lib.rs#L102) charges lookup, queue and suspend time against the original lifetime. Expired answers cannot trigger new grants. The [daemon](../../../core/bins/hearthd/src/zones.rs#L288) supplies an absolute deadline, including the existing 30-second grace, for the [kernel to enforce](../../../core/bpf/net_lsm.bpf.c#L70). [Regression tests](../../../core/crates/hearth-dns/src/tests.rs) cover delays, boundary conditions and clock reversal.

For the exact cases, see the [two-account controls](../../../core/bpf/tests/controls.py), [status compatibility](../../../tests/unified_core/test_unified.py), [scan error](../../../tests/scanning/test_inspection.py), [browser](../../../tests/monitoring/test_observers.py) and [repeat quarantine](../../../tests/monitoring/test_response.py) tests. These include expired evidence, a replacement file at the same path, a restored inode, tampered history, rate limits and prior approval.

## Measuring detection efficacy

**Reference behavior matched. Field accuracy remains unknown.** The optimized [Rust replay](../../../core/crates/hearth-fusion/tests/replay.rs) reproduced all 18,432 reference advisories over 128,000 synthetic records and matched 250 additional sequence comparisons. The [Python benchmark](../../../../benchmarks/core_replay.py) separated intended positives from ordinary actions that resemble suspicious ones. Each fixture ran for 1,024 cycles in three trials using both binary and JSONL input.

| Workload | Events | Alerts | Interpretation |
| --- | --- | --- | --- |
| Developer activity | 55,296 | 0 | Quiet on this generated workload. |
| Positive scenarios | 48,128 | 13,312 | All expected, including 1,024 telemetry-loss notices. |
| Benign overlap | 24,576 | 5,120 | All extra from a benign user's perspective. |
| Total per replay | 128,000 | 18,432 | Counts of advisories, not infections. |

The overlap included 2,048 credential and network alerts, plus 1,024 each for local DNS, document bursts and persistence. Zero disagreements with a reference implementation can coexist with many benign alerts. The fixtures deliberately repeat patterns. Dividing alerts by events would give a misleading false-positive rate.

### Signature and clean-file checks

The source-built engine passed clean text, the inert EICAR test string, zipped EICAR, embedded reviews, limit handling and signature precedence. It reported ClamAV 1.5.5, daily 28214, 3,628,220 signatures and Landlock ABI 10. An EICAR pass demonstrates a working signature path. It cannot measure protection against new malware.

A separate read-only sample of 281 local distribution files totaling 11,003,365 bytes produced **zero signature matches, one heuristic review and zero errors or limits**. Python's `ftplib.py` triggered a credential-store and outbound-transfer review. It shows why context matters before interrupting an application.

The sample is small, selected and heavily correlated. It omits the diversity of personal documents, cloud sync, accessibility tools and daily browsing. No field sensitivity, specificity, attack-blocking percentage, AI attribution or probability of safety can be inferred. The field study below must measure user harm and successful prevention separately.

## Enforcement and recovery evidence

**The strongest evidence is a kernel decision observed in the guest.** We built the live Rust daemon and command-line client from the changed sources. Tests used QEMU software emulation, an x86-64 Linux 7.2.15 guest, matching modules, systemd, a temporary disk, local test networks and no external network interface.

### Two users, one firewall

The [controls test](../../../core/bpf/tests/controls.py#L14) enrolled two users. Both shared a firewall. Only the second had a trusted reader for a harmless marker in a protected folder. The first user's status reported file rules off and failed the enforcement check. The second user's check succeeded. Its permitted reader opened the marker and an unapproved reader was denied.

The test rejected a pending profile, confirmed Strict and repeated file and status checks after restart. It also covered peer separation, legacy alerts, custom rules, dual-stack UDP, app grants and revocation, and a signed maintenance window. The final run passed. A single controlled file decision does not establish universal path coverage.

### Four different failure outcomes

| Event | Observation in this review |
| --- | --- |
| Daemon crash, then ordinary restart | The guarded test retained 47 descriptors. All 5,411 sampled UDP connection attempts were denied through both replacements. A separate guarded disk operation was denied during the crash. Sampling cannot exclude every gap. |
| Administrative stop | The descriptor count reached zero. BPF denials ended. The independent nftables denial remained. |
| Power loss and safe boot | [Four boots](../../../core/bpf/tests/reboots.py) on one temporary disk left a pending policy, restored confirmed state, exercised safe mode without retained links, then restored ordinary service. |
| Terminal startup failure | On the unchanged retry, exhausting startup attempts released the BPF links. The separate service restored the confirmed firewall. Refusal of descriptor storage prevented readiness. |

The [handover harness](../../../core/bpf/tests/guest.py#L165) checks connection attempts before a packet is sent. It cannot establish continuity of process history, DNS replies or in-flight work. Earlier [project testing](../../guides/UNIFIED.md) reports two overloaded 120-second startup timeouts, both passing on lighter retries. A clean guest run here leaves that release risk open.

## How to check protection

**For maintainers evaluating a rebuilt guest.** Use the enrolled account for the read-only [client](../../../core/bins/hearth-ctl/src/main.rs#L63). Run the check for each person separately. A machine-wide result would conceal missing file policies.

| Command | What it can establish |
| --- | --- |
| `hearth-ctl status` | Shows the daemon's mode, per-account file policy, firewall profile and whether a trial is pending. |
| `hearth-ctl status --require-enforcement` | A zero exit requires a current v2 response, LSM mode, available home, verified file policy, firewall control, a blocking profile and no pending change. |
| `hearthav status` | Shows local scan coverage, including partial extension checks. A healthy scanner alone cannot satisfy the kernel requirement. |
| `hearthav audit security` | Summarizes the latest recorded heartbeat, history integrity and guard observations. Check timestamps and missing data first. |

Balanced can pass the enforcement check. A pass leaves the quality of grants, self-protection, live packet behavior, signature age, URL checks and boot continuity unverified. A failure, stale report or legacy service should trigger diagnosis. Avoid automatically switching to a weaker mode. The check never changes policy.

### P1 open | A denied connection can lack an alert

In the first recovery guest, a Strict UDP send returned the expected permission denial. The [test client](../../../core/bpf/tests/desktop.c#L350) then failed to find the corresponding per-process advisory in 50 polls. The run stopped before the recovery phase. An unchanged rerun passed. This is a reporting failure. Its cause and frequency remain unresolved.

Add separate counters at the kernel, event queue, grouping and desktop delivery stages. Repeat across boots under idle and busy conditions and compare decision counts to alerts after documented grouping. Keep the assertion. Never treat a quiet history as proof that all traffic was permitted or harmless.

### P1 open | Decisions require separate authority

Keep the [audit interface](../../guides/AUDIT.md) read-only by default. Treat paths, names and descriptions as untrusted input to any assistant. Require separate trusted approval for exceptions. Keep a protected checkpoint outside the monitored account and record loss of evidence across service interruptions.

## Plan for a kernel-required default

**One managed installation should have one meaning.** On a supported system the kernel makes file and network access decisions. Isolated, least-privileged services parse complex content, verify packages and coordinate recovery. A desktop process displays results. Closing it must leave enforcement intact. A scanner-only session cannot qualify as managed protection.

### Stage 1 | Release engineering and installer

Sign a versioned bundle containing the daemon, embedded BPF, desktop, scanner, recovery image, units, policy schema and distribution-specific app grants. Publish an independent trust root. Require key rotation, expiry, anti-rollback state and a separately authorized emergency rollback. Verify the staged copy before changing the active system.

Preflight the actual kernel, BTF, required hooks, cgroup v2, systemd store, firewall ownership, homes, mount identities, disk space and local recovery. Cover encrypted homes after unlock and before application startup. Resolve the 64-account versus single-scanner mismatch. An unknown account or unsupported filesystem must produce a specific repair message before activation.

### Stage 2 | Kernel and service owners

Stage the new generation beside the old one. Install a minimal network policy before untrusted traffic. Gate ordinary sessions and jobs on a verified account policy. Keep a separate administrative recovery target. Read back both enforcement layers, test a permitted and denied operation per account and probe DNS, local login, updates and required accessibility services. Commit only after both layers agree.

Separate the privileged loader from network-facing and content parsers. The current [service](../../../core/system/hearthd.service) holds BPF, performance and network administration capabilities. Move DNS processing behind a small authenticated interface with bounded data, deadlines and destination revalidation. Keep policy creation and upgrades administrator-controlled.

### Stage 3 | Independent recovery

Use a separate watchdog with a signed last-known-good generation. During a failed update, preserve the last verified rules and stop new risky jobs. If trust cannot be restored, permit a local recovery console and narrowly scoped repair traffic. Require an explicitly enrolled remote recovery route. Never silently enter a permissive session. Exercise rollback without the desktop, network or primary daemon, including interrupted package transactions and low disk space.

## Everyday protection without guesswork

**The default should make a safe, reversible decision and tell the person what happened.** Reserve requests for choices a person can realistically make, such as recovering their own document. Keep system policy exceptions behind a separate administrator workflow.

### Stage 4 | Files and trusted applications

Track origin from browsers, mail, chat, removable volumes and archive extraction. Preserve origin across supported moves and copies. Before an unfamiliar native program or supported script can run, hold it in staging. Tie the release decision to verified content, file identity, policy generation and definition version. Invalidate it on change. Offer an isolated viewer for unscannable documents. Require fresh verification for restores.

Ship narrowly scoped application grants for the tested browser, editor, password manager, assistive tools and updater. Revalidate package ownership on upgrades. Give untrusted programs separate working directories. Protect user data with versioned backups unavailable to ordinary application writers. Test restores on a clean device.

### Stage 5 | Web and network teams

Default to closed unsolicited inbound access. Allow essential services explicitly. Restrict unfamiliar workloads to approved destinations. Preserve working updates and recovery on network changes. Test existing connections separately from new ones. Keep permanent machine-wide exceptions and observation-only Preview out of routine prompts.

Preserve built-in protections such as [Firefox deceptive-site warnings](https://support.mozilla.org/en-US/kb/how-does-phishing-and-malware-protection-work). Add a signed, locally checked domain and URL reputation service with redirect checks, short expirations, correction procedures and offline status. Never upload browsing histories or install a TLS interception certificate. Encourage domain-bound passkeys for sensitive accounts as described in [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html).

### What the person sees

| Situation | Suggested message and default |
| --- | --- |
| Verified match | "We isolated this download. You can review why here." Show the reason and a review option. |
| Inspection incomplete | "We couldn't finish checking this file. It will stay closed while we retry." Offer an isolated viewer where safe. |
| Suspicious login page | "This page may steal your sign-in. We closed it." Offer return to the previous page and account recovery guidance. |
| Service failure | "Some protection is unavailable. We're restoring the last working settings." Show progress and one repair action. |

## Release gates and field validation

**Proposed acceptance criteria for the team.** These thresholds express a product decision and have yet to be demonstrated. Use the same tests for the previous signed build and the candidate where the feature exists. Record the OS, device, workload, account, policy generation and definition age in each run.

| Owner and gate | Evidence required before promotion |
| --- | --- |
| Platform and packaging | Both upgrade and recovery work offline on every supported kernel and distribution. Complete 100 boot, crash, suspend and rollback cycles per combination. Zero failures of required decisions, unexplained protection gaps, lockouts, data loss or false healthy states. |
| Kernel and network | Repeat permitted and denied probes for each UID before login and after every transition. Include localized paths, package upgrades, shared machines, encrypted homes, Wi-Fi changes, VPN, IPv6 and DNS loss. Count packet decisions and alert delivery independently. |
| Detection and web | Use dated, independently labeled holdouts separated by family, origin and time. Include benign lookalikes, offline page fixtures, redirects, scripts, archives and unscannable inputs. Report blocks before use, later detections, misses, unknowns, false actions and time to recovery by class. |
| Reliability | Measure whole-system CPU, boot delay, memory, battery, disk and launch latency against a matched control. Check the project's 1.7% CPU target on real devices. Require no unreported event loss. Prove bounded queues, automatic retry and degraded status under load. |
| Product and accessibility | Observe first-time users, including screen reader users, completing recovery and mistaken-block reversal without a terminal. At least 95% should succeed unaided. Review every failure. |

### Promotion and automatic stop conditions

Start with consenting internal machines. Expand to 1%, 5%, 25% and then all supported installations only after reviewing each cohort. Use a 30-day voluntary pilot and at least 10,000 device-days before broad rollout. Require zero irreversible mistakes or lockouts and a one-sided 95% upper bound below one mistaken automatic containment per 1,000 device-days. Report missing data and clustering by household.

Halt expansion on a lost recovery route, unauthorized access in any mandatory probe, material reporting regression or signed update failure. Preserve evidence, roll back to the last trusted generation and publish a user-facing incident summary. Collect only opt-in aggregate measures. Keep file contents, URLs, credentials and command lines local.

## Verification record and next steps

**Reproduce in a disposable environment.** The development packages remain unsigned. Use the [source build instructions](../../../README.md) and [kernel guest guide](../../../core/bpf/README.md) with a matching trusted kernel and module tree. Commands below are relative to the application directory, then its `core` subdirectory.

### Checks run during this review

- [Source harness](../../../packaging/check-source.py) with local headers, `--core --session`. The final build passed 523 Python tests, 5 sandbox checks, 9 AppArmor session checks, 15 Python launcher checks, native self-tests and offline LSM policy tests.
- [Desktop](../../../core/tests/desktop.py) and [notifications](../../../core/tests/notifications.py) passed with a temporary X display and isolated test services. Actual authentication, a physical desktop and accessibility were outside this run.
- `cargo test --frozen --workspace --all-features --all-targets` passed 146 tests. The child rerun of a memory protection test is counted once. Seven dedicated guest tests were skipped, two mirror and five network tests. Formatting and Clippy with warnings denied passed. The separate optimized fusion replay repeated nine tests.
- [Guest harness](../../../core/bpf/tests/guest.py) with `--systemd --firewall` and matching modules. Run separate cases for `--guarded --controls` with the client, `--guarded --handover`, `--reboots` and `--recovery` with the recovery executable. The recovery reporting caveat is recorded above. Run `--guarded --zones` separately without the firewall option.

### Release provenance and calibration

The original 4.0.0 Ed25519 signature verified with its bundled public key. All ten signed SHA-256 entries matched using original release contents. The mixed checkout differs in `scanner.py` and `inspection.py` as [documented](../../guides/VERIFY.md). This verifies consistency. Obtain the key fingerprint independently before relying on publisher identity.

The historical [offline dependency check](../../../core/tests/advisories.py) compared 267 registry packages and 171 version checks with RustSec snapshot `79da0be5562ad9d0ef2455b2ec0144c376375db4`. It flagged chrono 0.4.46 as unmaintained, RUSTSEC-2026-0543. The [subsequent dependency audit](../../../../research/reports/hearth-audit.md#dependency-maintenance) used a newer snapshot, updated Wasmtime and removed this build dependency in source. Repeat the check, review native dependencies and assign a maintainer before signing.

The clean sample used Pop!_OS 22.04 package-manifest matches. We selected 171 top-level Python modules from libpython3.10 minimal and standard library packages (3.10.12-1~22.04.19), 104 coreutils (8.32-4.1ubuntu1.4), four grep (3.7-1build1) and two findutils files (4.8.0-1ubuntu3). The scanner ran without learning or fast triage. MD5 served only to reproduce selection.

The SHA-256 below covers sorted lines of absolute path, one space, the file's lowercase SHA-256 and a newline.

`d42906c1a76f7a4bedaed10d94e25b721aa6d4680ed3b71593c55a4cfe5e0f17`
