# Browser extension and optional local site-list audit

## Scope and controls before correction

Baseline `0646a20`, Python 3.10.12. Everything ran on temporary directories and synthetic manifests, placeholder JavaScript comments, fabricated permission errors and temporary signing keys. The browser fixture uses the production observer with a recording queue. The site host uses the normal parser and local OpenSSL verification. The existing Node test uses a browser API test double. No browser session, DNS, network request, history store or real profile was used. Twelve existing observer tests and seven site-list tests passed before adding these cases.

### BR1 · Incomplete inventory and recovery

A Chromium-style fixture had 32 unchanged JavaScript files, all queued on the first observation. One simulated permission error on their directory correctly reported a partial pass, yet replaced the stored checkpoint with an empty dictionary. On recovery all 32 old files produced change events. Separately, two failed checkpoint writes followed by a successful one generated three submissions and three changes for one added file. An unreadable checkpoint is distinct from a newly installed profile.

Keep a bounded record of prior identities when a pass is incomplete. Never report a retained identity as an observed file. Retry missing file scans after recovery, preserve genuine additions and changes, and allow a complete walk to remove obsolete entries. Retain the in-memory reference on write failure, retry persistence, report the gap and preserve the previous readable disk checkpoint.

### BR2 · Health on reset, resume and partial progress

An explicit reset left the previous `observed` status and completion time visible during the next multi-step walk. Resuming after disabling kept reporting `off` during that walk and submitted zero of the 32 unchanged files on completion. A deterministic step boundary just after an access error showed an internal gap but status still said `observed` with zero gaps. This matters because the monitor checks browser state to establish readiness and uses reported gaps when deciding whether to pause learning.

Require a fresh pending state after explicit invalidation and re-enable. Close abandoned iterators and resubmit eligible files on the next completed pass. Surface a known gap as soon as a step returns. Preserve the last completed state during a routine refresh until new evidence is available. Avoid repeated invalidation or extra submissions during healthy polling.

### BR3 · File budgets and permission inputs

Scaling the eligible-file limit to four in a seven-file fixture, with three simulated file access failures, produced seven file attempts. The implementation counted successes only. A nonregular object with a supported code name was ignored without a gap. A manifest containing a non-string member in a permission list was treated as fully understood. Require a bound on eligible file attempts, no activation of special files and a coverage gap for incomplete permission data. Preserve independently readable broad permissions, file scans, the 256 KiB manifest limit and hashed-only checkpoints. Ordinary absent optional browser folders remain outside the error count.

### BR4 · Offline site checks and guidance

Without a local list, status returned `offline`. A missing verifier injected against a configured list also returned `offline` and the same setup message. The next call after restoring verification returned `ready`. An authenticated higher-generation empty correction reported an ordinary signed list of zero entries while the packaged listener warns that the list is empty. Expiry only reported the string `expired`.

Separate missing inputs from a failed verification attempt. Give concise local guidance for absent, invalid, expired and empty lists. Keep the signed empty correction usable by the native client so it can retire previous entries. Keep the positive summary explicit that browser checks are unconfirmed. Preserve strict signature and generation checks, privacy of the fixed native request and existing state values. Check replacement, expiry, failed verification, recovery and empty corrections without contacting any service.

### BR5 · Incremental work and measured limits

The initial fixture had one small manifest and 31 inert code files per synthetic extension. With 128, 1,024 and 4,096 files, cached ordinary passes took 12.5, 93.7 and 370.3 ms of process CPU and 3, 23 and 90 monitor steps. Economy took 9, 67 and 265 steps. The largest checkpoint occupied 557,056 bytes and the longest initial step took 13.6 ms. The existing five-millisecond target is checked between units of work. It cannot preempt a filesystem operation or checkpoint write. Eligible files currently consume one empty yield and a second target yield. Compare one yield per entry without weakening file checks, raising unit limits or removing the elapsed-time guard.

Local lists of 4, 1,000 and 12,000 entries took 6.6, 8.0 and 31.5 ms for the first verified status call. Warm summaries used roughly 92–118 µs of Python process CPU. The largest native JSON body occupied 804,089 bytes and took 5.1 ms of process CPU per cached snapshot. These measurements exclude OS startup, extension work and network activity. Repeat paired measurements before drawing conclusions.

### BR1 follow-up

Five new recovery checks failed on the initial code. A failed first traversal created a false empty reference, then reported all recovered files as changes. A temporary checkpoint read denial also replaced the previous two-file reference with the new three-file view, losing the subsequent change comparison. Preserve the previous disk reference across transient read errors, retry reading it on the next pass and avoid declaring an empty inventory when the first walk could not observe any eligible file. A valid, fully observed empty tree can still establish a reference.

### BR1 retry control

Injecting a single queue error while refreshing a cached file counted a gap but inserted the file into the new inventory before submission. The next healthy pass did not retry it. Only mark the forced submission complete after the queue accepts it. A subsequent retry of unchanged content should produce no change event.

### BR3 follow-up

A declared broad site grant plus cookie access was independently readable in a fabricated manifest whose script-list field was incomplete. The observer preserved the file scan but lost the review. Four non-string or incomplete list variants instead reported full coverage. A valid-format legacy checkpoint containing the ordinary metadata hash for such an incomplete manifest prevented later checks from revisiting it. Require both a coverage gap and any independently established broad-permission review. Reassess eligible loose manifests on a forced refresh, preserve the partial marker and avoid repeating a previously reported review for unchanged content.

### BR4 delivery and recovery controls

A disconnected synthetic native sink raised an uncaught broken-pipe exception. A sink accepting only the first eight bytes returned success for a truncated reply. A local update attempt with the previous list absent failed safely but its generic error did not mention restoring the generation checkpoint. Keep the fixed request and response schema. Return failure for incomplete delivery, omit internal error paths and direct administrators to restore a known-current checkpoint when the existing one is missing or corrupt. No change to signature validation, accepted authorities, generation or freshness policy.

### BR5 progress controls

An economy step with a simulated directory of 120 already-removed entries completed all 120 metadata attempts, exceeding the intended 32-unit step bound. The same occurred for 120 permission errors. These branches skipped the generator’s progress point entirely. A separate combination of 48 code files and 12 native registrations exceeded a 96-unit ordinary step with the time guard held constant because each eligible file consumed two yields. Require one unit per encountered entry, including metadata errors and ignored items. Preserve the policy of skipping vanished entries without inventing a coverage error. Retain the existing five-millisecond soft target and 32/96 limits.

### BR1 final review

A fabricated four-file checkpoint with 64-character placeholders outside the local digest alphabet passed length-only validation. On restart the observer reported four false changes and full coverage. A separate schema error on an otherwise healthy empty profile remained partial across two passes in the first recovery implementation. Validate the expected lowercase digest format for keys and values, distinguish invalid reference data from an incomplete inventory and allow a complete empty traversal to rebuild a malformed reference. Temporary disk read errors must still preserve existing data.

### BR5 restart follow-up

Six alternating runs with the stricter digest validation found that the median longest restart step at 4,096 files rose from 5.16 to 10.83 ms. All 8,192 path and metadata digests were being checked before returning to the monitor. An isolated five-batch comparison over 4,096 deterministic hash pairs measured roughly 11.8 ms per regex scan and 3.4 ms for an exact lowercase hex round-trip with the same length and type checks. Keep strict validation and yield between bounded blocks of reference entries. Check that a partially validated checkpoint is never published or used for comparisons.
