# Faster automatic quarantine

The separate system package defaults to **alerts only**. The [guided desktop](../../../PROTECTION.md#when-hearthav-can-act) starts its second scanner on demand. On a managed installation, enable automatic quarantine in **Protection** or run `hearthav settings auto_quarantine=true`. To return to alerts only, run `hearthav settings auto_quarantine=false pause_process=false`. A running worker checks the saved choice independently before acting.

The monitor checks for changes to the preferences file's metadata on existing loop wakeups. A change prompts the normal verification of the saved settings against the activity ledger. The monitor publishes that result on the same loop turn. It limits these additional checks to one per second and keeps the independent ten-second periodic check, including when file metadata stays unchanged.

The [full verification guest runs](../vm-tests/VM-SYSTEM.md) use distinct plain and compressed fixtures with neither narrow confirmation available. They measure login preparation separately from each operation.

## What stays ready

The managed desktop relay can keep one additional sandboxed ClamAV engine ready. Loading signatures ahead of time shortens the delay between a confirmed live match and a committed move. The independent worker runs as the desktop account. It checks the installation, guard, monitor heartbeat, activity chain and saved opt-in before loading. It stays available through idle periods while conditions allow. The monitor remains read-only over downloads.

During the ten-second login grace period the managed relay checks for the monitor's opt-in at most once a second. When the monitor and guard are ready and no newer request is waiting, the relay can begin loading the independent engine. It waits until the grace period ends to dispatch any response or notification. A pending request seen before preloading retains the ordinary on-demand path. A request that arrives during loading can wait for the engine. The `--on-demand` option always skips preloading.

The native worker [loads and compiles the official databases](https://docs.clamav.net/manual/Development/libclamav.html) independently of the monitor. It uses the full scanner for each fresh request, including files outside the [daily hash](DAILY-HASH.md) and [daily pattern](DAILY-PATTERN.md) subsets. The native clean-result cache is disabled on the tested ClamAV 1.5 release. The responder checks the installed manifest, monitor opt-in, desktop folder coverage and agreement on the definitions version before claiming a request and again before moving a file.

The relay exchanges one-byte wakeups and acknowledgements over inherited private pipes. Paths, digests, rules and process IDs never travel over these pipes. A wakeup prompts a review of the existing local queue. The relay only acknowledges the corresponding request after the worker replies and checks for subsequent requests. A directory lock prevents overlapping warm and on-demand response engines for the same state directory.

The [existing response restrictions](../../../PROTECTION.md#when-hearthav-can-act) apply. Each move still needs a fresh, unapproved strong signature match, an independent scan at the recorded path with the same rule and SHA-256, and renewed authorization in the vault transaction. File identity and metadata must remain consistent from the independent scan through the final source check. The initial request records the path, digest and rule without pinning an inode. The admission limit remains eight requests per three minutes. An advisory review or learned anomaly cannot trigger quarantine. With the separate brief pause option enabled, an eligible move can proceed during the pause. The independent resume timer remains active. A running program can continue after quarantine.

## Resources and fallback

Preloading requires at least **2 GiB of estimated headroom**. The worker retires if a check finds less than **512 MiB** available. It uses Linux [MemAvailable](https://man7.org/linux/man-pages/man5/proc_meminfo.5.html) and the smallest remaining allowance under visible [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html) `memory.high` and `memory.max` limits, accounting for `memory.current` at each level. Unavailable accounting can prevent preloading. These estimates cannot reserve memory or predict other applications’ allocations. The native engine retains its 3 GiB address-space ceiling.

The worker checks for loss of consent, connectivity, health and memory during startup at roughly one-second intervals, when idle every 15 seconds and on a wakeup. It rechecks conditions before an action. Changed definitions trigger replacement. Startup failure or pressure normally delays another preload by a minute. If a wakeup receives no reply for 90 seconds, the relay closes its pipe, then requests termination after three seconds and kills its own worker after another three seconds if needed. It waits for the worker to exit before dispatching a cold job. The relay also checks the idle worker heartbeat after startup. A request interrupted during scanning can still get an on-demand check before expiry. The responder claims each ID immediately before the action stage. A consumed ID is never automatically replayed. Check **Activity** and `hearthav vault` for the actual outcome.

The private `~/.local/state/hearthav/responder.json` heartbeat includes readiness, PID, Unix update time, boot ID and a monotonic timestamp. Treat readiness as a hint for less than 45 seconds. It grants no authorization. It can indicate a loaded engine before the relay's login grace ends. A busy or interrupted worker can miss a heartbeat.

## Timing and limits

The subsecond goal starts **after the first confirmed signature**. With automatic quarantine enabled and a healthy managed monitor, the relay shortens its usual 500 ms wakeup interval to 100 ms with a warm worker and 25 ms when waiting for on-demand requests. See [the session VM results](../vm-tests/VM-SESSION.md) for the difference in coverage and start times. Arrival, queueing, initial scanning, large files, busy disks, contention, loading signatures and unavailable desktop services can all increase exposure. A file may execute before detection. See [response measurements](RESPONSE-TIMING.md) for the exact test boundaries and [the execution barrier](../legacy-core/SHIELD.md) for a separate prevention option.

Run `python3 -IB test_warm_response.py` from this directory for disposable-file tests with simulated signatures, signals and desktop jobs.
