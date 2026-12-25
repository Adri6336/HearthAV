# Correlating brief process observations

## Looking for short-lived launches

With process watching and deep review enabled outside economy mode, the portable and managed monitors read the [Linux PID allocation cursor](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html) on the existing monitor loop. The minimum interval is 250 ms. An otherwise idle loop normally wakes about every 400 ms. An unchanged cursor requires no candidate probes. A change prompts a check of at most 24 candidate numbers, newest first. This hint can include thread IDs and gaps. An allocation alone cannot trigger a review.

The monitor pins each candidate's [proc directory](https://docs.kernel.org/filesystems/proc.html) and checks ownership and thread-group leadership. It applies the existing [launch rules](../../guides/INSPECTION.md) and rechecks PID, start time, executable and account before reporting. It never stores raw arguments. This pass skips mappings, descriptor enumeration and network tables. It attempts up to four reviews and checks an eight-millisecond time budget between candidates. Slow reads, rule evaluation and notification delivery can take longer. Scheduled process and mapping checks continue independently.

The first reading establishes a starting point. A missing cursor or mismatch between the monitor PID and `/proc/self` delays another attempt for ten seconds. The status counters `rapid_checks`, `rapid_probed`, `rapid_alerts` and `rapid_partial` count attempted passes, inspected launches, unsuppressed review signals and passes with a cursor problem, wrap or budget gap. None counts how many processes were missed. A process can finish between probes or change its image without receiving a new PID.

In `python3 -IB test_fast_processes.py`, a temporary directory simulating a launch appeared between two ordinary checks. The additional pass identified it at simulated second 0.4 before it disappeared. A Python 3.10.12 microbenchmark used cached temporary files, seven batches of 100 passes and harmless executable metadata. Median CPU time per pass was 11 µs with an unchanged cursor, 63 µs for one candidate and 1.03 ms for 24. These fixtures exclude real procfs costs, command analysis, logging and delivery. They cannot predict desktop latency or effectiveness against unknown threats.

### Live Linux probe timing

From the repository root, run `python3 -IB benchmarks/rapid_process.py --run` as an ordinary user. The [opt-in benchmark](../../../../benchmarks/rapid_process.py) uses a temporary home. Each trial starts one 550 ms `/usr/bin/sleep` child and lets it exit normally. It reads the allocation cursor and filters out every other candidate before opening any numeric proc directory. Child start times span a 400 ms sampling interval.

In one local run all ten children were probed, with **zero reviews**. From the parent returning from launch to completion of the probe, median elapsed time was 199.77 ms, ranging from 17.64 to 380.55 ms. Median CPU time for the check was 626 µs. These observations measure the chosen timing offsets and local sampling cost. They exclude the rest of the monitor loop, inspection of command arguments, notification delivery and any response. They provide no detection-rate estimate.

## Correlating signals across mapping checks

With process and mapping checks enabled, [the monitor](../../../src/monitoring/behavior.py) can request human review even when the file is unfamiliar and learning is off. A single observation can earn another look on the next pass. **Neither of these rules can pause, quarantine or terminate a program.**

### What raises a review

The design borrows time-limited signal integration from [Greensmith and Aickelin’s deterministic dendritic cell research](https://arxiv.org/abs/1006.1512). The two rules and their timing are local engineering choices. [MITRE ATT&CK’s Linux analytic AN0720](https://attack.mitre.org/detectionstrategies/DET0260/) also pairs credential access with network activity. HearthAV has weaker evidence, since it sees descriptor metadata and occasional TCP snapshots.

| First observation | Later observation within 30 seconds | Rule |
| --- | --- | --- |
| A credential-related descriptor on a monitored interpreter, transfer utility, flagged launch or process with unusual origin or mapping | Same process has a verified non-loopback TCP socket | `process.credential_then_tcp` |
| A temporary executable mapping or a deleted executable mapping under home | Same process has a verified non-loopback TCP socket after the mapping signal disappears | `process.mapping_then_tcp` |

The monitor checks PID, [start time](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html), executable path and user. Each cue expires independently using [a clock that includes suspend](https://man7.org/linux/man-pages/man3/clock_gettime.3.html). Repeating one cue cannot extend the other. A confirmed connection consumes the cues. More specific direct observations can take precedence. The monitor keeps timestamps for at most 256 process identities in memory. It discards pending evidence on observed exit or when either check is disabled.

### Cost and limits

New higher-risk launches have first priority. Follow-ups take at most four of 18 probes per pass, or one of six in economy mode. At least half remain available for normal rotation. The monitor enumerates up to 1,024 [descriptor entries](https://docs.kernel.org/filesystems/proc.html) per sampled process. It samples 48 links at most, keeping standard input and output when present and rotating the rest. It rechecks candidate socket links against [kernel TCP data](https://docs.kernel.org/networking/proc_net_tcp.html). No address, credential filename or socket identifier is written to the finding.

An open descriptor does not establish a read. A socket may predate the first observation. The sequence cannot establish traffic direction, contents, theft or malicious intent. Legitimate developer tools can trigger review. Short lifetimes, descriptor churn, inaccessible processes, repeated execution of the same path, heavy load, queue eviction, UDP and other network namespaces can leave gaps.

Run `python3 -IB test_behavior_immunity.py` here. In a synthetic replay with 180 stable processes and no competing urgent work, the first process received a second sample at simulated second 3. Pure rotation at 18 probes every three seconds would return at second 30. This checks scheduling only. Real detection rates and alert latency remain unmeasured.
