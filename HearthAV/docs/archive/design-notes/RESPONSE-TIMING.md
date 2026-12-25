# Timing an automatic quarantine

The [system guest tests](../vm-tests/VM-SYSTEM.md) separate the cost of loading the full independent engine from verifying new files with it, including nested ZIP input. They also measure a fresh full load on demand.

The [supervised guest tests](../vm-tests/VM-SESSION.md) use a fresh independent worker per file and include a conservative upper bound from the start of file close. See [startup measurements](COLD-START.md) for the impact of fewer imports.

The [pattern tests](../vm-tests/VM-PLAIN.md) report both detection-to-commit bounds and the interval from file close through observation for distinct digests with one common signature.

See the [cold and warm guest measurements](../vm-tests/VM-INTAKE.md) for the [exact SHA-256 verifier](DAILY-HASH.md) and its full-engine control. The historical direct timings below used full engines.

**A fast alert can still precede containment by seconds.** In a local test on 16 December 2026, quarantine took **12.92 seconds** when the responder had to start a second engine on demand. With both engines already loaded, the median time from a confirmed EICAR finding to a completed automatic quarantine was **114.31 ms** across five trials. These are direct responder measurements. Discovery and the desktop relay can introduce additional delays. A process could finish before containment. The benchmark kept the harmless [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) without execute permissions and never launched it. This test provides no evidence of protection against unknown threats.

## What ran

The [opt-in benchmark](../../../../benchmarks/response_timing.py) built the worker in a private temporary directory. It used Linux, ClamAV 1.5.5, daily database 28213, 3,628,208 loaded signatures and Landlock ABI 10. Both modes started the timer at the stable signature and digest callback, before the monitor recorded its finding. They stopped it after the independent responder returned from quarantine and committed its last activity record.

### Warm independent engine

The monitor's scanner and the responder used two concurrent native engines. A separate Python responder took 12.93 seconds from process launch to loading its engine. The benchmark waited for readiness before writing five distinct files. It called the monitor scan method, then sent the normal one-byte wakeup directly through a private pipe. The responder verified a temporary package inventory with the test user's ownership, claimed each request, scanned the same inode again and checked the policy twice. The benchmark checked both engine identities, both signature results, the ten authorizations, ledger order, file contents, permissions and inode continuity.

| Trial | Stable match to committed response |
| --- | ---: |
| 1 | 106.12 ms |
| 2 | 101.04 ms |
| 3 | 129.07 ms |
| 4 | 114.31 ms |
| 5 | 120.55 ms |

An earlier run before the startup checks were added measured a 113.40 ms median and 137.90 ms maximum. The temporary monitor heartbeat, guard account and health record were fixtures. This test omitted the managed relay's wakeup, the independent guard service and verification of an installed root-owned package. Keeping a second signature engine resident also costs memory. Cold startup remains relevant while the responder loads or when memory is limited.

### Sequential cold engines

This mode closed the first engine before loading the second to bound memory consumption. The table shows the latest run with file identity rechecked inside the vault transaction. Earlier runs measured 11.66 and 14.28 seconds from the first stable match to completion.

| Measured interval | Elapsed |
| --- | ---: |
| Initial engine startup, outside the confirmed-finding interval | 12,925.93 ms |
| Initial worker ready to first stable match and digest | 1.99 ms |
| First stable match to queued request | 37.25 ms |
| First worker shutdown, specific to this sequential test | 315.44 ms |
| Independent engine startup | 12,501.95 ms |
| Independent worker ready to repeated signature verdict | 2.71 ms |
| Repeated verdict to completed quarantine and activity record | 37.14 ms |
| Total from direct responder entry to completion | 12,553.67 ms |
| Total from first stable match to completion | **12,922.43 ms** |

The totals overlap. They include bookkeeping beyond the listed individual phases. The test invoked [the monitor’s scan method](../../../src/monitoring/monitor.py) and [the responder](../../../src/monitoring/response.py) directly in the same Python program. Each used a separate native worker. A temporary health file and test account lookup supplied a ready guard. The test exercised the local activity chain, policy checks, request claiming, independent scan, exact digest comparison and authorization inside the [vault transaction](../../../src/monitoring/vault.py). It verified rejection of group-writable input, both authorization checks, the original inode and bytes, a mode of `0400` on the isolated file and `0700` on private directories.

The sequential run excludes file discovery, relay scheduling, desktop notifications, Python job launch, installed-package verification and the independent guard service. A deployed monitor normally remains resident during response. The two modes use different verification paths and sample sizes. These results cannot predict production latency under load.

### Managed guest measurement

See the [managed VM results and timing bounds](../vm-tests/VM-MANAGED.md) for the complete path from the monitor through the desktop relay and the independent responder.

The historical results below used a group-writable refusal control. The updated [guest workload](../../../tests/vm/quarantine.py) uses a world-writable refusal control because local private groups can now qualify. It runs only in the [disposable VM](../../../tests/vm/check-managed.py) as its test account. It waits for an installed monitor, healthy guard and activity checkpoint, opts in to automatic quarantine with process pausing disabled and starts the packaged desktop relay. It checks for distinct native worker children and observes five quarantines followed by one world-writable file that must remain in place. The guest then disables automatic quarantine, checks that the independent responder and its engine exit and requires another EICAR alert to leave its file intact. It manually restores the first quarantined item, verifies the original inode, data and permissions and waits for the guard to anchor the final activity. A headless display substitute accepts notifications. This test cannot verify visible desktop delivery.

The guest cannot observe an internal Python callback from another process. It polls committed SQLite records with a 4 ms sleep and reports lower and upper bounds for elapsed time from the committed signature finding to the committed response. Each commit lies between the previous poll start and the first poll end that sees the record. The guest also reports time from file close to observing the result. These measurements include relay scheduling. CPU scheduling and guest disk latency can affect them substantially.

## Reproduce with local dependencies

Use an ordinary account from the repository root with the worker build dependencies and fresh local ClamAV databases. Other security tools may flag the test fixture. The benchmark uses a temporary home, enables quarantine only there, disables pausing and removes its temporary tree on normal exit. It downloads nothing.

~~~sh
python3 -IB benchmarks/response_timing.py --run
python3 -IB benchmarks/response_timing.py --run --warm
~~~

For locally unpacked development headers, add `--headers /path/to/unpacked-directory` as supported by [build.sh](../../../packaging/build.sh). The benchmark prints timing data as JSON after cleanup. Without `--run` it only prints help.
