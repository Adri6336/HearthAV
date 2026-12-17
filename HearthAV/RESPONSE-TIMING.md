# Timing an automatic quarantine

**A fast alert can still precede containment by seconds.** In one local test on 16 December 2026, HearthAV took **11.66 seconds** from a confirmed EICAR finding to a completed automatic quarantine. Starting the second scanning engine accounted for 11.24 seconds. A process could finish before this check completes. The benchmark kept the harmless [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) without execute permissions and never launched it. This test provides no evidence of protection against unknown threats.

## What ran

The [opt-in benchmark](../benchmarks/response_timing.py) built the current worker in a private temporary directory. It used Linux, ClamAV 1.5.5, daily database 28213, 3,628,208 loaded signatures and Landlock ABI 10. The first worker loaded before the timer for the confirmed finding began. The benchmark closed it before starting the second worker to bound memory consumption.

| Measured interval | Elapsed |
| --- | ---: |
| Initial engine startup, outside the confirmed-finding interval | 11,507.91 ms |
| Initial worker ready to first stable match and digest | 1.93 ms |
| First stable match to queued request | 37.48 ms |
| First worker shutdown, specific to this sequential test | 315.27 ms |
| Independent engine startup | 11,240.08 ms |
| Independent worker ready to repeated signature verdict | 2.69 ms |
| Repeated verdict to completed quarantine and activity record | 44.97 ms |
| Total from direct responder entry to completion | 11,300.02 ms |
| Total from first stable match to completion | **11,661.67 ms** |

The totals overlap. They include bookkeeping beyond the listed individual phases. The test invoked [the monitor’s scan method](monitor.py) and [the responder](response.py) directly in the same Python program. Each used a separate native worker. A temporary health file and test account lookup supplied a ready guard. The test exercised the local activity chain, policy checks, request claiming, independent scan, exact digest comparison and authorization inside the [vault transaction](vault.py). It verified rejection of group-writable input, both authorization checks, the original inode and bytes, a mode of `0400` on the isolated file and `0700` on private directories.

The benchmark excludes file discovery, relay scheduling, desktop notifications, Python job launch, installed-package verification and the independent guard service. A deployed monitor normally remains resident during response. This run cannot predict latency under concurrent load or demonstrate the installed privilege boundary.

## Reproduce with local dependencies

Use an ordinary account from the repository root with the worker build dependencies and fresh local ClamAV databases. Other security tools may flag the test fixture. The benchmark uses a temporary home, enables quarantine only there, disables pausing and removes its temporary tree on normal exit. It downloads nothing.

~~~sh
python3 -IB benchmarks/response_timing.py --run
~~~

For locally unpacked development headers, add `--headers /path/to/unpacked-directory` as supported by [build.sh](build.sh). The benchmark prints aggregate JSON after cleanup. Without `--run` it only prints help.
