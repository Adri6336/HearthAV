# Cold response startup

A fresh Python responder spends extra time compiling standard-library source on minimal installations. Profiling with [Python’s import timing option](https://docs.python.org/3.10/using/cmdline.html#cmdoption-X) identified three dependencies that could be removed from this path.

* The preservation command imports its argument parser inside the CLI function. Using its file-descriptor helpers no longer loads the CLI parser.
* Mount verification uses [collections.namedtuple](https://docs.python.org/3.10/library/collections.html#collections.namedtuple) for the same five immutable mount fields, avoiding a dependency on the typing module.
* The vault uses [secrets.token_hex(16)](https://docs.python.org/3.10/library/secrets.html#secrets.token_hex) to obtain a random 32-digit lowercase hexadecimal identifier without loading UUID and platform support. All 128 bits are random. Existing UUID-format keys, proofs and restore checks remain valid. An unavailable randomness source prevents the move.

These changes leave the independent [hash](DAILY-HASH.md) and [pattern](DAILY-PATTERN.md) workers, full fallback, file identity checks, opt-in checks and ledger transactions unchanged. No extra engine runs before a request. The on-demand responder still checks exact SHA-256 eligibility before considering a pattern.

## Isolated measurements

On 16 December 2026, a Python 3.10.12 host compared revision `9290127c7ddd` with only the three changes above. Each pair used fresh isolated interpreters and alternated execution order. Both used a private cache prefix with no standard-library bytecode. Linux file caches remained in place.

| Elapsed time in ms | Pairs | Previous median | New median |
| --- | ---: | ---: | ---: |
| Launch, import the responder and exit, ten application modules precompiled | 12 | 304.0 | 249.6 |
| Launch, import the responder and exit, no precompiled modules | 12 | 319.7 | 270.6 |
| Launch through return from a complete on-demand job, ten application modules precompiled | 8 | 729.68 | 643.55 |

The job test used eight distinct, non-executable variants of the [pinned official marker](../../../tests/monitoring/test_daily_pattern.py). Each trial required a full primary detection, a fresh responder, an independent native pattern worker and a real quarantine transaction under a temporary home. All 16 moves preserved the original inode and file bytes, removed the original path and passed ledger verification. The revised job times ranged from 620.73 to 714.04 ms. This small sample includes scheduler variation and provides no latency guarantee.

The clock started after the primary scan and queue commit. Desktop scheduling, package verification and health monitoring fall outside these numbers. The test supplied synthetic healthy monitor and guard observations, used a local ledger without an installed guard checkpoint, and adjusted the expected system owner for a test namespace mapping system files to UID 65534. The primary and independent scans used ClamAV 1.5.5, daily 28213 and Landlock ABI 10. See the [installed guest measurements](../vm-tests/VM-SESSION.md) for wider coverage.

## Reproducing the import measurement

From this directory in a trusted checkout, run the following with Python 3.10. The private directory holds only the [checked-hash application bytecode](https://docs.python.org/3.10/library/py_compile.html#py_compile.PycInvalidationMode.CHECKED_HASH) generated for the second mode. No scanner or service starts.

~~~sh
python3 -IB - <<'PY'
from pathlib import Path
import py_compile, statistics, subprocess, sys, tempfile, time

modules = "scanner inspection mountpolicy events decisions ledger preservation vault notify preferences"
with tempfile.TemporaryDirectory() as cache:
    sys.pycache_prefix = cache
    command = [sys.executable, "-IBS", "-X", "pycache_prefix=" + cache, "-c",
               "import sys; sys.path.insert(0, sys.argv[1]); import response", str(Path.cwd())]
    for mode in ("source", "application bytecode"):
        if mode == "application bytecode":
            for name in modules.split():
                py_compile.compile(Path.cwd() / (name + ".py"), doraise=True,
                                   invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
        times = []
        for trial in range(12):
            start = time.monotonic_ns()
            subprocess.run(command, check=True)
            times.append((time.monotonic_ns() - start) / 1e6)
        print(mode, "median ms", round(statistics.median(times), 2))
PY
~~~

Run `python3 -IB test_response.py` for identifier compatibility, restoration and randomness-failure checks. The mount and backup regression suites are `test_mountpolicy.py` and `test_preservation.py`.
