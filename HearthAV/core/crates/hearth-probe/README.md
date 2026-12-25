# Reading Rust scan results

The [library](src/lib.rs) inspects bytes in memory. Its `detected` flag means a signal reached the review threshold. Its `incomplete` flag indicates a reported limit or parser failure. Both flags can be true. Inspect `coverage_gaps` even when a finding appears. Scores and tiers do not establish intent or authorize an automatic response.

The library knows only the buffer it receives. Callers that supply a prefix must report that limitation. Unrecognized formats and unexamined regions can still contain content of interest. No result certifies safety.

## Quick worker

The [worker](../../bins/hearth-scan-worker/src/main.rs) accepts a read-only regular file descriptor over a private socket. Its file cap is 16 MiB. The worker evaluates built-in YARA-X rules and invokes HearthProbe without a filename hint when those rules are quiet.

| Reply | Meaning in the optional on-demand monitor |
| --- | --- |
| `review` | A quick rule or probe signal fired. Request a full signature pass for an eligible file. This reply can take precedence over a parser limit. |
| `incomplete` | The fast pass could not finish. Request a full scan. The next file can still use this worker. |
| `no-match` | No rule fired and no fast-pass gap was reported. An unmanaged trial with no other findings can skip signatures and records `coverage.quick_only`. |

[Managed monitoring](../../../src/monitoring/monitor.py) and [manual scans](../../../src/scanning/scanner.py) retain the full signature path for eligible files. The optional early review can provide preliminary evidence before the normal queue reaches a file. A quick worker response cannot stand in for a ClamAV finding.

## Evaluator

The [example evaluator](examples/probe_cli.rs) is a development tool for the library. It runs neither the worker’s YARA-X rules nor ClamAV. Build from the `HearthAV/core` directory with trusted cached dependencies and an ordinary Linux account. These commands also run the [integration checks](../../tests/test_probe_reporting.py) in a temporary directory.

```sh
cargo build --locked --offline -p hearth-probe --example probe_cli
cargo build --locked --offline -p hearth-scan-worker
out="${CARGO_TARGET_DIR:-target}/debug"
python3 -IB tests/test_probe_reporting.py "$out/examples/probe_cli" "$out/hearth-scan-worker"
```

Pass local filenames directly, or provide one UTF-8 path or JSON object per line using `--manifest-jsonl PATH`. Use `-` for standard input. Each object needs a top-level string `path` and may supply a string `hint`. A record can contain at most 1 MiB including the line ending. Invalid records are reported by line number on standard error. The evaluator processes later valid records and exits with status 2. Use positional arguments with `--` for names that begin with an option or resemble manifest syntax.

The evaluator pins regular targets without following a final symlink. It needs access to `/proc/self/fd`. Its default cap is 64 MiB. Use `--max-bytes N` to request a positive byte count. Resource use increases with that number.

The default mode emits JSONL with a filename-hinted result and a nested `content_only` result. Use `--mode hinted` or `--mode content-only` for a single evaluation. A completed batch can contain read errors and findings. Check every row as well as the process exit status.

* `size_bytes` is the original file size when available. `bytes_scanned` counts the bytes supplied to the library. A reader cap adds `io:max_bytes` to each requested evaluation.
* A detected read-length or file identity change adds `io:changed`. A failed open or read yields `io_error`. Rescan a stable copy before relying on a result.
* `elapsed_ms` measures a library call. It excludes input reading, startup and JSON serialization.

## Resource limits

The [archive reader](src/stage0/mod.rs) has a depth limit of eight and a 512 KiB limit per member or standalone decoded buffer. It tracks up to 4 MiB of extracted data per Stage 0 root. Accepted stored and decoded outputs count before deduplication. A decoded TAR buffer and its members both count. Identical nested bytes can reuse a previous inspection when it had at least as much depth available. The budget excludes decoder workspace and the source file. Later processing can invoke a separate bounded reader on a recovered buffer.

The reader checks up to 512 ZIP or TAR directory headers and up to 128 archive members. The later analysis uses separate budgets for extracted views, text and binary work. ZIP payload CRCs and TAR header sums test consistency within these limits. They do not authenticate content. For paired results and reproduction details, see the [Rust audit journal](../../../../research/old/core_hearthprobe/reports/hearth-red-rust.md).
