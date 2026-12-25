# Unified core audit journal

Base commit `25a79b0`. These entries cover the source in `HearthAV/core`. The tests used inert fixtures, local package files and simulated telemetry. No scanned content was executed. The assessment covers scan outcomes and telemetry accuracy.

## Initial observations

| ID | Priority | Observation | Test criterion |
| --- | --- | --- | --- |
| C1 | High | In `bins/hearth-scan-worker/src/main.rs`, `inspect` read only `ProbeVerdict.detected`. A file with a known inspection gap and no positive finding received the same reply as a completed negative scan. | A partial ELF must produce `incomplete` over the worker channel. A signature match must still produce `review`, and a subsequent plain file must produce `no-match`. |
| C2 | High | In `crates/hearth-probe/src/stage0.rs`, ZIP handling ignored encryption flags. Unsupported methods, failed decoding and stored data clipped by the member budget could yield no gap. A zero-byte stored member could also include bytes from later records in its view. | Distinguish ordinary empty, unsupported, encrypted, truncated and capped entries. Retain any bounded useful prefix and report partial coverage. |
| C3 | High | Stage 0 TAR, ar and cpio member loops clipped samples before recording their original sizes. The shared extracted-byte budget and further text, binary, recovery and re-entry budgets in `crates/hearth-probe/src/lib.rs` could discard work silently. | Check both sides of limits with benign fixtures. Preserve hard limits and mark incomplete only when work is omitted. |
| C4 | Medium | `bins/hearthd/src/service.rs` populated process and network history from raw fields before the ABI decoder validated the frame. An invalid observation could affect context used for later valid observations. | A rejected frame must leave history unchanged. Preserve normal thresholds and packet accounting. |
| C5 | High | `bins/hearthd/src/analysis.rs` used fallible ledger writes before posting some live notifications. A write failure could drop a journal alert and prevent processing the rest of a polled batch. | Keep live alerts available during ledger failure, mark degraded coverage, and retain account scoping. |

## Evaluation log

The first pass established the source paths above before editing the implementation. Rust 1.95.0 and the local dependency cache permitted locked, offline compilation of the worker, probe and daemon tests on x86-64 Pop!_OS 22.04.

Before changes I exercised a locally compiled debug worker over a private Unix `SOCK_SEQPACKET` socket with read-only descriptors. All six incomplete fixtures returned `no-match` (partial ELF, unsupported ZIP method, encrypted ZIP flag, stored ZIP and TAR exceeding the member limit by one byte, and gzip with its final four bytes absent). This also confirmed **C6** (medium), a gzip read error discarded the partial result without recording a gap. The six plain or ordinary archive controls returned `no-match` as expected, including one empty stored member and a plain repeat. The built-in inert signature returned `review`. Tests use the encryption flag only and require no secrets.

**C7** (low) emerged when enabling the optional live feature. The default Rust workspace build omits the daemon's service module. With `hearthd/live` enabled Clippy rejected the eight-argument test helper, and the upstream libbpf makefile could not handle spaces in its build path. The packaged build already creates a separate target directory. For source checks use a private space-free `CARGO_TARGET_DIR` with libelf development headers and a BPF-capable Clang.

**C8** (medium) emerged in the first paired corpus pass after the coverage fixes. Of 450 distinct package files, three triggered a remote-execution review. The uncompressed contents and detailed probe output identified a manual citation in Node's REPL documentation and a dependency list in Steam's Debian changelog. The third tool, Neofetch, contains both genuine capabilities, but the signal claimed the fetch reached the evaluator without establishing data flow. Two large GCC changelogs correctly received `incomplete` at the 512 KiB member limit. The correction should stop counting those two prose forms as commands while retaining evidence if the same file also invokes the tool.

A disjoint second set found the same wording problem with decoding and execution indicators in `apt-key` and `ckbcomp`. Keep both reviews and describe the indicators accurately. This holdout informs wording only.

**C9** (high) emerged from eight additional compressed-stream checks. The first corrections still returned `no-match` for a truncated second gzip stream, a 12-byte gzip header and interrupted bzip2 and XZ streams. Four comparison cases were empty valid gzip, bzip2 and XZ files plus a two-member gzip. Preserve usable bytes, honor decoder limits and distinguish recognized unfinished streams from complete empty output.

## Fixes and retests

- **C1–C3, C6, C9.** The worker now preserves incomplete negative outcomes. A positive signature or probe finding still has priority because the protocol carries only one of three replies. Archive parsers track omissions, size mismatches and decoder errors, and gzip handles consecutive members within a shared output cap and a member count cap. The engine records skipped or clipped secondary views. The initial six incorrect negative replies changed to `incomplete` and the seven controls retained their expected results. All 29 final descriptor checks passed in one confined process, including writable and oversized inputs. The test also verified no effective, permitted or ambient capabilities, `NoNewPrivs=1` and filter-mode seccomp.
- **C4–C5.** Both new regression tests failed before the fixes. The first saw a rejected observation enter network history. The second returned the ledger's `InvalidQuery` before delivering the alert. The daemon now uses the ABI decoder before updating context and dispatches account notices independently of ledger success. A deterministic rejected write now emits a ledger warning, keeps the original notice and allows the next notice for the same user. The tests cover input rejection, scoped delivery and degraded state. They do not simulate a physically failed disk.
- **C7.** Grouped the test fixture's related event tags. Clippy passed on all targets with warnings denied and the live daemon feature enabled. The external libbpf build path restriction remains a toolchain requirement.
- **C8.** The text analyzer distinguishes manual references and dependency citations from tool use, considers each occurrence, and describes co-occurrence without asserting a data flow. No path exclusions or holdout-specific detection changes were introduced.

### Local package sample

Each row uses 150 package-managed executables, 150 Python modules and 150 gzip documents, each at most 512 KiB before decompression. The directory inventory and package checksums are consistency filters. They do not establish trust. The first two rows have identical input fingerprints. The second block contains no shared content digests with the first.

| Rust worker pass | No match | Review | Incomplete |
| --- | ---: | ---: | ---: |
| First block after coverage fixes, before C8 | 445 | 3 | 2 |
| First block at final retest | 447 | 1 | 2 |
| Second block at final retest | 446 | 2 | 2 |

First-block SHA-256 `90ff7d8d385d52e910b8014aed0a5187d7f4d495bdae0bb61a03f33481d16eeb`. Second-block SHA-256 `2798ef22ff62c53d386a0f305dee3a4dbb80b95a7d87086d817e138398f794df`.

The three remaining reviews are Neofetch, `apt-key` and `ckbcomp`. These are plausible false positives from independent operations in the same file. Treat them as review prompts. The four incomplete outcomes concern compressed documentation from GCC 11 and 12, systemd and NVIDIA whose output reached the per-member limit. This single-host sample does not measure field sensitivity, true false-positive prevalence or distribution-wide performance.

### Reproduce

Run as a regular user in `HearthAV/core` on x86-64 Linux with a populated locked Cargo cache. The package sample requires the full repository and a local dpkg inventory. The workstation here used an isolated build directory for live checks and a workspace debug build for the worker. The equivalent commands below share a temporary build directory.

```sh
export CARGO_TARGET_DIR="$(mktemp -d /tmp/hearth-core-tests.XXXXXXXX)"
cargo test --workspace --features hearthd/live --locked --offline
cargo clippy --workspace --all-targets --features hearthd/live --locked --offline -- -D warnings
cargo build -p hearth-scan-worker --locked --offline
python3 -IB tests/worker_controls.py "$CARGO_TARGET_DIR/debug/hearth-scan-worker"
```

Cargo listed 285 distinct tests, of which 277 passed. The sandbox allowed 274 directly. Three tests passed separately with local socket or sealed-memory access restored, covering the loopback resolver stub, descriptor round-trip and ledger alert fixture. A nested IPC subprocess was counted only once. Eight tests are ignored by design, seven for isolated guest exercises and one for a confined loopback DNS exchange. No service was installed, no kernel program was loaded and no firewall state changed. Compilation with the live feature checks linkage and the BPF build, not kernel acceptance or operating behavior. The archive checks address reported gaps and selected structural conditions. They do not validate every checksum, codec feature or possible malformed input.
