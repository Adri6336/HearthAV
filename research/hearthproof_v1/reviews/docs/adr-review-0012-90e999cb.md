# Independent ADR 0012 follow-up on contract cache invalidation

31 December 2026 UTC · Offline functional review

| Role | Frozen revision |
| --- | --- |
| Finding | `e96df52dd1240a208732aff0c70a81d0252e33e5` |
| Correction | `90e999cbe8f5a054ed3be4778b7c69343db4cc60` |

**Disposition.** Both previously reproduced IPC drift failures are resolved. No blocker remains from that finding. ADR 0012 remains proposed, subject to separate Tier 3 review and maintainer disposition.

## Independent checks

- I started from a successful 83-file contract entry verified against the earlier export. The corrected CLI upgraded it to 84 files with a different digest. Of 2,207 cache records, 2,202 survived unchanged. A separate trace of the real contract gate observed one checker call with the old cache and zero on a subsequent hit.
- In a disposable copy I edited one wire string at a time in `mesh/voi.rs` and `mesh/efuse.rs`, preserving file size and modification time. I ran fresh `python3 -IB HearthAV/tools/gen_docs.py --check --cache-path <copy>` processes with both the old and upgraded caches. All four runs exited 1, reporting CueKind or Plane as appropriate, matching the standalone checker. Failed checks left cache bytes unchanged. All four checks passed after restoration.
- The key includes all 75 distinct paths observed through the checker's Python text reads and all 13 Rust and Python paths named in the current IPC and FFI specs. The 10 contract tests and 13 documentation graph tests passed, including a moved enum source, missing source and invalid reference.

## Limits

The observed coverage applies to the current checker and specifications. Two paths, `defenses.rs` and `gate.rs`, rely on explicit entries mirroring literal checker reads. Recheck the input set when those reads or the schema change. Compiler availability remains a boolean. This review did not test toolchain changes, measure latency or alter the checkout.
