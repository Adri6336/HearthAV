# Independent review addendum for ADR 0012

31 December 2026 UTC · Read-only architecture and functional review

| Role | Frozen revision |
| --- | --- |
| Base | `28cd3782734f23e70e15eb3b89225361bce961e1` |
| Candidate | `e96df52dd1240a208732aff0c70a81d0252e33e5` |

**Disposition.** Hold the claim of complete warm drift coverage at this revision. The new per-run calculations preserve the observed ledger contents. An inherited contract cache omission allows stale IPC parity results. ADR 0012 remains proposed.

## Blocking finding

`HearthAV/tools/gen_docs.py:_check_contracts_cached` persists a successful contract result. Its key names `mesh/mod.rs`. The IPC checker reads the live enums from `mesh/voi.rs` and `mesh/efuse.rs` as directed by `HearthAV/contracts/ipc_protocols.json`. These were the only two of 75 distinct files observed through the checker's Python text reads missing from the 83-file digest. Compiler availability is keyed as a boolean.

In a disposable copy with a populated cache, I changed one wire string at a time, preserving its length and restoring the file between trials. In both cases the warm `gen_docs.py --check` exited 0. The standalone `hearth_contracts.py --check` exited 1 and identified the affected enum, CueKind or Plane. Direct calls to the contract gate reproduced the warm success and uncached failure with both revisions of the tooling. This predates the deferred import.

Track the actual contract sources in the key. Test both enum files against a previously successful cache and check read coverage when specs move. Keep the distinction between a persisted contract subresult and the full documentation check.

## Other checks

- I ran all 13 graph tests. The new cases cover edition order, renamed destinations, repeated links across directories, moved targets, and checker changes. Shared sibling maps are read-only in the resolver. Map storage grows with the merged entries per distinct ordered group.
- Against the same candidate source inventory, the base generator filled an empty cache. The candidate read that cache and separately ran with `--no-cache`. I captured each rendered output before comparison. All seven ledgers and both manifests matched the checked-in bytes across all three processes. Each reported 4,313 local links and zero broken links. The tracked ledger diff reflects a moved import from line 206 to 214.
- No whole-check success is cached. After separate whitespace edits to each of the nine output files, warm checks failed by name in all nine cases. Restoring the files returned a clean result.
- The 12 changed paths route to Tier 3 in `build_release_qa`. Separate Law 4/5 review and maintainer disposition remain required. I used offline Git exports and disposable fixtures. This review makes no latency claim and leaves the existing 500 ms gate unchanged.
