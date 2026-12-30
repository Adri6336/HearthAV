# Unified Threat Detection v1 · C0 decision

30 December 2026 UTC · `codex/hearthproof-unified-c0-h1` · baseline `68b4324a`

**C0 is complete. Start H8 and H9 on the frozen synthetic contract.** Keep all seven hypothesis cards proposed until their separate evaluations. The [measured baseline](README.md) explains why H8 needs explicit unknowns. Both sides of the authority twin have identical bytes at the receiver, even though the laboratory can distinguish a grant from a denial. A deterministic decision rule on those bytes would give the same answer to both.

## Evidence available to the next phase

| Asset | What it establishes | Limit |
| --- | --- | --- |
| [Eight-plane matrix](evidence/fields.csv) | 336 field and witness entries with units, missing values and mappings | A field in a data structure can be unavailable on a given input path |
| [Twelve public cases](evidence/queries.jsonl) | Eight laboratory decisions, zero transferable decisions, zero unsupported definite answers | These synthetic transactions cannot estimate malware recall or endpoint safety |
| [Prefix comparisons](evidence/prefixes.jsonl) and [diagnostics](evidence/diagnostics.jsonl) | 264 matched public prefixes and 41 diagnostic prefixes agreed across engines | Scores at matched inputs do not establish that a sender can deliver those inputs |
| [Host and guest measurements](evidence/latency.csv) | Six runs agreed on untimed output. All 3,600 stress batches took under 250 ms | The workload is bounded and uses mostly benign fast paths |
| [H5a replication](../hearthproof_v1/replication/README.md) | The floored helper crossed 20 on 93 of 256 cases | No new threshold calibration or authority evidence |
| [Independent manifest](fixtures/sealed/README.md) | 84 family commitments and 168 paired observations across seven cards | No candidate has been scored on these data |
| [Synthetic mask schedule](challenge/contracts/h12-prefix-v1.json) | Defines all 256 enabled-sensor masks and event order for H12 | The schedule grants no ability to the production sensors |

## Engineering issue A3-DIV-001

[ADR-0002](../../HearthAV/docs/adr/0002-polyglot-three-regime-parity-and-tcb-freeze.md) and the [IPC register](../../HearthAV/contracts/ipc_protocols.json) already record this divergence. C0 adds a [small offline reproducer](c0/wire_check.py). It intercepts the actual Python serializer in memory and gives those bytes to the pinned Rust parser compiled with the workspace dependencies. No socket, daemon, real clipboard or privileged action is involved.

**Observed scope.** Both the 248-byte DeepProbe frame and the 258-byte intent frame failed parsing. Across the full diagnostic matrix 0/30 serialized frames parsed. The eight plane controls in receiver format all parsed. In the wider native-format suite, 14 expected-valid controls parsed and three expected-invalid controls did not. [DeepProbe](../../HearthAV/src/monitoring/hearth_mesh_bridge.py#L497) can ingest locally before sending. [Intent](../../HearthAV/src/monitoring/hearth_mesh_bridge.py#L875) returns a send result. A different path handles ordinary local monitor observations. Live installation, peer authentication and delivery remain unmeasured.

### Proposed repair, separately reviewed

1. **Fix the contract first.** Agree on a versioned, bounded encoding for tags, enums, field names, limits, optional values and time units. Document the compatibility policy for mixed versions. Keep ordinary wall cues distinct. Do not silently reinterpret a tick count as a nanosecond timestamp.
2. **Preserve authority.** Keep peer verification and [process and lineage ownership checks](../../HearthAV/core/bins/hearthd/src/mesh_orch.rs#L288). Require a documented origin for claims of physical independence, hard evidence, coverage or verified traps. Reject unsupported upgrades. A decoded report alone conveys no authority to act.
3. **Test the boundary.** Retain this capture unchanged as the old-version reference. Add versioned, inert sender-to-parser fixtures across every plane, 512 and 513 bytes, missing and unknown fields, invalid numbers, duplicate delivery and process-generation changes. Verify all supported fields or document loss explicitly. Test positive and negative acknowledgements in a disposable lab with response dispatch disabled.
4. **Review downstream effects.** Recheck local ingestion, deduplication, ranking, uncertainty and mixed-version fallback. Require an ABI decision record, contract checks, Python/Rust parity, independent review and a new transfer measurement before closing the register entry. An IPC repair by itself supplies neither a completed operation nor an authority record.

## Custody and handoff

The [notebook](LAB_NOTEBOOK.md) records the branch history and retained trials. The public baseline merged at `cdc0cb4f` and commitments at `b96d10b1`. The public H12 schedule arrived in `a0a31ec7`. The reviewer verified the private copy after relocation. Git contains commitments only. Access separation on the shared host is procedural. Before an unseen evaluation, use independent custody, freeze the development domain, compare canonical family histories and bytes, exclude overlaps, and commit candidate outputs before opening scoring keys.

The [protocol](../proposals/unified_threat_detection_v1/STUDY_PROTOCOL.md) governs the next decisions. A change to field meaning, identity, visibility or the query requires new evidence for the affected stages. Preserve this run under its original revision.
