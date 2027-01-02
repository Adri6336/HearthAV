# 0016. Require separate evidence for process control and file recovery

- **Status** — Accepted
- **Date** — 2027-01-01
- **Scope** — Session monitoring, scanning, integrity checks, HearthImmune, user controls and the flat installation manifest
- **Trigger** — CIRS Tier 3 and a change spanning three or more subsystems

## Context

On `e4a075b1`, a burst of changes could enter the model observation for
every sampled process. A high file count could also produce an entropy
value without a content measurement. [Linux inotify](https://man7.org/linux/man-pages/man7/inotify.7.html)
does not report an actor. [Process I/O counters](https://man7.org/linux/man-pages/man5/proc_pid_io.5.html)
aggregate work across files. Neither identifies the writer of an individual save.
The distinction matters on a desktop running an editor, a game and a sync client.

The active response also needs independent answers to three questions.
Which process is still present? Which document can be restored safely?
Which earlier action did HearthAV actually complete? An incomplete scan,
a prepared recovery record and an obsolete process number cannot answer them.

## Decision

1. Keep [document name correlation](../../src/monitoring/document_changes.py)
   local and bounded. Warn on a group of displaced names after a short
   opportunity for cancellation. Clear partial observations across coverage
   gaps. Use `IN_EXCL_UNLINK` to exclude stale closes after unlink. Observe
   a recreated name immediately and defer the replacement warning while
   events are queued. Treat queued events as incomplete for actor attribution.
   Defer learning until the startup backlog drains. Continue scanning when watch
   installation fails and report the gap.
   Validate cached scan samples against the bytes read by the current check.
   Request a fresh [decoy view](../../src/audit_policy/self_identity.py)
   for each traversal. A metadata cache could miss an index rewrite or
   a change in monitor lock ownership. Retain the live predicate protocol.
2. In [process sampling](../../src/monitoring/behavior.py), join a positive
   write delta to previously observed writable handles and subsequent
   changes on the same names. Withhold ambiguous and incomplete evidence.
   Revisit a recent writer within the normal sampling allowance. Retain one
   completed observation window for document recovery.
   Use measured content changes against an earlier private copy, or sample
   two distinct outputs in a group with observed original deletions.
   No file name alone supplies a content measurement. No extra privileges,
   training data, kernel hooks or network lookups are introduced.
3. Carry the observed lifetime through delayed inspections, trap attribution,
   [fusion](../../src/monitoring/hearth_mesh_bridge.py) and response.
   A model recommendation alone reaches at most reversible containment.
   A file trap carries no process authority, even with a single open handle.
   A same-account socket peer alone can trigger a reversible hold. Direct
   escalation from that signal also requires verified changes on two or
   more bound documents including a deletion. Check the writer window again
   after reading the copies. Separately, an original R4
   decision requires multiple detection planes. A cached verdict can veto
   learning but cannot authorize action. Recheck identity, preferences,
   evidence and exclusion rules. For the desktop PID fallback, use the
   existing start-checked [PID descriptor](https://man7.org/linux/man-pages/man2/pidfd_send_signal.2.html)
   operation for the stopped lifetimes only. Never expand a PID observation
   to a process group or tree. Report unconfirmed termination and withhold
   repair unless exit is verified. Keep the native ABI unchanged.
   See [ADR 0017](0017-desktop-observation-wire-contract.md)
   for the desktop observation encoding.
4. Make the [journal](../../src/immune/hearth_immune_shadow.py) distinguish
   live owners from passive clients. Retain an earlier document version only
   within quota. Rotate the bounded maintenance pass across entries using
   an in-memory directory cursor. Bind a prior version to a specific incident
   only after a matching observation. Check the earlier copy and compare
   actual bytes for a live write. Bound checks to 4 MiB per file and 32 MiB
   of evidence per dispatch. Recheck the captured undo digest against that
   observation to preserve later saves. Publish missing files without replacing
   competing creations. Check the version of existing targets again at the
   native operation. An unsupported destination can prevent restoration.
5. Refuse automatic persistence repair on incomplete [inventory](../../src/immune/hearth_immune_inventory.py),
   baseline disagreement or absent incident-specific evidence. Enroll once.
   Only an explicit refresh with exclusive access can replace the baseline.
   The monitor keeps reporting residuals, including legitimate configuration
   changes, for review.
6. Bind each [recovery proof](../../src/immune/hearth_immune_ledger.py) to a
   preparation event in one transaction. Require a separate completion
   record. Reserve each undo once and surface uncertain outcomes for review.
   Replay releases by boot, PID and start time. Retry only remaining targets.
   Keep learning paused while other holds remain. An explicit false-positive
   release can defer equal or weaker model actions on that lifetime for
   15 seconds. The existing boot-bound authenticator covers the time and
   level in the opaque release nonce. Independent evidence remains actionable.
7. Distinguish an empty history on first use from a missing or unverified
   history. An optional `hold_receipt` on a frozen v1 model checkpoint
   links it to an authenticated hold in the ledger. This allows a later
   monitor to account for processes that exited naturally. Leave learning
   paused on a legacy freeze or an unresolved hold. Existing unmarked
   checkpoints remain readable.

## Consequences

Short-lived handles, aliases, same-path re-execution, shared writers, event
loss and sampling gaps limit attribution. Some legitimate conversions still
resemble a burst of destructive changes. A move can prompt review without
producing a delete-based model signal. A brief user-directed reprieve can
defer a genuine repeated model observation. A process can change after the
last check, and replacing an existing file has a final race with other
writers. These controls provide no isolation from software controlling the
same account. A private recovery copy can contain sensitive data.
Children and helpers may continue to run after an observed process exits.
They require their own evidence. Undo is incident-wide and can remove
files recovered from absence. Verify each result after a partial undo.

An earlier reader with an exact checkpoint schema rejects a checkpoint
containing `hold_receipt`. Resolve outstanding holds and confirm the new
checkpoint before a downgrade. Preserve the private history if the status
or release cannot be verified. These changes require no ledger migration.

The [development checks](../../../DEVELOPMENT.md#5-standard-verification--pre-commit-checklist)
and [paired experiments](../../../benchmarks/monitoring-evidence/README.md)
cover classification, ordinary concurrent work, state ownership, interruption
and retry. The [protection guide](../guides/PROTECTION.md#behavioral-containment-and-recovery)
describes user controls. Approval of this proposal remains a maintainer decision.
