# Phase 3 · Separate analysis, policy, presentation and system operations

**HearthAV engineering proposal** · Baseline `bec7d7f` · For maintainers, reviewers and security auditors

A file matches a signature, but its archive inspection stops early. What should HearthAV do? It should retain the match, tell the user that coverage was incomplete and withhold automatic containment. A reviewer should be able to verify each of those decisions without tracing the GTK event loop, reconstructing a database transaction or reading an archive parser.

Phase 3 makes that separation explicit. **Start with the path from a scan result to a response request.** It crosses all four responsibilities, already has useful regression tests, and can be improved without changing a public interface. Apply the same approach to settings, restore, reporting and installation once the first change demonstrates parity.

This document describes proposed changes. The linked source and [generated ledgers](generated/ARCHITECTURE_INDEX.md) describe the implementation. Source line numbers refer to the baseline above. Use the named functions if lines move.

## Review guide

1. [Decide what belongs where](#1-responsibilities-and-scope)
2. [Preserve the meaning of a scan](#2-scan-evidence-and-consumer-decisions)
3. [Trace authority through quarantine and restore](#3-response-and-recovery)
4. [Separate consent from settings storage](#4-settings-and-consent)
5. [Separate user-facing output from private state](#5-desktop-and-audit-output)
6. [Apply the boundaries to setup and HearthShell](#6-installer-and-hearthshell)
7. [Review and revert the work in small changes](#7-delivery-and-rollback)
8. [Verify completion](#8-verification-and-exit-criteria)

## 1. Responsibilities and scope

| Responsibility | Question it answers | Input and output | What stays elsewhere |
|---|---|---|---|
| Analysis | What did inspection observe, and where did it stop? | Bounded data and metadata produce ordered findings, coverage limits and errors. | Consent, display text selection, automatic actions |
| Policy | Given these facts, which outcome applies here? | Explicit facts and options produce a decision with a reason, such as whether to consider a response request. | Obtaining current authority, executing the action, reading widgets |
| Presentation | What should this audience see? | A permitted snapshot produces labels, counts, advice or a redacted report. | Database writes, service control, permission to act |
| System operations | What can this process safely read or change now? | Pinned descriptors, verified history and current authority produce an operation result or a specific failure. | Interpreting user-facing prose as an instruction |

Existing workflow functions coordinate these responsibilities. For example, [`Scans.check`](../src/monitoring/monitor.py#L741) still controls the order of inspection, history publication, response requests and wakeups. A small deterministic function can decide whether a visible match merits a request. Only the verifier and vault can decide that a particular file may actually move.

### How one observation reaches different callers

The arrows show the decisions that depend on the same evidence. Each workflow keeps its own ordering and failure handling.

```mermaid
flowchart TD
    A["Bounded inspection"] --> B["Ordered findings and coverage"]
    B --> C["Manual scan accounting"]
    C --> D["CLI exit code and desktop summary"]
    B --> E["Live monitor and verified history"]
    E --> F["Visible warnings and redacted reports"]
    E --> G{"Eligible to request verification?"}
    G -->|No| H["No automatic action"]
    G -->|Yes| I["Check consent and enqueue"]
    I -->|Accepted| J["Independent rescan and current authority checks"]
    J -->|Refused| H
    J -->|Confirmed| K["Claim once and perform only the enabled action"]
```

### Design rules

- **Pass the facts used by a decision.** Supply values such as the current time, a definition-freshness result or the selected options explicitly. Keep file descriptors, database handles, GTK widgets and service clients with their owners.
- **Keep authority local to the operation.** A cached result, a UI selection, a request ID and an earlier successful check all have limited lifetimes. Recheck mutable state where the existing implementation relies on it.
- **Preserve failure information.** Keep missing, stale, unreadable, malformed and verified-negative observations distinct wherever consumers distinguish them. An unknown counter must never become a reassuring zero.
- **Prefer a function in the current file first.** Add a small shared module when two consumers need the same rule or an import points in the wrong direction. Keep the ten existing subsystem owners. Avoid a general service registry or a shared object containing the entire application state.

### Starting point and scope limits

At the end of Phase 2, the [dependency ledger](generated/PYTHON_DEPENDENCIES.md) shows 92 non-test root Python modules, 272 local import pairs and 13 other root modules reachable from the scanner. The scanner belongs to no cycle. There are four groups involving deferred runtime imports and zero module-level cycles. The largest group has three runtime members, or six when type-only references are included.

Those numbers describe source dependencies. Measure progress by whether a decision can be tested in isolation and an operation can be audited at its point of use. Adding a small dependency can be worthwhile if it removes a dependency on a more powerful component.

This phase keeps the current file layout, command names, installed paths, service identities, sandbox restrictions, C/Rust interfaces, wire formats, history schemas and release process. Broad parser decomposition belongs to Phase 4. Nested packaging and filesystem migration belong to Phases 5 and 6. Keep the current automated checks active while gathering evidence for broader Phase 7 rules.

## 2. Scan evidence and consumer decisions

**Owners** · `scanning_engines`, `monitoring_response`, `desktop_ux`, `audit_policy_integrity`

### Establish the behavior before changing it

[`scanner.inspect_file`](../src/scanning/scanner.py#L1345) returns `(findings, sha, tag)`. [Scanner coverage helpers](../src/scanning/scanner.py#L1287), the [CLI scan loop](../hearthav#L507) and the [monitor](../src/monitoring/monitor.py#L741) ask different questions about that result. [Managed intake](../src/monitoring/intake.py#L77) applies the same coverage check to findings from its own inspection of a held file. Preserve each answer.

The following table assumes one checked file, successful unsuppressed history, current definitions and no other errors. The CLI and monitor columns describe separate callers. A manual CLI scan never queues automatic containment.

| Ordered observations | Scanner incomplete | Scanner sampling only | CLI exit | Live monitor |
|---|---:|---:|---:|---|
| No finding | No | No | 0 | No request |
| Review only | No | No | 1 | Show review, no request |
| Complete strong signature match | No | No | 1 | Consider a request if all other conditions hold |
| Size budget limit `OVERSIZE` | Yes | Yes | 0 | Count unknown, no request |
| CLI-recognized budget limit plus a match | Yes | Yes | 1 | Retain match, count unknown, no request |
| Parser limit `PROBE_PARTIAL` | Yes | Yes | 2 | Count unknown, no request |
| `PROBE_PARTIAL` plus a match | Yes | Yes | 2 | Retain both, count unknown, no request |
| Locked archive | Yes | No | 2 | Report the limit, no request |
| Parser error plus a match | Yes | No | 2 | Retain both, no request |
| Review containing the inline incomplete marker | Yes | No | 2 | Retain review and gap, no request |

Compare the two single-limit examples. [`_is_budget_sample`](../hearthav#L490) recognizes a narrower set of limits than [`is_sampling_only`](../src/scanning/scanner.py#L1325). Replacing the CLI predicate with the scanner predicate would silently turn some incomplete manual scans into successes. The CLI also returns 2 if no files were checked or inputs were unchecked. Preserve the precedence of these conditions over warning counts.

### Proposed implementation

1. **Write the comparison table as tests first.** Feed identical inert findings to the existing helpers, CLI harness, monitor and history. Add same-file mixed results in both orders. Also cover multiple files, repeated warnings, no selected files, optional missing quick-scan targets, interrupted scans and failed journal writes.
2. **Introduce a read-only internal view.** A proposed `FileInspection` holds the original ordered pairs, digest and six-part [file stamp](../src/scanning/scan_files.py#L46), preserving empty digest and missing stamp. Derive answers from those pairs. Keep the external tuple shape, reason strings, rule IDs, path encoding and ordering. Avoid two mutable copies of the findings or storing raw sample bytes.
3. **Name decisions by their consumer.** Keep scanner coverage, manual scan accounting and live request eligibility separate. Use the existing scanner helpers as compatibility entrypoints. Keep manual counters and exit precedence with the CLI. Keep request eligibility with the monitor. The internal view never contains an authorization flag.
4. **Adapt one caller at a time.** Compare old and new outputs in tests using independent temporary histories. Compare ordered results, visible counts, exit code, history fields, queue calls and wakeups. Never run both versions of a state-changing operation on the same user data.

### Conditions that must survive the refactor

- The CLI computes per-file partial coverage before suppression and counts visible observations after [`report`](../hearthav#L534) checks the history result. A file can contribute one partial count and multiple findings with gaps.
- [`Log.emit`](../src/audit_policy/events.py#L461) returns `False` for a committed exact suppression. Coalescing a duplicate row can still return `True`. Preserve the explicit comparison with `False`, the approval repeat record and the existing notification timing.
- The monitor can count a file as both checked and unknown. A stable cached stamp does not prove complete coverage. Preserve the separate sweep-completion check and the wakeup for an unsuppressed match even when no response is requested.
- Keep parser errors independent of the signature pass. Preserve preview limits, cache expiry, stamp checks and archive exclusions. Independent verification must run without the monitor cache.
- [`desktop.scan_facts`](../src/desktop_ui/desktop.py#L220) parses CLI summary text. Treat labels, separators and count formats as a compatibility interface. Keep [offline reporting](../src/offline_rescue/recovery.py#L849) independent of desktop imports.

## 3. Response and recovery

**Owners** · `monitoring_response` and `audit_policy_integrity`

The [quarantine walkthrough](generated/PYTHON_DEPENDENCIES.md#automatic-download-quarantine-and-restore) is the starting checklist. Keep the independent checks visible even where predicates look similar.

### Where authority changes

| Stage | What the code may decide | What still has to happen |
|---|---|---|
| [Monitor](../src/monitoring/monitor.py#L787) | A visible, complete match with a digest, stamp, current definitions, responder and opt-in merits consideration. | Publish evidence, use current policy and find the bound event. |
| [Request](../src/monitoring/response.py#L183) | A verified transaction may enqueue a bounded request for an eligible download. | Verify a fresh match independently. A queue entry grants no permission to move a file. |
| [Verifier](../src/monitoring/response.py#L540) | An uncached rescan confirms the exact signature, digest, coverage, identity and definition freshness. | Recheck consent, history and the live binding, then claim the request once. |
| [Vault](../src/monitoring/vault.py#L267) | The specific file has passed descriptor, ownership, link, mode, digest, mount and metadata checks. | Commit a recovery proof before the move, reauthorize inside the final transaction, verify the move and record the outcome. |
| [Restore](../src/monitoring/vault.py#L404) | A user requests recovery of one item with valid metadata and proof. | Where managed policy applies, reassess the held descriptor and recheck current authority before a no-overwrite move. Automatic restore remains forbidden. |

### Extract the request rule first

Keep [`response.eligible`](../src/monitoring/response.py#L155) as a compatibility entrypoint. Separate the deterministic checks on digest shape, accepted signature family, absolute path, parent membership, traversal and excluded suffixes from the read of the current response root. Accept an explicit root in the internal predicate. An unavailable root must never broaden scope. Preserve the caller's existing failure reporting.

Keep [`preferences.verified_response`](../src/audit_policy/preferences.py#L148), journal verification, expiry, renewal, approval checks, rate limiting and insertion together in the request transaction. Preserve the distinction between a coalesced event, a pending request, a consumed request and a fresh observation of a different file. Keep the policy digest and the managed or desktop scan binding exactly as written today.

The [managed verifier service](../system/hearthav-verify@.service) runs as the enrolled user after a guard check. The [desktop verifier](../src/monitoring/response.py#L106) has separate monitor and parent-process checks. Preserve both paths and the [binding checks](../src/monitoring/response.py#L420). A fresh scan of a replacement inode with identical bytes must fail confirmation.

### Use failure injection to prove the order

| Change introduced between steps | Expected behavior |
|---|---|
| User opts out, approval appears, or history changes before claim | No new action. Preserve evidence and use the existing error or refusal path. |
| Independent scan stops or produces incomplete results | No pause or move. A pre-claim failure can be retried while the request remains valid. |
| Definitions, generation, lease or file identity change during verification | Reject the affected binding. Do not transfer a request to the replacement. |
| Authority expires after proof preparation | Refuse the move and follow the existing preparation cleanup path. A consumed request cannot cause a second pause. |
| Process pause succeeds and the move fails | Resume through the existing cleanup and watchdog paths. Keep an unconfirmed resume distinguishable from success. |
| Rename succeeds and the final audit commit fails | Preserve a usable prepared proof and metadata. A later explicit restore must still verify the item. |

Maintain the [claim and pause order](../src/monitoring/response.py#L580). Pause-only and quarantine-only are valid distinct choices. For a combined job, prepare the durable record before pausing matching native processes and preserve the bounded resume path. Never hold a history writer lock while loading the independent signature database.

### Break the intake and vault cycle

[`intake.hold`](../src/monitoring/intake.py#L40) and [`intake.cli`](../src/monitoring/intake.py#L136) call the vault. The vault imports intake for source categories and [managed assessment](../src/monitoring/intake.py#L77). Extract the shared origin vocabulary, assessment and release decision into a lower-level module owned by `monitoring_response`. Keep existing intake names available to callers. The new module must have no dependency on either coordinator.

Within that module, separate findings and format classification from reading the held descriptor, running a bounded worker and checking the [short-lived administrative grant](../src/monitoring/intake.py#L20). Keep the existing outcomes `unknown`, `match`, `review`, `pending` and `verified`. Unsupported content remains unknown even after a negative signature scan. Preserve the limited text exception and the grant requirement for other eligible content.

The restore workflow still owns the open descriptor and transaction. Assess before taking the writer lock. Recheck proof, metadata, generation, lease, definitions, any required grant and history inside the final transaction. An earlier `intake check` never authorizes a later restore. Test changed content, grant expiry, lease loss, a replacement destination and interrupted restoration.

## 4. Settings and consent

**Owners** · `audit_policy_integrity`, `bash_inspector`, `hearth_immune`

[`preferences.py`](../src/audit_policy/preferences.py) supplies schema rules, reads private state, binds settings to verified history, initializes protection helpers and starts listeners. The clipboard and immune components also import it to check consent. Split these responsibilities in the following order.

1. **Schema and validation.** Keep exact key sets, types, allowed choices, defaults and cross-field constraints. Test unknown keys, booleans supplied as integers, and pause or healing without process monitoring. Preserve legacy bindings when newer keys were absent, keeping those features off.
2. **Verified settings access.** Move the shared reader and its verification dependencies below the coordinators. Clipboard and immune code can consume this narrow interface. Preserve [`snapshot`](../src/audit_policy/preferences.py#L172) invalidation, history identity and checkpoint checks. [`_current`](../src/audit_policy/preferences.py#L110) may migrate a verified legacy binding, so it still needs the caller's transaction. A private JSON read for a performance hint cannot establish consent.
3. **Save and activation.** Keep [`save`](../src/audit_policy/preferences.py#L333), [`apply_setup`](../src/audit_policy/preferences.py#L437) and [CLI coordination](../src/audit_policy/preferences.py#L462) responsible for sequencing. Preserve expected settings and approved-root comparisons. Require a verified immune baseline before enabling healing. Preserve the current setup checks and post-save verification.
4. **Long-running consumers.** Preserve the clipboard listener's [post-lock opt-in check](../src/hearthshell/bash_inspector.py#L1583) and [consent watcher](../src/hearthshell/bash_inspector.py#L1433). A missing consent monitor, failed read or opt-out must stop inspection. Preserve [immune validation](../src/immune/hearth_immune.py#L680), including its extra allowed options and explicit process-monitoring requirement.

The publication order is part of the contract. Under the existing lock, verify the history, stage and sync a private file, record the binding, commit SQLite, publish the staged file and sync its directory. On a staging failure, roll back the pending change. If publication fails after commit, retain the history and refuse unverified settings. Never silently re-enable a protection feature to repair a mismatch.

**Generator dependency.** [`gen_docs.py`](../tools/gen_docs.py#L659) currently reads the literal assignments for `DEFAULTS`, `ENHANCED` and `CHOICES`. If schema ownership moves, change the static extractor and its parity tests in the same commit. Verify every key and value against the baseline, including defaults for all opt-ins. Keep product imports out of the generator.

## 5. Desktop and audit output

### Desktop status

**Owner** · `desktop_ux`

Start with the headline and advice portion of [`Window.apply_status`](../src/desktop_ui/desktop.py#L2787). A maintainer should be able to reproduce the dashboard's answer from a redacted fixture without launching GTK.

| Boundary | Proposed contract |
|---|---|
| [Refresh worker](../src/desktop_ui/desktop.py#L2640) | Obtain sanitized monitor status, service and guard observations, definition freshness and [one consistent dashboard history snapshot](../src/desktop_ui/desktop.py#L83). Keep expensive reads off the GTK thread. |
| Status selection | Accept the observed facts plus explicit watcher, mode, network, filter and acknowledgment state. Return headline, scope, advice, severity, suggested destination, quiet state and separate crisis flags. |
| GTK controller | Reject closed or stale refreshes, apply the selected view on the main loop, handle navigation, manage dismissal and play any eligible one-shot activation notice. |

Keep raw local activity rows out of the headline function. Preserve [incomplete status handling](../src/audit_policy/events.py#L231), [failed refresh behavior](../src/desktop_ui/desktop.py#L2691) and [acknowledgment verification](../src/desktop_ui/desktop.py#L3274). Test combinations, since isolated status tests miss precedence failures.

- A fresh heartbeat with a stopped scanner cannot report active scanning.
- An incomplete report retains explicit warnings without claiming unavailable coverage.
- A pending startup check must not mask a current hit, a major trap or invalid history.
- When a boot alert, invalid history and a major trap coincide, the boot alert wins the headline. The major trap still determines the crisis instructions and dismissal controls.
- A delayed refresh after a filter change or close must not paint stale data. Activation feedback still requires the intended monitoring process and quiet state.

### Audit and investigation

**Owner** · `audit_policy_integrity`

[`audit.query`](../src/audit_policy/audit.py#L575) calls [`investigation.snapshot`](../src/audit_policy/investigation.py#L442). Investigation also calls audit for classification, private history access, validation, guidance and service observations. Extract shared row validation, classification, redaction and guidance before separating the database and service adapters. Moving text helpers alone leaves the reverse dependency in place.

Preserve the audience boundary. MCP triage and investigation receive redacted snapshots. Local detail enrichment stays in [`local_view`](../src/audit_policy/investigation.py#L519) within the same read transaction, for the displayed rows only. Recheck the selected event's time, level, path, reason and digest before exporting. [Report writing](../src/audit_policy/investigation.py#L775) owns destination safety and cleanup. Keep decision writes behind the existing [invocation checks](../src/audit_policy/audit.py#L688).

Compare legacy records, unknown future rule IDs, missing columns, retained-history gaps, pagination and a selected row replaced during export. Test that raw local names and detail fields cannot reach the redacted output. Preserve [decision keys and approval scope](../src/audit_policy/decisions.py#L119) independently of any change to display wording.

## 6. Installer and HearthShell

### One unprivileged installer rule, independent privileged checks

**Owners** · `desktop_ux` and `build_release_qa`, with `unified_core_bpf` retaining runtime enforcement

The [source installer](../../install-hearthav.sh#L939) and [desktop setup](../src/setup/setup_desktop.py#L2873) repeat the same gate-directory eligibility calculation. This is a good first installer change because both callers can run against the same temporary filesystem fixtures.

Keep both entrypoints. Put the shared calculation behind a small import-safe helper. The observer obtains the literal home and Downloads directory metadata without following links, the current UID, and any required [personal-group check](../src/audit_policy/guard.py#L207). The predicate evaluates that evidence for preview or strict mode. Keep the shell's isolated Python invocation, return status and warning behavior. Avoid importing the whole desktop installer into the shell probe.

| Input | Source preview | Strict application |
|---|---|---|
| Owned directories, no shared write | Eligible | Eligible |
| Group write with verified personal group | Eligible | Eligible |
| Missing Downloads under a valid home | May plan creation | Require a real directory and recheck it |
| Missing home, wrong owner, world write, shared group write, symlink or dangling link | Ineligible | Ineligible |
| Metadata cannot be trusted | No positive decision | No positive decision |

Keep distinct caller behavior. The [source wrapper](../../install-hearthav.sh#L2958) can leave the gate off and warn. [Guided setup](../src/setup/setup_desktop.py#L3163) and [post-reboot activation](../src/setup/setup_desktop.py#L2955) reject an ineligible requested gate. The [automatic-response folder](../src/setup/setup_desktop.py#L896) can have different selection rules. Never substitute that folder for the gate's literal `~/Downloads` scope.

The privileged [account and mode validation](../src/setup/setup_core.py#L581) and the Rust service's [directory pinning](../core/bins/hearthd/src/gate/scope.rs#L248) remain independent. A preview result is never authority for a later privileged operation.

Document the existing [publication sequence](../src/setup/setup_desktop.py#L2328) before changing its structure. Preserve cancellation and the installer marker, verify runtime readiness, start the requested watcher and commit the core transaction before applying user protection choices. A failure before commit restores owned resources using the existing [rollback support](../src/setup/setup_rollback.py). A later optional setup failure must not rewind history or tear down a healthy installation. Never remove a replaced or nonempty Downloads directory.

### Offline URL classification

**Owner** · `bash_inspector`

[HearthShell translation](../src/hearthshell/hearthshell_translate.py#L5691) imports the full provenance module to classify URLs. Provenance also reaches the binary explainer and translation. Separate the [offline classification rules](../src/hearthshell/hearthshell_provenance.py#L213) from the optional [local reputation lookup](../src/hearthshell/hearthshell_provenance.py#L156), network inspection and report rendering.

- Feed classification only the parsed input and the existing bounded, locally available reputation evidence. Preserve unavailable-data handling. Do not fetch, execute or resolve a URL as part of translation.
- Keep deterministic URL ordering, the first 16 URL limit, the lowest-ranked tier selection, the `P1` exception fallback and `N/A` when there are no URLs. Preserve the complete result shape, warnings, coverage limitations and escaping.
- Keep the existing `classify_url_offline` API. Ensure the translator can use the narrower dependency directly. Register any new helper in the shell inventory and [preload it](../src/hearthshell/hearthshell_sandbox_worker.py#L247) before the worker revokes filesystem access. Never add filesystem or network permissions to support the extraction.
- Compare inert fixtures for no URLs, repeated URLs, more than 16 candidates, unavailable reputation data and a classifier exception. Exercise the real confined worker in the supported harness. An unconfined helper test alone cannot establish worker compatibility.

## 7. Delivery and rollback

Use a dedicated implementation branch based on the reviewed Phase 2 revision or its merged successor. The sequence below is a proposal for separate commits. Keep each change buildable with its own tests, inventory updates and regenerated ledgers. Split a row further when it spans independent callers.

| Order | Reviewable change | Evidence required before proceeding |
|---|---|---|
| 01 | Add scan decision fixtures and existing-output comparisons | Baseline passes before production edits. Explain any pre-existing discrepancy. |
| 02 | Introduce the immutable scan view behind the tuple API | Same findings, order, errors, digest and stamp at every public boundary |
| 03 | Isolate manual counters and exit selection | Quick and explicit scan parity, including partial results, suppression and interruption |
| 04 | Isolate the monitor's request predicate | Identical counts, wakeups, cache behavior and request calls |
| 05 | Separate response eligibility from current-state reads | Same request identities, expiry, renewal, claim and refusal behavior |
| 06 | Extract managed assessment from intake and vault | Restore and interruption fixtures pass. Remove the obsolete intake/vault cycle entries. |
| 07 | Separate the settings schema and verified access | Existing bindings and migrations work. Generated preference keys and values match. |
| 08 | Switch clipboard and immune consumers one at a time | Live opt-out, baseline preparation and failed-publication tests pass. Review both reverse imports. |
| 09 | Extract the dashboard status decision | Redacted fixtures cover competing warnings and delayed refreshes. |
| 10 | Separate audit projection from local enrichment and writing | Snapshot, selected-event, redaction, compatibility and private export tests pass. |
| 11 | Share the ordinary-user gate predicate | Both installer entrypoints pass the same fixtures. Privileged checks stay independent. |
| 12 | Separate offline URL classification | Same bounded report in the sandbox. Review the translation/provenance cycle. |
| 13 | Finish decision navigation and compare the graph | Audit links resolve, every remaining cyclic edge is explained and all relevant verification results are recorded. |

**Dependencies.** Steps 01–05 form the first review milestone. Step 06 can follow the scan contract independently. Steps 07–08 belong together. Desktop, reporting, setup and HearthShell changes can proceed independently once their own baseline fixtures pass. Keep behavior fixes discovered along the way in separately reviewed changes with explicit before-and-after tests.

### Inventory and audit checklist for each commit

- Register new production files once in [`subsystems.json`](subsystems.json). Compare the [shipment table](generated/SUBSYSTEM_MAP.md#python-payloads-and-service-entrypoints) before and after. Include dependencies wherever their callers ship.
- Check [`guard.SOURCES` and bytecode](../src/audit_policy/guard.py#L48), [portable staging](../packaging/portable.py), [offline and Rescue runtime](../src/offline_rescue/recovery.py#L26), [setup bundle](../packaging/build-setup.py), [source-test staging](../packaging/check-source.py) and [signing inventory](../packaging/release-sign.py#L19) as applicable. Installer-only imports need separate bundle tests. Keep new scanner-level code usable without desktop dependencies.
- Update `audit_flows` for reviewed Python decisions and tests. Add settings activation and held-file release as the next two walkthroughs. Link shell, systemd or Rust operations separately where the Python symbol resolver cannot represent them.
- Review `python_dependency_summary.runtime_cycles` and `reviewed_cyclic_imports`. Remove stale entries in the same commit as the refactor. Reject any workaround that hides an import from the graph. A remaining reverse edge needs an identified caller, responsibility and follow-up.
- Compare the [CLI and settings](generated/CLI_AND_POLICY_SURFACE.md), [IPC inventory](generated/ABI_IPC_BPF_LEDGER.md), [service privileges](generated/TRUST_BOUNDARIES.md), supported editions and history formats. Exclude signed release outputs and research trees from routine changes.

### How to back out a change

Revert the newest dependent caller first, then its helper, inventories and generated changes together. Keep the behavior tests that still describe supported behavior. Regenerate the ledgers from the resulting source and inspect the diff. Run the affected staging and workflow tests again.

**Source rollback and user recovery are separate operations.** Never use a Git revert to undo a live quarantine, rewind an activity ledger, republish old consent or trigger a second pause. Preserve prepared proofs and metadata. Use the existing explicit restore and installer recovery paths. If a proposed change needs a new persistent format or an irreversible migration, stop that change and design compatibility and recovery separately.

## 8. Verification and exit criteria

### Reproduce the first milestone

Run from the repository root as an ordinary user. These tests use inert inputs and temporary state. The ordered-pair method is deliberately outside normal unittest discovery. Select it explicitly to exercise all 64 ordered pairs in both quick and explicit modes.

```sh
(
  cd HearthAV &&
  python3 -B -m unittest \
    test_evidence_review.Evidence.test_quick_and_explicit_matrix \
    test_evidence_review.Evidence.ordered_pairs \
    test_scanner_contract.IndependentEvidence \
    test_scanner_contract.SelfIdentityAndUXContracts.test_finding_classification_helpers \
    test_monitor_audit.ProbeCacheIsolation \
    test_response.CachedResponse \
    test_response.Responses.test_incomplete_independent_result_prevents_actions \
    test_response.DesktopResponse.test_confirmation_requires_independent_matching_scan
)
```

### Existing tests to extend

| Area | Starting fixtures | Add or compare |
|---|---|---|
| Scan results | [Evidence matrix](../tests/audit_policy/test_evidence_review.py#L139), [classification](../tests/scanning/test_scanner_contract.py#L611), [cache isolation](../tests/monitoring/test_monitor_audit.py#L288) | Same-file mixed evidence in both orders, CLI budget distinctions and cached versus fresh results |
| Response and restore | [Response lifecycle](../tests/monitoring/test_response.py#L64), [intake](../tests/monitoring/test_intake.py#L28), [vault safety](../tests/monitoring/test_vault_safety.py), [restart](../tests/monitoring/test_vault_restart.py#L238) | Change authority between scan, claim, proof and rename. Check exact operations and recovery. |
| Settings | [Policy](../tests/audit_policy/test_policy.py#L27), [setup choices](../tests/setup/test_setup_protection.py#L22), [consent watcher](../tests/hearthshell/test_bash_wayland.py#L492), [immune validation](../tests/immune/test_hearth_immune.py#L107) | Legacy records, stale roots, failed sync, missed notifications and opt-out during work |
| Desktop and reports | [Status](../tests/audit_policy/test_verifier_status.py#L118), [dashboard snapshot](../tests/setup/test_v2_reverify_py.py#L824), [MCP redaction](../tests/audit_policy/test_investigation.py#L415), [historical records](../tests/audit_policy/test_investigation_compat.py#L236) | Competing alerts, selection replacement, fixed pagination bounds and absent telemetry |
| Installer | [Desktop eligibility](../tests/setup/test_setup_desktop.py#L575), [source wrapper](../tests/setup/test_v2_installer_lifecycle.py#L491), [rollback](../tests/setup/test_install_rollback.py#L110), [source bundle](../tests/setup/test_source_bundle.py) | One fixture set for both entrypoints, cancellation around publication and reboot recovery |
| HearthShell | [Offline tiers](../tests/hearthshell/test_hearthshell_v2.py#L477), [sandbox](../tests/hearthshell/test_hearthshell_v2.py#L791) | Same ordering, warnings and fallback under actual worker restrictions |

### Verify an implementation branch

After code changes, follow the [engineering contract](../../DEVELOPMENT.md). Inspect the generated diff before accepting it. Run the isolated source harness with the required native headers and the relevant platform checks in a supported environment.

```sh
python3 HearthAV/tools/gen_docs.py
python3 HearthAV/tools/gen_docs.py --check
git diff --check
(cd HearthAV && python3 -B -m unittest test_doc_generation test_doc_graph test_doc_shipments test_doc_abi)
(cd HearthAV && python3 -B -m unittest discover -p 'test*.py')
python3 HearthAV/check-source.py
(cd HearthAV/core && cargo test --workspace && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps)
```

For changes affecting real service startup, privileged installation, confinement or reboot behavior, use disposable supported VMs. Record the environment, which checks ran and which were skipped. Keep untested platform claims open.

### Definition of done

- [x] A reviewer can reproduce the scan matrix from fixtures and explain why a match can coexist with incomplete coverage, CLI exit 2 and no automatic action (`test_scan_decisions.py`, 64 ordered pairs in `test_evidence_review.Evidence.ordered_pairs`).
- [x] Policy and presentation tests run without GTK, live services, mutable user history or network access (`desktop_status.py`, `intake_policy.py`, `preferences_store.py`, `audit_records.py`, `gate_eligibility.py`, `hearthshell_url_policy.py`). Separate integration and VM tests exercise the actual operations.
- [x] The monitor cannot authorize a move. The verifier and vault still reject changed identity, policy, definitions or history at the original enforcement points (`response.is_eligible_for_root`, `response.confirms_exact_match`, `vault.isolate`, `vault.restore`).
- [x] Settings, release and installation retain their existing failure and recovery order. Redacted interfaces disclose no additional detail (`audit_mcp.py` statically barred from importing `investigation.py`).
- [x] No new runtime cyclic imports or module-level cycles appear; all four original runtime cyclic groups and the remaining static `TYPE_CHECKING` cycle were eliminated (0 runtime cycles, 0 static root cycles). Scanner, guard, preflight, notification, MCP, and Phase 3 leaf isolation rules all pass.
- [x] The ledgers, package inventories (`desktop`, `portable`, `setup`, `offline`, `rescue`) and test discovery agree with the source (`python3 HearthAV/tools/gen_docs.py --check`, 0 broken links). Every intentional delta has an owner and an explanation.
- [x] Each step landed as an atomic, independently verifiable commit without migrating user data or changing persistent schemas.

### Completion record

#### Before-and-after cycle ledger (baseline `528fc69` -> post-Phase 3 + structural reaudit)

| Original group | Runtime members (before) | Static root members (before) | After Phase 3 + reaudit | Resolution |
|---|---|---|---|---|
| Settings & consent | `bash_inspector`, `hearth_immune`, `preferences` | `bash_inspector`, `hearth_immune`, `hearth_immune_persist`, `hearth_immune_shadow`, `hearth_immune_verify`, `preferences` | **None (0)** | Extracted `preferences_store.py` (runtime cycle) and `hi_bindings.AuditLedgerProtocol` (`TYPE_CHECKING` cycle). |
| HearthShell provenance | `hearthshell_binary_explain`, `hearthshell_provenance`, `hearthshell_translate` | `hearthshell_binary_explain`, `hearthshell_provenance`, `hearthshell_translate` | **None (0)** | Extracted `hearthshell_url_policy.py` and preloaded it in the Phase-2 confined worker. |
| Audit & investigation | `audit`, `investigation` | `audit`, `investigation` | **None (0)** | Extracted redacted `audit_records.py`; statically barred `audit_mcp.py` from `investigation.py`. |
| Intake & vault | `intake`, `vault` | `intake`, `vault` | **None (0)** | Extracted `intake_policy.py` below both coordinators. |

Summary delta: 92 -> 98 non-test root Python modules; 272 -> 289 distinct local import pairs; 4 -> **0** runtime import cycles; 4 -> **0** static root cycles; 1 -> **5** checked walkthroughs in [PYTHON_DEPENDENCIES.md](generated/PYTHON_DEPENDENCIES.md).

#### Disposable KVM verification & honest scope limits

- **Debian 13 (`trixie`, `6.12.122+deb13-amd64`, OVMF UEFI, active BPF LSM + Landlock ABI 6):** Full unified `HearthAV-Setup.run` install (`mode: "lsm"`), Xvfb GTK `desktop_lifecycle.py` (decoy traps, background EICAR auto-quarantine, manual scan/quarantine/restore), live `hearth-ctl` / HearthShell Phase-2 worker / HearthImmune `libhi_core.so` / Audit CLI + MCP stdio probes, cold reboot boot-order & post-boot verification, interactive `--remove`, and post-removal reboot. Found and fixed `setup_apt.py` Debian 13 `mirror+file:` validation and `gate.bpf.c` Linux 6.12 BPF verifier `-EPERM` scalar folding.
- **Ubuntu 24.04.5 LTS (`noble`, `6.8.0-155-generic`, OVMF UEFI, AppArmor + cgroup unified mode + Landlock ABI 4):** Fresh install, in-place upgrade preserving `history.sqlite` inode, Xvfb GTK + Phase 3 probes, cold reboot, removal, plus `.deb` install and live `hearthav-shield@` fanotify `Downloads` execution denial & purge.
- **HearthAV Debian Live Rescue (`HearthAV-Rescue-amd64.iso`, `6.12.122+deb13-amd64`):** KVM CD-ROM boot through squashfs, `hearth-rescue.service`, and `graphical.target`.
- **Standalone native/container suites (`hearthav-lab:phase3`, Rust 1.95.0, ClamAV 1.5.5, Clang 18):** `cargo test --workspace --locked`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`, `core/tests/release.py`, `offline_release.py`, `wall_stream.py`, `notifications.py`, `vm/check-defense-ui.py`, C11 `lsm/`, `exec-gate/`, `sandbox/`, `apparmor/`.
- **Not exercised in KVM here (open platform claims):** ARM64 (`aarch64`) hardware, immutable SteamOS/Wayland compositor hardware, hardware TPM 2.0 PCR sealing, and bare-metal UEFI Secure Boot enrollment.

Phase 4 can now split large implementations behind the tested decisions and enforced isolation boundaries; see the live [Structural Hotspots (Phase 4 Queue)](generated/ARCHITECTURE_INDEX.md#6-enforced-isolation-boundaries--structural-hotspots-phase-4-queue).
