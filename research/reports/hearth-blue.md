# HearthAV response, recovery and local data journal

Baseline `259828d`, 20 December 2026, Pop!_OS 22.04 x86-64. The following
tests use temporary home directories, synthetic detections and inert file
contents. Process selection and signals are simulated. A separate watchdog
startup check passes a real, unarmed descriptor to the helper. None of these
checks authorize a live action or characterize malicious software.

## 1. Process response

### Observations before changes

| ID | Priority | Hypothesis and observation | Acceptance test |
| --- | --- | --- | --- |
| B1 | High | The [brief pause](../../HearthAV/PROTECTION.md#when-hearthav-can-act) should end after about five seconds. The baseline queue test instead observed a stop with no resume, a disarmed rescue helper and a `pause_retained` record. Both warm and cold paths call that queue by default. The handler also offered an unused termination option without a corresponding user choice. | Exercise the queue with fake process descriptors. A successful move and a pause-only job must resume the selected images. A failed move must resume without waiting. On resume errors keep the helper armed, attempt the remaining resumes and avoid claiming success. No path may deliberately retain or terminate an application. |
| B2 | High | The [daily verifier contract](../../HearthAV/DAILY-HASH.md) limits narrow cold scans to quarantine with pausing disabled. A baseline test explicitly allowed a daily verifier with both options enabled and failed if a full worker started. | Require full independent verification whenever pausing is enabled. Exercise both daily verifier families and confirm that the optimization still runs for quarantine alone. A partial independent scan must have no authority to act. |

The baseline assertions for B1 and B2 passed, demonstrating the undesired
behavior. Both checks used simulated workers and disposable files. No real
application was interrupted.

### First retest and independent-check follow-up

The 187 baseline tests in the groups listed below passed. The revised B1
tests then failed three of four checks on that source. The pause-only and
combined success paths omitted the resume. Simulated failure of the first
resume in a pair also returned success. The failed-move control passed.
After restoring the bounded pause, all 72 tests in `test_response`,
`test_warm_response` and `test_investigation` passed. Every existing process
identity check remains in place. The tests mock application signals, timing
and target selection. They cannot guarantee scheduling or rescue on a stalled
machine.

[Earlier H17 research](../RESEARCH_REPORT.md) treated continued suspension as
the objective. The shipping desktop offers only a brief pause and does not
offer recovery from an indefinite suspension. The source now honors the
desktop contract. **A running application can continue after its file moves.**
Brief pause and file quarantine cannot establish prevention of execution. The
earlier simulated H17 result does not describe the revised responder.

| ID | Priority | Further observations before changes | Acceptance test |
| --- | --- | --- | --- |
| B3 | High | With a recent heartbeat, both warm and cold managed-desktop verifiers moved temporary bytes during the loading phase and with an absent phase. The same fixture moved during monitoring and stayed put after stop. | Require `Monitoring` before relying on the engine and again before authorization. Reject missing, unknown, stopped and loading phases. Keep positive warm and cold controls. |
| B4 | High | Setting the verifier definition timestamp to zero just after the initial age check still allowed a move. A simulated independent response containing both the expected match and a review with the documented incomplete suffix also moved the file. The current scanner usually emits a separate error with that suffix. The responder should apply the same completeness test independently. | Recheck definition freshness at authorization using the common predicate. Refuse all incomplete independent findings, including suffix-only uncertainty. Retain narrow-to-full fallback when eligible. |
| B5 | Validation | The [response benchmark](../../benchmarks/response_timing.py) omits the HearthShell build inputs, assumes a group-writable download is always refused, produces a heartbeat with no phase and omits `quarantine_prepared` from both ledger assertions. The temporary-file probe emitted five automatic records including preparation. | Stage all required sources, use the documented world-writable refusal control, produce a realistic phase and require both preparation and final commit. Test in an ordinary user's disposable home. |
