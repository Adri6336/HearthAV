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
