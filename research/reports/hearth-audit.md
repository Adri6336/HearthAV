# HearthAV source and lifecycle audit

Opened 2026-12-20 UTC at `259828d058734bf44a7abdc4a25718d23d794c19`, desktop `4.1.0~rc2~dev6.2`, unified core `0.2.0~dev6.1`. The previous [preview study](preview-audit.md) and [guest study](vm-lifecycle.md) are historical comparators.

## Method and decision rules

Treat the design as public. Assume untrusted files, out-of-order events, constrained machines, interrupted writes, missing platform features and unreliable workers. Exercise defensive properties with local benign files, the inert EICAR test marker, synthetic telemetry and controlled errors. Keep host services, live user data, the clipboard, firewall rules and distributed files untouched. Run installation and service tests only inside disposable guests.

The branches start from the same snapshot. Journal a problem before correcting it. Preserve each source observation, its test and its disposition, including rejected hypotheses. The scanner red team checks evidence and resource bounds. The blue team checks decisions, action and recovery. A separate platform branch checks lifecycle and dependency handling. Integration independently checks monitoring, alert delivery, the core, builds, guest behavior and performance.

| Question | What counts as evidence |
| --- | --- |
| Does a scan preserve independent findings under partial failure? | Paired positive and ordinary controls with one component unavailable. Count gaps independently of reviews and matches. Check subsequent healthy work. |
| Is an action bounded and recoverable? | Identity checks, opt-in and current evidence must precede the action. Simulate failing persistence and process operations. Verify the state left on both success and failure. |
| Can a user trust the reported state? | Compare the report with phase, definition age, service identity, queued work, coverage and actual history. Verify alert-only mode leaves a watched file intact. |
| Does a change justify its cost? | Use identical inputs with pinned digests, a warm-up and repeated paired runs. Separate wall time, CPU, memory, gaps, reviews and failures. Do not trade away evidence for speed. |
| Is this build portable? | Verify the installer digest in each guest. Separate modeled routing from runtime tests. Check install, updates, active protection, reboot, restore, removal and persistence. Record missing combinations. |

A successful fixture establishes behavior under that condition. It cannot measure protection against a campaign, infer intent from a static feature, establish a field false-positive rate or rank products. A global production recommendation would require independent representative field data and evidence for each advertised deployment mode.

## Integration journal

| ID | Observation before changes | Required outcome |
| --- | --- | --- |
| I01 · release | The bundled key verified the manifest. All 23 entries matched when source files came from the release archive. At the starting commit six tracked source files already differed from that list. The desktop package built by the source check had a different digest from the signed package. | Preserve signed bytes. Identify the local candidate, compare rebuilt artifacts and report exactly which was exercised. No independent key authentication is assumed. |
| I02 · early review | The quick worker calls the filename/content rules and the archive inventory outside the existing static-parser exception handler. Its outer loop handles only value and OS errors. A failed optional pass can lose previous findings or stop the thread. | Inject failures into both stages. Keep independent observations and the full queue, record a bounded diagnostic without parser text, and process a subsequent healthy path. |
| I03 · learning | Learning checks definition age and the previous engine report. The worker retains that report during reload. The phase, live worker status and stalled state used by the managed health check are absent from learning eligibility. | Exercise reload and unresponsive worker states with an otherwise healthy report. No observations during a gap may be learned. Check recovery after a healthy transition. |
| I04 · cache | The background cache keys a result by path and stat identity. Changing the deep-review setting neither clears it nor binds an in-flight result to the policy used for its inspection. | Compare cold and warm paths, including a change while scanning. Enabling additional inspection should not wait for the daily reset. Avoid rechecking files for unrelated UI preferences. |
| I02a · quick fallback | With a configured fast worker, the small-file Python preview is skipped even on a transport error, cooldown or incomplete fast reply. The full queue remains independent. | Restore the ordinary small-file preview on unknown fast results. Do not run both passes on a definite fast answer. |
| I05 · notification | The notifier accepts a fresh heartbeat and old engine fields during reload. Its health decision is also used for warming the independent verifier, filtering history and announcing recovery. | Require an explicit monitoring phase for those decisions. Defer a routine loading alarm for a bounded startup interval without suppressing unrelated incidents. |
| I06 · file watches | A removed root loses its watch. The monitor ignores deletion of the directory itself and only the managed path shortens the normal rescan interval when watches disappear. | Check a real temporary watched root across removal, replacement and a batched recovery. Keep checks bounded for absent optional folders. |

## Trial notes

- On Pop!_OS 22.04 x86-64, three Python and three Rust tests failed with IPC denied. Running the identical baseline in a private home with local sockets allowed passed 798 Python tests, 41 auxiliary tests, 278 Rust tests with eight ignored, the native checks and inert signature controls. No product fix was needed for this difference.
- I02 and I02a reproduced on the unmodified monitor. Two injected exceptions escaped inspection and one unknown fast reply made zero calls to the backup preview. The fixed monitor reports the affected component, retains independent evidence and retries the bounded small-file preview only when the fast worker gives no verdict. All 43 focused tests passed, including a subsequent healthy item and definite fast answers.
- I03 failed nine simulated subcases before correction, and a nonnumeric definition date raised a type error. The same running-engine predicate now gates training and the managed health report. Reload also requests an immediate pause. Sixty-one focused tests passed, including disabled, stopped, stale, stalled and subsequent healthy states. A mocked intake test now explicitly models live workers.
- I05 reproduced with a current heartbeat in three transitional or missing phase cases. The notifier now withholds verification during reload, defers the loading alarm for less than 150 seconds from the current load, and still reports unrelated incidents. Missing and unknown phases cannot authorize a response. The first expanded run identified five incomplete test reports. After specifying the phase each fixture represents, 168 checks passed.
- I04 reproduced on all four preference transitions and both invalidation-during-scan tests. The cache now tracks a revision without growing each entry. Changing learning, sensitivity or deep review invalidates old entries for the next normal sweep. It does not force a new walk, and the existing model rate limits still apply. In-flight work cannot refill a cleared cache. Energy, timing and clipboard settings preserved the cached item. All 82 focused checks passed.
