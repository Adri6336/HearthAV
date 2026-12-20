# Cold Python response readiness

## Scope and predeclared checks

Integration item I46 reported a file-close to isolation observation of 1,019.44 ms in one of five KVM pattern controls. The other four took 848.91–899.97 ms. Preserve that failure. The study starts from `3fa8f88` and isolates ordinary Python setup costs. No service, native scanner, responder entry point, quarantine action, real event history or system database is run. End-to-end timing remains a separate guest experiment.

The existing worker starts its native child before loading Python inspection modules. Both quarantine startup and the inspection modules use Python's dataclass machinery. The direct startup dependency is `response → vault → intake → dataclasses → inspect`. The inspection dependency is `scanner._load_probe → hearthprobe → hearthprobe_containers → dataclasses`. Hypothesis C1 is that deferring the first import of the quarantine module until independent confirmation, and still completing it before claiming any request, can overlap this common cost with native startup. A shorter response import alone would overstate the benefit. The remaining cost of loading the quarantine module must be included.

Compare the original and proposed order in fresh isolated Python interpreters with private empty homes. Use `-IBS` as the installed launcher does, and a second set using an empty `-X pycache_prefix` with bytecode writes still disabled. Keep host page caches intact. Record module ancestry separately from timing. Use paired alternating orders and a no-change timing control. Estimate total required Python import readiness as pre-worker imports plus the greater of the Python parser cost and a synthetic native wait, plus remaining imports before quarantine. Report both zero overlap and waits of 25, 50, 100, 200 and 400 ms. These are scenarios, not measurements of a real worker.

A candidate merits guest testing if it saves at least 3 ms on the median with system bytecode and 10 ms without it when overlap is available, the no-wait median does not regress by over 5% in either configuration, and the direction holds in a separate paired repeat. Preserve all existing authorization, freshness, ledger, independent confirmation, claim and refusal checks and every exact deadline. Check import failures before any claim using synthetic call traces. Do not move work into the test fixture, cache a verification, or skip checks. If overlap does not help or safety is uncertain, retain the original order.

## C1 discovery

A separate import trace on Python 3.10.12 showed that importing `vault` accounted for 17.1 ms with system bytecode and 86.7 ms with an empty bytecode prefix. That includes cumulative dataclass dependencies of 7.5 and 56.6 ms respectively. The `intake` and quarantine modules still have to finish their own setup after any overlap. The native engine already loads the parser suite inside its three-second or full-worker startup deadline. No deadline modification is considered.

Each measured interpreter compiled the same checkout source under a non-executing module name, with the eager quarantine import omitted in the candidate. Both loaded the real Python inspection modules via `scanner._load_probe()` and completed a quarantine import, each in a fresh private temporary home. Assertions checked actual cache-file availability and the module state before and after parser loading. No real worker or file action ran. The comparison excludes interpreter creation and all non-import work. The model does not measure contention with a native child or filesystem cache state at boot.

Trial 1 had 24 alternating pairs per configuration followed by eight identical-order A/A pairs. Positive paired differences favor the candidate. Values below are medians in milliseconds.

| Setup | Original pre-worker / parser / final | Proposed pre-worker / parser / final | Zero-wait total before / after | Gain at 200 ms | Gain at 400 ms | A/A gain at 400 ms |
| --- | --- | --- | --- | ---: | ---: | ---: |
| System bytecode | 170.0 / 227.3 / 0.01 | 142.8 / 222.1 / 11.6 | 390.1 / 387.0 | 13.6 | 18.3 | −15.3 |
| Empty bytecode prefix | 487.6 / 242.5 / 0.01 | 387.2 / 319.8 / 39.8 | 711.1 / 714.7 | 3.4 | 52.0 | 43.2 |

The 25, 50 and 100 ms scenarios gave the same paired medians as zero. The 400 ms wait fully covered both parser loads in 24 of 24 pairs for each configuration, while 200 ms covered just four pairs with system bytecode and none without. A/A variability is large relative to the apparent gain. Repeat with reversed order before deciding.

A deferred module import also changes failure timing. `drain` consumes some runtime and I/O errors as failed requests. Any accepted change must prevent a quarantine dependency failure from becoming a consumed or partially executed request. No check can move past the first possible action.

## C1 independent repeat and deployment threshold

A second 24-pair comparison with eight same-code controls reversed the starting order. The totals are wall times. The candidate met the original screening criteria for modeled overlap. Results for 25, 50 and 100 ms again matched zero at the median.

| Setup | Original pre-worker / parser / final | Proposed pre-worker / parser / final | Zero-wait total before / after | Gain at 200 ms | Gain at 400 ms | A/A gain at 400 ms |
| --- | --- | --- | --- | ---: | ---: | ---: |
| System bytecode | 140.6 / 170.3 / 0.01 | 122.0 / 180.0 / 9.7 | 310.5 / 309.1 | 12.4 | 10.9 | 3.2 |
| Empty bytecode prefix | 400.6 / 187.0 / 0.01 | 301.7 / 242.5 / 27.9 | 583.3 / 574.7 | 32.4 | 64.7 | −11.2 |

At 400 ms, 19/24 system-bytecode and 23/24 empty-prefix pairs favored the candidate. System-bytecode savings are borderline for a stricter 15 ms deployment threshold proposed during review. The integration team's independent observation of process creation through worker readiness on `db03ae2` was 350–421 ms for the exact-hash engine and 332–359 ms for the pattern engine, including overlapped Python startup. These are context for selecting waits only.

Before adoption, use elapsed wall-clock waits of 350 and 400 ms substituting only for native loading. Start the synthetic timer when the parser starts and sleep for any remaining interval before completing the quarantine import. Randomize 12 active and four identical-code pairs for each setup and wait, balancing order. Include the delayed import cost. The no-overlap control remains relevant if these timers overstate actual independent overlap. Report each bytecode configuration separately and never infer guest timing from synthetic values.

The integration owner refined the guest-test decision before the elapsed-time results. Use the mean of the paired median gains across independent runs at the two waits. Require at least 10 ms for normal system bytecode, at least 15 ms uncached, consistent positive direction and a gain above the typical same-code control variation for the normal configuration. Use two independent 128-interpreter blocks (seeds 46 and 47), with 12 active and four A/A pairs per wait and configuration in each block. Compare the mean absolute A/A median with the corresponding gain and disclose individual medians. A candidate failing this test should stay a research finding. Passing it permits guest validation subject to import-failure safety and maintainability.

## C1 elapsed-time results and decision

Each block ran 128 fresh interpreters. For each of four configurations (two bytecode settings and two waits), each quarter of a block contained three candidate pairs and one same-source pair. The order within the quarter was shuffled with Python `random.Random` using the block seed. Which source ran first alternated separately within each configuration and pair type. The child used a private empty HOME, `/usr/bin/python3 -IBS`, the source directory on the import path and, in the uncached condition only, an empty private bytecode prefix. No cache was dropped or warmed for a chosen file. The real parser import ran between the two timer readings. The child waited for any remainder of the fixed interval, then finished importing quarantine support. Every active pair completed both parser imports within the selected interval. This design isolates Python work under a timer. A timer does not consume resources like a real engine.

Wall times are in milliseconds. The before and after columns are medians within each group of 12 active pairs. Gain is the median of within-pair differences, so it need not equal the difference between the before and after columns. A/A reports the signed paired median of the four same-source controls.

| Block | Configuration | Wait | Before | After | Gain | Positive pairs | A/A |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 46 | System | 350 | 501.080 | 492.373 | 11.460 | 10/12 | 10.077 |
| 46 | System | 400 | 546.335 | 542.907 | 6.604 | 8/12 | −2.343 |
| 47 | System | 350 | 523.997 | 500.378 | 21.632 | 8/12 | −24.794 |
| 47 | System | 400 | 562.730 | 550.921 | 0.944 | 7/12 | −9.266 |
| 46 | Uncached | 350 | 788.506 | 729.460 | 43.920 | 10/12 | −27.333 |
| 46 | Uncached | 400 | 829.145 | 741.065 | 53.165 | 11/12 | −7.406 |
| 47 | Uncached | 350 | 833.905 | 759.719 | 47.198 | 11/12 | 11.860 |
| 47 | Uncached | 400 | 855.477 | 800.917 | 67.281 | 10/12 | 26.673 |

**Decision — retain the existing startup order.** System bytecode produced a mean paired-median gain of 10.160 ms across the four elapsed-time cells, below the 11.620 ms mean absolute A/A median. The timing criterion therefore failed despite a positive direction in 33/48 pairs. The uncached mean gain of 52.891 ms exceeded 18.318 ms of corresponding control variation, with 42/48 positive pairs. This separate result does not establish the same advantage on normal installations. The four controls per cell give a coarse noise reference. These results do not establish that the true effect is zero.

The shared host was also running emulated guests. CPU availability, scheduling and cache state varied. Each comparison is local to this Python build and checkout. No imports from the installed AV, native scanner launch, real response, process control or change to the guest tests occurred. Across both modeled and elapsed experiments, 512 fresh interpreter runs were measured. None of these synthetic results replaces a measured file-close to isolation time.

An in-memory feasibility check used only mock scanner, readiness, claim and quarantine calls. The candidate retained two authorization callbacks, kept import errors, syntax errors, I/O errors, runtime errors, value errors and SQLite errors from consuming a request, and withheld warm readiness if support failed to load. This required additional startup failure handling. No candidate was committed. The potential benefit under normal bytecode did not clear the noise criterion, so the extra failure cases and maintenance burden are unwarranted.

I46 remains open. Keep the 1,019.44 ms observation. If revisiting the goal, collect per-phase elapsed timings on a quiet guest host for normal and uncached installations, separating file-close notification, responder launch, preflight, independent engine readiness, confirmation and durable isolation. Continue checking exact refusal paths, user consent, worker deadlines and integrity evidence. Do not interpret this study as a new latency guarantee.
