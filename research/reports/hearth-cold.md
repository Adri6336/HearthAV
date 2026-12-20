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
