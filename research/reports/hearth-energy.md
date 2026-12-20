# Energy mode, coverage and ordinary file scheduling

## Questions and acceptance before running the fixtures

Start at `1354478` on 20 December 2026. The reference is the
[protection guide](../../HearthAV/PROTECTION.md), including the explicit
caveat about an already scheduled sweep. Keep thresholds, user authority
and inspection policy fixed. Test only inert temporary sources and
ordinary generated notes. Never start a monitor, use host power or
process data, open a real profile, connect to services, invoke a worker
or change the host.

* E1. Automatic mode should respond to a system supply discharging.
  A peripheral explicitly reporting device scope should not decide the
  computer's mode. Missing optional scope should preserve existing
  compatibility. Check a mixed inventory in both orders, an empty
  inventory and deterministic unavailability of one sibling. Full
  speed and Save battery have no dependence on telemetry.
* E2. Compare every energy, sweep, batch and process interval choice
  on either power state against the declared arithmetic. Model one
  minute with a deterministic 400 ms idle tick and count scheduled
  checks, mapping capacity and rapid sampling requests separately.
  Use inert counters in place of process, mapping and browser activity.
  Check whether the worker and published state follow configuration
  changes, including stopping a sample source and restoring normal
  cadence. Count actual completed samples separately from capacity.
* E3. Verify that live file events keep priority over small and large
  scheduled work under both modes and that power changes preserve
  completed results and outstanding files. Use matched ordinary notes
  and a descriptor reader for signature handoff. Keep actual local
  policy CPU separate from simulated waiting, device reads and work
  units. Exclude unrelated setup and filesystem generation. Repeated
  trials estimate timing variation on the same data.

Use small bounded workloads. Report unknown observations, scope limits
and omitted work. No result measures watts, battery life, runtime
process coverage or the full application's CPU percentage. Journal
observations before corrections.

## Initial observations at 1354478

Nine focused component checks produced seven failing assertions in
six test methods. Nothing ran as a monitor. The service object had an
inert watch table, a supplied settings snapshot, a fixed clock and fake
process counters. Capture of `publish` replaced the status writer and
heartbeat. Browser checks returned an empty iterator. Power fixtures
lived in a temporary directory.

* **E1a. Scope.** With the computer at Full and a secondary supply
  explicitly reporting Device and Discharging, `preferences.battery`
  returned true in both enumeration orders. Automatic therefore
  selected economy on a powered machine. This has a coverage cost
  because the normal rapid checks stop and the mapping budget shrinks.
* **E1b. Temporary unavailability.** A simulated unavailable dock status
  followed by a discharging System battery returned false. The reverse
  order returned true. The exception handler covered the whole inventory.
* **E1c. Unneeded I/O.** Selecting economy then performance called the
  source reader twice. Neither result can affect the schedule.
* **E2a. Current status.** A synthetic scheduled sample counted 12
  visible processes. After disabling observation, the next report still
  contained `checked_processes=12`. The command line describes the
  count as current visible processes. Retire this number while keeping
  historical mapping counters.
* **E2b. Process cadence.** At t=1 a scheduled sample chose t=21 for
  the next check. At t=6 the user selected a two-second interval at
  full speed. The report immediately advertised two seconds, yet no
  second sample occurred through t=8.
* **E2c. Browser cadence.** Completing an inert pass at t=1 in economy
  set the next check to t=301. At full speed from t=11 the browser
  scheduler still did no work through t=71. Normal checks are documented
  to begin about a minute after completion.

All 384 arithmetic combinations passed, as did missing scope, empty
inventory, missing root, charging, and Automatic normal → saver →
normal with a clean simulated signal. The worker matched the displayed
mode. Keep the same numeric budgets, explicit choices, early scheduled
work and historical counters. Recheck faster cadences against the most
recent regular check, without scheduling extra work on identical
settings. A prior sweep can keep its existing deadline as documented.

## Corrections and cost study design

* `0f82680` reads at most 64 bytes per power attribute. Check optional
  scope only for a discharging supply. Ignore explicit Device scope.
  A missing scope retains compatibility. Skip a failed reading and
  continue to the next supply. Without usable discharging evidence,
  Automatic retains its normal schedule.
* `764ede6` avoids all source reads when the verified choice is explicit.
  Disabling observation clears the reported current process count and
  makes a sample due when enabled again. Cumulative statistics stay
  available. The earlier of an already scheduled check and the new
  interval from the previous regular sample wins. An extra pass cannot
  move that reference.
* `fb409e3` remembers the normal browser deadline when each pass
  finishes. Returning to normal mode can bring that deadline forward,
  without restarting an active pass, discarding a reference, or
  postponing an earlier check. A deterministic in-progress fixture
  still consumed 96, then 32, then 32 remaining items in the same pass.

The 13 focused tests at `b2f99a0` pass, including preservation of the
live → small scheduled → large scheduled order on power changes. The
explicit observation counters are inert. Historical mappings remain
historical. The schedule's mappings field is an upper bound when
observations are enabled, and actual counts also depend on the
observation switches and workload.

A pilot of the [resource replay](../benchmarks/hearth_energy.py) on
each revision confirmed the harness and suggested configuration
overhead is small. Use a separate four-process comparison in the order
baseline, revised, revised, baseline. Use `1354478` for the baseline,
`fb409e3` for revised runtime sources. Save all four validation rows.
Each process repeats six batches alternating the case order. Timings
are process CPU using `process_time_ns`. Compare medians of all twelve
technical repetitions per revision. Disclose the range and the limits
of cached-file measurements. No timing threshold determines acceptance.

Measure 100 consecutive configuration refreshes per batch with temporary
AC, battery and mouse supply directories. A supplied verified snapshot
replaces settings verification. There is no real device I/O. Count
requests to enumerate the power inventory. Separately simulate one
minute of ideal 400 ms ticks with exact rational timestamps starting at
zero. Record eligible rapid ticks, scheduled calls and nominal mapping
slots, with zero real process observations.

Prepare 24 distinct meeting notes, 15,247 bytes total. Use each index
from 1 to 24 as the note number and number of weekly entries. Prequeue
all files, then promote every fourth starting with number 3. Time the
production `Scans.check` method, including local static policy, an
in-memory profile and a byte-comparing descriptor adapter. Check file
order, handoff count, cache retention on switching mode, dropped work
and findings. The timing excludes corpus preparation, queue operations,
signature scanning, actual sleeps and a separate 24-visit warm-up.

## Validation and interpretation

All four new processes completed with Python 3.10.12 and the frozen
reader at `3b40601`. These [four aggregate rows](../benchmarks/hearth-energy.jsonl)
record the trial order and source revisions. All values below use
millisecond medians with minima and maxima in parentheses. There were
twelve timing batches per revision per condition, using the same
synthetic activities. These repetitions characterize local variability.

| CPU per 100 refreshes | 1354478 | fb409e3 |
| --- | ---: | ---: |
| Automatic, full battery | 9.261 (8.740–11.024) | 5.610 (4.543–9.700) |
| Automatic, discharging system | 5.005 (4.692–6.877) | 4.537 (4.102–6.966) |
| Automatic, only mouse discharging | 9.467 (8.858–11.385) | 7.122 (6.592–11.547) |
| Save battery, full system | 9.519 (8.972–10.754) | 0.772 (0.655–1.167) |
| Full speed, discharging system | 4.748 (4.655–5.606) | 0.729 (0.639–1.191) |

**The explicit settings avoided all 2,400 measured power inventory
reads.** Automatic still requested every one of its 3,600 readings.
The absolute CPU cost per refresh was small. No conclusion follows
about a specific hardware controller's latency or energy consumption.
The timings exclude ledger verification. Directory enumeration order,
cache warmth and scheduling can affect these measurements.

Only the mouse case changed mode. It restored normal observation
eligibility on both revised runs. This can increase background work
on computers previously treated as running on battery. Under the
default controls, each simulated minute gave the following counts.

| Effective schedule | Regular calls | Maximum mapping slots | Rapid-eligible ticks |
| --- | ---: | ---: | ---: |
| Normal | 19 | 342 | 150 |
| Economy | 10 | 60 | 0 |

The three-second normal deadline falls between two idle ticks, so the
next simulated check occurs after 3.2 seconds. The six-second economy
deadline coincides with a tick. A count of eligible ticks measures
opportunities. No real process, mapping or launch observation occurred.
The default walk batch cap remains 300 or 75 respectively and the
nominal sweep period remains 900 or 1,800 seconds.

| CPU per 24 file checks | 1354478 | fb409e3 |
| --- | ---: | ---: |
| Full speed | 21.785 (20.330–24.098) | 20.982 (20.375–32.773) |
| Save battery | 21.789 (20.658–23.508) | 20.886 (19.666–29.854) |

The six live files always went first. Each of the 48 timed batches
inspected all 24 documents, validated all 24 descriptors and retained
all 24 cache entries after the power change. There were 1,152 timed
visits and 96 additional warm-up visits. No file finding or dropped
request occurred. The paired difference, Save battery minus Full
speed, ranged from −12.079 to +0.545 ms on the revised build. File
CPU savings are inconclusive. The same policy ran in both modes.
Economy allowed 18 inter-file yields in this queue, up to 450 ms of
requested waiting before the final check. Real waits can be interrupted
by new work or extended by scheduling. The replay never slept.

### Scope and reproduction

Thirteen new tests and the existing isolated energy test pass.
The comparison does not start the full service. A running monitor
can retain earlier sweep, startup, and checkpoint deadlines until the
corresponding work runs. Only scheduled process and browser checks
received earlier deadlines in this change. Missing or ambiguous supply
scope can still prevent a definite distinction between a battery and
a peripheral. No power mode certifies actual remaining charge or
measurement quality. The files were small related notes. No per-file
timing claim extends to real signatures, real activity patterns, a
larger library, or another distribution.

Use an unprivileged account in a trusted checkout. The replay accepts
`--source` pointing to a private copy of a revision's HearthAV Python
directory. Run the same frozen script against the two copies in the
order above to reconstruct the comparison. The rows add
`process_order` and `revision` to each process's JSON object.

```sh
python3 -IBS -W error::ResourceWarning HearthAV/test_adaptive.py Profiles.test_energy
python3 -IBS -W error::ResourceWarning HearthAV/test_energy.py
python3 -IBS -W error::ResourceWarning research/benchmarks/hearth_energy.py --source HearthAV
```
