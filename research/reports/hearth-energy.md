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
