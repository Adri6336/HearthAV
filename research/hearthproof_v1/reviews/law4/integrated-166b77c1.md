# Independent Law 4 review of the three additional source comparisons

**Accept the accounting with two review flags retained.** On 31 December
2026 UTC I read the Git records at
`166b77c166b9c89f8e9294ccae443bddd0c825e3`. I adapted the earlier
`law4/accounting.py` checks in memory for these endpoints and recounted
AM-38 from each source graph.

| Source pair | AM-23 median of six maxima (ms) | Missed blocks before → after | Newly missed blocks |
| --- | ---: | --- | --- |
| `f930ee890e41` → `4201d1f56537` | 111.20 → 107.07 | 1, 2, 4, 5 → 1, 3, 6 | 3, 6 |
| `b8de75e9e249` → `56085b3675fb` | 91.37 → 56.68 | 1, 6 → 5 | 5 |
| `6041cee670ec` → `71fc4e45e758` | 82.12 → 51.44 | none → none | none |

AM-23 uses the maximum of five public cases. All 180 case records
completed without a timeout or crash. Ten runs exceeded the 100 ms target.
None exceeded the 250 ms veto. Both `S1 AM-23 lost target` flags follow
from paired blocks. All six new RV-A-05 results passed. All six earlier
archive pairs retained their hashes, including the H1 and H5a scanner flags.

Each pair had one S0 run per side and six alternating AB/BA S1 blocks.
The 6 S0 and 36 S1 bundles measured 7 and 31 of 72 metrics respectively.
I checked all 3,024 rows, including target and veto decisions on 1,158
measured rows. No measured veto failed. Source ancestry, first publication
bytes, six product pins per revision, eight instruments, collector, census,
detail and bundle hashes, sampling counts (1,000 trials and 300 tail
samples), summaries and paired deltas agreed. Host and six native helper
identities matched across records.

Only the integrated baseline missed AM-38 in all seven runs.
`ProtectSystem=strict` rose from 10/12 to 12/12 capability-holding services.
All 12 retained `NoNewPrivileges=yes`, keeping the scalar at 1.0 and the
veto passing. Both manifests omit `gate.c` from the registered C count.

Both scopes remained `EPISTEMICALLY_INCONCLUSIVE` throughout. AM-66
uncertainty was 0.40 against a 0.15 limit. All five external metrics
remained unmeasured. This check trusts local Git history and the recorded
host. I ran no live tests, rebuilds or timings. These records establish
neither field efficacy nor release readiness.
