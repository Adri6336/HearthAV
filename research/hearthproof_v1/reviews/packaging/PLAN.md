# Follow-up on optional Debian packages

31 December 2026 UTC · Registered after a failed full build and a local
prototype. The ordinary and execution-only packages built. The site-enabled
build failed at the final 12 MiB check. Its bytes were never published.

| CPython 3.10.12 probe | Bytes | Excess over 12,582,912 |
| --- | ---: | ---: |
| `6041cee6` | 12,702,044 | 119,132 |
| `71fc4e45` | 12,703,412 | 120,500 |
| Same files at XZ level 7 | 12,700,780 | 117,868 |
| Same files at XZ level 6 extreme | 12,699,432 | 116,520 |

A trial with the 44 redundant shell cache files omitted produced a
validated package of 12,273,164 bytes. The trial used the normal XZ level
and compiler. The site extension rejected 3.12 as designed. Keep its
3.10 restriction. Do not change compression, limits, worker isolation,
timeouts, required runtime sources or the authentication rules.

## Comparison

Use `71fc4e45e758499505bcd88535f0d87059df44be` as the immediate
baseline. Retain the [earlier comparisons](../../history/README.md).
Run the same historical audit on the next correction. It changes optional
packaging, so also compare the actual flat inventories and package sizes.
The audit alone cannot establish installation or launch behaviour.

* Keep all native inputs and authenticated sources. Keep the 14 scanner
  and eight immune checked caches. Verify every retained hash, the full
  worker preloads and the rejection of extra files. Confirm a previously
  valid shell cache fails the new inventory check even if its source
  is unchanged. Check ordinary, gate-only, site, session and LSM editions.
* Compare staged worker startup and inert public outputs. The existing
  startup timeout remains binding. Record any cost of using the source.
  A matching result cannot establish performance on all hardware.
* Repeat the staged check with `--audit-s1 --gtk --system-gate` and
  the source suite in separate disposable trees. Check the actual site
  policy in an isolated compatible guest. Do not activate host services.
* Require independent Law 4, Law 5 and architecture checks. The Law 5
  plan was frozen before the change with input SHA-256
  `1ce2d0dd7b96dfb96a7177d727c746bb432043bc91732d52399a80b14b9e49a6`.
  Preserve all failures, original timing data and original decisions.
