# Independent cold verification of file patterns

An official pattern can recognize the same sequence of bytes in files with different SHA-256 digests. This lets some additional downloads use an independent on-demand verifier when the [warm engine](WARM-RESPONSE.md) is unavailable. Each file still needs its own fresh strong detection, its own matching whole-file digest and [authorization for automatic quarantine](../../guides/PROTECTION.md#when-hearthav-can-act). A new digest alone supplies no evidence of danger. This check cannot identify an unknown threat without a matching known rule.

## Which patterns qualify

The [on-demand responder](../../../src/monitoring/response.py) tries the [exact daily SHA-256 verifier](DAILY-HASH.md) first. When that lookup misses it can try a limited subset of ClamAV’s [extended signatures](https://docs.clamav.net/manual/Signatures/ExtendedSignatures.html). As in the exact-hash path, this requires a managed installation, verified automatic quarantine and process pausing disabled.

* The official `daily.ndb` entry must have a unique rule name and exactly four fields. The accepted [target types](https://docs.clamav.net/appendix/FileTypes.html) are general files and Portable Executable (PE) files. The rule must allow any offset and specify one literal sequence between 32 and 4,096 bytes. Body wildcards, modifiers, version ranges and ambiguous records are ineligible.
* The original file can be at most 16 MiB. The narrow worker must report a complete, strong detection for the same rule, with exactly one observed top-level scan and no nested layer. The supervising process independently checks the literal in the raw bytes and recomputes SHA-256 over the whole stable descriptor. It consumes the expected digest and rule once per scan.
* A miss, unsupported format or inconclusive result requires full independent verification. A failed authorization prevents a move. Switching between hash and pattern engines closes the previous worker and rechecks the installation and guard. Once the full engine is needed, it handles the rest of that batch.

For daily 28213, **75 of 324** NDB records met the rule-format filter, including 66 PE-targeted and nine general rules. Other requirements can reduce eligibility further. This count cannot predict how frequently the optimization will apply in use.

## Trust boundary

The [supervisor](../../../src/scanning/scanner.py) applies the same ownership, freshness, archive bounds, signed member hash and file identity checks as for [daily hashes](DAILY-HASH.md#how-verification-works). A lookup in the NDB table only selects a verifier. The [native process](../../../native/scanner/engine.c) loads the single official daily CLD or CVD through libclamav, selects the [NDB signature family](https://github.com/Cisco-Talos/clamav/blob/clamav-1.5.5/libclamav/readdb.c#L1553-L1563) and retains daily false-positive controls. The name and original verdict are never sent to this worker. Its separate startup reply prevents confusion with the other scan modes.

Landlock and the system-call filter are active before the worker receives a read-only descriptor. Only PE parsing is enabled for this mode, so libclamav can recognize the PE target type. A [pre-scan callback](https://github.com/Cisco-Talos/clamav/blob/clamav-1.5.5/libclamav/clamav.h#L837-L848) records layer scope. A missing callback, extra scan layer or ambiguous verdict disqualifies the result. The initial full scan and the independently checked raw bytes remain essential.

## Measurements

The [installed guest measurements](../vm-tests/VM-PLAIN.md) include independent process startup, file placement, the real monitor, relay, guard and vault. The isolated measurements below time a smaller portion.

Five non-executable test files had distinct SHA-256 digests. They used the same inert test marker from the installed official `Win.Test.ClamDropMonitoring-9973652-0` record, with a different trailing label in each file. The test checks both the record and marker against pinned digests before creating the files. They have no PE header, executable sections or program entry point. No file was launched. A control with the marker removed stayed clear.

The full scanner and five fresh independent workers agreed on all five variants. None qualified for the exact-hash verifier. Times were **319.80, 309.86, 316.98, 320.51 and 313.77 ms**, with a **316.98 ms median**. Each measurement includes both preflight lookups, starting and closing the sandboxed pattern engine, and confirming the stable file. It excludes the primary scan, relay scheduling, guard verification and quarantine. These measurements used ClamAV 1.5.5, daily 28213 and Landlock ABI 10. Linux file caches remained in place. The host test namespace mapped system file owners to UID 65534, so the harness substituted the expected system owner for this test only.

Run `python3 -IB test_daily_pattern.py` and `python3 -IB test_cold_response.py` from this directory for parser, decision and fallback tests. With a rebuilt worker and the matching official test record installed, run `python3 -IB test_daily_pattern.py --live` to check the five distinct variants and the control. It creates temporary non-executable fixtures and makes no quarantine requests. A changed or absent official marker stops that test.
