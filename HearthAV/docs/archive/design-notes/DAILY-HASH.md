# Independent cold verification of exact file hashes

A small subset of confirmed downloads can be checked quickly even when the [warm responder](WARM-RESPONSE.md) is unavailable. The managed desktop relay must already have a fresh, unsuppressed signature finding from the full scanner. This path is limited to automatic quarantine with process pausing disabled. The [ordinary restrictions](../../guides/PROTECTION.md#when-hearthav-can-act), including independent evidence checks and renewed authorization inside the vault transaction, still apply.

The [pattern verifier](DAILY-PATTERN.md) can handle selected official rules after a missed exact lookup. Both checks require full independent agreement with the original file digest and rule. See the [new VM results](../vm-tests/VM-PLAIN.md).

## Scope

The fast check requires an exact [whole-file SHA-256 signature](https://docs.clamav.net/manual/Signatures/HashSignatures.html), byte count and rule name from the installed official `daily.hsb` table. In daily version 28213 only **118 of 54,706** HSB entries had a 64-digit digest and an explicit size. One covered the harmless [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/). Eligibility depends on current definitions. No test signature is built into the verifier.

This second scan is deliberately narrow. It does not load the main or bytecode archives or inspect nested files. The full initial scan remains essential. A miss gives no assurance that a file is safe. A changed file, unsupported signature, unavailable daily archive, unsupported runtime or failed independent scan can require a full on-demand rescan. A failed authorization prevents the action. Cold loading of a full database can take many seconds. This optimization provides no new detection of unknown threats.

## How verification works

1. [The supervisor](../../../src/scanning/scanner.py) accepts exactly one of `/var/lib/clamav/daily.cld` and `/var/lib/clamav/daily.cvd`. A gzip stream is read forward with a 512 MiB expanded limit. Only the internal manifest and requested signature table are retained from the simple tar format. It checks the owners and permissions of the file and its ancestors, rejects symbolic links and multiple hard links, and bounds archive size, member count and read lengths. It extracts nothing to disk. It compares the HSB member with the digest in the internal manifest. This initial lookup is a scheduling hint only.
2. A fresh [native worker](../../../native/scanner/engine.c) loads that fixed archive through libclamav with `CL_DB_OFFICIAL_ONLY`. The [signature-load callback](https://github.com/Cisco-Talos/clamav/blob/clamav-1.5.5/libclamav/clamav.h#L1104-L1125) keeps official HSB and daily false-positive hash entries. The library handles its own ignore rules. For a CLD, libclamav [checks the signature on the internal information file](https://github.com/Cisco-Talos/clamav/blob/clamav-1.5.5/libclamav/readdb.c#L2407-L2514), [compares header metadata](https://github.com/Cisco-Talos/clamav/blob/clamav-1.5.5/libclamav/cvd.c#L547-L582) and [checks consumed member lengths and SHA-256 digests](https://github.com/Cisco-Talos/clamav/blob/clamav-1.5.5/libclamav/cvd.c#L218-L254). The worker never loads a generated signature or a user-supplied database path.
3. The worker installs the same Landlock and system-call restrictions as the full engine before accepting a scan descriptor. It has a distinct startup reply and disables recursive parsing for this raw-file check. The supervisor checks the reported database version, time, engine feature level and file metadata. The implementation accepts ClamAV 1.5.x for this mode.
4. A strong libclamav verdict must match a unique SHA-256 entry for the independently hashed, stable descriptor, including the exact length and name. Wildcard sizes, MD5, SHA-1, ambiguous rows, unsupported version ranges, heuristics and potentially unwanted applications cannot qualify. [The responder](../../../src/monitoring/response.py) also compares the full rule and digest with the recorded event and rechecks the database and authorization before acting.

## Using the on-demand path

With automatic quarantine enabled, the relay normally tries to keep a full engine ready when memory permits. A pending request without a warm worker can use the cold path. If a full engine is already starting, a request may wait for it. The eligible cold path runs only after the full primary monitor is available. Fresh startup of the entire AV still costs seconds.

To prefer on-demand jobs, add a user service override using `systemctl --user edit hearthav-notify.service` in the enrolled graphical session. Preserve any existing customizations after reviewing them. Use the following service section and restart the relay with `systemctl --user restart hearthav-notify.service` after outstanding actions finish. This temporarily interrupts the relay and restarts its ten-second login grace period.

~~~ini
[Service]
ExecStart=
ExecStart=/usr/bin/python3 -I -B -S /usr/lib/hearthav/notify.py --on-demand
~~~

This choice disables speculative loading. It does not authorize automatic actions. Remove just those override lines and restart to return to normal preloading. Using this mode for all alerts can slow containment when only a full scan can confirm a detection. See the [guest timing bounds](../vm-tests/VM-INTAKE.md).

## Measurement and reproduction

On 16 December 2026, five trials with ClamAV 1.5.5, daily 28213 and Landlock ABI 10 took **336.10–349.60 ms**, median **339.64 ms**. Each trial started a new sandboxed worker, scanned an inert EICAR fixture and a clean control, checked the result and closed the worker. The Linux file cache was left intact. The test namespace mapped system owners to UID 65534, so the harness substituted that expected owner only for this test. Package verification, desktop scheduling, the initial detection, queue processing and the quarantine move fall outside these measurements. See [response timing](RESPONSE-TIMING.md) for the wider workflow.

Run `python3 -IB test_daily_hash.py` from this directory for synthetic metadata, identity and protocol checks. With a freshly built worker and eligible system definitions, `python3 -IB test_daily_hash.py --live` performs five fresh-process trials on temporary non-executable fixtures. It makes no response requests. The live check expects the installed daily database to include the exact official EICAR entry.
