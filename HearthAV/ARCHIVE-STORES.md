# Reviewing concentrated collections of private-store names

A previously unseen archive can deserve attention even when its digest and contents have no known malware signature. A small ZIP containing names normally associated with several kinds of private authentication data is one example. MITRE describes [local data staging](https://attack.mitre.org/techniques/T1074/001/) and [archiving collected data](https://attack.mitre.org/techniques/T1560/) as possible steps before transfer. Seeing a collection alone establishes neither intent nor transfer.

**The finding is a review only.** A deliberate backup or migration can trigger it. Check whether you expected that archive and trust its destination. The rule never requests isolation or a process pause. It supplies no signature verdict and cannot confirm a previous one. A separate signature match still follows the existing verification and consent requirements.

## Evidence

[The check](inspection.py) compares names in the ZIP directory and the corresponding local file headers. Names are case-sensitive. It counts nonempty entries associated with these five distinct types of authentication material.

| Family | Evidence in one ZIP |
| --- | --- |
| SSH | An [OpenSSH private-key filename](https://man.openbsd.org/ssh.1#FILES) directly inside `.ssh`. Public keys and arbitrary `id_` names do not count. |
| Browser | Both [Firefox key and login filenames](https://support.mozilla.org/en-US/kb/profiles-where-firefox-stores-user-data) in the same directory. A key database from one profile cannot corroborate a login file from another. |
| Cloud | The [default AWS credentials path](https://docs.aws.amazon.com/sdkref/latest/guide/file-location.html) ending in `.aws/credentials`. |
| Source control | Either [Git credential-store location](https://git-scm.com/docs/git-credential-store) ending in `.git-credentials` or `.config/git/credentials`. Both together count only once. |
| Package publishing | The [PyPA publishing configuration name](https://packaging.python.org/en/latest/specifications/pypirc/), which can hold an upload password. |

Let **F** count distinct families, **P** equal 1 for a paired browser profile and 0 otherwise, and **N** count all non-directory entries, including empty files. Request review only when all three conditions hold.

1. An SSH private-key name or the browser pair is present.
2. At least three families are represented.
3. `2 × (F + P) ≥ N`. The evidence accounts for at least half the files, counting at most one representative per family and one additional file for the browser pair.

These are conservative design thresholds, not estimated probabilities. Repeated copies cannot increase the evidence count. Routine mixed backups and a backup of one browser profile generally lack the concentration or diversity. A compact backup of multiple keys and stores can legitimately satisfy all three conditions. The filenames are hints and cannot establish that the files actually contain secrets.

## Scope and bounds

* The [early monitor](monitor.py) checks complete files up to 512 KiB using the bytes already read. The [normal scanner](scanner.py) checks eligible ZIPs up to 256 MiB on its existing pinned regular-file descriptor. The rule never opens member paths, extracts members, decompresses payloads, imports `zipfile` into the scanner, or sends any data elsewhere. The normal scanner and its separate ClamAV worker still perform their usual content checks and hashing.
* The detector recognizes a narrow subset of the [PKWARE ZIP format](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT), sections 4.3.7, 4.3.12 and 4.3.16. It accepts a single classic stored or deflated ZIP with 3–32 entries including directories, names up to 1,024 bytes, a central directory up to 65,536 bytes and an archive comment up to 4,096 bytes. It requires unique paths and offsets, matching local headers, and contiguous ranges. It does not authenticate CRCs, payloads or alternate names in extra fields.
* Extra reads are bounded by a 4,118-byte tail, the directory and at most 32 local headers plus names. This totals at most 103,382 extra bytes across 34 reads. Full input samples need no extra reads. An I/O failure during these reads reports `coverage.archive_directory` and the normal signature scan still runs.
* Unsupported layouts provide no evidence. Large archives, nested collections, streaming data descriptors, encrypted or split archives, ZIP64 layouts, renamed members, alternate credential locations, malformed paths and other archive formats can be missed. A file with more than twelve non-directory entries cannot satisfy the concentration threshold. A quiet result offers no assurance.
* The journal uses the existing outer file identity, fixed review message and audit ID `archive.private_stores`. The check emits no member names, metadata values or content. A stable SHA-256 lets the ordinary journal deduplicate identical early and normal findings. A detected file replacement prevents acting on the observation.

## Reproducible benign checks

From this source directory run `/usr/bin/python3 -IB test_archive_stores.py`. The suite uses synthetic filenames and inert text only. It checks all 32 combinations of families at and beyond the concentration cutoff, five files with distinct hashes, mixed backups, key and profile backups, public keys, duplicate paths, mismatched metadata, all truncations of the 692-byte fixture and 4,096 deterministic input mutations. It also checks read bounds, file replacement, deduplication, no response request and continued handling of independent signature results.

For a disposable VM, copy only the test script to the guest and generate two new files in an isolated temporary folder. The helper never reads existing stores or overwrites a file.

~~~sh
dir=$(mktemp -d)
/usr/bin/python3 -IB test_archive_stores.py --fixture "$dir/collection.zip"
/usr/bin/python3 -IB test_archive_stores.py --control "$dir/backup.zip"
~~~

Scan that folder with the matching HearthAV build. The first file should receive one `archive.private_stores` review. The second has the same four names plus sixteen ordinary text documents and should have no such finding. Neither should cause an automatic action.

On the development host with Python 3.10, the median CPU cost of checking already resident metadata was about 18 µs for the 692-byte collection and 60 µs for the 3,376-byte control over seven batches of 5,000 calls each. This excludes file access, digest computation, ClamAV, scheduling and notification latency. Synthetic tests cannot estimate detection or false-positive rates on real systems.
