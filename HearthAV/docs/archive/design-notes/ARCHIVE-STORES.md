# Reviewing archive filenames

A collection of filenames associated with account data can deserve a second look. A deliberate backup can trigger a review. The names alone cannot establish what the files contain, why they were collected or whether anyone transferred them.

**A name review authorizes no automatic response.** A signature match can appear separately. The background scanner withholds automatic action when a check fails or reaches a coverage limit. Keep the file closed until you understand the findings.

## Reading the result

| Journal ID | Meaning |
| --- | --- |
| `archive.private_stores` | The [ZIP inventory](../../../src/scanning/inspection.py) corroborated several types of private-store names using the directory and local headers. |
| `probe.archive_names` | The [HearthProbe container reader](../../../src/scanning/hearthprobe_containers.py) found names associated with several types of credentials or settings. This broader hint also applies to other archive formats. |
| `coverage.archive_directory` | The strict ZIP metadata check could not finish. The broader reader may still report evidence from a complete buffer. |
| `coverage.archive_locked` | The extended offline inventory checked names but encountered encrypted contents. |
| `coverage.probe` | A parser or resource limit left content unexamined. This includes sampled archives and inconsistent member data. |

The scanner records the outer file and a fixed alert message. These alerts contain no member names. An early and a full scan of the same unchanged file can share one review when their path, rule and digest agree. The strict inventory takes precedence over a broad name hint for the same archive. Existing approvals retain their original scope. A file previously described as a ZIP may prompt a new review when only the broader rule applies.

## Verified ZIP inventory

The rule counts nonempty file entries. Names are case-sensitive. It requires at least three of these five families, including SSH or a paired browser profile. Extra documents do not cancel the review. Repeated copies of one type count only once.

| Family | Evidence |
| --- | --- |
| SSH | A recognized [OpenSSH private-key name](https://man.openbsd.org/ssh.1#FILES) directly inside `.ssh`. Public key names do not qualify. |
| Browser | Both [Firefox key and login filenames](https://support.mozilla.org/en-US/kb/profiles-where-firefox-stores-user-data) in the same directory. |
| Cloud | A path ending in [`.aws/credentials`](https://docs.aws.amazon.com/sdkref/latest/guide/file-location.html). |
| Source control | Either [Git credential-store location](https://git-scm.com/docs/git-credential-store) ending in `.git-credentials` or `.config/git/credentials`. |
| Package publishing | A [`.pypirc`](https://packaging.python.org/en/latest/specifications/pypirc/) file. |

The [early monitor](../../../src/monitoring/monitor.py) checks complete inputs up to 512 KiB. The [normal scanner](../../../src/scanning/scanner.py) can read ZIP metadata from its pinned regular file up to 256 MiB. The inventory reads no member payloads. It checks one classic stored or deflated ZIP. If the entire file fits in the 512 KiB sample, the inventory checks up to 64 entries, including directories, without more file reads. Larger files keep a 32-entry budget. Both cases allow names up to 1,024 bytes, a directory up to 65,536 bytes and a comment up to 4,096 bytes. Files such as presentations can exceed these limits. A directory gap means this check was incomplete even when the signature scan finished. A verified empty ZIP is valid. Entries need unique paths and offsets, matching headers and contiguous ranges. The desktop check reads at most a 4,118-byte tail, the directory and 32 local headers plus names beyond its initial sample. This permits at most 103,382 extra bytes across 34 reads. Extended offline mode allows 8,192 entries and a 512 KiB directory, with additional support for data descriptors and some encrypted entries.

## Broader inspection

For a complete sample with 33–64 entries, the scanner keeps the independent content check even after an inventory review. A verified name review replaces only the corresponding broad name hint. Separate content reviews, signature hits and inspection limits remain visible.

HearthProbe can review ZIP, TAR, ar and CPIO member names. Its broader rule recognizes more filenames, including account configuration names, and uses a three-family threshold without the strict SSH or browser requirement. A partial directory can still contain useful names. A broad hint can therefore coexist with a coverage limit. The result is advisory.

The separate container reader checks bounded content in memory. Where available it compares ZIP sizes and CRCs and checks TAR header sums. These are consistency checks. They do not authenticate files or prove safety. A large archive, an unsupported layout or a clipped member can prompt an incomplete scan. The [inspection guide](../../guides/INSPECTION.md) describes additional budgets and the independent ClamAV worker.

## Reproduce the checks

From the HearthAV directory run `python3 -B -m unittest test_archive_stores test_scanner_contract` as an ordinary user. These suites use only inert labels for archive controls. They cover all 32 combinations of the five inventory families, mixed backups, empty placeholders, mismatched metadata, interrupted inputs, bounded reads and response suppression.

For a disposable test guest, copy `test_archive_stores.py` and generate two new ZIP files.

```sh
dir=$(mktemp -d)
python3 -IBS test_archive_stores.py --fixture "$dir/collection.zip"
python3 -IBS test_archive_stores.py --control "$dir/backup.zip"
```

The four-label collection should prompt one `archive.private_stores` review. The 20-entry control has one browser family and 18 ordinary filenames. It should prompt no review. Neither should cause an automatic action. The unit tests separately check that adding 16 ordinary documents to the four-label positive collection still prompts review.
