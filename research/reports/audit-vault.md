# Quarantine and restore journal

Baseline `25a79b0` on Pop!_OS 22.04, Python 3.10.12, unprivileged. The test file contained only the bytes `inert`. All moves and SQLite transactions ran in temporary directories. No file was executed. These experiments test failure handling, not a specific filesystem's power-loss behavior.

## Before corrections

| ID | Hypothesis and experiment | Observation | Impact |
| --- | --- | --- | --- |
| V1 | A successful permission call should leave the promised mode. Simulate a filesystem that ignores `fchmod` separately in each direction. | Isolation returned an ID for a payload still at 0750. Its committed proof then prevented a normal restore. In the other direction restore returned success at 0400 instead of 0750 and retired the proof. | High. False containment or silent loss of execute and write permissions. |
| V2 | An operation that reports a restore failure should either preserve isolation or explain the resulting location. Inject a permission denial immediately after rename and a SQLite failure when recording `restored`. | In both trials the vault listing was empty with one remaining proof. The original path existed at 0400 or 0750 respectively. Only the underlying exception reached the caller. | High. A user could reasonably believe an executable was still in quarantine. |
| V3 | Both moves should request persistence of the file and both directory entries before finalizing the audit transaction. Trace Python's `fsync` calls during an ordinary round trip. | Isolation synced the payload and quarantine side only. Restore synced only the vault root after retiring the record, omitting the file and both rename parents. | Medium. The database could report completion ahead of the filesystem's durability requests. No power loss was simulated. |

The control returned the exact bytes and mode 0750 and removed the proof. A denied operation before rename already preserves the source through the no-overwrite rename and prepared proof handling.

## Corrections and retest

- **V1**. Verify the applied mode on the open file. On isolation failure keep the prepared, inode-bound proof and report that the move occurred without confirmed protection. On restore, return an unchanged, still read-only item to the original pinned vault directory if the no-overwrite move remains possible. A concurrent replacement stays untouched.
- **V2**. Once permission changes are visible, leave the file in place if logging or persistence fails. Report that the file left quarantine and both locations need inspection. Preserve metadata and the existing proof on rollback of the database transaction. Preserve the warning even if the failure record itself cannot be written.
- **V3**. Open readable directory descriptors before the move. Request persistence of the file, destination directory and source directory before recording a successful move. Sync the state directory when preparing the local vault.

The first four regression cases failed on the baseline. The corrected source passed all six new cases and 65 related tests, including managed mount checks, automatic response, intake, metadata tampering and destination collision. Two follow-up cases exercise a concurrent save and failed parent synchronization in both directions. Reproduce from `HearthAV/` with a disposable home.

```sh
HOME="$(mktemp -d)" python3 -B -m unittest test_vault_safety test_mountpolicy test_response test_intake test_security.Activity.test_vault_tamper tests.Case.test_quarantine
```

These changes do not make a filesystem move atomic with SQLite. After an interrupted restore, the original file can already be present with its permissions restored. Keep it closed and compare the two locations, the original digest and the retained metadata. A successful initial permission check does not prevent another process from changing the same file later. The checks require readable parent directories and working directory synchronization.
