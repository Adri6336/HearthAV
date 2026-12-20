# Local decoy lifecycle journal

These tests expand S6 of the [preview journal](preview-audit.md). Baseline `25a79b0`, Python 3.10.12 on Pop!_OS 22.04. All paths used disposable directories. Socket failure and port changes were simulated. File creation, replacement, cleanup and Linux inotify were real.

## Before corrections

| ID | Property under test | Result | Priority |
| --- | --- | --- | --- |
| D1 | A port fallback must preserve user edits and keep an unchanged decoy recognizable. | An edited configuration was overwritten. The refreshed configuration had a new inode while the manifest and watch retained the old one. | High |
| D2 | Cleanup and watches must respect identity as well as pathname. | A different file containing an identical copy was removed during cleanup. A replacement for a retired credential was watched. The startup and cleanup code also unlinked sockets based on path and ownership alone. | High |
| D3 | If listener startup fails, each newly created socket must close. | With both bind operations denied, neither socket's `close` method ran. | Medium |
| D4 | Follow-up after tightening cleanup. A decoy should stay under the selected home. | A temporary `.ssh` symlink into a second disposable directory still received a new file, which the corrected cleanup could no longer safely remove. | Medium |

The existing positive control provisions three decoys in a home with Documents, preserves an existing document and removes the three untouched decoys. Recheck that behavior alongside negative controls for changes to content, identity and ownership.

## Corrections and retest

- **D1**. Validate the managed role, ownership, single link, device, inode, recorded change time when present and exact bounded contents. Update both generated endpoint references through verified file descriptors before installing watches. A simulated port conflict preserved file identity and the final configuration generated a credential-read event. Startup itself produced no event.
- **D2**. Apply the same identity and content checks before removal, using the pinned parent directory. Exclude altered entries from future provisioning and watches. Validate retired and cold records by metadata without reading private credentials. Retiring a credential alone no longer provisions decoys in an unrelated default home. Socket conflicts select a fresh name and shutdown checks the socket created in that session. Uninstall leaves unverified sockets and parent directories alone.
- **D3**. Close both listener types after bind or listen failure. If binding succeeded before failure, clean up only the recorded Unix socket. The tests also checked double-close behavior.
- **D4**. Create files relative to opened, non-symlink directories. Linked credential, cache and document directories are skipped. The separate directory was empty after retesting.

Run `python3 -IB HearthAV/test_decoy_safety.py -v`. Nine new tests passed with simulated sockets and real temporary files. Six existing statistical tests, the installation and cleanup control, and the cold-file and retired-key control also passed. The full suite's live-socket results are tracked separately in the preview journal.

These protections reduce accidental interference. They cannot arbitrate every simultaneous write or make a final name check and unlink atomic. A crash can leave stale sockets or empty private directories. Older manifests have no recorded change time. A changed decoy becomes ineligible for automatic management, so a preserved user file can reduce trap coverage.
