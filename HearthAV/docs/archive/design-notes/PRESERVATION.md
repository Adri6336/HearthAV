# Keep an offline copy of Documents

**Prepare a backup while the machine is trustworthy.** If you suspect an active incident, keep earlier backup media disconnected. A running attacker can change any connected copy your user can write. Use a separate trusted device for incident recovery. [CISA’s ransomware guidance](https://www.cisa.gov/sites/default/files/2025-03/StopRansomware-Guide%20508.pdf#page=5) recommends offline backups and regular recovery testing.

## Make a new copy

1. Close applications that are writing documents. Connect a trusted removable drive. Prefer a drive encrypted separately from this computer. Use your operating system to unlock and mount it. HearthAV does not encrypt the copy.
2. On the drive, choose an existing private directory that belongs to your account and has mode `0700`. Linux permissions, directory sync and standard procfs are required. Paths must be absolute and contain no symlinks or parent traversal. Ancestors must belong to root or your account and prevent other writers, with an exception for sticky shared parents. Choose a fresh, empty private destination for your first run.
3. As the desktop user, substitute your own path in the following command.

~~~sh
hearthav preserve /media/alex/External/Private
~~~

The command creates a new `HearthAV-<UTC timestamp>-<random>` directory containing `Documents/` and `manifest.jsonl`. It reads back the copy and verifies its inventory. Earlier snapshots are never selected for updates or deletion. No background task is installed.

- **Success** requires exit code 0 with both `complete` and `verified` true. Save the returned `manifest_sha256` and snapshot name in a separate trusted place, such as a written record. Safely eject the drive and physically disconnect it. Rotate more than one drive so one copy can remain offline.
- **Incomplete** runs return 2. Read `gaps` and `first_gaps` or the error. A result can be verified yet incomplete when the copied subset is internally consistent. Empty inventories never qualify as successful. A write error, disk removal, interruption or verification failure can leave a partial directory. Keep the previous good backup. Retry to a new snapshot after resolving the problem.
- **Privacy** matters. The data and filenames are stored in plaintext within the mounted filesystem. Output can contain document paths, including sensitive names. Keep these results local. Do not share the manifest or raw output with a remote assistant.

## Verify and recover

On a trusted computer with the same numeric file owner and verified HearthAV software, replace both placeholders. Use the full 64-character SHA-256 you saved separately when making this particular snapshot.

~~~sh
hearthav preserve --verify SAVED_MANIFEST_SHA256 /media/alex/External/Private/HearthAV-SNAPSHOT
~~~

Verification requires no access to the original Documents directory. It walks the actual backup tree again, checks types and permissions, hashes every copied regular file and compares the entire regenerated inventory to the externally recorded digest. A missing, extra or changed entry fails verification. The verifier never uses a path from the manifest to open or restore a file. An independently recorded digest helps detect changes to both files and manifest. A digest saved only alongside the data provides limited assurance.

To recover, use a known-good system and mount the backup read-only if possible. Choose a verified copy from before the incident. Scan it with up-to-date protection. Keep the backup and incident evidence intact. Inspect documents before opening them, leave macros disabled and do not run recovered programs.

### Practice a restore in the development build

On the clean device, choose an existing private directory with mode 0700 on a different filesystem from the snapshot. Use a location outside live Documents, startup folders and cloud sync. Supply the independently recorded digest. Use the dev6.1 sources for this command.

~~~sh
hearthav preserve --recover-copy SAVED_MANIFEST_SHA256 /home/alex/PrivateReview /media/alex/External/Private/HearthAV-SNAPSHOT
~~~

The command verifies a complete snapshot before writing, creates a unique `HearthAV-Review-*` folder and copies its contents with executable bits removed. It rebuilds the manifest and reads every copied file back against the original digest. A successful result includes the new `review` path, exit code 0 and both `verified` and `complete` set to true. The operation never merges with live documents or opens a document in its application. Any failure can leave an incomplete review folder. Set it aside and repeat with a fresh copy. A matching digest cannot determine whether the original contained harmful content.

## Scope and limits

- HearthAV reads the Documents setting in the account’s XDG user directory configuration, which must be owned by the user and deny group and other writes. If absent, it uses `~/Documents`. The folder must be a non-hidden directory beneath that account’s home. An ambiguous setting, a symbolic link or a redirect outside home stops the copy. Hidden files under this tree are included. Other directories, application state, backups of system files and recovery of already encrypted content are outside this feature.
- This is an independent file copy. The program saves regular file bytes and the directory layout with private permissions of `0600` for files and `0700` for directories. It does not preserve original timestamps, executable bits, ACLs, extended attributes, sparse layout, link semantics or ownership metadata. It does not compress or execute files.
- The destination must be on a different filesystem from the home and source directories. Device numbers and available filesystem IDs cannot prove that a drive is external, on different physical hardware, encrypted, trustworthy or disconnected afterward. An additional partition on the same drive is a poor backup.
- Source and backup entries are pinned and checked using Linux [O_PATH](https://man7.org/linux/man-pages/man2/open.2.html) and [mount IDs](https://man7.org/linux/man-pages/man5/proc_pid_fdinfo.5.html). Nested mounts, symlinks, hard-linked files, special files, foreign owners and inaccessible entries cause gaps. Only the pinned regular file itself is read. These checks cannot protect against a malicious device, compromised kernel or attacker who controls your account.
- The limits are 50,000 entries, 40 levels, 2,048 bytes per relative path, 1 GiB per file, 16 GiB total and a 32 MiB manifest. Copying checks available space and reserves a margin for metadata. The first 24 gaps are included. The manifest is ASCII JSON Lines with a summary and sorted relative paths, types, byte counts and SHA-256 hashes. Treat its text as untrusted.
- The source is read over time. Changes observed during access trigger a warning. A change after a particular file was copied can go unnoticed. This feature makes no atomic, point-in-time guarantee. Verification can confirm copied bytes while those bytes already contain corruption or malware.

## Testing

Run `/usr/bin/python3 -IB test_preservation.py` in the source directory. The tests use synthetic temporary files. They cover independent verification, two distinct copies, file permissions, same-device rejection, link and mount refusals, owner policy, changing source data, size limits, missing coverage, manifest replacement, unexpected content, recovery readback and CLI exit codes. The round-trip fixtures simulate the separate filesystem and trusted ancestors. Those rejection policies have dedicated tests. The [admission guest](../../../tests/vm/check-admission.py) separately exercises recovery from a read-only tmpfs to ext4 while preserving a newer document.
