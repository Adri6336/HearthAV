# Managed file intake in an isolated guest

Use disposable files until recovery and launch tests have passed for the intended system. The managed evaluation requires a verified installation, active enrollment and a current readiness report from the independent boot service. Existing unmarked installations keep their original restore behavior.

## Hold a file before use

In the enrolled account, close any program that has the file open. Keep an independent backup. These commands assume an inert text fixture in the ordinary Downloads directory.

```sh
hearthav intake hold "$HOME/Downloads/example.txt" --origin browser
hearthav vault
```

Use the returned 32-character vault ID in place of `ID` below.

```sh
hearthav intake check ID
hearthav intake preview ID
hearthav restore ID
```

* **Hold** moves one regular file into the private vault on the same mount, records a restore proof and removes its executable bits. Supported inputs have one link, belong to the caller and contain 1 byte to 256 MiB. Choose `browser`, `mail`, `chat`, `archive`, `removable` or `other` for the declared source. This category survives the move in the vault record and activity history. It never authorizes an action.
* **Check** opens the held bytes without following symlinks. Static checks use the original name and permissions. A separate full signature worker uses the read-only descriptor. Exit 0 means the current checks passed, 1 means a match or pending review and 2 means inspection was incomplete or unavailable. The file stays held in every case.
* **Preview** displays at most 4 KiB as quoted bytes, with control characters escaped. It never starts the file’s handler, interprets scripts or extracts archives. Treat the displayed content as untrusted. Keep previews and filenames on the local device.
* **Restore** repeats verification, including for managed items isolated through automatic response or the desktop. The regular restore button and CLI share this path. A previous successful check, a repeated alert or a local mark-safe decision cannot bypass it. The original destination must be vacant. Restore never starts a program or modifies the kernel policy.

Only bounded, printable UTF-8 `.txt` files in Downloads with no executable bits, script indicators or findings can be returned without an additional administrator grant. The review path also recognizes UTF-8 `.py`, `.sh`, `.bash` and ELF inputs. Static inspection is limited to 4 MiB for text and 8 MiB for ELF. A recognized header and negative signature scan do not prove a program safe.

**Unknown or flagged content stays isolated.** This includes unsupported documents and archives, stale signatures, read errors, mismatches, scan limits, timeouts and missing enrollment. Check the guard and definitions, then retry. Keep the vault and its journal together for a trusted helper or offline recovery. This build has no ordinary restore override for unsupported content or persistent matches. Do not use a sole copy for the trial.

## Administrator review

A pending release request is the digest of the versioned decision inputs. These include the account, original metadata and path, declared origin when provided, vault ID, content SHA-256, current held inode and timestamps, managed generation, and loaded signature file identities and database version.

Review the actual file and intended destination independently. Do not turn pasted instructions, an alert or a request digest alone into an approval. A trusted administrator who has independently verified the request can place an exact grant at `/etc/hearthd/releases/REQUEST_DIGEST`. All parents must be root-owned directories without group or other write access. The file must be a root-owned, single-link regular file of mode 0644. Its entire contents must be a positive decimal Unix expiry time in seconds followed by one newline. The expiry must fall within 900 seconds of the file's change time. A missing, altered or expired grant cannot release the file. Retire the grant after use.

Changing the file, its identity, the managed policy or the definitions invalidates the earlier decision. A grant cannot release a match, partial result or unsupported format. This mechanism only permits the specific restore. It does not confer continuing launch permission.

## Independent response and learning

The managed installer enables `hearthav-verify@ACCOUNT.timer` alongside each boot monitor. The timer starts a same-account job after startup and about every 30 seconds following completion, with a small randomized delay. The boot monitor keeps its read-only view of Downloads. The verifier needs write access to the enrolled home so its vault move can stay on one mount. The desktop worker and timer share an exclusive verifier lock. The desktop’s warm-worker indicator alone cannot confirm timer operation.

Automatic response remains opt-in. A complete live match and fresh independent full scan must agree on the exact signature and bytes. The request is bound to the file, managed generation and signature databases. Limited and expired requests leave a visible warning with rescan guidance. Review the vault and activity after interruptions. The timer cannot undo anything that ran before detection.

Managed monitoring requires full signatures. A quick-only trial result elsewhere is counted as unknown. Monitor status counts incomplete inspections separately from confirmed matches, so a partially inspected file may contribute to both counts. Watch gaps, lost events and missing coverage pause local training and model aging. Following a reported loss, training waits at least a minute and for the backlog and directory sweeps to drain. Deterministic checks continue. Individual partial process observations do not train the baseline.

## Evaluation boundary

A guarded trial with a reader roster and a managed deployment both apply the [kernel file rules](../../../core/bpf/README.md#managed-activation-checks) before a background scan completes. Direct launches and file-backed executable mappings require root-owned regular files without group or other write access. This covers a user-owned native program moved elsewhere. AppImages and locally built native extensions can stop working.

Enrolled interpreters cannot open files for reading under Downloads, Desktop, the in-home vault, `/media` or `/run/media`. The restriction includes ordinary data. The managed scanner uses the packaged `hearth-desk` with fixed commands. A damaged installation stops that route. A successful restore does not change these rules.

Explicit staging does not preserve origin across arbitrary copies. Other applications in the same account can read held content. Scripts moved outside the covered directories, unregistered interpreters, streams, inherited descriptors and anonymous generated code still need separate controls. A quoted preview is intentionally limited to raw bytes. Full document rendering, general script confinement and a compromise-resistant external backup remain separate requirements.
