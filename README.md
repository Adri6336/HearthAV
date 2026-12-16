# HearthAV

HearthAV 2.2.1 is a Linux desktop antivirus monitor. The installer configures boot-time monitoring for one account, a separate integrity service and critical desktop alerts. It combines ClamAV with file and process heuristics, startup checks, bulk-change alerts, and a GTK review window. It alerts after detection. It does not prevent execution or automatically quarantine files.

**Tested on Pop!_OS 22.04 with virtual UEFI.** Read the [test results](HearthAV/UEFI-VM-TESTS.md) and [security review](HearthAV/SECURITY.md) before installation. The guard compares kernel module listings, monitors selected privileged and boot files, and tracks changes in reported firmware state. A [separate offline verifier](HearthAV/PLATFORM.md) checks mounted Linux and EFI volumes from a trusted recovery environment.

**Offline verification needs no HearthAV installation.** The optional `--protected` mode reads versioned kernel images, System.map files, sudoers and its directory README from a separate read-only system volume. [See the recovery instructions](HearthAV/PLATFORM.md#offline-verification-from-a-trusted-recovery-environment) and [results for the six previously unreadable files](HearthAV/OFFLINE-VM-TESTS.md).

- [Read-only x86-64 recovery tools image](HearthAV-offline-tools-x86_64.iso) (supplementary, non-bootable)
- [Security review, privilege boundaries, recovery and VM test plan](HearthAV/SECURITY.md)
- [Release checksums](SHA256SUMS)
- [Installation, supported environment, and desktop controls](HearthAV/README.md)
- [Local JSON and MCP audit API](HearthAV/AUDIT.md)
- [Source and tests](HearthAV/)
- [Packaged build for compatible x86-64 Linux systems](HearthAV-linux-x86_64.tar.gz)

## Review a false positive

Select a detection in **HearthAV** and choose **Mark safe**. Check the scope before confirming. File decisions match the recorded SHA-256, path, and rule. The scanner continues checking every file. Select **Safe list** and **Undo safe** to restore alerts.

AI clients can audit detections via `hearthav mcp`. The optional `--allow-decisions` startup flag adds two tools that can change safe decisions. Enable it only for a trusted client. Generate the configuration for your own account with `hearthav audit config --allow-decisions`.

## License

[GNU General Public License v2](HearthAV/LICENSE).
