# HearthAV 3.0

Local Linux antivirus with ClamAV, a desktop monitor, integrity checks and an offline verifier. Open **Overview** to scan a download or check protection. Use **Activity** for evidence, quarantine, restore and safe decisions. **Protection** and **Advanced** expose 13 settings.

![HearthAV running in the disposable Pop!_OS test desktop](HearthAV/HearthAV-overview.png)

**Defaults are alert-only.** Two small local neural networks learn typical file and process observations. A novelty score can trigger review and further inspection. Only a rechecked, eligible signature detection can qualify for optional automatic quarantine or a brief process pause. There is no guarantee of blocking execution or detecting a previously unknown threat.

- [Start here and choose a Linux build](HearthAV/README.md) · [Portable build guide](HearthAV/PORTABLE.md)
- [How learning and automatic responses work](HearthAV/PROTECTION.md) · [Threat research](HearthAV/THREAT-REVIEW.md)
- [Pop!_OS VM results and Debian runtime checks](HearthAV/VM-3.md) · [Security boundaries](HearthAV/SECURITY.md)
- [Local JSON and MCP audit API](HearthAV/AUDIT.md) · [Offline verification](HearthAV/PLATFORM.md)

## Release files

[Verify the detached signature](HearthAV/VERIFY.md) using a public-key fingerprint from a separate trusted channel before running the release. The key is specific to this release. Do not assume a key downloaded with the archive is authenticated.

- [Source, native workers and installer for compatible x86-64 systems](HearthAV-linux-x86_64.tar.gz)
- [Read-only recovery tools image](HearthAV-offline-tools-x86_64.iso) for an independent recovery OS. This supplementary ISO is non-bootable.
- [Checksums](SHA256SUMS) · [Signature](SHA256SUMS.sig) · [Public key](HearthAV-release.pem)

## Review a false positive

Select a detection in **HearthAV** and choose **Mark safe**. Check the scope before confirming. File decisions match the recorded SHA-256, path, and rule. The scanner continues checking every file. Select **Safe list** and **Undo safe** to restore alerts.

AI clients can audit detections via `hearthav mcp`. The optional `--allow-decisions` startup flag adds two tools that can change safe decisions. Enable it only for a trusted client. Generate the configuration for your own account with `hearthav audit config --allow-decisions`.

## License

[GNU General Public License v2](HearthAV/LICENSE).
