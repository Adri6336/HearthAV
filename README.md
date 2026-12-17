# HearthAV 4.0

**Development checkout.** The [audit follow-up](HearthAV/AUDIT-FOLLOWUP.md) describes changes beyond the signed 4.0.0 release, including experimental detection, faster alerting and installation limits. The bundled binaries, package and signature still belong to 4.0.0. Use the [isolated source check](HearthAV/check-source.py) to evaluate the updated code.

A new [system service](HearthAV/exec-gate/README.md) can intercept direct launches from ordinary home Downloads folders across accounts without BPF LSM or a supervised session. A separate [CPython option](HearthAV/python-policy/SYSTEM.md) checks common script use. Read the [disposable VM results](HearthAV/VM-SYSTEM.md) for full independent verification timings and a [signature-independent archive check](HearthAV/ARCHIVE-STORES.md).

The experimental [AppArmor session](HearthAV/apparmor/README.md) blocks direct launches from Downloads without BPF LSM or a special mount. Its [Python launcher](HearthAV/python-policy/README.md) checks execution and lets tools read the same files as data. Coverage is limited to the supervised session and selected interpreter. See the [VM results](HearthAV/VM-SESSION.md) for the interception tests and cold quarantine timings.

The [separate BPF VM results](HearthAV/VM-PLAIN.md) cover ordinary `python3 script.py` and direct launches in `~/Downloads` on a normal filesystem. The optional [Linux security hooks](HearthAV/DOWNLOADS-LSM.md) require an active BPF LSM and also block legitimate interpreter reads. [Cold pattern verification](HearthAV/DAILY-PATTERN.md) extends independent quarantine to selected official ClamAV rules across files with different digests.

The [single-disk VM tests](HearthAV/VM-INTAKE.md) cover direct launches, interpreted scripts and a cold independent verifier. An administrator can use [existing storage](HearthAV/MOUNT-POLICY.md) to block direct launches even in brand-new folders. The separate [interpreter gate](HearthAV/INTERPRETERS.md) can deny script opens by selected interpreters. The [in-home service](HearthAV/VM-SHIELD.md) still has a registration window. The [warm responder](HearthAV/WARM-RESPONSE.md) keeps an independent scanner ready for opted-in users with enough memory. The [cold verifier](HearthAV/DAILY-HASH.md) accelerates a limited subset of exact SHA-256 matches. See the separate [warning](HearthAV/FAST-DETECTION.md) and [quarantine](HearthAV/RESPONSE-TIMING.md) measurements.

A Linux desktop antivirus for people who want to investigate a warning, understand the evidence and decide what happens next. Everything runs locally. Open **Overview** for a quick scan, **Activity** to review findings and **Investigate** to see related events. **Protection** and **Advanced** contain 14 settings.

![HearthAV in the Pop!_OS test guest](HearthAV/HearthAV4-overview.png)

**The default is alerts only.** Two small networks learn patterns of local file and process activity. An unusual score can prompt deeper inspection. Optional automatic quarantine and short process pauses require a fresh, independently repeated signature match on an eligible download. The separate administrator policy can block direct launches from marked Downloads directories before they run.

## What to use

| Concern | Where to start |
| --- | --- |
| An unfamiliar script, binary or browser extension | [How inspection works](HearthAV/INSPECTION.md) and [research behind the rules](HearthAV/THREAT-REVIEW.md) |
| A downloaded program could finish before the scanner sees it | [Optional kernel execution policy and folder limits](HearthAV/SHIELD.md) |
| A suspicious sequence of events | [Review queue, timeline, private text exports and seven read-only MCP tools](HearthAV/AUDIT.md) |
| A possible ransomware incident | [Rapid file-change signals](HearthAV/INSPECTION.md#rapid-changes) and [preparing disconnected backups](HearthAV/PRESERVATION.md) |
| Possible privileged compromise | [Independent integrity comparison](HearthAV/PLATFORM.md) and [full filesystem recovery scan with LUKS](HearthAV/RECOVERY.md) |
| Choosing a build | [Managed desktop installation](HearthAV/README.md) or [portable build](HearthAV/PORTABLE.md) |
| Deciding how much to trust | [Security review](HearthAV/SECURITY.md), [settings and limits](HearthAV/PROTECTION.md) and [Pop!_OS VM evidence](HearthAV/VM-4.md) |

## Review with a person or an AI

Select a finding in **Activity** and press **Ctrl+I**. In **Investigate**, select **Save .txt…**. HearthAV creates a private pair of files containing a redacted report and separate instructions for a read-only investigation. Review the files before sharing them. The desktop app sends neither file anywhere. These [example exports](HearthAV/example-report/) came from the disposable test VM.

![Reviewing three findings in the Pop!_OS guest](HearthAV/HearthAV4-investigate.png)

For a confirmed false positive, use **Mark safe**. File decisions match the recorded SHA-256, path and rule. Open **Safe list** and choose **Undo safe** to restore alerts. An AI needs a separately authorized decision session to change approvals. Approvals do not override the kernel policy.

## Release files

[Verify the signed checksum list](HearthAV/VERIFY.md) with a public-key fingerprint obtained through a separate trusted channel. The release-specific key by itself cannot establish publisher identity.

- [Source, native helpers and installer for compatible x86-64 systems](HearthAV-linux-x86_64.tar.gz)
- [Supplementary recovery tools ISO](HearthAV-offline-tools-x86_64.iso) for a separate, trusted recovery operating system. This image cannot boot on its own.
- [Checksums](SHA256SUMS) · [Signature](SHA256SUMS.sig) · [Public key](HearthAV-release.pem)

A quiet report cannot prove the machine is clean. No real-world detection rate for unknown threats has been established. Keep independent backups, apply OS updates and investigate suspected root or firmware compromise from trusted hardware.

[GNU General Public License v2](HearthAV/LICENSE)
