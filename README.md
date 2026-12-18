# HearthAV 4.1 · Unified development build

HearthAV is a Linux desktop antivirus for investigating warnings, reviewing evidence and deciding what happens next. Scans and investigations run locally.

## Choose a build

| Build | What it includes | Where to start |
| --- | --- | --- |
| Desktop `4.1.0~rc2~dev6.0` | Network profiles, reversible rule edits, managed app controls and alert explanations | [Build and test the desktop](HearthAV/README.md#rebuild-from-source) |
| Unified core `0.2.0~dev6.0` | Optional Rust daemon, kernel monitoring, dual-stack firewall and supervised jobs | [Guest tests and release blockers](HearthAV/UNIFIED.md) |
| Legacy core `0.1.0~rc1` | Separate kernel sensor, file policy and offline project sandbox | [Legacy guest guide](HearthAV/CORE.md) |
| Signed desktop `4.0.0` | Bundled archive, Debian package, native helpers and recovery tools | [Verify the release files](#signed-400-release-files) |

**The development packages are unsigned and for disposable guests only.** The 4.0.0 signature covers the original release. Use its extracted archive for installation. See the [unified assessment](HearthAV/UNIFIED.md) and [earlier audit](HearthAV/AUDIT-FOLLOWUP.md#defense-core-review).

The [managed evaluation guide](HearthAV/MANAGED.md) tracks implementation of the [defensive audit](HearthAV/DEFENSE-AUDIT.md). It covers signed releases, kernel checks for every local desktop account, restricted networking and local recovery. Installing the packages alone enables none of these. The per-user command `hearth-ctl status --require-enforcement` can pass with Balanced. Managed admission requires Strict or Lockdown and additional checks.

See [file intake](HearthAV/INTAKE.md), [local Firefox checks](HearthAV/WEB.md) and [rollout evidence](benchmarks/rollout.md) for the separate evaluation workflows.

## Novel defense core

HearthAV combines kernel monitoring, local behavior analysis and firewall controls in one desktop app. We plan extensive testing and security audits before releasing the unified build.

Use [the unified guide](HearthAV/UNIFIED.md) for the new build. **Network** keeps custom policy text collapsed and asks for administrator approval before changing rules. The next two paragraphs describe the older core, which remains available as a separate build.

Start with the [sensor](HearthAV/sensor/README.md) to review short-lived processes, credential access followed by network activity, and rapid document changes. The [file policy](HearthAV/lsm/README.md) can separately deny access to credential stores, changes to selected files and execution from Downloads. **Review grants before enabling enforcement.** Without them, ordinary desktop applications can lose access to their files.

The [offline launcher](HearthAV/sandbox/README.md) runs a selected job in a disposable project copy. Each component is opt-in. Alerts alone never freeze a job or quarantine a file. See [earlier execution gates](HearthAV/CORE.md#earlier-deployments) for compatibility and fallback options.

## Desktop overview

Open **Overview** for a quick scan, **Activity** to review findings and **Investigate** to see related events. **Protection** and **Advanced** contain 14 settings.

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

## Signed 4.0.0 release files

[Verify the signed checksum list](HearthAV/VERIFY.md) with a public-key fingerprint obtained through a separate trusted channel. The release-specific key by itself cannot establish publisher identity.

- [Source, native helpers and installer for compatible x86-64 systems](HearthAV-linux-x86_64.tar.gz)
- [Supplementary recovery tools ISO](HearthAV-offline-tools-x86_64.iso) for a separate, trusted recovery operating system. This image cannot boot on its own.
- [Checksums](SHA256SUMS) · [Signature](SHA256SUMS.sig) · [Public key](HearthAV-release.pem)

A quiet report cannot prove the machine is clean. No real-world detection rate for unknown threats has been established. Keep independent backups, apply OS updates and investigate suspected root or firmware compromise from trusted hardware.

[GNU General Public License v2](HearthAV/LICENSE)
