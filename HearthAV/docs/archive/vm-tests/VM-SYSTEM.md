# System execution checks and full independent verification

**16 December 2026 · Linux x86-64 · Unreleased sources**

Six fresh guests ran the [system gate](../../../confinement/exec-gate/README.md) on the ordinary executable mount containing `/home`. All six checked that BPF was absent from the active LSM list. No supervisor for the user session, separate Downloads filesystem or bind mount was involved. Five also included the [CPython site integration](../../../confinement/python-policy/SYSTEM.md). The native-only guest tested the service without an interpreter change.

**Twenty full independent verifications and automatic moves finished within 234 ms of file close** once both full engines were ready. The median upper bound was 115 ms. Starting an independent full engine on demand for a separate file took **8.755 seconds** through completion. The one-second goal remains unmet for that path.

## Direct execution across accounts

Each boot tried twenty immediate direct launches per ordinary user under two separate UIDs. The [placement test](../../../tests/vm/system_gate.py) tried each file first in a newly created directory or immediately after moving in a populated private tree. There was no wait for a new watch or scan. Outside programs ran with the expected return values. The desktop monitor was still stopped.

| Operation | Checks across the six boots | Observed result |
| --- | ---: | --- |
| Native first launch | 240 | All denied with EPERM, maximum 0.575 ms |
| Native control read | 240 | All read the expected bytes |
| Ordinary Python, extensionless and .py scripts | 200 | All blocked before output |
| Isolated Python through a symlink and explicit import | 20 | All blocked before output |
| Python source as data | 200 | All read the expected bytes |

The slowest of the 220 timed Python attempts took 36.993 ms, including process creation and interpreter startup. The guest used the distribution interpreter by name, absolute path and versioned command. The site tests also checked ordinary standard input, unaffected imports after redirecting Downloads, and the known absence of coverage with site processing disabled.

The policy-only guest then replaced the entire Downloads directory. Eight concurrent workers made 128 direct or symlinked attempts inside and 128 launches outside. All 256 received the expected result. The service reported 168 total denials, zero unknown paths and zero queue overflows. It refused a restart with a nested mount in the second account's Downloads. All six guests verified unchanged service PID during normal testing, no permitted, effective, ambient or inheritable capabilities after setup, active seccomp, and a successful direct launch after stopping the service.

[Fanotify permission events](https://man7.org/linux/man-pages/man2/fanotify_mark.2.html) cover actual execution opens on one marked mount. A stopped listener, unreadable descriptor name, different mount, concurrent rename or different path can leave a gap. The service can delay unrelated launches on the same mount. The CPython option depends on normal [site initialization](https://docs.python.org/3.10/library/site.html). It can miss early code or alternate interpreters. Explicit shell interpretation remains outside coverage. Account-wide scanning and quarantine were tested only for the single enrolled desktop user.

## Full independent quarantine

The [managed workload](../../../tests/vm/quarantine.py) required two distinct persistent native engine processes with no narrow-mode flags. It verified their parent processes and identities, including the warm responder running under the enrolled account. Each trial published a new non-executable fixture and required an exact primary rule and digest, independent verification, a claimed response, the expected committed actions, unchanged inode and content, private vault permissions, a valid proof and disappearance of the original path. No response authority derives from a wakeup or anomaly score.

Each row uses the same five distinct harmless fixtures, in order. Two are whitespace variants of EICAR, two are DEFLATE-compressed ZIPs containing different variants, and the fifth is a nested ZIP. The workload requires the full `Eicar-Signature` verdict and rejects fixtures with either an eligible exact hash or a supported literal rule on the tested definitions. Neither archive test executes any content.

| Boot | Relay launch to readiness | Detection to completed response, upper bounds in ms | File close to observed completion, upper bounds in ms |
| --- | ---: | --- | --- |
| Native gate only | 10.048 s | 127, 106, 105, 102, 101 | 127, 106, 109, 106, 106 |
| With Python A | 10.049 s | 151, 120, 112, 216, 99 | 151, 120, 112, 221, 103 |
| With Python B, minimal standard library | 10.149 s | 145, 116, 114, 234, 118 | 149, 116, 114, 234, 118 |
| With Python C | 10.052 s | 133, 222, 34, 61, 38 | 133, 222, 38, 61, 38 |

The primary engine was already ready when the timer for relay startup began. An opted-in [full verifier](../design-notes/WARM-RESPONSE.md) can now load during the ten-second login grace interval. Readiness required the relay's watch, independent worker heartbeat and verified monitor and guard. The guest checked the full database version, workload signatures and process continuity. Startup, low memory, busy storage or an update can delay coverage.

Consecutive SQLite observations bound the commit times. The close timer starts immediately before closing the flushed file. Both upper bounds round up. The host assertion checks each positive case against one second. Separate subsequent checks confirmed the independent guard checkpoint, group-writable refusal, opt-out, worker exit, restoration of the first file and an alert-only match. These follow-up checks are outside the timings.

### Cold control

A fifth scanning guest omitted standard-library bytecode and dropped guest page caches once after primary readiness. It used a fresh responder and native engine per file. The five eligible [literal-pattern](../design-notes/DAILY-PATTERN.md) variants completed within 653, 648, 643, 641 and 653 ms of close. A separate forced full load took 8,677–8,687 ms after detection and at most 8,755 ms from close. The two engines use the same ClamAV implementation and definitions and can share detection gaps. The small samples do not establish a latency guarantee.

## Signature-independent review

While automatic quarantine was enabled, each full-only guest received a synthetic compact collection and a broader backup control. Both had random archive comments for new digests. The [archive detector](../design-notes/ARCHIVE-STORES.md) checks corroborating metadata across independent categories without extracting contents or retaining member names. The four concentrated collections produced one digest-bound advisory each, observed within 5–6 ms of publication. The four controls produced none during the observation period. Both files remained unchanged in every guest. No review authorized automatic action.

These are synthetic checks of a new signal. A deliberate concentrated backup can trigger it. Other layouts and renamed entries can evade it. It does not establish theft, malware, AI authorship or detection rates on unfamiliar attacks.

## Reproduce

Use the [managed VM prerequisites](VM-MANAGED.md#reproduce) and matching system Python 3.10 development files. The [harness](../../../tests/vm/check-managed.py) builds an unsigned temporary package, extracts it into each guest and discards each disk. Use a normal account with KVM access and supply extra QEMU and header paths where needed.

~~~sh
python3 -IB check-source.py --session --system-gate
system_guest() {
    python3 -IB vm/check-managed.py --kernel /path/to/vmlinuz --kvm --system-gate "$@"
}
system_guest --python-site --race-only
system_guest --full-only --system-bytecode --require-close
system_guest --python-site --full-only --system-bytecode --require-close
system_guest --python-site --full-only --require-close
system_guest --python-site --full-only --system-bytecode --require-close
system_guest --python-site --cold --pattern --drop-cache --full-control --require-close
~~~

The system was Ubuntu Linux 6.8.0-149-generic, systemd 249.11, ext4, two virtual CPUs, 6 GiB RAM, ClamAV 1.5.5, daily 28213, 3,628,208 signatures and Landlock ABI 4. The test packages had SHA-256 values `4b434e5d23ec798dfd5eb581ac790993dea88c491ec9b9b55b771456ab0a5219` for the native-only edition and `bc74a4fce43c174d39ab50f3cb67d8269435f6d892bc2b70a6039ef66c7f6fbd` for the edition including the site files.

All guests used KVM snapshots without networking or host shares. Some ran concurrently. A headless notification substitute returned success and offline FreshClam checks could not update. The guest service was started explicitly. No graphical login, boot ordering under real desktop load, package upgrade, sustained overload, host installation or other filesystem was tested.
