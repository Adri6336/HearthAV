# Downloads enforcement without BPF LSM

**16 December 2026 · Unreleased x86-64 sources**

The [subsequent system tests](VM-SYSTEM.md) cover direct execution and ordinary site-enabled Python without a supervised session.

Six disposable guests tested the same opt-in [AppArmor session](../../../confinement/apparmor/README.md) with the [CPython 3.10 launcher](../../../confinement/python-policy/README.md). Each verified that the active kernel security modules included AppArmor and excluded BPF. Downloads shared the executable ext4 home filesystem. There was no second disk, bind mount or file watcher involved in the execution decisions.

All 20 eligible cold quarantines in this configuration completed within **962 ms of file close**. The separate full-load control took up to **13.344 seconds**. These results apply to small, sequential inputs that matched known signatures, with the primary scanner and desktop relay already running.

## First use and data access

Before starting the scanner, [the guest](../../../tests/vm/session.py) created new private directories and moved in populated directory trees. Immediately after each placement it tried a benign native program or a Python print fixture, without waiting or retrying. It then read the same bytes as ordinary data. Counts include the policy-only, three pattern, one exact-hash and one warm boot.

| Check | Per boot | Six boots | Result |
| --- | ---: | ---: | --- |
| Native launch | 20 | 120 | Denied with EACCES |
| Executable mapping | 20 | 120 | Denied with EACCES |
| Read-only mapping | 20 | 120 | Correct bytes |
| Python scripts with and without an extension, immediately after placement | 40 | 240 | Denied before output |
| Additional Python execution checks | 12 | 72 | Denied before output |
| Ordinary Python data reads | 67 | 402 | Correct bytes or parsed value |
| Outside launches | 6 | 36 | Expected exit or output |

The slowest timed first attempts took **0.582 ms** for native execution and **3.078 ms** for Python. This includes subprocess startup and refusal inside a running session. The session launcher itself and profile setup were outside that interval.

The additional Python controls covered a symlink, the versioned command, invocation by Bash and Dash, isolated flags, `env`, import, `-m`, redirected regular-file stdin and three initial absolute interpreter commands. The ordinary reads included Python source, native bytes, a symlink and CSV data. Separate offline tests also cover ZIP, AST parsing, sourceless bytecode, virtual environments and library paths. Startup failed before profile loading and after unloading. In a separate step on the policy-only boot, both a complain-mode profile and altered packaged policy were refused.

[AppArmor execution and mapping permissions](https://manpages.debian.org/bookworm/apparmor/apparmor.d.5.en.html) apply while the session profile governs the process. CPython uses [code-opening and audit events](https://peps.python.org/pep-0578/) to cover common Python invocation paths. **This is a voluntary guard against running downloads.** The tests do not demonstrate host-wide prevention. A different profile, an unwrapped interpreter in a child, a copy outside Downloads, a concurrent rename or code constructed from data can fall outside coverage. Bash and Dash here launched Python. They can still read shell scripts directly. The separate [BPF policy](../legacy-core/DOWNLOADS-LSM.md) intentionally blocks some ordinary reads.

## Cold automatic quarantine

The [workload](../../../tests/vm/cold.py) ran inside the supervised session, checked its label and executable and launched the real on-demand relay. Each trial required a fresh Python responder and separate native engine. Only the primary engine could be running before publication. The observer checked the verifier mode and refused reused workers or unexpected fallbacks. The [startup changes](../design-notes/COLD-START.md) remove unnecessary import work. Signature, file identity, policy, package, guard and ledger requirements remain in place.

| Guest | Detection to final response commit, upper bounds in ms | File close to observed completion, upper bounds in ms |
| --- | --- | --- |
| Pattern A, minimal | 821, 793, 788, 793, 787 | 908, 884, 875, 884, 874 |
| Pattern B, minimal | 869, 830, 843, 866, 812 | 957, 925, 936, 962, 915 |
| Pattern C, standard-library bytecode | 642, 634, 665, 642, 639 | 735, 725, 760, 737, 727 |
| Exact SHA-256, minimal | 785, 800, 724, 708, 681 | 785, 800, 724, 708, 681 |

The [observer](../../../tests/vm/quarantine.py) brackets commits using consecutive SQLite reads with 4 ms sleeps. The last column starts just before entering file close and ends after reading the final committed automatic action. It includes close itself and any delay before the next poll. Both columns round up independently. A first-poll detection can place the conservative detection start before the file was written. The logs also retain the separate interval from just after close returned. The host-side `--require-close` assertion requires both upper bounds below 1,000 ms for each positive trial.

The guest checked the original inode, bytes, permissions, vault proof, disappearance of the source and activity integrity. It also required a later independent guard checkpoint. Those post-commit checks fall outside the timing. Every group-writable control remained in place. Pattern A also forced a full independent load by enabling process pausing for a non-runnable test file. The detection-to-commit interval was 13,237–13,249 ms. It was measured separately from the eligible trials.

The five distinct pattern variants carried one official inert marker and had no exact daily SHA-256 entry. The same set was reused across boots. The [pattern verifier](../design-notes/DAILY-PATTERN.md) required an independently confirmed rule and digest. The [exact-hash tests](../design-notes/DAILY-HASH.md) repeated the harmless EICAR data under five names. The primary and independent scans share ClamAV and definitions. They can share detection gaps. Heuristics alone cannot authorize moves.

The four cold boots each dropped **guest** caches once after primary readiness. Fixture preparation can refill caches. Minimal guests omitted standard-library bytecode. Both optional builds include checked-hash application bytecode. These tests do not measure boot, fresh database loading by the primary, or cold storage before each file. Timing can vary with load and hardware.

The warm guest waited 22.84 seconds for relay and verifier readiness. Five detection-to-commit upper bounds had a median of 95 ms and a maximum of 156 ms. The guest confirmed successful restoration, worker exit, alert-only detection after opt-out and a later guard checkpoint.

## Other configurations

Two additional regression boots used the same stricter timing check and pattern fixtures. The [BPF build](VM-PLAIN.md) on a minimal image took at most 964 ms from close, with 160 denials and 160 successful reads by `cat`. The standard build with the [mount and interpreter gate](VM-INTAKE.md) and standard-library bytecode took at most 761 ms from close. These results are separate from the six session boots.

## Reproduce

Follow the [managed VM prerequisites](VM-MANAGED.md#reproduce). Use a normal account with KVM access, matching system CPython 3.10 development files, the AppArmor 3 parser, ABI 3.0 and `aa-exec`. The [harness](../../../tests/vm/check-managed.py) builds and extracts a fresh unsigned package in temporary storage. Only the disposable guest loads the policy. Run from the HearthAV source directory, supplying any additional local paths for QEMU or headers.

~~~sh
python3 -IB check-source.py --session
session_guest() {
    python3 -IB vm/check-managed.py --kernel /path/to/vmlinuz --kvm --session "$@"
}
session_guest --race-only
session_guest --cold --pattern --drop-cache --full-control --require-close
session_guest --cold --pattern --drop-cache --require-close
session_guest --cold --pattern --drop-cache --system-bytecode --require-close
session_guest --cold --drop-cache --require-close
session_guest --system-bytecode --require-subsecond
~~~

The guests used Ubuntu kernel 6.8.0-149-generic, systemd 249.11, two virtual CPUs, 6 GiB RAM, ClamAV 1.5.5, daily 28213, 3,628,208 signatures and Landlock ABI 4. The six session packages shared SHA-256 `d95c5706193d15d26b415ff233796716b878d99a5b21e256f52f374e1a1f681b`. The verified inventory digest was `91a5378aaa812218d3eab79a770fe8a0b2fc735552514f428551e062ce0c9a7c`.

QEMU ran in snapshot mode without networking or host shares. Some guests overlapped on the same host. FreshClam could not update offline. A headless notification substitute returned success. These tests do not cover a full desktop login, installer upgrades, a browser sandbox, other distributions or sustained concurrent downloads. They cannot predict detection rates for novel threats.
