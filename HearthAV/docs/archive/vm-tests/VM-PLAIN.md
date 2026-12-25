# Ordinary Downloads and cold pattern verification in disposable VMs

**16 December 2026 · Unreleased x86-64 sources**

The [later session tests](VM-SESSION.md) revisit the minimal guest after reducing responder imports, including a separate opt-in configuration with BPF LSM disabled and Python data reads permitted.

Seven boots with the [BPF LSM policy](../legacy-core/DOWNLOADS-LSM.md) active denied **1,120 of 1,120** immediate attempts in ordinary Downloads, including 420 by system Python 3. All 1,120 corresponding reads by `cat` succeeded. A separate boot without active BPF LSM verified that the loader refused readiness. The guest root filesystem permitted execution and Downloads shared its parent's mount ID. There was no second disk or bind mount for Downloads.

## Cold quarantine

Three guests with standard-library bytecode completed **15 of 15** eligible pattern trials within **878 ms of file close**. For the minimal guest without that bytecode, one second from file close was exceeded in four of five trials. All 20 trials finished within 992 ms of committed detection. These are observed results for one known rule, with no latency guarantee.

| Boot | Detection to completed response, upper bounds in ms | File close to observed completion in ms |
| --- | --- | --- |
| Pattern A, guest caches dropped once | 697, 723, 782, 776, 679 | 791.63, 823.97, 874.03, 877.55, 780.55 |
| Pattern B | 639, 652, 672, 660, 657 | 739.65, 746.54, 758.57, 749.95, 744.06 |
| Pattern C, versioned interpreter, caches dropped once | 698, 658, 660, 657, 668 | 786.27, 748.73, 748.08, 749.57, 759.49 |
| Pattern D, minimal standard library, caches dropped once | 992, 934, 906, 904, 940 | 1,092.02, 1,030.48, 1,014.34, 990.90, 1,030.88 |
| Exact SHA-256 control, versioned interpreter | 501, 503, 537, 507, 528 | 500.84, 502.69, 540.90, 506.69, 527.74 |

The [on-demand workload](../../../tests/vm/cold.py) required a new responder and separate new sandboxed ClamAV worker for every trial. Only the primary monitor's engine existed before file creation. Cold refers to the independent processes. The primary engine and relay were already ready. The optional cache drop happened inside the guest after the monitor became ready and before starting the relay. Preparation, including reading definition tables to construct test inputs, can refill caches. The host page cache was never dropped.

The five inert pattern files in each guest shared the same pinned official test marker with distinct suffixes. The workload confirmed that no digest had a daily HSB record. The same five variants were repeated across guests. The [narrow verifier](../design-notes/DAILY-PATTERN.md) required a matching full primary detection, an independently obtained strong ClamAV verdict, stable raw literal, digest and exact rule. A missed lookup never established cleanliness. The group-writable negative control remained in place. In A, a seventh variant with process pausing enabled forced a full independent rescan. It took **13,030–13,041 ms** after detection. None of the pattern files was runnable or launched.

The separate warm regression used five harmless EICAR controls and an already loaded full verifier. The median upper bound was 76 ms and the slowest was 84 ms. It also checked opt-out, alert-only detection, worker exit and restoration. The [observer](../../../tests/vm/quarantine.py) reads committed SQLite activity with a 4 ms sleep, brackets the detection and final automatic-response commits, and rounds upper bounds up. It checks the original inode, digest, vault permissions, proof and removal of the original path. It separately waits for the independent guard checkpoint. The second timing column begins after closing the file and ends when the final record was observed.

## Kernel tests

Each of the seven positive boots ran [the same placement test](../../../tests/vm/plain.py) before starting the monitor. Each made 80 attempts after creating a directory and 80 immediately after moving in a populated private tree. There was no registration delay or retry. For each placement the guest made ten attempts per case.

| Case | Attempts across seven boots | Slowest observed attempt including launch and exit |
| --- | ---: | ---: |
| Native program | 140 | 0.810 ms |
| Ordinary Python .py, extensionless Python and a Python document read | 420 | 60.773 ms |
| Bash and Dash, invoking and sourcing command files | 560 | 4.839 ms |

The guest required permission denials and no script output. The native program outside Downloads had to return its normal exit status. The scripts outside had to print their expected output. Extra controls covered symlinks into the tree, similarly named siblings, replacement of the entire Downloads directory and movement out of scope. These are excluded from the counts in the table. After a simulated atomic replacement of the interpreter at its canonical path, Python reads and native launches remained blocked, the service PID stayed constant and its status reported drift. After stopping the service, the benign native control and Python read succeeded. The service's effective, permitted, inheritable and ambient capabilities were zero at readiness.

The initial file-open-only experiment missed a native launch. The final build uses a separate pre-execution hook. A disabled-BPF boot also showed why checking only the attachment return code was inadequate. The final build required a witnessed loader file open and refused readiness in that guest. Neither experiment establishes protection during a service outage or against other ways of supplying code to an interpreter.

## Environment and reproduction

The [harness](../../../tests/vm/check-managed.py) staged a fresh temporary ext4 guest, systemd 249.11, Ubuntu kernel 6.8.0-149-generic, two virtual CPUs and 6 GiB RAM. QEMU used KVM with no network or host shares. Snapshots and temporary disks were discarded. Only guest kernel command lines selected BPF LSM. FreshClam's offline update failure was expected. The monitor loaded ClamAV 1.5.5, daily 28213, 3,628,208 signatures and Landlock ABI 4. The desktop notification command was a headless substitute. The guest-only writer was a separate copy of Python acting as the downloading application. It had no exception in the policy, and was never the system Python being tested. Pattern C and the exact-hash control used the system `python3` symlink to `python3.10`. Earlier boots staged the same system executable directly as `python3`.

The optional package was identical across those eight boots. Its SHA-256 was `11eea52168d20319bfabe2a83bf4632f80d9d7438e9348241ae4d9eb20628def`, and its inventory digest was `fe1ede6e46b957340e7bffa8c877d91b25d3a2ba625ef1e54e22ecea04180890`. The optional build compiles selected application modules from the verified source bytes. The separate `--system-bytecode` option compiles the guest's Python standard library from source as well, as on a distribution install. A–C and the warm and exact-hash controls used that option. D and the policy-only tests omitted it. The package and verification requirements remained the same.

Follow the [native build procedure](../legacy-core/DOWNLOADS-LSM.md#build-and-evaluate) and [managed VM prerequisites](VM-MANAGED.md#reproduce). The current harness uses the versioned interpreter symlink for all plain boots. Use an ordinary account with existing KVM access. Supply the paths for your trusted kernel, optional build output and any unpacked headers or QEMU files.

~~~sh
guest() {
    python3 -IB vm/check-managed.py --kernel /path/to/vmlinuz --kvm --plain "$work/lsm" "$@"
}
guest --race-only
guest --race-only --no-bpf
guest --cold --pattern --system-bytecode --drop-cache --full-control --require-close
guest --cold --pattern --system-bytecode --require-close
guest --cold --pattern --drop-cache --require-subsecond
guest --cold --system-bytecode --require-close
guest --system-bytecode --require-subsecond
~~~

The stricter `--require-close` checks both timing columns for every eligible cold trial. The full-load and refusal controls are checked separately. `--require-subsecond` checks only the detection-to-commit bounds. One additional guest ran the standard build with `--bind --inputs --cold --pattern --require-close --system-bytecode`. All five independent pattern moves took at most 678 ms from detection and 769 ms from file close. The separate mount-based interpreter gate reported 40 denials, with no unknown openers or overflows.

These are engineering checks on one kernel and filesystem, using benign fixtures. They cannot estimate real-world false positive rates or unknown-threat detection, or establish behavior under sustained load. No complete graphical desktop, installer upgrade, alternate interpreter ecosystem, or multi-user environment was tested.
