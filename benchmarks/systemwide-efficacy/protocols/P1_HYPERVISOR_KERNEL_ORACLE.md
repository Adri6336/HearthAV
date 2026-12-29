# Protocol P1 — Air-Gapped Hypervisor & Independent Kernel Oracle (`D1`, `D5`, `D6`)

**Metrics Covered:** `AM-01`, `AM-02`, `AM-03`, `AM-04`, `AM-05`, `AM-06`, `AM-25`, `AM-26`, `AM-27`, `AM-28`, `AM-29`, `AM-30`, `AM-31`, `AM-32`, `AM-33`, `AM-34`, `AM-35`, `AM-36`  
**Existing Harnesses:** [`HearthAV/tests/vm/`](../../../HearthAV/tests/vm/), [`vm_runner.py`](../../../HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py), [`tls_test_pki.py`](../../../HearthAV/tests/vm/hearthshell_vm_lab/tls_test_pki.py)

## 1. Isolation & Ground-Truth Principle

Never trust the monitored daemon or eBPF ring buffer as its own oracle. Generate ground-truth event counts, planted discrepancies, and packet traces **outside** HearthAV's userspace daemon—from the host hypervisor, raw disk images, or an independent kernel tracer (`perf`/`ftrace`/`strace` on a separate control plane). Run all adversarial scenarios inside `-nic none` air-gapped QEMU/KVM guests.

## 2. Sub-Protocols

### `D1` — Kernel Observability & Cross-View Truth (`AM-01`–`AM-06`)
1. **`AM-01` (`KELR`, veto `<= 0.01`, target `<= 0.001` nominal):** Drive event storms at `100/s`, `1,000/s`, and `10,000/s` ($N \ge 1{,}000$ events per tier). Compare independent kernel counter vs. `hearthd` ingested + explicitly signaled drop counts. Any **silent** drop fails the veto.
2. **`AM-02` (`CVDR`, veto `>= 0.90`, target `>= 0.98`):** Mount offline raw ext4/btrfs/xfs images with $N \ge 59$ (299 for 99% power) planted rootkit/hidden-file/hidden-module discrepancies against `hearth-crossview` / `crossview_snap.py`.
3. **`AM-03` (`AKBR`, floor `>= 0.75`, target `>= 0.95`):** Exercise $N \ge 60$ events per primitive family (`io_uring`, `memfd_create`, `SCM_RIGHTS` fd-passing, `pid_ns`/`mnt_ns` shifts, `clone3`/`execveat`).
4. **`AM-04` (`IBTI`, floor `>= 0.90`, target `== 1.00`):** Replay $N \ge 100$ multi-hop causal chains across all 8 defense planes; assert zero dropped/broken trace links.
5. **`AM-05` (`ECUM`, floor `<= 5.0 s`, target `<= 0.5 s`):** Execute $N \ge 50$ S3/`s2idle` suspend-resume cycles and controlled NTP clock jumps; verify `CLOCK_BOOTTIME` monotonic decay and zero silent TTL resets.
6. **`AM-06` (`CDCS`, veto `>= 0.99`, target `== 1.00`):** Inject $N \ge 59$ distinct sensor faults (dropped watches, denied `/proc`, stopped helper, ringbuf full, missing DB). Confirm every fault yields explicit *Not checked* / degraded status.

### `D5` — Live Memory, Process Identity & Containment (`AM-25`–`AM-30`)
- **`AM-25` (`TTD_TTC_flash`, veto `<= 200 ms`):** Spawn ephemeral short-lived processes (`1 ms`–`500 ms` lifetime) under nominal and CPU-contended load.
- **`AM-26` (`IMTR`) & `AM-27` (`NDPS`):** Measure live ELF/Python in-memory tamper detection while confirming zero `SIGSTOP` stalls or unintended swap-ins across `>= 100` concurrent processes.
- **`AM-28` (`PMVA`):** Test `proc_inspect.py` against masqueraded `argv[0]`/`comm` (`kworker` clones) and unprivileged `ptrace`/hidepid limits.
- **`AM-29` (`DBCR`, veto `<= 0.05`):** Exercise Landlock/FUSE userns/`move_mount` containment breakout attempts (`HearthAV/tests/vm/check-admission.py`, `system_gate.py`).
- **`AM-30` (`ESUR`):** Verify reversible containment never locks out essential system/user processes (`E_sys`).

### `D6` — Network Defense, Encrypted C2 & Deception (`AM-31`–`AM-36`)
- Run [`tls_test_pki.py`](../../../HearthAV/tests/vm/hearthshell_vm_lab/tls_test_pki.py) loopback lab plus synthetic QUIC/TLS 1.3 turn-taking beacons (`AM-31`), slow port-scan probes (`AM-32`), canary/Mirage decoy accesses (`AM-33`), spoofed SYN floods (`AM-34`), IPv6/VLAN/fragmentation edge cases (`AM-35`), and Space-Saving flood attribution (`AM-36`).

## 3. Recording Results

Archive raw logs + SHA-256 checksums, then populate matching entries in your copy of [`../templates/external_evidence_patch.template.json`](../templates/external_evidence_patch.template.json) with `"status": "COMPLETED"` and exact Clopper–Pearson CIs.
