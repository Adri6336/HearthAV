# Protocol P5 — Crash Injection, RawFS Forensics & Physical TPM 2.0 / FIDO2 Matrix (`D7`, `D8`)

**Metrics Covered:** `AM-37`, `AM-40`, `AM-43`, `AM-44`, `AM-45`, `AM-46`, `AM-47`, `AM-48`  
**Primary Surfaces:** `self.bpf.c`, `authority_gate.py`, `tpm2_lsk.py`, `hearth-tpm-attest`, `hearthboot-guardian`, `hearth-rawfs`, `rescue_pipeline.py`, `vault.py`, `hearth_immune_persist.py`

## 1. Sub-Protocols

1. **`AM-37` (`SPTR`, veto `>= 0.95`):** Attempt unprivileged and same-account tampering against HearthAV binaries, config, ledger, BPF pins, and systemd units inside disposable test environments (`HearthAV/tests/vm/check-managed.py`, `check-shield.py`).
2. **`AM-40` (`PTAU`):** Test physical FIDO2 security keys (`YubiKey`, `SoloKey`, or compatible `sk-ssh-ed25519` authenticator) with `authority_gate.py`: confirm presence/touch required for `audit mark-safe|undo-safe`, MCP decisions, `hearth-ctl unlock`, and `HearthImmune` resets, and verify fail-closed behavior on key unplug/tamper.
3. **`AM-43` (`MBTF`):** Test `hearthboot-guardian --tpm-device /dev/tpmrm0` across **multiple physical TPM 2.0 vendors** (e.g., Infineon, STMicro, Nuvoton, AMD fTPM, Intel PTT) covering `ProfileA`/`ProfileB` (Secure Boot on) and `ProfileC` (`MeasuredNoSecureBoot`, UEFI-SB-off / Legacy BIOS).
4. **`AM-44` (`RFFC`) & `AM-45` (`TTFCF`):** Exercise read-only offline recovery across `ext4`, `btrfs`, and `xfs` volumes wrapped in plain partitions, LUKS2, and linear LVM. Measure Time-To-First-Critical-Finding (`TTFCF`) and verify zero writes to target block devices (`sha256sum` before == after).
5. **`AM-46` (`AHFF_FCR`):** Apply Pillai et al. (OSDI 2014) block-layer crash-injection (`dm-flakey` / syscall power-loss trace replay) across `vault.py`, `ledger.py`, `setup_selfprotect.py`, and `hearth_immune_verify.py` state transitions. Confirm zero torn JSON/SQLite writes and deterministic rollback recovery.
6. **`AM-47` (`CSAT`):** Run all 16 persistence-healing vectors (autostart, systemd user units, cron, shell rc, `ld.so.preload`, SSH `authorized_keys`) verifying exact reversible undo round-trips.
7. **`AM-48` (`MPOC`):** Verify multi-distro package-provenance verification (`dpkg`, `rpm`, `pacman`) against signed local databases and tampered package files.

## 2. Safety Rule

Use **only** disposable loopback devices, test TPM NV indices, and dedicated test FIDO2 keys—never a production workstation keyring or primary OS disk.
