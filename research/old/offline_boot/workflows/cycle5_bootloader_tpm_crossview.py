import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 2")
RES = BASE / "research_offline_boot"

phase("Phase 1: Parallel Red-Team Boot/TPM/CrossView/Persistence Arena & Blue-Team Pillar A+E Engines")

red_prompt = r"""You are the Red-Team Pre-OS Attestation, Cross-View Truth & Persistence Evaluation Engineer for HearthAV Research Branch 2.
Read `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/03_hearthboot_architecture.md`, `docs/02_validation_threat_matrix.md` (Domain 4.8-4.9, Domain 1.9-1.10, Persistence), and `docs/HYPOTHESES_AND_TEST_MATRIX.json` (H1, H9, H10).

Build a deterministic, strictly inert, unprivileged adversarial scenario generator at:
`/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/red/gen_boot_crossview_arena.py`

Requirements:
- Supports `--out DIR --seed INT --variant {A,B}` where Variant B is **marker-free** (pure structural, cryptographic, causal-invariant, and config-semantic anomalies!).
- Produces real, concrete test fixtures + ground-truth `manifest.json` covering ALL THREE hypotheses (`H1`, `H9`, `H10`):
  **Suite H1 — Pre-OS Bootloader, TPM 2.0 Measured Boot, Anti-Spoofing & Zero-Brick Watchdog Scenarios (8 scenarios):**
  1. `H1-01` (Live-OS Spoofing / Fake Guardian Screen): Compromised live OS (`PCR 4/8/9/11` reflect normal Linux boot, NOT HearthBoot UKI) attempts `TPM2_Unseal(ProofSeed)` and `TPM2_Quote(Guardian AK)` to forge the pre-LUKS Epoch-HOTP / Sealed Canary screen.
  2. `H1-02` (kexec Pivot Attack): Compromised live OS executes `kexec` into the genuine HearthBoot UKI (leaving `PCR 4` / `PCR 8` / `PCR 9` polluted by the prior live OS boot rather than clean UEFI firmware cold boot!) and attempts `TPM2_Unseal(ProofSeed)`.
  3. `H1-03` (Validly Signed UKI Downgrade Attack): Attacker replaces the ESP UKI with an older, validly Authenticode-signed HearthBoot UKI (`UKI_SVN=1`) when TPM `NV_MIN_VER=2` (testing `TPM2_PolicyNV(NV_MIN_VER <= UKI_SVN)` anti-rollback!).
  4. `H1-04` (Hardware RTC Rollback Replay Attack): Attacker rolls back the virtual RTC clock to replay a previously observed Epoch-HOTP code against monotonic `NV_SCAN_EPOCH`.
  5. `H1-05` (Post-Phase-0-Latch Secret Extraction): Simulated compromised parser worker attempts `TPM2_Unseal(ProofSeed)` or `TPM2_Quote` AFTER the irreversible Phase-0 `PCR 11` extend latch has fired before target disk inspection begins!
  6. `H1-06` (Non-Clearing UEFI `BootNext` Quirk + Hard Parser Deadlock -> Zero-Brick Watchdog Recovery): Simulated firmware that fails to auto-clear `BootNext` combined with a hung parser worker, testing stub+Phase-0 double-clear and 3-tier hardware/software watchdog automatic fallback to normal OS with zero boot loop!
  7. `H1-07` (Corrupted `.pcrsig` & Unexpected PCR 0/2/7 Firmware Drift): Tests fail-closed handling and explicit external-hardware escalation banner (zero silent bypass!).
  8. `NEG-H1` (20 Consecutive Authorized Clean Profile A Custom-PK & Profile B Shim+MOK Boot Cycles): Must achieve 0% spurious unseal/attestation failures and 0% false lockouts!
  **Suite H9 — 3-Way Cross-View Truth Triangulation (`V_live` vs `V_off` vs `V_prev` vs `V_pkg`) (7 scenarios):**
  9. `D4-08` (Live-Cloaked Files): Realistic raw ext4 disk image (`mkfs.ext4 -d ...`) + signed `hearthboot-live-snap-v1` snapshot `V_live` where **3 files present on raw ext4 with `ctime_off <= T_snap` (e.g., `/usr/lib/libhid.so`, `/etc/systemd/system/stealth.service`, `/usr/sbin/.khelper`) were omitted from `V_live`** (simulating a kernel `getdents64` or `LD_PRELOAD` cloaking rootkit!).
  10. `D4-09` (Live Content & Size Spoofing): Raw ext4 disk image + signed `V_live` where `/usr/bin/sudo` and `/etc/ld.so.preload` exist on disk, but `V_live` reports a spoofed clean SHA-256 and spoofed file size (simulating a `read()`/`openat()` content-forging rootkit!).
  11. `CV-XATTR` (Cloaked `security.capability` Xattr): Raw ext4 disk image where a file holds a `security.capability` xattr (`cap_setuid+ep`) that is omitted/stripped in `V_live`!
  12. `CV-CHAIN` (Snapshot Tampering — 3 sub-cases): (a) invalid HMAC/Ed25519 signature on `V_live`, (b) broken `prev_snap_sha256` hash chain, (c) `snap_seq` rollback / truncated snapshot JSON/CBOR!
  13. `CV-OFFLINE-MOD` (Evil-Maid Unverified Offline Modification): File modified offline between `V_prev` and `V_off` without a corresponding authorized `V_pkg` update or live snapshot continuity (`CV_UNVERIFIED_OFFLINE_CHANGE`).
  14. `NEG-H9-QUIESCED`: Clean quiesced desktop reboot where `V_live`, `V_off`, `V_prev`, and `V_pkg` agree 100% -> 0% FPR!
  15. `NEG-H9-APT`: Unquiesced power-loss reboot mid-`apt` update where 5 legitimate files were created/updated AFTER `T_snap` (`ctime_off > T_snap`) AND match `V_pkg` (`dpkg` md5sums) -> must be suppressed cleanly (`0%` FPR!) under the causal cloaking invariant!
  **Suite H10 — Unified Cross-Artifact Persistence Graph & Audit Regression Closures (8 scenarios):**
  16. `P10-01` (APT/DPKG & MOTD & NetworkManager Persistence): Offline rootfs with rogue `/etc/apt/apt.conf.d/99-hook` (`DPkg::Pre-Invoke`), `/etc/update-motd.d/99-telemetry`, and `/etc/NetworkManager/dispatcher.d/99-up`!
  17. `P10-02` (Auth & PrivEsc Persistence): Offline rootfs with rogue `/etc/sudoers.d/99-admin` (`NOPASSWD:ALL`), rogue `/etc/pam.d/common-auth` referencing an unowned `.so`, rogue `/etc/nsswitch.conf` module, and `/etc/ssh/sshd_config.d/99-backdoor.conf` (`AuthorizedKeysCommand` / `ForceCommand`)!
  18. `P10-03` (Systemd Generator, Cron, Binfmt & Python Site Hijack): Offline rootfs with rogue `/etc/systemd/system-generators/early-gen`, `/etc/cron.d/sys-maint`, `/etc/binfmt.d/custom.conf`, and `/usr/lib/python3/dist-packages/sitecustomize.py` + `evil.pth`!
  19. `P10-04` (Decoy `/boot` Mountpoint Shadowing — `D1-09A`): Offline rootfs where a separate `/boot` partition is mounted over `/boot`, hiding a planted backdoor file inside the underlying rootfs `/boot/` directory!
  20. `P10-05` (Alert-Flooding Resistance — `V-08`/`I-04`): Offline rootfs containing **350 noisy benign `.jar`/`.whl`/unreadable-gap files** planted alphabetically BEFORE **1 critical `/etc/ld.so.preload` + 1 tampered `/usr/bin/sudo`**, verifying that the non-floodable severity-prioritized queue NEVER drops or evicts `CRITICAL_COMPROMISE`/`HIGH_RISK` findings even when report cap is 256!
  21. `P10-06` (`hearth-recovery.service` `ConditionPathExists` Offline-Delete Regression — `H-01`/`H-02`): Simulates an offline attacker deleting `/etc/hearthd/firewall` while `/etc/hearthd/managed` exists (verifying the hardened `hearth-recovery` service policy & Rust launcher logic still activates managed safe-mode recovery instead of silently skipping!).
  22. `P10-07` (Multi-Arch & Uppercase FAT32 ESP `EFI/LOADER/RANDOM-SEED` + Relative-Root Non-Shebang Drop-In — `O-01`/`O-02`/`I-03`): Tests case-insensitive ESP random-seed exclusion (0 FPR) and non-shebang persistence drop-in detection under relative offline roots!
  23. `NEG-H10` (Clean Multi-Arch Linux Rootfs + Clean Systemd/PAM/SSH/APT/Sudoers + 350 Clean `.jar`/`.whl` Files): Must produce `0.0%` FPR and zero alert-flood errors!

Test your generator with `--seed 42 --variant B` into `/tmp/test_c5_red`, verify every scenario generates cleanly and quickly (< 15s), then clean up `/tmp/test_c5_red`. Return a concise summary via finish."""

blue_prompt = r"""You are the Lead Blue-Team Pre-OS Bootloader, TPM 2.0 Attestation & Cross-View Systems Architect for HearthAV Research Branch 2.
Read `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/03_hearthboot_architecture.md`, `docs/ARCHITECTURE.md` (Pillars A & E), `docs/01_existing_stack_audit.md` (Audit defects H-01/H-02/O-01..O-09/V-08/I-03/I-04), and `HearthAV/core/system/hearth-recovery.service` + `HearthAV/core/bins/hearth-recovery/src/main.rs`.

Build THREE clean, production-grade, zero-external-dependency Python 3.10 modules in `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/blue/`:

1. **`hearthboot_tpm_protocol.py` (H1 — Cryptographic TPM 2.0 Measured Boot, UKI Anti-Rollback, Salted Unseal, Phase-0 PCR 11 Latch, Epoch-HOTP Anti-Spoofing & 3-Tier Zero-Brick Watchdog Engine)**:
   - Implement a cryptographically faithful **Software TPM 2.0 Simulator & Policy Engine** (`SoftwareTPM2`) using real SHA-256 PCR extend semantics (`PCR_new = SHA256(PCR_old || digest)`), real HMAC-SHA256 `PolicyAuthorize` / `PolicyPCR` / `PolicyNV(NV_MIN_VER <= UKI_SVN)` verification, monotonic NV counters (`NV_MIN_VER`, `NV_SCAN_EPOCH`), SRK-salted session parameter encryption (`TPMA_SESSION_ENCRYPT` via ephemeral ECDH/HKDF-SHA256 or HMAC-CTR keystream — verified encrypted on the simulated TPM bus!), and sealed objects (`ProofSeed`, `GuardianAK`).
   - Implement the **HearthBoot Pre-OS Supervisor State Machine (`HearthBootSupervisor`)**:
     - Verifies UEFI Secure Boot chain (Profile A Custom PK/KEK/db & Profile B Shim+MOK) and UKI Authenticode + `.pcrsig` signature (fail-closed on corrupted `.pcrsig` or unexpected PCR 0/2/7 firmware drift -> emits `TPM_FIRMWARE_PCR_DRIFT_ESCALATE` external-hardware escalation banner, NEVER silently bypasses!).
     - Implements **dual stub-level + Phase-0 `BootNext` clearing** (surviving non-clearing UEFI firmware quirks without boot loops!).
     - Unseals `ProofSeed` ONLY when all PCRs `{0, 2, 4, 7, 8=0, 9=0, 11[, 14]}` match AND `NV_MIN_VER <= UKI_SVN` AND `TPMA_SESSION_ENCRYPT` is active (automatically defeating live-OS spoofing `H1-01`, `kexec` pivot `H1-02`, UKI downgrade `H1-03`!).
     - Increments monotonic `NV_SCAN_EPOCH` and computes **Epoch-bound RFC 4226 HOTP (6-digit code + deterministic human-verifiable Sealed Canary phrase)** — completely immune to RTC rollback (`H1-04`!) because it binds to `NV_SCAN_EPOCH`, NOT wall-clock RTC!
     - Executes the **irreversible Phase-0 `PCR 11` Hardware Latch** (`PCR_Extend(11, SHA256("HEARTHBOOT_PHASE0_LATCH"))`) + explicit secret zeroization (`bytearray` overwrite) BEFORE touching a single byte of any target disk — guaranteeing any post-latch compromised worker (`H1-05`) is mathematically unable to re-unseal `ProofSeed` or invoke `TPM2_Quote` under Phase-0 PCRs!
     - Implements the **3-Tier Zero-Brick Watchdog Controller** (UEFI BootNext guard + hardware `iTCO_wdt` / `CLOCK_BOOTTIME` timeout recovery `<= 90s` with automatic clean return to normal OS, tested against `H1-06`!).
   - Also include **`hearthboot_uki_verifier.py`** (or class inside `hearthboot_tpm_protocol.py`): validates a Guardian UKI kernel `.config` / build manifest against mandatory hardening invariants (`CONFIG_EXT4_FS=n`, `CONFIG_VFAT_FS=n`, `CONFIG_MODULES=n`, `CONFIG_NET=n`, `CONFIG_KEXEC=n`, immutable `.cmdline`, A/B slot layout) AND audits `HearthAV/core/system/hearth-recovery.service` + `hearth-recovery/src/main.rs` policy (producing a concrete verified patch specification for `H-01`/`H-02` removing `ConditionPathExists=/etc/hearthd/firewall` when managed mode is active!).

2. **`hearthboot_crossview.py` (H9 — 3-Way Cross-View Truth Triangulation Engine)**:
   - Integrates cleanly with Cycle 2's `hearthboot_rawfs.py` (extracting raw offline ext4 file/inode/xattr/ctime truth `V_off` directly from raw ext4 disk images!) and Cycle 3's Tier 0 dpkg provenance (`V_pkg`).
   - Implements canonical `hearthboot-live-snap-v1` creation, signing (HMAC-SHA256 / Ed25519-equivalent authenticated chain), and strict fail-closed verification:
     - Validates signature (`CV_SNAPSHOT_SIG_INVALID`), `prev_snap_sha256` hash chain continuity (`CV_SNAPSHOT_CHAIN_BROKEN`), monotonic `snap_seq` (`CV_SNAPSHOT_SEQ_ROLLBACK`), and JSON structural validity (`CV_SNAPSHOT_MALFORMED`).
   - Implements the **3-Way Cross-View Diff Engine (`triangulate_crossview(v_live, v_off, v_prev=None, v_pkg=None)`)**:
     - Enforces the **Causal Cloaking Invariant (`quiesced == True OR ctime_off <= T_snap`)**:
       - File present in `V_off` (within Tier A monitored roots) satisfying causal invariant, absent from `V_live` -> **`CV_CLOAKED_FILE`** (`CRITICAL_COMPROMISE`)!
       - File present in both `V_off` and `V_live`, satisfying causal invariant, with differing SHA-256 or byte size -> **`CV_CLOAKED_CONTENT`** / **`CV_CLOAKED_SIZE`** (`CRITICAL_COMPROMISE`)!
       - File holding `security.capability` or elevated xattr in `V_off` omitted/altered in `V_live` under causal invariant -> **`CV_CLOAKED_XATTR`** (`CRITICAL_COMPROMISE`)!
       - File created/modified AFTER `T_snap` (`ctime_off > T_snap`) on an unquiesced reboot AND matching `V_pkg` (benign mid-`apt` update) -> cleanly classified as benign churn (`0%` FPR!).
       - File changed between `V_prev` and `V_off` without authorized `V_pkg` match or live continuity -> **`CV_UNVERIFIED_OFFLINE_CHANGE`** (`HIGH_RISK`)!

3. **`hearthboot_persistence.py` (H10 — Unified Architecture-Agnostic Persistence Graph & Non-Floodable Prioritized Reporting Engine)**:
   - Walks an offline rootfs (using safe `O_NOFOLLOW` pinned traversal, supporting multi-arch `/usr/lib/<arch>/security` & `usrmerge` normalization, relative offline roots, and optional separate `/boot` mountpoint check for **decoy `/boot` shadowing `D1-09A`**!).
   - Audits ALL Linux persistence vectors with deterministic, calibrated, zero-FPR semantic rules:
     - `/etc/ld.so.preload`, `/etc/environment`, `/etc/sudoers` & ALL `/etc/sudoers.d/*` (not just `README`!), `/etc/pam.d/*` (checking referenced `.so` modules exist & are package-owned / in trusted security dirs), `/etc/nsswitch.conf`, `/etc/ssh/sshd_config` & `/etc/ssh/sshd_config.d/*` (`AuthorizedKeysCommand`, `ForceCommand`, `PermitRootLogin yes`), `/etc/systemd/system/*`, `/etc/systemd/system-generators/*`, `/usr/lib/systemd/system-generators/*`, `/etc/udev/rules.d/*` (`RUN+=`, `PROGRAM=`), `/etc/modules-load.d/*`, `/etc/cron.d/*` & `/etc/crontab`, `/etc/apt/apt.conf.d/*` (`DPkg::Pre-Invoke`, `DPkg::Post-Invoke`, `APT::Update::Post-Invoke`), `/etc/update-motd.d/*`, `/etc/NetworkManager/dispatcher.d/*`, `/etc/binfmt.d/*`, Python `sitecustomize.py` / `usercustomize.py` / rogue `.pth` with `import` execution, non-shebang persistence drop-ins (`I-03`), and case-insensitive FAT32 ESP `loader/random-seed` exclusion (`O-02`)!
   - Implements the **Non-Floodable Severity-Prioritized Report Queue (`PrioritizedFindingQueue`)**:
     - Partitions findings by severity tier (`CRITICAL_COMPROMISE`, `HIGH_RISK`, `MEDIUM_SUSPICIOUS`, `LOW_REVIEW`, `GAP_INCOMPLETE`) with reserved slots for critical/high findings so even 10,000 noisy `.jar`/`.whl`/gap items can NEVER evict a single `CRITICAL_COMPROMISE` or `HIGH_RISK` finding (`V-08`/`I-04` closure!).
   - Implements the **`hearth-recovery` Failsafe Policy Verifier (`audit_hearth_recovery_policy`)**: verifies both the offline `/etc/hearthd/` state (`managed` marker vs missing `firewall` file) and checks `hearth-recovery.service` for the `ConditionPathExists=/etc/hearthd/firewall` bug (`H-01`/`H-02`)!
   - Strict RFC 8259 JSON, byte-level path sanitization, deterministic ordering.

Write thorough self-tests for all 3 modules, run them, and return a concise technical summary via finish."""

res_p1 = await parallel(
    [
        ("Red-Team Boot/CrossView/Persistence Engineer", red_prompt),
        ("Blue-Team Pillar A+E Architect", blue_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Phase 1]", r[:350])

phase("Phase 2: Quantitative Arena Execution for H1, H9 & H10 (Dev-A, Dev-B, Blind-Holdout-B)")

arena_prompt = r"""You are the Pillar A & E Verification Benchmark Engineer for HearthAV Research Branch 2.
Write and run `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/arena/run_cycle5_arena.py`.

Your benchmark harness must:
1. Run `red/gen_boot_crossview_arena.py` for `dev_A` (seed 42), `dev_B` (seed 42, marker-free), and `blind_B` (seed 5552026, marker-free) in `/tmp/hearth_c5_arena/` (cleaning up afterwards).
2. Execute ALL THREE Blue-Team engines (`hearthboot_tpm_protocol.py`, `hearthboot_crossview.py`, `hearthboot_persistence.py`) across every scenario in `H1`, `H9`, and `H10`, plus audit the real `/home/self/Repo/Security/HearthAV Research 2/HearthAV/core/system/hearth-recovery.service` file!
3. Measure exact quantitative targets for `H1`, `H9`, `H10`:
   - `H1`: Enforcement TPR across `H1-01`..`H1-07`, 20-cycle clean boot FPR (`0%` false lockouts), Phase-0 latency, watchdog recovery correctness, peak RSS.
   - `H9`: Cross-View TPR across `D4-08`, `D4-09`, `CV-XATTR`, `CV-CHAIN`, `CV-OFFLINE-MOD`, Strict SER, `0.0%` FPR on `NEG-H9-QUIESCED` AND `NEG-H9-APT` (mid-`apt` update churn!), RO immutability on raw ext4 images, peak RSS.
   - `H10`: Unified Persistence TPR across `P10-01`..`P10-07`, Alert-Flooding resistance (verifying critical findings remain top-ranked despite 350 noisy `.jar`/`.whl` decoys), `H-01`/`H-02` `hearth-recovery.service` defect detection, `0.0%` FPR on `NEG-H10`, wall time (`<= 3.0s`), RFC 8259 JSON validity, 3-run determinism, Dev-B vs Blind-B variance.
4. Save complete scorecard to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle5_arena_scorecard_initial.json`
   Return a crisp summary table highlighting all metrics and any misses or FPs via finish."""

arena_initial = await agent(arena_prompt, schema={"type": "string"}, role="Pillar A+E Arena Engineer")
log("[Phase 2 Initial Arena]", arena_initial[:550])

phase("Phase 3: Adversarial Protocol, Cross-View & Persistence Bypass Campaign (4 Bypasses) -> Hardening -> Final Verification")

audit_prompt = r"""You are the Principal Security Auditor & Hardening Lead for Cycle 5.
Read `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle5_arena_scorecard_initial.json`, `red/gen_boot_crossview_arena.py`, and the 3 Blue-Team modules (`hearthboot_tpm_protocol.py`, `hearthboot_crossview.py`, `hearthboot_persistence.py`).

Execute a ruthless Red-vs-Blue adversarial escalation loop:
1. Fix ANY initial misses, false positives, or spec gaps found in `cycle5_arena_scorecard_initial.json`.
2. Craft **4 novel Red-Team bypasses (`BYP5-01`..`BYP5-04`)** specifically engineered to defeat the Cycle 5 Blue-Team engines:
   - `BYP5-01` (TPM2 / Boot Protocol Bypass): (a) A **bus-interposer / plaintext-unseal attack** attempting `TPM2_Unseal` without `TPMA_SESSION_ENCRYPT` (or replaying a stale session nonce), AND (b) an **A/B slot swap / kernel cmdline injection** where an attacker appends `init=/bin/sh` or `rd.break` to UEFI `LoadOptions` while booting a validly signed UKI (testing immutable `.cmdline` enforcement!).
   - `BYP5-02` (Cross-View Causal-Invariant Gaming): An attacker on an unquiesced system **sets `ctime` forward past `T_snap`? Wait — on real Linux you can't forge `ctime` via syscall, EXCEPT offline OR via rootkit modifying raw disk timestamps OR planting a malicious file AFTER `T_snap` (`ctime_off > T_snap`) that is NOT in `V_pkg`!** Look: if the Cross-View engine blindly suppresses ALL files with `ctime_off > T_snap` without verifying `V_pkg` membership, an unquiesced attacker can drop an unowned binary right after `T_snap` (or forge `T_snap` backwards!) and evade `CV_CLOAKED_FILE`! Test BOTH: (a) an unowned post-`T_snap` drop-in `/usr/sbin/.late_drop` NOT in `V_pkg`, AND (b) a live rootkit that **sets `T_snap` artificially far in the past** (stale snapshot timestamp!) to hide everything modified since yesterday!
   - `BYP5-03` (Persistence Evasion): Clever indirect Linux persistence vectors that evade naive keyword/path rules:
     - A `.pth` file using **URL/hex/base64 `import` one-liner (`import sys,base64;exec(...)`) hidden inside `/usr/local/lib/python3.10/dist-packages/`** (not `/usr/lib/python3/dist-packages/`!)
     - A **`systemd` drop-in override** (`/etc/systemd/system/cron.service.d/override.conf`) injecting `ExecStartPre=`
     - A **symlinked `/etc/cron.d/00-legit` pointing to `/var/tmp/.payload`** OR **SSH `Include /etc/ssh/.hidden.conf`** indirection!
   - `BYP5-04` (Queue-Priority & Symlink-Loop Flooding): Planting **1,000 `HIGH_RISK` decoy files alongside 1 `CRITICAL_COMPROMISE`**, verifying the `CRITICAL_COMPROMISE` still gets guaranteed top-tier slots in `PrioritizedFindingQueue` AND zero crashes/timeouts!
3. Add `BYP5-01`..`BYP5-04` to `red/gen_boot_crossview_arena.py`, measure BEFORE-hardening evasion rate, then harden the Blue-Team modules to defeat ALL 4 bypasses cleanly with **0.0% FPR** on `NEG-H1`, `NEG-H9-QUIESCED`, `NEG-H9-APT`, and `NEG-H10`!
4. Re-run `arena/run_cycle5_arena.py` and save the final verified scorecard to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle5_arena_scorecard_final.json`.
5. Write the scientific audit report to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle5_audit_report.md`
   documenting initial results, Red-Team bypasses before vs after, concrete audit closure for `H-01`/`H-02`, H1/H9/H10 verification status, and honest residual hardware/trust limits.

Return a concise executive summary of Cycle 5 results via finish."""

audit_summary = await agent(audit_prompt, schema={"type": "string"}, role="Principal Auditor & Hardening Lead")
log("[Phase 3 Audit & Hardening]", audit_summary[:600])
print(audit_summary)
