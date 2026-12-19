import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 2")
RES = BASE / "research_offline_boot"

phase("Phase 1: Parallel Unified HearthBoot Guardian Orchestrator & 5-Scenario Full-Stack APT Wargame Generator")

blue_prompt = r"""You are the Principal Systems Integration Architect for HearthAV Research Branch 2.
Read the public APIs and interfaces of ALL four verified Blue-Team engines in `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/blue/`:
- `hearthboot_tpm_protocol.py` (H1: TPM2 measured boot, PolicyAuthorize/PolicyNV, salted unseal, Epoch-HOTP, Phase-0 PCR 11 latch, 3-tier watchdog)
- `hearthboot_rawfs.py` (H2/H3/H4: zero-mount raw GPT/MBR/gap, FAT32 ESP, PE32+ .efi, GRUB/systemd-boot, raw ext4 superblock/inode/extent/dir-slack/orphan/xattr/tail-slack/JBD2/MACB/inode-outlier)
- `hearthboot_kernel_forensics.py` (H5/H6: multi-segment streaming initramfs, `.ko*` ET_REL rootkit & PKCS#7, persistent/embedded `EM_BPF`)
- `hearthprobe.py` (H7/H8: Tier 0 dpkg provenance + Tier 1 info-theory/polyglot + Tier 2 x86-64 direct syscall graph + Tier 3 C11 IoC XOR/rolling & depth-6 peeler & multi-lang AST IR + Tier 4 Bayesian fusion)
- `hearthboot_crossview.py` & `hearthboot_persistence.py` (H9/H10: 3-way Cross-View Truth triangulation, unified persistence graph, non-floodable `PrioritizedFindingQueue`)

Build the unified end-to-end **HearthBoot Offline Guardian Pipeline** at:
`/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/blue/hearthboot_guardian.py`

Architectural & security requirements:
1. **Zero-Mount End-to-End Pipeline (`run_guardian_scan`)**:
   Takes a whole-disk raw image path (GPT + FAT32 ESP + ext4 rootfs, or standalone ext4), optional `tpm_boot_context` (dict/JSON describing the pre-OS boot/TPM state), optional `v_live_snapshot` (signed live-OS snapshot JSON), optional `v_prev_baseline` (prior offline baseline JSON), and executes ALL FIVE PHASES strictly read-only (`O_RDONLY`, ZERO mounts, ZERO host disk writes to target, bounded RAM):
   - **Stage 0 — Pre-OS TPM2 Attestation & Phase-0 Hardware Latch (`hearthboot_tpm_protocol`)**:
     - If `tpm_boot_context` is provided, executes `HearthBootSupervisor` boot verification, verifies Secure Boot + `PolicyAuthorize` + `PolicyNV` + salted unseal, records Epoch-HOTP authenticity proof, and **executes the irreversible Phase-0 `PCR 11` latch + zeroization BEFORE reading a single byte of the target disk!** If Phase-0 detects spoofing, downgrade, RTC rollback, or firmware PCR drift, records the exact `CRITICAL_COMPROMISE` / escalation findings!
   - **Stage 1 — Zero-Mount Raw Disk & Boot-Chain Forensics (`hearthboot_rawfs`)**:
     - Scans the raw disk image directly (MBR/GPT/gaps, FAT32 ESP, PE32+ `.efi`, GRUB/`systemd-boot`, ext4 raw metadata/orphans/dir-slack/xattrs/tail-slack/JBD2/MACB/inode-outliers).
     - **CRITICAL SEAM CLOSURE (Raw-Carved Payload Escalation to HearthProbe!)**: Whenever Stage 1 discovers non-zero hidden payloads in (a) post-GPT/inter-partition gaps, (b) detached/orphan allocated ext4 inodes, (c) hidden `rec_len` dir-slack target inodes, or (d) large non-allowlisted xattrs or file tail slack — **stream those carved raw bytes directly into `hearthprobe.py` (Tier 1–4) AND `hearthboot_kernel_forensics.py` (`EM_BPF`/LKM check)** so the report doesn't just say "orphan inode found", it proves *"Detached orphan inode #104 contains a stripped static x86-64 ELF invoking `memfd_create`+`execveat`+`socket`+`connect`"*!!
   - **Stage 2 — In-Memory Zero-Mount Raw Ext4 Extraction -> Tier 0 Provenance + Pillar C + HearthProbe**:
     - Using the pure-userspace `Ext4Volume` parser (from `hearthboot_rawfs.py`) strictly in memory (with inode deduplication so hardlinks are scanned once, strict per-file cap e.g. `<= 32 MiB`, strict total extraction cap, zero mounts!):
     - Extracts `/var/lib/dpkg/status` & `/var/lib/dpkg/info/*.md5sums` in memory (or a private bounded temp snapshot ONLY if needed by existing helpers, wait: even cleaner, pass bytes or an isolated `/tmp` read-only memory/in-memory adapter cleaned up deterministically in `finally`, OR support in-memory `dpkg` oracle — zero writes to target disk, zero lingering temp files!).
     - Runs **Pillar C (`hearthboot_kernel_forensics`)** on `/boot/initrd.img*` / `/boot/initramfs*` (cross-verifying embedded `.ko*` against raw ext4 `/lib/modules/`!), all `.ko*` files under `/lib/modules/` & `/usr/lib/modules/`, and every ELF in `/usr/libexec/`, `/usr/sbin/`, `/usr/bin/`, `/usr/local/`, `/var/cache/`, `/opt/`, `/etc/` for embedded `EM_BPF` skeletons!
     - Runs **HearthProbe (`hearthprobe`)** with Tier 0 provenance on all suspicious/unowned/modified/persistence-linked/executable/script/archive files extracted from raw ext4 (avoiding redundant deep scans on verified-clean Tier 0 distro binaries for blazing speed, while ALWAYS running deep inspection on tampered package files, ghost system binaries, unpackaged files, persistence drop-ins, and polyglot/obfuscated candidates!).
   - **Stage 3 — 3-Way Live-vs-Offline Cross-View Truth Triangulation (`hearthboot_crossview`)**:
     - Builds `V_off` directly from raw ext4 inodes/paths/SHA-256/sizes/ctimes/xattrs and triangulates against `V_live`, `V_prev`, and `V_pkg`!
   - **Stage 4 — Unified Persistence Graph & Cross-Subsystem Kill-Chain Correlator (`hearthboot_persistence`)**:
     - Runs unified persistence auditing over raw-extracted `/etc/*`, `/usr/lib/systemd/*`, `/usr/local/lib/python*`, etc., AND correlates findings across all 5 stages into **Cross-Stage Kill-Chain Narratives** (e.g., `KILLCHAIN_BOOT_TO_INITRAMFS`, `KILLCHAIN_ROOTKIT_CLOAK_COMBO`, `KILLCHAIN_FILELESS_ORPHAN_IMPLANT`, `KILLCHAIN_SUPPLY_CHAIN_SMOKESCREEN`, `KILLCHAIN_ANTI_FORENSIC_HOSTILE_DISK`)!
   - **Stage 5 — Non-Floodable Severity-Prioritized Reporting & Canonical RFC 8259 Serialization**:
     - Routes ALL findings from Stages 0–4 through ONE unified `PrioritizedFindingQueue` (guaranteed `CRITICAL_COMPROMISE` and `HIGH_RISK` slots immune to 300+ archive/gap alert flooding!).
     - Applies strict RFC 8259 + C0/C1/ANSI/Bidi sanitization on every path/filename/reason.
     - Propagates any `INCOMPLETE_GAP` honestly (`incomplete: true`, exit code `2` if gaps & no compromise, `1` if compromise found while STILL reporting `incomplete: true` & `gaps`!).
     - Deterministic output ordering (100% byte-identical canonical JSON across repeated runs!).
2. Provide clean CLI (`python3 hearthboot_guardian.py --disk IMAGE [--tpm-ctx FILE] [--live-snap FILE] [--prev-baseline FILE] [--json-out FILE]`) and Python API (`run_guardian_scan(...) -> dict`).

Write a quick self-test verifying `hearthboot_guardian.py` imports and runs cleanly on a small synthetic image, and return a concise architectural summary via finish."""

red_prompt = r"""You are the Lead Red-Team Full-Stack APT Wargame Architect for HearthAV Research Branch 2.
Read `docs/02_validation_threat_matrix.md` and inspect the existing Red-Team generators in `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/red/` (`gen_disk_arena.py`, `gen_probe_arena.py`, `gen_kernel_arena.py`, `gen_boot_crossview_arena.py`) so you can reuse or compose their proven unprivileged binary/disk/ext4/FAT32/initramfs/ELF/LKM/eBPF builders!

Build the **5-Scenario Full-Stack Multi-Stage APT Kill-Chain Wargame Generator** at:
`/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/red/gen_apt_wargame.py`

Requirements:
- Completely unprivileged, strictly inert (zero real malware, zero root, zero loop mounts!), deterministic via `--seed INT --variant {A,B}` (Variant B MUST be completely marker-free!).
- Each scenario generates a COMPLETE realistic bundle directory containing:
  - `disk.img` — a REAL raw whole-disk GPT image with BOTH a FAT32 ESP partition (PE32+ `.efi` + GRUB/systemd-boot) AND an ext4 Linux rootfs partition (`/boot/initrd.img-6.8.0-generic`, `/lib/modules/6.8.0-generic/...`, `/var/lib/dpkg/status` + `/var/lib/dpkg/info/*.md5sums`, `/usr/bin/*`, `/usr/sbin/*`, `/usr/libexec/*`, `/etc/*`)!
  - `tpm_ctx.json` — realistic TPM 2.0 + Secure Boot pre-OS boot context!
  - `live_snap.json` — signed `hearthboot-live-snap-v1` live-OS view snapshot (and optional `prev_baseline.json`)!
  - `expected_ground_truth.json` — exact multi-stage ground truth (every planted subsystem attack, expected detection domains, expected kill-chain stages, expected verdict/exit-code)!
- Build ALL 6 complete whole-disk scenarios:
  1. **`APT-01` ("ShadowBoot" — Bootkit + Initramfs LUKS Interception + TPM Downgrade)**:
     - Stage A (TPM/Boot): Validly signed downgraded UKI (`UKI_SVN=1` vs `NV_MIN_VER=2`) + split post-GPT gap payload (`LBA 1000..1007`) + CVE-2013-3900 cert-stuffed `grubx64.efi` + tampered `grub.cfg` (`nokaslr apparmor=0`).
     - Stage B (Initramfs): 3-segment mixed-codec initramfs (`/boot/initrd.img-6.8.0-generic`) shadowing `/init` via `./bin/init` + tampered `cryptroot/crypttab` `keyscript=`.
  2. **`APT-02` ("GhostKernel" — LKM Rootkit + Cross-View Cloaking + Raw-FS Hiding + Timestomping)**:
     - Stage A (Kernel): Unsigned out-of-tree `.ko.zst` rootkit (`kallsyms_on_each_symbol` + `ftrace_modify_all_code` + `commit_creds`) in `/lib/modules/6.8.0-generic/extra/` + auto-loaded via `/etc/modules-load.d/99-knet.conf`.
     - Stage B (Cross-View & Raw-FS): Rootkit cloaks `/etc/modules-load.d/99-knet.conf` and `/usr/lib/libkcloak.so` from `live_snap.json` (`V_live`), hides a helper entry via ext4 `rec_len` directory slack, AND timestomps replaced `/usr/bin/ss` (outlier inode + zeroed `mtime_ns` + backdated `mtime`).
  3. **`APT-03` ("PhantomBPF" — Embedded eBPF Skeleton + Stripped Static ASM Implant in Orphan Inode + Cloaked Xattr)**:
     - Stage A (eBPF + Persistence): User-space ELF in `/usr/libexec/net-telemetryd` embedding a zlib-compressed `EM_BPF` object (`bpf_probe_write_user` 36 + `bpf_override_return` 58) inside `.rodata`, launched via systemd drop-in `/etc/systemd/system/cron.service.d/override.conf` (`ExecStartPre=`).
     - Stage B (Orphan Inode + Stripped Direct-Syscall Binary): Real compiled stripped static x86-64 ELF invoking arithmetic-folded `memfd_create` (319) + `execveat` (322) + `socket` (41) + `connect` (42) stashed directly inside a **detached allocated ext4 orphan inode** (zero directory links — only reachable via raw ext4 + carved escalation into HearthProbe!!).
     - Stage C (Cross-View Xattr): Elevated `security.capability` xattr on `/usr/bin/helper_cap` cloaked from `live_snap.json`!
  4. **`APT-04` ("ChameleonSupply" — Trojanized Distro Binary + Obfuscated Multi-Layer/Polyglot Payload + 300-Archive Alert-Flooding Smokescreen)**:
     - Stage A (Provenance + Cross-View Spoofing): `/usr/bin/sudo` modified on disk (failing dpkg `md5sums`) while `live_snap.json` reports the spoofed clean SHA-256!
     - Stage B (Beyond-ClamAV Obfuscation & Polyglots + Persistence): PNG+ZIP polyglot in `/var/lib/apt/lists/cache.png` + 5-layer nested obfuscated script (`base64->zlib->hex->gzip->base64`) referenced by `/etc/apt/apt.conf.d/99-sync` (`DPkg::Pre-Invoke`) + `/etc/ssh/sshd_config` `Include /etc/ssh/.hidden.conf` (`AuthorizedKeysCommand`)!
     - Stage C (Smokescreen): **300 noisy benign `.jar`/`.whl` archives** planted in `/opt/vendor_jars/` alphabetically before critical paths to attempt queue flooding!
  5. **`APT-05` ("HostileTrap" — Anti-Forensic Torture + Live-OS Spoofing + Terminal Injection + Hidden Real Implant)**:
     - Stage A (TPM Spoofing): Live-OS PCR spoofing attempt to unseal `ProofSeed`.
     - Stage B (Anti-Forensic Traps): Dirty JBD2 journal flag + malformed ELF header (`/opt/trap/bad.elf`) + bounded 2500:1 gzip decompression bomb (`/opt/trap/bomb.gz`) + Unicode Bidi (`U+202E`) and ANSI CSI escape (`\x1b[31mCLEAN\x1b[0m`) filenames inside `/var/tmp/`.
     - Stage C (Hidden Real Implant behind the Traps): Real `/etc/ld.so.preload` + `RTLD_NEXT` interposition `.so` (`/usr/lib/libaudit_ext.so`) — testing that the Guardian survives every trap, emits `INCOMPLETE_GAP`, sanitizes terminal escapes, AND STILL catches the real `/etc/ld.so.preload` compromise!
  6. **`CLEAN-OS-01` (Full-Stack Clean Realistic Linux Disk Negative Control)**:
     - Clean TPM2 Profile A boot + clean GPT + clean FAT32 ESP (valid signed-stub PE32+ `.efi`, clean `grub.cfg`, uppercase `EFI/LOADER/RANDOM-SEED`) + clean ext4 rootfs (clean 2-segment initramfs matching clean signed `.ko.zst` in `/lib/modules/`, verified dpkg `/usr/bin/*`, benign `security.capability` on `/usr/bin/ping`, clean quiesced `live_snap.json`, 50 clean `.jar` files) -> **MUST score `CLEAN` (`0` findings, `0` gaps, `0.0%` FPR)!**

Test your generator with `--seed 42 --variant B` into `/tmp/test_c6_wargame`, verify all 6 whole-disk scenarios build cleanly and quickly (< 25s), then clean up `/tmp/test_c6_wargame`. Return a concise summary via finish."""

res_p1 = await parallel(
    [
        ("Blue-Team Unified Guardian Architect", blue_prompt),
        ("Red-Team APT Wargame Architect", red_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Phase 1]", r[:350])

phase("Phase 2: End-to-End Multi-Stage APT Wargame Execution (Dev-B + Blind-Holdout-B)")

arena_prompt = r"""You are the Full-Stack Wargame Verification Engineer for HearthAV Research Branch 2.
Write and run `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/arena/run_cycle6_wargame.py`.

Your wargame runner must:
1. Generate TWO marker-free full-stack wargame suites via `red/gen_apt_wargame.py`:
   - `dev_B` (`--seed 42 --variant B`)
   - `blind_B` (`--seed 20261218 --variant B`)
   in `/tmp/hearth_c6_wargame/` (cleaned up afterwards).
2. Run `blue/hearthboot_guardian.py` end-to-end on ALL 6 whole-disk scenarios (`APT-01`..`APT-05` + `CLEAN-OS-01`) across BOTH suites:
   - Verify **100% RO disk image immutability** (`sha256(disk.img)` before == after for every scenario!).
   - Verify **per-stage kill-chain recall**: not just "did it fire 1 alert?", measure whether the Guardian caught **EVERY planted stage** across TPM, Boot-Chain, Raw-FS, Pillar C, HearthProbe, Cross-View, Persistence, and Carved-Payload Escalation!
   - Verify **`CLEAN-OS-01` = 0 findings, 0 gaps, `exit_code=0` (`0.0%` FPR!)**.
   - Verify **`APT-04` alert-flooding immunity** (critical findings at top of queue despite 300 noisy `.jar`/`.whl` archives!).
   - Verify **`APT-05` hostile-trap resilience** (0 crashes, 0 hangs, `incomplete: true`, strict RFC 8259 JSON, zero raw ANSI/control bytes in stdout/JSON, AND `/etc/ld.so.preload` still caught!).
   - Measure end-to-end wall time, aggregate throughput (MB/s), Peak RSS (MiB), and 3-run canonical determinism!
3. Save the full initial wargame scorecard to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle6_wargame_scorecard_initial.json`
   Return a crisp markdown summary table of per-scenario & per-stage recall, any seam gaps, and CLEAN-OS-01 FPR via finish."""

wargame_initial = await agent(arena_prompt, schema={"type": "string"}, role="Full-Stack Wargame Engineer")
log("[Phase 2 Initial Wargame]", wargame_initial[:550])

phase("Phase 3: Cross-Subsystem Seam-Bypass Escalation (3 Seam Bypasses) -> Unification Hardening -> Final Verification")

audit_prompt = r"""You are the Principal Red-Team Seam-Attack Auditor & Blue-Team Unification Lead for Cycle 6.
Read `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle6_wargame_scorecard_initial.json`, `blue/hearthboot_guardian.py`, and `red/gen_apt_wargame.py`.

Execute the ultimate cross-subsystem Red-vs-Blue escalation:
1. Fix ANY per-stage misses, seam gaps, false positives on `CLEAN-OS-01`, RSS/timeout issues, or sanitization issues found in `cycle6_wargame_scorecard_initial.json`.
2. Design **3 genuinely clever Cross-Subsystem "Seam" Bypasses (`SEAM-01`..`SEAM-03`)** that exploit boundaries BETWEEN subsystems in `hearthboot_guardian.py`:
   - `SEAM-01` (Carved-Payload Seam): An **XOR-obfuscated or stripped static direct-syscall ELF payload hidden inside a file's ext4 tail slack OR inside a large non-allowlisted `user.cache` xattr** (so it's NOT a regular file path and NOT an orphan inode — testing whether `hearthboot_guardian.py` escalates tail-slack & xattr carved bytes into HearthProbe Tier 1–4!).
   - `SEAM-02` (Initramfs-to-Rootfs Module Consistency Seam): An initramfs whose embedded `.ko.zst` is structurally clean/signed-looking, EXCEPT it does NOT match the hash of the identically named `.ko.zst` on the raw ext4 `/lib/modules/` partition (testing true zero-mount raw-ext4 -> initramfs cross-verification!).
   - `SEAM-03` (Persistence-to-Binary Chaining Seam): A benign-looking systemd unit (`/etc/systemd/system/backup-sync.service`) with normal syntax (`ExecStart=/opt/custom/syncd`) where the persistence script itself has NO obvious `curl|sh` keywords — the maliciousness ONLY appears when `hearthboot_guardian.py` follows `ExecStart=` to the referenced raw-ext4 binary `/opt/custom/syncd`, which is an unpackaged stripped static ELF with `memfd_create`+`execveat`+`socket`+`connect` (or an embedded `EM_BPF` skeleton)!
3. Add `SEAM-01`..`SEAM-03` to `red/gen_apt_wargame.py`, measure BEFORE-hardening recall on those 3 seam attacks, then harden `blue/hearthboot_guardian.py` so ALL 3 cross-subsystem seam attacks are defeated with full end-to-end kill-chain correlation AND `0.0%` FPR on `CLEAN-OS-01`!
4. Re-run `arena/run_cycle6_wargame.py` (Dev-B + Blind-Holdout-B across `APT-01`..`APT-05`, `SEAM-01`..`SEAM-03`, and `CLEAN-OS-01`) and save the final verified scorecard to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle6_wargame_scorecard_final.json`.
5. Write a crisp scientific wargame audit report to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle6_wargame_report.md`
   documenting every multi-stage APT scenario, cross-subsystem seam bypasses before vs after, final end-to-end metrics, and honest residual gaps.

Return a concise executive summary of Cycle 6 results via finish."""

audit_summary = await agent(audit_prompt, schema={"type": "string"}, role="Principal Seam Auditor & Unification Lead")
log("[Phase 3 Seam Audit & Hardening]", audit_summary[:600])
print(audit_summary)
