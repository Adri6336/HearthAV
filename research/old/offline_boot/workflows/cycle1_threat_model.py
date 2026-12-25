import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 2")
OUT = BASE / "research_offline_boot" / "docs"
OUT.mkdir(parents=True, exist_ok=True)

phase("Phase 1: Parallel Defensive Research & Architecture")

specialists = [
    (
        "Offline Stack Auditor",
        OUT / "01_existing_stack_audit.md",
        """You are the Lead Offline Forensic Stack Auditor for HearthAV (an open-source GPLv2 Linux antivirus project).
Read the existing offline verification, recovery, and inspection source files in `/home/self/Repo/Security/HearthAV Research 2/HearthAV/`:
- `offline.py`, `offline-reader.c`, `recovery.py`, `PLATFORM.md`, `RECOVERY.md`, `inspection.py`, `scanner.py`, and `core/bins/hearth-recovery/src/main.rs`.
Produce a rigorous, scholarly defensive engineering audit covering:
1. Existing offline security invariants (descriptor pinning, O_PATH, openat2, privilege dropping, read-only device-mapper views, noload mounting) that must be preserved.
2. Architectural coverage gaps for deep OS compromise detection: manual recovery workflow friction, kernel VFS filesystem-driver parsing exposure, absence of raw disk/GPT/MBR/gap/FAT32/ext4-metadata/orphan-inode/journal/slack inspection, absence of initramfs unpacking, absence of static kernel-module (.ko) and eBPF ELF (.bpf.o) structural inspection, absence of distribution package-database provenance verification, ClamAV signature/size/sampling limitations, and absence of live-vs-offline cross-view integrity verification.
3. Concrete parser and boundary edge cases in `offline.py`, `offline-reader.c`, `recovery.py`, and `inspection.py` that defensive hardening should close.
Write the complete audit to `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/01_existing_stack_audit.md` and return a concise summary via finish."""
    ),
    (
        "Adversarial QA Validation Designer",
        OUT / "02_validation_threat_matrix.md",
        """You are the Principal Antivirus Evaluation & Synthetic Benchmark Designer for HearthAV (an open-source Linux defensive security project).
Design a rigorous, scientific **Defensive Evaluation Matrix** specifying strictly inert, harmless synthetic test fixtures (analogous to EICAR test files and benign mock disk images containing harmless marker strings) to test whether an offline Linux pre-OS integrity scanner can detect deep system tampering and evasive file structures. Do NOT design functional malware or real exploit payloads; specify only inert, safe, deterministic test artifacts and forensic structural indicators across 6 evaluation domains:
1. Boot-Chain & Partition Integrity Fixtures: mock MBR/VBR changes, unexpected data placed in the unallocated post-GPT gap (LBA 34-2047), mock PE/COFF UEFI `.efi` fixtures with missing/invalid signatures, W+X sections, or appended overlays, mock GRUB/systemd-boot config tampering, and mock offline-environment spoofing scenarios.
2. Initramfs & Boot-Stage Fixtures: mock multi-segment CPIO archives (gzip/xz/zstd) with unauthorized extra `/init` hooks, modified crypttab/initramfs scripts, or unexpected `.ko` / udev rule entries inside an initramfs image.
3. Kernel Module & eBPF Object Structural Fixtures: harmless synthetic relocatable ELF `.ko` test fixtures containing mock symbol references (e.g., ftrace/kprobe/kallsyms/module-list symbols) or tampered module signature trailers, plus harmless synthetic `EM_BPF` ELF object fixtures representing unauthorized persistent BPF programs.
4. Raw Ext4 & FAT32 Forensic Discrepancy Fixtures: disk images created with `mkfs.ext4` and `debugfs` / Python containing unlinked/orphan inodes, hidden directory-entry slack anomalies, hidden extended-attribute (`user.*`/`trusted.*`) data, file tail slack data, timestamp/inode-order inconsistencies, and simulated live-vs-offline directory view discrepancies.
5. Obfuscated, Polyglot & Multi-Language Inert File Corpus (Evaluating Beyond ClamAV): inert test files containing harmless marker tokens wrapped in multi-byte XOR, rolling transforms, nested Base64/Hex/Zlib/Gzip/XZ/Zstd, PNG/ZIP/PDF/ELF polyglot & overlay structures, `patchelf`-style DT_NEEDED/DT_RUNPATH modifications, stripped statically linked C/assembly/mock-Go/mock-Rust/WASM/Lua/Python-bytecode benign test binaries invoking specific benign syscall sequences (for testing static syscall capability extraction).
6. Scanner Resilience & Fuzzing Fixtures: malformed ext4 extent loops, FAT32 cluster cycles, bounded compression-ratio test archives, malformed ELF/PE headers, extreme path lengths, and terminal-control-character filenames to validate fail-closed bounded resource handling.
Write the full Defensive Evaluation Matrix to `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/02_validation_threat_matrix.md` and return a concise summary via finish."""
    ),
    (
        "Pre-OS Bootloader Architect",
        OUT / "03_hearthboot_architecture.md",
        """You are the Principal Pre-OS Bootloader & Measured-Boot Architect for HearthAV Research Branch 2.
Design **"HearthBoot"** — a fire-and-forget, zero-cloud, cryptographically verifiable Linux offline pre-OS integrity & compromise-detection architecture for ordinary Linux desktops without requiring an external SOC or manual USB preparation.
Cover thoroughly and honestly:
1. Fire-and-Forget Boot Orchestration: Signed Unified Kernel Image (UKI) residing in a dedicated read-only measured Guardian slot, triggered via scheduled or on-demand UEFI `BootNext` one-shot cold-boot scan, with hardware watchdog automatic fallback to the normal OS and strict read-only target disk handling.
2. Anti-Spoofing & Measured-Boot Verification (when the live OS might already be untrusted):
   - UEFI Secure Boot (Custom PK/KEK/db or Shim+MOK) verifying the Guardian UKI.
   - TPM2 Measured Boot (PCR 0, 2, 4, 7, 8, 9, 11) + TPM2 NV monotonic anti-rollback counter + sealed Guardian Attestation Key (AK) that unseals only under the genuine Guardian PCR state.
   - Local User-Verifiable Proof of Authenticity (TPM-sealed local TOTP / short authentication string / visual identicon derived from the TPM-sealed secret + current boot nonce so a spoofed userspace screen cannot forge authenticity).
   - Honest hardware trust-boundary analysis: clear delineation of what UKI + TPM2 covers vs. when external write-protected recovery media on separate hardware is still required (e.g., suspected SPI flash / SMM / platform firmware tampering).
3. Zero-Mount Userspace Forensic Isolation: Reading target block devices directly via `O_RDONLY` / read-only DM views and parsing MBR/GPT/FAT32/ext4/LUKS2 metadata in memory-bounded, seccomp+Landlock sandboxed userspace parsers without invoking host kernel filesystem drivers on untrusted target partitions.
4. Live-vs-Offline Differential ("Cross-View Truth") Protocol: Signed periodic live-OS inventory snapshots compared against offline raw-disk truth to detect hiding anomalies deterministically.
Write the complete specification to `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/03_hearthboot_architecture.md` and return a concise summary via finish."""
    ),
    (
        "Deep File Investigation Scientist",
        OUT / "04_hearthprobe_deep_engine.md",
        """You are the Principal Static Analysis & File Forensics Scientist for HearthAV Research Branch 2.
Design **"HearthProbe"** — a comprehensive, fast, zero-cloud offline file investigation engine designed to go far beyond ClamAV signatures by robustly inspecting obfuscated content, diverse programming languages/runtimes (C, C++, Go, Rust, Nim, Zig, WASM, Lua, Python/bytecode, Bash/Perl/JS, raw assembly), polyglots, and previously unseen threats.
Design concrete, implementable, mathematically grounded tiers (C11 + Python, zero cloud, bounded RAM suitable for a pre-OS initramfs):
1. **Tier 0 — Cryptographic OS & Package Provenance Oracle**: Parse offline `/var/lib/dpkg/status` + `/var/lib/dpkg/info/*.md5sums` (plus RPM/Pacman design), verify ELF `.note.gnu.build-id` / `.note.package`, and classify every scanned file into `{Verified Package File, Tampered Package File, Unowned System-Path Binary ("Ghost Binary"), User/Unpackaged File}` to slash false positives on distro binaries while flagging altered system files deterministically.
2. **Tier 1 — Fast Native Structural & Information-Theoretic Triage (C11)**: Sliding-window Shannon entropy, byte chi-squared uniformity, Markov byte-bigram divergence, LZ/zlib compression-ratio delta (separating normal compressed media/archives from packed/encrypted executables), polyglot & trailing-overlay detection (ELF/PE/PNG/ZIP/PDF), and ELF structural invariants (missing/corrupted section headers, W+X segments, entry-point anomalies, DT_NEEDED/DT_RUNPATH anomalies, packer fingerprints).
3. **Tier 2 — Language-Agnostic Direct Syscall & Capability Graph Extraction**: Disassembling/scanning executable code segments of stripped, statically linked x86-64 ELF binaries (including Go, Rust, Nim, Zig, C, raw ASM with zero libc imports) for `syscall` (`0f 05`) / `int 0x80` (`cd 80`) sites using bounded backward register-state dataflow (`mov eax/rax, imm`, `xor`, `push/pop`, immediate folding) to recover the exact Linux syscall capability vector, combined with runtime/language fingerprinting (Go `pclntab`/buildinfo, Rust metadata, WASM import/export sections, PyInstaller/embedded-archive detection).
4. **Tier 3 — Bounded Universal De-Obfuscation Pipeline**: Single-byte and multi-byte XOR key recovery (Index of Coincidence + byte-frequency scoring), rolling transform detection, nested Base64/Base32/Base85/Hex/Octal/Escape/Reversed/String-Join/Zlib/Gzip/XZ/Zstd peeling under strict byte/depth/time budgets, plus token/AST-level script capability extraction across Bash, Python, Perl, Lua, JS, Awk.
5. **Tier 4 — Calibrated Evidence-Graph & Bayesian Risk Scorer**: Explainable, deterministic fusion of Provenance + Structural/Info-Theory + Syscall Capability Graph + De-Obfuscated Primitives + Persistence Context into calibrated verdicts (`CLEAN`, `SUSPICIOUS`, `HIGH_RISK`, `CRITICAL_COMPROMISE`, `INCOMPLETE_GAP`).
Write the full scientific design to `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/04_hearthprobe_deep_engine.md` and return a concise summary via finish."""
    ),
]

async def run_if_missing(item):
    role, path, prompt = item
    if path.exists() and path.stat().st_size > 500:
        return f"Cached: {path.name}"
    return await agent(prompt, schema={"type": "string"}, role=role)

reports = await parallel(specialists, run_if_missing)

for (role, _, _), rep in zip(specialists, reports):
    log(f"[{role}] {rep[:300]}")

phase("Phase 2: Principal Synthesis & Formal Hypothesis Matrix")

synthesis_prompt = """You are the Principal Research Director for HearthAV Research Branch 2.
Read the four completed specialist design documents in `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/`:
- `01_existing_stack_audit.md`
- `02_validation_threat_matrix.md`
- `03_hearthboot_architecture.md`
- `04_hearthprobe_deep_engine.md`

Produce two authoritative master documents:
1. `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/ARCHITECTURE.md` — cohesive master blueprint uniting HearthBoot (Pre-OS Offline Bootloader + TPM2 Attestation + Zero-Mount Raw Disk Forensics) and HearthProbe (Novel Deep Offline File Investigation Engine Beyond ClamAV), including explicit trust boundaries and honest engineering limits.
2. `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/HYPOTHESES_AND_TEST_MATRIX.json` — valid JSON containing 12 concrete, falsifiable scientific hypotheses (H1 through H12) spanning all 6 pillars, each with: `id`, `pillar`, `statement`, `red_team_test`, `blue_team_mechanism`, `quantitative_target` (TPR, FPR, throughput, memory, fuzz resilience), and `status` ("open").

Validate that `HYPOTHESES_AND_TEST_MATRIX.json` parses cleanly as valid JSON before calling finish. Return a concise executive summary of the unified architecture and the 12 hypotheses via finish."""

summary = await agent(
    synthesis_prompt,
    schema={"type": "string"},
    role="Principal Research Director",
)
log("Cycle 1 Synthesis complete:", summary[:500])
print(summary)
