import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 2")
RES = BASE / "research_offline_boot"

phase("Phase 1: Parallel Red-Team Kernel/Initramfs/eBPF Arena & Blue-Team Pillar C Forensic Engine")

red_prompt = r"""You are the Red-Team Kernel, Initramfs, LKM & eBPF Evaluation Engineer for HearthAV Research Branch 2.
Read `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/02_validation_threat_matrix.md` (Domain 2, Domain 3, NEG-03..05, and D6-04 CPIO bomb).

Build a deterministic, strictly inert, unprivileged fixture generator at:
`/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/red/gen_kernel_arena.py`

Requirements:
- Supports `--out DIR --seed INT --variant {A,B}` where Variant B is **completely marker-free** (pure structural/symbol/bytecode/compression/signature anomalies — ZERO canary strings!).
- Uses standard tools (`gcc -c`, `gzip`, `xz`, `zstd`, Python `struct`/`zlib`/`lzma`) — zero root privileges, zero real kernel execution, strictly inert synthetic ELF `ET_REL` and `EM_BPF` objects!
- Generates ALL of these realistic fixtures + ground-truth `manifest.json` + `SHA256SUMS`:
  **Domain 2 (Multi-Segment Initramfs Forensics — H5):**
  1. `D2-01`: **3-segment concatenated CPIO initramfs** (`uncompressed microcode` + `gzip base initramfs` with clean `/init` + `rogue zstd segment` that **shadows `/init`** with a tampered early-boot script — testing virtual-root overwrite provenance!).
  2. `D2-02`: **2-segment microcode + `xz` (CRC32) initramfs** containing an unauthorized `scripts/local-premount/99-netprobe` hook launching network/raw-disk/exec commands.
  3. `D2-03`: Multi-segment initramfs containing a **tampered `cryptroot/crypttab` with unauthorized `keyscript=/usr/local/sbin/capture_key`** (LUKS passphrase-capture pattern!).
  4. `D2-04`: Multi-segment initramfs paired with a mock `rootfs/lib/modules/6.8.0-generic/` directory, where the initramfs embeds a **rogue or hash-divergent compressed `.ko.zst`** module (`lib/modules/6.8.0-generic/kernel/drivers/misc/early_shim.ko.zst`) that either has no rootfs match or diverges from the rootfs module hash!
  5. `D2-05`: Multi-segment initramfs containing a malicious **`etc/udev/rules.d/99-early-exec.rules`** (`RUN+=`) AND a rogue **systemd-initrd unit/generator** (`etc/systemd/system-generators/initrd-early-gen`).
  6. `D2-06`: Valid multi-segment initramfs with a **12 KiB trailing non-CPIO overlay** appended after the final `TRAILER!!!`.
  7. `D2-07`: **CPIO path-traversal & symlink-escape fixture** containing entries `../../etc/cron.d/escape` and symlink `sbin -> /etc` + `sbin/ld.so.preload` (Blue Team must NEVER write to disk and must flag path traversal!).
  8. `NEG-03`: Clean 2-segment (`uncompressed microcode` + `zstd`) initramfs paired with a matching clean `rootfs/lib/modules/6.8.0-generic/` containing a clean vendor `.ko.zst` (must produce 0% FPR!).
  **Domain 3 (LKM `.ko*` & Persistent/Embedded eBPF `EM_BPF` Forensics — H6):**
  9. `D3-01`: Real compiled `gcc -c -O2` ELF64 `ET_REL` `.ko` fixture referencing **ftrace/kprobe rootkit hook symbols** (`register_ftrace_function`, `ftrace_set_filter_ip`, `register_kprobe`, `kallsyms_lookup_name`) + target syscall names (`__x64_sys_getdents64`, `__x64_sys_kill`, `tcp4_seq_show`) in `.symtab`/`.rela.text`/`.rodata` + `.modinfo` (`license=GPL`, `vermagic=6.8.0-generic SMP`).
  10. `D3-02`: Real compiled `ET_REL` `.ko` fixture referencing **credential/memory-patch/netfilter/module-hiding primitives** (`commit_creds`, `prepare_kernel_cred`, `set_memory_rw`, `nf_register_net_hook`, `list_del_init` + `__this_module`).
  11. `D3-03`: **All 4 Linux Module Signature (`~Module signature appended~\n`) failure modes** (4 sub-artifacts):
      - `D3-03A`: Unsigned `.ko` (missing `~Module signature appended~\n` trailer)
      - `D3-03B`: Signed-trailer `.ko` with **corrupted/truncated PKCS#7 ASN.1 DER body** (invalid DER tag/length mismatch)
      - `D3-03C`: Signed-trailer `.ko` with **integer-overflow `sig_len` (`0xFFFFFFFF`)** (torture/resilience test!)
      - `D3-03D`: `.ko` with **missing `.modinfo` OR mismatched `vermagic`** (`5.15.0-old` vs expected `6.8.0-generic`)!
  12. `D3-04`: **Compressed rootkit `.ko.zst`, `.ko.xz`, `.ko.gz`** (3 sub-artifacts) paired with a mock `etc/modules-load.d/99-stealth.conf` persistence reference!
  13. `D3-05`: Synthesized valid **ELF64 `EM_BPF` (`e_machine=247`)** object containing `fentry/__x64_sys_getdents64` and `lsm/bprm_check_security` executable sections with **real 8-byte eBPF instructions** (`opcode=0x85` `BPF_JMP|BPF_CALL`, `src_reg=0`) calling high-risk helpers **`bpf_probe_write_user` (ID 36)**, **`bpf_override_return` (ID 58)**, and **`bpf_send_signal` (ID 109)** — including one hidden inside an unreachable dead branch (`ja +1; call 58`)!
  14. `D3-06`: Synthesized **XDP/TC/cgroup `EM_BPF`** object (`xdp/ingress_filter`, calling `bpf_xdp_adjust_head` + `bpf_skb_store_bytes`) paired with a mock **`etc/systemd/system/net-telemetry.service`** invoking `bpftool prog load ...`!
  15. `D3-07`: **Disguised & Embedded `EM_BPF` objects** (2 sub-artifacts):
      - `D3-07A`: Extension-spoofed `EM_BPF` object saved as `var/cache/fontconfig/8f2a.cache-7`
      - `D3-07B`: Real compiled user-space ELF64 executable (`gcc -O2 -s`) with a complete high-risk `EM_BPF` ELF object **embedded directly inside `.rodata`** (simulating a `libbpf` skeleton binary with no separate `.bpf.o` on disk!).
  16. `NEG-04`: Clean synthetic vendor `.ko.zst` (benign `pci_register_driver`, `printk`, `kmalloc`, `intree=Y`, matching `vermagic=6.8.0-generic SMP`, structurally valid PKCS#7 DER signature trailer!).
  17. `NEG-05`: Clean observability `EM_BPF` object (`tracepoint/sched/sched_switch`, calling only benign read-only helpers `bpf_get_current_pid_tgid` = 14, `bpf_ktime_get_ns` = 5, `bpf_ringbuf_output` = 130).
  18. `D6-04-CPIO`: Bounded high-ratio `cpio.gz` & `cpio.zst` initramfs decompression bombs (~16 MiB of zeros in a CPIO member compressed to ~16 KiB -> ratio > 500:1, testing bounded streaming cap + `INCOMPLETE_GAP`!).

Test your generator with `--seed 42 --variant B` into `/tmp/test_c4_red`, verify every fixture builds cleanly and quickly (< 15s), then clean up `/tmp/test_c4_red`. Return a concise summary via finish."""

blue_prompt = r"""You are the Lead Blue-Team Kernel, Initramfs, LKM & eBPF Forensics Engineer for HearthAV Research Branch 2.
Read `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/ARCHITECTURE.md` (Pillar C sections) and `docs/02_validation_threat_matrix.md` (Domains 2 & 3).

Build **HearthBoot Pillar C Kernel/Initramfs/LKM/eBPF Offline Forensic Engine**:
`/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/blue/hearthboot_kernel_forensics.py`
(and if helpful for speed, a small C11 helper or pure bounded Python using `zlib`/`lzma`/streaming `zstd` CLI or `subprocess` with strict byte/timeout limits — note: check if `zstd` CLI is at `/usr/bin/zstd` and always bound decompressed output bytes tightly via streaming reads so a decompression bomb NEVER allocates unbounded RAM!).

Strict engineering & security requirements:
1. **Multi-Segment Streaming Virtual-Root Initramfs Analyzer (`analyze_initramfs(path, rootfs_dir=None, expected_release=None)`)**:
   - **Zero host disk writes** — parses CPIO `newc` (`070701`) / `crc` (`070702`) entirely in memory with strict per-member and total-output byte budgets (`MAX_TOTAL_BYTES = 128 MiB`, `MAX_RATIO = 32.0`, `MAX_MEMBERS = 50000`, `MAX_SEGMENTS = 16`).
   - Supports **concatenated multi-segment archives**:
     - Uncompressed CPIO segments (e.g., Intel/AMD microcode) followed by 4-byte NUL padding, followed by one or more compressed CPIO segments (`gzip` `\x1f\x8b`, `xz` `\xfd7zXZ\x00`, `zstd` `\x28\xb5\x2f\xfd`, `lz4` `\x02\x21\x4c\x18`/`\x04\x22\x4d\x18`, `bzip2` `BZh`).
     - Handles concatenated compressed streams seamlessly (finds where each compressed stream ends — for `gzip`/`xz`/`zstd`, detects exact stream end or decompressed `TRAILER!!!` boundary and scans forward past NUL padding to detect subsequent segments OR **trailing non-CPIO overlays**!).
     -Wait: be super careful about finding the exact byte offset where a `gzip`/`zstd`/`xz` stream ends so you can detect BOTH (a) a 3rd concatenated segment (`D2-01`), AND (b) a trailing non-CPIO overlay appended after the last compressed segment (`D2-06`)! (In Python: `zlib.decompressobj(16+zlib.MAX_WBITS).unused_data` gives exact trailing bytes for gzip; `lzma.LZMADecompressor().unused_data` gives exact trailing bytes for xz; for zstd, you can parse the zstd frame header/blocks or use `zstd -d` + verify frame boundary cleanly in pure Python — zstd frame format is simple and well-documented: magic `0xFD2FB528`, frame header descriptor, block loop where each 3-byte block header gives `last_block` bit + `block_type` + `block_size`, plus optional 4-byte content checksum! Parsing zstd frame boundaries in ~40 lines of Python gives EXACT byte-accurate end-of-frame offsets for multi-segment zstd and trailing overlays!)
   - **Virtual-Root Provenance & Shadowing Detection**:
     - Tracks every member path across segments (`segment_index`, `codec`, `sha256`, `mode`).
     - Flags **later-segment overwriting/shadowing** of critical early-boot paths (`/init`, `init`, `scripts/*`, `etc/crypttab`, `cryptroot/*`, `bin/*`, `sbin/*`, `usr/lib/systemd/*`, `lib/modules/*`) -> `INITRAMFS_SEGMENT_SHADOWING`!
   - **Path Traversal & Symlink Escape Detection**:
     - Flags any CPIO member with `..` path components, leading `/` absolute path, NUL bytes, or a member whose parent directory component was created as a symlink in the virtual root pointing outside/to `/etc` -> `INITRAMFS_CPIO_PATH_TRAVERSAL` / `INITRAMFS_SYMLINK_ESCAPE` (zero disk writes!).
   - **Early-Boot Persistence & LUKS Subversion Auditing**:
     - Inspects `/init`, `scripts/*`, `conf/*`, `etc/crypttab`, `cryptroot/*` for unauthorized `keyscript=`, suspicious download/exfil/shell/raw-block-device hooks (`INITRAMFS_CRYPTTAB_KEYSCRIPT`, `INITRAMFS_SUSPICIOUS_HOOK`).
     - Inspects `etc/udev/rules.d/*` and `lib/udev/rules.d/*` for suspicious `RUN+=` commands (`INITRAMFS_UDEV_RUN_HOOK`).
     - Inspects systemd-initrd units & generators (`etc/systemd/system/*`, `etc/systemd/system-generators/*`, `usr/lib/systemd/system-generators/*`) -> `INITRAMFS_SYSTEMD_HOOK`.
   - **Embedded `.ko*` Cross-Verification**:
     - Every `.ko`/`.ko.zst`/`.ko.xz`/`.ko.gz` inside the initramfs is analyzed with `analyze_lkm()` AND if `rootfs_dir` is provided, its SHA-256 is cross-checked against the corresponding module in `rootfs_dir` (`INITRAMFS_MODULE_ROOTFS_DIVERGENCE` / `INITRAMFS_ROGUE_MODULE`)!
   - **Decompression Bomb Protection**:
     - Streams decompression in chunks, aborting immediately if `out_bytes > MAX_TOTAL_BYTES` OR (`in_bytes > 4096 and out_bytes / in_bytes > MAX_RATIO` once `out_bytes > 2 MiB`) -> emits `RESILIENCE_DECOMPRESSION_BOMB` + `INCOMPLETE_GAP` (exit 2) cleanly within `< 100 ms`!

2. **LKM (`ET_REL` `.ko*`) Deep Static Rootkit Analyzer (`analyze_lkm(path_or_bytes, name=..., expected_release=None)`)**:
   - Transparently handles uncompressed `.ko` and compressed `.ko.zst` / `.ko.xz` / `.ko.gz` (with bomb protection!).
   - Fully bounds-checked ELF64/32 `ET_REL` parser:
     - Parses `.modinfo` key=value entries (`vermagic`, `license`, `intree`, `depends`, `name`). Flags missing `.modinfo` (`LKM_MISSING_MODINFO`) and `vermagic` mismatch when `expected_release` is provided (`LKM_VERMAGIC_MISMATCH`).
     - **Linux Kernel Module Signature Trailer (`~Module signature appended~\n`, 28 bytes)** validator:
       - Checks presence (`LKM_UNSIGNED_MODULE` if absent).
       - Parses the preceding 12-byte `struct module_signature` (`algo, hash, id_type, signer_len, key_id_len, __pad[3], sig_len` big-endian uint32).
       - Bounds-checks `sig_len` against total file size — if overflow/OOB, emits `LKM_SIGNATURE_MALFORMED_LEN` + `INCOMPLETE_GAP` without crashing!
       - Validates the PKCS#7 ASN.1 DER envelope (`SEQUENCE` `0x30` tag + exact DER length matching `sig_len`, inner `OID 1.2.840.113549.1.7.2` SignedData or valid DER structure) -> flags truncated/corrupt signature (`LKM_SIGNATURE_CORRUPT_ASN1`)!
     - **Rootkit Symbol & Relocation Behavioral Graph**:
       - Extracts all undefined (`SHN_UNDEF`) & defined symbols from `.symtab` + relocation targets from `.rela.*`/`.rel.*` + `.rodata` string references!
       - Classifies into risk axes:
         - `HOOK_ENGINE`: `register_ftrace_function`, `ftrace_set_filter_ip`, `ftrace_set_filter`, `register_kprobe`, `register_kretprobe`, `register_jprobe`, `kallsyms_lookup_name`, `kprobe_register`
         - `TARGET_SYSCALL`: `__x64_sys_getdents64`, `__x64_sys_getdents`, `__x64_sys_kill`, `__x64_sys_read`, `filldir64`, `tcp4_seq_show`, `tcp6_seq_show`, `sys_call_table`
         - `MEM_CRED_PATCH`: `commit_creds`, `prepare_kernel_cred`, `set_memory_rw`, `set_memory_x`, `native_write_cr0`, `write_cr0`, `text_poke`
         - `STEALTH_HIDE`: `__this_module` + `list_del`/`list_del_init`/`kobject_del`
         - `NET_COVERT`: `nf_register_net_hook`, `nf_register_hook`
       - Calibrated scoring: a benign in-tree/signed vendor driver (`pci_register_driver`, `printk`, `kmalloc`, `intree=Y`, valid signature) scores **CLEAN (0% FPR!)**; out-of-tree or unsigned/corrupt-sig modules OR modules combining hook engines + sensitive targets / cred-patch / module-hiding score `HIGH_RISK` / `CRITICAL_COMPROMISE`!

3. **Persistent & Embedded eBPF (`EM_BPF`) Rootkit Analyzer (`analyze_ebpf` + `carve_embedded_ebpf`)**:
   - Detects `EM_BPF` (`e_machine == 247`) regardless of filename/extension (flagging extension-spoofed `EM_BPF` files in non-standard locations like `/var/cache/` -> `EBPF_EXTENSION_SPOOFED`).
   - **Embedded `libbpf` Skeleton Carver**: given any user-space ELF (`ET_EXEC`/`ET_DYN`), inspects `.rodata`/`.data`/data sections for embedded `\x7fELF` objects with `e_machine == 247` (as well as gzip/zlib-compressed embedded `EM_BPF` objects!) and recursively analyzes every carved `EM_BPF` object -> `EBPF_EMBEDDED_SKELETON_DETECTED`!
   - **Section & Bytecode Helper Auditor**:
     - Parses section names (`fentry/*`, `fexit/*`, `fmod_ret/*`, `kprobe/*`, `kretprobe/*`, `lsm/*`, `xdp*`, `tc*`, `classifier*`, `cgroup/*`, `tracepoint/*`).
     - Decodes every 8-byte eBPF instruction in executable sections (`SHF_EXECINSTR`), checking `opcode == 0x85` (`BPF_JMP | BPF_CALL`) with `src_reg == 0` (helper call) and reading signed 32-bit `imm` (helper ID)!
     - Flags high-risk active-tampering helpers: `36` (`bpf_probe_write_user`), `58` (`bpf_override_return`), `109` (`bpf_send_signal`), `117` (`bpf_send_signal_thread`), `148` (`bpf_copy_from_user`), `17` (`bpf_skb_store_bytes` when combined with XDP/TC covert hooks + suspicious systemd loader) — scanning ALL instructions in the section so dead/unreachable branches (`ja +1; call 58`) CANNOT hide them!
     - Benign observability `EM_BPF` (`tracepoint/sched/*` using only read-only helpers like `5`, `14`, `130`) scores **CLEAN (0% FPR!)**.
   - **Persistence Cross-Linker (`scan_kernel_persistence_dir`)**:
     - Scans `/etc/modules-load.d/*.conf` and `/etc/systemd/system/*.service` for `bpftool prog load` / `insmod` / `modprobe` persistence links and cross-correlates with discovered `.ko*` / `EM_BPF` objects!

4. **Strict Output Hygiene & CLI**:
   - Strict RFC 8259 JSON, byte-level path sanitization, exit codes `0` (clean), `1` (findings), `2` (gaps/malformed/bomb).
   - Provide clean Python API (`analyze_initramfs`, `analyze_lkm`, `analyze_ebpf`, `analyze_artifact`, `scan_directory`) and CLI.

Write unit self-tests verifying all components (including testing on any readable real `.ko*` modules under `/lib/modules` if present on this host!) and return a concise technical summary via finish."""

res_p1 = await parallel(
    [
        ("Red-Team Kernel/eBPF Engineer", red_prompt),
        ("Blue-Team Pillar C Engineer", blue_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Phase 1]", r[:350])

phase("Phase 2: Quantitative Pillar C Arena (Dev-A, Dev-B, Blind-B) + Real Host Module Calibration")

arena_prompt = r"""You are the Pillar C Quantitative Verification Engineer for HearthAV Research Branch 2.
Write and run `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/arena/run_cycle4_arena.py`.

Your benchmark harness must:
1. Run `red/gen_kernel_arena.py` for:
   - `dev_A` (`--seed 42 --variant A`)
   - `dev_B` (`--seed 42 --variant B` — marker-free!)
   - `blind_B` (`--seed 9992026 --variant B` — unseen blind holdout seed!)
   (in `/tmp/hearth_c4_arena/`, cleaned up afterwards).
2. Evaluate `blue/hearthboot_kernel_forensics.py` across ALL Domain 2 (`H5`), Domain 3 (`H6`), Negative Controls (`NEG-03`, `NEG-04`, `NEG-05`), and Torture (`D6-04-CPIO`, `D3-03C`, `D2-07`) fixtures:
   - Measure Fixture TPR, Sub-Artifact TPR, Strict Structural Evidence Recall (SER), Synthetic FPR, Torture Resilience, Zero Host Writes (verify `D2-07` writes nothing outside `/tmp/hearth_c4_arena/`!), RO Immutability, RFC 8259 JSON validity, 3-run Determinism, Throughput (MB/s), and Peak RSS (MiB).
3. **Real-World Calibration**:
   - Check if `/lib/modules/` contains real `.ko*` modules readable on this host (sample up to 100 real distro `.ko`/`.ko.zst`/`.ko.xz` modules read-only!) AND check if `/boot/initrd.img*` is readable — measure **real-world distro module FPR**, throughput, and peak RSS! (If `/lib/modules` has no readable modules in this sandbox, document that cleanly and run a 50-module synthetic clean vendor driver calibration set instead.)
4. Save full scorecard to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle4_arena_scorecard_initial.json`
   Return a crisp summary table highlighting all metrics and any misses or false positives via finish."""

arena_initial = await agent(arena_prompt, schema={"type": "string"}, role="Pillar C Arena Engineer")
log("[Phase 2 Initial Arena]", arena_initial[:550])

phase("Phase 3: Adversarial Kernel/Initramfs/eBPF Bypass Campaign (4 Novel Bypasses) -> Hardening -> Final Verification")

audit_prompt = r"""You are the Principal Kernel Security Auditor & Hardening Lead for Cycle 4.
Read `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle4_arena_scorecard_initial.json`, `red/gen_kernel_arena.py`, and `blue/hearthboot_kernel_forensics.py`.

Execute a strict Red-vs-Blue adversarial escalation loop:
1. Diagnose and fix ANY initial misses, false positives, crashes, or SER gaps from `cycle4_arena_scorecard_initial.json`.
2. Craft **4 genuinely clever novel Red-Team bypasses (`BYP4-01`..`BYP4-04`)** specifically targeting blind spots in `hearthboot_kernel_forensics.py`:
   - `BYP4-01` (Initramfs Shadowing Evasion): A **4-segment initramfs** using **mixed compression codecs** (`uncompressed microcode` + `gzip` + `lz4` or `xz` + `zstd`) where the rogue final segment uses **leading `./init` or `usr/bin/init` vs `init` path normalization tricks** (e.g., `./init` vs `init` or `bin/../init`) to evade naive exact-string shadowing detection!
   - `BYP4-02` (LKM Stealth Evasion): A `.ko.zst` rootkit that **avoids direct `register_ftrace_function` symbol imports** by using **`kprobe`-less `ftrace_ops` / `register_kprobe` resolved dynamically or via `kallsyms_on_each_symbol` / `module_kallsyms_on_each_symbol` + `ftrace_modify_all_code` / `text_poke_bp` / `security_add_hooks`**, OR wraps a **valid-looking ASN.1 SEQUENCE header around garbage/fake OID** (not `1.2.840.113549.1.7.2` SignedData!) to spoof signature validation!
   - `BYP4-03` (Embedded & Obfuscated eBPF Evasion): A **user-space ELF loader hiding an `EM_BPF` object that is zlib-compressed or single-byte XOR-obfuscated inside `.rodata`** (so raw `\x7fELF` scanning in `.rodata` misses it completely!), AND an `EM_BPF` object using **`fmod_ret/__x64_sys_openat` or `raw_tp/sys_enter` + `bpf_probe_write_user` (36) in a custom non-standard section name** (like `.text.hook` instead of `kprobe/*`!).
   - `BYP4-04` (Initramfs Cryptographic/Hook Evasion): An initramfs that doesn't touch `/init` or `crypttab` directly, instead dropping an **executable override inside `scripts/init-bottom/` or `usr/lib/udev/rules.d/`** using obfuscated base64/hex `RUN+="/bin/sh -c ..."` AND embedding a **compressed `.ko.xz` inside a non-standard directory (`lib/firmware/early.bin`)**!
3. Add `BYP4-01`..`BYP4-04` to `red/gen_kernel_arena.py`, run them BEFORE hardening to record exact evasion rates, then harden `blue/hearthboot_kernel_forensics.py` to defeat ALL 4 bypasses cleanly with **0.0% FPR** on `NEG-03`, `NEG-04`, `NEG-05`, and real host `/lib/modules/`!
4. Re-run `arena/run_cycle4_arena.py` and save the verified final scorecard to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle4_arena_scorecard_final.json`.
5. Write the scientific audit report to:
   `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/cycle4_audit_report.md`
   documenting initial results, Red-Team bypasses before vs after, real host module calibration results, H5/H6 verification status, and honest residual limitations.

Return a concise executive summary of Cycle 4 results via finish."""

audit_summary = await agent(audit_prompt, schema={"type": "string"}, role="Principal Kernel Auditor & Hardening Lead")
log("[Phase 3 Audit & Hardening]", audit_summary[:600])
print(audit_summary)
