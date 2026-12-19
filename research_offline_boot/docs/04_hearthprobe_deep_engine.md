# HearthProbe: Deep Offline Static Analysis & File Forensics Engine

**Document ID:** `HAB2-DOC-04`  
**Program:** HearthAV Research Branch 2 — Pre-OS / Offline Bootloader Forensics & Deep File Investigation  
**Pillar:** Pillar D (`D_deep_file_engine_beyond_clamav`)  
**Target Environment:** Trusted pre-OS initramfs / offline read-only recovery image (zero cloud, bounded RAM, x86-64 primary with AArch64 portability)  
**Implementation Stack:** C11 (`hearthprobe-core`, static musl-compatible) + Python 3 (`hearthprobe-py`, bounded AST/script/fusion layer)

---

## 1. Executive Summary & Architectural Positioning

### 1.1 Why Signature Engines & Shallow Heuristics Structurally Fail
Traditional offline antivirus scanners—including `libclamav` (currently isolated in HearthAV's `engine.c`) and shallow textual-projection heuristics (`inspection.py`)—fail systematically against modern Linux APT payloads, rootkits, and zero-day implants for five structural reasons:

1. **Signature Brittleness:** Byte/hash/YARA signatures require prior sample capture. Trivial recompilation, single-byte XOR keys, minor Go/Rust toolchain version bumps, or custom packers invalidate every signature deterministically.
2. **Import-Table Blindness:** Modern offensive implants written in **Go, Rust, Zig, Nim, musl-static C, and raw assembly** ship as stripped static ELF binaries with zero `DT_NEEDED` libraries and zero `.dynsym` entries. Tools relying on libc symbol imports (`socket`, `connect`, `ptrace`, `execve`) observe an empty surface.
3. **Format & Polyglot Ambiguity:** ClamAV's magic-first dispatcher stops at the outer container when an attacker hides an ELF, script, or archive inside a valid PNG post-`IEND` overlay, a prepended ZIP polyglot, a PDF object stream, a PyInstaller `CArchive`, or an unmapped ELF section cave.
4. **Obfuscation & Encoding Depth:** Multi-byte XOR, rolling transforms, chained Base64/Base85/Hex/Octal/Compression layers, variable-concatenation scripts, and bytecode containers (`.pyc`, `.wasm`, Lua bytecode) bypass fixed-pattern regexes without executing the sample.
5. **The Base-Rate Fallacy on Full-Disk Offline Scans:** A typical Linux root volume holds $150{,}000\text{--}400{,}000$ files, of which $>97\%$ are distribution-packaged files (including legitimate stripped Go/Rust tools, compressed `.ko.zst` kernel modules, JIT compilers, and media files). Without OS package provenance, any sensitive heuristic generates thousands of false positives; dialing thresholds down to suppress noise blinds the engine to stealthy threats.

### 1.2 The HearthProbe Design Philosophy
**HearthProbe** is a five-tier, deterministic, zero-cloud static forensics engine engineered to run inside a **pre-OS initramfs** or **offline read-only recovery environment**. Rather than asking *"does this file match a known malware byte string?"*, HearthProbe answers five falsifiable forensic questions:

1. **Provenance (Tier 0):** *Should this file exist here, and does it match the OS package database and embedded build/package cryptographic metadata?*
2. **Information-Theoretic & Structural Integrity (Tier 1):** *Do the file's entropy profile, byte uniformity, Markov transition statistics, compression ratio, format boundaries, and ELF/PE/container invariants match a legitimate artifact of its declared type?*
3. **Kernel-Boundary Capability & Runtime Semantics (Tier 2):** *Regardless of programming language, stripping, or static linking, what exact Linux syscalls, runtime metadata, and execution primitives does this binary or bytecode actually invoke?*
4. **Bounded De-Obfuscation & Multi-Language AST Intent (Tier 3):** *Under strict CPU/RAM/recursion ceilings, what hidden payloads or source-transform-sink script capabilities emerge after peeling XOR/rolling/encoding/compression layers?*
5. **Calibrated Evidence Fusion (Tier 4):** *Given correlation-grouped likelihood ratios across all tiers plus persistence/path context, what is the calibrated posterior compromise probability and explicit coverage status?*

### 1.3 Hard System & Security Invariants

| Invariant | Specification | Enforcement Mechanism |
|---|---|---|
| **Zero Cloud / Zero Network** | No DNS, HTTP, telemetry, or external DB lookups ever. | `CLONE_NEWNET` + `seccomp-bpf` default-deny (inheriting HearthAV `engine.c`). |
| **Zero Untrusted Code Execution** | Inspected files are never `execve`'d, `dlopen`'d, `import`'d, or `eval`'d. | Read-only FD passing over `SOCK_SEQPACKET`; `PROT_EXEC` denied on `mmap`/`mprotect` in seccomp. |
| **Safe Offline Path Resolution** | Immune to symlink traps, bind-mount escapes, and TOCTOU on untrusted disks. | `openat2(RESOLVE_BENEATH \| RESOLVE_NO_XDEV \| RESOLVE_NO_SYMLINKS \| RESOLVE_NO_MAGICLINKS)` (inheriting HearthAV `offline-reader.c`). |
| **Bounded Initramfs RAM** | Total engine peak RSS $\le 96\text{ MiB}$ (`hearthprobe-core` $\le 56\text{ MiB}$ incl. Tier 0 index; `hearthprobe-py` $\le 40\text{ MiB}$). | Fixed C11 memory arenas + `RLIMIT_AS` hard cap; streaming/windowed `pread` for large files. |
| **Bounded Time & Bomb Immunity** | Worst-case adversarial input (zip bomb, ELF bomb, ReDoS) terminates cleanly in $\le 250\text{ ms}$. | Hard depth/byte/expansion/wall-clock budgets; deterministic transition to `INCOMPLETE_GAP`. |
| **Honest Coverage Reporting** | Any truncated read, budget hit, or unparseable layer prohibits a `CLEAN` verdict. | Mandatory propagation of `gap_flags[]` into Tier 4 verdict gate (`INCOMPLETE_GAP`). |

### 1.4 Five-Tier Pipeline Architecture

```mermaid
flowchart TD
    IN["Read-Only Target Volume FD + Relative Path + Persistence Context"] --> T0

    subgraph C11["hearthprobe-core (C11 Static Binary, Seccomp+Landlock, <= 56 MiB RSS)"]
        T0["Tier 0: Cryptographic OS & Package Provenance Oracle\n(dpkg/RPM/Pacman offline DB + ELF .note.gnu.build-id / .note.package)"]
        T1["Tier 1: Fast Native Structural & Info-Theoretic Triage\n(Sliding H, Chi2, Markov Bigram KL, LZ Delta, Polyglot/Overlay, ELF Invariants)"]
        T2["Tier 2: Direct Syscall & Capability Graph Extraction\n(x86-64/AArch64 Decoder, Backward Dataflow + Wrapper Callsite Scan, Runtime Fingerprints)"]
        T3A["Tier 3A/B (Native): XOR/Rolling Cryptanalysis + Nested Encoding/Compression Peeler"]
    end

    subgraph PY["hearthprobe-py (Optional Isolated Worker, <= 40 MiB RSS, SOCK_SEQPACKET)"]
        T3C["Tier 3C: Token & AST-Level Script Capability Extraction\n(Python AST, Bash, JS, Perl, Lua, Awk + Safe .pyc/PyInstaller/WASM Walkers)"]
        T4["Tier 4: Calibrated Evidence-Graph & Bayesian Risk Scorer\n(6 Correlated Domains, Synergy Terms, Hard Overrides, Gap Propagation)"]
    end

    T0 -->|"VERIFIED_PACKAGE (Fast Path)"| T1FAST["Tier 1 Lite Sanity\n(Overlay + Note + Header <0.1ms)"]
    T1FAST -->|"Pass & No Anomaly"| T4
    T1FAST -->|"Anomaly / Tamper / Overlay"| T1

    T0 -->|"TAMPERED / GHOST / USER"| T1
    T1 -->|"ELF / Raw Exec / WASM / PyInstaller"| T2
    T1 -->|"Packed / High-H / Overlay / Script / Polyglot"| T3A
    T2 -->|"Embedded Encrypted Blobs / Strings"| T3A
    T3A -->|"Decoded ELF / Shellcode (Depth < 6)"| T1
    T3A -->|"Decoded Scripts / Bytecode"| T3C
    T2 --> T4
    T1 --> T4
    T3C --> T4

    T4 --> OUT["Calibrated Verdict: CLEAN | SUSPICIOUS | HIGH_RISK | CRITICAL_COMPROMISE | INCOMPLETE_GAP\n+ Signed-Ready JSON Evidence Graph"]
```

---

## 2. Tier 0 — Cryptographic OS & Package Provenance Oracle

### 2.1 Objective & Base-Rate Justification
On a clean Debian/Ubuntu workstation (~220,000 files), roughly 98.4% of executable and library files belong to installed packages. Tier 0 constructs a strictly offline, read-only ownership and digest index from the inspected volume's package database, enabling two simultaneous gains:

1. **False-Positive Suppression:** Legitimate complex binaries (e.g., stripped distro Go binaries like `/usr/bin/dockerd`, Rust binaries, compressed firmware, or Python stdlib bytecode) receive a strong benign Bayesian prior **only** when their cryptographic digest, file type, and ELF metadata are verified consistent.
2. **Deterministic Compromise Detection:** Any unauthorized modification of a packaged system binary (`PROV_TAMPERED_PACKAGE`) or any unowned executable sitting in a system path (`PROV_GHOST_SYSTEM_BINARY`) becomes an immediate, high-precision forensic event—even if the attacker's payload is a completely novel zero-day with zero known signatures.

### 2.2 Offline Package Database Parsers (Zero Chroot, Zero Target Code Execution)

#### 2.2.1 Debian / Ubuntu (`dpkg`) — Primary C11 Implementation
HearthProbe parses the following files relative to the mounted target root `root_fd` using `openat2` with `BELOW` flags:

1. **`var/lib/dpkg/status` (RFC 822 Stanza State Machine):**
   - Parsed linearly in a single streaming pass (64 KiB read buffer, zero backtracking).
   - Extract per-stanza fields: `Package`, `Architecture`, `Multi-Arch`, `Version`, `Status`, `Conffiles`.
   - **Installation Gate:** Retain only stanzas where `Status` equals exact token triple `install ok installed` (flag `half-installed` / `unpacked` states as `db_incomplete_state` warnings).
   - **Conffile Table:** Parse `Conffiles:` continuation lines (` <abs_path> <md5_hex> [obsolete]`). Classify conffiles into two subclasses:
     - `CONFFILE_MUTABLE` (e.g., `/etc/hosts`, `/etc/default/*`): digest mismatch is expected user configuration; still inspect content via Tier 1/3 if executable or script-like.
     - `CONFFILE_CRITICAL_SECURITY` (e.g., `/etc/pam.d/*`, `/etc/sudoers`, `/etc/ld.so.conf*`, `/etc/cron.*/*`, `/etc/systemd/system/*`, `/etc/ssh/sshd_config`): digest mismatch is escalated to Tier 3 script/config inspection and Tier 4 context scoring.
2. **`var/lib/dpkg/info/<pkg>[:<arch>].list`:**
   - Resolve multi-arch filenames: check `<pkg>:<arch>.list` first when `Multi-Arch: same`, falling back to `<pkg>.list`.
   - Every regular file, symlink, and directory path listed is entered into the ownership table so system-path ownership is complete even for packages that omit `.md5sums` (e.g., locally built `.deb` or generated maintainer-script files, marked `HAS_OWNER_NO_DIGEST`).
3. **`var/lib/dpkg/info/<pkg>[:<arch>].md5sums`:**
   - Format: `<32-hex-md5>  <relative/path/without/leading/slash>\n`.
   - Store the 16-byte raw binary MD5 directly in the hash table entry (saving 50% RAM vs hex strings).
4. **Canonicalization — `usrmerge` & `dpkg-divert`:**
   - **usrmerge:** Inspect whether `/bin`, `/sbin`, `/lib`, `/lib64`, `/lib32`, `/libx32` on the target volume are symlinks to `usr/*`. If so, normalize both DB paths and scanned paths to canonical `usr/...` form before hashing. Without this, `/bin/ls` vs `/usr/bin/ls` generates massive false `GHOST_BINARY` alerts on Debian 12+ and Ubuntu 22.04+.
   - **Diversions:** Parse `var/lib/dpkg/diversions` (3-line records: `<original_path>\n<diverted_to_path>\n<diverting_pkg>\n`). Remap ownership/md5sums expectations so legitimately diverted files (e.g., `sh.distrib`, `update-initramfs`) verify cleanly against their owning package while tracking unlogged diversions as anomalies.

#### 2.2.2 RPM (RHEL / Fedora / SUSE / Rocky) — Offline Design
- Open `var/lib/rpm/rpmdb.sqlite` using SQLite3 in strict read-only immutable mode (`SQLITE_OPEN_READONLY` with URI `immutable=1`, `PRAGMA query_only = ON`, `PRAGMA mmap_size = 0`, disabling extensions and WAL creation on the read-only mount).
- Query `SELECT hnum, blob FROM Packages` and decode the standard RPM Header v3/v4 binary structure (`magic 8e ad e8 01`, index count `nindex`, data store size `hsize`) in C11:
  - `RPMTAG_NAME (1000)`, `RPMTAG_VERSION (1001)`, `RPMTAG_RELEASE (1002)`, `RPMTAG_ARCH (1022)`
  - `RPMTAG_DIRNAMES (1118)` + `RPMTAG_BASENAMES (1117)` + `RPMTAG_DIRINDEXES (1116)` $\to$ reconstruct canonical paths
  - `RPMTAG_FILEDIGESTS (1035)` + `RPMTAG_FILEDIGESTALGO (5011)`: supports **SHA-256 (`8`)**, **SHA-512 (`10`)**, and legacy MD5 (`1`)
  - `RPMTAG_FILESIZES (1028)`, `RPMTAG_FILEMODES (1030)`, `RPMTAG_FILEFLAGS (1037)` (`RPMFILE_CONFIG = 1 << 0`, `RPMFILE_GHOST = 1 << 6`), `RPMTAG_FILELINKTOS (1036)`.
- Legacy fallback: Read-only parser for NDB (`Packages.db` magic `RpmN`) and minimal read-only BDB hash page reader if SQLite DB is absent.

#### 2.2.3 Pacman (Arch Linux) — Offline Design
- Enumerate `var/lib/pacman/local/<pkgname>-<pkgver>/`:
  - `desc`: `%NAME%`, `%VERSION%`, `%ARCH%`, `%VALIDATION%`.
  - `files`: `%FILES%` and `%BACKUP%` (with MD5 for backup/config files).
  - `mtree`: gzip-compressed BSD `#mtree v2.0` stream carrying exact `type`, `mode`, `uid`, `gid`, `size`, `sha256digest`, `md5digest`, and `link` target per file—the richest native integrity metadata among Linux distros.

### 2.3 ELF Provenance Notes & Anti-Oracle-Poisoning Defenses

> [!WARNING]
> **Critical Trust Boundary (Compromised Local Package DB):** Because an attacker who previously achieved root on the inspected OS could modify `/var/lib/dpkg/info/*.md5sums` or forge a `/var/lib/dpkg/status` stanza, Tier 0 is **never treated as an infallible cryptographic root of trust** unless anchored externally (e.g., signed offline baseline or dm-verity). Furthermore, MD5 in `dpkg` is vulnerable to chosen-prefix collisions ($\approx 2^{63}$ work).

HearthProbe hardens Tier 0 with four orthogonal defenses:

1. **ELF `.note.gnu.build-id` & `.note.package` Cross-Verification:**
   - Parse every `PT_NOTE` segment (and `.note.gnu.build-id` / `.note.package` sections) in scanned ELF binaries:
     - `NT_GNU_BUILD_ID` (`n_namesz = 4`, `name = "GNU\0"`, `n_type = 3`, `n_descsz` $\in \{16, 20, 32\}$). Record hex Build-ID in the evidence graph. If a binary claims to be a distro system binary (e.g., in `/usr/bin` or `/usr/lib`) on a modern Debian/Fedora/Arch system yet lacks `NT_GNU_BUILD_ID` entirely, emit `ELF_MISSING_BUILD_ID`.
     - **FDO Packaging Metadata** (`.note.package`, `name = "FDO\0"`, `n_type = 0xcafe1a7e`): Parse the null-terminated JSON payload `{"type":"deb"|"rpm","name":"...","version":"...","architecture":"..."}` using a zero-allocation C11 JSON scanner. Verify that `name` and `version` match the `dpkg/status` / `rpmdb` owner! A trojanized binary copied from another source or compiled locally by an attacker will either lack `.note.package` (when sibling binaries from the same package/distro have it) or mismatch `name`/`version`.
2. **Offline Signed Repo Metadata Cross-Check (When APT/DNF Cache Present):**
   - On Debian/Ubuntu, if `var/lib/apt/lists/*_InRelease` exists and pinned distro release keys exist in the trusted recovery initramfs (never trusting keys solely from the target disk without flagging), verify the OpenPGP clearsignature and cross-check installed `(Package, Version, Architecture)` tuples against the signed `Packages` index. Packages installed with no matching signed repo version are tagged `PROV_LOCAL_UNVERIFIED_PKG` (preventing an attacker from inventing a fake `dpkg` package to whitelist a rootkit!).
3. **MD5 Collision & Appended-Payload Neutralization:**
   - Even when a file achieves `PROV_VERIFIED_PACKAGE` via MD5 match, HearthProbe **still runs Tier 1 Lite Sanity** (<0.1 ms per file):
     - Verify `file_type` (regular vs symlink) and executable bit consistency.
     - Verify `overlay_size == 0` for ELF binaries (blocks trivial identical-prefix/appended-block collision tricks and ELF overlays).
     - Inspect for suspicious MD5 collision artifacts (aligned 128-byte high-entropy dead-code blocks inside `.rodata`/padding caves) and verify `st_mtime` against `dpkg/info/<pkg>.md5sums` `mtime` (flagging post-install tampering if timestamps diverge anomalously).
     - **Critical High-Value Targets Always Full-Scanned:** Even with a matching MD5, Tier 1+2 always run on high-value authentication/boot/loader targets (`ld-linux-*.so*`, `libc.so.6`, `libpam*.so*`, `sshd`, `sudo`, `su`, `login`, `systemd`, `init`, `dbus-daemon`, PAM modules in `security/*.so`, and `/boot/*`).
4. **Package DB Structural Forensics:**
   - Flag world-writable/non-root-owned `dpkg/status`, `dpkg/info/*`, or `rpmdb.sqlite`; duplicate package paths with conflicting digests; malformed MD5 hex strings; or packages installed without `.md5sums` containing executables in `/usr/sbin` or `/lib/modules`.

### 2.4 Four-Class Provenance Taxonomy

| Provenance Class | Enum Value | Exact Classification Criteria | Pipeline Routing & Base Prior $\text{logit}(P_0)$ |
|---|---|---|---|
| **Verified Package File** | `PROV_VERIFIED_PACKAGE` | Owned by `install ok installed` package; cryptographic digest matches (SHA-256/SHA-512/MD5); `.note.package` consistent if present; no DB anomaly; not in critical-always-scan list. | Tier 1 Lite Sanity (<0.1 ms). Escalate to full Tier 1–4 if *any* structural/overlay/note anomaly appears. Base prior: $-6.0$ (or $-4.5$ if MD5-only without repo cross-check). |
| **Tampered Package File** | `PROV_TAMPERED_PACKAGE` | Owned by installed package, non-conffile (or critical security conffile) digest mismatch, file-type mutation (reg $\leftrightarrow$ symlink), symlink target mismatch, or `.note.package` version/name conflict. | Mandatory full Tier 1–4 deep analysis. Base prior: $+3.5$ (+ deterministic hard-rule floor if system binary/library). |
| **Unowned System-Path Binary ("Ghost Binary")** | `PROV_GHOST_SYSTEM_BINARY` | Located under system root prefixes (`/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/lib*`, `/usr/lib*`, `/usr/libexec`, `/boot`, `/etc/systemd/system`, `/etc/cron*`, `/etc/init.d`, `/etc/pam.d`, `/etc/ld.so.*`, `/etc/udev/rules.d`, `/etc/modprobe.d`), NOT owned by any package (post-usrmerge & diversion resolution, excluding verified generated caches like `ld.so.cache` or `modules.dep`), AND (executable bit set OR ELF/WASM/script/LKM magic OR `.so`/`.ko` extension). | Mandatory full Tier 1–4 deep analysis. Base prior: $-1.0$ (high suspicion; single capability or structural anomaly pushes into `HIGH_RISK`). |
| **User / Unpackaged File** | `PROV_USER_UNPACKAGED` | Files under `/home`, `/root`, `/tmp`, `/var/tmp`, `/dev/shm`, `/opt`, `/usr/local`, `/srv`, `/var/www`, or non-executable unpackaged data files. | Full Tier 1–4 analysis (with context modifier: `/tmp`, `/dev/shm`, `/var/tmp` executables get $+1.5$ context prior; `/home` developer build outputs get neutral $-4.5$). |

### 2.5 C11 Compact In-Memory Index Layout (Initramfs Memory Budget)

```c
// hearthprobe_t0.h — Compact open-addressing Robin-Hood hash table
#define HP_DIGEST_NONE   0
#define HP_DIGEST_MD5    1
#define HP_DIGEST_SHA256 2

typedef struct __attribute__((packed)) {
    uint64_t path_hash;       // SipHash-2-4(canonical_path)
    uint32_t path_off;        // Offset into immutable string arena (max 4 GiB)
    uint16_t path_len;        // Exact length for collision verification
    uint16_t pkg_id;          // Index into package metadata table (max 65535 pkgs)
    uint8_t  digest_type;     // HP_DIGEST_*
    uint8_t  flags;           // BIT0:conffile, BIT1:crit_conffile, BIT2:diverted, BIT3:symlink
    uint8_t  digest[32];      // Raw binary MD5 (first 16B) or SHA-256 (32B)
} hp_pkg_entry_t;             // 50 bytes/entry (aligned to 56B in table)

typedef struct {
    hp_pkg_entry_t *slots;    // Power-of-2 capacity, load factor <= 0.72
    uint32_t        mask;     // capacity - 1
    uint32_t        count;
    char           *str_arena;// Contiguous immutable path arena
    size_t          str_used;
    size_t          str_cap;
    bool            usrmerge; // Detected target-root /bin -> usr/bin symlink
} hp_t0_index_t;
```

**Memory Footprint Analysis (250,000 packaged files):**
- Hash table: $2^{19} = 524{,}288 \text{ slots} \times 56\text{ B} \approx 28.0\text{ MiB}$ (or 16-byte digest variant for dpkg-only systems: $40\text{ B} \times 524{,}288 = 20.0\text{ MiB}$).
- Contiguous path string arena: $250{,}000 \times 42\text{ B avg} \approx 10.5\text{ MiB}$ (or prefix-compressed directory ID + basename: $\approx 4.2\text{ MiB}$, bringing total Tier 0 index RSS to **$\le 24\text{ MiB}$**).
- Lookup time: $O(1)$ average ($\le 150\text{ ns}$). Cold build time on NVMe/SSD: $\approx 180\text{--}250\text{ ms}$ in C11.

---

## 3. Tier 1 — Fast Native Structural & Information-Theoretic Triage (C11)

### 3.1 Objective & Streaming Budget
Tier 1 runs in pure C11 over every escalated file (and in Lite mode over verified package files). It targets $\ge 400\text{ MiB/s}$ per core using $O(1)$ per-worker scratch RAM ($\le 512\text{ KiB}$). For files $\le 16\text{ MiB}$, Tier 1 scans the full file linearly; for files $> 16\text{ MiB}$ (up to $256\text{ MiB}$), it scans exact container headers/footers/executable segments plus 64 evenly-spaced 64 KiB windows and explicitly records `GAP_T1_WINDOW_SAMPLED` if non-container interior regions were skipped.

### 3.2 Information-Theoretic & Statistical Primitives

#### 3.2.1 Sliding-Window Shannon Entropy Profile
Partition the scanned byte stream (and independently each ELF `PT_LOAD` segment) into overlapping windows of size $W = 4096\text{ B}$ and stride $S = 2048\text{ B}$ (incrementally updating the 256-bin histogram in $O(S)$ per step):

$$H(W_k) = -\sum_{b=0}^{255} p_k(b) \log_2 p_k(b), \quad p_k(b) = \frac{c_k(b)}{W}$$

Using a precomputed lookup table `lut_plog2p[0..4096]` (16 KiB float array), each window's entropy executes in 256 table lookups + additions ($\approx 180\text{ ns}$, zero `log2()` calls inside the hot loop).

Tier 1 records the **6-tuple entropy signature**:
- $H_{\text{global}}$: whole-file entropy.
- $H_{\max} = \max_k H(W_k)$ and $H_{\text{p95}}$: defeats **entropy dilution** (padding an encrypted payload with null bytes or English prose drops $H_{\text{global}}$ from $7.98$ to $5.2$, but $H_{\max}$ remains $\ge 7.90$).
- $f_{>7.2} = \frac{1}{K} \sum_k \mathbb{I}[H(W_k) > 7.2]$: high-entropy volume fraction.
- **Entropy Step Discontinuity:**
  $$\Delta H_{\max} = \max_{k} \bigl| H(W_{k+1}) - H(W_k) \bigr|$$
  A sharp jump $\Delta H_{\max} \ge 2.2$ precisely pinpoints the boundary between a plaintext/unpacker stub or container header and an encrypted/packed payload, outputting the exact offset `entropy_cliff_off` for Tier 3 targeting!

#### 3.2.2 Byte Chi-Squared Uniformity Test ($\chi^2$ Goodness-of-Fit)
For each high-entropy window ($H(W_k) \ge 7.0$) and aggregated high-entropy blocks ($N \ge 8192\text{ B}$), compute Pearson's $\chi^2$ statistic against the discrete uniform distribution $U(0, 255)$ ($E = N / 256$, $\text{df} = 255$):

$$\chi^2 = \sum_{b=0}^{255} \frac{(O_b - E)^2}{E}$$

By the Wilson–Hilferty normal approximation for $\text{df} = 255$, truly uniform random/cipher output (AES-CTR/GCM, ChaCha20, RC4) satisfies:

$$Z_{\chi^2} = \frac{\chi^2 - 255}{\sqrt{510}} \sim \mathcal{N}(0, 1)$$

| Regime | $H(W)$ | $\chi^2$ (at $N \ge 8\text{ KiB}$) | Forensic Interpretation |
|---|---|---|---|
| **Stream/Block Ciphertext** | $[7.93, 8.00]$ | $[195, 320]$ ($|Z_{\chi^2}| < 2.9$) | Strongly consistent with encryption or strong compression without framing bias. |
| **Framed Compressed Data** | $[7.60, 7.98]$ | Often $> 350$ due to Huffman/block headers | Typical of deflate/LZMA streams with small blocks or embedded metadata. |
| **Single/Short-Key XOR** | $[4.50, 7.10]$ | $\gg 1000$ | Preserves unigram multiset permutation; immediately flagged for Tier 3A XOR solver. |
| **Base64 / Base85 / Hex** | $[3.80, 6.45]$ | $> 15000$ (restricted alphabet support $\le 85$) | Immediately routed to Tier 3B decoding peeler. |

#### 3.2.3 First-Order Markov Byte-Bigram Divergence & Conditional Entropy
To separate **diluted/camouflaged payloads**, **packed code**, and **genuine machine code** even when unigram histograms are deliberately manipulated, Tier 1 computes the empirical byte-bigram transition matrix $C[b_1][b_2]$ ($256 \times 256 \times 4\text{ B} = 256\text{ KiB}$ fixed arena buffer, zero malloc):

1. **Empirical Conditional Entropy:**
   $$H(X_t \mid X_{t-1}) = -\sum_{b_1=0}^{255} \hat{P}(b_1) \sum_{b_2=0}^{255} \hat{P}(b_2 \mid b_1) \log_2 \hat{P}(b_2 \mid b_1)$$
   - Normal x86-64 `.text`: $H(X_t) \approx 6.1\text{--}6.7$, $H(X_t \mid X_{t-1}) \approx 3.8\text{--}5.1$ (strong mutual information $I(X_{t-1}; X_t) = H(X_t) - H(X_t \mid X_{t-1}) \approx 1.5\text{--}2.3\text{ bits}$ from REX prefixes `0x48`, ModR/M bytes, `0x0f` two-byte opcodes, and zero-extended displacements).
   - Encrypted / random blob: $H(X_t) \approx 7.97$, $H(X_t \mid X_{t-1}) \approx 7.85\text{--}7.96$, mutual information $I \approx 0.0\text{--}0.12\text{ bits}$.
   - **Adversarial Byte-Substitution / Monoalphabetic Cipher / Single-Byte XOR:** Preserves $I(X_{t-1}; X_t)$ (high mutual information!), while causing huge divergence from standard x86-64/ASCII bigrams—instantly distinguishing XOR/substitution from both genuine code and modern AES ciphertext!

2. **Laplace-Smoothed KL Divergence to Compact Reference Profiles:**
   Using quantized 64-bin byte classes (mapping ASCII letters, digits, whitespace, nulls, x86 prefixes, high bytes, etc., reducing each reference model to $64 \times 64 \times 4\text{ B} = 16\text{ KiB}$, 5 models = $80\text{ KiB}$ embedded `.rodata` in `hearthprobe-core`):
   $$D_{\text{KL}}(\hat{P} \,\|\, Q_m) = \sum_{i=0}^{63} \sum_{j=0}^{63} \hat{P}(i,j) \ln \frac{\hat{P}(i,j) + \epsilon}{Q_m(i,j) + \epsilon}$$
   Reference models $m \in \{\texttt{x86\_64\_code}, \texttt{aarch64\_code}, \texttt{ascii\_script}, \texttt{utf8\_text}, \texttt{uniform\_cipher}\}$.
   When an ELF `PF_X` segment scores $D_{\text{KL}}(\hat{P} \| Q_{\texttt{uniform\_cipher}}) < 0.15$ and $D_{\text{KL}}(\hat{P} \| Q_{\texttt{x86\_64\_code}}) > 1.8$, the executable segment is mathematically proven *not* to be ordinary x86-64 instructions—flagging packed/encrypted stubs with near-zero false positives.

#### 3.2.4 LZ / Zlib Compression-Ratio Delta ($\Delta_{\text{comp}}$)
Entropy alone cannot distinguish a benign `.png`, `.zst`, or `.tar.xz` from a packed ELF executable. HearthProbe resolves this via **Container-Conditioned Compressibility Delta**:

For a target buffer $B$ (capped at $128\text{ KiB}$ representative sample per executable segment or overlay), run a fast single-pass LZ4-fast / deflate-level-1 compressor in C11 (zero allocation, 64 KiB hash table) to compute:

$$R_c(B) = \frac{|\text{Compress}_{\text{LZ}}(B)|}{|B|}$$

Define the expected compressibility baseline $\mu_c(\tau)$ empirically calibrated per container/segment class $\tau$:
- ELF `PF_X` `.text` (x86-64/AArch64): $\mu_c = 0.48 \pm 0.09$
- ELF `.rodata` (non-media): $\mu_c = 0.52 \pm 0.14$
- Plaintext scripts (Bash/Python/JS/Perl/Lua): $\mu_c = 0.34 \pm 0.10$
- Declared compressed containers (PNG IDAT, JPEG, ZIP deflated, XZ, Zstd, `.ko.zst`): $\mu_c = 0.99 \pm 0.02$

The **Compressibility Anomaly Delta** is:

$$\Delta_{\text{comp}}(B, \tau) = R_c(B) - \mu_c(\tau)$$

- **Benign compressed archive/media:** $R_c \approx 1.00$, $\mu_c(\text{PNG/Zstd}) = 0.99 \implies \Delta_{\text{comp}} \approx +0.01$ (**zero anomaly**, assuming `overlay_size == 0` and valid container framing).
- **Packed/encrypted ELF executable:** $R_c(\text{PF\_X or payload}) \approx 0.99$, $\mu_c(\text{ELF\_CODE}) = 0.48 \implies \Delta_{\text{comp}} = +0.51$ (**strong packer/crypter signal**).
- **Delta-LZ Pre-Check for Rolling Ciphers:** Also compute $R_c(\text{diff}_1(B))$ where $\text{diff}_1(B)[i] = B[i] \oplus B[i-1]$. If $R_c(B) > 0.92$ yet $R_c(\text{diff}_1(B)) < 0.72$, flag `T1_ROLLING_XOR_SUSPECT` for Tier 3A.

### 3.3 Polyglot & Trailing-Overlay Detection Engine

Every supported container format has an exact **logical end-of-file** ($\text{EOF}_{\text{logical}}$) and **logical start-of-file** ($\text{SOF}_{\text{logical}}$). Any bytes outside $[\text{SOF}_{\text{logical}}, \text{EOF}_{\text{logical}}]$ exceeding a format-specific alignment tolerance (e.g., 16 B) constitute a **prepend polyglot** or **trailing overlay** and are automatically carved as child blobs for recursive Tier 1–3 analysis.

| Container | Exact $\text{SOF}_{\text{logical}}$ / $\text{EOF}_{\text{logical}}$ Calculation | Polyglot & Overlay Checks | Benign Exceptions Modeled Explicitly |
|---|---|---|---|
| **ELF (32/64)** | $\text{SOF}=0$; $\text{EOF}_{\text{logical}} = \max\!\bigl(e\_shoff + e\_shentsize \cdot e\_shnum,\; \max_i (p\_offset_i + p\_filesz_i),\; \max_{j:\,sh\_type \ne \text{NOBITS}}(sh\_offset_j + sh\_size_j)\bigr)$ (overflow-checked in `uint64_t`). | Trailing overlay $> 64\text{ B}$; inter-segment unmapped caves $> 4\text{ KiB}$ with non-zero bytes; secondary magic inside overlay/cave. | Explicitly recognize and tag PyInstaller (`MEI\x0c\x0b\x0a\x0b\x0e`), AppImage (`AI\x02` + SquashFS `hsqs`), ELF `.gnu_debugdata`, and self-extracting Go/Rust resource bundles (still inspect their contents!). |
| **PE / COFF** | $\text{SOF}=0$ (`MZ` + `e_lfanew` $\to$ `PE\0\0`); $\text{EOF}_{\text{logical}} = \max\!\bigl(\text{SizeOfHeaders},\; \max_i(\text{PtrRawData}_i + \text{SizeRawData}_i),\; \text{CertTableEnd}\bigr)$. | Trailing overlay post-sections/certs; PE embedded inside Linux disk (flag cross-OS dropper/Wine/implant). | Signed Authenticode certificate table at EOF (`IMAGE_DIRECTORY_ENTRY_SECURITY`) excluded from malicious overlay count. |
| **PNG** | Walk chunk chain from offset 8: `[len:4be][type:4][data:len][crc32:4]` (max 65,536 chunks) until `IEND` (`len=0`, CRC `AE426082`). $\text{EOF}_{\text{logical}} = \text{off}(\text{IEND}) + 12$. | Post-`IEND` trailing bytes $> 0$; oversized ancillary chunks (`tEXt`/`zTXt`/`iTXt`/unknown > 64 KiB); invalid CRC on non-critical chunks; embedded ELF/ZIP/script magic inside chunks. | Standard ICC profiles (`iCCP`) and EXIF (`eXIf`) up to 64 KiB with valid structure. |
| **ZIP / JAR / APK / Wheel** | Locate End of Central Directory (`PK\x05\x06`, plus ZIP64 `PK\x06\x06` within last 65,557 B); parse Central Directory (`PK\x01\x02`); compute $\text{SOF}_{\text{zip}} = \min_i \text{local\_hdr\_off}_i$ and $\text{EOF}_{\text{zip}} = \text{eocd\_off} + 22 + \text{comment\_len}$. | **Prepend polyglot:** $\text{SOF}_{\text{zip}} > 0$ (e.g., ELF+ZIP, `#!` script+ZIP, GIF+ZIP, PDF+ZIP). **Trailing overlay:** $\text{EOF}_{\text{zip}} < \text{st\_size}$. **Schizophrenic ZIP:** multiple distinct EOCD records or CD-vs-Local-Header filename mismatch. | Python `.pyz` (`#!/usr/bin/env python3\n` + ZIP) and self-extracting archives explicitly classified & inspected via Tier 3C rather than blindly dismissed. |
| **PDF** | Search first 1024 B for `%PDF-1.` / `%PDF-2.` ($\text{SOF}_{\text{pdf}}$); scan tail for final `%%EOF`. | Non-zero $\text{SOF}_{\text{pdf}}$ (prepend polyglot, e.g. ZIP+PDF or ELF+PDF); trailing bytes post-`%%EOF` $> 64\text{ B}$; suspicious active dictionaries (`/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, `/EmbeddedFile`, `/RichMedia`). | Incremental PDF updates (multiple `%%EOF` markers followed by valid xref tables). |

**Multi-Magic Secondary Scanner:** In addition to exact container boundaries, Tier 1 runs a fast SIMD/table-driven multi-magic scan at offset `0`, `EOF_logical`, every `entropy_cliff_off`, and 4 KiB-aligned boundaries for secondary embedded signatures: `\x7fELF`, `MZ`, `\x00asm\x01\x00\x00\x00`, `#!`, `PK\x03\x04`, `\x1f\x8b\x08`, `\xfd7zXZ\x00`, `\x28\xb5\x2f\xfd`, `BZh`, `hsqs`, `MEI\x0c\x0b\x0a\x0b\x0e`, `\x1bLua`. Finding a second executable/archive format at a non-zero offset inside a non-archive container triggers `T1_POLYGLOT_DETECTED` and automatically spawns a carved Tier 1/2/3 child analysis node.

### 3.4 ELF Structural Invariants & Packer Fingerprints (C11)

All ELF arithmetic uses checked `uint64_t` addition/multiplication (`__builtin_add_overflow` / `__builtin_mul_overflow`) so crafted headers with `e_phoff = 0xffffffffffffffff` or `p_filesz > st_size` cannot overflow or trigger out-of-bounds reads.

| Check ID | Structural Invariant / Anomaly | Malware / Packer Rationale |
|---|---|---|
| `ELF_NO_SHDRS` | `e_shnum == 0` or `e_shoff == 0` or `e_shoff >= st_size` | Standard compilers always emit section headers; UPX, custom packers, and `sstrip` crypters remove them to break `objdump`/naive parsers. |
| `ELF_WX_SEGMENT` | Any `PT_LOAD` has `(p_flags & (PF_W \| PF_X)) == (PF_W \| PF_X)` | Violates W^X; hallmark of self-decrypting stubs, unpackers, and runtime shellcode loaders. |
| `ELF_EXEC_STACK` | `PT_GNU_STACK` has `PF_X` set (or absent on modern x86-64 non-trampoline ELF) | Enables stack shellcode execution; rare in modern hardened distros. |
| `ELF_ENTRY_ANOMALY` | `e_entry` is outside any `PF_X` segment, inside a `PF_W\|PF_X` segment, inside the *last* `PT_LOAD` (Silvio / `PT_NOTE`-to-`PT_LOAD` ELF virus infection), or inside a non-`.text` section when sections exist. | Direct structural invariant of ELF parasites, packers, and backdoored system binaries. |
| `ELF_DYNAMIC_ANOMALY` | `DT_RPATH`/`DT_RUNPATH` contains relative path (`.`, `..`) or world-writable dir (`/tmp`, `/dev/shm`, `/var/tmp`); `DT_INIT_ARRAY`/`DT_PREINIT_ARRAY` entry points outside `.text` or into high-entropy/W+X region; `PT_INTERP` points to non-standard loader (not `/lib64/ld-linux-x86-64.so.2`, `/lib/ld-musl-*`, `/lib/ld-linux-aarch64.so.1`). | Captures `LD_RUNPATH` hijacking, constructor-based backdoors, and custom loader implants. |
| `ELF_OVERLAP_OR_TRUNC` | Overlapping `PT_LOAD` virtual address ranges, `p_filesz > p_memsz`, `p_offset + p_filesz > st_size`, or `e_shstrndx >= e_shnum`. | Malformed / anti-analysis ELF (parser-differential trap). |
| `ELF_PACKER_UPX` | `UPX!` magic in header/trailer OR (`PT_LOAD` count == 2, `e_shnum == 0`, one `PF_X` segment with `p_filesz` small + high-entropy compressed body). | Deterministic UPX detection even when `UPX!` magic bytes are patched/zeroed ("anti-UPX-d" trick!). |
| `ELF_PACKER_CRYPTER` | `e_shnum == 0` or tiny `.text` ($< 8\text{ KiB}$) paired with large `PF_R`/`PF_W` segment having $H > 7.5$ and $\Delta_{\text{comp}} > +0.35$, plus `memfd_create`/`mmap(RWX)` in Tier 2. | Catches Ezuri, Shikata, custom AES/XOR ELF crypters, and Go/C reflective memfd loaders. |

```c
// hearthprobe_t1.h — Fixed-size Tier 1 summary passed to Tier 2/4
typedef struct {
    uint32_t container_type;     // HP_FMT_ELF64, ELF32, PE, PNG, ZIP, PDF, WASM, SCRIPT, RAW...
    uint32_t anomaly_bits;       // Bitmask of ELF_*, T1_POLYGLOT_*, T1_PACKER_*, T1_ROLLING_*
    float    h_global, h_max, h_p95, h_cliff_max, frac_hi_ent;
    uint64_t h_cliff_off;
    float    chi2_hi_ent, chi2_zscore;
    float    markov_cond_h, markov_mutual_info;
    float    kl_x86, kl_aarch64, kl_ascii, kl_cipher;
    float    lz_ratio_code, lz_delta_code, lz_ratio_diff1;
    uint64_t eof_logical, overlay_off, overlay_size;
    uint64_t sof_logical;        // >0 for prepend polyglots
    uint8_t  build_id[32];
    uint8_t  build_id_len;
    char     fdo_pkg_name[64];
    char     fdo_pkg_ver[64];
    uint32_t gap_bits;           // Non-zero -> propagates to INCOMPLETE_GAP
} hp_t1_result_t;
```

---

## 4. Tier 2 — Language-Agnostic Direct Syscall & Capability Graph Extraction

### 4.1 Motivation: Seeing Through Stripped Static Binaries
When an APT drops a stripped static Go implant (`CGO_ENABLED=0 go build -ldflags="-s -w"`), a stripped static Rust/musl binary, a Zig/Nim implant, or a 300-byte raw assembly shellcode loader, there is **no `PT_DYNAMIC`**, **no `.dynsym`**, and **no `DT_NEEDED`**. Yet the Linux kernel ABI is an **unbypassable choke point**: userland code cannot open a socket, map executable memory, spawn a fileless `memfd`, inject via `ptrace`, load a kernel module, or attach an eBPF program without executing a kernel trap instruction (`syscall` `0f 05` / `int 0x80` `cd 80` on x86-64; `svc #0` `01 00 00 d4` on AArch64) with the Linux syscall number in `RAX`/`EAX` (or `X8` on AArch64).

Tier 2 extracts this **exact kernel-boundary capability vector** directly from machine code—completely independent of programming language, compiler, or symbol stripping—and fuses it with multi-language runtime fingerprinting.

### 4.2 Stage 2A: Zero-Dependency x86-64 Instruction Decoder & Dual-Mode Site Discovery (C11)

To fit cleanly inside a static musl initramfs binary without pulling in LLVM or Capstone ($\sim 15\text{--}40\text{ MiB}$), `hearthprobe-core` implements a compact, table-driven **x86-64 Instruction Length & Dataflow Decoder** (~850 lines of C11, zero heap allocations, deterministic $O(N)$):

- Decodes legacy prefix groups (`F0`, `F2`, `F3`, `2E/36/3E/26/64/65`, `66`, `67`), REX (`40..4F`), VEX2 (`C5`), VEX3 (`C4`), EVEX (`62`), 1-byte opcodes, `0F` 2-byte opcodes, `0F 38`/`0F 3A` 3-byte opcodes, ModR/M, SIB, displacement (`disp8`/`disp32`), and immediates (`imm8`/`imm16`/`imm32`/`imm64`), capping max instruction length strictly at the x86-64 architectural limit of **15 bytes**.
- **Mode 1 — Aligned Sweep from Valid Code Roots:** Sweep `PF_X` segments linearly from `e_entry`, `DT_INIT`/`DT_INIT_ARRAY` entries, and standard function prologue anchors (`f3 0f 1e fa` `endbr64`, `55 48 89 e5` `push rbp; mov rbp, rsp`, `48 83 ec` `sub rsp, imm8`, Go prologue `49 3b 66 10` `cmp rsp, [r14+0x10]`). Because decoding follows true instruction boundaries, embedded constants or jump-table bytes containing `0f 05` are never misclassified as `syscall` instructions.
- **Mode 2 — Candidate `0f 05` / `cd 80` Backward Resynchronization (Anti-Obfuscation Fallback):** If `e_shnum == 0`, obfuscated opaque predicates desynchronize linear sweep, or the input is raw shellcode, scan `PF_X` (or raw blob) for `0f 05` (`syscall`) and `cd 80` (`int 0x80`). For each hit at offset $p$, test start offsets $s \in [p - 64, p - 2]$ to find a maximal valid instruction chain terminating *exactly* at $p$ with $\ge 3$ consecutive legal userland instructions (rejecting privileged/invalid opcodes like `hlt`, `in`, `out`, `ud2`, or illegal ModR/M encodings).

### 4.3 Stage 2B: Bounded Backward Register-State Dataflow & Wrapper Callsite Resolution

At each verified `syscall` (`0f 05`) site $p$ (and `int 0x80` site for 32-bit compatibility mode), Tier 2 runs a **bounded abstract interpreter** to recover `RAX` (syscall number) and key constant arguments (`RDI`, `RSI`, `RDX`, `R10`, `R8`, `R9`):

#### 4.3.1 Abstract Value Lattice
Each 64-bit GPR (`RAX..R15`) and an 8-slot local abstract stack (`S[0..7]`) holds a value in the bounded finite-height lattice $\mathcal{V}$:

$$\mathcal{V} = \bigl\{\, \bot,\; \text{Const}(v \in \mathbb{Z}_{2^{64}}),\; \text{Set}(V \subseteq \mathbb{Z}_{2^{64}}, |V| \le 4),\; \text{Arg}(r_{\text{in}}),\; \text{StackArg}(\text{off}),\; \top \,\bigr\}$$

- $\text{Arg}(r_{\text{in}})$ tracks that the current register holds an unmodified (or constant-offset) copy of incoming function parameter register $r_{\text{in}}$—critical for identifying syscall wrappers!
- $\text{StackArg}(\text{off})$ tracks `[rsp + off]` incoming arguments (used by Go <1.17 stack-based ABI).

#### 4.3.2 Local Backward-Window Forward Replay ($W = 64\text{ B}$ or $M = 24\text{ insns}$)
Starting from the earliest contiguous basic-block instruction within $24$ instructions preceding $p$ (stopping backward at `ret`, unconditional `jmp`, or indirect jump):

1. Initialize all GPRs to $\text{Arg}(r)$ at block entry.
2. Replay decoded instructions forward up to $p$, modeling exact x86-64 32-bit zero-extension semantics (e.g., writing `EAX` clears bits `63:32` of `RAX`; writing `AL`/`AX` preserves upper bits):
   - **Immediate loads:** `mov r32, imm32` (`B8+rd`), `mov r64, imm64` (`48 B8+rd`), `mov r64, signext(imm32)` (`48 C7 /0`), `mov r8, imm8` (`B0+rb`), `movzx`/`movsx`.
   - **Zeroing idioms:** `xor r32, r32` (`31 /r` where `reg == rm`) and `sub r32, r32` $\to \text{Const}(0)$.
   - **Constant folding & arithmetic (defeats obfuscated syscall numbers):** `add`, `sub`, `xor`, `or`, `and`, `inc`, `dec`, `neg`, `not`, `shl`, `shr`, `lea r, [r_base + disp]` when operands are `Const`. For example, `mov eax, 0x16a; xor eax, 0x55` deterministically folds to `0x13f = 319` (`__NR_memfd_create`)!
   - **Register transfers & swaps:** `mov dst, src`, `xchg r1, r2`, `cdq`/`cqo` (when `RAX` is `Const`, `RDX` becomes `0` or `-1`).
   - **Shellcode stack-push idioms:** `push imm8` (`6A`) / `push imm32` (`68`) followed by `pop r64` (`58+rd`) pushes/pops through the 8-slot abstract stack `S[]`—instantly recovering compact shellcode like `6a 3b 58 0f 05` (`push 59; pop rax; syscall` $\to$ `execve`).
   - **Immediate conditional joins (1-hop diamond):** If a conditional branch (`jcc`) inside the 24-instruction window targets $p$ or a nearby merge, form $\text{Set}(v_1, v_2)$ (up to 4 elements) rather than collapsing prematurely to $\top$.

#### 4.3.3 Interprocedural 1-Hop Wrapper Callsite Resolution (Go, Rust, Zig, Nim, musl)
In Go (`syscall.RawSyscall`, `syscall.Syscall6`, `internal/syscall/unix`), Rust (`libc::syscall`), Zig (`std.os.linux.syscallN`), and musl (`__syscall_cp_c`), the `syscall` instruction lives inside a **shared wrapper function** `F` where local replay terminates with `RAX = Arg(r_in)` (e.g., `Arg(RDI)` in SysV C/Rust/musl, `Arg(RAX)` in Go 1.17+ register ABI, or `StackArg(+8)` in legacy Go).

When `RAX` resolves to `Arg(r_in)` or `StackArg(off)`:
1. Walk backward from $p$ (up to 96 bytes) to identify the enclosing wrapper function entry address `addr(F)` (aligned prologue or call target).
2. Scan `PF_X` for direct relative `call rel32` (`E8 rel32`) instructions whose computed target equals `addr(F)` (budget cap: up to 512 callsites per wrapper, max 16 wrappers per binary).
3. At each callsite $c$, run the 16-instruction local abstract replay to evaluate `r_in` (or `[rsp + off - 8]`) immediately prior to `call F`.
4. Union all recovered syscall numbers into the binary's **Syscall Capability Graph**.

**Why this is transformative:** A stripped static Go binary has ~4–8 `syscall` instructions inside `runtime`/`syscall` wrappers, yet ~100–400 callsites. Without 1-hop wrapper resolution, every Go binary yields `RAX = TOP`. With 1-hop wrapper resolution, HearthProbe recovers the **exact** syscall set (`socket`, `connect`, `memfd_create`, `execveat`, `ptrace`, `bpf`, `init_module`, etc.) even after `strip -s` and `garble`-style symbol obfuscation!

#### 4.3.4 Unresolved Syscall Ratio ($\rho_{\top}$) & AArch64 Counterpart
Define the **Opaque Syscall Ratio**:
$$\rho_{\top} = \frac{N_{\text{unresolved } (\top)}}{N_{\text{syscall\_sites}} + N_{\text{wrapper\_callsites}}}$$
If a small stripped binary ($< 512\text{ KiB}$) contains direct `syscall` instructions with $\rho_{\top} > 0.50$ (e.g., dynamic syscall-number decryption table or indirect dispatch), emit `CAP_OPAQUE_SYSCALL_DISPATCH`—turning deliberate anti-static-analysis evasion into a quantitative detection feature.

*(AArch64 Portability Note: On ARM64 Linux, all instructions are fixed 32-bit little-endian words; Tier 2 locates `svc #0` = `0xD4000001` and tracks `X8`/`W8` across `MOVZ`/`MOVK`/`MOVN`/`ADD`/`SUB`/`ORR` over a 24-word backward slice with identical 1-hop `BL rel26` wrapper callsite resolution.)*

### 4.4 12-Axis Linux Syscall Capability Vector (Verified x86-64 `__NR_*`)

Every recovered syscall number (and constant argument where resolved, e.g., `mprotect` `PROT_EXEC=4` in `RDX`, `socket` `AF_PACKET=17` in `RDI`, `prctl` `PR_SET_NAME=15` in `RDI`) maps onto a 12-axis semantic capability vector $\mathbf{c} \in \{0,1\}^{12}$:

| Axis | Capability ID | Verified x86-64 Syscall Numbers (`asm/unistd_64.h`) | Constant-Arg / Context Refinement |
|---|---|---|---|
| **C1** | `CAP_EXEC` | `execve(59)`, `execveat(322)` | Flag `AT_EMPTY_PATH` (`0x1000` in `R8`) for `execveat`. |
| **C2** | `CAP_MEMFD_FILELESS` | `memfd_create(319)` + (`execveat(322)` or `/proc/self/fd` ref) | Classic Linux fileless in-memory execution motif. |
| **C3** | `CAP_PROC_INJECT` | `ptrace(101)`, `process_vm_writev(311)`, `process_vm_readv(310)`, `userfaultfd(323)` | Separate `PTRACE_TRACEME(0)` (anti-debug) vs `PTRACE_ATTACH(16)`/`PTRACE_POKETEXT(4)` (injection). |
| **C4** | `CAP_NET_ACTIVE` | `socket(41)`, `connect(42)`, `bind(49)`, `listen(50)`, `accept(43)`, `accept4(288)`, `sendto(44)`, `recvfrom(45)` | Distinguishes client C2 (`socket`+`connect`) vs bind backdoor (`bind`+`listen`+`accept`). |
| **C5** | `CAP_NET_RAW_BPF` | `bpf(321)`, `setsockopt(54)` + `socket(41)` with `AF_PACKET(17)`/`SOCK_RAW(3)` | eBPF rootkit / magic-packet covert backdoor (e.g., BPFDoor-class implants). |
| **C6** | `CAP_KERNEL_MOD` | `init_module(175)`, `finit_module(313)`, `delete_module(176)`, `kexec_load(246)`, `kexec_file_load(320)`, `iopl(172)`, `ioperm(173)` | Kernel rootkit / LKM loader / ring-0 compromise capability; virtually impossible in unpackaged user binaries. |
| **C7** | `CAP_PRIV_ESC_NS` | `setuid(105)`, `setresuid(117)`, `capset(126)`, `unshare(272)`, `setns(308)`, `mount(165)`, `pivot_root(155)`, `chroot(161)` | Container escape / privilege escalation / namespace hiding. |
| **C8** | `CAP_MEM_RWX` | `mmap(9)` with `PROT_WRITE\|PROT_EXEC(6)` in `RDX`, `mprotect(10)` with `PROT_EXEC(4)` in `RDX` | Runtime shellcode/unpacker allocation (distinct from normal `PROT_READ\|PROT_WRITE` heap). |
| **C9** | `CAP_PERSIST_FS` | `openat(257)`, `chmod(90)`, `fchmodat(268)`, `renameat2(316)`, `unlinkat(263)` paired with `.rodata` persistence path hits | Proximity check against `/etc/ld.so.preload`, `/etc/systemd/system`, `/etc/cron`, `/etc/pam.d`, `authorized_keys`. |
| **C10** | `CAP_CRYPTO_BULK_FS` | `getdents64(217)` + `openat(257)` + (`renameat2(316)` or `unlinkat(263)`) + crypto constants | Ransomware structural motif (checks AES S-box `63 7c 77 7b f2 6b 6f c5` / ChaCha20 `"expand 32-byte k"` / AES-NI `66 0f 38 dc` `aesenc`). |
| **C11** | `CAP_ANTI_DEBUG_EVADE` | `ptrace(101, 0)` + `prctl(157, 15)` (`PR_SET_NAME` masquerading) + `unlinkat(263)` (self-deletion) | Active forensic evasion & process masquerading. |
| **C12** | `CAP_IO_URING_STEALTH` | `io_uring_setup(425)`, `io_uring_enter(426)`, `io_uring_register(427)` | Detects modern asynchronous ring-buffer implants designed to evade syscall-hooking EDRs. |

*(For dynamically linked ELFs that call glibc/musl wrappers rather than inline syscalls, Tier 2 also maps `.dynsym` `UND` imports—`memfd_create`, `ptrace`, `dlopen`, `init_module`, `bpf`, `socket`, `connect`, `execve`, `mprotect`, `system`, `popen`—into the exact same 12-axis vector so static and dynamic binaries produce an identical capability representation!)*

### 4.5 Stage 2C: Multi-Language & Runtime Fingerprinting Engine

To calibrate expectations and expose hidden metadata across diverse ecosystems, Tier 2 parses language-specific runtime structures without ever executing them:

| Ecosystem | Structural Fingerprint & Offline Parser | High-Value Forensic Extractions |
|---|---|---|
| **Go** | Scan `.gopclntab` or raw `.rodata`/`.data.rel.ro` for magic `0xFFFFFFF1` (Go 1.20+), `0xFFFFFFF0` (1.18–1.19), `0xFFFFFFFA` (1.16–1.17), `0xFFFFFFFB` (1.2–1.15); parse `.go.buildinfo` (`\xff Go buildinf:`). | Recovers **full function & package names even in `strip -s` binaries** (`main.beacon`, `main.encryptDir`, `golang.org/x/crypto/chacha20`), Go version, module path, `CGO_ENABLED`, and obfuscator traits (e.g., `garble` randomized short identifier entropy inside `pclntab`!). |
| **Rust** | `.rodata` `rustc/1.XX.Y` version banner, `core::panicking`, `panicked at`, `.cargo/registry/src/` crate strings, Rust v0 mangling (`_RNv...`). | Identifies offensive crate usage (`reqwest`, `aes-gcm`, `chacha20poly1305`, `nix::sys::ptrace`, `memfd`, `aya`/eBPF) even when stripped. |
| **Nim** | `.rodata` `.nim` source panic frames, `nimFrame`, `nimZeroMem`, `RaiseExceptionEx`, `system.nim`, `osproc.nim`, `httpclient.nim`, `dynlib.nim`. | Distinguishes Nim loaders/implants (common in cross-compiled APT tooling) from ordinary C binaries. |
| **Zig** | `std.start`, `std.os.linux`, `zig_panic`, `.comment` `Linker: LLD` combined with zero-libc static `PT_LOAD` and direct inline `syscall` density. | Flags static zero-libc Zig binaries accurately as Zig rather than generic unknown packers. |
| **WebAssembly (WASM)** | Magic `\x00asm\x01\x00\x00\x00`; bounds-checked LEB128 section walker (`id=1` Type, `2` Import, `3` Function, `7` Export, `10` Code, `11` Data). | Extracts all WASI (`wasi_snapshot_preview1`: `path_open`, `sock_accept`, `fd_write`, `environ_get`) and non-WASI host imports (`env.exec`, `env.eval`, `env.fetch`, `syscall`), plus scans Section 11 Data segments through Tier 3 de-obfuscation! |
| **Python Bytecode (`.pyc`)** | Validate 16-byte header (magic 2B + `\r\n` + bitfield 4B + timestamp/SipHash 8B). Run a **custom non-executing iterative `marshal` parser** (never `eval`/`exec`, max depth 16, max 8,192 objects) over `TYPE_CODE`, `TYPE_TUPLE`, `TYPE_STRING`, `TYPE_UNICODE`, `TYPE_BYTES`. | Recovers `co_filename`, `co_names`, `co_consts`, `co_varnames`, and `co_code` opcode targets (`eval`, `exec`, `compile`, `__import__`, `ctypes.CDLL`, `marshal.loads`, `zlib.decompress`, `socket`)—catching compiled `.pyc` backdoors invisible to source scanners. |
| **PyInstaller / Frozen Bundles** | Locate trailing `MEI\x0c\x0b\x0a\x0b\x0e` CArchive cookie (last 4 KiB); parse TOC (`struct CTOCEntry`: offset, compressed/uncompressed len, compression flag, typecode `s`=script, `z`=PYZ, `b`=binary, name). | Selectively inflates user entry-point scripts (`type == 's'`) and non-stdlib PYZ members under Tier 3 budgets, routing extracted `.pyc` to the safe marshal walker and extracted `.so` to Tier 1/2. |
| **Lua Bytecode** | Magic `\x1bLua` + version (`0x51`–`0x54`) + format header. Safe iterative constant-pool & nested prototype string extractor. | Recovers `os.execute`, `io.popen`, `loadstring`, `ffi.cdef`/`ffi.C` (LuaJIT direct syscall/C FFI) without invoking Lua VM. |
| **Raw ASM / Shellcode** | No valid container header + high `PF_X`/file-permission or carved from overlay/Tier 3. Checks PIC delta idioms (`e8 00 00 00 00 5x`), stacked ASCII strings (`0x68732f6e69622f` = `/bin/sh`), and direct `syscall` density $\ge 1$ per $256\text{ B}$. | Detects flat position-independent shellcode blobs embedded inside PNG overlays, PDF streams, or Base64/XOR layers. |

---

## 5. Tier 3 — Bounded Universal De-Obfuscation Pipeline

### 5.1 Strict Anti-DoS Resource Envelopes
De-obfuscation is a classic attack surface against antivirus engines (zip bombs, recursive quines, exponential fanout, catastrophic regex backtracking). Tier 3 operates as a **strictly bounded priority-queue DAG** with zero backtracking regular expressions:

| Resource Parameter | Hard Cap | Behavior on Cap Hit |
|---|---|---|
| Max recursion depth $D_{\max}$ | `6` layers | Stop expanding branch; set `GAP_DEOBF_DEPTH_CAP`. |
| Max cumulative decoded bytes $B_{\max}$ | `2 MiB` per input file | Stop decoding new blobs; set `GAP_DEOBF_BYTE_CAP`. |
| Max candidate fanout per layer $F_{\max}$ | `32` blobs | Keep top-32 ranked by entropy/syntax priority; set `GAP_DEOBF_FANOUT_CAP`. |
| Max total DAG nodes $N_{\max}$ | `128` nodes | Terminate queue; set `GAP_DEOBF_NODE_CAP`. |
| Max decompression ratio $\rho_{\max}$ | `32:1` (output / input) | Abort inflating stream immediately; emit `T3_DECOMP_BOMB_SUSPECT` + `GAP_DEOBF_RATIO_CAP`. |
| Max wall-clock time $T_{\max}$ | `250 ms` per file | Cooperative deadline check between every stage; set `GAP_DEOBF_TIME_CAP`. |
| Cycle & duplicate elimination | BLAKE3 / SHA-256 128-bit prefix set | Identical decoded buffers dropped in $O(1)$ (defeats quines & self-inverting transforms). |

### 5.2 Stage 3A: Statistical Cryptanalysis for XOR & Rolling Transforms (C11)

Triggered on: (a) high-entropy or anomalous ELF `.rodata`/`.data`/overlay segments, (b) carved opaque blobs from scripts or WASM Data sections, and (c) Tier 1 `T1_ROLLING_XOR_SUSPECT` / high-$\chi^2$ non-ASCII payloads.

#### 5.2.1 Single-Byte XOR Exhaustive Fast Pass ($k \in \{1..255\}$)
On a $4096\text{ B}$ sample (using 64-bit word-XOR broadcasting $k \times \texttt{0x0101010101010101ULL}$, or AVX2/SSE2 when available, completing all 255 keys in $< 0.4\text{ ms}$):
1. **Header Crib Match (Zero-FP Binary Recovery):** Check if `buf[0..3] ^ k` matches `\x7fELF`, `MZ\x90\x00`, `PK\x03\x04`, `\x1f\x8b\x08`, `#!/b`, `#!/u`, `\x00asm`, `impo`, `func`, `eval`, `http`. If matched, verify full-window structural consistency.
2. **Script/Text Statistical Scoring:** For each $k$, compute:
   $$S_{\text{text}}(k) = \frac{1}{N} \sum_{i=0}^{N-1} w_{\text{uni}}\bigl(b_i \oplus k\bigr) - \lambda \cdot \text{non\_printable\_frac}(k)$$
   where $w_{\text{uni}}(c)$ is the log-probability of ASCII byte $c$ under a combined English + POSIX/Python/JS code unigram model. Accept top candidate(s) with printable ratio $\ge 0.88$ and confirmed bigram KL divergence $D_{\text{KL}}(\hat{P}_{\text{dec}} \| Q_{\texttt{ascii\_script}}) < 1.2$.

#### 5.2.2 Multi-Byte Repeating-Key XOR Recovery ($L \in [2, 64]$)
1. **Key-Length Estimation via Normalized Index of Coincidence (IoC):**
   For each candidate period $L \in \{2, \dots, 64\}$, partition the sample ($N \ge 256\text{ B}$, capped at $16\text{ KiB}$) into $L$ residue columns $r \in \{0..L-1\}$ of length $n_r$ and compute:
   $$\text{IoC}(L) = \frac{1}{L} \sum_{r=0}^{L-1} \frac{\sum_{b=0}^{255} c_{r,b}\,(c_{r,b} - 1)}{n_r\,(n_r - 1)}$$
   - For uniform ciphertext or incorrect $L$, $\mathbb{E}[\text{IoC}(L)] = \frac{1}{256} \approx 0.00391$.
   - At the true key length $L^*$:
     - ASCII/script plaintext exhibits $\text{IoC}(L^*) \approx 0.055\text{--}0.080$ ($14\times\text{--}20\times$ above random).
     - ELF binary plaintext exhibits $\text{IoC}(L^*) \approx 0.035\text{--}0.140$ ($9\times\text{--}35\times$ above random, driven by null-byte and common-opcode concentration).
   - **Fundamental Period Disambiguation:** Because harmonics $2L^*, 3L^*$ also spike, select up to 3 candidate lengths $L$ satisfying $\text{IoC}(L) > 0.016$ ($> 4\times$ random) and preferring the smallest divisor $L$ whose IoC is within $85\%$ of its multiples.
2. **Per-Column Key Byte Recovery:**
   For each candidate $L$, solve column $r \in \{0..L-1\}$ independently under two hypotheses:
   - *Hypothesis A (ASCII/Script):* Pick $K[r] = \arg\max_{k \in [0,255]} S_{\text{text}}(\text{col}_r \oplus k)$.
   - *Hypothesis B (ELF/Binary Crib):* Exploit null-byte dominance in ELF binaries: set $K[r] = \arg\max_b c_{r,b}$ (the mode byte of column $r$ corresponds to plaintext `0x00`), cross-checked against `\x7fELF` crib at offset 0 ($K[0..3] = c[0..3] \oplus \texttt{\textbackslash x7fELF}$).
3. **Strict Acceptance Gate:** Decrypt the buffer with $K[0..L-1]$ and accept **only** if it yields a valid container magic header (validated by Tier 1) OR printable ratio $\ge 0.88$ with $D_{\text{KL}}(\hat{P}_{\text{dec}} \| Q_{\texttt{ascii\_script}}) < 1.25$. This prevents false-positive "hallucinated" keys on genuine random ciphertext.

#### 5.2.3 Rolling, Additive & Bitwise Obfuscation Detectors
- **Additive / Caesar Byte Shift:** Test $b_i' = (b_i - k) \bmod 256$ for $k \in \{1..255\}$ (especially when $\text{IoC}(1) > 0.025$ and single-byte XOR fails).
- **CBC-Style Self-XOR (`c_i = p_i ^ c_{i-1}`):** Compute $\Delta_1[i] = c_i \oplus c_{i-1}$. If $\text{IoC}(\Delta_1) > 0.025$ or $R_c(\Delta_1) < 0.72$, emit $\Delta_1$ as a decoded candidate layer.
- **Linear Rolling XOR (`p_i = c_i ^ ((k0 + i * step) & 0xFF)`):** Triggered when $H(W)$ is high yet adjacent byte differences exhibit periodicity; test common step constants (`step` $\in \{1, 3, 5, 7, 13, 17, 31, 255\}$) against ASCII/ELF cribs ($8 \times 256 = 2048$ checks, $< 2\text{ ms}$).
- **Bitwise Rotation & Nibble Swap:** Test `ROR(b, r)` for $r \in \{1..7\}$ and `NOT(b)` (`~b`) when unigram distribution is concentrated ($\text{IoC}(1) > 0.025$) but non-ASCII.

### 5.3 Stage 3B: Universal Nested Encoding & Compression Peeler

Implemented as a deterministic linear-time scanner (zero catastrophic backtracking) running in a bounded BFS/priority queue up to depth $D_{\max} = 6$:

1. **Text Normalization & De-Fragmentation Transforms:**
   - Strip zero-width Unicode steganography (`U+200B..U+200F`, `U+202A..U+202E`, `U+2060`, `U+FEFF`).
   - Fold string concatenations: `'a' + 'b'`, `"a" . "b"`, adjacent Bash literals `c""u''r\l`, `${IFS}` $\to$ space, PowerShell/Bash tick/backslash escapes.
   - Fold numeric character builders: `chr(101)+chr(118)...`, `String.fromCharCode(...)`, `string.char(...)`, Python `bytes([104, 101, ...])`, C hex arrays `{0x7f, 0x45, 0x4c, 0x46, ...}`.
   - Unescape `\xNN`, `\NNN` (octal), `\uNNNN`, `\U0000NNNN`, `%NN` (URL encoding), ANSI-C `$'\xNN'`.
   - Reversal detection: When reversed-command markers (`rev`, `[::-1]`, `.reverse().join`, `strrev`) or reversed tokens (`hs/nib/`, `esab64`, `ptth`, `lave`) appear, emit reversed candidate buffer.
   - ROT13 / Caesar-alpha detection when `rot13` / `tr 'A-Za-z' 'N-ZA-Mn-za-m'` / `codecs.decode` appears.
2. **Encoded Payload Extractors (Minimum Length $\ge 24\text{ B}$):**
   - **Base64** (Standard, URL-safe, unpadded, and multiline whitespace-wrapped blocks).
   - **Base32** (RFC 4648 `[A-Z2-7]+=*`).
   - **Base85 / Ascii85 / Z85** (`<~...~>` or contiguous `[!-u]{24,}` / Python `b85decode`).
   - **Pure Hex Streams** (`[0-9a-fA-F]{32,}`, even length).
3. **Bounded Streaming Decompressors (C11 `zlib`, `liblzma`, `zstd`):**
   - Detect magic headers anywhere inside raw or decoded layers: `gzip` (`1f 8b 08`), `zlib` (`78 01`/`78 5e`/`78 9c`/`78 da`), `xz` (`fd 37 7a 58 5a 00`), `zstd` (`28 b5 2f fd`), `bzip2` (`42 5a 68`).
   - Inflate chunk-by-chunk (16 KiB output chunks), aborting immediately if `out_bytes > min(B_rem, 32 * in_bytes)`.
4. **Feedback Loop:** Every decoded artifact is tagged with its provenance chain (e.g., `L0:PNG_overlay -> L1:XOR(key=0x42) -> L2:Base64 -> L3:Gzip -> L4:ELF64`) and fed back into Tier 1 (if binary/container) $\to$ Tier 2 (if ELF/WASM/shellcode) or Stage 3C (if script).

### 5.4 Stage 3C: Token & AST-Level Multi-Language Script Capability Extraction

Rather than brittle substring regexes (easily defeated by `getattr(__builtins__, "ex"+"ec")`, `a=cu; b=rl; $a$b`, or `_0x4f1a[3]`), Stage 3C parses each script (and each decoded script layer) into a **Unified Script Capability IR** using deterministic, non-executing parsers:

| Language | Parser Architecture | Resolved Anti-Obfuscation & Semantic Sinks |
|---|---|---|
| **Python** | Standard `ast.parse()` (strictly syntactic, zero execution; guarded with custom iterative AST visitor capped at 25,000 nodes & depth 64). | Constant-folds `BinOp(Add)` strings, `"".join([...])`, simple single-assignment variable propagation (`s = "im" + "port"`), `getattr(__builtins__, ...)` resolution; detects `SOURCE` (`urllib`, `requests`, `socket`, `http.client`, `open('/etc/shadow'\|'~/.ssh')`) $\to$ `TRANSFORM` (`base64`, `zlib`, `codecs`, `marshal`, `xor` loops) $\to$ `SINK` (`eval`, `exec`, `compile`, `subprocess`, `os.system`, `ctypes.CDLL`, `mmap`+`ctypes` shellcode execution). |
| **Bash / POSIX sh** | Deterministic finite-state lexer + command-pipeline parser (C11 or Python, $O(N)$). | Evaluates quote removal, backslash escapes, `$'\xNN'` ANSI-C quoting, `${IFS}` expansion, simple scalar variable assignments (`a=cu; b=rl; $a$b`), command substitution `$(...)`/`` `...` ``, `/dev/tcp/<ip>/<port>` & `/dev/udp/` bash sockets, pipe-to-interpreter (`curl\|wget ... \| sh\|bash\|python`), `base64 -d \| sh`, `eval`, `LD_PRELOAD`, `crontab`, `systemctl enable`, `chmod +x /tmp/... && /tmp/...`. |
| **JavaScript / Node.js** | Deterministic JS lexer + constant-expression folder (handles single/double/template literals, `\xNN`/`\uNNNN`, `String.fromCharCode`, numeric/hex array-table lookup tables like `var _0x123 = [...]; _0x123[2]`). | Resolves `eval`, `Function(...)`, `vm.runInNewContext`, `child_process` (`exec`/`spawn`/`execSync`), `net.Socket`/`http.request`/`fetch`, `Buffer.from(..., 'base64')`, `atob`, `fs.readFileSync` on sensitive credential/SSH/cloud paths. |
| **Perl** | Deterministic Perl lexer + sigil/quote-operator (`q{}`, `qq{}`, `qx{}`) normalizer. | Detects `eval`, `pack`/`unpack`, `MIME::Base64`, `IO::Socket::INET`, `Socket`, `syscall(...)`, `system`/`exec`/`qx`/backticks, piped `open(FH, "|...")`, `use POSIX`. |
| **Lua / LuaJIT** | Deterministic Lua lexer + `string.char(...)` / `..` concat folder. | Detects `load`/`loadstring`/`dofile`, `os.execute`, `io.popen`, `package.loadlib`, and **LuaJIT FFI** (`require("ffi")`, `ffi.cdef`, `ffi.C`, `ffi.cast`—a stealthy vector for direct Linux syscalls from Lua scripts!). |
| **Awk / Gawk** | Deterministic Awk lexer + coprocess detector. | Detects `gawk` built-in network coprocesses (`"/inet/tcp/..."`, `"/inet/udp/..."`), `system(...)`, command pipes (`"cmd" \| getline`, `print ... \| "/bin/sh"`). |

**Unified Script Capability IR Predicates (Shared Input to Tier 4):**
- `SCRIPT_REMOTE_TO_EXEC` (network fetch / socket read flowing to `eval`/`exec`/`sh`/`subprocess`)
- `SCRIPT_REVERSE_SHELL` (`/dev/tcp`, `socket`+`dup2`+`exec`, `pty.spawn`, `gawk /inet/tcp` + `getline`)
- `SCRIPT_MEMORY_LOADER` (`ctypes`/`mmap`/`ffi`/`memfd_create`/`python -c` reflective ELF loading)
- `SCRIPT_CRED_EXFIL` (credential store read—`~/.ssh`, `~/.aws`, `/etc/shadow`, browser SQLite, cloud IMDS `169.254.169.254`—combined with outbound network or archiving)
- `SCRIPT_PERSIST_INSTALL` (writes to `systemd`, `cron`, `ld.so.preload`, `authorized_keys`, shell rc profiles, `udev`, `pam`)
- `SCRIPT_MULTI_LAYER_OBF` (hidden high-risk sink recovered *only* after $\ge 1$ Tier 3 de-obfuscation layer—far higher likelihood ratio than plaintext admin scripts!)

---

## 6. Tier 4 — Calibrated Evidence-Graph & Bayesian Risk Scorer

### 6.1 Mathematical Model: Correlation-Grouped Log-Odds Bayesian Fusion

Naïve additive heuristics fail in two opposite directions: correlated features from the same underlying phenomenon (e.g., high entropy + high $\chi^2$ + high LZ ratio on a single compressed blob) double-count into false positives, while linear weights fail to capture *multiplicative structural impossibilities* (e.g., an unowned binary in `/usr/sbin` invoking `init_module` + `socket` + `connect`).

HearthProbe resolves both flaws by structuring all findings as a typed **Evidence Graph** $G = (V, E)$ partitioned into **6 conditionally-independent Evidence Domains** $\mathcal{D} = \{\text{PROV}, \text{STRUCT}, \text{CAP}, \text{DEOBF}, \text{LANG}, \text{CTX}\}$:

$$\text{logit}\bigl(P(M \mid E)\bigr) = \underbrace{\text{logit}\bigl(P_0(\text{PROV}, \text{CTX})\bigr)}_{\text{Base-Rate Prior}} + \underbrace{\sum_{d \in \mathcal{D} \setminus \{\text{PROV}\}} \Lambda_d(E_d)}_{\text{Capped Per-Domain LLRs}} + \underbrace{\sum_{c \in \mathcal{C}_{\text{syn}}} \Psi_c(E)}_{\text{Cross-Domain Synergies}}$$

$$P(M \mid E) = \sigma\!\Bigl(\text{logit}\bigl(P(M \mid E)\bigr)\Bigr) = \frac{1}{1 + \exp\bigl(-\text{logit}(P(M \mid E))\bigr)}$$

#### 6.1.1 Within-Domain Correlation Collapse (Preventing Double-Counting)
Inside each domain $d$, signals are organized into **correlation cliques** $K_{d,1}, \dots, K_{d,m}$ (for example, within `STRUCT`, $\{H_{\max}, \chi^2, D_{\text{KL}}(\text{cipher}), \Delta_{\text{comp}}\}$ belong to the single `PACKED_PAYLOAD` clique). Each clique contributes only its **maximum (or soft-max / noisy-OR) log-likelihood ratio**, and the entire domain sum is strictly bounded in $[\Lambda_{d,\min}, \Lambda_{d,\max}]$:

$$\Lambda_d(E_d) = \text{clip}\!\left(\sum_{j=1}^{m_d} \max_{f \in K_{d,j}} \ell(f),\; \Lambda_{d,\min},\; \Lambda_{d,\max}\right)$$

where $\ell(f) = \ln \frac{P(f \mid M) + \alpha}{P(f \mid B) + \alpha}$ is the empirically calibrated log-likelihood ratio of feature $f$.

#### 6.1.2 Domain Prior, LLR Bounds & Cross-Domain Synergy Table (Initial Calibration)

**Base-Rate Prior $\text{logit}(P_0)$:**

| Provenance + Path/Persistence Context | $\text{logit}(P_0)$ | Implied Prior $P_0$ | Rationale |
|---|---:|---:|---|
| `PROV_VERIFIED_PACKAGE` (SHA-256 or MD5 + repo verified) | `-6.0` | `0.0025` | Verified distro file; requires overwhelming multi-domain evidence or tamper to alert. |
| `PROV_VERIFIED_PACKAGE` (MD5-only, no offline repo verify) | `-4.8` | `0.0082` | Slight discount for MD5 collision / local DB risk. |
| `PROV_USER_UNPACKAGED` (standard path `/home`, `/opt`, `/usr/local`) | `-4.2` | `0.0148` | Ordinary user/developer artifact. |
| `PROV_USER_UNPACKAGED` + volatile exec path (`/tmp`, `/dev/shm`, `/var/tmp`) | `-2.2` | `0.0998` | Strong persistence/dropper anomaly for executables. |
| `PROV_GHOST_SYSTEM_BINARY` (unowned exec in `/usr/bin`, `/lib`, `/etc/systemd`, etc.) | `-0.8` | `0.3100` | Already suspicious; any single capability/structural anomaly crosses `HIGH_RISK`. |
| `PROV_USER_UNPACKAGED` / `GHOST` referenced by **active persistence hook** (`ld.so.preload`, `systemd`, `cron`, `pam.d`, `udev`, `initramfs`) | `+0.6` | `0.6457` | Persistence context from Pillar E cross-feed. |
| `PROV_TAMPERED_PACKAGE` (non-conffile digest or `.note.package` mismatch) | `+3.5` | `0.9707` | Deterministic integrity breach on packaged OS file. |

**Capped Per-Domain LLR Envelopes $\Lambda_d$:**

| Domain $d$ | Clique Structure | Bounds $[\Lambda_{d,\min}, \Lambda_{d,\max}]$ | Representative Calibrated Feature LLRs $\ell(f)$ |
|---|---|---|---|
| **STRUCT** (Tier 1) | `{PACKED_ENTROPY}`, `{ELF_WX_ENTRY}`, `{POLYGLOT_OVERLAY}`, `{DYNAMIC_HIJACK}` | `[-0.8, +4.0]` | `ELF_WX_SEGMENT`: `+1.6`; `ELF_ENTRY_ANOMALY`: `+2.2`; `PACKED_CLIQUE` ($\Delta_{\text{comp}}>0.35 \land H_{\max}>7.4$): `+1.8`; `POLYGLOT_EXEC_OVERLAY`: `+3.2`; clean normal `.text` + valid `.note.gnu.build-id`: `-0.6`. |
| **CAP** (Tier 2 Syscalls) | `{FILELESS_EXEC}`, `{INJECT_ROOTKIT}`, `{NET_COVERT}`, `{PERSIST_CRYPTO}`, `{EVASION}` | `[-0.5, +4.5]` | `CAP_MEMFD_FILELESS`: `+3.0`; `CAP_KERNEL_MOD`: `+3.5`; `CAP_NET_RAW_BPF`: `+2.6`; `CAP_PROC_INJECT`: `+2.4`; `CAP_MEM_RWX`: `+1.2`; `CAP_OPAQUE_SYSCALL_DISPATCH`: `+1.8`; `CAP_IO_URING_STEALTH` (unpackaged): `+1.0`. |
| **DEOBF** (Tier 3A/B) | `{XOR_RECOVERED}`, `{MULTI_LAYER_DEPTH}`, `{DECOMP_BOMB}` | `[0.0, +3.5]` | Decoded hidden ELF/shellcode via XOR/rolling: `+3.2`; decoded hidden script sink at depth $\ge 2$: `+2.4`; single Base64 layer with benign text: `+0.2`. |
| **LANG** (Tier 2C/3C) | `{SCRIPT_SINK}`, `{BYTECODE_OBF}`, `{RUNTIME_OBF}` | `[-0.4, +4.0]` | `SCRIPT_REVERSE_SHELL`: `+3.4`; `SCRIPT_REMOTE_TO_EXEC`: `+2.8`; `SCRIPT_MEMORY_LOADER`: `+3.2`; `SCRIPT_CRED_EXFIL`: `+2.9`; `garble`/stripped Go obfuscated `pclntab`: `+1.6`. |
| **CTX** (Metadata/FS) | `{TIMESTOMP}`, `{HIDDEN_NAME}`, `{SETUID_ANOMALY}` | `[-0.2, +2.5]` | Unpackaged SUID/SGID root binary: `+2.2`; dotfile executable in `/tmp`/`/var/tmp` or disguised as kernel thread (`[kworker/0:1]`): `+2.0`; `mtime` predating OS install / `ctime != mtime` tamper on system path: `+1.2`. |

**Cross-Domain Synergy Terms $\Psi_c(E)$ (Structural Impossibilities in Benign Software):**

| Synergy ID | Joint Condition | $\Psi_c$ | Threat Class Captured |
|---|---|---:|---|
| `SYN_FILELESS_C2` | `CAP_MEMFD_FILELESS` $\land$ `CAP_NET_ACTIVE` $\land$ (`ELF_NO_SHDRS` $\lor$ `PROV != VERIFIED`) | `+3.0` | Stripped static fileless RAT / Ezuri / Go/Rust memfd implant. |
| `SYN_GHOST_ROOTKIT` | `PROV_GHOST_SYSTEM_BINARY` $\land$ (`CAP_KERNEL_MOD` $\lor$ `CAP_NET_RAW_BPF` $\lor$ `CAP_PROC_INJECT`) | `+3.5` | Unowned LKM loader, eBPF backdoor, or process-injecting rootkit in system path. |
| `SYN_POLYGLOT_DROPPER` | `T1_POLYGLOT_DETECTED` $\land$ (carved child is ELF/shellcode OR `SCRIPT_REMOTE_TO_EXEC`) | `+3.2` | Weaponized PNG/ZIP/PDF polyglot stager. |
| `SYN_OBF_PERSIST` | (`DEOBF_DEPTH >= 1` $\lor$ `XOR_RECOVERED`) $\land$ (`SCRIPT_PERSIST_INSTALL` $\lor$ `CTX_PERSIST_HOOKED`) | `+3.0` | Obfuscated persistent backdoor (systemd/cron/pam/preload). |
| `SYN_PACKED_OPAQUE` | `PACKED_CLIQUE` $\land$ (`ELF_WX_SEGMENT` $\lor$ `CAP_MEM_RWX`) $\land$ `CAP_OPAQUE_SYSCALL_DISPATCH` | `+2.5` | Custom-crypted zero-day binary with hidden syscall dispatch. |

### 6.2 Deterministic Hard-Rule Overrides & Coverage-Gap Gate

Probabilistic scores are bounded by two non-negotiable forensic invariants:

1. **Deterministic Compromise Overrides:**
   - **Rule H1 (`CRITICAL_COMPROMISE` floor):** `PROV_TAMPERED_PACKAGE` on a Tier-A critical system binary/library (`ld-linux*`, `libc.so.6`, `libpam*`, `sshd`, `sudo`, `su`, `systemd`, `login`, `/boot/vmlinuz*`, `/boot/initrd*`) OR verified `/etc/ld.so.preload` pointing to an unpackaged/tampered `.so`.
   - **Rule H2 (`HIGH_RISK` floor):** `PROV_TAMPERED_PACKAGE` on *any* non-conffile executable or shared library (even if its payload is completely encrypted/opaque to Tier 2/3).
   - **Rule H3 (`HIGH_RISK` floor):** Validated `T3_DECOMP_BOMB_SUSPECT` inside a `PROV_GHOST_SYSTEM_BINARY` or persistence-referenced artifact (deliberate anti-forensic scanner denial-of-service).
2. **Honest Coverage-Gap Gate (`INCOMPLETE_GAP`):**
   - If *any* `gap_bits != 0` (I/O error, truncated read, Tier 1 oversize sampling, Tier 3 depth/byte/time/ratio cap hit, corrupt package DB) AND the computed verdict from observed evidence is below `HIGH_RISK`, HearthProbe **MUST** output `INCOMPLETE_GAP` rather than `CLEAN`. A file that exhausted analysis budgets is never certified clean.

### 6.3 Five-State Calibrated Verdict Mapping

| Verdict | Posterior Range / Gate Condition | Operational Meaning in Offline Pre-OS Recovery |
|---|---|---|
| **`CLEAN`** | $P(M \mid E) < 0.15$ **AND** no hard-rule override **AND** `gap_bits == 0` | All applicable tiers completed with no compromise indicators. |
| **`INCOMPLETE_GAP`** | $P(M \mid E) < 0.65$ **AND** `gap_bits != 0` | Analysis reached a budget/size/parse/IO ceiling; exact `gap_reasons[]` emitted; cannot certify clean. |
| **`SUSPICIOUS`** | $0.15 \le P(M \mid E) < 0.65$ (and `gap_bits == 0`, or reported with `gaps_present: true`) | Anomalous artifact warranting analyst review (e.g., unusual unpackaged packed binary or obfuscated script without confirmed malicious sink). |
| **`HIGH_RISK`** | $0.65 \le P(M \mid E) < 0.92$ **OR** Hard Rule H2/H3 | Strong multi-domain compromise evidence or confirmed non-critical package tampering; quarantine/investigation recommended. |
| **`CRITICAL_COMPROMISE`** | $P(M \mid E) \ge 0.92$ **OR** Hard Rule H1 | High-confidence APT/rootkit/critical system-binary compromise; machine integrity compromised, offline remediation/reinstall required. |

### 6.4 Explainable Evidence-Graph Output Schema (NDJSON)

Every non-`CLEAN` finding (and full audit log entries when `--verbose` is enabled) emits a self-contained, deterministic JSON evidence graph suitable for both terminal triage and HearthAV's offline investigation reports:

```json
{
  "schema": "hearthprobe.evidence.v1",
  "calibration_id": "hab2-c1-2026-12",
  "path": "usr/sbin/systemd-nethelper",
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "size_bytes": 412864,
  "verdict": "CRITICAL_COMPROMISE",
  "posterior_p": 0.9987,
  "logit_breakdown": {
    "prior": -0.80,
    "domain_struct": 2.20,
    "domain_cap": 3.80,
    "domain_deobf": 0.00,
    "domain_lang": 1.60,
    "domain_ctx": 0.00,
    "synergies": [{"id": "SYN_FILELESS_C2", "delta": 3.00}],
    "hard_rules": []
  },
  "tier0_provenance": {
    "class": "PROV_GHOST_SYSTEM_BINARY",
    "package_owner": null,
    "elf_build_id": null,
    "fdo_package_note": null
  },
  "tier1_structural": {
    "container": "ELF64",
    "h_global": 7.64,
    "h_max": 7.97,
    "chi2_z": 0.42,
    "lz_delta_code": 0.49,
    "anomalies": ["ELF_NO_SHDRS", "ELF_WX_SEGMENT", "ELF_MISSING_BUILD_ID"]
  },
  "tier2_capabilities": {
    "runtime": {"lang": "go", "version": "go1.22.5", "stripped": true, "obfuscated_pclntab": true},
    "syscalls_resolved": [
      {"nr": 41, "name": "socket", "site": "0x46a210", "via_wrapper": "0x46a1c0"},
      {"nr": 42, "name": "connect", "site": "0x46a298", "via_wrapper": "0x46a1c0"},
      {"nr": 319, "name": "memfd_create", "site": "0x481044", "via_wrapper": "0x46a1c0"},
      {"nr": 322, "name": "execveat", "site": "0x4810c8", "via_wrapper": "0x46a1c0"}
    ],
    "opaque_syscall_ratio": 0.04,
    "capability_vector": ["CAP_NET_ACTIVE", "CAP_MEMFD_FILELESS", "CAP_EXEC"]
  },
  "tier3_deobf_chain": [],
  "coverage_gaps": []
}
```

### 6.5 Offline Empirical Calibration Protocol
All domain LLRs $\ell(f)$, clique bounds, and synergy weights are **frozen offline** (never self-modifying on the untrusted host) via a reproducible calibration pipeline:
1. **Benign Corpus ($\mathcal{B}$):** $\ge 50{,}000$ real files harvested from fresh Debian 12, Ubuntu 24.04, Fedora 41, and Arch Linux images (including Go/Rust/Zig/Python/Lua/WASM distro packages, compressed media/archives, kernel modules, and open-source developer workspaces).
2. **Adversarial Corpus ($\mathcal{M}$):** Benign synthetic APT PoCs constructed by the Red Team across all 12 attack classes (stripped static Go/Rust/Nim/Zig/raw-ASM implants, multi-byte XOR/rolling droppers, PNG/ZIP/PDF polyglots, `.pyc`/PyInstaller/WASM backdoors, tampered distro binaries, ghost system binaries, multi-layer obfuscated Bash/Python/JS/Perl/Lua/Awk scripts).
3. **Fitting & Temperature Scaling:** Compute Laplace-smoothed empirical log-likelihood ratios on a 70% training split, fit a 1-parameter Platt/temperature scaling calibration on a 15% validation split to minimize Expected Calibration Error ($\text{ECE} \le 0.03$), and lock final thresholds on the untouched 15% test split targeting **$\text{FPR} \le 0.05\%$ on distro files** and **$\text{FPR} \le 0.50\%$ on unpackaged developer files**.

---

## 7. Initramfs Deployment, Security Isolation & Resource Budgets

### 7.1 Dual-Process Architecture & Initramfs Portability
HearthProbe separates privileged read-only filesystem traversal from untrusted file parsing using the same privilege-separated architecture proven in HearthAV's `engine.c` and `offline-reader.c`:

1. **`hearthprobe-walk` (Trusted Supervisor, C11):**
   - Verifies target volume is mounted read-only (`ST_RDONLY`) and distinct from `/` (`st_dev != root_dev`).
   - Traverses the target filesystem with `openat2(RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`.
   - Passes **only** open read-only file descriptors (`O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC`) + canonical relative path + `stat` metadata + Tier 0/Pillar E persistence context over a private `SOCK_SEQPACKET` channel using `SCM_RIGHTS`.
2. **`hearthprobe-core` (Sandboxed Native Worker, C11, Static musl $< 450\text{ KiB}$):**
   - Drops privileges to UID/GID `65534` (`nobody`), clears all capabilities (`PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`).
   - Enforces Landlock read-only (zero path opens allowed after Tier 0 index load) and a strict `seccomp-bpf` allowlist (`read`, `pread64`, `write`, `recvmsg`, `fstat`, `close`, `lseek`, `brk`, `mmap`/`mprotect` **strictly rejecting `PROT_EXEC`**, `clock_gettime`, `exit_group`).
   - Executes Tiers 0, 1, 2, 3A, 3B, and a **minimal C11 Tier 4 scorer** so HearthProbe can run **100% Python-free** in ultra-minimal 16 MiB initramfs images!
3. **`hearthprobe-py` (Optional Sandboxed Script/AST & Full Fusion Worker, Python 3 `-I -S`):**
   - Invoked inside the recovery image (or full initramfs) over a second `SOCK_SEQPACKET` channel **only for escalated scripts, `.pyc`/PyInstaller bundles, and full Evidence-Graph serialization** (typically $< 2\%$ of files on a Linux system, keeping end-to-end scan speed native!).
   - Enforces `RLIMIT_AS = 64 MiB`, `RLIMIT_CPU`, `seccomp-bpf` no-network / no-exec filter, and `sys.setrecursionlimit(128)`.

### 7.2 Memory & Throughput Budget Table

| Component | Peak RSS Ceiling | Typical Throughput / Latency | Notes |
|---|---:|---:|---|
| **Tier 0 Package Oracle Index** (250k files) | `24.0 MiB` | `~200 ms` build; `< 150 ns` lookup | Compact Robin-Hood hash table + prefix-compressed path arena. |
| **Tier 1 Native Triage** (C11, per worker) | `0.6 MiB` | `400–650 MiB/s` (Lite: `< 0.1 ms`/file) | 256 KiB bigram table + 64 KiB LZ table + 64 KiB I/O buffer. |
| **Tier 2 Syscall & Runtime Engine** (C11) | `4.0 MiB` | `120–250 MiB/s` (`PF_X` code only) | Zero-copy `pread` slices; capped callsite table. |
| **Tier 3A/B Native De-Obfuscation** (C11) | `6.0 MiB` | `0.4–15 ms`/blob (hard cap `250 ms`) | 2 MiB cumulative decoded arena + streaming inflate buffers. |
| **Tier 3C + Tier 4 Python Worker** (optional) | `40.0 MiB` | `2–25 ms`/escalated script | Invoked only on `< 2%` escalated files; C11 fallback available. |
| **Total Peak System RAM (Full Engine)** | **`74.6 MiB`** (Hard Cap `96 MiB`) | **~45–90 sec for 250,000-file rootfs** (single core; scales linearly across cores) | Comfortably fits inside a 256 MiB RAM pre-OS initramfs / recovery boot. |

---

## 8. Red-Team Adversarial Threat Model, Known Bypasses & Honest Trust Boundaries

Following HearthAV Research Branch 2's scientific honesty protocol, we explicitly document the adversarial bypasses an APT can attempt against HearthProbe, how the engine responds, and what remains outside static analysis's trust boundary:

| # | Adversarial Attack Against HearthProbe | Engine Defense / Mitigation | Residual Limitation (Honest Trust Boundary) |
|---|---|---|---|
| **A1** | **Local Package DB Poisoning:** Rootkit edits `/var/lib/dpkg/info/*.md5sums` or inserts a fake `dpkg/status` stanza to obtain `PROV_VERIFIED_PACKAGE`. | `.note.package` + `.note.gnu.build-id` cross-check; offline GPG verification of `apt/lists/*_InRelease`; critical system binaries (`sshd`, `libc`, `libpam`, `systemd`) always receive full Tier 1+2 scan regardless of MD5 match. | If an attacker with offline build capacity compiles a trojanized binary *and* forges both `dpkg` and strips `apt/lists` without an external signed baseline, Tier 0 alone cannot prove authenticity. **True cryptographic root of trust requires an external signed manifest, dm-verity, or TPM-measured baseline (Pillars A & B).** |
| **A2** | **Entropy Dilution / English-Word Padding:** Attacker pads AES ciphertext with 80% English prose or null bytes to drop global entropy to `~5.0`. | Sliding-window $H_{\max}$ (`4 KiB` window), entropy step discontinuity $\Delta H_{\max}$, and Markov bigram KL divergence immediately localize the embedded high-entropy slab. | Fine-grained steganography (e.g., 1 LSB per 32 bytes inside a legitimate large uncompressed BMP/WAV) remains below statistical detection thresholds unless paired with a loader stub (caught by Tier 2/3). |
| **A3** | **Off-Disk Keyed Strong Encryption (AES-256-GCM / ChaCha20):** Stager fetches decryption key from C2 at runtime; payload on disk is indistinguishable from uniform random bytes. | Tier 3 does not waste CPU attempting to break AES/ChaCha20; instead, Tier 0 (`GHOST`/`TAMPERED`), Tier 1 (`PACKED_CLIQUE` + `ELF_WX_SEGMENT` + `chi2` cipher match), and Tier 2 (loader stub's `socket`+`connect` + `mmap(RWX)`/`memfd_create` + `execveat`) catch the **stager itself**. | A pure encrypted data blob sitting inertly in `/home` with no loader stub on disk cannot be distinguished from an ordinary user-encrypted file (e.g., GPG/age archive) and will score `CLEAN`/`SUSPICIOUS` unless linked to a loader or persistence hook. |
| **A4** | **Indirect / Encrypted Syscall Dispatch & Self-Modifying Code:** Implant computes syscall numbers dynamically via non-linear lookup table or runtime-decrypted shellcode page. | Tier 2 flags high `opaque_syscall_ratio` ($\rho_{\top} > 0.50$) + `CAP_MEM_RWX` (`mprotect(PROT_EXEC)`/`mmap(RWX)`); Tier 1 flags `ELF_WX_SEGMENT` + `PACKED_CLIQUE`; Tier 4 fires `SYN_PACKED_OPAQUE`. | Exact syscall numbers inside runtime-decrypted pages cannot be statically recovered without dynamic emulation (deliberately excluded from pre-OS static engine for safety/speed). |
| **A5** | **Semantic / Living-off-the-Land (LotL) Benign-Syntax Abuse:** A plain bash script invoking legitimate signed distro tools (`tar`, `scp`, `curl`) without obfuscation. | Tier 3C AST/token dataflow flags `SCRIPT_CRED_EXFIL`, `SCRIPT_REMOTE_TO_EXEC`, and `SCRIPT_PERSIST_INSTALL` combined with Pillar E persistence context. | Perfectly legitimate-looking admin scripts performing authorized backups share syntactic overlap with LotL exfiltration; calibrated priors avoid false alarms on non-sensitive paths while elevating persistence-linked scripts to `SUSPICIOUS`/`HIGH_RISK`. |
| **A6** | **Scanner DoS (Zip/Zstd Bombs, 10k-Section ELF Bombs, Catastrophic Regexes, Symlink Loops):** Crafted files designed to OOM or hang pre-OS scan. | Zero backtracking regexes; checked `uint64_t` ELF math; `openat2(RESOLVE_NO_SYMLINKS)`; hard `32:1` ratio / `2 MiB` / `6`-layer / `250 ms` caps emitting `INCOMPLETE_GAP` (and `T3_DECOMP_BOMB_SUSPECT`). | Deliberately uninspected bomb interiors are never marked `CLEAN`; analyst is explicitly alerted to the coverage gap. |

---

## 9. Concrete Implementation Roadmap & Falsifiable Arena Benchmark Plan

### 9.1 Proposed Source Layout (`research_offline_boot/blue/hearthprobe/`)

```text
research_offline_boot/blue/hearthprobe/
├── Makefile                    # Builds static musl/glibc hearthprobe-core + unit tests + libFuzzer targets
├── include/
│   ├── hp_types.h              # Shared ABI structs, enums, capability bitmasks, gap codes
│   ├── hp_t0_provenance.h      # Tier 0 Robin-Hood index + dpkg/RPM/Pacman/ELF-note APIs
│   ├── hp_t1_triage.h          # Tier 1 entropy/chi2/Markov/LZ/polyglot/ELF-invariant APIs
│   ├── hp_t2_syscall.h         # Tier 2 x86-64/AArch64 decoder, abstract dataflow, runtime IDs
│   ├── hp_t3_deobf.h           # Tier 3A/B XOR/IoC/rolling + bounded encoding/compression peeler
│   └── hp_t4_scorer.h          # Tier 4 C11 Bayesian log-odds scorer + JSON emitter
├── src/
│   ├── main.c                  # Supervisor + SOCK_SEQPACKET + seccomp/Landlock worker entry
│   ├── t0_dpkg.c               # Offline dpkg/status, .list, .md5sums, usrmerge, diversions
│   ├── t0_elf_notes.c          # PT_NOTE parser (.note.gnu.build-id, FDO .note.package)
│   ├── t1_infotheory.c         # Sliding H, chi2, 256x256 Markov bigram KL, fast LZ4/deflate delta
│   ├── t1_containers.c         # Exact EOF/SOF polyglot & overlay engine (ELF/PE/PNG/ZIP/PDF)
│   ├── t1_elf_invariants.c     # Hardened ELF32/64 invariant & packer detector
│   ├── t2_x86_decode.c         # Zero-dependency 15-byte-bounded x86-64 instruction decoder
│   ├── t2_dataflow.c           # Backward register-state abstract interpreter + 1-hop wrapper scan
│   ├── t2_runtimes.c           # Go pclntab/buildinfo, Rust/Nim/Zig, WASM, raw shellcode markers
│   ├── t3_xor_crypt.c          # Single-byte, multi-byte IoC XOR, rolling/additive/rot solvers
│   ├── t3_peeler.c             # Bounded BFS Base64/32/85/Hex/Escape/Zlib/Gzip/XZ/Zstd peeler
│   └── t4_bayes.c              # C11 Evidence-Graph fusion, hard overrides, gap propagation, NDJSON
├── py/
│   ├── hp_scripts.py           # Tier 3C: Safe Python AST + Bash/JS/Perl/Lua/Awk lexers -> Capability IR
│   ├── hp_bytecode.py          # Safe iterative .pyc marshal walker, PyInstaller CArchive, Lua bytecode
│   └── hp_calibrate.py         # Offline Platt/LLR calibration & validation harness
└── fuzz/
    ├── fuzz_elf_t1_t2.c        # LibFuzzer harness for ELF invariants + x86-64 decoder + dataflow
    ├── fuzz_containers.c       # LibFuzzer harness for PNG/ZIP/PDF/PE/WASM boundary parsers
    └── fuzz_t3_deobf.c         # LibFuzzer harness for XOR/IoC + nested peeler bomb immunity
```

### 9.2 Falsifiable Red/Blue Arena Acceptance Criteria (Cycle 2 Benchmark)

HearthProbe will be evaluated quantitatively against ClamAV (`clamscan` / `libclamav` baseline) and HearthAV's current `inspection.py` across a reproducible synthetic + real-distro benchmark suite:

| Metric | Target Threshold | Falsification / Measurement Protocol |
|---|---|---|
| **TPR — Stripped Static Multi-Lang Implants** (Go, Rust, Zig, Nim, musl-C, raw ASM; zero libc imports) | **$\ge 95\%$** (`HIGH_RISK` or `CRITICAL_COMPROMISE`) | 30 synthetic benign-behavior PoC binaries compiled with `-s -w` / `strip -s` exercising `memfd_create+execveat`, `socket+connect`, `ptrace`, `bpf`, `init_module`, and arithmetic-obfuscated syscall numbers. |
| **TPR — Tampered Distro Binaries & Ghost System Binaries** | **$100\%$** | Synthetic offline ext4 rootfs image with trojanized `/usr/bin/*`, modified `.so`, and unowned `/usr/sbin/*` implants. |
| **TPR — Obfuscated & Multi-Layer Payloads** (1B/multi-byte XOR, rolling XOR, 3–5 layer Base64/Hex/Gzip/XZ/Reverse, Bash/Python/JS/Perl/Lua/Awk, `.pyc`, PyInstaller, WASM) | **$\ge 92\%$** | 40 benign synthetic multi-language obfuscated & bytecode payloads; compare directly against ClamAV (`~0%` expected on novel samples). |
| **TPR — Polyglots & Overlays** (PNG+ELF, ZIP+ELF prepend, PDF+JS/shellcode, ELF section cave) | **$\ge 95\%$** | 15 synthetic polyglot test vectors. |
| **FPR — Real Linux Distro Files** (`/usr/bin`, `/usr/lib`, `/lib/modules`, media, archives) | **$\le 0.05\%$** ($\le 5$ per 10,000 files) | Live read-only scan of $\ge 20{,}000$ authentic Debian/Ubuntu system files (including stripped Go/Rust/Python/compressed distro packages). |
| **FPR — Unpackaged Developer Corpus** (custom builds, scripts, media, archives) | **$\le 0.50\%$** | Curated corpus of $\ge 2{,}000$ benign non-packaged binaries/scripts/archives. |
| **Throughput & Peak RSS** | **$\ge 350\text{ MiB/s}$ Tier 1**; **Peak RSS $\le 96\text{ MiB}$** | Measured via `/usr/bin/time -v` (`Maximum resident set size`) on full synthetic + real filesystem scans inside constrained cgroup (`memory.max = 128M`). |
| **Adversarial Bomb & Fuzz Resilience** | **0 crashes, 0 OOMs, 0 hangs $> 300\text{ ms}$, $100\%$ `INCOMPLETE_GAP` honesty** | 10-million-exec LibFuzzer campaign + 1 GiB gzip/zstd/zip-bomb & malformed ELF/PNG/ZIP torture suite under ASan/UBSan. |
