# ADR-0021: Wave-3 Real-OS False-Positive Calibration & Pure-Scale Monotone Prefix-Envelope ML

- **Status:** Accepted
- **Date:** 2027-01-01
- **Triggers:** CIRS Tier 3 / Regime-3 (`hearth-probe` + `hearthprobe_acg` + `hearthprobe_binary_elf` + `hearthprobe_ml_trees` dual-implementation parity) / ratchet lowering (`analyze_elf: 1245 -> 1237`)
- **Supersedes / Builds on:** [ADR-0019](0019-homefront-shield-wave2-ml-crossfile-and-kernel-storage.md), [ADR-0020](0020-hsp1-epistemic-scientific-calibration-and-parity.md)

## Context

At checkpoint `C2` (`ace01855`, [ADR-0020](0020-hsp1-epistemic-scientific-calibration-and-parity.md)), two concrete engineering items remained open under locked air-gapped KVM and `HearthAudit v1` evaluation:

1. **Real-OS Linux Distro `T3/T4` False Positives (`17/2,456`, `0.692%`):** Dissecting every hit across Debian 13.8, Linux Mint 27, Pop!_OS 26.04, and Ubuntu 26.04.1 separated **10** structural/semantic false positives (zero allowlists required) from **7** legitimate high-privilege administration/installer capabilities (`apport/crashdb.py`, `cron-daemon-common`, `debootstrap-udeb`, `finish-install`, `network-console`, `openssh-client`, `popularity-contest`).
2. **Sub-Threshold Raw-Byte Monotonicity Dips (`AM-10` `ASCR`: `2/360`):** `W2-WithFlate2Zlib-64x5` had `0/30` decision flips at `ALPHA_5E4_THRESHOLD = 0.881323`, but `2/30` tiny sub-threshold probability dips (`0.002981 -> 0.002515` on 29-byte snippets) caused by comment stripping, un-delimited IPv4 `\b`, and non-monotone density/window features (`f[2,3]`, `f[28,29]`).

## Decision

### 1. Five Structural Py↔Rs Semantic FP Fixes (Zero Allowlists)

Implemented identically across Python (`HearthAV/src/scanning/`) and Rust (`HearthAV/core/crates/hearth-probe/src/`):

1. **Truncated APT RFC-822 `Packages.gz` (`> 256 KiB`):**
   - Fixed Rust `stage2/extract.rs` to skip `gapless_anchors*` by prefix (matching Python) instead of exact equality.
   - Updated Rust `stage2/mod.rs` to inspect `window_head` when no `raw` view exists, while requiring **all** non-derived raw/window views to pass `!has_manual_script_decl && !has_active_attack_syntax` in both languages.
   - Added `allow_truncated_tail` (`not has_full_raw`) permitting **only** the final line of a non-newline-terminated `window_head` slice to be a pure RFC-822 key prefix (`[A-Za-z][A-Za-z0-9-]*:?`), preventing mid-key truncation hits (`'Ver'`) while failing closed on shell commands or non-truncated files.
2. **Classic AppArmor `#include <tunables/` Profiles (`usr.lib.snapd.snap-confine.real`):**
   - Accepted classic `#include <tunables/` / `include <tunables/` headers when AppArmor block syntax holds (`{`, `}`, capability/deny/owner/` r,`) **and** `has_ld_preload_write` is `false`.
   - Any `/etc/ld.so.preload` line with write/exec ops, missing trailing `,` (including `deny` lines), or non-`r` permissions fails closed.
3. **Compressed Manual Docs & Real-Syntax Declaration Matcher (`busybox.1.gz`, `gnupg.info-2.gz`, `grub-dev.info.gz`, `dahdi README.gz`, `multipath-tools README.md.gz`):**
   - Added `_strip_doc_comp_suffix` / `strip_doc_comp_suffix` stripping at most one trailing `.gz`/`.xz`/`.bz2`/`.zst` before doc/prose extension checks (never classifying `.sh.gz` or `.py.gz` as docs) and included `.md`/`.markdown` in `is_named_proj_doc`.
   - Raised troff `.TH`/`.SH` preamble scan window from `80` to `220` lines for Pod::Man headers.
   - Tightened `_has_manual_script_decl` / `has_manual_script_decl` to real syntax (`def f(`, `function f(`, `class C[:({]`, `from m import s`, structured `import`, `[Service]`, `[Desktop Entry]`), eliminating English prose hits (`"import secret"`, `"function may"`, `"class specification"`).
4. **Regex `/^0x` Anchor & Subscript Bit-Flag Guard (`ckbcomp`):**
   - Added `_has_non_index_xor_hex` / `has_non_index_xor_hex` skipping `^0x` immediately preceded by `/` (Perl/JS regex start-of-string anchor `/^0x...`).
   - Within `[...]` array subscripts containing zero byte-cipher context (`chr(`, `ord(`, `bytes(`, `bytearray`, `fromhex`, `pack(`, `unpack(`, `b64decode`, `b85decode`, `xor`, `^=`), suppressed only low-nibble masks (`<= 0x0f`) and single-bit flags (`<= 0x80` and power of two). All multi-bit keys (`0x5A`, `0x1337`), non-subscript XORs, and cipher-helper lines continue firing.
5. **Hardened `ET_DYN` Shared-Library `.rodata` Guard (`libseccomp.so.2.6.0`):**
   - Added `PT_GNU_RELRO` (`0x6474E552`) + `.note.gnu.build-id` + exact undefined `.dynsym` import inspection (`memfd_create`, `execveat`, `fexecve`) + raw syscall check (`319, 322, 356, 358, 279, 281`) to Python (`hearthprobe_binary_elf.py`) and Rust (`stage3/elf.rs`, extracted into `dynsym_has_inmem_import`, `is_hardened_shared_lib_rodata_safe`, and `maybe_push_inmem_loader_signal`, lowering `analyze_elf` legacy cap `1245 -> 1237`).
   - Kept `is_legit_shared_lib` unchanged for `dlsym` interposition and XOR scan caps.

### 2. ML Monotonicity: Null Retrain Experiment & Pure-Scale Monotone Prefix-Envelope Theorem

- **Rejected Naive Retrain (`W3-RawMono-64x5`):** A leak-free 12,742-file dataset (`6,753` benign distro scripts vs `5,989` unfiltered ParrotSec 7.5 package scripts, `0` overlap against `4,818` excluded SHA-256s) with monoid-homomorphic filtering and deterministic LZ78 + bigram entropy achieved `0/100,000`, `0/30`, and `0/2,000` monotonicity violations and `1.11e-16` export parity, **but failed the sealed-test graduation gate** (`ROC-AUC = 0.6300 < 0.72`, `TP@5e-4 = 0/937`). Root cause: unfiltered `exploitdb`/offensive scripts are shorter and un-obfuscated relative to long benign distro Python modules, creating a severe length/task confound. Per our preregistered gate, the candidate was **rejected** rather than replacing the 167,442-file sealed-tested `W2-WithFlate2Zlib-64x5` trees (`ROC-AUC = 0.7887`, `PR-AUC = 0.5502`).
- **Adopted Pure-Scale Monotone Prefix-Envelope (`W2-WithFlate2Zlib-64x5` preserved):**
  - Replaced comment stripping in `extract_script_text_features` and `has_cheap_tree_trigger` with the monoid-homomorphic filter `buf = data[:512 KiB].replace(b"\x00", b"")` (preserving zero-width/bidi characters inside `#` comments).
  - Replaced trailing `\b` IPv4 matching with explicit trailing delimiter lookahead (`[ \t\r\n'"/:;,)\]}]`) so appending digits cannot un-match a prior IPv4 literal.
  - Evaluated the frozen `W2` trees over the full-buffer strictly additive base vector plus fixed prefix checkpoints `CHECKPOINTS = (4096, 16384, 65536, 262144, 524288)` using a single-pass incremental 256-byte histogram, `O(log k)` prefix counts, and `<= 16 KiB` cached `zlib`/`flate2` + IoC probes, returning the argmax-probability feature vector.
  - Guarantees `p(A || B) >= p(A)` across all byte strings `A, B` while keeping `NODES`, `BASE_LOGIT`, `ALPHA_5E4_THRESHOLD`, and `ALPHA_1E4_THRESHOLD` unchanged.

## Verification (`C3` vs `C2` & `C0`)

| Metric | `C0` (`41d17495`) | `C2` (`ace01855`) | **`C3` (Wave 3)** | Exact McNemar |
|---|---:|---:|---:|---|
| Benign Real-OS `T3/T4` (`N=2,456`) | `17` (`47` any) | `17` (`0.692%`) | **`7` (`0.285%`, CI95 `[0.115%, 0.586%]`)** | `C2→C3`: `b=10, c=0, p=1.953e-03`; `C0→C3` any: `b=40, c=0, p=2.000e-12` |
| Mint 27 / Ubuntu 26 / Pop!_OS 26 / Debian 13 | `0 / 2 / 2 / 44` | `0 / 2 / 2 / 14` | **`0 / 0 / 1 / 6`** (`tree_hits=0`) | — |
| Disjoint Red-Team `T3/T4` (`N=974`) | `56` | `56` | **`54`** (`parrot75`: `35/35`, `kali2026`: `19`, only `busybox` & `libcfitsio` docs cleared) | `C2→C3`: `b=0, c=2, p=0.500` |
| `AM-10 ASCR` (`N=360`) | `2/360` | `2/360` | **`0/360`** (`+ 0/2,000` raw-byte fuzz) | `C2→C3`: `p=0.500` |
| `AM-24 PIPR` (`N=1,240`) | `1,180/1,240` | `1,240/1,240` | **`1,240/1,240`** (`0` flips, tier `1,239/1,240`) | `C0→C3`: `p < 1e-12` |
| `AM-08 BTFR` (`N=320`) | Py `30` / Rs `10` | Py `0` / Rs `0` | **Py `0` / Rs `0`** | `C0→C3`: `1.86e-09` / `1.95e-03` |
| `AM-09 MIR` (`50×5`) | Py `37` / Rs `38` | Py `48` / Rs `48` | **Py `48` / Rs `48`** | `C0→C3`: `9.77e-04` / `1.95e-03` |
| `AM-19` / `AM-21` / `AM-22` / `AM-57` | — | `0/70`, `66/66`, `66/66`, `0/320` | **`0/70`, `66/66`, `66/66`, `0/320`** | — |
| Theorem-2 `PPV` (`T3/T4`, `π=1e-2`) | — | `0.077` | **`0.1642`** (`0.1718` any det) | `2.1×` precision gain |

## Consequences

- **Positive:** Cut benign real-OS distro `T3/T4` hits by **`58.8%` vs `C2`** (`17 → 7 / 2,456`, **`85.1%` vs `C0` any-det `47 → 7`**) with zero allowlists and zero offensive-tool recall loss; achieved **`0/360`** `AM-10` monotonicity violations and **`0/2,000`** raw-byte append fuzz violations; lowered `stage3/elf.rs:analyze_elf` ratchet cap `1245 → 1237`; preserved `TCB = 147,180 / 147,463`, `PC_sub = 37.5%`, `active_core = 33/33`, zero new Rust `unsafe`/`.unwrap()`, and `0` edits to `research*/` or frozen BPF.
- **Residual & Epistemic Honesty:** All `7` remaining benign distro `T3/T4` hits are genuine high-privilege capabilities (`apport/crashdb.py`, `cron-daemon-common`, `debootstrap-udeb`, `finish-install`, `network-console`, `openssh-client`, `popularity-contest`). `HearthAudit v1` `global_72_verdict` remains `EPISTEMICALLY_INCONCLUSIVE` (`31/72` measured, Axiom `A8` locks preserved).
- **Follow-Up:** Minor `libz` (`level=1`) vs `flate2`/`miniz_oxide` (`Compression::fast()`) divergence can shift borderline ML scores on large Python regex/security source files (e.g. `hearthshell_chain_expand.py`); replacing `zlib`/`flate2` inside `stage4_ml_trees` with a bit-exact complexity statistic **only** when paired with a properly task-matched obfuscated-payload corpus remains a future research option.
