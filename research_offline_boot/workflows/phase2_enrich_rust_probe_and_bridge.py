import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 2")
RES = BASE / "research_offline_boot"

phase("Phase 2A: Parallel Build — Enrich Rust hearth-probe, New hearth-provenance Crate & Live Cross-View Bridge")

probe_enrich_prompt = r"""You are the Principal Rust Detection Scientist upgrading HearthAV's production `#![forbid(unsafe_code)]` Rust crate `HearthAV/core/crates/hearth-probe` (`HearthAV/core/Cargo.toml`).
Offline Rust build/test command:
`CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo ...`

Read:
- `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/phase1_cross_corpus_diff.md`
- `HearthAV/core/crates/hearth-probe/src/lib.rs`, `types.rs`, `codecs.rs`, `stage0.rs`, `stage1.rs`, `stage2.rs`, `stage3.rs`, `examples/probe_cli.rs`
- Also inspect `HearthAV/core/bins/hearth-scan-worker/src/main.rs` so any `ProbeVerdict` field additions (`coverage_gaps`, `incomplete`) stay 100% compatible with `hearth-scan-worker`!

Strict engineering invariants:
- Maintain `#![forbid(unsafe_code)]` and `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]` across ALL modules!
- Use ONLY dependencies already locked in `HearthAV/core/Cargo.lock` (do NOT add uncached external crates!).
- Keep `hearth-probe` blazing fast (target `< 4 ms` p95, `0` crashes/hangs) and **`0/2,500` (or `<= 0.04%`) real Linux OS FPR**!

Close ALL 5 content-engine closure items from `phase1_cross_corpus_diff.md`:
1. **P0 — Raw-Buffer IoC Multi-Byte XOR (1..32B), Rolling CBC-XOR, ADD+ROT Streams, Unpadded URL-Safe B64 / Base85 -> XOR, & Stage 1 -> Stage 0/3 Binary/Archive Re-Entry (`stage1.rs`, `lib.rs`):**
   - Port bounded raw-buffer IoC/Kasiski repeating-key XOR cryptanalysis (key lengths 1..32B) with BOTH ASCII-script scoring AND binary-magic-anchor scoring (`\x7fELF`, `\x1f\x8b`, `PK\x03\x04`, `#!/`) to close `D5-01` (`xor_1b`, `xor_4b`, `xor_16b`, `xor_32b`) and `BYP3-02` (`12b_xor_lownull_elf`, `8b_xor_gzip`).
   - Port rolling CBC-XOR (`pt[i] = ct[i] ^ ct[i-1] ^ k`), constant ADD+ROT, and position-dependent ADD+ROT inverse solvers (`D5-02`).
   - Chain unpadded URL-safe Base64 and raw Base85 (RFC 1924 / Ascii85) decoded outputs into the raw-buffer XOR solver (`BYP3-02`).
   - Add a strictly bounded **Stage 1 -> Stage 0/3 Re-Entry Loop** in `lib.rs` so decoded/decrypted views with ELF/GZIP/ZIP/XZ/Zstd magic re-enter Stage 0 container extraction and Stage 3 binary/syscall inspection (without infinite loops — cap total re-entry views!).
   - CAREFUL on FPR: NEVER flag random compressed media/binaries on XOR unless the recovered plaintext actually passes strict structural verification (valid ELF64/32 header with suspicious capabilities OR valid GZIP/ZIP that unpacks to suspicious content OR decoded script triggering Stage 2 ACG capability conjunction!).
2. **P0 — Deep Container Smuggling Extractors (`stage0.rs`):**
   - PNG chunk walker extracting `tEXt`, `zTXt` (zlib-inflated), `iTXt` (whitespace/line-wrapped Base64 aware), and non-standard private chunks (`D5-05b`, `BYP3-03b`).
   - Bounded PDF `/FlateDecode` embedded stream extraction (`D5-06b`).
   - ZIP EOCD comment carving (`comment_len > 0`) feeding carved ELF/script payloads into Stage 0/1/3 (`BYP3-03c`).
3. **P1 — x86-64 Syscall Constant Folding & Pure-Rust Zstd Frame Decompressor (`stage3.rs`, `codecs.rs`):**
   - Extend `stage3.rs` x86-64 backward/forward syscall abstract evaluator with constant folding across `xor`/`add`/`sub`/`lea`/`imul`/`rol`/`ror`/`bswap`/`xchg`/`push+pop` and inter-register moves (including callee-saved `r12`/`rbx` and 1-hop wrapper calls) so `D5-12` and `BYP3-01` resolve cleanly!
   - Also allow `memfd_create` (319) + `socket` (41) + `connect` (42) capability fusion in stripped static ELFs even when `execveat` (322) isn't present.
   - Implement a clean, bounded, pure-Rust `#![forbid(unsafe_code)]` Zstd (`0x28 0xB5 0x2F 0xFD`) frame decompressor (supporting raw, RLE, and compressed blocks / Huffman + FSE or streaming standard RFC 8878 decompression — NOTE: if full FSE+Huffman Zstd in pure Rust is large, check carefully how `D5-03b` and `D6-04d` are compressed by `/usr/bin/zstd` and implement a real, RFC 8878-compliant bounded pure-Rust Zstd decoder covering raw, RLE, and FSE+Huffman compressed blocks cleanly, tested directly against `zstd`-compressed test payloads including `D5-03b` and `D6-04d`!).
4. **P1 — `/etc/ld.so.preload` & Linker Interposition (`stage2.rs`, `stage3.rs`):**
   - Detect `/etc/ld.so.preload` persistence entries (`D5-10a`, both hinted and content-only when a tiny file lists suspicious `.so` paths like `/tmp/`, `/dev/shm/`, `/var/tmp/`, `/usr/lib/libaudit_ext.so` etc., with 0% FPR on normal `/etc/` or OS text files!).
   - Add `RTLD_NEXT` + `dlsym` interposition detection (`getdents64`/`readdir`/`openat`) in `stage3.rs`.
5. **P2 — Fail-Closed Torture Telemetry (`types.rs`, `lib.rs`, `stage0.rs`, `stage3.rs`, `examples/probe_cli.rs`):**
   - Add `pub incomplete: bool` and `pub coverage_gaps: Vec<String>` to `ProbeVerdict`.
   - Surface `Stage0Result.limits` (removing `#[allow(dead_code)]`) for decompression ratio/depth/fan-out bombs (`D6-04a..d`, `D6-05a..b`) AND malformed ELF header bounds checks (`D6-06a..d`: truncated ELF, OOB `e_shoff`/`e_shnum`, non-null-terminated `.shstrtab`) directly into `ProbeVerdict.coverage_gaps` and `incomplete = !coverage_gaps.is_empty()`!
   - Update `examples/probe_cli.rs` to print `incomplete` and `coverage_gaps` in JSONL!

Verification MUST pass ALL 4 gates before finishing:
1. `cargo test --offline --manifest-path HearthAV/core/Cargo.toml -p hearth-probe -p hearth-scan-worker` (100% pass!)
2. `cargo clippy --offline --manifest-path HearthAV/core/Cargo.toml -p hearth-probe -p hearth-scan-worker --all-targets -- -D warnings` (0 warnings!)
3. `cargo build --release --offline --manifest-path HearthAV/core/Cargo.toml -p hearth-probe --example probe_cli -p hearth-scan-worker`
4. Run `research_offline_boot/arena/run_phase1_cross_corpus.py` AND check Research 1's 129 Wave 1–4 + 40 lookalikes + 500+ real OS files (from `research/corpus/benign_system_2500.json`) via `probe_cli`! Assert:
   - **0 regressions on R1 Waves 1–4 (`129/129` hinted / `128+/129` content-only) and `0/40` lookalikes!**
   - **`0/2,500` (or `<= 1/2,500`) real OS FPR on `research/corpus/benign_system_2500.json`!**
   - **19/19 (100%) of content-inspectable R2 misses closed** (every R2 positive except `D5-17b` which requires offline Tier 0 dpkg provenance!), **`0%` FPR on `NEG-08`/`NEG-09`**, AND **`100%` fail-closed `incomplete=true` on `D6-04a..d`, `D6-05a..b`, `D6-06a..d`**!

Return exact quantitative before/after metrics via finish."""

provenance_prompt = r"""You are the Principal Rust Systems Engineer building a brand-new `#![forbid(unsafe_code)]` crate `HearthAV/core/crates/hearth-provenance` inside the HearthAV Rust workspace (`HearthAV/core/Cargo.toml` already uses `members = ["crates/*", "bins/*"]`!).
Offline Rust build/test command:
`CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo ...`

Read `research_offline_boot/blue/hearthprobe_core.c` (Tier 0 dpkg index), `research_offline_boot/blue/hearthprobe.py` (Tier 0 provenance logic), and `HearthAV/core/Cargo.lock`.
NOTE: Do NOT touch `HearthAV/core/crates/hearth-probe` (a sibling agent is editing it in parallel!). Only create `HearthAV/core/crates/hearth-provenance/`!

Design & implement `HearthAV/core/crates/hearth-provenance`:
- `Cargo.toml`: uses ONLY crates already locked in `HearthAV/core/Cargo.lock` (e.g., `sha2`, `serde`, `serde_json`, `thiserror` — check exact versions in `Cargo.lock`! Implement clean pure-Rust RFC 1321 MD5 directly inside `src/md5.rs` so zero new dependencies are needed!).
- `#![forbid(unsafe_code)]` and `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]`!
- Core capabilities:
  1. **Offline `dpkg` Provenance Oracle (`DpkgOracle`):**
     - Supports loading either from a filesystem rootfs directory (`DpkgOracle::from_rootfs(path)`) OR directly from in-memory `(status_bytes, list_files, md5sums_files)` (`DpkgOracle::from_memory(...)`) — crucial for Phase 3's zero-mount raw-ext4 Guardian!
     - Handles `usrmerge` normalization (`/bin` <-> `/usr/bin`, `/sbin` <-> `/usr/sbin`, `/lib` <-> `/usr/lib`, `/lib64` <-> `/usr/lib64`).
     - Detects **missing or truncated `.md5sums`** for installed packages (`DPKG_MD5SUMS_MISSING_OR_TRUNCATED`, closing `BYP3-05`)!
     - Classifies any `(rel_path, content_bytes)` into:
       - `ProvenanceVerdict::VerifiedPkg { package, md5_hex }`
       - `ProvenanceVerdict::TamperedPkg { package, expected_md5, actual_md5, build_id_anomaly }` (`CRITICAL_COMPROMISE`)
       - `ProvenanceVerdict::GhostSysBin { system_dir }` (unowned executable/shared-lib in `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/usr/lib`, `/lib`, `/usr/libexec`, `/usr/local/bin`, `/usr/local/sbin` -> `HIGH_RISK`)
       - `ProvenanceVerdict::MissingChecksums { package }` (`HIGH_RISK`)
       - `ProvenanceVerdict::Unpackaged`
  2. **ELF Provenance Note Inspector (`inspect_elf_provenance(bytes)`):**
     - Bounds-checked pure-Rust ELF64/32 `.note.gnu.build-id` and `.note.package` (FDO package note) parser!
     - Flags malformed/fake/all-zero/tiny Build-IDs (`ELF_FAKE_BUILD_ID`, closing `BYP3-05`), `DT_AUDIT`, and `DT_RUNPATH`/`DT_RPATH` pointing to `/tmp`, `/dev/shm`, `/var/tmp`!
  3. **Comprehensive Unit & Real-Host Tests:**
     - Test RFC 1321 MD5 against all official RFC 1321 test vectors.
     - Test `DpkgOracle::from_memory` and `from_rootfs` against clean package files, tampered system binaries (`D5-17b`), ghost binaries in `/usr/sbin`, `/usr/libexec`, `/usr/local/bin` (`D5-17c`, `BYP3-05`), truncated `.md5sums`, `usrmerge` aliases, and fake Build-ID ELFs.
     - Test live read-only `DpkgOracle::from_rootfs("/")` against real host `/usr/bin/ls` and `/usr/bin/bash` (if `/var/lib/dpkg/status` exists) verifying `< 250 ms` load time and `VerifiedPkg` classification!

Verify:
- `cargo test --offline --manifest-path HearthAV/core/Cargo.toml -p hearth-provenance` (100% pass!)
- `cargo clippy --offline --manifest-path HearthAV/core/Cargo.toml -p hearth-provenance --all-targets -- -D warnings` (0 warnings!)

Return a concise technical summary and exact test/timing results via finish."""

crossview_bridge_prompt = r"""You are the Live-to-Offline Cross-View Bridge Engineer for HearthAV.
Working directory: `/home/self/Repo/Security/HearthAV Research 2`.

Read:
- `research_offline_boot/blue/hearthboot_crossview.py` (exact `hearthboot-live-snap-v1` schema!)
- `HearthAV/guard.py` (to see how the live platform guard records observations without breaking anything in Research 1!)
- `HearthAV/test_platform.py`

Build the clean, zero-conflict **Live-to-Offline Cross-View Snapshot Bridge**:
1. Create standalone module `/home/self/Repo/Security/HearthAV Research 2/HearthAV/crossview_snap.py`:
   - Collects a canonical, read-only, `O_NOFOLLOW`-pinned Tier A live-OS view snapshot matching the exact `hearthboot-live-snap-v1` schema (`format`, `snap_seq`, `captured_utc`, `captured_unix`, `quiesced`, `prev_snap_sha256`, `entries` with `sha256`/`size`/`mode`/`uid`/`gid`/`ctime_ns`/`xattrs_hex`, `sig_alg: "HMAC-SHA256-LSK"`, `signature`).
   - Strict RFC 8259 byte-safe path serialization (zero lone surrogates, escapes control chars, detects Bidi overrides).
   - Supports atomic hash-chained snapshot rotation (`prev_snap_sha256`, monotonic `snap_seq`) and `quiesced=True` mode (for `systemd-shutdown` hook) vs periodic mode (`quiesced=False`).
   - Compatible 100% directly with `research_offline_boot/blue/hearthboot_crossview.py` (and Phase 3's Rust `hearth-crossview` crate!).
   - Provide clean CLI (`python3 crossview_snap.py --root DIR --out FILE --key-file FILE [--quiesced]`) AND Python API (`collect_live_snapshot(...)`, `verify_live_snapshot(...)`).
2. Add a minimal, surgical 6-line hook in `HearthAV/guard.py` (check exact structure of `guard.py` first!) so that when critical integrity observations fire (`module_view_conflict`, `privileged_files_changed`, `firmware_state_changed`), the guard's status/platform record cleanly surfaces `offline_scan_recommended: True` (preserving 100% backward compatibility with all existing `test_platform.py` / `test_audit.py` / `test_unified.py` tests!).
3. Write comprehensive unit tests in `/home/self/Repo/Security/HearthAV Research 2/HearthAV/test_crossview_snap.py` testing:
   - Canonical snapshot generation, hash-chain continuity across 3 snapshots, signature verification, tamper rejection, RFC 8259 non-UTF-8/Bidi safety, `quiesced` flag, AND live round-trip interoperability with `research_offline_boot/blue/hearthboot_crossview.py`!
   - `guard.py` `offline_scan_recommended` behavior without breaking existing tests.
4. Run `python3 -m unittest HearthAV/test_crossview_snap.py HearthAV/test_platform.py HearthAV/test_audit.py` to confirm 100% pass and 0 regressions!

Return a concise summary and exact test counts via finish."""

res_p2 = await parallel(
    [
        ("Rust HearthProbe Enricher", probe_enrich_prompt),
        ("Rust HearthProvenance Architect", provenance_prompt),
        ("Live Cross-View Bridge Engineer", crossview_bridge_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p2:
    log("[Phase 2]", r[:450])
print("\n---\n".join(res_p2))
