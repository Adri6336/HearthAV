import json
from pathlib import Path

BASE = Path("/home/self/Repo/Security/HearthAV Research 2")
RES = BASE / "research_offline_boot"

phase("Phase 1: Parallel Upstream Offline Hardening & Cross-Corpus R1 vs R2 Differential Audit")

upstream_prompt = r"""You are the Principal Upstream Offline Hardening Engineer for HearthAV.
Working directory: `/home/self/Repo/Security/HearthAV Research 2` (branch `integration/offline-bootloader`, synced from Research 1's `main` `65fa33a`).
Offline Rust build/test command (works right inside the sandbox!):
`CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo ...`

Read `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/docs/proposed_upstream_fixes.patch`, `docs/HEARTHAV_INTEGRATION_PLAN.md`, and inspect:
- `HearthAV/core/system/hearth-recovery.service`
- `HearthAV/core/bins/hearth-recovery/src/main.rs`
- `HearthAV/offline.py`
- `HearthAV/recovery.py`
- `HearthAV/test_recovery.py`, `HearthAV/test_platform.py`, `HearthAV/test_offline_reader.py`

Apply clean, surgical, production-grade hardening to ONLY these offline/recovery files (do NOT disturb Research 1's `desktop.py`, `scanner.py`, `hearthprobe*.py`, `hearth-fusion`, `adaptive.py`, `sensor.bpf.c`, or `net_lsm.bpf.c` so future merges stay conflict-free!):
1. **`HearthAV/core/system/hearth-recovery.service` (`H-01`/`H-02`):** Remove `ConditionPathExists=/etc/hearthd/firewall` (and document clearly in a comment why: deleting `/etc/hearthd/firewall` offline must NEVER bypass managed-mode safe firewall recovery!).
2. **`HearthAV/core/bins/hearth-recovery/src/main.rs` (`H-03`):** Replace path-based `symlink_metadata` + `read_to_string` TOCTOU pattern on `/etc/hearthd/firewall` with `O_RDONLY | O_NOFOLLOW` file-descriptor-pinned read (`File::open` with `OpenOptionsExt::custom_flags(libc::O_NOFOLLOW)` or `openat2`/pinned `fstat` verifying regular file, root-owned, mode `& 0o022 == 0`, size `<= 4096` on the SAME open fd before reading! Check what crates `hearth-recovery/Cargo.toml` uses; use `#![forbid(unsafe_code)]` if feasible or clean safe `std::os::unix::fs::OpenOptionsExt` with `O_NOFOLLOW = 0x20000` on Linux x86-64/std or `libc` if already in Cargo.toml!). Add focused unit tests in `hearth-recovery/src/main.rs` verifying: (a) managed mode activates even when `/etc/hearthd/firewall` is missing, and (b) symlinked/world-writable firewall config is refused. Ensure `cargo clippy --offline -p hearth-recovery --all-targets -- -D warnings` and `cargo test --offline -p hearth-recovery` pass 100%!
3. **`HearthAV/offline.py` (`O-02`, `O-03`, `O-09`):**
   - `O-02`: Case-insensitive FAT32 ESP exclusion for `esp/loader/random-seed` (e.g. `key.lower() == "esp/loader/random-seed"`).
   - `O-03`: Expand `PROTECTED` / protected coverage in `offline.py` cleanly without breaking existing `test_offline_reader.py` / `test_platform.py` expectations (check how `offline-reader.c` and tests validate `PROTECTED` — preserve 100% compatibility with existing `offline-reader.c` while safely handling all non-README `/etc/sudoers.d/*` files in `Survey` without silent blind spots!).
   - `O-09`: Ensure `encode()` / path recording safely handles raw non-UTF-8 surrogate-escaped POSIX paths into strict RFC 8259 JSON (zero lone surrogates `\udc80`..`\udcff`!) AND flags Unicode Bidi overrides cleanly.
4. **`HearthAV/recovery.py` (`V-08`, `V-09`):**
   - `V-08`: Prevent noisy archive/gap storms from evicting critical `match`/`review` findings in `Walk.record()` — keep separate bounded priority queues/buckets so high-severity detections (`match` and high-risk `review`) are NEVER crowded out by low-severity limit/gap entries, while keeping the exact JSON schema keys (`first_matches`, `first_reviews`, `first_gaps`, etc.) 100% backward compatible with `test_recovery.py`!
   - `V-09`: Strict RFC 8259 safe path sanitization in `recovery.py` (no raw lone surrogates or unescaped control chars).
5. **Add crisp regression tests** in `HearthAV/test_recovery.py` and `HearthAV/test_platform.py` covering `H-01`/`H-02`, `O-02`, `O-09`, `V-08`, and `V-09`!
6. **Verify ZERO regressions across the entire repository:**
   - Run `python3 -m unittest discover -s HearthAV -p "test_*.py" -q` (must pass ALL ~600+ tests!)
   - Run `CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo test --offline --manifest-path HearthAV/core/Cargo.toml -p hearth-recovery`
   - Run `CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo clippy --offline --manifest-path HearthAV/core/Cargo.toml -p hearth-recovery --all-targets -- -D warnings`

Return a concise summary of all applied upstream hardening changes and exact test counts via finish."""

crosscorp_prompt = r"""You are the Principal Cross-Corpus Differential Benchmark Scientist for HearthAV.
Working directory: `/home/self/Repo/Security/HearthAV Research 2`.
Offline Rust build/test command (works right inside the sandbox!):
`CARGO_HOME=/tmp/hearth-arch/cargo PATH="/tmp/hearth-arch/toolchain/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:$PATH" cargo ...`

Execute a rigorous, quantitative **Head-to-Head Cross-Corpus Differential Audit** between Research 1's production `#![forbid(unsafe_code)]` Rust `hearth-probe` (`HearthAV/core/crates/hearth-probe`) and Research 2's deep-file/kernel Red-Team corpus (`research_offline_boot/red/gen_probe_arena.py` + `BYP3-01..05`) AND Research 1's 129 Wave 1–4 corpus (`research/corpus/`):

1. **Build a fast Rust CLI evaluator wrapper** (e.g., an example binary `HearthAV/core/crates/hearth-probe/examples/probe_cli.rs` — strictly clean `#![forbid(unsafe_code)]` and clippy-clean!) that takes file paths (or `--manifest-jsonl`) on stdin/args, invokes `hearth_probe::ProbeEngine::new().scan_bytes(hint_name, &bytes)` (both with `hint_name` AND with `hint_name = ""` content-only!), and prints JSONL verdicts `{path, detected, tier, score, top_signal, elapsed_ms}`!
   - Compile with `cargo build --release --offline --manifest-path HearthAV/core/Cargo.toml -p hearth-probe --example probe_cli`.
2. **Write & run `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/arena/run_phase1_cross_corpus.py`**:
   - **Experiment A (R1 Rust `hearth-probe` vs R2 Deep-File Corpus):**
     - Generate R2's marker-free `Dev-B` (`--seed 42 --variant B`) and `Blind-B` (`--seed 8882026 --variant B`) via `research_offline_boot/red/gen_probe_arena.py` into `/tmp/hearth_p1_crosscorp/`.
     - Evaluate R1's `probe_cli` (both filename-hinted AND content-only `""`) on ALL 27 fixtures / 66 artifacts (Sub-Matrices 5A, 5B, 5C, 5D, `BYP3-01..05`, `NEG-08`, `NEG-09`, `D6-04..06`).
     - Record exact TPR, FPR, Torture pass rate, latency, AND an exact item-by-item list of **every single R2 artifact that R1's `hearth-probe` MISSED** (categorizing whether the miss is: (i) missing Tier 0 offline dpkg provenance, (ii) missing IoC multi-byte XOR -> binary re-entry, (iii) missing container/polyglot feature like JPEG COM/post-EOI, PNG `iTXt`, ZIP EOCD comment ELF, (iv) missing dynamic-linker `DT_AUDIT`/fake Build-ID, or (v) missing syscall/obfuscation pattern!).
   - **Experiment B (R2 `hearthprobe.py` vs R1 Wave 1–4 Corpus):**
     - Evaluate R2's `research_offline_boot/blue/hearthprobe.py` on R1's 129 Wave 1–4 synthetic malicious files (`research/corpus/manifest*.json`) + 40 benign lookalikes!
     - Record exact TPR & FPR by wave/category so we see objectively where R1's Rust `hearth-probe` dominates R2's prototype (e.g., 20+ exotic languages, ARM64/IA32, zero-IOC ML, speed) and where R2 uniquely beats R1!
   - Clean up `/tmp/hearth_p1_crosscorp/` afterwards.
3. Save complete machine-readable differential report to:
   - `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/phase1_cross_corpus_diff.json`
   - `/home/self/Repo/Security/HearthAV Research 2/research_offline_boot/reports/phase1_cross_corpus_diff.md`
   including an exact prioritized Engineering Closure Checklist for Phase 2!

Return a crisp executive summary table of Experiment A & Experiment B and the exact list of R2 capabilities to port into R1's Rust `hearth-probe` + `hearth-provenance` in Phase 2 via finish."""

res_p1 = await parallel(
    [
        ("Upstream Offline Hardening Engineer", upstream_prompt),
        ("Cross-Corpus Benchmark Scientist", crosscorp_prompt),
    ],
    lambda item: agent(item[1], schema={"type": "string"}, role=item[0]),
)
for r in res_p1:
    log("[Phase 1]", r[:500])
print("\n---\n".join(res_p1))
