# ADR-0020: HSP-1 Epistemic Scientific Calibration, Ville Soundness, `.deb` FHS Symlink Policy & Regime-3 Parity Closure

- **Status:** Accepted
- **Date:** 2027-01-01
- **Triggers:** CIRS Tier 3 (`>= 3` subsystems: `scanning_engines`, `monitoring_response`, `offline_rescue`, `hearth-fusion`, `hearth-probe`, `_governance.json`), dual-implementation Regime-3 parity (`Py ↔ Rs`)
- **Predecessor ADRs:** [ADR-0002](0002-polyglot-three-regime-parity-and-tcb-freeze.md), [ADR-0004](0004-hearthaudit-v1-epistemic-auditing.md), [ADR-0005](0005-static-fp-parity-latency-and-deep-calibration.md), [ADR-0018](0018-homefront-shield-wave1-hardening-and-deep-wiring.md), [ADR-0019](0019-homefront-shield-wave2-ml-crossfile-and-kernel-storage.md)

## Context

Following [ADR-0019](0019-homefront-shield-wave2-ml-crossfile-and-kernel-storage.md) (baseline anchor `41d17495`), we executed **Homefront Scientific Program v1 (HSP-1)** under the `HearthAudit v1` epistemic methodology ([ADR-0004](0004-hearthaudit-v1-epistemic-auditing.md), Axioms `A1–A10`, exact two-sided 95% Clopper–Pearson CIs, distribution-free quantiles, exact two-sided binomial McNemar paired tests, and pre-registered falsifiable hypotheses `H-HSP-1`..`H-HSP-6`).

Baseline `C0` ran four independent locked labs with zero edits to `HearthAV/` or `research*/`:
1. **`HearthAudit v1` `S1` Bundle:** `31/72` automated metrics measured, `0` veto/schema errors, `global_72_verdict = EPISTEMICALLY_INCONCLUSIVE` (Axiom `A8` locks preserved).
2. **Powered Differential & Statistical Stress Suite (`N = 1,240` shared Py↔Rs files, `M = 10,000` martingale null paths, `320` benign twins, `50×5` metamorphic clusters, `360` monotonicity pairs, `326` LangSec fuzz, `320` UI-injection payloads):** Caught `6` concrete `C0` failures (`AM-13` Ville violation, `AM-24` `60` Py↔Rs flips, `AM-08` `30/320` Py / `10/320` Rs FPs, `AM-09` `74%/76%` MIR, `AM-19` `10/70` Rs bypass, `AM-22` `58/66` Py / `63/66` Rs MLAR, `AM-57` `24/320` & `10/320` leaks, `AM-10` `2/360` sub-threshold byte-density dips).
3. **Air-Gapped Linux 6.8 KVM Userland Ambient & Behavioral Lab (`44` real spawned userland PIDs `133..206`, `0/44` kernel threads):** `0/90` benign FP, `46/48` adversarial attack TPR, catching `4` live runtime/mesh/ancestry defects (`role=""` + `out_of_envelope`, `deception.canary_mutation` `e_value=8.5 < 2.1` floor, `python3.12` cross-toolchain authorization, and 8-parent `any(...)` wrapper spoofing).
4. **6-ISO Air-Gapped KVM Observatory (`2,456` unique benign SHA-256 across Debian 13.8, Mint 27, Pop!_OS 26.04, Ubuntu 26.04.1; `974` disjoint red-team across ParrotSec 7.5 and Kali 2026.4):** Exposed `25` benign Debian `.deb` and `52` Kali `.deb` `archive.path_traversal` alerts caused by FHS symlink targets during read-only inspection.

## Decisions

### 1. Exact Ville-Valid Convex Mixture (`AM-13`, Py ↔ Rs Parity)
- Removed the `raw < 1.0 → 1.0` clamp in `HearthAV/src/monitoring/hearth_mesh_rules.py:convex_mixture_log_e` and `.max(0.0)` clamps in `HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs:convex_mixture_log_e_from_log_p`.
- Valid finite non-negative `e_p` in `[0.0, 1.0)` are preserved faithfully in log-space (`0.0 → -inf`, guarded safely against domain errors with exact `W_NULL = 0.02` floor). Negative values map to `0.0`; non-numeric/`bool`/non-finite inputs map to neutral `1.0` (absent plane).
- **Result (`M = 10,000`, `τ = 20.0`):** `559/10,000` (`5.59%`, `U = 0.0598 > 0.05`, FAIL) → **`143/10,000` (`1.43%`, `U = 0.0167 <= 0.05`, PASS)**. Passed `4/4` `P6` heavy-tailed calibrated null streams (`P(f=0)=0.90, P(f=10)=0.10`, `P(f=0.05)=0.95, P(f=19.05)=0.05`, Pareto-clipped `a=1.5`, mixed spikes) with `10/10` exact Py↔Rs edge parity (`diff <= 1e-6`).

### 2. Strict `.deb` `data.tar*` FHS Symlink Policy (Py ↔ Rs Parity)
- Separated read-only `.deb` FHS symlink validation from member extraction traversal in `HearthAV/src/scanning/hearthprobe_archive_formats.py` and `HearthAV/core/crates/hearth-probe/src/stage0/formats.rs`:
  - `in_deb_data_tar` is enabled **strictly 1 level deep** only for `data.tar*` inside a verified `ar` archive containing **both** `debian-binary` matching `^2\.\d{1,3}\r?\n?$` **and** a `control.tar*` member (reset to `False` on any nested archive).
  - Hardlinks (`typeflag == b'1'`) and regular member names never receive the exemption.
  - Relative symlinks are validated against `dirname(member_name)` via POSIX stack normalization (never escaping root).
  - Absolute symlinks inside verified `.deb` `data.tar*` reject any `..` segment and block sensitive prefixes (`/etc/cron*`, `/etc/pam*`, `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/ld.so.preload`, `/etc/systemd`, `/root`, `/home`, `/proc`, `/sys`, `/dev`).
- **Result:** Eliminated `25/25` Debian 13.8 and `52/52` Kali 2026.4 spurious `.deb` `archive.path_traversal` alerts with **zero** regression on `parrot75`/`kali2026` `T3/T4` detections (`56/974` unchanged).

### 3. Pure-AST JSON Prose-Key Guard (Zero New Rust Dependencies, Py ↔ Rs Parity)
- Replaced line-based prose checks with recursive AST validation (Python `json.loads` with `object_pairs_hook`, Rust zero-dependency recursive-descent walker in `stage2/extract.rs`, keeping `serde_json` strictly in `[dev-dependencies]`).
- Strictly scoped to generic `lang == "json"`; AI-agent and supply-chain manifests (`settings.json`, `package.json`, `tasks.json`) remain **fail-closed** even under `"notes"`.
- Fails closed (`True`) on malformed JSON, nesting depth `> 16`, duplicate keys (both non-prose and prose), `\uXXXX` escapes matching `pipe_sh`, or lone UTF-16 surrogates in keys/values.

### 4. Regime-3 Parity, Metamorphic, ML Artifact, Sanitizer & Runtime Hardening
- **`AM-19` `LPDR` & `AM-22` `MLAR`:** Added Rust `polyglot_elf_zip` dispatch (`stage0/mod.rs`), fixed `is_benign_zipapp` to inspect only the first-line `#!` interpreter token (Py + Rs), fixed Python prefixed-ZIP detection, Python GGUF NFKC Jinja2 SSTI check, Rust safetensors negative/OOB offset check, fake-EOCD `delta.min(pk0)` bug (`ml_artifacts.rs`, `496 <= 500 LOC`), and trailing pickle/ZIP/ELF detection in safetensors (Py + Rs).
- **`AM-08` `BTFR` & `AM-09` `MIR`:** Aligned defensive Markdown prose stripping (`SECURITY_*.md`), Rust `openssl | sh` / `mkfifo` / Perl `'.'` concat / `syscall((a+b))` folding, Python+Rust two-statement `urllib.request.Request(data=)+urlopen`, `dict(os.environ)` / `os.environ.copy()` in single-file extraction, `os.listdir(` in `DESTRUCTIVE_CRYPTO`, and container-prefix normalization (`!zip:`/`!tar:`/`!ar:`/`!cpio:`) in `cross_file`.
- **`AM-24` XOR Parity:** Ranked single-byte XOR keys by `ascii_weights()` and inspected top 3 in Rust `codecs_xor.rs` (matching Python `best_single[:3]`), preventing accidental `iex` single-byte hits on multi-byte repeating keys.
- **`AM-57` `UIN`:** Stripped lone UTF-16 surrogates (`\ud800–\udfff`) and `\u034f`/`\u180e` in `hearthprobe_explain.sanitize_display_text`; stripped Unicode Tag chars (`U+E0000–U+E007F`) and `Cc`/`Cf`/`Cs` before `defang_spoof_claims()` in `offline_report.sanitize_untrusted_text`. Preserved unconditional XML/Pango escaping when `escape_markup=True` (`escape_markup=False` is `0/320` non-idempotent).
- **Runtime / Mesh / Ancestry (`S1-B`):** `out_of_envelope=True` triggers `confused_deputy` even when `role == ""` (Py + Rs, preserving `esys_protected`); hard canary rules (`deception.major`, `deception.canary_mutation`) emit `e_value=15.0, hard_invariant=True` (`log_e = 2.4362 >= 2.1`); `_PYTHON_VER_RE` restricted to `"python3" in allowed_names`; `_proc_ancestry_exes` / `is_verified_tmp_build_path` restricted to immediate parent (`depth 1` / `parent_exes[0]`); `behavior._verified_tmp_build` fails closed on missing paths when `proc_base` is provided.

### 5. Fresh `P6` Generalization-Wave Red-Team (`69` File + `46` Non-File Disjoint Probes)
- Verified `AM-67` disjointness against `HearthAV/tests/` (`0` exact SHA-256 overlaps, `max_J = 0.2188 < 0.80`) and against the `C0` corpus (`0` exact overlaps, `max_J = 0.6719`).
- Initial `P6` exposed `12` defects (`3 CRITICAL`, `6 HIGH`, `2 MEDIUM`, `1 LOW`) including `/etc/cron.d` & `/etc/pam.d` prefix gaps, fake `debian-binary="2.junk\n"`, line-2 `# not python` `.pyz` shebang bypass, single-file `dict(os.environ)`, `os.listdir(` ransomware loop, duplicate JSON keys, and missing-path fail-open. All were fixed in Py↔Rs parity and re-verified (`0` crashes, `0/14` benign FPs, `1` non-executable residual edge case noted below).

## Ratchets & Governance
- Lowered `6` one-way ratchets in [\_governance.json](../subsystems/_governance.json): `hearth_mesh_bridge.py:observation_from_alert` (`59 → 55`), `hearthprobe_acg.py:_extract_cred_fetch_decode_exec_egress` (`207 → 206`), `hearthprobe_acg.py:_extract_persist_crypto_mem_net` (`208 → 205`), `hearthprobe_archive_formats.py:inspect_tar_bytes` (`92 → 81`), `hearth-probe/src/stage2/extract.rs:extract_view_capabilities` (`1189 → 1162`), and removed stale `hearthprobe_archive_formats.py` from `legacy_py_untested_modules`.
- Preserved `TCB = 147,180 / 147,463 LOC` (`within_freeze=True`), `PC_sub = 37.5%`, `ABI = 33/39`, `0` new Rust `unsafe` or non-test `.unwrap()`, `0` edits to `research*/` or frozen `confinement/{lsm,sensor}/*.bpf.c`.

## Honest Epistemic Boundaries & Deferred Items
1. **Axiom `A8` Hard Locks Preserved:** `global_72_verdict` remains **`EPISTEMICALLY_INCONCLUSIVE`** (`31/72` automated metrics measured; `AM-11`, `AM-50`, `AM-53`, `AM-56`, `AM-72` remain locked at `u = 1.0` pending physical/wild/human `P1–P8` external attestations).
2. **`AM-10` Raw-Byte Sub-Threshold Density Artifact (`2/360`):** `hearthprobe_ml_trees` is strictly `+1`-monotone in feature space (`0/120` violations) and decision-monotone at `ALPHA_5E4_THRESHOLD = 0.881323` (`0/30` flips); two 29-byte snippets drop `0.002981 → 0.002515` because zlib amortizes its 6-byte header in `f[2,3,28,29]`. Retraining the compact GBDT without ratio features is deferred to Wave 3.
3. **`P6` Residual Item (`json_adv_11_surrogate_in_cmd`):** A JSON string embedding an RFC 8259-invalid lone UTF-16 surrogate inside the command token (`"\u0063\ud800url ... | sh"`) maps to `U+FFFD` (`c\ufffdurl`) on UTF-8 `execve` and is non-executable in POSIX shells; Stage 1 `normalize_and_fold` was not altered to avoid exceeding its legacy cap.
4. **Remaining `C2` Powered Single-Variant Tier Difference:** `c37_arch_targz_env:m3_encoding_concat` reports identical signal code sets with `Py T4 (9.0)` vs `Rs T3 (8.0)` (`1,240/1,240` `detected` agreement, `1,239/1,240` `tier` agreement).
5. **`AM-09` Broken-Import Corpus Edge (`2/250` variants):** `c36:m2_alpha_rename` and `c37:m2_alpha_rename` renamed the imported module file without updating the `import` statement, leaving no traversable import edge.
6. **Real-OS `T3/T4` Benign `PPV` Calibration:** While `.deb` symlink `archive.path_traversal` FPs dropped to `0`, real distro files such as `Packages.gz`, `busybox`, `gnupg`, `ckbcomp`, `apport/crashdb.py`, and `usr.lib.snapd.snap-confine.real` remain for root-cause semantic refinement in Wave 3 without package allowlists.
