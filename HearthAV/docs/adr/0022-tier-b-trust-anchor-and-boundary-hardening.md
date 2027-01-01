# ADR-0022: Tier B Trust-Anchor & Adversarial Input Boundary Hardening

- **Status:** Accepted
- **Date:** 2027-01-01
- **Triggers:** CIRS Tier 3 (`guard.py`, `native/`, `hearthav-guard.service`, `hearthav-bash-inspector.service`), cross-cutting (`>= 3` Tier B subsystems), privilege-boundary updates, and Regime-3 Py↔Rs parity updates.
- **Related:** [ADR-0001](0001-hearthscale-12-unit-4-stratum-dag.md), [ADR-0002](0002-polyglot-three-regime-parity-and-tcb-freeze.md), [ADR-0004](0004-hearthaudit-v1-epistemic-auditing.md), [ADR-0005](0005-static-fp-parity-latency-and-deep-calibration.md), [TRUST_BOUNDARIES.md](../generated/TRUST_BOUNDARIES.md).

## Context

An independent comprehensive security audit of **Tier B** of HearthAV — strictly scoped to:

- **Unit 4:** `integrity_substrate` + `audit_policy_orch` (`HearthAV/src/audit_policy/`, pure rule leaves in `HearthAV/src/monitoring/{hearth_mesh_rules,trap_alerts,web_reputation}.py`, and `hearthav-guard.service`)
- **Unit 5:** `scanning_engines` (`hearth-probe`, `hearth-scan-worker`, `engine.c`, `HearthAV/src/scanning/`, plus `HearthAV/src/monitoring/{mountpolicy,preservation}.py`)
- **Unit 6:** `bash_inspector` (`HearthAV/native/hearthshell/`, `HearthAV/src/hearthshell/`, and `hearthav-bash-inspector.service`)

identified **41 findings** (`B4-01..14`, `B5-01..15`, `B6-01..12`) across authentication/TOCTOU gates, static parser DoS & evasion, Regime-3 Python↔Rust parity gaps, C11 sandbox/bounds hygiene, worker confinement, and systemd unit hardening.

## Decision

Remediate all Tier B findings in four scoped engineering commits (plus this ADR and ledger regeneration), strictly respecting the 12-unit 4-stratum DAG, zero new inter-subsystem edges (`PC_sub` cap), file/function size budgets, CogC/nesting ratchets, and `max_rust_unsafe_tokens`:

### Commit 1 — Unit 4 (`integrity_substrate` + `audit_policy_orch`, `a81a1154`)
- **B4-01 / B4-04 / B4-08 / B4-12 / B4-14 (`authority_gate.py`):** Minimal sanitized environment & `cwd="/"` for `pkcheck`; kernel `/proc/<pid>/sessionid` checked before `XDG_SESSION_ID` with `S_ISREG`, `st_uid == 0` on `/run/systemd/sessions`, `UID`, and `CLASS=user` checks; preserve `last_counter` across reboots for the same `pubkey_sha256`; removed process-global `os.umask(0o077)`; bounded fd reads and `fstat` ownership/`st_nlink == 1` checks before `fchmod`.
- **B4-02 / B4-07 / B4-12 (`ssh_sk_migrate.py`):** Hardened pubkey read (`O_NOFOLLOW`/`O_NONBLOCK`/`S_ISREG`/`<=4096`/decoy check), required auth (`--touch-proof` / `authority_verifier` / interactive signer) with `_handle_enroll` helper to keep `CogC <= 50`, stripped `SSH_SK_PROVIDER`/`LD_*`, verified root executables, rejected dotfile names, deduplicated `key_names`, and pinned dirfds across archive copies.
- **B4-03 (`self_identity.py`):** Bound cgroup user/system unit patterns to expected UID and allowed script allowlists; disallowed user-slice units when `require_scan` is set.
- **B4-05 (`hearth_mesh_rules.py`):** Enforced user/mount namespace matching and `os.path.samestat` checks in `read_verified_proc_exe` and `_pin_deep_probe_target`.
- **B4-06 / B4-10 / B4-11 / B4-14 (`guard.py`):** Caught `(OSError, ValueError)` on `/etc/passwd`, treated empty `WatchdogUSec=""` as disabled, required `"checksum"` on `RELEASE` checkpoints, cleaned temp files on atomic failure, and kept `guard.py` at 1,993 / 1,995 LOC.
- **B4-09 / B4-14 (`state_fs.py`, `events.py`, `ledger.py`, `audit.py`, `generation.py`):** Added `_mkdir_private_chain` with `O_CLOEXEC`, strict canonical JSON (`allow_nan=False`), `touch_proof` validation, `guard.trusted_parent` check, and `--` separator in `dpkg-deb -x`.
- **B4-13 (`hearthav-guard.service`):** Added `ProtectProc=invisible`, `PrivateNetwork=yes`, and switched `SystemCallFilter` to an `@system-service` allowlist + denylist.

### Commit 2 — Unit 5 Part 1 (`scanning_engines`, `94bcc08f`)
- **B5-01 (`stage2/mod.rs`, `hearthprobe_acg.py`, `hearthprobe_acg_rules.py`):** Hardened AppArmor and PPD declarative format checks with path/extension/agent-config rejections, `ai_agent_hijack`/`supply_chain_hit` gates, real non-comment profile/rule checks, and script-token rejections.
- **B5-02 (`deep/ml_artifacts.rs`, `deep/ml_gguf.rs`, `lib.rs`, `hearthprobe_deep_rules.py`, `hearthprobe.py`):** Moved `run_ml_artifact_checks` out of `lib.rs` (keeping `lib.rs < 2500` LOC) and split GGUF/dispatch into `deep/ml_gguf.rs` (keeping `ml_artifacts.rs <= 500` LOC). Fixed Pickle `FROZENSET`, `ADDITEMS`, `APPEND`/`APPENDS`/`SETITEM`/`SETITEMS`, `BINPERSID`/`PERSID`, `NEXT_BUFFER`/`READONLY_BUFFER`, fail-closed unknown opcode & memo overflow, Protocol 0/1 stream detection, PyTorch ZIP method 12 (BZIP2) & unreadable/encrypted member surfacing, extracted-view ML scanning, and full signal mapping in `_emit_pickle_signals` (deferring generic non-ML ZIP encryption/codec errors to Stage 0 `ARCHIVE_LOCKED`/`PROBE_CODEC`).
- **B5-03 (`stage1/mod.rs`, `stage2/mod.rs`, `stage3/mod.rs`, `hearthprobe_deobf_codecs.py`, `hearthprobe_acg_rules.py`):** Tightened Gettext `.mo` validation (`nstrings >= 1`, non-overlapping tables, bounded NUL-termination checks, trailing-payload rejection) and removed `.mo` from `stage3::is_binary_or_bytecode`. Verified against real `/usr/share/locale/**/*.mo` catalogs (40/40 accepted).
- **B5-08 (`deep/ml_gguf.rs`, `lib.rs`, `hearthprobe.py`):** Replaced full-buffer raw GGUF scan with a bounded v2/v3 KV parser + `O(n)` Jinja2 expression extractor (with malformed-header fallback restricted to strong dunder markers and template expressions), and threaded `total_file_size` through `scan_bytes_detailed_with_size` and `audit_safetensors_bytes`.

### Commit 3 — Unit 5 Part 2 (`scanning_engines`, `1dc1e789`)
- **B5-04 (`stage0/polyglot.rs`, `hearthprobe_polyglot.py`):** Replaced `O(W^2)` backward backslash scan with an `O(W)` forward escape-parity mask and capped PDF `"stream"` probes at 512 (`archive:pdf_stream_probe_cap`).
- **B5-05 (`codecs.rs`):** Failed closed on unsupported XZ filter chains (`num_filters != 1 || fid != 0x21`) and added multi-stream concatenated XZ loop (up to 8 streams).
- **B5-06 (`stage0/polyglot.rs`, `hearthprobe_polyglot.py`, `hearth-scan-worker/src/main.rs`):** Preserved ELF logical-end & overlay probing when `e_shnum > 512` (emitting non-exempt `elf:unmapped_trailing_overlay_limit`), raised `MAX_ELF_PHDRS` to 1,024, and merged `Evidence::Incomplete` when exceeded.
- **B5-07 (`stage3/elf.rs`, `hearthprobe_binary_defs.py`, `hearthprobe_binary_elf.py`):** Added structural `.gopclntab` validation (`has_valid_gopclntab`) and removed ASCII-only Go marker suppression of `elf.raw_syscall_fileless` / `elf.raw_syscall_fileless_net`.
- **B5-09 (`stage4_ml.rs`):** Fixed `head(half - 1) + "\n" + tail(half)` off-by-one (`<= 131072`), routed fast-gate/printable-head rejects to GBDT fallback, and added anti-dilution sliding 4 KiB `high_ent_ident_ratio` max.
- **B5-10 / B5-11 (`stage0/formats.rs`, `hearthprobe_archive_formats.py`):** Carved concatenated leading ZIP streams (`polyglot.concatenated_zip`) and handled TAR GNU LongLink (`typeflag == b'K'`).
- **B5-12 (`stage3/{mod,bytecode,elf}.rs`, `hearthprobe_binary_bytecode.py`):** Emitted `bytecode:strings_capped` / `elf:strings_capped` and ran a bounded IOC keyword rescue scan past the 1,024-run cap.
- **B5-13 (`hearth-scan-worker/src/main.rs`, `native/scanner/engine.c`):** Unconditionally enforced `PR_SET_DUMPABLE(0)`, `RLIMIT_CORE=0`, and `RLIMIT_FSIZE=0` in both gate and non-gate modes inside a single `unsafe` block (zero increase in unsafe token count); added `PR_SET_DUMPABLE(0)` and `RLIMIT_FSIZE=256 MiB` to `engine.c`.
- **B5-14 / B5-15 (`hearthprobe_deep_stream.py`, `inspection.py`, `hearthprobe.py`):** Implemented component-wise `O_PATH|O_NOFOLLOW` traversal, made `tracemalloc` opt-in, split compound clauses in `has_non_existence_secret`, and required verified binary magic before `_ARCHIVE_PURE_BINARY_ASSET_EXTS` fast-skip.

### Commit 4 — Unit 6 (`bash_inspector`)
- **B6-01 (`hs_lex_core.c`):** Terminated `hs_parse_string_esc_span` on `\n`, `\r`, `\x00`, or new `\x1b`; advanced only past the introducer when unterminated so trailing commands are never swallowed. Extracted `hs_record_osc` to keep `hs_lex_core.c` at 2,697 LOC.
- **B6-09 (`hs_confinement.c`):** Removed `&& *attr_size_inout > 24` so Landlock ABI v9 falls back cleanly to v6.
- **B6-11 (`hs_atlas.c`, `hearthshell_atlas.py`):** Added 4-byte buffer alignment and header-size lower-bound checks in C11 and `O_NOFOLLOW`/`S_ISREG`/32 MiB/section/NUL checks in the Python fallback reader. Rebuilt native artifacts via `HearthAV/packaging/build-hearthshell.sh`.
- **B6-02 / B6-03 / B6-05 / B6-06 (`hearthshell_deobf_emulators.py`, `hearthshell_python_ast.py`, `hearthshell_probe_extract.py`, `hearthshell_powershell.py`, `hearthshell_deobf_cmds.py`, `hearthshell_provenance.py`):** Bounded list/string multiplication, `str.join`/`bytes.join` (via extracted `_eval_join`/`_eval_bounded_join` helpers lowering CogC caps), BigInt multiplication bit length (`<= 4096`), heredoc var expansion (`<= 64 KiB`), PowerShell `-f`/`-replace` growth with literal closure, and caught `ValueError` on huge decimal integer strings.
- **B6-04 / B6-12 (`bash_inspector.py`, `hearthav-bash-inspector.service`):** Added dedicated persistent owner thread to `WarmBrokerPool` so `PR_SET_PDEATHSIG(SIGKILL)` workers survive across inspections; hardened `hearthav-bash-inspector.service` (`LockPersonality`, `RestrictRealtime`, `RestrictSUIDSGID`, `SystemCallArchitectures=native`, `MemoryMax=512M`, `TasksMax=32`, keeping `AF_UNIX`) and handled `EAFNOSUPPORT` in `_run_expand_remote()`.
- **B6-07 / B6-08 / B6-10 (`hearthshell_chain_expand.py`, `hearthshell_provenance.py`, `hearthshell_cert.py`):** Enforced wall-clock read deadlines via `_read_http_chunk` (`settimeout` + `read1`), stopped passing unverified unsigned Rekor `integratedTime` to `openssl verify -attime` (preventing expired-cert backdating while preserving live-cert `P4` verification and window bounds), and accepted RFC 5280 `critical` qualifier in SAN regex.

### One-Way Governance Ratchet Tightenings (`_governance.json`)
- Removed stale `legacy_py_untested_modules` entries: `hearthprobe_binary_defs.py`, `hearthshell_deobf_cmds.py`, `hearthshell_probe_extract.py`.
- Lowered `legacy_py_cog_c_caps`: `hearthprobe_deep_stream.py:stream_deep_scan` (`58 -> 57`), `hearthshell_deobf_emulators.py:_SafePythonStaticEval._eval_call` (`253 -> 228`); removed `hearthshell_python_ast.py:_LayerAnalyzer._eval_method_call` (`52`, now `<= 50`).
- Lowered `legacy_rust_fn_caps`: `HearthAV/core/crates/hearth-probe/src/stage3/elf.rs:analyze_elf` (`1237 -> 1236`).

## Verification & Environment Notes

- All Tier B unit, integration, contract, governance, and epistemic S0 gates are run and recorded in Commit 5.
- **Environment caveats (non-code):**
  1. `HearthAV/prebuilt/hearth-engine` was **not** rebuilt locally because `libclamav` development headers (`pkg-config libclamav`) are not installed in this container; `HearthAV/native/scanner/engine.c` source changes must be rebuilt on a release host with `libclamav-dev`.
  2. Container `/usr/bin/rustdoc` cannot load `libLLVM.so.22.1-rust-1.95.0-stable` (broken container toolchain install); Rust workspace tests run via `cargo test --workspace --lib --bins --tests --locked --offline`.
  3. `HearthAV/tests/audit_policy/test_decisions.py::test_real_manual_safe_round_trip` fails only because the container clock (`2027-01-01`) triggers ClamAV's database-age check (`> 7 days`); its `authorization_required` and `marked_safe` assertions pass.
