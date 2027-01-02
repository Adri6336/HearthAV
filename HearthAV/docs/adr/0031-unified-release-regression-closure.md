# ADR-0031: Unified-Release Regression Closure (2 P1, 5 P2)

- **Status:** Accepted
- **Date:** 2027-01-02
- **Pillars:** CIRS T3 / Regime-3 Parity / Zero-FP / Backward Inventory Compatibility
- **Related ADRs:** [ADR-0029](0029-homefront-ai-defense-parity-and-zero-fp-closure.md), [ADR-0030](0030-aegis-homefront-ai-adversary-defense.md)

## Context

Reconciling post-ADR-0029 release validation findings on top of `origin/main` (`7a0ae352`, [ADR-0030](0030-aegis-homefront-ai-adversary-defense.md)) confirmed that all seven regressions remained open:

1. **P1 — Desktop rejects `fusion.ai_cadence` factor:** `hearth-fusion` tags `card.factors` with `"fusion.ai_cadence"`, but `core_alerts.FACTORS` rejected it, causing `Unified.poll()` to drop entire alert batches (e.g., 4 alerts → 0 delivered).
2. **P1 — Multilingual document false positives:** `_score_stripped_nature()` checked only ASCII printable bytes (`>= 0.85`), classifying ordinary UTF-8 Chinese CSV and Japanese Markdown (plus UTF-16 BOM docs) as `archive_comp` → `chameleon_masquerade` (T3, quarantine recommendation).
3. **P2 — Previous unified core compatibility:** Adding `CONTROL_POLICY` to `guard.UNIFIED_FILES` broke `verify_core()` for immediately preceding unified core manifests (`UNIFIED_FILES - {CONTROL_POLICY}` with `GATE_UNIT` and `hearthboot-guardian`).
4. **P2 — HearthMesh `fusion.ai_cadence` disagreement:** Rust escalated the D2 Adaptive 2-child hijacked Build split to **R3**, while Python defined `apply_ai_cadence_boost()` without wiring it into `observation_from_alert()`, `dispatch_monitor_signal()`, or `ingest_raw()`, remaining at **R1**.
5. **P2 — MCP localhost configuration false positive:** Legitimate `http(s)://localhost`, `127.0.0.1`, and `[::1]` MCP runner configs scored **T4** in Python HearthProbe, Rust `hearth-probe`, and `scanner.py`.
6. **P2 — ONNX metadata misclassification:** Even after ADR-0030's streaming Protobuf refactor (`ml_onnx.rs` / `_scan_onnx_proto_frame`), `is_entry` still checked `depth == 0 && fnum in (3, 14)` (`ModelProto.producer_version` and `ModelProto.metadata_props`) and used substring `".."` matching, scoring valid models with descriptive metadata **T3**.
7. **P2 — HearthShell false positives:** Metadata-only credential path checks (`test`, `[`, `[[`, `stat`) scored **T3**, and single-quoted / ANSI-C literal templates (`'...'`, `$'...'`) triggered `secret_env_exfil` (**T4**).

## Decision

Close all seven regressions in strict Python/Rust Regime-3 parity on top of ADR-0030 without raising any governance or Privileged-Kernel TCB budget:

1. **Desktop factor allowlist (`core_alerts.py`):** Register `"fusion.ai_cadence"` in `FACTORS` (automatically rendered by `desktop_network.py`).
2. **Strict multilingual window decoding (`hearthprobe_deep_rules.py`):** Add `_trim_utf8_bounds()` / `_decode_utf_window()` / `_decode_multilingual_text()` requiring **all** non-empty `head`/`mid`/`tail` windows to strictly decode as UTF-8 or UTF-16 BOM with zero NULs and `<= 2%` control chars before invoking `_score_text_nature()` (`media_font < 1.2`). Mixed UTF-8 + binary chameleons still fail decoding and remain flagged.
3. **Prior unified core inventory (`guard.py`):** Accept `UNIFIED_FILES - {CONTROL_POLICY}` when `CONTROL_POLICY` is absent from `SHA256SUMS` (still failing `unexpected_entries` if unmanifested on disk, and still failing `manifest_invalid` if `hearthboot-guardian` or `GATE_UNIT` is missing without `PRE_GATE_UNIT_SHA`).
4. **HearthMesh `fusion.ai_cadence` wiring (`hearth_mesh_bridge.py`, `hearth_mesh.py`):** Wire `apply_ai_cadence_boost()` into `observation_from_alert()`, `dispatch_monitor_signal()` (explicit `context["factors"]` or live `unified.status["factors"]`), and `ingest_raw()`, matching Rust `ingest_fusion_card_with_context()` while preserving ADR-0030's browser rules and isolated emergency token bucket.
5. **Bypass-proof loopback URL check (Python `hearthprobe_acg_rules.py` + `inspection.py`, Rust `stage2/rules.rs` + `stage2/extract.rs`):** Exempt only strict `http(s)://(localhost|127.0.0.1|[::1])(:port)?([/?#]|$)` URLs across full runner `args` spans (including inline runners inside `bash -c` and `devcontainer.json`) while retaining detection of userinfo (`localhost@evil`), subdomain (`localhost.evil`), mixed local+remote args, `git+https://`, `git://`, `ssh://`, and `file:`.
6. **Strict `TensorProto.external_data` scoping on ADR-0030's streaming ONNX walker (Python `hearthprobe_container_common.py`, Rust `deep/ml_onnx.rs`):** Preserve ADR-0030's streaming, content-sniffing, `ml.onnx.truncated_stream`, percent-encoding, `file://`, `~`, and sensitive-path checks, while restricting `is_entry` to `depth >= 2 && fnum == 13` (dropping `metadata_props` and `producer_version` fields from `is_entry` and container recursion) and switching `".."` matching to path segments.
7. **HearthShell metadata & quote-state precision (`hearthshell_translate_commands.py`, `hearthshell_translate_rules.py`, `hearthshell_translate_net.py`):** Exempt `test`, `[`, `[[`, `stat` from credential-content read alarms, and add `_strip_single_quoted_spans()` (tracking double quotes so `"key='$SECRET'"` still expands) to suppress `secret_env_exfil` / command-sub triggers inside `'...'` and `$'...'` literals.

## Verification

- `python3 HearthAV/tools/gen_docs.py && python3 HearthAV/tools/gen_docs.py --check --no-cache`
- `python3 HearthAV/tools/hearth_contracts.py --check`
- `cargo test --offline --lib --manifest-path HearthAV/core/Cargo.toml -p hearth-probe -p hearth-fusion`
- Targeted Python suites including `test_unified.py`, `test_core_guard.py`, `test_offline_rescue_audit_regressions.py`, `test_cross_cutting_seams_regressions.py`, `test_hearth_mesh_v2.py`, `test_stage2_unicode_and_mcp.py`, `test_hearthprobe_deep_integration.py`, `test_py_rust_differential_parity.py`, `test_hearthshell_audit_regressions.py`, and `test_build_core.py`
- Deterministic `.deb` rebuild (`python3 -IB HearthAV/packaging/package.py`) and offline source harness (`python3 HearthAV/packaging/check-source.py /tmp/hav-phase12-t63hrD58/headers`)
