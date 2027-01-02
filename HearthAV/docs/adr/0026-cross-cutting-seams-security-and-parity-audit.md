# ADR-0026: Cross-Cutting Seams Security, Contract, Parity & Boundary Audit

- **Status:** Accepted
- **Date:** 2027-01-01
- **Scope / Triggers:** CIRS Tier 3 (`>= 3` subsystems spanning all 4 strata; systemd units & Polkit policies; `contracts/*.json` & `abi_check.c`; Regime-3 dual-implementation parity in `HearthMesh` & `HearthProbe`; production ↔ research/archive release boundary & governance ratchets)
- **Related ADRs:** [0001](0001-hearthscale-12-unit-4-stratum-dag.md), [0002](0002-polyglot-three-regime-parity-and-tcb-freeze.md), [0003](0003-decentralized-manifests-and-abi-contracts.md), [0004](0004-hearthaudit-v1-epistemic-auditing.md), [0005](0005-static-fp-parity-latency-and-deep-calibration.md), [0022](0022-tier-a-privileged-tcb-security-audit-and-hardening.md), [0023](0023-tier-b-trust-anchor-and-boundary-hardening.md), [0024](0024-tier-c-runtime-installer-ui-and-tooling-audit.md)

## Context

Following the independent Tier A ([ADR-0022](0022-tier-a-privileged-tcb-security-audit-and-hardening.md)), Tier B ([ADR-0023](0023-tier-b-trust-anchor-and-boundary-hardening.md)), and Tier C ([ADR-0024](0024-tier-c-runtime-installer-ui-and-tooling-audit.md)) audits, a focused zero-trust audit examined the **4 Cross-Cutting Seams** that span domain boundaries in HearthAV, identifying **36 verified findings** (5 Critical, 16 High, 12 Medium, 3 Low):

1. **Seam 1 — Privilege & Polkit Handoffs (`S1-01`..`S1-08`):** All 27 systemd units (including 12 capability-holding units and `hearth-rescue.service`) and 4 Polkit actions in [TRUST_BOUNDARIES.md](../generated/TRUST_BOUNDARIES.md).
2. **Seam 2 — Polyglot ABI, IPC & FFI Contracts (`S2-01`..`S2-09`):** All C `_Static_assert`s, 15 Python `ctypes` bridges, Unix `SOCK_SEQPACKET` schemas in `HearthAV/contracts/`, and [ABI_IPC_BPF_LEDGER.md](../generated/ABI_IPC_BPF_LEDGER.md).
3. **Seam 3 — Regime-3 Dual-Implementation Parity (`S3-01`..`S3-14`, ADR-0002):** Semantic drift between Python `HearthMesh` ↔ Rust `hearth-fusion` / `hearthd` and Python `HearthProbe` ↔ Rust `hearth-probe` / `hearth-scan-worker`.
4. **Seam 4 — Production ↔ Research & Archive Boundary (`S4-01`..`S4-05`):** Release packaging, static boundary enforcement, symlink hygiene, manifest schema validation, and exclusion of top-level `research*/` and `HearthAV/docs/archive/`.

Frozen legacy BPF sources (`confinement/lsm/gate.bpf.c`, `confinement/sensor/sensor.bpf.c`), `HearthAV/tools/proof_gate/{Policy.lean,h1.json}`, and all `research*/` trees were explicitly left untouched.

## Decisions & Multi-Commit Remediation Summary

### Commit 1 (`7afb0444`) — Seam 1: Privilege, Polkit & eBPF Anchor Handoffs (`S1-01`..`S1-08`)
- **`S1-01`:** Removed misplaced `ConditionUser=!root` from system units `hearthav-monitor@.service` and `hearthav-verify@.service`.
- **`S1-02`:** Unified `authority_gate.py` on `/etc/hearthd/authority.sk.pub` with fail-closed conflict detection against legacy `/etc/hearthd/authority.pub`.
- **`S1-03`:** Hardened `hearth-ctl/src/unlock.rs` with `.env_clear()`, `symlink_metadata`, `/proc/self/sessionid`, and `O_NOFOLLOW`/`CLASS=user` checks (net **-11 TCB LOC**).
- **`S1-04`:** Pinned user units under `/usr/lib/systemd/user/` in `hearth-bpf/src/anchors.rs`.
- **`S1-05`:** Packaged `org.hearthav.authority.policy` in `guard.py:SOURCES` and `org.hearthav.control.policy` in `build-core.py:unified_stage`, and verified owner/mode via `_read_regular_nofollow` in `setup_core.py`.
- **`S1-06`:** Updated `extract_trust.py` to tag unconfined root `.service` units as `PRIVILEGED_CAPS` and extract all `Exec*` hooks; updated `render_docs.py` to surface `+`/`!` prefixes (`**full (+/!)**`).
- **`S1-07`:** Hardened `hearthav-offline.service`, `hearth-managed.service`, `hearthav-notify.service`, `hearthav-bash-inspector.service`, and `hearth-rescue.service`, deduplicated `ProtectProc=invisible` in `hearthav-job@.service`, and aligned `test_audit_distro_safety.py`.
- **`S1-08`:** Allowed root-owned `0440` `ready.json` in `HearthAV/hearthav`.

### Commit 2 (`1f2e791c`) — Seam 2: ABI, IPC, FFI & Contracts (`S2-01`..`S2-09`)
- **`S2-01`:** Updated `core_alerts.py:_defenses` to accept recovered HearthGate state (`healthy=True, active=True, incomplete >= 1`).
- **`S2-02`:** Shared `status_summary_values` between `hearth-ctl/src/main.rs` and `defenses.rs`; bounded v1/v2 `packet[6]` rows to `<= 4096 B` in `hearthd/src/service.rs`.
- **`S2-03`:** Added `open_verified_shared_lib` and `load_trusted_system_soname` in `state_fs.py` (with glibc `/proc/self/` slash-slot cache deduplication, Landlock `/proc` fallback, and safe `HOME` lookup), wired into `hi_bindings.py`, `hearthshell_{atlas,lex,sandbox_worker}.py`, `hearthprobe_containers.py` (dropped `libzstd.so` / `ctypes.util`), and `bash_inspector.py`.
- **`S2-04`:** Added 9 `map_wire_structs` to `contracts/bpf_abi.json`, upgraded `hearth_contracts.py` to verify exact C struct field count/order/type/array dimensions, emitted `map_wire_structs` in `abi_check.c`, and annotated `be16` in `contracts.rs`.
- **`S2-05`:** Fixed `SO_PEERCRED` unpack format `"3i"` → `"iII"` with strict `pid`/`uid`/`gid` bounds in `core_alerts.py`, `self_identity.py`, and `deception_decoys.py`.
- **`S2-06`:** Added `recv(LIMIT + 1)` truncation checks and strict `parse_constant` rejection in `deception_decoys.py` and `self_identity.py`.
- **`S2-07`:** Rejected embedded NUL tokens/paths, switched to `os.fsencode`, and added lifecycle cleanup (`__enter__`/`__exit__`/`__del__`) in `hearthshell_atlas.py`.
- **`S2-08`:** Added `alerts`, `alerts-v2`, `apps`, `control`, `feed`, and `gate` socket schemas plus `server_max_bytes: 32768` in `contracts/ipc_protocols.json` and enforced packet length, mode, cap, and `wall-cues` kind checks in `hearth_contracts.py`.
- **`S2-09`:** Standardized `u32::{from,to}_ne_bytes` in `hearth-bpf/src/{live.rs,live/wall_interfaces.rs}`.

### Commit 3 (`dcecd4a2`) — Seam 3a: HearthMesh Regime-3 Py ↔ Rs Parity (`S3-01`..`S3-06`)
- **`S3-01`:** Stripped untrusted `hard_invariant`, `verified_trap`, and `telemetry_loss` in `hearth_mesh.py:ingest_raw` and `hearth-fusion/src/mesh/mod.rs` (plus 24h `ts_ns` clamp and non-`pid==1` `benign_role` stripping); stripped `verified_trap`/`hard_invariant` in `hearthd/src/mesh_orch.rs`.
- **`S3-02`:** Aligned `_SessionCluster` per-PID upgrade (`room <= 0.02`), decayed strict-`>` 16-slot eviction, and evaluation-time per-PID `2.0` cap with Rust `cluster.rs`.
- **`S3-03`:** Replayed `slot.peak_e` at `slot.last_ts_ns` and updated `primary_tactic` on merge; aligned `TAU_DECEPTION_SLOW_SECS` in `mod.rs`.
- **`S3-04`:** Verified checkpoint HMAC before `saved_bt > now + 60s` in `hearth_mesh_bridge.py`; raised `ValueError` on oversize checkpoints and serialized/restored `latched` and sorted `tactics` in `hearth_mesh.py`.
- **`S3-05`:** Clamped `set_power_telemetry` tokens, wrapped calibrator index with `% CALIBRATOR_MAX_SLOTS`, and included `confused_deputy` in `promote`.
- **`S3-06`:** Aligned `(plane, tactic, e_value)` mappings in `hearth_mesh_rules.py` and `hearth_mesh_bridge.py` with Rust `mod.rs`. Removed 2 legacy CogC caps (`observation_from_alert`, `verify_and_decode_checkpoint`) from [\_governance.json](../subsystems/_governance.json).

### Commit 4 (`81e58083`) — Seam 3b: HearthProbe Regime-3 Py ↔ Rs Parity (`S3-07`..`S3-14`)
- **`S3-07`:** Added `has_bin_asset_magic(vbytes)` check in `hearth-probe/src/lib.rs`.
- **`S3-09`/`S3-10`:** Fixed pickle `MEMOIZE` index (`memo.len() as u32`), added ZIP Method 14 (LZMA1) & Method 93 (Zstd) decoding, and gated encrypted-member findings via `scan_pytorch_zip_pickle_inner(data, is_ml_container)` in `deep/ml_artifacts.rs`, `deep/ml_gguf.rs`, and `deep/mod.rs`.
- **`S3-11`:** Aligned Rust Subjective Logic in `deep/subjective.rs` to Python (`E_DEEP_LOG_CAP = 2.15`, `E_DEEP_CAP = exp(2.15)`, `denom = 2.0 + w_mal + w_ben`, `raw_risk = 100.0 * mal / (mal + 2.0)`).
- **`S3-12`:** Capped ELF `phnum` at `1024` instead of returning `None` in `stage0/polyglot.rs`.
- **`S3-08`/`S3-13`/`S3-14`:** Aligned Python `hearthprobe*.py` (`has_valid_gopclntab`, `rescue_ebpf_tail_iocs`, zstd bounds, GNU LongName/LongLink handling via `_parse_tar_gnu_long`, malformed GGUF tail rescue, sliding-window ident boost) while staying within LOC (`hearthprobe_binary_elf.py` `1,998 / 2,000`) and CogC ratchets.

### Commit 5 (`2f7a41a2`) — Seam 4: Production ↔ Research & Archive Boundary (`S4-01`..`S4-05`)
- **`S4-01`:** Removed broken `test_modules` (`research_*`) and excluded `:!HearthAV/docs/archive` in `build-release.sh`.
- **`S4-02`:** Replaced 3 unallowlisted `research/` references in `HearthAV/tools/audit_lab/catalog.json` (`AM-69`..`AM-71`) with graduated `HearthAV/` paths.
- **`S4-03`:** Removed the last `HearthAV/src/` allowlisted research ref (`crossview_snap.py`), hardened `fitness_gates.py:audit_research_boundary` (broader regex, extended file types + extensionless `#!` scripts + top-level build/install scripts, Python AST join detection, zero `HearthAV/src/` allowlist enforcement, iterative `os.scandir` symlink check allowing only `HearthAV/LICENSE -> ../LICENSE`, and `docs/archive` ref rejection in production trees), and updated `extract_py.py` so `load_trusted_system_soname` and pure handle-returning `ctypes.CDLL` loaders classify accurately as `preload-only` (`ANALYZER_VERSION = hs1-arch-7`).
- **`S4-04`:** Replaced retired `"audit_policy_integrity"` across 8 `research_programs` entries with `"audit_policy_orch"` and `"integrity_substrate"`, added `research/hearthwall_v2` and `research/installer_durability_v1`, updated stale `process_inspector_v1` / `luna_tui_installer_v1` metadata, and enforced `research_programs.target_subsystems` validation in `manifest_loader.py:validate_manifest_schema()`.
- **`S4-05`:** Removed `../archive/` links from `HearthAV/docs/guides/AUDIT.md` (replaced with active guides), computed archive doc count dynamically in `render_docs.py` (`38`), and updated `AGENTS.md`. Aligned `test_doc_abi.py` (`**full (+/!)**`) and `test_doc_graph.py` (forbidden symlink assertion).

## Joint Domain Sign-Off Matrix

| Seam | Domains Jointly Signed Off | Governing Ledger / Gate |
| :--- | :--- | :--- |
| Seam 1 (Privilege & Polkit) | `unified_core_bpf`, `legacy_kernel_confinement`, `audit_policy_orch`, `integrity_substrate`, `offline_boot_rescue`, `desktop_ux`, `build_release_qa` | [TRUST_BOUNDARIES.md](../generated/TRUST_BOUNDARIES.md), `gen_docs.py --check --no-cache` |
| Seam 2 (ABI, IPC & FFI) | `unified_core_bpf`, `monitoring_response`, `hearth_immune`, `bash_inspector`, `scanning_engines`, `integrity_substrate`, `audit_policy_orch`, `build_release_qa` | [ABI_IPC_BPF_LEDGER.md](../generated/ABI_IPC_BPF_LEDGER.md), `hearth_contracts.py --check --verify-c` |
| Seam 3 (Regime-3 Parity) | `unified_core_bpf`, `monitoring_response`, `scanning_engines`, `audit_policy_orch` | `hearth-fusion`, `hearth-probe`, `hearth-scan-worker`, `tests/scanning`, `test_cross_cutting_seams_regressions.py` |
| Seam 4 (Prod ↔ Research/Archive) | `build_release_qa`, `offline_boot_rescue`, `audit_policy_orch`, `integrity_substrate` | `fitness_gates.py`, `manifest_loader.py`, `test_source_bundle.py`, `hearthscale.py audit` |

## Governance Invariants & Residual Scope Notes

- **TCB freeze:** `147,436 / 147,463` privileged-kernel LOC (`within_freeze=True`, 27 LOC headroom).
- **Architecture DAG:** `PC_sub = 37.5%` (cap `37.5%`), `max_SCC = 1`, `upward = 0`, `ABI = 33/39` (`33/33` active core), `known_divergences = 0`.
- **Research allowlist:** `0` entries under `HearthAV/src/`.
- **Residual pre-existing non-blocking baseline items (left untouched):**
  - `HearthAV/tests/docs/test_hearthscale_tools.py:170` (`fast_path_t01_pct` historical shift below `25.0%`).
  - `HearthAV/tests/docs/test_arch_fitness.py:359` (500 ms warm-latency threshold sensitive to sandbox CPU load; SHA-256 parity on line 345 passes).
  - `HearthAV/tests/audit_policy/test_decisions.py::test_real_manual_safe_round_trip` (container clock `2027-01-01` triggers ClamAV DB-age check).

## Verification

- Regression suite: `HearthAV/tests/docs/test_cross_cutting_seams_regressions.py` (covers Seams 1–4 including Py ↔ Rs `hearth-scan-worker --gate` differential parity vectors).
- Gates: `gen_docs.py --check --no-cache`, `hearth_contracts.py --check --verify-c`, `hearthscale.py audit`, `hearthscale.py rc-compile`, `hearthaudit.py run --tier S0 --json`, and `cargo test --workspace --lib --bins --tests --locked --offline`.
