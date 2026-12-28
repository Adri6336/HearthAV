# HearthScale v1 Design Contract & Disjoint Stream Ownership (Session 17)

- **Branch:** `research/hearthscale-v1` (base `fcc12b4`)
- **Date:** December 27, 2026
- **Goal:** Guarantee **zero merge conflicts**, **zero hidden bypasses**, **strict flat-runtime compatibility**, and **exact cross-stream contracts** across Streams A–E and Independent Red-Team Rounds 1–2.

---

## 1. Stream File-Ownership Partition (Strictly Disjoint)

| Stream / Branch | Pillar | Exclusive File Ownership | Forbidden Paths |
| :--- | :---: | :--- | :--- |
| `research/hs1/corpus` (`C0`) | Metrology | `research/hearthscale_v1/corpus/*`, `research/hearthscale_v1/reports/c0_kvm/*` | All of `HearthAV/` |
| `research/hs1/stream-a` (`C1`) | `A1` | `HearthAV/tools/arch/*`, `HearthAV/tools/gen_docs.py`, `HearthAV/packaging/check-source.py`, `HearthAV/tests/docs/test_arch_fitness.py`, `.gitignore` | `HearthAV/src/`, `HearthAV/core/`, `HearthAV/contracts/` |
| `research/hs1/stream-c` (`C3`) | `A3` | `HearthAV/contracts/*`, `HearthAV/tools/hearth_contracts.py`, `HearthAV/core/crates/hearth-abi/src/contracts.rs`, `HearthAV/core/crates/hearth-abi/src/lib.rs`, `HearthAV/src/hearthshell/{hearthshell_lex,hearthshell_atlas,hearthshell_sandbox}.py` (`ctypes.sizeof` assertions only), `HearthAV/src/immune/hi_bindings.py` (`ctypes.sizeof` assertions only), `HearthAV/tests/docs/test_contracts.py` | `HearthAV/tools/arch/`, `HearthAV/tools/gen_docs.py`, `HearthAV/docs/subsystems*` |
| `research/hs1/stream-b` (`C2`) | `A2` | `HearthAV/docs/subsystems/*.json`, `HearthAV/tools/arch/manifest_loader.py`, `HearthAV/tools/arch/shipping_closure.py`, `HearthAV/tools/shipments.py`, `HearthAV/src/audit_policy/shipping_manifest.json`, `HearthAV/src/audit_policy/guard.py` (manifest loader only), `HearthAV/src/offline_rescue/recovery.py` (manifest loader only), `HearthAV/packaging/{portable,build-setup,build-offline,build-rescue}.py`, `HearthAV/tests/docs/test_shipping_closure.py` | `HearthAV/contracts/`, `HearthAV/core/` |
| `research/hs1/stream-d` (`C4`) | `O1/O3/O4` | `HearthAV/docs/subsystems/*.json` (12-unit stratification + TCB/BPF freeze + `O3` regimes), `HearthAV/src/audit_policy/{state_fs,preferences_store,preferences}.py`, `HearthAV/src/audit_policy/events.py` (hook registration only), `HearthAV/src/scanning/scanner.py` (re-export from `state_fs`), `HearthAV/src/hearthshell/bash_inspector.py` (L1441/L1611 only), `HearthAV/src/immune/hearth_immune.py` (L1768 only), `HearthAV/src/setup/{setup_stage,setup_desktop}.py`, `HearthAV/packaging/portable.py`, `HearthAV/src/audit_policy/shipping_manifest.json` (regenerated), `HearthAV/hearthav` / `desktop.py` (feature hook registration only if needed) | `HearthAV/contracts/`, `HearthAV/tools/arch/dsm_metrics.py` |
| `research/hs1/stream-e` (`C5`) | `A4/O2` | `HearthAV/tools/hearthscale.py`, `HearthAV/tools/arch/{cirs_router,context_slicer,debt_thermostat,rc_compiler}.py`, `HearthAV/docs/adr/*`, `HearthAV/tests/docs/test_hearthscale_tools.py`, `DEVELOPMENT.md`, `AGENTS.md` | `HearthAV/src/`, `HearthAV/core/` |
| `research/hs1/redteam*` (`C6/C7`) | Law 4/5 | `research/hearthscale_v1/redteam/*` | **ALL of `HearthAV/` (STRICT READ-ONLY)** |

---

## 2. Schema Contracts

### 2.1 Decentralized Manifests (`HearthAV/docs/subsystems/`)
- `HearthAV/docs/subsystems/<id>.json` (one file per unit, 12 units post-`C4`):
  - Required keys: `id`, `name`, `stratum` (`0|1|2|3`), `privilege` (`"service-sandboxed"|"unprivileged-user"|"privileged-kernel"|"build-release"`), `purpose`, `py_modules`, `rust_crates`, `rust_bins`, `subdirs`, `c_files`, `systemd_units`.
  - Optional keys: `py_entrypoints`, `dynamic_roots` (dict mapping edition name → list of dynamically loaded repo-relative `.py` paths), `shell_modules`, `immune_modules`.
- `HearthAV/docs/subsystems/_governance.json`:
  - `schema_version`, `description`, `reviewed_cyclic_imports`, `python_test_links`, `audit_flows`, `size_budgets`, `architecture_budgets`, `shipping_editions`, `polyglot_parity_regimes`, `allowlisted_research_refs`, `research_programs`.
- Compiled compatibility output: `HearthAV/docs/subsystems.json` — deterministically emitted & drift-checked by `gen_docs.py` so every existing consumer stays 100% compatible.

### 2.2 Auto-Derived Shipping Manifest (`HearthAV/src/audit_policy/shipping_manifest.json`)
- Loaded strictly via stdlib `json` + `os.open(..., O_NOFOLLOW | O_RDONLY)` + `S_ISREG` + `<= 256 KiB` cap inside `guard.py` (preserving **zero local Python imports** in `guard.py`!).
- Included inside `guard.SOURCES` itself so installed/portable/setup trees integrity-verify the manifest file itself.
- Fields: `schema_version`, `desktop_py`, `portable_py`, `setup_extra_py`, `offline_runtime_py`, `offline_build_files`, `rescue_py`, `shell_modules`, `immune_modules`, `worker_preloads`, `editions`, `sha256`.

### 2.3 Content-SHA-256 Incremental Cache (`HearthAV/tools/.arch_cache.json`)
- Keyed by `(rel_path, byte_size, sha256_hex, analyzer_version)` — **NOT** `mtime` alone (immune to same-mtime/same-size tampering).
- Opened with `O_NOFOLLOW | O_RDONLY`, `S_ISREG`, bounded size (`<= 32 MiB`), strict schema validation, atomic write via `tempfile.mkstemp` + `os.fsync` + `os.replace`.
- Corrupted/tampered/symlinked/version-mismatched cache fails safe by rejecting cache entry (or full cache) and recomputing fresh AST/token analysis.

### 2.4 Single-Source Wire Contracts (`HearthAV/contracts/*.json`)
- `bpf_abi.json`: Active-core eBPF/Rust structs (19 structs across `hearth_abi.h`, `hearth_maps.h`, `wall.h`, `app_permissions.h`, `core_types.h`, `gate.bpf.c`, `sock_kill.bpf.c`, `wall_xdp.bpf.c`).
- `native_ffi.json`: Active C11/Python FFI structs (13 structs across `hs_atlas.h`, `hs_confinement.h`, `hs_lex_core.h`, `hi_core.h`).
- `ipc_protocols.json`: Canonical `CueKind`, `Plane`, `Tactic` enums, `alerts-v3` schema, `wall-cues` frame schema, and `preferences_store` keys.
- Emits `HearthAV/contracts/generated/abi_check.c`, `HearthAV/core/crates/hearth-abi/src/contracts.rs` (`#![forbid(unsafe_code)]`, `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]`), and `HearthAV/contracts/generated/py_ffi_manifest.json`.

### 2.5 Refined `H5c` 12-Unit 4-Stratum DAG (`O1`)
- **Stratum 0:** `integrity_substrate` (`service-sandboxed`), `ui_primitives` (`unprivileged-user`)
- **Stratum 1:** `scanning_engines` (`unprivileged-user`), `unified_core_bpf` (`privileged-kernel`), `legacy_kernel_confinement` (`privileged-kernel`)
- **Stratum 2:** `audit_policy_orch` (`service-sandboxed`), `bash_inspector` (`service-sandboxed`), `hearth_immune` (`unprivileged-user`), `monitoring_response` (`unprivileged-user`), `offline_boot_rescue` (`privileged-kernel`)
- **Stratum 3:** `desktop_ux` (`unprivileged-user`), `build_release_qa` (`build-release`)
- **Required code edge inversions (`7` total):**
  1. `preferences_store -> scanner` (extract `state_fs.py`)
  2. `preferences_store -> events` (register log factory + stdlib read-only fallback)
  3. `preferences -> bash_inspector` (feature hook registry)
  4. `preferences -> hearth_immune` (feature hook registry)
  5. `bash_inspector -> events` (use `state_fs.ensure_state_dir()`)
  6. `hearth_immune -> events` (pure read-only SQLite status query / hook)
  7. `setup_desktop -> portable` (extract `setup_stage.py`, re-exported by `portable.py`)
