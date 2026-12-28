# 0003: Decentralized Subsystem Manifests, Static Shipping Closure & ABI Contracts

- **Status:** Accepted
- **Date:** 2026-12-27
- **Pillars / Scope:** `A2` / `A3` / `A4` — Packaging, flat-runtime shipping, `HearthAV/contracts/`, and governance tooling
- **Trigger:** Changes to `subsystems.json`, `shipping_manifest.json`, `guard.py` loading contract, and `HearthAV/contracts/*.json`

## Context

Prior to Session 17, onboarding a single Python module required coordinated hand-edits across up to **11 inventory sites** (`subsystems.json`, `guard.py`, `recovery.py`, builders, and `hearthshell_sandbox_worker.py`), making monolithic `subsystems.json` the #1 merge-conflict hotspot. Simultaneously, `36/38` C `_Static_assert` wire contracts lacked matched Rust `size_of`/`offset_of!` or Python `ctypes.sizeof` checks, leaving cross-language parser differentials unguarded.

## Decision

1. **Decentralized Subsystem Manifests (`HearthAV/docs/subsystems/`):** Split ownership into 12 per-unit `<id>.json` files plus [_governance.json](../subsystems/_governance.json). [gen_docs.py](../../tools/gen_docs.py) deterministically compiles and drift-checks the compatibility output [subsystems.json](../subsystems.json).
2. **Auto-Derived Shipping Manifest ([shipping_manifest.json](../../src/audit_policy/shipping_manifest.json)):** Compute flat-runtime Python closure for all 5 editions (`desktop`, `portable`, `setup`, `offline`, `rescue`) plus `worker_preloads` from `static_closure(seeds) ∪ dynamic_roots`, with SHA-256 self-integrity. [guard.py](../../src/audit_policy/guard.py) loads it strictly with stdlib `json` + `O_NOFOLLOW | O_RDONLY` + `S_ISREG` + `<= 256 KiB` cap — preserving **zero local Python imports** in `guard.py`.
3. **Single-Source Wire & FFI Contracts (`HearthAV/contracts/`):** Author canonical LP64 specs in [bpf_abi.json](../../contracts/bpf_abi.json), [native_ffi.json](../../contracts/native_ffi.json), and [ipc_protocols.json](../../contracts/ipc_protocols.json). [hearth_contracts.py](../../tools/hearth_contracts.py) compiles and checks `abi_check.c`, forbid-unsafe `hearth-abi/src/contracts.rs`, and `py_ffi_manifest.json`.
4. **Content-SHA-256 Incremental Cache & Operating Model (`A4`):** Cache static analysis keyed on `(rel_path, byte_size, sha256, analyzer_version)` with `O_NOFOLLOW` to defeat same-mtime/same-size tamper probes (`H9` rejected, `H9b` accepted). Deploy [hearthscale.py](../../tools/hearthscale.py) for CIRS routing (`route`), strictly advisory coupling/parity hints (`sentinel`, always exit `0`), task-scoped context slicing (`context`), debt thermostat (`thermostat`), `RC-*` invariant compilation (`rc-compile`), read-only branch hygiene (`hygiene`), and audit/backtest reporting (`audit`, `backtest`).

## Consequences

- **Measured Outcomes:**
  - Manual Python module registration fan-out: `11` → **`1`** (`100%` 5-edition parity, `37/37` worker preloads, `0` `guard.py` local imports).
  - Cross-language ABI contract coverage: `5.26%` → **`84.21%`** (`32/38`, exact CP95 `[68.75%, 93.98%]`; **`100%`** of active-core structs; `6` legacy excluded).
  - Context-Pack Slicer (`H10`): mean **`8,521.4` LOC** (**`36.0x`** compression vs `306,818` Py+Rust LOC, **`97.22%`** reduction, **`100.0%`** direct contract coverage across all 12 units).
  - CIRS Router 70/30 leak-free backtest (`H11`, `853` commits: `597` train / `256` test): `xlang_recall = 100.0%` (`57/57`), `fast_path_t01 = 32.81%` (`84/256`), `hr_recall = 88.89%` (`128/144`, CP95 `[82.58%, 93.51%]` — honestly `1.11 pp` below `90%` because 16 commits touched `>= 6` files inside a *single* subsystem and language).
  - Temporal-Coupling Sentinel (`H12` / `H12b`): `prec@3 = 24.44%` (`22/90` — **rejected** for blocking CI, gate `>= 60%`); `hit@3 = 38.3%` (`18/47` — **accepted** strictly advisory-only, always exit `0`).
- **Verification:** `python3 HearthAV/tools/gen_docs.py --check`, `python3 HearthAV/tools/hearth_contracts.py --check`, `python3 HearthAV/tools/hearthscale.py backtest --json`, and `python3 -B -m unittest discover -s HearthAV/tests/docs -p 'test_*.py'`.
