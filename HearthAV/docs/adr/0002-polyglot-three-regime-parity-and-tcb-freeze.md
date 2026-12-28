# 0002: Polyglot Three-Regime Parity, TCB Freeze & Legacy BPF Sunset

- **Status:** Accepted
- **Date:** 2026-12-27
- **Pillars / Scope:** `O3` / `O4` / `A1` — `unified_core_bpf`, `legacy_kernel_confinement`, `offline_boot_rescue`, `scanning_engines`, `monitoring_response`
- **Trigger:** Privilege boundary / TCB budget freeze and cross-language parity policy in [_governance.json](../subsystems/_governance.json)

## Context

HearthAV spans Python (`150,543` LOC), Rust (`156,275` LOC), C11/eBPF (`23,931` LOC), and Shell (`6,412` LOC). Privileged-kernel subsystems hold **`147,355` LOC** (`9,752` Py + `127,653` Rust + `9,950` C), while two legacy BPF programs under `confinement/{lsm,sensor}/` (`gate.bpf.c` and `sensor.bpf.c`) coexist with the unified `core/bpf/` plane. Without explicit parity regimes and freeze caps, dual implementations drift silently and the privileged TCB grows unbounded.

## Decision

1. **Three Polyglot Parity Regimes** (declared in `polyglot_parity_regimes` inside [_governance.json](../subsystems/_governance.json)):
   - **Regime 1 — Single Canonical Core:** One authoritative implementation consumed across languages via FFI, IPC, or subprocess (`hearth-abi`, `hearth-ipc`, `hearth-policy` / `core/bpf/`, `hi_core.c`, `hs_lex_core.c` / `hs_atlas.c`, `state_fs.py`).
   - **Regime 2 — Generated Schema & Golden Vectors:** One JSON source of truth emitting checked artifacts (`HearthAV/contracts/`, `shipping_manifest.json`, compiled `subsystems.json`, `test_contracts.py`).
   - **Regime 3 — Grandfathered Dual-Impl with Differential Parity:** Frozen dual implementations (`HearthProbe` Py↔Rust and `HearthMesh` Py↔Rust) forbidden from adding unmirrored rule branches and accompanied by mandatory differential parity suites (`test_hearthprobe_deep_integration.py`, `test_hearth_mesh_v2.py`).
2. **Privileged-Kernel TCB Freeze:** Enforce `max_privileged_kernel_loc: 147355` and require every systemd unit holding Linux capabilities (`PRIVILEGED_CAPS`) to belong to a `privileged-kernel` subsystem.
3. **Legacy BPF Sunset Freeze:** Freeze `confinement/lsm/gate.bpf.c` at `1,110` LOC and `confinement/sensor/sensor.bpf.c` at `724` LOC via `legacy_bpf_freeze_caps`. No new features may be added to legacy BPF programs; migrate forward into `core/bpf/`.
4. **Advisory Parity Sentinel:** [hearthscale.py](../../tools/hearthscale.py) `sentinel` emits non-blocking (always exit `0`) Regime-3 parity and co-change warnings whenever one half of a dual implementation is edited.

## Consequences

- **Positive:** Any unapproved TCB growth, privilege-tier mismatch, or legacy BPF expansion fails `python3 HearthAV/tools/gen_docs.py --check` immediately.
- **Honest Debt Disclosure:** Open cross-language divergence `A3-DIV-001` (`mesh-obs` IPC payload mismatch between `hearthd/src/mesh_orch.rs` and `hearth_mesh_bridge.py`) remains explicitly documented in [ipc_protocols.json](../../contracts/ipc_protocols.json) and tracked by `rc-compile` rather than masked.
- **Verification:** `python3 HearthAV/tools/gen_docs.py --check`, `python3 HearthAV/tools/hearthscale.py audit --json`, `python3 HearthAV/tools/hearthscale.py sentinel --files HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs`.
