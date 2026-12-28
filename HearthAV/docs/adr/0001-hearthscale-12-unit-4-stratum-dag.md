# 0001: HearthScale 12-Unit 4-Stratum Acyclic DAG (`H5c`)

- **Status:** Accepted
- **Date:** 2026-12-27
- **Pillars / Scope:** `O1` / `A1` — All 12 subsystems in `HearthAV/docs/subsystems/*.json`
- **Trigger:** Cross-cutting architecture change spanning all subsystems and budget enforcement in [_governance.json](../subsystems/_governance.json)

## Context

Re-measurement of the pre-HearthScale 10-subsystem Python import graph at `fcc12b4` rejected the hypothesis that existing subsystems were weakly coupled (`H1`): 9 of 10 subsystems collapsed into a single strongly connected component (`max_SCC = 9/10`), Subsystem Propagation Cost (`PC_sub`) reached `91.00%`, and 29 upward cross-stratum imports prevented independent reasoning or auditing.

In addition, the naive undirected residual decoupling metric (`DL_undir` on `V\DR`) stayed at `0.1348` even after breaking all subsystem cycles (`H6` rejected), because undirected connectivity merges sibling modules sharing any non-DR helper regardless of import direction.

## Decision

Partition HearthAV into **12 stratified units across 4 strict downward-only strata** (`0` through `3`), allowing imports only from stratum `s -> t` where `s >= t` and forbidding cross-unit cycles (`max_SCC == 1`):

| Stratum | Unit ID | Privilege Tier | Role |
| :-: | :--- | :--- | :--- |
| 0 | `integrity_substrate` | `service-sandboxed` | `guard.py`, `ledger.py`, `self_identity.py`, `preferences_store.py`, `state_fs.py`, `hearth_mesh_rules.py`, `authority_gate.py` |
| 0 | `ui_primitives` | `unprivileged-user` | `notify.py`, `voices.py`, `alloy.py`, `desktop_choices.py`, `desktop_themes.py` |
| 1 | `scanning_engines` | `unprivileged-user` | `scanner.py`, `hearthprobe*.py`, `hearth-probe` |
| 1 | `unified_core_bpf` | `privileged-kernel` | Unified Rust workspace (`hearthd`, `hearth-bpf`, `hearth-fusion`, `hearth-policy`, `hearth-ipc`, `hearth-abi`, ...) & `core/bpf/` |
| 1 | `legacy_kernel_confinement` | `privileged-kernel` | Legacy AppArmor/LSM/sensor confinement (`confinement/`) |
| 2 | `audit_policy_orch` | `service-sandboxed` | `events.py`, `preferences.py`, `audit*.py`, `alert_rules.py`, `core_alerts.py`, `decisions.py`, `investigation.py` |
| 2 | `bash_inspector` | `service-sandboxed` | HearthShell lexer, parser, deobfuscator, PDG, translator & confined worker |
| 2 | `hearth_immune` | `unprivileged-user` | Active healing monitor, verifier, persistence healing & C11 FFI |
| 2 | `monitoring_response` | `unprivileged-user` | Real-time monitor, deception, HearthMesh, mem/proc inspectors & vault |
| 2 | `offline_boot_rescue` | `privileged-kernel` | Offline cross-view forensics, TPM attestation & Rescue Live |
| 3 | `desktop_ux` | `unprivileged-user` | GTK 3 dashboard, LunaTUI, setup UI & desktop orchestration |
| 3 | `build_release_qa` | `build-release` | Packaging, signing, installers, `contracts/`, `tools/` & VM QA |

To break the 9-subsystem knot with minimal churn, **7 code edges were inverted**:

1. `preferences_store -> scanner`: extracted pure leaf [state_fs.py](../../src/audit_policy/state_fs.py).
2. `preferences_store -> events`: registered log factory with stdlib read-only fallback.
3. `preferences -> bash_inspector`: fail-closed feature hook registry.
4. `preferences -> hearth_immune`: fail-closed feature hook registry.
5. `bash_inspector -> events`: switched to `state_fs.ensure_state_dir()`.
6. `hearth_immune -> events`: switched to pure read-only SQLite status query / hook.
7. `setup_desktop -> portable`: extracted [setup_stage.py](../../src/setup/setup_stage.py), re-exported by `portable.py`.

## Consequences

- **Measured Structural Gain (live [ARCHITECTURE_INDEX.md](../generated/ARCHITECTURE_INDEX.md)):**
  - `max_SCC`: `9` → **`1`**
  - `PC_sub`: `91.00%` → **`37.50%`** (`-53.50 pp`)
  - Upward stratum violations: `29` → **`0`**
  - Directed Design Rule Hierarchy DL (`DL_DRH`, Mo et al. ICSE 2016): `python_root` `0.1001` → **`0.6231`**, `subsystem_python` `0.0000` → **`0.4583`** (`H6b` accepted)
  - Composite `AHI_DRH`: **`66.07`** (`AHI_undir`: **`56.37`** reported honestly alongside)
- **Epistemic Trade-off:** `DL_undir` remains `0.1348` and is still printed alongside `DL_DRH` for historical continuity.
- **Enforcement:** `forbid_upward_stratum_edges: true`, `max_subsystem_scc: 1`, and `max_subsystem_pc_pct: 37.5` are enforced automatically by [gen_docs.py](../../tools/gen_docs.py) (`--check`).
