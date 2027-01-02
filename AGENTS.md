# HearthAV Navigation Guide for AI Coding Agents & Security Auditors

HearthAV is a polyglot Linux antivirus organized under `HearthAV/` into specialized domain directories: Python runtime modules (`HearthAV/src/<domain>/`), Rust workspace (`HearthAV/core/`), C11 native helpers (`HearthAV/native/`), eBPF & kernel confinement (`HearthAV/core/bpf/`, `HearthAV/confinement/`), offline boot & Debian Live Rescue (`HearthAV/boot_rescue/`), build/packaging/signing scripts (`HearthAV/packaging/`), systemd/Polkit/UI assets (`HearthAV/system/`), prebuilt artifacts (`HearthAV/prebuilt/`), documentation (`HearthAV/docs/`), doc tooling (`HearthAV/tools/`), and tests/QA/VM harnesses (`HearthAV/tests/`). Installed and staged runtime bundles remain flat (`/usr/lib/hearthav/`, `~/.local/share/hearthav-desktop/`, portable, `HearthAV-Setup.run`, offline companion, and Rescue).

## Mandatory Source-of-Truth Order

Follow the engineering contract in [DEVELOPMENT.md](DEVELOPMENT.md) alongside this authority order:

1. **Live code** in `HearthAV/`.
2. **Auto-generated, drift-checked ledgers** in `HearthAV/docs/generated/` and ADRs in [HearthAV/docs/adr/](HearthAV/docs/adr/README.md):
   - [ARCHITECTURE_INDEX.md](HearthAV/docs/generated/ARCHITECTURE_INDEX.md) — Start here: 12-unit 4-stratum DAG, high fan-in contract modules, boundary rules, and verification commands.
   - [TRUST_BOUNDARIES.md](HearthAV/docs/generated/TRUST_BOUNDARIES.md) — Complete systemd privilege/capability matrix, Polkit actions, and AppArmor confinement profiles.
   - [ABI_IPC_BPF_LEDGER.md](HearthAV/docs/generated/ABI_IPC_BPF_LEDGER.md) — All eBPF `SEC(...)` kernel hooks, C `_Static_assert` wire contracts, Rust `hearth-ipc` sockets, and Python `ctypes` FFI bridges.
   - [SUBSYSTEM_MAP.md](HearthAV/docs/generated/SUBSYSTEM_MAP.md) — Every Python module, Rust crate/binary, C unit, and systemd unit mapped to its subsystem.
   - [CLI_AND_POLICY_SURFACE.md](HearthAV/docs/generated/CLI_AND_POLICY_SURFACE.md) — Live `hearthav` and `hearth-ctl` subcommands, `preferences.py` keys, and `research*/` graduation status.
   - [codebase_graph.json](HearthAV/docs/generated/codebase_graph.json) — Machine-readable JSON index for programmatic queries.
   - [ADR Index](HearthAV/docs/adr/README.md) — Immutable records for the [12-unit 4-stratum DAG](HearthAV/docs/adr/0001-hearthscale-12-unit-4-stratum-dag.md), [three-regime parity & TCB freeze](HearthAV/docs/adr/0002-polyglot-three-regime-parity-and-tcb-freeze.md), [decentralized manifests & ABI contracts](HearthAV/docs/adr/0003-decentralized-manifests-and-abi-contracts.md), [HearthAudit v1 epistemic auditing](HearthAV/docs/adr/0004-hearthaudit-v1-epistemic-auditing.md), and [static FP/parity/latency & Deep/runtime calibration](HearthAV/docs/adr/0005-static-fp-parity-latency-and-deep-calibration.md).
3. **Do NOT rely on archived or R&D prose for current production invariants:**
   - [HearthAV/docs/archive/](HearthAV/docs/archive/README.md) contains 38 historical point-in-time VM logs, legacy `0.1` core notes, and older design notes.
   - Top-level `research*/` directories hold R&D corpora, scorecards, and standalone prototypes (~1.5M LOC).

## Modularity, Separation of Concerns & Best Practices

Follow Section 4 of [DEVELOPMENT.md](DEVELOPMENT.md) on every edit — enforced statically by `python3 HearthAV/tools/gen_docs.py --check`:

- **Enforced size & docstring ratchets (`size_budgets` in [subsystems.json](HearthAV/docs/subsystems.json)):**
  - Python runtime modules: `<= 2,000` LOC (target `300–1,200` LOC), **100%** top-level module docstrings (`"""..."""`), zero new legacy module caps.
  - Python functions/methods: `< 300` LOC (target `< 100` LOC). Legacy caps in `legacy_py_function_caps` are a one-way ratchet (never grow; lower when shrunk; remove once `< 300` LOC).
  - Rust workspace `.rs` files (`HearthAV/core/{crates,bins}`): `<= 2,500` LOC (target `300–1,500` LOC); split large modules into `<name>/mod.rs` + cohesive `pub(super)` submodules + `tests.rs` with zero compiler or `RUSTDOCFLAGS="-D warnings"` rustdoc warnings.
- **Strict downward-only DAG & separation of concerns:**
  - Separate pure leaf modules (data models, rule tables, parsers, policy helpers — zero GTK/systemd/I/O) from domain engines/UI mixins and thin coordinator facades.
  - Zero import cycles (`python_graph.py`). Never reverse-import a coordinator from a helper; inject callbacks or state objects instead of mutating coordinator globals.
  - Keep Python modules flat inside their `HearthAV/src/<domain>/` folder (no nested subpackages inside `src/<domain>/`) because staged/installed runtime bundles are flat.

## Required Workflow After Code Changes (HearthScale v1)

Whenever you add, rename, split, or modify a module, Rust crate/binary, C/eBPF hook, ABI `_Static_assert`, systemd unit, Polkit policy, CLI subcommand, or preference key:

1. **Register once** in the owning unit file under `HearthAV/docs/subsystems/<id>.json` (governance budgets and parity regimes live in [_governance.json](HearthAV/docs/subsystems/_governance.json)). [gen_docs.py](HearthAV/tools/gen_docs.py) deterministically compiles [subsystems.json](HearthAV/docs/subsystems.json) and auto-derives the 5-edition flat closure + `worker_preloads` into [shipping_manifest.json](HearthAV/src/audit_policy/shipping_manifest.json) (loaded by [guard.py](HearthAV/src/audit_policy/guard.py) with `O_NOFOLLOW` and zero local Python imports).
2. **Cross-language wire/FFI contracts:** If touching C/Rust/Python wire structs or IPC schemas, update `HearthAV/contracts/*.json` and verify with `python3 HearthAV/tools/hearth_contracts.py --check`.
3. **Closed-loop governance CLI ([hearthscale.py](HearthAV/tools/hearthscale.py)):**
   - Risk routing: `python3 HearthAV/tools/hearthscale.py route --files <paths...>` (Tier `0–3`)
   - Advisory coupling & Regime-3 parity hints (always exit `0`): `python3 HearthAV/tools/hearthscale.py sentinel --files <paths...>`
   - Task-scoped AI context pack: `python3 HearthAV/tools/hearthscale.py context <targets...>`
   - Debt thermostat & `3:1` feature-to-consolidation cadence: `python3 HearthAV/tools/hearthscale.py thermostat`
   - Red-Team invariant compiler, read-only branch hygiene & audit: `rc-compile`, `hygiene`, `audit`, `backtest`
   - Epistemic auditing CLI ([hearthaudit.py](HearthAV/tools/hearthaudit.py)): `run --tier S0|S1|S2`, `verify-bundle`, `meta-audit`, `ledger {append,verify,status}`, `elder-report`; turnkey 72-metric efficacy kit: [Systemwide Efficacy Test Kit](benchmarks/systemwide-efficacy/README.md) (`run_systemwide_efficacy.py --plan` / `--execute`)
4. **Mandatory ADR triggers:** Author a new ADR in [HearthAV/docs/adr/](HearthAV/docs/adr/README.md) before merging any CIRS Tier 3 change, `>= 3`-subsystem change, privilege-boundary edit, dual-impl/ABI contract change, or budget exception.
5. **Regenerate & verify zero drift:**
   ```sh
   python3 HearthAV/tools/gen_docs.py && python3 HearthAV/tools/gen_docs.py --check
   ```
