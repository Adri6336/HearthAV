# HearthAV Navigation Guide for AI Coding Agents & Security Auditors

HearthAV is a polyglot Linux antivirus organized under `HearthAV/` into specialized domain directories: Python runtime modules (`HearthAV/src/<domain>/`), Rust workspace (`HearthAV/core/`), C11 native helpers (`HearthAV/native/`), eBPF & kernel confinement (`HearthAV/core/bpf/`, `HearthAV/confinement/`), offline boot & Debian Live Rescue (`HearthAV/boot_rescue/`), build/packaging/signing scripts (`HearthAV/packaging/`), systemd/Polkit/UI assets (`HearthAV/system/`), prebuilt artifacts (`HearthAV/prebuilt/`), documentation (`HearthAV/docs/`), doc tooling (`HearthAV/tools/`), and tests/QA/VM harnesses (`HearthAV/tests/`). Installed and staged runtime bundles remain flat (`/usr/lib/hearthav/`, `~/.local/share/hearthav-desktop/`, portable, `HearthAV-Setup.run`, offline companion, and Rescue).

## Mandatory Source-of-Truth Order

Follow the engineering contract in [DEVELOPMENT.md](DEVELOPMENT.md) alongside this authority order:

1. **Live code** in `HearthAV/`.
2. **Auto-generated, drift-checked ledgers** in `HearthAV/docs/generated/`:
   - [ARCHITECTURE_INDEX.md](HearthAV/docs/generated/ARCHITECTURE_INDEX.md) — Start here: subsystem graph, high fan-in contract modules, boundary rules, and verification commands.
   - [TRUST_BOUNDARIES.md](HearthAV/docs/generated/TRUST_BOUNDARIES.md) — Complete systemd privilege/capability matrix, Polkit actions, and AppArmor confinement profiles.
   - [ABI_IPC_BPF_LEDGER.md](HearthAV/docs/generated/ABI_IPC_BPF_LEDGER.md) — All eBPF `SEC(...)` kernel hooks, C `_Static_assert` wire contracts, Rust `hearth-ipc` sockets, and Python `ctypes` FFI bridges.
   - [SUBSYSTEM_MAP.md](HearthAV/docs/generated/SUBSYSTEM_MAP.md) — Every Python module, Rust crate/binary, C unit, and systemd unit mapped to its subsystem.
   - [CLI_AND_POLICY_SURFACE.md](HearthAV/docs/generated/CLI_AND_POLICY_SURFACE.md) — Live `hearthav` and `hearth-ctl` subcommands, `preferences.py` keys, and `research*/` graduation status.
   - [codebase_graph.json](HearthAV/docs/generated/codebase_graph.json) — Machine-readable JSON index for programmatic queries.
3. **Do NOT rely on archived or R&D prose for current production invariants:**
   - [HearthAV/docs/archive/](HearthAV/docs/archive/README.md) contains 37 historical point-in-time VM logs, legacy `0.1` core notes, and older design notes.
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

## Required Workflow After Code Changes

Whenever you add, rename, split, or modify a module, Rust crate/binary, C/eBPF hook, ABI `_Static_assert`, systemd unit, Polkit policy, CLI subcommand, or preference key:

1. Register any new file/crate/unit under its owning subsystem in [HearthAV/docs/subsystems.json](HearthAV/docs/subsystems.json).
2. For any new or split Python module, register it in every applicable runtime shipping inventory:
   - Desktop/portable: `SOURCES` (or `SHELL_MODULES` / `IMMUNE_MODULES`) in [guard.py](HearthAV/src/audit_policy/guard.py).
   - HearthShell: `SHELL_MODULES` in `guard.py` **and** pre-import in [hearthshell_sandbox_worker.py](HearthAV/src/hearthshell/hearthshell_sandbox_worker.py) *before* Phase-2 Landlock/seccomp lockdown.
   - Offline/Rescue: `RUNTIME` in [recovery.py](HearthAV/src/offline_rescue/recovery.py).
   - Setup/installer: `desktop_sources()` in [build-setup.py](HearthAV/packaging/build-setup.py) (and [test_source_bundle.py](HearthAV/tests/setup/test_source_bundle.py) when applicable).
3. Regenerate the documentation suite:
   ```sh
   python3 HearthAV/tools/gen_docs.py
   ```
4. Verify zero drift, zero unclassified files, zero cycles, modularity budget compliance, and zero broken links:
   ```sh
   python3 HearthAV/tools/gen_docs.py --check
   ```
