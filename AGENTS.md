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
   - [HearthAV/docs/archive/](HearthAV/docs/archive/README.md) contains 40 historical point-in-time VM logs, legacy `0.1` core notes, and older audits.
   - Top-level `research*/` directories hold R&D corpora, scorecards, and standalone prototypes (~1.5M LOC).

## Required Workflow After Code Changes

Whenever you add, rename, or modify a module, Rust crate/binary, C/eBPF hook, ABI `_Static_assert`, systemd unit, Polkit policy, CLI subcommand, or preference key:

1. If you added a new file/crate/unit, register its owner in [HearthAV/docs/subsystems.json](HearthAV/docs/subsystems.json).
2. Regenerate the documentation suite:
   ```sh
   python3 HearthAV/tools/gen_docs.py
   ```
3. Verify zero drift, zero unclassified files, and zero broken links:
   ```sh
   python3 HearthAV/tools/gen_docs.py --check
   ```
