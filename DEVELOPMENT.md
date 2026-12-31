# HearthAV Development Instructions & Engineering Contract

This document defines how to develop, verify, and document changes in HearthAV safely, effectively, efficiently, and with strict security discipline. It applies equally to human contributors and AI coding agents.

---

## 1. Orientation & Source-of-Truth Order

HearthAV is a polyglot Linux antivirus organized under `HearthAV/` into `src/<domain>/` (Python runtime modules), `core/` (Rust workspace and unified eBPF plane), `native/` (C11 sources), `confinement/` (AppArmor, exec-gate, LSM, python-policy, sandbox, sensor), `boot_rescue/` (offline boot & Debian Live Rescue), `packaging/` (build, staging, and release signing), `prebuilt/` (compiled native helpers), `system/` (systemd units, Polkit, icons, sound design, Firefox integration), `docs/` (guides, screenshots, generated ledgers, archive), `tools/` (doc & graph generators), and `tests/` (unit/regression suites, QA screenshots, VM harnesses). Installed/staged runtime trees remain flat for systemd, AppArmor, Landlock, and `guard.py` compatibility.

Always consult sources in this strict order of authority:

1. **Live Source Code** in `HearthAV/`
2. **Auto-Generated, Drift-Checked Ledgers** in `HearthAV/docs/generated/`:
   - [ARCHITECTURE_INDEX.md](HearthAV/docs/generated/ARCHITECTURE_INDEX.md) — Start here: subsystem graph, telemetry, high fan-in contract modules, and research-boundary audit
   - [PYTHON_DEPENDENCIES.md](HearthAV/docs/generated/PYTHON_DEPENDENCIES.md) — Callers, test references, runtime cycles, and the automatic quarantine and restore workflow
   - [TRUST_BOUNDARIES.md](HearthAV/docs/generated/TRUST_BOUNDARIES.md) — Every systemd unit's identity, capabilities, and hardening directives, plus Polkit and AppArmor boundaries
   - [ABI_IPC_BPF_LEDGER.md](HearthAV/docs/generated/ABI_IPC_BPF_LEDGER.md) — eBPF hooks and maps, C `_Static_assert` locations, named Rust IPC endpoints and Python `ctypes` imports
   - [SUBSYSTEM_MAP.md](HearthAV/docs/generated/SUBSYSTEM_MAP.md) — Classified taxonomy of every Python module, Rust crate/binary, C/H unit, and systemd unit
   - [CLI_AND_POLICY_SURFACE.md](HearthAV/docs/generated/CLI_AND_POLICY_SURFACE.md) — Live `hearthav` and `hearth-ctl` subcommands, typed `preferences_store.py` keys, and `research*/` graduation status
   - [codebase_graph.json](HearthAV/docs/generated/codebase_graph.json) — Machine-readable JSON graph for fast programmatic lookups
3. **Active Operational Guides** in `HearthAV/README.md` and `HearthAV/docs/guides/` (`SECURITY.md`, `PROTECTION.md`, `INSPECTION.md`, `UNIFIED.md`, `HEARTH-DEFENSES.md`, `HEARTHGATE.md`, `AUDIT.md`, `VERIFY.md`, `PORTABLE.md`, `RECOVERY.md`, `OFFLINE-STARTUP.md`, `RESCUE.md`, `WEB.md`)
4. **Do NOT rely on archived or R&D prose for current invariants:**
   - [HearthAV/docs/archive/README.md](HearthAV/docs/archive/README.md) holds 37 historical VM logs, legacy `0.1` core docs, and older point-in-time design notes (unreliable for current code).
   - Top-level `research*/` trees hold R&D corpora, scorecards, and standalone prototypes (~1.5M LOC).

---

## 2. Auto-Documentation & Drift-Prevention System

HearthAV uses a **zero-dependency, offline Python `stdlib` generator** ([HearthAV/tools/gen_docs.py](HearthAV/tools/gen_docs.py)) driven by decentralized per-unit manifests under `HearthAV/docs/subsystems/*.json` plus [_governance.json](HearthAV/docs/subsystems/_governance.json), compiled deterministically into [HearthAV/docs/subsystems.json](HearthAV/docs/subsystems.json). It parses code statically (Python `ast`, `Cargo.toml`, C/eBPF headers, systemd INI, Polkit XML, AppArmor profiles) with a content-SHA-256 `O_NOFOLLOW` incremental cache and **never imports or executes AV runtime modules**.

### HearthScale v1 Operating Model (12-Unit DAG, Contracts, CLI & ADRs)

- **12-Unit 4-Stratum Acyclic DAG ([ADR-0001](HearthAV/docs/adr/0001-hearthscale-12-unit-4-stratum-dag.md)):** Subsystems sit on strata `0–3` with strictly downward-only edges (`max_SCC == 1`, `0` upward edges, `PC_sub <= 37.50%`).
- **Auto-Derived Shipping Closure ([ADR-0003](HearthAV/docs/adr/0003-decentralized-manifests-and-abi-contracts.md)):** Register a new Python module once in `HearthAV/docs/subsystems/<id>.json`; `gen_docs.py` derives [shipping_manifest.json](HearthAV/src/audit_policy/shipping_manifest.json) (5 editions + `worker_preloads`, SHA-256 self-checked), while [guard.py](HearthAV/src/audit_policy/guard.py) reads it via stdlib `json` + `O_NOFOLLOW` with zero local imports.
- **Single-Source Wire/FFI Contracts:** LP64 specs in `HearthAV/contracts/*.json` compile and check via [hearth_contracts.py](HearthAV/tools/hearth_contracts.py) (`--check`).
- **Closed-Loop Governance CLI ([hearthscale.py](HearthAV/tools/hearthscale.py)):**
  - `route --files ...` / `--diff <rev>` — CIRS Tier `0–3` change-impact routing
  - `sentinel --files ...` — **strictly advisory** (always exit `0`) temporal-coupling & Regime-3 parity warnings
  - `context <targets...>` — task-scoped context pack (`>= 30x` compression vs Py+Rust, `100%` direct contract coverage)
  - `thermostat` — `Churn * CogC * (1 + BlastShare)` hotspots, cap-drain counts, static-untested/orphan queues & refactor ratio
  - `rc-compile`, `hygiene` (read-only merged-branch audit), `audit`, and `backtest`
- **Epistemic Auditing CLI ([hearthaudit.py](HearthAV/tools/hearthaudit.py), [ADR-0004](HearthAV/docs/adr/0004-hearthaudit-v1-epistemic-auditing.md)):**
  - Zero-TCB `HearthAV/tools/audit_lab/` engine enforcing Axiom A1–A10 external-evidence locks, RFC 6962 Merkle SAV-Audit ledger, `AM-67` structural MinHash near-duplicate guard, CIRS-coupled `S0`/`S1`/`S2` probes, and sanitized `elder-report` output.
  - Subcommands: `run`, `verify-bundle`, `meta-audit`, `ledger {append,verify,status}`, and `elder-report`. `check-source.py` enforces `run --tier S0 --json`.
- **Consolidation Cadence (`3:1`):** Balance every three feature milestones with one consolidation cycle draining legacy caps, static-untested/orphan queues, and open divergences tracked by `thermostat` and `rc-compile`.
- **Mandatory ADR Triggers ([ADR Index](HearthAV/docs/adr/README.md)):** Write a numbered ADR before merging any CIRS Tier 3 change, `>= 3`-subsystem change, privilege-boundary edit, new dual-language/ABI contract, or budget exception ([ADR-0002](HearthAV/docs/adr/0002-polyglot-three-regime-parity-and-tcb-freeze.md) covers three-regime parity, TCB freeze, and legacy BPF sunset).

### Required Workflow After Code Changes

Whenever you add, rename, delete, or modify a Python module, Rust crate/binary, C/eBPF file or `_Static_assert`, systemd unit, Polkit policy, AppArmor profile, CLI subcommand, or preference key:

1. **Classify new components:** Register any new non-test Python module, Rust crate/binary, root C/H file, or systemd unit once under its owning unit file in `HearthAV/docs/subsystems/<id>.json` (governance budgets and parity regimes live in [_governance.json](HearthAV/docs/subsystems/_governance.json)). Unclassified files fail verification.
2. **Regenerate ledgers (also compiles `subsystems.json` and `shipping_manifest.json`):**
   ```sh
   python3 HearthAV/tools/gen_docs.py
   ```
3. **Verify zero drift, zero unclassified files, ABI contract parity, and zero broken links:**
   ```sh
   python3 HearthAV/tools/gen_docs.py --check && python3 HearthAV/tools/hearth_contracts.py --check
   ```

This `--check` gate (along with `hearth_contracts.py --check --verify-c`, `hearthscale.py audit`, `hearthscale.py rc-compile`, and `hearthaudit.py run --tier S0 --json`) is automatically enforced by [HearthAV/packaging/check-source.py](HearthAV/packaging/check-source.py) and [HearthAV/tests/docs/test_doc_generation.py](HearthAV/tests/docs/test_doc_generation.py). Never edit files inside `HearthAV/docs/generated/`, `HearthAV/docs/subsystems.json`, or `HearthAV/src/audit_policy/shipping_manifest.json` by hand.

### Reviewing a Python change

1. Find the source in [Python dependencies](HearthAV/docs/generated/PYTHON_DEPENDENCIES.md). Follow the caller links to the first reference in each file. For all sites, use `python_sources` in [the graph](HearthAV/docs/generated/codebase_graph.json). Import sites include their line number and context. The root-only summary includes type-only imports, deferred imports and build scripts for historical comparisons.
2. Follow a decision through its effects and recovery. The [automatic quarantine walkthrough](HearthAV/docs/generated/PYTHON_DEPENDENCIES.md#automatic-download-quarantine-and-restore) links to both the implementation and the tests. Update `audit_flows` in the manifest when a reviewed symbol changes. Test links aid discovery. Check the assertions and run the relevant tests.
3. Check the [shipment table](HearthAV/docs/generated/SUBSYSTEM_MAP.md#python-payloads-and-service-entrypoints) for affected editions and service entrypoints. Keep the package inventories explicit. The gate checks local dependencies per edition, and `test_doc_shipments.py` compares inventories against staged files.
4. Resolve dependency violations at their source. The gate rejects module-level cycles, upward stratum edges, runtime imports of build or test code, and broken isolation of guard, scan preflight, scanner or notification relay. It compares individual imports on cycles involving deferred code with `reviewed_cyclic_imports` in [_governance.json](HearthAV/docs/subsystems/_governance.json) (compiled into [subsystems.json](HearthAV/docs/subsystems.json)). Remove stale entries when breaking cycles. Review any new cyclic edge explicitly.

The static graph recognizes local imports, selected literal script launches and reviewed test associations. Register extensionless Python launchers under `py_entrypoints` and use `python_test_links` for tests with dynamically constructed targets. Verify dynamic behavior with isolated imports and workflow tests.

Run the focused audit checks from the repository root.

```sh
python3 -B -m unittest discover -s HearthAV/tests/docs -p 'test*.py'
```

---

### Optional mount permission gates

Test the [manager mount contract](HearthAV/docs/adr/0011-manager-mount-permission-gates.md)
as an ordinary account. Run the existing managed guest harness in a disposable
offline x86-64 Linux build environment with the VM dependencies, a matching
kernel with built-in virtio and ext4, and KVM access. Supply development
headers for the installed ClamAV and OpenSSL libraries. The harness builds
a temporary package. It must never use an actual user profile or host units.

```sh
python3 -B -m unittest HearthAV.tests.confinement.test_input_service HearthAV.tests.confinement.test_shield
python3 -IB HearthAV/tests/vm/check-managed.py --kernel "$KERNEL" --headers "$HEADERS" --kvm --race-only --system-gate
python3 -IB HearthAV/tests/vm/check-managed.py --kernel "$KERNEL" --headers "$HEADERS" --kvm --race-only --inputs
python3 -IB HearthAV/tests/vm/check-managed.py --kernel "$KERNEL" --headers "$HEADERS" --kvm --race-only --inputs --bind
```

Check the `GATE_ISOLATED`, `GATE_BAD_ROOT_REFUSED`, mount loss and recovery
markers alongside `MANAGED-VM-PASS` and `MANAGED-VM-EXIT 0`. The service and
its clients must see different root mount namespaces. Check both denied
operations and allowed controls from the desktop account. An AM-38 target
pass alone provides no runtime evidence. Rebuild the development helper
with `HearthAV/packaging/build-shield.sh` when its source or header changes.

## 3. Engineering Contract: Safe, Effective, Efficient & Security-Minded Development

Every contribution to HearthAV is governed by four binding pillars.

### A. Security-Minded Development (Non-Negotiable Invariants)

1. **Least Privilege & Hardened Units**
   - Unprivileged desktop and CLI entrypoints ([hearthav](HearthAV/hearthav), `desktop.py`, `monitor.py`) must refuse to run as `root` (`os.geteuid() == 0`) and run with isolated Python flags (`python3 -I -B` or `-I -B -S`) in supervised units.
   - Systemd units must default to `NoNewPrivileges=yes`, `ProtectSystem=strict`, empty `CapabilityBoundingSet=` / `AmbientCapabilities=`, and `RestrictAddressFamilies=AF_UNIX` unless a specific capability or socket family is strictly required and justified.
   - Services that need setup capabilities (`CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`) must drop active capabilities before entering steady-state handling.
2. **Zero Execution of Untrusted Input**
   - Never pass scanned files, file paths, archive entries, or clipboard text to `eval`, `exec`, `shell=True`, dynamic imports, or an interactive shell.
   - Native inspection workers (`engine.c`, `hearthshell_sandbox_worker.py`, `hearth-scan-worker`) must apply kernel confinement (Landlock + default-deny seccomp) before accepting untrusted bytes.
3. **TOCTOU-Safe & Hash-Bound File Operations**
   - Open target files once without following symlinks (`O_NOFOLLOW`), inspect via `fstat` on the open descriptor, verify ownership/mode/single-link invariants (`st_nlink == 1`) for private state files, and never silently reopen paths after validation.
   - Isolation, quarantine, restore, and active healing (`vault.py`, `hearth_immune*.py`) must bind actions to exact SHA-256 digests, stay on the same filesystem where required, and remain reversible.
4. **Memory, Type & Wire-ABI Safety**
   - **Rust:** Prefer `#![forbid(unsafe_code)]` for parsers/analyzers (as in `hearth-probe`) and `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]` across security-critical crates; keep `panic = "abort"` and `overflow-checks = true` in release builds.
   - **C11 & eBPF:** Compile with `-std=c11 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2`; guard every kernel↔userspace struct with `_Static_assert` in [hearth_abi.h](HearthAV/core/bpf/include/hearth_abi.h) and C core headers (`hi_core.h`, `hs_lex_core.h`, `app_permissions.h`).
   - **Python FFI (`ctypes`):** Always declare explicit `argtypes` and `restype` and enforce strict buffer-length bounds on every native call.
5. **Fail-Closed IPC & Credential Checks**
   - On Unix `SEQPACKET` sockets (`hearth-ipc`), verify `SO_PEERCRED` peer UID and runtime directory ownership/permissions *before* parsing any payload, enforce bounded message limits (`LIMIT = 65536`), and fail closed on truncated, malformed, or timed-out replies.
6. **Privacy & Tamper-Evident State**
   - Never write raw file contents, clipboard text, or full command lines into [events.py](HearthAV/src/audit_policy/events.py) or audit logs.
   - Never allow file paths, shell commands, callbacks, or executable rule code in [preferences.py](HearthAV/src/audit_policy/preferences.py); bind preference and decision state to the hash-chained [ledger.py](HearthAV/src/audit_policy/ledger.py).

### B. Safe Development (Controlling Blast Radius)

1. **Treat High Fan-In Hubs as Frozen Contracts**
   - Before changing [guard.py](HearthAV/src/audit_policy/guard.py), [scanner.py](HearthAV/src/scanning/scanner.py), [events.py](HearthAV/src/audit_policy/events.py), [ledger.py](HearthAV/src/audit_policy/ledger.py), [preferences.py](HearthAV/src/audit_policy/preferences.py), or Rust `hearth-policy` / `hearth-ipc` / `hearth-abi`, review callers and current counts via [PYTHON_DEPENDENCIES.md](HearthAV/docs/generated/PYTHON_DEPENDENCIES.md) and [ARCHITECTURE_INDEX.md](HearthAV/docs/generated/ARCHITECTURE_INDEX.md).
2. **Preserve Structural Module Isolations**
   - [guard.py](HearthAV/src/audit_policy/guard.py) must remain independent and never import monitored application modules.
   - [notify.py](HearthAV/src/desktop_ui/notify.py) must stay decoupled from scanner modules and decision APIs.
   - [voices.py](HearthAV/src/desktop_ui/voices.py) must never become a scanner dependency.
   - GTK frontends (`desktop.py`, `setup_ui.py`, `offline_ui.py`) must keep heavy I/O and scanning off the main GTK event loop.
3. **Keep Production `HearthAV/` Decoupled from `research*/`**
   - Do not introduce runtime imports or file dependencies from `HearthAV/` into `research*/`. Graduate R&D components cleanly into `HearthAV/` with unit tests; any intentional verification-only reference must be explicitly allowlisted in [_governance.json](HearthAV/docs/subsystems/_governance.json) (compiled into [subsystems.json](HearthAV/docs/subsystems.json)).
4. **Opt-In, Reversible Containment**
   - Automatic quarantine, process pausing, clipboard inspection, active healing (`immune_heal`), and live firewall changes (`hearth-ctl ... --confirm 30s`) must never activate silently on missing/invalid config and must provide a safe rollback or undo path.

### C. Effective Development (Verification & Anti-Sprawl Discipline)

1. **Zero-Sprawl Onboarding Rule**
   - Every new module/crate/unit must have a single owning subsystem in `HearthAV/docs/subsystems/<id>.json`, a concise top-level docstring (`"""..."""` or `//!`), and paired unit tests.
2. **Adversarial & Regression Testing**
   - Every feature or bugfix must add offline, deterministic tests covering both normal paths and hostile edge cases (symlink races, oversized inputs, malformed IPC/JSON, missing permissions, non-UTF8 filenames).
3. **Honest Technical Claims**
   - Document concrete kernel, desktop, and sandbox constraints (e.g., SteamOS limits, X11 vs. Wayland vs. GNOME extension, `AF_UNIX` unit restrictions, BPF LSM vs. cgroup fallback). Never extrapolate synthetic test suites into field detection claims.
4. **Keep Historical Logs Out of Active Docs**
   - Point-in-time VM test records and superseded design audits belong in `HearthAV/docs/archive/`, never mixed into active operational guides or generated ledgers.

### D. Efficient Development (Speed, Context Hygiene & Resource Discipline)

1. **Navigate via Indexes, Not Blind Greps**
   - Start with [ARCHITECTURE_INDEX.md](HearthAV/docs/generated/ARCHITECTURE_INDEX.md) and [codebase_graph.json](HearthAV/docs/generated/codebase_graph.json) to locate owning files, tests and trust boundaries.
2. **Bounded Runtime Cost & Offline-First Execution**
   - All scanning, deobfuscation, archive extraction, and parsing stages must enforce strict CPU, memory, window, and recursion budgets—and perform zero network I/O outside dedicated updaters (`FreshClam`, `hearth-feedd`).
3. **Fast Incremental Verification Before Full Runs**
   - Iterate quickly on targeted test suites, then run the drift gate and hermetic source harness before committing.
   - Never overwrite signed release binaries (`HearthAV-Setup.run`, `SHA256SUMS.sig`, `*.deb`, `*.tar.gz`) during normal development; use [HearthAV/packaging/check-source.py](HearthAV/packaging/check-source.py), which tests inside an isolated temporary directory.

---

## 4. Code Organization, Modularity & Separation-of-Concerns Contract

HearthAV enforces strict structural organization and separation of concerns across Python, Rust, and C11 so security boundaries remain auditable, testable, and free of monolithic sprawl.

### A. Domain-Organized Source Tree vs. Flat Staged Runtime

Place every source and test file in its specialized domain directory under `HearthAV/`:

| Directory | Responsibility | Mirror Test Suite |
| :--- | :--- | :--- |
| `HearthAV/src/audit_policy/` | Integrity guard, hash-chained ledger, events, typed preferences, MCP/audit | `HearthAV/tests/audit_policy/` |
| `HearthAV/src/desktop_ui/` | GTK 3 dashboard, alert relay, widgets/mixins, audio, SteamOS | `HearthAV/tests/desktop_ui/` |
| `HearthAV/src/hearthshell/` | Confined Bash/POSIX lexer, parser, deobfuscator, translator, PDG, URL policy | `HearthAV/tests/hearthshell/` |
| `HearthAV/src/immune/` | Active immune monitor, verifier, persistence healing, C11 FFI bridge | `HearthAV/tests/immune/` |
| `HearthAV/src/monitoring/` | Real-time download monitor, deception decoys, quarantine vault, response | `HearthAV/tests/monitoring/` |
| `HearthAV/src/offline_rescue/` | Offline scan, recovery, mount policy, cross-view snapshots | `HearthAV/tests/offline_rescue/` |
| `HearthAV/src/scanning/` | ClamAV/ML scanner, HearthProbe static container/binary/ACG engines | `HearthAV/tests/scanning/` |
| `HearthAV/src/setup/` | Guided installer, bootloader/deb/plan/rollback helpers, TUI | `HearthAV/tests/setup/` |
| `HearthAV/src/unified_core/` | Userspace bridges to `hearthd`, `hearth-ctl`, `hearth-policy` | `HearthAV/tests/unified_core/` |
| `HearthAV/core/{crates,bins,bpf}/` | Rust workspace crates, daemons, and eBPF kernel programs | `cargo test --workspace` & `HearthAV/core/tests/` |
| `HearthAV/native/` & `confinement/` | C11 helpers, AppArmor profiles, Landlock/seccomp sandbox | `HearthAV/tests/confinement/` & `native/` |
| `HearthAV/packaging/` & `boot_rescue/` | Release/setup/portable builders, signing, Debian Live Rescue | `HearthAV/tests/setup/` & `vm/` |
| `HearthAV/tools/` & `docs/` | Static doc/graph/ratchet generator (`gen_docs.py`), ledgers, guides | `HearthAV/tests/docs/` |

- **Flat-runtime invariant for Python:** Keep extracted Python helpers as sibling flat `.py` files inside their `HearthAV/src/<domain>/` directory (do **not** introduce nested Python subpackages inside `src/<domain>/`). Installed and staged bundles (`/usr/lib/hearthav/`, `~/.local/share/hearthav-desktop/`, portable, `HearthAV-Setup.run`, offline companion, and Debian Live Rescue) flatten Python files into a single runtime directory for systemd, AppArmor, Landlock, and [guard.py](HearthAV/src/audit_policy/guard.py) integrity verification.

### B. Automated Modularity & Size Ratchet Budgets

[gen_docs.py](HearthAV/tools/gen_docs.py) (`--check`) automatically enforces the `size_budgets` and `architecture_budgets` blocks in [_governance.json](HearthAV/docs/subsystems/_governance.json) (compiled into [subsystems.json](HearthAV/docs/subsystems.json)):

- **Python runtime modules:** Hard ceiling `<= 2,000` LOC (preferred target `300–1,200` LOC). Do not add new `legacy_py_module_caps` entries; split cohesive concerns before a file crosses the limit.
- **Python functions & methods:** Hard ceiling `< 300` LOC (preferred target `< 100` LOC). Decompose long dispatchers, state machines, or multi-stage pipelines into named phase helpers. Existing entries in `legacy_py_function_caps` are a strict **one-way ratchet**: they may never grow, must have their cap lowered whenever shrunk, and must be removed once refactored below `300` LOC.
- **Rust workspace `.rs` files (`HearthAV/core/{crates,bins}`):** Hard ceiling `<= 2,500` LOC (preferred target `300–1,500` LOC). Split large Rust files into directory modules (`<module>/mod.rs` + focused submodules + dedicated `tests.rs`).
- **Documentation discipline:** **100%** of classified Python runtime modules must declare a concise top-level docstring (`"""..."""`), and Rust workspace crates must compile cleanly under `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`.

### C. Layered Separation of Concerns & Strict Acyclic DAG

Structure every subsystem as a strict downward-only directed acyclic graph (DAG) with three clear layers:

1. **Layer 1 — Pure Leaf Modules** (`*_defs.py`, `*_rules.py`, `*_ast.py`, `*_policy.py`, `*_status.py`, `*_plan.py`, `*_store.py`, `*_evidence.py`):
   - Pure data models, rule tables, bounded parsers, policy classifiers, and formatting helpers.
   - Zero GTK imports, zero systemd/process/network I/O, zero mutable cross-module state, and zero reverse imports of coordinators.
2. **Layer 2 — Focused Domain Engines & Mixins** (`*_cpu.py`, `*_elf.py`, `*_codecs.py`, `*_extract.py`, `*_expand.py`, `*_emulators.py`, `desktop_{widgets,review,network,settings}.py`, `setup_{bootloader,deb}.py`, `deception_{decoys,attribution}.py`):
   - Single-responsibility analyzers, format decoders, emulators, or UI page mixins depending only downward on Layer 1 leaves.
3. **Layer 3 — Thin Coordinators & Compatibility Facades** (`desktop.py`, `setup_desktop.py`, `deception.py`, `hearthprobe_*.py`, `hearthshell_*.py`):
   - Lifecycle orchestration, filesystem/IPC/subprocess I/O, GTK window assembly, and explicit re-exports of stable public symbols.

**Non-negotiable architectural boundaries:**
- **Zero cycles:** Never introduce runtime, module-level, or static import cycles ([python_graph.py](HearthAV/tools/python_graph.py) fails the build on unreviewed cycles).
- **No reverse imports:** Never import a Layer 3 coordinator from a Layer 1/2 helper. Inject explicit state objects or callbacks (such as `_ScanState`, `_ParseContext`, or `path_cls`) instead of mutating coordinator globals across modules.
- **UI/logic isolation:** Keep security policy, parsing, scanning, and state-machine decisions out of GTK widgets; never import `gi`/GTK or audio helpers (`voices.py`) from scanning, monitoring, or policy modules.

### D. Flat-Shipping & Confinement Registration Checklist

Whenever you add or split a Python runtime module, register it once in its owning manifest and let `gen_docs.py` derive the 5-edition closure automatically:

1. **Subsystem ownership (single source of truth):** Add the module to its owning unit file under `HearthAV/docs/subsystems/<id>.json`.
2. **Auto-derived shipping & integrity inventories:** `python3 HearthAV/tools/gen_docs.py` deterministically compiles [subsystems.json](HearthAV/docs/subsystems.json) and derives [shipping_manifest.json](HearthAV/src/audit_policy/shipping_manifest.json) (desktop, portable, setup, offline, rescue, and `worker_preloads`, SHA-256 self-checked), which [guard.py](HearthAV/src/audit_policy/guard.py) and [recovery.py](HearthAV/src/offline_rescue/recovery.py) load with `O_NOFOLLOW` and zero local Python imports.
3. **HearthShell Phase-2 worker preloading:** Any module imported by HearthShell must be pre-imported in [hearthshell_sandbox_worker.py](HearthAV/src/hearthshell/hearthshell_sandbox_worker.py) *before* Phase-2 Landlock + seccomp lockdown; `gen_docs.py --check` verifies the preload closure automatically.
4. **Cross-language wire/FFI contracts & governance CLI:** If touching C/Rust/Python wire structs or IPC schemas, update `HearthAV/contracts/*.json` and verify with `python3 HearthAV/tools/hearth_contracts.py --check --verify-c`; use `hearthscale.py` (`route`, `sentinel`, `context`, `thermostat`, `audit`, `rc-compile`) during review.
5. **Verify closure:** Run `python3 HearthAV/tools/gen_docs.py && python3 HearthAV/tools/gen_docs.py --check` and `python3 -B -m unittest discover -s HearthAV/tests/docs -p 'test_*.py'`.

### E. Idiomatic Python, Rust & C11 Best Practices

- **Python:**
  - Prefer explicit dependency injection and cohesive state containers over deep monkeypatching or mutable module globals.
  - Unit-test pure leaf modules directly without GTK, systemd, or root privileges.
  - Keep imports explicit (avoid wildcard `from foo import *` in new code except intentional compatibility facades where `__all__` is explicit), and verify no undefined symbols or broken re-exports after refactoring.
  - When running tests that exercise `guard.check_folder` ownership/permission checks in restrictive environments, use `umask 022`.
- **Rust (`HearthAV/core/`):**
  - When splitting a module into `<name>/mod.rs`, keep the public API surface and `pub use` facade in `mod.rs`, share internal helpers across sibling files via `pub(super)`, and place large unit-test suites in `#[cfg(test)] mod tests;` (`tests.rs`).
  - Avoid naming a child module after a standard-library import already in scope in `mod.rs` (e.g., prefer `offline_fs.rs` over `fs.rs` when `std::fs` is imported).
  - Preserve `#![forbid(unsafe_code)]`, `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]`, and zero compiler or `cargo doc` warnings.
- **C11 & eBPF (`HearthAV/native/`, `HearthAV/core/bpf/`):**
  - Keep wire-contract structs in minimal headers with explicit `_Static_assert` size/offset checks, bounded lengths, and clean `-std=c11 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2` builds.

---

## 5. Standard Verification & Pre-Commit Checklist

### HearthProof and Unified research decisions

Use the [joint comparison workflow](research/hearthproof_v1/history/README.md)
before publishing an accepted or rejected hypothesis. Register the phase
base before editing the product and commit a matched source audit against
the card's evidence revision. Regrade the archive with
`python3 -IB research/hearthproof_v1/scripts/verify_evidence.py`.
Review scanner failures and vetoes separately from the integrity check.

### Optional HearthProof H1 research gate

Use a reviewed checkout on Linux x86-64 with the pinned Lean 4.37.0 release, `prlimit` and `bubblewrap`. Keep the candidate outside the trusted tool tree. Run as a regular user. The [study guide](research/hearthproof_v1/README.md) covers installation, input constraints, controls and [ADR-0006](HearthAV/docs/adr/0006-hearthproof-verification-boundary.md).

```sh
python3 -IB HearthAV/tests/qa/test_hearthproof.py
python3 -IB HearthAV/tools/hearthproof.py check --full --lean4lean --json
```

Use `--proof-root <candidate-directory>` to check another solution. Exit 0 accepts the named obligations, 1 rejects a concrete violation and 2 leaves verification inconclusive. Treat any nonzero exit as a stop. Preserve both sandboxes and every named kernel. Keep builds out of `HearthAV/proofs/`. The verifier always creates a clean workspace. This research gate runs separately from the default build and from HearthAudit.

### Main branch checks

Run these checks before committing to `main`:

```sh
# 1. Regenerate auto-docs if structure, units, ABI, preferences, or CLI changed
python3 HearthAV/tools/gen_docs.py

# 2. Enforce zero doc drift, zero unclassified files, modularity budgets, and zero broken links
python3 HearthAV/tools/gen_docs.py --check

# 2b. Run HearthAudit v1 Tier-S0 static epistemic census (use --tier S1 or the Systemwide Efficacy Test Kit for full release audits)
python3 HearthAV/tools/hearthaudit.py run --tier S0 --json

# 3. Run targeted Python unit tests (fast iteration)
python3 -B -m unittest HearthAV/tests/docs/test_doc_generation.py HearthAV/tests/setup/test_source_bundle.py HearthAV/tests/scanning/test_inspection.py -v

# 4. Run full Python unit test suite
umask 022 && python3 -B -m unittest discover -s HearthAV/tests -p 'test_*.py'

# 5. Run full hermetic build & test harness (when C toolchain/headers are available)
python3 HearthAV/packaging/check-source.py

# 6. Run Rust workspace tests & strict doc checks (when cargo is available)
(cd HearthAV/core && cargo test --workspace --locked --offline && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked --offline)
```

### Pre-Commit Sign-Off
- [ ] All new files/crates/units registered once in `HearthAV/docs/subsystems/<id>.json` (`gen_docs.py` auto-derives `subsystems.json` and `shipping_manifest.json` with 5-edition parity and `worker_preloads`)
- [ ] `python3 HearthAV/tools/gen_docs.py --check`, `hearth_contracts.py --check`, `hearthscale.py audit`, and `hearthaudit.py run --tier S0` exit `0` (0 drift, 0 cycles, modularity budgets green, `0 broken` links)
- [ ] For full pre-release efficacy evaluations, review the turnkey [Systemwide Efficacy Test Kit](benchmarks/systemwide-efficacy/README.md)
- [ ] New or modified security boundaries reflected in [TRUST_BOUNDARIES.md](HearthAV/docs/generated/TRUST_BOUNDARIES.md) / [ABI_IPC_BPF_LEDGER.md](HearthAV/docs/generated/ABI_IPC_BPF_LEDGER.md)
- [ ] Relevant unit/adversarial tests added and passing
- [ ] No unintended edits to signed release artifacts or `research*/` trees
