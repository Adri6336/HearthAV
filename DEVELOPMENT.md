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
   - [HearthAV/docs/archive/README.md](HearthAV/docs/archive/README.md) holds 40 historical VM logs, legacy `0.1` core docs, and older point-in-time audits (unreliable for current code).
   - Top-level `research*/` trees hold R&D corpora, scorecards, and standalone prototypes (~1.5M LOC).

---

## 2. Auto-Documentation & Drift-Prevention System

HearthAV uses a **zero-dependency, offline Python `stdlib` generator** ([HearthAV/tools/gen_docs.py](HearthAV/tools/gen_docs.py)) driven by the ownership manifest ([HearthAV/docs/subsystems.json](HearthAV/docs/subsystems.json)). It parses code statically (Python `ast`, `Cargo.toml`, C/eBPF headers, systemd INI, Polkit XML, AppArmor profiles) and **never imports or executes AV runtime modules**.

### Required Workflow After Code Changes

Whenever you add, rename, delete, or modify a Python module, Rust crate/binary, C/eBPF file or `_Static_assert`, systemd unit, Polkit policy, AppArmor profile, CLI subcommand, or preference key:

1. **Classify new components:** Register any new non-test Python module, Rust crate/binary, root C/H file, or systemd unit under its owning subsystem in [HearthAV/docs/subsystems.json](HearthAV/docs/subsystems.json). Unclassified files fail verification.
2. **Regenerate ledgers:**
   ```sh
   python3 HearthAV/tools/gen_docs.py
   ```
3. **Verify zero drift, zero unclassified files, and zero broken links:**
   ```sh
   python3 HearthAV/tools/gen_docs.py --check
   ```

This `--check` gate is automatically enforced by [HearthAV/packaging/check-source.py](HearthAV/packaging/check-source.py) and [HearthAV/tests/docs/test_doc_generation.py](HearthAV/tests/docs/test_doc_generation.py). Never edit files inside `HearthAV/docs/generated/` by hand.

### Reviewing a Python change

1. Find the source in [Python dependencies](HearthAV/docs/generated/PYTHON_DEPENDENCIES.md). Follow the caller links to the first reference in each file. For all sites, use `python_sources` in [the graph](HearthAV/docs/generated/codebase_graph.json). Import sites include their line number and context. The root-only summary includes type-only imports, deferred imports and build scripts for historical comparisons.
2. Follow a decision through its effects and recovery. The [automatic quarantine walkthrough](HearthAV/docs/generated/PYTHON_DEPENDENCIES.md#automatic-download-quarantine-and-restore) links to both the implementation and the tests. Update `audit_flows` in the manifest when a reviewed symbol changes. Test links aid discovery. Check the assertions and run the relevant tests.
3. Check the [shipment table](HearthAV/docs/generated/SUBSYSTEM_MAP.md#python-payloads-and-service-entrypoints) for affected editions and service entrypoints. Keep the package inventories explicit. The gate checks local dependencies per edition, and `test_doc_shipments.py` compares inventories against staged files.
4. Resolve dependency violations at their source. The gate rejects module-level cycles, runtime imports of build or test code and broken isolation of guard, scan preflight, scanner or notification relay. It compares individual imports on cycles involving deferred code with `reviewed_cyclic_imports` in [subsystems.json](HearthAV/docs/subsystems.json). Remove stale entries when breaking cycles. Review any new cyclic edge explicitly.

The static graph recognizes local imports, selected literal script launches and reviewed test associations. Register extensionless Python launchers under `py_entrypoints` and use `python_test_links` for tests with dynamically constructed targets. Verify dynamic behavior with isolated imports and workflow tests.

Run the focused audit checks from the repository root.

```sh
python3 -B -m unittest discover -s HearthAV/tests/docs -p 'test*.py'
```

---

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
   - Do not introduce runtime imports or file dependencies from `HearthAV/` into `research*/`. Graduate R&D components cleanly into `HearthAV/` with unit tests; any intentional verification-only reference must be explicitly allowlisted in [subsystems.json](HearthAV/docs/subsystems.json).
4. **Opt-In, Reversible Containment**
   - Automatic quarantine, process pausing, clipboard inspection, active healing (`immune_heal`), and live firewall changes (`hearth-ctl ... --confirm 30s`) must never activate silently on missing/invalid config and must provide a safe rollback or undo path.

### C. Effective Development (Verification & Anti-Sprawl Discipline)

1. **Zero-Sprawl Onboarding Rule**
   - Every new module/crate/unit must have a single owning subsystem in [subsystems.json](HearthAV/docs/subsystems.json), a concise top-level docstring (`"""..."""` or `//!`), and paired unit tests.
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

## 4. Standard Verification & Pre-Commit Checklist

Run these checks before committing to `main`:

```sh
# 1. Regenerate auto-docs if structure, units, ABI, preferences, or CLI changed
python3 HearthAV/tools/gen_docs.py

# 2. Enforce zero doc drift, zero unclassified files, zero unallowlisted research refs, zero broken links
python3 HearthAV/tools/gen_docs.py --check

# 3. Run targeted Python unit tests (fast iteration)
python3 -B -m unittest HearthAV/tests/docs/test_doc_generation.py HearthAV/tests/setup/test_source_bundle.py HearthAV/tests/scanning/test_inspection.py -v

# 4. Run full Python unit test suite
python3 -B -m unittest discover -s HearthAV/tests -p 'test*.py'

# 5. Run full hermetic build & test harness (when C toolchain/headers are available)
python3 HearthAV/packaging/check-source.py

# 6. Run Rust workspace tests & strict doc checks (when cargo is available)
(cd HearthAV/core && cargo test --workspace && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps)
```

### Pre-Commit Sign-Off
- [ ] All new files/crates/units classified in [HearthAV/docs/subsystems.json](HearthAV/docs/subsystems.json)
- [ ] `python3 HearthAV/tools/gen_docs.py --check` exits `0` (`0 broken` links)
- [ ] New or modified security boundaries reflected in [TRUST_BOUNDARIES.md](HearthAV/docs/generated/TRUST_BOUNDARIES.md) / [ABI_IPC_BPF_LEDGER.md](HearthAV/docs/generated/ABI_IPC_BPF_LEDGER.md)
- [ ] Relevant unit/adversarial tests added and passing
- [ ] No unintended edits to signed release artifacts or `research*/` trees
