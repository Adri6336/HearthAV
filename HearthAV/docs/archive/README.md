# HearthAV Historical Documentation Archive

> **WARNING FOR AI CODING AGENTS AND SECURITY AUDITORS**
>
> Everything under `HearthAV/docs/archive/` is a **point-in-time historical record** from earlier HearthAV releases and experiments (`2.0.1` through `4.1` previews). Because the codebase has grown rapidly across Python, Rust, C11, and eBPF, **these archived files are unreliable as a source of current architecture, security guarantees, or CLI behavior**.
>
> **Use the auto-generated documentation as your source of truth instead:**
> - [ARCHITECTURE_INDEX.md](../generated/ARCHITECTURE_INDEX.md) — Compact agent & auditor entrypoint, invariants, and build/test commands
> - [TRUST_BOUNDARIES.md](../generated/TRUST_BOUNDARIES.md) — Privilege, systemd capability, Polkit, and AppArmor attack-surface matrix
> - [ABI_IPC_BPF_LEDGER.md](../generated/ABI_IPC_BPF_LEDGER.md) — eBPF kernel hooks, C `_Static_assert` wire contracts, Rust IPC sockets, and Python `ctypes` FFI bridges
> - [SUBSYSTEM_MAP.md](../generated/SUBSYSTEM_MAP.md) — Complete classified module, crate, and binary taxonomy with dependency diagrams
> - [CLI_AND_POLICY_SURFACE.md](../generated/CLI_AND_POLICY_SURFACE.md) — Live `hearthav` / `hearth-ctl` subcommands, typed preferences, and research-tree graduation ledger

## Archive Groups

| Group | Contents | Why Archived |
| :--- | :--- | :--- |
| [vm-tests/](vm-tests/) | 16 VM validation logs (`VM-*.md`, `POP-VM-TESTS.md`, `UEFI-VM-TESTS.md`, `OFFLINE-VM-TESTS.md`) | Point-in-time test snapshots tied to older releases/candidates. |
| [audits/](audits/) | 4 historical audits (`DEFENSE-AUDIT.md`, `AUDIT-FOLLOWUP.md`, `DESIGN-AUDIT.md`, `THREAT-REVIEW.md`) | Capture earlier revision baselines (`dev5.2`, `dev6.4`, `4.0`). |
| [legacy-core/](legacy-core/) | 10 legacy `0.1 RC1` / `4.0` shield, mount, intake, and managed notes (`CORE.md`, `SHIELD.md`, `MANAGED.md`, etc.) | Superseded or partially replaced by the Rust/eBPF Unified Core (`HearthAV/core/`). |
| [design-notes/](design-notes/) | 10 point-in-time component research and latency notes (`ADAPTIVE-RESEARCH.md`, `BEHAVIOR-RESEARCH.md`, `WARM-RESPONSE.md`, etc.) | Reflect earlier experiments; verify current behavior in live code and generated ledgers. |
