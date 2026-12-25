# Prior Graduated HearthAV R&D Programs (`research/old/`)

This folder archives HearthAV's earlier R&D programs (December 18–20, 2026) whose validated engines have already graduated into production `HearthAV/`. They are preserved here for historical traceability, reproducibility, and explicit verification fixtures without cluttering the repository root or active research hub.

> [!NOTE]
> For current production invariants, always consult live code under [`HearthAV/`](../../HearthAV/) and the auto-generated drift-checked ledgers in [`HearthAV/docs/generated/`](../../HearthAV/docs/generated/ARCHITECTURE_INDEX.md)—never rely on historical R&D prose for current behavior.

## Archive Directory Index

| Folder | Former Location | Focus | Graduation Status | Key Entry Document |
| :--- | :--- | :--- | :---: | :--- |
| [`core_hearthprobe/`](core_hearthprobe/) | `research/` | Core `HearthProbe` static/Rust scanner (Rounds 0–5), paired audit journals, & `HearthImmune` doctrine monograph | `graduated-partial` | [`RESEARCH_REPORT.md`](core_hearthprobe/RESEARCH_REPORT.md) · [`LINUX_IMMUNE_HEALING_RESEARCH.md`](core_hearthprobe/LINUX_IMMUNE_HEALING_RESEARCH.md) |
| [`bash_inspector_v1_v2/`](bash_inspector_v1_v2/) | `research_bash_inspector/` | Initial HearthShell v1/v2 C11 lexer, symbolic deobfuscator, parser, translator & confinement bridge | `graduated` *(superseded by [`../hearthshell_v3/`](../hearthshell_v3/) & [`../hearthshell_v4/`](../hearthshell_v4/))* | [`docs/FINAL_RESEARCH_REPORT.md`](bash_inspector_v1_v2/docs/FINAL_RESEARCH_REPORT.md) |
| [`firewall/`](firewall/) | `research_firewall/` | HearthWall stateful firewall, eBPF/XDP hooks, and DPI R&D | `graduated` (`HearthAV/core/crates/hearth-wall`) | [`docs/FINAL_RESEARCH_REPORT.md`](firewall/docs/FINAL_RESEARCH_REPORT.md) |
| [`immune/`](immune/) | `research_immune/` | HearthImmune active containment, provenance healing & C11 `hi_core` R&D | `graduated` (`HearthAV/src/immune/`, `HearthAV/native/`) | [`reports/FINAL_MASTER_REPORT.md`](immune/reports/FINAL_MASTER_REPORT.md) |
| [`offline_boot/`](offline_boot/) | `research_offline_boot/` | HearthBoot offline cross-view snapshots, raw-FS reader, kernel forensics & TPM attestation | `graduated-with-shared-ref` (`blue/hearthboot_crossview.py` allowlisted for cross-view interop tests) | [`docs/FINAL_RESEARCH_REPORT.md`](offline_boot/docs/FINAL_RESEARCH_REPORT.md) |
