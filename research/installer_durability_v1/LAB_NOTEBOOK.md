# Installer Durability v1 (Session 16) — Auto-Rendered Lab Notebook

- **Status:** `COMPLETE`
- **Phase:** Step 4 · Unifying Luna XP Callouts & Error Root-Cause Extraction
- **Verification Runs:** 2
- **Updated:** 2026-12-28 01:59:41 UTC

## KPIs

| Metric | Baseline (`C0`) | Current | Target |
| :--- | ---: | ---: | ---: |
| Composite | 20.00% | 100.00% | 100% |
| BPF_ABI (H1) | 0.00% | 100.00% | 100% |
| PREFLIGHT (H2) | 0.00% | 100.00% | 100% |
| LUNA_STYLE (H3) | 20.00% | 100.00% | 100% |
| ROOT_CAUSE (H4) | 0.00% | 100.00% | 100% |
| WCAG (H3) | 0.00% | 100.00% | 100% |
| ZERO_REG (H5) | 100.00% | 100.00% | 100% |

## Hypotheses

### `H1` [ACCEPTED] — Eliminate 6-Arg eBPF Subprogram Violations & Force always_inline
- **Cycle:** Step 2 · eBPF ABI | **Branch:** `main (working tree)`
- **Null ($H_0$):** Any __noinline or non-always_inline BPF helper exceeds 5 args, or test_managed.c/test_gate.c fail or warn under -Wall -Wextra -Werror.
- **Evidence:** Removed buf param from alias_unresolved_scope in core/bpf/gate.bpf.c and confinement/lsm/gate.bpf.c; added always_inline to home_class_ex; test_managed.c & test_gate.c pass under gcc -O2 -Wall -Wextra -Werror
- **Conclusion:** 0 BPF helpers >5 args remain

### `H2` [ACCEPTED] — Multi-Version Clang Discovery, <1s BPF Preflight & Clean Errors
- **Cycle:** Step 3 · Build Durability | **Branch:** `main (working tree)`
- **Null ($H_0$):** Missing/broken BPF clang reaches cargo build or emits raw Python tracebacks instead of actionable diagnostics.
- **Evidence:** Multi-version clang discovery (clang-20..14) added to hearth-bpf/build.rs, build-bpf.sh & build-core.py; -target bpf preflight runs before cargo build; clean error exit in build-core.py; test_bpf_portability.py passes
- **Conclusion:** Broken/missing clang fails in <1s with actionable message

### `H3` [ACCEPTED] — Native Luna XP Callout Rendering Across All Installer States
- **Cycle:** Step 4 · Luna XP Consistency | **Branch:** `main (working tree)`
- **Null ($H_0$):** Any --theme xp callout falls back to Classic Alloy, drops below 5.05:1 contrast, leaks green on fail/warn, or clips Full log path.
- **Evidence:** Added _paint_callout_panel and T0 callout handling in installer_tui_compositor.py; removed Classic Alloy fallback in installer_tui.py cmd_update and _finish_run_output; 45/45 desktop_ui TUI tests and KVM VM 29/29 pass with WCAG >= 5.05:1 and 0 green on fail/warn
- **Conclusion:** 100% Luna XP visual consistency across progress/fail/warn/ok/preview

### `H4` [ACCEPTED] — Root-Cause Compiler Diagnostic Extraction & TUI-Aware fail()
- **Cycle:** Step 4 · Error Diagnostics | **Branch:** `main (working tree)`
- **Null ($H_0$):** install2.log failure stream shows CalledProcessError instead of ./gate.bpf.c:705:23, sudo test breaks, or post-TUI fail() bypasses callout rendering.
- **Evidence:** Added classify_error_line and build_failure_callout_lines in installer_tui_term.py; wired into installer_tui.py cmd_run and _finish_run_output; added TUI-aware fail() and cleanup() in install-hearthav.sh; install2.log replay and sudo compat tests pass
- **Conclusion:** Root-cause compiler diagnostics surface ahead of CalledProcessError wrappers

### `H5` [ACCEPTED] — Zero-Regression Portability Suite, Doc Drift & Modularity Budgets
- **Cycle:** Step 5 · Verification Gate | **Branch:** `main (working tree)`
- **Null ($H_0$):** Any unit test fails, doc drift occurs, or size/cycle budget is violated.
- **Evidence:** gen_docs.py --check exit 0; confinement 42/42 (1 skip); desktop_ui TUI 45/45; setup 354/354; docs 31/31; auditing toolkit 17/17; KVM guest 29/29 (1 skip); installer_tui.py 1884 LOC <= 2000
- **Conclusion:** Zero regressions, zero doc drift, all modularity budgets satisfied

## Benchmark Cycles

### `C0_BASELINE` (install2.log + Static Audit)
Pre-fix baseline from install2.log and static audit
```json
{
  "composite_pct": 20.0,
  "bpf_abi_pct": 0.0,
  "build_preflight_pct": 0.0,
  "luna_style_pct": 20.0,
  "err_root_cause_pct": 0.0,
  "wcag_pct": 0.0,
  "regression_pct": 100.0
}
```

### `C1_REMEDIATED` (Host + Ephemeral Linux 6.8 KVM Guest)
All remediations verified on host and Linux 6.8 KVM guest
```json
{
  "composite_pct": 100.0,
  "bpf_abi_pct": 100.0,
  "build_preflight_pct": 100.0,
  "luna_style_pct": 100.0,
  "err_root_cause_pct": 100.0,
  "wcag_pct": 100.0,
  "regression_pct": 100.0
}
```
