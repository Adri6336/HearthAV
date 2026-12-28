# Installer Durability v1 (Session 16) — Defense & Durability Metrics Spec

**Purpose:** Empirical remediation and hardening of the Pop!_OS / Clang 14 HearthAV install failure (`install2.log`), early toolchain preflight diagnostics, and consistent Luna XP styling across installation, warnings, completion, and errors.

**Branch Policy:** `main` remains untouched until explicitly approved (note: workspace started on `main`; changes made in working tree for review).

---

## Quantitative Metrics & Targets

| Key | Label | Definition | Baseline (`C0`) | Target |
| :--- | :--- | :--- | ---: | ---: |
| `bpf_abi_pct` | `BPF_ABI (H1)` | % of BPF `__noinline` / `HEARTH_BPF_GLOBAL` & non-`always_inline` helpers satisfying the `<= 5` arg eBPF ABI (`R1`–`R5`). | `0.00%` (2× 6-arg `__noinline`, 1× 6-arg `inline`) | `100.0%` |
| `build_preflight_pct` | `PREFLIGHT (H2)` | % of build entrypoints (`build-core.py`, `hearth-bpf/build.rs`, `build-bpf.sh`) with multi-version Clang discovery (`clang-20`..`clang-14`), `< 15 s` BPF backend preflight, and clean non-traceback error reporting. | `0.00%` | `100.0%` |
| `luna_style_pct` | `LUNA_STYLE (H3)` | % of terminal states (progress, `fail`, `warn`, `ok`, `preview`) rendered natively inside the Luna XP window frame when `--theme xp` is active (never dropping to Classic Alloy). | `20.00%` (progress only; 4 callout tones revert to Classic Alloy) | `100.0%` |
| `err_root_cause_pct` | `ROOT_CAUSE (H4)` | % of synthetic & real (`install2.log`) failure streams where the root-cause diagnostic is surfaced ahead of `subprocess.CalledProcessError` / traceback wrappers. | `0.00%` | `100.0%` |
| `wcag_pct` | `WCAG (H3)` | % of Luna XP callout ink/surface pairs meeting WCAG 2.x `>= 5.05:1` with zero Luna green on `fail`/`warn`. | `0.00%` (unimplemented) | `100.0%` |
| `regression_pct` | `ZERO_REG (H5)` | % pass rate across C BPF gate tests, confinement, desktop_ui TUI, setup, docs drift (`gen_docs.py --check`), and auditing toolkit test suites. | `100.00%` | `100.0%` |

---

## Falsifiable Hypotheses (`H1`–`H5`)

- **`H1` (eBPF 5-Arg ABI):** Removing `struct buffer *buf` from `alias_unresolved_scope` (and looking up `&scratch` internally) in both `HearthAV/core/bpf/gate.bpf.c` and `HearthAV/confinement/lsm/gate.bpf.c`, and marking `home_class_ex` in `HearthAV/confinement/sensor/policy.h` as `always_inline`, eliminates all `> 5` argument eBPF ABI violations while passing `test_managed.c` and `test_gate.c` with `-Wall -Wextra -Werror`.
  - *$H_0$:* Any BPF helper remains `> 5` args or any C BPF unit test fails/warns under `-Wall -Wextra -Werror`.
- **`H2` (Toolchain Discovery & Fast Preflight):** Expanding Clang discovery (`clang`, `clang-20`..`clang-14`), allowlisting `clang-19`/`clang-20` in `build-core.py`, adding a 1-line `-target bpf` preflight probe before `cargo build`, and suppressing raw `CalledProcessError` tracebacks reduces wasted build time on broken toolchains from minutes to `< 1 s` and preserves clear compiler provenance.
  - *$H_0$:* Missing or broken BPF-capable Clang still reaches `cargo build` or produces unhelpful Python tracebacks.
- **`H3` (Native Luna XP Callouts):** Adding native `_paint_callout_panel` rendering in `installer_tui_compositor.py` and removing the Classic Alloy fallback in `installer_tui.py` keeps 100% of error, warning, completion, and preview screens visually consistent with Luna XP, passes WCAG `>= 5.05:1`, and keeps zero green on `fail`/`warn`.
  - *$H_0$:* Any `--theme xp` callout falls back to Classic Alloy (`Ar Lorg Dóchais` / peach foil), fails `5.05:1` contrast, or leaks green onto `fail`/`warn`.
- **`H4` (Actionable Root-Cause Extraction & `install-hearthav.sh` `fail()`):** Classifying compiler diagnostics (`file:line:col: error:`), `panicked at`, `sudo:`, `E: `, and `dpkg: error` ahead of wrapper lines (`subprocess.CalledProcessError`, `Traceback`) surfaces `./gate.bpf.c:705:23: error: defined with too many args` immediately while preserving `sudo: a password is required` as `lines[0]`, and `install-hearthav.sh`'s `fail()` renders failures inside the active TUI callout panel.
  - *$H_0$:* Wrapper lines mask compiler diagnostics, `sudo:` regression fails, or post-TUI `fail()` bypasses the styled callout screen.
- **`H5` (Zero-Regression Durability Gate):** Adding static+dynamic `test_bpf_portability.py` and Luna callout/error tests yields `100%` pass across all test suites and `gen_docs.py --check` exit `0` with `installer_tui.py <= 2,000` LOC.
  - *$H_0$:* Any regression, doc drift, import cycle, or size budget breach occurs.
