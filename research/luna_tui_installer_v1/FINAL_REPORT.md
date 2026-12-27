# LunaTUI v1 (Session 15) — Final Scientific Research Report

- **Branch:** `research/luna-tui-installer-v1` (branched from untouched `main` at `3feecd63f6400bcc1f3838ad80f6f86a6cd3886f`)
- **Date:** December 27, 2026
- **Status:** **COMPLETE** (branch candidate — `main` untouched)
- **Proposal Implemented:** [`../proposals/luna_tui_installer_v1/SCIENTIFIC_REPORT_AND_PROPOSALS.md`](../proposals/luna_tui_installer_v1/SCIENTIFIC_REPORT_AND_PROPOSALS.md)
- **Formal Paper:** [`../papers/2026-12-27_HEARTHAV_LUNATUI_V1_DYNAMIC_WINDOWED_INSTALLER_PAPER.md`](../papers/2026-12-27_HEARTHAV_LUNATUI_V1_DYNAMIC_WINDOWED_INSTALLER_PAPER.md)

---

## 1. Executive Summary

`LunaTUI v1` upgrades HearthAV's source installer from a fixed-width text slab printed into terminal scrollback into a **zero-dependency, pure-stdlib Python retained-mode windowed Luna XP terminal compositor** — delivering cohesive first-run desktop aesthetics, instant `SIGWINCH` reflow, battery-optimal mouse/keyboard interaction, and strict security isolation across all 5 terminal rendering tiers (`T4 → T0`), **without relaxing `install-hearthav.sh`'s `#!/bin/bash -p` / `env -i` P0 quarantine**.

Measured inside HearthAV's ephemeral, air-gapped Linux 6.8 KVM VM lab (`vm_runner.py`, Landlock ABI v4, `-nic none`, unprivileged `uid=1000`), across an 89-item SHA-256-deduplicated corpus (`534afc44fd5aae5aff3e0b58303249f3a8525a5e755b56cbbc033904593421a5`):

| Metric | `C0_BASELINE` (KVM) | `C1_LUNA_V1` (KVM) | `C2_HARDENED` (KVM) | `M6_FINAL` (KVM) | Target |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Composite Score** | **15.90%** | 100.00% | 100.00% | **100.00%** | `>= 98.0%` |
| `PROBE` (`H1`) | 0.00% | 100.00% | 100.00% | **100.00%** | `100.0%` |
| `DIFF` (`H2`) | 0.00% | 100.00% | 100.00% | **100.00%** | `100.0%` |
| `AESTH` (`H3`) | 0.00% | 100.00% | 100.00% | **100.00%** | `100.0%` |
| `REFLOW` (`H4`) | 0.00% | 100.00% | 100.00% | **100.00%** | `100.0%` |
| `POWER` (`H5`) | 33.33% | 100.00% | 100.00% | **100.00%** | `100.0%` |
| `INTERACT` (`H5`) | 33.33% | 100.00% | 100.00% | **100.00%** | `100.0%` |
| `COMPAT` (`H6`) | 15.38% | 100.00% | 100.00% | **100.00%** | `100.0%` |
| `SEC_ZREG` (`H6`) | 66.67% | 100.00% | 100.00% | **100.00%** | `100.0%` |
| **Raw: `probe_p99_ms`** | — | 0.242 ms | 0.427 ms | **1.086 ms** | `<= 20 ms` |
| **Raw: `diff_byte_ratio`** | 1.00× | 19.31× | 19.31× | **19.31×** | `>= 5.0×` |
| **Raw: `bliss_median_ms` (`120×36`)** | — | 0.775 ms | 0.800 ms | **0.782 ms** | `<= 1.2 ms` |
| **Raw: `min_wcag_contrast`** | — | 5.86:1 | 5.86:1 | **5.86:1** | `>= 5.05:1` |
| **Raw: `reflow_p99_ms` (`cmd_run`)** | 1,500.0 ms | 5.488 ms | 6.193 ms | **5.406 ms** (`277.5×`) | `<= 16 ms` |
| **Raw: `idle_wakes_hr`** | 0 | 0 | 0 | **0** | `0` |
| **Raw: `dc_hover_wakes` / 1,000** | 1,000 | 0 | 0 | **0** | `0` |

![KPI Progression](reports/fig1_kpi_progression.png)
![Differential Bytes and Reflow Latency](reports/fig2_bytes_and_reflow_pareto.png)
![WCAG Contrast and Tiers](reports/fig3_wcag_contrast_and_tiers.png)
![Red-Team Convergence](reports/fig4_redteam_convergence.png)

---

## 2. Hypothesis Ledger & Revertibility Map (`H1`–`H7`)

| ID | Status | Commit / Merge | Revert Command | Summary Evidence |
| :--- | :---: | :--- | :--- | :--- |
| **`H1`** | `ACCEPTED` *(post-`H7`)* | `ca72598` / `b2ed7dc` | `git revert -m 1 b2ed7dc` | `installer_tui_term.py` (stdlib-only, bundled cleanly in `HearthAV-Setup.run`); `DA1`-sentinel probe `p99=1.086 ms`, `0` leaked bytes, single-pass ECMA-48 nested-string parser (`RC2-01`), `tmux`/`screen` priority (`RC-05`), `0600` `O_NOFOLLOW` `dir_fd` cache (`RC-10`). |
| **`H2`** | `ACCEPTED` *(post-`H7`)* | `dcad25c` / `41ccb17` | `git revert -m 1 41ccb17` | `installer_tui_compositor.py` (`754` LOC); wide-char-safe `CellGrid`, `19.31×` mean diff reduction (`21.41×` at `120×36`), `DEC ?2026h..l` framing, `1 os.write()`/frame, `modal_scrim` hit-blocking (`RC-11`), LIFO `TerminalLifecycle`. |
| **`H3`** | `ACCEPTED` *(post-`H7`)* | `5c662d0` / `b2ed7dc` | `git revert -m 1 b2ed7dc` | `installer_tui_luna.py` (`505` LOC); exact `desktop_themes.py` `LUNA` token parity, **`5.86:1` min WCAG** (22 pairs; active rendered cells `>= 5.13:1`; `0` low-contrast ASCII cells), zero green on danger/recovery, cold Bliss `120×36` median **`0.782 ms`**, `encode_sixel_image` bounds (`RC2-04`). |
| **`H4`** | `ACCEPTED` | `aa80c91` / `41ccb17` + `b505aef` | `git revert -m 1 41ccb17` | 5-breakpoint `fit_page()`, `25/25` viewports (`15×2..240×80`), `SigwinchWakeup.fd` wired into `cmd_run()` with `16 ms` burst coalescing (`1,500 ms → 5.406 ms`, `277.5×`), strict `_RESIZE_EMULATORS` allowlist & `(240,80)` clamp (`RC-04`). |
| **`H5`** | `ACCEPTED` *(post-`H7`)* | `aa80c91` / `41ccb17` | `git revert -m 1 41ccb17` | SGR `1006` + `?1002h` default on DC (`0` hover wakes/1,000 sweeps, `0` idle wakes/hr incl. `0 Hz` `_luna_confirm_modal`), full drag/resize/`[□]`/`[×]`/scroll, O(1) ECMA-48 string state machine (`RC-03`), strict SGR coord/button validation (`RC-12`, `RC2-03`), `P1+` typed challenge preserved. |
| **`H6`** | `ACCEPTED` *(post-`H7`)* | `0a45232` / `b505aef` | `git revert -m 1 b505aef` | `install-hearthav.sh` `#!/bin/bash -p` + `env -i` untouched; `--theme xp|classic` + `--auto-size-terminal`; `tui_sock_call` JSON parser (`RC-09`); `TERM=linux` 100% pure 7-bit ASCII; `gen_docs.py --check` exit `0`. |
| **`H7`** | `ACCEPTED` | `a9d860d` / `cb372ed` + RC2 fixes | `git revert -m 1 cb372ed` | Extracted `installer_tui_session.py` (`352` LOC; `installer_tui.py` down to `1,810` LOC), closed `RC-01..RC-12` + `RC2-01..RC2-06` (drip slowloris `2.0 s` total deadline, strict RFC-8259 JSON rejecting `NaN`/`Infinity`, `umask(0o177)` atomic `bind()`, single-pass ECMA-48 probe parser, ASCII medallion/scrollbar/chevron WCAG fixes). |

---

## 3. Two-Round Independent Read-Team Trail (Laws 4 & 5)

| Round | Branch / Audit | Disjoint Probes | Overlap (Corpus / R1) | Result | Key Findings & Closure |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **R1 (Law 4)** | `research/lt1/redteam` (`f415d2c`) | 48 | `0 / —` | `33/48` (`REVISE`) | Uncovered **`RC-01..RC-12`**: 3 `HIGH` (slowloris drip, uncaught session exceptions, `InputDecoder` double-ESC/DCS/OSC leaks), 4 `MEDIUM` (`OuterWindowSizer` denylist, `tmux 3.4 (kitty)` spoof, DA1 inside DCS, 3 un-audited WCAG pairs), 5 `LOW`. All closed in `H7` (`cb372ed`). |
| **R2 (Law 5)** | `research/lt1/redteam-r2` (`56a22d8`) | 24 *(brand-new gen)* | `0 / 0` | `18/24` → **23/24 runtime closed (`low_cells=0`)** | Verified all 3 R1 failures were spec/harness notes (`umask` moved to `installer_tui_session.py`, `\x1b\x1b[A`→`[Esc, Up]`, `\x1b[<abc` ECMA-48 terminator). Uncovered **`RC2-01..RC2-06`**: nested Kitty/XTVERSION inside OSC/DCS/APC, `NaN`/`Infinity` JSON floats, SGR `Cb=999/996`, Sixel `0×0`, `T3` ASCII `#` medallion/scrollbar/chevron contrast, `suspend_tty` `banner` type. All 6 closed & re-verified in KVM VM (`low_cells=0`; the 1 harness assertion checks removed `console_muted`/`edge` & `hover_gold`/`paper` static tokens). |

**Total unique verified items:** `89` (corpus) + `48` (R1) + `24` (R2) = **`161` unique items with `0` SHA-256 overlap**.

---

## 4. Honest Scope & Environmental Limits

1. **Synthetic PTY Probing vs. Real GUI Emulators:** The 14-terminal probe matrix runs against deterministic fake-PTY byte sequences and Linux 6.8 KVM PTYs; field behavior on live GPU terminals (Ghostty, Kitty, WezTerm, Foot, Ptyxis, Konsole) and Wayland compositors (Mutter, KWin, COSMIC, Sway, Hyprland) should receive interactive smoke testing prior to merging into `main`.
2. **Outer Window Resizing (`CSI 8 t`):** Wayland `xdg-shell`, tiling WMs, `tmux`, GNU Screen, Debian `XTerm` (`allowWindowOps: false`), and standard VTE configurations intentionally prohibit client-initiated outer window resizing. Layer 3 (`OuterWindowSizer`) stays off by default (`--auto-size-terminal`) and strictly allowlisted.
3. **Human Participant Validation:** Aesthetic and trust claims draw on peer-reviewed HCI/usable-security literature (`Tractinsky et al. 2000`, `Lindgaard et al. 2006`, `Tuch et al. 2012`, `Vance et al. 2019`, `Bravo-Lillo et al. 2013`). Controlled human participant studies with HearthAV users remain open future work (mirroring `research/personalization/STUDY_PROTOCOL.md`).
4. **Sixel & Kitty Graphics (`T4`):** Encoders (`encode_kitty_image`, `encode_sixel_image`) are bounded, tested, and ready for static non-overlapping medallions; full live raster Bliss wallpaper upload requires explicit local terminal confirmation and is not enabled inside `tmux` without passthrough.
