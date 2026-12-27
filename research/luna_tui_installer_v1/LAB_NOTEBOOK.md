# LunaTUI v1 (Session 15) — Auto-Rendered Lab Notebook

- **Status:** `COMPLETE`
- **Phase:** COMPLETE · M6_FINAL 100.0% KVM, RC-01..12 & RC2-01..06 Closed
- **VM Runs:** 4
- **Updated:** 2026-12-27 23:24:05 UTC

## KPIs

| Metric | Baseline (`C0`) | Current | Target |
| :--- | ---: | ---: | ---: |
| Composite | 15.90% | 100.00% | 98% |
| PROBE (H1) | 0.00% | 100.00% | 100% |
| DIFF (H2) | 0.00% | 100.00% | 100% |
| AESTH (H3) | 0.00% | 100.00% | 100% |
| REFLOW (H4) | 0.00% | 100.00% | 100% |
| POWER (H5) | 33.33% | 100.00% | 100% |
| INTERACT (H5) | 33.33% | 100.00% | 100% |
| COMPAT (H6) | 15.38% | 100.00% | 100% |
| SEC_ZREG (H6) | 66.67% | 100.00% | 100% |

## Hypotheses

### `H1` [ACCEPTED] — Env-Quarantine-Proof DA1-Sentinel In-Band Probing
- **Cycle:** Phase 1 · Stream A | **Branch:** `research/lt1/stream-a`
- **Null ($H_0$):** Probe hangs, misidentifies terminals/tmux, violates 4,096 B cap, or leaks bytes into menu input.
- **Evidence:** RT1 uncovered RC-04/05/06/10 (tmux 3.4(kitty) spoof, DA1 inside DCS, cache symlink parent/allowlist)

### `H2` [ACCEPTED] — Retained-Mode Cell-Diff Compositor & DEC Mode 2026 Framing
- **Cycle:** Phase 2 · Stream B | **Branch:** `research/lt1/stream-b`
- **Null ($H_0$):** Differential emission fails to achieve >=5x byte reduction, corrupts CJK wide chars, or emits >1 os.write() per frame.
- **Evidence:** RT1 uncovered RC-11 (_paint_modal scrim hit blocking & 20x6 modal_cancel)

### `H3` [ACCEPTED] — Analytical Bliss Meadow, SrcOver Shadows, Bayer T2 Dithering & Luna Contrast
- **Cycle:** Phase 1 · Stream A | **Branch:** `research/lt1/stream-a`
- **Null ($H_0$):** Contrast falls below 5.05:1, safety semantics leak Luna green onto warning/destructive controls, or Bliss regen exceeds 1.2 ms median.
- **Evidence:** RT1 uncovered RC-07 (footer_spec 3.98:1, caption_min/max_bg 4.60:1, danger_btn_hi 4.96:1)

### `H4` [ACCEPTED] — Three-Layer Dynamic Windowing & Instant cmd_run() SIGWINCH Reflow
- **Cycle:** Phase 3 · Stream B & C | **Branch:** `research/lt1/stream-b`
- **Null ($H_0$):** Resize still stalls under DC draw_interval=1.5s, causes idle timer wakeups, or overflows cells across 15x2..240x80.
- **Evidence:** KVM C1: REFLOW 100%, cmd_run SIGWINCH p99=5.488 ms (273.3x vs 1500 ms), 25/25 viewports

### `H5` [ACCEPTED] — Zero-Motion-Wakeup Battery Mouse (?1002h) & Full Keyboard/Mouse Interaction
- **Cycle:** Phase 3 · Stream B & C | **Branch:** `research/lt1/stream-b`
- **Null ($H_0$):** Non-clicked mouse sweeps wake the process on DC, drag/resize/scroll fail, or mouse clicks bypass armed P1+ typed challenges.
- **Evidence:** RT1 uncovered RC-03/12 (InputDecoder double-ESC/DCS/OSC keystroke leak, SGR 0;0 clamp)

### `H6` [ACCEPTED] — Persistent SO_PEERCRED Session, T4-T0 Parity & Zero Security/Test Regression
- **Cycle:** Phase 4 · Stream C | **Branch:** `research/lt1/stream-c`
- **Null ($H_0$):** Any session security flaw, TERM=linux VGA drop risk, Trojan Source leak, import cycle, size-budget breach, or existing test regression occurs.
- **Evidence:** RT1 uncovered RC-01/02/08/09 (session slowloris, uncaught exceptions, bind umask, tui_sock_call JSON)

### `H7` [ACCEPTED] — Root-Cause Closure of RC-01..RC-12 + Modular Session Extraction
- **Cycle:** Phase 5 · Blue-Team Hardening | **Branch:** `—`
- **Null ($H_0$):** Any RC-01..RC-12 probe fails, installer_tui.py exceeds 2000 LOC, or any existing test regresses
- **Evidence:** Closed RC-01..RC-12 + extracted installer_tui_session.py (343 LOC; installer_tui.py down to 1,810 LOC); 81/81 tests OK; awaiting RT2 Law 5 KVM audit

## Benchmark Cycles

### `C0_BASELINE` ({'python_version': '3.12.3', 'platform': 'Linux-6.8.0-163-generic-x86_64-with-glibc2.39', 'cwd': '/workspace', 'term': 'dumb', 'has_probe': False, 'has_luna': False, 'has_compositor': False, 'has_wm': False, 'has_cmd_run_sigwinch': False, 'has_session': False})
Unmodified HearthAV installer baseline inside air-gapped Linux 6.8 KVM VM (89-item corpus)
```json
{
  "composite_pct": 15.9,
  "probe_pct": 0.0,
  "diff_pct": 0.0,
  "aesth_pct": 0.0,
  "reflow_pct": 0.0,
  "power_pct": 33.33,
  "interact_pct": 33.33,
  "compat_pct": 15.38,
  "sec_zreg_pct": 66.67,
  "probe_p99_ms": null,
  "diff_byte_ratio": 1.0,
  "bliss_median_ms": null,
  "min_wcag_contrast": null,
  "reflow_p99_ms": 1500.0,
  "idle_wakes_hr": 0,
  "dc_hover_wakes": 1000
}
```

### `C1_LUNA_V1` ({'python_version': '3.12.3', 'platform': 'Linux-6.8.0-163-generic-x86_64-with-glibc2.39', 'cwd': '/workspace', 'term': 'dumb', 'has_probe': True, 'has_luna': True, 'has_compositor': True, 'has_wm': True, 'has_cmd_run_sigwinch': True, 'has_session': True})
Full LunaTUI v1 (Streams A+B+C) inside air-gapped Linux 6.8 KVM VM (pre-Red-Team)
```json
{
  "composite_pct": 100.0,
  "probe_pct": 100.0,
  "diff_pct": 100.0,
  "aesth_pct": 100.0,
  "reflow_pct": 100.0,
  "power_pct": 100.0,
  "interact_pct": 100.0,
  "compat_pct": 100.0,
  "sec_zreg_pct": 100.0,
  "probe_p99_ms": 0.242,
  "diff_byte_ratio": 19.31,
  "bliss_median_ms": 0.775,
  "min_wcag_contrast": 5.86,
  "reflow_p99_ms": 5.488,
  "idle_wakes_hr": 0,
  "dc_hover_wakes": 0
}
```

### `C2_HARDENED` ({'python_version': '3.12.3', 'platform': 'Linux-6.8.0-163-generic-x86_64-with-glibc2.39', 'cwd': '/workspace', 'term': 'dumb', 'has_probe': True, 'has_luna': True, 'has_compositor': True, 'has_wm': True, 'has_cmd_run_sigwinch': True, 'has_session': True})
Post-Blue-Team H7 (RC-01..12 closed + installer_tui_session.py extracted) inside Linux 6.8 KVM VM
```json
{
  "composite_pct": 100.0,
  "probe_pct": 100.0,
  "diff_pct": 100.0,
  "aesth_pct": 100.0,
  "reflow_pct": 100.0,
  "power_pct": 100.0,
  "interact_pct": 100.0,
  "compat_pct": 100.0,
  "sec_zreg_pct": 100.0,
  "probe_p99_ms": 0.427,
  "diff_byte_ratio": 19.31,
  "bliss_median_ms": 0.8,
  "min_wcag_contrast": 5.86,
  "reflow_p99_ms": 6.193,
  "idle_wakes_hr": 0,
  "dc_hover_wakes": 0
}
```

### `M6_FINAL` ({'python_version': '3.12.3', 'platform': 'Linux-6.8.0-163-generic-x86_64-with-glibc2.39', 'cwd': '/workspace', 'term': 'dumb', 'has_probe': True, 'has_luna': True, 'has_compositor': True, 'has_wm': True, 'has_cmd_run_sigwinch': True, 'has_session': True})
Final post-RT2 hardened LunaTUI v1 (RC-01..12 + RC2-01..06 closed) inside air-gapped Linux 6.8 KVM VM
```json
{
  "composite_pct": 100.0,
  "probe_pct": 100.0,
  "diff_pct": 100.0,
  "aesth_pct": 100.0,
  "reflow_pct": 100.0,
  "power_pct": 100.0,
  "interact_pct": 100.0,
  "compat_pct": 100.0,
  "sec_zreg_pct": 100.0,
  "probe_p99_ms": 1.086,
  "diff_byte_ratio": 19.31,
  "bliss_median_ms": 0.782,
  "min_wcag_contrast": 5.86,
  "reflow_p99_ms": 5.406,
  "idle_wakes_hr": 0,
  "dc_hover_wakes": 0
}
```
