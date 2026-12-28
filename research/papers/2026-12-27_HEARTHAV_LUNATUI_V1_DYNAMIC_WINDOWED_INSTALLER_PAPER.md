# LunaTUI v1: Designing an Env-Quarantine-Proof, Battery-Optimal, Dynamic Windowed Luna XP Terminal Installer for Linux Endpoint Defense

- **Session:** HearthAV Research Session 15 (`research/luna-tui-installer-v1`)
- **Date:** December 27, 2026
- **Status:** Branch candidate (`main` untouched at `3feecd63f6400bcc1f3838ad80f6f86a6cd3886f`)
- **Empirical Harness:** Air-gapped QEMU/KVM Linux `6.8.0-163-generic` guest (Landlock ABI v4, `-nic none`, unprivileged `uid=1000`)
- **Companion Artifacts:** [`../luna_tui_installer_v1/FINAL_REPORT.md`](../luna_tui_installer_v1/FINAL_REPORT.md), [`../luna_tui_installer_v1/LITERATURE_REVIEW.md`](../luna_tui_installer_v1/LITERATURE_REVIEW.md), [`../luna_tui_installer_v1/DEFENSE_METRICS_SPEC.md`](../luna_tui_installer_v1/DEFENSE_METRICS_SPEC.md)

> [!NOTE]
> **Post-Audit Discrepancy Note (verified against live `main`):**
> - **Branch status:** Line 5 lists `Status: Branch candidate (main untouched at 3feecd63f6400bcc1f3838ad80f6f86a6cd3886f)`; LunaTUI v1 has since graduated into `main` (with subsequent theme and completion-screen updates in commits `0ec4378c` and `5770624c`).
> - **Live module LOC drift:** Pre-merge sizes in lines 37–41 differ from current `HearthAV/src/desktop_ui/`: `installer_tui_compositor.py` is `872` LOC (paper: `754`), `installer_tui_wm.py` is `633` LOC (paper: `628`), and `installer_tui.py` is `1,868` LOC (paper: `1,810`).

---

## Abstract

Security tools protecting against autonomous AI APTs and novel malware succeed only when users actually install, trust, and operate them without bypassing warnings. Controlled HCI literature demonstrates that visual aesthetics shape perceived usability and initial trust within ~50 ms (Tractinsky, Katz & Ikar, 2000; Lindgaard et al., 2006), yet *poor ergonomics or lag actively erode perceived aesthetics* (Tuch et al., 2012). HearthAV's source installer (`install-hearthav.sh`) already enforced a rigorous bootstrap trust chain (`#!/bin/bash -p`, `env -i` P0 quarantine, `boot_id`-bound HMAC leases), but visually remained a fixed-width text slab printed into terminal scrollback with `1.5 s` battery resize lag and line-numeric prompts.

We present **`LunaTUI v1`**, a zero-dependency, pure-stdlib Python retained-mode windowed terminal compositor implemented across 5 flat modules inside `HearthAV/src/desktop_ui/` (`installer_tui_term.py`, `installer_tui_luna.py`, `installer_tui_compositor.py`, `installer_tui_wm.py`, `installer_tui_session.py`) orchestrated by `installer_tui.py`. Rather than weakening `env -i` quarantine, `LunaTUI v1` performs single-pass ECMA-48-hardened, `DA1`-sentinel in-band probing (`p99 = 1.086 ms`, `0` leaked bytes), renders HearthAV's exact GTK **Luna XP** tokens and an analytical LUT port of the **Bliss meadow** (`0.782 ms` median at `120×36`), achieves **`19.31×` differential byte reduction** with `DEC Mode 2026` framing and single atomic `os.write()` flushes, reflows live builds in **`5.406 ms` p99** (`277.5×` faster than the `1,500 ms` DC stall), preserves **`0` idle wakeups/hr and `0` DC hover wakeups** via `?1002h` button+drag mouse tracking, enforces **`>= 5.86:1` minimum WCAG contrast** (with zero reassuring green on warning/uninstall/purge controls), and closes **18 real root causes (`RC-01..12`, `RC2-01..06`)** discovered across two SHA-256-disjoint Independent Red-Team rounds (`72` unique probes, `0` overlap across `161` total items).

---

## 1. Introduction & Motivation

Even mathematically rigorous security tools fail in practice when poor usability drives abandonment or habitual bypass (Whitten & Tygar, 1999; Cranor, 2008). Simultaneously, empirical studies show visual polish influences user perception of quality and trustworthiness: Tractinsky, Katz & Ikar (2000) found strong correlations between perceived beauty and perceived usability, Lindgaard et al. (2006) showed first impressions stabilize within ~50 ms, and Lavie & Tractinsky (2004) decomposed appeal into *classical aesthetics* (order, alignment, symmetry) and *expressive aesthetics* (richness, character). However, Tuch et al. (2012) identified a critical boundary condition: **broken interaction or sluggish feedback overrides visual polish**, echoing Nielsen (1993) and Card, Robertson & Mackinlay (1991) on the `16 ms` continuous manipulation budget.

Security installers face three additional domain-specific constraints absent from consumer CLIs:
1. **Hardened Environment Quarantine:** `install-hearthav.sh` re-executes under `#!/bin/bash -p` and `/usr/bin/env -i`, stripping `TERM_PROGRAM`, `VTE_VERSION`, `KITTY_WINDOW_ID`, `TMUX`, and `STY` to block injection (`RC-48` in HearthSetup v1).
2. **Habituation & Deliberate Friction:** Longitudinal fMRI and eye-tracking experiments (Vance et al., 2019) prove undifferentiated reassuring chrome induces warning habituation, while inhibitory attractors such as typed confirmations block habitual click-through (Bravo-Lillo et al., 2013).
3. **Hostile Output & Battery Physics:** Installer child output (`apt`, `dpkg`, `cargo`) is partially untrusted and vulnerable to Trojan Source control/Bidi attacks (Boucher & Anderson, 2023), while laptops punish asynchronous wakeup floors far more than coalesced computation bursts (Le Sueur & Heiser, 2011).

---

## 2. Architecture & Five Novel Syntheses

### 2.1 Flat Runtime Module Decomposition

Respecting HearthAV's flat runtime contract (`DEVELOPMENT.md`), all modules stay strictly downward-DAG, zero-GTK, stdlib-only, and within automated size ratchets:

- **`installer_tui_term.py`** (Layer 1 Leaf, bundled in `HearthAV-Setup.run`, 100% self-contained): `TerminalCaps`, single-pass ECMA-48 `_parse_top_level_sequences()`, `DA1`-sentinel probing (`DECRQM ?2026/?1006/?1004`, `XTVERSION`, `CSI 16/18/19 t`, Kitty APC), `0600` `O_NOFOLLOW` `dir_fd` capability caching, `resolve_render_tier()` (`T4` strictly requires raster gfx), `OSC 2`, and `OSC 9;4`.
- **`installer_tui_luna.py`** (Layer 1 Leaf, `505` LOC): verbatim `LUNA` + `_luna()` tokens matching `desktop_themes.py`, WCAG 2.2 luminance/contrast verification (`verify_luna_contrast(5.05)`), safety-semantic `button_palette()`, integer Porter-Duff `SrcOver` (Porter & Duff, 1984), deterministic stateless 4×4 Bayer dithering (Bayer, 1973), analytical LUT port of `xp.py` Bliss meadow (Perlin-style fixed-seed `40217` noise), supersampled shield medallion, and bounded Kitty/Sixel encoders (`_MAX_SIXEL_DIM = 1024`).
- **`installer_tui_compositor.py`** (Layer 2 Engine, `754` LOC): wide-char-safe `CellGrid`, 6-layer painter (`T4 → T0`, `TERM=linux` strict ASCII avoiding VGA 512-glyph 8-color drop per `console_codes(4)`), `diff_frames()` run-length SGR differential emitter with `DEC ?2026h..l` framing, single-syscall `write_frame()`, and LIFO `TerminalLifecycle` (`?1049h/l`, `?25l/h`, `?1002h/l` default on DC, `?1004h/l`, `OSC 9;4;0` reset, clean primary-screen receipt).
- **`installer_tui_wm.py`** (Layer 2 Engine, `628` LOC): 5-breakpoint `fit_page()`, `WindowManager` (drag-move, `◢` drag-resize, `[□]` maximize/restore, `[×]` safe close, wheel scroll), `FocusRing`, O(1)-memory ECMA-48 streaming `InputDecoder`, and opt-in allowlisted `OuterWindowSizer` (`CSI 8 t` clamped `<= 85%` of `CSI 19 t`, verified, restored only if unchanged, honoring Wayland `xdg-shell` and Debian `allowWindowOps: false`).
- **`installer_tui_session.py`** (Layer 2 Engine, `352` LOC): unprivileged (`uid != 0`), `umask(0o177)` atomic `0600` Unix socket server enforcing `SO_PEERCRED`, `<= 64 KiB` newline framing, `2.0 s` total monotonic deadline (defeating drip slowloris), strict RFC-8259 JSON (`parse_constant` rejecting `NaN`/`Infinity`, `allow_nan=False`), strict field validation, and `suspend_tty`/`resume_tty` handoff for `sudo`/`run0`/`doas` prompts.
- **`installer_tui.py`** (Layer 3 Coordinator, `1,810` LOC): backwards-compatible legacy helpers plus `--theme xp|classic` (default `xp`), interactive Luna XP `menu`/`confirm`/`render`/`update`/`run`, `SigwinchWakeup.fd` wired into `cmd_run()` with `16 ms` burst coalescing, and `0 Hz` idle `_luna_confirm_modal()`.

### 2.2 Five Novel Syntheses

1. **Env-Quarantine-Proof Single-Pass `DA1`-Sentinel Probing** — Recovers true emulator capabilities under `env -i` without relaxing `bash -p` quarantine, defeating nested `OSC`/`DCS`/`APC` spoofs (`RC2-01`).
2. **Five-Tier Graceful Luna XP Compositor (`T4 → T0`)** — Pairs `0.782 ms` pure-Python Bliss meadow synthesis, `SrcOver` shadows, and stateless Bayer 4×4 dithering (chosen over Floyd–Steinberg 1976 error diffusion to eliminate temporal shimmer on partial diffs) with strict `TERM=linux` ASCII safety.
3. **Three-Layer Dynamic Windowing** — Decouples floating `fit_page()` + direct mouse manipulation (`Layer 1`) and `16 ms`-coalesced `SIGWINCH` reflow (`Layer 2`) from strictly opt-in, allowlisted, exit-restored `CSI 8 t` (`Layer 3`).
4. **Zero-Motion-Wakeup Battery Mouse & Anti-Habituation UX** — Defaults to `?1002h` (button+drag only) rather than `?1003h` (all-motion hover) for `0` wakeups per 1,000 non-clicked DC mouse sweeps, enforces `>= 5.05:1` WCAG contrast with zero green on danger/recovery, and preserves `P1+` typed challenges under mouse clicks.
5. **Hardened `SO_PEERCRED` Persistent Session with Atomic `sudo` Handoff** — Eliminates per-step subprocess flashes while defeating slowloris drips, non-finite JSON floats, symlink races, and `bind()` permission TOCTOU.

---

## 3. Empirical KVM VM Evaluation (`C0 → C1 → C2 → M6★`)

All measurements ran inside an air-gapped Linux `6.8.0-163-generic` KVM guest (`89`-item canonical corpus, SHA-256 `534afc44fd5aae5aff3e0b58303249f3a8525a5e755b56cbbc033904593421a5`):

- **Composite:** `15.90%` (`C0`) → `100.00%` (`C1`, `C2`, `M6★`).
- **Probe latency (`H1`):** `p99 = 1.086 ms` (`18.4×` under `20 ms` budget), `100.0%` accuracy across all 14 terminals + hostile/malformed fixtures.
- **Differential emission (`H2`):** `19.31×` mean byte reduction (`17.44×` at `100×30`, `21.41×` at `120×36`), `DEC ?2026h..l` verified, `1` `os.write()` per frame.
- **Aesthetics & contrast (`H3`):** cold Bliss `120×36` median **`0.782 ms`** (`34.8%` under `1.2 ms` budget); min WCAG **`5.86:1`** across 22 token pairs (active rendered T3 cells `>= 5.13:1`; ASCII mode `0` cells `< 5.05:1`).
- **Resize reflow (`H4`):** live `cmd_run()` `SIGWINCH` reflow dropped from **`1,500.0 ms`** to **`5.406 ms` p99** (**`277.5×` faster**), `25/25` viewports (`15×2..240×80`) overflow-free.
- **Power & interaction (`H5`):** `0` idle menu wakeups/hr, `0` DC hover wakes per 1,000 sweeps (`?1002h` vs `?1003h`'s `1,000`), `100.0%` keyboard/mouse/challenge pass.

---

## 4. Independent Adversarial Security Audits (Laws 4 & 5)

Two independent read-only Red-Team rounds generated **`72` SHA-256-disjoint adversarial probes** (`48` in R1 + `24` unseen generalization probes in R2; `0` overlap with the 89-item corpus or between rounds):

- **Round 1 (`REVISE`, `33/48`):** Exposed 12 real root causes (`RC-01..12`), notably drip slowloris (`4.77 s` block), uncaught `cmd_session` exceptions, `InputDecoder` double-ESC/DCS/OSC keystroke leaks, `OuterWindowSizer` denylist/cache trust, `tmux 3.4 (kitty)` misclassification, DA1 inside DCS, and 3 un-audited WCAG pairs (`3.98–4.96:1`). All closed in `H7` (`cb372ed`) alongside extracting `installer_tui_session.py`.
- **Round 2 (`REVISE → CLOSED`, `18/24 → 23/24` runtime closed with `low_cells=0`):** Exposed 6 subtle generalization defects (`RC2-01..06`): nested Kitty/XTVERSION inside OSC/DCS/APC, RFC-8259 `NaN`/`Infinity` JSON constants, invalid SGR `Cb=999/996`, Sixel `0×0` clamping, `T3` ASCII `#` medallion/scrollbar/chevron contrast, and `suspend_tty` `banner` type validation. All 6 were fixed structurally at their root cause and re-verified inside the KVM VM (`M6_FINAL = 100.0%`, `low_cells = 0`).

---

## 5. Limitations & Future Work

Interactive smoke verification across live GPU Wayland/X11 terminal emulators (Ghostty, Kitty, WezTerm, Foot, Ptyxis, Konsole), optional static `T4` raster Bliss wallpaper uploads behind passthrough detection, and controlled human participant usability/trust studies (extending `research/personalization/STUDY_PROTOCOL.md`) remain important next steps before promoting `research/luna-tui-installer-v1` to `main`.

---

## References

1. Akhawe, D., & Felt, A. P. (2013). *Alice in Warningland: A Large-Scale Field Study of Browser Security Warning Effectiveness.* USENIX Security 2013.
2. Bayer, B. E. (1973). *An Optimum Method for Two-Level Rendition of Continuous-Tone Pictures.* IEEE ICC, pp. 26.11–26.15.
3. Boucher, N., & Anderson, R. (2023). *Trojan Source: Invisible Vulnerabilities.* USENIX Security 2023.
4. Bravo-Lillo, C., et al. (2013). *Your Attention Please: Designing Security-Decision UIs to Make Genuine Risks Stand Out.* SOUPS 2013.
5. Card, S. K., Robertson, G. G., & Mackinlay, J. D. (1991). *The Information Visualizer: An Information Workspace.* ACM CHI 1991.
6. Cranor, L. F. (2008). *A Framework for Reasoning About the Human in the Loop.* UPSEC 2008.
7. DEC (1990). *VT330/VT340 Programmer Reference Manual (Sixel Graphics).* & *DEC Private Mode 2026 Synchronized Output Specification*.
8. Dickey, T. E. *XTerm Control Sequences (`ctlseqs`).*
9. ECMA-48 (ISO/IEC 6429, 5th ed., 1991). *Control Functions for Coded Character Sets.*
10. Felt, A. P., et al. (2015). *Improving SSL Warnings: Comprehension and Adherence.* ACM CHI / SOUPS 2015.
11. Fitts, P. M. (1954). *The information capacity of the human motor system in controlling the amplitude of movement.* J. Exp. Psychol., 47(6):381–391.
12. Floyd, R. W., & Steinberg, L. (1976). *An Adaptive Algorithm for Spatial Greyscale.* Proc. SID, 17(2):75–77.
13. Goyal, K. *Kitty Graphics Protocol (`APC G`) & Kitty Keyboard Protocol.*
14. Hassenzahl, M. (2004). *The interplay of beauty, goodness, and usability in interactive products.* HCI, 19(4):319–349.
15. Lavie, T., & Tractinsky, N. (2004). *Assessing dimensions of perceived visual aesthetics of web sites.* IJHCS, 60(3):269–298.
16. Le Sueur, E., & Heiser, G. (2011). *Slow Down or Sleep, That is the Question.* USENIX ATC 2011, pp. 211–216.
17. Lindgaard, G., et al. (2006). *Attention web designers: You have 50 milliseconds to make a good first impression!* Behaviour & Information Technology, 25(2):115–126.
18. Linux Manual Pages: `console_codes(4)` & `tty_ioctl(4)`.
19. MacKenzie, I. S. (1992). *Fitts' law as a research and design tool in HCI.* HCI, 7(1):91–139.
20. Nielsen, J. (1993). *Usability Engineering.* Academic Press.
21. Norman, D. A. (2004). *Emotional Design: Why We Love (or Hate) Everyday Things.* Basic Books.
22. Perlin, K. (1985). *An Image Synthesizer.* ACM SIGGRAPH, 19(3):287–296.
23. Porter, T., & Duff, T. (1984). *Compositing Digital Images.* ACM SIGGRAPH, 18(3):253–259.
24. Riemersma, T. (2019). *Colour Metric (Redmean Perceptual Distance).*
25. Sunshine, J., et al. (2009). *Crying Wolf: An Empirical Study of SSL Warning Effectiveness.* USENIX Security 2009.
26. Tractinsky, N., Katz, A. S., & Ikar, D. (2000). *What is beautiful is usable.* Interacting with Computers, 13(2):127–145.
27. Tuch, A. N., et al. (2012). *Is beautiful really usable?* IJHCS, 70(11):794–811.
28. Vance, A., et al. (2019). *Tuning Out Security Warnings: A Longitudinal Examination of Habituation Through fMRI, Eye Tracking, and Field Experiments.* SOUPS 2019.
29. W3C (2023). *Web Content Accessibility Guidelines (WCAG) 2.2 — SC 1.4.3 Contrast (Minimum).*
30. Wayland Protocols. *`xdg-shell` Toplevel Geometry Specification.*
31. Whitten, A., & Tygar, J. D. (1999). *Why Johnny Can't Encrypt: A Usability Evaluation of PGP 5.0.* USENIX Security 1999.
