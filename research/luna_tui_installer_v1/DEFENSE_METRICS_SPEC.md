# LunaTUI v1 (Session 15) — Defense & UX Metrics Specification

All evaluations use 100% deterministic, offline, benign synthetic fixtures (RFC 2606 `*.example`, no real credentials, no untrusted payload execution) measured inside HearthAV's air-gapped Linux 6.8 KVM VM lab (`vm_runner.py`).

## Composite Score

```text
Composite = 0.16 * PROBE + 0.14 * DIFF + 0.14 * AESTH + 0.14 * REFLOW
          + 0.12 * POWER + 0.12 * INTERACT + 0.08 * COMPAT + 0.10 * SEC_ZREG
```

Each KPI is scaled to `[0.0, 100.0]`. Acceptance requires `Composite >= 98.0%`, `SEC_ZREG == 100.0%`, `COMPAT == 100.0%`, and `0` regressions on existing unit/PTY test suites plus `gen_docs.py --check` exit `0`.

## Metric Definitions & Pass Gates

| KPI | Weight | Formula / Measurement | Acceptance Gate |
| :--- | :---: | :--- | :--- |
| **`PROBE`** (`H1`) | 16% | Accuracy over fake-PTY 14-terminal + hostile/truncated probe corpus (`env -i` safe), `DA1` barrier latency, `0` leaked bytes | `100.0%` accuracy, `p99 <= 20 ms` local PTY, `0` leaked bytes |
| **`DIFF`** (`H2`) | 14% | Byte reduction ratio (`full_bytes / diff_bytes`) over 30-tick live build stream at `120×36` & `100×30`, `DEC ?2026h..l` framing when supported, `1` `os.write()`/frame | `>= 5.0×` fewer bytes/tick, `100%` Mode 2026 framing when supported, `1` write/frame |
| **`AESTH`** (`H3`) | 14% | Min WCAG 2.2 contrast over all interactive `LUNA` pairs, token parity with `desktop_themes.py`, safety-semantic invariant (0 green on warning/uninstall/purge), Bliss `120×36` cache regen time, Bayer T2 temporal stability & contour banding reduction | Min contrast `>= 5.05:1`, `100%` token parity, `100%` safety semantics, Bliss `<= 1.2 ms` median, Bayer deterministic |
| **`REFLOW`** (`H4`) | 14% | Resize-to-frame latency in `cmd_run()` under simulated DC `draw_interval = 1.5 s`, plus 0 cell overflows/panics across 25 viewport sizes `15×2..240×80` & all 5 breakpoints | `p99 <= 16 ms` resize reflow (burst coalesced), `0` overflows, `5/5` breakpoints active |
| **`POWER`** (`H5`) | 12% | Idle menu wakeups/hr (pure `SIGWINCH` + tty fd), non-clicked pointer-motion wakeups on DC across 1,000 sweeps (`?1002h` vs `?1003h`), DC AC-sheen gating, Bliss recompute strictly on resize | `0` idle wakes/hr, `0` hover wakes/1,000 DC moves, sheen off on DC |
| **`INTERACT`** (`H5`) | 12% | Keyboard focus ring (`Tab`/`Shift+Tab`/`Arrows`/`Space`/`Enter`/`Esc`), SGR `1006`/`1002` mouse click/toggle/drag-move/drag-resize/`[□]`/`[×]`/scroll wheel, armed `P1+` typed challenge preserved under mouse click | `100.0%` interaction matrix pass, `0` challenge bypasses |
| **`COMPAT`** (`H6`) | 8% | All 5 tiers (`T4→T0`), `TERM=linux` strict ASCII (avoids VGA 512-glyph 8-color drop), `tmux`/`screen` no `CSI 8 t`, `NO_COLOR`, `--ascii`, `LC_ALL=C`, non-TTY, `--theme classic\|xp`, Layer-3 `CSI 8 t` query/clamp/verify/restore | `100.0%` tier & degradation matrix pass |
| **`SEC_ZREG`** (`H6`) | 10% | Trojan Source sanitizer (C0/C1/OSC 52/DCS/APC/PM/Bidi/Zalgo), wide CJK diff integrity, `env -i` quarantine intact, `SO_PEERCRED` + `0600` + `<= 64 KiB` session socket, LIFO crash teardown (`?1049l`, `?25h`, `?1002l`, `?1006l`, `?1004l`, `OSC 9;4;0`, `termios`), modularity & `gen_docs --check` | `100.0%` security checks, `0` regressions, `gen_docs --check` exit `0` |
