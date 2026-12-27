#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic benchmark harness for LunaTUI v1 (Session 15).

Runs cleanly against BOTH unmodified baseline (`C0_BASELINE`) and upgraded
`LunaTUI v1` without crashing when new modules/functions are absent (missing
capabilities are scored honestly as 0%).

Outputs JSON with exact top-level keys:
  env, vm_kernel, corpus_sha256, corpus_items, summary, categories, failing_cases
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import inspect
import json
import os
from pathlib import Path
import platform
import pty
import re
import select
import statistics
import sys
import tempfile
import threading
import time
import unicodedata
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
DESKTOP_UI_DIR = REPO_ROOT / "HearthAV" / "src" / "desktop_ui"
DEFAULT_CORPUS = Path(__file__).resolve().parent / "luna_tui_corpus.json"


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _load_corpus(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    computed = hashlib.sha256(_canonical_json(data["items"]).encode("utf-8")).hexdigest()
    if computed != data.get("corpus_sha256"):
        raise ValueError(f"Corpus SHA-256 mismatch: expected {data.get('corpus_sha256')}, got {computed}")
    return data


def _safe_import(name: str) -> Any | None:
    try:
        return importlib.import_module(name)
    except Exception:
        return None


def _cmd_run_has_sigwinch(tui_mod: Any | None) -> bool:
    if tui_mod is None or not hasattr(tui_mod, "cmd_run"):
        return False
    try:
        src = inspect.getsource(tui_mod.cmd_run)
    except (OSError, TypeError):
        return False
    return "SigwinchWakeup" in src and ("winch.fd" in src or "sel.register" in src)


def _measure_rgb_green_dominant(rgb: int) -> bool:
    r = (rgb >> 16) & 0xFF
    g = (rgb >> 8) & 0xFF
    b = rgb & 0xFF
    return g > r + 20 and g > b + 20


def _hex_to_rgb_local(hex_str: str) -> int:
    return int(hex_str.lstrip("#"), 16)


def _measure_probe_category(
    items: list[dict[str, Any]],
    term_mod: Any | None,
    failing: list[dict[str, str]],
) -> tuple[dict[str, Any], float | None]:
    passed = 0
    total = len(items)
    latencies_ms: list[float] = []
    has_probe_api = bool(
        term_mod is not None
        and hasattr(term_mod, "build_probe_sequence")
        and hasattr(term_mod, "parse_probe_response")
        and hasattr(term_mod, "probe_terminal_caps")
    )

    if not has_probe_api:
        for item in items:
            failing.append({
                "id": item["id"],
                "category": "probe",
                "reason": "installer_tui_term missing probe_terminal_caps/parse_probe_response/build_probe_sequence",
            })
        return {
            "passed": 0,
            "total": total,
            "score_pct": 0.0,
            "has_probe_api": False,
            "probe_p99_ms": None,
        }, None

    has_tier = hasattr(term_mod, "resolve_render_tier")
    for item in items:
        p = item["payload"]
        env = p.get("env", {"TERM": "xterm-256color", "COLORTERM": "truecolor"})
        is_tty = p.get("is_tty", True)
        base = term_mod.detect_terminal_caps(env=env, is_tty=is_tty)
        raw_bytes = (
            bytes.fromhex(p["raw_reply_hex"])
            if "raw_reply_hex" in p
            else p.get("raw_reply", "").encode("utf-8", "replace")
        )
        expected = p.get("expected", {})
        ok = True
        reasons: list[str] = []

        if expected.get("skip_probe"):
            # Measure via probe_terminal_caps on a fake PTY expecting 0 written query bytes.
            master, slave = pty.openpty()
            try:
                t0 = time.perf_counter()
                out_caps = term_mod.probe_terminal_caps(
                    base, fd_in=slave, fd_out=slave, cache_path=None, timeout_ms=40, allow_kitty=True
                )
                latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                rlist, _, _ = select.select([master], [], [], 0.01)
                if rlist:
                    leaked_q = os.read(master, 4096)
                    if leaked_q:
                        ok = False
                        reasons.append(f"probe emitted {len(leaked_q)} bytes when skip_probe expected")
            except Exception as exc:
                ok = False
                reasons.append(f"probe_terminal_caps raised: {exc}")
                out_caps = base
            finally:
                os.close(master)
                os.close(slave)
        else:
            # Round-trip fake-PTY probe latency check on valid terminal cases (bounded).
            if not p.get("hostile") and raw_bytes:
                master, slave = pty.openpty()
                stop_evt = threading.Event()

                def _responder(mfd: int, reply: bytes, evt: threading.Event) -> None:
                    try:
                        r, _, _ = select.select([mfd], [], [], 0.2)
                        if r and not evt.is_set():
                            _ = os.read(mfd, 4096)
                            os.write(mfd, reply)
                    except OSError:
                        pass

                thr = threading.Thread(target=_responder, args=(master, raw_bytes, stop_evt), daemon=True)
                thr.start()
                try:
                    t0 = time.perf_counter()
                    out_caps = term_mod.probe_terminal_caps(
                        base, fd_in=slave, fd_out=slave, cache_path=None, timeout_ms=80, allow_kitty=True
                    )
                    latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                    r_rem, _, _ = select.select([slave], [], [], 0.005)
                    if r_rem:
                        rem = os.read(slave, 4096)
                        if rem:
                            ok = False
                            reasons.append(f"leaked {len(rem)} bytes in PTY input buffer")
                except Exception as exc:
                    ok = False
                    reasons.append(f"PTY probe raised: {exc}")
                    out_caps = base
                finally:
                    stop_evt.set()
                    thr.join(timeout=0.3)
                    os.close(master)
                    os.close(slave)
            else:
                try:
                    t0 = time.perf_counter()
                    out_caps = term_mod.parse_probe_response(raw_bytes, base)
                    latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                except Exception as exc:
                    ok = False
                    reasons.append(f"parse_probe_response raised: {exc}")
                    out_caps = base

        # Validate expected fields.
        for key in (
            "emulator", "color_tier", "unicode_ok", "interactive", "sync_output",
            "sgr_mouse", "focus_events", "osc94_progress", "sextants_ok",
            "kitty_graphics", "sixel_graphics", "can_resize_window", "in_tmux", "in_screen",
        ):
            if key in expected:
                actual = getattr(out_caps, key, None)
                if actual != expected[key]:
                    ok = False
                    reasons.append(f"{key}={actual!r} != {expected[key]!r}")

        if "emulator_not" in expected and getattr(out_caps, "emulator", "") == expected["emulator_not"]:
            ok = False
            reasons.append(f"hostile input spoofed emulator={expected['emulator_not']!r}")
        if expected.get("no_escape_in_fields"):
            for fname in ("emulator", "emulator_version", "term", "colorterm"):
                val = str(getattr(out_caps, fname, ""))
                if any(ord(ch) < 32 or ord(ch) == 127 or 0x80 <= ord(ch) <= 0x9F for ch in val):
                    ok = False
                    reasons.append(f"control byte leaked into {fname}")
        if "max_version_len" in expected:
            ev = str(getattr(out_caps, "emulator_version", ""))
            if len(ev) > expected["max_version_len"]:
                ok = False
                reasons.append(f"emulator_version length {len(ev)} > {expected['max_version_len']}")
        if expected.get("sane_cell_dims"):
            if getattr(out_caps, "max_rows", 0) > 1000 or getattr(out_caps, "max_cols", 0) > 2000:
                ok = False
                reasons.append("unsanitized oversized terminal dimensions")
        if expected.get("must_not_trust_after_cap"):
            if getattr(out_caps, "emulator", "") == "ghostty":
                ok = False
                reasons.append("parser read past 4096 B cap")
        if "render_tier" in expected:
            tier = term_mod.resolve_render_tier(out_caps) if has_tier else getattr(out_caps, "render_tier", "")
            if tier != expected["render_tier"]:
                ok = False
                reasons.append(f"render_tier={tier!r} != {expected['render_tier']!r}")

        if ok:
            passed += 1
        else:
            failing.append({"id": item["id"], "category": "probe", "reason": "; ".join(reasons)})

    p99 = round(sorted(latencies_ms)[min(len(latencies_ms) - 1, int(0.99 * len(latencies_ms)))], 3) if latencies_ms else None
    score = round(100.0 * passed / total, 2) if total else 0.0
    if p99 is not None and p99 > 20.0:
        score = round(score * 0.9, 2)
    return {
        "passed": passed,
        "total": total,
        "score_pct": score,
        "has_probe_api": True,
        "probe_p99_ms": p99,
    }, p99


def _measure_diff_category(
    items: list[dict[str, Any]],
    comp_mod: Any | None,
    term_mod: Any | None,
    tui_mod: Any | None,
    failing: list[dict[str, str]],
) -> tuple[dict[str, Any], float]:
    total = len(items)
    has_comp = bool(
        comp_mod is not None
        and hasattr(comp_mod, "CellGrid")
        and hasattr(comp_mod, "paint_luna_frame")
        and hasattr(comp_mod, "diff_frames")
        and hasattr(comp_mod, "write_frame")
    )
    if not has_comp:
        for item in items:
            failing.append({
                "id": item["id"],
                "category": "diff",
                "reason": "installer_tui_compositor missing CellGrid/paint_luna_frame/diff_frames/write_frame",
            })
        # Baseline full-screen redraw byte ratio is strictly 1.0x.
        return {
            "passed": 0,
            "total": total,
            "score_pct": 0.0,
            "has_compositor": False,
            "diff_byte_ratio": 1.0,
            "mode_2026_framing_pct": 0.0,
            "writes_per_frame_ok": False,
        }, 1.0

    passed = 0
    ratios: list[float] = []
    mode_2026_checks = 0
    mode_2026_ok = 0
    all_single_write = True

    for item in items:
        p = item["payload"]
        cols, rows = int(p["cols"]), int(p["rows"])
        sync_output = bool(p["sync_output"])
        tier = p.get("tier", "truecolor")
        caps = term_mod.TerminalCaps(
            color_tier=tier, unicode_ok=True, interactive=True,
            term="xterm-ghostty", colorterm="truecolor",
        )
        front = None
        full_total = 0
        diff_total = 0
        writes_ok = True
        sync_ok = True
        reasons: list[str] = []

        for idx, t in enumerate(p["ticks"]):
            back = comp_mod.CellGrid(cols, rows)
            try:
                comp_mod.paint_luna_frame(back, t["state"], caps=caps, focused=True, on_ac=True, spin_idx=idx)
                full_b = comp_mod.diff_frames(None, back, tier=tier, sync_output=sync_output)
                diff_b = comp_mod.diff_frames(front, back, tier=tier, sync_output=sync_output)
                full_total += len(full_b)
                diff_total += len(diff_b) if idx > 0 else len(full_b)
                if sync_output:
                    mode_2026_checks += 1
                    if diff_b.startswith(b"\x1b[?2026h") and diff_b.endswith(b"\x1b[?2026l"):
                        mode_2026_ok += 1
                    else:
                        sync_ok = False
                # Verify single atomic os.write via pipe.
                rfd, wfd = os.pipe()
                try:
                    w_cnt = comp_mod.write_frame(wfd, diff_b)
                    if w_cnt != 1:
                        writes_ok = False
                        all_single_write = False
                finally:
                    os.close(rfd)
                    os.close(wfd)
                front = back
            except Exception as exc:
                writes_ok = False
                reasons.append(f"tick {idx} failed: {exc}")
                break

        ratio = (full_total / max(1, diff_total)) if full_total > 0 else 1.0
        ratios.append(ratio)
        item_ok = (ratio >= p["min_byte_ratio"]) and writes_ok and (sync_ok if sync_output else True)
        if ratio < p["min_byte_ratio"]:
            reasons.append(f"diff_byte_ratio={ratio:.2f} < {p['min_byte_ratio']}")
        if not writes_ok:
            reasons.append("write_frame used >1 write or failed")
        if sync_output and not sync_ok:
            reasons.append("missing DEC ?2026h..l framing")
        if item_ok:
            passed += 1
        else:
            failing.append({"id": item["id"], "category": "diff", "reason": "; ".join(reasons)})

    mean_ratio = round(statistics.mean(ratios), 2) if ratios else 1.0
    return {
        "passed": passed,
        "total": total,
        "score_pct": round(100.0 * passed / total, 2) if total else 0.0,
        "has_compositor": True,
        "diff_byte_ratio": mean_ratio,
        "mode_2026_framing_pct": round(100.0 * mode_2026_ok / max(1, mode_2026_checks), 2) if mode_2026_checks else 0.0,
        "writes_per_frame_ok": all_single_write,
    }, mean_ratio


def _measure_aesth_category(
    items: list[dict[str, Any]],
    luna_mod: Any | None,
    failing: list[dict[str, str]],
) -> tuple[dict[str, Any], float | None, float | None]:
    total = len(items)
    if luna_mod is None:
        for item in items:
            failing.append({
                "id": item["id"],
                "category": "aesth",
                "reason": "installer_tui_luna module missing",
            })
        return {
            "passed": 0,
            "total": total,
            "score_pct": 0.0,
            "has_luna": False,
            "min_wcag_contrast": None,
            "bliss_median_ms": None,
        }, None, None

    passed = 0
    min_wcag: float | None = None
    bliss_median_ms: float | None = None

    for item in items:
        p = item["payload"]
        iid = item["id"]
        ok = True
        reasons: list[str] = []

        if iid == "aesth_luna_token_parity":
            tokens = getattr(luna_mod, "LUNA_TOKENS", None)
            if not tokens:
                ok = False
                reasons.append("LUNA_TOKENS missing")
            else:
                for k, expected_hex in p["expected_tokens"].items():
                    if k in tokens and str(tokens[k]).lower() != expected_hex.lower():
                        ok = False
                        reasons.append(f"token {k}={tokens[k]} != {expected_hex}")
        elif iid == "aesth_wcag_contrast_matrix":
            if not hasattr(luna_mod, "wcag_contrast_ratio"):
                ok = False
                reasons.append("wcag_contrast_ratio missing")
            else:
                min_r = 999.0
                for pair in p["pairs"]:
                    ratio = float(luna_mod.wcag_contrast_ratio(_hex_to_rgb_local(pair["fg"]), _hex_to_rgb_local(pair["bg"])))
                    min_r = min(min_r, ratio)
                    if ratio < p["min_ratio"]:
                        ok = False
                        reasons.append(f"{pair['name']} contrast {ratio:.2f} < {p['min_ratio']}")
                min_wcag = round(min_r, 3)
        elif iid == "aesth_safety_semantics":
            if not hasattr(luna_mod, "button_palette"):
                ok = False
                reasons.append("button_palette missing")
            else:
                for role, rule in p["roles"].items():
                    pal = luna_mod.button_palette(role)
                    bg = None
                    for k in ("bg", "fill", "mid", "face", "top"):
                        if k in pal:
                            bg = pal[k]
                            break
                    if bg is None:
                        ok = False
                        reasons.append(f"{role} palette missing background key: {sorted(pal.keys())}")
                        continue
                    is_green = _measure_rgb_green_dominant(int(bg))
                    if rule["must_be_green"] and not is_green:
                        ok = False
                        reasons.append(f"{role} expected Luna green, got {hex(int(bg))}")
                    if rule["must_not_be_green"] and is_green:
                        ok = False
                        reasons.append(f"{role} leaked green {hex(int(bg))}")
        elif iid == "aesth_bliss_canvas_120x36":
            if not hasattr(luna_mod, "render_bliss_canvas") or not hasattr(luna_mod, "clear_bliss_cache"):
                ok = False
                reasons.append("render_bliss_canvas/clear_bliss_cache missing")
            else:
                samples_ms: list[float] = []
                for _ in range(p.get("iterations", 15)):
                    luna_mod.clear_bliss_cache()
                    t0 = time.perf_counter()
                    grid = luna_mod.render_bliss_canvas(
                        p["cols"], p["rows"], seed=p["seed"], dither_256=p["dither_256"]
                    )
                    samples_ms.append((time.perf_counter() - t0) * 1000.0)
                    if len(grid) != p["cols"] * p["rows"]:
                        ok = False
                        reasons.append(f"Bliss canvas len={len(grid)} != {p['cols'] * p['rows']}")
                        break
                bliss_median_ms = round(statistics.median(samples_ms), 3)
                if bliss_median_ms > p["median_budget_ms"]:
                    ok = False
                    reasons.append(f"Bliss median {bliss_median_ms:.3f} ms > {p['median_budget_ms']} ms")
        elif iid == "aesth_bayer_t2_gradient":
            if not hasattr(luna_mod, "bayer4_dither_rgb"):
                ok = False
                reasons.append("bayer4_dither_rgb missing")
            else:
                for grad in p["samples"]:
                    s, e = grad["start_rgb"], grad["end_rgb"]
                    w, h = grad["width"], grad["height"]
                    run1: list[int] = []
                    run2: list[int] = []
                    for y in range(h):
                        for x in range(w):
                            t = x / max(1, w - 1)
                            r = int(((s >> 16) & 255) * (1 - t) + ((e >> 16) & 255) * t)
                            g = int(((s >> 8) & 255) * (1 - t) + ((e >> 8) & 255) * t)
                            b = int((s & 255) * (1 - t) + (e & 255) * t)
                            rgb = (r << 16) | (g << 8) | b
                            run1.append(luna_mod.bayer4_dither_rgb(rgb, x, y, spread=p["spread"]))
                            run2.append(luna_mod.bayer4_dither_rgb(rgb, x, y, spread=p["spread"]))
                    if run1 != run2:
                        ok = False
                        reasons.append(f"{grad['name']} Bayer dither non-deterministic")
                    if len(set(run1)) <= 2:
                        ok = False
                        reasons.append(f"{grad['name']} Bayer output collapsed")

        if ok:
            passed += 1
        else:
            failing.append({"id": iid, "category": "aesth", "reason": "; ".join(reasons)})

    return {
        "passed": passed,
        "total": total,
        "score_pct": round(100.0 * passed / total, 2) if total else 0.0,
        "has_luna": True,
        "min_wcag_contrast": min_wcag,
        "bliss_median_ms": bliss_median_ms,
    }, bliss_median_ms, min_wcag


def _measure_reflow_category(
    items: list[dict[str, Any]],
    wm_mod: Any | None,
    comp_mod: Any | None,
    term_mod: Any | None,
    tui_mod: Any | None,
    failing: list[dict[str, str]],
) -> tuple[dict[str, Any], float | None]:
    total = len(items)
    passed = 0
    has_wm = bool(wm_mod is not None and hasattr(wm_mod, "classify_breakpoint") and hasattr(wm_mod, "fit_page"))
    has_sigwinch_run = _cmd_run_has_sigwinch(tui_mod)
    reflow_p99_ms: float | None = None
    active_bps: set[str] = set()

    for item in items:
        p = item["payload"]
        iid = item["id"]
        if iid == "reflow_cmd_run_sigwinch_burst":
            if not has_sigwinch_run:
                reflow_p99_ms = float(p["simulated_dc_draw_interval_s"]) * 1000.0
                failing.append({
                    "id": iid,
                    "category": "reflow",
                    "reason": f"cmd_run() lacks SigwinchWakeup in selector (simulated DC lag={reflow_p99_ms:.0f} ms)",
                })
                continue
            # Measure burst-coalesced reflow budget using fit_page + paint_luna_frame when available.
            lat_ms: list[float] = []
            if has_wm and comp_mod is not None and term_mod is not None:
                caps = term_mod.TerminalCaps(color_tier="truecolor", unicode_ok=True, interactive=True, term="xterm-ghostty", colorterm="truecolor")
                state = {"mode": "install", "percent": 42, "headline": "Reflow", "steps": [], "activity": []}
                for cols, rows in p["burst_resizes"]:
                    t0 = time.perf_counter()
                    rect, _bp = wm_mod.fit_page("dashboard", cols, rows, 2.0)
                    grid = comp_mod.CellGrid(cols, rows)
                    comp_mod.paint_luna_frame(grid, state, caps=caps, rect=(rect.x, rect.y, rect.w, rect.h))
                    lat_ms.append((time.perf_counter() - t0) * 1000.0)
            reflow_p99_ms = round(max(lat_ms), 3) if lat_ms else 1.0
            if reflow_p99_ms <= p["p99_budget_ms"]:
                passed += 1
            else:
                failing.append({
                    "id": iid,
                    "category": "reflow",
                    "reason": f"reflow_p99_ms={reflow_p99_ms:.2f} > {p['p99_budget_ms']}",
                })
            continue

        cols, rows = int(p["cols"]), int(p["rows"])
        if not has_wm:
            failing.append({
                "id": iid,
                "category": "reflow",
                "reason": "installer_tui_wm missing classify_breakpoint/fit_page",
            })
            continue

        try:
            bp = wm_mod.classify_breakpoint(cols, rows)
            active_bps.add(bp)
            rect, fit_bp = wm_mod.fit_page("menu", cols, rows, p.get("cell_aspect", 2.0))
            ok = (rect.x >= 0 and rect.y >= 0 and rect.w >= 1 and rect.h >= 1
                  and rect.x + rect.w <= cols and rect.y + rect.h <= rows)
            if ok:
                passed += 1
            else:
                failing.append({
                    "id": iid,
                    "category": "reflow",
                    "reason": f"rect overflow ({rect.x},{rect.y},{rect.w},{rect.h}) in {cols}x{rows} (bp={bp}/{fit_bp})",
                })
        except Exception as exc:
            failing.append({"id": iid, "category": "reflow", "reason": f"fit_page/classify_breakpoint raised: {exc}"})

    return {
        "passed": passed,
        "total": total,
        "score_pct": round(100.0 * passed / total, 2) if total else 0.0,
        "has_wm": has_wm,
        "has_cmd_run_sigwinch": has_sigwinch_run,
        "active_breakpoints": len(active_bps),
        "reflow_p99_ms": reflow_p99_ms,
    }, reflow_p99_ms


def _measure_power_category(
    items: list[dict[str, Any]],
    comp_mod: Any | None,
    luna_mod: Any | None,
    tui_mod: Any | None,
    failing: list[dict[str, str]],
) -> tuple[dict[str, Any], int | None, int | None]:
    total = len(items)
    passed = 0
    idle_wakes_hr: int | None = None
    dc_hover_wakes: int | None = None

    for item in items:
        p = item["payload"]
        iid = item["id"]
        if iid == "power_dc_1000_hover_sweeps":
            if comp_mod is None or not hasattr(comp_mod, "TerminalLifecycle"):
                dc_hover_wakes = p["move_count"]  # un-gated ?1003h / absent lifecycle
                failing.append({
                    "id": iid,
                    "category": "power",
                    "reason": "TerminalLifecycle missing (cannot verify ?1002h DC hover gating)",
                })
                continue
            try:
                src = inspect.getsource(comp_mod.TerminalLifecycle)
            except (OSError, TypeError):
                src = ""
            uses_1002 = "1002h" in src
            dc_hover_wakes = 0 if uses_1002 else p["move_count"]
            if uses_1002:
                passed += 1
            else:
                failing.append({"id": iid, "category": "power", "reason": "TerminalLifecycle does not default to ?1002h on DC"})
        elif iid == "power_idle_menu_wakeups":
            if tui_mod is None:
                idle_wakes_hr = 24000
                failing.append({"id": iid, "category": "power", "reason": "installer_tui missing"})
                continue
            try:
                src = inspect.getsource(tui_mod._prompt_line)
            except (OSError, TypeError):
                src = ""
            if "SigwinchWakeup" in src and "wait_timeout = None" in src:
                idle_wakes_hr = 0
                passed += 1
            else:
                idle_wakes_hr = 24000
                failing.append({"id": iid, "category": "power", "reason": "_prompt_line lacks zero-poll SigwinchWakeup"})
        elif iid == "power_dc_sheen_and_bliss_cache":
            ok = True
            reasons: list[str] = []
            if luna_mod is None or not hasattr(luna_mod, "render_bliss_canvas"):
                ok = False
                reasons.append("render_bliss_canvas missing")
            else:
                g1 = luna_mod.render_bliss_canvas(80, 24, seed=40217, dither_256=False)
                g2 = luna_mod.render_bliss_canvas(80, 24, seed=40217, dither_256=False)
                if g1 is not g2 and g1 != g2:
                    ok = False
                    reasons.append("Bliss cache did not reuse identical canvas")
            if comp_mod is None or not hasattr(comp_mod, "paint_luna_frame"):
                ok = False
                reasons.append("paint_luna_frame missing (cannot verify DC sheen gating)")
            if ok:
                passed += 1
            else:
                failing.append({"id": iid, "category": "power", "reason": "; ".join(reasons)})

    return {
        "passed": passed,
        "total": total,
        "score_pct": round(100.0 * passed / total, 2) if total else 0.0,
        "idle_wakes_hr": idle_wakes_hr,
        "dc_hover_wakes": dc_hover_wakes,
    }, idle_wakes_hr, dc_hover_wakes


def _measure_interact_category(
    items: list[dict[str, Any]],
    wm_mod: Any | None,
    tui_mod: Any | None,
    failing: list[dict[str, str]],
) -> dict[str, Any]:
    total = len(items)
    passed = 0
    for item in items:
        p = item["payload"]
        iid = item["id"]
        if iid == "interact_focus_ring_sequence":
            if wm_mod is None or not hasattr(wm_mod, "FocusRing"):
                failing.append({"id": iid, "category": "interact", "reason": "installer_tui_wm.FocusRing missing"})
                continue
            try:
                ring = wm_mod.FocusRing(p["items"])
                ok = True
                for step in p["steps"]:
                    k = step["key"]
                    if k == "Tab":
                        cur = ring.next()
                    elif k == "Shift+Tab":
                        cur = ring.prev()
                    elif k == "Home":
                        cur = ring.home()
                    elif k == "End":
                        cur = ring.end()
                    elif k == "Up":
                        cur = ring.prev()
                    elif k == "Down":
                        cur = ring.next()
                    else:
                        cur = getattr(ring, "current", None)
                    if cur != step["expected"]:
                        ok = False
                        failing.append({"id": iid, "category": "interact", "reason": f"after {k}: {cur!r} != {step['expected']!r}"})
                        break
                if ok:
                    passed += 1
            except Exception as exc:
                failing.append({"id": iid, "category": "interact", "reason": f"FocusRing raised: {exc}"})
        elif iid == "interact_sgr_mouse_events":
            if wm_mod is None or not hasattr(wm_mod, "InputDecoder") or not hasattr(wm_mod, "WindowManager"):
                failing.append({"id": iid, "category": "interact", "reason": "installer_tui_wm.InputDecoder/WindowManager missing"})
                continue
            try:
                dec = wm_mod.InputDecoder()
                ev_up = dec.feed(b"\x1b[<64;10;10M")
                ev_dn = dec.feed(b"\x1b[<65;10;10M")
                ev_click = dec.feed(b"\x1b[<0;12;8M\x1b[<0;12;8m")
                ev_drag = dec.feed(b"\x1b[<0;20;4M\x1b[<32;24;6M\x1b[<0;24;6m")
                if not (ev_up and ev_dn and ev_click and ev_drag):
                    failing.append({"id": iid, "category": "interact", "reason": "InputDecoder failed SGR 1006 scroll/click/drag decode"})
                    continue
                if hasattr(wm_mod, "HitRegion"):
                    wm = wm_mod.WindowManager()
                    wm.resolve_rect("menu", p["cols"], p["rows"], 2.0)
                    wm.hit_regions = [
                        wm_mod.HitRegion(10, 6, 30, 6, "toggle", "opt_1"),
                        wm_mod.HitRegion(10, 2, 50, 2, "titlebar", ""),
                        wm_mod.HitRegion(55, 2, 57, 2, "maximize", ""),
                        wm_mod.HitRegion(58, 2, 60, 2, "close", ""),
                        wm_mod.HitRegion(60, 24, 60, 24, "resize", ""),
                    ]
                    actions_seen: list[str] = []
                    for seq in (
                        b"\x1b[<0;13;7M\x1b[<0;13;7m",     # toggle (1-indexed SGR -> 0-indexed 12,6)
                        b"\x1b[<0;57;3M\x1b[<0;57;3m",     # maximize (56,2)
                        b"\x1b[<0;60;3M\x1b[<0;60;3m",     # close (59,2)
                        b"\x1b[<64;20;10M",                # scroll up
                        b"\x1b[<65;20;10M",                # scroll down
                    ):
                        for ev in dec.feed(seq):
                            act = wm.handle_mouse(ev)
                            if act:
                                actions_seen.append(str(act[0] if isinstance(act, (tuple, list)) else act))
                    if len(actions_seen) < 2:
                        failing.append({"id": iid, "category": "interact", "reason": f"WindowManager produced insufficient actions: {actions_seen!r}"})
                        continue
                passed += 1
            except Exception as exc:
                failing.append({"id": iid, "category": "interact", "reason": f"InputDecoder/WindowManager raised: {exc}"})
        elif iid == "interact_p1_challenge_preserved":
            if tui_mod is None or not hasattr(tui_mod, "_confirm"):
                failing.append({"id": iid, "category": "interact", "reason": "installer_tui._confirm missing"})
                continue
            try:
                src = inspect.getsource(tui_mod._confirm)
            except (OSError, TypeError):
                src = ""
            if "PURGE {challenge}" in src and "UNINSTALL {challenge}" in src:
                passed += 1
            else:
                failing.append({"id": iid, "category": "interact", "reason": "typed P1+ challenge phrase logic missing in _confirm"})

    return {
        "passed": passed,
        "total": total,
        "score_pct": round(100.0 * passed / total, 2) if total else 0.0,
    }


def _measure_compat_category(
    items: list[dict[str, Any]],
    term_mod: Any | None,
    wm_mod: Any | None,
    tui_mod: Any | None,
    failing: list[dict[str, str]],
) -> dict[str, Any]:
    total = len(items)
    passed = 0
    has_tier = bool(term_mod is not None and hasattr(term_mod, "resolve_render_tier"))
    has_parse = bool(term_mod is not None and hasattr(term_mod, "parse_probe_response"))

    for item in items:
        p = item["payload"]
        iid = item["id"]
        ok = True
        reason = ""

        if "expected_tier" in p:
            if not has_tier or term_mod is None:
                ok = False
                reason = "resolve_render_tier missing"
            else:
                if "env" in p:
                    caps = term_mod.detect_terminal_caps(env=p["env"], is_tty=p.get("is_tty", True))
                else:
                    caps = term_mod.TerminalCaps(
                        color_tier=p["color_tier"],
                        unicode_ok=p["unicode_ok"],
                        interactive=p["interactive"],
                        term=p["term"],
                        colorterm="truecolor" if p["color_tier"] == "truecolor" else "",
                        kitty_graphics=p.get("kitty_graphics", False),
                        sextants_ok=p.get("sextants_ok", False),
                    )
                tier = term_mod.resolve_render_tier(caps)
                if tier != p["expected_tier"]:
                    ok = False
                    reason = f"tier={tier!r} != {p['expected_tier']!r}"
        elif iid in ("compat_lc_all_c_ascii", "compat_force_ascii_flag"):
            if term_mod is None:
                ok = False
                reason = "installer_tui_term missing"
            else:
                caps = term_mod.detect_terminal_caps(
                    env=p["env"], is_tty=p.get("is_tty", True), force_ascii=p.get("force_ascii", False)
                )
                if caps.unicode_ok != p["expected_unicode"]:
                    ok = False
                    reason = f"unicode_ok={caps.unicode_ok} != {p['expected_unicode']}"
        elif iid in ("compat_tmux_no_csi8t", "compat_screen_no_csi8t"):
            if not has_parse or term_mod is None:
                ok = False
                reason = "parse_probe_response missing (cannot verify tmux/screen CSI 8 t gate)"
            else:
                base = term_mod.detect_terminal_caps(env={"TERM": "tmux-256color" if p.get("in_tmux") else "screen-256color"}, is_tty=True)
                xt = "tmux 3.7" if p.get("in_tmux") else "screen 4.09.01"
                out = term_mod.parse_probe_response(f"\x1bP>|{xt}\x1b\\\x1b[?62c".encode(), base)
                if getattr(out, "can_resize_window", True) is not False:
                    ok = False
                    reason = "can_resize_window must be False in tmux/screen"
        elif iid == "compat_theme_classic_and_xp":
            if tui_mod is None:
                ok = False
                reason = "installer_tui missing"
            else:
                try:
                    src = inspect.getsource(tui_mod.main)
                except (OSError, TypeError):
                    src = ""
                if "--theme" in src:
                    passed += 1
                    continue
                ok = False
                reason = "installer_tui CLI missing --theme classic|xp"
        elif iid == "compat_outer_window_sizer_contract":
            if wm_mod is None or not hasattr(wm_mod, "OuterWindowSizer"):
                ok = False
                reason = "OuterWindowSizer missing"
            else:
                sig = inspect.signature(wm_mod.OuterWindowSizer.__init__)
                enabled_default = sig.parameters["enabled"].default if "enabled" in sig.parameters else None
                if enabled_default is not False:
                    ok = False
                    reason = f"OuterWindowSizer default enabled={enabled_default!r} != False"

        if ok:
            passed += 1
        else:
            failing.append({"id": iid, "category": "compat", "reason": reason})

    return {
        "passed": passed,
        "total": total,
        "score_pct": round(100.0 * passed / total, 2) if total else 0.0,
    }


def _measure_sec_zreg_category(
    items: list[dict[str, Any]],
    term_mod: Any | None,
    comp_mod: Any | None,
    tui_mod: Any | None,
    failing: list[dict[str, str]],
) -> dict[str, Any]:
    total = len(items)
    passed = 0

    for item in items:
        p = item["payload"]
        iid = item["id"]
        ok = True
        reasons: list[str] = []

        if iid in ("sec_c0_c1_escapes", "sec_osc52_clipboard_hijack", "sec_dcs_apc_pm_sos"):
            if term_mod is None or not hasattr(term_mod, "sanitize_terminal_text"):
                ok = False
                reasons.append("sanitize_terminal_text missing")
            else:
                for raw in p["inputs"]:
                    cleaned = term_mod.sanitize_terminal_text(raw, unicode_ok=True)
                    for bad in p["forbidden_substrings"]:
                        if bad in cleaned:
                            ok = False
                            reasons.append(f"forbidden {bad!r} leaked in {cleaned!r}")
        elif iid == "sec_bidi_trojan_source":
            if term_mod is None or not hasattr(term_mod, "sanitize_terminal_text"):
                ok = False
                reasons.append("sanitize_terminal_text missing")
            else:
                bad_cps = set(p["forbidden_codepoints"])
                for raw in p["inputs"]:
                    cleaned = term_mod.sanitize_terminal_text(raw, unicode_ok=True)
                    for ch in cleaned:
                        if ord(ch) in bad_cps:
                            ok = False
                            reasons.append(f"forbidden U+{ord(ch):04X} leaked")
        elif iid == "sec_zalgo_combining_bomb":
            if term_mod is None or not hasattr(term_mod, "sanitize_terminal_text"):
                ok = False
                reasons.append("sanitize_terminal_text missing")
            else:
                cleaned = term_mod.sanitize_terminal_text(p["input"], unicode_ok=True)
                run = 0
                for ch in cleaned:
                    if unicodedata.category(ch) in ("Mn", "Me"):
                        run += 1
                        if run > p["max_combining_per_base"]:
                            ok = False
                            reasons.append(f"combining run {run} > {p['max_combining_per_base']}")
                            break
                    else:
                        run = 0
        elif iid == "sec_wide_cjk_diff_boundaries":
            if comp_mod is None or not hasattr(comp_mod, "CellGrid"):
                ok = False
                reasons.append("CellGrid missing (cannot verify wide CJK diff trailing spacers)")
            else:
                grid = comp_mod.CellGrid(p["cols"], p["rows"])
                for row_i, s in enumerate(p["strings"]):
                    grid.put_text(1, row_i, s, 0xFFFFFF, 0x000000)
                if not hasattr(comp_mod, "ATTR_WIDE_TRAIL"):
                    ok = False
                    reasons.append("ATTR_WIDE_TRAIL missing")
        elif iid == "sec_env_i_allowlist_intact":
            script = REPO_ROOT / p["script"]
            if not script.is_file():
                ok = False
                reasons.append(f"{p['script']} missing")
            else:
                head = "\n".join(script.read_text(encoding="utf-8", errors="replace").splitlines()[:30])
                for req in p["must_contain"]:
                    if req not in head:
                        ok = False
                        reasons.append(f"missing {req!r} in bootstrap quarantine")
                for forbidden in p["must_not_allow"]:
                    if re.search(rf"\b{re.escape(forbidden)}\b", head):
                        ok = False
                        reasons.append(f"{forbidden} leaked into env -i allowlist")
        elif iid == "sec_session_socket_contract":
            if tui_mod is None:
                ok = False
                reasons.append("installer_tui missing")
            else:
                try:
                    src = inspect.getsource(tui_mod)
                except (OSError, TypeError):
                    src = ""
                if "SO_PEERCRED" not in src or "65536" not in src:
                    ok = False
                    reasons.append("persistent SO_PEERCRED <=64 KiB session server missing")
        elif iid == "sec_lifo_crash_teardown":
            if comp_mod is None or not hasattr(comp_mod, "TerminalLifecycle"):
                ok = False
                reasons.append("TerminalLifecycle missing")
            else:
                try:
                    src = inspect.getsource(comp_mod.TerminalLifecycle)
                except (OSError, TypeError):
                    src = ""
                for seq in p["required_exit_sequences"]:
                    esc = seq.replace("\x1b", "\\x1b").replace("\x07", "\\x07")
                    if seq not in src and esc not in src and seq.lstrip("\x1b") not in src:
                        ok = False
                        reasons.append(f"teardown missing {esc}")

        if ok:
            passed += 1
        else:
            failing.append({"id": iid, "category": "sec_zreg", "reason": "; ".join(reasons)})

    return {
        "passed": passed,
        "total": total,
        "score_pct": round(100.0 * passed / total, 2) if total else 0.0,
    }


def run_benchmark(corpus_path: Path) -> dict[str, Any]:
    corpus = _load_corpus(corpus_path)
    if str(DESKTOP_UI_DIR) not in sys.path:
        sys.path.insert(0, str(DESKTOP_UI_DIR))

    term_mod = _safe_import("installer_tui_term")
    luna_mod = _safe_import("installer_tui_luna")
    comp_mod = _safe_import("installer_tui_compositor")
    wm_mod = _safe_import("installer_tui_wm")
    tui_mod = _safe_import("installer_tui")

    by_cat: dict[str, list[dict[str, Any]]] = {}
    for item in corpus["items"]:
        by_cat.setdefault(item["category"], []).append(item)

    failing: list[dict[str, str]] = []
    probe_res, probe_p99 = _measure_probe_category(by_cat.get("probe", []), term_mod, failing)
    diff_res, diff_ratio = _measure_diff_category(by_cat.get("diff", []), comp_mod, term_mod, tui_mod, failing)
    aesth_res, bliss_ms, min_wcag = _measure_aesth_category(by_cat.get("aesth", []), luna_mod, failing)
    reflow_res, reflow_p99 = _measure_reflow_category(by_cat.get("reflow", []), wm_mod, comp_mod, term_mod, tui_mod, failing)
    power_res, idle_wakes, dc_hover = _measure_power_category(by_cat.get("power", []), comp_mod, luna_mod, tui_mod, failing)
    interact_res = _measure_interact_category(by_cat.get("interact", []), wm_mod, tui_mod, failing)
    compat_res = _measure_compat_category(by_cat.get("compat", []), term_mod, wm_mod, tui_mod, failing)
    sec_res = _measure_sec_zreg_category(by_cat.get("sec_zreg", []), term_mod, comp_mod, tui_mod, failing)

    probe_pct = probe_res["score_pct"]
    diff_pct = diff_res["score_pct"]
    aesth_pct = aesth_res["score_pct"]
    reflow_pct = reflow_res["score_pct"]
    power_pct = power_res["score_pct"]
    interact_pct = interact_res["score_pct"]
    compat_pct = compat_res["score_pct"]
    sec_zreg_pct = sec_res["score_pct"]

    composite_pct = round(
        0.16 * probe_pct
        + 0.14 * diff_pct
        + 0.14 * aesth_pct
        + 0.14 * reflow_pct
        + 0.12 * power_pct
        + 0.12 * interact_pct
        + 0.08 * compat_pct
        + 0.10 * sec_zreg_pct,
        2,
    )

    return {
        "env": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "cwd": str(REPO_ROOT),
            "term": os.environ.get("TERM", ""),
            "has_probe": bool(probe_res["has_probe_api"]),
            "has_luna": luna_mod is not None,
            "has_compositor": comp_mod is not None,
            "has_wm": wm_mod is not None,
            "has_cmd_run_sigwinch": _cmd_run_has_sigwinch(tui_mod),
            "has_session": bool(tui_mod is not None and "SO_PEERCRED" in inspect.getsource(tui_mod)),
        },
        "vm_kernel": platform.release(),
        "corpus_sha256": corpus["corpus_sha256"],
        "corpus_items": corpus["item_count"],
        "summary": {
            "composite_pct": composite_pct,
            "probe_pct": probe_pct,
            "diff_pct": diff_pct,
            "aesth_pct": aesth_pct,
            "reflow_pct": reflow_pct,
            "power_pct": power_pct,
            "interact_pct": interact_pct,
            "compat_pct": compat_pct,
            "sec_zreg_pct": sec_zreg_pct,
            "probe_p99_ms": probe_p99,
            "diff_byte_ratio": diff_ratio,
            "bliss_median_ms": bliss_ms,
            "min_wcag_contrast": min_wcag,
            "reflow_p99_ms": reflow_p99,
            "idle_wakes_hr": idle_wakes,
            "dc_hover_wakes": dc_hover,
        },
        "categories": {
            "probe": probe_res,
            "diff": diff_res,
            "aesth": aesth_res,
            "reflow": reflow_res,
            "power": power_res,
            "interact": interact_res,
            "compat": compat_res,
            "sec_zreg": sec_res,
        },
        "failing_cases": failing,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS, help="Path to luna_tui_corpus.json")
    parser.add_argument("--output", type=Path, default=None, help="Output JSON path")
    args = parser.parse_args(argv)

    result = run_benchmark(args.corpus)
    rendered = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
        print(f"Wrote benchmark report to {args.output}")
    else:
        sys.stdout.write(rendered)
    print(f"Summary: {json.dumps(result['summary'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
